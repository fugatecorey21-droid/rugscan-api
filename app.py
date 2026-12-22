"""FastAPI REST API for RugScan Solana Token Safety & pump.fun Launch Feed."""
from __future__ import annotations

import logging
import os
import time
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response

import auth
import memory_bridge
import pumpfun_feed
import ratelimit
import scanner

# Keep outbound request URLs (which carry ?api-key= for Helius) out of runtime logs.
scanner.configure_safe_logging()
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
from models import (
    HealthResponse,
    MemorySearchResponse,
    PumpFunFeedResponse,
    TokenSafetyReport,
)

APP_VERSION = "1.1.0"
START_TIME = time.time()

PUBLIC_IP_PER_MINUTE = 60
PUBLIC_IP_PER_DAY = 2_000

app = FastAPI(
    title="RugScan Solana Token Safety API",
    description=(
        "Standalone Solana token-safety REST API with Token-2022 trap detection, "
        "RugCheck + DexScreener + Helius on-chain verification, live pump.fun launch feed, "
        "shared-memory search, tiered API-key auth, and sliding-window rate limiting."
    ),
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _apply_public_ip_limit(request: Request, response: Response) -> None:
    res = ratelimit.limiter.check_and_record(
        f"ip:{_client_ip(request)}",
        per_minute=PUBLIC_IP_PER_MINUTE,
        per_day=PUBLIC_IP_PER_DAY,
    )
    if not res.allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for public endpoint. Retry later.",
            headers=res.headers(),
        )
    for k, v in res.headers().items():
        response.headers[k] = v


def require_authenticated_v1(
    response: Response,
    principal: auth.KeyPrincipal = Depends(auth.require_api_key),
) -> auth.KeyPrincipal:
    res = ratelimit.limiter.check_and_record(
        f"key:{principal.key_id}",
        per_minute=principal.per_minute,
        per_day=principal.per_day,
    )
    if not res.allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({res.window} quota for tier '{principal.tier}').",
            headers=res.headers(),
        )
    for k, v in res.headers().items():
        response.headers[k] = v
    return principal


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health(request: Request, response: Response) -> HealthResponse:
    _apply_public_ip_limit(request, response)
    sm_stats = memory_bridge.get_memory_stats()
    return HealthResponse(
        status="ok",
        version=APP_VERSION,
        uptime_seconds=round(time.time() - START_TIME, 2),
        helius_configured=bool(os.environ.get("HELIUS_API_KEY")),
        shared_memory=sm_stats,
    )


@app.get("/v1/scan/{mint}", response_model=TokenSafetyReport, tags=["scanner"])
def scan_mint(
    mint: str,
    refresh: bool = Query(default=False, description="Bypass 60s cache and run a fresh live scan"),
    _principal: auth.KeyPrincipal = Depends(require_authenticated_v1),
) -> TokenSafetyReport:
    if not scanner.is_valid_mint(mint):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid Solana base58 mint address: {mint!r}",
        )
    try:
        return scanner.scan_token(mint, force_refresh=refresh)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Upstream scan error: {e}")


@app.get("/v1/pumpfun/recent", response_model=PumpFunFeedResponse, tags=["pumpfun"])
def pumpfun_recent(
    limit: int = Query(default=5, ge=1, le=25, description="Number of recent pump.fun scans to return"),
    refresh: bool = Query(default=False, description="Fetch and scan fresh live pump.fun launches now"),
    _principal: auth.KeyPrincipal = Depends(require_authenticated_v1),
) -> PumpFunFeedResponse:
    return pumpfun_feed.get_recent_pumpfun_items(limit=limit, refresh=refresh)


@app.get("/v1/memory/search", response_model=MemorySearchResponse, tags=["memory"])
def memory_search(
    q: str = Query(..., min_length=1, max_length=300, description="Semantic search query"),
    limit: int = Query(default=5, ge=1, le=25, description="Maximum number of results"),
    collection: str = Query(
        default="rugscan_scans",
        description="Shared memory collection: rugscan_scans, x_catches, team_research, or all",
    ),
    _principal: auth.KeyPrincipal = Depends(require_authenticated_v1),
) -> MemorySearchResponse:
    allowed = {"all", "rugscan_scans", "x_catches", "team_research"}
    if collection not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid collection {collection!r}. Must be one of {sorted(allowed)}",
        )
    res = memory_bridge.search_memory(query=q, collection=collection, limit=limit)
    return MemorySearchResponse.model_validate(res)
