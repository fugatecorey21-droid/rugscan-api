"""Pydantic v2 schemas for RugScan Solana Token Safety API & MCP Server."""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN"]
FlagLevel = Literal["HIGH", "MED", "INFO"]


class RiskFlag(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: FlagLevel
    category: str = Field(..., description="Signal category (authority, token_2022, liquidity, holders, market, rugcheck, data)")
    message: str


class Token2022Trap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    extension: str
    label: str
    severity: FlagLevel
    details: str


class AuthoritiesInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mint_authority: Optional[str] = None
    mint_authority_revoked: Optional[bool] = None
    freeze_authority: Optional[str] = None
    freeze_authority_revoked: Optional[bool] = None
    token_program: str = Field(default="unknown", description="spl-token | spl-token-2022 | other | unknown")


class TokenSafetyReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mint: str = Field(..., description="Solana base58 token mint address")
    symbol: str = Field(default="?")
    name: str = Field(default="Unknown")
    risk_score: int = Field(..., ge=0, le=100, description="0 (lowest risk) to 100 (highest risk)")
    risk_level: RiskLevel
    verdict: str
    flags: list[RiskFlag] = Field(default_factory=list)
    token_2022_traps: list[Token2022Trap] = Field(default_factory=list)
    authorities: AuthoritiesInfo
    liquidity_usd: Optional[float] = None
    market_cap_usd: Optional[float] = None
    top_holders_pct: Optional[float] = Field(default=None, description="Top 10 holders % of supply (excl. known pools)")
    top_holder_pct: Optional[float] = Field(default=None, description="Largest single holder % of supply")
    lp_locked_pct: Optional[float] = Field(default=None, description="Percentage of LP locked or burned")
    price_usd: Optional[float] = None
    pair_age_seconds: Optional[float] = None
    established: bool = False
    scanned_at_utc: str
    sources: list[str] = Field(default_factory=list)
    cached: bool = False
    # Added fields; existing fields above are unchanged.
    liquidity_scope: Optional[str] = Field(default=None, description="all_base_pools = total across this token's Solana base-token pools")
    pool_count: Optional[int] = None
    main_pair_address: Optional[str] = None
    main_dex: Optional[str] = None
    main_pair_liquidity_usd: Optional[float] = None
    volume_24h_usd: Optional[float] = Field(default=None, description="24h volume total across this token's Solana base-token pools")
    main_pair_volume_24h_usd: Optional[float] = None
    excluded_holder_accounts: Optional[int] = Field(default=None, description="Top-holder accounts excluded as pools, curves, burns or program accounts")
    lp_unverified_liquidity_usd: Optional[float] = Field(
        default=None, description="Liquidity in concentrated pools whose lock status is not verified"
    )
    lp_lock_note: Optional[str] = Field(
        default=None, description="Note about liquidity in concentrated pools with unverified locks"
    )
    disclaimer: str = (
        "Risk check only, not financial advice. A LOW verdict means no listed red flags were found, "
        "not that a token is safe. Always DYOR."
    )


class PumpFunLaunchItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mint: str
    discovered_at_utc: str
    discovery_source: str
    tx_signature: Optional[str] = None
    tx_type: Optional[str] = None
    report: TokenSafetyReport


class PumpFunFeedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    refreshed: bool
    newly_scanned: int = 0
    items: list[PumpFunLaunchItem] = Field(default_factory=list)


class MemorySearchHit(BaseModel):
    model_config = ConfigDict(extra="ignore")

    collection: str
    id: str
    distance: float
    similarity: float
    text: str
    meta: dict[str, Any] = Field(default_factory=dict)


class MemorySearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    collection: str
    latency_ms: Optional[float] = None
    count: int
    hits: list[MemorySearchHit] = Field(default_factory=list)


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    version: str
    uptime_seconds: float
    helius_configured: bool
    shared_memory: dict[str, Any] = Field(default_factory=dict)
