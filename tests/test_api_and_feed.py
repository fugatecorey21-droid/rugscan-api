"""Comprehensive test suite for RugScan API (Day 1 + Day 2 auth, rate limiting, worker, MCP, feed)."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["RUGSCAN_API_MEMORY_HOOK"] = "0"

import app as api_app
import auth
import mcp_server
import pumpfun_feed
import pumpfun_worker
import ratelimit
import scanner
from models import TokenSafetyReport

VALID_SOL_MINT = "So11111111111111111111111111111111111111112"
VALID_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
VALID_MEME_MINT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
VALID_PUMP_MINT_1 = "ES4mreZwbjvVzKqLMDK4m1XTnZj99g3J74thXShYpump"
VALID_PUMP_MINT_2 = "ANWoKdrJop3aRcjW2KqQAD241E8Ldms6voS9WCWVpump"
VALID_PUMP_MINT_3 = "A7WiAdnRVpDjLRSZXx4g49SudpzveYNew6worCxppump"


@pytest.fixture(autouse=True)
def _reset_limiter_and_env(monkeypatch):
    ratelimit.limiter.reset()
    monkeypatch.delenv("RUGSCAN_API_KEYS", raising=False)
    yield
    ratelimit.limiter.reset()


def _make_clean_raw(mint: str = VALID_MEME_MINT) -> dict[str, Any]:
    return {
        "mint": mint,
        "errors": [],
        "sources": ["rugcheck", "dexscreener", "solana_rpc"],
        "rc": {
            "tokenMeta": {"name": "Clean Token", "symbol": "CLEAN"},
            "mintAuthority": None,
            "freezeAuthority": None,
            "rugged": False,
            "totalHolders": 2500,
            "markets": [
                {"mintLP": "LP11111111111111111111111111111111111111111", "lp": {"quoteUSD": 120000, "baseUSD": 120000, "lpLockedPct": 98.0}}
            ],
            "topHolders": [{"address": f"H{i}", "pct": 2.0} for i in range(10)],
            "risks": [],
        },
        "pairs": [
            {
                "chainId": "solana",
                "dexId": "raydium",
                "baseToken": {"address": mint, "name": "Clean Token", "symbol": "CLEAN"},
                "liquidity": {"usd": 240000},
                "marketCap": 1500000,
                "priceUsd": "0.015",
                "pairCreatedAt": int((time.time() - 86400 * 14) * 1000),
                "txns": {"h24": {"buys": 300, "sells": 280}},
                "priceChange": {"h24": 5.0},
            }
        ],
        "t22": {"program": "spl-token", "exts": [], "info": {}},
    }


def _make_t22_trap_raw(mint: str = VALID_MEME_MINT) -> dict[str, Any]:
    raw = _make_clean_raw(mint)
    raw["rc"]["tokenMeta"] = {"name": "Trap Coin", "symbol": "TRAP"}
    raw["t22"] = {
        "program": "spl-token-2022",
        "exts": [
            {"name": "permanentDelegate", "state": {"delegate": "DelegateWallet1111111111111111111111111111"}},
            {"name": "transferHook", "state": {"programId": "HookProg1111111111111111111111111111111111"}},
            {
                "name": "transferFeeConfig",
                "state": {
                    "newerTransferFee": {"transferFeeBasisPoints": 1500},
                    "transferFeeConfigAuthority": "FeeAuth11111111111111111111111111111111111",
                },
            },
            {"name": "nonTransferable", "state": {}},
            {"name": "defaultAccountState", "state": {"accountState": "frozen"}},
            {"name": "pausableConfig", "state": {"paused": True, "authority": "PauseAuth111111111111111111111111111111111"}},
        ],
        "info": {},
    }
    return raw


# ---- Day 1 Tests: Mint validation, Scanner, Token-2022, Cache, MCP, Dedup ----

def test_mint_validation():
    assert scanner.is_valid_mint(VALID_SOL_MINT) is True
    assert scanner.is_valid_mint(VALID_USDC_MINT) is True
    assert scanner.is_valid_mint(VALID_PUMP_MINT_1) is True
    assert scanner.is_valid_mint("") is False
    assert scanner.is_valid_mint("not-a-mint") is False
    assert scanner.is_valid_mint("0x1234567890abcdef1234567890abcdef12345678") is False
    assert scanner.is_valid_mint("O0Il" * 10) is False


def test_scanner_clean_spl_token():
    report = scanner.analyze_raw_data(_make_clean_raw())
    assert isinstance(report, TokenSafetyReport)
    assert report.risk_level == "LOW"
    assert report.risk_score <= 25
    assert report.authorities.token_program == "spl-token"
    assert report.authorities.mint_authority_revoked is True
    assert report.authorities.freeze_authority_revoked is True
    assert report.token_2022_traps == []
    assert report.liquidity_usd == 240000.0
    assert report.market_cap_usd == 1500000.0
    assert report.top_holders_pct == 20.0
    assert report.lp_locked_pct == 98.0


def test_scanner_token_2022_traps_high_risk():
    report = scanner.analyze_raw_data(_make_t22_trap_raw())
    assert report.risk_level == "HIGH"
    assert report.risk_score >= 85
    assert report.authorities.token_program == "spl-token-2022"
    trap_exts = {t.extension for t in report.token_2022_traps}
    assert {
        "permanentDelegate",
        "transferHook",
        "transferFeeConfig",
        "nonTransferable",
        "defaultAccountState",
        "pausableConfig",
    }.issubset(trap_exts)
    assert "HIGH RISK" in report.verdict


def test_scanner_major_stablecoin_downgrades_issuer_freeze():
    raw = _make_clean_raw(VALID_USDC_MINT)
    raw["rc"]["tokenMeta"] = {"name": "USD Coin", "symbol": "USDC"}
    raw["rc"]["freezeAuthority"] = "CircleFreezeAuth11111111111111111111111111"
    report = scanner.analyze_raw_data(raw)
    assert report.established is True
    assert report.risk_level == "LOW"
    assert report.authorities.freeze_authority_revoked is False
    assert any(f.level == "INFO" and "major token" in f.message for f in report.flags)


def test_scanner_pumpfun_bonding_curve_flagged_high():
    raw = _make_clean_raw(VALID_PUMP_MINT_1)
    raw["pairs"][0]["dexId"] = "pumpfun"
    raw["pairs"][0]["pairCreatedAt"] = int((time.time() - 300) * 1000)
    report = scanner.analyze_raw_data(raw)
    assert report.risk_level == "HIGH"
    assert any("bonding curve" in f.message.lower() for f in report.flags)


def test_scanner_unknown_when_no_data():
    report = scanner.analyze_raw_data({"mint": VALID_MEME_MINT, "errors": ["RugCheck: 404"], "sources": []})
    assert report.risk_level == "UNKNOWN"
    assert report.risk_score == 50


def test_scanner_ttl_cache():
    scanner.clear_cache()
    with patch.object(scanner, "fetch_raw_token_data", return_value=_make_clean_raw(VALID_MEME_MINT)) as mock_fetch:
        r1 = scanner.scan_token(VALID_MEME_MINT, record_to_memory=False)
        r2 = scanner.scan_token(VALID_MEME_MINT, record_to_memory=False)
        assert r1.cached is False
        assert r2.cached is True
        assert mock_fetch.call_count == 1


def test_fastapi_endpoints_authenticated(tmp_path, monkeypatch):
    keys_file = str(tmp_path / "api_keys.json")
    issued_dir = str(tmp_path / "issued_keys")
    monkeypatch.setenv("RUGSCAN_API_KEYS_FILE", keys_file)
    monkeypatch.setenv("RUGSCAN_ISSUED_KEYS_DIR", issued_dir)

    meta, key_path = auth.create_api_key(label="test-partner", tier="partner", keys_file=keys_file, issued_dir=issued_dir)
    raw_key = open(key_path, "r", encoding="utf-8").read().strip()
    headers = {"X-API-Key": raw_key}

    client = TestClient(api_app.app)

    # /health (public)
    with patch.object(api_app.memory_bridge, "get_memory_stats", return_value={"available": True, "total": 42}):
        res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert isinstance(body["helius_configured"], bool)
    assert body["shared_memory"]["total"] == 42

    # /v1/scan/{mint} invalid mint -> 400
    res_bad = client.get("/v1/scan/not-a-valid-mint", headers=headers)
    assert res_bad.status_code == 400

    # /v1/scan/{mint} valid mint -> 200 + X-RateLimit headers
    scanner.clear_cache()
    with patch.object(scanner, "fetch_raw_token_data", return_value=_make_t22_trap_raw(VALID_MEME_MINT)):
        res_ok = client.get(f"/v1/scan/{VALID_MEME_MINT}", headers=headers)
    assert res_ok.status_code == 200
    assert res_ok.headers["X-RateLimit-Limit"] == "60"
    assert int(res_ok.headers["X-RateLimit-Remaining"]) < 60
    assert "X-RateLimit-Reset" in res_ok.headers
    scan_json = res_ok.json()
    assert scan_json["mint"] == VALID_MEME_MINT
    assert scan_json["risk_level"] == "HIGH"
    assert len(scan_json["token_2022_traps"]) >= 5

    # /v1/pumpfun/recent
    fake_feed = pumpfun_feed.PumpFunFeedResponse(count=0, refreshed=False, newly_scanned=0, items=[])
    with patch.object(pumpfun_feed, "get_recent_pumpfun_items", return_value=fake_feed):
        res_pf = client.get("/v1/pumpfun/recent?limit=3&refresh=false", headers=headers)
    assert res_pf.status_code == 200
    assert res_pf.json()["refreshed"] is False

    # /v1/memory/search
    fake_mem = {
        "query": "transfer hook",
        "collection": "rugscan_scans",
        "latency_ms": 12.3,
        "count": 1,
        "hits": [
            {
                "collection": "rugscan_scans",
                "id": "abc:2026-12-21",
                "distance": 0.12,
                "similarity": 0.88,
                "text": "RugScan API scan: $TRAP",
                "meta": {"ca": VALID_MEME_MINT},
            }
        ],
    }
    with patch.object(api_app.memory_bridge, "search_memory", return_value=fake_mem):
        res_mem = client.get("/v1/memory/search?q=transfer+hook&limit=3", headers=headers)
    assert res_mem.status_code == 200
    assert res_mem.json()["count"] == 1


def test_mcp_server_tools_and_execution():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "scan_solana_token",
        "get_recent_pumpfun_scans",
        "search_rugscan_memory",
    }

    scanner.clear_cache()
    with patch.object(scanner, "fetch_raw_token_data", return_value=_make_clean_raw(VALID_MEME_MINT)):
        result = asyncio.run(mcp_server.mcp.call_tool("scan_solana_token", {"mint": VALID_MEME_MINT}))
    assert VALID_MEME_MINT in str(result)
    assert "LOW" in str(result)

    fake_feed = pumpfun_feed.PumpFunFeedResponse(count=0, refreshed=False, newly_scanned=0, items=[])
    with patch.object(pumpfun_feed, "get_recent_pumpfun_items", return_value=fake_feed):
        pf_res = asyncio.run(mcp_server.mcp.call_tool("get_recent_pumpfun_scans", {"limit": 3, "refresh": False}))
    assert "newly_scanned" in str(pf_res)

    fake_mem = {"query": "bonk", "collection": "rugscan_scans", "latency_ms": 5.0, "count": 0, "hits": []}
    with patch.object(mcp_server.memory_bridge, "search_memory", return_value=fake_mem):
        mem_res = asyncio.run(mcp_server.mcp.call_tool("search_rugscan_memory", {"query": "bonk", "limit": 3}))
    assert "rugscan_scans" in str(mem_res)


def test_pumpfun_deduplication(tmp_path):
    state_file = str(tmp_path / "pumpfun_seen.json")

    def fake_discover_batch1(_n: int) -> list[dict[str, Any]]:
        return [
            {"mint": VALID_PUMP_MINT_1, "discovery_source": "test", "tx_type": "CREATE"},
            {"mint": VALID_PUMP_MINT_2, "discovery_source": "test", "tx_type": "SWAP"},
        ]

    def fake_discover_batch2(_n: int) -> list[dict[str, Any]]:
        return [
            {"mint": VALID_PUMP_MINT_1, "discovery_source": "test", "tx_type": "CREATE"},
            {"mint": VALID_PUMP_MINT_2, "discovery_source": "test", "tx_type": "SWAP"},
            {"mint": VALID_PUMP_MINT_3, "discovery_source": "test", "tx_type": "CREATE"},
        ]

    scanned_mints: list[str] = []

    def fake_scan(mint: str, **_kwargs: Any) -> TokenSafetyReport:
        scanned_mints.append(mint)
        return scanner.analyze_raw_data(_make_clean_raw(mint))

    r1 = pumpfun_feed.refresh_pumpfun_feed(
        limit=5, state_path=state_file, discover_fn=fake_discover_batch1, scan_fn=fake_scan, record_to_memory=False
    )
    assert r1.newly_scanned == 2
    assert r1.count == 2
    assert scanned_mints == [VALID_PUMP_MINT_1, VALID_PUMP_MINT_2]

    r2 = pumpfun_feed.refresh_pumpfun_feed(
        limit=5, state_path=state_file, discover_fn=fake_discover_batch1, scan_fn=fake_scan, record_to_memory=False
    )
    assert r2.newly_scanned == 0
    assert r2.count == 2

    r3 = pumpfun_feed.refresh_pumpfun_feed(
        limit=5, state_path=state_file, discover_fn=fake_discover_batch2, scan_fn=fake_scan, record_to_memory=False
    )
    assert r3.newly_scanned == 1
    assert r3.count == 3
    assert scanned_mints == [VALID_PUMP_MINT_1, VALID_PUMP_MINT_2, VALID_PUMP_MINT_3]


# ---- Day 2 Tests: Public routes, API-key auth, revocation, env-var auth, 429 rate limits, worker ----

def test_public_routes_require_no_key():
    client = TestClient(api_app.app)
    with patch.object(api_app.memory_bridge, "get_memory_stats", return_value={"available": True}):
        assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    oas = client.get("/openapi.json")
    assert oas.status_code == 200
    # Verify Swagger security scheme is registered
    sec_schemes = oas.json().get("components", {}).get("securitySchemes", {})
    assert "X-API-Key" in sec_schemes


def test_v1_auth_missing_bad_revoked_and_bearer(tmp_path, monkeypatch):
    keys_file = str(tmp_path / "api_keys.json")
    issued_dir = str(tmp_path / "issued_keys")
    monkeypatch.setenv("RUGSCAN_API_KEYS_FILE", keys_file)
    monkeypatch.setenv("RUGSCAN_ISSUED_KEYS_DIR", issued_dir)

    meta, key_path = auth.create_api_key(label="velvet", tier="partner", keys_file=keys_file, issued_dir=issued_dir)
    raw_key = open(key_path, "r", encoding="utf-8").read().strip()

    # Check chmod 0600 on keys file and issued key file
    assert (os.stat(keys_file).st_mode & 0o777) == 0o600
    assert (os.stat(key_path).st_mode & 0o777) == 0o600

    client = TestClient(api_app.app)

    # Missing key -> 401
    assert client.get(f"/v1/scan/{VALID_MEME_MINT}").status_code == 401
    assert client.get("/v1/pumpfun/recent").status_code == 401
    assert client.get("/v1/memory/search?q=test").status_code == 401

    # Bad key -> 401
    assert client.get(f"/v1/scan/{VALID_MEME_MINT}", headers={"X-API-Key": "rgs_fake_invalid"}).status_code == 401

    # Valid key via Authorization: Bearer -> 200 + rate limit headers
    scanner.clear_cache()
    with patch.object(scanner, "fetch_raw_token_data", return_value=_make_clean_raw(VALID_MEME_MINT)):
        r_bearer = client.get(f"/v1/scan/{VALID_MEME_MINT}", headers={"Authorization": f"Bearer {raw_key}"})
    assert r_bearer.status_code == 200
    assert r_bearer.headers["X-RateLimit-Limit"] == "60"

    # Revoke key -> 401
    assert auth.revoke_api_key(meta["id"], keys_file=keys_file) is True
    assert client.get(f"/v1/scan/{VALID_MEME_MINT}", headers={"X-API-Key": raw_key}).status_code == 401


def test_env_var_api_key_auth_stateless(tmp_path, monkeypatch):
    monkeypatch.setenv("RUGSCAN_API_KEYS_FILE", str(tmp_path / "nonexistent.json"))
    monkeypatch.setenv("RUGSCAN_API_KEYS", "render-partner:free:rgs_env_test_secret_12345")

    client = TestClient(api_app.app)
    scanner.clear_cache()
    with patch.object(scanner, "fetch_raw_token_data", return_value=_make_clean_raw(VALID_MEME_MINT)):
        res = client.get(
            f"/v1/scan/{VALID_MEME_MINT}",
            headers={"X-API-Key": "rgs_env_test_secret_12345"},
        )
    assert res.status_code == 200
    assert res.headers["X-RateLimit-Limit"] == "10"  # free tier per_minute=10
    assert res.headers["X-RateLimit-Remaining"] == "9"


def test_rate_limit_429_and_retry_after(tmp_path, monkeypatch):
    monkeypatch.setenv("RUGSCAN_API_KEYS_FILE", str(tmp_path / "nonexistent.json"))
    monkeypatch.setenv("RUGSCAN_API_KEYS", "burst-free:free:rgs_free_burst_key_999")

    client = TestClient(api_app.app)
    headers = {"X-API-Key": "rgs_free_burst_key_999"}
    fake_feed = pumpfun_feed.PumpFunFeedResponse(count=0, refreshed=False, newly_scanned=0, items=[])

    with patch.object(pumpfun_feed, "get_recent_pumpfun_items", return_value=fake_feed):
        for i in range(10):
            r = client.get("/v1/pumpfun/recent", headers=headers)
            assert r.status_code == 200
            assert r.headers["X-RateLimit-Remaining"] == str(9 - i)

        # 11th request within 60s -> 429 with Retry-After
        r_429 = client.get("/v1/pumpfun/recent", headers=headers)
        assert r_429.status_code == 429
        assert "Retry-After" in r_429.headers
        assert int(r_429.headers["Retry-After"]) >= 1
        assert r_429.headers["X-RateLimit-Remaining"] == "0"


def test_pumpfun_worker_logs_high_risk_catches(tmp_path):
    catches_file = str(tmp_path / "pumpfun_catches.jsonl")
    high_report = scanner.analyze_raw_data(_make_t22_trap_raw(VALID_PUMP_MINT_1))
    fake_res = pumpfun_feed.PumpFunFeedResponse(
        count=1,
        refreshed=True,
        newly_scanned=1,
        items=[
            pumpfun_feed.PumpFunLaunchItem(
                mint=VALID_PUMP_MINT_1,
                discovered_at_utc="2026-12-21T14:00:00+00:00",
                discovery_source="test",
                report=high_report,
            )
        ],
    )
    with patch.object(pumpfun_feed, "refresh_pumpfun_feed", return_value=fake_res):
        stats = pumpfun_worker.run_cycle(limit=3, catches_path=catches_file)
    assert stats == {"newly_scanned": 1, "high_risk_logged": 1}
    lines = open(catches_file, "r", encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["mint"] == VALID_PUMP_MINT_1
    assert row["risk_level"] == "HIGH"


# ---- Vercel / read-only serverless filesystem compatibility ----

def _fake_discover_one(_n: int) -> list[dict[str, Any]]:
    return [{"mint": VALID_PUMP_MINT_1, "discovery_source": "test", "tx_type": "CREATE"}]


def _fake_scan_clean(mint: str, **_kwargs: Any) -> TokenSafetyReport:
    return scanner.analyze_raw_data(_make_clean_raw(mint))


def test_pumpfun_state_path_resolution(monkeypatch, tmp_path):
    monkeypatch.delenv("RUGSCAN_PUMPFUN_STATE_FILE", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    # Explicit non-default path always wins
    explicit = str(tmp_path / "explicit.json")
    assert pumpfun_feed.resolve_state_path(explicit) == explicit
    # Env override wins over defaults
    override = str(tmp_path / "override.json")
    monkeypatch.setenv("RUGSCAN_PUMPFUN_STATE_FILE", override)
    assert pumpfun_feed.resolve_state_path() == override
    monkeypatch.delenv("RUGSCAN_PUMPFUN_STATE_FILE", raising=False)
    # On Vercel, default goes to /tmp
    monkeypatch.setenv("VERCEL", "1")
    assert pumpfun_feed.resolve_state_path() == pumpfun_feed.TMP_STATE_PATH
    monkeypatch.delenv("VERCEL", raising=False)
    # Writable local default stays data/pumpfun_seen.json
    writable_default = str(tmp_path / "data" / "pumpfun_seen.json")
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(pumpfun_feed, "DEFAULT_STATE_PATH", writable_default)
    assert pumpfun_feed.resolve_state_path(writable_default) == writable_default


def test_pumpfun_feed_handles_readonly_state_path(monkeypatch, tmp_path):
    monkeypatch.delenv("RUGSCAN_PUMPFUN_STATE_FILE", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    pumpfun_feed._memory_states.clear()
    pumpfun_feed._state_redirects.clear()

    ro_dir = tmp_path / "readonly_data"
    ro_dir.mkdir()
    state_file = str(ro_dir / "pumpfun_seen.json")
    tmp_fallback = str(tmp_path / "tmp_fallback.json")
    monkeypatch.setattr(pumpfun_feed, "TMP_STATE_PATH", tmp_fallback)
    ro_dir.chmod(0o555)
    try:
        if os.access(str(ro_dir), os.W_OK):
            pytest.skip("read-only directory not enforced for this user")

        # Default path unwritable -> resolves to /tmp fallback
        monkeypatch.setattr(pumpfun_feed, "DEFAULT_STATE_PATH", state_file)
        assert pumpfun_feed.resolve_state_path() == tmp_fallback

        # Explicit unwritable path must not raise; state falls back to /tmp
        r1 = pumpfun_feed.refresh_pumpfun_feed(
            limit=5, state_path=state_file, discover_fn=_fake_discover_one,
            scan_fn=_fake_scan_clean, record_to_memory=False,
        )
        assert r1.refreshed is True
        assert r1.newly_scanned == 1
        assert os.path.isfile(tmp_fallback)
        assert not os.path.exists(state_file)

        # Dedup still works on the next refresh via the fallback file
        r2 = pumpfun_feed.refresh_pumpfun_feed(
            limit=5, state_path=state_file, discover_fn=_fake_discover_one,
            scan_fn=_fake_scan_clean, record_to_memory=False,
        )
        assert r2.newly_scanned == 0
        assert r2.count == 1

        cached = pumpfun_feed.get_recent_pumpfun_items(limit=5, refresh=False, state_path=state_file)
        assert cached.count == 1

        # Even if /tmp is unwritable too, never raise; in-memory fallback keeps dedup working
        pumpfun_feed._memory_states.clear()
        pumpfun_feed._state_redirects.clear()
        os.remove(tmp_fallback)
        monkeypatch.setattr(pumpfun_feed, "TMP_STATE_PATH", str(ro_dir / "also_readonly.json"))
        r3 = pumpfun_feed.refresh_pumpfun_feed(
            limit=5, state_path=state_file, discover_fn=_fake_discover_one,
            scan_fn=_fake_scan_clean, record_to_memory=False,
        )
        assert r3.newly_scanned == 1
        r4 = pumpfun_feed.refresh_pumpfun_feed(
            limit=5, state_path=state_file, discover_fn=_fake_discover_one,
            scan_fn=_fake_scan_clean, record_to_memory=False,
        )
        assert r4.newly_scanned == 0
        assert r4.count == 1
        assert pumpfun_feed._save_state({"seen_mints": [], "recent_items": []}, state_file) is False
    finally:
        ro_dir.chmod(0o755)
        pumpfun_feed._memory_states.clear()
        pumpfun_feed._state_redirects.clear()


def test_pumpfun_recent_refresh_endpoint_on_vercel_readonly(monkeypatch, tmp_path):
    monkeypatch.setenv("RUGSCAN_API_KEYS_FILE", str(tmp_path / "nonexistent.json"))
    monkeypatch.setenv("RUGSCAN_API_KEYS", "vercel-test:partner:rgs_vercel_test_key_000")
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.delenv("RUGSCAN_PUMPFUN_STATE_FILE", raising=False)
    tmp_state = str(tmp_path / "vercel_tmp_state.json")
    monkeypatch.setattr(pumpfun_feed, "TMP_STATE_PATH", tmp_state)
    monkeypatch.setattr(pumpfun_feed, "discover_pumpfun_mints", _fake_discover_one)
    monkeypatch.setattr(pumpfun_feed.scanner, "scan_token", _fake_scan_clean)

    # Simulate the project directory being read-only by pointing data/ at an unwritable dir
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    ro_dir.chmod(0o555)
    monkeypatch.setattr(pumpfun_feed, "DEFAULT_STATE_PATH", str(ro_dir / "pumpfun_seen.json"))
    try:
        client = TestClient(api_app.app)
        res = client.get(
            "/v1/pumpfun/recent?limit=3&refresh=true",
            headers={"X-API-Key": "rgs_vercel_test_key_000"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["refreshed"] is True
        assert body["count"] == 1
        assert os.path.isfile(tmp_state)
    finally:
        ro_dir.chmod(0o755)
        pumpfun_feed._memory_states.clear()
        pumpfun_feed._state_redirects.clear()


# ---- Log redaction: Helius api-key must never appear in log output ----

def _capture_logs():
    import io
    import logging
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    root = logging.getLogger()
    root.addHandler(handler)
    return buf, handler, root


def test_api_key_redacted_in_logs():
    import logging
    import httpx

    fake = "TESTONLY_fake_key_abc123"
    scanner.configure_safe_logging()
    buf, handler, root = _capture_logs()
    prev_root = root.level
    httpx_logger = logging.getLogger("httpx")
    prev_httpx = httpx_logger.level
    root.setLevel(logging.DEBUG)
    httpx_logger.setLevel(logging.INFO)  # force the request-URL log line on
    try:
        httpx_logger.info(
            'HTTP Request: %s %s "%s %d %s"',
            "POST", httpx.URL(f"https://mainnet.helius-rpc.com/?api-key={fake}"), "HTTP/1.1", 200, "OK",
        )
        logging.getLogger("rugscan.test").warning("upstream failed: https://api.helius.xyz/v0/transactions?api-key=%s&x=1", fake)
        logging.getLogger("rugscan.test").error("GET https://x/?API-KEY=" + fake)
        try:
            raise RuntimeError(f"boom https://mainnet.helius-rpc.com/?api-key={fake}")
        except RuntimeError:
            logging.getLogger("rugscan.test").exception("rpc error")
    finally:
        root.removeHandler(handler)
        root.setLevel(prev_root)
        httpx_logger.setLevel(prev_httpx)
    out = buf.getvalue()
    assert fake not in out
    assert "api-key=[REDACTED]" in out
    assert "API-KEY=[REDACTED]" in out
    assert "Logging error" not in out


def test_httpx_loggers_silenced_to_warning():
    import logging
    scanner.configure_safe_logging()
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING


def test_redact_api_keys_helper():
    assert scanner.redact_api_keys("https://a/?api-key=SECRET&b=2") == "https://a/?api-key=[REDACTED]&b=2"
    assert scanner.redact_api_keys("no key here") == "no key here"


# ---- Market cap: ignore mispriced token/token pairs; decimals-aware supply fallback ----

BONK_MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"
PUMP_MINT = "pumpCmXqMfrsAkQ5r49WcJnRayYRqmXz6ae8H7H9Dfn"


def _pair(base, quote, price, mcap, liq, fdv=None):
    return {
        "chainId": "solana",
        "baseToken": {"address": base, "symbol": "B"},
        "quoteToken": {"address": quote, "symbol": "Q"},
        "priceUsd": str(price),
        "marketCap": mcap,
        "fdv": fdv if fdv is not None else mcap,
        "liquidity": {"usd": liq},
    }


def test_market_cap_ignores_mispriced_top_liquidity_pair():
    raw = _make_clean_raw(BONK_MINT)
    raw["pairs"] = [
        # Most-liquid pair is BONK/PUMP, which DexScreener misprices ~4,950x
        _pair(BONK_MINT, PUMP_MINT, 0.009396, 826_875_816_182, 12_661_781),
        _pair(BONK_MINT, scanner.SOL_MINT, 0.000001895, 166_790_345, 201_095),
        _pair(BONK_MINT, scanner.USDC_MINT, 0.000001908, 167_951_766, 140_728),
        _pair(BONK_MINT, scanner.SOL_MINT, 0.000001896, 166_894_347, 78_652),
    ]
    report = scanner.analyze_raw_data(raw)
    assert report.market_cap_usd is not None
    assert 1.5e8 < report.market_cap_usd < 1.8e8
    assert report.price_usd is not None and report.price_usd < 0.00001
    # Liquidity still sums across all pairs
    assert report.liquidity_usd == round(12_661_781 + 201_095 + 140_728 + 78_652, 2)


def test_market_cap_median_drops_outliers_without_reliable_quotes():
    other_a = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
    other_b = "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL"
    pairs = [
        _pair(VALID_MEME_MINT, other_a, 0.02, 2_000_000, 900_000),
        _pair(VALID_MEME_MINT, other_b, 0.021, 2_100_000, 50_000),
        _pair(VALID_MEME_MINT, other_a, 90.0, 9_000_000_000, 10_000),
    ]
    price, mcap = scanner.resolve_price_and_market_cap(pairs, None, VALID_MEME_MINT)
    assert mcap == 2_000_000 or mcap == 2_050_000
    assert price is not None and price < 1


def test_market_cap_supply_decimals_fallback_bonk_like():
    # BONK-like: 5 decimals, raw supply ~8.799e18, price ~$0.0000019 -> ~ $167M (not ~1e13)
    rc = {
        "price": 0.0000019,
        "token": {"supply": 8_799_424_770_241_471_741, "decimals": 5},
        "totalMarketLiquidity": 1000,
    }
    mc = scanner.supply_based_market_cap(rc)
    assert mc is not None and 1.6e8 < mc < 1.75e8

    raw = _make_clean_raw(BONK_MINT)
    raw["pairs"] = []
    raw["rc"].update(rc)
    report = scanner.analyze_raw_data(raw)
    assert report.market_cap_usd is not None and 1.6e8 < report.market_cap_usd < 1.75e8


def test_market_cap_normal_single_pair_unchanged():
    report = scanner.analyze_raw_data(_make_clean_raw())
    assert report.market_cap_usd == 1500000.0
