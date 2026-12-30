import copy
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scanner
from models import TokenSafetyReport
from test_api_and_feed import _make_clean_raw

SOLC = "9Dhqtqn6CbMobNBcEZVDD6MUNJjsxdx4RNrtKWAUSoLC"
PENGU = "2zMMhcVQEXDtdE6vsFS7S7D5oUodfJHE8vd1gnBouauv"
BONK = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"
HAMOR = "Fshc4ZRS5mFPEMULDqL24vkyNPZBVNknvydjVSWyVXSF"


@pytest.fixture(autouse=True)
def offline_jupiter(monkeypatch):
    monkeypatch.setattr(scanner, "_in_jup_verified", lambda mint: mint == PENGU)
    monkeypatch.setattr(
        scanner, "_jup_info",
        lambda mint: (4_230_000, 100_000, 720) if mint == PENGU else None,
    )


def raw(mint, symbol, age_days=9, liquidity=172_000):
    d = _make_clean_raw(mint)
    d["rc"]["tokenMeta"] = {"name": symbol, "symbol": symbol}
    d["rc"]["markets"][0]["lp"]["lpLockedPct"] = 100
    d["pairs"][0]["baseToken"].update(name=symbol, symbol=symbol)
    d["pairs"][0]["pairCreatedAt"] = int((time.time() - age_days * 86400) * 1000)
    d["pairs"][0]["liquidity"] = {"usd": liquidity}
    return d


def add_concentrated(d, usd):
    d["rc"]["markets"].append({"lp": {"quoteUSD": usd / 2, "baseUSD": usd / 2}})


def test_solc_insiders_return_medium_and_disclose_unverified_liquidity():
    d = raw(SOLC, "SOLC")
    d["rc"]["graphInsidersDetected"] = 1496
    add_concentrated(d, 68_650)
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "MEDIUM"
    assert r.verdict.startswith("MEDIUM RISK — 1496 insider-linked wallets detected")
    assert r.lp_locked_pct == 100
    assert r.lp_unverified_liquidity_usd == 68_650
    assert r.lp_lock_note == (
        "LP locked percentage covers LP-token pools only. "
        "Additional $68.65K in concentrated pools: lock not verified"
    )


def test_pengu_creator_holding_returns_medium():
    d = raw(PENGU, "PENGU", age_days=720, liquidity=4_230_000)
    d["rc"].update(creator="CreatorWallet", creatorBalance=64, token={"supply": 1000})
    r = scanner.analyze_raw_data(d)
    assert r.established
    assert r.risk_level == "MEDIUM"
    assert r.verdict == "MEDIUM RISK — Creator wallet holds 6.4% of supply"


def test_bonk_without_warnings_remains_low():
    d = raw(BONK, "BONK", age_days=1450, liquidity=628_000)
    d["rc"]["graphInsidersDetected"] = 100
    d["rc"]["risks"] = [{"name": "Mutable metadata", "level": "warn"}]
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "LOW"
    assert r.verdict == "LOW RISK — no listed red flags detected"
    assert r.lp_unverified_liquidity_usd is None
    assert r.lp_lock_note is None

    add_concentrated(d, 68_650)
    with_note = scanner.analyze_raw_data(d)
    assert with_note.risk_level == "LOW"
    assert with_note.lp_unverified_liquidity_usd == 68_650
    assert "lock not verified" in with_note.lp_lock_note


def test_hamor_low_liquidity_leads_verdict_and_preserves_flags():
    d = raw(HAMOR, "HAMOR", age_days=12, liquidity=363.67)
    d["rc"].update(creator="CreatorWallet", creatorBalance=290, token={"supply": 1000})
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "HIGH"
    assert r.verdict == (
        "HIGH RISK — Liquidity is only $363.67 - effectively untradeable; "
        "Creator wallet still holds 29% of supply"
    )
    assert [f.message for f in r.flags] == [
        "Creator wallet still holds 29% of supply",
        "Liquidity is only $363.67 - effectively untradeable",
    ]


def test_young_token_insiders_lead_before_other_reasons():
    d = raw(SOLC, "SOLC", age_days=1)
    d["rc"].update(creator="CreatorWallet", creatorBalance=300, token={"supply": 1000})
    d["rc"]["graphInsidersDetected"] = 245
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "HIGH"
    assert r.verdict.startswith("HIGH RISK — 245 insider-linked wallets detected;")


def test_low_guard_and_danger_mapping(monkeypatch):
    d = raw(SOLC, "SOLC")
    d["rc"]["risks"] = [{"name": "Copycat token", "level": "warn"}]
    monkeypatch.setattr(scanner, "compute_risk_score", lambda *args, **kwargs: (12, "LOW"))
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "MEDIUM"
    assert r.verdict == "MEDIUM RISK — RugCheck: Copycat token"


def test_mint_authority_remains_high():
    d = raw(SOLC, "SOLC")
    d["rc"]["mintAuthority"] = "DEV"
    r = scanner.analyze_raw_data(d)
    assert r.risk_level == "HIGH"
    assert r.verdict.startswith("HIGH RISK — Mint authority still active")


def test_existing_response_fields_and_old_reports_remain_compatible():
    r = scanner.analyze_raw_data(raw(BONK, "BONK", age_days=1450))
    payload = r.model_dump()
    existing = {
        "mint", "symbol", "name", "risk_score", "risk_level", "verdict", "flags",
        "token_2022_traps", "authorities", "liquidity_usd", "market_cap_usd",
        "top_holders_pct", "top_holder_pct", "lp_locked_pct", "price_usd",
        "pair_age_seconds", "established", "scanned_at_utc", "sources", "cached",
        "liquidity_scope", "pool_count", "main_pair_address", "main_dex",
        "main_pair_liquidity_usd", "volume_24h_usd", "main_pair_volume_24h_usd",
        "excluded_holder_accounts", "disclaimer",
    }
    assert set(payload) == existing | {"lp_unverified_liquidity_usd", "lp_lock_note"}
    old = copy.deepcopy(payload)
    del old["lp_unverified_liquidity_usd"]
    del old["lp_lock_note"]
    restored = TokenSafetyReport.model_validate(old)
    assert restored.lp_lock_note is None
