from __future__ import annotations

import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scanner
from test_api_and_feed import VALID_MEME_MINT, _make_clean_raw

CREATOR = "CreatorWallet"
DAMM = "DammVaultAuthority"


def _pair(liq, vol, price, mcap, dex="raydium", base=VALID_MEME_MINT, quote=scanner.SOL_MINT, chain="solana"):
    return {
        "chainId": chain,
        "dexId": dex,
        "pairAddress": dex + str(liq) + str(vol),
        "baseToken": {"address": base, "name": "T", "symbol": "T"},
        "quoteToken": {"address": quote, "symbol": "Q"},
        "liquidity": None if liq is None else {"usd": liq},
        "volume": {"h24": vol},
        "priceUsd": str(price),
        "marketCap": mcap,
    }


def test_dead_pool_does_not_set_price():
    raw = _make_clean_raw()
    dead = _pair(0.31, 76, 0.0000000002197, None, dex="meteora")
    curve = _pair(None, 8527, 0.00005056, 50569.47, dex="meteoradbc")
    raw["pairs"] = [dead, curve]
    r = scanner.analyze_raw_data(raw)
    assert r.price_usd == 0.00005056
    assert r.market_cap_usd == 50569.47
    assert r.main_dex == "meteoradbc"
    assert r.liquidity_usd == 0.31
    assert r.volume_24h_usd == 8603
    assert scanner.resolve_price_and_market_cap([dead, curve], None, VALID_MEME_MINT) == (0.00005056, 50569.47)


def test_dust_sol_pool_does_not_override_main_pool():
    raw = _make_clean_raw()
    raw["pairs"] = [
        _pair(5, 0.48, 0.00003179, 30554, dex="meteora"),
        _pair(5702, 17103, 0.000007016, 6742, dex="pumpswap", quote="WBTC"),
    ]
    r = scanner.analyze_raw_data(raw)
    assert r.price_usd == 0.000007016
    assert r.market_cap_usd == 6742
    assert r.main_dex == "pumpswap"


def test_only_solana_base_pairs_are_counted():
    raw = _make_clean_raw()
    pairs = [
        _pair(9_000_000, 9_000_000, 99, 99, base="OTHER", quote=VALID_MEME_MINT),
        _pair(8_000_000, 8_000_000, 88, 88, chain="ethereum"),
        _pair(40_000, 1000, 1.0, 1000),
        _pair(100_000, 2000, 1.0, 1000, dex="orca"),
    ]
    raw["pairs"] = pairs
    r = scanner.analyze_raw_data(raw)
    assert r.main_dex == "orca"
    assert r.liquidity_usd == 140_000
    assert r.pool_count == 2
    assert r.liquidity_scope == "all_base_pools"
    assert r.volume_24h_usd == 3000
    assert r.price_usd == 1.0

    def get(url, *a, **k):
        return {"pairs": pairs} if url.startswith("https://api.dexscreener.com") else raw["rc"]

    with patch.object(scanner, "_http_get_json", side_effect=get), \
         patch.object(scanner, "fetch_token_program_info", return_value=raw["t22"]), \
         patch.object(scanner, "classify_holder_owners", return_value=({}, {})):
        fetched = scanner.fetch_raw_token_data(VALID_MEME_MINT)
    assert [p["dexId"] for p in fetched["pairs"]] == ["orca", "raydium"]


def test_creator_counted_and_pools_curves_burns_programs_excluded():
    raw = _make_clean_raw()
    raw["rc"]["creator"] = CREATOR
    raw["rc"]["markets"] = [{
        "pubkey": "POOL",
        "liquidityA": "VAULT_A",
        "liquidityB": "VAULT_B",
        "liquidityAAccount": {"owner": DAMM},
        "lp": {"lpLockedPct": 100, "quoteUSD": 50000, "baseUSD": 50000},
    }]
    raw["rc"]["knownAccounts"] = {
        CREATOR: {"name": "Creator", "type": "CREATOR"},
        "CURVE": {"name": "Pump Fun", "type": "AMM"},
    }
    raw["rc"]["topHolders"] = [
        {"address": "A1", "owner": DAMM, "pct": 60.0},
        {"address": "A2", "owner": CREATOR, "pct": 9.7},
        {"address": "A3", "owner": "CURVE", "pct": 9.0},
        {"address": "A4", "owner": "1nc1nerator11111111111111111111111111111111", "pct": 8.0},
        {"address": "A5", "owner": "SOME_PROGRAM_PDA", "pct": 7.0},
        {"address": "A6", "owner": "WALLET", "pct": 2.0},
    ]
    raw["owner_kinds"] = {DAMM: "wallet", CREATOR: "wallet", "SOME_PROGRAM_PDA": "program", "WALLET": "wallet"}
    r = scanner.analyze_raw_data(raw)
    assert r.top_holder_pct == 9.7
    assert r.top_holders_pct == 11.7
    assert r.excluded_holder_accounts == 4


def test_fetch_classifies_fallback_holders():
    raw = _make_clean_raw()

    def multi(addresses, encoding):
        if encoding == "jsonParsed":
            return [
                {"data": {"parsed": {"info": {"owner": "POOL_PDA"}}}},
                {"data": {"parsed": {"info": {"owner": "WALLET"}}}},
            ]
        return [
            {"owner": "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P", "executable": False},
            {"owner": "11111111111111111111111111111111", "executable": False},
        ]

    def get(url, *a, **k):
        return {"pairs": raw["pairs"]} if url.startswith("https://api.dexscreener.com") else None

    hel = {
        "mintAuthority": None,
        "freezeAuthority": None,
        "topHolders": [{"address": "T1", "pct": 80.0}, {"address": "T2", "pct": 5.0}],
    }
    with patch.object(scanner, "_http_get_json", side_effect=get), \
         patch.object(scanner, "fetch_token_program_info", return_value=raw["t22"]), \
         patch.object(scanner, "fetch_helius_basic", return_value=hel), \
         patch.object(scanner, "_multi_accounts", side_effect=multi):
        fetched = scanner.fetch_raw_token_data(VALID_MEME_MINT)
    r = scanner.analyze_raw_data(fetched)
    assert r.top_holder_pct == 5.0
    assert r.excluded_holder_accounts == 1
