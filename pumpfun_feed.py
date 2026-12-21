"""Live pump.fun Solana launch feed (read-only).

Discovers fresh pump.fun token mints via:
1. Helius RPC getSignaturesForAddress on official pump.fun program
   (6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P) + Helius Enhanced Transactions API
2. Public DexScreener token-profiles fallback (Solana pump.fun mints) if Helius is unavailable

Deduplicates against /workspace/rugscan-api/data/pumpfun_seen.json, auto-scans up to N
new mints via scanner.scan_token(), and writes each scan through to /workspace/shared-memory/.

CLI usage:
    python -m pumpfun_feed --limit 5
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import threading
from typing import Any, Callable, Optional

import httpx

import memory_bridge
import scanner
from models import PumpFunFeedResponse, PumpFunLaunchItem, TokenSafetyReport

PUMPFUN_PROGRAM = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
HELIUS_RPC_URL = "https://mainnet.helius-rpc.com/"
HELIUS_ENHANCED_TX_URL = "https://api.helius.xyz/v0/transactions"
DEXSCREENER_PROFILES_URL = "https://api.dexscreener.com/token-profiles/latest/v1"
UA = {"User-Agent": "rugscan-api/1.0"}

IGNORED_MINTS = {
    "So11111111111111111111111111111111111111112",
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
}

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STATE_PATH = os.path.join(HERE, "data", "pumpfun_seen.json")
TMP_STATE_PATH = os.path.join("/tmp", "rugscan_pumpfun_seen.json")
# Original default captured at import, so default function arguments stay recognizable
# even if DEFAULT_STATE_PATH is reassigned later.
_IMPORT_DEFAULT_STATE_PATH = DEFAULT_STATE_PATH
STATE_FILE_ENV = "RUGSCAN_PUMPFUN_STATE_FILE"
MAX_RECENT_ITEMS = 200
MAX_SEEN_MINTS = 5000

_state_lock = threading.Lock()

# In-process fallback used when no state file can be written (e.g. read-only serverless FS).
_memory_states: dict[str, dict[str, Any]] = {}
# Maps a requested state path -> the path it was actually persisted to (e.g. /tmp fallback).
_state_redirects: dict[str, str] = {}


def _empty_state() -> dict[str, Any]:
    return {"seen_mints": [], "recent_items": []}


def _dir_writable(directory: str) -> bool:
    """True if directory exists and is writable, or its nearest existing parent is writable."""
    try:
        d = os.path.abspath(directory or ".")
        while d and not os.path.exists(d):
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        return os.path.isdir(d) and os.access(d, os.W_OK)
    except Exception:
        return False


def resolve_state_path(state_path: Optional[str] = None) -> str:
    """Pick the pump.fun seen-state file.

    Priority: explicit state_path arg > RUGSCAN_PUMPFUN_STATE_FILE env var >
    /tmp on Vercel (VERCEL env set) or when the default data/ location isn't writable >
    the default data/pumpfun_seen.json.
    """
    if state_path and state_path not in (DEFAULT_STATE_PATH, _IMPORT_DEFAULT_STATE_PATH):
        return state_path
    env_path = os.environ.get(STATE_FILE_ENV, "").strip()
    if env_path:
        return env_path
    if os.environ.get("VERCEL"):
        return TMP_STATE_PATH
    if not _dir_writable(os.path.dirname(DEFAULT_STATE_PATH)):
        return TMP_STATE_PATH
    return DEFAULT_STATE_PATH


def _read_state_file(path: str) -> Optional[dict[str, Any]]:
    try:
        if path and os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                data.setdefault("seen_mints", [])
                data.setdefault("recent_items", [])
                return data
    except Exception:
        pass
    return None


def _load_state(state_path: Optional[str] = DEFAULT_STATE_PATH) -> dict[str, Any]:
    path = resolve_state_path(state_path)
    candidates = [path]
    redirected = _state_redirects.get(path)
    if redirected and redirected not in candidates:
        candidates.append(redirected)
    if path == TMP_STATE_PATH and DEFAULT_STATE_PATH not in candidates:
        # Seed from a bundled/previous data/ state if one is readable (read-only is fine).
        candidates.append(DEFAULT_STATE_PATH)
    for cand in candidates:
        data = _read_state_file(cand)
        if data is not None:
            return data
    mem = _memory_states.get(path)
    if mem is not None:
        return json.loads(json.dumps(mem))
    return _empty_state()


def _write_state_file(state: dict[str, Any], path: str) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, path)


def _save_state(state: dict[str, Any], state_path: Optional[str] = DEFAULT_STATE_PATH) -> bool:
    """Persist state. Never raises on a read-only / unwritable filesystem.

    Tries the resolved path, then /tmp, then keeps the state in memory only.
    Returns True if the state was written to disk.
    """
    if len(state.get("seen_mints", [])) > MAX_SEEN_MINTS:
        state["seen_mints"] = state["seen_mints"][-MAX_SEEN_MINTS:]
    if len(state.get("recent_items", [])) > MAX_RECENT_ITEMS:
        state["recent_items"] = state["recent_items"][:MAX_RECENT_ITEMS]

    path = resolve_state_path(state_path)
    targets = [path]
    redirected = _state_redirects.get(path)
    if redirected and redirected not in targets:
        targets.append(redirected)
    if TMP_STATE_PATH not in targets:
        targets.append(TMP_STATE_PATH)

    for target in targets:
        try:
            _write_state_file(state, target)
            if target != path:
                _state_redirects[path] = target
            _memory_states[path] = json.loads(json.dumps(state))
            return True
        except (OSError, ValueError):
            continue

    _memory_states[path] = json.loads(json.dumps(state))
    return False


def discover_via_helius(max_candidates: int = 30) -> list[dict[str, Any]]:
    """Discover fresh pump.fun mints directly from the pump.fun Solana program via Helius."""
    key = os.environ.get("HELIUS_API_KEY")
    if not key:
        return []

    candidates: list[dict[str, Any]] = []
    seen_local: set[str] = set()

    try:
        with httpx.Client(timeout=15.0, headers=UA) as client:
            r = client.post(
                HELIUS_RPC_URL,
                params={"api-key": key},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getSignaturesForAddress",
                    "params": [PUMPFUN_PROGRAM, {"limit": min(50, max(20, max_candidates * 2))}],
                },
            )
            if r.status_code != 200:
                return []
            sigs = [x["signature"] for x in (r.json().get("result") or []) if not x.get("err")]
            if not sigs:
                return []

            r2 = client.post(
                HELIUS_ENHANCED_TX_URL,
                params={"api-key": key},
                json={"transactions": sigs[:40]},
            )
            if r2.status_code != 200:
                return []
            txs = r2.json() or []

            def _priority(tx: dict[str, Any]) -> int:
                t = str(tx.get("type") or "").upper()
                if t in ("CREATE", "TOKEN_MINT", "INITIALIZE_MINT"):
                    return 0
                return 1

            txs_sorted = sorted(txs, key=_priority)
            for tx in txs_sorted:
                sig = tx.get("signature")
                tx_type = str(tx.get("type") or "UNKNOWN")
                ts = tx.get("timestamp")
                discovered_iso = (
                    datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat(timespec="seconds")
                    if isinstance(ts, (int, float)) and ts > 0
                    else datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
                )
                for tt in tx.get("tokenTransfers") or []:
                    m = tt.get("mint")
                    if not m or m in IGNORED_MINTS or m in seen_local:
                        continue
                    if not m.endswith("pump") or not scanner.is_valid_mint(m):
                        continue
                    seen_local.add(m)
                    candidates.append({
                        "mint": m,
                        "discovered_at_utc": discovered_iso,
                        "discovery_source": "helius_pumpfun_program",
                        "tx_signature": sig,
                        "tx_type": tx_type,
                    })
                    if len(candidates) >= max_candidates:
                        return candidates
    except Exception:
        return candidates

    return candidates


def discover_via_dexscreener(max_candidates: int = 20) -> list[dict[str, Any]]:
    """Fallback public discovery of recent Solana pump.fun mints via DexScreener profiles."""
    candidates: list[dict[str, Any]] = []
    seen_local: set[str] = set()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    try:
        with httpx.Client(timeout=12.0, headers=UA) as client:
            r = client.get(DEXSCREENER_PROFILES_URL)
            if r.status_code != 200:
                return []
            for item in r.json() or []:
                if item.get("chainId") != "solana":
                    continue
                m = item.get("tokenAddress") or ""
                if not m or m in IGNORED_MINTS or m in seen_local:
                    continue
                if not m.endswith("pump") or not scanner.is_valid_mint(m):
                    continue
                seen_local.add(m)
                candidates.append({
                    "mint": m,
                    "discovered_at_utc": now_iso,
                    "discovery_source": "dexscreener_solana_profiles",
                    "tx_signature": None,
                    "tx_type": "PROFILE",
                })
                if len(candidates) >= max_candidates:
                    break
    except Exception:
        pass
    return candidates


def discover_pumpfun_mints(max_candidates: int = 25) -> list[dict[str, Any]]:
    """Discover fresh pump.fun mints (Helius primary, DexScreener fallback)."""
    found = discover_via_helius(max_candidates=max_candidates)
    if len(found) < max_candidates:
        seen = {c["mint"] for c in found}
        for c in discover_via_dexscreener(max_candidates=max_candidates):
            if c["mint"] not in seen:
                found.append(c)
                seen.add(c["mint"])
                if len(found) >= max_candidates:
                    break
    return found


def refresh_pumpfun_feed(
    limit: int = 5,
    *,
    state_path: Optional[str] = DEFAULT_STATE_PATH,
    discover_fn: Optional[Callable[[int], list[dict[str, Any]]]] = None,
    scan_fn: Optional[Callable[..., TokenSafetyReport]] = None,
    record_to_memory: bool = True,
) -> PumpFunFeedResponse:
    """Fetch fresh pump.fun mints, deduplicate against seen_mints, scan up to limit new mints, and persist."""
    limit = max(1, min(int(limit), 25))
    discover = discover_fn or discover_pumpfun_mints
    do_scan = scan_fn or scanner.scan_token

    candidates = discover(max(limit * 4, 20))

    with _state_lock:
        state = _load_state(state_path)
        seen_set = set(state.get("seen_mints") or [])

    new_candidates = [c for c in candidates if c["mint"] not in seen_set][:limit]
    new_items: list[PumpFunLaunchItem] = []

    for c in new_candidates:
        mint = c["mint"]
        try:
            report = do_scan(
                mint,
                record_to_memory=record_to_memory,
                memory_source="rugscan-api:pumpfun_feed",
            )
            item = PumpFunLaunchItem(
                mint=mint,
                discovered_at_utc=c.get("discovered_at_utc")
                or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                discovery_source=c.get("discovery_source") or "pumpfun_feed",
                tx_signature=c.get("tx_signature"),
                tx_type=c.get("tx_type"),
                report=report,
            )
            new_items.append(item)
        except Exception:
            continue

    with _state_lock:
        state = _load_state(state_path)
        seen_list: list[str] = list(state.get("seen_mints") or [])
        seen_set = set(seen_list)
        recent_dicts: list[dict[str, Any]] = list(state.get("recent_items") or [])

        for item in reversed(new_items):
            if item.mint not in seen_set:
                seen_list.append(item.mint)
                seen_set.add(item.mint)
            recent_dicts.insert(0, item.model_dump())

        state["seen_mints"] = seen_list
        state["recent_items"] = recent_dicts
        _save_state(state, state_path)

        final_items = [PumpFunLaunchItem.model_validate(d) for d in recent_dicts[:limit]]

    if record_to_memory:
        memory_bridge.flush_queue(timeout=1.5)

    return PumpFunFeedResponse(
        count=len(final_items),
        refreshed=True,
        newly_scanned=len(new_items),
        items=final_items,
    )


def get_recent_pumpfun_items(
    limit: int = 5,
    refresh: bool = False,
    *,
    state_path: Optional[str] = DEFAULT_STATE_PATH,
    discover_fn: Optional[Callable[[int], list[dict[str, Any]]]] = None,
    scan_fn: Optional[Callable[..., TokenSafetyReport]] = None,
    record_to_memory: bool = True,
) -> PumpFunFeedResponse:
    """Return recently scanned pump.fun launches; optionally refresh live first."""
    limit = max(1, min(int(limit), 25))
    if refresh:
        return refresh_pumpfun_feed(
            limit=limit,
            state_path=state_path,
            discover_fn=discover_fn,
            scan_fn=scan_fn,
            record_to_memory=record_to_memory,
        )
    with _state_lock:
        state = _load_state(state_path)
        recent_dicts = (state.get("recent_items") or [])[:limit]
    items = [PumpFunLaunchItem.model_validate(d) for d in recent_dicts]
    return PumpFunFeedResponse(
        count=len(items),
        refreshed=False,
        newly_scanned=0,
        items=items,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Live pump.fun Solana launch feed & auto-scanner")
    parser.add_argument("--limit", type=int, default=5, help="Max newly discovered mints to scan (default: 5)")
    parser.add_argument("--no-refresh", action="store_true", help="Read cached recent scans without fetching live")
    parser.add_argument("--json", action="store_true", help="Output full JSON response")
    args = parser.parse_args()

    res = get_recent_pumpfun_items(limit=args.limit, refresh=not args.no_refresh)
    if args.json:
        print(res.model_dump_json(indent=2))
        return

    print(f"pump.fun Launch Feed | refreshed={res.refreshed} | newly_scanned={res.newly_scanned} | showing={res.count}")
    for i, item in enumerate(res.items, 1):
        r = item.report
        liq = f"${r.liquidity_usd:,.0f}" if r.liquidity_usd is not None else "n/a"
        print(
            f"{i}. [{r.risk_level} {r.risk_score}/100] {r.symbol} ({r.name}) | {item.mint} | "
            f"liq={liq} | src={item.discovery_source}"
        )
        print(f"   verdict: {r.verdict}")


if __name__ == "__main__":
    main()
