"""Core Solana token-safety scanner ported from RugScan (@Rugscan6868_Bot).

Checks:
- Base58 32-byte Solana mint validation
- RugCheck API report (authorities, LP lock, top holders, creator balance, insider graph, risks)
- DexScreener Solana pairs (liquidity, FDV/MCap, price, pair age, 24h txns skew, drawdown, bonding curve)
- Direct on-chain mint account read via Helius RPC (fallback to public Solana RPCs) for Token-2022 traps:
  permanentDelegate, transferHook, transferFeeConfig, defaultAccountState, pausable, nonTransferable,
  mintCloseAuthority, scaledUiAmount, interestBearingConfig
- Helius fallback (getTokenSupply + getTokenLargestAccounts) when RugCheck has no report
- 60s TTL in-memory cache + non-blocking write-through to /workspace/shared-memory/
"""
from __future__ import annotations

import datetime
import json
import os
import re
import threading
import time
from typing import Any, Optional

import httpx

import memory_bridge
from models import (
    AuthoritiesInfo,
    FlagLevel,
    RiskFlag,
    RiskLevel,
    Token2022Trap,
    TokenSafetyReport,
)

# --- Log hygiene: never let a Helius ?api-key=... query value reach any log output ---
import logging

_API_KEY_QS_RE = re.compile(r"(api[-_]key=)[^&\s\"'<>]+", re.IGNORECASE)


def redact_api_keys(text: str) -> str:
    return _API_KEY_QS_RE.sub(r"\1[REDACTED]", text)


def _redact_log_value(v: Any) -> Any:
    if isinstance(v, str):
        return redact_api_keys(v) if "key=" in v.lower() else v
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    try:
        s = str(v)  # e.g. httpx.URL objects
    except Exception:
        return v
    return redact_api_keys(s) if "key=" in s.lower() else v


class ApiKeyRedactionFilter(logging.Filter):
    """Rewrites log records so api-key=<value> becomes api-key=[REDACTED]."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            merged: Optional[str] = None
            if record.args:
                try:
                    merged = record.getMessage()
                except Exception:
                    merged = None
            if merged is not None:
                # Collapse msg + args first so a redacted %s placeholder can't break formatting.
                record.msg = merged
                record.args = None
            else:
                record.msg = _redact_log_value(record.msg)
                if record.args:
                    if isinstance(record.args, dict):
                        record.args = {k: _redact_log_value(v) for k, v in record.args.items()}
                    elif isinstance(record.args, tuple):
                        record.args = tuple(_redact_log_value(a) for a in record.args)
                    else:
                        record.args = _redact_log_value(record.args)
            if isinstance(record.msg, str):
                record.msg = redact_api_keys(record.msg)
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = redact_api_keys(record.exc_text)
            if record.stack_info:
                record.stack_info = redact_api_keys(record.stack_info)
        except Exception:
            pass
        return True


_SAFE_LOGGING_DONE = False


def configure_safe_logging() -> None:
    """Silence httpx/httpcore request-URL INFO logs and redact api-key values on all log output."""
    global _SAFE_LOGGING_DONE
    if _SAFE_LOGGING_DONE:
        return
    _SAFE_LOGGING_DONE = True
    for name in ("httpx", "httpcore", "httpcore.http11", "httpcore.connection", "httpcore.proxy", "httpcore.socks"):
        logging.getLogger(name).setLevel(logging.WARNING)

    # Global record factory: runs for every LogRecord before any handler (including handlers
    # added later by the hosting platform) sees it.
    old_factory = logging.getLogRecordFactory()
    if not getattr(old_factory, "_rugscan_redacts", False):
        flt = ApiKeyRedactionFilter()

        def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = old_factory(*args, **kwargs)
            flt.filter(record)
            return record

        factory._rugscan_redacts = True  # type: ignore[attr-defined]
        logging.setLogRecordFactory(factory)

    # Also attach a filter to existing loggers/handlers as a second line of defense.
    f = ApiKeyRedactionFilter()
    root = logging.getLogger()
    root.addFilter(f)
    for h in list(root.handlers):
        h.addFilter(f)
    for name in ("httpx", "httpcore", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.addFilter(f)
        for h in list(lg.handlers):
            h.addFilter(f)


configure_safe_logging()

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MINT_RE = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![1-9A-HJ-NP-Za-km-z])")

RUGCHECK_URL = "https://api.rugcheck.xyz/v1/tokens/{}/report"
DEXSCREENER_URL = "https://api.dexscreener.com/latest/dex/tokens/{}"
JUP_VERIFIED_URL = "https://lite-api.jup.ag/tokens/v2/tag?query=verified"
HELIUS_RPC_URL = "https://mainnet.helius-rpc.com/"
PUBLIC_RPCS = (
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)
UA = {"User-Agent": "rugscan-api/1.0"}

SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
_NULLISH = (None, "", "11111111111111111111111111111111")

EXT_LABEL = {
    "transferFeeConfig": "transfer fee",
    "permanentDelegate": "permanent delegate",
    "transferHook": "transfer hook",
    "defaultAccountState": "default account state",
    "pausableConfig": "pausable",
    "pausable": "pausable",
    "nonTransferable": "non-transferable",
    "mintCloseAuthority": "mint close authority",
    "confidentialTransferMint": "confidential transfers",
    "confidentialTransferFeeConfig": "confidential transfer fee",
    "interestBearingConfig": "interest-bearing",
    "scaledUiAmountConfig": "scaled UI amount",
    "scaledUiAmount": "scaled UI amount",
    "immutableOwner": "immutable owner",
    "memoTransfer": "required memo",
}

MAJORS = {
    "So11111111111111111111111111111111111111112": "Wrapped SOL (native)",
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": "USDC (Circle)",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": "USDT (Tether)",
    "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So": "Marinade staked SOL",
    "bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1": "BlazeStake staked SOL",
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN": "Jupiter",
    "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263": "Bonk",
    "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm": "dogwifhat",
    "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL": "Jito",
    "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3": "Pyth",
    "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R": "Raydium",
    "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE": "Orca",
    "rndrizKT3MK1iimdxRdWabcF7Zg7AR5T4nud4EkHBof": "Render",
    "85VBFQZC9TZkfaptBWjvUw7YbZjy52A6mjtPGjstQAmQ": "Wormhole",
}

HERE = os.path.dirname(os.path.abspath(__file__))
JUP_CACHE_PATH = os.path.join(HERE, "data", "jup_verified_ids.json")
JUP_CACHE_TTL = 24 * 3600

CACHE_TTL = 60
_report_cache: dict[str, tuple[float, TokenSafetyReport]] = {}
_cache_lock = threading.Lock()

_jup_ids: Optional[dict[str, list[Any]]] = None
_jup_lock = threading.Lock()
_jup_refreshing = False


def is_valid_mint(s: str) -> bool:
    if not s or not isinstance(s, str) or not (32 <= len(s) <= 44) or any(c not in B58 for c in s):
        return False
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    return len(raw) == 32


def clear_cache() -> None:
    with _cache_lock:
        _report_cache.clear()


def _load_jup_disk() -> tuple[Optional[dict[str, list[Any]]], float]:
    try:
        with open(JUP_CACHE_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if "info" not in d:
            return None, 0.0
        return d["info"], float(d.get("ts") or 0.0)
    except Exception:
        return None, 0.0


def _refresh_jup() -> None:
    global _jup_ids, _jup_refreshing
    try:
        with httpx.Client(timeout=30, headers=UA) as c:
            r = c.get(JUP_VERIFIED_URL)
            r.raise_for_status()
            info: dict[str, list[Any]] = {}
            for t in r.json():
                tid = t.get("id")
                if not tid:
                    continue
                fp = (t.get("firstPool") or {}).get("createdAt")
                try:
                    ep = datetime.datetime.fromisoformat(fp.replace("Z", "+00:00")).timestamp() if fp else None
                except Exception:
                    ep = None
                info[tid] = [t.get("liquidity") or 0, t.get("holderCount") or 0, ep]
            if len(info) > 500:
                os.makedirs(os.path.dirname(JUP_CACHE_PATH), exist_ok=True)
                with open(JUP_CACHE_PATH, "w", encoding="utf-8") as f:
                    json.dump({"ts": time.time(), "info": info}, f)
                with _jup_lock:
                    _jup_ids = info
    except Exception:
        pass
    finally:
        _jup_refreshing = False


def _jup_info(mint: str) -> Optional[tuple[float, int, Optional[float]]]:
    global _jup_ids, _jup_refreshing
    with _jup_lock:
        if _jup_ids is None:
            info, ts = _load_jup_disk()
            if info:
                _jup_ids = info
            if (not info or time.time() - ts > JUP_CACHE_TTL) and not _jup_refreshing:
                _jup_refreshing = True
                threading.Thread(target=_refresh_jup, daemon=True).start()
        rec = (_jup_ids or {}).get(mint)
    if not rec:
        return None
    age_days = (time.time() - rec[2]) / 86400.0 if rec[2] else None
    return float(rec[0] or 0), int(rec[1] or 0), age_days


def _in_jup_verified(mint: str) -> bool:
    return _jup_info(mint) is not None


def _http_get_json(url: str, tries: int = 3, timeout: float = 15.0) -> Optional[dict[str, Any]]:
    last_err = "request failed"
    with httpx.Client(timeout=timeout, headers=UA) as client:
        for i in range(tries):
            try:
                r = client.get(url)
                if r.status_code == 429:
                    time.sleep(1.2 * (i + 1))
                    last_err = "rate limited (429)"
                    continue
                if r.status_code == 404:
                    return None
                r.raise_for_status()
                return r.json()
            except Exception as e:
                last_err = e.__class__.__name__
                time.sleep(0.5 + i)
    raise RuntimeError(last_err)


def _helius_rpc(method: str, params: list[Any], timeout: float = 12.0) -> Any:
    key = os.environ.get("HELIUS_API_KEY")
    if not key:
        return None
    try:
        with httpx.Client(timeout=timeout, headers=UA) as client:
            r = client.post(
                HELIUS_RPC_URL,
                params={"api-key": key},
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )
            if r.status_code != 200:
                return None
            return r.json().get("result")
    except Exception:
        return None


def _mint_account(mint: str) -> Optional[dict[str, Any]]:
    info = _helius_rpc("getAccountInfo", [mint, {"encoding": "jsonParsed"}])
    if info and info.get("value"):
        return info["value"]
    body = {"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": [mint, {"encoding": "jsonParsed"}]}
    with httpx.Client(timeout=10.0, headers=UA) as client:
        for url in PUBLIC_RPCS:
            try:
                r = client.post(url, json=body)
                res = r.json().get("result")
                if res is not None:
                    return res.get("value")
            except Exception:
                continue
    return None


def fetch_token_program_info(mint: str) -> Optional[dict[str, Any]]:
    v = _mint_account(mint)
    if not v:
        return None
    d = v.get("data")
    owner = v.get("owner")
    parsed = (d.get("parsed") if isinstance(d, dict) else None) or {}
    if owner == TOKEN_2022_PROGRAM or (isinstance(d, dict) and d.get("program") == "spl-token-2022"):
        prog = "spl-token-2022"
    elif owner == SPL_TOKEN_PROGRAM or (isinstance(d, dict) and d.get("program") == "spl-token"):
        prog = "spl-token"
    else:
        prog = "other"
    info = parsed.get("info") or {}
    exts = [{"name": e.get("extension"), "state": e.get("state") or {}} for e in (info.get("extensions") or [])]
    return {
        "program": prog,
        "exts": exts,
        "info": {k: v2 for k, v2 in info.items() if k != "extensions"},
    }


def fetch_helius_basic(mint: str) -> Optional[dict[str, Any]]:
    info = _helius_rpc("getAccountInfo", [mint, {"encoding": "jsonParsed"}])
    if not info or not info.get("value"):
        return None
    d = info["value"].get("data")
    parsed = (d.get("parsed") if isinstance(d, dict) else None) or {}
    if parsed.get("type") != "mint":
        return None
    p = parsed.get("info") or {}
    supply = _helius_rpc("getTokenSupply", [mint])
    large = _helius_rpc("getTokenLargestAccounts", [mint])
    tops: list[dict[str, Any]] = []
    try:
        total = float(supply["value"]["uiAmount"])
        for a in (large.get("value") or [])[:10]:
            tops.append({
                "pct": 100.0 * float(a.get("uiAmount") or 0) / total if total else 0.0,
                "address": a.get("address"),
            })
    except Exception:
        pass
    return {
        "mintAuthority": p.get("mintAuthority"),
        "freezeAuthority": p.get("freezeAuthority"),
        "topHolders": tops,
    }


def _has(x: Any) -> bool:
    return x not in _NULLISH


def analyze_token_2022_extensions(
    t22: Optional[dict[str, Any]],
    established: bool = False,
    is_major: bool = False,
    rc: Optional[dict[str, Any]] = None,
) -> tuple[list[RiskFlag], list[Token2022Trap], str]:
    flags: list[RiskFlag] = []
    traps: list[Token2022Trap] = []
    if not t22:
        return flags, traps, "unknown"

    prog = str(t22.get("program") or "unknown")
    if prog == "spl-token":
        return flags, traps, prog
    if prog != "spl-token-2022":
        flags.append(RiskFlag(
            level="MED",
            category="token_2022",
            message="Mint is owned by a non-standard token program - behavior cannot be verified automatically",
        ))
        return flags, traps, prog

    exts = t22.get("exts") or []

    def lvl(base: FlagLevel) -> FlagLevel:
        if is_major:
            return "INFO"
        if established and base == "HIGH":
            return "MED"
        if established and base == "MED":
            return "INFO"
        return base

    tail = " (common for issuer-run tokens like stablecoins; verify the issuer)" if (established or is_major) else ""
    seen: set[str] = set()

    for e in exts:
        name = str(e.get("name") or "")
        st = e.get("state") or {}
        if not name or name in seen:
            continue
        seen.add(name)
        label = EXT_LABEL.get(name, name)

        if name == "permanentDelegate":
            if _has(st.get("delegate")):
                sev = lvl("HIGH")
                msg = (
                    "Permanent delegate set - a designated wallet can move or burn any holder's tokens at any time"
                    + tail
                )
                flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
                traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))

        elif name == "transferHook":
            prog_id = st.get("programId")
            if _has(prog_id):
                sev = lvl("HIGH")
                msg = (
                    "Transfer hook active - custom program code runs on every transfer and may restrict or block selling"
                    + tail
                )
                flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
                traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))
            elif _has(st.get("authority")):
                sev = lvl("MED")
                msg = (
                    "Transfer hook extension present with no program attached yet, but its authority can attach one later"
                    + tail
                )
                flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
                traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))

        elif name == "transferFeeConfig":
            fee = st.get("newerTransferFee") or {}
            bps = int(fee.get("transferFeeBasisPoints") or 0)
            rc_fee = ((rc or {}).get("transferFee") or {}).get("pct") or 0
            if bps:
                sev = lvl("HIGH" if bps >= 1000 else "MED")
                msg = f"Transfer fee {bps / 100.0:.2f}% on every transfer"
                if not rc_fee:
                    flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
                traps.append(Token2022Trap(extension=name, label=f"{label} {bps / 100.0:.2f}%", severity=sev, details=msg))
            if _has(st.get("transferFeeConfigAuthority")):
                sev_auth = lvl("MED")
                msg_auth = (
                    "Transfer fee can be changed - the fee config authority is still set and may raise the fee later"
                    + tail
                )
                flags.append(RiskFlag(level=sev_auth, category="token_2022", message=msg_auth))
                if not bps:
                    traps.append(Token2022Trap(extension=name, label=label, severity=sev_auth, details=msg_auth))

        elif name == "defaultAccountState":
            if str(st.get("accountState")).lower() == "frozen":
                sev = lvl("HIGH")
                msg = (
                    "Default account state is FROZEN - new holders' token accounts start frozen and need unfreezing"
                    + tail
                )
                flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
                traps.append(Token2022Trap(extension=name, label=f"{label} = frozen", severity=sev, details=msg))

        elif name in ("pausableConfig", "pausable"):
            paused = bool(st.get("paused"))
            sev = lvl("HIGH" if (paused or _has(st.get("authority"))) else "MED")
            msg = (
                "Token transfers are currently PAUSED"
                if paused
                else "Pausable - an authority can pause all transfers, mints and burns"
            ) + tail
            flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
            traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))

        elif name == "nonTransferable":
            sev = lvl("HIGH")
            msg = "Non-transferable - tokens cannot be moved or sold once received"
            flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
            traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))

        elif name in ("scaledUiAmountConfig", "scaledUiAmount"):
            sev = lvl("MED")
            msg = (
                "Scaled UI amount - an authority can change the multiplier wallets use to display balances/prices"
                + tail
            )
            flags.append(RiskFlag(level=sev, category="token_2022", message=msg))
            traps.append(Token2022Trap(extension=name, label=label, severity=sev, details=msg))

        elif name == "mintCloseAuthority":
            if _has(st.get("closeAuthority")) and not established:
                flags.append(RiskFlag(
                    level="INFO",
                    category="token_2022",
                    message="Mint close authority is set (mint can only be closed when supply is zero)",
                ))

        elif name == "interestBearingConfig":
            flags.append(RiskFlag(
                level="INFO",
                category="token_2022",
                message="Interest-bearing display: shown balances may grow by an authority-controlled rate",
            ))

    return flags, traps, prog


# Quote assets whose USD pricing on DexScreener is reliable.
SOL_MINT = "So11111111111111111111111111111111111111112"
USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
USDT_MINT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"
RELIABLE_QUOTE_MINTS = frozenset({SOL_MINT, USDC_MINT, USDT_MINT})


def _to_float(x: Any) -> Optional[float]:
    try:
        if x is None:
            return None
        v = float(x)
        return v if v == v else None  # drop NaN
    except Exception:
        return None


def _median(vals: list[float]) -> Optional[float]:
    vals = sorted(vals)
    n = len(vals)
    if n == 0:
        return None
    mid = n // 2
    return vals[mid] if n % 2 else (vals[mid - 1] + vals[mid]) / 2.0


def supply_based_market_cap(rc: Optional[dict[str, Any]]) -> Optional[float]:
    """Market cap from RugCheck price x on-chain supply, converting raw supply by token decimals.

    RugCheck's token.supply is the raw integer amount (e.g. BONK has 5 decimals), so it must be
    divided by 10**decimals before multiplying by the USD price.
    """
    if not rc:
        return None
    price = _to_float(rc.get("price"))
    token = rc.get("token") or {}
    supply = _to_float(token.get("supply"))
    decimals = token.get("decimals")
    if price is None or price <= 0 or supply is None or supply <= 0 or decimals is None:
        return None
    try:
        d = int(decimals)
    except Exception:
        return None
    if d < 0 or d > 18:
        return None
    return price * supply / (10 ** d)


def resolve_price_and_market_cap(
    pairs: list[dict[str, Any]],
    rc: Optional[dict[str, Any]] = None,
    mint: Optional[str] = None,
) -> tuple[Optional[float], Optional[float]]:
    """Pick a trustworthy USD price and market cap across DexScreener pairs.

    DexScreener can mis-price token/token pairs (e.g. BONK/PUMP, BONK/JUP reported ~4,950x the real
    USD price), and such a pair can be the most liquid one. So:
    1. Prefer pairs quoted in SOL/USDC/USDT (reliable USD pricing) and take the median.
    2. Otherwise take the median across all pairs that contain this mint, dropping outliers that are
       more than 5x away from the median.
    3. Otherwise fall back to RugCheck price x supply / 10**decimals.
    """
    pairs = pairs or []
    if mint is not None:
        pairs = [
            p for p in pairs
            if (p.get("baseToken") or {}).get("address") in (mint, None)
        ]
    pairs = _pricing_pairs(pairs)

    def pair_values(p: dict[str, Any]) -> tuple[Optional[float], Optional[float]]:
        price = _to_float(p.get("priceUsd"))
        mc = _to_float(p.get("marketCap"))
        if mc is None:
            mc = _to_float(p.get("fdv"))
        base_is_mint = mint is None or (p.get("baseToken") or {}).get("address") in (None, mint)
        if not base_is_mint:
            # Our mint is the quote side: priceUsd/marketCap describe the other token.
            price, mc = None, None
        return (price if price and price > 0 else None, mc if mc and mc > 0 else None)

    reliable = [p for p in pairs if (p.get("quoteToken") or {}).get("address") in RELIABLE_QUOTE_MINTS]
    for group in (reliable, pairs):
        prices = [v[0] for v in map(pair_values, group) if v[0] is not None]
        mcaps = [v[1] for v in map(pair_values, group) if v[1] is not None]
        if group is pairs and len(prices) + len(mcaps) > 0:
            # Drop outliers relative to the median when no reliable-quote pairs exist.
            mp, mm = _median(prices), _median(mcaps)
            if mp:
                prices = [x for x in prices if mp / 5.0 <= x <= mp * 5.0]
            if mm:
                mcaps = [x for x in mcaps if mm / 5.0 <= x <= mm * 5.0]
        price = _median(prices)
        mcap = _median(mcaps)
        if price is not None or mcap is not None:
            rc_mc = supply_based_market_cap(rc)
            if mcap is None:
                mcap = rc_mc
            if price is None and rc:
                price = _to_float(rc.get("price"))
            return price, mcap

    rc_price = _to_float((rc or {}).get("price"))
    return (rc_price if rc_price and rc_price > 0 else None), supply_based_market_cap(rc)


def _money(x: Optional[float]) -> str:
    if x is None:
        return "n/a"
    v = float(x)
    for lim, s in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if abs(v) >= lim:
            return f"${v / lim:.2f}{s}"
    return f"${v:.2f}"


_SYSTEM_PROGRAM = "11111111111111111111111111111111"
_BURN_ADDRESSES = {"1nc1nerator11111111111111111111111111111111", _SYSTEM_PROGRAM}


def _pair_liq(p: dict[str, Any]) -> float:
    return _to_float((p.get("liquidity") or {}).get("usd")) or 0.0


def _pair_vol(p: dict[str, Any]) -> float:
    return _to_float((p.get("volume") or {}).get("h24")) or 0.0


def select_pairs(mint: str, raw_pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Solana pairs where this mint is the base token, highest USD liquidity first.

    If every pool is nearly empty (< $1,000) but another pair (usually a launchpad bonding
    curve, which DexScreener reports without liquidity) trades far more, use that active pair.
    """
    pairs = [
        p for p in (raw_pairs or [])
        if isinstance(p, dict) and p.get("chainId", "solana") == "solana"
        and (p.get("baseToken") or {}).get("address") in (mint, None)
    ]
    pairs.sort(key=lambda p: (_pair_liq(p), _pair_vol(p)), reverse=True)
    if len(pairs) > 1 and _pair_liq(pairs[0]) < 1000:
        best = max(pairs, key=_pair_vol)
        price = _to_float(best.get("priceUsd")) or 0.0
        if best is not pairs[0] and _pair_vol(best) >= 5 * max(_pair_vol(pairs[0]), 1.0) and price > 0:
            pairs.remove(best)
            pairs.insert(0, best)
    return pairs


def _pricing_pairs(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep nearly empty pools from setting the price or market cap when an active market exists."""
    if len(pairs) <= 1:
        return list(pairs)
    max_liq = max(_pair_liq(p) for p in pairs)
    if max_liq >= 1000:
        active = [p for p in pairs if _pair_liq(p) >= 1000]
        # Preserve pairs from sources that omit liquidity entirely, unless they are known dust.
        return active
    top_pool = max(pairs, key=lambda p: (_pair_liq(p), _pair_vol(p)))
    best = max(pairs, key=_pair_vol)
    if (
        best is not top_pool
        and _pair_vol(best) >= 5 * max(_pair_vol(top_pool), 1.0)
        and (_to_float(best.get("priceUsd")) or 0.0) > 0
    ):
        price = _to_float(best.get("priceUsd")) or 0.0
        active = [best]
        for p in pairs:
            if p is best:
                continue
            other = _to_float(p.get("priceUsd")) or 0.0
            if _pair_vol(p) >= _pair_vol(best) / 5.0 and other > 0 and price / 5.0 <= other <= price * 5.0:
                active.append(p)
        return active
    return list(pairs)


def _pool_exclusion_set(rc: Optional[dict[str, Any]]) -> set[str]:
    """Pool vaults, vault authorities, bonding curves, lockers and burn addresses.

    Other labelled accounts previously excluded by the API (e.g. exchanges) stay excluded.
    The creator wallet is a real holder and is counted.
    """
    ex = set(_BURN_ADDRESSES)
    if not rc:
        return ex
    known = rc.get("knownAccounts") or {}
    for addr, info in known.items():
        typ = str(info.get("type") or "").upper() if isinstance(info, dict) else ""
        if typ == "CREATOR":
            continue
        ex.add(addr)
    creator = rc.get("creator")
    if isinstance(creator, str) and creator not in _BURN_ADDRESSES:
        info = known.get(creator)
        typ = str(info.get("type") or "").upper() if isinstance(info, dict) else ""
        if typ not in ("AMM", "LOCKER", "POOL"):
            ex.discard(creator)
    for m in rc.get("markets") or []:
        if not isinstance(m, dict):
            continue
        for k in ("pubkey", "liquidityA", "liquidityB"):
            if isinstance(m.get(k), str):
                ex.add(m[k])
        for k in ("liquidityAAccount", "liquidityBAccount"):
            acc = m.get(k)
            if isinstance(acc, dict) and isinstance(acc.get("owner"), str):
                ex.add(acc["owner"])  # vault authority, e.g. Meteora DAMM v2
    return ex


def _multi_accounts(addresses: list[str], encoding: str) -> Optional[list[Any]]:
    params = [addresses, {"encoding": encoding}]
    res = _helius_rpc("getMultipleAccounts", params, timeout=4.0)
    if isinstance(res, dict) and isinstance(res.get("value"), list):
        return res["value"]
    body = {"jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts", "params": params}
    with httpx.Client(timeout=4.0, headers=UA) as client:
        for url in PUBLIC_RPCS:
            try:
                vals = (client.post(url, json=body).json().get("result") or {}).get("value")
                if isinstance(vals, list):
                    return vals
            except Exception:
                continue
    return None


def classify_holder_owners(holders: list[dict[str, Any]]) -> tuple[Optional[dict[str, str]], dict[str, str]]:
    """Classify holder owners as ordinary wallets or program-owned accounts. Returns (kinds or None, account->owner)."""
    acct_owner: dict[str, str] = {}
    holders = [h for h in (holders or [])[:20] if isinstance(h, dict)]
    missing = [h["address"] for h in holders if not h.get("owner") and isinstance(h.get("address"), str)]
    if missing:
        vals = _multi_accounts(missing, "jsonParsed")
        if vals is None:
            return None, acct_owner
        for addr, v in zip(missing, vals):
            try:
                acct_owner[addr] = v["data"]["parsed"]["info"]["owner"]
            except Exception:
                pass
    owners = list(dict.fromkeys(
        o for o in (h.get("owner") or acct_owner.get(h.get("address")) for h in holders) if isinstance(o, str) and o
    ))
    if not owners:
        return {}, acct_owner
    vals = _multi_accounts(owners, "base64")
    if vals is None:
        return None, acct_owner
    kinds = {}
    for o, v in zip(owners, vals):
        program = v is not None and (v.get("owner") != _SYSTEM_PROGRAM or v.get("executable"))
        kinds[o] = "program" if program else "wallet"
    return kinds, acct_owner


def filter_holders(
    holders: list[dict[str, Any]],
    excluded: set[str],
    kinds: Optional[dict[str, str]] = None,
    acct_owner: Optional[dict[str, str]] = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept, removed = [], []
    for h in holders or []:
        addr = h.get("address")
        owner = h.get("owner") or (acct_owner or {}).get(addr)
        if (
            addr in excluded
            or (owner and owner in excluded)
            or (owner and (kinds or {}).get(owner) == "program")
        ):
            removed.append(h)
        else:
            kept.append(h)
    kept.sort(key=lambda h: float(h.get("pct") or 0), reverse=True)
    return kept, removed


def compute_risk_score(
    flags: list[RiskFlag],
    traps: list[Token2022Trap],
    has_data: bool,
    data_gap: bool,
    established: bool,
) -> tuple[int, RiskLevel]:
    if not has_data:
        return 50, "UNKNOWN"

    high_count = sum(1 for f in flags if f.level == "HIGH")
    med_count = sum(1 for f in flags if f.level == "MED")
    high_traps = sum(1 for t in traps if t.severity == "HIGH")

    if high_count > 0:
        score = min(100, 65 + (high_count - 1) * 10 + med_count * 4 + high_traps * 5)
        return score, "HIGH"
    if med_count > 0 or data_gap:
        score = min(64, 30 + max(med_count, 1) * 10)
        return score, "MEDIUM"

    base = 5 if established else 12
    info_count = sum(1 for f in flags if f.level == "INFO")
    score = min(25, base + info_count * 3)
    return score, "LOW"


def correct_outlier_liquidity(mint, pairs, rc=None):
    """Correct USD liquidity when DexScreener reports an extreme outlier price for a pool.
    Returns copies only when a correction is needed; cached input is never mutated."""
    import math

    def num(x):
        try:
            v = float(x)
            return v if math.isfinite(v) else None
        except (TypeError, ValueError):
            return None

    def med(xs):
        xs = sorted(xs)
        n = len(xs)
        if not n:
            return None
        return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2

    if len(pairs) < 2:
        return pairs, []

    reliable = []
    all_prices = []
    for p in pairs:
        price = num(p.get("priceUsd"))
        liquidity = num((p.get("liquidity") or {}).get("usd")) or 0
        if price and price > 0 and (p.get("baseToken") or {}).get("address") in (mint, None):
            all_prices.append((price, liquidity))
            if (p.get("quoteToken") or {}).get("address") in RELIABLE_QUOTE_MINTS:
                if liquidity >= 100:
                    reliable.append(price)

    ref = None
    rc_price = num((rc or {}).get("price"))
    if len(reliable) >= 2:
        center = med(reliable)
        agreeing = [p for p in reliable if center / 2 <= p <= center * 2]
        if len(agreeing) >= 2:
            ref = med(agreeing)
    if ref is None and rc_price and rc_price > 0:
        agreeing = [p for p, liquidity in all_prices if liquidity >= 100 and rc_price / 2 <= p <= rc_price * 2]
        if agreeing:
            ref = med(agreeing + [rc_price])
    if not ref:
        return pairs, []

    markets = {}
    for m in (rc or {}).get("markets") or []:
        if isinstance(m, dict) and m.get("pubkey"):
            lp = m.get("lp") or {}
            b, q = num(lp.get("baseUSD")), num(lp.get("quoteUSD"))
            if b is not None and q is not None and b >= 0 and q >= 0 and b + q > 0:
                markets[m["pubkey"]] = b + q

    result = []
    corrections = []
    for p in pairs:
        liquidity = p.get("liquidity") or {}
        usd = num(liquidity.get("usd")) or 0
        price = num(p.get("priceUsd"))
        if not (usd > 0 and price and price > 5 * ref):
            result.append(p)
            continue

        base = num(liquidity.get("base"))
        quote = num(liquidity.get("quote"))
        native = num(p.get("priceNative"))
        estimate = None
        if base is not None and quote is not None and base >= 0 and quote >= 0:
            if quote == 0:
                estimate = base * ref
            elif native and native > 0:
                estimate = base * ref + quote * (ref / native)
            elif (p.get("quoteToken") or {}).get("address") in (USDC_MINT, USDT_MINT):
                estimate = base * ref + quote

        rc_usd = markets.get(p.get("pairAddress"))
        check = estimate if estimate and estimate > 0 else rc_usd
        if not check or usd <= 5 * check:
            result.append(p)
            continue

        if rc_usd and rc_usd < usd and (not estimate or estimate / 5 <= rc_usd <= estimate * 5):
            replacement = rc_usd
            text = "Liquidity for a pool with an inconsistent DexScreener price was corrected using RugCheck"
        else:
            replacement = None
            text = "Liquidity from a pool with an inconsistent DexScreener price was left out of the total"
        fixed = dict(p)
        fixed["liquidity"] = dict(liquidity)
        fixed["liquidity"]["usd"] = replacement
        result.append(fixed)
        corrections.append(text)

    if corrections:
        original_result = result
        result = select_pairs(mint, result)
        if len(result) != len(pairs):
            kept = {id(p) for p in result}
            result.extend(p for p in original_result if id(p) not in kept)
    return result, list(dict.fromkeys(corrections))


def analyze_raw_data(data: dict[str, Any], cached: bool = False) -> TokenSafetyReport:
    """Pure analysis function (deterministic, unit-testable without network)."""
    mint = data["mint"]
    rc = data.get("rc")
    raw_pairs = data.get("pairs") or []
    pairs = select_pairs(mint, raw_pairs)
    pairs, liquidity_corrections = correct_outlier_liquidity(mint, pairs, rc)
    hel = data.get("helius")
    t22 = data.get("t22")
    errors = data.get("errors") or []
    sources: list[str] = list(data.get("sources") or [])

    flags: list[RiskFlag] = []
    pair = pairs[0] if pairs else None

    name: Optional[str] = None
    sym: Optional[str] = None
    if rc and rc.get("tokenMeta"):
        name = rc["tokenMeta"].get("name")
        sym = rc["tokenMeta"].get("symbol")
    if pair and not name:
        name = (pair.get("baseToken") or {}).get("name")
        sym = (pair.get("baseToken") or {}).get("symbol")
    name_clean = (name or "Unknown").strip()[:40]
    sym_clean = (sym or "?").strip()[:16]

    liq: Optional[float] = None
    mcap: Optional[float] = None
    price_usd: Optional[float] = None
    age_sec: Optional[float] = None

    if pair:
        liq = float(sum(((p.get("liquidity") or {}).get("usd") or 0) for p in pairs))
        price_usd, mcap = resolve_price_and_market_cap(pairs, rc, mint)
        created = [p.get("pairCreatedAt") for p in pairs if p.get("pairCreatedAt")]
        if created:
            age_sec = max(0.0, time.time() - min(created) / 1000.0)
    elif rc and rc.get("totalMarketLiquidity") is not None:
        liq = float(rc["totalMarketLiquidity"])
        price_usd, mcap = resolve_price_and_market_cap([], rc, mint)

    # Whitelist / established check
    is_major = mint in MAJORS
    established = is_major
    if rc and not is_major:
        v = rc.get("verification") or {}
        listed = bool(v.get("jup_strict")) or _in_jup_verified(mint)
        ji = _jup_info(mint)
        liq_eff = max(liq or 0.0, (ji[0] if ji else 0.0))
        age_eff = max(age_sec or 0.0, (ji[2] * 86400.0 if ji and ji[2] else 0.0))
        established = listed and liq_eff > 250_000 and age_eff > 90 * 86400

    # Authorities
    if rc:
        ma = rc.get("mintAuthority")
        fa = rc.get("freezeAuthority")
    elif hel:
        ma = hel.get("mintAuthority")
        fa = hel.get("freezeAuthority")
    elif t22 and isinstance(t22.get("info"), dict):
        ma = t22["info"].get("mintAuthority")
        fa = t22["info"].get("freezeAuthority")
    else:
        ma = "?"
        fa = "?"

    def check_auth(label: str, val: Any, why: str) -> tuple[Optional[str], Optional[bool]]:
        if val == "?":
            flags.append(RiskFlag(level="MED", category="authority", message=f"{label} status could not be verified"))
            return None, None
        if _has(val):
            if is_major:
                flags.append(RiskFlag(
                    level="INFO",
                    category="authority",
                    message=f"{label} is held by the issuer of a major token",
                ))
            elif established:
                flags.append(RiskFlag(
                    level="MED",
                    category="authority",
                    message=f"{label} is active on an established token - controller can {why}; verify issuer",
                ))
            else:
                flags.append(RiskFlag(
                    level="HIGH",
                    category="authority",
                    message=f"{label} still active - dev can {why}",
                ))
            return str(val), False
        return None, True

    ma_addr, ma_revoked = check_auth("Mint authority", ma, "print unlimited supply")
    fa_addr, fa_revoked = check_auth("Freeze authority", fa, "freeze your tokens")

    if rc:
        tf = (rc.get("transferFee") or {}).get("pct") or 0
        if tf and tf > 0:
            flags.append(RiskFlag(
                level="HIGH" if tf >= 10 else "MED",
                category="token_2022",
                message=f"Transfer fee {tf:.1f}% on every transfer",
            ))
        if rc.get("rugged"):
            flags.append(RiskFlag(
                level="HIGH",
                category="rugcheck",
                message="RugCheck marks this token as RUGGED",
            ))

    # Token-2022 extensions
    ext_flags, traps, token_program = analyze_token_2022_extensions(
        t22, established=established, is_major=is_major, rc=rc
    )
    flags.extend(ext_flags)

    # LP lock
    lp_locked_pct: Optional[float] = None
    lp_unverified_liquidity_usd: Optional[float] = None
    lp_lock_note: Optional[str] = None
    if rc and rc.get("markets"):
        tot = 0.0
        lk = 0.0
        conc = 0.0
        lpsup = False
        for m in rc["markets"]:
            lp = m.get("lp") or {}
            usd = float((lp.get("quoteUSD") or 0) + (lp.get("baseUSD") or 0))
            if m.get("mintLP") and m["mintLP"] != "11111111111111111111111111111111":
                lpsup = True
                tot += usd
                lk += usd * float(lp.get("lpLockedPct") or 0) / 100.0
            else:
                conc += usd
        if lpsup and tot > 0:
            lp_locked_pct = round(100.0 * lk / tot, 2)
            if conc > 0:
                lp_unverified_liquidity_usd = round(conc, 2)
                lp_lock_note = (
                    f"LP locked percentage covers LP-token pools only. "
                    f"Additional {_money(conc)} in concentrated pools: lock not verified"
                )
            if lp_locked_pct < 20 and not established and tot > 0.3 * (tot + conc):
                flags.append(RiskFlag(
                    level="MED" if lp_locked_pct >= 5 else "HIGH",
                    category="liquidity",
                    message=f"Only {lp_locked_pct:.0f}% of LP is locked/burned - liquidity can be pulled",
                ))
        elif conc > 0:
            lp_unverified_liquidity_usd = round(conc, 2)
            lp_lock_note = f"{_money(conc)} in concentrated pools: lock not verified"
            flags.append(RiskFlag(
                level="INFO",
                category="liquidity",
                message="Concentrated-liquidity pools: LP lock cannot be verified",
            ))

    # Holders: exclude pools, vault authorities, bonding curves, lockers, burns and program accounts.
    tops_raw: list[dict[str, Any]] = []
    excluded_holders: list[dict[str, Any]] = []
    src_holders: list[dict[str, Any]] = []
    if rc and rc.get("topHolders"):
        src_holders = rc["topHolders"]
    elif hel and hel.get("topHolders"):
        src_holders = hel["topHolders"]
    if src_holders:
        tops_raw, excluded_holders = filter_holders(
            src_holders, _pool_exclusion_set(rc), data.get("owner_kinds"), data.get("acct_owner")
        )

    top1_pct: Optional[float] = None
    top10_pct: Optional[float] = None
    if tops_raw:
        top1_pct = round(float(tops_raw[0]["pct"]), 2)
        top10_pct = round(sum(float(h["pct"]) for h in tops_raw[:10]), 2)
        if established:
            if top10_pct > 40:
                flags.append(RiskFlag(
                    level="INFO",
                    category="holders",
                    message=f"Concentrated holders (top 10 = {top10_pct:.0f}%) on established token",
                ))
        else:
            if top1_pct > 30:
                flags.append(RiskFlag(level="HIGH", category="holders", message=f"Top holder owns {top1_pct:.0f}% of supply"))
            elif top1_pct > 15:
                flags.append(RiskFlag(level="MED", category="holders", message=f"Top holder owns {top1_pct:.0f}% of supply"))
            if top10_pct > 60:
                flags.append(RiskFlag(level="HIGH", category="holders", message=f"Top 10 holders own {top10_pct:.0f}% of supply"))
            elif top10_pct > 40:
                flags.append(RiskFlag(level="MED", category="holders", message=f"Top 10 holders own {top10_pct:.0f}% of supply"))
    elif src_holders and excluded_holders:
        top1_pct = 0.0
        top10_pct = 0.0
    else:
        flags.append(RiskFlag(
            level="INFO" if established else "MED",
            category="holders",
            message="Holder distribution unavailable",
        ))
    if src_holders and "owner_kinds" in data and data.get("owner_kinds") is None and not established:
        flags.append(RiskFlag(
            level="INFO",
            category="data",
            message="On-chain check of holder owners was unavailable; only known pool accounts were excluded",
        ))

    if rc:
        if rc.get("totalHolders") and rc["totalHolders"] < 50 and not established:
            flags.append(RiskFlag(level="MED", category="holders", message=f"Only {rc['totalHolders']} holders"))
        cb = rc.get("creatorBalance") or 0
        sup = (rc.get("token") or {}).get("supply") or 0
        if rc.get("creator") and sup:
            cpct = 100.0 * cb / sup
            if cpct > 20:
                flags.append(RiskFlag(level="HIGH", category="holders", message=f"Creator wallet still holds {cpct:.0f}% of supply"))
            elif cpct > 5:
                flags.append(RiskFlag(level="MED", category="holders", message=f"Creator wallet holds {cpct:.1f}% of supply"))
        ins = rc.get("graphInsidersDetected") or 0
        if ins and not established:
            young = age_sec is None or age_sec < 7 * 86400
            flags.append(RiskFlag(
                level="HIGH" if (ins >= 20 and young) else "MED",
                category="holders",
                message=f"{ins} insider-linked wallets detected" + ("" if young else " (token is 7+ days old)"),
            ))
        for r in rc.get("risks") or []:
            lvl_r = (r.get("level") or "").lower()
            nm = r.get("name") or "risk"
            val = f"({r['value']})" if r.get("value") else ""
            txt = f"{nm} {val}".strip()
            nm_l = nm.lower()
            if nm_l.startswith("mutable"):
                flags.append(RiskFlag(level="INFO", category="rugcheck", message="Metadata is mutable (owner can change name/image)"))
            elif "authority still enabled" in nm_l or "ownership" in nm_l:
                continue
            elif "liquidity" in nm_l and "low" in nm_l:
                continue
            elif nm_l == "single holder ownership" or "top 10" in nm_l or "holder" in nm_l:
                continue
            elif lvl_r == "danger":
                flags.append(RiskFlag(level="MED" if established else "HIGH", category="rugcheck", message=f"RugCheck: {txt}"))
            elif lvl_r == "warn":
                flags.append(RiskFlag(level="MED", category="rugcheck", message=f"RugCheck: {txt}"))
            else:
                flags.append(RiskFlag(level="INFO", category="rugcheck", message=f"RugCheck: {txt}"))

    # Market checks
    if pair:
        b24 = sum((((p.get("txns") or {}).get("h24") or {}).get("buys") or 0) for p in pairs)
        s24 = sum((((p.get("txns") or {}).get("h24") or {}).get("sells") or 0) for p in pairs)
        if pair.get("dexId") == "pumpfun" and len(pairs) == 1:
            flags.append(RiskFlag(
                level="HIGH",
                category="market",
                message="Still on the pump.fun bonding curve (not migrated): no real DEX LP yet",
            ))
        elif not established and liq is not None:
            if liq < 1000:
                flags.append(RiskFlag(level="HIGH", category="liquidity", message=f"Liquidity is only {_money(liq)} - effectively untradeable"))
            elif liq < 10000:
                flags.append(RiskFlag(level="HIGH", category="liquidity", message=f"Very thin liquidity ({_money(liq)}) - easy to rug, hard to exit"))
            elif liq < 50000:
                flags.append(RiskFlag(level="MED", category="liquidity", message=f"Low liquidity ({_money(liq)})"))
        if age_sec is not None and age_sec < 3600:
            flags.append(RiskFlag(level="HIGH", category="market", message="Pair is under 1 hour old"))
        elif age_sec is not None and age_sec < 86400:
            flags.append(RiskFlag(level="MED", category="market", message="Pair is under 24 hours old"))
        if b24 + s24 >= 100 and (s24 == 0 or b24 / max(s24, 1) > 8):
            flags.append(RiskFlag(
                level="HIGH",
                category="market",
                message=f"Buy/sell skew: {b24} buys vs {s24} sells in 24h - sells may be blocked or wash-traded",
            ))
        ch = pair.get("priceChange") or {}
        if ch.get("h24") is not None and ch["h24"] <= -70:
            flags.append(RiskFlag(level="HIGH", category="market", message=f"Price down {ch['h24']:.0f}% in 24h"))
    else:
        flags.append(RiskFlag(
            level="INFO" if established else "MED",
            category="market",
            message="No DEX pair found on DexScreener - not trading yet or still on a launchpad bonding curve",
        ))

    if any(c.endswith("left out of the total") for c in liquidity_corrections) and not (established or is_major):
        flags.append(RiskFlag(level="MED", category="liquidity", message="Some pool liquidity could not be verified"))

    # Deduplicate flags preserving order
    dedup_flags: list[RiskFlag] = []
    seen_msgs: set[tuple[str, str]] = set()
    for f in flags:
        key = (f.level, f.message)
        if key not in seen_msgs:
            seen_msgs.add(key)
            dedup_flags.append(f)

    has_data = bool(rc or hel or pair or t22)
    data_gap = bool(errors) and not rc
    risk_score, risk_level = compute_risk_score(
        dedup_flags, traps, has_data=has_data, data_gap=data_gap, established=established
    )

    for correction in liquidity_corrections:
        dedup_flags.append(RiskFlag(level="INFO", category="liquidity", message=correction))

    # A report that lists warnings must never return LOW.
    warnings = [f for f in dedup_flags if f.level in ("HIGH", "MED")]
    warnings.sort(key=lambda f: 0 if f.level == "HIGH" else 1)
    if risk_level == "LOW" and warnings:
        risk_level = "HIGH" if warnings[0].level == "HIGH" else "MEDIUM"

    # Prioritize the most serious reasons in the verdict without changing risk levels
    # or the existing order of the flags array.
    priority: list[str] = []
    if not (established or is_major):
        main_liq = _to_float((pair.get("liquidity") or {}).get("usd")) if pair else None
        on_curve = bool(pair) and pair.get("dexId") in (
            "pumpfun", "meteoradbc", "launchlab", "raydium-launchlab", "boop", "moonshot"
        ) and len(pairs) == 1
        curve_like = bool(pair) and pair.get("dexId") in (
            "pumpfun", "meteoradbc", "launchlab", "raydium-launchlab", "boop", "moonshot"
        )
        if pair and not on_curve and not (curve_like and main_liq is None) and liq is not None and liq < 1000:
            priority.extend(
                f.message for f in warnings
                if f.category == "liquidity" and f.message.startswith("Liquidity is only ")
            )
        insider_count = (rc.get("graphInsidersDetected") or 0) if rc else 0
        if insider_count >= 20 and (age_sec is None or age_sec < 7 * 86400):
            priority.extend(
                f.message for f in warnings
                if f.category == "holders" and "insider-linked wallets detected" in f.message
            )

    def verdict_reasons(level: str) -> list[str]:
        reasons = [f.message for f in dedup_flags if f.level == level]
        # The API classifies both priority warnings above as HIGH.
        ordered = [r for r in priority if r in reasons]
        return list(dict.fromkeys(ordered + reasons))[:2]

    if risk_level == "UNKNOWN":
        verdict = "UNKNOWN — no on-chain or market data found for this mint"
    elif risk_level == "HIGH":
        top_reasons = verdict_reasons("HIGH")
        verdict = "HIGH RISK — " + "; ".join(top_reasons)
    elif risk_level == "MEDIUM":
        top_reasons = verdict_reasons("MED")
        verdict = "MEDIUM RISK — " + ("; ".join(top_reasons) if top_reasons else "partial data gap")
    else:
        verdict = "LOW RISK — no listed red flags detected"

    return TokenSafetyReport(
        mint=mint,
        symbol=sym_clean,
        name=name_clean,
        risk_score=risk_score,
        risk_level=risk_level,
        verdict=verdict,
        flags=dedup_flags,
        token_2022_traps=traps,
        authorities=AuthoritiesInfo(
            mint_authority=ma_addr,
            mint_authority_revoked=ma_revoked,
            freeze_authority=fa_addr,
            freeze_authority_revoked=fa_revoked,
            token_program=token_program,
        ),
        liquidity_usd=round(liq, 2) if liq is not None else None,
        market_cap_usd=round(mcap, 2) if mcap is not None else None,
        top_holders_pct=top10_pct,
        top_holder_pct=top1_pct,
        lp_locked_pct=lp_locked_pct,
        price_usd=price_usd,
        pair_age_seconds=round(age_sec, 1) if age_sec is not None else None,
        established=established,
        scanned_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        sources=sources,
        cached=cached,
        liquidity_scope=(
            "all_base_pools" if pair else ("rugcheck_total" if liq is not None else None)
        ),
        pool_count=len(pairs),
        main_pair_address=pair.get("pairAddress") if pair else None,
        main_dex=pair.get("dexId") if pair else None,
        main_pair_liquidity_usd=_to_float((pair.get("liquidity") or {}).get("usd")) if pair else None,
        volume_24h_usd=round(sum(_pair_vol(x) for x in pairs), 2) if pairs else None,
        main_pair_volume_24h_usd=_to_float((pair.get("volume") or {}).get("h24")) if pair else None,
        excluded_holder_accounts=len(excluded_holders),
        lp_unverified_liquidity_usd=lp_unverified_liquidity_usd,
        lp_lock_note=lp_lock_note,
    )


def fetch_raw_token_data(mint: str) -> dict[str, Any]:
    data: dict[str, Any] = {"mint": mint, "errors": [], "sources": []}
    try:
        rc = _http_get_json(RUGCHECK_URL.format(mint))
        data["rc"] = rc
        if rc is not None:
            data["sources"].append("rugcheck")
        else:
            data["errors"].append("RugCheck has no report for this mint")
    except Exception as e:
        data["rc"] = None
        data["errors"].append(f"RugCheck: {e}")

    try:
        dx = _http_get_json(DEXSCREENER_URL.format(mint)) or {}
        strict = [
            p for p in (dx.get("pairs") or [])
            if isinstance(p, dict) and p.get("chainId") == "solana"
            and (p.get("baseToken") or {}).get("address") == mint
        ]
        pairs = select_pairs(mint, strict)
        data["pairs"] = pairs
        if pairs:
            data["sources"].append("dexscreener")
    except Exception as e:
        data["pairs"] = []
        data["errors"].append(f"DexScreener: {e}")

    try:
        t22 = fetch_token_program_info(mint)
        data["t22"] = t22
        if t22 is not None:
            data["sources"].append("solana_rpc")
    except Exception:
        data["t22"] = None

    if data["rc"] is None:
        try:
            hel = fetch_helius_basic(mint)
            data["helius"] = hel
            if hel is not None and "helius_rpc" not in data["sources"]:
                data["sources"].append("helius_rpc")
        except Exception:
            data["helius"] = None

    rc_data = data.get("rc") or {}
    hel_data = data.get("helius") or {}
    holders = rc_data.get("topHolders") or hel_data.get("topHolders") or []
    if holders:
        try:
            data["owner_kinds"], data["acct_owner"] = classify_holder_owners(holders)
        except Exception:
            data["owner_kinds"], data["acct_owner"] = None, {}

    return data


def scan_token(
    mint: str,
    *,
    force_refresh: bool = False,
    record_to_memory: bool = True,
    memory_source: str = "rugscan-api",
) -> TokenSafetyReport:
    """Validate mint, fetch live data (with 60s TTL cache), analyze, and write-through to shared memory."""
    mint = (mint or "").strip()
    if not is_valid_mint(mint):
        raise ValueError(f"Invalid Solana base58 mint address: {mint!r}")

    now = time.time()
    if not force_refresh:
        with _cache_lock:
            entry = _report_cache.get(mint)
            if entry and (now - entry[0]) < CACHE_TTL:
                return entry[1].model_copy(update={"cached": True})

    raw = fetch_raw_token_data(mint)
    report = analyze_raw_data(raw, cached=False)

    with _cache_lock:
        _report_cache[mint] = (now, report)
        if len(_report_cache) > 500:
            oldest = sorted(_report_cache, key=lambda k: _report_cache[k][0])[:100]
            for k in oldest:
                _report_cache.pop(k, None)

    if record_to_memory:
        memory_bridge.record_scan(report, source=memory_source)

    return report
