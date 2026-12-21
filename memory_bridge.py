"""Non-blocking write-through spool + safe Chroma query bridge to /workspace/shared-memory."""
from __future__ import annotations

import datetime
import fcntl
import json
import os
import queue
import subprocess
import threading
from typing import Any, Optional

from models import TokenSafetyReport

SHARED_DIR = os.environ.get("RUGSCAN_MEMORY_DIR", "/workspace/shared-memory")
SPOOL_DIR = os.path.join(SHARED_DIR, "spool")
SPOOL_FILE = os.path.join(SPOOL_DIR, "incoming.jsonl")
MEM_CLI = os.path.join(SHARED_DIR, "mem")

_q: queue.Queue[str] = queue.Queue(maxsize=2000)
_writer_thread: Optional[threading.Thread] = None
_writer_lock = threading.Lock()


def hook_enabled() -> bool:
    try:
        if os.environ.get("RUGSCAN_API_MEMORY_HOOK", "1") == "0":
            return False
        return os.path.isdir(SHARED_DIR)
    except Exception:
        return False


def _append_spool_line(line: str) -> None:
    os.makedirs(SPOOL_DIR, exist_ok=True)
    lock_path = os.path.join(SPOOL_DIR, "spool.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o664)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with open(SPOOL_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _writer_loop() -> None:
    while True:
        try:
            line = _q.get()
            try:
                _append_spool_line(line)
            except Exception:
                pass
            finally:
                _q.task_done()
        except Exception:
            pass


def _ensure_writer() -> None:
    global _writer_thread
    if _writer_thread is None or not _writer_thread.is_alive():
        with _writer_lock:
            if _writer_thread is None or not _writer_thread.is_alive():
                _writer_thread = threading.Thread(
                    target=_writer_loop, name="rugscan-api-mem-spool", daemon=True
                )
                _writer_thread.start()


def build_spool_record(report: TokenSafetyReport, source: str = "rugscan-api") -> dict[str, Any]:
    now = datetime.datetime.now(datetime.timezone.utc)
    bits = [
        f"RugScan API scan: ${report.symbol} ({report.name}) CA {report.mint}. "
        f"Verdict {report.risk_level} (score {report.risk_score}/100)."
    ]
    if report.top_holder_pct is not None:
        bits.append(f"Top holder {report.top_holder_pct:.1f}% of supply.")
    if report.top_holders_pct is not None:
        bits.append(f"Top 10 holders {report.top_holders_pct:.1f}%.")
    if report.lp_locked_pct is not None:
        bits.append(f"LP locked {report.lp_locked_pct:.1f}%.")
    if report.token_2022_traps:
        traps = ", ".join(t.label for t in report.token_2022_traps[:4])
        bits.append(f"Token-2022 traps: {traps}.")
    key_flags = [f.message for f in report.flags if f.level in ("HIGH", "MED")][:4]
    if key_flags:
        bits.append("Flags: " + "; ".join(key_flags))

    meta: dict[str, Any] = {
        "ca": report.mint,
        "symbol": report.symbol,
        "name": report.name,
        "score": report.risk_level,
        "risk_score": report.risk_score,
        "top_holder_pct": round(report.top_holder_pct, 2) if report.top_holder_pct is not None else None,
        "top10_pct": round(report.top_holders_pct, 2) if report.top_holders_pct is not None else None,
        "lp_locked": round(report.lp_locked_pct, 2) if report.lp_locked_pct is not None else None,
        "liquidity_usd": round(report.liquidity_usd, 2) if report.liquidity_usd is not None else None,
        "token_program": report.authorities.token_program,
        "source": source,
        "timestamp": now.isoformat(timespec="seconds"),
    }
    meta = {k: v for k, v in meta.items() if v is not None}
    return {
        "collection": "rugscan_scans",
        "id": f"{report.mint}:{now.date().isoformat()}",
        "text": " ".join(bits),
        "meta": meta,
    }


def record_scan(report: TokenSafetyReport, source: str = "rugscan-api") -> bool:
    """Queue a scan record for non-blocking append to shared-memory spool. Never raises."""
    try:
        if not hook_enabled():
            return False
        rec = build_spool_record(report, source=source)
        _ensure_writer()
        _q.put_nowait(json.dumps(rec, ensure_ascii=False))
        return True
    except Exception:
        return False


def flush_queue(timeout: float = 2.0) -> None:
    """Wait briefly for in-memory queue items to be flushed to the JSONL spool."""
    try:
        import time
        deadline = time.time() + timeout
        while not _q.empty() and time.time() < deadline:
            time.sleep(0.02)
    except Exception:
        pass


def search_memory(query: str, collection: str = "rugscan_scans", limit: int = 5) -> dict[str, Any]:
    """Query /workspace/shared-memory via the file-locked CLI."""
    if not os.path.isfile(MEM_CLI):
        return {"query": query, "collection": collection, "latency_ms": None, "count": 0, "hits": []}
    allowed = {"all", "rugscan_scans", "x_catches", "team_research"}
    col = collection if collection in allowed else "rugscan_scans"
    n = max(1, min(int(limit), 25))
    cmd = [MEM_CLI, "query", query, "--collection", col, "--n", str(n), "--json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"query": query, "collection": col, "latency_ms": None, "count": 0, "hits": []}
        data = json.loads(proc.stdout)
        hits = data.get("hits") or []
        return {
            "query": query,
            "collection": col,
            "latency_ms": data.get("latency_ms"),
            "count": len(hits),
            "hits": hits,
        }
    except Exception:
        return {"query": query, "collection": col, "latency_ms": None, "count": 0, "hits": []}


def get_memory_stats() -> dict[str, Any]:
    """Fetch shared-memory stats safely via the CLI."""
    if not os.path.isfile(MEM_CLI):
        return {"available": False}
    try:
        proc = subprocess.run([MEM_CLI, "stats"], capture_output=True, text=True, timeout=20, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"available": False, "error": (proc.stderr or "stats failed").strip()[:200]}
        data = json.loads(proc.stdout)
        data["available"] = True
        return data
    except Exception as e:
        return {"available": False, "error": str(e)[:200]}
