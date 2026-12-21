"""Optional read-only background pump.fun launch feed worker.

Polls fresh pump.fun Solana launches every RUGSCAN_PUMPFUN_INTERVAL seconds (default: 300s),
deduplicates via data/pumpfun_seen.json, scans via scanner.py, writes all scans to
/workspace/shared-memory/, and appends HIGH-risk catches to data/pumpfun_catches.jsonl.

Strictly read-only: never posts to X, Telegram, or pump.fun.

Usage:
    python pumpfun_worker.py --once --limit 5
    python pumpfun_worker.py --interval 300 --limit 5
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import signal
import sys
import time

import pumpfun_feed

HERE = os.path.dirname(os.path.abspath(__file__))
CATCHES_PATH = os.path.join(HERE, "data", "pumpfun_catches.jsonl")

_running = True


def _handle_signal(_signum: int, _frame: object) -> None:
    global _running
    _running = False


def run_cycle(limit: int = 5, catches_path: str = CATCHES_PATH) -> dict[str, int]:
    res = pumpfun_feed.refresh_pumpfun_feed(limit=limit, record_to_memory=True)
    high_risk_logged = 0
    if res.newly_scanned > 0:
        os.makedirs(os.path.dirname(catches_path), exist_ok=True)
        with open(catches_path, "a", encoding="utf-8") as f:
            for item in res.items[: res.newly_scanned]:
                if item.report.risk_level == "HIGH":
                    entry = {
                        "logged_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                        "mint": item.mint,
                        "symbol": item.report.symbol,
                        "name": item.report.name,
                        "risk_score": item.report.risk_score,
                        "risk_level": item.report.risk_level,
                        "verdict": item.report.verdict,
                        "token_program": item.report.authorities.token_program,
                        "token_2022_traps": [t.label for t in item.report.token_2022_traps],
                        "discovery_source": item.discovery_source,
                    }
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    high_risk_logged += 1
    return {
        "newly_scanned": res.newly_scanned,
        "high_risk_logged": high_risk_logged,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only background pump.fun launch feed worker")
    parser.add_argument(
        "--interval",
        type=int,
        default=int(os.environ.get("RUGSCAN_PUMPFUN_INTERVAL", "300")),
        help="Polling interval in seconds (default: 300)",
    )
    parser.add_argument("--limit", type=int, default=5, help="Max new mints to scan per cycle (default: 5)")
    parser.add_argument("--once", action="store_true", help="Run a single poll cycle and exit")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    while _running:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        try:
            stats = run_cycle(limit=args.limit)
            print(
                f"[{ts}] pumpfun_worker cycle ok: newly_scanned={stats['newly_scanned']} "
                f"high_risk_logged={stats['high_risk_logged']}",
                flush=True,
            )
        except Exception as e:
            print(f"[{ts}] pumpfun_worker cycle error: {e}", file=sys.stderr, flush=True)

        if args.once:
            break

        for _ in range(max(1, args.interval)):
            if not _running:
                break
            time.sleep(1)


if __name__ == "__main__":
    main()
