#!/workspace/rugscan-api/venv/bin/python
"""CLI for managing RugScan API keys (never prints raw keys to stdout).

Usage:
    python manage_keys.py create --label "velvet-partner" --tier partner
    python manage_keys.py list
    python manage_keys.py revoke --id key_xxxxxxxxxxxx
"""
from __future__ import annotations

import argparse
import json
import sys

import auth


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage RugScan API keys (hashed storage, mode 0600)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create", help="Create a new API key and write raw key to chmod-0600 file")
    c.add_argument("--label", required=True, help="Human-readable label (e.g. partner-demo)")
    c.add_argument("--tier", choices=tuple(auth.TIERS.keys()), default="partner", help="Rate-limit tier")

    sub.add_parser("list", help="List stored API keys (metadata only, no secrets)")

    r = sub.add_parser("revoke", help="Revoke an API key by ID")
    r.add_argument("--id", required=True, dest="key_id", help="Key ID to revoke")

    args = parser.parse_args()

    if args.cmd == "create":
        meta, key_path = auth.create_api_key(label=args.label, tier=args.tier)
        print(json.dumps({
            "ok": True,
            "key": meta,
            "raw_key_file": key_path,
            "note": "Raw key written with mode 0600; never logged or printed to stdout.",
        }, indent=2))
    elif args.cmd == "list":
        print(json.dumps({"keys": auth.list_api_keys()}, indent=2))
    elif args.cmd == "revoke":
        ok = auth.revoke_api_key(args.key_id)
        if not ok:
            print(json.dumps({"ok": False, "error": f"Key ID {args.key_id!r} not found"}))
            sys.exit(1)
        print(json.dumps({"ok": True, "revoked_id": args.key_id}))


if __name__ == "__main__":
    main()
