"""Official MCP Server for RugScan Solana Token Safety, pump.fun Feed & Shared Memory.

Exposes 3 tools over standard Model Context Protocol (stdio or streamable-http):
  - scan_solana_token(mint: str)
  - get_recent_pumpfun_scans(limit: int = 5, refresh: bool = False)
  - search_rugscan_memory(query: str, limit: int = 5)

Run over stdio (default, for Claude/Cursor/MCP clients):
    /workspace/rugscan-api/venv/bin/python /workspace/rugscan-api/mcp_server.py

Run over streamable-http:
    /workspace/rugscan-api/venv/bin/python /workspace/rugscan-api/mcp_server.py --transport streamable-http --port 8089
"""
from __future__ import annotations

import argparse
from typing import Any

from mcp.server.mcpserver import MCPServer

import memory_bridge
import pumpfun_feed
import scanner

mcp = MCPServer(
    name="rugscan-solana-safety",
    instructions=(
        "Solana token-safety intelligence server powered by RugScan. "
        "Use scan_solana_token to audit any Solana SPL or Token-2022 mint, "
        "get_recent_pumpfun_scans to inspect newly launched pump.fun tokens, "
        "and search_rugscan_memory to recall past RugScan audits and catches."
    ),
)


@mcp.tool()
def scan_solana_token(mint: str) -> dict[str, Any]:
    """Scan a Solana token mint address for rug risks, authorities, Token-2022 traps, LP lock, and holder concentration."""
    if not scanner.is_valid_mint(mint):
        raise ValueError(f"Invalid Solana base58 mint address: {mint!r}")
    report = scanner.scan_token(mint, memory_source="rugscan-mcp")
    return report.model_dump()


@mcp.tool()
def get_recent_pumpfun_scans(limit: int = 5, refresh: bool = False) -> dict[str, Any]:
    """Get recently scanned pump.fun Solana token launches. Set refresh=True to fetch and scan fresh launches live."""
    res = pumpfun_feed.get_recent_pumpfun_items(limit=limit, refresh=refresh)
    return res.model_dump()


@mcp.tool()
def search_rugscan_memory(query: str, limit: int = 5) -> dict[str, Any]:
    """Semantically search RugScan's shared Chroma memory (rugscan_scans & x_catches) for prior token audits."""
    return memory_bridge.search_memory(query=query, collection="rugscan_scans", limit=limit)


def main() -> None:
    parser = argparse.ArgumentParser(description="RugScan Solana Token Safety MCP Server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for HTTP transports")
    parser.add_argument("--port", type=int, default=8089, help="Bind port for HTTP transports")
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
