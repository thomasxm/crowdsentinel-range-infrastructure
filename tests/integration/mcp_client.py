"""Minimal MCP Streamable-HTTP client for driving the CrowdSentinel MCP server in E2E tests.

Ported from the throwaway investigation client so the P1-P4 profile verification is a
COMMITTED, re-runnable artifact rather than scratchpad scripts. The server URL is
configurable via ``RANGE_MCP_URL`` (default ``http://127.0.0.1:8000/mcp/``), matching the
http transport that ``scripts/range-mcp.sh`` starts.

The server speaks JSON-RPC over Streamable HTTP: an ``initialize`` handshake returns an
``mcp-session-id`` header that every later call must echo; tool results come back as an
SSE ``data:`` line whose payload is the JSON-RPC envelope.
"""

from __future__ import annotations

import json
import os

import requests

DEFAULT_URL = "http://127.0.0.1:8000/mcp/"
_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def mcp_url() -> str:
    """The MCP endpoint, from ``RANGE_MCP_URL`` or the http-transport default (trailing slash)."""
    url = os.environ.get("RANGE_MCP_URL", DEFAULT_URL)
    return url if url.endswith("/") else url + "/"


def _parse_sse(text: str):
    """Return the JSON payload of the first SSE ``data:`` line (the server's Streamable-HTTP frame)."""
    for line in text.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip())
    return None


class MCPClient:
    """Tiny synchronous client: initialize once, then ``call(tool, args)``."""

    def __init__(self, url: str | None = None, timeout: float = 30):
        self.url = url or mcp_url()
        self.s = requests.Session()
        r = self.s.post(
            self.url,
            headers=_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "range-e2e", "version": "1"},
                },
            },
            timeout=timeout,
        )
        r.raise_for_status()
        self.session_id = r.headers.get("mcp-session-id")
        self.h = {**_HEADERS, "Mcp-Session-Id": self.session_id or ""}
        self.s.post(
            self.url,
            headers=self.h,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            timeout=timeout,
        )
        self._id = 1

    def _rpc(self, method: str, params: dict | None = None, timeout: float = 180):
        self._id += 1
        r = self.s.post(
            self.url,
            headers=self.h,
            json={
                "jsonrpc": "2.0",
                "id": self._id,
                "method": method,
                "params": params or {},
            },
            timeout=timeout,
        )
        r.raise_for_status()
        return _parse_sse(r.text)

    def call(self, name: str, arguments: dict, timeout: float = 180) -> dict:
        """Invoke a tool; return its parsed JSON result (or ``{"_text": ...}`` for non-JSON)."""
        resp = self._rpc(
            "tools/call", {"name": name, "arguments": arguments}, timeout=timeout
        )
        if not resp or "result" not in resp:
            return {"_error": resp}
        content = resp["result"].get("content", [])
        txt = "".join(c.get("text", "") for c in content if c.get("type") == "text")
        try:
            return json.loads(txt)
        except (ValueError, TypeError):
            return {
                "_text": txt,
                "_structured": resp["result"].get("structuredContent"),
            }

    def threat_hunt_hits(self, index: str, query: str, timeframe_minutes: int) -> int:
        """total_hits from ``threat_hunt_search`` — the number a hunter would see for this query."""
        r = self.call(
            "threat_hunt_search",
            {"index": index, "query": query, "timeframe_minutes": timeframe_minutes},
        )
        if not isinstance(r, dict):
            return 0
        return (r.get("summary") or {}).get("total_hits", 0)


def reachable(timeout: float = 2.0) -> bool:
    """True if an MCP server answers the handshake at ``mcp_url()`` — used to skip E2E cleanly."""
    try:
        MCPClient(timeout=timeout)
        return True
    except Exception:
        return False
