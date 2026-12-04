# SPDX-License-Identifier: Apache-2.0
"""The restricted MCP adapter (RA §5.6)."""
from __future__ import annotations

import asyncio

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from keel_mcp.server import TOOLS, KeelClient, build_server


class ASGIBridge(httpx.BaseTransport):
    """Route the adapter's synchronous httpx calls into the FastAPI TestClient."""

    def __init__(self, client):
        self.client = client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = self.client.request(request.method, str(request.url.raw_path.decode()), content=request.content,
                                headers=dict(request.headers))
        return httpx.Response(r.status_code, content=r.content, headers=r.headers)


def _tools(server) -> list[str]:
    return sorted(t.name for t in asyncio.run(server.list_tools()))


def test_only_non_governance_tools(tmp_path):
    server = build_server(KeelClient("http://127.0.0.1:9", str(tmp_path / "token"), development=True))
    assert _tools(server) == sorted(TOOLS)
    # Phase A (design C26): keel_accept_within_delegation is delegated acceptance, not governance.
    for name in _tools(server):
        if name == "keel_accept_within_delegation":
            continue
        assert not any(word in name for word in ("accept", "grant", "credential", "export"))


def test_unreachable_keel_is_explicit(tmp_path):
    token = tmp_path / "token"
    token.write_text("keel_x")
    token.chmod(0o600)
    server = build_server(KeelClient("http://127.0.0.1:9", str(token), development=True))
    with pytest.raises(ToolError, match="keel_unavailable"):
        asyncio.run(server.call_tool("keel_retrieve", {"question": "q", "purpose": "p"}))


def test_tools_call_the_contract_and_report_blocked(keel, tmp_path):
    token = tmp_path / "token"
    token.write_text(keel.agent)
    token.chmod(0o600)
    client = KeelClient("http://127.0.0.1", str(token), transport=ASGIBridge(keel.client), development=True)
    server = build_server(client)
    who = client.call("GET", "/v1/whoami")
    assert who["principal_type"] == "agent_runtime"
    out = asyncio.run(server.call_tool("keel_ingest", {"collection": "col_product", "item": "from mcp"}))
    assert not out.is_error
    assert keel.change_system("keel://system/checks/grounding", {"questions": [
        {"id": "q_mcp", "question": "q", "expected_refs": ["keel://originals/or_missing"]}]}).status_code == 200
    keel.service.set_health("retrieval", False, "test")
    with pytest.raises(ToolError, match="keel_blocked"):
        asyncio.run(server.call_tool("keel_retrieve", {"question": "q", "purpose": "p"}))
