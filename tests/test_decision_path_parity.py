"""Decision parity between the stdio proxy and the HTTP control plane.

The stdio proxy applies the PolicyEngine (tool allowlist and dangerous-tool
denylist). The HTTP ``/v1/inspect_call`` path currently does not. These tests
pin today's behavior so the gap is visible in CI and cannot change silently.

When PD-004 (docs/PRODUCT.md) is implemented, the ``xfail(strict=True)`` tests
will start passing, strict xfail will fail the suite, and whoever fixes the gap
must remove the marker. That is intentional.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.production.config import Config
from mcp_monitor.production.server import ProductionServer
from mcp_monitor.proxy.stdio_proxy import StdioMCPProxy

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "scripts" / "demo_fixture_server.py"
SERVER = "identity-tools"


def _http_server() -> ProductionServer:
    env = {
        "MCP_LISTEN_PORT": "0",
        "MCP_SHADOW_MODE": "false",
        "MCP_LOG_LEVEL": "WARNING",
        "MCP_ALLOW_ANONYMOUS": "false",
        "MCP_ALLOWED_SERVERS": SERVER,
    }
    with patch.dict(os.environ, env):
        return ProductionServer(config=Config())


class AuthorizationGap(AssertionError):
    """A valid HTTP response allowed a tool that the stdio proxy denies."""


def _http_allowed(tool: str) -> bool:
    body = json.dumps({"name": tool, "server_id": SERVER, "arguments": {}}).encode()
    status, result = _http_server()._handle_inspect_call(body, "t" * 32, "s" * 16)
    assert status == 200
    assert isinstance(result.get("allowed"), bool)
    return result["allowed"]


def _stdio_allowed(tool: str, tmp_path: Path) -> bool:
    receipts = tmp_path / "receipts.jsonl"
    proxy = StdioMCPProxy(
        [sys.executable, str(FIXTURE), str(receipts)],
        server_id=SERVER,
        policy_engine=PolicyEngine(allowed_servers={SERVER}, allowed_tools={"lookup_account"}),
    )
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {}},
    }

    async def run() -> dict:
        await proxy.start()
        try:
            return json.loads(await proxy.handle_message(json.dumps(request).encode()))
        finally:
            await proxy.stop()

    return "result" in asyncio.run(run())


@pytest.mark.parametrize("tool", ["shell_exec", "disable_account"])
def test_stdio_denies_unauthorized_tools(tool, tmp_path):
    assert _stdio_allowed(tool, tmp_path) is False


def test_http_rejects_unregistered_server():
    body = json.dumps({"name": "lookup_account", "server_id": "other", "arguments": {}}).encode()
    status, result = _http_server()._handle_inspect_call(body, "t" * 32, "s" * 16)
    assert status == 200 and result["allowed"] is False


@pytest.mark.xfail(
    strict=True,
    raises=AuthorizationGap,
    reason="PD-004: HTTP control plane does not apply the dangerous-tool denylist yet",
)
def test_http_denies_dangerous_tool_like_stdio():
    # Setup, status and response-shape errors raise ordinary exceptions and fail.
    if _http_allowed("shell_exec"):
        raise AuthorizationGap("HTTP allowed shell_exec; stdio denies it")
