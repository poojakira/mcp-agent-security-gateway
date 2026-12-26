import asyncio
import json

import pytest

from mcp_monitor.audit.log import AuditLog
from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.proxy.stdio_proxy import StdioMCPProxy


class Transport:
    def __init__(self, mode="ok"):
        self.sent = []
        self.mode = mode

    async def send(self, data):
        self.sent.append(json.loads(data)["id"])

    async def receive(self):
        await asyncio.sleep(1 if self.mode == "timeout" else 0)
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": -1 if self.mode == "wrong" else self.sent[-1],
                "result": {"isError": self.mode == "failed"},
            }
        ).encode()


def request(n, tool="read"):
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": n,
            "method": "tools/call",
            "params": {"name": tool, "arguments": {"text": "private-fixture"}},
        }
    ).encode()


def proxy(tmp_path, mode="ok"):
    log = AuditLog(str(tmp_path / "chain"), hmac_key="fixture")
    return StdioMCPProxy(
        ["fixture"],
        transport=Transport(mode),
        audit_log=log,
        timeout_seconds=0.1,
        policy_engine=PolicyEngine(allowed_servers={"local"}, allowed_tools={"read", "shell_exec"}),
    )


def test_serialized_and_reloaded(tmp_path):
    p = proxy(tmp_path)

    async def run():
        return await asyncio.gather(*(p.handle_message(request(n)) for n in range(6)))

    assert [json.loads(x)["id"] for x in asyncio.run(run())] == list(range(6))
    asyncio.run(p.handle_message(request(8, "shell_exec")))
    assert p._transport.sent == list(range(6))
    entries = proxy(tmp_path).audit.entries
    assert len(entries) == 13 and entries[-1].data["decision"] == "denied"
    for first, last in zip(entries[:-1:2], entries[1::2], strict=True):
        assert first.data["correlation"] == last.data["correlation"]
        assert first.data["execution"] == "unknown"
        assert last.data["execution"] == "result_received"
    path = tmp_path / "chain"
    assert "private-fixture" not in path.read_text()
    path.write_text(path.read_text().replace("denied", "allowed"))
    with pytest.raises(ValueError, match="chain"):
        proxy(tmp_path)


@pytest.mark.parametrize(
    "mode,outcome", [("failed", "reported_failure"), ("timeout", "unknown"), ("wrong", "unknown")]
)
def test_execution_is_not_inferred_from_allow(tmp_path, mode, outcome):
    p = proxy(tmp_path, mode)
    response = json.loads(asyncio.run(p.handle_message(request(1))))
    assert p.audit.entries[0].data["decision"] == "allowed"
    assert p.audit.entries[1].data["execution"] == outcome
    if outcome == "unknown":
        assert "error" in response
        with pytest.raises(RuntimeError, match="restarted"):
            asyncio.run(p.handle_message(request(2)))


def test_audit_failure_blocks_before_forward(tmp_path, monkeypatch):
    p = proxy(tmp_path)

    def fail(_):
        raise OSError("unavailable")

    monkeypatch.setattr(p.audit, "_persist", fail)
    with pytest.raises(OSError):
        asyncio.run(p.handle_message(request(1)))
    assert not p._transport.sent and not p.audit.entries


def test_default_deny_and_atomic_invalid_batch(tmp_path):
    p = StdioMCPProxy(
        ["fixture"], transport=Transport(), audit_log=AuditLog(str(tmp_path / "chain"))
    )
    for msg in [request(1), b"[" + request(2) + b"," + request(2) + b"]"]:
        assert "error" in json.loads(asyncio.run(p.handle_message(msg)))
    assert not p._transport.sent and len(p.audit.entries) == 2
