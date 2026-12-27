"""Exercise persistence failures with the real local tool process."""

import asyncio
import json

import pytest

from mcp_monitor.workbench.runtime import AuditLog, execute


def run_append(**options):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "append_note", "arguments": {"text": "added"}},
    }
    return asyncio.run(execute(json.dumps(payload), preset="read-write", **options))


@pytest.mark.parametrize("guarded", [False, True])
def test_disposable_audit_and_terminal_failure(monkeypatch, tmp_path, guarded):
    inherited = tmp_path / "operator.jsonl"
    monkeypatch.setenv("MCP_STDIO_AUDIT_PATH", str(inherited))
    original = AuditLog.append
    destinations = set()
    outcomes = 0

    def append(self, event, data):
        nonlocal outcomes
        destinations.add(self._log_file)
        if event == "stdio_outcome":
            outcomes += 1
            if outcomes == 4:
                raise OSError("tool response audit unavailable")
        return original(self, event, data)

    monkeypatch.setattr(AuditLog, "append", append)
    report = run_append(guarded=guarded, repeats=2)
    assert len(report["tool_state"]["receipts"]) == 1
    assert report["tool_state"]["note"].count("added") == 1
    assert len(report["responses"]) == 1
    assert report["error"] == "SessionStopped"
    assert report["outcome"].startswith("UNKNOWN")
    assert len(destinations) == 2
    assert all(not path.exists() for path in destinations)
    assert not inherited.exists()


def test_final_audit_error_retains_observations(monkeypatch):
    original = AuditLog.append

    def append(self, event, data):
        if event == "execution":
            raise OSError("summary unavailable")
        return original(self, event, data)

    monkeypatch.setattr(AuditLog, "append", append)
    report = run_append()
    assert report["outcome"] == "CONFIRMED_SUCCEEDED"
    assert report["tool_state"]["note"].endswith("added")
    assert len(report["tool_state"]["receipts"]) == 1
    assert report["audit"]["status"] == "WRITE_UNCONFIRMED"
    assert report["audit"]["chain_verified"] is False
    assert report["audit"]["entries"] == []


def test_initialize_send_failure_is_not_a_tool_invocation(monkeypatch):
    from mcp_monitor.workbench.runtime import FixtureTransport

    send = FixtureTransport.send
    sent = []

    async def disconnect(self, data):
        await send(self, data)
        sent.append(json.loads(data)["method"])
        raise OSError("handshake transport lost")

    monkeypatch.setattr(FixtureTransport, "send", disconnect)
    report = run_append()
    assert sent == ["initialize"]
    assert report["tool_state"]["receipts"] == []
    assert report["error"]
    assert report["outcome"] == "NOT_INVOKED"
