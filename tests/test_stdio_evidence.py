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


def test_fsync_failure_requires_reopening_verified_chain(tmp_path, monkeypatch):
    path = str(tmp_path / "chain")
    log = AuditLog(path)

    def fail(fd):
        raise OSError("simulated sync failure")

    with monkeypatch.context() as m:
        m.setattr("os.fsync", fail)
        with pytest.raises(OSError):
            log.append("first", {})
    with pytest.raises(RuntimeError):
        log.append("second", {})
    recovered = AuditLog(path)
    recovered.append("verified recovery", {})
    assert len(recovered) == 2 and recovered.verify_chain()[0]


def test_client_frame_above_default_reader_limit(tmp_path, monkeypatch):
    import io
    import sys
    from types import SimpleNamespace

    p = proxy(tmp_path)
    output = io.BytesIO()

    async def run():
        async def connect(factory, pipe):
            protocol = factory()
            reader = protocol._stream_reader
            reader.feed_data(request(1) + b" " * 70000 + b"\n")
            reader.feed_data(b" " * (1024 * 1024 + 1) + b"\n")
            reader.feed_eof()

        async def start():
            p._running = True

        async def stop():
            p._running = False

        monkeypatch.setattr(p, "start", start)
        monkeypatch.setattr(p, "stop", stop)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO()))
        monkeypatch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
        monkeypatch.setattr(asyncio.get_running_loop(), "connect_read_pipe", connect)
        await p.run()

    asyncio.run(run())
    assert p._transport.sent == [1]
    assert len(output.getvalue().splitlines()) == 2
    assert p.audit.entries[-1].data["decision"] == "denied"


def test_stop_bounds_both_waits(monkeypatch):
    from unittest.mock import Mock

    from mcp_monitor.proxy.stdio_proxy import SubprocessTransport

    child = Mock(returncode=None)
    transport = SubprocessTransport(["fixture"])
    transport._process = child
    timeouts = []

    async def timeout(waiter, timeout):
        timeouts.append(timeout)
        raise asyncio.TimeoutError

    monkeypatch.setattr(asyncio, "wait_for", timeout)
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(transport.stop())
    child.kill.assert_called_once()
    assert len(timeouts) == 2 and all(0 < n <= 5 for n in timeouts)


def test_outcome_write_failure_preserves_validated_reply_and_stops(tmp_path, monkeypatch):
    p = proxy(tmp_path)
    persist = p.audit._persist

    def fail_outcome(entry):
        if entry.event_type == "stdio_outcome":
            raise OSError("simulated disk failure")
        persist(entry)

    monkeypatch.setattr(p.audit, "_persist", fail_outcome)
    reply = json.loads(asyncio.run(p.handle_message(request(17))))
    assert reply["id"] == 17 and "result" in reply
    with pytest.raises(RuntimeError):
        asyncio.run(p.handle_message(request(18)))
    assert p._transport.sent == [17]
    restarted = proxy(tmp_path)
    entry = restarted.audit.entries[-1]
    assert entry.data["execution"] == "unknown"
    tag = restarted.audit.receipt_tag(entry.data["session"], 17)
    assert tag and entry.data["request_tags"] == [tag]
    assert tag != restarted.audit.receipt_tag(entry.data["session"], "17")
    assert tag != restarted.audit.receipt_tag("other-session", 17)


def test_correlate_partial_batch_without_raw_arguments_or_ids(tmp_path):
    p = proxy(tmp_path)
    frames = [json.loads(request("synthetic-id-" + str(n))) for n in [1, 2]]
    asyncio.run(p.handle_message(json.dumps(frames).encode()))
    entry = p.audit.entries[0]
    session = entry.data["session"]
    assert entry.data["request_tags"] == [p.audit.receipt_tag(session, f["id"]) for f in frames]
    assert "synthetic-id" not in str(entry.data) and "private-fixture" not in str(entry.data)
