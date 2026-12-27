"""Real stdio MCP proxy that sits between an MCP client and server.

Inspects every JSON-RPC tool call on the wire in real time, blocking
malicious ones before they reach the downstream MCP server.

Usage (Claude Desktop config):
    {
        "mcpServers": {
            "filesystem": {
                "command": "python",
                "args": ["-m", "mcp_monitor.proxy.stdio_proxy",
                         "--", "npx", "-y",
                         "@modelcontextprotocol/server-filesystem", "/tmp"]
            }
        }
    }
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from mcp_monitor.audit.log import AuditLog
from mcp_monitor.detectors.prompt_injection import PromptInjectionDetector
from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.production.rate_limiter import RateLimiter
from mcp_monitor.protocol.jsonrpc import JSONRPCError, MCPJSONRPCAdapter
from mcp_monitor.protocol.strict_json import decode

logger = logging.getLogger(__name__)
FRAME_LIMIT = 1024 * 1024


# ---------------------------------------------------------------------------
# Decision types
# ---------------------------------------------------------------------------


class Decision(str, Enum):
    """Explicit security enforcement decision."""

    ALLOW = "allow"
    BLOCK = "block"
    INDETERMINATE = "indeterminate"


@dataclass
class InspectionResult:
    """Result of inspecting a JSON-RPC message."""

    decision: Decision
    reason: str
    matched_patterns: list[str]
    request_id: int | str | None = None
    detector_errors: list[str] = None

    def __post_init__(self):
        if self.detector_errors is None:
            self.detector_errors = []

    @property
    def action(self) -> str:
        """Backward compatibility: return decision value as string."""
        return self.decision.value


# ---------------------------------------------------------------------------
# Transport protocol (injectable for testing)
# ---------------------------------------------------------------------------


class Transport(Protocol):
    """Protocol for downstream MCP server communication."""

    async def send(self, data: bytes) -> None:
        """Send raw bytes to the downstream server."""
        ...

    async def receive(self) -> bytes:
        """Receive a complete JSON-RPC message from the downstream server."""
        ...

    async def start(self) -> None:
        """Start the transport (e.g., launch subprocess)."""
        ...

    async def stop(self) -> None:
        """Stop the transport (e.g., kill subprocess)."""
        ...


class SubprocessTransport:
    """Real transport that launches a subprocess and communicates via stdio."""

    MAX_FRAME_BYTES = FRAME_LIMIT

    def __init__(self, command: list[str]) -> None:
        self.receipt_session = uuid.uuid4().hex
        self.command = command
        self._process: asyncio.subprocess.Process | None = None
        self._read_buffer: bytes = b""

    async def start(self) -> None:
        """Launch the downstream MCP server subprocess."""
        self._process = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env={
                **{k: v for k, v in os.environ.items() if not k.startswith("MCP_")},
                "GATEWAY_RECEIPT_SESSION": self.receipt_session,
            },
        )

    async def stop(self) -> None:
        """Terminate the downstream server."""
        if self._process and self._process.returncode is None:
            self._process.terminate()
            try:
                await asyncio.wait_for(self._process.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                self._process.kill()
                await asyncio.wait_for(self._process.wait(), timeout=5.0)

    async def send(self, data: bytes) -> None:
        """Send raw bytes to the downstream server's stdin."""
        if not self._process or self._process.returncode is not None or not self._process.stdin:
            raise RuntimeError("Downstream unavailable")
        if self._process.stdin:
            self._process.stdin.write(data)
            await self._process.stdin.drain()

    async def receive(self) -> bytes:
        """Read a complete JSON-RPC message from downstream stdout.

        MCP uses newline-delimited JSON over stdio.
        """
        if not self._process or not self._process.stdout:
            raise RuntimeError("Transport not started")

        while True:
            # Check if we have a complete line in buffer
            newline_pos = self._read_buffer.find(b"\n")
            if newline_pos > self.MAX_FRAME_BYTES:
                raise RuntimeError("Downstream frame limit exceeded")
            if newline_pos != -1:
                line = self._read_buffer[:newline_pos]
                self._read_buffer = self._read_buffer[newline_pos + 1 :]
                if line.strip():
                    return line.strip()
                continue

            # Read more data
            chunk = await self._process.stdout.read(8192)
            if not chunk:
                raise RuntimeError("Downstream server closed stdout")
            self._read_buffer += chunk
            if len(self._read_buffer.partition(b"\n")[0]) > self.MAX_FRAME_BYTES:
                raise RuntimeError("Downstream frame limit exceeded")


# ---------------------------------------------------------------------------
# Core inspection function
# ---------------------------------------------------------------------------

# Module-level shared instances for stateless usage
_adapter = MCPJSONRPCAdapter()
_detector = PromptInjectionDetector(enable_ml=False)


def inspect_message(raw_message: str | bytes | dict) -> InspectionResult:
    """Parse a JSON-RPC message, extract tool calls, run detection.

    Returns an allow/block decision with reason.

    Parameters
    ----------
    raw_message : str | bytes | dict
        The raw JSON-RPC message to inspect.

    Returns
    -------
    InspectionResult
        Decision with decision (Decision.ALLOW/Decision.BLOCK/Decision.INDETERMINATE),
        reason, and matched patterns.
    """
    # Parse the message
    if isinstance(raw_message, str | bytes):
        try:
            parsed_data = decode(raw_message)
        except (json.JSONDecodeError, ValueError) as e:
            return InspectionResult(
                decision=Decision.BLOCK,
                reason=f"Invalid JSON: {e}",
                matched_patterns=["malformed_jsonrpc"],
            )
    else:
        parsed_data = raw_message

    if isinstance(parsed_data, list):
        if not parsed_data:
            return InspectionResult(Decision.BLOCK, "Empty JSON-RPC batch", ["malformed_jsonrpc"])
        for item in parsed_data:
            result = inspect_message(item)
            if result.decision != Decision.ALLOW:
                return result
        return InspectionResult(Decision.ALLOW, "Batch passed inspection", [])

    # Check if it's a dict with a method — i.e., a request
    if not isinstance(parsed_data, dict):
        return InspectionResult(
            decision=Decision.BLOCK,
            reason="Not a JSON-RPC request object",
            matched_patterns=["malformed_jsonrpc"],
        )

    method = parsed_data.get("method")
    request_id = parsed_data.get("id")

    # Only inspect tools/call messages
    if method != "tools/call":
        return InspectionResult(
            decision=Decision.ALLOW,
            reason=f"Non-tool-call method: {method}",
            matched_patterns=[],
            request_id=request_id,
        )

    # Extract tool call using the adapter
    try:
        tool_calls = _adapter.parse_message(parsed_data)
    except JSONRPCError as e:
        return InspectionResult(
            decision=Decision.BLOCK,
            reason=f"Malformed tool call: {e.message}",
            matched_patterns=["malformed_jsonrpc"],
            request_id=request_id,
        )

    # Run detection on each tool call
    all_matched: list[str] = []
    detector_errors: list[str] = []
    for tool_call in tool_calls:
        internal = tool_call.to_internal_format()
        try:
            detected, patterns = _detector.detect(internal)
        except Exception as exc:
            detector_errors.append(f"prompt_injection: {exc}")
            return InspectionResult(
                decision=Decision.INDETERMINATE,
                reason=f"Detector failed: {exc}",
                matched_patterns=[],
                request_id=request_id,
                detector_errors=detector_errors,
            )
        if detected:
            all_matched.extend(patterns)

    if all_matched:
        return InspectionResult(
            decision=Decision.BLOCK,
            reason=f"Prompt injection detected: {', '.join(all_matched)}",
            matched_patterns=all_matched,
            request_id=request_id,
        )

    return InspectionResult(
        decision=Decision.ALLOW,
        reason="Tool call passed security inspection",
        matched_patterns=[],
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# JSON-RPC error response builder
# ---------------------------------------------------------------------------


def _build_error_response(
    request_id: int | str | None,
    code: int,
    message: str,
    data: Any = None,
) -> bytes:
    """Build a JSON-RPC 2.0 error response."""
    response: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message,
        },
    }
    if data is not None:
        response["error"]["data"] = data
    return json.dumps(response).encode("utf-8") + b"\n"


# ---------------------------------------------------------------------------
# StdioMCPProxy
# ---------------------------------------------------------------------------


def _classify_response(raw: bytes, ids: list, batch: bool) -> str:
    if len(raw) > FRAME_LIMIT:
        raise ValueError("Oversize response")
    parsed = decode(raw)
    if isinstance(parsed, list) != batch:
        raise ValueError("Wrong response shape")
    outstanding = set(ids)
    failed = False
    for item in parsed if batch else [parsed]:
        if (
            not isinstance(item, dict)
            or item.get("jsonrpc") != "2.0"
            or type(item.get("id")) not in (str, int)
            or item["id"] not in outstanding
            or ("error" in item) == ("result" in item)
            or "method" in item
        ):
            raise ValueError("Uncorrelated response")
        outstanding.remove(item["id"])
        if "error" in item:
            error = item["error"]
            if (
                not isinstance(error, dict)
                or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)
            ):
                raise ValueError("Invalid RPC error")
            failed = True
        else:
            result = item["result"]
            if not isinstance(result, dict) or not isinstance(result.get("isError", False), bool):
                raise ValueError("Invalid MCP result")
            failed |= result.get("isError", False)
    if outstanding:
        raise ValueError("Incomplete response")
    return "reported_failure" if failed else "result_received"


class StdioMCPProxy:
    """Real-time stdio MCP proxy that inspects and blocks malicious tool calls.

    Sits between an MCP client (e.g., Claude Desktop) and a downstream MCP
    server, reading JSON-RPC messages from stdin, inspecting tools/call
    requests for prompt injection, and either blocking or forwarding them.

    Parameters
    ----------
    command : list[str]
        The downstream MCP server command to launch.
        E.g., ['npx', '-y', '@modelcontextprotocol/server-filesystem', '/tmp']
    transport : Transport | None
        Injectable transport for testing. If None, uses SubprocessTransport.
    detector : PromptInjectionDetector | None
        Injectable detector. If None, uses default regex-only detector.
    """

    # Custom JSON-RPC error code for security blocks
    SECURITY_BLOCK_CODE = -32001

    def __init__(
        self,
        command: list[str],
        *,
        transport: Transport | None = None,
        detector: PromptInjectionDetector | None = None,
        rate_limiter: RateLimiter | None = None,
        tool_calls_per_minute: int = 300,
        server_id: str = "local",
        policy_engine: PolicyEngine | None = None,
        strict_mcp_methods: bool = False,
        audit_log: AuditLog | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        if os.environ.get("MCP_ENV", "").strip().lower() == "production":
            raise ValueError(
                "Legacy stdio proxy cannot enforce host isolation; production construction refused"
            )
        if not isinstance(server_id, str) or not server_id:
            raise ValueError("Trusted server_id must be a nonempty string")
        self._server_id = server_id
        self._policy_engine = policy_engine or PolicyEngine(allowed_servers={server_id})
        if not isinstance(strict_mcp_methods, bool):
            raise ValueError("strict_mcp_methods must be a boolean")
        if strict_mcp_methods and getattr(self._policy_engine, "allowed_tools", None) is None:
            raise ValueError("Strict MCP methods require a trusted tool allowlist")
        self._strict_mcp_methods = strict_mcp_methods
        self._lock = asyncio.Lock()
        self._timeout = timeout_seconds
        self._failed = False
        if audit_log is None:
            default = Path.home() / ".mcp-monitor" / f"stdio-{uuid.uuid4().hex}.jsonl"
            audit_log = AuditLog(os.environ.get("MCP_STDIO_AUDIT_PATH") or str(default))
        if not audit_log.verify_chain()[0]:
            raise ValueError("Invalid stdio audit chain")
        self.audit = audit_log
        self.command = command
        self._transport = transport or SubprocessTransport(command)
        self._receipt_session = (
            self._transport.receipt_session
            if isinstance(self._transport, SubprocessTransport)
            else uuid.uuid4().hex
        )
        self._detector = detector or PromptInjectionDetector(enable_ml=False)
        self._adapter = MCPJSONRPCAdapter()
        # Rate limit tool calls at the proxy layer (separate from production/ server rate limiter).
        # Default: 300 tool calls/minute, burst up to 300. Reduces DoS risk and
        # limits blast radius if an agent is compromised or stuck in a loop.
        self._rate_limiter = rate_limiter or RateLimiter(
            tokens_per_minute=tool_calls_per_minute,
            burst_size=tool_calls_per_minute,
        )
        self._running = False
        self._stats = {"allowed": 0, "blocked": 0, "passthrough": 0, "rate_limited": 0}

    @property
    def stats(self) -> dict[str, int]:
        """Return proxy statistics."""
        return dict(self._stats)

    async def start(self) -> None:
        """Start the proxy: launch downstream server."""
        await self._transport.start()
        self._running = True
        logger.info("MCP proxy started")

    async def stop(self) -> None:
        """Stop the proxy and downstream server."""
        self._running = False
        await self._transport.stop()
        logger.info("MCP proxy stopped. Stats: %s", self._stats)

    @property
    def session_failed(self) -> bool:
        """A failed exchange or outcome write requires a new session."""
        return self._failed

    async def handle_message(self, raw_message: bytes) -> bytes:
        """Serialize one exchange. A timeout invalidates this stream permanently."""
        async with self._lock:
            if self._failed:
                raise RuntimeError(
                    "Stdio session must be restarted after uncertain downstream exchange"
                )
            try:
                return await self._exchange(raw_message)
            except BaseException:
                self._failed = True
                raise

    async def _exchange(self, raw_message: bytes) -> bytes:
        correlation = uuid.uuid4().hex

        request_tags: list[str | None] = []

        def record(event: str, **fields: Any) -> None:
            self.audit.append(
                event,
                {
                    "correlation": correlation,
                    "server": self._server_id,
                    "session": self._receipt_session,
                    "request_tags": request_tags,
                    **fields,
                },
            )

        def invalid(code: int, reason: str) -> bytes:
            self._stats["blocked"] += 1
            record("stdio_decision", decision="denied", reason=reason, execution="not_forwarded")
            return _build_error_response(None, code, reason).rstrip(b"\n")

        if len(raw_message) > FRAME_LIMIT or b"\n" in raw_message.rstrip(b"\r\n"):
            return invalid(-32600, "Invalid frame")
        try:
            parsed = decode(raw_message)
        except (ValueError, RecursionError):
            return invalid(-32700, "Invalid JSON")
        batch = isinstance(parsed, list)
        messages = parsed if batch else [parsed]
        if not messages or len(messages) > 128:
            return invalid(-32600, "Invalid batch")
        ids = []
        for m in messages:
            if (
                not isinstance(m, dict)
                or m.get("jsonrpc") != "2.0"
                or "result" in m
                or "error" in m
            ):
                return invalid(-32600, "Invalid JSON-RPC request")
            if not isinstance(m.get("method"), str):
                code = self.SECURITY_BLOCK_CODE if self._strict_mcp_methods else -32600
                return invalid(code, "Invalid method")
            if "id" in m:
                if type(m["id"]) not in (str, int) or m["id"] in ids:
                    return invalid(-32600, "Invalid or duplicate request ID")
                ids.append(m["id"])

        request_tags = [
            self.audit.receipt_tag(self._receipt_session, m["id"]) if "id" in m else None
            for m in messages
        ]

        def errors(code: int, text: str, data: dict | None = None) -> bytes:
            responses = [_build_error_response(i, code, text, data).rstrip(b"\n") for i in ids]
            if not responses:
                return b""
            return b"[" + b",".join(responses) + b"]" if batch else responses[0]

        supported = {
            "initialize",
            "ping",
            "tools/list",
            "tools/call",
            "notifications/initialized",
            "notifications/cancelled",
        }
        tool_count = 0
        for position, message in enumerate(messages):
            method = message["method"]
            if self._strict_mcp_methods and (
                method not in supported or method.startswith("notifications/") == ("id" in message)
            ):
                self._stats["blocked"] += 1
                record(
                    "stdio_decision",
                    decision="denied",
                    reason="unsupported_method_or_id",
                    position=position,
                    execution="not_forwarded",
                )
                return errors(self.SECURITY_BLOCK_CODE, "Security: Unsupported MCP method denied")
            if method != "tools/call":
                continue
            tool_count += 1
            if not self._rate_limiter.allow():
                self._stats["rate_limited"] += 1
                record(
                    "stdio_decision",
                    decision="denied",
                    reason="rate_limited",
                    position=position,
                    execution="not_forwarded",
                )
                return errors(-32029, "Security: tool call rate limit exceeded")
            result = self._inspect(message)
            if result.decision != Decision.ALLOW:
                self._stats["blocked"] += 1
                uncertain = result.decision == Decision.INDETERMINATE
                reason = (
                    result.matched_patterns[0]
                    if result.matched_patterns and result.matched_patterns[0].startswith("DENY_")
                    else "inspection"
                )
                record(
                    "stdio_decision",
                    decision="indeterminate" if uncertain else "denied",
                    reason=reason,
                    position=position,
                    execution="not_forwarded",
                )
                return errors(
                    self.SECURITY_BLOCK_CODE,
                    "Security: Detector failure - failing closed"
                    if uncertain
                    else f"Security: {result.reason}",
                    {"patterns": result.matched_patterns},
                )

        # The policy unit is the whole frame. Persist intent before sending any bytes.
        record(
            "stdio_decision",
            decision="allowed" if tool_count else "passthrough",
            members=len(messages),
            tools=tool_count,
            execution="unknown",
        )

        async def forward() -> bytes:
            await self._transport.send(raw_message.rstrip(b"\r\n") + b"\n")
            return await self._transport.receive() if ids else b""

        try:
            response = await asyncio.wait_for(forward(), self._timeout)
            if not ids:
                outcome = "sent_without_response"
            else:
                outcome = _classify_response(response, ids, batch)
        except asyncio.CancelledError:
            record("stdio_outcome", execution="unknown", reason="cancelled")
            raise
        except Exception:
            self._failed = True
            record("stdio_outcome", execution="unknown", reason="transport_or_protocol")
            return errors(-32603, "Downstream outcome unknown")
        self._stats["allowed" if tool_count else "passthrough"] += 1
        try:
            record("stdio_outcome", execution=outcome)
        except (OSError, RuntimeError):
            # The caller needs the validated reply to avoid repeating an effect.
            # The durable intent remains unknown until separately reconciled.
            self._failed = True
            self._running = False
            logger.error("Outcome persistence failed. Session stopped. Reconcile receipts.")
        return response

    def _inspect(self, parsed: dict[str, Any]) -> InspectionResult:
        """Run security inspection on a parsed JSON-RPC tools/call message."""
        request_id = parsed.get("id")
        detector_errors: list[str] = []

        try:
            tool_calls = self._adapter.parse_message(parsed)
        except JSONRPCError as e:
            return InspectionResult(
                decision=Decision.BLOCK,
                reason=f"Malformed tool call: {e.message}",
                matched_patterns=["malformed_jsonrpc"],
                request_id=request_id,
            )

        if len(tool_calls) != 1:
            return InspectionResult(Decision.BLOCK, "Ambiguous tool call", ["malformed_jsonrpc"])
        all_matched: list[str] = []
        for tool_call in tool_calls:
            try:
                decision = self._policy_engine.evaluate(
                    {
                        "name": tool_call.name,
                        "server_id": self._server_id,
                        "arguments": tool_call.arguments,
                    }
                )
                if decision.allowed and getattr(self._policy_engine, "allowed_tools", None) is None:
                    return InspectionResult(
                        Decision.BLOCK, "Missing tool allowlist", ["DENY_DEFAULT"]
                    )
                if not decision.allowed:
                    return InspectionResult(
                        decision=Decision.BLOCK,
                        reason=f"Policy denied: {decision.reason_code.value}",
                        matched_patterns=[decision.reason_code.value],
                        request_id=request_id,
                    )
            except Exception:
                logger.error("Policy evaluation failed closed")
                return InspectionResult(
                    decision=Decision.INDETERMINATE,
                    reason="Policy engine failure",
                    matched_patterns=["policy_engine_failure"],
                    request_id=request_id,
                )
            if set(parsed["params"]) - {"name", "arguments", "_meta"}:
                return InspectionResult(
                    Decision.BLOCK, "Ambiguous tool call", ["malformed_jsonrpc"]
                )
            internal = tool_call.to_internal_format()
            try:
                detected, patterns = self._detector.detect(internal)
            except Exception as exc:
                logger.error("Prompt injection detector failed")
                detector_errors.append(f"prompt_injection: {exc}")
                # Fail-closed: treat detector failure as INDETERMINATE
                return InspectionResult(
                    decision=Decision.INDETERMINATE,
                    reason=f"Detector failed: {exc}",
                    matched_patterns=[],
                    request_id=request_id,
                    detector_errors=detector_errors,
                )
            if detected:
                all_matched.extend(patterns)

        if all_matched:
            return InspectionResult(
                decision=Decision.BLOCK,
                reason=f"Prompt injection detected: {', '.join(all_matched)}",
                matched_patterns=all_matched,
                request_id=request_id,
            )

        return InspectionResult(
            decision=Decision.ALLOW,
            reason="Tool call passed security inspection",
            matched_patterns=[],
            request_id=request_id,
        )

    async def run(self) -> None:
        """Main event loop: read from stdin, process, write to stdout.

        This is the entry point for running the proxy as a standalone process.
        """
        await self.start()

        try:
            reader = asyncio.StreamReader(limit=FRAME_LIMIT + 1)
            protocol = asyncio.StreamReaderProtocol(reader)
            await asyncio.get_event_loop().connect_read_pipe(lambda: protocol, sys.stdin.buffer)

            while self._running:
                try:
                    line = await reader.readline()
                except ValueError:
                    # An oversized, possibly incomplete frame destroys framing.
                    self.audit.append(
                        "stdio_decision",
                        {
                            "correlation": uuid.uuid4().hex,
                            "server": self._server_id,
                            "decision": "denied",
                            "reason": "Invalid frame",
                            "execution": "not_forwarded",
                        },
                    )
                    sys.stdout.buffer.write(_build_error_response(None, -32600, "Invalid frame"))
                    sys.stdout.buffer.flush()
                    break
                if not line:
                    break  # EOF

                line = line.removesuffix(b"\n").removesuffix(b"\r")
                if not line:
                    continue

                response = await self.handle_message(line)
                if response:
                    sys.stdout.buffer.write(response + b"\n")
                    sys.stdout.buffer.flush()

        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await self.stop()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Run the proxy from the command line.

    Usage: python -m mcp_monitor.proxy.stdio_proxy -- <server_command> [args...]
    """
    parser = argparse.ArgumentParser(description="Policy-enforced MCP stdio proxy")
    parser.add_argument("--server-id", default="local", help="Operator-trusted server identity")
    parser.add_argument(
        "--allow-tool", action="append", default=[], help="Exact allowed tool name (repeatable)"
    )
    parser.add_argument(
        "--allow-egress-host", action="append", default=[], help="Explicit allowed destination host"
    )
    args = sys.argv[1:]
    if "--" not in args:
        parser.error("Specify explicit tool allowlist and downstream command after --")
    separator = args.index("--")
    options = parser.parse_args(args[:separator])
    command = args[separator + 1 :]
    if not command or not options.allow_tool:
        parser.error("A downstream command and at least one --allow-tool are required")
    if os.environ.get("MCP_ENV", "").strip().lower() == "production":
        parser.error(
            "Legacy stdio CLI has no OS containment; use reviewed offline sandbox integration"
        )
    policy = PolicyEngine(
        allowed_servers={options.server_id},
        allowed_tools=set(options.allow_tool),
        allowed_egress_hosts=set(options.allow_egress_host),
    )
    proxy = StdioMCPProxy(
        command, server_id=options.server_id, policy_engine=policy, strict_mcp_methods=True
    )
    asyncio.run(proxy.run())


if __name__ == "__main__":
    main()
