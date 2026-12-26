#!/usr/bin/env python3
"""Reproducible partner demo for the MCP Agent Security Gateway.

Everything here uses synthetic inputs and the repository's real components:
``StdioMCPProxy`` (policy enforcement on routed traffic), a real subprocess
MCP server (``demo_fixture_server.py``), ``AuditLog`` (hash-chained audit) and
``identity_telemetry`` (privacy-preserving partner events). Nothing is sent to
any external system.

Steps
1. An authorized tool call is forwarded and executes.
2. An unauthorized tool call is denied before it reaches the server.
3. The operator changes policy to allow the second tool.
4. The same call is now allowed, and the decision explains which rule applied.
5. The demo writes each decision to a hash-chained audit log; the chain
   verifies and a tampered copy fails verification. The stdio proxy does not
   write audit entries itself, so integrators must do this step.
6. Each routed call produces a partner telemetry event that contains
   fingerprints, never the raw credential or address. Re-sending the same
   logical event produces the same event fingerprint, so a receiver can drop
   the duplicate.

What this does NOT show: OS-level isolation of the server, protection for
traffic that bypasses the proxy, prompt-injection coverage, or any partner's
detector effectiveness.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

from mcp_monitor.audit.log import AuditLog
from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.production import identity_telemetry as telemetry
from mcp_monitor.proxy.stdio_proxy import StdioMCPProxy

FIXTURE = Path(__file__).with_name("demo_fixture_server.py")
SERVER_ID = "identity-tools"
# Synthetic values only. Never use real credentials, salts or addresses here.
AGENT_CREDENTIAL = "demo-agent-credential-not-a-secret-0001"
TENANT_SALT = "00" * 32
SOURCE_IP = "192.0.2.10"  # RFC 5737 documentation range
AUDIT_KEY = "demo-only-audit-key-not-a-production-secret"


def _call(request_id: int, tool: str, account: str) -> bytes:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": {"account_id": account}},
        }
    ).encode()


def _receipts(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [json.loads(line)["executed"] for line in path.read_text().splitlines() if line]


async def _send(proxy: StdioMCPProxy, raw: bytes) -> dict:
    started = time.perf_counter()
    response = json.loads(await proxy.handle_message(raw))
    response["_latency_ms"] = round((time.perf_counter() - started) * 1000)
    return response


async def _run_with_policy(allowed_tools: set[str], calls, receipts: Path, audit: AuditLog):
    engine = PolicyEngine(allowed_servers={SERVER_ID}, allowed_tools=allowed_tools)
    proxy = StdioMCPProxy(
        [sys.executable, str(FIXTURE), str(receipts)],
        server_id=SERVER_ID,
        policy_engine=engine,
        strict_mcp_methods=True,
    )
    await proxy.start()
    results = []
    try:
        for request_id, tool, account in calls:
            before = len(_receipts(receipts))
            response = await _send(proxy, _call(request_id, tool, account))
            executed = len(_receipts(receipts)) > before
            explanation = engine.evaluate({"name": tool, "server_id": SERVER_ID, "arguments": {}})
            entry = audit.append(
                "tool_call_decision",
                {
                    "request_id": request_id,
                    "tool": tool,
                    "server_id": SERVER_ID,
                    "allowed": "result" in response,
                    "reason_code": explanation.reason_code.value,
                    "matched_rule": explanation.matched_rule,
                    "policy_allowed_tools": sorted(allowed_tools),
                    "executed_at_server": executed,
                },
            )
            event = telemetry.build_event(
                ts=telemetry.iso8601_utc(),
                credential=AGENT_CREDENTIAL,
                endpoint=f"tools/call/{tool}",
                tokens_in=0,
                tokens_out=0,
                latency_ms=response["_latency_ms"],
                status=200 if "result" in response else 403,
                source_ip=SOURCE_IP,
                tenant_salt=TENANT_SALT,
            )
            envelope = telemetry.build_single_event_envelope(
                event=event, event_id=entry.entry_id, tenant_salt=TENANT_SALT
            )
            results.append(
                {
                    "request": {"tool": tool, "account_id": account},
                    "gateway_response": "result" if "result" in response else response["error"],
                    "decision": explanation.to_dict(),
                    "executed_at_server": executed,
                    "audit_entry": {"id": entry.entry_id, "hash": entry.entry_hash[:16]},
                    "partner_event": envelope,
                    "_event_id": entry.entry_id,
                }
            )
    finally:
        await proxy.stop()
    return results


def run_demo() -> dict:
    with tempfile.TemporaryDirectory(prefix="mcp-partner-demo-") as tmp:
        receipts = Path(tmp) / "receipts.jsonl"
        audit_path = Path(tmp) / "audit.jsonl"
        audit = AuditLog(str(audit_path), hmac_key=AUDIT_KEY)

        policy_v1 = {"lookup_account"}
        step1_2 = asyncio.run(
            _run_with_policy(
                policy_v1,
                [(1, "lookup_account", "acct-001"), (2, "disable_account", "acct-001")],
                receipts,
                audit,
            )
        )
        policy_v2 = {"lookup_account", "disable_account"}
        step4 = asyncio.run(
            _run_with_policy(policy_v2, [(3, "disable_account", "acct-001")], receipts, audit)
        )

        chain_ok, broken_at = audit.verify_chain()
        lines = audit_path.read_text().splitlines()
        tampered = json.loads(lines[1])
        tampered["data"]["allowed"] = True  # pretend the denied call was allowed
        lines[1] = json.dumps(tampered)
        forged = Path(tmp) / "audit-tampered.jsonl"
        forged.write_text("\n".join(lines) + "\n")
        forged_ok, forged_at = AuditLog(str(forged), hmac_key=AUDIT_KEY).verify_chain()

        first = step1_2[0]
        replay = telemetry.build_single_event_envelope(
            event=first["partner_event"]["events"][0],
            event_id=first["_event_id"],
            tenant_salt=TENANT_SALT,
        )
        all_events = json.dumps([r["partner_event"] for r in step1_2 + step4])
        for r in step1_2 + step4:
            r.pop("_event_id")

        return {
            "step_1_authorized_call": step1_2[0],
            "step_2_unauthorized_call": step1_2[1],
            "step_3_policy_change": {"before": sorted(policy_v1), "after": sorted(policy_v2)},
            "step_4_same_call_after_change": step4[0],
            "step_5_audit": {
                "entries": len(audit),
                "chain_intact": chain_ok,
                "broken_at": broken_at,
                "tampered_copy_intact": forged_ok,
                "tampered_copy_broken_at": forged_at,
            },
            "step_6_identity_telemetry": {
                "raw_credential_in_events": AGENT_CREDENTIAL in all_events,
                "raw_source_ip_in_events": SOURCE_IP in all_events,
                "key_fp": first["partner_event"]["events"][0]["key_fp"],
                "replay_event_fp_matches": replay["event_fps"]
                == first["partner_event"]["event_fps"],
            },
            "server_receipts": _receipts(receipts),
        }


def check(result: dict) -> list[str]:
    """Invariants the demo must satisfy. Returned list is empty on success."""
    failures = []
    s1, s2, s4 = (
        result[k]
        for k in (
            "step_1_authorized_call",
            "step_2_unauthorized_call",
            "step_4_same_call_after_change",
        )
    )
    if not (s1["decision"]["allowed"] and s1["executed_at_server"]):
        failures.append("authorized call must be allowed and executed")
    if s2["decision"]["allowed"] or s2["executed_at_server"]:
        failures.append("unauthorized call must be denied and never reach the server")
    if s2["decision"]["reason_code"] != "DENY_TOOL_NOT_ALLOWED":
        failures.append("denial must explain the tool allowlist rule")
    if not (
        isinstance(s2["gateway_response"], dict) and s2["gateway_response"].get("code") == -32001
    ):
        failures.append("denied call must return the JSON-RPC security error")
    if not (s4["decision"]["allowed"] and s4["executed_at_server"]):
        failures.append("call must be allowed after the policy change")
    if result["server_receipts"] != ["lookup_account", "disable_account"]:
        failures.append("server must have executed exactly the two allowed calls")
    audit = result["step_5_audit"]
    if not audit["chain_intact"] or audit["entries"] != 3:
        failures.append("audit chain must verify with three entries")
    if audit["tampered_copy_intact"] or audit["tampered_copy_broken_at"] != 1:
        failures.append("tampering with the denied decision must be detected at entry 1")
    tel = result["step_6_identity_telemetry"]
    if tel["raw_credential_in_events"] or tel["raw_source_ip_in_events"]:
        failures.append("partner events must not contain raw credentials or addresses")
    if not tel["replay_event_fp_matches"]:
        failures.append("re-sending the same logical event must reuse its fingerprint")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Only verify invariants (for CI).")
    parser.add_argument("--json", action="store_true", help="Print the full result as JSON.")
    args = parser.parse_args()
    result = run_demo()
    failures = check(result)
    if args.json:
        print(json.dumps(result, indent=2))
    elif not args.check:
        for key in (
            "step_1_authorized_call",
            "step_2_unauthorized_call",
            "step_4_same_call_after_change",
        ):
            r = result[key]
            print(
                f"{key}: {r['request']['tool']} -> allowed={r['decision']['allowed']} "
                f"reason={r['decision']['reason_code']} rule={r['decision']['matched_rule']} "
                f"executed_at_server={r['executed_at_server']}"
            )
        print("step_3_policy_change:", result["step_3_policy_change"])
        print("step_5_audit:", result["step_5_audit"])
        print("step_6_identity_telemetry:", result["step_6_identity_telemetry"])
        print("server_receipts:", result["server_receipts"])
    status = sys.stderr if args.json else sys.stdout
    if failures:
        print("FAILED:", *failures, sep="\n  ", file=status)
        return 1
    print("Partner demo invariants passed.", file=status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
