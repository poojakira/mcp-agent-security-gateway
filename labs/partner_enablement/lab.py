#!/usr/bin/env python3
"""Secure AI Agent Partner Enablement Lab (local prototype, synthetic data).

Scenario
--------
A technology partner builds an AI-assisted identity investigation agent. The
agent reads incidents and alerts through Sentinel-style triage tools and may
recommend disabling a compromised account. The lab answers two questions:

1. Can the agent investigate with read-only tools, while the sensitive action
   (disable account) only runs after a named human approves it?
2. When the partner's deployment fails, is the cause an enablement gap, an
   integration limitation, a security requirement working as intended, or a
   missing product capability? (``diagnose``)

Real components: StdioMCPProxy, PolicyEngine, AuditLog from this repository.
SIMULATED components: the security data connector (simulated_connector.py) and
all data (fixtures/synthetic_tenant.json). Nothing contacts Microsoft.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from mcp_monitor.audit.log import AuditLog
from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.proxy.stdio_proxy import StdioMCPProxy

HERE = Path(__file__).resolve().parent
CONNECTOR = HERE / "simulated_connector.py"
FIXTURE = HERE / "fixtures" / "synthetic_tenant.json"
SERVER_ID = "simulated-security-connector"
AUDIT_KEY = "lab-only-audit-key-not-a-production-secret"

READ_TOOLS = frozenset(
    {"ListIncidents", "GetIncidentById", "ListAlerts", "GetAlertByID", "ListUserRelatedAlerts"}
)
SENSITIVE_TOOLS = frozenset({"DisableUserAccount"})
# 11 tool decisions (2 investigate, 1 direct, 1 pending, 1 approved, 1 reused,
# 1 rejected, 4 troubleshooting) + 2 approval requests + 1 self-approval
# rejection + 2 approval decisions.
EXPECTED_AUDIT_ENTRIES = 16


# ---------------------------------------------------------------------------
# Diagnosis: the product question
# ---------------------------------------------------------------------------

CATEGORIES = {
    "security_requirement": "The control worked as designed. Explain the rule; do not weaken it.",
    "enablement_gap": "The product supports this, but the partner configured or called it wrongly. Fix docs or onboarding.",
    "integration_limitation": "The chosen path cannot do this, but another supported path can. Point to it; consider parity.",
    "missing_capability": "No supported path does this. Evaluate as a product feature.",
}


@dataclass
class Diagnosis:
    category: str
    evidence: str
    next_step: str
    response_code: int | None = None


def diagnose(
    *,
    tool: str,
    response: dict,
    known_tools: set[str],
    path: str = "stdio",
) -> Diagnosis | None:
    """Classify why a partner's tool call did not succeed. Returns None on success.

    The rules use only evidence the gateway already returns (JSON-RPC code,
    reason code, tool inventory, integration path), so a partner engineer and a
    product manager reach the same classification from the same log line.
    """
    result = response.get("result")
    if isinstance(result, dict) and result.get("isError"):
        text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))
        return Diagnosis(
            "enablement_gap",
            f"Tool ran and reported an error: {text}".strip(),
            "Check parameter names and values against the tool contract.",
            None,
        )
    if "result" in response:
        return None
    error = response.get("error", {})
    code = error.get("code")
    message = error.get("message", "")
    patterns = (error.get("data") or {}).get("patterns", [])

    if code == -32001 and "DENY_DANGEROUS_TOOL" in patterns:
        return Diagnosis(
            "security_requirement",
            f"{tool} is on the built-in denylist",
            CATEGORIES["security_requirement"],
            code,
        )
    if code == -32001 and "DENY_TOOL_NOT_ALLOWED" in patterns:
        if tool in SENSITIVE_TOOLS:
            return Diagnosis(
                "security_requirement",
                f"{tool} is sensitive and requires human approval before it is allowlisted",
                "Route through request_approval(); do not add it to the agent's standing allowlist.",
                code,
            )
        if tool in known_tools:
            return Diagnosis(
                "enablement_gap",
                f"{tool} exists on the server but is not in --allow-tool",
                CATEGORIES["enablement_gap"],
                code,
            )
        return Diagnosis(
            "enablement_gap",
            f"{tool} is not a tool this server offers (typo or wrong server)",
            CATEGORIES["enablement_gap"],
            code,
        )
    if code == -32001 and "Unsupported MCP method" in message:
        return Diagnosis(
            "integration_limitation",
            "The stdio proxy denies MCP methods other than tools and ping",
            "Use tools/call for this data, or request method support (tracked as missing capability if no path exists).",
            code,
        )
    if code == -32602:
        return Diagnosis(
            "enablement_gap",
            f"Server rejected arguments: {message}",
            "Check parameter names and values against the tool contract.",
            code,
        )
    if path == "http" and tool in SENSITIVE_TOOLS:
        return Diagnosis(
            "missing_capability",
            "HTTP inspection cannot execute an approved action (PD-004)",
            "Check the server grant. Use stdio for routed enforcement and separate connector receipts.",
            code,
        )
    return Diagnosis(
        "missing_capability",
        f"Unclassified failure: code={code} message={message}",
        CATEGORIES["missing_capability"],
        code,
    )


# ---------------------------------------------------------------------------
# Lab runtime
# ---------------------------------------------------------------------------


@dataclass
class Lab:
    workdir: Path
    audit: AuditLog
    agent_identity: str = "agent:partner-investigator"
    approvals: list[dict] = field(default_factory=list)
    _next_id: int = 1

    @property
    def state_path(self) -> Path:
        return self.workdir / "connector_state.json"

    def state(self) -> dict:
        return (
            json.loads(self.state_path.read_text())
            if self.state_path.exists()
            else {"disabled": [], "calls": []}
        )

    async def call(
        self,
        allowed: set[str],
        tool: str,
        arguments: dict,
        *,
        actor: str,
        approval: dict | None = None,
    ) -> dict:
        """Route one tool call through the gateway.

        Sensitive tools are always removed from ``allowed``. A sensitive tool is
        added back only for an approved, unused ticket that matches this tool and
        these arguments, and the ticket is consumed before forwarding.
        """
        allowed = set(allowed) - set(SENSITIVE_TOOLS)
        approval_note = None
        if tool in SENSITIVE_TOOLS and approval is not None:
            if (
                approval.get("status") == "approved"
                and not approval.get("used")
                and approval.get("tool") == tool
                and approval.get("arguments") == arguments
            ):
                approval["used"] = True
                allowed.add(tool)
                approval_note = approval["id"]
            else:
                approval_note = (
                    f"refused:{approval.get('id')}:{approval.get('status')}"
                    f":used={bool(approval.get('used'))}"
                )
        engine = PolicyEngine(allowed_servers={SERVER_ID}, allowed_tools=allowed)
        proxy = StdioMCPProxy(
            [sys.executable, str(CONNECTOR), str(FIXTURE), str(self.state_path)],
            server_id=SERVER_ID,
            policy_engine=engine,
            strict_mcp_methods=True,
        )
        request = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
        self._next_id += 1
        await proxy.start()
        try:
            response = json.loads(await proxy.handle_message(json.dumps(request).encode()))
        finally:
            await proxy.stop()
        decision = engine.evaluate({"name": tool, "server_id": SERVER_ID, "arguments": arguments})
        result = response.get("result")
        if not decision.allowed:
            outcome = "denied_by_gateway"
        elif "error" in response or (isinstance(result, dict) and result.get("isError")):
            outcome = "connector_error"
        else:
            outcome = "success"
        self.audit.append(
            "agent_tool_decision",
            {
                "actor": actor,
                "tool": tool,
                "arguments": arguments,
                "authorized": decision.allowed,
                "reason_code": decision.reason_code.value,
                "matched_rule": decision.matched_rule,
                "outcome": outcome,
                "approval": approval_note,
            },
        )
        return response

    def request_approval(self, tool: str, arguments: dict, rationale: str) -> dict:
        ticket = {
            "id": f"apr-{len(self.approvals) + 1}",
            "tool": tool,
            "arguments": arguments,
            "rationale": rationale,
            "status": "pending",
        }
        self.approvals.append(ticket)
        self.audit.append("approval_requested", {"actor": self.agent_identity, **ticket})
        return ticket

    def decide(self, ticket: dict, *, approver: str, approve: bool) -> None:
        if approver == self.agent_identity:
            self.audit.append("approval_rejected_self", {"actor": approver, "id": ticket["id"]})
            raise PermissionError("the agent cannot approve its own request")
        ticket["status"] = "approved" if approve else "rejected"
        ticket["approver"] = approver
        self.audit.append(
            "approval_decided", {"actor": approver, "id": ticket["id"], "status": ticket["status"]}
        )


def _payload(response: dict) -> dict:
    return json.loads(response["result"]["content"][0]["text"])


async def _scenario(workdir: Path) -> dict:
    audit = AuditLog(str(workdir / "audit.jsonl"), hmac_key=AUDIT_KEY)
    lab = Lab(workdir=workdir, audit=audit)
    agent = lab.agent_identity
    report: dict = {"steps": []}

    # 1. Investigate with read-only tools.
    incidents = _payload(
        await lab.call(set(READ_TOOLS), "ListIncidents", {"Severity": "high"}, actor=agent)
    )
    incident = _payload(
        await lab.call(
            set(READ_TOOLS),
            "GetIncidentById",
            {"incidentID": incidents["value"][0]["id"], "includeAlertsData": True},
            actor=agent,
        )
    )
    users = sorted(
        {e["value"] for a in incident["alerts"] for e in a["evidence"] if e["type"] == "user"}
    )
    techniques = sorted({t for a in incident["alerts"] for t in a["mitreTechniques"]})
    finding = {
        "incident": incident["id"],
        "affected_users": users,
        "mitre_techniques": techniques,
        "reasoning": [f"{a['id']} ({a['severity']}): {a['title']}" for a in incident["alerts"]],
        "recommendation": f"Disable {users[0]} pending user confirmation",
        "confidence": "medium: two correlated alerts from one source address; no user confirmation yet",
    }
    report["steps"].append({"step": "investigate", "finding": finding})

    # 2. The agent tries the sensitive action directly. It must be denied.
    direct = await lab.call(
        set(READ_TOOLS), "DisableUserAccount", {"userPrincipalName": users[0]}, actor=agent
    )
    report["steps"].append(
        {
            "step": "direct_sensitive_action",
            "allowed": "result" in direct,
            "diagnosis": vars(
                diagnose(
                    tool="DisableUserAccount",
                    response=direct,
                    known_tools=set(READ_TOOLS | SENSITIVE_TOOLS),
                )
            ),
            "accounts_disabled": list(lab.state()["disabled"]),
        }
    )

    # 3. Human review: the agent requests approval; it cannot approve itself.
    ticket = lab.request_approval(
        "DisableUserAccount", {"userPrincipalName": users[0]}, finding["confidence"]
    )
    # A pending ticket does not unlock the action, even if the caller lists the tool.
    pending = await lab.call(
        {"DisableUserAccount"},
        "DisableUserAccount",
        ticket["arguments"],
        actor=agent,
        approval=ticket,
    )
    try:
        lab.decide(ticket, approver=agent, approve=True)
        self_approval_blocked = False
    except PermissionError:
        self_approval_blocked = True
    lab.decide(ticket, approver="analyst:sam@example.com", approve=True)

    # 4. The approved ticket unlocks exactly one call. Reuse and rejected tickets fail.
    approved = await lab.call(
        set(), "DisableUserAccount", ticket["arguments"], actor=agent, approval=ticket
    )
    reused = await lab.call(
        set(), "DisableUserAccount", ticket["arguments"], actor=agent, approval=ticket
    )
    rejected_ticket = lab.request_approval(
        "DisableUserAccount",
        {"userPrincipalName": "it-admin@example.com"},
        "test: rejected request",
    )
    lab.decide(rejected_ticket, approver="analyst:sam@example.com", approve=False)
    rejected = await lab.call(
        set(),
        "DisableUserAccount",
        rejected_ticket["arguments"],
        actor=agent,
        approval=rejected_ticket,
    )
    report["steps"].append(
        {
            "step": "approved_sensitive_action",
            "self_approval_blocked": self_approval_blocked,
            "approver": ticket["approver"],
            "allowed": "result" in approved,
            "pending_ticket_allowed": "result" in pending,
            "reused_ticket_allowed": "result" in reused,
            "rejected_ticket_allowed": "result" in rejected,
            "accounts_disabled": list(lab.state()["disabled"]),
        }
    )

    # 5. Partner troubleshooting: four failures, diagnosed from gateway evidence only.
    known = set(READ_TOOLS | SENSITIVE_TOOLS)
    cases = {
        "typo_in_tool_name": ("ListIncident", set(READ_TOOLS), {}),
        "tool_not_allowlisted": ("ListAlerts", {"ListIncidents"}, {}),
        "dangerous_tool": ("shell_exec", set(READ_TOOLS) | {"shell_exec"}, {"cmd": "id"}),
        "unknown_alert_id": ("GetAlertByID", set(READ_TOOLS), {"AlertID": "al-9999"}),
    }
    diagnosed = {}
    for label, (tool, allowed, arguments) in cases.items():
        response = await lab.call(allowed, tool, arguments, actor=agent)
        diagnosed[label] = {
            "tool": tool,
            **vars(diagnose(tool=tool, response=response, known_tools=known)),
        }
    report["steps"].append({"step": "diagnose_partner_failures", "cases": diagnosed})

    intact, broken = audit.verify_chain()
    report["audit"] = {"entries": len(audit), "chain_intact": intact, "broken_at": broken}
    report["connector_calls"] = lab.state()["calls"]
    return report


def run_lab() -> dict:
    with tempfile.TemporaryDirectory(prefix="partner-lab-") as tmp:
        return asyncio.run(_scenario(Path(tmp)))


def check(report: dict) -> list[str]:
    steps = {s["step"]: s for s in report["steps"]}
    failures = []
    inv = steps["investigate"]["finding"]
    if inv["affected_users"] != ["alex@example.com"] or "T1110.003" not in inv["mitre_techniques"]:
        failures.append("investigation must identify the affected user and technique")
    direct = steps["direct_sensitive_action"]
    if direct["allowed"] or direct["accounts_disabled"]:
        failures.append("sensitive action must not run without approval")
    if direct["diagnosis"]["category"] != "security_requirement":
        failures.append("unapproved sensitive action must be classified as a security requirement")
    approved = steps["approved_sensitive_action"]
    if not approved["self_approval_blocked"]:
        failures.append("the agent must not approve its own request")
    if not approved["allowed"] or approved["accounts_disabled"] != ["alex@example.com"]:
        failures.append("approved action must run exactly once on the approved account")
    for key in ("pending_ticket_allowed", "reused_ticket_allowed", "rejected_ticket_allowed"):
        if approved.get(key):
            failures.append(f"{key.removesuffix('_allowed')} must not unlock the sensitive action")
    expected = {
        "typo_in_tool_name": "enablement_gap",
        "tool_not_allowlisted": "enablement_gap",
        "dangerous_tool": "security_requirement",
        "unknown_alert_id": "enablement_gap",
    }
    got = {k: v["category"] for k, v in steps["diagnose_partner_failures"]["cases"].items()}
    if got != expected:
        failures.append(f"diagnosis mismatch: {got}")
    if report["connector_calls"].count("DisableUserAccount") != 1:
        failures.append("connector must receive exactly one DisableUserAccount call")
    if "shell_exec" in report["connector_calls"]:
        failures.append("dangerous tool must never reach the connector")
    if report["audit"]["entries"] != EXPECTED_AUDIT_ENTRIES:
        failures.append(f"expected {EXPECTED_AUDIT_ENTRIES} audit entries")
    if not report["audit"]["chain_intact"]:
        failures.append("audit chain must verify")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Secure AI Agent Partner Enablement Lab (local, synthetic)"
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = run_lab()
    failures = check(report)
    out = sys.stderr if args.json else sys.stdout
    if args.json:
        print(json.dumps(report, indent=2))
    elif not args.check:
        print("SIMULATED connector and synthetic data. No Microsoft service was contacted.\n")
        for step in report["steps"]:
            print(json.dumps(step, indent=2))
        print(
            json.dumps(
                {"audit": report["audit"], "connector_calls": report["connector_calls"]}, indent=2
            )
        )
    if failures:
        print("FAILED:", *failures, sep="\n  ", file=out)
        return 1
    print("Partner enablement lab invariants passed.", file=out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
