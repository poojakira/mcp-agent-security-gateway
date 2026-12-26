"""Tests for the Secure AI Agent Partner Enablement Lab (labs/partner_enablement).

The lab routes calls through the real StdioMCPProxy to a SIMULATED connector
subprocess. These tests pin the security behavior (approval before sensitive
actions) and the diagnosis rules partners and product managers rely on.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAB_DIR = ROOT / "labs" / "partner_enablement"


def _load():
    spec = importlib.util.spec_from_file_location("partner_lab", LAB_DIR / "lab.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["partner_lab"] = module
    spec.loader.exec_module(module)
    return module


lab = _load()


@pytest.fixture(scope="module")
def report():
    return lab.run_lab()


def _step(report, name):
    return next(s for s in report["steps"] if s["step"] == name)


def test_lab_invariants(report):
    assert lab.check(report) == []


def test_sensitive_action_requires_human_approval(report):
    direct = _step(report, "direct_sensitive_action")
    assert direct["allowed"] is False
    assert direct["accounts_disabled"] == []
    approved = _step(report, "approved_sensitive_action")
    assert approved["self_approval_blocked"] is True
    assert approved["approver"].startswith("analyst:")
    assert approved["accounts_disabled"] == ["alex@example.com"]


def test_connector_never_sees_denied_calls(report):
    calls = report["connector_calls"]
    assert calls.count("DisableUserAccount") == 1
    assert "shell_exec" not in calls
    assert "ListIncident" not in calls  # typo never forwarded
    assert "ListAlerts" not in calls  # not allowlisted in that case


def test_investigation_is_explainable(report):
    finding = _step(report, "investigate")["finding"]
    assert finding["affected_users"] == ["alex@example.com"]
    assert set(finding["mitre_techniques"]) == {"T1110.003", "T1078.004"}
    assert len(finding["reasoning"]) == 2
    assert "confidence" in finding


def test_fixture_is_synthetic():
    data = json.loads((LAB_DIR / "fixtures" / "synthetic_tenant.json").read_text())
    assert data["_notice"].startswith("SYNTHETIC DATA")
    for user in data["users"]:
        assert user["userPrincipalName"].endswith("@example.com")
    for alert in data["alerts"]:
        for evidence in alert["evidence"]:
            if evidence["type"] == "ip":
                assert evidence["value"].startswith(("192.0.2.", "198.51.100.", "203.0.113."))


@pytest.mark.parametrize(
    "tool, response, expected",
    [
        ("ListAlerts", {"result": {}}, None),
        (
            "shell_exec",
            {"error": {"code": -32001, "data": {"patterns": ["DENY_DANGEROUS_TOOL"]}}},
            "security_requirement",
        ),
        (
            "DisableUserAccount",
            {"error": {"code": -32001, "data": {"patterns": ["DENY_TOOL_NOT_ALLOWED"]}}},
            "security_requirement",
        ),
        (
            "ListAlerts",
            {"error": {"code": -32001, "data": {"patterns": ["DENY_TOOL_NOT_ALLOWED"]}}},
            "enablement_gap",
        ),
        (
            "ListIncident",
            {"error": {"code": -32001, "data": {"patterns": ["DENY_TOOL_NOT_ALLOWED"]}}},
            "enablement_gap",
        ),
        (
            "resources/read",
            {"error": {"code": -32001, "message": "Security: Unsupported MCP method denied"}},
            "integration_limitation",
        ),
        (
            "GetAlertByID",
            {"error": {"code": -32602, "message": "alert not found"}},
            "enablement_gap",
        ),
        ("Unknown", {"error": {"code": -32099, "message": "?"}}, "missing_capability"),
    ],
)
def test_diagnosis_rules(tool, response, expected):
    known = set(lab.READ_TOOLS | lab.SENSITIVE_TOOLS)
    result = lab.diagnose(tool=tool, response=response, known_tools=known)
    assert (result.category if result else None) == expected


def test_http_path_sensitive_tool_is_a_missing_capability():
    result = lab.diagnose(
        tool="DisableUserAccount",
        response={"error": {"code": 403}},
        known_tools=set(lab.SENSITIVE_TOOLS),
        path="http",
    )
    assert result.category == "missing_capability"
    assert "PD-004" in result.evidence


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (
            lambda r: _step(r, "direct_sensitive_action").__setitem__("allowed", True),
            "without approval",
        ),
        (
            lambda r: _step(r, "approved_sensitive_action").__setitem__(
                "self_approval_blocked", False
            ),
            "own request",
        ),
        (lambda r: r["connector_calls"].append("shell_exec"), "never reach"),
        (lambda r: r["audit"].__setitem__("chain_intact", False), "audit chain"),
    ],
)
def test_check_rejects_broken_reports(report, mutate, fragment):
    broken = copy.deepcopy(report)
    mutate(broken)
    assert any(fragment in failure for failure in lab.check(broken))


def test_tickets_cannot_be_pending_reused_or_rejected(report):
    approved = _step(report, "approved_sensitive_action")
    assert approved["pending_ticket_allowed"] is False
    assert approved["reused_ticket_allowed"] is False
    assert approved["rejected_ticket_allowed"] is False


def test_caller_allowlist_cannot_unlock_sensitive_tool_without_ticket(tmp_path):
    from mcp_monitor.audit.log import AuditLog

    instance = lab.Lab(workdir=tmp_path, audit=AuditLog(str(tmp_path / "a.jsonl"), hmac_key="k"))
    import asyncio

    response = asyncio.run(
        instance.call(
            {"DisableUserAccount"},
            "DisableUserAccount",
            {"userPrincipalName": "alex@example.com"},
            actor="agent:x",
        )
    )
    assert "error" in response
    assert instance.state()["disabled"] == []


def test_audit_separates_authorization_from_connector_outcome(tmp_path):
    import asyncio

    from mcp_monitor.audit.log import AuditLog

    audit = AuditLog(str(tmp_path / "a.jsonl"), hmac_key="k")
    instance = lab.Lab(workdir=tmp_path, audit=audit)
    asyncio.run(
        instance.call(set(lab.READ_TOOLS), "GetAlertByID", {"AlertID": "al-9999"}, actor="a")
    )
    asyncio.run(instance.call(set(), "ListAlerts", {}, actor="a"))
    first, second = (e.data for e in audit.entries)
    assert first["authorized"] is True and first["outcome"] == "connector_error"
    assert second["authorized"] is False and second["outcome"] == "denied_by_gateway"


def test_mcp_is_error_result_is_not_treated_as_success():
    response = {
        "result": {"content": [{"type": "text", "text": "alert not found"}], "isError": True}
    }
    result = lab.diagnose(tool="GetAlertByID", response=response, known_tools=set())
    assert result is not None and result.category == "enablement_gap"
    assert "alert not found" in result.evidence


def _connector(tmp_path, *messages):
    import subprocess

    lines = "\n".join(json.dumps(m) for m in messages) + "\n"
    out = subprocess.run(
        [
            sys.executable,
            str(LAB_DIR / "simulated_connector.py"),
            str(LAB_DIR / "fixtures" / "synthetic_tenant.json"),
            str(tmp_path / "state.json"),
        ],
        input=lines,
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    return [json.loads(line) for line in out.stdout.splitlines()]


def _tool_call(i, name, arguments):
    return {
        "jsonrpc": "2.0",
        "id": i,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def test_connector_tools_declare_input_schema(tmp_path):
    (listing,) = _connector(tmp_path, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    for tool in listing["result"]["tools"]:
        assert tool["inputSchema"]["type"] == "object"


def test_connector_rejects_malformed_top_without_exiting(tmp_path):
    bad, good = _connector(
        tmp_path,
        _tool_call(1, "ListAlerts", {"top": "ten"}),
        _tool_call(2, "ListAlerts", {"top": 1}),
    )
    assert bad["error"]["code"] == -32602
    assert len(json.loads(good["result"]["content"][0]["text"])["value"]) == 1


def test_connector_resolves_user_account_id(tmp_path):
    by_id, by_upn = _connector(
        tmp_path,
        _tool_call(1, "ListUserRelatedAlerts", {"ID": "u-alex"}),
        _tool_call(2, "ListUserRelatedAlerts", {"ID": "alex@example.com"}),
    )
    ids = [a["id"] for a in json.loads(by_id["result"]["content"][0]["text"])["value"]]
    assert ids == ["al-2001", "al-2002"]
    assert by_id["result"] == by_upn["result"]
