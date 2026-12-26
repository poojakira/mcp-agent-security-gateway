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
