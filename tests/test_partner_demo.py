"""Regression tests for the reproducible partner demo (scripts/partner_demo.py).

These run the real StdioMCPProxy against a real subprocess fixture server, so a
regression in routed enforcement, audit chaining or telemetry privacy fails here.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("partner_demo", ROOT / "scripts/partner_demo.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["partner_demo"] = module
    spec.loader.exec_module(module)
    return module


demo = _load()


@pytest.fixture(scope="module")
def result():
    return demo.run_demo()


def test_all_invariants_hold(result):
    assert demo.check(result) == []


def test_denied_call_never_reaches_server(result):
    step = result["step_2_unauthorized_call"]
    assert step["decision"]["allowed"] is False
    assert step["executed_at_server"] is False
    assert "disable_account" not in result["server_receipts"][:1]
    assert result["server_receipts"].count("disable_account") == 1  # only after the policy change


def test_decision_is_explainable(result):
    step = result["step_2_unauthorized_call"]
    assert step["decision"]["reason_code"] == "DENY_TOOL_NOT_ALLOWED"
    assert step["decision"]["matched_rule"] == "tool_authorization.tool_allowlist"
    assert step["gateway_response"]["code"] == -32001


def test_partner_events_hold_no_raw_identifiers(result):
    telemetry = result["step_6_identity_telemetry"]
    assert telemetry["raw_credential_in_events"] is False
    assert telemetry["raw_source_ip_in_events"] is False
    assert len(telemetry["key_fp"]) == 32


def test_audit_tamper_is_detected(result):
    audit = result["step_5_audit"]
    assert audit["chain_intact"] is True
    assert audit["tampered_copy_intact"] is False
    assert audit["tampered_copy_broken_at"] == 1


@pytest.mark.parametrize(
    "mutation, expected",
    [
        (
            lambda r: r["step_2_unauthorized_call"].__setitem__("executed_at_server", True),
            "never reach",
        ),
        (lambda r: r["step_5_audit"].__setitem__("tampered_copy_intact", True), "tampering"),
        (
            lambda r: r["step_6_identity_telemetry"].__setitem__("raw_source_ip_in_events", True),
            "raw",
        ),
        (
            lambda r: r["step_6_identity_telemetry"].__setitem__("replay_event_fp_matches", False),
            "fingerprint",
        ),
    ],
)
def test_check_rejects_broken_results(result, mutation, expected):
    broken = copy.deepcopy(result)
    mutation(broken)
    assert any(expected in failure for failure in demo.check(broken))
