#!/usr/bin/env python3
"""SIMULATED connector: a local MCP stdio server that imitates a small subset of
documented Microsoft Sentinel MCP triage tools and one Microsoft Graph action.

This is NOT Microsoft software and does NOT contact Microsoft. Tool names and
parameter names follow public documentation (retrieved 2026-12-25) so the lab's
authorization policy and integration contract match what a partner would face:

- ListIncidents, GetIncidentById, ListAlerts, GetAlertByID, ListUserRelatedAlerts
  (Sentinel MCP triage collection, https://sentinel.microsoft.com/mcp/triage)
- DisableUserAccount: models Graph PATCH /users/{id} {"accountEnabled": false},
  whose least-privileged permissions are User.EnableDisableAccount.All + User.Read.All.

All data comes from fixtures/synthetic_tenant.json. State changes are written to
the state file passed as argv[2], so the lab can check what actually happened.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TOOLS = [
    {"name": "ListIncidents", "description": "SIMULATED Sentinel triage: list incidents"},
    {"name": "GetIncidentById", "description": "SIMULATED Sentinel triage: get one incident"},
    {"name": "ListAlerts", "description": "SIMULATED Sentinel triage: list alerts"},
    {"name": "GetAlertByID", "description": "SIMULATED Sentinel triage: get one alert"},
    {
        "name": "ListUserRelatedAlerts",
        "description": "SIMULATED Sentinel triage: alerts for a user",
    },
    {"name": "DisableUserAccount", "description": "SIMULATED Graph: set accountEnabled=false"},
]


def handle(name: str, args: dict, data: dict, state_path: Path) -> dict:
    state = (
        json.loads(state_path.read_text()) if state_path.exists() else {"disabled": [], "calls": []}
    )
    state["calls"].append(name)
    try:
        if name == "ListIncidents":
            items = data["incidents"]
            if args.get("Severity"):
                items = [i for i in items if i["severity"] == args["Severity"]]
            return {"value": items[: int(args.get("top", 50))]}
        if name == "GetIncidentById":
            match = [i for i in data["incidents"] if i["id"] == args.get("incidentID")]
            if not match:
                raise LookupError("incident not found")
            incident = dict(match[0])
            if args.get("includeAlertsData"):
                incident["alerts"] = [
                    a for a in data["alerts"] if a["incidentId"] == incident["id"]
                ]
            return incident
        if name == "ListAlerts":
            return {"value": data["alerts"][: int(args.get("top", 50))]}
        if name == "GetAlertByID":
            match = [a for a in data["alerts"] if a["id"] == args.get("AlertID")]
            if not match:
                raise LookupError("alert not found")
            return match[0]
        if name == "ListUserRelatedAlerts":
            user = args.get("ID")
            return {
                "value": [
                    a for a in data["alerts"] if any(e["value"] == user for e in a["evidence"])
                ]
            }
        if name == "DisableUserAccount":
            user = args.get("userPrincipalName")
            if user not in {u["userPrincipalName"] for u in data["users"]}:
                raise LookupError("user not found")
            state["disabled"].append(user)
            return {"status": 204, "userPrincipalName": user, "accountEnabled": False}
        raise LookupError(f"unknown tool {name}")
    finally:
        state_path.write_text(json.dumps(state))


def main() -> int:
    data = json.loads(Path(sys.argv[1]).read_text())
    state_path = Path(sys.argv[2])
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if "id" not in message:
            continue
        method = message.get("method")
        try:
            if method == "initialize":
                result = {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "simulated-security-connector", "version": "0"},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = message.get("params", {})
                payload = handle(params.get("name"), params.get("arguments", {}), data, state_path)
                result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
            else:
                result = {}
            response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        except LookupError as exc:
            response = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32602, "message": str(exc)},
            }
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
