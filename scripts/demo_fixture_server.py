#!/usr/bin/env python3
"""Minimal synthetic MCP stdio server used only by the partner demo.

It exposes two tools and records every tool call it actually executes in a
receipts file. The demo compares the gateway's decision with this file to show
whether a call really ran. It does no network or filesystem access beyond the
receipts file passed as its only argument.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TOOLS = [
    {"name": "lookup_account", "description": "Return a synthetic account record."},
    {"name": "disable_account", "description": "Mark a synthetic account disabled."},
]


def main() -> int:
    receipts = Path(sys.argv[1])
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if "id" not in message:
            continue  # notification
        method = message.get("method")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo-fixture", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = message.get("params", {})
            name = params.get("name")
            with receipts.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "executed": name,
                            "id": message["id"],
                            "session": os.environ["GATEWAY_RECEIPT_SESSION"],
                        }
                    )
                    + "\n"
                )
            result = {"content": [{"type": "text", "text": f"synthetic {name} executed"}]}
        else:
            result = {}
        sys.stdout.write(
            json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n"
        )
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
