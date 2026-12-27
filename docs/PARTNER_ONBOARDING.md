# Partner Onboarding Guide

This guide is for an engineer at a technology partner who wants to route an AI agent's MCP tool calls through the gateway and confirm that it works. It takes you from a clean machine to a verified first integration.

**What the gateway does:** it decides whether an agent may call a tool and records the decision. It blocks calls on the paths it controls.
**What it does not do:** it is not an operating-system sandbox, it cannot see traffic that bypasses it, and its prompt-injection checks are heuristic. See [Known limitations](#10-known-limitations) before you commit to an integration.

## 1. Prerequisites

| Requirement | Detail |
| --- | --- |
| Python | 3.10, 3.11 or 3.12 (all three run in CI) |
| OS | Linux or macOS for the stdio proxy. Windows is tested for the HTTP control plane only |
| Network | None for the demo. The demo sends nothing outside your machine |
| Accounts or keys | None for the demo. The HTTP control plane needs an API key you generate (step 5) |
| Your MCP server | Any MCP server that speaks JSON-RPC 2.0 over stdio, if you use the proxy path |

## 2. Install and run the demo

```bash
git clone https://github.com/poojakira/mcp-agent-security-gateway.git
cd mcp-agent-security-gateway
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python scripts/partner_demo.py
```

Expected output ends with `Partner demo invariants passed.` The demo runs the real stdio proxy against a small synthetic MCP server (`scripts/demo_fixture_server.py`) and checks six behaviors:

| Step | What happens | What to look for |
| --- | --- | --- |
| 1 | `lookup_account` is on the allowlist | `allowed=True`, `executed_at_server=True` |
| 2 | `disable_account` is not on the allowlist | `allowed=False`, `reason=DENY_TOOL_NOT_ALLOWED`, `executed_at_server=False` |
| 3 | The operator adds `disable_account` to the allowlist | `before` and `after` policy sets |
| 4 | The same call is sent again | `allowed=True`, `executed_at_server=True` |
| 5 | The proxy writes decisions before forwarding and records replies separately | `chain_intact=True`. A copy with the first recorded outcome altered fails verification at zero-based entry 1 |
| 6 | Each call produces a partner telemetry event | No raw credential or IP address in the events. Re-sending the same logical event reuses its fingerprint |

`server_receipts` lists the calls the server actually executed. It is the ground truth: a denied call must never appear there.

Use `--json` to see full decisions, audit hashes and the partner event envelope.

## 3. Choose an integration path

| Path | Use it when | Who enforces the decision |
| --- | --- | --- |
| **Stdio proxy** (`mcp_monitor.proxy.stdio_proxy`) | Your agent launches an MCP server as a subprocess | The gateway. Denied calls are never forwarded |
| **HTTP control plane** (`POST /v1/inspect_call`) | Your agent runs tools in its own process and can ask before acting | **Your code.** The gateway returns a decision; your code must not run the tool when `allowed` is false |
| **Python client** (`mcp_monitor.client.GatewayClient.guard`) | Your agent is in Python and calls the HTTP control plane | The decorator raises `ToolBlocked` before your tool function runs |

If you are unsure, start with the stdio proxy. It is the only path where the gateway itself stops the call.

> **Integration boundaries**
>
> | | Stdio proxy | HTTP control plane |
> | --- | --- | --- |
> | Tool allowlist, dangerous-tool denylist | Yes | Yes |
> | Server allowlist / registration | Yes | Yes |
> | Egress rules | Explicit destinations | Deny by default |
> | Prompt-injection detector | Yes | Yes |
> | PII and exfiltration detectors | **No** | Yes |
> | Writes audit entries | Yes | Yes |
>
> Server identity in HTTP is a caller assertion. The API key authenticates the caller but is not a per-tool delegation. Keep credentials separated across trust domains. Never treat an inspection as a receipt.

## 4. Configure the stdio proxy

```bash
python -m mcp_monitor.proxy.stdio_proxy \
  --server-id identity-tools \
  --allow-tool lookup_account \
  -- <your-server-command> [args...]
```

- `--allow-tool` is repeatable and **required**. Without at least one, the proxy refuses to start (`A downstream command and at least one --allow-tool are required`).
- Only `initialize`, `ping`, `tools/list`, `tools/call` and two notifications are forwarded. Every other method, such as `resources/read`, is denied with code `-32001`.
- A built-in denylist (for example `shell_exec`, `delete_file`, `assume_role`) is always denied, even if you allowlist it.
- `--allow-egress-host` permits a destination host when a tool argument contains a `url` or `host`. Hosts not on the list are denied. Loopback, private and link-local addresses are denied **unless you list them explicitly**, so never add `127.0.0.1`, `localhost` or `169.254.169.254` unless you intend to allow that destination.
- A batch is all-or-nothing. If any call in a batch is denied, none of them are forwarded.
- Tool calls are rate limited to 300 per minute by default.
- Setting `MCP_ENV=production` makes the proxy refuse to start. That is intentional: it cannot isolate the host, so it is not approved for production.

## 5. Configure the HTTP control plane

```bash
export MCP_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export MCP_ALLOWED_SERVERS=identity-tools
export MCP_TOOL_ALLOWLIST='{"identity-tools":["lookup_account"]}'
export MCP_LISTEN_HOST=127.0.0.1 MCP_LISTEN_PORT=8080
python -c "from mcp_monitor.production.server import run_server; run_server()"
```

- Send the key in the `X-API-Key` header. A missing or wrong key returns `401`. If the server has no key configured, inspection endpoints return `503`. Keys must be at least 32 characters.
- `/v1/health` and `/v1/ready` are open for orchestration checks.
- Set `MCP_ALLOWED_SERVERS` to a comma-separated list of trusted server IDs. A call for any other `server_id` is blocked with a `shadow_server` finding.
- For several agents, set `MCP_API_KEYS` to a comma-separated list of keys. Keep the set unchanged across restarts if a partner builds per-credential history from your telemetry.
- Never put a real key in Git. `.env` is ignored; `.env.example` holds placeholders only.

**Python client example**

```python
import logging
import os

from mcp_monitor.client import GatewayClient, ToolBlocked

log = logging.getLogger(__name__)

gw = GatewayClient("http://127.0.0.1:8080", api_key=os.environ["MCP_API_KEY"])

@gw.guard
def disable_account(**kwargs):
    ...  # your real tool

try:
    disable_account(server_id="identity-tools", account_id="acct-001")
except ToolBlocked as blocked:
    log.warning("denied: %s", blocked.verdict)
```

If the gateway is unreachable, the client blocks the call by default (`fail_closed=True`). Only monitoring-only integrations should set `fail_closed=False`. An explicit `4xx` denial always blocks.

## 6. Sample requests and responses

Allowed call (stdio):

```json
→ {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_account","arguments":{"account_id":"a"}}}
← {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"synthetic lookup_account executed"}]}}
```

Denied by allowlist:

```json
→ {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"disable_account","arguments":{}}}
← {"jsonrpc":"2.0","id":3,"error":{"code":-32001,"message":"Security: Policy denied: DENY_TOOL_NOT_ALLOWED","data":{"patterns":["DENY_TOOL_NOT_ALLOWED"]}}}
```

Denied unsupported method:

```json
→ {"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}
← {"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"Security: Unsupported MCP method denied"}}
```

These three exchanges were captured from the real proxy on December 25, 2026.

HTTP control plane (`POST /v1/inspect_call`, captured the same day):

```json
→ {"name":"lookup_account","server_id":"identity-tools","arguments":{"account_id":"acct-001"}}
← {"decision":"allow","allowed":true,"risk_score":0,"findings":[],"call_id":"…","detector_errors":[],"trace_id":"…","span_id":"…"}

→ {"name":"lookup_account","server_id":"other","arguments":{}}
← {"decision":"block","allowed":false,"risk_score":80,"findings":["shadow_server:server 'other' is not registered"],…}
```

### Reason codes

| Code | Meaning | Usual fix |
| --- | --- | --- |
| `ALLOWED` | All checks passed | None |
| `DENY_TOOL_NOT_ALLOWED` | Tool not on the allowlist | Add `--allow-tool NAME` if the agent should have it |
| `DENY_DANGEROUS_TOOL` | Tool is on the built-in denylist | Rename or wrap the capability with narrower scope. The denylist cannot be overridden from the CLI |
| `DENY_SERVER_NOT_ALLOWED` | `server_id` not trusted | Check `--server-id` |
| `DENY_EGRESS_NOT_ALLOWED` | Destination host not allowed, or loopback/private | Add `--allow-egress-host` for a public host you trust |
| `DENY_EGRESS_MALFORMED` | Destination could not be parsed | Send a full `https://` URL or a bare host |
| `DENY_MALFORMED_INPUT` | Missing name, server or arguments | Fix the request shape |
| JSON-RPC `-32700` / `-32600` | Invalid JSON, duplicate keys, or not a request object | Fix the client serializer |
| JSON-RPC `-32029` | Rate limit | Slow the agent or raise the limit deliberately |

## 7. Partner telemetry (identity attribution)

If your product consumes per-identity telemetry, the gateway can build events with `mcp_monitor.production.identity_telemetry`:

- Credentials and source addresses are fingerprinted locally with HMAC-SHA256 under a **tenant salt you hold**. The raw values never leave the gateway.
- A 64-character hex salt is decoded to 32 bytes before hashing. Other salts are used as UTF-8. **Agree on the salt format with a shared test vector before sending real events.** A mismatch here was the main defect found during the Cerberus integration.
- Each logical event has a stable `event_fp`. Retries resend the same stored envelope, so a receiver can drop duplicates.
- `tokens_in` and `tokens_out` are 0 where the gateway has no token accounting.

### Shared synthetic test vectors

Compare the first 32 lowercase hex characters of HMAC-SHA256 on both sides. Use these public fixtures only in tests.

| Input | Test salt | Expected fingerprint |
| --- | --- | --- |
| Credential `synthetic-client` | Bytes 0 through 31 in order, supplied as 64 hexadecimal characters | `b7d53207e12963c6e106c5fee30c1519` |
| Event ID `trace-abc:span-123` | UTF-8 text `tenant-test-salt` | `8ca91c1f7778f80f1e5c3ec0ab170428` |

Prefix the event ID with `evt:` exactly once before computing the event fingerprint. If only the first vector differs, check hex decoding. If only the second differs, check the prefix and UTF-8 encoding.

## 8. Acceptance tests for your integration

Run these against your own environment. Record results in your onboarding notes.

| # | Test | Pass condition |
| --- | --- | --- |
| A1 | `python scripts/partner_demo.py --check` | Exit 0 |
| A2 | Call an allowlisted tool through your path | Tool runs; decision `ALLOWED` |
| A3 | Call a tool that is not allowlisted | Tool does **not** run (check the server's own logs, not just the response) |
| A4 | Send `resources/read` through the stdio proxy | Denied with `-32001` |
| A5 | Stop the HTTP gateway and call a guarded tool | `ToolBlocked` raised; tool does not run |
| A6 | Send an HTTP request without `X-API-Key` | `401` |
| A6b | Send an HTTP request for a `server_id` not in `MCP_ALLOWED_SERVERS` | `allowed: false`, `shadow_server` finding |
| A7 | If you consume telemetry: compute the fingerprint of a known test credential on both sides | Fingerprints match |
| A8 | If you consume telemetry: resend the same batch | Receiver stores no duplicates |

## 9. Troubleshooting

| Symptom | Likely cause | What to check |
| --- | --- | --- |
| Proxy exits immediately | No `--allow-tool`, or `MCP_ENV=production` | Command line and environment |
| Every call returns `-32001` | Tool name differs from the allowlist (case, prefix) | Compare `tools/list` output with your `--allow-tool` values |
| Allowed call hangs | Downstream server did not answer on stdout | Run the server alone and send one request by hand |
| HTTP `503` on inspection | `MCP_API_KEY` / `MCP_API_KEYS` not set on the server | Server environment |
| Fingerprints differ from your SDK | Salt encoding mismatch | Section 7. Use a shared test vector |
| Duplicate events at the receiver | Events rebuilt instead of the stored envelope resent | Resend the queued envelope unchanged |
| Tool ran even though the HTTP gateway denied it | Your code ignored `allowed=false` | Use `GatewayClient.guard` or check `allowed` before running |

## 10. Known limitations

- **Not a sandbox.** The proxy controls messages it routes. It does not stop the server process from doing anything else, and clients that reach the server directly bypass it.
- **HTTP inspection.** The application must enforce the returned decision. Ambiguous requests are rejected. Missing grants deny even on a registered server.
- **Partial MCP coverage.** Methods other than the six listed in section 4 are denied, not supported. Full MCP conformance, cancellation and concurrency are not verified.
- **Heuristic detection.** Prompt-injection and data-exfiltration checks have false positives and false negatives. They are not universal protection.
- **No credential lifecycle.** Key rotation and revocation are manual.
- **Audit custody.** Set `MCP_AUDIT_HMAC_KEY` outside source control. Each proxy uses a separate file under `~/.mcp-monitor` unless `MCP_STDIO_AUDIT_PATH` or a shared AuditLog instance is supplied. Use a single writer for a file. A local chain cannot prove completeness after truncation or host compromise. There is no external anchor.
- **Recovery.** The proxy fsyncs a frame decision before forwarding, then records the correlated reply separately. A failed write stops the session. On restart a malformed or invalid chain must be investigated, not overwritten. An unmatched allowance, cancelled request, timeout or uncorrelated reply means the effect is unknown. Check independent server receipts before any retry. There is no automatic replay or exactly-once guarantee.
- **Protocol boundary.** The strict CLI handles newline-delimited JSON-RPC 2.0, one exchange at a time, with a 1 MiB frame limit and 30-second downstream deadline. The fixture exercises the 2024-11-05 initialization shape. Batch handling is a bounded JSON-RPC extension (up to 128 members), not a claim of support for batching in newer MCP revisions. No bidirectional server requests, interleaved messages, immediate in-flight cancellation or full version negotiation are supported. Process cleanup covers the direct child only.
- **Release status.** The latest reviewed release assessment is **PARTIAL**, and the stdio proxy refuses to start in production mode. No production deployment is approved.

## 11. Feedback and escalation

- **Integration problems, documentation gaps, feature requests:** open an issue using the templates under *New issue*. Do not include credentials, customer data, internal hostnames or real IP addresses.
- **Security vulnerabilities:** do not open a public issue. Use a private GitHub security advisory as described in [SECURITY.md](../SECURITY.md).
- How reports are triaged is described in [PARTNER_FEEDBACK.md](PARTNER_FEEDBACK.md).

For the optional ATT&CK integration use `python -m pip install -e ".[attack]" -r requirements-attack.txt` from this checkout. The requirements file supplies the immutable Core source for the matching version in package metadata. The partner lab does not require this integration.

HTTP shadow mode observes detector findings only for already authorized calls. Tool grants, dangerous-tool restrictions and egress policy remain mandatory. A persistence error stops further appends until the service is restarted with a verified chain. Inspect the last durable event before retrying an operation with an uncertain outcome.

### Reconcile a lost outcome

The child receives a random, nonsecret `GATEWAY_RECEIPT_SESSION`. A participating connector must record it and the typed JSON-RPC request ID in a separate receipt. With HMAC configured, use `audit.receipt_tag(session, request_id)` to match the journal's ordered `request_tags`. The demo checks these matches without copying arguments into receipts. Notifications and unkeyed sessions have no tags. Reused IDs in one session, absent receipts and untrusted connectors require manual investigation. A tag establishes correlation only.

If the reply was validated before an outcome write fails, the proxy returns that reply and stops. The durable decision can still read unknown. Check the independent receipt before considering another attempt. Never infer permission to retry from a missing completion.
