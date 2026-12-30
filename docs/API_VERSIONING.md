# API Versioning

This document describes the versioning approach for the
`mcp-agent-security-gateway` HTTP inspection service
(`src/mcp_monitor/production/server.py`).

## Strategy

The service uses URL path versioning (`/v1/...`). This keeps the version
explicit in every request and makes routing and caching straightforward.

## Current endpoints (v1)

These are the endpoints actually implemented today. Verify against
`src/mcp_monitor/production/server.py`.

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/v1/inspect_call` | X-API-Key | Inspect an inbound MCP tool call |
| `POST` | `/v1/inspect_output` | X-API-Key | Inspect a tool output/result |
| `GET`  | `/v1/health` | none | Liveness check |
| `GET`  | `/v1/ready` | none | Readiness check |
| `GET`  | `/v1/metrics` | X-API-Key | Service metrics |

There is no `v2` API. When one is introduced, it will be added to this table
with its release date, and this document will be updated in the same change.

## Compatibility policy

- Additive changes (new optional fields, new endpoints) are non-breaking and
  may ship within `v1`.
- Breaking changes (removing/renaming a field, changing status-code semantics)
  require a new version prefix (`/v2/`).
- When a new major version ships, the previous version enters a deprecation
  period before removal. The specific window will be documented here at that
  time rather than pre-committed now.

## Internal Python API

`MCPSecurityMonitor`, `AuditLog`, and `WriteAheadLog` are the exported public
Python API (`mcp_monitor.__all__`). Signature changes to these follow the same
additive-vs-breaking rule above.

## Authentication boundary

Production configuration requires at least one API credential of 32 or more characters. The legacy single-key variable `MCP_API_KEY` remains supported; `MCP_API_KEYS` adds a comma-separated set of stable credentials for per-credential attribution. Protected requests send the selected credential in `X-API-Key`. Health and readiness remain unauthenticated for orchestration probes. Metrics are protected because they expose operational security telemetry.

Credential/network telemetry is not a new HTTP API version. It is generated locally from the authenticated request path. The socket peer is authoritative unless the peer belongs to an explicitly configured trusted-proxy CIDR, in which case a normalized forwarded source may be used. Raw credentials and raw source addresses remain local to the gateway.

### Output inspection input contract

Send a UTF-8 JSON object containing exactly a nonblank string `tool_name` and an object `output`. For example, `{"tool_name":"lookup","output":{"rows":[]}}`. Missing fields, extra fields, duplicate keys and invalid shapes return HTTP 400 before inspection, including in shadow mode. Clients relying on implicit defaults should validate the payload before upgrading. Do not release a response on inspection errors.

### Compatibility decision for the candidate

Treat the stricter envelope check as a migration gate. Compare the fields and status codes of known client requests against the existing v1 contract using synthetic payloads. Update clients that omit fields or submit additional metadata to send the two documented fields explicitly. Keep the output on hold on HTTP 400. Do not retry a rejected envelope unchanged.

Before publication, require evidence that previously supported requests still receive equivalent decisions. If a supported client depends on a changed status or shape, use a separately versioned endpoint and retain v1 through migration. No v2 endpoint or completed partner migration is claimed.
