> **READ THIS LICENSE BEFORE USING THIS REPOSITORY.** Owner-controlled new releases are subject to the [proprietary All Rights Reserved LICENSE](LICENSE): copying, modification, and redistribution require written authorization except where law or GitHub's Terms allow. Previously granted MIT rights remain valid for versions covered by that license; see the [historical license](docs/license-history/LICENSE-BEFORE-2026-10-13.txt). Third-party rights remain unaffected.

# MCP Agent Security Gateway

**Discovering a tool does not authorize an agent to use it.**

With the stdio proxy in the call path, the gateway checks the tool grant before forwarding and journals the decision locally. HTTP inspection returns a decision for the caller to enforce. Both paths support hash chaining and optional HMAC. Neither the local log nor an allow decision proves that a downstream change took effect.

Maintainer: [Pooja Kiran](https://github.com/poojakira) · [Portfolio](https://poojakira.github.io/Pooja_Kiran_Portfolio_Website/)

**Status:** independent product, not commercially released. The latest reviewed release assessment is **PARTIAL**, and the stdio proxy refuses to start in production mode by design. See [release readiness](docs/PRODUCT.md#release-readiness).

[Compare enforcement paths and failure cases](docs/PRODUCT.md#enforcement-path-decision)

## Who it is for

| You are | You want to |
| --- | --- |
| An AI agent developer | Give an agent only the tools it needs |
| An application security engineer | Approve an agent's tools and reconcile decisions with independent receipts |
| A platform engineer | Put one control in front of many agents and servers |
| A technology partner | Receive per-identity agent telemetry without raw secrets |

These are intended users. The one external integration so far was a test integration with Cerberus, a security startup (Sep–Oct 2026). See the [identity and replay case study](docs/PRODUCT.md#partner-validation) for what the partner confirmed and what remains untested.

## Reproduce a denied call

```bash
git clone https://github.com/poojakira/mcp-agent-security-gateway.git
cd mcp-agent-security-gateway
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e .
python scripts/partner_demo.py
```

The demo routes synthetic calls through the real stdio proxy to a real subprocess MCP server:

1. An allowlisted tool runs.
2. A tool that is not allowlisted is denied (`DENY_TOOL_NOT_ALLOWED`) and never reaches the server.
3. The operator adds the tool to the allowlist.
4. The same call now runs.
5. The proxy records three decisions and two downstream outcomes. An edited copy fails verification.
6. Each call produces a partner telemetry event with fingerprints instead of raw credentials and addresses.

A controlled run from a fresh clone to a passing demo took 108.5 seconds on December 25, 2026 (one run, maintainer's machine).

## What it does and does not do

| Does | Does not |
| --- | --- |
| Deny tools that are not allowlisted (stdio and HTTP) | Isolate the MCP server process (not an OS sandbox) |
| Always deny a built-in list of dangerous tools (stdio and HTTP) | See traffic that bypasses the gateway |
| Deny loopback, private and unlisted egress destinations | Guarantee protection against prompt injection (detectors are heuristic) |
| Deny unsupported MCP methods and whole batches containing a denied call | Run PII and exfiltration detectors on the stdio proxy, or control external HTTP clients |
| Block malformed calls and detector failures in enforcement mode | Rotate or revoke credentials |
| Record decisions on both paths with HMAC when configured | Anchor the audit log outside the host |

## For partners and integrators

- [Partner onboarding guide](docs/PARTNER_ONBOARDING.md): integration paths, configuration, sample requests, reason codes, acceptance tests, troubleshooting.
- [Product brief](docs/PRODUCT.md): problem, users, requirements, decisions, roadmap, metrics.
- [Feedback and triage](docs/PARTNER_FEEDBACK.md): how to report problems and how they are prioritized.
- [Secure AI Agent Partner Enablement Lab](labs/partner_enablement/README.md): an identity-investigation agent with simulated approval for sensitive actions, plus rules for diagnosing partner failures. Local, synthetic data and a **simulated** Microsoft Sentinel/Graph connector.
- Security issues: private advisory only, see [SECURITY.md](SECURITY.md).

## Engineering details

### Design principles

| Layer | Responsibility |
| --- | --- |
| Request boundary | Parse and normalize JSON-RPC; reject malformed or duplicate-key input. |
| Authorization | Stdio proxy: evaluate the tool allowlist, dangerous-tool denylist, server allowlist and egress policy. HTTP inspection uses the same policy engine with explicit per-server grants. |
| Inspection | Identify heuristic injection, sensitive-data and egress signals. |
| Execution | Forward only permitted routed calls over stdio. HTTP clients control their own execution. |
| Evidence | Journal proxy decisions separately from replies. HTTP inspection has its own audit and operational telemetry. |

## System architecture

| Boundary | Control flow | What to check afterward |
| --- | --- | --- |
| Stdio proxy | Client frame → parse and validate → policy and inspection → local decision record → permitted send only | Match the reply to the request and compare with the server receipt. Investigate missing outcomes before retrying. |
| HTTP inspection | Client inspection request → API key authentication → explicit server/tool grant and detectors → decision returned to caller | Confirm the client actually honored the response. It must stop on failure or denial and record its own execution. |

Enforcement depends on the integration path: the Python wrapper raises `ToolBlocked` when the control plane returns `allowed=false`; the stdio proxy rejects malformed/duplicate-key JSON and blocks disallowed batched calls. HTTP inspection returns a policy decision. Only the caller can enforce that decision on its own external tools.

Configure HTTP inspection with both `MCP_ALLOWED_SERVERS=identity-tools` and `MCP_TOOL_ALLOWLIST='{"identity-tools":["lookup_account"]}'`. Registering a server grants no tools. See [the integration contract](docs/PARTNER_ONBOARDING.md) for audit paths, troubleshooting and acceptance tests.

## Quick start

### Installation

```bash
git clone https://github.com/poojakira/mcp-agent-security-gateway.git
cd mcp-agent-security-gateway
python -m venv .venv
source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,server]"
python -m pytest tests -q
```

### Usage

Run a downstream stdio MCP server through the proxy:

> **Security requirement:** Select and review each trusted tool explicitly with repeatable `--allow-tool NAME` flags; CLI startup without an allowlist fails closed. This guards traffic routed through the proxy only. The default-branch stdio proxy is **not an OS sandbox** and cannot prevent independently privileged clients or browsers from accessing a server directly. The Phase 1–16 offline Docker review stack remains unmerged and production NO-GO.

```bash
python -m mcp_monitor.proxy.stdio_proxy --allow-tool read_file -- <server-command> [args...]
```

Run the local FastAPI control plane (default `127.0.0.1:8000`):

```bash
python run_realtime.py
```

Production API (port 8080) requires `X-API-Key` on inspection/metrics endpoints; one legacy key (`MCP_API_KEY`) or multiple stable credentials (`MCP_API_KEYS`) may be configured. `/v1/health` and `/v1/ready` are open for orchestration. See [RUNBOOK.md](RUNBOOK.md).

### Testing

```bash
python -m pytest tests -q --cov=mcp_monitor
ruff check src tests
ruff format --check src tests
bandit -r src -ll
pip-audit
```

Historical October hosted full-suite metrics are **782 passing tests and 81.93% statement coverage** on hosted Linux CI (October 13, 2026, run [38462601803](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/38462601803), commit `c75c52db`). See [current, environment-scoped evidence](VERIFIED_METRICS.md). The October 4, 2026 [historical snapshot](docs/archive/HISTORICAL_EVIDENCE.md) remains dated.

## Engineering reference

### October verified additions

#### Privacy-preserving credential/network telemetry

`src/mcp_monitor/production/identity_telemetry.py` adds a locally computed telemetry surface for external behavioral-validation workflows without exporting raw API credentials or raw source addresses. The gateway supports multiple stable credentials, canonicalizes IPv4/IPv6 source addresses (including IPv4-mapped IPv6), derives exact/network/block inputs, and fingerprints them with `HMAC-SHA256(key=tenant_salt, message=UTF-8(value)).hexdigest()[:32]`. Forwarded source headers are only trusted when the socket peer belongs to an explicitly configured trusted proxy CIDR; otherwise the socket peer is authoritative. Current event objects set `tokens_in = 0` and `tokens_out = 0` where token accounting is unavailable. Live transport records use an integer schema version of `1`, client identifier `mcp-gateway/1.0.0`, `backfill: false`, an `events` array, and a positional `event_fps` array. Each event fingerprint is computed locally as HMAC-SHA256 over `"evt:" + event_id`, truncated to 32 lowercase hexadecimal characters. The internal event ID is not transmitted. Queued envelopes are immutable and retries resend the same stored envelope/fingerprint.

October 13 hosted full-suite verification reports **782 passed, 81.93% hosted Linux coverage** (October 13, 2026 CI run [38462601803](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/38462601803)). See [current metrics](VERIFIED_METRICS.md); [prior evidence](docs/archive/HISTORICAL_EVIDENCE.md) is archived.

These follow the same discipline as the rest of the repo: separate detection from enforcement, attach scope to every metric, and label anything synthetic or unverified. Subsection-specific measurements are scoped to those modules; the repository-wide test/coverage snapshot above applies to the Python suite at the cited commit.

#### Policy-as-code PDP (enforcement)

`src/mcp_monitor/policy/policy_engine.py` is a fail-closed, default-deny Python Policy Decision Point: deny-wins evaluation, structured reason codes, and anti-SSRF egress checks. Enforcement is proven, not asserted — `tests/test_policy_enforcement.py` is **15 passed** (verified locally with `.venv`, Ruff clean), including tests that a denied tool call **never reaches the downstream transport** (`send`/`receive` not called) and that allowed calls do. Rego policies under `policy/rego/` exist for OPA parity but are **UNVERIFIED here — requires the `opa` binary**. See [docs/policy/POLICY_AS_CODE.md](docs/policy/POLICY_AS_CODE.md).

#### Detection-engineering lifecycle

`src/mcp_monitor/siem/lifecycle.py` generates a coverage matrix (6 correlation rules + 9 Elastic rules mapped to 7 ATT&CK techniques, with ATLAS cross-references) plus per-rule precision/recall. The precision/recall numbers are computed on **synthetic fixtures only**: micro-averaged P/R/F1 = **1.000** over **9 fixture sequences** — this measures fixture coverage, **not real-world efficacy**. A local latency microbench over **2000 synthetic events** records **p50 0.47ms, p95 1.19ms, p99 1.75ms (~1863 events/s single-process)** — a **local microbench, not a production SLA**. Artifacts in [docs/detection/](docs/detection/); tuning log in [docs/detection/TUNING_LOG.md](docs/detection/TUNING_LOG.md); tests in `tests/test_detection_lifecycle.py`.

#### Native inspection cores (Rust + C++)

The `rust/` crate ports the fail-closed JSON-RPC inspection decision (parse, duplicate-key rejection, batch atomicity, allow/block/indeterminate) to Rust. Verified via a `rust:1-slim` Docker build: `cargo build` **0 warnings**, `cargo test` **9 passed / 0 failed**. See [rust/README.md](rust/README.md).

The `cpp/` directory ports the same fail-closed inspection core to C++17, with a small self-contained JSON parser that explicitly rejects duplicate keys. Verified via a `gcc:13` Docker build: compiled with `-Wall -Wextra -Wpedantic` (no warnings), `make test` **11/11 checks passed**, and the CMake path reports `ctest` **100% passed (1/1)**. Both native cores hold the same parity table as the Python implementation. See [cpp/README.md](cpp/README.md).

### CI/CD

GitHub Actions runs Ruff, Pyright, Bandit, pip-audit, CodeQL, Trivy, SBOM generation, Docker build validation, and the Python 3.10/3.11/3.12 test matrix plus a Windows control-plane job. Historical successful runs do not establish that the current head passes every job. The October 9 ordinary Docker failures occurred before application build execution: Docker Hub returned HTTP 429 for the Python base image, and the PR build timed out pulling BuildKit. See [Docker build validation](docs/DOCKER_BUILD.md) for the mitigation and validation boundary.

### Threat Model & Scope

Adversaries modeled: malicious prompt authors, compromised MCP servers, rogue agents, and insiders with log access. See [THREAT_MODEL.md](THREAT_MODEL.md) for the full model and residual risks.

**In scope:** JSON-RPC traffic routed through the gateway (stdio proxy or the HTTP control plane); heuristic detection; tamper-evident audit.

**Out of scope / not claimed:** It is not an OS firewall, endpoint agent, or complete DLP system. Its egress control is application-layer policy, not packet-level enforcement. Detectors are heuristic (false positives and negatives possible). Enforcement depends on the integration path; only routed traffic can be inspected or blocked.

### Security & Documentation

- [SECURITY.md](SECURITY.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY_AUDIT.md](SECURITY_AUDIT.md)
- [RUNBOOK.md](RUNBOOK.md) · [INCIDENT_RUNBOOK.md](INCIDENT_RUNBOOK.md) · [PRODUCTION.md](PRODUCTION.md)
- [Current metrics](VERIFIED_METRICS.md) · [Historical evidence archive](docs/archive/HISTORICAL_EVIDENCE.md) · [RESEARCH_REPORT.md](RESEARCH_REPORT.md)
- Detection lab: [detection_lab/README.md](detection_lab/README.md)
- Performance baselines: [docs/PERFORMANCE_BASELINE.md](docs/PERFORMANCE_BASELINE.md)

### Recruiter demo

See [60-second recruiter demo](docs/RECRUITER_DEMO_60S.md).

## Verification

### December 1 hosted main-branch snapshot

**806 passed, 0 skipped, 82.13% Python statement coverage** on hosted Python 3.12 at [source `842e54c61cb1`](https://github.com/poojakira/mcp-agent-security-gateway/tree/842e54c61cb1110226a2d58523f8aaf271d983d8), [CI run 46725680570](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/46725680570) and [test job 142923514646](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/46725680570/job/142923514646). This result is for the December 1 main-branch source, not the 834-pass November candidate. The November local candidate and its PARTIAL release assessment remain distinct; passing CI does not establish production readiness or field effectiveness.

### November 18 reviewed candidate

**Reviewed local candidate (not default branch): 834 passed, 0 skipped, 81.80% Python statement coverage; release decision PARTIAL.** Source: [`d2e7b6ea7c1a`](https://github.com/poojakira/mcp-agent-security-gateway/tree/d2e7b6ea7c1a1f9cb0fb71f73d0a692d8fa0410c) · [assessment](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/manifest.json) · [draft review #194](https://github.com/poojakira/mcp-agent-security-gateway/pull/194).

The reviewed candidate is separate from the default-branch snapshot. The evidence establishes the specific tested behavior, not production scale or field effectiveness.

## Integration boundaries

Only routed traffic is inspected. The default-branch proxy is not an OS sandbox; independent clients can bypass it. Heuristic detectors have false positives and negatives, and the egress and PII checks are scoped application-layer controls. Complete MCP conformance, arbitrary-server containment, credential lifecycle and external-effect reconciliation remain open in the reviewed candidate. Consult the threat model and release assessment before integration.

## Documentation

[Threat model](THREAT_MODEL.md) · [Runbook](RUNBOOK.md) · [Production considerations](PRODUCTION.md) · [Verified metrics](VERIFIED_METRICS.md) · [Research report](RESEARCH_REPORT.md)

- [Complete historical README at the original commit](https://github.com/poojakira/mcp-agent-security-gateway/blob/958e78c22947261d3b29258c3247462a6c7c2aef/README.md) — earlier test snapshots, audit history, integration examples and maintenance notes.
- [Reviewed-candidate evidence graphic](poster/reviewed-candidate-evidence.svg) — archived visual evidence, not a current-branch measurement.
- [Security policy](SECURITY.md) · [Contribution guidance](CONTRIBUTING.md)

## Security and credentials

Use your own authorized credentials and keep secrets outside Git. Use local ignored environment files or a secret manager; commit only empty or placeholder templates. Revoke or rotate any exposed credential at its provider before removing it from source and history.

## License

Proprietary / All Rights Reserved. See [LICENSE](LICENSE) and the prior-license history referenced above.
