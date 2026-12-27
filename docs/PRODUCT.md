# Product Brief: MCP Agent Security Gateway

*Historical product review: December 25, 2026 against `ab94405`. Implementation evidence updated December 26 against `c87053dcc22a0d9d070746e464502a9fb19d30eb` (PR #212). Status: independent product, not commercially released. Latest reviewed release assessment: **PARTIAL**.*

## Problem

AI agents now act through tools: they read records, send messages and change accounts. In most agent frameworks, any tool an agent can see, it can call. Security teams then face four problems:

1. **Excessive permissions.** An agent built to look up accounts can also disable them, because both tools sit on the same server.
2. **No decision before execution.** Many controls log a call after it runs. By then the account is already disabled.
3. **Unclear attribution.** When several agents share a server, it is hard to tell which credential made which call.
4. **Weak audit.** Plain logs can be edited without detection.

**Evidence that the problem exists:** the MCP specification leaves authorization to the implementer, and the Cerberus integration (Sep–Oct 2026) required per-credential attribution that the partner could not get from raw MCP traffic. There is no customer research beyond that one partner. Severity for any specific organization is **not validated**.

## Intended users

| Persona | Job to be done | Current alternative |
| --- | --- | --- |
| AI agent developer | Ship an agent that can only call the tools it needs | Trust the framework, or hand-write checks per tool |
| Application security engineer | Review and approve which tools an agent may use, and prove it later | Code review and application logs |
| Platform engineer | Put one control in front of many agents and servers | Per-team conventions |
| Technology partner | Receive per-identity agent telemetry without raw secrets | Build a custom adapter for each source |

These are **intended** users. The only external user to date is Cerberus, a security startup that consumed test telemetry for eleven days. No organization runs the gateway in production.

## What it does today

| Capability | Path | Status | Evidence |
| --- | --- | --- | --- |
| Default-deny tool allowlist, dangerous-tool denylist, server allowlist | Stdio proxy | Shipped on `main` | `tests/test_policy_enforcement.py`, `scripts/partner_demo.py` |
| Egress rules (loopback, private, link-local denied) | Stdio proxy, policy engine | Shipped | Verified Dec 25 (see onboarding guide) |
| Unsupported MCP methods denied | Stdio proxy (CLI) | Shipped | Verified Dec 25 |
| Batch all-or-nothing | Stdio proxy | Shipped | Verified Dec 25 |
| Prompt-injection detector (heuristic) | Stdio proxy, HTTP control plane | Shipped | Synthetic fixtures only |
| PII and exfiltration detectors (heuristic) | HTTP control plane only | Shipped | Synthetic fixtures only |
| Server registration check | HTTP control plane | Shipped | Verified Dec 25 |
| **Tool allowlist on HTTP path** | HTTP control plane | Implemented for explicit server grants | See PD-004 |
| Hash-chained audit | Both paths, HMAC when configured | Local custody | Proxy writes decisions and replies separately |
| Privacy-preserving identity telemetry | Library | Shipped | Partner-verified (Cerberus) |
| OS-level isolation of MCP servers | n/a | **Not implemented** | Release assessment |
| Full MCP conformance, cancellation, concurrency | n/a | Not verified | Release assessment |
| Credential rotation, revocation | n/a | Not implemented | Release assessment |

## Where it does not compete

It is not an endpoint agent, network firewall, DLP product or OS sandbox. It does not detect attacks on traffic that does not pass through it. It does not replace a SIEM; it emits events that a SIEM can ingest.

## Requirements

**Functional**
- F1. Deny any `tools/call` whose tool is not explicitly allowed. *(Enforced on stdio and evaluated on HTTP.)*
- F2. Return a machine-readable reason with every decision. *(Met.)*
- F3. Never forward a denied call to the server. *(Met on stdio; verified by server receipts.)*
- F4. Record every decision in a tamper-evident log. *(Both paths record decisions. Use HMAC and single-writer storage.)*
- F5. Emit per-identity telemetry without raw credentials or addresses. *(Met.)*

**Security**
- S1. Fail closed on malformed input, detector errors and gateway unavailability. *(Met; tested.)*
- S2. Refuse to run in production mode where isolation cannot be enforced. *(Met.)*
- S3. Contain a compromised MCP server. *(Not met.)*

**Integration**
- I1. A partner engineer reaches a passing demo from a clean machine without help. *(Met once in a controlled run: see Metrics.)*
- I2. Telemetry fingerprints match the partner's SDK for the same inputs. *(Met after PR #111.)*

**Reliability and operations**
- R1. Health and readiness endpoints for orchestration. *(Met.)*
- R2. Externally anchored audit custody. *(Not met.)*

## Product decisions

Decisions marked **historical** are recovered from commits and PRs. Decisions marked **Dec 2026** were made during this review.

### PD-001 (historical, Sep 29, 2026) · Vendor-neutral telemetry adapter
- **Problem:** Cerberus needed gateway events in its schema.
- **Options:** a Cerberus-specific module, or a vendor-neutral module that implements the same contract.
- **Decision:** vendor-neutral (`b11f48e`, "Rename identity telemetry helper to vendor-neutral module").
- **Trade-off:** slightly more abstraction now; no rewrite for the next partner.
- **Validation:** Cerberus attribution tests passed. Reuse by a second partner is **not yet tested**.

### PD-002 (historical, Oct 5, 2026) · Match the partner's salt encoding instead of asking the partner to change
- **Problem:** gateway and partner SDK produced different fingerprints for the same credential.
- **Options:** ask the partner to accept UTF-8 salts; decode the partner's canonical hex salt in the gateway; support both.
- **Decision:** decode 64-character hex salts to bytes and keep UTF-8 for other salts (PR #111).
- **Trade-off:** two salt interpretations in one function. Accepted because changing a partner's production contract is more costly than a branch in our adapter.
- **Validation:** regression vector in `tests/test_identity_telemetry.py`.

### PD-003 (historical, Aug 26, 2026) · Fail closed on detector failure
- **Problem:** a detector exception could let a call through.
- **Decision:** treat any detector error as INDETERMINATE and block in enforcement mode (`fabcf7b`).
- **Trade-off:** availability for security. A broken detector stops agents until fixed.

### PD-004 (Dec 2026) · HTTP tool authorization

PR #212 is merged on main. HTTP inspection requires an explicit per-server tool grant; both paths use the shared policy engine. HTTP inspection establishes a policy decision, not evidence of external execution. Stdio records decisions before forwarding and correlates replies, but a reply does not independently establish external effects. The following alternatives describe the historical decision.

- **Original gap (December 25):** partners who cannot route through stdio (agents that call tools in-process) get no per-tool authorization. At the historical review snapshot, the HTTP path could allow `shell_exec` on a registered server.
- **Historical evidence:** reproduced December 25, 2026 against `ab94405`; the merged remediation is PR #212.
- **Options considered:**

| Option | User value | Security impact | Effort | Risk |
| --- | --- | --- | --- | --- |
| A. Apply `PolicyEngine` on `/v1/inspect_call` | High: every integration path gets the same rules | Closes the gap | Small: the engine already exists | Breaking change for callers that rely on today's permissive behavior; there are no known production callers |
| B. Document the gap only | Low | Gap remains | None | Partners may assume parity |
| C. OS-level sandbox for stdio servers | High for one path | Large | Large | Platform-specific; does not help the HTTP path |
| D. Wider MCP protocol coverage | Medium | Small | Medium | Adds surface before the core rule is consistent |

- **Decision:** A was implemented by PR #212. B documented the historical gap. Per-tool observability remains planned; C and D are deferred.
- **Decision owner:** Pooja Kiran (maintainer).
- **Expected outcome:** matching policy decisions for equivalent supported requests with equivalent policy configuration. This does not establish full protocol parity or actual execution.
- **Validation:** `tests/test_decision_path_parity.py` and `tests/test_stdio_evidence.py` are included in the merged implementation. [Hosted CI](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/52016195513) passed at the exact implementation commit.
- **Review condition:** revisit if a partner needs a path that cannot carry a policy configuration.

### PD-005 (Dec 2026) · Why integration ease and observability come before more protocol coverage
A remaining hypothesized partner cost is understanding which path enforces what and why a call was denied. The historical PD-004 authorization gap has been remediated; broader parity and troubleshooting time remain unverified. The demo shows that the reason codes are already present; they are not yet surfaced in metrics or a dashboard per tool. More MCP methods would widen what must be secured before the existing rules are consistent.

## Roadmap

| Item | Problem it solves | State | Rationale |
| --- | --- | --- | --- |
| Partner demo and onboarding guide | Partners could not see enforcement working end to end | **Shipped** | Lowest-cost way to cut integration friction |
| Issue templates and triage process | Feedback had no structured entry point | **Shipped** | Needed before asking partners for feedback |
| Partner enablement lab (simulated Microsoft connector) | Partners cannot tell enablement gaps from product gaps; sensitive actions need human approval | **Shipped (local prototype)** | See [labs/partner_enablement](../labs/partner_enablement/README.md) |
| Built-in approval step for sensitive tools | The lab implements approval outside the gateway | Planned | Every partner would otherwise rebuild it |
| Tool authorization on HTTP path (PD-004) | Configuration errors | Implemented | Grant only the explicit tools for each registered server |
| Audit logging in the stdio proxy | Unknown execution after interruption | Implemented | Persist before forwarding, correlate the reply and reconcile independent receipts |
| Per-tool decision metrics | Operators cannot see which tools are denied and why | Planned | Supports the troubleshooting-time KPI |
| Shared fingerprint test vector in telemetry docs | Salt mismatches found late | Planned | Direct lesson from Cerberus |
| Externally anchored audit | Local audit log can be deleted | Deferred | Needs a deployment target to anchor to |
| Credential rotation | Manual key changes | Deferred | Matters once there is a real deployment |
| OS sandbox for stdio servers | Compromised server not contained | Deferred | Large, platform-specific |
| Full MCP conformance | Unsupported methods are denied, not supported | Deferred | Widen only after rules are consistent |
| Universal prompt-injection protection | n/a | **Out of scope** | Not achievable with heuristics; not claimed |

## Metrics

### Measured (controlled, December 25, 2026)

| Measure | Value | How measured | Limits |
| --- | --- | --- | --- |
| Time from clone to passing demo | **108.5 s** (clone 0.1, venv 41.0, pip upgrade 41.7, install 25.3, demo 0.4) | `onboarding_measure.sh`: fresh clone, fresh venv, the guide's commands only | One run, one machine (Linux, Python 3.12), by the maintainer. Not a partner measurement |
| Demo invariants | 10 of 10 pass | `scripts/partner_demo.py --check` | Synthetic inputs |
| Denied calls reaching the server in the demo | 0 of 1 | Server receipts | One denied call |
| Tampered audit entries detected | 1 of 1 | Demo step 5 | One edit type |
| Historical test suite | 806 passed, 82% statement coverage | Local, Python 3.12 | December 25 review; hosted run 46725680570. Not the latest source |

### Later hosted checkpoint (December 26, 2026)

At `c87053dcc22a0d9d070746e464502a9fb19d30eb`, [CI run 52016195513](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/52016195513) reported 871 passing tests, 90 warnings and 83% displayed statement coverage on Python 3.12. This is an engineering verification checkpoint, not independent review, partner adoption or production effectiveness.

### Proposed KPIs (not yet measured)

| KPI | Definition | Numerator / denominator | Data source | Baseline | Target rationale | Decision it informs |
| --- | --- | --- | --- | --- | --- | --- |
| Time to first verified integration | Clone to acceptance tests A1–A4 passing in the partner's own environment | n/a (duration) | Partner onboarding notes | 108.5 s demo-only, maintainer | Set after three partner runs; no target until then | Whether onboarding docs or install need work |
| Integration failure rate | Partner onboardings that stop before A4 | Stopped / started | Issue tracker label `onboarding` | None | None until data exists | Docs vs. product fix |
| Unauthorized execution in controlled tests | Denied calls that appear in server receipts | Receipts with denied tool / denied calls | Demo and acceptance test A3 | 0 / 1 | Must stay 0 | Release blocker if non-zero |
| Decision path consistency | Requests that get the same decision on stdio and HTTP | Matching / tested requests | New parity test (PD-004) | Historical mismatch. See current parity tests | 100% | Whether PD-004 is done |
| Troubleshooting time | Time from a partner's issue to a documented cause | Duration | Issue timestamps | None | None until data exists | Which docs to improve |
| Audit completeness | Decisions with a record | Compare the proxy log with independent receipts | Synthetic fixtures only | Every mediated frame | Investigate unmatched sends before retries |

There are no adoption, usage, retention or revenue figures because there are no production users.

## Release readiness

| Gate | State |
| --- | --- |
| Full suite at the December 26 implementation commit | Yes (871 passed on Python 3.12; hosted run 52016195513) |
| Reviewed release assessment | PARTIAL (Nov 18 candidate) |
| Stdio proxy production mode | Refuses to start by design |
| HTTP path tool authorization | Implemented for registered servers with explicit tool grants |
| Independent security review of current source | Not done |
| Partner-run acceptance tests | Not done outside Cerberus test events |

**Decision: not ready for production.** Ready for local evaluation and partner test integrations with synthetic data.
