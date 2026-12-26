# Secure AI Agent Partner Enablement Lab

**Simulation only.** Approvers are synthetic actor labels, without authenticated human identity. This exercise has no Microsoft tenant, published agent, employment, partnership, endorsement or production approval. The lab’s synthetic approval records are separate from the proxy’s automatic audit.

> **Simulation notice.** This lab runs locally with synthetic data. The security data connector is **simulated**: it imitates a few documented Microsoft Sentinel MCP triage tools and one Microsoft Graph action, and it does not contact Microsoft. No Microsoft tenant, Security Copilot capacity, Sentinel workspace or Entra Agent ID was used. Nothing here is evidence of a Microsoft Security deployment.

## The product question

*When a partner cannot get a secure AI agent working, is the cause an enablement gap, an integration limitation, a security requirement doing its job, or a missing product capability?*

Each answer leads to a different fix, owned by a different team. Getting it wrong is costly. Treating a security requirement as a bug invites someone to weaken a control. Treating an enablement gap as a missing feature puts engineering work on the roadmap that a paragraph of documentation would have solved.

## Customer scenario

A technology partner (an ISV) is building an AI-assisted **identity investigation agent** for its customers' security operations teams. The agent:

1. Lists high-severity incidents.
2. Pulls the related alerts and their evidence.
3. Explains which user looks compromised and why.
4. Recommends disabling that account.

Disabling an account is a sensitive action. A wrong call locks out an employee; a missed one leaves an attacker inside.

## Personas

| Persona | Needs |
| --- | --- |
| Partner engineer | Get the agent calling the right tools with the least permission, and understand failures quickly |
| Partner product manager | Know whether a blocker is theirs to fix or the platform's |
| Customer SOC analyst | Trust the agent's reasoning and approve sensitive actions |
| Customer security administrator | Grant the narrowest permissions and see an audit trail |
| Platform partner-enablement PM | Turn repeated partner blockers into the right fix: docs, onboarding, defaults or features |

## Requirements

| ID | Requirement | How the lab meets it |
| --- | --- | --- |
| R1 | The agent investigates with read-only tools only | Standing allowlist contains only the five read tools |
| R2 | A sensitive action never runs without a named human approval | `Lab.call` always strips sensitive tools from the caller's allowlist. It adds one back only for an approved, unused ticket that matches the tool and arguments, and consumes the ticket before forwarding. Pending, rejected and reused tickets are refused (tested) |
| R3 | The agent cannot approve its own request | `decide()` rejects approver == agent identity and audits the attempt |
| R4 | Findings are explainable | Output lists the alerts used, ATT&CK techniques, recommendation and a stated confidence |
| R5 | Every decision is auditable | 16 hash-chained entries per run, HMAC-keyed; chain verifies. Each tool entry records the gateway authorization (`authorized`, reason code, rule) separately from the connector `outcome` (`success`, `connector_error`, `denied_by_gateway`) |
| R6 | Denied calls never reach the connector | Connector call log is checked; the denylisted tool, the typo and the non-allowlisted call are absent |
| R7 | Each partner failure is classified the same way by an engineer and a PM | `diagnose()` uses only evidence the gateway returns |

## What the lab demonstrates (`python labs/partner_enablement/lab.py`)

| Step | Result |
| --- | --- |
| Investigate | Incident `inc-1001`; affected user `alex@example.com`; techniques T1110.003 (password spraying) and T1078.004 (cloud accounts); two alerts cited |
| Agent tries to disable the account directly | Denied (`DENY_TOOL_NOT_ALLOWED`); no account disabled; classified **security requirement** |
| Agent tries to approve itself | Rejected and audited |
| Pending ticket presented before approval | Refused; account not disabled |
| Analyst approves | Account disabled exactly once |
| Same ticket presented again | Refused (already used) |
| A rejected ticket for another account | Refused; account not disabled |
| Typo in tool name (`ListIncident`) | Classified **enablement gap**: not a tool the server offers |
| Tool exists but is not allowlisted | Classified **enablement gap**: configuration |
| Denylisted tool (`shell_exec`) | Classified **security requirement**; never reached the connector |
| Unknown alert ID | Classified **enablement gap**: argument value |

Verified by `tests/test_partner_enablement_lab.py` (25 tests, including negative controls that confirm the checks fail when the behavior is broken, and connector contract tests for `inputSchema`, malformed arguments and user-ID resolution).

## Diagnosis rules

| Evidence from the gateway | Category | Owner of the fix |
| --- | --- | --- |
| `-32001` with `DENY_DANGEROUS_TOOL` | Security requirement | Nobody: explain the rule |
| `-32001` with `DENY_TOOL_NOT_ALLOWED` on a sensitive tool | Security requirement | Partner: use the approval flow |
| `-32001` with `DENY_TOOL_NOT_ALLOWED`, tool exists on the server | Enablement gap | Partner: configuration; platform: clearer docs |
| `-32001` with `DENY_TOOL_NOT_ALLOWED`, tool not on the server | Enablement gap | Partner: tool name or server |
| `-32001` "Unsupported MCP method" | Integration limitation | Platform: point to `tools/call`; track parity |
| `-32602` from the connector, or an MCP `result` with `isError: true` | Enablement gap | Partner: argument names or values |
| Sensitive tool requested over the HTTP control plane | Missing capability | Application must enforce the HTTP decision and retain receipts |
| Anything else | Missing capability (unclassified) | Platform: investigate |

A rule that sends failures to "missing capability" by default is deliberately conservative. An unclassified failure should be investigated by the platform team, not dismissed as partner error.

## Integration alternatives considered

| Option | What it would take (documented) | Decision |
| --- | --- | --- |
| **A. Local prototype with a simulated connector** | Nothing beyond this repository | **Chosen.** No tenant or licenses available; zero cost; shows the control and diagnosis logic |
| B. Partner agent in Security Copilot (YAML manifest with `AgentDefinitions`) | Security Copilot capacity (SCUs, billed hourly, minimum one; or Microsoft 365 E5/E7 inclusion); Security Operator to build and test, Security Administrator to create SCUs; an Owner must allow custom plugin upload | Deferred: needs a tenant and capacity |
| C. Agent calling the Sentinel MCP triage collection (`https://sentinel.microsoft.com/mcp/triage`) | Defender XDR, Defender for Endpoint, or Sentinel onboarded to the Defender portal; Security reader role; home tenant only | Deferred: needs a tenant |
| D. Agent identity in Microsoft Entra Agent ID with Graph permission to disable accounts | Agent identity blueprint and agent identity; Graph `User.EnableDisableAccount.All` + `User.Read.All` (least privileged for `accountEnabled`) | Deferred: needs a tenant and admin consent |

Sources: Microsoft Learn pages on Security Copilot agent development, agent manifest, SCU capacity, Sentinel MCP get-started and triage collection, Entra Agent ID, and Graph user update. All retrieved December 25, 2026. Features marked prerelease on those pages may change.

## How this maps to the real platforms (integration contract)

| Lab element | Real counterpart | Gap to close before a real deployment |
| --- | --- | --- |
| `ListIncidents`, `GetIncidentById`, `ListAlerts`, `GetAlertByID`, `ListUserRelatedAlerts` | Same-named tools in the Sentinel MCP triage collection | Parameter names follow the docs; response shapes are simplified. Validate against a live tenant |
| `DisableUserAccount` | Graph `PATCH /users/{id}` with `{"accountEnabled": false}` | Real call needs an Entra identity with `User.EnableDisableAccount.All` + `User.Read.All` and the right admin role coverage for privileged targets |
| Agent identity string `agent:partner-investigator` | Entra agent identity (service principal created from a blueprint) | The lab uses a label, not an authenticated identity |
| Analyst approval in `decide()` | A real approval channel (ticketing, Teams, Security Copilot interactive agent) | The lab trusts the approver string; a real system must authenticate the approver |
| Gateway allowlist per call | Least-privilege Graph scopes and Security Copilot RBAC | Two layers would exist in production; the lab shows only the gateway layer |
| HMAC audit chain | Gateway audit plus Entra sign-in and audit logs for agents | Audit log is local and not anchored |

## Security risks and how the design responds

| Risk | Response in the lab | Residual risk |
| --- | --- | --- |
| Agent disables the wrong account | Human approval with rationale and confidence | Approver can still be wrong |
| Agent approves itself | Rejected and audited | Approver identity is not authenticated in the lab |
| Prompt injection in alert text pushes the agent toward a destructive tool | Destructive tools are not on the standing allowlist; denylist blocks `shell_exec` | The gateway's injection detector is heuristic |
| Standing broad permissions | Approval grants a one-call allowlist for one tool | Real Graph scopes are broader than one call |
| Silent failures misread as success | Diagnosis returns category, evidence and next step | Unclassified failures fall back to "missing capability" |

## Prioritized backlog (if this lab became a product feature)

| Priority | Item | Problem | Rationale |
| --- | --- | --- | --- |
| 1 | Built-in approval step in the gateway | Today the lab implements approval outside the proxy | Every partner would otherwise rebuild it |
| 2 | Return the diagnosis category in the gateway's error payload | Partners must infer the category | Cuts troubleshooting time directly |
| 3 | Tool authorization on the HTTP path (PD-004) | Per-server grants are evaluated on HTTP | The caller must enforce each decision |
| 4 | Audit writes from the stdio proxy | Proxy frames and synthetic approval records are separate | Check both chains when investigating |
| 5 | Validate against a live Sentinel triage collection | Response shapes are simplified | Needs a tenant; do once access exists |
| Deferred | Publish as a Security Copilot agent | Needs capacity and a tenant | Revisit with an authorized environment |

## Proposed measures (none measured with partners)

| Measure | Definition | Current value |
| --- | --- | --- |
| Unapproved sensitive actions executed | Connector `DisableUserAccount` calls without an approved ticket | 0 in the lab run |
| Diagnosis agreement | Failures where the category matches a reviewer's independent classification | 4 of 4 lab cases match the expected category; no independent reviewer yet |
| Time to classify a partner failure | From error to category | Not measured |
| Share of partner blockers by category | Enablement / integration / security / missing | No partner data yet. Would decide where enablement effort goes |

## Deployment prerequisites (for a real pilot)

Prerequisites depend on which integration option the pilot uses. Do not buy Security Copilot capacity for a pilot that only uses option C or D.

**All options**
1. A Microsoft Entra tenant you are authorized to use, with test accounts only.
2. A test plan that repeats this lab's acceptance checks against the live tools.
3. A cleanup plan for everything below that the pilot creates.

**Option C: agent calls the Sentinel MCP triage collection directly**
- Defender XDR, Defender for Endpoint, or Sentinel onboarded to the Defender portal.
- Security reader role to list and invoke tools. Home tenant only; no guest or delegated access.
- No Security Copilot capacity is listed as a prerequisite for this collection.

**Option D: agent performs the disable action through Microsoft Graph**
- An Entra identity for the agent (an Agent ID agent identity, or an app registration) granted only `User.EnableDisableAccount.All` + `User.Read.All` by an administrator.
- Note that disabling privileged accounts needs higher admin role coverage in delegated scenarios.
- Cleanup: remove the identity and its permissions.

**Option B: partner agent published in Security Copilot**
- Security Copilot capacity: provisioned SCUs (billed hourly, minimum one) or Microsoft 365 E5/E7 inclusion capacity.
- Roles: Security Administrator to create SCUs; Security Operator to build and test agents; a Copilot owner to allow custom plugin upload.
- Cleanup: delete SCU capacity when not testing; uninstall the agent.

## Limitations

- Simulated connector and synthetic data only. Response shapes are simplified.
- No authenticated identities; actor and approver are labels.
- The approval check is enforced in the lab's `Lab.call`, not in the gateway. A partner who bypasses `Lab.call` and builds their own allowlist bypasses it. Moving approval into the gateway is backlog item 1.
- One scripted scenario, written by the person who built the diagnosis rules. That is a fixture test, not an evaluation.
- No Microsoft service was called, and no Microsoft product deployment experience is claimed.
