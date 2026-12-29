# Partner Feedback and Triage

This describes how feedback from partners, testers and developers turns into a product decision. No feedback has been received through this process yet. The only partner input so far came directly from the Cerberus collaboration (see [PRODUCT.md](PRODUCT.md), PD-001 and PD-002).

## How to submit

Use **New issue** on GitHub and pick a template:

| Template | Use it for |
| --- | --- |
| Integration problem | Something did not work while following [PARTNER_ONBOARDING.md](PARTNER_ONBOARDING.md) |
| Documentation gap | The docs were wrong, missing or unclear |
| Feature request | A capability you need that does not exist |

**Security vulnerabilities:** do not open an issue. Use a private security advisory ([SECURITY.md](../SECURITY.md)).

**Never include:** API keys, tenant salts, customer names, real account IDs, internal hostnames, real IP addresses or log excerpts that contain any of these. Replace them with placeholders such as `acct-001` or `192.0.2.10`.

## What each report should tell us

Role · integration objective · integration path (stdio, HTTP, Python client) · environment (OS, Python version, commit) · what you did · what you expected · what happened · business impact · security impact · whether a workaround exists · your suggested improvement.

## Classification

The maintainer labels each report with exactly one category within five working days.

| Category | Typical signal | Default response |
| --- | --- | --- |
| `documentation-gap` | The product works, but the docs led the user wrong | Fix the docs |
| `configuration` | Wrong flag, missing environment variable, key format | Improve the error message or onboarding step; change a default only if many users hit it |
| `integration-limitation` | The chosen path cannot support the need (for example, direct enforcement of an external HTTP client’s tool call) | Document clearly; add to roadmap if it blocks a real integration |
| `usability` | The user eventually succeeded, but it took too long or was confusing | Improve onboarding or output |
| `missing-capability` | No path supports the need | Evaluate as a feature |
| `security-defect` | A control does not do what the docs say | Fix first. Move to a private advisory if exploitable |
| `reliability-defect` | Crash, hang, data loss, wrong decision under load | Fix |
| `feature-request` | A new capability the user wants | Evaluate as a feature |

## Deciding what to do

Ask these in order. Stop at the first "yes".

1. **Does a control fail to do what the docs promise?** Security defect. Fix before anything else.
2. **Did the product behave correctly, but the user could not tell how to use it?** Documentation or onboarding. Fix the docs and add the case to troubleshooting.
3. **Is the user's integration path unable to do this, while another path can?** Integration limitation. Point to the other path now; add parity to the roadmap if more than one partner hits it.
4. **Did a default make the user's correct setup fail?** Consider changing the default. Never change a default to be less secure.
5. **Does a supported capability crash, hang, lose data or give a wrong decision?** Reliability defect. Fix it.
6. **Is this a capability no path offers?** Evaluate it as a feature using the questions below.
7. **Otherwise:** defer or decline, and say why in the issue.

## Evaluating a feature request

Record in the issue, in a sentence each:

- **Problem:** what the user cannot do today.
- **Who has it:** how many separate reporters. One reporter is a signal, not a trend.
- **Security impact:** does building it reduce or add risk?
- **Effort and dependencies:** rough size and what it needs first.
- **Evidence confidence:** reproduced, reported only, or assumed.
- **Decision:** build next, add to roadmap, defer, or decline.

We do not score requests with RICE or similar formulas until there are enough reporters to estimate reach honestly.

## Closing the loop

Every issue ends with one of: *fixed in <commit>*, *documented in <file>*, *added to roadmap*, *deferred because <reason>*, or *declined because <reason>*. Product decisions that come out of feedback are added to [PRODUCT.md](PRODUCT.md) as a new PD entry.
