# Verified Metrics — Candidate and historical evidence

> **Evidence navigation:** November 18 reviewed candidate: 834 passed / 81.80%; December 1 hosted main snapshot: 806 passed / 82.13%. These are distinct source revisions. [Canonical evidence register](https://github.com/poojakira/Pooja_Kiran_Portfolio_Website/blob/main/docs/ENGINEERING_EVIDENCE.md).

## December 1, 2026 hosted main-branch verification

**806 passed, 0 skipped, 82.13% Python statement coverage** on hosted Python 3.12 at [source `842e54c61cb1`](https://github.com/poojakira/mcp-agent-security-gateway/tree/842e54c61cb1110226a2d58523f8aaf271d983d8), [CI run 46725680570](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/46725680570) and [test job 142923514646](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/46725680570/job/142923514646). This result is for the December 1 main-branch source, not the 834-pass November candidate. The November local candidate and its PARTIAL release assessment remain distinct; passing CI does not establish production readiness or field effectiveness.


## Portfolio and release evidence — November 18, 2026

**Reviewed local candidate (not default branch): 834 passed, 0 skipped, 81.80% Python statement coverage; release decision PARTIAL.** Source: [`d2e7b6ea7c1a`](https://github.com/poojakira/mcp-agent-security-gateway/tree/d2e7b6ea7c1a1f9cb0fb71f73d0a692d8fa0410c) · [assessment](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/manifest.json) · [draft review #194](https://github.com/poojakira/mcp-agent-security-gateway/pull/194).

This is the snapshot used by the professional portfolio and resume, not a new main-branch or hosted CI result. Historical October CI and poster measurements remain valid only at their cited commits. Broader MCP conformance, arbitrary-server containment, externally anchored audit and deployment privacy/recovery gates remain open. No production or universal detection claim.


## Full Python suite

| Run | Tests passed | Statement coverage | Evidence |
|---|---:|---:|---|
| Local Windows Python 3.12.10, October 12, 2026 *(for reproducibility reference)* | 782 | 81.47%: 5,657 statements / 1,048 missed | Local run at `b6d7122`; 26-statement gap due to Linux-only paths; see platform note below |
| **Hosted Linux Python 3.12.15, October 13, 2026** | **782** | **81.93%**: 5,657 statements / 1,022 missed | [GitHub Actions run 38462601803](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/38462601803), commit `c75c52db` — **October hosted result** |

**Platform boundary:** These are different environments and dates. Of the 26 additional missed Windows statements, 22 are in `defense10/network_monitor.py` (Windows 57 missed versus Linux 35) and 4 in `production/identity_shipper.py` (Windows 56 missed versus Linux 52). The source includes Linux-only `/proc/net` reading and POSIX-only directory fsync logic. Both complete Python suites passed; coverage is **not a detector effectiveness percentage**.

**Scope:** The current runtime has **69 named prompt-injection signatures**; this is a code-inventory count, not independently measured precision/recall. The repository includes 9 Elastic rule records and 21 core SIEM tests, not evidence of a live SOC. The local Python policy enforcement suite passed 15 tests. Rego/OPA verification was not performed in this audit. Only tool traffic routed through a supported integration can be inspected or blocked. The connection-table monitor is observational, not a packet-filtering firewall. The eBPF code was not demonstrated as deployed in these test runs.

## Reproduce local Windows evidence

With Python development dependencies and `pytest-cov` available at the cited checkout. Select Python 3.12 explicitly; use **Python 3.12.10** when exact patch-level reproduction is required:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
py -3.12 -m pytest tests -q -p pytest_cov -p no:cacheprovider --override-ini addopts='' --cov=mcp_monitor --cov-report=term --disable-warnings
```

## Historical evidence

The previous **723 tests / 81.91% coverage / 55-signature** snapshot at `008775c8878cc70c50247baa223da3256e093316` ([CI run 37184196303](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/37184196303)) is preserved in the [dated historical archive](docs/archive/HISTORICAL_EVIDENCE.md), not presented as the current result.
