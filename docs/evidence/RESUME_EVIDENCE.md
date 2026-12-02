# Resume Evidence

## Portfolio and release evidence — November 18, 2026

**Reviewed local candidate (not default branch): 834 passed, 0 skipped, 81.80% Python statement coverage; release decision PARTIAL.** Source: [`d2e7b6ea7c1a`](https://github.com/poojakira/mcp-agent-security-gateway/tree/d2e7b6ea7c1a1f9cb0fb71f73d0a692d8fa0410c) · [assessment](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/mcp-agent-security-gateway/blob/4f83f01a3ed8aca5639143fe2179afb0f864f46e/release-evidence/manifest.json) · [draft review #194](https://github.com/poojakira/mcp-agent-security-gateway/pull/194).

This is the snapshot used by the professional portfolio and resume, not a new main-branch or hosted CI result. Historical October CI and poster measurements remain valid only at their cited commits. Broader MCP conformance, arbitrary-server containment, externally anchored audit and deployment privacy/recovery gates remain open. No production or universal detection claim.


This file preserves the quantitative snapshot used in previously submitted application material without confusing it with the repository's newer state.

## Frozen application snapshot

- **622 passing tests**
- **78% statement coverage**
- **9 MITRE ATT&CK-mapped Elastic Security detection rules**
- **21 core SIEM tests**

### CI proof

GitHub Actions run: https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/33696855146  
Head commit: `cb604fd1b812fcf28eb010c65be7bccc307aaf5d`  
Python 3.11 job: `100467629575`

The successful CI log reports:

```text
TOTAL 4679 1010 78%
Required test coverage of 77% reached. Total coverage: 78.41%
622 passed in 62.40s
Collected 622 tests
```

The resume rounds 78.41% to **78%**.

### Detection-rule proof

`detection_rules/elastic_rules.toml` contains **9** `[[rule]]` records.

### SIEM-test proof

`tests/test_siem.py` contains **21** `test_*` functions covering ECS formatting, correlation behavior, and shipping behavior.

## Historical October repository snapshot

The maintained evidence index is [VERIFIED_METRICS.md](../../VERIFIED_METRICS.md).

The separately verified December 1, 2026 hosted main-branch snapshot recorded **806 passed, 0 skipped, 82.13% Python statement coverage** at [source `842e54c61cb1`](https://github.com/poojakira/mcp-agent-security-gateway/tree/842e54c61cb1110226a2d58523f8aaf271d983d8), [CI run 46725680570](https://github.com/poojakira/mcp-agent-security-gateway/actions/runs/46725680570). The portfolio uses the November 18 reviewed candidate: **834 passed, 81.80% coverage**. See the [engineering evidence register](https://github.com/poojakira/Pooja_Kiran_Portfolio_Website/blob/main/docs/ENGINEERING_EVIDENCE.md).

October cited CI code snapshot: `c75c52db` (CI run `38462601803`, October 13, 2026).

- **782 passing tests**
- **81.93% statement coverage** (5,657 statements, 1,022 missed)
- **69 prompt-injection patterns**
- **9 Elastic Security rules**
- **21 core SIEM tests**
- Stable multi-credential authentication plus trusted-proxy-aware source attribution
- Local HMAC-SHA256 credential/network fingerprinting without raw credential/IP export
