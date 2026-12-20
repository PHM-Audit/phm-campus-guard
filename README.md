# phm-campus-guard

Deterministic verifiers for campus AI governance — part of the [PHM](https://github.com/PHM-Audit) judgement-kernel family (PASS / FLAG / VETO three-state verdicts, sha256 audit trail, injection-tested).

Two kernels, zero heavy dependencies:

## 1. AgentLogCheck (`agentlogcheck/`) — agent audit-log verification

Turns "sampled log checks" from policy text into a runnable check. Given a filing declaration (identity code, allowed paths / domains / actions) and runtime event logs (JSON lines), it verifies:

| Rule | Checks | Policy anchor (CN) |
|---|---|---|
| L0 agent-identity | unique identity code present | MIIT notice 42 (agent进网管理) |
| L1 path least-privilege | file access ⊆ declared working dirs | 中科院《诚信提醒》提醒四 |
| L2 egress whitelist | outbound domains ⊆ filed list | "严禁越权获取、不得批量导出" |
| L3 action-boundary | executed actions ⊆ declared set | 信通院《智能体发展自律公约》"越权操作紧急叫停" |
| L4 log-integrity | monotonic timestamps, contiguous seq (gap → FLAG) | "留存审计日志" |
| L5 dangerous-args | destructive command patterns in tool-call args | aligned with ATR-2026-02869 |

Tests: 7/7 (clean log PASS + six injection classes VETO/FLAG). Records carry sha256.

## 2. PaperCheck (`papercheck/`) — deterministic paper verification

**Not** an "AI-rate" probabilistic detector (those are being dropped: WSU cancelled Turnitin AI detection Feb 2026, aligning with UC-Berkeley, UW, Michigan State and other R1s; domestic AIGC detectors show ~40-point cross-platform spreads). PaperCheck instead verifies **what can be deterministically checked**:

| Rule | Checks |
|---|---|
| P1 citation-format | required fields present |
| P2 doi-resolvable | DOI resolves via Crossref |
| P3 crossref-match | title similarity + year + first-author vs registered record (fabricated citations → VETO) |
| P4 citation-anchor | in-text refs ↔ bibliography, ghost citations → VETO |
| P5 data-consistency | table sums, percent totals |
| P6 retraction-status | cited work retracted (Crossref update-to) → FLAG "must declare" |

Live validation: real paper (10.1038/nature12373) 25/25 rules PASS; citing the retracted Lancet hydroxychloroquine paper → P6 FLAG. Crossref API is free and keyless; rules degrade to NA offline.

## Run

```bash
python papercheck/test_papercheck.py     # 5/5, live Crossref
python agentlogcheck/test_agentlogcheck.py  # 7/7, offline
```

## Scope & honesty

- Verdicts are scoped to listed rules only; PASS ≠ "the paper is human-written", VETO ≠ "the paper is fraudulent" — it means a determinate check failed and deserves human review.
- These tools assist, never replace, human academic-integrity or security review.
- No data leaves the machine except DOI lookups to api.crossref.org.

License: MIT. Part of the PHM judgement-kernel product family.
