# First peer review (2026-12-01)

These files are the first peer review of the plan. They were written against the
first draft, a 414-line Markdown export, so the line numbers and "Q1" to "Q17"
references in them point at that draft, not at the current `PLAN.md`.

`PLAN.md` at the repository root is the revised plan. Its section "What the first
review changed" lists which findings were adopted, which were re-checked in
source, and which were not adopted.

| File | Covers |
|---|---|
| `PLAN-REVIEW.md` | Consolidated verdict, the list of required edits, a fact-check ledger, answers to the draft's questions |
| `01-wasm-runtime.md` | WASM rules, soft floats, engines, execution profiles |
| `02-state-and-oracle.md` | Consensus surface, state store, existing Rust crates, the verification oracle |
| `03-licensing-ecosystem-precedents.md` | Licences, forks in use, precedents, finality thresholds |
| `04-architecture-roadmap-agents.md` | Architecture, roadmap, delivery with agents, risks |
| `05-verification-and-factcheck.md` | Line and test counts, internal contradictions in the draft, cross-checks of the other reports |
| `06-v2-delta-check.md` | A second pass on the revised plan. Its line numbers refer to `PLAN.md` at commit `439621e`; its requested fixes are applied in the commit that added it |
| `07-progress-review.md` | A review of the code, not the plan: the commits from `571cad6` to `5f74573` and the execution work in progress on 2026-12-02, read against Spring `main` |

Paths such as `spring/...`, `hyperion-tools` and `rs-abieos` in these files refer
to local checkouts of those repositories at the commits named in each report.
