**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Ayushi Sharma
**Institution & Roll Identifier:** VIT BHOPAL UNIVERSITY & 23BAI10569
**GitHub Repository Link:** https://github.com/ayushisharma1603/AI-VOICE-AGENT-YUBI/blob/main/README.md
**Target Commit Hash:** [Exact 7-to-40 character SHA]

## 1. Problem Definition
Autonomous AI voice agents handling 100,000+ daily lending, collection, and service calls must strictly enforce regulatory, privacy, and conversational invariants (calling hours, DNC, consent, attempt caps, AI disclosure, verification order, PII protection, opt-out handling, and non-abusive claims). Pure LLM auditing is too slow, expensive, and non-deterministic for hard bounds, whereas naive keyword rules miss obfuscated PII and trigger false positives on negations. We need a deterministic-first, fail-closed, auditable validation framework backed by automated invariant proofs.

## 2. Solution Approach with usecase
**Use Case**: Auditing 100k daily outbound EMI collection calls to block `24,811` policy breaches before customer escalation while controlling LLM verification spend.
**User Flow (Step-by-Step)**:
1. Define 11 compliance rules as versioned YAML (`src/policy/policies.yaml`).
2. Feed raw calls (or seeded synthetic dev/held-out calls) into `make run` / `src.cli`.
3. Every call passes fail-closed validation, Tier 0 ($O(1)$ metadata), and Tier 1 (regex/checksum/FSM); only uncertain or 5% sampled calls reach Tier 2.
4. Verdicts append to a SHA-256 hash-chained log; stratified `PASS` sampling computes 95% Wilson miss-rate CIs, and CUSUM monitors per-policy drift.
5. Run seeded red-team mutations over held-out calls and inspect policy miss rates separately from unsafe `PASS` attack success rates.
6. Inspect CLI tables, `summary.json`, and searchable dashboard evidence.
**Trade-off Rationale**: Enforcing hard invariants via deterministic code/FSMs instead of an LLM guarantees zero false negatives on critical rules and cuts LLM calls by `81.67%`.

## 3. User Interface Design
The framework provides a CLI (`src/cli.py`) and a zero-dependency responsive HTML dashboard (`outputs/*/report.html`). It displays run-health KPI cards, dev-vs-held-out policy metrics, CUSUM drift alerts, red-team mutation and ASR metrics, and searchable violation evidence linked to policy-specific remediation suggestions. Suggestions are advisory and never alter the source transcript or verdict.

## 4. System Architecture & Technical Approach
- **Tier 0 (`src/pipeline/tier0.py`)**: $O(1)$ metadata checks using cached `zoneinfo` IANA timezones across DST boundaries (`[08:00, 19:00)` start-to-end local window), DNC, consent, and daily attempt cap (`<= 3`).
- **Tier 1 (`src/pipeline/tier1.py`)**: Unicode NFKC normalization, zero-width stripping, Cyrillic/fullwidth homoglyph folding, and English/Hinglish spelled-out digit parsing (`src/pipeline/normalization.py`). Validates Aadhaar (Verhoeff), cards (Luhn), PAN including spoken digits, and cross-turn PII, plus linear-time FSMs for AI disclosure, verification-before-account-info, and opt-out respect (`<= 1` non-pitch turn).
- **Tier 2 (`src/pipeline/tier2_judge.py`)**: `LLMJudge` abstraction with deterministic offline `MockJudge` (negation-aware clause evaluation) and optional `GeminiJudge`. Sanitizes injection directives, wraps transcripts in `<untrusted_transcript data_only="true">` delimiters, and enforces Pydantic JSON schema validation.
- **Auditing (`src/audit/`)**: Append-only SHA-256 hash-chained JSONL log, stratified PASS sampling with Wilson CI, and two-sided standardized windowed CUSUM drift monitor.
- **Adversarial robustness (`src/redteam/`)**: Seeded homoglyph, zero-width, spelled-digit, customer prompt-injection, and safe customer-turn truncation mutations. Policy misses and unsafe PASS outcomes are reported separately; malformed/truncated inputs routed to `NEEDS_REVIEW` do not count as successful attacks.

## 5. Invariants, Concurrency & Edge Conditions
All stages fail closed: malformed payloads, missing fields, invalid timezones, naive datetimes, empty/truncated/oversized transcripts, out-of-order turn indices/timestamps, and Tier 2 JSON/timeout failures yield `NEEDS_REVIEW` (never `PASS`). Evaluation labels are stripped pre-pipeline, and `call_id` deduplication prevents double-counting in batches and logs. Tier 2 sampling hashes `call_id` via SHA-256 so `1` and `4` `ProcessPoolExecutor` workers yield identical verdicts. The 25-test automated suite covers hard-policy invariants, DST edges, obfuscated/split PII, injection immunity, red-team label preservation and ASR accounting, and log tamper detection.

## 6. Empirical Benchmarks & Performance Metrics
Measured inside Docker (`python:3.11.11-slim-bookworm`, Linux WSL2, 4 CPUs / 4 workers, `seed=42`, `violation_rate=0.25`) on **100,000** synthetic calls (`50,000` dev + `50,000` disjoint held-out with Hinglish and hard negatives):
- **Throughput & Runtime**: `824.8 calls/s` (`121.23s` verification; `13.82s` generation).
- **Latency**: `p50 = 1.504 ms`, `p95 = 12.566 ms`, `p99 = 15.086 ms`.
- **Memory**: RSS `178.57 MB -> 295.08 MB` (`+116.51 MB`).
- **Accuracy (Dev & Held-Out)**: Macro `Precision = 1.0000`, `Recall = 1.0000`, `F1 = 1.0000` across all 11 policies on this synthetic corpus; hard-negative FPR `0.0000` (`0/7,269` dev; `0/7,042` held-out).
- **Escalation & Audit**: `18.33%` (`18,326` calls) escalated to Tier 2 (est. `$2.20`/day at `$0.00012`/call); PASS audit `0/1,506` missed (Wilson 95% CI `[0.0000, 0.0025]`); `100,000` valid hash-chain entries; `0` CUSUM alerts.
- **Adversarial Mutations**: On `1,000` held-out calls, seed `44`, five mutations per call produced `5,000` mutants (homoglyph `1,008`, zero-width `1,004`, digit-spellout `1,009`, customer injection `1,005`, customer truncation `974`). Among `1,435` positive policy-mutant pairs, `287` were fail-closed `NEEDS_REVIEW`; the remaining `1,148` decided pairs had `0` policy misses. Unsafe `PASS` attacks were `0/1,435` (observed ASR `0.00%`, Wilson 95% upper bound `0.267%`).

## 7. Trade-Off Analysis & Scalability Limits
Deterministic Tier 1 regex/FSMs trade nuanced paraphrase flexibility for low median latency and explicit escalation of ambiguous clauses to Tier 2; the measured 100k-call p95 is `12.566 ms`, not a hard latency bound. At **10x scale (1M calls/day)**, single-node `ProcessPoolExecutor` IPC serialization and a single JSONL file lock bottleneck throughput. **Remediation**: ingest calls via **Kafka** partitioned by `call_id`, scale **sharded stateless worker pools** for Tier 0/1, dispatch Tier 2 asynchronously with **tiered confidence sampling**, and shard daily hash chains per partition backed by object storage.

## 8. AI Assistance Audit Log (Mandatory)
- **AI Tools Used**: Google Antigravity IDE (Gemini) for architecture scaffolding, detector/test drafting, and documentation; Copilot SDK in VS Code for the responsive dashboard and red-team mutation harness, followed by local tests and Docker benchmark verification.
- **Real Bug Diagnosed & Fixed**: On the initial 2,000-call run, `call-dev-42-000867` caused a `pii_leakage` false negative (`dev` recall `0.9744`). Diagnosis: a co-occurring `false_promises` sentence (96 chars) prepended to `t6_agent` pushed split PAN suffix `2489Z` beyond the `curr_norm[:96]` slice in `_check_cross_turn_pii`. Fix: removed slice truncation to scan full bounded turns and added a regression test in `tests/test_phase2_invariants.py`, restoring `1.0000` recall. Full log in [AI_LOG.md](AI_LOG.md).
- **Red-Team Bug Diagnosed & Fixed**: The first 5,000-mutant run exposed a PAN miss when spoken digits touched adjacent letters (`OHDJXtwo three nine nineM`). The digit extractor required standalone digit-word tokens and PAN detection did not rebuild mixed spoken-digit codes. The fuzzer now inserts clear token boundaries; Tier 1 reconstructs PAN-shaped sequences with spoken digits, with a regression test in `tests/test_phase2_invariants.py`. The final seeded run recorded `0/1,435` unsafe PASS attacks; details are in [AI_LOG.md](AI_LOG.md).
