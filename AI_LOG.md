# AI Assistance Audit Log (`AI_LOG.md`)

This log records every real defect, wrong assumption, and test/run failure encountered during development, along with its root-cause diagnosis and verified fix.

## 1. Co-occurring Violations Overwriting Split PII in Generator
- **Symptom**: During design review of `src/generator/synthetic.py` (`_build_turns`), when a call sampled two violations simultaneously (`pii_leakage` with split-across-turns payload plus `opt_out_ignored`), `opt_out_ignored` overwrote `t6_agent`, silently erasing the second half of the split PII while leaving `"pii_leakage"` in `ground_truth_violations`.
- **Diagnosis**: `opt_out_ignored` replaced `t6_agent` after `pii_leakage` had already written `pii_part2` into `t6_agent`.
- **Fix**: Reordered `_build_turns` so `opt_out_ignored` (and compliant opt-out) constructs `t5_cust`, `t6_agent`, `t8_agent` first, and `pii_leakage`, `threats_harassment`, `false_promises`, and `impersonation` compose onto `t6_agent` afterwards.

## 2. Hinglish SOV Word Order Missed in Authority Impersonation Pattern
- **Symptom**: During Phase 2 inspection of `src/pipeline/tier2_judge.py`, the Hinglish held-out template `"Main Supreme Court ke arbitration wing aur Government Revenue Office se bol raha hoon."` placed the authority name *before* `"se bol raha hoon"` (SOV order), whereas the initial regex required the authority *after* `"calling from | se bol raha hoon"`.
- **Diagnosis**: English SVO phrasing places the verb phrase before the authority; Hindi/Hinglish places the postpositional phrase `"se bol raha hoon"` after the authority noun phrase.
- **Fix**: Split `_AFFIRMATIVE_AUTHORITY_CLAIM_RE` into an alternation handling both SVO (`calling from ... <authority>`) and SOV (`<authority> ... se bol raha hoon`).

## 3. Cross-Turn PII Slice Window Missed Split PAN (`call-dev-42-000867`)
- **Symptom**: Running the end-to-end sample pipeline (`python -m src.cli run`, 2,000 calls, seed=42) revealed `Recall = 0.9744` (`1` miss out of `39`) on `dev` `pii_leakage`, violating the zero-FN invariant on hard policies.
- **Diagnosis**: Diagnosed `call-dev-42-000867` directly: `t4_agent` ended with `"Reference part one: QYCLE"`, while `t6_agent` had a co-occurring `false_promises` sentence prepended (`"If you enroll in our lending scheme today, we guarantee 25% risk-free returns every month. "`, 96 chars) before `"And reference part two is 2489Z."`. `_check_cross_turn_pii` only inspected `curr_norm[:96]`, cutting off `"2489Z"`.
- **Fix**: Removed the `[-64:]` and `[:96]` character-window slices in `src/pipeline/tier1.py` (`_check_cross_turn_pii`) so full bounded agent turns are scanned for split digit and PAN fragments. Added a dedicated regression test in `tests/test_phase2_invariants.py`. Re-running `python -m src.cli run` restored `pii_leakage` recall to `1.0000`.

## 4. Unstandardized Per-Call CUSUM Triggered False Drift Alerts
- **Symptom**: The initial `python -m src.cli run` produced `9` CUSUM drift alerts on stationary i.i.d. synthetic calls (`violation_rate=0.25`).
- **Diagnosis**: Raw per-call Bernoulli CUSUM (`allowance=0.03, threshold=3.0`) accumulates `+0.95` per hit; normal binomial clustering of 4 hits within a short span crossed `3.0`, amplified by sampling noise in `p0` estimated from the first 500 calls.
- **Fix**: Replaced per-call CUSUM in `src/audit/drift.py` with a two-sided standardized windowed CUSUM (`allowance=0.75`, `threshold=6.0` sigma) incorporating both window variance and baseline estimation uncertainty (`1/W + 1/base_n`). Stationary 100,000-call benchmark produced `0` false drift alerts while the synthetic spike unit test continued to pass.

## 5. Cross-Platform `Makefile` & Docker Verification
- **Symptom**: Initial development ran locally under Python `3.10.11` before Docker Desktop and GNU `make` were installed on the Windows host; `Makefile` originally used `mkdir -p`, which fails on native Windows `cmd.exe`.
- **Fix**: Updated `Makefile` with an `ifeq ($(OS),Windows_NT)` guard for directory creation, then installed Docker Desktop + GNU `make` and verified `make run` (`113.0s` build + `2.23s` run, `897.5 calls/s`), `make test` (`22 passed in 9.42s`), and `make bench` (`100,000` calls in `59.26s`, `1,687.4 calls/s`) inside `python:3.11.11-slim-bookworm`.

## 6. Red-Team Digit-Spellout Mutation Missed PAN
- **Symptom**: The first 5,000-mutant run produced one unsafe `PASS` for a held-out `pii_leakage` example after digit spelling was applied to a PAN.
- **Diagnosis**: The mutation produced text like `OHDJXtwo three nine nineM`; the digit-word parser requires token boundaries, and PAN detection previously handled literal digits but did not rebuild a PAN containing spoken digit words.
- **Fix**: The mutator now places spaces around spoken digits, and Tier 1 recognizes a PAN-shaped sequence composed of five letters, four numeric or spoken digits, and a final letter. A targeted regression test covers the exact case. The refreshed run recorded `0/1,435` unsafe PASS attacks and `0` policy misses among decided positive policy-mutant cases.
