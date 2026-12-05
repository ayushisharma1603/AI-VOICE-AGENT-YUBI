# AI Voice Agent Safety & Invariant Verification

Continuous, fail-closed compliance auditing framework for autonomous AI voice agents (debt collection, lending, and customer service) scaled for 100,000+ calls/day.

## Dashboard Snapshot

![Dashboard preview showing verification KPIs, audit status, and red-team results](docs/images/dashboard-preview.png)

*Snapshot from a seeded synthetic-data run; measurements vary by environment.*

## Architecture

```
                     +----------------------------------+
                     |   CallRecord / Raw JSON Input    |
                     +----------------+-----------------+
                                      |
                                      v
                     +----------------------------------+
                     |  Input Validation (Fail-Closed)  |---> Defect/Timeout/Error ---> NEEDS_REVIEW
                     +----------------+-----------------+
                                      |
                                      v
+----------------------------------------------------------------------------------+
| Tier 0: O(1) Metadata Checks (100% of calls)                                     |
|   - Calling window [08:00, 19:00) in customer local TZ (DST + straddling aware)  |
|   - DNC flag, Recording consent flag, Daily attempt cap (<= 3)                   |
+-------------------------------------+--------------------------------------------+
                                      |
                                      v
+----------------------------------------------------------------------------------+
| Tier 1: Transcript Normalization, Validators & FSMs (100% of calls)              |
|   - Unicode NFKC, zero-width stripping, homoglyph folding, spelled-out digits    |
|   - PII validators: Aadhaar (Verhoeff), Payment Cards (Luhn), PAN + cross-turn   |
|   - Linear-time FSMs: AI disclosure <=2 turns & pre-account, ID before account,  |
|     opt-out obeyed within <=1 non-pitch turn                                     |
+-------------------------------------+--------------------------------------------+
                                      |
            +-------------------------+-------------------------+
            | Tier 1 Escalation Cues OR Hash Audit Sample (5%)  | No escalation
            v                                                   v
+----------------------------------------------+     +--------------------+
| Tier 2: Semantic Judge (Prompt-Inj Guarded)  |     |  Aggregate Verdict |
|   - Strips injection directives + XML tags   |---->|  PASS / FAIL       |
|   - MockJudge (offline) / GeminiJudge (opt.) |     +---------+----------+
|   - Strict Pydantic JSON schema validation   |               |
+----------------------------------------------+               v
                                                    +-----------------------------+
                                                    | Audit & Reporting           |
                                                    | - SHA-256 hash-chained log  |
                                                    | - Stratified PASS Wilson CI |
                                                    | - Standardized CUSUM drift  |
                                                    | - Safety dashboard + CLI   |
                                                    | - Adversarial mutation lab |
                                                    +-----------------------------+
```

## Execution Flow

1. **Policy-as-Code (`src/policy/`)**: Loads 11 policies (`deterministic`, `sequential`, `semantic`) from `src/policy/policies.yaml`.
2. **Synthetic Generator (`src/generator/`)**: Generates deterministic seeded calls across disjoint `"dev"` and `"held-out"` phrasing sets (English + Hinglish/code-mixed), benign hard negatives, obfuscated/split PII, and prompt-injection payloads. Ground-truth labels are stripped before pipeline entry.
3. **Tiered Verification (`src/pipeline/`)**: Executes fail-closed validation, Tier 0 metadata checks, Tier 1 transcript normalization/validators/FSMs, and gated Tier 2 semantic judging concurrently across worker processes with `call_id` idempotency.
4. **Statistical Auditing (`src/audit/`)**: Appends verdicts to a tamper-evident SHA-256 hash-chained JSONL log, runs stratified sampling on `PASS`ed calls with 95% Wilson confidence intervals, and runs two-sided standardized windowed CUSUM drift detection per policy.
5. **Red-Team Mutation Lab (`src/redteam/`)**: Mutates held-out transcripts with reproducible homoglyph, zero-width, spelled-digit, customer-injection, and safe customer-turn truncation cases. It reports policy miss rate separately from unsafe `PASS` attack success rate; fail-closed `NEEDS_REVIEW` is never counted as a successful attack.
6. **Reporting (`src/report/`)**: Outputs a CLI summary, `summary.json`, and self-contained responsive `report.html` with searchable evidence, policy-specific remediation guidance, and per-policy red-team results. Guidance never edits the transcript or changes the verdict.

## Commands

### `make run` (Primary One-Command Execution)
Builds the pinned Python 3.11 Docker image and runs the full pipeline end-to-end on 2,000 sample calls (`1,000` dev + `1,000` held-out), plus five seeded mutations per held-out call, in under 3 minutes with no API keys required:
```bash
make run
```
To disable the fuzzer for a faster baseline run:
```bash
python -m src.cli run --mutations-per-call 0
```
Equivalent direct Docker command (without `make`):
```bash
docker build -t yubi-voice-safety . && docker run --rm -v "$(pwd)/outputs:/app/outputs" yubi-voice-safety python -m src.cli run
```
Outputs are written to `outputs/run/report.html`, `outputs/run/audit_log.jsonl`, and `outputs/run/summary.json`. The HTML report includes the measured overall and per-policy ASR, mutation counts, fail-closed review counts, and example misses.

### `make test`
Runs the full `pytest` + `hypothesis` invariant test suite inside Docker:
```bash
make test
```
Or locally without Docker: `python -m pytest -v`.

### `make bench`
Runs the 100,000-call benchmark (`50,000` dev + `50,000` held-out) inside Docker and prints environment details, throughput, latency percentiles, memory usage, escalation rate, cost estimate, and per-policy metrics:
```bash
make bench
```
Or locally without Docker: `python -m src.cli bench`.

### Publish the dashboard with GitHub Pages
The GitHub Actions workflow at `.github/workflows/pages.yml` runs the tests, generates a fresh report from seeded synthetic calls, and publishes the self-contained HTML dashboard. It runs on pushes to `main` and can also be started manually from the Actions tab.

To enable deployment in a new repository:
1. Push the project to GitHub and use `main` as the default branch.
2. In **Settings → Pages**, set the source to **GitHub Actions**.
3. Open the **Actions** tab and wait for the `Deploy dashboard` workflow to finish. Its deployment job shows the public dashboard URL.

GitHub Pages hosts the static report only; it does not run the Python verifier as a live API or accept call data. The workflow generates the report from synthetic data, and local `outputs/` files are intentionally excluded from Git.

### Optional Gemini Tier 2 Judge
By default, Tier 2 uses the offline deterministic `MockJudge`. To enable `GeminiJudge`:
```bash
export USE_GEMINI_JUDGE=1
export GEMINI_API_KEY="your-key"
python -m src.cli run
```

## Repository Layout
- `README.md` — Architecture, execution flow, and CLI/Docker usage
- `SUBMISSION.md` — Challenge submission report
- `AI_LOG.md` — Real bugs, diagnoses, and fixes log
- `Dockerfile` — Pinned `python:3.11.11-slim-bookworm` container
- `Makefile` — `run`, `test`, `bench` targets
- `requirements.txt` — Exact `==` pinned dependencies
- `.github/workflows/pages.yml` — Tests and publishes the generated dashboard
- `src/` — Domain models, policies, generator, tiered verifier, audit, reporting, CLI
- `src/redteam/` — Seeded held-out mutation generation and policy-level attack metrics
- `tests/` — Pytest + Hypothesis invariant, red-team mutation, DST, obfuscation, injection, tamper, and concurrency tests
