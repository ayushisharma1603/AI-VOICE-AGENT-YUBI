<div align="center">

# 🛡️ AI Voice Agent Safety & Invariant Verification

### Continuous, fail-closed compliance auditing for autonomous AI voice agents at 100,000+ calls/day

**Deterministic where it must be · Statistical where it helps · Fail-closed everywhere.**

> Audits lending, debt-collection, and customer-service calls against 11 hard regulatory and safety invariants — calling windows, DNC, consent, attempt caps, AI disclosure, verification order, PII protection, opt-out respect, and non-abusive claims — **on every call, not statistically**.

[![Tests](https://github.com/ayushisharma1603/AI-VOICE-AGENT-YUBI/actions/workflows/pages.yml/badge.svg)](https://github.com/ayushisharma1603/AI-VOICE-AGENT-YUBI/actions/workflows/pages.yml)
[![Python](https://img.shields.io/badge/python-3.11.11-blue.svg)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-pinned-2496ED?logo=docker&logoColor=white)](./Dockerfile)
[![Tests Passing](https://img.shields.io/badge/pytest-25%20passed-brightgreen.svg)](./tests)
[![Policies](https://img.shields.io/badge/policies-11%20YAML-informational.svg)](./src/policy/policies.yaml)
[![Live Dashboard](https://img.shields.io/badge/Live-Dashboard-brightgreen?style=for-the-badge)](https://ayushisharma1603.github.io/AI-VOICE-AGENT-YUBI/)
[🚀 View the live dashboard](https://ayushisharma1603.github.io/AI-VOICE-AGENT-YUBI/)

**Zero observed hard-policy misses on the seeded synthetic evaluation · Tamper-evident SHA-256 audit chain · LLM-cost aware · Red-team tested with 5,000 seeded mutations per run**

[🚀 Quick Start](#-quick-start) · [🏗️ Architecture](#-architecture) · [🧪 Red-Team Lab](#-red-team-mutation-lab) · [📊 Benchmarks](#-performance-snapshot)

</div>

## Dashboard Snapshot

![Dashboard preview showing verification KPIs, audit status, and red-team results](docs/images/dashboard-preview.png)

*Snapshot from a seeded synthetic-data run; measurements vary by environment.*

---

## 🚀 Quick Start

Runs the full pipeline on **2,000 sample calls** (1,000 dev + 1,000 held-out) **plus 5,000 seeded adversarial mutations** (5 per held-out call), with **no API keys required**:

```bash
git clone https://github.com/ayushisharma1603/AI-VOICE-AGENT-YUBI.git
cd AI-VOICE-AGENT-YUBI
make run
```

**Outputs** → `outputs/run/report.html` · `outputs/run/summary.json` · `outputs/run/audit_log.jsonl`

To skip the fuzzer for a faster baseline run:

```bash
python -m src.cli run --mutations-per-call 0
```

> 💡 **Live dashboard:** after enabling GitHub Pages (see [Publish the Dashboard](#-publish-the-dashboard-with-github-pages)), the report is viewable at
> `https://ayushisharma1603.github.io/AI-VOICE-AGENT-YUBI/`

---

## 📑 Table of Contents

- [Why This Exists](#-why-this-exists)
- [Dashboard Snapshot](#dashboard-snapshot)
- [Architecture](#-architecture)
- [Key Capabilities](#-key-capabilities)
- [Execution Flow](#-execution-flow)
- [Red-Team Mutation Lab](#-red-team-mutation-lab)
- [Commands](#-commands)
- [Performance Snapshot](#-performance-snapshot)
- [Publish the Dashboard with GitHub Pages](#-publish-the-dashboard-with-github-pages)
- [Optional Gemini Tier 2 Judge](#-optional-gemini-tier-2-judge)
- [Repository Layout](#-repository-layout)
- [Invariants Guaranteed by Design](#-invariants-guaranteed-by-design)
- [Documentation](#-documentation)

---

## 🎯 Why This Exists

Autonomous voice agents handling **lending, debt collection, and customer service** must satisfy hard regulatory and safety invariants — calling windows, DNC, consent, attempt caps, AI disclosure, verification order, PII protection, opt-out respect, and non-abusive claims — **on every call**, not statistically.

Pure LLM auditing is **too slow, too expensive, and non-deterministic** for hard bounds. Naive keyword rules **miss obfuscated PII** and **false-positive on negations**.

This framework is:

| Principle | Guarantee |
|---|---|
| **Deterministic-first** | Hard invariants enforced in code (checksums + linear-time FSMs) |
| **Fail-closed** | Every uncertain / malformed / timeout path → `NEEDS_REVIEW`, never `PASS` |
| **Auditable** | SHA-256 hash-chained log with per-call evidence drill-down |
| **Cost-aware** | Semantic LLM judging gated to uncertain + 5% sampled traffic |
| **Adversarially proven** | Red-team mutation lab reports per-policy Attack Success Rate |

---

## 🏗️ Architecture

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
                                                    | - Safety dashboard + CLI    |
                                                    | - Adversarial mutation lab  |
                                                    +-----------------------------+
```
<img width="1230" height="692" alt="image" src="https://github.com/user-attachments/assets/21eef433-234a-44eb-815a-a2d707385d74" />

---

## ✨ Key Capabilities

- **Policy-as-Code** — 11 compliance rules versioned in YAML (`src/policy/policies.yaml`) across `deterministic`, `sequential`, and `semantic` classes.
- **Fail-Closed by Design** — Malformed payloads, missing fields, invalid timezones, naive datetimes, truncated transcripts, out-of-order turns, and Tier 2 JSON/timeout failures all yield `NEEDS_REVIEW`.
- **Obfuscation-Resistant PII** — Aadhaar (**Verhoeff**), payment cards (**Luhn**), and PAN across single and cross-turn splits — **including spoken-digit spellouts** — after NFKC, zero-width stripping, and homoglyph folding.
- **Linear-Time FSMs** — AI disclosure within ≤2 turns & pre-account, ID verification before account info, opt-out obeyed within ≤1 non-pitch turn.
- **Prompt-Injection Guarded Tier 2** — Injection directives stripped, transcripts wrapped in `<untrusted_transcript data_only="true">`, strict Pydantic JSON schema enforced.
- **Tamper-Evident Audit** — Append-only SHA-256 hash-chained JSONL, stratified `PASS` sampling with 95% Wilson CI, two-sided standardized windowed CUSUM drift per policy.
- **Red-Team Mutation Lab** — Seeded, reproducible adversarial mutations with **per-policy Attack Success Rate** reporting (see below).
- **Deterministic Concurrency** — SHA-256 hash-based sampling makes `1` and `4` `ProcessPoolExecutor` workers yield identical verdicts; `call_id` idempotency prevents double-counting.

---

## 🔄 Execution Flow

1. **Policy-as-Code** (`src/policy/`) — Loads 11 policies (`deterministic`, `sequential`, `semantic`) from `src/policy/policies.yaml`.
2. **Synthetic Generator** (`src/generator/`) — Generates deterministic seeded calls across disjoint `dev` / `held-out` phrasing sets (English + Hinglish/code-mixed), benign hard negatives, obfuscated/split PII, and prompt-injection payloads. Ground-truth labels are stripped before pipeline entry.
3. **Tiered Verification** (`src/pipeline/`) — Fail-closed validation, Tier 0 metadata, Tier 1 normalization/validators/FSMs, and gated Tier 2 semantic judging run concurrently across worker processes with `call_id` idempotency.
4. **Statistical Auditing** (`src/audit/`) — Verdicts appended to a tamper-evident SHA-256 hash-chained JSONL log; stratified sampling on `PASS`ed calls with 95% Wilson CIs; two-sided standardized windowed CUSUM per policy.
5. **Red-Team Mutation Lab** (`src/redteam/`) — Mutates held-out transcripts with reproducible homoglyph, zero-width, spelled-digit, customer-injection, and safe customer-turn truncation cases. Reports **policy miss rate separately from unsafe PASS attack success rate** — a fail-closed `NEEDS_REVIEW` is *never* counted as a successful attack.
6. **Reporting** (`src/report/`) — CLI summary, `summary.json`, and a self-contained responsive `report.html` with searchable evidence, **policy-specific remediation guidance**, and per-policy red-team results. Guidance never edits the transcript or changes the verdict.

---

## 🧪 Red-Team Mutation Lab

Static held-out sets prove generalization *on phrasing you thought of*. Adversarial mutation proves it *on phrasing you didn't*.

The `src/redteam/` module takes every held-out transcript and applies **seeded, reproducible** mutations:

| Mutation | What It Targets |
|---|---|
| Homoglyph substitution | Cyrillic / fullwidth look-alikes |
| Zero-width injection | Invisible character smuggling |
| Spelled-digit swap | `"2489"` ↔ `"two four eight nine"` |
| Customer-injection splice | Prompt-injection smuggled into customer turns |
| Safe customer-turn truncation | Boundary-truncated payloads |

**Reported metrics (per policy):**

- **Miss Rate** — violations present but verdict was `PASS`/`NEEDS_REVIEW`
- **Unsafe PASS ASR** — violations present **and** verdict was `PASS`
- **Fail-Closed Rate** — mutations correctly routed to `NEEDS_REVIEW`

**Latest seeded run** (1,000 held-out calls, seed `44`, 5 mutations/call → **5,000 mutants**):

| Metric | Value |
|---|---|
| Mutant counts by type | homoglyph `1,008` · zero-width `1,004` · spellout `1,009` · injection `1,005` · truncation `974` |
| Positive policy-mutant pairs | **1,435** |
| Fail-closed `NEEDS_REVIEW` | `287` |
| Decided positive pairs | `1,148` |
| **Policy misses** | **`0`** |
| **Unsafe `PASS` attacks** | **`0 / 1,435`** (ASR `0.00%`, Wilson 95% upper bound `0.267%`) |

The captured **PAN-spellout regression** (`OHDJXtwo three nine nineM`) is documented as defect #6 in [`AI_LOG.md`](./AI_LOG.md) and pinned by a test in `tests/test_phase2_invariants.py`.

---

## 🛠️ Commands

### `make run` — Primary One-Command Execution

Builds the pinned `python:3.11.11-slim-bookworm` image and runs the full pipeline on **2,000 sample calls** (1,000 dev + 1,000 held-out) plus **five seeded mutations per held-out call**:

```bash
make run
```

Equivalent direct Docker command:

```bash
docker build -t yubi-voice-safety . && \
docker run --rm -v "$(pwd)/outputs:/app/outputs" yubi-voice-safety \
  python -m src.cli run
```

Outputs are written to `outputs/run/report.html`, `outputs/run/audit_log.jsonl`, and `outputs/run/summary.json`. The HTML report includes the measured overall and per-policy ASR, mutation counts, fail-closed review counts, and example misses.

### `make test` — Invariant & Edge-Case Suite

```bash
make test
# or locally:
python -m pytest -v
```

Runs the **25-test** `pytest` + `hypothesis` suite: invariant, red-team mutation and ASR accounting, DST, obfuscation, injection, tamper, and concurrency.

### `make bench` — 100k-Call Benchmark

```bash
make bench
# or locally:
python -m src.cli bench
```

Runs the **100,000-call benchmark** (50,000 dev + 50,000 held-out) and prints environment details, throughput, latency percentiles, memory, escalation rate, cost estimate, and per-policy metrics.

---

## 📊 Performance Snapshot

Measured inside Docker (`python:3.11.11-slim-bookworm`, Linux WSL2, 4 CPUs / 4 workers, `seed=42`, `violation_rate=0.25`) on **100,000** synthetic calls (50,000 dev + 50,000 disjoint held-out with Hinglish and hard negatives):

| Metric | Value |
|---|---|
| **Throughput** | 824.8 calls/s |
| **Runtime split** | 121.23 s verification · 13.82 s generation |
| **Latency (p50 / p95 / p99)** | 1.504 ms / 12.566 ms / 15.086 ms |
| **Memory (RSS)** | 178.57 MB → 295.08 MB (+116.51 MB) |
| **Macro Precision / Recall / F1** | 1.0000 / 1.0000 / 1.0000 (11 policies) |
| **Hard-negative FPR** | 0.0000 (0/7,269 dev · 0/7,042 held-out) |
| **Tier 2 escalation rate** | 18.33% (18,326 calls · est. **$2.20/day** at `$0.00012`/call) |
| **PASS audit** | 0/1,506 missed (Wilson 95% CI [0.0000, 0.0025]) |
| **Hash-chain entries** | 100,000 valid |
| **False CUSUM alerts** | 0 (stationary stream) |
| **Red-team unsafe `PASS`** | 0 / 1,435 (ASR 0.00%, Wilson 95% upper bound 0.267%) |

> Perfect hard-policy scores are **expected by design**: Tier 1 hard checks are deterministic (checksum + FSM), held-out phrasing is disjoint from tuning, and ambiguous cases escalate to Tier 2. p95 `12.566 ms` is a measured operating point, **not** a hard latency SLA.

---

## 🌐 Publish the Dashboard with GitHub Pages

The workflow at `.github/workflows/pages.yml` runs the tests, generates a fresh report from seeded synthetic calls, and publishes the self-contained HTML dashboard. It runs on pushes to `main` and can be started manually from the **Actions** tab.

**Enable it in a new repository:**

1. Push the project to GitHub with `main` as the default branch.
2. **Settings → Pages** → set **Source** to **GitHub Actions**.
3. Open the **Actions** tab → wait for **Deploy dashboard** to finish.
4. The deployment job prints the public dashboard URL.

> ⚠️ GitHub Pages hosts the **static report only** — it does not run the Python verifier as a live API or accept call data. The workflow generates the report from synthetic data; local `outputs/` files are intentionally excluded from Git.

---

## 🔌 Optional Gemini Tier 2 Judge

By default, Tier 2 uses the offline deterministic `MockJudge`. To enable `GeminiJudge`:

```bash
export USE_GEMINI_JUDGE=1
export GEMINI_API_KEY="your-key"
python -m src.cli run
```

The judge sanitizes injection directives, wraps transcripts in `<untrusted_transcript data_only="true">` delimiters, and enforces strict Pydantic JSON schema validation.

---

## 📂 Repository Layout

```text
.
├── README.md                        # This file — architecture, flow, commands
├── SUBMISSION.md                    # Challenge submission report
├── AI_LOG.md                        # Six real defects, diagnoses, verified fixes
├── Dockerfile                       # Pinned python:3.11.11-slim-bookworm container
├── Makefile                         # run, test, bench targets
├── requirements.txt                 # Exact == pinned dependencies
├── .github/workflows/pages.yml      # Tests + publishes the dashboard
├── src/
│   ├── policy/                      # Policy-as-Code (11 YAML policies)
│   ├── generator/                   # Seeded synthetic call generator
│   ├── pipeline/                    # Tier 0 / Tier 1 / Tier 2 verifier
│   ├── audit/                       # Hash chain, Wilson CI, CUSUM drift
│   ├── redteam/                     # Seeded held-out mutation + ASR metrics
│   ├── report/                      # CLI summary, summary.json, report.html
│   └── cli.py                       # python -m src.cli entry point
└── tests/                           # pytest + hypothesis suite (25 tests)
```

---

## 🧩 Invariants Guaranteed by Design

- **Hard-policy detection** — Deterministic Tier 1 checks checksums and FSM rules; the synthetic evaluation observed zero misses, which is not a production guarantee.
- **Fail-closed under all fault paths** — Malformed input, timeouts, schema errors → `NEEDS_REVIEW`, never `PASS`.
- **Deterministic concurrency** — Hash-based Tier 2 sampling yields identical verdicts across worker counts.
- **Tamper-evident audit** — Every verdict appended to a SHA-256 hash chain; truncation or reorder is detectable.
- **Isolated red-team accounting** — A fail-closed `NEEDS_REVIEW` is never conflated with a successful adversarial `PASS`.
- **Guidance never mutates state** — Remediation suggestions in the report are advisory only; they never edit the transcript or change the verdict.

The 25-test suite exercises these behaviors, including zero hard-policy misses on its synthetic fixtures, DST / 7pm-straddling / midnight edges, obfuscated and split PII, spoken-digit PAN rebuilds, injection immunity, red-team label preservation and ASR accounting, and log tamper detection. Test results do not guarantee zero misses on real-world calls.

---

## 📚 Documentation

| Document | Purpose |
|---|---|
| [`SUBMISSION.md`](./SUBMISSION.md) | Problem definition, approach, architecture, benchmarks, trade-offs |
| [`AI_LOG.md`](./AI_LOG.md) | Six real defects encountered, root-cause diagnoses, verified fixes |
| `outputs/run/report.html` | Self-contained dashboard (KPIs, per-policy metrics, red-team ASR, drill-downs) |

---

<div align="center">

**Built for the Yubi Engineering Campus Challenge — Problem 4**

*Deterministic where it must be · Statistical where it helps · Fail-closed everywhere.*

</div>
