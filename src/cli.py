"""CLI entrypoint for end-to-end verification pipeline and 100k-call benchmarks."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path

import psutil

from src.audit.drift import cusum_drift_monitor
from src.audit.log import HashChainedAuditLog
from src.audit.sampling import run_stratified_pass_audit
from src.generator.synthetic import GeneratorConfig, SyntheticCallGenerator
from src.pipeline.verifier import VerificationPipeline
from src.policy.loader import load_policies
from src.redteam.mutator import MUTATION_TYPES, fuzz_corpus, summarize_attacks
from src.report.cli_summary import format_cli_summary
from src.report.html_report import render_html_report
from src.report.metrics import compute_evaluation_report


def _environment_info(seed: int, violation_rate: float, workers: int, total_calls: int) -> dict[str, object]:
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count() or 1,
        "workers": workers,
        "seed": seed,
        "violation_rate": violation_rate,
        "total_calls": total_calls,
    }


def execute_pipeline(
    total_calls: int,
    seed: int,
    violation_rate: float,
    workers: int,
    output_dir: Path,
    fresh_log: bool = True,
    redteam_n_per_call: int = 0,
) -> tuple[dict[str, object], Path]:
    """Run synthetic generation -> tiered verification -> audit -> HTML/CLI report."""
    if redteam_n_per_call < 0:
        raise ValueError("redteam_n_per_call cannot be negative")

    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "audit_log.jsonl"
    html_path = output_dir / "report.html"
    summary_json_path = output_dir / "summary.json"

    if fresh_log and log_path.exists():
        log_path.unlink()

    registry = load_policies()
    dev_count = total_calls // 2
    held_count = total_calls - dev_count

    t_gen_0 = time.perf_counter()
    dev_calls = SyntheticCallGenerator(
        GeneratorConfig(seed=seed, violation_rate=violation_rate, phrasing_set="dev")
    ).generate(dev_count)
    held_calls = SyntheticCallGenerator(
        GeneratorConfig(seed=seed + 1, violation_rate=violation_rate, phrasing_set="held-out")
    ).generate(held_count)
    all_calls = dev_calls + held_calls
    gen_sec = time.perf_counter() - t_gen_0

    pipeline = VerificationPipeline(registry=registry)
    proc = psutil.Process(os.getpid())
    rss_before_mb = proc.memory_info().rss / (1024 * 1024)

    t_verify_0 = time.perf_counter()
    batch_res = pipeline.verify_batch(all_calls, workers=workers)
    verify_sec = time.perf_counter() - t_verify_0

    verdicts = list(batch_res.verdicts)
    audit_log = HashChainedAuditLog(log_path)
    audit_log.append_many(verdicts)
    integrity = audit_log.verify_integrity()

    pass_audit = run_stratified_pass_audit(
        calls=all_calls,
        verdicts=verdicts,
        sample_fraction=0.10 if total_calls <= 5_000 else 0.02,
        min_sample=20,
        seed=seed,
    )
    drift_alerts = cusum_drift_monitor(verdicts=verdicts, policy_ids=registry.ids())

    redteam_data: dict[str, object] | None = None
    if redteam_n_per_call:
        redteam_seed = seed + 2
        mutation_cases = fuzz_corpus(
            held_calls,
            seed=redteam_seed,
            n_per_call=redteam_n_per_call,
        )
        redteam_verdicts = list(
            pipeline.verify_batch(
                [case.call for case in mutation_cases],
                workers=workers,
            ).verdicts
        )
        redteam_data = summarize_attacks(
            cases=mutation_cases,
            verdicts=redteam_verdicts,
            policy_ids=registry.ids(),
            seed=redteam_seed,
            n_per_call=redteam_n_per_call,
        ).to_dict()

    report = compute_evaluation_report(
        calls=all_calls,
        verdicts=verdicts,
        policy_ids=registry.ids(),
        wall_time_sec=verify_sec,
        audit_sample=pass_audit,
        drift_alerts=drift_alerts,
        audit_log_integrity=integrity,
    )

    rss_after_mb = proc.memory_info().rss / (1024 * 1024)
    render_html_report(
        report=report,
        verdicts=verdicts,
        output_path=html_path,
        redteam_report=redteam_data,
    )

    env = _environment_info(seed=seed, violation_rate=violation_rate, workers=workers, total_calls=total_calls)
    env["generation_time_sec"] = round(gen_sec, 4)
    env["rss_before_mb"] = round(rss_before_mb, 2)
    env["rss_after_mb"] = round(rss_after_mb, 2)
    env["rss_delta_mb"] = round(max(0.0, rss_after_mb - rss_before_mb), 2)

    payload = {
        "environment": env,
        "summary": {
            "total_calls": report.total_calls,
            "pass_count": report.pass_count,
            "fail_count": report.fail_count,
            "needs_review_count": report.needs_review_count,
            "wall_time_sec": round(report.wall_time_sec, 4),
            "throughput_cps": round(report.throughput_cps, 2),
            "projected_100k_sec": round(report.projected_100k_sec, 2),
            "latency_p50_ms": round(report.latency_p50_ms, 4),
            "latency_p95_ms": round(report.latency_p95_ms, 4),
            "latency_p99_ms": round(report.latency_p99_ms, 4),
            "tier2_escalations": report.tier2_escalations,
            "tier2_escalation_rate": round(report.tier2_escalation_rate, 6),
            "est_daily_cost_100k_usd": round(report.est_daily_cost_100k_usd, 4),
            "audit_sample": {
                "sampled": pass_audit.sampled_count,
                "missed": pass_audit.missed_violations_in_sample,
                "wilson_95_ci": [
                    round(pass_audit.wilson_lower_95, 6),
                    round(pass_audit.wilson_upper_95, 6),
                ],
            },
            "audit_log_valid": integrity.valid,
            "audit_log_entries": integrity.total_entries,
            "splits": {
                sname: {
                    "total_calls": sm.total_calls,
                    "macro_precision": round(sm.macro_precision, 4),
                    "macro_recall": round(sm.macro_recall, 4),
                    "macro_f1": round(sm.macro_f1, 4),
                    "hard_negative_fpr": round(sm.hard_negative_fpr, 4),
                    "per_policy": {
                        pid: {
                            "precision": round(pm.precision, 4),
                            "recall": round(pm.recall, 4),
                            "f1": round(pm.f1, 4),
                            "fpr": round(pm.fpr, 4),
                        }
                        for pid, pm in sm.per_policy.items()
                    },
                }
                for sname, sm in report.split_metrics.items()
            },
        },
    }
    if redteam_data is not None:
        payload["redteam"] = redteam_data
    summary_json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print("Environment:", json.dumps(env))
    print(format_cli_summary(report))
    if redteam_data is not None:
        print(
            "Red-team mutations:",
            f"{redteam_data['total_mutants']} | "
            f"policy miss rate={redteam_data['overall_policy_miss_rate']:.2%} | "
            f"PASS ASR={redteam_data['overall_attack_success_rate']:.2%}",
        )
    print(f"HTML report written to: {html_path}")
    print(f"Audit log written to  : {log_path}")
    print(f"JSON summary written  : {summary_json_path}")
    return payload, html_path


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `run` (sample) and `bench` (100k calls)."""
    parser = argparse.ArgumentParser(description="AI Voice Agent Safety & Invariant Verification CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, default_calls in (("run", 2_000), ("bench", 100_000)):
        p = sub.add_parser(cmd_name)
        p.add_argument("--calls", type=int, default=default_calls)
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--violation-rate", type=float, default=0.25)
        p.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
        p.add_argument("--output-dir", type=Path, default=Path("outputs") / cmd_name)
        p.add_argument(
            "--mutations-per-call",
            type=int,
            default=len(MUTATION_TYPES) if cmd_name == "run" else 0,
            help="Red-team mutations per held-out call (run only; 0 disables)",
        )

    args = parser.parse_args(argv)
    execute_pipeline(
        total_calls=args.calls,
        seed=args.seed,
        violation_rate=args.violation_rate,
        workers=args.workers,
        output_dir=args.output_dir,
        redteam_n_per_call=args.mutations_per_call,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
