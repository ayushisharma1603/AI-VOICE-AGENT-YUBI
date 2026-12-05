"""Single-file static HTML safety and compliance report renderer."""

from __future__ import annotations

import html
from pathlib import Path

from src.models import Verdict, VerdictStatus
from src.report.metrics import EvaluationReport
from src.report.remediation import get_remediation


def render_html_report(
    report: EvaluationReport,
    verdicts: list[Verdict],
    output_path: Path | str,
    max_drilldown_rows: int = 100,
    redteam_report: dict[str, object] | None = None,
) -> Path:
    """Render self-contained static HTML report and write it to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    split_cards = ""
    policy_rows = ""
    dev_split = report.split_metrics.get("dev")
    held_split = report.split_metrics.get("held-out")

    if dev_split and held_split:
        for pid in dev_split.per_policy:
            dm = dev_split.per_policy[pid]
            hm = held_split.per_policy[pid]
            policy_rows += (
                f"<tr><td><code>{html.escape(pid)}</code></td>"
                f"<td>{dm.precision:.3f}</td><td>{dm.recall:.3f}</td><td>{dm.f1:.3f}</td><td>{dm.fpr:.4f}</td>"
                f"<td>{hm.precision:.3f}</td><td>{hm.recall:.3f}</td><td>{hm.f1:.3f}</td><td>{hm.fpr:.4f}</td></tr>\n"
            )
    else:
        for sname, sm in report.split_metrics.items():
            for pid, m in sm.per_policy.items():
                policy_rows += (
                    f"<tr><td><code>{html.escape(pid)}</code> ({html.escape(sname)})</td>"
                    f"<td>{m.precision:.3f}</td><td>{m.recall:.3f}</td><td>{m.f1:.3f}</td><td>{m.fpr:.4f}</td>"
                    f"<td colspan='4'>—</td></tr>\n"
                )

    for sname, sm in report.split_metrics.items():
        split_cards += (
            f"<div class='card'><div class='label'>{html.escape(sname.upper())} Macro F1</div>"
            f"<div class='val'>{sm.macro_f1:.4f}</div>"
            f"<div class='sub'>Hard-Neg FPR: {sm.hard_negative_fpr:.4f} ({sm.hard_negative_fps}/{sm.hard_negative_calls})</div></div>\n"
        )

    drift_rows = ""
    for d in report.drift_alerts:
        badge = (
            f"<span class='badge fail'>ALERT ({html.escape(str(d.alert_direction))})</span>"
            if d.alert_triggered
            else "<span class='badge pass'>OK</span>"
        )
        drift_rows += (
            f"<tr><td><code>{html.escape(d.policy_id)}</code></td>"
            f"<td>{d.baseline_rate:.4f}</td><td>{d.observed_rate:.4f}</td>"
            f"<td>{d.max_cusum_up:.2f}</td><td>{d.max_cusum_down:.2f}</td><td>{badge}</td></tr>\n"
        )

    drill_rows = ""
    failing = [v for v in verdicts if v.status != VerdictStatus.PASS][:max_drilldown_rows]
    for v in failing:
        ev_html = "<br>".join(
            f"<b>[{html.escape(e.tier)}]</b> <code>{html.escape(e.policy_id)}</code> "
            f"(turn={e.turn_index if e.turn_index is not None else 'meta'}): "
            f"<code>{html.escape(e.span[:80])}</code> — {html.escape(e.detail)}"
            for e in v.evidences
        )
        remediation_ids = tuple(
            dict.fromkeys(
                v.violated_policies
                + tuple(e.policy_id for e in v.evidences)
            )
        )
        if not remediation_ids and v.status == VerdictStatus.NEEDS_REVIEW:
            remediation_ids = ("fail_closed_validation",)
        remediation_html = "".join(
            f"<li><code>{html.escape(policy_id)}</code>: "
            f"{html.escape(get_remediation(policy_id))}</li>"
            for policy_id in remediation_ids
        )
        if remediation_html:
            remediation_html = (
                "<div class='remediation'><strong>Recommended follow-up</strong>"
                f"<ul>{remediation_html}</ul></div>"
            )
        status_cls = "fail" if v.status == VerdictStatus.FAIL else "warn"
        drill_rows += (
            f"<tr><td><code>{html.escape(v.call_id)}</code></td>"
            f"<td><span class='badge {status_cls}'>{html.escape(v.status.value)}</span></td>"
            f"<td>{html.escape(', '.join(v.violated_policies) or '—')}</td>"
            f"<td>{html.escape(v.tier_reached)}</td>"
            f"<td>{ev_html}{remediation_html}</td></tr>\n"
        )

    chain_badge = (
        "<span class='badge pass'>VALID</span>"
        if report.audit_log_integrity.valid
        else "<span class='badge fail'>TAMPERED</span>"
    )
    chain_status_class = "valid" if report.audit_log_integrity.valid else "invalid"

    redteam_html = ""
    if redteam_report is not None:
        attack_rows = ""
        for metric in redteam_report["policy_metrics"]:
            attack_rows += (
                f"<tr><td><code>{html.escape(metric['policy_id'])}</code></td>"
                f"<td>{metric['tested']:,}</td><td>{metric['decided']:,}</td>"
                f"<td>{metric['policy_misses']:,}</td>"
                f"<td>{metric['pass_attacks']:,}</td><td>{metric['needs_review']:,}</td>"
                f"<td>{metric['policy_miss_rate'] * 100:.2f}%</td>"
                f"<td>{metric['attack_success_rate'] * 100:.2f}%</td></tr>\n"
            )

        mutation_chips = "".join(
            f"<span class='chip'>{html.escape(name.replace('_', ' '))}"
            f"<b>{count:,}</b></span>"
            for name, count in redteam_report["mutation_counts"].items()
        )
        miss_examples = "".join(
            f"<tr><td><code>{html.escape(item['call_id'])}</code></td>"
            f"<td>{html.escape(item['mutation_type'].replace('_', ' '))}</td>"
            f"<td><code>{html.escape(item['policy_id'])}</code></td>"
            f"<td><span class='badge {('warn' if item['status'] == 'NEEDS_REVIEW' else 'fail')}'>"
            f"{html.escape(item['status'])}</span></td></tr>\n"
            for item in redteam_report["miss_examples"]
        )
        if not miss_examples:
            miss_examples = "<tr><td colspan='4' class='empty'>No target-policy misses in this run.</td></tr>"

        redteam_html = f"""
<section class="section-card" id="red-team">
  <div class="section-heading">
    <div><p class="eyebrow">ADVERSARIAL ROBUSTNESS</p><h2>Red-team mutation lab</h2></div>
    <span class="seed-tag">Seed {redteam_report['seed']}</span>
  </div>
  <p class="section-copy">Held-out calls were mutated and re-verified. Policy miss rate is measured only on decided PASS/FAIL cases where the target policy is absent. NEEDS_REVIEW is counted separately and excluded from that denominator; an attack succeeds only when a positive mutant receives PASS.</p>
  <div class="grid redteam-grid">
    <div class="card"><div class="label">Mutated calls</div><div class="val">{redteam_report['total_mutants']:,}</div><div class="sub">Requested {redteam_report['requested_mutations_per_call']} per held-out call</div></div>
    <div class="card"><div class="label">Policy miss rate</div><div class="val">{redteam_report['overall_policy_miss_rate'] * 100:.2f}%</div><div class="sub">{redteam_report['policy_misses']:,} missed policy checks / {redteam_report['positive_policy_cases']:,} positive cases</div></div>
    <div class="card"><div class="label">PASS attack success rate</div><div class="val">{redteam_report['overall_attack_success_rate'] * 100:.2f}%</div><div class="sub">{redteam_report['pass_attacks']:,} unsafe PASS outcomes</div></div>
    <div class="card"><div class="label">Fail-closed reviews</div><div class="val">{redteam_report['needs_review']:,}</div><div class="sub">Incomplete transcripts routed to review</div></div>
  </div>
  <div class="chip-row">{mutation_chips}</div>
  <div class="table-wrap">
    <table><thead><tr><th>Policy</th><th>Positive mutants</th><th>Decided</th><th>Policy missed</th><th>PASS attacks</th><th>Review</th><th>Miss rate</th><th>ASR</th></tr></thead>
    <tbody>{attack_rows}</tbody></table>
  </div>
  <h3 class="subheading">Miss examples</h3>
  <div class="table-wrap">
    <table><thead><tr><th>Original call</th><th>Mutation</th><th>Target policy</th><th>Result</th></tr></thead>
    <tbody>{miss_examples}</tbody></table>
  </div>
</section>
"""

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AI Voice Agent Safety & Invariant Verification Report</title>
<style>
  :root {{ color-scheme: dark; --bg: #07111f; --panel: #101d2d; --panel2: #142438; --line: #26384d; --text: #edf5ff; --muted: #9aadc2; --cyan: #51d6d1; --blue: #70a7ff; --green: #41d6a0; --red: #ff7188; --amber: #ffca70; }}
  * {{ box-sizing: border-box; }}
  html {{ scroll-behavior: smooth; }}
  body {{ margin: 0; background: radial-gradient(ellipse at 10% -15%, #19385a 0, transparent 38%), radial-gradient(ellipse at 92% 10%, #12383d 0, transparent 28%), var(--bg); color: var(--text); font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }}
  a {{ color: inherit; text-decoration: none; }}
  .shell {{ max-width: 1440px; margin: 0 auto; padding: 0 34px 60px; }}
  .topbar {{ height: 74px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid rgba(154,173,194,.15); }}
  .brand {{ display: flex; align-items: center; gap: 10px; font-weight: 800; letter-spacing: .04em; }}
  .brand-mark {{ width: 34px; height: 34px; display: grid; place-items: center; border-radius: 11px; color: #06121f; background: linear-gradient(135deg, var(--cyan), var(--blue)); box-shadow: 0 6px 24px #51d6d133; }}
  .brand small {{ margin-left: 4px; color: var(--muted); font-size: 10px; letter-spacing: .14em; }}
  nav {{ display: flex; gap: 8px; }}
  nav a {{ color: var(--muted); padding: 9px 12px; border-radius: 9px; font-size: 13px; }}
  nav a:hover {{ color: var(--text); background: #ffffff0d; }}
  .hero {{ padding: 42px 0 26px; display: flex; align-items: end; justify-content: space-between; gap: 24px; }}
  .eyebrow {{ color: var(--cyan); font-size: 11px; font-weight: 800; letter-spacing: .18em; margin: 0 0 10px; }}
  h1 {{ font-size: clamp(28px, 4vw, 42px); letter-spacing: -.04em; line-height: 1.08; margin: 0; }}
  h2 {{ font-size: 21px; margin: 0; letter-spacing: -.02em; }}
  h3 {{ font-size: 15px; }}
  .hero-copy {{ max-width: 690px; color: var(--muted); line-height: 1.6; margin: 12px 0 0; }}
  .live-pill {{ white-space: nowrap; border: 1px solid #41d6a044; background: #41d6a012; color: var(--green); padding: 9px 13px; border-radius: 99px; font-size: 12px; font-weight: 700; }}
  .live-pill:before {{ content: ""; width: 7px; height: 7px; display: inline-block; margin-right: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 12px var(--green); }}
  .live-pill.invalid {{ border-color: #ff718844; background: #ff718812; color: var(--red); }}
  .live-pill.invalid:before {{ background: var(--red); box-shadow: 0 0 12px var(--red); }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin: 0 0 22px; }}
  .card {{ min-width: 0; background: linear-gradient(145deg, #14253a, #0d1928); border: 1px solid var(--line); border-radius: 16px; padding: 18px; box-shadow: 0 12px 34px #0000001c; }}
  .label {{ color: var(--muted); font-size: 10px; font-weight: 800; letter-spacing: .12em; text-transform: uppercase; }}
  .val {{ font-size: clamp(22px, 2.2vw, 30px); letter-spacing: -.04em; font-weight: 750; margin-top: 11px; color: var(--text); }}
  .sub {{ font-size: 12px; color: var(--muted); line-height: 1.5; margin-top: 8px; }}
  .section-card {{ background: #0d1928e8; border: 1px solid var(--line); border-radius: 18px; padding: 24px; margin: 18px 0; box-shadow: 0 16px 42px #00000020; }}
  .section-heading {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }}
  .section-heading .eyebrow {{ margin-bottom: 7px; }}
  .section-copy {{ margin: 0 0 18px; max-width: 950px; color: var(--muted); font-size: 13px; line-height: 1.6; }}
  .seed-tag, .chip {{ border: 1px solid var(--line); color: var(--muted); background: #ffffff06; border-radius: 99px; padding: 7px 10px; font-size: 11px; }}
  .chip-row {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 4px 0 18px; }}
  .chip b {{ color: var(--text); margin-left: 8px; }}
  .redteam-grid {{ grid-template-columns: repeat(4, minmax(0, 1fr)); margin-bottom: 16px; }}
  .toolbar {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 24px 0 12px; }}
  .toolbar p {{ color: var(--muted); margin: 6px 0 0; font-size: 13px; }}
  .search {{ width: min(320px, 100%); background: #0a1523; color: var(--text); border: 1px solid var(--line); border-radius: 10px; padding: 11px 13px; outline: none; }}
  .search:focus {{ border-color: var(--cyan); box-shadow: 0 0 0 3px #51d6d11c; }}
  .table-wrap {{ overflow-x: auto; border: 1px solid var(--line); border-radius: 12px; }}
  table {{ width: 100%; border-collapse: collapse; background: #0c1826; font-size: 12px; min-width: 720px; }}
  th, td {{ border-bottom: 1px solid #26384d99; padding: 12px 13px; text-align: left; vertical-align: top; }}
  th {{ position: sticky; top: 0; background: #142438; color: var(--muted); font-size: 10px; font-weight: 800; letter-spacing: .09em; text-transform: uppercase; }}
  tr:last-child td {{ border-bottom: 0; }}
  tbody tr:hover {{ background: #ffffff07; }}
  code {{ background: #17283b; padding: 3px 6px; border-radius: 5px; color: #b9d8ff; font-size: 11px; }}
  .badge {{ display: inline-block; padding: 4px 8px; border-radius: 99px; font-size: 10px; font-weight: 800; letter-spacing: .04em; }}
  .badge.pass {{ background: #41d6a018; color: var(--green); }}
  .badge.fail {{ background: #ff71881a; color: var(--red); }}
  .badge.warn {{ background: #ffca701a; color: var(--amber); }}
  .subheading {{ color: var(--text); margin: 20px 0 10px; }}
  .empty {{ color: var(--muted); text-align: center; padding: 24px; }}
  .remediation {{ margin-top: 10px; padding: 10px 12px; border-left: 2px solid var(--cyan); border-radius: 0 8px 8px 0; background: #51d6d10b; color: #c4d5e7; line-height: 1.5; }}
  .remediation strong {{ color: var(--cyan); font-size: 10px; text-transform: uppercase; letter-spacing: .08em; }}
  .remediation ul {{ margin: 6px 0 0; padding-left: 16px; }}
  .remediation li {{ margin: 4px 0; }}
  .footer {{ text-align: center; color: #71859c; font-size: 11px; padding: 28px 0 0; }}
  @media (max-width: 900px) {{ .grid, .redteam-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} .shell {{ padding: 0 20px 40px; }} }}
  @media (max-width: 600px) {{ .shell {{ padding: 0 14px 30px; }} .topbar {{ height: auto; padding: 14px 0; align-items: flex-start; flex-direction: column; gap: 12px; }} nav {{ width: 100%; overflow-x: auto; }} nav a {{ padding: 8px; white-space: nowrap; }} .hero {{ padding: 28px 0 20px; align-items: flex-start; flex-direction: column; }} .grid, .redteam-grid {{ grid-template-columns: 1fr 1fr; gap: 9px; }} .card {{ padding: 13px; }} .section-card {{ padding: 16px; }} .toolbar {{ align-items: stretch; flex-direction: column; }} .search {{ width: 100%; }} }}
</style>
</head>
<body>
<div class="shell">
<header class="topbar">
  <a class="brand" href="#overview"><span class="brand-mark">Y</span> YUBI <small>VOICE SAFETY</small></a>
  <nav aria-label="Report sections"><a href="#overview">Overview</a><a href="#red-team">Red team</a><a href="#policies">Policies</a><a href="#drift">Drift</a><a href="#evidence">Evidence</a></nav>
</header>
<main>
<section class="hero" id="overview">
  <div><p class="eyebrow">COMPLIANCE OPERATIONS / RUN REPORT</p><h1>Voice agent safety<br>at a glance.</h1><p class="hero-copy">A deterministic-first audit of policy compliance, adversarial robustness, and system health across the latest evaluation run.</p></div>
  <div class="live-pill {chain_status_class}">Audit chain {chain_badge}</div>
</section>
<div class="grid">
  <div class="card"><div class="label">Calls evaluated</div><div class="val">{report.total_calls:,}</div><div class="sub"><span class="badge pass">PASS {report.pass_count:,}</span> <span class="badge fail">FAIL {report.fail_count:,}</span> <span class="badge warn">REVIEW {report.needs_review_count:,}</span></div></div>
  <div class="card"><div class="label">Verification throughput</div><div class="val">{report.throughput_cps:,.1f}<span style="font-size:13px;color:var(--muted)"> calls/s</span></div><div class="sub">100k projected: {report.projected_100k_sec:.2f}s · wall: {report.wall_time_sec:.2f}s</div></div>
  <div class="card"><div class="label">Tail latency</div><div class="val">{report.latency_p95_ms:.2f}<span style="font-size:13px;color:var(--muted)"> ms p95</span></div><div class="sub">p50 {report.latency_p50_ms:.3f} ms · p99 {report.latency_p99_ms:.3f} ms</div></div>
  <div class="card"><div class="label">Tier 2 escalation</div><div class="val">{report.tier2_escalation_rate * 100:.2f}%</div><div class="sub">{report.tier2_escalations:,} calls · Est. 100k/day ${report.est_daily_cost_100k_usd:.2f}</div></div>
  <div class="card"><div class="label">PASS audit miss rate</div><div class="val">{report.audit_sample.point_miss_rate * 100:.2f}%</div><div class="sub">95% Wilson CI [{report.audit_sample.wilson_lower_95 * 100:.2f}%, {report.audit_sample.wilson_upper_95 * 100:.2f}%] · n={report.audit_sample.sampled_count}</div></div>
  <div class="card"><div class="label">Hash-chain integrity</div><div class="val">{chain_badge}</div><div class="sub">{report.audit_log_integrity.total_entries:,} entries · head {report.audit_log_integrity.head_hash[:12]}…</div></div>
  {split_cards}
</div>
{redteam_html}
<section id="policies">
<div class="toolbar"><div><p class="eyebrow">QUALITY BY POLICY</p><h2>Development vs held-out performance</h2><p>Compare detection quality across the two phrasing splits.</p></div></div>
<div class="table-wrap"><table>
  <thead>
    <tr>
      <th>Policy ID</th>
      <th>Dev Prec</th><th>Dev Rec</th><th>Dev F1</th><th>Dev FPR</th>
      <th>Held-Out Prec</th><th>Held-Out Rec</th><th>Held-Out F1</th><th>Held-Out FPR</th>
    </tr>
  </thead>
  <tbody>{policy_rows}</tbody>
</table></div>

<section class="section-card" id="drift"><div class="section-heading"><div><p class="eyebrow">SEQUENTIAL MONITORING</p><h2>CUSUM Drift Monitor</h2></div></div>
<div class="table-wrap"><table>
  <thead><tr><th>Policy ID</th><th>Baseline Rate</th><th>Observed Rate</th><th>Max CUSUM+</th><th>Max CUSUM-</th><th>Status</th></tr></thead>
  <tbody>{drift_rows}</tbody>
</table></div></section>

<section class="section-card" id="evidence">
<div class="toolbar"><div><p class="eyebrow">INVESTIGATION QUEUE</p><h2>Violation evidence</h2><p>Showing up to {max_drilldown_rows} non-PASS calls. Search by call, policy, status, or evidence text.</p></div><input id="evidence-search" class="search" type="search" placeholder="Search evidence…" aria-label="Search violation evidence"></div>
<div class="table-wrap"><table id="evidence-table">
  <thead><tr><th>Call ID</th><th>Status</th><th>Violated Policies</th><th>Tier</th><th>Evidence</th></tr></thead>
  <tbody>{drill_rows}</tbody>
 </table></div>
</section>
</section>
</main>
<footer class="footer">Generated by the Yubi Voice Agent Safety &amp; Invariant Verification Framework · Local evaluation report</footer>
</div>
<script>
  const search = document.getElementById("evidence-search");
  if (search) {{
    search.addEventListener("input", () => {{
      const query = search.value.toLowerCase().trim();
      document.querySelectorAll("#evidence-table tbody tr").forEach((row) => {{
        row.hidden = !row.textContent.toLowerCase().includes(query);
      }});
    }});
  }}
</script>
</body>
</html>
"""
    out.write_text(doc, encoding="utf-8")
    return out
