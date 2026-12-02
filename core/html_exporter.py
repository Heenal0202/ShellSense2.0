"""Standalone Self-Contained HTML Report Exporter (Zero External Dependencies)."""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.history_workflows import HistoryWorkflowAnalyzer
from core.storage import LocalStorage


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _severity_color(sev: str) -> str:
    return {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#22c55e",
    }.get(sev.upper(), "#64748b")


def _build_risk_distribution_svg(sev_counts: Dict[str, int]) -> str:
    """Render an inline SVG horizontal bar chart of severity distribution."""
    levels = [("CRITICAL", "#ef4444"), ("HIGH", "#f97316"), ("MEDIUM", "#eab308"), ("LOW", "#22c55e")]
    total = max(1, sum(sev_counts.values()))
    max_val = max([sev_counts.get(k, 0) for k, _ in levels] + [1])

    rows: List[str] = []
    y = 18
    for label, color in levels:
        count = sev_counts.get(label, 0)
        pct = (count / total) * 100.0
        bar_w = int((count / max_val) * 260) if count > 0 else 2
        rows.append(
            f'<text x="10" y="{y + 14}" fill="#cbd5e1" font-size="12" font-family="monospace">{label:<8}</text>'
            f'<rect x="95" y="{y}" width="260" height="20" rx="4" fill="#1e293b" />'
            f'<rect x="95" y="{y}" width="{bar_w}" height="20" rx="4" fill="{color}" />'
            f'<text x="365" y="{y + 14}" fill="#e2e8f0" font-size="12" font-family="monospace">{count} ({pct:.1f}%)</text>'
        )
        y += 32

    height = y + 10
    return (
        f'<svg viewBox="0 0 460 {height}" width="100%" height="{height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Risk Distribution Chart">'
        + "".join(rows)
        + "</svg>"
    )


def _build_timeline_svg(events: List[Dict[str, Any]]) -> str:
    """Render an inline SVG bar sparkline of risk scores over recent events."""
    sample = events[-40:]
    if not sample:
        return '<svg viewBox="0 0 460 120" width="100%" height="120" xmlns="http://www.w3.org/2000/svg"><text x="16" y="64" fill="#94a3b8" font-size="13">No events logged yet.</text></svg>'

    width = 460
    height = 135
    pad_x = 12
    pad_y = 14
    plot_w = width - pad_x * 2
    plot_h = height - pad_y * 2 - 16
    bar_step = plot_w / max(1, len(sample))
    bar_w = max(4.0, bar_step - 2.0)

    bars: List[str] = [
        f'<line x1="{pad_x}" y1="{pad_y + plot_h}" x2="{width - pad_x}" y2="{pad_y + plot_h}" stroke="#334155" stroke-width="1"/>',
        f'<line x1="{pad_x}" y1="{pad_y + int(plot_h * 0.25)}" x2="{width - pad_x}" y2="{pad_y + int(plot_h * 0.25)}" stroke="#334155" stroke-dasharray="3,3" stroke-width="1"/>',
    ]
    for idx, ev in enumerate(sample):
        score = int((ev.get("scores") or {}).get("overall_risk", 0) or 0)
        sev = str(ev.get("severity") or "LOW")
        color = _severity_color(sev)
        bh = max(3, int((score / 100.0) * plot_h))
        x = pad_x + idx * bar_step
        y = pad_y + (plot_h - bh)
        cmd_tip = _esc(str(ev.get("command", ""))[:60])
        bars.append(
            f'<rect x="{x:.1f}" y="{y}" width="{bar_w:.1f}" height="{bh}" rx="2" fill="{color}">'
            f"<title>{cmd_tip} (Risk {score})</title></rect>"
        )

    bars.append(
        f'<text x="{pad_x}" y="{height - 4}" fill="#94a3b8" font-size="11" font-family="monospace">'
        f"Last {len(sample)} commands (oldest -> newest)</text>"
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Risk Timeline Chart">'
        + "".join(bars)
        + "</svg>"
    )


class HTMLExporter:
    """Generates a self-contained HTML report from local JSONL logs."""

    def __init__(self, storage: Optional[LocalStorage] = None) -> None:
        self.storage = storage or LocalStorage()
        self.history_analyzer = HistoryWorkflowAnalyzer()

    def render_html(self, events: List[Dict[str, Any]], report_date: str) -> str:
        """Build standalone HTML document string from analyzed events."""
        total = len(events)
        alerts = [e for e in events if e.get("is_alert")]
        secret_leaks = [e for e in events if (e.get("redaction") or {}).get("has_leak")]
        net_events = [
            e for e in events if (e.get("network_analysis") or {}).get("connections")
        ]
        risk_scores = [int((e.get("scores") or {}).get("overall_risk", 0) or 0) for e in events]
        avg_risk = (sum(risk_scores) / total) if total else 0.0
        max_risk = max(risk_scores) if risk_scores else 0

        sev_counts = Counter(str(e.get("severity") or "LOW").upper() for e in events)
        dist_svg = _build_risk_distribution_svg(dict(sev_counts))
        timeline_svg = _build_timeline_svg(events)

        history_summary = self.history_analyzer.analyze(events=events)

        # Top alerts sorted descending by risk
        top_alerts = sorted(
            alerts or events,
            key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0) or 0),
            reverse=True,
        )[:25]

        alert_rows = []
        for ev in top_alerts:
            scores = ev.get("scores") or {}
            overall = int(scores.get("overall_risk", 0) or 0)
            sev = str(ev.get("severity") or "LOW")
            color = _severity_color(sev)
            factors = ev.get("factors") or []
            factor_html = (
                "<ul class='factors'>"
                + "".join(f"<li>{_esc(f)}</li>" for f in factors)
                + "</ul>"
                if factors
                else "<span class='muted'>No risk factors triggered</span>"
            )
            title = ev.get("alert_title") or sev
            alert_rows.append(
                f"<tr>"
                f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                f"<td><span class='badge' style='background:{color}'>{_esc(sev)} ({overall})</span><div class='sub'>{_esc(title)}</div></td>"
                f"<td class='mono cmd'>{_esc(ev.get('command', ''))}</td>"
                f"<td>{factor_html}</td>"
                f"</tr>"
            )

        net_rows = []
        for ev in net_events:
            net_obj = ev.get("network_analysis") or {}
            conns = net_obj.get("connections") or []
            indicators = net_obj.get("factors") or []
            for c in conns:
                net_rows.append(
                    f"<tr>"
                    f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                    f"<td class='mono'>{_esc(c.get('pid', '-'))}</td>"
                    f"<td class='mono'>{_esc(c.get('domain') or '(raw IP)')}</td>"
                    f"<td class='mono'>{_esc(c.get('ip', '-'))}</td>"
                    f"<td class='mono'>{_esc(c.get('port', '-'))} / {_esc(c.get('protocol', 'tcp'))}</td>"
                    f"<td class='mono cmd'>{_esc(ev.get('command', ''))}</td>"
                    f"<td>{_esc('; '.join(str(x) for x in indicators) or 'Standard')}</td>"
                    f"</tr>"
                )

        env_rows = []
        for ev in events:
            diffs = (ev.get("env_analysis") or {}).get("diffs") or []
            for d in diffs:
                env_rows.append(
                    f"<tr>"
                    f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                    f"<td class='mono'>{_esc(d.get('variable', ''))}</td>"
                    f"<td class='mono'>{_esc(d.get('new_value', ''))}</td>"
                    f"<td>{_esc(d.get('reason', ''))}</td>"
                    f"</tr>"
                )

        wf_cards = []
        for wf in history_summary.workflows:
            wf_cards.append(
                f"<div class='wf-card'>"
                f"<div class='wf-head'><strong>{_esc(wf.suggested_name)}</strong> "
                f"<span class='muted'>({wf.occurrences}x · {_esc(wf.suggestion_type)})</span></div>"
                f"<pre class='wf-code'>{_esc(wf.snippet)}</pre>"
                f"</div>"
            )

        top_cmd_rows = "".join(
            f"<tr><td class='mono'>{_esc(cmd)}</td><td class='mono'>{cnt}</td></tr>"
            for cmd, cnt in history_summary.top_base_commands[:10]
        )

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ShellSense 2.0 Security Report — {_esc(report_date)}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --panel: #111827;
      --border: #1f2937;
      --text: #e5e7eb;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      border-bottom: 1px solid var(--border);
      padding-bottom: 14px;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 12px;
    }}
    h1 {{ margin: 0; font-size: 1.7rem; color: var(--accent); }}
    h2 {{ font-size: 1.15rem; margin: 0 0 12px 0; color: #f8fafc; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .card .label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .card .value {{ font-size: 1.8rem; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 18px;
      margin-bottom: 24px;
    }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px;
      margin-bottom: 22px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    .cmd {{ color: #93c5fd; word-break: break-all; max-width: 340px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      color: #0b1120;
      font-weight: 700;
      font-size: 0.76rem;
    }}
    .sub {{ font-size: 0.78rem; color: var(--muted); margin-top: 4px; }}
    .factors {{ margin: 0; padding-left: 18px; }}
    .factors li {{ margin-bottom: 2px; }}
    .muted {{ color: var(--muted); }}
    .wf-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
    .wf-card {{ background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; }}
    .wf-head {{ margin-bottom: 8px; }}
    .wf-code {{
      margin: 0;
      padding: 8px;
      background: #020617;
      border-radius: 6px;
      color: #86efac;
      font-size: 0.82rem;
      overflow-x: auto;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>ShellSense 2.0 — Terminal Security &amp; Behavior Report</h1>
        <div class="meta">100% Local Offline Analysis · Privacy-First Redacted Logs</div>
      </div>
      <div class="meta">Report Date: <strong>{_esc(report_date)}</strong> · Generated: {_esc(generated_at)}</div>
    </header>

    <section class="cards">
      <div class="card"><div class="label">Events Analyzed</div><div class="value">{total}</div></div>
      <div class="card"><div class="label">Security Alerts</div><div class="value" style="color:#f97316">{len(alerts)}</div></div>
      <div class="card"><div class="label">Secret Leaks Redacted</div><div class="value" style="color:#ef4444">{len(secret_leaks)}</div></div>
      <div class="card"><div class="label">Network Events</div><div class="value" style="color:#38bdf8">{len(net_events)}</div></div>
      <div class="card"><div class="label">Max / Avg Risk</div><div class="value">{max_risk} <span style="font-size:1rem;color:#94a3b8">/ {avg_risk:.1f}</span></div></div>
    </section>

    <section class="grid-2">
      <div class="panel">
        <h2>Risk Severity Distribution</h2>
        {dist_svg}
      </div>
      <div class="panel">
        <h2>Command Risk Timeline</h2>
        {timeline_svg}
      </div>
    </section>

    <section class="panel">
      <h2>Top Security Alerts &amp; Explainable Risk Breakdowns</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>Severity / Alert</th><th>Command (Redacted)</th><th>Risk Factors</th></tr></thead>
        <tbody>{''.join(alert_rows) if alert_rows else '<tr><td colspan="4" class="muted">No events recorded.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Network &amp; Outbound Socket Correlations</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>PID</th><th>Domain</th><th>IP</th><th>Port / Proto</th><th>Command</th><th>Indicators</th></tr></thead>
        <tbody>{''.join(net_rows) if net_rows else '<tr><td colspan="7" class="muted">No network-capable commands recorded.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Environment Baseline Diffs (PATH / LD_PRELOAD / LD_LIBRARY_PATH)</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>Variable</th><th>Observed Value</th><th>Reason</th></tr></thead>
        <tbody>{''.join(env_rows) if env_rows else '<tr><td colspan="4" class="muted">No environment hijacking or diffs detected.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="grid-2">
      <div class="panel">
        <h2>Top Commands</h2>
        <table>
          <thead><tr><th>Executable</th><th>Count</th></tr></thead>
          <tbody>{top_cmd_rows if top_cmd_rows else '<tr><td colspan="2" class="muted">No commands yet.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="panel">
        <h2>Workflow &amp; Alias Recommendations</h2>
        <div class="wf-grid">
          {''.join(wf_cards) if wf_cards else '<div class="muted">Run more repeated command workflows to unlock alias recommendations.</div>'}
        </div>
      </div>
    </section>
  </div>
</body>
</html>
"""

    def export_report(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        report_date: Optional[str] = None,
        output_path: Optional[Path] = None,
    ) -> Path:
        """Write standalone HTML report to ~/.shellsense/reports/report_<date>.html."""
        if events is None:
            events = self.storage.load_events()
        date_str = report_date or datetime.now().strftime("%Y-%m-%d")
        target = output_path or (self.storage.reports_dir / f"report_{date_str}.html")
        target.parent.mkdir(parents=True, exist_ok=True)
        html_doc = self.render_html(events, date_str)
        target.write_text(html_doc, encoding="utf-8")
        return target
