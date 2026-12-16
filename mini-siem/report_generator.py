"""Generate a self-contained HTML report from collected logs and alerts."""

from __future__ import annotations

from html import escape
from typing import Any


def _text(value: Any) -> str:
    """Return a safely escaped string for inclusion in HTML."""
    if value is None:
        return ""
    return escape(str(value), quote=True)


def generate_html_report(df_logs, alerts) -> str:
    """Build a standalone HTML security incident report."""
    total_events = len(df_logs) if df_logs is not None else 0
    incidents = alerts or []

    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for alert in incidents:
        severity = str(alert.get("severity", "")).upper()
        if severity in severity_counts:
            severity_counts[severity] += 1

    if incidents:
        table_rows = "".join(
            "<tr>"
            f"<td>{_text(alert.get('timestamp', ''))}</td>"
            f'<td><span class="badge badge-{_text(alert.get("severity", "unknown")).lower()}">'
            f'{_text(alert.get("severity", "Unknown"))}</span></td>'
            f"<td>{_text(alert.get('alert_type', ''))}</td>"
            f"<td>{_text(alert.get('username', ''))}</td>"
            f"<td>{_text(alert.get('source_ip', ''))}</td>"
            f"<td>{_text(alert.get('details', ''))}</td>"
            "</tr>"
            for alert in incidents
        )
    else:
        table_rows = (
            '<tr><td class="empty-state" colspan="6">No incidents detected.</td></tr>'
        )

    recommendations = []
    seen_recommendations = set()
    for alert in incidents:
        recommendation = str(alert.get("recommendation", "")).strip()
        if recommendation and recommendation not in seen_recommendations:
            seen_recommendations.add(recommendation)
            recommendations.append(recommendation)

    if recommendations:
        recommendation_items = "".join(
            f"<li>{_text(recommendation)}</li>" for recommendation in recommendations
        )
    else:
        recommendation_items = (
            "<li>No remediation actions are currently required.</li>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SIEM Security Incident Report</title>
  <style>
    :root {{
      color-scheme: light;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      color: #172033;
      background: #f3f5f9;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: #f3f5f9; }}
    header {{ padding: 32px max(24px, calc((100% - 1200px) / 2)); background: #111827; color: #fff; }}
    header h1 {{ margin: 0 0 8px; font-size: 26px; }}
    header p {{ margin: 0; color: #cbd5e1; }}
    main {{ max-width: 1200px; margin: 28px auto; padding: 0 24px 40px; }}
    .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; margin-bottom: 28px; }}
    .card, .panel {{ background: #fff; border: 1px solid #e3e8f0; border-radius: 10px; box-shadow: 0 3px 12px #1720330b; }}
    .card {{ padding: 20px; }}
    .card-label {{ margin: 0; color: #64748b; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }}
    .card-value {{ margin: 8px 0 0; font-size: 30px; font-weight: 700; }}
    .high {{ color: #b42318; }}
    .medium {{ color: #b54708; }}
    .low {{ color: #175cd3; }}
    .panel {{ margin-top: 24px; overflow: hidden; }}
    .panel h2 {{ margin: 0; padding: 20px 22px; font-size: 18px; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; }}
    th, td {{ padding: 13px 16px; border-top: 1px solid #e8ecf2; vertical-align: top; }}
    th {{ background: #f8fafc; color: #475569; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
    td {{ color: #334155; font-size: 14px; }}
    .badge {{ display: inline-block; padding: 4px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .badge-high {{ background: #fee4e2; color: #b42318; }}
    .badge-medium {{ background: #fef0c7; color: #b54708; }}
    .badge-low {{ background: #dbeafe; color: #175cd3; }}
    .badge-unknown {{ background: #e2e8f0; color: #475569; }}
    .empty-state {{ padding: 28px; color: #64748b; text-align: center; }}
    .recommendations {{ margin: 0; padding: 0 24px 22px 42px; color: #334155; }}
    .recommendations li {{ padding: 5px 0; line-height: 1.5; }}
    @media print {{
      body, :root {{ background: #fff; }}
      main {{ max-width: none; margin: 16px auto; }}
      .card, .panel {{ box-shadow: none; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>Security Incident Report</h1>
    <p>SIEM event analysis summary</p>
  </header>
  <main>
    <section class="summary" aria-label="Report summary">
      <article class="card"><p class="card-label">Total Events</p><p class="card-value">{total_events}</p></article>
      <article class="card"><p class="card-label">High Alerts</p><p class="card-value high">{severity_counts["HIGH"]}</p></article>
      <article class="card"><p class="card-label">Medium Alerts</p><p class="card-value medium">{severity_counts["MEDIUM"]}</p></article>
      <article class="card"><p class="card-label">Low Alerts</p><p class="card-value low">{severity_counts["LOW"]}</p></article>
    </section>
    <section class="panel">
      <h2>Detected Incidents</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Severity</th><th>Incident</th><th>Username</th><th>Source IP</th><th>Details</th></tr></thead>
          <tbody>{table_rows}</tbody>
        </table>
      </div>
    </section>
    <section class="panel">
      <h2>Recommended Remediation Actions</h2>
      <ul class="recommendations">{recommendation_items}</ul>
    </section>
  </main>
</body>
</html>"""