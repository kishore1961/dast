## html_report.py
#
# Per-site report.html + comparison index.html for the multi-site benchmark. Follows
# report_html.py's established repo convention (confirmed by reading it): pure Python
# f-strings, an _esc() html.escape() helper, one fragment-builder function per
# repeating unit, embedded <style> block (same dark/light CSS-variable system), no
# templating library, no external assets — see reconnaissance/tools.md's "no new
# dependency" spirit and reconnaissance/bench/README.md.

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .runner import SiteSummary

SEV_ORDER = ["high", "medium", "low", "info"]
SEV_BADGE_CLASS = {"high": "b-high", "medium": "b-med", "low": "b-low", "info": "b-info"}


def _esc(v: Any) -> str:
    return html.escape("" if v is None else str(v))


# ── shared CSS (mirrors report_html.py's dark/light theme system) ─────────────────
_STYLE = """
:root {
  --bg:#0f1117; --panel:#171a23; --panel2:#1e222d; --line:#2a2f3d;
  --text:#e6e9ef; --muted:#8b93a7; --accent:#5b9dff;
  --high:#ff5d6c; --med:#ffb84d; --low:#4dd0a0; --info:#6c7789; --ok:#4dd0a0;
}
@media (prefers-color-scheme: light) {
  :root { --bg:#f5f6f9; --panel:#fff; --panel2:#f0f2f6; --line:#e2e5ec;
           --text:#1a1d26; --muted:#5c6373; --info:#9aa2b1; }
}
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
.wrap { max-width:1200px; margin:0 auto; padding:32px 20px 80px; }
header.top { border-bottom:1px solid var(--line); padding-bottom:20px; margin-bottom:28px; }
header.top h1 { margin:0 0 6px; font-size:24px; }
header.top .sub { color:var(--muted); font-size:14px; }
.stats { display:flex; gap:14px; margin-top:20px; flex-wrap:wrap; }
.stat { background:var(--panel); border:1px solid var(--line); border-radius:12px;
  padding:14px 20px; min-width:120px; }
.stat .n { font-size:26px; font-weight:700; }
.stat .l { color:var(--muted); font-size:13px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:14px;
  padding:22px; margin-bottom:22px; }
h3 { font-size:13px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted);
  margin:0 0 10px; }
.tbl { width:100%; border-collapse:collapse; font-size:13px; }
.tbl th { text-align:left; color:var(--muted); font-weight:600; padding:6px 8px;
  border-bottom:1px solid var(--line); }
.tbl td { padding:7px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
.mono { font-family:monospace; font-size:12px; }
.badge { display:inline-block; padding:2px 9px; border-radius:20px; font-size:11px;
  font-weight:700; color:#fff; }
.b-high { background:var(--high); } .b-med { background:var(--med); color:#1a1d26; }
.b-low { background:var(--low); color:#1a1d26; } .b-info { background:var(--info); }
.b-ok { background:var(--ok); color:#1a1d26; }
.status-pill { display:inline-block; padding:3px 10px; border-radius:20px; font-size:12px; font-weight:600; }
.status-ok { background:rgba(77,208,160,.15); color:var(--low); }
.status-bad { background:rgba(255,93,108,.15); color:var(--high); }
.chips { display:flex; flex-wrap:wrap; gap:6px; }
.chip { background:var(--panel2); border:1px solid var(--line); border-radius:20px;
  padding:3px 11px; font-size:12px; font-family:monospace; }
.cat-test { color:var(--accent); }
.cat-real { color:var(--med); }
a { color:var(--accent); text-decoration:none; }
a:hover { text-decoration:underline; }
.finding { background:var(--panel2); border:1px solid var(--line); border-left:3px solid var(--high);
  border-radius:8px; padding:10px 12px; margin-bottom:8px; }
.finding p { margin:4px 0; font-size:13px; }
.muted { color:var(--muted); font-size:13px; }
details summary { cursor:pointer; color:var(--accent); font-size:13px; margin-top:10px; }
details pre { background:var(--bg); border:1px solid var(--line); border-radius:8px;
  padding:12px; overflow-x:auto; font-size:12px; max-height:500px; }
img.screenshot { max-width:100%; border:1px solid var(--line); border-radius:8px; margin-top:10px; }
.health-good { color:var(--low); } .health-bad { color:var(--high); } .health-warn { color:var(--med); }
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ── per-site report ─────────────────────────────────────────────────────────────

def _findings_html(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return '<p class="muted">No findings.</p>'
    findings_sorted = sorted(findings, key=lambda f: SEV_ORDER.index(f.get("severity", "info"))
                              if f.get("severity") in SEV_ORDER else 99)
    rows = []
    for f in findings_sorted:
        sev = f.get("severity", "info")
        badge = SEV_BADGE_CLASS.get(sev, "b-info")
        rows.append(f"""<div class="finding">
      <p><span class="badge {badge}">{_esc(sev)}</span> <strong>{_esc(f.get('title'))}</strong></p>
      <p class="muted">{_esc(f.get('technique'))} · {_esc(f.get('url'))}</p>
      {f'<p class="mono">{_esc(f.get("evidence"))[:300]}</p>' if f.get('evidence') else ''}
    </div>""")
    return "\n".join(rows)


def _tech_chips(tech: List[Dict[str, Any]]) -> str:
    if not tech:
        return '<p class="muted">None detected.</p>'
    chips = "".join(f'<span class="chip">{_esc(t.get("name"))}</span>' for t in tech)
    return f'<div class="chips">{chips}</div>'


def _cookies_table(cookies: List[Dict[str, Any]]) -> str:
    if not cookies:
        return '<p class="muted">No cookies observed.</p>'
    rows = "".join(
        f"<tr><td class='mono'>{_esc(c.get('name'))}</td>"
        f"<td>{'✓' if c.get('secure') else '✗'}</td>"
        f"<td>{'✓' if c.get('httponly') else '✗'}</td>"
        f"<td>{_esc(c.get('samesite'))}</td></tr>"
        for c in cookies
    )
    return f"""<table class="tbl"><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr>{rows}</table>"""


def render_site_report(result: Dict[str, Any], summary: "SiteSummary", screenshot_rel: Optional[str]) -> str:
    host_data = (result.get("hosts") or [{}])[0] if result else {}
    findings = host_data.get("findings", [])
    tech = host_data.get("tech", [])
    cookies = host_data.get("cookies", [])
    methods = host_data.get("allowed_methods", [])
    endpoints = host_data.get("endpoints", [])

    sev_counts = summary.findings_by_severity
    stat_tiles = "".join(
        f'<div class="stat"><div class="n">{sev_counts.get(sev, 0)}</div><div class="l">{sev} findings</div></div>'
        for sev in SEV_ORDER
    )

    screenshot_html = ""
    if screenshot_rel:
        screenshot_html = f'<div class="card"><h3>Screenshot</h3><img class="screenshot" src="{_esc(screenshot_rel)}" alt="screenshot"></div>'

    methods_html = ""
    if methods:
        methods_html = '<div class="chips">' + "".join(
            f'<span class="chip">{_esc(m)}</span>' for m in methods
        ) + "</div>"

    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon report — {_esc(summary.name)}</title>
<style>{_STYLE}</style></head>
<body><div class="wrap">
  <header class="top">
    <p><a href="../index.html">&larr; back to comparison</a></p>
    <h1>{_esc(summary.title or summary.name)}</h1>
    <div class="sub">
      <a href="{_esc(summary.url)}" target="_blank" rel="noopener">{_esc(summary.url)}</a>
      · category <strong>{_esc(summary.category)}</strong>
      {' · <strong>passive-only</strong>' if summary.effective_passive else ''}
      · generated {_now()}
    </div>
    <div class="stats">
      <div class="stat"><div class="n">{summary.techniques_run}</div><div class="l">techniques run</div></div>
      <div class="stat"><div class="n">{summary.techniques_failed}</div><div class="l">techniques failed</div></div>
      <div class="stat"><div class="n">{summary.request_count}</div><div class="l">requests sent</div></div>
      <div class="stat"><div class="n">{round(summary.duration_seconds, 1)}s</div><div class="l">duration</div></div>
      {stat_tiles}
    </div>
  </header>

  {screenshot_html}

  <div class="card">
    <h3>Tech stack</h3>
    {_tech_chips(tech)}
    <p class="muted" style="margin-top:10px">WAF: {_esc(summary.waf) if summary.waf else 'none detected'}</p>
  </div>

  <div class="card">
    <h3>Findings ({len(findings)})</h3>
    {_findings_html(findings)}
  </div>

  <div class="card">
    <h3>Cookies</h3>
    {_cookies_table(cookies)}
  </div>

  <div class="card">
    <h3>Allowed HTTP methods</h3>
    {methods_html or '<p class="muted">Not probed (passive mode or skipped).</p>'}
  </div>

  <div class="card">
    <h3>Endpoints discovered ({len(endpoints)})</h3>
    <details><summary>Show endpoints</summary>
    <pre>{_esc(chr(10).join(e.get('url', '') for e in endpoints[:200]))}</pre>
    </details>
  </div>

  <div class="card">
    <h3>Raw result JSON</h3>
    <details><summary>Show raw JSON</summary>
    <pre>{_esc(_pretty(result))}</pre>
    </details>
  </div>
</div></body></html>"""


def _pretty(d: Dict[str, Any]) -> str:
    import json
    try:
        return json.dumps(d, indent=2, default=str)[:20000]
    except Exception:
        return str(d)[:20000]


# ── comparison index ────────────────────────────────────────────────────────────

def _status_pill(status: str) -> str:
    cls = "status-ok" if status == "ok" else "status-bad"
    return f'<span class="status-pill {cls}">{_esc(status)}</span>'

def _sev_summary(counts: Dict[str, int]) -> str:
    parts = [f'<span class="badge {SEV_BADGE_CLASS[s]}">{counts.get(s, 0)}</span>' for s in SEV_ORDER if counts.get(s)]
    return " ".join(parts) or '<span class="muted">0</span>'


def _site_row(s: "SiteSummary") -> str:
    cat_class = "cat-real" if s.category == "real_company_passive" else "cat-test"
    link = f'<a href="{_esc(s.report_path)}">{_esc(s.name)}</a>' if s.report_path else _esc(s.name)
    tech_chips = ", ".join(s.tech[:5]) + (" …" if len(s.tech) > 5 else "")
    return f"""<tr>
      <td>{link}<div class="muted mono">{_esc(s.host or s.url)}</div></td>
      <td class="{cat_class}">{_esc(s.category)}{' <span class="mono">(passive)</span>' if s.effective_passive else ''}</td>
      <td>{_status_pill(s.status)}</td>
      <td>{_esc(s.http_status) if s.http_status else '—'}</td>
      <td class="mono">{_esc(tech_chips) or '—'}</td>
      <td>{_sev_summary(s.findings_by_severity)}</td>
      <td>{_esc(s.waf) if s.waf else '—'}</td>
      <td>{s.techniques_run}/<span class="{'health-bad' if s.techniques_failed else ''}">{s.techniques_failed} failed</span></td>
      <td>{s.request_count}</td>
      <td>{round(s.duration_seconds, 1)}s</td>
    </tr>"""


def _technique_health_table(summaries: List["SiteSummary"]) -> str:
    """A technique that's empty/failed across ALL sites is a bug signal, not 10
    coincidences — this is the actual reason to test against 10 diverse sites instead
    of just one. Approximated here from techniques_run/techniques_failed counts since
    per-technique detail lives in each site's own report.json, not the summary."""
    ok_sites = [s for s in summaries if s.status == "ok"]
    if not ok_sites:
        return '<p class="muted">No successful runs to analyze.</p>'
    total_failed = sum(s.techniques_failed for s in ok_sites)
    avg_run = sum(s.techniques_run for s in ok_sites) / len(ok_sites)
    sites_with_failures = [s for s in ok_sites if s.techniques_failed > 0]
    rows = "".join(
        f"<tr><td>{_esc(s.name)}</td><td class='health-bad'>{s.techniques_failed}</td></tr>"
        for s in sites_with_failures
    )
    table = f"<table class='tbl'><tr><th>Site</th><th>Techniques failed</th></tr>{rows}</table>" if rows else ""
    return f"""<p>Average techniques run per successful site: <strong>{avg_run:.1f}</strong>
    · total technique failures across all sites: <strong class="{'health-bad' if total_failed else 'health-good'}">{total_failed}</strong></p>
    {table}
    <p class="muted">Open individual site reports for exactly which technique failed and why —
    a technique failing on every site (not just one) is a bug, not a coincidence.</p>"""


def render_index_html(summaries: List["SiteSummary"], run_meta: Dict[str, Any]) -> str:
    ok_count = sum(1 for s in summaries if s.status == "ok")
    rows = "\n".join(_site_row(s) for s in summaries)

    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon benchmark — {len(summaries)} sites</title>
<style>{_STYLE}</style></head>
<body><div class="wrap">
  <header class="top">
    <h1>Multi-site recon benchmark</h1>
    <div class="sub">
      {run_meta.get('target_count')} targets · {run_meta.get('site_workers')} parallel workers ·
      started {_esc(run_meta.get('started_at'))} ·
      commit <span class="mono">{_esc(run_meta.get('git_commit') or 'unknown')}</span>
    </div>
    <div class="stats">
      <div class="stat"><div class="n">{ok_count}/{len(summaries)}</div><div class="l">sites completed</div></div>
      <div class="stat"><div class="n">{round(run_meta.get('total_duration_seconds', 0), 1)}s</div><div class="l">total wall-clock</div></div>
    </div>
  </header>

  <div class="card">
    <h3>Sites</h3>
    <table class="tbl">
      <tr>
        <th>Site</th><th>Category</th><th>Status</th><th>HTTP</th><th>Tech</th>
        <th>Findings</th><th>WAF</th><th>Techniques</th><th>Requests</th><th>Duration</th>
      </tr>
      {rows}
    </table>
  </div>

  <div class="card">
    <h3>Technique health across all sites</h3>
    {_technique_health_table(summaries)}
  </div>
</div></body></html>"""
