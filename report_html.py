"""Build a self-contained HTML report of what the agentic MCP attack did to each
attack surface.

Aggregates, per target:
  - the alert-tagged surfaces from Output/<host>/attack_info_1.json (ZAP findings
    matched onto each surface by zap/tagger.py), and
  - every agentic scan report Output/<host>/agentic/single/*/report.json
    (produced by main_attack.run_single_scan — tools the agent ran + findings),

joined by scan_label (e.g. "forms_0" -> attack_info_1.json["forms"][0]), into
one page grouped by attack surface. Writes Output/<host>/attack_report.html.

Usage:
  TARGET_URL=http://testfire.net/  python report_html.py
  python report_html.py --target http://testfire.net/ --open
"""
from __future__ import annotations

import argparse
import ast
import html
import json
import os
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

# surface_type -> category key inside attack_info_1.json (mirrors scan/surfaces.py)
SURFACE_TYPE_CATEGORY = {
    "forms": "forms",
    "params": "get_parameters",
    "cookies": "cookies",
    "endpoint": "post_endpoints",
}

SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1}


def _esc(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def _output_dir(target_url: str) -> Path:
    hostname = urlparse(target_url).netloc or target_url
    return Path(__file__).parent / "Output" / hostname


# ── data loading ────────────────────────────────────────────────────────────

def _load_tagged(output_dir: Path) -> Dict[str, Any]:
    path = output_dir / "attack_info_1.json"
    if not path.exists():
        return {}
    try:
        return json.load(open(path, encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def _load_reports(output_dir: Path) -> List[Dict[str, Any]]:
    reports = []
    for rp in sorted(output_dir.glob("agentic/single/*/report.json")):
        try:
            data = json.load(open(rp, encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        data["_run_dir"] = str(rp.parent)
        reports.append(data)
    return reports


def _surface_for_label(tagged: Dict[str, Any], surface_type: str, label: str) -> Optional[Dict[str, Any]]:
    """Recover the exact surface a report ran against from its scan_label
    (e.g. 'forms_0' -> tagged['forms'][0]). Returns None if it can't be resolved."""
    category = SURFACE_TYPE_CATEGORY.get(surface_type)
    surfaces = tagged.get(category) if category else None
    if not isinstance(surfaces, list):
        return None
    try:
        idx = int(str(label).rsplit("_", 1)[-1])
    except (ValueError, IndexError):
        return None
    return surfaces[idx] if 0 <= idx < len(surfaces) else None


def _surface_target(surface: Dict[str, Any]) -> str:
    for k in ("action_full", "url", "base_url", "target_url", "source_url", "action"):
        if surface.get(k):
            return str(surface[k])
    return "(unknown)"


def _surface_params(surface: Dict[str, Any]) -> List[str]:
    params = surface.get("params") or surface.get("param_details") or []
    names = []
    for p in params:
        names.append(p if isinstance(p, str) else str(p.get("name", "")))
    return [n for n in names if n]


def _reprish(value: Any) -> Any:
    """The agent records tool output as Python-repr strings (single quotes),
    not JSON. Parse them back into dicts/lists; return {} on failure."""
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        return ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return {}


def _load_tool_runs(run_dir: str) -> List[Dict[str, Any]]:
    """Recover the actual attacks executed on this surface from the scan's
    episodic memory (memory/episodic/episodic.jsonl). report.json's `findings`
    stay empty when the LLM emits raw-text tool calls, but the executor still
    records each tool_execution episode with the tool's real output — that's the
    faithful record of what happened. Returns one dict per tool run with the
    parsed response / findings / severity breakdown."""
    path = Path(run_dir) / "memory" / "episodic" / "episodic.jsonl"
    if not path.exists():
        return []
    runs = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("category") != "tool_execution":
            continue
        out = e.get("output_summary") or {}
        env = _reprish(out.get("env"))
        mem = _reprish(out.get("memory"))
        resp = _reprish(out.get("response"))
        findings = mem.get("all_findings") if isinstance(mem, dict) else None
        runs.append({
            "tool_name": e.get("tool_name", ""),
            "server_name": e.get("server_name", ""),
            "reason": e.get("reason", ""),
            "duration_ms": e.get("duration_ms"),
            "success": e.get("success", True),
            "error": e.get("error"),
            "vulnerable": resp.get("vulnerable") if isinstance(resp, dict) else None,
            "confidence": resp.get("confidence") if isinstance(resp, dict) else None,
            "summary": (resp.get("findings_summary") or resp.get("message")) if isinstance(resp, dict) else "",
            "severity_breakdown": env.get("severity_breakdown") if isinstance(env, dict) else None,
            "total_findings": env.get("total_findings") if isinstance(env, dict) else None,
            "findings": findings if isinstance(findings, list) else [],
        })
    return runs


# ── HTML rendering ──────────────────────────────────────────────────────────

def _risk_badge(risk: str) -> str:
    r = (risk or "").lower()
    cls = {"high": "b-high", "medium": "b-med", "low": "b-low"}.get(r, "b-info")
    return f'<span class="badge {cls}">{_esc(risk or "Info")}</span>'


def _sev_badge(sev: str) -> str:
    s = (sev or "").lower()
    cls = {"critical": "b-high", "high": "b-high", "medium": "b-med",
           "low": "b-low"}.get(s, "b-info")
    return f'<span class="badge {cls}">{_esc(sev or "info")}</span>'


def _render_alerts(alerts: List[Dict[str, Any]]) -> str:
    if not alerts:
        return '<p class="muted">No ZAP alerts matched this surface.</p>'
    # dedupe by (name, param) keeping highest risk; ZAP repeats alerts per node
    seen: Dict[tuple, Dict[str, Any]] = {}
    for a in alerts:
        key = (a.get("alert") or a.get("name"), a.get("param", ""))
        if key not in seen:
            seen[key] = a
    rows = []
    for a in sorted(seen.values(),
                    key=lambda x: SEV_ORDER.get(str(x.get("risk", "")).lower(), 0), reverse=True):
        rows.append(
            "<tr>"
            f"<td>{_risk_badge(a.get('risk'))}</td>"
            f"<td>{_esc(a.get('alert') or a.get('name'))}</td>"
            f"<td>{_esc(a.get('param') or '—')}</td>"
            f"<td class='mono'>CWE-{_esc(a.get('cweid'))}</td>"
            f"<td>{_esc(a.get('method'))}</td>"
            "</tr>"
        )
    return ('<table class="tbl"><thead><tr><th>Risk</th><th>ZAP Alert</th>'
            '<th>Param</th><th>CWE</th><th>Method</th></tr></thead><tbody>'
            + "".join(rows) + "</tbody></table>")


def _render_finding_list(findings: List[Dict[str, Any]]) -> str:
    cards = []
    for f in sorted(findings, key=lambda x: SEV_ORDER.get(str(x.get("severity", "")).lower(), 0),
                    reverse=True):
        details = ""
        if f.get("evidence"):
            details += f'<div class="kv"><span>Evidence</span><code>{_esc(f["evidence"])}</code></div>'
        if f.get("remediation"):
            details += f'<div class="kv"><span>Fix</span>{_esc(f["remediation"])}</div>'
        cards.append(
            f'<div class="finding">'
            f'<div class="finding-h">{_sev_badge(f.get("severity"))}'
            f'<strong>{_esc(f.get("title") or "(untitled finding)")}</strong></div>'
            f'<p>{_esc(f.get("description"))}</p>{details}</div>'
        )
    return "".join(cards)


def _render_tool_runs(runs: List[Dict[str, Any]]) -> str:
    """Render the attacks actually executed on this surface (from episodic
    memory) — each tool, its verdict, and the findings it produced."""
    if not runs:
        return ('<p class="muted">No attack tool was executed on this surface this run '
                '(the agent ended without emitting a tool call).</p>')
    blocks = []
    for r in runs:
        dur = f"{r['duration_ms']/1000:.1f}s" if r.get("duration_ms") else ""
        vuln = r.get("vulnerable")
        verdict = ('<span class="badge b-high">VULNERABLE</span>' if vuln
                   else '<span class="badge b-low">not vulnerable</span>' if vuln is False
                   else '<span class="badge b-info">ran</span>')
        conf = f' · confidence {_esc(r["confidence"])}' if r.get("confidence") else ""
        sb = r.get("severity_breakdown") or {}
        sb_html = ""
        if sb:
            parts = [f'{v} {k.lower()}' for k, v in sb.items() if v]
            sb_html = f'<div class="sevbar">{_esc(" · ".join(parts))}</div>' if parts else ""
        findings = r.get("findings") or []
        blocks.append(
            f'<div class="toolrun">'
            f'<div class="toolrun-h"><span class="chip">{_esc(r["tool_name"])}</span>'
            f'{verdict}<span class="tool-tag">{_esc(dur)}{conf}</span></div>'
            + (f'<p class="tsummary">{_esc(r.get("summary"))}</p>' if r.get("summary") else "")
            + sb_html
            + (f'<div class="count-line">{len(findings)} finding(s):</div>' if findings else "")
            + _render_finding_list(findings)
            + '</div>'
        )
    return "".join(blocks)


def _surface_card(report: Dict[str, Any], surface: Optional[Dict[str, Any]],
                  tool_runs: List[Dict[str, Any]]) -> str:
    surface = surface or {}
    target = _surface_target(surface) if surface else report.get("target", "(unknown)")
    method = surface.get("method", "")
    params = _surface_params(surface)
    alerts = surface.get("alerts", []) or []
    status = report.get("status", "?")
    status_cls = {"completed": "ok", "failed": "fail"}.get(status, "warn")
    n_findings = sum(len(r.get("findings") or []) for r in tool_runs)

    param_html = ("".join(f'<code>{_esc(p)}</code>' for p in params)
                  if params else '<span class="muted">none</span>')

    return f"""
    <section class="card">
      <div class="card-top">
        <div>
          <span class="stype">{_esc(report.get('surface_type'))}</span>
          <span class="label">{_esc(report.get('label'))}</span>
        </div>
        <span class="status {status_cls}">{_esc(status)} · {_esc(report.get('iterations', 0))} iter</span>
      </div>
      <h2 class="target"><span class="method">{_esc(method)}</span> {_esc(target)}</h2>
      <div class="params-row"><span class="muted">params:</span> {param_html}</div>

      <div class="cols">
        <div class="col">
          <h3>ZAP alerts on this surface <span class="count">{len(alerts)}</span></h3>
          {_render_alerts(alerts)}
        </div>
        <div class="col">
          <h3>Attacks the agent ran <span class="count">{n_findings} finding(s)</span></h3>
          {_render_tool_runs(tool_runs)}
        </div>
      </div>
    </section>"""


def build_html(target_url: str, output_dir: Path) -> str:
    tagged = _load_tagged(output_dir)
    reports = _load_reports(output_dir)

    cards = []
    total_findings = 0
    total_alerts = 0
    total_vuln = 0
    for rep in reports:
        surface = _surface_for_label(tagged, rep.get("surface_type", ""), rep.get("label", ""))
        tool_runs = _load_tool_runs(rep.get("_run_dir", ""))
        total_findings += sum(len(r.get("findings") or []) for r in tool_runs)
        total_vuln += sum(1 for r in tool_runs if r.get("vulnerable"))
        total_alerts += len((surface or {}).get("alerts", []) or [])
        cards.append(_surface_card(rep, surface, tool_runs))

    if not reports:
        cards.append('<section class="card"><p class="muted">No agentic scan reports found under '
                     f'{_esc(output_dir)}/agentic/single/. Run <code>run_e2e.py</code> first.</p></section>')

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    surfaces_scanned = len(reports)

    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Attack Report — {_esc(target_url)}</title>
<style>
:root {{
  --bg:#0f1117; --panel:#171a23; --panel2:#1e222d; --line:#2a2f3d;
  --text:#e6e9ef; --muted:#8b93a7; --accent:#5b9dff;
  --high:#ff5d6c; --med:#ffb84d; --low:#4dd0a0; --info:#6c7789;
}}
@media (prefers-color-scheme: light) {{
  :root {{ --bg:#f5f6f9; --panel:#fff; --panel2:#f0f2f6; --line:#e2e5ec;
           --text:#1a1d26; --muted:#5c6373; --info:#9aa2b1; }}
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
.wrap {{ max-width:1100px; margin:0 auto; padding:32px 20px 80px; }}
header.top {{ border-bottom:1px solid var(--line); padding-bottom:20px; margin-bottom:28px; }}
header.top h1 {{ margin:0 0 6px; font-size:24px; }}
header.top .sub {{ color:var(--muted); font-size:14px; }}
.stats {{ display:flex; gap:14px; margin-top:20px; flex-wrap:wrap; }}
.stat {{ background:var(--panel); border:1px solid var(--line); border-radius:12px;
  padding:14px 20px; min-width:120px; }}
.stat .n {{ font-size:26px; font-weight:700; }}
.stat .l {{ color:var(--muted); font-size:13px; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:14px;
  padding:22px; margin-bottom:22px; }}
.card-top {{ display:flex; justify-content:space-between; align-items:center; gap:10px; }}
.stype {{ background:var(--accent); color:#fff; font-size:12px; font-weight:600;
  padding:3px 10px; border-radius:20px; text-transform:uppercase; letter-spacing:.4px; }}
.label {{ color:var(--muted); font-size:13px; margin-left:8px; }}
.status {{ font-size:12px; padding:4px 10px; border-radius:20px; font-weight:600; }}
.status.ok {{ background:rgba(77,208,160,.15); color:var(--low); }}
.status.fail {{ background:rgba(255,93,108,.15); color:var(--high); }}
.status.warn {{ background:rgba(255,184,77,.15); color:var(--med); }}
h2.target {{ font-size:17px; margin:14px 0 4px; word-break:break-all; }}
.method {{ font:12px/1 monospace; background:var(--panel2); border:1px solid var(--line);
  padding:3px 7px; border-radius:6px; color:var(--accent); }}
.params-row {{ font-size:13px; margin-bottom:16px; }}
.params-row code, .kv code {{ background:var(--panel2); border:1px solid var(--line);
  padding:1px 7px; border-radius:6px; margin:0 3px; font-size:12px; }}
.cols {{ display:grid; grid-template-columns:1fr 1fr; gap:24px; }}
@media (max-width:760px) {{ .cols {{ grid-template-columns:1fr; }} }}
h3 {{ font-size:13px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted);
  margin:0 0 10px; }}
.count {{ background:var(--panel2); border:1px solid var(--line); border-radius:20px;
  padding:1px 8px; font-size:12px; color:var(--text); }}
.tbl {{ width:100%; border-collapse:collapse; font-size:13px; }}
.tbl th {{ text-align:left; color:var(--muted); font-weight:600; padding:6px 8px;
  border-bottom:1px solid var(--line); }}
.tbl td {{ padding:7px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
.mono {{ font-family:monospace; font-size:12px; }}
.badge {{ display:inline-block; padding:2px 9px; border-radius:20px; font-size:11px;
  font-weight:700; color:#fff; }}
.b-high {{ background:var(--high); }} .b-med {{ background:var(--med); color:#1a1d26; }}
.b-low {{ background:var(--low); color:#1a1d26; }} .b-info {{ background:var(--info); }}
.chips {{ display:flex; flex-wrap:wrap; gap:6px; }}
.chip {{ background:var(--panel2); border:1px solid var(--line); border-radius:20px;
  padding:3px 11px; font-size:12px; font-family:monospace; }}
.toolrun {{ border:1px solid var(--line); border-radius:10px; padding:12px 14px; margin-bottom:14px; }}
.toolrun-h {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
.tsummary {{ font-size:13px; margin:8px 0 4px; }}
.sevbar {{ font:12px monospace; color:var(--muted); margin:2px 0 6px; }}
.count-line {{ font-size:12px; color:var(--muted); margin:8px 0 6px; }}
.finding {{ background:var(--panel2); border:1px solid var(--line); border-left:3px solid var(--high);
  border-radius:8px; padding:10px 12px; margin-bottom:8px; }}
.finding-h {{ display:flex; align-items:center; gap:8px; margin-bottom:4px; flex-wrap:wrap; }}
.finding p {{ margin:4px 0; font-size:13px; }}
.tool-tag {{ margin-left:auto; font:11px monospace; color:var(--muted); }}
.kv {{ font-size:13px; margin-top:6px; }}
.kv span {{ color:var(--muted); display:inline-block; min-width:74px; }}
.kv pre {{ background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:8px;
  overflow-x:auto; font-size:12px; margin:4px 0 0; }}
.muted {{ color:var(--muted); font-size:13px; }}
</style></head>
<body><div class="wrap">
  <header class="top">
    <h1>Attack Surface Report</h1>
    <div class="sub">Target <strong>{_esc(target_url)}</strong> · generated {generated}</div>
    <div class="stats">
      <div class="stat"><div class="n">{surfaces_scanned}</div><div class="l">surfaces attacked</div></div>
      <div class="stat"><div class="n">{total_vuln}</div><div class="l">surfaces vulnerable</div></div>
      <div class="stat"><div class="n">{total_alerts}</div><div class="l">ZAP alerts (matched)</div></div>
      <div class="stat"><div class="n">{total_findings}</div><div class="l">agent findings</div></div>
    </div>
  </header>
  {"".join(cards)}
  <p class="muted" style="text-align:center;margin-top:40px">
    ZAP active scan → alert tagging → memory-driven agentic MCP attack · report_html.py</p>
</div></body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the per-surface attack HTML report")
    parser.add_argument("--target", default=None, help="Target URL (default: $TARGET_URL)")
    parser.add_argument("--open", action="store_true", help="Open the report in a browser")
    args = parser.parse_args()

    load_dotenv(override=True)
    target_url = args.target or os.environ.get("TARGET_URL", "")
    if not target_url:
        raise ValueError("[!] No target: pass --target or set TARGET_URL.")

    output_dir = _output_dir(target_url)
    output_dir.mkdir(parents=True, exist_ok=True)
    html_str = build_html(target_url, output_dir)

    out = output_dir / "attack_report.html"
    out.write_text(html_str, encoding="utf-8")
    print(f"[+] Wrote {out}")

    if args.open:
        webbrowser.open(out.as_uri())


if __name__ == "__main__":
    main()
