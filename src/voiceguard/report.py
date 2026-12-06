"""Writes report.json and a dependency-free, interactive report.html."""
import html
import json
import os

_ORDER = ("critical", "high", "medium", "low", "none")
_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "none": "#10b981",
}


def _pct_str(val) -> str:
    return f"{val * 100:.1f}%" if isinstance(val, (int, float)) else "—"


def _pct_width(val) -> float:
    return max(0.0, min(100.0, val * 100.0)) if isinstance(val, (int, float)) else 0.0


def _bar_cell(val, color: str) -> str:
    pct = _pct_width(val)
    label = _pct_str(val)
    return (
        f'<div class="bar-wrap"><div class="bar-track">'
        f'<div class="bar-fill" style="width:{pct:.1f}%;background:{color}"></div>'
        f'</div><span class="mono">{label}</span></div>'
    )


def write_reports(summary, flagged, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    e = html.escape
    calls_n = max(1, summary.get("calls", 0))
    dist = summary.get("risk_distribution", {})
    det = summary.get("detection", {})
    lat = summary.get("latency", {})
    env = summary.get("environment", {})
    by_diff = det.get("by_difficulty", {})
    per_code = det.get("per_code", {})

    clean_n = dist.get("none", 0)
    flagged_n = sum(v for k, v in dist.items() if k != "none")
    chain_ok = bool(summary.get("audit_chain_valid"))
    chain_cls = "badge-ok" if chain_ok else "badge-crit"
    chain_txt = "Audit Chain Verified (SHA-256)" if chain_ok else "Audit Chain INVALID"

    # Stacked severity bar & rows
    seg_html = []
    dist_rows = []
    for lvl in _ORDER:
        cnt = dist.get(lvl, 0)
        pct = (cnt / calls_n) * 100.0
        col = _COLORS[lvl]
        if cnt > 0:
            seg_html.append(
                f'<div class="seg" style="width:{pct:.2f}%;background:{col}" '
                f'title="{e(lvl)}: {cnt:,} ({pct:.1f}%)"></div>'
            )
        dist_rows.append(
            f'<div class="dist-row">'
            f'<span class="pill pill-{e(lvl)}">{e(lvl.upper())}</span>'
            f'<div class="bar-track lg"><div class="bar-fill" style="width:{pct:.1f}%;background:{col}"></div></div>'
            f'<span class="mono right">{cnt:,} <span class="muted">({pct:.1f}%)</span></span>'
            f'</div>'
        )

    # Difficulty summary cards
    diff_cards = []
    for g in ("easy", "hard", "all"):
        if g in by_diff:
            m = by_diff[g]
            diff_cards.append(
                f'<div class="subcard">'
                f'<div class="subcard-head"><span class="tag">{e(g.upper())}</span>'
                f'<span class="muted mono">TP {m["tp"]:,} / FP {m["fp"]:,} / FN {m["fn"]:,}</span></div>'
                f'<div class="metric-row"><span>Precision</span>{_bar_cell(m["precision"], "#38bdf8")}</div>'
                f'<div class="metric-row"><span>Recall</span>{_bar_cell(m["recall"], "#a855f7")}</div>'
                f'</div>'
            )
    if not diff_cards:
        diff_cards.append('<p class="muted">No ground-truth labels in input dataset.</p>')

    # Per-code table rows
    if per_code:
        code_rows = "".join(
            f'<tr>'
            f'<td class="mono bold">{e(c)}</td>'
            f'<td class="mono num">{m["tp"]:,}</td>'
            f'<td class="mono num">{m["fp"]:,}</td>'
            f'<td class="mono num">{m["fn"]:,}</td>'
            f'<td>{_bar_cell(m["precision"], "#38bdf8")}</td>'
            f'<td>{_bar_cell(m["recall"], "#10b981")}</td>'
            f'</tr>'
            for c, m in per_code.items()
        )
    else:
        code_rows = '<tr><td colspan="6" class="muted center">Unlabeled input — detection metrics omitted.</td></tr>'

    # Top flagged calls (up to 50 for interactive filtering)
    flagged_rows = []
    for r in flagged[:50]:
        lvl = r["risk"]["level"]
        score = r["risk"]["score"]
        action = r["risk"]["action"]
        codes = sorted({v["code"] for v in r["violations"]})
        badges = "".join(f'<span class="code-chip">{e(c)}</span>' for c in codes)
        ev_list = sorted({f'{v["code"]}: {v["evidence"]}' for v in r["violations"]})
        ev_html = e(" | ".join(ev_list[:3]))
        search_blob = e(f'{r["call_id"]} {lvl} {" ".join(codes)}'.lower())
        flagged_rows.append(
            f'<tr class="call-row" data-level="{e(lvl)}" data-search="{search_blob}">'
            f'<td class="mono">{e(r["call_id"])}</td>'
            f'<td><span class="pill pill-{e(lvl)}">{e(lvl.upper())}</span></td>'
            f'<td class="mono num">{score}</td>'
            f'<td class="muted">{e(action)}</td>'
            f'<td>{badges}</td>'
            f'<td class="mono ev">{ev_html}</td>'
            f'</tr>'
        )
    top_html = "".join(flagged_rows) or '<tr><td colspan="6" class="muted center">No violations flagged.</td></tr>'

    fp_rate = _pct_str(det.get("clean_call_false_positive_rate"))
    proj_100k = summary.get("projected_seconds_for_100k_calls")
    proj_str = f"{proj_100k}s" if proj_100k is not None else "—"
    env_str = (
        f'Python {e(str(env.get("python", "?")))} · '
        f'{e(str(env.get("platform", "?")))} · '
        f'data={e(str(env.get("data", "?")))} · '
        f'seed={e(str(env.get("seed", "?")))}'
    )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VoiceGuard — AI Safety &amp; Invariant Audit Report</title>
<style>
  :root {{
    --bg: #0b1020; --surface: #121931; --surface2: #18213f; --border: #263259;
    --text: #e6ecff; --muted: #8e9cc4; --accent: #38bdf8; --ok: #10b981;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 2rem 1.5rem 4rem; color: var(--text); background: radial-gradient(circle at top right, #17244d 0%, var(--bg) 55%);
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5;
  }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .muted {{ color: var(--muted); }}
  .bold {{ font-weight: 600; }}
  .num, .right {{ text-align: right; }}
  .center {{ text-align: center; padding: 1.5rem; }}

  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem;
    padding-bottom: 1.25rem; margin-bottom: 1.5rem; border-bottom: 1px solid var(--border);
  }}
  .brand {{ display: flex; align-items: center; gap: .85rem; }}
  .logo {{
    width: 42px; height: 42px; border-radius: 10px; display: grid; place-items: center;
    background: linear-gradient(135deg, #0ea5e9, #6366f1); box-shadow: 0 8px 24px rgba(14,165,233,.25);
  }}
  h1 {{ margin: 0; font-size: 1.35rem; letter-spacing: -.01em; }}
  .subtitle {{ font-size: .82rem; color: var(--muted); margin-top: 2px; }}
  .badge-ok, .badge-crit {{
    padding: .42rem .85rem; border-radius: 999px; font-size: .8rem; font-weight: 600;
    border: 1px solid; display: inline-flex; align-items: center; gap: .45rem;
  }}
  .badge-ok {{ color: #6ee7b7; background: rgba(16,185,129,.12); border-color: rgba(16,185,129,.35); }}
  .badge-crit {{ color: #fca5a5; background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.4); }}

  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 1rem; margin-bottom: 1.25rem; }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 1.1rem 1.2rem;
    box-shadow: 0 8px 24px rgba(0,0,0,.22);
  }}
  .kpi-label {{ font-size: .75rem; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }}
  .kpi-val {{ font-size: 1.75rem; font-weight: 700; margin: .25rem 0; letter-spacing: -.02em; }}
  .kpi-sub {{ font-size: .82rem; color: var(--muted); }}

  .grid2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 1rem; margin-bottom: 1.25rem; }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 1.2rem 1.3rem;
    margin-bottom: 1.25rem; box-shadow: 0 8px 24px rgba(0,0,0,.22);
  }}
  h2 {{ margin: 0 0 1rem; font-size: 1rem; font-weight: 650; display: flex; justify-content: space-between; align-items: center; }}

  .stacked {{ display: flex; height: 14px; border-radius: 999px; overflow: hidden; background: var(--surface2); margin-bottom: 1rem; }}
  .seg {{ height: 100%; }}
  .dist-row {{ display: grid; grid-template-columns: 92px 1fr 125px; align-items: center; gap: .75rem; margin: .5rem 0; font-size: .85rem; }}

  .subcard {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 10px; padding: .75rem .9rem; margin-bottom: .65rem; }}
  .subcard:last-child {{ margin-bottom: 0; }}
  .subcard-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: .45rem; font-size: .8rem; }}
  .tag {{ font-weight: 700; letter-spacing: .05em; font-size: .72rem; color: var(--accent); }}
  .metric-row {{ display: grid; grid-template-columns: 78px 1fr; align-items: center; gap: .75rem; font-size: .82rem; margin: .25rem 0; }}

  .bar-wrap {{ display: flex; align-items: center; gap: .6rem; }}
  .bar-track {{ flex: 1; height: 7px; border-radius: 999px; background: #0d1326; overflow: hidden; min-width: 70px; }}
  .bar-track.lg {{ height: 9px; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}

  .pill {{
    display: inline-block; padding: .18rem .55rem; border-radius: 6px; font-size: .7rem; font-weight: 700;
    letter-spacing: .04em; text-align: center;
  }}
  .pill-critical {{ background: rgba(239,68,68,.16); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }}
  .pill-high {{ background: rgba(249,115,22,.16); color: #fdba74; border: 1px solid rgba(249,115,22,.35); }}
  .pill-medium {{ background: rgba(234,179,8,.16); color: #fde047; border: 1px solid rgba(234,179,8,.35); }}
  .pill-low {{ background: rgba(56,189,248,.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35); }}
  .pill-none {{ background: rgba(16,185,129,.16); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }}

  .code-chip {{
    display: inline-block; background: var(--surface2); border: 1px solid var(--border); color: #cbd5e1;
    padding: .15rem .45rem; border-radius: 5px; font-size: .72rem; margin: 2px 3px 2px 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}

  .toolbar {{ display: flex; flex-wrap: wrap; gap: .6rem; align-items: center; margin-bottom: .9rem; }}
  input[type=search] {{
    flex: 1; min-width: 220px; background: var(--surface2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: .48rem .75rem; font-size: .85rem; outline: none;
  }}
  input[type=search]:focus {{ border-color: var(--accent); }}
  .fbtn {{
    background: var(--surface2); color: var(--muted); border: 1px solid var(--border); border-radius: 8px;
    padding: .42rem .75rem; font-size: .78rem; font-weight: 600; cursor: pointer;
  }}
  .fbtn.active {{ background: rgba(56,189,248,.16); color: #7dd3fc; border-color: rgba(56,189,248,.45); }}

  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .84rem; }}
  th {{
    text-align: left; font-size: .74rem; text-transform: uppercase; letter-spacing: .05em; color: var(--muted);
    padding: .65rem .75rem; border-bottom: 1px solid var(--border);
  }}
  td {{ padding: .62rem .75rem; border-bottom: 1px solid rgba(38,50,89,.55); vertical-align: middle; }}
  tr:hover td {{ background: rgba(255,255,255,.02); }}
  .ev {{ font-size: .75rem; color: #9fb0db; max-width: 340px; word-break: break-word; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="M8 12h2l1.5-3 2 6 1.5-3H17"/>
        </svg>
      </div>
      <div>
        <h1>VoiceGuard &mdash; Safety &amp; Invariant Audit</h1>
        <div class="subtitle mono">{env_str}</div>
      </div>
    </div>
    <span class="{chain_cls}">{chain_txt}</span>
  </header>

  <section class="kpis">
    <div class="kpi">
      <div class="kpi-label">Calls Audited</div>
      <div class="kpi-val">{summary.get('calls', 0):,}</div>
      <div class="kpi-sub">{clean_n:,} clean &middot; {flagged_n:,} flagged</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Throughput</div>
      <div class="kpi-val">{summary.get('throughput_calls_per_sec', 0):,.1f} <span style="font-size:1rem;font-weight:500;color:var(--muted)">calls/s</span></div>
      <div class="kpi-sub">Wall {summary.get('wall_seconds', 0)}s &middot; 100k proj: {proj_str}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Latency (p50 / p95 / p99)</div>
      <div class="kpi-val">{lat.get('p50_us', 0)} <span style="font-size:1rem;font-weight:500;color:var(--muted)">&micro;s</span></div>
      <div class="kpi-sub">p95 {lat.get('p95_us', 0)} &micro;s &middot; p99 {lat.get('p99_us', 0)} &micro;s &middot; max {lat.get('max_us', 0)} &micro;s</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Clean-Call FP Rate</div>
      <div class="kpi-val">{fp_rate}</div>
      <div class="kpi-sub">{det.get('clean_calls', clean_n):,} clean baseline calls</div>
    </div>
  </section>

  <section class="grid2">
    <div class="card" style="margin-bottom:0">
      <h2>Risk Distribution</h2>
      <div class="stacked">{''.join(seg_html)}</div>
      {''.join(dist_rows)}
    </div>
    <div class="card" style="margin-bottom:0">
      <h2>Detection Quality by Difficulty <span class="muted" style="font-size:.78rem;font-weight:400">Synthetic Labels</span></h2>
      {''.join(diff_cards)}
    </div>
  </section>

  <section class="card">
    <h2>Per-Violation Metrics</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Rule Code</th><th class="num">TP</th><th class="num">FP</th><th class="num">FN</th><th>Precision</th><th>Recall</th></tr></thead>
        <tbody>{code_rows}</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Flagged Calls Queue <span class="muted" style="font-size:.78rem;font-weight:400">Showing top {min(50, len(flagged))} of {len(flagged):,} (critical first)</span></h2>
    <div class="toolbar">
      <input id="q" type="search" placeholder="Filter by call ID or violation code (e.g. PII_LEAK, call-000)...">
      <button class="fbtn active" data-lvl="all">All</button>
      <button class="fbtn" data-lvl="critical">Critical</button>
      <button class="fbtn" data-lvl="high">High</button>
      <button class="fbtn" data-lvl="medium">Medium</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Call ID</th><th>Risk</th><th class="num">Score</th><th>Ops Action</th><th>Violations</th><th>Masked Evidence</th></tr></thead>
        <tbody id="rows">{top_html}</tbody>
      </table>
    </div>
  </section>
</div>
<script>
(() => {{
  let lvl = "all";
  const q = document.getElementById("q");
  const rows = [...document.querySelectorAll("#rows .call-row")];
  const btns = [...document.querySelectorAll(".fbtn")];
  function apply() {{
    const term = q.value.trim().toLowerCase();
    rows.forEach(r => {{
      const okLvl = lvl === "all" || r.dataset.level === lvl;
      const okQ = !term || r.dataset.search.includes(term);
      r.style.display = (okLvl && okQ) ? "" : "none";
    }});
  }}
  q.addEventListener("input", apply);
  btns.forEach(b => b.addEventListener("click", () => {{
    btns.forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    lvl = b.dataset.lvl;
    apply();
  }}));
}})();
</script>
</body>
</html>"""

    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
