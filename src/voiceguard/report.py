"""Writes report.json and a dependency-free report.html."""
import html
import json
import os


def write_reports(summary, flagged, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    e = html.escape
    rows = "".join(
        f"<tr><td>{e(c)}</td><td>{m['tp']}</td><td>{m['fp']}</td><td>{m['fn']}</td>"
        f"<td>{m['precision']}</td><td>{m['recall']}</td></tr>"
        for c, m in summary["detection"]["per_code"].items())
    top = "".join(f"<tr><td>{e(r['call_id'])}</td><td>{e(r['risk']['level'])}</td>"
                  f"<td>{e(', '.join(sorted({v['code'] for v in r['violations']})))}</td></tr>"
                  for r in flagged[:25])
    sev = "".join(f"<li>{e(k)}: {v}</li>" for k, v in summary["risk_distribution"].items())
    page = f"""<!doctype html><meta charset="utf-8"><title>VoiceGuard Report</title>
<style>body{{font-family:system-ui;margin:2rem;max-width:960px}}table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:4px 10px}}</style>
<h1>VoiceGuard audit report</h1>
<p>Calls: {summary['calls']} | Throughput: {summary['throughput_calls_per_sec']} calls/s |
p50/p95/p99 latency: {summary['latency']['p50_us']}/{summary['latency']['p95_us']}/{summary['latency']['p99_us']} &micro;s |
Audit chain valid: {summary['audit_chain_valid']}</p>
<h2>Risk distribution</h2><ul>{sev}</ul>
<h2>Detection quality (synthetic labels)</h2>
<table><tr><th>Code</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th></tr>{rows}</table>
<p>Clean-call false-positive rate: {summary['detection']['clean_call_false_positive_rate']}</p>
<h2>First flagged calls (critical first)</h2>
<table><tr><th>Call</th><th>Risk</th><th>Violations</th></tr>{top}</table>"""
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
