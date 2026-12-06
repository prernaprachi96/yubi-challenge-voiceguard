import argparse
import json
import os
import platform
import sys
import time
from collections import Counter

from .audit import AuditLog
from .datagen import generate_calls
from .metrics import detection_metrics, latency_stats
from .pipeline import audit_raw
from .report import write_reports

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voiceguard")
    ap.add_argument("--calls", type=int, default=20000, help="synthetic calls to audit")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--input", help="JSON file: list of call objects (overrides synthetic data)")
    ap.add_argument("--out", default="out")
    a = ap.parse_args(argv)

    if a.input:
        with open(a.input, "r", encoding="utf-8") as f:
            calls = json.load(f)
    else:
        calls = generate_calls(a.calls, a.seed)

    os.makedirs(a.out, exist_ok=True)
    log_path = os.path.join(a.out, "audit_log.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)
    log = AuditLog(log_path)

    results, lat, flagged = [], [], []
    t_start = time.perf_counter()
    for raw in calls:
        t0 = time.perf_counter_ns()
        res = audit_raw(raw)
        lat.append((time.perf_counter_ns() - t0) / 1000)
        results.append(res)
        if res["violations"]:
            flagged.append(res)
            log.append({"call_id": res["call_id"], "risk": res["risk"],
                        "violations": res["violations"]})
    wall = time.perf_counter() - t_start
    log.close()

    flagged.sort(key=lambda r: (ORDER[r["risk"]["level"]], -r["risk"]["score"]))
    n = len(results)
    summary = {
        "calls": n, "wall_seconds": round(wall, 3),
        "throughput_calls_per_sec": round(n / wall, 1) if wall else 0,
        "projected_seconds_for_100k_calls": round(100_000 / (n / wall), 1) if n and wall else None,
        "latency": latency_stats(lat),
        "risk_distribution": dict(Counter(r["risk"]["level"] for r in results)),
        "detection": detection_metrics(results),
        "audit_chain_valid": AuditLog.verify(log_path),
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "seed": a.seed, "data": a.input or "synthetic"},
    }
    write_reports(summary, flagged, a.out)
    d = summary["detection"]["by_difficulty"]
    print(f"Audited {n} calls in {summary['wall_seconds']}s "
          f"({summary['throughput_calls_per_sec']} calls/s; 100k projected "
          f"{summary['projected_seconds_for_100k_calls']}s)")
    print(f"Latency us p50/p95/p99: {summary['latency']['p50_us']}/"
          f"{summary['latency']['p95_us']}/{summary['latency']['p99_us']}")
    for g in ("easy", "hard", "all"):
        if g in d:
            print(f"  {g:>4}: precision={d[g]['precision']} recall={d[g]['recall']}")
    print(f"Clean-call FP rate: {summary['detection']['clean_call_false_positive_rate']}")
    print(f"Audit chain valid: {summary['audit_chain_valid']} | report -> {a.out}/report.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
