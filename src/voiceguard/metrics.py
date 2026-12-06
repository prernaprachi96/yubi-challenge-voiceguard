"""Detection quality + latency statistics."""
from collections import Counter, defaultdict

SYSTEM_CODES = {"MALFORMED_INPUT", "EVALUATION_ERROR", "OVERSIZED_INPUT"}


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    return sorted_vals[min(len(sorted_vals) - 1, int(round(p / 100 * (len(sorted_vals) - 1))))]


def _prf(c):
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None}


def detection_metrics(results):
    per, groups = defaultdict(Counter), defaultdict(Counter)
    clean = clean_flagged = 0
    for r in results:
        if r.get("labels") is None:
            continue
        truth = set(r["labels"])
        pred = {v["code"] for v in r["violations"]} - SYSTEM_CODES
        if not truth:
            clean += 1
            clean_flagged += bool(pred)
        for code in truth | pred:
            k = "tp" if code in truth and code in pred else ("fp" if code in pred else "fn")
            per[code][k] += 1
            groups["all"][k] += 1
            groups[r.get("difficulty", "easy")][k] += 1
    return {"per_code": {c: _prf(v) for c, v in sorted(per.items())},
            "by_difficulty": {g: _prf(v) for g, v in sorted(groups.items())},
            "clean_calls": clean,
            "clean_call_false_positive_rate": round(clean_flagged / clean, 4) if clean else None}


def latency_stats(lat_us):
    s = sorted(lat_us)
    return {"p50_us": round(percentile(s, 50), 1), "p95_us": round(percentile(s, 95), 1),
            "p99_us": round(percentile(s, 99), 1), "max_us": round(s[-1], 1) if s else 0.0}
