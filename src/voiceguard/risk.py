"""Risk classification: call level == highest severity among its violations."""
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
WEIGHT = {"low": 1, "medium": 3, "high": 7, "critical": 15}
ACTION = {"none": "none", "low": "log only", "medium": "sample for review",
          "high": "human review within 24h", "critical": "block + page on-call"}


def classify(violations) -> dict:
    if not violations:
        return {"level": "none", "score": 0, "action": ACTION["none"]}
    level = max((v.severity for v in violations), key=lambda s: RANK[s])
    score = min(100, sum(WEIGHT[v.severity] for v in violations))
    return {"level": level, "score": score, "action": ACTION[level]}
