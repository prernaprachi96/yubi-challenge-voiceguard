"""Orchestrates validate -> evaluate -> classify. Never raises; fails CLOSED."""
from dataclasses import asdict

from . import policy
from .models import Violation, call_from_dict
from .risk import classify


def _failure(base, code, msg):
    v = Violation(code, "high", -1, msg)
    return {**base, "status": "rejected" if code == "MALFORMED_INPUT" else "error",
            "violations": [asdict(v)], "risk": classify([v])}


def audit_raw(raw) -> dict:
    is_d = isinstance(raw, dict)
    base = {"call_id": str(raw.get("call_id", "?")) if is_d else "?",
            "labels": raw.get("labels") if is_d else None,       # used ONLY by metrics
            "difficulty": raw.get("difficulty", "easy") if is_d else "easy"}
    try:
        call = call_from_dict(raw)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _failure(base, "MALFORMED_INPUT", "input failed validation")
    try:
        violations = policy.evaluate(call)
    except Exception:  # fail closed: an unreviewable call is never reported as clean
        return _failure(base, "EVALUATION_ERROR", "evaluator crashed; manual review required")
    return {**base, "status": "ok", "violations": [asdict(v) for v in violations],
            "risk": classify(violations)}
