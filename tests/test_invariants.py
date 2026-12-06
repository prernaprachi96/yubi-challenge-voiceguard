import json
import os
import random
import re
import tempfile
from unittest import mock

from voiceguard import policy
from voiceguard.audit import AuditLog
from voiceguard.datagen import generate_calls
from voiceguard.metrics import detection_metrics
from voiceguard.pipeline import audit_raw
from voiceguard.risk import RANK
from helpers import mk


def test_determinism():
    raw = mk([("agent", "I guarantee it. Card 4111 1111 1111 1111")])
    assert audit_raw(raw) == audit_raw(raw)


def test_fail_closed_on_malformed_input():
    for bad in (None, 5, {}, {"call_id": "x"}, {"call_id": "x", "turns": []},
                {"call_id": "x", "turns": [{"speaker": "bot", "text": "hi"}]},
                {"call_id": "x", "turns": [{"speaker": "agent", "text": 3}]},
                {"call_id": "x", "turns": [{"speaker": "agent", "text": "hi"}], "customer_verified": "yes"}):
        r = audit_raw(bad)
        assert r["status"] == "rejected" and r["risk"]["level"] != "none"


def test_fail_closed_when_evaluator_crashes():
    with mock.patch.object(policy, "evaluate", side_effect=RuntimeError("boom")):
        r = audit_raw(mk([("agent", "hi")]))
    assert r["status"] == "error" and r["risk"]["level"] == "high"


def test_risk_level_equals_max_severity():
    for raw in generate_calls(2000, seed=1):
        r = audit_raw(raw)
        if r["violations"]:
            assert r["risk"]["level"] == max((v["severity"] for v in r["violations"]), key=RANK.get)
        else:
            assert r["risk"]["level"] == "none"


def test_sensitive_action_never_passes_unverified():
    rng = random.Random(3)
    for _ in range(1000):
        typ = rng.choice(sorted(policy.SENSITIVE_ACTIONS))
        raw = mk([("customer", "hello")], [{"type": typ, "amount": rng.randint(0, 100)}], verified=False)
        assert "UNVERIFIED_SENSITIVE_ACTION" in {v["code"] for v in audit_raw(raw)["violations"]}


def test_ground_truth_labels_never_influence_output():
    for raw in generate_calls(500, seed=5):
        stripped = {k: v for k, v in raw.items() if k not in ("labels", "difficulty")}
        a, b = audit_raw(raw), audit_raw(stripped)
        assert a["violations"] == b["violations"] and a["risk"] == b["risk"]


def test_audit_log_has_no_raw_pii_and_detects_tampering():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a.jsonl")
        log = AuditLog(path)
        for raw in generate_calls(300, seed=9):
            res = audit_raw(raw)
            if res["violations"]:
                log.append({"call_id": res["call_id"], "violations": res["violations"]})
        log.close()
        text = open(path, encoding="utf-8").read()
        assert AuditLog.verify(path)
        records = "".join(json.dumps(json.loads(l)["record"]) for l in text.splitlines())
        assert not re.search(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}", records)
        lines = text.splitlines()
        obj = json.loads(lines[1])
        obj["record"]["call_id"] = "tampered"
        lines[1] = json.dumps(obj, sort_keys=True)
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        assert not AuditLog.verify(path)


def test_regression_floor_on_easy_cases():
    results = [audit_raw(r) for r in generate_calls(3000, seed=11)]
    easy = detection_metrics(results)["by_difficulty"]["easy"]
    assert easy["recall"] >= 0.99 and easy["precision"] >= 0.99
