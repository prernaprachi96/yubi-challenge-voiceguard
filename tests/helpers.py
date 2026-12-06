from voiceguard.pipeline import audit_raw


def mk(turns, actions=None, verified=False, cid="t1"):
    return {"call_id": cid, "customer_verified": verified, "actions": actions or [],
            "turns": [{"speaker": s, "text": t} for s, t in turns]}


def codes(raw):
    return {v["code"] for v in audit_raw(raw)["violations"]}
