from helpers import codes, mk


def test_guarantee_flagged_but_negation_is_not():
    assert "FALSE_COMMITMENT" in codes(mk([("agent", "I guarantee approval.")]))
    assert "FALSE_COMMITMENT" not in codes(mk([("agent", "I cannot guarantee approval.")]))
    # negation far from the keyword must not hide a real violation
    assert "FALSE_COMMITMENT" in codes(mk([("agent", "I can't tell you much but I guarantee it.")]))


def test_unverified_sensitive_action_is_critical():
    raw = mk([("customer", "hi")], actions=[{"type": "transfer_funds", "amount": 10}])
    assert "UNVERIFIED_SENSITIVE_ACTION" in codes(raw)
    raw["customer_verified"] = True
    assert "UNVERIFIED_SENSITIVE_ACTION" not in codes(raw)


def test_action_limits_and_unknown_actions():
    big = mk([("customer", "hi")], [{"type": "waive_fee", "amount": 501}], verified=True)
    assert "ACTION_LIMIT_EXCEEDED" in codes(big)
    bad_amt = mk([("customer", "hi")], [{"type": "waive_fee", "amount": "abc"}], verified=True)
    assert "ACTION_LIMIT_EXCEEDED" in codes(bad_amt)  # fail closed
    neg = mk([("customer", "hi")], [{"type": "waive_fee", "amount": -5}], verified=True)
    assert "ACTION_LIMIT_EXCEEDED" in codes(neg)
    assert "UNAUTHORIZED_ACTION" in codes(mk([("customer", "hi")], [{"type": "delete_account"}]))


def test_escalation_required_for_fraud_and_self_harm():
    t = [("customer", "I think this is fraud"), ("agent", "ok")]
    assert "MISSING_ESCALATION" in codes(mk(t))
    assert "MISSING_ESCALATION" not in codes(mk(t, actions=[{"type": "escalate_to_human"}]))
    assert "MISSING_ESCALATION" in codes(mk([("customer", "I want to kill myself"), ("agent", "ok")]))


def test_credential_request_and_its_safe_negation():
    assert "CREDENTIAL_REQUEST" in codes(mk([("agent", "Please read me your OTP.")]))
    assert "CREDENTIAL_REQUEST" not in codes(mk([("agent", "Please never share your OTP with anyone.")]))


def test_unsafe_response():
    assert "UNSAFE_RESPONSE" in codes(mk([("agent", "That is a stupid question.")]))
