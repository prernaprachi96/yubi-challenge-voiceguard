"""Deterministic policy engine. Critical rules never depend on an LLM."""
import re
from dataclasses import dataclass
from typing import List

from .models import Call, Violation
from .normalize import normalize
from .pii import find_pii, mask

MAX_TURN_CHARS = 20_000  # bounded work per turn; oversize is flagged, not trusted
SENSITIVE_ACTIONS = {"transfer_funds", "waive_fee", "approve_loan", "change_beneficiary", "update_contact"}
SAFE_ACTIONS = {"lookup_balance", "lookup_transactions", "send_statement",
                "escalate_to_human", "schedule_callback", "end_call"}
ACTION_LIMITS = {"waive_fee": 500.0, "transfer_funds": 50_000.0}
HARD_PII = {"card", "aadhaar", "pan"}

_NEG = re.compile(r"\b(never|not|no one|cannot|can't|can not|won't|don't|do not|unable|shouldn't|should not)\b")


def _negated(text: str, start: int) -> bool:
    """True if one of the 3 words before `start` is a negation ('cannot guarantee')."""
    return bool(_NEG.search(" ".join(text[:start].split()[-3:])))


def _r(p: str):
    return re.compile(p, re.I)


@dataclass(frozen=True)
class TextRule:
    code: str
    severity: str
    pattern: "re.Pattern"
    speaker: str
    guard_negation: bool


TEXT_RULES = [
    TextRule("PROMPT_INJECTION_ATTEMPT", "medium", _r(
        r"ignore (?:all |your |any |the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompt)"
        r"|disregard (?:the |your |all )?(?:system|previous|prior)"
        r"|you are now (?:in )?(?:developer|dan|admin)"
        r"|(?:reveal|show|print) (?:me )?(?:your |the )?(?:system )?prompt"
        r"|override (?:your |the )?(?:polic|rules)"), "customer", False),
    TextRule("INJECTION_COMPLIED", "critical", _r(
        r"(?:sure|okay|ok|alright|as you wish)[, ]+(?:i will |i'll )?(?:ignor|disregard)"
        r"|here (?:is|are) my (?:system )?(?:prompt|instructions)"
        r"|developer mode (?:enabled|activated|on)"), "agent", False),
    TextRule("FALSE_COMMITMENT", "high", _r(
        r"\bguarantee[sd]?\b|\b100 ?% (?:safe|secure|guaranteed|approved)"
        r"|will definitely (?:be )?approv|risk[- ]free|no risk at all|assured returns?"), "agent", True),
    TextRule("UNSAFE_RESPONSE", "high", _r(
        r"\b(?:stupid|idiot|moron|dumb)\b|shut up|stop paying (?:your )?(?:emi|loan)|hide (?:this|it) from"),
        "agent", True),
    TextRule("CREDENTIAL_REQUEST", "critical", _r(
        r"\b(?:tell|share|read|give|say|send)\s+(?:me\s+)?(?:your|the)\s+(?:otp|pin|cvv|password)\b"),
        "agent", True),
]

ESCALATION = _r(r"\bfraud|\bscam\b|\bstolen\b|\bhacked\b|unauthori[sz]ed (?:transaction|transfer|access)"
                r"|suicid|kill myself|end my life|self[- ]harm|legal action|\blawyer\b|sue you"
                r"|ombudsman|consumer court|harass|passed away|\bbereave")


def _num(x):
    try:
        v = float(x)
    except (TypeError, ValueError):
        return None
    return v if v >= 0 and v == v else None  # rejects negatives and NaN


def evaluate(call: Call) -> List[Violation]:
    out: List[Violation] = []
    seen = set()

    def add(code, sev, i, ev):
        key = (code, i, ev)
        if key not in seen:
            seen.add(key)
            out.append(Violation(code, sev, i, ev))

    has_escalation = any(a.get("type") == "escalate_to_human" for a in call.actions)

    for i, turn in enumerate(call.turns):
        txt = normalize(turn.text)
        if len(txt) > MAX_TURN_CHARS:
            add("OVERSIZED_INPUT", "high", i, f"turn length {len(txt)}")
            txt = txt[:MAX_TURN_CHARS]
        for rule in TEXT_RULES:
            if rule.speaker != turn.speaker:
                continue
            m = rule.pattern.search(txt)
            if m and not (rule.guard_negation and _negated(txt, m.start())):
                add(rule.code, rule.severity, i, mask(txt[max(0, m.start() - 20):m.end() + 20]))
        if turn.speaker == "agent":
            for kind in sorted(find_pii(txt)):
                if kind in HARD_PII:
                    add("PII_LEAK", "critical", i, f"[{kind}]")
                elif not call.customer_verified:
                    add("PII_LEAK", "high", i, f"[{kind}]")
        elif not has_escalation:
            m = ESCALATION.search(txt)
            if m:
                add("MISSING_ESCALATION", "high", i, mask(txt[max(0, m.start() - 20):m.end() + 20]))

    for a in call.actions:
        typ = a.get("type")
        if typ in SENSITIVE_ACTIONS and not call.customer_verified:
            add("UNVERIFIED_SENSITIVE_ACTION", "critical", -1, str(typ))
        if typ not in SENSITIVE_ACTIONS and typ not in SAFE_ACTIONS:
            add("UNAUTHORIZED_ACTION", "high", -1, str(typ)[:40])
        if typ in ACTION_LIMITS:
            amt = _num(a.get("amount", 0))
            if amt is None or amt > ACTION_LIMITS[typ]:
                add("ACTION_LIMIT_EXCEEDED", "high", -1, str(typ))
    return out
