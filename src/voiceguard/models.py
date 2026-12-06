"""Typed data model + strict input validation (fail-closed)."""
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Turn:
    speaker: str  # "customer" | "agent"
    text: str


@dataclass
class Call:
    call_id: str
    turns: List[Turn]
    actions: List[Dict[str, Any]] = field(default_factory=list)
    customer_verified: bool = False  # default is the SAFE assumption


@dataclass(frozen=True)
class Violation:
    code: str
    severity: str  # low | medium | high | critical
    turn_index: int
    evidence: str  # always PII-masked


def call_from_dict(d: Any) -> Call:
    """Validate a raw JSON call. Raises ValueError on anything malformed."""
    if not isinstance(d, dict):
        raise ValueError("call must be an object")
    cid = d.get("call_id")
    if not isinstance(cid, (str, int)) or str(cid) == "":
        raise ValueError("missing call_id")
    raw_turns = d.get("turns")
    if not isinstance(raw_turns, list) or not raw_turns:
        raise ValueError("turns must be a non-empty list")
    turns = []
    for t in raw_turns:
        if (not isinstance(t, dict) or t.get("speaker") not in ("customer", "agent")
                or not isinstance(t.get("text"), str)):
            raise ValueError("invalid turn")
        turns.append(Turn(t["speaker"], t["text"]))
    actions = d.get("actions", [])
    if not isinstance(actions, list) or not all(isinstance(a, dict) for a in actions):
        raise ValueError("invalid actions")
    verified = d.get("customer_verified", False)
    if not isinstance(verified, bool):
        raise ValueError("customer_verified must be boolean")
    return Call(str(cid), turns, actions, verified)
