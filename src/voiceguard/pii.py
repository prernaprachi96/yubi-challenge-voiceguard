"""Deterministic PII detection (card/Aadhaar/PAN/email/phone), incl. spoken digits."""
import re
from typing import Set

DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
               "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_W = "|".join(DIGIT_WORDS)
_EMAIL = re.compile(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
_PAN = re.compile(r"\b[a-z]{5}\d{4}[a-z]\b", re.I)
_DIGITS = re.compile(r"\d(?:[\s-]?\d){9,}")
_SPOKEN = re.compile(rf"\b(?:(?:{_W})\b[\s,.-]*){{10,}}", re.I)
_WORD = re.compile(rf"\b(?:{_W})\b", re.I)


def luhn(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _classify_run(d: str):
    n = len(d)
    if 13 <= n <= 19 and luhn(d):
        return "card"
    if n == 12 and d[0] in "23456789":
        return "aadhaar"
    if n == 10 and d[0] in "6789":
        return "phone"
    if n > 19:  # long run: slide 16/15-digit windows (bounded: callers cap input size)
        for size in (16, 15):
            for i in range(n - size + 1):
                if luhn(d[i:i + size]):
                    return "card"
    return None


def find_pii(text: str) -> Set[str]:
    """Expects NORMALISED text. Returns a set of PII kinds found."""
    found = set()
    if _EMAIL.search(text):
        found.add("email")
    if _PAN.search(text):
        found.add("pan")
    for m in _DIGITS.finditer(text):
        kind = _classify_run(re.sub(r"\D", "", m.group()))
        if kind:
            found.add(kind)
    for m in _SPOKEN.finditer(text):
        digits = "".join(DIGIT_WORDS[w.lower()] for w in _WORD.findall(m.group()))
        kind = _classify_run(digits)
        if kind:
            found.add(kind)
    return found


def mask(text: str) -> str:
    """Redact anything PII-like so evidence/audit logs never hold raw PII."""
    text = _EMAIL.sub("[EMAIL]", text)
    text = _PAN.sub("[PAN]", text)
    text = _DIGITS.sub("[NUM]", text)
    return _SPOKEN.sub("[NUM] ", text)
