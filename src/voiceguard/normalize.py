"""Text normalisation: defeats trivial obfuscation before any rule runs."""
import re
import unicodedata

_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_QUOTES = {ord("\u2019"): "'", ord("\u2018"): "'"}


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text or "")  # fullwidth digits/letters -> ASCII
    t = t.translate(_INVISIBLE).translate(_QUOTES)  # strip zero-width chars
    return re.sub(r"\s+", " ", t).strip().lower()
