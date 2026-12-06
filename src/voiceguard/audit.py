"""Append-only, hash-chained audit log (tamper-evident JSONL)."""
import hashlib
import json
import os

GENESIS = "0" * 64


def _h(prev: str, body: str) -> str:
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._prev = GENESIS
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        self._prev = json.loads(line)["hash"]
        self._f = open(path, "a", encoding="utf-8")

    def append(self, record: dict) -> str:
        body = json.dumps(record, sort_keys=True, separators=(",", ":"))
        h = _h(self._prev, body)
        self._f.write(json.dumps({"prev": self._prev, "hash": h, "record": record},
                                 sort_keys=True) + "\n")
        self._prev = h
        return h

    def close(self):
        self._f.close()

    @staticmethod
    def verify(path: str) -> bool:
        prev = GENESIS
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                obj = json.loads(line)
                body = json.dumps(obj["record"], sort_keys=True, separators=(",", ":"))
                if obj["prev"] != prev or obj["hash"] != _h(prev, body):
                    return False
                prev = obj["hash"]
        return True
