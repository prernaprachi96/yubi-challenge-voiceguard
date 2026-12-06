# VoiceGuard — AI Voice Agent Safety & Invariant Verification (Problem 4)

Audits voice-agent call transcripts + action logs for policy violations at 100k calls/day scale.

## Run (one command)
```
docker build -t voiceguard . && docker run --rm voiceguard
```
Runs the test suite, then audits 20,000 synthetic calls and prints metrics.
Without Docker: `pip install -r requirements.txt && set PYTHONPATH=src && python -m pytest -q && python -m voiceguard`
Reports are written to `out/` (`report.html`, `report.json`, `audit_log.jsonl`).
Audit your own data: `python -m voiceguard --input data/sample_calls.json` (see `data/sample_calls.json` for the format).

## Flow
raw call -> validate (fail closed) -> normalise (NFKC, strip zero-width) -> PII + policy rules
-> risk classification (max severity) -> hash-chained audit log -> metrics/report

## Layout
`src/voiceguard/` core | `tests/` unit, edge-case, adversarial, invariant tests | `data/` sample calls
