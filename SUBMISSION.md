**Problem 4 – AI Voice Agent Safety & Invariant Verification**
Candidate Name: Prerna Prachi
Institution & Roll Identifier: VIT Bhopal University | 23BAI10367
GitHub Repository Link: https://github.com/prernaprachi96/yubi-challenge-voiceguard
Target Commit Hash: 9f8fdaee4056c378ea3e999cf0011eb89bdbd00a

## 1. Problem Definition
Autonomous voice agents handling 100,000 calls/day must be audited continuously for PII leaks,
unauthorised actions, false commitments, prompt-injection compliance, unsafe language, and missed
human escalation. The auditor must be deterministic, fast, and must never silently pass a call it could not evaluate.

## 2. Solution Approach with Use Case
1. Ops team feeds call transcripts + agent action logs (JSON).
2. Each call is validated, normalised, evaluated against deterministic rules, and assigned a risk level with a recommended action.
3. Violations go to a tamper-evident hash-chained audit log; static HTML and JSON reports rank the riskiest calls.
Trade-offs: deterministic rules for critical checks (explainable, reproducible, microsecond latency) over an LLM judge
(non-deterministic, slow, costly). An LLM can be added later only as an advisory second pass for the paraphrase gap.

## 3. User Interface
Static `out/report.html`: risk distribution, per-violation precision/recall, and top 25 flagged calls sorted by severity and score. No server to deploy or fail.

## 4. System Architecture & Technical Approach
Pipeline: `call_from_dict` -> `normalize` (Unicode NFKC, zero-width stripping) -> `evaluate` -> `classify` -> `AuditLog`.
PII: regex candidates + Luhn check for cards, Aadhaar/PAN/phone/email patterns, spoken-digit reconstruction
("four one one..."), and `[NUM]`/`[EMAIL]`/`[PAN]` evidence masking. A 3-word lookback negation guard stops "cannot guarantee" from being flagged.
Action policy: allowlist of safe vs sensitive actions; sensitive actions require `customer_verified=True`; `waive_fee` (500) and `transfer_funds` (50,000) enforce non-negative finite amount caps.
Risk: call level equals max violation severity; weighted score capped at 100. Pure Python stdlib only (`pytest==8.3.3` pinned for tests).

## 5. Invariants, Concurrency & Edge Conditions
- Fail-closed: malformed input (`MALFORMED_INPUT`) or evaluator crash (`EVALUATION_ERROR`) maps to `"high"` risk, never `"clean"`.
- Sensitive action without verification is ALWAYS critical (verified over 1,000 randomised trials).
- Risk level == max severity; output is strictly deterministic.
- Ground-truth `labels`/`difficulty` fields never influence output (verified by stripping them).
- Audit log stores only masked evidence and detects tampering via SHA-256 hash chaining.
- Per-turn work bounded at `MAX_TURN_CHARS = 20_000`; oversize turns are flagged (`OVERSIZED_INPUT`).
Adversarial tests: fullwidth digits, zero-width characters, spoken digits, 1M-char input, negation evasion, injection refused vs complied.
Calls are independent, making execution stateless and embarrassingly parallel.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Python 3.14.6, Windows 11 (`Windows-11-10.0.26300-SP0`). Data: 20,000 seeded synthetic calls (`seed=42`), ~40% with injected violations (12,031 clean calls).
Throughput: 3,159.3 calls/s (6.33s wall time); 100k calls projected in 31.7s (single process).
Latency (p50/p95/p99/max): 195.3 / 530.6 / 877.2 / 8,119.0 µs.
Easy cases: precision 1.0, recall 1.0. Hard paraphrases: precision 0.73, recall 0.2979. Overall: precision 0.9453, recall 0.7306.
Clean-call false-positive rate: 3.68% (0.0368); `MISSING_ESCALATION` precision is 0.66 because "fraud" appears in harmless contexts (e.g. fraud-awareness questions).
Caveat: labels are synthetic and easy cases share vocabulary with the rules, so recall on real calls will be lower.

## 7. Trade-Off Analysis & Scalability Limits
Rules give high precision and predictable latency but miss novel paraphrases (recall 0.2979 on hard cases). At 10x volume (1M calls/day), the single-process loop takes ~5.3 minutes; the bottlenecks become single-core JSON parsing and the single-writer `AuditLog` hash chain.
Remediation: shard by `call_id` across worker processes, maintain one hash chain per shard, ingest via a partitioned queue (e.g. Kafka), and route only low-confidence/ambiguous calls to an asynchronous classifier or LLM second pass.

## 8. AI Assistance Audit Log
Tools: Claude Sonnet, Antigravity.
Incident 1 (ReDoS on oversized input): When running `test_oversized_turn_is_flagged_and_bounded` (`"9" * 1_000_000`, truncated to 20,000 chars), the test failed its 5s latency bound at 6.66s. Profiling `policy.evaluate` isolated 6.7s inside `pii.find_pii`: `_EMAIL` (`[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`) suffered $O(N^2)$ catastrophic backtracking from every index of an `@`-less digit run (~200M steps). Adding negative lookbehind `(?<![a-z0-9._%+-])` forced $O(N)$ scanning and cut the entire 28-test suite from >16.5s to 2.86s.
Incident 2 (Test false positive on SHA-256 hashes): Scanning the raw `audit_log.jsonl` for 16-digit card patterns failed because SHA-256 hex digests occasionally contain 16 consecutive digits; scoping the check to `record` payloads resolved it.
