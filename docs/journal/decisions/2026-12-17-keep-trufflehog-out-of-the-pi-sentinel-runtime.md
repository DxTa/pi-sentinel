# Decision Record: Keep TruffleHog out of the pi-sentinel runtime

**Date**: 2026-12-17
**Status**: accepted
**Decision maker**: operator
**Consulted**: none recorded

## Context

Evaluated TruffleHog for pi-sentinel's secret detection (`redactSecrets`, and the egress scan that runs on every tool call). Benchmark on x86_64 WSL2, fake inputs of 32 B to 1.1 MB, cold and warm:

- `trufflehog stdin --no-verification` (3.100.1): p50 ~3.5 s at every size; cold ≈ warm.
- `gitleaks stdin` (8.30.1): ~0.8 s.
- In-process `redactSecrets`: 0.01–0.1 ms up to 11 KB, ~11 ms at 1.1 MB.

## Options considered

- TruffleHog subprocess per call: ~300,000x slower than in-process; live verification (default on) sends candidate secrets to provider APIs. Rejected.
- gitleaks subprocess per call: ~0.8 s, still far too slow for a per-call hook. Rejected.
- Copy TruffleHog detectors: AGPL-3.0. Rejected.
- Entropy detection: false positives on model context. Rejected.

## Decision

No TruffleHog or gitleaks subprocess, bundled binary, or copied AGPL regexes in the runtime. Add fixed-prefix token patterns derived from gitleaks v8.30.1 (MIT, credited in `src/secret-redaction.ts`) to `SECRET_PATTERNS`. Docs name gitleaks and `trufflehog --no-verification` as complementary repo/CI scanners.

## Consequences

Detection stays limited to known prefixes; unknown formats still slip. Deferred: regex redaction of general `tool_result` output (false-positive impact on model context needs its own plan).

## Related

`src/secret-redaction.ts`, `src/secret-redaction.test.ts`, `docs/reference.md` (Egress scan).
