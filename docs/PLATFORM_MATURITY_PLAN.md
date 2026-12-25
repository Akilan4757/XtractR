# XtractR Platform Maturity Plan

## Product boundary

XtractR remains an Android-first forensic extraction and evidence-handoff product. The canonical pipeline remains:

`acquire/link evidence → immutable baseline → deterministic parsers → provenance-bearing artifacts → timeline/correlation → analyst-reviewed findings → signed export → independent verification`

Platform capabilities are added around this pipeline. They must not replace it, silently mutate evidence, or turn AI output into evidence. The active implementation remains `core/`; no second case database or parallel signing authority is introduced.

## Target architecture

- **Evidence core (`core/`)**: source identity, hash inventory, read-only VFS, custody ledger, artifact schema, Ed25519/Merkle sealing, and verifier. Stable contracts; changes require compatibility and tamper-negative tests.
- **Investigation services (`core/investigation/`, planned)**: case-scoped orchestration, task graph, resumable job state, correlation, and human approval. Services call existing core APIs and record every action in custody/audit records.
- **Tool adapters (`plugins/`, existing)**: parsers and optional external DFIR tools. Adapters receive read-only evidence references and return normalized artifacts with source hashes, tool versions, and execution provenance.
- **Analyst interface (`gui/`, CLI, MCP)**: thin clients of the same services. They must not define separate meanings of “verified.”
- **Independent verification (`core/verification.py` + CLI)**: portable verification with explicit trust configuration. GUI and recipient workflows call the same verification functions.

## Delivery gates (ordered)

### Gate 0 — trustworthy baseline

- Fix RFC 3161 invocation and nonce/request-imprint validation; produce OpenSSL-generated fixtures for valid, tampered, replayed, untrusted, expired, wrong-policy and malformed cases.
- One verification service for case directory and ZIP bundle; CLI and GUI surface the same result codes and reasons.
- Run the complete suite on Windows and Linux in CI. Publish OpenSSL/Python versions and test results; no “verified” status when a configured check is unavailable.
- Require an explicit CA bundle and CRL for authenticated TSA status; enforce certificate time validity, timestamping EKU, request nonce/imprint, configured policy, SHA-256 and a signature-algorithm allowlist.
- Preserve a minimal Android gold set with source hashes, expected artifact records and explicit unsupported cases.

**Gate:** all integrity-positive fixtures pass and all negative fixtures fail; no regression in Ed25519, Merkle, ledger or evidence-byte tests.

### Gate 1 — operational reliability

- Durable task state and restart recovery; per-case serialization/locking; idempotent job IDs; bounded retries for safe operations only.
- Structured logs with case ID, job ID, plugin ID/version/hash, status and failure code; redact secrets and evidence contents.
- Reproducible dependency/tool manifests and tested CLI/GUI container targets.
- Track parser crashes, timeouts, partial results and unsupported artifacts in reports rather than hiding them.

### Gate 2 — safe extensibility

- Treat parser output as untrusted. Start with OS-specific worker launchers: Linux namespaces/seccomp/read-only mounts/no network; Windows restricted token + Job Object + controlled evidence/output handles. If a platform cannot provide the declared isolation, refuse hostile-input mode rather than claiming a sandbox.
- Versioned plugin contract, capability declarations, fixture packs and compatibility tests. Keep platform-specific coverage optional; Android remains the reference vertical.
- Validate external tool versions and preserve command/configuration provenance.

### Gate 3 — investigation workflow (agentic, supervised)

- Add an explicit investigation objective and planner that can select only allow-listed tools and read-only queries.
- Each plan step emits an auditable action record and cites source artifact IDs. Hypotheses are distinct from findings; a finding requires analyst approval and evidence links.
- Add step budgets, timeouts, stop conditions, prompt-injection boundaries and replayable plans. No AI-controlled evidence mutation, signing, export, or destructive operation.
- Evaluate citation support, not merely citation-ID existence. Unsupported statements are downgraded to hypotheses or rejected.

### Gate 4 — measured forensic accuracy

- Publicly document dataset provenance, lawful access, device/OS/app versions, ground truth, labeling method and known limitations.
- Report precision, recall, unsupported-artifact rate, parser error rate and repeat-run determinism by parser/version. Never infer accuracy from plugin count.
- Require regression thresholds before release; keep sensitive datasets out of public CI and use redistributable fixtures there.

## Architecture and migration rules

1. `core/` owns the canonical case schema, identity and verification semantics.
2. Legacy `orchestrator/` modules stay compatibility-only except for explicit adapters. CASE/UCO has a one-way adapter from the canonical core database, covered by an integration test; it does not import legacy DB/ledger/key state. The restored `custody_builder.py`, `lifecycle_builder.py`, and `metrics_builder.py` are zero-byte files in both the supplied original and current trees, so their intended implementations are unavailable and must not be reconstructed by assumption. No production path may create a parallel ledger or key identity.
3. Every new service is tested against the CLI and GUI through the same service interface.
4. Feature claims in README/demo material must link to test evidence or clearly say “experimental.”
5. A maturity gate is complete only when the CI result and fixture report exist; code presence alone is not completion.

## Release scorecard

Track these separately: evidence-integrity negative-test pass rate; invalid-signature acceptance count (target zero); Android dataset precision/recall; deterministic repeat-run rate; verified task recovery rate; parser sandbox escape tests; and CI pass rate per OS/Python/OpenSSL matrix. Do not collapse them into one marketing score.
