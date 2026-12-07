# Fiifi Engineering Pipeline — sandbox (proof of concept)

**Isolated branch family `sandbox/*`** with no shared history with Fiifi's `main`. Synthetic code only: no production code, credentials, customer, medical, legal or financial data, and no deployment access. Its CI asks for read-only repository access and uses no secrets.
Approved by the Director on 7 Dec 2026 (D-AUD-13 §11). It moves to the separate private repository `fiifi-engineering-sandbox` once that repository exists.

Contents:
- `wallet/` — a synthetic wallet with provider-confirmed top-ups (the feature Claude implements in the PoC).
- `release/verify.py` — an isolated release verifier with the same checks as the planned server gate: Director-style signature, exact SHA, artefact hash, review evidence, staging evidence, migration manifest, backup readiness, expiry, no replay.
- `poc/SEALED.sha256` — the SHA-256 of a description of the controlled defect, committed **before** the feature, so the result cannot be arranged after the fact. The text is revealed after Codex's review.
