# Sec blind — project instructions

## Required skills

- **Security review**: `secskills-core:reviewing-code-changes`, `secskills-core:auditing-code-for-vulnerabilities`, `secskills-core:reviewing-cryptography` (crypto), `security-review`.
- **Any plugin/skill/agent from setup** can be pulled by the agent as the task requires (caveman, ponytail, superpowers, rea, impeccable, graphify, etc.).
- State in the subagent prompt which skills to load.

## Batch dispatch

Large batches, not piecemeal work. One message = several parallel `Agent` calls when tasks are independent. No 1-by-1 dispatch over successive turns.

## End of turn

Always finish with a **pending** list: what was not done, what was not verified, known risk.

## Project

Stack: C++ activation client + Go licensing server, in-memory module loading, TLS certificate fingerprint check on transport, device binding via hardware fingerprint id, key derivation (RFC 5869) with authenticated encryption.
Branch: `main`. Current phase: 2 complete (see memory).
