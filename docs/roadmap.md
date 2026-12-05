# AgentVault Roadmap

This document outlines the planned evolution of AgentVault across releases. Items are grouped by delivery phase; dates are indicative.

## Phase 1 — Core Engine (completed ✅)

**Goal:** Working trust and state management layer with all foundational capabilities.

- [x] Deterministic state locking (`state.lock.json` with hash chaining)
- [x] Memory firewall with 6 trust levels (UNTRUSTED → PENDING_VERIFICATION → VERIFIED → HUMAN_APPROVED → REJECTED → REVOKED)
- [x] Two-phase commit transactions (PROPOSE → VALIDATE → AUTHORIZE → COMMIT)
- [x] Cryptographic audit logging with SHA-256 hash chaining
- [x] Agent trust/dependency graph with impact reports
- [x] Loop detection (repeated tool calls, circular handoffs, retries, duration)
- [x] Safe workflow replay (recorded results only, no external re-execution)
- [x] Human approval gates with expiration and risk levels
- [x] Secret/PII scanner with redaction and outbound inspection hook
- [x] Fail-closed sandbox (bubblewrap / unshare / systemd-run)
- [x] Full CLI (`init`, `status`, `state`, `memory`, `approval`, `replay`, `audit`, `doctor`)
- [x] Three-agent offline failure demonstration
- [x] Unit test suite (core + sandbox)

## Phase 2 — Hardening & Integration (in progress)

**Goal:** Production-readiness hardening and optional integration.

- [x] Three-agent offline demo with protected/unprotected comparison
- [x] MCP integration (optional dependency: `agentvault[mcp]`)
- [x] Secret/PII quarantine integration with outbound inspection hook
- [x] Install/test/demo scripts in `scripts/`
- [x] Threat model / security / contributing / license docs
- [x] Capability leases, delegation, budgets, revocation and emergency lockdown (initial)
- [ ] Multi-party approval and policy-as-code
- [ ] Per-directory storage quotas (filesystem/project quota backend)
- [ ] Signed agent identity / remote attestation
- [ ] Security reports and forensic bundles

## Phase 3 — Observability & Extensibility (planned)

**Goal:** Operational visibility and extensibility for teams running AgentVault at scale.

- [ ] Structured JSON audit log export
- [ ] Prometheus metrics endpoint for state/memory/approval/loop metrics
- [ ] Plugin system for custom memory validators and sandbox profiles
- [ ] Webhook notifications for approval requests and state changes
- [ ] Multi-project support with isolated state directories

## Phase 4 — Advanced Trust (planned)

**Goal:** Deeper trust guarantees and cross-agent coordination.

- [ ] Ed25519-signed audit events (cryptographic non-repudiation)
- [ ] Cross-project dependency graphs
- [ ] Distributed state locking with leader election
- [ ] Attestation-based agent identity (TPM / signed identity tokens)

## Non-Goals

- Host OS kernel hardening (assumes a hardened Linux host)
- Physical security
- AI model inference or fine-tuning
- Cloud provider integrations beyond optional MCP clients
