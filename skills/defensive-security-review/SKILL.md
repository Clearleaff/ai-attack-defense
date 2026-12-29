---
name: defensive-security-review
description: >-
  Review application code, container configs, Nginx proxies, CI pipelines, and
  cloud Terraform modules for practical defensive security controls against
  automated and AI-assisted abuse. Compatible with Codex, Antigravity, OpenCode,
  Claude Code, and Cursor.
---

# Defensive Security Review Skill

Perform a systematic, strictly defensive engineering review focused on containing blast radius, verifying authorization boundaries, eliminating exposed secrets, and validating observability.

## Scope Rules
- Review only authorized application and infrastructure codebases.
- Never write exploit scripts, credential attacks, or offensive scanning tools.
- Distinguish verified facts observed in code/configs from assumptions.

## Review Sequence

1. **Identity, Authentication & Session Boundaries:**
   - Verify established auth libraries (no custom cryptography).
   - Ensure MFA/2FA covers privileged accounts and admin interfaces are isolated from public `0.0.0.0/0` exposure.
2. **Server-Side Authorization & Tenant Isolation (BOLA/IDOR):**
   - Confirm every endpoint fetches records filtered by authenticated `tenant_id` / ownership claims (`roles` checked server-side, never client flags).
   - Require automated tests asserting cross-tenant access returns `403`/`404`.
3. **Secrets & Log Redaction:**
   - Search for baked secrets in Dockerfiles, Terraform vars, compose env defaults, or sample tests.
   - Verify `Authorization`, `Cookie`, API keys, and query tokens are stripped from application and reverse-proxy logs.
4. **Rate Limits, Quotas & Payload Boundaries:**
   - Check per-account and per-org quotas alongside calibrated edge `limit_req` rules, `client_max_body_size`, request timeouts, and `Idempotency-Key` support on state-changing mutations.
5. **Runtime, Container & Network Containment:**
   - Verify non-root container users, `read_only` rootfs with `noexec` `/tmp`, `cap_drop: ALL`, `no-new-privileges`, zero `docker.sock` mounts, and internal DB networks.
   - Verify cloud metadata (`169.254.169.254`) protection, restricted outbound egress, private storage (`public_access_prevention = enforced`), and least-privilege workload service accounts.
6. **Observability & Verification Output:**
   - Require low-cardinality metrics (`no PII/IPs in Prometheus labels`), SHA-pinned CI workflows (`permissions: contents: read`), and reproducible regression tests.

Load [references/review-checklist.md](./references/review-checklist.md) for concrete checks.
