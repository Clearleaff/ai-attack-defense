# Practical Adoption Guide

Do not apply every strict control simultaneously in production without baselining real user traffic. Roll out controls incrementally in four reversible stages.

## Stage 1 — Establish Baseline Telemetry (Zero Blocking Risk)
1. Deploy structured redacted logging and low-cardinality Prometheus metrics (`monitoring/`).
2. Run `tools/log-analyzer/analyze_logs.py` across 7 days of historical access logs to measure:
   - Peak and `p95`/`p99` requests per second per endpoint category (`/auth/*`, `/api/*`, `/upload/*`).
   - Legitimate multipart payload sizes before choosing `client_max_body_size`.
   - True corporate/VPN NAT concurrency behind shared source IPs.

## Stage 2 — Enable Dry-Run Edge Limits & Security Headers
1. Enable Nginx `limit_req_dry_run on;` (`templates/nginx/sites-enabled/auth-endpoints.conf`) for 48–72 hours.
2. Monitor Nginx `delaying request, dry run` entries to calibrate `rate=` and `burst=` cleanly before enforcing HTTP `429`.
3. Validate every Nginx config update in an isolated test with `nginx -t` before reloading.

## Stage 3 — Harden Application Boundaries & Containers
1. Enforce tenant-scoped object authorization (`templates/fastapi/` or `spring-boot/`) and add regression tests verifying cross-tenant denial (`403`).
2. Move containers to non-root `UID 10001` (`templates/docker/`), add `tmpfs` mounts for framework temp directories (`/tmp`, app cache), drop `ALL` Linux capabilities, and verify healthchecks and shutdown signals cleanly in staging.

## Stage 4 — Lock Down Cloud Identities & CI/CD
1. Reuse verified zero-trust cloud modules from [Clearleaff/terraform-skills](https://github.com/Clearleaff/terraform-skills) alongside `templates/cloud/`.
2. Enable `gitleaks`, `trivy`, `shellcheck`, `actionlint`, and unit/integration security tests in `.github/workflows/ci-security.yml`.
