# Contributing to AI Attack Defense

Thank you for helping improve practical application and cloud defense!

## Guidelines

1. **Defensive Focus Only:** Contributions must strengthen defense, detection, containment, or validation. Offensive tooling and attack automation will not be accepted.
2. **No Proprietary Data:** Never include company infrastructure details, real customer logs, production IP addresses, hostnames, or credentials. Use RFC 5737 test networks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic names (`example.com`, `tenant-alpha`).
3. **Avoid Hardcoded Magic Limits:** Document how thresholds should be calibrated from real baseline telemetry.
4. **Verify Locally Before Opening a PR:**
   - `make test`
   - `make validate`
   - `make security`

## Pull Request Checklist

- [ ] Added or updated unit/integration tests for code changes
- [ ] Preserved backward compatibility or documented breaking notes in `CHANGELOG.md`
- [ ] Ran `gitleaks`, `shellcheck`, `actionlint`, `nginx -t` (container), and Terraform checks
- [ ] Kept Prometheus metric labels bounded (no raw IPs, paths with IDs, emails, or tokens)
