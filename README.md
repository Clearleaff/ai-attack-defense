# AI Attack Defense (`Clearleaff/ai-attack-defense`)

**Open-source defensive security toolkit for protecting web applications, APIs, containers, and cloud infrastructure against automated and AI-assisted cyberattacks.**

Attackers increasingly pair LLMs with automation to compress reconnaissance, script synthesis, endpoint enumeration, and credential abuse. Rather than trying to guess whether a client is an autonomous agent or a script, this toolkit helps developers, DevOps engineers, and platform teams **enforce identity boundaries, contain compromised workloads, rate-limit by principal, redact telemetry, and run local incident triage**.

![Layered defensive security architecture showing Edge Nginx proxy, application authorization, container confinement, cloud IAM perimeter, local detection, and CI security gates](docs/assets/architecture.svg)

---

## Quick Start (Runs Completely Offline in Minutes)

Explore the entire toolkit locally with **no cloud credentials, no paid AI API keys, and no production logs**:

```bash
git clone https://github.com/Clearleaff/ai-attack-defense.git
cd ai-attack-defense
make demo
```

`make demo` launches a hardened FastAPI service alongside Prometheus and Grafana (`http://127.0.0.1:13000/d/clearleaff-api-defense`), executes authorized, unauthenticated (`401`), cross-tenant BOLA (`403`), schema validation (`422`), payload size (`413`), and account quota (`429`) scenarios, and generates a redacted HTML report with the offline log analyzer.

```bash
make help       # List all available tasks
make test       # Run log analyzer, FastAPI (isolated venv), and Spring Boot security tests
make validate   # Run nginx -t, docker compose, Terraform/TFLint/mock tests, ShellCheck, Actionlint
make security   # Run Gitleaks secret detection and Trivy misconfiguration scans
make report     # Run offline security analyzer on synthetic logs
make demo-down  # Tear down demo containers cleanly
```

---

## Toolkit Resource Directory

| Resource | Path | What It Solves |
|---|---|---|
| **Threat Model** | [docs/threat-model/ai-assisted-threats.md](docs/threat-model/ai-assisted-threats.md) | Evidence-backed threat model separating confirmed AI-assisted risks from bot noise & hype (OWASP, NIST CSF 2.0, CISA, Anthropic/OpenAI reports). |
| **Nginx Security Templates** | [templates/nginx/](templates/nginx/README.md) | Modular rate/conn limits, body size caps, timeouts, WebSocket headers, auth dry-run config, log redaction, and safe `nginx -t` validation. |
| **FastAPI Security Template** | [templates/fastapi/](templates/fastapi/README.md) | JWT verification, tenant-scoped BOLA isolation, per-user/org quotas, `Idempotency-Key`, body cap, correlation IDs, log redaction, Prometheus `/metrics`. |
| **Spring Boot Security Template** | [templates/spring-boot/](templates/spring-boot/README.md) | Java 21 + Spring Security OAuth2 Resource Server JWT, tenant isolation, quota filter, safe exceptions, redaction, `MockMvc` test proof. |
| **Docker & Kubernetes Hardening** | [templates/docker/](templates/docker/README.md) & [templates/kubernetes/](templates/kubernetes/deployment.yaml) | Non-root `UID 10001`, `read_only` rootfs, `cap_drop: ALL`, `noexec` `/tmp`, `internal: true` bridges, Restricted PSS, `NetworkPolicy`. |
| **GCP Cloud Perimeter (Terraform)** | [templates/cloud/](templates/cloud/README.md) | Complementary controls extending [Clearleaff/terraform-skills](https://github.com/Clearleaff/terraform-skills): private VMs, IAP 2FA SSH, PAP buckets, WIF OIDC, audit logs, budget alerts, `terraform test`. |
| **Local Security Log Analyzer** | [tools/log-analyzer/](tools/log-analyzer/README.md) | Zero-dependency offline Python CLI supporting Nginx/Apache/JSON logs, IP anonymization, query/token redaction, HTML escaping, coverage caveats. |
| **Monitoring & Alerts** | [monitoring/](monitoring/README.md) | Prometheus alert rules + importable Grafana overview dashboard using strict low-cardinality labels (`zero` PII/IPs in labels). |
| **CI/CD Security Workflows** | [.github/workflows/](.github/workflows/ci-security.yml) | Commit-SHA-pinned GitHub Actions running Gitleaks, Trivy, Actionlint, ShellCheck, TFLint, dependency review, and app test suites. |
| **Incident Response Playbook** | [docs/incident-response/playbook.md](docs/incident-response/playbook.md) | Decision flowchart, read-only evidence preservation, session revocation, rotation, backup verification, and reusable incident report template. |
| **Cross-Agent Coding Skill** | [skills/defensive-security-review/](skills/defensive-security-review/README.md) | Reusable security review skill for Codex, Antigravity, OpenCode, Claude Code, and Cursor. |

---

## Live Demo Terminal Output & Monitoring Screenshots

Verified output from running `make demo` locally (zero cloud accounts or API keys):

```text
1) Authorized request (Tenant Alpha owns rec-101):
HTTP 200
{"record_id":"rec-101","tenant_id":"tenant-alpha","title":"Synthetic Invoice Alpha-101","classification":"internal"}
2) Unauthenticated request (expected 401):
HTTP 401
3) Cross-tenant BOLA attempt (Tenant Alpha asks for Tenant Beta rec-202, expected 403):
HTTP 403
{"detail":"cross_tenant_denied"}
4) Invalid payload & oversized payload rejection (expected 422 & 413):
Invalid DTO -> HTTP 422
Oversize payload -> HTTP 413
5) Quota burst trigger (expected 429 after quota=12):
Statuses: 200 200 200 200 200 200 200 200 200 429 429 429 429 429 429
```

![Grafana API Defense Overview showing live application availability UP, 401 auth failures, 403 cross-tenant denials, 429 rate-limit rejections, latency percentiles, and memory utilization](docs/assets/grafana-dashboard-overview.png)

![Prometheus alert rules view showing ElevatedAuthenticationFailures, CrossTenantAuthorizationDenials, SustainedRateLimitEnforcements, and DefensiveApiDown](docs/assets/prometheus-alerts.png)

---

## Compatibility & Prerequisites

| Component | Tested Version / Runtime | Offline Test Command |
|---|---|---|
| Local Log Analyzer | Python `3.12+` (zero external deps) | `pytest tools/log-analyzer/tests/test_analyzer.py` |
| FastAPI Template | Python `3.12`, FastAPI `0.115`, PyJWT `2.14` | `make test` (isolated `.venv`) |
| Spring Boot Template | Java `21`, Maven `3.8+`, Spring Boot `3.4.1` | `cd templates/spring-boot && mvn test` |
| Nginx Configs | `nginx:1.27-alpine` | `make validate` |
| Docker / K8s / Demo | Docker Engine + Compose v2+, K8s `1.28+` | `make validate` & `make demo` |
| Cloud Baseline | Terraform `1.15.8`, TFLint `0.55+`, Trivy `0.77+` | `make validate` & `make security` |

---

## Security Assumptions & Known Limitations

1. **No Complete Immunity Claims:** Security templates lower blast radius and raise attacker cost; they do not guarantee invulnerability if dependencies are unpatched or application secrets leak outside protected stores.
2. **HTTP Logs Are Observational:** Neither `analyze_logs.py` nor HTTP reverse-proxy logs can distinguish an autonomous LLM agent from a traditional bot or scripted human test.
3. **Docker Compose Network Boundaries:** An `internal: true` Compose bridge isolates backend storage ports from the host, but **Docker Compose alone does not block arbitrary outbound internet egress** on default bridges. Enforce host firewall egress rules (`DOCKER-USER`) or Kubernetes `NetworkPolicy`.
4. **GCP Budgets Are Notifications:** `google_billing_budget` alerts teams when spend crosses thresholds; it does not automatically terminate billable resources.

---

## Contributing & License

Contributions focused on practical defensive engineering, verification tests, and documentation improvements are welcome under [CONTRIBUTING.md](CONTRIBUTING.md). Security vulnerabilities should follow [SECURITY.md](SECURITY.md).

Released under the [MIT License](LICENSE).
