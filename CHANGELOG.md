# Changelog

All notable changes to `Clearleaff/ai-attack-defense` will be documented in this file.

## [0.1.0] - 2026-12-29

### Added
- Threat model mapping AI-assisted and automated attack patterns to OWASP, NIST CSF 2.0, CISA, Docker/Kubernetes, and cloud defense layers (`docs/threat-model/ai-assisted-threats.md`).
- Modular Nginx templates for public sites, REST APIs, auth endpoints, file uploads, and internal reverse proxies with calibrated rate-limit guidance and `nginx -t` validation (`templates/nginx/`).
- Runnable FastAPI (`templates/fastapi/`) and Java Spring Boot (`templates/spring-boot/`) reference apps enforcing BOLA/tenant isolation, account/org quotas, idempotency, correlation IDs, and log redaction.
- Hardened multi-stage Dockerfile, rootless Compose configuration, and Kubernetes Restricted Pod Security + NetworkPolicy manifests (`templates/docker/`, `templates/kubernetes/`).
- Complementary GCP Terraform security baseline with mock `terraform test` suite referencing `Clearleaff/terraform-skills` (`templates/cloud/`).
- Zero-dependency local Python CLI log analyzer with Nginx/Apache/JSON streaming, redaction, IP anonymization, HTML escaping, and non-attribution disclaimers (`tools/log-analyzer/`).
- Local runnable demo stack (`examples/secure-web-app/`) with Prometheus + Grafana dashboard JSON and alert rules (`monitoring/`).
- SHA-pinned GitHub Actions CI security pipeline, release automation, Dependabot config, incident response playbook, and cross-agent `defensive-security-review` skill.
