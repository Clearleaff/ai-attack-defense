# Defensive Review Reference Checklist

| Area | Pass Criteria | Red Flag to Fail Review |
|---|---|---|
| AuthN / JWT | Standard verified library; explicit `alg`, `iss`, `aud` validation | `alg=none`, hardcoded fallback JWT secret, disabled TLS verify |
| AuthZ / BOLA | `record.tenant_id == principal.tenant_id` enforced on read/write/delete | Lookup strictly by numeric/UUID ID without caller tenant scope |
| Edge / Proxy | `server_tokens off`, untrusted `Forwarded` stripped, calibrated `limit_req` | `set_real_ip_from 0.0.0.0/0`, unthrottled auth endpoints, exposed debug ports |
| Logging | Structured JSON redacting tokens/cookies; bounded Prometheus labels | Raw `Authorization` logged; user email or UUID inside Prometheus metric label |
| Containers | Non-root user, `read_only`, `cap_drop: ALL`, no `docker.sock` | `privileged: true`, host network without reason, secret passed in `Dockerfile` `ENV` |
| Cloud / IaC | Private compute, `public_access_prevention = enforced`, audit logging, OIDC WIF | `allUsers` storage grants, project-wide `TokenCreator`/`Editor` on runtime VMs |
| CI / CD | Minimal `permissions`, third-party actions pinned to commit SHAs, timeouts set | `pull_request_target` checking out untrusted PR head with write tokens |
