# Secure Container & Kubernetes Deployment Templates

Hardened container packaging and orchestration configurations emphasizing blast-radius containment.

## 1. Compatibility & Rollout Guidance (Without Breaking Apps)

- **Read-Only Root Filesystem (`read_only: true`):** Many web frameworks attempt to write bytecode caches, PID files, or upload buffers into `/tmp` or `/var/run`. Provide bounded `noexec,nosuid,size=64m` `tmpfs` mounts (`/tmp`, `/run`) and set `PYTHONDONTWRITEBYTECODE=1` or `-Djava.io.tmpdir=/tmp`.
- **Non-Root Privileges (`UID 10001`):** Bind application listeners inside containers to unprivileged ports (`>= 1024`, such as `8000` or `8080`) so `CAP_NET_BIND_SERVICE` is not required and `cap_drop: [ALL]` applies universally.
- **Database Network Isolation:** Place databases on an `internal: true` bridge (`compose.secure.yml`) with **zero `ports:` bindings to the host**, unreachable even from `localhost` host scans.
- **Critical Limitation of Docker Compose Networking:** Standard Docker Compose `bridge` networks (unless `internal: true`) still allow containers to initiate arbitrary outbound internet connections. **Docker Compose alone does not enforce outbound egress isolation.** Combine `internal: true` application networks with a host `DOCKER-USER` iptables policy/outbound proxy, or deploy onto Kubernetes using strict egress `NetworkPolicy` (`templates/kubernetes/networkpolicy.yaml`).
