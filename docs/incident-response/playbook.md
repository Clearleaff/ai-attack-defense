# Defensive Incident Response Playbook

Practical, vendor-neutral triage and recovery workflow for web applications, APIs, containers, and cloud workloads. **Do not automate destructive host deletions or credential wipes blindly without preserving volatile and disk evidence first.**

---

## 1. Incident Triage & Containment Decision Flow

```mermaid
flowchart TD
    Alert["Trigger: Alert / Log Anomaly / Auth Spike"] --> Triage["1. Triage Scope (Correlation ID, Principal, Endpoint)"]
    Triage --> FalsePos{"Legitimate Burst /<br/>Known Traffic?"}
    FalsePos -->|"Yes"| Tune["Tune Quota / Whitelist Documented Change"]
    FalsePos -->|"No (Confirmed Suspicious)"| Preserve["2. Preserve Read-Only Snapshots, Logs & Container Inspect"]
    Preserve --> Isolate["3. Contain Access: Revoke Sessions, Tighten Firewall/WAF, Stop Compromised Task"]
    Isolate --> ScopeCreds{"Secrets or Runtime SA<br/>Potentially Exposed?"}
    ScopeCreds -->|"Yes"| Rotate["4. Rotate App Secrets, Signing Keys & Revoke Compromised Tokens/OAuth"]
    ScopeCreds -->|"No"| VerifyClean["5. Verify App/DB Integrity & Clean Rebuild Check"]
    Rotate --> IAM["Audit Cloud IAM, SSH Keys, Webhooks & Container Images"]
    IAM --> Rebuild["Rebuild Stateless/Compute Nodes From Clean Proven Code"]
    Rebuild --> Post["Post-Incident Verification Checklist & Root Cause Report"]
```

---

## 2. Phase-by-Phase Execution Checklist

### Phase 1: Detection & Initial Triage
- Inspect structured logs using `tools/log-analyzer/analyze_logs.py --anonymize-ips` across the affected window plus 72 hours prior.
- Record earliest suspicious timestamp (`UTC` + local), correlation IDs, targeted principals/tenants, and whether requests returned `2xx` vs `401/403/429`.

### Phase 2: Evidence Preservation (Before Cleanup)
- Snapshot affected cloud disks read-only before detaching or terminating compute nodes.
- Export cloud audit logs, container stdout/stderr JSON logs, reverse-proxy logs, and running process/environment metadata into an isolated read-only evidence bucket (`public_access_prevention = enforced`).

### Phase 3: Containment & Workload Isolation
- Isolate compromised compute/containers via tightened network policy or stopping the compromised service (prefer forensic stop/isolate over immediate disk delete).
- Block verified abusive webhook/auth paths temporarily at the edge proxy (`nginx -t` first) without removing access logs.

### Phase 4: Session Revocation, Secret Rotation & IAM Review
- **Invalidate Sessions Immediately:** Rotate JWT/session signing keys or flush server-side token stores (`revoke all refresh tokens`).
- **Rotate Exposed Credentials:** Replace DB passwords, third-party API keys, webhook secrets, SMTP tokens, and encryption keys (re-encrypting stored ciphertext blobs cleanly where keys govern existing files!).
- **IAM Audit:** List all service accounts, SSH metadata keys, GitHub OIDC role bindings, GCS/S3 bucket policies (`public_access_prevention`), and recently created cloud resources across all linked projects.

### Phase 5: Backup Verification & Clean Recovery
- Verify clean database/storage backups from **prior to earliest compromise** (`SHA-256` checksum + row-count reconciliation + restore drill into an isolated staging DB).
- Provision clean compute images from pinned versions in CI (`terraform validate` / `trivy`), **never** attaching compromised OS boot disks to restored production instances.
- Run security regression tests (BOLA denial, metadata endpoint block, zero public storage, `SEC` port checks) before re-enabling public routing.

### Phase 6: Post-Incident Monitoring & Lessons Learned
- Keep elevated Data Access & auth-failure alerting active for 14–30 days.
- Complete [incident-report-template.md](./incident-report-template.md) classifying evidence cleanly into **Confirmed**, **Strongly Supported**, **Possible**, **Disproven**, and **Insufficient Evidence**.
