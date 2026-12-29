# Layered Defense Architecture

When attackers accelerate reconnaissance and payload iteration with LLMs or automation, single-layer defenses (such as IP-only rate limiting or a WAF alone) fail quickly. Every component in this toolkit fits one of six defensive boundaries so that **no single bypassed control compromises another layer**.

```mermaid
flowchart TB
    Client["Client / Automated Traffic"] -->|"HTTPS Only"| Edge["Layer 1: Edge Proxy (Nginx)<br/>Rate Limits, Body Cap, Strict Host, Header Scrubbing"]
    Edge -->|"Verified Forwarded Headers"| App["Layer 2: Application API (FastAPI / Spring Boot)<br/>JWT Auth, Tenant BOLA Check, Org Quotas, Idempotency"]
    App -->|"Unix/TLS Local Net"| Runtime["Layer 3: Container / K8s Runtime<br/>Non-Root UID 10001, Read-Only Root, cap_drop ALL, No docker.sock"]
    Runtime -->|"Isolated Private Subnet"| Cloud["Layer 4: Cloud Identity & Egress<br/>Least-Privilege SA, Private Storage PAP, Audit Logs, Budget Alerts"]
    Edge & App -->|"Redacted Logs + Low-Cardinality Metrics"| Detect["Layer 5: Detection & Triage<br/>Local Log Analyzer CLI + Prometheus/Grafana Alerts"]
    Detect -->|"Verified Containment"| IR["Layer 6: Incident Response<br/>Session Revocation, Secret Rotation, Clean Rebuild"]
```

## Core Design Principles

1. **Identity Over Source IP Alone:** IP addresses change constantly across cloud proxies and residential NATs; tenant isolation, JWT verification, and per-account/org quotas bind controls to authenticated principals.
2. **Privacy-Conscious Observability:** Log correlation IDs, latency, status codes, and redacted route templates — never `Authorization` headers, session cookies, tokens, or unbounded PII labels.
3. **Failure Containment:** Even if application code falls over, `read_only` containers, `internal: true` DB networks, least-privilege service accounts, and enforced-private backup buckets cap the blast radius.
4. **Honest Telemetry Limits:** Local log analyzers surface anomalies (429 bursts, auth failures, endpoint enumeration) with explicit coverage caveats rather than falsely claiming "AI detection".
