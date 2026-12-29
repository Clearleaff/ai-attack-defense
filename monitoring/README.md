# Defensive Security Monitoring Stack

Prometheus metrics rules and Grafana dashboard templates designed for low-cardinality application observability.

- `prometheus/prometheus.yml` — Scrapes FastAPI `/metrics` without collecting high-cardinality fields (no source IPs, raw UUIDs, tokens, or emails in metric labels).
- `prometheus/alerts.yml` — Alert rules for elevated authentication failures, cross-tenant authorization denials, sustained rate-limit rejections, and target availability.
- `grafana/dashboards/api-defense-overview.json` — Importable Grafana dashboard tracking request volume, auth failures (`401`), authorization denials (`403`), rate limits (`429`), latency (`p50`/`p95`), RSS memory, and availability.
