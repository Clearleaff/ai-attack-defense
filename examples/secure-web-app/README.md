# Local Synthetic Security Demo Stack

Boot a completely offline local environment combining the FastAPI defensive API template, Prometheus, and Grafana without cloud credentials or API subscriptions:

```bash
make demo
```

The demo script (`run_demo.sh`) exercises:
1. Authorized tenant record read (`200`)
2. Unauthenticated denial (`401`)
3. Cross-tenant BOLA attempt (`403`)
4. Invalid DTO (`422`) and oversized payload (`413`) rejection
5. Account quota burst (`429`)
6. Local sanitized security report generation (`tools/log-analyzer/analyze_logs.py`)
