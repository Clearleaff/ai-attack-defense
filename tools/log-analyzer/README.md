# Local Security Log Analyzer

Zero-dependency, offline Python CLI utility for analyzing Nginx, Apache Combined, and structured JSON access logs from systems you administer.

## Scope & Honest Limitations

HTTP access logs alone cannot establish whether automated traffic came from an AI agent, a conventional bot, or a scripted test. This tool identifies observable behavioral anomalies (`429` bursts, `401/403` concentration, high distinct endpoint breadth, error spikes, and transfer spikes) with explicit coverage metrics and data quality warnings.

## Usage

```bash
python3 tools/log-analyzer/analyze_logs.py \
  --input tests/fixtures/sample-access.log \
  --anonymize-ips \
  --format html \
  --out /tmp/security-report.html
```

## Privacy Controls
- Zero outbound calls, telemetry, or third-party uploads.
- Strips query parameter strings from URIs (`?token=...` never preserved).
- Redacts bearer tokens, cookies, and API keys inside log text.
- Escapes untrusted strings safely via `html.escape()` in HTML output.
- Leaves source logs untouched.
