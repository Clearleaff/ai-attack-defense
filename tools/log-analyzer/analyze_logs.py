#!/usr/bin/env python3
"""Local, privacy-conscious web/API security log analyzer.

Processes Nginx, Apache Combined, and structured JSON access logs locally
without external telemetry or network calls. Observations summarize traffic
anomalies and do not assert client intent or AI vs non-AI attribution.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, TextIO

# Combined Apache/Nginx access log pattern
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+HTTP/[0-9.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

SENSITIVE_TEXT_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/=]+", re.IGNORECASE),
    re.compile(r"((?:authorization|cookie|set-cookie|x-api-key|token|password|secret)\s*[:=]\s*)\S+", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
]


@dataclass(frozen=True)
class LogEvent:
    ts: datetime
    client_id: str
    method: str
    path: str
    status: int
    bytes_sent: int
    user_agent: str
    had_query: bool


def redact_sensitive(text: str) -> str:
    cleaned = text
    cleaned = SENSITIVE_TEXT_PATTERNS[0].sub(r"\1[REDACTED]", cleaned)
    cleaned = SENSITIVE_TEXT_PATTERNS[1].sub(r"\1[REDACTED]", cleaned)
    cleaned = SENSITIVE_TEXT_PATTERNS[2].sub("[REDACTED_JWT]", cleaned)
    return cleaned


def strip_query(target: str) -> tuple[str, bool]:
    if "?" not in target:
        return target, False
    path, _ = target.split("?", 1)
    return path or "/", True


def anonymize_ip(client_ip: str, salt: str) -> str:
    digest = hashlib.sha256(f"{salt}:{client_ip}".encode("utf-8")).hexdigest()[:12]
    return f"anon-{digest}"


def parse_timestamp(raw_ts: str, custom_fmt: str | None) -> datetime:
    if custom_fmt:
        dt = datetime.strptime(raw_ts, custom_fmt)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z"):
        try:
            return datetime.strptime(raw_ts, fmt)
        except ValueError:
            continue
    iso_candidate = raw_ts.replace("Z", "+00:00")
    dt = datetime.fromisoformat(iso_candidate)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_line(
    line: str,
    custom_fmt: str | None = None,
    anonymize: bool = False,
    salt: str = "local-session",
) -> LogEvent | None:
    stripped = line.strip()
    if not stripped:
        return None

    # 1. Try structured JSON logs
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            raw_ts = str(obj.get("ts") or obj.get("timestamp") or obj.get("time") or "")
            raw_ip = str(obj.get("client") or obj.get("remote_addr") or obj.get("client_ip") or "unknown")
            raw_target = str(obj.get("uri") or obj.get("path") or obj.get("request_uri") or "/")
            path, had_query = strip_query(raw_target)
            status_val = int(obj["status"])
            bytes_val = int(obj.get("bytes", obj.get("body_bytes_sent", 0)) or 0)
            ua = redact_sensitive(str(obj.get("ua") or obj.get("user_agent") or ""))
            method = str(obj.get("method") or "GET").upper()
            ts = parse_timestamp(raw_ts, custom_fmt)
            cid = anonymize_ip(raw_ip, salt) if anonymize else raw_ip
            return LogEvent(ts, cid, method, path, status_val, max(0, bytes_val), ua, had_query)
        except (ValueError, KeyError, TypeError):
            return None

    # 2. Try Nginx / Apache combined format
    match = COMBINED_RE.match(stripped)
    if not match:
        return None
    try:
        ts = parse_timestamp(match.group("ts"), custom_fmt)
        status_val = int(match.group("status"))
    except ValueError:
        return None

    raw_bytes = match.group("bytes")
    bytes_val = 0 if raw_bytes == "-" else int(raw_bytes)
    raw_ip = match.group("ip")
    path, had_query = strip_query(match.group("target"))
    ua = redact_sensitive(match.group("ua") or "")
    cid = anonymize_ip(raw_ip, salt) if anonymize else raw_ip
    return LogEvent(ts, cid, match.group("method"), path, status_val, bytes_val, ua, had_query)


def open_log_stream(path: Path | None) -> TextIO:
    if path is None or str(path) == "-":
        return sys.stdin
    if path.suffix == ".gz":
        return gzip.open(path, mode="rt", encoding="utf-8", errors="replace")
    return path.open(mode="r", encoding="utf-8", errors="replace")


def analyze_events(
    lines: Iterable[str],
    *,
    window_minutes: int = 1,
    rpm_threshold: int = 60,
    auth_fail_threshold: int = 10,
    error_rate_threshold: float = 0.25,
    custom_fmt: str | None = None,
    anonymize_ips: bool = False,
    salt: str = "local-session",
) -> dict:
    total_lines = 0
    parsed_count = 0
    malformed_count = 0
    query_stripped_count = 0

    status_counts: Counter[int] = Counter()
    endpoint_counts: Counter[str] = Counter()
    client_counts: Counter[str] = Counter()
    client_paths: dict[str, set[str]] = defaultdict(set)
    client_auth_fails: Counter[str] = Counter()
    client_rate_limited: Counter[str] = Counter()
    client_bytes: Counter[str] = Counter()
    window_client_hits: dict[tuple[str, str], int] = defaultdict(int)
    window_totals: Counter[str] = Counter()

    min_ts: datetime | None = None
    max_ts: datetime | None = None
    auth_paths = ("/login", "/auth", "/oauth", "/token", "/signin", "/password-reset")

    for line in lines:
        if not line.strip():
            continue
        total_lines += 1
        ev = parse_line(line, custom_fmt=custom_fmt, anonymize=anonymize_ips, salt=salt)
        if ev is None:
            malformed_count += 1
            continue

        parsed_count += 1
        if ev.had_query:
            query_stripped_count += 1
        if min_ts is None or ev.ts < min_ts:
            min_ts = ev.ts
        if max_ts is None or ev.ts > max_ts:
            max_ts = ev.ts

        status_counts[ev.status] += 1
        endpoint_counts[ev.path] += 1
        client_counts[ev.client_id] += 1
        client_paths[ev.client_id].add(ev.path)
        client_bytes[ev.client_id] += ev.bytes_sent

        epoch_min = int(ev.ts.timestamp() // (window_minutes * 60))
        bucket_ts = datetime.fromtimestamp(epoch_min * window_minutes * 60, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%MZ"
        )
        window_totals[bucket_ts] += 1
        window_client_hits[(bucket_ts, ev.client_id)] += 1

        if ev.status in (401, 403) or (any(p in ev.path.lower() for p in auth_paths) and ev.status >= 400):
            client_auth_fails[ev.client_id] += 1
        if ev.status == 429:
            client_rate_limited[ev.client_id] += 1

    observations: list[dict[str, object]] = []
    recommendations: list[str] = []

    burst_clients = {
        cid: hits
        for (_, cid), hits in window_client_hits.items()
        if hits >= rpm_threshold
    }
    if burst_clients:
        observations.append({
            "category": "unusual_request_volume",
            "severity": "medium",
            "summary": f"{len(burst_clients)} client identifier(s) exceeded {rpm_threshold} requests per {window_minutes}m window.",
            "top_clients": Counter(burst_clients).most_common(5),
        })
        recommendations.append(
            "Calibrate edge limit_req bursts against p99 legitimate client rates and move bursty endpoints behind authenticated quotas."
        )

    high_auth = [(cid, cnt) for cid, cnt in client_auth_fails.most_common(5) if cnt >= auth_fail_threshold]
    if high_auth:
        observations.append({
            "category": "abnormal_authentication_failures",
            "severity": "high",
            "summary": f"Observed >= {auth_fail_threshold} 401/403 or auth failures from {len(high_auth)} client(s).",
            "top_clients": high_auth,
        })
        recommendations.append(
            "Enforce per-account lockout/MFA on auth routes and confirm whether repeated 401/403s come from expired mobile client tokens."
        )

    error_4xx_5xx = sum(cnt for code, cnt in status_counts.items() if code >= 400)
    err_ratio = (error_4xx_5xx / parsed_count) if parsed_count else 0.0
    if parsed_count and err_ratio >= error_rate_threshold:
        observations.append({
            "category": "unexpected_http_error_spike",
            "severity": "medium",
            "summary": f"HTTP 4xx/5xx error share is {err_ratio:.1%} ({error_4xx_5xx}/{parsed_count} parsed events).",
        })
        recommendations.append(
            "Inspect top failing endpoints for automated fuzzing, missing static routes, or broken upstream rollouts."
        )

    if sum(client_rate_limited.values()) > 0:
        observations.append({
            "category": "rate_limit_events",
            "severity": "info",
            "summary": f"HTTP 429 rate limits triggered {sum(client_rate_limited.values())} time(s).",
            "top_clients": client_rate_limited.most_common(5),
        })

    wide_scanners = [(cid, len(paths)) for cid, paths in client_paths.items() if len(paths) >= 15]
    if wide_scanners:
        wide_scanners.sort(key=lambda item: -item[1])
        observations.append({
            "category": "unusual_endpoint_breadth",
            "severity": "medium",
            "summary": f"{len(wide_scanners)} client(s) touched >= 15 distinct paths (possible enumeration or crawling).",
            "top_clients": wide_scanners[:5],
        })
        recommendations.append(
            "Audit distinct 404 routes to close legacy staging endpoints and verify authentication on all non-public routes."
        )

    heavy_bytes = [(cid, b) for cid, b in client_bytes.most_common(3) if b >= 5_000_000]
    if heavy_bytes:
        observations.append({
            "category": "unusual_resource_consumption",
            "severity": "medium",
            "summary": "Client transfer volume exceeded 5 MB within the analyzed slice.",
            "top_clients": heavy_bytes,
        })
        recommendations.append(
            "Apply pagination caps, export quotas, and response size ceilings on large endpoints."
        )

    warnings: list[str] = [
        "Scope disclaimer: HTTP access logs alone cannot establish whether automated traffic came from an AI agent, a conventional script, or human testing.",
    ]
    if malformed_count:
        warnings.append(f"Skipped {malformed_count} malformed or unparsed log line(s) out of {total_lines}.")
    if query_stripped_count:
        warnings.append(
            f"Stripped query parameters from {query_stripped_count} request target(s) to protect credentials/tokens."
        )
    if not anonymize_ips:
        warnings.append("Pass --anonymize-ips when sharing reports outside your private incident response channel.")

    return {
        "disclaimer": warnings[0],
        "coverage": {
            "total_lines": total_lines,
            "parsed_events": parsed_count,
            "malformed_lines": malformed_count,
            "query_strings_stripped": query_stripped_count,
            "window_minutes": window_minutes,
            "anonymized_clients": anonymize_ips,
            "start_utc": min_ts.astimezone(timezone.utc).isoformat() if min_ts else None,
            "end_utc": max_ts.astimezone(timezone.utc).isoformat() if max_ts else None,
        },
        "summary": {
            "unique_clients": len(client_counts),
            "status_distribution": dict(sorted((str(k), v) for k, v in status_counts.items())),
            "top_endpoints": endpoint_counts.most_common(10),
            "top_clients": client_counts.most_common(10),
            "windows": dict(sorted(window_totals.items())),
        },
        "observations": observations,
        "recommended_defensive_actions": recommendations,
        "data_quality_warnings": warnings,
    }


def render_text(report: dict) -> str:
    cov = report["coverage"]
    lines = [
        "=== Local Security Log Analysis Report ===",
        f"Events: {cov['parsed_events']}/{cov['total_lines']} parsed ({cov['malformed_lines']} malformed)",
        f"Range (UTC): {cov['start_utc']} -> {cov['end_utc']}",
        f"Unique clients: {report['summary']['unique_clients']} (anonymized={cov['anonymized_clients']})",
        f"Statuses: {report['summary']['status_distribution']}",
        "",
        "Observations:",
    ]
    if not report["observations"]:
        lines.append("  - None exceeding configured thresholds.")
    for obs in report["observations"]:
        lines.append(f"  - [{obs['severity'].upper()}] {obs['category']}: {obs['summary']}")
    lines.append("")
    lines.append("Recommended Defensive Actions:")
    for act in report["recommended_defensive_actions"] or ["Continue baseline monitoring."]:
        lines.append(f"  - {act}")
    lines.append("")
    lines.append("Data Quality & Limitations:")
    for w in report["data_quality_warnings"]:
        lines.append(f"  - {w}")
    return "\n".join(lines) + "\n"


def render_html(report: dict) -> str:
    cov = report["coverage"]
    esc = lambda v: html.escape(str(v), quote=True)
    obs_rows = "".join(
        f"<tr><td>{esc(o['severity'])}</td><td>{esc(o['category'])}</td><td>{esc(o['summary'])}</td></tr>"
        for o in report["observations"]
    ) or "<tr><td colspan='3'>No threshold breaches detected.</td></tr>"
    ep_rows = "".join(
        f"<tr><td><code>{esc(p)}</code></td><td>{esc(c)}</td></tr>"
        for p, c in report["summary"]["top_endpoints"]
    )
    warn_items = "".join(f"<li>{esc(w)}</li>" for w in report["data_quality_warnings"])
    act_items = "".join(
        f"<li>{esc(a)}</li>"
        for a in (report["recommended_defensive_actions"] or ["Continue monitoring baseline metrics."])
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Local Security Log Analysis Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 960px; color: #0f172a; line-height: 1.5; }}
  .notice {{ background: #fef3c7; border-left: 4px solid #d97706; padding: 0.75rem 1rem; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>Local Security Log Analysis Report</h1>
  <div class="notice">{esc(report["disclaimer"])}</div>
  <p><strong>Parsed Events:</strong> {esc(cov["parsed_events"])} / {esc(cov["total_lines"])} |
     <strong>Window:</strong> {esc(cov["start_utc"])} to {esc(cov["end_utc"])} |
     <strong>Unique Clients:</strong> {esc(report["summary"]["unique_clients"])}</p>
  <h2>Behavioral Observations</h2>
  <table><thead><tr><th>Severity</th><th>Category</th><th>Summary</th></tr></thead><tbody>{obs_rows}</tbody></table>
  <h2>Top Endpoints (Query Parameters Stripped)</h2>
  <table><thead><tr><th>Path</th><th>Hits</th></tr></thead><tbody>{ep_rows}</tbody></table>
  <h2>Recommended Defensive Actions</h2>
  <ul>{act_items}</ul>
  <h2>Coverage &amp; Data Quality Warnings</h2>
  <ul>{warn_items}</ul>
</body>
</html>
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Analyze local web/API access logs offline with redaction.")
    p.add_argument("--input", required=True, help="Path to log file (.log, .gz) or '-' for stdin.")
    p.add_argument("--format", choices=["text", "json", "html"], default="text")
    p.add_argument("--out", default="", help="Optional output file path (stdout if omitted).")
    p.add_argument("--window-minutes", type=int, default=1)
    p.add_argument("--rpm-threshold", type=int, default=60)
    p.add_argument("--auth-fail-threshold", type=int, default=10)
    p.add_argument("--error-rate-threshold", type=float, default=0.25)
    p.add_argument("--timestamp-format", default=None)
    p.add_argument("--anonymize-ips", action="store_true")
    return p


def main() -> int:
    args = build_parser().parse_args()
    in_path = None if args.input == "-" else Path(args.input)
    if in_path is not None and not in_path.exists():
        print(f"Error: input file not found: {in_path}", file=sys.stderr)
        return 2

    with open_log_stream(in_path) as fh:
        report = analyze_events(
            fh,
            window_minutes=max(1, args.window_minutes),
            rpm_threshold=max(1, args.rpm_threshold),
            auth_fail_threshold=max(1, args.auth_fail_threshold),
            error_rate_threshold=args.error_rate_threshold,
            custom_fmt=args.timestamp_format,
            anonymize_ips=args.anonymize_ips,
        )

    if args.format == "json":
        rendered = json.dumps(report, indent=2) + "\n"
    elif args.format == "html":
        rendered = render_html(report)
    else:
        rendered = render_text(report)

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
