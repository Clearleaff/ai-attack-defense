from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ANALYZER = ROOT / "tools" / "log-analyzer" / "analyze_logs.py"
FIXTURE = ROOT / "tests" / "fixtures" / "sample-access.log"

sys.path.insert(0, str(ROOT / "tools" / "log-analyzer"))
from analyze_logs import analyze_events  # noqa: E402


def test_redaction_anonymization_and_malformed_lines() -> None:
    sample_lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    # Add burst for volume threshold check
    burst = [
        f'203.0.113.77 - - [29/Dec/2026:10:05:{i % 60:02d} +0000] "GET /p/{i} HTTP/1.1" 404 64 "-" "scanner"'
        for i in range(25)
    ]
    report = analyze_events(
        sample_lines + burst,
        window_minutes=1,
        rpm_threshold=20,
        auth_fail_threshold=3,
        anonymize_ips=True,
    )
    cov = report["coverage"]
    assert cov["malformed_lines"] == 1
    assert cov["query_strings_stripped"] == 2
    serialized = json.dumps(report)
    assert "secret_value_123" not in serialized
    assert "leakme" not in serialized
    assert "203.0.113.44" not in serialized
    cats = {o["category"] for o in report["observations"]}
    assert "unusual_request_volume" in cats
    assert "abnormal_authentication_failures" in cats
    assert "unusual_endpoint_breadth" in cats
    assert "rate_limit_events" in cats


def test_html_report_escapes_xss_and_outputs_json(tmp_path: Path) -> None:
    out_html = tmp_path / "report.html"
    res = subprocess.run(
        [
            sys.executable,
            str(ANALYZER),
            "--input",
            str(FIXTURE),
            "--format",
            "html",
            "--anonymize-ips",
            "--out",
            str(out_html),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res.returncode == 0
    content = out_html.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "cannot establish whether automated traffic came from an AI agent" in content
    assert "secret_value_123" not in content
