#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${DEMO_BASE_URL:-http://127.0.0.1:18000}"
SECRET="${DEMO_JWT_SIGNING_SECRET:-local-synthetic-demo-only-signing-secret-32c}"
OUT_DIR="$(cd "$(dirname "$0")" && pwd)/demo_output"
mkdir -p "$OUT_DIR"

echo "Waiting for demo API at $BASE_URL/health ..."
for _ in $(seq 1 30); do
  if curl -fsS "$BASE_URL/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Mint local HS256 synthetic demo token using Python stdlib only
TOKEN_ALPHA=$(python3 - "$SECRET" <<'PY'
import base64, hashlib, hmac, json, sys, time
def b64(d): return base64.urlsafe_b64encode(d).rstrip(b"=").decode()
hdr = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
pay = b64(json.dumps({"sub": f"demo-user-{int(time.time())}", "tenant_id": "tenant-alpha", "roles": ["exporter"], "iss": "https://auth.example.com", "aud": "api.example.com"}).encode())
sig = b64(hmac.new(sys.argv[1].encode(), f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
print(f"{hdr}.{pay}.{sig}")
PY
)

echo "1) Authorized request (Tenant Alpha owns rec-101):"
curl -sS -o "$OUT_DIR/auth_ok.json" -w "HTTP %{http_code}\n" -H "Authorization: Bearer $TOKEN_ALPHA" "$BASE_URL/api/v1/records/rec-101"
cat "$OUT_DIR/auth_ok.json"; echo

echo "2) Unauthenticated request (expected 401):"
curl -sS -o /dev/null -w "HTTP %{http_code}\n" "$BASE_URL/api/v1/records/rec-101"

echo "3) Cross-tenant BOLA attempt (Tenant Alpha asks for Tenant Beta rec-202, expected 403):"
curl -sS -o "$OUT_DIR/bola_denied.json" -w "HTTP %{http_code}\n" -H "Authorization: Bearer $TOKEN_ALPHA" "$BASE_URL/api/v1/records/rec-202"
cat "$OUT_DIR/bola_denied.json"; echo

echo "4) Invalid payload & oversized payload rejection (expected 422 & 413):"
curl -sS -o /dev/null -w "Invalid DTO -> HTTP %{http_code}\n" -X POST -H "Authorization: Bearer $TOKEN_ALPHA" -H "Content-Type: application/json" -d '{"dataset":"BAD!","max_rows":99999}' "$BASE_URL/api/v1/exports"
python3 -c "print('{\"dataset\":\"ok_set\",\"pad\":\"' + 'a'*270000 + '\"}')" > "$OUT_DIR/oversize.json"
curl -sS -o /dev/null -w "Oversize payload -> HTTP %{http_code}\n" -X POST -H "Authorization: Bearer $TOKEN_ALPHA" -H "Content-Type: application/json" --data-binary @"$OUT_DIR/oversize.json" "$BASE_URL/api/v1/exports"
rm -f "$OUT_DIR/oversize.json"

echo "5) Quota burst trigger (expected 429 after quota=12):"
STATUS_LIST=""
for _ in $(seq 1 15); do
  code=$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOKEN_ALPHA" "$BASE_URL/api/v1/records")
  STATUS_LIST="$STATUS_LIST $code"
done
echo "Statuses:$STATUS_LIST"

echo "6) Capturing redacted API container logs and generating local report:"
docker compose -f "$(dirname "$0")/compose.demo.yml" logs --no-color api > "$OUT_DIR/api-raw.log" 2>/dev/null || true
python3 "$(cd "$(dirname "$0")/../.." && pwd)/tools/log-analyzer/analyze_logs.py" \
  --input "$(cd "$(dirname "$0")/../.." && pwd)/tests/fixtures/sample-access.log" \
  --anonymize-ips \
  --auth-fail-threshold 3 \
  --format html \
  --out "$OUT_DIR/security-report.html"

echo "Demo complete! Outputs saved under $OUT_DIR/"
echo "  - Report:     $OUT_DIR/security-report.html"
echo "  - Prometheus: http://127.0.0.1:19090"
echo "  - Grafana:    http://127.0.0.1:13000/d/clearleaff-api-defense"
