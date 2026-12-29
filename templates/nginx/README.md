# Defensive Nginx Security Templates

Modular, validated Nginx examples designed to stop or slow high-velocity scanners, credential stuffers, header spoofing, and payload amplification without breaking legitimate traffic.

## 1. Selecting Limits From Measured Traffic (No Arbitrary Numbers)

Never copy-paste production rate limits blindly:

1. Measure 7 days of normal traffic (`p95` & `p99` requests/sec per source IP and per endpoint family) using [the log analyzer](../../tools/log-analyzer/analyze_logs.py).
2. Set steady `rate=` to **`2x` your p99 legitimate client IP rate** on REST endpoints and a tight per-minute ceiling on `/auth/*`.
3. Choose `burst=` to absorb single-page asset fetches or initial mobile app sync spikes (`nodelay` prevents UI stutter until `burst` fills).
4. Set `client_max_body_size` from the largest legitimate endpoint DTO (`64k`–`1m` for login/JSON APIs; explicitly isolate multipart upload routes to `25m`–`60m`).

## 2. Included Configurations

| File | Purpose |
|---|---|
| `nginx.conf` | Base config, TLS guidance, privacy-preserving log format (omits `Authorization`/`Cookie`/raw query strings) |
| `conf.d/00-zones-and-maps.conf` | Rate-limit & connection zones, WebSocket `$connection_upgrade` map, JSON error handlers |
| `snippets/security-headers.conf` | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, CSP guidance |
| `snippets/trusted-proxy-realip.conf` | Restricted `set_real_ip_from` ranges preventing client `X-Forwarded-For` spoofing |
| `snippets/tls-hardening.conf` | TLS 1.2/1.3 strong ciphers, HSTS, OCSP guidance |
| `sites-enabled/public-website.conf` | Static/SSR website profile |
| `sites-enabled/rest-api.conf` | REST API + WebSocket compatibility + JSON `429`/`5xx` + tight timeouts |
| `sites-enabled/auth-endpoints.conf` | Auth endpoints with `limit_req_dry_run` workflow + `no-store` |
| `sites-enabled/file-upload.conf` | Isolated upload path with larger body size and streaming timeouts |
| `sites-enabled/reverse-proxy-internal.conf` | Backend app TLS upstream scrubbing untrusted `Forwarded` headers |

## 3. Dry-Run Calibration, Validation & Rollback

```bash
# Validate in isolated container before touching live hosts
docker run --rm -v "$PWD/templates/nginx:/etc/nginx:ro" nginx:1.27-alpine nginx -t
```

1. **Dry-Run First:** Leave `limit_req_dry_run on;` inside `auth-endpoints.conf` for 48 hours and watch `error.log` for `"delaying request, dry run"`. Flip to `off` once false positives are zero.
2. **Safe Reload:** Run `sudo nginx -t && sudo systemctl reload nginx` (never restart blindly over SSH without `nginx -t`).
3. **Instant Rollback:** Keep previous configs symlinked outside `sites-enabled/`; restore prior symlink and reload within seconds if a false positive appears.
