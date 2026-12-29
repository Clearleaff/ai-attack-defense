# Security Policy

## Scope & Ethical Boundaries

`Clearleaff/ai-attack-defense` provides **purely defensive** configuration templates, local telemetry analysis tools, synthetic monitoring demos, and security checklists intended for authorized systems owned or administered by the user.

This repository intentionally **does not** contain exploit payloads, credential stuffing utilities, automated offensive scanning tools, or attack bypasses.

## Supported Versions

| Version | Status |
|---|---|
| `main` (`0.1.x`) | Actively maintained |

## Reporting a Vulnerability

If you discover a security vulnerability inside this toolkit (for example, HTML injection in the log analyzer report generator, unsafe container defaults, or insecure CI configuration):

1. **Do not** open a public issue with exploit details before coordination.
2. Use GitHub Private Vulnerability Reporting on `Clearleaff/ai-attack-defense` (`Security` tab -> `Report a vulnerability`).
3. Include reproduction steps against synthetic fixtures, affected file paths, and expected safe behavior.

Maintainers aim to acknowledge reports within 72 hours and publish fixes with regression tests.
