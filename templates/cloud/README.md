# Google Cloud Security Baseline (`templates/cloud/`)

This directory provides reusable GCP perimeter controls designed to complement **[Clearleaff/terraform-skills](https://github.com/Clearleaff/terraform-skills)** rather than duplicate its starter network and drift workflows.

## Reuse Map With `Clearleaff/terraform-skills`

| Capability | Recommended Upstream Reference (`Clearleaff/terraform-skills`) | Complementary Controls Here (`gcp-workload-perimeter/`) |
|---|---|---|
| Core Zero-Trust VPC, Private Subnets, NAT, Flow Logs | `examples/gcp-zero-trust-starter` & `terraform-network-security` | Environment-isolated `dev`/`prod` subnets + explicit `deny_all_egress` / PGA |
| Cloud Armor WAF & SSL Policy | `terraform-mtls-and-edge-waf` | Edge-free private compute tier paired behind your edge proxy |
| Drift Detection & Cron Plan | `.github/workflows/terraform-drift-cron.yml` | Read-only baseline checks + `tests/baseline.tftest.hcl` mock tests |
| Compute, IAM, Storage, Secrets, WIF, Audit, Budgets | `terraform-compliance-and-audit-logging` | Full wired module (`private compute + IAP + PAP bucket + SM + WIF + audit + budget alert`) |

## Key Design Notes

- **Budget Alerts Are Not Hard Caps:** `google_billing_budget` triggers threshold emails/PubSub events; it does not halt cloud spend by itself unless wired to an explicit circuit-breaker function.
- **No Secret Values in Terraform State:** Secret Manager resources declare containers and IAM accessors only; secret payloads are injected out-of-band.
- **Offline Testing Only:** Verify with `terraform fmt -check`, `terraform validate`, `tflint`, `trivy config`, and `terraform test` (`mock_provider "google"`) — no live GCP credentials required.
