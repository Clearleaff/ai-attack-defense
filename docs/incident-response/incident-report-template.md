# Post-Incident Security Report Template

**Incident ID:** `INC-YYYY-NNN`  
**Severity:** `Critical / High / Medium / Low`  
**Prepared By:** `<Role / Team>`  
**Date (`UTC`):** `YYYY-MM-DD`  

---

## 1. Executive Summary
- **Impact Summary:** *(Services affected, duration, data exposure confirmed vs unverified)*
- **Containment Status:** `Contained / Partially Contained / Open`

## 2. Verified Timeline (`UTC` and Local)
| Timestamp (UTC) | Identity / Component | Action Observed | Result | Confidence (`Confirmed / Strongly Supported / Possible`) | Evidence Source |
|---|---|---|---|---|---|
| `YYYY-MM-DDTHH:MM:SSZ` | `service/principal` | `action description` | `outcome` | `Confirmed` | `audit log ID / file path` |

## 3. Root Cause & Contributing Design Gaps
- **Initial Access Path:**
- **Privilege / Lateral Expansion Factor:**
- **Disproven Hypotheses:** *(Document controls or paths ruled out with evidence)*

## 4. Credential, IAM & Data Impact Summary
- **Identities / Tokens Rotated:**
- **Data Stores Audited:**
- **Backup Restoration Test Proof:**

## 5. Remediation & Verification Sign-Off
| Control | Owner | Target Date | Verification Proof (`Test / Command / Link`) | Status |
|---|---|---|---|---|
| Disable default accounts & enable MFA | | | | |
| Enforce metadata / network isolation | | | | |
| Verify BOLA & quota integration tests | | | | |
