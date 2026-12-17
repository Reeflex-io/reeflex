---
title: Hosted portal and Attest
description: >-
  Request a Reeflex pilot, sign in, register a gate, check signed evidence
  delivery, and generate and verify an Attest report.
---

# Hosted portal and Attest

Use the portal to see decisions from your own Reeflex deployment and prepare evidence for review. Your core evaluates actions locally. A connector sends signed records to the workspace.

[Sign in](https://app.reeflex.io/signin){ .md-button .md-button--primary }
[Request a pilot](https://app.reeflex.io/signup){ .md-button }

## Access your workspace

- **New organization** — select **Request a pilot** to open an email draft. Describe the resource you want to protect and the tool that accesses it. Public self-service signup and billing are disabled during the private pilot.
- **Invited user** — open the one-time link in your invitation. Check that you are on `app.reeflex.io` and that the invitation is valid. Choose **Continue to Reeflex** or **Register a passkey and continue**. Enter an authenticator or recovery code if prompted. Ask the sender for a fresh invitation if yours has expired.
- **Returning user** — [sign in](https://app.reeflex.io/signin) with your passkey or enter your work email and select **Email me a sign-in link**.

!!! note "Sample data"
    The **demo** gate illustrates the dashboard. Its sample records are excluded from usage, billing and Attest. You can choose **Remove sample data** without affecting your own gates. To test reporting, connect a real gate in a test environment.

## Connect a gate

1. Open [Gates](https://app.reeflex.io/app/gates). Give the deployment a recognizable name, choose its actual environment (`dev`, `staging` or `production`) and select **Register gate**.
2. Save all three values in a secret manager while they are visible. The **gate token** authenticates the connector, the **evidence key** identifies the gate and the **evidence signing key** signs records. Keep them separate from your core API credential. Never paste secrets into tickets or support emails.
3. Follow the [evidence connector guide](connector.md) on the core host. Mount the JSONL audit log read-only, persist the connector's state and use the gate token and **signing** key. Review the fields that leave your network before sending real data.
4. Send a harmless test request to **your own core**. Refresh Gates and check that **Last seen** updates and **Evidence received** increases. Find the same gate and decision in [Decisions](https://app.reeflex.io/app/decisions).

**Nothing arrived?** Confirm the core wrote the record, the connector can read the mounted file and its cursor advances. A `401` warrants checking the gate credentials. A local verdict can succeed while the audit write or delivery fails. Investigate gaps before generating a report.

**Approvals are optional.** To handle actions in [Holds](https://app.reeflex.io/app/holds), configure the connector's return path and [verified approvers](reference/configuration.md#verified-approvers) on the core. An approval recorded in the portal can still be refused by core. Confirm the result there and check the adapter's execution log separately.

## Check plan limits

See [Plan & usage](https://app.reeflex.io/app/usage) for your workspace's current allowances. These are the standard Free and Team limits.

| Per workspace | Free | Team |
| --- | ---: | ---: |
| Gates | 1 | 5 |
| Members | 2 | 10 |
| Decisions per month | 10,000 | 250,000 |
| Retention | 30 days | 90 days |
| New Attest reports per month | 1 | 4 |

Open an existing report under **Your reports** when you need another download. Reserve a new generation for a different period or newly received evidence.

## Review a report

1. Open [Attest](https://app.reeflex.io/app/attest). Under **New report**, choose a UTC period of up to 366 days. The end date is included. Check the gate and date range before choosing **Generate report**.
2. Select **Open PDF** for the executive overview and review priorities. An **Interim report** warning means the period was still open at generation. Later activity falls outside that snapshot. For a final review, wait for the period to close and reconcile delivery first.
3. Expand **Scope and completeness** in the portal. Compare gates reporting with gates registered and reconcile counts with local logs. A silent gate can mean missing records. An `allow` verdict alone cannot prove execution.
4. Review the **Gap worklist** with the operators responsible for each gate. Check the decision and approval history behind each finding. Keep the report, its hash and any follow-up evidence together.

Use **Download** to save **PDF** for review, **CSV** for tabular evidence, **MD** for the text report and worklist, or **JSON** for the full machine-readable package. CSV omits the detailed worklist.

Attest provides evidence for selected controls under NIS2 Article 21(2), DORA Article 9 and EU AI Act Articles 12 and 14. SOC 2 is mapped only. The report cannot certify security or compliance. See [Evidence for auditors](compliance/evidence-for-auditors.md) for the scope of each check.

## Verify the JSON package

Copy the **Report package hash** from the portal into a separate trusted record. Save the JSON download as `report.json`. Run this with Python 3 in the same directory and paste the recorded value, including `sha256:`.

```python
import hashlib
import json
from pathlib import Path

expected = input("Recorded package hash: ").strip()
report = json.loads(Path("report.json").read_text(encoding="utf-8"))
embedded = report.pop("report_hash")
canonical = json.dumps(
    report, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
).encode("utf-8")
actual = "sha256:" + hashlib.sha256(canonical).hexdigest()
if actual != embedded or actual != expected:
    raise SystemExit("Hash mismatch. Check the report and download it again.")
print("Report package hash matches.")
```

The hash covers the canonical JSON payload excluding `report_hash`. Formatting changes can alter a raw file checksum without changing this hash. A match confirms consistency with the recorded package. It cannot establish who produced the report, whether every event arrived or whether the underlying actions ran.
