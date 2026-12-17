---
title: Operations
description: >-
  Check session budgets, local audit writes and evidence delivery from reeflex-core.
---

# Operations

## Deployment limits

- **Test the adapter.** Use enforce mode to exercise a deny, a hold and a core outage before directing real traffic through it. Observe mode permits the action.
- **Persist session state.** Use stable session IDs and a persistent ledger. Replicas with independent ledgers grant separate budgets. Check that they share the same underlying file and that the volume survives replacement. A `durable: true` flag alone cannot establish either property. See the [installation checks](https://github.com/Reeflex-io/reeflex/blob/main/INSTALL.md#the-session-ledger-must-be-shared-and-must-survive-a-restart).
- **Monitor evidence separately.** Audit writes are best-effort. Compare the adapter's execution history with `decisions.jsonl` and the records received by your destination. A decision can succeed even if a record never arrives.

## Evidence destinations

- [Hosted portal and Attest](../portal.md) — request pilot access, connect a gate and check a report.
- [SIEM export](../siem.md) — the structured syslog event Reeflex can emit
  for every decision (JSON or CEF), the severity map, and worked
  configuration examples for Splunk, QRadar, Wazuh, FortiSIEM, Graylog,
  Loki, Datadog, Logstash, Filebeat, Fluentd, and Kafka.
- [Evidence connector](../connector.md) — the published container that ships
  each decision from your engine's audit log to the Reeflex portal as signed
  evidence: configuration, what it sends and does not send, and how to verify
  delivery.
