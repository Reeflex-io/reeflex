---
title: Concepts
description: >-
  The Action Envelope, the base policy pack, allow / hold / deny, the
  fail-closed invariant, sessions and anti-fragmentation, and HIL / HOTL / AIL.
---

# Concepts

<div class="rf-definition" markdown>

A **decision firewall** evaluates the impact of a proposed action on a resource.
Reeflex can allow the action, hold it for approval or deny it. It considers
reversibility, blast radius, external effects and the session's prior activity.

</div>

A connected **adapter** turns the request into an Action Envelope and sends it
to **`POST /v1/decide`**. Core evaluates the envelope against OPA/Rego policy
and the session ledger. The adapter applies the result in enforce mode.
Direct paths around the adapter remain outside this check.

```mermaid
flowchart TD
    A["AI agent"] --> B["Adapter"]
    B -- "POST /v1/decide" --> C["reeflex-core (OPA/Rego)"]
    C --> D{Decision}
    D -- allow --> E["Action runs"]
    D -- require_approval --> F["Hold: your approver"]
    D -- deny --> G["Blocked, with a reason"]
    C -.-> H["Append-only audit record"]
```

*An enforcing adapter handles the verdict. Audit writes are best-effort.
See [Architecture](../architecture.md) for the request and hold lifecycle.*

## The core ideas

- **The Action Envelope** — verb + three risk axes (`reversibility`,
  `blast_radius`, `externality`) + magnitude + a stable `session_id`. The
  portable contract between any adapter and the engine.
  ([SPEC §2](https://github.com/Reeflex-io/reeflex/blob/main/reeflex-spec/SPEC.md))
- **The base policy pack (R0–R11, thirteen rule ids)** — deterministic allow / hold
  / deny with total precedence (`deny > require_approval > allow`). **R2, R3,
  R6 and R7 are gated on `production`**: in `dev` or `staging`, only R1, R4 and
  R5 apply to an action that is not declared `physical`. The physical rules
  R8–R11 arm only on `axes.externality: physical`: R9 and R11 in `production`,
  R8 and R10a in `production` and `staging`, none in `dev`. R0 holds — rather
  than denies — an action core could not classify, and R3, R8 and R10a are the
  refusals no approval can clear. See
  [how a verdict is reached](../architecture/diagrams.md#how-a-verdict-is-reached)
  for the whole ladder in one picture, or the
  [policy guide](../policy-guide.md) to change it.
- **Decisions** — `allow`, `require_approval` (hold), `deny`. The engine
  **fails closed**: if OPA is unreachable or a policy is ambiguous, the answer
  is `deny`, never `allow`.
- **Sessions & the cumulative ledger** — R5 accumulates four configurable
  budgets per `session_id` (deletions, money, outbound sends, objects touched),
  so multiple small actions can trigger a limit. This requires stable session
  IDs and a [shared, persistent ledger](../operations/index.md#deployment-limits).
- **Release scope** — physical rules R8–R11 are on `main` and absent from
  [v0.2.3](../reference/changelog.md).
- **HIL / HOTL / AIL** — a hold is resolved by an approver you designate: a
  human (HITL) or an agent you trust (AIL). The canonical definition lives in
  [why-reeflex.md#ail](https://github.com/Reeflex-io/reeflex/blob/main/docs/why-reeflex.md#ail)
  — these docs link it, never fork it.
- **What the base policy does *not* catch** — documented honestly rather than
  hidden.
  ([IMPACT-MODEL](https://github.com/Reeflex-io/reeflex/blob/main/reeflex-spec/IMPACT-MODEL.md#what-the-base-policy-does-not-catch))

[Try a decision](../getting-started/index.md) or [connect an adapter](../adapters/index.md).
