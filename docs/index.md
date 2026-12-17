---
title: Reeflex documentation
description: >-
  Protect resources from risky AI actions with the Reeflex decision firewall.
  Try an API decision, connect an adapter, or turn signed evidence into an Attest report.
hide:
  - navigation
  - toc
---

<div class="rf-home" markdown>
<div class="rf-intro" markdown>
<div markdown>

<span class="rf-label">Decision firewall for AI agents</span>

# Protect your resources from risky AI actions

Reeflex evaluates requests that reach a connected adapter. Your policy can allow a change, hold it for approval or deny it based on its impact and the session's history.

<div class="rf-actions" markdown>
[Try a decision :octicons-arrow-right-16:](getting-started/index.md#try-a-real-decision-in-30-seconds){ .md-button .md-button--primary }
[Set up the portal](portal.md){ .md-button }
</div>

</div>
<aside class="rf-example" aria-label="Example policy decision">
  <div class="rf-example-head"><span>Example decision</span><span>POST /v1/decide</span></div>
  <div class="rf-example-body">
    <strong>Delete 200 products</strong>
    <dl>
      <dt>Environment</dt><dd>Production</dd>
      <dt>Reversibility</dt><dd>Irreversible</dd>
      <dt>Blast radius</dt><dd>Broad</dd>
    </dl>
    <div class="rf-result"><b>Hold</b> Approval required</div>
  </div>
</aside>
</div>

## Start with a task

<div class="rf-paths" markdown>
<div markdown>

:material-connection: **Connect an adapter**

Route tool calls through Reeflex. Start with Claude Code, MCP, WordPress or n8n.

[Choose an adapter :octicons-arrow-right-16:](adapters/index.md)

</div>
<div markdown>

:material-tune-variant: **Set a policy**

Explore the base rules R0–R7. R0 holds unclassified actions for review. Session budgets can change the next decision.

[Explore policy rules :octicons-arrow-right-16:](policy-guide.md)

</div>
<div markdown>

:material-file-check-outline: **Prepare an audit**

Check which gates reported, review gaps and verify a downloaded Attest report.

[Review evidence :octicons-arrow-right-16:](portal.md#review-a-report)

</div>
</div>

## Find a guide

<div class="rf-directory" markdown>

- **Build** <span>[Quickstart](getting-started/index.md) · [Use cases](use-cases/index.md) · [REST API](reference/rest-api.md) · [Action Envelope](reference/action-envelope.md)</span>
- **Operate** <span>[Deployment](operations/index.md) · [Configuration](reference/configuration.md) · [Verified approvers](reference/configuration.md#verified-approvers) · [Evidence connector](connector.md)</span>
- **Evaluate** <span>[Concepts](concepts/index.md) · [Architecture](architecture.md) · [Control coverage](compliance/evidence-for-auditors.md) · [FAQ](faq.md) · [Roadmap](roadmap.md)</span>

</div>

## Before you deploy

**Enforcement depends on the route.** Observe mode lets actions proceed. In enforce mode, test the adapter on the paths you need to protect and close any direct paths around it. Replicas need shared session state to apply one cumulative budget. Check [deployment limits](operations/index.md) before scaling.

**Check your version.** These docs follow [main](https://github.com/Reeflex-io/reeflex/tree/main). The [v0.2.3 release](https://github.com/Reeflex-io/reeflex/releases/tag/v0.2.3) does not include physical-impact rules R8–R11. Compare your core's `GET /healthz` response with the [changelog](reference/changelog.md).

</div>
