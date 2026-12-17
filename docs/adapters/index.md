---
title: Adapters
description: >-
  An adapter turns a backend action into an Action Envelope and enforces the
  verdict. Claude Code, WordPress, n8n, MCP gateway — or write your own
  against the spec.
---

# Adapters

An adapter is the only backend-specific part of Reeflex. It has four jobs:
**intercept** the action before it runs, **normalize** it into an Action
Envelope, **enforce** the verdict (`POST /v1/decide`), and **audit** the
decision. Coverage depends on where the adapter runs. Route the
operations you want to protect through the adapter and restrict alternate routes.

| Adapter | Seam it intercepts | Placement | Status |
|---|---|---|---|
| **MCP gateway** | JSON-RPC `tools/call`, in front of any MCP upstream | Network boundary for proxied calls | Reference, conformance-tested — on PyPI (`pip install reeflex-mcp`) |
| **WordPress / WooCommerce** | `WP_Ability::execute()` (Abilities API) | Resource-side for intercepted abilities | Reference, release ZIP + WP.org queue |
| **n8n** | A gate node before a risky step | Source-side (in the workflow) | Published (`n8n-nodes-reeflex`) |
| **Claude Code** | PreToolUse hook (every tool call) | Source-side (in the agent) — protects you from your *own* agent | Reference, on PyPI |
| **Your own** | Anywhere you can intercept | Your choice | Build against the spec |

!!! info "Check bypass paths"
    Claude Code hooks and n8n nodes cover the tools or steps that invoke them.
    WordPress covers the Abilities API path. Direct database writes or custom
    endpoints can bypass it. A client can also connect directly to an MCP server
    and skip the gateway. Use [MCP doctor](../mcp-gateway.md) to check configuration drift.

## The adapters

- **MCP gateway (`reeflex-mcp`)** — a transparent MCP proxy in front of any MCP
  upstream: aggregates and namespaces every configured upstream's tools,
  intercepts `tools/call`, normalizes via declarative per-server mappings
  (filesystem/github/postgres starters) or a heuristic fallback, and enforces
  the verdict. Governs every caller that flows through it. Both stdio and
  streamable-HTTP transports; `setup`/`add`/`import`/`doctor` migrate and
  drift-check client MCP configs. On PyPI: `pip install reeflex-mcp`
  (requires Python 3.10+).
  [Repo](https://github.com/Reeflex-io/reeflex/tree/main/reeflex-mcp) ·
  [Full guide](../mcp-gateway.md)
- **WordPress / WooCommerce** — checks registered operations routed through the WordPress Abilities API.
  [Repo](https://github.com/Reeflex-io/reeflex/tree/main/reeflex-wordpress) ·
  [WooCommerce use-case](woocommerce.md)
- **n8n** — a community node (or a plain HTTP Request node) that calls
  `/v1/decide` and routes on the verdict.
  [Repo](https://github.com/Reeflex-io/reeflex/tree/main/n8n-nodes-reeflex)
- **Claude Code** — `pip install reeflex-claude`, then `setup` + `check`. The
  source-side case: it **also protects you from your own agent**, gating every
  tool call before it runs. Enforce or observe mode, fail-closed by
  construction. Honest limit: a hook the agent can disable is source-side —
  treat it as a strong default, not a sandbox.
  [Repo](https://github.com/Reeflex-io/reeflex/tree/main/reeflex-claude)
- **Writing your own** — implement the four responsibilities against the
  [Adapter Contract](https://github.com/Reeflex-io/reeflex/blob/main/reeflex-spec/SPEC.md).

---

*Full per-adapter pages (setup, environment variables, fail-closed proofs, and
the "what bypasses it" honesty notes) are being added under this section.*
