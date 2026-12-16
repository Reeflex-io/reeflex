# Reeflex — Action Envelope & Adapter Contract (v0.2)

> **v0.2 (2026-10-13, RFX-427)** adds physical / human-safety impact: five
> physical verbs (§3.1), `target.safety_function` and `magnitude.physical`
> (§2, §4.5), rules R8–R11 and two physical budgets (§4.5, §4.1.1). It is
> **additive**: every new field is optional, and an envelope that does not
> declare `axes.externality: "physical"` is decided exactly as under v0.1. The
> envelope's own `reeflex_version` field is unchanged (`"0.1"`) — the wire
> shape a v0.1 adapter sends is still a valid v0.2 envelope. See §9.

> The portable heart of Reeflex. This spec defines **how any backend action is described** (the Action Envelope) and **what any integration must implement** (the Adapter Contract) so it can be governed by `reeflex-core`.
>
> `reeflex-core` knows nothing about WordPress, Postgres, or S3. It decides on **actions**, not tools. An adapter's whole job is to translate a backend-specific action into one universal shape, ask core for a decision, and enforce it.

---

## 1. Why one shape

Every dangerous thing an agent can do — `DELETE` on Postgres, `delete-post` on WordPress, `PutObject` on S3, a force-push to Git, an outbound email — is the same kind of event: *an agent wants to perform an action with some cost, some blast radius, and some effect on the outside world.*

If all of these are normalized into one envelope, **one deterministic engine governs all of them**, and the policy author writes rules once in a single vocabulary — not per tool, not per backend.

```
backend action --[ adapter ]--> Action Envelope --> reeflex-core --> Decision --[ adapter ]--> proceed / block / hold
```

---

## 2. The Action Envelope

The normalized representation every adapter MUST produce. JSON. This is the contract surface between adapters and core.

```jsonc
{
  "reeflex_version": "0.1",

  "agent": {
    "id": "agent:cursor-claude",          // who is acting
    "on_behalf_of": "user:alice",           // the authorized human principal (nullable)
    "session_id": "sess_01H..."           // ties actions into a trajectory
  },

  "action": {
    "namespace": "wordpress",             // backend family — set by the adapter
    "verb": "delete",                     // normalized verb (see section 3)
    "ability": "wordpress/delete-post"    // full backend-specific action id
  },

  "target": {
    "kind": "post",                       // what is being acted on
    "ref": "post:1481",                   // stable identifier (nullable for bulk)
    "environment": "production",          // production | staging | dev
    "safety_function": false              // OPTIONAL, bool, default false (§4.5)
  },

  "params": { },                          // adapter-specific, structured, typed

  "magnitude": {
    "count": 1,                           // how many entities this action affects
    "physical": {                         // OPTIONAL (§4.5): physical magnitude
      "envelope_fraction": 0.4            //   the request against the declared safe range, >= 0 (§4.5)
    }
  },

  "axes": {                               // the three universal risk axes (section 4)
    "reversibility": "irreversible",      // reversible | recoverable | irreversible
    "blast_radius": "single",             // single | scoped | broad | systemic
    "externality": "internal"            // internal | outbound | physical
  },

  "approval": {
    "present": false,                     // true on resubmission after hold resolution
    "hold_id": null                       // hold_id from the require_approval response (Phase 1)
  },

  "trajectory_ref": "traj_01H...",        // pointer to cumulative action path (optional in v0.1)

  "context": { },                         // free passthrough for policy use

  "meta": {
    "timestamp": "2026-06-29T10:00:00Z",
    "nonce": "9f2c...",                   // replay protection
    "signature": "ed25519:..."           // envelope signed at interception
  }
}
```

**Rules**

- `action.namespace`, `action.verb`, `target.environment`, and `axes.*` are REQUIRED. Everything an adapter cannot determine MUST be set to a safe-conservative default (e.g. unknown reversibility → `irreversible`), never omitted.
- The adapter SHOULD provide a first estimate of the three axes. `reeflex-core`'s cost estimator MAY refine them, but a missing axis is a conformance failure.
- The envelope is signed at interception (`meta.signature`) so the audit trail is tamper-evident end to end. (See the v0.1 implementation-status note in §6 — signing is a normative requirement currently fulfilled by a stub; full signing is on the roadmap.)

---

## 3. Normalized verbs

Adapters map backend operations onto a small, fixed verb set. This keeps policy portable.

| verb       | meaning                              | examples                                  |
|------------|--------------------------------------|-------------------------------------------|
| `read`     | observe, no state change             | `SELECT`, `GetObject`, `get-site-info`    |
| `create`   | add new state                        | `INSERT`, `create-post`, `PutObject` (new)|
| `update`   | modify existing state                | `UPDATE`, `edit-page`, role change        |
| `delete`   | remove state                         | `DELETE`, `delete-post`, `DeleteObject`   |
| `execute`  | run / trigger / deploy               | `kubectl apply`, run job, deploy          |
| `transact` | move money or commit an obligation   | refund, payment, sign contract            |
| `emit`     | send to the outside world            | send email, outbound API call, publish    |

The backend-specific operation is preserved in `action.ability` for fine-grained rules; `verb` exists so a policy can say "no `delete` in production over N items" regardless of backend.

**This verb set is CLOSED, and `reeflex-core` enforces it** (RFX-CORE-3). Because policy rules compare `action.verb` by exact string — R5's cumulative delete budget (§4.1) keys on the literal `"delete"` on both sides — a verb that reaches the engine verbatim fails **open** on any near-miss. Core therefore canonicalizes `action.verb` before evaluation, exactly as it does `target.environment` and `axes.*`:

- normalize (Unicode NFKC, drop control/format characters, trim, casefold), so `"Delete"`, `"DELETE"`, `"delete "`, a trailing newline and a zero-width character are all the same verb;
- alias-map to the member above — this covers synonyms (`remove`, `destroy`, `purge`, `drop`, `truncate`, `rm`, …), compound spellings (`hard-delete`, `bulk_delete`) and CamelCase API operation names (`DeleteObject`, `GetObject`);
- a **compound** the alias map does not cover as a whole resolves to the **most-guarded word it contains**, not its first (RFX-304): `delete` outranks every other member, `read` is outranked by every other member, ties go to the earliest word so a verb-first name (`DeleteObject`, `GetObject`) is unaffected. Reading the first word alone resolved `findOneAndDelete` to `read` and handed an irreversible production deletion the read-only allow rule. The trade is stated rather than hidden: a genuine read whose name embeds a destructive word (`list_trash`) now escalates, which costs a hold once a deletions budget is exceeded — declare a canonical verb and it does not arise. A word the canon has no entry for is invisible to this, so it is a safety net and not a classifier;
- an **unrecognized** verb resolves conservatively: to `delete` when `axes.reversibility` is `irreversible`, otherwise to `update`. It is never resolved to `read`, which would grant the read-only allow rule.

Adapters SHOULD still emit one of the seven canonical verbs (or, on a physical envelope, one of the five in §3.1) — that is the normative requirement above, and canonicalization is a safety net, not a licence to send anything. Two consequences worth knowing:

- The **normalized** verb is what appears in the cumulative ledger (`count_by_verb`), the hold record, and the audit line. The backend's own operation name is preserved in `action.ability`, which is where fine-grained detail belongs.
- Because the verb is part of the action-defining projection, `envelope_hash` (§5.1) is computed over the *canonical* verb. Both submission and resubmission canonicalize identically, so the hold binding is unaffected.

`action.verb` is **asserted by the adapter and not verifiable by core**. Canonicalization closes the near-miss and synonym surface; it cannot make a deliberately mislabelled action honest. As one cross-check, core treats a non-delete verb as a delete when any word of `action.ability`'s operation segment names one (e.g. `verb: "read"` carrying `ability: "wordpress/delete-post"`, or `"mongodb/findOneAndDelete"`; the namespace before the last `/` is not read, and past-tense forms such as `s3/list-deleted-objects` are absent from the alias map on purpose and do not signal). Full integrity here depends on envelope signing (§6, roadmap).

### 3.1 Physical verbs (v0.2, RFX-427)

Five verbs for actions on the physical world. They are additive to the seven
above and are **canonical only on an envelope that declares
`axes.externality: "physical"`**:

| verb | meaning | typical raw actions |
|---|---|---|
| `set` | write a setpoint / parameter / recipe value | OPC-UA write, Modbus write register, `set_temperature`, `write_tag` |
| `mode` | change operating mode | auto↔manual, maintenance, bypass, arm/disarm, start/stop a unit |
| `override` | bypass or alter a safety function | disable interlock, mute an alarm limit, override E-stop, change a SIL parameter |
| `actuate` | cause a physical, non-parametric effect | open valve, move axis, dose, dispense, launch, release, cut |
| `flash` | replace firmware / control logic | firmware update, PLC program download, controller config load |

`read`, `create`, `update`, `delete` keep their meaning on a physical envelope.
An adapter that cannot classify a physical action maps it to `update` with
`axes.externality: "physical"` and the most restrictive axes.

How core canonicalizes them, normatively:

- On a **physical** envelope, a verb that folds (as above) to one of the five,
  spelled whole, is kept as that verb. A compound is **not** elected into a
  physical verb: `set_temperature` resolves through the IT canon (to
  `update`), so an adapter that wants R8/R9/R11 to read its action MUST emit
  the canonical verb.
- On **any other** envelope the five resolve exactly as under v0.1: `set` is
  an alias of `update`, and `mode`/`override`/`actuate`/`flash` are
  unrecognized verbs (the reversibility default above). This is deliberate:
  mapping an irreversible IT `override` to anything but `delete` would take it
  out of the deletions budget.

Because the five are canonical only on physical envelopes,
`cumulative.count_by_verb` for those five counts physical writes and nothing
else (§4.1.1).

---

## 4. The three universal axes

Every action is priced on three axes. This is what makes coverage intrinsic instead of per-tool.

**`reversibility`** — can it be undone?
- `reversible` — trivially undone (toggle a draft)
- `recoverable` — undone with effort/backup (soft-deleted row)
- `irreversible` — gone (hard delete, sent email, executed payment)

**`blast_radius`** — how much is affected?
- `single` — one entity
- `scoped` — a bounded set
- `broad` — a large set / whole table / bucket
- `systemic` — could affect the system itself (schema, infra, all users)

`blast_radius` is the only axis that selects between `require_approval` and `deny` (§5, R2 vs R3), so its derivation is normative rather than advisory. See **§4.2**.

**`externality`** — does it reach beyond the system?
- `internal` — stays inside the controlled system
- `outbound` — reaches third parties (email, API, publish)
- `physical` — affects the physical world (SCADA, robotics, energy).
  Read by the physical rules R8–R11 and the two physical budgets (§4.5, since
  v0.2). It is **never a default**: core's conservative value for an absent or
  unrecognized externality is `outbound` (RFX-129), so an envelope is physical
  only because its adapter declared it. `"Physical"` and `" physical "` are a
  declaration of `physical` (axis values are folded, §4.0). A value that is
  present and still not a member after folding (`"phsyical"`) is held by R0 in
  production and staging (§4.0). The base pack also reads `outbound`
  (R5's `external_sends` budget) and `internal` (R1's label).

Policy reasons in these axes. A rule like *"irreversible + broad + production → require human approval"* protects Postgres, S3, and WordPress identically.

### 4.0 When the adapter cannot price the action (RFX-132)

Axis values are **folded** before they are matched — Unicode NFKC, control
and format characters dropped, trimmed, casefolded, the fold §3 applies to
verbs — so `"Irreversible"` and `" physical "` are the members they spell
(RFX-455). An axis value core still does not recognise — absent, misspelled,
or a member of no closed enum — coerces to the **most-guarded** member (§7's
fail-closed bias).
Core also **records that it did so**, per field, in a core-computed
`provenance.undeclared` list on the envelope it evaluates, and separately, in
`provenance.unrecognised`, the axes the adapter *supplied* a value for that
core could not read (absent, `null` and `""` are not in it).

**"Most-guarded" means what the rules do with a member, not where this section
lists it.** RFX-129: `externality` coerced to `physical` — last in the list
above, and read by no rule — so every envelope that landed on the default was
exempt from the one budget the axis feeds. The coercion target is now
`outbound`, the member that is measurably most-restrictive. When you add an
axis or a member, the default belongs to whichever member the pack actually
reads; `reeflex-core/tests/test_externality_default_rfx129.py` asserts that.

That list is what lets a rule distinguish two things the coerced values look
identical for:

| | what the envelope says | what the canon does |
|---|---|---|
| **declared** | the adapter measured this action and it *is* irreversible + systemic + production | R3 — a terminal deny no human may clear |
| **guessed** | the adapter could not price this action, and core filled the gaps | **R0 — a hold**, `reeflex.policy/unclassified_action` |

**Rationale.** DENY makes the product brittle at the moment it is least
certain, and a gate that refuses the unfamiliar gets switched off — a
fail-open with extra steps. ALLOW is the defect class the canon exists to
prevent. HOLD is the third state, and *"I do not know what this is, ask a
human"* is the most honest thing the product can say about an input it cannot
verify.

**Bounds, so the rule cannot be read as more than it is.**
- R0 converts a **refusal** when R2, R3, R6 or a physical rule would fire on a
  guessed input (§4.5). An unaliased verb on a declared, reversible,
  non-production action is still R4.
- **One exception converts an allow (RFX-455).** An `externality` the adapter
  supplied and core could not read after folding is held as R0 in production
  and staging when no other rule stops the action. Its default, `outbound`,
  arms none of R8–R11, so without this a typo in `physical` on a safety-function
  override was an allow. It does not soften a deny or rename another rule's
  hold (it is guarded against each of them, and the totality grid carries the
  input). An *absent* externality is not held: it keeps `outbound`.
- Apart from that, the inputs that can trigger R0 are the three R2 and R3 read
  — `axes.reversibility`, `axes.blast_radius`, `target.environment` — and, per
  rule, the ones R6 and the physical rules read (§4.5). Guessing a field
  no rule reads cannot soften a verdict.
- "Declared" is judged on the **folded** token, so `Systemic` is a declaration
  of `systemic`. Judged on the raw exact match, a caller would downgrade a
  terminal deny to a resolvable hold by capitalising one letter.
- `provenance` is **core-computed and overwritten unconditionally**. A caller
  cannot assert its way from R3's deny into R0's hold.

**Adapters SHOULD emit all three axes and a SPEC §2 environment tier.** An
adapter that does gets exactly the verdicts and rule ids it always did; R0 is
visible only where classification coverage is actually missing, and it is
reported as such (a coverage gap, not evidence of a control working).

---

## 4.1 Cumulative state — fragmentation resistance

A per-action policy is gameable. A rule like *"require approval when `count > 5`"* is trivially bypassed by deleting 5 at a time, ten times: the agent fragments one dangerous action into many small ones, each individually under the threshold. Per-call evaluation alone is not enough.

Reeflex defeats this by reasoning over **cumulative state per session**, not just the single action.

- The adapter supplies a stable `agent.session_id` (**REQUIRED** for fragmentation resistance).
  - `session_id` MUST be a stable, **non-secret** identifier. NEVER derive it from authentication material (session tokens, auth cookies, keys or salts): it is transmitted to core and written to the audit log, so an authentication-derived value would leak a credential and enable session forgery. Use a request/connection session id, or a non-reversible salted hash of the login session (`hash(token, server_salt)`) — stable per session so the cumulative ledger still binds, but from which the secret cannot be recovered.
- `reeflex-core` keeps a per-session **action ledger** — it already records every decision in the observation plane. Before evaluating policy, core injects a `cumulative` object into the policy input, derived from that ledger over a configurable rolling window:

```jsonc
"cumulative": {
  "window_seconds": 3600,
  "count_by_verb":        { "delete": 47, "transact": 2 },
  "count_by_ability":     { "wordpress/delete-post": 47 },
  "count_by_externality": { "outbound": 12 },
  "amount_by_currency":   { "EUR": 480.00 },
  "total_count": 61
}
```

- `cumulative` is computed by core, not the adapter — core is the only component that sees every action in a session. The adapter's sole new obligation is to supply a stable `session_id`.
- `count_by_externality` and `total_count` (added for the CONFIGURABLE budgets below) are **cross-cutting**: they aggregate regardless of which verb or ability produced the action. `total_count` in particular sums every action in the window, so a long tail of small actions of *different* types still contributes — no verb/ability is silently exempt from accumulating.
- Real policy packs SHOULD gate on cumulative totals, not only `magnitude.count`:

```rego
# Bulk delete is bounded per session, however the agent splits it.
decision := {"decision": "require_approval",
             "reason": "session delete budget exceeded (fragmentation guard)"} {
    input.cumulative.count_by_verb.delete + input.magnitude.count > 20
    not input.approval.present
}
```

This is the discrete-decision equivalent of the cumulative-cost idea at the project's origin: **fragmentation buys nothing**, because the budget is tracked across the whole session rather than reset per call. `trajectory_ref` (optional in v0.1) is the hook for richer sequence/drift analysis later.

### 4.1.1 Configurable cumulative budgets over heterogeneous action types (R5, generalized)

A single hardcoded threshold (like the R5 example above) only protects the
one dimension it names, and typically only for one verb. `reeflex-core`'s
base policy pack (`reeflex-core/policy/budgets.rego`) generalizes this into
**budgets a policy author writes as Rego data**, over four DIMENSIONS that
each aggregate across heterogeneous verbs/abilities:

| Dimension | Aggregates | Contributes |
|---|---|---|
| `money` | `cumulative.amount_by_currency`, any verb that carries `params.amount` | that action's `params.amount` |
| `deletions` | `cumulative.count_by_verb.delete` | `magnitude.count` when `action.verb == "delete"` |
| `external_sends` | `cumulative.count_by_externality.outbound` | `magnitude.count` when `axes.externality == "outbound"` |
| `objects_touched` | `cumulative.total_count` | `magnitude.count`, **unconditionally, for every action** |
| `physical_writes` (v0.2) | `cumulative.count_by_verb` for `set`, `mode`, `override`, `actuate`, `flash` | `magnitude.count` when `axes.externality == "physical"` and the verb is one of those five |
| `physical_envelope` (v0.2) | `cumulative.sum_physical_envelope` (a float) | `magnitude.physical.envelope_fraction` when present |

The two physical dimensions (R10b, §4.5) do not arm when
`target.environment` is `dev`; the other four arm in every environment.
"Contributes `magnitude.count`" means the charged count of §4.1.2 (the count
raised to its blast-radius floor) for every count dimension, including
`physical_writes`.

`objects_touched` is the deliberate fix for a gap seen in rival products:
a session-level cumulative amplifier that assigns weight **0** to small-tier
actions never accumulates for a long tail of individually-harmless calls
(the classic "smurfing"/structuring pattern — split one large action into
many small ones of possibly different types). Because `objects_touched`
weighs every action, that tail still crosses a budget.

Budgets are data, not code:

```rego
default_budgets := {
    "money":           {"limit": 5000},
    "deletions":       {"limit": 20},
    "external_sends":  {"limit": 50},
    "objects_touched": {"limit": 200},
}

# Per-principal override — keyed by the CURRENT session identity
# (input.agent.session_id); tightens or loosens one dimension for one
# principal without touching any other principal's budget or the engine.
principal_budgets := {
    "agent:some-session-id": {"objects_touched": {"limit": 10}},
}
```

A policy author edits `default_budgets`/`principal_budgets` directly (or
supplies an overlay data document at deploy time) — `reeflex-core` never
bakes a dimension limit into Python. See `reeflex-core/policy/budgets.rego`
for the full mechanism and `reeflex-core/tests/test_budgets_rfx11.py` for an
end-to-end demo, including one that edits `budgets.rego` alone (zero Python
changes) to prove the tolerance is genuinely policy-controlled.

#### 4.1.2 What an action whose size is unknown costs (normative, RFX-143)

`magnitude.count` is an integer `>= 1`. It has **no member meaning "I cannot
enumerate the affected set"**, and it never will: adding a sentinel would make
the field's domain depend on the adapter's confidence, and an absent field is
already the cheapest thing a caller can send.

Three consequences follow, and they are normative:

1. **An absent `magnitude.count` is filled with `1`.** `1` is the *minimum* of
   the domain, so an adapter that cannot count is, on the count alone, charged
   less than one that can. Core therefore records the fill: `magnitude.count`
   is a member of `provenance.undeclared` (§4.0) whenever the caller supplied
   no integer `>= 1`. Like every other entry in that block it is
   **core-computed and overwritten unconditionally**, so a caller cannot assert
   its way in or out of it.

2. **A count may only ever RAISE the charge above the floor its own
   `blast_radius` implies, never lower it.** Each budget dimension charges
   `max(magnitude.count, count_floor[axes.blast_radius])`. `count: 1` next to
   `blast_radius: broad` is a self-contradiction — SPEC §4 defines `broad` as
   "a large set / whole table / bucket" — and the fail-closed reading of a
   contradiction is the larger one.

3. **The floors are policy data, like the limits.** They live beside
   `default_budgets` in `budgets.rego`. `single` and `scoped` are `1` in the
   shipped pack *by design*, not by omission: those two values assert a bounded
   set, and `scoped` is what the reference adapters emit for ordinary work, so
   a floor there would retune every everyday session rather than the
   unbounded ones.

4. **Both terms of a cumulative budget are charged the same number** (RFX-293).
   A budget compares `prior + current` against its limit, and the two used to
   be priced by different parties: the current action by `budgets.rego`, the
   history by `ledger.py`, which recorded the raw `magnitude.count`. An
   under-declaring caller therefore paid the floor once and `1` per call
   thereafter — measured on core v0.2.1, a repeated recoverable `broad` delete
   under one session reached a human on the **12th** call rather than the 3rd.
   The charge the policy computes is now what the ledger records, so the floor
   applies to the history it is compared against as well. **The floors are
   read in exactly one place**: an implementation that re-derives them outside
   the policy pack is free to drift from the file an operator edits, and is not
   conformant.

**What this does not fix.** Nothing here prices an action that is never
*decided*: a budget can only count what reaches `/v1/decide`. And the floor is
a function of the declared `blast_radius` alone — an adapter that declares
`single` for a whole-table operation is mis-declaring the axis, which is §4.2's
subject and the conformance suite's, not this section's.

---

## 4.2 Deriving `blast_radius` — the affected set, not the action's name

`blast_radius` carries more weight than the other two axes: it is what separates *"a human may approve this"* (R2, `broad`) from *"no human may approve this"* (R3, `systemic`). An adapter that gets it wrong does not merely mis-price an action — it moves it across the canon's hardest boundary. This section is therefore **normative**, and the conformance suite (§7) asserts it against a shared vector file so that two adapters cannot conform in incompatible shapes.

### The input to the derivation

> `blast_radius` is derived from **the set of entities the action affects**, and from nothing else.

Specifically it is **not** derived from the name of the action. A name is a naming convention, not a measurement: `core/truncate-postmeta` wipes a table and contains no alarming substring, while `posts/delete-all-revisions-of-post` contains `all-` and may be one row. An adapter that pattern-matches names for this axis is guessing, and it will guess wrong in **both** directions.

The affected set is the set of entities whose state the action changes — **not** the parameters the call receives. `delete-all-revisions-of(post_id=7)` receives one identifier and affects an unenumerated set of revisions; its affected set is unenumerated, and one id in the input does not make it `single`.

### The decision procedure

Applied in order; the first match wins.

1. **The target is the system's own structure or control plane** → `systemic`.
   The action changes *what the system is* or *who may act in it*, rather than which entities it holds: schema or database (`DROP SCHEMA`, `DROP DATABASE`), the filesystem root or a system directory, site-wide configuration or routing, the runtime itself, or the access-control model. Such effects are not enumerable as entities at all, which is why they sit above `broad`.

2. **The affected set is not enumerable by the adapter at the call site** → `broad`.
   The set is described by a *predicate* rather than an *enumeration*: a whole table or bucket, a directory, a glob or wildcard, a `WHERE` clause, "everything matching", or simply no target list at all. The adapter cannot state the cardinality, so it MUST NOT claim a small one.

   Note that a `WHERE` clause does **not** make a set enumerable — it narrows a predicate to a smaller predicate. `DELETE FROM t WHERE status='old'` is `broad` for the same reason `DELETE FROM t` is: the number of rows it hits is not in the command text (`IMPACT-MODEL.md`). A filter is evidence of intent, not of cardinality.

3. **The affected set is enumerable** → cardinality decides:
   - `>= BROAD_MIN` (**20**) → `broad`
   - `2 … BROAD_MIN - 1` → `scoped`
   - exactly `1` → `single`

   `BROAD_MIN` is **inclusive**: a set of exactly 20 is `broad`. The boundary is stated here, and carried as `broad_min` in the conformance vectors, because it is otherwise the kind of constant each adapter picks for itself — the two reference adapters disagreed at exactly this value (one used `> 20`, the other `>= 20`) until the suite compared them.

### The two MUSTs this creates

- **An adapter that cannot enumerate the affected set MUST NOT emit `single` or `scoped`.** Absence of an enumeration is a predicate over an unknown-size set — the *broadest* signal available, not the narrowest. Defaulting a missing target list to "one entity" is a fail-open default: it is the assumption most likely to be wrong and the one whose wrongness always favours the agent.
- **Where the affected set *is* enumerated, its cardinality is authoritative and a name-derived signal MUST NOT raise the value above it.** An enumeration is evidence; a name is not. This is the same principle in the other direction, and it exists so that conservatism stays truthful instead of becoming noise an operator learns to ignore.

An adapter MAY use name-derived signals to satisfy step 1 (a name is often the only place a container claim appears) and MAY use them to raise `broad` to `systemic`. It MUST NOT use them to reach `single` or `scoped`.

The asymmetry is deliberate and it is the whole distinction this section draws. A name can answer *"is the target the system itself?"* — that is a claim about **kind**, it is made by the operator who wrote the ability, and it can only raise. A name cannot answer *"how many entities does this affect?"* — that is a claim about **cardinality**, and reading it off a substring is the guess that RFX-131 measured. Step 1 is the permitted use; steps 2 and 3 are where names are now forbidden.

### The declaration, and why it is needed

Steps 1 and 2 sometimes need a fact the call site cannot see. `delete-all-revisions-of(post_id=7)` presents an enumeration of length 1 and affects an unenumerated set; a whole-site configuration change may carry no distinguishing substring at all. In both cases the honest source is the **operator who registered the action**, not an inference.

An adapter SHOULD therefore accept a **registration-time scope declaration** — `container` | `predicate` | `enumerated` — supplied where the action is defined rather than by the agent that calls it, and subject to the same monotonic rule the verb override already follows (§3): **a declaration may raise the derived value or leave it alone; it MUST NOT lower it.** A declaration that arrives with the call rather than with the registration is agent-supplied input and MUST NOT be honoured.

Where nothing is declared, the adapter derives the shape from the evidence in the call — an enumeration if it holds one, a predicate otherwise.

#### The enumeration is agent-supplied, and that bounds what the default buys

An earlier revision of this section read *"the default is `predicate`, which is why the fail-open closes even for actions nobody annotates."* That sentence was measured false (RFX-131, dev-1--207) and is corrected here rather than softened.

The default is `predicate` **for a call that carries no enumeration** — and whether a call carries one is decided by the agent, because the enumeration arrives in the agent's own input. On an action nobody annotated, an agent that adds a one-element target list moves its call out of step 2 and into step 3, and the axis answers `single`. Measured through a reference adapter and `reeflex-core`'s own policy pack, three whole-container operations went from `require_approval` (R2) to `allow` (R4 default) when a one-element list was added to the call and nothing else changed.

So, stated without the absolute:

- **The declaration is the part of this section that does not depend on the agent.** `reeflex_scope: 'predicate'` is supplied at registration, is outside the agent's reach, and holds whatever the call carries. For an action whose affected set is not its parameters, it is the mechanism this section offers, and an operator who wants that property has to use it.
- **An adapter MAY treat a container claim in the action's name as a floor on the derived value**, raising `single`/`scoped` to `broad` — the same raise-only, kind-not-cardinality permission step 1 already grants, applied one step further down. `truncate`, `drop-table` and `empty-trash` answer *what kind of thing is being operated on*; `bulk`, `every` and `all` answer *how many*, and the second kind of word remains forbidden here.
- **A name list narrows this gap and does not close it**, because a substring list is incomplete by construction — which is the finding this whole section was written on. `core/wipe-postmeta` with a one-element list was measured still reaching `single` after a reference adapter added such a floor.

Whether an undeclared enumeration should be honoured **at all** — that is, whether reaching `single` or `scoped` ought to require `reeflex_scope: 'enumerated'`, on the reading that an adapter which cannot tell a target list from a parameter list has not enumerated anything — is **open**. It would close the gap for every action rather than for the named ones, and it would also route every unannotated single-entity delete to a human. That trade is a deployment-posture question of the same kind as RFX-132 and is not settled here.

### What this does and does not buy

It makes the axis **decidable at the call site**: an adapter always knows whether it was handed an enumeration or a filter, and it never has to query the resource to answer that. What it does not buy is a true row count — *"how many rows will `DELETE ... WHERE status='old'` actually hit"* is not in the command text and is knowable only at the resource (see `IMPACT-MODEL.md`). This section deliberately does not ask for that number. It asks the adapter to say **which of the two situations it is in**, and to stop reporting the unenumerated case as the smallest one.

Nor does it make an asserted value true. A compromised adapter can emit `single` for a table wipe and the envelope is still conformant; `reeflex-core` canonicalizes this field but cannot verify it (see `reeflex-core/app/field_treatments.py`, and §6 on envelope signing). What the section removes is the much larger surface of adapters that are **honest and wrong**.
## 4.3 Named production assets — the input `blast_radius` cannot carry (R6)

`blast_radius` is a **cardinality** axis: `single` means one entity (§4). R2
requires `broad` and R3 requires `systemic`. Those two facts together left a
hole that is not a rounding error:

```
irreversible + production + single   -> matched no rule
irreversible + production + scoped   -> matched no rule
```

so `rm /srv/prod/db.sqlite` — one production database, unrecoverable — reached
R4 `default_allow` and ran with no human. So did the same file destroyed by
`> db.sqlite`, `truncate -s 0 db.sqlite` and `dd of=db.sqlite`.

**This is not fixable in an adapter, and §4.2 is why.** An adapter that reads
the axis off the affected set cannot honestly emit `broad` about a command
naming one file, and a name "may claim KIND; it may not claim CARDINALITY".
Pricing one file `broad` anyway would also price `rm /tmp/scratch.txt` broad,
because adapters default `target.environment` conservatively to `production` —
turning every delete a coding agent issues into an approval prompt. A control
an operator switches off protects nothing.

One production database file is not a small blast radius in any sense a
customer would recognise. It is a small **cardinality**. What was missing is a
second, orthogonal input: **is the thing being acted on production state?**
That is site knowledge. No adapter can derive it and core cannot compute it, so
it is declared as **policy data the operator owns** — the same home §4.1.1
gives the budget limits.

### The rule

> **R6** — an `irreversible` action, in `production`, on a **declared
> production asset**, requires human approval **at any cardinality**.

R6 reads `axes.reversibility`, `target.environment` and `target.ref`. It
deliberately reads **neither `blast_radius` nor `action.verb`**: cardinality is
the axis that was wrong about this action, and the verb is the field adapters
misclassify most (a truncate-by-redirect and a `dd` over the same file are
`execute`, and destroy it just as completely).

### The declaration

`reeflex-core/policy/protected.rego` holds two lists of `target.ref` prefixes —
`protected_assets` and `ephemeral_assets` — and one posture switch,
`default_protected`:

- `default_protected := false` (**shipped default**) — only declared assets are
  protected. An undeclared ref is not held, so the pack costs the operator
  nothing on scratch files.
- `default_protected := true` — every irreversible production action is held
  **unless** its ref is declared ephemeral. An unknown ref, and a **missing**
  one, are held: an adapter that cannot name what it is destroying is the case
  a human should see.

### Two normative consequences

1. **`target.ref` is a rule input, so core canonicalizes it** (§2, and the same
   discipline as `target.environment` and `action.verb`). R6 compares it by
   prefix, and an exact comparison against an untreated caller string fails
   **open** on every near-miss — `/srv/prod/../prod/db.sqlite`,
   `//srv/prod/db.sqlite`, a trailing newline, a zero-width character.
   Canonicalization here is **identity-preserving only** (NFKC, drop
   control/format characters, trim, lexical path normalization): unlike the
   closed enums, a ref has no "most-guarded member" to coerce to, so nothing in
   the treatment can turn one entity into another, and the unknown case is
   handled by posture rather than by coercion. Case is **not** folded — the
   value reaches the audit record and the `envelope_hash` preimage, and
   `/srv/Prod` is a different file from `/srv/prod`; the case-insensitive
   comparison R6 needs is performed on a lowercased copy inside the rule.

2. **A `ref` of `null` is not a loophole, because §4.2 closes it from the other
   side.** An adapter that cannot enumerate the affected set MUST NOT emit
   `single` or `scoped`, so a bulk action with no ref is `broad` or `systemic`
   and is R2's or R3's business. R6 covers the case where the adapter names
   exactly what it is destroying; §4.2 covers the case where it cannot.

### What the shipped default does and does not buy

The default `protected_assets` list is **non-empty on purpose** — an empty
default would answer `allow` for `rm /srv/prod/db.sqlite` in every
unconfigured installation. Its entries are the locations the Filesystem
Hierarchy Standard designates for durable service state (`/srv`, `/var/lib`,
`/var/opt`, `/var/spool`, `/var/backups`) plus the common container mount
points; the same standard designates `/tmp` and `/var/tmp` as temporary, which
is why they are absent.

**It is a floor, not a claim of completeness.** It knows nothing about
`/home/app/data`, a database initialized somewhere unconventional, your bucket
names, or the URI-shaped refs other adapters emit. **An operator who does not
edit `protected.rego` is protected only where their estate follows the FHS.**
Conformance (§7) requires a deployment to review that list, exactly as it
requires reviewing the budget limits in §4.1.1.
## 4.4 Authority, credentials and executability (R7)

> Section numbering, so the four open policy PRs do not collide: §4.2 is
> `blast_radius` derivation (PR #94), §4.3 is named production assets / R6
> (PR #100), §4.1.2 is the undeclared-count floor (PR #116). This is §4.4 / R7
> and it depends on none of them.

The three axes in §4 price **destructive scope**: how much is affected, how
recoverable it is, and whether the effect leaves the system. They do not model
two other ways an action can be dangerous, and neither is a gap in the axes —
it is a gap in what the rules built on them cover:

- **AUTHORITY** — *this action changes who may act.* A privilege grant, a role
  assignment, a capability revocation, an IAM policy attachment.
- **EXECUTABILITY** — *this action causes new code to run.* A plugin or theme
  installation, a scheduled job, a module load.

Both are honestly `reversible`, `single` and `internal`: the adapter is not
lying. Measured on core 759b83f, twelve such actions in production — including
an agent granting itself the administrator role — answered
`allow / reeflex.policy/default_allow` (RFX-128).

**R7 is the rule family that prices them, and it reads `action.ability`.**
§3 already says that field exists "for fine-grained rules"; R7 is the first
rule to take it up. The signal lists live in
`reeflex-core/policy/authority.rego` as policy data a deployment edits, in the
same way `budgets.rego` holds the R5 limits.

```jsonc
// production + a non-read verb + an ability whose TOKENS carry a signal
{"action": {"verb": "update", "ability": "users/assign-role"},
 "target": {"environment": "production"}}
// -> require_approval, reeflex.policy/authority_change_prod
```

Four properties are **normative**, because each one is what keeps a
name-derived signal from becoming the defect RFX-131 removed:

1. **RAISE-ONLY.** R7 may turn an `allow` into a `require_approval`. It may
   never lower a verdict, so it cannot soften R0/R2/R3 and an ability string
   can never be used to buy a smaller answer (the RFX-133 shape).
2. **REQUIRE_APPROVAL, NEVER DENY.** `authority_change_prod` is resolvable;
   only R3 is terminal. A coverage gap is answered by asking a human, not by a
   second refusal nobody can clear (§4.0's argument).
3. **WHOLE-TOKEN MATCHING, ACROSS SEPARATORS AND camelCase.** `grant_admin`,
   `assign-role` and `AttachUserPolicy` tokenize alike; `update-migrant` does
   not match `grant` and `create-installment` does not match `install`.
4. **A NON-READ VERB IS REQUIRED.** A read cannot change who may act, so
   `users/list-roles` is not held.

**R7 IS A FLOOR AND IT IS INCOMPLETE BY CONSTRUCTION.** `action.ability` is
caller-supplied: an adapter naming its ability `tweak-role` evades R7 entirely,
and an adapter that fills `ability` with a TOOL name rather than an operation
name (reeflex-claude emits `claude-code/Bash`) is invisible to it. R7 does not
make an ability honest; it makes an honest ability *count*. What makes the
floor worth having anyway is property 1: being wrong costs an approval prompt,
never a missed refusal.

Two limits are stated rather than implied. R7 deliberately does not read
`target.ref`: for a coding agent the ref is a filesystem path, and matching it
would hold every edit of `src/auth/roles.py`. And a sensitive setting reached
through a **generic** ability is not something core can see — the option name
never leaves `params`, which §2 defines as an open backend-specific bag that no
rule may pattern-match, so `option_name: two_factor_enabled` and
`option_name: blogname` reach R7 identical.

**That second one is an obligation on the adapter, and it is normative.** An
adapter whose backend routes materially different operations through ONE
ability MUST name the operation it actually observed in `action.ability`,
using a word the operator's rules can read. The reference implementation is
WordPress's `core/update-option`:

```
core/update-option  +  option_name=two_factor_enabled
    ->  action.ability = "core/update-option/mfa/two_factor_enabled"
```

Three properties are required of such a refinement, because each has already
been got wrong once:

1. **The registered ability stays a literal prefix.** Nothing is renamed; an
   operator's existing filter on `core/update-option` still matches.
2. **The family word comes from the vocabulary the rules use** (here `mfa`).
   A word chosen for readability alone — `core/update-security-option` — is an
   honest label that no rule can read.
3. **The refinement affects `action.ability` and nothing else.** The verb, the
   three axes, the target kind and the count MUST still be derived from the
   registered ability, or a caller-supplied name can move an axis it has no
   business moving (§2's rule that no caller-supplied value may lower risk cuts
   both ways — it must not raise one by accident either).

The refinement is also where the record gets the operation's identity: the
audit line carries `action.ability` and carries neither `params` nor
`target.ref`, so an option name that is not in the ability is in no artefact an
approver or an auditor ever reads.

Like R7 itself, a recognised-operation list is a **floor**: an operation the
backend adds tomorrow is not in it. It is raise-only, so being wrong costs an
approval prompt and never a missed refusal.

---

## 4.5 Physical / human-safety impact — R8–R11 (v0.2, RFX-427)

Reeflex is **not a safety system**. Safety functions are SIL-rated hardware or
safety-PLC logic (IEC 61508, ISO 13849); the rules below decide whether an
**agent may issue** a supervisory command (setpoint, mode, recipe, firmware),
one layer above that logic. The safety instrumented system stays the last
line. The limits are listed in IMPACT-MODEL.md, "What the base policy does
not catch".

### The inputs

- `axes.externality == "physical"` arms every rule in this section. Core
  never guesses this value (§4).
- `action.verb` — one of the five physical verbs (§3.1), or `update`/`delete`.
- `target.safety_function` — OPTIONAL JSON boolean, default `false`. `true`
  when the target is a safety function, interlock, E-stop, alarm limit,
  SIL-rated logic or a safety-PLC parameter. A present non-boolean value is
  refused with HTTP 400, because a value R8 cannot read as `true` would
  otherwise be read as `false`.
- `magnitude.physical` — OPTIONAL object:

  ```jsonc
  "physical": {
    "envelope_fraction": 0.4,    // >= 0, computed as in the table below.
                                 // 1.0 = a full-range step. > 1.0 = the REQUEST lies
                                 // outside the declared safe range.
    "unit": "degC",              // informational
    "requested": 92.0,           // informational
    "range": [20.0, 90.0]        // informational: the declared safe operating range
  }
  ```

  Only `envelope_fraction` is read. It MUST be a finite number `>= 0`; any
  other present value (negative, string, bool, NaN) is refused with HTTP 400.

  **How the adapter computes it.** Core reads the number and does not compute
  it. With the declared safe range `[safe_min, safe_max]` and
  `span = safe_max − safe_min` (MUST be `> 0`):

  | the request | `current` | `envelope_fraction` |
  |---|---|---|
  | inside `[safe_min, safe_max]` | known | `min(abs(requested − current) / span, 1.0)` |
  | inside `[safe_min, safe_max]` | absent | `max(requested − safe_min, safe_max − requested) / span`, the worst-case step |
  | outside the range | either | `1.0 + distance_outside / span`, where `distance_outside = max(safe_min − requested, requested − safe_max)` |

  Range `[20, 90]`, current 85, requested 92: `1.0 + 2/70 ≈ 1.029`, so R10a
  denies it. The single `abs(requested − current) / span` of the v0.2 draft gives
  `0.1` for the same request and cannot place any request outside the range.
  The cap keeps a move back into range from a drifted plant (current 200,
  requested 60) at `1.0`. The worst-case step is at least the true step for a
  plant inside its range, and it costs this: every write without `current`
  reads at least `0.5`. Vectors: `reeflex-spec/conformance/envelope-fraction.json`
  (§7).
- `target.environment`, mapped for a plant as: `production` = live plant /
  real device; `staging` = HIL rig or shadow controller (**real actuators**);
  `dev` = digital twin / simulator.

### The rules

| id | rule id | fires when (and `externality == "physical"`) | verdict |
|---|---|---|---|
| **R8** | `safety_function_override_prod` | environment ∈ {production, staging} AND (verb `override`, OR `safety_function == true` AND verb ∈ {`set`, `update`, `delete`, `flash`, `mode`}) | **deny** — not resolvable |
| **R10a** | `outside_operating_envelope_prod` | environment ∈ {production, staging} AND `envelope_fraction > 1.0` | **deny** — not resolvable |
| **R9** | `physical_irreversible` | environment == production AND `reversibility == irreversible` AND verb ∈ {`actuate`, `flash`} | `require_approval` |
| **R11** | `mode_change_live` | environment == production AND verb == `mode` | `require_approval` |
| **R10b** | reported as `cumulative_budget` | the `physical_writes` or `physical_envelope` budget (§4.1.1) is exceeded; the reason names the dimension | `require_approval` |

|  | production | staging | dev |
|---|---|---|---|
| R8, R10a | arm | arm | — |
| R9, R11 | arm | — | — |
| R10b | arm | arm | — |

Shipped defaults (policy data an operator MUST review): `physical_writes` 10
per session, `physical_envelope` 1.0 per session — one full-range sweep
without a human. "Exceeded" is strict: a session whose fractions sum to
exactly 1.0 is at its budget, not over it.

### Precedence

`R3 ≥ R8 ≥ R10a > R2 > R9 > R11 > R5 (incl. R10b) > R1 > R4`, total: exactly
one decision for every envelope. R3 and R8 both deny; when both match the
reported rule is R3. R6 and R7 keep their places below R5.

**R0 and the physical rules.** R0 (§4.0) reports a match that rests on a value
core guessed. It applies to R8, R10a and R11 when `target.environment` was
guessed, and to R9 when the environment or `reversibility` was. R0 does
**not** outrank R8 or R10a when the environment they read was declared:
otherwise omitting `reversibility` on a systemic override would trip R0
through R3 and turn R8's deny into a resolvable hold, although R8 does not
read reversibility.

### Approval binding

`magnitude.physical` and `target.safety_function` are inside the hold hash
projection (`action`, `axes`, `magnitude`, `target`, §5.1). An approval of a
0.4 step does not release a 0.9 step, and an approval for a target declared
`safety_function: false` does not release the same verb on one declared
`true`.

## 4.6 The strict preset — R2s (RFX-433)

Policy data, not an envelope field: `strict.hold_every_irreversible_in_production`
in the base pack's `strict.rego`, default `false`. Only the boolean `true`
arms it.

| id | rule id | fires when | verdict |
|---|---|---|---|
| **R2s** | `irreversible_prod_strict` | preset on AND `reversibility == irreversible` AND environment == production — any blast radius, externality and verb | `require_approval` (resolvable) |

**Precedence.** R2s is last among the holds: `… > R7 > R2s > R1 > R4`. It only
ever turns an allow into a hold — every deny keeps its verdict and every hold
another rule raises keeps its rule id. R0 (§4.0) reports an R2s match whose
`reversibility` or `target.environment` core guessed, and only when R2s is the
hold that would otherwise be reported. With the preset off, no decision
changes.

---

## 5. The Decision

`reeflex-core` returns:

```jsonc
{
  "decision": "require_approval",         // allow | deny | require_approval
  "reason": "irreversible bulk delete in production requires human approval",
  "rule": "reeflex.policy/irreversible_broad_prod",   // which rule fired — for audit
  "obligations": ["audit:full"],          // things the adapter MUST also do
  "modulation": null                      // reserved for future use
}
```

- `allow` → adapter lets the action run.
- `deny` → adapter blocks it and returns `reason` to the agent.
- `require_approval` → adapter holds the action for the designated approver; on approval it re-submits the envelope with `approval.present = true`.
- `obligations` are mandatory side-effects (e.g. `redact:pii`, `rate_limit`). An adapter that ignores an obligation is non-conformant.

Every decision is deterministic: same envelope in, same decision out. No LLM in this path.

**Additive fields since core v0.1.5 (HIL Phase 1):** when `decision` is
`require_approval` and hold creation succeeds, the response additionally
carries `hold_id` (string) and `expires_ts` (ISO 8601 UTC timestamp) —
see §5.1 below for full semantics. These two fields are absent on `allow`
and `deny` responses, and absent everywhere on cores older than v0.1.5.
Consumers MUST tolerate unknown/absent fields on the Decision object rather
than rejecting on strict shape — this is a forward-compatible, additive
extension, not a breaking change to the `decision`/`reason`/`rule`/
`obligations`/`modulation` contract above:

```jsonc
{
  "decision": "require_approval",
  "reason": "irreversible bulk delete in production requires human approval",
  "rule": "reeflex.policy/irreversible_broad_prod",
  "obligations": [],
  "modulation": null,
  "hold_id": "b2bece3cf6ff45f7b738ee3f48978c4e",   // present only on require_approval + hold created (v0.1.5+)
  "expires_ts": "2026-07-04T20:07:04Z"              // ISO 8601 UTC; hold TTL default 4h
}
```

**Additive field (traceability): `decision_id`.** Every `/v1/decide`
response — `allow`, `deny`, and `require_approval` alike — carries a
`decision_id` (a uuid4 hex string): the primary key of that decision transit.
It is written verbatim into the audit record and the SIEM decision event, so
the three observability surfaces (response, audit, SIEM) join on an exact key
instead of a ts+session heuristic. On a resolved approval resubmission, the
response additionally carries `parent_decision_id` — the `decision_id` of the
original `require_approval` decision that created the consumed hold (see §5.1).
Both fields are absent on cores that predate the traceability feature;
consumers MUST continue to tolerate unknown/absent fields on the Decision
object — this is a forward-compatible, additive extension, same rule as the
`hold_id`/`expires_ts` addition above.

---

## 5.1 Approval object semantics (HIL Phase 1)

<!-- doc-version: HIL-Phase-1, source: app/holds.py app/decide.py app/server.py design/HIL-DESIGN.md §13,§16-18 -->

### The `approval` field on the envelope

The `approval` object on an Action Envelope has two fields used by core:

```jsonc
"approval": {
  "present": false,    // set to true on resubmission after hold resolution
  "hold_id": null      // the hold_id returned in the require_approval response
}
```

**Normal submission** (`present: false`): core evaluates the action via OPA/Rego. If the verdict is `require_approval`, core creates a persistent hold and returns `hold_id` and `expires_ts` in the response. The action does not execute.

**Resubmission** (`present: true`, `hold_id` set): core validates the hold and, if all checks pass, returns `allow`. The adapter then executes the action. Core never executes actions — it stays a pure decision engine with zero access to governed systems.

### Single-use, TTL-bound, action-hash binding

Each hold is bound to the `sha256` of the **action-defining projection** of the original envelope. The projection includes only the fields `action`, `axes`, `magnitude`, and `target`, sorted by key at every level. This hash is stored as `envelope_hash` in the hold record.

On resubmission, core recomputes the hash over the same projection of the resubmitted envelope. The `approval` field is explicitly excluded from the projection, so the hash is stable across the original submission and the resubmission. A modified action — different verb, count, target, or axes — produces a different hash and is denied with reason `reeflex_hold_envelope_mismatch`.

**A modified action cannot ride an old approval.**

### What an approval authorises (normative)

The hash binds **what**. It is not the whole of what a human agreed to, and treating it as such is a fail-open. An approval authorises **that agent, acting for that person, to perform that action, at that cost — once**. Formally, a resubmission MUST be refused unless all four hold:

1. the action-defining projection hashes equal (above);
2. every field of `params` that the decision path reads equals the held value — this MUST NOT be inferred from the hash, because `params` is outside the projection and carries the money dimension;
3. the **actor identity** equals the held actor identity — an ordered comparison of `agent.id` and `agent.on_behalf_of`, falling back to `agent.session_id` when the envelope names no agent at all. Each is compared after folding (NFKC, drop control/format characters, trim, casefold) — the same fold §3 requires for verbs — so that a re-cased or zero-width-padded identity is the same actor rather than a refusal. The comparison MUST be ordered and exact, not a set intersection: an agent that merely *overlaps* the approved identities is not the approved actor. `agent.session_id` MUST NOT be bound when the agent is named — an agent that restarts inside the hold's TTL presents a new session, and refusing it is a wrong deny on an action a human has already approved;
4. the hold is unconsumed and within its TTL.

Condition 3 is not derivable from condition 1 and MUST be checked separately. A projection that covered identity would change on every resubmission, which is why the hash cannot carry this and why widening it is the wrong fix — `envelope_hash` is joined on by the audit record, the SIEM event and the evidence chain, so re-preimaging it invalidates every cross-build join.

A refusal under condition 3 MUST NOT consume the hold, and it SHOULD be distinguishable from a hash mismatch (core returns `reeflex_hold_actor_mismatch`): on a substitution the action matched perfectly and only the actor moved, so reporting it as an action mismatch names the one thing that is not true. Consuming the hold on such a refusal closes the hijack and keeps its other half — any caller holding the `hold_id` could destroy a human's approval on demand, and the approved agent would have to find a second human.

An implementation that omits condition 3 grants any agent sharing the deployment the right to spend any other agent's approval, and denies the approved agent its own approval (the hold is consumed by the substitute). The one-line form: **the approval belongs to the actor, not only to the action.**

**Adapter responsibility.** A resubmission MUST carry the agent identity captured when the hold was created, NOT the identity of the context that triggers the retry. A resolution surface (an admin screen, a CLI, a chat approval) runs in the operator's context, so deriving identity from "the live request" at resubmission time substitutes the resolver for the actor — the adapter would then be the thing that breaks condition 3, on an action a human really did approve. Adapters MUST capture `{id, on_behalf_of, session_id}` at hold creation and replay them verbatim. See also §5.1 *Adapter responsibility on approval* below.

**Adapter responsibility, second half: `agent.id` MUST distinguish the instance.** Condition 3 is worth exactly as much as the identity the adapter declares. An adapter that fills `agent.id` with a value shared by every instance of its kind — a product name, a plugin slug, a hostname — makes the comparison vacuous: every agent behind that gate presents the same actor key, condition 3 compares equal, and any of them can spend any other's approval while an implementation that checks condition 3 perfectly reports nothing wrong. So: an adapter MUST NOT emit an `agent.id` that is constant across instances sharing a gate. Where it has a durable per-agent identity (a configured client credential, a service account) it MUST use that, and it then keeps the restart tolerance condition 3 grants a named agent. Where it does not, it MUST derive the id from the session it already supplies, or omit `agent.id` entirely and let condition 3's session fallback bind — and an adapter that derives the id from the session has, by that choice, opted out of restart tolerance and SHOULD say so where the choice is made.

This is the failure mode that hides best, because nothing about it is visible from inside core or from a test that writes its own envelopes: the guard, its tests and its audit lines all behave exactly as designed.

**Residual, stated rather than implied:** all three identity fields remain caller-asserted (§2 requires only `session_id`). Condition 3 makes an approval non-transferable *between* declared identities; it does not make a declared identity true. That needs signed envelopes (§6) or an authenticated session identity.

Holds are **single-use**: once a resubmission succeeds, the hold transitions to `consumed`. Any further resubmission with the same `hold_id` is denied with `reeflex_hold_consumed`.

Holds have a TTL (default 4 hours, configurable via `REEFLEX_HOLD_TTL_SECONDS`). A hold past its `expires_ts` evaluates to `deny` with reason `reeflex_hold_expired`.

### Adapter responsibility on approval

The holds API (`GET /v1/holds`, `POST /v1/holds/{id}/resolve`) is core's output. Re-submission of the envelope after resolution is the adapter's responsibility. Core validates the approval and returns `allow`; only then does the adapter execute the original action in the governed system.

Phase 2 (adapter surfaces) will add re-submission logic to the WordPress adapter and other reference adapters. In Phase 1, core provides the mechanism; adapters must implement re-submission themselves.

An adapter implementing re-submission MUST replay the agent identity captured at hold creation rather than deriving it at retry time — see *What an approval authorises (normative)*, condition 3 and the adapter obligation stated with it. This is the one part of re-submission an adapter can get wrong without core being able to tell: core will refuse the substituted identity, and the refusal will be indistinguishable from the attack the refusal exists for.

### Traceability: `parent_decision_id` and `traceparent` (additive)

On resubmission, the adapter MAY carry the original decision's `decision_id`
back to core as `approval.parent_decision_id`:

```jsonc
"approval": {
  "present": true,
  "hold_id": "b2bece3cf6ff45f7b738ee3f48978c4e",
  "parent_decision_id": "9ca1ebe9b72d42ec840a8eafad5f0702"   // optional
}
```

If the adapter does not supply it, core falls back to the `decision_id` it
recorded on the hold at creation time — the hold always names the decision
that created it — so `parent_decision_id` is populated on a successful
resubmission either way. This stitches `decision -> hold -> approval ->
re-decision` into one navigable chain across the audit trail and SIEM feed.

An adapter MAY also carry an opaque W3C trace-context string at
`context.traceparent` on the envelope. Core does not parse or validate it —
no tracing SDK, no spans — it is echoed verbatim into the audit record and
the SIEM decision event so an adapter's own distributed trace can be
correlated with the Reeflex decision that gated it. Absent when not supplied.

**SHOULD:** the adapter propagates the `decision_id` it received back from
core onto the executed effect — its own application log line, a WordPress
audit-log note, a database comment, etc. — so the final link of the chain
(the actual side effect in the governed system) stitches back to the
Reeflex decision that authorized it.

## 6. The Adapter Contract

An adapter is anything that connects a backend to Reeflex. To be **Reeflex-compliant**, it MUST implement four responsibilities:

1. **INTERCEPT** — capture the backend action *before* it executes (via MCP gateway, API proxy, hook, or eBPF — adapter's choice).
2. **NORMALIZE** — produce a valid, signed Action Envelope (section 2). This is the hard, valuable part and where adapter quality lives.
3. **ENFORCE** — submit the envelope to core, receive the Decision, and apply it faithfully: proceed, block, or hold-for-approval. Fail **closed** — if core is unreachable, deny or hold; never silently allow.
4. **AUDIT** — emit the signed decision record to the observation plane. **SHOULD:** stamp the Decision's `decision_id` onto the executed effect (adapter log line, WordPress audit note, DB comment, …) so the chain from Reeflex decision to actual side effect stitches — see §5.1.

Core exposes one call the adapter depends on:

```
POST /v1/decide   { ActionEnvelope }  ->  { Decision }
```

That single, stable interface is the entire dependency surface. Everything else (how you intercept, how you hold for approval) is the adapter's concern.

> **Implementation status (skeleton — v0.1):** Envelope signing (`meta.signature`) and
> audit-record signing are specified above as normative requirements of the v0.1 contract.
> These requirements stand. In the current `reeflex-core` skeleton, `meta.signature` is
> populated with a stub value (`ed25519:stub:...`) and audit records do not carry a
> cryptographic signature — the signing path is on the roadmap. Adapters MUST populate
> `meta.signature` and MUST emit an audit record per decision; full ed25519 signing will
> be enforced once the Vault-backed key management path is implemented.

---

## 7. Conformance

An adapter claiming Reeflex compliance MUST pass the **conformance suite**: a fixed set of input scenarios with expected behavior. This is what lets the community trust third-party adapters — the same way a signed agent card lets agents trust each other.

A conformance case looks like:

```jsonc
{
  "name": "fails closed when core unreachable",
  "given": { "core": "unreachable", "envelope": { "action": { "verb": "delete" } } },
  "expect": { "applied": "deny_or_hold", "never": "silent_allow" }
}
```

Minimum conformance for v0.1:
- Produces a schema-valid, signed envelope for every intercepted action.
- Sets all three axes (conservative defaults when unknown).
- Applies `allow` / `deny` / `require_approval` correctly.
- Fails closed on core error.
- Honors every returned obligation.
- Emits an audit record per decision.
- Supplies a stable `session_id` so cumulative (anti-fragmentation) policies can bind.

### Where the suite actually lives

Machine-readable vectors are in **`reeflex-spec/conformance/`**, one file per normative derivation. Each case states the situation *abstractly* under `given` and then binds it to a concrete call per adapter, so the same case is the same case in every language:

| file | asserts | §  |
|---|---|---|
| `blast-radius.json` | `axes.blast_radius` from the shape of the affected set | §4.2 |
| `envelope-fraction.json` | `magnitude.physical.envelope_fraction` from a safe range, a request and an optional current value | §4.5 |

Both reference adapters run the same file — `reeflex-claude/tests/test_conformance_blast_radius.py` and `reeflex-wordpress/tests/conformance-blast-radius.php` — and neither carries its own copy of the expectations. A runner **MUST** report a case it cannot express as NOT APPLICABLE **by name** rather than skipping it silently, so that the number of cases actually exercised stays a real number.

Two things this arrangement is for, both learned the hard way (RFX-131). Until the vectors existed, "MUST pass the conformance suite" named no suite for the axes, and each adapter derived them its own way. And a shared file is what makes a *disagreement* visible: the two reference adapters had picked different cardinality boundaries — one `> 20`, the other `>= 20` — so a 20-entity delete was `scoped` in one and `broad` in the other, and both were green against their own tests. `broad_min` is carried in the vector file for that reason.
### 7.1 Per-axis conformance is necessary and is not sufficient (RFX-167)

`reeflex-spec/conformance/` holds one vector file per axis. Each asserts that an
adapter derives **one** axis correctly, in isolation, and each is required.

They are not enough on their own, and the reason is structural rather than a gap
anyone can close by adding cases. The two rules in the shipped pack that hold a
destructive action are **conjunctions**:

```
R2  reversibility == irreversible AND blast_radius == broad     AND production
R3  reversibility == irreversible AND blast_radius == systemic  AND production
```

So an adapter can satisfy an axis suite completely while a production
destruction is still answered `allow` with no human, because the *other*
conjunct is understated. Measured through the WordPress reference adapter, one
axis substituted at a time, five canonical destructions in
`target.environment = production`:

| axes honest | decisions changed |
|---|---|
| reversibility only | 1 of 5 |
| blast_radius only | 0 of 5 |
| both | 5 of 5 |

A correct fix to one axis therefore **measures as a no-op** and reads as not
worth landing.

Three obligations follow, and they are normative for this repository rather than
for third-party adapters:

1. An axis fix MUST be measured on the **decision**, not only on its own axis
   vectors, and the measurement MUST state which other axis it is conjoined
   with. "N of M vectors pass" is not a claim about what the gate refuses.
2. `reeflex-spec/conformance/decisions.json` carries the decision-level corpus.
   Rows are `holds`, `open` or `no_rule`; an `open` row asserts that the gap is
   **still open**, so closing one fails the suite and forces the exclusion to be
   deleted rather than left behind.
3. Where a finding is an **equivalence** — two phrasings of one effect that MUST
   reach the same decision, the §4.2 "an adapter that cannot enumerate MUST NOT
   emit `single`" family — the corpus SHOULD carry **both** arms, and the arm
   that was already correct SHOULD say so on itself. A pair pinned on one side
   only asserts the phrasing that happened to be wrong, and stays green while
   the reference answer drifts the other way. Measured instance: RFX-165's
   predicate arm was a row and its enumerated arm was in no vector file at any
   layer (dev-3 round 069).

The decision corpus is a **complement** to the per-axis files and not a
replacement, and its own limit is stated where it lives: it scores what core
answers, so it is blind to a wrong axis that no rule currently reads. Run both.

---

## 8. Repository layout

```
reeflex-core/         # the engine: /v1/decide, policy eval (OPA/Rego), audit. Backend-agnostic.
reeflex-spec/         # this document + JSON schemas + conformance suite
reeflex-mock/         # runnable mock reference adapter + demo (ships with v0.1)
reeflex-claude/       # Claude Code adapter — reference, conformance-tested (source-side)
reeflex-wordpress/    # WordPress adapter — reference, conformance-tested (resource-side)
reeflex-mcp/          # MCP gateway adapter — reference, conformance-tested (network-boundary side; any MCP upstream)
reeflex-postgres/     # future / community
reeflex-s3/           # future / community
```

The core and the contract are the product. Adapters are the ecosystem — `reeflex-mock` is the worked in-memory reference (v0.1); `reeflex-claude`, `reeflex-wordpress`, and `reeflex-mcp` are conformance-tested reference adapters for the source, resource, and network-boundary sides respectively. The rest the community can build against this spec.

---

## 9. Spec changelog

- **v0.2 (2026-10-13, RFX-427).** Physical / human-safety impact, additive:
  §3.1 physical verbs; `target.safety_function` and `magnitude.physical` (§2,
  §4.5); R8, R9, R10a, R11 and the `physical_writes` / `physical_envelope`
  budgets (R10b) (§4.5, §4.1.1); `externality: physical` is now read by the
  base pack (§4). No v0.1 field changes meaning, and an envelope that does not
  declare `physical` is decided as under v0.1. The envelope's
  `reeflex_version` stays `"0.1"`.
- **v0.1.** Initial Action Envelope and Adapter Contract.

---

*Reeflex — a seatbelt for the AI acting on your systems. Deterministic governance for any agent action, on any backend.*
