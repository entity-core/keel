# Objectives, Key Results and Measured Values in the Keel v0.1

`Status: proposal v0.1 (2026-12-23); not implemented` `Follows: EIOS spec §8.6, §18.3, §21.5 (v1.6 candidate)` `Extends: reference architecture §3.6, §3.7` `License: docs CC BY 4.0`

The [EIOS specification](https://github.com/entity-core/eios/blob/main/spec/eios-1.0-master-documentation.md) asks an entity to keep its objectives, key results and measures as linked items, and each measured value as a record with its origin (§8.6). This document proposes how the Keel holds them using what the [reference architecture](reference-architecture.md) already has. Nothing here is built. The specification wins on any divergence.

## 1. What is needed

| Need | Spec | In the Keel today |
| --- | --- | --- |
| Objectives, key results and measures as items | §8.3, §8.6 | No object types for them; they can only be free text inside a knowledge object |
| Typed links: serves, made of, depends on, peer | §8.6 | `related_objects` and `related_sources` only; typed links are announced for a later release (spec §20.2) |
| The unlinked flag | §8.6 | Not produced |
| Measured values with time, origin and recorder | §8.6 (v1.6 candidate) | Client events exist, but no event type for a value |
| Current value and progress per key result | §21.5, §22 | No derived view |

## 2. Design choices

1. **Definitions are knowledge objects.** An objective, a key result and a measure are knowledge objects (§3.7) with their own `object_type`. They get revisions, levels of credibility, collections and authority exactly as other knowledge objects do. A changed target is a new revision.
2. **Values are events.** A measured value is an event of type `measure_value_recorded`. It is a client observation type, listed in `system/classification.yaml` under `client_event_types` (§3.6), so a granted agent or integration can record it. It is not a governance event.
3. **Nothing is overwritten.** A wrong value is corrected by a later value event that names the one it replaces. No new reversal operation is needed.
4. **Current state is derived.** The current value, progress and "not measured" are computed into a derived index, rebuilt from the definitions and the value events, like the acceptance index (§3.7). Clients never write them.
5. **No new store, no new zone.** Definitions live in the Knowledge zone, values in the event log, the index in the Derived zone.

## 3. Definitions

Frontmatter of the three object types. Fields marked *server* are server-controlled.

```yaml
# an objective
id: ko_obj_2a91
object_type: objective
collection: col_direction
title: Small firms run their monthly close without an accountant
period: {from: 2027-01-01, to: 2027-03-31}
responsible: act_founder_a
links:
  serves: [keel://knowledge/ko_strategy_01]
  made_of: [keel://knowledge/ko_kr_77c0, keel://knowledge/ko_kr_77c1]
status: accepted            # server
revision: 3f9c…             # server
```

```yaml
# a key result
id: ko_kr_77c0
object_type: key_result
collection: col_direction
title: Firms closing the month by themselves, from 12 to 60
measure: {what: firms completing a close without support contact, unit: firms}
start_value: 12
target_value: 60
period: {from: 2027-01-01, to: 2027-03-31}
origin: {kind: system, ref: keel://system/integrations/int_app_usage}   # or kind: person, ref: act_…
moved_by: measured_value      # measured_value | measured_value_and_work | learning
counting_rule: null           # text; required when moved_by is not measured_value
judging_rule: Reached when the value at period end is 60 or more.
responsible: act_product_lead
links:
  serves: [keel://knowledge/ko_obj_2a91]
  made_of: [keel://knowledge/ko_project_014]
  uses_measure: null          # a measure object, when the key result uses a process measure
```

```yaml
# a measure (of a process; stays over time)
id: ko_msr_0b12
object_type: measure
collection: col_operations
title: Support contacts per active firm per month
measure: {what: support contacts divided by active firms, unit: contacts per firm}
origin: {kind: system, ref: keel://system/integrations/int_helpdesk}
tier: process                 # top | process
links:
  serves: [keel://knowledge/ko_msr_0001]     # the top-level measure it feeds
```

Validation on write:

- `key_result` requires `measure.what`, `measure.unit`, `start_value`, `target_value`, `period` and `origin`; `target_value` differs from `start_value`.
- `links.serves` of a key result names an objective; of an objective, a strategy or roadmap item.
- A missing `serves` link is not refused: the object is stored and flagged unlinked (spec §8.6, Principle 29).
- Whether the origin is independent of those measured is not checked by the service; it is visible, and an integrity check (section 6) reports key results whose `origin` and `responsible` are the same actor.

`links` is the typed-link field for every object that describes direction or work (spec §8.6): `serves`, `made_of`, `depends_on`, `peer`. `made_of` is derived from the `serves` links of other objects where possible, so the two cannot disagree.

## 4. Values

```yaml
event_type: measure_value_recorded
event_time: 2027-01-31T23:59:59Z        # the moment or period end the value is for
related_objects: [keel://knowledge/ko_kr_77c0]    # exactly one key result or measure
payload:
  value: 19
  unit: firms
  covers: {from: 2027-01-01, to: 2027-01-31}      # optional; for values over a period
  origin: {kind: system, ref: keel://system/integrations/int_app_usage}
  replaces: null                                  # keel://events/<id> of the value this corrects
  note: null
```

- The recorder is the authenticated actor of the event envelope (§3.5); it is never taken from the payload.
- `unit` must equal the unit of the definition. `origin` is stored as given; when it differs from the definition's origin the derived index marks the value "other origin".
- `replaces` must name an earlier value event for the same object. The replaced value stays in the log and is left out of current state.
- Idempotency (§5.4): the key is the object id, `event_time` and origin, so a repeated fetch of the same value does not add a second event.
- There is no value for "not measured". Absence of an event is the state.

## 5. Derived state

For each key result and measure the index holds: the latest value not replaced, its time, origin and recorder; the number of values; and for a key result `progress = (current − start) ÷ (target − start)`, limited to 0…1, or `not_measured`. For `moved_by: learning` no progress is computed. The index is rebuilt from the log and the definitions and is never authoritative.

Retrieval returns these with the object, labelled as derived. A recognized view of objectives (spec §22) is a projection over the definitions and this index.

## 6. Integrity checks (additions to §6)

- Every `key_result` has the required fields and one `serves` link to an objective.
- Key results with no value event after their period started are listed.
- Key results whose `origin` is the same actor as `responsible` are listed.
- Value events whose target does not exist, or whose unit differs, are listed.
- The index equals a fresh rebuild.

## 7. Contract and configuration

- No new endpoint is required: definitions use the knowledge operations, values use `POST /v1/events` with the new type.
- `client_event_types` gains `measure_value_recorded` in the classification of an entity that uses this.
- A grant to record values is an ordinary grant on the event operation for the collection of the objects concerned.
- Export and intake carry definitions and value events as they carry other knowledge objects and events.

## 8. Order of work

1. Typed `links` on knowledge objects and the unlinked flag (already owed to spec v1.5).
2. The three object types with validation.
3. `measure_value_recorded` with `replaces`, unit check and idempotency key.
4. The derived index and its integrity checks.
5. Retrieval of derived state; the objectives view.

## 9. Open

- Whether features, apps and their versions get object types of their own or stay generic knowledge objects with links.
- How completed work counts toward a key result when `moved_by` includes work: by linked items in a done state, or by a recorded value.
- Whether an owner's judgment of a result is a decision record or a field on the key result's final revision.

---

© 2026 Valto Loikkanen. Documentation licensed CC BY 4.0 with attribution to Valto Loikkanen / Entity Core.
