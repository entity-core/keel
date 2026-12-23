# Objectives, Key Results and Measured Values in the Keel v0.1

`Status: proposal v0.1 (2026-12-23); not implemented` `Follows: EIOS spec v1.6, §8.6, §18.3, §21.5` `Extends: reference architecture §3.6, §3.7` `License: docs CC BY 4.0`

The [EIOS specification](https://github.com/entity-core/eios/blob/main/spec/eios-1.0-master-documentation.md) asks an entity to keep its objectives, key results and measures as linked items, and each measured value as a record with its origin (§8.6). This document proposes how the Keel could hold them, building on the concepts of the [reference architecture](reference-architecture.md). Nothing here is built, and section 7 lists what the service would have to change: it is more than configuration. The specification wins on any divergence.

## 1. What is needed

| Need | Spec | In the Keel today |
| --- | --- | --- |
| Objectives, key results and measures as items | §8.3, §8.6 | No object types for them; they can only be free text inside a knowledge object |
| Typed links: serves, made of, depends on, peer | §8.6 | `related_objects` and `related_sources` only; typed links are announced for a later release (spec §20.2) |
| The unlinked flag | §8.6 | Not produced |
| Measured values with time, origin and recorder | §8.6 | Client events exist, but no event type for a value |
| Current value and progress per key result | §21.5, §22 | No derived view |

## 2. Design choices

1. **Definitions are knowledge objects.** An objective, a key result and a measure are knowledge objects (§3.7) with their own `object_type`. They get revisions, levels of credibility, collections and authority as other knowledge objects do, which includes that every written definition is a proposal until it is accepted. A changed target is a change of frontmatter and so a new `object_revision`; the body `revision` stays the same.
2. **Values are events.** A measured value is an event of type `measure_value_recorded`. It is a client observation type, listed in `system/classification.yaml` under `client_event_types` (§3.6), so a granted agent or integration can record it. It is not a governance event.
3. **Nothing is overwritten.** A wrong value is corrected by a later value event that names the one it replaces. No new reversal operation is needed.
4. **Current state is derived.** The current value, progress and "not measured" are computed into a derived index, rebuilt from the accepted definitions in the repository and the value events in the log. Unlike the acceptance index, which is rebuilt from the logs alone, it needs both. Clients never write them.
5. **No new store, no new zone.** Definitions live in the Knowledge zone, values in the event log, the index in the Derived zone.

## 3. Definitions

Frontmatter of the three object types. Fields marked *server* are server-controlled.

```yaml
# an objective
id: ko_5b1e0c9a4d7f2a6e3c81        # server-assigned
object_type: objective
collection: col_direction         # given in the request body, not in the content
title: Small firms run their monthly close without an accountant
period: {from: "2027-01-01", to: "2027-03-31"}
responsible: act_founder_a
links:
  serves: [keel://knowledge/ko_…]          # the strategy or roadmap item
status: accepted            # server
revision: 3f9c…             # server
```

```yaml
# a key result
id: ko_0d44c1e7a92b5f3e6a10        # server-assigned
object_type: key_result
collection: col_direction
title: Firms closing the month by themselves, from 12 to 60
measure: {what: firms completing a close without support contact, unit: firms}
start_value: 12
target_value: 60
period: {from: "2027-01-01", to: "2027-03-31"}
value_origin: {kind: system, ref: agt_app_usage}     # an integration's agent definition; or kind: person, ref: act_…
also_moved_by: []             # any of: work, learning (besides the measured value)
counting_rule: null           # text; required when also_moved_by is not empty
judging_rule: Reached when the value at period end is 60 or more.
responsible: act_product_lead
links:
  serves: [keel://knowledge/ko_5b1e0c9a4d7f2a6e3c81]
uses_measure: null            # a measure object, when the key result takes its values from a process measure
```

```yaml
# a measure (of a process; stays over time)
id: ko_9a7e3350c2d1b8f4e6a2        # server-assigned
object_type: measure
collection: col_operations
title: Support contacts per active firm per month
measure: {what: support contacts divided by active firms, unit: contacts per firm}
value_origin: {kind: system, ref: agt_helpdesk}
tier: process                 # top | process
links:
  serves: [keel://knowledge/ko_…]           # the top-level measure it feeds
```

Validation on write:

- `key_result` requires `measure.what`, `measure.unit`, `start_value`, `target_value`, `period` and `value_origin`; `target_value` differs from `start_value`. Dates are strings. The checks run when a definition is proposed and again when it is accepted; only accepted definitions feed the derived index.
- The field is named `value_origin` because `origin` already exists as a trust label (reference architecture §5.5).
- `links.serves` of a key result names an objective; of an objective, a strategy or roadmap item.
- A missing `serves` link is not refused: the object is stored and flagged unlinked (spec §8.6, Principle 29).
- Whether the origin is independent of those measured is not checked by the service; it is visible, and an integrity check (section 6) lists key results whose `value_origin` is the same actor as `responsible`, as the one case of this the service can see.

`links` is the typed-link field for every object that describes direction or work (spec §8.6): `serves`, `made_of`, `depends_on`, `peer`. Only `serves`, `depends_on` and `peer` are stored. `made_of` is never stored: it is derived from the `serves` links of other objects, so the two cannot disagree, and no object needs the id of one that does not exist yet. `uses_measure` is a field of a key result, not a fifth link kind.

## 4. Values

The body a client sends to `POST /v1/events`, with an `Idempotency-Key` header as for every write (§5.4):

```yaml
event_type: measure_value_recorded
collection: col_direction                # the collection of the object; the grant is checked on it
event_time: "2027-01-31T23:59:59Z"       # the moment or period end the value is for
related_objects: [keel://knowledge/ko_0d44c1e7a92b5f3e6a10]   # exactly one key result or measure
value: 19
unit: firms
covers: {from: "2027-01-01", to: "2027-01-31"}   # optional; for values over a period
value_origin: {kind: system, ref: agt_app_usage}
replaces: null                           # keel://events/<id> of the value this corrects
note: null
```

- The recorder is the authenticated actor of the event envelope (§3.5); it is never taken from the body.
- Where a key result names `uses_measure`, values are recorded on the measure and the key result reads them from there.
- `unit` must equal the unit of the definition. `value_origin` is stored as given; when it differs from the definition's, the derived index marks the value "other origin", judged against the definition revision the service stores on the event envelope (not in the client body, whose readback hash must not change).
- `replaces` must name an earlier value event for the same object. The replaced value stays in the log and is left out of current state.
- A client chooses its idempotency key so that a repeated fetch of the same value reuses it (for example object, time and origin) and a correction does not. Two different recorders sending the same value produce two events; the index reports the later one.
- There is no value for "not measured". Absence of an event is the state.

## 5. Derived state

For each key result and measure the index holds: the latest value not replaced, its time, origin and recorder; the number of values; and for a key result the raw `progress = (current − start) ÷ (target − start)`, which may be below 0 or above 1 (a view may limit what it shows), or `not_measured`. Where `also_moved_by` is not empty, the counting rule is text and the index computes nothing from it. The index is rebuilt from the log and the definitions and is never authoritative.

Retrieval returns these with the object, labelled as derived. A view of objectives and their current values is a projection over the definitions and this index, in the sense of the views of spec §22.

## 6. Integrity checks (additions to §6)

- Every `key_result` has the required fields; those without a `serves` link to an objective are listed as unlinked.
- Key results with no value event after their period started are listed.
- Key results whose `value_origin` is the same actor as `responsible` are listed.
- Value events whose target does not exist, or whose unit differs, are listed.
- The index equals a fresh rebuild.

## 7. What the service would have to change

No new endpoint is needed, but the event operation today stores a body as given and checks only the event's own collection. New in the service:

- `client_event_types` gains `measure_value_recorded` in the classification of an entity that uses this.
- For this event type the service resolves `related_objects`, requires exactly one accepted key result or measure in the event's collection, checks `unit` and `replaces`, requires the event's sensitivity to be at least the object's, and stores the definition's `object_revision` on the event envelope.
- Knowledge writes validate the three object types and the stored link kinds.
- The derived index and its checks.
- Scoped exports drop event payloads today, and intake imports no events. Until that changes, values travel only in a full export, and the index cannot be rebuilt from a scoped one.

## 8. Order of work

1. Typed `links` on knowledge objects and the unlinked flag (already owed to spec v1.5).
2. The three object types with validation.
3. `measure_value_recorded` with its checks (section 7).
4. The derived index and its integrity checks.
5. Retrieval of derived state; the objectives view.

## 9. Open

- Whether features, apps and their versions get object types of their own or stay generic knowledge objects with links.
- How completed work counts toward a key result when `also_moved_by` includes work: by linked items in a done state, or by a recorded value.
- Whether value events belong in scoped exports and intake.
- For a key result with `uses_measure`: whether it still carries its own unit and `value_origin` or takes them from the measure, and how values are shown to a reader with no grant on the measure's collection.
- What a top-level `measure` serves, so that it is not flagged unlinked.
- Whether an owner's judgment of a result is a decision record or a field on the key result's final revision.

---

© 2026 Valto Loikkanen. Documentation licensed CC BY 4.0 with attribution to Valto Loikkanen / Entity Core.
