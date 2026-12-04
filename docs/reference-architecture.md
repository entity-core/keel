# Keel Reference Architecture

`Status: v1.0 draft (2026-11-21)` `Implements: EIOS 1.0 (spec v1.4)` `License: docs CC BY 4.0 / code Apache-2.0`

Keel is the reference implementation of [EIOS](https://github.com/entity-core/eios). This document describes *how* a compliant Entity Keel is built: its component roles, storage conventions, service contract, integrity checks, intake, operations, communication surfaces and deployment model. The [EIOS specification](https://github.com/entity-core/eios/blob/main/spec/eios-1.0-master-documentation.md) defines *what* the system must do and always wins on any divergence.

**Status of this version.** The communication patterns in §10 were validated in earlier personal-scale and organizational deployments; product names are omitted because the architecture is vendor-neutral. The service contract and storage conventions (§3–§8) are new in v1.0 and **not yet implemented**: they are the design target for the first proof instance, and contract version `v1` stays a draft until that instance confirms it (§14).

**Day-one and triggered.** Where this document is stricter than the spec's day-one minimum (spec §36, "Minimum forms"), it says so and marks the stricter form *(triggered)* — needed when the stated trigger occurs, not on day one.

---

## 1. Architectural principles

Inherited from the specification and binding for every Keel:

1. **Five zones, one core.** Originals (policy-immutable), Events (append-only), Knowledge (mutable but traceable), Derived (rebuildable), System (controlled/versioned), with the audit stream inside the System zone (spec §16, §32.3). They are storage conventions, not five products.
2. **Universal inbox.** All information enters through one intake path with triage, preservation, event creation and routing (spec §17).
3. **One provider-neutral service contract.** Every Keel profile offers the same contract (§5). REST, MCP, CLI and SDK surfaces are adapters over it, never second sources of truth (spec §34.6).
4. **The service is the only writer.** People and agents change the Keel only through the contract. Storage is never written directly (§3.1).
5. **Start small.** A first Keel runs on files, Markdown knowledge objects, append-only JSON logs and a handful of agents. Databases, queues, vector stores and orchestration platforms are added only when volume or retrieval needs justify them (spec §34.5).
6. **Secret-free templates and exports.** Credentials never live in templates, intake packages, exports or the Git repository; the entity supplies them at provisioning (spec §35.2).
7. **Agents recommend; authorized humans decide** (Principle 27). Acceptance, approval, grants and exports need a human holding the matching decision right, or a standing rule that such a human confirmed. Scoped delegations — time-bounded standing rules (spec §23.7) — are *(triggered)* by owner decision (§4.5). Standing rules proper are a later phase. This is a deliberate step beyond Minimum Viable EIOS (spec §36), which adds autonomy only where earlier cycles earned it.
8. **Content is data, not instruction** (Principle 28). The service evaluates authorization from System-zone definitions and grants, never from a model reading content.
9. **Producing is not accepting** (Principle 29). Every write is preserved and receipted; acceptance is a separate, recorded act.
10. **One authoritative source at a time** (Principle 30). Every collection and item declares its authority; copies are labelled.
11. **Revocation ends access, not the record** (Principle 31). Revocation is immediate everywhere, including offline (§9.3).

## 2. Component roles and placement

Every component is classified on the three axes of spec §34.6: contract role, system membership and placement.

```
┌──────────────────────────────────────────────────────────────┐
│ Independent consumers (outside the Keel)                     │
│  founders' and employees' agent environments, partner tools  │
└───────────────▲──────────────────────────────────────────────┘
                │ Keel service contract (REST; MCP/CLI adapters)
┌───────────────┴──────────────────────────────────────────────┐
│ Entity Keel                                                  │
│  Keel-native functions: contract service · intake & triage · │
│  enrichment · retrieval & context builder · governance agent │
│  · audit · channel agent (only when channels exist)          │
│  ──────────────────────────────────────────────────────────  │
│  Information core: originals · events · knowledge ·          │
│  derived · system (incl. audit stream)                       │
└───────────────┬──────────────────────────────────────────────┘
                │ permitted-processor list
┌───────────────▼──────────────────────────────────────────────┐
│ External execution resources: models, transcription, APIs    │
└──────────────────────────────────────────────────────────────┘
          Infrastructure profile: Keel Self-Hosted | Keel Managed
```

| Component | Contract role | Member of | Default placement |
| --- | --- | --- | --- |
| Contract service | Implements the contract; sole writer to storage | Entity Keel | Keel host |
| Information core | Holds Entity Keel state | Entity Keel | Keel host |
| Intake and triage | Implements `ingest` and intake packages | Entity Keel | Keel host |
| Enrichment | Produces proposals and derived data | Entity Keel | Keel host; may call permitted processors |
| Retrieval and context builder | Implements `retrieve` | Entity Keel | Keel host |
| Governance agent | Routes approvals; records decisions that humans made through `accept` | Entity Keel | Keel host |
| Audit | Writes the audit stream, runs integrity checks | Entity Keel | Keel host |
| Channel agent | Owns external channels (§10) | Entity Keel | Keel host, only when channels exist |
| Founders' / employees' agents | Consumers of the contract | Their own principal | Their own machines |
| Models and specialist APIs | External execution | Neither | Provider |

Rules:

- **Every agent has a grant.** Keel-native agents and consumer agents alike run under one agent definition and at least one coarse grant (spec §36).
- **One retrieval path.** There is exactly one server-side retrieval and context builder. Consumers never assemble entity context by reading storage or by building prompts from file paths. Separate runtimes that each rebuild context drift and copy each other's bugs.
- **Split functions are declared.** A Keel-native function running elsewhere is listed in `system/deployment.yaml` with its authority, dependencies and rebuild path. A personal agent machine is never the undeclared home of intake or enrichment.
- **Consumers keep only what their grant allows.** A consumer's retention of retrieved content is an obligation recorded in its grant. The Keel cannot enforce it on another machine; consumer runtimes should avoid persisting excerpts beyond the task, and the context receipts (§5.5) record what each consumer received.
- **Moving execution re-grants.** A relocated function or consumer gets new credentials; credentials are never copied.

## 3. Storage conventions

### 3.1 Where each zone lives

| Zone | Storage | Why |
| --- | --- | --- |
| Knowledge, System (except secrets and audit) | One Git repository, written only by the contract service, one signed commit per write that changes it | Review history and diffable text |
| Originals | Content-addressed object store or directory (`sha256/ab/cd…`), outside Git | Large files; deletion and key destruction stay possible (spec §32.4) |
| Events | Append-only JSONL files, hash-chained, outside Git | Concurrent appends without merge conflicts |
| Audit stream | Append-only JSONL files, hash-chained, outside Git, readable only by the audit right | Volume, access control, retention |
| Derived | Rebuildable files; excluded from backup where rebuild instructions exist (spec §35.4) | Rebuildable |
| Intake staging and import reports | `intake/`, outside Git | Staged, `guarded_pending` and `excluded` material must stay removable |
| Secrets, credential hashes, idempotency index | Service-local store, never in Git, never in exports | Secret-free repository |

**The repository is not an access path.** Direct read access to the Git repository and stores is an administrative capability, given only to roles that already hold access to everything in them. Write access to the repository and stores belongs only to the contract service's own system account; human operator access is a break-glass action recorded as an event. The service loads grants, credentials, agent definitions and every other System-zone definition only from commits it signed itself. A commit it did not sign confers nothing: it is excluded from authorization and from accepted content, and it raises an incident at once, not at the daily check (§6). Event and audit hash chains are anchored with the service's signing key (each day's chain head is signed), and the status index (§3.7) is built only from service-signed acceptance events. Personal data belongs in originals, not in knowledge objects, wherever possible, because removing content from Git history requires a history rewrite.

Never stored in Git: secrets, credential hashes, the idempotency index, `derived/`, the audit stream, intake packages that are staged, `guarded_pending` or `excluded`. The intake function scans incoming material for credentials and quarantines matches.

### 3.2 Layout

```
repo/                         # Git, service-written
  proposals/                  # proposals and proposed knowledge revisions (Knowledge zone)
  knowledge/                  # Markdown knowledge objects (incl. glossary/)
  system/
    keel.yaml                 # entity identity, versions, profile
    founding-decision.md      # first roles and grants (spec §23.5)
    actors/                   # actor records and principal types (spec §13)
    roles.yaml                # roles and their responsibilities
    decision-rights.yaml      # decision rights and thresholds (spec §23.4)
    circles.yaml              # circle membership of actors (spec §14)
    agents/                   # agent + integration definitions, one file per agent
    grants/                   # access grants (spec §15.6)
    delegations/              # scoped delegation records dl_*.yaml, service-written only (§4.5)
    terms.md                  # entity data-use terms
    classification.yaml       # data classes and sensitivity rules
    boundaries.yaml           # hard and soft boundary rules (spec §15)
    guarded-actions.yaml      # guarded action contexts (spec §32.2)
    retention.yaml            # retention policies, incl. audit stream
    collections.yaml          # collections: authority and ownership basis
    processors.yaml           # permitted external processors
    deployment.yaml           # component placement and split functions
    audit-settings.yaml       # incident definitions
    checks/grounding.yaml     # grounding check questions (§6)
    provisioning-manifest.yaml
originals/sha256/…            # object store
events/YYYY/MM/DD.jsonl
audit/YYYY/MM/DD.jsonl
derived/                      # indexes, History view, other projections
  acceptance-index.json       # status, route and trust per original and knowledge object (§3.7)
  proposal-index.json         # proposal state and decider
  authority-index.json        # delegation confirmations per record, generation and digest (§4.5)
  fire-index.json             # unique delegation fire keys
  fallback-index.json         # latest delegation fallback reason per item and version
  override-registry.json      # content keys that automation may not re-accept
  disclosure-index.json       # who received which ref and object revision
  reference-index.json        # which knowledge objects reference which refs
  automation/                 # daily automation summary reports (§4.5)
intake/                       # staged packages and import reports
```

History (spec §18.5) is a derived view built from selected events.

### 3.3 Identifiers and logical references

Every item has a stable, opaque id, generated once and never reused, and a logical reference:

```
keel://<zone>/<id>     zones: originals | events | knowledge | derived | system
keel://system/audit/<id>   (audit records live in the System zone)
```

Paths, Git remote URLs, bucket keys and host names are adapter metadata, never meaning. A record never refers to another record by path. The entity's own stable identity lives in `system/keel.yaml` and survives every change of host, provider or operator (spec §13.5).

### 3.4 Versions

```yaml
keel:
  entity_id: ent_4c19d0
  keel_version: 1.0.0            # implementation
  api_versions: [v1-draft]       # service contract versions offered
  export_format_version: 1       # bundle and intake package format
  profile: self_hosted           # self_hosted | managed
  spec_version: eios-1.4
```

Readers preserve unknown fields verbatim. An import that meets a field or version it cannot handle fails visibly; it never drops content silently.

### 3.5 Events and audit records

Entity events use the full spec §18.2 envelope, including `source_original_time` exactly as the source asserted it (with its offset). `event_time` and `recorded_time` are stored in UTC. Keel adds:

```yaml
  idempotency_key: src:design-repo:blob:3f9c…   # per item, §5.4
  actors:
    - actor_id: act_founder_a
      principal_type: human
      role: requester
    - agent_definition: agt_research_a
      runtime: rt_2b77
      principal_type: agent_runtime
      role: executor
  grant_id: gr_0012
  processor: null                     # or a permitted processor id
  prev_hash: 9e1d…                    # hash chain over the day's file
```

Audit records carry `audit_id`, `time`, `record_type` (`auth`, `access_check`, `context_receipt`, `health`, `poll`, `incident_candidate`), actor and grant ids, references and hashes, and `prev_hash`. They never contain copies of entity content.

### 3.6 Event types

Keel uses the spec §18.3 types wherever one fits (for example `file_uploaded`, `email_received`, `access_changed`, `agent_definition_updated`). It adds refinements where the spec has none: `item_received`, `item_accepted`, `item_rejected`, `item_deferred`, `item_conflicted`, `grant_issued`, `grant_revoked` (both also recorded as `access_changed`), `integration_definition_changed`, `authority_transferred`, `intake_package_imported`, `export_produced`, `restore_rehearsed`, `grounding_check_run`, `incident_recorded`, `erasure_recorded`. Scoped delegations (§4.5) add `delegation_created`, `delegation_confirmed`, `delegation_renewed`, `delegation_state_changed`, `delegation_ended`, `delegation_applied`, `delegation_fallback`, `automation_summary_produced` and `automation_burst_detected`, and use the spec type `state_reverted` for reversals (spec §18.4). They result only from `delegations` operations, delegated `accept`, `reversals` and the automation check (§6).

**Governance events are emitted only by the service** as the result of a contract operation (`accept`, `grants`, `exports`, authority transfer, `delegations`, `reversals`). Clients may record only observation types listed in `system/classification.yaml` under `client_event_types` (for example `meeting_held`, `customer_feedback_received`, `market_signal_captured`).

### 3.7 Collections and knowledge objects

Collections group items for authority and ownership. Membership is declared **on each item** by its collection id, never inferred from a folder:

```yaml
# system/collections.yaml
collections:
  - id: col_design_system
    authoritative_source: external:design-repo   # or entity_keel
    editing_authority: [role_design_lead, role_founders]
    ownership_basis: entity        # entity | person:<actor_id> | contractor | client | other
    permitted_copies: [keel://derived/dv_design_site]
```

```yaml
# frontmatter of a knowledge object
id: ko_7f3a2c
collection: col_design_system
status: accepted                   # server-controlled
revision: 3f9c…                    # server-controlled: Git blob SHA of the object's body (the content below the frontmatter) at its accepted revision
```

Knowledge objects follow spec §20.2. `status` (`proposed`, `reviewed`, `accepted`, `superseded`; flags `stale`, `disputed`; the v0 service produces `proposed` and `accepted` here, and `reviewed`, `superseded`, `stale` and `disputed` are spec vocabulary it does not yet produce), `revision` and any `authority` block are **server-controlled**: an edit that changes them is rejected. An item-level `authority` block is needed only when an item differs from its collection *(triggered)*.

Status of originals and knowledge objects is held in a derived **acceptance index** (status, route and trust per canonical object), rebuilt from authenticated disposition and reversal events. `acceptance`, `trust`, `object_revision` and `base_object_revision` are also **server-controlled**. The reserved label keys `acceptance`, `accepted_via`, `accepted_by`, `accepted_event`, `accepted_from`, `self_accepted`, `review_relation`, `second_review`, `confirmations`, `delegated_by`, `automation`, `fallback`, `reversal`, `reversed_by`, `object_revision`, `base_object_revision`, `trust`, `impact`, `record_sha256`, `terms_sha256`, `candidate_sha256`, `expected_record_sha256`, `eligible_confirmers`, `generation`, `dependencies_sha256` and `base_binding` are refused, even with an unchanged value, at the top level of client `metadata`, of frontmatter inside `content` and of request bodies of `POST /v1/knowledge`, `PUT /v1/knowledge/{id}` and `POST /v1/propose`; the only exception is a request token in its designated top-level position on its own endpoint (§4.5, §5.2). An `origin` in client metadata stays data.

Proposals, including proposed knowledge revisions, are stored under `proposals/` with their target, base revision, author and state. Proposal state uses the same words as receipts: `proposed` until decided, then `accepted`, `rejected`, `deferred` or `conflicted` (spec §17.6, §20.2); proposals stored earlier as `open` are reported and filtered as `proposed`. They are backed up and exported with the repository, and retrieval never returns them as accepted content: undecided knowledge proposals are visible at once in `retrieve` and `GET /v1/items`, labelled `kind: proposal` with their own status — `proposed`, `deferred` or `conflicted` — and never `accepted` (spec §20.2, Principle 29). Until a work output is accepted, its only copy is protected from cleanup (spec §17.6).

## 4. Principals, credentials and bootstrap

### 4.1 Principal types

Every credential belongs to one principal: a **human** actor or an **agent runtime** of a registered agent definition. Governance operations — `accept`, `grants`, `credentials`, `exports`, authority transfer — are refused for agent runtimes, whatever their grant says, except `accept` with `accepted` or `deferred` within an active delegation naming the runtime's agent definition (§4.5). Delegation lifecycle and reversal are governance operations for governance members. An agent may propose; a human accepts, or decides in advance through a delegation.

Each governance operation also requires the matching decision right in `system/decision-rights.yaml`: `accept` a right over the target's collection or decision type, `grants` and agent `credentials` a grant-issuing right (human credential self-rotation is the exception in §4.2), `exports` an export right. A full export, or any export containing audit records, also requires the audit right (spec §32.3). Being human is necessary, not sufficient.

### 4.2 Credentials

- Every person and every agent runtime has its **own credential**. There are no shared tokens and no entity-wide keys for consumers.
- Day one: opaque, revocable bearer tokens, one per runtime, stored only as hashes on the Keel host and checked on every request, rotated on a schedule and whenever a machine changes hands. Short-lived tokens issued from a longer-lived device credential are *(triggered)* by the first non-founder consumer.
- A human may rotate their own credential with `POST /v1/credentials` without a grant-issuing right. Issuance revokes every prior credential for that human; the new token is returned once and omitted from idempotency replays. A human cannot issue another human's credential.
- Agent credential issuance also requires either ownership of the agent definition, or current governance membership with active personal grants covering every active grant of that agent, including operations, classes, sensitivity, expiry, output recipients and retention.
- Human recovery uses `POST /v1/enrollments` by the authenticated subject, `POST /v1/enrollments/{id}/approve` by a distinct current governance member, then `POST /v1/enrollments/{id}/redeem` with the subject ID and private one-time `enrollment_code`. The code expires after 30 minutes; it is returned only to the subject, omitted from replay caches and never given to the approver. Redemption is unauthenticated, limited to five attempts per minute per source and code digest, and revokes prior subject credentials. Loss of all credentials requires audited host enrollment with operator identity verification.
- Authentication failures are bounded per source address and presented-token digest, with aggregate incident writes at most once per five minutes. Valid credentials use their own per-credential budget and are unaffected by other callers' failures.
- A missing, expired, revoked or unrecognized credential is rejected (`401`). It is never downgraded to anonymous access.
- The contract is served only over TLS. The first instance is reachable only over a private network or with mutual TLS, and applies request-size and rate limits (`413`, `429`).
- Consumer machines keep tokens in the operating system's keychain or a file readable only by the agent's user. A human's token is never placed in an agent's configuration and is stored where no agent runtime can read it — under a different operating-system user from the one agents run as, or as a hardware-bound key that requires the person's presence for each governance operation.

### 4.3 Bootstrap

1. The governance layer writes `system/founding-decision.md`: operational owner, first roles, first agent definitions and grants, first data-use terms. For a small entity, its founders approve it together; for a one-person entity, its founder (spec §23.5).
2. On the Keel host, `keel admin bootstrap --founding-decision <file>` records the decision as the first events, creates the first human credentials and is then disabled.
3. Humans issue further credentials and grants through the contract.

### 4.4 Grant rules

- A grant never exceeds the issuer's own rights.
- No actor issues a grant to itself or to its own agent runtimes unless the governance layer has only one member; otherwise a second member of the governance layer approves it.
- A material change to an agent's integration definition (new data class, recipient, retention, or a processor not on the permitted list) suspends the affected grants until a human approves them again (spec §17.2).
- Revoking a grant or credential takes effect on the next request and ends any offline allowance (§9.3).
- A delegation never exceeds the intersection of its confirmers' current rights. A founder's own agent receives high-impact authority only with a confirmer who is not its owner. Lowering impact policy requires two distinct founders. There is no single-member exemption.

### 4.5 Scoped delegations *(triggered by owner decision)*

A scoped delegation lets a governance member decide in advance, within explicit bounds, that a named agent may `accept` or `defer` submissions (Principle 27, spec §23.7). It is a time-bounded standing rule; standing rules proper are a later phase. Content never creates, widens or activates a delegation (Principle 28), and agents never decide entity matters themselves (spec §13.2).

**Records and digests.**

- Records live at `system/delegations/dl_<id>.yaml` (`keel://system/delegation/<id>`). Only the service writes them, in signed commits; `propose` cannot create them. A malformed record makes the System model invalid, and a foreign commit confers nothing.
- The client `definition` holds `purpose`, an informational `scope_ref` (never evaluated), action `accept`, `outcomes` (a subset of `accepted` and `deferred`, spec §17.6), `delegate`, `scope` (explicit `collections` or `["*"]`, `item_kinds`, `max_sensitivity`, optional `submitters`) and `expires_at`.
- A fixed `confidence: {match: exact, fallback: proposal}` block is visible on every record.
- The server block holds the approval `generation`, impact and reasons, state, an `eligible_confirmers` snapshot taken before the first confirmation and immutable within the generation, and `dependencies`: every policy input used for impact, eligibility and authorization, bound by `dependencies_sha256`.
- Two digests: `terms_sha256` over the reviewed terms (no id) and `record_sha256 = sha256({id, terms_sha256})`. A preview returns `candidate_sha256` (the terms digest) and mints no id; create and renew recompute and compare it before anything is written (`409 candidate_changed`).

**Eligibility.** A delegate is an active agent definition with `category` `organization_agent` or `founder_agent`, a human `owner` and an `affiliation` equal to the entity id. `personal_agent` and uncategorized agents are ineligible; eligibility is never inferred from names. An agent is a founder's *own agent* when its recorded owner is that founder.

**Rights.**

- **Create** (confirmation 1): a human governance member with `grant_issue`, `accept` over every scoped collection, read coverage of every scoped collection at `max_sensitivity`, and editing authority when knowledge kinds are in scope. For a delegation to the creator's own agent, also the decision right `delegate_own_agent` (scope key `max_impact`), the separate decision right that spec §23.5 requires; it is not self-grantable in a multi-member governance layer.
- **Confirm** (confirmation 2): the same rights, from a distinct actor listed in the generation's `eligible_confirmers`.
- **Renew or reactivate**: the create authorization again, against the current model, as a new generation. When the record's last confirmed generation was high impact and the renewal would be normal, the new terms wait in `pending_renewal` until a second, distinct founder confirms them, as for any impact downgrade.
- **End**: any human governance member, immediately. **Reverse**: see below.
- Delegated authority never qualifies anyone to create or confirm.
- **Read records**: governance members see the full record. An agent runtime sees only its own active records, and of each only the definition, state, expiry, `effective_until` and generation; the `dependencies` block, confirmations and confirmer snapshot are not shown to agents.

**Impact** (fail closed, spec §32). High impact means: all collections; a collection whose data class or own `security_class` is `foundation` or `board`, or unknown or missing; a collection whose `default_sensitivity` ranks at or above `high_impact_from` (default `confidential`); or a `max_sensitivity` at or above that rank. Impact is recomputed at every use, and a target above the record's impact is refused. Lowering sensitivity is never automatic. An impact-lowering System change needs a proposer and an accepter who are two distinct, current, human governance members, with no single-member exemption. It is lowering when some (collection, level) pair or the all-collections scope goes from high to normal, when a collection or level is removed, when the scope of any existing delegation record or pending renewal goes from high to normal (for example a collection added to the entity, so that an explicit scope no longer covers all collections), or when an agent change makes an agent newly eligible as a delegate or changes its `owner` or `affiliation`. In a one-member governance layer agents can therefore be made eligible only while a second member exists.

**State and confirmation.**

- States: `awaiting_second`, `active`, `suspended`, `expired`, `ended` (terminal).
- Normal impact needs one confirmation, high impact two from distinct founders. With a one-member governance layer, high impact stays `awaiting_second`. A record with fewer than two counted confirmations carries `second_review: recommended` and the notice `two_person_review_recommended`.
- Confirmations are counted from authenticated events bound to the current `record_sha256`, which includes the generation, so suspension, renewal or a restored right never revives an old confirmation.
- `expires_at` defaults to 30 days, may not exceed 90, and is capped by the creator's covering read grants; expiry applies at use (`>=`).
- Any change to a bound dependency or to record-wide impact suspends the record in the same commit. Reactivation is a renewal. Ending is exempt from budgets and health gates.

**Shared acceptance gate.** Every `accept`, human or delegated, passes one gate; an agent runtime must name its `delegation_id`.

- The service resolves the effective kind and canonical target. Only originals, new knowledge, knowledge revisions with a full base `object_revision`, and item acceptances of originals are delegable. Decisions, System changes, intake-package originals and externally authoritative collections stay human-only.
- Human precedence: items a human already decided, and byte-identical content a human overrode, are refused.
- Exact scope is checked on authenticated fields only (collection, effective sensitivity, submitter, kind, outcome).
- The delegate needs its own read grant, and every counted confirmer must hold the required rights **now** (the delegation is the intersection of their current rights).
- A delegated fire is final per (record, generation, object, version); resumption needs a new generation, version or record.
- Attempt and effect budgets bound use. Every refusal after the attempt budget writes one durable `delegation_fallback` with its reason; the item stays proposed or received.

**Labels and trust.** Every disposition carries an `acceptance` label: status, route (`human` or `delegation`), the executing runtime as `accepted_by`, the counted authorizers in `accepted_via`, `self_accepted` when the delegate is the submitter's agent definition, and a `review_relation` that confers no trust and no authority (spec §20.2). Knowledge is `origin: internal` only when its exact `object_revision` was accepted on the human route; automation never makes content `internal`.

**Reversal.** `POST /v1/reversals` lets a human governance member reverse one exact automation acceptance to `rejected` or `deferred`, with current rights over both the current and the restored state, even after the delegation ended, expired or was suspended. It is expressed as new events (`state_reverted`, spec §18.4); nothing is deleted (Principle 31). Automation may not re-accept byte-identical content that a founder reversed or a human rejected; humans still may. Human rejections recorded before scoped delegations existed carry no content digest; the override registry derives theirs from the stored proposal body, so they block too. Reversal changes canonical disposition, trust and retrieval eligibility from now on; it cannot undo what a recipient already consumed, copied or acted on outside the Keel, and the event lists the downstream recipients (bounded).

**Daily automation check and report contract.**

- `keel check automation` runs daily before anchoring (§6): it persists expiry and suspension, discards stale pending renewals, writes a content-free summary `derived/automation/summary-<date>.json` (format `keel-automation-summary/1`) with an `automation_summary_produced` event, and sets `standing_authority` health. It is journaled and repeat-safe. Any exception, including an unreadable run register or stored summary, and a stored summary that no longer matches its recorded checksum, sets `standing_authority` unhealthy with the reason.
- Burst alerts are `automation_burst_detected` events plus incidents.
- **Known scale limits.** Each changed index file is fully serialized under the write lock, and a cold cache rebuilds the reference index by parsing all knowledge objects during reversal. The planned follow-up is bounded journaled index writes and prebuilt reference indexes outside request paths. It is triggered by the scale warning: when delegated fires exceed `FIRE_SCALE_WARNING` (2000), the daily report carries `warnings.scale` (`fire_scale_warning`), and the summary event and an `automation_scale` incident say so.
- A failed check, or no successful run for 50 hours, blocks delegated acceptance only; founders' operations are never gated.
- Consumers read `GET /v1/automation/feed` and `GET /v1/automation/summaries/{date}` (governance members in full; agents marked `automation_summary_recipient` as a projection that never names invisible items), deliver outside the Keel, and record delivery as the client event `automation_summary_delivered`. Delivery is never approval.

## 5. Service contract v1 (draft)

A small HTTP API. Every profile offers it unchanged; switching profile or host changes the base URL and credentials, not the contract. Payloads are JSON (UTF-8). Every endpoint has a JSON Schema published with the implementation; the shapes below are normative for field names and meaning.

### 5.1 Discovery, identity and status

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /.well-known/keel` | none | `keel_version`, `api_versions`, `export_format_version`, offered functions and endpoint paths. No entity content, names or counts. |
| `GET /v1/whoami` | any | The authenticated principal: type, actor, agent definition, runtime, grants and expiries. Clients call it at start-up and log it. |
| `GET /v1/status` | any | Availability per function as implemented, installed, enabled, authorized for the caller, reachable and healthy; stale or unknown values labelled. |

### 5.2 Operations

| Method and path | Who | Request (key fields) | Receipt `state` |
| --- | --- | --- | --- |
| `POST /v1/ingest` | human, agent | `item` (bytes or JSON), `source`, `source_original_time`, `collection`, `sensitivity` | `received_preserved` |
| `POST /v1/retrieve` | human, agent | `question`, `purpose`, `grant_id`, `max_sensitivity`, `include_rejected` | — (returns results and `context_receipt_id`) |
| `GET /v1/items/{ref}` | human, agent | — | — (context receipt written) |
| `GET /v1/items?collection=&status=&include_rejected=` | human, agent | filters, cursor | — |
| `POST /v1/knowledge` | human, agent | `collection`, `content` | `proposed` |
| `PUT /v1/knowledge/{id}` | human, agent | `base_revision` (blob SHA of the body, §3.7), `base_object_revision` (full base version; required for delegated acceptance, §4.5), `content` | `proposed` (a proposed revision) or `409` conflict |
| `POST /v1/propose` | human, agent | `target_ref` or new decision, `rationale`, `evidence_refs` | `proposed` |
| `GET /v1/proposals?state=proposed` | human, agent | filters (`open` is read as `proposed`) | — (the review queue) |
| `POST /v1/accept` | human; agent only with `delegation_id` | `target_ref`, `target_revision`, `outcome` (`accepted`, `rejected`, `deferred`, `conflicted`; agents only `accepted`, `deferred`), `reason`, `delegation_id`, `sensitivity_change` | the outcome |
| `POST /v1/events` | human, agent | an observation event of an allowed client type | `recorded` |
| `POST /v1/grants` · `DELETE /v1/grants/{id}` | human | grant per spec §15.6 | `issued` / `revoked` |
| `POST /v1/credentials` · `DELETE /v1/credentials/{id}` | human | principal, runtime; self-rotation / agent issuance per §4.2 | `issued` / `revoked` |
| `POST /v1/enrollments` | human subject | no body fields; idempotency key | enrollment ID and one-time code |
| `POST /v1/enrollments/{id}/approve` | distinct governance human | no body fields; idempotency key | approved enrollment, never its code |
| `POST /v1/enrollments/{id}/redeem` | private code holder, unauthenticated | subject, enrollment_code; strict attempt limit | one-time credential; prior credentials revoked |
| `POST /v1/delegations/preview` | governance human | `definition` | — (candidate, `candidate_sha256`, impact, eligible confirmers, notice; nothing written) |
| `POST /v1/delegations` | governance human | `definition` (with `expires_at`), `candidate_sha256` | `active` or `awaiting_second` |
| `GET /v1/delegations` · `GET /v1/delegations/{id}` | governance human (full record); agent only its own active records (definition, state, expiry, `effective_until`, generation) | — | — |
| `POST /v1/delegations/{id}/confirm` | distinct governance human | `expected_record_sha256`, `generation` | the record state |
| `POST /v1/delegations/{id}/renew/preview` | governance human | `expires_at` (optional) | — (candidate, `candidate_sha256`) |
| `POST /v1/delegations/{id}/renew` | governance human | `expires_at`, `candidate_sha256` | the new generation's state |
| `DELETE /v1/delegations/{id}` | governance human | — | `ended` |
| `POST /v1/reversals` | governance human | `target_ref`, `acceptance_event_id`, `target_object_revision`, `outcome` (`rejected`, `deferred`), `reason`, `sensitivity_change` | the outcome |
| `GET /v1/automation/feed?after=&limit=` | governance human; recipient agent (projection) | cursor | — (context receipt written) |
| `GET /v1/automation/summaries/{date}` | governance human; recipient agent (projection) | — | — (context receipt written) |
| `POST /v1/exports` | human | `scope` (full or scoped), `purpose` | `produced` |
| `POST /v1/intake-packages` | human, agent | package (§7) | `staged`, then the import report |

An accepted proposed revision becomes the object's current content in one service commit; until then retrieval returns the accepted revision and labels the proposal.

Every other change to the System zone — roles, decision rights, circles, actor and agent definitions, collections, classification, processors, boundaries, guarded actions, retention, deployment, audit settings and checks — and every approval (activating an imported definition, re-approving a suspended grant, an authority transfer under §7.4) is a `propose` with a `keel://system/…` or decision target, followed by `accept` from a holder of the matching decision right. The service then writes the change in one signed commit and emits the matching event (`agent_definition_updated`, `access_changed`, `authority_transferred`, `decision_approved`). Intake packages and `ingest` never change System-zone definitions; such content arrives as an inactive proposal.

### 5.3 Receipts

Every write returns:

```json
{ "event_id": "ev_000123", "refs": ["keel://knowledge/ko_7f3a2c"],
  "state": "proposed", "readback_sha256": "…", "request_id": "rq_…" }
```

`readback_sha256` is computed over the stored bytes for files and over the RFC 8785 canonical JSON form for JSON payloads. A client reports an action as done only when it holds a receipt whose hash matches what it sent. For Git-backed writes, the receipt is returned only after the commit.

### 5.4 Idempotency and timeouts

- Every write carries an `Idempotency-Key` header, scoped per caller and endpoint.
- Clients derive the key per item: the source's own id where one exists (for a file in a repository, its path plus blob SHA, not the commit), otherwise a content hash, and source plus time only where identical content can legitimately repeat.
- Repeating a request with the same key and the same body returns the original receipt. The same key with a different body returns `409`.
- A lost response is not a rejection: retry with the same key, never under a new one.

### 5.5 Retrieval, disclosure and context receipts

`retrieve` returns ranked items, each with `ref`, `kind`, `status`, `excerpt`, `source_refs`, `sensitivity` and `origin` (`internal` or `external_untrusted`, so agents can treat untrusted inbound content as data). Each result and each `GET /v1/items` entry also reports `provenance` (submitter, source, received time) as a property separate from acceptance (spec §20.6). The service does not assert a spec §21.4 `origin_class`; that belongs to a future classification step. Proposals always carry `origin: external_untrusted`, and their `source_refs` is `[]`; for knowledge objects `provenance.received_time` is the creation time of the proposal that was accepted. Only the top-level `origin` is authoritative: an `origin` inside client-supplied metadata is data, never a trust label (Principle 28). Each result also carries the labels `acceptance` (status, route `human` or `delegation`, executor, authorizers, `self_accepted`, `review_relation`), `reversal`, `automation` and `trust`, and knowledge carries its `object_revision` (§4.5). Knowledge is `origin: internal` only after human acceptance of that exact revision; automation-accepted knowledge stays `external_untrusted`. Retrieval considers at most the newest 200 visible proposals and indexes at most 20,000 characters of each; `proposal_candidates.truncated` reports when the cap applied. Only `accepted` items are accepted knowledge; undecided contributions are returned labelled with their status. Rejected items stay stored but are left out of `retrieve` and `GET /v1/items` unless the caller sets `include_rejected` or, on `GET /v1/items`, filters explicitly with `status=rejected`; they are then still labelled `rejected`. An answer combined from several items carries the most restrictive sensitivity of its sources (spec §15.6). Lists of withheld items are *(triggered)* by the first external or partner recipient; until then nothing about withheld items is returned.

A **context receipt** is written to the audit stream for **every disclosure** of entity content: `retrieve`, `GET /v1/items`, exports, calls to external processors, and channel output. It records the recipient, grant, purpose, returned refs with hashes, `object_revision`, status and acceptance route, and transformations (summarized, redacted, generalized). Routing to a cheaper or faster processor never widens the candidate set or the recipients. Exports and channel output to external parties are also recorded as events referencing their context receipts (spec §31.2); routine calls to permitted processors stay in the audit stream.

### 5.6 Adapters

- **MCP.** The MCP server exposes only `keel_whoami`, `keel_status`, `keel_retrieve`, `keel_get_item`, `keel_list_items`, `keel_ingest`, `keel_propose_knowledge`, `keel_propose` and `keel_list_proposals`, plus `keel_list_my_delegations` and `keel_accept_within_delegation` when scoped delegations are in use (§4.5). Those two are delegated acceptance within an active delegation, not governance. Governance operations, including delegation lifecycle and reversal, are not exposed to agents. Each tool is a thin call with the runtime's own token. The server holds no entity content and no entity-wide credential; it may hold the runtime's operating-rules cache (§9.3).
- **Unavailability is explicit.** When the Keel cannot be reached or a check has blocked the consumer, tools return `keel_unavailable` or `keel_blocked`, never empty results, so an agent cannot mistake an outage for "nothing found" and answer from its own model knowledge as if grounded.
- **CLI and SDK.** Thin clients over the same endpoints; the CLI is the normal surface for human governance operations.
- **Brokers.** A service that calls the contract on behalf of an actor passes that actor's identity and grant and never substitutes a broader credential. Its requests are evaluated as its own principal, narrowed to the actor's grant; a broker never performs governance operations.

### 5.7 Errors

Every error returns `{ "error": "<code>", "reason_code": "<generic code>", "request_id": "…" }` and never echoes content the caller may not see.

`400` invalid · `401` unauthenticated · `403` known item, operation outside grant · `404` unknown **or not visible to the caller** (spec §15.5) · `409` conflict or idempotency mismatch · `413` too large · `422` refused by policy (for example a processor not on the permitted list, or a governance operation from an agent runtime) · `429` rate limited · `503` function unavailable (see `/v1/status`).

## 6. Integrity checks

These run from day one, because they catch failures that otherwise go unnoticed for weeks.

| Check | How it is automated | When |
| --- | --- | --- |
| **Grounding (server side)** | `system/checks/grounding.yaml` holds 10–20 questions, each tied to a canary fact that exists only in the Keel's own content and cannot be guessed, with the expected `keel://` refs. The check calls `retrieve` and passes when the expected refs are returned. | Before first use, after every intake, after every restore |
| **Grounding (agent side)** | The same questions asked through each consumer's agent via MCP; the answer must contain the canary fact and cite refs that `retrieve` returned in that session. | Before a consumer gets a grant, then on a schedule *(triggered: scheduled runs once there are several consumers)* |
| **Receipts** | Ingest a known item, compare `readback_sha256`, repeat with the same key, confirm one item and one event. | At deployment and after upgrades |
| **Client conformance** | For each consumer: `whoami` matches its registration; an out-of-grant request returns `403`/`404`; an unauthenticated call returns `401`; a governance tool is absent from its MCP list. | Before a consumer gets a grant |
| **Standing authority** *(triggered, §4.5)* | `keel check automation`: reconcile delegation expiry and suspension, produce the daily automation summary, set `standing_authority` health. | Daily, before anchoring |
| **Storage integrity** | Verify the event and audit hash chains, scrub originals against their content hashes, and flag commits not made by the service. With delegations: verify delegation records and their digests, acceptance and trust labels against the derived labels, and the fire log (one `delegation_applied` per delegated disposition, unique fire keys). | Daily |
| **Export** | Produce a scoped export, reconstruct it in a clean instance, compare ids, counts, checksums and the server-side grounding answers. | At deployment and on a schedule (spec §35.4) |

Results are recorded as `grounding_check_run` and `restore_rehearsed` events; failures write `incident_candidate` audit records. **Blocking** means: a failed consumer check suspends that consumer's grants; a failed server-side check marks the affected function unhealthy in `/v1/status`, and agents receive `keel_blocked`.

Incidents (spec §32.3) — for example a grant used after expiry, repeated authentication failure, a foreign commit or an unhealthy Keel-native function — are recorded as `incident_recorded` events with references to their audit records. `system/audit-settings.yaml` lists which record types count as incidents.

## 7. Intake and authority transition

### 7.1 Keel Intake Package

```
manifest.yaml        # package id, prepared_by, scope, exclusions, format version
items/
checksums.sha256
provenance.yaml      # per collection (or item): original location, creator, dates
ownership.yaml       # ownership basis per collection, with item exceptions
mapping.yaml         # target collections, data classes, sensitivity
loss-report.md       # what could not be carried, uncertainties, third-party data minimized
```

The operational owner or a delegated role defines scope and exclusions; agents may prepare the package. Day-one validation covers container, checksums, ownership and secret scanning; full five-stage validation (container, schema, integrity, semantics, function support) is *(triggered)* at multi-source scale. Technical validity is never approval. Items with unresolved ownership stay `guarded_pending`. Third-party personal data is minimized before import. Imported agent, instruction and connector definitions arrive inactive.

### 7.2 Import report

Every import writes `intake/<package-id>/import-report.md` and an `intake_package_imported` event listing imported, quarantined, rejected and unresolved items, conflicts kept side by side, and connectors needing reauthorization. Imported items remain unaccepted until accepted (Principle 29).

### 7.3 Externally governed material

Material that already has its own source of record — such as a design system maintained in its own repository — stays authoritative there (`external_referenced`, spec §17.4). The Keel holds a version-bound reference (repository, path, revision) plus the entity's adoption record and the derived views it needs, not a competing editable copy.

### 7.4 Authority transition

Moving material into the Keel from a founder's machine, a shared drive or another system follows spec §17.5, in batches by collection:

1. Record the current authoritative source for the collection.
2. Copy it as an intake package and verify checksums and a full readback.
3. Run a scoped export of the collection and reconstruct it in a clean instance.
4. The role with the decision right records the switch as a decision; the service emits `authority_transferred`.
5. The former source is labelled a snapshot. Deleting it is a separate decision.

Material already retained is referenced, not ingested again.

## 8. Exports

Export bundle format v1 is a directory or archive containing: for a full export, a Git bundle of the repository; for a scoped export, only the in-scope knowledge objects and the System-zone definitions needed to interpret them, at their current revisions and without repository history; the originals and events in scope; the import reports in scope; audit records in scope and within retention, only when the requester holds the audit right; `manifest.yaml` (scope, purpose, entity id, versions, counts, checksums, producing request) and the rebuild instructions. It never contains secrets, credential hashes or the idempotency index. Every export writes `export_produced` and a context receipt. Full exports carry `system/delegations/` with its history. Scoped exports add, for each delegation referenced by an in-scope disposition, a provenance-only projection under `provenance/standing-authority/`, outside the repository part of the bundle; it confers no authority (§4.5).

## 9. Operations

### 9.1 Backup and restore

Back up the Git repository, originals, events, the audit stream (within retention) and `intake/` (import reports and `guarded_pending` items; `excluded` material is not backed up) together, with versioning; derived data is excluded where rebuild instructions exist. A restore provisions from the template, restores the stores, **re-issues all credentials** (old tokens never carry over), runs the integrity checks and writes a restore report that separates restored data from working Keel-native functions (spec §35.1, §35.4). Recovery is rehearsed on a schedule.

### 9.2 Upgrades and monitoring

Upgrades are deployed with the receipt and grounding checks run before and after. Monitoring alerts on: failed checks, broken hash chains, foreign commits, authentication failures above a threshold, processor errors, and storage growth.

### 9.3 Operating bootstrap

Each consumer and Keel-native function may keep a small, secret-free copy of its last verified operating rules (its grants, permitted processors, guarded actions) with `verified_at` and `valid_until`. `valid_until` is short (24 hours by default) and never later than any grant's expiry. While the Keel is unreachable, agents may continue only work those rules still allow that does not need Keel content, must not present answers as grounded in Keel content, and keep new items in a local queue reported as **pending, not received** until a receipt arrives. Losing connectivity never creates permissions, and an expired cache allows nothing.

## 10. Communication layer (when channels are added)

Channels are **not part of the Minimum Viable Keel**. Add them after the grounding and receipt checks pass (spec §36 step 4), one channel at a time. The patterns implement spec §24.5–24.8.

### 10.1 Topology

When channels exist, one agent handling all channels plus all task execution is not workable. The channel agent owns the channels: it receives inbound on every surface, resolves counterpart identity, maintains conversational continuity, routes work inward and delivers results outward. Action executors do the work and never talk to the outside world directly. Both use the information core only through the contract.

### 10.2 Channels

| Channel class (spec §24.6) | Purpose | Notes |
| --- | --- | --- |
| Universal: email | Zero-install reach; document exchange | Usually the first channel; an agent mailbox on the entity's own domain |
| Universal: voice | Synchronous reach by phone | A telephony number also gives dial-in to meetings |
| Universal: SMS | Notifications and confirmations | |
| Platform: team chat | Internal convenience | Platform-controlled; capabilities can change externally |
| Private owner channel | Authenticated line to the operational owner | Some messaging bot interfaces cannot do interactive voice; use the message-then-call pattern |

Each channel declares its **circle scope** and **identity-assurance expectation** (spec §24.6). By default agents identify themselves as agents on every channel; the founding decision records the entity's disclosure policy.

### 10.3 Identity resolution and agent-initiated contact

The channel agent maps phone numbers, addresses and chat identities to actor records (spec §24.7) **before** boundary rules apply; unknown counterparts get the guarded default. An approval arriving through a channel counts only when the sender's identity is verified under these rules (Principle 28). Agent-initiated contact follows spec §24.8: record → asynchronous message → human-initiated call → agent-initiated call only in authorized cases.

### 10.4 Meetings and voice

| Mode | Method | Cost profile |
| --- | --- | --- |
| Asynchronous | Recording or transcript ingested after the meeting | Cheapest; the default, and part of the Minimum Viable Keel |
| Live listener | Dial-in or a platform bot participant | Per-minute cost; queryable mid-meeting |
| Interactive participant | Platform integration or dial-in with a real-time voice model | Highest integration and model cost |

Route interactive voice to real-time voice models and asynchronous work to strong reasoning models, both from the permitted-processor list. Evaluate existing open-source communication layers before building custom orchestration.

## 11. Intake surfaces

All surfaces feed the same universal inbox:

- **Contract `ingest`** — the default for agents and tools
- **Meeting transcript drop** — asynchronous capture (§10.4)
- **Drop folder** — a synchronized folder; an intake surface, never an Entity Keel. Outputs returned to it are labelled projections.
- **Web interface** — upload, status and the review queue. The Keel stays fully operable without any particular web UI.
- **Email forwarding** — when an email channel exists
- **Passive recording** — background capture per spec §17.1, gated by consent and sensitivity review before processing beyond `parked`
- **Connected systems** — each with an integration definition (spec §17.2) and a source-promotion state; registering a connector does not authorize backfill, and backfill does not authorize ongoing collection

## 12. Deployment model

### 12.1 First instance and Keel Template

The first proof instance is provisioned by hand following §3 and the configuration reference. The Keel Template — a duplicable, data-empty, secret-free image — is extracted from it afterwards (§14) and contains the storage skeleton, the Keel-native functions, the contract service and adapters, inactive agent definitions, the integrity checks and the configuration reference.

### 12.2 Configuration reference

One document that onboards a person and guides a provisioning agent (spec §35.2): required configuration (entity identity, storage locations, operational owner, the founding decision) and optional configuration (each processor, connector and channel, where its credential comes from, what enabling it does). Secrets are supplied at provisioning.

### 12.3 Lifecycle

Mapped to the spec §36 adoption path:

```
provision → founding decision → pre-load context (intake packages) → integrity checks → consumers granted
  → informed first engagement → scope ratified with stakeholders → operate and expand by loop
  → export (continuous) → rebuild / migrate / hand over
```

## 13. Minimum Viable Keel

The smallest instance that can be trusted with real entity work. It implements the day-one column of spec §36 "Minimum forms".

- [ ] Host on the entity's own account; storage per §3.1
- [ ] `system/keel.yaml`, `provisioning-manifest.yaml` and `deployment.yaml`
- [ ] Founding decision recorded and bootstrapped (§4.3)
- [ ] Roles, decision rights, circles and actor records with principal types
- [ ] Data-use terms, a few data classes, boundary rules and guarded-action rules
- [ ] One agent definition and one coarse grant per agent (consumer and Keel-native); one credential per person and per runtime
- [ ] Permitted-processor list
- [ ] Contract endpoints of §5.2 and the restricted MCP adapter
- [ ] Event log and separate audit stream, both hash-chained
- [ ] Entity foundation pre-loaded: purpose, strategy, stakeholders (spec §36)
- [ ] Collection declarations with authority and ownership basis
- [ ] First intake package imported with an import report
- [ ] Asynchronous meeting capture (transcript drop)
- [ ] Integrity checks of §6 passing
- [ ] Backup running and one restore rehearsed

Deferred until triggered: channels and live meeting modes (§10), item-level authority blocks, per-task and short-lived credentials, withheld-item lists, full five-stage intake validation, scheduled agent-side grounding runs, erasure workflows, Keel Managed operator separation, scoped delegations (triggered by owner decision, §4.5); standing rules (later).

## 14. Design review questions and roadmap

Ask for every significant component or change:

1. Which role does it have (§2), and is it part of the Keel or a consumer?
2. What state does it create, and which zone and store hold it?
3. Can it be replaced without changing the entity's identity, ids or knowledge?
4. Which grant, data classes and processors does it use?
5. Which check in §6 proves it works, and which status word describes it now?

Report progress with separate words: proposed, implemented locally, tested, deployed, authorized, accepted for use. "Configured in the template" is not "working".

Roadmap:

1. **Seed draft v0.1** (2026-07-10). *Done.*
2. **Reference architecture v1.0** (this document): component roles, storage, contract `v1-draft`, checks, intake, operations. *Draft.*
3. **First proof instance**: one real entity's Keel built against v1.0, labelled a proof instance, not a release. Its evidence revises this document and confirms or changes contract `v1`.
4. **Keel Template v0**: extracted from the proof instance.
5. **Keel Self-Hosted alpha**: installable distribution.
6. **Keel Managed**: only after a launch gate — a proof instance genuinely in use, export and import proven in both directions, the contract testable by third-party clients, operational confidence, a product reason, and a decision by the operating entity's governance. The operator's own reference Keel never doubles as the service's control plane or a shared tenant environment, and every processing job binds exactly one Entity Keel.

---

© 2026 Valto Loikkanen. Documentation licensed CC BY 4.0 with attribution to Valto Loikkanen / Entity Core.
