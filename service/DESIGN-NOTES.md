<!-- SPDX-License-Identifier: Apache-2.0 -->
# Design notes: Keel contract service v0

Where the [reference architecture](../docs/reference-architecture.md) (RA v1.0 draft) is precise, the service
follows it. This file lists every choice made where the RA leaves room, the simplest option that keeps the
RA's guarantees, plus what is deferred. Section numbers refer to the RA.

## Runtime and storage

1. **Python version.** Targets Python ≥ 3.12 (Ubuntu 24.04 ships 3.12). The suite was run on 3.13 on the
   development machine because no 3.12 interpreter was available there.
2. **`repo/` is a bare Git repository.** The service writes with plumbing (`hash-object`, a temporary index,
   `write-tree`, `commit-tree`, `update-ref`), so there is no working tree to drift from history. Operators
   browse with `git --git-dir repo log` or a clone.
3. **The trusted head.** The service records each commit it makes in `secrets/own-commits` and the latest in
   `secrets/trusted-head`. All reads of the Knowledge and System zones come from the trusted head's Git
   objects, never from the branch tip or a working tree. If `refs/heads/main` moves to something else, the
   service keeps the foreign tip as evidence under `refs/keel/foreign/<sha>`, resets `main` to the trusted
   head, and records an `incident_candidate` audit record plus an `incident_recorded` event at once (§3.1).
   This happens on the next request, before any authorization decision.
4. **Signing.** If `KEEL_SIGNING_KEY` is set (an SSH key), commits are signed (`gpg.format=ssh`) and
   verified against `secrets/allowed_signers`; a commit is foreign unless it is both in the own-commit list and
   has a good signature (`%G? = G`). Without a key production startup fails. Explicit `KEEL_DEVELOPMENT=1` permits unsigned
   synthetic development, reports `signing: disabled_unsigned`, and uses an authenticated local ledger.
5. **Hash chains.** Each JSONL line is the RFC 8785 form of a record carrying `prev_hash` = SHA-256 of the
   previous line's bytes. The chain runs **across** day files (the first line of a day links to the previous
   day's last line), so deleting a whole day is also detected. Events are filed by `recorded_time`, audit
   records by `time`, both UTC.
6. **Chain-head signing hook.** `ChainLog.anchor()` writes `<DD>.head.json` with the line count, head hash and
   an SSH signature (namespace `keel-chain-head`; `null` when unsigned). It runs from
   `keel admin anchor-chains` (daily via `keel-check.timer`). Verification checks the anchored head against
   the file, so a consistently re-chained rewrite is detected.
7. **Write lock.** One process-wide lock (`threading.RLock` + `fcntl.flock` on `secrets/.write.lock`) covers
   every write, so the service and the CLI (checks, break-glass) never interleave appends or commits.
8. **Originals.** Content-addressed at `originals/sha256/ab/cd/<sha256>` (read-only files), plus a write-once
   metadata record `originals/meta/<id>.json` per received item (collection, sensitivity, source, media
   type, times, origin). Identical bytes ingested twice under different keys are two items sharing one blob.
9. **Ids.** Opaque, prefix + 80 random bits (`or_`, `ko_`, `pr_`, `ev_`, `au_`, `gr_`, `cr_`, `rt_`, `ex_`,
   `ent_`, and `dl_` for delegation records, always server-minted). Founding-decision grants may carry their
   own ids. `keel://system/…` refs use logical ids (`keel://system/roles`, `keel://system/grant/<id>`,
   `keel://system/agent/<id>`, `keel://system/actor/<id>`, `keel://system/delegation/<id>`,
   `keel://system/checks/grounding`), never paths. Delegation records are stored at
   `repo/system/delegations/dl_*.yaml` (`SYSTEM_DIRS` `"delegation"`).
10. **Proposals** live in the Knowledge zone (`keel://knowledge/pr_…`) as `repo/proposals/<id>.md`:
    YAML frontmatter (kind, target, base and proposed revision, author, state) plus the proposed body.
    New proposals are stored with state `proposed` (the receipt word); proposals stored earlier as `open` are
    reported and filtered as `proposed` without rewriting history (spec §20.2).
11. **Derived.** `derived/status-index.json` (status of originals, rebuilt from acceptance events),
    `derived/health.json` (check results feeding `/v1/status`) and `derived/exports/<id>/` (export bundles).
    The retrieval index is built in memory per request; with v0 volumes this is cheap and always consistent.
    Phase A generalizes the status index to `derived/acceptance-index.json` (status, route and trust of
    originals and knowledge objects; `status_index()` keeps its signature) and adds
    `derived/proposal-index.json`, `authority-index.json`, `fire-index.json`, `fallback-index.json`,
    `override-registry.json`, `disclosure-index.json` and `reference-index.json`, all incremental by head and
    rebuildable from authenticated logs alone, plus the daily automation report
    `derived/automation/summary-YYYY-MM-DD.json` (format `keel-automation-summary/1`). Effect-budget counters
    are in memory and rebuilt from `delegation_applied` events at start, as a time-sorted window of the
    trailing hour with per-record and per-agent counts, pruned from the front. Only the index files whose
    records changed are rewritten; the reference index re-parses only the knowledge files changed since its
    cached head (audit fix F3).
12. **Secrets store** is plain JSON under `secrets/` (mode 0700/0600): `credentials.json` (hashes only),
    `idempotency.json`, own-commit list, trusted head, `bootstrap.done`, signer allow-list.

## Principals, credentials, rights

13. **Actors vs agents.** Human actors live in `system/actors/`; agent definitions (which double as their
    integration definitions, spec §17.2) in `system/agents/`. A credential belongs to a human actor or to one
    **runtime** (`rt_…`) of an agent definition; runtimes exist only as credential records, so issuing a
    credential for an agent creates a new runtime id.
14. **Tokens** are `keel_` + 256 random bits, stored as SHA-256 (high-entropy tokens need no slow hash).
    Optional `expires_at` per credential. The token appears once in the response; the idempotency index stores
    the response with `token: null`, so a replay returns the same receipt without the token.
15. **Grants** follow spec §15.6 plus `max_sensitivity` and `state` (`active | suspended | revoked`). A grant's
    holder (`actor`) is a human actor id or an agent definition id. Grant operations are `read`, `ingest`,
    `propose`, `record_event`.
16. **Visibility.** An item is visible when one usable grant of the caller has `read`, includes the data class
    of the item's collection (each collection declares one `data_class`), and its `max_sensitivity` is at least
    the item's sensitivity. Sensitivity levels are ordered in `classification.yaml`; an unknown level ranks as
    most restrictive (fail closed). Invisible and unknown both give the same `404` body.
17. **Decision rights** have a `kind` (`accept`, `grant_issue`, `export`, `audit`, `system`), `holders` (roles
    or actor ids) and an optional `scope` (`collections`, `decision_types`, `"*"` by default). The governance
    layer is `governance_layer:` in `system/decision-rights.yaml`; the operational owner is in `keel.yaml`.
    Mapping: `accept` → accept right over the target's collection (or decision type); `grants` and
    `credentials` → `grant_issue`; `exports` → `export` over each scoped collection, and a full export or
    any export with audit records also needs `audit`; System-zone changes → `system` (grant files →
    `grant_issue`). Collection `editing_authority` is enforced for drafting and acceptance; external sources remain reference-only.
    **Delegation rights (Phase A, C8).** Creating or confirming a delegation requires a human governance
    member with `grant_issue` (owner decision D1, "the same as for grant issuing"), `accept` over every
    scoped collection, read coverage at `max_sensitivity` and editing authority for knowledge kinds. A new
    kind `delegate_own_agent`, with a new scope key `max_impact` (`normal` | `high`), is required when the
    delegate's recorded owner is the creator or confirmer (D2). Because it is in `DECISION_RIGHT_KINDS`, the
    self-decision-right expansion check prevents granting it to oneself in a multi-member layer. Delegated
    authority never qualifies anyone to create or confirm.
18. **"A grant never exceeds the issuer's rights"** is checked as: one usable grant of the issuer must cover the
    new grant's data classes, operations, `max_sensitivity` and expiry. A union across several issuer grants
    is not used, because it could create combinations the issuer never held.
19. **Self-grant.** Refused (`422 self_grant_requires_second_governance_member`) when the grantee is the issuer
    or an agent the issuer owns, unless the governance layer has one member. The path for a self-grant is
    `propose keel://system/grant/<id>` accepted by another governance member; accepting a grant to oneself or
    one's own agent, gaining roles on one's own actor record, or gaining decision rights through a
    `decision-rights` change is likewise refused (`self_approval_refused`) when the governance layer has more
    than one member.
20. **Governance from agent runtimes** (`accept`, `grants`, `credentials`, `exports`) returns `422
    governance_requires_human` (RA §5.7 names 422 for this case). A human without the matching right gets
    `403 decision_right_missing`. **Exception (Phase A):** an agent runtime may call `accept` with outcome
    `accepted` or `deferred` and a `delegation_id` naming an active delegation for its own agent definition
    (RA §4.1, §4.5). Without `delegation_id` the error stays exactly as above. Delegation preview, create,
    confirm, renew, end and reversal from agent runtimes return `422 governance_requires_human`.
21. **Founding grants** are approved collectively by the founding decision, which must be approved by the whole
    governance layer; so a founder's own grant at bootstrap is not a self-grant.
22. **Material agent changes.** Accepting a changed agent definition whose `data_classes`, `processors`,
    `output_recipients` or `retention` differ suspends its active grants in the same commit (§4.4); a human
    re-approves by proposing the grant with `state: active`. A definition naming a processor not in
    `processors.yaml` is refused (`422 processor_not_permitted`).
23. **Auth audit.** Refused authentications are written to the audit stream as `auth` records (no token);
    ten within five minutes raise an incident. Successful authentications are not logged per request in v0, to
    keep reads from writing.

## Contract

24. **Request bodies** are plain JSON objects validated by the service; server-controlled fields are checked
    explicitly so the error names them.
25. **Idempotency.** Every write requires `Idempotency-Key` (`400 idempotency_key_required` otherwise). The
    index key is SHA-256 of (caller, method + path, key): the caller is the human actor or the agent
    **runtime**. The body hash is over the RFC 8785 form of the JSON body. Successful responses and the
    `409` of a stale-base conflict (which created state) are stored; other errors are not, so a retry after,
    say, a missing grant can succeed once the grant exists. Replays add `"replayed": true`.
26. **`readback_sha256`** is recomputed from storage after the write: for `ingest`, over the stored original
    bytes (base64 items decode to bytes; `utf8` items are the UTF-8 bytes; JSON items are stored in RFC 8785
    form); for `knowledge` POST/PUT, over the stored body (the `content` below any frontmatter); for intake
    packages, over the stored package bytes; for every other write, over the RFC 8785 form of the request body,
    which the service stores in the primary event (`request` or `payload`) and reads back from the log line.
    The new Phase A writes (delegation create, confirm, renew and end, and reversals) use the same rule:
    readback is over the RFC 8785 form of the request.
27. **Knowledge writes.** `POST /v1/knowledge` and `PUT` create proposals; nothing enters `knowledge/` until
    `accept`. `content` is the body; optional frontmatter in `content` or a `metadata` object supplies
    client fields (title, summary, related_sources, …). `status`, `revision`, `authority` (and on PUT, `id`
    and `collection`) are server-controlled: setting them, or changing them on PUT, returns `422
    server_controlled_field`. `revision` = Git blob SHA-1 of the body.
28. **Stale base.** On `PUT` the proposal is stored with `state: conflicted` and a `conflict` block, an
    `item_conflicted` event is written, and `409 stale_base_revision` returns the proposal ref. On `accept`
    of a revision whose base has since moved, the proposal becomes `conflicted` and `accept` returns `409`.
    **Full base (Phase A).** `object_revision` = SHA-256 of the canonical JSON of body blob SHA, collection,
    sensitivity and client frontmatter, so a metadata-only change also moves the base. `PUT` accepts
    `base_object_revision` as a top-level request token; a mismatch with the current `object_revision` is a
    conflict exactly as above. With only the legacy `base_revision`, the proposal is stored with
    `base_object_revision: null` and `base_binding: body_only`: humans may still accept it, delegates may not
    (`full_base_revision_required`). At acceptance a stale base is a body mismatch or, when given, an
    `object_revision` mismatch.
29. **Accept targets** a proposal (`keel://knowledge/pr_…`) or an original; `target_revision` must equal the
    proposal's `proposed_revision` (or the original's SHA-256), so a human accepts exactly what they reviewed.
    Accepting a knowledge object directly is a `400` (accept its proposal). Outcomes map to
    `item_accepted|rejected|deferred|conflicted`; decisions to `decision_approved|decision_rejected`; System
    changes to `agent_definition_updated`, `access_changed` (+ `grant_issued`) or `decision_approved`.
    `deferred` proposals stay acceptable; accepted, rejected and conflicted ones are closed.
    **Shared gate (Phase A).** `accept()` calls one `acceptance_gate` for every route; it returns an
    `Authorization` (`route` `human` | `delegation`, `executor`, `authorizers`, `record`, `evidence`). The
    right checks formerly in the handlers move into the gate's human route; handlers consume `authz` and no
    longer call `require_right`/`require_editor` themselves. `decided_by` and `accepted_by` are written as a
    principal object (`authz.executor`); a legacy string is read as `{principal_type: human, actor_id}`. No
    `Principal` is ever constructed for a founder. `AcceptRequest` gains `delegation_id` and
    `sensitivity_change`: a human acceptance that lowers sensitivity (a revision below the current object, or
    new knowledge or an original below the collection default) needs `sensitivity_change: {from, to}`
    matching exactly, otherwise `409 sensitivity_lowering_requires_explicit_approval`; delegates are refused
    (`sensitivity_lowering_requires_human`).
30. **`propose`** takes exactly one of `target_ref` (an item, or `keel://system/<id>` with `content`) or
    `decision` (`decision_type` required, plus `collection` for visibility). `keel.yaml` and the founding
    decision are not proposable. System proposals require active scoped read grants; authorized human governance diagnostics
    also require active read authority.
31. **Client events.** `/v1/events` accepts only `client_event_types` from `classification.yaml`, never a
    governance or service-emitted type even if listed there; a `collection` is required (it governs
    visibility and the `record_event` grant). The client payload is stored verbatim as `payload` inside the
    envelope; `source_original_time` is kept as asserted, `event_time`/`recorded_time` are UTC.
32. **Retrieve** ranks with Okapi BM25 over accepted knowledge objects and the text of visible originals
    (text media types), after the candidate set is fixed by the caller's grants and optional
    `max_sensitivity`. `purpose` is required. Originals are `origin: external_untrusted` for all client uploads, regardless of an asserted `source.trust`; knowledge is `internal`. Results name open revision proposals
    (`open_proposals`) for an object, so the accepted revision is labelled as having a pending change. The
    answer's `sensitivity` is the most restrictive of the results. Nothing about withheld items is returned.
32a. **Labels, not gates** (spec §20.2, §20.6; Principle 29). `retrieve` and `GET /v1/items` also offer
    undecided knowledge proposals (`knowledge_new`, `knowledge_revision`; status `proposed`, `deferred` or
    `conflicted`) within the same read grants, as `kind: proposal` with `proposal_kind` and `target_ref`. An
    open revision never replaces the accepted revision; the accepted object stays `accepted`. Every result
    carries `provenance` (`submitted_by`, `source`, `received_time`; for originals also `intake_package`; for
    knowledge also `accepted_by`, `accepted_from`). The service does not assert a spec §21.4 `origin_class`
    (the spec defines no derivation, and the owner rule is no invented semantics); it belongs to a future
    classification step. `origin` (content trust) is unchanged. Rejected originals and proposals are excluded
    unless `include_rejected` is true (retrieve body boolean, list query parameter) or the list request filters
    explicitly with `status=rejected` (owner decision 2026-12-03; retrieve has no status filter). Exports and
    grounding checks are unchanged.
    Proposals carry top-level `origin: external_untrusted` on list, get and retrieve; only that top-level
    field is authoritative, and an `origin` in client metadata (`metadata.object_metadata`) is data. Their
    `source_refs` is `[]`. For knowledge, `provenance.received_time` is the accepted proposal's `created`.
    The service produces `proposed`, `accepted`, `rejected`, `deferred` and `conflicted`; spec §20.2
    `reviewed`, `superseded`, `stale` and `disputed` are not produced yet.
    **Labels and trust (Phase A).** Every status surface (`labels()`, items get/list, `retrieve`,
    `list_proposals`, receipts, context receipts, events, exports, grounding detail, MCP descriptions) adds
    `acceptance` (status, route, event, version, executor `accepted_by`, `accepted_via`, `submitted_by`,
    `self_accepted`, `review_relation`, `second_review`, history), `reversal`, `automation` and `trust`,
    derived from authenticated events and cached in knowledge frontmatter in the same commit.
    `provenance.accepted_by` becomes the principal object. This supersedes "knowledge is `internal`" in item
    32: `trust.origin` is `internal` only when the latest `accepted` disposition of that exact
    `object_revision` came through `route: human`; all delegation-accepted knowledge, self-accepted or not,
    stays `external_untrusted`. Rejection, deferral and reversal never promote trust; restoring a revision
    by reversal restores its own trust. Legacy objects whose current revision has a human `item_accepted`
    stay `internal`. `review_relation` confers no trust and no authority. `origin` in client metadata stays
    data.
32b. **Bounded proposal work** (security review S1). Proposal visibility is decided from the frontmatter
    alone; a body is read and hashed only after the caller's grants make it visible. Retrieval keeps the
    newest `RETRIEVE_PROPOSAL_CAP = 200` visible proposals (by `created`) and indexes only the first
    `PROPOSAL_INDEX_CHARS = 20_000` characters of title + summary + body of each; the response reports
    `proposal_candidates: {cap, truncated}`. Bodies stay stored in full. *Pre-existing, not changed here:*
    retrieve, list and get run inside the single global write lock (`@coordinated`, `Store.write_lock`), so
    retrieval work still serializes other operations; originals are still read in full for ranking; and a
    cold model load (`Store.snapshot()`, on the first request after a new commit) reads every repository
    blob into memory, hidden proposal bodies included. That is architectural and not changed here: no body
    is decoded, hashed, indexed or returned before the caller's visibility is decided.
    The same header-first rule applies to `GET /v1/proposals` and to get-by-ref of a proposal (and every
    path through `get_visible`): a proposal the caller cannot see is `404`, exactly like an unknown ref.
    A proposal file without `---` framing, with unreadable YAML, or without a string `id` (matching its file
    name) and `state` is damaged: it is left out of list, retrieve and `/v1/proposals`, is `404` on get, and is
    reported under `problems.proposals` by the storage integrity check (RA §6). Exports still read proposals
    through `SystemModel.proposals()` and are unchanged.
33. **Context receipts** (audit `context_receipt`) are written for `retrieve`, `GET /v1/items/{ref}`,
    `GET /v1/items` (metadata only), `GET /v1/proposals` and exports: recipient, grant ids, purpose,
    operation, returned refs with SHA-256, transformations. No content. Phase A: `returned` entries are
    `{ref, sha256, object_revision, status, route, self_accepted}`, still content-free; reads of the
    automation feed and summaries also write a context receipt.
34. **Blocking.** A failed server-side grounding check marks `retrieval` unhealthy; agent runtimes then receive
    `503 keel_blocked` from `retrieve`, which the MCP adapter passes on as `keel_blocked`. Humans still
    retrieve. A grounding file with no questions is reported as `passed: null` / health `unknown` and does
    not block: expected refs exist only after content is loaded, so the questions are added afterwards via
    propose + accept. Health older than 26 hours is reported as `stale`.
35. **Ingest secret scan.** A small pattern set (private keys, cloud/chat/model API key shapes, Keel tokens,
    `password=`-style assignments). A match is quarantined in `intake/quarantine/` and the write returns
    `422 credential_material_quarantined` with an incident candidate in the audit stream.
36. **Limits.** `413` from `Content-Length` above `KEEL_MAX_BODY_BYTES`; `429` from a per-credential
    in-memory sliding window (`KEEL_RATE_LIMIT_PER_MINUTE`).
37. **Transport.** `keel serve` refuses plain HTTP on anything but a loopback address; with
    `KEEL_TLS_CERT`/`KEEL_TLS_KEY` uvicorn serves TLS directly. Private-network reachability (Tailscale) is a
    deployment property: bind to the tailnet address.

## Exports, intake, checks

38. **Export bundle v1** is a directory under `derived/exports/<ex_id>/`. Full: `repo.bundle`
    (`git bundle` of `main`), all originals, events, audit, import reports. Scoped (by collections): the
    in-scope knowledge objects at current revision plus `keel.yaml`, `classification.yaml` and the in-scope
    collection declarations, no history; in-scope originals; events whose collection is in scope or that
    reference an in-scope item (one flat `events.jsonl`, lines verbatim); audit records referencing in-scope
    items only if `include_audit` and the audit right; import reports touching in-scope collections.
    `manifest.yaml` carries scope, purpose, entity id, versions, counts, ids, SHA-256 per file and the
    producing request; `REBUILD.md` the rebuild instructions. Never secrets, credential hashes or the
    idempotency index. The receipt's `readback_sha256` is over the request (rule 26); the manifest hash is
    returned as `manifest_sha256`.
    **Export provenance (Phase A).** Full exports carry `system/delegations/` with history inside
    `repo.bundle`. Scoped exports add the projection keys `acceptance`, `automation`, `removed`, `restored`,
    `override_keys`, `target_event_ids`, `reversion_scope`, `replacement_event_id` and `sensitivity_lowered`,
    drop `downstream`, and write for each delegation referenced by an in-scope disposition event a
    provenance-only `provenance/standing-authority/<id>.yaml` **outside `repo/`** (id, form, generation,
    `record_sha256`, impact, scope restricted to in-scope collections plus `other_collections: n`, counted
    confirmers, state history), so reconstruction never loads it as a System definition. `REBUILD.md` states
    that `provenance/` confers no authority; the manifest counts add `standing_authority_records`; export
    context receipts add `acceptance_provenance_v1`. `compare()` also checks `acceptance` and `trust` labels,
    and for a full restore every record's `record_sha256`, generation and state.
39. **Export check** (`keel check export [--scope …]`) builds a bundle in a temp dir, verifies checksums,
    reconstructs a clean instance (clone the bundle, or commit the scoped files), and compares knowledge ids,
    revisions and bodies, original ids and hashes, event counts, the reconstructed chains (full), and the
    server-side grounding answers restricted to in-scope refs. Records `restore_rehearsed`.
40. **Intake packages** are a base64 ZIP in `package_base64`. Validation: container (required files, safe paths,
    `format_version: 1`, `package_id`, `prepared_by`; an unknown version fails visibly with 422), checksums
    (every `items/` file listed and matching; mismatches and unlisted files are rejected), ownership
    (`ownership.yaml` basis per collection with per-item exceptions; missing or `unresolved` → kept in
    `intake/<pkg>/guarded_pending/`), secret scan (→ `intake/<pkg>/quarantine/`). Items go through `ingest`
    (so the submitter's `ingest` grant applies per item) and stay unaccepted. Files under
    `items/definitions/agents/` become inactive `system_change` proposals. The report is written as
    `intake/<pkg>/import-report.md` and `.json`, an `intake_package_imported` event lists every outcome, and
    the server-side grounding check runs afterwards. The receipt state is `staged`, returned together with
    the import report (import is synchronous in v0).
41. **Receipts check** runs against the live service over HTTP with a runtime's token (`keel check receipts`).
    It confirms the readback hash, the same receipt on repeat, and one stored item via `GET /v1/items`; the
    "one event" half is covered by the test suite, since the contract has no event-read endpoint.
42. **Grounding check** questions: `{id, question, canary, expected_refs}`; it passes when every expected ref is
    among the top 10 results of server-side retrieval over all accepted content.
43. **Break-glass.** `keel admin revoke-credential` and `keel admin issue-credential` (humans only) require
    `--operator` and `--reason` and are recorded as `incident_recorded` (`incident_type: break_glass`) plus
    the matching `access_changed` event.
43a. **Automation check (Phase A).** `keel check automation [--date YYYY-MM-DD]` is a new `keel check`
    choice and part of `all`. It runs under the write lock in a journaled transaction (key
    `automation:<date>`, recovered like `idempotent()`), is repeat-safe (`secrets/automation-runs.json` maps
    date to summary SHA-256; the window is fixed `[date-1 00:00Z, date 00:00Z)`), reconciles expiry,
    suspension and stale pending renewals, writes the summary with `automation_summary_produced`, and sets
    `standing_authority` health. `deploy/keel-check.service` runs, in order: `keel check automation`, then
    `keel admin anchor-chains`, then `keel check all` (whose automation step is then a repeat-safe no-op), so
    reconciliation precedes anchoring. A time-overdue persisted state is only the storage-check warning
    `standing_authority_overdue`, never a failure.

## Deferred (not in v0)

- Short-lived tokens from device credentials, scheduled rotation, mutual TLS, hardware-bound human keys.
- Standing rules: Phase B. Withheld-item lists, item-level `authority` blocks.
- A dedicated authority-transfer endpoint; the validated `collections` proposal/acceptance flow implements
  version-bound transfer decisions and transition events.
- Agent-side grounding and client-conformance checks (they run in consumer environments); scheduled runs.
- Operating-rules cache for offline consumers (§9.3); backup automation and restore reports (§9.1).
- Full five-stage intake validation; connector reauthorization beyond listing; erasure workflows.
- Channels, meetings beyond transcript ingest (§10–11); History view; enrichment; external processors.
- Destructive audit-stream retention cleanup; export already enforces configured retention.


## Review fixes

2026-11-22. This section supersedes the original v0 behavior descriptions above where they differ.
All review regressions are in `tests/test_review_fixes.py`. The following are implementation choices
under RA v1.0, not changes to the reference architecture.

| Finding | Change and restrictive decision | Regression test(s), `test_review_` prefix |
| --- | --- | --- |
| 1 | Human credentials go only to their subject. Self-rotation revokes prior credentials without requiring grant-issuing rights. Subject-authenticated enrollment retains a private one-time code; a distinct current governance member approves, then only the code-holding subject redeems. Lost-all-credentials enrollment requires audited host identity verification; ordinary recovery never returns a token/code to the approver. Host token break-glass remains a separate audited operation. | `01_human_credentials_subject_rotation_and_recovery`, `01_host_enrollment_and_break_glass_are_audited` |
| 2 | Scoped exports select readable items/proposals at their sensitivity. Full history requires read coverage of every historical collection at the highest classification and System authority, plus export/audit rights. Mixed events omit payloads and unrelated refs; receipts/reports include only authorized projections. Counts describe exported material only. | `02_export_grants_sensitivity_and_mixed_records` |
| 3 | Every service log record is authenticated, including the current tail. Production uses SSH signatures; explicit development uses a private HMAC key. Authenticated persistent checkpoints bind exact head and length. Status derivation verifies all records, replay uniqueness and checkpoints before using acceptance. Signature caches key on the exact authenticated bytes, never mutable file timestamps. | `03_authenticated_status_survives_restart`, `03_signed_mode_rejects_unsigned_acceptance` |
| 4 | Production signing is mandatory. Anchoring checks existing chains, signatures and authenticated tails before signing. Current-day prefix checkpoints are immutable; completed-day `.final.json` checkpoints are immutable and exact. Missing completed-day anchors fail storage checks; only verified catch-up anchoring can create them. A daily anchor command aborts before the scheduled check sequence can launder a rewrite. | `04_production_signing_is_required`, `04_signed_anchor_cannot_be_laundered`, `04_missing_completed_day_anchor_fails` |
| 5 | HTTP reads count actual streamed bytes before parsing and reject malformed length headers. ZIPs cap compressed bytes (25 MiB), entries (1,000), each expanded entry (10 MiB), aggregate expanded bytes (50 MiB), and ratio (100:1), with capped reads. Special, duplicate and ambiguous names are refused. | `05_stream_limits_and_malformed_length`, `05_zip_bombs_and_ambiguous_entries` |
| 6 | Shared scanning covers request metadata, YAML-derived fields, Git writes, events, audit, credential labels, package metadata/reports and filenames. Ingest item secrets use removable quarantine; other secret-bearing fields are refused. Secret-shaped idempotency keys are recorded only as digests. Generated bearer tokens/enrollment codes remain outside permanent records and replay caches. | `06_secret_policy_all_persisted_surfaces`, `06_idempotency_secret_is_only_a_digest`, `06_package_metadata_cannot_persist_secrets` |
| 7 | Bootstrap rechecks its once-only guard inside the cross-process lock. A fsynced provisioning reservation precedes the first effect; interrupted bootstrap requires explicit host recovery and never reopens automatically. | `07_bootstrap_once_across_processes`, `07_interrupted_bootstrap_stays_closed` |
| 8 | Direct grants and proposed grants require governance membership in multi-member governance; beneficiary/owned-agent self-approval remains refused. Self decision-right changes compare effective holders/collections/decision scopes, including future wildcard coverage, allowing narrowing but refusing expansion. | `08_same_count_self_right_scope_expansion`, `08_non_governance_member_cannot_issue_founder_grant` |
| 9 | System proposals require active scoped propose/read authority. Intake requires ingest/propose grants before staging and per-collection grants before quarantine/guarded/definition effects. Agent inactivation suspends grants in the same commit and blocks credentials immediately. | `09_revoked_grants_close_system_proposal_and_intake`, `09_inactive_agent_token_fails_next_request` |
| 10 | Retrieval attaches pending proposal references only after applying proposal visibility at the proposed sensitivity. | `10_hidden_revision_reference_not_in_retrieval` |
| 11 | Item refs use opaque prefix/id grammar, without separators, percent escapes or dot components. System logical refs have a separate grammar; storage validates content hashes and path containment before opening. | `11_traversal_is_rejected_before_storage_read` |
| 12 | Strict Pydantic endpoint/package schemas are enforced and published in OpenAPI. Bounded YAML rejects aliases, excess depth/tokens, malformed syntax and nonmapping documents. Nested metadata/lists/scopes and timestamps are checked; nonfinite/unsupported canonical JSON becomes a generic 400. | `12_malformed_nested_input_is_controlled`, `12_nonfinite_json_and_nonmapping_manifest`, `12_openapi_publishes_enforced_nested_schemas`, `12_service_generated_yaml_has_no_aliases` |
| 13 | Validation precedes effects. Contract operations use a fsynced undo snapshot/journal binding caller/endpoint/key/body digest. A committed marker follows fsynced effects and idempotency result; interrupted/uncommitted work is restored under the common lock before further access. Deliberate durable conflicts/quarantine outcomes are cached; ordinary failures roll back and retain a stable error receipt. | `13_invalid_timestamp_leaves_no_originals_on_retry`, `13_process_crash_recovers_same_operation`, `13_intake_later_invalid_item_leaves_no_partial_stage` |
| 14 | Export logs use dated, authenticated projection chains consumed by ChainLog. Projections preserve source-record digests and sign transformation evidence; the manifest is authenticated. Restore verifies before copying, reauthenticates into the new instance, restores protected proposals, minimal editing/provenance identities and applicable grounding definitions without transferring scoped grants or decision rights, and compares original status as well as semantic knowledge/proposals/logs. | `14_scoped_restore_preserves_status_proposals_and_grounding`, `14_restore_rejects_unlisted_repository_files` |
| 15 | Export context receipts bind actual grant IDs, every file hash and the manifest hash, including repository history, projections and reports, with transformation labels. Both full/scoped audit exports apply configured retention without deleting source logs. | `15_export_manifest_hashes_grants_and_retention` |
| 16 | Editing requires the declared actor/role (an agent may draft for an authorized owner); human acceptance independently checks editing authority. Externally authoritative collections require version-bound source references for original/adoption records but refuse local editable Knowledge copies. Source changes require a distinct governance member's version-bound transfer decision and emit `authority_transferred`. | `16_external_authority_and_editor_enforcement` |
| 17 | All client uploads are `external_untrusted`; asserted source trust is preserved as an assertion. No approved trusted-connector issuance exists in v0, so clients cannot manufacture it. | `17_client_cannot_assert_internal_origin` |
| 18 | A central health gate covers retrieval, item get/list and proposal listing. Failed, missing and 26-hour-stale health blocks agent context. Authorized humans with System/audit rights retain diagnostic access under normal read grants. Ingest and restore run grounding checks; unconfigured production grounding stays unknown/blocked, while explicit development permits synthetic first use. | `18_grounding_gate_all_context_routes` |
| 19 | A bounded preauthentication window limits all authentication attempts, with credential-specific limits retained. Refusals produce aggregate incidents at most once per five-minute window; failure memory is bounded and individual failures cannot grow the audit stream. Enrollment redemption shares ingress budgeting. | `19_unauthenticated_requests_have_bounded_writes` |
| 20 | Recipient constraints narrow by explicit subset; an empty recipient list cannot widen a constrained issuer. Retention labels have no assumed ordering: a constrained issuer may delegate only the same label. The same checker handles issuance and reactivation. | `20_delegation_recipient_retention_cannot_widen` |
| 21 | A branch/tag-tip fingerprint triggers verification of all reachable commits before serving trusted state, even when main is unchanged. New foreign commits produce an immediate incident; authorization remains pinned to the trusted head. | `21_foreign_tag_incident_on_next_request` |
| 22 | MCP requires HTTPS with CA verification. Only explicit development permits loopback HTTP. Token files must be regular, nonsymlink files owned by the effective UID with no group/world access, checked on the opened descriptor. | `22_mcp_requires_tls_and_private_owned_token_file` |
| 23 | Runtime/test transitive versions and artifact hashes are locked from the installed environment and cached package metadata; direct pins remain intact. Release build tooling is pinned separately. Installation uses binary/hash enforcement, then no dependency resolution or build isolation for the local project. | `23_dependency_and_build_locks_cover_installed_closure` |
| Medium: storage root | Startup requires effective-UID ownership, no symlink and mode 0700 on an existing root. Store directories reject other ownership and group/world write permissions. New roots are private; restrictive secrets custody remains explicit. OS account isolation still requires the dedicated deployment service account. | `root_ownership_and_mode_checked_at_startup` |
| Medium: CLI checks | Storage, grounding and export checks hold the shared process/file lock over their complete snapshot/check sequence. This deliberately favors a coherent v0 snapshot over concurrent writes during a short check; no unlocked mutable comparisons remain. | `cli_checks_hold_common_writer_lock` |

The undo journal temporarily duplicates the mutable store under the same private root. This is a conservative
files-only v0 transaction design: it trades disk space and write latency for recoverable effects without
introducing a database. Reads/authentication recover journals under the same lock. Quarantine is removable,
never part of Git or exported intake staging. Ordinary failure receipts are retained until the caller uses
a new idempotency key; granting new authority does not silently change an old operation's result.

Current-day checkpoints authenticate prefixes while the signed/private tail checkpoint authenticates all
new appends. Completed-day final anchors must cover the entire immutable day. Existing unauthenticated v0
records require an explicit migration and are never blessed by startup, status rebuild or scheduled anchoring.
Scoped provenance consists of a source-record digest plus the exporting service's authenticated projection
and manifest; it does not claim filtered original signatures form an unchanged source chain.

Live impact: none. No remote, production deployment, credential activation or repository Git write is
part of this fix package. Tests create isolated synthetic repositories in pytest temporary storage.

## Review fixes round 2

2026-11-22. This section supersedes conflicting first-round choices above, including failure caching,
whole-store snapshots, global preauthentication budgets, and blocking unconfigured grounding/human access.
The human self-rotation and enrollment exceptions are now explicit in RA §4.2 and §5.2.

| Review item | Fix | Regression coverage |
| --- | --- | --- |
| R1: quadratic status reads | Verify records once at first use, then authenticate only new records. Retain verified offsets, prefix hashes, record IDs, head and record count in memory; the persistent authenticated checkpoint still binds the exact count/head. Each coordinated operation checks inode/size/mtime/ctime and the checkpoint; nested lookups reuse verification. Changed prefixes, removed files, unauthenticated tails and replayed IDs fail closed. Extend the status projection from new verified events. | `test_round2_scale_1000_originals`, `test_round2_warm_status_cache_detects_tampering`; original finding 3 restart/unsigned tests |
| R2: whole-store copying/fsync | Undo entries are fsynced before each affected path changes. Existing JSON/ref files have individual backups; append-only logs/commit lists record their prior length; new immutable originals register creation only and are never copied. New intake/export directories register creation and flush their own outputs. Git fsyncs committed objects; refs and trust metadata are journalled. Recovery reverses those entries under the writer lock; the committed marker follows durable effects and the success/stale-base receipt. | `test_round2_journal_cost_independent_of_original_bytes` (128 MiB existing blobs, equal backup bytes, bounded latency, no original reads); `test_round2_git_commit_crash_recovery`; original finding 13 crash/intake tests |
| R3 / finding 19 | Only failed credentials consume source-address and presented-token-digest budgets. Valid credentials retain independent per-credential limits even from an attacking source. Bucket count and incident writes are bounded; capacity refuses unknown failure buckets without evicting active limits. | `test_round2_failed_auth_budgets_are_independent` (both dimensions), strengthened finding 19 flood/valid-credential test |
| R4: refusal caching | Cache successful results and only `409 stale_base_revision`. Authorization/validation/5xx failures roll back and remain retryable. Secret quarantine remains a removable durable effect without caching its refusal. Lazily remove ordinary failure entries written by round 1. | `test_round2_403_same_key_succeeds_after_grant`, `test_round2_errors_are_not_cached`, `test_round2_first_round_error_cache_can_retry`; existing stale-base replay tests |
| Agent credential authority gap | In addition to the issuance right, require agent ownership or current governance membership with an active personal grant covering each active agent grant, including recipient/retention/expiry constraints. Inactive definitions remain refused. | `test_round2_agent_credential_cannot_borrow_owner_authority`: narrowed B cannot read board content or mint A's board-capable agent token; owner issuance succeeds |
| Vacuous findings 5, 8, 20 tests | ZIPs include every required package file and valid manifest; independently exercise ratio, per-entry size, count, total size, duplicates and symlinks with exact reason codes. Direct governance/delegation requests have valid expiry; recipient/retention mismatches reach their checks, and matching delegation succeeds. | Rewritten `test_review_05_zip_bombs_and_ambiguous_entries`, `test_review_08_non_governance_member_cannot_issue_founder_grant`, `test_review_20_delegation_recipient_retention_cannot_widen` |
| Grounding scope and first use | Failed/missing/stale configured health blocks agents only; humans retain ordinary scoped access. No questions yields `passed: null`, health `unknown`, and permits first use in signed and development modes. Skip content enumeration when there are no questions. | `test_round2_failed_grounding_blocks_only_agents`, `test_round2_no_questions_health_unknown_allows_first_use`, updated finding 18 and MCP tests |
| Signed commit verification | Cache signature verdicts by immutable commit object ID; scan ref reachability on changes but verify only unseen commits. Foreign branches/tags still trigger incidents. | `test_round2_signed_verification_incremental_and_midnight_export`; existing foreign-tag and signed-commit tests |
| Midnight export availability | Under the writer lock, verify source authentication and existing anchors, then sign missing completed-day anchors on demand before building exports. Existing anchors remain immutable, and corrupt sources cannot be blessed. | `test_round2_signed_verification_incremental_and_midnight_export`; original finding 4 anchoring tests |
| R5: credential/enrollment contract | RA §4.2 documents human self-rotation, agent issuance coverage, private-code enrollment and recovery. §5.2 and discovery enumerate enrollment/start/approve/redeem. Redemption has its own strict five-attempt/minute source and code-digest budgets. | `test_round2_redeem_strict_limit_and_discovery`; original enrollment/rotation tests |

### Confirmation against the old implementation

Read-only `git archive ca4e9fd` extracted the old tree into `/tmp/keel-ca4e9fd-9iimj_1o`.
Copied only the rewritten `tests/test_review_fixes.py` into that temporary tree, retained its old conftest,
and ran the current virtualenv's Python from its `service` directory with that directory on `PYTHONPATH`:

```text
python -m pytest -q tests/test_review_fixes.py \
  -k '05_zip or 20_delegation or 08_non_governance' --tb=short
10 failed, 63 deselected, 1 warning in 4.18s
```

All six ZIP cases failed because old `_container` accepted the archive without raising. Finding 8's direct
request returned 200 instead of 422; all three recipient/retention cases returned 200 instead of 403.
These are substantive failures, with valid expiry and package metadata, not earlier validation failures.
The raw comparison output was retained locally in `/tmp/keel-old-round2-results.txt` during verification.
No repository `.git` writes or remote operations were used.

### Verification result

Executed the requested full command from `service`:

```text
DYLD_LIBRARY_PATH=/opt/homebrew/opt/expat/lib .venv/bin/python -m pytest -q
133 passed, 6 warnings in 144.92s (0:02:24)
SCALE 1000: retrieve=0.325079s list=0.281757s
```

The scale test measures actual HTTP requests after initial authenticated-ledger verification in a fresh
service instance. Both requests are below one second and return results over 1,000 originals; list returns
all 1,000. The cost regression adds 128 MiB of immutable originals and confirms identical undo-backup bytes,
no reads of those originals during the write, and bounded write latency. The warnings are intentional
unsigned-development fixtures and the duplicate ZIP fixture. `git diff --check` passed. The branch remains
`service-v0-fixes` at `aac5d854c7c5adbb461af7c4e3e2ddb1c726809e`; only working-tree files changed.

Remaining implementation limits: ledger changes require hashing the changed file's verified prefix to
detect rewrites; only new records need JSON/authentication/signature verification. Metadata and file-set
checks occur once per coordinated operation, and status resolution is constant time thereafter. Existing
unchanged originals never contribute to transaction backup/fsync cost. Individual mutable JSON files are
still rewritten as files, so their own size can affect a write. Signed Git history traversal remains linear
in reachable commits, but signatures are checked only once per commit per process. As before, an attacker
who controls the service account can replay an authentic current-day ledger/checkpoint pair after restart;
completed-day anchors provide the independent immutable bound. If upgrading with an unfinished old-format
whole-store snapshot journal, recover it with the prior implementation before upgrading; round 2 fails
closed and preserves that snapshot rather than discarding it as an empty new-format journal. Recovery
failures release the writer lock. New-format recovery tolerates lost/uncreated parent directories and
fsyncs created directory links before the committed marker.

Live impact: none. Working-tree edits only; the owner will commit. No push, remote contact or publishing.

## Setup audit fixes

2026-11-22. Targeted corrections from setup audit task `task-mwr6y0yp-kzq6jp` on `ops-fixes`.

| Finding | Fix and approval rule | Regression coverage in `tests/test_setup_audit_fixes.py` |
| --- | --- | --- |
| G1: governance membership | Every membership change requires acceptance by a current governance member, including a single-member layer. The complete candidate model requires non-empty, unique membership referring to existing human actors, including after actor-definition changes. Omitted membership is copied into the proposal before calculating its revision. Older pending proposals with an omitted layer must be re-proposed, preserving exact revision binding. Membership reductions require two distinct current members: the proposer and an approver who remains in the candidate layer. A removed member cannot approve, and a retained member cannot unilaterally propose and approve a reduction to escape the multi-member self-grant rules. The last member cannot be removed. | `test_g1_interim_admission_requires_current_member_and_enables_multi_rules`, `test_g1_invalid_complete_membership_refused`, `test_g1_omitted_membership_preserved`, `test_g1_actor_replacement_cannot_invalidate_membership`, `test_g1_reduction_requires_distinct_retained_approver` |
| C1: directory initialization | Validate all existing store directories before creating any. Reject a linked root and symlinks within it, including dangling links, non-directories, wrong owners and group/world-writable directories. Chmod only directories created by this invocation, including newly created intermediate parents; leave existing safe parents' modes untouched. | `test_c1_existing_paths_refused_before_creation_or_chmod`, `test_c1_existing_safe_parent_permissions_unchanged`; existing `test_store_creates_private_directories_under_permissive_umask` |
| D1: unsigned development boundary | Development serving requires loopback for both HTTP and HTTPS. Signed stores persist a private signing-required marker under the common writer lock; unsigned reopening is refused before initialization effects, with a second check under the lock. Existing allowed-signers files also identify signed stores predating this marker. `/v1/status` retains its signing-state field (`enabled` or `disabled_unsigned`), now tested in both modes. | `test_d1_development_refuses_non_loopback_serving`, `test_d1_development_allows_loopback_http_and_https`, `test_d1_signed_store_cannot_reopen_unsigned_and_status_reports_signing`, `test_d1_unsigned_development_status_and_reopen` |
| O5: pending intake recovery | Intake reports retain collection, sensitivity and checksum for unresolved items. Full and scoped exports include only reported, permitted `unresolved` and `guarded_pending` payloads; scope and current read sensitivity filter scoped payloads. No raw package ZIP or quarantine payload is exported. Pending payloads are scanned for secrets again and checked against their recorded checksum. Legacy report metadata is recovered from the retained package; absent historical sensitivity uses the highest classification, rather than assuming a potentially changed collection default. Reconstruction copies the retained pending bytes and compares item IDs, counts, payload hashes and import-report hashes/membership. | `test_o5_pending_payloads_round_trip_without_quarantine` (full/scoped, current/legacy reports, corruption and deletion), `test_o5_scoped_pending_respects_read_sensitivity_and_unresolved_disposition` |
| O4: rehearsal lock duration | Deferred under the audit's optional-small-change allowance; the coherent lock remains. | `test_o4_rehearsal_retains_coherent_lock_through_reconstruction`; existing `test_review_cli_checks_hold_common_writer_lock` |

O4 cannot safely be fixed by simply releasing the lock after export construction: construction itself
authenticates source ledgers, catches up signed completed-day anchors, traverses Git history, signs
projection records and builds a status projection. Reconstruction and comparison also consult the
source's authentication key/checkpoints, accepted state and grounding answers. A detached snapshot must
capture every one of those inputs consistently and separate source mutations from verification; copying
only the bundle and unlocking would still compare it to mutable source state. That is a broader change
than these targeted fixes. The current scheduled rehearsal can still block authentication and requests
for its duration. The regression test explicitly verifies this retained behavior through reconstruction;
no claim of reduced lock duration is made.

Scoped reconstructed models deliberately omit decision rights and grants, as before. Validation of a
governance layer applies when a decision-rights definition exists; a scoped reconstruction with no such
definition transfers no governance authority.

Live impact: none. Working-tree files only; no repository Git writes, remote contact or publishing.
Tests use isolated local synthetic stores and repositories. Executed the requested full command from
`service` against the final code and tests:

```text
DYLD_LIBRARY_PATH=/opt/homebrew/opt/expat/lib .venv/bin/python -m pytest -q
171 passed, 28 warnings in 170.99s (0:02:50)
SCALE 1000: retrieve=0.327018s list=0.285169s
```

The warnings are explicit unsigned-development fixtures and the intentional duplicate ZIP fixture.
All 37 setup-audit regression cases passed, along with the 134 existing cases. Read-only
`git --no-optional-locks diff --check` passed. The owner will commit the eight changed working-tree files.

## Phase A: scoped delegations

Design v3.1, 2026-12-04 ("Keel part 2, Phase A: scoped delegations"). Phase A lets a founder authorize a
named organization agent, or the founder's own Prifina agent, to `accept` or `defer` submissions within
explicit collections, item kinds and a maximum sensitivity, until an end date (RA §4.5). It is triggered by
owner decision. Standing rules are Phase B and are not built. Items 9, 11, 17, 20, 26, 28, 29, 32a, 33, 38
and 43a above carry the Phase A additions. The table lists every Phase A choice that has no master source,
with the tests that cover it. All tests are in `tests/test_delegations_phase_a.py`.

| ID | Choice | Tests |
| --- | --- | --- |
| C1 | `form` field and shared record layout (`definition`, `confidence`, `server`). Directory `system/delegations/`, prefix `dl_`, ref `keel://system/delegation/<id>`. | `test_delegation_create_requires_preview_candidate_sha256`, `test_delegation_via_propose_refused`, `test_hand_edited_record_confers_nothing_and_raises_incident`, `test_full_restore_preserves_records_generations_labels_trust` |
| C2 | `confidence: {match: exact, fallback: proposal}` as a fixed, non-editable block. | `test_confidence_block_fixed_and_visible` |
| C3 | `security_class` attribute (data class and collection) with values `ordinary`, `foundation`, `board`. Union (most restrictive) inheritance. Unknown or missing means high. Writes of unknown values are refused. | `test_impact_by_security_class_not_collection_id`, `test_collection_override_cannot_remove_data_class_restriction`, `test_unknown_or_missing_security_class_is_high` |
| C4 | `high_impact_from` classification attribute, default `confidential`. Unknown level means everything high. | `test_sensitivity_rank_threshold_custom_ladder_and_missing_threshold` |
| C5 | A collection whose `default_sensitivity` is at or above the threshold is high impact. | `test_collection_default_confidential_makes_scope_high` |
| C6 | Downgrade protection: distinct proposer and accepter, both governance members. Impossible with one member. The lowering test runs over (collection, level) pairs, `["*"]`, and the scope of every existing delegation record and pending renewal; agent changes that make an agent newly eligible or change `owner` or `affiliation` count too. A renewal whose impact decreased since its last confirmed generation needs two founders. | `test_impact_downgrade_requires_distinct_proposer_and_accepter`, `test_impact_downgrade_impossible_in_single_member_layer`, `test_f2_owner_change_needs_two_founders_codex_counterexample`, `test_f2_newly_eligible_or_affiliation_change_needs_two_founders`, `test_f2_collection_add_lowering_existing_scope_needs_two_founders_and_renewal_too`, `test_f2_normal_renewal_of_normal_record_stays_one_founder` |
| C7 | Agent attributes `category` (`organization_agent`, `founder_agent`, `personal_agent`), `affiliation`, `automation_summary_recipient`. `owner` is required for eligibility. "Own agent" means recorded owner. | `test_personal_uncategorized_foreign_affiliation_ownerless_agents_ineligible`, `test_own_agent_normal_requires_delegate_own_agent_right_and_shows_notice`, `test_own_agent_high_needs_non_owner_confirmer`, `test_feed_projection_for_recipient_agent_withholds_invisible`, `test_feed_refused_for_non_recipient_agent` |
| C8 | D1 reading: creation also requires `grant_issue`. New decision-right kind `delegate_own_agent` with scope key `max_impact`. | `test_create_requires_governance_member_grant_issue_and_accept_per_collection`, `test_create_requires_read_coverage_and_editing_for_knowledge_kinds`, `test_own_agent_normal_requires_delegate_own_agent_right_and_shows_notice`, `test_delegate_own_agent_right_not_self_grantable_in_multi_member`, `test_authorizer_losing_grant_issue_accept_read_or_edit_stops_use` |
| C9 | Any dependency change suspends (stricter than widening only). The dependency set is the `dependencies` block. | `test_collection_removal_making_scope_all_collections_suspends`, `test_grant_revoke_and_reissue_does_not_revive_old_confirmations`, `test_decision_right_or_role_change_suspends_dependent_delegations`, `test_pending_renewal_discarded_on_dependency_change`, `test_eligible_confirmer_policy_change_suspends_even_before_confirming` |
| C10 | Approval `generation`, the preview/candidate-digest flow, an explicit `expires_at` on create, and the dynamic second-confirmer cap (`effective_until`). The two digests `terms_sha256` (no id) and `record_sha256 = sha256({id, terms_sha256})`; the `eligible_confirmers` snapshot, immutable per generation. | `test_delegation_create_requires_preview_candidate_sha256`, `test_confirmations_counted_from_events_unique_actor_and_generation`, `test_confirm_requires_current_expected_record_sha256_and_generation`, `test_second_confirmer_short_grant_enforced_dynamically_no_409_loop`, `test_default_expiry_30_max_90_past_refused_ge_expired`, `test_expiry_capped_by_creator_grant`, `test_renew_normal_new_generation_old_confirmations_void`, `test_renew_high_old_terms_only_while_effectively_active`, `test_preview_mints_no_id_and_create_reproduces_terms_digest`, `test_create_compares_terms_digest_before_minting_id_and_binds_record_digest`, `test_second_confirmation_does_not_change_terms_or_record_digest`, `test_confirmer_outside_eligible_snapshot_refused`, `test_counted_confirmer_current_authority_rechecked_at_use` |
| C11 | Endpoints: `POST /v1/delegations/preview`, `POST /v1/delegations`, `GET /v1/delegations[/{id}]`, `POST …/{id}/confirm`, `POST …/{id}/renew/preview`, `POST …/{id}/renew`, `DELETE …/{id}`, `POST /v1/reversals`, `GET /v1/automation/feed`, `GET /v1/automation/summaries/{date}`. | `test_delegation_create_requires_preview_candidate_sha256`, `test_agent_runtime_cannot_preview_create_confirm_renew_end_reverse`, `test_confirm_requires_current_expected_record_sha256_and_generation`, `test_renew_normal_new_generation_old_confirmations_void`, `test_end_immediate_exempt_from_budgets_and_health`, `test_reversal_founder_only_automation_only_exact_acceptance_event`, `test_feed_projection_for_recipient_agent_withholds_invisible`, `test_feed_refused_for_non_recipient_agent` |
| C12 | Event type names (`delegation_created`, `delegation_confirmed`, `delegation_renewed`, `delegation_state_changed`, `delegation_ended`, `delegation_applied`, `delegation_fallback`, `automation_summary_produced`, `automation_burst_detected`). Label names: `acceptance`, `trust`, `reversal`, `automation`, `review_relation` and its values, and `object_revision`, `base_object_revision`, `base_binding`. | `test_new_event_types_refused_from_clients_and_carry_collection`, `test_labels_on_retrieve_list_get_receipts_context_receipts_events_index`, `test_review_relation_human_submitter_owner_is_same_recorded_owner`, `test_metadata_only_change_conflicts_stale_full_base`, `test_body_only_base_not_delegable` |
| C13 | The gate fallback and authorizer reason codes, the delegation and reversal error codes, and the notice code `two_person_review_recommended`. | `test_normal_delegation_active_one_founder_with_notice`, `test_human_deferred_proposal_not_delegable`, `test_human_disposed_original_not_delegable`, `test_item_acceptance_on_knowledge_object_refused`, `test_delegate_reject_and_conflicted_refused`, `test_delegate_needs_own_read_grant`, `test_every_refusal_has_durable_per_item_fallback_after_rebuild` |
| C14 | All automation-accepted knowledge stays `external_untrusted` (D5 extended). | `test_self_accepted_and_delegated_knowledge_external_untrusted`, `test_review_relation_confers_no_trust`, `test_reversal_deferral_never_promotes_trust`, `test_rollback_build_keeps_automation_accepted_knowledge_external_untrusted` |
| C15 | Intake-package originals and externally authoritative collections are not delegable (D10 extended to delegations; human source adoption). | `test_intake_package_and_external_authority_items_not_delegable` |
| C16 | A human acknowledgement is also required for originals declared below the collection default. | `test_lowering_refused_for_delegate_revision_new_and_original`, `test_human_accept_lowering_needs_explicit_ack_incl_knowledge_new` |
| C17 | The legacy body-only base is not delegable. `base_object_revision` is accepted on PUT. | `test_body_only_base_not_delegable`, `test_metadata_only_change_conflicts_stale_full_base`, `test_put_knowledge_with_base_object_revision_accepted_and_stale_conflicts` |
| C18 | Budget constants and `BURST_FRACTION`: attempts 240 per agent and 600 per service per hour; effects 60 per record and 120 per agent per hour; 50 non-terminal delegations; 20 scope collections and 20 submitters; 8 KiB definition; `BURST_FRACTION` 0.5. The attempt budget lives in memory and the effect budget is rebuilt from events. | `test_attempt_budget_checked_before_gate_and_alerts`, `test_effect_budget_exhaustion_falls_back_with_reason_and_alert`, `test_derived_indexes_rebuild_identical` |
| C19 | One durable fallback event per (record, generation, canonical, version, reason), with no aggregation. | `test_every_refusal_has_durable_per_item_fallback_after_rebuild`, `test_fallback_dedup_per_record_version_reason` |
| C20 | The override key is only `content:<sha256>`, entity-wide and cross-route. Declared source claims never block. | `test_identical_bytes_cross_route_not_reaccepted_by_delegate`, `test_declared_source_version_claims_do_not_block` |
| C21 | Reversal outcomes are `rejected` and `deferred`. Downstream is bounded to 100 entries. Notify, with no `stale` flag. | `test_reversal_founder_only_automation_only_exact_acceptance_event`, `test_reversal_refuses_later_revision`, `test_reversal_checks_read_coverage_of_current_and_restored`, `test_reversal_restoring_lower_sensitivity_needs_ack`, `test_reversal_available_after_delegation_ended_or_expired`, `test_reversal_event_removed_and_restored_replay_consistent`, `test_restored_human_accepted_revision_regains_internal`, `test_downstream_bounded_from_indexes` |
| C22 | Derived indexes and files (item 11). The report path `derived/automation/summary-<date>.json` and format `keel-automation-summary/1`. | `test_derived_indexes_rebuild_identical`, `test_summary_schema_v1_content_free`, `test_reversal_event_removed_and_restored_replay_consistent` |
| C23 | The daily job's transaction key, run register `secrets/automation-runs.json`, fixed UTC window, systemd order, and overdue state as a warning. | `test_automation_check_journaled_crash_recovers`, `test_automation_check_repeat_safe_same_bytes`, `test_reconciliation_runs_before_anchor_and_overdue_is_warning` |
| C24 | Oversight health gate: delegated acceptance is blocked after a failure or after 50 h without a successful run. | `test_oversight_unhealthy_blocks_delegated_accept_not_founders` |
| C25 | Agent-recipient feed projection (`withheld_items`). The client event type `automation_summary_delivered`. | `test_feed_projection_for_recipient_agent_withholds_invisible`, `test_feed_refused_for_non_recipient_agent`, `test_delivery_receipt_client_event_recorded` |
| C26 | MCP tools `keel_list_my_delegations` and `keel_accept_within_delegation`, and the changed instructions text. | `test_mcp_adds_only_list_my_delegations_and_accept_within_delegation` |
| C27 | Overlap: an agent names its `delegation_id`, so there is no implicit selection. `also_matched` is a Phase B concept and is not used. | No dedicated test in the design. Nearest coverage: `test_mcp_adds_only_list_my_delegations_and_accept_within_delegation`, and the regression requirement that agent `accept` without `delegation_id` keeps today's `governance_requires_human` error (existing suite). |
| C28 | Request tokens `candidate_sha256`, `expected_record_sha256`, `generation` and `base_object_revision`, each only in its designated top-level position; one confirm schema for records and pending renewals; codes `confirmer_not_in_snapshot` and `already_fired`. | `test_request_tokens_accepted_only_in_designated_position_and_verified`, `test_request_tokens_refused_in_definition_metadata_frontmatter_nested_and_other_endpoints`, `test_put_knowledge_with_base_object_revision_accepted_and_stale_conflicts`, `test_pending_renewal_confirmed_with_same_confirm_schema`, `test_confirmer_outside_eligible_snapshot_refused`, `test_delegated_deferral_is_final_no_second_fire_same_key` |
| C29 | A delegated fire is final per (record id, generation, object, version); resumption only by new generation, version or record. | `test_delegated_deferral_is_final_no_second_fire_same_key`, `test_deferred_item_resumable_only_by_new_generation_version_or_record` |
| C30 | The rollback build (Phase A schema and trust understood, delegated execution disabled) and the window for unmodified `a1687d0`. | `test_rollback_build_loads_phase_a_schema_and_refuses_delegated_execution`, `test_rollback_build_keeps_automation_accepted_knowledge_external_untrusted`, `test_rollback_build_preserves_records_events_and_contributions`, rehearsals `test_rehearsal_r1_rollback_build_on_migrated_copy`, `test_rehearsal_r2_restore_a1687d0_before_phase_a_schema`, `test_rehearsal_r3_a1687d0_refuses_phase_a_state` |

Further tests of the plan that support these choices without being specific to one of them:
`test_delegation_body_reserved_keys_refused_at_any_depth`,
`test_reserved_label_keys_refused_top_level_metadata_frontmatter_body_even_if_equal`,
`test_knowledge_update_strips_prior_acceptance_and_trust`, `test_high_delegation_awaiting_second_then_active_distinct_founder`,
`test_single_member_high_stays_pending`, `test_new_revision_after_human_acceptance_is_delegable`,
`test_system_change_decision_grant_never_delegable_any_wrapper`, `test_handlers_use_authorization_executor_not_actor_id`,
`test_submitter_matching_uses_authenticated_fields_only`, `test_scope_ref_is_not_evaluated`,
`test_legacy_human_accepted_objects_unchanged`, `test_disposition_and_fire_log_atomic_on_crash`,
`test_scoped_export_provenance_outside_repo_no_authority`.

**Rollback build.** The rollback build of design §16 step 7 (C30) is the same Phase A code run with the
environment variable `KEEL_DELEGATED_EXECUTION=0` (Settings field `delegated_execution=False`). It loads and
validates the Phase A schema, derives labels and trust exactly as Phase A, refuses delegated `accept` with
today's `governance_requires_human` error, refuses delegation create, confirm and renew, and keeps reads, end
and reversal available. It never deletes or rewrites records, events or contributions. Unmodified `a1687d0`
is a valid rollback target only before the first Phase A schema element or content is persisted; rehearsals
R1–R3 (`test_rehearsal_r1_rollback_build_on_migrated_copy`, `test_rehearsal_r2_restore_a1687d0_before_phase_a_schema`, `test_rehearsal_r3_a1687d0_refuses_phase_a_state`) cover both paths and the negative
control.

**Implementation notes where the design is silent.** These are the minimal choices made while building
Phase A; none adds a mechanism. Error codes the design does not name: an ineligible delegate at preview or
create is `422 delegate_not_eligible` (the gate's reason code); the rollback build refuses create, confirm
and renew with `422 delegated_execution_disabled`; the attempt budget answers `429 rate_limited`
(`delegated_attempt_budget_exhausted`); an unknown `max_impact` value is `400 invalid_max_impact`; create
without `expires_at` is `400 expires_at_required`; a definition over 8 KiB is `400 definition_too_large`;
renewing a record that is awaiting its second confirmation is `409 awaiting_second_confirmation`;
confirming a current generation that is not effectively awaiting or active is `409 record_changed`;
confirm, renew or end on an ended record is `409 already_ended`. The own-agent right is required only at
normal impact (§4.3 `max_impact`, §7.4). The human sensitivity-lowering acknowledgement applies to the
`accepted` outcome. For `item_acceptance`, both the proposal author and the original's submitter must be in
`scope.submitters`; the one submitter named by `acceptance.submitted_by` and `automation.submitter` is the
original's `received_by` (design §7.1, audit C-D5). The acceptance index keeps the latest event per canonical ref and version, because
human dispositions of revision proposals target the knowledge object's ref. A high-impact renewal of an
expired or suspended record is kept as `pending_renewal` as well; it has no usable terms until the second
founder confirms. Legacy knowledge rejections carry no content digest; the override registry derives it from
the stored proposal body (audit C-D3, below).

### Audit fixes (2026-12-04)

The Codex code audit of `5c6e02f` (points 2, 3 and 5) and the conformance audit (C-D1 to C-D5) found places
where the code did not match design v3.1. The fixes keep the design's intent; where a fix needed a reading of
the design, the reading is stated here. All tests are in `tests/test_delegations_phase_a.py`.

| Fix | What changed | Tests |
| --- | --- | --- |
| F1 (Codex 2) | Reserved keys are refused unconditionally at the top level of the body, of JSON `metadata` and of YAML frontmatter in string `content`, on `POST /v1/propose` as well as `POST /v1/knowledge` and `PUT /v1/knowledge/{id}` (§3.3). `generation`, `dependencies_sha256` and `base_binding` joined `RESERVED_LABEL_KEYS`: they are server-controlled in §3.2 and §7.6, and `generation` is a request token only on confirm (V2). Request tokens still work only in their designated positions. System-change content given as a YAML object is a System definition, not client metadata, and is validated by the System model instead. | `test_f1_propose_metadata_and_frontmatter_reserved_keys_refused`, `test_f1_generation_and_other_server_keys_refused_in_knowledge_metadata` |
| F2 (Codex 3, C-D1) | Decision D1 below. The lowering test also evaluates every existing delegation scope under the old and new models (Codex's `[A,B]` collection-add scenario). A renewal whose impact went from high to normal is held in `pending_renewal` with `required_confirmations: 2` and `reason: impact_decreased`; the preview reports `second_review: required` (that field is outside the reviewed terms, so the candidate digest is unchanged). | `test_f2_owner_change_needs_two_founders_codex_counterexample`, `test_f2_newly_eligible_or_affiliation_change_needs_two_founders`, `test_f2_collection_add_lowering_existing_scope_needs_two_founders_and_renewal_too`, `test_f2_normal_renewal_of_normal_record_stays_one_founder` |
| F3 (Codex 5, work bounds) | The effect budget reads a time-sorted trailing-hour window with counters instead of scanning the fire history (§7.7). Only changed index files are rewritten. The reference index is maintained incrementally from the knowledge files changed between the cached and the trusted head (`git diff --name-only`), so reversal no longer parses every knowledge object (§10.3). A full rebuild still happens once after a restart or when the cached head is unknown. Serializing a changed index file remains proportional to that file. | `test_f3_effect_budget_counts_do_not_scan_fire_history`, `test_f3_only_changed_index_files_are_rewritten`, `test_f3_reversal_reference_index_incremental`, `test_derived_indexes_rebuild_identical` |
| F4 (Codex 5, daily job) | Every exception in `keel check automation`, including reading the run register or the stored summary on a repeat run, and a stored summary whose checksum no longer matches, set `standing_authority` to unhealthy with a reason (§11.2), so delegated acceptance stops (§11.4). A verified repeat run leaves health unchanged. | `test_f4_unreadable_stored_summary_records_unhealthy`, `test_f4_checksum_mismatch_records_unhealthy` |
| C-D3 | Human `item_rejected` events written before Phase A have no `content_sha256`. While the index is built, the override key of a legacy knowledge rejection (a `ko_` target with a `proposal_ref`) is derived from the stored proposal body, which proposals never rewrite. This backfill is the design's §10.4 and RA §4.5 promise ("no exception"), so no caveat is needed. Legacy rejections of originals and item acceptances were already keyed by the original's digest (`target_revision`). | `test_cd3_pre_migration_human_rejection_backfilled_into_override_registry` |
| C-D4 | Agent runtimes get only `id`, `ref`, `form`, `definition`, `generation`, `state`, `effective_state`, `effective_expires_at` and `effective_until` from `GET /v1/delegations[/{id}]` (and so from `keel_list_my_delegations`). Founders keep the full record view. | `test_cd4_agent_sees_only_definition_state_expiry_and_generation` |
| C-D5 | `acceptance.submitted_by` (§8.1) and `automation.submitter` (§9.2) name the same authenticated submitter. For `item_acceptance` that is the original's `received_by` (§7.1: "the proposal (author) and the underlying original (submitter)"). | `test_cd5_item_acceptance_submitter_aligned_in_acceptance_and_automation` |
| Test gap | The `delegate_read_coverage_missing` refusal is reachable over HTTP: a knowledge revision in a collection whose default sensitivity is above the delegate's read grant, while the proposal itself is visible to the delegate. | `test_delegate_read_coverage_missing_reachable_over_http` |

**Decision D1: agent attributes under the downgrade rule (§5.3, owner decision Q3, EIOS §23.5).** §5.3
lists `category`, `owner` and `affiliation` among the changes it covers, but the impact test alone never looks
at agents. The reading built: an accepted `keel://system/agent/<id>` change needs two distinct current human
governance members (proposer and accepter) when it makes an agent newly eligible as a delegate (category,
affiliation, owner or state; a new eligible agent counts) or changes the agent's recorded `owner` or
`affiliation`. The owner decides the own-agent right, so one founder must not be able to move an agent out
of their own-agent restriction. A category change between two eligible categories, or any other attribute,
stays a one-founder change. The refusal uses the §5.3 code `impact_downgrade_requires_two_founders`. There
is no single-member exemption: in a one-member governance layer, agents can be made eligible only while a
second member exists (the test template for that layer is founded with two members and then reduced).

**Decision D2: §9.5 per-version keying of the acceptance index.** §9.5 says "per canonical ref: the latest
event wins". The index keeps, per canonical ref, the current entry (the latest event) and, beside it, the
latest entry per version (`object_revision`, else `revision`). Labels, trust and status read the current
entry for originals and the entry of the object's current version for knowledge. The version entries are
needed because human dispositions of revision proposals target the knowledge object's ref, and because
reversal restores the previous revision's own acceptance and trust (§8.2, §10.3). This keeps "latest event
wins" for the current state and adds no authority.

**Known scale limits (owner decision 2026-12-04).** Codex verified F1–F5 as closed; what remains is about
scale only and is documented rather than built:

- each changed index file is fully serialized under the write lock;
- a cold cache rebuilds the reference index by parsing all knowledge objects during reversal.

Planned follow-up: "bounded journaled index writes and prebuilt reference indexes outside request paths",
triggered by the scale warning. During replay or rebuild, fires already older than the budget window never
enter the trailing-hour counters, so the first budget check after a restart visits none of them
(`test_f3_replay_excludes_expired_fires_from_budget_window`). The daily `keel check automation` report carries
`warnings.scale` (code `fire_scale_warning`, otherwise `null`) when the number of delegated fires recorded
before the window end exceeds `FIRE_SCALE_WARNING = 2000` (`automation.py`). The `automation_summary_produced`
event and the feed carry it as `scale_warning`, and the same run records an `automation_scale` incident
(`test_automation_report_scale_warning_and_incident`).

