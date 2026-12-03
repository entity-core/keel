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
   `ent_`). Founding-decision grants may carry their own ids. `keel://system/…` refs use logical ids
   (`keel://system/roles`, `keel://system/grant/<id>`, `keel://system/agent/<id>`,
   `keel://system/actor/<id>`, `keel://system/checks/grounding`), never paths.
10. **Proposals** live in the Knowledge zone (`keel://knowledge/pr_…`) as `repo/proposals/<id>.md`:
    YAML frontmatter (kind, target, base and proposed revision, author, state) plus the proposed body.
    New proposals are stored with state `proposed` (the receipt word); proposals stored earlier as `open` are
    reported and filtered as `proposed` without rewriting history (spec §20.2).
11. **Derived.** `derived/status-index.json` (status of originals, rebuilt from acceptance events),
    `derived/health.json` (check results feeding `/v1/status`) and `derived/exports/<id>/` (export bundles).
    The retrieval index is built in memory per request; with v0 volumes this is cheap and always consistent.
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
    `403 decision_right_missing`.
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
27. **Knowledge writes.** `POST /v1/knowledge` and `PUT` create proposals; nothing enters `knowledge/` until
    `accept`. `content` is the body; optional frontmatter in `content` or a `metadata` object supplies
    client fields (title, summary, related_sources, …). `status`, `revision`, `authority` (and on PUT, `id`
    and `collection`) are server-controlled: setting them, or changing them on PUT, returns `422
    server_controlled_field`. `revision` = Git blob SHA-1 of the body.
28. **Stale base.** On `PUT` the proposal is stored with `state: conflicted` and a `conflict` block, an
    `item_conflicted` event is written, and `409 stale_base_revision` returns the proposal ref. On `accept`
    of a revision whose base has since moved, the proposal becomes `conflicted` and `accept` returns `409`.
29. **Accept targets** a proposal (`keel://knowledge/pr_…`) or an original; `target_revision` must equal the
    proposal's `proposed_revision` (or the original's SHA-256), so a human accepts exactly what they reviewed.
    Accepting a knowledge object directly is a `400` (accept its proposal). Outcomes map to
    `item_accepted|rejected|deferred|conflicted`; decisions to `decision_approved|decision_rejected`; System
    changes to `agent_definition_updated`, `access_changed` (+ `grant_issued`) or `decision_approved`.
    `deferred` proposals stay acceptable; accepted, rejected and conflicted ones are closed.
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
    operation, returned refs with SHA-256, transformations. No content.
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

## Deferred (not in v0)

- Short-lived tokens from device credentials, scheduled rotation, mutual TLS, hardware-bound human keys.
- Standing rules (the minimum Keel has none), withheld-item lists, item-level `authority` blocks.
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
