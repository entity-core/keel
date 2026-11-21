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
   has a good signature (`%G? = G`). Without a key the service runs unsigned, emits an `UnsignedWarning` at
   start-up, reports `signing: disabled_unsigned` in `/v1/status`, and falls back to the own-commit list.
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
    `grant_issue`). Collection `editing_authority` is recorded but not separately enforced in v0.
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
    decision are not proposable. System proposals are visible to their author and to humans holding `system`
    or `grant_issue`.
31. **Client events.** `/v1/events` accepts only `client_event_types` from `classification.yaml`, never a
    governance or service-emitted type even if listed there; a `collection` is required (it governs
    visibility and the `record_event` grant). The client payload is stored verbatim as `payload` inside the
    envelope; `source_original_time` is kept as asserted, `event_time`/`recorded_time` are UTC.
32. **Retrieve** ranks with Okapi BM25 over accepted knowledge objects and the text of visible originals
    (text media types), after the candidate set is fixed by the caller's grants and optional
    `max_sensitivity`. `purpose` is required. Originals are `origin: external_untrusted` unless their source
    declares `trust: internal`; knowledge is `internal`. Results name open revision proposals
    (`open_proposals`) for an object, so the accepted revision is labelled as having a pending change. The
    answer's `sensitivity` is the most restrictive of the results. Nothing about withheld items is returned.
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

- Published JSON Schemas per endpoint (FastAPI serves `/openapi.json`, but bodies are untyped objects).
- Short-lived tokens from device credentials, scheduled rotation, mutual TLS, hardware-bound human keys.
- Standing rules (the minimum Keel has none), withheld-item lists, item-level `authority` blocks.
- Authority transfer endpoint flow (§7.4) beyond `propose`/`accept` on System targets; `external_referenced`
  collections are declarable but not specially handled.
- Agent-side grounding and client-conformance checks (they run in consumer environments); scheduled runs.
- Operating-rules cache for offline consumers (§9.3); backup automation and restore reports (§9.1).
- Full five-stage intake validation; connector reauthorization beyond listing; erasure workflows.
- Channels, meetings beyond transcript ingest (§10–11); History view; enrichment; external processors.
- Retention enforcement on the audit stream.
