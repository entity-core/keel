# SPDX-License-Identifier: Apache-2.0
"""Export bundle format v1 (RA §8) and reconstruction into a clean instance (RA §6 export check)."""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import yaml
from datetime import datetime, timezone, timedelta

from .model import SystemModel
from .service import EXPORT_FORMAT_VERSION, KEEL_VERSION, Principal, Service, scan_for_secrets
from .util import KeelError, canonical_json, new_id, ref, sha256_hex, split_frontmatter, utc_now, safe_yaml, parse_time

REBUILD = """# Rebuilding from this export (bundle format v1)

1. Verify every file against `manifest.yaml` → `checksums` (SHA-256).
2. Full export: `git clone --bare repo.bundle <root>/repo` restores the Knowledge and System zones with history.
   Scoped export: commit `repo/` (knowledge objects and the System-zone definitions needed to interpret them)
   as the first commit of a new repository.
3. Copy `originals/` (content-addressed `sha256/` plus write-once `meta/`), `events/` and, if present, `audit/`
   and `intake/` import reports and permitted pending payloads into the new root.
   Raw intake packages and secret quarantine are deliberately excluded.
4. Re-issue all credentials (old tokens never carry over), then run `keel check all`.
   A scoped bundle includes interpretation identities, but no grants or decision rights. Provision new
   governance/access explicitly before operating the reconstructed scope as a new service.
5. `provenance/standing-authority/` (scoped bundles) holds provenance-only projections of the scoped
   delegations that produced in-scope dispositions. It lies outside `repo/`, is never loaded as a System
   definition and confers no authority. A full bundle carries `system/delegations/` in `repo.bundle`; use
   still requires re-issued credentials (step 4).

`keel check export` automates steps 1–3 into a temporary directory and compares ids, counts, checksums
and the server-side grounding answers.
"""


def _in_scope(collection: str | None, scope: list[str] | None) -> bool:
    return scope is None or collection in scope


def _pending_payloads(service, report, data, scope, principal=None):
    """Select only reported pending items, never a raw package or quarantine directory."""
    m = service.model()
    quarantined = {r["path"] for r in data.get("quarantined", [])}
    legacy = None
    for row in data.get("unresolved", []):
        path = row["path"]
        disposition = row.get("disposition", "unresolved")
        if disposition not in ("unresolved", "guarded_pending") or path in quarantined:
            continue
        parts = path.split("/")
        if not path.startswith("items/") or any(p in ("", ".", "..") for p in parts) or "\\" in path:
            raise KeelError(422, "invalid_pending_path")
        payload = report.parent / disposition / path
        if any(p.is_symlink() for p in (payload, *payload.parents) if p.is_relative_to(service.store.root)):
            raise KeelError(422, "invalid_pending_path")
        metadata = dict(row)
        if not all(metadata.get(k) for k in ("collection", "sensitivity", "sha256")):
            # Earlier intake reports lack these fields; recover them from the retained package.
            from .intake import _container
            if legacy is None:
                files, _ = _container((report.parent / "package.zip").read_bytes())
                mapping = safe_yaml(files["mapping.yaml"])
                sums = {line.split("  ", 1)[1]: line.split("  ", 1)[0]
                        for line in files["checksums.sha256"].decode().splitlines() if line.strip()}
                legacy = mapping, sums
            mapping, sums = legacy
            spec = dict(mapping.get("default", {}), **mapping.get("items", {}).get(path, {}))
            collection = spec.get("collection")
            # A historical collection default may have changed since staging; do not guess a lower level.
            metadata.update(collection=collection, sensitivity=spec.get("sensitivity") or m.sensitivity_levels[-1],
                            sha256=sums.get(path))
        if not _in_scope(metadata["collection"], scope):
            continue
        if principal is not None and not service.visible(m, principal, dict(metadata, kind="pending")):
            continue
        content = payload.read_bytes()
        if scan_for_secrets(content):
            continue
        if sha256_hex(content) != metadata["sha256"]:
            raise KeelError(422, "pending_payload_checksum_failed")
        metadata["disposition"] = disposition
        yield str(payload.relative_to(service.store.root)), metadata, content


def _allowed_refs(record, allowed):
    refs = set(record.get("related_objects", []))
    for key in ("target_ref", "proposal_ref"):
        if record.get(key):
            refs.add(record[key])
    return refs <= allowed


def build_export(service: Service, out: Path, scope: list[str] | None, include_audit: bool, purpose: str,
                 producing: dict, principal: Principal | None = None) -> dict:
    """Authorized bundle. Mixed records use a signed, content-minimal projection ledger."""
    store, m = service.store, service.model()
    # Catch up completed-day anchors under the same writer lock, after verifying
    # every source record and existing anchor. A rewrite can never be blessed.
    if not service.settings.development:
        with store.write_lock():
            for log in (store.events, store.audit):
                if log.verify_authenticated() or log.verify_anchors(store.signer, require_completed=False):
                    raise KeelError(503, "keel_blocked", "export_source_integrity_failed")
                today = datetime.now(timezone.utc).strftime("%Y/%m/%d.jsonl")
                for day in log.files():
                    if str(day.relative_to(log.dir)) < today and not day.with_suffix(".final.json").exists():
                        log.anchor(store.signer, day)
    if (store.events.verify_authenticated() or store.audit.verify_authenticated() or
        store.events.verify_anchors(store.signer, require_completed=not service.settings.development) or
        store.audit.verify_anchors(store.signer, require_completed=not service.settings.development)):
        raise KeelError(503, "keel_blocked", "export_source_integrity_failed")
    if out.is_relative_to(store.root):
        store.journal_path(out)
    out.mkdir(parents=True)
    head = store.trusted_head()
    selected = [i for i in service.all_items(m) if _in_scope(i["collection"], scope) and
                (principal is None or service.visible(m, principal, i))]
    allowed = {i["ref"] for i in selected}
    knowledge_ids = sorted(i["id"] for i in selected if i["kind"] == "knowledge")
    original_ids = sorted(i["id"] for i in selected if i["kind"] == "original")
    proposals = []
    for pid, (meta, body) in m.proposals().items():
        item = service.resolve(m, ref("knowledge", pid))
        if scope is None or (_in_scope(item["collection"], scope) and meta.get("kind") != "system_change" and
                            (not meta.get("target_ref") or meta["target_ref"] in allowed or meta.get("kind") == "knowledge_new") and
                            (principal is None or service.visible(m, principal, item))):
            proposals.append(pid)
            allowed.add(item["ref"])
            if meta.get("kind") == "knowledge_new":
                allowed.add(meta["target_ref"])
    if scope is None:
        subprocess.run(["git", "--git-dir", str(store.repo), "bundle", "create", "-q", str(out / "repo.bundle"),
                        "refs/heads/main"], check=True, capture_output=True)
    else:
        if set(scope) - set(m.collections):
            raise KeelError(400, "unknown_collection")
        files = store.snapshot(head)
        for pid in proposals:
            _write(out / "repo/proposals" / (pid + ".md"), files[f"proposals/{pid}.md"])
        for kid in knowledge_ids:
            _write(out / "repo/knowledge" / (kid + ".md"), files[f"knowledge/{kid}.md"])
        for path in ("system/keel.yaml", "system/retention.yaml"):
            _write(out / "repo" / path, files[path])
        classification = safe_yaml(files["system/classification.yaml"])
        classes = {m.collection_class(c) for c in scope}
        classification["data_classes"] = [c for c in classification.get("data_classes", []) if c["id"] in classes]
        _write(out / "repo/system/classification.yaml", yaml.safe_dump(classification, sort_keys=False).encode())
        cols = [dict(c) for c in m.collections.values() if c["id"] in scope]
        _write(out / "repo/system/collections.yaml", yaml.safe_dump({"collections": cols}, sort_keys=False).encode())
        # Resolve editing/provenance identities without transferring any decision rights or grants.
        role_ids = {a for c in cols for a in c.get("editing_authority", []) if a in m.roles}
        _write(out / "repo/system/roles.yaml", yaml.safe_dump({"roles": [
            {"id": r, "name": m.roles[r].get("name", r)} for r in sorted(role_ids)]}, sort_keys=False).encode())
        actor_ids = {a for c in cols for a in c.get("editing_authority", []) if a in m.actors}
        actor_ids |= {m.proposals()[pid][0].get("author_subject") for pid in proposals} & set(m.actors)
        actor_ids |= {a for a in m.actors if m.actor_roles(a) & role_ids}
        for actor in sorted(actor_ids):
            data = {"id": actor, "name": m.actors[actor].get("name", actor), "principal_type": "human",
                    "roles": sorted(m.actor_roles(actor) & role_ids)}
            _write(out / "repo/system/actors" / (actor + ".yaml"), yaml.safe_dump(data, sort_keys=False).encode())
        questions = [q for q in m.grounding if set(q.get("expected_refs", [])) <= allowed]
        _write(out / "repo/system/checks/grounding.yaml", yaml.safe_dump({"questions": questions}, sort_keys=False).encode())
    for item in selected:
        if item["kind"] == "original":
            meta = item["meta"]
            blob = store.original_path(meta["sha256"])
            _write(out / "originals" / blob.relative_to(store.originals), blob.read_bytes())
            _write(out / "originals/meta" / (item["id"] + ".json"), canonical_json(meta))
    # Scope projection deliberately excludes summaries, raw requests and mixed payloads.
    events = []
    for ev in store.events.records():
        if scope is None:
            events.append(ev)
        elif ev.get("collection") in scope and _allowed_refs(ev, allowed):
            projected = {k: ev[k] for k in ("event_id", "event_type", "event_time", "recorded_time", "collection",
                         "sensitivity", "target_ref", "target_revision", "proposal_ref", "related_objects", "actors",
                         # Phase A labels and reversal evidence (design §12.2); `downstream` is dropped.
                         "acceptance", "automation", "removed", "restored", "override_keys", "target_event_ids",
                         "reversion_scope", "replacement_event_id", "sensitivity_lowered", "outcome",
                         "disposition_kind", "content_sha256") if k in ev}
            # Do not include records for invisible originals/proposals or higher sensitivity observations.
            grants = service.grants_for(m, principal, "read") if principal else None
            if principal and not service.covering_grant(m, grants, ev.get("collection"), ev.get("sensitivity")):
                continue
            projected["projection"] = {"source_sha256": sha256_hex(canonical_json(ev)),
                                       "transformation": "scope_minimal_event_v1"}
            events.append(projected)
    event_count = _write_ledger(service, out / "events", events, "recorded_time")
    standing = 0
    if scope is None:
        standing = len(m.delegations)
    else:
        standing = _standing_authority_provenance(service, m, out, events, scope)
    audit = []
    if include_audit:
        retention = safe_yaml(m.files.get("system/retention.yaml", b"{}"))
        days = retention.get("audit_stream", {}).get("retain_days")
        if type(days) is not int or days < 0:
            raise KeelError(422, "invalid_audit_retention")
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        for record in store.audit.records():
            if parse_time(record["time"]) < cutoff:
                continue
            if scope is None:
                audit.append(record)
            else:
                returned = [r for r in record.get("returned", []) if r["ref"] in allowed]
                if returned:
                    audit.append({"audit_id": record["audit_id"], "time": record["time"],
                                  "record_type": record["record_type"], "returned": returned,
                                  "projection": {"source_sha256": sha256_hex(canonical_json(record)),
                                                 "transformation": "scope_receipt_v1"}})
    audit_count = _write_ledger(service, out / "audit", audit, "time") if include_audit else 0
    reports = 0
    pending_items = []
    for report in sorted(store.intake.glob("*/import-report.json")):
        data = json.loads(report.read_text())
        pending = []
        for rel, metadata, content in _pending_payloads(service, report, data, scope, principal):
            _write(out / rel, content)
            pending.append(metadata)
            pending_items.append(rel)
        if scope is None:
            _write(out / "intake" / report.parent.name / "import-report.json",
                   canonical_json(dict(data, unresolved=pending)))
            _write(out / "intake" / report.parent.name / "import-report.md",
                   (report.parent / "import-report.md").read_bytes())
            reports += 1
        else:
            imported = [i for i in data.get("imported", []) if i.get("ref") in allowed]
            if imported or pending:
                projection = {"package_id": data["package_id"], "imported": imported, "unresolved": pending,
                              "collections": sorted({i["collection"] for i in imported + pending}),
                              "source_sha256": sha256_hex(report.read_bytes()), "transformation": "scope_report_v1"}
                _write(out / "intake" / report.parent.name / "import-report.json", canonical_json(projection))
                reports += 1
    (out / "REBUILD.md").write_text(REBUILD)
    checksums = {str(p.relative_to(out)): sha256_hex(p.read_bytes()) for p in sorted(out.rglob("*")) if p.is_file()}
    manifest = {"export_format_version": EXPORT_FORMAT_VERSION, "keel_version": KEEL_VERSION,
                "entity_id": m.keel.get("entity_id"), "spec_version": m.keel.get("spec_version"),
                "scope": "full" if scope is None else {"collections": scope}, "purpose": purpose,
                "includes_audit": include_audit, "source_commit": head, "produced_at": utc_now(),
                "producing_request": producing, "ledger_format": "authenticated_projection_chain_v1",
                "counts": {"knowledge_objects": len(knowledge_ids), "originals": len(original_ids),
                           "events": event_count, "audit_records": audit_count, "import_reports": reports,
                           "pending_items": len(pending_items), "standing_authority_records": standing},
                "ids": {"knowledge_objects": knowledge_ids, "originals": original_ids, "proposals": sorted(proposals),
                        "pending_items": sorted(pending_items)},
                "checksums": checksums}
    manifest_bytes = yaml.safe_dump(manifest, sort_keys=False).encode()
    (out / "manifest.yaml").write_bytes(manifest_bytes)
    (out / "manifest.auth.json").write_bytes(canonical_json(store.events.authenticate_bytes(manifest_bytes)))
    return manifest


def _standing_authority_provenance(service, m, out, events, scope) -> int:
    """Provenance-only projections outside `repo/` for delegations behind in-scope dispositions (§12.2)."""
    refs = sorted({(ev.get("automation") or {}).get("record_ref") for ev in events
                   if (ev.get("automation") or {}).get("record_ref")})
    idx = service.idx()
    n = 0
    for dref in refs:
        did = dref.rsplit("/", 1)[1]
        rec = m.delegations.get(did)
        if rec is None:
            continue
        s, sc = rec["server"], rec["definition"]["scope"]
        cols = list(m.collections) if sc["collections"] == ["*"] else sc["collections"]
        doc = {"id": did, "form": rec["form"], "generation": s["generation"], "record_sha256": s["record_sha256"],
               "impact": s["impact"],
               "scope": {"collections": [c for c in cols if c in scope],
                         "other_collections": len([c for c in cols if c not in scope]),
                         "item_kinds": sc["item_kinds"], "max_sensitivity": sc["max_sensitivity"]},
               "counted_confirmers": service.counted_confirmations(m, rec),
               "state_history": [{"type": x["type"], "state": x["state"], "at": x["at"]}
                                 for x in idx.authority.get(did, {}).get("lifecycle", [])],
               "confers_authority": False}
        _write(out / "provenance/standing-authority" / f"{did}.yaml", yaml.safe_dump(doc, sort_keys=False).encode())
        n += 1
    return n


def _write_ledger(service, directory, records, time_field):
    prev = "0" * 64
    for record in records:
        rec = {k: v for k, v in record.items() if k not in ("service_auth", "prev_hash")}
        rec.setdefault("projection", {"source_sha256": sha256_hex(canonical_json(record)),
                                      "transformation": "retained_record_v1"})
        rec["prev_hash"] = prev
        rec["service_auth"] = service.store.events.authenticate_bytes(canonical_json(rec))
        line = canonical_json(rec)
        prev = sha256_hex(line)
        path = directory / parse_time(rec[time_field]).strftime("%Y/%m/%d.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("ab") as fh:
            fh.write(line + b"\n")
    return len(records)


def export(service: Service, p: Principal, body: dict, rid: str, idem: str) -> dict:
    service.require_human(p, "exports")
    m = service.model()
    scope_in, purpose = body.get("scope"), body.get("purpose")
    if not isinstance(purpose, str) or not purpose:
        raise KeelError(400, "invalid_request", "purpose_required")
    if scope_in == "full":
        scope = None
    elif isinstance(scope_in, dict) and isinstance(scope_in.get("collections"), list) and scope_in["collections"]:
        scope = scope_in["collections"]
    else:
        raise KeelError(400, "invalid_request", "scope_must_be_full_or_collections")
    include_audit = scope is None or bool(body.get("include_audit"))
    for c in scope or ["*"]:
        service.require_right(m, p, "export", collection=c)
    if include_audit:
        service.require_right(m, p, "audit")
    grants = service.grants_for(m, p, "read")
    if scope is None:
        # History and unclassified governance records require universal current AND historical coverage.
        service.require_right(m, p, "system")
        history = service.store.git("rev-list", service.store.trusted_head()).split()
        for head in history:
            historical = SystemModel(service.store.snapshot(head))
            for collection in historical.collections:
                if not service.covering_grant(historical, grants, collection, historical.sensitivity_levels[-1]):
                    raise KeelError(403, "outside_grant", "full_export_requires_history_read")
    ex = new_id("ex")
    out = service.store.derived / "exports" / ex
    with service.store.write_lock():
        manifest = build_export(service, out, scope, include_audit, purpose,
                                {"request_id": rid, "actor_id": p.actor_id, "export_id": ex}, p)
        items = [{"ref": ref("derived", ex) + "/" + rel, "sha256": sha}
                 for rel, sha in manifest["checksums"].items()]
        for name in ("manifest.yaml", "manifest.auth.json"):
            items.append({"ref": ref("derived", ex) + "/" + name, "sha256": sha256_hex((out / name).read_bytes())})
        crid = service.context_receipt(p, rid, purpose, items, [g.id for g in grants],
                                      ["authorized_scope", "authenticated_projection_chain_v1", "audit_retention",
                                       "acceptance_provenance_v1"], "exports")
        xref = ref("derived", ex)
        ev, line = service.emit("export_produced", p, rid, idem=idem, related=[xref], target_ref=xref,
                               context_receipt_id=crid, scope=manifest["scope"], counts=manifest["counts"],
                               manifest_sha256=sha256_hex((out / "manifest.yaml").read_bytes()), request=body)
    rec = service.receipt(ev, [xref], "produced", service._readback_request(line), rid)
    rec.update(manifest_sha256=ev["manifest_sha256"], counts=manifest["counts"], context_receipt_id=crid)
    return rec


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


# --------------------------------------------------------------------------- reconstruction


def verify_bundle(out: Path) -> tuple[dict, list[str]]:
    manifest = safe_yaml((out / "manifest.yaml").read_text())
    for rel in manifest.get("checksums", {}):
        if not (out / rel).resolve().is_relative_to(out.resolve()) or (out / rel).is_symlink():
            raise KeelError(422, "invalid_export_path")
    if manifest.get("export_format_version") != EXPORT_FORMAT_VERSION:
        raise KeelError(422, "unsupported_export_format_version")
    actual = {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()} - {"manifest.yaml", "manifest.auth.json"}
    if actual != set(manifest.get("checksums", {})):
        raise KeelError(422, "export_file_set_mismatch")
    problems = [f"checksum mismatch: {rel}" for rel, sha in manifest["checksums"].items()
                if not (out / rel).exists() or sha256_hex((out / rel).read_bytes()) != sha]
    return manifest, problems


def reconstruct(service: Service, out: Path, target: Path) -> tuple[Service, dict, list[str]]:
    """Rebuild a clean instance at `target` from export `out`; returns (instance, manifest, problems)."""
    manifest, problems = verify_bundle(out)
    raw = (out / "manifest.yaml").read_bytes()
    if not service.store.events.valid_auth(raw, json.loads((out / "manifest.auth.json").read_bytes())):
        raise KeelError(422, "export_authentication_failed")
    if problems:
        raise KeelError(422, "export_checksum_failed")
    clean = Service(replace(service.settings, root=target, signing_key=service.settings.signing_key))
    st = clean.store
    if (out / "repo.bundle").exists():
        subprocess.run(["git", "clone", "-q", "--bare", str(out / "repo.bundle"), str(st.repo)], check=True,
                       capture_output=True)
        st.configure_repo()
        head = st.git("rev-parse", "refs/heads/main").strip()
        (st.secrets / "own-commits").write_text(st.git("rev-list", head))
        (st.secrets / "trusted-head").write_text(head + "\n")
    else:
        st.init_repo()
        files = {str(p.relative_to(out / "repo")): p.read_bytes() for p in (out / "repo").rglob("*") if p.is_file()}
        st.commit(files, f"Reconstructed from scoped export {manifest['producing_request'].get('export_id')}")
    for zone in ("originals", "intake"):
        if (out / zone).exists():
            shutil.copytree(out / zone, target / zone, dirs_exist_ok=True)
    for name in ("events", "audit"):
        log = getattr(st, name)
        previous = "0" * 64
        for f in sorted((out / name).glob("*/*/*.jsonl")):
            for line in f.read_bytes().splitlines():
                record = json.loads(line)
                auth = record.pop("service_auth", None)
                if record.get("prev_hash") != previous or not service.store.events.valid_auth(canonical_json(record), auth):
                    raise KeelError(422, "export_ledger_invalid")
                previous = sha256_hex(line)
                record.pop("prev_hash", None)
                with st.write_lock():
                    log.append(record, authenticated=True)
        with st.write_lock():
            for f in log.files():
                log.anchor(st.signer, f)
    from .checks import check_grounding
    outcome = check_grounding(clean, record=False)
    clean.set_health("retrieval", outcome["passed"], outcome["failed"])
    return clean, manifest, problems


def compare(source: Service, clean: Service, manifest: dict) -> list[str]:
    """Compare ids, counts and checksums of the reconstruction with the manifest and the source instance."""
    problems = []
    m: SystemModel = clean.model()
    ko = m.knowledge_objects()
    if sorted(ko) != manifest["ids"]["knowledge_objects"]:
        problems.append("knowledge object ids differ")
    src = source.model().knowledge_objects()
    for k, (meta, body) in ko.items():
        if k in src and (src[k][0]["revision"] != meta["revision"] or src[k][1] != body):
            problems.append(f"knowledge object {k} differs")
    origs = {o["id"]: o for o in clean.store.all_original_meta()}
    if sorted(origs) != manifest["ids"]["originals"]:
        problems.append("original ids differ")
    problems += clean.store.scrub_originals()
    if sorted(m.proposals()) != manifest["ids"]["proposals"]:
        problems.append("proposal ids differ")
    for oid in manifest["ids"]["originals"]:
        target = ref("originals", oid)
        if source.status_index().get(target, "received") != clean.status_index().get(target, "received"):
            problems.append("original status differs")
    # Phase A (design §12.2): acceptance and trust labels of in-scope items, and full-restore records.
    src_m = source.model()
    for kid in manifest["ids"]["knowledge_objects"]:
        target = ref("knowledge", kid)
        try:
            a, b = source.resolve(src_m, target), clean.resolve(m, target)
        except KeelError:
            problems.append(f"knowledge object {kid} not resolvable")
            continue
        if source.labels(src_m, a)["acceptance"] != clean.labels(m, b)["acceptance"] or \
                source.trust_origin(a) != clean.trust_origin(b):
            problems.append(f"acceptance or trust label differs: {kid}")
    for oid in manifest["ids"]["originals"]:
        target = ref("originals", oid)
        a, b = source.acceptance_entry(source.resolve(src_m, target)), clean.acceptance_entry(clean.resolve(m, target))
        if (a or {}).get("acceptance") != (b or {}).get("acceptance"):
            problems.append(f"acceptance label differs: {oid}")
    if manifest.get("scope") == "full":
        for did, rec in src_m.delegations.items():
            other = m.delegations.get(did)
            if other is None or any(rec["server"][k] != other["server"][k]
                                    for k in ("record_sha256", "generation", "state")):
                problems.append(f"delegation record differs: {did}")
    problems += clean.store.events.verify_authenticated() + clean.store.audit.verify_authenticated()
    n_events = len(list(clean.store.events.records()))
    if n_events != manifest["counts"]["events"]:
        problems.append("event count differs")
    pending_ids = manifest["ids"].get("pending_items", [])
    actual_pending = sorted(str(p.relative_to(clean.store.root)) for disposition in ("unresolved", "guarded_pending")
                            for p in clean.store.intake.glob(f"*/{disposition}/**/*") if p.is_file())
    if actual_pending != pending_ids or len(actual_pending) != manifest["counts"].get("pending_items", 0):
        problems.append("pending item ids/count differ")
    for rel in pending_ids:
        src_path, dst_path = source.store.root / rel, clean.store.root / rel
        expected = manifest["checksums"][rel]
        if (not src_path.is_file() or not dst_path.is_file() or
            sha256_hex(src_path.read_bytes()) != expected or sha256_hex(dst_path.read_bytes()) != expected):
            problems.append(f"pending item differs: {rel}")
    reported_pending = []
    for report in clean.store.intake.glob("*/import-report.json"):
        report_rel = str(report.relative_to(clean.store.root))
        if sha256_hex(report.read_bytes()) != manifest["checksums"].get(report_rel):
            problems.append(f"pending report differs: {report_rel}")
        for row in json.loads(report.read_text()).get("unresolved", []):
            rel = f"intake/{report.parent.name}/{row['disposition']}/{row['path']}"
            reported_pending.append(rel)
            if rel not in pending_ids or row.get("sha256") != manifest["checksums"].get(rel):
                problems.append(f"pending report differs: {rel}")
    if sorted(reported_pending) != pending_ids:
        problems.append("pending report item ids differ")
    return problems
