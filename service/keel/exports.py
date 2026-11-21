# SPDX-License-Identifier: Apache-2.0
"""Export bundle format v1 (RA §8) and reconstruction into a clean instance (RA §6 export check)."""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import yaml

from .model import SystemModel
from .service import EXPORT_FORMAT_VERSION, KEEL_VERSION, Principal, Service
from .util import KeelError, canonical_json, new_id, ref, sha256_hex, split_frontmatter, utc_now

REBUILD = """# Rebuilding from this export (bundle format v1)

1. Verify every file against `manifest.yaml` → `checksums` (SHA-256).
2. Full export: `git clone --bare repo.bundle <root>/repo` restores the Knowledge and System zones with history.
   Scoped export: commit `repo/` (knowledge objects and the System-zone definitions needed to interpret them)
   as the first commit of a new repository.
3. Copy `originals/` (content-addressed `sha256/` plus write-once `meta/`), `events/` and, if present, `audit/`
   and `intake/` import reports into the new root.
4. Re-issue all credentials (old tokens never carry over), then run `keel check all`.

`keel check export` automates steps 1–3 into a temporary directory and compares ids, counts, checksums
and the server-side grounding answers.
"""


def _in_scope(collection: str | None, scope: list[str] | None) -> bool:
    return scope is None or collection in scope


def build_export(service: Service, out: Path, scope: list[str] | None, include_audit: bool, purpose: str,
                 producing: dict) -> dict:
    """Write an export bundle into `out`; returns the manifest. `scope=None` means a full export."""
    store = service.store
    m = service.model()
    out.mkdir(parents=True)
    head = store.trusted_head()
    knowledge_ids, original_ids, in_scope_refs = [], [], set()
    if scope is None:
        subprocess.run(["git", "--git-dir", str(store.repo), "bundle", "create", "-q", str(out / "repo.bundle"),
                        "refs/heads/main"], check=True, capture_output=True)
        knowledge_ids = sorted(m.knowledge_objects())
    else:
        unknown = set(scope) - set(m.collections)
        if unknown:
            raise KeelError(400, "unknown_collection")
        files = store.snapshot(head)
        for path, data in files.items():
            if path.startswith("knowledge/") and path.endswith(".md"):
                meta, _ = split_frontmatter(data.decode())
                if meta.get("collection") in scope:
                    knowledge_ids.append(meta["id"])
                    _write(out / "repo" / path, data)
        for path in ("system/keel.yaml", "system/classification.yaml"):
            _write(out / "repo" / path, files[path])
        cols = [c for c in m.collections.values() if c["id"] in scope]
        _write(out / "repo/system/collections.yaml", yaml.safe_dump({"collections": cols}, sort_keys=False).encode())
        knowledge_ids.sort()
    in_scope_refs |= {ref("knowledge", k) for k in knowledge_ids}
    for meta in store.all_original_meta():
        if _in_scope(meta["collection"], scope):
            original_ids.append(meta["id"])
            in_scope_refs.add(ref("originals", meta["id"]))
            blob = store.original_path(meta["sha256"])
            _write(out / "originals" / blob.relative_to(store.originals), blob.read_bytes())
            src = store.originals / "meta" / f"{meta['id']}.json"
            _write(out / "originals/meta" / src.name, src.read_bytes())
    events = 0
    if scope is None:
        for f in store.events.files():
            _write(out / "events" / f.relative_to(store.events.dir), f.read_bytes())
            events += len(f.read_bytes().splitlines())
    else:
        lines = [line for f in store.events.files() for line in f.read_bytes().splitlines()
                 if _event_in_scope(json.loads(line), scope, in_scope_refs)]
        events = len(lines)
        _write(out / "events/events.jsonl", b"".join(x + b"\n" for x in lines))
    audit = 0
    if include_audit:
        if scope is None:
            for f in store.audit.files():
                _write(out / "audit" / f.relative_to(store.audit.dir), f.read_bytes())
                audit += len(f.read_bytes().splitlines())
        else:
            lines = [line for f in store.audit.files() for line in f.read_bytes().splitlines()
                     if {r["ref"] for r in json.loads(line).get("returned", [])} & in_scope_refs]
            audit = len(lines)
            _write(out / "audit/audit.jsonl", b"".join(x + b"\n" for x in lines))
    reports = 0
    for report in sorted(store.intake.glob("*/import-report.json")):
        data = json.loads(report.read_text())
        if scope is None or set(data.get("collections", [])) & set(scope):
            for name in ("import-report.md", "import-report.json"):
                _write(out / "intake" / report.parent.name / name, (report.parent / name).read_bytes())
            reports += 1
    (out / "REBUILD.md").write_text(REBUILD)
    checksums = {str(p.relative_to(out)): sha256_hex(p.read_bytes()) for p in sorted(out.rglob("*")) if p.is_file()}
    manifest = {
        "export_format_version": EXPORT_FORMAT_VERSION, "keel_version": KEEL_VERSION,
        "entity_id": m.keel.get("entity_id"), "spec_version": m.keel.get("spec_version"),
        "scope": "full" if scope is None else {"collections": scope}, "purpose": purpose,
        "includes_audit": include_audit, "source_commit": head, "produced_at": utc_now(), "producing_request": producing,
        "counts": {"knowledge_objects": len(knowledge_ids), "originals": len(original_ids), "events": events,
                   "audit_records": audit, "import_reports": reports},
        "ids": {"knowledge_objects": knowledge_ids, "originals": sorted(original_ids)},
        "checksums": checksums,
    }
    (out / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False))
    return manifest


def _event_in_scope(ev: dict, scope: list[str], refs: set[str]) -> bool:
    return ev.get("collection") in scope or bool(set(ev.get("related_objects", [])) & refs)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def export(service: Service, p: Principal, body: dict, rid: str, idem: str) -> dict:
    """POST /v1/exports (RA §4.1, §8)."""
    service.require_human(p, "exports")
    m = service.model()
    scope_in, purpose = body.get("scope"), body.get("purpose")
    if not purpose:
        raise KeelError(400, "invalid_request", "purpose_required")
    if scope_in == "full":
        scope = None
    elif isinstance(scope_in, dict) and isinstance(scope_in.get("collections"), list) and scope_in["collections"]:
        scope = list(scope_in["collections"])
    else:
        raise KeelError(400, "invalid_request", "scope_must_be_full_or_collections")
    include_audit = scope is None or bool(body.get("include_audit"))
    for c in scope or ["*"]:
        service.require_right(m, p, "export", collection=None if c == "*" else c)
    if scope is None and not m.has_right(p.actor_id, "export", collection="*"):
        raise KeelError(403, "decision_right_missing", "full_export_right_required")
    if include_audit:
        service.require_right(m, p, "audit")
    ex = new_id("ex")
    out = service.store.derived / "exports" / ex
    with service.store.write_lock():
        manifest = build_export(service, out, scope, include_audit, purpose,
                                {"request_id": rid, "actor_id": p.actor_id, "export_id": ex})
        refs = [ref("knowledge", k) for k in manifest["ids"]["knowledge_objects"]] + \
               [ref("originals", o) for o in manifest["ids"]["originals"]]
        items = [{"ref": r, "sha256": ""} for r in refs]
        crid = service.context_receipt(p, rid, purpose, items, [], ["exported_verbatim"], "exports")
        xref = ref("derived", ex)
        ev, line = service.emit("export_produced", p, rid, idem=idem, related=[xref], target_ref=xref,
                                context_receipt_id=crid, scope=manifest["scope"], counts=manifest["counts"],
                                manifest_sha256=sha256_hex((out / "manifest.yaml").read_bytes()), request=body)
    rec = service.receipt(ev, [xref], "produced", sha256_hex(canonical_json(json.loads(line)["request"])), rid)
    rec.update(manifest_sha256=ev["manifest_sha256"], counts=manifest["counts"], context_receipt_id=crid)
    return rec


# --------------------------------------------------------------------------- reconstruction


def verify_bundle(out: Path) -> tuple[dict, list[str]]:
    manifest = yaml.safe_load((out / "manifest.yaml").read_text())
    if manifest.get("export_format_version") != EXPORT_FORMAT_VERSION:
        raise KeelError(422, "unsupported_export_format_version")
    problems = [f"checksum mismatch: {rel}" for rel, sha in manifest["checksums"].items()
                if not (out / rel).exists() or sha256_hex((out / rel).read_bytes()) != sha]
    return manifest, problems


def reconstruct(service: Service, out: Path, target: Path) -> tuple[Service, dict, list[str]]:
    """Rebuild a clean instance at `target` from export `out`; returns (instance, manifest, problems)."""
    manifest, problems = verify_bundle(out)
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
    for zone in ("originals", "events", "audit", "intake"):
        if (out / zone).exists():
            shutil.copytree(out / zone, target / zone, dirs_exist_ok=True)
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
    n_events = sum(len(f.read_bytes().splitlines()) for f in (clean.store.root / "events").rglob("*.jsonl"))
    if n_events != manifest["counts"]["events"]:
        problems.append("event count differs")
    return problems
