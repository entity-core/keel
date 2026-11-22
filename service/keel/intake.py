# SPDX-License-Identifier: Apache-2.0
"""Keel Intake Package (RA §7.1–7.2): day-one validation of container, checksums, ownership and secrets.

Technical validity is never approval: imported items are received, not accepted. Items with unresolved
ownership stay `guarded_pending`; credential-shaped material is quarantined; imported definitions arrive as
inactive proposals.
"""
from __future__ import annotations

import base64
import io
import json
import re
import zipfile
import stat

import yaml

from .service import Principal, Service, scan_for_secrets
from .util import KeelError, canonical_json, sha256_hex, utc_now, safe_yaml, to_utc

REQUIRED = ("manifest.yaml", "checksums.sha256", "provenance.yaml", "ownership.yaml", "mapping.yaml", "loss-report.md")
_SAFE_PKG_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def _container(data: bytes) -> tuple[dict[str, bytes], dict]:
    if len(data) > 25 * 1024 * 1024:
        raise KeelError(413, "package_too_large")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise KeelError(400, "invalid_package", "container_not_zip") from exc
    files: dict[str, bytes] = {}
    infos = zf.infolist()
    if len(infos) > 1000 or sum(i.file_size for i in infos) > 50 * 1024 * 1024:
        raise KeelError(413, "package_expansion_limit")
    total = 0
    seen = set()
    for info in infos:
        name = info.filename
        mode = info.external_attr >> 16
        normalized = name.rstrip("/")
        if (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR) or normalized.casefold() in seen or
            info.orig_filename != name):
            raise KeelError(400, "invalid_package", "special_or_duplicate_entry")
        if info.file_size > 10 * 1024 * 1024 or info.file_size > max(1, info.compress_size) * 100:
            raise KeelError(413, "package_expansion_limit")
        seen.add(normalized.casefold())
        if name.startswith("/") or ".." in normalized.split("/") or "\\" in name or any(p in ("", ".") for p in normalized.split("/")):
            raise KeelError(400, "invalid_package", "unsafe_path_in_container")
        if info.is_dir():
            continue
        try:
            with zf.open(info) as stream:
                content = stream.read(10 * 1024 * 1024 + 1)
            total += len(content)
            if len(content) > 10 * 1024 * 1024 or total > 50 * 1024 * 1024:
                raise KeelError(413, "package_expansion_limit")
            files[name] = content
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            raise KeelError(400, "invalid_package", "invalid_zip_member") from exc
    missing = [r for r in REQUIRED if r not in files]
    if missing:
        raise KeelError(400, "invalid_package", "required_files_missing", missing=missing)
    try:
        manifest = safe_yaml(files["manifest.yaml"]) or {}
    except yaml.YAMLError as exc:
        raise KeelError(400, "invalid_package", "manifest_not_yaml") from exc
    from .validation import PackageManifest
    from pydantic import ValidationError
    try:
        PackageManifest.model_validate(manifest)
    except ValidationError as exc:
        raise KeelError(400, "invalid_package", "malformed_manifest") from exc
    if not isinstance(manifest.get("prepared_by"), str):
        raise KeelError(400, "invalid_package", "prepared_by_required")
    for key in ("connectors", "exclusions"):
        values = manifest.get(key, [])
        if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
            raise KeelError(400, "invalid_package", "manifest_string_list_required")
    if manifest.get("package_id") == "quarantine":
        raise KeelError(400, "invalid_package", "reserved_package_id")
    if manifest.get("format_version") != 1:
        raise KeelError(422, "refused_by_policy", "unsupported_package_format_version")
    if not _SAFE_PKG_ID.match(str(manifest.get("package_id", ""))) or not manifest.get("prepared_by"):
        raise KeelError(400, "invalid_package", "manifest_needs_package_id_and_prepared_by")
    return files, manifest


def import_package(service: Service, p: Principal, body: dict, rid: str, idem: str) -> dict:
    raw = body.get("package_base64")
    if not isinstance(raw, str):
        raise KeelError(400, "invalid_request", "package_base64_required")
    try:
        data = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise KeelError(400, "invalid_request", "bad_base64") from exc
    files, manifest = _container(data)
    # Metadata and filenames reach permanent reports; scan all non-item input surfaces.
    for name, content in files.items():
        if scan_for_secrets(name.encode()) or (not name.startswith("items/") and scan_for_secrets(content)):
            raise KeelError(422, "refused_by_policy", "credential_material")
    pkg = str(manifest["package_id"])
    stage = service.store.intake / pkg
    m = service.model()
    if not service.grants_for(m, p, "ingest") or not service.grants_for(m, p, "propose"):
        raise KeelError(403, "outside_grant", "intake_grant_required")
    sums = {}
    for line in files["checksums.sha256"].decode().splitlines():
        if line.strip():
            sha, _, path = line.strip().partition("  ")
            sums[path.strip()] = sha.lower()
    ownership = safe_yaml(files["ownership.yaml"]) or {}
    mapping = safe_yaml(files["mapping.yaml"]) or {}
    provenance = safe_yaml(files["provenance.yaml"]) or {}
    from .validation import PackageDocuments
    from pydantic import ValidationError
    for document in (ownership, mapping, provenance):
        try:
            PackageDocuments.model_validate(document)
        except ValidationError as exc:
            raise KeelError(400, "invalid_package", "malformed_package_document") from exc
        for key in ("default", "items", "collections", "exceptions"):
            if key in document and not isinstance(document[key], dict):
                raise KeelError(400, "invalid_package", "mapping_required")
            if key in document:
                for value in document[key].values():
                    if key != "default" and not isinstance(value, dict):
                        raise KeelError(400, "invalid_package", "nested_mapping_required")
    for path in (f for f in files if f.startswith("items/")):
        spec = dict(mapping.get("default", {}), **(mapping.get("items", {}).get(path) or {}))
        for key in ("collection", "sensitivity", "media_type"):
            if spec.get(key) is not None and not isinstance(spec[key], str):
                raise KeelError(400, "invalid_package", "mapping_string_required")
        collection = spec.get("collection")
        if collection in m.collections:
            sensitivity = spec.get("sensitivity") or m.collections[collection].get("default_sensitivity", "internal")
            service.require_grant(m, p, "ingest", collection, sensitivity, rid)
            prov = (provenance.get("items") or {}).get(path) or (provenance.get("collections") or {}).get(collection, {})
            if not isinstance(prov, dict):
                raise KeelError(400, "invalid_package", "provenance_mapping_required")
            for owner_doc in ((ownership.get("exceptions") or {}).get(path, {}),
                              (ownership.get("collections") or {}).get(collection, {})):
                if owner_doc.get("ownership_basis") is not None and not isinstance(owner_doc["ownership_basis"], str):
                    raise KeelError(400, "invalid_package", "ownership_basis_string_required")
            if prov.get("created"):
                to_utc(str(prov["created"]))
    report = {"package_id": pkg, "prepared_by": manifest.get("prepared_by"), "scope": manifest.get("scope"),
              "exclusions": manifest.get("exclusions", []), "imported": [], "quarantined": [], "rejected": [],
              "unresolved": [], "definitions_inactive": [], "conflicts": [], "connectors_needing_reauthorization":
              list(manifest.get("connectors", [])), "collections": [], "validated_at": utc_now()}
    with service.store.write_lock():
        if stage.exists():
            raise KeelError(409, "conflict", "package_already_imported")
        service.store.journal_path(stage)
        stage.mkdir(parents=True)
        (stage / "package.zip").write_bytes(data)
        items = sorted(f for f in files if f.startswith("items/"))
        for path in sorted(set(sums) - set(files)):
            report["rejected"].append({"path": path, "reason": "listed_but_missing"})
        for path in items:
            content = files[path]
            if sums.get(path) is None:
                report["rejected"].append({"path": path, "reason": "not_in_checksums"})
                continue
            if sha256_hex(content) != sums[path]:
                report["rejected"].append({"path": path, "reason": "checksum_mismatch"})
                continue
            if scan_for_secrets(content):
                _keep(stage / "quarantine" / path, content)
                report["quarantined"].append({"path": path, "reason": "credential_material"})
                continue
            spec = dict(mapping.get("default", {}), **(mapping.get("items", {}).get(path) or {}))
            if path.startswith("items/definitions/agents/"):
                report["definitions_inactive"].append(_definition_proposal(service, p, rid, pkg, path, content))
                continue
            collection = spec.get("collection")
            if collection not in m.collections:
                report["rejected"].append({"path": path, "reason": "unknown_collection"})
                continue
            exc = (ownership.get("exceptions") or {}).get(path) or {}
            basis = exc.get("ownership_basis") or (ownership.get("collections") or {}).get(collection, {}).get(
                "ownership_basis")
            if not basis or basis == "unresolved":
                _keep(stage / "guarded_pending" / path, content)
                report["unresolved"].append({"path": path, "reason": "ownership_unresolved",
                                             "disposition": "guarded_pending", "collection": collection,
                                             "sensitivity": spec.get("sensitivity") or m.collections[collection].get(
                                                 "default_sensitivity", "internal"), "sha256": sums[path]})
                continue
            prov = (provenance.get("items") or {}).get(path) or (provenance.get("collections") or {}).get(collection, {})
            try:
                rec = service.ingest(p, {
                    "item": base64.b64encode(content).decode(), "item_encoding": "base64",
                    "media_type": spec.get("media_type") or _guess_type(path), "collection": collection,
                    "sensitivity": spec.get("sensitivity"), "title": path.removeprefix("items/"),
                    "source": {"source_type": "intake_package", "source_ref": f"{pkg}:{path}",
                               "provenance": prov, "ownership_basis": basis},
                    "source_original_time": prov.get("created") and str(prov.get("created")),
                }, rid, f"intake:{pkg}:{path}:{sums[path]}", staged_from=pkg)
            except KeelError as e:
                report["rejected"].append({"path": path, "reason": e.reason_code})
                continue
            report["imported"].append({"path": path, "ref": rec["refs"][0], "sha256": sums[path],
                                       "collection": collection, "state": "received_preserved"})
            if collection not in report["collections"]:
                report["collections"].append(collection)
        (stage / "import-report.json").write_bytes(canonical_json(report))
        (stage / "import-report.md").write_text(render_report(report, files["loss-report.md"].decode()))
        ev, _ = service.emit(
            "intake_package_imported", p, rid, idem=idem, related=[i["ref"] for i in report["imported"]],
            package_id=pkg, imported=[i["ref"] for i in report["imported"]],
            quarantined=[i["path"] for i in report["quarantined"]], rejected=[i["path"] for i in report["rejected"]],
            unresolved=[i["path"] for i in report["unresolved"]],
            inactive_definitions=[d["proposal_ref"] for d in report["definitions_inactive"]],
            report_sha256=sha256_hex((stage / "import-report.md").read_bytes()))
    stored = (stage / "package.zip").read_bytes()
    rec = service.receipt(ev, [i["ref"] for i in report["imported"]], "staged", sha256_hex(stored), rid)
    rec["import_report"] = {k: report[k] for k in ("package_id", "imported", "quarantined", "rejected", "unresolved",
                                                   "definitions_inactive", "connectors_needing_reauthorization")}
    return rec


def _definition_proposal(service: Service, p: Principal, rid: str, pkg: str, path: str, content: bytes) -> dict:
    try:
        definition = safe_yaml(content) or {}
        agent_id = definition["id"]
    except Exception:
        return {"path": path, "proposal_ref": None, "reason": "unreadable_definition"}
    definition["state"] = "inactive"  # imported definitions arrive inactive (RA §7.1)
    rec = service.propose(p, {"target_ref": f"keel://system/agent/{agent_id}", "content": definition,
                              "rationale": f"imported from intake package {pkg} ({path}); inactive until approved"},
                          rid, f"intake:{pkg}:{path}")
    return {"path": path, "proposal_ref": rec["refs"][0]}


def _keep(path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _guess_type(path: str) -> str:
    ext = path.rsplit(".", 1)[-1].lower()
    return {"md": "text/markdown; charset=utf-8", "txt": "text/plain; charset=utf-8", "json": "application/json",
            "yaml": "application/yaml", "yml": "application/yaml", "csv": "text/csv; charset=utf-8",
            "pdf": "application/pdf"}.get(ext, "application/octet-stream")


def render_report(r: dict, loss_report: str) -> str:
    def section(title: str, rows: list[dict]) -> list[str]:
        out = [f"## {title} ({len(rows)})", ""]
        out += [f"- `{x.get('path')}` " + " ".join(f"{k}: {v}" for k, v in x.items() if k != "path") for x in rows]
        return out + [""]

    lines = [f"# Import report: {r['package_id']}", "", f"Prepared by: {r['prepared_by']}  ",
             f"Validated at: {r['validated_at']}  ", f"Scope: {json.dumps(r['scope'])}", "",
             "Day-one validation: container, checksums, ownership, secret scan. Technical validity is not approval; "
             "imported items remain unaccepted until accepted.", ""]
    lines += section("Imported (received, not accepted)", r["imported"])
    lines += section("Quarantined", r["quarantined"])
    lines += section("Rejected", r["rejected"])
    lines += section("Unresolved (guarded_pending)", r["unresolved"])
    lines += section("Definitions arriving inactive", r["definitions_inactive"])
    lines += section("Conflicts kept side by side", r["conflicts"])
    lines += ["## Connectors needing reauthorization", ""] + [f"- {c}" for c in r["connectors_needing_reauthorization"]]
    lines += ["", "## Loss report (from the package)", "", loss_report.strip(), ""]
    return "\n".join(lines)

