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

import yaml

from .service import Principal, Service, scan_for_secrets
from .util import KeelError, canonical_json, sha256_hex, utc_now

REQUIRED = ("manifest.yaml", "checksums.sha256", "provenance.yaml", "ownership.yaml", "mapping.yaml", "loss-report.md")
_SAFE_PKG_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def _container(data: bytes) -> tuple[dict[str, bytes], dict]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise KeelError(400, "invalid_package", "container_not_zip") from exc
    files: dict[str, bytes] = {}
    for info in zf.infolist():
        name = info.filename
        if info.is_dir():
            continue
        if name.startswith("/") or ".." in name.split("/") or "\\" in name:
            raise KeelError(400, "invalid_package", "unsafe_path_in_container")
        files[name] = zf.read(info)
    missing = [r for r in REQUIRED if r not in files]
    if missing:
        raise KeelError(400, "invalid_package", "required_files_missing", missing=missing)
    try:
        manifest = yaml.safe_load(files["manifest.yaml"]) or {}
    except yaml.YAMLError as exc:
        raise KeelError(400, "invalid_package", "manifest_not_yaml") from exc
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
    pkg = str(manifest["package_id"])
    stage = service.store.intake / pkg
    m = service.model()
    sums = {}
    for line in files["checksums.sha256"].decode().splitlines():
        if line.strip():
            sha, _, path = line.strip().partition("  ")
            sums[path.strip()] = sha.lower()
    ownership = yaml.safe_load(files["ownership.yaml"]) or {}
    mapping = yaml.safe_load(files["mapping.yaml"]) or {}
    provenance = yaml.safe_load(files["provenance.yaml"]) or {}
    report = {"package_id": pkg, "prepared_by": manifest.get("prepared_by"), "scope": manifest.get("scope"),
              "exclusions": manifest.get("exclusions", []), "imported": [], "quarantined": [], "rejected": [],
              "unresolved": [], "definitions_inactive": [], "conflicts": [], "connectors_needing_reauthorization":
              list(manifest.get("connectors", [])), "collections": [], "validated_at": utc_now()}
    with service.store.write_lock():
        if stage.exists():
            raise KeelError(409, "conflict", "package_already_imported")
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
                                             "disposition": "guarded_pending"})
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
        definition = yaml.safe_load(content) or {}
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

