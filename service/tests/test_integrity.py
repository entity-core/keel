# SPDX-License-Identifier: Apache-2.0
"""Integrity checks (RA §6), exports (RA §8) and intake packages (RA §7)."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import zipfile

import yaml

from keel import checks
from keel.exports import compare, reconstruct


def test_hash_chain_verifies_and_tampering_is_detected(keel):
    keel.post("/v1/ingest", keel.agent, {"item": "one", "item_encoding": "utf8", "collection": "col_product"})
    keel.post("/v1/retrieve", keel.agent, {"question": "one", "purpose": "t"})
    st = keel.service.store
    assert st.events.verify() == [] and st.audit.verify() == []
    assert checks.check_storage(keel.service)["passed"] is True
    f = st.events.files()[-1]
    lines = f.read_bytes().splitlines()
    rec = json.loads(lines[1])
    rec["collection"] = "col_board"
    lines[1] = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode()
    f.write_bytes(b"\n".join(lines) + b"\n")
    problems = st.events.verify()
    assert any("prev_hash mismatch" in p for p in problems)
    result = checks.check_storage(keel.service)
    assert result["passed"] is False and result["problems"]["events"]


def test_deleted_line_is_detected(keel):
    st = keel.service.store
    keel.post("/v1/retrieve", keel.agent, {"question": "a", "purpose": "t"})
    keel.post("/v1/retrieve", keel.agent, {"question": "b", "purpose": "t"})
    keel.post("/v1/retrieve", keel.agent, {"question": "c", "purpose": "t"})
    f = st.audit.files()[-1]
    lines = f.read_bytes().splitlines()
    f.write_bytes(b"\n".join(lines[:1] + lines[2:]) + b"\n")
    assert st.audit.verify()


def test_chain_head_anchor_hook(keel):
    st = keel.service.store
    docs = [st.events.anchor(st.signer, f) for f in st.events.files()]
    assert docs and docs[0]["signature"] is None  # unsigned without a key, but anchored
    assert st.events.verify_anchors(st.signer) == []
    keel.post("/v1/events", keel.agent, {"event_type": "meeting_held", "collection": "col_meetings"})
    assert st.events.verify_anchors(st.signer) == []  # appends after the anchor are fine
    # an attacker rewrites the first record and re-computes every later prev_hash: the chain alone verifies,
    # but the signed (here: anchored) head no longer matches
    from keel.storage import GENESIS
    from keel.util import canonical_json, sha256_hex

    f = st.events.files()[0]
    prev, out = GENESIS, []
    for n, line in enumerate(f.read_bytes().splitlines()):
        rec = json.loads(line)
        if n == 0:
            rec["event_type"] = "decision_rejected"
        rec["prev_hash"] = prev
        line = canonical_json(rec)
        prev = sha256_hex(line)
        out.append(line)
    f.write_bytes(b"\n".join(out) + b"\n")
    assert st.events.verify() == []
    assert st.events.verify_anchors(st.signer)


def test_original_scrub_detects_corruption(keel):
    r = keel.post("/v1/ingest", keel.agent, {"item": "precious", "item_encoding": "utf8", "collection": "col_product"})
    sha = r.json()["readback_sha256"]
    p = keel.service.store.original_path(sha)
    p.chmod(0o644)
    p.write_bytes(b"tampered")
    assert keel.service.store.scrub_originals()


def test_foreign_commit_confers_nothing(keel):
    st = keel.service.store
    trusted = st.trusted_head()
    # an operator writes a grant directly into the repository
    evil = yaml.safe_dump({"id": "gr_evil", "actor": "agt_research_a", "granted_by": "act_founder_a",
                           "purpose": "x", "data_classes": ["board_material"], "operations": ["read"],
                           "max_sensitivity": "restricted", "state": "active"}).encode()
    blob = st.git("hash-object", "-w", "--stdin", input=evil).strip()
    env = {"GIT_INDEX_FILE": str(keel.settings.root / "tmp-index")}
    st.git("read-tree", trusted, env=env)
    st.git("update-index", "--add", "--cacheinfo", f"100644,{blob},system/grants/gr_evil.yaml", env=env)
    tree = st.git("write-tree", env=env).strip()
    foreign = st.git("commit-tree", tree, "-p", trusted, "-m", "sneaky", env={
        "GIT_AUTHOR_NAME": "x", "GIT_AUTHOR_EMAIL": "x@x", "GIT_COMMITTER_NAME": "x", "GIT_COMMITTER_EMAIL": "x@x"}).strip()
    st.git("update-ref", "refs/heads/main", foreign)
    grants = keel.get("/v1/whoami", keel.agent).json()["grants"]
    assert "gr_evil" not in [g["id"] for g in grants]
    assert st.branch_head() == trusted
    assert st.git("rev-parse", f"refs/keel/foreign/{foreign}").strip() == foreign  # kept as evidence
    assert any(e["event_type"] == "incident_recorded" and e.get("incident_type") == "foreign_commit"
               for e in keel.events())


def test_export_round_trips(keel, tmp_path):
    item = keel.accepted_knowledge("Our purpose is durable records.\n", collection="col_foundation")
    keel.post("/v1/ingest", keel.agent, {"item": "an original", "item_encoding": "utf8", "collection": "col_product"})
    r = keel.post("/v1/exports", keel.a, {"scope": "full", "purpose": "backup rehearsal"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "produced"
    ex = r.json()["refs"][0].rsplit("/", 1)[1]
    out = keel.settings.root / "derived" / "exports" / ex
    manifest = yaml.safe_load((out / "manifest.yaml").read_text())
    assert manifest["counts"]["knowledge_objects"] == 1 and manifest["counts"]["originals"] == 1
    assert not any("secrets" in k or "idempotency" in k for k in manifest["checksums"])
    clean, manifest, problems = reconstruct(keel.service, out, tmp_path / "clean")
    assert problems == [] and compare(keel.service, clean, manifest) == []
    restored = clean.model().knowledge_objects()[item["id"]]
    assert restored[1] == "Our purpose is durable records.\n" and restored[0]["revision"] == item["revision"]
    assert clean.store.events.verify() == [] and clean.store.audit.verify() == []
    assert any(e["event_type"] == "export_produced" for e in keel.events())
    assert any(a["record_type"] == "context_receipt" and a["operation"] == "exports" for a in keel.audit_records())
    # scoped export + reconstruction check
    assert checks.check_export(keel.service, ["col_foundation"])["passed"] is True
    assert checks.check_export(keel.service)["passed"] is True
    assert any(e["event_type"] == "restore_rehearsed" for e in keel.events())


def test_full_export_needs_audit_right(keel):
    r = keel.post("/v1/exports", keel.b, {"scope": "full", "purpose": "x"})  # founder B lacks the audit right
    assert r.status_code == 403 and r.json()["reason_code"] == "audit_right_required"
    r = keel.post("/v1/exports", keel.b, {"scope": {"collections": ["col_product"]}, "purpose": "partner brief"})
    assert r.status_code == 200


def test_grounding_check_pass_and_fail(keel):
    item = keel.accepted_knowledge("The internal pilot is code-named heronfield-417.\n", collection="col_foundation")
    questions = {"questions": [{"id": "gq_pilot", "question": "What is the pilot code name?",
                                "canary": "heronfield-417", "expected_refs": [item["ref"]]}]}
    assert keel.change_system("keel://system/checks/grounding", questions).status_code == 200
    result = checks.check_grounding(keel.service)
    assert result["passed"] is True
    assert keel.get("/v1/status", keel.agent).json()["functions"]["retrieval"]["healthy"] is True
    # change the expectation to a ref that retrieval does not return
    questions["questions"][0]["expected_refs"] = ["keel://knowledge/ko_doesnotexist"]
    assert keel.change_system("keel://system/checks/grounding", questions).status_code == 200
    result = checks.check_grounding(keel.service)
    assert result["passed"] is False and result["failed"] == ["gq_pilot"]
    assert keel.get("/v1/status", keel.agent).json()["functions"]["retrieval"]["healthy"] is False
    r = keel.post("/v1/retrieve", keel.agent, {"question": "pilot", "purpose": "t"})
    assert r.status_code == 503 and r.json()["error"] == "keel_blocked"
    assert keel.post("/v1/retrieve", keel.a, {"question": "pilot", "purpose": "t"}).status_code == 200
    types = [e["event_type"] for e in keel.events()]
    assert types.count("grounding_check_run") == 2 and "incident_recorded" in types


def test_receipts_check(keel):
    result = checks.check_receipts(keel.client, keel.agent, "col_product")
    assert result["passed"] is True, result


def _package(files: dict[str, bytes], mapping: dict, ownership: dict, bad_sum: str | None = None) -> str:
    buf = io.BytesIO()
    sums = "".join(f"{hashlib.sha256(b'x' if p == bad_sum else c).hexdigest()}  {p}\n" for p, c in files.items())
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("manifest.yaml", yaml.safe_dump({"package_id": "pkg-drive-2026-11", "prepared_by": "act_founder_a",
                                                    "scope": ["col_product"], "format_version": 1}))
        z.writestr("checksums.sha256", sums)
        z.writestr("provenance.yaml", yaml.safe_dump({"collections": {"col_product": {"original_location":
                                                                                      "shared drive"}}}))
        z.writestr("ownership.yaml", yaml.safe_dump(ownership))
        z.writestr("mapping.yaml", yaml.safe_dump(mapping))
        z.writestr("loss-report.md", "Nothing lost.\n")
        for p, c in files.items():
            z.writestr(p, c)
    return base64.b64encode(buf.getvalue()).decode()


def test_intake_package_validation_and_report(keel):
    files = {"items/spec.md": b"Product spec text\n", "items/creds.txt": b"password = hunter2hunter2\n",
             "items/contractor.md": b"Contractor deliverable\n", "items/broken.md": b"broken\n",
             "items/definitions/agents/agt_imported.yaml": b"id: agt_imported\nowner: act_founder_a\npurpose: x\n"}
    pkg = _package(files, {"default": {"collection": "col_product"}},
                   {"collections": {"col_product": {"ownership_basis": "entity"}},
                    "exceptions": {"items/contractor.md": {"ownership_basis": "unresolved"}}},
                   bad_sum="items/broken.md")
    r = keel.post("/v1/intake-packages", keel.agent, {"package_base64": pkg})
    assert r.status_code == 200, r.text
    rep = r.json()["import_report"]
    assert r.json()["state"] == "staged"
    assert [i["path"] for i in rep["imported"]] == ["items/spec.md"]
    assert [i["path"] for i in rep["quarantined"]] == ["items/creds.txt"]
    assert [i["path"] for i in rep["unresolved"]] == ["items/contractor.md"]
    assert [i["path"] for i in rep["rejected"]] == ["items/broken.md"]
    assert rep["definitions_inactive"][0]["proposal_ref"].startswith("keel://knowledge/pr_")
    assert "agt_imported" not in keel.service.model().agents  # inactive until accepted
    stage = keel.settings.root / "intake" / "pkg-drive-2026-11"
    assert (stage / "import-report.md").exists() and (stage / "guarded_pending/items/contractor.md").exists()
    assert not list((stage / "guarded_pending").rglob("creds.txt"))
    imported = keel.get(f"/v1/items/{rep['imported'][0]['ref'].rsplit('/', 1)[1]}", keel.a).json()
    assert imported["status"] == "received" and imported["origin"] == "external_untrusted"
    assert any(e["event_type"] == "intake_package_imported" for e in keel.events())
    # the repo never holds staged or quarantined material
    assert "hunter2" not in subprocess.run(["git", "--git-dir", str(keel.settings.root / "repo"), "log", "-p", "--all"],
                                           capture_output=True, text=True).stdout


def test_cli_check_storage(keel, capsys):
    from keel.cli import main

    assert main(["--root", str(keel.settings.root), "check", "storage"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["passed"] is True


def test_signed_mode(tmp_path, founding_bytes):
    key = tmp_path / "signing_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "keel-service", "-f", str(key)], check=True)
    from keel.api import create_app
    from keel.bootstrap import bootstrap
    from keel.config import Settings
    from keel.service import Service

    settings = Settings(root=tmp_path / "signed", signing_key=key)
    bootstrap(Service(settings), founding_bytes)
    service = create_app(settings).state.service
    st = service.store
    assert st.git("log", "-1", "--format=%G?", "refs/heads/main").strip() == "G"
    assert st.foreign_commits() == []
    with st.write_lock():
        docs = [st.events.anchor(st.signer, f) for f in st.events.files()]
    assert docs[0]["signature"].startswith("-----BEGIN SSH SIGNATURE-----")
    assert st.events.verify_anchors(st.signer) == []
    assert checks.check_storage(service)["passed"] is True
    # a commit made by the service account's git but without the service's signature is foreign
    tree = st.git("rev-parse", "refs/heads/main^{tree}").strip()
    unsigned = st.git("commit-tree", tree, "-p", st.trusted_head(), "-m", "unsigned").strip()
    st.git("update-ref", "refs/tags/x", unsigned)
    assert unsigned in st.foreign_commits()
