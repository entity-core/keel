# SPDX-License-Identifier: Apache-2.0
"""Local regression coverage for the November 22 setup audit."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import threading

import pytest
import yaml
from fastapi.testclient import TestClient

from keel.api import create_app
from keel import checks
from keel.bootstrap import bootstrap
from keel.cli import main
from keel.config import Settings
from keel.exports import compare, reconstruct
from keel.model import SystemModel
from keel.service import Service
from keel.util import KeelError
from tests.conftest import Keel
from tests.test_integrity import _package


@pytest.fixture
def interim(tmp_path, founding_bytes):
    fd = yaml.safe_load(founding_bytes)
    fd["governance_layer"] = ["act_founder_a"]
    fd["founding_decision"]["approved_by"] = ["act_founder_a"]
    for grant in fd["grants"]:
        grant["granted_by"] = "act_founder_a"
    # The ordinary harness enrolls A's agent through B, which is correctly forbidden in this interim.
    k = Keel.__new__(Keel)
    k.settings = Settings(root=tmp_path / "interim", development=True)
    k.result = bootstrap(Service(k.settings), yaml.safe_dump(fd).encode())
    k.app = create_app(k.settings)
    k.service = k.app.state.service
    k.client = TestClient(k.app)
    k.a = k.result["tokens"]["act_founder_a"]["token"]
    k.b = k.result["tokens"]["act_founder_b"]["token"]
    k.agent = None
    return k


def _propose(k, members, proposer):
    response = k.post("/v1/propose", proposer, {
        "target_ref": "keel://system/decision-rights",
        "content": {"governance_layer": members, "decision_rights": k.service.model().decision_rights},
    })
    assert response.status_code == 200, response.text
    return k.proposal(response.json()["refs"][0])


def _accept(k, proposal, token):
    return k.post("/v1/accept", token, {"target_ref": proposal["ref"],
                                      "target_revision": proposal["proposed_revision"], "outcome": "accepted"})


def test_g1_interim_admission_requires_current_member_and_enables_multi_rules(interim):
    k = interim
    members = ["act_founder_a", "act_founder_b"]
    proposal = _propose(k, members, k.b)
    refused = _accept(k, proposal, k.b)
    assert refused.status_code == 422
    assert refused.json()["reason_code"] == "governance_change_requires_member"
    assert k.service.model().governance_layer == ["act_founder_a"]
    proposal = _propose(k, members, k.a)
    assert _accept(k, proposal, k.a).status_code == 200
    assert k.service.model().governance_layer == members
    grant = {"actor": "act_founder_a", "purpose": "test", "data_classes": ["product_knowledge"],
             "operations": ["read"], "max_sensitivity": "internal", "expires_at": "2027-01-31"}
    refused = k.post("/v1/grants", k.a, grant)
    assert refused.status_code == 422
    assert refused.json()["reason_code"] == "self_grant_requires_second_governance_member"
    assert k.post("/v1/grants", k.b, grant).status_code == 200
    # The multi-member decision-right self-expansion restriction also applies immediately.
    rights = [dict(r) for r in k.service.model().decision_rights]
    rights.append({"id": "extra_audit", "kind": "audit", "holders": ["act_founder_b"]})
    refused = k.change_system("keel://system/decision-rights", {"decision_rights": rights}, acceptor=k.b)
    assert refused.status_code == 422 and refused.json()["reason_code"] == "self_approval_refused"


@pytest.mark.parametrize("members", [[], ["act_founder_a", "act_founder_a"], ["act_missing"],
                                     ["agt_research_a"], "act_founder_a", [17]])
def test_g1_invalid_complete_membership_refused(interim, members):
    proposal = _propose(interim, members, interim.a)
    assert _accept(interim, proposal, interim.a).status_code == 422
    assert interim.service.model().governance_layer == ["act_founder_a"]
    files = dict(interim.service.model().files)
    files["system/decision-rights.yaml"] = yaml.safe_dump({"governance_layer": members}).encode()
    with pytest.raises(KeelError):
        SystemModel(files)


def test_g1_omitted_membership_preserved(keel):
    members = list(keel.service.model().governance_layer)
    assert keel.change_system("keel://system/decision-rights",
                              {"decision_rights": keel.service.model().decision_rights}).status_code == 200
    assert keel.service.model().governance_layer == members


def test_g1_actor_replacement_cannot_invalidate_membership(keel):
    actor = dict(keel.service.model().actors["act_founder_b"], id="act_other")
    response = keel.change_system("keel://system/actor/act_founder_b", actor)
    assert response.status_code == 422
    assert "act_founder_b" in keel.service.model().actors


def test_g1_reduction_requires_distinct_retained_approver(keel):
    proposal = _propose(keel, ["act_founder_a"], keel.b)
    refused = _accept(keel, proposal, keel.b)
    assert refused.status_code == 422
    assert refused.json()["reason_code"] == "governance_reduction_requires_distinct_retained_member"
    own_proposal = _propose(keel, ["act_founder_a"], keel.a)
    refused = _accept(keel, own_proposal, keel.a)
    assert refused.status_code == 422
    assert refused.json()["reason_code"] == "governance_reduction_requires_distinct_retained_member"
    assert _accept(keel, proposal, keel.a).status_code == 200
    assert keel.service.model().governance_layer == ["act_founder_a"]
    empty = _propose(keel, [], keel.a)
    assert _accept(keel, empty, keel.a).status_code == 422


@pytest.mark.parametrize("unsafe", ["writable_parent", "symlink", "dangling_symlink"])
def test_c1_existing_paths_refused_before_creation_or_chmod(tmp_path, unsafe):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    target = tmp_path / "target"
    target.mkdir(mode=0o770)
    target.chmod(0o770)
    originals = root / "originals"
    if unsafe == "writable_parent":
        originals.mkdir(mode=0o770)
        originals.chmod(0o770)
    else:
        originals.symlink_to(target if unsafe == "symlink" else tmp_path / "absent", target_is_directory=True)
    with pytest.raises(KeelError, match="unsafe_storage_directory"):
        Service(Settings(root=root, development=True))
    assert target.stat().st_mode & 0o777 == 0o770
    if unsafe == "writable_parent":
        assert originals.stat().st_mode & 0o777 == 0o770
    assert not (root / "events").exists()
    assert not (target / "sha256").exists()


def test_c1_existing_safe_parent_permissions_unchanged(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    originals = root / "originals"
    originals.mkdir(mode=0o750)
    originals.chmod(0o750)
    mask = os.umask(0o777)
    try:
        Service(Settings(root=root, development=True))
    finally:
        os.umask(mask)
    assert originals.stat().st_mode & 0o777 == 0o750
    assert (originals / "sha256").stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("tls", [False, True])
@pytest.mark.parametrize("host", ["0.0.0.0", "::", "100.93.41.78", "example.test"])
def test_d1_development_refuses_non_loopback_serving(tmp_path, monkeypatch, host, tls):
    settings = Settings(root=tmp_path / "store", development=True, bind_host=host,
                        tls_cert=Path("cert") if tls else None, tls_key=Path("key") if tls else None)
    monkeypatch.setattr(Settings, "from_env", lambda **kwargs: settings)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("must not serve"))
    assert main(["serve"]) == 2
    assert not settings.root.exists()


@pytest.mark.parametrize("tls", [False, True])
@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_d1_development_allows_loopback_http_and_https(tmp_path, monkeypatch, host, tls):
    settings = Settings(root=tmp_path / "store", development=True, bind_host=host,
                        tls_cert=Path("cert") if tls else None, tls_key=Path("key") if tls else None)
    monkeypatch.setattr(Settings, "from_env", lambda **kwargs: settings)
    calls = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: calls.append(k))
    assert main(["serve"]) == 0
    assert calls[0]["host"] == host
    assert calls[0]["ssl_certfile"] == ("cert" if tls else None)


@pytest.mark.parametrize("legacy", [False, True])
def test_d1_signed_store_cannot_reopen_unsigned_and_status_reports_signing(tmp_path, founding_bytes, legacy):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    settings = Settings(root=tmp_path / "signed", signing_key=key)
    result = bootstrap(Service(settings), founding_bytes)
    token = result["tokens"]["act_founder_a"]["token"]
    client = TestClient(create_app(settings))
    response = client.get("/v1/status", headers={"Authorization": "Bearer " + token})
    assert response.status_code == 200 and response.json()["signing"] == "enabled"
    if legacy:
        (settings.root / "secrets/signing-required.json").unlink()
    before = {p.relative_to(settings.root): p.read_bytes() for p in settings.root.rglob("*") if p.is_file()}
    with pytest.raises(KeelError, match="signing_required"):
        Service(replace(settings, signing_key=None, development=True))
    after = {p.relative_to(settings.root): p.read_bytes() for p in settings.root.rglob("*") if p.is_file()}
    assert before == after
    assert Service(settings).store.signer.enabled


def test_d1_unsigned_development_status_and_reopen(keel):
    assert keel.get("/v1/status", keel.a).json()["signing"] == "disabled_unsigned"
    assert not Service(keel.settings).store.signer.enabled


@pytest.mark.parametrize("scope", ["full", {"collections": ["col_product"]}])
@pytest.mark.parametrize("legacy", [False, True])
def test_o5_pending_payloads_round_trip_without_quarantine(keel, tmp_path, scope, legacy):
    files = {"items/pending.txt": b"Retained unresolved product draft",
             "items/board.txt": b"Board pending text",
             "items/secret.txt": b"password = secretsecret123"}
    mapping = {"default": {"collection": "col_product"},
               "items": {"items/board.txt": {"collection": "col_board", "sensitivity": "confidential"}}}
    ownership = {"collections": {"col_product": {"ownership_basis": "unresolved"},
                                  "col_board": {"ownership_basis": "unresolved"}}}
    response = keel.post("/v1/intake-packages", keel.a,
                         {"package_base64": _package(files, mapping, ownership)})
    assert response.status_code == 200, response.text
    stage = keel.service.store.intake / "pkg-drive-2026-11"
    report_path = stage / "import-report.json"
    report = json.loads(report_path.read_text())
    assert len(report["unresolved"]) == 2 and len(report["quarantined"]) == 1
    if legacy:
        for row in report["unresolved"]:
            for key in ("collection", "sensitivity", "sha256"):
                row.pop(key)
        report_path.write_text(json.dumps(report))
    response = keel.post("/v1/exports", keel.a, {"scope": scope, "purpose": "pending recovery"})
    assert response.status_code == 200, response.text
    out = keel.service.store.derived / "exports" / response.json()["refs"][0].rsplit("/", 1)[1]
    manifest = yaml.safe_load((out / "manifest.yaml").read_text())
    assert manifest["counts"]["pending_items"] == (2 if scope == "full" else 1)
    assert not any("quarantine/" in rel or rel.endswith("package.zip") for rel in manifest["checksums"])
    assert all(files["items/secret.txt"] not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    clean, manifest, problems = reconstruct(keel.service, out, tmp_path / "clean")
    assert not problems and not compare(keel.service, clean, manifest)
    pending_rel = next(rel for rel in manifest["ids"]["pending_items"] if rel.endswith("pending.txt"))
    assert (clean.store.root / pending_rel).read_bytes() == files["items/pending.txt"]
    (clean.store.root / pending_rel).write_bytes(b"corrupt")
    assert any("pending item differs" in p for p in compare(keel.service, clean, manifest))
    (clean.store.root / pending_rel).unlink()
    assert "pending item ids/count differ" in compare(keel.service, clean, manifest)


def test_o5_scoped_pending_respects_read_sensitivity_and_unresolved_disposition(keel, tmp_path):
    files = {"items/low.txt": b"Permitted pending", "items/high.txt": b"Hidden sensitive pending"}
    mapping = {"default": {"collection": "col_product"},
               "items": {"items/high.txt": {"sensitivity": "confidential"}}}
    package = _package(files, mapping, {"collections": {"col_product": {"ownership_basis": "unresolved"}}})
    assert keel.post("/v1/intake-packages", keel.a, {"package_base64": package}).status_code == 200
    stage = keel.service.store.intake / "pkg-drive-2026-11"
    # Exercise the other permitted pending disposition, alongside guarded_pending.
    (stage / "guarded_pending").rename(stage / "unresolved")
    report_path = stage / "import-report.json"
    report = json.loads(report_path.read_text())
    for row in report["unresolved"]:
        row["disposition"] = "unresolved"
    report_path.write_text(json.dumps(report))
    grant = next(g for g in keel.service.model().grants_for("act_founder_a") if g.usable())
    assert keel.change_system("keel://system/grant/" + grant.id,
                              dict(grant.raw, max_sensitivity="internal")).status_code == 200
    response = keel.post("/v1/exports", keel.a, {"scope": {"collections": ["col_product"]}, "purpose": "test"})
    assert response.status_code == 200, response.text
    out = keel.service.store.derived / "exports" / response.json()["refs"][0].rsplit("/", 1)[1]
    clean, manifest, problems = reconstruct(keel.service, out, tmp_path / "clean")
    assert not problems and not compare(keel.service, clean, manifest)
    assert manifest["counts"]["pending_items"] == 1
    assert all(files["items/high.txt"] not in p.read_bytes() for p in out.rglob("*") if p.is_file())


def test_o4_rehearsal_retains_coherent_lock_through_reconstruction(keel, monkeypatch):
    other = Service(keel.settings)
    entered, finished = threading.Event(), threading.Event()
    threads = []
    original = checks.reconstruct

    def reconstruct_locked(*args):
        assert keel.service.store._depth > 0

        def authenticate():
            entered.set()
            other.authenticate(keel.a, "rq_concurrent_auth")
            finished.set()

        thread = threading.Thread(target=authenticate)
        threads.append(thread)
        thread.start()
        assert entered.wait(2)
        assert not finished.wait(0.05)
        return original(*args)

    monkeypatch.setattr(checks, "reconstruct", reconstruct_locked)
    try:
        assert checks.check_export(keel.service, record=False)["passed"] is True
    finally:
        for thread in threads:
            thread.join(timeout=2)
    assert finished.is_set()


def test_g1_interim_non_member_cannot_widen_own_rights(interim):
    """Round-3 verification gap: in a single-member layer, the exemption applies only to the sole member."""
    k = interim
    rights = [dict(r) for r in k.service.model().decision_rights]
    rights.append({"id": "extra_audit_b", "kind": "audit", "holders": ["act_founder_b"]})
    refused = k.change_system("keel://system/decision-rights",
                              {"governance_layer": ["act_founder_a"], "decision_rights": rights}, acceptor=k.b)
    assert refused.status_code == 422, refused.text
    assert refused.json()["reason_code"] in ("self_approval_refused", "governance_member_required")
    assert not any(r.get("id") == "extra_audit_b" for r in k.service.model().decision_rights)
    # The sole member may still make the change (single-member interim exemption is for the member).
    ok = k.change_system("keel://system/decision-rights",
                         {"governance_layer": ["act_founder_a"], "decision_rights": rights}, acceptor=k.a)
    assert ok.status_code == 200, ok.text
