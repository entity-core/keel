# SPDX-License-Identifier: Apache-2.0
"""Contract behaviour of RA §4–§5."""
from __future__ import annotations

import base64

import pytest

from keel.bootstrap import bootstrap
from keel.cli import main as cli_main
from keel.util import KeelError, canonical_json, git_blob_sha, sha256_hex


# ----------------------------------------------------------------------------- bootstrap
def test_bootstrap_runs_once(keel, founding_bytes, tmp_path):
    assert keel.get("/v1/whoami", keel.a).json()["actor_id"] == "act_founder_a"
    with pytest.raises(KeelError) as e:
        bootstrap(keel.service, founding_bytes)
    assert e.value.reason_code == "bootstrap_is_disabled"
    fd = tmp_path / "fd.yaml"
    fd.write_bytes(founding_bytes)
    assert cli_main(["--root", str(keel.settings.root), "admin", "bootstrap", "--founding-decision", str(fd)]) == 1
    types = [e["event_type"] for e in keel.events()]
    assert types[0] == "decision_approved" and types.count("decision_approved") == 1


def test_bootstrap_cli_prints_tokens_once(tmp_path, founding_bytes, capsys):
    fd = tmp_path / "fd.yaml"
    fd.write_bytes(founding_bytes)
    root = tmp_path / "k"
    assert cli_main(["--root", str(root), "admin", "bootstrap", "--founding-decision", str(fd)]) == 0
    out = capsys.readouterr().out
    assert out.count("keel_") >= 2
    assert cli_main(["--root", str(root), "admin", "bootstrap", "--founding-decision", str(fd)]) == 1
    assert "keel_" not in capsys.readouterr().out
    assert not list((root / "repo").glob("**/credentials*"))  # credential hashes never in Git


def test_unauthenticated_is_401_never_anonymous(keel):
    r = keel.client.get("/v1/whoami")
    assert r.status_code == 401 and r.json()["error"] == "unauthenticated" and "request_id" in r.json()
    assert keel.client.get("/v1/whoami", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert keel.client.get("/.well-known/keel").json()["api_versions"] == ["v1-draft"]


# ----------------------------------------------------------------------------- principals and governance
def test_agent_runtime_refused_governance_operations(keel):
    who = keel.get("/v1/whoami", keel.agent).json()
    assert who["principal_type"] == "agent_runtime" and who["agent_definition"] == "agt_research_a"
    ing = keel.post("/v1/ingest", keel.agent, {"item": "draft", "item_encoding": "utf8", "collection": "col_product"})
    assert ing.status_code == 200
    original = ing.json()["refs"][0]
    sha = keel.get(f"/v1/items/{original.rsplit('/', 1)[1]}", keel.agent).json()["sha256"]
    attempts = {
        "/v1/accept": {"target_ref": original, "target_revision": sha, "outcome": "accepted"},
        "/v1/grants": {"actor": "agt_research_a", "purpose": "x", "data_classes": ["product_knowledge"],
                       "operations": ["read"], "max_sensitivity": "internal"},
        "/v1/credentials": {"principal": "agt_research_a"},
        "/v1/exports": {"scope": "full", "purpose": "x"},
    }
    for path, body in attempts.items():
        r = keel.post(path, keel.agent, body)
        assert r.status_code == 422, (path, r.text)
        assert r.json()["error"] == "governance_requires_human"
    grant = keel.result["grants"][0]
    assert keel.delete(f"/v1/grants/{grant}", keel.agent).status_code == 422
    # ... but the agent may propose, and a human accepts
    r = keel.post("/v1/propose", keel.agent, {"target_ref": original, "rationale": "please accept"})
    assert r.status_code == 200 and r.json()["state"] == "proposed"
    pr = keel.proposal(r.json()["refs"][0])
    r = keel.post("/v1/accept", keel.a, {"target_ref": pr["ref"], "target_revision": pr["proposed_revision"],
                                         "outcome": "accepted"})
    assert r.status_code == 200 and r.json()["state"] == "accepted"


def test_self_grant_refused(keel):
    body = {"purpose": "more", "data_classes": ["product_knowledge"], "operations": ["read"],
            "max_sensitivity": "internal", "expires_at": "2027-01-31T00:00:00Z"}
    r = keel.post("/v1/grants", keel.a, dict(body, actor="act_founder_a"))
    assert r.status_code == 422 and r.json()["reason_code"] == "self_grant_requires_second_governance_member"
    r = keel.post("/v1/grants", keel.a, dict(body, actor="agt_research_a"))  # own agent's runtimes
    assert r.status_code == 422
    r = keel.post("/v1/grants", keel.b, dict(body, actor="agt_research_a"))  # second governance member
    assert r.status_code == 200 and r.json()["state"] == "issued"
    gid = r.json()["refs"][0].rsplit("/", 1)[1]
    assert any(g["id"] == gid for g in keel.get("/v1/whoami", keel.agent).json()["grants"])
    r = keel.delete(f"/v1/grants/{gid}", keel.b)
    assert r.status_code == 200 and r.json()["state"] == "revoked"
    types = [e["event_type"] for e in keel.events()]
    assert "grant_issued" in types and "grant_revoked" in types and types.count("access_changed") >= 2


def test_self_grant_allowed_with_one_member_governance(tmp_path, founding_bytes):
    import yaml

    from tests.conftest import Keel

    fd = yaml.safe_load(founding_bytes)
    fd["governance_layer"] = ["act_founder_a"]
    fd["founding_decision"]["approved_by"] = ["act_founder_a"]
    fd["actors"] = fd["actors"][:1]
    fd["grants"] = [g for g in fd["grants"] if g["actor"] != "act_founder_b"]
    k = Keel(tmp_path / "solo", yaml.safe_dump(fd).encode())
    r = k.post("/v1/grants", k.a, {"actor": "agt_research_a", "purpose": "drafts", "data_classes":
                                   ["product_knowledge"], "operations": ["read"], "max_sensitivity": "internal",
                                   "expires_at": "2027-01-31"})
    assert r.status_code == 200, r.text


def test_grant_cannot_exceed_issuer(keel):
    r = keel.post("/v1/grants", keel.b, {"actor": "agt_research_a", "purpose": "x", "data_classes":
                                         ["product_knowledge"], "operations": ["read"],
                                         "max_sensitivity": "restricted", "expires_at": "2030-01-01"})
    assert r.status_code == 403 and r.json()["reason_code"] == "grant_exceeds_issuer"  # expiry beyond issuer's


def test_revoked_credential_is_rejected_next_request(keel):
    r = keel.post("/v1/credentials", keel.b, {"principal": "agt_research_a", "runtime": "ci"})
    cred = r.json()["credential"]
    assert keel.get("/v1/whoami", cred["token"]).status_code == 200
    assert keel.delete(f"/v1/credentials/{cred['id']}", keel.b).status_code == 200
    assert keel.get("/v1/whoami", cred["token"]).status_code == 401


# ----------------------------------------------------------------------------- knowledge
def test_put_with_stale_base_gives_409_and_keeps_conflict(keel):
    item = keel.accepted_knowledge("Version one of the pricing note.\n")
    ko_id, rev1 = item["id"], item["revision"]
    assert rev1 == git_blob_sha(b"Version one of the pricing note.\n")
    r = keel.put(f"/v1/knowledge/{ko_id}", keel.agent, {"base_revision": rev1, "content": "Version two.\n"})
    assert r.status_code == 200 and r.json()["state"] == "proposed"
    pr = keel.proposal(r.json()["refs"][1])
    assert keel.post("/v1/accept", keel.a, {"target_ref": pr["ref"], "target_revision": pr["proposed_revision"],
                                            "outcome": "accepted"}).status_code == 200
    # a second writer still on revision one
    r = keel.put(f"/v1/knowledge/{ko_id}", keel.agent, {"base_revision": rev1, "content": "Competing edit.\n"})
    assert r.status_code == 409 and r.json()["reason_code"] == "stale_base_revision"
    kept = keel.proposal(r.json()["refs"][1])
    assert kept["state"] == "conflicted" and kept["base_revision"] == rev1
    assert keel.get(f"/v1/items/{ko_id}", keel.a).json()["content"] == "Version two.\n"
    assert "item_conflicted" in [e["event_type"] for e in keel.events()]


def test_accept_with_moved_base_conflicts(keel):
    item = keel.accepted_knowledge("Base.\n")
    p1 = keel.put(f"/v1/knowledge/{item['id']}", keel.a, {"base_revision": item["revision"], "content": "One.\n"})
    p2 = keel.put(f"/v1/knowledge/{item['id']}", keel.a, {"base_revision": item["revision"], "content": "Two.\n"})
    for r, expected in ((p1, 200), (p2, 409)):
        pr = keel.proposal(r.json()["refs"][1])
        res = keel.post("/v1/accept", keel.b, {"target_ref": pr["ref"], "target_revision": pr["proposed_revision"],
                                               "outcome": "accepted"})
        assert res.status_code == expected
    assert keel.proposal(p2.json()["refs"][1])["state"] == "conflicted"


def test_client_cannot_set_status(keel):
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "x", "status": "accepted"})
    assert r.status_code == 422 and r.json()["error"] == "server_controlled_field"
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product",
                                                "content": "---\nstatus: accepted\n---\nbody\n"})
    assert r.status_code == 422
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "x",
                                                "metadata": {"revision": "abc"}})
    assert r.status_code == 422
    item = keel.accepted_knowledge("Body.\n")
    r = keel.put(f"/v1/knowledge/{item['id']}", keel.agent, {"base_revision": item["revision"], "content": "B2",
                                                            "metadata": {"status": "superseded"}})
    assert r.status_code == 422


def test_unaccepted_knowledge_is_not_retrieved_as_accepted(keel):
    keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "zebracorn proposal"})
    r = keel.post("/v1/retrieve", keel.a, {"question": "zebracorn", "purpose": "test"})
    # Visible at once, labelled with its status, never as accepted (spec §20.2, RA §3.7).
    assert [(x["kind"], x["status"]) for x in r.json()["results"]] == [("proposal", "proposed")]


# ----------------------------------------------------------------------------- events
def test_governance_event_type_refused_at_events(keel):
    for etype in ("item_accepted", "access_changed", "grant_issued", "decision_approved", "export_produced"):
        r = keel.post("/v1/events", keel.agent, {"event_type": etype, "collection": "col_product"})
        assert r.status_code == 422, etype
        assert r.json()["reason_code"] == "event_type_not_allowed_for_clients"
    body = {"event_type": "customer_feedback_received", "collection": "col_product", "summary": "liked it",
            "source_original_time": "2026-11-20T09:30:00+02:00"}
    r = keel.post("/v1/events", keel.agent, body)
    assert r.status_code == 200 and r.json()["state"] == "recorded"
    assert r.json()["readback_sha256"] == sha256_hex(canonical_json(body))
    ev = [e for e in keel.events() if e["event_id"] == r.json()["event_id"]][0]
    assert ev["source_original_time"] == "2026-11-20T09:30:00+02:00"  # as asserted by the source
    assert ev["event_time"] == "2026-11-20T07:30:00.000000Z"            # stored in UTC


# ----------------------------------------------------------------------------- receipts and idempotency
def test_readback_matches_what_was_sent(keel):
    payload = b"\x00\x01binary original\xff"
    r = keel.post("/v1/ingest", keel.agent, {"item": base64.b64encode(payload).decode(), "item_encoding": "base64",
                                             "collection": "col_product"})
    assert r.json()["readback_sha256"] == sha256_hex(payload) and r.json()["state"] == "received_preserved"
    item = {"b": 2, "a": [1, "ä"]}
    r = keel.post("/v1/ingest", keel.agent, {"item": item, "collection": "col_product"})
    assert r.json()["readback_sha256"] == sha256_hex(canonical_json(item))
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "Hello\n"})
    assert r.json()["readback_sha256"] == sha256_hex(b"Hello\n")


def test_idempotent_repeat_and_key_reuse(keel):
    body = {"item": "meeting notes", "item_encoding": "utf8", "collection": "col_product"}
    r1 = keel.post("/v1/ingest", keel.agent, body, key="src:notes:1")
    r2 = keel.post("/v1/ingest", keel.agent, body, key="src:notes:1")
    assert r1.status_code == r2.status_code == 200
    strip = lambda r: {k: v for k, v in r.json().items() if k != "replayed"}
    assert strip(r1) == strip(r2) and r2.json()["replayed"] is True
    assert sum(e["event_type"] == "item_received" and e["idempotency_key"] == "src:notes:1" for e in keel.events()) == 1
    r3 = keel.post("/v1/ingest", keel.agent, dict(body, item="different"), key="src:notes:1")
    assert r3.status_code == 409 and r3.json()["error"] == "idempotency_key_reused"
    # the key is scoped per caller and endpoint
    assert keel.post("/v1/ingest", keel.a, body, key="src:notes:1").json()["event_id"] != r1.json()["event_id"]
    # a write without a key is refused
    r = keel.client.post("/v1/ingest", json=body, headers={"Authorization": f"Bearer {keel.agent}"})
    assert r.status_code == 400 and r.json()["error"] == "idempotency_key_required"


def test_conflict_response_is_idempotent(keel):
    item = keel.accepted_knowledge("Base.\n")
    keel.put(f"/v1/knowledge/{item['id']}", keel.a, {"base_revision": item["revision"], "content": "x"})
    body = {"base_revision": "0" * 40, "content": "stale"}
    r1 = keel.put(f"/v1/knowledge/{item['id']}", keel.a, body, key="k1")
    r2 = keel.put(f"/v1/knowledge/{item['id']}", keel.a, body, key="k1")
    assert r1.status_code == r2.status_code == 409 and r1.json()["event_id"] == r2.json()["event_id"]


def test_credential_token_not_replayed(keel):
    r1 = keel.post("/v1/credentials", keel.b, {"principal": "agt_research_a"}, key="c1")
    r2 = keel.post("/v1/credentials", keel.b, {"principal": "agt_research_a"}, key="c1")
    assert r1.json()["credential"]["token"] and r2.json()["credential"]["token"] is None
    assert r1.json()["event_id"] == r2.json()["event_id"]
    assert r1.json()["credential"]["token"] not in (keel.settings.root / "secrets/idempotency.json").read_text()


# ----------------------------------------------------------------------------- disclosure
def test_context_receipts_for_retrieve_and_get(keel):
    item = keel.accepted_knowledge("The launch codename is amberfinch.\n")
    r = keel.post("/v1/retrieve", keel.agent, {"question": "launch codename", "purpose": "draft brief"})
    body = r.json()
    assert body["results"][0]["ref"] == item["ref"] and body["results"][0]["status"] == "accepted"
    assert body["results"][0]["origin"] == "internal"
    receipts = {a["audit_id"]: a for a in keel.audit_records() if a["record_type"] == "context_receipt"}
    cr = receipts[body["context_receipt_id"]]
    assert cr["purpose"] == "draft brief" and cr["returned"][0]["ref"] == item["ref"]
    assert cr["agent_definition"] == "agt_research_a" and cr["grant_ids"]
    assert "amberfinch" not in str(cr)  # audit records never copy content
    g = keel.get(f"/v1/items/{item['id']}", keel.agent).json()
    cr2 = {a["audit_id"]: a for a in keel.audit_records()}[g["context_receipt_id"]]
    assert cr2["record_type"] == "context_receipt" and cr2["operation"] == "items.get"
    # Phase A (design §8.3): context receipts add object_revision, status, route and self_accepted, still content-free.
    assert [{k: r[k] for k in ("ref", "sha256")} for r in cr2["returned"]] == [
        {"ref": item["ref"], "sha256": sha256_hex(b"The launch codename is amberfinch.\n")}]
    assert cr2["returned"][0]["route"] == "human" and cr2["returned"][0]["object_revision"] == g["object_revision"]


def test_invisible_item_is_404(keel):
    r = keel.post("/v1/ingest", keel.a, {"item": "board minutes", "item_encoding": "utf8", "collection": "col_board",
                                         "sensitivity": "confidential"})
    oid = r.json()["refs"][0].rsplit("/", 1)[1]
    assert keel.get(f"/v1/items/{oid}", keel.a).status_code == 200
    hidden = keel.get(f"/v1/items/{oid}", keel.agent)
    unknown = keel.get("/v1/items/or_00000000000000000000", keel.agent)
    assert hidden.status_code == unknown.status_code == 404
    strip = lambda r: {k: v for k, v in r.json().items() if k != "request_id"}
    assert strip(hidden) == strip(unknown)
    assert oid not in str(keel.get("/v1/items", keel.agent).json())
    assert "board minutes" not in str(keel.post("/v1/retrieve", keel.agent, {"question": "board minutes",
                                                                             "purpose": "x"}).json())
    # full ref form also works
    assert keel.get(f"/v1/items/keel://originals/{oid}", keel.a).status_code == 200


def test_secret_material_is_quarantined(keel):
    r = keel.post("/v1/ingest", keel.agent, {"item": "api_key = sk-abcdefghijklmnopqrstuvwxyz123456",
                                             "item_encoding": "utf8", "collection": "col_product"})
    assert r.status_code == 422 and r.json()["reason_code"] == "credential_material_quarantined"
    assert "sk-abc" not in r.text


def test_status_and_system_change_via_propose_accept(keel):
    st = keel.get("/v1/status", keel.agent).json()
    assert st["functions"]["retrieval"]["authorized"] is True
    assert st["functions"]["exports"]["authorized"] is False and st["functions"]["channel_agent"]["implemented"] is False
    # an agent proposes a System-zone change; it has no effect until a human with the right accepts
    roles = {"roles": [{"id": "role_founders", "name": "Founders"}, {"id": "role_advisor", "name": "Advisor"}]}
    r = keel.post("/v1/propose", keel.agent, {"target_ref": "keel://system/roles", "content": roles,
                                              "rationale": "add advisor"})
    assert r.status_code == 200
    assert "role_advisor" not in keel.service.model().roles
    pr = keel.proposal(r.json()["refs"][0])
    assert keel.post("/v1/accept", keel.agent, {"target_ref": pr["ref"], "target_revision": pr["proposed_revision"],
                                                "outcome": "accepted"}).status_code == 422
    r = keel.post("/v1/accept", keel.a, {"target_ref": pr["ref"], "target_revision": pr["proposed_revision"],
                                         "outcome": "accepted"})
    assert r.status_code == 200 and "role_advisor" in keel.service.model().roles
    assert keel.events()[-1]["event_type"] == "decision_approved"


def test_material_agent_change_suspends_grants(keel):
    agent = dict(keel.service.model().agents["agt_research_a"], data_classes=["entity_foundation", "board_material"])
    r = keel.change_system("keel://system/agent/agt_research_a", agent)
    assert r.status_code == 200
    grants = keel.get("/v1/whoami", keel.agent).json()["grants"]
    assert all(g["state"] == "suspended" for g in grants)
    assert keel.post("/v1/retrieve", keel.agent, {"question": "x", "purpose": "y"}).json()["results"] == []


def test_self_approval_of_own_grant_refused(keel):
    grant = {"id": "gr_extra_a", "actor": "act_founder_a", "granted_by": "act_founder_a", "purpose": "x",
             "data_classes": ["product_knowledge"], "operations": ["read"], "max_sensitivity": "internal",
             "expires_at": "2027-01-01", "state": "active"}
    r = keel.change_system("keel://system/grant/gr_extra_a", grant, acceptor=keel.a)
    assert r.status_code == 422 and r.json()["reason_code"] == "self_approval_refused"
    r = keel.change_system("keel://system/grant/gr_extra_a", grant, acceptor=keel.b)
    assert r.status_code == 200
