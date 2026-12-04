# SPDX-License-Identifier: Apache-2.0
"""Keel part 2, Phase A: scoped delegations (design v3.1 §13, tests 1-101 and rollback rehearsals R1-R3)."""
from __future__ import annotations

import copy
import itertools
import json
import os
import shutil
import subprocess
import sys
import warnings
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from keel import automation, checks
from keel.api import create_app
from keel.bootstrap import bootstrap
from keel.config import Settings
from keel.service import Service
from keel.storage import UnsignedWarning
from keel.util import KeelError, sha256_hex

ROOT = Path(__file__).resolve().parents[2]
_keys = itertools.count()

FOUNDING = {
    "founding_decision": {"decided_at": "2026-12-01T10:00:00+00:00", "approved_by": ["act_founder_a", "act_founder_b"]},
    "entity": {"name": "Phase A Test Entity", "profile": "self_hosted"},
    "operational_owner": "act_founder_a",
    "governance_layer": ["act_founder_a", "act_founder_b"],
    "actors": [{"id": "act_founder_a", "name": "Founder A", "principal_type": "human", "roles": ["role_founders"]},
               {"id": "act_founder_b", "name": "Founder B", "principal_type": "human", "roles": ["role_founders"]}],
    "roles": [{"id": "role_founders", "name": "Founders"}],
    "decision_rights": [
        {"id": "dr_accept", "kind": "accept", "holders": ["role_founders"], "scope": {"collections": "*", "decision_types": "*"}},
        {"id": "dr_grants", "kind": "grant_issue", "holders": ["role_founders"]},
        {"id": "dr_system", "kind": "system", "holders": ["role_founders"]},
        {"id": "dr_export", "kind": "export", "holders": ["role_founders"], "scope": {"collections": "*"}},
        {"id": "dr_audit", "kind": "audit", "holders": ["role_founders"]},
        {"id": "dr_delegate_own_agent_a", "kind": "delegate_own_agent", "holders": ["act_founder_a"],
         "scope": {"collections": "*", "max_impact": "normal"}},
    ],
    "classification": {
        "sensitivity_levels": ["public", "internal", "confidential", "restricted"],
        "high_impact_from": "confidential",
        "data_classes": [
            {"id": "entity_foundation", "security_class": "foundation"},
            {"id": "product_knowledge", "security_class": "ordinary"},
            {"id": "board_material", "security_class": "board"},
            {"id": "design_system", "security_class": "ordinary"},
            {"id": "work_history", "security_class": "ordinary"},
        ],
        "client_event_types": ["meeting_held", "automation_summary_delivered"],
    },
    "collections": [
        {"id": "col_foundation", "data_class": "entity_foundation", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "internal"},
        {"id": "col_product", "data_class": "product_knowledge", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "internal"},
        {"id": "col_board", "data_class": "board_material", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "confidential"},
        {"id": "col_design", "data_class": "design_system", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "internal"},
        {"id": "col_history", "data_class": "work_history", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "confidential"},
        {"id": "col_ext", "data_class": "product_knowledge", "authoritative_source": "vendor_system",
         "editing_authority": ["role_founders"], "default_sensitivity": "internal"},
        {"id": "col_operations", "data_class": "work_history", "authoritative_source": "entity_keel",
         "editing_authority": ["role_founders"], "default_sensitivity": "internal"},
    ],
    "agents": [
        {"id": "agt_design", "owner": "act_founder_b", "purpose": "design work", "processors": [],
         "data_classes": ["design_system", "product_knowledge", "work_history"]},
        {"id": "agt_research_a", "owner": "act_founder_a", "purpose": "research", "processors": [],
         "data_classes": ["design_system", "product_knowledge"]},
        {"id": "agt_personal", "owner": "act_founder_a", "purpose": "personal", "processors": [],
         "data_classes": ["design_system"]},
        {"id": "agt_ops", "owner": "act_founder_b", "purpose": "operations", "processors": [],
         "data_classes": ["design_system", "work_history"]},
    ],
    "grants": [
        {"actor": "act_founder_a", "granted_by": "act_founder_a", "purpose": "founder_work",
         "data_classes": ["entity_foundation", "product_knowledge", "board_material", "design_system", "work_history"],
         "operations": ["read", "ingest", "propose", "record_event"], "max_sensitivity": "restricted",
         "expires_at": "2027-12-31"},
        {"actor": "act_founder_b", "granted_by": "act_founder_b", "purpose": "founder_work",
         "data_classes": ["entity_foundation", "product_knowledge", "board_material", "design_system", "work_history"],
         "operations": ["read", "ingest", "propose", "record_event"], "max_sensitivity": "restricted",
         "expires_at": "2027-12-31"},
        {"id": "gr_design", "actor": "agt_design", "granted_by": "act_founder_a", "purpose": "design",
         "data_classes": ["design_system", "product_knowledge", "work_history"],
         "operations": ["read", "ingest", "propose"], "max_sensitivity": "confidential", "expires_at": "2027-06-30"},
        {"actor": "agt_research_a", "granted_by": "act_founder_b", "purpose": "research",
         "data_classes": ["design_system", "product_knowledge"], "operations": ["read", "ingest", "propose"],
         "max_sensitivity": "internal", "expires_at": "2027-06-30"},
        {"actor": "agt_personal", "granted_by": "act_founder_b", "purpose": "personal",
         "data_classes": ["design_system"], "operations": ["read", "ingest", "propose"],
         "max_sensitivity": "internal", "expires_at": "2027-06-30"},
        {"actor": "agt_ops", "granted_by": "act_founder_a", "purpose": "operations",
         "data_classes": ["design_system", "work_history"], "operations": ["read", "record_event"],
         "max_sensitivity": "internal", "expires_at": "2027-06-30"},
    ],
    "processors": [],
    "grounding": {"questions": []},
}
CATEGORIES = {"agt_design": {"category": "organization_agent"},
              "agt_research_a": {"category": "founder_agent"},
              "agt_personal": {"category": "personal_agent"},
              "agt_ops": {"category": "organization_agent", "automation_summary_recipient": True}}
KNOWLEDGE_KINDS = ["original", "knowledge_new", "knowledge_revision", "item_acceptance"]


class PK:
    """A bootstrapped Phase A Keel: founders a/b, agent runtimes design/research/personal/ops."""

    def __init__(self, root: Path, tokens: dict, delegated_execution: bool = True):
        warnings.simplefilter("ignore", UnsignedWarning)
        self.root = root
        self.settings = Settings(root=root, development=True, delegated_execution=delegated_execution)
        self.app = create_app(self.settings)
        self.service: Service = self.app.state.service
        self.client = TestClient(self.app)
        self.tokens = tokens
        for k, v in tokens.items():
            setattr(self, k, v)

    def restart(self, **overrides) -> "PK":
        settings = replace(self.settings, **overrides)
        k = PK.__new__(PK)
        k.__dict__.update(self.__dict__)
        k.settings = settings
        k.app = create_app(settings)
        k.service = k.app.state.service
        k.client = TestClient(k.app)
        return k

    @staticmethod
    def h(token, key=None):
        return {"Authorization": f"Bearer {token}", "Idempotency-Key": key or f"pa-{next(_keys)}"}

    def post(self, path, token, body, key=None):
        return self.client.post(path, json=body, headers=self.h(token, key))

    def put(self, path, token, body, key=None):
        return self.client.put(path, json=body, headers=self.h(token, key))

    def get(self, path, token, **params):
        return self.client.get(path, params=params, headers=self.h(token))

    def delete(self, path, token, key=None):
        return self.client.delete(path, headers=self.h(token, key))

    def events(self, etype=None):
        evs = list(self.service.store.events.records())
        return [e for e in evs if etype is None or e["event_type"] == etype]

    def audit(self):
        return list(self.service.store.audit.records())

    def proposal(self, pr_ref, token=None):
        for p in self.get("/v1/proposals", token or self.a).json()["proposals"]:
            if p["ref"] == pr_ref:
                return p
        raise AssertionError(pr_ref)

    def item(self, ref, token=None):
        r = self.get(f"/v1/items/{ref}", token or self.a)
        assert r.status_code == 200, r.text
        return r.json()

    def change_system(self, target, content, proposer=None, acceptor=None):
        r = self.post("/v1/propose", proposer or self.a, {"target_ref": target, "content": content, "rationale": "t"})
        assert r.status_code == 200, r.text
        pr = r.json()["refs"][0]
        rev = self.proposal(pr, proposer or self.a)["proposed_revision"]
        return self.post("/v1/accept", acceptor or self.b,
                         {"target_ref": pr, "target_revision": rev, "outcome": "accepted"})

    def system_doc(self, path):
        return yaml.safe_load(self.service.model().files[path])

    # ---- delegations
    @staticmethod
    def defn(**kw):
        scope = {"collections": ["col_design"], "item_kinds": list(KNOWLEDGE_KINDS), "max_sensitivity": "internal",
                 "submitters": None}
        scope.update(kw.pop("scope", {}))
        d = {"purpose": "accept design working files", "scope_ref": "website-visual-update", "action": "accept",
             "outcomes": ["accepted", "deferred"], "delegate": "agt_design", "scope": scope}
        d.update(kw)
        return d

    def preview(self, token, definition):
        return self.post("/v1/delegations/preview", token, {"definition": definition})

    def create(self, token=None, definition=None, expect=200):
        token = token or self.a
        pv = self.preview(token, definition or self.defn())
        assert pv.status_code == 200, pv.text
        cand = pv.json()
        r = self.post("/v1/delegations", token, {"definition": cand["candidate"]["definition"],
                                                 "candidate_sha256": cand["candidate_sha256"]})
        assert r.status_code == expect, r.text
        return r.json()["delegation"]["id"] if expect == 200 else None, r.json()

    def record(self, did):
        return self.service.model().delegations[did]

    def confirm(self, token, did, rsha=None, generation=None):
        rec = self.record(did)
        return self.post(f"/v1/delegations/{did}/confirm", token,
                         {"expected_record_sha256": rsha or rec["server"]["record_sha256"],
                          "generation": generation or rec["server"]["generation"]})

    def renew(self, token, did, expires_at=None):
        body = {"expires_at": expires_at} if expires_at else {}
        pv = self.post(f"/v1/delegations/{did}/renew/preview", token, body)
        assert pv.status_code == 200, pv.text
        cand = pv.json()
        return self.post(f"/v1/delegations/{did}/renew", token,
                         {"expires_at": cand["candidate"]["definition"]["expires_at"],
                          "candidate_sha256": cand["candidate_sha256"]})

    # ---- contributions
    def propose_new(self, token, content, collection="col_design", **extra):
        r = self.post("/v1/knowledge", token, {"collection": collection, "content": content, "title": "t", **extra})
        assert r.status_code == 200, r.text
        ko, pr = r.json()["refs"]
        return ko, pr

    def ingest(self, token, text, collection="col_design", **extra):
        r = self.post("/v1/ingest", token, {"collection": collection, "item": text, "item_encoding": "utf8", **extra})
        assert r.status_code == 200, r.text
        ref = r.json()["refs"][0]
        return ref, self.item(ref)["revision"]

    def rev_of(self, pr):
        return yaml.safe_load(self.service.model().files[f"proposals/{pr.rsplit('/', 1)[1]}.md"].split(b"\n---\n")[0][4:])["proposed_revision"]

    def accept(self, token, target, revision, outcome="accepted", did=None, **extra):
        body = {"target_ref": target, "target_revision": revision, "outcome": outcome, **extra}
        if did:
            body["delegation_id"] = did
        return self.post("/v1/accept", token, body)

    def delegated_knowledge(self, did, content="a design note", token=None):
        token = token or self.design
        ko, pr = self.propose_new(token, content)
        r = self.accept(token, pr, self.rev_of(pr), did=did)
        assert r.status_code == 200, r.text
        return ko, pr, r.json()

    def human_knowledge(self, content="a human note", collection="col_design"):
        ko, pr = self.propose_new(self.a, content, collection)
        r = self.accept(self.b, pr, self.rev_of(pr))
        assert r.status_code == 200, r.text
        return ko, pr

    def revise(self, token, ko, content, full=True, **meta):
        item = self.item(ko, self.a)
        body = {"base_revision": item["revision"], "content": content, **meta}
        if full:
            body["base_object_revision"] = item["object_revision"]
        r = self.put(f"/v1/knowledge/{ko.rsplit('/', 1)[1]}", token, body)
        return r


def _build(tmp: Path, fd: dict, two: bool = True) -> tuple[Path, dict]:
    warnings.simplefilter("ignore", UnsignedWarning)
    root = tmp / "keel"
    service = Service(Settings(root=root, development=True))
    result = bootstrap(service, yaml.safe_dump(fd, sort_keys=False).encode())
    tokens = {"a": result["tokens"]["act_founder_a"]["token"], "b": result["tokens"]["act_founder_b"]["token"]}
    k = PK(root, tokens)
    entity = k.service.model().keel["entity_id"]
    for agent, attrs in CATEGORIES.items():
        doc = dict(k.system_doc(f"system/agents/{agent}.yaml"), **attrs)
        if attrs["category"] != "personal_agent":
            doc["affiliation"] = entity
        # Making an agent eligible needs two distinct founders, with no single-member exemption (design §5.3,
        # audit fix F2), so the one-member template is founded with both members and then reduced to one.
        r = k.change_system(f"keel://system/agent/{agent}", doc, k.a, k.b)
        assert r.status_code == 200, r.text
    if not two:
        rights = k.system_doc("system/decision-rights.yaml")
        rights["governance_layer"] = ["act_founder_a"]
        r = k.change_system("keel://system/decision-rights", rights, k.b, k.a)
        assert r.status_code == 200, r.text
        assert k.service.model().governance_layer == ["act_founder_a"]
    for name, agent in (("design", "agt_design"), ("research", "agt_research_a"), ("personal", "agt_personal"),
                        ("ops", "agt_ops")):
        r = k.post("/v1/credentials", k.a if k.service.model().agents[agent]["owner"] != "act_founder_a" or not two
                   else k.b, {"principal": agent, "runtime": f"rt-{name}"})
        assert r.status_code == 200, r.text
        tokens[name] = r.json()["credential"]["token"]
    return root, tokens


@pytest.fixture(scope="session")
def _templates(tmp_path_factory):
    out = {}
    two = tmp_path_factory.mktemp("pa_two")
    out["two"] = _build(two, FOUNDING, True)
    one_fd = copy.deepcopy(FOUNDING)
    for g in one_fd["grants"]:
        g["granted_by"] = "act_founder_a"
    one = tmp_path_factory.mktemp("pa_one")
    out["one"] = _build(one, one_fd, False)
    return out


def _clone(template, tmp_path, name, **settings) -> PK:
    root, tokens = template
    dst = tmp_path / name
    shutil.copytree(root, dst, symlinks=True)
    return PK(dst, dict(tokens), **settings)


@pytest.fixture
def pk(_templates, tmp_path, monkeypatch) -> PK:
    monkeypatch.setenv("KEEL_DEVELOPMENT", "1")
    return _clone(_templates["two"], tmp_path, "two")


@pytest.fixture
def pk1(_templates, tmp_path, monkeypatch) -> PK:
    monkeypatch.setenv("KEEL_DEVELOPMENT", "1")
    return _clone(_templates["one"], tmp_path, "one")


def _err(r):
    body = r.json()
    return r.status_code, body.get("error"), body.get("reason_code")


# ============================================================================ records, server control, reserved keys
def test_delegation_create_requires_preview_candidate_sha256(pk):
    cand = pk.preview(pk.a, pk.defn()).json()
    head, n_events = pk.service.store.trusted_head(), len(pk.events())
    r = pk.post("/v1/delegations", pk.a, {"definition": cand["candidate"]["definition"], "candidate_sha256": "0" * 64})
    assert _err(r) == (409, "conflict", "candidate_changed")
    assert pk.service.store.trusted_head() == head and len(pk.events()) == n_events
    assert not pk.service.model().delegations
    r = pk.post("/v1/delegations", pk.a, {"definition": cand["candidate"]["definition"]})
    assert r.status_code == 400
    changed = dict(cand["candidate"]["definition"], purpose="something else")
    r = pk.post("/v1/delegations", pk.a, {"definition": changed, "candidate_sha256": cand["candidate_sha256"]})
    assert _err(r) == (409, "conflict", "candidate_changed")


def test_delegation_body_reserved_keys_refused_at_any_depth(pk):
    d = pk.defn()
    cases = [({"definition": d, "server": {}}, "server"),
             ({"definition": dict(d, impact="normal")}, "impact"),
             ({"definition": dict(d, scope=dict(d["scope"], eligible_confirmers=["act_founder_a"]))},
              "eligible_confirmers"),
             ({"definition": dict(d, outcomes=["accepted", {"state": "active"}])}, "state"),
             ({"definition": d, "confidence": {"match": "fuzzy"}}, "confidence"),
             ({"definition": dict(d, trust={"origin": "internal"})}, "trust")]
    for body, key in cases:
        for path in ("/v1/delegations/preview", "/v1/delegations"):
            r = pk.post(path, pk.a, dict(body, candidate_sha256="0" * 64) if path == "/v1/delegations" else body)
            assert _err(r) == (422, "server_controlled_field", f"{key}_is_server_controlled"), (path, key, r.text)


def test_reserved_label_keys_refused_top_level_metadata_frontmatter_body_even_if_equal(pk):
    ko, _ = pk.human_knowledge("trusted note")
    item = pk.item(ko)
    for body in ({"collection": "col_design", "content": "x", "metadata": {"trust": {"origin": "internal"}}},
                 {"collection": "col_design", "content": "---\nacceptance: {route: human}\n---\nx"},
                 {"collection": "col_design", "content": "x", "self_accepted": True}):
        assert _err(pk.post("/v1/knowledge", pk.design, body))[1] == "server_controlled_field", body
    kid = ko.rsplit("/", 1)[1]
    equal = {"base_revision": item["revision"], "content": "y",
             "metadata": {"accepted_by": item["metadata"]["accepted_by"]}}
    assert _err(pk.put(f"/v1/knowledge/{kid}", pk.a, equal)) == (422, "server_controlled_field",
                                                                 "accepted_by_is_server_controlled")
    fm = {"base_revision": item["revision"],
          "content": "---\ntrust: " + json.dumps(item["metadata"]["trust"]) + "\n---\ny"}
    assert _err(pk.put(f"/v1/knowledge/{kid}", pk.a, fm))[2] == "trust_is_server_controlled"
    r = pk.post("/v1/propose", pk.a, {"target_ref": ko, "rationale": "x", "impact": "normal"})
    assert _err(r) == (422, "server_controlled_field", "impact_is_server_controlled")
    # `origin` in client metadata stays data (DESIGN-NOTES 32a)
    assert pk.post("/v1/knowledge", pk.design, {"collection": "col_design", "content": "x",
                                                "metadata": {"origin": "internal"}}).status_code == 200


def test_knowledge_update_strips_prior_acceptance_and_trust(pk):
    ko, _ = pk.human_knowledge("first version")
    r = pk.revise(pk.a, ko, "second version")
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][1]
    meta = yaml.safe_load(pk.service.model().files[f"proposals/{pr.rsplit('/', 1)[1]}.md"].split(b"\n---\n")[0][4:])
    for key in ("acceptance", "trust", "reversal", "automation", "accepted_by", "accepted_event", "accepted_from"):
        assert key not in meta["object_metadata"], key
    assert meta["base_object_revision"] == pk.item(ko)["object_revision"]


def test_delegation_via_propose_refused(pk):
    r = pk.post("/v1/propose", pk.a, {"target_ref": "keel://system/delegation/dl_00000000000000000000",
                                      "content": {"id": "dl_00000000000000000000"}, "rationale": "x"})
    assert _err(r) == (400, "invalid_request", "delegation_requires_endpoint")


def test_hand_edited_record_confers_nothing_and_raises_incident(pk):
    did, _ = pk.create()
    st = pk.service.store
    rec = copy.deepcopy(pk.record(did))
    rec["definition"]["scope"]["collections"] = ["*"]
    forged = "dl_" + "1" * 20
    rec["id"] = forged
    blob = st.git("hash-object", "-w", "--stdin", input=yaml.safe_dump(rec).encode()).strip()
    env = {"GIT_INDEX_FILE": str(pk.root / "forge-index")}
    st.git("read-tree", st.trusted_head(), env=env)
    st.git("update-index", "--add", "--cacheinfo", f"100644,{blob},system/delegations/{forged}.yaml", env=env)
    tree = st.git("write-tree", env=env).strip()
    sha = st.git("commit-tree", tree, "-p", st.trusted_head(), "-m", "forged", env=env).strip()
    st.git("update-ref", "refs/heads/main", sha)
    m = pk.service.model()
    assert forged not in m.delegations and did in m.delegations
    assert any(e.get("incident_type") == "foreign_commit" for e in pk.events("incident_recorded"))
    _, pr = pk.propose_new(pk.design, "forged scope")
    assert pk.accept(pk.design, pr, pk.rev_of(pr), did=forged).status_code == 404


def test_confirmations_counted_from_events_unique_actor_and_generation(pk):
    did, _ = pk.create()
    m = pk.service.model()
    assert pk.service.counted_confirmations(m, pk.record(did)) == ["act_founder_a"]
    # A cached confirmation without an authenticated event counts for nothing, and the integrity check sees it.
    rec = copy.deepcopy(pk.record(did))
    rec["server"]["confirmations"].append(dict(rec["server"]["confirmations"][0], actor_id="act_founder_b",
                                               event_id="ev_forged"))
    from keel.delegations import dump_record
    with pk.service.store.write_lock():
        pk.service.store.commit({f"system/delegations/{did}.yaml": dump_record(rec)}, "cache only")
    m = pk.service.model()
    assert pk.service.counted_confirmations(m, pk.record(did)) == ["act_founder_a"]
    assert any("cached confirmations" in x for x in checks.check_storage(pk.service, record=False)["problems"]["standing_authority"])
    # Duplicate events by one actor count once; a new generation voids old confirmations.
    idx = pk.service.idx()
    confs = idx.authority[did]["confirmations"]
    idx.authority[did]["confirmations"] = confs + [dict(confs[0], event_id="ev_dup")]
    assert pk.service.counted_confirmations(m, pk.record(did)) == ["act_founder_a"]
    pk.service.reset_derived_caches()


def test_confidence_block_fixed_and_visible(pk):
    pv = pk.preview(pk.a, pk.defn()).json()
    assert pv["candidate"]["confidence"] == {"match": "exact", "fallback": "proposal"}
    did, out = pk.create()
    assert out["delegation"]["confidence"] == {"match": "exact", "fallback": "proposal"}
    assert pk.get(f"/v1/delegations/{did}", pk.b).json()["confidence"] == {"match": "exact", "fallback": "proposal"}
    r = pk.preview(pk.a, dict(pk.defn(), confidence={"match": "fuzzy"}))
    assert _err(r) == (422, "server_controlled_field", "confidence_is_server_controlled")


# ============================================================================ rights (D1, D2)
def _rights(pk, mutate):
    m = pk.service.model()
    rights = copy.deepcopy(m.decision_rights)
    mutate(rights)
    return {"governance_layer": list(m.governance_layer), "decision_rights": rights}


def test_create_requires_governance_member_grant_issue_and_accept_per_collection(pk, pk1):
    assert _err(pk1.preview(pk1.b, pk1.defn())) == (403, "governance_member_required", "governance_member_required")
    def no_grants_for_a(rs):
        for r in rs:
            if r["id"] == "dr_grants":
                r["holders"] = ["act_founder_b"]
    assert pk.change_system("keel://system/decision-rights", _rights(pk, no_grants_for_a)).status_code == 200
    assert _err(pk.preview(pk.a, pk.defn()))[2] == "grant_issue_right_required"
    def accept_product_only(rs):
        for r in rs:
            if r["id"] == "dr_grants":
                r["holders"] = ["role_founders"]
            if r["id"] == "dr_accept":
                r["scope"] = {"collections": ["col_product"], "decision_types": "*"}
    assert pk.change_system("keel://system/decision-rights", _rights(pk, accept_product_only),
                            acceptor=pk.b).status_code == 200
    assert _err(pk.preview(pk.a, pk.defn()))[2] == "accept_right_required"
    assert pk.preview(pk.a, pk.defn(scope={"collections": ["col_product"]})).status_code == 200


def test_create_requires_read_coverage_and_editing_for_knowledge_kinds(pk):
    cols = pk.system_doc("system/collections.yaml")
    for c in cols["collections"]:
        if c["id"] == "col_design":
            c["editing_authority"] = ["act_founder_b"]
    assert pk.change_system("keel://system/collections", cols).status_code == 200
    assert _err(pk.preview(pk.a, pk.defn()))[2] == "editing_authority_required"
    assert pk.preview(pk.a, pk.defn(scope={"item_kinds": ["original"]})).status_code == 200
    gid = next(g.id for g in pk.service.model().grants_for("act_founder_a"))
    assert pk.delete(f"/v1/grants/{gid}", pk.b).status_code == 200
    assert _err(pk.preview(pk.a, pk.defn(scope={"item_kinds": ["original"]}))) == (403, "outside_grant", "no_read_grant")


def test_own_agent_normal_requires_delegate_own_agent_right_and_shows_notice(pk):
    r = pk.preview(pk.b, pk.defn())          # agt_design is owned by act_founder_b, who holds no own-agent right
    assert _err(r) == (403, "decision_right_missing", "delegate_own_agent_right_required")
    did, out = pk.create(pk.a, pk.defn(delegate="agt_research_a"))
    v = out["delegation"]
    assert v["server"]["impact"] == "normal" and v["server"]["own_agent_of"] == "act_founder_a"
    assert out["second_review"] == "recommended" and out["notice"] == "two_person_review_recommended"
    assert "dr_delegate_own_agent_a" in v["server"]["operationalizes"]


def test_delegate_own_agent_right_not_self_grantable_in_multi_member(pk):
    def add_b(rs):
        rs.append({"id": "dr_delegate_own_agent_b", "kind": "delegate_own_agent", "holders": ["act_founder_b"],
                   "scope": {"collections": "*", "max_impact": "normal"}})
    r = pk.change_system("keel://system/decision-rights", _rights(pk, add_b), proposer=pk.a, acceptor=pk.b)
    assert _err(r) == (422, "refused_by_policy", "self_approval_refused")
    r = pk.change_system("keel://system/decision-rights", _rights(pk, add_b), proposer=pk.b, acceptor=pk.a)
    assert r.status_code == 200, r.text
    assert pk.preview(pk.b, pk.defn()).status_code == 200


def test_personal_uncategorized_foreign_affiliation_ownerless_agents_ineligible(pk):
    assert _err(pk.preview(pk.a, pk.defn(delegate="agt_personal")))[2] == "delegate_not_eligible"
    doc = pk.system_doc("system/agents/agt_research_a.yaml")
    for change in ({"category": None}, {"category": "partner_agent"}, {"affiliation": "ent_someone_else"}):
        new = {k: v for k, v in dict(doc, **change).items() if v is not None}
        assert pk.change_system("keel://system/agent/agt_research_a", new).status_code == 200
        assert _err(pk.preview(pk.a, pk.defn(delegate="agt_research_a")))[2] == "delegate_not_eligible", change
    ownerless = {k: v for k, v in doc.items() if k != "owner"}
    r = pk.change_system("keel://system/agent/agt_research_a", ownerless)
    assert _err(r) == (422, "refused_by_policy", "agent_owner_required")
    assert pk.change_system("keel://system/agent/agt_research_a", doc).status_code == 200
    assert pk.preview(pk.a, pk.defn(delegate="agt_research_a")).status_code == 200


def test_agent_runtime_cannot_preview_create_confirm_renew_end_reverse(pk):
    did, _ = pk.create()
    rec = pk.record(did)
    calls = [pk.preview(pk.design, pk.defn()),
             pk.post("/v1/delegations", pk.design, {"definition": rec["definition"], "candidate_sha256": "0" * 64}),
             pk.post(f"/v1/delegations/{did}/confirm", pk.design,
                     {"expected_record_sha256": rec["server"]["record_sha256"], "generation": 1}),
             pk.post(f"/v1/delegations/{did}/renew/preview", pk.design, {}),
             pk.post(f"/v1/delegations/{did}/renew", pk.design, {"expires_at": rec["definition"]["expires_at"],
                                                                 "candidate_sha256": "0" * 64}),
             pk.delete(f"/v1/delegations/{did}", pk.design),
             pk.post("/v1/reversals", pk.design, {"target_ref": "keel://originals/or_x", "acceptance_event_id": "ev_x",
                                                  "target_object_revision": "x", "outcome": "rejected",
                                                  "reason": "x"})]
    for r in calls:
        assert _err(r)[:2] == (422, "governance_requires_human"), r.text


# ============================================================================ impact (D4, N1, N2)
def _model_with(pk, path, doc):
    from keel.model import SystemModel
    return SystemModel(dict(pk.service.model().files, **{path: yaml.safe_dump(doc).encode()}))


def test_impact_by_security_class_not_collection_id(pk):
    from keel.policy import impact_of
    assert pk.preview(pk.a, pk.defn()).json()["impact"] == "normal"
    pv = pk.preview(pk.a, pk.defn(scope={"collections": ["col_foundation"], "item_kinds": ["original"]})).json()
    assert pv["impact"] == "high" and "foundation:col_foundation" in pv["impact_reasons"]
    cols = pk.system_doc("system/collections.yaml")
    cols["collections"].append({"id": "col_misc", "data_class": "board_material", "authoritative_source": "entity_keel",
                                "editing_authority": ["role_founders"], "default_sensitivity": "internal"})
    m = _model_with(pk, "system/collections.yaml", cols)
    assert impact_of(m, ["col_misc"], "internal") == ("high", ["board:col_misc"])


def test_collection_override_cannot_remove_data_class_restriction(pk):
    from keel.policy import impact_of
    cols = pk.system_doc("system/collections.yaml")
    for c in cols["collections"]:
        if c["id"] == "col_foundation":
            c["security_class"] = "ordinary"
        if c["id"] == "col_design":
            c["security_class"] = "board"
    m = _model_with(pk, "system/collections.yaml", cols)
    assert impact_of(m, ["col_foundation"], "internal")[0] == "high"
    assert impact_of(m, ["col_design"], "internal") == ("high", ["board:col_design"])


def test_unknown_or_missing_security_class_is_high(pk):
    from keel.model import validate_definition
    from keel.policy import impact_of
    cls = pk.system_doc("system/classification.yaml")
    for d in cls["data_classes"]:
        if d["id"] == "design_system":
            d.pop("security_class")
    m = _model_with(pk, "system/classification.yaml", cls)
    assert impact_of(m, ["col_design"], "internal") == ("high", ["unclassified:col_design"])
    bad = copy.deepcopy(cls)
    bad["data_classes"][0]["security_class"] = "secret"
    with pytest.raises(KeelError) as exc:
        validate_definition(bad)
    assert exc.value.reason_code == "invalid_security_class"
    r = pk.change_system("keel://system/classification", bad)
    assert r.status_code == 422
    m.data_class_records["design_system"] = {"id": "design_system", "security_class": "legacy_value"}
    assert impact_of(m, ["col_design"], "internal") == ("high", ["unknown_security_class:col_design"])


def test_sensitivity_rank_threshold_custom_ladder_and_missing_threshold(pk):
    from keel.policy import impact_of
    cls = pk.system_doc("system/classification.yaml")
    cls.pop("high_impact_from")
    m = _model_with(pk, "system/classification.yaml", cls)
    assert impact_of(m, ["col_design"], "confidential") == ("high", ["sensitivity_rank"])   # default threshold
    assert impact_of(m, ["col_design"], "internal")[0] == "normal"
    ladder = dict(cls, sensitivity_levels=["open", "team", "internal", "secret"], high_impact_from="secret")
    m = _model_with(pk, "system/classification.yaml", ladder)
    assert impact_of(m, ["col_design"], "internal")[0] == "normal"
    assert impact_of(m, ["col_design"], "secret")[0] == "high"
    assert impact_of(m, ["col_design"], "unknown_level")[0] == "high"                    # unknown ranks highest
    m = _model_with(pk, "system/classification.yaml", dict(cls, high_impact_from="no_such_level"))
    assert impact_of(m, ["col_design"], "public")[0] == "high"                           # unknown threshold


def test_collection_default_confidential_makes_scope_high(pk):
    pv = pk.preview(pk.a, pk.defn(scope={"collections": ["col_history"], "item_kinds": ["original"]})).json()
    assert pv["impact"] == "high" and "collection_default_sensitivity:col_history" in pv["impact_reasons"]


def test_collection_removal_making_scope_all_collections_suspends(pk):
    did, _ = pk.create(definition=pk.defn(scope={"collections": ["col_design", "col_product"]}))
    cols = pk.system_doc("system/collections.yaml")
    cols["collections"] = [c for c in cols["collections"] if c["id"] in ("col_design", "col_product")]
    r = pk.change_system("keel://system/collections", cols, proposer=pk.a, acceptor=pk.b)
    assert r.status_code == 200, r.text
    rec = pk.record(did)
    assert rec["server"]["state"] == "suspended" and rec["server"]["state_reason"] == "dependency_changed"
    from keel.policy import impact_of
    assert "all_collections" in impact_of(pk.service.model(), rec["definition"]["scope"]["collections"], "internal")[1]
    assert pk.events("delegation_state_changed")[-1]["state"] == "suspended"


def _lower_board(pk):
    """Reclassify the foundation data class as ordinary: (col_foundation, internal) goes from high to normal."""
    cls = pk.system_doc("system/classification.yaml")
    for d in cls["data_classes"]:
        if d["id"] == "entity_foundation":
            d["security_class"] = "ordinary"
    return cls


def test_impact_downgrade_requires_distinct_proposer_and_accepter(pk):
    r = pk.change_system("keel://system/classification", _lower_board(pk), proposer=pk.a, acceptor=pk.a)
    assert _err(r) == (422, "refused_by_policy", "impact_downgrade_requires_two_founders")
    cls = pk.system_doc("system/classification.yaml")
    for d in cls["data_classes"]:
        if d["id"] == "product_knowledge":
            d["security_class"] = "board"       # raising impact is never restricted
    assert pk.change_system("keel://system/classification", cls, proposer=pk.a, acceptor=pk.a).status_code == 200
    assert pk.change_system("keel://system/classification", _lower_board(pk), proposer=pk.a,
                            acceptor=pk.b).status_code == 200


def test_impact_downgrade_impossible_in_single_member_layer(pk1):
    r = pk1.change_system("keel://system/classification", _lower_board(pk1), proposer=pk1.a, acceptor=pk1.a)
    assert _err(r) == (422, "refused_by_policy", "impact_downgrade_requires_two_founders")
    r = pk1.change_system("keel://system/classification", _lower_board(pk1), proposer=pk1.b, acceptor=pk1.a)
    assert _err(r) == (422, "refused_by_policy", "impact_downgrade_requires_two_founders")


def test_grant_revoke_and_reissue_does_not_revive_old_confirmations(pk):
    did, _ = pk.create()
    old = pk.record(did)["server"]["record_sha256"]
    gid = next(g.id for g in pk.service.model().grants_for("act_founder_a"))
    raw = pk.service.model().grants[gid].raw
    assert pk.delete(f"/v1/grants/{gid}", pk.b).status_code == 200
    assert pk.record(did)["server"]["state"] == "suspended"
    body = {"actor": "act_founder_a", "purpose": "founder_work", "data_classes": raw["data_classes"],
            "operations": raw["operations"], "max_sensitivity": "restricted", "expires_at": "2027-12-31T00:00:00Z"}
    assert pk.post("/v1/grants", pk.b, body).status_code == 200
    m = pk.service.model()
    assert pk.service.effective_state(m, pk.record(did)) == "suspended"
    _, pr = pk.propose_new(pk.design, "after reissue")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "record_suspended"
    assert pk.renew(pk.a, did).status_code == 200
    rec = pk.record(did)
    assert rec["server"]["generation"] == 2 and rec["server"]["record_sha256"] != old
    assert pk.service.counted_confirmations(pk.service.model(), rec, old) == []
    assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 200


def test_decision_right_or_role_change_suspends_dependent_delegations(pk):
    d1, _ = pk.create()
    d2, _ = pk.create(definition=pk.defn(scope={"collections": ["col_product"]}))
    def narrow(rs):
        for r in rs:
            if r["id"] == "dr_accept":
                r["scope"] = {"collections": ["col_design", "col_product", "col_board"], "decision_types": "*"}
    assert pk.change_system("keel://system/decision-rights", _rights(pk, narrow)).status_code == 200
    assert pk.record(d1)["server"]["state"] == "suspended" and pk.record(d2)["server"]["state"] == "suspended"
    d3, _ = pk.create()
    roles = pk.system_doc("system/roles.yaml")
    actor = pk.system_doc("system/actors/act_founder_a.yaml")
    roles["roles"].append({"id": "role_extra", "name": "Extra"})
    assert pk.change_system("keel://system/roles", roles).status_code == 200
    actor["roles"] = ["role_founders", "role_extra"]
    assert pk.change_system("keel://system/actor/act_founder_a", actor, proposer=pk.a, acceptor=pk.b).status_code == 200
    assert pk.record(d3)["server"]["state"] == "suspended"


# ============================================================================ confirmation and lifecycle (D3, D11, N6)
def _high(pk, creator=None, delegate="agt_design"):
    return pk.create(creator or pk.a, pk.defn(delegate=delegate, scope={"collections": ["col_history"],
                                                                         "max_sensitivity": "confidential"}))


def test_normal_delegation_active_one_founder_with_notice(pk):
    did, out = pk.create()
    assert out["state"] == "active" and out["notice"] == "two_person_review_recommended"
    v = pk.get(f"/v1/delegations/{did}", pk.a).json()
    assert v["effective_state"] == "active" and v["counted_confirmations"] == ["act_founder_a"]
    assert v["second_review"] == "recommended" and v["notice"] == "two_person_review_recommended"


def test_high_delegation_awaiting_second_then_active_distinct_founder(pk):
    did, out = _high(pk)
    assert out["state"] == "awaiting_second" and out["second_review"] == "required"
    ref, rev = pk.ingest(pk.design, "history file", "col_history", sensitivity="confidential")
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "record_awaiting_second"
    assert _err(pk.confirm(pk.a, did)) == (409, "conflict", "already_confirmed")
    r = pk.confirm(pk.b, did)
    assert r.status_code == 200, r.text
    assert pk.record(did)["server"]["state"] == "active" and pk.record(did)["server"]["second_review"] == "complete"
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    assert _err(pk.confirm(pk.b, did)) == (409, "conflict", "already_confirmed")      # no third confirmation


def test_single_member_high_stays_pending(pk1):
    did, out = _high(pk1)
    assert out["state"] == "awaiting_second" and out["second_review"] == "required"
    assert _err(pk1.confirm(pk1.b, did))[0] == 403
    assert pk1.service.effective_state(pk1.service.model(), pk1.record(did)) == "awaiting_second"
    assert pk1.get(f"/v1/delegations/{did}", pk1.a).json()["second_review"] == "required"
    result = automation.check_automation(pk1.service)
    report = json.loads(automation.summary_path(pk1.service, result["date"]).read_bytes())
    assert [x["ref"] for x in report["awaiting_second"]] == [f"keel://system/delegation/{did}"]


def test_own_agent_high_needs_non_owner_confirmer(pk, monkeypatch):
    did, out = _high(pk, pk.b)              # agt_design is act_founder_b's own agent
    assert out["state"] == "awaiting_second"
    assert _err(pk.confirm(pk.b, did)) == (409, "conflict", "already_confirmed")
    assert pk.confirm(pk.a, did).status_code == 200
    ref, rev = pk.ingest(pk.design, "own agent history", "col_history", sensitivity="confidential")
    # Defense in depth: with unique counted actors and one recorded owner this cannot arise through the contract;
    # simulate counted confirmations that reduce to the owner only.
    monkeypatch.setattr(type(pk.service), "counted_confirmations",
                        lambda self, m, rec, rsha=None: ["act_founder_b", "act_founder_b"])
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "no_independent_confirmer"


def test_confirm_requires_current_expected_record_sha256_and_generation(pk):
    did, _ = _high(pk)
    head = pk.service.store.trusted_head()
    assert _err(pk.confirm(pk.b, did, rsha="0" * 64)) == (409, "conflict", "record_changed")
    assert _err(pk.confirm(pk.b, did, generation=2)) == (409, "conflict", "record_changed")
    assert pk.service.store.trusted_head() == head
    assert pk.confirm(pk.b, did).status_code == 200


def _short_grant(pk, actor, issuer, seconds):
    m = pk.service.model()
    for g in m.grants_for(actor):
        assert pk.delete(f"/v1/grants/{g.id}", issuer).status_code == 200
    until = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"actor": actor, "purpose": "short", "operations": ["read", "ingest", "propose", "record_event"],
            "data_classes": ["design_system", "work_history", "product_knowledge"], "max_sensitivity": "restricted",
            "expires_at": until}
    r = pk.post("/v1/grants", issuer, body)
    assert r.status_code == 200, r.text
    return until


def test_second_confirmer_short_grant_enforced_dynamically_no_409_loop(pk):
    import time
    until = _short_grant(pk, "act_founder_b", pk.a, 8)
    did, _ = _high(pk)
    before = pk.record(did)["server"]["record_sha256"]
    r = pk.confirm(pk.b, did)
    assert r.status_code == 200, r.text
    assert pk.record(did)["server"]["record_sha256"] == before
    assert pk.record(did)["server"]["effective_expires_at"] > until
    assert pk.get(f"/v1/delegations/{did}", pk.a).json()["effective_until"] == until
    ref, rev = pk.ingest(pk.design, "dynamic cap", "col_history", sensitivity="confidential")
    time.sleep(max(0, (datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                       - datetime.now(timezone.utc)).total_seconds()) + 0.5)
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "authorizer_read_coverage_missing"


def test_default_expiry_30_max_90_past_refused_ge_expired(pk):
    from keel.policy import parse_utc
    now = datetime.now(timezone.utc)
    pv = pk.preview(pk.a, pk.defn()).json()
    exp = parse_utc(pv["candidate"]["definition"]["expires_at"])
    assert timedelta(days=29, hours=23) < exp - now <= timedelta(days=30, seconds=5)
    far = (now + timedelta(days=91)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _err(pk.preview(pk.a, pk.defn(expires_at=far))) == (422, "refused_by_policy", "delegation_expiry_exceeds_maximum")
    past = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _err(pk.preview(pk.a, pk.defn(expires_at=past)))[2] == "expiry_in_past"
    r = pk.post("/v1/delegations", pk.a, {"definition": pk.defn(), "candidate_sha256": "0" * 64})
    assert _err(r) == (400, "invalid_request", "expires_at_required")
    did, _ = pk.create()
    rec = pk.record(did)
    at = parse_utc(rec["server"]["effective_expires_at"])
    m = pk.service.model()
    assert pk.service.effective_state(m, rec, at) == "expired"
    assert pk.service.effective_state(m, rec, at - timedelta(seconds=1)) == "active"


def test_expiry_capped_by_creator_grant(pk):
    until = _short_grant(pk, "act_founder_a", pk.b, 10 * 86400)
    pv = pk.preview(pk.a, pk.defn()).json()
    assert pv["effective_expires_at"] == until
    assert pv["expiry_capped_by"][0]["actor"] == "act_founder_a"
    assert pv["expiry_capped_by"][0]["grant"] in pk.service.model().grants


def test_renew_normal_new_generation_old_confirmations_void(pk):
    did, _ = pk.create()
    old = pk.record(did)["server"]["record_sha256"]
    r = pk.renew(pk.a, did)
    assert r.status_code == 200, r.text
    rec = pk.record(did)
    s = rec["server"]
    assert s["generation"] == 2 and s["record_sha256"] != old and s["state"] == "active"
    assert s["lineage"]["previous_generations"][0]["record_sha256"] == old
    m = pk.service.model()
    assert pk.service.counted_confirmations(m, rec) == ["act_founder_a"]
    assert pk.service.counted_confirmations(m, rec, old) == []
    assert pk.events("delegation_renewed")[-1]["record_sha256"] == s["record_sha256"]
    pk.delegated_knowledge(did, "after renewal")


def test_renew_high_old_terms_only_while_effectively_active(pk):
    did, _ = _high(pk)
    assert pk.confirm(pk.b, did).status_code == 200
    old = pk.record(did)["server"]["record_sha256"]
    assert pk.renew(pk.a, did).status_code == 200
    rec = pk.record(did)
    assert rec["server"]["generation"] == 1 and rec["server"]["record_sha256"] == old
    pending = rec["server"]["pending_renewal"]
    assert pending["generation"] == 2
    ref, rev = pk.ingest(pk.design, "old terms still usable", "col_history", sensitivity="confidential")
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    r = pk.confirm(pk.b, did, rsha=pending["record_sha256"], generation=2)
    assert r.status_code == 200, r.text
    rec = pk.record(did)
    assert rec["server"]["generation"] == 2 and rec["server"]["pending_renewal"] is None
    assert rec["server"]["record_sha256"] == pending["record_sha256"]
    # An expired old record has no usable terms until the second founder confirms the pending renewal.
    from keel.delegations import dump_record
    expired = copy.deepcopy(rec)
    expired["server"]["state"] = "expired"
    with pk.service.store.write_lock():
        pk.service.store.commit({f"system/delegations/{did}.yaml": dump_record(expired)}, "expire for test")
        pk.service.emit("delegation_state_changed", None, None, delegation_id=did, state="expired")
    assert pk.renew(pk.a, did).status_code == 200
    ref2, rev2 = pk.ingest(pk.design, "no usable terms", "col_history", sensitivity="confidential")
    assert _err(pk.accept(pk.design, ref2, rev2, did=did))[2] == "record_expired"
    pending = pk.record(did)["server"]["pending_renewal"]
    assert pk.confirm(pk.b, did, rsha=pending["record_sha256"], generation=3).status_code == 200
    assert pk.accept(pk.design, ref2, rev2, did=did).status_code == 200


def test_pending_renewal_discarded_on_dependency_change(pk):
    did, _ = _high(pk)
    assert pk.confirm(pk.b, did).status_code == 200
    assert pk.renew(pk.a, did).status_code == 200
    assert pk.record(did)["server"]["pending_renewal"] is not None
    cls = pk.system_doc("system/classification.yaml")
    cls["client_event_types"] = cls["client_event_types"] + ["another_event"]
    cls["sensitivity_levels"] = cls["sensitivity_levels"] + ["top_secret"]
    assert pk.change_system("keel://system/classification", cls).status_code == 200
    s = pk.record(did)["server"]
    assert s["state"] == "suspended" and s["pending_renewal"] is None


def test_end_immediate_exempt_from_budgets_and_health(pk, monkeypatch):
    import keel.delegations as dl
    did, _ = pk.create()
    pk.service.set_health("standing_authority", False, "test")
    pk.service.set_health("retrieval", False, "test")
    monkeypatch.setattr(dl, "DELEGATED_ATTEMPTS_PER_AGENT_PER_HOUR", 0)
    r = pk.delete(f"/v1/delegations/{did}", pk.b)
    assert r.status_code == 200 and r.json()["state"] == "ended"
    assert pk.record(did)["server"]["state"] == "ended"
    assert _err(pk.delete(f"/v1/delegations/{did}", pk.a)) == (409, "conflict", "already_ended")
    assert _err(pk.renew_preview(did) if hasattr(pk, "renew_preview") else
                pk.post(f"/v1/delegations/{did}/renew/preview", pk.a, {}))[2] == "already_ended"


# ============================================================================ gate (B1, B2, N3)
def test_human_deferred_proposal_not_delegable(pk):
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "deferred by a human")
    assert pk.accept(pk.b, pr, pk.rev_of(pr), "deferred").status_code == 200
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did)) == (422, "refused_by_policy",
                                                                      "human_disposition_on_record")


def test_new_revision_after_human_acceptance_is_delegable(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("human accepted base")
    r = pk.revise(pk.design, ko, "delegate revision")
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][1]
    out = pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    assert out.status_code == 200, out.text
    assert pk.item(ko)["acceptance"]["route"] == "delegation"


def test_human_disposed_original_not_delegable(pk):
    did, _ = pk.create()
    for outcome in ("deferred", "accepted", "rejected"):
        ref, rev = pk.ingest(pk.design, f"original {outcome} by a human")
        assert pk.accept(pk.b, ref, rev, outcome).status_code == 200
        assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "human_disposition_on_record", outcome


def test_item_acceptance_on_knowledge_object_refused(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("an object")
    r = pk.post("/v1/propose", pk.design, {"target_ref": ko, "rationale": "please accept"})
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][0]
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "kind_not_delegable"
    ref, rev = pk.ingest(pk.design, "an original for item acceptance")
    r = pk.post("/v1/propose", pk.design, {"target_ref": ref, "rationale": "please accept"})
    pr2 = r.json()["refs"][0]
    assert pk.accept(pk.design, pr2, rev, did=did).status_code == 200


def test_system_change_decision_grant_never_delegable_any_wrapper(pk):
    did, _ = pk.create()
    proposals = [
        pk.post("/v1/propose", pk.design, {"target_ref": "keel://system/checks/grounding", "content": {"questions": []},
                                           "collection": "col_design", "rationale": "x"}),
        pk.post("/v1/propose", pk.design, {"decision": {"decision_type": "budget"}, "collection": "col_design",
                                           "rationale": "x"}),
        pk.post("/v1/propose", pk.design, {"target_ref": "keel://system/grant/gr_new", "collection": "col_design",
                                           "content": {"id": "gr_new", "actor": "agt_design"}, "rationale": "x"}),
    ]
    for r in proposals:
        assert r.status_code == 200, r.text
        pr = r.json()["refs"][0]
        rev = pk.rev_of(pr)
        assert _err(pk.accept(pk.design, pr, rev, did=did))[2] == "kind_not_delegable"


def test_handlers_use_authorization_executor_not_actor_id(pk):
    did, _ = pk.create()
    ko, pr, rec = pk.delegated_knowledge(did)
    meta = yaml.safe_load(pk.service.model().files[f"proposals/{pr.rsplit('/', 1)[1]}.md"].split(b"\n---\n")[0][4:])
    executor = {"agent_definition": "agt_design", "runtime": meta["author"][0]["runtime"],
                "principal_type": "agent_runtime"}
    assert meta["decided_by"] == executor
    ko_meta = pk.item(ko)["metadata"]
    assert ko_meta["accepted_by"] == executor
    ev = next(e for e in pk.events("item_accepted") if e["event_id"] == rec["event_id"])
    assert ev["actors"] == [dict(executor, role="executor")]
    assert "act_founder_a" not in json.dumps(ev["actors"]) and ev["acceptance"]["accepted_via"]["confirmations"] == ["act_founder_a"]
    # Human route: decided_by is the human principal object
    _, pr2 = pk.human_knowledge("human")
    meta2 = yaml.safe_load(pk.service.model().files[f"proposals/{pr2.rsplit('/', 1)[1]}.md"].split(b"\n---\n")[0][4:])
    assert meta2["decided_by"] == {"principal_type": "human", "actor_id": "act_founder_b"}


def test_delegate_reject_and_conflicted_refused(pk):
    assert _err(pk.preview(pk.a, pk.defn(outcomes=["accepted", "rejected"]))) == (422, "refused_by_policy",
                                                                                  "outcome_not_delegable")
    assert _err(pk.preview(pk.a, pk.defn(outcomes=["conflicted"])))[2] == "outcome_not_delegable"
    did, _ = pk.create(definition=pk.defn(outcomes=["accepted"]))
    _, pr = pk.propose_new(pk.design, "x")
    for outcome in ("rejected", "conflicted", "deferred"):
        assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), outcome, did=did))[2] == "outcome_not_delegable"


def test_delegate_needs_own_read_grant(pk):
    import time
    for g in pk.service.model().grants_for("agt_design"):
        assert pk.delete(f"/v1/grants/{g.id}", pk.a).status_code == 200
    until = (datetime.now(timezone.utc) + timedelta(seconds=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = pk.post("/v1/grants", pk.a, {"actor": "agt_design", "purpose": "short", "operations": ["read", "ingest", "propose"],
                                     "data_classes": ["design_system"], "max_sensitivity": "internal",
                                     "expires_at": until})
    assert r.status_code == 200, r.text
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "needs my own read grant")
    time.sleep(6.5)
    # Through the contract the item is simply not visible (404); the gate itself refuses on its own check.
    assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 404
    p = pk.service.authenticate(pk.design, "rq_t")
    m = pk.service.model()
    item = pk.service.resolve(m, pr)
    with pytest.raises(KeelError) as exc:
        pk.service.acceptance_gate(m, p, item, {"target_ref": pr, "target_revision": item["revision"],
                                                "outcome": "accepted", "delegation_id": did})
    assert exc.value.reason_code == "delegate_read_coverage_missing"


def test_authorizer_losing_grant_issue_accept_read_or_edit_stops_use(pk):
    from keel.model import SystemModel
    did, _ = pk.create()
    rec = pk.record(did)
    files = pk.service.model().files
    svc = pk.service

    def model_with(path, doc):
        return SystemModel(dict(files, **{path: yaml.safe_dump(doc).encode()}))
    dr = yaml.safe_load(files["system/decision-rights.yaml"])
    no_issue = copy.deepcopy(dr)
    next(r for r in no_issue["decision_rights"] if r["id"] == "dr_grants")["holders"] = ["act_founder_b"]
    no_accept = copy.deepcopy(dr)
    next(r for r in no_accept["decision_rights"] if r["id"] == "dr_accept")["scope"] = {"collections": ["col_product"]}
    cols = yaml.safe_load(files["system/collections.yaml"])
    for c in cols["collections"]:
        if c["id"] == "col_design":
            c["editing_authority"] = ["act_founder_b"]
    cases = [(model_with("system/decision-rights.yaml", no_issue), "authorizer_grant_issue_right_missing"),
             (model_with("system/decision-rights.yaml", no_accept), "authorizer_accept_right_missing"),
             (model_with("system/collections.yaml", cols), "authorizer_editing_authority_missing")]
    gid = next(g.id for g in svc.model().grants_for("act_founder_a"))
    revoked = yaml.safe_load(files[f"system/grants/{gid}.yaml"])
    revoked["state"] = "revoked"
    cases.append((model_with(f"system/grants/{gid}.yaml", revoked), "authorizer_read_coverage_missing"))
    for m, reason in cases:
        assert svc.authorizer_covers(m, rec, "act_founder_a", "col_design", "knowledge_new", "internal") == reason
    # Through the contract any such change suspends the record at once, so use stops.
    assert pk.delete(f"/v1/grants/{gid}", pk.b).status_code == 200
    _, pr = pk.propose_new(pk.design, "after loss")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "record_suspended"


def test_intake_package_and_external_authority_items_not_delegable(pk):
    did, _ = pk.create(definition=pk.defn(scope={"collections": ["col_design", "col_ext"], "item_kinds": ["original"]}))
    p = pk.service.authenticate(pk.design, "rq_t")
    with pk.service.store.write_lock():
        rec = pk.service.ingest(p, {"collection": "col_design", "item": "staged", "item_encoding": "utf8"}, "rq_t",
                                "staged-1", staged_from="pkg_test")
    ref = rec["refs"][0]
    assert _err(pk.accept(pk.design, ref, pk.item(ref)["revision"], did=did))[2] == "intake_package_excluded"
    ref2, rev2 = pk.ingest(pk.design, "external", "col_ext", source={"source_ref": "vendor://1", "source_version": "7"})
    assert _err(pk.accept(pk.design, ref2, rev2, did=did))[2] == "external_authority_human_only"


def test_submitter_matching_uses_authenticated_fields_only(pk):
    did, _ = pk.create(definition=pk.defn(scope={"submitters": ["agt_research_a"]}))
    _, pr = pk.propose_new(pk.design, "claims another author", metadata={"author": "agt_research_a"})
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "outside_scope_submitter"
    ref, rev = pk.ingest(pk.design, "claims a source", source={"source_type": "agt_research_a",
                                                               "source_ref": "agt_research_a"})
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "outside_scope_submitter"
    _, pr2 = pk.propose_new(pk.research, "really from research")
    out = pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did)
    assert out.status_code == 200, out.text
    assert out.json()["acceptance"]["review_relation"] == "distinct_recorded_owners"


def test_scope_ref_is_not_evaluated(pk):
    d1, _ = pk.create(definition=pk.defn(scope_ref="project-x"))
    d2, _ = pk.create(definition=pk.defn(scope_ref="anything at all, even keel://system/grant/gr_x"))
    for did in (d1, d2):
        _, pr = pk.propose_new(pk.design, f"scope ref {did}", metadata={"scope_ref": "unrelated"})
        assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 200
    a = pk.preview(pk.a, pk.defn(scope_ref="one")).json()
    b = pk.preview(pk.a, pk.defn(scope_ref="two")).json()
    assert a["impact"] == b["impact"] and a["eligible_confirmers"] == b["eligible_confirmers"]


# ============================================================================ sensitivity and revisions (D4, N7)
def test_lowering_refused_for_delegate_revision_new_and_original(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("internal base")
    r = pk.revise(pk.design, ko, "now public", metadata={"sensitivity": "public"})
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][1]
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "sensitivity_lowering_requires_human"
    _, pr2 = pk.propose_new(pk.design, "declared public", sensitivity="public")
    assert _err(pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did))[2] == "sensitivity_lowering_requires_human"
    ref, rev = pk.ingest(pk.design, "public original", sensitivity="public")
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "sensitivity_lowering_requires_human"


def test_human_accept_lowering_needs_explicit_ack_incl_knowledge_new(pk):
    _, pr = pk.propose_new(pk.a, "declared public", sensitivity="public")
    r = pk.accept(pk.b, pr, pk.rev_of(pr))
    assert _err(r) == (409, "conflict", "sensitivity_lowering_requires_explicit_approval")
    r = pk.accept(pk.b, pr, pk.rev_of(pr), sensitivity_change={"from": "internal", "to": "confidential"})
    assert _err(r)[2] == "sensitivity_lowering_requires_explicit_approval"
    r = pk.accept(pk.b, pr, pk.rev_of(pr), sensitivity_change={"from": "internal", "to": "public"})
    assert r.status_code == 200, r.text
    ev = next(e for e in pk.events("item_accepted") if e["event_id"] == r.json()["event_id"])
    assert ev["sensitivity_lowered"] == {"from": "internal", "to": "public"}
    ref, rev = pk.ingest(pk.a, "public original", sensitivity="public")
    assert _err(pk.accept(pk.b, ref, rev))[2] == "sensitivity_lowering_requires_explicit_approval"
    assert pk.accept(pk.b, ref, rev, sensitivity_change={"from": "internal", "to": "public"}).status_code == 200
    assert pk.accept(pk.b, *pk.ingest(pk.a, "rejecting needs no ack", sensitivity="public"), "rejected").status_code == 200


def test_metadata_only_change_conflicts_stale_full_base(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("body stays the same")
    r = pk.revise(pk.design, ko, "a delegate revision")
    pr = r.json()["refs"][1]
    r2 = pk.revise(pk.a, ko, "body stays the same", metadata={"title": "a new title"})
    pr2 = r2.json()["refs"][1]
    assert pk.accept(pk.b, pr2, pk.rev_of(pr2)).status_code == 200          # metadata-only change
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did)) == (409, "conflict", "stale_base_revision")
    r3 = pk.revise(pk.design, ko, "another delegate revision")
    pr3 = r3.json()["refs"][1]
    r4 = pk.revise(pk.a, ko, "body stays the same", metadata={"title": "third title"})
    assert pk.accept(pk.b, r4.json()["refs"][1], pk.rev_of(r4.json()["refs"][1])).status_code == 200
    assert _err(pk.accept(pk.b, pr3, pk.rev_of(pr3))) == (409, "conflict", "stale_base_revision")   # humans too


def test_body_only_base_not_delegable(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("base")
    r = pk.revise(pk.design, ko, "body only", full=False)
    pr = r.json()["refs"][1]
    meta = yaml.safe_load(pk.service.model().files[f"proposals/{pr.rsplit('/', 1)[1]}.md"].split(b"\n---\n")[0][4:])
    assert meta["base_object_revision"] is None and meta["base_binding"] == "body_only"
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "full_base_revision_required"
    assert pk.accept(pk.b, pr, pk.rev_of(pr)).status_code == 200


# ============================================================================ labels and trust (B3, N4, N11)
def test_labels_on_retrieve_list_get_receipts_context_receipts_events_index(pk):
    did, _ = pk.create()
    ko, pr, receipt = pk.delegated_knowledge(did, "zanzibar palette guidance for the website")
    assert receipt["acceptance"]["route"] == "delegation" and receipt["versions"][0]["ref"] == ko
    got = pk.item(ko, pk.design)
    assert got["acceptance"]["route"] == "delegation" and got["acceptance"]["self_accepted"] is True
    assert got["object_revision"] and got["trust"]["origin"] == "external_untrusted"
    listed = {i["ref"]: i for i in pk.get("/v1/items", pk.design).json()["items"]}
    assert listed[ko]["acceptance"]["route"] == "delegation" and listed[ko]["origin"] == "external_untrusted"
    res = pk.post("/v1/retrieve", pk.design, {"question": "zanzibar palette", "purpose": "test"}).json()
    hit = next(r for r in res["results"] if r["ref"] == ko)
    assert hit["acceptance"]["route"] == "delegation" and hit["origin"] == "external_untrusted"
    cr = next(a for a in pk.audit() if a["audit_id"] == res["context_receipt_id"])
    ret = next(x for x in cr["returned"] if x["ref"] == ko)
    assert ret["route"] == "delegation" and ret["self_accepted"] is True and ret["object_revision"] == got["object_revision"]
    assert "zanzibar" not in json.dumps(cr)
    ev = next(e for e in pk.events("item_accepted") if e["event_id"] == receipt["event_id"])
    assert ev["acceptance"]["route"] == "delegation" and ev["automation"]["record_ref"].endswith(did)
    index = json.loads((pk.root / "derived/acceptance-index.json").read_bytes())
    assert any(v["acceptance"]["event_id"] == receipt["event_id"] for v in index[ko]["versions"].values())
    # proposals read the fallback index
    _, pr2 = pk.propose_new(pk.design, "public", sensitivity="public")
    pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did)
    prop = next(p for p in pk.get("/v1/proposals", pk.a).json()["proposals"] if p["ref"] == pr2)
    assert prop["automation"]["reason"] == "sensitivity_lowering_requires_human"
    assert pk.item(pr2)["automation"]["reason"] == "sensitivity_lowering_requires_human"


def test_review_relation_human_submitter_owner_is_same_recorded_owner(pk):
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.b, "submitted by the delegate's owner")
    r = pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    assert r.json()["acceptance"]["review_relation"] == "same_recorded_owner"
    assert r.json()["acceptance"]["self_accepted"] is False
    _, pr2 = pk.propose_new(pk.research, "submitted by another owner's agent")
    assert pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did).json()["acceptance"]["review_relation"] == \
        "distinct_recorded_owners"
    _, pr3 = pk.propose_new(pk.design, "own submission")
    assert pk.accept(pk.design, pr3, pk.rev_of(pr3), did=did).json()["acceptance"]["review_relation"] == \
        "same_agent_definition"


def test_review_relation_confers_no_trust(pk):
    did, _ = pk.create()
    for token in (pk.b, pk.research, pk.design):
        ko, pr = pk.propose_new(token, f"relation {token[-6:]}")
        assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 200
        assert pk.item(ko)["origin"] == "external_untrusted"


def test_self_accepted_and_delegated_knowledge_external_untrusted(pk):
    did, _ = pk.create()
    ko, _, rec = pk.delegated_knowledge(did, "self accepted")
    item = pk.item(ko)
    assert rec["acceptance"]["self_accepted"] is True
    assert item["origin"] == "external_untrusted" and item["metadata"]["trust"]["origin"] == "external_untrusted"
    ko2, _ = pk.human_knowledge("human accepted")
    assert pk.item(ko2)["origin"] == "internal"


def _reverse(pk, ko, token=None, outcome="deferred", **extra):
    item = pk.item(ko)
    body = {"target_ref": ko, "acceptance_event_id": item["acceptance"]["event_id"],
            "target_object_revision": item["object_revision"] or item["sha256"], "outcome": outcome,
            "reason": "founder review", **extra}
    return pk.post("/v1/reversals", token or pk.b, body)


def test_reversal_deferral_never_promotes_trust(pk):
    did, _ = pk.create()
    ko, pr, _ = pk.delegated_knowledge(did, "poisoned content")
    r = _reverse(pk, ko, outcome="deferred")
    assert r.status_code == 200, r.text
    item = pk.item(ko)
    assert item["status"] == "deferred" and item["origin"] == "external_untrusted"
    assert item["reversal"]["removed_event_id"] and item["acceptance"]["route"] == "human"
    assert item["trust"]["origin"] == "external_untrusted"


def test_restored_human_accepted_revision_regains_internal(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("trusted v1")
    assert pk.item(ko)["origin"] == "internal"
    r = pk.revise(pk.design, ko, "delegate v2")
    pr = r.json()["refs"][1]
    assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 200
    assert pk.item(ko)["origin"] == "external_untrusted"
    r = _reverse(pk, ko, outcome="rejected")
    assert r.status_code == 200, r.text
    item = pk.item(ko)
    assert item["content"] == "trusted v1" and item["status"] == "accepted"
    assert item["origin"] == "internal" and item["acceptance"]["route"] == "human"
    assert item["reversal"]["outcome"] == "rejected"
    assert checks.check_storage(pk.service, record=False)["passed"]


def test_legacy_human_accepted_objects_unchanged(pk):
    from keel.util import join_frontmatter, git_blob_sha
    st = pk.service.store
    body = "legacy body\n"
    meta = {"id": "ko_legacy0000000000001", "collection": "col_design", "sensitivity": "internal", "title": "legacy",
            "status": "accepted", "revision": git_blob_sha(body.encode()), "accepted_event": "ev_legacy",
            "accepted_by": "act_founder_b", "accepted_from": None}
    with st.write_lock():
        st.commit({"knowledge/ko_legacy0000000000001.md": join_frontmatter(meta, body).encode()}, "legacy object")
        # a pre-Phase A acceptance event: no acceptance block, human approver
        ev = {"target_ref": "keel://knowledge/ko_legacy0000000000001", "target_revision": meta["revision"]}
        pk.service.emit("item_accepted", pk.service.authenticate(pk.b, "rq"), None, role="approver", **ev)
    item = pk.item("keel://knowledge/ko_legacy0000000000001")
    assert item["origin"] == "internal" and item["acceptance"]["route"] == "human"
    assert item["provenance"]["accepted_by"] == {"principal_type": "human", "actor_id": "act_founder_b"}
    assert checks.check_storage(pk.service, record=False)["problems"]["acceptance_labels"] == []


# ============================================================================ reversal (D7, N5, N12)
def test_reversal_founder_only_automation_only_exact_acceptance_event(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did)
    assert _err(_reverse(pk, ko, pk.design))[:2] == (422, "governance_requires_human")
    item = pk.item(ko)
    r = pk.post("/v1/reversals", pk.b, {"target_ref": ko, "acceptance_event_id": "ev_other",
                                        "target_object_revision": item["object_revision"], "outcome": "rejected",
                                        "reason": "x"})
    assert _err(r) == (409, "conflict", "acceptance_changed")
    ko2, _ = pk.human_knowledge("human")
    assert _err(_reverse(pk, ko2)) == (422, "refused_by_policy", "not_an_automation_acceptance")
    assert _reverse(pk, ko).status_code == 200


def test_reversal_refuses_later_revision(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "v1 by delegate")
    stale = pk.item(ko)
    r = pk.revise(pk.a, ko, "v2 by a human")
    assert pk.accept(pk.b, r.json()["refs"][1], pk.rev_of(r.json()["refs"][1])).status_code == 200
    body = {"target_ref": ko, "acceptance_event_id": stale["acceptance"]["event_id"],
            "target_object_revision": stale["object_revision"], "outcome": "rejected", "reason": "x"}
    assert _err(pk.post("/v1/reversals", pk.b, body)) == (409, "conflict", "acceptance_changed")
    ko2, _, _ = pk.delegated_knowledge(did, "another")
    item = pk.item(ko2)
    body = {"target_ref": ko2, "acceptance_event_id": item["acceptance"]["event_id"],
            "target_object_revision": "0" * 64, "outcome": "rejected", "reason": "x"}
    assert _err(pk.post("/v1/reversals", pk.b, body)) == (409, "conflict", "later_revision_exists")


def test_reversal_checks_read_coverage_of_current_and_restored(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did)
    for g in pk.service.model().grants_for("act_founder_b"):
        assert pk.delete(f"/v1/grants/{g.id}", pk.a).status_code == 200
    r = pk.post("/v1/grants", pk.a, {"actor": "act_founder_b", "purpose": "narrow", "operations": ["read"],
                                     "data_classes": ["design_system"], "max_sensitivity": "public",
                                     "expires_at": "2027-06-01T00:00:00Z"})
    assert r.status_code == 200
    item = pk.item(ko, pk.a)
    body = {"target_ref": ko, "acceptance_event_id": item["acceptance"]["event_id"],
            "target_object_revision": item["object_revision"], "outcome": "rejected", "reason": "x"}
    assert _err(pk.post("/v1/reversals", pk.b, body)) == (403, "outside_grant", "no_read_grant")
    assert pk.post("/v1/reversals", pk.a, body).status_code == 200


def _high_design(pk):
    did, _ = pk.create(pk.a, pk.defn(scope={"collections": ["col_design"], "max_sensitivity": "confidential"}))
    assert pk.confirm(pk.b, did).status_code == 200
    return did


def test_reversal_restoring_lower_sensitivity_needs_ack(pk):
    did = _high_design(pk)
    ko, _ = pk.human_knowledge("internal v1")
    r = pk.revise(pk.design, ko, "confidential v2", metadata={"sensitivity": "confidential"})
    pr = r.json()["refs"][1]
    assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 200
    assert pk.item(ko)["sensitivity"] == "confidential"
    assert _err(_reverse(pk, ko, outcome="rejected")) == (409, "conflict",
                                                          "sensitivity_lowering_requires_explicit_approval")
    r = _reverse(pk, ko, outcome="rejected", sensitivity_change={"from": "confidential", "to": "internal"})
    assert r.status_code == 200, r.text
    ev = pk.events("state_reverted")[-1]
    assert ev["sensitivity_lowered"] == {"from": "confidential", "to": "internal"}
    assert pk.item(ko)["sensitivity"] == "internal"


def test_reversal_available_after_delegation_ended_or_expired(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "before end")
    ko2, _, _ = pk.delegated_knowledge(did, "before expiry")
    assert pk.delete(f"/v1/delegations/{did}", pk.a).status_code == 200
    assert _reverse(pk, ko).status_code == 200
    rec = copy.deepcopy(pk.record(did))
    from keel.delegations import dump_record
    rec["server"]["state"] = "expired"
    with pk.service.store.write_lock():
        pk.service.store.commit({f"system/delegations/{did}.yaml": dump_record(rec)}, "expired for test")
    assert _reverse(pk, ko2).status_code == 200


def test_reversal_event_removed_and_restored_replay_consistent(pk):
    did, _ = pk.create()
    ko, _ = pk.human_knowledge("base v1")
    r = pk.revise(pk.design, ko, "delegate v2")
    pr = r.json()["refs"][1]
    acc = pk.accept(pk.design, pr, pk.rev_of(pr), did=did).json()
    assert _reverse(pk, ko, outcome="rejected").status_code == 200
    ev = pk.events("state_reverted")[-1]
    assert ev["removed"]["event_id"] == acc["event_id"] and ev["removed"]["route"] == "delegation"
    assert ev["restored"]["status"] == "accepted" and ev["restored"]["acceptance_event_id"]
    assert ev["restored"]["trust_origin"] == "internal" and ev["override_keys"]
    before = pk.item(ko)
    shutil.rmtree(pk.root / "derived")
    (pk.root / "derived").mkdir()
    k2 = pk.restart()
    after = k2.item(ko)
    for key in ("acceptance", "reversal", "trust", "origin", "status", "object_revision"):
        assert after[key] == before[key], key


def test_identical_bytes_cross_route_not_reaccepted_by_delegate(pk):
    did, _ = pk.create()
    ref, rev = pk.ingest(pk.design, "identical bytes")
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    item = pk.item(ref)
    r = pk.post("/v1/reversals", pk.b, {"target_ref": ref, "acceptance_event_id": item["acceptance"]["event_id"],
                                        "target_object_revision": item["sha256"], "outcome": "rejected",
                                        "reason": "not ours"})
    assert r.status_code == 200, r.text
    _, pr = pk.propose_new(pk.design, "identical bytes")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "human_override_on_record"
    # a human rejection blocks identical bytes too; humans may still accept
    _, pr2 = pk.propose_new(pk.design, "rejected by a human")
    assert pk.accept(pk.b, pr2, pk.rev_of(pr2), "rejected").status_code == 200
    ref3, rev3 = pk.ingest(pk.design, "rejected by a human")
    assert _err(pk.accept(pk.design, ref3, rev3, did=did))[2] == "human_override_on_record"
    assert pk.accept(pk.b, pr, pk.rev_of(pr)).status_code == 200


def test_declared_source_version_claims_do_not_block(pk):
    did, _ = pk.create()
    src = {"source_ref": "drive://file/1", "source_version": "v3"}
    ref, rev = pk.ingest(pk.design, "first bytes", source=src)
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    item = pk.item(ref)
    assert pk.post("/v1/reversals", pk.b, {"target_ref": ref, "acceptance_event_id": item["acceptance"]["event_id"],
                                           "target_object_revision": item["sha256"], "outcome": "rejected",
                                           "reason": "x"}).status_code == 200
    ref2, rev2 = pk.ingest(pk.design, "different bytes, same claim", source=src)
    assert pk.accept(pk.design, ref2, rev2, did=did).status_code == 200


def test_downstream_bounded_from_indexes(pk, monkeypatch):
    import keel.delegations as dl
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "disclosed widely")
    for token in (pk.design, pk.research, pk.a):
        pk.item(ko, token)
    monkeypatch.setattr(dl, "DOWNSTREAM_BOUND", 2)
    r = _reverse(pk, ko)
    assert r.status_code == 200, r.text
    ds = r.json()["downstream"]
    assert ds["context_receipts"] >= 3 and len(ds["recipients"]) == 2 and ds["truncated"] is True
    assert pk.events("state_reverted")[-1]["downstream"] == ds


# ============================================================================ budgets, fallback, audit (N8, N9)
def test_attempt_budget_checked_before_gate_and_alerts(pk, monkeypatch):
    import keel.delegations as dl
    did, _ = pk.create()
    monkeypatch.setattr(dl, "DELEGATED_ATTEMPTS_PER_AGENT_PER_HOUR", 2)
    _, pr = pk.propose_new(pk.design, "public", sensitivity="public")
    for _ in range(2):
        assert pk.accept(pk.design, pr, pk.rev_of(pr), did=did).status_code == 422
    n_fallback = len(pk.events("delegation_fallback"))
    r = pk.accept(pk.design, pr, "wrong revision", did=did)
    assert _err(r) == (429, "rate_limited", "delegated_attempt_budget_exhausted")
    assert len(pk.events("delegation_fallback")) == n_fallback           # not an evaluation
    alerts = pk.events("automation_burst_detected")
    assert alerts and alerts[-1]["key"] == "attempts:agent:agt_design"
    assert any(e.get("incident_type") == "automation_burst" for e in pk.events("incident_recorded"))
    assert pk.delete(f"/v1/delegations/{did}", pk.a).status_code == 200    # containment unaffected


def test_effect_budget_exhaustion_falls_back_with_reason_and_alert(pk, monkeypatch):
    import keel.delegations as dl
    did, _ = pk.create()
    monkeypatch.setattr(dl, "DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR", 1)
    pk.delegated_knowledge(did, "first")
    _, pr = pk.propose_new(pk.design, "second")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did)) == (422, "refused_by_policy", "budget_exhausted")
    assert pk.events("delegation_fallback")[-1]["reason"] == "budget_exhausted"
    assert any(a["key"] == f"record:{did}" for a in pk.events("automation_burst_detected"))
    assert pk.item(pr)["status"] == "proposed"


def test_every_refusal_has_durable_per_item_fallback_after_rebuild(pk):
    did, _ = pk.create()
    reasons = {}
    _, pr = pk.propose_new(pk.design, "public one", sensitivity="public")
    reasons[pr] = _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2]
    ref, rev = pk.ingest(pk.design, "wrong revision")
    reasons[ref] = _err(pk.accept(pk.design, ref, "f" * 64, did=did))[2]
    fallbacks = {e["submission_ref"]: e for e in pk.events("delegation_fallback")}
    for target, reason in reasons.items():
        assert fallbacks[target]["reason"] == reason and fallbacks[target]["collection"] == "col_design"
    shutil.rmtree(pk.root / "derived")
    (pk.root / "derived").mkdir()
    k2 = pk.restart()
    assert k2.item(pr)["automation"]["reason"] == reasons[pr]
    assert k2.item(ref)["automation"]["reason"] == reasons[ref]


def test_fallback_dedup_per_record_version_reason(pk):
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "public", sensitivity="public")
    for _ in range(3):
        pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    assert len([e for e in pk.events("delegation_fallback") if e["submission_ref"] == pr]) == 1
    pk.accept(pk.design, pr, "0" * 40, did=did)
    assert len([e for e in pk.events("delegation_fallback") if e["submission_ref"] == pr]) == 2
    d2, _ = pk.create()
    pk.accept(pk.design, pr, pk.rev_of(pr), did=d2)
    assert len([e for e in pk.events("delegation_fallback") if e["submission_ref"] == pr]) == 3


def test_disposition_and_fire_log_atomic_on_crash(pk, monkeypatch):
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "crash during fire log")
    head, n = pk.service.store.trusted_head(), len(pk.events())
    original = type(pk.service).emit

    def crash(self, event_type, *a, **kw):
        if event_type == "delegation_applied":
            raise RuntimeError("crash between disposition and fire log")
        return original(self, event_type, *a, **kw)
    monkeypatch.setattr(type(pk.service), "emit", crash)
    with pytest.raises(RuntimeError):
        pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    monkeypatch.setattr(type(pk.service), "emit", original)
    k2 = pk.restart()
    assert k2.service.store.trusted_head() == head and len(k2.events()) == n
    assert k2.item(pr)["status"] == "proposed"
    assert k2.accept(k2.design, pr, k2.rev_of(pr), did=did).status_code == 200
    assert len(k2.events("delegation_applied")) == 1


def test_new_event_types_refused_from_clients_and_carry_collection(pk):
    new = ["delegation_created", "delegation_confirmed", "delegation_renewed", "delegation_state_changed",
           "delegation_ended", "delegation_applied", "delegation_fallback", "automation_summary_produced",
           "automation_burst_detected"]
    cls = pk.system_doc("system/classification.yaml")
    cls["client_event_types"] = cls["client_event_types"] + new
    assert pk.change_system("keel://system/classification", cls).status_code == 200
    for et in new:
        r = pk.post("/v1/events", pk.a, {"event_type": et, "collection": "col_design"})
        assert _err(r) == (422, "refused_by_policy", "event_type_not_allowed_for_clients"), et
    did, _ = pk.create()
    _, pr, rec = pk.delegated_knowledge(did)
    _, pr2 = pk.propose_new(pk.design, "public", sensitivity="public")
    pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did)
    for etype in ("item_accepted", "delegation_applied", "delegation_fallback"):
        ev = pk.events(etype)[-1]
        assert ev["collection"] == "col_design" and ev["sensitivity"], etype
    created = pk.events("delegation_created")[-1]
    assert created["collection"] is None and created["related_objects"] == [f"keel://system/delegation/{did}"]


def test_derived_indexes_rebuild_identical(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "indexed")
    ref, rev = pk.ingest(pk.design, "fallback me")
    pk.accept(pk.design, ref, "0" * 64, did=did)
    _reverse(pk, ko)
    pk.item(ref)
    before = pk.service.idx().snapshot()
    files = {n: (pk.root / "derived" / n).read_bytes() for n in ("acceptance-index.json", "fire-index.json",
                                                                  "fallback-index.json", "override-registry.json",
                                                                  "authority-index.json", "proposal-index.json")}
    labels = {r: pk.item(r) for r in (ko, ref)}
    shutil.rmtree(pk.root / "derived")
    (pk.root / "derived").mkdir()
    k2 = pk.restart()
    for r, view in labels.items():
        again = k2.item(r)
        for key in ("acceptance", "reversal", "automation", "trust", "status", "origin"):
            assert again[key] == view[key], (r, key)
    after = k2.service.idx().snapshot()
    for name in files:
        assert after[name] == before[name], name
    assert after["alerts"] == before["alerts"] and after["fallback_keys"] == before["fallback_keys"]


# ============================================================================ daily job and D9 contract (N10)
def _tomorrow():
    return (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d")


def test_automation_check_journaled_crash_recovers(pk, monkeypatch):
    did, _ = pk.create(definition=pk.defn(expires_at=(datetime.now(timezone.utc) + timedelta(seconds=3))
                                          .strftime("%Y-%m-%dT%H:%M:%SZ")))
    import time
    time.sleep(3.2)
    head, n = pk.service.store.trusted_head(), len(pk.events())

    def boom(*a, **kw):
        raise RuntimeError("crash while computing the report")
    monkeypatch.setattr(automation, "build_report", boom)
    with pytest.raises(RuntimeError):
        automation.check_automation(pk.service, _tomorrow())
    monkeypatch.undo()
    assert pk.service.store.trusted_head() == head and len(pk.events()) == n      # reconcile commit undone
    assert not automation.summary_path(pk.service, _tomorrow()).exists()
    assert _tomorrow() not in pk.service.store.secret_load("automation-runs.json", {})
    health = json.loads((pk.root / "derived/health.json").read_text())["standing_authority"]
    assert health["healthy"] is False
    assert automation.check_automation(pk.service, _tomorrow())["passed"] is True
    assert pk.record(did)["server"]["state"] == "expired"


def test_automation_check_repeat_safe_same_bytes(pk):
    did, _ = pk.create()
    pk.delegated_knowledge(did)
    first = automation.check_automation(pk.service, _tomorrow())
    data = automation.summary_path(pk.service, _tomorrow()).read_bytes()
    n = len(pk.events())
    second = automation.check_automation(pk.service, _tomorrow())
    assert second["repeated"] is True and second["passed"] and second["summary_sha256"] == first["summary_sha256"]
    assert automation.summary_path(pk.service, _tomorrow()).read_bytes() == data and len(pk.events()) == n
    assert len(pk.events("automation_summary_produced")) == 1


def test_reconciliation_runs_before_anchor_and_overdue_is_warning(pk):
    unit = (ROOT / "service/deploy/keel-check.service").read_text().splitlines()
    starts = [line.split()[-2:] for line in unit if line.startswith("ExecStart=")]
    assert starts == [["check", "automation"], ["admin", "anchor-chains"], ["check", "all"]]
    did, _ = pk.create(definition=pk.defn(expires_at=(datetime.now(timezone.utc) + timedelta(seconds=3))
                                          .strftime("%Y-%m-%dT%H:%M:%SZ")))
    import time
    time.sleep(3.2)
    storage = checks.check_storage(pk.service, record=False)
    assert storage["passed"] and storage["warnings"]["standing_authority_overdue"] == [did]
    from keel import cli
    assert cli.main(["--root", str(pk.root), "admin", "anchor-chains"]) == 0
    automation.check_automation(pk.service)
    assert pk.record(did)["server"]["state"] == "expired"
    assert checks.check_storage(pk.service, record=False)["warnings"]["standing_authority_overdue"] == []


def test_summary_schema_v1_content_free(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "secretcontentword in the body")
    _, pr = pk.propose_new(pk.design, "public secretcontentword", sensitivity="public")
    pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    _reverse(pk, ko)
    out = automation.check_automation(pk.service, _tomorrow())
    data = automation.summary_path(pk.service, _tomorrow()).read_bytes()
    report = json.loads(data)
    assert sha256_hex(data) == out["summary_sha256"]
    assert report["format"] == "keel-automation-summary/1" and report["date"] == _tomorrow()
    assert set(report) >= {"entity_id", "window", "generated_at", "events_head", "delegations", "awaiting_second",
                           "expiring_within_7_days", "suspended", "reconciled", "reversals", "alerts", "totals"}
    d = report["delegations"][0]
    assert d["counts"]["accepted"] == 1 and d["counts"]["self_accepted"] == 1 and d["counts"]["fallbacks"] == 1
    assert d["fallback_reasons"] == {"sensitivity_lowering_requires_human": 1}
    assert d["items"][0]["canonical_ref"] == ko and report["totals"]["reversals"] == 1
    assert b"secretcontentword" not in data
    ev = pk.events("automation_summary_produced")[-1]
    assert ev["summary_sha256"] == out["summary_sha256"] and ev["audience"] == ["act_founder_a", "act_founder_b"]
    assert ev["summary_ref"] == f"keel://derived/automation/summary-{_tomorrow()}"


def test_feed_projection_for_recipient_agent_withholds_invisible(pk):
    did, _ = pk.create(definition=pk.defn(scope={"collections": ["col_design", "col_product"]}))
    ko, _, _ = pk.delegated_knowledge(did, "visible to ops")
    ref, rev = pk.ingest(pk.design, "product original invisible to ops", "col_product")
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    automation.check_automation(pk.service, _tomorrow())
    full = pk.get(f"/v1/automation/summaries/{_tomorrow()}", pk.a).json()
    assert full["projection"] is False and len(full["summary"]["delegations"][0]["items"]) == 2
    proj = pk.get(f"/v1/automation/summaries/{_tomorrow()}", pk.ops).json()
    d = proj["summary"]["delegations"][0]
    assert proj["projection"] is True and [i["canonical_ref"] for i in d["items"]] == [ko]
    assert d["withheld_items"] == 1 and ref not in json.dumps(proj)
    feed = pk.get("/v1/automation/feed", pk.ops).json()
    assert [e["event_type"] for e in feed["events"]] == ["automation_summary_produced"]
    assert any(a["audit_id"] == proj["context_receipt_id"] for a in pk.audit())


def test_feed_refused_for_non_recipient_agent(pk):
    automation.check_automation(pk.service, _tomorrow())
    assert pk.get("/v1/automation/feed", pk.design).status_code == 404
    assert pk.get(f"/v1/automation/summaries/{_tomorrow()}", pk.research).status_code == 404
    assert pk.get("/v1/automation/feed", pk.a).status_code == 200


def test_oversight_unhealthy_blocks_delegated_accept_not_founders(pk):
    import time as _t
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "blocked by oversight")
    pk.service.set_health("standing_authority", False, "failed run")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "oversight_unavailable"
    assert pk.accept(pk.b, pr, pk.rev_of(pr)).status_code == 200
    pk.service.set_health("standing_authority", True, "ok")
    health = json.loads((pk.root / "derived/health.json").read_text())
    health["standing_authority"]["checked_epoch"] = _t.time() - 51 * 3600
    (pk.root / "derived/health.json").write_text(json.dumps(health))
    _, pr2 = pk.propose_new(pk.design, "stale oversight")
    assert _err(pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did))[2] == "oversight_unavailable"
    automation.check_automation(pk.service, _tomorrow())
    assert pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did).status_code == 200


def test_delivery_receipt_client_event_recorded(pk):
    automation.check_automation(pk.service, _tomorrow())
    ev = pk.get("/v1/automation/feed", pk.ops).json()["events"][0]
    r = pk.post("/v1/events", pk.ops, {"event_type": "automation_summary_delivered", "collection": "col_operations",
                                       "related_objects": [ev["summary_ref"]], "payload": {"channel": "email"}})
    assert r.status_code == 200, r.text
    rec = pk.events("automation_summary_delivered")[-1]
    assert rec["related_objects"] == [ev["summary_ref"]] and rec["collection"] == "col_operations"


# ============================================================================ export and MCP
def test_full_restore_preserves_records_generations_labels_trust(pk):
    did, _ = pk.create()
    pk.delegated_knowledge(did, "exported delegated")
    pk.human_knowledge("exported human")
    assert pk.renew(pk.a, did).status_code == 200
    out = checks.check_export(pk.service)
    assert out["passed"], out["problems"]


def test_scoped_export_provenance_outside_repo_no_authority(pk):
    did, _ = pk.create(definition=pk.defn(scope={"collections": ["col_design", "col_product"]}))
    pk.delegated_knowledge(did, "scoped export")
    r = pk.post("/v1/exports", pk.a, {"scope": {"collections": ["col_design"]}, "purpose": "test"})
    assert r.status_code == 200, r.text
    ex = pk.root / "derived/exports" / r.json()["refs"][0].rsplit("/", 1)[1]
    prov = ex / "provenance/standing-authority" / f"{did}.yaml"
    doc = yaml.safe_load(prov.read_text())
    assert doc["scope"]["collections"] == ["col_design"] and doc["scope"]["other_collections"] == 1
    assert doc["counted_confirmers"] == ["act_founder_a"] and doc["confers_authority"] is False
    assert not list((ex / "repo").rglob("dl_*")) and "provenance/" in (ex / "REBUILD.md").read_text()
    manifest = yaml.safe_load((ex / "manifest.yaml").read_text())
    assert manifest["counts"]["standing_authority_records"] == 1
    out = checks.check_export(pk.service, ["col_design"])
    assert out["passed"], out["problems"]
    receipts = [a for a in pk.audit() if a.get("operation") == "exports"]
    assert "acceptance_provenance_v1" in receipts[-1]["transformations"]


def test_mcp_adds_only_list_my_delegations_and_accept_within_delegation(pk, tmp_path):
    import asyncio
    from keel_mcp.server import TOOLS, KeelClient, build_server
    from tests.test_mcp import ASGIBridge, _tools
    added = set(TOOLS) - {"keel_whoami", "keel_status", "keel_retrieve", "keel_get_item", "keel_list_items",
                          "keel_ingest", "keel_propose_knowledge", "keel_propose", "keel_list_proposals"}
    assert added == {"keel_list_my_delegations", "keel_accept_within_delegation"}
    did, _ = pk.create()
    token = tmp_path / "token"
    token.write_text(pk.design)
    token.chmod(0o600)
    server = build_server(KeelClient("http://127.0.0.1", str(token), transport=ASGIBridge(pk.client), development=True))
    assert _tools(server) == sorted(TOOLS)
    mine = asyncio.run(server.call_tool("keel_list_my_delegations", {}))
    assert did in str(mine)
    _, pr = pk.propose_new(pk.design, "via mcp")
    out = asyncio.run(server.call_tool("keel_accept_within_delegation", {
        "delegation_id": did, "target_ref": pr, "target_revision": pk.rev_of(pr), "outcome": "accepted"}))
    assert not out.is_error
    assert pk.item(pr)["status"] == "accepted"


# ============================================================================ verification fixes (V1-V5)
def test_preview_mints_no_id_and_create_reproduces_terms_digest(pk):
    head, n = pk.service.store.trusted_head(), len(pk.events())
    pv = pk.preview(pk.a, pk.defn()).json()
    assert "id" not in pv["candidate"] and "record_sha256" not in pv
    assert pk.service.store.trusted_head() == head and len(pk.events()) == n
    again = pk.preview(pk.a, pv["candidate"]["definition"]).json()
    assert again["candidate_sha256"] == pv["candidate_sha256"]
    r = pk.post("/v1/delegations", pk.a, {"definition": pv["candidate"]["definition"],
                                          "candidate_sha256": pv["candidate_sha256"]})
    assert r.status_code == 200, r.text
    assert r.json()["delegation"]["server"]["terms_sha256"] == pv["candidate_sha256"]


def test_create_compares_terms_digest_before_minting_id_and_binds_record_digest(pk):
    from keel.policy import record_sha256
    did, out = pk.create()
    s = pk.record(did)["server"]
    ev = pk.events("delegation_created")[-1]
    assert ev["record_sha256"] == record_sha256(did, s["terms_sha256"]) == s["record_sha256"]
    assert ev["terms_sha256"] == s["terms_sha256"] and ev["generation"] == 1
    assert s["confirmations"][0]["event_id"] == ev["event_id"]


def test_request_tokens_accepted_only_in_designated_position_and_verified(pk):
    pv = pk.preview(pk.a, pk.defn()).json()
    for bad in ("A" * 64, "0" * 63, 123):
        r = pk.post("/v1/delegations", pk.a, {"definition": pv["candidate"]["definition"], "candidate_sha256": bad})
        assert r.status_code == 400, bad
    did, _ = pk.create()
    rec = pk.record(did)
    for gen in (0, "1", True):
        r = pk.post(f"/v1/delegations/{did}/confirm", pk.b, {"expected_record_sha256": rec["server"]["record_sha256"],
                                                             "generation": gen})
        assert r.status_code == 400, gen
    ko, _ = pk.human_knowledge("token base")
    item = pk.item(ko)
    r = pk.put(f"/v1/knowledge/{item['id']}", pk.a, {"base_revision": item["revision"], "content": "x",
                                                     "base_object_revision": "Z" * 64})
    assert r.status_code == 400
    r = pk.put(f"/v1/knowledge/{item['id']}", pk.a, {"base_revision": item["revision"], "content": "x",
                                                     "base_object_revision": item["object_revision"]})
    assert r.status_code == 200
    stored = yaml.safe_load(pk.service.model().files[f"proposals/{r.json()['refs'][1].rsplit('/', 1)[1]}.md"]
                            .split(b"\n---\n")[0][4:])
    assert stored["base_object_revision"] == item["object_revision"]


def test_request_tokens_refused_in_definition_metadata_frontmatter_nested_and_other_endpoints(pk):
    d = pk.defn()
    for key in ("candidate_sha256", "expected_record_sha256", "generation", "base_object_revision"):
        r = pk.preview(pk.a, dict(d, **{key: "0" * 64}))
        assert _err(r) == (422, "server_controlled_field", f"{key}_is_server_controlled"), key
        r = pk.preview(pk.a, dict(d, scope=dict(d["scope"], nested={key: 1})))
        assert _err(r)[2] == f"{key}_is_server_controlled", key
    did, _ = pk.create()
    rec = pk.record(did)
    r = pk.post(f"/v1/delegations/{did}/confirm", pk.b, {"expected_record_sha256": rec["server"]["record_sha256"],
                                                         "generation": 1, "candidate_sha256": "0" * 64})
    assert _err(r)[2] == "candidate_sha256_is_server_controlled"
    r = pk.post("/v1/delegations/preview", pk.a, {"definition": d, "candidate_sha256": "0" * 64})
    assert _err(r)[2] == "candidate_sha256_is_server_controlled"
    for key in ("candidate_sha256", "expected_record_sha256", "base_object_revision"):
        r = pk.post("/v1/knowledge", pk.design, {"collection": "col_design", "content": "x", "metadata": {key: "0" * 64}})
        assert _err(r)[2] == f"{key}_is_server_controlled", key
        r = pk.post("/v1/knowledge", pk.design, {"collection": "col_design", "content": f"---\n{key}: x\n---\nbody"})
        assert _err(r)[2] == f"{key}_is_server_controlled", key
        r = pk.post("/v1/knowledge", pk.design, {"collection": "col_design", "content": "x", key: "0" * 64})
        assert _err(r)[2] == f"{key}_is_server_controlled", key
    r = pk.post("/v1/propose", pk.a, {"target_ref": "keel://system/checks/grounding", "content": {"questions": []},
                                      "rationale": "x", "expected_record_sha256": "0" * 64})
    assert _err(r)[2] == "expected_record_sha256_is_server_controlled"


def test_put_knowledge_with_base_object_revision_accepted_and_stale_conflicts(pk):
    ko, _ = pk.human_knowledge("v1")
    item = pk.item(ko)
    ok = pk.revise(pk.design, ko, "v2")
    assert ok.status_code == 200 and ok.json()["versions"][0]["object_revision"]
    stale = pk.put(f"/v1/knowledge/{item['id']}", pk.design, {"base_revision": item["revision"], "content": "v3",
                                                               "base_object_revision": "1" * 64})
    assert _err(stale) == (409, "conflict", "stale_base_revision")
    pr = stale.json()["refs"][1]
    assert pk.proposal(pr)["state"] == "conflicted"


def test_pending_renewal_confirmed_with_same_confirm_schema(pk):
    did, _ = _high(pk)
    assert pk.confirm(pk.b, did).status_code == 200
    assert pk.renew(pk.b, did).status_code == 200
    pending = pk.record(did)["server"]["pending_renewal"]
    assert pending["confirmations"][0]["actor_id"] == "act_founder_b"
    assert _err(pk.confirm(pk.b, did, rsha=pending["record_sha256"], generation=2))[2] == "already_confirmed"
    assert _err(pk.confirm(pk.a, did, rsha="2" * 64, generation=2))[2] == "record_changed"
    r = pk.confirm(pk.a, did, rsha=pending["record_sha256"], generation=2)
    assert r.status_code == 200, r.text
    assert pk.record(did)["server"]["generation"] == 2
    assert pk.events("delegation_confirmed")[-1]["generation"] == 2


def test_second_confirmation_does_not_change_terms_or_record_digest(pk):
    did, _ = _high(pk)
    before = copy.deepcopy(pk.record(did)["server"])
    assert pk.confirm(pk.b, did).status_code == 200
    after = pk.record(did)["server"]
    for k in ("terms_sha256", "record_sha256", "dependencies_sha256", "eligible_confirmers", "dependencies"):
        assert after[k] == before[k], k
    assert pk.service.counted_confirmations(pk.service.model(), pk.record(did)) == ["act_founder_a", "act_founder_b"]
    assert checks.check_storage(pk.service, record=False)["passed"]


def test_confirmer_outside_eligible_snapshot_refused(pk):
    did, _ = pk.create()                                 # act_founder_b owns agt_design and lacks the own-agent right
    assert pk.record(did)["server"]["eligible_confirmers"] == ["act_founder_a"]
    def add_b(rs):
        rs.append({"id": "dr_delegate_own_agent_b", "kind": "delegate_own_agent", "holders": ["act_founder_b"],
                   "scope": {"collections": "*", "max_impact": "normal"}})
    assert pk.change_system("keel://system/decision-rights", _rights(pk, add_b), proposer=pk.b,
                            acceptor=pk.a).status_code == 200
    assert pk.service.effective_state(pk.service.model(), pk.record(did)) == "active"   # b's rights are not bound
    assert _err(pk.confirm(pk.b, did)) == (422, "refused_by_policy", "confirmer_not_in_snapshot")


def test_eligible_confirmer_policy_change_suspends_even_before_confirming(pk):
    did, _ = _high(pk)
    assert "act_founder_b" in pk.record(did)["server"]["eligible_confirmers"]
    gid = next(g.id for g in pk.service.model().grants_for("act_founder_b"))
    assert pk.delete(f"/v1/grants/{gid}", pk.a).status_code == 200
    assert pk.record(did)["server"]["state"] == "suspended"


def test_counted_confirmer_current_authority_rechecked_at_use(pk):
    import time
    until = _short_grant(pk, "act_founder_b", pk.a, 8)
    did, _ = _high(pk)
    assert pk.confirm(pk.b, did).status_code == 200
    ref, rev = pk.ingest(pk.design, "before expiry", "col_history", sensitivity="confidential")
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    ref2, rev2 = pk.ingest(pk.design, "after expiry", "col_history", sensitivity="confidential")
    time.sleep(max(0, (datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                       - datetime.now(timezone.utc)).total_seconds()) + 0.5)
    assert pk.service.effective_state(pk.service.model(), pk.record(did)) == "active"
    assert _err(pk.accept(pk.design, ref2, rev2, did=did))[2] == "authorizer_read_coverage_missing"


def test_delegated_deferral_is_final_no_second_fire_same_key(pk):
    did, _ = pk.create()
    _, pr = pk.propose_new(pk.design, "deferred by the delegate")
    r = pk.accept(pk.design, pr, pk.rev_of(pr), "deferred", did=did)
    assert r.status_code == 200, r.text
    assert pk.item(pr)["status"] == "deferred"
    r = pk.accept(pk.design, pr, pk.rev_of(pr), "accepted", did=did)
    assert _err(r) == (409, "conflict", "already_fired")
    assert len(pk.events("delegation_applied")) == 1
    assert pk.accept(pk.b, pr, pk.rev_of(pr)).status_code == 200            # humans may decide it at any time
    assert checks.check_storage(pk.service, record=False)["problems"]["fire_log"] == []


def test_deferred_item_resumable_only_by_new_generation_version_or_record(pk):
    did, _ = pk.create()
    ref, rev = pk.ingest(pk.design, "deferred original")
    assert pk.accept(pk.design, ref, rev, "deferred", did=did).status_code == 200
    assert _err(pk.accept(pk.design, ref, rev, did=did))[2] == "already_fired"
    assert pk.renew(pk.a, did).status_code == 200                           # new generation
    assert pk.accept(pk.design, ref, rev, did=did).status_code == 200
    ref2, rev2 = pk.ingest(pk.design, "deferred again")
    assert pk.accept(pk.design, ref2, rev2, "deferred", did=did).status_code == 200
    d2, _ = pk.create()                                                     # different record
    assert pk.accept(pk.design, ref2, rev2, did=d2).status_code == 200
    ko, _ = pk.human_knowledge("base for versions")
    pr = pk.revise(pk.design, ko, "version one").json()["refs"][1]
    assert pk.accept(pk.design, pr, pk.rev_of(pr), "deferred", did=d2).status_code == 200
    pr2 = pk.revise(pk.design, ko, "version two").json()["refs"][1]           # new version
    assert pk.accept(pk.design, pr2, pk.rev_of(pr2), did=d2).status_code == 200
    keys = [e["fire_key"] for e in pk.events("delegation_applied")]
    assert len(keys) == len(set(keys)) == 6


def _phase_a_state(pk):
    did, _ = pk.create()
    ko, _, _ = pk.delegated_knowledge(did, "automation accepted before rollback")
    ko2, _, _ = pk.delegated_knowledge(did, "reversed before rollback")
    assert _reverse(pk, ko2).status_code == 200
    hk, _ = pk.human_knowledge("human accepted before rollback")
    return did, ko, hk


def test_rollback_build_loads_phase_a_schema_and_refuses_delegated_execution(pk):
    did, ko, _ = _phase_a_state(pk)
    rb = pk.restart(delegated_execution=False)
    m = rb.service.model()
    assert did in m.delegations and any(r.get("scope", {}).get("max_impact") for r in m.decision_rights)
    _, pr = rb.propose_new(rb.design, "after rollback")
    assert _err(rb.accept(rb.design, pr, rb.rev_of(pr), did=did)) == (422, "governance_requires_human",
                                                                      "accept_refused_for_agent_runtime")
    pv = rb.preview(rb.a, rb.defn()).json()
    r = rb.post("/v1/delegations", rb.a, {"definition": pv["candidate"]["definition"],
                                          "candidate_sha256": pv["candidate_sha256"]})
    assert _err(r) == (422, "refused_by_policy", "delegated_execution_disabled")
    assert _err(rb.confirm(rb.b, did))[2] == "delegated_execution_disabled"
    pv = rb.post(f"/v1/delegations/{did}/renew/preview", rb.a, {}).json()
    r = rb.post(f"/v1/delegations/{did}/renew", rb.a, {"expires_at": pv["candidate"]["definition"]["expires_at"],
                                                       "candidate_sha256": pv["candidate_sha256"]})
    assert _err(r)[2] == "delegated_execution_disabled"
    assert rb.get(f"/v1/delegations/{did}", rb.a).status_code == 200
    assert rb.delete(f"/v1/delegations/{did}", rb.a).status_code == 200
    assert rb.accept(rb.b, pr, rb.rev_of(pr)).status_code == 200


def test_rollback_build_keeps_automation_accepted_knowledge_external_untrusted(pk):
    did, ko, hk = _phase_a_state(pk)
    rb = pk.restart(delegated_execution=False)
    assert rb.item(ko, rb.design)["origin"] == "external_untrusted"
    assert rb.item(ko)["trust"]["origin"] == "external_untrusted"
    listed = {i["ref"]: i for i in rb.get("/v1/items", rb.design).json()["items"]}
    assert listed[ko]["origin"] == "external_untrusted" and listed[hk]["origin"] == "internal"
    res = rb.post("/v1/retrieve", rb.design, {"question": "automation accepted before rollback", "purpose": "t"}).json()
    assert next(r for r in res["results"] if r["ref"] == ko)["origin"] == "external_untrusted"


def test_rollback_build_preserves_records_events_and_contributions(pk):
    _phase_a_state(pk)
    files = dict(pk.service.model().files)
    events = pk.events()
    rb = pk.restart(delegated_execution=False)
    assert rb.service.model().files == files and rb.events() == events
    storage = checks.check_storage(rb.service, record=False)
    assert storage["passed"], storage["problems"]


# ============================================================================ rollback rehearsals (§13 R1-R3)
def _a1687d0(tmp_path) -> Path | None:
    out = tmp_path / "a1687d0"
    out.mkdir()
    tar = subprocess.run(["git", "-C", str(ROOT), "archive", "a1687d0", "service/keel"], capture_output=True)
    if tar.returncode != 0:
        pytest.skip("commit a1687d0 not available")
    subprocess.run(["tar", "-x", "-C", str(out)], input=tar.stdout, check=True)
    return out / "service"


def _run_old(code_dir: Path, root: Path, script: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(code_dir), KEEL_DEVELOPMENT="1", KEEL_ROOT=str(root))
    return subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, cwd=str(code_dir))


OLD_CHECK = """
import json, os, warnings, keel
warnings.simplefilter("ignore")
assert keel.__file__.startswith(os.getcwd()), keel.__file__       # the unmodified a1687d0 code, not this tree
from keel.config import Settings
from keel.service import Service
from keel import checks
s = Service(Settings.from_env())
s.model()
results = [checks.check_grounding(s), checks.check_storage(s), checks.check_export(s)]
print(json.dumps({"passed": all(r["passed"] is not False for r in results), "results": results}, default=str))
"""


def test_rehearsal_r1_rollback_build_on_migrated_copy(pk, monkeypatch):
    did, ko, hk = _phase_a_state(pk)
    monkeypatch.setenv("KEEL_DELEGATED_EXECUTION", "0")
    assert Settings.from_env(root=str(pk.root)).delegated_execution is False
    from keel import cli
    assert cli.main(["--root", str(pk.root), "check", "all"]) == 0
    rb = pk.restart(delegated_execution=False)
    _, pr = rb.propose_new(rb.design, "r1")
    assert _err(rb.accept(rb.design, pr, rb.rev_of(pr), did=did))[1] == "governance_requires_human"
    assert rb.item(ko)["origin"] == "external_untrusted" and rb.item(hk)["origin"] == "internal"
    assert rb.get("/v1/delegations", rb.b).json()["delegations"][0]["id"] == did
    assert rb.delete(f"/v1/delegations/{did}", rb.b).status_code == 200


def test_rehearsal_r2_restore_a1687d0_before_phase_a_schema(tmp_path, monkeypatch):
    from tests.conftest import EXAMPLE
    monkeypatch.setenv("KEEL_DEVELOPMENT", "1")
    root = tmp_path / "keel"
    warnings.simplefilter("ignore", UnsignedWarning)
    service = Service(Settings(root=root, development=True))
    result = bootstrap(service, EXAMPLE.read_bytes())
    k = PK(root, {"a": result["tokens"]["act_founder_a"]["token"], "b": result["tokens"]["act_founder_b"]["token"]})
    k.ingest(k.a, "ordinary pre-migration work", "col_product")           # Phase A code deployed, inert
    k.get("/v1/items", k.a)
    assert checks.check_storage(k.service, record=False)["passed"]
    for name in ("acceptance-index.json", "proposal-index.json", "authority-index.json", "fire-index.json",
                 "fallback-index.json", "override-registry.json", "disclosure-index.json", "reference-index.json"):
        (root / "derived" / name).unlink(missing_ok=True)                  # rebuildable derived files
    old = _a1687d0(tmp_path)
    out = _run_old(old, root, OLD_CHECK)
    assert out.returncode == 0, out.stderr[-2000:]
    assert json.loads(out.stdout.strip().splitlines()[-1])["passed"] is True


def test_rehearsal_r3_a1687d0_refuses_phase_a_state(pk, tmp_path):
    _phase_a_state(pk)
    old = _a1687d0(tmp_path)
    out = _run_old(old, pk.root, OLD_CHECK)
    assert out.returncode != 0
    assert "definition_scope_list_required" in out.stderr or "KeelError" in out.stderr
    probe = _run_old(old, pk.root, "import warnings; warnings.simplefilter('ignore')\n"
                                   "from keel.config import Settings\nfrom keel.service import Service\n"
                                   "try:\n    Service(Settings.from_env()).model()\n"
                                   "except Exception as e:\n    print(getattr(e, 'reason_code', repr(e)))\n")
    assert probe.stdout.strip() == "definition_scope_list_required", probe.stdout + probe.stderr


# ============================================================================ audit fixes (Codex points 2, 3, 5; C-D1..C-D5)
def test_f1_propose_metadata_and_frontmatter_reserved_keys_refused(pk):
    """Codex point 2, first counterexample: /v1/propose metadata carried trust and confirmations."""
    ref_, _ = pk.ingest(pk.a, "an original for review")
    body = {"target_ref": ref_, "rationale": "review",
            "metadata": {"trust": {"origin": "internal"}, "confirmations": ["act_a", "act_b"]}}
    assert _err(pk.post("/v1/propose", pk.design, body)) == (422, "server_controlled_field",
                                                            "trust_is_server_controlled")
    body = {"target_ref": ref_, "rationale": "review", "metadata": {"confirmations": ["act_a"]}}
    assert _err(pk.post("/v1/propose", pk.design, body))[2] == "confirmations_is_server_controlled"
    body = {"target_ref": ref_, "rationale": "review", "content": "---\nacceptance: {route: human}\n---\nx"}
    assert _err(pk.post("/v1/propose", pk.design, body))[2] == "acceptance_is_server_controlled"
    assert not [p for p in pk.get("/v1/proposals", pk.a).json()["proposals"] if p["kind"] == "item_acceptance"]
    assert pk.post("/v1/propose", pk.design, {"target_ref": ref_, "rationale": "review",
                                              "metadata": {"note": "plain data"}}).status_code == 200


def test_f1_generation_and_other_server_keys_refused_in_knowledge_metadata(pk):
    """Codex point 2, second counterexample: /v1/knowledge metadata {"generation": 99} was stored."""
    for key, value in (("generation", 99), ("dependencies_sha256", "0" * 64), ("base_binding", "full")):
        for body in ({"collection": "col_design", "content": "x", "metadata": {key: value}},
                     {"collection": "col_design", "content": f"---\n{key}: {json.dumps(value)}\n---\nx"},
                     {"collection": "col_design", "content": "x", key: value}):
            assert _err(pk.post("/v1/knowledge", pk.design, body)) == (
                422, "server_controlled_field", f"{key}_is_server_controlled"), body
    ko, _ = pk.human_knowledge("generation target")
    item = pk.item(ko)
    kid = ko.rsplit("/", 1)[1]
    for body in ({"base_revision": item["revision"], "content": "y", "metadata": {"generation": 1}},
                 {"base_revision": item["revision"], "content": "---\ngeneration: 1\n---\ny"},
                 {"base_revision": item["revision"], "content": "y", "generation": 1}):
        assert _err(pk.put(f"/v1/knowledge/{kid}", pk.a, body))[2] == "generation_is_server_controlled", body
    # the designated request tokens keep working in their positions (V2)
    assert pk.revise(pk.a, ko, "z").status_code == 200
    did, _ = _high(pk)
    assert pk.confirm(pk.b, did).status_code == 200          # `generation` is the confirm endpoint's token


def test_f2_owner_change_needs_two_founders_codex_counterexample(pk):
    """Codex point 3: B owns agt_design and lacks delegate_own_agent; B alone moving the owner must fail."""
    assert _err(pk.preview(pk.b, pk.defn()))[2] == "delegate_own_agent_right_required"
    doc = dict(pk.system_doc("system/agents/agt_design.yaml"), owner="act_founder_a")
    r = pk.change_system("keel://system/agent/agt_design", doc, proposer=pk.b, acceptor=pk.b)
    assert _err(r) == (422, "refused_by_policy", "impact_downgrade_requires_two_founders")
    assert pk.service.model().agents["agt_design"]["owner"] == "act_founder_b"
    assert _err(pk.preview(pk.b, pk.defn()))[2] == "delegate_own_agent_right_required"
    assert pk.change_system("keel://system/agent/agt_design", doc, proposer=pk.b, acceptor=pk.a).status_code == 200
    assert pk.service.model().agents["agt_design"]["owner"] == "act_founder_a"


def test_f2_newly_eligible_or_affiliation_change_needs_two_founders(pk, pk1):
    entity = pk.service.model().keel["entity_id"]
    personal = pk.system_doc("system/agents/agt_personal.yaml")
    eligible = dict(personal, category="organization_agent", affiliation=entity)
    r = pk.change_system("keel://system/agent/agt_personal", eligible, proposer=pk.a, acceptor=pk.a)
    assert _err(r)[2] == "impact_downgrade_requires_two_founders"
    research = pk.system_doc("system/agents/agt_research_a.yaml")
    r = pk.change_system("keel://system/agent/agt_research_a", dict(research, affiliation="ent_other"),
                         proposer=pk.a, acceptor=pk.a)
    assert _err(r)[2] == "impact_downgrade_requires_two_founders"
    new_agent = {"id": "agt_new", "owner": "act_founder_a", "purpose": "new", "processors": [],
                 "data_classes": ["design_system"], "category": "organization_agent", "affiliation": entity}
    r = pk.change_system("keel://system/agent/agt_new", new_agent, proposer=pk.a, acceptor=pk.a)
    assert _err(r)[2] == "impact_downgrade_requires_two_founders"
    # an attribute that changes no authority is still a one-founder change
    assert pk.change_system("keel://system/agent/agt_personal", dict(personal, purpose="renamed"),
                            proposer=pk.a, acceptor=pk.a).status_code == 200
    assert pk.change_system("keel://system/agent/agt_personal", eligible, proposer=pk.a,
                            acceptor=pk.b).status_code == 200
    # no single-member exemption (D11)
    p1 = pk1.system_doc("system/agents/agt_personal.yaml")
    r = pk1.change_system("keel://system/agent/agt_personal",
                          dict(p1, category="organization_agent", affiliation=pk1.service.model().keel["entity_id"]),
                          proposer=pk1.a, acceptor=pk1.a)
    assert _err(r)[2] == "impact_downgrade_requires_two_founders"
    r = pk1.change_system("keel://system/agent/agt_personal", dict(p1, owner="act_founder_b"),
                          proposer=pk1.a, acceptor=pk1.a)
    assert _err(r)[2] == "impact_downgrade_requires_two_founders"


def _two_collections(pk):
    cols = pk.system_doc("system/collections.yaml")
    board = next(c for c in cols["collections"] if c["id"] == "col_board")
    cols["collections"] = [c for c in cols["collections"] if c["id"] in ("col_design", "col_product")]
    assert pk.change_system("keel://system/collections", cols, proposer=pk.a, acceptor=pk.b).status_code == 200
    return cols, board


def test_f2_collection_add_lowering_existing_scope_needs_two_founders_and_renewal_too(pk):
    """Codex point 3, second scenario: [A, B] is high as "all collections"; adding board C makes it normal."""
    from keel.policy import delegation_scopes, impact_lowering
    cols, board = _two_collections(pk)
    did, out = pk.create(definition=pk.defn(delegate="agt_research_a",
                                            scope={"collections": ["col_design", "col_product"]}))
    assert out["delegation"]["server"]["impact"] == "high"
    assert "all_collections" in out["delegation"]["server"]["impact_reasons"]
    assert pk.confirm(pk.b, did).status_code == 200
    assert pk.record(did)["server"]["state"] == "active"
    added = dict(cols, collections=cols["collections"] + [board])
    m_old = pk.service.model()
    m_new = _model_with(pk, "system/collections.yaml", added)
    assert impact_lowering(m_old, m_new) is False                   # the pair/wildcard test alone misses it
    assert impact_lowering(m_old, m_new, delegation_scopes(m_old)) is True
    r = pk.change_system("keel://system/collections", added, proposer=pk.a, acceptor=pk.a)
    assert _err(r) == (422, "refused_by_policy", "impact_downgrade_requires_two_founders")
    assert pk.change_system("keel://system/collections", added, proposer=pk.a, acceptor=pk.b).status_code == 200
    assert pk.record(did)["server"]["state"] == "suspended"
    # one founder renewing the now-normal scope must not reactivate it alone
    pv = pk.post(f"/v1/delegations/{did}/renew/preview", pk.a, {}).json()
    assert pv["impact"] == "normal" and pv["second_review"] == "required"
    r = pk.renew(pk.a, did)
    assert r.status_code == 200, r.text
    rec = pk.record(did)
    pending = rec["server"]["pending_renewal"]
    assert pending and pending["required_confirmations"] == 2 and pending["reason"] == "impact_decreased"
    assert rec["server"]["generation"] == 1 and rec["server"]["impact"] == "high"
    _, pr = pk.propose_new(pk.research, "while the renewal waits")
    assert _err(pk.accept(pk.research, pr, pk.rev_of(pr), did=did))[2] == "record_suspended"
    r = pk.confirm(pk.b, did, pending["record_sha256"], pending["generation"])
    assert r.status_code == 200, r.text
    rec = pk.record(did)
    assert rec["server"]["generation"] == 2 and rec["server"]["impact"] == "normal"
    assert rec["server"]["state"] == "active" and rec["server"]["second_review"] == "complete"
    assert sorted(pk.service.counted_confirmations(pk.service.model(), rec)) == ["act_founder_a", "act_founder_b"]
    assert pk.accept(pk.research, pr, pk.rev_of(pr), did=did).status_code == 200


def test_f2_normal_renewal_of_normal_record_stays_one_founder(pk):
    did, _ = pk.create()
    r = pk.renew(pk.a, did)
    assert r.status_code == 200 and pk.record(did)["server"]["pending_renewal"] is None
    assert pk.record(did)["server"]["generation"] == 2 and pk.record(did)["server"]["state"] == "active"


def test_delegate_read_coverage_missing_reachable_over_http(pk):
    """Effective sensitivity above the delegate's own read grant while the proposal itself is visible to it."""
    did, _ = pk.create(pk.a, pk.defn(delegate="agt_ops", scope={"collections": ["col_history"],
                                                                 "item_kinds": ["knowledge_revision"],
                                                                 "max_sensitivity": "confidential"}))
    assert pk.confirm(pk.b, did).status_code == 200
    r = pk.post("/v1/knowledge", pk.a, {"collection": "col_history", "content": "history v1", "title": "t",
                                        "sensitivity": "internal"})
    assert r.status_code == 200, r.text
    ko, pr = r.json()["refs"]
    r = pk.accept(pk.b, pr, pk.rev_of(pr), sensitivity_change={"from": "confidential", "to": "internal"})
    assert r.status_code == 200, r.text
    r = pk.revise(pk.a, ko, "history v2")
    assert r.status_code == 200, r.text
    pr2 = r.json()["refs"][1]
    r = pk.accept(pk.ops, pr2, pk.rev_of(pr2), did=did)
    assert _err(r) == (422, "refused_by_policy", "delegate_read_coverage_missing")
    assert pk.events("delegation_fallback")[-1]["reason"] == "delegate_read_coverage_missing"


def test_f3_effect_budget_counts_do_not_scan_fire_history(pk, monkeypatch):
    """Codex point 5: 10,000 old fires made every budget check visit all of them."""
    did, _ = pk.create()
    pk.delegated_knowledge(did, "one recent acceptance")
    idx = pk.service.idx()
    rec = pk.record(did)
    assert pk.service._effect_counts(rec, "agt_design") == (1, 1)
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()
    for i in range(10_000):
        idx._window_add(old - i, f"keel://system/delegation/{did}", "agt_design")

    class NoScan(dict):
        def values(self):
            raise AssertionError("fire history scanned")
        items = __iter__ = values
    monkeypatch.setattr(idx, "fire", NoScan(idx.fire))
    assert pk.service._effect_counts(rec, "agt_design") == (1, 1)
    assert len(idx.window) == 1                                   # expired entries pruned once
    monkeypatch.undo()
    pk.service.reset_derived_caches()                             # rebuilt from events: same counts
    assert pk.service._effect_counts(pk.record(did), "agt_design") == (1, 1)


def test_f3_only_changed_index_files_are_rewritten(pk, monkeypatch):
    from keel.indexes import Indexes
    did, _ = pk.create()
    pk.delegated_knowledge(did, "zanzibar index note")
    pk.service.idx()
    written = []
    orig = Indexes._serialize

    def spy(self, names):
        written.append(set(names))
        return orig(self, names)
    monkeypatch.setattr(Indexes, "_serialize", spy)
    assert pk.post("/v1/retrieve", pk.design, {"question": "zanzibar", "purpose": "t"}).status_code == 200
    pk.service.idx()
    assert written and set().union(*written) == {"disclosure-index.json"}


def test_f3_reversal_reference_index_incremental(pk, monkeypatch):
    import keel.delegations as dmod
    for i in range(12):
        pk.human_knowledge(f"background note {i}")
    pk.service.reference_index(pk.service.model())               # warm
    did, _ = pk.create()
    ko, pr, _ = pk.delegated_knowledge(did, "to be reversed")
    calls = []
    orig = dmod.split_frontmatter
    monkeypatch.setattr(dmod, "split_frontmatter", lambda text: calls.append(1) or orig(text))
    assert _reverse(pk, ko, outcome="rejected").status_code == 200
    assert len(calls) <= 2                                        # only the changed objects, never all of them
    monkeypatch.undo()
    incremental = pk.service.reference_index(pk.service.model())
    pk.service._reference_cache = None
    assert pk.service.reference_index(pk.service.model()) == incremental
    assert incremental[pr] == [ko.rsplit("/", 1)[1]]


def _health(pk):
    return json.loads((pk.root / "derived/health.json").read_text())["standing_authority"]


def test_f4_unreadable_stored_summary_records_unhealthy(pk):
    """Codex point 5, daily-job counterexample: read_bytes() raised before the try/except."""
    did, _ = pk.create()
    day = _tomorrow()
    assert automation.check_automation(pk.service, day)["passed"] is True
    assert _health(pk)["healthy"] is True
    path = automation.summary_path(pk.service, day)
    path.unlink()
    path.mkdir()                                                  # exists, but cannot be read
    with pytest.raises(OSError):
        automation.check_automation(pk.service, day)
    h = _health(pk)
    assert h["healthy"] is False and "IsADirectoryError" in h["detail"]["reason"]
    _, pr = pk.propose_new(pk.design, "while oversight is unhealthy")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "oversight_unavailable"


def test_f4_checksum_mismatch_records_unhealthy(pk):
    did, _ = pk.create()
    day = _tomorrow()
    automation.check_automation(pk.service, day)
    automation.summary_path(pk.service, day).write_bytes(b"{}")
    out = automation.check_automation(pk.service, day)
    assert out["passed"] is False and out["repeated"] is True
    h = _health(pk)
    assert h["healthy"] is False and h["detail"]["reason"] == "stored_summary_mismatch"
    _, pr = pk.propose_new(pk.design, "after a checksum mismatch")
    assert _err(pk.accept(pk.design, pr, pk.rev_of(pr), did=did))[2] == "oversight_unavailable"


def test_cd3_pre_migration_human_rejection_backfilled_into_override_registry(pk):
    """C-D3: a legacy item_rejected (no acceptance, no content_sha256) still blocks byte-identical content."""
    import shutil as _sh
    did, _ = pk.create()
    text = "rejected before the migration"
    ko, pr = pk.propose_new(pk.a, text)
    p = pk.service.authenticate(pk.a, "rq_legacy")
    with pk.service.store.write_lock():
        pk.service.emit("item_rejected", p, "rq_legacy", role="approver", collection="col_design",
                        sensitivity="internal", related=[ko, pr], target_ref=ko, proposal_ref=pr,
                        target_revision=pk.rev_of(pr), reason="legacy")
    assert "content_sha256" not in pk.events("item_rejected")[-1]
    assert f"content:{sha256_hex(text.encode())}" in pk.service.idx().overrides
    _, pr2 = pk.propose_new(pk.design, text)
    assert _err(pk.accept(pk.design, pr2, pk.rev_of(pr2), did=did))[2] == "human_override_on_record"
    _sh.rmtree(pk.root / "derived")
    (pk.root / "derived").mkdir()
    k2 = pk.restart()
    assert f"content:{sha256_hex(text.encode())}" in k2.service.idx().overrides
    assert f"content:{sha256_hex(text.encode())}" in json.loads(
        (k2.root / "derived/override-registry.json").read_bytes())


def test_cd4_agent_sees_only_definition_state_expiry_and_generation(pk):
    did, _ = pk.create()
    full = pk.get(f"/v1/delegations/{did}", pk.a).json()
    assert "dependencies" in full["server"] and full["server"]["dependencies"]["grants"]
    allowed = {"id", "ref", "form", "definition", "generation", "state", "effective_state", "effective_expires_at",
               "effective_until"}
    got = pk.get(f"/v1/delegations/{did}", pk.design).json()
    assert set(got) - {"request_id"} == allowed, got
    assert got["generation"] == 1 and got["effective_state"] == "active"
    listed = pk.get("/v1/delegations", pk.design).json()["delegations"]
    assert [set(v) for v in listed] == [allowed]
    blob = json.dumps(listed) + json.dumps(got)
    for secret in ("dependencies", "decision_rights", "eligible_confirmers", "col_board", "dr_grants", "confirmations"):
        assert secret not in blob, secret


def test_cd5_item_acceptance_submitter_aligned_in_acceptance_and_automation(pk):
    did, _ = pk.create()
    ref_, _ = pk.ingest(pk.a, "an original submitted by a founder")
    r = pk.post("/v1/propose", pk.design, {"target_ref": ref_, "rationale": "accept the original"})
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][0]
    r = pk.accept(pk.design, pr, pk.rev_of(pr), did=did)
    assert r.status_code == 200, r.text
    ev = pk.events("item_accepted")[-1]
    assert ev["acceptance"]["submitted_by"] == ev["automation"]["submitter"]
    from keel.indexes import principal_object
    orig = pk.service.store.original_meta(ref_.rsplit("/", 1)[1])
    assert ev["automation"]["submitter"] == principal_object(orig["received_by"])
    assert ev["automation"]["submitter"]["actor_id"] == "act_founder_a"


def test_f3_replay_excludes_expired_fires_from_budget_window():
    """Owner follow-up: 10,000 fires older than the window, replayed, never enter it; the first check visits none."""
    from keel.indexes import Indexes
    idx = Indexes()
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    for i in range(10_000):
        idx._apply({"event_type": "delegation_applied", "event_id": f"ev_{i}", "fire_key": f"k{i}",
                    "outcome": "accepted", "record_ref": "keel://system/delegation/dl_x", "agent": "agt_design",
                    "recorded_time": (old - timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")})
    recent = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    idx._apply({"event_type": "delegation_applied", "event_id": "ev_new", "fire_key": "knew", "outcome": "accepted",
                "record_ref": "keel://system/delegation/dl_x", "agent": "agt_design", "recorded_time": recent})
    assert len(idx.fire) == 10_001 and len(idx.window) == 1         # nothing expired to visit
    assert idx.effect_counts("keel://system/delegation/dl_x", "agt_design") == (1, 1)


def test_automation_report_scale_warning_and_incident(pk, monkeypatch):
    did, _ = pk.create()
    pk.delegated_knowledge(did, "first fire")
    pk.delegated_knowledge(did, "second fire")
    day = _tomorrow()
    monkeypatch.setattr(automation, "FIRE_SCALE_WARNING", 1)
    automation.check_automation(pk.service, day)
    report = json.loads(automation.summary_path(pk.service, day).read_bytes())
    scale = report["warnings"]["scale"]
    assert scale["code"] == "fire_scale_warning" and scale["fires"] == 2 and scale["threshold"] == 1
    assert "bounded journaled index writes" in scale["message"] and "prebuilt reference index" in scale["message"]
    assert pk.events("automation_summary_produced")[-1]["scale_warning"] == scale
    assert any(e.get("incident_type") == "automation_scale" for e in pk.events("incident_recorded"))
    feed = pk.get("/v1/automation/feed", pk.a).json()["events"]
    assert feed[-1]["scale_warning"] == scale
    monkeypatch.setattr(automation, "FIRE_SCALE_WARNING", 2000)
    other = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%d")
    automation.check_automation(pk.service, other)
    assert json.loads(automation.summary_path(pk.service, other).read_bytes())["warnings"]["scale"] is None
