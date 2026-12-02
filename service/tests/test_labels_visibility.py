# SPDX-License-Identifier: Apache-2.0
"""Contributions are visible at once but labelled with their status (spec §20.2, Principle 29, RA §3.7/§5.5).

Origin class and provenance are reported as separate properties (spec §20.6, §21.4). Rejected material stays
stored and is offered only on explicit request.
"""
from keel.util import join_frontmatter, split_frontmatter

from .test_integrity import _package


def _retrieve(keel, token, question, **extra):
    r = keel.post("/v1/retrieve", token, {"question": question, "purpose": "test", **extra})
    assert r.status_code == 200, r.text
    return r.json()["results"]


def _listed(keel, token, **params):
    r = keel.get("/v1/items", token, **params)
    assert r.status_code == 200, r.text
    return {i["ref"]: i for i in r.json()["items"]}


def _proposal_file(keel, pr_ref):
    path = f"proposals/{pr_ref.rsplit('/', 1)[1]}.md"
    return path, keel.service.model().files[path]


def test_proposed_knowledge_is_retrieved_and_listed_labelled_proposed(keel):
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "zebracorn draft"})
    ko_ref, pr_ref = r.json()["refs"]
    assert r.json()["state"] == "proposed"
    meta, _ = split_frontmatter(_proposal_file(keel, pr_ref)[1].decode())
    assert meta["state"] == "proposed"  # stored state uses the same word as the receipt
    for token in (keel.a, keel.agent):
        [hit] = _retrieve(keel, token, "zebracorn")
        assert hit["ref"] == pr_ref and hit["kind"] == "proposal" and hit["status"] == "proposed"
        assert hit["proposal_kind"] == "knowledge_new" and hit["target_ref"] == ko_ref
        assert hit["origin_class"] == "generated"
        assert hit["provenance"]["submitted_by"][0]["agent_definition"] == "agt_research_a"
        assert hit["provenance"]["received_time"]
        listed = _listed(keel, token)
        assert listed[pr_ref]["status"] == "proposed" and listed[pr_ref]["kind"] == "proposal"
        assert ko_ref not in listed  # nothing is presented as an accepted object before acceptance
    assert pr_ref in _listed(keel, keel.a, status="proposed")
    assert pr_ref in _listed(keel, keel.a, status="open")  # earlier filter word still works
    assert pr_ref not in _listed(keel, keel.a, status="accepted")


def test_open_revision_never_replaces_accepted_content(keel):
    item = keel.accepted_knowledge("The mascot is a heron.\n")
    assert item["status"] == "accepted" and item["origin_class"] == "authored"
    assert item["provenance"]["submitted_by"][0]["actor_id"] == "act_founder_a"
    assert item["provenance"]["accepted_by"] == "act_founder_b"
    r = keel.put(f"/v1/knowledge/{item['id']}", keel.agent,
                 {"base_revision": item["revision"], "content": "The mascot is a heron and a crane.\n"})
    assert r.status_code == 200, r.text
    rev_ref = r.json()["refs"][1]
    results = {x["ref"]: x for x in _retrieve(keel, keel.agent, "mascot heron")}
    accepted = results[item["ref"]]
    assert accepted["status"] == "accepted" and accepted["kind"] == "knowledge"
    assert accepted["revision"] == item["revision"] and accepted["open_proposals"] == [rev_ref]
    assert "crane" not in accepted["excerpt"]
    proposed = results[rev_ref]
    assert proposed["status"] == "proposed" and proposed["proposal_kind"] == "knowledge_revision"
    assert proposed["target_ref"] == item["ref"]
    assert keel.get(f"/v1/items/{item['id']}", keel.a).json()["content"] == "The mascot is a heron.\n"


def test_legacy_open_proposals_read_as_proposed(keel):
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "legacy quokka note"})
    pr_ref = r.json()["refs"][1]
    path, data = _proposal_file(keel, pr_ref)
    meta, body = split_frontmatter(data.decode())
    with keel.service.store.write_lock():  # a proposal written before the vocabulary change
        keel.service.store.commit({path: join_frontmatter(dict(meta, state="open"), body).encode()}, "legacy")
    assert split_frontmatter(_proposal_file(keel, pr_ref)[1].decode())[0]["state"] == "open"
    assert keel.proposal(pr_ref)["state"] == "proposed"
    assert pr_ref in {p["ref"] for p in keel.get("/v1/proposals", keel.a, state="open").json()["proposals"]}
    assert pr_ref in {p["ref"] for p in keel.get("/v1/proposals", keel.a, state="proposed").json()["proposals"]}
    got = keel.get(f"/v1/items/{pr_ref.rsplit('/', 1)[1]}", keel.a).json()
    assert got["status"] == "proposed" and got["metadata"]["state"] == "proposed"
    assert _retrieve(keel, keel.a, "quokka")[0]["status"] == "proposed"
    assert _listed(keel, keel.a)[pr_ref]["status"] == "proposed"
    r = keel.post("/v1/accept", keel.b, {"target_ref": pr_ref, "target_revision": meta["proposed_revision"],
                                         "outcome": "accepted"})
    assert r.status_code == 200 and r.json()["state"] == "accepted"


def test_rejected_items_excluded_by_default_and_included_on_request(keel):
    r = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product", "content": "wombat rejected idea"})
    pr_ref = r.json()["refs"][1]
    rev = keel.proposal(pr_ref)["proposed_revision"]
    assert keel.post("/v1/accept", keel.b, {"target_ref": pr_ref, "target_revision": rev,
                                            "outcome": "rejected"}).json()["state"] == "rejected"
    orig = keel.post("/v1/ingest", keel.a, {"item": "wombat rejected upload", "item_encoding": "utf8",
                                            "collection": "col_product"}).json()["refs"][0]
    sha = keel.get(f"/v1/items/{orig.rsplit('/', 1)[1]}", keel.a).json()["sha256"]
    assert keel.post("/v1/accept", keel.b, {"target_ref": orig, "target_revision": sha,
                                            "outcome": "rejected"}).status_code == 200
    for token in (keel.a, keel.agent):
        assert _retrieve(keel, token, "wombat") == []
        assert not {pr_ref, orig} & set(_listed(keel, token))
        assert not _listed(keel, token, status="rejected")  # a status filter alone does not widen the default
        deep = {x["ref"]: x for x in _retrieve(keel, token, "wombat", include_rejected=True)}
        assert deep[pr_ref]["status"] == deep[orig]["status"] == "rejected"
        listed = _listed(keel, token, include_rejected="true")
        assert listed[pr_ref]["status"] == listed[orig]["status"] == "rejected"
    # still stored: the rejected proposal remains readable by ref
    assert keel.get(f"/v1/items/{pr_ref.rsplit('/', 1)[1]}", keel.a).json()["status"] == "rejected"
    bad = keel.post("/v1/retrieve", keel.a, {"question": "wombat", "purpose": "t", "include_rejected": "yes"})
    assert bad.status_code == 400


def test_proposals_stay_within_existing_visibility(keel):
    r = keel.post("/v1/knowledge", keel.a, {"collection": "col_board", "content": "narwhal board draft",
                                            "sensitivity": "confidential"})
    assert r.status_code == 200, r.text
    pr_ref = r.json()["refs"][1]
    assert pr_ref in _listed(keel, keel.a) and _retrieve(keel, keel.a, "narwhal")
    assert pr_ref not in _listed(keel, keel.agent)
    assert "narwhal" not in str(_retrieve(keel, keel.agent, "narwhal"))


def test_origin_class_and_provenance_of_originals(keel):
    r = keel.post("/v1/ingest", keel.a, {"item": "founder upload okapi", "item_encoding": "utf8",
                                         "collection": "col_product", "source": {"source_type": "manual_upload"}})
    oid = r.json()["refs"][0]
    [hit] = _retrieve(keel, keel.agent, "okapi")
    assert hit["ref"] == oid and hit["kind"] == "original" and hit["status"] == "received"
    assert hit["origin"] == "external_untrusted"  # content-trust label for agents is unchanged
    assert hit["origin_class"] is None  # not determinable from server-known data for a plain ingest
    assert hit["provenance"]["submitted_by"][0]["actor_id"] == "act_founder_a"
    assert hit["provenance"]["source"] == {"source_type": "manual_upload"} and hit["provenance"]["received_time"]
    pkg = _package({"items/okapi-import.md": b"imported okapi notes\n"}, {"default": {"collection": "col_product"}},
                   {"collections": {"col_product": {"ownership_basis": "entity"}}})
    rep = keel.post("/v1/intake-packages", keel.agent, {"package_base64": pkg}).json()["import_report"]
    imported = rep["imported"][0]["ref"]
    listed = _listed(keel, keel.a)
    assert listed[imported]["origin_class"] == "imported" and listed[imported]["origin"] == "external_untrusted"
    assert listed[imported]["provenance"]["intake_package"] == "pkg-drive-2026-11"
    assert listed[oid]["origin_class"] is None
