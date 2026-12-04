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
        assert "origin_class" not in hit  # not asserted by the service (owner decision 2026-12-03)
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
    assert item["status"] == "accepted" and "origin_class" not in item
    assert item["provenance"]["submitted_by"][0]["actor_id"] == "act_founder_a"
    # Phase A (design §8.3, N3): provenance.accepted_by is the executor principal object.
    assert item["provenance"]["accepted_by"] == {"principal_type": "human", "actor_id": "act_founder_b"}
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
        # an explicit status=rejected filter is itself a request to look deeper (owner decision 2026-12-03)
        by_status = _listed(keel, token, status="rejected")
        assert set(by_status) == {pr_ref, orig} and {i["status"] for i in by_status.values()} == {"rejected"}
        assert not {pr_ref, orig} & set(_listed(keel, token, status="proposed"))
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


def test_provenance_of_originals(keel):
    r = keel.post("/v1/ingest", keel.a, {"item": "founder upload okapi", "item_encoding": "utf8",
                                         "collection": "col_product", "source": {"source_type": "manual_upload"}})
    oid = r.json()["refs"][0]
    [hit] = _retrieve(keel, keel.agent, "okapi")
    assert hit["ref"] == oid and hit["kind"] == "original" and hit["status"] == "received"
    assert hit["origin"] == "external_untrusted"  # content-trust label for agents is unchanged
    assert "origin_class" not in hit
    assert hit["provenance"]["submitted_by"][0]["actor_id"] == "act_founder_a"
    assert hit["provenance"]["source"] == {"source_type": "manual_upload"} and hit["provenance"]["received_time"]
    pkg = _package({"items/okapi-import.md": b"imported okapi notes\n"}, {"default": {"collection": "col_product"}},
                   {"collections": {"col_product": {"ownership_basis": "entity"}}})
    rep = keel.post("/v1/intake-packages", keel.agent, {"package_base64": pkg}).json()["import_report"]
    imported = rep["imported"][0]["ref"]
    listed = _listed(keel, keel.a)
    assert "origin_class" not in listed[imported] and listed[imported]["origin"] == "external_untrusted"
    assert listed[imported]["provenance"]["intake_package"] == "pkg-drive-2026-11"
    assert "origin_class" not in listed[oid]


# ----------------------------------------------------------------------------- security review S1, S2
def test_hidden_proposal_body_is_never_read_or_hashed(keel, monkeypatch):
    import keel.service as svc

    hidden = keel.post("/v1/knowledge", keel.a, {"collection": "col_board", "content": "narwhal hidden body",
                                                 "sensitivity": "confidential"}).json()["refs"][1]
    shown = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product",
                                                    "content": "narwhal shown body"}).json()["refs"][1]
    materialized, hashed, resolved = [], [], []
    real_mat, real_hash, real_resolve = svc.Service._materialize_proposal, svc.sha256_hex, svc.Service.resolve
    monkeypatch.setattr(svc.Service, "_materialize_proposal",
                        staticmethod(lambda m, item: materialized.append(item["ref"]) or real_mat(m, item)))
    monkeypatch.setattr(svc, "sha256_hex", lambda data: hashed.append(bytes(data)) or real_hash(data))
    monkeypatch.setattr(svc.Service, "resolve", lambda self, m, t: resolved.append(t) or real_resolve(self, m, t))
    hits = _retrieve(keel, keel.agent, "narwhal")
    listed = _listed(keel, keel.agent)
    assert [h["ref"] for h in hits] == [shown] and shown in listed and hidden not in listed
    assert shown in materialized and hidden not in materialized
    assert not any(b"narwhal hidden body" in h for h in hashed)
    assert not any(hidden.rsplit("/", 1)[1] in t for t in resolved)


def test_proposal_index_is_bounded(keel):
    from keel.service import PROPOSAL_INDEX_CHARS

    filler = "lorem " * (PROPOSAL_INDEX_CHARS // 6 + 10)
    pr = keel.post("/v1/knowledge", keel.agent, {"collection": "col_product",
                                                 "content": "earlyterm " + filler + " lateterm\n"}).json()["refs"][1]
    assert [h["ref"] for h in _retrieve(keel, keel.agent, "earlyterm")] == [pr]
    assert _retrieve(keel, keel.agent, "lateterm") == []  # beyond the indexed excerpt
    got = keel.get(f"/v1/items/{pr.rsplit('/', 1)[1]}", keel.a).json()
    assert got["content"].endswith("lateterm\n")  # stored in full; only indexing is bounded


def test_retrieval_proposal_candidate_cap(keel, monkeypatch):
    import keel.service as svc

    refs = [keel.post("/v1/knowledge", keel.agent, {"collection": "col_product",
                                                    "content": f"capybara note {n}"}).json()["refs"][1]
            for n in range(3)]
    r = keel.post("/v1/retrieve", keel.agent, {"question": "capybara", "purpose": "t"}).json()
    assert r["proposal_candidates"] == {"cap": svc.RETRIEVE_PROPOSAL_CAP, "truncated": False}
    assert {x["ref"] for x in r["results"]} == set(refs)
    monkeypatch.setattr(svc, "RETRIEVE_PROPOSAL_CAP", 2)
    r = keel.post("/v1/retrieve", keel.agent, {"question": "capybara", "purpose": "t"}).json()
    assert r["proposal_candidates"] == {"cap": 2, "truncated": True}
    assert {x["ref"] for x in r["results"]} == set(refs[1:])  # newest first


def test_proposals_carry_authoritative_top_level_origin(keel):
    r = keel.post("/v1/knowledge", keel.a, {"collection": "col_product", "content": "pangolin note",
                                            "metadata": {"origin": "internal"}})
    assert r.status_code == 200, r.text
    pr = r.json()["refs"][1]
    got = keel.get(f"/v1/items/{pr.rsplit('/', 1)[1]}", keel.agent).json()
    assert got["origin"] == "external_untrusted"
    assert got["metadata"]["object_metadata"]["origin"] == "internal"  # client metadata, not authoritative
    assert _listed(keel, keel.agent)[pr]["origin"] == "external_untrusted"
    [hit] = _retrieve(keel, keel.agent, "pangolin")
    assert hit["ref"] == pr and hit["origin"] == "external_untrusted"
    item = keel.accepted_knowledge("Accepted okapi fact.\n")
    assert item["origin"] == "internal" and _listed(keel, keel.agent)[item["ref"]]["origin"] == "internal"


# ----------------------------------------------------------------------------- verification round R1, R2
def test_get_and_proposals_list_are_header_first(keel, monkeypatch):
    import keel.service as svc

    hidden = keel.post("/v1/knowledge", keel.a, {"collection": "col_board", "content": "dugong hidden body",
                                                 "sensitivity": "confidential"}).json()["refs"][1]
    hid = hidden.rsplit("/", 1)[1]
    resolved, hashed = [], []
    real_hash, real_resolve = svc.sha256_hex, svc.Service.resolve
    monkeypatch.setattr(svc, "sha256_hex", lambda data: hashed.append(bytes(data)) or real_hash(data))
    monkeypatch.setattr(svc.Service, "resolve", lambda self, m, t: resolved.append(t) or real_resolve(self, m, t))
    unknown = keel.get("/v1/items/pr_00000000000000000000", keel.agent)
    got = keel.get(f"/v1/items/{hid}", keel.agent)
    assert got.status_code == unknown.status_code == 404
    assert {k: v for k, v in got.json().items() if k != "request_id"} == \
        {k: v for k, v in unknown.json().items() if k != "request_id"}
    listed = keel.get("/v1/proposals", keel.agent).json()["proposals"]
    assert hidden not in {x["ref"] for x in listed}
    assert not any(hid in t for t in resolved)
    assert not any(b"dugong hidden body" in h for h in hashed)
    # authorized callers see the same as before: full content on get, the proposal in the review queue
    full = keel.get(f"/v1/items/{hid}", keel.a).json()
    assert full["content"] == "dugong hidden body" and full["status"] == "proposed"
    assert hidden in {x["ref"] for x in keel.get("/v1/proposals", keel.a).json()["proposals"]}


def test_damaged_proposals_are_handled_consistently(keel):
    from keel import checks

    refs = [keel.post("/v1/knowledge", keel.a, {"collection": "col_product",
                                                "content": f"tapir damaged {n}"}).json()["refs"][1] for n in range(2)]
    good = keel.post("/v1/knowledge", keel.a, {"collection": "col_product", "content": "tapir intact"}).json()["refs"][1]
    paths = [_proposal_file(keel, r)[0] for r in refs]
    no_state_meta, body = split_frontmatter(_proposal_file(keel, refs[0])[1].decode())
    no_state_meta.pop("state")
    with keel.service.store.write_lock():
        keel.service.store.commit({paths[0]: join_frontmatter(no_state_meta, body).encode(),
                                   paths[1]: b"tapir damaged 1 without framing\n"}, "damage")
    for token in (keel.a, keel.agent):
        assert {x["ref"] for x in _retrieve(keel, token, "tapir")} == {good}
        assert not set(refs) & set(_listed(keel, token)) and good in _listed(keel, token)
        queue = keel.get("/v1/proposals", token)
        assert queue.status_code == 200 and not set(refs) & {x["ref"] for x in queue.json()["proposals"]}
        for r in refs:
            assert keel.get(f"/v1/items/{r.rsplit('/', 1)[1]}", token).status_code == 404
    result = checks.check_storage(keel.service, record=False)
    assert result["passed"] is False and result["problems"]["proposals"] == sorted(paths)
