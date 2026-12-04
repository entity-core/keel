# SPDX-License-Identifier: Apache-2.0
"""Integrity checks of RA §6: grounding (server side), receipts, storage integrity, export reconstruction.

Results are recorded as `grounding_check_run` / `restore_rehearsed` events; failures write
`incident_candidate` audit records (and `incident_recorded` events). A failed grounding check marks
retrieval unhealthy, so agent runtimes receive `keel_blocked`.
"""
from __future__ import annotations

import tempfile
from functools import wraps
import uuid
from pathlib import Path
from typing import Any

from .exports import build_export, compare, reconstruct
from .service import Service
from .util import KeelError, canonical_json, ref, sha256_hex


def consistent_check(fn):
    @wraps(fn)
    def run(service, *args, **kwargs):
        with service.store.write_lock():
            return fn(service, *args, **kwargs)
    return run


def grounding_answers(service: Service, limit: int = 10) -> dict[str, list[str]]:
    """Server-side retrieval over all accepted content (no principal narrowing) for each check question."""
    m = service.model()
    if not m.grounding:
        return {}
    items = service.all_items(m)
    out = {}
    for q in m.grounding:
        ranked, _ = service.search(m, q["question"], items, limit)
        out[q["id"]] = [i["ref"] for i, _ in ranked]
    return out


def grounding_routes(service: Service, refs: list[str]) -> list[dict]:
    """Detail `{ref, route}` for returned refs (design §8.3); pass/fail is unchanged."""
    m = service.model()
    out = []
    for r in refs:
        try:
            item = service.resolve(m, r)
            entry = service.acceptance_entry(item) if item["kind"] in ("original", "knowledge") else None
        except KeelError:
            entry = None
        out.append({"ref": r, "route": ((entry or {}).get("acceptance") or {}).get("route")})
    return out


@consistent_check
def check_grounding(service: Service, record: bool = True) -> dict:
    m = service.model()
    answers = grounding_answers(service)
    results = []
    for q in m.grounding:
        expected = list(q.get("expected_refs", []))
        got = answers.get(q["id"], [])
        passed = bool(expected) and all(e in got for e in expected)
        results.append({"id": q["id"], "passed": passed, "expected_refs": expected, "returned_refs": got,
                        "returned": grounding_routes(service, got)})
    # No questions yet (expected refs exist only after content is loaded): "not configured", reported as
    # unknown health; first use is allowed until questions are configured.
    ok = all(r["passed"] for r in results) if results else None
    outcome = {"check": "grounding", "passed": ok, "questions": len(results),
               "failed": [r["id"] for r in results if not r["passed"]],
               "detail": results if results else "no grounding questions defined in system/checks/grounding.yaml"}
    if record:
        service.set_health("retrieval", ok, {"failed": outcome["failed"]})
        service.emit("grounding_check_run", None, None, passed=ok, questions=len(results), failed=outcome["failed"])
        if ok is False:
            service.incident("grounding_check_failed", None, None, failed=outcome["failed"])
    return outcome


@consistent_check
def check_storage(service: Service, record: bool = True, require_completed=True) -> dict:
    st = service.store
    service.guard_repository()
    problems = {"events": st.events.verify_authenticated() + st.events.verify_anchors(st.signer, require_completed),
                "audit": st.audit.verify_authenticated() + st.audit.verify_anchors(st.signer, require_completed),
                "originals": st.scrub_originals(),
                "foreign_commits": st.foreign_commits() if st.repo_exists() else [],
                "proposals": service.damaged_proposals(service.model()) if st.repo_exists() else []}
    warnings = {}
    if st.repo_exists() and not problems["events"]:
        sa, labels, fire, overdue = phase_a_integrity(service)
        problems.update(standing_authority=sa, acceptance_labels=labels, fire_log=fire)
        warnings["standing_authority_overdue"] = overdue
    ok = not any(problems.values())
    if record:
        service.set_health("audit", ok, {k: len(v) for k, v in problems.items()})
        if not ok:
            # Preserve an integrity result even if the affected log refuses further appends.
            try:
                service.incident("storage_integrity_failed", None, None, **{k: v[:20] for k, v in problems.items()})
            except KeelError:
                pass
    return {"check": "storage", "passed": ok, "problems": problems, "warnings": warnings,
            "signing": "enabled" if st.signer.enabled else "disabled_unsigned"}


def phase_a_integrity(service: Service) -> tuple[list[str], list[str], list[str], list[str]]:
    """Design §12.1: standing-authority records, acceptance labels and the fire log."""
    from datetime import datetime, timezone

    from .policy import dependencies, digest, parse_utc, record_sha256, terms_of, terms_sha256
    m = service.model()
    idx = service.idx()
    sa, labels, fire, overdue = [], [], [], []
    now = datetime.now(timezone.utc)
    for did, rec in sorted(m.delegations.items()):
        s = rec["server"]
        if terms_sha256(terms_of(rec)) != s["terms_sha256"]:
            sa.append(f"{did}: terms_sha256 does not recompute")
        if record_sha256(did, s["terms_sha256"]) != s["record_sha256"]:
            sa.append(f"{did}: record_sha256 does not recompute")
        if digest(s["dependencies"]) != s["dependencies_sha256"] or \
                s["dependencies"].get("eligible_confirmers") != sorted(s["eligible_confirmers"]):
            sa.append(f"{did}: dependencies do not recompute over the eligible-confirmer snapshot")
        auth = idx.authority.get(did, {"confirmations": [], "lifecycle": []})
        events = {c["event_id"] for c in auth["confirmations"] if c["record_sha256"] == s["record_sha256"]}
        cached = {c["event_id"] for c in s["confirmations"]}
        if events != cached:
            sa.append(f"{did}: cached confirmations do not match authenticated events")
        for c in auth["confirmations"]:
            if c["record_sha256"] == s["record_sha256"] and c["actor_id"] not in s["eligible_confirmers"]:
                sa.append(f"{did}: confirmer outside the eligible-confirmer snapshot")
        pending = s.get("pending_renewal")
        if pending:
            cand = pending["candidate"]
            if terms_sha256(terms_of(cand)) != pending["terms_sha256"] or \
                    record_sha256(did, pending["terms_sha256"]) != pending["record_sha256"]:
                sa.append(f"{did}: pending renewal digests do not recompute")
        last = next((x for x in reversed(auth["lifecycle"]) if x.get("state")), None)
        if last is None or last["state"] != s["state"]:
            sa.append(f"{did}: state does not match the latest lifecycle event")
        counted = service.counted_confirmations(m, rec)
        if s["state"] == "active" and len(counted) < (2 if s["impact"] == "high" else 1):
            sa.append(f"{did}: active without its counted confirmations")
        if s["state"] in ("active", "awaiting_second") and now >= parse_utc(s["effective_expires_at"]):
            overdue.append(did)
    for kid, (meta, body) in sorted(m.knowledge_objects().items()):
        item = service.resolve(m, ref("knowledge", kid))
        entry = service.acceptance_entry(item)
        if "acceptance" not in meta and "trust" not in meta:
            if not entry or (entry.get("acceptance") or {}).get("route") != "human":
                labels.append(f"{kid}: legacy object does not derive route human")
            continue
        derived = (entry or {}).get("acceptance")
        if meta.get("acceptance") != derived:
            labels.append(f"{kid}: acceptance label differs from the derived label")
        if (meta.get("trust") or {}).get("origin") != service.trust_origin(item):
            labels.append(f"{kid}: trust label differs from the derived trust")
    applied = {}
    for f in idx.fire.values():
        applied.setdefault(f["disposition_event_id"], []).append(f)
    for eid, key in idx.automated_dispositions.items():
        if len(applied.get(eid, [])) != 1:
            fire.append(f"{eid}: delegated disposition without exactly one delegation_applied")
    for eid in applied:
        if eid not in idx.automated_dispositions:
            fire.append(f"{eid}: delegation_applied without a delegated disposition")
    if idx.fire_duplicates:
        fire.append("fire keys are not unique")
    for ev in service.store.events._verified_records:
        if ev["event_type"] == "state_reverted":
            removed = (ev.get("removed") or {}).get("event_id")
            meta_ev = idx.event_meta.get(removed)
            if meta_ev is None or meta_ev.get("route") not in ("delegation",):
                fire.append(f"{ev['event_id']}: reversal does not remove an automation acceptance")
    return sa, labels, fire, overdue


@consistent_check
def check_export(service: Service, scope: list[str] | None = None, record: bool = True) -> dict:
    """Produce an export into a temp dir, reconstruct it in a clean instance, compare (RA §6 'Export')."""
    with tempfile.TemporaryDirectory(prefix="keel-export-check-") as tmp:
        out, target = Path(tmp) / "bundle", Path(tmp) / "clean"
        manifest = build_export(service, out, scope, scope is None, "restore_rehearsal",
                                {"request_id": None, "actor_id": "keel_service", "export_id": None})
        clean, manifest, problems = reconstruct(service, out, target)
        problems += compare(service, clean, manifest)
        src, dst = grounding_answers(service), grounding_answers(clean)
        in_scope = set(manifest["ids"]["knowledge_objects"]) | set(manifest["ids"]["originals"])
        for qid, refs in src.items():
            want = [r for r in refs if r.rsplit("/", 1)[-1] in in_scope]
            got = [r for r in dst.get(qid, []) if r.rsplit("/", 1)[-1] in in_scope]
            if want != got:
                problems.append(f"grounding answers differ for {qid}")
        problems += [f"reconstructed events: {p}" for p in clean.store.events.verify_authenticated()]
        problems += [f"reconstructed audit: {p}" for p in clean.store.audit.verify_authenticated()]
    ok = not problems
    if record:
        service.set_health("exports", ok, problems[:20])
        service.emit("restore_rehearsed", None, None, passed=ok, scope=manifest["scope"], counts=manifest["counts"],
                     problems=problems[:20])
        if not ok:
            service.incident("export_reconstruction_failed", None, None, problems=problems[:20])
    return {"check": "export", "passed": ok, "counts": manifest["counts"], "problems": problems}


def check_receipts(client: Any, token: str, collection: str) -> dict:
    """Ingest a known item, compare readback_sha256, repeat with the same key, confirm one item and one event.

    `client` is an httpx.Client (or FastAPI TestClient) pointed at the service.
    """
    h = {"Authorization": f"Bearer {token}"}
    item = {"keel_check": "receipts", "run": uuid.uuid4().hex}
    expected = sha256_hex(canonical_json(item))
    h["Idempotency-Key"] = f"keel-check:receipts:{expected}"
    body = {"item": item, "collection": collection, "source": {"source_type": "keel_check"}}
    problems = []
    r1 = client.post("/v1/ingest", json=body, headers=h)
    if r1.status_code != 200:
        return {"check": "receipts", "passed": False, "problems": [f"ingest failed: {r1.status_code} {r1.text}"]}
    r2 = client.post("/v1/ingest", json=body, headers=h)
    a, b = r1.json(), r2.json()
    if a["readback_sha256"] != expected:
        problems.append("readback_sha256 does not match what was sent")
    if r2.status_code != 200 or b.get("event_id") != a["event_id"] or b.get("refs") != a["refs"]:
        problems.append("repeat with the same key did not return the original receipt")
    listing = client.get("/v1/items", params={"collection": collection, "limit": 1000}, headers=h).json()
    same = [i for i in listing.get("items", []) if i.get("sha256") == expected]
    if len(same) != 1:
        problems.append(f"expected one stored item, found {len(same)}")
    return {"check": "receipts", "passed": not problems, "problems": problems, "ref": a["refs"][0]}
