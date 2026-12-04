# SPDX-License-Identifier: Apache-2.0
"""D9: the daily `keel check automation` job, its content-free summary report and the consumer feed (design §11).

The Keel produces only the report and its event, and burst alerts. Delivery (email to the founders, the
Operations agent's tab, the Prifina Ops update feed) is an external consumer of the contract below.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import yaml

from .delegations import delegation_ref, dump_record
from .policy import parse_utc
from .util import KeelError, canonical_json, ref, sha256_hex

SUMMARY_FORMAT = "keel-automation-summary/1"
FEED_TYPES = ("automation_summary_produced", "automation_burst_detected")
# Scale limit (owner decision 2026-12-04): above this many delegated fires, the bounded-work design needs
# bounded journaled index writes and prebuilt reference indexes outside request paths before further growth.
FIRE_SCALE_WARNING = 2000
SCALE_WARNING_TEXT = ("delegated fires exceed FIRE_SCALE_WARNING: bounded journaled index writes and a prebuilt "
                      "reference index are required before further growth")


def _day(value: str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        return datetime.strptime(value, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError as exc:
        raise KeelError(400, "invalid_request", "bad_date") from exc


def _window(day: str) -> tuple[datetime, datetime]:
    to = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return to - timedelta(days=1), to


def summary_path(service, day: str):
    return service.store.derived / "automation" / f"summary-{day}.json"


# ---------------------------------------------------------------------------- reconciliation (§11.2 step 1)
def reconcile(service) -> list[dict]:
    """Persist expiry, dependency suspension and stale pending renewals. Writes only on difference."""
    from .policy import iso_seconds
    m = service.model()
    now = datetime.now(timezone.utc)
    out = []
    for did, rec in sorted(m.delegations.items()):
        rec = copy.deepcopy(rec)
        s = rec["server"]
        if s["state"] == "ended":
            continue
        to, reason = None, None
        st = service.effective_state(m, rec, now)
        if s["state"] in ("active", "awaiting_second") and st == "expired":
            to, reason = "expired", "expired"
        elif s["state"] != "suspended" and st == "suspended":
            to, reason = "suspended", "dependency_changed"
        discard = bool(s.get("pending_renewal")) and (
            to == "suspended" or not service._candidate_reproduces(m, rec, s["pending_renewal"]["candidate"]))
        if to is None and not discard:
            continue
        if to:
            s.update(state=to, state_reason=reason, state_changed_at=iso_seconds(now),
                     state_changed_by={"principal_type": "service", "actor_id": "keel_service"})
        if discard:
            s["pending_renewal"] = None
        path = f"system/delegations/{did}.yaml"
        data = dump_record(rec)
        dref = delegation_ref(did)
        head = service.store.commit({path: data}, f"delegation {did} reconciled ({to or 'pending renewal discarded'})")
        service.emit("delegation_state_changed", None, None, related=[dref], target_ref=dref, delegation_id=did,
                     state=s["state"], state_reason=reason or "pending_renewal_discarded", commit=head)
        out.append({"ref": dref, "to": to or "pending_renewal_discarded"})
        m = service.model()
    return out


# ---------------------------------------------------------------------------- report (§11.3)
def build_report(service, day: str, reconciled: list[dict]) -> dict:
    m = service.model()
    idx = service.idx()
    start, end = _window(day)
    now = datetime.now(timezone.utc)

    def in_window(ev):
        t = parse_utc(ev["recorded_time"])
        return start <= t < end

    events = [ev for ev in service.store.events._verified_records if in_window(ev)]
    per = {}
    for did, rec in sorted(m.delegations.items()):
        s = rec["server"]
        until = service.effective_until(m, rec)
        per[delegation_ref(did)] = {
            "ref": delegation_ref(did), "delegate": rec["definition"]["delegate"],
            "state": service.effective_state(m, rec, now), "impact": s["impact"], "generation": s["generation"],
            "second_review": s["second_review"], "own_agent_of": s["own_agent_of"], "effective_until": until,
            "expires_in_days": max(0, (parse_utc(until) - end).days),
            "counts": {"accepted": 0, "deferred": 0, "self_accepted": 0, "fallbacks": 0, "budget_exhausted": 0},
            "fallback_reasons": {}, "items": []}
    reversals, alerts = [], []
    for ev in events:
        et = ev["event_type"]
        auto = ev.get("automation") or {}
        if et in ("item_accepted", "item_deferred") and auto.get("record_ref") in per:
            d = per[auto["record_ref"]]
            outcome = "accepted" if et == "item_accepted" else "deferred"
            acc = ev.get("acceptance") or {}
            d["counts"][outcome] += 1
            if acc.get("self_accepted"):
                d["counts"]["self_accepted"] += 1
            d["items"].append({"canonical_ref": ev.get("target_ref"), "version": acc.get("version"),
                               "outcome": outcome, "review_relation": acc.get("review_relation"),
                               "event_id": ev["event_id"]})
        elif et == "delegation_fallback" and ev.get("delegation_ref") in per:
            d = per[ev["delegation_ref"]]
            d["counts"]["fallbacks"] += 1
            if ev.get("reason") == "budget_exhausted":
                d["counts"]["budget_exhausted"] += 1
            d["fallback_reasons"][ev["reason"]] = d["fallback_reasons"].get(ev["reason"], 0) + 1
        elif et == "state_reverted":
            ds = ev.get("downstream") or {}
            target = ev.get("target_ref")
            removed_version = (ev.get("removed") or {}).get("version") or {}
            key = f"{target}@{removed_version.get('object_revision') or removed_version.get('revision')}"
            full = idx.disclosure.get(key, {})
            reversals.append({"event_id": ev["event_id"], "canonical_ref": target,
                              "by": (ev.get("actors") or [{}])[0].get("actor_id"),
                              "outcome": (ev.get("restored") or {}).get("status") if ev.get("outcome") is None
                              else ev.get("outcome"),
                              "downstream": {"context_receipts": full.get("count", ds.get("context_receipts", 0)),
                                             "recipients": full.get("recipients", ds.get("recipients", [])),
                                             "stale_candidates": [ref("knowledge", k) for k in
                                                                  service.reference_index(m).get(target, [])]}})
        elif et == "automation_burst_detected":
            alerts.append({"event_id": ev["event_id"], "key": ev.get("key"), "count": ev.get("count"),
                           "budget": ev.get("budget"), "window": ev.get("window")})
    # Fires recorded before the window end, so a rerun for the same date produces the same bytes.
    fires = sum(1 for f in idx.fire.values() if f.get("time") and parse_utc(f["time"]) < end)
    scale = ({"code": "fire_scale_warning", "fires": fires, "threshold": FIRE_SCALE_WARNING,
              "message": SCALE_WARNING_TEXT} if fires > FIRE_SCALE_WARNING else None)
    delegations = [d for d in per.values() if d["state"] != "ended" or d["items"] or d["counts"]["fallbacks"]]
    awaiting, expiring, suspended = [], [], []
    for did, rec in sorted(m.delegations.items()):
        s = rec["server"]
        st = service.effective_state(m, rec, now)
        dref = delegation_ref(did)
        if st == "awaiting_second":
            since = s["state_changed_at"] or s["created_at"]
            awaiting.append({"ref": dref, "since": since, "age_days": max(0, (end - parse_utc(since)).days)})
        if st == "active" and parse_utc(service.effective_until(m, rec)) < end + timedelta(days=7):
            expiring.append(dref)
        if st == "suspended":
            suspended.append({"ref": dref, "reason": s["state_reason"] or "dependency_changed",
                              "at": s["state_changed_at"]})
    totals = {"accepted": sum(d["counts"]["accepted"] for d in per.values()),
              "deferred": sum(d["counts"]["deferred"] for d in per.values()),
              "fallbacks": sum(d["counts"]["fallbacks"] for d in per.values()),
              "reversals": len(reversals), "alerts": len(alerts)}
    return {"format": SUMMARY_FORMAT, "entity_id": m.keel.get("entity_id"), "date": day,
            "window": {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "to": end.strftime("%Y-%m-%dT%H:%M:%SZ")},
            "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "events_head": service.store.events.head(),
            "delegations": delegations, "awaiting_second": awaiting, "expiring_within_7_days": expiring,
            "suspended": suspended, "reconciled": reconciled, "reversals": reversals, "alerts": alerts,
            "totals": totals, "warnings": {"scale": scale}}


# ---------------------------------------------------------------------------- the daily job (§11.2)
def _reason(exc: BaseException) -> str:
    code = getattr(exc, "reason_code", None) or getattr(exc, "error", None)
    return f"{type(exc).__name__}:{code}" if code else type(exc).__name__

def check_automation(service, day: str | None = None) -> dict:
    day = _day(day)
    st = service.store
    with st.write_lock():
        # §11.2 "Any exception sets it to False with the reason": the run register and the repeat-safe
        # verification are part of the job, so their failures record the unhealthy state too (F4).
        try:
            runs = st.secret_load("automation-runs.json", {})
            repeated = day in runs
            if repeated:    # repeat-safe: verify and return the stored result
                path = summary_path(service, day)
                ok = path.exists() and sha256_hex(path.read_bytes()) == runs[day]
        except BaseException as exc:
            service.set_health("standing_authority", False, {"reason": _reason(exc), "date": day})
            raise
        if repeated:
            if not ok:
                service.set_health("standing_authority", False,
                                   {"reason": "stored_summary_mismatch", "date": day})
            return {"check": "automation", "passed": ok, "date": day, "summary_sha256": runs[day],
                    "repeated": True, "problems": [] if ok else ["stored summary does not verify"]}
        st.begin_transaction({"key": f"automation:{day}", "endpoint": "cli automation"})
        try:
            reconciled = reconcile(service)
            report = build_report(service, day, reconciled)
            data = canonical_json(report)
            path = summary_path(service, day)
            path.parent.mkdir(parents=True, exist_ok=True)
            st.journal_path(path)
            path.write_bytes(data)
            sha = sha256_hex(data)
            m = service.model()
            service.emit("automation_summary_produced", None, None, related=[], date=day,
                         summary_ref=f"keel://derived/automation/summary-{day}", summary_sha256=sha,
                         totals=report["totals"], audience=sorted(m.governance_layer),
                         alerts_count=len(report["alerts"]), scale_warning=report["warnings"]["scale"])
            if report["warnings"]["scale"]:
                service.incident("automation_scale", None, None, date=day, **{
                    k: report["warnings"]["scale"][k] for k in ("code", "fires", "threshold", "message")})
            runs[day] = sha
            st.secret_save("automation-runs.json", runs)
            st.finish_transaction()
        except BaseException as exc:
            st.recover_transaction()
            service.reset_derived_caches()
            service.set_health("standing_authority", False, {"reason": _reason(exc), "date": day})
            raise
        service.set_health("standing_authority", True, {"date": day, "reconciled": len(reconciled),
                                                         "summary_sha256": sha})
    return {"check": "automation", "passed": True, "date": day, "summary_sha256": sha,
            "reconciled": reconciled, "totals": report["totals"]}


# ---------------------------------------------------------------------------- consumers (§11.3)
def _reader(service, m, p) -> str:
    if p.principal_type == "human" and p.actor_id in m.governance_layer:
        return "full"
    if p.principal_type == "agent_runtime" and m.agents.get(p.agent_definition, {}).get(
            "automation_summary_recipient") is True:
        return "projection"
    raise KeelError(404, "not_found")


def automation_feed(service, p, after: str | None, limit: int, rid: str) -> dict:
    with service.store.write_lock():
        m = service.model()
        _reader(service, m, p)
        service.idx()
        out, seen = [], after is None
        for ev in service.store.events._verified_records:
            if not seen:
                seen = ev["event_id"] == after
                continue
            if ev["event_type"] not in FEED_TYPES:
                continue
            keys = ("event_id", "event_type", "recorded_time", "date", "summary_ref", "summary_sha256", "totals",
                    "audience", "alerts_count", "scale_warning", "alert_id", "key", "window", "count", "budget", "record_ref", "agent")
            out.append({k: ev[k] for k in keys if k in ev})
            if len(out) >= limit:
                break
        crid = service.context_receipt(p, rid, "automation_feed",
                                       [{"ref": ref("events", e["event_id"]), "sha256": None} for e in out], [],
                                       ["metadata_only"], "automation.feed")
    return {"events": out, "context_receipt_id": crid, "request_id": rid}


def automation_summary(service, p, day: str, rid: str) -> dict:
    day = _day(day)
    with service.store.write_lock():
        m = service.model()
        mode = _reader(service, m, p)
        path = summary_path(service, day)
        if not path.exists():
            raise KeelError(404, "not_found")
        data = path.read_bytes()
        report = json.loads(data)
        if mode == "projection":
            report = _project(service, m, p, report)
        crid = service.context_receipt(p, rid, "automation_summary",
                                       [{"ref": f"keel://derived/automation/summary-{day}",
                                         "sha256": sha256_hex(data)}], [],
                                       ["metadata_only" if mode == "full" else "visibility_projection"],
                                       "automation.summary")
    return {"summary": report, "summary_sha256": sha256_hex(data), "projection": mode == "projection",
            "context_receipt_id": crid, "request_id": rid}


def _project(service, m, p, report: dict) -> dict:
    """Agent recipients: only entries whose canonical ref is visible to them, plus counts (RA §5.7)."""
    def visible(target):
        try:
            service.get_visible(m, p, target)
            return True
        except KeelError:
            return False
    out = copy.deepcopy(report)
    for d in out["delegations"]:
        kept = [i for i in d["items"] if i.get("canonical_ref") and visible(i["canonical_ref"])]
        d["withheld_items"] = len(d["items"]) - len(kept)
        d["items"] = kept
    revs = [r for r in out["reversals"] if visible(r["canonical_ref"])]
    out["withheld_reversals"] = len(out["reversals"]) - len(revs)
    for r in revs:
        r["downstream"] = {"context_receipts": r["downstream"]["context_receipts"]}
    out["reversals"] = revs
    return out
