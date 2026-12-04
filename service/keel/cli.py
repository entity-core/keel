# SPDX-License-Identifier: Apache-2.0
"""`keel` command line: serve, admin (bootstrap and break-glass only), check."""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

import yaml

from .config import Settings
from .service import Service
from .util import KeelError, ref


def _service(args) -> Service:
    return Service(Settings.from_env(**({"root": args.root} if getattr(args, "root", None) else {})))


def cmd_serve(args) -> int:
    import uvicorn

    from .api import create_app

    settings = Settings.from_env(**{k: v for k, v in (("root", args.root), ("bind_host", args.host),
                                                       ("port", args.port)) if v})
    tls = settings.tls_cert and settings.tls_key
    try:
        loopback = ipaddress.ip_address(settings.bind_host).is_loopback
    except ValueError:
        loopback = settings.bind_host == "localhost"
    if settings.development and not loopback:
        print("refusing development serving on a non-loopback address (HTTP or HTTPS)", file=sys.stderr)
        return 2
    if not tls:
        if not loopback or not settings.development:
            print("refusing to serve plain HTTP on a non-loopback address; set KEEL_TLS_CERT and KEEL_TLS_KEY",
                  file=sys.stderr)
            return 2
        print("WARNING: plain HTTP on loopback - for tests only", file=sys.stderr)
    uvicorn.run(create_app(settings), host=settings.bind_host, port=settings.port,
                ssl_certfile=str(settings.tls_cert) if tls else None, ssl_keyfile=str(settings.tls_key) if tls else None,
                proxy_headers=False, server_header=False)
    return 0


def cmd_bootstrap(args) -> int:
    from .bootstrap import bootstrap

    service = _service(args)
    try:
        result = bootstrap(service, Path(args.founding_decision).read_bytes())
    except KeelError as e:
        print(f"bootstrap refused: {e.reason_code}" + (f" ({e.extra})" if e.extra else ""), file=sys.stderr)
        return 1
    print("# Keel bootstrapped. First human credentials are shown ONCE; store each in its holder's keychain.")
    print(yaml.safe_dump(result, sort_keys=False))
    return 0


def _break_glass(service: Service, args, action: str, target: str) -> dict:
    info = {"operator": args.operator, "reason": args.reason, "action": action, "target": target}
    service.incident("break_glass", None, None, **info)
    return info


def cmd_revoke_credential(args) -> int:
    service = _service(args)
    info = _break_glass(service, args, "revoke_credential", args.credential_id)
    try:
        print(json.dumps(service.credential_revoke(None, args.credential_id, None, None, break_glass=info), indent=1))
    except KeelError as e:
        print(f"refused: {e.reason_code}", file=sys.stderr)
        return 1
    return 0


def cmd_issue_credential(args) -> int:
    """Recovery when a human has lost every credential. Humans only; agents get credentials via the contract."""
    service = _service(args)
    m = service.model()
    if not m.is_human(args.actor_id):
        print("refused: break-glass credentials are issued to human actors only", file=sys.stderr)
        return 1
    info = _break_glass(service, args, "issue_credential", args.actor_id)
    with service.store.write_lock():
        rec, token = service.issue_credential(args.actor_id, m, label="break-glass")
        service.emit("access_changed", None, None, target_ref=ref("system", f"credential/{rec['id']}"),
                     change="credential_issued", principal=args.actor_id, break_glass=info)
    print(yaml.safe_dump({"credential_id": rec["id"], "token": token}, sort_keys=False))
    return 0


def cmd_enroll_human(args) -> int:
    service = _service(args)
    if not service.model().is_human(args.actor_id):
        return 1
    _break_glass(service, args, "subject_enrollment_identity_verified", args.actor_id)
    # Operator verifies subject identity and delivers this code exclusively to the subject.
    print(yaml.safe_dump(service.create_enrollment(args.actor_id, None), sort_keys=False))
    return 0


def cmd_anchor(args) -> int:
    service = _service(args)
    st = service.store
    if not st.signer.enabled:
        print("WARNING: no signing key configured; anchors are written unsigned", file=sys.stderr)
    with st.write_lock():
        from .checks import check_storage
        result = check_storage(service, record=False, require_completed=False)
        if not result["passed"]:
            print("refused: storage integrity failed before anchoring", file=sys.stderr)
            return 1
        docs = [log.anchor(st.signer, f) for log in (st.events, st.audit) for f in log.files()]
    print(json.dumps(docs, indent=1))
    return 0


def cmd_check(args) -> int:
    from . import checks

    service = _service(args)
    results = []
    which = ["automation", "grounding", "storage", "export"] if args.which == "all" else [args.which]
    for w in which:
        if w == "automation":
            from .automation import check_automation
            results.append(check_automation(service, getattr(args, "date", None)))
        elif w == "grounding":
            results.append(checks.check_grounding(service))
        elif w == "storage":
            results.append(checks.check_storage(service))
        elif w == "export":
            scope = args.scope.split(",") if args.scope else None
            results.append(checks.check_export(service, scope))
        elif w == "receipts":
            import httpx

            if not (args.url and args.token_file and args.collection):
                print("receipts check needs --url, --token-file and --collection", file=sys.stderr)
                return 2
            token = Path(args.token_file).read_text().strip()
            with httpx.Client(base_url=args.url, verify=args.ca or True, timeout=30) as client:
                results.append(checks.check_receipts(client, token, args.collection))
    print(json.dumps(results, indent=1, default=str))
    return 0 if all(r["passed"] is not False for r in results) else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="keel")
    ap.add_argument("--root", help="override KEEL_ROOT")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the contract service")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_serve)

    admin = sub.add_parser("admin", help="bootstrap and break-glass operations (recorded as incidents)")
    asub = admin.add_subparsers(dest="admin_cmd", required=True)
    b = asub.add_parser("bootstrap", help="record the founding decision; runs once")
    b.add_argument("--founding-decision", required=True)
    b.set_defaults(fn=cmd_bootstrap)
    for name, fn, arg in (("revoke-credential", cmd_revoke_credential, "credential_id"),
                          ("issue-credential", cmd_issue_credential, "actor_id"),
                          ("enroll-human", cmd_enroll_human, "actor_id")):
        x = asub.add_parser(name, help=f"break-glass: {name.replace('-', ' ')}")
        x.add_argument(arg)
        x.add_argument("--operator", required=True)
        x.add_argument("--reason", required=True)
        x.set_defaults(fn=fn)
    a = asub.add_parser("anchor-chains", help="sign the event and audit chain heads (chain-head signing hook)")
    a.set_defaults(fn=cmd_anchor)

    c = sub.add_parser("check", help="integrity checks (RA §6)")
    c.add_argument("which", choices=["automation", "grounding", "storage", "export", "receipts", "all"])
    c.add_argument("--date", help="automation: report date YYYY-MM-DD (window is the previous UTC day)")
    c.add_argument("--scope", help="comma-separated collections for a scoped export check")
    c.add_argument("--url")
    c.add_argument("--token-file")
    c.add_argument("--collection")
    c.add_argument("--ca", help="CA bundle for the receipts check")
    c.set_defaults(fn=cmd_check)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
