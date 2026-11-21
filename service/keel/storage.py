# SPDX-License-Identifier: Apache-2.0
"""Storage conventions of RA §3: Git repository, originals, hash-chained logs, service-local secrets.

Only the contract service (and its CLI, running as the service account) writes here.
"""
from __future__ import annotations

import fcntl
import json
import hmac
import shutil
import re
import os
import subprocess
import tempfile
import threading
import warnings
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import Settings
from .util import canonical_json, sha256_hex, KeelError

GENESIS = "0" * 64
COMMITTER = ("Keel Service", "keel-service@localhost")
SIGNER_IDENTITY = "keel-service"


class UnsignedWarning(UserWarning):
    pass


# --------------------------------------------------------------------------- signing


class Signer:
    """SSH signing (ssh-keygen -Y) for commits and chain heads. Disabled when no key is configured."""

    def __init__(self, key: Path | None, allowed_signers: Path):
        self.key = key
        self.allowed_signers = allowed_signers
        if key is None:
            warnings.warn(
                "KEEL_SIGNING_KEY is not set: commits and chain heads are UNSIGNED. "
                "Foreign-commit detection falls back to the service's own commit list.",
                UnsignedWarning,
                stacklevel=2,
            )

    @property
    def enabled(self) -> bool:
        return self.key is not None

    def ensure_allowed_signers(self) -> None:
        if not self.enabled:
            return
        pub = Path(str(self.key) + ".pub").read_text().strip()
        self.allowed_signers.write_text(f"{SIGNER_IDENTITY} {pub}\n")

    def sign(self, data: bytes, namespace: str) -> str | None:
        if not self.enabled:
            return None
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "data"
            f.write_bytes(data)
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.key), "-n", namespace, str(f)],
                           check=True, capture_output=True)
            return (Path(tmp) / "data.sig").read_text()

    def verify(self, data: bytes, signature: str, namespace: str) -> bool:
        with tempfile.TemporaryDirectory() as tmp:
            sig = Path(tmp) / "sig"
            sig.write_text(signature)
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(self.allowed_signers), "-I", SIGNER_IDENTITY,
                                "-n", namespace, "-s", str(sig)], input=data, capture_output=True)
            return r.returncode == 0


# --------------------------------------------------------------------------- hash-chained JSONL


class ChainLog:
    """Append-only JSONL files under <dir>/YYYY/MM/DD.jsonl, hash-chained across days.

    Each line is the RFC 8785 form of a record that carries `prev_hash`, the SHA-256 of the previous line.
    """

    def __init__(self, directory: Path, time_field: str):
        self.dir = directory
        self.time_field = time_field
        self._head: str | None = None
        self._verified_auth: dict[str, bool] = {}

    def files(self) -> list[Path]:
        return sorted(self.dir.glob("[0-9][0-9][0-9][0-9]/[0-9][0-9]/[0-9][0-9].jsonl"))

    def head(self) -> str:
        if self._head is None:
            files = self.files()
            self._head = GENESIS
            for f in reversed(files):
                lines = f.read_bytes().splitlines()
                if lines:
                    self._head = sha256_hex(lines[-1])
                    break
        return self._head

    def append(self, record: dict, *, authenticated=False) -> tuple[Path, bytes]:
        """Append; returns (file, stored line bytes) read back from disk. Caller holds the write lock."""
        if authenticated and self.verify_authenticated():
            raise KeelError(503, "keel_blocked", "ledger_integrity_failed")
        when = datetime.fromisoformat(record[self.time_field].replace("Z", "+00:00"))
        path = self.dir / when.strftime("%Y/%m/%d.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        record["prev_hash"] = self.head()
        if authenticated:
            record["service_auth"] = self.authenticate_bytes(canonical_json(record))
        line = canonical_json(record)
        with open(path, "ab") as fh:
            fh.write(line + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = sha256_hex(line)
        if authenticated:
            self.store.secret_save(self.dir.name + "-checkpoint.json", self.checkpoint())
        stored = path.read_bytes().splitlines()[-1]  # readback
        return path, stored

    def authenticate_bytes(self, data):
        key = bytes.fromhex(self.store.secret_load("ledger-key.json", ""))
        mac = hmac.new(key, data, "sha256").hexdigest()
        return {"mac": mac, "signature": self.store.signer.sign(data, "keel-ledger")}

    def valid_auth(self, data, auth):
        if not isinstance(auth, dict):
            return False
        if self.store.signer.enabled:
            cache_key = sha256_hex(data + canonical_json(auth))
            if cache_key in self._verified_auth:
                return self._verified_auth[cache_key]
            valid = bool(auth.get("signature")) and self.store.signer.verify(data, auth["signature"], "keel-ledger")
            if valid:
                if len(self._verified_auth) >= 4096:
                    self._verified_auth.clear()
                self._verified_auth[cache_key] = True
            return valid
        key = bytes.fromhex(self.store.secret_load("ledger-key.json", ""))
        return hmac.compare_digest(hmac.new(key, data, "sha256").hexdigest(), auth.get("mac", ""))

    def checkpoint(self):
        lines = [line for f in self.files() for line in f.read_bytes().splitlines()]
        payload = {"log": self.dir.name, "lines": len(lines), "head": sha256_hex(lines[-1]) if lines else GENESIS}
        return dict(payload, service_auth=self.authenticate_bytes(canonical_json(payload)))

    def verify_authenticated(self):
        problems = self.verify()
        lines = [line for f in self.files() for line in f.read_bytes().splitlines()]
        seen = set()
        for line in lines:
            try:
                record = json.loads(line)
                auth = record.pop("service_auth", None)
                if not self.valid_auth(canonical_json(record), auth):
                    problems.append("record authentication invalid")
                ident = record.get("event_id") or record.get("audit_id")
                if ident in seen:
                    problems.append("record replay")
                seen.add(ident)
            except (ValueError, TypeError, KeelError):
                problems.append("invalid authenticated record")
        try:
            cp = self.store.secret_load(self.dir.name + "-checkpoint.json", None)
        except (ValueError, TypeError):
            cp = None
            problems.append("invalid checkpoint")
        if cp is None:
            if lines:
                problems.append("checkpoint missing")
        elif not isinstance(cp, dict):
            problems.append("invalid checkpoint")
        else:
            auth = cp.pop("service_auth", None)
            if not self.valid_auth(canonical_json(cp), auth):
                problems.append("checkpoint authentication invalid")
            if cp.get("lines") != len(lines) or cp.get("head") != (sha256_hex(lines[-1]) if lines else GENESIS):
                problems.append("authenticated tail mismatch")
        return problems

    def records(self) -> Iterator[dict]:
        for f in self.files():
            for line in f.read_bytes().splitlines():
                if line:
                    yield json.loads(line)

    def verify(self) -> list[str]:
        """Return a list of problems; empty means the chain verifies."""
        problems, prev = [], GENESIS
        for f in self.files():
            for n, line in enumerate(f.read_bytes().splitlines(), 1):
                try:
                    rec = json.loads(line)
                except ValueError:
                    problems.append(f"{f.relative_to(self.dir)}:{n}: not JSON")
                    prev = sha256_hex(line)
                    continue
                if not isinstance(rec, dict):
                    problems.append(f"{f.relative_to(self.dir)}:{n}: not an object")
                    prev = sha256_hex(line)
                    continue
                try:
                    canonical = canonical_json(rec)
                except KeelError:
                    canonical = None
                if canonical != line:
                    problems.append(f"{f.relative_to(self.dir)}:{n}: not canonical")
                if rec.get("prev_hash") != prev:
                    problems.append(f"{f.relative_to(self.dir)}:{n}: prev_hash mismatch")
                prev = sha256_hex(line)
        return problems

    def anchor(self, signer: Signer, day: Path) -> dict:
        """Chain-head signing hook: write <DD>.head.json with the day's last-line hash and a signature."""
        if self.verify() or self.verify_anchors(signer, require_completed=False) or self.verify_authenticated():
            raise KeelError(503, "keel_blocked", "anchor_integrity_failed")
        completed = str(day.relative_to(self.dir)) < datetime.now(timezone.utc).strftime("%Y/%m/%d.jsonl")
        existing = day.with_suffix(".final.json" if completed else ".head.json")
        if existing.exists():
            return json.loads(existing.read_bytes())
        lines = day.read_bytes().splitlines()
        head = sha256_hex(lines[-1]) if lines else GENESIS
        payload = {"file": str(day.relative_to(self.dir)), "lines": len(lines), "head": head}
        doc = dict(payload, signature=signer.sign(canonical_json(payload), "keel-chain-head"))
        with existing.open("xb") as fh:
            fh.write(canonical_json(doc))
            fh.flush()
            os.fsync(fh.fileno())
        fsync_dir(day.parent)
        return doc

    def verify_anchors(self, signer: Signer, require_completed=True) -> list[str]:
        problems = []
        if require_completed:
            today = datetime.now(timezone.utc).strftime("%Y/%m/%d.jsonl")
            for day in self.files():
                if str(day.relative_to(self.dir)) < today and not day.with_suffix(".final.json").exists():
                    problems.append("completed day anchor missing")
        for anchor in sorted(list(self.dir.glob("*/*/*.head.json")) + list(self.dir.glob("*/*/*.final.json"))):
            try:
                doc = json.loads(anchor.read_bytes())
                relative = Path(doc["file"])
                if relative.is_absolute() or ".." in relative.parts or not re.fullmatch(r"[0-9]{4}/[0-9]{2}/[0-9]{2}\.jsonl", str(relative)):
                    raise ValueError()
                day = self.dir / relative
                lines = day.read_bytes().splitlines() if day.exists() else []
                n = doc["lines"]
                if type(n) is not int or n < 0:
                    raise ValueError()
                if (len(lines) < n or (sha256_hex(lines[n - 1]) if n else GENESIS) != doc["head"] or
                    (anchor.name.endswith(".final.json") and len(lines) != n)):
                    problems.append(f"{doc['file']}: anchored head does not match")
                sig = doc.get("signature")
                payload = {k: doc[k] for k in ("file", "lines", "head")}
                if signer.enabled and not sig:
                    problems.append(f"{doc['file']}: anchor signature missing")
                if sig and not signer.verify(canonical_json(payload), sig, "keel-chain-head"):
                    problems.append(f"{doc['file']}: anchor signature invalid")
            except (ValueError, TypeError, KeyError, OSError):
                problems.append("invalid anchor")
        return problems


# --------------------------------------------------------------------------- store


class Store:
    def __init__(self, settings: Settings):
        self.settings = settings
        r = settings.root
        if not settings.signing_key and not settings.development:
            raise KeelError(503, "signing_required")
        if r.exists() and (not r.is_dir() or r.is_symlink() or r.stat().st_uid != os.geteuid() or (r.stat().st_mode & 0o777) != 0o700):
            raise KeelError(503, "unsafe_storage_root")
        r.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root = r
        self.repo = r / "repo"
        self.originals = r / "originals"
        self.derived = r / "derived"
        self.intake = r / "intake"
        self.secrets = r / "secrets"
        for d in (self.originals / "sha256", self.originals / "meta", r / "events", r / "audit", self.derived,
                  self.intake, self.secrets):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.secrets, 0o700)
        for d in (self.repo, self.originals, self.originals / "meta", self.originals / "sha256", r / "events", r / "audit", self.derived, self.intake, self.secrets):
            if d.exists() and (d.is_symlink() or d.stat().st_uid != os.geteuid() or d.stat().st_mode & 0o022):
                raise KeelError(503, "unsafe_storage_directory")
        self.events = ChainLog(r / "events", "recorded_time")
        self.audit = ChainLog(r / "audit", "time")
        self.signer = Signer(settings.signing_key, self.secrets / "allowed_signers")
        self._lock = threading.RLock()
        self._depth = 0
        self._lockfile = None
        self._snapshots: dict[str, dict[str, bytes]] = {}
        self.signer.ensure_allowed_signers()
        if not (self.secrets / "ledger-key.json").exists():
            with self.write_lock():
                if not (self.secrets / "ledger-key.json").exists():
                    self.secret_save("ledger-key.json", os.urandom(32).hex())
        for log in (self.events, self.audit):
            log.store = self

    # ---- locking: one writer across threads and processes (service + CLI)
    @contextmanager
    def write_lock(self):
        with self._lock:
            if self._depth == 0:
                self._lockfile = open(self.secrets / ".write.lock", "w")
                fcntl.flock(self._lockfile, fcntl.LOCK_EX)
                # another process may have appended: forget cached chain heads
                self.events._head = None
                self.audit._head = None
                self.recover_transaction()
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0:
                    fcntl.flock(self._lockfile, fcntl.LOCK_UN)
                    self._lockfile.close()

    # ---- secrets store (service-local JSON files, never in Git or exports)
    def secret_load(self, name: str, default: Any) -> Any:
        p = self.secrets / name
        return json.loads(p.read_text()) if p.exists() else default

    def secret_save(self, name: str, value: Any) -> None:
        p = self.secrets / name
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(value, indent=1, sort_keys=True))
        os.chmod(tmp, 0o600)
        with tmp.open("rb") as fh:
            os.fsync(fh.fileno())
        tmp.replace(p)
        fsync_dir(p.parent)

    _transaction_zones = ("repo", "originals", "events", "audit", "intake", "derived", "secrets")

    def begin_transaction(self, operation):
        journal = self.root / ".transaction"
        journal.mkdir(mode=0o700)
        for zone in self._transaction_zones:
            source = self.root / zone
            if source.exists():
                shutil.copytree(source, journal / zone, ignore=shutil.ignore_patterns(".write.lock"))
        for path in journal.rglob("*"):
            if path.is_file():
                with path.open("rb") as fh:
                    os.fsync(fh.fileno())
            elif path.is_dir():
                fsync_dir(path)
        (journal / "operation").write_bytes(canonical_json(operation))
        with (journal / "operation").open("rb") as fh:
            os.fsync(fh.fileno())
        fsync_dir(journal)
        fsync_dir(self.root)

    def recover_transaction(self):
        journal = self.root / ".transaction"
        if not journal.exists():
            return
        if (journal / "operation").exists() and not (journal / "committed").exists():
            # Idempotent recovery: keep the immutable undo snapshot until all zones are restored.
            for zone in self._transaction_zones:
                target, backup = self.root / zone, journal / zone
                if zone == "secrets":
                    for path in target.iterdir():
                        if path.name != ".write.lock":
                            path.unlink()
                    if backup.exists():
                        shutil.copytree(backup, target, dirs_exist_ok=True)
                else:
                    if target.exists():
                        shutil.rmtree(target)
                    if backup.exists():
                        shutil.copytree(backup, target)
            self._snapshots = {}
            self.events._head = self.audit._head = None
        self.flush_effects()
        shutil.rmtree(journal)
        fsync_dir(self.root)

    def flush_effects(self):
        for zone in self._transaction_zones:
            base = self.root / zone
            if not base.exists():
                continue
            for path in base.rglob("*"):
                if path.is_file() and path.name != ".write.lock":
                    with path.open("rb") as fh:
                        os.fsync(fh.fileno())
                elif path.is_dir():
                    fsync_dir(path)
            fsync_dir(base)
        fsync_dir(self.root)

    def finish_transaction(self):
        journal = self.root / ".transaction"
        self.flush_effects()
        (journal / "committed").write_bytes(b"committed")
        with (journal / "committed").open("rb") as fh:
            os.fsync(fh.fileno())
        fsync_dir(journal)
        shutil.rmtree(journal)
        fsync_dir(self.root)

    # ---- git
    def git(self, *args: str, input: bytes | None = None, env: dict | None = None) -> str:
        full_env = dict(os.environ, **(env or {}))
        r = subprocess.run(["git", "--git-dir", str(self.repo), *args], input=input, capture_output=True,
                           env=full_env)
        if r.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: {r.stderr.decode(errors='replace')}")
        return r.stdout.decode()

    def repo_exists(self) -> bool:
        return (self.repo / "HEAD").exists()

    def init_repo(self) -> None:
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.repo)], check=True)
        self.configure_repo()

    def configure_repo(self) -> None:
        self.git("config", "gpg.format", "ssh")
        self.git("config", "gpg.ssh.allowedSignersFile", str(self.signer.allowed_signers))
        if self.signer.enabled:
            self.git("config", "user.signingkey", str(self.signer.key))
            self.signer.ensure_allowed_signers()

    def trusted_head(self) -> str | None:
        p = self.secrets / "trusted-head"
        return p.read_text().strip() if p.exists() else None

    def own_commits(self) -> set[str]:
        p = self.secrets / "own-commits"
        return set(p.read_text().split()) if p.exists() else set()

    def branch_head(self) -> str | None:
        try:
            return self.git("rev-parse", "--verify", "-q", "refs/heads/main").strip() or None
        except RuntimeError:
            return None

    def snapshot(self, head: str | None = None) -> dict[str, bytes]:
        """All files of the trusted head (never the branch tip, never a working tree)."""
        head = head or self.trusted_head()
        if head is None:
            return {}
        if head not in self._snapshots:
            listing = self.git("ls-tree", "-r", "-z", head)
            entries = [e.split("\t", 1) for e in listing.split("\0") if e]
            shas = [meta.split()[2] for meta, _ in entries]
            files: dict[str, bytes] = {}
            if shas:
                r = subprocess.run(["git", "--git-dir", str(self.repo), "cat-file", "--batch"],
                                   input="\n".join(shas).encode() + b"\n", capture_output=True, check=True)
                out, pos = r.stdout, 0
                for (_, path) in entries:
                    nl = out.index(b"\n", pos)
                    size = int(out[pos:nl].split()[2])
                    files[path] = out[nl + 1: nl + 1 + size]
                    pos = nl + 1 + size + 1
            self._snapshots = {head: files}
        return self._snapshots[head]

    def commit(self, changes: dict[str, bytes | None], message: str) -> str:
        """One commit on top of the trusted head. `None` deletes a path. Caller holds the write lock."""
        from .service import scan_for_secrets
        if any(scan_for_secrets(data) for data in changes.values() if data is not None) or scan_for_secrets(message.encode()):
            raise KeelError(422, "refused_by_policy", "credential_material")
        base = self.trusted_head()
        env = {"GIT_AUTHOR_NAME": COMMITTER[0], "GIT_AUTHOR_EMAIL": COMMITTER[1],
               "GIT_COMMITTER_NAME": COMMITTER[0], "GIT_COMMITTER_EMAIL": COMMITTER[1]}
        with tempfile.TemporaryDirectory() as tmp:
            env["GIT_INDEX_FILE"] = str(Path(tmp) / "index")
            if base:
                self.git("read-tree", base, env=env)
            for path, data in changes.items():
                if data is None:
                    self.git("update-index", "--force-remove", path, env=env)
                else:
                    blob = self.git("hash-object", "-w", "--stdin", input=data).strip()
                    self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", env=env)
            tree = self.git("write-tree", env=env).strip()
        args = ["commit-tree", tree, "-m", message]
        if base:
            args += ["-p", base]
        if self.signer.enabled:
            args.append("-S")
        sha = self.git(*args, env=env).strip()
        self.git("update-ref", "refs/heads/main", sha)
        with open(self.secrets / "own-commits", "a") as fh:
            fh.write(sha + "\n")
        (self.secrets / "trusted-head").write_text(sha + "\n")
        return sha

    def foreign_commits(self) -> list[str]:
        """Commits reachable from any branch/tag that the service did not make (or did not validly sign)."""
        own = self.own_commits()
        refs = [r for r in self.git("for-each-ref", "--format=%(refname)", "refs/heads", "refs/tags").split() if r]
        if not refs:
            return []
        foreign = []
        for line in self.git("rev-list", "--format=%H %G?", *refs).splitlines():
            if line.startswith("commit "):
                continue
            sha, status = line.split()
            if sha not in own or (self.signer.enabled and status != "G"):
                foreign.append(sha)
        return foreign

    def quarantine_foreign_tip(self) -> list[str]:
        """If the branch tip is not the trusted head, keep the foreign commits as evidence and reset the branch."""
        tip, trusted = self.branch_head(), self.trusted_head()
        if trusted is None or tip == trusted:
            return []
        foreign = [c for c in self.foreign_commits()]
        if tip:
            self.git("update-ref", f"refs/keel/foreign/{tip}", tip)
        self.git("update-ref", "refs/heads/main", trusted)
        return foreign or ([tip] if tip else [])

    # ---- originals (content addressed)
    def original_path(self, sha: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise KeelError(404, "not_found")
        if (self.originals / "sha256").is_symlink():
            raise KeelError(404, "not_found")
        path = self.originals / "sha256" / sha[:2] / sha[2:4] / sha
        if not path.resolve().is_relative_to((self.originals / "sha256").resolve()):
            raise KeelError(404, "not_found")
        return path

    def put_original(self, data: bytes) -> tuple[str, bytes]:
        sha = sha256_hex(data)
        p = self.original_path(sha)
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_bytes(data)
            with tmp.open("rb") as fh:
                os.fsync(fh.fileno())
            tmp.replace(p)
            fsync_dir(p.parent)
            os.chmod(p, 0o444)
        return sha, p.read_bytes()

    def put_original_meta(self, meta: dict) -> None:
        p = self.originals / "meta" / f"{meta['id']}.json"
        if p.exists():
            raise RuntimeError("original metadata is write-once")
        p.write_bytes(canonical_json(meta))
        os.chmod(p, 0o444)

    def original_meta(self, ident: str) -> dict | None:
        if not re.fullmatch(r"or_[A-Za-z0-9_-]+", ident):
            raise KeelError(404, "not_found")
        if (self.originals / "meta").is_symlink():
            raise KeelError(404, "not_found")
        p = self.originals / "meta" / f"{ident}.json"
        if p.is_symlink() or not p.resolve().is_relative_to((self.originals / "meta").resolve()):
            raise KeelError(404, "not_found")
        return json.loads(p.read_bytes()) if p.exists() else None

    def all_original_meta(self) -> list[dict]:
        return [json.loads(p.read_bytes()) for p in sorted((self.originals / "meta").glob("*.json"))]

    def scrub_originals(self) -> list[str]:
        problems = []
        for p in (self.originals / "sha256").glob("*/*/*"):
            if p.suffix == ".tmp":
                continue
            if sha256_hex(p.read_bytes()) != p.name:
                problems.append(f"original {p.name[:12]}… does not match its content hash")
        for meta in self.all_original_meta():
            if not self.original_path(meta["sha256"]).exists():
                problems.append(f"original {meta['id']} is missing its content")
        return problems


def utc_day(ts: str) -> str:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y/%m/%d")


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
