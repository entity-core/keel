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
        self._verified_files = {}
        self._verified_records = []
        self._verified_head = GENESIS
        self._verified_ids = set()
        self._verified_generation = None
        self._verified_fingerprint = None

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
        self.store.journal_path(path, append=True)
        record["prev_hash"] = self.head()
        if authenticated:
            record["service_auth"] = self.authenticate_bytes(canonical_json(record))
        line = canonical_json(record)
        with open(path, "ab") as fh:
            fh.write(line + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = sha256_hex(line)
        self.invalidate_verification()
        if authenticated:
            self.store.secret_save(self.dir.name + "-checkpoint.json", self.checkpoint(len(self._verified_records) + 1, self._head))
        with path.open("rb") as fh:
            fh.seek(-len(line) - 1, os.SEEK_END)
            stored = fh.read(len(line))  # readback of only the new record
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
                self._verified_auth[cache_key] = True
            return valid
        key = bytes.fromhex(self.store.secret_load("ledger-key.json", ""))
        return hmac.compare_digest(hmac.new(key, data, "sha256").hexdigest(), auth.get("mac", ""))

    def checkpoint(self, count=None, head=None):
        if count is None:
            lines = [line for f in self.files() for line in f.read_bytes().splitlines()]
            count, head = len(lines), sha256_hex(lines[-1]) if lines else GENESIS
        payload = {"log": self.dir.name, "lines": count, "head": head}
        return dict(payload, service_auth=self.authenticate_bytes(canonical_json(payload)))

    def verify_authenticated(self):
        # One metadata check per coordinated operation; nested status lookups are O(1).
        generation = self.store._generation
        if self._verified_generation == generation:
            return []
        files = self.files()
        cp_path = self.store.secrets / (self.dir.name + "-checkpoint.json")
        def stamp(path):
            st = path.stat()
            return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        fingerprint = tuple((str(f), stamp(f)) for f in files) + ((str(cp_path), stamp(cp_path) if cp_path.exists() else None),)
        if fingerprint == self._verified_fingerprint:
            self._verified_generation = generation
            return []
        problems = []
        previous_files = list(self._verified_files)
        incremental = files[:len(previous_files)] == previous_files
        if previous_files and not incremental:
            return ["verified ledger file set changed"]
        records = list(self._verified_records) if incremental else []
        seen = set(self._verified_ids) if incremental else set()
        prev = self._verified_head if incremental else GENESIS
        verified_files = {}
        for f in files:
            old = self._verified_files.get(f) if incremental else None
            data = f.read_bytes()
            offset = old[0] if old else 0
            if old and (len(data) < offset or sha256_hex(data[:offset]) != old[1]):
                return ["verified ledger prefix changed"]
            for line in data[offset:].splitlines():
                try:
                    record = json.loads(line)
                    if canonical_json(record) != line or record.get("prev_hash") != prev:
                        problems.append("ledger chain invalid")
                    unsigned = dict(record)
                    auth = unsigned.pop("service_auth", None)
                    if not self.valid_auth(canonical_json(unsigned), auth):
                        problems.append("record authentication invalid")
                    ident = record.get("event_id") or record.get("audit_id")
                    if not ident or ident in seen:
                        problems.append("record replay")
                    seen.add(ident)
                    records.append(record)
                    prev = sha256_hex(line)
                except (ValueError, TypeError, AttributeError, KeelError):
                    problems.append("invalid authenticated record")
            verified_files[f] = (len(data), sha256_hex(data))
        try:
            cp = self.store.secret_load(self.dir.name + "-checkpoint.json", None)
            if cp is None:
                if records:
                    problems.append("checkpoint missing")
            else:
                cp = dict(cp)
                auth = cp.pop("service_auth", None)
                if not self.valid_auth(canonical_json(cp), auth):
                    problems.append("checkpoint authentication invalid")
                if cp.get("log") != self.dir.name or cp.get("lines") != len(records) or cp.get("head") != prev:
                    problems.append("authenticated tail mismatch")
        except (ValueError, TypeError, KeelError):
            problems.append("invalid checkpoint")
        if not problems:
            self._verified_files, self._verified_records = verified_files, records
            self._verified_ids, self._verified_head = seen, prev
            self._verified_fingerprint, self._verified_generation = fingerprint, generation
            self._head = prev
        return problems

    def invalidate_verification(self):
        self._verified_generation = None
        self._verified_fingerprint = None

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
        self.store.journal_path(existing)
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
        if r.is_symlink():
            raise KeelError(503, "unsafe_storage_root")
        if r.exists() and (not r.is_dir() or r.stat().st_uid != os.geteuid() or (r.stat().st_mode & 0o777) != 0o700):
            raise KeelError(503, "unsafe_storage_root")
        self.root = r
        self.repo = r / "repo"
        self.originals = r / "originals"
        self.derived = r / "derived"
        self.intake = r / "intake"
        self.secrets = r / "secrets"
        directories = (self.originals, self.originals / "sha256", self.originals / "meta",
                       r / "events", r / "audit", self.derived, self.intake, self.secrets)
        # Check every existing component before making any directories or changing permissions.
        for d in (self.repo, *directories):
            if d.is_symlink() or (d.exists() and (not d.is_dir() or d.stat().st_uid != os.geteuid() or d.stat().st_mode & 0o022)):
                raise KeelError(503, "unsafe_storage_directory")
        if not settings.signing_key and any((self.secrets / name).exists() for name in
                                            ("signing-required.json", "allowed_signers")):
            raise KeelError(503, "signing_required", "signed_store_requires_key")

        def create_private_directory(d):
            if d.exists():
                return
            create_private_directory(d.parent)
            d.mkdir(mode=0o700)
            os.chmod(d, 0o700)  # Only this call's new directories, even under restrictive umasks.

        for d in (r, *directories):
            create_private_directory(d)
        self.events = ChainLog(r / "events", "recorded_time")
        self.audit = ChainLog(r / "audit", "time")
        self.signer = Signer(settings.signing_key, self.secrets / "allowed_signers")
        self._lock = threading.RLock()
        self._depth = 0
        self._generation = 0
        self._transaction_entries = {}
        self._verified_commits = {}
        self._lockfile = None
        self._snapshots: dict[str, dict[str, bytes]] = {}
        with self.write_lock():
            if not settings.signing_key and any((self.secrets / name).exists() for name in
                                                ("signing-required.json", "allowed_signers")):
                raise KeelError(503, "signing_required", "signed_store_requires_key")
            if settings.signing_key:
                self.secret_save("signing-required.json", True)
            self.signer.ensure_allowed_signers()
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
                self._generation += 1
                # another process may have appended: forget cached chain heads
                self.events._head = None
                self.audit._head = None
                try:
                    self.recover_transaction()
                except BaseException:
                    fcntl.flock(self._lockfile, fcntl.LOCK_UN)
                    self._lockfile.close()
                    self._lockfile = None
                    raise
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
        self.journal_path(p)
        tmp = p.with_suffix(".tmp")
        self.journal_path(tmp)
        tmp.write_text(json.dumps(value, indent=1, sort_keys=True))
        os.chmod(tmp, 0o600)
        with tmp.open("rb") as fh:
            os.fsync(fh.fileno())
        tmp.replace(p)
        fsync_dir(p.parent)

    def begin_transaction(self, operation):
        journal = self.root / ".transaction"
        journal.mkdir(mode=0o700)
        self._transaction_entries = {}
        self._journal_save("operation", canonical_json(operation))
        fsync_dir(self.root)

    def _journal_save(self, name, data):
        journal = self.root / ".transaction"
        tmp = journal / (name + ".tmp")
        tmp.write_bytes(data)
        with tmp.open("rb") as fh:
            os.fsync(fh.fileno())
        tmp.replace(journal / name)
        fsync_dir(journal)

    def journal_path(self, path, *, append=False):
        """Durable undo before mutation. Immutable originals register creation only."""
        journal = self.root / ".transaction"
        if not journal.exists():
            return
        relative = str(path.relative_to(self.root))
        if relative in self._transaction_entries:
            return
        entry = {"path": relative, "exists": path.exists()}
        if path.exists():
            if path.is_relative_to(self.originals):
                raise RuntimeError("immutable originals cannot be journalled for overwrite")
            if append:
                entry["size"] = path.stat().st_size
            else:
                backup = str(len(self._transaction_entries)) + ".undo"
                self._journal_save(backup, path.read_bytes())
                entry["backup"] = backup
                entry["mode"] = path.stat().st_mode & 0o777
        self._transaction_entries[relative] = entry
        self._journal_save("entries", canonical_json(list(self._transaction_entries.values())))
        self.events.invalidate_verification()
        self.audit.invalidate_verification()

    def recover_transaction(self):
        journal = self.root / ".transaction"
        if not journal.exists():
            return
        if (journal / "operation").exists() and not (journal / "committed").exists():
            if any((journal / zone).is_dir() for zone in ("repo", "originals", "events", "audit", "intake", "derived", "secrets")):
                raise KeelError(503, "keel_blocked", "legacy_transaction_recovery_required")
            entries = json.loads((journal / "entries").read_bytes()) if (journal / "entries").exists() else []
            for entry in reversed(entries):
                path = self.root / entry["path"]
                if not entry["exists"]:
                    if path.is_dir():
                        shutil.rmtree(path)
                    else:
                        path.unlink(missing_ok=True)
                elif "size" in entry:
                    with path.open("r+b") as fh:
                        fh.truncate(entry["size"])
                        fh.flush()
                        os.fsync(fh.fileno())
                else:
                    tmp = path.with_name(path.name + ".recover")
                    tmp.write_bytes((journal / entry["backup"]).read_bytes())
                    tmp.chmod(entry["mode"])
                    with tmp.open("rb") as fh:
                        os.fsync(fh.fileno())
                    tmp.replace(path)
                self.sync_parents(path)
            self._snapshots = {}
            for log in (self.events, self.audit):
                log._head = None
                log._verified_files = {}
                log._verified_records = []
                log._verified_ids = set()
                log._verified_head = GENESIS
                log.invalidate_verification()
        self._transaction_entries = {}
        shutil.rmtree(journal)
        fsync_dir(self.root)

    def sync_parents(self, path):
        # Persist newly created directory links too; absent parents after a crash
        # need no undo, and must not prevent recovery of other entries.
        for parent in path.parents:
            if not parent.is_relative_to(self.root):
                break
            if parent.exists():
                fsync_dir(parent)

    def flush_effects(self):
        for entry in self._transaction_entries.values():
            path = self.root / entry["path"]
            if path.is_dir():
                paths = list(path.rglob("*")) + [path]
            else:
                paths = [path]
            for changed in paths:
                if changed.is_file():
                    with changed.open("rb") as fh:
                        os.fsync(fh.fileno())
                elif changed.is_dir():
                    fsync_dir(changed)
            self.sync_parents(path)
        fsync_dir(self.root)

    def finish_transaction(self):
        self.flush_effects()
        self._journal_save("committed", b"committed")
        self.recover_transaction()

    # ---- git
    def git(self, *args: str, input: bytes | None = None, env: dict | None = None) -> str:
        full_env = dict(os.environ, **(env or {}))
        r = subprocess.run(["git", "-c", "core.fsync=committed", "--git-dir", str(self.repo), *args], input=input, capture_output=True,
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
        self.journal_path(self.repo / "refs/heads/main")
        self.journal_path(self.secrets / "own-commits", append=True)
        self.journal_path(self.secrets / "trusted-head")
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
        commits = self.git("rev-list", *refs).splitlines()
        for sha in commits:
            if sha not in own:
                foreign.append(sha)
            elif self.signer.enabled:
                if sha not in self._verified_commits:
                    self._verified_commits[sha] = self.git("show", "-s", "--format=%G?", sha).strip() == "G"
                if not self._verified_commits[sha]:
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
            self.journal_path(p)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            self.journal_path(tmp)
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
        self.journal_path(p)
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
