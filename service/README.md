<!-- SPDX-License-Identifier: Apache-2.0 -->
# Keel contract service v0

The first runnable version of the Keel contract service: the Minimum Viable Keel contract of
[Keel RA v1.0 draft](../docs/reference-architecture.md) §13, implementing service contract `v1-draft` (RA §5).
It is a **proof-instance candidate, not a release**. Choices made where the RA leaves room are listed in
[DESIGN-NOTES.md](DESIGN-NOTES.md).

- Python 3.12+, FastAPI + uvicorn, pydantic v2, git via subprocess, **no database** (files only, RA §3).
- `keel` CLI: `serve`, `admin bootstrap`, break-glass `admin` commands, `check`.
- `keel-mcp`: restricted stdio MCP adapter for agent runtimes (RA §5.6).

## Layout

```
keel/            contract service (service.py is the core; api.py is the HTTP adapter)
  storage.py     repo/ (bare git, service-written), originals/, hash-chained events/ and audit/, secrets/
  model.py       System-zone definitions, read only from the service's own commits
  bootstrap.py   founding decision → first commit, first events, first human tokens
  exports.py     export bundle v1 and reconstruction
  intake.py      Keel Intake Package validation and import report
  checks.py      grounding, receipts, storage integrity, export reconstruction
keel_mcp/        MCP adapter (nine non-governance tools)
deploy/          systemd units and example configuration
examples/        example founding decision (fictional)
tests/           pytest suite
```

## Install on Ubuntu 24.04

Ubuntu 24.04 ships Python 3.12, which this service targets.

```bash
# 1. Packages and the service account (the only writer of KEEL_ROOT)
sudo apt update && sudo apt install -y python3.12 python3.12-venv git openssh-client
sudo useradd --system --home /var/lib/keel --shell /usr/sbin/nologin keel
sudo install -d -o keel -g keel -m 0700 /var/lib/keel
sudo install -d -m 0750 -g keel /etc/keel /etc/keel/tls

# 2. Code
sudo git clone <your copy of the keel repository> /opt/keel
cd /opt/keel/service
sudo python3.12 -m venv .venv
sudo .venv/bin/pip install --only-binary=:all: --require-hashes -r build-requirements.lock
sudo .venv/bin/pip install --only-binary=:all: --require-hashes -r requirements.lock
sudo .venv/bin/pip install --no-deps --no-build-isolation .

# 3. Signing key for commits and chain heads (required for production; unsigned mode requires explicit KEEL_DEVELOPMENT=1)
sudo -u keel install -d -m 0700 /var/lib/keel/secrets
sudo -u keel ssh-keygen -q -t ed25519 -N '' -C keel-service -f /var/lib/keel/secrets/signing_key

# 4. TLS: the contract is served only over TLS on a private network (RA §4.2).
#    With Tailscale, for example: sudo tailscale cert --cert-file /etc/keel/tls/keel.crt \
#        --key-file /etc/keel/tls/keel.key <host>.<tailnet>.ts.net
sudo chgrp keel /etc/keel/tls/keel.key && sudo chmod 0640 /etc/keel/tls/keel.key

# 5. Configuration: set KEEL_BIND_HOST to the host's Tailscale IP (tailscale ip -4)
sudo cp deploy/keel.env.example /etc/keel/keel.env && sudoedit /etc/keel/keel.env

# 6. Founding decision (RA §4.3). Write it with the governance layer; it holds no secrets.
cp examples/founding-decision.yaml /tmp/founding-decision.yaml && "$EDITOR" /tmp/founding-decision.yaml
sudo -u keel env $(grep -v '^#' /etc/keel/keel.env | xargs) \
    /opt/keel/service/.venv/bin/keel admin bootstrap --founding-decision /tmp/founding-decision.yaml
#    The first human tokens are printed ONCE. Hand each to its holder for their OS keychain; never put a
#    human token into an agent's configuration. Bootstrap refuses to run again.

# 7. Run
sudo cp deploy/keel.service deploy/keel-check.service deploy/keel-check.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now keel.service keel-check.timer
curl https://<host>.<tailnet>.ts.net/.well-known/keel
```

Then, through the contract: issue each agent runtime its own credential (`POST /v1/credentials`, a human with
a grant-issuing right), load the entity foundation, accept it, add 10–20 grounding questions by
`POST /v1/propose` on `keel://system/checks/grounding` + `POST /v1/accept`, and run `keel check all` and
`keel check receipts --url … --token-file … --collection …` before any agent answers on the entity's behalf.

## Operating

| Command | Purpose |
| --- | --- |
| `keel serve` | Run the contract service (TLS; explicit development permits loopback HTTP) |
| `keel admin bootstrap --founding-decision F` | Once, at provisioning |
| `keel admin revoke-credential ID --operator N --reason R` | Break-glass revocation (recorded as an incident) |
| `keel admin issue-credential ACTOR --operator N --reason R` | Break-glass recovery credential for a human (recorded as an incident) |
| `keel admin anchor-chains` | Chain-head signing hook: sign each day's event/audit chain head |
| `keel check grounding\|storage\|export\|all` | Server-side integrity checks (RA §6) |
| `keel check receipts --url U --token-file T --collection C` | Receipt check against the running service |

All other changes — roles, decision rights, collections, agent definitions, grounding questions — go through
`propose` + `accept`. Never edit `repo/` directly: a commit the service did not make confers nothing, is moved
aside to `refs/keel/foreign/…` and raises an incident.

## MCP adapter

```json
{"mcpServers": {"keel": {"command": "/opt/keel/service/.venv/bin/keel-mcp",
  "env": {"KEEL_URL": "https://<host>.<tailnet>.ts.net", "KEEL_TOKEN_FILE": "/home/agent/.config/keel/token"}}}}
```

The token file holds that runtime's own token, readable only by the agent's user.

## Tests

```bash
python3.12 -m venv .venv
.venv/bin/pip install --only-binary=:all: --require-hashes -r build-requirements.lock
.venv/bin/pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps --no-build-isolation -e .
.venv/bin/python -m pytest
```

Plain HTTP on `127.0.0.1` is allowed for tests only.

## License

Apache-2.0. See [../LICENSE](../LICENSE).

Production requires `KEEL_SIGNING_KEY`, TLS, and an owner-owned storage root with mode 0700.
`KEEL_DEVELOPMENT=1` explicitly permits unsigned storage and loopback HTTP for synthetic tests/development;
never use this flag with company data. With configured questions, failed, missing or stale grounding health blocks agent context disclosure.
Without questions health is unknown and first use remains available. Humans retain access under their grants.

Dependency locks include the existing direct pins, all installed runtime/test transitives, artifact SHA-256
hashes from the local pip cache, and pinned build tooling. Install with `--require-hashes`; build the local
project with `--no-deps --no-build-isolation` so an isolated builder cannot fetch unreviewed tooling.
The lock covers Linux/macOS Python 3.12 and later; adding a platform, extra or dependency requires a new
reviewed lock. This is reproducibility evidence, not a vulnerability audit.

Human rotation: `POST /v1/credentials` with the caller's own human `principal` revokes prior credentials.
Recovery: the subject starts `POST /v1/enrollments`, retaining the code privately. A distinct current
governance member approves `POST /v1/enrollments/{id}/approve` (no code or token is returned). The subject
redeems `POST /v1/enrollments/{id}/redeem` with `subject` and `enrollment_code`; the token is returned once.
Codes expire after 30 minutes. A subject who has lost every credential needs audited host-assisted
identity verification and `keel admin enroll-human`, which supplies only the subject's enrollment code;
normal governance approval and subject redemption still follow. Host token break-glass is a separate command.

Bootstrap writes a durable reservation before provisioning. An interrupted bootstrap stays closed for
explicit host diagnosis/recovery; it cannot be reopened by retrying the contract. Contract writes use a
fsynced undo journal, recovered under the common lock before further access. Existing unverified v0 logs
require an explicit migration; they are never silently authenticated on startup.
