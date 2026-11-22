# SPDX-License-Identifier: Apache-2.0
"""Second verifier round: availability, authority and nonvacuous regression coverage."""
import json
import os
import subprocess
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from keel import checks
from keel.api import create_app
from keel.bootstrap import bootstrap
from keel.config import Settings
from keel.exports import build_export
from keel.service import Service
from keel.util import KeelError, utc_now


def test_round2_scale_1000_originals(keel, capsys):
    st = keel.service.store
    # Real immutable objects and authenticated acceptance records; exclude fixture loading from timings.
    with st.write_lock():
        for n in range(1000):
            data = f'scale canary document {n}'.encode()
            sha, _ = st.put_original(data)
            ident = f'or_scale_{n}'
            st.put_original_meta({'id': ident, 'sha256': sha, 'collection': 'col_product',
                'sensitivity': 'internal', 'media_type': 'text/plain', 'size': len(data), 'source': {},
                'origin': 'external_untrusted'})
            keel.service.emit('item_accepted', None, None, target_ref=f'keel://originals/{ident}')
    # Restart verifies every record once; subsequent status resolutions reuse that checkpoint.
    keel.app = create_app(keel.settings)
    keel.service = keel.app.state.service
    keel.client = TestClient(keel.app)
    assert len(keel.service.status_index()) == 1000
    start = time.perf_counter()
    response = keel.post('/v1/retrieve', keel.a, {'question': 'scale canary', 'purpose': 'scale test'})
    assert response.status_code == 200, response.text
    retrieved = response.json()
    retrieve_seconds = time.perf_counter() - start
    start = time.perf_counter()
    response = keel.get('/v1/items', keel.a, limit=1000)
    assert response.status_code == 200, response.text
    listed = response.json()
    list_seconds = time.perf_counter() - start
    assert retrieved['results'] and len(listed['items']) == 1000
    with capsys.disabled():
        print(f'\nSCALE 1000: retrieve={retrieve_seconds:.6f}s list={list_seconds:.6f}s')
    assert retrieve_seconds < 1
    assert list_seconds < 1


def test_round2_journal_cost_independent_of_original_bytes(keel, monkeypatch):
    st = keel.service.store
    def measured_write():
        copied = []
        original = st._journal_save
        def save(name, data):
            if name.endswith('.undo'):
                copied.append(len(data))
            return original(name, data)
        monkeypatch.setattr(st, '_journal_save', save)
        start = time.perf_counter()
        with st.write_lock():
            st.begin_transaction({'operation': 'bounded-write'})
            st.secret_save('cost-probe.json', {'constant': True})
            st.finish_transaction()
        elapsed = time.perf_counter() - start
        monkeypatch.setattr(st, '_journal_save', original)
        return copied, elapsed
    st.secret_save('cost-probe.json', {'constant': True})
    before, small = measured_write()
    # 128 MiB of immutable originals; journal must neither read nor copy existing blobs.
    with st.write_lock():
        for n in range(16):
            st.put_original(bytes([n]) * (8 * 1024 * 1024))
    original_read = __import__('pathlib').Path.read_bytes
    def no_original_reads(path):
        assert not path.is_relative_to(st.originals), 'transaction read an existing original'
        return original_read(path)
    monkeypatch.setattr('pathlib.Path.read_bytes', no_original_reads)
    after, large = measured_write()
    assert before == after and sum(after) < 100
    assert large < max(.1, small * 5)


@pytest.mark.parametrize('dimension', ['source', 'digest'])
def test_round2_failed_auth_budgets_are_independent(keel, dimension):
    service = Service(replace(keel.settings, rate_limit_per_minute=3, auth_failure_incident_threshold=2))
    for n in range(3):
        token = f'invalid-{n}' if dimension == 'source' else 'invalid'
        source = 'attacker' if dimension == 'source' else f'host-{n}'
        with pytest.raises(KeelError) as exc:
            service.authenticate(token, 'rq_bad', source)
        assert exc.value.status == 401
    with pytest.raises(KeelError) as exc:
        service.authenticate('another' if dimension == 'source' else 'invalid', 'rq_bad',
                             'attacker' if dimension == 'source' else 'another-host')
    assert exc.value.status == 429
    assert service.authenticate(keel.a, 'rq_valid', 'attacker').actor_id == 'act_founder_a'
    with pytest.raises(KeelError) as exc:
        service.authenticate('fresh-invalid', 'rq_bad', 'fresh-host')
    assert exc.value.status == 401


def test_round2_403_same_key_succeeds_after_grant(keel):
    body = {'item': 'retryable board document', 'collection': 'col_board'}
    refused = keel.post('/v1/ingest', keel.agent, body, key='retry-after-grant')
    assert refused.status_code == 403
    grant = keel.post('/v1/grants', keel.b, {'actor': 'agt_research_a', 'purpose': 'board test',
        'operations': ['read', 'ingest'], 'data_classes': ['board_material'], 'max_sensitivity': 'confidential',
        'expires_at': '2027-06-01T00:00:00Z'})
    assert grant.status_code == 200, grant.text
    assert keel.post('/v1/ingest', keel.agent, body, key='retry-after-grant').status_code == 200


@pytest.mark.parametrize('status', [403, 422, 503, 500])
def test_round2_errors_are_not_cached(keel, status):
    p = keel.service.authenticate(keel.a, 'rq_test')
    def refused():
        raise KeelError(status, 'test_refusal')
    with pytest.raises(KeelError):
        keel.service.idempotent(p, 'test', 'retry-key', b'', refused)
    assert keel.service.idempotent(p, 'test', 'retry-key', b'', lambda: {'ok': True}) == {'ok': True}


def test_round2_agent_credential_cannot_borrow_owner_authority(keel):
    board = keel.post('/v1/ingest', keel.a, {'item': 'private board material', 'collection': 'col_board'}).json()['refs'][0]
    grant = keel.post('/v1/grants', keel.b, {'actor': 'agt_research_a', 'purpose': 'board test',
        'operations': ['read'], 'data_classes': ['board_material'], 'max_sensitivity': 'confidential',
        'expires_at': '2027-06-01T00:00:00Z'})
    assert grant.status_code == 200, grant.text
    own = keel.service.model().grants_for('act_founder_b')[0]
    narrowed = dict(own.raw, data_classes=['product_knowledge'])
    assert keel.change_system('keel://system/grant/' + own.id, narrowed, acceptor=keel.a).status_code == 200
    assert keel.get('/v1/items/' + board, keel.b).status_code == 404
    refused = keel.post('/v1/credentials', keel.b, {'principal': 'agt_research_a'})
    assert refused.status_code == 403 and refused.json()['reason_code'] == 'grant_exceeds_issuer'
    # The definition's owner can still issue; a peer with complete coverage can too.
    assert keel.post('/v1/credentials', keel.a, {'principal': 'agt_research_a'}).status_code == 200


def test_round2_failed_grounding_blocks_only_agents(keel):
    original = keel.post('/v1/ingest', keel.a, {'item': 'human accessible', 'collection': 'col_product'}).json()['refs'][0]
    assert keel.change_system('keel://system/checks/grounding', {'questions': [
        {'id': 'q_failed', 'question': 'canary', 'expected_refs': ['keel://originals/or_missing']}]}).status_code == 200
    assert checks.check_grounding(keel.service)['passed'] is False
    rights = [dict(r) for r in keel.service.model().decision_rights]
    for r in rights:
        if r['kind'] in ('system', 'audit'):
            r['holders'] = ['act_founder_a']
    assert keel.change_system('keel://system/decision-rights', {'decision_rights': rights}, acceptor=keel.a).status_code == 200
    assert keel.get('/v1/items/' + original, keel.b).status_code == 200
    assert keel.get('/v1/items/' + original, keel.agent).status_code == 503


def test_round2_no_questions_health_unknown_allows_first_use(keel):
    assert checks.check_grounding(keel.service)['passed'] is None
    assert keel.get('/v1/status', keel.agent).json()['functions']['retrieval']['healthy'] == 'unknown'
    assert keel.post('/v1/retrieve', keel.agent, {'question': 'first use', 'purpose': 'test'}).status_code == 200


def test_round2_redeem_strict_limit_and_discovery(keel):
    discovery = keel.get('/.well-known/keel', keel.a).json()
    assert discovery['endpoints']['enrollment_redeem'] == '/v1/enrollments/{id}/redeem'
    statuses = [keel.client.post('/v1/enrollments/en_missing/redeem', json={
        'subject': 'act_founder_a', 'enrollment_code': f'invalid-{n}'}).status_code for n in range(20)]
    assert statuses[5:] == [429] * 15
    assert keel.get('/v1/whoami', keel.a).status_code == 200


def test_round2_signed_verification_incremental_and_midnight_export(tmp_path, founding_bytes, monkeypatch):
    key = tmp_path / 'key'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    settings = Settings(root=tmp_path / 'signed', signing_key=key)
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    monkeypatch.setattr('keel.service.utc_now', lambda: yesterday)
    service = Service(settings)
    bootstrap(service, founding_bytes)
    st = service.store
    assert st.foreign_commits() == []
    calls = []
    git = st.git
    def tracked(*args, **kwargs):
        if args[:1] == ('show',) and '--format=%G?' in args:
            calls.append(args[-1])
        return git(*args, **kwargs)
    monkeypatch.setattr(st, 'git', tracked)
    with st.write_lock():
        st.commit({'system/terms.md': b'incremental signed change'}, 'signed test change')
    assert st.foreign_commits() == [] and len(calls) == 1
    assert st.foreign_commits() == [] and len(calls) == 1
    verifies = []
    verify = st.signer.verify
    def counted(data, signature, namespace):
        verifies.append(namespace)
        return verify(data, signature, namespace)
    monkeypatch.setattr(st.signer, 'verify', counted)
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    monkeypatch.setattr('keel.service.utc_now', lambda: yesterday)
    service.emit('item_received', None, None)
    with st.write_lock():
        assert st.events.verify_authenticated() == []
        before = len(verifies)
        for _ in range(20):
            service.status_index()
        assert len(verifies) == before
    assert any('missing' in p for p in st.events.verify_anchors(st.signer))
    monkeypatch.setattr('keel.service.utc_now', utc_now)
    build_export(service, tmp_path / 'export', None, True, 'midnight catchup', {})
    assert st.events.verify_anchors(st.signer) == []


def test_round2_git_commit_crash_recovery(keel):
    script = '''
import os, sys
from pathlib import Path
from keel.service import Service
from keel.config import Settings
from keel.util import canonical_json
s = Service(Settings(root=Path(sys.argv[1]), development=True))
p = s.authenticate(sys.argv[2], 'rq_crash')
commit = s.store.commit
def crash(*args, **kwargs):
    commit(*args, **kwargs)
    os._exit(77)
s.store.commit = crash
body = {'collection': 'col_product', 'content': 'one recoverable proposal'}
s.idempotent(p, 'POST /v1/knowledge', 'git-crash-key', canonical_json(body),
    lambda: s.knowledge_create(p, body, 'rq_crash', 'git-crash-key'))
'''
    result = subprocess.run([os.sys.executable, '-c', script, str(keel.settings.root), keel.a])
    assert result.returncode == 77
    body = {'collection': 'col_product', 'content': 'one recoverable proposal'}
    response = keel.post('/v1/knowledge', keel.a, body, key='git-crash-key')
    assert response.status_code == 200, response.text
    assert len(keel.service.model().knowledge_objects()) == 0  # still a proposal
    assert len(keel.service.model().proposals()) == 1
    assert keel.service.store.events.verify_authenticated() == []
    assert keel.service.store.foreign_commits() == []
    assert keel.post('/v1/knowledge', keel.a, body, key='git-crash-key').json()['event_id'] == response.json()['event_id']


@pytest.mark.parametrize('attack', ['rewrite', 'truncate', 'replay', 'forged'])
def test_round2_warm_status_cache_detects_tampering(keel, attack):
    keel.service.status_index()
    path = keel.service.store.events.files()[-1]
    before = path.stat()
    lines = path.read_bytes().splitlines()
    if attack == 'truncate':
        lines.pop()
    elif attack == 'rewrite':
        lines[0] = lines[0].replace(b'decision_approved', b'decision_rejected')
    elif attack == 'replay':
        lines.append(lines[-1])
    else:
        lines.append(b'{"event_type":"item_accepted","event_id":"ev_forged"}')
    path.write_bytes(b'\n'.join(lines) + b'\n')
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(KeelError, match='keel_blocked'):
        keel.service.status_index()


def test_round2_first_round_error_cache_can_retry(keel):
    from keel.util import sha256_hex
    p = keel.service.authenticate(keel.a, 'rq_test')
    index_key = sha256_hex(f'{p.caller_id}\ntest\nold-failed-key'.encode())
    index = keel.service.store.secret_load('idempotency.json', {})
    index[index_key] = {'status': 403, 'body_sha256': sha256_hex(b''),
                        'response': {'error': 'outside_grant', 'reason_code': 'no_ingest_grant'}}
    keel.service.store.secret_save('idempotency.json', index)
    assert keel.service.idempotent(p, 'test', 'old-failed-key', b'', lambda: {'ok': True}) == {'ok': True}


def test_round2_recovery_when_new_parent_directory_is_lost(keel):
    st = keel.service.store
    path = st.originals / 'sha256' / 'new-parent' / 'uncommitted-blob'
    with st.write_lock():
        st.begin_transaction({'operation': 'lost-directory-crash'})
        st.journal_path(path)
        # Emulate a crash before this newly created directory link reaches disk.
        st.recover_transaction()
    assert not (st.root / '.transaction').exists()
    assert st.events.verify_authenticated() == []


def test_round2_legacy_snapshot_journal_is_not_silently_discarded(keel):
    journal = keel.settings.root / '.transaction'
    journal.mkdir()
    (journal / 'operation').write_text('{}')
    (journal / 'originals').mkdir()
    with pytest.raises(KeelError, match='keel_blocked') as exc:
        with keel.service.store.write_lock():
            pass
    assert exc.value.reason_code == 'legacy_transaction_recovery_required'
    assert (journal / 'originals').exists()
    assert keel.service.store._lockfile is None


def test_store_creates_private_directories_under_permissive_umask(tmp_path, monkeypatch):
    """Operational fix 2026-11-22: CLI runs under a 002 umask must not create group-writable store dirs."""
    import os
    from keel.config import Settings
    from keel.storage import Store
    old = os.umask(0o002)
    try:
        root = tmp_path / "root"
        root.mkdir(mode=0o700); os.chmod(root, 0o700)
        Store(Settings(root=root, development=True))
        for sub in ("originals", "originals/sha256", "originals/meta", "events", "audit", "derived", "intake", "secrets"):
            assert (root / sub).stat().st_mode & 0o077 == 0, sub
    finally:
        os.umask(old)
