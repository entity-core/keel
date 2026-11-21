# SPDX-License-Identifier: Apache-2.0
"""Negative paths from the service-v0 review, using disposable local stores only."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import threading
import time
import zipfile

import pytest
import yaml

from keel import checks
from keel.api import create_app
from keel.bootstrap import bootstrap
from keel.cli import main
from keel.config import Settings
from keel.exports import build_export, compare, reconstruct
from keel.service import Service
from keel.storage import GENESIS
from keel.util import KeelError, canonical_json, sha256_hex, utc_now
from keel_mcp.server import KeelClient
from mcp.server.mcpserver.exceptions import ToolError
from tests.conftest import EXAMPLE, Keel
from tests.test_integrity import _package


SECRET = 'keel_' + 'S' * 43


def _principal(k, token=None):
    return k.service.authenticate(token or k.a, 'rq_test')


def _export_dir(k, response):
    assert response.status_code == 200, response.text
    return k.settings.root / 'derived/exports' / response.json()['refs'][0].rsplit('/', 1)[1]


def _narrow_founder(k):
    m = k.service.model()
    g = next(g for g in m.grants_for('act_founder_a') if g.usable())
    record = dict(g.raw, max_sensitivity='internal')
    assert k.change_system('keel://system/grant/' + g.id, record).status_code == 200


# 1
def test_review_01_human_credentials_subject_rotation_and_recovery(keel):
    assert keel.post('/v1/credentials', keel.b, {'principal': 'act_founder_a'}).status_code == 403
    enrollment = keel.post('/v1/enrollments', keel.a, {}).json()
    eid, code = enrollment['enrollment_id'], enrollment['enrollment_code']
    assert code
    assert keel.post(f'/v1/enrollments/{eid}/approve', keel.a, {}).status_code == 403
    before = keel.client.post(f'/v1/enrollments/{eid}/redeem', json={'subject': 'act_founder_a', 'enrollment_code': code})
    assert before.status_code == 403
    approval = keel.post(f'/v1/enrollments/{eid}/approve', keel.b, {})
    assert approval.status_code == 200 and 'token' not in approval.text and code not in approval.text
    assert code not in str(keel.events()) and code not in (keel.settings.root / 'secrets/idempotency.json').read_text()
    assert keel.client.post(f'/v1/enrollments/{eid}/redeem', json={'subject': 'act_founder_b', 'enrollment_code': code}).status_code == 403
    redeemed = keel.client.post(f'/v1/enrollments/{eid}/redeem', json={'subject': 'act_founder_a', 'enrollment_code': code})
    token = redeemed.json()['credential']['token']
    assert redeemed.status_code == 200
    assert keel.get('/v1/whoami', keel.a).status_code == 401
    assert keel.get('/v1/whoami', token).json()['actor_id'] == 'act_founder_a'
    assert keel.client.post(f'/v1/enrollments/{eid}/redeem', json={'subject': 'act_founder_a', 'enrollment_code': code}).status_code == 403
    rotated = keel.post('/v1/credentials', token, {'principal': 'act_founder_a'})
    assert rotated.status_code == 200
    assert keel.get('/v1/whoami', token).status_code == 401
    assert token not in str(keel.events())


def test_review_01_host_enrollment_and_break_glass_are_audited(keel, capsys):
    assert main(['--root', str(keel.settings.root), 'admin', 'enroll-human', 'act_founder_a',
                 '--operator', 'test_operator', '--reason', 'synthetic identity verification']) == 0
    output = yaml.safe_load(capsys.readouterr().out)
    assert output['enrollment_code'] and 'token' not in output
    assert any(a.get('incident_type') == 'break_glass' for a in keel.audit_records())


# 2
def test_review_02_export_grants_sensitivity_and_mixed_records(keel):
    hidden = keel.post('/v1/ingest', keel.a, {'item': 'BOARD_ONLY_SECRET_TEXT', 'collection': 'col_board'}).json()['refs'][0]
    product = keel.post('/v1/ingest', keel.a, {'item': 'product', 'collection': 'col_product'}).json()['refs'][0]
    keel.post('/v1/events', keel.a, {'event_type': 'meeting_held', 'collection': 'col_board',
                                   'related_objects': [product, hidden], 'summary': 'BOARD_MIXED_SUMMARY'})
    stage = keel.service.store.intake / 'mixed'
    stage.mkdir()
    (stage / 'import-report.json').write_text(json.dumps({'package_id': 'mixed', 'collections': ['col_product', 'col_board'],
        'imported': [{'ref': product, 'collection': 'col_product', 'path': 'product.txt'},
                     {'ref': hidden, 'collection': 'col_board', 'path': 'BOARD_FILENAME.txt'}]}))
    (stage / 'import-report.md').write_text('BOARD_FILENAME.txt')
    keel.service.context_receipt(_principal(keel), 'rq_mixed', 'test',
                                [{'ref': product, 'sha256': '1'*64}, {'ref': hidden, 'sha256': '2'*64}], [], [], 'test')
    _narrow_founder(keel)
    assert keel.get('/v1/items/' + hidden, keel.a).status_code == 404
    assert keel.post('/v1/exports', keel.a, {'scope': 'full', 'purpose': 'test'}).status_code == 403
    response = keel.post('/v1/exports', keel.a, {'scope': {'collections': ['col_product']}, 'purpose': 'test', 'include_audit': True})
    out = _export_dir(keel, response)
    data = b'\n'.join(p.read_bytes() for p in out.rglob('*') if p.is_file())
    for forbidden in (b'BOARD_ONLY_SECRET_TEXT', b'BOARD_MIXED_SUMMARY', b'BOARD_FILENAME', hidden.encode()):
        assert forbidden not in data
    # A revoked reader exports no hidden items or counts.
    g = keel.service.model().grants_for('act_founder_a')[0]
    assert keel.delete('/v1/grants/' + g.id, keel.b).status_code == 200
    response = keel.post('/v1/exports', keel.a, {'scope': {'collections': ['col_product']}, 'purpose': 'test'})
    assert response.json()['counts']['originals'] == 0


# 3
@pytest.mark.parametrize('attack', ['forged', 'rewrite', 'truncate', 'replay'])
def test_review_03_authenticated_status_survives_restart(keel, attack):
    r = keel.post('/v1/ingest', keel.a, {'item': 'original', 'collection': 'col_product'})
    target = r.json()['refs'][0]
    log = keel.service.store.events
    if attack == 'forged':
        with keel.service.store.write_lock():
            log.append({'event_id': 'ev_forged', 'event_type': 'item_accepted', 'target_ref': target,
                        'recorded_time': utc_now()})
    else:
        f = log.files()[-1]
        lines = f.read_bytes().splitlines()
        if attack == 'truncate':
            lines = lines[:-1]
        elif attack == 'replay':
            rec = json.loads(lines[-1]); rec['prev_hash'] = sha256_hex(lines[-1]); lines.append(canonical_json(rec))
        else:
            prev, rewritten = GENESIS, []
            for line in lines:
                rec = json.loads(line)
                rec['event_type'] = 'item_accepted'; rec['target_ref'] = target; rec['prev_hash'] = prev
                line = canonical_json(rec); rewritten.append(line); prev = sha256_hex(line)
            lines = rewritten
        f.write_bytes(b'\n'.join(lines) + b'\n')
    assert keel.post('/v1/exports', keel.a, {'scope': 'full', 'purpose': 'forged-source-test'}).status_code == 503
    restarted = Service(keel.settings)
    with pytest.raises(KeelError, match='keel_blocked'):
        restarted.status_index()


# 4
def test_review_04_production_signing_is_required(tmp_path):
    with pytest.raises(KeelError, match='signing_required'):
        Service(Settings(root=tmp_path / 'unsigned'))


def test_review_04_signed_anchor_cannot_be_laundered(tmp_path, founding_bytes):
    key = tmp_path / 'key'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    settings = Settings(root=tmp_path / 'signed', signing_key=key)
    bootstrap(Service(settings), founding_bytes)
    service = Service(settings)
    log = service.store.events
    with service.store.write_lock():
        log.anchor(service.store.signer, log.files()[0])
    anchor = log.files()[0].with_suffix('.head.json')
    original_anchor = anchor.read_bytes()
    doc = json.loads(original_anchor); doc['signature'] = None; anchor.write_bytes(canonical_json(doc))
    assert any('signature missing' in p for p in log.verify_anchors(service.store.signer))
    anchor.write_bytes(original_anchor)
    f = log.files()[0]
    prev, lines = GENESIS, []
    for line in f.read_bytes().splitlines():
        record = json.loads(line); record['event_type'] = 'decision_rejected'; record['prev_hash'] = prev
        line = canonical_json(record); lines.append(line); prev = sha256_hex(line)
    f.write_bytes(b'\n'.join(lines) + b'\n')
    from keel.cli import cmd_anchor
    import argparse
    # Run precisely the first stage of the deployed anchor-then-check sequence.
    from unittest.mock import patch
    with patch('keel.cli._service', return_value=service):
        assert cmd_anchor(argparse.Namespace()) == 1
    assert anchor.read_bytes() == original_anchor
    assert checks.check_storage(service, record=False)['passed'] is False


def test_review_04_missing_completed_day_anchor_fails(tmp_path, monkeypatch):
    service = Service(Settings(root=tmp_path / 'k', development=True))
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    monkeypatch.setattr('keel.service.utc_now', lambda: yesterday)
    service.emit('item_received', None, None)
    assert any('missing' in p for p in service.store.events.verify_anchors(service.store.signer))


# 5
@pytest.mark.parametrize('header', [None, 'invalid', '1'])
def test_review_05_stream_limits_and_malformed_length(keel, header):
    client = __import__('fastapi.testclient', fromlist=['TestClient']).TestClient(create_app(replace(keel.settings, max_body_bytes=128)))
    headers = keel.h(keel.agent)
    if header is not None:
        headers['Content-Length'] = header
    content = canonical_json({'item': 'a'*1000, 'collection': 'col_product'})
    response = client.post('/v1/ingest', content=iter([content[:50], content[50:]]), headers=headers)
    assert response.status_code == (400 if header == 'invalid' else 413)


@pytest.mark.parametrize('kind', ['ratio', 'size', 'count', 'total', 'duplicate', 'symlink'])
def test_review_05_zip_bombs_and_ambiguous_entries(kind):
    from keel.intake import _container
    base = base64.b64decode(_package({}, {}, {}))
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base)) as source, zipfile.ZipFile(buffer, 'w') as z:
        for name in source.namelist():
            z.writestr(name, source.read(name))
        if kind == 'ratio':
            z.writestr('items/huge.txt', b'X' * 1024 * 1024, compress_type=zipfile.ZIP_DEFLATED)
        elif kind == 'size':
            z.writestr('items/huge.txt', b'X' * (11 * 1024 * 1024), compress_type=zipfile.ZIP_STORED)
        elif kind == 'count':
            for n in range(995):
                z.writestr(f'items/{n}', b'x')
        elif kind == 'total':
            # Compress below the outer cap without triggering the per-entry ratio cap.
            content = os.urandom(128 * 1024) + b'X' * (8 * 1024 * 1024 - 128 * 1024)
            for n in range(7):
                z.writestr(f'items/{n}', content, compress_type=zipfile.ZIP_DEFLATED)
        elif kind == 'duplicate':
            z.writestr('items/a', 'one')
            z.writestr('items/a', 'two')
        else:
            info = zipfile.ZipInfo('items/link')
            info.external_attr = (0o120777 << 16)
            z.writestr(info, '../../secrets')
    expected = 'special_or_duplicate_entry' if kind in ('duplicate', 'symlink') else 'package_expansion_limit'
    with pytest.raises(KeelError) as exc:
        _container(buffer.getvalue())
    assert exc.value.reason_code == expected


# 6
@pytest.mark.parametrize('path,body', [
    ('/v1/knowledge', {'collection': 'col_product', 'content': SECRET}),
    ('/v1/knowledge', {'collection': 'col_product', 'content': 'text', 'metadata': {'title': SECRET}}),
    ('/v1/knowledge', {'collection': 'col_product', 'content': 'text', 'metadata': {'password': 'test-credential-value'}}),
    ('/v1/propose', {'target_ref': 'keel://system/terms', 'content': SECRET}),
    ('/v1/events', {'event_type': 'meeting_held', 'collection': 'col_product', 'summary': SECRET}),
    ('/v1/ingest', {'item': 'text', 'collection': 'col_product', 'source': {'label': SECRET}}),
    ('/v1/credentials', {'principal': 'agt_research_a', 'runtime': SECRET}),
])
def test_review_06_secret_policy_all_persisted_surfaces(keel, path, body):
    response = keel.post(path, keel.a, body)
    assert response.status_code == 422
    assert SECRET not in str(keel.events())
    assert SECRET not in str(keel.service.store.snapshot())


def test_review_06_idempotency_secret_is_only_a_digest(keel):
    response = keel.post('/v1/ingest', keel.a, {'item': 'safe', 'collection': 'col_product'}, key=SECRET)
    assert response.status_code == 200
    assert SECRET not in str(keel.events())
    assert any(e.get('idempotency_key') == 'sha256:' + sha256_hex(SECRET.encode()) for e in keel.events())


def test_review_06_package_metadata_cannot_persist_secrets(keel):
    pkg = base64.b64decode(_package({'items/spec.md': b'safe'}, {'default': {'collection': 'col_product'}},
                                  {'collections': {'col_product': {'ownership_basis': 'entity'}}}))
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(pkg)) as source, zipfile.ZipFile(buf, 'w') as target:
        for name in source.namelist():
            target.writestr(name, SECRET if name == 'loss-report.md' else source.read(name))
    response = keel.post('/v1/intake-packages', keel.agent, {'package_base64': base64.b64encode(buf.getvalue()).decode()})
    assert response.status_code == 422
    assert not (keel.service.store.intake / 'pkg-drive-2026-11').exists()


# 7: distinct processes, not just threads sharing an RLock.
def _bootstrap_process(root, source, barrier, queue):
    import keel.bootstrap as module
    service = Service(Settings(root=Path(root), development=True))
    original = module.validate
    def synchronized(fd):
        original(fd)
        barrier.wait(timeout=10)
    module.validate = synchronized
    try:
        result = module.bootstrap(service, source)
        queue.put(('ok', result['entity_id']))
    except KeelError as error:
        queue.put(('refused', error.reason_code))


def test_review_07_bootstrap_once_across_processes(tmp_path, founding_bytes):
    root = tmp_path / 'k'
    Service(Settings(root=root, development=True))
    context = multiprocessing.get_context('spawn')
    barrier, queue = context.Barrier(2), context.Queue()
    processes = [context.Process(target=_bootstrap_process, args=(str(root), founding_bytes, barrier, queue)) for _ in range(2)]
    for p in processes: p.start()
    for p in processes:
        p.join(timeout=30)
        assert p.exitcode == 0
    outcomes = [queue.get(timeout=3)[0] for _ in processes]
    assert sorted(outcomes) == ['ok', 'refused']
    service = Service(Settings(root=root, development=True))
    assert sum(e['event_type'] == 'decision_approved' for e in service.store.events.records()) == 1


def test_review_07_interrupted_bootstrap_stays_closed(tmp_path, founding_bytes, monkeypatch):
    service = Service(Settings(root=tmp_path / 'k', development=True))
    monkeypatch.setattr(service.store, 'init_repo', lambda: (_ for _ in ()).throw(RuntimeError('interrupted')))
    with pytest.raises(RuntimeError): bootstrap(service, founding_bytes)
    with pytest.raises(KeelError, match='already_bootstrapped'): bootstrap(service, founding_bytes)


# 8
def test_review_08_same_count_self_right_scope_expansion(keel):
    m = keel.service.model()
    rights = [dict(r) for r in m.decision_rights]
    for r in rights:
        if r['kind'] == 'accept': r['scope'] = {'collections': ['col_product'], 'decision_types': '*'}
    assert keel.change_system('keel://system/decision-rights', {'governance_layer': m.governance_layer, 'decision_rights': rights}).status_code == 200
    for r in rights:
        if r['kind'] == 'accept': r['scope'] = {'collections': '*', 'decision_types': '*'}
    response = keel.change_system('keel://system/decision-rights', {'governance_layer': m.governance_layer, 'decision_rights': rights}, acceptor=keel.a)
    assert response.status_code == 422


def test_review_08_non_governance_member_cannot_issue_founder_grant(tmp_path, founding_bytes):
    fd = yaml.safe_load(founding_bytes)
    fd['actors'].append({'id': 'act_admin', 'principal_type': 'human', 'roles': ['role_founders']})
    fd['grants'].append(dict(__import__('copy').deepcopy(fd['grants'][0]), actor='act_admin'))
    k = Keel(tmp_path / 'k', yaml.safe_dump(fd).encode())
    admin = k.result['tokens']['act_admin']['token']
    response = k.post('/v1/grants', admin, {'actor': 'act_founder_a', 'purpose': 'test',
                     'data_classes': ['product_knowledge'], 'operations': ['read'], 'expires_at': '2027-06-01T00:00:00Z'})
    assert response.status_code == 422
    grant = dict(k.service.model().grants_for('act_founder_a')[0].raw)
    response = k.change_system('keel://system/grant/' + grant['id'], grant, acceptor=admin)
    assert response.status_code == 422


# 9
def test_review_09_revoked_grants_close_system_proposal_and_intake(keel):
    response = keel.post('/v1/propose', keel.agent, {'target_ref': 'keel://system/terms', 'content': 'draft'})
    proposal = response.json()['refs'][0]
    for g in keel.service.model().grants_for('agt_research_a'):
        assert keel.delete('/v1/grants/' + g.id, keel.b).status_code == 200
    assert keel.post('/v1/propose', keel.agent, {'target_ref': 'keel://system/terms', 'content': 'another'}).status_code == 403
    assert keel.get('/v1/items/' + proposal, keel.agent).status_code == 404
    pkg = _package({'items/spec.md': b'spec'}, {'default': {'collection': 'col_product'}}, {})
    assert keel.post('/v1/intake-packages', keel.agent, {'package_base64': pkg}).status_code == 403
    assert not (keel.service.store.intake / 'pkg-drive-2026-11').exists()


def test_review_09_inactive_agent_token_fails_next_request(keel):
    agent = dict(keel.service.model().agents['agt_research_a'], state='inactive')
    assert keel.change_system('keel://system/agent/agt_research_a', agent).status_code == 200
    assert keel.get('/v1/whoami', keel.agent).status_code == 401
    assert all(g.state == 'suspended' for g in keel.service.model().grants_for('agt_research_a'))


# 10
def test_review_10_hidden_revision_reference_not_in_retrieval(keel):
    item = keel.accepted_knowledge('amberfish launch')
    response = keel.put('/v1/knowledge/' + item['id'], keel.a, {'base_revision': item['revision'],
                'content': 'new amberfish', 'metadata': {'sensitivity': 'confidential'}})
    pref = response.json()['refs'][1]
    assert keel.get('/v1/items/' + pref, keel.agent).status_code == 404
    response = keel.post('/v1/retrieve', keel.agent, {'question': 'amberfish', 'purpose': 'test'})
    assert pref not in response.text and response.json()['results']


# 11
@pytest.mark.parametrize('suffix', ['..%2f..%2fsecrets%2fcredentials', '%252e%252e%252fsecrets%252fcredentials', '.%2fsecret', 'or_valid%2fextra'])
def test_review_11_traversal_is_rejected_before_storage_read(keel, suffix, monkeypatch):
    calls = []
    original = keel.service.store.original_meta
    def spy(ident):
        calls.append(ident); return original(ident)
    monkeypatch.setattr(keel.service.store, 'original_meta', spy)
    response = keel.get('/v1/items/keel%3A%2F%2Foriginals%2F' + suffix, keel.a)
    assert response.status_code == 404
    assert not calls


# 12
@pytest.mark.parametrize('body', [
    {'collection': 'col_product', 'content': '---\nx: [\n---\ntext'},
    {'collection': 'col_product', 'content': '---\n- scalar\n---\ntext'},
    {'collection': 'col_product', 'content': '---\nx: &a [1]\ny: *a\n---\ntext'},
    {'collection': 'col_product', 'content': 'text', 'metadata': ['bad']},
    {'collection': 'col_product', 'content': 'text', 'metadata': {'related_sources': 'not-a-list'}},
])
def test_review_12_malformed_nested_input_is_controlled(keel, body):
    response = keel.post('/v1/knowledge', keel.a, body)
    assert response.status_code in (400, 422)
    assert not keel.service.model().knowledge_objects()
    assert not keel.service.model().proposals()


def test_review_12_nonfinite_json_and_nonmapping_manifest(keel):
    r = keel.client.post('/v1/ingest', content=b'{"item":NaN,"collection":"col_product"}',
                        headers=dict(keel.h(keel.a), **{'Content-Type': 'application/json'}))
    assert r.status_code == 400
    from keel.intake import REQUIRED, _container
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name in REQUIRED: z.writestr(name, '- not-a-mapping' if name == 'manifest.yaml' else '')
    with pytest.raises(KeelError): _container(buf.getvalue())


# 13
def test_review_13_invalid_timestamp_leaves_no_originals_on_retry(keel):
    body = {'item': 'one', 'collection': 'col_product', 'source_original_time': 'not-a-time'}
    before = list(keel.events())
    for _ in range(2):
        assert keel.post('/v1/ingest', keel.agent, body, key='invalid-time').status_code == 400
    assert not keel.service.store.all_original_meta()
    assert before == keel.events()


@pytest.mark.parametrize('boundary', ['original', 'event', 'idempotency'])
def test_review_13_process_crash_recovers_same_operation(keel, boundary):
    root = str(keel.settings.root)
    script = '''
import json, os, sys
from pathlib import Path
from keel.service import Service
from keel.config import Settings
from keel.util import canonical_json
s = Service(Settings(root=Path(sys.argv[1]), development=True))
p = s.authenticate(sys.argv[2], 'rq_crash')
boundary = sys.argv[3]
if boundary == 'original':
    old = s.store.put_original_meta
    def fail(value): old(value); os._exit(77)
    s.store.put_original_meta = fail
elif boundary == 'event':
    old = s.emit
    def fail(*a, **kw): result = old(*a, **kw); os._exit(77)
    s.emit = fail
else:
    old = s.store.secret_save
    def fail(name, value):
        old(name, value)
        if name == 'idempotency.json': os._exit(77)
    s.store.secret_save = fail
body = {'item': 'crash original', 'collection': 'col_product'}
s.idempotent(p, 'POST /v1/ingest', 'crash-key', canonical_json(body), lambda: s.ingest(p, body, 'rq_crash', 'crash-key'))
'''
    result = subprocess.run([os.sys.executable, '-c', script, root, keel.agent, boundary], cwd=Path(__file__).parents[1])
    assert result.returncode == 77
    response = keel.post('/v1/ingest', keel.agent, {'item': 'crash original', 'collection': 'col_product'}, key='crash-key')
    assert response.status_code == 200, response.text
    assert len(keel.service.store.all_original_meta()) == 1
    assert sum(e.get('idempotency_key') == 'crash-key' for e in keel.events()) == 1
    replay = keel.post('/v1/ingest', keel.agent, {'item': 'crash original', 'collection': 'col_product'}, key='crash-key')
    assert replay.json()['event_id'] == response.json()['event_id']


# 14
def test_review_14_scoped_restore_preserves_status_proposals_and_grounding(keel, tmp_path):
    response = keel.post('/v1/ingest', keel.a, {'item': 'accept me', 'collection': 'col_product'})
    target, revision = response.json()['refs'][0], response.json()['readback_sha256']
    assert keel.post('/v1/accept', keel.b, {'target_ref': target, 'target_revision': revision, 'outcome': 'accepted'}).status_code == 200
    knowledge = keel.accepted_knowledge('restored grounding answer')
    assert keel.change_system('keel://system/checks/grounding', {'questions': [
        {'id': 'gq_restore', 'question': 'grounding answer', 'expected_refs': [knowledge['ref']]}]}).status_code == 200
    response = keel.put('/v1/knowledge/' + knowledge['id'], keel.a, {'base_revision': knowledge['revision'], 'content': 'pending revision'})
    proposal = response.json()['refs'][1].rsplit('/', 1)[1]
    out = _export_dir(keel, keel.post('/v1/exports', keel.a, {'scope': {'collections': ['col_product']}, 'purpose': 'test', 'include_audit': True}))
    restored, manifest, problems = reconstruct(keel.service, out, tmp_path / 'restored')
    assert not problems and not compare(keel.service, restored, manifest)
    assert restored.status_index()[target] == 'accepted'
    assert proposal in restored.model().proposals()
    assert 'role_founders' in restored.model().roles
    assert 'act_founder_a' in restored.model().actors
    assert not restored.model().grants and not restored.model().decision_rights
    assert len(list(restored.store.events.records())) == manifest['counts']['events'] > 0
    assert len(list(restored.store.audit.records())) == manifest['counts']['audit_records'] > 0
    assert checks.grounding_answers(restored) == checks.grounding_answers(keel.service)


# 15
def test_review_15_export_manifest_hashes_grants_and_retention(keel, monkeypatch):
    old = (datetime.now(timezone.utc) - timedelta(days=3000)).isoformat()
    monkeypatch.setattr('keel.service.utc_now', lambda: old)
    aid = keel.service.audit('context_receipt', None, returned=[])
    monkeypatch.setattr('keel.service.utc_now', utc_now)
    # Append a current record to preserve chronological cross-day ordering.
    keel.service.audit('context_receipt', None, returned=[])
    out = _export_dir(keel, keel.post('/v1/exports', keel.a, {'scope': 'full', 'purpose': 'test'}))
    exported = b''.join(p.read_bytes() for p in (out / 'audit').rglob('*.jsonl'))
    assert aid.encode() not in exported
    manifest = yaml.safe_load((out / 'manifest.yaml').read_text())
    receipt = [a for a in keel.audit_records() if a.get('operation') == 'exports'][-1]
    assert receipt['grant_ids']
    assert len(receipt['returned']) == len(manifest['checksums']) + 2
    assert all(len(i['sha256']) == 64 for i in receipt['returned'])
    assert 'audit_retention' in receipt['transformations']
    for item in receipt['returned']:
        rel = item['ref'].split('/', 4)[-1]
        assert item['sha256'] == sha256_hex((out / rel).read_bytes())


# 16
def test_review_16_external_authority_and_editor_enforcement(keel):
    cols = [dict(c) for c in keel.service.model().collections.values()]
    product = next(c for c in cols if c['id'] == 'col_product')
    product['editing_authority'] = []
    assert keel.change_system('keel://system/collections', {'collections': cols}).status_code == 200
    assert keel.post('/v1/knowledge', keel.a, {'collection': 'col_product', 'content': 'local'}).status_code == 403
    product['authoritative_source'] = 'external:synthetic-repo'
    product['editing_authority'] = ['role_founders']
    assert keel.change_system('keel://system/collections', {'collections': cols}).status_code == 422
    product['authority_transfer'] = {'from': 'entity_keel', 'to': 'external:synthetic-repo',
        'source_ref': 'synthetic-repo', 'source_version': 'v1', 'requested_by': 'act_founder_a'}
    assert keel.change_system('keel://system/collections', {'collections': cols}).status_code == 200
    assert any(e['event_type'] == 'authority_transferred' for e in keel.events())
    assert keel.post('/v1/knowledge', keel.a, {'collection': 'col_product', 'content': 'competing copy'}).status_code == 422
    assert keel.post('/v1/ingest', keel.a, {'collection': 'col_product', 'item': 'unbound external snapshot'}).status_code == 422
    result = keel.post('/v1/ingest', keel.a, {'collection': 'col_product', 'item': 'version-bound snapshot',
                       'source': {'source_ref': 'synthetic-repo/spec', 'source_version': 'v1'}})
    assert result.status_code == 200



# 17
def test_review_17_client_cannot_assert_internal_origin(keel):
    response = keel.post('/v1/ingest', keel.agent, {'item': 'untrusted', 'collection': 'col_product', 'source': {'trust': 'internal'}})
    item = keel.get('/v1/items/' + response.json()['refs'][0], keel.agent).json()
    assert item['origin'] == 'external_untrusted'
    assert item['source']['trust'] == 'internal'  # preserved assertion, never authority


# 18
@pytest.mark.parametrize('health', ['failed', 'missing', 'stale'])
def test_review_18_grounding_gate_all_context_routes(keel, health):
    item = keel.accepted_knowledge('gated context')
    assert keel.change_system('keel://system/checks/grounding', {'questions': [{'id': 'q_gate', 'question': 'gated context', 'expected_refs': [item['ref']]}]}).status_code == 200
    path = keel.service.store.derived / 'health.json'
    if health == 'failed': keel.service.set_health('retrieval', False)
    elif health == 'missing': path.unlink()
    else:
        value = json.loads(path.read_text()); value['retrieval']['checked_epoch'] = 0; path.write_text(json.dumps(value))
    assert keel.post('/v1/retrieve', keel.agent, {'question': 'gated', 'purpose': 'test'}).status_code == 503
    for endpoint in ('/v1/items', '/v1/items/' + item['id'], '/v1/proposals'):
        assert keel.get(endpoint, keel.agent).status_code == 503
        assert keel.get(endpoint, keel.a).status_code == 200


# 19
def test_review_19_unauthenticated_requests_have_bounded_writes(keel):
    app = create_app(replace(keel.settings, rate_limit_per_minute=15, auth_failure_incident_threshold=3))
    client = __import__('fastapi.testclient', fromlist=['TestClient']).TestClient(app)
    service = app.state.service
    before = len(list(service.store.audit.records()))
    statuses = [client.get('/v1/whoami', headers={'Authorization': 'Bearer invalid'}).status_code for _ in range(100)]
    assert statuses.count(401) == 15 and statuses.count(429) == 85
    assert len(service._auth_failures) <= 3 and all(len(q) <= 15 for q in service._preauth.values())
    assert len(list(service.store.audit.records())) - before <= 1
    assert client.get('/v1/whoami', headers=keel.h(keel.a)).status_code == 200


# 20
@pytest.mark.parametrize('recipient,retention', [(['external'], 'delete_after_task'), (['internal_draft_review'], 'retain_forever'), ([], None)])
def test_review_20_delegation_recipient_retention_cannot_widen(keel, recipient, retention):
    m = keel.service.model()
    own = m.grants_for('act_founder_b')[0]
    assert keel.change_system('keel://system/grant/' + own.id,
         dict(own.raw, output_recipients=['internal_draft_review'], retention='delete_after_task'), acceptor=keel.a).status_code == 200
    response = keel.post('/v1/grants', keel.b, {'actor': 'agt_research_a', 'purpose': 'test',
       'data_classes': ['product_knowledge'], 'operations': ['read'], 'expires_at': '2027-06-01T00:00:00Z', 'output_recipients': recipient, 'retention': retention})
    assert response.status_code == 403
    assert response.json()['reason_code'] == 'grant_exceeds_issuer'
    matching = keel.post('/v1/grants', keel.b, {'actor': 'agt_research_a', 'purpose': 'test',
       'data_classes': ['product_knowledge'], 'operations': ['read'], 'expires_at': '2027-06-01T00:00:00Z',
       'output_recipients': ['internal_draft_review'], 'retention': 'delete_after_task'})
    assert matching.status_code == 200, matching.text


# 21
def test_review_21_foreign_tag_incident_on_next_request(keel):
    st = keel.service.store
    tree = st.git('rev-parse', st.trusted_head() + '^{tree}').strip()
    foreign = st.git('commit-tree', tree, '-p', st.trusted_head(), '-m', 'synthetic foreign tag').strip()
    st.git('update-ref', 'refs/tags/foreign', foreign)
    assert keel.get('/v1/whoami', keel.agent).status_code == 200
    assert any(e.get('incident_type') == 'foreign_commit' and foreign in e.get('commits', []) for e in keel.events())


# 22
def test_review_22_mcp_requires_tls_and_private_owned_token_file(tmp_path, monkeypatch):
    token = tmp_path / 'token'; token.write_text('synthetic'); token.chmod(0o644)
    with pytest.raises(ValueError): KeelClient('http://127.0.0.1', str(token))
    with pytest.raises(ValueError): KeelClient('http://10.1.1.1', str(token), development=True)
    def handler(request): return __import__('httpx').Response(200, json={})
    transport = __import__('httpx').MockTransport(handler)
    client = KeelClient('https://keel.example.invalid', str(token), transport=transport)
    with pytest.raises(ToolError, match='custody'): client.call('GET', '/v1/whoami')
    token.chmod(0o600)
    monkeypatch.setattr('keel_mcp.server.os.geteuid', lambda: token.stat().st_uid + 1)
    with pytest.raises(ToolError, match='custody'): client.call('GET', '/v1/whoami')
    client.http.close()


# 23
def test_review_23_dependency_and_build_locks_cover_installed_closure():
    import importlib.metadata as metadata
    import re
    import tomllib
    from packaging.requirements import Requirement
    service = Path(__file__).parents[1]
    lock = (service / 'requirements.lock').read_text()
    pins = dict(re.findall(r'^([a-z0-9-]+)==([^\s]+)', lock, re.M))
    project = tomllib.loads((service / 'pyproject.toml').read_text())
    assert all(Requirement(req).name.lower().replace('_', '-') in pins for req in project['project']['dependencies'])
    for name, version in pins.items():
        assert metadata.version(name) == version
        section = lock.split(name + '==' + version, 1)[1].split('\n\n')[0]
        assert '--hash=sha256:' in section
        for req in metadata.requires(name) or []:
            requirement = Requirement(req)
            if requirement.marker and not requirement.marker.evaluate({'extra': 'crypto' if name == 'pyjwt' else ''}):
                continue
            dependency = requirement.name.lower().replace('_', '-')
            assert dependency in pins and requirement.specifier.contains(pins[dependency])
    build = (service / 'build-requirements.lock').read_text()
    assert 'setuptools==84.2.1' in build and '--hash=sha256:' in build
    assert project['build-system']['requires'] == ['setuptools==84.2.1']
    assert '--require-hashes' in (service / 'README.md').read_text()


# Medium suspicions
@pytest.mark.parametrize('problem', ['mode', 'owner'])
def test_review_root_ownership_and_mode_checked_at_startup(keel, problem, monkeypatch):
    if problem == 'mode': keel.settings.root.chmod(0o755)
    else: monkeypatch.setattr('keel.storage.os.geteuid', lambda: keel.settings.root.stat().st_uid + 1)
    with pytest.raises(KeelError, match='unsafe_storage_root'): Service(keel.settings)
    if problem == 'mode': keel.settings.root.chmod(0o700)


@pytest.mark.parametrize('name', ['check_storage', 'check_export', 'check_grounding'])
def test_review_cli_checks_hold_common_writer_lock(keel, name, monkeypatch):
    other = Service(keel.settings)
    entered, finished = threading.Event(), threading.Event()
    threads = []
    def assert_locked():
        assert keel.service.store._depth > 0
        def writer():
            entered.set()
            with other.store.write_lock(): finished.set()
        thread = threading.Thread(target=writer)
        threads.append(thread)
        thread.start()
        assert entered.wait(2)
        assert not finished.wait(.05)
    if name == 'check_storage':
        original = keel.service.guard_repository
        def guarded():
            assert_locked()
            return original()
        monkeypatch.setattr(keel.service, 'guard_repository', guarded)
    else:
        helper = 'build_export' if name == 'check_export' else 'grounding_answers'
        original = getattr(checks, helper)
        def guarded(*args, **kwargs):
            assert_locked()
            return original(*args, **kwargs)
        monkeypatch.setattr(checks, helper, guarded)
    result = getattr(checks, name)(keel.service, record=False)
    assert result['passed'] is (None if name == 'check_grounding' else True)
    assert finished.wait(2)
    for thread in threads: thread.join(timeout=2)


def test_review_03_signed_mode_rejects_unsigned_acceptance(tmp_path, founding_bytes):
    key = tmp_path / 'key'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    service = Service(Settings(root=tmp_path / 'signed', signing_key=key))
    result = bootstrap(service, founding_bytes)
    principal = service.authenticate(result['tokens']['act_founder_a']['token'], 'rq_test')
    receipt = service.ingest(principal, {'item': 'signed original', 'collection': 'col_product'}, 'rq_test', 'test')
    with service.store.write_lock():
        service.store.events.append({'event_id': 'ev_forged', 'event_type': 'item_accepted',
                                     'target_ref': receipt['refs'][0], 'recorded_time': utc_now()})
    with pytest.raises(KeelError, match='keel_blocked'):
        Service(service.settings).status_index()


def test_review_12_openapi_publishes_enforced_nested_schemas(keel):
    schema = keel.get('/openapi.json', keel.a).json()
    body = schema['paths']['/v1/ingest']['post']['requestBody']['content']['application/json']['schema']
    assert body['$ref'].endswith('/IngestRequest')
    assert 'item' in schema['components']['schemas']['IngestRequest']['required']
    assert 'SourceInput' in schema['components']['schemas']
    assert 'PackageManifest' in schema['components']['schemas']
    assert 'PackageDocuments' in schema['components']['schemas']


def test_review_13_intake_later_invalid_item_leaves_no_partial_stage(keel):
    encoded = _package({'items/a.txt': b'valid first item', 'items/b.txt': b'later invalid time'},
                       {'default': {'collection': 'col_product'}},
                       {'collections': {'col_product': {'ownership_basis': 'entity'}}})
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(encoded))) as source, zipfile.ZipFile(buf, 'w') as target:
        for name in source.namelist():
            content = source.read(name)
            if name == 'provenance.yaml':
                content = yaml.safe_dump({'items': {'items/b.txt': {'created': 'invalid timestamp'}}}).encode()
            target.writestr(name, content)
    body = {'package_base64': base64.b64encode(buf.getvalue()).decode()}
    for _ in range(2):
        assert keel.post('/v1/intake-packages', keel.agent, body, key='invalid-package-time').status_code == 400
    assert not keel.service.store.all_original_meta()
    assert not (keel.service.store.intake / 'pkg-drive-2026-11').exists()



def test_review_14_restore_rejects_unlisted_repository_files(keel, tmp_path):
    out = _export_dir(keel, keel.post('/v1/exports', keel.a,
                           {'scope': {'collections': ['col_product']}, 'purpose': 'test'}))
    evil = out / 'repo/system/actors/act_unlisted.yaml'
    evil.parent.mkdir(parents=True, exist_ok=True)
    evil.write_text('id: act_unlisted\nprincipal_type: human\n')
    with pytest.raises(KeelError, match='export_file_set_mismatch'):
        reconstruct(keel.service, out, tmp_path / 'restore')


def test_review_12_service_generated_yaml_has_no_aliases(keel):
    result = keel.post('/v1/propose', keel.a, {'collection': 'col_product',
                      'decision': {'decision_type': 'feature_priority', 'options': ['first', 'second']}})
    assert result.status_code == 200, result.text
    proposal = keel.proposal(result.json()['refs'][0])
    accepted = keel.post('/v1/accept', keel.b, {'target_ref': proposal['ref'],
                         'target_revision': proposal['proposed_revision'], 'outcome': 'accepted'})
    assert accepted.status_code == 200, accepted.text
