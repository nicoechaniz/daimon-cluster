"""The membership v2 exchange stays inside the run and its echo sink stays disposable."""
import ast
import base64
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from clusterctl.onboarding import OnboardingError
from tools import qualify_onboarding_e2e as e2e
from tools import qualify_onboarding_exchange as exchange


@pytest.mark.parametrize('name', ['IDENTIFY', 'COSIGN', 'SERVE', 'SINK_PROGRAM', 'CLIENT', 'FIND_SDK'])
def test_guest_programs_are_complete_python(name):
    ast.parse(getattr(exchange, name))


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _exchange_line(path, command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(5)
        stream.connect(path)
        stream.sendall(json.dumps({'command': command, 'nonce': 'n'}).encode() + b'\n')
        raw = b''
        while not raw.endswith(b'\n'):
            raw += stream.recv(65536)
    return json.loads(raw)


def test_echo_sink_journals_and_acknowledges_only_the_committed_publication():
    directory = Path(tempfile.mkdtemp(prefix='qx-', dir='/tmp'))
    path, journal = str(directory / 'echo.sock'), directory / 'journal.jsonl'
    process = subprocess.Popen([sys.executable, '-B', '-I', '-c', exchange.SINK_PROGRAM, path, str(journal)])
    try:
        for _ in range(100):
            if os.path.exists(path):
                break
            time.sleep(0.05)
        # The echo transport refuses a socket readable by anyone but its owner.
        assert stat.S_IMODE(os.lstat(path).st_mode) & 0o077 == 0
        request = {'schema': 'dm.visibility.publication/v1', 'publication_id': 'p-1', 'text': 'hola',
                   'surface_ref': exchange.SURFACE, 'part_index': 0, 'part_count': 1}
        committed = _exchange_line(path, 'matrix publication commit ' + _canonical(request))
        assert committed == {'ok': True, 'result': {'publication_id': 'p-1', 'committed': True}}
        digest = hashlib.sha256(_canonical(request).encode()).hexdigest()
        wrong = _exchange_line(path, 'matrix publication confirm p-1 ' + '0' * 64)
        assert wrong['ok'] is False
        confirmed = _exchange_line(path, 'matrix publication confirm p-1 ' + digest)
        assert confirmed['result'] == {'publication_id': 'p-1', 'publication_acknowledged': True}
        rows = [json.loads(line) for line in journal.read_text().splitlines()]
        assert [row['kind'] for row in rows] == ['commit', 'confirm', 'confirm']
        assert rows[0]['request'] == request and [row['matched'] for row in rows[1:]] == [False, True]
    finally:
        process.kill()
        process.wait()
        for item in directory.iterdir():
            item.unlink()
        directory.rmdir()


def test_steward_key_stays_in_the_run_and_signs_the_domain_separated_body(tmp_path):
    from daimon_matrix.canonical import domain_bytes
    key, public = exchange._steward(tmp_path)
    again, same = exchange._steward(tmp_path)
    assert same == public
    path = tmp_path / 'matrix' / 'keys' / 'steward.pem'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    body = dict(schema=exchange.POLICY_SCHEMA, tribe_ref='dm:tribe:v1:test',
                steward_kid='steward:' + hashlib.sha256(public).hexdigest()[:32],
                co_signer_being_ref='dm:being:v1:' + 'A' * 43, issued_at_ms=1)
    signature = exchange._steward_sign(again, exchange.POLICY_SCHEMA, body)
    raw = base64.urlsafe_b64decode(signature + '==')
    Ed25519PublicKey.from_public_bytes(public).verify(raw, domain_bytes(exchange.POLICY_SCHEMA, body))


def test_exchange_retirement_reads_back_each_body_and_tolerates_a_retired_vm(monkeypatch):
    class Body:
        def __init__(self, role, fails):
            self.role, self.fails = role, fails

        def retire(self):
            if self.fails:
                raise OnboardingError('onboarding_host_operation_failed')
            return dict(units_active=[], state_remaining=False)
    monkeypatch.setattr(exchange, '_bodies', lambda root, fixture: [Body('founder', False), Body('entrant', True)])
    result = exchange.retire(Path('/nonexistent'), None)
    assert result['founder'] == dict(units_active=[], state_remaining=False)
    assert result['entrant']['body_unavailable'] is True and result['entrant']['units_active'] == []


def _report(state='complete'):
    return dict(state=state, not_established=['real-access-ssh-and-provider-account',
                                              'tribe-message-exchange-and-mailbox'])


def test_a_complete_exchange_replaces_the_open_gap_with_what_remains(monkeypatch):
    monkeypatch.setattr(exchange, 'run', lambda root, fixture, tribe: dict(state='complete', tribe_ref=tribe))
    fixture = type('F', (), dict(root=Path('/state')))()
    report = _report()
    result = e2e._exchange(fixture, report, dict(tribe_ref='dm:tribe:v1:test'))
    assert result == dict(state='complete', tribe_ref='dm:tribe:v1:test')
    assert report['state'] == 'complete'
    assert 'tribe-message-exchange-and-mailbox' not in report['not_established']
    assert set(exchange.NOT_ESTABLISHED) <= set(report['not_established'])


@pytest.mark.parametrize('outcome', ['incomplete', 'raises', 'onboarding'])
def test_an_unfinished_exchange_keeps_the_run_incomplete(monkeypatch, outcome):
    def run(root, fixture, tribe):
        if outcome == 'raises':
            raise OnboardingError('qualification_exchange_adoption_incomplete')
        return dict(state='incomplete')
    monkeypatch.setattr(exchange, 'run', run)
    fixture = type('F', (), dict(root=Path('/state')))()
    report = _report('incomplete' if outcome == 'onboarding' else 'complete')
    result = e2e._exchange(fixture, report, dict(tribe_ref='dm:tribe:v1:test'))
    assert report['state'] == 'incomplete'
    assert 'tribe-message-exchange-and-mailbox' in report['not_established']
    if outcome == 'raises':
        assert result['reason'] == 'qualification_exchange_adoption_incomplete'
    if outcome == 'onboarding':
        assert result['state'] == 'not-attempted'


@pytest.mark.parametrize('argv', [
    ['--test-exchange'],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--test-identity', '--test-exchange'],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--test-identity', '--exchange-candidate', '/x',
     '--exchange-candidate-digest', 'c' * 64],
])
def test_the_exchange_needs_the_actual_matrix_stage(argv):
    with pytest.raises(SystemExit) as stopped:
        e2e.main(argv)
    assert stopped.value.code == 2


def test_exchange_release_pins_its_matrix_commit(tmp_path):
    (tmp_path / 'sdk').mkdir()
    (tmp_path / 'sdk' / 'sdk.json').write_text(json.dumps(dict(matrix_commit='e' * 40, wheels=[])))
    assert exchange.matrix_commit(tmp_path) == 'e' * 40
