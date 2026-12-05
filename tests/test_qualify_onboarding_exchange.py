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


@pytest.mark.parametrize('name', ['IDENTIFY', 'COSIGN', 'PREPARE', 'SELECT_RUNTIME', 'STATUS', 'SEND', 'READ',
                                  'PUBLISHED', 'RUNNER', 'RUN_PROGRAM', 'SINK_PROGRAM', 'FIND_SDK'])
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


def test_native_unit_moves_to_the_exchange_release_through_the_ordinary_selector(tmp_path):
    """Only the runtime code and digest pins change; the predecessor is retained."""
    import hashlib as _hashlib
    from clusterctl import onboarding_service
    code = Path(__file__).resolve().parents[1]
    tmp_path.chmod(0o755)
    unit = tmp_path / onboarding_service.UNIT
    old_runtime, new_runtime = '/opt/runtime/' + 'a' * 64, '/opt/runtime/' + 'b' * 64
    argv = onboarding_service.command(Path('/opt/context'), receive_only=True,
                                      runtime_code=Path(old_runtime), runtime_digest='a' * 64)
    raw = onboarding_service.unit_content(argv)
    unit.write_bytes(raw)
    unit.chmod(0o644)
    result = subprocess.run([sys.executable, '-B', '-I', '-c', exchange.SELECT_RUNTIME, str(code), str(unit),
                             new_runtime, 'b' * 64], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout.strip().splitlines()[-1])
    assert value['previous_runtime'] == old_runtime and value['selected_runtime'] == new_runtime
    assert value['previous_sha256'] == _hashlib.sha256(raw).hexdigest()
    expected = onboarding_service.unit_content(onboarding_service.command(
        Path('/opt/context'), receive_only=True, runtime_code=Path(new_runtime), runtime_digest='b' * 64))
    assert unit.read_bytes() == expected
    retained = tmp_path / (unit.name + '.' + value['previous_sha256'] + '.previous')
    assert retained.read_bytes() == raw


def test_new_being_application_carries_its_trust_in_the_co_signer_and_no_seed_records():
    body = type('B', (), dict(address='entrant@dm-qualify-e2e-0', bridge='198.18.7.3',
                              plan=dict(name='entrant', owner='qualify-owner')))()
    founder = dict(document={'manifest': {}}, history=[])
    mailbox = exchange.mailbox_block(body, routes=[dict(address='founder@dm-qualify-e2e-1',
                                                        endpoint='http://198.18.7.2:47240/dm-mailbox/v1/intake')])
    assert mailbox['listen'] == dict(host='198.18.7.3', port=exchange.PORT)
    assert mailbox['echo']['socket'] == exchange.SINK
    assert mailbox['routes'][0]['address'] == 'founder@dm-qualify-e2e-1'
    membership = exchange.membership_block(b'\x01' * 32, {'record': {}}, records=[], co_signers=[founder])
    assert membership['co_signers'] == [founder] and 'records' not in membership
    seeded = exchange.membership_block(b'\x01' * 32, {'record': {}}, records=[{'record': {}}], co_signers=[])
    assert 'co_signers' not in seeded and seeded['records'] == [{'record': {}}]
    assert 'routes' not in exchange.mailbox_block(body, routes=[])


def test_no_separate_mailbox_unit_remains():
    assert not hasattr(exchange, 'SERVE') and not hasattr(exchange, 'UNIT')
    assert 'native-daemon-v4-tribe-application' not in exchange.NOT_ESTABLISHED


@pytest.mark.parametrize('program,error,detail', [
    ('import sys\nraise SystemExit("qualification_exchange_" + sys.argv[1])', 'SystemExit', 'qualification_exchange_x'),
    ('raise KeyError("missing")', 'KeyError', "'missing'"),
])
def test_a_guest_refusal_comes_back_bounded_and_raises(program, error, detail):
    result = subprocess.run([sys.executable, '-B', '-I', '-c', exchange.RUNNER, program, 'x'],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and 'Traceback' not in result.stdout + result.stderr
    with pytest.raises(exchange.ExchangeRefused) as refused:
        exchange._result(result.stdout)
    assert refused.value.detail['exchange_error'] == error and refused.value.detail['detail'] == detail
    assert str(refused.value) == 'qualification_exchange_guest_refused'


def test_a_guest_result_passes_through_the_runner():
    result = subprocess.run([sys.executable, '-B', '-I', '-c', exchange.RUNNER,
                             'import json,sys\nprint(json.dumps(dict(ok=sys.argv[1])))', 'yes'],
                            capture_output=True, text=True, timeout=30)
    assert exchange._result(result.stdout) == {'ok': 'yes'}
