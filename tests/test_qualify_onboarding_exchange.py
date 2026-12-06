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
                                  'PUBLISHED', 'RUNNER', 'RUN_PROGRAM', 'SINK_PROGRAM', 'FIND_SDK',
                                  'GATEWAY_PROGRAM', 'RELAY_PROGRAM'])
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

        def retire(self, relay=None):
            assert relay is None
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


# -- operator-selected Gateway general conversation as the echo target --------

SURFACE_REF = 'conversation:test-general'
AUDIENCE = ['human:test']


def _binding(tmp_path, **changes):
    value = dict(schema=exchange.ECHO_TARGET_SCHEMA, kind=exchange.GATEWAY_TARGET,
                 socket='/home/agent/.local/state/gateway-echo/echo.sock', surface_ref=SURFACE_REF)
    value.update(changes)
    value = {k: v for k, v in value.items() if v is not None}
    path = tmp_path / 'binding.json'
    path.write_text(json.dumps(value))
    return path


def test_the_default_echo_target_is_the_disposable_sink(monkeypatch):
    assert exchange.target_summary(None) == dict(kind='disposable-sink', roles=['founder', 'entrant'],
                                                 surface_ref=exchange.SURFACE)
    assert not exchange.routed(None, 'founder') and not exchange.routed(None, 'entrant')


def test_an_operator_binding_selects_a_gateway_target_without_its_socket_in_the_receipt(tmp_path):
    key = exchange._b64(b'\x02' * 32)
    target = exchange.echo_target(_binding(tmp_path, roles=['entrant'], receipt_key=key))
    assert target == dict(kind='gateway-general-conversation', socket='/home/agent/.local/state/gateway-echo/echo.sock',
                          surface_ref=SURFACE_REF, roles=['entrant'], receipt_key=key)
    assert exchange.routed(target, 'entrant') and not exchange.routed(target, 'founder')
    summary = exchange.target_summary(target)
    assert summary['kind'] == 'gateway-general-conversation' and summary['sink_roles'] == ['founder']
    assert summary['surface_ref'] == SURFACE_REF and 'socket' not in json.dumps(summary)
    assert '/home/agent' not in json.dumps(summary)
    assert exchange.echo_target(_binding(tmp_path))['roles'] == ['founder', 'entrant']


@pytest.mark.parametrize('changes', [
    dict(schema='other/v1'), dict(kind='disposable-sink'), dict(socket='relative.sock'),
    dict(socket='/' + 'a' * 120), dict(socket=exchange.SINK), dict(socket='/x/../y.sock'),
    dict(surface_ref=''), dict(roles=[]), dict(roles=['founder', 'founder']), dict(roles=['steward']),
    dict(receipt_key='short'), dict(extra=True), dict(surface_ref=None),
    dict(relay=dict(kind='tcp', port=47250)), dict(relay=dict(kind='vsock', port=80)),
    dict(relay=dict(kind='vsock', port='47250')), dict(relay=dict(kind='vsock', port=exchange.PORT)),
    dict(relay=dict(kind='vsock')), dict(relay=dict(kind='vsock', port=47250), socket='/run/echo.sock'),
])
def test_an_invalid_binding_is_refused(tmp_path, changes):
    with pytest.raises(OnboardingError, match='qualification_exchange_echo_target_invalid'):
        exchange.echo_target(_binding(tmp_path, **changes))


def test_a_relay_binding_is_kept_and_summarized_without_its_socket(tmp_path):
    target = exchange.echo_target(_binding(tmp_path, relay=dict(kind='vsock', port=47250)))
    assert target['relay'] == dict(kind='vsock', port=47250)
    summary = exchange.target_summary(target)
    assert summary['relay'] == 'vsock' and summary['label'] == exchange.TEST_LABEL.strip()
    assert '/home/agent' not in json.dumps(summary)


def test_messages_to_a_real_gateway_say_they_are_a_test():
    assert exchange.texts(None) == exchange.TEXTS
    labelled = exchange.texts(dict(kind=exchange.GATEWAY_TARGET))
    assert all(text == exchange.TEST_LABEL + exchange.TEXTS[role] for role, text in labelled.items())
    assert labelled['founder'].startswith('[PRUEBA e2e onboarding] ')


def test_mailbox_echo_goes_to_the_bound_gateway_surface_and_audience():
    body = type('B', (), dict(address='entrant@dm-qualify-e2e-0', bridge='198.18.7.3',
                              plan=dict(name='entrant', owner='qualify-owner')))()
    echo = dict(socket='/home/agent/gateway.sock', surface_ref=SURFACE_REF, audience=AUDIENCE)
    assert exchange.mailbox_block(body, routes=[], echo=echo)['echo'] == echo
    assert exchange.mailbox_block(body, routes=[])['echo']['socket'] == exchange.SINK


class _Gateway:
    """A local fake of the conversation's owner socket: status, list, inspect."""

    def __init__(self, path, key, surface=SURFACE_REF, prior=3):
        import threading
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.key = key or Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes_raw()
        self.descriptor = dict(kind='conversation-journal/v1', surface_ref=surface, audience=AUDIENCE,
                               receipt_key=exchange._b64(public))
        self.rows = []
        self.tamper = False
        for index in range(prior):
            self.publish('earlier private text ' + str(index))
        old = os.umask(0o177)
        try:
            self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.server.bind(path)
        finally:
            os.umask(old)
        self.server.listen(8)
        self.commands = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def publish(self, text):
        sequence = len(self.rows) + 1
        identifier = '00000000-0000-4000-8000-' + str(sequence).zfill(12)
        body = dict(schema='dm.visibility.publication-receipt/v1', request_sha256='0' * 64,
                    publication_id=identifier, surface_ref=self.descriptor['surface_ref'],
                    audience=self.descriptor['audience'], text_sha256=hashlib.sha256(text.encode()).hexdigest(),
                    committed_at_ms=1000 + sequence, sequence=sequence, durable=True)
        signature = self.key.sign(exchange._canonical_receipt(body))
        self.rows.append(dict(text=text, receipt=dict(body, signature=exchange._b64(signature))))

    def answer(self, command):
        if command == 'matrix publication status':
            return self.descriptor
        if command.startswith('matrix publication list '):
            after = int(command.rsplit(' ', 1)[1])
            rows = [row for row in self.rows if row['receipt']['sequence'] > after]
            items = [dict(publication_id=row['receipt']['publication_id'], preview=row['text'][:512],
                          sequence=row['receipt']['sequence'], part_index=0, part_count=1) for row in rows[:2]]
            return dict(items=items, next_after=items[-1]['sequence'] if items else after, more=len(rows) > 2)
        if command.startswith('matrix publication inspect '):
            identifier = command.rsplit(' ', 1)[1]
            [row] = [row for row in self.rows if row['receipt']['publication_id'] == identifier]
            receipt = dict(row['receipt'])
            if self.tamper:
                receipt['committed_at_ms'] += 1
            return receipt
        return None

    def serve(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with connection:
                raw = b''
                while not raw.endswith(b'\n'):
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
                command = json.loads(raw)['command']
                self.commands.append(command)
                result = self.answer(command)
                connection.sendall(json.dumps(dict(ok=result is not None, result=result)).encode() + b'\n')

    def close(self):
        self.server.close()


def _guest(path, mode, request=None):
    result = subprocess.run([sys.executable, '-B', '-I', '-c', exchange.RUNNER, exchange.GATEWAY_PROGRAM, path, mode],
                            input=None if request is None else json.dumps(request),
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return exchange._result(result.stdout)


@pytest.fixture
def gateway():
    directory = Path(tempfile.mkdtemp(prefix='qg-', dir='/tmp'))
    path = str(directory / 'g.sock')
    served = _Gateway(path, None)
    try:
        yield path, served
    finally:
        served.close()
        for item in directory.iterdir():
            item.unlink()
        directory.rmdir()


def test_a_verified_gateway_receipt_after_the_baseline_establishes_the_echo(gateway, tmp_path):
    path, served = gateway
    target = exchange.echo_target(_binding(tmp_path, receipt_key=served.descriptor['receipt_key']))
    baseline = _guest(path, 'baseline')
    assert exchange.check_descriptor(target, baseline['descriptor']) == served.descriptor
    # The baseline returns only the cursor, never earlier conversation content.
    assert baseline['cursor'] == 3 and 'earlier private text' not in json.dumps(baseline)
    text = exchange.TEXTS['entrant']
    served.publish('Mensaje a la tribu\n\n' + text)
    served.publish('Mensaje a la tribu\n\n' + exchange.TEXTS['founder'])
    observed = _guest(path, 'observe', dict(cursor=baseline['cursor'], suffix='\n\n' + text))
    assert len(observed['items']) == 1
    echo = exchange.gateway_echo(baseline, observed, text, 'published')
    assert echo['receipt_observed'] is True and echo['verified'] == 1 and echo['committed'] == 1
    assert echo['target'] == 'gateway-general-conversation' and echo['surface_ref'] == SURFACE_REF
    assert echo['receipts'][0]['sequence'] == 4
    # Matrix never recorded the target's acknowledgment: not established.
    assert exchange.gateway_echo(baseline, observed, text, 'failed')['receipt_observed'] is False


def test_no_receipt_a_tampered_receipt_or_an_earlier_echo_is_not_delivery(gateway):
    path, served = gateway
    text = exchange.TEXTS['founder']
    served.publish('Mensaje a la tribu\n\n' + text)  # before the baseline: an earlier run
    baseline = _guest(path, 'baseline')
    nothing = _guest(path, 'observe', dict(cursor=baseline['cursor'], suffix='\n\n' + text))
    assert nothing == dict(items=[])
    assert exchange.gateway_echo(baseline, nothing, text, 'published')['receipt_observed'] is False
    # An earlier echo reported after a stale cursor never verifies for this run.
    stale = _guest(path, 'observe', dict(cursor=0, suffix='\n\n' + text))
    assert stale['items'] and exchange.gateway_echo(baseline, stale, text, 'published')['verified'] == 0
    served.publish('Mensaje a la tribu\n\n' + text)
    served.tamper = True
    tampered = _guest(path, 'observe', dict(cursor=baseline['cursor'], suffix='\n\n' + text))
    echo = exchange.gateway_echo(baseline, tampered, text, 'published')
    assert echo['committed'] == 1 and echo['verified'] == 0 and echo['receipt_observed'] is False


def test_a_different_conversation_or_receipt_key_is_refused_before_any_send(gateway, tmp_path):
    path, served = gateway
    baseline = _guest(path, 'baseline')
    other = exchange.echo_target(_binding(tmp_path, surface_ref='conversation:someone-else'))
    with pytest.raises(OnboardingError, match='qualification_exchange_echo_target_mismatch'):
        exchange.check_descriptor(other, baseline['descriptor'])
    pinned = exchange.echo_target(_binding(tmp_path, receipt_key=exchange._b64(b'\x03' * 32)))
    with pytest.raises(OnboardingError, match='qualification_exchange_echo_target_mismatch'):
        exchange.check_descriptor(pinned, baseline['descriptor'])


def test_an_unsafe_target_socket_is_refused_in_the_guest(gateway):
    path, _ = gateway
    os.chmod(path, 0o666)
    try:
        result = subprocess.run([sys.executable, '-B', '-I', '-c', exchange.RUNNER, exchange.GATEWAY_PROGRAM,
                                 path, 'baseline'], capture_output=True, text=True, timeout=60)
        with pytest.raises(exchange.ExchangeRefused) as refused:
            exchange._result(result.stdout)
        assert refused.value.detail['detail'] == 'qualification_exchange_echo_target_unsafe'
    finally:
        os.chmod(path, 0o600)


@pytest.mark.parametrize('established', [[exchange.GATEWAY_ECHO], []])
def test_only_an_observed_gateway_receipt_moves_the_echo_to_established(monkeypatch, established):
    monkeypatch.setattr(exchange, 'run', lambda root, fixture, tribe: dict(state='complete', established=established))
    fixture = type('F', (), dict(root=Path('/state')))()
    report = _report()
    e2e._exchange(fixture, report, dict(tribe_ref='dm:tribe:v1:test'))
    assert report['state'] == 'complete'
    assert (exchange.GATEWAY_ECHO in report['established']) is bool(established)
    assert (exchange.GATEWAY_ECHO in report['not_established']) is not bool(established)


def test_an_incomplete_exchange_establishes_nothing(monkeypatch):
    monkeypatch.setattr(exchange, 'run', lambda root, fixture, tribe: dict(
        state='incomplete', established=[exchange.GATEWAY_ECHO]))
    fixture = type('F', (), dict(root=Path('/state')))()
    report = _report()
    e2e._exchange(fixture, report, dict(tribe_ref='dm:tribe:v1:test'))
    assert report['state'] == 'incomplete' and 'established' not in report


BASE = ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
        '--release-digest', 'b' * 64, '--test-identity']


@pytest.mark.parametrize('extra', [
    ['--echo-target', 'gateway-general-conversation'],
    ['--echo-binding', '/binding.json'],
    ['--echo-target', 'gateway-general-conversation', '--echo-binding', '/binding.json'],
    ['--echo-target', 'somewhere-else'],
])
def test_a_gateway_echo_target_needs_an_explicit_binding_and_the_exchange(extra):
    with pytest.raises(SystemExit) as stopped:
        e2e.main(BASE + extra)
    assert stopped.value.code == 2
