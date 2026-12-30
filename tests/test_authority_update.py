"""The body acts on its being's signed history, and only on what it can verify."""
from __future__ import annotations

import json
import os
import subprocess
import threading

import pytest

from clusterctl import authority_update, profile_renewal, rebirth_host, rebirth_renewal
from clusterctl.admission import AdmissionClient, AdmissionError, AdmissionUnavailable
from tests.test_admission import (  # noqa: F401
    _client,
    _coordinates,
    _enroll,
    _key,
    authority_fixture,
)
from tests.test_rebirth_renewal import ARGS, _launch, _Process, _source


def _sdk(states, applied=None, code=0):
    """An SDK that answers the status command and records the apply command."""
    seen = []

    def run(command, **options):
        action = command[10]
        seen.append(action)
        if action == 'authority-update-status':
            return subprocess.CompletedProcess(command, 0, json.dumps({'state': states}).encode(), b'')
        fd = int(command[command.index('--password-fd') + 1])
        assert options['pass_fds'] == (fd,) and os.read(fd, 4097) == b'q' * 48
        assert '--externally-quiesced' in command
        return subprocess.CompletedProcess(command, code, json.dumps(applied).encode() if applied else b'', b'')

    return run, seen


@pytest.mark.parametrize('state', ['none', 'retired'])
def test_nothing_is_applied_without_an_update(tmp_path, state):
    run, seen = _sdk(state)
    assert authority_update.settle(_source(tmp_path), run=run) == state
    assert seen == ['authority-update-status']


@pytest.mark.parametrize('state', ['update', 'unacknowledged', 'rejected', 'current'])
def test_a_retained_chain_goes_to_the_sdk_with_the_password_in_a_pipe(tmp_path, state, capsys):
    run, seen = _sdk(state, {'state': 'applied', 'epochs': 2, 'counter_after': 7})
    assert authority_update.settle(_source(tmp_path), run=run) == 'applied'
    assert seen == ['authority-update-status', 'apply-authority-update']
    assert json.loads(capsys.readouterr().err)['epochs'] == 2


def test_a_failed_update_is_reported_and_does_not_stop_the_start(tmp_path, capsys):
    run, _ = _sdk('update', code=1)
    assert authority_update.settle(_source(tmp_path), run=run) == 'failed'
    assert 'authority_update_sdk_rejected' in capsys.readouterr().err


def test_the_sdk_reason_is_named(tmp_path, capsys):
    run, _ = _sdk('update', {'state': 'failed', 'code': 'upgrade_unsafe_path'}, code=1)
    assert authority_update.settle(_source(tmp_path), run=run) == 'failed'
    assert json.loads(capsys.readouterr().err)['error'] == 'upgrade_unsafe_path'


def test_an_older_sdk_leaves_the_start_as_it_was(tmp_path):
    source = _source(tmp_path)
    assert authority_update.status(
        source, run=lambda command, **o: subprocess.CompletedProcess(command, 2, b'', b'')) == 'unsupported'


def test_an_update_re_attests_visibility_before_the_renewal(tmp_path, monkeypatch):
    source = _source(tmp_path)
    order = []
    monkeypatch.setattr(authority_update, 'settle', lambda s: order.append('update') or 'applied')
    monkeypatch.setattr(rebirth_renewal, 'reconcile_visibility',
                        lambda s: order.append('visibility') or {'state': 'reissued'})
    monkeypatch.setattr(rebirth_renewal, 'sdk_supported', lambda s: True)
    monkeypatch.setattr(profile_renewal, 'maintain', lambda *a, **k: order.append('renew') or {'state': 'not-due'})
    assert rebirth_renewal._prestart(tmp_path, lambda: source)['authority'] == 'applied'
    assert order == ['update', 'visibility', 'renew', 'visibility']


def test_a_retired_body_never_reaches_admission(tmp_path, monkeypatch):
    context = {'runtime_root': tmp_path, 'state': tmp_path / 's', 'source': {}, 'authority': 'retired'}
    monkeypatch.setattr(rebirth_renewal, 'prestart', lambda *a: context)
    monkeypatch.setattr(rebirth_host, 'launch_rebirth_host', lambda *a, **k: pytest.fail('started'))
    monkeypatch.setattr(authority_update, 'finish_retirement', lambda *a: 0)
    read_end, write_end = os.pipe()
    os.close(write_end)
    argv = [str(read_end) if item == '9' else item for item in ARGS]
    assert rebirth_renewal.main(argv) == 0


@pytest.mark.parametrize('state,expected', [('update', rebirth_renewal.RENEWAL_RESTART_EXIT), ('retired', 0)])
def test_a_chain_received_while_serving_stops_the_body_gracefully(tmp_path, monkeypatch, state, expected):
    process = _Process(code=0)
    _launch(monkeypatch, process, {'runtime_root': tmp_path, 'state': tmp_path / 's.json',
                                   'source': {}, 'authority': 'none'})
    monkeypatch.setattr(authority_update, 'CHECK_INTERVAL_S', 0.01)
    monkeypatch.setattr(authority_update.Watch.__init__, '__kwdefaults__', {'interval_s': 0.01})
    monkeypatch.setattr(authority_update, 'status', lambda source: state)
    finished = []
    monkeypatch.setattr(authority_update, 'finish_retirement', lambda *a: finished.append(a) or 0)
    threading.Timer(0.1, lambda: (tmp_path / authority_update.PENDING).write_text('{}')).start()
    assert rebirth_renewal.main(ARGS) == expected
    assert process.stopped.is_set() and bool(finished) == (state == 'retired')


@pytest.mark.parametrize('left_before', [False, True])
@pytest.mark.parametrize('state,expected', [('update', rebirth_renewal.RENEWAL_RESTART_EXIT), ('retired', 0)])
def test_a_chain_received_during_the_startup_is_not_missed(tmp_path, monkeypatch, state, expected, left_before):
    process = _Process(code=0)
    _launch(monkeypatch, process, {'runtime_root': tmp_path, 'state': tmp_path / 's.json',
                                   'source': {}, 'authority': 'failed' if left_before else 'none'})
    pending = tmp_path / authority_update.PENDING
    if left_before:
        pending.write_text('{}')

    def launch(*_args, **_options):
        # The runtime already serves, and retains the chain, before launch returns.
        replacement = tmp_path / 'new'
        replacement.write_text('{"received":1}')
        os.replace(replacement, pending)
        return process, {'ok': True}

    monkeypatch.setattr(rebirth_host, 'launch_rebirth_host', launch)
    # Only the comparison made at once can see it: the next one never comes.
    monkeypatch.setattr(authority_update.Watch.__init__, '__kwdefaults__', {'interval_s': 3600})
    monkeypatch.setattr(authority_update, 'status', lambda source: state)
    finished = []
    monkeypatch.setattr(authority_update, 'finish_retirement', lambda *a: finished.append(a) or 0)
    assert rebirth_renewal.main(ARGS) == expected
    assert process.stopped.is_set() and bool(finished) == (state == 'retired')


def test_a_file_left_by_a_failed_attempt_does_not_restart_the_body(tmp_path):
    (tmp_path / authority_update.PENDING).write_text('{}')
    changed = threading.Event()
    watch = authority_update.Watch(tmp_path, changed.set, interval_s=0.01)
    watch.start()
    assert not changed.wait(0.1)
    replacement = tmp_path / 'new'
    replacement.write_text('{"again":1}')
    os.replace(replacement, tmp_path / authority_update.PENDING)
    assert changed.wait(2)
    watch.stop()


def test_the_notice_is_left_once(tmp_path):
    root = tmp_path / 'matrix' / 'rt'
    assert authority_update.leave_notice(tmp_path, 'embodiment:x', root)
    path = authority_update.notice_path(tmp_path, root)
    first = path.read_bytes()
    assert not authority_update.leave_notice(tmp_path, 'embodiment:x', root)
    assert path.read_bytes() == first and path.stat().st_mode & 0o077 == 0
    assert [item.name for item in path.parent.iterdir()] == ['rt.json']


def test_unreachable_admission_is_retried_and_then_left_to_the_service_manager(tmp_path, monkeypatch, capsys):
    calls = []

    class Client:
        def revoke_own_holder(self):
            calls.append(1)
            raise AdmissionUnavailable('admission authority is unavailable')

    monkeypatch.setattr(rebirth_host, '_installed_identity', lambda *a: {})
    monkeypatch.setattr(rebirth_host, '_configured_admission_client', lambda *a, **k: Client())
    monkeypatch.setattr(authority_update.time, 'sleep', lambda s: None)
    monkeypatch.setattr(authority_update.revoke_own_enrollment, '__kwdefaults__', {'sleep': lambda s: None})
    assert authority_update.finish_retirement(tmp_path, 'embodiment:x', tmp_path / 'rt', tmp_path / 'c.json') == 1
    assert len(calls) == authority_update.REVOKE_ATTEMPTS
    assert json.loads(capsys.readouterr().err)['holder'] == 'failed'


def _pair(fixture, tmp_path):
    result = []
    for label in ('one', 'two'):
        holder = _key(tmp_path / f'keys/{label}.pem', f'holder-{label}')
        coordinates = _coordinates(label)
        client = _client(fixture['socket'], holder, fixture['authority'], coordinates)
        _enroll(client, fixture['registrar'], holder, coordinates, fixture['clock']())
        result.append((client, holder, coordinates))
    return result


def test_a_body_closes_only_its_own_enrollment(authority_fixture, tmp_path):  # noqa: F811
    (one, one_key, coordinates), (two, _two_key, _) = _pair(authority_fixture, tmp_path)
    one.acquire(ttl_s=30)
    two.acquire(ttl_s=30)
    assert one.revoke_own_holder() == {'revoked': True, 'already_revoked': False, 'retired_positions': 1,
                                       'holder_key_id': 'holder-one'}
    # A lost answer is repeated by a new launch of the same body.
    again = _client(authority_fixture['socket'], one_key, authority_fixture['authority'], coordinates)
    assert again.revoke_own_holder()['already_revoked'] is True
    with pytest.raises(AdmissionError):
        again.acquire(ttl_s=30)
    assert two.renew(ttl_s=30)['holder_key_id'] == 'holder-two'


def test_one_key_cannot_revoke_another(authority_fixture, tmp_path):  # noqa: F811
    (one, one_key, _), (two, _two_key, _) = _pair(authority_fixture, tmp_path)
    two.acquire(ttl_s=30)

    def proof(**changes):
        from clusterctl.admission import HOLDER_REVOCATION_SCHEMA

        value = {'schema': HOLDER_REVOCATION_SCHEMA, 'authority_key_id': one.authority_key_id,
                 'session_id': one.session_id, 'holder_key_id': 'holder-one', **changes}
        return {**value, 'signature': one_key.sign(
            json.dumps(value, sort_keys=True, separators=(',', ':')).encode())}

    for value in (proof(holder_key_id='holder-two'), proof(holder_key_id='holder-absent'),
                  proof(holder_key_id=None), proof(authority_key_id='another-authority'),
                  proof(session_id=two.session_id), {**proof(), 'signature': 'AAAA'},
                  {**proof(), 'target': 'holder-two'}, None):
        with pytest.raises(AdmissionError):
            one._call('revoke-own-holder', holder_revocation=value)
    assert two.renew(ttl_s=30)['holder_key_id'] == 'holder-two'
    assert isinstance(one, AdmissionClient) and one.acquire(ttl_s=30)['holder_key_id'] == 'holder-one'
