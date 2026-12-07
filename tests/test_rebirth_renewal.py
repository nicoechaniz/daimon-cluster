import json
import os
import subprocess
import threading
import time

import pytest

from clusterctl import profile_renewal, rebirth_host, rebirth_renewal

DAY = 24 * 60 * 60 * 1000


def _source(tmp_path):
    root = tmp_path / 'matrix' / ('a' * 32)
    root.mkdir(parents=True)
    now = time.time_ns() // 1_000_000
    rows = [{'descriptor': {'status': 'active', 'not_before_ms': now - 28 * DAY, 'not_after_ms': now + 2 * DAY}}]
    (root / 'runtime.json').write_text(json.dumps({'schema': 'dm.runtime.bundle/v8', 'capabilities': rows}))
    venv = tmp_path / 'sdk' / ('0' * 64) / 'venv'
    password = tmp_path / 'password'
    password.write_bytes(b'q' * 48)
    password.chmod(0o600)
    return {'runtime_root': root, 'password_file': password, 'venv': venv,
            'imports': venv.parent / 'runtime-imports', 'code': tmp_path / 'code'}


def test_sdk_command_uses_qualified_bootstrap(tmp_path):
    source = _source(tmp_path)
    command = rebirth_renewal.sdk_command(source, ['profile-renewal-status', '--source', 'x'])
    assert command[:5] == [str(source['venv'] / 'bin/python'), '-B', '-I', '-S', '-c']
    assert command[6:10] == [str(source['venv']), str(source['imports']), str(source['code']),
                             'daimon_matrix.operator_runtime_upgrade']
    assert command[10:] == ['profile-renewal-status', '--source', 'x']


def test_renewal_passes_password_only_through_inherited_pipe(tmp_path):
    source = _source(tmp_path)
    seen = {}

    def run(command, **options):
        fd = int(command[command.index('--password-fd') + 1])
        assert options['pass_fds'] == (fd,) and '--externally-quiesced' in command
        assert not any('q' * 48 in part for part in command)
        seen['password'] = os.read(fd, 4097)
        return subprocess.CompletedProcess(command, 0, json.dumps(
            {'state': 'renewed', 'renewed': 1, 'due': 0, 'counter_after': 5}).encode() + b'\n', b'')

    renew = rebirth_renewal.sdk_renewal(source, run=run)
    state = tmp_path / 'state.json'
    result = profile_renewal.maintain(source['runtime_root'], rebirth_renewal.password_reader(source), state,
                                      renew=renew)
    assert seen['password'] == b'q' * 48
    assert result['state'] == 'renewed' and result['counter_after'] == 5
    assert profile_renewal.load_state(state)['failures'] == 0


def test_rejected_renewal_is_recorded_with_backoff(tmp_path, capsys):
    source = _source(tmp_path)

    def run(command, **options):
        return subprocess.CompletedProcess(command, 1, b'', b'runtime_upgrade_rejected /private/path')

    state = tmp_path / 'state.json'
    result = profile_renewal.maintain(source['runtime_root'], rebirth_renewal.password_reader(source), state,
                                      renew=rebirth_renewal.sdk_renewal(source, run=run))
    assert result['state'] == 'failed' and result['error'] == 'profile_renewal_sdk_rejected'
    saved = profile_renewal.load_state(state)
    assert saved['failures'] == 1 and saved['next_attempt_ms'] > 0
    assert '/private/path' not in capsys.readouterr().err


def test_renewal_refuses_another_runtime(tmp_path):
    source = _source(tmp_path)
    renew = rebirth_renewal.sdk_renewal(source, run=lambda *a, **k: pytest.fail('ran'))
    with pytest.raises(ValueError):
        renew(source=tmp_path / 'other', password=b'x', externally_quiesced=True)
    with pytest.raises(ValueError):
        renew(source=source['runtime_root'], password=b'x', externally_quiesced=False)


def test_sdk_support_reads_only_the_renewal_usage(tmp_path):
    source = _source(tmp_path)

    def good(command, **_):
        assert command[10:] == ['renew-due-profiles', '--help']
        return subprocess.CompletedProcess(command, 0, b'usage: --password-fd PASSWORD_FD --externally-quiesced\n', b'')

    def old(command, **_):
        return subprocess.CompletedProcess(command, 2, b'', b'invalid choice')

    assert rebirth_renewal.sdk_supported(source, run=good)
    assert not rebirth_renewal.sdk_supported(source, run=old)


def test_state_path_is_private(tmp_path):
    path = rebirth_renewal.state_path(tmp_path, tmp_path / 'matrix' / 'abc')
    assert path == tmp_path / 'profile-renewal' / 'abc.json'
    assert (tmp_path / 'profile-renewal').stat().st_mode & 0o077 == 0


def test_prestart_reports_unobservable_source(tmp_path, capsys):
    assert rebirth_renewal.prestart(tmp_path, 'embodiment:x', tmp_path / 'missing.json') is None
    assert 'profile_renewal_source_rejected' in capsys.readouterr().err


class _Process:
    def __init__(self, code=0):
        self.code = code
        self.stopped = threading.Event()
        self.pid = 4242

    def wait(self):
        self.stopped.wait(5)
        return self.code


def _launch(monkeypatch, process, context):
    monkeypatch.setattr(rebirth_renewal, 'prestart', lambda *a: context)
    monkeypatch.setattr(rebirth_host, 'launch_rebirth_host', lambda *a, **k: (process, {'ok': True}))
    monkeypatch.setattr(rebirth_host, 'request_rebirth_host_shutdown', lambda p: p.stopped.set())
    monkeypatch.setattr(rebirth_host, 'wait_rebirth_host_shutdown', lambda p: None)
    monkeypatch.setattr(rebirth_renewal.signal, 'signal', lambda *a: None)


ARGS = ['--state-dir', '/s', '--embodiment-id', 'embodiment:x', '--password-fd', '9',
        '--native-source-profile', '/p.json']


def test_due_profiles_stop_gracefully_and_exit_for_renewal(monkeypatch, tmp_path):
    process = _Process(code=0)
    _launch(monkeypatch, process, {'runtime_root': tmp_path, 'state': tmp_path / 's.json'})

    class Monitor:
        def __init__(self, root, state, on_due, **options):
            self.on_due = on_due

        def start(self):
            threading.Thread(target=self.on_due).start()

        def stop(self):
            pass

    monkeypatch.setattr(profile_renewal, 'Monitor', Monitor)
    assert rebirth_renewal.main(ARGS) == rebirth_renewal.RENEWAL_RESTART_EXIT
    assert process.stopped.is_set()


def test_without_renewal_context_the_start_is_unchanged(monkeypatch, capsys):
    process = _Process(code=0)
    process.stopped.set()
    _launch(monkeypatch, process, None)
    monkeypatch.setattr(profile_renewal, 'Monitor', lambda *a, **k: pytest.fail('monitor'))
    assert rebirth_renewal.main(ARGS) == 0
    assert json.loads(capsys.readouterr().out) == {'ok': True}


def test_failed_runtime_still_reports_failure(monkeypatch, capsys):
    process = _Process(code=1)
    process.stopped.set()
    _launch(monkeypatch, process, None)
    assert rebirth_renewal.main(ARGS) == 1
    assert 'rebirth_host_process_failed' in capsys.readouterr().err
