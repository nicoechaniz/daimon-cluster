import json
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from clusterctl import profile_renewal

DAY = 24 * 60 * 60 * 1000


def _runtime(tmp_path, *, remaining_ms, lifetime_ms=30 * DAY, now=None, count=3):
    now = time.time_ns() // 1_000_000 if now is None else now
    root = tmp_path / 'runtime'
    root.mkdir(exist_ok=True)
    rows = [{'descriptor': {'status': 'active', 'not_before_ms': now + remaining_ms - lifetime_ms,
                            'not_after_ms': now + remaining_ms}} for _ in range(count)]
    (root / 'runtime.json').write_text(json.dumps({'schema': 'dm.runtime.bundle/v8', 'capabilities': rows}))
    return root, now


def test_window_matches_matrix_rule():
    assert profile_renewal.window_ms({'not_before_ms': 0, 'not_after_ms': 30 * DAY}) == 7 * DAY
    assert profile_renewal.window_ms({'not_before_ms': 0, 'not_after_ms': 4 * DAY}) == DAY


def test_schedule_reports_due_and_expired(tmp_path):
    root, now = _runtime(tmp_path, remaining_ms=10 * DAY)
    assert profile_renewal.schedule(root, now)['due'] == 0
    root, now = _runtime(tmp_path, remaining_ms=2 * DAY)
    current = profile_renewal.schedule(root, now)
    assert current['due'] == 3 and current['expired'] == 0 and not current['all_expired']
    root, now = _runtime(tmp_path, remaining_ms=-1000)
    assert profile_renewal.schedule(root, now)['all_expired']


def test_not_due_never_calls_renewal(tmp_path):
    root, _ = _runtime(tmp_path, remaining_ms=10 * DAY)
    result = profile_renewal.maintain(root, lambda: pytest.fail('custody read'), tmp_path / 'state.json',
                                      renew=lambda **_: pytest.fail('renewed'))
    assert result['state'] == 'not-due'


def test_due_renewal_reads_password_and_reports(tmp_path, capsys):
    root, _ = _runtime(tmp_path, remaining_ms=2 * DAY)
    calls = []

    def renew(*, source, password, externally_quiesced):
        calls.append((source, password, externally_quiesced))
        return {'state': 'renewed', 'renewed': 3, 'due': 0, 'private': '/secret/path'}

    result = profile_renewal.maintain(root, lambda: bytearray(b'p' * 64), tmp_path / 'state.json', renew=renew)
    assert result['state'] == 'renewed' and 'private' not in result
    assert calls == [(root, b'p' * 64, True)]
    err = capsys.readouterr().err
    assert '/secret/path' not in err and 'p' * 64 not in err
    assert profile_renewal.load_state(tmp_path / 'state.json')['failures'] == 0


def test_failure_backs_off_without_retrying_until_due(tmp_path):
    root, now = _runtime(tmp_path, remaining_ms=2 * DAY)
    state = tmp_path / 'state.json'
    attempts = []

    def failing(**_):
        attempts.append(1)
        raise ValueError('upgrade_source_conflict')

    first = profile_renewal.maintain(root, lambda: bytearray(b'x'), state, renew=failing, now_ms=now)
    assert first['state'] == 'failed' and first['error'] == 'upgrade_source_conflict'
    second = profile_renewal.maintain(root, lambda: bytearray(b'x'), state, renew=failing, now_ms=now + 1000)
    assert second['state'] == 'deferred' and len(attempts) == 1
    later = now + profile_renewal.backoff_ms(1) * 2
    third = profile_renewal.maintain(root, lambda: bytearray(b'x'), state, renew=failing, now_ms=later)
    assert third['state'] == 'failed' and third['failures'] == 2 and len(attempts) == 2
    assert profile_renewal.backoff_ms(2) == 2 * profile_renewal.backoff_ms(1)
    assert profile_renewal.backoff_ms(50) == profile_renewal.BACKOFF_CAP_MS


def test_stale_socket_is_cleared_and_live_socket_refuses(tmp_path):
    import socket
    root, _ = _runtime(tmp_path, remaining_ms=2 * DAY)
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(root / 'matrix.sock'))
    stale.close()
    (root / 'matrix.sock').chmod(0o600)
    seen = []

    def renew(*, source, **_):
        seen.append(sorted(path.name for path in source.iterdir()))
        return {'state': 'renewed', 'renewed': 3}

    result = profile_renewal.maintain(root, lambda: bytearray(b'x'), tmp_path / 'state.json', renew=renew)
    assert result['state'] == 'renewed' and seen == [['runtime.json']]
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(str(root / 'matrix.sock'))
    (root / 'matrix.sock').chmod(0o600)
    live.listen(1)
    try:
        result = profile_renewal.maintain(root, lambda: pytest.fail('custody read'), tmp_path / 'other.json',
                                          renew=lambda **_: pytest.fail('renewed live runtime'))
        assert result['state'] == 'failed' and result['error'] == 'profile_renewal_runtime_busy'
        assert (root / 'matrix.sock').exists()
    finally:
        live.close()


def test_all_expired_always_attempts_despite_backoff(tmp_path):
    root, now = _runtime(tmp_path, remaining_ms=-1000)
    state = tmp_path / 'state.json'
    profile_renewal.save_state(state, {'schema': profile_renewal.STATE_SCHEMA, 'failures': 3,
                                       'next_attempt_ms': now + DAY})
    result = profile_renewal.maintain(root, lambda: bytearray(b'x'), state, now_ms=now,
                                      renew=lambda **_: {'state': 'renewed', 'renewed': 3})
    assert result['state'] == 'renewed'


def test_unsupported_sdk_changes_nothing(tmp_path, monkeypatch):
    root, _ = _runtime(tmp_path, remaining_ms=2 * DAY)
    monkeypatch.setattr(profile_renewal, 'sdk_renewal', lambda: None)
    before = (root / 'runtime.json').read_bytes()
    result = profile_renewal.maintain(root, lambda: pytest.fail('custody read'), tmp_path / 'state.json')
    assert result['state'] == 'unsupported'
    assert (root / 'runtime.json').read_bytes() == before


def test_monitor_requests_restart_only_when_due_supported_and_outside_backoff(tmp_path):
    root, now = _runtime(tmp_path, remaining_ms=10 * DAY)
    state = tmp_path / 'state.json'
    fired = []
    monitor = profile_renewal.Monitor(root, state, lambda: fired.append(1), supported=lambda: True,
                                      clock_ms=lambda: now)
    assert not monitor.check()
    root, now = _runtime(tmp_path, remaining_ms=2 * DAY)
    monitor.clock_ms = lambda: now
    profile_renewal.save_state(state, {'schema': profile_renewal.STATE_SCHEMA, 'failures': 1,
                                       'next_attempt_ms': now + 60_000})
    assert not monitor.check()
    monitor.supported = lambda: False
    profile_renewal.save_state(state, {'schema': profile_renewal.STATE_SCHEMA, 'failures': 0,
                                       'next_attempt_ms': 0})
    assert not monitor.check()
    monitor.supported = lambda: True
    assert monitor.check() and fired == [1] and monitor.requested.is_set()


def test_running_parent_stops_gracefully_for_renewal_and_renews_first(tmp_path, monkeypatch, capsys):
    from clusterctl import onboarding_runtime
    from clusterctl.admission_supervisor import AdmissionSupervisor
    package = tmp_path / 'package'
    package.mkdir()
    _runtime(package, remaining_ms=10 * DAY)
    target = SimpleNamespace(package=package, root=tmp_path, _reader=lambda: bytearray(b'k' * 64))
    holder = SimpleNamespace(configured_client=lambda _: None, ensure_enrolled=lambda *a, **k: None)
    monkeypatch.setattr(onboarding_runtime, 'ReceivingHolder', lambda _: holder)
    maintained = []
    real_maintain = profile_renewal.maintain
    monkeypatch.setattr(profile_renewal, 'maintain',
                        lambda *a, **k: maintained.append(a[0]) or real_maintain(*a, **k))

    class FastMonitor(profile_renewal.Monitor):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, interval_s=0.05, supported=lambda: True, **kwargs)
    monkeypatch.setattr(profile_renewal, 'Monitor', FastMonitor)
    owned = SimpleNamespace(process=None, supervisor=None)

    def start(**kwargs):
        owned.process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        owned.supervisor = AdmissionSupervisor(owned.process, None, {}, 15,
            lease_started_monotonic=time.monotonic())
        # Profiles enter their window while the body is serving.
        threading.Timer(0.1, lambda: _runtime(package, remaining_ms=2 * DAY)).start()

    def close():
        owned.process.terminate()
        owned.process.wait(timeout=5)
    owned.start, owned.close = start, close
    monkeypatch.setattr(onboarding_runtime, 'AdmittedDaemon', lambda *a: owned)
    monkeypatch.setattr(onboarding_runtime.signal, 'signal', lambda *a: None)
    assert onboarding_runtime.serve(target, {}) == onboarding_runtime.RENEWAL_RESTART_EXIT == 75
    assert maintained == [package / 'runtime']
    frames = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert any(frame.get('state') == 'restart-requested' for frame in frames)
    assert frames[-1]['requested_stop'] is True
