"""Readiness cleanup preserves real native serving failures for diagnostics."""
import os
import threading
import time
from types import SimpleNamespace

import pytest
from daimon_matrix import daemon

from clusterctl.onboarding import OnboardingError
from clusterctl.onboarding_views import serve_views


def view():
    return SimpleNamespace(messaging_http=None, peer_dispatcher=None, socket_path='matrix.sock',
        peer_context=None, service=SimpleNamespace(router=None, messaging=None),
        egress=SimpleNamespace(validate_registry=lambda paths: None))


def test_pre_ready_worker_refusal_survives_readiness_cleanup(monkeypatch):
    original = OSError('private startup detail must remain out of public diagnostics')

    def fail(*args, **kwargs):
        raise original

    monkeypatch.setattr(daemon, 'serve_forever', fail)
    with pytest.raises(OnboardingError, match='onboarding_runtime_view_failed') as raised:
        serve_views([view()], threading.Event())
    assert raised.value.__cause__ is original


def test_readiness_eof_without_worker_exception_remains_not_ready(monkeypatch):
    monkeypatch.setattr(daemon, 'serve_forever', lambda *args, **kwargs: None)
    with pytest.raises(OnboardingError, match='onboarding_runtime_not_ready') as raised:
        serve_views([view()], threading.Event())
    assert raised.value.__cause__ is None


def test_successful_view_preserves_actual_ready_handshake(monkeypatch):
    stop = threading.Event()
    reader, writer = os.pipe()

    def ready(runtime, *, stop, ready_descriptor):
        os.write(ready_descriptor, b'READY\n')
        os.close(ready_descriptor)
        stop.wait()

    monkeypatch.setattr(daemon, 'serve_forever', ready)
    errors = []

    def run():
        try:
            serve_views([view()], stop, ready_descriptor=writer)
        except BaseException as error:
            errors.append(error)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        import select
        assert select.select([reader], [], [], 2)[0]
        assert os.read(reader, 16) == b'READY\n'
    finally:
        stop.set()
        worker.join(timeout=2)
        os.close(reader)
    assert not worker.is_alive()
    assert not errors


@pytest.mark.parametrize('delay_seconds,explicit_deadline', [(6, True), (70, False)])
def test_slow_view_uses_the_shared_startup_deadline_not_a_five_second_subwindow(
        monkeypatch, delay_seconds, explicit_deadline):
    import select
    stop = threading.Event()
    release = threading.Event()
    reader, writer = os.pipe()
    now = [time.monotonic_ns()]
    deadline = now[0] + (60 if explicit_deadline else 180) * 1_000_000_000
    original_select = select.select
    calls = []
    observed = []

    def ready(runtime, *, stop, ready_descriptor, startup_deadline_ns):
        observed.append(startup_deadline_ns)
        release.wait(2)
        os.write(ready_descriptor, b'READY\n')
        os.close(ready_descriptor)
        stop.wait()

    def delayed_select(*args):
        calls.append(True)
        if len(calls) == 1:
            now[0] += delay_seconds * 1_000_000_000
            release.set()
            return [], [], []
        return original_select(*args)

    monkeypatch.setattr(daemon, 'serve_forever', ready)
    monkeypatch.setattr(time, 'monotonic_ns', lambda: now[0])
    monkeypatch.setattr(time, 'monotonic', lambda: now[0] / 1_000_000_000)
    monkeypatch.setattr(select, 'select', delayed_select)
    errors = []

    def run():
        try:
            serve_views([view()], stop, ready_descriptor=writer,
                startup_deadline_ns=deadline if explicit_deadline else None)
        except BaseException as error:
            errors.append(error)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert original_select([reader], [], [], 2)[0]
        assert os.read(reader, 16) == b'READY\n'
    finally:
        stop.set()
        release.set()
        worker.join(timeout=2)
        os.close(reader)
    assert not worker.is_alive() and not errors
    assert observed == [deadline]


@pytest.mark.parametrize('code,exposed', [('reader_journal_deadline_expired', True),
    ('private arbitrary diagnostic content', False)])
def test_native_recovery_diagnostic_keeps_only_closed_values(capsys, code, exposed):
    import json
    from clusterctl.onboarding_runtime import report_child_refusal
    error = OnboardingError('private exception message')
    error.recovery_failure = {'stage': 'append', 'code': code}
    report_child_refusal(error)
    result = json.loads(capsys.readouterr().err)
    detail = result['exceptions'][0]
    assert ('reader_recovery_failure' in detail) is exposed
    assert 'private' not in json.dumps(result)


@pytest.mark.parametrize('readings,base_reads', [(0, False), (1, True), (2, False)])
def test_owner_clients_reach_the_reading_that_lives_in_the_group_view(monkeypatch, readings, base_reads):
    """The group's view admits messaging only: without this nobody could ask."""
    from dataclasses import dataclass, field

    @dataclass(frozen=True)
    class Service:
        capabilities: tuple
        published: object = None
        router: object = None
        messaging: object = None

    @dataclass(frozen=True)
    class View:
        socket_path: str
        service: Service
        messaging_http: object = None
        peer_dispatcher: object = None
        peer_context: object = None
        egress: object = field(default_factory=lambda: SimpleNamespace(validate_registry=lambda paths: None))

    base = View('matrix.sock', Service(('source.pull',)))
    groups = [View(f'tribe-{index}.sock', Service(('messaging.send',), published=object()))
              for index in range(readings)] or [View('tribe.sock', Service(('messaging.send',)))]
    served = {}
    stop = threading.Event()

    def ready(runtime, *, stop, ready_descriptor):
        served[runtime.socket_path] = runtime
        os.write(ready_descriptor, b'READY\n')
        os.close(ready_descriptor)
        stop.wait()

    monkeypatch.setattr(daemon, 'serve_forever', ready)
    reader, writer = os.pipe()
    worker = threading.Thread(target=serve_views, args=([base, *groups], stop), kwargs={'ready_descriptor': writer})
    worker.start()
    try:
        assert os.read(reader, 16) == b'READY\n'
    finally:
        stop.set()
        worker.join(timeout=5)
        os.close(reader)
    owner = served['matrix.sock']
    assert owner.service.published is (groups[0].service.published if base_reads else None)
    # Only the reading is shared: neither view gains the other's clients.
    assert owner.service.capabilities == ('source.pull',)
    assert [served[group.socket_path] for group in groups] == groups
    assert base.service.published is None
