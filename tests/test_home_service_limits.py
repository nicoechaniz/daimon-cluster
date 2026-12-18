"""Per-service package limits selected only by the operator's receiver capability."""

from copy import deepcopy
import base64
import io
import json
import os
from pathlib import Path
import sys

import pytest

from clusterctl.homes import service_runtime, service_socket
from clusterctl.homes.service_deploy import Deployments, configuration, grant_matches_recorded
from clusterctl.homes.service_package import (CEILINGS, DEFAULT_LIMITS, MiB, canonical, encoded_bytes,
                                              envelope_bytes, inspect, limits, sha, transfer_seconds)
from clusterctl.homes.service_runtime import Spooled, read_envelope, receiver
from tests import test_home_service_deploy as base
from tests.test_home_service_deploy import ManagerFixture, app_fixture, archive, envelope


@pytest.fixture
def setup(tmp_path):
    """The deployment test's receiver, grant, package and request."""
    return base.setup.__wrapped__(tmp_path)


def selected_value(value, raw):
    value = deepcopy(value)
    value['package']['sha256'] = sha(raw)
    return value


def test_absent_fields_keep_defaults_and_existing_capability_digest(setup):
    c = setup[0]
    before = sha(canonical(c))
    assert limits(receiver(deepcopy(c))) == DEFAULT_LIMITS
    assert sha(canonical(receiver(deepcopy(c)))) == before
    wide = dict(c, archive_bytes=256 * MiB, unpacked_bytes=256 * MiB, file_bytes=96 * MiB)
    assert limits(receiver(wide)) == CEILINGS


@pytest.mark.parametrize('change', [
    {'archive_bytes': 256 * MiB + 1}, {'unpacked_bytes': 257 * MiB}, {'file_bytes': 97 * MiB},
    {'file_bytes': 64 * MiB, 'unpacked_bytes': 32 * MiB}, {'archive_bytes': True},
    {'archive_bytes': '64'}, {'file_bytes': 0}, {'max_files': 8192}])
def test_limits_are_closed_and_bounded_by_hard_ceilings(setup, change):
    c, _, conf, *_ = setup
    with pytest.raises(ValueError, match='invalid_service_receiver'):
        receiver(dict(c, **change))
    conf = deepcopy(conf)
    conf['grants'][0]['receiver'].update(change)
    with pytest.raises(ValueError):
        configuration(conf)


def test_member_limits_follow_only_the_selected_receiver(setup):
    big = b'v' * (33 * MiB)
    raw, _ = archive(source=big)
    with pytest.raises(ValueError, match='service_package_digest_mismatch'):
        inspect(io.BytesIO(raw), sha(raw))  # Above the default 32 MiB archive bound.
    # The package cannot widen its own limit; the receiver selection does.
    selected = limits({'archive_bytes': 40 * MiB, 'file_bytes': 40 * MiB})
    manifest, members = inspect(io.BytesIO(raw), sha(raw), selected)
    assert manifest['entry'] == 'main.js' and members['main.js'][1] == len(big)
    narrow = limits({'archive_bytes': 40 * MiB, 'file_bytes': 34 * MiB, 'unpacked_bytes': 34 * MiB})
    inspect(io.BytesIO(raw), sha(raw), narrow)
    with pytest.raises(ValueError, match='service_package_digest_mismatch'):
        inspect(io.BytesIO(raw), sha(raw), limits({'archive_bytes': 33 * MiB, 'file_bytes': 34 * MiB}))
    with pytest.raises(ValueError, match='service_package_member_denied'):
        inspect(io.BytesIO(raw), sha(raw), limits({'archive_bytes': 40 * MiB, 'file_bytes': 32 * MiB}))


@pytest.fixture(autouse=True)
def restore_alarm_handler():
    import signal
    original = signal.getsignal(signal.SIGALRM)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, original)


def test_executor_streams_a_large_selected_package_through_main(setup, tmp_path, monkeypatch, capsys):
    c, _, _, _, _, _, value = setup
    c = dict(c, archive_bytes=48 * MiB, unpacked_bytes=48 * MiB, file_bytes=48 * MiB)
    code = os.urandom(40 * MiB)
    raw, _ = archive(source=code)
    value = selected_value(value, raw)
    config = tmp_path / 'receiver.json'
    config.write_bytes(json.dumps(c).encode())
    config.chmod(0o600)
    monkeypatch.setattr(service_runtime, 'Runtime', ManagerFixture)
    wire = canonical(envelope(c, value, raw))
    monkeypatch.setattr(sys, 'stdin', type('In', (), {'buffer': io.BytesIO(wire)})())
    monkeypatch.setattr(sys, 'argv', ['executor', '--config', str(config)])
    service_runtime.main()
    assert json.loads(capsys.readouterr().out) == {'state': 'ready', 'digest': sha(raw)}
    root = Path(c['root'])
    assert (Path(c['code']) / ('release-' + sha(raw)) / 'main.js').read_bytes() == code
    assert not list(root.glob('.incoming-*'))
    import signal
    assert signal.alarm(0) == 0  # main() leaves no pending deadline behind.


def test_executor_refuses_above_its_receiver_limit_with_request_digest(setup, tmp_path, monkeypatch, capsys):
    c, _, _, _, _, _, value = setup
    raw, _ = archive(source=os.urandom(33 * MiB))
    value = selected_value(value, raw)
    config = tmp_path / 'receiver.json'
    config.write_bytes(json.dumps(c).encode())
    config.chmod(0o600)
    monkeypatch.setattr(service_runtime, 'Runtime', ManagerFixture)
    monkeypatch.setattr(sys, 'stdin', type('In', (), {'buffer': io.BytesIO(canonical(envelope(c, value, raw)))})())
    monkeypatch.setattr(sys, 'argv', ['executor', '--config', str(config)])
    with pytest.raises(SystemExit):
        service_runtime.main()
    assert json.loads(capsys.readouterr().out) == {
        'state': 'refused', 'error': 'service_package_capacity', 'digest': sha(raw)}
    assert not list(Path(c['root']).glob('.incoming-*')) and not list(Path(c['code']).iterdir())


def wire(package):
    head = b'{"action":"apply","capability":"' + b'a' * 64 + b'","digest":"' + b'b' * 64 + b'",'
    return head + b'"package":' + package + b',"previous":null,"request_id":"r","schema":"s"}'


@pytest.mark.parametrize('package,error', [
    (b'"AA==AAAA"', 'invalid_service_envelope'),
    (b'"AAA"', 'invalid_service_envelope'),
    (b'"A***"', 'invalid_service_envelope'),
    (b'"' + b'A' * (encoded_bytes(DEFAULT_LIMITS) + 4) + b'"', 'service_package_capacity'),
    (b'1', 'invalid_service_envelope'),
])
def test_streamed_envelope_is_strict_and_bounded(package, error):
    hint = {}
    with pytest.raises(ValueError, match=error):
        read_envelope(io.BytesIO(wire(package)), io.BytesIO(), DEFAULT_LIMITS, hint, Spooled(None))
    assert hint == {'digest': 'b' * 64}


def test_streamed_envelope_refuses_a_second_package_field():
    raw = wire(b'"AAAA"').replace(b',"previous":', b',"package":"x","previous":')
    with pytest.raises(ValueError, match='invalid_service_envelope'):
        read_envelope(io.BytesIO(raw), io.BytesIO(), DEFAULT_LIMITS, {}, Spooled(None))


def test_streamed_envelope_decodes_across_chunk_boundaries(monkeypatch):
    monkeypatch.setattr(service_runtime, 'CHUNK', 7)
    data = os.urandom(1000)
    sink, spooled = io.BytesIO(), Spooled('/spool')
    value = read_envelope(io.BytesIO(wire(b'"' + base64.b64encode(data) + b'"')), sink,
                          DEFAULT_LIMITS, {}, spooled)
    assert sink.getvalue() == data and value['package'] is spooled and value['request_id'] == 'r'
    observe = json.dumps({'schema': 's', 'package': None, 'digest': 'c' * 64}, indent=1).encode()
    hint = {}
    assert read_envelope(io.BytesIO(observe), None, DEFAULT_LIMITS, hint)['package'] is None
    assert hint == {'digest': 'c' * 64}


def test_gateway_streams_exact_canonical_wire_and_selected_limit(setup, tmp_path):
    c, g, conf, _, _, _, value = setup
    raw, _ = archive(source=os.urandom(5 * MiB + 1))
    value = selected_value(value, raw)
    spool = tmp_path / 'package.tar'
    spool.write_bytes(raw)
    widened = dict(c, archive_bytes=64 * MiB)
    expected = sha(canonical(envelope(widened, value, raw)))
    script = tmp_path / 'receiver-fixture.py'
    script.write_text(
        'import hashlib,json,os,sys\n'
        'raw=sys.stdin.buffer.read()\n'
        f'assert hashlib.sha256(raw).hexdigest()=={expected!r}\n'
        'assert os.environ["DM_HOME_SERVICE_ARCHIVE_BYTES"]==str(64*1024**2)\n'
        'print(json.dumps({"state":"ready","digest":json.loads(raw)["digest"]}))\n')
    conf = deepcopy(conf)
    conf['grants'][0]['receiver'] = widened
    conf['grants'][0]['command'] = [sys.executable, str(script)]
    assert Deployments(conf).execute(conf['grants'][0], value, spool) == {'state': 'ready', 'digest': sha(raw)}


def test_gateway_fetch_uses_selected_limit_and_leaves_no_spool(setup, tmp_path):
    c, _, conf, _, _, artifact, value = setup
    raw, _ = archive(source=os.urandom(33 * MiB))
    value = selected_value(value, raw)
    app, _ = app_fixture(tmp_path, conf, raw, artifact)
    deployments = app.service_deployments
    with pytest.raises(ValueError, match='service_package_digest_mismatch'):
        with deployments.package(app, 'one', value, c):
            pass
    wide = dict(c, archive_bytes=40 * MiB, file_bytes=40 * MiB)
    with deployments.package(app, 'one', value, wide) as spool:
        assert spool.read_bytes() == raw and spool.stat().st_mode & 0o777 == 0o600
    assert not list(deployments.state.glob('.package-*'))


def test_selecting_limits_keeps_completed_records_but_nothing_else(setup):
    _, g, *_ = setup
    recorded = sha(canonical(g))
    widened = deepcopy(g)
    widened['receiver']['archive_bytes'] = 40 * MiB
    assert grant_matches_recorded(recorded, widened)
    moved = deepcopy(widened)
    moved['receiver']['port'] = 4188
    assert not grant_matches_recorded(recorded, moved)
    assert not grant_matches_recorded(sha(canonical(widened)), g)


def test_socket_relay_bound_comes_from_the_gateway_selected_limit(tmp_path):
    assert service_socket.input_limit({}) == service_socket.MAX_INPUT
    selected = limits({'archive_bytes': 256 * MiB})
    assert service_socket.input_limit({'DM_HOME_SERVICE_ARCHIVE_BYTES': str(256 * MiB)}) == envelope_bytes(selected)
    for bad in (str(257 * MiB), '-1', 'x'):
        with pytest.raises(ValueError):
            service_socket.input_limit({'DM_HOME_SERVICE_ARCHIVE_BYTES': bad})


def test_large_archives_get_a_proportional_finite_deadline():
    assert transfer_seconds(DEFAULT_LIMITS) == 0
    assert transfer_seconds(limits({'archive_bytes': 40 * MiB})) == 2
    assert transfer_seconds(CEILINGS) == 56


def test_receipt_of_a_many_file_package_fits_the_receipt_read_bound(setup):
    import tarfile
    c, _, _, _, _, _, value = setup
    files = {f'public/asset-{i:04d}-with-a-longer-descriptive-name.bin': b'%d' % i for i in range(900)}
    files['main.js'] = b'console.log(1)'
    spec = dict(schema='dm.home-service-package/v1', service='workshop', runtime='node24-http',
                entry='main.js', state_schema='v1', health={'path': '/health', 'sha256': sha(b'ok')},
                files=[{'path': n, 'sha256': sha(d)} for n, d in files.items()])
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for n, data in [('service.json', canonical(spec)), *files.items()]:
            info = tarfile.TarInfo(n)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    raw = stream.getvalue()
    value = selected_value(value, raw)
    worker = ManagerFixture(c)
    assert worker.run(envelope(c, value, raw))['state'] == 'ready'
    assert (worker.root / 'current.json').stat().st_size > 65536
