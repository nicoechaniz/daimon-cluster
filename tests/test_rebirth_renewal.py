import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from clusterctl import profile_renewal, rebirth_host, rebirth_renewal, renewal_visibility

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


HOST_ARGS = ['--state-dir', '/s', '--embodiment-id', 'embodiment:x', '--password-fd', '9',
             '--renewal-sdk-profile', '/r.json', '--admission-body-observer',
             '--visibility-installation', '/v/installation.json']


def _host_source(tmp_path, visibility=None):
    source = _source(tmp_path)
    descriptor = os.open(source.pop('password_file'), os.O_RDONLY)
    return {**source, 'password_fd': descriptor, 'visibility': visibility, 'visibility_sdk': 'parent'}


def test_host_password_is_read_in_place_for_the_runtime_child(tmp_path):
    source = _host_source(tmp_path)
    try:
        read = rebirth_renewal.password_reader(source)
        assert read() == b'q' * 48 and read() == b'q' * 48
        # The runtime child still reads the whole password from the same descriptor.
        assert os.read(source['password_fd'], 4097) == b'q' * 48
    finally:
        os.close(source['password_fd'])


def test_host_resolution_requires_a_regular_password_file(monkeypatch, tmp_path):
    root = tmp_path / 'matrix' / ('b' * 32)
    root.mkdir(parents=True)
    (root / 'runtime.json').write_text('{}')
    profile = tmp_path / 'renewal-sdk.json'
    from clusterctl.rebirth import canonical_bytes
    profile.write_bytes(canonical_bytes({'schema': rebirth_renewal.SDK_PROFILE_SCHEMA, 'code': '/c',
                                         'code_digest': '0' * 64, 'home': '/h'}))
    profile.chmod(0o600)
    password = tmp_path / 'password'
    password.write_bytes(b'q' * 48)
    password.chmod(0o600)
    from clusterctl import matrix_host
    monkeypatch.setattr(matrix_host, 'matrix_root', lambda *a: root)
    monkeypatch.setattr(rebirth_renewal, '_selected_sdk', lambda value: {'venv': tmp_path / 'v',
                        'imports': tmp_path / 'i', 'code': Path(value['code'])})
    descriptor = os.open(password, os.O_RDONLY)
    read_end, write_end = os.pipe()
    try:
        source = rebirth_renewal.resolve_host(tmp_path, 'embodiment:x', profile, descriptor,
                                              Path('/v/installation.json'))
        assert source['runtime_root'] == root and source['password_fd'] == descriptor
        assert source['visibility'] == Path('/v/installation.json') and source['visibility_sdk'] == 'parent'
        with pytest.raises(rebirth_renewal.RenewalSourceError):
            rebirth_renewal.resolve_host(tmp_path, 'embodiment:x', profile, read_end)
        with pytest.raises(rebirth_renewal.RenewalSourceError):
            rebirth_renewal.resolve_host(tmp_path, 'embodiment:x', profile, descriptor, Path('relative.json'))
    finally:
        for fd in (descriptor, read_end, write_end):
            os.close(fd)


def test_renewal_creates_the_missing_custody_lock_before_the_sdk_runs(tmp_path):
    source = _source(tmp_path)
    lock = source['runtime_root'] / rebirth_renewal.CUSTODY_LOCK

    def run(command, **options):
        assert lock.is_file() and lock.stat().st_size == 0 and lock.stat().st_mode & 0o077 == 0
        return subprocess.CompletedProcess(command, 0, json.dumps({'state': 'renewed'}).encode(), b'')

    renew = rebirth_renewal.sdk_renewal(source, run=run)
    assert renew(source=source['runtime_root'], password=b'q' * 48, externally_quiesced=True)['state'] == 'renewed'
    assert rebirth_renewal.ensure_custody_lock(source['runtime_root']) is False


def test_visibility_helper_runs_with_the_sdk_that_verifies_the_installation(tmp_path, monkeypatch):
    source = {**_source(tmp_path), 'visibility_sdk': 'selected'}
    command = rebirth_renewal.visibility_command(source, ['--source', 'x'])
    assert command[:5] == [str(source['venv'] / 'bin/python'), '-B', '-I', '-S', '-c']
    assert command[6:10] == [str(source['venv']), str(source['imports']), str(source['code']),
                             str(rebirth_renewal.VISIBILITY_HELPER)]
    assert rebirth_renewal.VISIBILITY_HELPER.is_file()
    monkeypatch.setenv('PYTHONPATH', os.pathsep.join(['/parent', '/parent/matrix-sdk', 'relative']))
    command = rebirth_renewal.visibility_command({**source, 'visibility_sdk': 'parent'}, ['--source', 'x'])
    assert command[1:4] == ['-B', '-I', '-c']
    assert json.loads(command[5]) == ['/parent', '/parent/matrix-sdk']
    assert command[6:] == [str(rebirth_renewal.VISIBILITY_HELPER), '--source', 'x']


def _visibility_run(seen, code, outcome):
    def run(command, **options):
        fd = int(command[command.index('--password-fd') + 1])
        assert options['pass_fds'] == (fd,)
        assert not any('q' * 48 in part for part in command)
        seen['password'] = os.read(fd, 4097)
        seen['installation'] = command[command.index('--installation') + 1]
        return subprocess.CompletedProcess(command, code, json.dumps(outcome).encode() + b'\n', b'')
    return run


def test_reconcile_reissues_through_a_password_pipe(tmp_path, capsys):
    source = _host_source(tmp_path, visibility=tmp_path / 'installation.json')
    seen = {}
    try:
        result = rebirth_renewal.reconcile_visibility(source, run=_visibility_run(
            seen, 0, {'state': 'reissued', 'reissued': True, 'installation_generation': 6}))
    finally:
        os.close(source['password_fd'])
    assert result == {'state': 'reissued', 'installation_generation': 6}
    assert seen == {'password': b'q' * 48, 'installation': str(tmp_path / 'installation.json')}
    assert '"reissued"' in capsys.readouterr().err


def test_reconcile_reports_unrelated_and_failed_installations(tmp_path, capsys):
    source = _host_source(tmp_path, visibility=tmp_path / 'installation.json')
    try:
        assert rebirth_renewal.reconcile_visibility(source, run=_visibility_run(
            {}, rebirth_renewal.VISIBILITY_UNRELATED_EXIT, {'state': 'unrelated'})) == {'state': 'unrelated'}
        assert rebirth_renewal.reconcile_visibility(source, run=_visibility_run(
            {}, 1, {'state': 'failed', 'error': 'egress_installation_invalid'})) == {
                'state': 'failed', 'error': 'egress_installation_invalid'}
        assert rebirth_renewal.reconcile_visibility(source, run=_visibility_run(
            {}, 1, {'state': 'failed', 'error': '/private/path'}))['error'] == 'renewal_visibility_rejected'
        assert rebirth_renewal.reconcile_visibility(source, run=_visibility_run(
            {}, 0, {'state': 'current'})) == {'state': 'current'}
    finally:
        os.close(source['password_fd'])
    assert '/private/path' not in capsys.readouterr().err
    assert rebirth_renewal.reconcile_visibility({'visibility': None}) == {'state': 'none'}


def test_the_tribe_mailbox_is_reconciled_with_the_sdk_that_serves_it(tmp_path, capsys):
    source = {**_host_source(tmp_path), 'tribe': tmp_path / 'tribe'}
    seen = []

    def run(command, **options):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, b'{"state": "reissued"}\n', b'')

    try:
        assert rebirth_renewal.reconcile_tribe(source, run=run) == {'state': 'reissued'}
    finally:
        os.close(source['password_fd'])
    assert str(rebirth_renewal.TRIBE_HELPER) in seen[0] and str(tmp_path / 'tribe') in seen[0]
    assert '"tribe": {"state": "reissued"}' in capsys.readouterr().err
    assert rebirth_renewal.reconcile_tribe({'tribe': None}) == {'state': 'none'}
    assert rebirth_renewal._selected_tribe(tmp_path / 'tribe') is None


def test_visibility_signed_before_an_enrollment_is_recognized():
    manifest = {'revision': 1}
    bundle = {'authority_history': [{'manifest': manifest}]}
    named = {'binding': {'body': {'manifest_hash': renewal_visibility.digest(manifest)}}}
    assert renewal_visibility.signed_before_enrollment(bundle, named)
    assert not renewal_visibility.signed_before_enrollment({}, named)
    assert not renewal_visibility.signed_before_enrollment(bundle, {'document': {}})


def test_matrix_host_start_keeps_its_observer_and_visibility(monkeypatch, capsys):
    process = _Process(code=0)
    process.stopped.set()
    seen = {}
    monkeypatch.setattr(rebirth_renewal, 'prestart', lambda *a: pytest.fail('native'))
    monkeypatch.setattr(rebirth_renewal, 'prestart_host', lambda *a: seen.setdefault('prestart', a) and None)

    def launch(*args, **options):
        seen['options'] = options
        return process, {'ok': True}

    monkeypatch.setattr(rebirth_host, 'launch_rebirth_host', launch)
    monkeypatch.setattr(rebirth_host, 'wait_rebirth_host_shutdown', lambda p: None)
    monkeypatch.setattr(rebirth_renewal.signal, 'signal', lambda *a: None)
    assert rebirth_renewal.main(HOST_ARGS) == 0
    assert seen['prestart'][2:] == (Path('/r.json'), 9, Path('/v/installation.json'), None)
    assert seen['options'] == {'admission_body_observer': True,
                               'visibility_installation': Path('/v/installation.json')}


def test_matrix_host_start_passes_its_tribe_root(monkeypatch):
    process = _Process(code=0)
    process.stopped.set()
    seen = {}
    monkeypatch.setattr(rebirth_renewal, 'prestart', lambda *a: pytest.fail('native'))
    monkeypatch.setattr(rebirth_renewal, 'prestart_host', lambda *a: None)

    def launch(*args, **options):
        seen['options'] = options
        return process, {'ok': True}

    monkeypatch.setattr(rebirth_host, 'launch_rebirth_host', launch)
    monkeypatch.setattr(rebirth_host, 'wait_rebirth_host_shutdown', lambda p: None)
    monkeypatch.setattr(rebirth_renewal.signal, 'signal', lambda *a: None)
    assert rebirth_renewal.main(HOST_ARGS + ['--tribe-root', '/t/tribe']) == 0
    assert seen['options'] == {'admission_body_observer': True,
                               'visibility_installation': Path('/v/installation.json'),
                               'tribe_root': Path('/t/tribe')}


@pytest.mark.parametrize('argv', [
    ARGS + ['--tribe-root', '/t/tribe'],
    ARGS + ['--renewal-sdk-profile', '/r.json'],
    ARGS + ['--admission-body-observer'],
    ARGS[:6],
    HOST_ARGS + ['--recover-native-start', 'op'],
])
def test_profile_selection_is_exclusive(argv):
    with pytest.raises(SystemExit):
        rebirth_renewal.main(argv)


def _renewal_tree(tmp_path, monkeypatch, *, previous, current, installed, prefix='.profile-renewal-'):
    monkeypatch.setattr(renewal_visibility, 'digest', lambda value: value['id'])
    root = tmp_path / 'state' / 'rt'
    root.mkdir(parents=True)
    (root / 'runtime.json').write_text(json.dumps({'id': current}))
    transaction = tmp_path / 'state' / ('.rt' + prefix + '1796600000000-0a0b0c0d')
    (transaction / 'checkpoint').mkdir(parents=True)
    (transaction / 'checkpoint' / 'runtime.json').write_text(json.dumps({'id': previous}))
    (transaction / 'published.json').write_text('{}')
    installation = tmp_path / 'installation.json'
    installation.write_text(json.dumps({'document': {'application_sha256': installed}}))
    password = tmp_path / 'password'
    password.write_bytes(b'q' * 48)
    return root, installation, os.open(password, os.O_RDONLY)


def test_visibility_helper_leaves_a_current_installation(tmp_path, monkeypatch, capsys):
    root, installation, fd = _renewal_tree(tmp_path, monkeypatch, previous='a', current='b', installed='b')
    assert renewal_visibility.main(['--source', str(root), '--installation', str(installation),
                                    '--password-fd', str(fd)]) == 0
    assert json.loads(capsys.readouterr().out)['state'] == 'current'


def test_visibility_helper_refuses_a_mismatch_no_renewal_explains(tmp_path, monkeypatch, capsys):
    root, installation, fd = _renewal_tree(tmp_path, monkeypatch, previous='a', current='b', installed='z')
    assert renewal_visibility.main(['--source', str(root), '--installation', str(installation),
                                    '--password-fd', str(fd)]) == renewal_visibility.UNRELATED_EXIT
    assert json.loads(capsys.readouterr().out)['state'] == 'unrelated'


@pytest.mark.parametrize('prefix', ['.profile-renewal-', '.authority-update-'])
def test_visibility_helper_traces_the_installation_to_a_published_change(tmp_path, monkeypatch, prefix):
    root, installation, fd = _renewal_tree(tmp_path, monkeypatch, previous='a', current='b', installed='a',
                                           prefix=prefix)
    os.close(fd)
    assert renewal_visibility.renewed_from(root, 'a')
    assert not renewal_visibility.renewed_from(root, 'b')
    for entry in root.parent.iterdir():
        if entry.name.startswith('.rt'):
            (entry / 'published.json').unlink()
    # A staged but never published renewal does not explain the mismatch.
    assert not renewal_visibility.renewed_from(root, 'a')


def _client_dir(path, capability_id, key):
    path.mkdir(parents=True, mode=0o700)
    path.chmod(0o700)
    (path / 'client.json').write_text(json.dumps({'capability': {'capability_id': capability_id}}))
    (path / 'capability.key').write_bytes(key)
    for item in path.iterdir():
        item.chmod(0o600)


def _host_clients(tmp_path, *, installed, renewed, active=None):
    from clusterctl.matrix_host import matrix_client_root, matrix_curator_client_root, matrix_root

    embodiment = 'embodiment:host-clients'
    root = matrix_root(tmp_path, embodiment)
    root.mkdir(parents=True, mode=0o700)
    rows = [{'descriptor': {'status': 'active', 'capability_id': capability}}
            for capability in (active if active is not None else renewed.values())]
    (root / 'runtime.json').write_text(json.dumps({'capabilities': rows}))
    targets = {'status': matrix_client_root(tmp_path, embodiment),
               'curator': matrix_curator_client_root(tmp_path, embodiment)}
    for name, capability in renewed.items():
        _client_dir(root / 'host-clients' / name, capability, b'n' * 32)
    for name, capability in installed.items():
        _client_dir(targets[name], capability, b'o' * 32)
    return embodiment, root, targets


def test_renewed_host_clients_replace_the_installed_copies(tmp_path):
    embodiment, root, targets = _host_clients(
        tmp_path, installed={'status': 'old-status', 'curator': 'old-curator'},
        renewed={'status': 'new-status', 'curator': 'new-curator'})
    result = rebirth_renewal.sync_host_clients(tmp_path, embodiment, root)
    assert result == {'state': 'reinstalled', 'replaced': ['status', 'curator']}
    for name, target in targets.items():
        assert json.loads((target / 'client.json').read_text())['capability']['capability_id'] == f'new-{name}'
        assert (target / 'capability.key').read_bytes() == b'n' * 32
        assert target.stat().st_mode & 0o077 == 0
        assert [item.name for item in target.parent.iterdir()] == [target.name]
    assert rebirth_renewal.sync_host_clients(tmp_path, embodiment, root) == {'state': 'current', 'replaced': []}


def test_host_clients_are_not_replaced_by_an_inactive_capability(tmp_path):
    embodiment, root, targets = _host_clients(
        tmp_path, installed={'status': 'old-status'}, renewed={'status': 'new-status'}, active=['other'])
    with pytest.raises(ValueError, match='host_client_not_active'):
        rebirth_renewal.sync_host_clients(tmp_path, embodiment, root)
    assert (targets['status'] / 'capability.key').read_bytes() == b'o' * 32


def test_host_clients_never_installed_are_left_alone(tmp_path):
    embodiment, root, targets = _host_clients(
        tmp_path, installed={}, renewed={'status': 'new-status', 'curator': 'new-curator'})
    assert rebirth_renewal.sync_host_clients(tmp_path, embodiment, root) == {'state': 'current', 'replaced': []}
    assert not targets['status'].exists() and not targets['curator'].exists()


def test_prestart_reinstalls_host_clients_after_renewal(tmp_path, monkeypatch, capsys):
    embodiment, root, targets = _host_clients(
        tmp_path, installed={'status': 'old-status'}, renewed={'status': 'new-status'})
    order = []
    monkeypatch.setattr(rebirth_renewal, 'sdk_supported', lambda source: True)
    monkeypatch.setattr(rebirth_renewal.authority_update, 'settle', lambda source: 'none')
    monkeypatch.setattr(rebirth_renewal, 'sdk_renewal', lambda source: None)
    monkeypatch.setattr(rebirth_renewal, 'reconcile_visibility', lambda source: {'state': 'current'})
    monkeypatch.setattr(profile_renewal, 'maintain',
                        lambda *a, **k: order.append('renew') or {'state': 'renewed'})
    real = rebirth_renewal.sync_host_clients
    monkeypatch.setattr(rebirth_renewal, 'sync_host_clients',
                        lambda *a: order.append('sync') or real(*a))
    context = rebirth_renewal._prestart(tmp_path, lambda: {'runtime_root': root}, embodiment)
    assert context is not None and order == ['renew', 'sync']
    assert json.loads((targets['status'] / 'client.json').read_text())['capability']['capability_id'] == 'new-status'
    assert '"replaced": ["status"]' in capsys.readouterr().err


def test_a_failed_host_client_sync_does_not_stop_the_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rebirth_renewal, 'sync_host_clients',
                        lambda *a: (_ for _ in ()).throw(ValueError('host_client_not_active')))
    assert rebirth_renewal._sync_host_clients(tmp_path, 'embodiment:x', tmp_path)['state'] == 'failed'
    assert 'host_client_not_active' in capsys.readouterr().err
