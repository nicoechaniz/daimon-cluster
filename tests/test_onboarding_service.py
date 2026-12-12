"""Persistent guest service publication survives effects with missing ACKs."""
from pathlib import Path

import pytest

from clusterctl.onboarding import OnboardingError
from clusterctl.onboarding_service import UNIT, install


def test_owner_socket_pins_real_peer_and_current_manager(tmp_path):
    import os
    import socket
    import time
    from clusterctl.onboarding_service import observe_managed_matrix_socket

    path = tmp_path / 'matrix.sock'
    cgroup = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                  if line.startswith('0::'))
    manager = dict(ActiveState='active', MainPID=str(os.getpid()), ControlGroup=cgroup,
                   InvocationID='fixture')
    current = {'manager': manager}
    def deadline():
        return time.monotonic_ns() + 2_000_000_000

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        observed = observe_managed_matrix_socket(path, inspect=lambda: current, deadline_ns=deadline())
        assert observed['process']['pid'] == os.getpid()
        assert observed['native_rpc'] == 'unobserved'
        accepted, _ = listener.accept()
        with accepted:
            assert accepted.recv(1) == b''

        snapshots = iter((current, {'manager': {**manager, 'InvocationID': 'successor'}}))
        with pytest.raises(OnboardingError, match='receiving_matrix_predecessor_changed'):
            observe_managed_matrix_socket(path, inspect=lambda: next(snapshots), deadline_ns=deadline())

        with pytest.raises(OnboardingError, match='receiving_matrix_process_scope_required'):
            observe_managed_matrix_socket(path, inspect=lambda: {'manager': {**manager, 'ControlGroup': '/foreign'}},
                                          deadline_ns=deadline())

    alias = tmp_path / 'redirected.sock'
    alias.symlink_to(path)
    with pytest.raises(OnboardingError, match='receiving_matrix_socket_scope_required'):
        observe_managed_matrix_socket(alias, inspect=lambda: current, deadline_ns=deadline())


def test_guest_manager_uses_existing_system_unit_and_root_owned_fragment(tmp_path, monkeypatch):
    import hashlib
    import time
    from clusterctl import onboarding_service
    from clusterctl.onboarding_service import MatrixGuestService, MatrixUserService
    unit = tmp_path / UNIT
    content = b'[Service]\nUser=agent\nGroup=agent\nKillMode=control-group\nExecStart=/qualified-loader\n'
    calls, reads = [], []
    def execute(argv):
        calls.append(argv)
        if 'show' in argv:
            values = dict(Id=UNIT, ActiveState='active', SubState='running', MainPID='123',
                ControlGroup='/system.slice/'+UNIT, InvocationID='synthetic-manager',
                FragmentPath=str(unit), DropInPaths='', KillMode='control-group', Result='success',
                User='agent', Group='agent')
            return '\n'.join(key+'='+value for key, value in values.items())
        return ''
    def regular(path, *, uid):
        reads.append((path, uid))
        return content
    monkeypatch.setattr(onboarding_service.onboarding_release, 'regular', regular)
    manager = MatrixGuestService(unit, run=execute)
    inspected = manager.inspect()
    assert inspected['unit_sha256'] == hashlib.sha256(content).hexdigest()
    assert reads == [(unit, 0)]
    manager.stop()
    manager.start(deadline_ns=time.monotonic_ns()+1_000_000_000)
    assert all(argv[0]=='systemctl' and '--user' not in argv for argv in calls)
    assert calls[1:] == [['systemctl','--no-block','stop',UNIT],
        ['systemctl','daemon-reload'], ['systemctl','--no-block','start',UNIT]]
    with pytest.raises(OnboardingError, match='qualified_matrix_service_required'):
        MatrixGuestService(tmp_path/'other.service', run=execute)
    with pytest.raises(OnboardingError, match='qualified_matrix_service_required'):
        MatrixUserService(unit, run=execute)


def test_guest_initial_state_keeps_absence_distinct_from_a_loaded_unit(tmp_path):
    import json
    import os
    import time
    from clusterctl.onboarding_service import MatrixGuestService
    calls = []
    rows = []
    def run(argv):
        calls.append(argv)
        return json.dumps(rows)
    manager = MatrixGuestService(tmp_path / UNIT, run=run)
    manager._unit_uid = os.geteuid()
    assert manager.initial_state(deadline_ns=time.monotonic_ns()+1_000_000_000) == dict(
        unit_sha256=None, service=None)
    assert calls == [['systemctl', 'list-units', '--all', '--no-pager', '--output=json', '--', UNIT]]
    rows.append({'unit': 'another.service', 'load': 'loaded'})
    with pytest.raises(OnboardingError, match='scope_required'):
        manager.initial_state(deadline_ns=time.monotonic_ns()+1_000_000_000)
    rows[:] = [{'unit': UNIT, 'load': 'loaded'}]
    with pytest.raises(OnboardingError, match='scope_required'):
        manager.initial_state(deadline_ns=time.monotonic_ns()+1_000_000_000)
    manager.enable(deadline_ns=time.monotonic_ns()+1_000_000_000)
    assert calls[-1] == ['systemctl', '--no-reload', 'enable', UNIT]


def test_matrix_stop_uses_remaining_local_budget_and_retains_timeout_uncertainty(tmp_path, monkeypatch):
    import time
    import subprocess
    from clusterctl import onboarding_service
    from clusterctl.onboarding_service import MatrixGuestService
    calls=[]
    def lost(argv, **kwargs):
        calls.append((argv,kwargs['timeout']))
        raise subprocess.TimeoutExpired(argv,kwargs['timeout'])
    monkeypatch.setattr(onboarding_service.subprocess,'run',lost)
    manager=MatrixGuestService(tmp_path/UNIT)
    with pytest.raises(OnboardingError,match='receiving_matrix_deadline_expired'):
        manager.stop(deadline_ns=time.monotonic_ns()-1)
    assert not calls
    with pytest.raises(OnboardingError,match='receiving_matrix_manager_unavailable'):
        manager.stop(deadline_ns=time.monotonic_ns()+1_000_000_000)
    assert len(calls)==1 and calls[0][0]==['systemctl','--no-block','stop',UNIT]
    assert 0<calls[0][1]<=1


def test_guest_manager_freezes_exact_incus_and_reference_cache_dropins(tmp_path, monkeypatch):
    import hashlib
    from clusterctl import onboarding_service
    from clusterctl.onboarding_service import MatrixGuestService
    unit = tmp_path / UNIT
    incus = Path('/run/systemd/system/service.d/zzz-lxc-service.conf')
    cache = unit.with_name(UNIT + '.d') / 'tribu-reference-cache.conf'
    files = {
        unit: b'[Service]\nUser=agent\nGroup=agent\nExecStart=/existing\n',
        incus: (b'[Service]\nProcSubset=all\nProtectProc=default\nProtectControlGroups=no\n'
                b'ProtectKernelTunables=no\nNoNewPrivileges=no\nLoadCredential=\n'
                b'PrivateNetwork=no\nImportCredential=\n'),
        cache: (b'[Service]\nEnvironment=DM_TRIBU_REFERENCE_DIRECTORY='
                b'/home/agent/.local/state/tribu-reference-cache\n'),
    }
    values = dict(Id=UNIT, ActiveState='active', SubState='running', MainPID='123',
        ControlGroup='/system.slice/' + UNIT, InvocationID='synthetic-manager',
        FragmentPath=str(unit), DropInPaths=str(cache) + ' ' + str(incus),
        KillMode='control-group', Result='success', User='agent', Group='agent')
    reads = []
    def regular(path, *, uid):
        assert uid == 0
        reads.append(path)
        return files[path]
    monkeypatch.setattr(onboarding_service.onboarding_release, 'regular', regular)
    manager = MatrixGuestService(unit, run=lambda _: '\n'.join(key + '=' + value for key, value in values.items()))
    actual = manager.inspect()
    assert actual['dropins'] == {str(path): hashlib.sha256(files[path]).hexdigest() for path in (cache, incus)}
    assert reads == [unit, cache, incus]
    for wrong in ('/unqualified.conf', str(incus) + ' ' + str(incus)):
        values['DropInPaths'] = wrong
        with pytest.raises(OnboardingError, match='scope_required'):
            manager.inspect()
    values['DropInPaths'] = str(cache) + ' ' + str(incus)
    for path, extra in ((incus, b'ExecStart=/foreign\n'), (cache, b'User=root\n')):
        original = files[path]
        files[path] += extra
        with pytest.raises(OnboardingError, match='scope_required'):
            manager.inspect()
        files[path] = original
    assert manager.inspect() == actual


def test_guest_start_checks_reloaded_configuration_before_start_dispatch(tmp_path):
    from clusterctl.onboarding_service import MatrixGuestService
    calls = []
    manager = MatrixGuestService(tmp_path / UNIT, run=lambda argv: calls.append(argv) or '')
    def reject():
        assert calls == [['systemctl', 'daemon-reload']]
        raise OnboardingError('synthetic changed reloaded configuration')
    with pytest.raises(OnboardingError, match='changed reloaded'):
        manager.start(pre_start=reject)
    assert calls == [['systemctl', 'daemon-reload']]


def test_guest_manager_binds_real_parent_and_child_with_explicit_synthetic_cgroup(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    from clusterctl.owner_process import ParentProcessPresence
    from clusterctl.onboarding_service import MatrixGuestService
    child = subprocess.Popen([sys.executable, '-I', '-c',
        'import sys; print("READY", flush=True); sys.stdin.readline()'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline() == b'READY\n'
        process = dict(uid=os.geteuid(), pid=child.pid,
            start_ticks=int((Path('/proc')/str(child.pid)/'stat').read_text().rpartition(')')[2].split()[19]),
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        with ParentProcessPresence(process) as family:
            observed = dict(process=process, admission_parent=family.process)
        group = '/system.slice/'+UNIT
        actual_read = Path.read_text
        outside_child = False
        def read(path, *args, **kwargs):
            if path == Path('/proc')/str(child.pid)/'cgroup':
                return '0::'+('/unrelated' if outside_child else group)+'\n'
            if path == Path('/proc')/str(os.getpid())/'cgroup':
                return '0::'+group+'\n'
            return actual_read(path, *args, **kwargs)
        # No actual systemd deployment is claimed by this manager/cgroup seam.
        monkeypatch.setattr(Path, 'read_text', read)
        inspected = dict(manager=dict(ActiveState='active', MainPID=str(os.getpid()),
            ControlGroup=group, InvocationID='synthetic-manager'))
        manager = MatrixGuestService(tmp_path/UNIT, run=lambda *_: pytest.fail('binding dispatched a service effect'))
        binding = manager.bind_admitted_process(observed, inspected)
        assert binding['process']==process and binding['admission_parent']==observed['admission_parent']
        from clusterctl.onboarding_service import bind_admitted_service_process
        # Base status has the authenticated child only. Its parent is obtained
        # from the kernel; the existing guest route still requires its retained parent.
        assert bind_admitted_service_process({'process': process}, inspected,
            bind_process=manager.bind_process, derive_parent=True) == binding
        with pytest.raises(OnboardingError, match='process_scope_required'):
            manager.bind_admitted_process({'process': process}, inspected)
        for invalid in (
            {**observed, 'admission_parent':process},
            {**observed, 'admission_parent':{**observed['admission_parent'], 'start_ticks':1}},
        ):
            with pytest.raises(OnboardingError, match='process_scope_required'):
                manager.bind_admitted_process(invalid, inspected)
        with pytest.raises(OnboardingError, match='process_scope_required'):
            manager.bind_admitted_process(observed, dict(manager={**inspected['manager'], 'MainPID':str(child.pid)}))
        outside_child = True
        with pytest.raises(OnboardingError, match='process_scope_required'):
            manager.bind_admitted_process(observed, inspected)
        assert child.poll() is None
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=5)
        child.stdin.close()
        child.stdout.close()


def test_retry_after_enable_ack_loss_keeps_unit_bytes_and_no_restart(tmp_path):
    calls = []
    def execute(argv):
        calls.append(argv)
        if len(calls) == 2:
            raise OSError('lost acknowledgement after enable')
    with pytest.raises(OSError):
        install(Path('/opt/daimon-onboarding') / ('a' * 64), receive_only=True,
                directory=tmp_path, run=execute)
    original = (tmp_path / UNIT).read_bytes()
    install(Path('/opt/daimon-onboarding') / ('a' * 64), receive_only=True,
            directory=tmp_path, run=execute)
    assert (tmp_path / UNIT).read_bytes() == original
    assert calls == [['systemctl', 'daemon-reload'], ['systemctl', 'enable', '--now', UNIT]] * 2
    assert not list(tmp_path.glob('.onboarding-service-*'))
    assert b'User=agent\nGroup=agent' in original
    assert b'Restart=on-failure' in original and b'WantedBy=multi-user.target' in original


@pytest.mark.parametrize('foreign', ['bytes', 'symlink', 'different-release'])
def test_foreign_unit_is_preserved_before_any_systemctl_effect(tmp_path, foreign):
    calls = []
    code = Path('/opt/daimon-onboarding') / ('a' * 64)
    unit = tmp_path / UNIT
    if foreign == 'symlink':
        (tmp_path / 'other').write_text('original')
        unit.symlink_to(tmp_path / 'other')
    elif foreign == 'different-release':
        install(code, receive_only=True, directory=tmp_path, run=lambda _: None)
        code = Path('/opt/daimon-onboarding') / ('b' * 64)
    else:
        unit.write_bytes(b'original')
    original = unit.read_bytes()
    with pytest.raises((OnboardingError, ValueError)):
        install(code, receive_only=True, directory=tmp_path, run=calls.append)
    assert unit.read_bytes() == original and not calls


def test_native_profile_freezes_mount_slice_and_path_without_weakening_guest(tmp_path, monkeypatch):
    import hashlib
    from clusterctl import onboarding_service
    unit = tmp_path / UNIT
    native = unit.with_name(UNIT + '.d') / '99-native-fixture.conf'
    raw = (b'[Unit]\nAfter=network-online.target\n'
           b'RequiresMountsFor=/home/agent/shared /home/agent/research\n'
           b'[Service]\nSlice=fixture.slice\n'
           b'Environment=PATH=/opt/native-python/bin:/usr/bin:/bin\n')
    monkeypatch.setattr(onboarding_service.onboarding_release, 'regular', lambda path, uid: raw)
    manager = onboarding_service.MatrixNativeService(unit)
    assert manager._guest_dropins(str(native)) == {str(native): hashlib.sha256(raw).hexdigest()}
    with pytest.raises(OnboardingError, match='scope_required'):
        onboarding_service.MatrixGuestService(unit)._guest_dropins(str(native))
    changed = raw.replace(b'fixture.slice', b'other.slice')
    monkeypatch.setattr(onboarding_service.onboarding_release, 'regular', lambda path, uid: changed)
    assert manager._guest_dropins(str(native)) != {str(native): hashlib.sha256(raw).hexdigest()}


@pytest.mark.parametrize('override', [b'ExecStart=/foreign\n', b'User=root\n',
    b'Environment=LD_PRELOAD=/foreign.so\n'])
def test_native_profile_rejects_execution_and_identity_overrides(tmp_path, monkeypatch, override):
    from clusterctl import onboarding_service
    unit = tmp_path / UNIT
    native = unit.with_name(UNIT + '.d') / '99-native-fixture.conf'
    monkeypatch.setattr(onboarding_service.onboarding_release, 'regular',
        lambda path, uid: b'[Service]\nSlice=fixture.slice\n' + override)
    with pytest.raises(OnboardingError, match='scope_required'):
        onboarding_service.MatrixNativeService(unit)._guest_dropins(str(native))


def test_guest_accepts_only_exact_native_state_dependency(monkeypatch):
    import hashlib
    from clusterctl import onboarding_service as service
    path = Path('/etc/systemd/system/daimon-onboarding-codex.service.d/companion-state.conf')
    raw = b'[Unit]\nRequires=daimon-companion-state.service\nAfter=daimon-companion-state.service\n'
    monkeypatch.setattr(service.onboarding_release, 'regular', lambda p, **kw: raw)
    assert service.guest_service_dropins(str(path), uid=0) == {str(path): hashlib.sha256(raw).hexdigest()}
    raw += b'[Service]\nEnvironment=UNSELECTED=1\n'
    with pytest.raises(OnboardingError, match='scope_required'):
        service.guest_service_dropins(str(path), uid=0)


def test_profile_service_freezes_existing_owner_and_overrides_without_editing(tmp_path, monkeypatch):
    import time
    from clusterctl import onboarding_service as service
    unit = tmp_path/'compaii-matrix-control-host.service'
    override = unit.with_name(unit.name+'.d')/'90-native-sdk-successor.conf'
    contents = {unit:b'[Service]\nUser=debian\nGroup=debian\n', override:b'[Service]\nExecStart=/existing/supervisor\n'}
    values = dict(Id=unit.name, ActiveState='active', SubState='running', MainPID='123',
        ControlGroup='/system.slice/'+unit.name, InvocationID='fixture', FragmentPath=str(unit),
        DropInPaths=str(override), KillMode='control-group', Result='success', User='debian', Group='debian')
    calls = []
    def run(argv):
        calls.append(argv)
        return '\n'.join(key+'='+value for key,value in values.items()) if 'show' in argv else ''
    reads=[]
    def regular(path, *, uid):
        reads.append((path,uid))
        return contents[path]
    monkeypatch.setattr(service.onboarding_release,'regular',regular)
    manager=service.MatrixProfileService(unit,user='debian',group='debian',run=run)
    first=manager.inspect()
    assert first['dropins'] and all(uid==0 for _,uid in reads)
    contents[override]+=b'# changed configuration\n'
    assert manager.inspect()['dropins']!=first['dropins']
    values['User']='another'
    with pytest.raises(OnboardingError,match='scope_required'):
        manager.inspect()
    values['User']='debian'
    values['DropInPaths']=str(tmp_path/'foreign.conf')
    with pytest.raises(OnboardingError,match='scope_required'):
        manager.inspect()
    values['DropInPaths']=str(override)
    manager.stop(deadline_ns=time.monotonic_ns()+1_000_000_000)
    assert calls[-1]==['systemctl','--no-block','stop',unit.name]
    with pytest.raises(OnboardingError,match='qualified_matrix_service_required'):
        service.MatrixProfileService(tmp_path/'database.service',user='debian',group='debian')


@pytest.mark.parametrize("indent", [b"", b"  "])
def test_effective_override_preserves_reset_and_refuses_foreign_directives(
    tmp_path, indent
):
    from clusterctl import onboarding_service as service

    original = (
        b"# previous\n[Service]\n"
        + indent
        + b"ExecStart=\n"
        + indent
        + b"ExecStart=/old\n"
    )
    assert service.entrypoint_override(original)
    candidate = service.entrypoint(original, ["/new", "argument"])
    assert indent + b"ExecStart=\n" in candidate and b'ExecStart="/new"' in candidate
    assert not service.entrypoint_override(original + b"User=another\n")
    assert not service.entrypoint_override(original + b"ExecStart=/second\n")


def test_override_cas_recovers_lost_return_and_keeps_one_previous(
    tmp_path, monkeypatch
):
    import hashlib
    import os
    from clusterctl import onboarding_service as service

    unit = tmp_path / service.UNIT
    unit.write_bytes(b"[Service]\nUser=agent\nGroup=agent\nExecStart=/base\n")
    unit.chmod(0o644)
    directory = unit.with_name(unit.name + ".d")
    directory.mkdir()
    path = directory / "90-sdk.conf"
    original = b"[Service]\nExecStart=\nExecStart=/old\n"
    path.write_bytes(original)
    path.chmod(0o644)
    selector = dict(path=str(path), sha256=hashlib.sha256(original).hexdigest())
    unit_digest = hashlib.sha256(unit.read_bytes()).hexdigest()
    replace = os.replace
    lost = [True]

    def replace_lost(before, after):
        replace(before, after)
        if after == path and lost:
            lost.pop()
            raise OSError("lost selection acknowledgement")

    monkeypatch.setattr(service.os, "replace", replace_lost)
    with pytest.raises(OSError):
        service.select_entrypoint(
            unit, ["/new"], previous_sha256=unit_digest, selector=selector
        )
    result = service.select_entrypoint(
        unit, ["/new"], previous_sha256=unit_digest, selector=selector
    )
    assert result["selected_sha256"] == unit_digest
    assert path.with_name(path.name + ".previous").read_bytes() == original
    assert (
        service.select_entrypoint(
            unit, ["/new"], previous_sha256=unit_digest, selector=selector
        )
        == result
    )
    second = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    service.select_entrypoint(
        unit, ["/later"], previous_sha256=unit_digest, selector=second
    )
    assert len(list(directory.glob("*.previous"))) == 1
    before = path.read_bytes()
    with pytest.raises(OnboardingError):
        service.select_entrypoint(
            unit, ["/new"], previous_sha256=unit_digest, selector=selector
        )
    assert path.read_bytes() == before


@pytest.mark.parametrize("hashed_path", [False, True])
def test_runtime_pin_update_keeps_bootstrap_and_extra_options(hashed_path):
    from clusterctl import onboarding_service as service

    old = "/opt/runtime/" + ("a" * 64 if hashed_path else "old")
    new = "/opt/runtime/" + "b" * 64
    original = (
        "[Service]\nExecStart=\nExecStart=/native/python -B "
        + old
        + " clusterctl.onboarding_target admitted-serve --runtime-code "
        + old
        + " --runtime-digest "
        + "a" * 64
        + ' --extra="keep me"\n'
    ).encode()
    argv = [
        "/different/python",
        "clusterctl.onboarding_target",
        "admitted-serve",
        "--runtime-code",
        new,
        "--runtime-digest",
        "b" * 64,
    ]
    result = service.runtime_entrypoint(original, argv)
    assert result == original.replace(old.encode(), new.encode()).replace(
        b"--runtime-digest " + b"a" * 64, b"--runtime-digest " + b"b" * 64
    )
    assert b"/native/python" in result and b'--extra="keep me"' in result
    with pytest.raises(OnboardingError):
        service.runtime_entrypoint(
            original,
            [*argv[:-3], "--runtime-code", "relative", "--runtime-digest", "b" * 64],
        )
