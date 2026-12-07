"""Real native receiving daemon under actual signed TCP admission supervision."""
import tempfile
import subprocess
import sys
import os
import select
import json
import uuid
import time
from pathlib import Path

import pytest
from daimon_matrix.client import ClientConfig, LocalClient

from clusterctl.admission import AdmissionAuthority, AdmissionEndpoint, AdmissionTCPServer, serve_in_thread
from clusterctl.production_fences import create_holder_enrollment
from clusterctl.onboarding import OnboardingError
from clusterctl.onboarding_admission import ReceivingHolder, enrollment, profile
from clusterctl.onboarding_custody import document
from clusterctl.onboarding_runtime import AdmittedDaemon
from clusterctl.onboarding_target import Target
from tests.test_admission import _key
from tests.test_onboarding_target import receiving


def test_parent_channel_keeps_large_inventory_bounded_without_an_alternate_transport():
    import socket
    import threading
    from clusterctl.onboarding_runtime import MAX_FRAME, receive, send
    from clusterctl.onboarding import OnboardingError
    result = {'inventory': 'x' * 8192}
    left, right = socket.socketpair()
    with left, right:
        left.settimeout(2)
        right.settimeout(2)
        worker = threading.Thread(target=send, args=(right, result))
        worker.start()
        assert receive(left) == result
        worker.join(2)
        assert not worker.is_alive()
        with pytest.raises(OnboardingError, match='frame_rejected'):
            send(right, {'inventory': 'x' * MAX_FRAME})
        right.sendall((MAX_FRAME + 1).to_bytes(4, 'big'))
        with pytest.raises(OnboardingError, match='frame_rejected'):
            receive(left)


def test_surface_distinguishes_os_instances_without_exporting_machine_or_boot_identity(monkeypatch):
    import io
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime
    origin = dict(body_ref='codex:fixture:one', embodiment_id='embodiment:fixture',
        incarnation_id='incarnation:fixture')
    # Admission and exact-origin validation are exercised with the real
    # authority below. Here vary only OS identity, including a cloned image.
    monkeypatch.setattr(onboarding_runtime, 'admitted_body_snapshot',
        lambda *args: dict(**origin, observed_at_ms=100, state='running'))
    values = {'/etc/machine-id': b'a' * 32 + b'\n',
        '/proc/sys/kernel/random/boot_id': b'10000000-0000-0000-0000-000000000001\n'}
    monkeypatch.setattr(onboarding_runtime, 'Path',
        lambda path: SimpleNamespace(open=lambda mode: io.BytesIO(values[path])))
    def observe():
        return onboarding_runtime.admitted_observation(origin,
            SimpleNamespace(verify=lambda: None), None, {'kind': 'surface'})
    first = observe()
    assert observe()['surface_ref'] == first['surface_ref']
    values['/proc/sys/kernel/random/boot_id'] = b'10000000-0000-0000-0000-000000000002\n'
    cloned = observe()
    assert cloned['surface_ref'] != first['surface_ref']
    values['/etc/machine-id'] = b'b' * 32 + b'\n'
    assert observe()['surface_ref'] not in {first['surface_ref'], cloned['surface_ref']}
    assert all(value.strip().decode() not in json.dumps(observe()) for value in values.values())
    values['/etc/machine-id'] = b'a' * 32 + b'\nprivate excess data'
    with pytest.raises(OnboardingError, match='surface_unavailable'):
        observe()


def test_qualified_offline_child_uses_selected_code_and_preserves_identity(tmp_path, monkeypatch):
    """Opt-in installed artifact qualification; no production binding is read."""
    artifact_path = os.environ.get('CLUSTER_QUALIFIED_ADMISSION_ARTIFACT')
    if artifact_path is None:
        pytest.skip('requires a prepared synthetic public-code/SDK artifact')
    from clusterctl import onboarding_code_successor, onboarding_sdk
    from clusterctl.onboarding import digest
    artifact = Path(artifact_path)
    selected = json.loads((artifact / 'artifact.json').read_bytes())
    code = artifact / 'receiving-code'
    onboarding_code_successor.verify(code, selected['runtime_digest'], artifact / 'base',
        selected['base_release_digest'], uid=os.geteuid())
    parameters = onboarding_code_successor.sdk_parameters(code, uid=os.geteuid())
    assert parameters == {key:selected[key] for key in ('matrix_commit', 'matrix_wheel_sha256')}
    venv = onboarding_sdk.observe(artifact / 'qualification-home', code,
        code_uid=os.geteuid(), **parameters)
    imports = onboarding_sdk.runtime_imports(venv, code, code_uid=os.geteuid(), **parameters)
    ceremony, plan, blank = receiving(tmp_path)
    # Keep the genuine child failure diagnostic in this synthetic fixture.
    # The production launcher intentionally does not publish arbitrary stderr.
    from clusterctl import onboarding_runtime
    popen = onboarding_runtime.subprocess.Popen
    stderr_path = tmp_path/'qualified-child.stderr'
    def launch(*args, **kwargs):
        command = list(args[0])
        if '-c' in command:
            script = command.index('-c') + 1
            if 'child_main' in command[script]:
                command[script] = ('import faulthandler; '
                    'faulthandler.dump_traceback_later(15, repeat=True);\n' + command[script])
        with stderr_path.open('ab') as diagnostic:
            return popen(command, *args[1:], **{**kwargs, 'stderr':diagnostic})
    # The native Unix socket needs a short home. Dependencies remain on the
    # prepared artifact volume; no second install or real-body state is used.
    with tempfile.TemporaryDirectory(prefix='dm-', dir='/tmp') as short:
        target = Target(Path(short), plan, blank.genesis, code=code,
            code_uid=os.geteuid(), code_digest=selected['runtime_digest'])
        target.activate(ceremony.authorize_target(plan, target.prepare()))
        target.apply_credential(ceremony.authorize_credential(plan, target.credential_request()))
        holder = ReceivingHolder(target)
        registrar = _key(tmp_path/'registrar.pem', 'registrar')
        signer = _key(tmp_path/'authority.pem', 'authority')
        # Only the large dependency artifact needs the extra disk. The actual
        # admission authority uses the short local state volume, like this host's
        # service; a slow archive volume must not dominate its two-second RPC.
        authority = AdmissionAuthority(Path(short)/'admission-authority', signer=signer,
            holder_registrars={registrar.key_id:registrar.public_key})
        server = AdmissionTCPServer(('127.0.0.1', 0), authority)
        thread = serve_in_thread(server)
        endpoint = AdmissionEndpoint.network('127.0.0.1', server.server_address[1])
        client = holder.client(endpoint, authority_key_id=signer.key_id, authority_public_key=signer.public_key)
        owned = None
        try:
            client.enroll(enrollment(plan, holder.request(), ceremony.admission_coordinates(plan), registrar))
            root = target.package/'runtime'
            original = {name:(root/name).read_bytes() for name in ('runtime.json', 'custody.json')}
            origin = target.observe()['receipt']['origin']
            observer = LocalClient(root/'matrix.sock', ClientConfig.load(root/'client.json',
                bytearray((root/'client.key').read_bytes())))
            # Only the parent launch selection is supplied. The actual exec'd
            # child must independently verify the closed code/import context.
            with monkeypatch.context() as context:
                context.setattr(sys, 'prefix', str(venv))
                context.setattr(onboarding_runtime.subprocess, 'Popen', launch)
                owned = AdmittedDaemon(target, client)
                presence = owned.start(receive_only=True)
            assert presence['origin'] == origin
            assert owned.supervisor.verify_current(minimum_remaining_s=1) is not None
            response = observer.scope_me()[1]
            assert response['ok'] and response['result']['body']['state'] == 'running'
            assert response['result']['origin'] == origin
            loaded = target.running(admitted=True)['runtime_status']['loaded_runtime']
            assert loaded['qualified_startup']['code_digest'] == selected['runtime_digest']
            assert loaded['qualified_startup']['matrix_wheel_sha256'] == selected['matrix_wheel_sha256']
            command = (Path('/proc')/str(owned.process.pid)/'cmdline').read_bytes().split(b'\0')
            assert command[1:4] == [b'-B', b'-I', b'-S'] and str(imports).encode() in command
            assert digest(target.document_bundle()) == loaded['runtime_bundle_sha256']
            assert all((root/name).read_bytes() == raw for name,raw in original.items())
        finally:
            try:
                if owned is not None:
                    owned.close()
                if owned is None or owned.supervisor is None:
                    # An uncertain acquire can retain a lease without a child.
                    # Cleanup observes/releases that same session, not a replay.
                    client.release()
                assert client.current() is None
            finally:
                server.shutdown()
                server.server_close()
                thread.join(5)
        assert not thread.is_alive()
        assert all((root/name).read_bytes() == raw for name,raw in original.items())


def test_actual_receiving_scope_reports_running_only_under_current_shared_lease(tmp_path, monkeypatch):
    ceremony, plan, blank = receiving(tmp_path)
    ceremony.prepare(plan, identity_mode='first')
    with tempfile.TemporaryDirectory(prefix='dm-') as short:
        target = Target(Path(short), plan, blank.genesis)
        target.activate(ceremony.authorize_target(plan, target.prepare()))
        target.apply_credential(ceremony.authorize_credential(plan, target.credential_request()))
        holder = ReceivingHolder(target)
        registrar = _key(tmp_path/'host/registrar.pem','registrar')
        signer = _key(tmp_path/'host/authority.pem','authority')
        authority = AdmissionAuthority(tmp_path/'authority', signer=signer,
            holder_registrars={registrar.key_id:registrar.public_key})
        server = AdmissionTCPServer(('127.0.0.1',0),authority)
        thread = serve_in_thread(server)
        endpoint = AdmissionEndpoint.network('127.0.0.1',server.server_address[1])
        def client():
            return holder.client(endpoint, authority_key_id=signer.key_id, authority_public_key=signer.public_key)
        first = client()
        first.enroll(enrollment(plan,holder.request(),ceremony.admission_coordinates(plan),registrar))
        root = target.package/'runtime'
        observer = LocalClient(root/'matrix.sock',ClientConfig.load(root/'client.json',bytearray((root/'client.key').read_bytes())))
        origin = target.observe()['receipt']['origin']
        custody = (root/'custody.json').read_bytes()
        runtime = (root/'runtime.json').read_bytes()
        pids = []
        try:
            for _ in range(2):
                owned = client()
                admitted = AdmittedDaemon(target,owned)
                try:
                    ordinary_status = LocalClient.runtime_status
                    observed_views = []
                    def compact_status(client, **kwargs):
                        observed_views.append(kwargs.get('view'))
                        assert kwargs.get('view') == 'receiving', 'startup must not audit full history'
                        return ordinary_status(client, **kwargs)
                    with monkeypatch.context() as startup:
                        startup.setattr(LocalClient, 'runtime_status', compact_status)
                        presence = admitted.start(receive_only=True)
                    assert observed_views == ['receiving']
                    pids.append(presence['process']['pid'])
                    assert presence['origin'] == origin
                    me = observer.scope_me()[1]
                    assert me['ok'] is True and me['result']['body']['state'] == 'running'
                    assert me['result']['origin'] == origin
                    current = target.running(admitted=True)
                    assert current['process']['pid'] == presence['process']['pid']
                    assert current['receiving_identity']['credential_ref'] == me['result']['credential_ref']
                    assert current['receiving_identity']['incarnation_authorization_ref'] == me['result']['incarnation_authorization_ref']
                    assert current['receiving_identity']['origin'] == origin
                    assert not {'body', 'heads', 'effective', 'body_capabilities'} & set(current['receiving_identity'])
                    assert admitted.supervisor.verify_current(minimum_remaining_s=1) is not None
                    request = {key:origin[key] for key in ('body_ref','embodiment_id','incarnation_id')}
                    request['evaluated_at_ms'] = time.time_ns()//1_000_000
                    with pytest.raises(OnboardingError,match='origin_rejected'):
                        admitted.snapshot({**request,'body_ref':'foreign'})
                    assert admitted.snapshot(request)['state'] == 'running'
                    # Use the real admitted parent across the same framed,
                    # bounded private socket protocol; no model is started.
                    import socket
                    import threading
                    from clusterctl.onboarding_runtime import connected_body_reader, receive, send
                    left, right = socket.socketpair()
                    with left, right:
                        left.settimeout(5)
                        right.settimeout(5)
                        def observe_surface():
                            for _ in range(4):
                                query = receive(right)
                                send(right, dict(ok=True, result=admitted.snapshot(query)))
                        worker = threading.Thread(target=observe_surface)
                        worker.start()
                        try:
                            reader = connected_body_reader(left)
                            surface = reader.surface(**request)
                            inventory = reader.inventory(**request)
                            surfaces = reader.surface_inventory(**request)
                            realm = reader.realm(**request)
                        finally:
                            worker.join(5)
                        assert not worker.is_alive()
                    assert realm['schema'] == 'dm.cluster-realm-snapshot/v1'
                    assert realm['surface'] == surface
                    assert realm['resource_state'] == 'observed'
                    assert realm['resources']['uptime_ms'] > 0
                    assert 0 <= realm['resources']['memory_available_bytes'] <= realm['resources']['memory_total_bytes']
                    assert surface['domain'] == 'native-linux-os'
                    assert surface['body_ref'] == origin['body_ref']
                    assert surface['observed_at_ms'] == request['evaluated_at_ms']
                    assert surface['surface_ref'].startswith('dm:surface:v1:')
                    assert surface['state'] == 'running'
                    assert Path('/etc/machine-id').read_text().strip() not in json.dumps(surface)
                    assert surfaces['schema'] == 'dm.cluster-surface-inventory-snapshot/v1'
                    assert surfaces['body'] == inventory['body']
                    assert surfaces['surface'] == surface
                    reported = surfaces['inventory']['items'][0]['surface']
                    assert reported['surface_ref'] == surface['surface_ref']
                    assert reported['evidence'] == 'admitted-launch-report'
                    assert 'renewer' not in surfaces['inventory']['items'][0]
                    assert inventory['schema'] == 'dm.cluster-inventory-snapshot/v1'
                    assert inventory['body'] == admitted.snapshot(request)
                    assert inventory['inventory']['truncated'] is False
                    assert len(inventory['inventory']['items']) == 1
                    assert inventory['inventory']['items'][0]['being_ref'] == owned.being_ref
                    assert inventory['inventory']['items'][0]['embodiment_id'] == origin['embodiment_id']
                    with pytest.raises(OnboardingError, match='observation_rejected'):
                        admitted.snapshot({**request, 'kind': 'other'})
                finally:
                    admitted.close()
                assert owned.current() is None
                assert admitted.presence.descriptor == -1
                with pytest.raises(OSError):
                    target.running()
                assert (root/'custody.json').read_bytes() == custody
                assert (root/'runtime.json').read_bytes() == runtime
            revoked = client()
            admitted = AdmittedDaemon(target,revoked)
            try:
                admitted.start(receive_only=True)
                with admitted.supervisor._client_lock:
                    revoked.release()
                unavailable = observer.scope_me()[1]
                assert unavailable['ok'] is False
                with pytest.raises(OnboardingError):
                    admitted.snapshot({**request, 'kind': 'surface',
                        'evaluated_at_ms': time.time_ns() // 1_000_000})
                with pytest.raises(OnboardingError):
                    admitted.snapshot({**request, 'kind': 'inventory',
                        'evaluated_at_ms': time.time_ns() // 1_000_000})
                admitted.process.wait(timeout=8)
                assert admitted.process.returncode != 0
            finally:
                admitted.close()
            assert revoked.current() is None
            configuration = profile(plan,holder.request(),ceremony.admission_coordinates(plan),registrar,
                endpoint=endpoint,authority_key_id=signer.key_id,authority_public_key=signer.public_key)
            # The authority already remembers the exact holder binding. An old
            # enrollment document must not prevent a legitimate service restart.
            public = holder.prepare()
            configuration['enrollment'] = create_holder_enrollment(registrar,
                holder_key_id=public['holder_key_id'],holder_pubkey=public['holder_pubkey'],
                issued_ms=time.time_ns()//1_000_000-10_000,ttl_s=1,nonce=str(uuid.uuid4()),
                **public['coordinates'])
            reader,writer = os.pipe()
            launch = ("import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                      "from clusterctl.onboarding_target import Target;"
                      "from clusterctl.onboarding_runtime import serve;"
                      "raise SystemExit(serve(Target(Path(sys.argv[2]),json.loads(sys.argv[3]),"
                      "json.loads(sys.argv[4])),json.loads(sys.argv[5]),receive_only=True,"
                      "ready_descriptor=int(sys.argv[6])))")
            parent = subprocess.Popen([sys.executable,'-B','-I','-c',launch,str(Path(__file__).resolve().parents[1]),
                str(target.home),json.dumps(plan),json.dumps(target.genesis),json.dumps(configuration),str(writer)],
                pass_fds=(writer,),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            os.close(writer)
            try:
                assert select.select([reader],[],[],10)[0]
                assert os.read(reader,16) == b'READY\n'
                assert observer.scope_me()[1]['result']['body']['state'] == 'running'
                child_pid = target.running()['process']['pid']
                parent.kill()
                parent.wait(timeout=5)
                deadline = time.monotonic()+3
                while time.monotonic()<deadline:
                    try:
                        with open('/proc/'+str(child_pid)+'/stat') as state:
                            exited = state.read().rpartition(')')[2].split()[0] in {'Z','X','x'}
                        if exited:
                            break
                    except FileNotFoundError:
                        break
                    time.sleep(0.05)
                else:
                    pytest.fail('native daemon outlived its admission parent')
                assert parent.returncode != 0
            finally:
                os.close(reader)
                if parent.poll() is None:
                    parent.kill()
                parent.wait(timeout=5)
            assert pids[0] != pids[1]
            assert document(target.root/'admission/holder.json')['coordinates'] == ceremony.admission_coordinates(plan)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


@pytest.mark.parametrize('receive_only', [False, True])
@pytest.mark.parametrize('visibility_exists', [False, True])
@pytest.mark.parametrize('diagnostics', [False, True])
@pytest.mark.parametrize('context', ['ordinary', 'same', 'changed', 'expired', 'authority-expired'])
def test_signed_group_is_selected_before_base_visibility_composition(tmp_path, monkeypatch, receive_only, visibility_exists, context, diagnostics, capsys):
    """Composition-order seam only; actual group startup has its own qualification."""
    import socket
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime, onboarding_target, onboarding_code_successor, onboarding_peer
    from daimon_matrix import runtime, daemon
    selected=dict(application=str(tmp_path/'tribe/application'),
        visibility=str(tmp_path/'tribe/visibility/installation.json'))
    if visibility_exists:
        visibility = Path(selected['visibility'])
        visibility.parent.mkdir(parents=True)
        visibility.write_text('retained owner installation')
    refusal = receive_only and visibility_exists
    monkeypatch.setattr(onboarding_code_successor, 'sdk_parameters', lambda *_args, **_kwargs:{})
    monkeypatch.setattr(onboarding_target, 'Target', lambda *_args, **_kwargs:
        SimpleNamespace(observe=lambda:dict(phase='v8',group=selected), package=tmp_path,
            root=tmp_path/'matrix', document_bundle=lambda:{},
            _reader=lambda: pytest.fail('composition test opened custody')))
    # Signed authority loading is covered by the native group-authority tests.
    def authorities(*_args):
        if context == 'authority-expired':
            monkeypatch.setattr(onboarding_runtime.time, 'time_ns',
                lambda: expected_context['not_after_ms'] * 1_000_000)
        return {}
    monkeypatch.setattr(onboarding_peer, 'approved_group_authorities', authorities)
    observed=[]
    def load(*_args, **kwargs):
        observed.append(kwargs)
        assert 'egress_factory' not in kwargs
        assert kwargs['egress'].release_enabled is False
        raise RuntimeError('composition-observed')
    monkeypatch.setattr(runtime, 'load_runtime', load)
    root=tmp_path/'runtime'
    root.mkdir(mode=0o700)
    acquire=daemon.acquire_lock
    monkeypatch.setattr(daemon, 'acquire_lock', lambda *_args:acquire(root))
    from clusterctl import onboarding_receiving_update
    from clusterctl.onboarding import digest
    frozen = {'synthetic': 'initial owner context'}
    def current_owner(*_args, **_kwargs):
        # A second descriptor proves the guard runs under the child's real
        # native writer, before runtime load or application composition.
        with pytest.raises(BlockingIOError):
            acquire(root)
        return {**frozen, 'synthetic': 'changed' if context == 'changed' else frozen['synthetic'],
            'observer_startup': {'separate': 'observer process'}}
    monkeypatch.setattr(onboarding_receiving_update, '_freeze_initial_guest_owner', current_owner)
    expected_context = None if context == 'ordinary' else dict(schema='cluster-initial-start-context/v1',
        owner_sha256=digest(frozen), profile_sha256='a' * 64,
        not_after_ms=time.time_ns() // 1_000_000 + (-1 if context == 'expired' else 60000))
    left,right=socket.socketpair()
    descriptor=left.detach()
    report=onboarding_runtime.report_child_refusal
    def before_close(error, **kwargs):
        # The observer's EOF can kill this child before an excepthook runs.
        os.fstat(descriptor)
        report(error, **kwargs)
    monkeypatch.setattr(onboarding_runtime, 'report_child_refusal', before_close)
    try:
        expected=OnboardingError if refusal or context in {'changed', 'expired', 'authority-expired'} else RuntimeError
        match=('onboarding_visibility_selection_required' if refusal else
            'receiving_initial_context_changed' if context == 'changed' else
            'authorization_expired' if context in {'expired', 'authority-expired'} else 'composition-observed')
        args=(tmp_path,{'release_digest':'a'*64},{},descriptor,None,os.getppid(),receive_only,None,None,os.geteuid(),None,expected_context)
        if diagnostics:
            assert onboarding_runtime.child_entry(*args)==1
            raw=capsys.readouterr().err
            value=json.loads(raw)
            assert value['stage']=='native-child'
            assert value['exceptions'][0]['class']==expected.__name__
            assert value['exceptions'][0]['frames']
            assert str(tmp_path) not in raw
            assert match not in json.dumps(value['exceptions'])  # closed public code is separate from exception prose
        else:
            with pytest.raises(expected,match=match):
                onboarding_runtime.child_main(*args)
        assert len(observed)==(0 if refusal or context in {'changed', 'expired', 'authority-expired'} else 1)
    finally:
        right.close()
        # Explicit receive-only refusal happens before the child takes the FD.
        if refusal:
            os.close(descriptor)


def test_early_child_refusal_preserves_chained_code_locations_without_originals(monkeypatch, capsys):
    from clusterctl import onboarding_runtime
    secret='private credential and /private/body/path'
    def refusal(*_args, **_kwargs):
        try:
            raise ValueError(secret)
        except ValueError as error:
            raise RuntimeError(secret) from error
    monkeypatch.setattr(onboarding_runtime, 'child_main', refusal)
    assert onboarding_runtime.child_entry()==1
    raw=capsys.readouterr().err
    value=json.loads(raw)
    assert value['code']=='unclassified_refusal'
    assert [row['class'] for row in value['exceptions']]==['RuntimeError','ValueError']
    assert secret not in raw and 'private/body' not in raw
    assert all('/' not in frame['module'] for row in value['exceptions'] for frame in row['frames'])


def test_child_refusal_uses_only_the_explicit_diagnostic_descriptor(monkeypatch, capsys):
    from clusterctl import onboarding_runtime
    def refusal(*_args, **_kwargs):
        raise ValueError('private exception must not reach either stderr')
    monkeypatch.setattr(onboarding_runtime, 'child_main', refusal)
    reader, writer=os.pipe()
    try:
        assert onboarding_runtime.child_entry(diagnostic_fd=writer)==1
        os.close(writer)
        writer=-1
        raw=os.read(reader,65536).decode()
        assert json.loads(raw)['exceptions'][0]['class']=='ValueError'
        assert 'private exception' not in raw
        assert capsys.readouterr().err==''
    finally:
        os.close(reader)
        if writer>=0:
            os.close(writer)


def test_initial_parent_refuses_a_changed_profile_before_admission(monkeypatch):
    from clusterctl import onboarding_runtime
    monkeypatch.setattr(onboarding_runtime, 'ReceivingHolder',
        lambda _: pytest.fail('changed profile reached admission'))
    with pytest.raises(OnboardingError, match='initial_context_changed'):
        onboarding_runtime.serve(None, {'synthetic': 'changed profile'}, expected_initial_context=dict(
            schema='cluster-initial-start-context/v1', owner_sha256='a' * 64, profile_sha256='b' * 64,
            not_after_ms=time.time_ns() // 1_000_000 + 60000))


def test_closed_sdk_preparation_finishes_before_admission_acquisition(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from clusterctl import onboarding_code_successor, onboarding_sdk

    target = SimpleNamespace(root=tmp_path, home=tmp_path, code=tmp_path, code_uid=os.geteuid(),
        code_digest='a' * 64, plan={}, genesis={},
        observe=lambda: {'receipt': {'origin': {}}})
    prepared = []
    monkeypatch.setattr(onboarding_code_successor, 'sdk_parameters', lambda *a, **k: {'matrix_commit': 'b' * 40})

    def prepare(*args, **kwargs):
        prepared.append(True)
        return tmp_path / 'runtime-imports'

    class ReachedAdmission(Exception):
        pass

    def launch(self, client, spawn):
        assert prepared == [True], 'SDK verification consumed an acquired unsupervised lease'
        raise ReachedAdmission

    monkeypatch.setattr(onboarding_sdk, 'runtime_imports', prepare)
    monkeypatch.setattr(ReceivingHolder, 'launch', launch)
    with pytest.raises(ReachedAdmission):
        AdmittedDaemon(target, object()).start(receive_only=True)


@pytest.mark.parametrize('failure', ['verification', 'startup-deadline'])
def test_failed_sdk_preparation_never_acquires_admission_or_opens_child_ipc(tmp_path, monkeypatch, failure):
    from types import SimpleNamespace
    from clusterctl import onboarding_code_successor, onboarding_runtime, onboarding_sdk

    target = SimpleNamespace(code=tmp_path, code_uid=os.geteuid(),
        observe=lambda: {'receipt': {'origin': {}}})
    monkeypatch.setattr(onboarding_code_successor, 'sdk_parameters', lambda *a, **k: {'matrix_commit': 'b' * 40})
    clock = [0]
    monkeypatch.setattr(onboarding_runtime.time, 'monotonic_ns', lambda: clock[0])

    def prepare(*args, **kwargs):
        if failure == 'verification':
            raise OnboardingError('qualified_runtime_imports_required')
        clock[0] = (onboarding_runtime.READY_TIMEOUT_S + 1) * 1_000_000_000
        return tmp_path / 'runtime-imports'

    monkeypatch.setattr(onboarding_sdk, 'runtime_imports', prepare)
    monkeypatch.setattr(onboarding_runtime.socket, 'socketpair', lambda: pytest.fail('failed preparation opened IPC'))
    monkeypatch.setattr(ReceivingHolder, 'launch', lambda *a: pytest.fail('failed preparation acquired admission'))
    with pytest.raises(OnboardingError):
        AdmittedDaemon(target, object()).start(receive_only=True)


@pytest.mark.parametrize('reason', ['lease-hard-deadline', 'admission-renew-failed',
                                  'body-observer-unavailable', 'runtime-exited'])
def test_parent_retains_supervision_outcome_after_actual_child_cleanup(monkeypatch, capsys, reason):
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime
    from clusterctl.admission_supervisor import AdmissionSupervisor
    holder = SimpleNamespace(configured_client=lambda _: None,
                             ensure_enrolled=lambda *args, **kwargs: None)
    monkeypatch.setattr(onboarding_runtime, 'ReceivingHolder', lambda _: holder)
    owned = SimpleNamespace(process=None, supervisor=None)
    closed = []
    def start(**kwargs):
        owned.process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        owned.supervisor = AdmissionSupervisor(owned.process, None, {}, 15,
            lease_started_monotonic=time.monotonic())
        owned.supervisor.force_stop(reason)
    def close():
        assert owned.process.poll() == -9
        closed.append(True)
    owned.start = start
    owned.close = close
    monkeypatch.setattr(onboarding_runtime, 'AdmittedDaemon', lambda *args: owned)
    monkeypatch.setattr(onboarding_runtime.signal, 'signal', lambda *args: None)
    assert onboarding_runtime.serve(None, {}) == 1
    assert closed == [True]
    value = json.loads(capsys.readouterr().err)
    assert value == dict(schema='cluster-onboarding-runtime-exit/v1', stage='parent-supervision',
                         reason=reason, child_returncode=-9, requested_stop=False)


def test_parent_exit_diagnostic_is_closed_and_never_masks_cleanup(monkeypatch, capsys):
    from clusterctl import onboarding_runtime
    private = 'private credential and /private/body/path'
    onboarding_runtime.report_runtime_exit(private, True, requested_stop=False)
    raw = capsys.readouterr().err
    value = json.loads(raw)
    assert private not in raw
    assert value['reason'] == 'unclassified-runtime-exit' and value['child_returncode'] is None
    onboarding_runtime.report_runtime_exit('admission-renew-failed', -9,
        requested_stop=False, renewal_failure={'code': private})
    raw = capsys.readouterr().err
    assert private not in raw and len(raw.splitlines()) == 1
    class Closed:
        def write(self, *_args):
            raise OSError(private)
    monkeypatch.setattr(onboarding_runtime.sys, 'stderr', Closed())
    onboarding_runtime.report_runtime_exit('runtime-exited', 1, requested_stop=False)


@pytest.mark.parametrize('failure', ['transport', 'truncated', 'signature', 'binding',
                                     'conflict', 'revoked', 'shutdown'])
def test_renewal_recovery_is_bounded_and_never_extends_failed_lease(failure):
    from clusterctl.admission import AdmissionConflict, AdmissionError, AdmissionUnavailable
    from clusterctl.admission_supervisor import AdmissionSupervisor

    class Client:
        timeout_s = 0.01
        attempts = 0
        released = False

        def renew(self, **kwargs):
            self.attempts += 1
            if failure == 'conflict':
                raise AdmissionConflict('admission session does not own the lease')
            if failure == 'revoked':
                raise AdmissionError('admission holder key is revoked')
            if failure == 'shutdown':
                supervisor.request_shutdown()
            message = {
                'transport': 'admission round-trip deadline expired',
                'truncated': 'admission response is malformed',
                'shutdown': 'admission round-trip deadline expired',
                'signature': 'admission response signature is invalid',
                'binding': 'admission response binding mismatch',
            }[failure]
            raise AdmissionUnavailable(message)

        def release(self):
            self.released = True

    process = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(30)'],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    client = Client()
    started = time.monotonic()
    supervisor = AdmissionSupervisor(
        process, client, {}, 2, lease_started_monotonic=started - 0.6,
    )
    deadline = supervisor._lease_deadline
    try:
        supervisor.start()
        process.wait(timeout=3)
        supervisor.thread.join(timeout=3)
        supervisor.watchdog.join(timeout=3)
        assert process.returncode == -9 and not supervisor.thread.is_alive()
        assert supervisor._lease_deadline == deadline
        # Transient failures are retried until the confirmed budget is spent;
        # authenticated refusals and requested shutdown stop on the first one.
        if failure in {'transport', 'truncated'}:
            assert client.attempts >= 2
        else:
            assert client.attempts == 1
        assert client.released
        assert supervisor.termination_reason == 'admission-renew-failed'
        assert time.monotonic() < deadline
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)


def test_renewal_backoff_is_jittered_bounded_and_escalates_round_trip_budget():
    from clusterctl.admission_supervisor import (
        renewal_attempt_timeout, renewal_retry_delay)

    # Equal jitter: every delay lies in [ceiling/2, ceiling] and doubles up to
    # the cap, so bodies sharing one authority do not retry in lockstep.
    assert renewal_retry_delay(1, cap_s=1.5, draw=0.0) == pytest.approx(0.125)
    assert renewal_retry_delay(1, cap_s=1.5, draw=0.999) == pytest.approx(0.25, abs=1e-3)
    assert renewal_retry_delay(3, cap_s=1.5, draw=0.0) == pytest.approx(0.5)
    assert renewal_retry_delay(9, cap_s=1.5, draw=1.0) == pytest.approx(1.5)
    assert renewal_retry_delay(9, cap_s=1.5, draw=0.0) == pytest.approx(0.75)
    # The first attempt keeps the client's ordinary bound; a retry gets the
    # longest bound for both round trips that still fits before the fence.
    assert renewal_attempt_timeout(0, base_s=1.5, budget_s=7.0) is None
    assert renewal_attempt_timeout(1, base_s=1.5, budget_s=7.0) == pytest.approx(3.375)
    assert renewal_attempt_timeout(2, base_s=1.5, budget_s=7.0) == pytest.approx(3.375)
    assert renewal_attempt_timeout(1, base_s=1.5, budget_s=9.0) == pytest.approx(4.375)
    assert renewal_attempt_timeout(2, base_s=1.5, budget_s=2.0) == pytest.approx(1.5)
    assert renewal_attempt_timeout(1, base_s=1.5, budget_s=200.0) == pytest.approx(30.0)


def test_renewal_starts_early_leaving_most_of_the_lease_for_retries():
    # A 15 s lease renews 1.5 s after confirmation and keeps until the fence
    # at 11.25 s: 9.75 s for transient retries instead of 7.5 s.
    from clusterctl import admission_supervisor
    assert admission_supervisor._RENEW_AFTER_FRACTION == pytest.approx(0.1)


def test_authority_stall_longer_than_ordinary_bound_keeps_body_serving():
    # One stalled round trip far above the ordinary bound (cf. a 4-6 s stall
    # against a 1.5 s bound on a 15 s lease) is absorbed by one longer retry.
    client = _slow_authority_client(0.6, slow_requests=2)
    process, supervisor = _supervised(client, 6, elapsed_s=0.0)
    try:
        supervisor.start()
        with supervisor._condition:
            assert supervisor._condition.wait_for(
                lambda: client.renewed >= 1, timeout=6)
        assert process.poll() is None
        assert supervisor.termination_reason is None
        assert client.bounds[0] == pytest.approx(0.1)
        assert max(client.bounds) >= 0.6
    finally:
        supervisor.request_shutdown()
        process.kill()
        process.wait(timeout=3)
        supervisor.thread.join(timeout=5)
    assert client.released


def _slow_authority_client(latency_s, *, slow_requests=None, base_s=0.1):
    """Fake signed client whose authority answers each round trip after latency_s.

    A round trip shorter than the latency expires exactly like the real client;
    nothing commits on such an attempt. Only ``slow_requests`` round trips are
    slow when given, modelling a transiently busy authority.
    """
    from clusterctl.admission import AdmissionUnavailable

    class Client:
        timeout_s = base_s
        session_id = 'synthetic-session'

        def __init__(self):
            self.bounds = []
            self.renewed = 0
            self.released = False
            self.slow_left = slow_requests

        def _roundtrip(self, bound):
            slow = self.slow_left is None or self.slow_left > 0
            if self.slow_left is not None and self.slow_left > 0:
                self.slow_left -= 1
            if slow and latency_s > bound:
                time.sleep(bound)
                raise AdmissionUnavailable('admission round-trip deadline expired')
            time.sleep(latency_s if slow else 0.001)

        def renew(self, *, ttl_s, roundtrip_timeout_s=None):
            bound = self.timeout_s if roundtrip_timeout_s is None else roundtrip_timeout_s
            self.bounds.append(bound)
            self._roundtrip(bound)  # signed position
            self._roundtrip(bound)  # CAS renew
            self.renewed += 1
            return {'renewed': self.renewed}

        def release(self):
            self.released = True

    return Client()


def _supervised(client, ttl_s, *, elapsed_s):
    from clusterctl.admission_supervisor import AdmissionSupervisor
    process = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(30)'],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    supervisor = AdmissionSupervisor(
        process, client, {}, ttl_s, lease_started_monotonic=time.monotonic() - elapsed_s)
    return process, supervisor


def test_slow_authority_is_tolerated_without_tearing_down_the_body():
    # The authority answers each round trip in 0.25s while the ordinary bound
    # is 0.1s (cf. a busy shared authority versus a 1.5s bound on a 15s lease).
    client = _slow_authority_client(0.25, slow_requests=6)
    process, supervisor = _supervised(client, 4, elapsed_s=1.0)
    first_deadline = supervisor._lease_deadline
    try:
        supervisor.start()
        with supervisor._condition:
            assert supervisor._condition.wait_for(
                lambda: client.renewed >= 1, timeout=3)
        assert process.poll() is None
        assert supervisor.termination_reason is None
        assert supervisor.renewal_failure is None
        assert supervisor._lease_deadline > first_deadline
        # First attempt used the ordinary bound; the retry escalated it.
        assert client.bounds[0] == pytest.approx(0.1)
        assert max(client.bounds) >= 0.25
    finally:
        supervisor.request_shutdown()
        process.kill()
        process.wait(timeout=3)
        supervisor.thread.join(timeout=5)
    assert client.released


def test_persistently_slow_authority_still_fails_closed_before_lease_expiry():
    client = _slow_authority_client(30.0)
    process, supervisor = _supervised(client, 3, elapsed_s=0.75)
    deadline = supervisor._lease_deadline
    try:
        supervisor.start()
        process.wait(timeout=4)
        supervisor.thread.join(timeout=4)
        assert process.returncode == -9
        assert supervisor.termination_reason in {
            'admission-renew-failed', 'lease-hard-deadline'}
        assert supervisor._lease_deadline == deadline
        assert time.monotonic() < deadline
        assert client.renewed == 0 and len(client.bounds) >= 2
        assert supervisor.renewal_failure['code'] == 'roundtrip-deadline'
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)


@pytest.mark.parametrize('transport', [True, False])
def test_actual_supervisor_failure_retains_safe_cause_and_parent_reports_after_cleanup(
        monkeypatch, capsys, transport):
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime
    from clusterctl.admission import AdmissionError
    from clusterctl.admission_supervisor import AdmissionSupervisor
    private = 'secret holder and /private/path'
    released = []
    class Client:
        def renew(self, **kwargs):
            if transport:
                raise AdmissionError('admission authority is unavailable') from ConnectionRefusedError(111, private)
            raise AdmissionError(private)
        def release(self):
            released.append(True)
    owned = SimpleNamespace(process=None, supervisor=None)
    holder = SimpleNamespace(configured_client=lambda _: Client(), ensure_enrolled=lambda *a, **k: None)
    monkeypatch.setattr(onboarding_runtime, 'ReceivingHolder', lambda _: holder)
    def start(**kwargs):
        owned.process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Renewal is already due, with ample watchdog budget. No test sleep or
        # authority/private state is required to exercise the real worker.
        owned.supervisor = AdmissionSupervisor(owned.process, Client(), {}, 4,
            lease_started_monotonic=time.monotonic() - 1.1)
        owned.supervisor.start()
    def close():
        owned.supervisor.thread.join(5)
        owned.supervisor.watchdog.join(5)
        assert owned.process.poll() == -9
        assert not owned.supervisor.thread.is_alive()
        assert not owned.supervisor.watchdog.is_alive()
    owned.start, owned.close = start, close
    monkeypatch.setattr(onboarding_runtime, 'AdmittedDaemon', lambda *a: owned)
    monkeypatch.setattr(onboarding_runtime.signal, 'signal', lambda *a: None)
    assert onboarding_runtime.serve(None, {}) == 1
    raw = capsys.readouterr().err
    frames = [json.loads(line) for line in raw.splitlines()]
    assert private not in raw and len(frames) == 2 and released == [True]
    assert frames[0]['code'] == ('authority-unavailable' if transport else 'other-admission-refusal')
    assert frames[0]['cause'] == ('connection-refused' if transport else 'none')
    assert frames[0]['errno'] == (111 if transport else None)
    assert type(frames[0]['elapsed_ms']) is int
    assert frames[1]['reason'] == 'admission-renew-failed' and frames[1]['child_returncode'] == -9
    first = owned.supervisor.renewal_failure
    first['code'] = private
    assert owned.supervisor.renewal_failure == frames[0]


def test_renewal_failure_phase_is_optional_closed_and_never_exception_text():
    from clusterctl.admission import AdmissionUnavailable
    from clusterctl.admission_supervisor import _renewal_failure, renewal_failure_diagnostic
    error = AdmissionUnavailable('admission round-trip deadline expired')
    legacy = _renewal_failure(error, 2)
    assert renewal_failure_diagnostic(legacy) == legacy and 'phase' not in legacy
    error.phase, error.action = 'receive', 'renew'
    observed = _renewal_failure(error, 2)
    assert renewal_failure_diagnostic(observed) == observed
    assert observed['phase'] == 'receive' and observed['action'] == 'renew'
    private = 'secret and /private/path'
    error.phase, error.action = private, private
    assert _renewal_failure(error, 2) == legacy
    assert renewal_failure_diagnostic({**legacy, 'phase':private, 'action':'renew'}) is None
    assert renewal_failure_diagnostic({**legacy, 'phase':'receive'}) is None


@pytest.mark.parametrize('change', [
    'disappeared', 'appeared', 'appeared_receive_only',
    'tribe_ref', 'directory', 'visibility', 'socket',
])
def test_changed_group_selection_never_composes_an_application(tmp_path, monkeypatch, change):
    """Race seam: neither legacy fallback nor a new late group may start."""
    import socket
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime, onboarding_target, onboarding_code_successor, onboarding_peer
    from daimon_matrix import runtime, chat_host
    state_root=tmp_path/'runtime'
    state_root.mkdir(mode=0o700)
    early=dict(tribe_ref='synthetic-tribe', application=str(tmp_path/'tribe/application'),
        visibility=str(tmp_path/'tribe/visibility/installation.json'),
        socket=str(state_root/'tribe.sock'))
    late=dict(tribe_ref=early['tribe_ref'], directory=early['application'],
        visibility=early['visibility'], socket='tribe.sock')
    if change == 'disappeared':
        late=None
    elif change.startswith('appeared'):
        early=None
    else:
        late[change]='changed-selection'
    monkeypatch.setattr(onboarding_code_successor, 'sdk_parameters', lambda *_args, **_kwargs:{})
    monkeypatch.setattr(onboarding_target, 'Target', lambda *_args, **_kwargs:
        SimpleNamespace(observe=lambda:dict(phase='v8',group=early), package=tmp_path,
            root=tmp_path/'matrix', document_bundle=lambda:{},
            _reader=lambda:pytest.fail('race test opened custody')))
    # Keep this seam focused on the early/late selection race.
    monkeypatch.setattr(onboarding_peer, 'approved_group_authorities', lambda *_args:{})
    monkeypatch.setattr(runtime, 'load_runtime', lambda *_args, **_kwargs:
        SimpleNamespace(state_root=state_root))
    monkeypatch.setattr(onboarding_peer, 'group_application', lambda *_args:late)
    monkeypatch.setattr(chat_host, 'application_view', lambda *_args:
        pytest.fail('changed selection composed an application'))
    left,right=socket.socketpair()
    descriptor=left.detach()
    try:
        with pytest.raises(OnboardingError, match='onboarding_group_selection_changed'):
            onboarding_runtime.child_main(tmp_path,{'release_digest':'a'*64},{},descriptor,
                None,os.getppid(),change=='appeared_receive_only',
                None if change=='appeared_receive_only' else tmp_path/'visibility.json',
                code_uid=os.geteuid())
        assert not (state_root/'peer.sock').exists()
        assert not (state_root/'tribe.sock').exists()
    finally:
        right.close()


def test_native_realm_resources_keep_kernel_observation_separate_from_allowance(monkeypatch):
    import io
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime
    files = {'/proc/uptime': b'42.37 80.00\n',
             '/proc/meminfo': b'MemTotal: 1000 kB\nMemAvailable: 400 kB\nSecretUnrelated: 1\n'}
    monkeypatch.setattr(onboarding_runtime, 'Path',
        lambda path: SimpleNamespace(open=lambda mode: io.BytesIO(files[path])))
    assert onboarding_runtime.native_realm_resources() == dict(
        uptime_ms=42370, memory_total_bytes=1024000, memory_available_bytes=409600)
    for uptime in (b'nan 0\n', b'-1.00 0\n', b'1' * 129, b'1e8 0\n'):
        files['/proc/uptime'] = uptime
        assert onboarding_runtime.native_realm_resources()['uptime_ms'] is None
    files['/proc/uptime'] = b'42.37 80.00\n'
    for memory in (b'MemTotal: 10 kB\nMemAvailable: 20 kB\n',
                   b'MemTotal: 10 bytes\nMemAvailable: 4 kB\n',
                   b'MemTotal: 10 kB\nMemTotal: 10 kB\nMemAvailable: 4 kB\n',
                   b'private ' * 10000):
        files['/proc/meminfo'] = memory
        result = onboarding_runtime.native_realm_resources()
        assert result['memory_total_bytes'] is None
        assert result['memory_available_bytes'] is None
        assert result['uptime_ms'] == 42370


def test_realm_retains_exact_admitted_surface_and_partial_measurements(monkeypatch):
    import io
    from types import SimpleNamespace
    from clusterctl import onboarding_runtime
    origin = dict(body_ref='codex:fixture:one', embodiment_id='embodiment:fixture',
                  incarnation_id='incarnation:fixture')
    monkeypatch.setattr(onboarding_runtime, 'admitted_body_snapshot',
        lambda *args: dict(**origin, observed_at_ms=100, state='running'))
    values = {'/etc/machine-id': b'a' * 32 + b'\n',
              '/proc/sys/kernel/random/boot_id': b'10000000-0000-0000-0000-000000000001\n'}
    monkeypatch.setattr(onboarding_runtime, 'Path',
        lambda path: SimpleNamespace(open=lambda mode: io.BytesIO(values[path])))
    resources = dict(uptime_ms=42, memory_total_bytes=None, memory_available_bytes=None)
    monkeypatch.setattr(onboarding_runtime, 'native_realm_resources', lambda: resources)
    count = []
    presence = SimpleNamespace(verify=lambda: count.append(True))
    realm = onboarding_runtime.admitted_observation(origin, presence, None, {'kind': 'realm'})
    surface = onboarding_runtime.admitted_observation(origin, presence, None, {'kind': 'surface'})
    assert realm['schema'] == 'dm.cluster-realm-snapshot/v1'
    assert realm['surface'] == surface
    assert realm['resources'] == resources
    assert realm['resource_state'] == 'partial'
    assert len(count) >= 3
    assert '/proc' not in json.dumps(realm) and 'machine' not in json.dumps(realm)


def _late_commit_client(script):
    """Fake signed client replaying a scripted sequence of renew outcomes.

    'uncertain' loses the CAS response after the request was sent (the
    authority may still commit it), 'uncertain-position' loses the position
    read before any CAS, 'stale' is the authority's signed stale-position
    refusal and 'ok' renews.
    """
    from clusterctl.admission import AdmissionConflict, AdmissionUnavailable

    class Client:
        timeout_s = 0.05
        session_id = 'synthetic-session'

        def __init__(self):
            self.outcomes = list(script)
            self.attempts = 0
            self.renewed = 0
            self.released = False

        def renew(self, *, ttl_s, roundtrip_timeout_s=None):
            self.attempts += 1
            outcome = self.outcomes.pop(0) if self.outcomes else 'ok'
            if outcome in {'uncertain', 'uncertain-position'}:
                error = AdmissionUnavailable('admission round-trip deadline expired')
                error.phase = 'receive'
                error.action = 'renew' if outcome == 'uncertain' else 'position'
                raise error
            if outcome == 'stale':
                raise AdmissionConflict('resource fence expected position is stale')
            self.renewed += 1
            return {'renewed': self.renewed}

        def release(self):
            self.released = True

    return Client()


def test_stale_position_after_own_uncertain_renew_is_retried_with_fresh_position():
    # Observed: a renew CAS whose response timed out committed late, after the
    # retry had read its position, so the retry was refused as stale and the
    # body was stopped although its own session still held the lease.
    client = _late_commit_client(['uncertain', 'stale', 'ok'])
    process, supervisor = _supervised(client, 4, elapsed_s=0.5)
    try:
        supervisor.start()
        with supervisor._condition:
            assert supervisor._condition.wait_for(lambda: client.renewed >= 1, timeout=4)
        assert process.poll() is None
        assert supervisor.termination_reason is None
        assert supervisor.renewal_failure is None
        assert client.attempts >= 3
    finally:
        supervisor.request_shutdown()
        process.kill()
        process.wait(timeout=3)
        supervisor.thread.join(timeout=5)
    assert client.released


@pytest.mark.parametrize('script', [
    ['stale'],
    ['uncertain-position', 'stale'],
    ['uncertain', 'stale', 'stale', 'stale'],
])
def test_stale_position_without_own_uncertain_renew_still_stops(script):
    client = _late_commit_client(script)
    process, supervisor = _supervised(client, 4, elapsed_s=0.5)
    deadline = supervisor._lease_deadline
    try:
        supervisor.start()
        process.wait(timeout=5)
        supervisor.thread.join(timeout=5)
        assert process.returncode == -9
        assert supervisor.termination_reason == 'admission-renew-failed'
        assert supervisor.renewal_failure['code'] == 'fence-position-stale'
        assert client.attempts == len(script) and client.renewed == 0
        assert supervisor._lease_deadline == deadline
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)
    assert client.released
