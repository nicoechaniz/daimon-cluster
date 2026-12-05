"""Full-OS VM placement preserves native controls and never creates SSH grants."""
import hashlib
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from clusterctl import being_seed, native_body, vm_body
from clusterctl.onboarding import OnboardingError, digest


def placement(tmp_path):
    plan = {'name': 'oliva'}
    value = dict(schema='cluster-incus-vm-body-placement/v1', plan_digest=digest(plan),
        project='default', instance='dm-oliva', instance_uuid='18f437a2-bc2d-408a-8aaf-7693ebc797e4',
        host_machine_id_sha256=hashlib.sha256(Path('/etc/machine-id').read_bytes().strip()).hexdigest(),
        machine_id_sha256='a'*64, bootstrap_python='/usr/bin/python3', home='/home/agent')
    path = tmp_path/'vm.json'
    being_seed._write(path, value)
    return plan, path, value


def test_vm_transport_preserves_input_and_pinned_identity(tmp_path, monkeypatch):
    plan, path, value = placement(tmp_path)
    body = native_body.NativeBody.load(path, plan, expected_digest=digest(value))
    assert isinstance(body, vm_body.VMBody)
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        assert argv[:2] == ['incus', '--force-local']
        if argv[2] == 'query':
            assert argv[3] == '/1.0/instances/dm-oliva?project=default'
            return SimpleNamespace(returncode=0, stdout=json.dumps({'type':'virtual-machine',
                'config':{'volatile.uuid':value['instance_uuid']}}))
        assert argv[2:4] == ['--project', 'default']
        assert argv[4:7] == ['exec', 'dm-oliva', '--']
        req = json.loads(argv[-1])
        assert req['machine_id_sha256'] == value['machine_id_sha256']
        assert req['argv'] == ['owner', 'literal $(no shell)']
        assert req['owner_clock'] and kwargs['input'] == '{"same":"operation"}'
        return SimpleNamespace(returncode=0, stdout='{"observed":true}', stderr='')
    monkeypatch.setattr(vm_body.subprocess,'run',run)
    assert body.execute(['owner','literal $(no shell)'], input_data='{"same":"operation"}',
        owner_clock=True, deadline_ns=time.monotonic_ns()+2_000_000_000) == '{"observed":true}'
    assert len(calls) == 2


@pytest.mark.parametrize('change', [{'type':'container','config':{}},
    {'type':'virtual-machine','config':{'volatile.uuid':'different'}}])
def test_vm_replacement_never_executes_or_replays(tmp_path, monkeypatch, change):
    plan,path,_ = placement(tmp_path)
    body=native_body.NativeBody.load(path,plan)
    calls=[]
    def run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0,stdout=json.dumps(change))
    monkeypatch.setattr(vm_body.subprocess,'run',run)
    with pytest.raises(OnboardingError,match='vm_receiving_instance_changed'):
        body.execute(['owner'])
    assert len(calls)==1 and calls[0][2]=='query'


@pytest.mark.parametrize('field,value', [('project','--remote'),('instance','dm-eko'),
    ('instance_uuid','bad'),('host_machine_id_sha256','b'*64),('bootstrap_python','/opt/../bad')])
def test_vm_placement_cannot_redirect_existing_plan(tmp_path,field,value):
    plan,path,row=placement(tmp_path);row[field]=value;being_seed._write(path,row)
    with pytest.raises(OnboardingError,match='vm_receiving_(placement_required|host_changed)'):
        native_body.NativeBody.load(path,plan)


def test_existing_host_binding_uses_vm_os_controls_and_refuses_container_reconciliation(tmp_path, monkeypatch):
    from dataclasses import replace
    from tests.test_onboarding_host import configured
    _,plan,_,backend=configured(tmp_path)
    _,path,row=placement(tmp_path)
    row.update(plan_digest=digest(plan),instance='dm-'+plan['name'])
    being_seed._write(path,row)
    backend.config=replace(backend.config,native_by_name={plan['name']:(path,digest(row))})
    def execute(self,argv,**kwargs):
        assert argv==['owner-control'] and kwargs['env']=={'HOME':'/home/agent'}
        return 'retained-native-result'
    monkeypatch.setattr(vm_body.VMBody,'execute',execute)
    backend.run=lambda *args,**kwargs: pytest.fail('retired container adapter entered')
    assert backend.execute_body(plan,['owner-control'],home=True)=='retained-native-result'
    with pytest.raises(OnboardingError,match='native_receiving_incus_unsupported'):
        backend._dispatch(plan,['restart','dm-'+plan['name']])


def remote_placement(tmp_path):
    plan,path,row=placement(tmp_path)
    row['host_machine_id_sha256']='b'*64
    key=tmp_path/'parent.key';key.write_text('fixture key reference');key.chmod(0o600)
    hosts=tmp_path/'hosts';hosts.write_text('fixture host reference');hosts.chmod(0o600)
    row['incus_host_ssh']=dict(host='fixture.invalid',port=22,ssh_user='operator',
        identity_file=str(key),identity_uid=os.geteuid(),known_hosts=str(hosts),bootstrap_python='/usr/bin/python3')
    being_seed._write(path,row)
    return plan,path,row


def test_remote_vm_checks_both_host_and_guest_without_key_installation(tmp_path,monkeypatch):
    import shlex
    plan,path,row=remote_placement(tmp_path);body=native_body.NativeBody.load(path,plan)
    calls=[]
    def run(argv,**kwargs):
        calls.append(argv)
        assert argv[0]=='ssh' and 'StrictHostKeyChecking=yes' in argv
        remote=shlex.split(argv[-1]);assert remote[4]==vm_body.HOST_LAUNCH
        assert remote[5]==row['host_machine_id_sha256']
        incus=json.loads(remote[6])
        if 'query' in incus:
            return SimpleNamespace(returncode=0,stdout=json.dumps({'type':'virtual-machine',
                'config':{'volatile.uuid':row['instance_uuid']}}))
        request=json.loads(incus[-1])
        assert request['machine_id_sha256']==row['machine_id_sha256']
        assert request['argv']==['owner','literal ; $(unchanged)']
        assert kwargs['input']=='original request'
        return SimpleNamespace(returncode=0,stdout='retained',stderr='')
    monkeypatch.setattr(vm_body.subprocess,'run',run)
    assert body.execute(['owner','literal ; $(unchanged)'],input_data='original request')=='retained'
    assert len(calls)==2


def test_remote_public_transfer_uses_existing_rsync_directly_into_agent(tmp_path,monkeypatch):
    import shlex
    plan,path,_=remote_placement(tmp_path);body=native_body.NativeBody.load(path,plan)
    monkeypatch.setattr(vm_body.VMBody,'_verify_instance',lambda *a:None)
    monkeypatch.setattr(vm_body.VMBody,'execute',lambda *a,**k:'')
    calls=[]
    def run(argv,**kwargs):
        calls.append(argv);assert argv[0]=='rsync' and '--delete' not in argv
        server=shlex.split(argv[argv.index('--rsync-path')+1])
        assert server[4]==vm_body.HOST_LAUNCH
        assert json.loads(server[6])[-4:]==['exec','dm-oliva','--','rsync']
        assert argv[-1].endswith(':/opt/retained-stage/')
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(vm_body.subprocess,'run',run)
    body._transfer_code(tmp_path,Path('/opt/retained-stage'),2)
    assert len(calls)==1


def test_parent_ssh_reference_is_closed_and_private(tmp_path):
    plan,path,row=remote_placement(tmp_path)
    row['incus_host_ssh']['host']='-oProxyCommand=invalid';being_seed._write(path,row)
    with pytest.raises(OnboardingError,match='vm_receiving_placement_required'):
        native_body.NativeBody.load(path,plan)


def test_remote_parent_mismatch_stops_before_guest_operation(tmp_path,monkeypatch):
    plan,path,_=remote_placement(tmp_path);body=native_body.NativeBody.load(path,plan);calls=[]
    def run(argv,**kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=1,stdout='',stderr='vm_receiving_host_changed\n')
    monkeypatch.setattr(vm_body.subprocess,'run',run)
    with pytest.raises(OnboardingError,match='^vm_receiving_host_changed$'):
        body.execute(['owner'])
    assert len(calls)==1


def test_parent_launcher_validates_actual_host_and_preserves_rsync_server_arguments():
    import subprocess,sys
    actual=hashlib.sha256(Path('/etc/machine-id').read_bytes().strip()).hexdigest()
    argv=[sys.executable,'-I','-c',vm_body.HOST_LAUNCH,actual,
          json.dumps(['/usr/bin/printf','%s\n','literal ; $(not executed)']),'--server','-s']
    result=subprocess.run(argv,capture_output=True,text=True,check=True)
    assert result.stdout=='literal ; $(not executed)\n--server\n-s\n'
    argv[4]='b'*64
    result=subprocess.run(argv,capture_output=True,text=True)
    assert result.returncode!=0 and result.stdout=='' and result.stderr.strip()=='vm_receiving_host_changed'


@pytest.mark.parametrize('remote', [False, True])
def test_container_locator_uses_own_type_and_preserves_both_machine_pins(tmp_path, monkeypatch, remote):
    import shlex
    plan, path, row = remote_placement(tmp_path) if remote else placement(tmp_path)
    row['schema'] = 'cluster-incus-container-body-placement/v1'
    being_seed._write(path, row)
    body = native_body.NativeBody.load(path, plan, expected_digest=digest(row))
    assert isinstance(body, vm_body.ContainerBody) and not isinstance(body, vm_body.VMBody)
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        if remote:
            parent = shlex.split(argv[-1])
            assert parent[5] == row['host_machine_id_sha256']
            incus = json.loads(parent[6])
        else:
            incus = argv
        if 'query' in incus:
            return SimpleNamespace(returncode=0, stdout=json.dumps({'type': 'container',
                'config': {'volatile.uuid': row['instance_uuid']}}))
        request = json.loads(incus[-1])
        assert request['machine_id_sha256'] == row['machine_id_sha256']
        assert request['argv'] == ['retained-owner', 'literal $(argument)']
        return SimpleNamespace(returncode=0, stdout='own-container', stderr='')
    monkeypatch.setattr(vm_body.subprocess, 'run', run)
    assert body.execute(['retained-owner', 'literal $(argument)']) == 'own-container'
    assert len(calls) == 2


@pytest.mark.parametrize('observed', [
    {'type': 'virtual-machine', 'config': {'volatile.uuid': '18f437a2-bc2d-408a-8aaf-7693ebc797e4'}},
    {'type': 'container', 'config': {'volatile.uuid': 'different'}},
])
def test_container_type_or_uuid_replacement_never_starts_owner(tmp_path, monkeypatch, observed):
    plan, path, row = placement(tmp_path)
    row['schema'] = 'cluster-incus-container-body-placement/v1'
    being_seed._write(path, row)
    body = native_body.NativeBody.load(path, plan)
    calls = []
    monkeypatch.setattr(vm_body.subprocess, 'run', lambda argv, **kw:
        calls.append(argv) or SimpleNamespace(returncode=0, stdout=json.dumps(observed)))
    with pytest.raises(OnboardingError, match='vm_receiving_instance_changed'):
        body.execute(['retained-owner'])
    assert len(calls) == 1 and calls[0][2] == 'query'


def test_selected_existing_sudo_route_is_noninteractive_and_preserves_host_pin(tmp_path, monkeypatch):
    import shlex
    plan, path, row = remote_placement(tmp_path)
    row['schema'] = 'cluster-incus-container-body-placement/v1'
    row['incus_host_ssh']['sudo'] = True
    being_seed._write(path, row)
    body = native_body.NativeBody.load(path, plan)
    command = shlex.split(body._parent_command(['incus', 'query', 'literal argument'])[-1])
    assert command[:3] == ['sudo', '-n', '--']
    assert command[7] == vm_body.HOST_LAUNCH
    assert command[8] == row['host_machine_id_sha256']
    assert json.loads(command[9]) == ['incus', 'query', 'literal argument']
    monkeypatch.setattr(vm_body.ContainerBody, '_verify_instance', lambda *a: None)
    monkeypatch.setattr(vm_body.ContainerBody, 'execute', lambda *a, **k: '')
    calls = []
    monkeypatch.setattr(vm_body.subprocess, 'run', lambda argv, **kw:
        calls.append(argv) or SimpleNamespace(returncode=0))
    body._transfer_code(tmp_path, Path('/opt/public-stage'), 2)
    server = shlex.split(calls[0][calls[0].index('--rsync-path')+1])
    assert server[:3] == ['sudo', '-n', '--']
    assert server[8] == row['host_machine_id_sha256']
    row['incus_host_ssh']['sudo'] = 'interactive'
    being_seed._write(path, row)
    with pytest.raises(OnboardingError, match='placement_required'):
        native_body.NativeBody.load(path, plan)


def remote_runner(tmp_path, publish=lambda *args: None):
    plan, path, row = remote_placement(tmp_path)
    row['schema'] = 'cluster-incus-container-body-placement/v1'
    being_seed._write(path, row)
    runner = vm_body.RemoteIncusRunner({plan['name']: (path, digest(row))},
        {plan['name']: plan}, publish=publish)
    return runner, plan, path, row


def test_remote_host_inventory_pins_parent_project_and_preserves_literal_arguments(tmp_path, monkeypatch):
    import shlex
    runner, _, _, row = remote_runner(tmp_path)
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        outer = shlex.split(argv[-1])
        assert outer[5] == row['host_machine_id_sha256']
        assert json.loads(outer[6]) == ['incus', '--force-local', '--project', 'default',
            'list', '--format=json', 'literal $(not run)']
        assert kwargs['input'] is None and kwargs['timeout'] == 3
        return SimpleNamespace(returncode=0, stdout='[]', stderr='')
    monkeypatch.setattr(vm_body.subprocess, 'run', run)
    assert runner(['list', '--format=json', 'literal $(not run)'], timeout_seconds=3) == '[]'
    assert len(calls) == 1


def test_remote_host_exec_and_publication_keep_original_plan_deadline_and_uid(tmp_path, monkeypatch):
    published = []
    runner, plan, path, row = remote_runner(tmp_path, publish=lambda *args: published.append(args))
    calls = []
    monkeypatch.setattr(vm_body.ContainerBody, 'execute', lambda self, argv, **kw:
        calls.append((argv, kw)) or 'same-result')
    deadline = time.monotonic_ns()+2_000_000_000
    argv = ['exec', 'dm-oliva', '--user', '1000', '--group', '1000', '--env',
        'HOME=/home/agent', '--', 'owner', '--observation-deadline-ns', str(deadline)]
    assert runner(argv, timeout_seconds=2, input_data='same request') == 'same-result'
    assert calls[0] == (argv[argv.index('--')+1:], dict(uid=1000, gid=1000, env={'HOME': '/home/agent'},
        input_data='same request', timeout_seconds=2, deadline_ns=deadline, owner_clock=True))
    runner.prepare_matrix_public(tmp_path, plan, {'admission.json': {'same': 'profile'}})
    assert published == [(tmp_path, plan, {'admission.json': {'same': 'profile'}})]
    row['instance_uuid'] = '28f437a2-bc2d-408a-8aaf-7693ebc797e4'
    being_seed._write(path, row)
    with pytest.raises(OnboardingError, match='placement_changed'):
        runner(argv)
    with pytest.raises(OnboardingError, match='placement_changed'):
        runner.prepare_matrix_public(tmp_path, plan, {'admission.json': {}})
    assert len(calls) == len(published) == 1


@pytest.mark.parametrize('options', [
    ['--user', '1000'], ['--user', '1000', '--group', '0'],
    ['--env', 'OTHER=value'], ['--env', 'HOME=/home/agent', '--env', 'HOME=/home/agent'],
    ['--user', 'root'], ['--unknown', 'option'], ['--user'],
])
def test_remote_host_rejects_unsupported_exec_identity_or_environment(tmp_path, monkeypatch, options):
    runner, _, _, _ = remote_runner(tmp_path)
    monkeypatch.setattr(vm_body.ContainerBody, 'execute', lambda *a, **k: pytest.fail('guest started'))
    with pytest.raises(OnboardingError, match='exec_options_required'):
        runner(['exec', 'dm-oliva', *options, '--', 'owner'])


def test_remote_host_refuses_foreign_plan_and_output_or_transport_failures(tmp_path, monkeypatch):
    runner, _, _, _ = remote_runner(tmp_path)
    with pytest.raises(OnboardingError, match='plan_changed'):
        runner(['exec', 'dm-foreign', '--', 'owner'])
    with pytest.raises(OnboardingError, match='plan_changed'):
        runner.body_for({'name': 'oliva', 'changed': True})
    def timeout(*args, **kwargs):
        raise vm_body.subprocess.TimeoutExpired('private argv', 1)
    monkeypatch.setattr(vm_body.subprocess, 'run', timeout)
    with pytest.raises(OnboardingError, match='operation_unconfirmed'):
        runner(['list'], timeout_seconds=1)


def test_remote_host_cannot_mix_two_physical_parents(tmp_path):
    plan, path, row = remote_placement(tmp_path)
    other = dict(plan, name='other')
    second = dict(row, plan_digest=digest(other), instance='dm-other',
        host_machine_id_sha256='c'*64)
    locator = tmp_path/'other.json'
    being_seed._write(locator, second)
    with pytest.raises(OnboardingError, match='host_binding_required'):
        vm_body.RemoteIncusRunner({'oliva': (path, digest(row)), 'other': (locator, digest(second))},
            {'oliva': plan, 'other': other}, publish=lambda *a: None)


def test_original_verified_vm_reuses_code_transport_without_changing_service_profile(tmp_path, monkeypatch):
    from dataclasses import replace
    from clusterctl.onboarding import private_directory
    from tests.test_onboarding_host import configured
    config, plan, _, backend = configured(tmp_path)
    backend.config = replace(config, instance_type='virtual-machine')
    backend.authorize = lambda *a: True
    directory = private_directory(config.jobs / plan['name'], create=True)
    record = dict(plan=plan, plan_digest=digest(plan), steps={'environment': {'state': 'complete',
        'facts': {'virtual_machine_verified': True}}})
    being_seed._write(directory/'job.json', record)
    calls = []
    def dispatch(selected, argv, **options):
        calls.append(argv)
        assert selected == plan and argv == ['query', '/1.0/instances/dm-eko?project=default']
        return json.dumps({'type': 'virtual-machine', 'config': {'user.dm.onboarding-plan': digest(plan),
            'volatile.uuid': '18f437a2-bc2d-408a-8aaf-7693ebc797e4'}})
    def execute(selected, argv, **options):
        calls.append(argv)
        assert selected == plan and argv == ['/bin/cat', '/etc/machine-id']
        return 'a'*32+'\n'
    backend._dispatch, backend.execute_body = dispatch, execute
    body = backend._runtime_body(plan)
    assert isinstance(body, vm_body.VMBody)
    assert backend.native_body(plan) is None  # Service/provisioning profile stays unchanged.
    assert body.value['machine_id_sha256'] == hashlib.sha256(('a'*32).encode()).hexdigest()
    path = directory/'helper-vm-placement.json'
    first = path.read_bytes()
    assert len(first) <= 4096 and path.stat().st_mode & 0o777 == 0o600
    assert backend._runtime_body(plan).value == body.value
    assert len(calls) == 2 and path.read_bytes() == first
    assert being_seed._read(directory/'job.json') == record
    # No environment receipt: retain the cold path without capturing another VM.
    record['steps']['environment']['state'] = 'running'
    being_seed._write(directory/'job.json', record)
    assert backend._runtime_body(plan) is None and len(calls) == 2


def test_project_scoped_runner_records_its_own_project_for_the_helper_placement(tmp_path):
    from dataclasses import replace
    from clusterctl.onboarding import private_directory
    from tests.test_onboarding_host import configured
    config, plan, _, backend = configured(tmp_path)
    backend.config = replace(config, instance_type='virtual-machine')
    backend.authorize = lambda *a: True
    backend.run = SimpleNamespace(project='qualify-e2e')
    directory = private_directory(config.jobs / plan['name'], create=True)
    being_seed._write(directory/'job.json', dict(plan=plan, plan_digest=digest(plan), steps={'environment': {
        'state': 'complete', 'facts': {'virtual_machine_verified': True}}}))
    def dispatch(selected, argv, **options):
        # The scoped runner adds its own project; no default-project query.
        assert argv == ['query', '/1.0/instances/dm-eko']
        return json.dumps({'type': 'virtual-machine', 'config': {'user.dm.onboarding-plan': digest(plan),
            'volatile.uuid': '18f437a2-bc2d-408a-8aaf-7693ebc797e4'}})
    backend._dispatch = dispatch
    backend.execute_body = lambda selected, argv, **options: 'a'*32+'\n'
    body = backend._runtime_body(plan)
    assert body.value['project'] == 'qualify-e2e'
    assert body._incus() == ['incus', '--force-local', '--project', 'qualify-e2e']
