"""Typed substrate commands preserve foreign bodies and reconcile partial creation."""
import copy
import json
import os
import shutil
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from clusterctl import being_seed
from clusterctl.onboarding import JobStore, OnboardingError, digest
from clusterctl.onboarding_host import HostBackend, HostConfig
from tests.test_onboarding import plan


def test_only_typed_context_install_has_the_large_archive_deadline(monkeypatch):
    from clusterctl import onboarding_host
    calls = []

    def run(argv, **kwargs):
        calls.append(kwargs['timeout'])
        return SimpleNamespace(returncode=0, stdout='{}')

    monkeypatch.setattr(onboarding_host.subprocess, 'run', run)
    HostBackend._run(['exec', 'dm-fixture', '--', 'python3', 'execute', 'context', '--home', '/home/agent'])
    HostBackend._run(['exec', 'dm-fixture', '--', 'python3', 'execute', 'memory', '--home', '/home/agent'])
    HostBackend._run(['list', '--format=json'])
    assert calls == [7200, 1800, 1800]


@pytest.mark.parametrize('timeout', [False, True])
def test_bounded_owner_transport_distinguishes_timeout_from_launch_failure(monkeypatch, timeout):
    from clusterctl import onboarding_host
    def fail(*args, **kwargs):
        if timeout:
            raise onboarding_host.subprocess.TimeoutExpired('private argv', 1, stderr='private credential')
        raise OSError('private path or credential')
    monkeypatch.setattr(onboarding_host.subprocess, 'run', fail)
    code = 'receiving_host_deadline_expired' if timeout else 'receiving_host_launch_failed'
    with pytest.raises(OnboardingError, match='^' + code + '$'):
        HostBackend._run(['exec', 'dm-fixture', '--', 'clusterctl.onboarding_owner_control'], timeout_seconds=1)
    with pytest.raises(OnboardingError, match='^onboarding_host_operation_failed$'):
        HostBackend._run(['list', '--format=json'], timeout_seconds=1)


class IncusFixture:
    def __init__(self):
        self.instances = []
        self.volumes = []
        self.calls = []
        self.fail_after = None

    def __call__(self, argv):
        if argv[0] == "list":
            return json.dumps(self.instances)
        if argv[:3] == ["storage", "volume", "list"]:
            return json.dumps(self.volumes)
        if argv[0] == "query":
            return json.dumps(next(v for v in self.volumes if argv[1].endswith("/" + v["name"])))
        self.calls.append(argv)
        if argv[0] == "init":
            self.instances.append(dict(name=argv[2], status="Stopped", config={
                "volatile.base_image": argv[1], "user.dm.onboarding-plan": argv[-1].split("=", 1)[1]},
                expanded_devices={"root": dict(type="disk", path="/", pool=argv[6], size="8GiB")}))
        elif argv[:3] == ["storage", "volume", "create"]:
            self.volumes.append(dict(name=argv[4], type="custom", config={
                "size": "22GiB", "user.dm.onboarding-plan": argv[6].split("=", 1)[1]}))
        elif argv[:3] == ["config", "device", "add"]:
            if not 1 <= len(argv[4]) <= 63:
                raise OnboardingError("incus_device_name_limit")
            row = next(row for row in self.instances if row["name"] == argv[3])
            row["expanded_devices"][argv[4]] = dict(type="disk", **dict(item.split("=", 1) for item in argv[6:]))
        elif argv[0] == "start":
            next(row for row in self.instances if row["name"] == argv[1])["status"] = "Running"
        else:
            raise AssertionError("unexpected command")
        if len(self.calls) == self.fail_after:
            raise RuntimeError("transport disconnected after effect")
        return ""


def configured(tmp_path):
    for name in ("jobs", "grants"):
        (tmp_path / name).mkdir(mode=0o700)
    config = HostConfig(tmp_path / "jobs", tmp_path / "grants", "3" * 64, "4" * 64,
                        "2" * 64, "daimon-cluster", "daimon-agent", 2)
    value = plan()
    being_seed._write(config.grants / "eko.json", dict(schema="cluster-onboarding-host-grant/v1",
                                                      plan=value, revoked=False))
    run = IncusFixture()
    return config, value, run, HostBackend(config, run=run)


@pytest.mark.parametrize('reason,expected', [
    ('conversation_native_engine_unconfirmed', 'conversation_native_engine_unconfirmed'),
    ('private-secret: /private/context', 'onboarding_host_operation_failed'),
    ({'private': 'secret'}, 'onboarding_host_operation_failed'),
])
def test_guest_conversation_failure_preserves_only_closed_public_code(monkeypatch, reason, expected):
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=1,
        stdout=json.dumps(dict(schema='cluster-conversation-observation/v1', state='refused', reason=reason)),
        stderr='private-secret must never become diagnostics'))
    with pytest.raises(OnboardingError) as error:
        HostBackend._run(['exec', 'dm-fixture', '--', 'python3',
            '/opt/qualified/clusterctl/onboarding_conversation.py', '--request-stdin'])
    assert str(error.value) == expected


@pytest.mark.parametrize('unresolved',[False,True])
@pytest.mark.parametrize('with_proxy',[False,True])
def test_conversation_stage_binds_own_plan_and_does_not_fabricate_login(tmp_path, monkeypatch, unresolved, with_proxy):
    from tests.test_onboarding_conversation import request
    from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA
    config, value, _, _ = configured(tmp_path)
    value['schema'] = CONVERSATION_PLAN_SCHEMA
    selected = request()
    selected.update(name=value['name'], plan_digest=digest(value))
    supplied = dict(selected)
    if unresolved:
        from clusterctl.onboarding_conversation import INTENT_SCHEMA
        supplied.pop('being_ref')
        supplied['schema'] = INTENT_SCHEMA
    path = tmp_path/'conversation.json'
    being_seed._write(path, supplied)
    backend = HostBackend(replace(config, conversation_by_name={value['name']: (path, digest(supplied))}))
    proxy_reads = []
    if with_proxy:
        from clusterctl.onboarding_conversation_proxy import desired
        listener = dict(listen_host='10.20.30.40', listen_port=18741)
        backend.config = replace(backend.config, conversation_proxy_by_name={value['name']:listener})
        def dispatch(_plan, argv):
            proxy_reads.append(argv)
            assert argv == ['query','/1.0/instances/'+backend.instance(value)]
            return json.dumps(dict(type='container',devices={'conversation-web':desired(listener,selected['port'])}))
        backend._dispatch = dispatch
    backend.authorize = lambda p, pin: True
    backend._ceremony = lambda p: SimpleNamespace(admission_coordinates=lambda p: {'being_ref': selected['being_ref']})
    backend._guest_paths = lambda p: (tmp_path, Path('/qualified/base'), {})
    backend._runtime_paths = lambda p, base: (Path('/qualified/current'), [], {})
    backend._mounted = lambda p, mounts: True
    backend.body_python = lambda p: Path('/usr/bin/python3')
    backend._telegram_command = lambda p, action: {'native_state': 'active'}
    calls = []
    def execute(p, argv, **options):
        calls.append((argv, options))
        return json.dumps(dict(schema='cluster-conversation-observation/v1', state='ready',
            native_control=True, web_health=True, anonymous_private_api_denied=True))
    backend.execute_body = execute
    observed = backend.observe(value, 'conversation', 'retained-operation')
    assert observed.state == 'complete'
    observed.validate()
    assert observed.facts == {'verified': True, 'conversation_ready': True}
    assert '--apply' not in calls[0][0]
    assert calls[0][1]['uid'] == 0
    assert json.loads(calls[0][1]['input_data']) == selected
    backend.execute(value, 'conversation', 'retained-operation')
    assert '--apply' in calls[-1][0]
    # A changed pairing request cannot be sent to the guest, even when its
    # declared owner/name is unchanged. No guest-side effect is attempted.
    supplied['human_ref'] = 'human:local:33333333-3333-4333-8333-333333333333'
    being_seed._write(path, supplied)
    with pytest.raises(OnboardingError, match='conversation_selection_changed'):
        backend.observe(value, 'conversation', 'retained-operation')
    assert len(calls) == 2
    assert len(proxy_reads) == (2 if with_proxy else 0)


def test_completed_companion_entry_uses_own_authorized_request_without_bootstrap_secrets(tmp_path):
    from tests.test_onboarding_conversation import request
    from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA
    config, value, _, _ = configured(tmp_path)
    value['schema'] = CONVERSATION_PLAN_SCHEMA
    selected = request()
    selected.update(name=value['name'], plan_digest=digest(value))
    path = tmp_path/'conversation.json'
    being_seed._write(path, selected)
    backend = HostBackend(replace(config, conversation_by_name={value['name']:(path,digest(selected))}))
    granted = [True]
    backend.authorize = lambda p, pin: granted[0]
    backend._ceremony = lambda p: SimpleNamespace(admission_coordinates=lambda p:{'being_ref':selected['being_ref']})
    entry = backend.companion_entry(value)
    assert entry['url'] == selected['origin']+'/interaction/?view=conversation&client=standalone'
    assert entry['being_ref'] == selected['being_ref'] and entry['human_ref'] == selected['human_ref']
    assert not {'runtime','execution','chat_id','human_id','topic_id','home_ref'} & set(entry)
    assert entry['current_health'] == 'not-refreshed'
    assert entry['human_device_acceptance'] == 'not-established-by-command'
    granted[0] = False
    with pytest.raises(OnboardingError,match='host_authorization_required'):
        backend.companion_entry(value)
    granted[0] = True
    selected['origin'] = 'https://foreign.example.org'
    being_seed._write(path,selected)
    with pytest.raises(OnboardingError,match='conversation_selection_changed'):
        backend.companion_entry(value)


def test_identity_stage_retains_native_transaction_without_social_start(tmp_path):
    from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA
    config, value, _, _ = configured(tmp_path)
    value['schema'] = CONVERSATION_PLAN_SCHEMA
    backend = HostBackend(replace(config, custody=tmp_path/'custody',
        custody_grants=tmp_path/'custody-grants', code=tmp_path/'code', views=tmp_path/'views',
        group_admission=tmp_path/'not-opened-group'))
    backend.authorize = lambda p, pin: True
    backend._consented = lambda p, stage: stage == 'matrix'
    backend._decision = lambda p: {'matrix_identity_mode': 'new'}
    effects = []
    ceremony = SimpleNamespace(authorize=lambda p: True, observe=lambda p: None,
        prepare=lambda p, identity_mode: effects.append(('prepare', identity_mode)),
        admission_coordinates=lambda p: effects.append(('verified', p['name'])))
    backend._ceremony = lambda p: ceremony
    backend._matrix_execute = lambda p, c: effects.append(('native-identity', c)) or True
    backend._matrix_command = lambda p, action: {'phase': 'v8'}
    before = backend.observe(value, 'identity', 'same-retained-operation')
    assert before.state == 'absent' and before.safe_to_execute
    assert effects == []
    backend.execute(value, 'identity', 'same-retained-operation')
    assert effects == [('prepare', 'new'), ('native-identity', ceremony), ('verified', value['name'])]
    # Identity observation cannot borrow a group completion or merely trust the
    # requested label: the actual target signature coordinates are required.
    ceremony.observe = lambda p: {'ready': True}
    backend._guest_paths = lambda p: (tmp_path, tmp_path/'guest', {})
    backend._runtime_paths = lambda p, base: (base, [], {})
    backend._matrix_mount = lambda p: {}
    backend._mounted = lambda p, mounts: True
    backend._sdk_successor = lambda p: False
    observed = backend.observe(value, 'identity', 'same-retained-operation')
    observed.validate()
    assert observed.facts == {'verified': True, 'identity_verified': True}


def test_v2_ssh_imports_qualified_helper_but_keeps_original_context_pin(tmp_path):
    from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA, Observation
    config, selected, _, backend = configured(tmp_path)
    selected['schema'] = CONVERSATION_PLAN_SCHEMA
    base, current = Path('/qualified/base'), Path('/qualified/current')
    backend._environment = lambda p: Observation('complete', {'verified': True})
    backend._guest_paths = lambda p: (tmp_path, base, {})
    backend._runtime_paths = lambda p, b: (current, [], {})
    backend._mounted = lambda p, mounts: True
    calls = []
    def dispatch(p, argv):
        calls.append(argv)
        return json.dumps({'installed':False, 'plan_digest':digest(p), 'port':2222})
    backend._dispatch = dispatch
    assert not backend._ssh_command(selected, 'observe', 'selected public fixture')['installed']
    argv = calls[0]
    assert argv[argv.index('--code')-2] == str(current)
    assert argv[argv.index('--code')+1] == str(base)


def test_companion_native_admission_does_not_wait_for_outbound_visibility(tmp_path, monkeypatch):
    from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA, Observation
    from clusterctl import onboarding_managed, onboarding_group_coordinator
    config, value, _, _ = configured(tmp_path)
    value['schema'] = CONVERSATION_PLAN_SCHEMA
    backend = HostBackend(replace(config, admission=tmp_path/'admission',
        group_admission=tmp_path/'membership', peer=tmp_path/'retained-legacy-peer'))
    backend.authorize = lambda p, pin: True
    backend._identity = lambda p, apply: Observation('complete', {'identity_verified': True})
    effects = []
    state = {'running': False, 'membership': False}
    class Native:
        settings = {'mode': 'native-admission-only'}
        def __init__(self, owner):
            assert owner.config.group_admission is None and owner.config.peer is None
            assert owner.config.admission == config.admission or owner.config.admission == tmp_path/'admission'
        def observe(self, selected):
            return Observation('complete') if state['running'] else Observation('absent', safe_to_execute=True)
        def execute(self, selected):
            state['running'] = True
            effects.append('native-start')
    class Group:
        def __init__(self, owner):
            assert owner is backend
        def observe_membership(self, selected):
            return (Observation('complete', {'tribe_membership_verified': True}) if state['membership']
                    else Observation('waiting', reason='group_admission_pending'))
    monkeypatch.setattr(onboarding_managed, 'ManagedRuntime', Native)
    monkeypatch.setattr(onboarding_group_coordinator, 'GroupCoordinator', Group)
    assert backend.observe(value, 'matrix', 'original').state == 'absent'
    backend.execute(value, 'matrix', 'original')
    assert effects == ['native-start']
    assert backend.observe(value, 'matrix', 'original').reason == 'group_admission_pending'
    state['membership'] = True
    observed = backend.observe(value, 'matrix', 'original')
    observed.validate()
    assert observed.facts == {'verified': True, 'identity_verified': True, 'native_running_verified': True,
                              'tribe_membership_verified': True}
    assert effects == ['native-start']


@pytest.mark.parametrize('action', ['native-install', 'native-observe', 'probe', 'prepare', 'install'])
def test_native_harness_commands_do_not_require_bot_connections(tmp_path, action):
    from clusterctl.onboarding import Observation
    _, value, _, backend = configured(tmp_path)
    backend._environment = lambda p: Observation('complete')
    mounts = {'qualified-code': {'source': '/public/code'}}
    backend._guest_paths = lambda p: (Path('/guest'), Path('/guest/code'), dict(mounts))
    backend._telegram_paths = lambda p, base: (base, [], {})
    observed = []
    backend._mounted = lambda p, selected: observed.append(selected) or True
    calls = []
    def dispatch(p, argv):
        calls.append(argv)
        return json.dumps({'plan_digest': digest(p)})
    backend._dispatch = dispatch
    # No views or private connection data exists for the native-only phase.
    if action in {'prepare', 'install'}:
        with pytest.raises(OnboardingError, match='receiving_code_configuration_required'):
            backend._telegram_command(value, action)
        assert calls == []
        return
    assert backend._telegram_command(value, action) == {'plan_digest': digest(value)}
    assert observed == [mounts]
    assert ('--user' in calls[0]) == (action == 'probe')


@pytest.mark.parametrize('action', ['native-install', 'native-observe', 'probe'])
@pytest.mark.parametrize('explicit_telegram', [False, True])
def test_native_commands_use_receiving_helper_and_preserve_explicit_telegram(tmp_path, action, explicit_telegram):
    config, value, _, _ = configured(tmp_path)
    config = replace(config, runtime_code=Path('/approved/runtime'), runtime_digest='a'*64,
        telegram_code=Path('/approved/telegram') if explicit_telegram else None,
        telegram_digest='b'*64 if explicit_telegram else None)
    backend = HostBackend(config)
    backend._environment = lambda p: SimpleNamespace(state='complete')
    base, current, telegram = Path('/guest/base'), Path('/guest/runtime'), Path('/guest/telegram')
    backend._guest_paths = lambda p:(tmp_path, base, {})
    backend._telegram_paths = lambda p,b:(telegram, ['--runtime-code',str(telegram)], {'telegram':{}}) if explicit_telegram else (b,[],{})
    backend._runtime_paths = lambda p,b:(current, ['--runtime-code',str(current)], {'runtime':{}})
    mounted, dispatched = [], []
    backend._mounted = lambda p,m:mounted.append(m) or True
    def dispatch(p, argv):
        dispatched.append(argv)
        return json.dumps(dict(plan_digest=digest(p)))
    backend._dispatch = dispatch
    backend._telegram_command(value, action)
    command = dispatched[0]
    selected = telegram if explicit_telegram else current
    assert command[command.index('-c')+2] == str(selected)
    assert command[command.index('--runtime-code')+1] == str(selected)
    assert command[command.index('--code')+1] == str(base)
    assert mounted == [{'telegram' if explicit_telegram else 'runtime':{}}]


def test_receiving_base_keeps_original_release_without_requiring_participant_archive(tmp_path):
    from tests.test_onboarding_code_successor import fixture as code_fixture
    (tmp_path/'code-fixture').mkdir()
    (tmp_path/'host-fixture').mkdir()
    base,checksum,_,_=code_fixture(tmp_path/'code-fixture')
    config,value,run,_=configured(tmp_path/'host-fixture')
    value={**value,'release_digest':checksum}
    config=replace(config,code=base,release_digest=checksum,
        inputs=tmp_path/'missing-inputs',views=tmp_path/'missing-views')
    backend=HostBackend(config,run=run)
    original=copy.deepcopy(value)
    assert backend._receiving_base(value)==Path('/opt/daimon-onboarding')/checksum
    assert value==original and not run.calls
    # Initial onboarding still requires and verifies the participant input.
    with pytest.raises(FileNotFoundError):
        backend._guest_paths(value)
    assert not run.calls
    with pytest.raises(OnboardingError,match='configuration_required'):
        backend._receiving_base({**value,'release_digest':'0'*64})
    (base/'inheritance.md').write_text('Unqualified replacement source context.\n')
    with pytest.raises(OnboardingError,match='release_digest_mismatch'):
        backend._receiving_base(value)
    assert value==original and not run.calls


@pytest.mark.parametrize('optional', [{}, {'group': {}}, {'receiving_controller': {}},
                                     {'group': {}, 'receiving_controller': {}}])
def test_matrix_observation_wrapper_retains_supported_selection_metadata(tmp_path, optional):
    """Wrapper seam; Target tests authenticate these receiving observations."""
    _,value,_,backend=configured(tmp_path)
    observed=dict(phase='v8',request={},receipt={},**optional)
    backend._target_call=lambda *_args,**_kwargs:observed
    assert backend._matrix_command(value,'observe') is observed


@pytest.mark.parametrize('change', ['unknown-field','missing-receipt','invalid-phase'])
def test_matrix_observation_wrapper_still_rejects_unrecognized_contract(tmp_path, change):
    _,value,_,backend=configured(tmp_path)
    observed=dict(phase='v8',request={},receipt={})
    if change=='unknown-field':
        observed['unexpected']={}
    elif change=='missing-receipt':
        del observed['receipt']
    else:
        observed['phase']='controller-ready'
    backend._target_call=lambda *_args,**_kwargs:observed
    with pytest.raises(OnboardingError,match='invalid_onboarding_observation'):
        backend._matrix_command(value,'observe')


def test_exact_receiving_mount_can_keep_its_existing_operational_alias(tmp_path):
    _, value, run, backend = configured(tmp_path)
    desired = {"type": "disk", "source": "/qualified/source", "path": "/opt/qualified-code",
               "readonly": "true", "shift": "true"}
    run.instances.append({"name": "dm-eko", "expanded_devices": {"existing-alias": desired.copy()}})
    expected = {"generated-name": desired}
    assert backend._mounted(value, expected)
    for field in desired:
        run.instances[0]["expanded_devices"]["existing-alias"][field] = "different"
        assert not backend._mounted(value, expected)
        run.instances[0]["expanded_devices"]["existing-alias"][field] = desired[field]
    # An occupied canonical name with different contents is still a conflict.
    run.instances[0]["expanded_devices"]["generated-name"] = {**desired, "source": "/foreign"}
    with pytest.raises(OnboardingError, match="foreign_receiving_mount_preserved"):
        backend._mounted(value, expected)
    assert not run.calls


@pytest.mark.parametrize("failed_command", [1, 2, 3, 4])
def test_each_partial_effect_reconciles_without_recreating(tmp_path, failed_command):
    config, value, run, backend = configured(tmp_path)
    store = JobStore(config.jobs)
    store.submit(value, backend)
    run.fail_after = failed_command
    assert store.tick("eko", backend)["active"] is False
    run.fail_after = None
    assert store.tick("eko", backend)["completed_steps"] == ["environment"]
    assert len(run.calls) == 4
    assert backend.observe(value, "environment", "unused").facts == {
        "verified": True, "root_gib": 8, "home_gib": 22}


@pytest.mark.parametrize("foreign", ["body", "volume", "device"])
def test_foreign_state_is_not_mutated(tmp_path, foreign):
    config, value, run, backend = configured(tmp_path)
    if foreign == "body":
        run.instances.append(dict(name="dm-eko", config={}, expanded_devices={}))
    elif foreign == "volume":
        run.volumes.append(dict(name="dm-eko-home", type="custom", config={"size": "22GiB"}))
    else:
        backend.execute(value, "environment", "unused")
        run.instances[0]["expanded_devices"]["home"]["source"] = "other-being-home"
        run.calls.clear()
    before = copy.deepcopy((run.instances, run.volumes))
    assert backend.observe(value, "environment", "unused").state == "conflict"
    with pytest.raises(OnboardingError):
        backend.execute(value, "environment", "unused")
    assert (run.instances, run.volumes) == before and run.calls == []


def test_intake_label_and_revoked_or_different_grant_cannot_authorize(tmp_path):
    config, value, run, backend = configured(tmp_path)
    assert backend.authorize(value, digest(value))
    assert not backend.authorize(plan(owner="ani"), digest(plan(owner="ani")))
    assert not backend.authorize(value, "5" * 64)
    grant = config.grants / "eko.json"
    being_seed._write(grant, dict(schema="cluster-onboarding-host-grant/v1", plan=value, revoked=True))
    assert not backend.authorize(value, digest(value))
    with pytest.raises(OnboardingError, match="host_authorization_required"):
        backend.execute(value, "environment", "unused")
    assert not run.calls


def test_revocation_during_creation_stops_before_the_next_resource_effect(tmp_path):
    config, value, run, backend = configured(tmp_path)
    original = backend.run
    def revoke_after_init(argv):
        result = original(argv)
        if argv[0] == "init":
            being_seed._write(config.grants / "eko.json", dict(schema="cluster-onboarding-host-grant/v1",
                                                              plan=value, revoked=True))
        return result
    backend.run = revoke_after_init
    with pytest.raises(OnboardingError, match="host_authorization_required"):
        backend.execute(value, "environment", "unused")
    assert len(run.calls) == 1
    assert len(run.instances) == 1 and not run.volumes


def test_verified_v8_lifecycle_retry_never_reenters_credential_writer(tmp_path, monkeypatch):
    from dataclasses import replace
    from types import SimpleNamespace

    config, value, run, _ = configured(tmp_path)
    (tmp_path / 'views').mkdir(mode=0o700)
    config = replace(config, views=tmp_path / 'views')
    backend = HostBackend(config, run=run)
    backend.execute(value, 'environment', 'unused')
    run.instances[0]['expanded_devices']['onboarding-matrix-public'] = backend._matrix_mount(value)
    run.calls.clear()
    root = tmp_path / 'custody'
    (root / digest(value)).mkdir(mode=0o700, parents=True)
    being_seed._write(root / digest(value) / 'genesis.json', {})
    published, actions = [], []
    monkeypatch.setattr('clusterctl.onboarding_mounts.prepare_matrix_public',
                        lambda _views, _plan, documents: published.append(documents))
    def current(_plan, action):
        actions.append(action)
        assert action == 'observe'
        return dict(phase='v8')
    backend._matrix_command = current
    backend._matrix_execute(value, SimpleNamespace(root=root))
    assert actions == ['observe'] and published == [{'genesis.json': {}}]
    assert run.calls == []


def test_access_installs_only_dedicated_ssh_and_does_not_claim_provider(tmp_path, monkeypatch):
    from dataclasses import replace
    config, value, run, _ = configured(tmp_path)
    backend = HostBackend(replace(config, code=tmp_path, consent_state=tmp_path), run=run)
    monkeypatch.setattr(backend, '_ssh_key', lambda _plan: 'public fixture key')
    calls = []
    def ssh(_plan, action, key):
        calls.append(action)
        return dict(installed='install' in calls)
    monkeypatch.setattr(backend, '_ssh_command', ssh)
    assert backend.observe(value, 'access', 'unused').state == 'absent'
    backend.execute(value, 'access', 'unused')
    result = backend.observe(value, 'access', 'unused')
    assert result.state == 'waiting' and result.facts == {}
    assert calls == ['observe', 'install', 'observe']


def test_private_connections_are_owner_scoped_and_never_return_bot_token(tmp_path, monkeypatch):
    import os
    from dataclasses import replace
    config, value, run, _ = configured(tmp_path)
    backend = HostBackend(replace(config, consent_state=tmp_path, consent_uid=os.geteuid()), run=run)
    monkeypatch.setattr(backend, '_decision', lambda _plan: {'approved': True})
    directory = tmp_path / 'being-seeds/eko'
    directory.mkdir(mode=0o700, parents=True)
    record = dict(schema=being_seed.SCHEMA, name='eko', created_by=value['owner'])
    being_seed._write(directory / 'record.json', record)
    key = 'ssh-ed25519 ' + 'A' * 43
    being_seed._write(directory / 'connections.json', dict(ssh_public_key=key, telegram_bot_token='fixture secret'))
    assert backend._ssh_key(value) == key
    (directory / 'connections.json').chmod(0o644)
    with pytest.raises(OnboardingError, match='private_onboarding_connections_required'):
        backend._ssh_key(value)
    (directory / 'connections.json').chmod(0o600)
    being_seed._write(directory / 'record.json', {**record, 'created_by': 'other'})
    with pytest.raises(OnboardingError, match='account_authorization_required'):
        backend._ssh_key(value)


def candidate_call_fixture(tmp_path, monkeypatch):
    """Real sealed public code; fake Incus transport/authorization only."""
    import hashlib
    import os
    from dataclasses import replace
    from pathlib import Path
    from clusterctl import onboarding_code_successor, onboarding_sdk
    from tests.test_onboarding_code_successor import sdk_generations
    base, original, source, _, sdk, _ = sdk_generations(tmp_path)
    output = tmp_path / 'candidate'
    wheel = next((sdk / 'wheels').glob('*.whl'))
    result = onboarding_code_successor.build(base, original, source, ('onboarding_target.py',), output,
        sdk=sdk, matrix_commit=onboarding_sdk.MATRIX_COMMIT,
        matrix_wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest())
    config, value, run, _ = configured(tmp_path)
    config = replace(config, code=base, release_digest=original,
        custody=tmp_path / 'custody', custody_grants=tmp_path / 'custody-grants')
    value = {**value, 'release_digest': original}
    being_seed._write(config.grants / 'eko.json', dict(schema='cluster-onboarding-host-grant/v1',
        plan=value, revoked=False))
    calls = []
    def execute(argv, **kwargs):
        if argv[0] == 'exec':
            calls.append((argv, kwargs))
            return '{"observed": true}'
        return run(argv)
    backend = HostBackend(config, run=execute)
    monkeypatch.setattr(backend, '_ceremony', lambda _plan: SimpleNamespace(authorize=lambda _plan: True))
    guest_base = Path('/opt/daimon-onboarding') / original
    monkeypatch.setattr(backend, '_guest_paths', lambda _plan: (tmp_path, guest_base, {}))
    candidate = (output, result['runtime_digest'])
    guest = Path('/opt/daimon-onboarding-runtime') / candidate[1]
    run.instances.append(dict(name='dm-eko', expanded_devices={'retained-candidate': dict(
        type='disk', source=str(output), path=str(guest), readonly='true', shift='true')}))
    assert output.stat().st_uid == os.geteuid()
    return backend, value, run, candidate, calls


def test_remote_candidate_uses_verified_physical_code_not_controller_mounts(tmp_path, monkeypatch):
    backend, value, _run, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    original = backend.run
    expected = Path('/opt/daimon-onboarding-runtime') / candidate[1]
    available, checks, preparations = [False], [], []
    class Body:
        def code_available(self, path, pin, **options):
            assert path == expected and pin == candidate[1]
            checks.append(options)
            return available[0]
        def prepare_code(self, path, pin, **options):
            assert (path, pin) == candidate
            preparations.append(options)
            available[0] = True
            return expected
    body = Body()
    class Carrier:
        def body_for(self, plan):
            assert plan == value
            return body
        def __call__(self, *args, **options):
            return original(*args, **options)
    backend.run = Carrier()
    monkeypatch.setattr(backend, '_mounted', lambda *a, **k: pytest.fail('controller-local mounts used for remote code'))
    assert backend.native_body(value) is None  # Keep the existing guest service profile.
    assert backend._runtime_paths(value, Path('/unused-base'), candidate=candidate)[2] == {}
    with pytest.raises(OnboardingError, match='candidate_mount_required'):
        backend._target_call(value, 'admitted-running', candidate=candidate, observation_timeout_seconds=5)
    assert not calls
    assert backend.runtime_available(value, candidate, prepare=True, deadline_ns=123)
    assert preparations == [{'deadline_ns': 123}]
    assert backend._target_call(value, 'admitted-running', candidate=candidate,
        observation_timeout_seconds=5) == {'observed': True}
    assert len(calls) == 1 and len(checks) == 2
    assert all(row['deadline_ns'] is not None for row in checks)
    assert calls[0][0][:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']


@pytest.mark.parametrize('current_native', [False, True])
def test_host_probes_exact_mounted_candidate_without_selecting_it(tmp_path, monkeypatch, current_native):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    config = backend.config
    original = {path: path.read_bytes() for path in candidate[0].rglob('*') if path.is_file()}
    monkeypatch.setattr(backend, '_runtime_selection', lambda _: pytest.fail('active selection used for candidate'))
    result = backend._target_call(value, 'admitted-running', candidate=candidate,
        observation_timeout_seconds=5, require_loaded=True, current_native=current_native)
    assert result == {'observed': True} and backend.config is config
    assert len(calls) == 1
    argv, options = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']
    sdk = json.loads((candidate[0] / 'sdk/sdk.json').read_bytes())
    venv = Path('/home/agent/.local/share/daimon-matrix/sdk') / digest(sdk) / 'venv'
    entry = argv.index('--') + 1
    assert argv[entry:entry + 4] == [str(venv / 'bin/python'), '-B', '-I', '-S']
    assert str(venv.parent / 'runtime-imports') in argv
    assert argv[argv.index('--runtime-digest') + 1] == candidate[1]
    assert argv[argv.index('--runtime-code') + 1].endswith(candidate[1])
    assert '--require-loaded' in argv
    assert ('--current-native' in argv) is current_native
    assert 0 < float(argv[argv.index('--observation-timeout-seconds') + 1]) <= 5
    assert 0 < options['timeout_seconds'] <= 5
    assert original == {path: path.read_bytes() for path in original}
    assert not list(tmp_path.rglob('custody.json'))


@pytest.mark.parametrize('action', ['sdk-prepare', 'sdk-observe'])
def test_host_sdk_preparation_keeps_its_system_interpreter(tmp_path, monkeypatch, action):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    backend._target_call(value, action, candidate=candidate)
    argv = calls[0][0]
    assert argv[argv.index('--') + 1] == '/usr/bin/python3'
    assert not any('/venv/' in argument for argument in argv)


def test_host_sdk_preparation_uses_finite_maintenance_envelope(tmp_path, monkeypatch):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    backend._target_call(value, 'sdk-prepare', candidate=candidate,
                         observation_timeout_seconds=180)
    argv, options = calls[0]
    assert 60 < float(argv[argv.index('--observation-timeout-seconds') + 1]) <= 180
    assert 60 < options['timeout_seconds'] <= 180
    with pytest.raises(OnboardingError, match='receiving_host_deadline_required'):
        backend._target_call(value, 'sdk-observe', candidate=candidate,
                             observation_timeout_seconds=180)
    with pytest.raises(OnboardingError, match='receiving_host_deadline_required'):
        backend._target_call(value, 'sdk-prepare', candidate=candidate,
                             observation_timeout_seconds=301)


@pytest.mark.parametrize('change', ['missing-mount', 'writable-mount', 'other-source', 'changed-code',
                                  'wrong-digest', 'authority-action', 'public-profile'])
def test_host_candidate_refusal_precedes_owner_command(tmp_path, monkeypatch, change):
    backend, value, run, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    action, options = 'observe', {}
    mount = run.instances[0]['expanded_devices']['retained-candidate']
    if change == 'missing-mount':
        run.instances[0]['expanded_devices'].clear()
    elif change == 'writable-mount':
        mount['readonly'] = 'false'
    elif change == 'other-source':
        mount['source'] = '/different-source'
    elif change == 'changed-code':
        (candidate[0] / 'clusterctl/onboarding_target.py').write_bytes(b'changed')
    elif change == 'wrong-digest':
        candidate = (candidate[0], 'f' * 64)
    elif change == 'authority-action':
        action = 'activate'
    else:
        options['profile'] = {'unexpected': True}
    with pytest.raises(OnboardingError):
        backend._target_call(value, action, candidate=candidate, **options)
    assert not calls and not run.calls


@pytest.mark.parametrize('timeout', [0, -1, float('nan'), float('inf'), 61])
def test_host_observation_budget_rejects_invalid_values_before_transport(tmp_path, timeout):
    _, value, run, backend = configured(tmp_path)
    with pytest.raises(OnboardingError, match='deadline_required'):
        backend._target_call(value, 'admitted-running', observation_timeout_seconds=timeout)
    assert not run.calls


def test_host_rejects_late_observation_without_retry(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    clock = [1_000_000_000]
    monkeypatch.setattr(onboarding_host.time, 'monotonic_ns', lambda: clock[0])
    execute = backend.run
    def late(argv, **kwargs):
        result = execute(argv, **kwargs)
        if argv[0] == 'exec':
            clock[0] += 6_000_000_000
        return result
    backend.run = late
    with pytest.raises(OnboardingError, match='deadline_expired'):
        backend._target_call(value, 'admitted-running', candidate=candidate, observation_timeout_seconds=5)
    assert len(calls) == 1


def test_host_deadline_exhausted_by_authorization_dispatches_nothing(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    _, value, run, backend = configured(tmp_path)
    clock = [1_000_000_000]
    monkeypatch.setattr(onboarding_host.time, 'monotonic_ns', lambda: clock[0])
    authorize = backend.authorize
    def late(*args):
        allowed = authorize(*args)
        clock[0] += 6_000_000_000
        return allowed
    monkeypatch.setattr(backend, 'authorize', late)
    with pytest.raises(OnboardingError, match='deadline_expired'):
        backend._dispatch(value, ['exec', 'dm-eko'], timeout_seconds=5, deadline_ns=6_000_000_000)
    assert not run.calls


def test_incus_observation_timeout_is_not_a_guest_exit_receipt(monkeypatch):
    import subprocess
    from clusterctl import onboarding_host
    def timeout(argv, **kwargs):
        assert kwargs['timeout'] == 3
        raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
    monkeypatch.setattr(onboarding_host.subprocess, 'run', timeout)
    with pytest.raises(OnboardingError, match='host_operation_failed'):
        HostBackend._run(['exec', 'dm-fixture'], timeout_seconds=3)


def test_candidate_mount_and_owner_observation_share_one_budget(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    clock = [1_000_000_000]
    monkeypatch.setattr(onboarding_host.time, 'monotonic_ns', lambda: clock[0])
    execute, inspections = backend.run, []
    def mounted(argv, **kwargs):
        result = execute(argv, **kwargs)
        if argv[0] == 'list':
            inspections.append((argv, kwargs))
            clock[0] += 3_000_000_000
        elif argv[0] == 'storage':
            pytest.fail('volume inventory is unrelated to candidate mount inspection')
        return result
    backend.run = mounted
    backend._target_call(value, 'admitted-running', candidate=candidate, observation_timeout_seconds=5)
    assert len(inspections) == len(calls) == 1
    assert inspections[0][1]['timeout_seconds'] == 5
    assert calls[0][1]['timeout_seconds'] == 2
    argv = calls[0][0]
    assert float(argv[argv.index('--observation-timeout-seconds') + 1]) == 2


def test_slow_candidate_mount_inspection_never_starts_owner_command(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    clock = [1_000_000_000]
    monkeypatch.setattr(onboarding_host.time, 'monotonic_ns', lambda: clock[0])
    execute, inspections = backend.run, []
    def late(argv, **kwargs):
        assert argv[0] == 'list'
        inspections.append(kwargs['timeout_seconds'])
        result = execute(argv, **kwargs)
        clock[0] += 6_000_000_000
        return result
    backend.run = late
    with pytest.raises(OnboardingError, match='deadline_expired'):
        backend._target_call(value, 'admitted-running', candidate=candidate, observation_timeout_seconds=5)
    assert inspections == [5] and not calls


@pytest.mark.parametrize('phase', ['freeze', 'stage', 'publish', 'initial-freeze', 'initial-service-freeze'])
def test_host_forwards_owner_bootstrap_only_as_guest_owner(tmp_path, monkeypatch, phase):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    options = dict(candidate=candidate, bootstrap_timeout_seconds=5)
    initial = phase == 'initial-freeze'
    initial_service = phase == 'initial-service-freeze'
    if initial:
        phase = 'freeze'
        options['bootstrap_initial'] = True
    if initial_service:
        phase = 'freeze'
        options['bootstrap_initial_service'] = True
    if phase != 'freeze':
        options['bootstrap_request'] = {'operation_id': 'synthetic', 'plan_digest': digest(value)}
    if phase == 'publish':
        options['bootstrap_ready_sha256'] = 'a' * 64
    backend._target_call(value, 'receiving-bootstrap-' + phase, **options)
    argv, bounds = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']
    assert argv[argv.index('--') + 1].endswith('/venv/bin/python')
    assert 0 < bounds['timeout_seconds'] <= 5
    assert '--bootstrap-timeout-seconds' in argv and '--observation-timeout-seconds' not in argv
    assert '--observation-deadline-ns' in argv
    assert ('--bootstrap-initial' in argv) is initial
    assert ('--bootstrap-initial-service' in argv) is initial_service
    if phase != 'freeze':
        assert json.loads(argv[argv.index('--bootstrap-request-json') + 1]) == options['bootstrap_request']
    if phase == 'publish':
        assert argv[argv.index('--bootstrap-ready-sha256') + 1] == 'a' * 64


@pytest.mark.parametrize('action', ['bootstrap-inspect', 'bootstrap-validate', 'bootstrap-quiesce',
                                  'bootstrap-select', 'bootstrap-start', 'bootstrap-steady'])
@pytest.mark.parametrize('bounded',[False,True])
def test_host_root_service_route_never_executes_private_sdk_or_installer(tmp_path, monkeypatch, action,bounded):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    options = dict(candidate=candidate, timeout_seconds=5)
    if action == 'bootstrap-inspect':
        options['owner_observation'] = {'process': {'pid': 123}, 'admission_parent': {'pid': 122}}
    else:
        options['request'] = {'plan_digest': digest(value)}
    if bounded:
        import time
        options['owner_deadline_ns']=time.monotonic_ns()+4_000_000_000
        if action in {'bootstrap-select','bootstrap-start'}:
            options['effect_not_after_ms']=time.time_ns()//1_000_000+2000
    backend._guest_service_call(value, action, **options)
    argv, bounds = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '0', '--group', '0']
    assert '--' in argv and argv[argv.index('--') + 1] == '/usr/bin/python3'
    assert argv[argv.index('--action') + 1] == action
    assert 'clusterctl.onboarding_service' in ''.join(argv)
    assert not any('site-packages' in item or '/venv/' in item for item in argv)
    assert '--receive-only' not in argv and '--visibility-installation' not in argv
    assert 0 < bounds['timeout_seconds'] <= 5
    if bounded:
        assert int(argv[argv.index('--observation-deadline-ns')+1])==options['owner_deadline_ns']
        if action in {'bootstrap-select','bootstrap-start'}:
            assert int(argv[argv.index('--effect-not-after-ms')+1])==options['effect_not_after_ms']
            assert json.loads(argv[argv.index('--bootstrap-request-json')+1])==options['request']


@pytest.mark.parametrize('change', [None, 'unmounted', 'changed-code', 'missing-implementation'])
@pytest.mark.parametrize('action', ['bootstrap-recover-start', 'bootstrap-inspect'])
def test_managed_start_recovery_uses_qualified_root_helper_without_changing_target(tmp_path, monkeypatch, change, action):
    from clusterctl import onboarding_code_successor
    backend, value, run, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    implementation_path = tmp_path / 'root-implementation'
    shutil.copytree(candidate[0], implementation_path)
    (implementation_path / 'clusterctl/onboarding_target.py').write_text('# qualified maintenance successor\n')
    # Re-seal the fixture as a distinct compatible public-code generation.
    from clusterctl import onboarding_release
    profile = json.loads((implementation_path / 'release.json').read_bytes())['profile']
    (implementation_path / 'release.json').unlink()
    implementation = (implementation_path, onboarding_release.seal(implementation_path, profile))
    onboarding_code_successor.selection(implementation_path, implementation[1],
        backend.config.code, backend.config.release_digest, uid=os.geteuid())
    guest_implementation = '/opt/daimon-onboarding-runtime/' + implementation[1]
    if change != 'unmounted':
        run.instances[0]['expanded_devices']['maintenance-helper'] = dict(type='disk',
            source=str(implementation_path), path=guest_implementation, readonly='true', shift='true')
    if change == 'changed-code':
        (implementation_path / 'clusterctl/onboarding_target.py').write_text('# unqualified overwrite\n')
    options = dict(candidate=candidate, timeout_seconds=5, request={'recovery': 'synthetic'})
    if action == 'bootstrap-inspect':
        options.update(request=None, owner_observation={'process':'selected'})
    if change != 'missing-implementation':
        options['implementation'] = implementation
    if change and not (change == 'missing-implementation' and action == 'bootstrap-inspect'):
        with pytest.raises(OnboardingError):
            backend._guest_service_call(value, action, **options)
        assert not calls
        return
    assert backend._guest_service_call(value, action, **options) == {'observed': True}
    argv = calls[0][0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '0', '--group', '0']
    assert argv[argv.index('--') + 1] == '/usr/bin/python3'
    assert argv[argv.index('--runtime-code') + 1] == '/opt/daimon-onboarding-runtime/' + candidate[1]
    assert argv[argv.index('--runtime-digest') + 1] == candidate[1]
    if change == 'missing-implementation':
        assert '--implementation-code' not in argv
        return
    assert argv[argv.index('--implementation-code') + 1] == guest_implementation
    assert argv[argv.index('--implementation-digest') + 1] == implementation[1]
    assert guest_implementation in argv[:argv.index('--action')]
    assert not any('/venv/' in part for part in argv)


@pytest.mark.parametrize('phase', ['freeze', 'stage', 'publish'])
def test_host_bootstrap_rejects_unqualified_or_incomplete_parameters_before_dispatch(tmp_path, phase):
    _, value, run, backend = configured(tmp_path)
    with pytest.raises(OnboardingError, match='invalid_receiving_bootstrap_request'):
        backend._target_call(value, 'receiving-bootstrap-' + phase, bootstrap_timeout_seconds=5)
    assert not run.calls


@pytest.mark.parametrize('action', ['observe', 'receiving-bootstrap-stage'])
@pytest.mark.parametrize('flag', ['bootstrap_initial', 'bootstrap_initial_service'])
def test_initial_freeze_flag_cannot_change_other_owner_actions(action, flag):
    backend = object.__new__(HostBackend)
    with pytest.raises(OnboardingError, match='invalid_receiving_bootstrap_request'):
        backend._target_call({}, action, **{flag: True})


def test_initial_freeze_variants_cannot_be_combined():
    backend = object.__new__(HostBackend)
    with pytest.raises(OnboardingError, match='invalid_receiving_bootstrap_request'):
        backend._target_call({}, 'receiving-bootstrap-freeze', bootstrap_initial=True,
            bootstrap_initial_service=True)


def test_host_forwards_control_paths_without_fabricating_a_native_request(tmp_path, monkeypatch):
    from pathlib import Path
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    private = Path('/home/agent/body/runtime/receiving-control/test.json')
    command = Path('/home/agent/approved-control.json')
    backend._target_call(value, 'receiving-control-prepare', candidate=candidate,
        control_file=private, control_command=command)
    argv = calls[0][0]
    assert argv[argv.index('--control-file') + 1] == str(private)
    assert argv[argv.index('--control-command') + 1] == str(command)


def test_guest_control_uses_bounded_stdin_and_owner_retained_request_path(tmp_path, monkeypatch):
    from pathlib import Path
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    command = {'phase': 'revoke', 'readers': [], 'operation_id': 'synthetic'}
    backend._target_call(value, 'receiving-control-prepare', candidate=candidate,
        control_file=Path('/home/agent/body/runtime/receiving-control/test.json'),
        control_value=command, observation_timeout_seconds=5)
    argv, options = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']
    assert argv[argv.index('--') + 1].endswith('/venv/bin/python')
    assert argv[argv.index('--control-command') + 1] == '-'
    assert not any('synthetic' in part for part in argv)
    assert json.loads(options['input_data']) == command
    assert 0 < options['timeout_seconds'] <= 5


def test_receiving_identity_uses_prepared_candidate_and_one_finite_owner_budget(tmp_path, monkeypatch):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    backend._target_call(value, 'receiving-identity', candidate=candidate,
        identity_expires_at_ms=12345, observation_timeout_seconds=5)
    argv, options = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']
    assert argv[argv.index('--') + 1].endswith('/venv/bin/python')
    assert argv[argv.index('--identity-expires-at-ms') + 1] == '12345'
    assert 0 < options['timeout_seconds'] <= 5


@pytest.mark.parametrize('publication', [False, True])
@pytest.mark.parametrize('guarded', [False, True])
def test_group_request_uses_prepared_owner_stdin_without_requiring_running_group(tmp_path, monkeypatch, publication, guarded):
    import uuid
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    packet = dict(command=dict(operation_id=str(uuid.uuid4()), step='accept',
        method='tribe.membership.accept', params={'payload': {}}), offline=True, authority_closure={})
    action = 'group-publication' if publication else 'group-relationship'
    if publication:
        packet['command'] = dict(operation_id=str(uuid.uuid4()), step='select', action='selection',
                                 params=dict(expected_selection_sha256=None))
    if guarded:
        packet['expected_context_sha256'] = 'a'*64
    backend._target_call(value, action, candidate=candidate,
        group_request=packet, observation_timeout_seconds=5)
    argv, options = calls[0]
    assert argv[:6] == ['exec', 'dm-eko', '--user', '1000', '--group', '1000']
    assert argv[argv.index('--') + 1].endswith('/venv/bin/python')
    assert argv[argv.index('--group-request') + 1] == '-'
    assert json.loads(options['input_data']) == packet
    assert packet['command']['operation_id'] not in argv
    assert 0 < options['timeout_seconds'] <= 5
    with pytest.raises(OnboardingError, match='writer_required'):
        backend._target_call(value, action, candidate=candidate, group_request=packet)
    with pytest.raises(OnboardingError, match='writer_required'):
        backend._target_call(value, 'group-relationship' if publication else 'group-publication',
            candidate=candidate, group_request=packet, observation_timeout_seconds=5)
    assert len(calls) == 1


@pytest.mark.parametrize('lost_scope', [False, True])
def test_remaining_publication_uses_protected_input_separately_from_original_stdin(tmp_path, monkeypatch, lost_scope):
    import os
    import time
    import uuid
    from clusterctl import onboarding_mounts
    backend, plan, run, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    views = tmp_path/'views'
    views.mkdir(mode=0o700)
    backend.config = replace(backend.config, views=views)
    monkeypatch.setattr(onboarding_mounts, 'GUEST_UID', os.geteuid())
    monkeypatch.setattr(onboarding_mounts, 'GUEST_GID', os.getegid())
    mount = backend._matrix_mount(plan)
    run.instances[0]['expanded_devices']['onboarding-matrix-public'] = mount
    packet = dict(command=dict(operation_id=str(uuid.uuid4()), step='select', action='selection',
        params={'expected_selection_sha256': None}), offline=True, authority_closure={},
        expected_context_sha256='a'*64, effect_not_after_ms=1)
    context = dict(schema='cluster-admission-execution-context/v1', effect='publication',
        owner_name=plan['name'], owner_context_sha256='a'*64, command_sha256=digest(packet['command']),
        helper_code_digest=candidate[1], helper_code_uid=0)
    reads = []
    def reader():
        reads.append(True)
        if lost_scope and len(reads) == 2:
            raise OnboardingError('onboarding_group_remaining_execution_scope_required')
        return context
    deadline = time.monotonic_ns()+4_000_000_000
    with pytest.raises(OnboardingError,match='remaining_owner_input_required'):
        backend._target_call(plan, 'group-publication', candidate=candidate, group_request=packet,
            observation_timeout_seconds=5, remaining_execution=reader)
    assert not reads and not calls
    if lost_scope:
        with pytest.raises(OnboardingError, match='execution_scope_required'):
            backend._target_call(plan, 'group-publication', candidate=candidate, group_request=packet,
                observation_timeout_seconds=5, remaining_execution=reader, owner_deadline_ns=deadline)
        assert calls == []
    else:
        backend._target_call(plan, 'group-publication', candidate=candidate, group_request=packet,
            observation_timeout_seconds=5, remaining_execution=reader, owner_deadline_ns=deadline)
        argv, options = calls[0]
        assert json.loads(options['input_data']) == packet
        pin = digest(context)
        assert argv[argv.index('--remaining-execution')+1] == '/home/agent/.onboarding-matrix/execution-'+pin+'.json'
        assert argv[argv.index('--remaining-execution-sha256')+1] == pin
        assert int(argv[argv.index('--observation-deadline-ns')+1]) == deadline
        assert being_seed._read(Path(mount['source'])/('execution-'+pin+'.json')) == context


def test_finite_group_owner_reuses_qualified_command_and_rechecks_host_grant(tmp_path, monkeypatch):
    import uuid
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    packet = dict(command=dict(operation_id=str(uuid.uuid4()), step='observe',
        method='relationship.snapshot', params={'tribe_ref': 'tribe', 'at_ms': None}),
        offline=True, authority_closure={})
    import time
    deadline = time.monotonic_ns()+4_000_000_000
    owner = backend._target_relationship_session(value, packet, candidate=candidate,
        timeout_seconds=5, deadline_ns=deadline)
    assert calls == []  # Preparing a bounded conversation starts no process.
    assert owner.argv[:7] == ['incus', 'exec', 'dm-eko', '--user', '1000', '--group', '1000']
    assert owner.argv[owner.argv.index('--observation-deadline-ns')+1] == str(owner.deadline_ns)
    assert owner.deadline_ns == deadline
    assert 'group-session' in owner.argv and '--group-request' in owner.argv
    owner.validate()
    monkeypatch.setattr(backend, 'authorize', lambda *_: False)
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        owner.validate()


def test_incus_stdin_is_bounded_and_never_routed_through_a_shell(monkeypatch):
    from clusterctl import onboarding_host
    calls = []
    def execute(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout='{}')
    monkeypatch.setattr(onboarding_host.subprocess, 'run', execute)
    HostBackend._run(['exec', 'fixture'], timeout_seconds=3, input_data='{"phase":"revoke"}')
    assert calls[0][0] == ['incus', 'exec', 'fixture']
    assert calls[0][1]['input'] == '{"phase":"revoke"}'
    assert calls[0][1]['timeout'] == 3 and 'shell' not in calls[0][1]
    with pytest.raises(OnboardingError, match='invalid_receiving_control_request'):
        HostBackend._run(['exec', 'fixture'], input_data='x' * (being_seed.MAX_SELECTION + 1))
    assert len(calls) == 1


@pytest.mark.parametrize('payload,expected', [
    ('{"error":"receiving_control_process_changed"}', 'receiving_control_process_changed'),
    ('{"error":"/private/credential"}', 'onboarding_host_operation_failed'),
    ('{"error":[]}', 'onboarding_host_operation_failed'),
    ('{"error":"receiving_control_process_changed","extra":"private"}', 'onboarding_host_operation_failed'),
])
def test_owner_control_transport_retains_only_closed_public_diagnostics(monkeypatch, payload, expected):
    from types import SimpleNamespace
    monkeypatch.setattr('clusterctl.onboarding_host.subprocess.run', lambda *args, **kwargs:
        SimpleNamespace(returncode=1, stdout='', stderr=payload))
    with pytest.raises(OnboardingError, match='^' + expected + '$'):
        HostBackend._run(['exec', 'dm-fixture', '--', '/approved/python',
                          'clusterctl.onboarding_owner_control'], timeout_seconds=1)
    with pytest.raises(OnboardingError, match='^onboarding_host_operation_failed$'):
        HostBackend._run(['list', '--format=json'], timeout_seconds=1)


@pytest.mark.parametrize('action', ['observe', 'sdk-observe', 'sdk-prepare'])
def test_host_prepared_target_observations_keep_supported_finite_cli_budget(tmp_path, monkeypatch, action):
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    result = backend._target_call(value, action, candidate=candidate, observation_timeout_seconds=2)
    assert result == {'observed': True}
    command, options = calls[-1]
    assert '--observation-timeout-seconds' in command
    assert 0 < options['timeout_seconds'] <= 2


def test_group_target_prepares_approved_candidate_only_after_original_v8(tmp_path, monkeypatch):
    import time
    config, value, run, backend = configured(tmp_path)
    backend.config = replace(config, code=tmp_path/'base', views=tmp_path/'views')
    backend._guest_paths = lambda p: (tmp_path, Path('/guest/base'), {})
    candidate = (tmp_path/'candidate', 'a'*64)
    mount = dict(type='disk', source=str(candidate[0]), path='/guest/candidate', readonly='true')
    backend._runtime_paths = lambda p, base, **kw: (Path('/guest/code'), [],
        {'approved-candidate': mount} if kw else {})
    backend._matrix_mount = lambda p: {}
    attached, ready, calls = {'value': False}, {'v8': False, 'sdk': False}, []
    def mounted(p, mounts, **kw):
        return attached['value'] if 'approved-candidate' in mounts else True
    backend._mounted = mounted
    backend._sdk_successor = lambda p: False
    def target(p, action, **options):
        calls.append(action)
        if action == 'observe':
            return {'phase': 'v8' if ready['v8'] else 'v8-published'}
        if action == 'sdk-observe':
            return {'ready': ready['sdk']}
        assert action == 'sdk-prepare' and attached['value']
        ready['sdk'] = True
        return {'ready': True}
    backend._target_call = target
    def dispatch(p, command, **options):
        assert ready['v8'] and command[:3] == ['config', 'device', 'add']
        attached['value'] = True
        calls.append('mount')
        return ''
    backend._dispatch = dispatch
    deadline = time.monotonic_ns()+2_000_000_000
    assert not backend.prepare_group_target(value, candidate, deadline_ns=deadline)
    assert calls == ['observe']
    ready['v8'] = True
    assert backend.prepare_group_target(value, candidate, deadline_ns=deadline)
    assert calls[-4:] == ['observe', 'mount', 'sdk-observe', 'sdk-prepare']
    assert backend.prepare_group_target(value, candidate, deadline_ns=deadline)
    assert calls[-2:] == ['observe', 'sdk-observe']


@pytest.mark.parametrize('expired', [False, True])
@pytest.mark.parametrize('preempted', [False, True])
def test_host_native_budget_and_frozen_expiry_reach_guest_before_effect(tmp_path, monkeypatch, expired, preempted):
    import time
    from clusterctl import onboarding_host
    _, value, _, backend = configured(tmp_path)
    clock = [time.monotonic_ns()]
    initial, wall = clock[0], time.time_ns()
    def wall_time():
        if preempted:
            clock[0] += 1_000_000_000
        return wall + clock[0]-initial
    monkeypatch.setattr(onboarding_host, 'time', SimpleNamespace(
        monotonic_ns=lambda: clock[0], time_ns=wall_time))
    def environment(p, **options):
        if expired:
            clock[0] += 3_000_000_000
        return SimpleNamespace(state='complete')
    backend._environment = environment
    backend._guest_paths = lambda p: (tmp_path, Path('/guest/code'), {})
    backend._telegram_paths = lambda p, base: (base, [], {})
    backend._mounted = lambda *a, **k: True
    calls = []
    def dispatch(p, command, **options):
        calls.append(command)
        return json.dumps({'plan_digest': digest(p)})
    backend._dispatch = dispatch
    deadline, expiry = clock[0]+2_000_000_000, wall//1_000_000+10000
    def invoke():
        backend._telegram_command(value, 'native-install', deadline_ns=deadline, authorization_expires_at_ms=expiry)
    if expired:
        with pytest.raises(OnboardingError, match='deadline_expired'):
            invoke()
        assert calls == []
    else:
        invoke()
        command = calls[-1]
        assert float(command[command.index('--operation-timeout-seconds')+1]) == (1 if preempted else 2)
        assert int(command[command.index('--authorization-expires-at-ms')+1]) == wall//1_000_000+2000


@pytest.mark.parametrize('action', ['admission-prepare', 'admission-check', 'admission-enroll'])
def test_candidate_physical_admission_retains_budget_and_original_expiry(tmp_path, monkeypatch, action):
    import time
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    expiry = time.time_ns() // 1_000_000 + 10000
    options = {} if action == 'admission-prepare' else {'profile': {'synthetic': 'public-only'}}
    assert backend._target_call(value, action, candidate=candidate, observation_timeout_seconds=2,
        authorization_expires_at_ms=expiry, **options) == {'observed': True}
    command, observed = calls[-1]
    assert command[command.index('--authorization-expires-at-ms')+1] == str(expiry)
    assert '--observation-timeout-seconds' in command and 0 < observed['timeout_seconds'] <= 2
    with pytest.raises(OnboardingError, match='deadline_required'):
        backend._target_call(value, action, candidate=candidate, observation_timeout_seconds=2, **options)
    with pytest.raises(OnboardingError, match='deadline_expired'):
        backend._target_call(value, action, candidate=candidate, observation_timeout_seconds=2,
            authorization_expires_at_ms=1, **options)
    assert len(calls) == 1, 'expired/missing authorization must never dispatch'


def test_group_target_resumes_completed_native_checks_after_lost_progress_reply(tmp_path):
    import time
    config, value, _, backend = configured(tmp_path)
    backend.config = replace(config, code=tmp_path/'base', views=tmp_path/'views')
    backend._guest_paths = lambda p: (tmp_path, Path('/guest/base'), {})
    backend._runtime_paths = lambda *a, **k: (Path('/guest/code'), [], {})
    backend._matrix_mount = lambda p: {}
    backend._mounted = lambda *a, **k: True
    backend._sdk_successor = lambda p: True
    calls, completed = [], set()
    def target(p, action, **options):
        calls.append((action, 'candidate' in options))
        return {'phase': 'v8'} if action == 'observe' else {'ready': True}
    backend._target_call = target
    def record(step):
        completed.add(step)
        if step == 'sdk':
            raise OSError('lost reply after durable SDK progress')
    candidate = (tmp_path/'candidate', 'a'*64)
    deadline = time.monotonic_ns() + 60_000_000_000
    with pytest.raises(OSError, match='durable SDK progress'):
        backend.prepare_group_target(value, candidate, deadline_ns=deadline, record_step=record)
    assert completed == {'sdk'}
    assert backend.prepare_group_target(value, candidate, deadline_ns=deadline,
        completed_steps=frozenset(completed), record_step=completed.add)
    assert calls == [('sdk-observe', False), ('observe', False), ('sdk-observe', True)]
    assert completed == {'sdk', 'v8', 'candidate-sdk'}
    assert backend.prepare_group_target(value, candidate, deadline_ns=deadline,
        completed_steps=frozenset(completed), record_step=completed.add)
    assert len(calls) == 3


def test_bootstrap_host_preserves_shorter_absolute_owner_horizon(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(onboarding_host.time, 'monotonic_ns', lambda:1_000_000_000)
    backend._target_call(value, 'receiving-bootstrap-freeze', candidate=candidate,
        bootstrap_timeout_seconds=5, owner_deadline_ns=3_000_000_000)
    argv, bounds = calls[0]
    assert int(argv[argv.index('--observation-deadline-ns')+1]) == 3_000_000_000
    assert float(argv[argv.index('--bootstrap-timeout-seconds')+1]) == 2
    assert bounds['timeout_seconds'] <= 2



@pytest.mark.parametrize('payload,expected', [
    ('{"error":"native_tooling_catalog_mismatch"}', 'native_tooling_catalog_mismatch'),
    ('{"error":"native_matrix_tool_startup_refused"}', 'native_matrix_tool_startup_refused'),
    ('{"error":"/private/credential"}', 'onboarding_host_operation_failed'),
    ('{"error":"native_tooling_catalog_mismatch","extra":"private"}', 'onboarding_host_operation_failed'),
    ('{"error":"receiving_control_process_changed"}', 'onboarding_host_operation_failed'),
])
def test_owner_client_transport_preserves_only_its_closed_public_diagnostic(monkeypatch, payload, expected):
    monkeypatch.setattr('clusterctl.onboarding_host.subprocess.run', lambda *args, **kwargs:
        SimpleNamespace(returncode=1, stdout='', stderr=payload))
    with pytest.raises(OnboardingError, match='^'+expected+'$'):
        HostBackend._run(['exec','dm-fixture','--','/approved/python','clusterctl.onboarding_owner_client'],timeout_seconds=1)
    with pytest.raises(OnboardingError, match='^onboarding_host_operation_failed$'):
        HostBackend._run(['exec','dm-fixture','--','/unrelated/tool'],timeout_seconds=1)


@pytest.mark.parametrize('placement_kind', ['native', 'remote-incus-runner'])
def test_remote_group_session_keeps_qualified_target_and_rechecks_placement(tmp_path, monkeypatch, placement_kind):
    import time
    import uuid
    from clusterctl.native_body import NativeBody
    backend, plan, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    native = object.__new__(NativeBody)
    object.__setattr__(native, 'value', {'fixture': 'original pinned placement'})
    selected = [native]
    monkeypatch.setattr(backend, 'native_body', lambda _: selected[0] if placement_kind == 'native' else None)
    if placement_kind == 'remote-incus-runner':
        original = backend.run
        class PhysicalRunner:
            def __call__(self, *args, **kwargs):
                return original(*args, **kwargs)
            def body_for(self, plan):
                return selected[0]
        backend.run = PhysicalRunner()
    # The existing candidate fixture qualifies the target code and SDK. Only
    # physical execution is replaced, keeping packet/deadline construction real.
    monkeypatch.setattr(backend, 'body_python', lambda _: Path('/usr/bin/python3'))
    monkeypatch.setattr(backend, 'runtime_available', lambda *a, **k: True)
    observed = []
    def conversation(self, argv, packet, **options):
        observed.append((argv, packet, options))
        options['validate']()
        return SimpleNamespace(argv=argv, validate=options['validate'], deadline_ns=options['deadline_ns'])
    monkeypatch.setattr(NativeBody, 'relationship_conversation', conversation)
    packet = dict(command=dict(operation_id=str(uuid.uuid4()), step='observe',
        method='relationship.snapshot', params={'tribe_ref': 'tribe', 'at_ms': None}),
        offline=True, authority_closure={})
    deadline = time.monotonic_ns()+4_000_000_000
    owner = backend._target_relationship_session(plan, packet, candidate=candidate,
        timeout_seconds=5, deadline_ns=deadline)
    assert calls == [] and len(observed) == 1
    assert observed[0][1] is packet and 'group-session' in owner.argv
    assert owner.deadline_ns == deadline
    assert owner.argv[owner.argv.index('--observation-deadline-ns')+1] == str(deadline)
    replacement = object.__new__(NativeBody)
    object.__setattr__(replacement, 'value', {'fixture': 'replacement'})
    selected[0] = replacement
    with pytest.raises(OnboardingError, match='native_receiving_placement_changed'):
        owner.validate()
    selected[0] = native
    monkeypatch.setattr(backend, 'authorize', lambda *_: False)
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        owner.validate()


def test_host_public_matrix_publisher_reuses_local_validation_and_remote_operator(tmp_path, monkeypatch):
    _, plan, _, backend = configured(tmp_path)
    from dataclasses import replace
    views = tmp_path / 'public-views'
    views.mkdir(mode=0o700)
    backend.config = replace(backend.config, views=views)
    # This unprivileged fixture owns its receiving files as the actual runner,
    # which is UID1001 in CI rather than the deployed guest's UID1000.
    import os
    from clusterctl import onboarding_mounts
    monkeypatch.setattr(onboarding_mounts, 'GUEST_UID', os.geteuid())
    monkeypatch.setattr(onboarding_mounts, 'GUEST_GID', os.getegid())
    published = []
    class PhysicalRunner:
        def __call__(self, *args, **kwargs):
            pytest.fail('publication used an unrelated Incus operation')
        def prepare_matrix_public(self, views, selected, documents):
            assert selected == plan and views == backend.config.views
            target = views / digest(plan) / 'matrix-public' / 'admission.json'
            assert json.loads(target.read_text()) == documents['admission.json']
            published.append(documents)
    backend.run = PhysicalRunner()
    documents = {'admission.json': {'same': 'profile'}}
    result = backend.prepare_matrix_public(plan, documents)
    assert result == backend.config.views / digest(plan) / 'matrix-public'
    assert published == [documents]
    with pytest.raises(OnboardingError, match='invalid_onboarding_public_matrix_documents'):
        backend.prepare_matrix_public(plan, {'foreign.json': {}})
    assert len(published) == 1
    monkeypatch.setattr(backend, 'authorize', lambda *_: False)
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        backend.prepare_matrix_public(plan, documents)
    assert len(published) == 1


def test_private_resource_uses_existing_qualified_owner_stdin_and_never_argv(tmp_path, monkeypatch):
    import uuid
    backend, value, _, candidate, calls = candidate_call_fixture(tmp_path, monkeypatch)
    packet = dict(schema='cluster-private-receive-resource/v1', action='import',
        operation_id=str(uuid.uuid4()), owner_context_sha256='a'*64,
        route=dict(provider_ref='native', route_ref='own', key_ref='resource',
            endpoint='http://127.0.0.1:1234/dm-messaging/v1/message', secret_file='own.key', secret_sha256='b'*64),
        source={'private':'machine-only'})
    backend._target_call(value, 'group-resource', candidate=candidate,
        group_request=packet, observation_timeout_seconds=5)
    argv, options = calls[0]
    assert 'group-resource' in argv
    assert '--group-request' in argv
    assert '--observation-deadline-ns' in argv
    assert json.loads(options['input_data']) == packet
    assert 'machine-only' not in ' '.join(argv)
    assert packet['operation_id'] not in argv
    with pytest.raises(OnboardingError):
        backend._target_call(value, 'group-resource', candidate=candidate, group_request=packet)
    assert len(calls) == 1


class VMIncusFixture(IncusFixture):
    def __init__(self):
        super().__init__()
        self.image_metadata = dict(fingerprint='4' * 64, type='virtual-machine')
        self.image_reads = []

    def __call__(self, argv, **kwargs):
        if argv[:1] == ['query'] and argv[1].startswith('/1.0/images/'):
            self.image_reads.append(list(argv))
            return json.dumps(self.image_metadata)
        if argv[:1] == ['query'] and argv[1].endswith('/state'):
            return json.dumps(dict(status='Running', processes=10, os_info={'os':'Debian'}))
        if argv[0] == 'init':
            assert argv[3] == '--vm'
            # Existing fixture executes the same container/volume operations;
            # retain the exact actual VM type after the creation effect.
            try:
                return super().__call__(argv[:3] + argv[4:])
            finally:
                if self.instances:
                    self.instances[-1]['type'] = 'virtual-machine'
                    for option in argv:
                        if option.startswith('eth0,ipv4.address='):
                            self.instances[-1]['expanded_devices']['eth0']=dict(type='nic',
                                network='incusbr0', **{'ipv4.address': option.split('=',1)[1]})
        return super().__call__(argv)


def vm_configured(tmp_path):
    config, value, _, _ = configured(tmp_path)
    run = VMIncusFixture()
    return value, run, HostBackend(replace(config, instance_type='virtual-machine'), run=run)


def test_vm_public_code_device_names_fit_real_incus_virtiofs_socket_limit(tmp_path):
    config, _, _, container = configured(tmp_path)
    vm = HostBackend(replace(config, instance_type='virtual-machine'))
    for prefix in ('runtime', 'telegram'):
        name = vm._code_mount_name(prefix, 'a' * 64)
        # Longest valid companion name, using the actual Incus socket layout
        # observed in the first fresh Emma invocation's refused hotplug.
        path = '/var/lib/incus/devices/dm-' + 'x' * 31 + '/virtio-fs.' + name + '.sock'
        assert len(path.encode()) < 108
        assert len(('incus_'+name).encode()) <= 31
        assert name.startswith(prefix + '-')
        assert vm._code_mount_name(prefix, 'b' * 64) != name
        assert len(container._code_mount_name(prefix, 'a' * 64)) == 63


def test_vm_waits_for_guest_mount_readback_and_never_reattaches_a_disk(tmp_path):
    value, run, backend = vm_configured(tmp_path)
    calls = []
    def dispatch(plan, argv, **kwargs):
        assert plan == value and argv[:4] == ['exec', 'dm-eko', '--', 'python3']
        assert kwargs == {'timeout_seconds': 35}
        assert json.loads(argv[-1]) == ['/opt/public-code']
        calls.append(argv)
        return json.dumps({'ready': len(calls) > 1})
    backend._dispatch = dispatch
    mounts = {'code': {'path': '/opt/public-code'}}
    with pytest.raises(OnboardingError, match='onboarding_vm_mount_unavailable'):
        backend._wait_guest_mounts(value, mounts)
    backend._wait_guest_mounts(value, mounts)
    assert len(calls) == 2 and run.calls == []


def test_vm_environment_reuses_pinned_image_and_existing_journaled_steps(tmp_path):
    value, run, backend = vm_configured(tmp_path)
    assert backend.observe(value, 'environment', 'original').state == 'absent'
    backend.execute(value, 'environment', 'original')
    assert backend.observe(value, 'environment', 'original').state == 'complete'
    effects = copy.deepcopy(run.calls)
    backend.execute(value, 'environment', 'original')
    assert run.calls == effects
    assert run.instances[0]['type'] == 'virtual-machine'
    observed = backend.observe(value, 'environment', 'original')
    observed.validate()
    assert observed.facts['virtual_machine_verified'] and observed.facts['vm_image_verified']
    assert all(call == ['query', '/1.0/images/' + '4' * 64] for call in run.image_reads)


def test_vm_environment_advances_the_real_job_store_contract(tmp_path):
    value, run, backend = vm_configured(tmp_path)
    store = JobStore(backend.config.jobs)
    store.submit(value, backend)
    result = store.tick(value['name'], backend)
    assert result['state'] == 'ready' and result['stage'] == 'context'
    assert store._load(value['name'])['steps']['environment']['state'] == 'complete'


def test_vm_waits_for_actual_agent_metadata_without_restarting(tmp_path, monkeypatch):
    from clusterctl import onboarding_host
    value, run, backend = vm_configured(tmp_path)
    reads, sleeps = [], []
    def delayed(argv, **kwargs):
        assert argv == ['query', '/1.0/instances/dm-eko/state']
        assert 0 < kwargs['timeout_seconds'] <= 10
        reads.append(argv)
        return json.dumps(dict(status='Running', processes=0 if len(reads) == 1 else 10,
            os_info={} if len(reads) == 1 else {'os':'Debian'}))
    backend.run = delayed
    monkeypatch.setattr(onboarding_host.time, 'sleep', sleeps.append)
    backend._wait_vm_agent(value)
    assert len(reads) == 2 and sleeps == [0.25] and run.calls == []


def test_expired_vm_agent_wait_dispatches_nothing(tmp_path):
    value, run, backend = vm_configured(tmp_path)
    with pytest.raises(OnboardingError, match='^onboarding_vm_agent_unavailable$'):
        backend._wait_vm_agent(value, deadline_ns=1)
    assert run.calls == []


@pytest.mark.parametrize('metadata', [
    dict(fingerprint='4' * 64, type='container'),
    dict(fingerprint='3' * 64, type='virtual-machine'),
    dict(fingerprint='4' * 64), [], None,
    dict(fingerprint='4' * 64, type='virtual-machine', properties={'oversized': 'x' * 65536}),
])
def test_vm_environment_rejects_wrong_actual_image_before_any_mutation(tmp_path, metadata):
    value, run, backend = vm_configured(tmp_path)
    run.image_metadata = metadata
    with pytest.raises(OnboardingError, match='^onboarding_vm_image_required$'):
        backend.execute(value, 'environment', 'original')
    assert run.calls == [] and run.instances == [] and run.volumes == []


def test_vm_environment_preserves_partial_original_creation(tmp_path):
    value, run, backend = vm_configured(tmp_path)
    run.fail_after = 1
    with pytest.raises(RuntimeError, match='transport disconnected'):
        backend.execute(value, 'environment', 'original')
    assert len(run.instances) == 1 and run.instances[0]['type'] == 'virtual-machine'
    run.fail_after = None
    backend.execute(value, 'environment', 'original')
    assert backend.observe(value, 'environment', 'original').state == 'complete'
    assert sum(call[0] == 'init' for call in run.calls) == 1


@pytest.mark.parametrize('requested,actual', [('virtual-machine','container'), ('container','virtual-machine')])
def test_environment_never_adopts_or_mutates_a_different_instance_type(tmp_path, requested, actual):
    value, run, backend = vm_configured(tmp_path)
    backend.execute(value, 'environment', 'original')
    run.instances[0]['type'] = actual
    backend = HostBackend(replace(backend.config, instance_type=requested), run=run)
    before = copy.deepcopy(run.calls)
    assert backend.observe(value, 'environment', 'original').state == 'conflict'
    with pytest.raises(OnboardingError, match='^onboarding_environment_conflict$'):
        backend.execute(value, 'environment', 'original')
    assert run.calls == before


def test_vm_static_nic_is_selected_at_original_init_and_foreign_address_is_preserved(tmp_path):
    value,run,backend=vm_configured(tmp_path)
    listener=dict(listen_host='10.20.30.40',listen_port=18741,
        vm=dict(nic='eth0',network='incusbr0',address='10.100.0.10'))
    backend=HostBackend(replace(backend.config,conversation_proxy_by_name={value['name']:listener}),run=run)
    backend.execute(value,'environment','original')
    assert backend.observe(value,'environment','original').state=='complete'
    init=next(c for c in run.calls if c[0]=='init')
    assert 'eth0,ipv4.address=10.100.0.10' in init
    run.instances[0]['expanded_devices']['eth0']['ipv4.address']='10.100.0.11'
    before=copy.deepcopy(run.calls)
    with pytest.raises(OnboardingError,match='onboarding_environment_conflict'):
        backend.execute(value,'environment','original')
    assert run.calls==before


def test_existing_guest_prepares_only_missing_qualified_read_only_helper(tmp_path, monkeypatch):
    backend,value,_run,candidate,_calls=candidate_call_fixture(tmp_path,monkeypatch)
    installed=set()
    writes=[]
    monkeypatch.setattr(backend,'_mounted',lambda plan,mounts,**kw:set(mounts)<=installed)
    def dispatch(plan, argv, **options):
        assert plan==value and options['deadline_ns']==123
        assert argv[:3]==['config','device','add'] and argv[5]=='disk'
        assert 'readonly=true' in argv
        writes.append(argv)
        installed.add(argv[4])
        return ''
    monkeypatch.setattr(backend,'_dispatch',dispatch)
    waits=[]
    monkeypatch.setattr(backend,'_wait_guest_mounts',lambda *a:waits.append(a))
    assert not backend.runtime_available(value,candidate)
    assert backend.runtime_available(value,candidate,prepare=True,deadline_ns=123)
    assert backend.runtime_available(value,candidate,prepare=True,deadline_ns=123)
    assert len(writes)==len(waits)==1


def test_kvm_owner_clock_rebases_flags_without_extending_wall_expiry():
    import subprocess
    import sys
    import time
    from clusterctl.onboarding_host import VM_OWNER_CLOCK
    probe=[sys.executable,'-c','import sys,json,time;print(json.dumps(dict(argv=sys.argv[1:],now=time.monotonic_ns())))',
        '--observation-deadline-ns',str(2**62)]
    request=dict(argv=probe,remaining_seconds=2,expires_at_ms=time.time_ns()//1_000_000+2000)
    result=subprocess.run([sys.executable,'-I','-c',VM_OWNER_CLOCK,json.dumps(request)],
        capture_output=True,text=True,timeout=3)
    assert result.returncode==0
    value=json.loads(result.stdout)
    assert 0<int(value['argv'][1])-value['now']<=2_000_000_000
    request['expires_at_ms']=1
    result=subprocess.run([sys.executable,'-I','-c',VM_OWNER_CLOCK,json.dumps(request)],
        capture_output=True,text=True,timeout=3)
    assert result.returncode!=0 and 'deadline_expired' in result.stderr
    request.update(expires_at_ms=time.time_ns()//1_000_000+2000,argv=probe+['--observation-deadline-ns','1'])
    result=subprocess.run([sys.executable,'-I','-c',VM_OWNER_CLOCK,json.dumps(request)],
        capture_output=True,text=True,timeout=3)
    assert result.returncode!=0 and 'deadline_binding_required' in result.stderr


@pytest.mark.parametrize('instance_type', ['virtual-machine', 'container'])
def test_vm_context_without_bundle_places_private_state_on_native_disk_first(tmp_path, monkeypatch, instance_type):
    """SQLite WAL fails on a VM's virtiofs Home, with or without a Conversation bundle."""
    from clusterctl import onboarding_host
    from clusterctl.onboarding import Observation
    config, value, _, backend = configured(tmp_path)
    backend.config = replace(config, instance_type=instance_type, views=tmp_path / 'views')
    code = Path('/opt/daimon-onboarding') / value['release_digest']
    mounts = {name: dict(type='disk', source=str(tmp_path / name), path='/mnt/' + name, readonly='true')
              for name in ('onboarding-code', 'onboarding-input')}
    monkeypatch.setattr(backend, '_environment', lambda plan: Observation('complete', {'verified': True}))
    monkeypatch.setattr(backend, '_guest_paths', lambda plan: (tmp_path / 'source', code, mounts))
    monkeypatch.setattr(backend, '_inventory', lambda: ([dict(name=backend.instance(value), expanded_devices={})], []))
    monkeypatch.setattr(backend, '_wait_guest_mounts', lambda plan, selected: None)
    monkeypatch.setattr(onboarding_host.onboarding_mounts, 'prepare_view', lambda *args: None)
    calls = []
    def dispatch(plan, argv, **options):
        calls.append(argv)
        return '{"recovered": 0}' if any('reconcile_context_copy' in part for part in argv) else ''
    monkeypatch.setattr(backend, '_dispatch', dispatch)
    monkeypatch.setattr(backend, '_guest_command', lambda plan, action, stage, guest: calls.append(['guest', action, stage]))
    backend._guest_execute(value, 'context')
    installs = [index for index, argv in enumerate(calls)
                if any('onboarding_vm_state import install' in part for part in argv)]
    if instance_type == 'container':
        assert installs == []
        return
    index, = installs
    assert calls[index][-3:] == [str(code), digest(value), value['name']]
    assert calls[index][:3] == ['exec', backend.instance(value), '--']
    # Before the receiver creates its fresh memory pool, after the code mounts.
    assert index < calls.index(['guest', 'execute', 'context'])
    assert index > max(i for i, argv in enumerate(calls) if argv[:3] == ['config', 'device', 'add'])


def test_project_scoped_runner_keeps_owner_sessions_in_its_own_project(tmp_path, monkeypatch):
    import uuid
    import time
    backend, value, _, candidate, _calls = candidate_call_fixture(tmp_path, monkeypatch)
    original = backend.run
    class Scoped:
        session_incus = ('incus', '--force-local', '--project', 'qualify-e2e')
        def __call__(self, *arguments, **options):
            return original(*arguments, **options)
    backend.run = Scoped()
    packet = dict(command=dict(operation_id=str(uuid.uuid4()), step='observe',
        method='relationship.snapshot', params={'tribe_ref': 'tribe', 'at_ms': None}),
        offline=True, authority_closure={})
    owner = backend._target_relationship_session(value, packet, candidate=candidate,
        timeout_seconds=5, deadline_ns=time.monotonic_ns()+4_000_000_000)
    assert owner.argv[:10] == ['incus', '--force-local', '--project', 'qualify-e2e', 'exec', 'dm-eko',
                               '--user', '1000', '--group', '1000']
