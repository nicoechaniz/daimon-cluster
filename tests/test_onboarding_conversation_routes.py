import json
from pathlib import Path

import pytest

from clusterctl import being_seed, onboarding_conversation_routes as routes
from clusterctl.onboarding import OnboardingError, digest
from tests.test_onboarding_conversation import request


def assembled(tmp_path):
    path = tmp_path/'Caddyfile'
    before = b'*.example.org {\n @existing host existing.example.org\n}\n'
    path.write_bytes(before)
    path.chmod(0o600)
    value = dict(config=str(path), state=str(tmp_path/'route-state'), anchor=' @existing host existing.example.org')
    writer = routes.Routes(value)
    process = dict(pid='123', invocation='a'*32, started='456')
    writer._process = lambda: process
    state = dict(loaded=digest({'file':before.decode()}), effect=True, lost=False)
    calls = []
    def command(selected, *args):
        assert selected == process
        calls.append(args[0])
        if args[0] == 'adapt':
            return json.dumps({'file':Path(args[2]).read_text()}).encode()
        if args[0] == 'reload':
            if state['effect']:
                state['loaded'] = digest({'file':path.read_text()})
            if state['lost']:
                raise TimeoutError('Lost control response after fixture reload')
        return b''
    writer._command = command
    writer._live = lambda _: state['loaded']
    writer._live_configuration = lambda _: {'file':before.decode()}
    args = (request(), dict(listen_host='10.20.30.40', listen_port=18741), 'http://127.0.0.1:8820')
    return writer, args, state, calls, before


def test_absent_observation_then_one_reload_with_loaded_proof(tmp_path):
    writer, args, _, calls, before = assembled(tmp_path)
    assert writer.reconcile(*args, apply=False, authorize=lambda: True) == {'state':'absent'}
    assert writer.path.read_bytes() == before and calls == []
    assert writer.reconcile(*args, apply=True, authorize=lambda: True) == {'state':'complete','route_loaded':True}
    selected = writer.path.read_bytes()
    assert selected.replace(routes.render(*args), b'') == before
    assert b'header_up -X-Daimon-Actor' in selected
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert calls.count('reload') == 1


def test_staged_caddyfile_hidden_name_uses_actual_load_destination(tmp_path):
    writer, _, _, _, _ = assembled(tmp_path)
    staged = writer.state / 'candidate.caddyfile'
    value = {'routes': [{'handler': 'file_server', 'hide': [str(staged), '/private']},
                        {'handler': 'static_response', 'body': str(staged)}]}
    writer._command = lambda *_: json.dumps(value).encode()
    expected = {'routes': [{'handler': 'file_server', 'hide': [str(writer.path), '/private']},
                           {'handler': 'static_response', 'body': str(staged)}]}
    assert writer._adapt({}, staged) == digest(expected)


def test_completed_exact_route_survives_operator_metadata_rotation_without_reload(tmp_path):
    writer, args, _, calls, _ = assembled(tmp_path)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    original = (writer.state / 'active.json').read_bytes()
    writer.value['anchor'] = ' # revised operator insertion marker'
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert calls.count('reload') == 1
    assert (writer.state / 'active.json').read_bytes() == original


def test_lost_reload_response_recovers_actual_effect_without_repeating(tmp_path):
    writer, args, state, calls, _ = assembled(tmp_path)
    state['lost'] = True
    with pytest.raises(TimeoutError):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json')['phase'] == 'reload-intent'
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert calls.count('reload') == 1


def test_unknown_effect_and_other_job_preserve_pending_work(tmp_path):
    writer, args, state, calls, _ = assembled(tmp_path)
    state['effect'] = False
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'waiting'
    original = writer.path.read_bytes()
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'waiting'
    other = dict(args[0], name='another', origin='https://another.example.org')
    with pytest.raises(OnboardingError, match='conversation_route_operation_pending'):
        writer.reconcile(other, *args[1:], apply=True, authorize=lambda: True)
    assert writer.path.read_bytes() == original and calls.count('reload') == 1


def test_crash_after_file_publish_before_reload_intent_recovers_same_candidate(tmp_path, monkeypatch):
    writer, args, _, calls, _ = assembled(tmp_path)
    original = routes.atomic
    writes = []
    def crash(path, raw, **options):
        original(path, raw, **options)
        if path == writer.path:
            writes.append('published')
            raise TimeoutError('Lost operator after owned file publication')
    monkeypatch.setattr(routes, 'atomic', crash)
    with pytest.raises(TimeoutError):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json')['phase'] == 'prepared'
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert writes == ['published'] and calls.count('reload') == 1


@pytest.mark.parametrize('concurrent', [False, True])
def test_revocation_or_concurrent_edit_is_preserved_before_reload(tmp_path, concurrent):
    writer, args, _, calls, before = assembled(tmp_path)
    def authorize():
        if concurrent:
            writer.path.write_bytes(before+b'# later operator edit\n')
        return concurrent
    code = 'conversation_route_concurrent_configuration_preserved' if concurrent else 'host_authorization_required'
    with pytest.raises(OnboardingError, match=code):
        writer.reconcile(*args, apply=True, authorize=authorize)
    assert writer.path.read_bytes() == before+(b'# later operator edit\n' if concurrent else b'')
    assert 'reload' not in calls


def test_foreign_block_and_unmarked_route_cannot_be_replaced():
    req = request()
    block = routes.render(req, dict(listen_host='10.20.30.40', listen_port=18741), 'http://127.0.0.1:8820')
    for text in (block.replace(b':18741', b':18742'), block+block,
                 b'fixture.example.org { reverse_proxy 127.0.0.1:9999 }\n'):
        with pytest.raises(OnboardingError, match='existing_conversation_route_preserved'):
            routes.compose(text, req, block, 'anchor')


def test_existing_owned_block_reconciles_whitespace_only_at_its_edges():
    req = request()
    block = routes.render(req, dict(listen_host='10.20.30.40', listen_port=18741), 'http://127.0.0.1:8820')
    existing = block.lstrip()+b'\n# other operator state\n'
    assert routes.compose(existing, req, block, 'missing-but-unneeded') == existing


def test_another_hostname_containing_the_requested_name_is_not_a_conflict():
    req = request()
    block = routes.render(req, dict(listen_host='10.20.30.40', listen_port=18741), 'http://127.0.0.1:8820')
    before = b'*.example.org {\n @other host other-fixture.example.org\n}\n'
    assert routes.compose(before, req, block, ' @other host other-fixture.example.org').replace(block,b'') == before


def test_corrupt_checkpoint_cannot_select_a_path_outside_private_state(tmp_path):
    writer, args, _, calls, before = assembled(tmp_path)
    being_seed._write(writer.state/'active.json', dict(schema='cluster-conversation-route/v1',
        name='../escaped', pins='a'*64, phase='prepared', before='b'*64, after='c'*64, adapted='d'*64))
    with pytest.raises(OnboardingError, match='conversation_route_checkpoint_changed'):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert writer.path.read_bytes() == before and calls == []


def test_capacity_preserves_unfinished_buffers(tmp_path):
    writer, _, _, _, _ = assembled(tmp_path)
    for index in range(25):
        (writer.state/str(index)).write_bytes(b'owned unfinished work')
    with pytest.raises(OnboardingError, match='conversation_route_capacity'):
        routes.Routes(writer.value)
    assert len(list(writer.state.iterdir())) == 25


def test_existing_voice_backend_requires_covered_actual_maintenance_before_publish(tmp_path):
    writer,args,_,calls,before=assembled(tmp_path)
    live={'match':[{'path':['/interaction/*']}],'handle':[{'handler':'reverse_proxy',
          'upstreams':[{'dial':'127.0.0.1:8800'}]}]}
    writer._live_configuration=lambda _:live
    with pytest.raises(OnboardingError,match='conversation_route_maintenance_required'):
        writer.reconcile(*args,apply=True,authorize=lambda:True)
    assert writer.path.read_bytes()==before and 'reload' not in calls
    assert routes.interaction_upstreams(live)=={'127.0.0.1:8800'}


def test_prepared_route_keeps_original_intent_when_maintenance_transport_is_added(tmp_path):
    from contextlib import contextmanager
    writer,args,_,calls,before=assembled(tmp_path)
    @contextmanager
    def unavailable(process):
        raise OnboardingError('conversation_route_maintenance_required')
        yield
    writer._maintenance=unavailable
    with pytest.raises(OnboardingError,match='maintenance_required'):
        writer.reconcile(*args,apply=True,authorize=lambda:True)
    original=being_seed._read(writer.state/'active.json')
    assert original['phase']=='prepared' and writer.path.read_bytes()==before
    writer.value['maintenance']=[{'refreshed':'operator transport'}]
    @contextmanager
    def held(process):
        yield lambda:None
    writer._maintenance=held
    assert writer.reconcile(*args,apply=True,authorize=lambda:True)['state']=='complete'
    assert being_seed._read(writer.state/'active.json')['pins']==original['pins']
    assert calls.count('reload')==1


def retain_legacy_route_pins(writer, args):
    request, listener, home_backend = args
    path = writer.state/'active.json'
    active = being_seed._read(path)
    active['pins'] = routes.digest(dict(request=request, listener=listener,
        home_backend=home_backend, routing=writer.value))
    being_seed._write(path, active)
    return active


def rotated_prepared(tmp_path):
    writer, args, state, calls, before = assembled(tmp_path)
    writer.value['maintenance'] = []
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        writer.reconcile(*args, apply=True, authorize=lambda: False)
    original = retain_legacy_route_pins(writer, args)
    assert original['phase'] == 'prepared' and writer.path.read_bytes() == before
    # A real operator metadata field; this fixture does not execute transports.
    writer.value['maintenance'] = [dict(name='existing', upstream='127.0.0.1:8800',
        command=['/usr/bin/python3', '-c', '{program}'], python='/usr/bin/python3',
        script='/qualified/scripts/interaction_web_maintenance.py', script_sha256='a'*64,
        config='/qualified/dashboard.toml', owner_uid=1000, health_url='http://127.0.0.1:8800/health')]
    writer._maintenance = lambda _: routes.nullcontext(lambda: None)
    return writer, args, state, calls, before, original


def test_prepared_metadata_rotation_keeps_identical_candidate_and_original(tmp_path):
    writer, args, _, calls, _, original = rotated_prepared(tmp_path)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    previous = writer.state/('prepared-'+original['pins']+'.json')
    assert being_seed._read(previous) == original
    completed = being_seed._read(writer.state/'active.json')
    assert completed['pins'] != original['pins']
    assert all(completed[k] == original[k] for k in ('before', 'after', 'adapted'))
    assert calls.count('reload') == 1
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert calls.count('reload') == 1


@pytest.mark.parametrize('change', ['operator-file', 'route', 'dry-run', 'revoked'])
def test_prepared_rotation_rejects_changed_or_unauthorized_work(tmp_path, change):
    writer, args, _, calls, before, original = rotated_prepared(tmp_path)
    if change == 'operator-file':
        writer.path.write_bytes(before+b'# concurrent operator\n')
    if change == 'route':
        args = (dict(args[0], origin='https://different.example.org'), *args[1:])
    code = 'host_authorization_required' if change == 'revoked' else 'conversation_route_operation_pending'
    with pytest.raises(OnboardingError, match=code):
        writer.reconcile(*args, apply=change != 'dry-run', authorize=lambda: change != 'revoked')
    assert being_seed._read(writer.state/'active.json') == original
    assert not list(writer.state.glob('prepared-*.json')) and 'reload' not in calls


def test_rotation_never_rebinds_an_uncertain_reload(tmp_path):
    writer, args, state, calls, _ = assembled(tmp_path)
    writer.value['maintenance'] = []
    state['effect'] = False
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'waiting'
    original = retain_legacy_route_pins(writer, args)
    with pytest.raises(OnboardingError, match='conversation_route_operation_pending'):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json') == original
    assert calls.count('reload') == 1 and not list(writer.state.glob('prepared-*.json'))


def test_prepared_metadata_history_has_existing_receipt_bound(tmp_path):
    writer, args, _, calls, _, original = rotated_prepared(tmp_path)
    for index in range(15):
        being_seed._write(writer.state/('old-'+str(index)+'.json'), {'retained': index})
    with pytest.raises(OnboardingError, match='conversation_route_capacity'):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json') == original and 'reload' not in calls


def test_published_file_with_prepared_checkpoint_cannot_rotate_metadata(tmp_path, monkeypatch):
    writer, args, _, calls, _ = assembled(tmp_path)
    writer.value['maintenance'] = []
    original_atomic = routes.atomic
    def fail_after_publish(path, raw, **options):
        original_atomic(path, raw, **options)
        if path == writer.path:
            raise TimeoutError('Fixture operator lost after candidate file write')
    monkeypatch.setattr(routes, 'atomic', fail_after_publish)
    with pytest.raises(TimeoutError):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    original = retain_legacy_route_pins(writer, args)
    assert original['phase'] == 'prepared'
    with pytest.raises(OnboardingError, match='conversation_route_operation_pending'):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json') == original
    assert 'reload' not in calls and not list(writer.state.glob('prepared-*.json'))


def stale_prepared(tmp_path, *, loaded=True):
    """A prepared route whose shared file somebody else edited, and loaded, later."""
    writer, args, state, calls, before = assembled(tmp_path)
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        writer.reconcile(*args, apply=True, authorize=lambda: False)
    original = being_seed._read(writer.state/'active.json')
    assert original['phase'] == 'prepared'
    edited = before+b'# later operator edit\n'
    writer.path.write_bytes(edited)
    if loaded:
        state['loaded'] = digest({'file':edited.decode()})
    return writer, args, state, calls, edited, original


@pytest.mark.parametrize('legacy', [False, True])
def test_stale_prepared_route_is_prepared_again_over_the_current_file(tmp_path, legacy):
    writer, args, _, calls, edited, original = stale_prepared(tmp_path)
    if legacy:
        original = retain_legacy_route_pins(writer, args)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert writer.path.read_bytes().replace(routes.render(*args), b'') == edited
    assert being_seed._read(writer.state/('stale-'+digest(original)+'.json')) == original
    assert calls.count('reload') == 1


def test_stale_prepared_route_already_loaded_by_its_operator_is_observed(tmp_path):
    writer, args, state, calls, edited, _ = stale_prepared(tmp_path)
    current = routes.compose(edited, args[0], routes.render(*args), writer.value['anchor'])
    writer.path.write_bytes(current)
    state['loaded'] = digest({'file':current.decode()})
    assert writer.reconcile(*args, apply=True, authorize=lambda: True) == {'state':'complete','route_loaded':True}
    assert 'reload' not in calls and writer.path.read_bytes() == current


@pytest.mark.parametrize('case', ['not-loaded', 'dry-run', 'revoked'])
def test_stale_prepared_route_stays_without_proof_or_authority(tmp_path, case):
    writer, args, _, calls, edited, original = stale_prepared(tmp_path, loaded=case != 'not-loaded')
    run = lambda: writer.reconcile(*args, apply=case != 'dry-run', authorize=lambda: case != 'revoked')
    if case == 'dry-run':
        assert run() == {'state':'waiting'}
    else:
        with pytest.raises(OnboardingError):
            run()
    assert being_seed._read(writer.state/'active.json') == original
    assert writer.path.read_bytes() == edited and 'reload' not in calls


def interrupted_after_publish(tmp_path, monkeypatch):
    """The candidate reached the file, no reload was requested, then an edit kept and loaded it."""
    writer, args, state, calls, before = assembled(tmp_path)
    original_atomic = routes.atomic
    def lost(path, raw, **options):
        original_atomic(path, raw, **options)
        if path == writer.path:
            raise TimeoutError('Fixture operator lost after candidate file write')
    with monkeypatch.context() as patch:
        patch.setattr(routes, 'atomic', lost)
        with pytest.raises(TimeoutError):
            writer.reconcile(*args, apply=True, authorize=lambda: True)
    edited = writer.path.read_bytes()+b'# later operator edit\n'
    writer.path.write_bytes(edited)
    state['loaded'] = digest({'file':edited.decode()})
    return writer, args, state, calls, before, being_seed._read(writer.state/'active.json')


def test_an_edit_that_kept_the_route_is_recorded_without_a_reload(tmp_path, monkeypatch):
    writer, args, _, calls, _, original = interrupted_after_publish(tmp_path, monkeypatch)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert 'reload' not in calls
    own = being_seed._read(writer.state/(args[0]['name']+'.json'))
    assert own['phase'] == 'complete' and own == being_seed._read(writer.state/'active.json')
    assert being_seed._read(writer.state/('stale-'+digest(original)+'.json')) == original


def test_another_edit_during_authorization_is_never_reported_as_loaded(tmp_path, monkeypatch):
    writer, args, state, calls, before, original = interrupted_after_publish(tmp_path, monkeypatch)
    def authorize():
        writer.path.write_bytes(before)
        state['loaded'] = digest({'file':before.decode()})
        return True
    with pytest.raises(OnboardingError, match='conversation_route_runtime_unconfirmed'):
        writer.reconcile(*args, apply=True, authorize=authorize)
    assert being_seed._read(writer.state/'active.json') == original
    assert writer.path.read_bytes() == before and 'reload' not in calls


def test_a_change_undone_during_the_check_cannot_stand_in_for_the_composed_file(tmp_path):
    writer, args, state, _, before = assembled(tmp_path)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    state['loaded'] = digest({'file':before.decode()})
    selected, live = writer.path.read_bytes(), writer._live
    def swapped(process):
        writer.path.write_bytes(selected)
        return live(process)
    adapt = writer._adapt
    def before_adapt(process, path):
        writer.path.write_bytes(before)
        return adapt(process, path)
    writer._adapt, writer._live = before_adapt, swapped
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'waiting'


@pytest.mark.parametrize('change', ['route', 'name'])
@pytest.mark.parametrize('kept', [False, True])
def test_another_selection_never_retires_a_stale_route(tmp_path, monkeypatch, change, kept):
    if kept:
        writer, args, _, calls, _, original = interrupted_after_publish(tmp_path, monkeypatch)
    else:
        writer, args, _, calls, _, original = stale_prepared(tmp_path)
    file = writer.path.read_bytes()
    other = dict(args[0], origin='https://different.example.org')
    if change == 'name':
        other['name'] = 'another'
    with pytest.raises(OnboardingError):
        writer.reconcile(other, *args[1:], apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json') == original
    assert writer.path.read_bytes() == file and 'reload' not in calls
    assert not list(writer.state.glob('stale-*.json'))
    # Its own request still finishes it.
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert (writer.state/(args[0]['name']+'.json')).exists()
    assert calls.count('reload') == (0 if kept else 1)


@pytest.mark.parametrize('kind', ['conversation', 'home-service'])
def test_a_new_writer_reopens_its_state_over_a_large_shared_file(tmp_path, kind):
    """Each call of the executor builds its writer again, over a Caddyfile of tens of KB."""
    from clusterctl.homes.service_deploy import ServiceRoutes

    writer, args, state, calls, before = assembled(tmp_path)
    def grow(raw):
        writer.path.write_bytes(raw)
        state['loaded'] = digest({'file':raw.decode()})
    selected = routes.Routes
    if kind == 'home-service':
        selected = ServiceRoutes
        writer.value['anchor'] = ' # service-slot-s-one'
        before += b' # service-slot-s-one\n'
        args = (dict(name='s-one', origin='https://one.example.org', prefix='/workshop/'),
                dict(prefix='/workshop/', upstream='127.0.0.1:18943', auth_backend='http://127.0.0.1:8820'),
                'http://127.0.0.1:8820')
    def reopened():
        again = selected(writer.value)
        for name in ('_process', '_command', '_live', '_live_configuration'):
            setattr(again, name, getattr(writer, name))
        return again
    grow(before+b'# operator text\n'*2500)
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        reopened().reconcile(*args, apply=True, authorize=lambda: False)
    grow(writer.path.read_bytes()+b'# later operator edit\n')
    for _ in range(3):
        assert reopened().reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert calls.count('reload') == 1 and writer.path.stat().st_size > 40000


def test_two_routes_stale_over_the_same_preimage_keep_separate_records(tmp_path):
    writer, args, state, calls, edited, first = stale_prepared(tmp_path)
    assert writer.reconcile(*args, apply=True, authorize=lambda: True)['state'] == 'complete'
    before = edited.replace(b'# later operator edit\n', b'')
    writer.path.write_bytes(before)
    state['loaded'] = digest({'file':before.decode()})
    other = (dict(args[0], name='another', origin='https://another.example.org'), *args[1:])
    with pytest.raises(OnboardingError, match='host_authorization_required'):
        writer.reconcile(*other, apply=True, authorize=lambda: False)
    second = being_seed._read(writer.state/'active.json')
    assert second['before'] == first['before']
    writer.path.write_bytes(edited)
    state['loaded'] = digest({'file':edited.decode()})
    assert writer.reconcile(*other, apply=True, authorize=lambda: True)['state'] == 'complete'
    assert sorted(p.name for p in writer.state.glob('stale-*.json')) == sorted(
        'stale-'+digest(v)+'.json' for v in (first, second))


def test_a_stale_record_whose_content_changed_keeps_the_operation(tmp_path):
    writer, args, _, calls, edited, original = stale_prepared(tmp_path)
    being_seed._write(writer.state/('stale-'+digest(original)+'.json'), dict(original, name='another'))
    with pytest.raises(OnboardingError, match='conversation_route_checkpoint_changed'):
        writer.reconcile(*args, apply=True, authorize=lambda: True)
    assert being_seed._read(writer.state/'active.json') == original
    assert writer.path.read_bytes() == edited and 'reload' not in calls
