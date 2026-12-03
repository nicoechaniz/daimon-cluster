"""A disposable companion onboarding runs end to end through the finite worker.

Synthetic owners stand in for the founder signer, pairing/account, Home,
publisher, backend, Conversation and Matrix membership. The worker process is
killed once and resumed with the same operation IDs; retirement leaves foreign
resources untouched.
"""
import json
import time

import pytest

from clusterctl import being_seed
from clusterctl.onboarding import CONVERSATION_STAGES, JobStore, OnboardingError
from tools import qualify_onboarding_e2e as e2e


def test_disposable_onboarding_completes_resumes_and_retires(tmp_path):
    report = e2e.run(tmp_path / 'state', timeout=120, interrupt='conversation', interrupt_at='after')
    assert report['state'] == 'complete' and report['scope'] == 'synthetic-disposable-owners'
    assert list(report['stages']) == list(CONVERSATION_STAGES)
    assert all(stage['state'] == 'complete' and stage['operation_id_expected'] for stage in report['stages'].values())
    assert report['entry']['companion'] == report['name'] and report['entry']['url'].startswith('https://')
    # One kill, then a resume of the same original job and operation identities.
    assert report['interruption']['signal'] == 'SIGKILL'
    assert report['interruption']['step_state_at_loss'] == 'dispatching'
    assert report['interruption']['resumed_operation_ids_equal'] is True
    assert [row['exit'] for row in report['worker_invocations']].count('killed') == 1
    assert report['worker_invocations'][-1]['state'] == 'complete'
    assert report['duplicate_effects'] == 0 and report['effects_applied'] == len(e2e.SERVICES)
    # The effect applied before the loss is observed, not dispatched again.
    assert report['stages']['conversation']['execute_calls'] == 1
    # Each consent is a measured wait, separate from hands-on time.
    assert set(report['consents']) == {'founder_identity_approval', 'human_pairing_consent',
                                       'provider_account_authorization', 'founder_membership_approval'}
    assert {row['reason'] for row in report['worker_invocations'] if row.get('state') == 'waiting'} == {
        'identity_authorization_required', 'human_contact_required', 'group_admission_pending'}
    admission = report['admission']
    assert admission['signing_wait_seconds'] == report['consents']['founder_membership_approval']['wait_seconds']
    assert admission['elapsed_seconds'] >= admission['signing_wait_seconds'] > 0
    assert report['retirement'] == {**report['retirement'], 'state': 'retired', 'remaining_owned': 0,
                                    'foreign_preserved': True}
    receipt = json.dumps(report)
    assert str(tmp_path) not in receipt and 'signer' not in receipt


def test_interruption_before_effect_dispatches_again_with_same_operation(tmp_path):
    report = e2e.run(tmp_path / 'state', timeout=120, interrupt='conversation', interrupt_at='before')
    assert report['state'] == 'complete' and report['duplicate_effects'] == 0
    assert report['interruption']['resumed_operation_ids_equal'] is True
    assert report['stages']['conversation']['execute_calls'] == 2
    dispatched = {row['operation_id'] for row in e2e.Fixture(tmp_path / 'state').journal('dispatches')
                  if row['stage'] == 'conversation'}
    assert dispatched == {report['stages']['conversation']['operation_id']}


def test_consent_delay_is_reported_as_wait_not_hands_on(tmp_path):
    report = e2e.run(tmp_path / 'state', timeout=120, interrupt=None, consent_delay=0.2)
    assert report['state'] == 'complete' and report['interruption'] is None
    for value in report['consents'].values():
        assert value['wait_seconds'] >= 0.2 > value['hands_on_seconds']
    assert report['consent_wait_seconds'] >= 0.8 > report['hands_on_seconds']


def test_forged_founder_approval_stops_identity_without_effect(tmp_path, capsys):
    fixture = e2e.Fixture.create(tmp_path / 'state')
    assert e2e.child(fixture.root, timeout=60, interrupt=None, interrupt_at='after') == 2
    assert json.loads(capsys.readouterr().out)['result']['reason'] == 'identity_authorization_required'
    request = being_seed._read(fixture.root / 'consents' / 'founder_identity_approval.request.json')
    forged = e2e.Ed25519PrivateKey.generate().sign(e2e._canonical(request['intent']))
    being_seed._write(fixture.root / 'consents' / 'founder_identity_approval.approval.json',
                      dict(intent=request['intent'], signature=e2e._b64(forged)))
    assert e2e.child(fixture.root, timeout=60, interrupt=None, interrupt_at='after') == 3
    assert json.loads(capsys.readouterr().out)['result']['state'] == 'attention-required'
    assert fixture.record('identity') is None
    assert JobStore(fixture.root / 'jobs')._load(fixture.plan['name'])['steps']['identity']['state'] == 'dispatching'


def test_retirement_refuses_a_record_it_does_not_own(tmp_path):
    fixture = e2e.Fixture.create(tmp_path / 'state')
    path = fixture.root / 'services' / 'home' / (fixture.plan['name'] + '.json')
    being_seed._write(path, dict(name=fixture.plan['name'], marker='foreign', operation_id='x'))
    before = path.read_bytes()
    with pytest.raises(OnboardingError, match='existing_identity_conflict'):
        e2e.DisposableBackend(fixture).retire()
    assert path.read_bytes() == before


def test_disposable_name_is_required(tmp_path):
    with pytest.raises(e2e.QualificationError):
        e2e.Fixture.create(tmp_path / 'state', name='eko')


def test_command_line_run_retires_and_removes_temporary_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('TMPDIR', str(tmp_path))
    started = time.monotonic()
    assert e2e.main(['--timeout', '60']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['state'] == 'complete' and report['retirement']['state'] == 'retired'
    assert report['total_elapsed_seconds'] <= time.monotonic() - started
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('argv', [
    ['--test-identity'],
    ['--home-release', '/nonexistent.tar', '--home-release-sha256', 'a' * 64],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--home-release', '/home.tar', '--home-release-sha256', 'c' * 64],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--guest-packages', '/manifest.json'],
])
def test_actual_identity_home_and_packages_need_their_complete_isolated_selection(argv):
    with pytest.raises(SystemExit) as stopped:
        e2e.main(argv)
    assert stopped.value.code == 2


def test_synthetic_run_reports_the_stages_it_does_not_establish(tmp_path):
    report = e2e.run(tmp_path / 'state', timeout=120, interrupt=None)
    assert set(report['stage_modes'].values()) == {'synthetic'}
    assert report['identity_custody'] == 'synthetic' and report['home'] == 'synthetic'
    assert {'native-identity-ceremony', 'home-deployment', 'matrix-native-admission-and-group-roster',
            'human-device-acceptance'} <= set(report['not_established'])
