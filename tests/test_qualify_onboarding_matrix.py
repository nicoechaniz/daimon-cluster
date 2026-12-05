"""The actual Matrix stage keeps its network, authority and founder inside the run."""
import json
from types import SimpleNamespace

import pytest

from clusterctl.onboarding import OnboardingError, digest
from tools import qualify_onboarding_e2e as e2e
from tools import qualify_onboarding_matrix as matrix


def test_firewall_admits_only_the_authority_port_and_forwards_nothing_off_the_bridge():
    rules = matrix._ruleset('qe2eabcdef', 47001)
    assert 'iifname "qe2eabcdef" ip daddr ' + matrix.GATEWAY + ' tcp dport 47001 accept' in rules
    assert 'iifname "qe2eabcdef" drop' in rules
    assert 'iifname "qe2eabcdef" oifname != "qe2eabcdef" drop' in rules
    assert 'oifname "qe2eabcdef" iifname != "qe2eabcdef" drop' in rules
    assert rules.startswith('table inet ' + matrix.TABLE + ' {')


@pytest.mark.parametrize('existing', ['link', 'table', 'route'])
def test_network_prepare_refuses_existing_objects_before_any_effect(monkeypatch, existing):
    calls = []
    def command(argv, *, text=None, check=True):
        calls.append(argv)
        if argv[:3] == ['ip', '-j', 'link']:
            return SimpleNamespace(stdout=json.dumps([{'ifname': 'qe2eabcdef' if existing == 'link' else 'lo'}]))
        if argv[:3] == ['nft', 'list', 'tables']:
            return SimpleNamespace(stdout='table inet ' + matrix.TABLE if existing == 'table' else 'table inet other')
        if argv[:4] == ['ip', '-j', '-4', 'route']:
            return SimpleNamespace(stdout=json.dumps([{'dst': '198.18.0.0/15' if existing == 'route' else '192.0.2.0/30'}]))
        raise AssertionError('mutation before refusal: ' + ' '.join(argv))
    monkeypatch.setattr(matrix, '_command', command)
    with pytest.raises(OnboardingError, match='qualification_matrix_network_preserved'):
        matrix.network_prepare(dict(bridge='qe2eabcdef', subnet=str(matrix.SUBNET), authority_port=47001))
    assert all(argv[0] in {'ip', 'nft'} and argv[1] in {'-j', 'list'} for argv in calls)


def test_network_prepare_installs_the_firewall_before_the_bridge(monkeypatch):
    calls = []
    def command(argv, *, text=None, check=True):
        calls.append(argv)
        if argv[:2] == ['ip', '-j']:
            return SimpleNamespace(stdout='[]')
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(matrix, '_command', command)
    matrix.network_prepare(dict(bridge='qe2eabcdef', subnet=str(matrix.SUBNET), authority_port=47001))
    effects = [argv for argv in calls if argv[:2] not in (['ip', '-j'], ['nft', 'list'])]
    assert effects[0] == ['nft', '-f', '-']
    assert effects[1] == ['ip', 'link', 'add', 'qe2eabcdef', 'type', 'bridge']


@pytest.mark.parametrize('bridge', ['itacabr0', 'qe2e', 'qe2eABCDEF', 'qe2eabcdef0'])
def test_network_refuses_a_bridge_it_does_not_name(bridge):
    with pytest.raises(OnboardingError, match='qualification_matrix_network_required'):
        matrix.network_remove(dict(bridge=bridge, subnet=str(matrix.SUBNET), authority_port=47001))


@pytest.mark.parametrize('change', [
    {'limits.instances': '4'}, {'limits.memory': '12GiB'}, {'limits.disk': '61GiB'}, {'restricted': 'false'},
    {'features.networks': 'false'}, {'restricted.devices.nic': 'managed'}, {'limits.disk': None},
])
def test_preflight_refuses_an_unbounded_project(tmp_path, change):
    config = {'limits.instances': '3', 'limits.memory': '10GiB', 'limits.disk': '60GiB', 'restricted': 'true',
              'features.networks': 'true', 'restricted.devices.nic': 'allow'}
    config.update(change)
    config = {key: value for key, value in config.items() if value is not None}
    class Run:
        project = 'qualify-e2e'
        def __call__(self, argv, **_options):
            return json.dumps({'config': config})
    with pytest.raises(OnboardingError, match='project_limits_required'):
        matrix.preflight(Run())


def test_group_policy_is_valid_and_binds_both_guest_owners_and_one_preparation(tmp_path):
    fixture = e2e.Fixture.create(tmp_path / 'state')
    entrant = fixture.plan
    founder = dict(entrant, name='qualify-e2e-f0f0f0f0')
    candidate = dict(code='/opt/candidate', digest='c' * 64)
    path = matrix.write_group(fixture.root, entrant=entrant, founder=founder,
                              tribe_ref='dm:tribe:v1:test', candidate=candidate)
    from clusterctl.onboarding_group_coordinator import configuration
    value = configuration(path)
    assert set(value['owners']) == {entrant['name'], founder['name']}
    assert all(row['profile'] == 'guest' and row['candidate'] == candidate for row in value['owners'].values())
    assert value['admissions'] == {}
    template = value['membership_preparations'][digest(entrant)]
    assert template['founder_owner'] == founder['name'] and template['participants'] == sorted(value['owners'])


@pytest.mark.parametrize('argv', [
    ['--test-matrix'],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--test-matrix', '--matrix-candidate', '/c', '--matrix-candidate-digest', 'c' * 64],
    ['--incus-project', 'qualify-e2e', '--pool', 'qualify-e2e', '--image', 'a' * 64, '--code', '/code',
     '--release-digest', 'b' * 64, '--test-identity', '--test-matrix'],
])
def test_actual_matrix_needs_identity_a_candidate_and_a_project(argv):
    with pytest.raises(SystemExit) as stopped:
        e2e.main(argv)
    assert stopped.value.code == 2
