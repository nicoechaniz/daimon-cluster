"""Matrix tribe membership v2: the selector accepts a rebuilt v4 application."""
import json

import pytest

from clusterctl import onboarding_peer
from clusterctl.onboarding import OnboardingError, digest


def _application(tribe_ref='dm:tribe:v1:ours', schema='dm.messaging.application/v4'):
    return {'schema': schema, 'tribe': {'channel_id': 'tribe', 'tribe_ref': tribe_ref},
            'membership': {}, 'mailbox': {}, 'archive': {'predecessor_sha256': '0' * 64}}


def _packet(group_root, application, schema=onboarding_peer.TRIBE_SELECTION_SCHEMA, **extra):
    document = dict(schema=schema, tribe_ref='dm:tribe:v1:ours',
        directory=str(group_root / 'application'),
        visibility=str(group_root / 'visibility' / 'installation.json'),
        socket='tribe.sock', application_sha256=digest(application), **extra)
    return dict(document=document, binding={'signed': True})


@pytest.fixture
def published(monkeypatch):
    holder = {}

    def read(directory, verify):
        return holder['application'], directory

    import daimon_matrix.messaging_config as config
    monkeypatch.setattr(config, '_read_publication', read)
    return holder


def verify(document, binding):
    assert binding == {'signed': True}


def test_v3_selector_pins_a_rebuilt_v4_application(tmp_path, published):
    published['application'] = _application()
    packet = _packet(tmp_path, published['application'])
    document, histories = onboarding_peer._validate_group_packet(tmp_path, packet, verify)
    assert document['schema'] == 'cluster-onboarding-group-selection/v3'
    assert histories is None


@pytest.mark.parametrize('change', ['tribe', 'digest', 'old-selector', 'old-application', 'history'])
def test_mismatched_v4_selection_is_refused(tmp_path, published, change):
    application = _application()
    published['application'] = application
    packet = _packet(tmp_path, application)
    if change == 'tribe':
        published['application'] = _application(tribe_ref='dm:tribe:v1:other')
        packet = _packet(tmp_path, published['application'])
    elif change == 'digest':
        packet['document']['application_sha256'] = 'f' * 64
    elif change == 'old-selector':
        packet = _packet(tmp_path, application, schema='cluster-onboarding-group-selection/v1')
    elif change == 'old-application':
        published['application'] = _application(schema='dm.messaging.application/v3')
        packet = _packet(tmp_path, published['application'])
    else:
        packet = _packet(tmp_path, application, authority_history={})
    with pytest.raises(OnboardingError) as refused:
        onboarding_peer._validate_group_packet(tmp_path, packet, verify)
    assert str(refused.value) == 'approved_onboarding_group_required'


def test_rebuilt_selection_pins_no_peer_authorities(tmp_path, published, monkeypatch):
    published['application'] = _application()
    packet = _packet(tmp_path, published['application'])
    monkeypatch.setattr(onboarding_peer, 'approved_membership_authorities',
                        lambda group_root, bundle: {'member': 'kept'})
    monkeypatch.setattr(onboarding_peer, '_group_selection_packet_from_bundle',
                        lambda group_root, bundle: onboarding_peer._validate_group_packet(
                            group_root, packet, verify))
    assert onboarding_peer.approved_group_authorities(tmp_path, tmp_path, {}) == {'member': 'kept'}
    assert json.dumps(packet['document'], sort_keys=True)


def _new_being(tmp_path, monkeypatch, application):
    import daimon_matrix.messaging_config as config
    tmp_path.chmod(0o700)
    monkeypatch.setattr(config, 'read_publication', lambda hosted, directory: (application, directory))
    monkeypatch.setattr(config, '_read_publication', lambda directory, verify: (application, directory))
    monkeypatch.setattr(config, 'create_binding', lambda hosted, document: {'signed': True})
    monkeypatch.setattr(config, 'verify_binding', lambda hosted, document, binding: verify(document, binding))


def _prepared(tribe_ref='dm:tribe:v1:ours'):
    application = _application(tribe_ref)
    del application['archive']
    return application


def test_new_being_selects_its_prepared_v4_application(tmp_path, monkeypatch):
    import uuid
    application = _prepared()
    _new_being(tmp_path, monkeypatch, application)
    operation_id = str(uuid.uuid4())
    result = onboarding_peer.select_new_tribe_application(object(), tmp_path, operation_id=operation_id)
    assert result['status'] == 'selected'
    assert result['application_sha256'] == digest(application)
    selected = json.loads((tmp_path / 'selection.json').read_text())
    assert selected['document'] == dict(schema=onboarding_peer.TRIBE_SELECTION_SCHEMA,
        tribe_ref='dm:tribe:v1:ours', directory=str(tmp_path / 'application'),
        visibility=str(tmp_path / 'visibility' / 'installation.json'), socket='tribe.sock',
        application_sha256=digest(application))
    # A lost reply is recovered by the exact retained operation.
    again = onboarding_peer.select_new_tribe_application(object(), tmp_path, operation_id=operation_id)
    assert again == result
    # A second, different operation never replaces an existing selector.
    application['mailbox'] = {'changed': True}
    with pytest.raises(OnboardingError) as changed:
        onboarding_peer.select_new_tribe_application(object(), tmp_path, operation_id=str(uuid.uuid4()))
    assert str(changed.value) == 'onboarding_group_selection_changed'


@pytest.mark.parametrize('application', [_application(), _application(schema='dm.messaging.application/v3')])
def test_new_being_selection_refuses_a_rebuilt_or_old_application(tmp_path, monkeypatch, application):
    import uuid
    _new_being(tmp_path, monkeypatch, application)
    with pytest.raises(OnboardingError) as refused:
        onboarding_peer.select_new_tribe_application(object(), tmp_path, operation_id=str(uuid.uuid4()))
    assert str(refused.value) == 'onboarding_new_tribe_application_required'
    assert not (tmp_path / 'selection.json').exists()


def test_new_being_selection_needs_an_operation_id(tmp_path, monkeypatch):
    _new_being(tmp_path, monkeypatch, _prepared())
    with pytest.raises(OnboardingError) as refused:
        onboarding_peer.select_new_tribe_application(object(), tmp_path, operation_id='not-a-uuid')
    assert str(refused.value) == 'onboarding_group_selection_operation_required'


def _switch(tmp_path, monkeypatch, prior, successor, *, predecessor=None):
    """A selected v4 application and its role-switch successor publication."""
    import daimon_matrix.messaging_config as config
    tmp_path.chmod(0o700)
    metadata = tmp_path / 'application' / 'generation-switch'
    metadata.mkdir(parents=True)
    (metadata / 'predecessor.json').write_text(json.dumps(prior))
    (tmp_path / 'application' / 'publication.json').write_text(json.dumps(
        {'body': {'predecessor_sha256': predecessor or digest(prior)}}))
    selected = _packet(tmp_path, prior)
    (tmp_path / 'selection.json').write_text(json.dumps(selected))
    for path in (metadata / 'predecessor.json', tmp_path / 'application' / 'publication.json',
                 tmp_path / 'selection.json'):
        path.chmod(0o600)
    for path in (metadata, tmp_path / 'application'):
        path.chmod(0o700)
    monkeypatch.setattr(config, 'read_publication', lambda hosted, directory: (successor, metadata))
    monkeypatch.setattr(config, '_read_publication', lambda directory, verify: (successor, directory))
    monkeypatch.setattr(config, 'create_binding', lambda hosted, document: {'signed': True})
    monkeypatch.setattr(config, 'verify_binding', lambda hosted, document, binding: verify(document, binding))
    monkeypatch.setattr(config, 'verify_binding_within_history',
                        lambda hosted, document, binding: verify(document, binding))
    monkeypatch.setattr(config, 'read_document', lambda path: json.loads(path.read_text()))
    return digest(selected)


def _holder():
    application = _application()
    application['mailbox'] = {'address': 'sample@host-a', 'store': 'mailbox.sqlite',
                              'listen': {'host': 'intake.example', 'port': 8740}, 'sequence_floor': 10,
                              'routes': [{'address': 'other@host-b', 'endpoint': 'http://127.0.0.1:1/intake'}]}
    return application


def test_role_switch_repins_the_selector_and_recovers(tmp_path, monkeypatch):
    """specs/tribe-membership.md §6.3: one signed switch, the selector follows."""
    import copy
    import uuid
    prior = _holder()
    successor = copy.deepcopy(prior)
    # The being gained an address on another host, and a peer's endpoint moved.
    successor['mailbox'].update(listen={'host': '127.0.0.1', 'port': 8746}, sequence_floor=500, routes=[
        {'address': 'other@host-b', 'endpoint': 'http://127.0.0.1:2/intake'},
        {'address': 'sample@host-c', 'endpoint': 'http://127.0.0.1:3/intake'}])
    expected = _switch(tmp_path, monkeypatch, prior, successor)
    operation_id = str(uuid.uuid4())
    result = onboarding_peer.select_switched_tribe_application(
        object(), tmp_path, operation_id=operation_id, expected_selection_sha256=expected)
    assert result['status'] == 'selected'
    assert result['application_sha256'] == digest(successor)
    selected = json.loads((tmp_path / 'selection.json').read_text())
    assert selected['document'] == dict(_packet(tmp_path, prior)['document'],
                                        application_sha256=digest(successor))
    assert onboarding_peer.select_switched_tribe_application(
        object(), tmp_path, operation_id=operation_id, expected_selection_sha256=expected) == result


@pytest.mark.parametrize('change', ['address', 'store', 'membership', 'predecessor', 'old-schema',
                                    'dropped-route', 'repeated-route'])
def test_role_switch_refuses_anything_else(tmp_path, monkeypatch, change):
    import copy
    import uuid
    prior = _holder()
    successor = copy.deepcopy(prior)
    successor['mailbox']['listen'] = {'host': '127.0.0.1', 'port': 8746}
    predecessor = None
    if change == 'address':
        successor['mailbox']['address'] = 'other@host-a'
    elif change == 'store':
        successor['mailbox']['store'] = 'other.sqlite'
    elif change == 'membership':
        successor['membership'] = {'changed': True}
    elif change == 'predecessor':
        predecessor = 'f' * 64
    elif change == 'dropped-route':
        successor['mailbox']['routes'] = [dict(successor['mailbox']['routes'][0], address='sample@host-c')]
    elif change == 'repeated-route':
        successor['mailbox']['routes'] *= 2
    else:
        successor['schema'] = 'dm.messaging.application/v3'
    expected = _switch(tmp_path, monkeypatch, prior, successor, predecessor=predecessor)
    before = (tmp_path / 'selection.json').read_bytes()
    with pytest.raises(OnboardingError) as refused:
        onboarding_peer.select_switched_tribe_application(
            object(), tmp_path, operation_id=str(uuid.uuid4()), expected_selection_sha256=expected)
    assert str(refused.value) == 'onboarding_tribe_role_switch_required'
    assert (tmp_path / 'selection.json').read_bytes() == before
