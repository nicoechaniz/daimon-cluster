"""Signed group selection and retained directed-enrollment verification.

Group trust comes from the owner-signed shared selection, without pair grants.
Historical directed repair retains its exact qualified native tool. Body custody
and private route material remain in the receiver in both cases.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sqlite3
import time
import types
import uuid
from contextlib import closing
from pathlib import Path

from . import being_seed, onboarding_release
from .onboarding import OnboardingError, digest, private_directory

TOOL_SHA256 = 'd1f67e40bbc8c08eff0e0f96354e107d2f8219b258c661b81b9e98a60565c03c'
TOOL_MODULE = 'onboarding_peer_native.py'
TOOL_COMMIT = '63968130294c4db6eac51a94800a837f2c10bad5'


def visibility_migration_request(request: dict, *, allow_capability_bootstrap: bool = False) -> None:
    """Keep one request contract for admitted targets and native Source."""
    try:
        if (not isinstance(request, dict)
                or set(request) - ({'capability_bootstrap'} if allow_capability_bootstrap else set()) != {
                    'operation_id', 'runtime_sha256', 'origin', 'group'}
                or 'capability_bootstrap' in request and not isinstance(request['capability_bootstrap'], dict)
                or str(uuid.UUID(request['operation_id'])) != request['operation_id']
                or not isinstance(request['group'], dict)):
            raise ValueError
    except (ValueError, TypeError, AttributeError, KeyError):
        raise OnboardingError('native_code_update_migration_binding_required') from None


def migrate_published_catalogs(load_hosted, group: dict, expected: dict, *, snapshot, budget) -> int:
    """Use both original proof keys; finish preflight before any catalog DDL.

    The caller holds its existing native writer and has bound the runtime/origin.
    This neither publishes visibility nor changes an installation or policy.
    """
    from daimon_matrix.chat_host import application_view
    from daimon_matrix.native_egress import VISIBILITY_SCHEMA_VERSION
    if (expected.get('outbound_release') is not True
            or any(group.get(key) != expected.get(key) for key in (
                'selected', 'application_sha256', 'publication_sha256', 'installation_sha256'))):
        raise OnboardingError('native_code_update_migration_binding_changed')
    budget()
    hosted = load_hosted()
    view = application_view(hosted, Path(group['selected']['application']),
        Path(group['selected']['visibility']), catalog_mode='migrate')
    if view.egress.policy_digest != expected.get('policy_sha256'):
        raise OnboardingError('native_code_update_migration_binding_changed')
    for controller in (hosted.egress, view.egress):
        for catalog_id, catalog in controller._catalogs.items():
            budget()
            controller._preflight_migration(catalog.path, catalog_id)
    for controller in (hosted.egress, view.egress):
        budget()
        controller.migrate_registered_catalogs(version=VISIBILITY_SCHEMA_VERSION)
        controller.validate_registered_catalogs()
    if snapshot() != group:
        raise OnboardingError('native_code_update_migration_binding_changed')
    budget()
    return VISIBILITY_SCHEMA_VERSION


def native(code: Path, *, uid: int = 0):
    import importlib.metadata
    import sys
    from .onboarding_code_successor import sdk_parameters
    from .onboarding_sdk import MATRIX_COMMIT, verify
    # Entry points verify every installed wheel byte before importing Matrix.
    # The offline body has a pinned installation receipt, not VCS direct_url.
    # Host/source invocation instead retains the exact installed VCS guard.
    manifest = code / 'sdk/sdk.json'
    if manifest.exists():
        # The selected code was verified before this helper. Its explicit
        # successor pins the replacement wheel as well as the commit; legacy
        # code retains the fixed pin. Validating historical peer publication
        # must not reject an otherwise qualified SDK solely for being newer.
        parameters = sdk_parameters(code, uid=uid)
        sdk = verify(code, uid=uid, **parameters)
        prefix = Path(sys.prefix)
        receipt = json.loads(onboarding_release.regular(prefix.parent / 'installation.json', uid=os.geteuid()))
        expected = dict(schema='cluster-onboarding-sdk-installation/v1', sdk_digest=digest(sdk),
            matrix_commit=sdk['matrix_commit'], wheel_count=len(sdk['wheels']))
        if (prefix.name != 'venv'
                or prefix.parent.name != digest(sdk) or receipt != expected):
            raise OnboardingError('qualified_native_peer_sdk_required')
    else:
        if sdk_parameters(code, uid=uid):
            raise OnboardingError('qualified_native_peer_sdk_required')
        installed = json.loads(importlib.metadata.distribution('daimon-matrix').read_text('direct_url.json') or '{}')
        if installed.get('vcs_info', {}).get('commit_id') != MATRIX_COMMIT:
            raise OnboardingError('qualified_native_peer_sdk_required')
    path = code / 'clusterctl' / TOOL_MODULE
    raw = onboarding_release.regular(path, uid=uid)
    if hashlib.sha256(raw).hexdigest() != TOOL_SHA256:
        raise OnboardingError('qualified_native_peer_tool_required')
    module = types.ModuleType('qualified_onboarding_peer_native')
    module.__file__ = str(path)
    # Execute the verified bytes, never reopen a mutable path for importing.
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def root(target) -> Path:
    return target.root / 'peer'


def loaded(target):
    from daimon_matrix import runtime, native_egress
    def clock():
        return time.time_ns() // 1_000_000
    return runtime.load_runtime(target.package / 'runtime', 'runtime.json', target._reader,
        clock=clock, egress=native_egress.closed_visibility(clock=clock, catalog_mode='migrate'))


def identity(target) -> dict:
    tool = native(target.code, uid=target.code_uid)
    with target._runtime_writer():
        if target.observe()['phase'] != 'v8':
            raise OnboardingError('current_onboarding_target_required')
        return tool.public_identity(loaded(target), target.document_bundle())


def accept(target, packet: dict, *, expected_being: str) -> dict:
    tool = native(target.code, uid=target.code_uid)
    sender = tool.verify_identity(packet['sender_identity'])
    if sender.state.being_ref != expected_being or expected_being == target.document_bundle()['manifest']['being_ref']:
        raise OnboardingError('approved_onboarding_peer_required')
    directory = private_directory(root(target), create=True)
    with target._runtime_writer():
        if target.observe()['phase'] not in {'v8', 'peer-published'}:
            raise OnboardingError('current_onboarding_target_required')
        # The native receiver verifies both Body signatures and the shared graph
        # before publishing. Its persisted proposals recover every lost ACK.
        response = tool.accept(loaded(target), target.package / 'runtime',
                               bytes(target._reader()), packet, directory, additional_link=True)
        observed = target.observe()
        if observed['phase'] != 'v8':
            raise OnboardingError('native_onboarding_peer_incomplete')
        return json.loads(onboarding_release.regular(response, uid=os.geteuid()))


def _authority_selections(target, tool, identity, known):
    """Verify the bounded owner-signed selection chain from the original peer."""
    from daimon_matrix.operator_messaging import known_peer_successor
    path = root(target) / 'authority-successor.json'
    packets = []
    seen = set()
    while path.exists():
        packet = json.loads(onboarding_release.regular(path, uid=os.geteuid()))
        tool.verify_document(identity, packet['document'], packet['binding'])
        packet_hash = digest(packet)
        if packet_hash in seen or len(packets) >= 256:
            raise OnboardingError('onboarding_peer_successor_conflict')
        seen.add(packet_hash)
        packets.append(packet)
        previous = packet['document'].get('previous_selection_sha256')
        if previous is None:
            break
        import re
        if not isinstance(previous, str) or re.fullmatch('[0-9a-f]{64}', previous) is None:
            raise OnboardingError('onboarding_peer_successor_conflict')
        path = root(target) / ('authority-successor-' + previous + '.json')
        if not path.exists() or digest(json.loads(onboarding_release.regular(path, uid=os.geteuid()))) != previous:
            raise OnboardingError('onboarding_peer_successor_conflict')
    prior = copy.deepcopy(known)
    authority = None
    for packet in reversed(packets):
        prior = copy.deepcopy(known)
        document = packet['document']
        known, authority = known_peer_successor(known, document['authority'], document['authority_history'])
    return known, prior, authority, packets[0] if packets else None


def additional_bundle(target, expected: dict, local_identity: dict) -> dict:
    """Accept only exact owner-signed additional peers; preserve the base body."""
    path = root(target) / 'additional-links.json'
    if not path.exists():
        return expected
    tool = native(target.code, uid=target.code_uid)
    packet = json.loads(onboarding_release.regular(path, uid=os.geteuid()))
    document = packet['document']
    tool.verify_document(local_identity, document, packet['binding'])
    if (set(document) != {'schema', 'before_sha256', 'peers'}
            or document['schema'] != 'cluster-onboarding-additional-peers/v1'
            or document['before_sha256'] != digest(expected)
            or not isinstance(document['peers'], list) or not 1 <= len(document['peers']) <= 16):
        raise OnboardingError('approved_onboarding_peer_required')
    selected = copy.deepcopy(expected)
    import re
    import uuid
    from daimon_matrix.messaging_config import _read_publication
    used_sockets = {'matrix.sock', 'peer.sock'}
    for row in document['peers']:
        if set(row) != {'identity', 'link_id', 'directory', 'visibility', 'socket', 'application_sha256'}:
            raise OnboardingError('approved_onboarding_peer_required')
        link = str(uuid.UUID(row['link_id']))
        directory = target.root / 'additional-peers' / link
        if (row['directory'] != str(directory / 'application')
                or row['visibility'] != str(directory / 'visibility/installation.json')
                or not isinstance(row['socket'], str)
                or re.fullmatch(r'[a-z0-9_-]{1,19}\.sock', row['socket']) is None
                or row['socket'] in used_sockets):
            raise OnboardingError('approved_onboarding_peer_required')
        used_sockets.add(row['socket'])
        authority = tool.verify_identity(row['identity'])
        if authority.state.being_ref == expected['manifest']['being_ref']:
            raise OnboardingError('approved_onboarding_peer_required')
        peers = selected['sources']['known_beings']
        if any(peer['manifest']['being_ref'] == authority.state.being_ref for peer in peers):
            raise OnboardingError('approved_onboarding_peer_required')
        peers.append(tool.known_peer(row['identity']['document'], authority, [], link))
        refs = selected['relationships']['known_being_refs']
        refs.append(authority.state.being_ref)
        refs.sort()
        application, _ = _read_publication(Path(row['directory']),
            lambda value, binding: tool.verify_document(local_identity, value, binding))
        if digest(application) != row['application_sha256']:
            raise OnboardingError('approved_onboarding_peer_required')
    return selected


def additional_applications(target) -> list[dict]:
    """Called only after Target.observe authenticates the exact selection."""
    path = root(target) / 'additional-links.json'
    if not path.exists():
        return []
    packet = json.loads(onboarding_release.regular(path, uid=os.geteuid()))
    return packet['document']['peers']


def group_application(target, hosted):
    return approved_group_application(hosted, target.root / 'tribe')


def approved_group_application(hosted, group_root: Path):
    """Select one owner-approved group, retaining pair enrollment as history.

    This is a default application selection, not new identity or membership.
    Native Matrix validates the publication, membership and transport after this
    selector; old bootstrap apps are not started when their grants have ended.
    """
    from daimon_matrix.messaging_config import verify_binding
    return _approved_group(group_root, lambda value, binding:
        verify_binding(hosted, value, binding))


def republish_group_selection(hosted, group_root: Path, *, operation_id: str,
                              expected_selection_sha256: str,
                              peer_history: tuple[str, list[dict]] | None = None) -> dict:
    """Advance an existing group selector after its application republication.

    The previous selector is authenticated in its own historical epoch. The
    successor must be valid now and preserve the selected group. An explicitly
    refreshed peer's verified history can only extend the signed old history.
    A retained exact operation recovers a lost reply without re-signing history.
    The caller holds the native runtime writer and keeps egress stopped.
    """
    import re
    import uuid
    from daimon_matrix.messaging_config import (
        create_binding, read_publication, verify_binding, verify_binding_within_history,
    )
    try:
        if (str(uuid.UUID(operation_id)) != operation_id
                or not isinstance(expected_selection_sha256, str)
                or re.fullmatch(r'[0-9a-f]{64}', expected_selection_sha256) is None):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise OnboardingError('onboarding_group_selection_operation_required') from None
    private_directory(group_root)
    with being_seed._locked(group_root):
        path = group_root / 'selection.json'
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION)
        operations = group_root / 'selection-operations'
        operation = operations / (operation_id + '.json')
        command = dict(operation_id=operation_id,
            expected_selection_sha256=expected_selection_sha256)
        if peer_history is not None:
            ref, epochs = peer_history
            command['peer_history_sha256'] = digest(dict(being_ref=ref, history=epochs))
        operation_limit = 2 * being_seed.MAX_SELECTION + being_seed.MAX_RECORD
        retained = (being_seed._read(operation, limit=operation_limit)
                    if operation.exists() else None)
        predecessor = before if retained is None else retained['before']
        if (digest(predecessor) != expected_selection_sha256
                or set(predecessor) != {'document', 'binding'}):
            raise OnboardingError('onboarding_group_selection_changed')
        verify_binding_within_history(hosted, predecessor['document'], predecessor['binding'])
        application, _ = read_publication(hosted, group_root / 'application')
        document = copy.deepcopy(predecessor['document'])
        document['application_sha256'] = digest(application)
        if peer_history is not None:
            previous_history = document.get('authority_history', {}).get(ref)
            if previous_history is None or epochs[:len(previous_history)] != previous_history:
                raise OnboardingError('approved_onboarding_group_history_conflict')
            document['authority_history'][ref] = copy.deepcopy(epochs)
        if retained is None:
            candidate = dict(document=document, binding=create_binding(hosted, document))
        else:
            if (retained.get('schema') != 'cluster-onboarding-group-republication/v1'
                    or retained['command'] != command
                    or retained['candidate']['document'] != document):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            candidate = retained['candidate']
        # This validates the actual new publication, group identity and current
        # owner signature before retaining an operation or replacing selection.
        if len(json.dumps(candidate, sort_keys=True).encode()) > being_seed.MAX_SELECTION:
            raise OnboardingError('onboarding_group_selection_too_large')
        _validate_group_packet(group_root, candidate,
            lambda value, binding: verify_binding(hosted, value, binding))
        if before not in (predecessor, candidate):
            raise OnboardingError('onboarding_group_selection_changed')
        private_directory(operations, create=True)
        if retained is None:
            being_seed._write(operation, dict(schema='cluster-onboarding-group-republication/v1',
                command=command, before=predecessor, candidate=candidate),
                limit=operation_limit)
        for directory in (operations, group_root):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if being_seed._read(path, limit=being_seed.MAX_SELECTION) not in (predecessor, candidate):
            raise OnboardingError('onboarding_group_selection_changed')
        if before != candidate:
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        else:
            descriptor = os.open(group_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return dict(status='selected', selection_sha256=digest(candidate),
            application_sha256=document['application_sha256'], receiving_readiness='unobserved')


def select_rebuilt_tribe_application(hosted, group_root: Path, *, operation_id: str,
                                     expected_selection_sha256: str) -> dict:
    """Select the v4 generation Matrix's rebuild published in place of v3.

    Run after `operator_messaging.rebuild_tribe_application`, under the same
    runtime writer with the unit stopped. The previous selector is
    authenticated in its own historical epoch and must pin the rebuilt
    application's predecessor; the new selector keeps tribe, directory,
    visibility and socket and pins the v4 application. A retained exact
    operation recovers a lost reply. Rollback restores the retained previous
    selector together with the v3 publication.
    """
    import re
    import uuid
    from daimon_matrix.messaging_config import (
        create_binding, read_document, read_publication, verify_binding,
        verify_binding_within_history,
    )
    try:
        if (str(uuid.UUID(operation_id)) != operation_id
                or not isinstance(expected_selection_sha256, str)
                or re.fullmatch(r'[0-9a-f]{64}', expected_selection_sha256) is None):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise OnboardingError('onboarding_group_selection_operation_required') from None
    private_directory(group_root)
    with being_seed._locked(group_root):
        path = group_root / 'selection.json'
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION)
        operations = group_root / 'selection-operations'
        operation = operations / (operation_id + '.json')
        command = dict(operation_id=operation_id,
            expected_selection_sha256=expected_selection_sha256)
        operation_limit = 2 * being_seed.MAX_SELECTION + being_seed.MAX_RECORD
        retained = (being_seed._read(operation, limit=operation_limit)
                    if operation.exists() else None)
        predecessor = before if retained is None else retained['before']
        if (digest(predecessor) != expected_selection_sha256
                or set(predecessor) != {'document', 'binding'}):
            raise OnboardingError('onboarding_group_selection_changed')
        verify_binding_within_history(hosted, predecessor['document'], predecessor['binding'])
        previous = predecessor['document']
        if previous.get('schema') not in {'cluster-onboarding-group-selection/v1',
                                          'cluster-onboarding-group-selection/v2'}:
            raise OnboardingError('onboarding_group_selection_changed')
        application, _ = read_publication(hosted, group_root / 'application')
        publication = read_document(group_root / 'application' / 'publication.json')
        if (application.get('schema') != TRIBE_APPLICATION_SCHEMA
                or application['archive']['predecessor_sha256'] != previous['application_sha256']
                or publication['body']['predecessor_sha256'] != previous['application_sha256']):
            raise OnboardingError('onboarding_tribe_rebuild_required')
        document = dict(schema=TRIBE_SELECTION_SCHEMA, tribe_ref=previous['tribe_ref'],
            directory=previous['directory'], visibility=previous['visibility'],
            socket=previous['socket'], application_sha256=digest(application))
        if retained is None:
            candidate = dict(document=document, binding=create_binding(hosted, document))
        else:
            if (retained.get('schema') != 'cluster-onboarding-tribe-rebuild-selection/v1'
                    or retained['command'] != command
                    or retained['candidate']['document'] != document):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            candidate = retained['candidate']
        _validate_group_packet(group_root, candidate,
            lambda value, binding: verify_binding(hosted, value, binding))
        if before not in (predecessor, candidate):
            raise OnboardingError('onboarding_group_selection_changed')
        private_directory(operations, create=True)
        if retained is None:
            being_seed._write(operation, dict(schema='cluster-onboarding-tribe-rebuild-selection/v1',
                command=command, before=predecessor, candidate=candidate),
                limit=operation_limit)
        for directory in (operations, group_root):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if before != candidate:
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        return dict(schema='cluster-onboarding-group-selection-result/v1',
            status='selected', operation_id=operation_id, selection_sha256=digest(candidate),
            application_sha256=document['application_sha256'], receiving_readiness='unobserved')


def select_switched_tribe_application(hosted, group_root: Path, *, operation_id: str,
                                      expected_selection_sha256: str) -> dict:
    """Re-pin a v3 selector after the integrating-role switch of its v4 application.

    Matrix `configure_group_mailbox` on a v4 tribe application publishes one
    signed successor that differs from the selected application only in its
    mailbox `listen`, `sequence_floor` or `echo`, or in `routes` that keep every
    address routed before (specs/tribe-membership.md §6.3). Run under the runtime writer with the unit stopped, after that
    switch. The previous v3 selector is authenticated within its history and
    must pin exactly the successor's retained predecessor; everything else in
    the selector is kept. A retained exact operation recovers a lost reply.
    """
    import re
    import uuid
    from daimon_matrix.messaging_config import (
        create_binding, read_document, read_publication, verify_binding,
        verify_binding_within_history,
    )
    try:
        if (str(uuid.UUID(operation_id)) != operation_id
                or not isinstance(expected_selection_sha256, str)
                or re.fullmatch(r'[0-9a-f]{64}', expected_selection_sha256) is None):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise OnboardingError('onboarding_group_selection_operation_required') from None
    private_directory(group_root)
    with being_seed._locked(group_root):
        path = group_root / 'selection.json'
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION)
        operations = group_root / 'selection-operations'
        operation = operations / (operation_id + '.json')
        command = dict(operation_id=operation_id,
            expected_selection_sha256=expected_selection_sha256)
        operation_limit = 2 * being_seed.MAX_SELECTION + being_seed.MAX_RECORD
        retained = (being_seed._read(operation, limit=operation_limit)
                    if operation.exists() else None)
        predecessor = before if retained is None else retained['before']
        if (digest(predecessor) != expected_selection_sha256
                or set(predecessor) != {'document', 'binding'}):
            raise OnboardingError('onboarding_group_selection_changed')
        verify_binding_within_history(hosted, predecessor['document'], predecessor['binding'])
        previous = predecessor['document']
        if previous.get('schema') != TRIBE_SELECTION_SCHEMA:
            raise OnboardingError('onboarding_group_selection_changed')
        application, metadata = read_publication(hosted, group_root / 'application')
        publication = read_document(group_root / 'application' / 'publication.json')
        prior = read_document(Path(metadata) / 'predecessor.json')
        switchable = {'listen', 'sequence_floor', 'echo', 'routes'}
        routed = [row['address'] for row in application['mailbox'].get('routes', [])]
        if (application.get('schema') != TRIBE_APPLICATION_SCHEMA
                or publication['body']['predecessor_sha256'] != previous['application_sha256']
                or digest(prior) != previous['application_sha256']
                or {k: v for k, v in application.items() if k != 'mailbox'}
                    != {k: v for k, v in prior.items() if k != 'mailbox'}
                or any(application['mailbox'].get(key) != prior['mailbox'].get(key)
                       for key in set(application['mailbox']) | set(prior['mailbox'])
                       if key not in switchable)
                or len(set(routed)) != len(routed)
                or not {row['address'] for row in prior['mailbox'].get('routes', [])} <= set(routed)):
            raise OnboardingError('onboarding_tribe_role_switch_required')
        document = dict(previous, application_sha256=digest(application))
        if retained is None:
            candidate = dict(document=document, binding=create_binding(hosted, document))
        else:
            if (retained.get('schema') != 'cluster-onboarding-tribe-role-switch-selection/v1'
                    or retained['command'] != command
                    or retained['candidate']['document'] != document):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            candidate = retained['candidate']
        _validate_group_packet(group_root, candidate,
            lambda value, binding: verify_binding(hosted, value, binding))
        if before not in (predecessor, candidate):
            raise OnboardingError('onboarding_group_selection_changed')
        private_directory(operations, create=True)
        if retained is None:
            being_seed._write(operation, dict(schema='cluster-onboarding-tribe-role-switch-selection/v1',
                command=command, before=predecessor, candidate=candidate), limit=operation_limit)
        for directory in (operations, group_root):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if before != candidate:
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        return dict(schema='cluster-onboarding-group-selection-result/v1',
            status='selected', operation_id=operation_id, selection_sha256=digest(candidate),
            application_sha256=document['application_sha256'], receiving_readiness='unobserved')


def select_new_tribe_application(hosted, group_root: Path, *, operation_id: str) -> dict:
    """Select a new being's directly prepared v4 tribe application.

    A being admitted after membership v2 has no v3 group application to
    rebuild: Matrix `operator_messaging.prepare` provisions its v4 tribe
    application (mailbox and steward-signed membership) in
    `group_root/application`. Run under the runtime writer with the unit
    stopped. There must be no previous selector; the new v3 selector pins the
    application only, so the admitted native daemon serves its mailbox at the
    next start. A retained exact operation recovers a lost reply.
    """
    import uuid
    from daimon_matrix.messaging_config import create_binding, read_publication, verify_binding
    try:
        if str(uuid.UUID(operation_id)) != operation_id:
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise OnboardingError('onboarding_group_selection_operation_required') from None
    private_directory(group_root)
    with being_seed._locked(group_root):
        path = group_root / 'selection.json'
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION) if path.exists() else None
        operations = group_root / 'selection-operations'
        operation = operations / (operation_id + '.json')
        operation_limit = being_seed.MAX_SELECTION + being_seed.MAX_RECORD
        retained = being_seed._read(operation, limit=operation_limit) if operation.exists() else None
        application, _ = read_publication(hosted, group_root / 'application')
        if application.get('schema') != TRIBE_APPLICATION_SCHEMA or 'archive' in application:
            # A rebuilt application has a predecessor: select_rebuilt_tribe_application.
            raise OnboardingError('onboarding_new_tribe_application_required')
        document = dict(schema=TRIBE_SELECTION_SCHEMA, tribe_ref=application['tribe']['tribe_ref'],
            directory=str(group_root / 'application'),
            visibility=str(group_root / 'visibility' / 'installation.json'),
            socket='tribe.sock', application_sha256=digest(application))
        command = dict(operation_id=operation_id, application_sha256=document['application_sha256'])
        if retained is None:
            candidate = dict(document=document, binding=create_binding(hosted, document))
        else:
            if (retained.get('schema') != 'cluster-onboarding-tribe-new-selection/v1'
                    or retained.get('command') != command
                    or retained['candidate']['document'] != document):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            candidate = retained['candidate']
        _validate_group_packet(group_root, candidate,
            lambda value, binding: verify_binding(hosted, value, binding))
        if before not in (None, candidate):
            raise OnboardingError('onboarding_group_selection_changed')
        private_directory(operations, create=True)
        if retained is None:
            being_seed._write(operation, dict(schema='cluster-onboarding-tribe-new-selection/v1',
                command=command, candidate=candidate), limit=operation_limit)
        for directory in (operations, group_root):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if before != candidate:
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        return dict(schema='cluster-onboarding-group-selection-result/v1',
            status='selected', operation_id=operation_id, selection_sha256=digest(candidate),
            application_sha256=document['application_sha256'], receiving_readiness='unobserved')


def _approved_group(group_root: Path, verify):
    packet = _approved_group_packet(group_root, verify)
    return None if packet is None else packet[0]


def _approved_group_packet(group_root: Path, verify):
    path = group_root / 'selection.json'
    if not path.exists():
        return None
    packet = json.loads(onboarding_release.regular(path, uid=os.geteuid()))
    return _validate_group_packet(group_root, packet, verify)


# Matrix tribe membership v2 (specs/tribe-membership.md): a rebuilt tribe
# application is dm.messaging.application/v4. Its selector pins the application
# only; members and their authorities are adopted by the mailbox itself, so it
# carries no per-peer authority history.
TRIBE_APPLICATION_SCHEMA = 'dm.messaging.application/v4'
TRIBE_SELECTION_SCHEMA = 'cluster-onboarding-group-selection/v3'


def _validate_group_packet(group_root: Path, packet: dict, verify):
    from daimon_matrix.messaging_config import APPLICATION_SCHEMA_V3, _read_publication
    if set(packet) != {'document', 'binding'}:
        raise OnboardingError('approved_onboarding_group_required')
    document = packet['document']
    verify(document, packet['binding'])
    directory = group_root / 'application'
    visibility = group_root / 'visibility' / 'installation.json'
    fields = {'schema', 'tribe_ref', 'directory', 'visibility', 'socket', 'application_sha256'}
    schema = document.get('schema')
    if schema == 'cluster-onboarding-group-selection/v2':
        fields.add('authority_history')
    if (set(document) != fields
            or schema not in {'cluster-onboarding-group-selection/v1', 'cluster-onboarding-group-selection/v2',
                              TRIBE_SELECTION_SCHEMA}
            or document['directory'] != str(directory)
            or document['visibility'] != str(visibility)
            or document['socket'] != 'tribe.sock'):
        raise OnboardingError('approved_onboarding_group_required')
    application, _ = _read_publication(directory, verify)
    if schema == TRIBE_SELECTION_SCHEMA:
        if (application['schema'] != TRIBE_APPLICATION_SCHEMA
                or application['tribe']['tribe_ref'] != document['tribe_ref']
                or digest(application) != document['application_sha256']):
            raise OnboardingError('approved_onboarding_group_required')
        return document, None
    if (application['schema'] != APPLICATION_SCHEMA_V3
            or application['tribe']['policy']['tribe_ref'] != document['tribe_ref']
            or digest(application) != document['application_sha256']):
        raise OnboardingError('approved_onboarding_group_required')
    histories = None
    if schema == 'cluster-onboarding-group-selection/v2':
        histories = _group_public_history(document, packet['binding'], application)
    return document, histories


def publish_group_selection(hosted, group_root: Path, *, operation_id: str,
                            expected_selection_sha256: str | None,
                            authority_history: dict) -> dict:
    """Owner-local CAS after application publication, under the runtime writer.

    This selects public authority/application pins only. It neither loads a
    visibility controller nor claims startup, receiving admission or delivery.
    The caller must keep senders fenced until the complete admission succeeds.
    """
    import re
    import uuid
    from daimon_matrix.messaging_config import (
        create_binding, read_application_authorities, read_publication, verify_binding,
    )
    try:
        if (str(uuid.UUID(operation_id)) != operation_id
                or expected_selection_sha256 is not None
                and re.fullmatch(r'[0-9a-f]{64}', expected_selection_sha256) is None):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise OnboardingError('onboarding_group_selection_operation_required') from None
    private_directory(group_root)
    def verify(document, binding):
        return verify_binding(hosted, document, binding)
    with being_seed._locked(group_root):
        application, _ = read_publication(hosted, group_root / 'application')
        document = dict(schema='cluster-onboarding-group-selection/v2',
            tribe_ref=application['tribe']['policy']['tribe_ref'],
            directory=str(group_root / 'application'),
            visibility=str(group_root / 'visibility/installation.json'), socket='tribe.sock',
            application_sha256=digest(application), authority_history=copy.deepcopy(authority_history))
        candidate = dict(document=document, binding=create_binding(hosted, document))
        if len(json.dumps(candidate, sort_keys=True).encode()) > being_seed.MAX_SELECTION:
            raise OnboardingError('onboarding_group_selection_too_large')
        # Validate before retaining anything, including the exact foreign Root
        # history map. The predecessor can legitimately pin the earlier app.
        _, histories = _validate_group_packet(group_root, candidate, verify)
        bundle = being_seed._read(hosted.state_root / 'runtime.json', limit=being_seed.MAX_SELECTION)
        current = read_application_authorities(hosted.state_root, 'runtime.json',
            group_root / 'application', at_ms=hosted.service.clock())
        _group_authorities_with_history(bundle, histories, current)
        path = group_root / 'selection.json'
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION) if path.exists() else None
        command = dict(operation_id=operation_id, expected_selection_sha256=expected_selection_sha256,
                       candidate_sha256=digest(candidate))
        operations = group_root / 'selection-operations'
        private_directory(operations, create=True)
        operation = operations / (operation_id + '.json')
        if operation.exists():
            retained = being_seed._read(operation, limit=2 * being_seed.MAX_SELECTION + being_seed.MAX_RECORD)
            if (set(retained) != {'schema', 'command', 'before', 'candidate'}
                    or retained['schema'] != 'cluster-onboarding-group-selection-operation/v1'
                    or retained['command'] != command or retained['candidate'] != candidate):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            predecessor = retained['before']
        else:
            predecessor = before
        if (None if predecessor is None else digest(predecessor)) != expected_selection_sha256:
            raise OnboardingError('onboarding_group_selection_changed')
        if predecessor is not None:
            if set(predecessor) != {'document', 'binding'}:
                raise OnboardingError('approved_onboarding_group_required')
            verify(predecessor['document'], predecessor['binding'])
            if predecessor['document']['tribe_ref'] != document['tribe_ref']:
                raise OnboardingError('onboarding_group_selection_changed')
        if not operation.exists():
            being_seed._write(operation, dict(schema='cluster-onboarding-group-selection-operation/v1',
                command=command, before=predecessor, candidate=candidate),
                limit=2 * being_seed.MAX_SELECTION + being_seed.MAX_RECORD)
        if before != predecessor and before != candidate:
            raise OnboardingError('onboarding_group_selection_changed')
        # A retry after a failed directory fsync must finish durability before
        # replacing the selector, even when the retained operation is readable.
        for directory in (operations, group_root):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        current_application, _ = read_publication(hosted, group_root / 'application')
        if digest(current_application) != document['application_sha256']:
            raise OnboardingError('onboarding_group_selection_changed')
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION) if path.exists() else None
        if before != predecessor and before != candidate:
            raise OnboardingError('onboarding_group_selection_changed')
        if before != candidate:
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        else:
            descriptor = os.open(group_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return dict(schema='cluster-onboarding-group-selection-result/v1',
            status='selected', operation_id=operation_id, selection_sha256=digest(candidate),
            application_sha256=document['application_sha256'], receiving_readiness='unobserved')


def _group_public_history(selection: dict, binding: dict, application: dict) -> dict:
    from daimon_matrix import operator_messaging
    reader = getattr(operator_messaging, 'public_authority_history', None)
    if not callable(reader):
        raise OnboardingError('onboarding_group_history_sdk_required')
    owner = binding['body']['being_ref']
    snapshots = {row['manifest']['being_ref']: row for row in application['authorities']
                 if row['manifest']['being_ref'] != owner}
    history = selection['authority_history']
    if not isinstance(history, dict) or set(history) != set(snapshots):
        raise OnboardingError('approved_onboarding_group_history_required')
    try:
        return {ref: reader(snapshot, history[ref]) for ref, snapshot in snapshots.items()}
    except (ValueError, KeyError, TypeError):
        raise OnboardingError('approved_onboarding_group_history_required') from None


def observed_group(target, bundle: dict, *, socket_root: Path | None = None) -> dict | None:
    """Read the body's signed group selection without opening another runtime.

    Called after ordinary receiving identity validation. It proves selection,
    not a model read or delivery, and never reconstructs archived pair routes.
    """
    selected = _group_selection_from_bundle(target.root / 'tribe', bundle)
    if selected is None:
        return None
    return dict(tribe_ref=selected['tribe_ref'], application=selected['directory'],
        visibility=selected['visibility'], socket=str((target.package / 'runtime'
            if socket_root is None else socket_root) / selected['socket']),
        channel_id='tribe')


def _group_selection_from_bundle(directory: Path, bundle: dict) -> dict | None:
    packet = _group_selection_packet_from_bundle(directory, bundle)
    return None if packet is None else packet[0]


def _group_selection_packet_from_bundle(directory: Path, bundle: dict):
    """Verify the fixed receiving selector before opening private runtime state."""
    import time
    from daimon_matrix.canonical import unb64url
    from daimon_matrix.operator_rebirth import authority_from_runtime_bundle
    from daimon_matrix.messaging_config import _public_identity, verify_public_binding
    if not (directory / 'selection.json').exists():
        return None
    authority = authority_from_runtime_bundle(bundle)
    identity = _public_identity(authority, bundle['local_origin'], bundle['runtime_id'],
        bundle['runtime_label'], time.time_ns() // 1000000)
    key = unb64url(authority.credentials[identity['credential_id']]['body']['signing_key']['public'])
    return _approved_group_packet(directory, lambda value, binding:
        verify_public_binding(identity, key, value, binding))


def approved_membership_authorities(group_root: Path, bundle: dict) -> dict:
    """Read retained verification context without reissuing it on Root changes."""
    import time
    from daimon_matrix.canonical import unb64url
    from daimon_matrix.messaging_config import _public_identity, verify_public_binding
    from daimon_matrix.operator_messaging import public_authority_history
    from daimon_matrix.operator_rebirth import AUTHORITY_SCHEMA, authority_from_runtime_bundle
    from .onboarding_group_admission import public_authorities

    path = group_root / 'membership-authorities.json'
    if not path.exists():
        return {}
    packet = json.loads(onboarding_release.regular(path, uid=os.geteuid()))
    if set(packet) != {'document', 'binding'}:
        raise OnboardingError('approved_onboarding_membership_context_required')
    document = packet['document']
    own = authority_from_runtime_bundle(bundle)
    coordinates = (bundle['local_origin'], bundle['runtime_id'], bundle['runtime_label'],
        time.time_ns() // 1000000)
    identity = _public_identity(own, *coordinates)
    signer_epoch = own
    binding_body = packet['binding'].get('body', {})
    if binding_body.get('manifest_hash') != own.manifest.digest:
        # This record supplies verification keys. Current native membership
        # and the selected signed application still govern authorized effects.
        authority = dict(schema=AUTHORITY_SCHEMA, **{key: bundle[key] for key in (
            'manifest', 'control_artifacts', 'control_head', 'credentials', 'incarnations')})
        signer_epoch = public_authority_history(authority, bundle['authority_history']).select(binding_body)
        identity = _public_identity(signer_epoch, *coordinates)
    key = unb64url(signer_epoch.credentials[identity['credential_id']]['body']['signing_key']['public'])
    verify_public_binding(identity, key, document, packet['binding'])
    if (set(document) != {'schema', 'operation_id', 'tribe_ref', 'members', 'authority_closure'}
            or document['schema'] != 'cluster-onboarding-membership-authorities/v1'
            or not isinstance(document['tribe_ref'], str) or not 1 <= len(document['tribe_ref']) <= 256
            or not isinstance(document['members'], list)
            or any(not isinstance(ref, str) for ref in document['members'])
            or document['members'] != sorted(set(document['members']))
            or bundle['manifest']['being_ref'] not in document['members']
            or not set(document['members']) <= {bundle['manifest']['being_ref'], *document['authority_closure']}):
        raise OnboardingError('approved_onboarding_membership_context_required')
    import uuid
    if str(uuid.UUID(document['operation_id'])) != document['operation_id']:
        raise OnboardingError('approved_onboarding_membership_context_required')
    authorities = public_authorities(bundle, document['authority_closure'])
    return _group_authorities_with_history(bundle, authorities,
        {ref: authority.active for ref, authority in authorities.items()},
        allow_native_successor=True)


def retain_membership_authorities(hosted, group_root: Path, *, operation_id: str,
                                  tribe_ref: str, authority_closure: dict,
                                  expected_selection_sha256: str | None) -> dict:
    """Retain native-verified members under an existing exclusive owner writer.

    The caller's protected owner context supplies approval of the public roots.
    This signs neither a messaging application nor an outbound installation.
    """
    import uuid
    import re
    from daimon_matrix.messaging_config import create_binding
    from .onboarding_group_admission import public_authorities

    if (str(uuid.UUID(operation_id)) != operation_id
            or not isinstance(tribe_ref, str) or not 1 <= len(tribe_ref) <= 256
            or expected_selection_sha256 is not None and (
                not isinstance(expected_selection_sha256, str)
                or re.fullmatch('[0-9a-f]{64}', expected_selection_sha256) is None)):
        raise OnboardingError('approved_onboarding_membership_context_required')
    bundle = being_seed._read(hosted.state_root / 'runtime.json', limit=being_seed.MAX_SELECTION)
    authorities = public_authorities(bundle, authority_closure)
    _group_authorities_with_history(bundle, authorities,
        {ref: authority.active for ref, authority in authorities.items()})
    private_directory(group_root, create=True)
    path = group_root / 'membership-authorities.json'
    with being_seed._locked(group_root):
        before = being_seed._read(path, limit=being_seed.MAX_SELECTION) if path.exists() else None
        if before is not None:
            approved = approved_membership_authorities(group_root, bundle)
            # Verification history is retained even after a member leaves. It
            # verifies old events; current native membership still owns rights.
            if any(authority_closure.get(ref, row) != row and approved[ref] != authorities[ref]
                    and not _extends_group_authority(approved[ref], authorities[ref])
                    for ref, row in before['document']['authority_closure'].items()):
                raise OnboardingError('onboarding_group_membership_context_changed')
            authority_closure = {**before['document']['authority_closure'], **authority_closure}
            if before['document']['operation_id'] == operation_id:
                # The enclosing owner journal retains the same exact command.
                selected = before['document']
                if (selected['tribe_ref'] != tribe_ref
                        or any(authority_closure.get(ref) != row
                            for ref, row in selected['authority_closure'].items())):
                    raise OnboardingError('onboarding_group_membership_context_changed')
                return dict(membership_authorities_sha256=digest(before),
                    members=selected['members'])
        if (None if before is None else digest(before)) != expected_selection_sha256:
            raise OnboardingError('onboarding_group_membership_context_changed')
        relationships = hosted.service.relationships
        with relationships.store.authorization_view(at_ms=hosted.service.clock(),
                card_verifier=relationships.card_verifier, busy_timeout_ms=0) as view:
            tribe = view.tribes.get(tribe_ref)
            own = bundle['manifest']['being_ref']
            if tribe is None or tribe['state'] != 'active':
                raise OnboardingError('onboarding_group_membership_unobserved')
            members = sorted(ref for ref, row in tribe['memberships'].items() if row['state'] == 'active')
            if own not in members or not set(members) - {own} <= set(authority_closure):
                raise OnboardingError('onboarding_group_membership_unobserved')
            document = dict(schema='cluster-onboarding-membership-authorities/v1',
                operation_id=operation_id, tribe_ref=tribe_ref, members=members,
                authority_closure=copy.deepcopy(authority_closure))
            candidate = dict(document=document, binding=create_binding(hosted, document))
            being_seed._write(path, candidate, limit=being_seed.MAX_SELECTION)
        return dict(membership_authorities_sha256=digest(candidate), members=members)


def approved_group_authorities(runtime_root: Path, group_root: Path, bundle: dict) -> dict:
    """Recover the owner-approved group's Root closure without pair enrollment.

    Matrix verifies the selected signed publication against the current local
    bundle and preserves any already-known authority history. No peer discovery,
    native bundle mutation or private custody access is performed here.
    """
    membership = approved_membership_authorities(group_root, bundle)
    packet = _group_selection_packet_from_bundle(group_root, bundle)
    if packet is None:
        return membership
    selected, histories = packet
    if selected['schema'] == TRIBE_SELECTION_SCHEMA:
        # A rebuilt tribe application pins no peer authorities: the mailbox
        # adopts members and their authority from signed admissions.
        return membership
    import time
    from daimon_matrix.messaging_config import read_application_authorities
    current = read_application_authorities(runtime_root, 'runtime.json',
        Path(selected['directory']), at_ms=time.time_ns() // 1000000)
    group = _group_authorities_with_history(bundle, histories, current)
    return _merge_membership_and_group(membership, group)


def _merge_membership_and_group(membership: dict, group: dict) -> dict:
    from .onboarding_group_admission import merge_authorities

    # Keep the membership proof intact. Only its exact signed descendants in
    # the selected group may supersede its historical verification keys.
    retained = {
        ref: authority for ref, authority in membership.items()
        if not _extends_group_authority(authority, group.get(ref))
    }
    return merge_authorities(retained, group)


def _extends_group_authority(incumbent, candidate) -> bool:
    from daimon_matrix.authority_epochs import RootHistoryAuthority

    return (isinstance(incumbent, RootHistoryAuthority)
            and isinstance(candidate, RootHistoryAuthority)
            and len(incumbent.historical) < len(candidate.historical)
            and tuple(candidate.historical[:len(incumbent.historical) + 1])
                == (*incumbent.historical, incumbent.active)
            and tuple(candidate.successors[:len(incumbent.successors)])
                == tuple(incumbent.successors))


def republish_group_peer(runtime_root: Path, group_root: Path, reader, *,
                         operation_id: str, expected_selection_sha256: str,
                         authority: dict, history: list[dict]) -> dict:
    """Advance a selected group's peer and its existing native trust together."""
    from daimon_matrix import native_egress, runtime
    from daimon_matrix.canonical import unb64url
    from daimon_matrix.daemon import acquire_lock
    from daimon_matrix.messaging_config import (
        MessagingConfigError, _publication_metadata, _public_identity, config_digest,
        read_document, verify_public_binding,
    )
    from daimon_matrix.operator_messaging import (
        adopt_peer_authority, known_peer_successor, public_authority_history, republish,
    )
    from daimon_matrix.operator_rebirth import authority_from_runtime_bundle
    if str(uuid.UUID(operation_id)) != operation_id:
        raise OnboardingError('onboarding_group_selection_operation_required')
    successor = public_authority_history(authority, history)
    ref = successor.active.manifest.being_ref
    command = dict(expected_selection_sha256=expected_selection_sha256, being_ref=ref,
                   successor_sha256=digest(dict(authority=authority, history=history)))
    root = private_directory(group_root)
    lock = acquire_lock(runtime_root)
    password = bytearray()
    try:
        bundle = read_document(runtime_root / 'runtime.json')
        own = authority_from_runtime_bundle(bundle)
        local = bundle['local_origin']
        known = bundle['sources']['known_beings'] if bundle['sources'] else []
        if ref == own.manifest.being_ref:
            raise OnboardingError('onboarding_group_peer_requires_native_authority_writer')
        direct = next((row for row in known if row['manifest']['being_ref'] == ref), None)
        bundle_sha256 = config_digest(bundle)
        native_successor_sha256 = None
        if direct is not None:
            try:
                replacement, _ = known_peer_successor(direct, authority, history)
            except MessagingConfigError:
                raise OnboardingError('approved_onboarding_group_history_conflict') from None
            successor_bundle = copy.deepcopy(bundle)
            successor_bundle['sources']['known_beings'][known.index(direct)] = replacement
            native_successor_sha256 = config_digest(successor_bundle)
        def clock():
            return time.time_ns() // 1000000
        identity = _public_identity(own, local, bundle['runtime_id'], bundle['runtime_label'], clock())
        key = unb64url(own.credentials[identity['credential_id']]['body']['signing_key']['public'])
        def verify(value, binding):
            verify_public_binding(identity, key, value, binding)

        operations = root / 'selection-operations'
        operation = operations / (operation_id + '-peer.json')
        app_root = root / 'application'
        selected = being_seed._read(root / 'selection.json', limit=being_seed.MAX_SELECTION)
        current_publication = read_document(app_root / 'publication.json')
        if operation.exists():
            retained = being_seed._read(operation, limit=2 * being_seed.MAX_SELECTION)
            if (retained['schema'] != 'cluster-group-peer-republication/v1'
                    or retained['command'] != command
                    or bundle_sha256 not in (retained['runtime_sha256'], retained.get('native_successor_sha256'))
                    or retained.get('native_successor_sha256') != native_successor_sha256):
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            prior, publication = retained['selection'], retained['publication']
        else:
            prior, publication = selected, current_publication

        if digest(prior) != expected_selection_sha256:
            raise OnboardingError('onboarding_group_selection_changed')
        verify(prior['document'], prior['binding'])
        metadata = _publication_metadata(app_root, publication, verify)
        previous = read_document(metadata / 'application.json')
        verify(previous, read_document(metadata / 'binding.json'))
        if config_digest(previous) != publication['body']['application_sha256'] or (
                digest(previous) != prior['document']['application_sha256']):
            raise OnboardingError('onboarding_group_selection_changed')
        approved_group = _group_public_history(prior['document'], prior['binding'], previous)
        incumbent = approved_group.get(ref)
        if not _extends_group_authority(incumbent, successor):
            raise OnboardingError('approved_onboarding_group_history_conflict')
        if history[:len(prior['document']['authority_history'][ref])] != prior['document']['authority_history'][ref]:
            raise OnboardingError('approved_onboarding_group_history_conflict')
        current_meta = _publication_metadata(app_root, current_publication, verify)
        current = read_document(current_meta / 'application.json')
        verify(current, read_document(current_meta / 'binding.json'))
        expected = copy.deepcopy(previous)
        expected['authorities'] = [authority if row['manifest']['being_ref'] == ref else row
                                   for row in previous['authorities']]
        retired = {(item['embodiment_id'], item['body_ref'])
                   for item in authority['manifest']['embodiments'] if item['status'] == 'retired'}
        expected['roster'] = [row for row in previous['roster'] if row['being_ref'] != ref
                              or (row['embodiment_id'], row['body_ref']) not in retired]
        if current not in (previous, expected) or config_digest(current) != current_publication['body']['application_sha256']:
            raise OnboardingError('onboarding_group_selection_changed')
        if current == previous and selected != prior:
            raise OnboardingError('onboarding_group_selection_changed')
        membership = approved_membership_authorities(root, bundle)
        if direct is not None and bundle_sha256 == native_successor_sha256:
            approved_group[ref] = successor
        approved = _merge_membership_and_group(membership, approved_group)
        if not operation.exists():
            private_directory(operations, create=True)
            being_seed._write(operation, dict(schema='cluster-group-peer-republication/v1',
                command=command, runtime_sha256=bundle_sha256, selection=prior,
                publication=publication, **({'native_successor_sha256': native_successor_sha256}
                    if direct is not None else {})), limit=2 * being_seed.MAX_SELECTION)
            # A first operation also has to retain the new parent directory.
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        original_password = reader()
        password[:] = original_password
        if isinstance(original_password, bytearray):
            original_password[:] = b'\x00' * len(original_password)

        def load_hosted():
            return runtime.load_runtime(runtime_root, 'runtime.json', lambda: bytearray(password), clock=clock,
                relationship_authorities=approved,
                egress=native_egress.closed_visibility(clock=clock, catalog_mode='migrate'))

        hosted = load_hosted()
        if direct is not None and bundle_sha256 != native_successor_sha256:
            adopt_peer_authority(hosted, authority, history)
            bundle = read_document(runtime_root / 'runtime.json')
            if config_digest(bundle) != native_successor_sha256:
                raise OnboardingError('onboarding_group_selection_operation_conflict')
            approved[ref] = successor
            hosted = load_hosted()
        installation = root / 'visibility' / 'installation.json'
        publication_result = republish(hosted, app_root,
            installation=installation if installation.exists() else None,
            group_peer_successor=(authority, history))
        if publication_result['application_sha256'] != config_digest(expected):
            raise OnboardingError('onboarding_group_selection_changed')
        selection = republish_group_selection(hosted, root, operation_id=operation_id,
            expected_selection_sha256=expected_selection_sha256, peer_history=(ref, history))
        observed = approved_group_authorities(runtime_root, root, bundle)
        if observed.get(ref) != successor:
            raise OnboardingError('approved_onboarding_group_history_conflict')
        return {**selection, 'peer_manifest_revision': successor.active.manifest.value['revision']}
    finally:
        password[:] = b'\x00' * len(password)
        os.close(lock)


def _group_authorities_with_history(bundle: dict, histories: dict | None, current: dict,
                                    *, allow_native_successor: bool = False) -> dict:
    if histories is None:
        return current
    from daimon_matrix.operator_messaging import public_authority_history
    from daimon_matrix.operator_rebirth import AUTHORITY_SCHEMA
    # Known histories stay in their native bundle. Do not silently truncate or
    # replace an already accepted chain with another valid self-consistent one.
    if any(histories[ref].active != authority for ref, authority in current.items()):
        raise OnboardingError('approved_onboarding_group_history_conflict')
    result = {ref: histories[ref] for ref in current}
    known = bundle['sources']['known_beings'] if bundle['sources'] else []
    for row in known:
        ref = row['manifest']['being_ref']
        if ref not in histories:
            continue
        native = public_authority_history(dict(schema=AUTHORITY_SCHEMA, **{
            key: row[key] for key in ('manifest', 'control_artifacts', 'control_head',
                                     'credentials', 'incarnations')}), row['authority_history'])
        if allow_native_successor and _extends_group_authority(histories[ref], native):
            result[ref] = native
        elif histories[ref] != native:
            raise OnboardingError('approved_onboarding_group_history_conflict')
    return result


def _known_peer_descendant(known: dict, row: dict) -> bool:
    """Whether a runtime's adopted peer row exactly descends from the approved one.

    The row's own public authority and history must verify as a chain that
    extends the approved peer; nothing else is trusted from the row.
    """
    from daimon_matrix.operator_messaging import known_peer_successor
    from daimon_matrix.operator_rebirth import AUTHORITY_SCHEMA
    fields = ('manifest', 'control_artifacts', 'control_head', 'credentials', 'incarnations')
    if not isinstance(row, dict) or set(row) != {*fields, 'authority_history', 'ledger_filename'}:
        return False
    try:
        successor, _ = known_peer_successor(known,
            dict(schema=AUTHORITY_SCHEMA, **{key: row[key] for key in fields}), row['authority_history'])
    except Exception:
        return False
    return successor == row


def augmented(target, original: dict, bundle: dict) -> tuple[dict, bool]:
    """Verify only the exact native additive peer change, not a new identity.

    Current identity observation is separate from historical credential receipt.
    Read relationship evidence through SQLite's read-only URI. Observation does
    not acquire the runtime writer lock, initialize stores, or read an inbox.
    """
    tool = native(target.code, uid=target.code_uid)
    payload = json.loads(onboarding_release.regular(root(target) / 'accepted-private.json', uid=os.geteuid()))
    plan = payload['plan']
    identities = plan['identities']
    authorities = [tool.verify_identity(value) for value in identities]
    own, peer = identities[1]['document'], identities[0]['document']
    if (own['runtime_id'] != original['runtime_id'] or own['origin'] != original['local_origin']
            or own['authority']['manifest'] != original['manifest']
            or own['authority']['credentials'] != original['credentials']
            or own['authority']['incarnations'] != original['incarnations']
            or own['authority']['control_artifacts'] != original['control_artifacts']
            or own['authority']['control_head'] != original['control_head']
            or own['authority_history'] != original['authority_history']
            or authorities[0].state.being_ref == authorities[1].state.being_ref):
        raise OnboardingError('existing_onboarding_target_preserved')
    expected = copy.deepcopy(original)
    known = {key: value for key, value in peer['authority'].items() if key != 'schema'}
    # uuid validation prevents a peer plan from choosing a private path.
    import uuid
    uuid.UUID(plan['link_id'])
    known.update(authority_history=peer['authority_history'], ledger_filename='peer-' + plan['link_id'] + '.sqlite')
    if expected['sources'] is None:
        expected['sources'] = dict(cas_filename='sources.sqlite3', known_beings=[])
    peers = expected['sources']['known_beings']
    successor_path = root(target) / 'authority-successor.json'
    successor_authority = None
    prior_known = copy.deepcopy(known)
    pending = False
    if successor_path.exists():
        known, prior_known, successor_authority, selected = _authority_selections(
            target, tool, identities[1], known)
        succession = selected['document']
    matching = [row for row in peers if row['manifest']['being_ref'] == authorities[0].state.being_ref]
    if matching and matching != [known]:
        raise OnboardingError('existing_onboarding_target_preserved')
    if not matching:
        peers.append(known)
    if expected['relationships'] is None:
        expected['relationships'] = dict(store_filename='relationships.sqlite3', known_being_refs=[])
    refs = expected['relationships']['known_being_refs']
    if authorities[0].state.being_ref not in refs:
        refs.append(authorities[0].state.being_ref)
        refs.sort()
    expected = additional_bundle(target, expected, identities[1])
    runtime_sha256 = digest(bundle)
    comparison = bundle
    if bundle != expected and (target.root / 'tribe/selection.json').exists():
        # The live group can advance the already-known peer. The archived pair
        # remains evidence of the original approval, not another live selection.
        group = _group_selection_packet_from_bundle(target.root / 'tribe', bundle)
        if group is not None and group[1] is not None:
            from daimon_matrix.messaging_config import _read_publication
            from daimon_matrix.operator_messaging import known_peer_successor

            ref = authorities[0].state.being_ref
            history = group[0]['authority_history'].get(ref)
            if history is not None:
                application, _ = _read_publication(Path(group[0]['directory']), lambda *_: None)
                if digest(application) != group[0]['application_sha256']:
                    raise OnboardingError('onboarding_group_selection_changed')
                current = next(row for row in application['authorities'] if row['manifest']['being_ref'] == ref)
                successor, _ = known_peer_successor(known, current, history)
                actual = bundle['sources']['known_beings']
                if successor in actual:
                    comparison = copy.deepcopy(bundle)
                    comparison['sources']['known_beings'][actual.index(successor)] = known
        elif group is not None and group[0]['schema'] == TRIBE_SELECTION_SCHEMA:
            # A rebuilt v4 tribe application pins no peer authorities: the
            # mailbox adopts them itself. Accept only the runtime's own adopted
            # row when it is the exact self-certifying descendant of the peer
            # this archived pair approved.
            ref = authorities[0].state.being_ref
            actual = bundle['sources']['known_beings']
            rows = [index for index, row in enumerate(actual) if row['manifest']['being_ref'] == ref]
            if len(rows) == 1 and _known_peer_descendant(known, actual[rows[0]]):
                comparison = copy.deepcopy(bundle)
                comparison['sources']['known_beings'][rows[0]] = known
    if comparison != expected:
        prior = copy.deepcopy(expected)
        prior['sources']['known_beings'] = [prior_known if row['manifest']['being_ref'] == authorities[0].state.being_ref else row
            for row in prior['sources']['known_beings']]
        if successor_authority is None or comparison != prior:
            raise OnboardingError('existing_onboarding_target_preserved')
        pending = True
    from daimon_matrix.weave import verify_event
    from daimon_matrix.relationship_store import RelationshipView
    from daimon_matrix.runtime import verify_relationship_card_authority
    by_being = {authority.state.being_ref: authority for authority in authorities}
    events = payload['signed_events']
    if (len(events) != len(plan['events']) or any(
            {k: v for k, v in event.items() if k != 'signature'} !=
            {k: v for k, v in draft.items() if k != 'signature'}
            for event, draft in zip(events, plan['events'], strict=True))):
        raise OnboardingError('native_onboarding_peer_plan_conflict')
    signed = [*plan['prior_cards'], *events]
    for event in signed:
        verify_event(event, by_being[event['being_ref']])
    historical = RelationshipView(signed, at_ms=payload['signed_at_ms'],
        card_verifier=lambda card, at: verify_relationship_card_authority(card,
            by_being[card['being_ref']], at_ms=at))
    snapshot = historical.snapshot(plan['tribe_ref'])
    if len(snapshot.value['members']) != 2 or len(snapshot.value['grants']) != 2:
        raise OnboardingError('native_onboarding_peer_plan_conflict')
    complete = False
    store = target.package / 'runtime' / expected['relationships']['store_filename']
    if store.exists() and (root(target) / 'ready.json').exists():
        onboarding_release.regular(store, uid=os.geteuid())
        with closing(sqlite3.connect(store.as_uri() + '?mode=ro', uri=True)) as database:
            retained = [json.loads(row[0]) for row in database.execute('SELECT event_json FROM events')]
        complete = all(event in retained for event in signed)
        ready = json.loads(onboarding_release.regular(root(target) / 'ready.json', uid=os.geteuid()))
        application = root(target) / 'application'
        visibility = root(target) / 'visibility/installation.json'
        if (ready['link_id'] != plan['link_id'] or ready['app_directory'] != str(application)
                or ready['runtime_root'] != str(target.package / 'runtime')
                or ready['visibility_installation'] != str(visibility)):
            raise OnboardingError('native_onboarding_peer_plan_conflict')
        from daimon_matrix.messaging_config import _read_publication, verify_visibility_participant
        try:
            app, metadata = _read_publication(application,
                lambda value, binding: tool.verify_document(identities[1], value, binding))
        except ValueError:
            raise OnboardingError('native_onboarding_peer_plan_conflict') from None
        approved_authorities = [value['document']['authority'] for value in identities]
        if successor_authority is not None:
            approved_authorities[0] = succession['authority']
        if digest(app) != ready['application_sha256']:
            publication = json.loads(onboarding_release.regular(application / 'publication.json', uid=os.geteuid()))
            if successor_authority is None or publication['body']['predecessor_sha256'] != ready['application_sha256']:
                raise OnboardingError('native_onboarding_peer_plan_conflict')
            pending = True
        if app['authorities'] != approved_authorities:
            prior_authorities = [dict(schema='dm.operator.authority/v1', **{
                key: value for key, value in prior_known.items()
                if key not in {'authority_history', 'ledger_filename'}}), identities[1]['document']['authority']]
            if successor_authority is None or app['authorities'] != prior_authorities:
                raise OnboardingError('native_onboarding_peer_plan_conflict')
            approved_authorities = app['authorities']
            pending = True
        from urllib.parse import urlsplit
        endpoint = urlsplit(plan['endpoints'][1])
        rules = tool.policies(plan)
        if (app['listen'] != dict(host=endpoint.hostname, port=endpoint.port)
                or app['authorities'] != approved_authorities
                or app['relationship_events'] != signed
                or app['relationship_mode'] != dict(mode='shared', runtime_id=original['runtime_id'],
                    state_root=str(target.package / 'runtime'), store_filename=store.name)):
            raise OnboardingError('native_onboarding_peer_plan_conflict')
        for direction, actor, recipient in (('incoming', 0, 1), ('outgoing', 1, 0)):
            channel = app[direction]
            if (channel['channel_id'] != ('peer-in' if direction == 'incoming' else 'peer-out')
                    or channel['recipient_being_ref'] != authorities[recipient].state.being_ref
                    or channel['recipient_credential_id'] != rules[recipient]['peer_credential_id']
                    or channel['policy'] != rules[actor]):
                raise OnboardingError('native_onboarding_peer_plan_conflict')
            for phase in ('evidence', 'message'):
                route = channel['routes'][phase]
                name = f'{recipient}-{phase}.key'
                secret = tool.unb64url(payload['route_keys'][name], length=32)
                if route != dict(provider_ref=f"provider:link:{plan['link_id']}:{recipient}:{phase}",
                        route_ref=f"route:link:{plan['link_id']}:{recipient}:{phase}",
                        key_ref=f"key:link:{plan['link_id']}:{recipient}:{phase}", secret_file=name,
                        secret_sha256=hashlib.sha256(secret).hexdigest(),
                        endpoint=plan['endpoints'][recipient] + '/dm-messaging/v1/' + phase):
                    raise OnboardingError('native_onboarding_peer_plan_conflict')
        installed = json.loads(onboarding_release.regular(visibility, uid=os.geteuid()))
        document = installed['document']
        tool.verify_document(identities[1], document, installed['binding'])
        disclosure = tool.disclosures(plan)[1]
        beings = [authority.state.being_ref for authority in authorities]
        # The preserved ceremony pins audience and scope, while every participant
        # may sign a maintained presentation successor for that same disclosure.
        # Requiring its original bytes would prevent an admitted body restarting
        # after the SDK's two-party presentation update.
        from daimon_matrix.telegram_mirror import REPRESENTATIONS
        current = document['disclosure']
        expected_disclosure = copy.deepcopy(disclosure)
        expected_disclosure['destination']['representation'] = current['destination']['representation']
        expected_disclosure['issued_at_ms'] = current['issued_at_ms']
        acceptance = document['acceptance_set']
        bindings = acceptance['bindings']
        if document['application_sha256'] != digest(app):
            if successor_authority is None or document['application_sha256'] != ready['application_sha256']:
                raise OnboardingError('native_onboarding_peer_plan_conflict')
            pending = True
        if (document['runtime_id'] != original['runtime_id']
                or current != expected_disclosure
                or current['destination']['representation'] not in REPRESENTATIONS
                or type(current['issued_at_ms']) is not int
                or not disclosure['issued_at_ms'] <= current['issued_at_ms'] <= tool.now()
                or not isinstance(bindings, list) or len(bindings) != len(beings)
                or acceptance != dict(schema='dm.messaging.visibility-acceptance-set/v1',
                    disclosure_sha256=digest(current), bindings=bindings)
                or document['telegram_qualification'] != payload['telegram_qualification']
                or any(document['policy'][key] != current['destination'][key] for key in plan['destination'])
                or document['policy']['acceptance_digest'] != digest(acceptance)):
            raise OnboardingError('native_onboarding_peer_plan_conflict')
        for being, binding in zip(sorted(beings), bindings, strict=True):
            if binding['body']['being_ref'] != being:
                raise OnboardingError('native_onboarding_peer_plan_conflict')
            authority = successor_authority if being == beings[0] and successor_authority is not None else authorities[beings.index(being)]
            verify_visibility_participant(authority, being, current, binding, at_ms=tool.now())
        for actor in (0, 1):
            tool.verify_document(identities[actor], disclosure, payload['visibility_bindings'][actor][1])
        secrets = document['secrets']
        if secrets['telegram_token_file'] != 'telegram.token' or secrets['proof_key_file'] != 'proof.key':
            raise OnboardingError('native_onboarding_peer_plan_conflict')
        token = onboarding_release.regular(visibility.parent / 'telegram.token', uid=os.geteuid())
        proof = onboarding_release.regular(visibility.parent / 'proof.key', uid=os.geteuid())
        if (token != tool.unb64url(payload['telegram_token'])
                or hashlib.sha256(token).hexdigest() != secrets['telegram_token_sha256']
                or len(proof) != 32 or document['policy']['proof_key_id'] != 'sha256:' + hashlib.sha256(proof).hexdigest()):
            raise OnboardingError('native_onboarding_peer_plan_conflict')
    receipt = dict(schema='cluster-onboarding-peer-runtime-observation/v1', plan_digest=digest(target.plan),
        origin=bundle['local_origin'], runtime_sha256=runtime_sha256,
        credential_runtime_sha256=digest(original), link_id=plan['link_id'],
        peer_being_ref=authorities[0].state.being_ref)
    return receipt, complete and not pending


def adopt_authority(target, authority: dict, history: list, *, native_visibility: Path | None = None) -> dict:
    """Resume an existing signed link's successor, with no second ceremony."""
    from daimon_matrix.canonical import canonical_bytes
    from daimon_matrix.messaging_config import create_binding, config_digest, read_document
    from daimon_matrix.operator_messaging import (
        _reissue_installation, adopt_peer_authority, known_peer_successor, republish,
    )
    from daimon_matrix.keystore import _atomic_write

    tool = native(target.code, uid=target.code_uid)
    directory = private_directory(root(target))
    selected = directory / 'authority-successor.json'
    proposal = dict(authority=authority, authority_history=history)
    with target._runtime_writer():
        # Original receiving/custody checks remain in Target.observe, including
        # partial successor states that the same observer now reports unready.
        if target.observe()['phase'] not in {'v8', 'peer-published'}:
            raise OnboardingError('current_onboarding_target_required')
        runtime = loaded(target)
        being = authority['manifest']['being_ref']
        rows = target.document_bundle()['sources']['known_beings']
        previous = [row for row in rows if row['manifest']['being_ref'] == being]
        if len(previous) != 1:
            raise OnboardingError('approved_onboarding_peer_required')
        try:
            known_peer_successor(previous[0], authority, history)
        except Exception:
            raise OnboardingError('onboarding_peer_successor_conflict') from None
        if selected.exists():
            packet = read_document(selected)
            payload = packet['document']
            if {key: payload[key] for key in ('authority', 'authority_history')} != proposal:
                # A next selection may replace only a fully accepted generation.
                if target.observe()['phase'] != 'v8':
                    raise OnboardingError('onboarding_peer_successor_conflict')
                accepted = tool.authority_from_document(payload['authority'])
                if previous[0]['manifest'] != accepted.manifest.value:
                    raise OnboardingError('onboarding_peer_successor_conflict')
                packet_hash = config_digest(packet)
                archive = directory / ('authority-successor-' + packet_hash + '.json')
                if archive.exists() and read_document(archive) != packet:
                    raise OnboardingError('onboarding_peer_successor_conflict')
                _atomic_write(archive, canonical_bytes(packet))
                proposal['previous_selection_sha256'] = packet_hash
                _atomic_write(selected, canonical_bytes(dict(document=proposal,
                    binding=create_binding(runtime, proposal))))
        else:
            _atomic_write(selected, canonical_bytes(dict(document=proposal,
                binding=create_binding(runtime, proposal))))
        adopt_peer_authority(runtime, authority, history)
        current = loaded(target)
        if native_visibility is not None:
            _reissue_installation(current, native_visibility,
                application_sha256=config_digest(target.document_bundle()))
        result = republish(current, directory / 'application',
            installation=directory / 'visibility/installation.json', peer_being_refs=[being])
        ready_path = directory / 'ready.json'
        ready = read_document(ready_path)
        ready['application_sha256'] = result['application_sha256']
        _atomic_write(ready_path, canonical_bytes(ready))
        observed = target.observe()
        if observed['phase'] != 'v8':
            raise OnboardingError('native_onboarding_peer_incomplete')
        receipt = dict(schema='cluster-onboarding-peer-authority-adoption/v1',
            plan_digest=digest(target.plan), peer_being_ref=being,
            manifest_hash=config_digest(authority['manifest']),
            manifest_revision=authority['manifest']['revision'],
            runtime_sha256=config_digest(target.document_bundle()),
            application_sha256=result['application_sha256'], status='current')
        _atomic_write(directory / 'authority-adoption.json', canonical_bytes(dict(
            document=receipt, binding=create_binding(current, receipt))))
        return receipt


def main(argv=None) -> int:
    """Owner-local repair of one selected group's signed peer history."""
    import argparse
    import sys
    from daimon_matrix.daemon import _password_reader
    from .onboarding import refusal_diagnostic

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument('--runtime-root', type=Path, required=True)
    parser.add_argument('--group-root', type=Path, required=True)
    parser.add_argument('--password-fd', type=int, required=True)
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(being_seed.MAX_SELECTION + 1)
        request = json.loads(raw) if len(raw) <= being_seed.MAX_SELECTION else None
        if (args.password_fd < 3 or not isinstance(request, dict)
                or set(request) != {'operation_id', 'expected_selection_sha256', 'authority', 'history'}):
            raise OnboardingError('onboarding_group_selection_operation_required')
        result = republish_group_peer(args.runtime_root, args.group_root,
                                      _password_reader(args.password_fd), **request)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        print(json.dumps(refusal_diagnostic(error, stage='group-peer-republication')), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
