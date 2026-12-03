"""The e2e identity stage uses per-run test custody through the ordinary owners.

The paired human decides through intake, the founder-signed instruction lets
the ordinary CustodyPolicy issue the grant, and the native genesis ceremony
runs against holders created inside the run's own state.
"""
import dataclasses
import os
import uuid

import pytest

from clusterctl import being_seed
from clusterctl.onboarding import OnboardingError, digest
from clusterctl.onboarding_custody import FirstCustody
from clusterctl.onboarding_host import HostBackend
from tests.test_onboarding_host import configured
from tools import qualify_onboarding_identity as identity


def selected(tmp_path, monkeypatch):
    config, value, incus, _ = configured(tmp_path)
    code = tmp_path / 'code'
    code.mkdir(mode=0o700)
    (code / 'inheritance.md').write_text('Qualification inheritance text.\n')
    monkeypatch.setattr('clusterctl.onboarding_release.verify', lambda *a, **kw: None)
    root = tmp_path / 'state'
    root.mkdir(mode=0o700)
    intake = root / 'intake'
    intake.mkdir(mode=0o700)
    being_seed.create(intake, dict(name=value['name'], label='Disposable', mode='new', soul='No memories.'),
                      owner=value['owner'], key=str(uuid.uuid4()))
    signed = []
    created = identity.create(root, name=value['name'], sign=lambda v: signed.append(v) or 'c2lnbmVk')
    host = HostBackend(dataclasses.replace(config, code=code), run=incus)
    return root, identity.backend(root, host), value, created, signed, incus


def test_test_custody_issues_grant_through_intake_and_policy_then_native_genesis(tmp_path, monkeypatch):
    root, backend, value, created, signed, incus = selected(tmp_path, monkeypatch)
    # Only test material, all inside the run's own private state.
    for path in identity.paths(root).values():
        assert path.is_relative_to(root)
    binding = being_seed._read(root / 'test-custody/authority/source-binding.json')
    assert binding['test'] is True and created['source_binding_digest'] == digest(binding)
    assert signed and signed[0]['source_binding_digest'] == digest(binding)
    review = identity.publish_review(backend, value)
    assert review['matrix_custody']['policy_digest'] == digest(being_seed._read(backend.config.custody_policy))
    # No decision and no grant: the actual identity stage waits, creating nothing.
    assert backend.observe(value, 'identity', 'op').reason == 'identity_authorization_required'
    with pytest.raises(OnboardingError, match='identity_authorization_required'):
        identity.issue_custody(backend, value)
    identity.human_decision(backend, value)
    identity.issue_custody(backend, value)
    ceremony = FirstCustody(backend.config.custody, backend.config.custody_grants)
    assert ceremony.authorize(value)
    grant = being_seed._read(backend.config.custody_grants / (value['name'] + '.json'))
    assert grant['source_binding_digest'] == created['source_binding_digest']
    assert grant['owner_instruction_digest'] == digest(backend._decision(value))
    receipt = ceremony.prepare(value, identity_mode='first')
    assert receipt['backup_restore_verified'] is True and receipt['enrolled'] is False
    assert incus.calls == []
    retired = identity.retire(root, backend, value)
    assert retired == dict(test_custody_grant_revoked=True, test_custody_remaining=False)


def test_test_custody_refuses_paths_outside_the_run(tmp_path, monkeypatch):
    root, backend, value, *_ = selected(tmp_path, monkeypatch)
    outside = tmp_path / 'real-custody'
    outside.mkdir(mode=0o700)
    (root / 'test-custody/holders').rmdir()
    (root / 'test-custody/holders').symlink_to(outside)
    with pytest.raises(OnboardingError, match='qualification_test_custody_outside_state'):
        identity.backend(root, HostBackend(backend.config))
    assert not list(outside.iterdir())


def test_policy_is_owned_by_the_worker_and_never_revoked_on_creation(tmp_path, monkeypatch):
    root, backend, *_ = selected(tmp_path, monkeypatch)
    policy = being_seed._read(backend.config.custody_policy)
    assert policy['execution_uid'] == os.geteuid() and policy['revoked'] is False
