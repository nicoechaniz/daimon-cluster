"""Isolated test custody for the actual identity stage of the disposable e2e run.

Every run creates its own test Source authority, test founder signature and test
custody policy inside the run's private state directory. The ordinary identity
stage (`HostBackend._identity`, the native `FirstCustody` genesis ceremony and
the guest target enrollment) then runs against those test holders. Nothing here
reads a host configuration, a real custody directory or a real grant: every
custody path must resolve inside the run's own state, and the Source binding is
marked as a test authority.

The paired human's inheritance decision goes through the ordinary intake
(`onboarding_consent.submit`); the operator's custody grant is issued by the
ordinary `CustodyPolicy.issue` from the founder-signed instruction.
"""
from __future__ import annotations

import base64
import os
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from clusterctl import being_seed, onboarding_consent
from clusterctl.onboarding import OnboardingError, digest, private_directory
from clusterctl.onboarding_custody import POLICY_SCHEMA, ROLES, CustodyPolicy, FirstCustody
from clusterctl.onboarding_host import HostBackend

AUTHORITY_SCHEMA = 'cluster-qualification-test-source/v1'
INSTRUCTION_SCHEMA = 'cluster-qualification-test-custody-instruction/v1'
# Every directory the test identity owns, relative to the run's private state.
DIRECTORIES = ('test-custody/holders', 'test-custody/grants', 'test-custody/authority', 'progress')


def _inside(root: Path, path: Path) -> Path:
    resolved = Path(os.path.realpath(path))
    if not resolved.is_relative_to(Path(os.path.realpath(root))):
        raise OnboardingError('qualification_test_custody_outside_state')
    return resolved


def paths(root: Path) -> dict:
    root = Path(root)
    return dict(custody=root / 'test-custody/holders', custody_grants=root / 'test-custody/grants',
                custody_policy=root / 'test-custody/authority/policy.json', progress=root / 'progress',
                consent_state=root / 'intake')


def create(root: Path, *, name: str, sign) -> dict:
    """Create one run's test Source authority and its founder-signed custody policy."""
    root = Path(root)
    for directory in DIRECTORIES:
        private_directory(_inside(root, root / directory), create=True)
    selected = paths(root)
    for path in selected.values():
        _inside(root, path)
    source = Ed25519PrivateKey.generate()
    public = base64.b64encode(source.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    # The Source key itself is never needed again: only its public binding
    # identifies this test authority. Nothing is written for the private half.
    del source
    binding = dict(schema=AUTHORITY_SCHEMA, test=True, name=name, source_public=public,
                   scope='disposable qualification run; not a deployed Source')
    instruction = dict(schema=INSTRUCTION_SCHEMA, test=True, name=name, source_binding_digest=digest(binding),
                       ceremony='first-matrix-identity', roles=ROLES)
    instruction['founder_signature'] = sign(dict(instruction))
    authority = root / 'test-custody/authority'
    being_seed._write(authority / 'source-binding.json', binding)
    being_seed._write(authority / 'instruction.json', instruction)
    policy = dict(schema=POLICY_SCHEMA, execution_uid=os.geteuid(), source_binding_digest=digest(binding),
                  operator_instruction_digest=digest(instruction), roles=ROLES, revoked=False)
    being_seed._write(selected['custody_policy'], policy)
    CustodyPolicy(selected['custody_policy'])
    return dict(source_binding_digest=digest(binding), operator_instruction_digest=digest(instruction))


def backend(root: Path, host: HostBackend) -> HostBackend:
    """The same HostBackend, with the identity stage's intake and test custody."""
    selected = {key: _inside(root, value) for key, value in paths(root).items()}
    config = replace(host.config, consent_uid=os.geteuid(), **selected)
    return HostBackend(config, run=host.run, input_cache=host.input_cache)


def publish_review(identity: HostBackend, plan: dict) -> dict:
    """The worker publishes the exact review the paired human decides on."""
    identity._decision(plan)
    return onboarding_consent.Reviews(identity.config.progress, worker_uid=os.geteuid()).read(
        plan['name'], owner=plan['owner'])


def human_decision(identity: HostBackend, plan: dict) -> dict:
    """The paired human approves inheritance and a first identity through intake."""
    reviews = onboarding_consent.Reviews(identity.config.progress, worker_uid=os.geteuid())
    proposal = reviews.read(plan['name'], owner=plan['owner'])
    return onboarding_consent.submit(identity.config.consent_state, plan['name'], dict(
        review_digest=proposal['review_digest'], inheritance_approved=True, matrix_identity_mode='first'),
        owner=plan['owner'], reviews=reviews)


def issue_custody(identity: HostBackend, plan: dict) -> None:
    """The operator issues this plan's test custody grant from the founder's instruction."""
    reviews = onboarding_consent.Reviews(identity.config.progress, worker_uid=os.geteuid())
    proposal = reviews.read(plan['name'], owner=plan['owner'])
    decision = identity._decision(plan)
    if decision is None:
        raise OnboardingError('identity_authorization_required')
    CustodyPolicy(identity.config.custody_policy).issue(plan, proposal, decision, identity.config.custody_grants)


def coordinates(identity: HostBackend, plan: dict) -> dict:
    """Native signature-verified being/body coordinates of the new identity."""
    return identity._ceremony(plan).admission_coordinates(plan)


def retire(root: Path, identity: HostBackend, plan: dict) -> dict:
    """Revoke the test grant and policy, then remove the run's test custody."""
    grant = identity.config.custody_grants / (plan['name'] + '.json')
    revoked = False
    if grant.exists():
        being_seed._write(grant, {**being_seed._read(grant), 'revoked': True})
        revoked = not FirstCustody(identity.config.custody, identity.config.custody_grants).authorize(plan)
    policy = identity.config.custody_policy
    if policy.exists():
        being_seed._write(policy, {**being_seed._read(policy), 'revoked': True})
    import shutil
    shutil.rmtree(_inside(root, Path(root) / 'test-custody'))
    return dict(test_custody_grant_revoked=revoked, test_custody_remaining=(Path(root) / 'test-custody').exists())
