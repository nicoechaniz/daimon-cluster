"""Run one disposable companion onboarding end to end against synthetic owners.

This qualification drives the ordinary finite worker (`Worker.until` with the
job store, per-stage operation IDs and the retained foreground deadline) through
every v2 conversation stage. Each stage owner is a disposable, file-backed
fixture in a private state directory: an isolated founder signer, a synthetic
pairing and provider account, a Home, a publisher broker, a backend service, a
Conversation route with a simulator provider, and a Matrix group membership.

Nothing here reads or writes a real roster, account, Home, body or host. The
worker runs in a child process so an interruption is a real process loss; the
resumed run reuses the same job and operation IDs. Consent waits are answered by
a synthetic founder/human actor and measured separately from hands-on time.
Finally every fixture-owned resource is retired through its owner contract and
absence is verified, while pre-existing foreign resources stay byte-identical.

A synthetic run proves orchestration, resume and retirement semantics. With
`--incus-project` the environment, context and memory stages run for real in a
disposable Incus VM; `--test-identity` adds the actual identity stage against
isolated per-run test custody, `--home-release` a disposable daimon-home
inside that VM for the conversation stage, `--test-matrix` the actual
admission and test-tribe membership (`tools.qualify_onboarding_matrix`) and
`--test-exchange` one tribe message each way through Matrix membership v2
home mailboxes (`tools.qualify_onboarding_exchange`). The exchange's mandatory
echo reaches a disposable sink unless `--echo-target gateway-general-conversation`
with an operator `--echo-binding` selects a real Gateway general conversation;
`gateway-general-conversation-echo` moves to `established` only when that
conversation's signed receipt for the echo is observed. Access, the Conversation
route and provider and a person's device acceptance are not established and
are listed in `not_established`.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from clusterctl import being_seed
from clusterctl.onboarding import (CONVERSATION_PLAN_SCHEMA, CONVERSATION_STAGES, JobStore, Observation,
                                   OnboardingError, digest, private_directory)
from clusterctl.onboarding_worker import ForegroundRun, Worker

REPORT_SCHEMA = 'cluster-onboarding-e2e-qualification/v1'
PREFIX = 'qualify-e2e-'
NAME = re.compile(r'qualify-e2e-[a-z0-9]{4,16}\Z')
SERVICES = ('body', 'context', 'memory', 'identity', 'pairing', 'account', 'home', 'publisher',
            'backend', 'conversation', 'membership')
# Retirement order: dependants first, the body last.
RETIRE_ORDER = ('membership', 'conversation', 'backend', 'publisher', 'home', 'account', 'pairing',
                'identity', 'memory', 'context', 'body')
STAGE_SERVICES = {
    'environment': ('body',), 'context': ('context',), 'memory': ('memory',), 'identity': ('identity',),
    'access': ('pairing', 'account'), 'conversation': ('home', 'publisher', 'backend', 'conversation'),
    'matrix': ('membership',), 'acceptance': (),
}
# Consent kinds per stage, in the order they are requested.
CONSENTS = {
    'identity': (('founder_identity_approval', 'identity_authorization_required'),),
    'access': (('human_pairing_consent', 'human_contact_required'),
               ('provider_account_authorization', 'account_authorization_required')),
    'matrix': (('founder_membership_approval', 'group_admission_pending'),),
}
SIGNED = {'founder_identity_approval', 'founder_membership_approval'}
# With the actual identity stage the paired human's inheritance decision goes
# through the ordinary intake before the founder approves the custody grant.
ACTUAL_IDENTITY_CONSENTS = (('human_identity_decision', 'identity_authorization_required'),
                            ('founder_identity_approval', 'identity_authorization_required'))


def actual_stages(fixture) -> tuple[str, ...]:
    """Stages this run executes through their actual adapters."""
    if fixture.incus is None:
        return ()
    from tools.qualify_onboarding_incus import REAL_STAGES
    return (REAL_STAGES + (('identity',) if fixture.identity else ())
            + (('conversation',) if fixture.home is not None and fixture.identity else ())
            + (('matrix',) if fixture.matrix is not None and fixture.identity else ()))


class QualificationError(RuntimeError):
    """Disclosure-safe qualification refusal."""


class Interrupted(BaseException):
    pass


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


class Fixture:
    """File-backed disposable stage owners shared by the worker child and the actor."""

    def __init__(self, root: Path):
        self.root = private_directory(Path(root))
        selection = being_seed._read(self.root / 'selection.json')
        self.plan = selection['plan']
        # Optional actual Incus project for the environment/context/memory stages.
        self.incus = selection.get('incus')
        # Optional actual identity (isolated test custody) and disposable Home.
        self.identity = bool(self.incus and self.incus.get('identity'))
        self.home = None if self.incus is None else self.incus.get('home')
        # Optional actual Matrix stage: test founder, authority, relay and coordinator.
        self.matrix = None if self.incus is None or not self.identity else self.incus.get('matrix')
        # Optional membership v2 exchange after the matrix stage.
        self.exchange = None if self.matrix is None else self.matrix.get('exchange')
        self.marker = digest(self.plan)
        self.founder_public = selection['founder_public']
        if not NAME.fullmatch(self.plan['name']) or selection.get('marker') != self.marker:
            raise QualificationError('qualification_selection_changed')

    # -- setup ---------------------------------------------------------------
    @classmethod
    def create(cls, root: Path, *, name: str | None = None, incus: dict | None = None) -> 'Fixture':
        root = private_directory(Path(root), create=True)
        if (root / 'selection.json').exists():
            raise QualificationError('qualification_state_not_empty')
        name = name or PREFIX + secrets.token_hex(4)
        if not NAME.fullmatch(name):
            raise QualificationError('qualification_name_refused')
        for directory in ('jobs', 'grants', 'founder', 'consents', 'services', 'journal'):
            private_directory(root / directory, create=True)
        for service in SERVICES:
            private_directory(root / 'services' / service, create=True)
        founder = Ed25519PrivateKey.generate()
        raw = founder.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
        being_seed._write(root / 'founder' / 'signer.json', {'ed25519': _b64(raw)})
        public = _b64(founder.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        plan = dict(schema=CONVERSATION_PLAN_SCHEMA, name=name, owner='qualify-human',
                    seed_digest=digest({'qualification': name, 'seed': 'synthetic'}),
                    release_digest=digest({'qualification': name, 'release': 'synthetic'}),
                    account_profile='qualify-account', browser=False)
        selection = dict(schema='cluster-onboarding-e2e-selection/v1', founder_public=public)
        if incus is not None:
            from tools import qualify_onboarding_incus
            plan.update(qualify_onboarding_incus.prepare(root, name, code=Path(incus['code']),
                                                         release_digest=incus['release_digest']))
            selection['incus'] = {key: value for key, value in incus.items() if key != 'release_digest'}
        being_seed._write(root / 'selection.json', dict(selection, plan=plan, marker=digest(plan)))
        if incus is not None and incus.get('identity'):
            from tools import qualify_onboarding_identity
            qualify_onboarding_identity.create(
                root, name=name, sign=lambda value: _b64(founder.sign(_canonical(value))))
            if incus.get('matrix'):
                from tools import qualify_onboarding_matrix
                qualify_onboarding_matrix.create(root, entrant=plan, selection=incus)
        being_seed._write(root / 'grants' / (name + '.json'),
                          dict(schema='cluster-onboarding-host-grant/v1', plan=plan, revoked=False))
        # Pre-existing resources owned by someone else in every service. The
        # run and its retirement must leave them byte-identical.
        for service in SERVICES:
            being_seed._write(root / 'services' / service / 'foreign-body.json',
                              dict(owner='foreign', marker='foreign', service=service))
        return cls(root)

    # -- service records -----------------------------------------------------
    def _record_path(self, service: str) -> Path:
        return self.root / 'services' / service / (self.plan['name'] + '.json')

    def record(self, service: str) -> dict | None:
        try:
            value = being_seed._read(self._record_path(service))
        except FileNotFoundError:
            return None
        if value.get('marker') != self.marker or value.get('name') != self.plan['name']:
            raise OnboardingError('existing_identity_conflict')
        return value

    def apply(self, service: str, operation_id: str, **fields) -> None:
        """An owner applies one effect keyed by its operation ID, at most once."""
        existing = self.record(service)
        if existing is not None:
            if existing['operation_id'] != operation_id:
                raise OnboardingError('existing_identity_conflict')
            return
        self._journal('effects', dict(service=service, operation_id=operation_id))
        being_seed._write(self._record_path(service), dict(
            name=self.plan['name'], marker=self.marker, service=service, operation_id=operation_id, **fields))

    def _journal(self, kind: str, value: dict) -> None:
        with open(self.root / 'journal' / (kind + '.jsonl'), 'a', encoding='utf-8') as stream:
            stream.write(json.dumps(value, sort_keys=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())

    def journal(self, kind: str) -> list[dict]:
        path = self.root / 'journal' / (kind + '.jsonl')
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    # -- consents ------------------------------------------------------------
    def intent(self, kind: str, operation_id: str) -> dict:
        return dict(kind=kind, name=self.plan['name'], owner=self.plan['owner'],
                    plan_digest=self.marker, operation_id=operation_id)

    def consents(self, stage: str) -> tuple:
        if stage == 'identity' and self.identity:
            return ACTUAL_IDENTITY_CONSENTS
        if stage == 'matrix' and self.matrix is not None:
            # The founder's own runtime signs the native invitation; no fixture signature.
            return ()
        return CONSENTS.get(stage, ())

    def request_consent(self, kind: str, operation_id: str) -> None:
        path = self.root / 'consents' / (kind + '.request.json')
        if path.exists():
            if being_seed._read(path)['intent'] != self.intent(kind, operation_id):
                raise OnboardingError('existing_identity_conflict')
            return
        value = dict(intent=self.intent(kind, operation_id), requested_monotonic=time.monotonic())
        if kind == 'provider_account_authorization':
            value['device_code'] = secrets.token_hex(4)
        being_seed._write(path, value)

    def consent(self, kind: str, operation_id: str) -> str:
        """Return absent, requested, approved or refused for the exact original intent."""
        request = self.root / 'consents' / (kind + '.request.json')
        approval = self.root / 'consents' / (kind + '.approval.json')
        if not request.exists():
            return 'absent'
        requested = being_seed._read(request)
        if requested['intent'] != self.intent(kind, operation_id):
            return 'refused'
        if not approval.exists():
            return 'requested'
        approved = being_seed._read(approval)
        if approved.get('intent') != requested['intent']:
            return 'refused'
        if kind in SIGNED:
            return 'approved' if self.verify(approved['intent'], approved.get('signature', '')) else 'refused'
        if kind == 'provider_account_authorization':
            return 'approved' if approved.get('device_code') == requested['device_code'] else 'refused'
        return 'approved' if approved.get('accepted') is True else 'refused'

    def verify(self, value: dict, signature: str) -> bool:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(self.founder_public))
        try:
            key.verify(base64.b64decode(signature), _canonical(value))
            return True
        except (InvalidSignature, ValueError):
            return False

    # -- synthetic actor: founder and paired human ---------------------------
    def pending_consents(self) -> list[str]:
        result = []
        for path in (self.root / 'consents').glob('*.request.json'):
            kind = path.name.removesuffix('.request.json')
            if not (self.root / 'consents' / (kind + '.approval.json')).exists():
                result.append((being_seed._read(path)['requested_monotonic'], kind))
        # Answer in request order: the paired human decides before the founder signs.
        return [kind for _, kind in sorted(result)]

    def sign(self, value: dict) -> str:
        raw = base64.b64decode(being_seed._read(self.root / 'founder' / 'signer.json')['ed25519'])
        return _b64(Ed25519PrivateKey.from_private_bytes(raw).sign(_canonical(value)))

    def answer(self, kind: str) -> dict:
        """The founder or paired human answers one exact pending request."""
        started = time.monotonic()
        requested = being_seed._read(self.root / 'consents' / (kind + '.request.json'))
        approval = dict(intent=requested['intent'])
        if self.identity and kind in {'human_identity_decision', 'founder_identity_approval'}:
            # Actual identity: the human decides through intake, the founder's
            # signed approval lets the operator issue the run's test custody grant.
            from tools import qualify_onboarding_identity
            identity = qualify_onboarding_identity.backend(self.root, DisposableBackend(self).host)
            if kind == 'human_identity_decision':
                qualify_onboarding_identity.human_decision(identity, self.plan)
            else:
                qualify_onboarding_identity.issue_custody(identity, self.plan)
        if kind in SIGNED:
            approval['signature'] = self.sign(requested['intent'])
        elif kind == 'provider_account_authorization':
            approval['device_code'] = requested['device_code']
        else:
            approval['accepted'] = True
        approved = time.monotonic()
        approval['approved_monotonic'] = approved
        being_seed._write(self.root / 'consents' / (kind + '.approval.json'), approval)
        return dict(kind=kind, wait_seconds=approved - requested['requested_monotonic'],
                    hands_on_seconds=time.monotonic() - started)


class DisposableBackend:
    """Backend protocol over the disposable owners; observations finish steps."""

    def __init__(self, fixture: Fixture, *, interrupt: str | None = None, interrupt_at: str = 'after'):
        self.fixture = fixture
        self.interrupt, self.interrupt_at = interrupt, interrupt_at
        self.host = self.identity = self.matrix = None
        if fixture.incus is not None:
            from tools import qualify_onboarding_incus
            self.host = qualify_onboarding_incus.host_backend(fixture.root, fixture.incus, fixture.plan)
            if fixture.identity:
                from tools import qualify_onboarding_identity
                self.identity = qualify_onboarding_identity.backend(fixture.root, self.host)
            if fixture.matrix is not None:
                from tools import qualify_onboarding_matrix
                self.matrix = qualify_onboarding_matrix.backend(fixture.root, self.identity,
                                                                fixture.matrix['candidate'])

    def real(self, stage: str) -> bool:
        """Whether this stage runs its actual host adapter instead of a fixture owner."""
        return stage in actual_stages(self.fixture)

    def _coordinates(self) -> dict | None:
        """The identity stage's native, signature-verified coordinates."""
        from tools import qualify_onboarding_identity
        try:
            return qualify_onboarding_identity.coordinates(self.identity, self.fixture.plan)
        except (OnboardingError, FileNotFoundError):
            return None

    def _home(self, operation_id: str):
        from tools.qualify_onboarding_home import DisposableHome
        return DisposableHome(self.fixture.root, self.host, self.fixture.plan, self.fixture.home, operation_id)

    def _consent_state(self, stage: str, operation_id: str) -> Observation | None:
        for kind, reason in self.fixture.consents(stage):
            state = self.fixture.consent(kind, operation_id)
            if state == 'refused':
                return Observation('conflict', reason='verification_failed')
            if state == 'absent':
                return Observation('absent', safe_to_execute=True)
            if state == 'requested':
                return Observation('waiting', reason=reason)
        return None

    def _time(self, stage: str, phase: str, operation_id: str, started: float) -> None:
        self.fixture._journal('timings', dict(stage=stage, phase=phase, operation_id=operation_id,
                                              started=started, seconds=time.monotonic() - started))

    def authorize(self, plan: dict, plan_digest: str) -> bool:
        try:
            grant = being_seed._read(self.fixture.root / 'grants' / (plan['name'] + '.json'))
        except FileNotFoundError:
            return False
        return (grant.get('revoked') is False and grant.get('plan') == plan
                and plan_digest == self.fixture.marker == digest(plan))

    def observe(self, plan: dict, stage: str, operation_id: str) -> Observation:
        started = time.monotonic()
        try:
            return self._observe(stage, operation_id)
        finally:
            self._time(stage, 'observe', operation_id, started)

    def _observe(self, stage: str, operation_id: str) -> Observation:
        fixture = self.fixture
        if stage == 'identity' and self.real(stage):
            pending = self._consent_state(stage, operation_id)
            return pending if pending is not None else self.identity.observe(fixture.plan, stage, operation_id)
        if stage == 'conversation' and self.real(stage):
            return self._observe_conversation(operation_id)
        if stage == 'matrix' and self.real(stage):
            return self.matrix.observe(fixture.plan, stage, operation_id)
        if self.real(stage):
            return self.host.observe(fixture.plan, stage, operation_id)
        if stage == 'acceptance':
            facts = self._acceptance()
            if facts is None:
                built = fixture.record('body') if self.host is None else self._actual_body()
                return (Observation('absent', safe_to_execute=True) if built
                        else Observation('conflict', reason='verification_failed'))
            return Observation('complete', facts)
        records = [fixture.record(service) for service in STAGE_SERVICES[stage]]
        if records and all(record is not None for record in records):
            if any(record['operation_id'] != operation_id for record in records):
                return Observation('conflict', reason='observed_state_conflict')
            return Observation('complete', self._facts(stage))
        for kind, reason in fixture.consents(stage):
            state = fixture.consent(kind, operation_id)
            if state == 'refused':
                return Observation('conflict', reason='verification_failed')
            if state == 'requested':
                return Observation('waiting', reason=reason)
        # The owner authoritatively reports which effects with this ID exist;
        # a partially applied multi-owner stage is resumed by the same ID.
        return Observation('absent', safe_to_execute=True)

    def _observe_conversation(self, operation_id: str) -> Observation:
        """Actual Home in the guest; the Conversation route keeps its simulator."""
        coordinates = self._coordinates()
        if coordinates is None:
            return Observation('waiting', reason='identity_authorization_required')
        route = self.fixture.record('conversation')
        if route is not None and route['operation_id'] != operation_id:
            return Observation('conflict', reason='observed_state_conflict')
        home = self._home(operation_id).observe(coordinates)
        if home is None or route is None:
            return Observation('absent', safe_to_execute=True)
        if not (home['publication_author_verified'] and home['anonymous_denied'] and home['foreign_credential_denied']):
            return Observation('conflict', reason='verification_failed')
        return Observation('complete', {'verified': True, 'conversation_ready': True})

    @staticmethod
    def _facts(stage: str) -> dict:
        facts: dict = {'verified': True}
        facts.update({
            'environment': {'root_gib': 8, 'home_gib': 22},
            'context': {'context_verified': True},
            'memory': {'memory_stores': 1, 'memory_chapters': 0},
            'identity': {'identity_verified': True},
            'access': {'ssh_ready': True, 'provider_configured': True},
            'conversation': {'conversation_ready': True},
            'matrix': {'identity_verified': True, 'tribe_membership_verified': True},
        }[stage])
        return facts

    def execute(self, plan: dict, stage: str, operation_id: str) -> None:
        started = time.monotonic()
        # Durable before any effect: a process loss still counts the dispatch.
        self.fixture._journal('dispatches', dict(stage=stage, operation_id=operation_id))
        try:
            self._execute(stage, operation_id)
        finally:
            self._time(stage, 'execute', operation_id, started)

    def _execute(self, stage: str, operation_id: str) -> None:
        fixture = self.fixture
        if stage == 'acceptance':
            return
        if stage == 'identity' and self.real(stage):
            from tools import qualify_onboarding_identity
            # The worker publishes the exact review before asking for decisions.
            qualify_onboarding_identity.publish_review(self.identity, fixture.plan)
            for kind, _ in fixture.consents(stage):
                if fixture.consent(kind, operation_id) == 'absent':
                    fixture.request_consent(kind, operation_id)
            if any(fixture.consent(kind, operation_id) != 'approved' for kind, _ in fixture.consents(stage)):
                return
            if self.interrupt == stage and self.interrupt_at == 'before':
                self._interrupt()
            self.identity.execute(fixture.plan, stage, operation_id)
            fixture._journal('effects', dict(service='native-identity', operation_id=operation_id))
            self._prepare_owner_sdk()
            if self.interrupt == stage and self.interrupt_at == 'after':
                self._interrupt()
            return
        if stage == 'conversation' and self.real(stage):
            coordinates = self._coordinates()
            if coordinates is None:
                raise OnboardingError('identity_authorization_required')
            self._prepare_owner_sdk()
            if self.interrupt == stage and self.interrupt_at == 'before':
                self._interrupt()
            self._home(operation_id).apply(coordinates)
            fixture._journal('effects', dict(service='guest-home', operation_id=operation_id))
            fixture.apply('conversation', operation_id)
            if self.interrupt == stage and self.interrupt_at == 'after':
                self._interrupt()
            return
        if stage == 'matrix' and self.real(stage):
            from tools import qualify_onboarding_matrix
            # The run's relay network reaches this VM before its admission relay.
            qualify_onboarding_matrix.attach(self.host, fixture.plan, fixture.matrix,
                                             qualify_onboarding_matrix.ENTRANT_ADDRESS)
            if self.interrupt == stage and self.interrupt_at == 'before':
                self._interrupt()
            self.matrix.execute(fixture.plan, stage, operation_id)
            fixture._journal('effects', dict(service='native-admission', operation_id=operation_id))
            if self.interrupt == stage and self.interrupt_at == 'after':
                self._interrupt()
            return
        if self.real(stage):
            from tools import qualify_onboarding_incus
            if self.interrupt == stage and self.interrupt_at == 'before':
                self._interrupt()
            if stage == 'context':
                qualify_onboarding_incus.seed_prerequisites(self.host, fixture.plan, fixture.incus)
            self.host.execute(fixture.plan, stage, operation_id)
            # One journal row per completed actual dispatch: a repeated effect
            # after resume shows up as a duplicate in the receipt.
            fixture._journal('effects', dict(service='incus-' + qualify_onboarding_incus.STAGE_SERVICE[stage],
                                             operation_id=operation_id))
            if self.interrupt == stage and self.interrupt_at == 'after':
                self._interrupt()
            return
        for kind, _ in fixture.consents(stage):
            if fixture.consent(kind, operation_id) == 'absent':
                fixture.request_consent(kind, operation_id)
        if any(fixture.consent(kind, operation_id) != 'approved' for kind, _ in fixture.consents(stage)):
            return
        if self.interrupt == stage and self.interrupt_at == 'before':
            self._interrupt()
        for service in STAGE_SERVICES[stage]:
            fields: dict = {}
            if service == 'identity':
                fields['intent_signature'] = being_seed._read(
                    fixture.root / 'consents' / 'founder_identity_approval.approval.json')['signature']
            elif service == 'membership':
                intent = fixture.intent('founder_membership_approval', operation_id)
                fields.update(intent=intent, receipt=being_seed._read(
                    fixture.root / 'consents' / 'founder_membership_approval.approval.json')['signature'])
            elif service == 'home':
                fields['owner'] = fixture.plan['owner']
                fields['session_digest'] = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
            elif service == 'body':
                fields['running'] = True
            fixture.apply(service, operation_id, **fields)
        if self.interrupt == stage and self.interrupt_at == 'after':
            self._interrupt()

    def _prepare_owner_sdk(self) -> None:
        """Group owner code/SDK for the actual matrix stage (idempotent, see matrix tool)."""
        if self.fixture.matrix is not None and self._coordinates() is not None:
            from tools import qualify_onboarding_matrix
            qualify_onboarding_matrix.prepare_candidate(self.identity, self.fixture.plan,
                                                        self.fixture.matrix['candidate'])
            qualify_onboarding_matrix.sync_clock(self.host, self.fixture.plan)

    def _interrupt(self) -> None:
        # The supervising parent kills this whole process group on this marker.
        being_seed._write(self.fixture.root / 'journal' / 'interrupt.json', {'reached': True})
        time.sleep(120)
        raise Interrupted()

    # -- acceptance over the actual fixture paths ----------------------------
    def converse(self, message: str, *, owner: str | None) -> str | None:
        """Owner-authenticated Conversation request answered by the simulator provider."""
        fixture = self.fixture
        route, account = fixture.record('conversation'), fixture.record('account')
        if fixture.home is not None:
            # The route answers only once the actual Home in the guest is verified.
            coordinates = self._coordinates()
            home = None if coordinates is None else self._home(route['operation_id'] if route else '').observe(coordinates)
            if not (home and route and account):
                return None
            if owner != fixture.plan['owner']:
                return None
            return 'simulator:' + hashlib.sha256(message.encode()).hexdigest()[:16]
        home = fixture.record('home')
        if not (home and route and account and fixture.record('backend') and fixture.record('publisher')):
            return None
        if owner != home['owner']:
            return None
        return 'simulator:' + hashlib.sha256(message.encode()).hexdigest()[:16]

    def _actual_body(self) -> bool:
        """The real VM and its native memory, observed through the same adapters."""
        plan = self.fixture.plan
        environment = self.host.observe(plan, 'environment', '')
        memory = self.host.observe(plan, 'memory', '')
        return (environment.state == 'complete' and environment.facts.get('virtual_machine_verified') is True
                and memory.state == 'complete')

    def _acceptance(self) -> dict | None:
        fixture = self.fixture
        membership = fixture.record('membership')
        if fixture.matrix is not None:
            # Actual signed membership and admitted native presence, read afresh.
            observed = self.matrix.observe(fixture.plan, 'matrix', JobStore.operation_id(fixture.marker, 'matrix'))
            membership = observed.facts if observed.state == 'complete' else None
        body = fixture.record('body') if self.host is None else ({'running': True} if self._actual_body() else None)
        if fixture.identity:
            # Native verification of the genesis, activation and credential.
            identity_verified = self._coordinates() is not None
            identity = identity_verified
        else:
            identity = fixture.record('identity')
            identity_verified = identity is not None and fixture.verify(
                fixture.intent('founder_identity_approval', identity['operation_id']), identity['intent_signature'])
        if not (identity and membership and body):
            return None
        probe = 'qualification-probe'
        expected = 'simulator:' + hashlib.sha256(probe.encode()).hexdigest()[:16]
        shared_login = (fixture.record('home') is not None if fixture.home is None
                        else self.converse(probe, owner=fixture.plan['owner']) is not None)
        return {
            'verified': True,
            'identity_verified': identity_verified,
            'provider_configured': fixture.record('account') is not None,
            'conversation_verified': (self.converse(probe, owner=fixture.plan['owner']) == expected
                                      and self.converse(probe, owner=None) is None
                                      and self.converse(probe, owner='foreign') is None),
            'shared_login_verified': shared_login and fixture.record('pairing') is not None,
            'native_running_verified': (body.get('running') is True if fixture.matrix is None
                                        else membership.get('native_running_verified') is True),
            'tribe_membership_verified': (fixture.verify(membership['intent'], membership['receipt'])
                                          if fixture.matrix is None
                                          else membership.get('tribe_membership_verified') is True),
        }

    def companion_entry(self, plan: dict) -> dict:
        if self.fixture.record('conversation') is None:
            raise OnboardingError('conversation_selection_required')
        return dict(url='https://conversation.qualify.invalid/' + plan['name'] + '/',
                    companion=plan['name'], paired_human=plan['owner'])

    # -- retirement through each owner contract ------------------------------
    def retire(self) -> dict:
        fixture = self.fixture
        started = time.monotonic()
        hands_on = 0.0
        if not NAME.fullmatch(fixture.plan['name']):
            raise QualificationError('qualification_name_refused')
        for service in RETIRE_ORDER:
            record = fixture.record(service)
            if record is None:
                continue
            if service in {'membership', 'identity'}:
                # An accepted membership or identity retires by its own signed intent.
                intent = dict(kind=service + '_retirement', name=fixture.plan['name'],
                              plan_digest=fixture.marker, operation_id=record['operation_id'])
                actor = time.monotonic()
                signature = fixture.sign(intent)
                hands_on += time.monotonic() - actor
                if not fixture.verify(intent, signature):
                    raise QualificationError('qualification_retirement_unsigned')
                fixture._journal('retirements', dict(service=service, intent=intent, signature=signature))
            fixture._record_path(service).unlink()
        actual: dict = {}
        if fixture.home is not None and self.host is not None:
            # The guest Home stops and its state is removed before the VM retires.
            try:
                actual.update(self._home('').retire())
            except OnboardingError:
                actual.update(home_unit_active=None)
        if fixture.identity and self.identity is not None:
            from tools import qualify_onboarding_identity
            intent = dict(kind='identity_retirement', name=fixture.plan['name'], plan_digest=fixture.marker,
                          operation_id=JobStore.operation_id(fixture.marker, 'identity'))
            actor = time.monotonic()
            signature = fixture.sign(intent)
            hands_on += time.monotonic() - actor
            fixture._journal('retirements', dict(service='identity', intent=intent, signature=signature))
            actual.update(qualify_onboarding_identity.retire(fixture.root, self.identity, fixture.plan))
        if fixture.exchange is not None and self.host is not None:
            # Mailbox hosts and echo sinks stop and their state goes first.
            from tools import qualify_onboarding_exchange
            actual['exchange'] = qualify_onboarding_exchange.retire(fixture.root, fixture)
        if fixture.matrix is not None and self.host is not None:
            # The test founder body (and with it the test tribe) retires too.
            from tools import qualify_onboarding_matrix
            actual.update(qualify_onboarding_matrix.retire_founder(fixture.root, fixture))
        if self.host is not None:
            # The marked VM and its volumes retire while the host grant still
            # authorizes this exact plan; absence is read back from Incus.
            from tools import qualify_onboarding_incus
            actual.update(qualify_onboarding_incus.retire(self.host, fixture.plan))
        if fixture.matrix is not None:
            from tools import qualify_onboarding_matrix
            actual.update(qualify_onboarding_matrix.network_remove(fixture.matrix))
            actual.update(qualify_onboarding_matrix.retire_keys(fixture.root))
        grant = fixture.root / 'grants' / (fixture.plan['name'] + '.json')
        being_seed._write(grant, {**being_seed._read(grant), 'revoked': True})
        remaining = [service for service in SERVICES if fixture._record_path(service).exists()]
        retired = (not remaining and actual.get('instances_and_volumes_remaining', 0) == 0
                   and not actual.get('test_custody_remaining') and actual.get('home_unit_active') in (None, False)
                   and not actual.get('home_credentials_remaining')
                   and actual.get('founder_instances_and_volumes_remaining', 0) == 0
                   and not actual.get('bridge_remaining') and not actual.get('firewall_table_remaining')
                   and not actual.get('test_authority_keys_remaining')
                   and all(not row['units_active'] and not row['state_remaining']
                           and not row.get('relay_socket_remaining') for row in actual.get('exchange', {}).values()))
        return dict(state='retired' if retired else 'incomplete', remaining_owned=len(remaining), **actual,
                    elapsed_seconds=time.monotonic() - started, hands_on_seconds=hands_on)


def child(state: Path, *, timeout: float, interrupt: str | None, interrupt_at: str) -> int:
    """One ordinary finite worker invocation for the selected disposable job."""
    fixture = Fixture(state)
    backend = DisposableBackend(fixture, interrupt=interrupt, interrupt_at=interrupt_at)
    store = JobStore(fixture.root / 'jobs')
    original = store.submit(fixture.plan, backend)
    retained = ForegroundRun(store, fixture.plan['name'], original['plan_digest'])
    retained.prepare(timeout)
    advance = None
    if backend.matrix is not None:
        def advance(name: str):
            # The coordinator runs before each tick, outside the stage adapter;
            # its time belongs to the matrix stage only while that stage is current.
            started = time.monotonic()
            try:
                return backend.matrix.advance_group_admission(name)
            finally:
                if store._load(name)['stage'] == 'matrix':
                    backend._time('matrix', 'coordinator', JobStore.operation_id(fixture.marker, 'matrix'), started)
    status, result = Worker(store, lambda: backend, concurrency=1, advance_group_admission=advance).until(
        fixture.plan['name'], deadline=lambda: time.monotonic() + retained.remaining())
    print(json.dumps(dict(schema='cluster-onboarding-foreground/v1', state=result['state'], result=result)))
    return status


def _operation_ids(state: Path, name: str) -> dict:
    record = being_seed._read(state / 'jobs' / name / 'job.json')
    return {stage: step['operation_id'] for stage, step in record['steps'].items()}


def _snapshot_foreign(state: Path) -> dict:
    return {service: (state / 'services' / service / 'foreign-body.json').read_bytes() for service in SERVICES}


def run(state: Path, *, timeout: float = 600, interrupt: str | None = 'conversation',
        interrupt_at: str = 'after', consent_delay: float = 0.0, max_invocations: int = 12,
        name: str | None = None, root: Path | None = None, incus: dict | None = None) -> dict:
    """Drive the complete disposable onboarding, then retire it. Returns the timing receipt."""
    root = root or Path(__file__).resolve().parents[1]
    started = time.monotonic()
    matrix_preflight = None
    if incus is not None:
        from tools import qualify_onboarding_incus
        project_run = qualify_onboarding_incus.ProjectRun(
            incus['project'], '0' * 64, tuple(incus.get('command', ('incus',))))
        qualify_onboarding_incus.verify_project(project_run)
        if incus.get('matrix'):
            from tools import qualify_onboarding_matrix
            matrix_preflight = qualify_onboarding_matrix.preflight(project_run)
    fixture = Fixture.create(state, name=name, incus=incus)
    preparation_seconds = time.monotonic() - started
    matrix_setup = None
    authority = None
    if fixture.matrix is not None:
        # Test founder body, its test tribe, the run's relay network and authority.
        from tools import qualify_onboarding_matrix
        try:
            qualify_onboarding_matrix.network_prepare(fixture.matrix)
            matrix_setup = qualify_onboarding_matrix.prepare_founder(fixture.root, fixture, fixture.matrix)
            qualify_onboarding_matrix.write_group(fixture.root, entrant=fixture.plan,
                founder=qualify_onboarding_matrix.founder_plan(fixture.root),
                tribe_ref=matrix_setup['tribe_ref'], candidate=fixture.matrix['candidate'])
            authority = qualify_onboarding_matrix.Authority(fixture.root, fixture.matrix).__enter__()
        except BaseException:
            if authority is not None:
                authority.__exit__(None, None, None)
            DisposableBackend(fixture).retire()
            raise
    plan_name = fixture.plan['name']
    foreign = _snapshot_foreign(fixture.root)
    invocations: list[dict] = []
    consents: dict[str, dict] = {}
    interruption: dict | None = None
    final: dict = {}
    ids_before = None
    pending_interrupt = interrupt
    try:
        for _ in range(max_invocations):
            argv = [sys.executable, '-m', 'tools.qualify_onboarding_e2e', '--child', '--state', str(fixture.root),
                    '--timeout', str(timeout)]
            if pending_interrupt:
                argv += ['--interrupt', pending_interrupt, '--interrupt-at', interrupt_at]
            launched = time.monotonic()
            process = subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True, env={**os.environ, 'PYTHONPATH': str(root)})
            marker = fixture.root / 'journal' / 'interrupt.json'
            killed = False
            while process.poll() is None:
                if pending_interrupt and marker.exists():
                    ids_before = _operation_ids(fixture.root, plan_name)
                    os.killpg(process.pid, signal.SIGKILL)
                    killed = True
                    break
                if time.monotonic() - launched > timeout:
                    os.killpg(process.pid, signal.SIGKILL)
                    raise QualificationError('qualification_worker_deadline_expired')
                time.sleep(0.01)
            output, _ = process.communicate()
            elapsed = time.monotonic() - launched
            if killed:
                marker.unlink()
                job = being_seed._read(fixture.root / 'jobs' / plan_name / 'job.json')
                interruption = dict(stage=pending_interrupt, at=interrupt_at, signal='SIGKILL',
                                    step_state_at_loss=job['steps'][pending_interrupt]['state'])
                invocations.append(dict(exit='killed', elapsed_seconds=elapsed))
                pending_interrupt = None
                continue
            final = json.loads(output)
            result = final['result']
            invocations.append(dict(exit=process.returncode, state=result['state'], stage=result.get('stage'),
                                    reason=result.get('reason'), elapsed_seconds=elapsed))
            if interruption is not None and 'resumed_operation_ids_equal' not in interruption:
                interruption['resumed_operation_ids_equal'] = _operation_ids(fixture.root, plan_name) == ids_before
                interruption['resume_elapsed_seconds'] = elapsed
            if process.returncode == 0 and result['state'] == 'complete':
                break
            if process.returncode != 2 or result['state'] != 'waiting':
                break
            pending = fixture.pending_consents()
            if not pending:
                break
            for kind in pending:
                time.sleep(consent_delay)
                consents[kind] = fixture.answer(kind)
    except BaseException:
        if authority is not None:
            authority.__exit__(None, None, None)
        if fixture.incus is not None:
            # Never leave the actual disposable VM behind a failed run.
            DisposableBackend(fixture).retire()
        raise
    onboarding_seconds = time.monotonic() - started
    try:
        report = _report(fixture, final, invocations, consents, interruption, onboarding_seconds)
        if matrix_setup is not None:
            from tools import qualify_onboarding_matrix
            report['matrix'] = qualify_onboarding_matrix.report(fixture.root, DisposableBackend(fixture).matrix,
                                                                fixture.plan, matrix_setup)
            report['matrix']['preflight'] = matrix_preflight
        if fixture.exchange is not None:
            report['exchange'] = _exchange(fixture, report, matrix_setup)
    finally:
        if authority is not None:
            authority.__exit__(None, None, None)
    report['preparation_seconds'] = preparation_seconds
    # Actual Incus resources always retire; synthetic-only runs keep a failed
    # state for inspection as before.
    retirement = (DisposableBackend(fixture).retire() if report['state'] == 'complete' or fixture.incus is not None
                  else dict(state='not-attempted'))
    retirement['foreign_preserved'] = _snapshot_foreign(fixture.root) == foreign
    report['retirement'] = retirement
    report['hands_on_seconds'] += retirement.get('hands_on_seconds', 0.0)
    report['total_elapsed_seconds'] = time.monotonic() - started
    if retirement.get('state') != 'retired' or not retirement['foreign_preserved']:
        report['state'] = 'incomplete'
    being_seed._write(fixture.root / 'receipt.json', report)
    return report


def _exchange(fixture: Fixture, report: dict, matrix_setup: dict | None) -> dict:
    """One tribe message each way through membership v2 mailboxes, after admission."""
    from tools import qualify_onboarding_exchange
    if report['state'] != 'complete' or matrix_setup is None:
        report['state'] = 'incomplete'
        return dict(state='not-attempted', reason='onboarding_incomplete')
    try:
        exchange = qualify_onboarding_exchange.run(fixture.root, fixture, matrix_setup['tribe_ref'])
    except (OnboardingError, QualificationError, ValueError, KeyError, RuntimeError) as error:
        exchange = dict(state='incomplete', reason=str(error) if isinstance(error, OnboardingError) else
                        type(error).__name__)
    if exchange['state'] == 'complete':
        # Mailboxes, steward-signed admissions and one exchange each way exist
        # now; what remains open is named precisely. Only an observed, verified
        # receipt of the selected Gateway target moves its echo to established.
        observed = [item for item in exchange.get('established', [])
                    if item in qualify_onboarding_exchange.NOT_ESTABLISHED]
        report['not_established'] = [item for item in report['not_established']
                                     if item != 'tribe-message-exchange-and-mailbox'] + [
            item for item in qualify_onboarding_exchange.NOT_ESTABLISHED if item not in observed]
        report['established'] = sorted(set(report.get('established', [])) | set(observed))
    else:
        report['state'] = 'incomplete'
    return exchange


def _report(fixture: Fixture, final: dict, invocations: list[dict], consents: dict,
            interruption: dict | None, onboarding_seconds: float) -> dict:
    name = fixture.plan['name']
    result = final.get('result', {})
    store = JobStore(fixture.root / 'jobs')
    record = store._load(name)
    timings = fixture.journal('timings')
    dispatches = fixture.journal('dispatches')
    stages: dict[str, dict] = {}
    for stage in CONVERSATION_STAGES:
        rows = [row for row in timings if row['stage'] == stage]
        first = min((row['started'] for row in rows), default=None)
        last = max((row['started'] + row['seconds'] for row in rows), default=None)
        waits = sum(consents[kind]['wait_seconds'] for kind, _ in fixture.consents(stage) if kind in consents)
        stages[stage] = dict(
            operation_id=record['steps'][stage]['operation_id'],
            operation_id_expected=store.operation_id(record['plan_digest'], stage) == record['steps'][stage]['operation_id'],
            state=record['steps'][stage]['state'],
            observe_calls=sum(row['phase'] == 'observe' for row in rows),
            execute_calls=sum(row['stage'] == stage for row in dispatches),
            active_seconds=sum(row['seconds'] for row in rows),
            span_seconds=(last - first) if rows else 0.0,
            consent_wait_seconds=waits)
    effects = fixture.journal('effects')
    applied: dict[str, int] = {}
    for row in effects:
        key = row['service'] + ':' + row['operation_id']
        applied[key] = applied.get(key, 0) + 1
    matrix = stages['matrix']
    signing_wait = consents.get('founder_membership_approval', {}).get('wait_seconds', 0.0)
    complete = (result.get('state') == 'complete' and record['state'] == 'complete'
                and all(stage['operation_id_expected'] for stage in stages.values())
                and all(count == 1 for count in applied.values())
                and (interruption is None or interruption.get('resumed_operation_ids_equal') is True))
    actual = actual_stages(fixture)
    incus = None if fixture.incus is None else dict(
        project=fixture.incus['project'], image=fixture.incus['image'], instance_type='virtual-machine',
        resources=fixture.plan['resources'], release_digest=fixture.plan['release_digest'])
    return dict(
        schema=REPORT_SCHEMA, worker='Worker.until',
        scope='incus-project-and-synthetic-owners' if actual else 'synthetic-disposable-owners',
        stage_modes={stage: 'actual' if stage in actual else 'synthetic' for stage in CONVERSATION_STAGES},
        incus=incus,
        state='complete' if complete else 'incomplete', name=name, plan_digest=record['plan_digest'],
        entry=result.get('entry'), terminal_reason=result.get('reason'),
        stages=stages, consents=consents, worker_invocations=invocations, interruption=interruption,
        effects_applied=len(applied), duplicate_effects=sum(count > 1 for count in applied.values()),
        admission=dict(elapsed_seconds=matrix['span_seconds'], signing_wait_seconds=signing_wait,
                       active_seconds=matrix['active_seconds']),
        hands_on_seconds=sum(value['hands_on_seconds'] for value in consents.values()),
        consent_wait_seconds=sum(value['wait_seconds'] for value in consents.values()),
        onboarding_elapsed_seconds=onboarding_seconds,
        identity_custody='isolated-test-custody' if 'identity' in actual else 'synthetic',
        home=('disposable-guest-daimon-home' if 'conversation' in actual else 'synthetic'),
        not_established=([] if actual else ['cold-vm-or-incus-placement'])
            + ([] if 'identity' in actual else ['native-identity-ceremony'])
            + ([] if 'conversation' in actual else ['home-deployment'])
            + ['real-custody-holders-and-source', 'real-access-ssh-and-provider-account',
               'conversation-app-and-provider', 'provider-login', 'human-device-acceptance']
            + ([] if 'matrix' in actual else ['matrix-native-admission-and-group-roster'])
            # Admission and signed membership do not publish a group application:
            # no tribe message exchange or mailbox address is established here.
            + ['tribe-message-exchange-and-mailbox'])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, help='new private state directory (default: a temporary one)')
    parser.add_argument('--timeout', type=float, default=600)
    parser.add_argument('--interrupt', choices=CONVERSATION_STAGES[:-1],
                        help='stage whose worker process is killed once (default: conversation)')
    parser.add_argument('--no-interrupt', action='store_true')
    parser.add_argument('--interrupt-at', choices=('before', 'after'), default='after')
    parser.add_argument('--consent-delay', type=float, default=0.0, help='simulated human response delay')
    parser.add_argument('--keep-state', action='store_true', help='keep the retired fixture state for inspection')
    parser.add_argument('--child', action='store_true', help=argparse.SUPPRESS)
    actual = parser.add_argument_group('actual Incus stages (environment, context, memory)')
    actual.add_argument('--incus-project', help='operator-created, restricted, empty qualify-* project')
    actual.add_argument('--pool', help='storage pool for the disposable VM and its volumes')
    actual.add_argument('--image', help='pinned local VM image fingerprint')
    actual.add_argument('--code', type=Path, help='sealed receiving code built by tools.build_onboarding_code')
    actual.add_argument('--release-digest', help='its release digest')
    actual.add_argument('--guest-packages', type=Path,
                        help='package manifest from tools.qualify_guest_packages for the network-isolated guest')
    actual.add_argument('--guest-packages-sha256', help="the manifest's SHA-256")
    actual.add_argument('--incus-sudo', action='store_true', help='run incus through sudo -n')
    actual.add_argument('--test-identity', action='store_true',
                        help='run the actual identity stage against isolated per-run test custody')
    actual.add_argument('--home-release', type=Path, help='pinned daimon-home release archive (tar)')
    actual.add_argument('--home-release-sha256')
    actual.add_argument('--test-matrix', action='store_true',
                        help='run the actual matrix stage: test founder VM and tribe, test authority, VM relay')
    actual.add_argument('--matrix-candidate', type=Path, help='qualified receiving successor code for group owners')
    actual.add_argument('--matrix-candidate-digest')
    actual.add_argument('--test-exchange', action='store_true',
                        help='after the actual matrix stage, exchange one tribe message each way through'
                             ' membership v2 home mailboxes')
    actual.add_argument('--exchange-candidate', type=Path,
                        help='qualified receiving successor whose SDK is the Matrix membership v2 release')
    actual.add_argument('--exchange-candidate-digest')
    actual.add_argument('--echo-target', choices=('disposable-sink', 'gateway-general-conversation'),
                        default='disposable-sink',
                        help="the exchange's mandatory echo target (default: the disposable sink)")
    actual.add_argument('--echo-binding', type=Path,
                        help='operator binding of the Gateway general conversation'
                             ' (cluster-qualify-echo-target/v1 JSON) for --echo-target gateway-general-conversation')
    args = parser.parse_args(argv)
    if (args.echo_target == 'gateway-general-conversation') != (args.echo_binding is not None):
        parser.error('a Gateway echo target needs exactly one operator --echo-binding')
    if args.echo_binding is not None and not args.test_exchange:
        parser.error('a Gateway echo target needs --test-exchange')
    if not 10 <= args.timeout <= 7200 or not 0 <= args.consent_delay <= 600:
        parser.error('bounded timeout and consent delay are required')
    os.umask(0o077)
    if args.child:
        if args.state is None:
            parser.error('--state is required')
        return child(args.state, timeout=args.timeout, interrupt=args.interrupt, interrupt_at=args.interrupt_at)
    incus = None
    if args.incus_project is not None:
        from tools import qualify_onboarding_incus as actual_incus
        if (not actual_incus.PROJECT.fullmatch(args.incus_project) or not args.pool
                or not actual_incus.POOL.fullmatch(args.pool) or not args.image
                or not actual_incus.FINGERPRINT.fullmatch(args.image) or args.code is None
                or not args.code.is_absolute() or not args.release_digest
                or (args.guest_packages is None) != (args.guest_packages_sha256 is None)
                or (args.home_release is None) != (args.home_release_sha256 is None)
                or args.home_release is not None and not args.test_identity):
            parser.error('a dedicated project, pool, pinned image and sealed code are required;'
                         ' a disposable Home needs the actual test identity')
        incus = dict(project=args.incus_project, pool=args.pool, image=args.image, code=str(args.code),
                     release_digest=args.release_digest)
        if args.guest_packages is not None:
            actual_incus.package_manifest(args.guest_packages, args.guest_packages_sha256)
            incus.update(guest_packages=str(args.guest_packages.resolve()),
                         guest_packages_sha256=args.guest_packages_sha256)
        if args.incus_sudo:
            incus['command'] = ['sudo', '-n', 'incus']
        if args.test_identity:
            incus['identity'] = True
        if args.home_release is not None:
            from tools.qualify_onboarding_home import release
            incus['home'] = release(args.home_release, args.home_release_sha256)
        if args.test_matrix:
            if (not args.test_identity or args.matrix_candidate is None or not args.matrix_candidate.is_absolute()
                    or not args.matrix_candidate_digest or os.geteuid() != 0 or args.incus_sudo):
                parser.error('the actual matrix stage needs the test identity, a candidate and root')
            from tools import qualify_onboarding_matrix
            incus['matrix'] = dict(qualify_onboarding_matrix.selection(), candidate=dict(
                code=str(args.matrix_candidate), digest=args.matrix_candidate_digest))
            if args.test_exchange:
                if (args.exchange_candidate is None or not args.exchange_candidate.is_absolute()
                        or not args.exchange_candidate_digest):
                    parser.error('the exchange needs the membership v2 exchange candidate')
                from tools import qualify_onboarding_exchange
                incus['matrix']['exchange'] = dict(
                    code=str(args.exchange_candidate), digest=args.exchange_candidate_digest,
                    matrix_commit=qualify_onboarding_exchange.matrix_commit(args.exchange_candidate))
                if args.echo_binding is not None:
                    try:
                        target = qualify_onboarding_exchange.echo_target(args.echo_binding)
                    except OnboardingError as error:
                        parser.error(str(error))
                    incus['matrix']['exchange']['echo_target'] = target
        elif args.test_exchange or args.exchange_candidate is not None:
            parser.error('the exchange needs the actual matrix stage')
        if args.exchange_candidate is not None and not args.test_exchange:
            parser.error('an exchange candidate needs --test-exchange')
    elif (args.test_identity or args.home_release is not None or args.guest_packages is not None
          or args.test_matrix or args.test_exchange):
        parser.error('the actual identity, Home, matrix and guest packages need --incus-project')
    state = args.state
    temporary = state is None
    if temporary:
        base = Path(os.environ.get('TMPDIR', '/tmp'))
        state = private_directory(base / ('qualify-e2e-' + uuid.uuid4().hex[:12]), create=True)
    try:
        report = run(state, timeout=args.timeout, interrupt=None if args.no_interrupt else args.interrupt or 'conversation',
                     interrupt_at=args.interrupt_at, consent_delay=args.consent_delay, incus=incus)
    except (QualificationError, OnboardingError, being_seed.SeedError) as error:
        print(json.dumps({'schema': REPORT_SCHEMA, 'state': 'incomplete', 'reason': str(error)}))
        return 2
    finally:
        if temporary and not args.keep_state:
            shutil.rmtree(state, ignore_errors=True)
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report['state'] == 'complete' else 2


if __name__ == '__main__':
    raise SystemExit(main())
