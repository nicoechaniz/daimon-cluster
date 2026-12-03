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

A synthetic run proves orchestration, resume and retirement semantics. It does
not prove a cold VM, a real Home/Conversation deployment, a provider login or a
person's device acceptance; those need the actual stage adapters on a disposable
host.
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
        for path in sorted((self.root / 'consents').glob('*.request.json')):
            kind = path.name.removesuffix('.request.json')
            if not (self.root / 'consents' / (kind + '.approval.json')).exists():
                result.append(kind)
        return result

    def sign(self, value: dict) -> str:
        raw = base64.b64decode(being_seed._read(self.root / 'founder' / 'signer.json')['ed25519'])
        return _b64(Ed25519PrivateKey.from_private_bytes(raw).sign(_canonical(value)))

    def answer(self, kind: str) -> dict:
        """The founder or paired human answers one exact pending request."""
        started = time.monotonic()
        requested = being_seed._read(self.root / 'consents' / (kind + '.request.json'))
        approval = dict(intent=requested['intent'])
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
        self.host = None
        if fixture.incus is not None:
            from tools import qualify_onboarding_incus
            self.host = qualify_onboarding_incus.host_backend(fixture.root, fixture.incus, fixture.plan)

    def real(self, stage: str) -> bool:
        """Whether this stage runs its actual host adapter instead of a fixture owner."""
        from tools.qualify_onboarding_incus import REAL_STAGES
        return self.host is not None and stage in REAL_STAGES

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
        for kind, reason in CONSENTS.get(stage, ()):
            state = fixture.consent(kind, operation_id)
            if state == 'refused':
                return Observation('conflict', reason='verification_failed')
            if state == 'requested':
                return Observation('waiting', reason=reason)
        # The owner authoritatively reports which effects with this ID exist;
        # a partially applied multi-owner stage is resumed by the same ID.
        return Observation('absent', safe_to_execute=True)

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
        for kind, _ in CONSENTS.get(stage, ()):
            if fixture.consent(kind, operation_id) == 'absent':
                fixture.request_consent(kind, operation_id)
        if any(fixture.consent(kind, operation_id) != 'approved' for kind, _ in CONSENTS.get(stage, ())):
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

    def _interrupt(self) -> None:
        # The supervising parent kills this whole process group on this marker.
        being_seed._write(self.fixture.root / 'journal' / 'interrupt.json', {'reached': True})
        time.sleep(120)
        raise Interrupted()

    # -- acceptance over the actual fixture paths ----------------------------
    def converse(self, message: str, *, owner: str | None) -> str | None:
        """Owner-authenticated Conversation request answered by the simulator provider."""
        fixture = self.fixture
        home, route, account = fixture.record('home'), fixture.record('conversation'), fixture.record('account')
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
        identity, membership = fixture.record('identity'), fixture.record('membership')
        body = fixture.record('body') if self.host is None else ({'running': True} if self._actual_body() else None)
        if not (identity and membership and body):
            return None
        intent = fixture.intent('founder_identity_approval', identity['operation_id'])
        probe = 'qualification-probe'
        expected = 'simulator:' + hashlib.sha256(probe.encode()).hexdigest()[:16]
        return {
            'verified': True,
            'identity_verified': fixture.verify(intent, identity['intent_signature']),
            'provider_configured': fixture.record('account') is not None,
            'conversation_verified': (self.converse(probe, owner=fixture.plan['owner']) == expected
                                      and self.converse(probe, owner=None) is None
                                      and self.converse(probe, owner='foreign') is None),
            'shared_login_verified': fixture.record('home') is not None and fixture.record('pairing') is not None,
            'native_running_verified': body.get('running') is True,
            'tribe_membership_verified': fixture.verify(membership['intent'], membership['receipt']),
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
        if self.host is not None:
            # The marked VM and its volumes retire while the host grant still
            # authorizes this exact plan; absence is read back from Incus.
            from tools import qualify_onboarding_incus
            actual = qualify_onboarding_incus.retire(self.host, fixture.plan)
        grant = fixture.root / 'grants' / (fixture.plan['name'] + '.json')
        being_seed._write(grant, {**being_seed._read(grant), 'revoked': True})
        remaining = [service for service in SERVICES if fixture._record_path(service).exists()]
        retired = not remaining and actual.get('instances_and_volumes_remaining', 0) == 0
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
    status, result = Worker(store, lambda: backend, concurrency=1).until(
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
    if incus is not None:
        from tools import qualify_onboarding_incus
        qualify_onboarding_incus.verify_project(qualify_onboarding_incus.ProjectRun(
            incus['project'], '0' * 64, tuple(incus.get('command', ('incus',)))))
    fixture = Fixture.create(state, name=name, incus=incus)
    preparation_seconds = time.monotonic() - started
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
        if fixture.incus is not None:
            # Never leave the actual disposable VM behind a failed run.
            DisposableBackend(fixture).retire()
        raise
    onboarding_seconds = time.monotonic() - started
    report = _report(fixture, final, invocations, consents, interruption, onboarding_seconds)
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
        waits = sum(consents[kind]['wait_seconds'] for kind, _ in CONSENTS.get(stage, ()) if kind in consents)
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
    from tools.qualify_onboarding_incus import REAL_STAGES
    actual = REAL_STAGES if fixture.incus is not None else ()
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
        not_established=([] if actual else ['cold-vm-or-incus-placement']) + [
            'real-identity-custody-ceremony', 'real-access-ssh-and-provider-account',
            'real-home-and-conversation-deployment', 'provider-login', 'human-device-acceptance',
            'real-matrix-group-roster'])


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
    actual.add_argument('--guest-package', type=Path,
                        help='pinned rsync .deb for a network-isolated guest that lacks it')
    actual.add_argument('--guest-package-sha256')
    args = parser.parse_args(argv)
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
                or (args.guest_package is None) != (args.guest_package_sha256 is None)):
            parser.error('a dedicated project, pool, pinned image and sealed code are required')
        incus = dict(project=args.incus_project, pool=args.pool, image=args.image, code=str(args.code),
                     release_digest=args.release_digest)
        if args.guest_package is not None:
            incus.update(guest_package=str(args.guest_package.resolve()),
                         guest_package_sha256=args.guest_package_sha256)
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
