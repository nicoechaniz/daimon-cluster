"""Actual environment, context and memory stages for the disposable e2e run.

The ordinary `HostBackend` adapters run against one dedicated, operator-created
`qualify-*` Incus project: a cold VM from a pinned local image, its Home and cold
volumes, the sealed receiving code and a fresh empty-history being seed. Every
instance and volume this run creates carries the disposable marker, so retirement
deletes only those exact resources and verifies their absence.

Nothing here reads a real roster, custody, account, Home or body. The actual
identity stage (isolated test custody) and the disposable Home live in
`tools.qualify_onboarding_identity` and `tools.qualify_onboarding_home`;
access, the Conversation route and Matrix stay with the synthetic owners of
`tools.qualify_onboarding_e2e`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

from clusterctl import being_seed, onboarding_input, onboarding_release
from clusterctl.onboarding import OnboardingError, digest, private_directory
from clusterctl.onboarding_host import HostBackend, HostConfig
from clusterctl.onboarding_qualification import cleanup_disposable

PROJECT = re.compile(r'qualify-[a-z0-9-]{1,21}\Z')
POOL = re.compile(r'[a-z0-9][a-z0-9-]{0,62}\Z')
FINGERPRINT = re.compile(r'[0-9a-f]{64}\Z')
REAL_STAGES = ('environment', 'context', 'memory')
STAGE_SERVICE = {'environment': 'body', 'context': 'context', 'memory': 'memory'}
MARKER = 'user.dm.onboarding-disposable'
# Bounded: root + Home + cold (the deployed 8 + 22 GiB profile plus 4 GiB cold)
# stay inside a 45 GiB project disk limit, including the VM state volume.
RESOURCES = dict(root_gib=8, home_gib=22, cold_gib=4, cpu=2, memory_gib=4)
SEED_OWNER = 'qualify-human'


class ProjectRun:
    """Run Incus only inside the selected project and mark what this run creates."""

    def __init__(self, project: str, marker: str, incus: tuple[str, ...] = ('incus',)):
        if not PROJECT.fullmatch(project) or not FINGERPRINT.fullmatch(marker):
            raise OnboardingError('qualification_project_required')
        self.project, self.marker, self.incus = project, marker, tuple(incus)
        # Long-lived owner sessions use this same project-scoped invocation.
        self.session_incus = (*self.incus, '--force-local', '--project', project)

    def __call__(self, argv: list[str], *, timeout_seconds: float | None = None,
                 input_data: str | None = None) -> str:
        argv = list(argv)
        if argv[0] == 'init':
            argv += ['--config', MARKER + '=' + self.marker]
        elif argv[:3] == ['storage', 'volume', 'create']:
            argv.append(MARKER + '=' + self.marker)
        command = [*self.incus, '--force-local']
        if argv[0] == 'query':
            argv[1] += ('&' if '?' in argv[1] else '?') + 'project=' + self.project
        else:
            command += ['--project', self.project]
        try:
            result = subprocess.run([*command, *argv], capture_output=True, text=True, check=False,
                                    timeout=1800 if timeout_seconds is None else timeout_seconds,
                                    **({} if input_data is None else {'input': input_data}))
        except (OSError, subprocess.TimeoutExpired):
            raise OnboardingError('onboarding_host_operation_failed') from None
        if result.returncode:
            raise OnboardingError('onboarding_host_operation_failed')
        return result.stdout


def verify_project(run: ProjectRun) -> None:
    """Refuse anything but an isolated, empty-profile, restricted qualify project."""
    project = json.loads(run(['query', '/1.0/projects/' + run.project]))
    profile = json.loads(run(['query', '/1.0/profiles/default']))
    config = project.get('config', {})
    if (config.get('features.profiles') != 'true' or config.get('features.storage.volumes') != 'true'
            or config.get('features.images') != 'false' or config.get('restricted') != 'true'
            or profile.get('devices') or profile.get('config')):
        raise OnboardingError('qualification_isolated_empty_profile_required')


def prepare(root: Path, name: str, *, code: Path, release_digest: str, owner: str = SEED_OWNER,
            resources: dict | None = None) -> dict:
    """Verify the sealed receiving code and freeze one fresh empty-history seed."""
    if not FINGERPRINT.fullmatch(release_digest):
        raise OnboardingError('qualification_release_required')
    onboarding_release.verify(code, release_digest, uid=os.geteuid())
    intake = private_directory(root / 'intake', create=True)
    being_seed.create(intake, dict(name=name, label='Disposable Qualification Being', mode='new',
                                   soul='A disposable synthetic being with no previous memories.'),
                      owner=owner, key=str(uuid.uuid4()))
    being_seed.queue_prepare(intake, name, None, owner=owner)
    being_seed.prepare(intake, name, None, owner=owner)
    private_directory(root / 'inputs', create=True)
    private_directory(root / 'views', create=True)
    captured = onboarding_input.capture(intake / 'being-seeds' / name / 'received', root / 'inputs' / name,
                                        source_uid=os.geteuid(), seed_mode='new')
    return dict(seed_digest=captured['seed_digest'], release_digest=release_digest,
                resources=dict(RESOURCES if resources is None else resources))


def host_backend(root: Path, selection: dict, plan: dict) -> HostBackend:
    incus = selection
    run = ProjectRun(incus['project'], digest(plan), tuple(incus.get('command', ('incus',))))
    config = HostConfig(root / 'jobs', root / 'grants', incus['image'], incus['image'], plan['release_digest'],
                        incus['pool'], 'default', 1, inputs=root / 'inputs', code=Path(incus['code']),
                        views=root / 'views', qualification=True, instance_type='virtual-machine',
                        cold_pool=incus['pool'])
    return HostBackend(config, run=run)


PACKAGES_SCHEMA = 'cluster-qualification-guest-packages/v1'
PACKAGE_FILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+~%_-]{0,200}\.deb\Z')
PACKAGE_NAME = re.compile(r'[a-z0-9][a-z0-9.+-]{0,100}\Z')


def package_manifest(path: Path, pin: str) -> dict:
    """Read an operator-pinned package manifest and verify every listed .deb."""
    raw = Path(path).read_bytes()
    if not FINGERPRINT.fullmatch(pin or '') or hashlib.sha256(raw).hexdigest() != pin:
        raise OnboardingError('qualification_guest_prerequisite_changed')
    value = json.loads(raw)
    try:
        if (set(value) != {'schema', 'requested', 'packages'} or value['schema'] != PACKAGES_SCHEMA
                or not value['requested'] or not value['packages']
                or any(not PACKAGE_NAME.fullmatch(name) for name in value['requested'])):
            raise ValueError
        for row in value['packages']:
            if (set(row) != {'package', 'version', 'file', 'sha256'} or not PACKAGE_NAME.fullmatch(row['package'])
                    or not PACKAGE_FILE.fullmatch(row['file']) or not FINGERPRINT.fullmatch(row['sha256'])):
                raise ValueError
            if hashlib.sha256((Path(path).parent / row['file']).read_bytes()).hexdigest() != row['sha256']:
                raise OnboardingError('qualification_guest_prerequisite_changed')
    except (KeyError, TypeError, ValueError, OSError):
        raise OnboardingError('qualification_guest_prerequisite_required') from None
    return value


def seed_prerequisites(backend: HostBackend, plan: dict, selection: dict) -> bool:
    """Offline stand-in for the bundle's apt step in a network-isolated project.

    The guest has no network. Only the operator-pinned Debian packages of one
    manifest (python3-venv for the SDK venv, rsync for native state placement,
    git and nodejs) are installed, each verified by SHA-256 on the host and
    again in the guest, and only when a requested package is missing.
    """
    name = backend.instance(plan)
    manifest = selection.get('guest_packages')
    requested = (['rsync'] if manifest is None
                 else package_manifest(Path(manifest), selection.get('guest_packages_sha256', ''))['requested'])
    probe = ('import json,subprocess,sys; print(json.dumps(all(subprocess.run(["dpkg-query","-W",'
             '"-f=${Status}",p],capture_output=True,text=True).stdout=="install ok installed" for p in sys.argv[1:])))')
    if json.loads(backend._dispatch(plan, ['exec', name, '--', 'python3', '-B', '-I', '-c', probe, *requested])):
        return False
    if not manifest:
        raise OnboardingError('qualification_guest_prerequisite_required')
    value = package_manifest(Path(manifest), selection['guest_packages_sha256'])
    target = '/root/qualify-packages'
    backend._dispatch(plan, ['exec', name, '--', 'install', '-d', '-m', '0700', target])
    for row in value['packages']:
        backend._dispatch(plan, ['file', 'push', str(Path(manifest).parent / row['file']),
                                 name + target + '/' + row['file']])
    pins = json.dumps({row['file']: row['sha256'] for row in value['packages']})
    install = '''import hashlib,json,os,shutil,subprocess,sys
d,pins=sys.argv[1],json.loads(sys.argv[2])
if sorted(os.listdir(d))!=sorted(pins):raise SystemExit('qualification_guest_prerequisite_changed')
for f,h in pins.items():
 if hashlib.sha256(open(os.path.join(d,f),'rb').read()).hexdigest()!=h:raise SystemExit('qualification_guest_prerequisite_changed')
subprocess.run(['dpkg','-i',*[os.path.join(d,f) for f in sorted(pins)]],check=True,capture_output=True,
 env=dict(os.environ,DEBIAN_FRONTEND='noninteractive'))
shutil.rmtree(d)
'''
    backend._dispatch(plan, ['exec', name, '--', 'python3', '-B', '-I', '-c', install, target, pins],
                      timeout_seconds=600)
    if not json.loads(backend._dispatch(plan, ['exec', name, '--', 'python3', '-B', '-I', '-c', probe, *requested])):
        raise OnboardingError('qualification_guest_prerequisite_required')
    return True


def retire(backend: HostBackend, plan: dict) -> dict:
    """Delete only this run's marked VM and volumes, then read back their absence."""
    name = backend.instance(plan)
    cleanup_disposable(backend, plan)
    _, volumes = backend._inventory()
    cold = [row for row in volumes if row.get('name') == name + '-cold' and row.get('type') == 'custom']
    for _row in cold:
        value = json.loads(backend.run(['query', '/1.0/storage-pools/' + backend.config.pool
                                        + '/volumes/custom/' + name + '-cold']))
        if value.get('config', {}).get(MARKER) != digest(plan):
            raise OnboardingError('disposable_qualification_marker_required')
        backend._dispatch(plan, ['storage', 'volume', 'delete', backend.config.pool, name + '-cold'])
    instances, volumes = backend._inventory()
    remaining = ([row['name'] for row in instances if row.get('name') == name]
                 + [row['name'] for row in volumes if row.get('type') == 'custom'
                    and row.get('name') in {name + '-home', name + '-cold'}])
    return dict(instances_and_volumes_remaining=len(remaining))
