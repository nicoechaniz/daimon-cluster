"""The actual-Incus stages of the disposable e2e run stay inside their project."""
import hashlib
import io
import json
import os
import stat
import tarfile
from types import SimpleNamespace

import pytest

from clusterctl.onboarding import OnboardingError
from tools import qualify_onboarding_incus as incus

MARKER = 'a' * 64


def recorder(monkeypatch, *, returncode=0, stdout='{}'):
    calls = []
    def run(argv, **options):
        calls.append(argv)
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr='private detail')
    monkeypatch.setattr(incus.subprocess, 'run', run)
    return calls


def test_project_run_scopes_every_command_and_marks_created_resources(monkeypatch):
    calls = recorder(monkeypatch)
    run = incus.ProjectRun('qualify-e2e', MARKER, ('sudo', '-n', 'incus'))
    run(['init', 'image', 'dm-qualify-e2e-x', '--vm'])
    run(['storage', 'volume', 'create', 'pool', 'dm-qualify-e2e-x-home', 'size=12GiB'])
    run(['query', '/1.0/instances/dm-qualify-e2e-x/state'])
    run(['query', '/1.0/storage-pools/pool/volumes?recursion=1'])
    run(['delete', 'dm-qualify-e2e-x', '--force'])
    assert calls[0] == ['sudo', '-n', 'incus', '--force-local', '--project', 'qualify-e2e', 'init', 'image',
                        'dm-qualify-e2e-x', '--vm', '--config', incus.MARKER + '=' + MARKER]
    assert calls[1][-1] == incus.MARKER + '=' + MARKER
    # The query command takes the project in its URL, never as a flag.
    assert calls[2] == ['sudo', '-n', 'incus', '--force-local', 'query',
                        '/1.0/instances/dm-qualify-e2e-x/state?project=qualify-e2e']
    assert calls[3][-1].endswith('?recursion=1&project=qualify-e2e')
    assert calls[4][:6] == ['sudo', '-n', 'incus', '--force-local', '--project', 'qualify-e2e']
    assert all(incus.MARKER not in ' '.join(argv) for argv in calls[2:])


@pytest.mark.parametrize('project', ['default', 'qualify-', 'Qualify-e2e', 'qualify-e2e/../default'])
def test_project_run_refuses_anything_but_a_qualify_project(project):
    with pytest.raises(OnboardingError, match='qualification_project_required'):
        incus.ProjectRun(project, MARKER)


def test_failed_incus_call_discloses_no_output(monkeypatch):
    recorder(monkeypatch, returncode=1)
    with pytest.raises(OnboardingError) as error:
        incus.ProjectRun('qualify-e2e', MARKER)(['list', '--format=json'])
    assert str(error.value) == 'onboarding_host_operation_failed'


@pytest.mark.parametrize('change', [
    {'restricted': 'false'}, {'features.images': 'true'}, {'features.profiles': 'false'},
    {'features.storage.volumes': 'false'}, 'profile'])
def test_project_must_be_restricted_isolated_with_an_empty_default_profile(change):
    project = {'config': {'restricted': 'true', 'features.images': 'false', 'features.profiles': 'true',
                          'features.storage.volumes': 'true'}}
    profile = {'config': {}, 'devices': {}}
    def run(argv):
        return json.dumps(project if argv[1].startswith('/1.0/projects/') else profile)
    run.project = 'qualify-e2e'
    incus.verify_project(run)
    if change == 'profile':
        profile['devices'] = {'eth0': {'type': 'nic', 'network': 'shared'}}
    else:
        project['config'].update(change)
    with pytest.raises(OnboardingError, match='qualification_isolated_empty_profile_required'):
        incus.verify_project(run)


class Guest:
    def __init__(self, ready):
        self.ready, self.calls = ready, []

    def instance(self, plan):
        return 'dm-' + plan['name']

    def _dispatch(self, plan, argv, **options):
        self.calls.append(argv)
        return json.dumps(self.ready) if argv[-1].endswith("is not None))") else ''


def test_guest_prerequisite_is_seeded_only_when_missing_and_only_from_its_pin(tmp_path):
    plan = {'name': 'qualify-e2e-x'}
    package = tmp_path / 'rsync.deb'
    package.write_bytes(b'pinned package')
    pin = hashlib.sha256(b'pinned package').hexdigest()
    ready = Guest(True)
    assert incus.seed_prerequisites(ready, plan, {}) is False and len(ready.calls) == 1
    with pytest.raises(OnboardingError, match='qualification_guest_prerequisite_required'):
        incus.seed_prerequisites(Guest(False), plan, {})
    with pytest.raises(OnboardingError, match='qualification_guest_prerequisite_changed'):
        incus.seed_prerequisites(Guest(False), plan, dict(guest_package=str(package), guest_package_sha256='0' * 64))
    missing = Guest(False)
    assert incus.seed_prerequisites(missing, plan, dict(guest_package=str(package), guest_package_sha256=pin))
    assert missing.calls[1][:3] == ['file', 'push', str(package)]
    assert missing.calls[2][-1] == pin


def test_build_keeps_pinned_hmk_scripts_readable_under_operator_umask(tmp_path, monkeypatch):
    from clusterctl import onboarding_release
    from tools import build_onboarding_code
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w') as stream:
        for name, raw in (('scripts/memoryctl.py', b'print(1)\n'), ('scripts/native_records.py', b'# fixture\n'),
                          ('LICENSE', b'license\n')):
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            stream.addfile(info, io.BytesIO(raw))
    monkeypatch.setattr(build_onboarding_code.subprocess, 'run',
                        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=archive.getvalue()))
    commons = tmp_path / 'commons'
    commons.mkdir()
    (tmp_path / 'out').mkdir(mode=0o700)
    profile = dict(schema=onboarding_release.PROFILE, model='fixture', reasoning='low', approval='never',
                   sandbox='read-only', skills=[], primary_store='store-001')
    previous = os.umask(0o077)
    try:
        build_onboarding_code.build(tmp_path, commons, profile, tmp_path / 'out' / 'code')
    finally:
        os.umask(previous)
    for name in ('hmk/scripts/memoryctl.py', 'hmk/LICENSE'):
        assert stat.S_IMODE((tmp_path / 'out' / 'code' / name).stat().st_mode) == 0o644
