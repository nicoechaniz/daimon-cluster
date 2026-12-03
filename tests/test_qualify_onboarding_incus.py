"""The actual-Incus stages of the disposable e2e run stay inside their project."""
import hashlib
import io
import json
import os
import stat
import tarfile
from pathlib import Path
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
        self.ready, self.calls = list(ready), []

    def instance(self, plan):
        return 'dm-' + plan['name']

    def _dispatch(self, plan, argv, **options):
        self.calls.append(argv)
        if 'dpkg-query' in ' '.join(argv):
            return json.dumps(self.ready.pop(0))
        return ''


def manifest(tmp_path, *, requested=('python3-venv', 'rsync')):
    rows = []
    for name in ('python3-venv', 'rsync', 'libfixture1'):
        raw = ('pinned ' + name).encode()
        (tmp_path / (name + '_1.0_amd64.deb')).write_bytes(raw)
        rows.append(dict(package=name, version='1.0', file=name + '_1.0_amd64.deb',
                         sha256=hashlib.sha256(raw).hexdigest()))
    raw = json.dumps(dict(schema=incus.PACKAGES_SCHEMA, requested=list(requested), packages=rows)).encode()
    (tmp_path / 'manifest.json').write_bytes(raw)
    return dict(guest_packages=str(tmp_path / 'manifest.json'), guest_packages_sha256=hashlib.sha256(raw).hexdigest())


def test_guest_packages_are_seeded_only_when_missing_and_only_from_their_pins(tmp_path):
    plan = {'name': 'qualify-e2e-x'}
    selection = manifest(tmp_path)
    ready = Guest([True])
    assert incus.seed_prerequisites(ready, plan, selection) is False and len(ready.calls) == 1
    assert ready.calls[0][-2:] == ['python3-venv', 'rsync']
    with pytest.raises(OnboardingError, match='qualification_guest_prerequisite_required'):
        incus.seed_prerequisites(Guest([False]), plan, {})
    missing = Guest([False, True])
    assert incus.seed_prerequisites(missing, plan, selection)
    pushed = [argv for argv in missing.calls if argv[:2] == ['file', 'push']]
    assert [Path(argv[2]).name for argv in pushed] == ['python3-venv_1.0_amd64.deb', 'rsync_1.0_amd64.deb',
                                                         'libfixture1_1.0_amd64.deb']
    install = next(argv for argv in missing.calls if 'dpkg' in ' '.join(argv) and 'dpkg-query' not in ' '.join(argv))
    assert json.loads(install[-1]) == {row['file']: row['sha256'] for row in json.loads(
        (tmp_path / 'manifest.json').read_bytes())['packages']}
    # Still missing after the install is a refusal, not a silent success.
    with pytest.raises(OnboardingError, match='qualification_guest_prerequisite_required'):
        incus.seed_prerequisites(Guest([False, False]), plan, selection)


@pytest.mark.parametrize('change', ['manifest-pin', 'package-bytes', 'extra-field'])
def test_changed_package_manifest_or_bytes_are_refused_before_any_push(tmp_path, change):
    selection = manifest(tmp_path)
    if change == 'manifest-pin':
        selection['guest_packages_sha256'] = '0' * 64
    elif change == 'package-bytes':
        (tmp_path / 'rsync_1.0_amd64.deb').write_bytes(b'changed')
    else:
        value = json.loads((tmp_path / 'manifest.json').read_bytes())
        value['packages'][0]['script'] = 'postinst'
        raw = json.dumps(value).encode()
        (tmp_path / 'manifest.json').write_bytes(raw)
        selection['guest_packages_sha256'] = hashlib.sha256(raw).hexdigest()
    guest = Guest([False])
    with pytest.raises(OnboardingError):
        incus.seed_prerequisites(guest, {'name': 'qualify-e2e-x'}, selection)
    assert not [argv for argv in guest.calls if argv[:2] == ['file', 'push']]


def test_plan_resources_fit_the_project_disk_limit():
    assert incus.RESOURCES['root_gib'] + incus.RESOURCES['home_gib'] + incus.RESOURCES['cold_gib'] <= 45 - 1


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
