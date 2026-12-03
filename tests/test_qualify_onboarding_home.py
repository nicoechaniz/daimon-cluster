"""The disposable Home runs from its pinned release inside the guest only."""
import hashlib
import json

import pytest

from clusterctl import being_seed
from clusterctl.onboarding import OnboardingError, digest
from tools import qualify_onboarding_home as home

COORDINATES = dict(being_ref='dm:being:v1:fixture', body_ref='codex:daimon-cluster:qualify-e2e-x',
                   embodiment_id='embodiment:1', incarnation_id='incarnation:1', manifest_hash='a' * 64)


class Guest:
    def __init__(self, *, installed=False, active=False, published=True):
        self.installed, self.active, self.published = installed, active, published
        self.calls = []

    def instance(self, plan):
        return 'dm-' + plan['name']

    def _dispatch(self, plan, argv, *, input_data=None, timeout_seconds=None):
        self.calls.append((argv, input_data))
        text = ' '.join(argv)
        if 'daimon_home' in text and 'isdir' in text:
            return '1' if self.installed else '0'
        if 'is-active' in text and 'stop' not in text:
            return 'active' if self.active else 'inactive'
        if argv[:2] == ['file', 'push'] or argv[-1].endswith('.tar') or 'tarfile' in text:
            self.installed = True
            return ''
        if 'systemd-run' in argv:
            self.active = True
            return ''
        if 'create_connection' in text:
            return 'ready'
        if 'stop' in text:
            self.active = False
            return json.dumps(dict(active=False, state=False, release=False))
        action = argv[-1]
        if action == 'prepare':
            return json.dumps(dict(state='prepared', identity_path='/i', database_path='/d', gateway='/g'))
        if action == 'verify':
            return json.dumps(dict(state='verified', observed=['dac_manifest']))
        if action == 'publish':
            return json.dumps(dict(author=COORDINATES['being_ref'], edition='e', ref='r') if self.published else None)
        if action == 'observe':
            return json.dumps(dict(publication=dict(author=COORDINATES['being_ref'], edition='e', ref='r'),
                                   anonymous_status=401, foreign_status=401))
        return ''


def selected(tmp_path):
    archive = tmp_path / 'home.tar'
    archive.write_bytes(b'pinned home release')
    (tmp_path / 'services' / 'home').mkdir(parents=True, mode=0o700)
    plan = dict(name='qualify-e2e-x', owner='qualify-human')
    return plan, dict(path=str(archive), sha256=hashlib.sha256(b'pinned home release').hexdigest())


def test_home_is_prepared_started_verified_and_published_with_credentials_off_argv(tmp_path):
    plan, release = selected(tmp_path)
    guest = Guest()
    disposable = home.DisposableHome(tmp_path, guest, plan, release, 'operation-1')
    assert disposable.observe(COORDINATES) is None
    disposable.apply(COORDINATES)
    credentials = being_seed._read(tmp_path / 'services/home/credentials.json')
    assert credentials['human'] != credentials['daimon']
    for argv, supplied in guest.calls:
        assert all(token not in ' '.join(argv) for token in credentials.values())
    supplied = [json.loads(data) for _, data in guest.calls if data]
    assert {value['spec']['being_ref'] for value in supplied} == {COORDINATES['being_ref']}
    spec = supplied[0]['spec']
    assert spec['home_url'] == 'http://127.0.0.1:' + str(home.PORT)
    assert spec['identity_sha256'] == digest(COORDINATES) and spec['release_sha256'] == release['sha256']
    assert spec['operation_id'] == 'operation-1' and spec['human_ref'] == 'human:qualify-human'
    started = [argv for argv, _ in guest.calls if 'systemd-run' in argv]
    assert len(started) == 1 and '--uid=1000' in started[0]
    facts = disposable.observe(COORDINATES)
    assert facts['publication_author_verified'] and facts['anonymous_denied'] and facts['foreign_credential_denied']
    # A resumed apply reuses the same credentials and does not start a second unit.
    disposable.apply(COORDINATES)
    assert being_seed._read(tmp_path / 'services/home/credentials.json') == credentials
    assert len([argv for argv, _ in guest.calls if 'systemd-run' in argv]) == 1


def test_unobserved_publication_is_refused(tmp_path):
    plan, release = selected(tmp_path)
    with pytest.raises(OnboardingError, match='qualification_home_publication_unobserved'):
        home.DisposableHome(tmp_path, Guest(published=False), plan, release, 'op').apply(COORDINATES)


def test_changed_release_is_refused_before_any_guest_call(tmp_path):
    plan, release = selected(tmp_path)
    guest = Guest()
    with pytest.raises(OnboardingError, match='qualification_home_release_changed'):
        home.DisposableHome(tmp_path, guest, plan, dict(release, sha256='0' * 64), 'op')
    assert guest.calls == []


def test_retirement_reads_back_absence_and_removes_credentials(tmp_path):
    plan, release = selected(tmp_path)
    guest = Guest()
    disposable = home.DisposableHome(tmp_path, guest, plan, release, 'op')
    disposable.apply(COORDINATES)
    assert disposable.retire() == dict(home_unit_active=False, home_state_remaining=False,
                                       home_release_remaining=False, home_credentials_remaining=False)
