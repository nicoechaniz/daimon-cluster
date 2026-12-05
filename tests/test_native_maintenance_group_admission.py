"""Code maintenance reaches a companion admitted through group admission."""
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from clusterctl import being_seed, onboarding_host, onboarding_managed as managed
from clusterctl.onboarding import OnboardingError


@dataclass(frozen=True)
class Config:
    admission: Path | None
    jobs: Path
    group_admission: Path | None = None
    peer: Path | None = None


def settings(tmp_path, **changes):
    value = {**dict(schema='cluster-onboarding-managed-runtime/v2', mode='native-admission-only',
        host_port=1, guest_port=2, authority_key_id='a', authority_public_key='b',
        registrar_key_id='c', registrar_key='/held/key', registry='/held/registry',
        state='/held/state', visibility_installation=None), **changes}
    path = tmp_path / 'admission.json'
    being_seed._write(path, value)
    return path


def test_admission_only_companion_drops_membership_selections(tmp_path):
    config = Config(settings(tmp_path), tmp_path / 'jobs', group_admission=Path('/held/group.json'),
                    peer=Path('/held/peer.json'))
    selected = managed.native_maintenance_config(config)
    assert selected == Config(config.admission, config.jobs)
    # The original configuration object is not changed.
    assert config.group_admission == Path('/held/group.json')


@pytest.mark.parametrize('changes', [dict(mode='full'), dict(schema='cluster-onboarding-managed-runtime/v1')])
def test_other_runtimes_keep_their_group_selection(tmp_path, changes):
    config = Config(settings(tmp_path, **changes), tmp_path / 'jobs', group_admission=Path('/held/group.json'))
    assert managed.native_maintenance_config(config) is config


def test_without_group_or_admission_nothing_is_read(tmp_path):
    plain = Config(tmp_path / 'absent.json', tmp_path / 'jobs')
    assert managed.native_maintenance_config(plain) is plain
    none = Config(None, tmp_path / 'jobs', group_admission=Path('/held/group.json'))
    assert managed.native_maintenance_config(none) is none


def test_maintenance_backend_composes_the_native_owner(tmp_path, monkeypatch):
    config = Config(settings(tmp_path), tmp_path / 'jobs', group_admission=Path('/held/group.json'))
    monkeypatch.setattr(onboarding_host.HostConfig, 'load', staticmethod(lambda _path: config))
    class Jobs:
        def __init__(self, path):
            assert path == config.jobs
        def _load(self, name):
            return dict(plan=dict(name=name))
    monkeypatch.setattr(managed, 'JobStore', Jobs)
    seen = []
    monkeypatch.setattr(onboarding_host, 'HostBackend',
        lambda selected, run=None: seen.append(selected) or SimpleNamespace(config=selected))
    backend, plans = managed.maintenance_backend('/held/host.json', None, ['emma'])
    assert plans == {'emma': dict(name='emma')}
    assert seen == [Config(config.admission, config.jobs)]
    assert backend.config.group_admission is None


def test_managed_runtime_still_refuses_group_selection_directly(tmp_path):
    path = settings(tmp_path)
    backend = SimpleNamespace(config=SimpleNamespace(admission=path, group_admission=Path('/held/group.json'),
        peer=None, instance_type='virtual-machine'))
    with pytest.raises(OnboardingError, match='invalid_onboarding_managed_configuration'):
        managed.ManagedRuntime(backend)
