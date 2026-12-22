"""Bounded retention of superseded SDK generations and native runtime copies."""
import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from clusterctl import native_body, onboarding_sdk
from clusterctl.onboarding_sdk import retention_references
from tests.test_native_body import placement
from tests.test_onboarding_sdk import fixture

NOW = 2_000_000_000.0
OLD = NOW - 30 * 86400


def name(seed: str) -> str:
    return (seed * 64)[:64]


def fake_proc(root: Path, processes: dict[str, bytes], mountinfo: bytes = b'') -> Path:
    for pid, command in processes.items():
        (root / pid).mkdir(parents=True)
        (root / pid / 'cmdline').write_bytes(command)
        (root / pid / 'mountinfo').write_bytes(mountinfo)
    (root / 'self').mkdir(parents=True, exist_ok=True)
    (root / 'self/mountinfo').write_bytes(mountinfo)
    return root


def generation(parent: Path, digest: str, *, at: float | None = OLD, size: int = 4096) -> Path:
    path = parent / digest
    (path / 'venv/lib').mkdir(parents=True)
    (path / 'venv/lib/payload.bin').write_bytes(b'x' * size)
    if at is not None:
        (path / 'installation.json').write_text('{}')
        os.utime(path / 'installation.json', (at, at))
    return path


def code_tree(root: Path, digest: str, sdk: dict) -> Path:
    path = root / digest
    (path / 'sdk').mkdir(parents=True)
    (path / 'sdk/sdk.json').write_text(json.dumps(sdk))
    return path


def test_references_cover_processes_units_and_configs_but_not_history(tmp_path):
    live, token, mounted, previous, configured, bare, history, skipped = (
        name(c) for c in '12345678')
    proc = fake_proc(tmp_path / 'proc', {
        '10': f'/home/agent/.local/share/daimon-matrix/sdk/{live}/venv/bin/python\0-B\0-c'.encode(),
        '11': f'python3\0--runtime-digest\0{token}'.encode(),
    }, mountinfo=f'36 25 0:32 / /opt/daimon-onboarding-runtime/{mounted} ro - virtiofs x ro\n'.encode())
    units = tmp_path / 'units'
    (units / 'daimon-matrix-x.service.d').mkdir(parents=True)
    (units / ('daimon-matrix-x.service.' + 'f' * 64 + '.previous')).write_text(
        f'ExecStart=/opt/py -B -c x /opt/daimon-onboarding-runtime/{previous}\n')
    configs = tmp_path / 'configs'
    (configs / 'state').mkdir(parents=True)
    (configs / 'gateway.toml.phase2').write_text(f'command = "/opt/daimon-onboarding-runtime/{configured}"\n')
    (configs / 'selection.json').write_text(json.dumps({'runtime_digest': bare}))
    (configs / 'state/receipts.jsonl').write_text(f'/opt/daimon-onboarding-runtime/{history}\n')
    (configs / 'ignored').mkdir()
    (configs / 'ignored/x.toml').write_text(f'/opt/daimon-onboarding-runtime/{skipped}\n')
    found = retention_references(proc_root=proc, units=[units, tmp_path / 'absent'],
                                 configs=[configs], skip=[configs / 'ignored'])
    assert found['daimon-matrix/sdk'] == {live}
    assert found['/opt/daimon-onboarding-runtime'] == {mounted, previous, configured}
    assert token in found['tokens']
    # Bare digests in ordinary state files are history, not selection.
    assert bare not in found['tokens'] and history not in str(found) and skipped not in str(found)


def test_incomplete_scan_refuses_before_any_removal(tmp_path):
    proc = fake_proc(tmp_path / 'proc', {'1': b'init'})
    units = tmp_path / 'units-file'
    units.write_text('not a directory')
    with pytest.raises(onboarding_sdk.RetentionRefused, match='unit_scan_incomplete'):
        retention_references(proc_root=proc, units=[units], configs=[], skip=[])
    empty = tmp_path / 'empty-proc'
    empty.mkdir()
    with pytest.raises(onboarding_sdk.RetentionRefused, match='process_scan_unavailable'):
        retention_references(proc_root=empty, units=[], configs=[], skip=[])
    home = tmp_path / 'home'
    parent = home / '.local/share/daimon-matrix/sdk'
    parent.mkdir(parents=True)
    current, old = generation(parent, name('a'), at=NOW), generation(parent, name('b'))
    record = onboarding_sdk.prune_superseded(home, current.name, proc_root=empty, now=NOW,
        references=lambda: retention_references(proc_root=empty, units=[], configs=[], skip=[]),
        runtime_root=tmp_path / 'runtime', base_root=tmp_path / 'base')
    assert record['refused'] == 'process_scan_unavailable' and record['removed'] == []
    assert old.exists() and current.exists()
    logged = [json.loads(line) for line in (parent / '.retention.jsonl').read_text().splitlines()]
    assert logged == [record]


def test_prune_keeps_current_live_rollback_base_and_referenced_generations(tmp_path):
    home = tmp_path / 'home'
    parent = home / '.local/share/daimon-matrix/sdk'
    parent.mkdir(parents=True)
    base_sdk = {'schema': 'base', 'matrix_commit': '0' * 40, 'wheels': []}
    previous_sdk = {'schema': 'previous', 'matrix_commit': '1' * 40, 'wheels': []}
    base_root, runtime_root = tmp_path / 'base', tmp_path / 'runtime'
    code_tree(base_root, name('c'), base_sdk)
    previous_runtime = code_tree(runtime_root, name('d'), previous_sdk)
    by_base = generation(parent, onboarding_sdk.sdk_json_digest(base_root / name('c')), at=OLD - 9)
    by_previous = generation(parent, onboarding_sdk.sdk_json_digest(previous_runtime), at=OLD - 8)
    live = generation(parent, name('1'), at=OLD - 7)
    oldest, older = generation(parent, name('2'), at=OLD - 6), generation(parent, name('3'), at=OLD - 5)
    superseded = generation(parent, name('4'), at=OLD - 1)
    recent = generation(parent, name('5'), at=NOW - 120)
    rollback = generation(parent, name('8'), at=NOW - 60)
    incomplete = generation(parent, name('6'), at=None)
    current = generation(parent, name('7'), at=NOW)
    (parent / 'not-a-generation').mkdir()
    proc = fake_proc(tmp_path / 'proc', {'42': f'{live}/venv/bin/python\0-B'.replace(
        str(live), '/home/agent/.local/share/daimon-matrix/sdk/' + live.name).encode()})
    units = tmp_path / 'units'
    units.mkdir()
    (units / ('daimon-matrix.service.' + 'e' * 64 + '.previous')).write_text(
        f'ExecStart=python --runtime-code /opt/daimon-onboarding-runtime/{previous_runtime.name}\n')
    record = onboarding_sdk.prune_superseded(home, current.name, proc_root=proc, now=NOW,
        references=lambda: retention_references(proc_root=proc, units=[units], configs=[], skip=[]),
        runtime_root=runtime_root, base_root=base_root)
    assert record['refused'] is None
    assert {row['name'] for row in record['removed']} == {oldest.name, older.name, superseded.name}
    assert all(row['bytes'] >= 4096 and row['complete'] for row in record['removed'])
    for kept in (by_base, by_previous, live, rollback, recent, incomplete, current):
        assert kept.exists(), kept.name
    assert not any(path.exists() for path in (oldest, older, superseded))
    assert (parent / 'not-a-generation').exists()
    assert not list(parent.glob('.retired-*'))
    assert {row['name']: row['reason'] for row in record['skipped']} == {
        recent.name: 'recent', incomplete.name: 'incomplete'}
    assert set(record['kept']) == {by_base.name, by_previous.name, live.name, rollback.name, current.name}
    logged = json.loads((parent / '.retention.jsonl').read_text().splitlines()[-1])
    assert logged == record and str(home) not in json.dumps(logged)


def test_prune_is_bounded_and_never_takes_a_locked_generation(tmp_path):
    home = tmp_path / 'home'
    parent = home / '.local/share/daimon-matrix/sdk'
    parent.mkdir(parents=True)
    olds = [generation(parent, name(c), at=OLD - i) for i, c in enumerate('123')]
    rollback = generation(parent, name('8'), at=OLD + 1)
    current = generation(parent, name('9'), at=NOW)
    proc = fake_proc(tmp_path / 'proc', {'1': b'init'})
    held = os.open(olds[2] / 'lock', os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
    try:
        record = onboarding_sdk.prune_superseded(home, current.name, proc_root=proc, now=NOW,
            max_removals=1, references=lambda: retention_references(
                proc_root=proc, units=[], configs=[], skip=[]),
            runtime_root=tmp_path / 'runtime', base_root=tmp_path / 'base')
    finally:
        os.close(held)
    reasons = {row['name']: row['reason'] for row in record['skipped']}
    assert reasons == {olds[2].name: 'busy', olds[0].name: 'bounded'}
    assert [row['name'] for row in record['removed']] == [olds[1].name]
    assert olds[0].exists() and olds[2].exists() and rollback.exists() and current.exists()


def test_install_prunes_only_after_a_new_generation_and_never_fails_for_it(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(onboarding_sdk, 'prune_superseded',
                        lambda home, current: calls.append(current) or (_ for _ in ()).throw(RuntimeError('x')))
    code, fingerprint, home = fixture(tmp_path)
    venv = onboarding_sdk.install(home, code, fingerprint, code_uid=os.geteuid())
    assert calls == [venv.parent.name]
    assert onboarding_sdk.install(home, code, fingerprint, code_uid=os.geteuid()) == venv
    assert calls == [venv.parent.name]


def test_shipped_runtime_program_is_self_contained_and_prunes_copies(tmp_path):
    namespace = {'__name__': 'retention_fixture'}
    exec(compile(onboarding_sdk.retention_source(), 'retention', 'exec'), namespace)
    root = tmp_path / 'runtime'
    root.mkdir()
    copies = {}
    for i, c in enumerate('12345'):
        copies[c] = root / name(c)
        (copies[c] / 'clusterctl').mkdir(parents=True)
        (copies[c] / 'clusterctl/x.py').write_text('# public code\n')
        os.utime(copies[c], (OLD + i, OLD + i))
    (root / ('.partial-' + name('6') + '-stage')).mkdir()
    proc = fake_proc(tmp_path / 'proc', {'7': f'/opt/daimon-onboarding-runtime/{name("1")}/x'.encode()})
    units = tmp_path / 'units'
    units.mkdir()
    (units / 'unit.service.previous').write_text(f'--runtime-digest {name("2")}\n')
    record = namespace['prune_runtime_copies'](root, name('5'), proc_root=proc, now=NOW,
        references=lambda: namespace['retention_references'](
            proc_root=proc, units=[units], configs=[], skip=[]))
    assert record['refused'] is None and [row['name'] for row in record['removed']] == [name('3')]
    assert sorted(record['kept']) == sorted([name('1'), name('2'), name('4'), name('5')])
    assert not copies['3'].exists() and all(copies[c].exists() for c in '1245')
    assert (root / ('.partial-' + name('6') + '-stage')).exists()
    program = native_body._runtime_retention()
    result = subprocess.run([sys.executable, '-B', '-I', '-c', program,
                             json.dumps(dict(current='not-a-digest', home=str(tmp_path)))],
                            capture_output=True, text=True, timeout=60, check=True)
    assert json.loads(result.stdout)['refused'] == 'retention_current_required'


@pytest.mark.parametrize('outcome', ['recorded', 'unconfirmed', 'deadline'])
def test_native_runtime_retention_never_changes_preparation_and_is_recorded(tmp_path, monkeypatch, outcome):
    locator, _ = placement(tmp_path, {'name': 'fixture'})
    body = native_body.NativeBody.load(locator, {'name': 'fixture'})
    state = tmp_path / 'state'
    state.mkdir()
    commands = []
    def execute(self, argv, **kwargs):
        commands.append((argv, kwargs))
        if outcome == 'unconfirmed':
            raise native_body.OnboardingError('native_receiving_operation_unconfirmed')
        return json.dumps(dict(schema=onboarding_sdk.RETENTION_SCHEMA, kind='runtime-copies',
                               current=name('a'), removed=[dict(name=name('b'), bytes=1, complete=True)]))
    monkeypatch.setattr(native_body.NativeBody, 'execute', execute)
    seconds = 30 if outcome == 'deadline' else 300
    record = body._retain_runtime_copies(name('a'), state=state,
                                         deadline_ns=time.monotonic_ns() + seconds * 1_000_000_000)
    expected = {'recorded': None, 'unconfirmed': 'retention_unconfirmed',
                'deadline': 'retention_deadline_insufficient'}[outcome]
    assert record.get('refused') == expected
    assert json.loads((state / 'runtime-retention.jsonl').read_text()) == record
    if outcome == 'deadline':
        assert commands == []
    else:
        (argv, kwargs), = commands
        assert kwargs['uid'] == 0 and 0 < kwargs['timeout_seconds'] <= 60
        assert argv[:4] == [str(body.python), '-B', '-I', '-c']
        assert json.loads(argv[5]) == dict(current=name('a'), home='/home/agent')
