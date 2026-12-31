"""A lock outlives its process only while nobody can tell that it ended."""
from __future__ import annotations

import json
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from clusterctl import locks

HOLD = ("import sys,time\nfrom clusterctl import locks\n"
        "with locks.acquire(sys.argv[1], 'body', sys.argv[2], ends_with_process=sys.argv[2] == 'rebirth-start'):\n print('held', flush=True); time.sleep(60)")


@pytest.fixture
def held(tmp_path, request):
    operation = getattr(request, "param", "rebirth-start")
    process = subprocess.Popen([sys.executable, "-c", HOLD, str(tmp_path), operation], stdout=subprocess.PIPE, text=True,
                               cwd=Path(locks.__file__).parents[1])
    assert process.stdout.readline() == "held\n"
    yield process
    process.kill()
    process.wait()
    process.stdout.close()


def test_a_start_that_was_killed_does_not_hold_the_next_one(tmp_path, held):
    with pytest.raises(locks.LockConflict):
        with locks.acquire(tmp_path, "body", "rebirth-start"):
            pass
    held.send_signal(signal.SIGTERM)
    held.wait()
    with locks.acquire(tmp_path, "body", "rebirth-start") as taken:
        assert taken.stale_holder["pid"] == held.pid
    assert not (tmp_path / "locks/body.lock").exists()


@pytest.mark.parametrize("held", ["park"], indirect=True)
def test_what_an_ended_command_dispatched_keeps_its_grace_period(tmp_path, held):
    """Its child may still be working: only the age releases it."""
    held.kill()
    held.wait()
    with pytest.raises(locks.LockConflict):
        with locks.acquire(tmp_path, "body", "wake", ends_with_process=True):
            pass
    with locks.acquire(tmp_path, "body", "wake", stale_ms=-1) as taken:
        assert taken.stale_holder["operation"] == "park"


def test_a_process_nobody_collected_yet_has_ended(tmp_path, held):
    held.send_signal(signal.SIGKILL)
    for _ in range(200):
        if locks._process(held.pid) is None:
            break
        time.sleep(0.05)
    with locks.acquire(tmp_path, "body", "stop"):
        pass


def _record(tmp_path, **changes):
    path = tmp_path / "locks/body.lock"
    path.parent.mkdir(exist_ok=True)
    row = {"operation": "x", "pid": 1, "ts_ms": int(time.time() * 1000), **changes}
    path.write_text(json.dumps({name: value for name, value in row.items() if value is not None}))


@pytest.mark.parametrize("kind", ["earlier-format", "another-namespace", "unreadable", "alive"])
def test_a_young_lock_stays_when_its_end_is_not_certain(tmp_path, kind, held):
    boot, *space, _pid, start = locks._self_process().split(":")
    gone = 2**22 + 5  # beyond the largest PID
    named = {"earlier-format": None, "another-namespace": f"{boot}:pid:[1]:{gone}:{start}", "unreadable": "x",
             "alive": locks._process(held.pid)}[kind]
    _record(tmp_path, pid=held.pid if kind == "alive" else gone, process=named)
    with pytest.raises(locks.LockConflict):
        with locks.acquire(tmp_path, "body", "stop"):
            pass


@pytest.mark.parametrize("kind", ["earlier-boot", "reused-pid"])
def test_a_lock_of_another_life_of_the_same_pid_is_replaced(tmp_path, kind, held):
    boot, *space, pid, start = locks._process(held.pid).split(":")
    row = ["other" if kind == "earlier-boot" else boot, *space, pid, start if kind == "earlier-boot" else "1"]
    _record(tmp_path, pid=held.pid, process=":".join(row))
    with locks.acquire(tmp_path, "body", "stop"):
        pass


def test_a_process_that_proc_hides_is_not_taken_for_ended(tmp_path, monkeypatch, held):
    named, real = locks._process(held.pid), locks._process

    def hidden(pid):
        if pid == held.pid:
            raise FileNotFoundError(pid)
        return real(pid)
    monkeypatch.setattr(locks, "_process", hidden)
    _record(tmp_path, pid=held.pid, process=named)
    with pytest.raises(locks.LockConflict):
        with locks.acquire(tmp_path, "body", "stop"):
            pass


def test_only_one_of_many_replaces_an_ended_holder(tmp_path):
    boot, *space, _pid, start = locks._self_process().split(":")
    gone = 2**22 + 5
    _record(tmp_path, pid=gone, process=":".join([boot, *space, str(gone), start]))

    def take(_):
        try:
            with locks.acquire(tmp_path, "body", "start"):
                time.sleep(1)
                return 1
        except locks.LockConflict:
            return 0
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(take, range(8))) == 1
