"""Per-instance mutation locks (issue #11).

A mutation on instance ``<name>`` must hold
``<state_dir>/locks/<name>.lock`` for its whole duration. The lock file
is created atomically (``O_CREAT|O_EXCL``) and contains JSON:
``{"operation", "pid", "ts_ms"}``, and ``"process"`` for some holders.

- Concurrent mutation on the same name -> ``LockConflict`` (CLI: exit 6,
  holder info in the error JSON).
- A lock older than ``STALE_MS`` (10 min) is considered abandoned: it is
  broken and the operation proceeds; the previous holder is reported so
  the caller can note the break in the audit event.
- A holder that leaves no work behind when its process ends says so with
  ``ends_with_process``: a body start, whose child is bound to it and holds
  its own writer lock. A younger lock of such a holder is broken as soon as
  that process has ended. ``process`` names it exactly (boot, PID namespace,
  PID and start time), so a reused PID is not taken for it. For any other
  operation, or when that cannot be told, only the age counts: what it
  dispatched may still be running.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import time
from pathlib import Path

STALE_MS = 10 * 60 * 1000  # 10 minutes


class LockConflict(Exception):
    """Raised when another operation holds the instance lock."""

    def __init__(self, name: str, holder: dict):
        self.name = name
        self.holder = holder or {}
        op = self.holder.get("operation", "unknown")
        pid = self.holder.get("pid", "?")
        super().__init__(f"instance {name!r} is locked by {op} (pid {pid})")


class AcquiredLock:
    """Handle yielded by ``acquire``; ``stale_holder`` is set when a stale
    lock was broken to obtain this one."""

    def __init__(self, path: Path, stale_holder: dict | None):
        self.path = path
        self.stale_holder = stale_holder


def _locks_dir(state_dir: str | Path) -> Path:
    return Path(state_dir) / "locks"


def _read_holder(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _process(pid: int) -> str | None:
    """Name one process of this PID namespace, or None when it is not there."""
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
    if fields[0] in {"Z", "X"}:  # ended, only its parent has not collected it
        return None
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    return f"{boot}:{os.readlink('/proc/self/ns/pid')}:{pid}:{fields[19]}"


def _self_process() -> str | None:
    try:
        return _process(os.getpid())
    except (OSError, IndexError):
        return None


def _ended(holder: dict | None) -> bool:
    """True only when the recorded holder certainly runs no more."""
    named, pid, mine = (holder or {}).get("process"), (holder or {}).get("pid"), _self_process()
    if not isinstance(named, str) or type(pid) is not int or mine is None:
        return False
    here, there = mine.split(":"), named.split(":")
    if len(there) != len(here):
        return False
    if there[0] != here[0]:  # the machine started again since
        return True
    if there[1:-2] != here[1:-2]:  # another PID namespace: not visible from here
        return False
    try:
        return _process(pid) != named
    except (OSError, IndexError):
        pass
    try:  # /proc may hide it from this user; the kernel still says it is there
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


@contextlib.contextmanager
def _deciding(locks_dir: Path):
    """One process at a time judges and replaces a lock, never the one just taken."""
    fd = os.open(locks_dir / ".deciding", os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def acquire(
    state_dir: str | Path,
    name: str,
    operation: str,
    stale_ms: int = STALE_MS,
    *,
    ends_with_process: bool = False,
):
    """Acquire the per-instance lock; yields an ``AcquiredLock``.

    Raises ``LockConflict`` when a fresh lock is held by another operation.
    """
    locks_dir = _locks_dir(state_dir)
    locks_dir.mkdir(parents=True, exist_ok=True)
    path = locks_dir / f"{name}.lock"
    stale_holder = None
    record: dict[str, object] = {
        "operation": operation,
        "pid": os.getpid(),
        "ts_ms": int(time.time() * 1000),
    }
    if ends_with_process:
        record["process"] = _self_process()
    payload = json.dumps(record)
    with _deciding(locks_dir):
        while True:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                holder = _read_holder(path)
                ts_ms = (holder or {}).get("ts_ms")
                expired = ts_ms is not None and int(time.time() * 1000) - int(ts_ms) > stale_ms
                if expired or _ended(holder):
                    stale_holder = holder
                    path.unlink(missing_ok=True)
                    continue
                raise LockConflict(name, holder or {})
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            break
    try:
        yield AcquiredLock(path=path, stale_holder=stale_holder)
    finally:
        path.unlink(missing_ok=True)


@contextlib.contextmanager
def acquire_many(
    state_dir: str | Path,
    requests: list[tuple[str, str]],
    stale_ms: int = STALE_MS,
):
    """Acquire distinct target locks in stable order or release them all."""
    names = [name for name, _operation in requests]
    if len(set(names)) != len(names):
        raise ValueError("multi-target lock names must be distinct")
    acquired = {}
    with contextlib.ExitStack() as stack:
        for name, operation in sorted(requests):
            acquired[name] = stack.enter_context(
                acquire(state_dir, name, operation, stale_ms=stale_ms)
            )
        yield acquired
