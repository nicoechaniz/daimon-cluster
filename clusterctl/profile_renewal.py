"""Body-owned renewal of local operator profiles before they expire.

A receiving body's local operator profiles are finite. Once all of them expire,
the native runtime can no longer authenticate its own clients and every start
fails until an owner renews them. The body's own supervising parent therefore
renews them while it holds the runtime stopped: at start, and by a graceful
restart when a running body's profiles enter their renewal window.

This is the body's own maintenance. It reads no inbox, sends no peer message,
starts no model turn and adds no capability. The signed renewal itself, with
every integrity check, belongs to the installed Matrix SDK
(``daimon_matrix.operator_runtime_upgrade.renew_due_profiles``). An SDK
without it is reported as unsupported and nothing is changed.

Failures are logged and retried with exponential backoff recorded in a private
state file, so a failing renewal never turns into a restart loop while the
current profiles are still valid.
"""
from __future__ import annotations

import json
import os
import random
import socket
import stat
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCHEMA = 'cluster-profile-renewal/v1'
STATE_SCHEMA = 'cluster-profile-renewal-state/v1'
DAY_MS = 24 * 60 * 60 * 1000
WINDOW_MS = 7 * DAY_MS
CHECK_INTERVAL_S = 15 * 60
BACKOFF_BASE_MS = 15 * 60 * 1000
BACKOFF_CAP_MS = 6 * 60 * 60 * 1000
MAX_BUNDLE = 4 * 1024 * 1024
MAX_STATE = 64 * 1024


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def window_ms(descriptor: dict[str, Any]) -> int:
    """Same rule as Matrix: min(7 days, 25% of the descriptor lifetime)."""
    lifetime = int(descriptor['not_after_ms']) - int(descriptor['not_before_ms'])
    return min(WINDOW_MS, max(0, lifetime) // 4)


def schedule(runtime_root: Path, now_ms: int | None = None) -> dict[str, Any]:
    """Read-only renewal schedule from the public signed bundle; no custody."""
    now = _now_ms() if now_ms is None else now_ms
    with (Path(runtime_root) / 'runtime.json').open('rb') as stream:
        raw = stream.read(MAX_BUNDLE + 1)
    if len(raw) > MAX_BUNDLE:
        raise ValueError('profile_renewal_bundle_too_large')
    bundle = json.loads(raw)
    active = [row['descriptor'] for row in bundle.get('capabilities', [])
              if row.get('descriptor', {}).get('status') == 'active']
    due = [row for row in active if row['not_after_ms'] - now <= window_ms(row)]
    expired = [row for row in active if row['not_after_ms'] <= now]
    return {
        'bundle_schema': bundle.get('schema'),
        'profiles': len(active),
        'due': len(due),
        'expired': len(expired),
        'all_expired': bool(active) and len(expired) == len(active),
        'earliest_not_after_ms': min((row['not_after_ms'] for row in active), default=None),
        'next_due_ms': min((row['not_after_ms'] - window_ms(row) for row in active), default=None),
    }


def backoff_ms(failures: int) -> int:
    if failures <= 0:
        return 0
    return min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** min(failures - 1, 20))


def load_state(path: Path) -> dict[str, Any]:
    try:
        with Path(path).open('rb') as stream:
            raw = stream.read(MAX_STATE + 1)
        value = json.loads(raw)
        if (len(raw) <= MAX_STATE and isinstance(value, dict)
                and value.get('schema') == STATE_SCHEMA
                and type(value.get('failures')) is int and value['failures'] >= 0
                and type(value.get('next_attempt_ms')) is int):
            return value
    except (OSError, ValueError):
        pass
    return {'schema': STATE_SCHEMA, 'failures': 0, 'next_attempt_ms': 0}


def save_state(path: Path, value: dict[str, Any]) -> None:
    path = Path(path)
    temporary = path.with_name('.' + path.name + '.' + os.urandom(6).hex())
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def attempt_allowed(state: dict[str, Any], current: dict[str, Any], now_ms: int) -> bool:
    """Due and outside backoff. With every profile expired the body cannot start,
    so a renewal is always attempted."""
    if not current['due']:
        return False
    return current['all_expired'] or state['failures'] == 0 or now_ms >= state['next_attempt_ms']


def clear_stale_sockets(runtime_root: Path) -> int:
    """Remove the stopped runtime's leftover sockets; refuse a live listener.

    A runtime that was killed rather than stopped leaves its owner-only Unix
    socket behind. The daemon removes it at its next start, but the renewal
    snapshot refuses special files, so the parent clears it first. A socket
    that still accepts a connection belongs to a running process and stops
    the renewal instead.
    """
    removed = 0
    for directory, names, files in os.walk(runtime_root, followlinks=False):
        for name in [*files, *names]:
            path = Path(directory) / name
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISSOCK(info.st_mode):
                continue
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise OSError('profile_renewal_foreign_socket')
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.5)
            try:
                probe.connect(str(path))
            except (ConnectionRefusedError, FileNotFoundError):
                path.unlink(missing_ok=True)
                removed += 1
                continue
            except OSError:
                raise OSError('profile_renewal_runtime_busy') from None
            else:
                raise OSError('profile_renewal_runtime_busy')
            finally:
                probe.close()
    return removed


def log(value: dict[str, Any]) -> None:
    try:
        print(json.dumps({'schema': SCHEMA, **value}, sort_keys=True), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def sdk_renewal() -> Callable[..., dict[str, Any]] | None:
    try:
        from daimon_matrix import operator_runtime_upgrade
    except Exception:
        return None
    return getattr(operator_runtime_upgrade, 'renew_due_profiles', None)


def _public(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    keys = ('state', 'profiles', 'due', 'expired', 'renewed', 'earliest_not_after_ms',
            'next_due_ms', 'renewed_not_after_ms', 'counter_after')
    return {key: result[key] for key in keys if key in result
            and (result[key] is None or isinstance(result[key], (int, str)))}


def maintain(runtime_root: Path, password_reader: Callable[[], bytearray], state_path: Path, *,
             now_ms: int | None = None,
             renew: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    """Renew due profiles while the caller holds the runtime stopped. Never raises."""
    now = _now_ms() if now_ms is None else now_ms
    try:
        current = schedule(runtime_root, now)
    except Exception as error:
        result = {'state': 'unobservable', 'error': type(error).__name__}
        log(result)
        return result
    state = load_state(state_path)
    if not current['due']:
        if state['failures']:
            save_state(state_path, {'schema': STATE_SCHEMA, 'failures': 0, 'next_attempt_ms': 0})
        return {'state': 'not-due', **_public(current)}
    if not attempt_allowed(state, current, now):
        result = {'state': 'deferred', 'failures': state['failures'],
                  'next_attempt_ms': state['next_attempt_ms'], **_public(current)}
        log(result)
        return result
    renew = renew or sdk_renewal()
    if renew is None:
        result = {'state': 'unsupported', **_public(current)}
        log(result)
        return result
    password = bytearray()
    try:
        clear_stale_sockets(Path(runtime_root))
        password = password_reader()
        outcome = renew(source=Path(runtime_root), password=bytes(password), externally_quiesced=True)
        if not isinstance(outcome, dict) or outcome.get('state') not in {'renewed', 'not-due'}:
            raise ValueError('profile_renewal_unexpected_result')
    except Exception as error:
        failures = state['failures'] + 1
        delay = backoff_ms(failures)
        delay += int(delay * 0.1 * random.random())
        new_state = {'schema': STATE_SCHEMA, 'failures': failures, 'next_attempt_ms': now + delay,
                     'last_error': str(error)[:120] if str(error).replace('_', '').isalnum() else type(error).__name__,
                     'last_attempt_ms': now}
        try:
            save_state(state_path, new_state)
        except OSError:
            pass
        result = {'state': 'failed', 'failures': failures, 'next_attempt_ms': now + delay,
                  'error': new_state['last_error'], **_public(current)}
        log(result)
        return result
    finally:
        password[:] = b'\x00' * len(password)
    save_state(state_path, {'schema': STATE_SCHEMA, 'failures': 0, 'next_attempt_ms': 0,
                            'last_renewed_ms': now})
    result = _public(outcome)
    log(result)
    return result


class Monitor:
    """Request a graceful restart when a running body's profiles become due.

    The runtime cannot be renewed while it serves, so the parent stops it and
    renews at the next start. Backoff state keeps a failing renewal from
    restarting a healthy body more often than its retry schedule.
    """

    def __init__(self, runtime_root: Path, state_path: Path, on_due: Callable[[], None], *,
                 interval_s: float = CHECK_INTERVAL_S,
                 supported: Callable[[], bool] | None = None,
                 clock_ms: Callable[[], int] = _now_ms):
        self.runtime_root = Path(runtime_root)
        self.state_path = Path(state_path)
        self.on_due = on_due
        self.interval_s = interval_s
        self.supported = supported or (lambda: sdk_renewal() is not None)
        self.clock_ms = clock_ms
        self.requested = threading.Event()
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name='profile-renewal-monitor', daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()

    def check(self) -> bool:
        now = self.clock_ms()
        try:
            current = schedule(self.runtime_root, now)
        except Exception:
            return False
        if not attempt_allowed(load_state(self.state_path), current, now):
            return False
        if not self.supported():
            return False
        log({'state': 'restart-requested', **_public(current)})
        self.requested.set()
        self.on_due()
        return True

    def _run(self) -> None:
        while not self._stop.is_set() and not self.requested.is_set():
            # Jitter keeps bodies sharing one authority from restarting together.
            if self._stop.wait(self.interval_s * (0.9 + 0.2 * random.random())):
                return
            self.check()


__all__ = ['Monitor', 'attempt_allowed', 'backoff_ms', 'maintain', 'schedule', 'window_ms']
