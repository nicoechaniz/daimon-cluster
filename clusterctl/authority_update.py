"""What a body does with the signed history that a sibling handed to it.

A body that was away learns from a sibling's refusal which bodies its being has
(``daimon_matrix.authority_delivery``). The runtime verifies and retains that
chain; this parent acts on it while the runtime is stopped, before admission:

* the body is still one of the being's: the update is applied with the body's own
  SDK (``apply-authority-update``) and the start continues;
* the holders retired this body: the body revokes its own admission enrollment
  with a request signed by its own holder key, leaves one durable notice for the
  surfaces that tell people, and does not start again. Its files stay.

Every decision comes from signatures the SDK verifies again; a sibling saying so
is never enough, and nothing here asks a model or another body.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCHEMA = 'cluster-authority-update/v1'
NOTICE_SCHEMA = 'cluster-authority-notice/v1'
PENDING = 'authority-update.json'
CHECK_INTERVAL_S = 2.0
STATES = frozenset({'none', 'update', 'retired', 'rejected', 'current', 'unacknowledged'})
REVOKE_ATTEMPTS = 6


def log(value: dict[str, Any]) -> None:
    try:
        print(json.dumps({'schema': SCHEMA, **value}, sort_keys=True), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def _code(error: BaseException) -> str:
    text = str(error)
    return text[:120] if text and text.replace('_', '').isalnum() else type(error).__name__


def status(source: dict[str, Any], *, run: Callable[..., Any] = subprocess.run) -> str:
    """The SDK's verified reading; ``unsupported`` for an SDK without it."""
    from . import rebirth_renewal as renewal

    try:
        completed = run(renewal.sdk_command(source, ['authority-update-status', '--source',
                                                     str(source['runtime_root'])]),
                        stdin=subprocess.DEVNULL, capture_output=True,
                        timeout=renewal.STATUS_TIMEOUT_S, check=False)
        if completed.returncode:
            return 'unsupported' if completed.returncode == 2 else 'unreadable'
        state = renewal._result(completed.stdout).get('state')
        return state if state in STATES else 'unreadable'
    except (OSError, ValueError, subprocess.SubprocessError):
        return 'unreadable'


def settle(source: dict[str, Any], *, run: Callable[..., Any] = subprocess.run) -> str:
    """Apply a retained update while nothing serves the runtime. Never raises.

    Returns the final state; ``retired`` is the only one that stops the start.
    """
    from . import profile_renewal
    from . import rebirth_renewal as renewal

    state = status(source, run=run)
    if state in {'none', 'retired', 'unsupported', 'unreadable'}:
        if state == 'unreadable':
            log({'state': state})
        return state
    password = bytearray()
    root = Path(source['runtime_root'])
    try:
        profile_renewal.clear_stale_sockets(root)
        renewal.ensure_custody_lock(root)
        password = renewal.password_reader(source)()

        def call(read_end: int) -> Any:
            command = renewal.sdk_command(source, ['apply-authority-update', '--source', str(root),
                                                   '--password-fd', str(read_end), '--externally-quiesced'])
            return run(command, stdin=subprocess.DEVNULL, capture_output=True, pass_fds=(read_end,),
                       timeout=renewal.RENEWAL_TIMEOUT_S, check=False)

        completed = renewal._with_password(bytes(password), call)
        if completed.returncode:
            reason = renewal._result(completed.stdout).get('code') if completed.stdout.strip() else None
            raise ValueError(reason if isinstance(reason, str) else 'authority_update_sdk_rejected')
        outcome = renewal._result(completed.stdout)
        state = outcome.get('state')
        if state not in {'applied', 'none', 'rejected', 'retired'}:
            raise ValueError('authority_update_unexpected_result')
        log({key: outcome[key] for key in ('state', 'epochs', 'counter_after', 'code') if key in outcome})
        return str(state)
    except Exception as error:
        log({'state': 'failed', 'error': _code(error)})
        return 'failed'
    finally:
        password[:] = b'\x00' * len(password)


def revoke_own_enrollment(state_dir: Path, embodiment_id: str, config: Path | None,
                          *, sleep: Callable[[float], None] = time.sleep) -> str:
    """Close this body's own enrollment. Repeating it after a lost answer is safe."""
    from . import rebirth_host
    from .admission import AdmissionUnavailable

    state = Path(state_dir)
    if config is None and not (state / 'admission-client.json').exists():
        return 'not-configured'
    client = rebirth_host._configured_admission_client(
        state, rebirth_host._installed_identity(state, embodiment_id), config_path=config)
    for attempt in range(REVOKE_ATTEMPTS):
        try:
            result = client.revoke_own_holder()
            return 'already-revoked' if result['already_revoked'] else 'revoked'
        except AdmissionUnavailable:
            if attempt + 1 == REVOKE_ATTEMPTS:
                raise
            sleep(min(2 ** attempt, 10))
    raise AssertionError('unreachable')


def notice_path(state_dir: Path, runtime_root: Path) -> Path:
    return Path(state_dir) / 'authority-notices' / (Path(runtime_root).name + '.json')


def leave_notice(state_dir: Path, embodiment_id: str, runtime_root: Path) -> bool:
    """One durable fact per retired body. Surfaces word it in their own language."""
    path = notice_path(state_dir, runtime_root)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    value = {'schema': NOTICE_SCHEMA, 'event': 'embodiment_retired', 'embodiment_id': embodiment_id,
             'observed_at_ms': time.time_ns() // 1_000_000}
    temporary = path.with_name(f'.{path.name}.{os.urandom(6).hex()}')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False
        return True
    finally:
        os.unlink(temporary)


def finish_retirement(state_dir: Path, embodiment_id: str, runtime_root: Path, config: Path | None) -> int:
    """The body's own second step. The runtime is already stopped and stays so."""
    try:
        leave_notice(state_dir, embodiment_id, runtime_root)
        holder = revoke_own_enrollment(state_dir, embodiment_id, config)
    except Exception as error:
        # The service manager retries; every start ends here, before admission.
        log({'state': 'retired', 'holder': 'failed', 'error': _code(error)})
        return 1
    log({'state': 'retired', 'holder': holder})
    return 0


class Watch:
    """Ask for a graceful stop once when the runtime retains a new chain.

    Create it before the runtime starts and start it once the parent can stop the
    runtime: a chain received during the startup then counts, and is seen at once.
    A file that was already there, left by a failed attempt, never turns into a
    restart loop.
    """

    def __init__(self, runtime_root: Path, on_change: Callable[[], None], *,
                 interval_s: float = CHECK_INTERVAL_S):
        self.path = Path(runtime_root) / PENDING
        self.on_change = on_change
        self.interval_s = interval_s
        self.seen = self._identity()
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name='authority-update-watch', daemon=True)

    def _identity(self) -> tuple[int, int] | None:
        try:
            info = self.path.lstat()
        except OSError:
            return None
        return info.st_ino, info.st_mtime_ns

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            current = self._identity()
            if current is not None and current != self.seen:
                log({'state': 'stop-requested'})
                self.on_change()
                return
            self._stop.wait(self.interval_s)


__all__ = ['Watch', 'finish_retirement', 'leave_notice', 'notice_path', 'revoke_own_enrollment',
           'settle', 'status']
