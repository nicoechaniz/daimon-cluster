"""Body-owned operator-profile renewal for native-profile rebirth bodies.

A native body (``rebirth_host --native-source-profile``) serves its Matrix runtime
as a child of the H8 admission parent instead of through
``onboarding_runtime.serve``, so it never ran the guest renewal path. This entry
point starts the same body through the public ``rebirth_host`` functions and adds
the same body maintenance:

* before admission, while nothing serves the runtime, due local operator
  profiles are renewed with the body's own selected SDK
  (``daimon_matrix.operator_runtime_upgrade renew-due-profiles``), with the
  retry backoff of :mod:`clusterctl.profile_renewal`;
* while it serves, a :class:`profile_renewal.Monitor` asks for the ordinary
  admission-coordinated graceful shutdown when profiles enter their renewal
  window, and the process exits with ``RENEWAL_RESTART_EXIT`` so the service
  manager starts it again and the start renews first.

It reads no inbox, sends no peer message, starts no model turn and adds no
capability. The signed renewal and every integrity check belong to the SDK.
The password is read from the selected source configuration's owner-only file
and passed to the SDK only through an inherited pipe, never argv or environment.
Only public ``rebirth_host`` functions are used, so earlier selected parent
releases can run it unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from . import profile_renewal

SCHEMA = 'cluster-native-profile-renewal/v1'
RENEWAL_RESTART_EXIT = 75
RENEWAL_TIMEOUT_S = 30 * 60
STATUS_TIMEOUT_S = 120
MAX_OUTPUT = 64 * 1024
PROFILE_SCHEMA = 'dm.cluster.rebirth-native-profile/v1'
SOURCE_SCHEMA = 'cluster-onboarding-source/v1'
SDK_MODULE = 'daimon_matrix.operator_runtime_upgrade'
_LAUNCHER = '''import sys,runpy
sys.prefix = sys.exec_prefix = sys.argv.pop(1)
imports = sys.argv.pop(1)
code = sys.argv.pop(1)
module = sys.argv.pop(1)
sys.path[:0] = [code, imports]
sys.dont_write_bytecode = True
sys.pycache_prefix = imports + '/.disabled-bytecode'
runpy.run_module(module, run_name='__main__', alter_sys=True)
'''


class RenewalSourceError(Exception):
    pass


def log(value: dict[str, Any]) -> None:
    try:
        print(json.dumps({'schema': SCHEMA, **value}, sort_keys=True), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def state_path(state_dir: Path, runtime_root: Path) -> Path:
    """Private retry state beside the body's cluster state, one file per runtime."""
    directory = Path(state_dir) / 'profile-renewal'
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if info.st_uid != os.geteuid() or not directory.is_dir() or directory.is_symlink():
        raise RenewalSourceError('profile_renewal_state_directory_rejected')
    return directory / (Path(runtime_root).name + '.json')


def resolve(state_dir: Path, embodiment_id: str, profile: Path) -> dict[str, Any]:
    """Resolve the selected runtime root, SDK and password file of a native profile.

    The same checks as the native start apply: an owner-only profile and source
    configuration, the runtime root of this embodiment, the sealed code digest
    and the installed qualified SDK of that code.
    """
    from . import onboarding_code_successor, onboarding_release, onboarding_sdk
    from .matrix_host import matrix_root
    from .onboarding import digest
    from .rebirth import _read_json
    from .rebirth_host import _owner_file

    try:
        value = _read_json(_owner_file(Path(profile)))
        if (not isinstance(value, dict) or set(value) != {'schema', 'config', 'code', 'code_digest', 'home'}
                or value['schema'] != PROFILE_SCHEMA
                or any(not isinstance(value[key], str) or not Path(value[key]).is_absolute()
                       or '..' in Path(value[key]).parts for key in ('config', 'code', 'home'))):
            raise ValueError('profile')
        settings = _read_json(_owner_file(Path(value['config'])))
        root = matrix_root(Path(state_dir), embodiment_id)
        if settings.get('schema') != SOURCE_SCHEMA or settings.get('runtime_root') != str(root):
            raise ValueError('root')
        password_file = Path(settings['password_file'])
        code = Path(value['code'])
        onboarding_release.verify(code, value['code_digest'], uid=0)
        parameters = onboarding_code_successor.sdk_parameters(code, uid=0)
        if not parameters:
            raise ValueError('qualified SDK required')
        sdk = onboarding_sdk.verify(code, uid=0, **parameters)
        venv = Path(value['home']) / '.local/share/daimon-matrix/sdk' / digest(sdk) / 'venv'
        if not (venv / 'bin/python').is_file():
            raise ValueError('SDK not installed')
    except Exception as error:
        raise RenewalSourceError('profile_renewal_source_rejected') from error
    return {'runtime_root': root, 'password_file': password_file, 'venv': venv,
            'imports': venv.parent / 'runtime-imports', 'code': code}


def sdk_command(source: dict[str, Any], arguments: list[str]) -> list[str]:
    """The qualified SDK bootstrap of the native start, running the SDK's own CLI."""
    venv = Path(source['venv'])
    return [str(venv / 'bin/python'), '-B', '-I', '-S', '-c', _LAUNCHER, str(venv),
            str(source['imports']), str(source['code']), SDK_MODULE, *arguments]


def _result(stdout: bytes) -> dict[str, Any]:
    if len(stdout) > MAX_OUTPUT:
        raise ValueError('profile_renewal_sdk_output_rejected')
    lines = [line for line in stdout.decode().splitlines() if line.strip()]
    value = json.loads(lines[-1]) if lines else None
    if not isinstance(value, dict):
        raise ValueError('profile_renewal_sdk_output_rejected')
    return value


def sdk_supported(source: dict[str, Any], *, run: Callable[..., Any] = subprocess.run) -> bool:
    """The selected SDK offers the body-owned renewal command.

    Only the command's usage is read: the runtime is not touched, because the
    SDK snapshot refuses a tree that still holds a stopped runtime's sockets
    (the renewal clears those first).
    """
    try:
        completed = run(sdk_command(source, ['renew-due-profiles', '--help']),
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=STATUS_TIMEOUT_S, check=False)
        return (completed.returncode == 0 and len(completed.stdout) <= MAX_OUTPUT
                and b'--externally-quiesced' in completed.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def sdk_renewal(selected: dict[str, Any], *, run: Callable[..., Any] = subprocess.run,
                timeout_s: float = RENEWAL_TIMEOUT_S) -> Callable[..., dict[str, Any]]:
    """Return a ``renew`` callable for :func:`profile_renewal.maintain`."""

    def renew(*, source: Path, password: bytes, externally_quiesced: bool) -> dict[str, Any]:
        if not externally_quiesced or Path(source) != Path(selected['runtime_root']):
            raise ValueError('profile_renewal_quiescence_required')
        if not 1 <= len(password) <= 4096:
            raise ValueError('profile_renewal_password_rejected')
        read_end, write_end = os.pipe()
        try:
            # The bounded password fits the pipe buffer; close before the child reads.
            os.write(write_end, password)
            os.close(write_end)
            write_end = -1
            command = sdk_command(selected, ['renew-due-profiles', '--source', str(source),
                                             '--password-fd', str(read_end), '--externally-quiesced'])
            try:
                completed = run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                pass_fds=(read_end,), timeout=timeout_s, check=False)
            except subprocess.TimeoutExpired:
                raise ValueError('profile_renewal_sdk_timeout') from None
        finally:
            os.close(read_end)
            if write_end >= 0:
                os.close(write_end)
        if completed.returncode != 0:
            raise ValueError('profile_renewal_sdk_rejected')
        return _result(completed.stdout)

    return renew


def password_reader(source: dict[str, Any]) -> Callable[[], bytearray]:
    from .rebirth_host import _owner_file

    def read() -> bytearray:
        with _owner_file(Path(source['password_file'])).open('rb') as stream:
            value = bytearray(stream.read(4097))
        if not 1 <= len(value) <= 4096:
            value[:] = b'\x00' * len(value)
            raise ValueError('profile_renewal_password_rejected')
        return value

    return read


def prestart(state_dir: Path, embodiment_id: str, profile: Path) -> dict[str, Any] | None:
    """Renew due profiles before admission. Never raises; returns the monitor context."""
    try:
        source = resolve(state_dir, embodiment_id, profile)
        state = state_path(state_dir, source['runtime_root'])
    except Exception as error:
        code = str(error) if isinstance(error, RenewalSourceError) else type(error).__name__
        log({'state': 'unobservable', 'error': code})
        return None
    if not sdk_supported(source):
        log({'state': 'unsupported'})
        return None
    outcome = profile_renewal.maintain(source['runtime_root'], password_reader(source), state,
                                       renew=sdk_renewal(source))
    # Visible schedule: the monitor restarts the body for renewal at next_due_ms.
    log({'state': 'monitoring', 'start_outcome': outcome.get('state'),
         **{key: outcome[key] for key in ('earliest_not_after_ms', 'next_due_ms')
            if type(outcome.get(key)) is int}})
    return {'runtime_root': source['runtime_root'], 'state': state}


def main(argv: list[str] | None = None) -> int:
    from . import rebirth_host
    from .rebirth_host import RebirthHostError

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--embodiment-id', required=True)
    parser.add_argument('--password-fd', type=int, required=True)
    parser.add_argument('--native-source-profile', type=Path, required=True)
    parser.add_argument('--admission-client-config', type=Path)
    parser.add_argument('--ready-fd', type=int)
    parser.add_argument('--recover-native-start')
    args = parser.parse_args(argv)
    context = prestart(args.state_dir, args.embodiment_id, args.native_source_profile)
    options: dict[str, Any] = {'native_source_profile': args.native_source_profile}
    if args.admission_client_config is not None:
        options['admission_client_config'] = args.admission_client_config
    if args.recover_native_start is not None:
        options['recover_native_start'] = args.recover_native_start
    try:
        process, result = rebirth_host.launch_rebirth_host(
            args.state_dir, args.embodiment_id, args.password_fd, **options)
        if args.ready_fd is not None:
            os.write(args.ready_fd, b'READY\n')
            os.close(args.ready_fd)
        renewal_due = threading.Event()

        def due() -> None:
            renewal_due.set()
            rebirth_host.request_rebirth_host_shutdown(process)

        def stop(_number: int, _frame: object) -> None:
            rebirth_host.request_rebirth_host_shutdown(process)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        monitor = (profile_renewal.Monitor(context['runtime_root'], context['state'], due,
                                           supported=lambda: True)
                   if context is not None else None)
        if monitor is not None:
            monitor.start()
        try:
            return_code = process.wait()
            rebirth_host.wait_rebirth_host_shutdown(process)
        finally:
            if monitor is not None:
                monitor.stop()
        if renewal_due.is_set():
            # Graceful stop for renewal: the next start renews before admission.
            log({'state': 'restart-for-renewal', 'child_returncode':
                 return_code if type(return_code) is int and -255 <= return_code <= 255 else None})
            return RENEWAL_RESTART_EXIT
        if return_code != 0:
            raise RebirthHostError('rebirth_host_process_failed')
        print(json.dumps(result, sort_keys=True, separators=(',', ':')))
        return 0
    except RebirthHostError as error:
        code = str(error)
        print(json.dumps({'schema': 'dm.cluster.rebirth-host-diagnostic/v1',
                          'code': code if re.fullmatch(r'[a-z][a-z0-9_:]{0,120}', code) else 'rebirth_host_error'},
                         sort_keys=True, separators=(',', ':')), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())


__all__ = ['RENEWAL_RESTART_EXIT', 'main', 'prestart', 'resolve', 'sdk_command', 'sdk_renewal',
           'sdk_supported', 'state_path']
