"""Body-owned operator-profile renewal for rebirth-host bodies.

A native body (``rebirth_host --native-source-profile``) serves its Matrix runtime
as a child of the H8 admission parent instead of through
``onboarding_runtime.serve``, so it never ran the guest renewal path. A
matrix-host body (``rebirth_host`` without a native profile) serves it through
``clusterctl.matrix_host`` with the parent's pinned Matrix package, which has no
renewal command either. This entry point starts either body through the public
``rebirth_host`` functions and adds the same body maintenance:

* before admission, while nothing serves the runtime, due local operator
  profiles are renewed with the body's own selected SDK
  (``daimon_matrix.operator_runtime_upgrade renew-due-profiles``), with the
  retry backoff of :mod:`clusterctl.profile_renewal`;
* a visibility installation signed over the replaced bundle is re-attested by
  the body's own key for the renewed bundle (``renewal_visibility``), because
  the signed start verifies the installation against the exact bundle digest;
* the renewal re-signs the host status and curator capabilities too, so the
  copies clusterd authenticates with outside the portable root are reinstalled
  from the renewed runtime (``sync_host_clients``); a stale status copy makes
  the started runtime reject the readiness call and the body restart forever;
* while it serves, a :class:`profile_renewal.Monitor` asks for the ordinary
  admission-coordinated graceful shutdown when profiles enter their renewal
  window, and the process exits with ``RENEWAL_RESTART_EXIT`` so the service
  manager starts it again and the start renews first.

A native body renews with the SDK of its selected code. A matrix-host body names
a separately qualified renewal SDK (``--renewal-sdk-profile``); its password
descriptor is read in place with ``pread``, so the runtime child still reads it
from the start, and its installation is re-attested with the parent's own Matrix
package, the one that verifies it at start.

It reads no inbox, sends no peer message, starts no model turn and adds no
capability. The signed renewal and every integrity check belong to the SDK.
A native body's password is read from the selected source configuration's
owner-only file. Every password reaches an SDK process only through an inherited
pipe, never argv or environment.
Only public ``rebirth_host`` functions are used, so earlier selected parent
releases can run it unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from . import authority_update, profile_renewal

SCHEMA = 'cluster-native-profile-renewal/v1'
RENEWAL_RESTART_EXIT = 75
RENEWAL_TIMEOUT_S = 30 * 60
STATUS_TIMEOUT_S = 120
MAX_OUTPUT = 64 * 1024
VISIBILITY_TIMEOUT_S = 10 * 60
PROFILE_SCHEMA = 'dm.cluster.rebirth-native-profile/v1'
SDK_PROFILE_SCHEMA = 'cluster-renewal-sdk-profile/v1'
SOURCE_SCHEMA = 'cluster-onboarding-source/v1'
SDK_MODULE = 'daimon_matrix.operator_runtime_upgrade'
VISIBILITY_HELPER = Path(__file__).resolve().with_name('renewal_visibility.py')
VISIBILITY_UNRELATED_EXIT = 3
TRIBE_HELPER = Path(__file__).resolve().with_name('renewal_tribe.py')
CUSTODY_LOCK = '.custody.json.lock'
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
# The same bootstrap for one standalone script that imports only the SDK.
_SCRIPT_LAUNCHER = '''import sys,runpy
sys.prefix = sys.exec_prefix = sys.argv.pop(1)
imports = sys.argv.pop(1)
code = sys.argv.pop(1)
script = sys.argv.pop(1)
sys.path[:0] = [code, imports]
sys.dont_write_bytecode = True
sys.pycache_prefix = imports + '/.disabled-bytecode'
runpy.run_path(script, run_name='__main__')
'''
# The parent's own Matrix package, from its PYTHONPATH, without the script directory.
_PARENT_LAUNCHER = '''import sys,json,runpy
paths = json.loads(sys.argv.pop(1))
script = sys.argv.pop(1)
sys.path[:0] = [path for path in paths if path not in sys.path]
sys.dont_write_bytecode = True
runpy.run_path(script, run_name='__main__')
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


def _profile(path: Path, keys: set[str], schema: str) -> dict[str, Any]:
    from .rebirth import _read_json
    from .rebirth_host import _owner_file

    value = _read_json(_owner_file(Path(path)))
    if (not isinstance(value, dict) or set(value) != keys or value['schema'] != schema
            or any(not isinstance(value[key], str) or not Path(value[key]).is_absolute()
                   or '..' in Path(value[key]).parts for key in keys - {'schema', 'code_digest'})):
        raise ValueError('profile')
    return value


def _selected_sdk(value: dict[str, Any]) -> dict[str, Any]:
    """The sealed code digest and the installed qualified SDK of that code."""
    from . import onboarding_code_successor, onboarding_release, onboarding_sdk
    from .onboarding import digest

    code = Path(value['code'])
    onboarding_release.verify(code, value['code_digest'], uid=0)
    parameters = onboarding_code_successor.sdk_parameters(code, uid=0)
    if not parameters:
        raise ValueError('qualified SDK required')
    sdk = onboarding_sdk.verify(code, uid=0, **parameters)
    venv = Path(value['home']) / '.local/share/daimon-matrix/sdk' / digest(sdk) / 'venv'
    if not (venv / 'bin/python').is_file():
        raise ValueError('SDK not installed')
    return {'venv': venv, 'imports': venv.parent / 'runtime-imports', 'code': code}


def _selected_tribe(root: Path) -> Path | None:
    """The tribe root whose selector this body serves, if it has one."""
    return root if root.is_absolute() and (root / 'selection.json').is_file() else None


def resolve(state_dir: Path, embodiment_id: str, profile: Path) -> dict[str, Any]:
    """Resolve the selected runtime root, SDK and password file of a native profile.

    The same checks as the native start apply: an owner-only profile and source
    configuration, the runtime root of this embodiment, the sealed code digest
    and the installed qualified SDK of that code.
    """
    from .matrix_host import matrix_root
    from .rebirth import _read_json
    from .rebirth_host import _owner_file

    try:
        value = _profile(profile, {'schema', 'config', 'code', 'code_digest', 'home'}, PROFILE_SCHEMA)
        settings = _read_json(_owner_file(Path(value['config'])))
        root = matrix_root(Path(state_dir), embodiment_id)
        if settings.get('schema') != SOURCE_SCHEMA or settings.get('runtime_root') != str(root):
            raise ValueError('root')
        password_file = Path(settings['password_file'])
        visibility = settings.get('native_visibility')
        if visibility is not None and (not isinstance(visibility, str) or not Path(visibility).is_absolute()):
            raise ValueError('visibility')
        selected = _selected_sdk(value)
    except Exception as error:
        raise RenewalSourceError('profile_renewal_source_rejected') from error
    return {'runtime_root': root, 'password_file': password_file, **selected,
            'visibility': None if visibility is None else Path(visibility), 'visibility_sdk': 'selected',
            'tribe': _selected_tribe(Path(settings['outputs']) / 'tribe') if 'outputs' in settings else None}


def resolve_host(state_dir: Path, embodiment_id: str, sdk_profile: Path, password_fd: int,
                 visibility: Path | None = None, tribe: Path | None = None) -> dict[str, Any]:
    """Resolve a matrix-host body's runtime root, renewal SDK and password descriptor.

    The renewal SDK profile names sealed code and the home of its installed
    qualified SDK, with the same checks as a native profile. The body's password
    descriptor must be a regular file, so it can be read in place.
    """
    from .matrix_host import matrix_root

    try:
        value = _profile(sdk_profile, {'schema', 'code', 'code_digest', 'home'}, SDK_PROFILE_SCHEMA)
        root = matrix_root(Path(state_dir), embodiment_id)
        if not (root / 'runtime.json').is_file():
            raise ValueError('root')
        if type(password_fd) is not int or password_fd < 0 or not stat.S_ISREG(os.fstat(password_fd).st_mode):
            raise ValueError('password descriptor')
        if visibility is not None and not Path(visibility).is_absolute():
            raise ValueError('visibility')
        selected = _selected_sdk(value)
    except Exception as error:
        raise RenewalSourceError('profile_renewal_source_rejected') from error
    return {'runtime_root': root, 'password_fd': password_fd, **selected,
            'visibility': None if visibility is None else Path(visibility), 'visibility_sdk': 'parent',
            'tribe': None if tribe is None else _selected_tribe(Path(tribe))}


def sdk_command(source: dict[str, Any], arguments: list[str]) -> list[str]:
    """The qualified SDK bootstrap of the native start, running the SDK's own CLI."""
    venv = Path(source['venv'])
    return [str(venv / 'bin/python'), '-B', '-I', '-S', '-c', _LAUNCHER, str(venv),
            str(source['imports']), str(source['code']), SDK_MODULE, *arguments]


def helper_command(source: dict[str, Any], helper: Path, arguments: list[str]) -> list[str]:
    """Run a signing helper with the SDK that verifies its result at start."""
    if source['visibility_sdk'] == 'selected':
        venv = Path(source['venv'])
        return [str(venv / 'bin/python'), '-B', '-I', '-S', '-c', _SCRIPT_LAUNCHER, str(venv),
                str(source['imports']), str(source['code']), str(helper), *arguments]
    paths = [path for path in os.environ.get('PYTHONPATH', '').split(os.pathsep) if os.path.isabs(path)]
    return [sys.executable, '-B', '-I', '-c', _PARENT_LAUNCHER, json.dumps(paths),
            str(helper), *arguments]


def visibility_command(source: dict[str, Any], arguments: list[str]) -> list[str]:
    return helper_command(source, VISIBILITY_HELPER, arguments)


def _with_password(password: bytes, call: Callable[[int], Any]) -> Any:
    """Give ``call`` a read descriptor of a pipe that holds only the password."""
    if not 1 <= len(password) <= 4096:
        raise ValueError('profile_renewal_password_rejected')
    read_end, write_end = os.pipe()
    try:
        # The bounded password fits the pipe buffer; close before the child reads.
        os.write(write_end, password)
        os.close(write_end)
        write_end = -1
        return call(read_end)
    finally:
        os.close(read_end)
        if write_end >= 0:
            os.close(write_end)


def ensure_custody_lock(runtime_root: Path) -> bool:
    """Create the keystore's empty lock file in a stopped tree that never had one.

    The SDK keystore creates it at its first custody write. A renewal snapshot
    compares the exact file inventory, so a tree that never wrote custody since
    it was installed fails the renewal when the successor gains the lock file.
    """
    path = Path(runtime_root) / CUSTODY_LOCK
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    os.close(descriptor)
    return True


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
        ensure_custody_lock(Path(source))

        def call(read_end: int) -> Any:
            command = sdk_command(selected, ['renew-due-profiles', '--source', str(source),
                                             '--password-fd', str(read_end), '--externally-quiesced'])
            try:
                return run(command, stdin=subprocess.DEVNULL, capture_output=True,
                           pass_fds=(read_end,), timeout=timeout_s, check=False)
            except subprocess.TimeoutExpired:
                raise ValueError('profile_renewal_sdk_timeout') from None

        completed = _with_password(password, call)
        if completed.returncode != 0:
            raise ValueError('profile_renewal_sdk_rejected')
        return _result(completed.stdout)

    return renew


def password_reader(source: dict[str, Any]) -> Callable[[], bytearray]:
    from .rebirth_host import _owner_file

    def read() -> bytearray:
        if 'password_fd' in source:
            # In place: the runtime child still reads the same descriptor from the start.
            value = bytearray(os.pread(source['password_fd'], 4097, 0))
        else:
            with _owner_file(Path(source['password_file'])).open('rb') as stream:
                value = bytearray(stream.read(4097))
        if not 1 <= len(value) <= 4096:
            value[:] = b'\x00' * len(value)
            raise ValueError('profile_renewal_password_rejected')
        return value

    return read


def reconcile_visibility(source: dict[str, Any], *, run: Callable[..., Any] = subprocess.run,
                         timeout_s: float = VISIBILITY_TIMEOUT_S) -> dict[str, Any]:
    """Keep the body's visibility installation bound to its current bundle. Never raises.

    The helper re-attests the installation only when it was signed over the
    bundle that a published automatic renewal replaced; any other mismatch is
    reported and left for the start to refuse as before.
    """
    installation = source.get('visibility')
    if installation is None:
        return {'state': 'none'}
    command = visibility_command(source, ['--source', str(source['runtime_root']),
                                          '--installation', str(installation)])
    return _reconcile(source, 'visibility', command, {(0, 'current'), (0, 'reissued'),
                      (VISIBILITY_UNRELATED_EXIT, 'unrelated')}, run=run, timeout_s=timeout_s)


def reconcile_tribe(source: dict[str, Any], *, run: Callable[..., Any] = subprocess.run,
                    timeout_s: float = VISIBILITY_TIMEOUT_S) -> dict[str, Any]:
    """Keep the body's tribe mailbox signed under its being's current manifest. Never raises."""
    tribe = source.get('tribe')
    if tribe is None:
        return {'state': 'none'}
    command = helper_command(source, TRIBE_HELPER, ['--source', str(source['runtime_root']),
                                                    '--tribe-root', str(tribe)])
    return _reconcile(source, 'tribe', command, {(0, 'current'), (0, 'reissued')},
                      run=run, timeout_s=timeout_s)


def _reconcile(source: dict[str, Any], name: str, command: list[str], expected: set[tuple[int, str]],
               *, run: Callable[..., Any], timeout_s: float) -> dict[str, Any]:
    """Run one signing helper with the body's password; report its closed outcome."""
    password = bytearray()
    try:
        password = password_reader(source)()

        def call(read_end: int) -> Any:
            try:
                return run([*command, '--password-fd', str(read_end)], stdin=subprocess.DEVNULL,
                           capture_output=True, pass_fds=(read_end,), timeout=timeout_s, check=False)
            except subprocess.TimeoutExpired:
                raise ValueError(f'renewal_{name}_timeout') from None

        completed = _with_password(bytes(password), call)
        outcome = _result(completed.stdout)
        state = outcome.get('state')
        if (completed.returncode, state) not in expected:
            error = outcome.get('error')
            raise ValueError(error if isinstance(error, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,119}', error)
                             else f'renewal_{name}_rejected')
        result = {'state': state}
        if type(outcome.get('installation_generation')) is int:
            result['installation_generation'] = outcome['installation_generation']
    except Exception as error:
        code = str(error) if str(error).replace('_', '').isalnum() else type(error).__name__
        result = {'state': 'failed', 'error': code[:120]}
    finally:
        password[:] = b'\x00' * len(password)
    if result['state'] != 'current':
        log({name: result})
    return result


HOST_CLIENTS = (('status', 'matrix_client_root'), ('curator', 'matrix_curator_client_root'))


def sync_host_clients(state_dir: Path, embodiment_id: str, runtime_root: Path) -> dict[str, Any]:
    """Reinstall clusterd's host-local Matrix clients from the runtime they belong to.

    Rebirth installs ``<runtime>/host-clients/{status,curator}`` outside the
    portable root (``matrix-clients``, ``matrix-curator-clients``). A renewal
    re-signs those capabilities inside the runtime only, so the installed copies
    must follow. A copy is replaced only by one whose capability is active in the
    runtime bundle; a missing source or never-installed target is left alone.
    Running at every start also repairs a body renewed by an earlier release.
    """
    from . import matrix_host
    from .rebirth import _directory_manifest, _install_directory

    runtime_root = Path(runtime_root)
    with (runtime_root / 'runtime.json').open('rb') as stream:
        raw = stream.read(profile_renewal.MAX_BUNDLE + 1)
    if len(raw) > profile_renewal.MAX_BUNDLE:
        raise ValueError('host_clients_bundle_too_large')
    bundle = json.loads(raw)
    active = {row['descriptor'].get('capability_id') for row in bundle.get('capabilities', [])
              if isinstance(row, dict) and isinstance(row.get('descriptor'), dict)
              and row['descriptor'].get('status') == 'active'}
    replaced = []
    for name, root_of in HOST_CLIENTS:
        source = runtime_root / 'host-clients' / name
        target = getattr(matrix_host, root_of)(state_dir, embodiment_id)
        if not source.is_dir() or not target.is_dir():
            continue
        if _directory_manifest(source) == _directory_manifest(target):
            continue
        with (source / 'client.json').open('rb') as stream:
            client = json.loads(stream.read(64 * 1024))
        if client.get('capability', {}).get('capability_id') not in active:
            raise ValueError('host_client_not_active')
        aside = target.with_name(f'.{target.name}.replaced-{os.urandom(6).hex()}')
        os.rename(target, aside)
        try:
            _install_directory(source, target)
        except BaseException:
            if not target.exists():
                os.rename(aside, target)
            raise
        shutil.rmtree(aside)
        replaced.append(name)
    return {'state': 'reinstalled' if replaced else 'current', 'replaced': replaced}


def _sync_host_clients(state_dir: Path, embodiment_id: str, runtime_root: Path) -> dict[str, Any]:
    try:
        result = sync_host_clients(state_dir, embodiment_id, runtime_root)
    except Exception as error:
        code = str(error) if str(error).replace('_', '').isalnum() else type(error).__name__
        result = {'state': 'failed', 'error': code[:120]}
    if result['state'] != 'current':
        log({'host_clients': result})
    return result


def _prestart(state_dir: Path, resolve_source: Callable[[], dict[str, Any]],
              embodiment_id: str | None = None) -> dict[str, Any] | None:
    try:
        source = resolve_source()
        state = state_path(state_dir, source['runtime_root'])
    except Exception as error:
        code = str(error) if isinstance(error, RenewalSourceError) else type(error).__name__
        log({'state': 'unobservable', 'error': code})
        return None
    # First what the being says about its bodies: a retired body renews nothing.
    authority = authority_update.settle(source)
    if authority == 'retired':
        return {'runtime_root': source['runtime_root'], 'state': state, 'source': source,
                'authority': authority}
    if authority == 'applied':
        reconcile_visibility(source)
    # Also after a rollout applied by hand, and whether or not a profile is due.
    reconcile_tribe(source)
    if not sdk_supported(source):
        log({'state': 'unsupported'})
        return None
    outcome = profile_renewal.maintain(source['runtime_root'], password_reader(source), state,
                                       renew=sdk_renewal(source))
    visibility = reconcile_visibility(source)
    if embodiment_id is not None:
        _sync_host_clients(state_dir, embodiment_id, source['runtime_root'])
    # Visible schedule: the monitor restarts the body for renewal at next_due_ms.
    log({'state': 'monitoring', 'start_outcome': outcome.get('state'),
         'visibility': visibility['state'],
         **{key: outcome[key] for key in ('earliest_not_after_ms', 'next_due_ms')
            if type(outcome.get(key)) is int}})
    return {'runtime_root': source['runtime_root'], 'state': state, 'source': source,
            'authority': authority}


def prestart(state_dir: Path, embodiment_id: str, profile: Path) -> dict[str, Any] | None:
    """Renew a native body's due profiles before admission. Never raises."""
    return _prestart(state_dir, lambda: resolve(state_dir, embodiment_id, profile), embodiment_id)


def prestart_host(state_dir: Path, embodiment_id: str, sdk_profile: Path, password_fd: int,
                  visibility: Path | None = None, tribe: Path | None = None) -> dict[str, Any] | None:
    """Renew a matrix-host body's due profiles before admission. Never raises."""
    return _prestart(state_dir, lambda: resolve_host(state_dir, embodiment_id, sdk_profile,
                                                     password_fd, visibility, tribe), embodiment_id)


def main(argv: list[str] | None = None) -> int:
    from . import rebirth_host
    from .rebirth_host import RebirthHostError

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--embodiment-id', required=True)
    parser.add_argument('--password-fd', type=int, required=True)
    profiles = parser.add_mutually_exclusive_group(required=True)
    profiles.add_argument('--native-source-profile', type=Path)
    profiles.add_argument('--renewal-sdk-profile', type=Path)
    parser.add_argument('--admission-client-config', type=Path)
    parser.add_argument('--admission-body-observer', action='store_true')
    parser.add_argument('--visibility-installation', type=Path)
    parser.add_argument('--tribe-root', type=Path)
    parser.add_argument('--ready-fd', type=int)
    parser.add_argument('--recover-native-start')
    args = parser.parse_args(argv)
    if args.native_source_profile is not None:
        if (args.admission_body_observer or args.visibility_installation is not None
                or args.tribe_root is not None):
            parser.error('a native profile names its own visibility, body observer and tribe')
        context = prestart(args.state_dir, args.embodiment_id, args.native_source_profile)
        options: dict[str, Any] = {'native_source_profile': args.native_source_profile}
    else:
        if args.recover_native_start is not None:
            parser.error('--recover-native-start requires --native-source-profile')
        context = prestart_host(args.state_dir, args.embodiment_id, args.renewal_sdk_profile,
                                args.password_fd, args.visibility_installation, args.tribe_root)
        options = {'admission_body_observer': args.admission_body_observer}
        if args.visibility_installation is not None:
            options['visibility_installation'] = args.visibility_installation
        if args.tribe_root is not None:
            # A matrix-host body's selected tribe application (its own mailbox),
            # served beside its runtime by matrix_host --tribe-root.
            options['tribe_root'] = args.tribe_root
    if args.admission_client_config is not None:
        options['admission_client_config'] = args.admission_client_config
    if args.recover_native_start is not None:
        options['recover_native_start'] = args.recover_native_start
    if context is not None and context.get('authority') == 'retired':
        os.close(args.password_fd)
        return authority_update.finish_retirement(args.state_dir, args.embodiment_id,
                                                  context['runtime_root'], args.admission_client_config)
    process: Any = None
    authority_changed = threading.Event()

    def changed() -> None:
        authority_changed.set()
        rebirth_host.request_rebirth_host_shutdown(process)

    # Taken before the runtime can receive anything; started once it can be stopped.
    watch = (authority_update.Watch(context['runtime_root'], changed)
             if context is not None and context.get('authority', 'unsupported') != 'unsupported' else None)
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
        if watch is not None:
            watch.start()
        try:
            return_code = process.wait()
            rebirth_host.wait_rebirth_host_shutdown(process)
        finally:
            if monitor is not None:
                monitor.stop()
            if watch is not None:
                watch.stop()
        if authority_changed.is_set() and context is not None:
            if authority_update.status(context['source']) == 'retired':
                return authority_update.finish_retirement(
                    args.state_dir, args.embodiment_id, context['runtime_root'], args.admission_client_config)
            log({'state': 'restart-for-authority-update'})
            return RENEWAL_RESTART_EXIT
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


__all__ = ['RENEWAL_RESTART_EXIT', 'ensure_custody_lock', 'main', 'prestart', 'prestart_host',
           'helper_command', 'reconcile_tribe', 'reconcile_visibility', 'resolve', 'resolve_host', 'sdk_command', 'sdk_renewal',
           'sdk_supported', 'state_path', 'visibility_command']
