"""Native receiving daemon under shared admission and kernel process observation.

The parent retains the physical holder/session. Its private inherited socket
supplies read-only body snapshots to the child; no holder or authority custody
crosses that socket. Neither side reads Matrix inboxes or starts model turns.
"""
from __future__ import annotations

import json
import hashlib
import os
import selectors
import select
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .onboarding import OnboardingError, refusal_diagnostic
from .onboarding_admission import ReceivingHolder
from .owner_process import ProcessPresence
from .onboarding_views import STARTUP_TIMEOUT_S

# The optional admitted inventory is bounded by the authority to512KiB. Keep
# its wrapper within one existing framed channel; no alternate listener/key.
MAX_FRAME = 1024 * 1024
# Real receiving histories can take longer than five seconds to authenticate.
# Readiness still requires the actual native READY pipe under current admission.
READY_TIMEOUT_S = STARTUP_TIMEOUT_S
# EX_TEMPFAIL: a graceful stop so the next start renews due local profiles.
RENEWAL_RESTART_EXIT = 75


def serve(target, profile: dict, *, receive_only=False, visibility_installation=None, messaging_application=None,
          ready_descriptor=None, expected_initial_context=None):
    """Run the admitted parent as a service, retaining its ephemeral session."""
    if expected_initial_context is not None:
        from .onboarding import digest
        from .onboarding_service import initial_context
        expected_initial_context = initial_context(expected_initial_context)
        if digest(profile) != expected_initial_context['profile_sha256']:
            raise OnboardingError('receiving_initial_context_changed')
        if expected_initial_context['not_after_ms'] <= time.time_ns() // 1_000_000:
            raise OnboardingError('receiving_preservation_authorization_expired')
    holder = ReceivingHolder(target)
    client = holder.configured_client(profile)
    # Persisted authority enrollment survives service/profile expiry. Probe its
    # binding first instead of trying an expired enrollment on every restart.
    holder.ensure_enrolled(profile, enroll=True)
    # Body-owned maintenance while the runtime is still stopped: renew local
    # operator profiles that are expired or inside their renewal window.
    from . import profile_renewal
    package = getattr(target, 'package', None)
    runtime_root = package / 'runtime' if isinstance(package, Path) else None
    renewal_state = target.root / 'profile-renewal.json' if runtime_root else None
    if runtime_root:
        profile_renewal.maintain(runtime_root, target._reader, renewal_state)
    owned = AdmittedDaemon(target,client)
    stopping = threading.Event()
    renewal_due = threading.Event()
    def request_stop(_number,_frame):
        stopping.set()
    signal.signal(signal.SIGTERM,request_stop)
    signal.signal(signal.SIGINT,request_stop)
    started = False
    monitor = (profile_renewal.Monitor(runtime_root, renewal_state, renewal_due.set)
               if runtime_root else None)
    try:
        owned.start(receive_only=receive_only,visibility_installation=visibility_installation,
                    messaging_application=messaging_application, expected_initial_context=expected_initial_context)
        started = True
        if ready_descriptor is not None:
            os.write(ready_descriptor,b'READY\n')
            os.close(ready_descriptor)
        if monitor is not None:
            monitor.start()
        while (not stopping.wait(0.25) and not renewal_due.is_set()
               and owned.process.poll() is None):
            pass
        if stopping.is_set():
            return 0
        if renewal_due.is_set():
            # Stop gracefully and let the service manager start again; the
            # start path above renews before the runtime is loaded.
            return RENEWAL_RESTART_EXIT
        return 1
    finally:
        if monitor is not None:
            monitor.stop()
        try:
            owned.close()
        finally:
            if started:
                report_runtime_exit(owned.supervisor.termination_reason,
                    owned.process.returncode,
                    requested_stop=stopping.is_set() or renewal_due.is_set(),
                    renewal_failure=owned.supervisor.renewal_failure)


def report_runtime_exit(reason: str | None, returncode: int | None, *, requested_stop: bool,
                        renewal_failure: dict | None = None) -> None:
    """Retain bounded supervisor outcomes without process arguments or exceptions."""
    from .admission_supervisor import renewal_failure_diagnostic
    renewal_failure = renewal_failure_diagnostic(renewal_failure)
    if reason not in {'lease-hard-deadline', 'admission-renew-failed',
            'admission-renew-deadline', 'body-observer-unavailable',
            'graceful-shutdown', 'runtime-exited'}:
        reason = 'unclassified-runtime-exit'
    if type(returncode) is not int or not -255 <= returncode <= 255:
        returncode = None
    value = dict(schema='cluster-onboarding-runtime-exit/v1', stage='parent-supervision',
        reason=reason, child_returncode=returncode, requested_stop=requested_stop)
    try:
        if renewal_failure is not None:
            print(json.dumps(renewal_failure), file=sys.stderr, flush=True)
        print(json.dumps(value), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        # A lost diagnostic stream must not change the already completed
        # process cleanup or the caller's original result/exception.
        pass


def receive(connection: socket.socket) -> dict:
    header = bytearray()
    while len(header) < 4:
        chunk = connection.recv(4 - len(header))
        if not chunk:
            raise OnboardingError("onboarding_runtime_channel_closed")
        header.extend(chunk)
    size = int.from_bytes(header, "big")
    if not 1 <= size <= MAX_FRAME:
        raise OnboardingError("onboarding_runtime_frame_rejected")
    raw = bytearray()
    while len(raw) < size:
        chunk = connection.recv(size - len(raw))
        if not chunk:
            raise OnboardingError("onboarding_runtime_channel_closed")
        raw.extend(chunk)
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise OnboardingError("onboarding_runtime_frame_rejected")
    return value


def send(connection: socket.socket, value: dict) -> None:
    raw = json.dumps(value, separators=(",", ":")).encode()
    if not 1 <= len(raw) <= MAX_FRAME:
        raise OnboardingError("onboarding_runtime_frame_rejected")
    connection.sendall(len(raw).to_bytes(4, "big") + raw)


class ConnectedBodyReader:
    """Body and surface observations share one serialized inherited channel."""
    def __init__(self, connection: socket.socket):
        self.connection = connection
        self.lock = threading.Lock()

    def _read(self, request: dict) -> dict:
        with self.lock:
            send(self.connection, request)
            response = receive(self.connection)
        if set(response) != {'ok', 'result'} or response['ok'] is not True:
            raise OnboardingError('onboarding_runtime_observation_unavailable')
        return response['result']

    def __call__(self, body_ref, embodiment_id, incarnation_id, evaluated_at_ms):
        return self._read(dict(body_ref=body_ref, embodiment_id=embodiment_id,
            incarnation_id=incarnation_id, evaluated_at_ms=evaluated_at_ms))

    def surface(self, body_ref, embodiment_id, incarnation_id, evaluated_at_ms):
        return self._read(dict(kind='surface', body_ref=body_ref,
            embodiment_id=embodiment_id, incarnation_id=incarnation_id,
            evaluated_at_ms=evaluated_at_ms))

    def realm(self, body_ref, embodiment_id, incarnation_id, evaluated_at_ms):
        return self._read(dict(kind='realm', body_ref=body_ref,
            embodiment_id=embodiment_id, incarnation_id=incarnation_id,
            evaluated_at_ms=evaluated_at_ms))

    def inventory(self, body_ref, embodiment_id, incarnation_id, evaluated_at_ms):
        return self._read(dict(kind='inventory', body_ref=body_ref,
            embodiment_id=embodiment_id, incarnation_id=incarnation_id,
            evaluated_at_ms=evaluated_at_ms))


    def surface_inventory(self, body_ref, embodiment_id, incarnation_id, evaluated_at_ms):
        return self._read(dict(kind='surface-inventory', body_ref=body_ref,
            embodiment_id=embodiment_id, incarnation_id=incarnation_id,
            evaluated_at_ms=evaluated_at_ms))


def connected_body_reader(connection: socket.socket):
    """Preserve the body callback and optionally expose admitted surface reads."""
    return ConnectedBodyReader(connection)


def admitted_observation(origin, presence, supervisor, request: dict) -> dict:
    if 'kind' not in request:
        return admitted_body_snapshot(origin, presence, supervisor, request)
    if request.get('kind') not in ('surface', 'realm', 'inventory', 'surface-inventory'):
        raise OnboardingError('onboarding_runtime_observation_rejected')
    base = {key: value for key, value in request.items() if key != 'kind'}
    body = admitted_body_snapshot(origin, presence, supervisor, base)
    if request['kind'] == 'inventory':
        inventory = supervisor.inventory()
        presence.verify()
        return dict(schema='dm.cluster-inventory-snapshot/v1', body=body,
                    inventory=inventory)
    # This realm is the native OS instance, not its physical hypervisor,
    # network, signed label, Tribe or geographic position. The root-managed
    # machine identity stays local; only a purpose-separated digest leaves it.
    with Path('/etc/machine-id').open('rb') as stream:
        machine = stream.read(34)
    if re.fullmatch(rb'[0-9a-f]{32}\n?', machine) is None:
        raise OnboardingError('onboarding_runtime_surface_unavailable')
    with Path('/proc/sys/kernel/random/boot_id').open('rb') as stream:
        boot = stream.read(38)
    try:
        boot_id = boot.rstrip(b'\n').decode('ascii')
        if str(uuid.UUID(boot_id)) != boot_id or boot not in {
                boot_id.encode(), boot_id.encode() + b'\n'}:
            raise ValueError
    except (UnicodeError, ValueError):
        raise OnboardingError('onboarding_runtime_surface_unavailable') from None
    surface_ref = 'dm:surface:v1:' + hashlib.sha256(
        b'daimon/native-linux-surface/v1\x00' + machine.strip() + b'\x00' + boot_id.encode()).hexdigest()
    presence.verify()
    surface = dict(schema='dm.cluster-surface-snapshot/v1',
        body_ref=body['body_ref'], embodiment_id=body['embodiment_id'],
        incarnation_id=body['incarnation_id'], observed_at_ms=body['observed_at_ms'],
        domain='native-linux-os', surface_ref=surface_ref, state=body['state'])
    if request['kind'] == 'realm':
        resources = native_realm_resources()
        presence.verify()
        return dict(schema='dm.cluster-realm-snapshot/v1', surface=surface,
            resources=resources,
            resource_state='observed' if all(v is not None for v in resources.values()) else 'partial')
    if request['kind'] == 'surface-inventory':
        inventory = supervisor.surface_inventory(dict(domain='native-linux-os', surface_ref=surface_ref))
        presence.verify()
        return dict(schema='dm.cluster-surface-inventory-snapshot/v1', body=body,
                    surface=surface, inventory=inventory)
    return surface


def native_realm_resources() -> dict[str, int | None]:
    """Bounded kernel observations, never a cgroup allowance or operation grant."""
    result: dict[str, int | None] = dict(
        uptime_ms=None, memory_total_bytes=None, memory_available_bytes=None)
    try:
        with Path('/proc/uptime').open('rb') as stream:
            raw = stream.read(129)
        if len(raw) > 128:
            raise ValueError('uptime_limit')
        token = raw.split()[0]
        if re.fullmatch(rb'[0-9]{1,12}\.[0-9]{1,3}', token) is None:
            raise ValueError('uptime_shape')
        seconds, fraction = token.split(b'.')
        milliseconds = int(seconds) * 1000 + int(fraction.ljust(3, b'0'))
        if milliseconds > 2**53 - 1:
            raise ValueError('uptime_range')
        result['uptime_ms'] = milliseconds
    except (OSError, ValueError, IndexError):
        pass
    try:
        with Path('/proc/meminfo').open('rb') as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError('memory_limit')
        values = {}
        for line in raw.splitlines():
            parts = line.split()
            if parts and parts[0] in (b'MemTotal:', b'MemAvailable:'):
                if len(parts) != 3 or parts[2] != b'kB' or parts[0] in values:
                    raise ValueError('memory_shape')
                if re.fullmatch(rb'[0-9]{1,13}', parts[1]) is None:
                    raise ValueError('memory_shape')
                values[parts[0]] = int(parts[1]) * 1024
        total, available = values[b'MemTotal:'], values[b'MemAvailable:']
        if not 0 <= available <= total <= 2**53 - 1 or total == 0:
            raise ValueError('memory_range')
        result.update(memory_total_bytes=total, memory_available_bytes=available)
    except (OSError, ValueError, KeyError):
        pass
    return result


def admitted_body_snapshot(origin, presence, supervisor, request: dict) -> dict:
    """Report a current admitted body; adopting writable resources is separate."""
    from daimon_matrix.cluster import validate_body_snapshot
    fields = {'body_ref', 'embodiment_id', 'incarnation_id', 'evaluated_at_ms'}
    if set(request) != fields or any(request[key] != origin[key] for key in fields - {'evaluated_at_ms'}):
        raise OnboardingError('onboarding_runtime_origin_rejected')
    at_ms = request['evaluated_at_ms']
    now = time.time_ns() // 1_000_000
    if type(at_ms) is not int or not 0 <= at_ms <= now or now - at_ms > 5000:
        raise OnboardingError('onboarding_runtime_time_rejected')
    if presence is None or supervisor is None:
        raise OnboardingError('onboarding_runtime_not_ready')
    presence.verify()
    if supervisor.verify_current(minimum_remaining_s=1) is None:
        raise OnboardingError('onboarding_admission_not_current')
    presence.verify()
    value = dict(schema='dm.cluster-body-snapshot/v1', body_ref=request['body_ref'],
        embodiment_id=request['embodiment_id'], incarnation_id=request['incarnation_id'],
        observed_at_ms=at_ms, state='running', resource_fences=[])
    return validate_body_snapshot(value, **request)


class AdmittedDaemon:
    def __init__(self, target, client):
        self.target, self.client = target, client
        self.supervisor = None
        self.presence = None
        self.process = None
        self.connection = None
        self.thread = None
        self.stop = threading.Event()
        self.origin = target.observe()["receipt"]["origin"]

    def snapshot(self, request: dict) -> dict:
        return admitted_observation(self.origin, self.presence, self.supervisor, request)

    def _serve(self):
        while not self.stop.is_set():
            try:
                readable, _, _ = select.select([self.connection], [], [], 0.25)
                if not readable:
                    continue
                request = receive(self.connection)
                try:
                    result = self.snapshot(request)
                    response = dict(ok=True, result=result)
                except Exception:
                    response = dict(ok=False)
                send(self.connection, response)
            except (OSError, ValueError):
                if (not self.stop.is_set() and self.supervisor is not None
                        and not self.supervisor.shutdown_requested and self.process.poll() is None):
                    self.supervisor.force_stop("body-observer-unavailable")
                return

    def start(self, *, receive_only=False, visibility_installation=None, messaging_application=None,
              expected_initial_context=None):
        startup_deadline_ns = time.monotonic_ns() + READY_TIMEOUT_S * 1_000_000_000
        if receive_only == (visibility_installation is not None):
            raise OnboardingError("onboarding_visibility_selection_required")
        from . import onboarding_code_successor, onboarding_sdk
        parameters = onboarding_code_successor.sdk_parameters(self.target.code, uid=self.target.code_uid)
        prepared_imports = None
        if parameters:
            # Full closure verification can exceed a short admission lease.
            # Finish it within the original startup budget before acquiring
            # admission; the child still verifies its own actual boot below.
            venv = Path(sys.prefix)
            imports = onboarding_sdk.runtime_imports(venv, self.target.code,
                code_uid=self.target.code_uid, **parameters)
            prepared_imports = venv, imports
        if time.monotonic_ns() >= startup_deadline_ns:
            raise OnboardingError('onboarding_runtime_not_ready')
        parent, child = socket.socketpair()
        parent.settimeout(5)
        ready_read, ready_write = os.pipe()
        self.connection = parent
        launcher = ("import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                    "from clusterctl.onboarding_runtime import child_entry;"
                    "raise SystemExit(child_entry(Path(sys.argv[2]),json.loads(sys.argv[3]),"
                    "json.loads(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6]),int(sys.argv[7]),"
                    "sys.argv[8]=='true',Path(sys.argv[9]) if sys.argv[9] else None,"
                    "Path(sys.argv[10]) if sys.argv[10] else None,int(sys.argv[11]),sys.argv[12],"
                    "json.loads(sys.argv[13]) if sys.argv[13] else None,"
                    "startup_deadline_ns=int(sys.argv[14]),diagnostic_fd=int(sys.argv[15])))")
        def spawn():
            environment = {'PATH':os.defpath, 'LANG':'C.UTF-8', 'HOME':str(self.target.home),
                'LD_LIBRARY_PATH':str(Path(sys.base_prefix)/'lib')}
            if 'DM_TRIBU_REFERENCE_DIRECTORY' in os.environ:
                environment['DM_TRIBU_REFERENCE_DIRECTORY'] = os.environ['DM_TRIBU_REFERENCE_DIRECTORY']
            arguments = [str(self.target.home), json.dumps(self.target.plan),
                json.dumps(self.target.genesis), str(child.fileno()), str(ready_write), str(os.getpid()),
                'true' if receive_only else 'false', str(visibility_installation) if visibility_installation else '',
                str(messaging_application) if messaging_application else '', str(self.target.code_uid),
                self.target.code_digest, json.dumps(expected_initial_context) if expected_initial_context is not None else '',
                str(startup_deadline_ns)]
            if prepared_imports is not None:
                venv, imports = prepared_imports
                child_launcher = '''import sys
from pathlib import Path
sys.prefix = sys.exec_prefix = sys.argv.pop(1)
imports = sys.argv.pop(1)
code = sys.argv.pop(1)
sys.path[:0] = [code, imports]
sys.dont_write_bytecode = True
sys.pycache_prefix = imports + '/.disabled-bytecode'
from clusterctl.onboarding_runtime import child_entry
import json
raise SystemExit(child_entry(Path(sys.argv[1]), json.loads(sys.argv[2]), json.loads(sys.argv[3]),
    int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]), sys.argv[7]=='true',
    Path(sys.argv[8]) if sys.argv[8] else None, Path(sys.argv[9]) if sys.argv[9] else None,
    int(sys.argv[10]), sys.argv[11], json.loads(sys.argv[12]) if sys.argv[12] else None,
    startup_deadline_ns=int(sys.argv[13]), diagnostic_fd=int(sys.argv[14])))
'''
                command = [str(venv / 'bin/python'), '-B', '-I', '-S', '-c', child_launcher,
                           str(venv), str(imports), str(self.target.code), *arguments]
            else:
                command = [sys.executable, '-B', '-I', '-c', launcher,
                           str(Path(__file__).resolve().parents[1]), *arguments]
            # Keep arbitrary child/library stderr closed. Only our structured
            # refusal reporter receives a duplicate of the parent's stderr.
            diagnostic = os.dup(2)
            try:
                self.process = subprocess.Popen([*command, str(diagnostic)],
                    pass_fds=(child.fileno(), ready_write, diagnostic), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    env=environment)
            finally:
                os.close(diagnostic)
            pid = self.process.pid
            try:
                self.presence = ProcessPresence(dict(uid=os.geteuid(), pid=pid,
                    start_ticks=int((Path('/proc')/str(pid)/'stat').read_text().rpartition(')')[2].split()[19]),
                    boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
                return self.process
            except BaseException:
                # A callback failure must stop its child before launch releases
                # admission; no unobserved process may outlive that lease.
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=5)
                raise
        try:
            self.supervisor = ReceivingHolder(self.target).launch(self.client, spawn)
            child.close()
            os.close(ready_write)
            ready_write = -1
            self.thread = threading.Thread(target=self._serve, name='onboarding-body-observer', daemon=True)
            self.thread.start()
            with selectors.DefaultSelector() as selector:
                selector.register(ready_read, selectors.EVENT_READ)
                remaining = max(0, (startup_deadline_ns - time.monotonic_ns()) / 1_000_000_000)
                if (remaining <= 0 or not selector.select(remaining)
                        or time.monotonic_ns() >= startup_deadline_ns
                        or os.read(ready_read, 16) != b'READY\n'):
                    raise OnboardingError('onboarding_runtime_not_ready')
            if self.supervisor.verify_current(minimum_remaining_s=1) is None:
                raise OnboardingError('onboarding_admission_not_current')
            # Startup verifies current process/bundle and signed group, not a
            # full historical ledger audit that can time out a healthy daemon.
            return self.target.running(compact=True)
        except BaseException:
            self.close()
            raise
        finally:
            child.close()
            os.close(ready_read)
            if ready_write >= 0:
                os.close(ready_write)

    def close(self):
        if self.supervisor is not None:
            self.supervisor.request_shutdown()
        if self.process is not None:
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.supervisor is not None:
            self.supervisor.thread.join(timeout=10)
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=6)
        if self.connection is not None:
            self.connection.close()
        if self.presence is not None:
            self.presence.close()


def receive_only_application_view(base, application: Path):
    """Load the signed receiving application with native outbound still closed.

    This uses the SDK's ordinary publication verification and incoming transport;
    it creates no visibility installation, alternate client or messaging release.
    """
    from dataclasses import replace
    from daimon_matrix import native_egress
    from daimon_matrix.messaging_config import load_application
    from daimon_matrix.service import MESSAGING_METHODS
    from daimon_matrix.operator_capabilities import STATUS_OBSERVER_METHODS

    if base.egress.release_enabled:
        raise OnboardingError('onboarding_visibility_selection_required')
    controller = native_egress.closed_visibility(clock=base.service.clock, catalog_mode='migrate')
    view = load_application(replace(base, egress=controller), application)
    # The signed application's catalogs have no outbound installation yet.
    # Provision only this closed controller's registered catalogs under the
    # caller's existing native writer; never adopt a signed outbound key.
    controller.migrate_registered_catalogs(version=native_egress.VISIBILITY_SCHEMA_VERSION)
    controller.validate_registered_catalogs()
    receiving = view.service.receiving
    return replace(view, peer_dispatcher=None, peer_context=None, peer_outbox=None,
        peer_listen=None, service=replace(view.service, router=None, peer_context=None,
            capabilities={key: capability for key, capability in view.service.capabilities.items()
                if set(capability.methods) <= MESSAGING_METHODS
                or (capability.client_id == 'client:host:' + view.service.runtime_label + ':status'
                    and set(capability.methods) <= STATUS_OBSERVER_METHODS)
                or (receiving is not None and key == receiving.capability_id)},
            visibility_status=controller.status))


def child_main(home, plan, genesis, descriptor, ready_descriptor, guardian_pid,
               receive_only, visibility_installation, messaging_application=None, code_uid=0,
               code_digest=None, expected_initial_context=None, *, startup_diagnostics=False, diagnostic_fd=None,
               startup_deadline_ns=None):
    # The parent checks its own tree, but only this child can attest its boot.
    # Do this before importing Matrix or opening Body custody.
    from . import onboarding_sdk, onboarding_code_successor
    code = Path(__file__).resolve().parents[1]
    parameters = onboarding_code_successor.sdk_parameters(code, uid=code_uid)
    startup = (onboarding_sdk.qualified_startup(Path(sys.prefix), code, code_uid=code_uid,
        code_digest=code_digest or plan['release_digest'], **parameters) if parameters else None)
    from daimon_matrix import daemon, runtime, native_egress
    from .onboarding_target import Target
    target = Target(home, plan, genesis, code_uid=code_uid, code_digest=code_digest,
                    qualified_startup=startup)
    prepared = target.observe()
    if prepared['phase'] != 'v8' or os.getppid() != guardian_pid:
        raise OnboardingError('onboarding_runtime_parent_rejected')
    selected_group = prepared.get('group')
    if selected_group is not None:
        # The owner-signed group already selects its application and visibility.
        # Resolve it before composing the base: its disclosure belongs to the
        # group application, not the native runtime bundle. No redundant CLI
        # application hint or archived pair selection is needed.
        if receive_only:
            # An existing owner's installed visibility cannot be disabled by
            # selecting admission-only mode. New receiving members have none.
            if Path(selected_group['visibility']).exists():
                raise OnboardingError('onboarding_visibility_selection_required')
        else:
            messaging_application = Path(selected_group['application'])
            visibility_installation = Path(selected_group['visibility'])
    stopping = threading.Event()
    connection = socket.socket(fileno=descriptor)
    connection.settimeout(5)
    body_reader = connected_body_reader(connection)
    def guardian():
        while not stopping.wait(0.25):
            if os.getppid() != guardian_pid:
                os._exit(1)
    monitor = threading.Thread(target=guardian, name='onboarding-runtime-guardian', daemon=True)
    monitor.start()
    lock = daemon.acquire_lock(target.package/'runtime')
    try:
        if expected_initial_context is not None:
            from .onboarding import digest
            from .onboarding_service import initial_context
            from .onboarding_receiving_update import _freeze_initial_guest_owner
            expected_initial_context = initial_context(expected_initial_context)
            current = _freeze_initial_guest_owner(target,
                deadline_ns=time.monotonic_ns() + int(READY_TIMEOUT_S * 1_000_000_000), initial_service=True)
            if digest({key: value for key, value in current.items() if key != 'observer_startup'}) != expected_initial_context['owner_sha256']:
                raise OnboardingError('receiving_initial_context_changed')
            if expected_initial_context['not_after_ms'] <= time.time_ns() // 1_000_000:
                raise OnboardingError('receiving_preservation_authorization_expired')
        if receive_only == (visibility_installation is not None):
            raise OnboardingError('onboarding_visibility_selection_required')
        def clock():
            return time.time_ns() // 1_000_000
        if messaging_application is not None:
            # The receiving native catalogs were initialized before enrollment.
            # The peer app owns a separate signed controller, not their key.
            options = dict(egress=native_egress.closed_visibility(clock=clock))
        else:
            options = (dict(egress=native_egress.closed_visibility(clock=clock)) if receive_only else
                   dict(egress_factory=daemon._visibility_factory(visibility_installation, clock=clock)))
        from .onboarding_peer import approved_group_authorities
        authorities = approved_group_authorities(target.package / 'runtime', target.root / 'tribe',
            target.document_bundle())
        if authorities:
            options['relationship_authorities'] = authorities
        if expected_initial_context is not None and expected_initial_context['not_after_ms'] <= time.time_ns() // 1_000_000:
            raise OnboardingError('receiving_preservation_authorization_expired')
        hosted = runtime.load_runtime(target.package/'runtime', 'runtime.json', target._reader,
            clock=clock, body_reader=body_reader,
            **({} if startup is None else {'qualified_startup': startup}), **options)
        from .onboarding_peer import group_application
        group = group_application(target, hosted)
        if (selected_group is None) != (group is None):
            raise OnboardingError('onboarding_group_selection_changed')
        if group is not None:
            if (group['tribe_ref'] != selected_group['tribe_ref']
                    or Path(group['directory']) != Path(selected_group['application'])
                    or Path(group['visibility']) != Path(selected_group['visibility'])
                    or hosted.state_root / group['socket'] != Path(selected_group['socket'])):
                raise OnboardingError('onboarding_group_selection_changed')
            # Reuse the same admitted daemon, native lock and visibility adapter.
            # A group selection replaces bootstrap/default pair apps, not history.
            messaging_application = Path(group['directory'])
            if receive_only and Path(group['visibility']).exists():
                raise OnboardingError('onboarding_visibility_selection_required')
            if not receive_only:
                visibility_installation = Path(group['visibility'])
        if messaging_application is not None:
            from dataclasses import replace
            from daimon_matrix.chat_host import application_view
            peer = (receive_only_application_view(hosted, messaging_application) if receive_only else
                    application_view(hosted, messaging_application, visibility_installation))
            peer = replace(peer, socket_path=hosted.state_root /
                ('peer.sock' if group is None else group['socket']))
        def request_stop(_number, _frame):
            stopping.set()
        signal.signal(signal.SIGTERM, request_stop)
        signal.signal(signal.SIGINT, request_stop)
        if messaging_application is not None:
            from .onboarding_views import serve_views
            from .onboarding_peer import additional_applications
            additional = [] if group is not None else additional_applications(target)
            if receive_only and additional:
                raise OnboardingError('onboarding_visibility_selection_required')
            extras = [] if group is not None else [replace(
                application_view(hosted, Path(row['directory']), Path(row['visibility'])),
                socket_path=hosted.state_root / row['socket'])
                for row in additional]
            serve_views([hosted, peer, *extras], stopping, ready_descriptor=ready_descriptor,
                startup_deadline_ns=startup_deadline_ns)
        else:
            from .onboarding_views import serve_native_view
            serve_native_view(hosted, stopping, ready_descriptor=ready_descriptor,
                startup_deadline_ns=(startup_deadline_ns if startup_deadline_ns is not None
                    else time.monotonic_ns() + READY_TIMEOUT_S * 1_000_000_000))
        return 0
    except Exception as error:
        if not startup_diagnostics:
            raise
        # Report before closing the observer socket. Its EOF revokes execution,
        # so a normal Python excepthook can otherwise lose this original error.
        report_child_refusal(error, diagnostic_fd=diagnostic_fd)
        return 1
    finally:
        stopping.set()
        connection.close()
        os.close(lock)


def report_child_refusal(error: Exception, *, diagnostic_fd: int | None = None) -> None:
    """Bounded code locations, never exception text, source lines or locals."""
    import traceback
    details: list[dict[str, Any]] = []
    seen = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen and len(details) < 8:
        seen.add(id(current))
        frames = list(traceback.walk_tb(current.__traceback__))[-16:]
        detail: dict[str, Any] = {'class': type(current).__name__, 'frames': [
            {'module': Path(frame.f_code.co_filename).name,
             'function': frame.f_code.co_name, 'line': line}
            for frame, line in frames]}
        recovery = getattr(current, 'recovery_failure', None)
        if (isinstance(recovery, dict) and set(recovery) == {'stage', 'code'}
                and recovery['stage'] in {'load', 'authorize', 'append', 'invalidate'}
                and recovery['code'] in {'verification_failed', 'reader_journal_deadline_expired',
                    'reader_journal_record_invalid', 'reader_journal_chain_invalid',
                    'tribe_record_corrupt', 'messaging_binding_rejected',
                    'storage_busy_or_unavailable', 'storage_unavailable'}):
            detail['reader_recovery_failure'] = dict(recovery)
        details.append(detail)
        current = current.__cause__ or (None if current.__suppress_context__ else current.__context__)
    raw = json.dumps({**refusal_diagnostic(error, stage='native-child'),
                      'exceptions': details}) + '\n'
    if diagnostic_fd is None:
        print(raw, end='', file=sys.stderr, flush=True)
    else:
        pending = memoryview(raw.encode())
        while pending:
            written = os.write(diagnostic_fd, pending)
            if written <= 0:
                raise OSError('child_diagnostic_write_failed')
            pending = pending[written:]


def child_entry(*args, diagnostic_fd=None, startup_deadline_ns=None):
    """Keep early qualification refusals inside the same safe diagnostic path."""
    try:
        return child_main(*args, startup_diagnostics=True, diagnostic_fd=diagnostic_fd,
            startup_deadline_ns=startup_deadline_ns)
    except Exception as error:
        report_child_refusal(error, diagnostic_fd=diagnostic_fd)
        return 1
