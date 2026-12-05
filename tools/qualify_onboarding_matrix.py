"""Actual Matrix admission and test-tribe membership for the disposable e2e run.

With `--test-matrix`, the matrix stage of `tools.qualify_onboarding_e2e` runs the ordinary
`HostBackend` adapter (`_companion_matrix`: managed native-admission-only runtime and the
group coordinator's membership-only transaction) instead of a synthetic owner. Everything it
needs is created per run and owned by it:

* a test founder body: a second disposable VM in the same project, taken through the ordinary
  environment, context, memory and identity stages with the run's isolated test custody, whose
  native runtime declares one isolated test tribe;
* a test admission authority (fresh authority and registrar keys in the run's private state)
  served by `AdmissionTCPServer` on the run's own bridge address only;
* the VM relay: one run-owned host bridge attached only to the project's two VMs, with a
  run-owned nftables table that admits nothing from it except the authority port and forwards
  nothing off it. The guests reach the authority through the maintained loopback relay
  (`vm_relay`). Incus refuses managed bridge networks in non-default projects (OVN only),
  so no Incus network object is created anywhere.

Nothing here reads or writes a real roster, the real `tribe` channel, real custody, a real
authority, a real body or the default project. Retirement deletes the founder VM, the bridge,
the firewall table and the test keys, and reads back their absence.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

from clusterctl import being_seed
from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA, JobStore, OnboardingError, digest, private_directory

# Benchmarking range (RFC 2544): private, never routed by the host.
SUBNET = ipaddress.IPv4Network('198.18.7.0/29')
GATEWAY, FOUNDER_ADDRESS, ENTRANT_ADDRESS = (str(SUBNET.network_address + offset) for offset in (1, 2, 3))
BRIDGE = re.compile(r'qe2e[0-9a-f]{6}\Z')
TABLE = 'qualify_e2e'
DEVICE = 'qualify-net'
GUEST_PORT = 47231
FOUNDER_OWNER = 'qualify-founder'
# The founder needs identity and a runtime, not the deployed Home volume.
FOUNDER_RESOURCES = dict(root_gib=8, home_gib=6, cold_gib=2, cpu=2, memory_gib=4)
RUNTIME_ROOT = '/home/agent/.local/state/daimon-onboarding/{name}/matrix/package/runtime'
TRIBE_POLICY = 'dm:tribe-policy:v1:disposable-qualification'
AUTHORITY_KEY_ID = 'qualify-admission-authority'
REGISTRAR_KEY_ID = 'qualify-matrix-registrar'
SDK_PYTHON = re.compile(r'/home/agent/\.local/share/daimon-matrix/sdk/[0-9a-f]{64}/venv/bin/python\Z')


GIB = 1024 ** 3
# Hard ceilings for the two-VM run (the entrant's deployed 8/22/4 GiB profile plus the founder).
PROJECT_LIMITS = {'limits.instances': 3, 'limits.memory': 10 * GIB, 'limits.disk': 60 * GIB}
MIN_HOST_MEMORY = 14 * GIB


def _size(value: str) -> int:
    match = re.fullmatch(r'(\d+)(GiB|MiB)?', value or '')
    if match is None:
        raise OnboardingError('qualification_matrix_project_limits_required')
    return int(match[1]) * {'GiB': GIB, 'MiB': 1024 ** 2, None: 1}[match[2]]


def preflight(run) -> dict:
    """Refuse an unbounded project or a host without headroom, before any effect."""
    config = json.loads(run(['query', '/1.0/projects/' + run.project])).get('config', {})
    limits = {}
    for key, ceiling in PROJECT_LIMITS.items():
        value = int(config[key]) if key == 'limits.instances' and key in config else _size(config.get(key, ''))
        if not 0 < value <= ceiling:
            raise OnboardingError('qualification_matrix_project_limits_required')
        limits[key] = value
    # Separate (empty) project networks: no managed default-project network is
    # reachable; only this run's bridged NIC is attached, by this tool.
    if (config.get('restricted') != 'true' or config.get('features.networks') != 'true'
            or config.get('restricted.devices.nic') != 'allow'):
        raise OnboardingError('qualification_matrix_project_limits_required')
    available = next(int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines()
                     if line.startswith('MemAvailable:'))
    if available < MIN_HOST_MEMORY:
        raise OnboardingError('qualification_matrix_host_memory_required')
    return dict(project_limits=limits, host_memory_available_gib=round(available / GIB, 1))


def _directory(root: Path) -> Path:
    return private_directory(Path(root) / 'matrix', create=True)


def _key(path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    raw = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)


def _signer(root: Path, name: str):
    from clusterctl.fences import Ed25519Signer
    return Ed25519Signer(_directory(root) / 'keys' / (name + '.pem'),
                         AUTHORITY_KEY_ID if name == 'authority' else REGISTRAR_KEY_ID)


def create(root: Path, *, entrant: dict, selection: dict) -> dict:
    """Freeze the founder plan, test authority keys and the managed admission profile."""
    from tools import qualify_onboarding_incus
    if os.geteuid() != 0:
        raise OnboardingError('qualification_matrix_root_required')
    directory = _directory(root)
    for name in ('keys', 'authority', 'registry', 'managed', 'group-journal', 'collection'):
        private_directory(directory / name, create=True)
    founder = entrant['name'][:-8] + secrets.token_hex(4)
    plan = dict(schema=CONVERSATION_PLAN_SCHEMA, name=founder, owner=FOUNDER_OWNER,
                account_profile='qualify-account', browser=False)
    plan.update(qualify_onboarding_incus.prepare(root, founder, code=Path(selection['code']),
        release_digest=entrant['release_digest'], owner=FOUNDER_OWNER, resources=FOUNDER_RESOURCES))
    being_seed._write(directory / 'founder-plan.json', plan)
    being_seed._write(Path(root) / 'grants' / (founder + '.json'),
                      dict(schema='cluster-onboarding-host-grant/v1', plan=plan, revoked=False))
    for name in ('authority', 'registrar'):
        _key(directory / 'keys' / (name + '.pem'))
    authority = _signer(root, 'authority')
    being_seed._write(directory / 'managed.json', dict(
        schema='cluster-onboarding-managed-runtime/v2', mode='native-admission-only',
        host_port=selection['matrix']['authority_port'], guest_port=GUEST_PORT,
        authority_key_id=authority.key_id, authority_public_key=authority.public_key,
        registrar_key_id=REGISTRAR_KEY_ID, registrar_key=str(directory / 'keys/registrar.pem'),
        registry=str(directory / 'registry'), state=str(directory / 'managed'),
        visibility_installation=None, vm_relay=GATEWAY + ':' + str(selection['matrix']['authority_port'])))
    return dict(founder=founder)


def founder_plan(root: Path) -> dict:
    return being_seed._read(Path(root) / 'matrix' / 'founder-plan.json')


def selection(project_bridge: str | None = None) -> dict:
    """The run's network and authority coordinates, chosen before anything exists."""
    bridge = project_bridge or 'qe2e' + secrets.token_hex(3)
    import socket
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    if not 1024 <= port <= 65535 or port == GUEST_PORT:
        port = 47232
    return dict(bridge=bridge, subnet=str(SUBNET), authority_port=port)


# -- run-owned network ---------------------------------------------------------

def _command(argv: list[str], *, text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=text, capture_output=True, text=True, timeout=60, check=check)


def _ruleset(bridge: str, port: int) -> str:
    return ('table inet ' + TABLE + ' {\n'
            '  chain input {\n    type filter hook input priority -5; policy accept;\n'
            '    iifname "' + bridge + '" ip daddr ' + GATEWAY + ' tcp dport ' + str(port) + ' accept\n'
            '    iifname "' + bridge + '" ct state established,related accept\n'
            '    iifname "' + bridge + '" drop\n  }\n'
            '  chain forward {\n    type filter hook forward priority -5; policy accept;\n'
            '    iifname "' + bridge + '" oifname != "' + bridge + '" drop\n'
            '    oifname "' + bridge + '" iifname != "' + bridge + '" drop\n  }\n}\n')


def network_prepare(matrix: dict) -> dict:
    """Create the bridge and its isolation table; refuse any existing object first."""
    bridge = matrix['bridge']
    if not BRIDGE.fullmatch(bridge) or ipaddress.IPv4Network(matrix['subnet']) != SUBNET:
        raise OnboardingError('qualification_matrix_network_required')
    links = json.loads(_command(['ip', '-j', 'link', 'show']).stdout)
    tables = _command(['nft', 'list', 'tables']).stdout.split()
    if any(row['ifname'] == bridge for row in links) or TABLE in tables:
        raise OnboardingError('qualification_matrix_network_preserved')
    for row in json.loads(_command(['ip', '-j', '-4', 'route', 'show', 'table', 'all']).stdout):
        if row.get('dst') not in (None, 'default') and ipaddress.ip_network(row['dst'], strict=False).overlaps(SUBNET):
            raise OnboardingError('qualification_matrix_network_preserved')
    # The firewall exists before the bridge can carry a single frame.
    _command(['nft', '-f', '-'], text=_ruleset(bridge, matrix['authority_port']))
    _command(['ip', 'link', 'add', bridge, 'type', 'bridge'])
    _command(['ip', 'address', 'add', GATEWAY + '/' + str(SUBNET.prefixlen), 'dev', bridge])
    _command(['ip', 'link', 'set', bridge, 'up'])
    return dict(bridge_created=True, firewall_table=TABLE)


def network_remove(matrix: dict) -> dict:
    bridge = matrix['bridge']
    if not BRIDGE.fullmatch(bridge):
        raise OnboardingError('qualification_matrix_network_required')
    links = {row['ifname'] for row in json.loads(_command(['ip', '-j', 'link', 'show']).stdout)}
    if bridge in links:
        _command(['ip', 'link', 'delete', bridge, 'type', 'bridge'])
    if TABLE in _command(['nft', 'list', 'tables']).stdout.split():
        _command(['nft', 'delete', 'table', 'inet', TABLE])
    links = {row['ifname'] for row in json.loads(_command(['ip', '-j', 'link', 'show']).stdout)}
    return dict(bridge_remaining=bridge in links,
                firewall_table_remaining=TABLE in _command(['nft', 'list', 'tables']).stdout.split())


def attach(host, plan: dict, matrix: dict, address: str) -> bool:
    """Add the run's NIC to this exact marked VM and address it; idempotent."""
    name = host.instance(plan)
    row = json.loads(host._dispatch(plan, ['query', '/1.0/instances/' + name]))
    if row.get('config', {}).get('user.dm.onboarding-disposable') != digest(plan):
        raise OnboardingError('disposable_qualification_marker_required')
    nic = dict(type='nic', nictype='bridged', parent=matrix['bridge'])
    current = row.get('devices', {}).get(DEVICE)
    if current is None:
        host._dispatch(plan, ['config', 'device', 'add', name, DEVICE, 'nic',
                              'nictype=bridged', 'parent=' + matrix['bridge']])
    elif current != nic:
        raise OnboardingError('foreign_receiving_device_preserved')
    mac = None
    for _ in range(30):
        mac = host._dispatch(plan, ['config', 'get', name, 'volatile.' + DEVICE + '.hwaddr']).strip()
        if mac:
            break
        time.sleep(1)
    # A networkd-managed static link: the native unit orders After=network-online,
    # which an unmanaged or DHCP-only link (no server here) would hold for minutes.
    program = '''import json,os,subprocess,sys,time
mac,address=sys.argv[1],sys.argv[2]
path='/etc/systemd/network/05-qualify-e2e.network'
text='[Match]\\nMACAddress='+mac+'\\n\\n[Network]\\nAddress='+address+'\\nDHCP=no\\nLinkLocalAddressing=no\\nIPv6AcceptRA=no\\n'
if not os.path.exists(path) or open(path).read()!=text:
    with open(path,'w') as f:f.write(text)
    os.chmod(path,0o644)
subprocess.run(['networkctl','reload'],check=True,capture_output=True)
for _ in range(30):
    rows=json.loads(subprocess.run(['ip','-j','address','show'],capture_output=True,text=True,check=True).stdout)
    names=[r['ifname'] for r in rows if r.get('address')==mac and any(a.get('local')==address.split('/')[0] for a in r.get('addr_info',[]))]
    if names:break
    time.sleep(1)
else:raise SystemExit('qualification_matrix_guest_nic_unobserved')
print(json.dumps({'interface':names[0]}))
'''
    host._dispatch(plan, ['exec', name, '--', 'python3', '-B', '-I', '-c', program, mac,
                          address + '/' + str(SUBNET.prefixlen)])
    return True


# -- test admission authority ---------------------------------------------------

class Authority:
    """The run's own signed TCP admission authority on the bridge address only."""

    def __init__(self, root: Path, matrix: dict):
        from clusterctl.admission import AdmissionAuthority, AdmissionTCPServer
        registrar = _signer(root, 'registrar')
        self.authority = AdmissionAuthority(_directory(root) / 'authority', signer=_signer(root, 'authority'),
                                            holder_registrars={registrar.key_id: registrar.public_key})
        self.server = AdmissionTCPServer((GATEWAY, matrix['authority_port']), self.authority)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)


# -- founder body and its test tribe -----------------------------------------

DECLARE = '''import json,os,sys,time
from pathlib import Path
from daimon_matrix import native_egress, runtime
from daimon_matrix.canonical import b64url
from daimon_matrix.client import ClientConfig, LocalClient
from daimon_matrix.daemon import acquire_lock
from daimon_matrix.messaging_config import protected_read
from daimon_matrix.operator_capabilities import operator_capability_profile
from daimon_matrix.relationships import DECLARATION_SCHEMA, tribe_ref
root=Path(sys.argv[1]);unlock=Path(sys.argv[2]);policy=sys.argv[3]
lock=acquire_lock(root)
try:
    clock=lambda:time.time_ns()//1_000_000
    bundle=json.loads((root/'runtime.json').read_text())
    hosted=runtime.load_runtime(root,'runtime.json',lambda:bytearray(unlock.read_bytes()),clock=clock,
        relationship_authorities={},egress=native_egress.closed_visibility(clock=clock,catalog_mode='migrate'))
    existing=[e for e in hosted.service.relationships.store.events() if e['kind']=='matrix/tribe-declaration']
    if existing:
        print(json.dumps(dict(tribe_ref=existing[0]['payload']['tribe_ref'],declared=False)));raise SystemExit(0)
    profile=operator_capability_profile('relationships')
    directory=root/profile['client_directory']
    config=ClientConfig.load(directory/profile['client_config_filename'],
        bytearray(protected_read(directory/profile['client_key_filename'])))
    core=dict(created_at_ms=clock(),founder_principal_id=bundle['manifest']['being_ref'],
        nonce=b64url(os.urandom(32)),policy_ref=policy)
    payload=dict(schema=DECLARATION_SCHEMA,tribe_ref=tribe_ref(core),declaration=core)
    client=LocalClient(root/bundle['socket'],config,clock=clock,timeout_seconds=40)
    response=hosted.service.handle(client.prepare('tribe.declare',{'payload':payload}))
    if response.get('ok') is not True:
        raise SystemExit('qualification_test_tribe_refused')
    print(json.dumps(dict(tribe_ref=payload['tribe_ref'],declared=True)))
finally:
    os.close(lock)
'''


def prepare_candidate(identity, plan: dict, candidate: dict) -> bool:
    """Place the qualified owner code and install its pinned SDK in this body, once.

    Deployed bodies already run their qualified SDK successor; a cold disposable
    body gets it through the same owner verbs a maintenance helper uses
    (verified placement, then `sdk-prepare`). Returns whether anything changed.
    """
    selected = (Path(candidate['code']), candidate['digest'])
    deadline = time.monotonic_ns() + 290_000_000_000
    if not identity.runtime_available(plan, selected, prepare=True, deadline_ns=deadline):
        raise OnboardingError('qualified_onboarding_candidate_mount_required')
    # `sdk-observe` reports the shared venv; only `sdk-prepare` also derives the
    # closed qualified import tree. Both steps are idempotent on retry.
    if identity._target_call(plan, 'sdk-prepare', candidate=selected,
                             observation_timeout_seconds=290).get('ready') is not True:
        raise OnboardingError('qualified_onboarding_candidate_mount_required')
    return True


def _skew_ns(host, plan: dict) -> int:
    before = time.time_ns()
    guest = int(host.execute_body(plan, ['/usr/bin/python3', '-B', '-I', '-c', 'import time;print(time.time_ns())'],
                                  uid=0, gid=0, timeout_seconds=30))
    after = time.time_ns()
    return guest - (before + after) // 2


def sync_clock(host, plan: dict) -> int:
    """Step this guest's wall clock onto the host's; return the residual skew in ms.

    The coordinator stamps membership times with the controller's clock and each
    owner's native reducer judges validity on its own clock. A network-isolated
    guest has no time source, and a cold KVM boots seconds behind its host.
    """
    offset = _skew_ns(host, plan)
    host.execute_body(plan, ['/usr/bin/python3', '-B', '-I', '-c',
        'import sys,time;time.clock_settime_ns(time.CLOCK_REALTIME,time.time_ns()-int(sys.argv[1]))', str(offset)],
        uid=0, gid=0, timeout_seconds=30)
    return _skew_ns(host, plan) // 1_000_000


def guest_python(host, plan: dict) -> str:
    """The guest's own installed SDK interpreter (context stage), never a host path."""
    found = host.execute_body(plan, ['/usr/bin/python3', '-B', '-I', '-c',
        'import glob;print("\\n".join(glob.glob("/home/agent/.local/share/daimon-matrix/sdk/*/venv/bin/python")))'],
        timeout_seconds=30).split()
    if len(found) != 1 or not SDK_PYTHON.fullmatch(found[0]):
        raise OnboardingError('qualification_guest_sdk_required')
    return found[0]


def declare_tribe(host, plan: dict) -> str:
    root = RUNTIME_ROOT.format(name=plan['name'])
    unlock = str(Path(root).parents[1] / 'body.unlock')
    value = json.loads(host.execute_body(plan, [guest_python(host, plan), '-B', '-I', '-c', DECLARE,
                                                root, unlock, TRIBE_POLICY], home=True, timeout_seconds=60))
    if not isinstance(value.get('tribe_ref'), str) or not value['tribe_ref'].startswith('dm:tribe:v1:'):
        raise OnboardingError('qualification_test_tribe_refused')
    return value['tribe_ref']


def prepare_founder(root: Path, fixture, matrix: dict) -> dict:
    """Take the founder through environment, context, memory and identity, then declare the tribe."""
    from tools import qualify_onboarding_identity, qualify_onboarding_incus
    plan = founder_plan(root)
    started = time.monotonic()
    host = qualify_onboarding_incus.host_backend(root, fixture.incus, plan)
    identity = qualify_onboarding_identity.backend(root, host)
    store = JobStore(Path(root) / 'jobs')
    store.submit(plan, identity)
    # The founder's paired human and the test custody grant are fixture inputs.
    qualify_onboarding_identity.publish_review(identity, plan)
    if identity._decision(plan) is None:
        qualify_onboarding_identity.human_decision(identity, plan)
    qualify_onboarding_identity.issue_custody(identity, plan)
    stages: dict[str, float] = {}
    seeded = False
    for _ in range(64):
        record = store._load(plan['name'])
        stage = record['stage']
        if stage not in ('environment', 'context', 'memory', 'identity'):
            break
        if stage == 'context' and not seeded:
            qualify_onboarding_incus.seed_prerequisites(host, plan, fixture.incus)
            seeded = True
        tick = time.monotonic()
        result = store.tick(plan['name'], identity)
        stages[stage] = stages.get(stage, 0.0) + time.monotonic() - tick
        if result['state'] == 'attention-required':
            raise OnboardingError('qualification_founder_' + stage + '_failed')
    if store._load(plan['name'])['stage'] in ('environment', 'context', 'memory', 'identity'):
        raise OnboardingError('qualification_founder_incomplete')
    tick = time.monotonic()
    prepare_candidate(identity, plan, matrix['candidate'])
    stages['owner_sdk'] = time.monotonic() - tick
    clock_skew_ms = sync_clock(host, plan)
    attach(host, plan, matrix, FOUNDER_ADDRESS)
    tick = time.monotonic()
    tribe = declare_tribe(host, plan)
    stages['tribe_declaration'] = time.monotonic() - tick
    return dict(name=plan['name'], tribe_ref=tribe, stage_seconds=stages, clock_skew_ms=clock_skew_ms,
                coordinates=qualify_onboarding_identity.coordinates(identity, plan),
                elapsed_seconds=time.monotonic() - started)


def write_group(root: Path, *, entrant: dict, founder: dict, tribe_ref: str, candidate: dict) -> Path:
    """Host-owned group policy: both guest owners, one membership preparation for the entrant."""
    from clusterctl.onboarding_group_coordinator import SCHEMA, configuration
    directory = _directory(root)
    owners = {plan['name']: dict(profile='guest', plan=plan, candidate=dict(candidate),
                                 root=RUNTIME_ROOT.format(name=plan['name']))
              for plan in (entrant, founder)}
    template = dict(state=str(directory / 'collection'), participants=sorted(owners),
                    founder_owner=founder['name'], authoring_seconds=600)
    path = directory / 'group.json'
    being_seed._write(path, dict(schema=SCHEMA, tribe_ref=tribe_ref, journal=str(directory / 'group-journal'),
                                 owners=owners, admissions={},
                                 membership_preparations={digest(entrant): template}),
                      limit=being_seed.MAX_SELECTION)
    configuration(path)
    return path


def backend(root: Path, identity, candidate: dict):
    """The entrant's identity backend with the run's managed admission and group policy.

    The admitted body runs the qualified receiving successor (owner verbs such as
    `admitted-running` live there, not in the frozen context release), exactly as a
    deployed body's runtime selection does.
    """
    from clusterctl.onboarding_host import HostBackend
    directory = Path(root) / 'matrix'
    config = replace(identity.config, admission=directory / 'managed.json',
                     group_admission=directory / 'group.json',
                     runtime_code=Path(candidate['code']), runtime_digest=candidate['digest'])
    return HostBackend(config, run=identity.run, input_cache=identity.input_cache)


def retire_founder(root: Path, fixture) -> dict:
    from tools import qualify_onboarding_incus
    plan = founder_plan(root)
    host = qualify_onboarding_incus.host_backend(root, fixture.incus, plan)
    result = qualify_onboarding_incus.retire(host, plan)
    grant = Path(root) / 'grants' / (plan['name'] + '.json')
    if grant.exists():
        being_seed._write(grant, {**being_seed._read(grant), 'revoked': True})
    return dict(founder_instances_and_volumes_remaining=result['instances_and_volumes_remaining'])


def retire_keys(root: Path) -> dict:
    import shutil
    keys = Path(root) / 'matrix' / 'keys'
    shutil.rmtree(keys, ignore_errors=True)
    return dict(test_authority_keys_remaining=keys.exists())


def report(root: Path, matrix_backend, plan: dict, setup: dict) -> dict:
    """Public receipts of the actual admission and signed membership (no key material)."""
    from clusterctl.onboarding_group_coordinator import GroupCoordinator
    from clusterctl.onboarding_registry import OwnerRegistry
    coordinator = GroupCoordinator(matrix_backend)
    bound = coordinator._binding(plan)
    membership = None
    if bound is not None:
        _journal, row, admission = bound
        membership = dict(operation_id=row['operation_id'], state=row['state'], result=row.get('result'),
                          receivers=sorted(admission['receivers']))
    coordinates = matrix_backend._ceremony(plan).admission_coordinates(plan)
    rows = OwnerRegistry(Path(root) / 'matrix' / 'registry').load()['embodiments']
    registered = rows.get(coordinates['embodiment_id'])
    return dict(founder=dict(stage_seconds=setup['stage_seconds'], elapsed_seconds=setup['elapsed_seconds'],
                             being_ref=setup['coordinates']['being_ref']),
                tribe=dict(declared_by='test-founder-native-runtime', tribe_ref=setup['tribe_ref']),
                membership=membership,
                admission=dict(registered=registered is not None,
                               status=None if registered is None else registered.get('status'),
                               hosting=None if registered is None else registered.get('hosting'),
                               relay='guest-loopback systemd-socket-proxyd to the run bridge authority'),
                entrant=dict(being_ref=coordinates['being_ref'], embodiment_id=coordinates['embodiment_id']))
