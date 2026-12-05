"""Tribe membership v2 message exchange for the disposable e2e run.

With `--test-exchange` (after the actual matrix stage) the run exchanges one tribe
message in each direction between the test founder and the new being through
Matrix membership v2 (`specs/tribe-membership.md` in daimon-matrix): a
`being@host` home mailbox per test being, steward-signed admissions co-signed by
the founder, adoption of records, authorities and bindings from each peer's own
publication, delivery to the being with a signed `entregado` receipt and the
recipient's read (`tomado`). Everything is created per run:

* the exchange release: a qualified receiving successor of the sealed release
  whose SDK is the Matrix membership v2 release, placed in each body and
  prepared through the ordinary owner verbs (placement, `sdk-prepare`), as a
  deployed body moves to a new Matrix release;
* a test steward key in the run's private state (never in body custody). The
  test tribe's admission policy names the test founder as co-signer, so every
  admission is signed by the founder pair: the steward on the host and the
  founder's active body through its own custody inside its guest;
* one mailbox host per body: the runtime's own authority and custody signer,
  composed by Matrix's `compose_mailbox` with the v4 application's `mailbox` and
  `membership` blocks, serving intake and its publication on the run bridge;
* a disposable stand-in for the mandatory echo: a test sink speaking the
  paired human's general-conversation journal protocol (commit, then confirm)
  on an owner-only socket; its journal is copied into the run's state. No real
  human, Gateway, Telegram or conversation is involved.

The founder host carries both admissions; the new being's host starts with
the pinned policy only and adopts the rest from the founder's publication, and
the founder adopts the new being's authority and binding from its own. Nothing
reads or writes a real roster, the real `tribe` channel, real custody or a real
body. Retirement stops both units, removes their state and reads back absence.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

from clusterctl import being_seed
from clusterctl.onboarding import OnboardingError, private_directory

PORT = 47240
UNIT = 'qualify-mailbox'
SINK_UNIT = 'qualify-echo-sink'
STATE = '/home/agent/.local/state/qualify-mailbox'
CONTROL = STATE + '/control.sock'
SINK = STATE + '/echo.sock'
SINK_JOURNAL = STATE + '/echo-journal.jsonl'
SDK_ROOT = '/home/agent/.local/share/daimon-matrix/sdk/'
NATIVE_UNIT = 'daimon-onboarding-matrix.service'
SURFACE = 'qualify:paired-human:general-conversation'
POLICY_SCHEMA = 'dm.tribe.admission-policy/v1'
ADMISSION_SCHEMA = 'dm.tribe.admission/v1'
# What the exchange still does not establish (reported in `not_established`).
NOT_ESTABLISHED = (
    # Matrix `prepare` provisions no v4 tribe application for a new being, so
    # the admitted native daemon does not serve the mailbox; a separate unit
    # composes the same mailbox while holding the runtime writer.
    'native-daemon-v4-tribe-application',
    # The echo reaches a disposable sink, not a Gateway general conversation.
    'gateway-general-conversation-echo',
)
TEXTS = {'founder': 'Bienvenida a la tribu de prueba (fundador a nuevo ser).',
         'entrant': 'Gracias, recibido (nuevo ser al fundador).'}

# The runtime, its custody and lane, loaded as the matrix stage left them.
COMMON = '''import json,os,sys,time
from pathlib import Path
from daimon_matrix import native_egress,runtime
from daimon_matrix.daemon import acquire_lock
from daimon_matrix.messaging_config import _RuntimeAuthorityLane
from daimon_core.canonical import b64url,unb64url
clock=lambda:time.time_ns()//1_000_000
def load(root,unlock,trusted=()):
    # trusted: public authorities the host supplies through Matrix's explicit
    # trusted-host seam, each verified with the canonical history validator.
    from daimon_matrix.operator_messaging import public_authority_history
    authorities={}
    for publication in trusted:
        verified=public_authority_history(publication['document'],publication['history'])
        authorities[verified.active.manifest.being_ref]=verified
    root=Path(root)
    lock=acquire_lock(root)
    hosted=runtime.load_runtime(root,'runtime.json',lambda:bytearray(Path(unlock).read_bytes()),clock=clock,
        relationship_authorities=authorities,egress=native_egress.closed_visibility(clock=clock,catalog_mode='migrate'))
    if hosted.peer_context is None:
        raise SystemExit('qualification_exchange_custody_unavailable')
    rel=hosted.service.relationships
    lane=_RuntimeAuthorityLane(hosted,rel.store.authority_resolver or rel.authority_resolver)
    credential=lane.authority.credentials[lane.local_credential_id]
    key_id=credential['body']['signing_key']['key_id']
    sign=lambda preimage:hosted.peer_context.custody.sign(key_id,preimage)
    return lock,hosted,lane,credential,sign
def own_keys(lane):
    rows=[r for r in lane.authority.manifest.value['embodiments'] if r['status']=='active']
    return {r['embodiment_id']:unb64url(lane.authority.credentials[r['embodiment_credential_id']]['body']['signing_key']['public'],length=32) for r in rows}
'''

IDENTIFY = COMMON + '''from daimon_matrix.mailbox import published_authority
root,unlock=sys.argv[1:3]
lock,hosted,lane,credential,sign=load(root,unlock)
print(json.dumps(dict(being_ref=lane.authority.manifest.being_ref,embodiment_id=lane.local_embodiment_id,
    manifest_hash=lane.authority.manifest.digest,mailbox_key=credential['body']['signing_key']['public'],
    publication=published_authority(Path(root),lane.authority))))
'''

# The founder's active body co-signs exactly the bodies the steward signed.
COSIGN = COMMON + '''from daimon_matrix.tribe_membership import MembershipRegistry,sign_admission,sign_policy
root,unlock=sys.argv[1:3]
request=json.load(sys.stdin)
lock,hosted,lane,credential,sign=load(root,unlock)
public=unb64url(request['steward_public'],length=32)
co=(lane.local_embodiment_id,sign)
def steward(entry):
    return lambda preimage:unb64url(entry['steward_signature'],length=64)
body=request['policy']['body']
policy=sign_policy(tribe_ref=body['tribe_ref'],steward=steward(request['policy']),steward_public=public,
    co_signer_being_ref=body['co_signer_being_ref'],co_signer=co,issued_at_ms=body['issued_at_ms'])
admissions=[]
for entry in request['admissions']:
    body=entry['body']
    admissions.append(sign_admission(tribe_ref=body['tribe_ref'],being_ref=body['being_ref'],
        authority_manifest_hash=body['authority_manifest_hash'],home=body['home'],endpoint=body['endpoint'],
        steward=steward(entry),steward_public=public,co_signer=co,issued_at_ms=body['issued_at_ms'],
        admission_id=body['admission_id']))
if policy['record']!=request['policy']['body'] or [a['record'] for a in admissions]!=[e['body'] for e in request['admissions']]:
    raise SystemExit('qualification_exchange_record_changed')
keys=own_keys(lane)
check=MembershipRegistry(None,steward=public,author_keys=lambda being:keys if being==lane.authority.manifest.being_ref else {})
check.pin([policy])
for record in admissions:
    check.adopt(record)
print(json.dumps(dict(policy=policy,admissions=admissions)))
'''

# One mailbox host: intake and publication on the bridge, outbox retries and
# a local owner-only control socket for the qualification's send and read.
SERVE = COMMON + '''import socket,threading,uuid
from daimon_matrix.mailbox import compose_mailbox,verify_receipt
root,unlock,state=sys.argv[1:4]
config=json.loads((Path(state)/'config.json').read_text())
lock,hosted,lane,credential,sign=load(root,unlock,config.get('trusted',()))
host,channel=compose_mailbox(config['mailbox'],root=Path(state),lane=lane,tribe_ref=config['tribe_ref'],
    sign=lambda key_id,preimage:hosted.peer_context.custody.sign(key_id,preimage),clock=clock,
    state_root=Path(root),membership=config['membership'])
stopping=threading.Event()
server,threads=host.start(stopping)
directory,registry,mailbox,outbox=host.directory,host.directory.membership,host.mailbox,host.outbox
tribe=config['tribe_ref']
def status():
    return dict(address=mailbox.address,members=registry.homes(tribe),
        bindings=sorted(directory._bindings),endpoints=registry.endpoints(),
        membership_adoptions=[r['receipt'] for r in registry.receipts()],
        authority_adoptions=[r['receipt'] for r in directory.adoptions()])
def send(request):
    send_id=str(uuid.uuid4())
    report=channel.send(client_id='qualification',send_id=send_id,thread_id=str(uuid.uuid4()),text=request['text'])
    deadline=time.monotonic()+float(request.get('wait',30))
    while time.monotonic()<deadline and (report['state']!='entregado' or (report['echo'] or {}).get('state')=='pending'):
        time.sleep(0.2)
        outbox._due.clear()
        outbox.deliver_due()
        report=channel.inspect(client_id='qualification',send_id=send_id)
    legs=[]
    for leg in report['recipients']:
        found=outbox.status(str(uuid.uuid5(uuid.UUID(send_id),leg['recipient'])))
        receipt=found and found['receipt']
        wire=None
        if receipt:
            raw=outbox._store.read('SELECT envelope FROM outbox WHERE message_id=?',(found['message_id'],))[0][0]
            wire=json.loads(raw)
        legs.append(dict(leg,message_id=found and found['message_id'],receipt=receipt,
            receipt_verified=bool(receipt and verify_receipt(receipt,mailbox_key=directory.mailbox_key(leg['recipient']),wire=wire))))
    return dict(report,recipients=legs)
def read(request):
    rows=channel.page(after=0,limit=64)
    taken={m:t for m,t in mailbox._store.read('SELECT message_id,taken_ms FROM mail')}
    return [dict(message_id=r['message']['event_id'],author=r['message']['being_ref'],
        embodiment_id=r['message']['origin']['embodiment_id'],sender=r['message']['from'],
        scope=r['message']['scope'],text=r['message']['payload']['body']['text'],
        tomado=taken.get(r['message']['event_id']) is not None) for r in rows]
def handle(request):
    op=request['op']
    if op=='status':return status()
    if op=='refresh':
        host.refresh()
        return status()
    if op=='send':return send(request)
    if op=='read':return read(request)
    raise ValueError('unknown_operation')
control=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
path=Path(state)/'control.sock'
if path.exists():path.unlink()
old=os.umask(0o177);control.bind(str(path));os.umask(old);control.listen(4)
print(json.dumps(dict(serving=list(host.listen))),flush=True)
while True:
    connection,_=control.accept()
    with connection:
        raw=b''
        while not raw.endswith(b'\\n'):
            chunk=connection.recv(65536)
            if not chunk:break
            raw+=chunk
        try:
            value=dict(ok=True,result=handle(json.loads(raw)))
        except Exception as error:
            value=dict(ok=False,error=getattr(error,'code',None) or type(error).__name__)
        connection.sendall(json.dumps(value,sort_keys=True).encode()+b'\\n')
'''

# The paired human's general conversation, disposable: journal commit/confirm.
SINK_PROGRAM = '''import hashlib,json,os,socket,sys
path,journal=sys.argv[1:3]
if os.path.exists(path):os.unlink(path)
server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
old=os.umask(0o177);server.bind(path);os.umask(old);server.listen(8)
committed={}
def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)
while True:
    connection,_=server.accept()
    with connection:
        raw=b''
        while not raw.endswith(b'\\n'):
            chunk=connection.recv(65536)
            if not chunk:break
            raw+=chunk
        command=json.loads(raw)['command']
        result=None
        if command.startswith('matrix publication commit '):
            request=json.loads(command[len('matrix publication commit '):])
            digest=hashlib.sha256(canonical(request).encode()).hexdigest()
            committed[request['publication_id']]=digest
            entry=dict(kind='commit',request=request,request_sha256=digest)
            result=dict(publication_id=request['publication_id'],committed=True)
        elif command.startswith('matrix publication confirm '):
            identifier,digest=command.split(' ')[3:5]
            matched=committed.get(identifier)==digest
            entry=dict(kind='confirm',publication_id=identifier,request_sha256=digest,matched=matched)
            result=dict(publication_id=identifier,publication_acknowledged=True) if matched else None
        else:
            entry=dict(kind='refused')
        with open(journal,'a') as stream:
            stream.write(json.dumps(entry,sort_keys=True)+'\\n');stream.flush();os.fsync(stream.fileno())
        connection.sendall(json.dumps(dict(ok=result is not None,result=result)).encode()+b'\\n')
'''

CLIENT = '''import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(float(sys.argv[2]));s.connect(sys.argv[1])
s.sendall(sys.stdin.buffer.read().strip()+b'\\n');raw=b''
while not raw.endswith(b'\\n'):
    chunk=s.recv(65536)
    if not chunk:break
    raw+=chunk
sys.stdout.write(raw.decode())
'''


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def _steward(root: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = private_directory(Path(root) / 'matrix' / 'keys', create=True) / 'steward.pem'
    if not path.exists():
        raw = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, public


def _steward_sign(key, schema: str, body: dict) -> str:
    """The steward signs the exact domain-separated body on the host."""
    from daimon_matrix.canonical import domain_bytes
    return _b64(key.sign(domain_bytes(schema, body)))


def selection(code: Path, digest: str) -> dict:
    return dict(code=str(code), digest=digest)


def matrix_commit(code: Path) -> str:
    """The Matrix release the exchange successor's sealed SDK pins."""
    value = json.loads((Path(code) / 'sdk' / 'sdk.json').read_text())
    return str(value['matrix_commit'])


FIND_SDK = '''import glob,json,os,sys
found=[os.path.dirname(p)+'/venv/bin/python' for p in sorted(glob.glob(sys.argv[1]+'*/installation.json'))
       if json.load(open(p)).get('matrix_commit')==sys.argv[2]]
print(json.dumps(found))
'''


class Body:
    """One test body's exchange role: its plan, backends and guest coordinates."""

    def __init__(self, root: Path, fixture, role: str, plan: dict, address: str):
        from tools import qualify_onboarding_identity, qualify_onboarding_incus, qualify_onboarding_matrix
        self.role, self.plan, self.bridge = role, plan, address
        self.host = qualify_onboarding_incus.host_backend(root, fixture.incus, plan)
        self.identity = qualify_onboarding_identity.backend(root, self.host)
        self.runtime = qualify_onboarding_matrix.RUNTIME_ROOT.format(name=plan['name'])
        self.unlock = str(Path(self.runtime).parents[1] / 'body.unlock')
        self.address = plan['name'] + '@' + self.host.instance(plan)
        self.endpoint = 'http://' + address + ':' + str(PORT) + '/dm-mailbox/v1/intake'
        self.commit = fixture.matrix['exchange']['matrix_commit']
        self._python: str | None = None

    @property
    def python(self) -> str:
        """The body's own installed interpreter for the exchange release (after sdk-prepare)."""
        if self._python is None:
            found = json.loads(self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', FIND_SDK,
                                                                  SDK_ROOT, self.commit], timeout_seconds=30))
            if len(found) != 1:
                raise OnboardingError('qualification_exchange_sdk_required')
            self._python = found[0]
        return self._python

    def run(self, program: str, *args: str, input_data: str | None = None, timeout: float = 90) -> dict:
        output = self.host.execute_body(self.plan, [self.python, '-B', '-I', '-c', program, *args],
                                        home=True, input_data=input_data, timeout_seconds=timeout)
        return json.loads(output.strip().splitlines()[-1])

    def root(self, *argv: str, input_data: str | None = None, timeout: float = 60) -> str:
        return self.host.execute_body(self.plan, list(argv), uid=0, gid=0, input_data=input_data,
                                      timeout_seconds=timeout)

    def control(self, request: dict, timeout: float = 60) -> dict:
        raw = self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', CLIENT, CONTROL,
                                                 str(timeout)], input_data=json.dumps(request),
                                     timeout_seconds=timeout + 10)
        value = json.loads(raw)
        if value.get('ok') is not True:
            raise OnboardingError('qualification_exchange_' + str(value.get('error')))
        return value['result']

    def start(self, config: dict) -> None:
        """Write the mailbox configuration, start the echo sink, then the mailbox host."""
        program = ('import json,os,sys; d=sys.argv[1]; os.makedirs(d,0o700,exist_ok=True); '
                   'p=os.path.join(d,"config.json"); f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600); '
                   'os.write(f,sys.stdin.buffer.read()); os.close(f)')
        self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', program, STATE],
                               input_data=json.dumps(config), timeout_seconds=30)
        # --collect: a failed transient unit never blocks the same name later.
        common = ['systemd-run', '--collect', '--uid=1000', '--gid=1000', '--setenv=HOME=/home/agent',
                  '--property=NoNewPrivileges=yes']
        self.root(*common, '--unit=' + SINK_UNIT, '--', '/usr/bin/python3', '-B', '-I', '-c', SINK_PROGRAM,
                  SINK, SINK_JOURNAL)
        self.root(*common, '--unit=' + UNIT, '--', self.python, '-B', '-I', '-c', SERVE,
                  self.runtime, self.unlock, STATE)
        for _ in range(150):
            try:
                self.control({'op': 'status'}, timeout=5)
                return
            except (OnboardingError, ValueError, RuntimeError, OSError):
                time.sleep(0.2)
        raise OnboardingError('qualification_exchange_mailbox_unavailable')

    def pause_native(self) -> bool:
        """Hold the runtime writer for the exchange: stop the admitted native unit if it runs."""
        program = ('import subprocess,sys; u=sys.argv[1]; '
                   'a=subprocess.run(["systemctl","is-active",u],capture_output=True,text=True).stdout.strip()=="active"; '
                   'a and subprocess.run(["systemctl","stop",u],check=True,capture_output=True); print(int(a))')
        self.paused = self.root('python3', '-B', '-I', '-c', program, NATIVE_UNIT).strip() == '1'
        return self.paused

    def stop(self) -> None:
        """Stop the mailbox host and the sink, then give the writer back to the native unit."""
        program = ('import subprocess,sys; [subprocess.run(["systemctl","stop",u],capture_output=True) '
                   'for u in sys.argv[2:]]; sys.argv[1]=="1" and subprocess.run(["systemctl","start",'
                   '"' + NATIVE_UNIT + '"],check=True,capture_output=True)')
        self.root('python3', '-B', '-I', '-c', program, '1' if getattr(self, 'paused', False) else '0',
                  UNIT, SINK_UNIT)
        self.paused = False

    def echo_journal(self) -> list[dict]:
        program = ('import os,sys; p=sys.argv[1]; '
                   'sys.stdout.write(open(p).read() if os.path.exists(p) else "")')
        raw = self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', program, SINK_JOURNAL],
                                     timeout_seconds=30)
        return [json.loads(line) for line in raw.splitlines() if line.strip()]

    def retire(self) -> dict:
        program = ('import json,os,shutil,subprocess,sys; state=sys.argv[1]; units=sys.argv[2:]; '
                   '[subprocess.run(["systemctl",c,u],capture_output=True) for u in units for c in ("stop","reset-failed")]; '
                   'shutil.rmtree(state,ignore_errors=True); '
                   'active=[u for u in units if subprocess.run(["systemctl","is-active",u],'
                   'capture_output=True,text=True).stdout.strip()=="active"]; '
                   'print(json.dumps(dict(active=active,state=os.path.exists(state))))')
        value = json.loads(self.root('python3', '-B', '-I', '-c', program, STATE, UNIT, SINK_UNIT))
        return dict(units_active=value['active'], state_remaining=value['state'])


def _bodies(root: Path, fixture) -> list[Body]:
    from tools import qualify_onboarding_matrix
    return [Body(root, fixture, 'founder', qualify_onboarding_matrix.founder_plan(root),
                 qualify_onboarding_matrix.FOUNDER_ADDRESS),
            Body(root, fixture, 'entrant', fixture.plan, qualify_onboarding_matrix.ENTRANT_ADDRESS)]


def _wait(predicate, seconds: float = 60.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def run(root: Path, fixture, tribe_ref: str) -> dict:
    """Exchange one message each way; return the public receipt (no key material)."""
    from tools import qualify_onboarding_matrix
    started = time.monotonic()
    timings: dict[str, float] = {}

    def timed(name: str, function):
        tick = time.monotonic()
        try:
            return function()
        finally:
            timings[name] = timings.get(name, 0.0) + time.monotonic() - tick

    founder, entrant = bodies = _bodies(root, fixture)
    candidate = fixture.matrix['exchange']
    for body in bodies:
        timed('exchange_release_' + body.role,
              lambda body=body: qualify_onboarding_matrix.prepare_candidate(body.identity, body.plan, candidate))
    # The mailbox host holds the runtime writer; an admitted native unit
    # (receive-only presence) gives it up for the exchange and gets it back.
    paused = {body.role: body.pause_native() for body in bodies}
    try:
        return _exchange(root, fixture, tribe_ref, bodies, timed, timings, started, paused)
    finally:
        for body in bodies:
            body.stop()


def _exchange(root: Path, fixture, tribe_ref: str, bodies: list, timed, timings: dict, started: float,
              paused: dict) -> dict:
    founder, entrant = bodies
    who = {body.role: timed('identify', lambda body=body: body.run(IDENTIFY, body.runtime, body.unlock))
           for body in bodies}
    # Founder pair: the steward signs here; the founder's body co-signs in its guest.
    key, public = _steward(root)
    now = int(time.time() * 1000)
    policy = dict(schema=POLICY_SCHEMA, tribe_ref=tribe_ref,
                  steward_kid='steward:' + hashlib.sha256(public).hexdigest()[:32],
                  co_signer_being_ref=who['founder']['being_ref'], issued_at_ms=now)
    admissions = [dict(schema=ADMISSION_SCHEMA, tribe_ref=tribe_ref, admission_id=str(uuid.uuid4()),
                       being_ref=who[body.role]['being_ref'],
                       authority_manifest_hash=who[body.role]['manifest_hash'], home=body.address,
                       endpoint=body.endpoint, issued_at_ms=now) for body in bodies]
    request = dict(steward_public=_b64(public),
                   policy=dict(body=policy, steward_signature=_steward_sign(key, POLICY_SCHEMA, policy)),
                   admissions=[dict(body=body, steward_signature=_steward_sign(key, ADMISSION_SCHEMA, body))
                               for body in admissions])
    records = timed('founder_pair_signing', lambda: founder.run(COSIGN, founder.runtime, founder.unlock,
                                                                input_data=json.dumps(request)))
    being_seed._write(private_directory(Path(root) / 'exchange', create=True) / 'records.json', records)

    def config(body: Body, *, seeded: list, routes: list, trusted: list) -> dict:
        mailbox = dict(address=body.address, listen=dict(host=body.bridge, port=PORT),
                       store='mailbox.sqlite', outbox_store='outbox.sqlite', bindings='bindings.json',
                       echo=dict(socket=SINK, surface_ref=SURFACE + ':' + body.plan['name'],
                                 audience=dict(kind='paired-human', owner=body.plan['owner'])))
        if routes:
            mailbox['routes'] = routes
        return dict(tribe_ref=tribe_ref, mailbox=mailbox, trusted=trusted,
                    membership=dict(steward=_b64(public), policies=[records['policy']],
                                    store='membership.sqlite', records=seeded))

    # The founder host holds both admissions; the new being knows only the
    # pinned policy and where the founder's publication is.
    # A new being must already trust its tribe's co-signer to pin the policy:
    # the run supplies the founder's public authority (as published by the
    # founder body) through Matrix's trusted-host seam, as Cluster does for
    # group owners. The founder learns the new being from its admission.
    if who['founder']['publication'] is None:
        raise OnboardingError('qualification_exchange_authority_unpublished')
    timed('mailbox_start', lambda: founder.start(config(founder, seeded=records['admissions'], routes=[],
                                                        trusted=[])))
    timed('mailbox_start', lambda: entrant.start(config(entrant, seeded=[], routes=[
        dict(address=founder.address, endpoint=founder.endpoint)], trusted=[who['founder']['publication']])))
    before = {body.role: body.control({'op': 'status'}) for body in bodies}

    def adopted() -> bool:
        views = [body.control({'op': 'refresh'}) for body in (entrant, founder)]
        return all(set(view['members']) == {who['founder']['being_ref'], who['entrant']['being_ref']}
                   and {founder.address, entrant.address} <= set(view['bindings']) for view in views)
    if not timed('adoption', lambda: _wait(adopted, 90)):
        raise OnboardingError('qualification_exchange_adoption_incomplete')
    after = {body.role: body.control({'op': 'status'}) for body in bodies}
    legs = []
    for sender, recipient in ((founder, entrant), (entrant, founder)):
        tick = time.monotonic()
        sent = sender.control({'op': 'send', 'text': TEXTS[sender.role], 'wait': 30}, timeout=45)
        delivered = time.monotonic() - tick
        [leg] = sent['recipients']
        tick = time.monotonic()
        read = recipient.control({'op': 'read'})
        mine = [row for row in read if row['message_id'] == leg['message_id']]
        legs.append(dict(
            sender=sender.role, recipient=recipient.role, scope='tribe', state=sent['state'],
            recipient_address=leg['recipient'], receipt_state=(leg['receipt'] or {}).get('receipt', {}).get('state'),
            receipt_verified=leg['receipt_verified'], mailbox_seq=(leg['receipt'] or {}).get('receipt', {}).get('mailbox_seq'),
            echo=sent['echo'], delivery_seconds=delivered, read_seconds=time.monotonic() - tick,
            read_by_recipient=len(mine) == 1 and mine[0]['text'] == TEXTS[sender.role]
                and mine[0]['author'] == who[sender.role]['being_ref'] and mine[0]['tomado'] is True))
    echoes = {}
    for body in bodies:
        journal = body.echo_journal()
        being_seed._write(Path(root) / 'exchange' / ('echo-' + body.role + '.json'), dict(journal=journal))
        echoes[body.role] = dict(
            surface_ref=SURFACE + ':' + body.plan['name'],
            committed=sum(row['kind'] == 'commit' for row in journal),
            confirmed=sum(row['kind'] == 'confirm' and row['matched'] for row in journal),
            texts=[row['request']['text'] for row in journal if row['kind'] == 'commit'])
    complete = (all(leg['state'] == 'entregado' and leg['receipt_verified'] and leg['read_by_recipient']
                    and (leg['echo'] or {}).get('state') == 'published' for leg in legs)
                and all(row['committed'] >= 1 and row['confirmed'] == row['committed'] for row in echoes.values()))
    return dict(
        state='complete' if complete else 'incomplete', tribe_ref=tribe_ref,
        matrix_release=fixture.matrix['exchange']['matrix_commit'],
        homes={body.role: body.address for body in bodies},
        # Receive keys: each mailbox key is its body's signing key (public fingerprint).
        mailbox_keys={body.role: hashlib.sha256(base64.urlsafe_b64decode(who[body.role]['mailbox_key'] + '='))
                      .hexdigest()[:16] for body in bodies},
        founder_pair=dict(policy_co_signer=who['founder']['being_ref'],
                          admissions=[dict(being_ref=r['record']['being_ref'], home=r['record']['home'],
                                           signatures=sorted(r['signatures'])) for r in records['admissions']]),
        adoption={body.role: dict(
            members_before=sorted(before[body.role]['members'].values()),
            members_after=sorted(after[body.role]['members'].values()),
            membership_adoptions=[dict(record=r['record_schema'], being_ref=r['being_ref'],
                                       source='peer-publication' if r['source'].startswith('http') else r['source'])
                                  for r in after[body.role]['membership_adoptions']],
            authority_adoptions=[dict(being_ref=r['being_ref'], anchor=r.get('anchor'))
                                 for r in after[body.role]['authority_adoptions']],
            bindings=after[body.role]['bindings']) for body in bodies},
        native_unit_paused=paused, messages=legs, echo=echoes, timings=timings,
        elapsed_seconds=time.monotonic() - started)


def retire(root: Path, fixture) -> dict:
    """Stop the mailbox hosts and echo sinks, remove their state, read back absence."""
    result = {}
    for body in _bodies(root, fixture):
        try:
            result[body.role] = body.retire()
        except (OnboardingError, ValueError, RuntimeError):
            # The VM itself retires next; an absent body has nothing left.
            result[body.role] = dict(units_active=[], state_remaining=False, body_unavailable=True)
    return result
