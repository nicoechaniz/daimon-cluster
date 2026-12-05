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
  prepared through the ordinary owner verbs (placement, `sdk-prepare`), then
  selected as the admitted native unit's runtime with the ordinary unit
  selector (`onboarding_service.select_entrypoint`), as a deployed body moves
  to a new Matrix release;
* a test steward key in the run's private state (never in body custody). The
  test tribe's admission policy names the test founder as co-signer, so every
  admission is signed by the founder pair: the steward on the host and the
  founder's active body through its own custody inside its guest;
* one v4 tribe application per body, provisioned directly by Matrix's ordinary
  `operator_messaging.prepare` (mailbox and membership blocks, no v3
  predecessor) and selected with Cluster's `select_new_tribe_application`.
  The new being's application carries the founder's published authority in
  `membership.co_signers`: its prior trust in the co-signer, anchored by the
  steward-signed policy (`anchor: policy`), with no host-supplied authority;
* the admitted native daemon (`daimon-onboarding-matrix.service`) serves the
  mailbox: intake and publication on the run bridge, outbox retries, and the
  application's local messaging client for the send and the read;
* a disposable stand-in for the mandatory echo: a test sink speaking the
  paired human's general-conversation journal protocol (commit, then confirm)
  on an owner-only socket; its journal is copied into the run's state. No real
  human, Gateway, Telegram or conversation is involved.

The founder's application carries both admissions; the new being's starts with
the pinned policy only and adopts the rest from the founder's publication, and
the founder adopts the new being's authority and binding from its own. Nothing
reads or writes a real roster, the real `tribe` channel, real custody or a real
body. Retirement stops the sink, removes its state and reads back absence; the
tribe application lives in the body's own state and retires with the VM.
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
SINK_UNIT = 'qualify-echo-sink'
STATE = '/home/agent/.local/state/qualify-echo'
SINK = STATE + '/echo.sock'
SINK_JOURNAL = STATE + '/echo-journal.jsonl'
SDK_ROOT = '/home/agent/.local/share/daimon-matrix/sdk/'
RUNTIME_CODE_ROOT = '/opt/daimon-onboarding-runtime/'
NATIVE_UNIT = 'daimon-onboarding-matrix.service'
UNIT_PATH = '/etc/systemd/system/' + NATIVE_UNIT
# The test founder stands in for an established tribe host and has no admitted
# unit of its own: Matrix's native `operator_messaging run` serves its v4
# application (closed native visibility) under this transient unit.
FOUNDER_UNIT = 'qualify-founder-tribe'
SURFACE = 'qualify:paired-human:general-conversation'
POLICY_SCHEMA = 'dm.tribe.admission-policy/v1'
ADMISSION_SCHEMA = 'dm.tribe.admission/v1'
# What the exchange still does not establish (reported in `not_established`).
NOT_ESTABLISHED = (
    # The echo reaches a disposable sink, not a Gateway general conversation.
    'gateway-general-conversation-echo',
)
TEXTS = {'founder': 'Bienvenida a la tribu de prueba (fundador a nuevo ser).',
         'entrant': 'Gracias, recibido (nuevo ser al fundador).'}

# The runtime and its custody, loaded as the matrix stage left them (unit stopped).
COMMON = '''import json,os,sys,time
from pathlib import Path
from daimon_matrix import native_egress,runtime
from daimon_matrix.daemon import acquire_lock
from daimon_matrix.messaging_config import _RuntimeAuthorityLane
from daimon_core.canonical import b64url,unb64url
clock=lambda:time.time_ns()//1_000_000
def load(root,unlock):
    # No host-supplied authority: what the runtime itself trusts.
    root=Path(root)
    lock=acquire_lock(root)
    hosted=runtime.load_runtime(root,'runtime.json',lambda:bytearray(Path(unlock).read_bytes()),clock=clock,
        egress=native_egress.closed_visibility(clock=clock,catalog_mode='migrate'))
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
print(json.dumps(dict(being_ref=lane.authority.manifest.being_ref,embodiment_id=lane.local_embodiment_id,socket=str(hosted.socket_path),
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


# A new being's v4 tribe application through Matrix's ordinary `prepare`, then
# the Cluster selector, so the admitted native daemon serves it at its next start.
PREPARE = COMMON + '''from daimon_matrix.messaging_config import APPLICATION_SCHEMA_V4,config_digest,read_publication
from daimon_matrix.operator_messaging import prepare
root,unlock,code,group=sys.argv[1:5]
sys.path.insert(0,code)
from clusterctl.onboarding_peer import select_new_tribe_application
request=json.load(sys.stdin)
lock,hosted,lane,credential,sign=load(root,unlock)
rel=hosted.service.relationships
spec=dict(schema=APPLICATION_SCHEMA_V4,relationship_mode=dict(mode='shared',runtime_id=hosted.service.runtime_id,
    state_root=str(hosted.state_root),store_filename=rel.store.path.name),
    tribe=dict(channel_id='tribe',tribe_ref=request['tribe_ref']),membership=request['membership'],mailbox=request['mailbox'])
group=Path(group)
group.mkdir(mode=0o700,exist_ok=True)
application=group/'application'
started=time.monotonic()
if application.exists():
    existing,_=read_publication(hosted,application)
    if {k:v for k,v in existing.items() if k!='client'}!=spec:
        raise SystemExit('qualification_exchange_application_conflict')
    prepared=dict(status='configured',application_sha256=config_digest(existing),schema=existing['schema'],resumed=True)
else:
    prepared=prepare(hosted,application,spec,secret_sources={})
prepare_seconds=time.monotonic()-started
selected=select_new_tribe_application(hosted,group,operation_id=request['operation_id'])
print(json.dumps(dict(prepared={k:prepared[k] for k in ('status','application_sha256','schema')},
    selected=selected,prepare_seconds=prepare_seconds)))
'''

# The ordinary unit selector moves the admitted native unit to the exchange
# release: only its runtime code and digest pins change.
SELECT_RUNTIME = '''import hashlib,json,sys
from pathlib import Path
code,unit,runtime_code,runtime_digest=sys.argv[1:5]
sys.path.insert(0,code)
from clusterctl.onboarding_service import select_entrypoint
raw=Path(unit).read_bytes()
lines=[l.strip() for l in raw.split(b'\\n') if l.strip().startswith(b'ExecStart=') and l.strip()!=b'ExecStart=']
if len(lines)!=1:
    raise SystemExit('qualification_exchange_unit_unrecognized')
text=lines[0][len(b'ExecStart='):].decode()
decoder=json.JSONDecoder()
argv=[]
index=0
while index<len(text):
    if text[index]==' ':
        index+=1
        continue
    value,index=decoder.raw_decode(text,index)
    argv.append(value.replace('%%','%').replace('$$','$'))
if argv.count('--runtime-code')!=1 or argv.count('--runtime-digest')!=1:
    raise SystemExit('qualification_exchange_unit_unrecognized')
previous=argv[argv.index('--runtime-code')+1]
candidate=[runtime_code if value==previous else value for value in argv]
candidate[candidate.index('--runtime-digest')+1]=runtime_digest
result=select_entrypoint(Path(unit),candidate,previous_sha256=hashlib.sha256(raw).hexdigest())
print(json.dumps(dict(result,previous_runtime=previous,selected_runtime=runtime_code)))
'''

# Read-only observation of the served application: adopted membership records
# and receipts, authority adoptions and the host's own publication.
STATUS = '''import json,sqlite3,sys,urllib.request
from pathlib import Path
app,tribe,endpoint=Path(sys.argv[1]),sys.argv[2],sys.argv[3]
def rows(name,sql):
    db=sqlite3.connect('file:'+str(app/name)+'?mode=ro',uri=True)
    try:
        return [json.loads(raw) for (raw,) in db.execute(sql)]
    finally:
        db.close()
records=rows('membership.sqlite','SELECT raw FROM membership_record ORDER BY seq')
removed={r['record']['admission_id'] for r in records if r['record']['schema']=='dm.tribe.removal/v1'}
members={r['record']['being_ref']:r['record']['home'] for r in records
    if r['record']['schema']=='dm.tribe.admission/v1' and r['record']['tribe_ref']==tribe
    and r['record']['admission_id'] not in removed}
with urllib.request.urlopen(endpoint,timeout=10) as response:
    published=json.loads(response.read(1024*1024))
print(json.dumps(dict(members=members,
    membership_adoptions=[r['receipt'] for r in rows('membership.sqlite','SELECT receipt FROM membership_adoption ORDER BY seq')],
    authority_adoptions=[r['receipt'] for r in rows('mailbox.sqlite','SELECT receipt FROM authority_adoption ORDER BY seq')],
    published_bindings=sorted(b['binding']['address'] for b in published.get('bindings',[])),
    published_records=len(published.get('membership',[])))))
'''

# One tribe send through the native daemon's application client; the sender
# verifies each signed receipt against the recipient's bound mailbox key.
SEND = '''import json,sqlite3,sys,time,uuid
from pathlib import Path
from daimon_core.canonical import unb64url
from daimon_matrix.client import ClientConfig,LocalClient
from daimon_matrix.mailbox import verify_receipt
sock,app=Path(sys.argv[1]),Path(sys.argv[2])
request=json.load(sys.stdin)
config=ClientConfig.load(app/'client.json',bytearray((app/'client.key').read_bytes()))
client=LocalClient(sock,config,timeout_seconds=30)
def call(method,params):
    _,response=client.invoke(method,params)
    if response.get('ok') is not True:
        raise SystemExit('qualification_exchange_'+method.replace('.','_')+'_refused')
    return response['result']
send_id=str(uuid.uuid4())
started=time.monotonic()
report=call('messaging.send',dict(channel_id='tribe',send_id=send_id,thread_id=str(uuid.uuid4()),text=request['text']))
deadline=started+float(request['wait'])
while time.monotonic()<deadline and (report.get('state')!='entregado' or (report.get('echo') or {}).get('state')=='pending'):
    time.sleep(0.25)
    report=call('messaging.delivery',dict(channel_id='tribe',send_id=send_id))
elapsed=time.monotonic()-started
db=sqlite3.connect('file:'+str(app/'mailbox-outbox.sqlite')+'?mode=ro',uri=True)
legs=[]
for leg in report.get('recipients',[]):
    message_id=str(uuid.uuid5(uuid.UUID(send_id),leg['recipient']))
    row=db.execute('SELECT envelope,receipt,attempts,last_error FROM outbox WHERE message_id=?',(message_id,)).fetchone()
    receipt=json.loads(row[1]) if row and row[1] else None
    key=request['keys'].get(leg['recipient'])
    verified=bool(receipt and key and verify_receipt(receipt,mailbox_key=unb64url(key,length=32),wire=json.loads(row[0])))
    legs.append(dict(leg,message_id=message_id,receipt=receipt,receipt_verified=verified,
        attempts=None if row is None else row[2],last_error=None if row is None else row[3]))
db.close()
print(json.dumps(dict(report,recipients=legs,send_id=send_id,delivery_seconds=elapsed)))
'''

# The recipient's inbox read through the same client; reading records `tomado`.
READ = '''import json,sqlite3,sys
from pathlib import Path
from daimon_matrix.client import ClientConfig,LocalClient
sock,app=Path(sys.argv[1]),Path(sys.argv[2])
config=ClientConfig.load(app/'client.json',bytearray((app/'client.key').read_bytes()))
_,response=LocalClient(sock,config,timeout_seconds=30).invoke(
    'messaging.inbox',dict(channel_id='tribe',after=0,limit=64))
if response.get('ok') is not True:
    raise SystemExit('qualification_exchange_messaging_inbox_refused')
db=sqlite3.connect('file:'+str(app/'mailbox.sqlite')+'?mode=ro',uri=True)
taken={m:t for m,t in db.execute('SELECT message_id,taken_ms FROM mail')}
db.close()
print(json.dumps([dict(message_id=r['message']['event_id'],author=r['message']['being_ref'],
    embodiment_id=r['message']['origin']['embodiment_id'],sender=r['message']['from'],
    scope=r['message']['scope'],text=r['message']['payload']['body']['text'],
    tomado=taken.get(r['message']['event_id']) is not None) for r in response['result']['items']]))
'''

# Runs one guest program and reports a refusal as one bounded JSON line
# (exception class, its code and the last frames), never a traceback dump.
RUNNER = '''import json,sys,traceback
program=sys.argv[1]
sys.argv=['exchange',*sys.argv[2:]]
def report(kind,detail,trace):
    frames=[[f.name,f.lineno] for f in traceback.extract_tb(trace)[-6:]] if trace else []
    print(json.dumps(dict(exchange_error=kind,detail=str(detail)[:200],frames=frames)))
    sys.exit(0)
try:
    exec(compile(program,'<exchange>','exec'),{'__name__':'__main__'})
except SystemExit as error:
    if error.code not in (None,0):
        report('SystemExit',error.code,error.__traceback__)
except BaseException as error:
    report(type(error).__name__,getattr(error,'code',None) or error,error.__traceback__)
'''

# Matrix's native serving entrypoint for a host without an admitted unit; the
# runtime unlock reaches it on an inherited descriptor, never in argv.
NATIVE_RUN = ('exec "$0" -B -I -c "$4" run --state-root "$1" --app-dir "$2" --password-fd 3 3<"$3"')
# Matrix's `operator_messaging.main`, unchanged; a refusal inside it is also
# reported as one bounded line (class, code, last frames) for the receipt.
RUN_PROGRAM = '''import json,sys,traceback
from daimon_matrix import daemon,messaging_config,operator_messaging,runtime
def reported(function):
    def call(*args,**kwargs):
        try:
            return function(*args,**kwargs)
        except BaseException as error:
            frames=[[f.filename.rsplit('/',1)[-1],f.name,f.lineno] for f in traceback.extract_tb(error.__traceback__)[-8:]]
            print(json.dumps(dict(native_run_refusal=type(error).__name__,detail=str(getattr(error,'code',None) or error)[:200],
                frames=frames)),file=sys.stderr,flush=True)
            raise
    return call
daemon.serve_forever=reported(daemon.serve_forever)
runtime.load_runtime=reported(runtime.load_runtime)
operator_messaging.load_application=reported(operator_messaging.load_application)
raise SystemExit(operator_messaging.main(sys.argv[1:]))
'''

# Wait for the native daemon's mailbox publication on the bridge.
PUBLISHED = '''import json,sys,time,urllib.request
endpoint,seconds=sys.argv[1],float(sys.argv[2])
deadline=time.monotonic()+seconds
while True:
    try:
        with urllib.request.urlopen(endpoint,timeout=5) as response:
            if response.status==200:
                json.loads(response.read(1024*1024))
                print(json.dumps(dict(published=True)))
                break
    except Exception:
        pass
    if time.monotonic()>deadline:
        print(json.dumps(dict(published=False)))
        break
    time.sleep(0.25)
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
        self.group = str(Path(self.runtime).parents[1] / 'tribe')
        self.application = self.group + '/application'
        self.address = plan['name'] + '@' + self.host.instance(plan)
        self.endpoint = 'http://' + address + ':' + str(PORT) + '/dm-mailbox/v1/intake'
        self.bindings = 'http://' + address + ':' + str(PORT) + '/dm-mailbox/v1/bindings'
        self.candidate = fixture.matrix['exchange']
        self.commit = self.candidate['matrix_commit']
        # Where placement puts the qualified release inside the guest.
        self.code = RUNTIME_CODE_ROOT + self.candidate['digest']
        self._python: str | None = None
        self.paused = False
        self.served_by = NATIVE_UNIT
        self.socket = str(Path(self.runtime) / 'tribe.sock')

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

    def run(self, program: str, *args: str, input_data: str | None = None, timeout: float = 90):
        output = self.host.execute_body(self.plan, [self.python, '-B', '-I', '-c', RUNNER, program, *args],
                                        home=True, input_data=input_data, timeout_seconds=timeout)
        return _result(output)

    def root(self, *argv: str, input_data: str | None = None, timeout: float = 60) -> str:
        return self.host.execute_body(self.plan, list(argv), uid=0, gid=0, input_data=input_data,
                                      timeout_seconds=timeout)

    def systemctl(self, *argv: str) -> None:
        self.root('systemctl', *argv, timeout=120)

    def active(self, unit: str = NATIVE_UNIT) -> bool:
        program = ('import subprocess,sys; print(subprocess.run(["systemctl","is-active",sys.argv[1]],'
                   'capture_output=True,text=True).stdout.strip())')
        return self.root('python3', '-B', '-I', '-c', program, unit).strip() == 'active'

    def admitted_unit(self) -> bool:
        program = 'import os,sys; print(int(os.path.isfile(sys.argv[1])))'
        return self.root('python3', '-B', '-I', '-c', program, UNIT_PATH).strip() == '1'

    def pause_native(self) -> bool:
        """Hold the runtime writer for preparation: stop the admitted native unit if it runs."""
        self.paused = self.active()
        if self.paused:
            self.systemctl('stop', NATIVE_UNIT)
        return self.paused

    def start_sink(self) -> None:
        """The disposable echo sink the mailbox's mandatory echo reaches."""
        program = 'import os,sys; os.makedirs(sys.argv[1],0o700,exist_ok=True)'
        self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', program, STATE],
                               timeout_seconds=30)
        # --collect: a failed transient unit never blocks the same name later.
        self.root('systemd-run', '--collect', '--uid=1000', '--gid=1000', '--setenv=HOME=/home/agent',
                  '--property=NoNewPrivileges=yes', '--unit=' + SINK_UNIT, '--', '/usr/bin/python3', '-B', '-I',
                  '-c', SINK_PROGRAM, SINK, SINK_JOURNAL)

    def prepare_catalogs(self) -> dict:
        """The ordinary closed-catalog update step for the new Matrix release (unit stopped)."""
        prepared = self.identity._target_call(self.plan, 'closed-catalogs-prepare',
                                              candidate=(Path(self.candidate['code']), self.candidate['digest']),
                                              observation_timeout_seconds=60)
        if prepared.get('schema') != 'cluster-closed-catalogs-prepared/v1':
            raise OnboardingError('qualification_exchange_catalogs_unprepared')
        return prepared

    def select_runtime(self) -> dict:
        """Select the exchange release as the admitted native unit's runtime."""
        output = self.root('/usr/bin/python3', '-B', '-I', '-c', RUNNER, SELECT_RUNTIME, self.code, UNIT_PATH,
                           self.code, self.candidate['digest'])
        return _result(output)

    def start_native(self, seconds: float = 120) -> bool:
        """Start the native daemon serving the application; wait for its publication."""
        if self.served_by == NATIVE_UNIT:
            self.systemctl('daemon-reload')
            self.systemctl('start', NATIVE_UNIT)
            self.paused = False
        else:
            self.root('systemd-run', '--collect', '--uid=1000', '--gid=1000', '--setenv=HOME=/home/agent',
                      '--property=NoNewPrivileges=yes', '--unit=' + FOUNDER_UNIT, '--', '/bin/sh', '-c', NATIVE_RUN,
                      self.python, self.runtime, self.application, self.unlock, RUN_PROGRAM)
        output = self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', PUBLISHED,
                                                     self.bindings, str(seconds)], timeout_seconds=seconds + 30)
        return json.loads(output.strip().splitlines()[-1])['published'] and self.active(self.served_by)

    def journal(self) -> list[str]:
        """The serving unit's last journal lines, for a failed start's receipt."""
        program = ('import subprocess,sys; print(subprocess.run(["journalctl","-u",sys.argv[1],"-n","40",'
                   '"--no-pager","-o","cat"],capture_output=True,text=True).stdout[-6000:])')
        return self.root('python3', '-B', '-I', '-c', program, self.served_by).splitlines()

    def resume_native(self) -> None:
        """Never leave a body without the native daemon this exchange stopped."""
        if self.paused:
            self.systemctl('start', NATIVE_UNIT)
            self.paused = False

    def status(self, tribe_ref: str) -> dict:
        output = self.host.execute_body(self.plan, ['/usr/bin/python3', '-B', '-I', '-c', RUNNER, STATUS,
                                                     self.application, tribe_ref, self.bindings],
                                        timeout_seconds=60)
        return _result(output)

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
        value = json.loads(self.root('python3', '-B', '-I', '-c', program, STATE, SINK_UNIT, FOUNDER_UNIT))
        return dict(units_active=value['active'], state_remaining=value['state'])


class ExchangeRefused(OnboardingError):
    """A guest program's bounded refusal (class, code, frames) for the receipt."""

    def __init__(self, value: dict):
        super().__init__('qualification_exchange_guest_refused')
        self.detail = value


def _result(output: str) -> dict:
    value = json.loads(output.strip().splitlines()[-1])
    if isinstance(value, dict) and 'exchange_error' in value:
        raise ExchangeRefused(value)
    return value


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

    bodies = _bodies(root, fixture)
    candidate = fixture.matrix['exchange']
    for body in bodies:
        timed('exchange_release_' + body.role,
              lambda body=body: qualify_onboarding_matrix.prepare_candidate(body.identity, body.plan, candidate))
    # Preparation holds the runtime writer; the admitted native unit gives it up
    # and then serves the prepared application from the exchange release.
    paused = {body.role: body.pause_native() for body in bodies}
    try:
        return _exchange(root, tribe_ref, bodies, timed, timings, started, paused)
    except OnboardingError as error:
        # Keep where it stopped and the guest's bounded refusal in the receipt.
        return dict(state='incomplete', reason=str(error), failed_after=list(timings),
                    refusal=getattr(error, 'detail', None), timings=timings,
                    elapsed_seconds=time.monotonic() - started)
    finally:
        for body in bodies:
            body.resume_native()


def mailbox_block(body: Body, *, routes: list) -> dict:
    """The v4 application's mailbox: home address, bridge listener, stores, echo."""
    value = dict(address=body.address, listen=dict(host=body.bridge, port=PORT),
                 store='mailbox.sqlite', outbox_store='mailbox-outbox.sqlite', bindings='mailbox-bindings.json',
                 echo=dict(socket=SINK, surface_ref=SURFACE + ':' + body.plan['name'],
                           audience=dict(kind='paired-human', owner=body.plan['owner'])))
    if routes:
        value['routes'] = routes
    return value


def membership_block(public: bytes, policy: dict, *, records: list, co_signers: list) -> dict:
    """Pinned steward and policy; seeded admissions; the co-signer's authority."""
    value = dict(steward=_b64(public), policies=[policy], store='membership.sqlite')
    if records:
        value['records'] = records
    if co_signers:
        value['co_signers'] = co_signers
    return value


def _exchange(root: Path, tribe_ref: str, bodies: list, timed, timings: dict, started: float,
              paused: dict) -> dict:
    founder, entrant = bodies
    who = {body.role: timed('identify', lambda body=body: body.run(IDENTIFY, body.runtime, body.unlock))
           for body in bodies}
    # The new being is served by its admitted native daemon; the test founder,
    # which has no admitted unit, by Matrix's native `run` on its own socket.
    if not entrant.admitted_unit():
        raise OnboardingError('qualification_exchange_admitted_unit_required')
    if not founder.admitted_unit():
        founder.served_by, founder.socket = FOUNDER_UNIT, who['founder']['socket']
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
    exchange = private_directory(Path(root) / 'exchange', create=True)
    being_seed._write(exchange / 'records.json', records)
    if who['founder']['publication'] is None:
        raise OnboardingError('qualification_exchange_authority_unpublished')
    # The founder's application carries both admissions. The new being's starts
    # with the pinned policy only, the founder's endpoint as a route hint and,
    # as its prior trust in the co-signer, the founder's published authority.
    applications = {
        'founder': dict(mailbox=mailbox_block(founder, routes=[]),
                        membership=membership_block(public, records['policy'], records=records['admissions'],
                                                    co_signers=[])),
        'entrant': dict(mailbox=mailbox_block(entrant, routes=[dict(address=founder.address,
                                                                    endpoint=founder.endpoint)]),
                        membership=membership_block(public, records['policy'], records=[],
                                                    co_signers=[who['founder']['publication']])),
    }
    prepared = {}
    for body in bodies:
        value = dict(tribe_ref=tribe_ref, operation_id=str(uuid.uuid4()), **applications[body.role])
        prepared[body.role] = timed('prepare_' + body.role, lambda body=body, value=value: body.run(
            PREPARE, body.runtime, body.unlock, body.code, body.group, input_data=json.dumps(value),
            timeout=120))
        if (prepared[body.role]['prepared']['schema'] != 'dm.messaging.application/v4'
                or prepared[body.role]['selected']['status'] != 'selected'):
            raise OnboardingError('qualification_exchange_application_unselected')
    # Each body moving to the new Matrix release migrates its closed native
    # catalogs through the ordinary update step before it serves.
    catalogs = {body.role: timed('catalogs_' + body.role, body.prepare_catalogs) for body in bodies}
    runtimes = {body.role: timed('select_runtime', body.select_runtime) for body in bodies
                if body.served_by == NATIVE_UNIT}
    for body in bodies:
        timed('sink_start', body.start_sink)
    # The new being's daemon first, so the founder's first refresh finds it; the
    # new being re-reads the founder on its own refresh or when mail arrives.
    for body in (entrant, founder):
        if not timed('native_start_' + body.role, body.start_native):
            raise ExchangeRefused(dict(exchange_error='native_daemon_unavailable', role=body.role,
                                       unit=body.served_by, journal=body.journal()))
    before = {body.role: body.status(tribe_ref) for body in bodies}
    members = {who['founder']['being_ref'], who['entrant']['being_ref']}

    def adopted(role: str) -> bool:
        return set(bodies[role == 'entrant'].status(tribe_ref)['members']) == members
    founder_adopted = timed('adoption_founder', lambda: _wait(lambda: adopted('founder'), 60))
    entrant_adopted = timed('adoption_entrant', lambda: _wait(lambda: adopted('entrant'), 30))
    if not founder_adopted:
        raise OnboardingError('qualification_exchange_adoption_incomplete')
    keys = {body.address: who[body.role]['mailbox_key'] for body in bodies}
    legs = []
    for sender, recipient in ((founder, entrant), (entrant, founder)):
        sent = sender.run(SEND, sender.socket, sender.application,
                          input_data=json.dumps(dict(text=TEXTS[sender.role], wait=240, keys=keys)), timeout=300)
        [leg] = sent['recipients']
        tick = time.monotonic()
        read = recipient.run(READ, recipient.socket, recipient.application)
        mine = [row for row in read if row['message_id'] == leg['message_id']]
        legs.append(dict(
            sender=sender.role, recipient=recipient.role, scope='tribe', state=sent['state'],
            recipient_address=leg['recipient'], receipt_state=(leg['receipt'] or {}).get('receipt', {}).get('state'),
            receipt_verified=leg['receipt_verified'], mailbox_seq=(leg['receipt'] or {}).get('receipt', {}).get('mailbox_seq'),
            attempts=leg['attempts'], echo=sent['echo'], delivery_seconds=sent['delivery_seconds'],
            read_seconds=time.monotonic() - tick,
            read_by_recipient=len(mine) == 1 and mine[0]['text'] == TEXTS[sender.role]
                and mine[0]['author'] == who[sender.role]['being_ref'] and mine[0]['tomado'] is True))
    after = {body.role: body.status(tribe_ref) for body in bodies}
    echoes = {}
    for body in bodies:
        journal = body.echo_journal()
        being_seed._write(exchange / ('echo-' + body.role + '.json'), dict(journal=journal))
        echoes[body.role] = dict(
            surface_ref=SURFACE + ':' + body.plan['name'],
            committed=sum(row['kind'] == 'commit' for row in journal),
            confirmed=sum(row['kind'] == 'confirm' and row['matched'] for row in journal),
            texts=[row['request']['text'] for row in journal if row['kind'] == 'commit'])
    complete = (all(leg['state'] == 'entregado' and leg['receipt_verified'] and leg['read_by_recipient']
                    and (leg['echo'] or {}).get('state') == 'published' for leg in legs)
                and all(row['committed'] >= 1 and row['confirmed'] == row['committed'] for row in echoes.values())
                and all(set(after[role]['members']) == members for role in after))
    return dict(
        state='complete' if complete else 'incomplete', tribe_ref=tribe_ref,
        matrix_release=bodies[0].commit,
        homes={body.role: body.address for body in bodies},
        # Receive keys: each mailbox key is its body's signing key (public fingerprint).
        mailbox_keys={body.role: hashlib.sha256(base64.urlsafe_b64decode(who[body.role]['mailbox_key'] + '='))
                      .hexdigest()[:16] for body in bodies},
        founder_pair=dict(policy_co_signer=who['founder']['being_ref'],
                          admissions=[dict(being_ref=r['record']['being_ref'], home=r['record']['home'],
                                           signatures=sorted(r['signatures'])) for r in records['admissions']]),
        native_daemon={body.role: dict(
            served_by=body.served_by, stopped_for_preparation=paused[body.role],
            application=dict(prepared[body.role]['prepared'], prepare_seconds=prepared[body.role]['prepare_seconds']),
            selection=dict(status=prepared[body.role]['selected']['status'],
                           selection_sha256=prepared[body.role]['selected']['selection_sha256']),
            catalogs_version=catalogs.get(body.role, {}).get('version'),
            runtime_selected=body.role in runtimes and runtimes[body.role]['selected_runtime'] == body.code,
            runtime_changed=body.role in runtimes
                and runtimes[body.role]['previous_runtime'] != runtimes[body.role]['selected_runtime'])
            for body in bodies},
        adoption={body.role: dict(
            members_at_start=sorted(before[body.role]['members'].values()),
            members_after=sorted(after[body.role]['members'].values()),
            adopted_before_first_send=founder_adopted if body.role == 'founder' else entrant_adopted,
            membership_adoptions=[dict(record=r['record_schema'], being_ref=r.get('being_ref'),
                                       source='peer-publication' if str(r.get('source', '')).startswith('http')
                                       else r.get('source'))
                                  for r in after[body.role]['membership_adoptions']],
            authority_adoptions=[dict(being_ref=r['being_ref'], anchor=r.get('anchor'),
                                      source='peer-publication' if str(r.get('source', '')).startswith('http')
                                      else r.get('source'))
                                 for r in after[body.role]['authority_adoptions']],
            published_bindings=after[body.role]['published_bindings']) for body in bodies},
        messages=legs, echo=echoes, timings=timings, elapsed_seconds=time.monotonic() - started)


def retire(root: Path, fixture) -> dict:
    """Stop the echo sinks, remove their state, read back absence."""
    result = {}
    for body in _bodies(root, fixture):
        try:
            result[body.role] = body.retire()
        except (OnboardingError, ValueError, RuntimeError):
            # The VM itself retires next; an absent body has nothing left.
            result[body.role] = dict(units_active=[], state_remaining=False, body_unavailable=True)
    return result
