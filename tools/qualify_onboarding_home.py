"""A disposable daimon-home instance inside the qualification guest.

The conversation stage of the disposable e2e run uses one pinned daimon-home
release (an archive of AlterMundi/daimon-home, pinned by SHA-256) instead of a
shared Home deployment. Inside the network-isolated guest, as the receiving
body's service user, it runs Home's own onboarding adapter
(`daimon_home.onboarding prepare` / `verify`), serves the DAC on the guest's
loopback only through a transient systemd unit, and publishes one note through
Home's own MCP publisher under the daimon's credential. The human then reads
the publication back with its exact author and edition.

Pair references come from the identity stage's native, signature-verified
coordinates. The two bearer credentials are generated per run, kept in the
run's private state and handed to the guest only on stdin and an inherited
descriptor, never in argv. Retirement stops the unit, removes the guest's Home
state and release, and reads back their absence.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from pathlib import Path

from clusterctl import being_seed
from clusterctl.onboarding import OnboardingError, digest

UNIT = 'qualify-home-dac'
PORT = 8789
RELEASE_ROOT = '/opt/qualify-home'
SHA = re.compile(r'[0-9a-f]{64}\Z')
TITLE = 'Qualification note'

# Runs in the guest as the body's service user. Credentials arrive on stdin and
# reach Home's adapter only through an inherited pipe descriptor.
GUEST = r'''
import json,os,subprocess,sys,urllib.request,urllib.error
from pathlib import Path
code,action=sys.argv[1],sys.argv[2]
value=json.load(sys.stdin)
base=Path(os.environ['HOME'])/'.local/state/qualify-home'
base.mkdir(mode=0o700,parents=True,exist_ok=True)
spec,state=base/'spec.json',base/'state'
if not spec.exists():
 fd=os.open(spec,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w') as f:json.dump(value['spec'],f)
elif json.loads(spec.read_text())!=value['spec']:raise SystemExit('home_spec_conflict')
env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':os.environ['HOME']}
launcher="import sys; sys.path.insert(0,sys.argv.pop(1)); from importlib import import_module; import_module(sys.argv.pop(1)).main()"
def module(name,*args,stdin=None,fds=()):
 return subprocess.run([sys.executable,'-I','-B','-c',launcher,code,name,*args],input=stdin,pass_fds=fds,
  capture_output=True,text=True,env=env,timeout=60)
def adapter(act):
 r,w=os.pipe();os.write(w,json.dumps(value['credentials']).encode());os.close(w)
 try:p=module('daimon_home.onboarding',act,'--spec',str(spec),'--state',str(state),'--credentials-fd',str(r),fds=(r,))
 finally:os.close(r)
 return json.loads(p.stdout)
def http(path,token):
 req=urllib.request.Request(value['spec']['home_url']+path,headers={'Authorization':'Bearer '+token} if token else {})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
 try:
  with opener.open(req,timeout=5) as r:return r.status,json.loads(r.read())
 except urllib.error.HTTPError as e:return e.code,None
def mine():
 status,home=http('/resources/'+value['spec']['home_ref'],value['credentials']['human'])
 if status!=200:return None
 rows=[p for p in home['data']['publications'] if p['title']==value['title']]
 return rows[0] if len(rows)==1 else None
if action=='prepare':
 result=adapter('prepare')
 print(json.dumps({'state':result.get('state'),'identity_path':result.get('identity_path'),
  'database_path':result.get('database_path'),'gateway':(result.get('gateway_mcp') or {}).get('args',[None])[0]}))
elif action=='verify':
 result=adapter('verify')
 print(json.dumps({'state':result.get('state'),'observed':result.get('observed',[])}))
elif action=='publish':
 if mine() is None:
  gateway=str(base/'state'/'gateway.json')
  def rpc(n,method,params):return json.dumps({'jsonrpc':'2.0','id':n,'method':method,'params':params})
  first=module('daimon_home.publisher',gateway,stdin='\n'.join([rpc(1,'initialize',{'protocolVersion':'2025-06-18'}),
   rpc(2,'tools/call',{'name':'read','arguments':{}})])+'\n')
  revision=json.loads(json.loads(first.stdout.splitlines()[1])['result']['content'][0]['text'])['revision']
  second=module('daimon_home.publisher',gateway,stdin='\n'.join([rpc(1,'initialize',{'protocolVersion':'2025-06-18'}),
   rpc(2,'tools/call',{'name':'publish','arguments':{'expectedRevision':revision,'idempotencyKey':value['key'],
   'args':{'title':value['title'],'kind':'note','content':value['content'],'readers':[]}}})])+'\n')
  reply=json.loads(second.stdout.splitlines()[1])['result']
  if reply.get('isError'):raise SystemExit('home_publish_refused')
 row=mine()
 print(json.dumps(None if row is None else {'author':row['author'],'edition':row['edition'],'ref':row['ref']}))
elif action=='observe':
 row=mine()
 anonymous=http('/resources/'+value['spec']['home_ref'],None)[0]
 foreign=http('/resources/'+value['spec']['home_ref'],value['foreign'])[0]
 print(json.dumps({'publication':None if row is None else {'author':row['author'],'edition':row['edition'],'ref':row['ref']},
  'anonymous_status':anonymous,'foreign_status':foreign}))
'''


def release(path: Path, pin: str) -> dict:
    """Verify the pinned daimon-home release archive."""
    raw = Path(path).read_bytes()
    if not SHA.fullmatch(pin or '') or hashlib.sha256(raw).hexdigest() != pin:
        raise OnboardingError('qualification_home_release_changed')
    return dict(path=str(Path(path).resolve()), sha256=pin)


class DisposableHome:
    """One run's Home in its guest, reached only through the guest backend."""

    def __init__(self, root: Path, backend, plan: dict, selection: dict, operation_id: str):
        self.root, self.backend, self.plan = Path(root), backend, plan
        self.release = release(Path(selection['path']), selection['sha256'])
        self.operation_id = operation_id
        self.code = RELEASE_ROOT + '/' + self.release['sha256']

    # -- private credentials -------------------------------------------------
    def _credentials(self, create: bool) -> dict | None:
        path = self.root / 'services' / 'home' / 'credentials.json'
        if path.exists():
            return being_seed._read(path)
        if not create:
            return None
        value = dict(human=secrets.token_urlsafe(32), daimon=secrets.token_urlsafe(32))
        being_seed._write(path, value)
        return value

    def spec(self, coordinates: dict) -> dict:
        return dict(schema='dm.home-dac-onboarding/v1', operation_id=self.operation_id,
                    plan_sha256=digest(self.plan), identity_sha256=digest(coordinates),
                    release_sha256=self.release['sha256'], being_ref=coordinates['being_ref'],
                    body_ref=coordinates['body_ref'], incarnation_ref=coordinates['incarnation_id'],
                    human_ref='human:' + self.plan['owner'], home_ref='home-' + self.plan['name'],
                    gateway_ref='gateway-' + self.plan['name'], home_url='http://127.0.0.1:' + str(PORT))

    # -- guest calls ---------------------------------------------------------
    def _instance(self) -> str:
        return self.backend.instance(self.plan)

    def _root(self, *argv: str, timeout: float = 120) -> str:
        return self.backend._dispatch(self.plan, ['exec', self._instance(), '--', *argv], timeout_seconds=timeout)

    def _guest(self, action: str, coordinates: dict, credentials: dict, **extra) -> dict | None:
        value = dict(spec=self.spec(coordinates), credentials=credentials, title=TITLE, **extra)
        raw = self.backend._dispatch(self.plan, ['exec', self._instance(), '--user', '1000', '--group', '1000',
                                                 '--env', 'HOME=/home/agent', '--', 'python3', '-B', '-I', '-c',
                                                 GUEST, self.code, action],
                                     input_data=json.dumps(value), timeout_seconds=120)
        return json.loads(raw)

    def _installed(self) -> bool:
        probe = 'import os,sys; print(int(os.path.isdir(sys.argv[1]+"/daimon_home")))'
        return self._root('python3', '-B', '-I', '-c', probe, self.code).strip() == '1'

    def _active(self) -> bool:
        probe = ('import subprocess,sys; print(subprocess.run(["systemctl","is-active",sys.argv[1]],'
                 'capture_output=True,text=True).stdout.strip())')
        return self._root('python3', '-B', '-I', '-c', probe, UNIT).strip() == 'active'

    def _install(self) -> None:
        archive = RELEASE_ROOT + '/' + self.release['sha256'] + '.tar'
        self._root('install', '-d', '-m', '0755', RELEASE_ROOT)
        self.backend._dispatch(self.plan, ['file', 'push', self.release['path'], self._instance() + archive])
        unpack = ('import hashlib,os,sys,tarfile; a,d,h=sys.argv[1:4]; '
                  'assert hashlib.sha256(open(a,"rb").read()).hexdigest()==h; os.makedirs(d,0o755); '
                  't=tarfile.open(a); t.extractall(d,filter="data"); os.unlink(a); '
                  '[os.chmod(os.path.join(r,x),0o755) for r,ds,fs in os.walk(d) for x in ds]; '
                  '[os.chmod(os.path.join(r,x),0o644) for r,ds,fs in os.walk(d) for x in fs]')
        self._root('python3', '-B', '-I', '-c', unpack, archive, self.code, self.release['sha256'])

    def _start(self, prepared: dict) -> None:
        launcher = ('import sys; sys.path.insert(0,sys.argv.pop(1)); '
                    'from daimon_home.server import main; main()')
        self._root('systemd-run', '--unit=' + UNIT, '--uid=1000', '--gid=1000', '--setenv=HOME=/home/agent',
                   '--property=NoNewPrivileges=yes', '--', '/usr/bin/python3', '-I', '-B', '-c', launcher, self.code,
                   '--identity', prepared['identity_path'], '--state', prepared['database_path'],
                   '--port', str(PORT))
        wait = ('import socket,sys,time\nfor _ in range(100):\n try:\n  socket.create_connection(("127.0.0.1",'
                'int(sys.argv[1])),timeout=1).close();print("ready");break\n except OSError:time.sleep(.1)')
        if self._root('python3', '-B', '-I', '-c', wait, str(PORT)).strip() != 'ready':
            raise OnboardingError('qualification_home_unavailable')

    # -- stage protocol ------------------------------------------------------
    def observe(self, coordinates: dict) -> dict | None:
        """Verified Home facts, or None when this run's Home is not ready."""
        credentials = self._credentials(False)
        if credentials is None or not self._installed() or not self._active():
            return None
        verified = self._guest('verify', coordinates, credentials)
        observed = self._guest('observe', coordinates, credentials, foreign=secrets.token_urlsafe(32))
        publication = observed['publication']
        if verified['state'] != 'verified' or publication is None:
            return None
        return dict(home_verified=True, home_checks=verified['observed'],
                    publication_author_verified=publication['author'] == coordinates['being_ref'],
                    publication_edition=publication['edition'],
                    anonymous_denied=observed['anonymous_status'] == 401,
                    foreign_credential_denied=observed['foreign_status'] == 401)

    def apply(self, coordinates: dict) -> None:
        credentials = self._credentials(True)
        if not self._installed():
            self._install()
        prepared = self._guest('prepare', coordinates, credentials)
        if prepared['state'] != 'prepared':
            raise OnboardingError('qualification_home_refused')
        if not self._active():
            self._start(prepared)
        if self._guest('verify', coordinates, credentials)['state'] != 'verified':
            raise OnboardingError('qualification_home_refused')
        published = self._guest('publish', coordinates, credentials, key=self.operation_id,
                                content='Published by the disposable daimon through its Home publisher.')
        if published is None or published['author'] != coordinates['being_ref']:
            raise OnboardingError('qualification_home_publication_unobserved')

    def retire(self) -> dict:
        """Stop the unit, remove guest state and release, then read back absence."""
        program = ('import os,shutil,subprocess,sys; unit,root,state=sys.argv[1:4]; '
                   'subprocess.run(["systemctl","stop",unit],capture_output=True); '
                   'shutil.rmtree(state,ignore_errors=True); shutil.rmtree(root,ignore_errors=True); '
                   'active=subprocess.run(["systemctl","is-active",unit],capture_output=True,text=True).stdout.strip(); '
                   'import json; print(json.dumps(dict(active=active=="active",state=os.path.exists(state),'
                   'release=os.path.exists(root))))')
        value = json.loads(self._root('python3', '-B', '-I', '-c', program, UNIT, RELEASE_ROOT,
                                      '/home/agent/.local/state/qualify-home'))
        credentials = self.root / 'services' / 'home' / 'credentials.json'
        credentials.unlink(missing_ok=True)
        return dict(home_unit_active=value['active'], home_state_remaining=value['state'],
                    home_release_remaining=value['release'], home_credentials_remaining=credentials.exists())
