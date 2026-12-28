#!/usr/bin/env python3
"""Keep one shared ChatGPT/Codex login current on every selected holder.

Several bodies hold copies of one account's Codex login. They share a single
refresh token, so the first holder whose client refreshes rotates it and the
other copies stop working when their access token expires.

One renewer body runs this finite pass on a timer:

1. Observe every holder: account digest, file digest, last refresh, access-token
   expiry and a provider check. Only bounded metadata leaves a holder.
2. Select the valid same-account copy with the newest refresh as the source.
3. When that source is older than ``refresh_after_seconds``, refresh it once on
   the renewer in a private temporary Codex home with the native app-server
   (``account/read`` with ``refreshToken: true``), then verify the result.
4. Install the source on every holder whose copy differs, retaining the exact
   previous file under ``~/.codex/provider-login-history/<sha256>/auth.json``
   with a compare-and-swap on its digest. A different account is never touched.
5. Ask each changed holder's running native daemon to reload the new file
   (guarded ``account/read``), so no process keeps a rotated refresh token.
6. Read the account's granted usage-limit resets, and warn of one that ends soon.
   A person uses it: nothing here does.

Credentials travel only over the existing transport's stdin and never appear in
arguments, output, logs or the status file. No model turn or input replay occurs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time

SCHEMA = 'cluster.shared-codex-login/v1'

PROVIDER = r'''
import base64,json,hashlib,time,urllib.request,urllib.error
def jwt_exp(token):
    try:
        part=token.split('.')[1]
        return int(json.loads(base64.urlsafe_b64decode(part+'=='*2))['exp'])
    except Exception:
        return None
def valid(raw):
    v=json.loads(raw);t=v['tokens']
    r=urllib.request.Request('https://chatgpt.com/backend-api/codex/models?client_version=0.163.0',
        headers={'Authorization':'Bearer '+t['access_token'],'ChatGPT-Account-Id':t['account_id'],
                 'User-Agent':'codex_cli_rs/0.163.0','originator':'codex_cli_rs'})
    try:
        with urllib.request.urlopen(r,timeout=20) as x:return x.status==200
    except urllib.error.HTTPError as e:
        return False if e.code==401 else 'http_%d'%e.code
    except Exception:
        return 'provider_unavailable'
def meta(raw):
    v=json.loads(raw);t=v['tokens']
    return {'sha256':hashlib.sha256(raw).hexdigest(),
            'account':hashlib.sha256(t['account_id'].encode()).hexdigest(),
            'mode':v.get('auth_mode'),'last_refresh':v.get('last_refresh'),
            'access_exp':jwt_exp(t.get('access_token','')),'valid':valid(raw)}
'''

OBSERVE = PROVIDER + r'''
try:
    print(json.dumps(meta(open(HOME+'/.codex/auth.json','rb').read())))
except FileNotFoundError:
    print(json.dumps({'missing':True}))
'''

INSTALL = PROVIDER + r'''
import os,tempfile
dst=HOME+'/.codex/auth.json'
before=open(dst,'rb').read();sha=hashlib.sha256(before).hexdigest()
old=json.loads(before);new=json.loads(SOURCE)
out={}
if sha!=EXPECTED_BEFORE:
    out['skip']='receiving_login_changed'
elif old['tokens']['account_id']!=new['tokens']['account_id']:
    out['skip']='receiving_account_preserved'
else:
    st=os.stat(dst);uid,gid=st.st_uid,st.st_gid
    history=HOME+'/.codex/provider-login-history'
    folder=history+'/'+sha
    for d in (history,folder):
        os.makedirs(d,mode=0o700,exist_ok=True)
        if os.path.islink(d):raise SystemExit('private_login_history_required')
        os.chown(d,uid,gid);os.chmod(d,0o700)
    backup=folder+'/auth.json'
    if not os.path.exists(backup):
        fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.write(fd,before);os.fsync(fd);os.fchown(fd,uid,gid);os.close(fd)
    if open(backup,'rb').read()!=before:raise SystemExit('login_history_conflict')
    fd,tmp=tempfile.mkstemp(dir=HOME+'/.codex',prefix='.auth-renew-')
    os.write(fd,SOURCE);os.fsync(fd);os.fchown(fd,uid,gid);os.fchmod(fd,0o600);os.close(fd)
    if hashlib.sha256(open(dst,'rb').read()).hexdigest()!=sha:
        os.unlink(tmp);out['skip']='receiving_login_changed'
    else:
        os.replace(tmp,dst)
        out.update(installed=True,preimage=sha[:12],after=meta(open(dst,'rb').read()))
print(json.dumps(out))
'''

# Guarded reload of the running native daemon through the body's own maintained
# activity client. account/read(refreshToken=true) reloads a changed persisted
# file under Codex's account guard before any token refresh. No turn starts.
RELOAD = r'''
import importlib.util,json,os,pathlib,subprocess,time
out={}
try:
    pid=json.loads(pathlib.Path(HOME+'/.codex/app-server-daemon/daemon.pid').read_text())['pid']
    binary=str(pathlib.Path('/proc',str(pid),'exe').resolve(strict=True))
except Exception:
    print(json.dumps({'reload':'no_native_daemon'}));raise SystemExit(0)
# The maintained activity client lives in the working directory of one of the
# owner's running services (Gateway activity indicator or conversation web).
helper=None
for pid in subprocess.run(['pgrep','-u',str(os.stat(HOME).st_uid)],capture_output=True,text=True).stdout.split():
    try:
        candidate=pathlib.Path('/proc',pid,'cwd').resolve(strict=True)/'scripts/activity_indicator.py'
    except OSError:
        continue
    if candidate.is_file():helper=str(candidate);break
if helper is None:
    print(json.dumps({'reload':'no_native_helper'}));raise SystemExit(0)
code=r"""
import hashlib,importlib.util,json,sys,time
binary,helper,expected=sys.argv[1:]
spec=importlib.util.spec_from_file_location('receiving_native',helper)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
native=module.Native(binary)
try:
    result={}
    for ident,method,params in ((9101,'account/read',{'refreshToken':True}),(9102,'account/rateLimits/read',{})):
        native.send({'id':ident,'method':method,'params':params})
        deadline=time.monotonic()+40
        while True:
            reply=native.messages.get(timeout=max(.01,deadline-time.monotonic()))
            if reply.get('id')==ident:break
        if 'error' in reply:
            print(json.dumps({'reload':'native_error','code':reply['error'].get('code')}));raise SystemExit(0)
        if method=='account/read':
            routing=(reply.get('result') or {}).get('workspaceRouting') or {}
            actual=routing.get('chatgptAccountId')
            if not isinstance(actual,str) or hashlib.sha256(actual.encode()).hexdigest()!=expected:
                print(json.dumps({'reload':'native_account_unconfirmed'}));raise SystemExit(0)
    print(json.dumps({'reload':'confirmed'}))
finally:
    native.close()
"""
owner=pathlib.Path(HOME).owner()
p=subprocess.run(['runuser','-u',owner,'--','env','HOME='+HOME,'CODEX_HOME='+HOME+'/.codex',
                  '/usr/bin/python3','-I','-c',code,binary,helper,EXPECTED_ACCOUNT],
                 capture_output=True,text=True,timeout=120)
try:
    print(json.dumps(json.loads(p.stdout.strip().splitlines()[-1])))
except Exception:
    print(json.dumps({'reload':'unconfirmed','rc':p.returncode}))
'''


class RenewalError(Exception):
    pass


def iso_epoch(value):
    """Seconds since the epoch for Codex's RFC 3339 ``last_refresh`` (UTC)."""
    from datetime import datetime, timezone
    import re
    match = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z', value or '')
    if not match:
        return 0.0
    return datetime.strptime(match.group(1), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp()


def select_source(observed: dict, account: str):
    """Return the holder id with the newest valid copy of the selected account."""
    usable = [(iso_epoch(row.get('last_refresh')), name) for name, row in observed.items()
              if row.get('account') == account and row.get('mode') == 'chatgpt'
              and row.get('valid') is True]
    if not usable:
        return None
    return max(usable)[1]


def plan(observed: dict, source_sha: str, account: str):
    """Holders that need the source: same account, different bytes."""
    return [name for name, row in observed.items()
            if row.get('account') == account and row.get('sha256') != source_sha]


class Transport:
    def __init__(self, tools: str, inventory: str):
        sys.path.insert(0, tools)
        from preventive_sysops import target_command
        self.command = target_command
        config = json.loads(Path(inventory).read_text())
        self.targets = {t['id']: t for t in config['targets']}

    def python(self, target: str, code: str, timeout=240) -> dict:
        process = subprocess.run(self.command(self.targets[target], ['/usr/bin/python3', '-I', '-B', '-']),
                                 input=code, text=True, capture_output=True, timeout=timeout)
        lines = process.stdout.strip().splitlines()
        if process.returncode or not lines:
            raise RenewalError(f'{target}:transport_failed')
        return json.loads(lines[-1])

    def read_login(self, target: str, home: str) -> bytes:
        process = subprocess.run(self.command(self.targets[target], ['/bin/cat', home + '/.codex/auth.json']),
                                 capture_output=True, timeout=60)
        if process.returncode or not process.stdout:
            raise RenewalError(f'{target}:source_unreadable')
        return process.stdout


def prelude(**values) -> str:
    return ''.join(f'{key}={value!r}\n' for key, value in values.items())


def local_meta(raw: bytes) -> dict:
    namespace: dict = {}
    exec(PROVIDER, namespace)
    return namespace['meta'](raw)


def refresh_locally(raw: bytes, codex: str, runtime_dir: str) -> bytes:
    """Refresh once in a private temporary Codex home; return the new login."""
    before = json.loads(raw)
    with tempfile.TemporaryDirectory(prefix='shared-codex-login-', dir=runtime_dir) as home:
        os.chmod(home, 0o700)
        path = Path(home) / 'auth.json'
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, raw)
        os.close(fd)
        env = {'HOME': home, 'CODEX_HOME': home, 'PATH': '/usr/bin:/bin'}
        process = subprocess.Popen([codex, 'app-server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, env=env, cwd=home,
                                   start_new_session=True)
        replies = {}
        try:
            for message in ({'id': 1, 'method': 'initialize',
                             'params': {'clientInfo': {'name': 'shared-codex-login-renewal', 'version': '1'}}},
                            {'method': 'initialized'},
                            {'id': 2, 'method': 'account/read', 'params': {'refreshToken': True}}):
                process.stdin.write(json.dumps(message) + '\n')
                process.stdin.flush()
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and 2 not in replies:
                ready, _, _ = select.select([process.stdout], [], [], 1)
                if ready:
                    line = process.stdout.readline()
                    if not line:
                        break
                    try:
                        value = json.loads(line)
                    except ValueError:
                        continue
                    if 'id' in value:
                        replies[value['id']] = value
        finally:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
        if 2 not in replies or 'error' in replies[2]:
            raise RenewalError('native_refresh_failed')
        after = path.read_bytes()
    value = json.loads(after)
    if value['tokens']['account_id'] != before['tokens']['account_id']:
        raise RenewalError('refresh_changed_account')
    if value.get('last_refresh') == before.get('last_refresh') or after == raw:
        raise RenewalError('refresh_not_persisted')
    return after


def read_usage(raw: bytes, codex: str, runtime_dir: str) -> dict:
    """What the native app-server answers to ``account/rateLimits/read``, in a
    private temporary Codex home. The wait and what is kept of it are bounded."""
    login = json.loads(raw)
    login['tokens']['refresh_token'] = ''  # this copy can never rotate the shared one
    with tempfile.TemporaryDirectory(prefix='shared-codex-usage-', dir=runtime_dir) as home:
        (Path(home) / 'auth.json').write_text(json.dumps(login))
        with subprocess.Popen([codex, 'app-server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, bufsize=0, cwd=home, start_new_session=True,
                              env={'HOME': home, 'CODEX_HOME': home, 'PATH': '/usr/bin:/bin'}) as process:
            try:
                for message in ({'id': 1, 'method': 'initialize',
                                 'params': {'clientInfo': {'name': 'shared-codex-login-renewal', 'version': '1'}}},
                                {'method': 'initialized'},
                                {'id': 2, 'method': 'account/rateLimits/read'}):
                    process.stdin.write(json.dumps(message).encode() + b'\n')
                deadline, rest = time.monotonic() + USAGE_WITHIN, b''
                while (left := deadline - time.monotonic()) > 0 and len(rest) < 1 << 20:
                    if not select.select([process.stdout], [], [], left)[0]:
                        break
                    if not (more := os.read(process.stdout.fileno(), 65536)):
                        break
                    *lines, rest = (rest + more).split(b'\n')
                    for line in lines:
                        try:
                            value = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(value, dict) and value.get('id') == 2 and 'method' not in value:
                            if isinstance(value.get('result'), dict):
                                return value['result']
                            raise RenewalError('usage_unreadable')
            finally:
                os.killpg(process.pid, signal.SIGKILL)
    raise RenewalError('usage_unreadable')


USAGE_WITHIN = 60
WARN_WITHIN = 48 * 3600  # a person has to act on it


def codex_resets(raw, config: dict):
    """(one line on the granted resets, whether one ends soon). ``resets-seen.json``
    keeps when each one ends: a whole list replaces it, a part of one is joined to
    it, and with no list it is all there is. ``raw`` None: there is no login to read
    with. Fields of the Codex 0.180.0 protocol."""
    now = time.time()
    path = Path(config['state_dir']) / 'resets-seen.json'
    seen, said, usage, count = {}, [], 'could not be read', None

    def dated(at):
        return type(at) is int and at < 1 << 36

    try:
        seen = {key: at for key, at in json.loads(path.read_text()).items() if dated(at)}
    except FileNotFoundError:
        pass
    except Exception:
        said.append('those seen before could not be read')
    try:
        if raw is None:
            raise RenewalError('no_login')
        result = read_usage(raw, config['codex'], config['runtime_dir'])
        named = result.get('accountId')
        if named and hashlib.sha256(named.encode()).hexdigest() != config['account_sha256']:
            raise RenewalError('usage_of_another_account')
        try:
            limits = (result.get('rateLimitsByLimitId') or {}).get('codex') or result['rateLimits']
            usage = ', '.join(f"{name} {int(limits[name]['usedPercent'])}%"
                              for name in ('primary', 'secondary') if limits.get(name)) or usage
        except (KeyError, TypeError, ValueError, AttributeError):
            pass
        summary = result.get('rateLimitResetCredits') or {}
        count, rows = summary.get('availableCount'), summary.get('credits')
        dates, redeemed = {}, set()
        for row in rows or []:
            key, at = hashlib.sha256(str(row.get('id')).encode()).hexdigest()[:16], row.get('expiresAt')
            if row.get('status') == 'redeemed':
                redeemed.add(key)
            elif dated(at):
                dates[key] = min(at, dates.get(key, at))
        # Whole: it lists as many available as the provider counts. Missing is not empty.
        whole = rows is not None and count == sum(row.get('status') == 'available' for row in rows)
        seen = dates if whole else {key: at for key, at in seen.items() if key not in redeemed} | dates
        said.append(f'{count} kept' if type(count) is int else 'how many are kept is not known')
        tmp = path.with_suffix(f'.{os.getpid()}')
        tmp.write_text(json.dumps(seen) + '\n')
        os.replace(tmp, path)
    except Exception as error:  # the login renewal has its own outcome, and keeps it
        said.append(f'not read ({error if isinstance(error, RenewalError) else type(error).__name__})')
    ends = sorted(at for at in seen.values() if at > now)
    said += ['until ' + time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(at)) for at in ends]
    if type(count) is int and count > len(ends):
        said.append(f'{count - len(ends)} with no known date')
    soon = sum(at <= now + WARN_WITHIN for at in ends)
    if soon:
        said.append(f'{soon} to use by hand within 48 hours')
    return f"Codex resets: {'; '.join(said)}; usage {usage}", bool(soon)


def run(config: dict, *, force_refresh=False, reload_all=False):
    if config.get('schema') != SCHEMA or not config.get('holders'):
        raise RenewalError('explicit_holders_required')
    account = config['account_sha256']
    transport = Transport(config['transport_tools'], config['inventory'])
    holders = {h['target']: h['home'] for h in config['holders']}
    observed = {name: transport.python(name, prelude(HOME=home) + OBSERVE) for name, home in holders.items()}
    report: dict = {'observed': {n: {k: r.get(k) for k in ('valid', 'last_refresh', 'access_exp', 'missing')}
                           | {'same_account': r.get('account') == account} for n, r in observed.items()}}
    source_name = select_source(observed, account)
    if source_name is None:
        raise RenewalError('no_valid_shared_login')
    raw = transport.read_login(source_name, holders[source_name])
    meta = local_meta(raw)
    if meta['account'] != account or meta['valid'] is not True:
        raise RenewalError('source_changed_during_pass')
    report['source'] = source_name
    age = time.time() - iso_epoch(meta['last_refresh'])
    if force_refresh or age > config.get('refresh_after_seconds', 6 * 86400):
        raw = refresh_locally(raw, config['codex'], config['runtime_dir'])
        meta = local_meta(raw)
        if meta['valid'] is not True:
            raise RenewalError('refreshed_login_invalid')
        report['refreshed'] = True
    report['source_last_refresh'] = meta['last_refresh']
    report['source_access_exp'] = meta['access_exp']
    changes = {}
    for name in plan(observed, meta['sha256'], account):
        code = prelude(HOME=holders[name], SOURCE=raw, EXPECTED_BEFORE=observed[name]['sha256']) + INSTALL
        result = transport.python(name, code)
        if result.get('installed'):
            after = result.pop('after')
            result['valid_after'] = after['valid']
            result.update(transport.python(name, prelude(HOME=holders[name], EXPECTED_ACCOUNT=account) + RELOAD))
        changes[name] = result
    if reload_all:
        for name in holders:
            if name not in changes:
                changes[name] = transport.python(
                    name, prelude(HOME=holders[name], EXPECTED_ACCOUNT=account) + RELOAD) | {'installed': None}
    report['changes'] = changes
    failed = [n for n, r in changes.items()
              if r.get('installed') is False or 'skip' in r
              or (r.get('installed') and r.get('valid_after') is not True)
              or r.get('reload') not in ('confirmed', 'no_native_daemon', 'no_native_helper')]
    report['ok'] = not failed
    if failed:
        report['failed'] = failed
    return report, raw


def reset_warning(config: Path) -> int:
    """What the last pass wrote of the resets: 2 when one ends soon. A status that
    cannot be read is the renewal's failure, which its own monitor reports."""
    try:
        status = Path(json.loads(config.read_text())['state_dir']) / 'status.json'
        resets = json.loads(status.read_text())['resets']
        print(resets['line'])
        return 2 if resets['warn'] is True else 0
    except (OSError, ValueError, KeyError, TypeError):
        print('Codex resets: no status can be read')
        return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--force-refresh', action='store_true',
                        help='refresh the shared login now even when it is recent')
    parser.add_argument('--reload-all', action='store_true',
                        help='also ask unchanged holders to reload their native login')
    parser.add_argument('--reset-warning', action='store_true',
                        help='only say what the last pass read of the granted resets; exit 2 when one ends soon')
    args = parser.parse_args(argv)
    if args.reset_warning:
        return reset_warning(args.config)
    os.umask(0o077)
    config = json.loads(args.config.read_text())
    status = Path(config['state_dir']) / 'status.json'
    status.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        report, raw = run(config, force_refresh=args.force_refresh, reload_all=args.reload_all)
    except (RenewalError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        report = {'ok': False, 'reason': str(error) if isinstance(error, RenewalError) else type(error).__name__}
        raw = None
    line, warn = codex_resets(raw, config)
    report['resets'] = {'line': line, 'warn': warn}  # the exit is of the renewal alone
    report['checked_at'] = int(time.time())
    tmp = status.with_suffix('.tmp')
    tmp.write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    os.replace(tmp, status)
    print(json.dumps(report, sort_keys=True))
    return 0 if report.get('ok') else 2


if __name__ == '__main__':
    raise SystemExit(main())
