"""One finite owner command: deploy, ordinary Home link/sync, exact finalization.

The operator installs this alongside the existing publisher. Its binding and
private-token reader are reused; no login, account or credential is introduced.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import time
from types import SimpleNamespace
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from ..onboarding_release import regular
from .service_package import request
from .service_routes import reason


class NotSent(Exception):
    """Refused here, before any request left: nothing can have changed."""


def local(step, *args, **options):
    try:
        return step(*args, **options)
    except (ValueError, KeyError, OSError) as error:
        raise NotSent(reason(error)) from None


def owner_file(path, limit):
    """An owner's file, naming the permission that must change when that is the cause."""
    try:
        return regular(path, uid=os.geteuid(), limit=limit)
    except ValueError as error:
        try:
            mode = os.stat(path, follow_symlinks=False).st_mode
        except OSError as missing:
            raise NotSent(f'{path.name}: {reason(missing)}') from None
        if stat.S_ISREG(mode) and mode & 0o022:
            raise NotSent(f'{path.name}: permissions {stat.S_IMODE(mode):04o}, 0600 required') from None
        raise NotSent(f'{path.name}: {reason(error)}') from None
    except OSError as error:
        raise NotSent(f'{path.name}: {reason(error)}') from None


def refusal(error):
    """The owner adapter's own closed reason; never its URL, headers or other text."""
    try:
        code = json.loads(error.read(4096))['error'] if error.code == 409 else ''
    except (ValueError, KeyError, TypeError, OSError):
        code = ''
    return code if re.fullmatch(r'service_[a-z0-9_]{1,72}', str(code)) else 'service_owner_adapter_refused'


def publish(publisher, binding, value, *, seconds=480):
    local(request, value)
    deadline = time.monotonic() + seconds

    sent = False

    def prepare(selected_binding, operation, payload):
        access = selected_binding['access']
        destination = urlsplit(access['owner_url'])
        if (destination.scheme != 'http' or destination.hostname != '127.0.0.1'
                or destination.username or destination.password or destination.path not in ('', '/')
                or destination.query or destination.fragment):
            raise ValueError('service_own_owner_adapter_required')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('service_publication_deadline')
        url = access['owner_url'].rstrip('/') + '/owner/' + quote(access['home_ref'], safe='') + '/' + operation
        token = publisher.private_token(access['owner_token_file'])
        return urllib.request.Request(url, data=json.dumps(payload).encode(),
                    headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}), remaining

    def owner_call(*call):
        # Only what fails before the first request may say that nothing left.
        nonlocal sent
        req, remaining = prepare(*call) if sent else local(prepare, *call)
        sent = True
        try:
            response = urllib.request.build_opener(publisher.NoRedirect).open(req, timeout=remaining)
        except urllib.error.HTTPError as error:
            raise ValueError(refusal(error)) from None
        with response:
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError('service_result_capacity')
            return json.loads(raw)

    original = publisher.owner_request
    publisher.owner_request = owner_call
    try:
        result = owner_call(binding, 'service-deploy', value)
        if result['state'] == 'complete':
            return result  # Exact retained completion, not a new publication.
        if result['state'] != 'publication-required':
            return result  # No polling, resubmission or speculative activation.
        audience = value['audience']
        existing = [e for e in publisher.submitted_state(binding)['entries'] if e.get('id') == value['service']]
        if any(e.get('kind') != 'link' or e.get('url') != result['url']
               or e.get('visibility') != audience['visibility']
               or e.get('application') != {'schema': 'dm.application/v1', 'mode': 'shared'} for e in existing):
            return {**result, 'state': 'publication-conflict', 'error': 'service_existing_app_preserved'}
        args = SimpleNamespace(command='link', id=value['service'], url=result['url'],
                app=True, app_mode='shared', app_capability=None, app_dependency=None,
                title=value['app']['title'], summary=value['app']['summary'],
                decision=value['app']['decision'], visibility=audience['visibility'],
                recipient=audience.get('recipients', []), tribe=audience.get('tribes', []))
        publisher.publish(binding, args)
        entry = next(e for e in publisher.submitted_state(binding)['entries']
                     if e.get('id') == value['service'] and e['visibility'] == audience['visibility'])
        return owner_call(binding, 'service-finalize', {'request': value,
                          'resource': entry['artifact_ref'], 'version': entry['version_ref']})
    finally:
        publisher.owner_request = original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--publisher', type=Path, required=True, help='Existing installed Home publisher home.py')
    parser.add_argument('--binding', type=Path, required=True)
    parser.add_argument('--request', type=Path, required=True)
    args = parser.parse_args()
    def expired(*_):
        raise TimeoutError('service_publication_deadline')
    signal.signal(signal.SIGALRM, expired)
    # Covers a large operator-selected package (gateway fetch, transfer, route)
    # plus the existing publisher's file lock and local I/O.
    signal.alarm(480)
    try:
        owner_file(args.publisher, 256*1024)
        spec = importlib.util.spec_from_file_location('own_home_publisher', args.publisher)
        if spec is None or spec.loader is None:
            raise NotSent('service_existing_publisher_required')
        publisher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(publisher)
        value = local(json.loads, owner_file(args.request, 65536))
        result = publish(publisher, local(publisher.read_binding, args.binding), value)
        print(json.dumps(result))
        if result['state'] != 'complete':
            raise SystemExit(2)
    except NotSent as error:
        print(json.dumps({'state': 'not-sent', 'error': str(error),
                          'action': 'nothing was sent; correct the cause and run it again'}))
        raise SystemExit(3) from None
    except (ValueError, KeyError, OSError, TimeoutError) as error:
        # Only a closed code; never credential-bearing HTTP or provider text.
        print(json.dumps({'state': 'unconfirmed', 'error': reason(error), 'action': 'inspect the retained request; retry the same request only'}))
        raise SystemExit(2) from None


if __name__ == '__main__':
    main()
