"""Own-service deployment through explicit operator capabilities, disabled by default."""
from __future__ import annotations

import base64
import contextlib
import io
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import uuid
from urllib.parse import quote, urlsplit

from ..operation_journal import OPEN_STATES, JournalCapacity, JournalConflict, JournalError, OperationJournal
from ..onboarding_conversation_routes import Routes, LIMIT, configuration as route_configuration
from .policy import validate_audience
from .service_package import (CHUNK, DEFAULT_SERVICE_RECEIPTS, LIMIT_FIELDS, MAX_SERVICE_RECEIPTS,
                              RESERVED, canonical, closed, exact, inspect, limits, path, request,
                              sha, transfer_seconds)
from .service_runtime import receiver, key


MAX_GRANTS = 32
# Bound on reusing a verified positive public forward-auth decision. Owner
# revocation, an audience change or an unpublished App take effect within it;
# a new deployment of the slot takes effect immediately (journal re-read).
ACCESS_CACHE_SECONDS = 5
# Concurrent misses wait at most this long for the shared lookup, then 503.
ACCESS_FLIGHT_WAIT_SECONDS = 15
# Production compatibility: Holodeck's receiving executor is the retained
# 40 MiB build and its receiver carries no limit fields. Keep the gateway
# fetch bound equal to that executor until both sides select archive_bytes.
HOLODECK_ARCHIVE_COMPAT = 40 * 1024**2


def fetch_limits(receiver_value):
    selected = limits(receiver_value)
    if receiver_value.get('service') == 'holodeck' and 'archive_bytes' not in receiver_value:
        selected = dict(selected, archive_bytes=HOLODECK_ARCHIVE_COMPAT)
    return selected
OPERATIONS_PER_SERVICE = DEFAULT_SERVICE_RECEIPTS
MAX_JOURNAL_OPERATIONS = 4096
COMPLETED = frozenset({'completed'})
# Every journal state except 'compensated': closed without being applied.
NOT_REFUSED = COMPLETED | OPEN_STATES


@closed
def configuration(value):
    keys = 'schema state grants receipt_limits' if 'receipt_limits' in value else 'schema state grants'
    exact(value, keys, 'invalid_service_deploy_configuration')
    if value['schema'] != 'dm.home-service-capabilities/v1':
        raise ValueError('invalid_service_deploy_configuration')
    path(value['state'])
    if not isinstance(value['grants'], list) or len(value['grants']) > MAX_GRANTS:
        raise ValueError('service_grant_capacity')
    identities, prefixes, listeners, units, route_states, locations = set(), set(), set(), set(), set(), []
    for g in value['grants']:
        exact(g, 'receiver prefix upstream command route_command routes auth_backend', 'invalid_service_grant')
        c = receiver(g['receiver'])
        if not re.fullmatch(r'/[a-z][a-z0-9-]{0,47}/', g['prefix']) or g['prefix'].strip('/') in RESERVED:
            raise ValueError('service_reserved_prefix')
        # Hostnames, upstreams, ports and transports are operator input only.
        upstream = urlsplit('http://' + g['upstream'])
        auth = urlsplit(g['auth_backend'])
        try:
            address = ipaddress.ip_address(upstream.hostname or '')
            if (not address.is_private or address.is_unspecified or address.is_multicast
                    or upstream.port is None or not 1024 <= upstream.port <= 65535
                    or upstream.netloc != g['upstream']
                    or any(ord(ch) < 33 for ch in g['upstream'] + g['auth_backend'])
                    or upstream.path or upstream.username or upstream.password or upstream.query or upstream.fragment
                    or auth.scheme != 'http' or auth.hostname != '127.0.0.1'
                    or auth.port is None or not 1024 <= auth.port <= 65535
                    or auth.username or auth.password or auth.path or auth.query or auth.fragment):
                raise ValueError
        except ValueError:
            raise ValueError('service_fixed_private_upstream_required') from None
        for command in (g['command'], g['route_command']):
            if (not isinstance(command, list) or not 1 <= len(command) <= 24
                    or any(not isinstance(a, str) or not a or any(ord(ch) < 32 for ch in a) for a in command)):
                raise ValueError('service_fixed_executor_required')
            path(command[0])
        route_configuration(g['routes'])
        for field in ('root', 'code', 'data'):
            candidate = path(c[field])
            if any(machine == c['machine_sha256'] and (
                    candidate.is_relative_to(old) or old.is_relative_to(candidate)) for machine, old in locations):
                raise ValueError('service_capability_storage_collision')
            locations.append((c['machine_sha256'], candidate))
        identity = (c['home'], c['service'])
        prefix = (c['home'], g['prefix'])
        unit = (c['machine_sha256'], c['root'])
        listener = (c['machine_sha256'], c['port'])
        if (identity in identities or prefix in prefixes or unit in units or listener in listeners
                or g['routes']['state'] in route_states):
            raise ValueError('service_capability_collision')
        identities.add(identity)
        prefixes.add(prefix)
        units.add(unit)
        listeners.add(listener)
        route_states.add(g['routes']['state'])
    limits = value.get('receipt_limits', {})
    targets = {key(grant['receiver']) for grant in value['grants']}
    if (not isinstance(limits, dict) or not limits.keys() <= targets
            or any(type(limit) is not int or not DEFAULT_SERVICE_RECEIPTS <= limit <= MAX_SERVICE_RECEIPTS
                   for limit in limits.values())):
        raise ValueError('invalid_service_receipt_limits')
    return value


def grant_matches_recorded(recorded, grant):
    """One added maintenance guard cannot change the frozen service effect.

    Hash reconstruction proves every other declaration byte stayed identical;
    removals, replacements, transport/receiver changes and multiple edits refuse.
    """
    candidates = [grant]
    if any(k in grant['receiver'] for k in LIMIT_FIELDS):
        # Intake limits bound only future package transfer, never the selected
        # running effect: a record made before the operator selected limits
        # remains the same service. Only stripping those fields is accepted.
        candidates.append(dict(grant, receiver={k: v for k, v in grant['receiver'].items()
                                                if k not in LIMIT_FIELDS}))
    for selected in candidates:
        if recorded == sha(canonical(selected)):
            return True
        guards = selected['routes'].get('maintenance', [])
        for index in range(len(guards)):
            routing = dict(selected['routes'], maintenance=guards[:index]+guards[index+1:])
            if recorded == sha(canonical(dict(selected, routes=routing))):
                return True
    return False


def error_code(error):
    """A closed code for the receipt; never exception text or a URL."""
    code = str(error)
    return code if re.fullmatch(r'[a-z][a-z0-9_]{1,79}', code) else 'service_package_unavailable'


def runtime_call_matches(call, grant, value):
    return (isinstance(call, dict) and set(call) == {'grant', 'request'}
            and call['request'] == value and grant_matches_recorded(call['grant'], grant))


class ServiceRoutes(Routes):
    @staticmethod
    def render(request, listener, home_backend):
        name, origin = request['name'], request['origin']
        host = urlsplit(origin).netloc
        if not re.fullmatch(r'[a-z0-9.-]+', host):
            raise ValueError('service_origin_denied')
        prefix, upstream, auth = listener['prefix'], listener['upstream'], listener['auth_backend']
        # Forward-auth is enforced for every request, independent of Node code.
        # Never forward spoofed actor identity or the operator owner credential.
        return (f' # BEGIN home-service:{name}\n'
                + ServiceRoutes.bare_redirect(name, host, prefix) +
                f' @home_service_{name} {{\n  host {host}\n  path {prefix}*\n }}\n'
                f' handle @home_service_{name} {{\n  route {{\n'
                '   header {\n    Cache-Control "private, no-store"\n    defer\n   }\n'
                f'   forward_auth {auth.removeprefix("http://")} {{\n'
                f'    uri /service-access/{name}\n    header_up Host {host}\n'
                '    header_up -Authorization\n    header_up -X-Daimon-Home\n'
                '    header_up X-Daimon-Vpn 0\n   }\n'
                f'   reverse_proxy {upstream} {{\n'
                '    header_up -X-Daimon-Home\n    header_up -X-Daimon-Actor\n'
                '    header_up -X-Daimon-Actor-Kind\n    header_up -X-Daimon-Vpn\n'
                '    header_up -Authorization\n   }\n  }\n }\n'
                f' # END home-service:{name}\n').encode()

    @staticmethod
    def bare_redirect(name, host, prefix):
        """Exact prefix without its trailing slash: 308 to the prefix, query kept.

        It answers before forward-auth and reveals nothing beyond the public
        prefix itself. Only the exact path matches; deeper paths are untouched.
        """
        bare = prefix.rstrip('/')
        return (f' @home_service_{name}_bare {{\n  host {host}\n  path {bare}\n }}\n'
                f' handle @home_service_{name}_bare {{\n  route {{\n'
                f'   @home_service_{name}_bare_query expression {{query}} != ""\n'
                f'   redir @home_service_{name}_bare_query {prefix}?{{query}} 308\n'
                f'   redir * {prefix} 308\n  }}\n }}\n')

    @staticmethod
    def compose(before, request, block, anchor):
        if len(before) > LIMIT:
            raise ValueError('service_route_capacity')
        text = before.decode()
        start, end = '# BEGIN home-service:' + request['name'], '# END home-service:' + request['name']
        lines = text.splitlines(keepends=True)
        starts = [i for i, line in enumerate(lines) if line.strip() == start]
        ends = [i for i, line in enumerate(lines) if line.strip() == end]
        if starts or ends:
            if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
                raise ValueError('service_concurrent_route_preserved')
            current = ''.join(lines[starts[0]:ends[0]+1]).strip().encode()
            if current == block.strip():
                return before
            # Owning reconciliation of exactly one known predecessor: the same
            # generated block without the bare-prefix redirect. Any other
            # difference (hand edits, another upstream/auth) is preserved.
            redirect = ServiceRoutes.bare_redirect(
                request['name'], urlsplit(request['origin']).netloc, request['prefix']).encode()
            if redirect not in block or current != block.replace(redirect, b'', 1).strip():
                raise ValueError('service_concurrent_route_preserved')
            lines[starts[0]:ends[0]+1] = [block.decode()]
            result = ''.join(lines).encode()
            if len(result) > LIMIT:
                raise ValueError('service_route_capacity')
            return result
        # This writer requires a per-service reserved insertion anchor, placed
        # by the gateway owner ahead of catch-all handlers. No speculative parse.
        positions = [i for i, line in enumerate(lines) if line.rstrip('\n') == anchor]
        if len(positions) != 1 or not anchor.endswith(request['name']):
            raise ValueError('service_reserved_route_anchor_required')
        if request['prefix'] in text:
            raise ValueError('service_existing_prefix_preserved')
        lines.insert(positions[0], block.decode())
        result = ''.join(lines).encode()
        if len(result) > LIMIT:
            raise ValueError('service_route_capacity')
        return result


class Deployments:
    def __init__(self, value):
        self.config = configuration(value)
        self.state = path(value['state'])
        self.journal = OperationJournal(self.state)
        # Positive public forward-auth decisions, one entry per slot (at most
        # MAX_GRANTS), each valid for ACCESS_CACHE_SECONDS while the slot's
        # newest journaled operation is unchanged. See decision().
        self.access_cache_seconds = ACCESS_CACHE_SECONDS
        self.clock = time.monotonic
        self._access_lock = threading.Lock()
        self._access_cache = {}
        self._access_flights = {}

    def grant(self, app, home, owner, service):
        current_owner = app.authority.actor(owner.ref)
        matches = [g for g in self.config['grants'] if g['receiver']['home'] == home
                   and g['receiver']['owner'] == owner.ref and g['receiver']['service'] == service]
        if (len(matches) != 1 or app.homes[home]['owner_being_ref'] != owner.ref
                or not current_owner or not current_owner.enabled or current_owner.revision != owner.revision):
            raise ValueError('service_capability_denied')
        return matches[0]

    def execute(self, grant, value, raw=None):
        """Send the closed envelope; a package (bytes or spooled path) is streamed.

        The wire bytes equal canonical(envelope) with the base64 package, but no
        full encoded copy is ever held: memory stays bounded by CHUNK.
        """
        selected = limits(grant['receiver'])
        envelope = dict(schema='dm.home-service-executor/v1', action='apply' if raw is not None else 'observe',
                        capability=sha(canonical(grant['receiver'])), request_id=value['request_id'],
                        digest=value['package']['sha256'], previous=value['previous'], package=None)
        head, tail = canonical(envelope).split(b'"package":null', 1)
        uncertain = {'state': 'uncertain', 'digest': envelope['digest']}

        def send(stdin):
            try:
                with stdin:
                    stdin.write(head + b'"package":')
                    if raw is None:
                        stdin.write(b'null')
                    else:
                        with (open(raw, 'rb') if not isinstance(raw, (bytes, bytearray))
                              else contextlib.nullcontext(io.BytesIO(raw))) as source:
                            stdin.write(b'"')
                            while chunk := source.read(3 * CHUNK // 4):
                                stdin.write(base64.b64encode(chunk))
                            stdin.write(b'"')
                    stdin.write(tail)
            except OSError:
                pass  # A refusing receiver may close early; its reply decides.

        # argv is fixed in the protected operator capability. Owner payloads
        # cannot select a command, destination, UID, port, host profile or limit.
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C',
               'DM_HOME_SERVICE_ARCHIVE_BYTES': str(selected['archive_bytes'])}
        try:
            process = subprocess.Popen(grant['command'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, env=env)
        except (OSError, subprocess.SubprocessError, ValueError):
            return uncertain
        expired = threading.Event()

        def stop():
            expired.set()
            process.kill()
        timer = threading.Timer(100 + transfer_seconds(selected), stop)
        writer = threading.Thread(target=send, args=(process.stdin,), daemon=True)
        timer.start()
        writer.start()
        try:
            stdout = process.stdout.read(16385)
            if len(stdout) > 16384:
                process.kill()
            returncode = process.wait()
            writer.join()
            if expired.is_set() or len(stdout) > 16384:
                return uncertain
            observed = json.loads(stdout)
            if (isinstance(observed, dict) and set(observed) == {'state', 'digest', 'error'}
                    and observed['state'] in {'refused', 'uncertain'}
                    and observed['digest'] == envelope['digest']
                    and isinstance(observed['error'], str)
                    and re.fullmatch(r'[a-z][a-z0-9_]{1,79}', observed['error'])):
                return observed
            if returncode:
                return uncertain
            exact(observed, 'state digest', 'invalid_service_executor_observation')
            if (observed['state'] not in {'absent', 'ready', 'uncertain', 'superseded'}
                    or observed['digest'] != envelope['digest']):
                raise ValueError('invalid_service_executor_observation')
            return observed
        except (OSError, subprocess.SubprocessError, ValueError):
            return uncertain
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()

    def route(self, app, home, grant):
        from .service_routes import declaration
        selected = declaration(grant, app.homes[home]['public_url'])
        call = {'schema': 'dm.home-service-route-call/v1', 'capability': sha(canonical(selected))}
        try:
            result = subprocess.run(grant['route_command'], input=canonical(call), capture_output=True,
                        timeout=185, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'})
            if result.returncode or len(result.stdout) > 16384:
                return {'state': 'unconfirmed'}
            observed = json.loads(result.stdout)
            if observed != {'state': 'complete', 'route_loaded': True}:
                return {'state': 'unconfirmed'}
            return observed
        except (OSError, ValueError, subprocess.SubprocessError):
            return {'state': 'unconfirmed'}

    @staticmethod
    def _audience(app, value):
        validate_audience(value['audience'], known_actor=app.authority.actor,
                          known_tribe=lambda ref: ref in app.authority.tribes())
        if value['audience']['visibility'] == 'vpn':
            raise ValueError('service_vpn_route_unconfigured')

    def deploy(self, app, home, owner, value, *, authorize=lambda: True):
        request(value)
        self._audience(app, value)
        g = self.grant(app, home, owner, value['service'])
        c = g['receiver']
        # A local manifest alone is not a committed package or an ownership proof.
        package = value['package']
        selected = app.registry.version(home=home, resource=package['resource'], version=package['version'])
        if (not selected or selected.get('kind') != 'artifact' or package['file'] not in selected.get('files', [])
                or not any(e['artifact_ref'] == package['resource'] for e in app.publication(home)['entries'])):
            raise ValueError('service_own_committed_package_required')
        with app.locks[home]:
            target = key(c)
            request_key = target + ':' + value['request_id']
            op = self.journal.latest_for_idempotency_key(request_key)
            call = {'grant': sha(canonical(g)), 'request': value}
            if op and not runtime_call_matches(op['intent']['runtime_call'], g, value):
                raise ValueError('service_request_conflict')
            if not op:
                try:
                    op = self.journal.plan(operation='home-service-deploy/v1', target=target,
                        idempotency_key=request_key, intent={'runtime_call': call},
                        expected_precondition={'digest': value['previous']},
                        intended_transition={'digest': package['sha256']},
                        audit_identity={'home': home, 'owner': owner.ref},
                        target_limit=self.config.get('receipt_limits', {}).get(target, OPERATIONS_PER_SERVICE),
                        journal_limit=MAX_JOURNAL_OPERATIONS)
                except JournalCapacity as exc:
                    raise ValueError('service_operation_capacity') from exc
                except JournalConflict:
                    pending = self.journal.open_for_target(target)
                    if not pending:
                        raise
                    # Name the request that holds the slot: its owner retries
                    # that same request; nothing of this one was recorded.
                    return {'state': 'blocked', 'request_id': value['request_id'],
                            'digest': package['sha256'], 'error': 'service_pending_operation',
                            'pending': {'request_id': pending['idempotency_key'].partition(':')[2],
                                        'state': pending['state'], 'error': pending['last_error']}}
                # The journal re-read already closes a cached slot; drop it too.
                self.forget_access(target)
            with self.journal.mutation_lock(op['operation_id']):
                # Another gateway may have dispatched this request while we
                # waited: only the state read under the lock can prove that it
                # was never sent.
                op = self.journal.get(op['operation_id'])
                if op['state'] == 'completed':
                    return {**op['result'], 'retained': True}
                if op['state'] == 'compensated':
                    # Closed without being applied; a correction is a new request.
                    return {**self.refusal(value, 'service_request_not_applied'),
                            **(op['result'] or {}), 'state': 'refused', 'retained': True}
                if op['state'] == 'planned':
                    dispatched = False
                    try:
                        with self.package(app, home, value, c) as raw:
                            if not authorize():
                                raise ValueError('service_owner_revoked')
                            self.journal.advance(op['operation_id'], 'runtime-dispatching')
                            dispatched = True
                            observed = self.execute(g, value, raw)
                    except (ValueError, OSError) as error:
                        if dispatched:
                            raise
                        refused = self.close_refused(op, value, error_code(error))
                        if refused['error'] == 'service_owner_revoked':
                            raise
                        return refused
                    if observed['state'] == 'refused':
                        # The answer to the only dispatch this request ever had:
                        # the receiver refused before recording or changing
                        # anything. After an uncertain dispatch a refusal
                        # proves nothing, so that request stays open (below).
                        return self.close_refused(op, value, observed['error'])
                else:
                    observed = self.execute(g, value)
                    if observed['state'] == 'absent':
                        # Receiving journal/lock proves no dispatch intent.
                        # Same exact request is idempotent at that writer, too.
                        with self.package(app, home, value, c) as raw:
                            if not authorize():
                                raise ValueError('service_owner_revoked')
                            observed = self.execute(g, value, raw)
                if observed['state'] != 'ready':
                    code = observed.get('error', 'service_receiving_unconfirmed')
                    current = self.journal.get(op['operation_id'])
                    self.journal.advance(op['operation_id'], current['state'], last_error=code)
                    return {'state': observed['state'], 'request_id': value['request_id'],
                            'digest': package['sha256'], 'error': code}
                self.journal.advance(op['operation_id'], 'runtime-applied', runtime_observation=observed)
                self._audience(app, value)
                self.grant(app, home, owner, value['service'])
                if not authorize():
                    raise ValueError('service_owner_revoked')
                routed = self.route(app, home, g)
                if routed.get('state') != 'complete':
                    return {'state': 'route-unconfirmed', 'request_id': value['request_id'], 'digest': package['sha256']}
                # Publication is finalized by the same owner's ordinary link/sync.
                return {'state': 'publication-required', 'request_id': value['request_id'],
                        'digest': package['sha256'], 'url': app.homes[home]['public_url'] + g['prefix']}

    @staticmethod
    def refusal(value, code):
        return {'state': 'refused', 'request_id': value['request_id'],
                'digest': value['package']['sha256'], 'error': code}

    def close_refused(self, op, value, code):
        """Close a request that provably changed nothing, keeping its reason."""
        result = self.refusal(value, code)
        self.journal.advance(op['operation_id'], 'compensated', result=result, last_error=code)
        return result

    @contextlib.contextmanager
    def package(self, app, home, value, c):
        """Fetch the committed package to a private spool and verify it there.

        The selected receiver's limits bound the transfer; the archive and its
        members are hashed in bounded chunks and never held in memory.
        """
        selected = fetch_limits(c)
        package = value['package']
        spool = self.state / ('.package-' + uuid.uuid4().hex + '.tar')
        try:
            fd = os.open(spool, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w+b') as stream:
                with app.backends[home].open('/_home/artifact/' + package['resource'] + '/' +
                        package['version'] + '/' + quote(package['file'], safe='/'), timeout=15) as response:
                    if response.headers.get('X-Home-Version') != package['version']:
                        raise ValueError('service_package_delivery_version_mismatch')
                    remaining = selected['archive_bytes'] + 1
                    while remaining and (chunk := response.read(min(CHUNK, remaining))):
                        stream.write(chunk)
                        remaining -= len(chunk)
                stream.flush()
                parsed, _ = inspect(stream, package['sha256'], selected)
            if parsed['service'] != c['service'] or parsed['state_schema'] != c['state_schema']:
                raise ValueError('service_state_or_identity_mismatch')
            yield spool
        finally:
            spool.unlink(missing_ok=True)

    def finalize(self, app, home, owner, payload, *, authorize=lambda: True):
        exact(payload, 'request resource version', 'invalid_service_finalize')
        value = request(payload['request'])
        self._audience(app, value)
        g = self.grant(app, home, owner, value['service'])
        c = g['receiver']
        op = self.journal.latest_for_idempotency_key(key(c)+':'+value['request_id'])
        if (not op or not runtime_call_matches(op['intent']['runtime_call'], g, value)
                or op['state'] not in {'runtime-applied', 'completed'}):
            raise ValueError('service_operation_not_ready')
        current = app.publication(home)
        entry = next((e for e in current['entries'] if e['artifact_ref'] == payload['resource']), None)
        exact_version = app.registry.version(home=home, resource=payload['resource'], version=payload['version'])
        from .registry import immutable_record
        if (not entry or entry.get('version_ref') != payload['version'] or immutable_record(entry) != exact_version
                or entry.get('kind') != 'link' or entry.get('url') != app.homes[home]['public_url'] + g['prefix']
                or entry.get('application') != {'schema': 'dm.application/v1', 'mode': 'shared'}
                or any(entry.get(k) != v for k, v in value['audience'].items())
                or any(entry.get(k) != value['app'][k] for k in ('title', 'summary'))):
            raise ValueError('service_exact_app_publication_required')
        if self.execute(g, value)['state'] != 'ready':
            raise ValueError('service_runtime_unconfirmed')
        if not authorize():
            raise ValueError('service_owner_revoked')
        self.grant(app, home, owner, value['service'])
        result = {'state': 'complete', 'request_id': value['request_id'], 'digest': value['package']['sha256'],
                  'url': entry['url'], 'resource': entry['artifact_ref'], 'version': entry['version_ref']}
        self.journal.advance(op['operation_id'], 'completed', logical_observation={'resource': payload['resource'],
                             'version': payload['version']}, result=result)
        return result

    def login_return(self, home, service_key, forwarded_uri):
        """Return only this capability's local path for browser login recovery."""
        for grant in self.config['grants']:
            if grant['receiver']['home'] == home and 's-' + key(grant['receiver']) == service_key:
                from .service import return_target
                try:
                    selected = return_target(forwarded_uri)
                except ValueError:
                    return grant['prefix']
                return selected if urlsplit(selected).path.startswith(grant['prefix']) else grant['prefix']
        return None

    def access(self, app, home, subject, service_key, *, service=None):
        """Current capability, exact committed App version and live audience required."""
        return self.decision(app, home, subject, service_key, service=service) == 'allow'

    def decision(self, app, home, subject, service_key, *, service=None):
        """'allow', 'deny', or 'unavailable' for a public slot that cannot serve now.

        Access is granted under exactly the same checks as before. The only
        difference is how a refusal is named: when the slot's journaled App
        audience is public, a pending deployment or a transient publication
        lookup failure (registry/backend projection race, backend timeout,
        journal or store error) is 'unavailable' (503), never a sign-in prompt.

        A public slot's positive anonymous decision is reused for at most
        ACCESS_CACHE_SECONDS, and only while the slot's newest journaled
        operation is the same completed one; concurrent misses share a single
        lookup. Denials, 'unavailable' and non-public audiences are never cached.
        """
        for g in self.config['grants']:
            c = g['receiver']
            if (c['home'] != home or 's-' + key(c) != service_key
                    or (service is not None and c['service'] != service)):
                continue
            # The journal is read on every request, so a new deployment's
            # audience counts immediately. A closed refusal changed nothing.
            op = self.journal.latest_for_target(key(c), states=NOT_REFUSED)
            if not op or not grant_matches_recorded(op['intent']['runtime_call']['grant'], g):
                return 'deny'
            audience = op['intent']['runtime_call']['request']['audience']
            public = bool(app.policy.allows(audience, home=home, subject=None))
            if op['state'] != 'completed':
                # While a newer request is pending or uncertain the finalized
                # publication keeps serving, only to whom BOTH audiences allow:
                # code of either release never reaches anyone new.
                served = self.journal.latest_for_target(key(c), states=COMPLETED)
                if served and grant_matches_recorded(served['intent']['runtime_call']['grant'], g):
                    if not app.policy.allows(audience, home=home, subject=subject):
                        return 'deny'
                    op, audience = served, served['intent']['runtime_call']['request']['audience']
                    public = public and bool(app.policy.allows(audience, home=home, subject=None))
            if public and op['state'] == 'completed':
                # An anonymous 'allow' means the journaled and the live entry
                # audiences are both public, which allows any subject too.
                shared = self._public_decision(app, home, g, op, audience)
                if shared == 'allow' or subject is None:
                    return shared
            return self._evaluate(app, home, subject, g, op, audience, public)
        return 'deny'

    def _evaluate(self, app, home, subject, g, op, audience, public):
        c = g['receiver']
        try:
            owner = app.authority.actor(c['owner'])
            if not owner or not owner.enabled:
                return 'deny'
            self.grant(app, home, owner, c['service'])
            if op['state'] != 'completed':
                # A first deployment has nothing to serve until finalized.
                return 'unavailable' if public else 'deny'
            result = op['result']
            # One immediate re-check absorbs the committed-digest/observation
            # race of a concurrent publication sync before answering 503.
            for _ in range(2 if public else 1):
                entry = app.selected(home, result['resource'], 'current', subject)
                if (entry and entry['version_ref'] == result['version']
                        and app.policy.allows(audience, home=home, subject=subject)):
                    return 'allow'
            return 'unavailable' if public else 'deny'
        except (OSError, JournalError, sqlite3.Error):
            if public:
                return 'unavailable'
            raise

    def _public_decision(self, app, home, g, op, audience):
        """Anonymous decision for a completed public slot: cached, then singleflight."""
        target = key(g['receiver'])
        identity = op['operation_id']
        with self._access_lock:
            cached = self._access_cache.get(target)
            if cached and cached[0] == identity and self.clock() < cached[1]:
                return 'allow'
            self._access_cache.pop(target, None)
            flight = self._access_flights.get((target, identity))
            leader = flight is None
            if leader:
                flight = self._access_flights[(target, identity)] = {'done': threading.Event()}
        if not leader:
            if not flight['done'].wait(ACCESS_FLIGHT_WAIT_SECONDS):
                return 'unavailable'
            if 'error' in flight:
                raise flight['error']
            return flight['decision']
        try:
            decision = self._evaluate(app, home, None, g, op, audience, True)
            flight['decision'] = decision
        except BaseException as error:
            flight['error'] = error
            raise
        finally:
            with self._access_lock:
                if flight.get('decision') == 'allow' and self.access_cache_seconds > 0:
                    self._access_cache[target] = (identity, self.clock() + self.access_cache_seconds)
                self._access_flights.pop((target, identity), None)
            flight['done'].set()
        return decision

    def forget_access(self, target=None):
        """Drop cached public decisions (one slot, or all)."""
        with self._access_lock:
            if target is None:
                self._access_cache.clear()
            else:
                self._access_cache.pop(target, None)

