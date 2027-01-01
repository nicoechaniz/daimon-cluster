"""Shared read gateway and separate owner-local publication adapter.

Only the trusted front proxy selects the home/network fence. The owner adapter
is never routed publicly. Artifact metadata becomes authoritative when committed
to the shared Registry, and every delivery checks its serving manifest digest.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack, nullcontext
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import html
import json
import mimetypes
import os
from pathlib import Path
import re
import threading
import urllib.error
import urllib.request
from urllib.parse import parse_qs, quote, unquote, urlsplit, urlencode

from clusterd.auth import hash_token

from .authority import NativeAuthority
from .policy import Policy, validate_audience
from .registry import Registry, projection_digest
from .sessions import COOKIE_MAX_AGE, Sessions
from .styles import StyleConsumer

MAX_MANIFEST = 8 * 1024 * 1024


def validate_config(config, *, credential_uid=None):
    required = {
        "schema",
        "state",
        "binding_source",
        "relationship_store",
        "authority_source",
        "homes",
        "viewer_port",
        "owner_port",
        "content_public_url",
        "content_vpn_url",
    }
    if (
        not isinstance(config, dict)
        or set(config) != required
        or config["schema"] != "dm.resource-access.host/v1"
        or not isinstance(config["homes"], dict)
        or not 0 <= len(config["homes"]) <= 256
    ):
        raise ValueError("invalid_resource_access_configuration")

    def origin(url):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("home_requires_exact_https_origin")
        return parsed.netloc

    origins = {origin(config[key]) for key in ("content_public_url", "content_vpn_url")}
    if len(origins) != 2:
        raise ValueError("isolated_content_origins_required")
    for field in ("state", "binding_source", "relationship_store", "authority_source"):
        if not isinstance(config[field], str) or not Path(config[field]).is_absolute():
            raise ValueError("invalid_home_receiving_path")
    ports = [config[k] for k in ("viewer_port", "owner_port")]
    if (
        any(type(p) is not int or not 1024 <= p <= 65535 for p in ports)
        or len(set(ports)) != 2
    ):
        raise ValueError("separate_home_listener_ports_required")
    for reference, home in config["homes"].items():
        if (
            not isinstance(reference, str)
            or not re.fullmatch("[A-Za-z0-9:_-]{1,128}", reference)
            or not isinstance(home, dict)
            or set(home) - {"artifact_copy", "require_sync_digest"}
            != {
                "name",
                "owner_being_ref",
                "owner_revision",
                "public_url",
                "vpn_url",
                "backend",
                "owner_token_file",
                "gateway_token_file",
                "ring",
            }
            or not isinstance(home["name"], str)
            or not 1 <= len(home["name"]) <= 128
            or not isinstance(home["owner_being_ref"], str)
            or not home["owner_being_ref"]
            or not isinstance(home["owner_revision"], str)
            or not re.fullmatch("[a-f0-9]{64}", home["owner_revision"])
        ):
            raise ValueError("invalid_home_receiving_binding")
        for field in ("public_url", "vpn_url"):
            hostname = origin(home[field])
            if hostname in origins:
                raise ValueError("unique_home_content_origins_required")
            origins.add(hostname)
        for field in ("owner_token_file", "gateway_token_file"):
            if not isinstance(home[field], str) or not Path(home[field]).is_absolute():
                raise ValueError("invalid_home_receiving_path")
            if credential_uid is None:
                private_text(home[field])
            else:
                private_credential(home[field], uid=credential_uid)
        if not isinstance(home["ring"], list) or len(home["ring"]) > 256:
            raise ValueError("invalid_home_ring")
        for peer in home["ring"]:
            if (
                not isinstance(peer, dict)
                or set(peer) != {"name", "url"}
                or not isinstance(peer["name"], str)
            ):
                raise ValueError("invalid_home_ring")
            origin(peer["url"])
        if "require_sync_digest" in home and (type(home["require_sync_digest"]) is not bool
                                               or not home["backend"]):
            raise ValueError("invalid_home_sync_digest_policy")
        Backend(home)
        if "artifact_copy" in home:
            ArtifactCopy(home)
    return config


def private_credential(path, *, uid):
    """Check an operator-selected gateway owner's file without reading its key."""
    import stat
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1024):
            raise ValueError("private_home_credential_required")
    finally:
        os.close(descriptor)


def private_text(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor) as stream:
        import stat

        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size > 1024
        ):
            raise ValueError("private_home_credential_required")
        return stream.read().strip()


class Backend:
    NOT_MODIFIED = object()  # Distinct from every possible JSON200 value.

    def __init__(self, home):
        self.home = home
        # Login-only homes need no artifact broker. An explicit null is an
        # empty publication, never another home's store or an unreachable URL.
        if home["backend"] is None:
            return
        url = urlsplit(home["backend"])
        if (
            url.scheme != "http"
            or url.hostname != "127.0.0.1"
            or url.path not in ("", "/")
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise ValueError("home_backend_must_be_loopback")

    def open(self, path, *, method="GET", byte_range=None, timeout=15, state_digest=None):
        if self.home["backend"] is None:
            raise ValueError("home_artifact_backend_unconfigured")
        headers = {
            "Authorization": "Bearer " + private_text(self.home["gateway_token_file"])
        }
        if state_digest is not None:
            if path != '/_home/state' or method != 'GET' or not re.fullmatch('[a-f0-9]{64}', state_digest):
                raise ValueError('invalid_state_digest_observation')
            headers['If-None-Match'] = '"sha256-' + state_digest + '"'
        if byte_range:
            headers["Range"] = byte_range

        # No redirects: an untrusted backend response must not disclose its key.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *_):
                return None

        request = urllib.request.Request(
            self.home["backend"].rstrip("/") + path, method=method, headers=headers
        )
        return urllib.request.build_opener(NoRedirect).open(request, timeout=timeout)

    @staticmethod
    def _state_response(response):
        data = response.read(MAX_MANIFEST + 1)
        if len(data) > MAX_MANIFEST:
            raise ValueError("home_manifest_too_large")
        return json.loads(data)

    def state(self, *, timeout=15):
        if self.home["backend"] is None:
            return {"schema": 1, "entries": []}
        with self.open("/_home/state", timeout=timeout) as response:
            return self._state_response(response)

    def state_if_changed(self, digest, *, timeout=15):
        """NOT_MODIFIED only after a matching fresh authenticated observation."""
        if self.home["backend"] is None:
            return self.state()
        if not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest):
            raise ValueError('invalid_state_digest_observation')
        try:
            response = self.open('/_home/state', timeout=timeout, state_digest=digest)
        except urllib.error.HTTPError as error:
            with error:
                if error.code != 304:
                    raise
                if error.headers.get_all('ETag', []) != ['"sha256-' + digest + '"']:
                    raise ValueError('invalid_state_digest_observation')
                return self.NOT_MODIFIED
        with response:
            if response.status != 200:
                raise ValueError('invalid_state_observation_status')
            # Old brokers may ignore the condition. Validate their entire body
            # through the same bounds and final registry equality as before.
            return self._state_response(response)


class ArtifactCopy:
    """A fixed read-only selection. The original broker still owns state."""

    def __init__(self, home):
        copy = home["artifact_copy"]
        if (
            not isinstance(copy, dict)
            or set(copy) != {"backend", "editions"}
            or not isinstance(copy["backend"], str)
            or not home["backend"]
            or copy["backend"].rstrip("/") == home["backend"].rstrip("/")
            or not isinstance(copy["editions"], dict)
            or not 1 <= len(copy["editions"]) <= 20000
            or any(
                not isinstance(ref, str) or not re.fullmatch("[a-f0-9]{32}", ref)
                or not isinstance(version, str) or not re.fullmatch("[a-f0-9]{64}", version)
                for ref, version in copy["editions"].items()
            )
        ):
            raise ValueError("invalid_home_artifact_copy")
        self.editions = dict(copy["editions"])
        self.backend = Backend({**home, "backend": copy["backend"]})

    def covers(self, path):
        parts = path.split("/", 5)
        return (
            len(parts) == 6 and parts[:3] == ["", "_home", "artifact"]
            and self.editions.get(parts[3]) == parts[4]
        )


class Application:
    def __init__(self, config, authority, sessions, *, backends=None, passkey_rp_id=None, client_example=False, style_provider=None, auth_origin=None, google_client=None, homemaker_source=None, homemaker_state=None, homemaker_home=None, homemaker_returns=(), miniapp_routes=None, miniapp_receivers=None, cluster_dashboard=None, service_deployments=None, narrator_socket=None):
        self.styles = StyleConsumer(style_provider, authority, config["homes"]) if style_provider else None
        from .launcher import validate_launch_routes
        self.miniapp_routes=validate_launch_routes(miniapp_routes)
        from .applications import receiver_routes
        self.miniapp_receivers=receiver_routes(miniapp_receivers, config["homes"])
        self.sso = None
        self.designs = None
        self.client_example = client_example
        self.narrator_socket = narrator_socket
        self.config, self.homes, self.authority, self.sessions = (
            config,
            config["homes"],
            authority,
            sessions,
        )
        self.service_deployments = None
        if service_deployments is not None:
            from .service_deploy import Deployments
            self.service_deployments = Deployments(service_deployments)
            for grant in self.service_deployments.config['grants']:
                receiving = grant['receiver']
                if self.homes.get(receiving['home'], {}).get('owner_being_ref') != receiving['owner']:
                    raise ValueError('service_capability_owner_mismatch')
        from .fleet import Fleet
        self.cluster_dashboard = Fleet(cluster_dashboard) if cluster_dashboard else None
        if self.cluster_dashboard and self.cluster_dashboard.config['home'] not in self.homes:
            raise ValueError('cluster_dashboard_home_unregistered')
        self.registry = Registry(sessions)
        self.policy = Policy(
            actor=authority.actor,
            paired_human=authority.paired_human,
            tribe_member=authority.tribe_member,
        )
        self.backends = backends or {
            ref: Backend(home) for ref, home in self.homes.items()
        }
        self.artifact_copies = {
            ref: ArtifactCopy(home) for ref, home in self.homes.items() if "artifact_copy" in home
        }
        for reference, home in self.homes.items():
            self.registry.bind_home(reference, home["owner_being_ref"])
            if "owner_token_file" in home:
                self.sessions.register_owner(
                    home=reference,
                    actor=home["owner_being_ref"],
                    revision=home["owner_revision"],
                    token=private_text(home["owner_token_file"]),
                )
        self.locks = {ref: threading.RLock() for ref in self.homes}
        self.passkeys = None
        if passkey_rp_id:
            from .passkeys import Passkeys
            self.passkeys = Passkeys(self, passkey_rp_id)
        if auth_origin:
            from .login import Login, Google
            self.sso = Login(self, auth_origin, Google(google_client) if google_client else None)
        elif google_client:
            raise ValueError('google_requires_shared_login')
        if homemaker_home is not None and (
                homemaker_home not in self.homes or not (homemaker_source and homemaker_state)):
            raise ValueError('invalid_canonical_homemaker_home')
        self.homemaker_home = homemaker_home
        self.homemaker_returns = tuple(dict.fromkeys(
            ([h['public_url'] + '/' for h in self.homes.values()] if homemaker_home else []) + list(homemaker_returns)))
        for destination in self.homemaker_returns:
            parsed = urlsplit(destination)
            if (parsed.scheme != 'https' or parsed.username or parsed.password or
                    parsed.netloc not in {urlsplit(h['public_url']).netloc for h in self.homes.values()} or
                    any(ord(c) < 33 or c == '\\' for c in destination)):
                raise ValueError('invalid_homemaker_return')
        if homemaker_source or homemaker_state:
            if not (homemaker_source and homemaker_state) or style_provider:
                raise ValueError('one_canonical_homemaker_required')
            from .homemaker import Homemaker
            self.designs = Homemaker(self, homemaker_source, homemaker_state)
            self.styles = StyleConsumer(self.designs, authority, self.homes)

    def identity(self, token, home, origin):
        row = self.sessions.resolve(token, home=home, origin=origin)
        return self.policy.current(row["actor"], row["revision"]) if row else None

    def open_artifact(self, home, path, *, method, byte_range):
        # Both callers validate the actor, exact version and file before reaching
        # this data-plane selection. State sync and package reads use the writer.
        copy = self.artifact_copies.get(home)
        backend = copy.backend if copy and copy.covers(path) else self.backends[home]
        return backend.open(path, method=method, byte_range=byte_range)

    def publication(self, home, *, timeout=None):
        backend = self.backends[home]
        digest = self.registry.committed_digest(home)
        conditional = getattr(backend, 'state_if_changed', None)
        if digest is not None and callable(conditional):
            observed = conditional(digest, **({} if timeout is None else {'timeout': timeout}))
            # Re-read the committed row AFTER the remote observation. A concurrent
            # sync/withdrawal must not give the earlier projection a success.
            committed = (self.registry.current_if_digest(home, digest) if observed is Backend.NOT_MODIFIED
                         else self.registry.current(home, observed_state=observed))
        else:
            observed = backend.state() if timeout is None else backend.state(timeout=timeout)
            committed = self.registry.current(home, observed_state=observed)
        return (
            committed["state"]
            if committed and committed["owner"] == self.homes[home]["owner_being_ref"]
            else {"schema": 1, "entries": []}
        )

    def entries(self, home, subject, vpn=False, *, timeout=None):
        return [
            e
            for e in self.publication(home, timeout=timeout)["entries"]
            if self.policy.allows(e, home=home, subject=subject, dedicated_vpn=vpn)
        ]

    def named(self, home, name, subject, vpn=False):
        """Reference of the newest readable work published under one id."""
        if not re.fullmatch("[a-z0-9][a-z0-9-]{0,63}", name):
            raise ValueError("invalid_work_name")
        readable = [
            e for e in self.publication(home)["entries"]
            if e["id"] == name
            and self.policy.allows(e, home=home, subject=subject, dedicated_vpn=vpn)
        ]
        return max(readable, key=lambda e: e.get("updated_at", ""))["artifact_ref"] if readable else None

    def selected(self, home, reference, version, subject, vpn=False):
        # Select the requested resource before evaluating policy. Evaluating
        # every unrelated publication repeats current-authority verification and
        # can exhaust a bounded model-admission call without changing its scope.
        for current in self.publication(home)["entries"]:
            if current["artifact_ref"] != reference:
                continue
            if not self.policy.allows(current, home=home, subject=subject, dedicated_vpn=vpn):
                return None
            if version == "current":
                return current
            selected = self.registry.version(
                home=home, resource=reference, version=version
            )
            if selected and self.policy.allows(
                selected, home=home, subject=subject, dedicated_vpn=vpn
            ):
                return selected
        return None

    def review_home(self, reference):
        registered = self.registry.resource_owner(reference)
        if not registered:
            return None
        home = registered["home"]
        configured = self.homes.get(home)
        if configured and configured["owner_being_ref"] == registered["owner"]:
            return home
        return None

    def owner(self, home, token, operation, payload):
        if home not in self.homes or not token:
            raise ValueError("home_owner_denied")
        receiving = self.homes[home]
        if not hmac.compare_digest(token, private_text(receiving["owner_token_file"])):
            raise ValueError("home_owner_denied")
        owner = self.authority.actor(receiving["owner_being_ref"])
        if (
            not owner
            or owner.kind != "being"
            or not owner.enabled
            or not self.sessions.owner(
                token, home=home, subject=owner,
                binding_revision=receiving.get("owner_revision"),
            )
        ):
            raise ValueError("home_owner_binding_unavailable")
        if operation in ('style-baseline', 'style-default', 'style-selection', 'style-select', 'style-recipe'):
            if not self.designs:
                raise ValueError('homemaker_unavailable')
            if operation == 'style-baseline':
                if set(payload) != {'variant'}:
                    raise ValueError('invalid_design_request')
                self.designs.variant(payload['variant'])
                return self.designs.authority.editor_default(owner.ref,
                    owner={'kind':'being','ref':owner.ref},identifier=payload['variant'])
            if operation in ('style-selection','style-select'):
                return self.designs.selection_native(home,owner,payload,write=operation=='style-select')
            if operation == 'style-recipe':
                return self.designs.recipe_native(owner,payload)
            return self.designs.save_native(home, owner, payload)
        if operation == 'sign-in-help':
            # Who was let into this home by an operator, for its own daimon.
            if payload or not self.sso:
                raise ValueError('invalid_sign_in_help_request')
            from .invitations import entries
            return {'schema': 'dm.home-sign-in-help/v1', 'entries': entries(self, home)}
        if operation == "validate-audience":
            # One authenticated request reads the current signed actor catalog
            # once. Never retain this snapshot between publication requests.
            actors = self.authority.actors()
            validate_audience(
                payload,
                known_actor=actors.get,
                known_tribe=lambda ref: ref in self.authority.tribes(),
            )
            return {"status": "valid"}
        if operation in ('service-deploy', 'service-finalize'):
            if self.service_deployments is None:
                raise ValueError('service_deployment_unconfigured')
            def still_authorized():
                current = self.authority.actor(owner.ref)
                return bool(current and current.enabled and current.revision == owner.revision
                            and self.sessions.owner(token, home=home, subject=current,
                                binding_revision=receiving.get('owner_revision')))
            if operation == 'service-deploy':
                return self.service_deployments.deploy(self, home, owner, payload, authorize=still_authorized)
            with self.locks[home]:
                return self.service_deployments.finalize(self, home, owner, payload, authorize=still_authorized)
        if operation == 'check-service-access':
            # A trusted owner may inspect the existing service decision for a
            # current actor. This issues no reader/browser session or grant.
            if (not isinstance(payload, dict) or set(payload) != {'actor_ref', 'service_key'}
                    or not isinstance(payload['actor_ref'], str) or not 1 <= len(payload['actor_ref']) <= 256
                    or not isinstance(payload['service_key'], str)
                    or not re.fullmatch('s-[a-f0-9]{24}', payload['service_key'])):
                raise ValueError('invalid_service_access_scope')
            if self.service_deployments is None:
                raise ValueError('service_deployment_unconfigured')
            actor = self.authority.actor(payload['actor_ref'])
            allowed = bool(actor and actor.enabled and self.service_deployments.access(
                self, home, actor, payload['service_key']))
            return {'schema': 'dm.home-service-access/v1', **payload, 'allowed': allowed}
        if operation == 'check-review-access':
            # Owner-local read-only decision for a trusted application's
            # verified participant. No reader session, content lease or model
            # bytes are minted on behalf of that actor.
            if (not isinstance(payload, dict) or set(payload) != {'actor_ref', 'resource', 'version'}
                    or not isinstance(payload['actor_ref'], str) or not 1 <= len(payload['actor_ref']) <= 256
                    or not isinstance(payload['resource'], str) or not re.fullmatch('[a-f0-9]{32}', payload['resource'])
                    or not isinstance(payload['version'], str) or not re.fullmatch('[a-f0-9]{64}', payload['version'])):
                raise ValueError('invalid_review_access_scope')
            reference, version = payload['resource'], payload['version']
            source = self.review_home(reference)
            # A foreign decision is scoped to editions already readable by
            # this operator. It cannot probe somebody else's protected work.
            visible_to_operator = source and (
                source == home or self.selected(source, reference, version, owner, False)
            )
            reader = self.authority.actor(payload['actor_ref']) if visible_to_operator else None
            allowed = bool(reader and reader.enabled and self.selected(
                source, reference, version, reader, False))
            return {'schema': 'dm.review-access/v1', **payload, 'allowed': allowed}
        if operation == 'check-review-ownership':
            # Catalog selection uses ownership of retained metadata. A
            # visitor still needs separately authorized access to the bytes.
            if (not isinstance(payload, dict) or set(payload) != {'actor_ref', 'editions'}
                    or payload['actor_ref'] != owner.ref or not isinstance(payload['editions'], list)
                    or not 1 <= len(payload['editions']) <= 16):
                raise ValueError('invalid_review_ownership_scope')
            requested = set()
            for item in payload['editions']:
                if (not isinstance(item, dict) or set(item) != {'resource', 'version'}
                        or not isinstance(item['resource'], str) or not re.fullmatch('[a-f0-9]{32}', item['resource'])
                        or not isinstance(item['version'], str) or not re.fullmatch('[a-f0-9]{64}', item['version'])):
                    raise ValueError('invalid_review_ownership_scope')
                requested.add((item['resource'], item['version']))
            if len(requested) != len(payload['editions']):
                raise ValueError('duplicate_review_ownership_selection')
            # publication() checks the current serving projection against
            # the registry and its immutable Home/owner binding. A version
            # retained only in historical registry evidence may be retired.
            current = {entry['artifact_ref']: entry for entry in self.publication(home)['entries']}
            owned = []
            for item in payload['editions']:
                entry = current.get(item['resource'])
                version = item['version']
                if entry and (entry['version_ref'] == version or
                              any(v['version_ref'] == version for v in entry.get('versions', ()))):
                    owned.append(item)
            return {'schema': 'dm.review-ownership/v1', 'actor_ref': owner.ref, 'owned': owned}
        if operation == 'check-holodeck-review-ownership':
            if (not isinstance(payload, dict) or set(payload) != {'actor_ref', 'service_key', 'resource', 'version'}
                    or not all(isinstance(payload[key], str) for key in payload)
                    or not re.fullmatch(r'dm:being:v1:[A-Za-z0-9_-]{43}', payload['actor_ref'])
                    or not re.fullmatch(r's-[a-f0-9]{24}', payload['service_key'])
                    or not re.fullmatch(r'[a-f0-9]{32}', payload['resource'])
                    or not re.fullmatch(r'[a-f0-9]{64}', payload['version'])):
                raise ValueError('invalid_holodeck_review_ownership_scope')
            actor = self.authority.actor(payload['actor_ref'])
            owned = False
            if (actor and actor.kind == 'being' and actor.enabled and self.service_deployments
                    and self.service_deployments.access(self, home, actor, payload['service_key'], service='holodeck')):
                registered = self.registry.resource_owner(payload['resource'])
                if registered and registered['owner'] == actor.ref:
                    source_home = registered['home']
                    for entry in self.publication(source_home)['entries']:
                        if entry['artifact_ref'] != payload['resource']:
                            continue
                        version = payload['version']
                        owned = entry['version_ref'] == version or any(
                            item['version_ref'] == version for item in entry.get('versions', ()))
                        break
            return {'schema': 'dm.holodeck-review-ownership/v1', **payload, 'owned': owned}
        if operation == "sync":
            if not isinstance(payload, dict) or set(payload) - {"expected_digest"}:
                raise ValueError("home_sync_takes_no_manifest_from_client")
            expected = payload.get("expected_digest")
            if "expected_digest" in payload or receiving.get("require_sync_digest"):
                if not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
                    raise ValueError("home_sync_digest_required")
            with self.locks[home]:
                revision = self.registry.revision(home)
                state = self.backends[home].state()
                if expected is not None and not hmac.compare_digest(projection_digest(state), expected):
                    raise ValueError("home_sync_wrong_store")
                actors = self.authority.actors()
                return self.registry.register(
                    home=home,
                    owner=owner.ref,
                    state=state,
                    expected_revision=revision,
                    known_actor=actors.get,
                    known_tribe=lambda ref: ref in self.authority.tribes(),
                )
        if operation == "human-endpoint":
            if not isinstance(payload, dict) or payload:
                raise ValueError("human_endpoint_takes_no_selector")
            human = self.authority.actor(self.authority.paired_human(home))
            if not human or human.kind != "human" or not human.enabled:
                raise ValueError("home_pairing_unavailable")
            # Reuse the current access pairing and registered receiving routes.
            # Provider-human refs are not native Matrix membership/identity,
            # and configuration is neither delivery nor human presence.
            return {
                "schema": "dm.human-endpoint/v1",
                "scope": "/human",
                "source": "shared-resource-access-pairing",
                "home_ref": home,
                "owner_being_ref": owner.ref,
                "human": {"ref": human.ref, "kind": human.kind,
                          "name": human.name, "revision": human.revision},
                "applications": [
                    {"capability": capability, "url": url, "state": "configured"}
                    for capability, url in sorted(self.miniapp_receivers.get(home, {}).items())
                ],
                "route_state": "configured" if self.miniapp_receivers.get(home) else "unconfigured",
                "human_presence": "not-observed",
                "delivery": "not-requested",
                "native_membership": "not-implied",
            }
        if operation == "targets":
            if payload:
                raise ValueError("invalid_home_owner_request")
            return {
                "actors": [
                    {"ref": a.ref, "kind": a.kind, "name": a.name}
                    for a in self.authority.actors().values()
                ],
                "tribes": list(self.authority.tribes()),
                "homes": [
                    {"ref": ref, "name": h["name"], "public_url": h["public_url"]}
                    for ref, h in self.homes.items()
                ],
            }
        if operation == "reader-session":
            if set(payload) != {"origin"}:
                raise ValueError("invalid_home_reader_request")
            targets = [
                ref
                for ref, h in self.homes.items()
                if payload["origin"] in (h["public_url"], h["vpn_url"])
            ]
            if len(targets) != 1:
                raise ValueError("unknown_home_reader_target")
            return {
                "credential": self.sessions.issue(
                    home=targets[0], origin=payload["origin"], subject=owner
                )
            }
        if operation == "entry-link":
            if set(payload) not in ({"return"}, {"return", "ttl"}):
                raise ValueError("invalid_home_entry_link")
            destination = return_target(payload["return"])
            pair = self.authority.actor(self.authority.paired_human(home))
            if not pair or pair.kind != "human" or not pair.enabled:
                raise ValueError("home_pairing_unavailable")
            origin = self.homes[home]["public_url"]
            request, proof = self.sessions.request(home=home, origin=origin,
                ttl=payload.get("ttl", 7 * 86400))
            self.sessions.approve(home=home, code=request["code"], subject=pair)
            return {"schema": "dm.home-entry-link/v1", "expires_at": request["expires_at"],
                "url": origin + "/access/entry#" + urlencode({
                    "code": request["code"], "proof": proof, "return": destination})}
        if operation == "approve-browser":
            if set(payload) != {"home", "code"} or (payload["home"] not in self.homes and
                    not (self.sso and payload['home']==self.sso.context)):
                raise ValueError("invalid_home_browser_approval")
            pair = self.authority.actor(self.authority.paired_human(home))
            if not pair or pair.kind != "human":
                raise ValueError("home_pairing_unavailable")
            # The credential of a pair can prove only its own human identity,
            # even when that browser is visiting a different owner's home.
            self.sessions.approve(
                home=payload["home"], code=payload["code"], subject=pair
            )
            return {"status": "approved"}
        if operation == "tribe-readers":
            if set(payload) != {
                "tribe",
                "expected_revision",
                "readers",
                "revoked",
                "expires_at_ms",
            }:
                raise ValueError("invalid_home_reader_roster")
            tribe = self.authority.tribes().get(payload["tribe"])
            if not tribe or tribe["founder_principal_id"] != owner.ref:
                raise ValueError("home_roster_founder_required")

            def known_human(ref):
                actor = self.authority.actor(ref)
                return actor and actor.enabled and actor.kind == "human"

            return self.registry.roster(
                tribe=payload["tribe"],
                founder=owner.ref,
                expected_revision=payload["expected_revision"],
                known_human=known_human,
                document={
                    k: payload[k] for k in ("readers", "revoked", "expires_at_ms")
                },
            )
        raise ValueError("unknown_home_owner_operation")


def audience_view(entry, home):
    """Already-authorized visitor projection: no recipients, local paths or history."""
    reference = entry["artifact_ref"]
    url = (
        entry["url"]
        if entry["kind"] == "link"
        else "/works/" + reference + "/current/" + quote(entry["entrypoint"])
    )
    return {
        **{
            k: entry[k]
            for k in (
                "id",
                "title",
                "summary",
                "kind",
                "revision",
                "version_ref",
                "updated_at",
                "visibility",
            )
            if k in entry
        },
        "resource_ref": "dm:resource:v1:" + reference,
        "url": url,
        "preview_url": "/view/" + reference if entry["kind"] == "artifact" else None,
        # Projection runs only after entries() has applied the reader policy.
        # A fixed-file marker is discovery, never a new content-read grant.
        "model_review": entry["kind"] == "artifact"
        and {"gallery.json", "review-live.json"}.issubset(entry.get("files", []))
        and entry.get("entrypoint", "").endswith(".html"),
    }


def return_target(value):
    """Presentation-only same-origin return; never an arbitrary redirect URL."""
    if (not isinstance(value, str) or len(value) > 2048 or not value.startswith('/')
        or value.startswith('//') or unquote(value).startswith('//')
        or '\\' in unquote(value) or any(ord(c) < 32 for c in unquote(value))
        or urlsplit(value).netloc or urlsplit(value).scheme):
        raise ValueError('invalid_home_return')
    return value


def auth_controls(subject, vpn, passkeys, return_path='/', shared_login=False):
    if subject:
        controls = '<form method="post" action="/access/logout"><button>Sign out</button></form>'
        if passkeys and subject.kind == 'human' and not vpn:
            controls = '<a href="/access/keys">Access keys</a>' + controls
        return controls, ''
    code_url = '/access?' + urlencode({'return': return_target(return_path)})
    if shared_login and not vpn:
        return ('<button id="passkey-action" type="button" data-mode="sso">Sign in</button>',
                '<script src="/access-client.js" defer></script><script src="/passkeys.js" defer></script>')
    if passkeys and not vpn:
        return ('<button id="passkey-action" type="button" data-mode="login" '
                'data-reload="true">Sign in</button><a data-code-login href="' +
                html.escape(code_url, quote=True) + '">Use a code</a>',
                '<script src="/access-client.js" defer></script><script src="/passkeys.js" defer></script>')
    return '<a href="' + html.escape(code_url, quote=True) + '">Sign in</a>', ''


def render(home, works, subject, vpn, *, signed_out=False, passkeys=False, key_revoked=False, return_path='/', shared_login=False):
    esc = html.escape
    cards = "".join(
        "<article><small>"
        + esc(e.get("visibility", ""))
        + "</small><h2>"
        + esc(e["title"])
        + "</h2><p>"
        + esc(e["summary"])
        + '</p><a href="'
        + esc(e["preview_url"] or e["url"], quote=True)
        + '">Explore ↗</a></article>'
        for e in reversed(works)
    )
    rings = "".join(
        '<a href="' + esc(r["url"], quote=True) + '">' + esc(r["name"]) + "</a>"
        for r in home.get("ring", [])
    )
    scope = (
        ("Signed in as " + subject.name)
        if subject
        else ("Dedicated VPN" if vpn else "Public view")
    )
    auth, script = auth_controls(subject, vpn, passkeys, return_path, shared_login)
    notice = (
        '<p role="status">You’re signed out. Only work available without your '
        'personal access is shown.</p>'
        if signed_out and not subject
        else ''
    )
    if key_revoked:
        notice = '<p role="status">Access key revoked. Sessions opened with it are closed.</p>'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(home["name"])} · Home</title><link rel="stylesheet" href="/home.css"><script src="/home-style.js" defer></script>{script}</head><body><main><nav><span>DAIMON MATRIX</span>{auth}</nav>{notice}<p id="passkey-status" role="status" aria-live="polite"></p><header><svg viewBox="0 0 88 48" aria-hidden="true"><ellipse cx="44" cy="24" rx="41" ry="17"/><ellipse cx="44" cy="24" rx="22" ry="22"/><circle cx="44" cy="24" r="4"/></svg><small>{esc(scope)}</small><h1>{esc(home["name"])}</h1><p>A shared starting place for ideas, experiments and things we make.</p><a href="{esc(home["vpn_url"], quote=True)}">Dedicated VPN space ↗</a></header><section class="works">{cards or "<p>Room for what comes next. Selected work will appear here as it is shared.</p>"}</section><nav class="ring" aria-label="Tribe web-ring">{rings}</nav><footer>Only work selected for your current access is shown. This page does not indicate current daimon activity.</footer></main></body></html>'''.encode()


WORK_SANDBOX = ("allow-scripts allow-same-origin allow-forms allow-popups "
                "allow-popups-to-escape-sandbox allow-downloads allow-modals allow-pointer-lock")
# A work runs on its own origin: ordinary web code, libraries from the web and
# its own storage. It never shares an origin with a Home or with another work.
WORK_CSP = ("default-src 'self' https: data: blob:; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https: blob:; "
            "style-src 'self' 'unsafe-inline' https:; "
            "connect-src 'self' https: wss: blob: data:; worker-src 'self' blob:; "
            "frame-src https:; form-action 'self'; base-uri 'self'")


def work_origin(app, home, resource, vpn):
    """Own browser origin of one published work, stable across its editions.

    Browser permissions (microphone, camera, storage) follow the origin, so a
    person approves a work once and no work can read another's grants.
    """
    import hashlib
    base = urlsplit(app.config["content_vpn_url" if vpn else "content_public_url"].rstrip("/"))
    label = hashlib.sha256((home + "\n" + resource).encode()).hexdigest()[:16]
    return base.scheme + "://w-" + label + "." + base.netloc


def work_host_origin(app, host):
    """The work origin a request Host names, or None."""
    first, dot, rest = host.partition(".")
    if not dot or not re.fullmatch("w-[a-f0-9]{16}", first):
        return None
    for key in ("content_public_url", "content_vpn_url"):
        base = urlsplit(app.config.get(key) or "")
        if base.netloc and rest == base.netloc:
            return base.scheme + "://" + host
    return None


def artifact_context(app, home, reference, version, subject, vpn, *, origin, parent_token, parent_home=None, selection=None):
    """Existing isolated reader context, shared by preview and trusted apps."""
    selected = selection if selection is not None else app.selected(home, reference, version, subject, vpn)
    if not selected or selected["kind"] != "artifact":
        raise ValueError("preview_denied")
    content_origin = work_origin(app, home, reference, vpn)
    child = app.sessions.content_read(
        home=home,
        origin=origin,
        content_origin=content_origin,
        resource=reference,
        version=selected["version_ref"],
        subject=subject,
        parent_token=parent_token,
        parent_home=parent_home,
    )
    prefix = content_origin + "/r/" + child + "/"
    source = prefix + quote(selected["entrypoint"])
    return selected, content_origin, prefix, source


def review_source(app, home, reference, version, subject, vpn, *, origin, parent_token):
    """Ephemeral pinned renderer descriptor; never an additional access grant."""
    if not re.fullmatch('[a-f0-9]{32}', reference) or not re.fullmatch('[a-f0-9]{64}', version):
        raise ValueError('immutable_review_source_required')
    # Check eligibility before minting a child context. The ordinary policy
    # checks current and historical audiences for this exact visitor/version.
    source_home = app.review_home(reference)
    if source_home is None or (source_home != home and subject is None):
        raise ValueError('review_source_unavailable')
    source_vpn = vpn and source_home == home
    selected = app.selected(source_home, reference, version, subject, source_vpn)
    if (not selected or selected['kind'] != 'artifact'
            or not selected['entrypoint'].endswith('.html')
            or not {'review-live.json', 'gallery.json'}.issubset(selected['files'])):
        raise ValueError('review_source_unavailable')
    selected, content_origin, _, source = artifact_context(
        app, source_home, reference, version, subject, source_vpn, origin=origin,
        parent_token=parent_token, parent_home=home, selection=selected)
    return {'schema': 'dm.home-review-source/v1', 'resource': reference,
            'version': selected['version_ref'], 'content_origin': content_origin,
            'frame': {'src': source, 'sandbox': 'allow-scripts'},
            'hydration': {'manifest': 'review-live.json', 'gallery': 'gallery.json'},
            'adapter_handshake': 'required'}


def review_asset(app, home, reference, version, ticket, filename, subject, vpn, *, origin, parent_token):
    """Read only hydration JSON through the exact issued frame context."""
    if filename == "review-live.json":
        limit = 16 * 1024
    elif filename == "scene-index.json":
        limit = 256 * 1024
    elif filename == "gallery.json" or re.fullmatch(r"scene-[0-9]{3}\.json", filename):
        limit = 25 * 1024 * 1024
    else:
        raise ValueError("review_asset_unavailable")
    source = app.review_home(reference)
    if source is None:
        raise ValueError("review_asset_unavailable")
    source_vpn = vpn and source == home
    row = app.sessions.resolve_content(ticket, content_origin=work_origin(app, source, reference, source_vpn))
    if not row or (row["home"], row["resource"], row["version"]) != (source, reference, version):
        raise ValueError("review_asset_unavailable")
    if row["parent"]:
        if (
            not subject or not parent_token
            or not hmac.compare_digest(row["parent"], hash_token(parent_token))
            or (row["parent_home"], row["parent_origin"]) != (home, origin)
            or (row["actor"], row["revision"]) != (subject.ref, subject.revision)
        ):
            raise ValueError("review_asset_unavailable")
    elif subject or source != home:
        raise ValueError("review_asset_unavailable")
    selected = app.selected(source, reference, version, subject, source_vpn)
    if not selected or selected["kind"] != "artifact" or filename not in selected["files"]:
        raise ValueError("review_asset_unavailable")
    with app.backends[source].open(f"/_home/artifact/{reference}/{version}/{filename}") as response:
        if response.status != 200 or response.headers.get("X-Home-Version") != version:
            raise ValueError("review_asset_unavailable")
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("review_asset_too_large")
    return body


PERMISSIONS = ("microphone", "camera")


def work_allow(selected):
    """Iframe delegation for one edition: declared devices only."""
    return "; ".join(["autoplay", "fullscreen", "clipboard-write"] + permissions(selected))


def content_policy(selected):
    declared = permissions(selected) if selected else []
    return ", ".join(["publickey-credentials-create=()", "publickey-credentials-get=()", "fullscreen=(self)"]
                     + [p + ("=(self)" if p in declared else "=()") for p in PERMISSIONS])


def permissions(selected):
    """Device permissions this exact edition declared when it was published."""
    value = selected.get("permissions", [])
    return [p for p in PERMISSIONS if isinstance(value, list) and p in value]


def device_head(selected):
    if "microphone" not in permissions(selected):
        return ""
    return '<link rel="stylesheet" href="/work-mic.css"><script src="/work-mic.js" defer></script>'


def preview(app, home, reference, version, subject, vpn, *, origin, parent_token, display_mode="details", selection=None):
    if display_mode not in ("details", "work"):
        raise ValueError("invalid_display_mode")
    from .build_label import digest, stamp
    assets = Path(__file__).parent / 'assets'
    build = digest([Path(__file__)] + [assets / n for n in ('work-view.js','work-live-review.js','work-annotations.js','work-annotations.css','work-narration.js','work-narration.css','work-mic.js','work-mic.css','work-mic-worklet.js','home.css')])
    selected, content_origin, prefix, source = artifact_context(
        app, home, reference, version, subject, vpn, origin=origin, parent_token=parent_token, selection=selection)
    current = next(
        e for e in app.entries(home, subject, vpn) if e["artifact_ref"] == reference
    )
    from .narration import markup
    narration_head, narration_bar = markup(app, selected)
    esc = html.escape
    mime = mimetypes.guess_type(selected["entrypoint"])[0] or "application/octet-stream"
    if mime.startswith("image/") and mime != "image/svg+xml":
        display = (
            '<img class="media" src="'
            + esc(source, quote=True)
            + '" alt="'
            + esc(selected["title"], quote=True)
            + '">'
        )
    elif mime.startswith("audio/") or mime.startswith("video/"):
        tag = mime.split("/")[0]
        display = (
            "<"
            + tag
            + ' class="media" controls preload="metadata" src="'
            + esc(source, quote=True)
            + '"></'
            + tag
            + ">"
        )
    else:
        display = (
            '<iframe class="preview" sandbox="' + WORK_SANDBOX + '" allow="'
            + esc(work_allow(selected), quote=True)
            + '" src="'
            + esc(source, quote=True)
            + '" title="'
            + esc(selected["title"], quote=True)
            + '"></iframe>'
        )
    if display_mode == "work":
        if display.startswith('<iframe '):
            display = display.replace(' src="', ' data-src="', 1)
            media_files = [name for name in selected["files"] if re.fullmatch(r"media/[a-f0-9]{64}\.[a-z0-9]{1,8}", name)]
            download_root = "/works/" + reference + "/" + selected["version_ref"] + "/"
            if permissions(selected) and display.startswith('<iframe '):
                # The work asks the browser for its declared devices itself; the
                # viewer only bridges works built on the HomeAudio channel.
                display = display.replace('<iframe ', '<iframe data-permissions="' + " ".join(permissions(selected))
                                          + '" data-resource="' + reference + '" ', 1)
            display = display.replace('<iframe ', '<iframe data-live-review="' + ('current' if version == 'current' else 'pinned') + '" ', 1)
            display = display.replace('<iframe ', '<iframe data-download-root="' + esc(download_root, quote=True) + '" data-download-files="' + esc(json.dumps(media_files), quote=True) + '" ', 1)
        return stamp(f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(selected["title"])} · {esc(app.homes[home]["name"])}</title><link rel="stylesheet" href="/home.css"><script src="/home-style.js" defer></script><script src="/work-live-review.js" defer></script><script src="/work-view.js" defer></script><script src="/work-annotations.js" defer></script>{narration_head}{device_head(selected)}</head><body class="work-view">{narration_bar}{display}</body></html>'''.encode(), build, overlay=display_mode == 'work', content_revision=selected['version_ref'])
    versions = ['<li><a href="/view/' + reference + '">Current version</a></li>']
    for previous in reversed(current.get("versions", [])):
        if app.policy.allows(previous, home=home, subject=subject, dedicated_vpn=vpn):
            versions.append(
                '<li><a href="/view/'
                + reference
                + "?version="
                + previous["version_ref"]
                + '">'
                + esc(previous.get("updated_at", "Earlier version"))
                + "</a></li>"
            )
    files = "".join(
        '<li><a download href="'
        + prefix
        + quote(filename)
        + '">'
        + esc(filename)
        + "</a></li>"
        for filename in selected["files"]
    )
    auth, script = auth_controls(subject, vpn, bool(app.passkeys), '/view/' + reference, bool(app.sso))
    return stamp(f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(selected["title"])} · {esc(app.homes[home]["name"])}</title><link rel="stylesheet" href="/home.css"><script src="/home-style.js" defer></script>{script}{narration_head}</head><body><main><nav><a href="/">← Home</a>{auth}</nav><p id="passkey-status" role="status" aria-live="polite"></p><header><small>{esc(selected["visibility"])} · {"Current version" if version == "current" else "Earlier version"}</small><h1>{esc(selected["title"])}</h1><p>{esc(selected["summary"])}</p><a href="{esc(source, quote=True)}">Open selected work ↗</a></header>{narration_bar}{display}<details><summary>Selected files</summary><ul>{files}</ul></details><details><summary>Versions available to you</summary><ul>{"".join(versions)}</ul></details></main></body></html>'''.encode(), build, overlay=display_mode == 'work', content_revision=selected['version_ref'])


def key_page(app, subject=None, *, registered=False):
    mode = 'register' if subject else 'login'
    if subject:
        rows = ''.join('<li>' + html.escape(k['label']) +
            ' <button type="button" data-revoke="' + html.escape(k['id'], quote=True) +
            '">Revoke</button></li>' for k in app.passkeys.list(subject))
        heading = 'Use your phone to sign in'
        copy = 'Add a passkey after a recent sign-in. Your phone can use a fingerprint, face or device PIN. The same key identifies you across our homes; each work keeps its permissions.'
        button = 'Activate access with my phone'
        extra = '<h2>Your access keys</h2><ul>' + (rows or '<li>No keys yet.</li>') + '</ul><p>Revoking a key also ends sessions opened with it in every home. Synced copies of that key are revoked together.</p>'
    else:
        heading, copy, button = 'Welcome back', 'Use a saved passkey to sign in with your phone.', 'Sign in with a passkey'
        extra = ''
    notice = 'Access key saved. You can now sign out and sign in with a passkey.' if registered and subject else ''
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/home.css"><script src="/access-client.js" defer></script><script src="/passkeys.js" defer></script><title>Access keys · Daimon Matrix</title></head><body><main><a href="/">← Home</a><h1>{heading}</h1><p>{copy}</p><button type="button" id="passkey-action" data-mode="{mode}">{button}</button><p id="passkey-status" role="status" aria-live="polite">{notice}</p>{extra}<p><a href="/access">Use an approved code instead</a></p><p>Keep this recovery route if you lose your phone. Biometrics stay on your device.</p></main></body></html>'''.encode()


def handler(app, *, owner=False):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(30)

        def log_message(self, *_):
            pass

        def end_headers(self):
            self._headers_sent = True
            super().end_headers()

        def error_body(self, status, body):
            defaults = {
                400: ("invalid_request", "This request could not be read."),
                401: ("sign_in_required", "Sign in to open this page."),
                403: ("denied", "This account does not have access to this page."),
                404: ("not_found", "This page or resource is unavailable."),
                405: ("method_not_allowed", "This action is not supported here."),
                410: ("gone", "This page is no longer available."),
                429: ("try_later", "Too many requests. Try again in a moment."),
                503: ("unavailable", "Access is temporarily unavailable. Try again in a moment."),
            }
            code, message = defaults.get(status, ("request_failed", "The request could not be completed."))
            return {**body, "status": body.get("status", code), "message": body.get("message", message)}

        def respond(self, status, body, kind="application/json", cookies=(), headers=(), form_action="'self'", style_inline=False, telegram_sdk=False, cache_control="no-store", image_data=False):
            if status >= 400 and isinstance(body, dict) and (not body or body == {"status": "denied"}):
                body = self.error_body(status, body)
                document = (self.headers.get("Sec-Fetch-Dest") in ("document", "iframe")
                            or "text/html" in self.headers.get("Accept", ""))
                if document and not owner and self.command in ("GET", "HEAD"):
                    kind, body = "text/plain; charset=utf-8", body["message"].encode()
            if isinstance(body, dict):
                body = json.dumps(body).encode()
            if status == 200 and cache_control != 'no-store':
                import hashlib
                etag = '"'+hashlib.sha256(body).hexdigest()+'"'
                headers = (*headers, ('ETag',etag))
                if self.headers.get('If-None-Match') == etag:
                    status, body = 304, b''
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            # The single exact-origin login return must preserve its Origin
            # on a cross-host form POST. Only the public origin is disclosed;
            # its request query and response secret never become a Referer.
            self.send_header("Referrer-Policy", "strict-origin" if form_action != "'self'" else "same-origin")
            self.send_header("Permissions-Policy",
                             "publickey-credentials-create=(self), publickey-credentials-get=(self)")
            frames = " ".join(
                u + " " + urlsplit(u).scheme + "://*." + urlsplit(u).netloc
                for u in (app.config.get(k, "") for k in ("content_public_url", "content_vpn_url")) if u
            )
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'"
                + (" https://telegram.org/js/telegram-web-app.js" if telegram_sdk else "")
                + "; frame-src "
                + frames
                + "; img-src 'self' " + ("data: " if image_data else "")
                + frames
                + "; media-src 'self' "
                + frames
                + ("; style-src 'self' 'unsafe-inline'" if style_inline else "")
                + "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action " + form_action,
            )
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def context(self, *, login_callback=False, public_style=False, resolve_identity=True):
            home = self.headers.get("X-Daimon-Home", "")
            network = self.headers.get("X-Daimon-Vpn", "")
            if not home:
                field = "vpn_url" if network == "1" else "public_url"
                matches = [
                    ref
                    for ref, row in app.homes.items()
                    if urlsplit(row[field]).netloc == self.headers.get("Host", "")
                ]
                home = matches[0] if len(matches) == 1 else ""
            if home not in app.homes:
                raise ValueError("unknown_home")
            origin = app.homes[home][
                "vpn_url" if network == "1" else "public_url"
            ].rstrip("/")
            supplied = self.headers.get("Origin")
            expected = app.sso.origin if login_callback and app.sso else origin
            if supplied is not None and supplied != expected and not public_style:
                raise ValueError("cross_origin_home_request")
            host = self.headers.get("Host", "")
            if host != urlsplit(origin).netloc:
                raise ValueError("home_origin_mismatch")
            if public_style:
                if network == '1':
                    raise ValueError('public_style_requires_public_home')
                # A public stylesheet never consumes ambient credentials or
                # exposes viewer preferences, even from a same-site browser.
                return home, origin, None, False, {}, ''
            if not resolve_identity:
                # Installed public files are independent of ambient credentials.
                # Keep the same home, Host and Origin validation above.
                return home, origin, None, network == '1', {}, ''
            cookies = SimpleCookie()
            cookies.load(self.headers.get("Cookie", ""))
            token = cookies.get("__Host-home")
            # Bearer credentials use the same read-only, exact-origin sessions.
            authorization = self.headers.get("Authorization", "")
            token = (
                authorization[7:]
                if authorization.startswith("Bearer ")
                else (token.value if token else "")
            )
            subject = app.identity(token, home, origin)
            return home, origin, subject, network == "1", cookies, token

        def work_unavailable(self, subject, vpn):
            """A person gets a way forward; private and unknown works look alike."""
            destination = self.headers.get("Sec-Fetch-Dest")
            person = destination == "document" or (
                not destination and "text/html" in self.headers.get("Accept", ""))
            if not subject and not vpn and app.sso and (person or self.path.startswith("/doc/")):
                self.respond(303, b"", headers=(
                    ("Location", "/access/sso/start?return=" + quote(return_target(self.path), safe="")),))
                return
            if not subject or not person:
                raise ValueError("preview_denied")
            english = self.headers.get("Accept-Language", "es").lower().startswith("en")
            title, who, hint, change, back = (
                ("This work is not available to you", "You are signed in as", "It may not be shared with this "
                 "account, or it may no longer exist. Ask whoever sent you the link to share it with you.",
                 "Use another account", "Home") if english else
                ("No podés ver este trabajo", "Entraste como", "Puede que no esté compartido con esta cuenta o que "
                 "ya no exista. Pedile a quien te pasó el enlace que lo comparta con vos.",
                 "Usar otra cuenta", "Inicio"))
            account = (f'<p><a href="{html.escape(app.sso.origin, quote=True)}/">{change}</a></p>' if app.sso and not vpn else "")
            self.respond(404, f"""<!doctype html><html lang="{'en' if english else 'es'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><link rel="stylesheet" href="/home.css"><script src="/home-style.js" defer></script></head><body><main><h1>{title}</h1><p>{who} <strong>{html.escape(subject.name)}</strong>. {hint}</p>{account}<p><a href="/">← {back}</a></p></main></body></html>""".encode(),
                         "text/html; charset=utf-8")

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if owner:
                self.respond(404, {})
                return
            proofs = ExitStack()
            try:
                if app.sso:
                    from .login import routes
                    if routes(self, app, 'GET'): return
                # Login GET callbacks can mutate sessions and recheck authority
                # after external I/O. Only subsequent read routes use a snapshot.
                read_snapshot = getattr(app.authority, 'read_snapshot', nullcontext)
                proofs.enter_context(read_snapshot())
                from .review_notes import routes as note_routes
                if note_routes(self, app, 'GET'): return
                from .narration import routes as narration_routes
                if narration_routes(self, app, 'GET'): return
                if app.designs:
                    from .homemaker import routes
                    if routes(self, app, 'GET'): return
                content_origins = {
                    urlsplit(app.config[k]).netloc: app.config[k].rstrip("/")
                    for k in ("content_public_url", "content_vpn_url")
                    if app.config.get(k)
                }
                if self.headers.get("Host", "") in content_origins:
                    return self.content(content_origins[self.headers["Host"]])
                work = work_host_origin(app, self.headers.get("Host", ""))
                if work:
                    return self.content(work)
                if urlsplit(self.path).path == '/style.css':
                    from .styles import appearance_css
                    home, origin, _, _, _, _ = self.context(public_style=True)
                    query = parse_qs(urlsplit(self.path).query, strict_parsing=True)
                    if (set(query) - {'surface','refresh'} or len(query.get('surface',['home'])) != 1 or
                            len(query.get('refresh',['0'])) != 1 or
                            not re.fullmatch(r'[0-9]{1,16}',query.get('refresh',['0'])[0])):
                        raise ValueError('invalid_public_style_query')
                    surface = query.get('surface',['home'])[0]
                    if surface not in ('home','apps','sessions','nexus'):
                        raise ValueError('style_surface_denied')
                    value = app.styles.resolved(home, surface) if app.styles else {}
                    css = appearance_css(value,fonts_origin=origin)
                    reset = (isinstance(value,dict) and value.get('contract') == 'homemaker.resolved/v1'
                             and value.get('mode') == 'default' and value.get('appearance',False) is None)
                    if not css and not reset:
                        self.respond(503, b'Appearance temporarily unavailable', 'text/plain; charset=utf-8')
                        return
                    self.respond(200, css.encode(), 'text/css; charset=utf-8')
                    return
                path = urlsplit(self.path).path
                public_asset = path in (
                    '/home.css', '/app-build.css', '/work-live-review.js', '/work-view.js', '/work-annotations.js', '/work-annotations.css',
                    '/work-narration.js', '/work-narration.css', '/work-narration-silence.mp3',
                    '/work-mic.js', '/work-mic.css', '/work-mic-worklet.js',
                    '/home-style.js', '/artifact-style.js', '/home-miniapp-login.js',
                    '/cluster/', '/cluster/app.js', '/cluster/app.css',
                    '/access-client.js', '/fonts/space-grotesk-latin.woff2',
                ) or (path == '/passkeys.js' and app.passkeys is not None)
                home, origin, subject, vpn, cookies, parent_token = self.context(
                    resolve_identity=not public_asset)
                if path.startswith('/service-access/'):
                    service_key = path.removeprefix('/service-access/')
                    forwarded_method = self.headers.get('X-Forwarded-Method', 'GET')
                    # A current public App audience serves anonymous visitors.
                    # The same capability, exact-version, pending-deployment
                    # and Origin checks apply; no identity or session is minted.
                    decision = (app.service_deployments.decision(app, home, subject, service_key)
                                if app.service_deployments and not vpn else 'deny')
                    anonymous = subject is None and decision == 'allow'
                    if decision == 'unavailable':
                        # A public slot that cannot be verified right now (pending
                        # deployment, publication race, transient lookup failure)
                        # is temporarily unavailable; signing in would not help.
                        self.respond(503, {'status': 'temporarily_unavailable'},
                                     headers=(('Retry-After', '2'),))
                        return
                    if subject is None and app.service_deployments and not anonymous:
                        forwarded_uri = self.headers.get('X-Forwarded-Uri', '')
                        destination = app.service_deployments.login_return(
                            home, service_key, forwarded_uri)
                        registered_root = app.service_deployments.login_return(home, service_key, '')
                        forwarded = urlsplit(forwarded_uri)
                        root_navigation = (not self.headers.get('Sec-Fetch-Dest')
                            and registered_root and not forwarded.scheme and not forwarded.netloc
                            and forwarded.path == urlsplit(registered_root).path)
                        wants_json = any(value.split(';', 1)[0].strip().lower() == 'application/json'
                            for value in self.headers.get('Accept', '').split(','))
                        if (destination and forwarded_method == 'GET'
                                and not wants_json
                                and self.headers.get('Upgrade', '').strip().lower() != 'websocket'
                                and (self.headers.get('Sec-Fetch-Dest') == 'document' or root_navigation)):
                            self.respond(302, b'', headers=(('Location', '/access/sso/start?return=' + quote(destination, safe='')),))
                            return
                        self.respond(401, {'message': 'Entrá con tu cuenta para abrir esta aplicación.'})
                        return
                    if (not app.service_deployments or vpn
                            or forwarded_method not in ('GET', 'HEAD', 'OPTIONS')
                            and self.headers.get('Origin') != origin
                            or decision != 'allow'):
                        self.respond(403, {'status': 'denied'})
                        return
                    self.respond(204, b'')
                    return
                if path.startswith('/cluster/'):
                    from .fleet import routes as fleet_routes
                    fleet_routes(self, app, path, home, subject, vpn)
                    return
                if path.startswith("/apps/"):
                    from .launcher import routes
                    if routes(self, app, path, home, subject, vpn): return
                    self.respond(404, {})
                elif path == "/":
                    self.respond(
                        200,
                        render(
                            app.homes[home],
                            [
                                audience_view(e, home)
                                for e in app.entries(home, subject, vpn)
                            ],
                            subject,
                            vpn,
                            signed_out=parse_qs(urlsplit(self.path).query).get(
                                "signed-out"
                            ) == ["1"],
                            passkeys=bool(app.passkeys),
                            key_revoked=parse_qs(urlsplit(self.path).query).get('key-revoked') == ['1'],
                            return_path=self.path,
                            shared_login=bool(app.sso),
                        ),
                        "text/html; charset=utf-8",
                    )
                elif path in ("/home-style.js", "/artifact-style.js", "/home-miniapp-login.js"):
                    body = (Path(__file__).parent / "assets" / path[1:]).read_bytes()
                    import hashlib
                    immutable = parse_qs(urlsplit(self.path).query) == {'v':[hashlib.sha256(body).hexdigest()[:16]]}
                    self.respond(200, body, "text/javascript; charset=utf-8",
                                 cache_control='public, max-age=31536000, immutable' if immutable else 'public, max-age=0, must-revalidate')
                elif path == "/style.json":
                    if not app.styles:
                        self.respond(200, {"contract":"homemaker.resolved/v1","mode":"default","style_ref":"default","style_revision":None,"appearance":None})
                        return
                    query = parse_qs(urlsplit(self.path).query, strict_parsing=True)
                    surface = query.get("surface", ["home"])
                    viewer = query.get('viewer', ['author'])
                    if set(query) - {"surface", "viewer"} or len(surface) != 1 or len(viewer) != 1 or viewer[0] not in ('author', 'personal'):
                        raise ValueError("invalid_style_surface")
                    surface = surface[0]
                    if viewer[0] == 'personal' and (not subject or subject.kind != 'human'):
                        raise ValueError('style_viewer_denied')
                    if surface not in ("home", "apps", "sessions", "nexus") and not (surface == 'homemaker' and app.designs) and not app.selected(home, surface, "current", subject, vpn):
                        raise ValueError("style_surface_denied")
                    self.respond(200, app.styles.resolved(home, surface, subject, personal=viewer[0] == 'personal'))
                elif path == "/access/status":
                    self.respond(200, {
                        "contract": "dm.home-browser/v1",
                        "home": {"name": app.homes[home]["name"]},
                        "signed_in": bool(subject),
                        "visitor": {"name": subject.name, "kind": subject.kind} if subject else None,
                        "dedicated_vpn": vpn,
                        "passkeys": bool(app.passkeys) and not vpn,
                        **({'shared_login':True} if app.sso and not vpn else {}),
                    })
                elif path == "/access/identity":
                    # Trusted same-origin applications reuse this session. The
                    # receiving application still authorizes its own operations.
                    if vpn or self.headers.get("Authorization") or not subject or subject.kind != 'human':
                        self.respond(401, {"detail": "human_browser_required"})
                        return
                    session = app.sessions.resolve(parent_token, home=home, origin=origin)
                    if not session:
                        self.respond(401, {"detail": "human_browser_required"})
                        return
                    self.respond(200, {
                        "contract": "dm.home-session/v1",
                        "origin": origin,
                        "expires": session['expires'],
                        "actor": {"ref": subject.ref, "revision": subject.revision,
                                  "kind": subject.kind, "name": subject.name},
                    })
                elif path == "/access-client.js":
                    self.respond(200, (Path(__file__).parent / "assets" / "access-client.js").read_bytes(),
                                 "text/javascript; charset=utf-8")
                elif app.client_example and path in (
                    "/examples/home-client/", "/home-client-example.js", "/home-client-example.css"
                ):
                    asset, kind = {
                        "/examples/home-client/": ("index.html", "text/html; charset=utf-8"),
                        "/home-client-example.js": ("client.js", "text/javascript; charset=utf-8"),
                        "/home-client-example.css": ("style.css", "text/css; charset=utf-8"),
                    }[path]
                    self.respond(200, (Path(__file__).parent / "examples" / "library" / asset).read_bytes(), kind)
                elif path == "/catalog.json":
                    self.respond(
                        200,
                        {
                            "home_ref": home,
                            "access_contract": "dm.resource-access/v1",
                            "entries": [
                                audience_view(e, home)
                                for e in app.entries(home, subject, vpn)
                            ],
                        },
                    )
                elif path.startswith('/access/review-source/'):
                    parts = path.removeprefix('/access/review-source/').split('/')
                    if urlsplit(self.path).query:
                        raise ValueError('invalid_review_source_route')
                    if len(parts) == 2:
                        self.respond(200, review_source(
                            app, home, parts[0], parts[1], subject, vpn,
                            origin=origin, parent_token=parent_token))
                    elif len(parts) == 5 and parts[2] == 'assets' and self.command == 'GET':
                        reference, version, _, ticket, filename = parts
                        if (
                            not re.fullmatch('[a-f0-9]{32}', reference)
                            or not re.fullmatch('[a-f0-9]{64}', version)
                            or self.headers.get('Origin') not in (None, origin)
                        ):
                            raise ValueError('invalid_review_asset_route')
                        body = review_asset(
                            app, home, reference, version, ticket, filename, subject, vpn,
                            origin=origin, parent_token=parent_token)
                        self.respond(200, body, "application/json; charset=utf-8",
                                     headers=(("X-Home-Version", version),))
                    else:
                        raise ValueError('invalid_review_source_route')
                elif path.startswith(("/view/", "/doc/")):
                    # A readable link follows the current work of that id. The
                    # ordinary policy and version checks below still decide.
                    readable = path.startswith("/doc/")
                    if readable:
                        reference = app.named(home, path.removeprefix("/doc/"), subject, vpn)
                        if reference is None:
                            self.work_unavailable(subject, vpn)
                            return
                    else:
                        reference = path.removeprefix("/view/")
                    if not re.fullmatch("[a-f0-9]{32}", reference):
                        raise ValueError("invalid_resource_reference")
                    query = parse_qs(urlsplit(self.path).query, strict_parsing=True)
                    if (
                        set(query) - {"version", "display", "project"}
                        or len(query.get("version", ["current"])) != 1
                        or len(query.get("display", ["details"])) != 1
                        or len(query.get("project", ["0" * 32])) != 1
                        or not re.fullmatch("[a-f0-9]{32}", query.get("project", ["0" * 32])[0])
                    ):
                        raise ValueError("invalid_version_query")
                    version = query.get("version", ["current"])[0]
                    display_mode = query.get("display", ["work" if readable else "details"])[0]
                    if display_mode not in ("details", "work"):
                        raise ValueError("invalid_display_mode")
                    selected = app.selected(home, reference, version, subject, vpn)
                    if not selected:
                        self.work_unavailable(subject, vpn)
                        return
                    if selected["kind"] == "link":
                        # Resolve only after the same current and historical
                        # audience checks as artifact reads. Never fetch the
                        # destination or transfer this home's credentials.
                        destination = selected.get("url")
                        if (not isinstance(destination, str) or not destination
                                or any(ord(c) < 33 or ord(c) > 126 or c == "\\" for c in destination)):
                            raise ValueError("invalid_link_destination")
                        target = urlsplit(destination)
                        if (target.scheme not in ("http", "https") or not target.hostname
                                or target.username or target.password):
                            raise ValueError("invalid_link_destination")
                        self.respond(303, b"", headers=(("Location", destination),))
                        return
                    self.respond(
                        200,
                        preview(
                            app,
                            home,
                            reference,
                            version,
                            subject,
                            vpn,
                            origin=origin,
                            parent_token=parent_token,
                            display_mode=display_mode,
                            selection=selected,
                        ),
                        "text/html; charset=utf-8",
                        image_data=(display_mode == "work"),
                    )
                elif path.startswith('/work-mic') and public_asset:
                    self.respond(200, (Path(__file__).parent / 'assets' / path[1:]).read_bytes(), {
                        'js': 'text/javascript; charset=utf-8', 'css': 'text/css; charset=utf-8'}[path.rsplit('.', 1)[1]])
                elif path.startswith('/work-narration') and public_asset:
                    self.respond(200, (Path(__file__).parent / 'assets' / path[1:]).read_bytes(), {
                        'js': 'text/javascript; charset=utf-8', 'css': 'text/css; charset=utf-8',
                        'mp3': 'audio/mpeg'}[path.rsplit('.', 1)[1]])
                elif path == '/work-annotations.css':
                    self.respond(200, (Path(__file__).parent / 'assets' / 'work-annotations.css').read_bytes(), 'text/css; charset=utf-8')
                elif path == '/work-annotations.js':
                    self.respond(200, (Path(__file__).parent / 'assets' / 'work-annotations.js').read_bytes(), 'text/javascript; charset=utf-8')
                elif path == "/work-live-review.js":
                    self.respond(200, (Path(__file__).parent / "assets" / "work-live-review.js").read_bytes(), "text/javascript; charset=utf-8")
                elif path == "/work-view.js":
                    self.respond(
                        200,
                        (Path(__file__).parent / "assets" / "work-view.js").read_bytes(),
                        "text/javascript; charset=utf-8",
                    )
                elif path == "/passkeys.js" and app.passkeys:
                    self.respond(200, (Path(__file__).parent / 'assets' / 'passkeys.js').read_bytes(),
                                 'text/javascript; charset=utf-8')
                elif path == "/access/passkey" and app.passkeys and not vpn:
                    app.passkeys.trusted(home, origin)
                    self.respond(200, key_page(app), 'text/html; charset=utf-8')
                elif path == "/access/keys" and app.passkeys and not vpn:
                    app.passkeys.trusted(home, origin)
                    if not subject or subject.kind != 'human' or self.headers.get('Authorization'):
                        raise ValueError('human_browser_required')
                    self.respond(200, key_page(app, subject,
                        registered=parse_qs(urlsplit(self.path).query).get('registered') == ['1']),
                        'text/html; charset=utf-8')
                elif path == '/app-build.css':
                    body = (Path(__file__).parent / 'assets' / 'app-build.css').read_bytes()
                    import hashlib
                    revision = hashlib.sha256(body).hexdigest()[:16]
                    immutable = parse_qs(urlsplit(self.path).query) == {'v':[revision]}
                    self.respond(200, body, 'text/css; charset=utf-8', cache_control=(
                        'public, max-age=31536000, immutable' if immutable else 'public, max-age=0, must-revalidate'))
                elif path == "/home.css":
                    self.respond(
                        200,
                        (Path(__file__).parent / "assets" / "home.css").read_bytes(),
                        "text/css",
                    )
                elif path.startswith("/fonts/"):
                    filename = path.removeprefix("/fonts/")
                    if filename not in ("space-grotesk-latin.woff2",):
                        raise ValueError("unknown_asset")
                    self.respond(
                        200,
                        (
                            Path(__file__).resolve().parents[2]
                            / "clusterd"
                            / "assets"
                            / "fonts"
                            / filename
                        ).read_bytes(),
                        "font/woff2",
                    )
                elif path == '/access/sso/start' and app.sso and not vpn:
                    destinations = parse_qs(urlsplit(self.path).query).get('return', ['/'])
                    if len(destinations)!=1: raise ValueError('invalid_home_return')
                    request,proof=app.sso.begin(home,origin,destinations[0])
                    self.respond(303,b'',cookies=(f'__Host-home-sso={proof}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300',),
                        headers=(('Location',app.sso.origin+'/signin?'+urlencode({'request':request})),))
                elif path == "/access/entry.js":
                    self.respond(200, (Path(__file__).parent / "assets" / "entry.js").read_bytes(),
                        "text/javascript; charset=utf-8")
                elif path == "/access/entry":
                    self.respond(200, b'''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><link rel="stylesheet" href="/home.css"><title>Entrar</title><main><h1>Tu conversacion</h1><p id="entry-status">Abriendo tu espacio...</p><button id="entry-retry" hidden>Volver a intentar</button></main><script src="/access/entry.js" defer></script></html>''', "text/html; charset=utf-8")
                elif path == "/access":
                    destinations = parse_qs(urlsplit(self.path).query).get('return', ['/'])
                    if len(destinations) != 1:
                        raise ValueError('invalid_home_return')
                    destination = return_target(destinations[0])
                    request, proof = app.sessions.request(home=home, origin=origin)
                    code = request["code"]
                    home_name = html.escape(app.homes[home]["name"])
                    body = f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/home.css"><title>Sign in · {home_name}</title><main><a href="/">← Home</a><h1>Open your shared space</h1><p>Send this code to your own daimon in your existing conversation:</p><p><strong>{code}</strong></p><p>Ask them to approve your browser for {home_name}. The code expires in 15 minutes. Approval proves who you are; each resource keeps its selected audience.</p><form method="post" action="/access/claim"><input name="code" type="hidden" value="{code}"><button>Continue after approval</button></form></main></html>'''.encode()
                    if app.passkeys and not vpn:
                        body = body.replace(b'<h1>', b'<p><a href="/access/passkey">Sign in with a passkey</a></p><h1>', 1)
                    body = body.replace(b'</form>', ('<input type="hidden" name="return" value="' +
                        html.escape(destination, quote=True) + '"></form>').encode(), 1)
                    self.respond(
                        200,
                        body,
                        "text/html; charset=utf-8",
                        cookies=(
                            f"__Host-home-proof={proof}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900",
                        ),
                    )
                elif path.startswith("/works/") or path.startswith("/artifacts/"):
                    parts = [unquote(p) for p in path.split("/")]
                    if path.startswith("/artifacts/"):
                        if len(parts) < 4:
                            raise ValueError("invalid_artifact_path")
                        selected = next(
                            (
                                e
                                for e in app.entries(home, subject, vpn)
                                if e["id"] == parts[2] and e["kind"] == "artifact"
                            ),
                            None,
                        )
                        reference, version, files = (
                            (selected["artifact_ref"] if selected else ""),
                            "current",
                            parts[3:],
                        )
                    else:
                        if len(parts) < 5:
                            raise ValueError("invalid_artifact_path")
                        reference, version, files = parts[2], parts[3], parts[4:]
                        selected = app.selected(home, reference, version, subject, vpn)
                    if (
                        not selected
                        or selected["kind"] != "artifact"
                        or "/".join(files) not in selected["files"]
                        or any(
                            p in ("", ".", "..") or "/" in p or "\\" in p or "\0" in p
                            for p in files
                        )
                    ):
                        raise ValueError("artifact_denied")
                    # Never follow a mutable current pointer after authorization.
                    backend_path = (
                        "/_home/artifact/"
                        + reference
                        + "/"
                        + selected["version_ref"]
                        + "/"
                        + "/".join(quote(p, safe="") for p in files)
                    )
                    with app.open_artifact(
                        home, backend_path,
                        method=self.command,
                        byte_range=self.headers.get("Range"),
                    ) as response:
                        if (
                            response.headers.get("X-Home-Version")
                            != selected["version_ref"]
                        ):
                            raise ValueError("home_delivery_version_mismatch")
                        self.send_response(response.status)
                        for name in (
                            "Content-Type",
                            "Content-Length",
                            "Content-Range",
                            "Accept-Ranges",
                        ):
                            if response.headers.get(name):
                                self.send_header(name, response.headers[name])
                        self.send_header("X-Home-Version", selected["version_ref"])
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Permissions-Policy", "publickey-credentials-create=(), publickey-credentials-get=()")
                        self.send_header("Referrer-Policy", "no-referrer")
                        content_type = response.headers.get("Content-Type", "").split(
                            ";"
                        )[0]
                        if content_type in ("text/html", "image/svg+xml"):
                            # Active content executes only on the cookie-free
                            # isolated viewer, never on the authenticated home.
                            self.send_header("Content-Disposition", "attachment")
                            self.send_header(
                                "Content-Security-Policy", "default-src 'none'; sandbox"
                            )
                        else:
                            self.send_header(
                                "Content-Security-Policy", "default-src 'none'; sandbox"
                            )
                        self.end_headers()
                        if self.command != "HEAD":
                            while block := response.read(256 * 1024):
                                self.wfile.write(block)
                else:
                    self.respond(404, {})
            except (ValueError, KeyError, OSError, urllib.error.URLError) as error:
                if not getattr(self, "_headers_sent", False):
                    self.respond(503 if str(error) == "home_actor_authority_source_stale" else 404, {})
                else:
                    self.close_connection = True
            finally:
                proofs.close()

        def content(self, origin):
            """One artifact child context, without home cookies or login APIs."""
            supplied = self.headers.get("Origin")
            if supplied not in (None, "null", origin):
                raise ValueError("content_origin_denied")
            parts = urlsplit(self.path).path.split("/")
            if len(parts) < 4 or parts[1] != "r":
                raise ValueError("invalid_content_route")
            ticket = parts[2]
            row = app.sessions.resolve_content(ticket, content_origin=origin)
            if not row:
                raise ValueError("content_read_denied")
            source_home = app.homes.get(row["home"])
            if not source_home:
                raise ValueError("content_source_home_unavailable")
            frame_ancestors = source_home["public_url"] + " " + source_home["vpn_url"]
            if row.get("parent_home", row["home"]) != row["home"]:
                parent_home = app.homes.get(row["parent_home"])
                parent_origin = row["parent_origin"]
                if not parent_home or parent_origin not in (
                    parent_home["public_url"].rstrip("/"), parent_home["vpn_url"].rstrip("/")
                ):
                    raise ValueError("content_parent_origin_changed")
                frame_ancestors = parent_origin
            subject = (
                app.policy.current(row["actor"], row["revision"])
                if row["actor"]
                else None
            )
            if row["actor"] and not subject:
                raise ValueError("content_actor_changed")
            vpn = self.headers.get("X-Daimon-Vpn") == "1"
            selected = app.selected(
                row["home"], row["resource"], row["version"], subject, vpn
            )
            files = [unquote(p) for p in parts[3:]]
            if (
                not selected
                or selected["kind"] != "artifact"
                or "/".join(files) not in selected["files"]
                or any(
                    p in ("", ".", "..") or "/" in p or "\\" in p or "\0" in p
                    for p in files
                )
            ):
                raise ValueError("content_file_denied")
            path = (
                "/_home/artifact/"
                + row["resource"]
                + "/"
                + selected["version_ref"]
                + "/"
                + "/".join(quote(p, safe="") for p in files)
            )
            with app.open_artifact(
                row["home"], path, method=self.command, byte_range=self.headers.get("Range")
            ) as response:
                if response.headers.get("X-Home-Version") != selected["version_ref"]:
                    raise ValueError("content_delivery_version_mismatch")
                self.send_response(response.status)
                for name in (
                    "Content-Type",
                    "Content-Length",
                    "Content-Range",
                    "Accept-Ranges",
                ):
                    if response.headers.get(name):
                        self.send_header(name, response.headers[name])
                prefix = origin + "/r/" + ticket + "/"
                # Each work has its own origin; pinned review frames stay opaque
                # (null). Neither ever authenticates a home: the ticket does.
                self.send_header(
                    "Access-Control-Allow-Origin",
                    "null" if supplied == "null" else origin,
                )
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Permissions-Policy", content_policy(selected))
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    WORK_CSP + "; frame-ancestors "
                    + frame_ancestors,
                )
                self.end_headers()
                if self.command != "HEAD":
                    while block := response.read(256 * 1024):
                        self.wfile.write(block)

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                note_upload = urlsplit(self.path).path == '/review-notes' and not owner
                if not 0 <= length <= (5 * 1024 * 1024 if note_upload else 65536):
                    raise ValueError("invalid_request_size")
                data = self.rfile.read(length)
                if len(data) != length:
                    raise ValueError("incomplete_home_request")
                if owner:
                    parts = urlsplit(self.path).path.split("/")
                    if len(parts) != 4 or parts[1] != "owner":
                        raise ValueError("unknown_owner_route")
                    token = self.headers.get("Authorization", "")
                    if not token.startswith("Bearer "):
                        raise ValueError("home_owner_denied")
                    payload = json.loads(data)
                    if not isinstance(payload, dict):
                        raise ValueError("invalid_owner_payload")
                    try:
                        result=app.owner(unquote(parts[2]), token[7:], parts[3], payload)
                    except ValueError as error:
                        if parts[3].startswith('style-') and str(error) in (
                                'design_revision_conflict','design_selection_conflict','design_operation_conflict'):
                            self.respond(409,{'error':str(error)});return
                        # The authenticated owner learns the closed reason of its
                        # own deployment; anything else stays a plain denial.
                        if (parts[3] in ('service-deploy', 'service-finalize')
                                and re.fullmatch(r'service_[a-z0-9_]{1,72}', str(error))):
                            self.respond(409,{'error':str(error)});return
                        raise
                    self.respond(200,result)
                    return
                if urlsplit(self.path).path == '/access/human-endpoint':
                    # Only this read is public-facing. Resolve the current Home
                    # from its exact origin; never accept an owner/home selector.
                    home, _, _, vpn, _, _ = self.context(resolve_identity=False)
                    authorization = self.headers.get('Authorization', '')
                    if vpn or not authorization.startswith('Bearer '):
                        raise ValueError('home_owner_denied')
                    self.respond(200, app.owner(home, authorization[7:],
                                               'human-endpoint', json.loads(data)))
                    return
                if app.sso:
                    from .login import routes
                    if routes(self, app, 'POST', data): return
                from .review_notes import routes as note_routes
                if note_routes(self, app, 'POST', data): return
                from .narration import routes as narration_routes
                if narration_routes(self, app, 'POST', data): return
                if app.designs:
                    from .homemaker import routes
                    if routes(self, app, 'POST', data): return
                callback = urlsplit(self.path).path == '/access/sso/finish' and bool(app.sso)
                home, origin, subject, vpn, cookies, token = self.context(login_callback=callback)
                if callback:
                    if vpn or self.headers.get('Origin') != app.sso.origin or self.headers.get('Authorization'):
                        raise ValueError('login_callback_origin_mismatch')
                    payload=parse_qs(data.decode(),keep_blank_values=True,strict_parsing=True)
                    if set(payload)!={'request','response'} or any(len(v)!=1 for v in payload.values()):
                        raise ValueError('invalid_login_callback')
                    proof=cookies['__Host-home-sso'].value if cookies.get('__Host-home-sso') else ''
                    session,destination=app.sso.redeem(home,origin,payload['request'][0],payload['response'][0],proof)
                    self.respond(303,b'',cookies=(
                        f'__Host-home={session}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={COOKIE_MAX_AGE}',
                        '__Host-home-sso=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'),
                        headers=(('Location',destination),))
                    return
                if self.headers.get("Origin") != origin:
                    raise ValueError("home_post_requires_exact_origin")
                path = urlsplit(self.path).path
                if path == "/access/entry":
                    payload = json.loads(data)
                    if (not isinstance(payload, dict) or set(payload) != {"code", "proof", "return"}
                            or not all(isinstance(v, str) and len(v) <= 2048 for v in payload.values())
                            or self.headers.get("Authorization") or vpn):
                        raise ValueError("invalid_preapproved_browser_claim")
                    destination = return_target(payload["return"])
                    status, credential = app.sessions.claim(home=home, origin=origin,
                        code=payload["code"], proof=payload["proof"], current_actor=app.policy.current)
                    if not credential:
                        raise ValueError("entry_link_not_approved")
                    self.respond(200, {"status": "approved", "return": destination}, cookies=(
                        f"__Host-home={credential}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={COOKIE_MAX_AGE}",
                        f"__Host-home-proof={payload['proof']}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900"))
                    return
                if path.startswith('/access/passkeys/') and app.passkeys:
                    if self.headers.get('Authorization') or vpn:
                        raise ValueError('passkeys_require_browser_cookie')
                    operation = path.removeprefix('/access/passkeys/')
                    payload = json.loads(data)
                    if not isinstance(payload, dict) or len(data) > 32768:
                        raise ValueError('invalid_passkey_payload')
                    browser_proof = cookies['__Host-home-proof'].value if cookies.get('__Host-home-proof') else ''
                    if operation in ('register-options', 'login-options'):
                        if payload:
                            raise ValueError('unexpected_passkey_fields')
                        result, proof = app.passkeys.begin(home=home, origin=origin,
                            mode=operation.split('-')[0], token=token, browser_proof=browser_proof)
                        self.respond(200, result, cookies=(f'__Host-home-passkey={proof}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=300',))
                    elif operation in ('register-finish', 'login-finish'):
                        if set(payload) != {'nonce', 'credential'}:
                            raise ValueError('unexpected_passkey_fields')
                        proof = cookies['__Host-home-passkey'].value if cookies.get('__Host-home-passkey') else ''
                        result, session = app.passkeys.finish(home=home, origin=origin,
                            mode=operation.split('-')[0], nonce=payload['nonce'], proof=proof,
                            credential=payload['credential'], token=token, browser_proof=browser_proof)
                        headers = ['__Host-home-passkey=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0']
                        if session:
                            headers.append(f'__Host-home={session}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={COOKIE_MAX_AGE}')
                        self.respond(200, result, cookies=tuple(headers))
                    elif operation == 'revoke':
                        if set(payload) != {'id'}:
                            raise ValueError('unexpected_passkey_fields')
                        app.passkeys.revoke(home=home, origin=origin, token=token,
                            browser_proof=browser_proof, identifier=payload['id'])
                        expired = () if app.identity(token, home, origin) else (
                            '__Host-home=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',)
                        self.respond(200, {'status':'revoked'}, cookies=expired)
                    else:
                        raise ValueError('unknown_passkey_operation')
                elif path == "/access/logout":
                    app.sessions.revoke(home=home, token=token)
                    browser = "text/html" in self.headers.get("Accept", "")
                    self.respond(
                        303 if browser else 200,
                        b"" if browser else {"status": "signed-out"},
                        cookies=(
                            "__Host-home=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                        ),
                        headers=(("Location", "/?signed-out=1"),) if browser else (),
                    )
                elif path == "/access/claim":

                    payload = parse_qs(data.decode(), strict_parsing=True)
                    if (
                        set(payload) not in ({"code"}, {"code", "return"})
                        or len(payload["code"]) != 1
                        or not cookies.get("__Host-home-proof")
                    ):
                        raise ValueError("invalid_browser_claim")
                    destinations = payload.get('return', ['/'])
                    if len(destinations) != 1:
                        raise ValueError('invalid_home_return')
                    destination = return_target(destinations[0])
                    status, credential = app.sessions.claim(
                        home=home,
                        origin=origin,
                        code=payload["code"][0],
                        proof=cookies["__Host-home-proof"].value,
                        current_actor=app.policy.current,
                    )
                    if credential:
                        if 'text/html' in self.headers.get('Accept', ''):
                            self.respond(303, b'', headers=(('Location', destination),), cookies=(
                                f'__Host-home={credential}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={COOKIE_MAX_AGE}',))
                            return
                        self.respond(
                            200,
                            b'<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/home.css"><main><h1>Signed in</h1><a href="/">Open home</a></main></html>',
                            "text/html",
                            cookies=(
                                f"__Host-home={credential}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={COOKIE_MAX_AGE}",
                            ),
                        )
                    else:
                        self.respond(200, status)
                else:
                    self.respond(404, {})
            except (ValueError, KeyError, OSError, urllib.error.URLError) as error:
                if str(error) == "home_actor_authority_source_stale":
                    self.respond(503, {})
                else:
                    self.respond(403, {"status": "denied"})

    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument('--http-transport', choices=('legacy', 'cheroot'),
                        default='legacy', help='Qualified HTTP transport (legacy retained for rollback)')
    parser.add_argument("--passkey-rp-id", help="Enable shared passkeys for exact configured public home origins")
    parser.add_argument("--client-example", action="store_true", help="Serve the optional independently authored library client")
    parser.add_argument('--auth-origin', help='Exact trusted shared login origin under the passkey RP')
    parser.add_argument('--google-client', help='Private optional Google OIDC client JSON file')
    parser.add_argument('--homemaker-source', help='Qualified immutable Homemaker source and public build')
    parser.add_argument('--homemaker-state', help='Private canonical Homemaker design state')
    parser.add_argument('--homemaker-home', help='Registered home serving the owner-operated multi-pair application')
    parser.add_argument('--homemaker-return', action='append', default=[], help='Additional exact registered consumer return URL')
    parser.add_argument('--miniapp-routes', help='Operator-selected public same-origin destination map JSON')
    parser.add_argument('--miniapp-receivers', help='Verified same-origin per-pair application routes JSON')
    parser.add_argument('--cluster-dashboard', help='Protected owner-selected read-only Cluster dashboard configuration')
    parser.add_argument('--service-deployments', help='Protected explicit per-owner service capabilities; disabled when absent')
    parser.add_argument('--narrator-socket', help='Private read-aloud worker socket; the viewer offers no narration when absent')
    args = parser.parse_args()
    from daimon_matrix.messaging_config import protected_read

    config = validate_config(json.loads(protected_read(Path(args.config))))
    sessions = Sessions(Path(config["state"]))
    registry = Registry(sessions)
    authority = NativeAuthority(
        Path(config["binding_source"]),
        Path(config["relationship_store"]),
        config["homes"],
        authority_source=Path(config["authority_source"]),
        human_rosters=registry.rosters,
    )
    app = Application(config, authority, sessions, passkey_rp_id=args.passkey_rp_id, client_example=args.client_example,
                      auth_origin=args.auth_origin, google_client=args.google_client,
                      homemaker_source=args.homemaker_source, homemaker_state=args.homemaker_state,
                      homemaker_home=args.homemaker_home, homemaker_returns=args.homemaker_return,
                      miniapp_routes=json.loads(protected_read(Path(args.miniapp_routes))) if args.miniapp_routes else None,
                      miniapp_receivers=json.loads(protected_read(Path(args.miniapp_receivers))) if args.miniapp_receivers else None,
                      cluster_dashboard=json.loads(protected_read(Path(args.cluster_dashboard))) if args.cluster_dashboard else None,
                      service_deployments=json.loads(protected_read(Path(args.service_deployments))) if args.service_deployments else None,
                      narrator_socket=args.narrator_socket)
    if args.http_transport == 'cheroot':
        from .wsgi import run
        run(app, config)
        return
    servers = [
        ThreadingHTTPServer(("127.0.0.1", config[key]), handler(app, owner=owner))
        for key, owner in (("viewer_port", False), ("owner_port", True))
    ]
    for server in servers:
        server.daemon_threads = True
    threading.Thread(target=servers[1].serve_forever, daemon=True).start()
    try:
        servers[0].serve_forever()
    finally:
        for server in servers:
            server.server_close()


if __name__ == "__main__":
    main()
