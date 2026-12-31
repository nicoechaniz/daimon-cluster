"""Own HTTP deployment: real file/registry/HTTP boundaries, simulated system manager."""

from copy import deepcopy
import json
import io
import os
from pathlib import Path
import tarfile

import pytest

from clusterctl.homes.service_package import canonical, sha, unpack, request
from clusterctl.homes.service_runtime import Runtime, key, receiver, unit
from clusterctl.homes.service_deploy import configuration, ServiceRoutes
from clusterctl.homes.registry import version_digest
from clusterctl.homes.service import Application, handler
from clusterctl.homes.sessions import Sessions
from tests.test_home_gateway import Authority, serving


def archive(
    *, source=b'console.log("own service");', name="main.js", kind=tarfile.REGTYPE
):
    spec = dict(
        schema="dm.home-service-package/v1",
        service="workshop",
        runtime="node24-http",
        entry=name,
        state_schema="v1",
        health={"path": "/health", "sha256": sha(b"ok")},
        files=[{"path": name, "sha256": sha(source)}],
    )
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for n, data in [("service.json", canonical(spec)), (name, source)]:
            info = tarfile.TarInfo(n)
            info.size, info.mode = len(data), 0o644
            if n == name:
                info.type = kind
            tar.addfile(info, io.BytesIO(data))
    return stream.getvalue(), spec


def selected_entry(reference, **fields):
    row = dict(
        artifact_ref=reference,
        title="Package",
        summary="",
        kind="artifact",
        visibility="public",
        recipients=[],
        tribes=[],
        files=["package.tar"],
        **fields,
    )
    row["version_ref"] = version_digest(row)
    return row


@pytest.fixture
def setup(tmp_path):
    root, data, units = (tmp_path / n for n in ("runtime", "data", "units"))
    for p in (root, data, units):
        p.mkdir(mode=0o700)
    code = tmp_path / "code"
    code.mkdir(mode=0o750)
    c = dict(
        schema="dm.home-service-receiver/v1",
        home="one",
        owner="owner-one",
        service="workshop",
        placement="kvm",
        machine_sha256="a" * 64,
        profile_file=str(tmp_path / "profile.json"),
        profile_sha256="b" * 64,
        node="/usr/bin/node",
        node_sha256="c" * 64,
        root=str(root),
        code=str(code),
        data=str(data),
        unit_dir=str(units),
        uid=os.getuid() or 1000,
        gid=os.getgid() or 1000,
        port=4187,
        state_schema="v1",
        memory_mb=128,
        cpu_percent=25,
        tasks=48,
        state_bytes=64 * 1024**2,
        quota_probe=["/usr/local/bin/own-quota-observe"],
    )
    g = dict(
        receiver=c,
        prefix="/workshop/",
        upstream="127.0.0.1:4187",
        command=["/usr/local/libexec/own-service-receiver"],
        route_command=["/usr/local/libexec/own-service-route"],
        auth_backend="http://127.0.0.1:9180",
        routes={
            "config": str(tmp_path / "Caddyfile"),
            "state": str(tmp_path / "routes"),
            "anchor": "# HOME-SERVICE s-" + key(c),
        },
    )
    conf = dict(
        schema="dm.home-service-capabilities/v1",
        state=str(tmp_path / "deployments"),
        grants=[g],
    )
    raw, package = archive()
    artifact = selected_entry("a" * 32)
    value = dict(
        schema="dm.home-service-deploy/v1",
        service="workshop",
        request_id="original",
        package={
            "resource": artifact["artifact_ref"],
            "version": artifact["version_ref"],
            "file": "package.tar",
            "sha256": sha(raw),
        },
        previous=None,
        audience={"visibility": "human", "recipients": [], "tribes": []},
        app={
            "title": "Workshop",
            "summary": "Own workshop",
            "decision": "Selected for my human.",
        },
    )
    return c, g, conf, raw, package, artifact, value


@pytest.mark.parametrize(
    "name,kind",
    [
        ("../main.js", tarfile.REGTYPE),
        ("/main.js", tarfile.REGTYPE),
        ("main.js", tarfile.SYMTYPE),
        ("main.js", tarfile.LNKTYPE),
        ("main.js", tarfile.CHRTYPE),
        ("main.js", tarfile.DIRTYPE),
    ],
)
def test_package_rejects_traversal_links_and_special_members(name, kind):
    raw, _ = archive(name=name, kind=kind)
    with pytest.raises(ValueError):
        unpack(raw, sha(raw))


def test_exact_digest_and_inventory(setup):
    _, _, _, raw, spec, _, _ = setup
    assert unpack(raw, sha(raw))[0] == spec
    with pytest.raises(ValueError, match="digest"):
        unpack(raw + b"x", sha(raw))
    altered = raw.replace(b"console.log", b"CONSOLE.LOG")
    with pytest.raises(ValueError, match="inventory"):
        unpack(altered, sha(altered))


@pytest.mark.parametrize(
    "field,bad",
    [
        ("uid", 0),
        ("placement", "retired"),
        ("port", 80),
        ("root", "/tmp/../unrelated"),
        ("memory_mb", True),
        ("node", "/bin/node\nExecStart=bad"),
    ],
)
def test_receiver_cannot_become_shell_or_wrong_profile(setup, field, bad):
    c = {**setup[0], field: bad}
    with pytest.raises(ValueError):
        receiver(c)


@pytest.mark.parametrize(
    "change", ["reserved", "collision", "upstream", "extra", "traversal"]
)
def test_gateway_operator_grant_validation(setup, change):
    _, _, conf, *_ = setup
    conf = deepcopy(conf)
    if change == "reserved":
        conf["grants"][0]["prefix"] = "/access/"
    if change == "collision":
        conf["grants"] *= 2
    if change == "upstream":
        conf["grants"][0]["upstream"] += "\nlog bad"
    if change == "extra":
        conf["grants"][0]["shell"] = "arbitrary"
    if change == "traversal":
        conf["state"] += "/../other"
    with pytest.raises(ValueError):
        configuration(conf)


@pytest.mark.parametrize("field", ["previous", "package", "app", "service"])
def test_typed_request_failures_are_closed(setup, field):
    value = deepcopy(setup[-1])
    value[field] = []
    with pytest.raises(ValueError):
        request(value)


class ManagerFixture(Runtime):
    """Simulates ONLY systemd; real package writes, CAS and recovery run unchanged."""

    def __init__(self, config, **options):
        super().__init__(config, **options)
        self.restarts, self.loaded, self.fail_after_restart = 0, False, False

    def preflight(self):
        pass

    def listener_precondition(self, current):
        pass

    def command(self, argv):
        if argv[1] == "restart":
            self.restarts += 1
            self.loaded = True
            if self.fail_after_restart:
                raise TimeoutError("lost reply after actual manager effect")
        return b""

    def health(self, record):
        expected = unit(
            self.config, self.code / ("release-" + record["digest"]), record["package"]
        )
        return self.loaded and self.unit_path.read_bytes() == expected


def envelope(c, value, raw=None, action="apply"):
    import base64

    if isinstance(raw, (str, Path)):
        raw = Path(raw).read_bytes()  # The gateway now passes its private spool.

    return dict(
        schema="dm.home-service-executor/v1",
        action=action,
        capability=sha(canonical(c)),
        request_id=value["request_id"],
        digest=value["package"]["sha256"],
        previous=value["previous"],
        package=base64.b64encode(raw).decode() if raw is not None else None,
    )


def test_receiving_apply_recovery_and_compatible_rollback(setup):
    c, _, _, raw, spec, _, value = setup
    worker = ManagerFixture(c)
    (Path(c["data"]) / "valuable.db").write_bytes(b"private existing data")
    worker.fail_after_restart = True
    with pytest.raises(TimeoutError):
        worker.run(envelope(c, value, raw))
    assert worker.restarts == 1
    worker.fail_after_restart = False
    assert worker.run(envelope(c, value, action="observe"))["state"] == "ready"
    assert worker.run(envelope(c, value, raw))["state"] == "ready"
    assert worker.restarts == 1
    changed, _ = archive(source=b'console.log("successor");')
    successor = deepcopy(value)
    successor.update(request_id="successor", previous=sha(raw))
    successor["package"]["sha256"] = sha(changed)
    assert worker.run(envelope(c, successor, changed))["state"] == "ready"
    assert worker.run(envelope(c, value, action="observe"))["state"] == "superseded"
    rollback = deepcopy(value)
    rollback.update(request_id="rollback", previous=sha(changed))
    assert worker.run(envelope(c, rollback, raw))["state"] == "ready"
    assert worker.restarts == 3
    assert (Path(c["data"]) / "valuable.db").read_bytes() == b"private existing data"
    assert "NoNewPrivileges=true" in worker.unit_path.read_text()
    assert "ReadWritePaths=" + c["data"] in worker.unit_path.read_text()



def test_selected_receiver_capacity_preserves_and_extends_receipts(setup):
    c, _, _, raw, _, _, value = setup
    old = ManagerFixture(c)
    assert old.run(envelope(c, value, raw))["state"] == "ready"
    original = old.root / ("operation-" + value["request_id"] + ".json")
    receipt = original.read_bytes()
    for number in range(127):
        (old.root / f"operation-historical-{number}.json").write_bytes(receipt)
    next_value = dict(value, request_id="successor", previous=sha(raw))
    with pytest.raises(ValueError, match="service_receipt_capacity"):
        old.run(envelope(c, next_value, raw))
    assert old.run(envelope(c, value, raw))["state"] == "ready"
    new = ManagerFixture(c, receipt_limit=256)
    assert new.run(envelope(c, next_value, raw))["state"] == "ready"
    assert original.read_bytes() == receipt
    for number in range(127, 254):
        (old.root / f"operation-historical-{number}.json").write_bytes(receipt)
    assert len(list(old.root.glob("operation-*.json"))) == 256
    retry = envelope(c, dict(next_value, request_id="too-many"), raw)
    before_limit = {path.name: path.read_bytes() for path in old.root.glob("operation-*.json")}
    with pytest.raises(ValueError, match="service_receipt_capacity"):
        new.run(retry)
    assert {path.name: path.read_bytes() for path in old.root.glob("operation-*.json")} == before_limit
    assert new.run(envelope(c, next_value, raw))["state"] == "ready"
    assert new.restarts == 1

    larger = ManagerFixture(c, receipt_limit=512)
    selected = larger.run(retry)
    assert selected["state"] == "ready"
    assert selected["digest"] == sha(raw)
    assert larger.run(retry) == selected
    assert larger.restarts == 1
    after_limit = {path.name: path.read_bytes() for path in old.root.glob("operation-*.json")}
    assert after_limit.keys() - before_limit.keys() == {"operation-too-many.json"}
    assert all(after_limit[name] == data for name, data in before_limit.items())
    assert new.run(retry) == selected
    with pytest.raises(ValueError, match="service_receipt_capacity"):
        new.run(envelope(c, dict(next_value, request_id="at-lower-limit"), raw))


def test_gateway_receipt_override_selects_an_existing_target_without_rekeying(setup):
    _, _, conf, _, _, _, _ = setup
    target = key(conf['grants'][0]['receiver'])
    selected = dict(conf, receipt_limits={target: 512})
    assert configuration(selected)['grants'] == configuration(conf)['grants']
    for invalid in ({'other': 512}, {target: 513}, {target: True}):
        with pytest.raises(ValueError, match='invalid_service_receipt_limits'):
            configuration(dict(conf, receipt_limits=invalid))

def test_wrong_owner_predecessor_or_current_unit_never_restarts(setup):
    c, _, _, raw, _, _, value = setup
    worker = ManagerFixture(c)
    denied = envelope(c, value, raw)
    denied["capability"] = "f" * 64
    with pytest.raises(ValueError, match="capability"):
        worker.run(denied)
    worker.run(envelope(c, value, raw))
    next_value = deepcopy(value)
    next_value["request_id"] = "another"
    with pytest.raises(ValueError, match="predecessor"):
        worker.run(envelope(c, next_value, raw))
    next_value["previous"] = sha(raw)
    worker.unit_path.write_text("different current operator unit")
    with pytest.raises(ValueError, match="concurrent_unit"):
        worker.run(envelope(c, next_value, raw))
    assert worker.restarts == 1


def test_symlink_in_existing_release_is_never_served(setup):
    c, _, _, raw, _, _, value = setup
    worker = ManagerFixture(c)
    release = worker.code / ("release-" + sha(raw))
    release.mkdir()
    (release / "main.js").symlink_to("/etc/passwd")
    with pytest.raises(ValueError):
        worker.run(envelope(c, value, raw))
    assert worker.restarts == 0


def app_fixture(tmp_path, conf, raw, artifact):
    authority = Authority()
    token = tmp_path / "owner-token"
    token.write_text("own-test-token")
    token.chmod(0o600)

    class Broker:
        state_value = {"schema": 1, "entries": [artifact]}

        def state(self):
            return self.state_value

        def open(self, target, **kwargs):
            assert (
                artifact["artifact_ref"] in target and artifact["version_ref"] in target
            )
            stream = io.BytesIO(raw)
            stream.headers = {"X-Home-Version": artifact["version_ref"]}
            return stream

    broker = Broker()
    home = dict(
        owner_being_ref="owner-one",
        owner_revision="v1",
        owner_token_file=str(token),
        public_url="https://one.example",
        vpn_url="https://one.vpn",
    )
    app = Application(
        {
            "homes": {"one": home},
            "content_public_url": "https://content.example",
            "content_vpn_url": "https://content.vpn",
        },
        authority,
        Sessions(tmp_path / "sessions"),
        backends={"one": broker},
        service_deployments=conf,
    )
    app.registry.register(
        home="one",
        owner="owner-one",
        state=broker.state(),
        expected_revision=0,
        known_actor=authority.actor,
        known_tribe=lambda _: True,
    )
    return app, broker


@pytest.mark.parametrize("guard_rotation", [False, True])
def test_actual_owner_auth_registry_finalize_and_http_audience(
    setup, tmp_path, monkeypatch, guard_rotation
):
    import urllib.request
    import urllib.error

    c, _, conf, raw, _, artifact, value = setup
    if guard_rotation:
        conf['grants'][0]['routes']['maintenance'] = [guard_fixture('original')]
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    worker = ManagerFixture(c)
    monkeypatch.setattr(
        app.service_deployments,
        "execute",
        lambda g, v, raw=None: worker.run(
            envelope(c, v, raw, "apply" if raw else "observe")
        ),
    )
    route_calls = []

    def route(*args, **kwargs):
        route_calls.append(1)
        return {"state": "complete"}

    monkeypatch.setattr(app.service_deployments, "route", route)
    with pytest.raises(ValueError, match="owner_denied"):
        app.owner("one", "another-token", "service-deploy", value)
    assert worker.restarts == 0
    result = app.owner("one", "own-test-token", "service-deploy", value)
    assert result["state"] == "publication-required" and worker.restarts == 1
    if guard_rotation:
        journal = app.service_deployments.journal
        original = journal.latest_for_idempotency_key(key(c)+':'+value['request_id'])
        app.service_deployments.config['grants'][0]['routes']['maintenance'].append(guard_fixture('added'))
        assert app.owner("one", "own-test-token", "service-deploy", value)['state'] == 'publication-required'
        retained = journal.latest_for_idempotency_key(key(c)+':'+value['request_id'])
        assert retained['operation_id'] == original['operation_id'] and retained['intent'] == original['intent']
    assert (
        app.owner("one", "own-test-token", "service-deploy", value)["state"]
        == "publication-required"
    )
    assert worker.restarts == 1
    changed = deepcopy(value)
    changed["app"]["summary"] = "different bytes, same request"
    with pytest.raises(ValueError, match="request_conflict"):
        app.owner("one", "own-test-token", "service-deploy", changed)
    entry = dict(
        artifact_ref="b" * 32,
        kind="link",
        url=result["url"],
        application={"schema": "dm.application/v1", "mode": "shared"},
        title="Workshop",
        summary="Own workshop",
        **value["audience"],
    )
    entry["version_ref"] = version_digest(entry)
    finalize = {
        "request": value,
        "resource": entry["artifact_ref"],
        "version": entry["version_ref"],
    }
    with pytest.raises(ValueError, match="exact_app"):
        app.owner("one", "own-test-token", "service-finalize", finalize)
    broker.state_value["entries"].append(entry)
    app.owner("one", "own-test-token", "sync", {})
    assert (
        app.owner("one", "own-test-token", "service-finalize", finalize)["state"]
        == "complete"
    )
    assert app.owner("one", "own-test-token", "service-deploy", value)["retained"]
    with serving(handler(app)) as url:

        def status(actor=None, **headers):
            req = urllib.request.Request(
                url + "/service-access/s-" + key(c),
                headers={"Host": "one.example", **headers},
            )
            if actor:
                token = app.sessions.issue(
                    home="one",
                    subject=app.authority.actor(actor),
                    origin="https://one.example",
                )
                req.add_header("Cookie", "__Host-home=" + token)
            try:
                with urllib.request.urlopen(req, timeout=3) as response:
                    return response.status
            except urllib.error.HTTPError as e:
                code = e.code
                e.close()
                return code

        assert status() == 401
        assert status(**{"Upgrade": "websocket", "Connection": "Upgrade"}) == 401
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        req = urllib.request.Request(url + "/service-access/s-" + key(c), headers={
            "Host": "one.example", "Sec-Fetch-Dest": "document",
            "X-Forwarded-Uri": "/workshop/?tab=cases"})
        with pytest.raises(urllib.error.HTTPError) as redirect:
            urllib.request.build_opener(NoRedirect).open(req, timeout=3)
        with redirect.value as response:
            assert response.code == 302
            assert response.headers["Location"] == "/access/sso/start?return=%2Fworkshop%2F%3Ftab%3Dcases"
        assert app.service_deployments.login_return("one", "s-" + key(c), "//other.example/") == "/workshop/"
        assert app.service_deployments.login_return("one", "s-" + key(c), "/owner/") == "/workshop/"
        assert status("human-two") == 403
        assert status("human-one") == 204
        assert status(
            "human-one",
            **{"X-Forwarded-Method": "POST", "Origin": "https://other.example"},
        ) in (403, 404)
        assert (
            status(
                "human-one",
                **{"X-Forwarded-Method": "POST", "Origin": "https://one.example"},
            )
            == 204
        )
        # A non-public slot keeps its sign-in/deny answers on a transient
        # publication miss: 503 is reserved for public audiences.
        app.publication = lambda home, **k: {"schema": 1, "entries": []}
        try:
            assert status() == 401 and status("human-one") == 403
        finally:
            del app.publication
        app.service_deployments.config["grants"].clear()
        assert status("human-one") == 403


def test_public_audience_serves_anonymous_until_pending_deployment(setup, tmp_path, monkeypatch):
    import urllib.request
    import urllib.error

    c, _, conf, raw, _, artifact, value = setup
    value = dict(value, audience={"visibility": "public", "recipients": [], "tribes": []})
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    # Every lookup here is uncached; the bounded cache has its own tests below.
    app.service_deployments.access_cache_seconds = 0
    worker = ManagerFixture(c)
    monkeypatch.setattr(
        app.service_deployments,
        "execute",
        lambda g, v, raw=None: worker.run(
            envelope(c, v, raw, "apply" if raw else "observe")
        ),
    )
    monkeypatch.setattr(app.service_deployments, "route", lambda *a, **k: {"state": "complete"})
    result = app.owner("one", "own-test-token", "service-deploy", value)
    assert result["state"] == "publication-required"
    entry = dict(
        artifact_ref="b" * 32,
        kind="link",
        url=result["url"],
        application={"schema": "dm.application/v1", "mode": "shared"},
        title="Workshop",
        summary="Own workshop",
        **value["audience"],
    )
    entry["version_ref"] = version_digest(entry)
    broker.state_value["entries"].append(entry)
    app.owner("one", "own-test-token", "sync", {})
    finalize = {"request": value, "resource": entry["artifact_ref"], "version": entry["version_ref"]}
    assert app.owner("one", "own-test-token", "service-finalize", finalize)["state"] == "complete"
    with serving(handler(app)) as url:

        def access(actor=None, **headers):
            req = urllib.request.Request(
                url + "/service-access/s-" + key(c),
                headers={"Host": "one.example", "X-Forwarded-Uri": "/workshop/", **headers},
            )
            if actor:
                token = app.sessions.issue(
                    home="one", subject=app.authority.actor(actor), origin="https://one.example")
                req.add_header("Cookie", "__Host-home=" + token)

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            try:
                with urllib.request.build_opener(NoRedirect).open(req, timeout=3) as response:
                    return response.status, response.headers.get_all("Set-Cookie") or []
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.headers.get_all("Set-Cookie") or []

        document = {"Sec-Fetch-Dest": "document", "Accept": "text/html"}
        api = {"Accept": "application/json", "X-Forwarded-Uri": "/workshop/api/state"}
        websocket = {"Upgrade": "websocket", "Connection": "Upgrade", "X-Forwarded-Uri": "/workshop/ws"}
        # Anonymous visitors are served; no identity or session is minted.
        for headers in (document, api, websocket):
            assert access(**headers) == (204, [])
        assert access(**{"X-Forwarded-Method": "POST", "Origin": "https://other.example"})[0] in (403, 404)
        assert access(**{"X-Forwarded-Method": "POST"})[0] == 403
        assert access(**{"X-Forwarded-Method": "POST", "Origin": "https://one.example"}) == (204, [])
        assert access("human-two")[0] == 204 and access("human-one")[0] == 204
        assert access(**{"X-Daimon-Vpn": "1", "Host": "one.vpn"})[0] != 204
        # A transient publication lookup failure is 503, never a sign-in
        # prompt: a registry/backend projection race (empty publication) or
        # an unreachable backend. Signing in could not help a public slot.
        original = app.publication
        monkeypatch.setattr(app, "publication", lambda home, **k: {"schema": 1, "entries": []})
        for headers in (document, api, websocket):
            assert access(**headers)[0] == 503
        assert access("human-one")[0] == 503

        def unreachable(home, **k):
            raise urllib.error.URLError("timed out")
        monkeypatch.setattr(app, "publication", unreachable)
        assert access(**api)[0] == 503 and access(**document)[0] == 503
        # One immediate re-check absorbs a single racing observation.
        calls = []

        def racing(home, **k):
            calls.append(home)
            return {"schema": 1, "entries": []} if len(calls) == 1 else original(home, **k)
        monkeypatch.setattr(app, "publication", racing)
        assert access(**api) == (204, []) and len(calls) == 2
        monkeypatch.setattr(app, "publication", original)
        assert access(**api) == (204, [])
        # A pending newer deployment keeps the finalized publication serving.
        successor = dict(value, request_id="successor", previous=sha(raw))
        assert app.owner("one", "own-test-token", "service-deploy", successor)["state"] == "publication-required"
        for headers in (document, api, websocket):
            assert access(**headers) == (204, [])
        assert access("human-one")[0] == 204


def finalized_slot(setup, tmp_path, monkeypatch, visibility):
    c, _, conf, raw, _, artifact, value = setup
    value = dict(value, audience={"visibility": visibility, "recipients": [], "tribes": []})
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    worker = ManagerFixture(c)
    monkeypatch.setattr(
        app.service_deployments,
        "execute",
        lambda g, v, raw=None: worker.run(envelope(c, v, raw, "apply" if raw else "observe")),
    )
    monkeypatch.setattr(app.service_deployments, "route", lambda *a, **k: {"state": "complete"})
    result = app.owner("one", "own-test-token", "service-deploy", value)
    entry = dict(
        artifact_ref="b" * 32, kind="link", url=result["url"],
        application={"schema": "dm.application/v1", "mode": "shared"},
        title="Workshop", summary="Own workshop", **value["audience"],
    )
    entry["version_ref"] = version_digest(entry)
    broker.state_value["entries"].append(entry)
    app.owner("one", "own-test-token", "sync", {})
    finalize = {"request": value, "resource": entry["artifact_ref"], "version": entry["version_ref"]}
    assert app.owner("one", "own-test-token", "service-finalize", finalize)["state"] == "complete"
    deployments = app.service_deployments
    now = [1000.0]
    deployments.clock = lambda: now[0]
    calls = []
    original = app.publication

    def counted(home, **k):
        calls.append(home)
        return original(home, **k)
    monkeypatch.setattr(app, "publication", counted)

    def decide(actor=None):
        subject = app.authority.actor(actor) if actor else None
        return deployments.decision(app, "one", subject, "s-" + key(c))
    return app, deployments, decide, calls, now, original, value, raw


def test_public_access_cache_is_bounded_and_closed_by_a_new_deployment(setup, tmp_path, monkeypatch):
    app, deployments, decide, calls, now, original, value, raw = finalized_slot(
        setup, tmp_path, monkeypatch, "public")
    assert decide() == "allow" and len(calls) == 1
    # Within the bound the verified decision is reused: anonymous and signed-in.
    assert decide() == "allow" and decide("human-two") == "allow" and len(calls) == 1
    # A publication change is seen once the bound expires, never later.
    monkeypatch.setattr(app, "publication", lambda home, **k: {"schema": 1, "entries": []})
    now[0] += deployments.access_cache_seconds - 0.01
    assert decide() == "allow"
    now[0] += 0.02
    assert decide() == "unavailable" and decide("human-one") == "unavailable"
    monkeypatch.setattr(app, "publication", original)
    assert decide() == "allow"
    # A pending deployment with a narrower audience counts at once, inside the
    # bound, from the journal re-read alone (explicit invalidation disabled).
    monkeypatch.setattr(deployments, "forget_access", lambda target=None: None)
    successor = dict(value, request_id="successor", previous=sha(raw),
                     audience={"visibility": "human", "recipients": [], "tribes": []})
    assert app.owner("one", "own-test-token", "service-deploy", successor)["state"] == "publication-required"
    assert decide() == "deny" and decide("human-two") == "deny"
    assert decide("human-one") == "allow"


def refusing(code="service_operator_ancestry_required"):
    return lambda g, v, raw=None: {"state": "refused", "error": code, "digest": v["package"]["sha256"]}


def test_definitive_refusal_closes_the_request_and_keeps_the_service(setup, tmp_path, monkeypatch):
    app, deployments, decide, *_, value, raw = finalized_slot(setup, tmp_path, monkeypatch, "human")
    working = deployments.execute
    monkeypatch.setattr(deployments, "execute", refusing())
    refused = dict(value, request_id="refused", previous=sha(raw))
    result = app.owner("one", "own-test-token", "service-deploy", refused)
    assert (result["state"], result["error"]) == ("refused", "service_operator_ancestry_required")
    # The finalized release keeps serving exactly its own audience.
    assert decide("human-one") == "allow" and decide() == "deny" and decide("human-two") == "deny"
    # The same request returns its retained reason and is never dispatched.
    monkeypatch.setattr(deployments, "execute", lambda *a: pytest.fail("closed request dispatched"))
    assert app.owner("one", "own-test-token", "service-deploy", refused) == {**result, "retained": True}
    # A corrected request is not held back by the refused one.
    monkeypatch.setattr(deployments, "execute", working)
    corrected = dict(refused, request_id="corrected")
    assert app.owner("one", "own-test-token", "service-deploy", corrected)["state"] == "publication-required"


def test_package_failure_before_dispatch_closes_with_a_safe_reason(setup, tmp_path, monkeypatch):
    app, deployments, decide, *_, value, raw = finalized_slot(setup, tmp_path, monkeypatch, "human")

    def unreachable(*args, **kwargs):
        raise OSError("http://private.example/secret")
    monkeypatch.setattr(app.backends["one"], "open", unreachable)
    monkeypatch.setattr(deployments, "execute", lambda *a: pytest.fail("dispatched"))
    result = app.owner("one", "own-test-token", "service-deploy",
                       dict(value, request_id="lost-package", previous=sha(raw)))
    assert (result["state"], result["error"]) == ("refused", "service_package_unavailable")
    assert deployments.journal.open_operations() == [] and decide("human-one") == "allow"


def test_uncertain_dispatch_stays_open_names_itself_and_keeps_serving(setup, tmp_path, monkeypatch):
    app, deployments, decide, *_, value, raw = finalized_slot(setup, tmp_path, monkeypatch, "public")
    monkeypatch.setattr(deployments, "execute", lambda g, v, raw=None: {
        "state": "uncertain", "digest": v["package"]["sha256"]})
    lost = dict(value, request_id="lost", previous=sha(raw))
    assert app.owner("one", "own-test-token", "service-deploy", lost)["state"] == "uncertain"
    assert decide() == "allow" and decide("human-two") == "allow"
    # A refusal after an uncertain dispatch proves nothing: still open.
    monkeypatch.setattr(deployments, "execute", refusing())
    assert app.owner("one", "own-test-token", "service-deploy", lost)["state"] == "refused"
    assert [o["state"] for o in deployments.journal.open_operations()] == ["runtime-dispatching"]
    blocked = app.owner("one", "own-test-token", "service-deploy", dict(lost, request_id="next"))
    assert (blocked["state"], blocked["error"]) == ("blocked", "service_pending_operation")
    assert blocked["pending"] == {"request_id": "lost", "state": "runtime-dispatching",
                                  "error": "service_operator_ancestry_required"}
    assert deployments.journal.latest_for_target(key(setup[0]))["idempotency_key"].endswith(":lost")


def test_pending_wider_audience_never_admits_anyone_new(setup, tmp_path, monkeypatch):
    app, deployments, decide, *_, value, raw = finalized_slot(setup, tmp_path, monkeypatch, "human")
    wider = dict(value, request_id="wider", previous=sha(raw),
                 audience={"visibility": "public", "recipients": [], "tribes": []})
    assert app.owner("one", "own-test-token", "service-deploy", wider)["state"] == "publication-required"
    assert decide("human-one") == "allow"
    assert decide() == "deny" and decide("human-two") == "deny"


@pytest.mark.parametrize("other_outcome", ["applied", "uncertain"])
@pytest.mark.parametrize("own_failure", ["package", "refused"])
def test_stale_planned_read_never_closes_another_instances_dispatch(
        setup, tmp_path, monkeypatch, other_outcome, own_failure):
    """Two gateways share the journal; one dispatches while the other waits."""
    from contextlib import contextmanager

    app, deployments, decide, *_, value, raw = finalized_slot(setup, tmp_path, monkeypatch, "public")
    narrower = dict(value, request_id="narrower", previous=sha(raw),
                    audience={"visibility": "human", "recipients": [], "tribes": []})
    working, journal = deployments.execute, deployments.journal
    lost = lambda g, v, raw=None: {"state": "uncertain", "digest": v["package"]["sha256"]}
    original_lock, raced = journal.mutation_lock, []

    @contextmanager
    def raced_lock(operation_id):
        if not raced:
            raced.append(operation_id)
            # The other instance completes its whole dispatch first.
            grant = deployments.config["grants"][0]
            with original_lock(operation_id):
                journal.advance(operation_id, "runtime-dispatching")
                observed = (working if other_outcome == "applied" else lost)(grant, narrower, raw)
                if observed["state"] == "ready":
                    journal.advance(operation_id, "runtime-applied", runtime_observation=observed)
        with original_lock(operation_id) as held:
            yield held
    monkeypatch.setattr(journal, "mutation_lock", raced_lock)
    if own_failure == "package":
        def unreachable(*args, **kwargs):
            raise OSError("unreachable")
        monkeypatch.setattr(app.backends["one"], "open", unreachable)
        monkeypatch.setattr(deployments, "execute", lost)
    else:
        monkeypatch.setattr(deployments, "execute", refusing())
    app.owner("one", "own-test-token", "service-deploy", narrower)
    op = journal.latest_for_idempotency_key(key(setup[0]) + ":narrower")
    assert op["state"] in {"runtime-dispatching", "runtime-applied"}
    # The restricted audience of the possibly applied release stays in force.
    deployments.forget_access()
    assert decide() == "deny" and decide("human-two") == "deny"


def test_first_deployment_has_nothing_to_serve_until_finalized(setup, tmp_path, monkeypatch):
    c, _, conf, raw, _, artifact, value = setup
    app, _ = app_fixture(tmp_path, conf, raw, artifact)
    deployments = app.service_deployments
    monkeypatch.setattr(deployments, "execute", refusing())
    assert app.owner("one", "own-test-token", "service-deploy", value)["state"] == "refused"
    subject = app.authority.actor("human-one")
    assert deployments.decision(app, "one", subject, "s-" + key(c)) == "deny"


def test_personal_and_denied_access_decisions_are_never_cached(setup, tmp_path, monkeypatch):
    app, deployments, decide, calls, now, original, *_ = finalized_slot(
        setup, tmp_path, monkeypatch, "human")
    for expected in (1, 2, 3):
        assert decide("human-one") == "allow" and len(calls) == expected
    assert decide() == "deny" and decide("human-two") == "deny"
    assert deployments._access_cache == {}


def test_public_denial_is_not_cached(setup, tmp_path, monkeypatch):
    app, deployments, decide, calls, now, original, *_ = finalized_slot(
        setup, tmp_path, monkeypatch, "public")
    monkeypatch.setattr(app, "publication", lambda home, **k: {"schema": 1, "entries": []})
    assert decide() == "unavailable" and deployments._access_cache == {}
    monkeypatch.setattr(app, "publication", original)
    # No clock movement: the refusal was not retained.
    assert decide() == "allow"


def test_concurrent_public_misses_share_one_lookup(setup, tmp_path, monkeypatch):
    import threading
    import time

    app, deployments, decide, calls, now, original, *_ = finalized_slot(
        setup, tmp_path, monkeypatch, "public")
    started = threading.Event()

    def slow(home, **k):
        calls.append(home)
        started.set()
        time.sleep(0.3)
        return original(home, **k)
    monkeypatch.setattr(app, "publication", slow)
    results = []
    threads = [threading.Thread(target=lambda: results.append(decide())) for _ in range(32)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert results == ["allow"] * 32 and len(calls) == 1 and started.is_set()
    # A shared refusal is handed to the waiters of that flight only.
    now[0] += deployments.access_cache_seconds + 1
    calls.clear()

    def empty(home, **k):
        calls.append(home)
        time.sleep(0.3)
        return {"schema": 1, "entries": []}
    monkeypatch.setattr(app, "publication", empty)
    results.clear()
    threads = [threading.Thread(target=lambda: results.append(decide())) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert results == ["unavailable"] * 16 and len(calls) == 2  # leader + its one re-check
    assert deployments._access_cache == {}


def test_route_scope_and_concurrent_replacement_preserved(setup):
    c, g, *_ = setup
    value = {
        "name": "s-" + key(c),
        "origin": "https://one.example",
        "prefix": "/workshop/",
    }
    block = ServiceRoutes.render(value, g, g["auth_backend"])
    assert b"forward_auth" in block and b"header_up -Authorization" in block
    assert b'Cache-Control "private, no-store"' in block and b"defer" in block
    assert b"path /workshop/*" in block
    before = (g["routes"]["anchor"] + "\n").encode()
    after = ServiceRoutes.compose(before, value, block, g["routes"]["anchor"])
    assert ServiceRoutes.compose(after, value, block, g["routes"]["anchor"]) == after
    with pytest.raises(ValueError, match="concurrent_route"):
        ServiceRoutes.compose(
            after.replace(b":4187", b":4188"), value, block, g["routes"]["anchor"]
        )
    with pytest.raises(ValueError):
        ServiceRoutes.compose(
            b"handle /workshop/* {}\n" + before, value, block, g["routes"]["anchor"]
        )


def test_bare_prefix_redirects_inside_the_marked_block(setup):
    c, g, *_ = setup
    value = {"name": "s-" + key(c), "origin": "https://one.example", "prefix": "/workshop/"}
    block = ServiceRoutes.render(value, g, g["auth_backend"]).decode()
    begin, end = block.index("# BEGIN home-service:"), block.index("# END home-service:")
    redirect = ServiceRoutes.bare_redirect(value["name"], "one.example", "/workshop/")
    # Exactly the prefix without its slash; 308 keeps the method, query kept.
    assert begin < block.index(redirect) < block.index("forward_auth") < end
    assert "  path /workshop\n" in redirect and "path /workshop/*" not in redirect
    assert 'expression {query} != ""' in redirect
    assert "redir @home_service_" + value["name"] + "_bare_query /workshop/?{query} 308\n" in redirect
    # A leading-slash target alone would be parsed as a path matcher by Caddy.
    assert "redir * /workshop/ 308\n" in redirect
    assert block.count("forward_auth") == 1 and block.count("reverse_proxy") == 1


def test_owning_reconciliation_adds_redirect_to_exact_predecessor_only(setup):
    c, g, *_ = setup
    value = {"name": "s-" + key(c), "origin": "https://one.example", "prefix": "/workshop/"}
    anchor = g["routes"]["anchor"]
    block = ServiceRoutes.render(value, g, g["auth_backend"])
    redirect = ServiceRoutes.bare_redirect(value["name"], "one.example", "/workshop/").encode()
    legacy = block.replace(redirect, b"", 1)
    other = b" # BEGIN home-service:s-other\n handle /other/* {}\n # END home-service:s-other\n"
    before = b"site {\n" + other + legacy + (anchor + "\n").encode() + b" handle {}\n}\n"
    after = ServiceRoutes.compose(before, value, block, anchor)
    assert after == before.replace(legacy, block, 1)
    assert after.count(b"# BEGIN home-service:" + value["name"].encode()) == 1
    assert other in after and after.count(redirect) == 1
    # Idempotent once reconciled.
    assert ServiceRoutes.compose(after, value, block, anchor) == after
    # Any other difference in the existing block is preserved, not overwritten.
    edited = before.replace(b"header_up X-Daimon-Vpn 0", b"header_up X-Daimon-Vpn 1")
    with pytest.raises(ValueError, match="concurrent_route"):
        ServiceRoutes.compose(edited, value, block, anchor)
    with pytest.raises(ValueError, match="concurrent_route"):
        ServiceRoutes.compose(before.replace(b":4187", b":4188"), value, block, anchor)


def test_no_capability_is_inherited_from_home_owner_token(tmp_path):
    raw, _ = archive()
    _, _, _, _, _, artifact, value = setup.__wrapped__(tmp_path)
    conf = {
        "schema": "dm.home-service-capabilities/v1",
        "state": str(tmp_path / "empty-grants"),
        "grants": [],
    }
    app, _ = app_fixture(tmp_path, conf, raw, artifact)
    with pytest.raises(ValueError, match="capability_denied"):
        app.owner("one", "own-test-token", "service-deploy", value)


def test_real_host_mismatch_refuses_before_manager_or_package_write(setup):
    worker = Runtime(setup[0])
    with pytest.raises(ValueError, match="host_profile_mismatch"):
        worker.run(envelope(setup[0], setup[-1], setup[3]))
    assert not list(worker.root.iterdir())


def test_actual_listening_socket_must_belong_to_selected_pid(setup):
    import socket

    c = deepcopy(setup[0])
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        c["port"] = server.getsockname()[1]
        worker = Runtime(c)
        assert worker.owns_listener(os.getpid())
        assert not worker.owns_listener(os.getppid())
        with pytest.raises(ValueError, match="existing_listener"):
            worker.listener_precondition(None)


def test_fixed_transport_sends_only_closed_capability_envelope(setup, tmp_path):
    import sys
    from clusterctl.homes.service_deploy import Deployments

    c, g, conf, raw, _, _, value = setup
    script = tmp_path / "receiver-fixture.py"
    script.write_text(
        "import sys,json\nv=json.load(sys.stdin)\n"
        'assert set(v)==set("schema action capability request_id digest previous package".split())\n'
        'print(json.dumps({"state":"ready","digest":v["digest"]}))\n'
    )
    conf = deepcopy(conf)
    conf["grants"][0]["command"] = [sys.executable, str(script)]
    deployer = Deployments(conf)
    assert deployer.execute(conf["grants"][0], value, raw) == {
        "state": "ready",
        "digest": sha(raw),
    }


def test_transport_timeout_is_not_an_apply_retry(setup, monkeypatch):
    import subprocess
    from clusterctl.homes.service_deploy import Deployments

    c, g, conf, raw, _, _, value = setup
    calls = []

    def lost(*args, **kwargs):
        calls.append(1)
        raise subprocess.TimeoutExpired(args[0], 100)

    monkeypatch.setattr(subprocess, "Popen", lost)
    result = Deployments(conf).execute(g, value, raw)
    assert result == {"state": "uncertain", "digest": sha(raw)}
    assert calls == [1]


def test_owner_revocation_after_package_fetch_prevents_apply(
    setup, tmp_path, monkeypatch
):
    _, _, conf, raw, _, artifact, value = setup
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    original = broker.open

    def revoke(*args, **kwargs):
        stream = original(*args, **kwargs)
        from dataclasses import replace

        app.authority.people["owner-one"] = replace(
            app.authority.people["owner-one"], enabled=False
        )
        return stream

    monkeypatch.setattr(broker, "open", revoke)
    monkeypatch.setattr(
        app.service_deployments,
        "execute",
        lambda *args: pytest.fail("revoked execution"),
    )
    with pytest.raises(ValueError, match="owner_revoked"):
        app.owner("one", "own-test-token", "service-deploy", value)


def test_one_command_uses_existing_link_sync_and_exact_completed_retry(
    setup, tmp_path, monkeypatch
):
    import urllib.request
    from types import SimpleNamespace
    from clusterctl.homes.service_publish import publish

    c, _, conf, raw, _, artifact, value = setup
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    worker = ManagerFixture(c)
    monkeypatch.setattr(
        app.service_deployments,
        "execute",
        lambda g, v, raw=None: worker.run(
            envelope(c, v, raw, "apply" if raw else "observe")
        ),
    )
    monkeypatch.setattr(
        app.service_deployments, "route", lambda *args, **kwargs: {"state": "complete"}
    )
    links = []

    def link(binding, args):
        links.append(args.url)
        row = dict(
            artifact_ref="b" * 32,
            id=args.id,
            kind="link",
            url=args.url,
            application={"schema": "dm.application/v1", "mode": "shared"},
            title=args.title,
            summary=args.summary,
            **value["audience"],
        )
        row["version_ref"] = version_digest(row)
        broker.state_value["entries"].append(row)
        publisher.owner_request(binding, "sync", {})

    publisher = SimpleNamespace(
        owner_request=None,
        NoRedirect=urllib.request.HTTPRedirectHandler,
        private_token=lambda _: "own-test-token",
        publish=link,
        submitted_state=lambda _: broker.state_value,
    )
    with serving(handler(app, owner=True)) as url:
        binding = {
            "access": {
                "owner_url": url,
                "home_ref": "one",
                "owner_token_file": "unused-fixture",
            }
        }
        result = publish(publisher, binding, value)
        assert result["state"] == "complete"
        assert publish(publisher, binding, value)["retained"]
    assert publisher.owner_request is None
    assert worker.restarts == 1 and len(links) == 1


def run_publish(monkeypatch, capsys, *argv):
    import sys
    from clusterctl.homes import service_publish

    monkeypatch.setattr(sys, "argv", ["daimon-home-service", *map(str, argv)])
    with pytest.raises(SystemExit) as stopped:
        service_publish.main()
    return stopped.value.code, json.loads(capsys.readouterr().out)


def owner_files(tmp_path, value, url="http://127.0.0.1:9"):
    """The smallest real publisher module, binding and request an owner holds."""
    publisher, binding, manifest = (tmp_path / n for n in ("home.py", "binding.json", "deployment.json"))
    publisher.write_text(
        "import json, urllib.request\nfrom pathlib import Path\n"
        "NoRedirect = urllib.request.HTTPRedirectHandler\nowner_request = None\n"
        "def private_token(_): return 'own-test-token'\n"
        "def read_binding(path): return json.loads(Path(path).read_text())\n"
    )
    binding.write_text(json.dumps({"access": {"owner_url": url, "home_ref": "one", "owner_token_file": "unused"}}))
    manifest.write_text(json.dumps(value))
    for file in (publisher, binding, manifest):
        file.chmod(0o600)
    return ["--publisher", publisher, "--binding", binding, "--request", manifest], manifest


@pytest.mark.parametrize("case", ["permissions", "invalid", "missing", "adapter", "token"])
def test_a_local_refusal_says_that_nothing_was_sent(setup, tmp_path, monkeypatch, capsys, case):
    value = setup[-1]
    argv, manifest = owner_files(tmp_path, dict(value, schema="other") if case == "invalid" else value)
    if case == "permissions":
        manifest.chmod(0o664)
    if case == "missing":
        manifest.unlink()
    if case == "adapter":
        argv, _ = owner_files(tmp_path, value, "https://elsewhere.example")
    if case == "token":
        publisher = argv[1]
        publisher.write_text(publisher.read_text().replace(
            "return 'own-test-token'", "return Path('/nonexistent/token').read_text()"))
    code, answer = run_publish(monkeypatch, capsys, *argv)
    assert code == 3 and answer["state"] == "not-sent"
    if case == "permissions":
        assert answer["error"] == "deployment.json: permissions 0664, 0600 required"


def test_an_owner_refusal_after_sending_keeps_its_closed_reason(setup, tmp_path, monkeypatch, capsys):
    _, _, conf, raw, _, artifact, value = setup
    app, _ = app_fixture(tmp_path, conf, raw, artifact)
    unknown = dict(value, package=dict(value["package"], version="f" * 64))
    with serving(handler(app, owner=True)) as url:
        argv, _ = owner_files(tmp_path, unknown, url)
        code, answer = run_publish(monkeypatch, capsys, *argv)
    assert code == 2 and answer["state"] == "unconfirmed"
    assert answer["error"] == "service_own_committed_package_required"


def test_a_local_failure_after_sending_stays_uncertain(setup, tmp_path, monkeypatch):
    from types import SimpleNamespace
    import urllib.request
    from clusterctl.homes import service_publish

    _, _, conf, raw, _, artifact, value = setup
    app, broker = app_fixture(tmp_path, conf, raw, artifact)
    monkeypatch.setattr(app.service_deployments, "deploy", lambda *a, **k: {
        "state": "publication-required", "url": "https://one.example/workshop/"})
    tokens = iter(["own-test-token"])

    def token(_):
        try:
            return next(tokens)
        except StopIteration:
            raise ValueError("private_token_gone") from None

    publisher = SimpleNamespace(
        owner_request=None, NoRedirect=urllib.request.HTTPRedirectHandler, private_token=token,
        publish=lambda binding, args: publisher.owner_request(binding, "sync", {}),
        submitted_state=lambda _: broker.state_value)
    with serving(handler(app, owner=True)) as url:
        binding = {"access": {"owner_url": url, "home_ref": "one", "owner_token_file": "unused"}}
        with pytest.raises(ValueError, match="private_token_gone"):
            service_publish.publish(publisher, binding, value)


def test_route_executor_logs_its_closed_reason_only_for_its_operator(setup, tmp_path, monkeypatch, capsys):
    import io
    import sys
    from types import SimpleNamespace
    from clusterctl.homes import service_routes

    config = service_routes.declaration(setup[1], "https://one.example")
    file = tmp_path / "route.json"
    file.write_text(json.dumps(config))
    file.chmod(0o600)
    call = {"schema": "dm.home-service-route-call/v1", "capability": sha(canonical(config))}
    for error, logged in ((ValueError("conversation_route_maintenance_unavailable"),
                           "conversation_route_maintenance_unavailable"),
                          (OSError("/private/path unreadable"), "OSError")):
        def refuse(*args, **kwargs):
            raise error
        monkeypatch.setattr(ServiceRoutes, "reconcile", refuse)
        monkeypatch.setattr(sys, "argv", ["service_routes", "--config", str(file)])
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(canonical(call))))
        with pytest.raises(SystemExit) as stopped:
            service_routes.main()
        out = capsys.readouterr()
        assert stopped.value.code == 2 and json.loads(out.out) == {"state": "unconfirmed"}
        assert out.err == "service_route_refused: " + logged + "\n"


def test_route_helper_accepts_only_operator_declaration_digest(setup, monkeypatch):
    from clusterctl.homes.service_routes import apply, declaration

    _, g, *_ = setup
    config = declaration(g, "https://one.example")
    monkeypatch.setattr(
        ServiceRoutes,
        "reconcile",
        lambda *args, **kwargs: {"state": "complete", "route_loaded": True},
    )
    call = {
        "schema": "dm.home-service-route-call/v1",
        "capability": sha(canonical(config)),
    }
    assert apply(config, call)["state"] == "complete"
    for bad in ({**call, "config": "/another/file"}, {**call, "capability": "0" * 64}):
        with pytest.raises(ValueError):
            apply(config, bad)


def test_rendered_route_adapts_with_actual_caddy_when_available(setup, tmp_path):
    import json
    import shutil
    import subprocess

    executable = shutil.which("caddy")
    if not executable:
        pytest.skip("Caddy binary is optional in this source-only test environment")
    c, g, *_ = setup
    request = {
        "name": "s-" + key(c),
        "origin": "https://one.example",
        "prefix": g["prefix"],
    }
    block = ServiceRoutes.render(request, g, g["auth_backend"])
    config = tmp_path / "service.Caddyfile"
    config.write_bytes(
        b"http://one.example {\n" + block + b' handle {\n  respond "fallback"\n }\n}\n'
    )
    result = subprocess.run(
        [executable, "adapt", "--config", str(config), "--adapter", "caddyfile"],
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr.decode()
    adapted = json.loads(result.stdout)
    wire = json.dumps(adapted)
    assert "/service-access/s-" + key(c) in wire
    assert "/workshop/*" in wire


def test_new_release_is_readable_under_private_operator_umask(setup):
    c, _, _, _, _, _, value = setup
    raw, _ = archive(name="src/main.js")
    value = deepcopy(value)
    value["package"]["sha256"] = sha(raw)
    worker = ManagerFixture(c)
    previous_umask = os.umask(0o077)
    try:
        assert worker.run(envelope(c, value, raw))["state"] == "ready"
    finally:
        os.umask(previous_umask)
    release = worker.code / ("release-" + sha(raw))
    assert release.stat().st_mode & 0o777 == 0o755
    assert (release / "src").stat().st_mode & 0o777 == 0o755
    assert (release / "src/main.js").stat().st_mode & 0o777 == 0o644


def test_verified_runtime_file_can_exceed_small_operator_record_limit(setup):
    c, _, _, _, _, _, value = setup
    code = b'/*' + b'vendored code ' * 6000 + b'*/'
    raw, _ = archive(source=code)
    value = deepcopy(value)
    value['package']['sha256'] = sha(raw)
    worker = ManagerFixture(c)
    assert worker.run(envelope(c, value, raw))['state'] == 'ready'
    assert (worker.code / ('release-' + sha(raw)) / 'main.js').read_bytes() == code


def test_same_healthy_code_can_be_reattested_without_restarting(setup):
    c, _, _, raw, _, _, value = setup
    worker = ManagerFixture(c)
    assert worker.run(envelope(c, value, raw))['state'] == 'ready'
    assert worker.restarts == 1
    selected = worker.read('current.json')
    state = Path(c['data']) / 'existing-state'
    state.write_bytes(b'keep this state')
    revised = deepcopy(value)
    revised.update(request_id='new-fixed-transport', previous=selected['digest'])
    assert worker.run(envelope(c, revised, raw))['state'] == 'ready'
    assert worker.restarts == 1 and state.read_bytes() == b'keep this state'
    assert worker.read('current.json')['pins']['request_id'] == 'new-fixed-transport'


def guard_fixture(name):
    return dict(name=name, upstream='127.0.0.1:8800',
        command=['/usr/bin/python3', '-c', '{program}'], python='/usr/bin/python3',
        script='/qualified/scripts/interaction_web_maintenance.py', script_sha256='a'*64,
        config='/qualified/dashboard.toml', owner_uid=1000, health_url='http://127.0.0.1:8800/health')


def test_added_guard_compatibility_does_not_accept_any_other_grant_change(setup):
    from clusterctl.homes.service_deploy import grant_matches_recorded
    _, grant, _, _, _, _, _ = setup
    grant['routes']['maintenance'] = [guard_fixture('original')]
    recorded = sha(canonical(grant))
    expanded = deepcopy(grant)
    expanded['routes']['maintenance'].append(guard_fixture('added'))
    assert grant_matches_recorded(recorded, expanded)
    for field, value in [('upstream', '127.0.0.1:5999'), ('prefix', '/another/')]:
        changed = deepcopy(expanded)
        changed[field] = value
        assert not grant_matches_recorded(recorded, changed)
    changed = deepcopy(expanded)
    changed['receiver']['uid'] += 1
    assert not grant_matches_recorded(recorded, changed)
    changed = deepcopy(grant)
    changed['routes']['maintenance'] = []
    assert not grant_matches_recorded(recorded, changed)
    changed = deepcopy(grant)
    changed['routes']['maintenance'][0]['script_sha256'] = 'b'*64
    assert not grant_matches_recorded(recorded, changed)
    changed = deepcopy(expanded)
    changed['routes']['maintenance'].append(guard_fixture('second-added'))
    assert not grant_matches_recorded(recorded, changed)


def test_one_services_receipts_do_not_consume_anothers_deployment_capacity(setup, tmp_path, monkeypatch):
    _, _, conf, raw, _, artifact, value = setup
    app, _ = app_fixture(tmp_path, conf, raw, artifact)
    deployments = app.service_deployments
    monkeypatch.setattr("clusterctl.homes.service_deploy.OPERATIONS_PER_SERVICE", 1)
    other = deployments.journal.plan(
        operation="home-service-deploy/v1", target="other-service", idempotency_key="other:release",
        intent={}, expected_precondition={}, intended_transition={}, audit_identity={},
    )
    deployments.journal.advance(other["operation_id"], "completed")
    calls = []

    def execute(_grant, selected, package=None):
        calls.append((selected["request_id"], package is not None))
        return {"state": "uncertain", "digest": selected["package"]["sha256"]}

    monkeypatch.setattr(deployments, "execute", execute)
    assert app.owner("one", "own-test-token", "service-deploy", value)["state"] == "uncertain"
    assert app.owner("one", "own-test-token", "service-deploy", value)["state"] == "uncertain"
    with pytest.raises(ValueError, match="service_operation_capacity"):
        app.owner("one", "own-test-token", "service-deploy", dict(value, request_id="next-release"))
    selected = deployments.journal.latest_for_idempotency_key(
        key(conf["grants"][0]["receiver"]) + ":" + value["request_id"]
    )
    deployments.journal.advance(selected["operation_id"], "completed", result={"state": "complete"})
    assert app.owner("one", "own-test-token", "service-deploy", value)["retained"] is True
    assert calls == [(value["request_id"], True), (value["request_id"], False)]
    assert deployments.journal.get(other["operation_id"])["state"] == "completed"
