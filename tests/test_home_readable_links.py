"""/doc/<id>: the current readable work of one id, with the viewer's own policy."""

from types import SimpleNamespace
import urllib.error
import urllib.request

from clusterctl.homes.service import Application, handler
from clusterctl.homes.sessions import Sessions

from test_home_gateway import Authority, key, selected, serving


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def test_readable_link_follows_current_work_without_widening_access(tmp_path):
    origin = "https://one.test"
    entries = [selected("a" * 32, "human", id="informe", title="Informe uno"),
               selected("b" * 32, "public", id="abierto", title="Abierto"),
               selected("c" * 32, "public", id="doble", title="Viejo", updated_at="2026-01-01T00:00:00Z"),
               selected("d" * 32, "human", id="doble", title="Nuevo", updated_at="2026-02-01T00:00:00Z")]
    state = {"schema": 1, "entries": entries}
    homes = {"one": {"name": "One", "owner_being_ref": "owner-one", "owner_revision": "v1",
                     "public_url": origin, "vpn_url": "https://vpn-one.test", "backend": "http://127.0.0.1:1",
                     "gateway_token_file": key(tmp_path, "g", "g" * 43),
                     "owner_token_file": key(tmp_path, "o", "o" * 43)}}
    config = {"homes": homes, "content_public_url": "https://content.test",
              "content_vpn_url": "https://vpn-content.test"}
    authority, sessions = Authority(), Sessions(tmp_path / "state")
    app = Application(config, authority, sessions,
                      backends={"one": SimpleNamespace(state=lambda **_: state)})

    def publish(revision):
        app.registry.register(home="one", owner="owner-one", state=state, expected_revision=revision,
                              known_actor=lambda _: True, known_tribe=lambda _: True)

    publish(0)
    tokens = {p: sessions.issue(home="one", origin=origin, subject=authority.actor(p))
              for p in ("human-one", "human-two")}

    with serving(handler(app)) as base:
        def get(path, person=None):
            headers = {"Host": "one.test"}
            if person:
                headers["Cookie"] = "__Host-home=" + tokens[person]
            try:
                with urllib.request.build_opener(NoRedirect).open(
                        urllib.request.Request(base + path, headers=headers)) as response:
                    return response.status, response.read().decode()
            except urllib.error.HTTPError as error:
                return error.code, error.headers.get("Location", "")

        status, page = get("/doc/abierto")
        assert status == 200 and "Abierto" in page and 'class="work-view"' in page
        assert "Informe uno" in get("/doc/informe", "human-one")[1]
        assert get("/doc/informe", "human-two")[0] == get("/doc/nada", "human-one")[0] == 404
        assert get("/doc/informe")[0] == get("/doc/nada")[0] == get("/doc/No%20id")[0] == 404
        # Each person gets the newest edition they may read.
        assert "Viejo" in get("/doc/doble")[1] and "Nuevo" in get("/doc/doble", "human-one")[1]

        pinned = entries[0]["version_ref"]
        entries[0] = selected("a" * 32, "human", id="informe", title="Informe dos", revision="2" * 64,
                              versions=[{k: v for k, v in entries[0].items() if k != "versions"}])
        publish(1)
        assert "Informe dos" in get("/doc/informe", "human-one")[1]
        assert "Informe uno" in get("/doc/informe?version=" + pinned, "human-one")[1]
        assert "Informe dos" in get("/view/" + "a" * 32, "human-one")[1]


def request(path, subject=None, **headers):
    application = SimpleNamespace(
        sso=SimpleNamespace(origin="https://auth.test"), designs=None, narrator_socket=None, passkeys=None,
        authority=None, service_deployments=None, client_example=False, homes={"one": {}}, config={},
        named=lambda *_: None, selected=lambda *_: None)

    class Request(handler(application)):
        def __init__(self):
            self.path, self.command, self.headers, self.answer = path, "GET", headers, None

        def context(self, **_):
            return "one", "https://one.test", subject, False, {}, ""

        def respond(self, status, body, *_, headers=(), **__):
            self.answer = status, dict(headers).get("Location"), body

    value = Request()
    value.do_GET()
    return value.answer


BROWSER = {"Accept": "text/html,*/*"}


def test_signed_out_person_is_led_to_sign_in_and_back():
    view = "/view/" + "a" * 32 + "?display=work"
    for path, headers, back in (
            ("/doc/privado", {}, "%2Fdoc%2Fprivado"),
            ("/doc/nada?version=" + "1" * 64, {}, "%2Fdoc%2Fnada%3Fversion%3D" + "1" * 64),
            (view, BROWSER, "%2Fview%2F" + "a" * 32 + "%3Fdisplay%3Dwork"),
            (view, {"Sec-Fetch-Dest": "document"}, "%2Fview%2F" + "a" * 32 + "%3Fdisplay%3Dwork")):
        assert request(path, **headers)[:2] == (303, "/access/sso/start?return=" + back)
    assert request(view)[0] == request(view, **{"Sec-Fetch-Dest": "iframe"}, **BROWSER)[0] == 404


def test_signed_in_person_sees_which_account_lacks_access():
    ani = SimpleNamespace(name="Ani <x>", kind="human")
    for path in ("/view/" + "a" * 32, "/doc/nada"):
        status, location, body = request(path, ani, **BROWSER)
        assert (status, location) == (404, None)
        assert b"Ani &lt;x&gt;" in body and b"https://auth.test/" in body
        assert "No podés ver este trabajo".encode() in body
        assert b"not available to you" in request(path, ani, **BROWSER, **{"Accept-Language": "en-US"})[2]
    assert request("/doc/nada", ani)[2] == {}
