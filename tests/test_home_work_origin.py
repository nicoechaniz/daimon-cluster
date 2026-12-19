"""Each published work runs on its own origin, never on a Home's or another work's."""

import io
import re
import urllib.error
import urllib.request

from clusterctl.homes.service import (WORK_SANDBOX, Application, handler, work_host_origin,
                                      work_origin)
from clusterctl.homes.sessions import Sessions

from test_home_gateway import Authority, key, selected, serving

A, B = "a" * 32, "b" * 32
PUBLIC, VPN = "https://art.dmn.homes", "https://privart.dmn.homes"


class Response:
    status = 200

    def __init__(self, body, version):
        self.headers = {"Content-Length": str(len(body)), "Content-Type": "text/html; charset=utf-8",
                        "X-Home-Version": version}
        self.read = io.BytesIO(body).read

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


def application(tmp_path, entries):
    state = {"schema": 1, "entries": entries}

    class Bytes:
        def state(self, **_):
            return state

        def open(self, path, **_):
            return Response(b"<p>work</p>", path.split("/")[-2])

    homes = {"one": {"name": "One", "owner_being_ref": "owner-one", "owner_revision": "v1",
                     "public_url": "https://one.test", "vpn_url": "https://vpn-one.test",
                     "backend": "http://127.0.0.1:1", "gateway_token_file": key(tmp_path, "g", "g" * 43),
                     "owner_token_file": key(tmp_path, "o", "o" * 43)}}
    app = Application({"homes": homes, "content_public_url": PUBLIC, "content_vpn_url": VPN},
                      Authority(), Sessions(tmp_path / "state"), backends={"one": Bytes()})
    app.registry.register(home="one", owner="owner-one", state=state, expected_revision=0,
                          known_actor=lambda _: True, known_tribe=lambda _: True)
    return app


def test_work_origins_are_stable_per_work_and_distinct_between_works(tmp_path):
    app = application(tmp_path, [])
    one = work_origin(app, "one", A, False)
    assert re.fullmatch(r"https://w-[a-f0-9]{16}\.art\.dmn\.homes", one)
    assert work_origin(app, "one", A, False) == one
    assert work_origin(app, "one", B, False) != one
    assert work_origin(app, "two", A, False) != one
    private = work_origin(app, "one", A, True)
    assert private == one.replace(".art.", ".privart.")


def test_only_exact_work_hosts_route_to_content(tmp_path):
    app = application(tmp_path, [])
    host = work_origin(app, "one", A, False)[len("https://"):]
    assert work_host_origin(app, host) == "https://" + host
    assert work_host_origin(app, host.replace(".art.", ".privart.")) == "https://" + host.replace(".art.", ".privart.")
    for wrong in ("art.dmn.homes", "w-xyz.art.dmn.homes", "w-" + "a" * 15 + ".art.dmn.homes",
                  "x." + host, host + ".evil.test", host.replace("art.dmn.homes", "one.test"),
                  "W-" + "a" * 16 + ".art.dmn.homes"):
        assert work_host_origin(app, wrong) is None


def test_viewer_frames_each_work_on_its_own_origin_with_declared_devices(tmp_path):
    declared = selected(A, "public", files=["index.html"], permissions=["microphone", "camera"])
    plain = selected(B, "public", files=["index.html"])
    app = application(tmp_path, [declared, plain])
    with serving(handler(app)) as base:
        def get(path, host="one.test", **headers):
            request = urllib.request.Request(base + path, headers={"Host": host, **headers})
            try:
                with urllib.request.urlopen(request) as response:
                    return response.status, response.read().decode(), response.headers
            except urllib.error.HTTPError as error:
                return error.code, "", error.headers

        frames = {}
        for work, devices in ((A, ["microphone", "camera"]), (B, [])):
            for mode in ("?display=work", ""):
                code, page, headers = get("/view/" + work + mode)
                assert code == 200
                frame = page[page.index("<iframe "):page.index("</iframe>")]
                src = re.search(r' (?:data-)?src="([^"]+)"', frame).group(1)
                assert src.startswith(work_origin(app, "one", work, False) + "/r/")
                assert 'sandbox="' + WORK_SANDBOX + '"' in frame and "allow-top-navigation" not in frame
                allow = re.search(r' allow="([^"]+)"', frame).group(1).split("; ")
                assert allow == ["autoplay", "fullscreen", "clipboard-write"] + devices
                policy = headers["Content-Security-Policy"]
                assert "frame-src https://art.dmn.homes https://*.art.dmn.homes" in policy
                frames[work] = src
        # The ticket answers only on its own work's host.
        for work, devices in ((A, ("microphone", "camera")), (B, ())):
            path = frames[work][frames[work].index("/r/"):]
            host = work_origin(app, "one", work, False)[len("https://"):]
            code, body, headers = get(path, host)
            assert code == 200 and body == "<p>work</p>"
            csp = headers["Content-Security-Policy"]
            assert "sandbox" not in csp and "frame-ancestors https://one.test https://vpn-one.test" in csp
            assert "script-src 'self' 'unsafe-inline' 'unsafe-eval' https: blob:" in csp
            permissions = headers["Permissions-Policy"]
            assert "publickey-credentials-get=()" in permissions
            for device in ("microphone", "camera"):
                assert device + ("=(self)" if device in devices else "=()") in permissions
            assert get(path, host, Origin="https://" + host)[2]["Access-Control-Allow-Origin"] == "https://" + host
            for origin in ("https://one.test", "https://evil.test"):
                assert get(path, host, Origin=origin)[0] != 200
            other = work_origin(app, "one", B if work == A else A, False)[len("https://"):]
            assert get(path, other)[0] != 200
            assert get(path, "art.dmn.homes")[0] != 200
            assert get(path, "one.test")[0] != 200
