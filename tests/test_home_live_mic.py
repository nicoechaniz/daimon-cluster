"""Declared devices: delegated only to editions that declared them; HomeAudio bridge kept."""

import urllib.request

from clusterctl.homes.service import WORK_SANDBOX, Application, handler, permissions
from clusterctl.homes.sessions import Sessions

from test_home_gateway import Authority, key, selected, serving

A, B = "a" * 32, "b" * 32


def test_declared_permissions_are_read_from_the_exact_edition():
    assert permissions(selected(A, "public", permissions=["microphone"])) == ["microphone"]
    assert permissions(selected(A, "public", permissions=["camera", "microphone"])) == ["microphone", "camera"]
    for value in (None, [], ["screen"], "microphone", [["microphone"]]):
        assert permissions(selected(A, "public", **({} if value is None else {"permissions": value}))) == []


def test_viewer_offers_the_microphone_only_to_declaring_works(tmp_path):
    declared = selected(A, "public", files=["index.html"], permissions=["microphone"])
    plain = selected(B, "public", files=["index.html"])
    state = {"schema": 1, "entries": [declared, plain]}

    class Bytes:
        def state(self, **_):
            return state

    homes = {"one": {"name": "One", "owner_being_ref": "owner-one", "owner_revision": "v1",
                     "public_url": "https://one.test", "vpn_url": "https://vpn-one.test", "backend": "http://127.0.0.1:1",
                     "gateway_token_file": key(tmp_path, "g", "g" * 43), "owner_token_file": key(tmp_path, "o", "o" * 43)}}
    config = {"homes": homes, "content_public_url": "https://content.test", "content_vpn_url": "https://vpn-content.test"}
    app = Application(config, Authority(), Sessions(tmp_path / "state"), backends={"one": Bytes()})
    app.registry.register(home="one", owner="owner-one", state=state, expected_revision=0,
                          known_actor=lambda _: True, known_tribe=lambda _: True)
    with serving(handler(app)) as base:
        def get(path):
            request = urllib.request.Request(base + path, headers={"Host": "one.test"})
            with urllib.request.urlopen(request) as response:
                return response.read().decode(), response.headers

        work, headers = get("/view/" + A + "?display=work")
        assert '<script src="/work-mic.js" defer></script>' in work
        frame = work[work.index("<iframe "):work.index("</iframe>")]
        assert 'allow="autoplay; fullscreen; clipboard-write; microphone"' in frame
        assert 'data-permissions="microphone"' in frame and f'data-resource="{A}"' in frame
        assert 'sandbox="' + WORK_SANDBOX + '"' in frame and "allow-top-navigation" not in frame
        assert "script-src 'self';" in headers["Content-Security-Policy"]
        other, _ = get("/view/" + B + "?display=work")
        details, _ = get("/view/" + A)
        for page in (other, details):
            assert "work-mic" not in page and "data-permissions" not in page
        assert 'allow="autoplay; fullscreen; clipboard-write"' in other
        assert 'allow="autoplay; fullscreen; clipboard-write; microphone"' in details
        for asset, kind in (("/work-mic.js", "text/javascript"), ("/work-mic-worklet.js", "text/javascript"),
                            ("/work-mic.css", "text/css")):
            body, headers = get(asset)
            assert body and headers["Content-Type"].startswith(kind)
