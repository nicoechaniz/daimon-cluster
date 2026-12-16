"""Read-aloud text, bounded generation, shared cache and exact-reader audio."""

from concurrent.futures import ThreadPoolExecutor
import json
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request

import pytest

from clusterctl.homes import narrator as worker
from clusterctl.homes.narration_text import PIECE, clean, plan
from clusterctl.homes.registry import Registry
from clusterctl.homes.service import Application, handler
from clusterctl.homes.sessions import Sessions

from test_home_gateway import Authority, key, selected, serving


def spoken(source, kind="html"):
    return [(s["title"], "\n".join(s["pieces"])) for s in plan(source, kind)["sections"]]


BODY = "<p>" + "Esto es lo que la persona quiere escuchar de este trabajo. " * 20 + "</p>"


def test_html_keeps_prose_and_drops_what_only_helps_the_eye():
    text = dict(spoken('''<head><title>No</title><style>x{}</style><body>
      <nav>Menú</nav><h1>Informe</h1><p>2026-12-16</p>
      <h2>2.1 Qué medimos</h2><p>El residuo [E] bajó en a1b2c3d4 según
      <a href="https://x.test/a">la nota</a> (https://x.test/b) y www.x.test/c.</p>
      <span class="badge">nuevo</span><pre>rm -rf</pre><p hidden>oculto</p>
      <div class="tts-bar"><p>Barra propia</p></div>
      <table><tr><th>Tubo<th>Nota<tr><td>Uno<td>La<tr><td>Dos<td></table>
      <ul><li>primero<li>segundo</ul><script>var a="<p>no</p>"</script>'''))
    assert list(text) == ["Qué medimos"]
    body = "\n".join(text.values())
    assert "El residuo bajó en según la nota y." in body
    assert "Uno. Nota: La.\nDos.\nprimero.\nsegundo." in body
    for absent in ("Menú", "2026", "2.1", "[E]", "a1b2", "http", "www", "rm -rf", "oculto", "propia", "nuevo", "no<"):
        assert absent not in body


def test_unclosed_head_and_ordinary_numbers_and_words_survive():
    assert spoken("<head><meta charset=utf-8><h1>Hola</h1><p>Vale 1234567 y dada la base.")[0][1] == \
        "Hola.\nVale 1234567 y dada la base."
    assert clean("3. Paso", heading=True) == "Paso"
    assert clean("2026 en números", heading=True) == "2026 en números"


def test_markdown_sections_tables_and_code():
    result = spoken("# 1. Uno\n\nTexto **fuerte** con [enlace](https://a.b/c).\nsigue\n\n```\ncodigo\n```\n"
                    "## 2.3 Dos\n| Cosa | Valor |\n|---|---|\n| A | 3 |\n\n- item\n", "markdown")
    assert result == [("Uno", "Uno.\nTexto fuerte con enlace. sigue."), ("Dos", "Dos.\nA. Valor: 3.\nitem.")]


def test_pieces_are_bounded_and_lose_nothing():
    words = " ".join(f"palabra{i}" for i in range(3000))
    pieces = plan("<h1>T</h1><p>" + words, "html")["sections"][0]["pieces"]
    assert max(map(len, pieces)) <= PIECE
    assert " ".join(" ".join(pieces).split()) == "T. " + words + "."


class Speech:
    model, voice = "model", "voice"

    def __init__(self):
        self.calls, self.gate, self.error = [], threading.Event(), None
        self.gate.set()

    def __call__(self, text, instructions):
        self.calls.append(text)
        assert self.gate.wait(5)
        if self.error:
            raise worker.SpeechError(self.error)
        return text.encode()


def settled(narrator, *work):
    deadline = time.monotonic() + 5
    while (value := narrator.manifest(*work))["state"] == "generating":
        assert time.monotonic() < deadline
        time.sleep(.01)
    return value


@pytest.fixture
def speech(monkeypatch):
    monkeypatch.setattr(worker, "mp3", lambda data: (data * 12000)[:12000])
    return Speech()


A, B, V = "a" * 32, "b" * 32, "1" * 64


def test_equal_text_is_generated_once_across_presses_and_revisions(tmp_path, speech):
    narrator = worker.Narrator(tmp_path, speech)
    source = ("<h1>Uno</h1>" + BODY + "<h1>Dos</h1>" + BODY.replace("quiere", "puede")).encode()
    assert narrator.manifest(A, V) is None
    assert narrator.prepare(A, V, "html", source)["state"] == "idle" and not speech.calls
    speech.gate.clear()
    with ThreadPoolExecutor(6) as pool:
        assert {r["state"] for r in pool.map(lambda _: narrator.start(A, V), range(6))} == {"generating"}
    speech.gate.set()
    ready = settled(narrator, A, V)
    count = len(speech.calls)
    assert ready["state"] == "ready" and count == len(ready["pieces"]) and ready["pieces"][0] == 2
    narrator.prepare(A, "2" * 64, "html", source)
    assert narrator.start(A, "2" * 64)["state"] == "ready" and len(speech.calls) == count
    assert worker.Narrator(tmp_path, speech).manifest(A, V)["state"] == "ready"


def test_limits_failures_and_interfaces(tmp_path, speech):
    narrator = worker.Narrator(tmp_path, speech, max_chars=1500, daily_chars=1000)
    assert narrator.prepare(B, V, "html", b"<h1>Panel</h1><p>Elegir")["state"] == "none"
    assert narrator.prepare(B, "3" * 64, "html", b'<audio id="tts-audio"></audio>' + BODY.encode())["state"] == "none"
    narrator.prepare(B, "4" * 64, "html", (BODY * 2).encode())
    assert narrator.start(B, "4" * 64)["too_long"] and not speech.calls
    narrator.prepare(A, V, "html", BODY.encode())
    speech.error = "provider_account"
    narrator.start(A, V)
    assert settled(narrator, A, V)["error"] == "provider_account"
    speech.error = None
    assert narrator.start(A, V)["error"] == "daily_limit"
    assert worker.Narrator(tmp_path, speech, daily_chars=9999).start(A, V)["state"] in ("generating", "ready")


@pytest.mark.parametrize("header,expected", [
    (None, (0, 99, False)), ("bytes=0-1", (0, 1, True)), ("bytes=90-", (90, 99, True)),
    ("bytes=-5", (95, 99, True)), ("bytes=50-999", (50, 99, True)), ("bytes=100-", None)])
def test_byte_ranges(header, expected):
    assert worker.byte_range(header, 100) == expected


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg required")
def test_joined_pieces_are_one_valid_file(tmp_path):
    tone = subprocess.run("ffmpeg -loglevel error -f lavfi -i sine=d=2:r=24000 -f mp3 -".split(),
                          stdout=subprocess.PIPE, check=True).stdout
    piece = worker.mp3(tone)
    assert abs(len(piece) / worker.BYTES_PER_SECOND - 2) < .2
    joined = tmp_path / "joined.mp3"
    joined.write_bytes(piece * 3)
    checked = subprocess.run(["ffprobe", "-v", "error", "-count_packets", "-show_entries",
                              "format=duration", "-of", "csv=p=0", str(joined)], capture_output=True, text=True)
    assert not checked.stderr and abs(float(checked.stdout) - 3 * len(piece) / worker.BYTES_PER_SECOND) < .05


def test_http_audio_follows_the_reader_policy_of_the_exact_edition(tmp_path, speech):
    private, public = selected(A, "human", files=["index.html"]), selected(B, "public", files=["index.html"])
    state = {"schema": 1, "entries": [private, public]}
    source = ("<h1>Uno</h1>" + BODY).encode()

    class Reply:
        status = 200

        def __init__(self, version):
            self.headers = {"Content-Length": str(len(source)), "X-Home-Version": version}
            self.read = __import__("io").BytesIO(source).read

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    class Bytes:
        def state(self, **_):
            return state

        def open(self, path, **_):
            assert path.endswith("/index.html")
            return Reply(path.split("/")[-2])

    homes = {"one": {"name": "One", "owner_being_ref": "owner-one", "owner_revision": "v1",
                     "public_url": "https://one.test", "vpn_url": "https://vpn-one.test", "backend": "http://127.0.0.1:1",
                     "gateway_token_file": key(tmp_path, "g", "g" * 43), "owner_token_file": key(tmp_path, "o", "o" * 43)}}
    config = {"homes": homes, "content_public_url": "https://content.test", "content_vpn_url": "https://vpn-content.test"}
    authority, sessions = Authority(), Sessions(tmp_path / "state")
    socket = str(tmp_path / "n.sock")
    app = Application(config, authority, sessions, backends={"one": Bytes()}, narrator_socket=socket)
    app.registry.register(home="one", owner="owner-one", state=state, expected_revision=0,
                          known_actor=lambda _: True, known_tribe=lambda _: True)
    tokens = {}
    for person in ("human-one", "human-two"):
        tokens[person] = sessions.issue(home="one", origin="https://one.test",
                                        subject=authority.actor(person))
    narrator = worker.Narrator(tmp_path / "audio", speech)
    server = worker.Server(socket, worker.handler(narrator))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with serving(handler(app)) as base:
        def call(entry, tail="", person=None, method="GET", **headers):
            headers = {"Host": "one.test", **headers}
            if person:
                headers["Cookie"] = "__Host-home=" + tokens[person]
            request = urllib.request.Request(
                base + "/narration/" + entry["artifact_ref"] + "/" + entry["version_ref"] + tail,
                method=method, headers=headers, data=b"" if method == "POST" else None)
            try:
                with urllib.request.urlopen(request) as response:
                    return response.status, response.read(), response.headers
            except urllib.error.HTTPError as error:
                return error.code, error.read(), error.headers

        same = {"Origin": "https://one.test"}
        # Nobody without read access can learn of, start or hear the work.
        for person in (None, "human-two"):
            assert call(private, person=person)[0] == 404
            assert call(private, person=person, method="POST", **same)[0] == 403
        assert json.loads(call(private, person="human-one")[1])["state"] == "idle"
        assert call(private, person="human-one", method="POST")[0] == 403
        assert call(private, person="human-one", method="POST", Origin="https://evil.test")[0] == 403
        assert not speech.calls
        assert call(private, person="human-one", method="POST", **same)[0] == 200
        assert settled(narrator, A, private["version_ref"])["state"] == "ready"
        status, body, headers = call(private, "/all.mp3", "human-one", Range="bytes=0-1")
        assert (status, len(body), headers["Content-Type"]) == (206, 2, "audio/mpeg")
        assert headers["Content-Range"].startswith("bytes 0-1/")
        for tail in ("/all.mp3", "/0.mp3"):
            assert call(private, tail, "human-one")[0] == 200
            assert call(private, tail)[0] == call(private, tail, "human-two")[0] == 404
        # Public work: everybody hears it, somebody known pays for it once.
        assert json.loads(call(public)[1])["may_generate"] is False
        assert call(public, method="POST", **same)[0] == 401
        narrator.start(B, public["version_ref"])
        settled(narrator, B, public["version_ref"])
        assert call(public, "/all.mp3")[0] == 200

        def page(query):
            request = urllib.request.Request(base + "/view/" + B + query, headers={"Host": "one.test"})
            with urllib.request.urlopen(request) as response:
                return response.read().decode(), response.headers["Content-Security-Policy"]

        for query in ("", "?display=work"):
            document, policy = page(query)
            assert f'data-source="/narration/{B}/{public["version_ref"]}"' in document
            assert "media-src 'self' https://content.test" in policy
        app.narrator_socket = None
        assert "narration" not in page("?display=work")[0] and call(public)[0] == 404
    server.shutdown()
    server.server_close()
