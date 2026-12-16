"""Read-aloud routes of the work viewer.

The reader policy for the exact edition is applied to every status, start and
audio request. The speech worker behind the private socket makes no access
decisions and never sees who is asking.
"""

from __future__ import annotations

import html
import http.client
import json
import re
import socket
from urllib.parse import quote

ROUTE = re.compile(r"/narration/([a-f0-9]{32})/([a-f0-9]{64})(?:/(all|[0-9]{1,5})\.mp3)?")
MAX_SOURCE = 32 * 1024 * 1024


def kind(selected):
    """How to read the entry file aloud, or None when it is not a document."""
    name = selected.get("entrypoint", "").lower()
    if selected.get("kind") != "artifact" or "review-live.json" in selected.get("files", []):
        return None
    if name.endswith((".html", ".htm")):
        return "html"
    return "markdown" if name.endswith((".md", ".markdown", ".txt")) else None


def markup(app, selected):
    """(head, bar). Hidden until the client confirms there is text to read."""
    if not app.narrator_socket or not kind(selected):
        return "", ""
    source = "/narration/" + selected["artifact_ref"] + "/" + selected["version_ref"]
    return ('<link rel="stylesheet" href="/work-narration.css">'
            '<script src="/work-narration.js" defer></script>',
            f'<section class="narration" id="narration" hidden data-source="{source}" '
            f'data-title="{html.escape(selected["title"], quote=True)}"></section>')


class Worker(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("narrator", timeout=60)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def ask(app, method, path, body=None, headers=None):
    """JSON worker reply, or None when the worker does not know this edition."""
    worker = Worker(app.narrator_socket)
    try:
        worker.request(method, path, body=body, headers=headers or {})
        response = worker.getresponse()
        value = json.loads(response.read(4 * 1024 * 1024))
        if response.status == 404:
            return None
        if response.status != 200:
            raise ValueError("narration_unavailable")
        return value
    finally:
        worker.close()


def describe(app, home, selected):
    path = "/" + selected["artifact_ref"] + "/" + selected["version_ref"]
    value = ask(app, "GET", path)
    if value is not None:
        return value
    entry = ("/_home/artifact" + path + "/"
             + "/".join(quote(p, safe="") for p in selected["entrypoint"].split("/")))
    with app.open_artifact(home, entry, method="GET", byte_range=None) as response:
        length = response.headers.get("Content-Length", "")
        if response.status != 200 or response.headers.get("X-Home-Version") != selected["version_ref"]:
            raise ValueError("home_delivery_version_mismatch")
        if not length.isdigit() or int(length) > MAX_SOURCE:
            return {"state": "none"}
        return ask(app, "PUT", path + "/" + kind(selected), body=response,
                   headers={"Content-Length": length})


def routes(request, app, method, data=None):
    path = request.path.split("?", 1)[0]
    match = ROUTE.fullmatch(path)
    if not match or not app.narrator_socket:
        return False
    home, origin, subject, vpn, _, _ = request.context()
    reference, version, track = match.groups()
    selected = app.selected(home, reference, version, subject, vpn)
    if not selected or selected["version_ref"] != version or not kind(selected):
        raise ValueError("narration_denied")
    worker_path = "/" + reference + "/" + version
    # An anonymous reader of public work hears what exists; new speech costs
    # money and needs somebody this home knows.
    may_generate = bool(subject) or vpn
    if track is None:
        value = describe(app, home, selected)
        if method == "POST":
            if request.headers.get("Origin") != origin:
                raise ValueError("narration_origin_denied")
            if not may_generate:
                request.respond(401, {})
                return True
            value = ask(app, "POST", worker_path)
        request.respond(200, {**value, "may_generate": may_generate})
        return True
    if method != "GET":
        raise ValueError("narration_operation_denied")
    worker = Worker(app.narrator_socket)
    try:
        wanted = request.headers.get("Range")
        worker.request(request.command, worker_path + "/" + track,
                       headers={"Range": wanted} if wanted else {})
        response = worker.getresponse()
        if response.status not in (200, 206, 416):
            raise ValueError("narration_audio_unavailable")
        request.send_response(response.status)
        for name in ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges"):
            if response.headers.get(name):
                request.send_header(name, response.headers[name])
        request.send_header("Cache-Control", "private, no-store")
        request.send_header("X-Content-Type-Options", "nosniff")
        request.send_header("Referrer-Policy", "no-referrer")
        request.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        request.end_headers()
        if request.command != "HEAD":
            while block := response.read(256 * 1024):
                request.wfile.write(block)
    finally:
        worker.close()
    return True
