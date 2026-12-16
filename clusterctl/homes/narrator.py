"""Private speech worker for Home works: text plan, OpenAI speech and audio cache.

It listens only on an owner-only Unix socket. The shared access authority is its
single caller and decides, on every request, who may read the exact edition. The
provider key stays in this process; the login authority never reads it.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
from socketserver import ThreadingMixIn, UnixStreamServer
import subprocess
import threading
import time
import urllib.error
import urllib.request

from .narration_text import MIN_CHARS, TEXT_VERSION, plan as text_plan

MAX_SOURCE = 32 * 1024 * 1024
BYTES_PER_SECOND = 6000          # 48 kbps constant-rate mono MP3.
REFERENCE = re.compile(r"[a-f0-9]{32}")
VERSION = re.compile(r"[a-f0-9]{64}")
INSTRUCTIONS = {
    "es": ("Hablá en español rioplatense natural de Argentina, con tono cálido, claro y conversacional, "
           "bien articulado. Hacé pausas breves y naturales entre títulos, párrafos e ideas."),
    "": ("Read in the language of the text, with a natural native accent, in a warm, clear and "
         "conversational tone. Pause briefly between headings, paragraphs and ideas."),
}


def write(path, data):
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
    temporary.write_bytes(data)
    temporary.replace(path)


def mp3(data):
    """Uniform headerless frames, so pieces join into one seekable file."""
    result = subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-i", "pipe:0", "-map", "0:a:0", "-map_metadata", "-1",
         "-ac", "1", "-ar", "24000", "-c:a", "libmp3lame", "-b:a", "48k", "-reservoir", "0",
         "-write_xing", "0", "-id3v2_version", "0", "-f", "mp3", "pipe:1"],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120, check=True)
    if len(result.stdout) < 1000:
        raise ValueError("speech_audio_empty")
    return result.stdout


class SpeechError(Exception):
    """A provider failure reduced to a code that is safe to show a reader."""


class OpenAISpeech:
    def __init__(self, key_file, model, voice):
        self.key_file, self.model, self.voice = Path(key_file), model, voice

    def __call__(self, text, instructions):
        # Read at use: the owner can rotate the key without restarting.
        key = self.key_file.read_text().strip()
        body = json.dumps({"model": self.model, "voice": self.voice, "input": text,
                           "instructions": instructions, "response_format": "mp3"}).encode()
        for attempt in range(4):
            try:
                request = urllib.request.Request(
                    "https://api.openai.com/v1/audio/speech", data=body, method="POST",
                    headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
                with urllib.request.urlopen(request, timeout=120) as response:
                    return response.read()
            except urllib.error.HTTPError as error:
                with error:
                    detail = error.read(4096).decode(errors="replace")
                if error.code in (401, 403) or "insufficient_quota" in detail or "billing" in detail:
                    raise SpeechError("provider_account") from None
                if error.code != 429 and error.code < 500:
                    raise SpeechError("provider_refused") from None
            except OSError:
                pass
            if attempt < 3:
                time.sleep(2 ** attempt)
        raise SpeechError("provider_unavailable")


class Narrator:
    def __init__(self, state, speech, *, max_chars=200_000, daily_chars=600_000,
                 cache_bytes=4 * 1024 ** 3, workers=4):
        self.state, self.speech = Path(state), speech
        self.plans, self.pieces = self.state / "plans", self.state / "pieces"
        for path in (self.state, self.plans, self.pieces):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.max_chars, self.daily_chars, self.cache_bytes = max_chars, daily_chars, cache_bytes
        self.pool = ThreadPoolExecutor(workers)
        self.lock = threading.Lock()
        self.running = {}     # piece digest -> Future; shared by equal text
        self.failed = {}      # plan -> last failure code

    def identity(self, reference, version):
        if not REFERENCE.fullmatch(reference) or not VERSION.fullmatch(version):
            raise ValueError("immutable_work_required")
        return hashlib.sha256(json.dumps(
            [reference, version, TEXT_VERSION, self.speech.model, self.speech.voice, INSTRUCTIONS],
            sort_keys=True).encode()).hexdigest()

    def load(self, identity):
        try:
            return json.loads((self.plans / (identity + ".json")).read_bytes())
        except FileNotFoundError:
            return None

    def prepare(self, reference, version, kind, source):
        identity = self.identity(reference, version)
        result = text_plan(source.decode("utf-8", "replace"), kind)
        instructions = INSTRUCTIONS.get(result["language"], INSTRUCTIONS[""])
        value = {"language": result["language"], "own_player": result["own_player"],
                 "sections": [], "pieces": []}
        for section in result["sections"]:
            value["sections"].append({"title": section["title"], "piece": len(value["pieces"])})
            for text in section["pieces"]:
                digest = hashlib.sha256(json.dumps(
                    [self.speech.model, self.speech.voice, instructions, text]).encode()).hexdigest()
                value["pieces"].append({"digest": digest, "text": text})
        write(self.plans / (identity + ".json"), json.dumps(value, ensure_ascii=False).encode())
        return self.manifest(reference, version)

    def size(self, digest):
        try:
            return (self.pieces / (digest + ".mp3")).stat().st_size
        except FileNotFoundError:
            return 0

    def manifest(self, reference, version):
        identity = self.identity(reference, version)
        value = self.load(identity)
        if value is None:
            return None
        chars = sum(len(p["text"]) for p in value["pieces"])
        if chars < MIN_CHARS or value["own_player"]:
            return {"state": "none"}
        # Observe running work before files: a piece finishing in between then
        # reads as generating once more, never as abandoned.
        running = any(p["digest"] in self.running for p in value["pieces"])
        sizes = [self.size(p["digest"]) for p in value["pieces"]]
        if all(sizes):
            state = "ready"
        elif running:
            state = "generating"
        elif identity in self.failed:
            state = "failed"
        else:
            state = "idle"
        return {"state": state, "language": value["language"], "characters": chars,
                "too_long": chars > self.max_chars, "error": self.failed.get(identity) if state == "failed" else None,
                "sections": value["sections"],
                "pieces": [round(s / BYTES_PER_SECOND, 3) if s else None for s in sizes]}

    def spent(self):
        path = self.state / ("usage-" + datetime.now(timezone.utc).strftime("%Y%m%d") + ".json")
        try:
            return path, json.loads(path.read_bytes())["characters"]
        except FileNotFoundError:
            return path, 0

    def start(self, reference, version):
        """Queue only missing pieces. Equal concurrent requests share the work."""
        identity = self.identity(reference, version)
        value = self.load(identity)
        current = self.manifest(reference, version)
        if current is None or current["state"] in ("none", "ready", "generating"):
            return current
        if current["too_long"]:
            return current
        with self.lock:
            missing = {p["digest"]: p["text"] for p in value["pieces"]
                       if not self.size(p["digest"]) and p["digest"] not in self.running}
            path, used = self.spent()
            needed = sum(map(len, missing.values()))
            if used + needed > self.daily_chars:
                self.failed[identity] = "daily_limit"
            elif missing:
                # Count before sending: an interrupted call may still be billed.
                write(path, json.dumps({"characters": used + needed}).encode())
                self.failed.pop(identity, None)
                instructions = INSTRUCTIONS.get(value["language"], INSTRUCTIONS[""])
                for digest, text in missing.items():
                    self.running[digest] = self.pool.submit(self.generate, identity, digest, text, instructions)
        return self.manifest(reference, version)

    def generate(self, identity, digest, text, instructions):
        try:
            if identity in self.failed:
                return            # An earlier piece already showed why.
            write(self.pieces / (digest + ".mp3"), mp3(self.speech(text, instructions)))
        except SpeechError as error:
            self.failed[identity] = str(error)
        except Exception as error:
            self.failed[identity] = "audio_failed"
            print(json.dumps({"event": "narration_failed", "kind": type(error).__name__}), flush=True)
        finally:
            with self.lock:
                self.running.pop(digest, None)
                idle = not self.running
            if idle:
                self.prune()

    def prune(self):
        """Least recently heard audio goes first; it can be generated again."""
        files = []
        for path in self.pieces.glob("*.mp3"):
            try:
                info = path.stat()
            except FileNotFoundError:
                continue
            files.append((info.st_mtime, info.st_size, path))
        total = sum(size for _, size, _ in files)
        for _, size, path in sorted(files):
            if total <= self.cache_bytes:
                break
            path.unlink(missing_ok=True)
            total -= size

    def audio(self, reference, version, track):
        """Cached files for one piece, or for the complete work."""
        value = self.load(self.identity(reference, version))
        if value is None or value["own_player"]:
            return None
        chosen = value["pieces"] if track == "all" else value["pieces"][int(track):int(track) + 1]
        files = [(self.pieces / (p["digest"] + ".mp3"), self.size(p["digest"])) for p in chosen]
        if not files or not all(size for _, size in files):
            return None
        for path, _ in files:
            os.utime(path)
        return files


def byte_range(header, total):
    """(start, end, partial) for one range; None when it cannot be satisfied."""
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", header or "")
    if not match or match.groups() == ("", ""):
        return 0, total - 1, False
    first, last = match.groups()
    if not first:
        start, end = max(0, total - int(last)), total - 1
    else:
        start, end = int(first), min(int(last or total - 1), total - 1)
    return (start, end, True) if start <= end else None


def handler(narrator):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        timeout = 60

        def log_message(self, *_):
            pass

        def address_string(self):
            return "local"

        def reply(self, status, value=None):
            body = json.dumps(value or {}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def handle_request(self):
            try:
                parts = self.path.strip("/").split("/")
                reference, version = parts[0], parts[1]
                narrator.identity(reference, version)
                if self.command == "PUT" and len(parts) == 3 and parts[2] in ("html", "markdown"):
                    length = int(self.headers.get("Content-Length", "-1"))
                    if not 0 <= length <= MAX_SOURCE:
                        raise ValueError("invalid_source_size")
                    source = self.rfile.read(length)
                    if len(source) != length:
                        raise ValueError("incomplete_source")
                    self.reply(200, narrator.prepare(reference, version, parts[2], source))
                elif self.command == "POST" and len(parts) == 2:
                    result = narrator.start(reference, version)
                    self.reply(200 if result else 404, result)
                elif self.command == "GET" and len(parts) == 2:
                    result = narrator.manifest(reference, version)
                    self.reply(200 if result else 404, result)
                elif self.command in ("GET", "HEAD") and len(parts) == 3 and re.fullmatch(r"all|\d{1,5}", parts[2]):
                    self.audio(narrator.audio(reference, version, parts[2]))
                else:
                    self.reply(404)
            except (ValueError, IndexError):
                self.reply(400)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        do_GET = do_HEAD = do_PUT = do_POST = handle_request

        def audio(self, files):
            if files is None:
                return self.reply(404)
            total = sum(size for _, size in files)
            selected = byte_range(self.headers.get("Range"), total)
            if selected is None:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{total}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            start, end, partial = selected
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", "audio/mpeg")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start + 1))
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.end_headers()
            if self.command == "HEAD":
                return
            offset = 0
            for path, size in files:
                low, high = max(start - offset, 0), min(end - offset + 1, size)
                offset += size
                if low >= high:
                    continue
                with path.open("rb") as stream:
                    stream.seek(low)
                    remaining = high - low
                    while remaining and (block := stream.read(min(remaining, 256 * 1024))):
                        self.wfile.write(block)
                        remaining -= len(block)

    return Handler


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--model", default="gpt-4o-mini-tts")
    parser.add_argument("--voice", default="cedar")
    parser.add_argument("--max-chars", type=int, default=200_000, help="Longest work that is narrated")
    parser.add_argument("--daily-chars", type=int, default=600_000, help="New speech per UTC day")
    args = parser.parse_args()
    os.umask(0o077)
    narrator = Narrator(args.state, OpenAISpeech(args.key_file, args.model, args.voice),
                        max_chars=args.max_chars, daily_chars=args.daily_chars)
    Path(args.socket).unlink(missing_ok=True)
    with Server(args.socket, handler(narrator)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
