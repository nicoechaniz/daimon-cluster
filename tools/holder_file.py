#!/usr/bin/env python3
"""Leave one owner's holders on their phone, as one encrypted file. Standard library only.

`wait` is the far end of the offer (see clusterctl/holder_file.py): it holds the
channel and gives it to one local root process. `write` talks with the person: it
finds the phone the desktop shows over USB (MTP), asks for their password, copies one
file and a sheet to a folder of its own, reads both back from the phone and opens the
keys from what was read. Nothing else on the phone is listed, changed or removed.

Everything runs as root except the access to the phone, which only the person's own
session has. That session gets the encrypted file and the sheet, never the password.
Nothing is written to a disk of this computer: the work is in memory-backed folders.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import syslog
import tarfile
import tempfile
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

RUN = Path("/run/holder-file")
SOCKET = RUN / "offer.sock"
MINIMUM_PASSWORD = 12  # letters
MAXIMUM_PASSWORD = 1024  # bytes, as the signing commands read it
OPENED = "abierta"
COPY_SECONDS = 600


class Stop(Exception):
    """A message key: the reason to stop, told to the person."""


class Cancelled(Exception):
    """The person said no: the offer ends too."""


class Offer:
    def __init__(self, path=SOCKET):
        self.socket = socket.socket(socket.AF_UNIX)
        try:
            self.socket.connect(str(path))
        except OSError as error:
            raise Stop("no_offer") from error
        self.stream = self.socket.makefile("rwb")

    def ask(self, **request):
        self.stream.write(json.dumps(request).encode() + b"\n")
        self.stream.flush()
        line = self.stream.readline()
        if not line:
            raise Stop("no_offer")
        reply = json.loads(line)
        if not reply["ok"]:
            raise Stop("refused", reply["code"])
        return reply


def wait(channel_in=None, channel_out=None, path=SOCKET):
    """Hold the channel; one local client at a time, line by line. Ends with the channel."""
    import selectors

    channel_in, channel_out = channel_in or sys.stdin.buffer, channel_out or sys.stdout.buffer
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.parent.chmod(0o700)
    server = socket.socket(socket.AF_UNIX)
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    server.bind(str(fresh))
    fresh.chmod(0o600)
    server.listen(1)
    fresh.replace(path)  # Seen only once it answers.
    selector = selectors.DefaultSelector()
    selector.register(server, selectors.EVENT_READ)
    selector.register(channel_in, selectors.EVENT_READ)
    try:
        while True:
            if any(key.fileobj is channel_in for key, _ in selector.select()):
                return 0  # The far end speaks only when asked: this is its close.
            client, _ = server.accept()
            with client, client.makefile("rwb") as stream:
                while line := stream.readline(65536):
                    channel_out.write(line)
                    channel_out.flush()
                    reply = channel_in.readline()
                    if not reply:
                        return 0
                    try:
                        stream.write(reply)
                        stream.flush()
                    except OSError:
                        break
    finally:
        selector.close()
        server.close()
        path.unlink(missing_ok=True)


class Phone:
    """The phone, through `gio` in the desktop session of the person who ran sudo."""

    def __init__(self, uid):
        self.home = Path(f"/run/user/{uid}")
        self.prefix = ["runuser", "-u", pwd.getpwuid(uid).pw_name, "--", "env", "LC_ALL=C.UTF-8",
                       f"XDG_RUNTIME_DIR={self.home}", f"DBUS_SESSION_BUS_ADDRESS=unix:path={self.home}/bus"]

    def user(self, *command, data=None, timeout=60):
        return subprocess.run([*self.prefix, *command], input=data, stdin=subprocess.DEVNULL if data is None else None,
                              capture_output=True, check=True, timeout=timeout, cwd="/").stdout

    def gio(self, *arguments, **options):
        return self.user("gio", *arguments, **options)

    def find(self):
        """The storage of the only phone plugged in: its address and how to call it."""
        roots = phones(self.gio("mount", "-li").decode())
        if len(roots) != 1:
            raise Stop("none" if not roots else "many")
        root, name = roots[0]
        try:
            rows = self.gio("list", "-u", root).decode().split()
        except subprocess.CalledProcessError:
            try:
                self.gio("mount", root)
                rows = self.gio("list", "-u", root).decode().split()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                raise Stop("locked") from error
        if not rows:
            raise Stop("locked")
        return name, rows

    def exists(self, address):
        try:
            self.gio("info", "-a", "standard::type", address)
            return True
        except subprocess.CalledProcessError as error:
            if b"not found" in error.stderr.lower() or b"no such file" in error.stderr.lower():
                return False
            raise

    def claim(self, address):
        """Make a folder that was not there; false when the name is taken."""
        if self.exists(address):
            return False
        try:
            self.gio("mkdir", address)
        except subprocess.CalledProcessError as error:
            if b"exists" in error.stderr.lower():
                return False
            raise
        return not self.gio("list", address).strip()  # Some phones answer as if they had made it.

    def copy(self, source, address):
        # `-i` never replaces: with a name that is taken it asks, and nobody answers.
        if self.gio("copy", "-i", str(source), address, timeout=COPY_SECONDS).strip():
            raise Stop("damaged")

    def read(self, address):
        return self.gio("cat", address, timeout=COPY_SECONDS)


def phones(listing):
    """Address and name of each MTP device in `gio mount -li`; mounted ones appear twice."""
    found, name = {}, ""
    for line in listing.splitlines():
        if line.lstrip().startswith(("Volume(", "Mount(")):
            name = line.split(": ", 1)[-1].split(" -> ")[0].strip()
        for word in line.split():
            address = word.split("activation_root=")[-1]
            if address.startswith("mtp://"):
                found.setdefault(unquote(address.rstrip("/")), (address.rstrip("/") + "/", name))
    return list(found.values())


def archive(kit, sealed, sheet):
    """Programs, guides, sheet and sealed holders, in one folder of a tar."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        def add(name, data=None):
            info = tarfile.TarInfo(name)
            info.mtime = int(time.time())
            if data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o700
                tar.addfile(info)
            else:
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
        add(OPENED)
        for path in sorted(kit.rglob("*")):
            name = f"{OPENED}/{path.relative_to(kit)}"
            if path.is_dir():
                add(name)
            elif path.name != "LEEME.txt":
                add(name, path.read_bytes())
        add(f"{OPENED}/LEEME.txt", sheet)
        add(f"{OPENED}/llaves")
        for role, files in sealed.items():
            add(f"{OPENED}/llaves/{role}")
            for file, data in files.items():
                add(f"{OPENED}/llaves/{role}/{file}", data)
    return output.getvalue()


def gpg(work, password, *arguments, data):
    """GnuPG with the password in a pipe, and nothing of its own left outside the work folder."""
    home = work / "gnupg"
    home.mkdir(mode=0o700, exist_ok=True)
    read, end = os.pipe()
    with os.fdopen(end, "wb") as stream:
        stream.write(password.encode() + b"\n")
    try:
        return subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--no-symkey-cache",
                               "--pinentry-mode", "loopback", "--passphrase-fd", str(read), *arguments],
                              input=data, capture_output=True, check=True, pass_fds=[read]).stdout
    finally:
        os.close(read)


def encrypt(work, password, data):
    # The strongest derivation that any GnuPG 2 opens without options.
    return gpg(work, password, "--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-digest-algo",
               "SHA512", "--s2k-count", "65011712", "--compress-algo", "none", "--output", "-", data=data)


def choose(say, secret):
    while True:
        password = unicodedata.normalize("NFC", secret(say.text("password")))
        if len(password) < MINIMUM_PASSWORD:
            say("short", MINIMUM_PASSWORD)
        elif len(password.encode()) > MAXIMUM_PASSWORD:
            say("long")
        elif not password.isprintable():
            say("strange")
        elif password != unicodedata.normalize("NFC", secret(say.text("again"))):
            say("different")
        else:
            return password


def pick(rows, say, ask):
    names = [unquote(row.rstrip("/").rsplit("/", 1)[1]) for row in rows]
    if len(rows) == 1:
        return rows[0], names[0]
    for number, name in enumerate(names, 1):
        print(f"  {number}. {name}")
    while True:
        typed = ask(say.text("which")).strip()
        if typed.isdigit() and 1 <= int(typed) <= len(rows):
            return rows[int(typed) - 1], names[int(typed) - 1]
        if not typed:
            raise Cancelled


def write(kit, say, phone, ask=input, secret=getpass.getpass):
    offer = Offer()
    try:
        prepare(offer, kit, say, phone, ask, secret)
    except (Cancelled, KeyboardInterrupt, EOFError) as error:
        try:
            offer.ask(op="cancel")
        except (Stop, OSError):
            raise Stop("cancel_untold") from error
        raise Cancelled from error


def prepare(offer, kit, say, phone, ask, secret):
    being = offer.ask(op="hello")["being"]
    device, rows = phone.find()
    say("found", device)
    storage, place = pick(rows, say, ask)
    folder = f"llave-{being}-{time.strftime('%Y-%m-%d')}"
    word = say.text("word")
    if ask(say.text("confirm", folder, place, word)).strip().casefold() != word.casefold():
        raise Cancelled
    password = choose(say, secret)
    sealed = {role: {file: base64.b64decode(data) for file, data in files.items()}
              for role, files in offer.ask(op="seal", password=base64.b64encode(password.encode()).decode())["files"].items()}
    say("writing")
    work = Path(tempfile.mkdtemp(prefix="work-", dir=RUN))
    outgoing = None
    made = None
    try:
        # A folder of this delivery alone: whatever was on the phone keeps its name and its contents.
        made = next(x for x in (folder + (f"-{n}" if n > 1 else "") for n in range(1, 100))
                    if phone.claim(f"{storage.rstrip('/')}/{x}"))
        base = f"{storage.rstrip('/')}/{made}"
        sheet = ((kit / "LEEME.txt").read_text().replace("@CARPETA@", made).replace("@ARCHIVO@", f"{made}.gpg")
                 .replace("@DAIMON@", being).replace("@FECHA@", time.strftime("%Y-%m-%d"))).encode()
        files = {f"{made}.gpg": encrypt(work, password, archive(kit, sealed, sheet)), "LEEME.txt": sheet}
        # The person's session reads the source: a folder of theirs, in memory, with nothing in clear.
        outgoing = phone.user("mktemp", "-d", str(phone.home / "holder-file-XXXXXXXX")).decode().strip()
        for name, data in files.items():
            phone.user("sh", "-c", 'umask 077; exec cat >"$1"', "sh", f"{outgoing}/{name}", data=data)
            phone.copy(f"{outgoing}/{name}", f"{base}/{name}")
        say("reading")
        got = {name: phone.read(f"{base}/{name}") for name in files}
        if got != files or not opens(work, password, got[f"{made}.gpg"]):
            raise Stop("damaged")
        say("done", made, f"{made}.gpg", "LEEME.txt")
        made = None
        rows = [f"{role}/{file}:{hashlib.sha256(sealed[role][file]).hexdigest()}" for role in ("root", "recovery")
                for file in ("descriptor.json", "holder.json")]
        try:
            offer.ask(op="done", digest=hashlib.sha256("\n".join(rows).encode()).hexdigest())
        except (Stop, OSError):
            say("untold")
    except (OSError, subprocess.SubprocessError, Stop, KeyboardInterrupt):
        if made:  # Nothing is deleted from the phone: the person is told which folder is of no use.
            say("left", made)
        raise
    finally:
        if outgoing:
            subprocess.run([*phone.prefix, "rm", "-rf", "--", outgoing], capture_output=True, check=False)
        shutil.rmtree(work, ignore_errors=True)


def opens(work, password, data):
    """Use what the phone gave back as the person will: decrypt, unpack and open the keys."""
    try:
        plain = gpg(work, password, "--decrypt", data=data)
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            tar.extractall(work, filter="data")
        subprocess.run(["bash", str(work / OPENED / "llave.sh"), "probar", "--password-stdin"],
                       input=password.encode(), capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, tarfile.TarError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("wait", "write"))
    parser.add_argument("--kit", type=Path, default=Path(__file__).resolve().parent / "kit")
    parser.add_argument("--lang", default="es")
    arguments = parser.parse_args()
    if arguments.command == "wait":
        return wait()
    catalog = json.loads((Path(__file__).resolve().parent / "holder_file_messages.json").read_text())
    table = catalog.get(arguments.lang, catalog["en"])

    class Say:
        def text(self, key, *values):
            return table[key].format(*values)

        def __call__(self, key, *values):
            print(self.text(key, *values), flush=True)

    say = Say()
    os.umask(0o077)
    uid = int(os.environ.get("SUDO_UID", "0"))
    if os.geteuid() or not uid:
        say("root")
        return 2
    try:
        write(arguments.kit, say, Phone(uid))
        return 0
    except Stop as stop:
        say(*stop.args)
    except (Cancelled, KeyboardInterrupt, EOFError):
        print()
        say("cancelled")
    except (OSError, subprocess.SubprocessError, StopIteration, ValueError) as error:
        command = [x for x in getattr(error, "cmd", None) or [] if "=" not in x]
        detail = (getattr(error, "stderr", b"") or b"").decode(errors="replace")[-300:]
        syslog.syslog(f"holder-file: {type(error).__name__} {command[3:6] or error} {detail}")
        say("failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
