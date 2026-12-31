#!/usr/bin/env python3
"""Write one owner's holders to their USB drive. Standard library only.

`wait` is the far end of the offer (see clusterctl/holder_drive.py): it holds
the channel and gives it to one local root process. `write` talks with the
person: it shows the drive, refuses one with anything inside, erases only after
they type a word, asks for their password and reads everything back from the
drive. The keys are never written to a disk of this computer.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import syslog
import tempfile
import time
import unicodedata
from pathlib import Path

RUN = Path("/run/holder-drive")
SOCKET = RUN / "offer.sock"
RULE = Path("/run/udev/rules.d/99-holder-drive.rules")
MINIMUM_BYTES = 900_000_000
MINIMUM_PASSWORD = 12  # letters
MAXIMUM_PASSWORD = 1024  # bytes, as the signing commands read it
UNPARTITIONED = 16 * 1024 * 1024
LABEL = "LLAVE"
READABLE = {"vfat", "exfat", "ntfs", "ext2", "ext3", "ext4"}


class Stop(Exception):
    """A message key: the reason to stop, told to the person."""


def run(*command, **options):
    return subprocess.run(command, check=True, capture_output=True, text=True, **options).stdout


def drives(rows=None):
    """Removable USB disks, never one that this computer is using as its own."""
    if rows is None:
        rows = json.loads(run("lsblk", "-J", "-b", "--tree", "-o",
                              "NAME,PATH,SIZE,TYPE,TRAN,RM,RO,VENDOR,MODEL,FSTYPE,LABEL,MOUNTPOINTS"))["blockdevices"]
    return [row for row in rows if row["type"] == "disk" and row["tran"] == "usb" and row["rm"] and row["size"]]


def volumes(drive):
    return drive.get("children") or [drive]


def everything(rows):
    for row in rows:
        yield row
        yield from everything(row.get("children") or [])


def sequence(path):
    """The number the kernel gives to each disk it attaches; never used twice."""
    return int(Path("/sys/class/block", Path(path).name, "diskseq").read_text())


def one():
    """The only candidate, with the identity that the rest of the work is tied to."""
    found = drives()
    if len(found) != 1:
        raise Stop("none" if not found else "many", [f"{name(x)}, {size(x['size'])}" for x in found])
    drive = found[0]
    if drive["ro"]:
        raise Stop("read_only")
    if drive["size"] < MINIMUM_BYTES:
        raise Stop("small", size(MINIMUM_BYTES))
    return drive, sequence(drive["path"])


def same(expected):
    """The candidate again; it must still be the only one, and the same attachment."""
    try:
        drive, number = one()
    except (Stop, OSError, ValueError) as error:
        raise Stop("changed") from error
    if number != expected:
        raise Stop("changed")
    return drive


def node(expected, part=None):
    """A device name that only this attachment has: it does not pass to another drive."""
    return f"/dev/disk/by-diskseq/{expected}" + (f"-part{part}" if part else "")


def contents(directory):
    """Names in the drive, without what systems create by themselves."""
    found = []
    for item in sorted(Path(directory).iterdir()):
        if item.name == "lost+found" and not any(item.iterdir()):
            continue
        if item.name == "System Volume Information" and all(
                x.name in {"IndexerVolumeGuid", "WPSettings.dat"} for x in item.iterdir()):
            continue
        found.append(item.name)
    return found


def release(drive):
    for row in everything([drive]):
        for point in row.get("mountpoints") or []:
            if point:
                try:
                    run("umount", point)
                except subprocess.CalledProcessError as error:
                    raise Stop("busy") from error


def inspect(drive, work):
    """Stop unless every part of the drive is known to be empty. It is only read.

    Without a format there is nothing to list, so such a drive or partition is
    refused, and so is one with space that no partition covers.
    """
    if not drive.get("children") and Path("/sys/class/block", Path(drive["path"]).name).is_dir() and any(
            (item / "partition").exists() for item in Path("/sys/class/block", Path(drive["path"]).name).iterdir()):
        raise Stop("unknown")  # The kernel sees partitions that the listing does not.
    if drive.get("children") and sum(x["size"] for x in drive["children"]) + UNPARTITIONED < drive["size"]:
        raise Stop("unknown")
    for row in volumes(drive):
        if row.get("children"):
            raise Stop("unknown")
        kind = row["fstype"]
        if kind not in READABLE:
            raise Stop("unknown")
        options = "ro,nosuid,nodev,noexec" + (",noload" if kind in {"ext3", "ext4"} else "")
        point = Path(work) / "look"
        point.mkdir(exist_ok=True)
        try:
            run("mount", "-t", "ntfs3" if kind == "ntfs" else kind, "-o", options, row["path"], str(point))
        except subprocess.CalledProcessError as error:
            raise Stop("unknown") from error
        try:
            found = contents(point)
        finally:
            run("umount", str(point))
        if found:
            raise Stop("content", found[:8])


def size(number):
    return f"{number / 1e9:.1f} GB"


def name(drive):
    return " ".join(x.strip() for x in (drive.get("vendor"), drive.get("model")) if x and x.strip()) or drive["path"]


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


def hashes(directory):
    rows = {}
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            with open(path, "rb") as stream:
                rows[str(path.relative_to(directory))] = hashlib.file_digest(stream, "sha256").hexdigest()
    return rows


def write(kit, say, ask=input, secret=getpass.getpass):
    offer = Offer()
    try:
        prepare(offer, kit, say, ask, secret)
    except (Cancelled, KeyboardInterrupt, EOFError) as error:
        try:
            offer.ask(op="cancel")
        except (Stop, OSError):
            pass
        raise Cancelled from error


def prepare(offer, kit, say, ask, secret):
    offer.ask(op="hello")
    drive, number = one()
    path, disk = drive["path"], node(number)
    say("found", name(drive), size(drive["size"]), path)
    work = Path(tempfile.mkdtemp(prefix="work-", dir=RUN))
    point = work / "drive"
    point.mkdir()
    RULE.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Keep the desktop from opening the drive while it is being written.
        RULE.write_text(f'KERNEL=="{Path(path).name}*", ENV{{UDISKS_IGNORE}}="1"\n')
        run("udevadm", "control", "--reload")
        release(drive)
        inspect(drive, work)
        word = say.text("word")
        if ask(say.text("confirm", word)).strip() != word:
            raise Cancelled
        while True:
            password = unicodedata.normalize("NFC", secret(say.text("password")))
            if len(password) < MINIMUM_PASSWORD:
                say("short", MINIMUM_PASSWORD)
            elif len(password.encode()) > MAXIMUM_PASSWORD:
                say("long")
            elif password != unicodedata.normalize("NFC", secret(say.text("again"))):
                say("different")
            else:
                break
        sealed = offer.ask(op="seal", password=base64.b64encode(password.encode()).decode())["files"]
        # The person may have changed drives while typing: it has to be the same, still empty.
        drive = same(number)
        release(drive)
        inspect(drive, work)
        same(number)
        say("writing")
        run("sfdisk", "--quiet", "--wipe", "always", "--wipe-partitions", "always", disk, input="label: dos\n,,c\n")
        part = partition(number)
        run("mkfs.vfat", "-F", "32", "-n", LABEL, part)
        run("mount", "-t", "vfat", "-o", "umask=077,nosuid,nodev,noexec", part, str(point))
        try:
            shutil.copytree(kit, point, dirs_exist_ok=True, copy_function=shutil.copyfile)
            for role, files in sealed.items():
                directory = point / "llaves" / role
                directory.mkdir(parents=True)
                for file, data in files.items():
                    (directory / file).write_bytes(base64.b64decode(data))
            wanted = hashes(kit)
        finally:
            run("umount", str(point))
        say("reading")
        run("blockdev", "--flushbufs", disk)
        run("mount", "-t", "vfat", "-o", "ro,umask=077,nosuid,nodev,noexec", part, str(point))
        try:
            got = hashes(point)
            for role, files in sealed.items():
                for file, data in files.items():
                    wanted[f"llaves/{role}/{file}"] = hashlib.sha256(base64.b64decode(data)).hexdigest()
            if got != wanted:
                raise Stop("damaged")
            opened = subprocess.run(["bash", str(point / "llave.sh"), "probar", "--password-stdin"],
                                    input=password.encode(), stdout=subprocess.DEVNULL, check=False)
            if opened.returncode:
                raise Stop("damaged")
        finally:
            run("umount", str(point))
        rows = [f"{role}/{file}:{got[f'llaves/{role}/{file}']}" for role in ("root", "recovery")
                for file in ("descriptor.json", "holder.json")]
        say("done")
        try:
            offer.ask(op="done", digest=hashlib.sha256("\n".join(rows).encode()).hexdigest())
        except (Stop, OSError):
            say("untold")
    finally:
        RULE.unlink(missing_ok=True)
        subprocess.run(["udevadm", "control", "--reload"], capture_output=True, check=False)
        for directory in (point, work / "look"):
            subprocess.run(["umount", str(directory)], capture_output=True, check=False)
        # Only empty mount points are here; never remove through a mount.
        for directory in (point, work / "look", work):
            try:
                directory.rmdir()
            except OSError:
                pass


def partition(number):
    """The one partition just made: the system may take a moment to show it."""
    for _ in range(40):
        run("udevadm", "settle")
        if Path(node(number, 1)).is_block_device() and len(same(number).get("children") or []) == 1:
            return node(number, 1)
        time.sleep(0.25)
    raise Stop("failed", "sfdisk")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("wait", "write"))
    parser.add_argument("--kit", type=Path, default=Path(__file__).resolve().parent / "kit")
    parser.add_argument("--lang", default="es")
    arguments = parser.parse_args()
    if arguments.command == "wait":
        return wait()
    catalog = json.loads((Path(__file__).resolve().parent / "holder_drive_messages.json").read_text())
    table = catalog.get(arguments.lang, catalog["en"])

    class Say:
        def text(self, key, *values):
            return table[key].format(*values)

        def __call__(self, key, *values):
            print(self.text(key, *values), flush=True)

    say = Say()
    if os.geteuid():
        say("root")
        return 2
    try:
        write(arguments.kit, say)
        return 0
    except Stop as stop:
        values = stop.args[1:]
        say(stop.args[0], *[", ".join(x) if isinstance(x, list) else x for x in values])
    except (Cancelled, KeyboardInterrupt, EOFError):
        print()
        say("cancelled")
    except (OSError, subprocess.CalledProcessError, StopIteration, ValueError) as error:
        detail = getattr(error, "cmd", None)
        syslog.syslog(f"holder-drive: {type(error).__name__} {detail or error} {(getattr(error, 'stderr', '') or '')[-300:]}")
        say("failed", detail[0] if detail else type(error).__name__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
