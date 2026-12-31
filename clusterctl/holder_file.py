"""Hand one owner their own root and recovery holders, sealed with their password.

This side runs where the holders live. The private seeds never leave it: the
owner's password comes over an SSH session this side opened, and only packages
already sealed with that password go back. Whoever administers the computer at the
far end could answer in the owner's place: offer only where that is acceptable. Packages take the genesis form, which
is not bound to a control head, so a later change of bodies does not void them.

Nothing here writes to the source holders. One offer serves one owner and has one
end, kept in its record: read back, cancelled, or out of time. It is not reopened.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

ROLES: Final = ("root", "recovery")
FILES: Final = ("descriptor.json", "holder.json")
OFFER: Final = "cluster-holder-file-offer/v1"
MINIMUM_PASSWORD: Final = 12
MAXIMUM_PASSWORD: Final = 1024  # what operator_rebirth reads from its descriptor
MAXIMUM_OFFER: Final = 7200
MAXIMUM_LINE: Final = 64 * 1024


class HolderFileError(ValueError):
    """A stable reason, without any private detail."""


def open_source(directory: Path, password: bytes) -> tuple[str, bytes, dict[str, Any]]:
    """Role, seed and public key of a stored holder, checked against its descriptor.

    The descriptor keeps the control head of the day it was written, while the stored
    holder is bound again as the being advances: the key ties them, not the head. The
    keystore's own high-water mark still refuses an older copy.
    """
    from daimon_matrix.keystore import EncryptedKeystore, KeystoreError
    from daimon_matrix.operator_rebirth import signing_descriptor

    try:
        public = json.loads((directory / "public-descriptor.json").read_bytes())
        role, key = public["role"], public["key"]
        contents = EncryptedKeystore(directory / "holder.json").open(
            lambda: bytearray(password), minimum_counter=1,
        )
        (slot, seed), = contents.secrets.items()
    except (KeystoreError, OSError, KeyError, TypeError, ValueError) as error:
        raise HolderFileError("holder_source_unavailable") from error
    if role not in ROLES or not slot.startswith(f"{role}.signing.v1:") or signing_descriptor(seed) != key:
        raise HolderFileError("holder_source_mismatch")
    return role, seed, key


def seal(role: str, seed: bytes, password: bytes) -> dict[str, bytes]:
    """The files of one portable package. Written only in memory-backed storage."""
    from daimon_matrix.canonical import canonical_bytes
    from daimon_matrix.keystore import EncryptedKeystore
    from daimon_matrix.operator_genesis import HOLDER_SCHEMA, PENDING_CONTROL_HEAD
    from daimon_matrix.operator_rebirth import signing_descriptor

    if role not in ROLES:
        raise HolderFileError("holder_role_unknown")
    if len(password) < MINIMUM_PASSWORD:
        raise HolderFileError("holder_password_too_short")
    if len(password) > MAXIMUM_PASSWORD:
        raise HolderFileError("holder_password_too_long")
    with tempfile.TemporaryDirectory(prefix="holder-file-", dir="/dev/shm") as name:
        target = Path(name) / "holder.json"
        EncryptedKeystore.create(target, lambda: bytearray(password), control_head=PENDING_CONTROL_HEAD,
                                 secrets={f"genesis.{role}.v1:holder": seed})
        sealed = target.read_bytes()
    descriptor = canonical_bytes({"schema": HOLDER_SCHEMA, "role": role, "key": signing_descriptor(seed)})
    return {"descriptor.json": descriptor, "holder.json": sealed}


def check_sealed(directory: Path, password: bytes) -> tuple[str, str]:
    """Open a portable package as the signing commands do; its role and key id."""
    from daimon_matrix.keystore import EncryptedKeystore, KeystoreError
    from daimon_matrix.operator_genesis import HOLDER_SCHEMA, PENDING_CONTROL_HEAD
    from daimon_matrix.operator_rebirth import signing_descriptor

    try:
        public = json.loads((directory / "descriptor.json").read_bytes())
        contents = EncryptedKeystore(directory / "holder.json").open(
            lambda: bytearray(password), minimum_counter=1, required_control_head=PENDING_CONTROL_HEAD,
        )
        (slot, seed), = contents.secrets.items()
        role = public["role"]
        if (public["schema"] != HOLDER_SCHEMA or slot != f"genesis.{role}.v1:holder"
                or signing_descriptor(seed) != public["key"]):
            raise HolderFileError("holder_package_mismatch")
        return role, public["key"]["key_id"]
    except (KeystoreError, OSError, KeyError, TypeError, ValueError) as error:
        raise HolderFileError("holder_package_unreadable") from error


def digest(files: Mapping[str, Mapping[str, bytes]]) -> str:
    rows = [f"{role}/{name}:{hashlib.sha256(files[role][name]).hexdigest()}" for role in ROLES for name in FILES]
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def load_sources(sources: list[tuple[Path, Path]]) -> dict[str, tuple[bytes, str]]:
    found: dict[str, tuple[bytes, str]] = {}
    for directory, password_file in sources:
        role, seed, key = open_source(directory, password_file.read_bytes().strip())
        if role in found:
            raise HolderFileError("holder_source_repeated")
        found[role] = (seed, key["key_id"])
    if set(found) != set(ROLES):
        raise HolderFileError("holder_source_incomplete")
    return found


def answer(line: bytes, holders: Mapping[str, tuple[bytes, str]], state: dict[str, Any],
           being: str) -> dict[str, Any]:
    """One request of the owner's side. `state` keeps the digest of what was sealed last."""
    try:
        request = json.loads(line)
        operation = request["op"]
        if operation == "hello":
            return {"ok": True, "schema": OFFER, "being": being, "keys": {role: holders[role][1] for role in ROLES}}
        if operation == "seal":
            password = base64.b64decode(request["password"], validate=True)
            files = {role: seal(role, holders[role][0], password) for role in ROLES}
            state["digest"] = digest(files)
            return {"ok": True, "files": {role: {name: base64.b64encode(data).decode() for name, data in row.items()}
                                          for role, row in files.items()}}
        if operation == "cancel":
            state["end"] = "cancelled"
            return {"ok": True}
        if operation == "done":
            if not state.get("digest") or request["digest"] != state["digest"]:
                raise HolderFileError("holder_file_not_read_back")
            state["end"] = "read-back"
            return {"ok": True}
        raise HolderFileError("holder_file_request_unknown")
    except HolderFileError as error:
        return {"ok": False, "code": str(error)}
    except (KeyError, TypeError, ValueError):
        return {"ok": False, "code": "holder_file_request_invalid"}


def serve(channel_in: Any, channel_out: Any, holders: Mapping[str, tuple[bytes, str]], being: str,
          settle: Callable[[str], None]) -> str | None:
    """Answer until the file was read back or the person cancelled; None if the channel closed.

    The end is kept with `settle` before it is answered: a reply that gets lost does not reopen it.
    """
    state: dict[str, Any] = {}
    while line := channel_in.readline(MAXIMUM_LINE):
        reply = answer(line, holders, state, being)
        if state.get("end"):
            settle(str(state["end"]))
        try:
            channel_out.write(json.dumps(reply).encode() + b"\n")
            channel_out.flush()
        except BrokenPipeError:
            return state.get("end")
        if state.get("end"):
            return str(state["end"])
    return None


def write_package(output: Path, sources: list[tuple[Path, Path]], password_file: Path) -> dict[str, str]:
    """The packages of the holder that stays on a host: one directory per role."""
    holders = load_sources(sources)
    password = password_file.read_bytes().strip()
    output.mkdir(mode=0o700)
    keys = {}
    for role in ROLES:
        directory = output / role
        directory.mkdir(mode=0o700)
        for name, data in seal(role, holders[role][0], password).items():
            descriptor = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        keys[role] = check_sealed(directory, password)[1]
    return keys


def short_name(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", value):
        raise argparse.ArgumentTypeError("lowercase letters, digits and hyphens")
    return value


def main(argv: list[str] | None = None, *, popen: Callable[..., Any] = subprocess.Popen) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", nargs=2, type=Path, required=True,
                        metavar=("HOLDER", "PASSWORD_FILE"), help="give it twice: one root and one recovery holder")
    commands = parser.add_subparsers(dest="command", required=True)
    package = commands.add_parser("package", help="packages for a host, sealed with a password file")
    package.add_argument("--output", type=Path, required=True)
    package.add_argument("--password-file", type=Path, required=True)
    offer = commands.add_parser("offer", help="wait at the end of a command for the owner and their phone")
    offer.add_argument("--record", type=Path, required=True, help="public record of how it ended; it is not reopened")
    offer.add_argument("--until", type=int, required=True, help="Unix time when it ends, at most two hours ahead")
    offer.add_argument("--being", type=short_name, required=True, help="short name of the being, for the file")
    offer.add_argument("channel", nargs=argparse.REMAINDER, help="-- ssh HOST sudo holder-file wait")
    arguments = parser.parse_args(argv)
    os.umask(0o077)
    sources = [tuple(row) for row in arguments.source]
    try:
        if arguments.command == "package":
            print(json.dumps({"keys": write_package(arguments.output, sources, arguments.password_file)}))
            return 0
        if arguments.record.exists():
            return 0
        left = arguments.until - time.time()
        if left > MAXIMUM_OFFER:
            raise HolderFileError("holder_offer_too_long")
        holders = load_sources(sources)
    except (HolderFileError, OSError) as error:
        print(error if isinstance(error, HolderFileError) else "holder_file_io_failed", file=sys.stderr)
        return 2
    command = arguments.channel[1:] if arguments.channel[:1] == ["--"] else arguments.channel

    def settle(end: str) -> None:
        fresh = arguments.record.with_name(arguments.record.name + ".new")
        with open(fresh, "w") as stream:
            stream.write(json.dumps({"schema": OFFER, "state": end,
                                     "keys": {role: holders[role][1] for role in ROLES}}) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        fresh.replace(arguments.record)

    end = None
    if left > 0:
        process = popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        timer = threading.Timer(left, process.kill)
        timer.start()
        try:
            end = serve(process.stdout, process.stdin, holders, arguments.being, settle)
        finally:
            timer.cancel()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            process.stdout.close()
            process.wait()
    if end is None and time.time() < arguments.until:
        return 1
    if end is None:
        settle("expired")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
