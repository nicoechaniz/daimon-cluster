"""Hand one owner their own root and recovery holders, sealed with their password.

This side runs where the holders live. The private seeds never leave it: the
owner's password comes over an SSH session this side opened, and only packages
already sealed with that password go back. Packages take the genesis form, which
is not bound to a control head, so a later change of bodies does not void them.

Nothing here writes to the source holders. One offer serves one owner and ends
when their drive has been read back.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

ROLES: Final = ("root", "recovery")
FILES: Final = ("descriptor.json", "holder.json")
OFFER: Final = "cluster-holder-drive-offer/v1"
MINIMUM_PASSWORD: Final = 12
MAXIMUM_LINE: Final = 64 * 1024


class HolderDriveError(ValueError):
    """A stable reason, without any private detail."""


def open_source(directory: Path, password: bytes) -> tuple[str, bytes, dict[str, Any]]:
    """Role, seed and public key of a stored holder, checked against its descriptor."""
    from daimon_matrix.keystore import EncryptedKeystore, KeystoreError
    from daimon_matrix.operator_rebirth import signing_descriptor

    try:
        public = json.loads((directory / "public-descriptor.json").read_bytes())
        role, key, head = public["role"], public["key"], public["control_head"]
        contents = EncryptedKeystore(directory / "holder.json").open(
            lambda: bytearray(password), minimum_counter=1, required_control_head=head,
        )
        (slot, seed), = contents.secrets.items()
    except (KeystoreError, OSError, KeyError, TypeError, ValueError) as error:
        raise HolderDriveError("holder_source_unavailable") from error
    if role not in ROLES or not slot.startswith(f"{role}.signing.v1:") or signing_descriptor(seed) != key:
        raise HolderDriveError("holder_source_mismatch")
    return role, seed, key


def seal(role: str, seed: bytes, password: bytes) -> dict[str, bytes]:
    """The files of one portable package. Written only in memory-backed storage."""
    from daimon_matrix.canonical import canonical_bytes
    from daimon_matrix.keystore import EncryptedKeystore
    from daimon_matrix.operator_genesis import HOLDER_SCHEMA, PENDING_CONTROL_HEAD
    from daimon_matrix.operator_rebirth import signing_descriptor

    if role not in ROLES:
        raise HolderDriveError("holder_role_unknown")
    if len(password) < MINIMUM_PASSWORD:
        raise HolderDriveError("holder_password_too_short")
    with tempfile.TemporaryDirectory(prefix="holder-drive-", dir="/dev/shm") as name:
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
            raise HolderDriveError("holder_package_mismatch")
        return role, public["key"]["key_id"]
    except (KeystoreError, OSError, KeyError, TypeError, ValueError) as error:
        raise HolderDriveError("holder_package_unreadable") from error


def digest(files: Mapping[str, Mapping[str, bytes]]) -> str:
    rows = [f"{role}/{name}:{hashlib.sha256(files[role][name]).hexdigest()}" for role in ROLES for name in FILES]
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def load_sources(sources: list[tuple[Path, Path]]) -> dict[str, tuple[bytes, str]]:
    found: dict[str, tuple[bytes, str]] = {}
    for directory, password_file in sources:
        role, seed, key = open_source(directory, password_file.read_bytes().strip())
        if role in found:
            raise HolderDriveError("holder_source_repeated")
        found[role] = (seed, key["key_id"])
    if set(found) != set(ROLES):
        raise HolderDriveError("holder_source_incomplete")
    return found


def answer(line: bytes, holders: Mapping[str, tuple[bytes, str]], state: dict[str, Any]) -> dict[str, Any]:
    """One request of the owner's side. `state` keeps the digest of what was sealed last."""
    try:
        request = json.loads(line)
        operation = request["op"]
        if operation == "hello":
            return {"ok": True, "schema": OFFER, "keys": {role: holders[role][1] for role in ROLES}}
        if operation == "seal":
            password = base64.b64decode(request["password"], validate=True)
            files = {role: seal(role, holders[role][0], password) for role in ROLES}
            state["digest"] = digest(files)
            return {"ok": True, "files": {role: {name: base64.b64encode(data).decode() for name, data in row.items()}
                                          for role, row in files.items()}}
        if operation == "done":
            if not state.get("digest") or request["digest"] != state["digest"]:
                raise HolderDriveError("holder_drive_not_read_back")
            state["done"] = True
            return {"ok": True}
        raise HolderDriveError("holder_drive_request_unknown")
    except HolderDriveError as error:
        return {"ok": False, "code": str(error)}
    except (KeyError, TypeError, ValueError):
        return {"ok": False, "code": "holder_drive_request_invalid"}


def serve(channel_in: Any, channel_out: Any, holders: Mapping[str, tuple[bytes, str]]) -> bool:
    """Answer until the drive was read back (True) or the channel closes (False)."""
    state: dict[str, Any] = {}
    while line := channel_in.readline(MAXIMUM_LINE):
        channel_out.write(json.dumps(answer(line, holders, state)).encode() + b"\n")
        channel_out.flush()
        if state.get("done"):
            return True
    return False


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


def main(argv: list[str] | None = None, *, popen: Callable[..., Any] = subprocess.Popen) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", nargs=2, type=Path, required=True,
                        metavar=("HOLDER", "PASSWORD_FILE"), help="give it twice: one root and one recovery holder")
    commands = parser.add_subparsers(dest="command", required=True)
    package = commands.add_parser("package", help="packages for a host, sealed with a password file")
    package.add_argument("--output", type=Path, required=True)
    package.add_argument("--password-file", type=Path, required=True)
    offer = commands.add_parser("offer", help="wait at the end of a command for the owner and their drive")
    offer.add_argument("--record", type=Path, required=True, help="public record written when the drive was read back")
    offer.add_argument("channel", nargs=argparse.REMAINDER, help="-- ssh HOST sudo holder-drive wait")
    arguments = parser.parse_args(argv)
    os.umask(0o077)
    sources = [tuple(row) for row in arguments.source]
    try:
        if arguments.command == "package":
            print(json.dumps({"keys": write_package(arguments.output, sources, arguments.password_file)}))
            return 0
        if arguments.record.exists():
            return 0
        holders = load_sources(sources)
    except (HolderDriveError, OSError) as error:
        print(error if isinstance(error, HolderDriveError) else "holder_drive_io_failed", file=sys.stderr)
        return 2
    command = arguments.channel[1:] if arguments.channel[:1] == ["--"] else arguments.channel
    process = popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        done = serve(process.stdout, process.stdin, holders)
    except BrokenPipeError:
        done = False
    finally:
        process.stdin.close()
        process.wait()
    if not done:
        return 1
    arguments.record.write_text(json.dumps({"schema": OFFER, "state": "read-back",
                                            "keys": {role: holders[role][1] for role in ROLES}}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
