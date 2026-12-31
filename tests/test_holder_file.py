"""The offer, the sealed packages and the writer's refusals, with synthetic keys."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import socket
import threading
from pathlib import Path

import pytest

from clusterctl import holder_file as H

pytest.importorskip("daimon_matrix.operator_rebirth")
SPEC = importlib.util.spec_from_file_location(
    "holder_file_writer", Path(__file__).resolve().parents[1] / "tools/holder_file.py")
W = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W)
PASSWORD = "cuatro palabras sueltas acá".encode()


def source(base: Path, role: str, number: int) -> tuple[Path, Path]:
    from daimon_matrix.keystore import EncryptedKeystore
    from daimon_matrix.operator_rebirth import signing_descriptor
    seed, password, head = bytes([number]) * 32, b"stored-password-%d" % number, "dm:identity:v1:synthetic"
    directory = base / f"{role}-{number}"
    directory.mkdir(mode=0o700)
    EncryptedKeystore.create(directory / "holder.json", lambda: bytearray(password), control_head=head,
                             secrets={f"{role}.signing.v1:{number}": seed})
    (directory / "public-descriptor.json").write_text(json.dumps(
        {"role": role, "key": signing_descriptor(seed), "control_head": head, "counter": 1}))
    file = base / f"{role}-{number}.password"
    file.write_bytes(password + b"\n")
    return directory, file


@pytest.fixture
def holders(tmp_path):
    tmp_path.chmod(0o700)
    return H.load_sources([source(tmp_path, "root", 1), source(tmp_path, "recovery", 2)])


def ask(holders, state, **request):
    return H.answer(json.dumps(request).encode(), holders, state, "synthetic")


def test_one_root_and_one_recovery_holder_are_required(tmp_path):
    tmp_path.chmod(0o700)
    root, other = source(tmp_path, "root", 1), source(tmp_path, "root", 3)
    with pytest.raises(H.HolderFileError, match="holder_source_repeated"):
        H.load_sources([root, other])
    with pytest.raises(H.HolderFileError, match="holder_source_incomplete"):
        H.load_sources([root])
    root[1].write_text("another password")
    with pytest.raises(H.HolderFileError, match="holder_source_unavailable"):
        H.load_sources([root])


def test_the_offer_gives_only_sealed_packages_and_ends_when_they_were_read_back(holders, tmp_path):
    state = {}
    assert ask(holders, state, op="done", digest="x") == {"ok": False, "code": "holder_file_not_read_back"}
    assert ask(holders, state, op="seal", password=base64.b64encode(b"short").decode())["code"] == "holder_password_too_short"
    reply = ask(holders, state, op="seal", password=base64.b64encode(PASSWORD).decode())
    shown = json.dumps(reply)
    for seed, _ in holders.values():
        for form in (seed.hex(), base64.b64encode(seed).decode(), base64.urlsafe_b64encode(seed).decode().rstrip("=")):
            assert form not in shown
    files = {role: {name: base64.b64decode(data) for name, data in row.items()} for role, row in reply["files"].items()}
    for role, row in files.items():
        directory = tmp_path / ("got-" + role)
        directory.mkdir(mode=0o700)
        for name, data in row.items():
            (directory / name).write_bytes(data)
            (directory / name).chmod(0o600)
        assert H.check_sealed(directory, PASSWORD) == (role, holders[role][1])
        with pytest.raises(H.HolderFileError, match="holder_package_unreadable"):
            H.check_sealed(directory, b"not that password")
    assert ask(holders, state, op="done", digest="x")["ok"] is False and not state.get("end")
    assert ask(holders, state, op="done", digest=H.digest(files)) == {"ok": True} and state["end"] == "read-back"


@pytest.mark.parametrize("line", [b"", b"[]", b"{}", b'{"op":"open"}', b'{"op":"seal","password":"%"}', b'{"op":"seal"}'])
def test_a_request_that_is_not_understood_gets_a_fixed_code(holders, line):
    reply = H.answer(line, holders, {}, "synthetic")
    assert reply["ok"] is False and reply["code"] in {"holder_file_request_invalid", "holder_file_request_unknown"}


def test_a_closed_channel_is_not_a_delivery(holders):
    assert H.serve(io.BytesIO(b'{"op":"hello"}\n'), io.BytesIO(), holders, "synthetic", pytest.fail) is None


def test_a_package_for_a_host_is_owner_only_and_never_overwritten(tmp_path):
    tmp_path.chmod(0o700)
    password = tmp_path / "host.password"
    password.write_bytes(b"a-random-host-password\n")
    rows = [source(tmp_path, "root", 1), source(tmp_path, "recovery", 2)]
    H.write_package(tmp_path / "own", rows, password)
    assert {p.stat().st_mode & 0o777 for p in (tmp_path / "own").rglob("*.json")} == {0o600}
    with pytest.raises(FileExistsError):
        H.write_package(tmp_path / "own", rows, password)


def test_the_channel_reaches_one_local_client_and_ends_with_the_far_end(tmp_path):
    near, far = socket.socketpair()
    path = tmp_path / "run/offer.sock"
    ends = near.makefile("rb"), near.makefile("wb")
    thread = threading.Thread(target=W.wait, args=(*ends, path))
    thread.start()
    while not path.exists():
        pass
    stream = far.makefile("rwb")
    for text in ("one", "two"):
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(path))
        with client, client.makefile("rwb") as local:
            local.write(text.encode() + b"\n")
            local.flush()
            assert stream.readline() == text.encode() + b"\n"
            stream.write(b"reply\n")
            stream.flush()
            assert local.readline() == b"reply\n"
    stream.close()
    far.shutdown(socket.SHUT_RDWR)
    thread.join(10)
    assert not thread.is_alive() and not path.exists()
    for item in (*ends, near, far):
        item.close()


class FakePhone:
    """The phone as the writer sees it: files by address."""

    def __init__(self, home, damage=lambda data: data):
        self.home, self.prefix, self.files, self.damage = home, ["env"], {}, damage

    def find(self):
        return "Some Phone", ["mtp://p/Internal%20storage"]

    def user(self, *command, data=None):
        return W.subprocess.run(command, input=data, capture_output=True, check=True).stdout

    def gio(self, command, address):
        if command == "remove":
            del self.files[address]
        else:
            self.files[address] = None

    def exists(self, address):
        return address in self.files

    def copy(self, path, address):
        assert address not in self.files
        self.files[address] = self.damage(Path(path).read_bytes())

    def read(self, address):
        return self.files[address]


@pytest.fixture
def desk(tmp_path, monkeypatch, holders):
    """A writer with its offer, a small kit and a person who types."""
    kit = tmp_path / "kit"
    kit.mkdir()
    (kit / "LEEME.txt").write_text("@DAIMON@ @CARPETA@ @ARCHIVO@ @FECHA@")
    (kit / "llave.sh").write_text('[ "$(cat)" = "$(cat "$(dirname "$0")/../expected")" ]')
    state, asked = {}, []

    class Offer:
        def ask(self, **request):
            asked.append(request["op"])
            return ask(holders, state, **request)
    monkeypatch.setattr(W, "Offer", Offer)
    monkeypatch.setattr(W, "RUN", tmp_path / "run")
    W.RUN.mkdir()
    make = W.tempfile.mkdtemp

    def work(*args, **kwargs):
        path = make(*args, **kwargs)
        (Path(path) / "expected").write_bytes(PASSWORD)
        return path
    monkeypatch.setattr(W.tempfile, "mkdtemp", work)
    said = []

    class Say:
        def text(self, key, *values):
            return "YES" if key == "word" else key

        def __call__(self, key, *values):
            said.append((key, *values))

    def write(phone, *typed, word="YES"):
        typed = iter(typed or [PASSWORD.decode()] * 2)
        return W.write(kit, Say(), phone, lambda _question: word, lambda _question: next(typed))
    return write, state, said, asked


def test_the_phone_gets_one_encrypted_file_and_a_sheet(desk, tmp_path, holders):
    write, state, said, _ = desk
    phone = FakePhone(tmp_path)
    write(phone)
    assert state["end"] == "read-back" and said[-1][0] == "done"
    base = "mtp://p/Internal%20storage/llave-synthetic"
    names = sorted(x for x in phone.files if x != base)
    assert len(names) == 2 and all(x.startswith(base + "/llave-synthetic-") for x in names)
    data, sheet = (phone.files[x] for x in names)
    assert sheet.decode().split()[:3] == ["synthetic", "llave-synthetic", names[0].rsplit("/", 1)[1]]
    assert b"abierta" not in data and b"holder" not in data
    # A second delivery on the same day is another file; the first one stays.
    write(phone)
    assert phone.files[names[0]] == data and len(phone.files) == 5
    assert not list(W.RUN.iterdir()) and not list(tmp_path.glob("holder-file-*"))


@pytest.mark.parametrize("damage", [lambda data: data[:-1], lambda data: b"", lambda data: data[:9] + b"x" + data[10:]])
def test_what_does_not_read_back_the_same_is_not_a_delivery(desk, tmp_path, damage):
    write, state, _, _ = desk
    phone = FakePhone(tmp_path, damage)
    with pytest.raises(W.Stop, match="damaged"):
        write(phone)
    assert "end" not in state and list(phone.files) == ["mtp://p/Internal%20storage/llave-synthetic"]


def test_a_file_whose_keys_do_not_open_is_not_a_delivery(desk, tmp_path):
    write, state, _, _ = desk
    with pytest.raises(W.Stop, match="damaged"):
        write(FakePhone(tmp_path), "another good password", "another good password")
    assert "end" not in state


def test_a_no_ends_the_offer_and_touches_nothing(desk, tmp_path):
    write, state, _, asked = desk
    phone = FakePhone(tmp_path)
    with pytest.raises(W.Cancelled):
        write(phone, word="no")
    assert state["end"] == "cancelled" and not phone.files and "seal" not in asked


def test_a_password_is_asked_until_it_can_be_used_later(desk, tmp_path):
    write, _, said, _ = desk
    good = PASSWORD.decode()
    write(FakePhone(tmp_path), "short", "x" * 1025, "with a\ttab inside", good, "not the same", good, good)
    assert [row[0] for row in said if len(row[0]) > 3][1:5] == ["short", "long", "strange", "different"]


def test_only_phones_over_mtp_are_found():
    listing = """Drive(0): disk
  Volume(0): Mi phone
    Type: GProxyVolume (GProxyVolumeMonitorMTP)
    activation_root=mtp://Maker_Phone_0%3A1/
    Mount(0): Mi phone -> mtp://Maker_Phone_0:1/
Mount(1): files -> sftp://host/
"""
    assert W.phones(listing) == [("mtp://Maker_Phone_0%3A1/", "Mi phone")]
    assert len(W.phones(listing + "Mount(2): b -> mtp://Other/")) == 2 and W.phones("") == []


def test_a_password_that_the_signing_commands_refuse_is_not_sealed():
    from daimon_matrix.operator_rebirth import RebirthError, _password
    for length, good in ((11, False), (12, True), (1024, True), (1025, False)):
        password = b"x" * length
        read, end = H.os.pipe()
        with H.os.fdopen(end, "wb") as stream:
            stream.write(password)
        if good:
            assert _password(read) == password and H.seal("root", bytes(32), password)
        else:
            with pytest.raises(RebirthError):
                _password(read)
            with pytest.raises(H.HolderFileError, match="holder_password_too"):
                H.seal("root", bytes(32), password)


@pytest.mark.parametrize(("far", "ends"), [
    ("import sys; print('{\"op\": \"cancel\"}', flush=True); sys.stdin.readline()", "cancelled"),
    ("import time; time.sleep(60)", "expired"),
])
def test_an_offer_has_one_end_and_is_not_reopened(tmp_path, far, ends):
    import sys
    import time
    tmp_path.chmod(0o700)
    rows = [source(tmp_path, "root", 1), source(tmp_path, "recovery", 2)]
    record = tmp_path / "record.json"
    def run(until, program=far):
        return H.main([x for row in rows for x in ("--source", str(row[0]), str(row[1]))]
                      + ["offer", "--being", "synthetic", "--record", str(record), "--until", str(until), "--", sys.executable, "-c", program])
    now = int(time.time())
    assert run(now + 9999) == 2 and not record.exists()
    assert run(now + 60, "pass") == 1 and not record.exists()  # cut: may be tried again
    assert run(now + (60 if ends == "cancelled" else 3)) == 0
    assert json.loads(record.read_text())["state"] == ends
    assert run(now + 60, "raise SystemExit('reopened')") == 0


def test_an_end_survives_a_reply_that_is_lost(tmp_path):
    """The decision is kept before it is answered, and the same command does not open it again."""
    import sys
    import time
    tmp_path.chmod(0o700)
    rows = [source(tmp_path, "root", 1), source(tmp_path, "recovery", 2)]
    record = tmp_path / "record.json"
    far = "import os; os.close(0); print('{\"op\": \"cancel\"}', flush=True)"
    command = ([x for row in rows for x in ("--source", str(row[0]), str(row[1]))]
               + ["offer", "--being", "synthetic", "--record", str(record), "--until", str(int(time.time()) + 60), "--"])
    assert H.main([*command, sys.executable, "-c", far]) == 0
    assert json.loads(record.read_text())["state"] == "cancelled"
    assert H.main([*command, sys.executable, "-c", "raise SystemExit('reopened')"],
                  popen=lambda *_a, **_k: pytest.fail("reopened")) == 0


def test_a_cancellation_that_was_not_heard_is_said(desk, tmp_path, monkeypatch):
    write, _, _, _ = desk

    class Deaf(W.Offer):
        def ask(self, **request):
            if request["op"] == "cancel":
                raise W.Stop("no_offer")
            return super().ask(**request)
    monkeypatch.setattr(W, "Offer", Deaf)
    with pytest.raises(W.Stop, match="cancel_untold"):
        write(FakePhone(tmp_path), word="no")


def test_the_code_names_one_request_and_one_operation(tmp_path):
    from clusterctl.holder_file_kit import code
    one, other = tmp_path / "one", tmp_path / "other"
    one.write_bytes(b"{}")
    other.write_bytes(b"[]")
    codes = {code(path, recovery) for path in (one, other) for recovery in (False, True)}
    assert len(codes) == 4 and all(len(value) == 14 for value in codes)


def test_every_language_has_every_message():
    catalog = json.loads((Path(W.__file__).parent / "holder_file_messages.json").read_text())
    assert len({frozenset(table) for table in catalog.values()}) == 1
