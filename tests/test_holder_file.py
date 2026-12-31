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


def test_a_stored_holder_bound_to_a_later_state_is_still_a_source(tmp_path):
    from daimon_matrix.keystore import EncryptedKeystore
    tmp_path.chmod(0o700)
    root, recovery = source(tmp_path, "root", 1), source(tmp_path, "recovery", 2)
    before = H.load_sources([root, recovery])
    old = (root[0] / "holder.json").read_bytes()
    for number, (directory, _) in enumerate((root, recovery), 1):
        password = b"stored-password-%d" % number
        EncryptedKeystore(directory / "holder.json").rotate(
            lambda password=password: bytearray(password), lambda password=password: bytearray(password),
            expected_counter=1, control_head="dm:identity:v1:later")
    assert H.load_sources([root, recovery]) == before
    (root[0] / "holder.json").write_bytes(old)
    with pytest.raises(H.HolderFileError, match="holder_source_unavailable"):
        H.load_sources([root, recovery])


def test_a_stored_holder_of_another_key_is_refused(tmp_path):
    tmp_path.chmod(0o700)
    root, other, recovery = source(tmp_path, "root", 1), source(tmp_path, "root", 3), source(tmp_path, "recovery", 2)
    (root[0] / "public-descriptor.json").write_bytes((other[0] / "public-descriptor.json").read_bytes())
    with pytest.raises(H.HolderFileError, match="holder_source_mismatch"):
        H.load_sources([root, recovery])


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

    def claim(self, address):
        if address in self.files:
            return False
        self.files[address] = None
        return True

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
    base, sealed, sheet = phone.files
    folder = base.removeprefix("mtp://p/Internal%20storage/")
    assert folder.startswith("llave-synthetic-") and [sealed, sheet] == [f"{base}/{folder}.gpg", f"{base}/LEEME.txt"]
    first = dict(phone.files)
    data = first[sealed]
    assert first[sheet].decode().split()[:3] == ["synthetic", folder, f"{folder}.gpg"]
    assert b"abierta" not in data and b"holder" not in data
    # A second delivery on the same day is another folder; the first one stays.
    write(phone)
    assert len(phone.files) == 6 and list(phone.files)[3] == base + "-2" and first.items() <= phone.files.items()
    assert not list(W.RUN.iterdir()) and not list(tmp_path.glob("holder-file-*"))


@pytest.mark.parametrize("damage", [lambda data: data[:-1], lambda data: b"", lambda data: data[:9] + b"x" + data[10:]])
def test_what_does_not_read_back_the_same_is_not_a_delivery(desk, tmp_path, damage):
    write, state, said, _ = desk
    phone = FakePhone(tmp_path, damage)
    with pytest.raises(W.Stop, match="damaged"):
        write(phone)
    assert "end" not in state and said[-1] == ("left", next(iter(phone.files)).rsplit("/", 1)[1])


@pytest.mark.parametrize("position", [0, 1])
@pytest.mark.parametrize("taken", [False, True])
def test_a_copy_that_fails_removes_nothing(desk, tmp_path, position, taken):
    """Neither the earlier delivery nor what somebody else put in the way."""
    write, state, said, _ = desk
    phone = FakePhone(tmp_path)
    write(phone)
    before, copies, copy = dict(phone.files), [], phone.copy
    state.clear()

    def fail(path, address):
        copies.append(address)
        if len(copies) <= position:
            return copy(path, address)
        if taken:
            phone.files[address] = b"of somebody else"
        raise FileExistsError(address)
    phone.copy = fail
    with pytest.raises(FileExistsError):
        write(phone)
    assert before.items() <= phone.files.items() and "end" not in state and said[-1][0] == "left"
    assert not taken or phone.files[copies[-1]] == b"of somebody else"


def test_the_transfer_refuses_a_name_that_is_taken(tmp_path):
    """The real commands, on local files: a folder is claimed once and a file is never replaced."""
    if not W.shutil.which("gio"):
        pytest.skip("gio is not installed")
    phone = W.Phone.__new__(W.Phone)
    phone.prefix = ["env", "LC_ALL=C.UTF-8"]
    folder, source_file = tmp_path / "folder", tmp_path / "source"
    source_file.write_bytes(b"new")
    assert phone.claim(folder.as_uri()) and not phone.claim(folder.as_uri())
    phone.copy(source_file, (folder / "one").as_uri())
    (folder / "two").write_bytes(b"earlier")
    with pytest.raises(W.Stop):
        phone.copy(source_file, (folder / "two").as_uri())
    assert (folder / "one").read_bytes() == b"new" and (folder / "two").read_bytes() == b"earlier"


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


@pytest.mark.parametrize(("gpg", "old", "opens"), [
    ('cat good.tar >"$3"', False, True),
    ('cat good.tar >"$3"; exit 2', False, False),  # everything came out, and then it failed
    ('head -c 700 good.tar >"$3"', False, False),
    ('cat good.tar >"$3"', True, False),
    ('cat good.tar >"$3"', None, False),  # an empty one is also somebody's
])
def test_the_lines_of_the_sheet_open_only_after_a_good_decryption(tmp_path, gpg, old, opens):
    import re
    import subprocess
    sheet = (Path(W.__file__).parent / "holder_file_kit/LEEME.txt").read_text()
    lines = re.search(r'^    \(\[ ! -e abierta.*?echo NO SE ABRIO$', sheet, re.M | re.S)[0]
    with W.tarfile.open(tmp_path / "good.tar", "w") as tar:
        info = W.tarfile.TarInfo("abierta/llave.sh")
        info.size = 2000
        tar.addfile(info, io.BytesIO(b"n" * 2000))
    if old is not False:
        (tmp_path / "abierta").mkdir()
    if old:
        (tmp_path / "abierta/old").write_text("old")
    stub = tmp_path / "bin/gpg"
    stub.parent.mkdir()
    stub.write_text("#!/bin/sh\n" + gpg)
    stub.chmod(0o755)
    done = subprocess.run(["bash", "-c", lines], cwd=tmp_path, capture_output=True, text=True,
                          env={"PATH": f"{stub.parent}:/usr/bin:/bin", "d": "abierta"})
    assert done.stdout.split("\n")[-2] == ("ABIERTO BIEN" if opens else "NO SE ABRIO")
    found = sorted(x.name for x in (tmp_path / "abierta").glob("*"))
    assert found == (["llave.sh"] if opens else ["old"] if old else [])
    assert (tmp_path / "abierta").exists() == (opens or old is not False) and not list(tmp_path.glob("tmp.*"))


@pytest.fixture
def kit(tmp_path, monkeypatch):
    from clusterctl import holder_file_kit as K
    monkeypatch.delenv("SUDO_UID", raising=False)
    for name in ("abierta", "work", "own"):
        (tmp_path / name).mkdir()
    return K.Kit(tmp_path / "abierta", tmp_path / "work", tmp_path / "host.json", tmp_path / "own")


def test_the_papers_keep_what_was_there(kit, capsys):
    kit.new_papers()
    (kit.papers / "extra.txt").write_text("extra")
    (kit.papers / "request.json").write_text("earlier")
    new = kit.document("request.json", {"new": 1})
    kit.publish(new)
    kit.publish(new)  # the same again changes nothing
    names = {x.name: x.read_text() for x in kit.papers.iterdir()}
    assert names == {"extra.txt": "extra", "request-anterior-1.json": "earlier", "request.json": '{"new":1}'}
    (kit.papers / "activation.json").symlink_to(kit.papers / "extra.txt")
    kit.publish(kit.document("activation.json", {}))
    assert (kit.papers / "extra.txt").read_text() == "extra" and not (kit.papers / "activation.json").is_symlink()
    kit.new_papers()
    assert not list(kit.papers.iterdir())
    assert (kit.papers.with_name("tramite-anterior-1") / "extra.txt").read_text() == "extra"
    assert "tramite-anterior-1" in capsys.readouterr().out


def test_the_papers_are_written_as_the_person_who_ran_sudo(kit, monkeypatch):
    from clusterctl import holder_file_kit as K
    calls = []
    monkeypatch.setenv("SUDO_UID", "1234")
    monkeypatch.setenv("SUDO_GID", "1235")
    monkeypatch.setattr(K.os, "geteuid", lambda: 0)
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(K.os, name, lambda value, name=name: calls.append((name, value)))
    monkeypatch.setattr(K.os, "chown", lambda *_a, **_k: pytest.fail("chown"))

    def work():
        (kit.work / "calls").write_text(json.dumps(calls))
    K.as_person(work)
    assert json.loads((kit.work / "calls").read_text()) == [["setgroups", []], ["setgid", 1235], ["setuid", 1234]]
    assert not calls  # only the child changed
    with pytest.raises(FileNotFoundError):
        K.as_person(lambda: (kit.work / "none/x").write_text(""))


@pytest.fixture
def signed(kit, tmp_path, monkeypatch):
    """The papers of a real enrollment, ready for the last step. `spoil` changes the package as it is made."""
    import shutil

    from tests.test_rebirth import _ceremony
    ceremony = tmp_path / "ceremony"
    ceremony.mkdir(mode=0o700)
    made = _ceremony(ceremony, provision_visibility=False)["package"]
    kit.package, kit.steps, kit.spoil = kit.own / "paquete", [], lambda: None

    def step(command, *_arguments, password=None):
        kit.steps.append(command)
        shutil.copytree(made, kit.package)
        kit.spoil()
    monkeypatch.setattr(kit, "step", step)
    kit.own.chmod(0o700)
    (kit.own / "clave").write_text("x")
    kit.new_papers()
    kit.publish(kit.document("tramite.json", {"recuperacion": False}), kit.document("base-runtime.json", {}),
                made / "request.json", made / "activation.json")
    return kit


def test_the_last_step_hands_over_what_the_installer_takes(signed, tmp_path, capsys):
    import uuid

    from clusterctl.distributed_rebirth import create_rollout_bundle, install_distributed_target
    signed.activar(None)
    assert "Paso 4 listo" in capsys.readouterr().out
    rollout = json.loads((signed.papers / "rollout.json").read_text())
    assert rollout == create_rollout_bundle(signed.package)
    (tmp_path / "state").mkdir(mode=0o700)
    assert install_distributed_target(tmp_path / "state", signed.package, rollout,
                                      idempotency_key=str(uuid.uuid4()))["embodiment_id"]


@pytest.mark.parametrize("recovery", [False, True])
def test_a_package_that_was_already_there_is_left_alone_and_never_called_ready(signed, capsys, monkeypatch, recovery):
    from clusterctl import holder_file_kit as K
    from clusterctl.rebirth import _directory_manifest

    def cut(*_arguments):
        raise OSError(5, "I/O")
    with monkeypatch.context() as broken:
        broken.setattr(K, "put", cut)
        with pytest.raises(OSError):
            signed.activar(None)
    if recovery:
        from daimon_matrix.operator_rebirth import RECOVERY_ACTIVATION_SCHEMA
        (signed.papers / "tramite.json").write_text('{"recuperacion": true}')
        (signed.papers / "activation.json").write_text(json.dumps({"schema": RECOVERY_ACTIVATION_SCHEMA}))
    before, papers = _directory_manifest(signed.package), sorted(signed.papers.iterdir())
    capsys.readouterr()
    for _ in range(2):
        with pytest.raises(K.KitError, match="no sé si está completo.*pedí ayuda"):
            signed.activar(None)
    assert _directory_manifest(signed.package) == before and sorted(signed.papers.iterdir()) == papers
    assert not (signed.papers / "rollout.json").exists() and "listo" not in capsys.readouterr().out
    assert signed.steps == ["activate"]


@pytest.mark.parametrize("lost", ["runtime/host-clients", "runtime/host-clients/curator/capability.key",
                                  "runtime/custody.json", "target-profile.json", "receipt.json"])
def test_a_package_that_no_installer_accepts_is_not_declared_done(signed, tmp_path, capsys, lost):
    from clusterctl import holder_file_kit as K
    from clusterctl.rebirth import RebirthInstallError, install_rebirth_package
    signed.spoil = lambda: (signed.package / lost).rename(tmp_path / "lost")
    with pytest.raises(K.KitError, match="incompleto"):
        signed.activar(None)
    assert not (signed.papers / "rollout.json").exists() and "listo" not in capsys.readouterr().out
    with pytest.raises(RebirthInstallError):
        install_rebirth_package(tmp_path / "state", signed.package, {}, idempotency_key="lost")


def test_the_last_step_asks_the_same_function_as_the_installers(signed, tmp_path, monkeypatch):
    from clusterctl import distributed_rebirth, rebirth
    from clusterctl import holder_file_kit as K

    def refused(_package):
        raise rebirth.RebirthInstallError("a_new_requirement")
    monkeypatch.setattr(rebirth, "installable_package", refused)
    monkeypatch.setattr(distributed_rebirth, "installable_package", refused)
    with pytest.raises(K.KitError, match="incompleto"):
        signed.activar(None)
    for install in (lambda: rebirth.install_rebirth_package(tmp_path / "state", signed.package, {}, idempotency_key="n"),
                    lambda: distributed_rebirth.install_distributed_target(tmp_path / "state", signed.package, {},
                                                                           idempotency_key="n")):
        with pytest.raises(rebirth.RebirthInstallError, match="a_new_requirement"):
            install()
    assert not (signed.papers / "rollout.json").exists()


def test_papers_of_another_operation_do_not_reach_the_activation(signed, capsys):
    from clusterctl import holder_file_kit as K
    (signed.papers / "tramite.json").write_text('{"recuperacion": true}')
    with pytest.raises(K.KitError, match="mezcla"):
        signed.activar(None)
    assert not signed.steps and not signed.package.exists() and "listo" not in capsys.readouterr().out
