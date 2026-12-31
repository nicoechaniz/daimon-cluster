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

from clusterctl import holder_drive as H

pytest.importorskip("daimon_matrix.operator_rebirth")
SPEC = importlib.util.spec_from_file_location(
    "holder_drive_writer", Path(__file__).resolve().parents[1] / "tools/holder_drive.py")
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
    return H.answer(json.dumps(request).encode(), holders, state)


def test_one_root_and_one_recovery_holder_are_required(tmp_path):
    tmp_path.chmod(0o700)
    root, other = source(tmp_path, "root", 1), source(tmp_path, "root", 3)
    with pytest.raises(H.HolderDriveError, match="holder_source_repeated"):
        H.load_sources([root, other])
    with pytest.raises(H.HolderDriveError, match="holder_source_incomplete"):
        H.load_sources([root])
    root[1].write_text("another password")
    with pytest.raises(H.HolderDriveError, match="holder_source_unavailable"):
        H.load_sources([root])


def test_the_offer_gives_only_sealed_packages_and_ends_when_they_were_read_back(holders, tmp_path):
    state = {}
    assert ask(holders, state, op="done", digest="x") == {"ok": False, "code": "holder_drive_not_read_back"}
    assert ask(holders, state, op="seal", password=base64.b64encode(b"short").decode())["code"] == "holder_password_too_short"
    reply = ask(holders, state, op="seal", password=base64.b64encode(PASSWORD).decode())
    shown = json.dumps(reply)
    for seed, _ in holders.values():
        for form in (seed.hex(), base64.b64encode(seed).decode(), base64.urlsafe_b64encode(seed).decode().rstrip("=")):
            assert form not in shown
    files = {role: {name: base64.b64decode(data) for name, data in row.items()} for role, row in reply["files"].items()}
    for role, row in files.items():
        directory = tmp_path / ("drive-" + role)
        directory.mkdir(mode=0o700)
        for name, data in row.items():
            (directory / name).write_bytes(data)
            (directory / name).chmod(0o600)
        assert H.check_sealed(directory, PASSWORD) == (role, holders[role][1])
        with pytest.raises(H.HolderDriveError, match="holder_package_unreadable"):
            H.check_sealed(directory, b"not that password")
    assert ask(holders, state, op="done", digest="x")["ok"] is False and not state.get("end")
    assert ask(holders, state, op="done", digest=H.digest(files)) == {"ok": True} and state["end"] == "read-back"


@pytest.mark.parametrize("line", [b"", b"[]", b"{}", b'{"op":"open"}', b'{"op":"seal","password":"%"}', b'{"op":"seal"}'])
def test_a_request_that_is_not_understood_gets_a_fixed_code(holders, line):
    reply = H.answer(line, holders, {})
    assert reply["ok"] is False and reply["code"] in {"holder_drive_request_invalid", "holder_drive_request_unknown"}


def test_a_closed_channel_is_not_a_delivery(holders):
    assert H.serve(io.BytesIO(b'{"op":"hello"}\n'), io.BytesIO(), holders) is None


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


def test_only_a_removable_usb_disk_is_a_candidate():
    row = {"path": "/dev/sdz", "size": 10**9, "type": "disk", "tran": "usb", "rm": True}
    others = [{**row, "tran": "sata"}, {**row, "tran": "mmc"}, {**row, "rm": False}, {**row, "size": 0},
              {**row, "type": "part"}, {**row, "tran": None}]
    assert W.drives([row, *others]) == [row]


def test_what_a_system_leaves_by_itself_is_not_content(tmp_path):
    (tmp_path / "lost+found").mkdir()
    (tmp_path / "System Volume Information").mkdir()
    (tmp_path / "System Volume Information/IndexerVolumeGuid").touch()
    assert W.contents(tmp_path) == []
    (tmp_path / "lost+found/#12").touch()
    (tmp_path / ".Trash-1000").mkdir()
    assert W.contents(tmp_path) == [".Trash-1000", "lost+found"]


def test_a_drive_that_cannot_be_listed_whole_is_refused(tmp_path):
    drive = {"path": "/dev/none-such", "size": 10**9, "fstype": None}
    part = {"path": "/dev/none-such1", "fstype": "vfat"}
    for row in (drive, {**drive, "fstype": "crypto_LUKS"}, {**drive, "children": [{**part, "size": 5 * 10**8}]},
                {**drive, "children": [{**part, "size": 10**9, "fstype": None}]}):
        with pytest.raises(W.Stop, match="unknown"):
            W.inspect(row, tmp_path)


def test_the_work_stays_with_one_attachment(monkeypatch):
    row = {"path": "/dev/sdz", "size": 10**9, "ro": False, "vendor": "a", "model": "b"}
    found, numbers = [row], {"/dev/sdz": 41, "/dev/sdy": 42}
    monkeypatch.setattr(W, "drives", lambda: list(found))
    monkeypatch.setattr(W, "sequence", numbers.__getitem__)
    assert W.one() == (row, 41) and W.same(41) == row
    numbers["/dev/sdz"] = 43  # an identical drive at the same path
    with pytest.raises(W.Stop, match="changed"):
        W.same(41)
    numbers["/dev/sdz"] = 41
    for change in ([row, {**row, "path": "/dev/sdy"}], [{**row, "ro": True}], []):
        found[:] = change
        with pytest.raises(W.Stop, match="changed"):
            W.same(41)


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
            with pytest.raises(H.HolderDriveError, match="holder_password_too"):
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
                      + ["offer", "--record", str(record), "--until", str(until), "--", sys.executable, "-c", program])
    now = int(time.time())
    assert run(now + 9999) == 2 and not record.exists()
    assert run(now + 60, "pass") == 1 and not record.exists()  # cut: may be tried again
    assert run(now + (60 if ends == "cancelled" else 3)) == 0
    assert json.loads(record.read_text())["state"] == ends
    assert run(now + 60, "raise SystemExit('reopened')") == 0


def test_the_code_names_one_request_and_one_operation(tmp_path):
    from clusterctl.holder_drive_kit import code
    one, other = tmp_path / "one", tmp_path / "other"
    one.write_bytes(b"{}")
    other.write_bytes(b"[]")
    codes = {code(path, recovery) for path in (one, other) for recovery in (False, True)}
    assert len(codes) == 4 and all(len(value) == 14 for value in codes)


def test_every_language_has_every_message():
    catalog = json.loads((Path(W.__file__).parent / "holder_drive_messages.json").read_text())
    assert len({frozenset(table) for table in catalog.values()}) == 1
