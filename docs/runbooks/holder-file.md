# Runbook: a holder of one's own, on a host or on a phone

A being's authority is split among root holders and recovery holders. This gives
one owner (a host, or a person) one root and one recovery holder of their own, so
that two owners together reach a threshold of two when the host with the rest is
gone. The stored holders keep working as before; nothing is moved or retired.

| Two of | What they can do |
| --- | --- |
| root | add or retire a body; the others stay |
| recovery | replace the root and leave **one** new body; every previous body is retired |

Give each owner a *different* root and a *different* recovery holder. Two copies of
the same holder count once.

The packages use the genesis form, which is not bound to a control head. A copy of a
stored holder, bound to the control head of its day, stops opening after the next
change of bodies.

## For a host

As root on the host that stores the holders, with a random password file:

```sh
python -m clusterctl.holder_file \
  --source ROOT_HOLDER ROOT_PASSWORD --source RECOVERY_HOLDER RECOVERY_PASSWORD \
  package --output OWN --password-file HOST_PASSWORD
```

Move `OWN` and `HOST_PASSWORD` over an SSH session into root-only files of the other
host, then write its `/etc/holder-file/host.json` (0600):

```json
{"runtime": "RUNTIME_ROOT/runtime.json", "holders": "OWN", "password": "HOST_PASSWORD",
 "endpoint": "http://ADDRESS:PORT/dm-peer/v1"}
```

Whoever administers that host can use its holders. Say so to the owner.

## For a person, on their phone

The person gets one encrypted file and a plain sheet in a folder of their phone. The
file opens on any Linux with GnuPG, from the phone or from any copy of it.

Build the public contents, and put them beside the writer in a root-owned directory of
the computer where the person will plug the phone:

```sh
python tools/build_holder_file_kit.py --output kit --python RELOCATABLE_PYTHON \
  --packages ACCEPTED_MATRIX_INSTALL --cluster .
```

`holder_file.py`, `holder_file_messages.json` and `kit/` go together. The computer needs
`gio` with the MTP backend, a desktop session of that person, and `gpg`. Then, on the
host with the holders, wait for the person at the end of an SSH session:

```sh
python -m clusterctl.holder_file --source ... --source ... \
  offer --being NAME --record DELIVERED.json --until UNIX_TIME -- \
  ssh HOST sudo python3 -I DIRECTORY/holder_file.py wait
```

`--until` is at most two hours ahead. A supervisor may restart it on failure with the
same arguments: the end does not move. It exits 0 when the file was read back, the
person cancelled or the time ran out, and `DELIVERED.json` says which. With that record
it does nothing: opening another offer is a new decision with a new record. The person
runs one line from their own account, `sudo DIRECTORY/holder_file.py write`.

What to know:

- The seeds never leave the first host unsealed. The person's password crosses the SSH
  session, stays in memory on both sides and is never stored. On the person's computer
  everything is in memory-backed folders; their session gets only the encrypted file.
- This hands the holders to whoever administers that computer. Nothing here proves that
  the owner is the one who typed the password: root there can answer in their place.
  Opening the offer at the agreed moment shortens the time, it does not change that. Use
  it only when that administrator is trusted with the holders.
- The writer asks the phone for its storages and for its own folder, and nothing else. Each
  delivery makes a folder that was not there, refuses to replace a file and deletes nothing:
  after a failure it names the unfinished folder and the person removes it.
- MTP can fail without an error. Both files are read back from the phone and compared,
  and the keys are opened from what was read. A file that does not match is not a delivery.
- The outer layer is GnuPG with a password (AES-256, the most iterations it has); the
  holders inside are sealed again with the same password. The outer layer also covers
  the programs: one changed on the phone does not open. The sheet decrypts to a separate
  folder and exposes the programs only when GnuPG and the extraction both succeeded.
- A sealed file is only as strong as its password: 12 letters or more, 1024 bytes at
  most, as the signing commands read it.
- Signing asks for the twelve digits that the new computer showed. They stand for the
  exact request and for whether it is an enrollment or a recovery.

The sheet has the four steps to add a body; the programs do them without installing
anything. They write the papers as the person who ran `sudo` and keep whatever had the
same name. The last step runs once. If it finds a package already there, for example
after an interruption, it leaves it alone, says that it cannot tell whether it is
complete and sends the person for help: check it with `rebirth-rollout-create` for an
enrollment, or with `rebirth-recovery-restore` for a recovery. The steps produce an
authorized package and, for an enrollment, `rollout.json`; starting the body
continues in [distributed rebirth](distributed-rebirth.md) from phase 3.

## Losing one

One root holder alone authorizes nothing, nor does one recovery holder.

- Lost, and the password is safe: make another offer with a new record. It carries the
  same holders under a new password. The lost file keeps its own password.
- Lost, and the password may be known: whoever has it still needs a second holder, so
  protect the others first. A new file does not void the old one, and no published
  command does it while keeping the bodies. The recovery path replaces the root and
  retires every body, and the recovery holder of the old file stays valid after it.
