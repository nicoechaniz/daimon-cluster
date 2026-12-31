# Runbook: a holder of one's own, on a host or on a USB drive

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
python -m clusterctl.holder_drive \
  --source ROOT_HOLDER ROOT_PASSWORD --source RECOVERY_HOLDER RECOVERY_PASSWORD \
  package --output OWN --password-file HOST_PASSWORD
```

Move `OWN` and `HOST_PASSWORD` over an SSH session into root-only files of the other
host, then write its `/etc/holder-drive/host.json` (0600):

```json
{"runtime": "RUNTIME_ROOT/runtime.json", "holders": "OWN", "password": "HOST_PASSWORD",
 "endpoint": "http://ADDRESS:PORT/dm-peer/v1"}
```

Whoever administers that host can use its holders. Say so to the owner.

## For a person, on a USB drive

Build the public contents, and put them beside the writer in a root-owned directory of
the computer where the person will plug the drive:

```sh
python tools/build_holder_drive_kit.py --output kit --python RELOCATABLE_PYTHON \
  --packages ACCEPTED_MATRIX_INSTALL --cluster .
```

`holder_drive.py`, `holder_drive_messages.json` and `kit/` go together. Then, on the
host with the holders, wait for the person at the end of an SSH session:

```sh
python -m clusterctl.holder_drive --source ... --source ... \
  offer --record DELIVERED.json --until UNIX_TIME -- ssh HOST sudo python3 -I DIRECTORY/holder_drive.py wait
```

`--until` is at most two hours ahead. A supervisor may restart it on failure with the
same arguments: the end does not move. It exits 0 when the drive was read back, the
person cancelled or the time ran out, and `DELIVERED.json` says which. With that record
it does nothing: opening another offer is a new decision with a new record. The
person runs one line, `sudo DIRECTORY/holder_drive.py write`, and follows it.

What to know:

- The seeds never leave the first host unsealed. The person's password crosses the SSH
  session, stays in memory on both sides and is never stored. The keys are not written
  to a disk of the person's computer.
- This hands the holders to whoever administers that computer. Nothing here proves that
  the owner is the one who typed the password: root there can answer in their place.
  Opening the offer at the agreed moment shortens the time, it does not change that. Use
  it only when that administrator is trusted with the holders.
- The writer takes only a removable USB disk and only one. It erases after the person
  types a word, and refuses a drive with files, without a format it can list, or with
  space outside its partitions. A new drive with the maker's files counts as used. The
  work is tied to the kernel's sequence number of that attachment, so another drive in
  its place, even an identical one, stops it.
- Listing files does not show deleted ones: they are erased with the rest.
- A sealed package is only as strong as its password: 12 letters or more, 1024 bytes at
  most, as the signing commands read it.
- Signing asks for the twelve digits that the new computer showed. They stand for the
  exact request and for whether it is an enrollment or a recovery.

The drive carries its own sheet (`LEEME.txt`) with the four steps to add a body, and
the programs to do them without installing anything. The steps produce an authorized
package and `rollout.json`; starting the body continues in
[distributed rebirth](distributed-rebirth.md) from phase 3.

## Losing one

One root holder alone authorizes nothing, nor does one recovery holder. Replacing the
exposed holders is a root change with the holders that remain.
