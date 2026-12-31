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
  offer --record DELIVERED.json -- ssh HOST sudo python3 -I DIRECTORY/holder_drive.py wait
```

Keep it under a supervisor that restarts it on failure; it exits 0 once the drive was
read back and writes `DELIVERED.json`, and does nothing if that record exists. The
person runs one line, `sudo DIRECTORY/holder_drive.py write`, and follows it.

What to know:

- The seeds never leave the first host unsealed. The person's password crosses the SSH
  session, stays in memory on both sides and is never stored. The keys are not written
  to a disk of the person's computer.
- While the offer waits, root on that computer can take the packages with a password of
  its choice. Open it when the person is ready, and close it if they postpone.
- The writer takes only a removable USB disk and only one. It erases after the person
  types a word, and refuses a drive with files, an unknown format or non-zero bytes
  without a format. A new drive with the maker's files counts as used.
- A sealed package is only as strong as its password. It must have twelve bytes.

The drive carries its own sheet (`LEEME.txt`) with the four steps to add a body, and
the programs to do them without installing anything. The steps produce an authorized
package and `rollout.json`; starting the body continues in
[distributed rebirth](distributed-rebirth.md) from phase 3.

## Losing one

One root holder alone authorizes nothing, nor does one recovery holder. Replacing the
exposed holders is a root change with the holders that remain.
