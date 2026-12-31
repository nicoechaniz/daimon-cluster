# Native body backup and disconnected restore

Current scope: an existing body on its own native host. This is not Incus
onboarding, a global Stop, a new Matrix identity or permission to replay work.
The body and retained source keep their identities and history separately.

## Preparation and custody

`scripts/native-restic-init.py` initializes only a new encrypted repository and
an age-sealed recovery envelope. Run it as the authorized receiving operator
with a private state directory, a protected selected public-recipient file and
an existing authorized operator public key included in that selection. It never
modifies SSH admission. Keep the plaintext unlock file below the excluded backup
state directory. Retain the sealed envelope alongside the offhost ciphertext.

Repeated preparation preserves the same unlock material, envelope and repository.
Envelope output is explicitly created with mode0600 rather than relying on the
age version or inherited umask to choose private file permissions.
Missing unlock material for an existing repository must be recovered, never
replaced with a new password. Retained partial envelopes require inspection;
preparation does not overwrite them or claim that a backup is usable.

Actually prove recovery with an existing authorized recipient. Use a private
pipe rather than plaintext argv, conversation output or an offhost password file.
If an operator's private key exists on the mirror host, the correct isolation
claim is that the mirror **service** lacks decryption authority; root is not
cryptographically excluded. Background export/pull uses its own restricted
identity, never an administrative private key.

## Consistent capture

`scripts/native-body-capture.py --prepare-only --state <private-state>
--required-paths <declared-durable-paths...>` records the independent disposable
seed's path/device/inode and actual filesystem coverage before any service stops.
It rejects seed hardlinks outside that tree, mount aliases and changed coverage.
Separate local filesystems (including boot/EFI) receive explicit capture passes;
virtual/remote mounts are excluded and cannot satisfy a required durable store.
Preserve shared remote bindings under their owning service's backup contract.

`--required-paths` asserts coverage; it does not limit the default whole-filesystem
capture. On a host shared with VMs or other bodies, use prepare-only with
`--source-paths <canonical-store>...` to select disjoint physical store directories.
Declare every required body store, including targets outside the home reached
through symlinks. Required stores outside that selection fail before any stop.
Nested mounts are excluded even when they are same-device bind aliases; declare
their canonical stores separately. Overlapping or duplicate source directories
and seeds containing unrelated data are refused rather than copied twice.
The selected source boundary and directory identities are retained and revalidated
before and after capture. Unrelated mount changes do not invalidate a declared
store plan. Recovery restores prior availability without recapturing data;
omitting the option preserves existing dedicated-host plans. These body-specific
captures do not establish consistency of a live VM disk or replace the shared
services' and VM's separate backup boundaries. Check actual size, free-space
reserve and retention before seeding or encrypting; do not copy a shared host's
entire data volume merely to capture one body.

With that retained plan, invoke the helper with the actual body `--writers` and
`--activators`. It preserves their original active state, stops activators first,
and restores writers before activators even after a failed copy. It persists the
attempt before stopping, handles SIGTERM through recovery, bounds subprocesses,
and offers `--recover-only` to restore retained availability without recapture.
Run in the host's persistent operator session. On an interruption inspect its
actual process/attempt first; never retry an uncertain capture automatically.
Once an attempt is retained, recovery is the supported first action. A later
capture uses a new explicitly retained attempt, preserving the previous evidence.

Bare writer/activator names select the system manager. For a native body's user
services, pass `user:<numeric-uid>:<unit>` in the same boundary, for example
`--writers shared.service user:1000:body.service --activators user:1000:body.timer`.
The operator resolves that existing account and calls its exact user bus with a
clean environment. Scope stays in the retained attempt and recovery uses the
same manager; equal service names in system and user scope remain distinct.
List static services behind timers/sockets even while idle, and preserve their
inactive state. Preparing or recovering a capture never starts a user manager,
enables a unit or changes a goal's paused/blocked status.

A hot pre-copy reduces the final pause but is not a recovery point. An online
SQLite backup can verify one database; it cannot establish consistency among
Matrix authority/history/receipt stores, Codex rollouts and Telecodex transport
journals. Matrix's pool snapshot contract explicitly requires writer quiescence
for a cross-file cutoff. Do not use the broad legacy `restic-backup.sh` on a
native member or stop other tribe bodies to capture this one.

Use the existing body's declared native writer boundary and preserve its actual
service/activation state. Before capture, observe the existing native daemon
without starting models or importing conversation text. Prefer an idle window;
retained active work must not become an implicit replay or an automatic goal
resume. Quiesce only the selected body's actual writers gracefully, stop their
activation sources for the cut, complete the final exact delta, and resume the
previously active services before hashing, encryption, repository checks or
network transfer. A failed quiescence/copy must retain its attempt, restore the
previous receiving availability and leave the candidate unaccepted. Do not
SIGSTOP writers mid-transaction or pretend separate hot copies share one cutoff.

Capture the complete durable native boundary, including selected configuration,
SDK/application assets and signed history outside the home. Exclude the backup
repository/unlock/staging boundary, virtual filesystems and temporary runtime
sockets. Shared remote mounts remain their owning services' backup responsibility;
preserve their bindings and grants instead of silently substituting a local copy.
A hot rsync exit24 from vanished files is a retained incomplete seed, not acceptance.

## Export and acceptance — implementation still pending

Reuse the existing read-only rrsync export and atomic mirror-pull mechanism.
Serialize export with repository writes/prune so a pull cannot mix generations.
Measure actual encrypted size and free space, including staging overhead, before
selecting an offhost destination. Source-host rollback is not an offhost backup
of new receiving writes.

Restore the actual offhost ciphertext into a new private, disconnected directory,
recovering the password through the retained envelope. Verify SQLite integrity,
signed history, native rollout/topic references and deterministic DMK retrieval.
Do not start the restored Telegram bot, Matrix delivery, native goals or models.
A verified one-DB sample does not establish the whole-body recovery contract.
Publication, repository initialization, consistent capture, offhost delivery and
restore acceptance remain separate observed outcomes in the owning resource record.

## Phones that follow a restored body

The native app keeps its own copy of the conversations it follows. After a body
goes back to a copy of its conversation store, in a recovery or in the rollback
of an update, that copy no longer matches. For every phone that follows it, in
this order:

1. before restoring, save every draft, pending message and attachment outside
   the app and outside the store that goes back, keeping which is a draft and
   which is pending. Sending them to that same body is not a substitute: the
   older copy does not hold what arrived after it, and the app drops a draft
   once it sees it in the history;
2. restore the store;
3. clear the app's data on the phone, which deletes what was left there;
4. connect the phone again; and
5. keep drafts as drafts. Check pending messages against restored history and any
   available receipts or effects. Do not resend confirmed items. Keep uncertain
   ones for the person to decide; absence from the restored copy alone does not
   prove non-delivery. Send only what the person still wants sent, with its
   intended attachments.

Tell the person before restoring, while they can still do the first step. A
rollback that changes only the software and keeps the store does not need this.
