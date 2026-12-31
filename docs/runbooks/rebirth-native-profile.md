# Native Matrix group hosting after H7

H8 can supervise either its ordinary `matrix-host` profile or the maintained
native Source profile. Use the latter when the receiving body needs its approved
Tribe applications. Both profiles use the same installed H7 identity, distributed
predecessor admission, shared holder lease, Registry and admission supervisor.
This is not another identity enrollment or a model-harness startup.

Select `--native-source-profile PATH` on `clusterctl.rebirth_host`. The selected
owner-private canonical JSON document has exactly these fields:

```json
{
  "schema": "dm.cluster.rebirth-native-profile/v1",
  "config": "/absolute/owner/source-configuration.json",
  "code": "/absolute/root-owned/qualified-runtime-code",
  "code_digest": "qualified-release-digest",
  "home": "/absolute/owner/sdk-home"
}
```

`home` is the private SDK installation home, which can differ from the account
home when existing account directories have shared traversal. Reuse the maintained
SDK installer and its immutable generations. The release must carry a qualified
V4 SDK selection; do not install dependencies into an existing generation.

The ordinary Source configuration, also owner-private canonical JSON, selects
the exact H7 `matrix_root(state, embodiment_id)`, existing password file,
native visibility, outputs and approved applications. Its expected digest is
checked against the actual parsed settings passed to Source before serving.
The supplied password descriptor must match that existing password. Source
retains its real runtime writer lock. Do not select the preparation/package copy
as a second writable body or copy another body's integration binding.

The fresh child imports only the selected qualified code/SDK. Kernel parent-death
fencing kills it if its admission supervisor disappears. H8 also terminates it
when the shared lease cannot be renewed. Readiness authenticates the loaded
identity, manifest, physical root, actual spawned PID and selected SDK. A native
profile does not synthesize a harness lifecycle card or claim a model turn.

For a read-only loaded-view check, use the selected qualified Source CLI with
`--observe --require-loaded`. It verifies both the running base and its loaded
application with one deadline. Use `--observation-deadline-ns` to share the
calling operation’s monotonic deadline. Use `--owner-status` when verifying
that the active group reader is also under receiving control.

Native visibility and resource grants remain those of the selected Source
configuration. `--production-fence-verifier` and the ordinary profile's separate
visibility option are rejected with this profile rather than silently ignored.
An SDK-only successor with unchanged Source config can use the existing native
start-record successor path: it anchors the completed predecessor and retains
the original identity/admission history. Unrelated intent changes still refuse.
Do not overwrite or reset a start record to force startup; a known unready
attempt uses only its explicitly retained recovery operation.

An ordinary signed enrollment or retirement can advance the runtime authority
of an existing active embodiment without issuing a new install or holder
binding. H8 verifies the exact authority chain from its original installation
and uses that original manifest for its distributed admission and hosting
lease. The native child must prove readiness under the current manifest. The
startup journal retains the completed predecessor and accepts the verified
authority advance only with the same incarnation and identical native profile.
Recovery and unrelated history still require their own installation and
admission authority.

For maintenance selection, use `rebirth_native.select_profile(path, candidate,
previous=retained_previous)` under the existing operation. It reuses the canonical
writer and Matrix selection lock, preserves config/home, rejects a concurrent
successor and reconciles replacement before acknowledgment without rewriting it.
The operation retains its original profile; this helper creates no growing series
of backup files. Qualify the successor through `prepare` before the scoped stop.
Selection alone does not stop/start a service, migrate catalogs, establish body
admission or qualify readers.

## Routine H8 maintenance through the existing fleet command

Use the same `python -B -m clusterctl.onboarding_managed --spec PATH` operator
with an owner-private `cluster-native-profile-maintenance/v1` spec. Its required
fields are `operation_id` (a canonical UUID), `profile`, `candidate` (the exact
profile document above), `unit`, `journal` and `max_seconds` (1–180). The selected
SDK/import generation must already be prepared. The service's existing owner is
resolved from the private profile; no login, account or unit directive is changed.

The command qualifies the successor reader against the serving body, binds its
actual admission parent to the selected system unit, retains the operation, stops
that Matrix unit, migrates through the successor SDK, selects the canonical
profile and observes the successor. It preserves config/home, native identity,
authority, history and unrelated harness/goal services. A matching profile is a
no-op: observation does not justify a restart.

Include `reader_completion` using the existing maintained reader-route contract
to finish current cohort qualification in the same command. Job-backed reader
routes reuse `host_config` and optional `vm_qualification`, exactly as ordinary
managed-job maintenance. All routes are inspected before lifecycle effects. On exact recovery of an
operation-owned stopped service, its frozen authenticated predecessor supplies
preflight selection until that same native operation restores it; other owners
are still inspected. The updated body's expected selection comes from its actual receipt. Other owners
retain their expected selections. The existing cohort completer performs any
needed controls and distinguishes `qualified-local-projection` from message or
model acceptance. Omit reader completion only for an explicitly code-only result,
which reports `receiving_readiness: unobserved`.

`--check-only` inspects the live owner, service and configured reader routes
without creating an operation, selecting software or dispatching lifecycle or
reader controls. Every owner call and the cohort share the invocation's single
absolute deadline. Retry the same spec/operation: confirmed effects are retained.
Pinned process-exit waits respect their60-second primitive limit within the
original overall deadline. An accepted start may need time to expose its owner
reader: observe readiness under that same deadline without starting again.
A lost start acknowledgment with an active candidate is observed, not started
again. An inactive unit with an unresolved start intent stays explicitly
unconfirmed; inspect the actual native start journal/service outcome through the
existing recovery route before another startup, rather than guessing dispatch.

Use a dedicated maintenance journal, retaining completed history and every
uncertain effect. New operations stop before lifecycle admission at64records or
when the64MiB working budget cannot reserve8MiB for each in-flight operation.
Exact resumptions and unchanged-profile observation remain available. This is a
bounded stop path, not automatic history deletion; never replace an unfinished
journal or redirect an old operation to an empty one to bypass its outcome.

Keep the serving configuration, code selection and startup result in the owning
host record. Install the supervisor through the existing bounded service route;
preserve rollback and coordinate singleton Telegram/VPN/shared writers separately.
H8 readiness alone does not prove group delivery, application dispatch or
independence from the old host. Verify those actual receiving effects before
cutover, without replaying uncertain inputs.

## Local operator profile renewal

A native body's local operator profiles are finite, and the guest renewal in
`onboarding_runtime.serve` never runs on this path. Start the same body through
`python -m clusterctl.rebirth_renewal` with the same `--state-dir`,
`--embodiment-id`, `--password-fd`, `--native-source-profile` (and, when used,
`--admission-client-config`/`--recover-native-start`) arguments. Before
admission it resolves the selected runtime root, code and SDK with the native
start checks and runs the SDK's own `renew-due-profiles` while nothing serves
the runtime; the password goes only through an inherited pipe. While the body
serves, the shared monitor requests the ordinary graceful shutdown when its
profiles enter their renewal window and the process exits 75, so a
`Restart=on-failure` service starts it again and renews first. Failures keep
the `profile_renewal` backoff state in `<state-dir>/profile-renewal/`; a body
whose SDK lacks the renewal command starts unchanged and logs `unsupported`.
The parent must also include `clusterctl/profile_renewal.py`, and the selected
code must carry an SDK that provides `renew-due-profiles`.

A matrix-host body (no native profile) starts the same way with
`--renewal-sdk-profile` instead of `--native-source-profile`, plus its own
`--admission-body-observer` and `--visibility-installation` arguments. The
renewal SDK profile is an owner-only canonical `cluster-renewal-sdk-profile/v1`
document naming `code`, `code_digest` and the `home` of that code's installed
qualified SDK; it is checked like a native profile. The password descriptor
must be a regular file and is read in place with `pread`, so the runtime child
still reads it from the start. Before the SDK runs, the parent creates the
keystore's empty `.custody.json.lock` in a stopped tree that never had one,
because the renewal compares the exact file inventory.

A visibility installation is signed over the exact runtime bundle digest, so a
published renewal makes the next signed start refuse it. After the renewal step
every start runs `clusterctl/renewal_visibility.py` with the SDK that verifies
the installation (the selected SDK for a native body, the parent's Matrix
package for a matrix-host body). It re-attests the installation with the
body's own key only when the installation names the bundle that a published
automatic renewal replaced, or a manifest that an enrollment or retirement has
since replaced, then loads the runtime with it exactly as the start
does. Any other mismatch is logged as `unrelated` and left for the start to
refuse. The parent must ship `renewal_visibility.py` beside
`rebirth_renewal.py`.

A body with a tribe mailbox has two more documents signed under its being's
current manifest: the tribe application and the selector that pins it. Every
start compares them with the manifest and, when a body was enrolled or retired
since, `clusterctl/renewal_tribe.py` signs both again with the same SDK. The
content does not change and the previous signatures must be authentic in the
runtime's own history. It needs an SDK whose `republish` accepts a v4 tribe
application; with an older one the start refuses the mailbox as before.

## What the being says about its bodies

A body that was away learns from a sibling's refusal which bodies its being has
now (Matrix, *A body that was away*). The runtime verifies the signed chain and
retains it; this same parent acts on it (`clusterctl/authority_update.py`, which
must ship beside `rebirth_renewal.py`). While the body serves, it watches for
that one local file and asks for the ordinary graceful stop. Then, before
admission:

- **Still a body of the being:** it runs the SDK's `apply-authority-update`,
  re-attests the visibility installation and starts. The process exits 75, so
  `Restart=on-failure` brings it back within seconds.
- **Retired by the holders:** it revokes its own enrollment, writes one notice in
  `<state-dir>/authority-notices/<runtime>.json` (`embodiment_retired`, no
  text: each surface words it) and exits 0. Every later start ends the same way
  before admission. Its files stay. If admission cannot be reached it exits 1 and
  the service manager tries again; the runtime does not start in the meantime.
- **Chain not applicable:** nothing changes, it is logged, and the body starts.

An SDK without the command is `unsupported` and the body works as before.
