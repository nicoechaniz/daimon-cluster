# Durable receiving jobs

## Pinned public runtime files and current receiving composition

The Conversation verifier permits hardlinks for hash-pinned public executables
and component source files. Root ownership, non-writable mode, symlink refusal,
complete inventory, individual hashes and size/count bounds still apply. Private
requests, configuration and component-manifest inputs remain single-link. A
mutation through a public alias must fail the same hash check.

Build each selected request from the receiving maintainer's actual qualified
composition, including its complete ordered Python path and every component
manifest. Do not replace a receiver's extra publication/voice component or change
its running service merely to fit an older bootstrap descriptor. Retain an old
refused descriptor and use a versioned observation descriptor for its correction;
reuse a completed same-source positive observation when no affected selection
changed. Current runtime observation is read-only, not an enrollment retry.

## Shared App consumer continuity

Conversation installation also establishes a consumer of shared App releases.
Reuse `HostConfig.conversation_by_name`, the resolved original pairing and Home
registration; do not discover consumers from Telegram, historical machine names
or a fixed cohort in a deployment script. The existing runtime-health registry
is health enrollment, not an App release subscription or an installation proof.
The authenticated Home `/cluster/api/fleet` view reports native admissions and
sanitized placement, not private App configuration or an update endpoint.

Before completing a future Conversation installation, record its existing being,
body, application and Home references, placement, selected config/state directory,
web service and maintenance route in the owning App receiving record. Include the
qualified source revision and observed installed release/manifest digest, with the
prior selection and actual adoption outcome. Keep transport and configuration
references private. An unavailable release stays explicitly pending; never fill it
from the maintainer's moving checkout or treat publication as installation.

Resolve the App's current supported release at preparation time, then pin that
exact qualified release for this job. Reconcile a later publication as an ordinary
App update without resetting the original job or identity. Shared frontend release
selection belongs to the existing App writer; source-specific selection details
must come from its published contract. Cluster's current guest bootstrap verifies
the pinned runtime components but does not yet implement an App consumer registry
or the proposed workshop frontend selector. Do not invent a second registry or
reuse Home registration as proof of frontend adoption. Maintain the receiving
record through the existing App/Shared Resources route until that contract is
available; preserve active work, original actor storage and the next-companion hold.

## Single-command companion contract

See [disposable companion qualification](companion-onboarding-qualification.md)
for the isolated acceptance path and stage boundaries.

For a new v2 job, `conversation_settings_by_name` can hold the existing
`prepare_intent` pair/runtime settings directly in the protected host configuration.
The finite `--until NAME` command derives the Home/application references and
plan binding before submission; no separately generated request file or digest
is required. Existing `conversation_by_name` file selections still take precedence.
Proxy and per-name App-bundle selectors accept either form. The command freezes
one `conversation-intent.json` (at most64KiB) in the original job directory, under
its existing lock and retention. Retries read that original after a lost local
acknowledgment or later setting changes; a conflicting explicit file refuses.
Existing jobs without this record are never retrofitted with a new pairing.
This preparation creates no identity, account, Home registration or service.
If a new v2 job has neither an explicit Conversation selection nor prepared
pair/runtime settings, the finite command refuses with
`conversation_selection_required` before submitting the job or allocating a body.
Supply the existing protected `conversation_settings_by_name` input and rerun
the same command. Existing jobs retain their frozen selection and recovery path;
this preflight never rewrites an existing pairing or repeats acceptance.

### Central Home native client

A routed companion Home configuration can select `native_client` alongside
`gateway`, `routes` and `pairs`. Its four fields are the absolute public
`provider_file`, its exact `provider_sha256`, the existing public Skills
`repository`, and the pinned `skills_commit`. Select Home2.5.2 or later: its
reader-only `status` validates installation locally without reading a credential
or making a network call. Existing configurations and completed Home jobs keep
their retained behavior; adding this selection does not rerun completed bodies.

The same finite command installs the selected Home skill and a closed
`dm.home-human-client/v1` binding through the existing Incus provider. It creates
only the own-user private client directory beneath the existing protected
`.config`, preserving the parent's permissions and ownership. It delivers only
that Home's existing owner credential, then invokes `daimon-home human` as the
guest owner. Completion requires the actual own Home/being projection, paired
human and Conversation route. A foreign or unavailable projection leaves the
original job incomplete with its retained failure; it does not create another
pair, credential, guest server, artifact store, proxy or service. This technical
read proves neither model uptake nor human/device acceptance.

The existing bounded Home state retains one additional declaration of at most
4KiB per selected pair and the verification result in the existing job. Source
transfers use the existing temporary bundle lifecycle. No extra operator helper
launch or separate per-companion setup step is required.

### Operator example

This example incorporates Oliva's authenticated review of PR530 and her installed
`infrastructure-capabilities`1.0.12 guide. The human supplies the actual companion
and human pairing, the selected account and any necessary personal sign-in through
its protected flow. Reuse already approved placement, limits and service choices;
the recorded human instruction is authority, not a request for another peer's
approval.

The operator resolves the current resource/holder and available capacity, prepares
the v2 grant/plan and protected pair/runtime settings, and reuses the selected Home
placement, App bundle, controller and helpers. Use inline
`conversation_settings_by_name` or the existing explicit `conversation_by_name`
selection. Shared public software is prepared once per release; private account
state never belongs in that bundle.

Run from the selected qualified operator environment:

```sh
python -m clusterctl.onboarding_worker \
  --config "<OWNER_CONFIG>" \
  --home-placements "<HOME_PLACEMENTS>" \
  --until "<COMPANION_NAME>" \
  --timeout-seconds 600
```

These are substitution markers, not a runnable admission. Inspect the structured
state as well as the exit code: `running` or `extension-recorded` can return zero
while the original supervisor remains active. A completed host workflow includes
its usable entry, resolved pairing and elapsed/terminal outcome; first human
login and device acceptance remain separate. After uncertainty, inspect the same
original job and receipts rather than changing its name or replaying effects.

Do not add per-companion request-file/digest generation, repeat shared-bundle
builds or manually launch the already integrated helpers. Later helper updates on
an admitted VM reuse its placement and supported public-code copy route; adding
a virtiofs disk for each generation can exhaust live hotplug slots. Preserve the
living body and necessary personal authentication instead of recreating it.

Cold Conversation guests can select `conversation_bundle_by_name` in the host
configuration: each name maps to a root-owned public App tree and the SHA256 of
its `conversation-bundle.json` manifest. The existing context stage mounts that
verified tree read-only at `/opt/daimon-app`; it also exposes its pinned
native CLI through the standard guest executable path, preserving any differing
existing executable. This is public software delivery, never a copy of a being's
home, account, conversation database or memory. The selected Conversation request
still pins its native/Python executables and every imported component separately.
The bundle is bounded to 10,000 files/1 GiB, refuses links, writable public code,
unlisted files and digest changes before allocation, and stays retained while a
live or rollback configuration references it. Remove only unselected task-owned
transfer copies after exact readback; never retire a mounted generation.

Prepare a shared release with the existing artifact builder, selecting the
qualified complete native package rather than a lone executable:

```sh
python -m tools.build_onboarding_code \
  --conversation-app-bundle APP --conversation-app-digest MANIFEST_SHA256 \
  --conversation-native-package NATIVE_PACKAGE --output NEW_PUBLIC_RELEASE
```

This preserves App bytes and places the complete native package under `native/`.
The manifest's optional `codex_package: "native"` selects that package; legacy
manifests keep their original root package. Only declared native components are
copied, never account/home files. The package metadata receives a content-derived
`+local` build version, using the native installer's existing local-package
pinning so a cold guest does not follow an incompatible public production engine.
Executable/resource bytes remain exact; this metadata change is not a rebuild.
Preparation has a 180-second copy deadline and returns the new manifest digest
for the existing `conversation_bundle_by_name` selection. The 1 GiB bound covers
the measured 833 MB App/native composition; it is not unbounded package growth.
Prepare once per shared release, not per being. Qualify cold daemon installation
and required native capabilities in an empty, network-isolated test home before
selecting a release. Do not change a living guest's frozen selection to exercise
this cold path. Retain the selected/rollback release; remove only task-owned,
unselected test copies after their daemon has stopped.

For a qualified listener-only update, the same builder can preserve every other
component, including the native package's exact metadata and version:

```sh
python -m tools.build_onboarding_code \
  --conversation-app-bundle APP --conversation-app-digest MANIFEST_SHA256 \
  --conversation-listener LISTENER --conversation-listener-digest LISTENER_SHA256 \
  --output NEW_PUBLIC_RELEASE
```

The listener must be an explicitly pinned regular executable, at most128MiB.
The complete successor retains the existing1GiB/10,000-file/180-second bounds;
only `bin/telecodex` and the public manifest change. Reuse qualification for the
byte-identical Core/Python/web/dependencies and qualify the changed listener.
Select this immutable release only for future jobs, together with its matching
runtime executable pin. Preserve existing mounted releases, explicit per-name
choices and frozen job records; do not repeat living-body admission or a cold
Core installation merely to update a future default.

Operator intake policy may explicitly select `plan_schema` as
`cluster-onboarding-plan/v2` for web companions. An omitted selection preserves
the legacy v1 flow. Intake, owner review, custody and the frozen grant must all
retain that same schema on continuation; do not rewrite a v2 plan into a legacy
Telegram job. Home and actual cold-VM acceptance remain separately verified.
Home and cold volumes may use the same quota-capable pool; their distinct
per-service volume names and original plan pins remain required. A configured
size on a directory pool is not evidence of quota enforcement.

VM code-device labels use short digest prefixes because Incus embeds them in
virtiofs UNIX socket paths. Full artifact digests and exact source/path/read-only
checks remain authoritative. Container labels retain their existing bytes;
never recreate an existing body to repair a refused VM disk hotplug.
After the original job verifies its VM environment, helper generations reuse
the existing typed `VMBody` public-code copy route instead of adding one disk
per generation. The job retains one protected, at most4KiB
`helper-vm-placement.json`, binding its original plan, host, instance UUID and
guest OS. Repeated reads reuse it; the typed transport still verifies the current
instance and guest identity. No service/provisioning profile, SDK selection,
existing disk or historical source artifact is changed or retired by this route.
The context writer waits up to 30 seconds for guest mount readback before using
hotplugged files. The selected public bundle also prepares missing Debian 13
`python3-venv`, `rsync` and `nodejs` prerequisites through two bounded package
commands (90 seconds each, downloaded-package retention disabled). Existing
ready guests skip installation; an incompatible guest fails without package
mutation. No model, account, SSH listener or other service is started by this
dependency preparation.

If the actual shared Home gateway uses scoped native SDK imports, select those
same imports for its onboarding helper with `gateway.runtime_imports`:
`path`, `sdk_digest` and `files_sha256` from the protected installed
`runtime-imports.json`. The helper verifies the complete bounded import tree
against that exact receipt before importing Home authority constructors. This
keeps current standing-event bindings readable even when the gateway Python's
installed legacy SDK differs. Do not upgrade Matrix, copy a peer environment or
silently fall back to the legacy site package to fix this consumer. Existing
gateway configurations without an explicit selection remain compatible.

The actual cold KVM exposed SQLite WAL I/O failures on its Incus `virtiofs`
Home. A disposable probe also failed with metadata caching; native guest-root
storage passed WAL commit/reopen/integrity readback. Do not select unsafe caching
or pretend that configured volume capacity proves database readiness.

For these new VM jobs the same context writer places `.agents`, `.local` and
`.codex` private runtime state on the VM's native root filesystem through bind
mounts at their original Home paths. This consumes the existing root-disk quota;
it adds no disk or account and leaves project files/cold storage on their
selected volumes. Keep service databases in their owned `.local/state` paths.
Initial copying is limited to inactive, pre-identity context, 20,000 files and
1 GiB per directory. Original Home files remain preserved beneath the binds;
one private receipt prevents copying them over newer receiving writes on retry
or reboot. This is one active canonical memory/history location, not ingestion
into another pool. Ordinary VM protection must retain its root disk as well as
the selected Home/cold volumes.

The bounded `daimon-companion-state.service` boot prerequisite waits for the
original Home mount and gates native/Conversation/Home units. It is a oneshot
without a timer, model input or account/goal control. Runtime consumers require
its successful completion. Its installed script/configuration are immutable to
the receiving agent; a differing prior selection or identity refuses a fresh
copy. Preserve the original files until actual receiving verification; retire
only a verified unreferenced preactivation copy through the owning maintenance
writer. Never unmount a live canonical state path as cleanup.

Nicolas's 8 November correction selects one finite operator command after the
necessary inputs have been supplied. This is a required completion contract,
not a claim that a prepared candidate or partial job already fulfills it.
Nicolas has explicitly started Emma's actual admission on 17 November; that
instruction supersedes her earlier hold. Preserve that original job and separate
command readiness, actual creation and first human/device use. Another future
companion still requires its own selected inputs and actual authorization.

Collect the real pairing, placement/resource limits, authorized account and
selected service inputs before invocation. Validate completeness against the
existing supported plan and held writers. A recorded human decision supplies
operational authorization; component ownership, an expired descriptor or an
adapter limitation must not create another approval or consultation gate.
Actual missing credentials and explicit human holds remain real constraints.

One invocation must execute or reconcile the supported body, identity/native
admission, shared Home/login, general Conversation and selected service/tool
configuration. Internal phases may use the existing worker and journals, but
must not require manual helper launches, copied tokens, a second command to
finish an acknowledged operation, or an unbounded background handoff. Retain
the original operation identities after uncertain effects. Required signing,
custody, privacy and resource checks establish the actual result; repeated
unchanged qualification does not add authority.

Use the maintained source and SDK once for the affected consumers. Keep native
membership and receiving grants independent of Telegram/outbound visibility;
optional School, voice/avatar work and family acceptance must not block basic
Conversation. Selected optional work still needs its own honest completion
state. A successful command must report the actual usable entry, its pairing,
technical readiness and any genuinely pending first-login/device acceptance.

Record monotonic elapsed time, finite deadline, terminal exit/result and actual
effect receipts. Failure must identify the owning step and retained operation,
leave a safe recoverable state, and exit rather than wait for human babysitting.
Configuration, loaded catalog, actual authenticated access and model/device
acceptance remain distinct observations. The joint benchmark measures the
complete supported invocation, including the work it starts, rather than only
submission latency. Do not claim a measured duration or a working single-command
interface from fixtures or an existing companion's earlier deployment.

A foreground deadline must preserve the original job, completed stages, stable
operation IDs and uncertain effects. The worker's finite owner surface is
`python3 -m clusterctl.onboarding_worker --config OWNER_CONFIG --until NAME
--timeout-seconds 600`. Add time with the same configuration/name and
`--extend-seconds 600`: an active supervisor reads the extended deadline without
launching another worker; an expired operator continues the original job from
its next missing checkpoint. A plain retry cannot silently reset the deadline.
For a new v2 foreground job, pass `--home-placements` with the existing
companion Home composition. The command validates its actual schema and exact
owner/plan pairing before submitting a job or allocating a body. A missing or
different placement returns `companion_home_configuration_required` in the
command-preparation diagnostic. Repair that selected configuration and continue
the same operation; do not provision manually or replace the intended identity.
Completed jobs retain the read-only entry path without Home reinstallation.

For new finite v2 jobs, the host may select one `conversation_bundle_default`
with the existing `{root, sha256}` public bundle contract. The ordinary command
verifies and freezes that package in the original job directory before submission
or body allocation; an explicit per-name package wins. The same job reuses its
frozen package after a later default changes. Existing jobs without that record
retain their original explicit/no-package behavior. This is one bounded4KiB record
under the job's existing retention, not another service, approval or deployment.
Keep defaults operator-owned and content-pinned; do not copy a private account,
state directory or another companion's configuration into the public package.

The bounded record keeps its original start/deadline and aggregate extensions,
not an unbounded attempt history. Extending wall time changes no native goal,
token budget, pause or external effect receipt. If an operation was uncertain,
the same existing observation/receipt route must reconcile it before execution.
This finite worker surface does not by itself finish the still-incomplete
Conversation stage integration or establish a newly provisioned companion.

Successful v2 foreground outcomes now include `entry` with the exact authorized
Conversation HTTPS URL, companion and paired-human references. The current held
grant, original completed job and pinned pairing request must still match; a
missing/changed entry returns a scoped operator refusal without changing completed
native stages. Legacy v1 results remain compatible. The receipt explicitly marks
technical verification at job completion, current health as not refreshed and
human-device/provider-inference acceptance as not established by this command.
It exposes no account data, credentials, runtime paths or bootstrap IDs. Both a
fresh completion and a completed-job retry use the same result path; the original
job is neither reenrolled nor reexecuted merely to print its usable entry. Parent
`elapsed_seconds` measures the complete invocation, including input/configuration
preparation, using the monotonic clock. A later actual benchmark remains the joint
held exercise; these receipts do not invent its duration.

Each correction discovered during the four-child work belongs in that route and
its consumed documentation/context. Current examples include authority-metadata
renewal using held custody; parallel finite writer initialization; remote code
placement/dependency checks; signed membership without publication; explicit
closed-catalog migration; waiting for the original process's socket; registering
the real own MCP client; using the selected SDK's supported Codex handshake;
and composing a context update over a freshly inspected preimage while preserving
unrelated instruction changes. None should become a recurring manual ceremony.

The complete onboarding task is tracked with cohort #32 and Matrix #263.
The intake and the receiving worker are separate processes. An uploaded archive
or a successful preparation never means that the hosted embodiment is active.

## Current implementation boundary

Use [RESUME.md](../../RESUME.md) and the
[shared architecture index](https://github.com/AlterMundi/daimon-matrix/blob/main/docs/current-architecture.md)
for current receiving selections. CompAII, Eko and Oliva have a deployed signed
Tribe group; automatic future portal-to-group enrollment remains #227. Earlier
phase-specific preparation receipts below do not replace current readiness.

`clusterctl.onboarding` retains the historical exact host-authorized plan with
eight ordered steps: environment, context, memory, Matrix, access, Telegram,
welcome and acceptance. Preserve those original job identities and effects.
The current explicitly selected no-Telegram companion path must not turn the
historical Telegram step into a new account or publication prerequisite. Its
managed native-admission-only mode, signed membership and receiving application
have their own actual observations. Web progress reads the same job's closed projection through
`GET /v1/seeds/{seed}/onboarding`; it does not execute host operations.

Before installing Source inheritance, the worker publishes an owner-private
review of the exact plan and qualified inheritance text. The same portal and
agent API expose `GET /v1/seeds/{seed}/onboarding/review`; POST records the
human/daimon pair's acknowledgement and whether to continue an existing signed
Matrix identity or prepare its first one. `clusterctl seed review` and
`clusterctl seed consent` call the same functions. The original SOUL remains
unchanged. An existing identity choice requires native continuity evidence;
it never authorizes another root. Custody creation is still a separate native
authority operation, not an effect of submitting this decision.

An optional private operator custody policy adds `matrix_custody` to the same
review, with its exact policy digest and explicit holder notice. Only a pair
decision on that expanded review and a current operator policy issue an exact
first-identity custody grant. The grant attributes the actual Source binding
and preserved owner instruction digests. An earlier inheritance-only decision
does not authorize custody; changing or revoking policy prevents reuse. An
`existing` decision never issues a first-genesis grant. Publication creates no
keys: the existing native worker adapter performs the resumable ceremony.
Root and Recovery packages occupy separate stores and processes on this host;
they share its administrator and are not independent administrative custodians.

When the local human has already confirmed a pair's complete approval, the
operator can publish a separate `owner_approval_policy`. It pins the exact
reviewed Source text and custody policy, names the receiving pair and identity
mode, and retains the digest of the private human instruction. The worker
records the actual delegated author in its own store; it does not forge a
participant intake submission. A participant's own decision takes precedence.
Changed Source or custody terms, an unlisted pair, or revocation prevent reuse.
The owner portal reports the worker's current recorded approval and attribution.

Accounts retain independent native homes and session history. The account
configuration tool can authorize selected pairs to reuse an existing provider
login with `--shared-pair BEING=OWNER`, a private `--instruction` and its numeric
owner UID. Without that explicit policy the existing device-login flow remains
available. The worker checks the selected account, transfers only its private
provider credential through a temporary read-only mount, preserves foreign
receiving credentials and reconciles an interrupted atomic installation. No
Matrix custody, memory or conversation history is part of this transfer. Real
provider inference remains required before access readiness is complete.

The private intake policy may prepare the empty 30 GiB environment before the
pair reviews inheritance. This is resource authorization only: context and
Matrix stages still wait for the exact review. The worker publishes its actual
completed environment step rather than making the human wait to approve an
empty volume. Missing uploads do not enqueue a job for sleeping participants.

Worker software upgrades use `--replace-unit-sha256` with the exact installed
unit digest. The installer preserves its predecessor, serializes publication,
and refuses a different unit. Updating the worker does not change the frozen
plan, identity, receiving memory or native conversation state.

Optional `ssh_ingress` names a private operator policy with the host name,
IPv4 listen address and a bounded port range between 20000 and 50000. A durable
reservation precedes each new Incus proxy. Existing sockets, foreign proxies
and other job reservations are excluded; retries reuse their original port
and host key. Only the new guest's dedicated port 2222 is forwarded. No
administrative login, key file or management firewall is edited.

`GET /v1/seeds/{seed}/onboarding/access` and the same portal publish owner-only
coordinates after the actual SSH host key is observed through that port.
Coordinates are absent from fleet listings and job progress. This establishes
listener readiness, not a real owner login, native Codex session or CLI resume;
those remain receiving acceptance requirements. Revocation clears readiness
and prevents new effects while preserving the existing body and reservation.

The decision binds the plan and Source text digest. An identical retry is
idempotent; a contradictory decision is refused. A changed proposal cannot
reuse an older acknowledgement. The worker reads participant-owned decisions
across an explicitly configured numeric UID boundary and checks the current
root-owned grant separately. It resumes on its next tick after a decision,
including after a service restart. Intake cannot publish proposals, manufacture
receipts or issue host grants. Missing or malformed decisions never complete a
stage. The acknowledgement is an authenticated owner statement, not a claim
of a separate human cryptographic signature.

The typed host adapter reconciles Incus environment preparation: exact
image fingerprint and isolated instance. Legacy plans retain an 8 GiB root and
22 GiB durable home. New exact protected resource plans can select fast root/home
sizes, a separate cold pool and CPU/memory caps; see
the private operations register for the selected two-pool layout.
It refuses a foreign instance, home volume or attachment. Context and memory
use the same engine's typed receiving adapter. Incus mounts exact qualified
code and a private per-body frozen input view read-only with ID shifting. The
installer preserves the complete receiving index, original SOUL, historical
skills and each working HMK store. It copies only explicitly selected shared
skills, installs attributed Source context separately from autobiography, and
renders manual native HMK access with no inherited dotenv or Source binding.

Each HMK store gets a verified SQLite snapshot before a supported native
upgrade. Native stats and two chapter expansions verify the actual binding;
all original table rows/columns must survive, including vectors, links and
query history. Derived FTS indexes and native access counters have specific
exceptions. No bootstrap or re-embedding runs. A later receiving write is not
replaced by a retry. Interrupted snapshot publication reconciles its known
hard link; an unpublished snapshot is never mistaken for a complete backup.

The maintained Matrix, access, Telegram and acceptance adapters now report each
actual receiving stage. Missing prerequisites return explicit waiting states.
The current three-VPS deployment is recorded in RESUME; that evidence does not
complete future portal group enrollment or every future human acceptance.
Custody preparation alone cannot establish runtime or enrollment readiness.

The Matrix stage now dispatches native first-genesis preparation when the pair
selected its first signed identity and a separate exact custody grant exists.
Root and Recovery are separate encrypted native packages. Each native holder
command opens only its own package; aggregation uses public shares. The fixed
installed SDK is checked before dispatch, unlock material travels only through
private file descriptors, and command output is never public progress. An
interrupted acknowledgement preserves the published genesis; native retries
validate existing packages instead of rekeying. Missing unlock material,
foreign intent or changed grant stops without replacing identity. Grant
revocation is rechecked between holder operations.

For a host whose selected SDK was installed from a qualified offline wheelhouse,
use `QualifiedHolderRunner` from `onboarding_custody_native` as the explicit
`HostBackend(..., custody_run=runner)` dependency. It verifies the selected
runtime successor against the frozen base and reuses its existing private SDK
installation and closed imports. Each holder process runs the maintained
`qualified_startup` proof before opening any holder or password FD. Its native
child uses isolated, no-site, bytecode-disabled imports and a fixed operator
module allowlist. The normal per-plan custody grant, revocation checks, separate
Root/Recovery packages, private FD handling and atomic public-output publication
remain in `FirstCustody`. This software selection cannot issue a custody grant.

The old default runner retains its installed-Git provenance check. Do not forge
`direct_url.json`, remove that check or treat a successful `--help` as identity
readiness. An offline wheel can be valid while that legacy route refuses its
missing Git installation metadata. The qualified runner addresses that case
without changing any existing body, Root holder or administrative login path.
No production adoption is implied by adding the runner: qualify native creation,
interrupted publication and backup/restore on a disposable marked identity,
then select the actual receiving host route and retain its own receipts.

Custody preparation does not mark Matrix enrollment complete. Its receipt
marks backup/restore verified only after separate native holder processes back
up complete encrypted packages, restore with the independently retained counter
and pending-control marker, and produce typed genesis signatures from both
restored packages. Public signature aggregation must recover the same genesis.
Private inventories verify ciphertext, descriptors and rollback sidecars;
unlock material stays outside the backup. An interrupted native restore can
reconcile missing metadata from the preserved exact backup, while contradictory
ciphertext or high-waters remain refused without replacement. Known incomplete
native temporaries remain preserved outside the portable member inventory.

Existing identity selections never run this first-genesis ceremony. Native
target preparation, current V8 authority, physical admission and canonical
registry projection remain required before a hosted Matrix body can pass
acceptance. Disposable native backup/restore evidence is not live consumer
denial or independent human recovery evidence. That custody receipt alone never makes the enrollment flag true.

The Root-side target authorizer receives only the native public enrollment
request. It checks the body reference against the exact hosted plan and persists
that one request before signing. A second target cannot replace it, even when
it has the same presentation name. Root signs in its own native process; a
keyless process aggregates the activation. A lost activation acknowledgement
is reconciled by native validation of the existing public artifact without
another holder invocation. Target custody stays on the receiving side. The
native V7 package fixture is not current V8 or physical admission acceptance.

The worker now connects this exchange to the actual receiving environment.
The receiving process generates its own encrypted target custody, publishes
only its native request, and activates the Root-authorized package locally.
Its protected plan/genesis binding and existing preparation are checked before
retry. Lost acknowledgement after native package publication preserves the
same keys, origin and later receiving writes. Missing unlock material refuses
rekeying. The host publishes only genesis and activation through a read-only
mount, staging in its private publisher directory and using no-replace
publication. No holder package or unlock enters that mount. The prepared V7
phase remains waiting until V8 migration and canonical physical admission.

The maintained SDK successor is
`ca1570aae24cadd2b9fee42bee65be5a4c06e664`. The previous `196ec7219f954cf4e514a1f61ae72eb3451d851e`
remains a supported predecessor for explicitly qualified SDK succession. The previous `52945123` artifact
is retained as V7 evidence, not used as a V8 implementation. Installation must
verify the exact VCS commit: reinstalling a different source with the same
package version requires explicit replacement of the development dependency.
Guest artifacts retain their own complete wheel hashes and release digest.

The host adapter supports the native signed owner visibility installation via
`--visibility-installation`. The rebirth launcher forwards the same selection;
it never substitutes synthetic visibility or falls back after a rejected signed
installation. For a stopped receive-only body, `--provision-visibility` prepares
and validates the native journals under the daemon lock, then exits without a
listener or readiness signal. Existing incompatible visibility catalogs are
preflighted before native composition writes tables. Provisioning cannot serve
or grant messaging authority. After verifying the distributed admission, H8
provisions closed visibility for a still-stopped target before its first
registry start unless the operator selected a signed installation, a native
Source profile, or a Tribe mount. Refusal retains the stopped registry and the
original start intent. Established bodies keep their existing validation route.

The next current-credential adapter composes native V2 credential and succession
artifacts across separate actors. The receiving actor signs its own acceptance;
a Root-only subprocess receives those public signatures and signs the exact
plan-bound succession. Neither actor receives the other's seed. The original
credential, incarnation, keys and manifest members remain unchanged except for
the native V1-to-V2 credential references and next manifest revision. Native
validators verify both artifacts, and a fixture compares the result byte-for-byte
with the maintained full constructors. Lost acknowledgement reuses the existing
public response without another holder call; altered requests or revoked custody
grants refuse signing.

The receiving worker now persists the original V7 bundle and one Body-accepted
proposal before contacting Root. It retains the verified response and exact
candidate before atomically replacing only the authorized original bundle.
Publication holds the native daemon writer lock and refuses a running writer or
an unrelated changed bundle. Native visibility provisioning and runtime loading
must pass before the current-credential receipt is published. Crashes after the
response, candidate, runtime or receipt write reconcile the same artifacts and
origin. Original custody, memory and later receiving files are preserved. A
published bundle without its completion receipt is observable as `v8-published`
and automatically finishes verification on retry. Current V8 remains distinct
from canonical physical admission and full hosted acceptance.

## Execution and recovery

Use existing authorization and valid evidence. A retry observes and resumes the
same operation; it does not ask the pair to repeat approval, export, upload or
signing when the bound input was already received. Recheck the changed input or
failed operation, rather than restarting the entire procedure. Scope tests to
the affected behavior and the receiving infrastructure.

The worker reuses full frozen-input verification across steps and ticks while
every file and directory retains its inode, ownership, permissions, size and
nanosecond modification/change timestamps. It scans metadata on each use;
changed, added or removed entries invalidate the process-local cache and run
full byte verification again. Authorization, code selection and native identity
checks still run at their actual operation boundaries. Restarting the worker
discards this cache. Large preserved archives are not rehashed merely because
the next native action needs the same read-only mount coordinates.

Telegram readiness means that native Codex and the dedicated bot are usable.
Invite the human to converse as soon as this is observed; do not make that wait
for the later continuity, SSH, topic or browser acceptance checks. Report those
checks separately and reuse their valid receipts rather than replaying effects.

A plan binds owner, environment name, receiving input digest, qualified release,
account profile and browser selection. The seed digest covers a frozen input
manifest and every prepared file, including preserved originals, selected
working memory and historical skills. It is not just the archive checksum.
Capture checks ownership, links and source drift; failed captures remain
preserved without a readiness marker. The maintained archive verifier runs
before publication. Source files and the original intake stay unchanged.

Only a host-owned grant for the exact plan permits dispatch. Participant intake
credentials and name labels cannot create or widen that grant. Every unfinished
step rechecks current authorization. The Incus adapter rechecks before each
resource mutation, including after an earlier long operation returns.

Before dispatch, the worker persists its stable operation ID and intent.
After a restart it observes the actual effect before deciding whether another
dispatch is safe. An uncertain outgoing welcome is never replayed merely
because its receipt is missing. A completed command is not a completed step.
Typed observations must establish the stage's required effects. Complete
acceptance requires actual SSH, provider, identity, Matrix delivery, Telegram,
human steering, distinct topics, restart and CLI resume evidence, plus browser
acceptance when selected. A bare `verified: true` cannot substitute for them.

Per-job filesystem locks protect independent being jobs. The service worker
uses bounded concurrent slots and fair scheduling, so a waiting or slow job
does not starve another. It does not capture process-global HTTP stdout and
does not need an active Codex conversation. Its work is finite authorized
onboarding; it adds no Matrix inbox polling, peer reply or model wakeup service.

## Host and HTTP ownership

Job and grant directories belong to the worker principal with mode 0700.
The progress directory belongs to that principal with mode 0750; published
files are mode 0640, readable by the portal group and writable only by the
worker. These directories must be outside the intake's writable state.

The HTTP service receives only `--onboarding-progress`. It validates the
worker's numeric UID, private seed ownership, projection ownership/mode, exact
closed schema and ordered completion prefix. Extra fields, corrupt records or
an owner mismatch cannot produce a false active response. Progress contains
fixed reason codes, stages, counts/timestamps and digests, never private
instructions, raw diagnostics, credential material or host paths.

The worker entry point is `python -m clusterctl.onboarding_worker --config PATH`;
`--once` is a bounded operator invocation of the same engine. Its configuration
uses schema `cluster-onboarding-host/v1` with host-owned `jobs`, `grants` and
`progress`, `inputs` and `views` directories, the qualified `code` directory, pinned `native_image`, `browser_image`, `release_digest`,
named `pool`/`profile` and bounded `concurrency`. Only reviewed receiving release
code belongs in its installation. No incoming script is an execution adapter. Build code-only artifacts with
`python -m tools.build_onboarding_code`; choose shared skills and the primary
memory store explicitly. Artifacts contain pinned HMK code, maintained
receiving tools and selected transferable context; no identity, memory, bot
credential or account cache is part of a code release. The mutable development
checkout is captured, while the final artifact forbids group/other writes and
is selected by its complete manifest digest.

Optionally build the Matrix SDK wheelhouse with
`python -m tools.build_onboarding_sdk --matrix-checkout CHECKOUT --output DIR/sdk`
and select it with `tools.build_onboarding_code --sdk DIR/sdk`. This captures
the exact repository SDK pin and constraint-selected dependencies, records
every wheel's version/hash and includes the result in the receiving code digest.
The guest installs only these wheels with network access disabled for pip,
hash requirements enabled and dependency resolution disabled. It checks
dependency consistency and every installed wheel member before publishing its
receipt. Context observation rechecks the actual SDK bytes. A missing initial
installation acknowledgement permits replay of dependency installation;
changed completed code is preserved and refused. No account, bot, identity
key or runtime is copied into this code package. The host VCS pin guard remains
unchanged; this guest installation is qualified by the wheel and release hashes.

Live configurations also set `consent_state` to the private intake store and
`consent_uid` to its dedicated service UID. Missing consent configuration stops
before inheritance installation. The optional host-only `qualification: true`
permits context-only disposable rehearsals with an exact host grant and a
`qualify-` name; participant labels alone cannot select that exception. No
qualification flag supplies native authority or receiving acceptance.

Optional `custody` and `custody_grants` directories are owner-private and
disjoint from each other, intake, guest-mountable code/inputs/views and request
state. A `cluster-onboarding-custody-grant/v1` binds the exact plan, first
ceremony, numeric execution UID, authenticated Source binding evidence,
owner-instruction evidence and Root/Recovery/backup/restore scope. A pair's
portal decision and a resource grant cannot create this native custody grant.
Actual Source online-custody authorization and consumer-denial qualification
are required for live use; disposable native protocol tests do not establish
either. No live cohort custody or genesis has been created by this candidate.

The receiving target now offers `serve` and `running` verbs through the same
qualified-code/offline-SDK launcher. `serve` hands the receiving body's own
unlock material to the maintained native daemon through a descriptor; it never
copies custody to the host. It requires either an explicit receive-only choice
or a signed native visibility installation. Invalid mirror configuration never
falls back to receive-only. The native daemon owns its writer lock and signal
handling; restart reuses the existing identity and journals.

`running` pins the socket peer's actual Linux PID, UID, boot ID and start ticks,
authenticates native owner-local status, verifies the expected signed origin,
and refuses a replaced socket or departed process. The process observer and
atomic `Registry.adopt_running` operation reuse the reviewed owner-runtime work
from Cluster #116 (`b097157f`). Registry replay preserves the exact active
incarnation; collisions and ended incarnations are refused. Neither presence
nor registry adoption supplies the mandatory shared admission lease, fences,
peer delivery, provider or human Telegram acceptance. That integration remains
required before a cohort activation can be reported.

The next admission adapter generates a separate receiving-owned physical
holder key after native V8 verification. Its durable public descriptor binds
that key to the exact plan and native being/body/incarnation/activation,
credential and manifest. Retries keep the key; loss after descriptor publication
refuses regeneration. `admission-prepare` emits only public coordinates and a
short-lived proof made by the maintained holder-authorization constructor.
The host derives its expected coordinates independently from the verified
first activation and current credential succession, then validates that proof
before invoking the maintained registrar-signed enrollment constructor.
The registrar and admission authority keys never enter the receiving home.

A receiving launch acquires and rechecks the maintained shared admission lease
before its controlled spawn. It reuses the same renewal/watchdog supervisor as
rebirth hosting. Graceful stop completes release; failed spawn releases the
lease; uncertain acquisition starts no process. Another session cannot launch
until the existing coordinate is released or expires. This adapter's native
TCP qualification is separate from the prior Incus daemon qualification: its
controlled child is a disposable process. Managed receiving composition,
canonical registry/fence binding and full cohort activation remain pending.

Canonical registry writers share the reviewed kernel lock from Cluster #114.
The mainline rollback operation uses that same lock and retains its narrow
compensation condition. This preserves history across concurrent body jobs;
read-only status does not create a lock or manufacture physical presence.

The dedicated guest account uses UID/GID 1000. The qualified image carries
receiving tools; bootstrap creates this new unprivileged account when absent,
refuses an existing conflicting UID/group, and initializes only its empty
mounted home. Existing receiving homes and accounts are preserved.
Every input view sits below a root-private parent outside intake state. Only
that job's child view is mounted in its guest; both input and code disks are
read-only. Their installed writable memory remains inside the 22 GiB home.

Provider authorization is separate from the seed. An owner-authorized account
profile may deliver a protected supported login cache; a fresh login is needed
only when the provider actually requires it. Shared-account refresh and Source
continuity must be qualified before cohort activation. Host execution grants
do not substitute for native Matrix root/custody consent or signed authority.

## Qualification still required

Local crash/retry, isolation, concurrency, revocation and HTTP disclosure tests
qualify the orchestration boundary. A host-local qualification of Eko's already
frozen input with the pinned native HMK retrieved 25 chapters across two stores,
verified original-row preservation and exercised installation retry. It made
no provider, Matrix or Telegram calls and created no live body. Its private
receipt pins the exact input and code artifact. A subsequent purpose-created
Incus qualification completed the same environment/context/memory stages,
verified a read-only input mount and repeated both receiving stages without
replacement. The disposable instance and its 22 GiB home were removed using
independently tested exact-marker cleanup; the existing four bodies remained
running. This is physical receiving-stage evidence, not canonical Eko enrollment
or hosted SSH/provider/Telegram acceptance. They do not prove live receiving memory,
Matrix enrollment, provider login or a human Telegram exchange. Finish the
typed stage adapters, qualify the disposable complete journey, then run Eko
and independently Oliva on the same final qualified release. Keep the goal
active until both real receiving acceptances are observed.

A subsequent disposable Incus run started the qualified receiving daemon under
systemd, authenticated its owner-local status and bound the socket peer to the
unit's actual MainPID. A service restart changed the kernel PID while retaining
runtime identity, signed origin and bundle digest. Stopping the service made
presence unavailable; both original HMK stores still retrieved all 25 selected
chapters. The instance/home cleanup preserved the four pre-existing bodies.
This used synthetic custody and an explicit receive-only configuration. It
proves native service restart and physical presence, with zero canonical
admissions, peer deliveries, provider calls or Telegram calls.

`admitted-serve` now composes that native daemon with the shared admission
supervisor. The service parent retains the physical holder and ephemeral
session; a private inherited socket supplies read-only process-and-lease body
snapshots to the child. Native `/me` reports running only while both the pinned
kernel process and authority-signed lease remain current. Losing that lease
stops the daemon, and losing the parent stops its child. No inbox attention,
model turn or curator mutation is added. A persisted holder enrollment permits
restart even after its original enrollment document expires.

The integrated disposable Incus qualification verified actual shared TCP
admission, native `/me` running state, systemd restart with unchanged identity,
stop refusal, preserved memory and exact cleanup. It used synthetic custody and
explicit receive-only configuration. Canonical registry enrollment, host-worker
lifecycle integration and real cohort/provider/Telegram acceptance remain
pending; this qualification does not turn prepared Eko input into a live body.

The host worker also accepts an optional owner-private `admission` configuration
file with schema `cluster-onboarding-managed-runtime/v1`. It selects the existing
authority's public key and loopback port, a receiving loopback proxy port, the
dedicated registrar key, private service progress and canonical registry roots,
and the receiving signed visibility installation. The authority itself uses the
maintained admission service. Its signing key stays outside the worker and guest;
the registrar key stays outside the guest. A null visibility installation is
accepted only for an explicitly configured disposable `qualify-` job.

For an owner-selected production admission with outbound still closed, use
`cluster-onboarding-managed-runtime/v2` with `mode: native-admission-only` and
`visibility_installation: null`. All other authority, registrar, profile, state
and registry fields remain the same. This selection refuses a messaging
application, visibility installation, peer binding or group-admission binding;
it cannot downgrade an already selected group. Keep the full group's original
configuration and unfinished operation separately. The existing installer also
refuses a different pre-existing guest unit instead of overwriting it.

This path reuses the existing holder/profile and authenticated native lease,
then adopts the same body/incarnation into the canonical registry. It performs
no social enrollment, group publication, model call or messaging qualification.
Signed Tribe membership and receive-side application selection are separate
remaining effects; outbound visibility and delivery proof do not gate this
native admission and are never inferred from it. Resume original retained jobs;
do not recreate identities, replay uncertain enrollments or extend expired
authorizations. Legacy v1 keeps its original visibility requirement.


Once native V8 preparation is verified, the same worker stage reconciles its
exact Incus admission proxy, enrolls the existing receiving holder and installs
the persistent dedicated guest systemd unit. Every signed enrollment proposal is
preserved before dispatch. A lost enrollment acknowledgement is recovered by
querying the original holder binding before attempting another enrollment;
expired unpublished proposals may be renewed, whereas confirmed public profiles
remain unchanged. Publication never replaces the receiving identity or memory.

Only authenticated native running status with a current shared lease permits
atomic canonical registry adoption. A lost registry acknowledgement reuses that
exact active incarnation. If the first readiness read is unconfirmed, the next
execution observes the existing authenticated running body and adopts it without
reinstalling its service. The observer checks service state and native daemon
presence again; an existing registry row alone does not complete the stage. The
unit is enabled for boot and renews admission independently of the Codex
conversation or worker lifetime. Foreign proxies, units and registry origins
are preserved and refused. Provider, access, peer delivery and Telegram still
have their separate receiving acceptance requirements.

## Dedicated receiving SSH

The access adapter installs a standalone OpenSSH listener on guest port 2222
for the dedicated `agent` account. It takes only the selected owner's public
key from the private intake boundary. Its configuration, owner key, host key
and boot-enabled unit have separate paths; existing host administration is
untouched. Invalid keys cannot publish an immutable owner binding. Retries
preserve the host key and refuse another owner key or conflicting files.

A minimal image can lack OpenSSH. The qualified guest installer prepares the
native package with package-start suppression, disables the package's default
listener and then starts the dedicated unit. An interrupted package attempt
keeps its own suppression marker until retry finishes native configuration.
Foreign suppression policies are preserved. Dependency preparation runs only
after the CLI has verified the exact new guest, immutable plan and code.

Observation checks exact files, private host-key continuity, service MainPID
and the actual listening socket. It does not install missing files or claim
provider entitlement. A listening service alone never completes access:
real SSH/Codex and provider acceptance are still required. External ingress
and real cohort activation remain pending; disposable pinned-host-key login,
retry, restart and stopped-listener checks qualify this implementation slice.

## Independent native account login

An optional root-owned `accounts` directory selects an OpenAI account ID for
each host-approved account profile. `tools.configure_onboarding_account` reads
only operator-selected native cache metadata into that profile; it copies no
credentials and preserves the original cache. Each receiving body completes
its own native `codex login --device-auth` in a dedicated supervised guest
service, with its own persistent Codex home and private login output.

The worker publishes only the bounded native device URI, one-time code and
attempt deadline to `GET /v1/seeds/{seed}/onboarding/action`. This endpoint
requires the selected owner's private access, has no POST execution surface
and clears expired or completed actions. Public HTML/agent guidance, seed
lists and redacted job progress never contain an actual code or credential.
The same portal displays the approval action without accepting passwords.
A pending login remains waiting; the worker resumes after native completion.
A different account cannot advance the selected profile.

Login status is not entitlement. The provider adapter requires a real native
model response on the selected account and model. Its durable dispatch intent
and private native output recover completed responses after a lost ACK without
another inference; uncertain output stays pending rather than being replayed.
A successful provider check alone does not complete real SSH/CLI acceptance.
Disposable native device-flow qualification verifies service, own home,
read-only account metadata and private owner action without approving an
account or running inference. Real cohort provider and SSH acceptance remain
pending.

## Dedicated receiving Telegram listener

The receiving artifact optionally captures the maintained pinned telecodex
binary with `--telegram-artifact`. Its source, archive, binary hash and build
selection become part of the sealed code inventory. No bot credential enters
that artifact. The worker mounts only the selected body's private token and
human destination, independently of its preserved seed and public SSH key.

Before starting, the worker durably reserves the bot across all jobs. Another
plan cannot consume that bot, including after a crash. Native preflight requires
private-chat topics and refuses an existing webhook without changing it.
Invalid bot data does not freeze the receiving binding. Retries preserve the
conversation database, input journal and token binding. Interrupted preparation
can finish missing configuration without replacing existing conversation data.

The dedicated boot-enabled unit uses the receiving agent's own Codex home and
workspace. The shared native Codex daemon has a separate persistent unit and
cgroup, so restarting the Telegram listener does not terminate CLI sessions.
Its first startup permits bounded native package installation. Both draft delivery and unfinished-response previews are disabled;
completed replies remain the visible result. Shared native App Server access
supports CLI continuity, while automatic history imports, maintenance and
Matrix inbox attention remain disabled. A native proxy/skill probe runs without
model inference or reading bot updates before service installation.

The Telegram stage records `telegram_ready` only after observing the exact
owned unit's live binary process. Real conversation, permanent final replies,
steering, independent topics, restart continuity and CLI resume remain separate
acceptance requirements. Listener readiness never sets `telegram_verified` or
activates the being.

## Prepared intake to durable job

An optional root-private `intake_policy` in the host configuration selects exact
being/owner pairs, account profiles, browser choices and the qualified release.
The worker discovers only those pairs' prepared seeds. Uploading or choosing a
name cannot authorize resources. The bridge freezes the complete received
input and publishes the exact Source proposal through the existing owner-only
portal/API/CLI review. Before acceptance its progress is explicitly waiting,
with no body, resource grant or custody created.

After the pair accepts that proposal, the same worker issues its policy-bound
resource grant and submits the unchanged plan through the ordinary job engine.
Restarting or retrying uses the same input, proposal and plan. Policy revocation
also disables already-issued resource grants at every dispatch boundary.
Native custody authorization remains separate: an owner acknowledgement or
host resource policy cannot manufacture a signed being identity.

Capture publishes each completed file without replacement before publishing a
final manifest. Interrupted partial copies stay in private staging, outside the
usable input inventory. A retry completes missing files and verifies both the
source and receiving inventory. Contradictory files or changed source intent
remain preserved and refused. One bad intake does not block other selected
pairs, and an existing progress record exposes its verification failure.

## Local receiving refusal diagnostics

The receiving-owner `onboarding_target` CLI and public-root `onboarding_service`
CLI accept `--diagnostics` for maintenance diagnosis. Their normal stdout,
exit status and lifecycle behavior stay unchanged. On refusal, the selected
option adds one bounded `cluster-onboarding-refusal/v1` JSON record to stderr,
with the observed stage and an explicitly allowed operational code. Unknown
errors remain unclassified; arbitrary exception strings, request contents,
private paths, credentials and tracebacks are never included. A diagnostic is
not a delivery receipt or permission to replay a partially completed operation.
Older installed code must not be given this optional flag; select the exact
candidate CLI that advertises it.

## Access readiness and real owner acceptance

The access stage distinguishes `ssh_ready` from `ssh_verified`. An observed
dedicated SSH listener and a successful receiving provider turn permit the
worker to continue installing Telegram. They do not claim an owner CLI login.
The final acceptance stage still requires real SSH/native Codex evidence,
along with human Telegram, steering, topics and continuity receipts. This avoids
making a working human channel depend on a prior human SSH acceptance step.

## Native daemon crash recovery

A disposable process interruption exposed that an active oneshot unit does not
observe a departed native Codex child: no recovery occurred within 40 seconds.
The native unit now runs a persistent unprivileged supervisor that reconciles
Codex's idempotent singleton startup and readiness every five seconds. A failed
native operation exits for systemd recovery; captured diagnostics stay private.
It starts no model turn, reads no Matrix inbox and replays no Telegram input.
Listener restarts retain a separate cgroup and the same receiving Codex home.

## Independent worker installation

`python -m tools.install_onboarding_worker --release /opt/daimon-cluster-releases/COMMIT
--config /private/host.json --activate` installs a dedicated boot-enabled worker
from the selected immutable host release. It validates the existing private
configuration and that installation's exact SDK before publishing its unit.
For an existing worker, pass `--replace-unit-sha256 EXACT_PREDECESSOR` to
conditionally select the coherent release and retain the previous unit. Preserve
its configuration, Home placements and runtime-health registry arguments. Inspect
current work before replacement; completed jobs are not onboarding requests to
repeat. Omitting `--activate` installs without starting. With activation, verify
the loaded worker's release directory and unchanged protected configuration/job
hashes. The worker uses the same engine and policy as web, agent API and CLI;
no active Codex conversation is needed. Host-worker adoption does not change a
body's serving SDK or prove a fresh companion's complete receiving journey.

For an existing installation, preserve its selected `--home-placements` and
`--runtime-health-registry` arguments when supplying `--replace-unit-sha256`;
omitting an optional argument constructs a unit without that integration. Compare
the generated unit with the actual predecessor before dispatch. Public release
source directories must remain traversable by the gateway owner (0755, as in the
predecessor); extraction under a private umask does not establish that access.
Keep private configuration, credentials and environments at their existing modes.
For the companion hook, `gateway.python` selects the actual gateway owner
interpreter, not a root-only worker environment. Reuse its existing root-to-owner
probe on an already registered Home to observe loaded routes, without replaying
a completed job. A preparation/launcher failure is not a product or peer failure.


### Runtime successors for an already receiving body

A receiving plan continues to pin its original `release_digest`. Its context,
Source selection, skill bytes, HMK tooling, Matrix wheelhouse and Telegram binary
remain unchanged. To fix maintained Cluster runtime code without reinstalling
that context, build a separate artifact with:

```sh
python -m tools.build_onboarding_code --runtime-base BASE --base-digest DIGEST --output NEW
```

The builder replaces only top-level `clusterctl/*.py` modules and records the
original artifact digest. Both sealed inventories are checked: removal, changed
nonmodule bytes and profile drift are rejected even if the new artifact was
resealed. Always use the original plan artifact as the base for later successors.
No receiving home, memory, credentials or custody is read by this builder.

The owner selects both `runtime_code` and `runtime_digest` in the host config
only after qualifying that exact artifact. Matrix reconciliation attaches a
separate read-only runtime mount whose device name fits the stricter 63-character
Incus disk limit (`runtime-` plus 55 digest characters). Its path and launch
arguments retain the complete digest. Existing or foreign device-name collisions
are refused whenever the full mount differs; previous runtime mounts remain. Target commands,
the SDK interpreter reexec and the persistent service all retain the original
`--code` for dependency verification and carry the explicit runtime selection.
Context, memory, provider and Telegram stages continue to use the original code.
Absent both fields, the existing launch path is unchanged; partial selection is
refused. This mechanism alone establishes no peer relationship or live acceptance.

### Membership group selection

Same-Tribe enrollment uses one signed membership group. Invite and accept in the
existing Tribe through Matrix's authenticated relationship operations; configure
one signed group application and shared route roster, not grants or proxies per
pair. `PeerHost.execute` accepts only the exact receiving group application and
visibility paths after signature-checked target observation. Missing enrollment
reports `onboarding_group_enrollment_required`; it cannot silently declare
another founder/member Tribe or count a historical pair as group completion.

The Source and admitted guest loaders obtain additional public Root authorities
from that owner-signed selected group before opening private runtime state. They
reuse Matrix's `read_application_authorities` preflight, which verifies the current
local bundle and preserves already-known Root histories. A peer need not appear
in a historical pair registration or the native bundle's source list. An absent
selector adds no authorities unless this owner separately retained a signed
membership verification context. A tampered selector or publication refuses
loading. This Root closure does not itself grant membership, resource access or
delivery.

Signed membership can retain its public verification roots independently of a
messaging application through the existing owner `membership-authorities` action.
Its closed parameters are `tribe_ref` and `expected_selection_sha256` (null for
first selection). The protected owner operation supplies its already approved
public authority/history closure. The writer checks the actual native signed
membership reducer, requires the owner to be active, then signs one bounded
`membership-authorities.json` under its existing group metadata directory. It
creates no bot, visibility installation, channel, identity or private peer store.
Cold Source and guest loaders verify that owner's signature, public Root history
and any existing native/group authority bindings before merging this verification
context. Retained roots verify historical events after a member leaves; current
native membership and resource grants continue to decide access.

The existing owner journal retains the exact action before dispatch. Exact retry
reuses the signed selection; a changed precondition or later selection refuses
replacement. Use the current selected digest for a later native membership
change, retaining old public verification histories. Native body admission,
signed membership, receiving-channel installation, outbound visibility and
actual messaging release have separate outcomes. No Telegram credential or
Tribu viewing is required for the first two. Keep existing adult publication
obligations and qualify any receiving application before reporting that channel
usable. This primitive alone does not complete the physical coordinator/lifecycle
continuation or establish real child adoption.

Managed admission retains the native controller, custody, receiving context,
history and owner session bindings. Its actual dependency/code selections must
match the group's installed generation. Readiness and technical delivery use
`tribe` channels and signed semantic receipt legs for the requested being;
unavailable sibling bodies remain explicit and never imply model reading.
The three current VPS bodies are deployed and demonstrated. A new portal member
still requires a qualified group enrollment/roster transaction before the worker
can reconcile it; this guard is not a claim of automatic future enrollment.

### Historical directed repair and retained Source service

The following two-party ceremony is retained for explicit legacy recovery through
`PeerHost.repair_directed`, never automatic Tribe onboarding. The Source offer
operator refuses it when a group is selected. Ordinary deliberate directed
conversation remains a distinct SDK lane and is not reinterpreted as a group.



The legacy owner-selected `peer` configuration supplies the retained encrypted
two-party recovery ceremony. It is not executed by the current worker default.
The Source operation runs as its existing owner, acquires its real writer lock,
and uses the existing signed native Telegram installation. The worker stops and
restarts that one user service around the finite ceremony; it never reads an
inbox or opens a model turn. Independent receiving stages retain worker slots,
while Source ceremonies serialize against their shared service.

Public responses, receiving identities and loopback port allocations persist
under the exact approved plan. Retries retain native signed proposals and keys.
The Source owner reissues only the changed runtime digest in its existing
installation, retaining its disclosure, token, proof key and qualification even
after an interrupted bundle publication. Hosting keeps the original native
controller and socket alongside independently signed peer applications under
one writer lock. The original user unit is pinned and backed up; only its
`ExecStart` changes, preserving its credential and resource settings.

Two dedicated loopback Incus proxies connect each approved pair. Foreign
devices and host listener collisions are refused; administrative networking is
untouched. Managed admission derives application and visibility paths from
each verified receiving peer publication, rather than a global being path.
New local-body reports are independently signature-checked before acceptance.
A different Root produces `existing_identity_conflict` and preserves both
authorities for reconciliation. Local reports and a ready peer application do
not establish hosted conversational acceptance.

An explicitly selected `cluster-onboarding-runtime-successor/v2` artifact pins
the immutable original release plus both predecessor and replacement SDK digests.
Only maintained runtime modules and the qualified SDK wheelhouse may change;
Source inheritance, skills, HMK tools, provider and Telegram artifacts retain
their original bytes. The host observes dependency readiness before Matrix
observation and installs a missing SDK generation through an authorized,
resumable `sdk-prepare` effect. Each generation has its own content-addressed
venv. The previous environment, seed, plan, identity custody and receiving
writes remain intact. SDK observation neither loads a Body nor reads an inbox.

Native peer enrollment selects each local application's schema from that Body's
persisted receipt mode. An existing V2 Source and V1 receiving peer keep their
independent stores and signed history. Finish/retry continues the original
encrypted proposal; it neither downgrades Source nor requests a new identity.

### Existing-being receiving enrollment

An approved `existing` identity selects native distributed normal enrollment,
preserving the actual Root and every prior manifest member. First genesis and
its custody grant cannot be used for an existing being. The receiving body
generates its own encrypted custody and native signing/encryption/transport
keys; the host never imports a source runtime, Root store, unlock file or
capability token.

The same owner-scoped portal exposes
`/v1/onboarding/local-body/{name}/enrollment`. Before receiving preparation,
the local daimon submits its independently verified public signed identity and
explicit native peer routes for all active existing members. The trusted local
request fixes the expected Root. The worker repeats signature, plan, membership
and route verification before freezing that public base under its exact plan.

The worker publishes a native enrollment intent and the Body-signed target
request, then waits. The downloadable `existing_root_signer.zip` runs as a
finite local holder process with the qualified Matrix SDK. Its public reply
contains signed shares only. Native keyless aggregation verifies the policy
threshold, request, frozen base and expiry before publishing target activation.
An expired unanswered challenge is renewed without replacing the target's keys;
old challenges and submissions remain preserved. Credential succession follows
through the same handoff, using the target's native Body acceptance and the
existing Root holders' signatures. Managed admission derives its exact binding
from those independently verified public artifacts.

The signer accepts the existing isolated native Root holder (`--holder`) or
the historical native offline Root+Recovery store (`--root-custody`). The latter
requires a one-signature policy, must match the exact current control head and
Root policy, and cannot contain runtime Body or capability slots. Neither layout is rewritten or transported.
For a multi-key threshold, sign the same handoff in each isolated holder.
Run the signer with the same `--handoff` and a `--combine <reply>` argument
per holder to verify and produce the single upload for each phase. This step
receives only public replies and requires no password descriptor. The portal
and worker revalidate the final native artifacts before advancing. The
threshold-one signer still produces its upload directly. For distributed custody,
run the finite participant continuation without holder arguments. It saves the
exact `<request_digest>.handoff.json` before awaiting input. Use the signer
to write the combined `<request_digest>.reply.json` in the same private state
directory, then resume the same continuation.

Intake evidence never grants host execution. Recorded owner consent, the host
resource grant, native signature verification and canonical admission remain
separate. Lost acknowledgements reconcile persisted requests, activation,
custody, V2 credentials and receiving writes. A ready receiving runtime does not
prove a source-body cutover, peer delivery or the full hosted acceptance journey.

The owner may pin an already hosted body to its qualified generation with
`runtime_by_name`, whose entries contain both `runtime_code` and `runtime_digest`.
Each selection is verified against the same immutable context artifact. A newer
default can support incoming existing beings while the hosted body's actual
unit, mount, SDK generation and receiving writes remain in place. Partial,
foreign or unqualified selections are refused; HTTP cannot change this config.

### Explicit Incus virtual-machine environment

The existing host configuration accepts `instance_type: "virtual-machine"`;
its absent/default value remains `container`, preserving historical plans and
job identities. Select a pinned local VM image through the existing
`native_image`/`browser_image` fields and a VM-compatible profile/pool. No new
identity, resource create API or remote image alias is introduced.

Before environment mutation the owner reads `incus query /1.0/images/FINGERPRINT` with a20second call bound and64KiB accepted metadata, requiring
both the exact fingerprint and actual `virtual-machine` type. Creation reuses
`incus init` with `--vm`, original plan ownership, resource limits and volume
steps. An existing instance of another type is a conflict, never adopted,
replaced or deleted. A lost creation reply reconciles the same plan and existing
VM before proceeding. The completion observation retains actual instance type
and image fingerprint; running alone is not guest-agent or application readiness.
Changing the host instance type uses the existing configuration lifecycle;
a warm worker cannot silently reinterpret its fixed settings.

The metadata query also passed against the actual pinned local image of the
existing Oliva VM, with no mutation. Incus6.0.4 does not support
`image info --format=json`; the supported query returns the actual image object.
That observation proved the metadata adapter only. Later blank VM creation,
agent/filesystem visibility and private NAT passed as recorded below; complete
companion execution still requires receiving qualification. The held next companion is not a test
target. Existing VM placement/read/control support and container network proofs
must not be presented as a new VM's full onboarding acceptance. See
[Incus instance creation](https://linuxcontainers.org/incus/docs/main/howto/instances_create/)
and the existing [VM relocation route](../runbooks/native-host-relocation.md).

Environment completion uses the existing closed Boolean/integer fact contract:
`virtual_machine_verified` and `vm_image_verified` report the actual type/image
checks. The exact expected fingerprint remains in the protected host selection,
and actual metadata is checked before mutation and completion. Returning raw
type/fingerprint strings in facts caused the real JobStore to reject an otherwise
verified VM, despite direct adapter tests passing. The integrated environment
stage regression failed before this correction and now covers journal advancement.

Incus `start` does not establish guest-agent readiness. Before guest filesystem
operations, the VM adapter observes the same running instance's actual agent
process/OS metadata, bounded by60seconds and any supplied caller deadline, with
bounded state reads. A stopped instance, invalid/oversized response or elapsed
window preserves the original job and reports a precise refusal. No repeated
VM creation/start, account, model turn or new scheduler follows from waiting.
The actual first attempt encountered an unavailable agent immediately after start;
the corrected continuation completed the same retained environment operation.

### VM Conversation through the same private listener writer

For an explicit VM, the existing `conversation_proxy_by_name` entry adds
`vm: {nic: "eth0", network: "incusbr0", address: "10.100.0.10"}` beside its
original private host listener/port. The own Conversation request/intent adds
`listen_host: "10.100.0.10"`. The loader requires matching VM selection and
request address; absent fields keep historical container/loopback bytes.
Targets are explicit canonical private IPv4 addresses; no wildcard, public,
loopback, automatic address choice or new public route is introduced.

The original init applies the NIC's selected static address before VM boot,
using its existing profile network. An existing different static NIC/address
is a conflict, never hot-reconfigured. The same proxy writer selects `nat=true`
and connects to that guest address; a foreign local or inherited listener stays
untouched. Unknown/lost add replies reconcile the actual same device, without
another add. Shared login and actor/private-access checks remain required.

Before NAT installation or completion the worker verifies the selected static
NIC, actual managed bridge gateway, live guest address and actual IPv4 default
route through that host. The Incus NIC's actual MAC binds the live guest interface;
the Incus device key is not assumed to be Linux's predictable interface name.
The route read uses the existing guest agent with a10second bound and16KiB result.
The existing instance/network metadata bound remains256KiB. No NIC, bridge,
gateway, management route or existing proxy is rewritten for qualification.
Conversation's own configured private IP is used consistently in its web unit,
loaded-unit comparison and local readiness checks; those checks bypass ambient
HTTP proxies. Native sockets/control and credentials are unchanged.

Actual read-only qualification on the existing Oliva VM verified the static NIC,
MAC-bound live address and host default gateway. It exposed an initial eth0 versus
enp5s0 name mismatch, corrected in this adapter without a service restart. This
is current existing-network read evidence, not a newly provisioned companion.
Later actual disposable qualification booted the same generic Debian13 image,
verified guest/home/cold mounts and used this proxy writer for private NAT.
An HTTP200 technical marker matched exact bytes/SHA, with the original environment
job unchanged. The empty VM and its two volumes were retired with actual absence
readback. No identity/account/provider/model/public route was created. Effective
filesystem quotas on the selected directory pool, HTTPS/shared-auth and full-command
acceptance remain unfinished. See the
[Incus NAT contract](https://linuxcontainers.org/incus/docs/main/reference/devices_proxy/#nat-mode).

### Conversation-first companion candidate

New `cluster-onboarding-plan/v2` jobs select `environment`, `context`, `memory`,
`identity`, `access`, `conversation`, `matrix`, and `acceptance`. Existing v1 jobs
keep their original graph, bytes and operation IDs. Identity commits the native
signed ceremony before Conversation or Home registration; it neither publishes
outbound visibility nor invents a Telegram destination. Access checks the selected
existing provider account without a model probe. Matrix requires the explicit
native-admission-only runtime and an explicit membership-only transaction; a
pending legacy publication operation cannot silently become admission-only.

The private `conversation_by_name` selection pins the request and its digest to
the exact approved plan and signed being. Guest preparation preserves existing
native work and starts only an actually absent native engine. Final technical
acceptance verifies own native control, web health, exact paired-human shared
login, signed membership and unauthorized-access denials. It sends no model input
and does not claim family microphone, speech or device acceptance.

Home qualification uses a distinct private technical entry link, never the
family handoff. Its bounded owner-only journal retains the exact proof and cookie
before uncertain HTTP effects. A resumed operator reuses that same claim/session
and logs it out; it creates no replacement approval. The actual receiving trial
recovered an operator process terminated after claim using the retained cookie
with the owner API disabled, then verified the same session's logout. Terminal
receipts permit local reconciliation without another HTTP submission.

Worker installation must preflight the coherent worker, host, Home, guest and
group-coordinator imports in the selected release, alongside its selected Matrix
SDK. The old small Home-worker overlay is insufficient for this graph. These are
candidate source capabilities, not a deployed complete companion command: HTTPS
routing, membership-intent preparation and explicit KVM placement still require
integration and full-command qualification. Do not provision the held next companion
to test them. Exact private failure diagnostics and stage checkpoints remain with
the original job; timeout extensions continue that same job and preserve work.

The first-identity ceremony now exports `public_identity(plan)` from its existing
signed activation and credential succession. It returns only the native public
authority and structured origin, under the same held plan grant; no holder or
runtime is opened. The gateway's `homes.host register-identity` operation appends
that web pair to its existing `dm.home-identities/v1` source using the source's
exact previous digest and the maintained NativeAuthority validators. The row
contains the actual local human reference, display names, native being and origin;
the separate `--authority` input contains the native public authority. `--reference`
must equal the row's being reference; `--previous-digest` selects the identity
source revision for this operation. This operator surface is internal to command
composition, not a new family login step or approval.

This append-only operation preserves existing rows, proof locations, Home config,
keys and sessions. An exact retry returns the original current actor revision,
including registrations made before this adapter. A conflicting pair or proof
cannot be overwritten by a retry. Identity input is capped at256KiB/16 web rows;
its protected public proof directory refuses growth beyond64MiB/17 files plus
its lock and retains conflicting/unfinished evidence. Ordinary source backups
use the existing protected replacement writer. Registration does not create a
Home, app route, owner credential or membership. The composed Home registration
operation below adds those Home/owner writes, and the worker hook below connects
them to committed identity. HTTPS integration remains unfinished.

For a new job, `onboarding_conversation.prepare_intent` derives stable Home and
application resource IDs from the approved plan digest. The explicit
`cluster-conversation-intent/v1` contains the selected own human/runtime/profile
but no placeholder being identity. Host configuration may pin this intent before
identity creation. Both Conversation execution and final acceptance resolve it
against the same signature-verified admitted being. The guest accepts only a
fully resolved bootstrap request. Existing complete requests and their original
Home/application IDs retain their exact interpretation.

`homes.host register-companion` composes identity registration, the existing
Home registry/config writer and owner-credential registration. Its private `--row`
input contains exactly `request`, `human_name`, and `vpn_url`; `--authority`
contains the ceremony's public identity export. Reference must match the actual
being; the previous digest selects Home configuration. A new Home's two resource
keys are generated once in an immutable private intent before publication. A lost
step after config publication resumes those same keys and the exact owner row;
it does not reissue a pair or browser session. Existing Homes keep their original
keys, backend, ring and configuration. Invalid/occupied HTTPS origins refuse
before issuing keys. The intent area admits at most16 Home intents,64 filesystem
entries and1MiB of retained bytes; unfinished intents and keys are never evicted.

This internal registration operation returns `receiving_state=unobserved`.
It creates no guest, restarts no service, publishes no HTTPS route and sends no
model input. The existing host worker now wires it through the hook below;
guest/HTTPS routing still needs complete end-to-end qualification.
Actual all4 existing Home registrations and preidentity request resolution were
reconciled without source/config changes, added owner credentials, new keys or
Home process changes. That is compatibility evidence, not a completed fresh
companion delivery or permission to provision the held next companion.

The same worker's `--home-placements` flag also accepts
`dm.home-companion-onboarding/v1`. Its closed fields are `state`, `gateway`, and
`pairs`. Gateway selects its existing `config` and Python interpreter; the client
uses the same coherent worker release, not a separate code overlay. Each named
pair selects `owner`, `plan_digest`, `human_name`, and `vpn_url`. Its own request
and native public origin are derived after committed identity. The old
`dm.home-onboarding.host/v1` artifact-publisher hook remains unchanged.

The new hook runs only after the same worker-owned progress has committed the v2
identity stage and rechecks the actual original job/grant under its job lock.
It registers Home under the gateway configuration's actual owner UID and adds
its same-origin `interaction` route to the existing private application receiving
map selected by the running gateway's `--miniapp-receivers` argument. The same
writer preserves all other homes/capabilities and refuses a conflicting existing
route before issuing keys. Reconciliation reuses the committed identity, owner
keys and route; it does not repeat onboarding or create a second registry. The
standalone `register-companion` CLI accepts `--receivers` for this composition.

The hook then reads the existing owner's paired-human endpoint. Completion
requires both the exact human/being pair and its loaded, configured `interaction`
URL; pairing alone is insufficient. An already-loaded pair and route require no
reload. A newly registered but unloaded Home may reload only the existing
`daimon-home-access.service`, after verifying its actual process explicitly uses
the selected configuration. Reload intent is durable before dispatch; an
unconfirmed reload is never dispatched again. The next cadence observes the
existing process/endpoint and retains the original job if it remains unknown.
Later grant revocation, changed selection or missing completed registration does
not authorize restoring it. This hook starts no native process or model.

Final technical access reuses the existing isolated HTTPS browser qualification,
after a fresh own-pair endpoint read. It revokes only its technical cookie and
retires that journal after retaining the signed-out result. A completed Home hook
reuses its terminal receipt without periodic gateway polling; current availability
belongs to the existing observer. Final access still checks its own pair afresh.
The private area reserves at most64 retained files and4MiB including atomic staging
across at most16 selected pairs, with no growing per-run archive
and no background service. Capacity preserves unfinished records and refuses
new work. Stop only its future work by removing the selected pair/flag in the
owning configuration; native work, keys, account state and existing receipts stay.
The actual all4 gateway client/paired-endpoint reads passed with configuration,
identity source and Home process unchanged; no service reload or enrollment was
performed by that qualification. Fresh companion delivery remains unproven.

The same Conversation stage can select `conversation_proxy_by_name` in its
protected Host configuration. Each key must already have an exact pinned
Conversation request; its value contains only `listen_host` and `listen_port`.
The host address must be an explicit private, non-loopback/non-wildcard IP and
the external port is 1024–65535. Selected listeners are unique. The guest port
comes from the already pinned Conversation request, not from caller input.

This composes the existing Home `ensure_proxy` Incus writer for the one device
`conversation-web`, binding the selected host listener to the guest's loopback
web port. Observation is read-only; a missing device makes the existing stage
executable. Execution rechecks the original plan grant, creates only an absent
device, and reads it back. A lost add reply is reconciled from the actual same
device on the next attempt. Different local or inherited devices are preserved;
a matching inherited profile device is not overridden. There is one device per
selected body, at most64 selected names and no new state history or daemon.

Unselected old jobs keep their original contract. The adapter explicitly supports
current Incus containers; full KVM network forwarding has different semantics
and requires its own qualified placement integration. This network receipt is
not public HTTPS/shared-login readiness. The versioned gateway hook below composes
the public route. Membership-only operation compilation, KVM creation and
whole-command receiving qualification remain necessary before claiming a fresh
full companion delivery.
All four current devices were reconciled read-only, including a real wrong-port
refusal, without changing their jobs, configuration, processes or native inputs.

### Owned HTTPS route in the same worker

`dm.home-companion-onboarding/v2` adds a `routes` selection to the existing Home
hook. V1 retains its exact pins and behavior. Routes selects the current Caddy
`config`, a private `state` directory, one exact unique `anchor` line inside the
existing shared HTTPS site and the relevant `maintenance` bindings below. The
Home fallback comes from the actual registered gateway's viewer port; the guest
listener comes from the Host's already selected Conversation proxy. No endpoint,
command or new identity comes from browser input.

The writer appends only a missing marked companion block. An identical current
block is reconciled without mutation; a different marked block or existing exact
unmarked hostname is preserved. All other configuration bytes remain unchanged.
It uses the running Caddy service's exact executable/environment for adaptation
and validation. The configuration path must match that process's actual command.
The loopback admin listener must belong to the same PID; the adapted candidate
and current live JSON are compared canonically, not inferred from process uptime.
Existing unloaded edits and later concurrent changes refuse before publication.

The private write-ahead record distinguishes prepared file publication from a
reload intent and a proved loaded result. A crash between file publication and
reload intent continues the same candidate. A lost reload reply is recovered
from actual loaded configuration without dispatching another reload. Unknown
effects retain the original operation and buffers. A pending operation never
lets another job overwrite its unfinished recovery data. There are at most16
per-name receipts,24 retained files and512KiB; config/buffers are64KiB each,
with one replaceable before/candidate pair and bounded atomic staging. Processes
have20second command bounds,4second service reads and3second admin reads. No
history, credential material, native process or model input is changed.

The existing Home pairing/reload can finish before a public-route wait, so a
busy route does not block independent account/native job progress. Public shared
login still needs its actual final HTTPS qualification before overall acceptance.
The all4 existing marked routes and loaded Caddy configuration passed actual
read-only reconciliation plus four wrong-target refusals. Caddy's process and
configuration stayed unchanged. This is existing-receiver compatibility evidence,
not a fresh full-command deployment or family/device acceptance.

### Preserve active voice during a route change

Caddy's default reload closes WebSockets; see its
[streaming contract](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming).
A surviving Caddy PID alone does not preserve a voice call. The mutating route
path therefore holds the receiving App's existing web/voice maintenance operator
through publication, reload and readback. This is its existing kernel lock and
actual health-header check, not another voice policy or a new approval gate.

Each private maintenance binding selects `name`, `upstream`, a bounded transport
`command`, the existing `python`, maintained `script` and `script_sha256`, private
`config`, its actual `owner_uid` and local `health_url`. Commands contain exactly
one `{program}` argv placeholder or a properly quoted `{shell_program}` marker
for the existing SSH route. The controller sends only that target's own metadata
through stdin, verifies the maintained script bytes and runs its existing
`interaction_web_maintenance.py`. That operator verifies the live lock header
and holds its own inherited descriptor. No keys or configuration bytes leave the
receiving body. A correlated bounded roundtrip rechecks each holder before the
actual change, reserving90seconds before its300second hard expiry. EOF/exit ends
the helper; there is no scheduler or persistent remote worker.

Select all affected App voice receivers, including any served through other
aliases. The writer also derives the current literal `/interaction` upstreams
from live Caddy and requires coverage; dynamic/named indirection requires its
own qualified resolver. Do not infer a receiver from an old unit name or current
working directory: match its actual listener, configured source and health lock.
The current legacy Sessions surfaces were separately inspected as HTTP-only;
an upgrade that adds capture must update this receiving binding too.
Busy capture refuses the lock without interruption, releases already acquired
holders and leaves route state prepared. Known voice waits allow independent
native work to advance; an explicit operator extension/resume keeps the same
job. All6 current Interaction guards were actually held, correlated and released
with zero Caddy reloads or model calls. Caller-selected extra affected receivers
are also fenced. Disable future routing by withdrawing this selection; do not
stop captures, unlink their persistent lock files or roll back data stores.

### Compile and bind original signed-membership intent

`onboarding_membership_intent.compile_request` replaces the per-companion
request assembly formerly left in local operator scripts. It consumes an
already retained invitation, signed governance/authority closure, qualified
receiver candidates, owner context observations and sender vector. It derives
the membership episode and previous terminal event through Matrix's native
reducer, then verifies the complete social recipe with the existing native
signature validator. The request binds the original plan, exact selected owners
and native Matrix operation ID. It contains only membership intent, without
publication, Telegram, synthetic speech or cohort activation. Compilation opens
no custody and performs no native effect.

The existing group coordinator can select this fixed private request through
`membership_requests[PLAN_DIGEST] = {"path": "ABSOLUTE_OWNER_REQUEST", "sha256":
"REQUEST_DIGEST"}`. Both the request and each map remain under the existing
selection bounds; the map admits at most256 entries. The request's activation
manifest path must equal that selected path. `advance` binds it only at the
original job's Matrix stage, under existing job/grant/consent locks, after the
signed custody ceremony verifies the actual entrant being/body coordinates.
Its private selection lock is one fixed directory per coordinator configuration.
Read-only observation does not create a binding. An absent selection retains the
old behavior, and an existing full operation cannot be rewritten as membership
only.

Preparation records the existing operation journal row before atomically adding
its exact original-plan reference to the coordinator. If selection fails after
journal planning, retry resumes that same intent/operation. Changed requests,
original grants, identities, owner vectors and prior bindings are refused and
preserved. Compilation never generates a nonce or extends an invitation or
acceptance window; a historical expired request compiles identically. Actual
native execution still enforces its current authoring precondition and retained
uncertain effects. Compilation time counts against the existing caller deadline.
Withdrawing this optional selection prevents new automatic binding, without
discarding an already retained operation or its effects.

The maintained compiler reproduced all4 actual original request objects exactly
from their retained public proofs, with unchanged source files and zero native
dispatches. This proves compatibility with those completed admissions, not a new
admission or a complete fresh-companion command. The following section records
the automatic input collection added afterward; explicit KVM placement/network
and coherent whole-command receiving qualification remain unfinished. Do not reenroll the
existing four or use Emma as an unsolicited qualification target.

### Collect preparation through the same worker

An optional `membership_preparations[PLAN_DIGEST]` selects the missing input
collection in the existing `advance` call. Its closed template contains `state`
(one private absolute directory for that original plan), sorted `participants`
(the exact old owner names plus the entrant), `founder_owner`, and
`authoring_seconds` (60–3600). At most16 distinct state directories/templates and
16 participants per template are admitted. Owners, candidates and transports
come from the same existing protected coordinator policy. No second enrollment
process, queue or new host command is accepted from intake.

After the original job reaches Matrix and its custody ceremony returns actual
being/body coordinates, the worker freezes one nonce and operation identity.
It reads `preparation-preview` from each existing Source/Target owner CLI, checks
each native public authority and qualified helper code/SDK pins, then obtains
the existing `context-preview` with that complete explicit closure. Each completed
read is retained; a retry collects only missing inputs. Runtime bundle changes
between the two observations are refused rather than mixed. The invitation's
authoring window starts only when those inputs are complete, and is then fixed.
The existing compiler derives episode/governance coordinates and validates the
same admission contract used by execution before the worker selects the exact
request and binds its original journal operation. Later operator extensions do
not silently replace that invitation or renew its authoring window.

`preparation-preview` reads only own public authority/origin and selected
shareable canonical Tribe governance. It does not read a chat, inbox, child
original, holder/password, or the possibly lagging published group application.
The existing runtime selects the canonical relationship filename. SQLite opens
it with `mode=ro` and `query_only`, never initializes a missing store, and caps
collection at256 events,64KiB per event and1MiB total. A3second read budget,
SQLite progress interruption and bundle/store identity checks keep unavailable
or concurrently replaced state explicit. Non-shareable governance is refused,
not silently omitted or relabeled. The returned governance is unverified until
the compiler checks its signatures with the selected complete authority closure.
There is no runtime writer, service control or egress action in either preview.

The collection's sender descriptors deliberately carry `process={}` and
`gate=null`: they bind public origins and make no running-process or outbound
claim. Native membership execution still has to acquire its real exclusive
writers and enforce its current authoring precondition. Collection is not a
substitute for the existing scoped physical maintenance/restoration, reader
selection, signed receiving grants or actual messaging evidence.

Each private state retains intent/public/context/request metadata, at most8
files and8MiB final plus at most8MiB atomic staging. Across the16 selected
templates the conservative bound is256MiB including staging. Capacity refusal
preserves unfinished work. No growing run archive, scheduler, automatic pruning
or model input is added. Withdrawing a template prevents new collection but
does not erase its request, existing operation or uncertain effects. Use a
coherent full worker release and installer preflight; the historical Home-only
overlay is not a deployment path for this larger closure. Guest/maintenance
code builders include the owner-local read helper explicitly.

Actual normal owner CLI reads passed on all7 existing bodies, and the complete
public closure verified seven current canonical members. Six successful reads
were retained while the failed Root read was repaired independently. This
qualifies the observation route; the current fleet worker selection was not
changed. The automatic collect/bind integration has a real signed-fixture
journey, not fresh-companion receiving acceptance. Whole-command scoped native
maintenance, KVM placement/network and coherent receiving qualification remain
unfinished; preserve the existing four enrollments and Emma hold.

### Explicit retirement of SDK import bytecode

Prepared SDK imports remain immutable during ordinary observation/startup. The
normal full verification still refuses extra bytecode, unknown files, changed
source or links. A verified disposable-cache repair can explicitly call the
existing `onboarding_sdk.runtime_imports(..., retire_bytecode=True)` preparation
route as its actual owning UID, with the selected artifact/SDK pins. This
requires an already prepared tree and the existing SDK lock exclusively; it
does not create an SDK, install dependencies or change the selection.

Before any deletion, all expected source files must match the exact wheel bytes.
Only PEP3147 bytecode below `__pycache__`, with the current interpreter's magic
and a corresponding verified source, can be retired. At most one cache per
expected file and64MiB total are admitted. Unknown files, missing/changed source,
links and unexpected directories refuse before removal. Only verified cache
files and resulting empty cache directories are removed; the ordinary complete
tree verification and dependency check then run unchanged. Do not enable this
mode in a status read or weaken the normal verifier to ignore caches.

The actual Root repair retired101 such files (3,454,871 bytes), with every wheel
source byte preserved and no SDK rebuild or service restart. Its original failed
metadata-read receipt remains, alongside the successful exact retry. The writer
that originally produced those caches was not established; do not infer a cause
from their presence.

### Matrix-only membership preservation building block

`onboarding_membership_maintenance.MembershipManager` and `MembershipPause`
reuse the existing service inspection and durable pause/restoration algorithm.
Their only service targets are the installed Source Matrix system unit and the
receiving Matrix guest/native unit. The normal onboarding-worker pause retains
its original claim identity, journal schema and fixed worker target; it cannot
acquire Matrix effects by recovering an older operation.

The Matrix profile requires the actual service execution user/group, root-owned
unit/drop-ins, a loaded control-group service and typed static ExecStart metadata.
Only hashes of commands/files are retained. Before stopping an active service,
the caller must supply its genuine authenticated own native observation. The
existing kernel process/parent and same-unit cgroup checks bind it to the manager;
PID or invocation replacement refuses before StopUnit. The Matrix profile pins
KillSignal=SIGTERM and accepts a successful normal exit or SIGTERM service stop;
forced SIGKILL/timeout remains uncertain. The old worker profile continues to
require its normal exit0, rather than inheriting Matrix signal semantics. Source base observations
omit the guest adapter's `admission_parent`: this profile derives that tuple from
the actual kernel parent. The existing guest bootstrap contract still requires
and revalidates its explicitly retained parent.

A stop intent precedes dispatch. A lost manager response is reconciled from the
actual unit state. A later invocation recovers only the same original operation
and binding. Changed service definitions refuse restoration; externally started
replacement processes are preserved. Only originally active owned stops are
started again. Recovery itself needs no new native observation or membership
request, and must run before candidate/deadline preflight. The caller holds the
existing fixed-unit selection lock and keeps the original admission job/grant.

The maintained maintenance artifact now includes an internal finite root helper
(`clusterctl.onboarding_membership_maintenance`), not a new grant, timer or
standalone recovery service. It is composed through the original coordinator under the explicit protected
`membership_maintenance` selection described below. Qualify the actual receiving
helper/transport before selecting the full fleet worker. No production Matrix stop/restart or new membership
dispatch was performed to qualify this building block.

The current Source service's authenticated native child and actual manager parent
were successfully bound without effects. The first attempt's refusal is retained:
it incorrectly expected a guest-only parent field in Source status. The corrected
read used the actual kernel parent, with separate negative process/cgroup and
configuration-change tests. This does not establish full command receiving,
reader convergence, model uptake or new companion admission. Preserve the four
completed child enrollments and the Emma hold.

### Finite membership guard survives controller loss

The internal root helper accepts the original UUID/binding digest and protected
journal, fixed Source/guest profile and remote-rebased execution deadline. It
holds the existing unit selection lock across recovery, pause, hold and restore.
Use its `--recover-only` action before obtaining fresh owner status; this restores
the same pending owned stop even if the old execution deadline has expired. A
lost command must not discard its original job, signed result or native requests.
Recovery does not extend a membership authoring window or wake a model.

The existing owner-frame process is started in its independent session. The
receiving guard detects stdin EOF, TERM/HUP or its execution deadline and restores
only the original owned stop. Close is acknowledged after actual restoration.
The process ignores further TERM/HUP only during its finite cleanup reserve;
SIGKILL of the guard itself or loss of the host still leaves the durable claim
for the original operation's next recovery. Do not claim immediate restoration
in those cases or turn missing cleanup output into a rollback receipt.

Root execution remains at most60seconds; manager subprocess and wait budgets
share that original deadline. Restoration has a separate reserve at most90seconds.
The existing `OwnerConversation` gets that reserve only when explicitly selected;
ordinary relationship callers retain zero extra cleanup time. Calls still refuse
at their original deadline. `NativeBody.membership_maintenance_conversation`
reuses the existing authenticated placement/root execution and remote clock
translation; VM/Incus bodies inherit the same route. It is a transport API, not
new interruption authority or proof of a held native runtime writer. Root guard
sessions set `native_writer=False`; actual membership still needs its separate
continuously held native writer barrier. The coordinator must validate its original job/grant
and selected public helper before launch and each call.

The initial observation accepts only process/parent coordinates, never a copied
status/history document. Frames keep the existing2MiB bound; manager output is64KiB and no commands or
credential values are journaled. The root helper checks aggregate existing journal
directory bytes before a new pause, refusing at15MiB and reserving one MiB for
that bounded cycle and recovery. Existing larger/protected state remains intact;
recovery runs before capacity/deadline preflight. Check messages add no journal
rows. Keep the same journal across retries and never prune originals to admit a
new pause. The task-owned process exits after closure/deadline; no listener,
background poller, scheduler or service unit is installed.

Real disposable-process qualification killed the controller with SIGKILL while
its guard held a simulated service paused. Pipe closure restored that same service
once and closed the original durable claim without any controller finally block.
Separate cases cover TERM, execution expiry, slow restoration after expiry,
expired-deadline recovery and capacity refusal without pruning. Native transport
qualification captured the original root/clock request but deliberately retained
the test user's unprivileged UID; it is source/fixture evidence, not a real remote
Matrix stop or full worker receiving acceptance.

### Original coordinator composes membership preservation

Optional `membership_maintenance[PLAN_DIGEST]` in the existing protected group
policy selects `cluster-membership-maintenance/v1` with an `owners` map. Each
exact required owner selects public helper `code`/`code_digest` and its own
root-private `journal`. At most16 plan recipes/16 owners are admitted. The helper
must be a verified successor of the original owner code and include both scope
and maintenance modules. This is the existing operator's explicit interruption
selection, not an extra human approval, new identity, remote grant or scheduler.
Older operations with no selection retain their original external-maintenance
route; they do not silently acquire stop effects from newer code.

`advance_membership_only` retains the recipe and original-operation binding
before the first new pause. Public code placement and original pending recovery
finish for every participant before any fresh pause is requested. Per-body
preparation/guard admission uses the existing finite worker pool (maximum16),
not serial manual launchers. Source uses its existing local root execution;
native/VM/Incus use their already granted, placement-bound root transport. Only
the original protected plan/grant/consent, owner configuration and operation may
proceed. Code placement prepares public files, never another selected runtime,
identity/account, native model or invitation.

The new own base observations use the existing authenticated `matrix.sock`
reader and actual process association. Source `--owner-base-status` and guest
`admitted-running --base-native` require qualified code/SDK and a finite deadline,
compare actual loaded runtime/bundle and local origin, and recheck public bundle
and original plan afterward. Neither requires a published group, loaded chat
application, Telegram token or outbound installation. Guest observes its actual
kernel parent; root maintenance separately verifies the same-unit cgroup. These
observations are process/identity preparation, never group readiness.

The same CohortController executes retained signed membership under its existing
all-required native writer barrier. Guard admission/checks do not assert those
writers: they only prove the fixed service is paused. Native writer sessions
close before guard restoration and before coordinator completion. Lost controller
EOF/TERM waits through the original execution horizon before restarting services,
because separate native owner sessions may still hold writers until that horizon.
Normal acknowledged close follows observed native exit and restores immediately.
The close reserve remains<=90seconds after the original execution horizon; it
cannot admit more calls or renew invitation/credential authority.

A retained native membership result requests restoration only, never another
pause or replay. A completed operation returns its verified original result
before constructing owners or maintenance guards. If some guard admission fails,
all successful guards are still closed/restored; unchanged owner runtime selector
and deadline fields are restored on every path. A native error stays primary
when restoration is also uncertain, with that recovery gap explicitly retained.
A successful native phase with unobserved restoration does not complete the
coordinator. Preserve its original journal and resume its recovery.

The helper journal keeps its existing15MiB new-pause threshold plus1MiB cleanup
reserve; check frames create no rows. Keep at most the selected16 recipes and
own journals, with protected original operations at capacity. Remove a recipe
to prevent fresh stops; retained original recovery remains necessary and cannot
be replaced with a new journal. Public candidate preparation remains under the
existing receiver512MiB cap/current+rollback policy. No automatic deletion of
originals or child state is implied.

Source/fixture validation covers partial prepare/recover/pause/check/restore
failures, original recipe changes, close ordering, already-completed retry with
no owner acquisition, base reads without a selected group and changed public
identity refusal. This integration has not yet been selected on the current
fleet or proved as a complete fresh-companion command. Actual receiving helper
qualification, receive grants/current readers, explicit KVM creation/network and
whole-command acceptance remain. Preserve the four completed enrollments and
Emma hold; never reenroll them to exercise this path.

### Receive specification preparation from signed originals

`onboarding_receive_specification.compile_specification` replaces the manual
assembly of an entrant's first receiving application. It is pure preparation:
pass the actual own public runtime bundle/root, the owner-approved public
authority/history closure, retained signed shareable Tribe governance and explicit
own listener/intake/roster/store choices. It opens no custody, generates no key,
authors no event, publishes no application and selects no service or reader.
The existing owner application writer remains the only publication route.

The compiler validates complete public authority histories and every governance
signature, runs the native relationship reducer and derives the owner's active
membership event. It checks the public self authority against the actual runtime,
requires each roster body's active identity and signed Tribe membership, and
matches the own intake's key references/hash to its own roster route. Private,
foreign, duplicate or incomplete governance, inactive/foreign body coordinates,
changed self identity and paths outside the supported native shape refuse before
publication. Caller-selected stores are required explicitly: no adult private
history/configuration is inferred or copied. Existing policies and outbound
visibility obligations remain separate.

At most64 authorities/roster bodies and256 governance events/1MiB governance are
accepted. The final object must satisfy the native V3 specification schema. New
preparations default to a stable sorted authority order; an explicit complete
`authority_order` preserves an existing selected publication's exact list order
and hash. Changed map insertion order cannot silently change that selection.
The function retains the original events and TTL choice; it does not extend a
membership, invitation, credential or execution window.

Actual read-only qualification reproduced all four original protected receive
specifications exactly from their own current public runtime bundles and retained
signed originals. The initial comparison isolated an authority-list ordering
difference; it was corrected by preserving the selected order, without publishing
an update. Earlier qualification input-size failures were retained separately;
the bounded public/private metadata readers now select their actual limits. No
resource keys, service restarts, native membership/input or models were created.
This proves the compiler's compatibility, not automatic receive publication or
reader selection. Compose it with the existing original-job writer/secret intent,
closed-outbound loading and current-reader qualification before claiming the
full one-command delivery. Do not rerun the completed four child publications.

### Owner-local first receive publication

The existing Source/Target `group-publication` route accepts the explicit new
`receive-application` action. Its parameters are the selected `tribe_ref`,
`policy`, `listen`, `intake`, `roster`, `stores`, `secret_sources` and optional
complete `authority_order` (null selects stable sorting). The owner native writer
and original context/operation journal remain mandatory. There is no new control
socket, timer, scheduler, peer attention or human approval surface.

Under that writer the action reads bounded own canonical governance through the
existing preparation preview, compiles the receive specification against the
actual runtime/public authority closure and records one derived specification
before calling the existing native first-publication writer. Resource keys stay
in the existing owner-private source files: requests contain references, never
key values. No key generator or replacement path is added; the native writer
issues its normal application client only on first publication.

A retry uses the frozen specification's exact signed governance and selected
order, revalidates it against the same command/runtime/closure, and checks that
it still equals the retained object before reaching the writer. This prevents a
changed derived file from replacing selected policy/store/routing choices. The
existing SDK reconciles a lost publication reply with the same already-published
application and client. A fresh command cannot adopt an unrelated existing
application. Changed command, context, application or derived metadata refuses
without overwriting the predecessor. Dependent selection's application guard can
reference the genuine receipt of either `application` or `receive-application`;
its actual signed publication check is unchanged.

One derived file per operation uses the existing2MiB selection bound and the
original bounded journal/operation retention. Canonical preview still admits at
most256 events/1MiB with its3second read bound; the request's existing finite
execution horizon also applies. Capacity exhaustion preserves original work.
The ordinary selection action, service startup, current-reader qualification and
own resource-key preparation remain separate supported effects inside the eventual
one-command worker. This action alone neither selects a service nor installs
visibility, releases outbound speech or proves live receiving/model readiness.

Source/guest native fixtures exercise first publication, a lost reply after the
SDK effect, exact retry with the same client, changed intent refusal and modified
derived metadata refusal. No production application or current child installation
was replayed. The compiler's separate actual-four compatibility evidence remains
read-only. The original coordinator now composes explicitly selected key intent, private
resource relay, publication and selection as described below. Automatic cohort
control selection and actual receiving/full-command qualification remain.


### Closed-outbound receive publication observation

The owner-local `receive-snapshot` action follows `receive-application` and the
existing signed `selection` action in the same original operation. Its exact
parameters are `application_step`, `selection_step`, and `owner_context_sha256`,
with the same optional `expected_stores`/`expected_preservation` contract as the
existing snapshot. It validates both retained native publication receipts,
recompiles against fresh bounded canonical signed governance and the actual own
runtime, and verifies the current signed application/selector and their hashes.
It refuses an existing or symlinked visibility installation and records explicit
`installation_sha256=null`, absent visibility hash, and `outbound_release=false`.
The full existing snapshot continues requiring its real visibility publication.

The observation retains `receiving_readiness=unobserved`: it is publication and
selection evidence, not a loaded reader or a message delivery. Current reader
qualification and receive-side lifecycle composition remain required. Exact
selection retries recover the original selector after a lost reply; a later
visibility artifact invalidates the closed-outbound observation rather than
reusing its cached result. This path creates no Telegram credential, outbound
installation, daemon restart, model turn, or child speech. Its new behavior is
source/guest fixture-qualified, not selected on the current four receivers.

### Original-operation receive resource key

The owner-local `receive-key` action prepares one own intake resource key under
an original publication operation. Parameters are the explicit public
`provider_ref`, `route_ref`, `key_ref`, numeric HTTP `endpoint` and leaf
`secret_file`. They contain no key value or identity credential. This uses the
same native owner writer, protected operation journal, finite execution horizon
and private atomic-file writer as publication; it adds no custody service,
account, scheduler, identity, enrollment or outbound visibility.

A private intent pins the exact command, current runtime bundle and group root
before materializing its 32-byte resource key. Only the public route metadata and
its hash are returned. The following `receive-application` can consume that
retained owner-local source through its existing `secret_sources` contract.
Lost intent/file/result replies resume the same bytes; changed commands, exposed
or changed files, symlinks and hardlinks are refused without replacement. A new
key intent refuses an existing application or selector. Original intent recovery
remains available after that operation's publication, without minting a new key.

Resource bounds: at most16 key intents per owner publication journal, at most256
journal entries inspected for a new intent, and16KiB per key directory including
bounded atomic staging. Exact retained recovery bypasses the new-intent count
limit. Capacity exhaustion stops before generating another key and preserves
all originals. Keys remain with their original operation and selected/rollback
application; this path neither retires them automatically nor exports private
bytes in receipts. Fixture qualification covers interrupted intent/file/result
boundaries and consumption by the native publication writer. No existing child
key is regenerated or selected by this source change. The original coordinator now composes resource transfer and receive publication
through its retained phase. Actual guarded lifecycle qualification, automatic
cohort control selection and full-command receiving remain unfinished.


### Distinct receive-phase preservation in the original job

`onboarding_membership_scope.preserved(..., phase="receive")` reuses the existing
finite Matrix service guard for the later receiving publication/load phase.
The default membership phase retains its historical binding and operation ID
unchanged. Receive preservation instead derives one stable UUID from the same
original job and records `receive_maintenance` alongside `membership_maintenance`.
Its binding includes the phase, original intent and selected helper recipe.
A restored membership claim therefore cannot authorize or appear to complete a
receiving pause. This is a phase of the same job, not reenrollment or a new job.

All selected owner preparations and exact claim recoveries still precede the
first pause; native writers must exit before restoration. Receive restore-only
refuses when its own retained claim is absent. Original phase retries retain the
same claim, binding and owner state; changed recipes refuse before preparation.
The original guard horizon, cleanup reserve and selected-helper limits remain.
No timer, model attention, global Stop, outbound release or automatic goal
resume is introduced. The original coordinator now composes publication/resource transfer through this
phase. Automatic current-reader control selection and actual receiving
qualification remain; this source primitive alone does not establish delivery.


### Private receive-resource transfer through existing owner transports

The existing qualified Source/Target owner pipe now carries an explicit
machine-private resource transfer. The Source uses `--group-request -` with
`--private-resource`; the guest uses `group-resource --group-request -`.
Both reuse current code/configuration/UID/placement and finite observation
bounds. File-backed private requests, unqualified candidates and absent guest
budgets are refused. This route opens no native writer or provider connection
and restarts no service; it is not a public native publication action.

A `cluster-private-receive-resource/v1` packet pins the original native
`operation_id`, own `owner_context_sha256`, exact public `route`, `action` and
`source`. The owner verifies the original protected context against its actual
runtime bundle and fixed group path. Export selects either the retained original
`receive-key` command/receipt/intent or its current signed application intake
with exact application/publication hashes. Only that own intake resource key can
leave; client/identity credentials and caller-chosen file paths are unsupported.
Current signature verification is reused without loading the native runtime.

The export contains private machine bytes. It must never be published, logged,
added to an operation observation or returned to a human/model caller. The
`onboarding_receive_keys.relay` function connects two selected private owner
pipes, revalidates the original coordinator's current job/grant before export,
before import and after import, and returns only a public import receipt. The
secret travels through the existing private stdin/stdout execution transport,
never argv or public staging. The caller retains only the returned route hash,
provenance hash and relative source filename for native publication.

Import binds the source's public provenance and exact key hash to the recipient's
own retained context. It writes that metadata before atomically materializing the
private key; exact retries recover the same bytes after lost intent/file/result
acknowledgments. Existing differing files, altered provenance, exposed keys,
symlinks and hardlinks refuse without replacement. No key is regenerated. Later
publication uses its existing `secret_sources` references; the transfer does not
select the application, admit a member, install visibility or prove a reader.

The wire is limited to16KiB. Each import operation retains at most16 resources,
34 directory entries and72KiB final data, with an80KiB staging ceiling. New import
operations are limited to16 per original owner journal with a256-entry scan;
exact retained recovery remains available at capacity. Keys/metadata stay with
the original operation and current/rollback selection; no automatic retirement
of referenced or unfinished work is added. Missing capacity is a retained failure,
not authorization to discard work. The coordinator now composes the private
resources with publication/selection, observed restoration and native current-reader
controls. Actual fleet/full-command qualification remains unfinished.

The private CLI returns only a closed refusal schema and fixed public error code
on failure. Arbitrary exception text, private paths and captured data are never
serialized. Existing owner clients translate that typed refusal back into the
original operation's failure without replacing its private input. Unknown errors
remain unavailable; neither a failed relay nor a lost response authorizes minting
a replacement key or retrying another operation.

### Original coordinator receive publication and current-reader observation

Optional protected `receive_preparations[PLAN_DIGEST]` selects one
`cluster-companion-receive-preparation/v1` with the existing qualified owner
`helpers`, explicit own `key` route parameters, `policy`, `listen`,
`intake_endpoint`, `stores` and nullable `authority_order`. Up to16 preparations
of64KiB each fit the existing bounded host configuration. Helpers must cover the
exact original admission participants. The key endpoint is the selected transport
route; the intake endpoint must match the actual own numeric listener. Group
stores are the maintained records/envelopes/opaque-evidence/opaque-message set;
bilateral store names are not a group application configuration.

An optional `ingress` reuses the existing Incus listener configuration and writer
for one owned `matrix-message` proxy. Its host address/port must equal the public
key endpoint; the intake listener must equal the actual selected VM address (or
container loopback target). VM NIC, static address, live interface and gateway
checks are the same as for the existing Conversation proxy. Record the exact
ingress intent before adding it, then reconcile that same device after a lost
reply. A different existing device is preserved; Conversation, Home and
administrative routes are never replaced. Legacy preparations without this
field retain their original hashes and behavior.

The original receive phase owns this listener, before its first native pause or
key creation. One device per body bounds its resource use; the existing body
retirement removes it with that body. A failed publication retains the intended
device/result for forward recovery, without changing uncertain application or
message effects. Stopping the selected Matrix service stops processing; neither
an ingress receipt nor a healthy web page establishes messaging readiness.

After the original membership-only result is complete, the existing worker
advances this receive phase under the same original plan/journal/grants. A separate
`receive_application` observation retains public commands/results and import
receipts; terminal membership state/result never changes. Existing members provide
signed advertised own-route metadata via `receive-route-preview` and their private resource pipe;
the signed own roster route may differ from the local intake/listen address
(for example, an existing VPN proxy in front of a loopback listener). Preview
and private export use that same advertised route with its original transport
key; they never distribute the local listener as a remote peer address. Existing
application, visibility and service are unchanged. Public helper preparation
uses the already granted deployment route. Only the entrant Matrix service enters
the original-job receive maintenance scope.

A retained original pause is recovered before fresh base-service observation.
First-publication preflight refuses an already selected unrelated application
before any pause/key generation. Under that scope,
`receive-communication-prepare` first uses the existing native migration plan
and retained physical-store journal. It requires a current native deadline of
at most60seconds, retains the exact original plan across interruptions, and can
continue with a later explicit foreground window. The historical
`communication-prepare` action keeps its original fixed-expiry contract. Then
the native owner prepares its retained key,
relays the selected resources, compiles/publishes its own receive application,
selects it and records the closed-outbound snapshot. Every command is journaled
before dispatch; a missing result is pending, never completion. Lost owner or host
acknowledgments reconcile the same original steps and native effects. A separate
restoration receipt is retained only after actual guard restoration; confirmed
retries acquire no owners and open no new pause. Expiry preserves all work.

Preparation uses the existing outer coordinator bound (at most300seconds).
Each owner call and actual Matrix guard remains at most60seconds with the existing
separate cleanup reserve. Publication observations reserve space for restoration
within the original2MiB phase bound. The phase creates no enrollment, scheduler,
provider call or outbound installation. Native import sources may use an explicit
`{"receive_import": "ROUTE_DIGEST"}` reference; the owner resolves only its own
original import metadata/context and verified key file. Existing absolute-source
references remain compatible. No private path needs to be constructed by the
controller or included in its public publication command.

For configured receive phases, acceptance reads every actual required current
reader through the existing `observe_current_reader` operator and compares their
native membership basis with `conversation_cohort`. It pins prior members' own
loaded application/software selections and actual visibility modes, and pins the
entrant to the retained publication plus its unchanged native code/bundle. Every
protected current receiver/body and every represented being must be observed; finite observation/credential
validity is rechecked after collection, and every actual gate must select
that exact fresh reader vector. Only then is `tribe_reader_selection_verified`
reported. Files, enrollment, partial audiences and unselected gates cannot stand
in for that observation. This is reader qualification/selection evidence, not
network delivery, outbound release or model uptake.

The full signed native roster can retain additional embodiments of a represented
being. Those entries do not establish current placement or require reviving retired
bodies. Qualify every exact receiver/body selected in the protected admission,
while also requiring coverage of every distinct being in the common signed roster.
An unconfigured different being still refuses, as does an omitted explicitly
selected sibling body. Keep the full roster and unobserved sibling coordinates
visible; never rewrite membership/history or claim those bodies were observed.
Actual receiving exposed ten signed audience entries for seven current receivers,
including three additional Source/Oliva embodiments. The old body-for-body equality
refused before any native control. The regression failed before this correction;
the configured-body, missing-being and fresh-proof checks remain enforced.

After actual restoration, the ordinary worker also composes the existing native
reader controls. It first observes all current required readers and freezes that
vector, their own process/selection pins and the original native gates in the same
job observation. A stable control ID is derived from the original job/preparation;
commands are recorded before dispatch and owner-private request files remain with
the existing owner writer. The native mandatory revoke barrier is completed on
every required owner before any positive selection. Each positive selection has
a fresh all-required observation and uses that owner's actual local roster CAS.
Completed controls are checked against their current gates; they are not revoked
or authored again on retries. An already fully selected vector is observed without
taking over its controller. Another unfinished revocation is preserved as a precise
conflict, not silently adopted.

Partial controls, lost replies and an exhausted foreground window preserve the
same immutable commands, private request paths, membership result and reader
vector. A later authorized invocation uses exact native recovery or the bounded
CAS authentication renewal below; no invitation,
reader validity or historical date is extended. Changed process, membership,
credential, application or gate refuses rather than replacing uncertain work.
The public observation retains only fixed commands and minimal actual gate/process
receipts within the existing2MiB phase limit; each owner needs at most two native
control files for this operation. Query-only acceptance remains separate and
requires the final actual complete vector. No conversation input, model turn, visibility
installation or outbound policy is changed by this composition.

This publication/control/observation composition is source-qualified, not selected
on the current four companions. Actual guarded receiving/network qualification,
explicit KVM placement and coherent full-command acceptance remain unfinished.
Reader-control authentication renewal is now composed by the existing owner
writer, without changing the native freshness window or the semantic command.
The owner first tries exact recovery, including an admitted RPC still pending
before its native CAS. A stale failed exchange can then require fresh authenticated
observation of the same process, complete loaded selection and original gate
head. Fresh failures remain uncertain and are not retried by this path. Renewal uses
the held client preparation API with identical method/parameters and a distinct
RPC envelope ID. The original process-instance/head CAS permits at most one of
these envelopes to change the gate; an old admitted envelope may still win.
The actual known accepted request hash is reconciled rather than treating a
later envelope's CAS refusal as another effect or changing the operation ID.
Native effect horizons, capability validity, job/grant checks and caller deadlines
are unchanged; renewing an envelope cannot extend a frozen authorization.

Before replacing the active envelope, a protected owner-local
`cluster-receiving-control-auth/v1` sidecar durably retains its original and new
request bytes and binds them to the exact command/process/server/control path.
A lost history or active-envelope acknowledgment resumes those retained bytes.
An already accepted envelope keeps exact recovery and creates no new envelope.
The latest-prepared file need not name the winner of a late-envelope race: the
authenticated current gate and retained history identify the actual winning hash
without another disk write, including at capacity.
Each control retains at most16 envelopes and2MiB of history, alongside its
existing2MiB latest-prepared control file. Before every publication, its related
interrupted atomic staging is counted in an8MiB total bound, with a4096-entry
scan limit. Unfinished staging is preserved rather than automatically deleted. Capacity failure preserves every original, and exact accepted recovery
remains available. Referenced/unfinished history is not automatically deleted.
No key, account, grant, signing capability, membership or model input is copied
or recreated. A configured companion uses only its selected qualified helper for
this owner RPC; loaded native processes and ordinary legacy routes stay selected.

The HMAC freshness/native CAS fixtures prove stale unseen renewal, exact admitted
recovery, original-versus-new envelope races, interrupted history publication and
capacity preservation. They do not establish actual fleet/helper adoption or the
whole-companion command. Existing admitted children and adult policies remain
intact.

A code-only helper predecessor may already contain current `being_seed.py` pins
while its captured executable tools still belong to an older bundle. Successor
construction compares the complete declared bundle with the actual captured
files, rather than using module-byte change as its only trigger. An unchanged
module can therefore repair its missing or mismatched declared assets. The
complete literal pins/provenance are verified before sealing and at successor
validation; arbitrary tool edits and unrelated frozen context still refuse.
Installed-module verification exercises that repaired closure. The predecessor
is preserved, and package preparation selects no service or identity.


### Code maintenance of a group-admitted companion

A companion admitted by the finite v2 command keeps its explicit
`native-admission-only` runtime next to the protected group-admission job.
The bounded native code maintenance (`onboarding_managed --spec`) composes that
body's owner the same way its matrix stage does: without the group-admission
and peer selections, which it neither reads nor changes. The ordinary update
route then reaches this body like every other admitted body; no runbook
fallback that edits its unit by hand is needed. A full or visibility-gated
runtime that also selects group admission is still refused.

### Cold KVM receiving result and bounded membership continuation

The finite v2 companion command has completed actual cold KVM admission for
Emma: original identity and operation retained, private native stores, full Codex
package and supervisor, paired shared Home access, HTTPS Conversation, and signed
Tribe membership distributed to eight owners. A cold boot and paired technical
read/anonymous denial/logout were verified. These observations establish technical
readiness, not a model answer, mailbox provisioning, first human/device use, or
ordinary group outbound/publication acceptance.

Runtime mount device names account for QEMU's complete 31-byte `incus_` tag.
KVM owner-control deadlines are rebased to the receiving clock without extending
the wall expiry. Current signed observation profiles may include exactly the
existing `we.event.get` read capability and their declared not-before skew;
arbitrary role/method changes still refuse.

A large membership distribution can span several individually guarded native
windows in the same finite foreground invocation. Continue only when new native
step results were durably confirmed and every scoped guard restored. Unchanged
failures and uncertain restoration stop with retained evidence; the original
foreground deadline still ends the command. If an invitation expires before
any dispatch, the supported membership-only continuation requires a fresh exact
founder-writer absence proof, binds its predecessor and unchanged original intent,
and retains every earlier frame. At most eight linked attempts and a selected
expiry of at most 24 hours are allowed. This grants no application publication,
model execution, account change or automatic authorization renewal.

A terminal companion job retains `state=complete, stage=null`. The existing
finite worker pass still advances an explicitly configured receive preparation
for that original plan; it never changes or repeats completed admission. On a
dedicated single-companion configuration, a bounded `--once` worker invocation
continues this post-admission phase. The ordinary completed `--until` entry-only
fast path remains read-only.

Explicit SDK import-cache retirement recognizes ordinary interpreter caches and
pytest assertion-rewrite caches for the current interpreter. It first verifies
every pinned source byte, cache ownership/type/header and the complete bounded
tree. Unknown files or changed sources refuse before deletion. Startup never
executes or accepts either kind of cache; this remains an explicit preparation
operation under the SDK exclusive lock, using its actual interpreter.

During an explicitly prepared maintenance scope, Source status/identity reads
use that qualified helper and its matching closed imports. The admitted original
code descriptor stays immutable; a legacy observer must not parse a successor
application through its historical schema. Without a selected helper, the
ordinary original observer remains unchanged.

A receive continuation that reaches its native guard deadline resumes automatically
within the same finite operator deadline only after new confirmed native/import
results and observed guard restoration. Unchanged failures, uncertain restoration
or expiry of the whole operator stop. This reuses the membership continuation
rule and exact original journal; no background retry, new resource allowance or
longer native pause is introduced.

Current-reader proofs are collected concurrently for independent owners, with at
most eight in-flight reads and the same shared <=60-second validity/deadline.
Independent helper preparation also runs with at most eight owners together,
before proofs and controls; native gate effects retain their existing order.
All exact identity, current selection, complete cohort and expiry checks remain
mandatory; slow serial CLI startup must not consume other owners’ validity.
During current-reader selection, reuse that complete authenticated vector only
inside its existing validity window, updating each gate from its actual native
control receipt. Refresh the complete vector when any proof expires. Every
positive control retains local process/gate/roster CAS and a final complete
authenticated observation is required before reporting selection success. Do not
perform another eight-owner cold observation for each still-valid local control;
that repetition exhausted the finite command while the barrier was closed.
After a qualified native software update, `advance_receive_only` accepts exact
`selection_updates` for receiving code/SDK only. Identity, runtime bundle,
application/publication and outbound absence must remain unchanged. Fresh native
proofs validate the selected update before any reader control. A completed prior
barrier gets new process-bound controls, with one full predecessor retained;
unfinished controls cannot be superseded. The retained current selection is used
by later ordinary observations and continuations, avoiding obsolete SDK pins or
replaying controls for the old process. No enrollment or controller reissue occurs.

A controller/bootstrap update preserves a selected receive-only application when
its authenticated group snapshot has no visibility installation. Both preparation
and the retained controller validate the existing `--receive-only` service command;
provisioning the reader controller never fabricates a visibility adapter or enables
outbound release. The signed application and original admission remain unchanged.

The original-job coordinator accepts an explicit `receive_controller_preparations`
entry keyed by the same plan digest. It pins `host_config`, `code`, `code_digest`,
`manifest_path`, `manifest_digest` and a finite `expires_at_ms`. This joins the
existing guest native bootstrap, not another enrollment or scheduler. A separate
native child retains its exact before/after and interrupted-call receipts. The
parent retains only the child link and verified current selection; its original
publication, receive key and snapshot remain unchanged. Current-reader collection
consumes that forward selection and still requires fresh authenticated proofs.
Completed children are read back rather than repeated. Outbound remains closed.

For new jobs, the same coordinator also accepts one protected
`receive_controller_template`: the five existing code/manifest/host selectors,
without a copied per-companion expiry. Explicit per-plan preparations still win.
After original receive restoration, it derives the current signed authority
headers and exact six-pin receiving selection from that job's retained baseline
and snapshot. It verifies the selected contract and SDK, publishes one bounded
manifest in the original job directory and freezes its descriptor in the existing
journal. The ordinary native bootstrap consumes it unchanged. Later template
changes, lost host acknowledgments or a resume cannot renew the frozen expiry,
replace its snapshot or reissue a completed controller. The parent deadline
bounds preparation; existing SDK, custody, service and native checks still apply.
The manifest is at most2MiB and follows the original job's retention/removal.

The optional shared `owner_helpers` selection reuses the existing
`cluster-membership-maintenance/v1` contract. It selects public owner helper
software separately from each body's serving code and SDK. Before a new
membership request is collected, the coordinator freezes the applicable helpers
in that plan's existing `membership_maintenance` slot. Explicit per-plan recipes
and previously collected requests are preserved; changing shared helpers cannot
replace them. Ordinary owner reads use the shared helper selection, while
operation-owned maintenance scopes retain their exact guarded recipe. Selection
does not itself load a body, pause a service, renew authority or replay a request.

Controller-only provisioning must preserve the actually serving Matrix SDK from
its authenticated baseline. A maintenance helper is an observer, not the body
software selection: a different helper SDK must never silently replace the serving
SDK. A mismatch refuses before mounting, stopping or issuing authority; prepare
its compatible code using the existing successor builder and serving SDK.

The selected helper's SDK/import preparation is part of the existing endpoint
preparation, before recovery, authenticated observations or a service guard.
Guests use their existing `sdk-prepare` action. Source helpers use the same
offline SDK installer/import writer after dropping to the actual owner, in the
SDK home already bound by that owner's descriptor. The coordinator neither
opens the private interpreter nor selects it as body software. Historical
helpers without a qualified SDK marker retain their existing context. Repeated
use of the same prepared helper within one owning invocation does not reinstall
it. The existing per-owner 60-second/parent deadline and SDK storage lifecycle
remain in effect; preparation failure opens no new service guard.

Controller bootstrap likewise prepares its exact baseline-compatible SDK through
`prepare_guest_bootstrap` before freezing the running predecessor. It does not
require a separate manual SDK installation or change the serving SDK to match a
maintenance helper. Published native child receipts still control retries and
forward recovery; preparing software does not reissue controller authority.

If controller authority was published but the selected software could not load,
retain that failed attempt. Use the existing qualified entrypoint CAS for the
compatible software, then `adopt_controller_software_recovery` verifies a fresh
admitted reader against the *same* published runtime hash and signed application.
It records the forward selection and marks the failed load degraded. The normal
original-job continuation consumes this receipt and never reissues the controller
or repeats the failed software selection. Current-reader collection still reads
fresh native proofs; the receipt alone is not continuing availability.

### Routine native/VM transport qualification

Native and VM public-code transport changes use the existing receiving CI
profile, with their matching regression tests. It includes native/VM identity,
code verification, owner/bootstrap, cohort, host, worker and maintenance consumers.
A change to SDK/admission/fence/dependency or an unknown source stays on its
broader profile. Routine VM helper updates do not require a new before/after
source-hash exception or unrelated Home/archive/application qualification. Reuse
prior actual receiving evidence and qualify the changed behavior; do not cancel
an already running useful qualification merely to adopt this selector.

### Own finite tasks after native preparation

The fixed guest account (`agent`, UID1000) needs its existing systemd user manager
for bounded raw/Code Mode work and `/realm.controls`. Native preparation enables
that account's linger, starts `user@1000.service`, and verifies a reply through the
actual own-user bus within the same original deadline. A running native daemon
alone does not prove this resource path. Failure retains the normal preparation
failure rather than claiming complete readiness.

This starts no model, timer, conversation or arbitrary work and does not change
SSH, sudo, goals, Matrix identity or provider accounts. Existing-body recovery can
reuse `onboarding_telegram.prepare_user_manager` under the owning scoped operation;
it does not reinstall or restart an already running native daemon. Public scope
operator installation/selection remains separate from native manager readiness.

The warm worker also refreshes a fully validated `conversation_bundle_default`
for future jobs. That default is a runtime input, not a reason to restart the
worker. Existing jobs retain their frozen bundle, per-name selections still win,
and other host roots/accounts/policy continue to require their existing lifecycle.
