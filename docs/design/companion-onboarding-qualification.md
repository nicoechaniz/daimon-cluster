# Companion onboarding from an empty host

Being identity, pairing, private memory, Home ownership, and Tribe authority
stay with their existing holders. A Cluster operation transports and verifies
their decisions. Its fixture signing material is isolated from real rosters,
accounts, and Home grants.

## Operator contract

Resolve one protected plan for the new being name, human and being references,
placement, resource budget, harness and provider account reference. The private
selection names one of two placement modes behind
`clusterctl.onboarding_worker --until NAME`.

- **Pool VM (default).** Resolve eligible hosts from the authorized Cluster
  inventory. Check current allocatable CPU, memory and storage headroom, the
  matching image, local provisioning authority and network readiness. Reserve
  capacity with the same operation ID before allocation and pin the chosen host
  across retries. Rank eligible hosts by available capacity with a stable
  tie-break. If capacity is unavailable, report the measured shortage before
  creating anything. Renting a server and enrolling it into the pool is a
  separate operator action. Enrollment verifies the host, Incus and KVM,
  published image, quotas, network and operator authorization, then registers
  it for ordinary placement.
- **Bring an existing VPS.** Use the participant's authorized SSH reference and
  pinned host key. Verify the existing machine, access scope, resources and
  compatible OS, then install the same published native release on that host.
  The operation owns only the installed companion services and its own files.
  Provider acquisition and cancellation stay with the VPS holder. The current
  remote Incus transport is for an Incus host; an ordinary SSH VPS still needs
  a cold native installation adapter.

Freeze the resolved plan and release pins per job. Keep provider account
selection for the harness distinct from deployment placement.

1. **Preflight.** Resolve the capacity, signed release closure, native runtime,
   Home services, access and conversation settings. Use one prepared release per
   supported hardware/harness profile. Record unsupported or missing selections
   before any charge or identity effect.
2. **Provision and install.** Reconcile a retained provider request before
   retrying it. Verify the assigned instance and host, quotas and native owner;
   install the pinned release and its private stores. Use the existing Incus
   host implementation for KVM and its native controls for readback. A VPS
   adapter needs equivalent allocation and readback semantics.
3. **Identity and admission.** Keep pairing consent, holder-owned key material
   or proofs, and any provider device authorization in their own waits. Submit
   the original signed being/body intent and selected Tribe references through
   one bounded Matrix stage, using the existing group coordinator. The stage
   returns confirmed receipts, a precise signer/expiry wait, or retained
   uncertainty. Verify the resulting signed membership for each selected
   Tribe. Body addition and retirement use their existing distinct intents.
   Under the current operator policy, the designated founder is the sole
   approver for onboarding a new being. A verified approval bound to the
   original intent is sufficient. The signed proof of that approval and
   the receiving membership receipts remain part of the Matrix stage.
   Matrix owns verification of that policy. Cluster records the request, wait
   and confirmed observation separately, so a future decision changes the stage
   implementation without changing placement or identity ownership.
4. **Native and Home services.** Check the memory store, Gateway and native
   control identity, signed group reader, and the owner-authenticated
   Conversation. Verify Home access and its selected publisher broker and
   backend service independently. Record which publications are authorized
   separately from the person's ability to log in.
5. **Acceptance.** Verify the cold-installed owner views, unauthorized-access
   denial and the intended provider/simulator response on the actual
   Conversation path. Report the resulting technical state and outstanding
   person/device checks separately.

Reuse the job's locked intent, per-stage operation IDs and receipts after
timeout or process loss. Verify live placement and custody before repeating a
substep. Resume only when absence or completion is established, and retain
uncertain external effects. Roll back an operation-owned disposable resource
using its verified ownership and scope. Once an identity, externally held
signature or accepted membership exists, recover or retire it through its owner
contract. Keep approval and release evidence; never substitute a newly invented
being, user, account or grant for a failed retry.

## Disposable qualification

Use one synthetic plan and a dedicated Incus project with private profiles and
volumes, an empty default profile and an inherited, pinned local VM image. The
environment qualification command exercises the exact environment stage via
`HostBackend`; its case carries no network device, real account or authority.

```sh
incus --force-local project create "$fixture_project" \
    -c features.images=false -c features.profiles=true -c features.storage.volumes=true
python3 -m tools.qualify_companion_kvm --project "$fixture_project" \
    --pool "$fixture_pool" --image "$image_fingerprint" \
    --state "$fixture_state" --timeout 180
```

Repeat with the same inputs to observe the existing environment. Use
`--cleanup` with those same inputs for the bounded, marked disposable guest and
volume. The operation preserves its private elapsed-time receipt. Retire the
empty disposable project through Incus after verifying the cleanup.

This stage proves a cold VM, its pinned image and native agent, and its selected
volume. The complete disposable acceptance run still needs an isolated founder signer, synthetic pairing and account selection, and a disposable Home,
publisher, backend and Conversation service. Connect their actual APIs to the
ordinary finite worker. Capture monotonic elapsed time per stage, hands-on time, and waits for consent
separately. Report admission elapsed time and signing wait as distinct fields. Include one deliberate interruption with the
same operation IDs on resume, then verify that the fixture's authorized
resources retire cleanly. An environment receipt alone is partial acceptance.

## Synthetic end-to-end run

`python3 -m tools.qualify_onboarding_e2e` drives one disposable v2 job through
every conversation stage with the ordinary finite worker (`Worker.until`, the
job store, per-stage operation IDs and the retained foreground deadline). Each
stage owner is a file-backed fixture in a new private state directory: an
isolated Ed25519 founder signer, synthetic pairing and provider account, Home,
publisher broker, backend service, Conversation route with a simulator
provider, and Matrix group membership. It reads no real roster, account, Home,
body or host, and the job name always starts with `qualify-e2e-`.

Each worker invocation is a child process. A consent wait is a terminal
`waiting` outcome; a synthetic founder or paired human answers the exact
pending intent and the same command continues the same job. One child is killed
with SIGKILL inside the selected stage (`--interrupt STAGE`, `--interrupt-at
before|after` the effect); the resumed run must keep every operation ID and apply
each effect once. Afterwards each fixture-owned resource retires through its
owner contract (signed retirement intents for identity and membership), the
grant is revoked, absence is verified and pre-existing foreign records stay
byte-identical.

The receipt reports, per stage, observe/dispatch counts, active and span time
and consent wait; per consent, wait and hands-on time; admission elapsed time
and signing wait as distinct fields; the interruption and resume; and
retirement. `--consent-delay SECONDS` simulates a human response time.

This run qualifies orchestration, waits, resume and retirement semantics only.
It does not establish a cold VM or Incus placement, a real Home/Conversation
deployment, a provider login, a real Matrix roster or a person's device
acceptance. Those still need the actual stage adapters on a disposable host with
an isolated Incus project, and their timings must come from that run.

## Actual Incus stages

With `--incus-project`, the same run executes the environment, context and
memory stages through the ordinary `HostBackend` adapters in an operator-created
`qualify-*` project. `--test-identity` adds the actual identity stage,
`--home-release` a disposable Home for the conversation stage and
`--test-matrix` the actual matrix stage and `--test-exchange` one tribe message
each way through membership v2 home mailboxes (see below). Access and the
Conversation route and provider keep their synthetic owners.

```sh
incus storage create "$pool" btrfs size=45GiB
incus project create "$project" -c restricted=true -c restricted.devices.disk=allow \
    -c features.images=false -c features.profiles=true -c features.storage.volumes=true \
    -c limits.instances=2 -c limits.cpu=4 -c limits.memory=6GiB -c limits.disk=45GiB
python3 -m tools.qualify_guest_packages --guest-status "$image_dpkg_status" \
    --output "$packages" python3-venv rsync git nodejs
sudo python3 -m tools.qualify_onboarding_e2e --incus-project "$project" --pool "$pool" \
    --image "$vm_image_fingerprint" --code "$sealed_code" --release-digest "$release_digest" \
    --guest-packages "$packages/manifest.json" --guest-packages-sha256 "$manifest_sha256" \
    --test-identity --home-release "$home_tar" --home-release-sha256 "$home_sha256" \
    --interrupt identity --interrupt-at after --consent-delay 5
```

The project must be restricted, image-inheriting and have an empty default
profile; the tool refuses anything else. Code mounts use `shift`, which Incus
refuses under `restricted.devices.disk.paths`, so that key stays unset. The plan
selects the deployed resource profile (8 GiB root, 22 GiB Home, 4 GiB cold,
2 CPU, 4 GiB), which fits the 45 GiB project disk limit including the VM state
volume. Check at least 10 GiB of available host memory and 50 GiB of free disk
before creating the pool.

The operator builds the receiving code with `tools.build_onboarding_code`,
including the pinned Matrix wheelhouse from `tools.build_onboarding_sdk`
(`--sdk`), so that the context stage installs the SDK venv offline in the guest.
The guest verifies the release as root-owned, so the worker runs as root and the
sealed tree is owned by root (the release digest does not depend on the owner).
The tool creates one fresh empty-history seed and captures it.

Every instance and volume the run creates carries the disposable marker. The VM
and its two volumes always retire, also after a failed run, and absence is read
back. Delete the project, the dedicated pool and its cached image volume
afterwards.

### Offline guest packages

The guest has no network device, so the bundle's `apt-get` step cannot run, and
the pinned Debian 13 VM image lacks `python3-venv` (needed for the SDK venv),
`rsync` (native state placement), `git` and `nodejs`.
`tools.qualify_guest_packages` reads the image's own `/var/lib/dpkg/status`
(from one disposable probe guest), lets apt resolve the missing closure against
it from the host's signed Debian sources, downloads exactly those versions and
writes a manifest pinning each `.deb` by SHA-256 (29 packages for these four).
`--guest-packages` verifies the manifest pin and every file on the host, pushes
them, verifies them again in the guest and installs them with `dpkg -i` only when
a requested package is missing. This is a qualification stand-in for the
dependency step, not a stage adapter.

### Actual identity with isolated test custody

`--test-identity` runs the ordinary identity stage (`HostBackend._identity`)
with a second `HostBackend` whose intake, review projection and custody paths all
resolve inside the run's private state (a path that resolves outside it is
refused). Each run creates its own test Source binding (marked `test`), an
instruction signed by the run's test founder key and a custody policy pinning
both. The worker publishes the exact review; the paired human approves it
through `onboarding_consent.submit`; after the founder's signed approval the
operator issues the grant through `CustodyPolicy.issue`. The stage then runs the
native `FirstCustody` genesis (root and recovery holders, intent, shares,
aggregate, backup and restore witness) and the guest target enrollment
(prepare, Root activation, credential response and apply) unchanged. No host
configuration, real custody directory or real grant is read. Retirement signs
the identity retirement intent, revokes the test grant and policy and removes the
run's test custody.

### Disposable Home

`--home-release` selects a pinned archive of `AlterMundi/daimon-home`
(`git archive <commit> daimon_home`, pinned by SHA-256). The conversation stage
unpacks it in the guest, runs Home's own onboarding adapter (`prepare`, then
`verify`) as the body's service user with pair references taken from the
identity stage's native, signature-verified coordinates, serves the DAC on the
guest's loopback through a transient systemd unit and publishes one note through
Home's own MCP publisher with the daimon's credential. The human then reads it
back with the exact author (`being_ref`) and edition; anonymous and unbound
credentials are refused. The two bearer credentials are generated per run, kept
in the run's private state and reach the guest only on stdin and an inherited
descriptor. Retirement stops the unit, removes the guest's Home state and
release, and reads back their absence. The Conversation route and its simulator
provider remain synthetic.


### Actual Matrix admission and test-tribe membership

`--test-matrix` (with `--test-identity`, run as root) replaces the synthetic
matrix owner with the ordinary `HostBackend._companion_matrix`: the managed
`native-admission-only` runtime and the group coordinator's membership-only
transaction, driven by the worker's `advance_group_admission` hook. Everything
it needs is created by `tools.qualify_onboarding_matrix` for the run only:

- **Test founder body.** A second disposable VM in the same project (8 GiB root,
  6 GiB Home, 2 GiB cold, 4 GiB RAM) is taken through the ordinary environment,
  context, memory and identity stages with the run's isolated test custody. Its
  own native runtime then declares one test tribe (`tribe.declare`, policy
  `dm:tribe-policy:v1:disposable-qualification`) under its native writer.
- **Test admission authority.** Fresh authority and registrar keys in the run's
  private state; `AdmissionTCPServer` listens on the run bridge address only.
- **VM relay.** Incus 6.0 refuses managed bridge networks in non-default
  projects (OVN only), so no Incus network object is created anywhere. The run
  creates one host bridge (`qe2e<hex>`, a /29 of the benchmarking range) and an nftables table
  `inet qualify_e2e` *before* the bridge: input from the bridge is dropped
  except the authority port, nothing is forwarded on or off it. Only the
  project's two VMs get a bridged NIC (the project keeps `features.networks`
  with no networks and needs `restricted.devices.nic=allow`). Each guest gets a
  networkd-managed static address, and the maintained `vm_relay` (loopback
  systemd-socket-proxyd) carries the signed admission protocol.
- **Group policy.** Both bodies are guest owners; one `membership_preparations`
  template for the entrant names the test founder. The owners run a qualified
  SDK successor of the sealed release (`--matrix-candidate`): it is placed in
  each body and `sdk-prepare` derives its closed imports, as a deployed body's
  runtime selection does. The entrant's matrix backend selects the same
  successor as its runtime.

The coordinator collects both owners' public previews, binds the request,
and runs the signed sequence with both native writers held (founder invite,
governance ingest, entrant acceptance, both snapshots). The stage then enrolls
the entrant through the relay, starts its receive-only service, observes admitted
presence and adopts it in the run's registry. The receipt's `matrix` section
carries the founder timings, the tribe, the completed membership operation with
both signed events and both owners' snapshots, and the registry row.

The preflight refuses a project above 3 instances, 10 GiB memory or 60 GiB
disk, without `restricted`, separate networks and bridged NICs, or a host with
less than 14 GiB available memory. Check at least 70 GiB of free disk before
creating the 60 GiB pool. Retirement deletes the founder VM and volumes, the
bridge, the firewall table and the test keys, and reads back their absence.

```sh
incus storage create "$pool" btrfs size=60GiB
incus project create "$project" -c restricted=true -c restricted.devices.disk=allow \
    -c restricted.devices.nic=allow -c features.images=false -c features.profiles=true \
    -c features.storage.volumes=true -c features.networks=true \
    -c limits.instances=3 -c limits.cpu=4 -c limits.memory=10GiB -c limits.disk=60GiB
sudo python3 -m tools.qualify_onboarding_e2e ... --test-identity --home-release "$home_tar" \
    --home-release-sha256 "$home_sha256" --test-matrix \
    --matrix-candidate "$successor" --matrix-candidate-digest "$successor_digest" \
    --interrupt matrix --interrupt-at after --consent-delay 5
```

The interpreter needs the pinned SDK installed from Git (the holder runner
checks `direct_url.json`). Build the successor with
`onboarding_code_successor.build` from the sealed release, the same SDK
wheelhouse and the group-owner module closure (`onboarding_receiving_update`,
the membership modules and their imports).

Admission and signed membership alone publish no group application and
establish no mailbox. Without `--test-exchange` the receipt lists
`tribe-message-exchange-and-mailbox` in `not_established`; with it, the
exchange below establishes both.

### Tribe message exchange through membership v2

`--test-exchange` (with `--test-matrix`) exchanges one tribe message in each
direction after the worker completes, through Matrix tribe membership v2
(daimon-matrix `specs/tribe-membership.md`, #602): delivery to the being's
`being@host` home mailbox, founder-pair admission, membership adopted by each
receiver from its peers' publications, and no group application.
`tools.qualify_onboarding_exchange` creates everything for the run:

- **Exchange release.** `--exchange-candidate` is a qualified receiving
  successor of the sealed release whose SDK is the Matrix membership v2 release
  (built with `tools.build_onboarding_sdk --matrix-commit` and
  `onboarding_code_successor.build`). Each body gets it through the ordinary
  owner verbs (verified placement, `sdk-prepare`), and the ordinary unit
  selector (`onboarding_service.select_entrypoint`) moves the admitted native
  unit's runtime pins to it, as a deployed body moves to a new Matrix release.
- **Founder-pair admission.** A test steward key lives in the run's private
  state, never in body custody. The test tribe's policy names the test founder
  as co-signer, so the policy and both admissions carry two signatures: the
  steward's, made on the host over the exact domain-separated body, and the
  founder's active body's, made by its own custody inside its guest with
  Matrix's `sign_policy`/`sign_admission`. Each admission pins the being's
  current manifest hash, its home `being@host` and its intake endpoint.
- **Home mailboxes in the native daemon.** With the admitted unit stopped
  (runtime writer held), Matrix's ordinary `operator_messaging.prepare`
  provisions each body's v4 tribe application directly (`mailbox` and
  `membership` blocks, no v3 predecessor, no transport secrets) in
  `<matrix>/tribe/application`, and Cluster's `select_new_tribe_application`
  writes its v3 selector. Each body then takes the ordinary update steps to the
  exchange release: `closed-catalogs-prepare` migrates its closed native
  catalogs, and `onboarding_service.select_entrypoint` moves the admitted
  unit's runtime pins. The new being's admitted native daemon
  (`daimon-onboarding-matrix.service`) serves the application on start:
  mailbox intake and publication on its bridge address, outbox retries, and
  the application's local messaging client (`messaging.send`,
  `messaging.delivery`, `messaging.inbox` on `tribe.sock`) for the send and
  the read. The test founder stands in for an established tribe host and has
  no admitted unit of its own; Matrix's native `operator_messaging run` serves
  its v4 application (closed native visibility, no installation needed for
  v4) under a transient unit. No separate mailbox composition exists. Each
  receive key is the body's signing key, stated in its own signed address
  binding. VM-to-VM traffic stays on the run bridge.
- **Adoption.** The founder's mailbox starts with the pinned policy and both
  admissions. The new being's starts with the pinned policy only and the
  founder's endpoint; it adopts both admissions and the founder's binding from
  the founder's publication (`GET /dm-mailbox/v1/bindings`). The founder reads
  the new being's endpoint from its admission and adopts its authority, anchored
  by the admission (`anchor: admission`), and its binding. A new being must
  already trust its tribe's co-signer to pin the policy: its application
  carries the founder's published authority in `membership.co_signers`,
  accepted only for the being the steward-signed policy names and through its
  self-certifying chain (`anchor: policy`; Matrix
  `specs/tribe-membership.md` §2.1). No host-supplied authority is used. The
  new being's daemon starts first so the founder's first refresh finds it; the
  new being reads the founder at its own refresh or when mail arrives.
- **Mandatory echo stand-in.** Each mailbox's echo goes to a disposable sink
  that speaks the general-conversation journal protocol (`dm.visibility.publication/v1`
  commit, then confirm with the request digest) on an owner-only socket. The
  sink acknowledges only a confirmation that matches what was committed, and
  its journal is copied into the run's state (`exchange/echo-*.json`). No real
  human, Gateway, Telegram or conversation is involved. This is the default.
- **Gateway echo target (explicit, optional).** `--echo-target
  gateway-general-conversation --echo-binding BINDING.json` routes the echo of
  the bodies the binding names to a real paired human's general conversation
  in Gateway instead. The binding (`cluster-qualify-echo-target/v1`) names
  `kind: gateway-general-conversation`, the guest-visible owner-only journal
  `socket` the operator provides for that conversation, its `surface_ref`,
  optionally a pinned `receipt_key` and `roles` (`founder`, `entrant`;
  default both). Before preparing the applications the run reads the
  conversation's descriptor (`matrix publication status`) from inside the guest
  and refuses a different surface or receipt key
  (`qualification_exchange_echo_target_mismatch`); the echo's surface and
  audience come from that descriptor, and the list cursor taken then bounds
  what counts as this run's echo (no earlier content leaves the guest). After
  the sends it lists the publications after that cursor, `inspect`s each whose
  single part ends with the sent text and verifies the conversation's signed
  `dm.visibility.publication-receipt/v1` (surface, audience, text digest,
  sequence after the cursor, Ed25519 signature by the descriptor's key). The
  receipt's `exchange.echo_target` records the target kind, roles, surface and
  any pinned key fingerprint (never the socket); `exchange.echo` records, per
  Gateway-routed body, the receipts observed and verified.
  `gateway-general-conversation-echo` moves from `not_established` to
  `established` only when every Gateway-routed body's echo has a verified
  receipt and Matrix recorded it `published` (the target acknowledged its
  confirmation). Neither proves that the human read it. The qualifier does not
  create, restart or retire the operator's socket or Gateway.
- **Relay to a host Gateway (optional).** A guest has no path to a host
  socket, so the binding may add `relay: {"kind": "vsock", "port": PORT}`
  (the socket must then be under the agent's home). In each routed guest the
  run serves the bound socket itself, as the body's user in a transient unit
  (`qualify-echo-relay`), and pipes every connection over vsock to that host
  port; retirement stops the unit and reads back the socket's absence. On the
  host the operator runs `python3 -m tools.qualify_echo_relay --upstream
  OWNER_SOCKET --port PORT --incus-project PROJECT --journal JOURNAL` as the
  owner of the conversation's control socket. It admits only connections from
  the selected `qualify-*` project's VMs (their vsock CIDs, read from Incus at
  each connection) and forwards only `status`, `completion-status`, `list`
  (items reduced to their positions; a preview passes only when it carries the
  test label, so no other conversation content reaches the guest), `commit`
  of a single-part publication carrying the label (at most `--max-commits`,
  default two, distinct publications), and `confirm`/`inspect` of this run's
  publications. Anything else is refused before the owner socket. Its journal
  records operation, peer CID, publication identity and outcome, never content.
  With a Gateway target both messages carry the label `[PRUEBA e2e onboarding]`,
  so each echo says it is a test.

Founder to new being, then new being to founder: each tribe send is delivered
once to the other being's home mailbox and returns its signed `entregado`
receipt, which the sender verifies against the recipient's bound mailbox key.
The recipient's inbox read returns the exact text and author and records
`tomado`; the echo is `published` and confirmed once per send. The receipt's
`exchange` section carries homes, mailbox key fingerprints, the founder-pair
signatures, the native daemon's application, selector and runtime selection
per body, both hosts' membership and authority adoption receipts, both
messages and the echo journal summary, with per-phase timings. Retirement stops
the echo sinks and the founder's serving unit, removes their state and reads
back absence before the VMs retire (the tribe applications live in the bodies'
state and retire with them); the steward key goes with the run's test keys.
A failed exchange keeps the phase it reached and the guest's bounded refusal
(exception class, code, last frames, or the serving unit's last journal lines)
in its receipt.

Still not established by the exchange (listed in `not_established`):

- `gateway-general-conversation-echo`: by default the echo reaches the
  disposable sink, not a paired human's general conversation in Gateway. It
  is established only by a run with the Gateway echo target above whose
  receipts were observed and verified.

```sh
python3 -m tools.build_onboarding_sdk --matrix-checkout "$matrix" \
    --output "$build/sdk-v2/sdk" --matrix-commit "$membership_v2_commit"
# successor of the sealed release with that SDK and the group-owner closure
sudo python3 -m tools.qualify_onboarding_e2e ... --test-matrix \
    --matrix-candidate "$successor" --matrix-candidate-digest "$successor_digest" \
    --test-exchange --exchange-candidate "$exchange" \
    --exchange-candidate-digest "$exchange_digest"
```

### Earlier findings

The first run exposed that a cold VM job without a selected Conversation bundle
created its fresh memory pool on the virtiofs Home, where SQLite WAL fails with a
disk I/O error. The context stage now places `.agents`, `.local` and `.codex` on
the native root disk for every VM job, with or without a bundle, before the
receiver writes them. It also showed that pinned HMK scripts in a release built
under umask 0077 were unreadable to the guest; the builder now fixes their mode.

### Runs

Environment, context and memory only (Debian 13 KVM, one SIGKILL after the
context effect): 39 s end to end; 10.3 s environment, 0.9 s context active,
1.7 s memory; retirement 0.9 s.

With actual identity and Home, the 8/22/4 GiB profile and offline packages
(two runs, one SIGKILL each; consent answers delayed 5 s): 106 s end to end
each. Environment 10.0 s; context 20.0 s (package seeding about 5 s plus the
offline SDK venv); memory 4.1 s; identity 40.1 s active (native test genesis
and guest enrollment) inside a 50 s span that includes 15.1 s of human and
founder waits; Home 1.8 s (prepare, unit start, verify, publish and readback);
35.2 s of consent waits in total against 0.07 s hands-on time. Killed once after
the identity effect, the resumed worker observed the enrolled identity; killed
once after the Home effect, it observed the verified Home and publication. Both
kept every operation ID with zero duplicate effects. Retirement took about 1 s
and left no instance, volume, guest Home, test custody or credential.

With the actual matrix stage (Debian 13 KVM, two VMs, both runs complete; host
had more than 60 GiB memory and 79 GiB disk available):

- Test founder about 87-95 s before the entrant starts: environment 10-11 s,
  context 17 s, memory 4 s, identity 41-43 s, owner SDK 7-8 s, tribe
  declaration 0.5-0.6 s.
- Run A (SIGKILL after the matrix effect): entrant onboarding 428.7 s on a
  loaded host; matrix 35.8 s of adapter time in a 104.3 s span (this run did not
  yet time the coordinator's membership transaction). The resumed worker kept
  every operation ID, observed the admitted presence and finished in 49.5 s.
- Run B (SIGKILL after the Home effect): entrant onboarding 414.5 s, 417.7 s end
  to end. Environment 11.4 s, context 21.2 s, memory 4.0 s, identity 49.1 s
  active in a 59.3 s span (15.1 s waits), Home 0.8 s, matrix 162.5 s including
  the coordinator (public previews, signed invite/acceptance with both native
  writers held, both snapshots, enrollment through the relay, first start and
  admitted presence), acceptance 50.2 s. 30.2 s of consent waits against 0.06 s
  hands-on; the matrix stage needed no human signature.
- Run C (same as B, final bridge subnet): entrant onboarding 355.3 s, 358.1 s
  end to end; identity 48.4 s, matrix 121.3 s including the coordinator,
  acceptance 24.2 s; founder 95.4 s.
- All: both owners' snapshots show founder and entrant `active` in the test
  tribe, the entrant is `running`/`external-owner` in the run registry, zero
  duplicate effects; retirement 2.4-3.0 s left no instance, volume, bridge,
  firewall table, test key, test custody or credential. A third run interrupted
  by a lost controller session was retired afterwards from its retained state
  through the same retirement path (2.3 s), with the same absence readback.

The matrix runs exposed and fixed:

- Owner sessions (`_target_relationship_session`) ran a bare `incus exec`,
  i.e. in the default project. A project-scoped runner now supplies its own
  invocation (`session_incus`).
- The VM helper placement hard-coded the default project; it now records the
  runner's project.
- The managed first start read admitted presence once, immediately after the
  launcher returned; the cold KVM daemon took over ten seconds to open its
  socket, so the stage failed and needed a second worker run. The read is now
  repeated within 90 s (read-only, never a second start).
- A cold KVM guest boots about 1.5-2 s behind its host and has no time source.
  The coordinator stamps `accepted_at_ms` with the controller clock and each
  owner judges validity on its own clock, so the founder's snapshot saw the
  entrant as not yet valid. The retained snapshot then keeps the operation from
  completing on any retry. The run steps each guest clock onto the host's
  before membership (residual skew 0-2 ms); a deployed body relies on its own
  time synchronization.
- The guest unit orders after `network-online.target`; an unmanaged or
  DHCP-only qualification NIC held it for the wait-online timeout. The NIC is now
  a networkd-managed static link.
- A release built only by `tools.build_onboarding_code` cannot answer
  `admitted-running` (it lacks `onboarding_receiving_update`); admitted bodies
  need the qualified successor as their runtime.

With `--test-exchange` (same host and project limits; exchange release on the
Matrix membership v2 release, three complete runs, one SIGKILL each after the
matrix, Home or identity effect):

- Entrant onboarding 338.9 s / 344.5 s / 339.3 s, 374-380 s end to end
  including the founder (84.7-85.9 s) and the exchange; matrix stage
  118.0-120.7 s including the coordinator; every resumed worker kept its
  operation IDs, zero duplicate effects.
- Exchange 31.4-32.5 s: exchange release placement and `sdk-prepare`
  13.3-14.2 s per body, identity read 0.9-1.0 s, founder-pair signing
  0.4 s, both mailbox hosts started 1.5-1.8 s, adoption 0.13-0.23 s.
- Founder to new being and new being to founder: `entregado` in 0.26-0.33 s
  each with the receipt verified against the recipient's bound mailbox key; the
  recipient's read 0.05-0.10 s returned the exact text and author and recorded
  `tomado`; each echo `published`, committed and confirmed once in the sink.
- The new being adopted both admissions from the founder's publication; the
  founder adopted the new being's authority with `anchor: admission`. The
  admitted receive-only unit was stopped for the exchange and started again.
- Retirement 2.6-2.8 s: no mailbox or sink unit, mailbox state, instance,
  volume, bridge, firewall table, steward or authority key, test custody or
  credential left. Project, pool and cached image volume deleted afterwards;
  host inventory snapshot identical before and after.

With `--test-exchange` on the native path (Matrix
AlterMundi/daimon-matrix#603 at 86420c0; same host and project limits; one
complete run, SIGKILL after the matrix effect):

- Entrant onboarding 357.9 s, 450.2 s end to end including the founder
  (89.5 s) and the exchange; matrix stage 61.6 s active in a 120.9 s span; the
  resumed worker kept its operation IDs, zero duplicate effects.
- Exchange 88.5 s: exchange release placement and `sdk-prepare` 13.6-14.8 s
  per body, identity read 1.1 s, founder-pair signing 0.5 s, v4 `prepare`
  and selection 0.9 s per body (0.37-0.38 s of it Matrix `prepare`),
  `closed-catalogs-prepare` 8.3-9.6 s per body, runtime selection 0.1 s,
  admitted daemon start to published mailbox 15.2 s, founder's native `run`
  0.7 s.
- The new being's application carried the founder's published authority:
  its adoption receipt is `anchor: policy` from `application`, with no
  host-supplied authority. It adopted both admissions from the founder's
  publication (9.0 s, the daemon's first refresh); the founder adopted the
  new being's authority with `anchor: admission` (0.1 s).
- Founder to new being: `entregado` after 10.6 s (one refused attempt, then
  the next outbox round); new being to founder: `entregado` in 0.33 s. Both
  receipts verified against the recipient's bound mailbox key; each read
  (0.29 s) returned the exact text and author and recorded `tomado`; each
  echo `published`, committed and confirmed once in the sink.
- Retirement 3.4 s: no sink or serving unit, state, instance, volume, bridge,
  firewall table, steward or authority key, test custody or credential left.
  Project, pool and cached image volume deleted afterwards; host inventory
  snapshot identical before and after.
- The earlier attempts of this run series found, from their retained
  refusals: the exchange release lives in the guest at
  `/opt/daimon-onboarding-runtime/<digest>`, not the host path; the test
  founder has no admitted unit; and a body moving to the new Matrix release
  must migrate its closed native catalogs (`egress_catalog_invalid` from
  `_validate_visibility_schema` otherwise) before its daemon starts.

With `--test-exchange` and the Gateway echo target through the vsock relay
(2026-12-06; same host and project limits; exchange release on Matrix
86420c0, matrix-stage owners on the pinned 5cab713; one SIGKILL after the
matrix effect). A dress rehearsal first sent the relay to a local fake owner
socket with real Ed25519 receipts (complete, both echoes verified, retired).
The real run then targeted the paired human's actual general conversation in
Gateway, with its receipt key pinned in the binding:

- Entrant onboarding 902.5 s, 1112.2 s end to end on a loaded host (load
  average above 20); founder 229.5 s; matrix 176.0 s active in a 335.9 s span;
  the resumed worker kept its operation IDs (resume 134.7 s), zero duplicate
  effects.
- Exchange 203.4 s. Guest relay start 0.25 s per body; descriptor and cursor
  read through the relay 0.5-0.7 s; the live descriptor matched the bound
  surface and pinned key.
- Founder to new being: `entregado` after 12.0 s (one refused attempt, then
  the next outbox round); new being to founder: 0.5 s. Both receipts verified
  against the recipient's bound mailbox key; each read returned the exact text
  and author and recorded `tomado`. Adoption: `anchor: policy` (new being),
  `anchor: admission` (founder).
- Echo: each body's echo `published`; exactly two publications were committed
  and confirmed in the conversation (relay journal: two commits, two
  confirmations, no refusal), each labelled `[PRUEBA e2e onboarding]`; each
  signed `dm.visibility.publication-receipt/v1` verified against the
  descriptor's key with a sequence after the pre-send cursor.
  `gateway-general-conversation-echo` moved to `established`. This does not
  show that the human read them.
- Retirement 6.1 s: no relay socket, relay, sink or serving unit, state,
  instance, volume, bridge, firewall table, steward or authority key, test
  custody or credential left. The host relay was stopped; project, pool and
  cached image volume deleted afterwards; the host inventory snapshot was
  unchanged apart from loopback listeners of unrelated processes.
- An earlier rehearsal with the exchange release on the pinned 5cab713 stopped at
  the exchange's identify step with `ModuleNotFoundError: daimon_core`: the
  exchange's guest programs import `daimon_core`, which the 5cab713 release
  line does not ship. The run kept its bounded refusal, retired cleanly and
  sent no echo. Running the exchange on that release line needs those imports
  adapted; it remains open.

Still not established: real custody holders and a deployed Source, SSH access
and a provider account, the Conversation app and provider login, and a
person's device acceptance.
