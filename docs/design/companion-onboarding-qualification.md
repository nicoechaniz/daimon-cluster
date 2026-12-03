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
`qualify-*` project. Identity, access, Home/Conversation and Matrix keep their
synthetic owners, because their actual adapters need custody, provider accounts,
the shared Home and the real roster.

```sh
incus project create "$project" -c restricted=true -c restricted.devices.disk=allow \
    -c features.images=false -c features.profiles=true -c features.storage.volumes=true \
    -c limits.instances=2 -c limits.cpu=4 -c limits.memory=6GiB -c limits.disk=30GiB
python3 -m tools.qualify_onboarding_e2e --incus-project "$project" --pool "$pool" \
    --image "$vm_image_fingerprint" --code "$sealed_code" --release-digest "$release_digest" \
    --guest-package "$rsync_deb" --guest-package-sha256 "$rsync_sha256" \
    --interrupt context --interrupt-at after
```

The project must be restricted, image-inheriting and have an empty default
profile; the tool refuses anything else. Code mounts use `shift`, which Incus
refuses under `restricted.devices.disk.paths`, so that key stays unset. The plan
selects bounded resources (8 GiB root, 12 GiB Home, 4 GiB cold, 2 CPU, 4 GiB),
which fit the 30 GiB project disk limit including the VM state volume. The
operator builds and seals the receiving code with `tools.build_onboarding_code`
and owns it as the user running the worker; the tool creates one fresh
empty-history seed and captures it.

Every instance and volume the run creates carries the disposable marker. The VM
and its two volumes always retire, also after a failed run, and absence is read
back. Delete the project, a dedicated pool and its cached image volume afterwards.

A network-isolated guest cannot run the bundle's `apt-get` step, and the pinned
Debian 13 VM image has no `rsync`. `--guest-package` installs only that pinned
package, only when it is missing. This is a qualification stand-in for the
dependency step, not a stage adapter.

The first run exposed that a cold VM job without a selected Conversation bundle
created its fresh memory pool on the virtiofs Home, where SQLite WAL fails with a
disk I/O error. The context stage now places `.agents`, `.local` and `.codex` on
the native root disk for every VM job, with or without a bundle, before the
receiver writes them. It also showed that pinned HMK scripts in a release built
under umask 0077 were unreadable to the guest; the builder now fixes their mode.

A complete run (Debian 13 KVM, one SIGKILL after the context effect) took 39 s
end to end: 10.3 s environment, 0.9 s context active (5.1 s span including the
killed worker), 1.7 s memory, 25.1 s of synthetic consent waits (5 s per answer)
and 5.0 s signing wait inside a 5.1 s admission. The resumed worker kept every
operation ID, observed the completed context without dispatching it again and
recorded zero duplicate effects. Retirement took 0.9 s and left no instance or
volume.
