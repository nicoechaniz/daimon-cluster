# Companion onboarding from an empty host

Being identity, pairing, private memory, Home ownership, and Tribe authority
stay with their existing holders. A Cluster operation transports and verifies
their decisions. Its fixture signing material is isolated from real rosters,
accounts, and Home grants.

## Operator contract

Resolve one protected plan for the new being name, human and being references,
placement, resource budget, harness and provider account reference. The private
selection identifies either an existing host or a declared provisioning adapter
with its own account, image, network and cancellation policy. Pass references to
credentials and exact release/SDK/App descriptors, rather than credential bytes.
Freeze the resolved plan per job and present its resource effects before sending
a provisioning request. The existing finite operator entry is
`clusterctl.onboarding_worker --until NAME`.

1. **Preflight.** Resolve the capacity, signed release closure, native runtime,
   Home services, access and conversation settings. Use one prepared release per
   supported hardware/harness profile. Record unsupported or missing selections
   before any charge or identity effect.
2. **Provision and install.** Reconcile a retained provider request before
   retrying it. Verify the assigned instance and host, quotas and native owner;
   install the pinned release and its private stores. Use the existing Incus
   host implementation for KVM and its native controls for readback. A VPS
   adapter needs equivalent allocation and readback semantics.
3. **Identity and admission.** Wait for pairing consent, holder-owned key
   material or proofs, and the existing admission signatures under the applicable
   roster policy. The prompt identifies the holder, exact intent and expiry.
   Record provider device authorization as a separate wait when required.
   Cluster resumes the same job when it can verify those effects. Quota, a short
   label, or an infrastructure grant establishes no identity or membership.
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
volume. The complete disposable acceptance run still needs an isolated signing
cohort, synthetic pairing and account selection, and a disposable Home,
publisher, backend and Conversation service. Connect their actual APIs to the
ordinary finite worker. Capture monotonic elapsed time per stage, hands-on time,
and waits for consent separately. Include one deliberate interruption with the
same operation IDs on resume, then verify that the fixture's authorized
resources retire cleanly. An environment receipt alone is partial acceptance.
