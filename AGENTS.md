# Repository operating rules

Read [NORTE.md](NORTE.md), this project's map, before planning, reviewing or ruling on work here.

## Single-command onboarding

Respect explicit pairing and timing decisions from the authorized operations
register. Preserve the selected pairing, placement, original operation, and
later corrections in its private receiving checkpoint.

Every encountered onboarding defect must be repaired in the maintained route,
not left as a required operator script. Once the required inputs are complete,
the supported operator surface must be one command with a bounded start/end
and a verified result or precise retained failure. Reuse existing job and effect
journals; preserve uncertain operations and all explicit human holds. Follow
`docs/design/onboarding-jobs.md#single-command-companion-contract`.

Read `RESUME.md` before roadmap work. Keep fleet identities, endpoints,
receiving evidence, and operational decisions in the authorized operations
register. Public code, examples, issues, PRs, and logs must use synthetic data.

## Administrative-access invariant

Autonomous work in this repository must not modify an existing administrative
login path. This includes `root`, `debian`, `nicolas`, their SSH key files,
`sshd` admission, management firewall rules, console credentials and broad
sudo policy. A broad roadmap authorization, fast-forward request or permissive
execution mode is not authorization to cross this boundary.

Services that need SSH use a new, dedicated least-authority identity. Failure
or removal of that identity must leave every pre-existing administrative key
and session byte-for-byte unaffected. Repository executable assets are tested
to reject references to administrative SSH roots or `authorized_keys`.

An exceptional administrative-access change requires all of the following:

1. the user explicitly names the host, file/rule and exact intended mutation;
2. a reviewed, idempotent tool produces a content-addressed preflight and
   candidate; never use an inline redirection or an improvised remote command;
3. an independent recovery path and a timed automatic rollback are already
   proven;
4. an existing recovery session stays open while a second fresh session proves
   the old access still works; and
5. the rollback is cancelled only after owner/mode/hash, old access, new
   least-authority behavior and negative shell/forwarding checks all pass.

If any condition is missing, stop before mutation. See
`docs/incidents/2026-08-11-ssh-authorized-keys-lockout.md` for the incident that
established this invariant.

## Production-host exclusion

`mona` / `mona.altermundi.net` is a production server and is categorically out
of scope for this repository's experiments, rehearsals, backup targets,
restore drills, synthetic journeys, staging, probes and temporary files. Do
not connect to it for discovery or verification. Its presence in the user's
SSH inventory is not authorization. Only an exact future request from the
owner naming Mona and the production action can change this boundary; broad
roadmap or autonomous-work permission cannot.

All pre-production mirror and recovery work must run on local fixtures,
containers or purpose-created disposable hosts. Evidence from the invalid
2026-08-11 Mona rehearsal is incident evidence only and must not satisfy any
acceptance criterion.

## Human operational delegation

Nicolas's recorded decision authorizes the tribal infrastructure/shared-service
work he requests and the supported implementation, policy and grant changes it
needs. Do not wait for another conversation, daimon, review quorum or repeated
approval to authorize that work again. A component owner identifies the current
writer/context, not another permission gate. Continue the next missing effect
through the maintained controls, preserving active work, original identities,
private data, accounting and uncertain outcomes. Cryptographic verification and
resource descriptors are technical facts to repair truthfully using held writers;
they do not replace the human's authorization with another approval ceremony.
Explicit narrower host/Stop/privacy holds still apply.

## Scoped operation and verification

Nicolas clarified on2026-10-28 that an already-authorized task includes its
routine scoped deployment and repair. Do not demand another same-plan GO when
the existing request already authorizes the intended result. Prepare and verify
the concrete change, choose the appropriate activation time, preserve actual
resource grants, configuration/state, conversations and a practical rollback,
and observe receiving behavior. Ask only for a genuinely missing human decision,
external access or scope. Preserve the explicit administrative-access,
production-host and coordinated global Stop restrictions above; ordinary
onboarding does not require a new permission round or a peer/model acknowledgment.
Synthetic/disposable rehearsals must retain testable cleanup/access boundaries.

## Tribe group invariant — human correction, 2026-10-13

A Tribe conversation is one group whose audience is resolved from signed membership
at send time. It is not a complete mesh of bilateral channels or a set of separate
founder/member pairs. Joining the Tribe must enable participation without per-pair
onboarding. The human-visible echo goes to the paired human's general conversation,
not proof that a Matrix group channel is enabled. Source-to-each-member delivery does not prove that all
members can converse as a group. A missing group channel is a deployment gap.

Use the membership-based group for same-Tribe collaboration. Keep bilateral lanes
for deliberately directed conversations and explicitly requested temporary repairs;
never expand a temporary pair repair into the default group architecture. Preserve
existing history, but do not treat old pair-enrollment instructions as the current
onboarding design. The normative source is `specs/tribe-conversation.md`; #151/#198
own the group-channel completion. No alternate transport or autonomous attention is
implied by this rule. A global Stop always requires fresh explicit human consent.

## Public audience check

Enable the versioned pre-push hook in a development clone with
`git config --local core.hooksPath .githooks`. It checks each outgoing
commit range with the shared Skills pattern and term matcher. The optional
owner-held list comes from `DAIMON_PRIVATE_TERMS` or the user-local file
`~/.config/daimon/private-terms.txt`. Keep the list in authorized custody.

Public pull requests check public patterns without access to the owner-held
list. The workflow on pushes to the default branch also reads the repository
secret `DAIMON_PRIVATE_TERMS`, and reports when only public-pattern coverage
is available. The workflow publishes counts without candidate text or paths.

`scripts/audience_check.py` is the exact shared Skills implementation from
commit `97f23f270330e33b9849a2014cc5f9d82dadb827`. Sync the file from the owning
repository when adopting a new policy revision.
