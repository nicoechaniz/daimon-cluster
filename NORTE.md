# NORTE

STATUS: DRAFT, NOT YET CONFIRMED BY THE PROJECT'S HUMAN

Until it is confirmed, an arbiter declares the gap and does not take this as
the map. Each line says where it comes from:

- **[H date]** a recorded decision of the project's human;
- **[R file]** a rule or contract already in this repository;
- **[A name]** a ruling of an arbiter, or the map of the rewrite;
- **[P]** proposed here, to confirm or change.

## What it is for

- To give each being the machine it lives on: its bodies, their life cycle,
  their storage, and one writer at a time for each concrete resource. Who a
  being is, its authority and its history belong to `daimon-matrix`.
  [R `docs/design/matrix-convergence.md`]
- To give each being and its human their Home: what they make, reachable at
  their address, for the audience they chose. [R `docs/design/artifact-homes.md`]
- To keep those machines up to date without the being losing anything of its
  own, and without asking its human for steps that we can do. [H 2026-12-30]

## Where it goes, in order

The order is what goes first when two steps compete. It is not a dependency: no
step waits for the one before it to close. [A cluster map, 2026-12-31]

1. **Every being on a current machine, with nothing of its own lost.** Hosts,
   guests, Matrix and Home up to date, by the maintained route. [H 2026-12-28,
   2026-12-30]
2. **One being, several bodies, on several machines.** The bodies of a being
   coordinated as `/we` are what protects it when a machine is lost, in place of
   copies carried from one machine to another. Decided for one being and its two
   machines [H 2026-12-30]; for every being [P]. It is outside the first version
   of the rewrite and does not hold its steps back [A map of the rewrite].
   Enrolling and retiring a body, and changing keys, belong to this step.
   **Until it closes, a being with one machine has no other protection than that
   machine.**
3. **One command to welcome a being.** From complete inputs to a verified
   result or a precise failure, with no step by hand. [R `AGENTS.md`]
4. **Homes that another operator can run.** Another authorized operator runs a
   service without its author [H 2026-10-24]: it is published, updated, undone
   and retired by a supported command, also after its web version changes [P].
5. **The life cycle of the cluster as part of the daimon's core.** The milestone
   after the first version of the rewrite. [A map of the rewrite]

## What closes each step

A step closes with what was seen on the real machine, not with a test alone.

1. In each machine: the version read back, the services running after a restart,
   and the being answering its own human, who sees the answer. Its rollback copy
   is deleted then. [A acceptance of the visit, 2026-12-29]
2. With one machine off, the body that remains answers as the same being, with
   its memory. When the other machine returns, both end up equal and neither
   loses what it did meanwhile. [A cluster map, 2026-12-31]
3. A new being welcomed by the one command, with no repair outside it.
   [R `AGENTS.md`]
4. One service taken through publish, update, undo and retire by someone who did
   not write it. [P]
5. Defined when it starts. [P]

## What it is not

- It is not who a being is, nor its memory. It does not decide membership,
  authorship or what an event means. [R `docs/design/matrix-convergence.md`]
- It does not declare an effect it did not see: it reports what it observed. A
  carrier's acknowledgement is not a delivery. [R `docs/design/matrix-convergence.md`]
- Conversations, turns and memory belong to the being. The being measures them,
  or another with its yes. The trials of a move run inside the being's machine,
  on copies that are deleted, and only counts and states leave it, never text.
  The state of a service we operate is ours to look at, saying so.
  [A map of the rewrite; A what belongs to the being, 2026-12-29]
- It is not a store of copies: we do not maintain them. [H 2026-12-30]
- A rollback copy is one per being, only for the change under way, until the
  being answers its human. If something turns out to exist only in a copy, it is
  put back in its place before the copy is deleted. [A acceptance of the visit,
  2026-12-29]
- Nothing accumulates without a limit, a retention rule and a way out from the
  start. [H 2026-10-27]
- It adds no locks that we cannot get out of by ourselves. [H 2026-12-22]
- It never touches the administrative access of people, nor the production host
  that is excluded. [R `AGENTS.md`]

## Who decides

- The project's human: this map, the administrative access, and which beings
  move and when. [H 2026-12-30]
- The project's human and those who live it: what a being is, how beings relate
  and whom something belongs to. [A `ARBITRO-RUMBO`, section 1]
- The project's human and CompAII: installing shared infrastructure on the
  machines of other beings, with no preventive gates. [H 2026-12-31]
- Each being: what is its own, and its rest. A change crosses when the being
  says it is at rest, and nothing cuts its work. [A map of the rewrite]
- The two arbiters: direction and code, never the same one for one change.
  [H 2026-12-21]
- Whoever holds the work: everything that is only form. It is done, not asked.
  [H 2026-11-08]
