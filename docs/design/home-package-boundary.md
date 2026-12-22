# HM1 Home package boundary

This proposal preserves the Daimon Matrix foundation's names, voice, scopes
and lineage. It preserves the human–daimon pairing, the owner's publishing
authority, the audience chosen for each publication, and the independence of
a being's credentials from its human's browser session. A domain, process or
installation path is a deployment choice. The pair's Home, its resource and
edition identities, and the decisions attached to those resources travel
through compatible implementations.

## Baseline

The baseline is the annotated `pre-refactor-2026-11-28` tag on the default
branches of Cluster and Skills. This inventory describes sources; receiving
code must be identified separately from the running service and deployed
files. In a composed deployment, report the base, overlays and file digests.
Never infer a running build from the default branch or the name of a release
directory. Publication metadata, running code and a participant's actual
browser journey are three different observations.

| Source | Responsibility today | HM1 boundary |
| --- | --- | --- |
| Skills, `skills/daimon-home/scripts/home.py` | Publisher CLI and owner-local HTTP file/manifest broker. Manages immutable editions and pending synchronization. Also contains narrow owner clients such as current pairing discovery. | Move executable behavior into the Home package. Keep the skill as guidance. Keep the existing CLI and broker entry points as compatibility shims while receivers change. |
| Cluster, `clusterctl/homes/` | Publication registry and resource/audience evaluation, host-scoped and shared login, passkeys, isolated delivery, Home/Apps routing and browser views. Also contains fleet, registration and backend deployment adapters. | Move the Home registry, policy, sessions, login/passkeys, routing and Home views into the package. Keep body placement, privileged deployment and fleet orchestration in Cluster. |
| Homemaker, `backend/`, `homemaker/` and `public/` | Editor, design recipe validation, design history and selected appearances. The Home gateway currently loads the provider through its configured source path and supplies verified context. | Put the receiving appearance adapter and Home-side consumer in the package. Reuse Homemaker's design behavior and editor through that adapter. Its source stewardship and distribution are separate decisions. |

The publisher's manifest and the gateway registry have different jobs. The
broker stages and serves the owner's bytes; the registry decides which edition
is published and which verified actor may read it. Preserve the one committed
publication and its digest check. The five audiences are independent, and
historical editions retain the current-and-historical audience check. A
catalog entry is discovery; the app and its backing resource still enforce
their own grants.

## Package and adapter seams

Plan one Python distribution, `daimon-home`, with CLI, broker and gateway
entry points. One distribution may have multiple processes with separate
credentials and listeners. Keep owner operations, visitor requests and
untrusted artifact bytes separated. Keep the current command names, routes,
wire schemas and URL semantics during extraction, including the Apps alias
and immutable resource/version reads. Copy neither secrets nor private
configuration into a distributable package.

- **Identity:** the gateway accepts verified actors, pairing and resource
  audience inputs from the Matrix authority adapter. Matrix keeps signed
  identity, membership and lineage. Home keeps browser authentication,
  resource authorization and session revocation using those inputs. Login
  proves the actor; the resource evaluator decides access.
- **Publisher:** the CLI uses the current owner adapter and submits the
  existing manifest contract. The broker serves the exact committed edition;
  the gateway rejects drift and preserves private/isolated rendering.
- **Deployment:** Cluster embeds or invokes Home with registered origins,
  broker bindings and optional backend deployment. Keep the fixed privileged
  operation, deployment grant and effect journal on the Cluster side. Test
  the standalone package without importing Cluster's onboarding, fleet,
  systemd, proxy writer or operation journal.
- **Appearance and projection:** keep the appearance and app contracts at
  their existing boundaries. Use Home as the second host of the shared A2UI
  contract after A1 publishes that contract. Its first adoption is additive
  and uses the native application's state, grants and effects. Existing
  HTML, Apps and isolated work views remain valid.

## Self-hosted first

Qualify a single pair on operator-supplied local or HTTPS origins, using the
existing identity/pairing adapter and a local artifact store. The configuration
owns origin roles and exact return paths; it needs neither a Cluster fleet nor
a `dmn.homes` address. Passkeys require an appropriate WebAuthn relying-party
ID and secure origin for that installation. Keep login, Home and untrusted
rendering boundaries; do not promise credentials can move between RP IDs.
`name.dmn.homes` remains an optional hosted address through the existing
gateway, alongside independently hosted addresses. Reusing a published
identity during a move requires its existing signed bindings and resource
history.

## First implementation and acceptance

After this boundary proposal, extract one seam per short branch from the
default branch. Start with the publisher/broker package entry and its existing
manifest/version compatibility fixtures. Keep the Skill and Cluster entry
points working. Then move the existing gateway behavior in slices, reusing
the Home test suites rather than introducing another policy implementation.
The design adapter can be defined and tested with a synthetic provider before
any repository or distribution decision about Homemaker.

Before considering a live installation, prove on a disposable host that a
signed publisher can submit and reopen an exact edition, that denied and
revoked readers fail closed, and that the private Apps alias, passkey flow and
isolated renderer preserve their existing behavior. Exercise upgrade and
rollback on the same compatible state without replaying a publication.
Demonstrate an installation without Cluster and a configured Cluster adapter
using the same Home package. Once qualified and authorized, select an immutable
tag on the default branch and verify the running code and actual receiving
paths against that tag. This proposal changes documentation only.
