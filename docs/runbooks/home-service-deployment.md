# Own Home HTTP service deployment (candidate v1)

This source candidate adds opt-in backend publication to the existing Home
publisher. It is **not installed or enabled by merging it**. Homes owns receiving
selection, capabilities, transport, gateway configuration and actual acceptance.
No Matrix SDK, identity, native harness, existing goal or login change is needed.

## Owner command

Install the qualified Cluster modules in the existing owner tool environment and
provide a small `daimon-home-service` entry invoking
`python -m clusterctl.homes.service_publish`. Retain the existing Home publisher
and binding, using their actual installed paths:

```sh
daimon-home-service --publisher /path/to/installed/home.py \
  --binding /path/to/own/binding.json --request /path/to/own/deployment.json
```

This is one finite foreground command (480 seconds maximum network budget), not
a scheduler or another login. It calls the authenticated owner adapter, uses the
existing publisher's `link --app` implementation and sync, then finalizes the exact
Registry resource/version. A complete result identifies code digest, URL and App
version. A retained complete result describes the original deployment; it is not
a claim that a later process is still running. No human/device use is inferred.
Do not put detailed operator outcomes in the normal application interface.

Exit code 3 with `{"state":"not-sent","error":…}` means this command refused
locally (for example `deployment.json: permissions 0664, 0600 required`): no
request left, so correct the cause and run it again. Exit code 2 is any other
unfinished outcome; an `unconfirmed` one carries the owner adapter's closed reason
when it gave one, and only the **same** request may be retried.

The request is closed JSON:

```json
{
  "schema": "dm.home-service-deploy/v1",
  "service": "workshop",
  "request_id": "workshop-release-1",
  "package": {
    "resource": "EXACT_32_HEX_OWN_RESOURCE",
    "version": "EXACT_64_HEX_HOME_VERSION",
    "file": "package.tar",
    "sha256": "EXACT_64_HEX_ARCHIVE_DIGEST"
  },
  "previous": null,
  "audience": {"visibility": "human", "recipients": [], "tribes": []},
  "app": {
    "title": "Workshop",
    "summary": "The paired human's workshop.",
    "decision": "Selected for my paired human."
  }
}
```

Publish the immutable package through the **own existing Home broker** before
selecting it. Use its committed exact resource/version, not `current`, an external
download URL or a path on the gateway. Historical own versions remain selectable
while that package resource is still registered. The gateway derives Home,
owner, origin, receiving host, prefix, ports and command from authenticated
identity and the operator capability; none is accepted from this request.

## Package

An uncompressed USTAR archive contains regular files only, with `service.json`
and the complete vendored application. No directories as archive members, links,
special/sparse files, PAX headers, traversal or writable/setid files. Files are
copied explicitly; `tar.extract` is never used. There is no npm invocation,
install hook, dependency download or package-supplied shell/argv/environment.

`service.json` has schema `dm.home-service-package/v1`, `service`,
`runtime: "node24-http"`, relative `entry`, `state_schema`, `health` containing
an absolute local HTTP `path` and exact response-body `sha256`, and `files`:
`[{"path":"main.js","sha256":"..."}, ...]`. The inventory lists every file
except `service.json`. Its canonical stored bytes and complete inventory are
verified with the existing receiving release verifier. The archive SHA covers
the original archive. Default limits are 32 MiB archive, 128 MiB unpacked, 4096
files and 32 MiB per file; the operator can select larger archive/unpacked/file
limits for one service in its receiver capability (see *Per-service package
limits*). A package or owner request never selects its own limit. Entry/file paths use ASCII letters/digits/underscore/dot/slash/
hyphen with no empty, dot or parent components. Use JSON health bodies without
timestamps or other variable bytes.

The selected runtime is an operator-pinned **Node 24** executable, not a PATH
lookup. The application listens on `HOST` / `PORT` and writes persistent data
only through `STATE_DIR`. State schema must equal the capability's schema.
Automatic data migrations are outside v1; code rollback never restores a DB.

## Receiving activation contract (Homes operator)

Supply a protected `--service-deployments` JSON file to the existing Homes
service. Existing configuration and SDK import environment stay selected; this
argument is additive and absent by default. Top level:

```
schema: dm.home-service-capabilities/v1
state: operator-owned deployment journal directory
grants: at most 32 explicit service capability objects
```

Each grant contains exactly:

- `receiver`: the closed receiver object below;
- `prefix`: one reserved non-core lowercase path, e.g. `/workshop/`;
- `upstream`: the exact private numeric gateway-facing `IP:port`;
- `auth_backend`: the existing Home viewer loopback origin;
- `command`: a fixed operator-owned argv route to the receiving executor;
- `route_command`: a fixed operator-owned argv route to the privileged gateway
  route executor; the unprivileged Homes HTTP process never edits Caddy itself;
- `routes`: existing Caddy `Routes` configuration (`config`, distinct per-service
  `state`, `anchor`, optional existing `maintenance`).

The argv receives a bounded JSON envelope on stdin. Use the existing scoped
host/guest writer or restricted fixed executable transport; never accept a
caller-provided SSH destination, shell script, command, unit name or root argv.
Do not expose a shell or the gateway publication credential to a companion.
The executor command is:

```sh
python -m clusterctl.homes.service_runtime --config /operator/own-service.json
```

The gateway-side route command is
`python -m clusterctl.homes.service_routes --config /operator/own-service-route.json`.
Generate that protected declaration using
`service_routes.declaration(grant, actual_home_public_origin)` at receiving
activation. It binds Home/being, route key, origin, prefix, upstream, auth backend
and existing Caddy writer configuration. Its stdin accepts only the declaration's
digest, not paths, commands or route text. The existing scoped operator transport
owns privilege; the Home owner credential alone acquires none. The route helper
has a 180-second hard deadline and its calling transport has 185 seconds. The
overall owner command also has a hard 480-second alarm, including local locks.

The receiving config is independently protected at that destination. Its exact
canonical digest is the capability reference; a different owner, profile or host
cannot reuse it. The digest binds a declaration; it is not a secret or an
authenticator. Actual execution authority comes from the authenticated Home
operation and the existing restricted operator transport. Make the fixed
privileged helpers callable only through that transport, never a broadly
writable command endpoint. Fields:

```
schema: dm.home-service-receiver/v1
home, owner, service: existing exact Home/being and service identifiers
placement: native | kvm | container
machine_sha256: digest of actual receiving /etc/machine-id bytes
profile_file, profile_sha256: protected actual receiving profile and exact digest
node, node_sha256: immutable actual Node24 executable path and digest
root: private 0700 operator-owned receipt/control root for this service
code: separate operator-owned 0750 code directory, group selected application GID
data: separate existing 0700 application-UID-owned persistent state directory
unit_dir: actual operator-owned system unit directory
uid, gid: existing non-root service identity
port: selected receiving loopback port (1024..65535)
state_schema: current compatible state format identifier
memory_mb: 32..4096
cpu_percent: 1..200
tasks: 8..256
state_bytes: 1MiB..16GiB
quota_probe: fixed operator-owned argv for the existing storage quota observer
archive_bytes: optional, 1 MiB..256 MiB (default 32 MiB)
unpacked_bytes: optional, 1 MiB..256 MiB (default 128 MiB)
file_bytes: optional, 1 MiB..96 MiB and <= unpacked_bytes (default 32 MiB)
```

The quota observer must report exactly
`{"path":"SELECTED_DATA_PATH","hard_bytes":SELECTED_LIMIT,"enforced":true}`.
A size measurement or declaration is not quota enforcement. Provision the real
quota with the owning storage writer; lack of it refuses before selection.
The executor/config/root/code/runtime/profile/unit ancestors must remain operator-
owned and non-writable by the application. Do not put root custody below a
publisher-writable home. Symlink paths are refused. The application UID/GID is
existing; this tool creates no account or credential.

Before activation, resolve the **current** native/KVM/container route from the
receiving placement. The executor does not create networking. Retain the
existing restricted edge socket for a KVM; do not replace it with a container
proxy. Container/private listeners are likewise explicit preselected operator
resources, not public binds. Grant collisions for service, private receiving
port, code root and own prefix are refused. Reserve the requested path with one
exact Caddy insertion anchor ending in `s-<key>`, where key is the first 24 hex
characters of SHA256 of canonical `{home, owner, service}`. Place it **before**
applicable catch-all handlers. Existing differing prefixes/marked blocks refuse.
The existing finite Caddy CAS/reload journal is reused, with no whole-gateway
replacement. Changing a route capability requires explicit owning reconciliation;
it does not silently overwrite an existing block.

Every generated slot block also answers the exact prefix without its trailing
slash (`/<name>`) with a `308` redirect to `/<name>/`, preserving the query
string (`/<name>?a=1` -> `/<name>/?a=1`). The redirect lives inside the same
`# BEGIN/END home-service:s-<key>` block, before forward-auth, and matches only
that exact path; it reveals nothing beyond the public prefix. Its target uses an
explicit `*` matcher (`redir * /<name>/ 308`) because Caddy would otherwise read
a leading-slash argument as a path matcher.

Blocks written before this redirect existed are upgraded by the owning
reconciliation: when the existing marked block equals **exactly** the current
rendering minus the redirect, the writer replaces that block in place through
the same CAS/validate/reload journal (re-run the slot's route operation, e.g.
`service_routes --config <route declaration>` with its capability call, or a
redeploy). Any other difference in the block still refuses with
`service_concurrent_route_preserved`; other blocks are never touched.

The code directory is deliberately separate from private receipts: the service
UID must be able to traverse and read its code without reading control state.
Use actual paths outside the systemd protected Home/tmp surfaces; retain the
private externally stored application data through its supported storage writer.

The fixed generated unit is `dm-home-service-<key>.service`. Initial deployment
refuses an existing unknown unit; successors require the exact retained unit.
The selected own unit is enabled for boot and started. The service runs as its
selected non-root identity, with read-only system and inaccessible home,
no privileges or capabilities, fixed writable state, 32MiB private tmp, bounded
memory/CPU/tasks/restarts and rate-limited journal output. Node readiness requires
the actual manager PID/entry, generated unit bytes, PID-owned loopback listener
and exact health body. An unrelated occupied port is preserved before selection.
The receiving invocation has a 95-second hard deadline including lock acquisition;
the gateway transport has a 100-second deadline. A receiver whose selected
`archive_bytes` exceeds 32 MiB adds one second per started 4 MiB above it to
both (2 s at 40 MiB, 56 s at 256 MiB) for the package transfer.

The gateway's new `/service-access/s-<key>` is a **read-only forward-auth**
decision under existing browser identity. It checks current capability, exact
committed own App version and current audience on every request. The audience
is evaluated before identity is required: when the current committed App
audience is `{"visibility": "public"}`, anonymous visitors are served
(signed-out document navigation, API and WebSocket upgrade all return 204) under
the same current-capability, exact-version and pending-deployment checks; a
pending newer deployment closes access until it is finalized. While a public
slot cannot be verified (pending deployment, a registry/backend publication
projection race during a sync, an unreachable Home backend, or a journal/store
error) the gateway answers `503` with `Retry-After: 2`, never `401` or a
sign-in redirect: signing in could not help, and a GLB/texture loader must not
be told to authenticate. One immediate re-check absorbs a single racing
observation first. Non-public audiences keep their 401/302/403 answers. Missing, foreign
or revoked identity is denied for a personal (paired-human, individual or Tribe)
audience. Unsafe browser methods require the exact Home Origin for every
audience. For a non-public audience, signed-out document navigation returns
through existing shared SSO to only the capability's local path, and
unauthenticated API or WebSocket access returns 401. It mints no
identity or session, for public or personal audiences. Node receives no
owner Authorization token or caller-supplied actor headers. Authentication is
enforced by the route rather than a package's assertion that it handles login.
Direct private listener access must remain restricted to the selected edge.
The route forces private/no-store responses independently of package cache headers.

**Public decision cache bound.** A browser loading a public App (a 3D scene,
for example) sends hundreds of parallel asset requests, each with its own
forward-auth check, and every uncached check asks the Home backend
(0.2-0.5 s). The gateway therefore reuses a *positive* anonymous decision for a
public slot for at most `ACCESS_CACHE_SECONDS` (5 s), in process, one entry per
slot (at most `MAX_GRANTS` entries). The slot's newest journaled operation is
re-read on every request, so the audience of a new (pending) deployment counts
immediately, inside the bound. The
cached entry also serves signed-in visitors: an anonymous allow means both the
journaled and the live App audience are public. Owner revocation, a capability
or audience change, or an unpublished/replaced App version take effect within
the 5 s bound. Denials, `503` answers and non-public (human, individual,
tribe) audiences are never cached and are checked on every request.
Concurrent misses for a slot share one backend lookup (singleflight); its
waiters receive the same answer, or `503` after 15 s
(`ACCESS_FLIGHT_WAIT_SECONDS`). A restart empties the cache.

## Per-service package limits

Limits belong to the operator's receiver capability, not to the package
contract or the owner's request. The three optional receiver fields
`archive_bytes`, `unpacked_bytes` and `file_bytes` select one service's
intake bounds; absent fields keep the defaults above, so a receiver without them
keeps its exact canonical bytes and capability digest. Hard ceilings are 256 MiB
archive, 256 MiB unpacked and 96 MiB per file (`file_bytes` may not exceed
`unpacked_bytes`). The 4096-file bound is shared by every service.

Every enforcing step reads the same selected receiver:

- the gateway fetch of the committed package from the own Home broker stops at
  `archive_bytes`+1 bytes and verifies digest, members and inventory against the
  selected limits before dispatch;
- the gateway passes only that grant's `archive_bytes` to its fixed command as
  `DM_HOME_SERVICE_ARCHIVE_BYTES`; `service_socket` bounds its relay by it
  (never below the historic 64 MiB relay floor, never above the ceiling);
- the receiving executor (`service_runtime`, also behind `service_remote`)
  reads its own protected receiver config and enforces the same limits on the
  envelope, archive, each member, the unpacked total and the installed tree.

The capability digest binds both copies, so the gateway grant and the receiving
`receiver.json` must carry identical limit fields. The Home publisher stores
and serves own artifacts without a size cap of its own, so a package published
with `home.py publish` needs no publisher change.

Packages are streamed, never held whole. The gateway spools the fetched archive
to a private file under its deployment `state` directory and writes the
canonical envelope with base64 produced chunk by chunk. The executor parses the
canonical envelope's small fields, decodes the package string chunk by chunk
into a private 0600 spool under its `root`, verifies it, copies each member
with a second digest check and removes the spool on every exit. Measured for a
255.5 MiB / 702-file archive with one 90 MiB member: about 31 MiB peak RSS for
the gateway step, about 31 MiB for the executor and about 28 MiB for the socket
relay; gateway plus executor completed under a single `MemoryMax=96M` cgroup
(page cache is reclaimable). Existing `MemoryMax=384M` executor units need no
memory change. Receipts carry the full inventory and are bounded at 2 MiB, so a
package with several hundred files no longer exceeds the old 64 KiB write bound.

Raise the receiving executor unit's `RuntimeMaxSec` (and any socket worker
limit) to at least the extended deadline plus 15 seconds, e.g. 175 seconds for
a 256 MiB receiver, and size the receiving code filesystem for three releases
plus one spool. Selecting or changing limits on an already deployed receiver
changes its capability digest: completed records remain valid for access (the
gateway accepts a grant that differs only by these limit fields), but the next
deployment must use a new request ID; the exact running code is not restarted
when it is merely reattested.

Retiring an ad-hoc limit fork (e.g. Holodeck's 40 MiB build): set
`"archive_bytes": 41943040` in both its gateway grant receiver and its receiving
`receiver.json`, point its executor unit and socket client at the merged
revision, keep its existing `--receipt-limit` and `receipt_limits` selection,
and verify one reattestation request before removing the fork.

## Continuation, rollback and bounded retention

The existing OperationJournal records the full exact request and capability;
another request cannot replace pending work for the same service. A transport
timeout is uncertainty. Retry the **same** request. Its receiving journal is
observed first; a retained dispatch is never restarted again. If the receiving
writer proves the operation absent under its lock, the identical idempotent apply
can proceed. Failed/unknown startup remains unconfirmed for owning recovery; the
tool does not invent success or automatically restore application data.

Runtime-ready alone is not publication completion. The owner command publishes
the ordinary own App link, then finalizes exact resource/version/URL/audience.
An interrupted link/sync uses the existing publisher's exact idempotent retry.
Until its finalization a first deployment remains closed. While a newer
deployment is pending or uncertain, the last finalized publication keeps
serving, only to those whom **both** audiences allow (the finalized one and the
pending one). Neither release's code reaches anyone the finalized audience did
not already admit, and a narrower pending audience applies at once.

A definitive refusal closes its request. When the receiver answers `refused` to
the only dispatch a request ever had, or the package could not be fetched and
verified before any dispatch, nothing changed: the journal keeps the request as
`compensated` with its reason, the owner receives `{"state":"refused","error":…}`,
and the slot accepts the next request. Repeating the refused request returns the
same retained reason; correct the cause and send a **new** request ID. A refusal
that follows an uncertain dispatch proves nothing about that dispatch, so the
request stays open: retry the **same** request. While one is open, any other
request for that service answers `{"state":"blocked","error":"service_pending_operation"}`
and names the pending request and its last error.

Requests refused before this rule existed may still be open. Retrying the same
request, once its cause is fixed, observes the receiver and applies it.
No family invitation or live microphone/model is needed for technical checks.

For compatible rollback, select a retained previous package with a **new** request
ID and `previous` equal to the actual current code digest. State schema and data
directory remain unchanged. Unknown unit/route replacement is preserved. Keep
current, predecessor and one candidate release (at most three times the
selected `unpacked_bytes`: 384 MiB by default, 768 MiB at the ceiling), plus one
transient archive spool of at most `archive_bytes` in the receiving `root`
and one in the gateway deployment `state` directory while a transfer runs; verified
older code is pruned on later selection. Pending dispatches prevent pruning.
Receiving receipts default to 128 (at most 2 MiB per receipt). For one
existing target the operator can pair an executor `--receipt-limit` with
the same value under the gateway's `receipt_limits`, keyed by the normal
Home/owner/service target key. Both bounds allow up to 512. The override
is outside the grant and receiver descriptors, so package identity and
request receipts remain valid. Select the executor first. The gateway
retains its aggregate 4,096-operation ceiling across 32 grants, with
admission and counting in one write transaction. The per-target receiving
receipt bound at 512 is 1 GiB at the 2 MiB maximum per receipt. Exact retries
still read their original records after capacity is reached. Restore the
gateway code and configuration together if withdrawing an override. An older
valid limit below the retained count still preserves exact lookups and
blocks new admissions for that target. Retain operation identities and
their receipts when planning lifecycle retention. Ordinary own Home
publication history keeps its existing policy.

## First receiving cases and remaining acceptance

Oliva's already running service is not proof that this candidate selected it.
Homes must bind its actual immutable package, KVM profile, Node24, external state,
enforced storage, restricted socket and prefix to this writer. The candidate
never takes over an unknown active unit or starts a second listener to replace
it. Any necessary first unit handover belongs to the existing scoped service
writer and must preserve the original state and practical rollback. Original
Sites publication stays untouched.

Eko and each child use the same operation only after their own selected
capability and actual native/container transport are installed. Shared availability
does not copy Oliva's grant, account, code choices or private data. Install this
guide's owner command/pointer with each receiving publisher through the current
shared tool update route, rather than leaving the procedure only in chat.

Source tests cover package validation, real receiving file writes and immutable
selection with a simulated manager, exact retry after a lost manager reply,
rollback preserving data, Caddy composition conflict, authenticated owner scope,
actual Registry closure and actual Home HTTP own/foreign/anonymous checks.
These are not production systemd/Caddy, KVM/container transport or family-device
acceptance. At receiving selection, use the one real own service journey to
verify those boundaries, including no-auth/foreign denial and authorized serving.
No new approval quorum, provider call, background worker or enrollment is needed.

V1 supports public, paired-human, individual and Tribe audiences. A VPN-only
service route is explicitly unsupported and refused; it is never downgraded to
public. Existing static VPN publication remains unchanged. The owner command
also refuses a same-ID App entry pointing elsewhere or using a different
audience/application mode, preserving an original Sites or other publication.
Resolve an explicit audience move through the maintained publisher's audience
writer; do not create a duplicate or overwrite unrelated content implicitly.

Distinct App readers behind a shared Host-routed upstream remain separate maintenance
targets. The same proxy address must not collapse their independent live voice locks.

### Gateway with NoNewPrivileges

Keep the existing Home sandbox. A gateway with `NoNewPrivileges=yes` cannot
acquire privilege through `sudo`; successful operator-shell execution is not a
receiving transport test. For a local privileged worker, use the fixed systemd
`Accept=yes` Unix socket transport and `clusterctl.homes.service_socket --socket
/run/daimon-home-services/SELECTED.sock`. The protected socket/service unit fixes
the entire executor argv and config; the client relays only the existing
bounded JSON envelope in 1 MiB chunks (bounded by the gateway-selected grant's
archive limit), half-closes stdin, and reads at most16KiB. Root owns the
socket and nonwritable parent directories; grant socket group access only to the
existing gateway user. Preserve worker deadlines/resource bounds and its exact
runtime/route capability. Do not accept commands, paths or service selection on
that socket. A disconnected reply remains uncertain; inspect the existing
journal and retry only the same retained request. No gateway sandbox or broad
sudo/login policy change is needed.

### Dedicated remote operation access

A remote worker uses a dedicated locked-password transport principal and key,
never an existing administrative login. The forced command
`clusterctl.homes.service_remote.forward` accepts only an installed operation
name; root's separate closed declaration fixes its runtime/route configuration
or protected host wrapper. A narrow sudo rule names each exact permitted
operation. Shells, arbitrary commands, port forwarding and unknown services are
not part of this route. Keep existing administrative principals, keys and SSH
admission unchanged. The transport key remains operator-only; local fixed Unix
workers provide the existing sandboxed gateway with this transport.

Maintenance forwards the existing finite guard stream, but matches its public
bootstrap and exact configured application, script digest, uid and health URL
before running the installed protocol as that application's user. It never runs
caller-supplied source or accepts a different application target. Host/container
wrappers select one exact instance and its own protected operation declaration.

When rotating only protected operator transport metadata, preserve original
operation IDs and receipts. A new explicitly identified attestation request may
bind the same exact immutable package to the new capability. The receiver verifies
its current files, selected unit and health and does not restart healthy identical
code. An already complete exact Caddy block can be observed against the actual
loaded configuration without another reload, even when operator guard metadata
has rotated; conflicting or incomplete operations still fail closed. Keep current
state and compatible rollback, and qualify the actual dedicated transport and
cross-service refusals before declaring adoption.

### Prepared route and refreshed maintenance coverage

A new service can reach a healthy receiving runtime while the shared Caddy writer
correctly refuses a missing current web/voice maintenance target. Keep the exact
service request, package digest, ready runtime and prepared route; do not start a
new request or reset the journal to hide that refusal.

The route writer accepts refreshed protected operator guard metadata only while
the operation is `prepared`, the actual Caddy file/live configuration still match
the original preimage, and the generated candidate bytes plus adapted
configuration are exactly unchanged. It retains the original prepared checkpoint
under its old pin digest, within the existing16-receipt bound, before binding the
same candidate to the new metadata. Fresh authorization and every current
maintenance guard still apply before any file write/reload. A changed route,
concurrent file edit, dry run, revoked authority or `reload-intent`/unknown effect
cannot use this path. Observe an uncertain reload; never rebind or dispatch it.

When the shared Caddy file was edited and loaded by its operator after the route
was prepared, that candidate can never be published. Repeating the same request
recovers it without operator repair, when all of this holds: the operation is
still `prepared` (it never reached a reload), its retained candidate selects the
same name and route, the current file is neither its preimage nor its candidate,
and the gateway runs exactly the current file, checked again after authorization.
The old operation stays as `stale-<operation digest>.json`, within the same receipt
bound. If the current file already holds the route, it is recorded as complete
without a reload; otherwise it is prepared again under the current guards. A
different route or name, a file that is not the loaded one, a dry run, revoked
authority or a `reload-intent` never takes this path.

The route executor writes `service_route_refused: <closed reason>` to its standard
error, and its caller still receives only `unconfirmed`. A fixed socket unit with
`StandardError=journal` keeps that line in its unit journal: check it when the
unit is activated. A `route_command` run directly by the gateway, or forwarded
through the remote transport, does not keep it; run that executor's journal-backed
unit to learn the reason before correcting guard metadata.

Update only the affected protected declaration and its receiving capability,
using actual current health/source/owner metadata. An existing live target is not
permission to start, enroll, update or otherwise activate a held companion.
Repeat the original deployment request through the ordinary owner command after
that technical correction. The central deployment writer reconstructs the old
grant hash by removing exactly one newly added maintenance target from the
current protected declaration; every other grant byte and the exact request
must match. This proves a strictly additive guard correction without rewriting
the original immutable intent, creating a new target operation or weakening
finalization/access checks. Removals, replacements, multiple edits and receiver,
transport or route changes refuse. A healthy existing runtime retains its PID
and invocation rather than restarting during this recovery.

The finite route executor's task bound must cover every selected maintenance
guard plus its transport processes and the Caddy control CLI. Qualify the
actual bound: eight guarded receivers required 96 tasks on the Holodeck
receiver; 32 caused a kernel-confirmed fork rejection before the reload reached
the Caddy admin API. Preserve the original reload intent. Operator recovery
requires exact candidate/preimage pins, observed unchanged live configuration
and reacquired guards before finishing that selected reload; a lost reply alone
is never evidence that another reload is safe.
