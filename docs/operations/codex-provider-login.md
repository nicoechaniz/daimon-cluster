# Recover a hosted Codex provider login

A device login updates persisted credentials. An already-running native daemon
can still hold the old credentials and report `401 token_revoked`; workspace
routing may surface it as JSON-RPC `-32603`. That code alone is not a diagnosis.
Inspect the native error, current credential validity and actual thread history.
Do not create a new conversation or replay an uncertain input to repair login.

The maintained operator is `tools/refresh_hosted_codex_login.py`. Run it through
the existing authorized Incus administrator with an owner-private configuration:

```sh
sudo python3 tools/refresh_hosted_codex_login.py --config /private/receivers.json
```

The config has schema `cluster.hosted-codex-login/v1`, `source_login` (an existing
native Codex auth file), and an explicit `receivers` list. Each receiver declares
`name`, `instance`, `home`, `uid`, `gid`, `account_sha256` (SHA256 of the selected
account ID), `code` (its existing qualified Cluster code), `binary`,
`native_helper` (its maintained Telecodex activity client), and `units` (its
selected native/listener/activity services). Keep this installation data and all
credentials outside Git. An excluded receiver remains unchanged.

The operator checks the selected account before provider access or installation.
A valid receiving login is retained even when its bytes differ from the source.
Only an invalid receiving login can be replaced by a valid same-account source.
Replacement quiesces the selected services, retains the exact private preimage,
checks it again and uses the existing `install_shared_cache` API. Failure before
installation restores that preimage; previously active services are restored.
It never installs one human's account over another's.

The native verification first reads account/rate-limit state without refreshing.
If necessary it uses `account/read` with `refreshToken:true`: the native auth
manager reloads a changed file under its account guard before asking the provider
to refresh tokens. A second account/rate-limit success is the useful proof. No
model turn, bot polling, Matrix attention, global Stop or input replay occurs.
The operator exposes only bounded outcome metadata, not account details or tokens.
If the source also needs device login, report that actual missing human action;
`codex login status` alone does not prove a token is accepted by the provider.

An explicitly authorized account change is distinct from same-account renewal.
Compare the persisted selection with the running native `account/read` result;
`refreshToken:true` does not establish that a different account was adopted.
If the daemon still selects the previous account, use scoped native service
maintenance after observing that no native threads are loaded. Preserve existing
sessions, goals and pending output, then verify the new native account and actual
rate-limit response. Update the private renewal binding to the selected account
so subsequent same-account renewal remains usable. Never consume a provider's
reset credit merely to inspect the available quota.

## Slow native startup

The native daemon CLI has its own short readiness deadline. A timed-out `start`
can leave a legitimate child still starting. The hosted supervisor must retain
that process for a bounded 180-second startup window and reuse idempotent native
start, instead of exiting immediately and letting systemd kill the child's
cgroup on every retry. A persistent failure remains visible after that window.
Reuse the shared [native supervisor](../runbooks/native-codex-supervision.md)
from Cluster #288, including its supported content-addressed maintenance drop-in.
This changes supervision, not the daemon version or its stored conversations.

An already-running supervisor adopts the correction at its next maintained
service activation; installing bytes alone does not claim that code is loaded.
Do not restart working paid conversations merely to repeat a startup test.

## Receiving record, 2026-10-21

Oliva's renewed persisted login was already valid while its running process
reported token revocation. A scoped native/listener recovery and retained native
startup restored successful native account and rate-limit requests; Casa's
existing history remained readable. No earlier failed request was replayed.
Human Telegram acceptance remains separate. Eko's separately selected account
is explicitly excluded from this renewal procedure.

## Preventive shared-account recovery

A revoked native token, expired historical cache or missing `auth.json` does not
prove that a human must log in. Inspect current `accountSession/list`, selected
workspace, `account/read` and quota state, then the existing account's authorized
custody and live shared source. Do not install an alternate account, impersonate
another being, or copy a peer's login merely because it is reachable. The original
protected sharing grant must cover this exact account, plan owner and receiver.
Provider-required MFA/consent remains real; demonstrate that dependency before
creating a human-only pending action. Do not ask the human to repeat work while a
valid authorized source or supported same-account refresh remains available.

`tools/renew_shared_native_auth.py` validates that held account/profile/grant,
original plan pairing and separately observed native workspace all match. It
reuses `install_shared_cache` for an absent or identical receiving cache and
preserves any different file. Absence of the legacy file never invents a new
identity: observed native workspace is required. Use the existing replacement
writer for an invalid nonempty cache with a retained exact preimage/CAS.

For a changed same-account cache, Core's `account/read(refreshToken=true)` uses
its existing refresh guard to reload different persisted auth before requesting
a token refresh. This avoids unnecessarily rotating a shared refresh token.
Verify current account/workspace and actual quota/catalog response afterward,
plus unchanged native/listener/Matrix process identities. Never replay failed
model inputs. A successful provider metadata request is not a human response.
Keep one small result per receiver and the original unresolved operation. Remove
only consumed task-owned credential staging after exact receiving verification;
never publish credential bytes or put them in command arguments/diagnostics.

## Shared-login renewal across bodies

Several bodies can hold copies of one account's Codex login. Every copy carries
the same refresh token, and the provider rotates it on each refresh. The first
client that refreshes keeps working. The other copies stop when their access
token expires, about ten days after the last refresh. On 2026-12-15 five
holders' copies expired together: their bodies had moved to another harness,
nothing refreshed them, and their daily memory workers and native daemons got
`unauthorized`.

`tools/renew_shared_codex_login.py` keeps every copy current from one renewer
body. Its owner-private config (`cluster.shared-codex-login/v1`) names the
holders as existing preventive-sysops targets with their homes. It also names
the SHA256 of the selected account ID, the renewer's Codex binary, a private
runtime directory and a state directory. Each finite pass does the following:

1. It observes each holder and reads bounded metadata only: file and account
   digests, last refresh, access expiry and a provider catalog check.
2. It selects the valid same-account copy with the newest refresh as the source.
3. If the source is older than `refresh_after_seconds` (default six days, before
   Codex's own proactive refresh), it refreshes the source once. The refresh
   runs on the renewer in a private temporary Codex home, through the native
   app-server `account/read(refreshToken:true)`, and its result is verified.
4. It installs the source on each holder whose copy differs. The install uses a
   compare-and-swap on the previous digest and keeps the exact preimage under
   `~/.codex/provider-login-history/<sha256>/auth.json`. It never touches a
   different account.
5. It asks each changed holder's running native daemon for a guarded reload,
   through the body's own maintained activity client. The helper is found in
   the working directory of one of the owner's running services. A second
   success on account and rate limits is the proof.

Credential bytes travel only on the transport's stdin. Argv, output, logs and
`status.json` carry metadata only. A pass starts no model turn and replays no
input.

`--force-refresh` performs a renewal now. `--reload-all` also reloads unchanged
holders. Use it only once after the helper discovery changes: a daemon that
already holds the current file treats `refreshToken:true` as a real refresh.
The next ordinary pass then redistributes that newer copy.

Receiving record, 2026-12-16: the renewer host runs
`shared-codex-login-renewal.timer` (user, every six hours with Persistent) for
six holders. A forced renewal installed the new copy on all six and kept each
previous file. Every native daemon reloaded with account and
rate-limit confirmation. A following pass found six identical copies and no
change. The renewer's critical-services monitor observes the job as the
`scheduled_job` target for that timer. The target was added with
`--extend-to`, which preserves the monitor's existing observations.
