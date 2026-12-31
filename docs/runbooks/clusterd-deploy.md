# Runbook: clusterd deploy (issue #20 evidence)

> Historical deployment evidence follows. The 2026-08-16 RC changes are
> source-only and authorize no service, token or host mutation.

## RC authorization boundary

Create narrowly scoped tokens; never use the removed `read,mutate` pair. A
read client normally receives `fleet:read`. Lifecycle, backup, restore,
destroy and dashboard confirmation are separate scopes.

An unattended steward cannot authorize itself with `X-Attended`. Its first
execution request returns `clusterd-human-approval-intent/v1`. Give only that
public intent to an independent human authority, sign it offline with:

    python -m clusterd.approvals --intent INTENT.json \
      --key /offline/path/human-ed25519.pem --key-id HUMAN_KEY_ID

The output is the base64url `X-Human-Approval` value. The server must be
provisioned with only the corresponding public descriptor through
`clusterd.approvals.register_authority`; it must never receive the private key.
The approval is single-use, expires within five minutes, and is invalid after
the target spec changes. This repository work does not provision a real
authority or rotate any live token.

How clusterd runs as a hardened host service on daimonmatrix.

## Topology (decided 2026-08-01)

- Code deploy target: `/opt/daimon-cluster/` (rsync from the repo, owned
  root:clusterd, group-readable). The repo stays the workspace; /opt is
  the service boundary — the service account never traverses /home.
- Runtime: `/opt/daimon-cluster/venv` (the exact committed
  `requirements.txt`, including source-pinned `daimon-matrix`) with
  `PYTHONPATH=/opt/daimon-cluster`.
- State: `/var/lib/daimon-cluster/` owned `clusterd:clusterd`.
- Identity: system user `clusterd` (no shell, no home), group
  `incus-admin` — the ADR places container authority in clusterd; the
  group gives it the incus socket directly. No setuid sudo path: the
  adapter tries the socket first and only falls back to sudo for
  interactive operators (`clusterctl/adapters.py:_sudo_runner`). This
  keeps `NoNewPrivileges=true` honest.
- sudoers vestige: /etc/sudoers.d/clusterd scopes NOPASSWD to
  `/usr/bin/incus` only (kept for debugging; the service path does not
  use it).

## Install (from scratch)

    sudo useradd --system --no-create-home --shell /usr/sbin/nologin clusterd
    sudo usermod -aG incus-admin clusterd
    sudo mkdir -p /opt/daimon-cluster
    sudo rsync -a --delete --exclude __pycache__ clusterd clusterctl configs scripts steward_tools constraints.txt requirements.txt requirements-weave.txt /opt/daimon-cluster/
    sudo python3 -m venv /opt/daimon-cluster/venv
    sudo /opt/daimon-cluster/venv/bin/python -m pip install -c /opt/daimon-cluster/constraints.txt -r /opt/daimon-cluster/requirements.txt
    sudo chown -R root:clusterd /opt/daimon-cluster && sudo chmod -R g+rX /opt/daimon-cluster
    sudo chown -R clusterd:clusterd /var/lib/daimon-cluster
    sudo install -d -o root -g clusterd -m 0750 /etc/daimon-cluster
    sudo install -o root -g root -m 0644 deploy/tmpfiles/daimon-cluster.conf /etc/tmpfiles.d/daimon-cluster.conf
    sudo systemd-tmpfiles --create /etc/tmpfiles.d/daimon-cluster.conf
    sudo cp configs/clusterd.service /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now clusterd

The packaged service starts on loopback. Before replacing a unit on a host
with an existing private bridge, retain the observed bridge address in the
root-owned mode-0600 `/etc/daimon-cluster/clusterd-network.env` as
`CLUSTERD_BRIDGE_IPV4=ADDRESS`. Both the pre-start readiness check and the
packaged service use this selection. Keep existing deployment-specific
`ExecStart` overrides and their explicit binds. Steward clients outside the
host namespace select the matching URL through their existing private
`CLUSTERD_URL` environment or explicit `base_url` argument. Verify both the
host and any configured remote clients before closing the maintenance.

The virtualenv must be created only after the code is at its final absolute
pathname. Never copy or rename a prepared virtualenv: generated console scripts
retain absolute shebangs and will keep pointing at the staging directory. Verify
both boundaries before starting the service:

    sudo -u clusterd env PYTHONPATH=/opt/daimon-cluster /opt/daimon-cluster/venv/bin/python -c 'import clusterd, clusterctl, steward_tools'
    test "$(head -n 1 /opt/daimon-cluster/venv/bin/daimon)" = '#!/opt/daimon-cluster/venv/bin/python'
    sudo -u clusterd /opt/daimon-cluster/venv/bin/daimon --help >/dev/null

A running clusterd keeps working after its files stop being readable, so wrong
permissions appear only at the next start. After an install, an update or a move
to another host, check as the service account, with the release and configuration
that the effective unit selects (`systemctl show clusterd -p WorkingDirectory
-p ExecStart`):

    sudo -u clusterd test -x RELEASE && sudo -u clusterd test -r CONFIG

System group numbers differ between hosts. Copy releases by name (rsync without
`--numeric-ids`) or repeat the `chown` above on the receiving host: on
2026-12-27 clusterd did not start after a reboot because its relocated release
belonged to group `caddy`. A copy with the right group had been bind mounted over
it by hand, and that mount was not in `/etc/fstab`. Correct the release itself
instead of covering it with a mount.

## Update and rollback

Build a source-only candidate containing the same asset list as the install
command. Stop `daimon-matrix-*.service` before `clusterd`, preserve the current
`/opt/daimon-cluster` under an explicit rollback name, and move the candidate to
the final pathname. Only then create its venv and run the three validations
above. Install units from the deployed `configs/`, reload systemd, start
`clusterd` first and Matrix hosts second, then require both health endpoints.

If dependency installation or any validation fails, keep the failed candidate
for diagnosis, restore the preserved release to `/opt/daimon-cluster`, reload
systemd and restart the previously active services. A pre-deploy verified restic
snapshot must cover the old release and complete state before this sequence.

Provision each running embodiment's owner-only Matrix root and host-local
clusterd capability according to `docs/runbooks/matrix-host.md` before
expecting `/v1/weave/status` to become configured and healthy.

## Verified on deploy day (2026-08-01)

- `systemctl is-active clusterd` → active; unit: NoNewPrivileges,
  ProtectSystem=strict, ReadWritePaths only the state dir, MemoryMax
  256M, TasksMax 64, restart on-failure, After incus+zerotier.
- Health ok end-to-end: clusterctl_reachable true, audit_chain_ok true.
- Listener initially used loopback only. The current steward topology binds
  loopback plus the private Incus bridge — still no public v4/v6 listener.
- Authenticated mutation through the service: token for `nico` (30d)
  created via the CLI, `GET /v1/instances` + restart of iso-b executed
  over HTTP, idempotency intact.
- Distinct dependency health states observed live: wrong-privilege
  window showed `degraded` with clusterctl_reachable:false while
  audit_chain_ok stayed true.
- M1 residue container `smoke-1` found by reconcile and deleted.

## Reboot

The authorized 2026-08-11 drill in `host-restart-drill.md` passed service,
private-only listener, authenticated state, exact Matrix status and durability
checks. The final candidate was Cluster `94d80ba` with Matrix `915c56c`.

The unit waits up to 30 seconds for the private Incus bridge address before
opening either listener. `incus.service` being active is not sufficient: the
bridge may still be materializing during boot. The preflight probes only local
bindability on an ephemeral port, emits no address or socket inventory, and
fails boundedly instead of making clusterd crash once with `EADDRNOTAVAIL`.
On the final cold boot the preflight exited zero after two seconds, clusterd
started exactly once, `NRestarts=0`, and the boot journal contained no bind
failure.
