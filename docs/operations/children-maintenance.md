# Maintenance for a managed guest fleet

Keep the receiver inventory and its operational evidence in the authorized
operations register. The public tools consume the selected inventory from
operator-owned configuration.

The daily inventory consumes a `cluster-children-daily/v1` JSON configuration.
The `targets` array names the host first with a null `instance`, followed by
four guests with distinct IDs and Incus instance names. An application-unit
selection must cover exactly those IDs. Include browser components for guest
targets only. Pass `--config` to `tools/children_daily.py` and use the selected
scanner and helper hashes from the receiving deployment.

The package coordinator uses the same root-owned, private inventory when
running `tools/children_package_maintenance.py --fleet`. An alternate
`--fleet-config` is available for a deployment with a different inventory path.
Maintain the deployment's existing systemd confinement and its state
directory. Package transactions select reviewed versions and reconcile durable
intent before considering another install. Daily inventory and package
receipts identify separate effects.

Treat stale observations, incomplete coverage and confirmed applicability as
separate states. Check package and application receipts at the receiver before
claiming a fix. Keep paired human access, signed identity, and paused work
under their existing owning controls.

## Updating glibc in a guest

The Brotli policy pins the three `libc-bin` files its library trigger runs:
`libc-bin.triggers`, `libc-bin.postinst` and `/usr/sbin/ldconfig`. A glibc
update changes them, and from then on the guest maintenance stops with
`changed_library_trigger_runtime` and the daily unit fails. Refresh the pins in
the same work as the update:

1. In a guest, `apt-get download libc-bin` and compare the archive's SHA-256
   with `apt-cache show` for the installed version.
2. Compute the three digests from that archive (`dpkg-deb --fsys-tarfile` and
   `--ctrl-tarfile`), never from the installed files alone, and check that each
   guest has the same ones.
3. When `triggers` or `postinst` changed, read the difference before accepting it.
4. Change `trigger_runtime` in
   `support/children-maintenance/brotli-package-policy.json`, install the
   reviewed file as `/etc/children-maintenance/brotli-package-policy.json`
   (root, mode 0600) in every guest, and run the daily unit once.

## Updates that wait for an open browser

A browser package is never replaced while its browser runs, and maintenance
never closes the browser. The daily fleet receipt records that wait as
`waiting: browser_active` with the time it began in `waiting_since`. Inside the
three-day window the daily unit succeeds, with `within_window: true` and
`complete: false`. After three days the guest reports `browser_window_missed`
and the unit fails until the update is applied. Any other deferral fails the
same day, and an unrelated failure, or a guest that was not reached, does not
restart the wait.

In the guest, a run that only waits exits with status 75. The guest unit must
carry `SuccessExitStatus=75`, so the Brotli command after it still runs and is
checked the same day. Without that line the unit stops there and the guest
reports `guest_package_coverage_degraded`: a wait is never assumed. Install the
same release in the four guests and on the host, guests first.

The companion browser is on demand: a task that opens it stops it when done
(`daimon-browser stop`). When a window is missed, first check that nobody is
using that browser, then stop it with the same command as its own user and run
the daily unit again. Leave it on standby afterwards; the next task starts it.
