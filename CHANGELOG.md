# Changelog

## [2.1.3] - 2026-12-04

- Fix `--detach`: fork the already-connected process instead of re-execing the
  CLI (which lost the sudo timestamp and failed with `sudo: interactive
  authentication is required`). The parent prints the same CONNECTED line and
  the real child PID; the child inherits the authenticated root supervisor.
- Offline checks: 99 tests.

## [2.1.2] - 2026-12-04

- Add `connect -d/--detach`: sudo is validated in the foreground, then the CLI
  re-execs in a new session with logs and no terminal; `psiphon disconnect`
  stops it. No systemd unit involved.
- Offline checks: 99 tests.

## [2.1.1] - 2026-12-04

- Fix live routing: `goto 102` exclusions were `[unresolved]` because no rule
  existed at the target priority, so tailnet traffic fell back into the tunnel.
  An owned anchor rule at that priority now lets the kernel continue to other
  tools' rules (verified: `ip route get` → `tailscale0 table 52`, SSH to PVE OK).
- Offline regressions updated for the anchor; `make check`: 99 tests.

## [2.1.0] - 2026-12-04

- `psiphon init` creates `~/.config/psiphon/routing.jsonc` once (with `--replace`
  backup) so the policy is editable and replaceable by the operator.
- Routing policy is a JSONC `{ rules: [{ dst | iface }] }` list: order is the only
  precedence, later entries win; `*` matches all, `!prefix` / `!iface` bypass the
  tunnel via `goto` past the owned catch-all, so any other tool's ranges and
  routes keep working. `170*` / `10.10.10.*` are prefix patterns, CIDR v4/v6 is
  accepted, and `iface` prefixes are resolved from the kernel. No rank, table ID
  or version field in user config.
- The code stays agnostic: the shipped asset is empty; real policies live in the
  `k-network` skill. Rules are compiled into reversible `ip rule` operations in
  the existing root transaction and removed on disconnect (Ctrl-C, failure,
  remote death).
- Offline regressions cover JSONC comments, both documented cases, wildcard and
  CIDR expansion, interface resolution, ordering and exact inverse rollback
  (`make check`: 99 tests).

## [2.0.3] - 2026-10-24

- Preserve existing directly connected Linux bridge IPv4 prefixes in the owned
  VPN routing table so local Docker/VM APIs do not go to the Internet tunnel.
- Discover bridge kinds and connected routes rather than hardcoding Docker names
  or bypassing all private ranges. No physical default/gateway route is copied.
- Reverse each added route using the existing supervisor transaction on disconnect.
- Cover iproute2's real filtered JSON shape, which can omit `scope`, in regressions.
- Live DE validation: Internet egress remained tunneled; Docker lookup selected
  br-cf5f99a5c5a3 in table 18081; xsearch Unix and TCP inventories/live search worked.
  Brave rate limiting remained an explicit upstream degradation, not backend failure.

## [2.0.2] - 2026-10-24

- Add targeted `make purge` and a Rich table/JSON active-route status view.
- Bound Psiphon logs to the current 2 MiB file plus four numbered rotations.

## [2.0.0] - 2026-10-24

- Correct native UX: normal-user connect automatically authenticates sudo only
  for the network supervisor, retaining user XDG setup/config/logs/datastore.
- Elevated fixed-purpose RPC verifies a caller-owned engine path and pinned hash,
  executes an immutable sealed snapshot, and drops engine UID/GID/groups. Document
  local-install escalation trust honestly; no claim of a secure editable-code boundary.
- Save and temporarily clear competing per-link DNS domains, restoring them on
  shutdown; preserve global domains and persistent resolver configuration.
- Validate native routing across 31 country codes, then recheck five exits with
  download/upload. Germany reached 125.357/35.770 Mbps; France 125.107/38.407 Mbps.
- Live native check confirmed psiphon0 routing and nonlocal IPv6 rejection.

- Foreground native ConsoleClient packet tunnel by default, explicit proxy mode.
- Remove service management/assets; add pinned XDG engine setup, integrity checks
  and offline doctor. Ship defaults and verbatim upstream GPL inside the package.
- Pipe-owned engine supervisor with inverse network transactions and EOF cleanup,
  including controller SIGKILL. Dedicated policy routes, temporary per-link DNS,
  per-link reverse-path filtering and nonlocal IPv6 blocking; conservative preflight.
- Generic active-route status with opt-in GeoIP/download/upload; explicit region
  benchmark command. All public options have short aliases.
- Restore the missing canonical BUSL legal sentence; upstream GPL stays separate.
- Update offline build/check and explicit publish/push workflows; quality checks
  never start privileged networking or publish packages.

- Apply BUSL 1.1 to the original local wrapper, with the approved personal/
  academic production grant and AGPL-3.0-only Change License on 2030-10-24.
  The unchanged Psiphon tunnel-core binary remains upstream GPLv3.

All notable changes to this project will be documented in this file.

Format: Keep a Changelog. Versioning: SemVer.

## [1.2.0] - 2026-10-24

- Move the editable checkout to VPNs/psiphon and reinstall the moved environment.
- Separate XDG config, cache, persistent logs and volatile PID/session data.
- Move service ownership to the repository template; generate/remove the user
  unit without agents registries, skills or symlinks. Preserve unrelated units.
- Remove the active dedicated kernel skill; k-clis/k-ubuntu only list the clients.
- Require matching reported region as well as a real HTTPS exit for readiness.
- Preserve core preferences, validate process identity and isolate offline tests.
- Reap-state checks distinguish zombies from running processes; stale metadata
  cannot kill an unrelated process or follow a foreign runtime symlink. Foreground
  execution retains its PID for the other control commands.
- Add an explicit all-region integration test, separate from make check; preserve
  measured errors rather than converting them into zero-Mbps results.
- Existing MIT wrapper licensing is retained; the official external engine remains
  GPLv3, unmodified, with its upstream artifact hash independently confirmed.

The older kernel-symlink lifecycle notes below are historical and superseded.

## [1.1.0] - 2026-10-23 - Operational validation follow-up

Verified HTTPS readiness, explicit proxy routing, live region notices, safe PID
handling, CLI/service coordination and tested crash recovery. The original
1.0.0 history and subsequent corrections are preserved below; the package's
current version is 1.1.0.

The final lifecycle check found that systemctl disable also removes external unit
aliases. Stop/disable now restores the registered canonical symlink, reloads the
user manager, and leaves LoadState=loaded, ActiveState=inactive, UnitFileState=linked.
The actual lifecycle and recovery check was repeated after this fix.

## [1.0.0] - 2026-10-23

### Subsequent validation and corrections (v1.1.0, 2026-10-23)

- Installed `psiphon` as an editable user command. Actual ports are 18081/11081;
  the original 8081/1081 entry below is historical and superseded.
- Readiness requires an active tunnel notice plus verified HTTPS/public IP,
  not merely a listening socket. Verify the reported server region.
- Disable ambient proxy inheritance, reject non-IP responses and bound probes.
- Validate process identity before stopping a stored PID; coordinate CLI/service
  modes, detect unit symlink mismatch and surface stop/disable failures.
- Exercise HTTP, SOCKS (remote DNS) and real systemd SIGKILL auto-recovery.
- Preserve measured throughput, errors and limitations in BENCHMARKS.md.

### Added

- Initial release: `psiphon` controller for official `psiphon-tunnel-core`.
- Commands: `regions`, `connect --region`, `disconnect`, `status`, `ip`, `speed`,
  `service install|uninstall|status` (systemd user unit, no sudo).
- Local proxy endpoints: HTTP 127.0.0.1:8081, SOCKS 127.0.0.1:1081.
- Real speed measurement through the tunnel (Cloudflare speedtest via proxy).
- Direct-vs-tunnel egress IP comparison.
- Official Psiphon binary wiring (`bin/`, fetched from Psiphon-Labs binaries repo).
- Base config `assets/psiphon.config` (official server-list keys, indistinguishable TLS).
- systemd user unit template (hardened, `%h` paths) — source of truth in the
  kernel skill `k-psiphon` (`assets/psiphon.service`), symlinked to
  `~/.config/systemd/user/psiphon.service` via `assets/links.jsonc`.
- Project standards per k-project: CONTRACT.md, Makefile, LICENSE, tests/ scaffold.
- Quality gate green: `make check` = ruff lint + format + pyright (0 errors) +
  5 pytest smoke/behavior tests (help, regions table, active-config write,
  stopped status, busy-port preflight fail-loud). Console entry point
  `psiphon = "psiphon.main:app"` (Typer official pattern; avoids the
  `__init__.main` function shadowing the `psiphon.main` submodule).
