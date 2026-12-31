# Paseo across the fleet

[Paseo](https://paseo.sh) ([github.com/getpaseo/paseo](https://github.com/getpaseo/paseo), Apache-2.0) is an
agentic development environment: a daemon runs coding agents (Claude Code, Codex, Copilot, OpenCode, Pi and
more, each in its own worktree) and desktop, web, Android/iOS and CLI clients connect to it. Installed
2026-10-18 at djbclark's request on every machine of the fleet. Decisions (djbclark, 2026-10-18):

1. One daemon per host, all on port **7263** (upstream default 6767), bound to loopback and published on the
   tailnet with `tailscale serve --https=7263`. Never `tailscale funnel`, never a public port (the former `:3333` alias on `bigmac` was retired 2026-12-10).
2. **The Paseo relay is disabled.** Remote clients connecting to Big Mac on HTTPS port 7263
   must use the daemon password. See the
   [November 28 authentication amendment](#d19a-amendment--danndclarkus-wake-route--daemon-password-operator-ruling-2026-11-28).
3. Linux builds happen in GitHub Actions, never on a host: [github.com/frdminc/paseo-nix](https://github.com/frdminc/paseo-nix)
   (originally built on Forgejo CI as `djbclark/paseo-nix`) packs the npm release into a hash-pinned tarball and carries the NixOS module (`services.paseo`).
4. Voice mode and dictation are off on the servers (`speech.enable = false`): on, the daemon downloads about
   200 MB of speech models at startup. The Mac app keeps them.

## Hosts

| Host | Daemon | Runs as | URL (tailnet only) | Config |
| --- | --- | --- | --- | --- |
| bigmac | Paseo.app (`brew install --cask paseo`) starts and owns it; LaunchAgent `com.djbclark.paseo-desktop` opens the app hidden at login and `keepRunningAfterQuit` keeps the daemon up after quitting (djbclark, 2026-10-18) | djbclark | https://bigmac.greyhound-sidemirror.ts.net:7263 | `roles/paseo_desktop` (`just paseo-desktop-apply`; `just paseo-desktop-check` first): `~/.paseo/config.json` keys, one serve per `paseo_desktop_serve_ports` entry (7263) and the LaunchAgent |
| mac | Paseo.app (desktop-managed daemon) | djbclark | https://mac.greyhound-sidemirror.ts.net:7263 | Other Mac, full-mesh peer of bigmac/vps-hub/dann (`docs/relay/PASEO-DAEMONS.md`) |
| vps-hub | `services.paseo` (systemd `paseo.service`) | djbclark, with host-local logins in `/home/djbclark` and state in `/home/djbclark/.paseo` | https://vps-hub.greyhound-sidemirror.ts.net:7263 | `nixos/vps-hub/configuration.nix`; Paseo and its agents run in `agents.slice` (MemoryMax 3G) |
| dann | `services.paseo` (NixOS x86_64) | dann, state in `/home/dann/.paseo` | https://dann.greyhound-sidemirror.ts.net:7263 | Keeper VPS (`dann.dclark.us`), full-mesh peer (`docs/relay/PASEO-DAEMONS.md`) |
| ~~get.sipb.cloud~~ **retired** (djbclark, 2026-12-05; its tailnet node has been offline since about 2026-11-15; no longer a deploy or update target) | was `services.paseo` in the image (`hostName = "get"`: clients would show the container ID) | djbclark; state `~/.paseo` on `/persist` | https://get.greyhound-sidemirror.ts.net:7263 | `~/src/get` `nixos/paseo.nix`; the TSI port shim is preloaded; get's Tailscale shields are down for this (get `docs/runbook.md` 8.4) |

**vps-primary is deprecated** (2026-11-29). Use vps-hub for VPS agent work and new
NATS coordination. Keep the [old host runbook](agents-vps-primary.md) for historical reference.

Clients: the Mac app adds the other two as hosts (Settings, Add host, Direct connection, `<name>.greyhound-sidemirror.ts.net`,
port 7263, SSL on); the Android app on the stayturgid phones the same way over Tailscale; any tailnet browser
opens the URLs above (the bundled web UI); the CLI takes `--host wss://<name>.greyhound-sidemirror.ts.net:7263` (the bare `<name>…:7263` form fails with HTTP 400; checked 2026-10-30)
(the local daemon needs no `--host`).

Status 2026-10-18: all three daemons answer `/api/health` and the web UI over the tailnet (vps-primary at
site-djbclark f919386, get.sipb.cloud at image `ci-eb12788`, Mac app 0.11.4). Android `sh.paseo` 0.11.4 (stayturgid
`bootstrap_apks`, `just deploy-apks`) is on s24 and t2e; hd8 and p7a were off the tailnet and get it on their
next `deploy-apks`. t2e has all three hosts. On s24 the app ignores taps (finger and adb alike, even
after `pm clear`); djbclark will debug it later.

## Agent providers

Use the native `grok` provider for SuperGrok CLI sessions. Cursor CLI and its
Pi provider are retired from the site. Cursor Bugbot, Grok Build, Grok Bot, and
the Trail hooks under `~/.cursor` retain their existing setup.

To retire an existing cursor-agent ACP override, remove the `cursor` entry
from `agents.providers` in the host's `~/.paseo/config.json` with an atomic
edit, preserving the other providers and file permissions. The deployed CLI
requires replacing the entire object for dynamic keys, so avoid passing that
object on the command line. Apply the saved provider map with
`paseo daemon reload --json`. A daemon restart requires its own maintenance
window.

## Pool readiness checks

The fleet watcher checks the enabled Paseo catalog and the aiuse routing report.
On Linux, use the `paseo-pool-health.timer` files in
[`roles/site_agents/files`](../roles/site_agents/files/) for a local check.
For a host without a notifier credential, run the same check from a monitoring
host with a working `hermes-ping` and an already verified SSH alias for the target.
Keep one notification owner per target.

From the monitoring host, run the preflight with the SSH alias in place of `remote-agent`:

```sh
python3 bin/check_pool_health.py --ssh-host remote-agent --check-only --json
```

SSH uses noninteractive authentication and strict host-key checking, with agent
and port forwarding disabled. The target needs `aiuse` and `paseo` on the user
PATH, with an aiuse sampler keeping the quota snapshot current. Keep the
sampler's `[sampling].idle_interval` comfortably below
`[analysis].fresh_threshold_seconds`. For example, use a 900-second idle
interval with a 1,800-second freshness threshold.

The collector reads run on the target. Alert delivery and a separate state
file for each alias stay on the monitoring host. An unreadable source or stale
snapshot alerts on transition and re-arms after the source recovers. [OpenSSH configuration](https://man.openbsd.org/ssh_config)

For a recurring check on a Linux monitoring host, install the checker as
`~/.local/libexec/check_pool_health.py` and make it executable. Install the
`paseo-pool-health-ssh@.service` and `paseo-pool-health-ssh@.timer` templates into
`~/.config/systemd/user/`, then enable the instance for the alias:

```sh
systemctl --user daemon-reload
systemctl --user enable --now paseo-pool-health-ssh@remote-agent.timer
```

Use `--expect-provider` and `--expect-pool` in the preflight or a per-instance
service override to require entries that may never have appeared.
Provider entries in the catalog are readiness signals. Account and quota checks
still determine which pools are usable.

## Who may reach the Mac's daemon (Tailscale grant, 2026-11-21; port 3333 retired 2026-12-10)

A Tailscale grant restricts network access to Big Mac on TCP port `7263` (the former `:3333` alias was retired 2026-12-10). Remote clients
also need the daemon password described in the
[November 28 authentication amendment](#d19a-amendment--danndclarkus-wake-route--daemon-password-operator-ruling-2026-11-28).
The former single grant `* -> * ip *` was split three ways, keeping all other access as it was:

1. `* -> *` on every TCP port except 7263, plus all UDP and ICMP (grant `ip: "*"` means TCP, UDP and ICMP).
2. `* -> ipset:all-but-bigmac` on tcp 7263: the other Paseo daemons (vps-hub, mac, dann; get is retired) stay reachable.
   The vps-hub daemon is at `https://vps-hub.greyhound-sidemirror.ts.net:7263`.
   The ipset lists the tailnet ranges and the approved subnet and app-connector routes, minus bigmac;
   **add any newly approved subnet route to it.**
3. `ipset:paseo-bigmac-clients -> ipset:bigmac` on tcp 7263: bigmac itself, the other Mac `mac`
   (admitted 2026-12-05), `defeat`, the Paseo Android phones (s24, t2e, hd8, p7a, m11), the operator's Windows PC
   and `dann` (keeper wake route), IPv4 and IPv6. vps-hub is also in this set on IPv4 and IPv6. vps-primary
   is not in it and is denied on port 7263 (D1.9a check 3, verified 2026-12-05 after the ACL fix).
   **A new client device of this daemon needs its two addresses added here.**
   If bigmac's Tailscale addresses change again, update both `ipset:bigmac` and
   `ipset:paseo-bigmac-clients`. D1.9a daemon password authentication still applies.

The policy carries `tests` (allowed phones accept, vps-primary and another user's device deny, Funnel and ssh
paths still accept), so the admin API rejects an edit that breaks them. The policy before and after, with
their ETags, are in site-private `tailscale/2026-11-21/` (they name other people's devices, so never here).
The vps-hub change and its ETags are in site-private `tailscale/2026-12-03/`.
The 2026-12-10 port 3333 retirement policy snapshot and ETags are in site-private `tailscale/2026-12-10/`.

Roll back (restores the former `* -> *` policy; the token stays out of argv):

```sh
sudo-secretspec run --reason "roll back Tailscale policy" -- sh -c 'T=$(printf "client_id=%s&client_secret=%s&grant_type=client_credentials&scope=policy_file" "$TAILSCALE_OAUTH_CLIENT_ID" "$TAILSCALE_OAUTH_CLIENT_SECRET" | curl -sS --max-time 30 -d @- https://api.tailscale.com/api/v2/oauth/token | python3 -c "import json,sys; print(json.load(sys.stdin)[\"access_token\"])") && printf "header = \"Authorization: Bearer %s\"\n" "$T" | curl -sS --max-time 60 -K - -H "Content-Type: application/hujson" --data-binary @$HOME/ops/site-private-djbclark/tailscale/2026-11-21/policy-before-paseo-grant.hujson -w " http=%{http_code}\n" https://api.tailscale.com/api/v2/tailnet/-/acl'
```

Swap the last path segment `/acl` for `/acl/validate` to check a file without applying it.

## D1.9a Amendment — `dann.dclark.us` wake route & daemon password (operator ruling 2026-11-28)

Per `djbclark-ade` `docs/paseo-only-rearchitecture.md` **D1.9a** (merged in `djbclark/djbclark-ade#1048`),
`bigmac`'s Paseo daemon may accept redundant `VPS -> bigmac` wakes from `dann.dclark.us` (keeper) over its
existing Tailscale HTTPS/WSS `tailscale serve --https=7263` front (`wss://bigmac.greyhound-sidemirror.ts.net:7263`)
once **both** controls are active:

1. **Daemon password on `bigmac` (`roles/paseo_desktop`):**
   - Generate a token-safe random password within bcrypt's 72-byte UTF-8 limit (e.g. 32 random bytes base64url =
     43 ASCII chars), store it in `sudo-secretspec` (`PASEO_BIGMAC_DAEMON_PASSWORD`) alongside its canonical
     bcrypt cost-12 verifier (`$2b$12$...` in `PASEO_BIGMAC_DAEMON_PASSWORD_HASH`), and apply with plain:
     `ansible-playbook playbooks/paseo_desktop.yml -e paseo_desktop_auth_enabled=true`
     (do **not** wrap `ansible-playbook` in `sudo-secretspec run`, so broker credentials never enter Ansible
     fact collection or unrelated child processes; the single `no_log: true` auth task fetches only
     `PASEO_BIGMAC_DAEMON_PASSWORD_HASH` directly via `sudo-secretspec get`).
   - Restart the `bigmac` Paseo daemon for `daemon.auth.password` to take effect.
   - Local CLI callers targeting `bigmac` continue authenticating automatically via `~/.paseo/local-credential`
     (`0600`) when no explicit password is supplied; HTTP `/mcp/agents` uses its injected capability or the
     daemon password (locality alone does not bypass it); existing remote interactive clients (`defeat`,
     phones, Windows PC) enter the daemon password once.
2. **Tailscale ACL admission in `site-private-djbclark/tailscale/` (never committed here):**
   - Prerequisite: `dann.dclark.us` must first be joined to the `greyhound-sidemirror.ts.net` tailnet (as of
     2026-11-28 it is not yet a tailnet peer).
   - Copy the latest policy in `site-private-djbclark/tailscale/`, add `dann`'s Tailscale IPv4 and IPv6
     addresses to `hosts` and `ipset:paseo-bigmac-clients`, and add a `tests` entry asserting `dann` accepts
     `bigmac:7263` while `vps-primary` STILL denies `bigmac:7263`.
   - Validate via `/acl/validate` first, then apply `/acl` (saving before/after policies and ETags in
     `site-private-djbclark/tailscale/`).
3. **Required 3-part verification gate before enabling unattended keeper wakes:**
   1. From `dann.dclark.us` **with** the daemon password: `paseo --host wss://bigmac.greyhound-sidemirror.ts.net:7263 ls --json` succeeds with strict TLS certificate + hostname verification.
   2. From `dann.dclark.us` **without** the daemon password (or with an invalid password): Paseo RPC returns HTTP 401 / auth refusal.
   3. From `vps-primary` (transport/connection-only probe, holding no Mac credential and issuing no Paseo RPC): TCP connection to `bigmac:7263` is denied at the Tailscale ACL layer.

## Skills

Paseo's six agent skills are vendored in djbclark-ade (`skills/paseo*`, `skills/paseo/UPSTREAM.md`) and linked
into every TUI; `paseo-advisor`, `paseo-committee` and `paseo-handoff` fire only on explicit Paseo requests, so
the plain "handoff" and "second opinion" stay with the `handoff` skill and `acp-run`.

## Agent environment parity

The macOS `paseo_desktop` role and the NixOS `ade-paseo-host-parity`
oneshot on vps-hub invoke the same user-scoped ADE installer from the
host's canonical checkout. The installer links home instructions and
agent tools, merges the baseline Claude and Codex hook registrations, and
adds local Pi extensions. It preserves credentials and existing provider
choices. vps-hub selects the `pro` Claude profile. A Mac can set
`paseo_desktop_ade_claude_accounts` for additional installed profiles.
Install the ADE revision containing the command before applying these
adapters. Verify the destination's ADE parity report before transfer.

## Upgrading

1. Bump `pins.env` and relock `bundle/` in paseo-nix, push: the `build` workflow publishes a tarball and prints
   `PIN paseo <url> <hash>`; put that in `pkgs/pins.json` and push.
2. Verify checks in CI on `github.com/frdminc/paseo-nix` (replacing the retired `hyades-nix-build` Forgejo `nix-build` workflow).
3. Update the consumers on the runner too (`update=paseo-nix`, `attrs=none` to only lock; it prints the new `flake.lock`): vps-hub
   (`dir=nixos`, then promote, [nixos-in-git.md](nixos-in-git.md)); get.sipb.cloud is retired (2026-12-05) and no longer updated. Deploy only the pushed branch head (`~/CLAUDE.md` 36: rebuilds are shared).
4. Fork desktop builds disable the in-app updater. Upgrade them by installing a verified fork build by hand.
   Keep the daemons on one version so the apps can talk to each host.

## Qualified local fork installer (source adapter)

`bin/paseo-local-upgrade` requires controller-owned authorization at the fixed
real account home path `.local/state/djbclark-ade/forks/paseo-desktop-policy.json`.
Caller `HOME`, `--home`, `--state-dir`, a candidate marker and confirmation flags
cannot replace that policy. The file must be owned by the account, private to it,
regular and reached through protected nonsymlink parents. Missing/revoked policy
holds, including dry runs. No live installation is performed by CI.

Schema v1 requires `component: paseo-desktop`, positive integer `generation`,
`stateCompatibility: binary-only` and a literal-true `operations.activate` or
`operations.recover` grant. Each binds `transactionId`, `receiptSha256`, exact
`version`, `bundleSha256` and `previousBundleSha256`; activation also requires
`archiveSha256` and the exact CI-stamped `Contents/Resources/managed-release.json`
object `{"schemaVersion":1,"component":"paseo-desktop"}`. The marker selects managed
code but grants no authority. This installer accepts already-staged bundles, does
not download packages, and refuses pending updater archives even at the same
version (another updater's cached identity is not this transaction).

Bundle identity is SHA256 of compact UTF8 JSONL records sorted by relative POSIX
path in code-point order, excluding the root: `["d",path,mode]`,
`["f",path,mode,size,contentSha256]`, `["l",path,mode,literalTarget]`.
Mode is permission bits masked by 0777. Unicode is literal, records end in LF.
Traversal never follows symlinks; external links, special files, invalid Unicode
and unstable metadata/content/closure hold. Two complete observations include
empty directories and all files; there is no candidate-controlled exclusion.

The adapter consumes native `daemon maintenance begin/status/end --json` with
transaction/generation and a private owner token. Tokens are never logged or
journaled; end uses `--owner-token-fd 0`. Unsupported/busy/malformed status holds.
Reservation remains held across quit/swap/verification; each boundary revalidates
the current controller policy and both exact bundles. Rollback requires a fresh,
independent recover grant under a newer generation, retains both bundle artifacts,
and never restores writable state or restarts a revoked baseline. Existing
codesign, daemon PID/executable vnode, sessions/plugins and absolute old-bundle
CLI checks remain; idle observations and the local installer lock are not a drain.

The native source interface includes `daemon maintenance verify-offline --generation
N --transaction-id ID --json`. It reads only protected canonical real-account
`~/.paseo` enrollment/reservation state. Installer passes no home override to this
command, and requires the selected daemon home to match that canonical home.
An online native maintenance response comes from client methods that require
`maintenanceReservationV1=true`; the separately qualified old bundle hash binds
that CLI implementation. A live status failure is never an excuse to use an
offline file. Offline verification is used only after existing daemon/PID-lock
checks independently prove shutdown, and its generation/transaction must match
the retained BEGIN reservation. Native source implementation still requires its
own CI/adversary/security qualification; source presence is not live support.
First adoption on an unsupported old daemon remains separately operator-approved.

END releases admission. Its atomic idle-tombstone rename is the native logical
commit point, directory fsync establishes durability, and response acknowledgment
is not the commit point. The installer persists `verified-held`, then
`release-intent`, before END. Lost/uncertain END response records
`release-uncertain`, holds, and never automatically retries END, rolls back a
binary or restarts a daemon after a possible release. Reconciliation requires an
independent status observation and controller decision. Tokens remain only in
memory and private stdin, never argv/logs/journal. An interrupted holder that
loses its once-only token stays held for explicit native recovery; a new
invocation cannot invent fallback permission or silently acquire that hold.

Both legacy swap and new qualification suites run on Linux in
`paseo-qualified-upgrade`. Legacy tests inject an explicit fake controller and
native reservation in process, while using the real production authorization
checks. Former assumptions that confirmation/terminal flags, same-version cached
ZIPs or a lost native owner allow progress now assert holds. Tests cover protected
reader ownership/permissions, symlinks, hardlinks, FIFOs, stable file and ancestor
identity, missing/malformed/duplicate/oversized policy, offline continuity,
revocation, retained artifacts, recovery and END response uncertainty. Shared
Unicode hash parity runs the installer Python encoder, the desktop Python
reference and a snapshot of the actual desktop TypeScript encoder against the
same fixture (including astral/private-use characters, links and empty dirs).
Dry-run creates no state, logs or lock directory and never reserves or mutates
the application.

### Managed plugin cohort release gate

Unreleased schema v1 activate/recover grants also require `runtimePlugins`, the
complete controller-enrolled managed cohort (an explicit empty array is allowed).
Each record has exactly `pluginId`, `sourcePath`, `snapshotRoot`, `snapshotSha256`,
`serverBundleSha256`, `activationGeneration`. IDs are unique and nonempty; paths
are canonical absolute POSIX with source equal to/inside the snapshot root;
digests are lowercase SHA256 and generation is a literal positive integer.
The controller supplies immutable snapshot enrollment. Path syntax alone does
not prove filesystem immutability, nor can candidate metadata or CLI flags choose
a smaller cohort.

Runtime verification and the final pre-END gate require one `plugin ls` entry per
enrolled ID: enabled literal true, status running, entry path and ID bound to the
exact `loaded` receipt's six enrolled fields. Missing/duplicate/mismatched entries
or receipt schema hold, including during recovery. Unmanaged entries cannot
substitute for enrolled ones and do not themselves need a managed receipt.
The loaded receipt additionally needs positive integer PID, a nonempty printable
process start token and timezone-qualified ISO start timestamp. Those are observed
launch facts, not precomputed candidate identity. The journal records PID/time and
a SHA256 of the process token, never its raw value; the native reservation owner
token is neither logged nor journaled. Receipt failure before END keeps admission
held and records recovery-required, not successful release or rollback.

### Exact daemon executable identity

Runtime verification does not infer the executable from any mapped library.
The macOS kernel `proc_pidpath` API supplies the actual executable vnode path;
`proc_pidinfo(PROC_PIDTBSDINFO)` binds PID and process start seconds/microseconds
before and after that lookup. The installer then requires a canonical regular
executable strictly under the exact installed bundle's `Contents` component.
Backup-prefix lookalikes, sibling bundles, dot/dotdot paths, symlink escapes,
missing/deleted paths and ambiguous evidence hold.

NUL-delimited `lsof -F0pfinD -d txt` records must name that same executable exactly
once under the requested PID, with device/inode matching the qualified on-disk
file. Expected mapped libraries cannot satisfy this check. Kernel PID/start/path,
file metadata, daemon status and both qualified bundle hashes are checked again
after observation waits; process start identity must also remain stable across
settling and the pre-END check. Any uncertain executable identity keeps admission
held, retains artifacts and prevents release. Linux tests inject the kernel reader
only in process; source validation is not a macOS runtime qualification.
