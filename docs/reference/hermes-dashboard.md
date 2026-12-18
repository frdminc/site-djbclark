# Hermes web dashboard (bigmac)

> **Hermes runs only on `bigmac` (djbclark, 2026-12-04; expanded 2026-12-13: "We should
> no longer have hermes on mac, only on bigmac").** `mac` retired all Hermes services,
> binaries (`~/.local/bin/hermes*`), LaunchAgents (including unmanaged
> `com.nousresearch.hermes.runtime.*` jobs), Paseo's `hermes/*` provider
> (`agents.providers.hermes.enabled: false` in `~/.paseo/config.json`), `~/.hermes`
> runtime state, and its `/hermes-mcp` Funnel route. The switch is `site_hermes_host`
> in `inventory/group_vars/all.yml`; `roles/site_agents` keeps the dashboard on that host
> and parks the plists as `*.plist.disabled` elsewhere. `mac` clients reach the MCP at
> `https://bigmac.greyhound-sidemirror.ts.net:8443/hermes-mcp/mcp` with the bearer
> `HERMES_MCP_TOKEN` (sudo-secretspec). `hermes-ping` (plus `hibernate-disk-check` and
> `jobber-notify`) falls back to outbound-only Telegram Bot API `sendMessage` via
> `sudo-secretspec` when no local `hermes` binary is installed — no local Hermes runtime
> or `~/.hermes` state is needed on `mac`.

KeepAlive LaunchAgent so the Android Hermes app can reach bigmac over
Tailscale after a reboot or a closed Terminal. Not the stayturgid fleet
dashboard (`com.stayturgid.dashboard` on loopback :4097).

## Live process

| Item | Value |
| ---- | ----- |
| LaunchAgent | `com.djbclark.hermes-dashboard` |
| Program | `~/.local/bin/hermes dashboard --host 100.97.8.124 --port 9119 --no-open --skip-build` |
| KeepAlive / RunAtLoad | true |
| Bind | Tailscale `100.97.8.124:9119` (not LAN, not loopback) |
| URL | `http://100.97.8.124:9119` |
| Auth | Nous OAuth and/or `dashboard.basic_auth` in `~/.hermes` (never git) |
| Logs | `~/.hermes/logs/dashboard.log`, `dashboard.error.log` |
| Role | `roles/site_agents` |

### Operator commands

```bash
cd ${OPS_ROOT:-~/ops}/site-public-djbclark   # run on bigmac
just site-agents-apply --tags hermes-dashboard
just site-agents-status
launchctl print "gui/$(id -u)/com.djbclark.hermes-dashboard"
curl -sS http://100.97.8.124:9119/api/status
```

Do not run `hermes dashboard --stop` from a live gateway session if this job
is loaded — launchd will restart it. Boot it out instead:

```bash
launchctl bootout "gui/$(id -u)/com.djbclark.hermes-dashboard"
```

## Do not start a second gateway (or Paseo `hermes/*` provider) on `mac`

Both Macs were clones, so `mac` originally carried the same bot tokens in `~/.hermes` and
the same 37-job cron table in `~/.hermes/cron/jobs.json`. A second gateway breaks things
at once: on 2026-12-04 mac's gateway took the Telegram `getUpdates` poll and bigmac's
Telegram adapter died with a polling conflict, and every cron job that delivers to
Telegram would also fire twice.

**2026-12-13 regression:** keeping disabled LaunchAgents alone was not sufficient — live
Paseo `hermes/*` agents on `mac` auto-spawned an unmanaged launchd job
(`com.nousresearch.hermes.runtime.<hash>`) via `ensure_gateway_runtime(idle_exit=True)`,
which again knocked `bigmac`'s Telegram adapter into fatal `token_in_use_elsewhere`.
Following that regression, djbclark ruled that Hermes (including Paseo's `hermes/*`
provider, local binaries, plists, and `~/.hermes` runtime state) is retired completely on
`mac` and runs **only on `bigmac`**. A stayturgid deploy to `mac` must not bootstrap
`com.stayturgid.hermes-gateway`: check `launchctl print-disabled gui/$(id -u) | grep hermes`
and `launchctl list | grep -i hermes` there first.

## Moving Hermes to another Mac

1. Change `site_hermes_host` in `inventory/group_vars/all.yml`; commit and push.
2. On both Macs: `just site-agents-apply --tags hermes-dashboard` and
   `ansible-playbook playbooks/watchdogd.yml --limit mac`.
3. Stop and `launchctl disable` the gateway on the old host before enabling it on the new one.
4. Move the Funnel path `/hermes-mcp` (`tailscale serve --https=8443 --set-path=/hermes-mcp`)
   and keep `header_up Host {upstream_hostport}` in the `reverse_proxy` block of
   `~/.local/libexec/hermes-mcp-bridge/Caddyfile` on the new host. Without it mcp-proxy
   answers 421 "Invalid Host header" (2026-11-05 to 2026-12-04). The bridge files are live
   state, not in Ansible.
5. Re-point clients (Codex `[mcp_servers.hermes]` on the other Mac) at the new Funnel URL.
6. Verify with an authenticated MCP `initialize`, not just the 401: the watchdog's
   `bin/funnel_probe.sh` checks only the 401 and did not catch the 421.

## Registry

**Ports (`registry/ports.yml`):** `bigmac` host, port `9119`, bind `100.97.8.124`,
owner `site`, service `hermes-dashboard`.

Claim the port here before binding anything else to 9119. Hermes' own default
dashboard port is 9119; this row is why that default is allowed on this host.
