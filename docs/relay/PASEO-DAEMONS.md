# Paseo daemons and saved-host edges

Edges re-verified 2026-12-08 (12 of 12 online; live MCP `list_workspaces` and `list_agents` passed on all 12 directed edges with all 9 permissions); daemons first mapped 2026-12-05 by read-only `paseo --host wss://NAME.greyhound-sidemirror.ts.net:7263 daemon status --json`
and `host ls`. A daemon is a Paseo daemon that answers on tailnet port 7263. Not daemons (7263 closed): defeat,
grok-bot-box, pastebin, pastebin-1, get.

## Daemons

| Label | serverId | Notes |
| --- | --- | --- |
| bigmac | `srv_3QHQeiJniWBD` | Main Mac. Daemon password set (D1.9a). |
| mac | `srv_Tx7RCZhoP1fs` | Other Mac, being repurposed (2026-12-04). Status calls can time out at 1500 ms. |
| dann | `srv_DIviLykMZPIM` | dann.dclark.us keeper. |
| vps-hub | `srv_N-kMZYxz7uv1` | Hub. Same serverId as vps-primary, see below. |
| vps-primary | `srv_N-kMZYxz7uv1` | Deprecated (operator 2026-11-29); the operator ruled 2026-12-05 it is Paseo test use, ignore it. Excluded from the mesh. |

Versions are not recorded here because they change with every install. Read them with
`paseo --host wss://NAME.greyhound-sidemirror.ts.net:7263 daemon status --json` (a status call that times out still
reports `daemonVersion` under `error.details`).

vps-hub and vps-primary are separate boxes with separate processes. Their `~/.paseo/daemon-keypair.json` files carry the
identical mtime (2026-10-18 16:17:40.885406671), so vps-hub was cloned from vps-primary's Paseo state and both daemons
share one identity. Consequence: a daemon cannot hold both as saved hosts (`duplicate_host`), and an identity pin on
`srv_N-kMZYxz7uv1` is satisfied by either box. The operator ruled 2026-12-05 that the vps-primary daemon is for Paseo
test use and is to be ignored; nothing was changed on either box.

## Saved-host edges (source holds target)

Policy: full mesh among bigmac, mac, dann and vps-hub. vps-primary is never a source or target (D1.9). No Tailscale ACL,
`tailscale serve` or daemon restart changes were made to add edges.

| Source | Target | State |
| --- | --- | --- |
| bigmac | vps-hub | existed |
| bigmac | mac | added |
| bigmac | dann | added |
| mac | bigmac | added (password injected from `PASEO_BIGMAC_DAEMON_PASSWORD` via `sudo-secretspec run`, never argv) |
| mac | vps-hub | added, after replacing mac's stale `vps-primary` entry (same serverId made a second entry `duplicate_host`); see the restore record below |
| mac | dann | added |
| dann | bigmac | added 2026-12-05 after the D1.9a ACL fix and its three checks (strict TLS `wss://`; password from `PASEO_BIGMAC_DAEMON_PASSWORD` via `sudo-secretspec run`, never argv); online |
| dann | vps-hub | added |
| dann | mac | added |
| vps-hub | bigmac | existed (normalized from `tcp://…?ssl=true` to `wss://bigmac.greyhound-sidemirror.ts.net:7263` on 2026-12-08 via `sudo-secretspec run`, verified online) |
| vps-hub | mac | added |
| vps-hub | dann | added |

## Restore record: mac's removed `vps-primary` entry

Removed from mac's saved hosts on 2026-12-05 (ADE lead ruling: vps-primary is deprecated and excluded). To restore, run
`paseo --host wss://mac.greyhound-sidemirror.ts.net:7263 host add wss://vps-primary.greyhound-sidemirror.ts.net:7263 --label vps-primary`
after `vps-hub` is removed from mac, because both share one serverId.

| Field | Value |
| --- | --- |
| registrationId | `hst_c77a1bb4-4b9e-4eec-aa48-592c6dc0363d` |
| label | vps-primary |
| serverId | `srv_N-kMZYxz7uv1` |
| target | `wss://vps-primary.greyhound-sidemirror.ts.net:7263` |
| enabled / status when removed | true / online |
| metadata | none |

The same registrationId is the one bigmac holds for vps-hub, which is more evidence that saved-host state was copied
between these daemons.

## Adding an edge that needs a password

`paseo host add` takes the target only as an argument, and a password rides in the URI (`wss://HOST:7263?password=...`).
That puts it in argv. Use a script that builds the URI in-process from an environment variable supplied by
`sudo-secretspec run`, and calls `client.addHost` from `@getpaseo/client`. Print only the registration id and status. Upstream request to add env/stdin input to `host add` and `host update`:
[getpaseo/paseo discussion 12275](https://github.com/getpaseo/paseo/discussions/12275).

## Resolved finding: vps-primary could reach bigmac:7263

A connection-only probe (`nc -z`) from vps-primary to `bigmac:7263` succeeded at first, so the ACL did not deny it as
D1.9a requires. The operator approved an ACL fix on 2026-12-05 (`docs/paseo.md`, ipsets `ipset:bigmac`,
`ipset:paseo-bigmac-clients`, `ipset:all-but-bigmac`). The three D1.9a checks then passed: vps-primary to bigmac 7263 and
3333 denied on IPv4 and IPv6; dann with the password lists hosts over strict TLS; dann without or with a wrong password is
refused. vps-hub and mac still reach bigmac. dann to bigmac was added after that.

All 12 edges of the four-daemon mesh now exist. The vps-primary daemon is for Paseo test use (operator ruling
2026-12-05): leave it alone and keep it out of the mesh.

## Desktop app (`Paseo.app`) shared-`serverId` caveat (2026-12-08)

Because `vps-hub` and `vps-primary` share `serverId` `srv_N-kMZYxz7uv1`, a `Paseo.app` client whose Electron
`Local Storage` (`@paseo:daemon-registry`) still holds a saved `vps-primary` entry will silently merge newly added
`vps-hub.greyhound-sidemirror.ts.net:7263` or daemon-routed `via:<origin>` connections into that `vps-primary`
profile while keeping the old `vps-primary` label and `preferredConnectionId: direct:vps-primary.greyhound-sidemirror.ts.net:7263`.
Fix in **Settings → `vps-primary` → Connections**: remove `TCP (vps-primary.greyhound-sidemirror.ts.net:7263)` and
rename the host to `vps-hub` (observed on both `bigmac` and `mac` on 2026-12-08).
