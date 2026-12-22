# `roles/tart_route` Post-Reboot Verification Checklist

Runbook for verifying [`frdminc/site-djbclark#265`](https://github.com/frdminc/site-djbclark/issues/265) (*"tart_route: test a real reboot against the reboot checklist"*) on macOS after a real reboot. All script paths, flags, exit codes, log paths, and caveats below are reconciled against [`README.md`](README.md) and the scripts in `roles/tart_route/files/`:

- [`files/fix-vmnet-route.sh`](files/fix-vmnet-route.sh) (installed at `~/.orchard/fix-vmnet-route.sh`)
- [`files/orchard-launch.py`](files/orchard-launch.py) (installed at `~/.orchard/orchard-launch.py`)
- [`files/orchard-run-dev.sh`](files/orchard-run-dev.sh) (installed at `~/.orchard/run-dev.sh`)
- [`files/tart-route-setup.sh`](files/tart-route-setup.sh) (installs `/etc/sudoers.d/tart-route` via `just tart-route-setup`)
- [`../container_route/files/container-route-setup.sh`](../container_route/files/container-route-setup.sh) (installs `/etc/sudoers.d/container-route` via `just container-route-setup`; see [`../container_route/README.md`](../container_route/README.md))

> **Scope note:** Automated checks in [`../../tests/test_fix_vmnet_route.py`](../../tests/test_fix_vmnet_route.py) and [`../../tests/test_tart_route_docs.py`](../../tests/test_tart_route_docs.py) cover fixture-based route logic, document references, and `bash -n` / `sh -n` syntax only. They do not exercise macOS BSD flags or subsystems (`/usr/sbin/netstat -rn -f inet`, `/sbin/ifconfig -a`, `/sbin/route`, `/usr/sbin/visudo -cqf`, `sudo-ask`, or `launchd`). Issue `#265` stays open until this checklist is executed on the Mac host after a real reboot.

## Installed Paths & Runtime Reconciliations

| Item | Path / Value | Notes |
|---|---|---|
| LaunchAgent | `com.djbclark.orchard-dev` (`~/Library/LaunchAgents/com.djbclark.orchard-dev.plist`) | Outside this role. Set `<key>Umask</key><integer>63</integer>` so launchd creates `0600` logs (README caveat 6). |
| Shim | `~/.orchard/run-dev.sh` | [`files/orchard-run-dev.sh`](files/orchard-run-dev.sh) runs `exec /opt/homebrew/bin/python3 -I "$HOME/.orchard/orchard-launch.py"`. (README abbreviates this as `python3 -I`.) |
| Supervisor | `~/.orchard/orchard-launch.py` | Sets `umask 077`, `chmod 700 ~/.orchard`, runs `/opt/homebrew/bin/orchard` with `PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin`, listens on `https://127.0.0.1:6120` with TLS, worker name `bigmac`. |
| Controller data & cert | `~/.orchard/controller/controller.crt` | Reused across restarts (10-year self-signed cert); base64-encoded PEM is pinned in `~/.orchard/orchard.yml`. |
| CLI config | `~/.orchard/orchard.yml` | Mode `0600` (written atomically via `O_EXCL`/`O_NOFOLLOW` temp `orchard.yml.new`). Fresh 32-char hex `serviceAccountToken` on every launcher start (README caveat 5). |
| Controller / worker logs | `~/.orchard/launchd.stdout.log`, `~/.orchard/launchd.stderr.log` | Controller stdout (where account details print) is discarded (`DEVNULL`); stderr filters `DEBUG`, `syncing \d+ local VMs`, and routine 5 s loopback polls for `bigmac`. |
| Route watcher log | `~/.orchard/route-watch.log` | Invokes `~/.orchard/fix-vmnet-route.sh -q` with minimal env (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `HOME=...`). Polls every `15` s (`300` s backoff after `rc=3`). Appends `{timestamp} route-watch rc={rc} {output}` **only** when combined stdout+stderr is non-empty and differs from the previous run, so a healthy run may leave this file absent or unchanged. |
| Sudoers rules | `/etc/sudoers.d/tart-route`, `/etc/sudoers.d/container-route` | Both `root:wheel 0440`. `tart-route` covers `192.168.65.0/24` on `bridge100`/`bridge101`; `container-route` covers `192.168.64.0/24` on `bridge100` only. |

---

## 1. Pre-Reboot Prerequisite

`com.djbclark.orchard-dev` was booted out by choice while idle (see `#265`). Before expecting post-reboot auto-start:

```bash
# Confirm plist exists and check Label, ProgramArguments, RunAtLoad, and Umask (<integer>63</integer> recommended)
plutil -p ~/Library/LaunchAgents/com.djbclark.orchard-dev.plist | rg 'Label|ProgramArguments|RunAtLoad|Umask'

# Bootstrap agent (run ONLY when ready to bring Orchard back up and test a reboot)
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.djbclark.orchard-dev.plist
```

**Do NOT run `launchctl bootstrap`** if you are not ready to start Orchard. Record the reboot trigger timestamp and immediately after login capture the new boot session UUID:

```bash
date -u +%Y-%m-%dT%H:%M:%SZ && sysctl -n kern.bootsessionuuid
```

---

## 2. Earliest Safe Abort Points (STOP Before Mutating)

Stop immediately and save command outputs before running any mutating command (`sudo`, `orchard delete vm`, `tart delete`, `launchctl kickstart -k`, `just tart-route-setup`, or `just container-route-setup`):

1. **Abort Point A — Wide listener or wrong binary (Step 3.1):** If `lsof` shows `*:6120`, `[::]:6120`, or any non-`127.0.0.1` address, or `ps` shows `orchard dev` instead of `orchard-launch.py` → **STOP immediately** (unauthenticated RCE exposure via `hostDir` mounts; README §Why 3). Boot out `com.djbclark.orchard-dev` before continuing.
2. **Abort Point B — Missing/corrupt sudoers rule or Apple `container` conflict (Steps 3.3–3.4):** Never run `just tart-route-setup` blindly. Inspect `roles/tart_route/files/tart-route-setup.sh --print` first (dialog text must be `<= 700` chars so `sudo-ask` does not truncate the rule). Note: `roles/container_route/files/container-route-setup.sh` does **not** support `--print` — running it attempts to install the rule; inspect the file source directly instead. Never start an Apple `container` while a tart VM runs (it takes `bridge100` away from tart; README caveat 2).
3. **Abort Point C — Worker `bigmac` not up or cert/token broken (Steps 3.1–3.2):** Do **not** delete/recreate VMs or run `tart delete` until `127.0.0.1:6120` is owned by `orchard-launch.py`'s controller and `orchard list workers` shows `bigmac`.
4. **Abort Point D — Route issue only vs VM crash (Steps 3.4–3.5):** Do **not** delete/recreate a `running` VM just because `orchard ssh vm` times out — check `netstat` and `fix-vmnet-route.sh` first. Only recreate VMs confirmed `failed` (`"Worker lost track of VM"`) after reboot.
5. **Abort Point E — Destructive orphan cleanup (Step 3.4):** Inspect `tart list` carefully before running `tart delete`. Remove **only** orphaned `orchard-gha-*` clones — **never** base images.

---

## 3. Post-Reboot Verification Steps (Read-Only First)

Record the UTC timestamp and command output for every check. Redact secrets and private IPs per §5 before posting to `#265`.

### 3.1 Service, Process, Listener & File Permissions

- [ ] **Boot ID & UTC timestamp:**
  ```bash
  date -u +%Y-%m-%dT%H:%M:%SZ && sysctl -n kern.bootsessionuuid
  ```
- [ ] **LaunchAgent loaded with numeric PID:**
  ```bash
  launchctl list com.djbclark.orchard-dev
  ```
  - **Pass:** numeric `PID` and `LastExitStatus = 0` (not crash-looping).
- [ ] **Supervisor and children:**
  ```bash
  ps -ef | rg 'orchard-launch|orchard (controller|worker|dev)'
  ```
  - **Pass:** `/opt/homebrew/bin/python3 -I ~/.orchard/orchard-launch.py` owns:
    - `/opt/homebrew/bin/orchard controller --data-dir ~/.orchard/controller run --listen 127.0.0.1:6120`
    - `/opt/homebrew/bin/orchard worker run --name bigmac --bootstrap-token-stdin https://127.0.0.1:6120`
    - **No** `orchard dev` process anywhere.
- [ ] **Loopback-only TLS listener:**
  ```bash
  lsof -nP -iTCP:6120 -sTCP:LISTEN
  ```
  - **Pass:** **only** `127.0.0.1:6120 (LISTEN)` owned by the controller PID above (no `*:6120`, no `[::]:6120`, no foreign PID).
- [ ] **File modes and cert presence (do NOT `cat` `orchard.yml`):**
  ```bash
  stat -f '%Lp %Su:%Sg %N' ~/.orchard ~/.orchard/orchard.yml ~/.orchard/controller/controller.crt ~/.orchard/launchd.stderr.log ~/.orchard/route-watch.log 2>&1
  ```
  - **Pass:** `~/.orchard` is `700`; `~/.orchard/orchard.yml` is `600`; `controller.crt` exists and is non-empty; `launchd.stderr.log` lives inside the `0700` dir (`600` if plist `Umask` is `63`). `route-watch.log` may be absent if `fix-vmnet-route.sh -q` has had nothing to report yet.

### 3.2 Worker Registration & Pre-Create VM State

- [ ] **Worker visible:**
  ```bash
  orchard list workers
  ```
  - **Pass:** lists `bigmac`. (If you get `401`, check that you are not using a stale long-running process started before the restart; README caveat 5.)
- [ ] **Pre-existing VMs and clones inspected before cleanup:**
  ```bash
  orchard list vms && tart list
  ```
  - **Expected post-reboot (README caveat 1):** previously running VMs appear as `failed` (`"Worker lost track of VM"`) because reboot kills `tart run` children and restart policy is `Never`. Record any `gha-ubuntu-2404`, `gha-ubuntu-2204`, or orphaned `orchard-gha-*` clones before deleting anything.

### 3.3 Sudoers Rules & Route Script Dry-Run

- [ ] **Sudoers file metadata:**
  ```bash
  ls -la /etc/sudoers.d/tart-route /etc/sudoers.d/container-route
  ```
  - **Pass:** both present, owned by `root:wheel`, mode `0440` (`-r--r-----`).
- [ ] **Dry-run preview (never invokes `sudo`):**
  ```bash
  FIX_VMNET_ROUTE_DRYRUN=1 ~/.orchard/fix-vmnet-route.sh; echo "rc=$?"
  ```
  - **Pass:** `rc=0` (either `no bridge holds ...`, `already on bridge10x`, or `DRYRUN sudo -n /sbin/route ...` lines matching §4). Remember: `sudo -l` cannot distinguish `NOPASSWD` from `(ALL) ALL` (README §Use).
  - *Optional offline fixture check:* setting `FIX_VMNET_ROUTE_FIXTURE_DIR=<dir>` with `netstat` and `ifconfig` files automatically implies `FIX_VMNET_ROUTE_DRYRUN=1` (and `fail` / `netstat_after` files simulate a failed `route` call and subsequent re-read).
- [ ] **Watcher and launcher logs reviewed:**
  ```bash
  test -f ~/.orchard/route-watch.log && tail -n 30 ~/.orchard/route-watch.log || echo "(absent — healthy/nothing logged)"
  tail -n 30 ~/.orchard/launchd.stderr.log 2>&1
  ```
  - **Pass:** `launchd.stderr.log` shows `orchard-launch: controller + worker bigmac up on https://127.0.0.1:6120` without restart loops; `route-watch.log` (if present) shows no recurring `rc=3` (`300` s backoff) or `rc=1` (uncovered route).

### 3.4 VM Recreation, Bridge Ownership & Route Verification (~15–30 s After First VM Boot)

*(Never pass `--net-softnet`, `--net-softnet-allow`, or `--net-softnet-block` to `orchard create vm`; README §Use.)*

- [ ] **Clean up confirmed `failed` VMs / orphaned clones (only after Abort Points C and E):**
  ```bash
  orchard delete vm <NAME>      # for each VM confirmed failed
  tart delete <orphan-clone>    # ONLY orphaned orchard-gha-* clones; never base images
  ```
- [ ] **Recreate Ubuntu VM(s) on default shared NAT:**
  ```bash
  orchard create vm --image ghcr.io/cirruslabs/ubuntu:24.04 --os linux --cpu 4 --memory 8192 --disk-size 80 gha-ubuntu-2404
  # Repeat with gha-ubuntu-2204 if testing both images
  ```
- [ ] **Check which bridge holds each gateway IP:**
  ```bash
  ifconfig -a | awk '/^bridge10[0-9]:/{p=1;print;next} /^[^ \t]/{p=0} p && /inet /'
  ```
  - **Expected:** `bridge100` holds `192.168.64.1` when no Apple `container` network is up, or `bridge100` holds `192.168.64.1` (container) and `bridge101` holds `192.168.65.1` (tart). If `bridge101` holds `192.168.64.1`, `fix-vmnet-route.sh` is observe-only: it exits `0` if already on `bridge101`, and intentionally exits `1` if the route is wrong.
- [ ] **Wait 30 s after first VM boot, then verify routes:**
  ```bash
  netstat -rn -f inet | rg '^192\.168\.6[45]'
  ```
  - **Pass:** `link#...` on **`bridge100`** (or **`bridge101`** for `192.168.65`), **not** `en0` via `192.168.68.1`, and no wider Tailscale route such as `192.168.64/23` via `en0`.
  - **Auto-repair evidence:** check `tail -n 20 ~/.orchard/route-watch.log 2>&1` to record whether `orchard-launch.py`'s `15` s watcher automatically repaired an `en0` route within ~30 s without manual intervention.
  - **If both `.64` and `.65` are active (per `#265`):** verify both subnets point to their respective `bridge10x` interfaces (`container-route` covers `.64` on `bridge100`; `tart-route` covers `.65` on `bridge100`/`bridge101`).
- [ ] **If still wrong after 30 s, run the route caller manually and record output and exit code:**
  ```bash
  ~/.orchard/fix-vmnet-route.sh; echo "rc=$?"
  ```
  Interpret `rc` using §4.

### 3.5 Guest SSH, Outbound HTTPS & Disk Budget

- [ ] **Guest SSH:**
  ```bash
  orchard ssh vm -u admin -p admin gha-ubuntu-2404 'lsb_release -rs'
  # If created:
  orchard ssh vm -u admin -p admin gha-ubuntu-2204 'lsb_release -rs'
  ```
  - **Pass:** prints `24.04` (and `22.04` if tested).
- [ ] **Guest outbound HTTPS:**
  ```bash
  orchard ssh vm -u admin -p admin gha-ubuntu-2404 "curl -sS -o /dev/null -w '%{http_code}\n' https://ports.ubuntu.com"
  ```
  - **Pass:** HTTP `200`, `301`, or `302` (not timeout/`000`).
- [ ] **Disk budget & no macOS images:**
  ```bash
  dust -d1 ~/.tart && tart list
  ```
  - **Pass:** total strictly **under `300 GiB`** (last measured `30 GiB`), and zero macOS images.
- [ ] **Optional live NOPASSWD proof (README §Use):** when `192.168.65.0/24` is on `bridge100`, `sudo -k -n /sbin/route -n add -net 192.168.65.0/24 -interface bridge100` invokes `/sbin/route` directly (succeeds or prints `File exists` without prompting; `sudo: a password is required` proves the NOPASSWD rule is missing or broken).

---

## 4. `fix-vmnet-route.sh` Exit Codes & Failure Diagnostics

### 4.1 Exit-Code Interpretation (`files/fix-vmnet-route.sh`)

`fix-vmnet-route.sh` checks `192.168.65.0/24` (rule `tart-route`, repairable on `bridge100` and `bridge101`) and then `192.168.64.0/24` (rule `container-route`, repairable on `bridge100`, observe-only on `bridge101`). Both checks run even if the first fails, and the script exits with the **maximum** exit code across both subnets.

| Exit Code | Meaning | Typical Stdout / Stderr Pattern | Action |
|---|---|---|---|
| `0` | Healthy, nothing to do, repaired, or fixed by another writer | `no bridge holds <gw-ip> ... (nothing to do)`, `<net> already on bridge10x (nothing to do)`, `restored <net> -> bridge10x`, or `already on bridge10x (fixed by another writer)` (silent with `-q` when nothing needed repair) | Continue to §3.5. Note: when a route is `absent` (no non-`I`-flagged entry), only `route add` is attempted. |
| `1` | Uncovered route or conflict; script deliberately refuses to run `sudo` | `neither sudoers rule covers bridge101 for 192.168.64.0/24; hand fix: ...`, `Tailscale's <wide-net> <gw> (en0) covers <net> ...; hand fix: ...`, `<net> is on <if>, not bridge10x or en0; not touching it`, or `<net> goes via <other-gw> on en0, not 192.168.68.1` | Follow the printed hand fix; check whether an Apple `container` collided with tart on `bridge100` or Tailscale installed a wider route (e.g., `192.168.64/23`). |
| `2` | Fixture input read error (`FIX_VMNET_ROUTE_FIXTURE_DIR` mode only) | `/bin/cat` failed reading `netstat` or `ifconfig` in the fixture directory | Fix the fixture directory contents; never expected in live host runs. |
| `3` | `route delete` or `route add` failed and re-read shows route still not on expected bridge | `delete failed and <net> is still not on bridge10x (/etc/sudoers.d/<rule> missing? run: just <rule>-setup in site-public-djbclark)` or `add failed ...` (watcher backs off `300` s) | Confirm `/etc/sudoers.d/tart-route` or `/etc/sudoers.d/container-route` exists (`root:wheel 0440`) and matches `tart-route-setup.sh --print` (or `container-route-setup.sh` source). Run `just tart-route-setup` / `just container-route-setup` (in `frdminc/site-djbclark`; script message still prints `site-public-djbclark`) via Touch ID if missing. |

### 4.2 Layer Diagnosis: Launcher vs VM Startup vs Route vs Guest

| Layer | Observable Symptom | Confirming Evidence in Logs / Commands | Action |
|---|---|---|---|
| **Launcher / Controller** | `launchctl list` has no PID or is flapping; `orchard list workers` fails or returns `401`; `orchard.yml` missing | `~/.orchard/launchd.stderr.log` contains `something already listens on 127.0.0.1:6120; refusing to start`, `controller did not start listening`, `could not get a worker bootstrap token (rc=...)`, `controller is gone or no longer the listener; not starting worker`, `worker closed stdin before reading the bootstrap token`, `<tag> exited rc=...`, or `fatal: ...`; or a stale pre-restart CLI process holds an old token | Inspect competing listener on `:6120`, rerun a fresh `orchard` CLI command, check `controller.crt` and `/opt/homebrew/bin/orchard`. Do **not** blame `fix-vmnet-route.sh`. |
| **VM startup (`tart` / Orchard)** | `orchard list vms` shows `failed` or stuck `pending`; no `bridge100`/`bridge101` holds `.64.1`/`.65.1`; `fix-vmnet-route.sh` returns `0` (`no bridge holds ...`) | `launchd.stderr.log` shows `root privileges are required` (created with `--net-softnet*`), `Worker lost track of VM` (post-reboot), or image/disk error | Confirm VM spec omits `--net-softnet*`; delete failed VM + orphan `orchard-gha-*` clone; recreate per §3.4. Do **not** blame sudoers or Tailscale. |
| **Tailscale route hijack (repairable)** | VM is `running`, `bridge10x` holds `.64.1`/`.65.1`, but `orchard ssh vm` times out and guest lacks internet | `netstat -rn -f inet` shows `192.168.64` or `192.168.65` routed via `192.168.68.1` on `en0` | Wait 30 s for the watcher; if unchanged, inspect `route-watch.log` and run `~/.orchard/fix-vmnet-route.sh` (expect `restored ... -> bridge10x`, `rc=0`). |
| **Missing sudoers rule (`rc=3`)** | Same hijack symptoms; `route-watch.log` records `rc=3` and backs off `300` s | `fix-vmnet-route.sh` stderr names `/etc/sudoers.d/tart-route` or `/etc/sudoers.d/container-route` (`delete failed` / `add failed`) | Review rule text first (Abort Point B), then install with `just tart-route-setup` or `just container-route-setup`. |
| **Uncovered route / conflict (`rc=1`)** | `route-watch.log` records `rc=1`; manual run prints `hand fix:` | Wider `192.168.64/23` route on `en0`, `bridge101` holds `192.168.64.1` while `.64.0/24` is not on `bridge101`, non-`192.168.68.1` gateway on `en0`, or subnet routed on another interface | Follow printed hand fix; check for Apple `container` vs tart conflict on `bridge100`. |
| **Guest-side issue (host route OK)** | `netstat` shows `bridge10x` (`link#...`), SSH connects or gets `Connection refused` (not timeout) | Guest responds at L2/L3; `curl` inside guest fails DNS or remote TCP | Debug guest `sshd`, cloud-init, or DNS inside the VM; host `tart_route` layer passes. |

---

## 5. Redaction Checklist Before Posting Results to `#265`

Before pasting any evidence into [`frdminc/site-djbclark#265`](https://github.com/frdminc/site-djbclark/issues/265):

- [ ] **Strip `serviceAccountToken`:** never post `~/.orchard/orchard.yml` contents or any `serviceAccountToken` value.
- [ ] **Strip bootstrap tokens:** remove any `orchard-bootstrap-token-...` strings and controller stdout (which prints account details if ever captured).
- [ ] **Strip private IPs and LAN/Tailscale details:** replace host/LAN/gateway/Tailscale/guest private IPs (e.g., `192.168.x.x`, `10.x.x.x`, `100.64.x.x/10` Tailscale addresses) with placeholders such as `<lan-gw>`, `<guest-ip>`, or `<tailscale-ip>` where exact addresses are not required; keeping only subnet labels (`192.168.64.0/24`, `192.168.65.0/24`) and interface names (`bridge100`, `bridge101`, `en0`) is sufficient to prove the route outcome.
- [ ] **Strip certificates and unrelated processes:** omit `controller.crt` PEM/base64 blocks and unrelated `lsof`/`ps` lines.
- [ ] **Safe to post:** boot UUID (or redacted boolean confirming it changed), UTC timestamps, `launchctl` PID & `LastExitStatus`, confirmation of loopback-only `127.0.0.1:6120`, worker name `bigmac`, VM status, `fix-vmnet-route.sh` `rc` values, interface/bridge mappings, `lsb_release -rs`, HTTP status code, and `dust -d1 ~/.tart` total.
