# Shared Gradle remote build cache (vps-hub)

> The shared cache moved to vps-hub on 2026-11-09.

Set up 2026-10-13. Every Gradle build on the Mac reads from and writes to one cache node
on `vps-hub`, over the tailnet only. If the node is unreachable the build uses the local
disk cache and carries on.

## Pieces

1. **Node.** [FosterStack cache](https://github.com/fosterstack/cache) (MIT, one Go binary,
   distroless image) `ghcr.io/fosterstack/cache:0.3.2`, pinned by index digest, in rootful
   Podman on vps-hub (`nixos/vps-hub/gradle-cache.nix`: `virtualisation.oci-containers`,
   container `gradle-cache`, unit `podman-gradle-cache.service`). Runs as uid/gid 5071
   (`gradle-cache`), read-only root filesystem, `--cap-drop=ALL`, `no-new-privileges`, 1 GiB
   memory limit. Data in `/var/lib/gradle-cache` (8 GiB cap, `FSCACHE_MAX_BYTES`,
   least-recently-used eviction; 256 MiB per entry). Replaced the Develocity Build Cache Node
   on 2026-10-15 (see "Node choice").
2. **Reachability.** The published port is bound to the VPS's tailnet address only:
   `100.82.208.87:5071`. **Do not rely on `networking.firewall` for this:** a published
   Podman port is DNAT-ed and never reaches the NixOS INPUT rules, so a `tailscale0`
   firewall rule would restrict nothing (checked against the `oci-containers` option docs).
   The unit waits (up to 120 s) for the tailnet address before starting, so a reboot does
   not race `tailscaled`. Port 6011 (Bazel) is not published.
3. **Access control.** HTTP Basic auth, one read-write user `mac`, no anonymous access. A
   cache write is code injection into your builds (Android release builds included) and the
   tailnet has another person's device on it, so there is no anonymous push. The
   credentials are `FSCACHE_USERNAME=mac` and `FSCACHE_PASSWORD=...` in
   `/var/lib/gradle-cache.env` on the VPS (root, mode 0600, outside the data mount). It
   holds the password, so it is **not** in the Nix config (the store is world-readable) and
   is not tracked. **With those unset the server runs with auth off**, so the unit's
   `ExecStartPre` refuses to start unless both lines are present. `/healthz` and `/metrics`
   answer without auth (tailnet only).
   No read-only login (djbclark, 2026-10-15): the Mac is the only client, and a build able
   to steal the write password could equally tamper with the local `~/.gradle` cache.
   Revisit (`FSCACHE_RO_USERNAME`/`FSCACHE_RO_PASSWORD`, push off) if CI or a second
   machine starts using the cache.
4. **Password.** sudo-secretspec name `GRADLE_BUILD_CACHE_PASSWORD` (optional, a runtime
   declaration). The env file is a plain `KEY=value` file, read by Podman literally: no
   quotes, no `#` or newline in the password.
5. **Client.** `gradle/init.d/global-remote-cache.init.gradle.kts`, linked into every Gradle
   home's `init.d` by `bin/gradle-limits link` (like `machine-slot.gradle`).

## What the init script does

1. Root build only (Gradle ignores build cache settings of included builds).
2. Turns the local build cache on for every build, so there is always a local fallback.
3. Probes the node with a 1 s TCP connect. If that fails (tailnet down, VPS off), it skips
   the remote cache quietly and remembers the failure for 60 s in the daemon.
4. Gets the password from `$GRADLE_REMOTE_CACHE_PASSWORD`, else
   `sudo-secretspec get GRADLE_BUILD_CACHE_PASSWORD` (5 s limit). No password: local only.
5. Attaches `HttpBuildCache` (`http://100.82.208.87:5071/cache/`, push on, plain HTTP is
   deliberate because the transport is the tailnet) inside a try/catch. If the node fails
   mid-build, Gradle itself disables the remote cache for the rest of that build.

Switches: `GRADLE_REMOTE_CACHE=off` (skip everything), `GRADLE_REMOTE_CACHE_URL=...`,
`GRADLE_REMOTE_CACHE_PUSH=false` (read-only).

## Tested 2026-10-15 (FosterStack node, after deploy f22e048)

1. Server, from the Mac over the tailnet: `/healthz` `ok`; anonymous PUT and GET 401. Unit
   `NRestarts=0`; log `"auth":"enabled"`.
2. Mac, Gradle 9.7.1 with an isolated Gradle home: build 1 stored `:compileJava`; with the
   local cache wiped, build 2 reported `:compileJava FROM-CACHE` and the node returns that
   key (200), so the hit came from the VPS. The Mac's init script was unchanged.
3. Old Develocity data (`/var/lib/gradle-build-cache`, 727 MB) and image removed.

## Tested 2026-10-13 (Develocity node; the client side still holds)

1. Server: anonymous GET/PUT 403; wrong password 403; correct password PUT 200 / GET 200;
   miss 404; `/ping` 200; UI 404; the public address does not answer on 5071.
2. Build 1 stored the Kotlin DSL script and `:compileJava` entries; after wiping the local
   cache, build 2 reported `:compileJava FROM-CACHE`, so the hit came from the VPS.
3. Failure cases, both `BUILD SUCCESSFUL`: node unreachable (blackholed address): the 1 s
   probe skips the remote cache ("not reachable, using the local cache only"), 3 s build, no
   hang; node reachable but credentials rejected: the 403 makes Gradle disable the remote
   cache for the build ("The remote build cache was disabled during the build due to
   errors") and the build carries on.
4. Reboot: after `systemctl reboot` the container started on its own once the tailnet
   address was up (cache `/ping` 200 at 35 s, one start, no restart loop, no failed units).
5. Gradle versions: pushed and pulled on 9.7.1 (JDK 25), and pushed on 8.14 under JDK 21.
   **Gradle 8.13 (4 of the projects under `~/src`) was not run and is assumed the same as 8.14.**
   **Gradle 8.x cannot run on this Mac's default JDK 25** (`JAVA_HOME` is `openjdk@25`): the
   build fails in its own Kotlin DSL compilation with "What went wrong: 25.0.4.1", with or
   without this init script (checked against an empty Gradle home). An 8.x build needs JDK 17
   or 21 (`/opt/homebrew/opt/openjdk@21` is installed). Do not read that failure as a cache
   problem.

## Node choice (2026-10-15)

Gradle's manual says the Build Cache Node "will no longer be distributed, supported or
available after December 31, 2026" and points to Develocity Edge, which needs a Develocity
server. Gradle's HTTP cache contract is small (200/404 on GET, any 2xx on PUT, anything else
disables the remote cache for the build), so any server speaking it fits. Considered: the
`get` nginx WebDAV module (`~/src/get/nixos/gradle-cache.nix`, no third-party code but ours
to maintain), FosterStack cache, chrisjenx/silo (Kotlin/JVM, quieter since July 2026),
woggioni/rbcs (Java). djbclark chose a prebuilt image, FosterStack: smallest, env-only
config, signed releases with GitHub build provenance. Caveat: a young project (started
2026-08, few users), hence the digest pin, the provenance check and a source review before
each upgrade. The Mac uses this cache, not `get-cache.sipb.cloud` (decided with the SIPB
session, 2026-10-15), so hits are not split across two caches.

## Operations

1. Status: `ssh vps-hub systemctl status podman-gradle-cache` (no root needed); logs (the container is root's):
   `ssh vps-hub-root 'podman logs gradle-cache | tail'`;
   liveness `curl -s http://100.82.208.87:5071/healthz` (prints `ok`).
   `fleet-watch vps` already alerts on a failed unit (`units-failed`).
2. Restart: `ssh vps-hub-root systemctl restart podman-gradle-cache`.
3. Clear the cache: stop the unit, delete the contents of `/var/lib/gradle-cache`, start.
4. Set or rotate the password: `sudo-secretspec set GRADLE_BUILD_CACHE_PASSWORD --reason ...`
   over stdin, then write `/var/lib/gradle-cache.env` on the VPS (mode 0600, root) with the
   two lines `FSCACHE_USERNAME=mac` and `FSCACHE_PASSWORD=<it>`, piping the password over
   ssh stdin so it never appears in a command line, and restart the unit.
5. Upgrade the image: **automatic, daily** (since 2026-10-24; djbclark's ruling: never held at a
   version, being current beats stability). `.github/workflows/gradle-cache-repin.yml` (03:41
   UTC; also `gh workflow run gradle-cache-repin.yml`) resolves the latest
   [release](https://github.com/fosterstack/cache/releases) to its index digest
   (`bin/gradle-cache-repin resolve`, the ghcr.io registry API), verifies it with
   `bin/gradle-cache-repin verify v<ver> <digest>` (checking the release signing key
   manifest from both the release and `fosterstack/cache` `main` against our pinned
   offline root key `.github/keys/fosterstack-release-key-root.pub`, then Cosign +
   Rekor verification of `ghcr.io/fosterstack/cache@<digest>` and
   `provenance.bundle.json` SLSA v1 digest and `release.yml` tag binding; replaces the
   pre-v0.3 `gh attestation verify` / `stage-image.yml` check), rewrites the pin
   (`nixos/vps-hub/gradle-cache.nix`, `registry/ports.yml`, item 1
   above), checks that vps-hub still evaluates with exactly that image, commits to
   `master`, and fast-forwards `deploy-vps-hub` when nothing else under `nixos/` is
   waiting (the [nixos-in-git.md](nixos-in-git.md) rule); the host's 04:00 run pulls it.
   A promoted bump sends a Telegram message (route `gha.gradle-cache-repin`, Pings topic)
   with the release notes link: read them for anything touching auth, storage or network
   (baseline: [reviews/fosterstack-cache-v0.2.2.md](reviews/fosterstack-cache-v0.2.2.md)).
   A failed run, or a pin that could not be promoted, opens one issue labelled
   `gradle-cache-repin` and sends a message; it closes itself once the deploy branch
   carries the latest digest. By hand, the same steps: `bin/gradle-cache-repin resolve`,
   `bin/gradle-cache-repin verify v<ver> <digest>`, `bin/gradle-cache-repin apply <ver> <digest>`,
   commit, then promote and apply as in [nixos-in-git.md](nixos-in-git.md)
   (`git push origin master:deploy-vps-hub`, then `systemctl start nixos-upgrade` on the VPS).
6. Pinned FosterStack root key (`.github/keys/fosterstack-release-key-root.pub`, ECDSA P-256):
   sourced from `fosterstack/cache` tag `v0.3.2` (commit `6fc5f921a552102dce334f18f14e2a0f45ae9260`,
   `.github/policy/release-key-root.pub`), PEM SHA-256
   `21f88787cf676949d99bd7d12bae4a23402e25f235b565b1b3ee631f904bacd1`, DER SPKI SHA-256
   `648bcfb5191d705cff2bdd6c9ab557edcc189ddeb457cace0ccf807267eefe98`.
   **Threat model & rotation:** `verify` requires both the release's
   `release-key-manifest.json` and upstream `main`'s `.github/policy/release-key-manifest.json`
   to be root-signed, active, and carry the same `key_id` and public key, catching published
   key revocations and rotations fail-closed. An attacker who compromises the upstream GitHub
   repo could still serve an older unrevoked root-signed manifest on both `main` and a release,
   so on upstream root-key rotation or out-of-band compromise, verify the new key out-of-band
   and update or remove `.github/keys/fosterstack-release-key-root.pub` via a reviewed PR.

## Pitfalls met

1. Develocity node era (gone): it required 8+ character passwords with a digit and a special
   character, and logged a generated UI password at first start.
2. A build's time includes waiting for the machine-wide Gradle slot
   (`machine-slot.gradle`); a 7 min "build" was 467 s of queueing behind another build, not
   the cache.
