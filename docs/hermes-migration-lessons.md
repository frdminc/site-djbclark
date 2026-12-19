# Hermes Migration Rollout Lessons (`bigmac` → `vps-hub`)

Durable lessons recorded while designing and adversarially reviewing the Hermes
migration rollout kit (`.ade/rollout.toml`, `docs/hermes-migration-runbook.md`,
and `bin/hermes-migrate-*`):

1. **Whole-tree manifest + closed exclusion allowlist (A1)**: Enumerating only a
   handful of directories (`memories`, `skills`, `hooks`) fails OPEN on profiles,
   plugins, sessions, `projects.db`/`usage.db`/`gmail_index_v2.db`, `pets`,
   `scripts`, `state`, `pairing`, and `mcp-tokens`. Walk the entire `~/.hermes`
   tree with a closed, reason-bearing exclusion allowlist (`tools/`, caches,
   volatile logs/sockets/WALs) and fail closed on any missing entry.
2. **G1 Two-Layer Rule for Git worktrees with tracked absolute symlinks**:
   `bigmac` `~/.hermes` is a dirty Git worktree (208 porcelain entries) whose
   clean tracked Bailian symlinks point to `/Users/djbclark/.bailian/...`.
   Rewriting them to `/home/djbclark/.bailian/...` creates new ` M` entries in
   `git status`. Solve this explicitly with Layer 1 (immutable exact source
   snapshot/bundle for rollback/proof) + Layer 2 (enumerated, machine-checked
   `platform_transforms` manifest allowing ONLY those named before→after deltas).
3. **Never reproduce permissive source modes (G2)**: `bigmac` carries `0644` on
   `google_client_secret.json`, 14 historical `config.yaml` backups, and
   `~/.basic-memory/memory.db`. Always harden sensitive files, backups, and DBs
   to `0600` (and `~/.hermes`, Signal, Basic Memory, Bailian dirs to `0700`) on
   the staged copy, scan by both filename and content key names (never values),
   and call `os.umask(0o077)` inside every helper.
4. **Live broker presence booleans, never manifest-only (B5)**: `secretspec-manifest.toml`
   declares optional keys without proving they are seeded in an adopted vault
   (pinned Nix module `96f8c3a421f9` only seeds a missing runtime manifest).
   Parse read-only `sudo-secretspec check` (`✓` vs `○`/`✗`) for true broker
   presence booleans while never exposing values.
5. **Broker-to-broker `HERMES_MCP_TOKEN` transfer (A2)**: `mac`'s broker value
   matches `bigmac`'s live Keychain `hermes-mcp-bearer`. Transfer `mac` broker →
   `vps-hub` broker via an operator-initiated SSH non-printing pipe with in-child
   SHA-256 verification and leave `bigmac` Keychain untouched for rollback.
6. **Dashboard credential semantics (C3)**: `HERMES_DASHBOARD_BASIC_AUTH_SECRET`
   is the base64 48-byte session-cookie signing key, NOT the basic-auth password
   (which is `dashboard.basic_auth.username` + scrypt `password_hash` in
   `config.yaml`). Assert `/api/status` (`auth_required`, `auth_providers`,
   `auth_flows`, `nous_session_valid`), unauth rejection, 48B signing-key
   quality, and OAuth `redirect_uri` automatically, and record an explicit
   operator manual UI smoke receipt for real password/OAuth login.
7. **Three-host xAI ownership + broken HTTP 502 scoring (C4)**: `mac` runs a
   broken `xai-oauth-bridge` returning HTTP 502 without `~/.hermes/auth.json`,
   while BOTH `bigmac` and `mac` `~/.litellm/config.yaml` point `grok-sub` at
   `127.0.0.1:14011/v1`. Pre-cutover ownership must prove `bigmac` is sole
   functional HTTP 200 owner while recording `mac`'s broken service; cutover
   must stop BOTH Mac bridges, repoint BOTH LiteLLM configs, and run real
   authenticated minimal inference from both Macs.
8. **No `ask_hermes` pre-cutover & Paseo provider hold**: Pre-cutover MCP proof
   is `initialize` + `tools/list` ONLY because invoking the default provider can
   refresh `xai-oauth` directly even with `xai-oauth-bridge.service` stopped.
   Similarly, keep `vps-hub` Paseo `agents.providers.hermes.enabled = false`
   during staging and disable `bigmac`'s provider + bootout `com.nousresearch.hermes.runtime.*`
   before stopping the old gateway (Dec 13 auto-spawn regression).
9. **Non-vacuous listeners, `LoadState`, and `/proc/<MainPID>/environ` TZ (B4, B8, C1)**:
   Treat `LoadState != loaded` and `ss` failures as exit 2 (`unverifiable`);
   require every expected port per stage (`staged`, `pre-release`, `post-cutover`)
   without skipping gates off-NixOS; read effective TZ from `/proc/<MainPID>/environ`
   (last `TZ=` assignment wins) across all named units.
10. **Stop ALL writers before SQLite WAL checkpoint `.backup` & Signal copy (C6)**:
    Stopping only the gateway leaves MCP, dashboard, memory-journal, and Signal
    daemons mutating `bigmac` state during soak. Stop every writer, checkpoint
    WALs, `.backup` every DB, copy Signal state (`0700`/`0600`), run post-move
    pre-release parity (B7), and then start target `signal-cli-hermes.service` on
    `127.0.0.1:18765` (keeping Signal platform config disabled) and
    `hermes-memory-journal.timer` (`OnBootSec=1s` oneshot).
11. **External state parity (PostgreSQL `:5433`, Basic Memory, `site-private`, skills, Bailian)**:
    `bigmac` LiteLLM uses a 102-table PostgreSQL `:5433` DB; `~/.basic-memory`
    carries 11 Mac-path projects (and `~/ops/site-private-djbclark/memory` must
    be union-reconciled by the `site-private-djbclark` owner before reindex);
    `~/.local/share/skill-everywhere/skills` requires ADE relink rather than
    blindly copying 18 broken symlinks; `~/.bailian` + `bl` CLI must move intact;
    and NixOS cron scripts need packaged interpreters (`#!/usr/bin/env bash`),
    Linux ports (`b75bca72f1cf`, `39d3abfde579`), `plocate` hold (`062d7913eeb1`),
    and a recurring Shortwave atomic push bridge (`9d3c911fc0c5`).
