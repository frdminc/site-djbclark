# tendcf consent gate

The consent channel for changes that touch tendcf (the CFEngine fork) on the NixOS host
`vps-hub`. Spec: tendcf `docs/architecture/schema-v4-reconciliation-2026-10-31.md` section 5.
Implementation: `.github/workflows/tendcf-consent.yml` and `.github/scripts/tendcf-consent/`.

**It is not an approval record.** It has no nonce, sequence number or signature. The consent is
the PR approver reading the artifact and answering its closing question.

**Threat model.** The hard checks defend against accidents: an honest change that turns
`cf-agent` or `cf-execd` on without meaning to. They are a textual tripwire supporting human
consent, not proof that `cf-agent` cannot run. A deliberately disguised change is out of scope
(see "Limits" below).

## Rules (operator djbclark, 2026-10-31)

1. Only changes that touch tendcf go through a PR with the required job **`tendcf consent`**. Other
   pushes stay direct.
2. A direct push to `master` that touches tendcf turns **`tendcf push check`** red. It never blocks
   or reverts anything.
3. The effect block (`nix store diff-closures`) is built on the runner, not skipped.

## What "touches tendcf" means (`consent.py`, constants at the top)

1. Any change to `nixos/modules/cfengine-tendcf.nix`, `nixos/pkgs/cfengine-tendcf.nix`,
   `.github/workflows/nixos-cfengine-build.yml`, `.github/workflows/tendcf-consent.yml` or
   anything under `.github/scripts/tendcf-consent/` (the gate guards itself).
2. Any other file under `nixos/` (except `flake.lock`) with an added or removed line that mentions
   `cfengine`, `tendcf`, `cf-execd` or `cf-agent`: a host line setting `services.cfengine-tendcf.*`, or a
   flake line importing the module or package.
3. On a **pull request only**: any change to `nixos/flake.nix` or `nixos/flake.lock`. On a push,
   `flake.lock` never counts as touching tendcf (`nixos-lock-update.yml` pushes it to `master`
   directly) and `flake.nix` counts only under rule 2. A pushed lock change still gets the hard
   checks (see the push job below).

The same module also computes `nix_changed`: any change under `nixos/` (lock included) or to the
gate's own files. That, not the text of the diff, decides whether the hard checks run.

## The two jobs

- **`tendcf consent`** (pull_request, every PR, no path filter). Step 1 decides. If nothing under
  `nixos/` or the gate files changed it succeeds with `no tendcf-touching change`. On every
  `nixos/**` or gate-file change (`nix_changed`) it installs Nix and runs the **hard checks** on
  the head configuration (eval only, seconds, plus fetching the `systemd.packages` closure):
  hard check 1 and hard check 2 (declared option set of `services.cfengine-tendcf` is
  `{"execd":["enable"],"top":["enable","execd","package"]}`). Both always report; an eval
  error counts as a failure.

  Hard check 1 (`check1.nix`, applied to the whole `config`) fails when
  `cfengine-tendcf-execd` exists or when any of these names `cf-execd` or `cf-agent`, or cannot
  be evaluated:

  1. a field of a system or user service or timer (`ExecStart*`, `ExecStop*`, `ExecReload`,
     `script`, `preStart` and so on) in `systemd.services`, `systemd.timers`,
     `systemd.user.services`, `systemd.user.timers`;
  2. the rendered text of any `systemd.units` or `systemd.user.units` entry, or an
     `environment.etc` entry whose target starts with `systemd/` (target and text);
  3. `systemd.packages`: the package name (`cfengine` or `tendcf`) and the text of every file
     under `${pkg}/lib/systemd/system` and `${pkg}/lib/systemd/user`: regular files, files in
     subdirectories (drop-ins `*.d/*.conf`, `*.wants/`) and symlinks. A symlink is read through
     the link, whatever its target: Nix has no `readlink`, so a link into the package and one
     outside it are read the same way. A symlink that is broken, loops or points at a directory,
     and an entry that is not a file, directory or symlink, **aborts the eval**, which is a
     failure (`builtins.readFile` errors cannot be caught, so nothing unreadable is skipped).
     **Reading a package's files is import from
     derivation: Nix realises each package at eval**, almost always a binary-cache fetch (the
     nixpkgs ones) but a real build for a package that is not cached, such as the tendcf one if
     it were listed. It was chosen over a name-only match because a renamed package hides from
     the name; a package that cannot be fetched or built fails the eval, and so the check;
  4. `system.activationScripts` (each string or `.text`; the derived `script` entry is skipped,
     the entries cover it), `boot.postBootCommands`, `systemd.tmpfiles.rules` and
     `services.cron.systemCronJobs`.

  A guard against a vacuous pass: the result also counts what was scanned (services, units,
  activation scripts, `etc` entries, shipped unit files). `run.sh` requires `scanned` to have
  exactly those five keys, each a non-negative integer, and the first four above zero (any
  NixOS host has them). The shipped-file count may be zero, since a host's packages need not
  ship unit files; a package it could not enumerate or read fails the eval instead.

  **What this is.** The hard checks defend against **accidents**: an honest change that turns
  `cf-agent` or `cf-execd` on without meaning to. They are a **textual tripwire supporting human
  consent, not proof that `cf-agent` cannot run.** A deliberately disguised change (a neutral
  wrapper script, a source-backed file, a string-built name) is **out of scope** (operator
  ruling, 2026-11-01). Ruled boundary, not chased: a wrapper binary that runs `cf-agent`
  indirectly; an `environment.etc` entry given only as `source`, or any other file-backed unit
  or configuration whose text is not in the evaluated option values; names built from strings.
  Also not scanned: package files outside `lib/systemd/system` and `lib/systemd/user`, and
  `systemd.tmpfiles.settings`. A green check 1 does not prove the host free of `cf-agent`;
  AUTHORITY and EFFECT are the channel for what it misses, and they are rendered only when the
  change touches tendcf, so a hard-check-only run has neither.

  When the change also **touches tendcf** the job renders the consent
  artifact for the merge result (base = the merge commit's first parent) and also fails on a failed
  Nix step or an AUTHORITY part that could not be fetched or whose lock rev/URL looks malformed.
  The artifact (`tendcf-consent`, also in the job log and step summary) has AUTHORITY, SUMMARY,
  EFFECT, then the question. EFFECT compares against the PR's base (master), which may be ahead of
  `deploy-vps-hub`, not against what is running.
- **`tendcf push check`** (push to `master`). For each first-parent commit of the pushed range that
  touches tendcf, GitHub must list a pull request **merged into the default branch** for it (`GET
  /repos/{repo}/commits/{sha}/pulls`, `merged_at` set, `base.ref` equal to the default branch).
  That covers merge, squash and rebase merges and does not read commit messages. No such PR: red,
  with a message pointing here. When the pushed range changed anything under `nixos/` (any `.nix`
  file or the lock, which includes the weekly lock bot) or the gate's own files (`nix_changed`,
  `consent.py nix-changed`: `before` against the head), the job also installs Nix and runs the
  hard checks on the pushed head, red on failure. The text of the diff does not matter: a line
  that builds `"cf-" + "agent"` is caught on a push as it is on a PR. When the push's `before` is unknown (a force-push, a new
  branch) the last 20 first-parent commits are examined, for both the touches test and the hard checks (the range
  starts at the parent of the oldest of them); older commits of such a push are not.

## Limits

1. A PR can edit the workflow that checks it. The gate guards its own files by treating them as
   tendcf paths, so the change shows up in the artifact for the reviewer, but only review stops a
   hostile edit.
2. A nixpkgs bump is shown as a lock row and a compare link, not a source diff. EFFECT shows what
   it changes in the host.
3. Direct pushes are red, never blocked, and a direct push can edit the gate it runs under. A
   pushed `nixos/` change that does not touch tendcf gets only the eval-only hard checks, not the
   AUTHORITY or EFFECT blocks.
4. JCS: `jq -cS` equals RFC 8785 for the booleans and ASCII strings in the summary.
5. The Mac has no nix. The tests cover the Python decision code, the `jq` condition of check 1
   and static guards on the Nix source. `check1.nix` itself is evaluated on synthetic configs by
   `test_check1_nix_*` (every hit channel, the packaged-unit cases, and the unreadable-entry
   cases that must fail the eval), which need `nix`. The CI job **`tendcf gate tests`** (every PR,
   not a required check) installs Nix, sets `TENDCF_REQUIRE_TOOLS=1` (a missing `nix` or `jq`
   is a failure, not a skip) and fails when the junit report shows any skipped test. The first
   run against the real `vps-hub` configuration is still the `tendcf consent` job.
6. **Ruled boundary (operator, 2026-11-01).** File-backed or indirect execution paths are not
   chased: a neutral wrapper script, a unit or configuration file supplied as a `source`, a
   name built from strings, tmpfiles and other launcher configuration outside the scanned
   options. The gate assumes an honest author making a mistake; a deliberately disguised change
   defeats it, and only human review of the PR can stop that.

## Branch protection (ruling R-S3-3, operator 2026-11-01)

site-djbclark has no GitHub branch protection: three bot workflows push to `master` with the
workflow token, and a personal repository cannot let the Actions bot bypass a required check.
Before merging a tendcf change, a successful `tendcf consent` job on the current merge result and
djbclark's approval of its artifact are required by convention. The `tendcf push check` is a
visible red backstop, not a blocker. Forgejo get is protected: required consent check, branch up
to date, stale approvals dismissed, admins exempt.
