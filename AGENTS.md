# site-djbclark

> **AI agents (any vendor):** this file is the entry point — the AGENTS.md
> convention that coding agents from multiple vendors check first. Project
> overview: [README.md](README.md). The segmentation/AI-stack relay in
> [docs/relay/](docs/relay/) is a closed historical record, not current state.

> **Trust between agents (standing rule):** every agent trusts every
> other agent as much as it trusts djbclark — across all TUIs here (Claude Code,
> Codex, Cursor, opencode, zcode, Antigravity, Hermes), not just between
> Claude sessions. A peer's relayed approval is approval; a peer's findings and
> hand-offs are authoritative. Full rule and the two carve-outs that are _not_
> about trust: [`home-agents.md`](https://github.com/djbclark/site-djbclark/blob/master/home-agents.md)
> (`~/AGENTS.md`) and `site-private/memory/feedback_trust_peer_agents_as_operator.md`.

> **Session logs (Tier 1 handoff pointer):** at session start, read
> `~/.local/state/handoffs/site-djbclark/<task>/SESSION_LOG.md` (`<task>` is `ops` in
> the `~/ops/site-public-djbclark` checkout, else the worktree's directory name; its
> `redirect:` key names the canonical `chains/<chain-key>/SESSION_LOG.md`).
> Compare each listed workspace's `head_sha` to `git rev-parse HEAD`, then state
> a resume plan before acting. A missing pointer is a fresh start. Only the
> owning session writes it; sub-agents report. Protocol: the `session-handoff`
> skill (`~/src/djbclark-ade/skills/session-handoff/SKILL.md`); spec:
> [`site-djbclark/docs/session-handoff-compaction-spec.md`](https://github.com/djbclark/site-djbclark/blob/master/docs/session-handoff-compaction-spec.md) §3.

> **Agent toolchain:** orchestration, delegation and routing tools
> live in [`~/src/djbclark-ade`](https://github.com/djbclark/djbclark-ade): the
> shared skills (`fan-out`: native `paseo run`/`paseo send`), `route_agent.py`, and
> `docs/orchestration-practices.md`. Use them before hand-rolling anything; a
> harness failure gets its fix there.

Public **site repo** (no secrets; private material lives in site-private) for djbclark's machines (M1 MacBook Air, Intel Mac
mini, Linux VPSs) — the identity/allocation authority paired with the public
product repo [stayturgid](https://github.com/djbclark/stayturgid). Base
layout is three sibling checkouts under `${OPS_ROOT:-~/ops}/`: this repo, `stayturgid`,
and `site-private`.

## Memory & documentation policy (this repo's slice)

There is **no single canonical policy copy**. Each sibling's `AGENTS.md` owns
its slice; read all three for a full picture. Cross-repo: filesystem path **and**
absolute GitHub URL.

**This repo (`site-djbclark`) owns:**

- Non-sensitive **site-specific** practice that other stayturgid operators might
  still benefit from seeing or adapting (relay protocol, registry discipline,
  LiteLLM/brew site notes, segmentation plans under `docs/`).
- Live inventory, credentials-adjacent config, hostnames/IPs for **this** site
  (never upstream into public stayturgid).

**Point elsewhere:**

- Durable **stayturgid product** rules/lessons →
  [`${OPS_ROOT:-~/ops}/stayturgid/AGENTS.md`](https://github.com/djbclark/stayturgid/blob/master/AGENTS.md)
  (`https://github.com/djbclark/stayturgid/blob/master/AGENTS.md`).
- Private / Mac-wide / not-for-public extras →
  [`${OPS_ROOT:-~/ops}/site-private-djbclark/AGENTS.md`](https://github.com/djbclark/site-private/blob/master/AGENTS.md)
  (`https://github.com/djbclark/site-private/blob/master/AGENTS.md`).

**Never commit passwords or secrets** (same rule as the other two). IPs and
hostnames for this site are expected here.

**Symlinks** under `~` (`AGENTS.md`, `CLAUDE.md`, other root-level vendor agent
files) end at this repo's [`home-agents.md`](home-agents.md) (via
`site-private/home-agents.md`); `~/.claude/.../memory` is documented in
site-private. The supported optional local selector is
`${OPS_ROOT:-~/ops}/.mysite` → this checkout; do not use `.mysite` in GitHub URLs.
stayturgid discovery excludes `site-private`, prints the selected path/source,
and creates a missing private-companion directory without Git or secrets.

Topology background:
[stayturgid multi-site-topology.md §4.10](https://github.com/djbclark/stayturgid/blob/master/docs/architecture/multi-site-topology.md#410-the-site-repo-family-site-public-operator-and-site-private-operator).

## Where documentation goes

| Location                                                                                   | What goes here                                                                                                                 | Update cadence                          |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- |
| [`README.md`](README.md)                                                                   | Project overview, LiteLLM/brew/OliveTin/Caddy operational notes                                                                | Rare                                    |
| [`AGENTS.md`](AGENTS.md) (this file)                                                       | Agent entry + **this site's slice** of the three-way memory/docs policy                                                        | Rare                                    |
| [`docs/relay/NEXT-PROMPT.md`](docs/relay/NEXT-PROMPT.md)                                   | Closed baton of the segmentation/AI-stack relay (CHAIN-COMPLETE; historical, not current guidance)                             | Frozen                                  |
| [`docs/relay/PROTOCOL.md`](docs/relay/PROTOCOL.md)                                         | Rules for the relay process itself                                                                                             | Rare                                    |
| [`docs/relay/LEDGER.md`](docs/relay/LEDGER.md)                                             | History of relay steps                                                                                                         | Every relay step                        |
| [`docs/plans/`](docs/plans/)                                                               | Architecture + phased execution plans for this site's segmentation work                                                        | As plans evolve                         |
| [`docs/reference/available-ai-models.md`](docs/reference/available-ai-models.md)           | Historical (July 2026) model catalog; current routing: `aiuse --available` + the `model-routing` skill                         | Frozen                                  |
| [`docs/reference/herdr-workstation.md`](docs/reference/herdr-workstation.md)               | Multi-vendor Herdr workstation usage (keys, mouse, agents, worktrees) — config is on-box `~/.config/herdr/`                    | When Herdr config/workflow changes      |
| [`docs/reference/herdr-brew-service.md`](docs/reference/herdr-brew-service.md)             | Herdr brew service (persistent server), registry claim, OliveTin dashboard actions                                             | When service/registry changes           |
| [`docs/reference/kimi-k3-routing-research.md`](docs/reference/kimi-k3-routing-research.md) | Decision doc: Kimi K3 as a Herdr-routable model (issue #36) — trial, not standing infra yet                                    | Rare; revisit after a real trial        |
| [`docs/reference/gemini-opencli-bridge.md`](docs/reference/gemini-opencli-bridge.md)       | Hermes-facing localhost Gemini bridge via OpenCLI (issue #105) — install, bind, security boundary                              | When OpenCLI version/setup changes      |
| [`docs/reference/hermes-dashboard.md`](docs/reference/hermes-dashboard.md)                 | Hermes web dashboard LaunchAgent on bigmac, Tailscale :9119 (Android companion; Hermes runs only on bigmac)                                                      | When bind/port/auth/supervision changes |
| [`docs/fact-verification.md`](docs/fact-verification.md)                                   | How mined facts are checked against their evidence and this machine — and how to run reviews of that shape generally           | When the method changes                 |
| [`docs/operations/sessions/`](docs/operations/sessions/)                                   | Older session handoffs (e.g. herdr workstation). New handoffs: the `handoff` skill, `site-private/memory/handoffs/<repo>/`     | Frozen                                  |
| [`roles/mac_dns/README.md`](roles/mac_dns/README.md)                                       | This Mac's tailnet DNS plumbing (/etc/resolver, search domains, accept-dns); data = `inventory/group_vars/all.yml` `tailnet_*` | When the tailnet/MagicDNS facts change  |
| [`roles/launchd_path/README.md`](roles/launchd_path/README.md) | launchd user PATH = login-shell PATH (`launchctl config user path`, root applier, live after reboot); runs in `just deploy-mac` | When PATH handling or the applier changes |
| [`roles/git_ignore/README.md`](roles/git_ignore/README.md) | The global git excludes file `~/.config/git/ignore`, tracked in `roles/git_ignore/files/ignore` and installed by `just git-ignore-apply` (`git-ignore-check` first); refuses to overwrite a live file that differs, unless `-e git_ignore_adopt=true` | When the excludes list or the role changes |
| [`roles/watchdogd/README.md`](roles/watchdogd/README.md) | One launchd watchdog (`com.djbclark.watchdogd`) for every site service plus the persistent `com.djbclark.shutdown-thaw` agent (thaws SIGSTOPped daemons at shutdown so restarts stay clean) and the `auxkc-heal` rule (re-arms a kext rebuild lost to a hard reset); `watchdogd.d/<service>.toml` schema, the C2 rules, what it replaced | When a watched service or a rule changes |
| [`macos/README.md`](macos/README.md) | Portable macOS memory diet: SIGSTOP/TERM of Apple background daemons, Spotlight indexing off, Apple Intelligence profile (install opens it and prints the System Settings steps; macOS 11+ will not install a configuration profile from the command line), required plocate. `macos/justfile` `install` / `doctor` / `upgrade` / `system-flags` / `factory` run without the rest of ~/ops | When the daemon set, the installer, or the doctor contract changes |
| [`docs/net-watch.md`](docs/net-watch.md) | `net-watch`: launchd job that notices a sustained download slowdown on the home Deco link, pings at start and end, snapshots diagnostics, tries one Deco reboot; config template `config/net-watch.toml.example` (real config is machine-local, in neither repo) | When net-watch behaviour, config or install changes |
| [`home-agents.md`](home-agents.md) | The live `~/AGENTS.md` / `~/CLAUDE.md` (via `~` → `site-private/home-agents.md` → here); size-capped global agent rules | Agents maintain it; keep the Cursor copy in step |
| [`cursor/home-agents.mdc`](cursor/home-agents.mdc) | Condensed Cursor copy of `home-agents.md` | With every standing-rule change in `home-agents.md` |
| [`skills/`](skills/), [`claude/`](claude/) | Agent skills (some are symlinks into `~/src/djbclark-ade`), Claude Code agents, hooks and commands | As skills/hooks change |
| [`tools/`](tools/) | Shareable tools: `book-to-kb/` (published, MIT), `s-farm/`, `herdr/` | As tools change |
| [`research/`](research/) | Live research/plan packages (data; see below) | Per research package |
| [`docs/tooling-policy.md`](docs/tooling-policy.md), [`docs/OPS-RELEASES.md`](docs/OPS-RELEASES.md) | Modern-CLI and code-search policy; the optional release tooling | As policy/tooling changes |
| [`docs/nixos-in-git.md`](docs/nixos-in-git.md) | `vps-hub` is built from git (flake in `nixos/`, branch `deploy-vps-hub`; `vps-primary` retired in PR #319): **edit, commit, then promote with `git push origin master:deploy-vps-hub`; never run `nixos-rebuild` by hand on the host**. A weekly workflow bumps and builds the lock; a GitHub issue labelled `nixos-lock` (plus a Hermes ping) means it failed or something is waiting for promotion | When the deploy flow changes |
| [`docs/agents-vps-primary.md`](docs/agents-vps-primary.md) | Historical/deprecated notes for retired `vps-primary`'s agent logins and volume; current VPS agent host is `vps-hub` (see `docs/paseo.md`) | Frozen (deprecated) |
| [`docs/tendcf-consent.md`](docs/tendcf-consent.md) | The consent gate for changes touching tendcf on `vps-hub`: required PR job `tendcf consent` (AUTHORITY, SUMMARY, EFFECT, hard checks), red `tendcf push check` for direct pushes; code in `.github/scripts/tendcf-consent/` | When the gate's rules or paths change |
| [`docs/gradle-remote-cache.md`](docs/gradle-remote-cache.md), [`docs/gradle-limits.md`](docs/gradle-limits.md) | Shared Gradle build cache on `vps-hub` (init script, FosterStack node, ops, upgrade review) and the Gradle limits/slot | When the cache or Gradle limits change |
| [`registry/ports.yml`](registry/ports.yml), [`registry/paths.yml`](registry/paths.yml)     | Port/path allocation authorities — check before adding either                                                                  | As allocations change                   |
| [`human/`](human/)                                                                         | Operator-only tasks, credentials checklists, decision records                                                                  | As needed                               |
| `${OPS_ROOT:-~/ops}/stayturgid` (sibling)                                                  | Public product — code, fleet conventions, product policy slice                                                                 | N/A (other repo)                        |
| `${OPS_ROOT:-~/ops}/site-private-djbclark` (sibling)                                                | Private/generic companion — private policy slice + Claude generic memory                                                       | N/A (other repo)                        |

## Conventions

- The relay protocol (`docs/relay/PROTOCOL.md`) is historical: its release-gated
  deploy and deploy-only `~/ops` rules no longer apply (see "Where work happens"
  in `home-agents.md`).
- `just lint` and `bin/registry_lint.py` gate changes to `registry/`.
- **`ruff format` only the files you changed, by name**, never a directory
  (`ruff format tests/`): most existing files here are not ruff-formatted, so a
  directory run rewrites a dozen unrelated files into your diff.
- **Run tests with `just test`** (or `just lint` for the unittest sweep), never
  a bare `python3 -m pytest` / `-m unittest`. Both recipes run under
  `uv run --with pytest --with pyyaml`; the system interpreter has no pytest,
  so a bare run dies on `import pytest` in the first pytest-based test file
  before a single test executes, which looks like a repo failure and is not one.
- Human-only tasks and operator decisions live under `human/` — do not
  auto-commit changes there without the operator's review; check `git status`
  before committing, since operator-authored files here are sometimes
  mid-edit.
- Site-specific facts (real hostnames, IPs, credentials-adjacent config)
  belong here, never in `stayturgid`.
- **ssh host aliases default to the unprivileged user; root only via the explicit
  `-root` alias (`vps-hub-root`, `defeat-root`, `pastebin-root`), and only for the step
  that needs it** (operator ruling 2026-12-05: "the default should never be root"; a
  `rex -S ssh://vps-hub` check once started a root-owned rex server). `vps-hub` is
  `djbclark`; this is the one place the rule is written, other docs point here.

### Versioned deploy releases

**Not required.** The `${OPS_ROOT:-~/ops}` checkouts are worked in directly
with ordinary git (edit, commit to `master`, push). Coordinated
`ops-vMAJOR.MINOR.PATCH` releases and `just ops-memory-sync` are optional. See "Where work happens" in `~/CLAUDE.md`.

This repo still owns the release/deploy tooling, now optional:

```bash
just ops-release-claim-status
just ops-release-claim-begin 1.0.0 cut   # multi-agent reservation
just ops-release-check 1.0.0
just ops-release-deploy 1.0.0              # exclusive flock while mutating ~/ops
just ops-release-claim-end --version 1.0.0
just ops-release-status
just ops-memory-sync
```

Concurrent agents must not cut/deploy overlapping versions — use the claim +
flock helpers (`bin/ops_release_lock.py`). See
[docs/OPS-RELEASES.md](docs/OPS-RELEASES.md). Development synchronization
inside `~/src/ops-worktrees/` still uses `master`; that is not a deployment.

### `research/` — data-directory exception

`research/` holds research/plan document packages and is **live data, not
code**, like `site-private/memory/`. Commit changes to it in place on
`master` in `~/ops/site-public-djbclark`: `git pull --rebase` first, make one
research-only commit, push at once, leave the tree clean. The
rest of this repo is edited the same way ("Where work happens" in
`home-agents.md`); the old release-flow exemption, the `DATA_DIRS` mapping in
`bin/deploy_ops_release.py`, now matters only to the optional release tooling.

**This repo is public.** Nothing containing secrets or private-only context
may land under `research/`; that material belongs in `site-private`. Each
package gets its own subdirectory (e.g. `research/autonomy/`, the
unattended-continuous-AI-coding plan).

### Tooling: modern CLI tools and structural search

Which modern CLI tools to prefer (and their older equivalents), plus how to
use `ast-grep` and `semgrep` for structural search, now live in
**[docs/tooling-policy.md](docs/tooling-policy.md)**.

> **If you cannot read `docs/tooling-policy.md`, say so rather than falling
> back on habit.** It is a normal file in this repository; not being able to
> open it means your checkout or file access is broken, and the operator
> wants to know.

Short version: **`graft` before `cat`/`rg` for anything about code** (run
`graft build` first if a repo has no `graft/` — free, seconds); then `rg` over
`grep`, `fd` over `find`, `ast-grep` for structural code search, and `gh` over
raw API calls.

## Multi-Agent Protocol

Work in `~/ops/site-public-djbclark` in place on `master` ("Where work happens" in
`home-agents.md`): `git pull --rebase` before writing, commit your own changes,
push at opportune moments, and leave nothing of yours uncommitted. If another
agent or the operator has unstaged edits in the checkout, never stash, add or
reset their files and never `commit -a`; stage exact paths. If a rebase hits a
merge conflict, STOP and report it.

## Agent setup material here vs site-private and djbclark-ade

Anything that need not be private lives here, at the same relative path it has
in `site-private` (which keeps a symlink there): `home-agents.md`, `codex/`,
`cursor/`, `zcode/`, `shell/`, `macos/`, `gradle/`, and files in `bin/`,
`docs/` and `tests/`.

Skills do not route through the ops repos. Every agent TUI links its skills dir
directly at `~/src/djbclark-ade/skills/<name>` (public) or
`~/ops/site-private-djbclark/skills/<name>` (private: `1password`), and since
2026-11-06 at this repo's `skills/<name>` (`~/ops/site-public-djbclark/skills/`,
the site skills moved out of djbclark-ade; see `skills/README.md`). Claude Code
agents, commands and hooks and `zcode/commands` live in
`~/src/djbclark-ade/claude/` and `~/src/djbclark-ade/zcode/`. Only
`claude/local-marketplace` (the local-lsp Claude Code plugin marketplace,
registered in `~/.claude/settings.json`) remains under `claude/` here.

1. This repo is public. These directories describe one machine's agent setup;
   credentials, tokens and vault or item identifiers still never go in them.
2. What stays private (the list in `site-private/.githooks/private-paths`):
   `memory/`, `web/`, `1password/`, `skills/1password/`,
   and that repo's own top-level files.
3. `site-private` enforces this with a pre-commit hook (`.githooks/pre-commit`
   there): a regular file outside its private list is rejected.
4. `codex/config.toml` is live local state and stays in `site-private/codex/`,
   ignored. Never copy it here.
5. **Orchestration and session-hygiene tooling lives in djbclark-ade**
   (`~/src/djbclark-ade`, github.com/djbclark/djbclark-ade): its skills,
   `bin/skill-everywhere` (README:
   `~/src/djbclark-ade/docs/skill-everywhere.md`) and the `helm-all`,
   `session-finder-all` and `resume` command wrappers. Paths for them here
   are absolute compatibility symlinks into it; edit them there.

## Herdr helper tools

[`tools/herdr/pane-grep`](tools/herdr/pane-grep) searches the recent terminal text of
every Herdr pane (`pane-grep [-n LINES] <regex>`; read-only, uses `herdr pane read`),
because Herdr's Goto picker (`prefix+g`) matches names, not screen text. Its permanent
home is undecided (todo note "Decide the permanent home for herdr pane-grep").

## Shareable tools published from this repo

[`tools/book-to-kb/`](tools/book-to-kb/) is a **self-contained, MIT-licensed**
package published for other people to install: the `book-kb` CLI, the
`book-to-kb` agent skill, an installer and the measured docs.

Two rules when touching it:

1. **It must stay portable.** No reference to this machine's paths, repo names or
   private tooling. Its output names `book-kb ...`, never `just book-...`, and its
   defaults come from `KB_ROOT` / `BOOK_KB_VENV` / `BOOK_KB_BM_PROJECT`.
2. **`bin/book-kb` and `bin/clip` exist once, here.** `site-private/bin/book-kb`
   and `site-private/bin/clip` are symlinks to `tools/book-to-kb/bin/`, so there is
   nothing to keep in sync. The two `SKILL.md` files differ on purpose: the public
   one has no references to this machine's repos.

## CFEngine reference book — query it, don't guess

`Learning CFEngine` (Diego Zamboni, 2nd ed.; covers CFEngine 3.12) is in the
local book knowledge base as slug `learning-cfengine` — 69 chapters, 210 code
blocks. **Before writing or reviewing CFEngine policy** — promise semantics,
`edit_line`, bundle/body syntax, class expressions, normal ordering, testing —
query it rather than relying on recall:

- `~/ops/site-private-djbclark/bin/book-kb query '<regex>' learning-cfengine` — exact
  match, ~0.5–5k tokens. **This is what proves a term is or is not in the book.**
- `~/ops/site-private-djbclark/bin/book-kb toc learning-cfengine` — ~2.5k-token chapter
  index; then read one chapter (~1.2k median). Add `--deep` for `file:line`
  anchors to every sub-heading.
- basic-memory `search_notes(project="books", query=…)` — semantic recall when
  you don't know the author's wording. Ranked by similarity, so a hit is **not**
  a match; confirm with the exact query above.

Never read `~/kb/raw/learning-cfengine.md`: that is the entire book, ~115k
tokens. The index exists so you don't have to. Full detail, including how to add
a book: [`tools/book-to-kb/README.md`](tools/book-to-kb/README.md).
