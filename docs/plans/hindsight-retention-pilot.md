# Hindsight retention pilot: current state and operator guide

- **Issue:** [#129](https://github.com/djbclark/site-djbclark/issues/129)
- **Status (2026-10-09):** **closed out, not running.** Hindsight was retired
  2026-09-30 and removed from the ops repos 2026-10-03. The pilot this issue
  describes cannot run any more, and nothing in it needs operator action.
- **Recommendation:** close #129 as superseded. The pilot's policy questions
  now live in [memory-architecture-v2.md](memory-architecture-v2.md) §4.2
  (the candidate gate, design only).

This file replaces the pilot plan of the same name that commit `6ad56e2`
deleted. It records what happened to the pilot and how to do each of its jobs
today, so the issue's operator guide does not send anyone to commands that no
longer exist.

## 1. What happened

| Date       | Event                                                                                                                                                                                                       |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-08-08 | Pilot guide written (the #129 issue body): candidate ledger, `/m` command, auto-retention off, shared bank empty by design, zero candidates in the ledger.                                                    |
| 2026-08-10 | [#139](https://github.com/djbclark/site-djbclark/issues/139) folds the pilot into the combined architecture and renames the command `/z`.                                                                  |
| 2026-08-13 | [memory-architecture-v2](memory-architecture-v2.md) accepted; Hindsight kept "until a same-corpus comparison".                                                                                              |
| 2026-09-30 | Operator retires Hindsight (token cost, host load, frequent breakage). Basic Memory becomes the memory search service. Commit `83724da` adds `hindsight_enabled: false` and shuts the LaunchAgents down. |
| 2026-10-03 | Operator: remove Hindsight from everywhere. Commit `6ad56e2` deletes the role, playbook, recipes, inventory group, scripts, tests and this file's predecessor; `c3f5c59` rewrites the architecture plan. |

No pilot checkpoint or 30-day promotion-gate result was ever recorded in this
repo. The pilot produced no evidence for or against automatic retention.

## 2. Current state, checked 2026-10-09

| Pilot component                                              | State now                                                                                                    |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| Hindsight API on `127.0.0.1:8888`                            | Gone. Nothing listens on 8888. Ports 8888 and 5432 are released in `registry/ports.yml`.                      |
| `~/.hindsight/` (ledger script, `claude-code.json`, archive) | Deleted 2026-10-03.                                                                                          |
| Candidate ledger `hindsight_memory_candidates.py`            | Deleted from `bin/` in `6ad56e2`, with its tests.                                                            |
| `/m` Hermes plugin, `/z` skill                               | Removed (`/z` on 2026-09-30).                                                                                |
| Shared-bank policy watchdog, inactivity reminder             | Removed with `~/.hermes/scripts/hindsight-*` on 2026-10-03. Neither was still registered in Hermes cron.     |
| Hermes `auto_retain`, Claude `autoRetain`                    | Moot: the Hindsight provider is removed from Hermes and the plugin from Claude Code and the other TUIs.       |
| S1 lossless evidence store                                   | **Kept; it was never Hindsight.** Renamed to `bin/s1_evidence.py` and friends, data in `~/.local/share/s1-evidence/`. |
| Memory search                                                | Basic Memory over `~/ops/site-private/memory`, shared MCP server at `http://127.0.0.1:18796/mcp`.             |

The pilot's safety posture survives in a different form. There is still no
automatic transcript-to-memory promotion, and nothing writes durable memory
without a reviewable Git commit.

## 3. Operator guide: doing the pilot's jobs today

Each numbered step of the old guide maps to one of these.

1. **Propose a durable fact** (old steps 1 and `/m add`). Write one Markdown
   file per fact under `~/ops/site-private/memory/` with the usual
   frontmatter, add a one-line pointer to `MEMORY.md`, then
   `git pull --rebase`, commit and push. Any agent can do this on request.
2. **Review candidates** (old steps 2 and 3, `/m review|approve|reject`). The
   review is the Git history: `git -C ~/ops/site-private log -p -- memory/`.
   Reject a fact by deleting or correcting its file in a new commit.
3. **Inspect before promoting** (old step 4). Read the file and its diff. There
   is no separate payload any more: the note is the durable record.
4. **Retain explicitly** (old step 5). The commit is the retain. No shared bank
   exists, so the "never write `hermes-shared` automatically" rule has nothing
   left to guard.
5. **Recall from another client** (old step 6, `/m recall`). Use the
   `basic-memory` MCP tools (`search_notes`, `read_note`) from Claude Code,
   Codex, Antigravity or Hermes, or `bm tool search-notes` from a shell.
   A semantic hit is not proof a note exists; confirm with an exact read.
6. **Check health** (old `/m status`). Run `just basic-memory-mcp-status` and
   `just basic-memory-mcp-check` here. After any Basic Memory upgrade or config
   change, `git -C ~/ops/site-private status --short` must show no modified
   files.
7. **Recover exact past conversation detail.** Use the S1 store, not memory:
   `bin/s1_search.py search ...` (`stats`, `neighbours` for context).

The pilot's admission rules still apply to anything written into memory. Good
candidates are confirmed decisions, stable conventions, explicit preferences
and verified facts with a source. Never write secrets, credentials, personal
data, raw logs or diffs, speculation or temporary plans.

## 4. Confirming nothing is left

These read-only checks should all come back empty or "No such file":

```bash
lsof -nP -iTCP:8888 -sTCP:LISTEN
launchctl list | rg -i hindsight
ls -d ~/.hindsight ~/.hermes/hindsight
ls ~/.hermes/scripts | rg -i hindsight
rg -il hindsight ~/.claude/settings.json ~/.codex/config.toml
```

`~/.pg0/installation` is intentionally kept: it is the restore toolchain for
the archived Hindsight database dump.

## 5. If Hindsight ever comes back

Do not restore the deleted role from history and turn it on. Start from
memory-architecture-v2 §4.2 and §8.1: the gate is meant to be one SQLite
workflow in front of Git canon, and any semantic-memory product enters only
through a same-corpus comparison against Basic Memory and S1. The hook
invariants that broke during the pilot are recorded in site-private memory
under "Retired Hindsight leftovers migration".

## 2026-12-20 Upstream Re-check Addendum (Hindsight v1.3.3, Refs #92, #129)

- **Re-check date:** 2026-12-20 (upstream documentation checked live 2026-12-19)
- **Issues:** [`frdminc/site-djbclark#92`](https://github.com/frdminc/site-djbclark/issues/92) (*"Deploy Hindsight locally for operational Hermes and Claude Code memory"*, `OPEN`, updated `2026-09-27T07:17:40Z`) and [`frdminc/site-djbclark#129`](https://github.com/frdminc/site-djbclark/issues/129) (*"Hindsight retention pilot: current state and operator guide"*, `OPEN`, updated `2026-10-09T05:45:01Z`)
- **Upstream status:** Vectorize rebranded to **Hindsight AI** (`github.com/vectorize-io/hindsight` → `github.com/hindsightai/hindsight`; `hindsight.vectorize.io` → `hindsight.ai/oss`). Latest release: **`v1.3.3`**, published **`2026-12-18T15:01:27Z`** (preceded by `v1.3.2` `2026-12-10`, `v1.3.1` `2026-12-02`, `v1.3.0` `2026-11-24`).
- **Local baseline references:** [hindsight-retention-pilot.md](hindsight-retention-pilot.md) (§1–§5 above), [memory-architecture-v2.md](memory-architecture-v2.md) (§4.2, §8.1), [`bin/s1_evidence.py`](../../bin/s1_evidence.py), [`bin/s1_search.py`](../../bin/s1_search.py), and [`registry/ports.yml`](../../registry/ports.yml).

> **Retirement guardrail:** Hindsight remains **retired and not running**. Hindsight **0.9.0** was retired `2026-09-30` (token cost, host load, frequent breakage) and removed `2026-10-03` (`83724da`, `6ad56e2`). Basic Memory (`127.0.0.1:18796/mcp` over `~/ops/site-private/memory`) plus the S1 lossless evidence store (`~/.local/share/s1-evidence/`, built by `bin/s1_evidence.py` and searched via `bin/s1_search.py`) replaced it. Nothing in this addendum authorizes re-enabling Hindsight or restoring the deleted role from git history; any future return requires a **same-corpus comparison** against Basic Memory + S1 per [memory-architecture-v2.md](memory-architecture-v2.md) §8.1. The standing recommendation above remains to close `#129` as superseded by [memory-architecture-v2.md](memory-architecture-v2.md) §4.2.

### Pass / Fail / Needs-Local-Smoke Verification Matrix

| # | Requirement (`#92` / `#129` / pilot) | Verdict | Verified Current Behavior & Caveats | Official URL & Version / Date |
|---|---|---|---|---|
| 1 | **Local install without Docker** (`#92` hard req) | **PASS** *(platform caveat)* | Bare-metal `pip install hindsight-api` (or `hindsight-all`) runs `hindsight-api --host 127.0.0.1 --port 8888` using embedded PostgreSQL (`pg0`, `~/.hindsight/data/`). Apple Silicon (arm64) & Linux: full package supported. **Intel Mac (x86_64):** slim-only (`hindsight-api-slim[local-onnx,embedded-db] flashrank hindsight-embed` on Python 3.10–3.13; no PyTorch wheels). **Note:** `hindsight-coding-agents --server daemon` on macOS requires a current Rust toolchain to compile `litellm`. | https://hindsight.ai/oss/developer/installation · https://hindsight.ai/oss/sdks/hindsight-all · `v1.3.3` (docs `1.3`, checked 2026-12-19) |
| 2 | **No Hindsight Cloud / no new paid memory service** (`#92` hard req) | **PASS** | MIT-licensed self-hosted server; API runs on `127.0.0.1:8888` with no auth/cloud account required by default. Hindsight Cloud is optional. Both Hermes (`mode: "local_external"`) and Coding Agents (`--server self-hosted --api-url http://127.0.0.1:8888`) explicitly target local servers. | https://hindsight.ai/oss/developer/installation · https://github.com/hindsightai/hindsight/releases/tag/v1.3.3 (`v1.3.3`, 2026-12-18) |
| 3 | **No local LLM required** (`#92` hard req) | **PASS** *(embeddings/reranker note)* | Extraction/consolidation/reflect can use remote LLM providers (API or subscription lanes). **Local embeddings (`BAAI/bge-small-en-v1.5`) and local reranker (`hindsight-ai/hs-rerank-1`) run locally by default** (no API key, ~1.5–2 GB RAM). Optional Knowledge Banks local embedder (`EmbeddingGemma 2`) adds **+4–6 GB RAM** (plan ~8 GB total) unless switched to `text` or hosted. | https://hindsight.ai/oss/developer/models · https://hindsight.ai/oss/developer/installation (docs `1.3`, checked 2026-12-19) |
| 4a | **Codex / ChatGPT subscription as LLM provider** (`#92` revised primary path) | **NEEDS-LOCAL-SMOKE** *(two paths; ToS & token-rotation caveats)* | **Path A (`openai-codex`):** reuses `~/.codex/auth.json` (private `chatgpt.com/backend-api/codex` endpoint; default `gpt-5.6-luna`). **Risk:** single-use rotating refresh tokens collide with interactive Codex CLI unless isolated via `CODEX_HOME` (or `HINDSIGHT_API_LLM_CODEX_HOME`); docs say *"personal development use only (see ChatGPT Terms of Service)"*. **Path B (`chatgpt` — new):** uses OpenAI's documented **Sign in with ChatGPT (SIWC)** flow (`hindsight-admin chatgpt login`, public `https://api.openai.com/v1/responses`, default `gpt-6-luna`), keeps separate `~/.hindsight/chatgpt/credentials.json` with lock-coordinated refresh. OpenAI SIWC Terms §3.1 allow user-controlled local runtime + **"express consent before background use"**; shares 5h ChatGPT Plus pool (defer/retry 30m on limit); preview route. Must smoke-test plan eligibility, extraction schema reliability, and token isolation. | https://hindsight.ai/oss/developer/models · https://openai.com/policies/sign-in-with-chatgpt-terms/ (eff. `2026-11-04`, checked 2026-12-19) |
| 4b | **Claude Pro/Max subscription as LLM provider** (`#92` original hard req vs revised optional) | **FAIL** *(for policy/durable-compliance guarantee; original `#92` hard req)* / **NEEDS-LOCAL-SMOKE** *(personal-dev-only optional test)* | Hindsight still ships `HINDSIGHT_API_LLM_PROVIDER=claude-code` (default `claude-sonnet-5-5`, uses Claude Agent SDK + `claude auth login` or `sk-ant-oat01-...` via `claude setup-token`), **but explicitly warns:** *"intended for local, personal development use only. Do not use it in production deployments or shared environments. Anthropic's terms may change."* Anthropic's official docs state OAuth is *"exclusively for purchasers of ... subscription plans ... ordinary use of Claude Code and other native Anthropic applications"*, developers using the Agent SDK *"should use API key authentication"*, and Anthropic *"reserves the right to take measures to enforce these restrictions and may do so without prior notice."* (Jan/Apr 2026 enforcement waves blocked consumer OAuth in third-party harnesses.) Therefore: **fails** as a guaranteed-compliant / production / shared-host hard requirement; **optional smoke only** if explicitly accepted under `#92`'s revised wording ("at least one subscription provider; Codex first"). Free Nous Portal does **not** count per `#92`. | https://hindsight.ai/oss/developer/models · https://code.claude.com/docs/en/legal-and-compliance (indexed Dec 2026, checked 2026-12-19) |
| 5 | **Both Codex AND Claude required simultaneously** (`#92` original wording vs revised) | **FAIL** *(original wording)* / **PASS (design)** *(revised wording)* | `#92` itself later revised the requirement: *"At least one existing subscription-backed provider must successfully power Hindsight's memory extraction, while Hermes and Claude Code must independently and concurrently use the same Hindsight instance."* Hindsight supports multi-LLM failover chains (`HINDSIGHT_API_LLM_1_*`), but does not need two subscription backends simultaneously. | `frdminc/site-djbclark#92` body (§Provider clarification, updated 2026-09-27) |
| 6 | **Hermes integration** (CLI, Telegram, Discord; `local_external`) | **NEEDS-LOCAL-SMOKE** *(officially supported, major packaging change since 0.9.0)* | Moved out of Hermes core `2026-09-23`; old `hindsight-hermes` pip plugin is **deprecated** (`Timeout context manager` bug). Current install: `hermes plugins install hindsight` + `memory.provider: hindsight` in `config.yaml` (requires `hindsight-client >= 1.3.2` and `hindsight-embed >= 1.3.2`). **Supports `mode: "local_external"`** against `http://127.0.0.1:8888` across CLI, Telegram, and Discord with per-chat `chats` config overrides. Note: `local_embedded` cannot resolve `hindsight-all` inside Hermes venv (`protobuf`/`opentelemetry` conflicts) and spawns a separate daemon. Needs local smoke for `1.3.3` compatibility, `hermes gateway`, and outage non-blocking. | https://hindsight.ai/oss/sdks/integrations/hermes · https://hermes-agent.nousresearch.com/docs/user-guide/features/memory-providers (docs `1.3`, checked 2026-12-19) |
| 7 | **Claude Code integration** (incl. Herdr workers) | **NEEDS-LOCAL-SMOKE** *(old plugin retired)* | Standalone `hindsight-claude-code` plugin is **RETIRED** (no further updates). Replaced by unified `@vectorize-io/hindsight-coding-agents install claude-code` (3 hooks in `~/.claude/settings.json`, MCP via `claude mcp add` user scope, companion skills in `~/.claude/skills/`). Supports `--server self-hosted --api-url http://127.0.0.1:8888` and `--mcp-name` to avoid colliding with an existing `hindsight` MCP server. Needs local smoke for Herdr worker invocation, project/worktree routing (`mapPathToBank` + `resolveWorktrees`), and outage non-blocking. | https://hindsight.ai/oss/sdks/integrations/claude-code · https://hindsight.ai/oss/sdks/integrations/coding-agents (`v1.3.3` docs, checked 2026-12-19) |
| 8 | **Pilot boundary: automatic retention OFF (explicit retain only)** (`#129` + pilot) | **NEEDS-LOCAL-SMOKE** *(FAILS under defaults)* | **Both integrations default to automatic retention ON.** To preserve the pilot's explicit-only boundary, you must **explicitly disable** auto-write features: **Hermes:** `auto_retain: false`, `retain_cron: false`, `retain_kanban: false`, `mirror_builtin_memory: false`, `sessions_api: false`, `recall_cron: false`. **Coding Agents (`~/.hindsight/coding-agent.json`):** `retainSessions: false`, `gitIngest: "none"`, `autoSeed: false`, `codebaseSurvey: false`, `writeTools: false`, `manageBankConfig: false`, `autoUpdate: false`, `optInOnly: true`. Must smoke-verify zero writes occur on SessionStart / Prompt / Stop / Cron. | https://hindsight.ai/oss/sdks/integrations/hermes · https://github.com/hindsightai/hindsight/blob/main/hindsight-integrations/coding-agents/README.md (lines 750–786, checked 2026-12-19) |
| 9 | **Pilot boundary: no direct MCP bypass of candidate ledger** (`#92` review comment `5853717160` §8a) | **FAIL** *(if raw write MCP tools stay exposed)* / **NEEDS-LOCAL-SMOKE** | `#92`'s `2026-09-27` review proved Claude sessions could call `mcp__hindsight-shared__retain` directly, bypassing quarantine/approval/secret-redaction. Coding Agents adds `writeTools: false` (hides `hindsight_capture_initiative` and `hindsight_ingest_document`), and Hermes `memory_mode: "context"` hides `hindsight_retain`. **Unverified:** whether Coding Agents' MCP server or Hindsight's built-in `/mcp` endpoint still registers `retain`/`sync_retain`/`update_document` when `writeTools: false`. Must verify tool manifest in a live Claude Code + Hermes session. | `frdminc/site-djbclark#92` comment `5853717160` §8a · https://github.com/hindsightai/hindsight/blob/main/hindsight-integrations/coding-agents/README.md (lines 750–786) |
| 10 | **Pilot boundary: `hermes-shared` bank never an automatic sink; strict scope isolation** (`#129`) | **PASS (config capability)** / **NEEDS-LOCAL-SMOKE** | Hermes supports explicit `bank_id`, `recall_additional_banks` (read-only), and `chats` map. Coding Agents defaults to `coding-agent::{gitProject}` (shared across agents per repo) and supports `mapPathToBank`, `optInOnly: true`, `requireGitRepo: true`, and `recallTags`. Must smoke-verify no repo or chat leaks into `hermes-shared` or another project bank (and verify bank-name allowlisting in any gate). | https://hindsight.ai/oss/sdks/integrations/hermes · https://hindsight.ai/oss/sdks/integrations/coding-agents |
| 11 | **Pilot boundary: `#129` operational status & retirement guardrails** | **PASS (doc truth)** | [hindsight-retention-pilot.md](hindsight-retention-pilot.md) (checked `2026-10-09`) confirms pilot is **closed out, not running**, zero candidates were ever promoted, `~/.hindsight` was deleted `2026-10-03`, ports `8888`/`5432` were released, and `~/.pg0/installation` was kept only as archive restore toolchain. Recommends closing `#129` as superseded by [memory-architecture-v2.md](memory-architecture-v2.md) §4.2. | [hindsight-retention-pilot.md](hindsight-retention-pilot.md) · `frdminc/site-djbclark#129` comment `6075097867` |
| 12 | **Outage/restart durability & `pg0` safety** (`#92` §6) | **NEEDS-LOCAL-SMOKE** | Upstream `v1.3.3` includes fixes for `pg0` multi-process startup (`#6883`), queued-append ordering, and Hermes unsent-retain spooling (`~/.hermes/hindsight/unsent-retains/`). Docs still warn embedded `pg0` *"is convenient for development but not recommended for production."* Must smoke-test stop/restart mid-operation and confirm Hermes & Claude stay usable while Hindsight is stopped. | https://hindsight.ai/oss/developer/installation · https://github.com/hindsightai/hindsight/releases/tag/v1.3.3 |

### Explicit-Retention Preservation Checklist (If a Future Re-Evaluation Runs)

Before any same-corpus comparison against Basic Memory + S1 ([memory-architecture-v2.md](memory-architecture-v2.md) §8.1):

1. **Pin exact versions** (do not let `autoUpdate: true` drift): record `hindsight-api==1.3.3` (or chosen tag), `hindsight-client>=1.3.2`, `hindsight-embed>=1.3.2`, and the exact 40-char commit SHA for `hermes plugins install ... --ref <sha>`.
2. **Disable all automatic writes & mutations:**
   - Hermes (`$HERMES_HOME/hindsight/config.json`): `mode: "local_external"`, `api_url: "http://127.0.0.1:8888"`, `auto_retain: false`, `retain_cron: false`, `retain_kanban: false`, `mirror_builtin_memory: false`, `sessions_api: false`, `recall_cron: false`, `memory_mode: "context"` (or verify `hindsight_retain` is gated through the candidate ledger).
   - Coding Agents (`~/.hindsight/coding-agent.json`): `retainSessions: false`, `gitIngest: "none"`, `autoSeed: false`, `codebaseSurvey: false`, `writeTools: false`, `manageBankConfig: false`, `autoUpdate: false`, `optInOnly: true`, `optInPaths: ["<pilot-repo-only>"]`.
3. **Never write `hermes-shared` automatically**; use a synthetic pilot bank (e.g. `hermes-hindsight-pilot`).
4. **Verify live MCP tool manifest** in both Claude Code and Hermes before testing with real data — confirm no unguarded `retain`/`sync_retain`/`update_document` tool bypasses the candidate gate.
5. **Prefer `chatgpt` (SIWC) over `openai-codex`** if testing ChatGPT subscription extraction, to avoid single-use `refresh_token_reused` collisions with interactive Codex CLI. Treat `claude-code` as optional/non-production only unless Anthropic API-key billing is approved.
6. **Do not skip the same-corpus benchmark gate** against Basic Memory + S1 ([hindsight-retention-pilot.md](hindsight-retention-pilot.md) §5; [memory-architecture-v2.md](memory-architecture-v2.md) §8.1), and do not re-use deleted `roles/hindsight` from git history.
7. **Ticket disposition note (for operator decision):** `#129` already recommends closing as superseded by [memory-architecture-v2.md](memory-architecture-v2.md) §4.2; `#92` should reflect either closure as retired/superseded or re-scoping around `v1.3.3` + `chatgpt` SIWC + `hindsight-coding-agents` behind the same-corpus gate.
