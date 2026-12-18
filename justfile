export STAYTURGID_PRIVATE_DIR := env("OPS_ROOT", home_directory() / "ops") / "site-private-djbclark"

# site-djbclark — site inventory wrapper for the stayturgid product.

set shell := ["bash", "-uc"]

# Override when the product checkout lives somewhere other than its conventional
# sibling path. The upstream justfile preserves this site's ANSIBLE_CONFIG.
ops_root := env_var_or_default("OPS_ROOT", env_var_or_default("HOME", "") + "/ops")
stayturgid_root := env_var_or_default("STAYTURGID_ROOT", ops_root + "/stayturgid")
# This site's checkout; exported so product contract tooling (site-sync,
# validate-identity) never falls back to site-* discovery, which is ambiguous
# when more than one site-* dir exists under ~/ops.
site_dir := justfile_directory()
# Site-owned roles (litellm, …) first; product roles from stayturgid.
export ANSIBLE_ROLES_PATH := site_dir + "/roles:" + stayturgid_root + "/ansible/roles"
export ANSIBLE_COLLECTIONS_PATH := stayturgid_root + "/.ansible/collections:" + stayturgid_root

# Match stayturgid's `hosts` variable.
hosts := env_var_or_default("hosts", "")

# F4: exclusive lock for brew-touching operations (see bin/brew_flock.py).
# Override: SITE_BREW_LOCK=/path/to/lock just brew-lock -- …
brew_lock := env_var_or_default("SITE_BREW_LOCK", env_var_or_default("XDG_STATE_HOME", env("HOME") + "/.local/state") + "/site-djbclark/brew.lock")

deploy:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" STAYTURGID_ROOT="{{ stayturgid_root }}" STAYTURGID_SITE_DIR="{{ site_dir }}" hosts="{{ hosts }}" just --justfile "{{ stayturgid_root }}/justfile" deploy

deploy-check:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" STAYTURGID_ROOT="{{ stayturgid_root }}" STAYTURGID_SITE_DIR="{{ site_dir }}" hosts="{{ hosts }}" just --justfile "{{ stayturgid_root }}/justfile" deploy-check

# The product's Mac workstation play, then the site's Mac-only steps
# (roles/launchd_path: launchd user PATH = login-shell PATH).
deploy-mac:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" STAYTURGID_ROOT="{{ stayturgid_root }}" STAYTURGID_SITE_DIR="{{ site_dir }}" just --justfile "{{ stayturgid_root }}/justfile" deploy-mac
    just launchd-path-apply
    just sudo-ask-dialog-build --if-stale

dryrun-termux:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" STAYTURGID_ROOT="{{ stayturgid_root }}" STAYTURGID_SITE_DIR="{{ site_dir }}" hosts="{{ hosts }}" just --justfile "{{ stayturgid_root }}/justfile" dryrun-termux

# Re-render generated/stayturgid/ from the product checkout (Site Contract v1).
# Extra args pass through: just site-sync mode=dry-run
# Always export STAYTURGID_SITE_DIR so product tooling never falls back to
# ambiguous site-* discovery under ~/ops.
site-sync *args:
    STAYTURGID_SITE_DIR="{{ site_dir }}" just --justfile "{{ stayturgid_root }}/justfile" site-sync dir="{{ site_dir }}" {{ args }}

# Activate serverapp adapters (Phase D). Exports STAYTURGID_SITE_DIR.
# Extra args: just site-serverapps mode=dry-run apps=caddy
site-serverapps *args:
    STAYTURGID_SITE_DIR="{{ site_dir }}" just --justfile "{{ stayturgid_root }}/justfile" site-serverapps dir="{{ site_dir }}" {{ args }}

# Upgrade a pinned serverapp formula and converge the service onto it.
# The serverapp_* roles never upgrade by design, so this is the explicit
# operator action: unpin -> brew upgrade -> re-pin -> restart -> verify.
# Extra args: just serverapps-upgrade vector formula=vectordotdev/brew/vector
serverapps-upgrade app formula="":
    STAYTURGID_SITE_DIR="{{ site_dir }}" just --justfile "{{ stayturgid_root }}/justfile" serverapps-upgrade "{{ app }}" dir="{{ site_dir }}" formula="{{ formula }}"

# Landing page (Phase D4: com.djbclark.landing). Exports site-namespace labels.
landing-status:
    LANDING_LABEL=com.djbclark.landing LANDING_DISCOVER_LABEL=com.djbclark.landing-discover \
      just --justfile "{{ stayturgid_root }}/justfile" landing-status

landing-discover:
    STAYTURGID_SITE_DIR="{{ site_dir }}" just --justfile "{{ stayturgid_root }}/justfile" landing-discover

inventory-check:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-inventory --list | jq -S .

# Audit and reconcile this site's Mac, Linux, and Android hostnames.
# This touches live hosts; follow the stayturgid device-interaction rules.
hostnames-audit:
    bin/check_hostnames.py

test:
    PYTHONPATH=. uv run --with pytest --with pyyaml --with bcrypt pytest -q tests

# Runs the unittest suite under the same interpreter the `test` recipe uses.
# `unittest discover` imports every tests/test_*.py, including the pytest-based
# ones, so a bare `python3` here failed on `import pytest` before a single test
# ran. Note this comment sits outside the recipe body on purpose: `set shell`
# above is `bash -uc`, under which a comment-only recipe line runs no command
# and exits 1, failing the recipe.
lint:
    bin/registry_lint.py
    PYTHONPATH=. uv run --with pytest --with pyyaml --with bcrypt python -m unittest discover -s tests -v

# Regenerate registry/telegram-inbox.env from registry/telegram-inbox.toml,
# then lint (central-register-design-report.md section A/F). Run after
# editing the TOML, before committing.
inbox-sync:
    bin/inbox-target export
    bin/registry_lint.py

# CI-safe inbox checks only: the lint (schema + literal-ID guard) plus the
# .env staleness check on its own, so a CI run can fail on exactly why.
# The host-only ~/.hermes checks (bin/inbox-check, S5) are not part of this.
inbox-check:
    bin/registry_lint.py
    bin/inbox-target export --check

# Host-only: the register against the two live ~/.hermes files (S5's
# bin/inbox-check), which CI has no access to. Run on this machine, not CI.
inbox-check-host:
    bin/inbox-check all

# Serialize multi-agent release cut/deploy (see docs/OPS-RELEASES.md § locking).
# State dir: ~/.local/state/site-djbclark/ (ops-release.lock + ops-release.claim.json)
ops-release-claim-status:
    bin/ops_release_lock.py claim status

# Reserve a version before tagging/publishing or deploying.
# operation: cut | deploy | hold
ops-release-claim-begin version operation="cut" *args:
    bin/ops_release_lock.py claim begin "{{ version }}" --operation "{{ operation }}" {{ args }}

ops-release-claim-end *args:
    bin/ops_release_lock.py claim end {{ args }}

ops-release-claim-wait *args:
    bin/ops_release_lock.py claim wait {{ args }}

# Run an arbitrary command under the exclusive ops-release flock.
ops-release-lock *args:
    bin/ops_release_lock.py hold {{ args }}

# Verify that all three deploy checkouts can advance to a coordinated,
# published stable release without changing them.
# Acquires exclusive flock; refuses if another live claim owns a different version.
ops-release-check version:
    bin/deploy_ops_release.py check "{{ version }}"

# Fast-forward all three clean ~/ops checkouts to one coordinated release.
# Acquires exclusive flock; optional OPS_RELEASE_REQUIRE_CLAIM=1 enforces claim.
ops-release-deploy version:
    bin/deploy_ops_release.py deploy "{{ version }}"

# Fail if deployed code/config is ahead of its latest coordinated release.
# site-private may be ahead only by memory/ data commits.
ops-release-status:
    bin/deploy_ops_release.py status

# Fetch and rebase site-private and site-djbclark (DATA_DIRS) onto
# origin/master; refuses on a dirty tree. No longer release-gated (2026-08-23).
ops-memory-sync:
    bin/deploy_ops_release.py memory-sync

# Install/configure loopback LiteLLM (E1 + E4 keys + E5 multi-host).
# Default limit mac (live). Other hosts: --limit mac-mini-intel|vps-hub|site_litellm
# Keys: human/API-KEYS-E4.md — never commit secrets.
# sudo-secretspec run --reason "apply LiteLLM provider keys" -- just litellm-apply
litellm_hosts := env_var_or_default("LITELLM_HOSTS", "mac")

litellm-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/litellm.yml --limit "{{ litellm_hosts }}" {{ args }}

# Apply with sudo-secretspec injection (requires TELEGRAM_BOT_TOKEN,
# LITELLM_MASTER_KEY and LITELLM_SALT_KEY (#83) resolved; OPENAI/ANTHROPIC
# optional until set).
# Plain `litellm-apply` fails closed outside it. Same limit as
# litellm-apply (LITELLM_HOSTS / default m1-air).
litellm-apply-secrets *args:
    sudo-secretspec run --reason "apply LiteLLM provider keys" -- just litellm-apply {{ args }}

# Dry run (--check). It needs LITELLM_MASTER_KEY and LITELLM_SALT_KEY like a
# real apply: the #83 asserts in roles/litellm fail closed without them, so it
# runs under sudo-secretspec too.
litellm-check *args:
    sudo-secretspec run --reason "check LiteLLM apply (dry run)" -- just litellm-apply --check {{ args }}

# Local host status (Air). Remote: ssh + curl loopback on that host, or
# LITELLM_HOSTS=mac-mini-intel just litellm-status after it is online.
litellm-status:
    @if launchctl print "gui/$(id -u)/com.djbclark.litellm" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.litellm)"; \
    elif systemctl --user is-active com.djbclark.litellm.service >/dev/null 2>&1; then \
      echo "systemd-user: active (com.djbclark.litellm.service)"; \
    else \
      echo "service: not loaded on this host"; \
    fi
    @curl -fsS --max-time 5 http://127.0.0.1:4000/health/readiness | jq -r '"readiness: " + .status + ", db: " + (.db // "n/a")'
    @ggrep -E '^ *- model_name:' "$HOME/.litellm/config.yaml" | gawk '{print $3}' | paste -sd, - | gsed 's/^/models (config): /'

# Reload a LaunchAgent after editing its plist (bootout + wait + bootstrap
# with retry; `kickstart` alone does NOT re-read the plist). Optional health URL.
#   just svc-reload com.djbclark.basic-memory-mcp http://127.0.0.1:18796/mcp
svc-reload label health="":
    bin/launchd_reload.sh "{{ label }}" "{{ health }}"

# Shared basic-memory MCP server over streamable HTTP (roles/basic_memory_mcp):
# one process per machine instead of one stdio copy per agent session.
basic_memory_mcp_hosts := env_var_or_default("BASIC_MEMORY_MCP_HOSTS", "mac")

basic-memory-mcp-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/basic_memory_mcp.yml --limit "{{ basic_memory_mcp_hosts }}" {{ args }}

basic-memory-mcp-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/basic_memory_mcp.yml --limit "{{ basic_memory_mcp_hosts }}" {{ args }}

shared_mcp_hosts := env_var_or_default("SHARED_MCP_HOSTS", "mac")

# One shared crawl4ai / arxiv / paper-search / firecrawl / greptile MCP server each
# (roles/shared_mcp). firecrawl needs FIRECRAWL_SELFHOST_API_KEY (the Hyades
# gate token) and, for its commercial fallback, FIRECRAWL_API_KEY, so apply
# and check through the -secrets / secretspec wrappers.
shared-mcp-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/shared_mcp.yml --limit "{{ shared_mcp_hosts }}" {{ args }}

shared-mcp-apply-secrets *args:
    sudo-secretspec run --reason "apply shared MCP servers (firecrawl gate token, router LLM keys)" -- just shared-mcp-apply {{ args }}

shared-mcp-check *args:
    sudo-secretspec run --reason "check shared MCP apply (dry run)" -- env ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/shared_mcp.yml --limit "{{ shared_mcp_hosts }}" {{ args }}

shared-mcp-status:
    @for s in crawl4ai:18798 arxiv:18800 paper-search:18802 firecrawl:18804 greptile:18808; do n=${s%%:*}; p=${s##*:}; \
      l=$(launchctl print "gui/$(id -u)/com.djbclark.$n-mcp" >/dev/null 2>&1 && echo loaded || echo "not loaded"); \
      c=$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' "http://127.0.0.1:$p/mcp"); \
      echo "$n: launchd $l, http://127.0.0.1:$p/mcp -> $c"; done

basic-memory-mcp-status:
    @if launchctl print "gui/$(id -u)/com.djbclark.basic-memory-mcp" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.basic-memory-mcp)"; \
    else \
      echo "launchd: not loaded (com.djbclark.basic-memory-mcp)"; \
    fi
    @code=$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' http://127.0.0.1:18796/mcp); \
      if [ "$code" = "400" ] || [ "$code" = "200" ]; then echo "HTTP 18796: up ($code)"; else echo "HTTP 18796: not responding ($code)"; fi

# One launchd watchdog for every site service (roles/watchdogd; schema and
# rollout notes in roles/watchdogd/README.md).
watchdogd_hosts := env_var_or_default("WATCHDOGD_HOSTS", "mac")

watchdogd-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/watchdogd.yml --limit "{{ watchdogd_hosts }}" {{ args }}

watchdogd-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check --diff playbooks/watchdogd.yml --limit "{{ watchdogd_hosts }}" {{ args }}

# What watchdogd would do right now against live state, acting on nothing.
watchdogd-dry-run *args:
    bin/watchdogd.py --once --dry-run --all-due {{ args }}

watchdogd-status:
    @launchctl print "gui/$(id -u)/com.djbclark.watchdogd" 2>/dev/null | ggrep -E '^\s+(state|pid|runs|last exit code) =' || echo "launchd: not loaded (com.djbclark.watchdogd)"
    @gtail -n 20 "$HOME/Library/Logs/watchdogd/watchdogd.log" 2>/dev/null || echo "no log yet"


# Paseo desktop on the Mac: daemon config (port 7263, web UI, no relay) and its tailnet serve.
# The Linux hosts get Paseo from nixos/ (vps-hub) and the get repo; see docs/paseo.md.
paseo-desktop-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/paseo_desktop.yml {{ args }}

paseo-desktop-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check --diff playbooks/paseo_desktop.yml {{ args }}

# Install/configure Open WebUI.
# Default limit mac (live).
open_webui_hosts := env_var_or_default("OPEN_WEBUI_HOSTS", "mac")

open-webui-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/open_webui.yml --limit "{{ open_webui_hosts }}" {{ args }}

open-webui-apply-secrets *args:
    sudo-secretspec run --reason "apply Open WebUI secret" -- just open-webui-apply {{ args }}

open-webui-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/open_webui.yml --limit "{{ open_webui_hosts }}" {{ args }}

open-webui-status:
    @ow status

# On-demand control (stop/start/restart/open): `ow` in site-private-djbclark/bin.

# Tailnet DNS plumbing for this Mac (roles/mac_dns): /etc/resolver/<tailnet>,
# Wi-Fi search domains, `tailscale set --accept-dns`. Data: group_vars/all.yml
# tailnet_* vars. Jobber re-applies daily at 03:30. `mac-dns-setup` is the one
# privileged step (Touch ID): installs the root-owned applier + sudoers rule.
mac-dns-setup:
    roles/mac_dns/files/mac-dns-setup.sh

mac-dns-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/mac_dns.yml {{ args }}

mac-dns-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/mac_dns.yml {{ args }}

mac-dns-status:
    @echo "applier:  $(ls -l /usr/local/libexec/mac-dns-apply 2>/dev/null || echo 'not installed — run just mac-dns-setup')"
    @echo "sudoers:  $(sudo -n -l /usr/local/libexec/mac-dns-apply >/dev/null 2>&1 && echo 'NOPASSWD ok' || echo 'missing — run just mac-dns-setup')"
    @for f in /etc/resolver/*; do [ -e "$f" ] && echo "resolver: $f -> $(gtr '\n' ' ' < "$f")"; done; true
    @echo "Wi-Fi search domains: $(networksetup -getsearchdomains Wi-Fi | gtr '\n' ' ')"
    @echo "tailscale: $(tailscale dns status 2>/dev/null | ggrep -m1 '^Tailscale DNS:' || echo unknown)"
    @echo "probe bigmac.greyhound-sidemirror.ts.net: $(dscacheutil -q host -a name bigmac.greyhound-sidemirror.ts.net | ggrep ip_address || echo 'NO ANSWER')"
    @echo "probe example.com: $(dscacheutil -q host -a name example.com | ggrep -m1 ip_address || echo 'NO ANSWER')"

# The sudo-ask approval window (roles/sudo_ask_grant): print/check are read-only; setup, verify
# and rollback are the operator's Touch ID steps.
sudo-ask-grant-print:
    roles/sudo_ask_grant/files/sudo-ask-grant-setup.sh --print

sudo-ask-grant-check:
    roles/sudo_ask_grant/files/sudo-ask-grant-setup.sh --check --diff

sudo-ask-grant-setup:
    roles/sudo_ask_grant/files/sudo-ask-grant-setup.sh --live

sudo-ask-grant-verify:
    roles/sudo_ask_grant/files/sudo-ask-grant-setup.sh --verify --live

sudo-ask-grant-rollback:
    roles/sudo_ask_grant/files/sudo-ask-grant-setup.sh --rollback --live

# Native macOS sudo-ask dialog (top-center under menu bar, context-aware, queued).
sudo-ask-dialog-build *args:
    python3 macos/sudo-ask-dialog/build.py {{ args }}

sudo-ask-dialog-test:
    python3 macos/sudo-ask-dialog/build.py --self-test

sudo-ask-dialog-demo kind="approval":
    python3 macos/sudo-ask-dialog/build.py --demo {{ kind }}

# launchd's per-user PATH = the login-shell PATH (roles/launchd_path). Takes
# effect at the next reboot. `launchd-path-setup` is the one privileged step
# (Touch ID): installs the root-owned applier + sudoers rule.
launchd-path-setup:
    roles/launchd_path/files/launchd-path-setup.sh

launchd-path-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/launchd_path.yml {{ args }}

launchd-path-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/launchd_path.yml {{ args }}

launchd-path-status:
    bin/launchd-path-sync status

# NOPASSWD rule for two exact `route` commands that repair Apple container
# networking when Tailscale replaces the bridge100 route (roles/container_route).
# One privileged step (Touch ID).
container-route-setup:
    roles/container_route/files/container-route-setup.sh

# NOPASSWD rule for three exact `route` commands that repair tart's shared-NAT
# network (192.168.65.0/24) for the local Orchard when Tailscale replaces the
# bridge route (roles/tart_route). One privileged step (Touch ID).
tart-route-setup:
    roles/tart_route/files/tart-route-setup.sh

# Global git excludes file (roles/git_ignore): installs ~/.config/git/ignore from
# roles/git_ignore/files/ignore; refuses to overwrite a differing live file.
git-ignore-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/git_ignore.yml {{ args }}

git-ignore-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check --diff playbooks/git_ignore.yml {{ args }}

# Control-node maintenance LaunchAgents (Phase F1): system-state-backup +
# hibernate-disk-check. No secrets; localhost only.
site-agents-apply *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook playbooks/site_agents.yml {{ args }}

site-agents-check *args:
    ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible.cfg}" ansible-playbook --check playbooks/site_agents.yml {{ args }}

site-agents-status:
    @if launchctl print "gui/$(id -u)/com.djbclark.system-state-backup" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.system-state-backup)"; \
    else \
      echo "launchd: not loaded (com.djbclark.system-state-backup)"; \
    fi
    @if launchctl print "gui/$(id -u)/com.djbclark.hibernate-disk-check" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.hibernate-disk-check)"; \
    else \
      echo "launchd: not loaded (com.djbclark.hibernate-disk-check)"; \
    fi
    @if launchctl print "gui/$(id -u)/com.djbclark.cswap-auto" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.cswap-auto)"; \
    else \
      echo "launchd: not loaded (com.djbclark.cswap-auto)"; \
    fi
    @if launchctl print "gui/$(id -u)/com.djbclark.aiuse" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.aiuse)"; \
    else \
      echo "launchd: not loaded (com.djbclark.aiuse)"; \
    fi
    @if launchctl print "gui/$(id -u)/homebrew.mxcl.jobber" >/dev/null 2>&1; then \
      echo "launchd: loaded (homebrew.mxcl.jobber)"; \
    else \
      echo "launchd: not loaded (homebrew.mxcl.jobber)"; \
    fi
    @if launchctl print "gui/$(id -u)/com.djbclark.hermes-dashboard" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.hermes-dashboard)"; \
    else \
      echo "launchd: not loaded (com.djbclark.hermes-dashboard)"; \
    fi
    @if launchctl print "gui/$(id -u)/com.djbclark.s1-ingest" >/dev/null 2>&1; then \
      echo "launchd: loaded (com.djbclark.s1-ingest; last: $(gtail -1 ~/.local/share/s1-evidence/cycle.log 2>/dev/null))"; \
    else \
      echo "launchd: not loaded (com.djbclark.s1-ingest; site_agents_s1_ingest_enabled)"; \
    fi

# ---------------------------------------------------------------------------
# F4 — Merged-Brewfile projection + flock serialization (step1 §4.3)
# Fragments: brew/fragments/*.yml  Projection: generated/Merged-Brewfile
# Docs: brew/README.md
# Never runs brew bundle cleanup / mass uninstall (operator gate only).
# ---------------------------------------------------------------------------

# Write generated/Merged-Brewfile from brew/fragments/*.yml (idempotent).
brew-project:
    bin/project_merged_brewfile.py project

# Project then diff against system-state Brewfile snapshot (read-only).
# Extra args: just brew-diff -- --strict
brew-diff *args:
    bin/project_merged_brewfile.py both {{ args }}

# Run any command while holding the site brew exclusive lock.
# Example: just brew-lock -- brew install just
# Example: just brew-lock --nonblock -- true   # exit 75 if busy
brew-lock *args:
    SITE_BREW_LOCK="{{ brew_lock }}" bin/brew_flock.py {{ args }}

# Full aiuse collector set: cswap, CodexBar, tokscale. caut and OpenUsage.app are
# deprecated and have no recipes (OpenUsage removed 2026-10-22 and 2026-10-29: do not
# reinstall, registry/ports.yml).
# Prefers repo packaging/install-deps.sh when aiuse checkout is present.
aiuse_root := env_var_or_default("AIUSE_ROOT", env("HOME") + "/src/aiuse")

install-aiuse-deps:
    #!/usr/bin/env bash
    set -euo pipefail
    script="{{ aiuse_root }}/packaging/install-deps.sh"
    if [[ -x "${script}" ]]; then
      exec "${script}"
    fi
    echo "aiuse install-deps.sh not found at ${script}; installing via just recipes…"
    just install-cswap || true
    just install-codexbar || true
    just install-tokscale || true
    just aiuse-deps-status

install-cswap:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v cswap >/dev/null; then echo "cswap already on PATH"; exit 0; fi
    if command -v uv >/dev/null; then uv tool install claude-swap
    elif command -v pipx >/dev/null; then pipx install claude-swap
    else echo "need uv or pipx for claude-swap"; exit 1; fi
    mkdir -p "${HOME}/.local/bin"
    if [[ -x "${HOME}/.local/share/uv/tools/claude-swap/bin/cswap" ]]; then
      ln -sfn "${HOME}/.local/share/uv/tools/claude-swap/bin/cswap" "${HOME}/.local/bin/cswap"
    fi
    command -v cswap && cswap --version

install-codexbar:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v codexbar >/dev/null; then echo "codexbar already on PATH"; exit 0; fi
    SITE_BREW_LOCK="{{ brew_lock }}" bin/brew_flock.py -- brew install --cask codexbar
    command -v codexbar && codexbar -V || true

install-tokscale:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v tokscale >/dev/null; then echo "tokscale already on PATH"; exit 0; fi
    mkdir -p "${HOME}/.local/bin"
    printf '%s\n' '#!/usr/bin/env bash' 'exec npx --yes tokscale@latest "$@"' >"${HOME}/.local/bin/tokscale"
    chmod +x "${HOME}/.local/bin/tokscale"
    echo "tokscale → ${HOME}/.local/bin/tokscale"

aiuse-deps-status:
    #!/usr/bin/env bash
    set -euo pipefail
    script="{{ aiuse_root }}/packaging/install-deps.sh"
    if [[ -x "${script}" ]]; then
      "${script}" --check || true
    else
      echo "cswap:     $(command -v cswap || echo MISSING)"
      echo "codexbar:  $(command -v codexbar || echo MISSING)"
      echo "tokscale:  $(command -v tokscale || echo MISSING)"
    fi
# Herdr server (homebrew.mxcl.herdr) — UDS-only agent multiplexer.
# Registry: paths.yml brew_services + ~/.config/herdr/**; ports.yml UDS note.
# OliveTin: olivetin/user-actions.yaml (user_herdr_*); reproject with just site-sync.
# Docs: docs/reference/herdr-brew-service.md
herdr-status:
    @echo "=== brew services info herdr ==="
    @brew services info herdr || true
    @echo ""
    @echo "=== herdr status ==="
    @herdr status || true
    @echo ""
    @echo "=== socket ==="
    @ls -la "${HOME}/.config/herdr/herdr.sock" 2>&1 || true

herdr-start:
    brew services start herdr
    @sleep 1
    just herdr-status

herdr-stop:
    brew services stop herdr
    @sleep 1
    just herdr-status

herdr-restart:
    brew services restart herdr
    @sleep 2
    just herdr-status

herdr-reload:
    herdr server reload-config
    herdr status

# Aider Herdr agent-state prototype (site-djbclark#12). Herdr has no
# built-in "kind" for Aider, so the launcher self-reports pane
# lifecycle over `herdr pane report-agent`/`release-agent` instead of relying
# on process-name detection. The real `aider` binary stays untouched, so
# `aider` on PATH keeps meaning the upstream CLI everywhere else.
# Docs: docs/reference/herdr-workstation.md.
herdr-agents-install:
    mkdir -p "${HOME}/.local/bin"
    ln -sfn "{{ site_dir }}/bin/herdr_agent_wrapper.py" "${HOME}/.local/bin/herdr_agent_wrapper.py"
    ln -sfn "{{ site_dir }}/bin/herdr-aider" "${HOME}/.local/bin/herdr-aider"
    @echo "herdr-aider → $(command -v herdr-aider || true)"
    @echo "Add the [[keys.command]] launcher entries from docs/reference/herdr-workstation.md to ~/.config/herdr/config.toml, then: hreload"

# F2: re-survey homebrew.mxcl services (read-only). Audit doc:
# docs/relay/audits/F2-brew-services-audit.md — decisions: human/F2-BREW-SERVICES-DECISIONS.md
brew-services-audit:
    @echo "=== brew services list ==="
    @brew services list
    @echo ""
    @echo "=== launchctl homebrew.mxcl.* ==="
    @launchctl list 2>/dev/null | rg 'homebrew\.mxcl' || true
    @echo ""
    @echo "=== listeners (postgres/redis/mysql/et ports) ==="
    @lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | rg -i 'postgres|redis|mysql|maria|etserver|:6379|:5432|:3306|:2022' || true
    @echo ""
    @echo "=== probes ==="
    @nc -z -w 2 127.0.0.1 2022 >/dev/null 2>&1 && echo "et :2022 open" || echo "et :2022 closed"
    @if command -v redis-cli >/dev/null 2>&1; then \
      echo -n "redis: "; redis-cli -h 127.0.0.1 ping 2>/dev/null || echo "unreachable"; \
      echo -n "redis DBSIZE: "; redis-cli -h 127.0.0.1 DBSIZE 2>/dev/null || true; \
    else \
      echo "redis-cli: not installed"; \
    fi
    @echo ""
    @echo "=== formula presence (key F2 candidates) ==="
    @for f in et postgresql@14 postgresql@18 redis mariadb herdr; do \
      if brew list --formula "$$f" >/dev/null 2>&1; then echo "INSTALLED $$f"; else echo "ABSENT   $$f"; fi; \
    done
    @echo "omlx: intentionally absent (removed 2026-07-29)"
    @echo ""
    @echo "Full write-up: docs/relay/audits/F2-brew-services-audit.md"

# Full procedure — exact Arq glob/regex exclusions, pitfalls, verification —
# lives in the system-maintenance skill at
# ~/.hermes/skills/system-maintenance/SKILL.md (out of tree). Background:
# memory/project_arq_backup_paused.md in site-private.
# Replaces the old cache-cleaner.
# Reclaim disk space: APFS local snapshots + brew cache.
maintenance:
    @echo "=== system-maintenance ==="
    @echo "Full procedure: ~/.hermes/skills/system-maintenance/SKILL.md"
    tmutil thinlocalsnapshots / 200000000000 || true
    brew cleanup -s --prune=all
    @echo ""
    @echo "Not automated — run manually if still short on space:"
    @echo "  - Arq: Clear Cache (UI)"
    @echo "  - OmniDiskSweeper"
    @echo "  - colima prune"
    @echo ""
    @echo "Verify: df -h /System/Volumes/Data && tmutil listlocalsnapshots /"
    @echo "Also confirm Arq's exclusions are still present in the UI — they"
    @echo "are set by hand and are not asserted by anything in this repo."

# Herdr reporter helpers (added by lifecycle reporter release)
ralph-herdr-supervisor:
    @echo "Usage: ./bin/ralph_herdr_supervisor.py [options]"
herdr-lifecycle-reporter-test:
    @echo "Usage: HERDR_REPORTER_MODE=positive ./bin/herdr_lifecycle.py working --message test"
