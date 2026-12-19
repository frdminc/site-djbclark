#!/usr/bin/env bash
# funnel_probe.sh: per-route public Tailscale Funnel reachability probe (watchdogd / cutover).
#
# Hardened for per-endpoint host mapping (never aggregate-any masking):
#   - Each endpoint resolves to its own Funnel hostname:
#       * hermes-mcp:  $HERMES_MCP_HOST (else site_hermes_host from inventory + .greyhound-sidemirror.ts.net)
#       * saner-mcp:   $SANER_MCP_HOST  (default bigmac.greyhound-sidemirror.ts.net)
#       * claude-mcp:  $CLAUDE_MCP_HOST (default bigmac.greyhound-sidemirror.ts.net)
#       * beeper-10000:$BEEPER_HOST     (default bigmac.greyhound-sidemirror.ts.net)
#     Do NOT globally rewrite caddy_public_hostname or FUNNEL_HOST to vps-hub; saner-mcp,
#     claude-mcp, and beeper-10000 stay on bigmac.
#   - Exit 0 ONLY when EVERY selected endpoint is up (all-pass; never aggregate-any masking!).
#   - Exit 1 when one or more selected endpoints are DOWN (strict HTTP status mismatch or failure).
#   - Exit 2 when an unknown label is passed or an endpoint's host cannot be resolved (fail closed).
#   - Exit 75 (EX_TEMPFAIL) when this host cannot reach the public internet (watchdogd skip).
set -uo pipefail

TAILNET_SUFFIX="${FUNNEL_TAILNET_SUFFIX:-greyhound-sidemirror.ts.net}"
INGRESS_IPS=(209.177.145.97 209.177.145.192)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INV_FILE="${FUNNEL_INVENTORY_FILE:-$SCRIPT_DIR/../inventory/group_vars/all.yml}"

resolve_hermes_host() {
  if [ -n "${HERMES_MCP_HOST:-}" ]; then
    printf '%s\n' "$HERMES_MCP_HOST"
    return 0
  fi
  if [ ! -r "$INV_FILE" ]; then
    return 1
  fi
  local short
  short="$(awk -F: '/^site_hermes_host:/ {gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' "$INV_FILE")"
  if [ -z "$short" ]; then
    return 1
  fi
  if [[ "$short" == *.* ]]; then
    printf '%s\n' "$short"
  else
    printf '%s.%s\n' "$short" "$TAILNET_SUFFIX"
  fi
}

# Dedicated per-endpoint Mac Funnel hosts: NEVER let global FUNNEL_HOST override saner/claude/beeper.
SANER_HOST="${SANER_MCP_HOST:-bigmac.${TAILNET_SUFFIX}}"
CLAUDE_HOST="${CLAUDE_MCP_HOST:-bigmac.${TAILNET_SUFFIX}}"
BEEPER_RESOLVED_HOST="${BEEPER_HOST:-bigmac.${TAILNET_SUFFIX}}"

# label|port|path|expected-code-regex|mode
ENDPOINTS=(
  "hermes-mcp|8443|/hermes-mcp/mcp|401|strict"
  "saner-mcp|8443|/saner-mcp/mcp|401|strict"
  "claude-mcp|8443|/claude-mcp/mcp|401|strict"
)
SEPARATE=(
  "beeper-10000|10000|/|[1-4][0-9][0-9]|strict"
)

selected=()
if [ $# -eq 0 ]; then
  selected=("${ENDPOINTS[@]}")
else
  for want in "$@"; do
    found=""
    for e in "${ENDPOINTS[@]}" "${SEPARATE[@]}"; do
      [ "${e%%|*}" = "$want" ] && found=$e
    done
    if [ -z "$found" ]; then
      echo "unknown endpoint label: $want" >&2
      exit 2
    fi
    selected+=("$found")
  done
fi

host_for_label() {
  case "$1" in
    hermes-mcp)   resolve_hermes_host ;;
    saner-mcp)    [ -n "$SANER_HOST" ] && printf '%s\n' "$SANER_HOST" ;;
    claude-mcp)   [ -n "$CLAUDE_HOST" ] && printf '%s\n' "$CLAUDE_HOST" ;;
    beeper-10000) [ -n "$BEEPER_RESOLVED_HOST" ] && printf '%s\n' "$BEEPER_RESOLVED_HOST" ;;
    *)            return 1 ;;
  esac
}

# Pre-validate every selected endpoint's host before probing (fail closed exit 2).
for e in "${selected[@]}"; do
  l="${e%%|*}"
  if ! h="$(host_for_label "$l")" || [ -z "$h" ]; then
    echo "indeterminate: cannot resolve Funnel host for $l (missing inventory/env)" >&2
    exit 2
  fi
done

if [ "${FUNNEL_PROBE_SKIP_INTERNET_CHECK:-0}" != "1" ]; then
  if ! curl -sS -o /dev/null --max-time 10 https://1.1.1.1/ 2>/dev/null &&
    ! curl -sS -o /dev/null --max-time 10 https://www.apple.com/ 2>/dev/null; then
    echo "internet unreachable from this host; not a Funnel verdict"
    exit 75
  fi
fi

probe() { # label host port path expect mode; 0 if any vantage got an acceptable reply
  local label=$1 host=$2 port=$3 path=$4 expect=$5 mode=$6 ok=1 detail="" code rc via
  for via in "${INGRESS_IPS[@]}" dns; do
    local args=()
    [ "$via" != dns ] && args=(--resolve "$host:$port:$via")
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 ${args[@]+"${args[@]}"} "https://$host:$port$path" 2>/dev/null)
    rc=$?
    if [ $rc -eq 0 ] && [ "$code" != 000 ]; then
      if [[ "$code" =~ ^($expect)$ ]]; then
        ok=0
      elif [ "$mode" = strict ]; then
        detail+=" bad($via http=$code)"
      else
        ok=0
        detail+=" WARN($via http=$code want=$expect)"
      fi
    else
      detail+=" fail($via curl_rc=$rc)"
    fi
  done
  echo "$label($host): $([ $ok -eq 0 ] && echo up || echo DOWN)$detail"
  return $ok
}

up=0 total=0 summary=""
for e in "${selected[@]}"; do
  IFS='|' read -r l p pa ex mo <<<"$e"
  h="$(host_for_label "$l")"
  out=$(probe "$l" "$h" "$p" "$pa" "$ex" "$mo")
  r=$?
  total=$((total + 1))
  [ $r -eq 0 ] && up=$((up + 1))
  summary+=" [$out]"
done
echo "$up/$total endpoints up:$summary"
# Strict all-pass verdict: NEVER mask a dead route with another healthy endpoint!
[ "$total" -gt 0 ] && [ "$up" -eq "$total" ]
