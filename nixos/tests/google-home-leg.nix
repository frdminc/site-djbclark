# Build-time check for services.google-proxy.homeLeg (nixos/modules/google-proxy.nix). No VM: it evaluates the module in
# three configurations and greps the generated files.
#   1. Off: a minimal host importing modules/google-proxy.nix without setting homeLeg.enable (the option's default) and
#      vps-hub with homeLeg.enable forced off (extendModules, mkForce):
#      no relay unit, no relay port in the firewall rules.
#   2. On: vps-hub as committed (enabled in vps-hub/configuration.nix): the unit, its config, its start script, its credentials
#      and its firewall rules (26368 from 18.4.60.84 only) are the reviewed ones, and no secret or upstream line is in the
#      (world-readable) store config.
{ pkgs, hubOff, defaultOff, hubOn }:
let
  lib = pkgs.lib;
  fw = c: pkgs.writeText "fw" c.config.networking.firewall.extraCommands;
  unitOn = hubOn.config.systemd.services.tinyproxy-home-relay;
  offOk =
    !(hubOff.config.systemd.services ? tinyproxy-home-relay)
    && !defaultOff.config.services.google-proxy.homeLeg.enable
    && !(defaultOff.config.systemd.services ? tinyproxy-home-relay)
    && !(lib.hasInfix "26368" hubOff.config.networking.firewall.extraCommands)
    && !(lib.hasInfix "26368" defaultOff.config.networking.firewall.extraCommands);
  onOk =
    hubOn.config.services.google-proxy.homeLeg.enable
    && (hubOn.config.systemd.services ? tinyproxy-home-relay)
    && lib.hasInfix "--dport 26368" hubOn.config.networking.firewall.extraCommands;
in
assert lib.assertMsg offOk "homeLeg must be off by default: tinyproxy-home-relay or port 26368 present without enable";
assert lib.assertMsg onOk "vps-hub must have the home-leg relay: homeLeg.enable, tinyproxy-home-relay or the 26368 firewall rule is missing";
# The enabled form must satisfy the module's own assertions and render a systemd unit (forces evaluation of both).
assert lib.assertMsg (lib.all (a: a.assertion) hubOn.config.assertions) "homeLeg enabled: a NixOS assertion fails";
pkgs.runCommand "google-home-leg-check"
  {
    start = unitOn.serviceConfig.ExecStart;
    credentials = builtins.toJSON unitOn.serviceConfig.LoadCredential;
    unitFile = hubOn.config.systemd.units."tinyproxy-home-relay.service".unit;
    fwOn = fw hubOn;
    fwOff = fw hubOff;
  }
  ''
    set -eu
    fail() { echo "google-home-leg check: $*" >&2; exit 1; }

    conf=$(grep -o '/nix/store/[a-z0-9]*-tinyproxy-home-relay.base.conf' "$start" | head -n1)
    [ -n "$conf" ] || fail "start script does not cat the relay base config"
    filter=$(grep -o '/nix/store/[a-z0-9]*-tinyproxy-home-relay.filter' "$conf" | head -n1)
    [ -n "$filter" ] || fail "base config names no filter file"

    # Relay config: public port 26368, Hyades source only, CONNECT 443 only, default deny, no secrets in the store.
    grep -qx 'Port 26368' "$conf" || fail "Port"
    grep -qx 'Allow 18.4.60.84' "$conf" || fail "Allow"
    [ "$(grep -c '^Allow ' "$conf")" = 1 ] || fail "more than one Allow"
    grep -qx 'ConnectPort 443' "$conf" || fail "ConnectPort"
    grep -qx 'FilterDefaultDeny Yes' "$conf" || fail "FilterDefaultDeny"
    grep -qx 'FilterURLs Off' "$conf" || fail "FilterURLs"
    if grep -Eqi 'BasicAuth|Upstream|Listen' "$conf"; then fail "secret, upstream or listen line in the store config"; fi

    # Google-only filter, exactly three hosts.
    [ "$(wc -l < "$filter")" = 3 ] || fail "filter is not three lines"
    grep -qxF '^google\.com$' "$filter" || fail "filter google.com"
    grep -qxF '^www\.google\.com$' "$filter" || fail "filter www.google.com"
    grep -qxF '^cse\.google\.com$' "$filter" || fail "filter cse.google.com"

    # Start script: credentials from the unit's credential directory, upstream with the home secret at runtime only.
    grep -qF 'Upstream http hyades:$home_secret@100.94.98.43:26380' "$start" || fail "Upstream line"
    grep -qF 'CREDENTIALS_DIRECTORY/homeauth' "$start" || fail "home credential"
    grep -qF 'CREDENTIALS_DIRECTORY/proxyauth' "$start" || fail "proxy credential"
    grep -qF 'echo "Listen $ip"' "$start" || fail "public listen"
    if grep -q 'tailnet\|tailscale0' "$start"; then fail "relay must not listen on the tailnet"; fi

    echo "$credentials" | grep -qF '/etc/tinyproxy-google.auth' || fail "LoadCredential proxyauth"
    echo "$credentials" | grep -qF 'homeauth:/etc/tinyproxy-home-upstream.auth' || fail "LoadCredential homeauth"

    # Rendered unit: the credentials are loaded by systemd and the unit runs as a transient user.
    grep -qF 'LoadCredential=homeauth:/etc/tinyproxy-home-upstream.auth' "$unitFile/tinyproxy-home-relay.service" || fail "unit LoadCredential homeauth"
    grep -qx 'DynamicUser=true' "$unitFile/tinyproxy-home-relay.service" || fail "unit DynamicUser"

    # Firewall: three iptables commands for 26368 from 18.4.60.84, and the rules are absent from the committed config.
    [ "$(grep -c -e '--dport 26368' "$fwOn")" = 3 ] || fail "expected three --dport 26368 rules (connlimit, conntrack+hashlimit, accept)"
    grep -qF -e '-s 18.4.60.84 --dport 26368 -j nixos-fw-accept' "$fwOn" || fail "accept rule"
    if grep -q 26368 "$fwOff"; then fail "26368 in the default firewall rules"; fi
    if grep -q 'DNAT.*26368' "$fwOn"; then fail "relay port must not be a DNAT target"; fi

    touch $out
  ''
