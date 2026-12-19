{ pkgs }:

let
  python = "${pkgs.python314}/bin/python3";
  address = "100.64.0.10";
  revision = "1111111111111111111111111111111111111111";
  broker = pkgs.writeShellScriptBin "sudo-secretspec" ''
    test "$1" = get || exit 1
    test ! -e /run/hermes-ci-empty-broker || exit 0
    case "$2" in
      HERMES_MCP_TOKEN) printf '%s\n' 'ci-hermes-mcp-token' ;;
      XAI_OAUTH_BRIDGE_TOKEN) printf '%s\n' 'ci-xai-oauth-token' ;;
      *) exit 1 ;;
    esac
  '';
  backend = pkgs.writeText "hermes-ci-backend.py" ''
    import argparse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            if "Authorization" in self.headers:
                self.send_error(500, "frontend passed the authorization header upstream")
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(("synthetic upstream " + self.path).encode())

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    args, _ = parser.parse_known_args()
    ThreadingHTTPServer((args.host, args.port), Backend).serve_forever()
  '';
  mcpProxy = pkgs.writeShellScript "hermes-ci-mcp-proxy" ''
    exec ${python} ${backend} "$@"
  '';
  tailscale = pkgs.writeShellScriptBin "tailscale" ''
    set -eu
    case "$*" in
      'status --json') printf '%s\n' '{"Self":{"DNSName":"vps-hub.example.ts.net."}}' ;;
      'serve status --json')
        if [ -e /run/hermes-ci-tailscale/funnel ]; then
          ${pkgs.jq}/bin/jq '.TCP["8443"] = {"HTTPS": true}
            | .Web["vps-hub.example.ts.net:8443"] = {"Handlers":{"/hermes-mcp":{"Proxy":"http://127.0.0.1:18791"}}}
            | .AllowFunnel["vps-hub.example.ts.net:8443"] = true' /etc/hermes-ci/serve.json
        else
          cat /etc/hermes-ci/serve.json
        fi ;;
      'funnel --bg --yes --https=8443 --set-path=/hermes-mcp http://127.0.0.1:18791')
        touch /run/hermes-ci-tailscale/funnel ;;
      'funnel --bg --yes --https=8443 --set-path=/hermes-mcp off')
        rm /run/hermes-ci-tailscale/funnel ;;
      *) exit 1 ;;
    esac
  '';
in
pkgs.testers.runNixOSTest {
  name = "hermes-held-staging-rollback";

  nodes.machine = { lib, ... }: {
    imports = [ ../vps-hub/hermes.nix ];
    networking.hostName = lib.mkForce "vps-hub";
    services.hermesMigration = {
      enable = true;
      tailnetAddress = address;
    };
    services.tailscale.package = tailscale;
    users.users.djbclark = {
      isNormalUser = true;
      group = "users";
    };
    environment.systemPackages = [ pkgs.jq pkgs.iproute2 broker ];
    environment.etc."hermes-ci/s1_evidence.py".source = ../../bin/s1_evidence.py;
    environment.etc."hermes-ci/serve.json".text = builtins.toJSON {
      TCP = { "443".HTTPS = true; "7263".HTTPS = true; };
      Web = {
        "vps-hub.example.ts.net:443".Handlers."/".Proxy = "http://127.0.0.1:8642";
        "vps-hub.example.ts.net:7263".Handlers."/".Proxy = "http://127.0.0.1:7263";
      };
    };
    systemd.services.tailscaled.serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${pkgs.coreutils}/bin/true";
    };
    systemd.services.hermes-mcp-auth.serviceConfig.Restart = lib.mkForce "no";
    systemd.services.xai-oauth-auth.serviceConfig.Restart = lib.mkForce "no";

    # Exercise the actual upgrade unit conditions without a usable deployment source.
    system.autoUpgrade = {
      enable = true;
      flake = "path:/nonexistent-test-upgrade";
      dates = "*-01-01 03:00:00";
      persistent = false;
    };
    # Override the harness's mkForce "test" label to exercise the production path check.
    system.nixos.label = lib.mkOverride 40 "26.05.hermes-ci";
    system.configurationRevision = revision;
    specialisation.without-hermes.configuration = {
      services.hermesMigration.enable = lib.mkForce false;
      system.configurationRevision = lib.mkForce "2222222222222222222222222222222222222222";
    };
    virtualisation.memorySize = 1536;
  };

  testScript = ''
    import json
    import shlex

    check = "${python} ${../../bin/hermes-migrate-held-generation} --record /tmp/rolled-back.json"
    verify = f"{check} --run-id isolated-ci-rehearsal"
    ready = "${python} ${../../bin/hermes-wait-ready}"
    drain = "runuser -u djbclark -- ${python} ${../../bin/hermes-migrate-drain} --mode rollback-vps"
    migration = "/var/lib/hermes-migration"
    machine.start()
    machine.wait_for_unit("multi-user.target")

    def hold(*names):
        for name in names:
            machine.succeed(f"install -m 0644 /dev/null {migration}/{name}")

    def expects_refusal(command, result, reason):
        status, output = machine.execute(command)
        assert status == result, output
        assert reason in output, output

    hold("gateway.hold", "xai-refresher.hold", "upgrade.hold")
    machine.succeed("systemctl stop nixos-upgrade.timer nixos-upgrade.service")
    machine.succeed("systemctl start nixos-upgrade.timer nixos-upgrade.service")
    machine.succeed("systemctl show -p ConditionResult --value nixos-upgrade.service | grep -Fx no")
    machine.succeed("systemctl show -p ConditionResult --value nixos-upgrade.timer | grep -Fx no")
    machine.succeed(r"pg_restore --version | grep -E '^pg_restore \(PostgreSQL\) 18\.'")
    machine.succeed(f"install -Dm0444 /etc/hermes-ci/s1_evidence.py {migration}/bin/s1_evidence.py")
    machine.succeed("systemctl start hermes-s1-cas-proof.service")
    machine.succeed("journalctl -b -u hermes-s1-cas-proof.service | grep -F 'synthetic write and readback passed'")
    for unit in ("hermes-gateway.service", "xai-oauth-bridge.service", "signal-cli-hermes.service", "hermes-funnel.timer"):
        machine.fail(f"systemctl is-active {unit}")

    held = machine.succeed("readlink -f /run/current-system").strip()
    absent = machine.succeed(f"readlink -f {shlex.quote(held)}/specialisation/without-hermes").strip()
    assert held != absent
    machine.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {shlex.quote(held)}")
    fields = json.dumps({
        "schema_version": 1,
        "run_id": "isolated-ci-rehearsal",
        "held_generation": held,
        "deploy_revision": "${revision}",
    })
    machine.succeed(
        "umask 077; printf '%s' " + shlex.quote(fields)
        + " | jq --arg at \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" '. + {rehearsed_at_utc: $at}' > /tmp/rolled-back.json"
    )
    expects_refusal(verify, 2, "Nix GC root")
    machine.succeed(f"nix-store --add-root /nix/var/nix/gcroots/hermes-held-staging --realise {shlex.quote(held)}")
    machine.succeed(f"{verify} | jq -e '.ok'")
    expects_refusal(f"{check} --run-id different-run", 2, "different rollout run")
    machine.succeed("chmod 0644 /tmp/rolled-back.json")
    expects_refusal(verify, 2, "private regular file")
    machine.succeed("chmod 0600 /tmp/rolled-back.json; chown djbclark /tmp/rolled-back.json")
    expects_refusal(verify, 2, "owned by the verifier")
    machine.succeed("chown root /tmp/rolled-back.json")
    machine.succeed("mv /tmp/rolled-back.json /tmp/record.orig; umask 077; jq '.deploy_revision = (\"2\" * 40)' /tmp/record.orig > /tmp/rolled-back.json")
    expects_refusal(verify, 2, "active configuration revision differs")
    machine.succeed("mv /tmp/record.orig /tmp/rolled-back.json")
    machine.succeed(f"rm {migration}/gateway.hold")
    expects_refusal(verify, 2, "gateway.hold hold file is missing")
    hold("gateway.hold", "funnel.ready")
    expects_refusal(verify, 2, "funnel.ready must be absent")
    machine.succeed(f"rm {migration}/funnel.ready")
    hold("cutover.ready")
    expects_refusal(verify, 2, "cutover.ready must be absent")
    machine.succeed(f"rm {migration}/cutover.ready")

    # Run the actual Caddy units against synthetic broker values and loopback backends.
    machine.succeed("ip address add ${address}/32 dev lo")
    machine.succeed(f"install -Dm0755 ${mcpProxy} {migration}/bin/mcp-proxy")
    machine.succeed(f"ln -s ${python} {migration}/bin/hermes-python")
    machine.succeed(f"install -Dm0444 ${backend} {migration}/bin/xai_oauth_bridge.py")
    machine.succeed("install -d -o djbclark /home/djbclark/.paseo /home/djbclark/.hermes")
    machine.succeed("printf '%s' '{\"agents\":{\"providers\":{\"hermes\":{\"enabled\":false}}}}' > /home/djbclark/.paseo/config.json")
    machine.succeed("touch /home/djbclark/.hermes/auth.json")
    hold("staging.ready")
    machine.succeed("systemctl start hermes-mcp-auth.service")
    machine.wait_for_open_port(18791)
    machine.succeed(f"{verify} | jq -e '.ok'")
    expects_refusal(f"{verify} --after-rollback", 2, "staging.ready must be absent")

    hold("cutover.ready", "funnel.ready")
    machine.succeed(f"rm {migration}/gateway.hold {migration}/xai-refresher.hold")
    machine.succeed("systemctl start xai-oauth-auth.service")
    machine.wait_until_succeeds("curl -sS -o /dev/null http://${address}:14012/v1/models")
    for unit, url, token, path in (
        ("hermes-mcp-auth", "http://127.0.0.1:18791/mcp", "ci-hermes-mcp-token", "/mcp"),
        ("xai-oauth-auth", "http://${address}:14012/v1/models", "ci-xai-oauth-token", "/v1/models"),
    ):
        for invalid in ("", "Bearer ci-wrong-token", "Bearer invalid token"):
            header = f"-H {shlex.quote('Authorization: ' + invalid)}" if invalid else ""
            machine.succeed(f'test "$(curl -sS -o /dev/null -w "%{{http_code}}" {header} {url})" = 401')
        machine.succeed(f"curl -fsS -H 'Authorization: Bearer {token}' {url} | grep -Fx 'synthetic upstream {path}'")
        machine.succeed(f"systemctl stop {unit}; touch /run/hermes-ci-empty-broker; systemctl start --no-block {unit}")
        machine.wait_until_succeeds(f"systemctl is-failed {unit}")
        machine.succeed(f"journalctl -b -u {unit} | grep -F 'Broker returned an empty value'")
        machine.fail(f"curl -fsS {url}")
        machine.succeed(f"systemctl reset-failed {unit}; rm /run/hermes-ci-empty-broker; systemctl start {unit}")

    # Exercise rollback A/B against a persistent synthetic Funnel route.
    machine.succeed("install -d -o djbclark /run/hermes-ci-tailscale")
    machine.succeed("systemctl start hermes-funnel.timer hermes-funnel.service")
    machine.succeed("test -e /run/hermes-ci-tailscale/funnel")
    machine.fail("hermes-funnel remove")
    machine.succeed(f"rm {migration}/cutover.ready {migration}/funnel.ready {migration}/staging.ready")
    hold("gateway.hold", "xai-refresher.hold")
    machine.succeed("systemctl stop hermes-funnel.timer hermes-funnel.service hermes-mcp-auth.service hermes-mcp-bridge.service xai-oauth-auth.service xai-oauth-bridge.service")
    expects_refusal(verify, 2, "Tailscale port 8443 must be unallocated")
    expects_refusal(drain, 2, "Tailscale port 8443 must be unallocated")
    machine.succeed("hermes-funnel remove")
    machine.succeed(f"{drain} | jq -e '.ok'")

    machine.succeed(f"{ready} --platform systemd --capture --allow-stopped > /tmp/held-before.json")
    machine.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {shlex.quote(absent)}")
    # The test VM boots directly without GRUB.
    machine.succeed(f"{shlex.quote(absent)}/bin/switch-to-configuration test")
    expects_refusal(
        f"{ready} --platform systemd --mode held-staged --before /tmp/held-before.json --timeout-s 5",
        2, "gateway unit hermes-gateway.service LoadState='not-found'",
    )
    expects_refusal(verify, 2, "not both running and selected")

    machine.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {shlex.quote(held)}")
    machine.succeed(f"{shlex.quote(held)}/bin/switch-to-configuration test")
    machine.succeed(
        f"{verify} --after-rollback > /tmp/verified.json && "
        "revision=$(jq -er .deploy_revision /tmp/verified.json) && "
        f"{ready} --platform systemd --mode held-staged --before /tmp/held-before.json "
        "--expect-revision \"$revision\" --require-stopped-unit xai-oauth-bridge.service "
        "--require-stopped-unit signal-cli-hermes.service --timeout-s 10"
    )
    machine.fail(r"ss -ltn | grep -E ':(14011|14012|18765|18790|18791|8443)\b'")
  '';
}
