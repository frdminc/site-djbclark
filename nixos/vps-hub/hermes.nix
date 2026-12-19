{ config, lib, pkgs, ... }:

let
  cfg = config.services.hermesMigration;
  user = "djbclark";
  home = "/home/${user}";
  hermesHome = "${home}/.hermes";
  migration = "/var/lib/hermes-migration";
  runtimeBin = "${migration}/bin";
  postgresData = "/var/lib/litellm-postgres";
  postgresRun = "/run/litellm-postgres";
  postgres = pkgs.postgresql_18;
  python = pkgs.python314;
  loopback = "127.0.0.1";
  address = cfg.tailnetAddress;
  tailscale = config.services.tailscale.package;
  funnel = pkgs.writeShellScriptBin "hermes-funnel" ''
    exec ${python}/bin/python3 ${./hermes-funnel.py} ${tailscale}/bin/tailscale "$@"
  '';

  upgradeHoldCondition = [ "!${migration}/upgrade.hold" ];
  staging = [ "${migration}/staging.ready" ];
  activation = staging ++ [
    "${migration}/cutover.ready"
    "!${migration}/gateway.hold"
    "!${migration}/xai-refresher.hold"
  ];

  botScreenPackages = [
    pkgs.tigervnc
    pkgs.xfce4-session
    pkgs.xfwm4
    pkgs.xfce4-panel
    pkgs.xfdesktop
    pkgs.xfce4-settings
    pkgs.dbus
    pkgs.xauth
    pkgs.xdpyinfo
    pkgs.setxkbmap
    pkgs.xprop
    pkgs.chromium
  ] ++ lib.optional (pkgs ? agent-browser) pkgs.agent-browser;
  runtimePackages = botScreenPackages ++ [
    pkgs.bash
    pkgs.coreutils
    pkgs.curl
    pkgs.findutils
    pkgs.git
    pkgs.gnugrep
    pkgs.gnused
    pkgs.openssh
    pkgs.plocate
    postgres
    pkgs.ripgrep
    pkgs.rsync
    pkgs.sqlite
    pkgs.gnutar
    pkgs.util-linux
    pkgs.zstd
    python
  ];

  # Provisioned artifacts stay outside the world-readable Nix store. An absent
  # binary or fixture is never replaced with an alternate runtime.
  runtime = name: "${runtimeBin}/${name}";
  app = args: lib.escapeShellArgs args;
  service =
    {
      name, command, conditions ? staging, dependencies ? [ ],
      environment ? { }, configOverrides ? { }, autoStart ? true,
    }:
    let
      start = pkgs.writeShellScript "${name}-start" (
        lib.optionalString (builtins.elem "${migration}/cutover.ready" conditions) ''
          if ! ${pkgs.jq}/bin/jq -e '.agents.providers.hermes.enabled == false' \
              ${home}/.paseo/config.json >/dev/null; then
            echo 'Paseo Hermes provider must be explicitly disabled' >&2
            exit 1
          fi
        ''
        + command
      );
    in
    {
      description = "Hermes migration ${name}";
      wantedBy = lib.optional autoStart "multi-user.target";
      after = [ "network-online.target" ] ++ dependencies;
      wants = [ "network-online.target" ];
      requires = dependencies;
      unitConfig.ConditionPathExists = conditions;
      path = runtimePackages;
      environment = {
        HOME = home;
        HERMES_HOME = hermesHome;
        DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/agent-session-bus/bus";
        TZ = "America/New_York";
        SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
      } // environment;
      serviceConfig = {
        ExecStart = start;
        User = user;
        Group = "users";
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 10;
      } // configOverrides;
    };

  # Retrieve named broker entries into the service environment. Values are
  # excluded from argv, unit text, regular files, and journal output.
  dollar = "$";
  broker = key: ''
    ${key}="$(/run/current-system/sw/bin/sudo-secretspec get ${key} --reason 'Hermes runtime ${key}' </dev/null)" || exit 1
    if [ -z "${dollar}${key}" ]; then
      printf '%s\n' 'Broker returned an empty value for ${key}' >&2
      exit 1
    fi
    export ${key}
  '';
  command = argv: "exec ${app argv}";
  brokerCommand = keys: argv: lib.concatMapStrings broker keys + command argv;
  bearerProxy = { name, token, listen, upstream, mcp ? false }:
    let
      caddyfile = pkgs.writeText "${name}.Caddyfile" ''
        {
          admin off
          auto_https off
          persist_config off
        }
        http://:${toString listen} {
          bind ${if mcp then loopback else address}
          @authorized header Authorization "Bearer {${dollar}${token}}"
          handle @authorized {
            ${lib.optionalString mcp ''
              @funnel path /hermes-mcp
              rewrite @funnel /mcp
            ''}
            reverse_proxy http://${loopback}:${toString upstream} {
              header_up -Authorization
              flush_interval -1
            }
          }
          handle {
            respond 401
          }
        }
      '';
    in
    broker token + ''
      # Caddy substitutes environment values before parsing. Accept only the
      # bearer-token alphabet and never print the value on failure.
      if ! [[ "${dollar}${token}" =~ ^[A-Za-z0-9._~+/-]+=*$ ]]; then
        printf '%s\n' 'Broker value is not a valid bearer token' >&2
        exit 1
      fi
      exec ${pkgs.caddy}/bin/caddy run --adapter caddyfile --config ${caddyfile}
    '';

  pgHba = pkgs.writeText "litellm-pg_hba.conf" ''
    local all     litellm                 peer map=litellm
    host  litellm litellm 127.0.0.1/32     scram-sha-256
  '';
  pgIdent = pkgs.writeText "litellm-pg_ident.conf" ''
    litellm ${user} litellm
  '';

  casProbe = pkgs.writeText "hermes-s1-cas-proof.py" ''
    import sys
    from pathlib import Path
    from tempfile import TemporaryDirectory

    sys.path.insert(0, "${runtimeBin}")
    from s1_evidence import EvidenceStore, now_iso

    with TemporaryDirectory(prefix="s1-cas-", dir="/run/hermes-s1-cas-proof") as path:
        root = Path(path)
        store = EvidenceStore(db_path=root / "evidence.sqlite3", cas_root=root / "cas")
        try:
            data = b"isolated Hermes service CAS verification\n" * 2048
            event, created = store.put_event(
                producer="hermes-readiness",
                source_uri="local:synthetic",
                source_locator="sample",
                raw=data,
                ts_utc=now_iso(),
            )
            if not created:
                raise RuntimeError("CAS probe did not create its synthetic event")
        finally:
            store.close()
        reopened = EvidenceStore(db_path=root / "evidence.sqlite3", cas_root=root / "cas")
        try:
            if reopened.raw_for(event) != data:
                raise RuntimeError("CAS write and readback did not agree")
        finally:
            reopened.close()
    print("S1 CAS synthetic write and readback passed")
  '';

  botSession = pkgs.writeShellScript "hermes-bot-screen-session" ''
    set -eu
    export DISPLAY=:90 XAUTHORITY=/run/hermes-bot-screen/Xauthority
    touch "$XAUTHORITY"
    chmod 600 "$XAUTHORITY"
    xauth add "$DISPLAY" MIT-MAGIC-COOKIE-1 "$(mcookie)"
    Xvnc "$DISPLAY" -auth "$XAUTHORITY" -nolisten tcp -localhost yes -rfbport -1 &
    display_pid=$!
    trap 'kill "$display_pid" 2>/dev/null || true' EXIT
    for attempt in $(seq 1 50); do
      xdpyinfo >/dev/null 2>&1 && break
      kill -0 "$display_pid" 2>/dev/null || exit 1
      sleep 0.1
    done
    xdpyinfo >/dev/null
    xfce4-session
  '';
in
{
  options.services.hermesMigration = {
    enable = lib.mkEnableOption "the held vps-hub Hermes migration runtime";
    tailnetAddress = lib.mkOption {
      type = lib.types.str;
      description = "Local Tailscale IPv4 address for dashboard and authenticated xAI ingress.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.match "100\\.([6][4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.[0-9]{1,3}\\.[0-9]{1,3}" address != null;
        message = "Hermes dashboard and authenticated xAI ingress need a Tailscale IPv4 bind address.";
      }
    ];

    environment.systemPackages = runtimePackages ++ [ pkgs.caddy funnel ];
    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ 9119 14012 ];
    systemd.tmpfiles.rules = [ "d ${migration} 0755 root root - -" ];

    systemd.services = {
      hermes-gateway = service {
        name = "gateway";
        command = ''
          if ! plocate --database /var/lib/plocate/plocate.db --limit 1 /etc >/dev/null; then
            echo 'The host-local plocate index must be populated before the gateway starts' >&2
            exit 1
          fi
          if ! ${pkgs.jq}/bin/jq -e '
            if type == "object" then .jobs else . end
            | arrays
            | all(.[]; if .id == "1ccb235e9d50" or .id == "ac5b83ee2df8" then .enabled == false else true end)
          ' ${hermesHome}/cron/jobs.json >/dev/null; then
            echo 'Hermes cron must leave the journal and fork-invariant jobs with systemd' >&2
            exit 1
          fi
        '' + command [ (runtime "hermes") "gateway" "run" ];
        conditions = activation ++ [ "${hermesHome}/config.yaml" ];
        dependencies = [ "agent-session-bus.service" "litellm.service" "hermes-bot-screen.service" ];
        environment = {
          LD_LIBRARY_PATH = lib.makeLibraryPath [ pkgs.zstd ];
          DISPLAY = ":90";
          XAUTHORITY = "/run/hermes-bot-screen/Xauthority";
        };
      };
      hermes-dashboard = service {
        name = "dashboard";
        command = brokerCommand [ "HERMES_DASHBOARD_BASIC_AUTH_SECRET" ] [
          (runtime "hermes") "dashboard" "--host" address "--port" "9119" "--no-open" "--skip-build"
        ];
        conditions = staging ++ [ "${hermesHome}/config.yaml" ];
        dependencies = [ "tailscaled.service" ];
        environment.HERMES_DASHBOARD_PUBLIC_URL = "http://${address}:9119";
      };
      hermes-mcp-bridge = service {
        name = "mcp-bridge";
        command = command [
          (runtime "mcp-proxy") "--host" loopback "--port" "18790" "--pass-environment"
          "--" (runtime "hermes-mcp-plus")
        ];
      };
      hermes-mcp-auth = service {
        name = "mcp-auth";
        command = bearerProxy {
          name = "hermes-mcp";
          token = "HERMES_MCP_TOKEN";
          listen = 18791;
          upstream = 18790;
          mcp = true;
        };
        dependencies = [ "hermes-mcp-bridge.service" ];
      };
      xai-oauth-bridge = service {
        name = "xai-oauth-bridge";
        command = command [
          (runtime "hermes-python") (runtime "xai_oauth_bridge.py") "--host" loopback "--port" "14011"
        ];
        conditions = activation ++ [ "${hermesHome}/auth.json" ];
      };
      xai-oauth-auth = service {
        name = "xai-oauth-auth";
        command = bearerProxy {
          name = "xai-oauth";
          token = "XAI_OAUTH_BRIDGE_TOKEN";
          listen = 14012;
          upstream = 14011;
        };
        conditions = activation;
        dependencies = [ "tailscaled.service" "xai-oauth-bridge.service" ];
      };
      signal-cli-hermes = service {
        name = "signal-cli";
        command = command [
          "${pkgs.signal-cli}/bin/signal-cli" "--config" "${home}/.local/share/signal-cli"
          "daemon" "--http" "${loopback}:18765"
        ];
        conditions = activation ++ [ "${home}/.local/share/signal-cli/data/accounts.json" ];
      };
      hermes-memory-journal = service {
        name = "memory-journal";
        command = command [
          "${pkgs.util-linux}/bin/flock" "--nonblock" "${hermesHome}/memory-journal-writer.lock"
          (runtime "hermes") "--run-module" "cron.scripts.memory_journal_consumer"
        ];
        conditions = activation;
        dependencies = [ "hermes-gateway.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
      hermes-gateway-fork-invariants = service {
        name = "gateway-fork-invariants";
        command = command [ (runtime "check-gateway-fork-invariants") ];
        conditions = activation;
        dependencies = [ "hermes-gateway.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
      litellm-postgres = service {
        name = "litellm-postgres";
        command = ''
          test "$(cat ${postgresData}/PG_VERSION)" = 18 || exit 1
          exec ${postgres}/bin/postgres -D ${postgresData} -h ${loopback} -p 5433 -k ${postgresRun} \
            -c hba_file=${pgHba} -c ident_file=${pgIdent} -c password_encryption=scram-sha-256 \
            -c unix_socket_permissions=0700
        '';
        conditions = staging ++ [ "${postgresData}/PG_VERSION" ];
        configOverrides = {
          StateDirectory = "litellm-postgres";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "litellm-postgres";
          RuntimeDirectoryMode = "0700";
        };
      };
      litellm = service {
        name = "litellm";
        command = lib.concatMapStrings broker [ "LITELLM_MASTER_KEY" "LITELLM_SALT_KEY" "LITELLM_DATABASE_URL" ]
          + ''
            export DATABASE_URL="$LITELLM_DATABASE_URL"
          ''
          + command [ (runtime "litellm") "--config" "${home}/.litellm/config.yaml" "--host" loopback "--port" "4000" ];
        conditions = staging ++ [ "${home}/.litellm/config.yaml" ];
        dependencies = [ "litellm-postgres.service" ];
      };
      basic-memory-mcp = service {
        name = "basic-memory-mcp";
        command = command [
          (runtime "basic-memory") "mcp" "--transport" "streamable-http" "--host" loopback "--port" "18796"
        ];
        conditions = staging ++ [ "${home}/.basic-memory/config.json" ];
      };
      arxiv-mcp = service {
        name = "arxiv-mcp";
        command = command [
          (runtime "arxiv-mcp-server") "--storage-path" "${home}/.local/share/arxiv-papers"
        ];
        environment = { TRANSPORT = "http"; HOST = loopback; PORT = "18800"; };
      };
      paper-search-mcp = service {
        name = "paper-search-mcp";
        command = command [
          (runtime "mcp-proxy") "--host" loopback "--port" "18802" "--pass-environment" "--"
          (runtime "paper-search-mcp")
        ];
      };
      firecrawl-router-open = service {
        name = "firecrawl-router-open";
        command = brokerCommand [ "FIRECRAWL_SELFHOST_API_KEY" ] [
          (runtime "firecrawl-router") "--listen" "${loopback}:18805" "--open" "--"
          (runtime "firecrawl-mcp")
        ];
        environment = {
          HTTP_STREAMABLE_SERVER = "true";
          HOST = loopback;
          PORT = "18804";
          FIRECRAWL_SELFHOST_URL = "https://djbclark-firecrawl.sipb.cloud";
        };
      };
      sipb-llms-proxy = service {
        name = "sipb-llms-proxy";
        # This entrypoint owns the private SIPB client config. The draft's
        # contract fixes the loopback bind and port in its argument vector.
        command = command [ (runtime "sipb-llms-proxy") "--host" loopback "--port" "8890" ];
      };
      hermes-bot-screen = service {
        name = "bot-screen";
        command = ''
          export PATH=${runtimeBin}:"$PATH"
          for executable in Xvnc xfwm4 xfce4-panel xfdesktop xfsettingsd dbus-run-session \
              xauth xdpyinfo setxkbmap xprop chromium agent-browser cua-driver; do
            command -v "$executable" >/dev/null || { echo "Bot Screen dependency missing: $executable" >&2; exit 1; }
          done
          exec dbus-run-session -- ${botSession}
        '';
        configOverrides = {
          RuntimeDirectory = "hermes-bot-screen";
          RuntimeDirectoryMode = "0700";
        };
      };
      hermes-s1-cas-proof = service {
        name = "s1-cas-proof";
        command = command [ "${python}/bin/python3" "${casProbe}" ];
        conditions = [ ];
        autoStart = false;
        environment.LD_LIBRARY_PATH = lib.makeLibraryPath [ pkgs.zstd ];
        configOverrides = {
          Type = "oneshot";
          Restart = "no";
          RuntimeDirectory = "hermes-s1-cas-proof";
          RuntimeDirectoryMode = "0700";
          PrivateNetwork = true;
          ProtectHome = true;
        };
      };
      hermes-funnel = service {
        name = "funnel";
        command = command [ "${funnel}/bin/hermes-funnel" "reconcile" ];
        conditions = activation ++ [ "${migration}/funnel.ready" ];
        dependencies = [ "tailscaled.service" "hermes-mcp-auth.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
    } // lib.optionalAttrs config.system.autoUpgrade.enable {
      nixos-upgrade.unitConfig.ConditionPathExists = upgradeHoldCondition;
    };

    systemd.timers = lib.mapAttrs (name: timerConfig: {
      wantedBy = [ "timers.target" ];
      unitConfig.ConditionPathExists = activation ++ lib.optional (name == "hermes-funnel")
        "${migration}/funnel.ready";
      inherit timerConfig;
    }) {
      hermes-memory-journal = { OnActiveSec = "1s"; OnUnitActiveSec = "5min"; };
      hermes-gateway-fork-invariants = { OnActiveSec = "6h"; OnUnitActiveSec = "6h"; };
      hermes-funnel = { OnActiveSec = "1min"; OnUnitActiveSec = "5min"; };
    } // lib.optionalAttrs config.system.autoUpgrade.enable {
      nixos-upgrade.unitConfig.ConditionPathExists = upgradeHoldCondition;
    };
  };
}
