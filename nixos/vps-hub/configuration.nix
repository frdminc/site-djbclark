{
  lib,
  pkgs,
  paseo-nix,
  ...
}:

{
  imports = [
    ./hardware-configuration.nix
    ./disko.nix
    ../modules/packages.nix
    ../modules/terminals.nix
    ../modules/tailscale-unstable.nix
    ../modules/users.nix
    ./rustdesk.nix
    ./rustdesk-api.nix
    ./gradle-cache.nix
    ./tailscale-scoped-dns.nix
    ./sudo-secretspec.nix
    ./briefs.nix
    ./rex.nix
    ./ade-nats.nix
    ./ade-nats-cloud.nix
    ./hermes.nix
    ./zak-imap2blog.nix
    ./mailman.nix
    ./matrix.nix
    ./vote-sso.nix
    ./pastebin.nix
    ./reboot-resilience.nix
    ./grok-box-offbox-monitor.nix
    ../modules/google-proxy.nix
  ];

  # Athena/AFS come from the athena-nixos flake input (nixos/flake.nix); the values below are
  # what the in-tree athena-afs.nix hard-coded until 2026-10-17. Plan: docs/plans/vps-primary-athena.md.
  athena-afs.user = "djbclark";
  # OpenSSH from= pattern list: bigmac, then mac (both Macs push tickets; djbclark 2026-12-04).
  athena-afs.pushFrom = "100.97.8.124,100.75.47.12";
  athena-afs.pushKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAhjpIb8xyRFKfrYvZuwsaH4GgV/ViZfvq5XoNn3SgRy djbclark@mac-athena-tgt-push"
  ];
  # athena-afs hard-codes a 3000000 KiB (2.9 GiB) cache; the root disk had 8.4 GB free and AFS
  # use here is light, so cap it at about 490 MiB (djbclark, 2026-10-18). afsd reads this at start;
  # the running client was resized with `fs setcachesize 500000`.
  services.openafsClient.cache.blocks = lib.mkForce 500000;

  # vps-hub (Contabo 203736421): a clone of vps-primary/configuration.nix. Differences: hostname, disk/boot
  # (disko, BIOS + UEFI grub), static Contabo network, extra root keys, and everything that needs a secret
  # or vps-primary's identity is left out (the Hetzner home volume).
  # Added back 2026-11-09 for vps-primary's retirement: sudo-secretspec (./sudo-secretspec.nix), the Gradle cache
  # (./gradle-cache.nix), Briefs (./briefs.nix), the Hyades egress proxy and auto-upgrade; also new: RustDesk (./rustdesk.nix). Tailscale joined 2026-11-08 (tag:server).
  boot.loader.grub = {
    enable = true;
    efiSupport = true;
    efiInstallAsRemovable = true;
  };

  networking.hostName = "vps-hub";
  # Preserve the existing host timezone for the migration parity gate.
  time.timeZone = "UTC";
  services.hermesMigration = {
    enable = true;
    isolateRuntime = true;
    tailnetAddress = "100.82.208.87";
  };
  networking.useDHCP = false;
  networking.useNetworkd = true;
  systemd.network.networks."10-uplink" = {
    # Debian named it eth0 (net.ifnames=0); NixOS uses predictable names (ens18 on Contabo's QEMU).
    # Matching both kept the first install from coming up unreachable.
    matchConfig.Name = "en* eth*";
    address = [ "91.90.82.78/22" "2a02:c207:2373:6421::1/64" ];
    routes = [
      { Gateway = "91.90.80.1"; GatewayOnLink = true; }
      { Gateway = "fe80::1"; GatewayOnLink = true; }
    ];
    networkConfig.IPv6AcceptRA = false;
  };
  # Quad9 (9.9.9.9) refuses DNS queries from this Contabo host with EDE 18
  # ("Service unavailable due to French legal constraints"). Use Cloudflare and
  # Google IPv4/IPv6 for global and fallback DNS instead.
  networking.nameservers = [
    "1.1.1.1"
    "8.8.8.8"
    "2606:4700:4700::1111"
    "2001:4860:4860::8888"
  ];
  services.resolved.settings.Resolve = {
    # Override systemd-resolved's compiled-in FallbackDNS, which includes Quad9.
    # Leave global Domains empty so single-label names (mac, dann, bigmac) resolve
    # via tailscale0's greyhound-sidemirror.ts.net instead of public *.dclark.us records.
    FallbackDNS = [
      "1.0.0.1"
      "8.8.4.4"
      "2606:4700:4700::1001"
      "2001:4860:4860::8844"
    ];
  };
  networking.firewall.allowedTCPPorts = [ 22 ];

  users.users.root.openssh.authorizedKeys.keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKaWfTezsujYpykja7WRikq6jjw3r5vKgcO8o1nSaNoB djbclark@vps-primary-automation"
    # Radar security-watch inventory (restrict,pty; needs root for rootful podman ps/images)
    "restrict,pty,port-forwarding,permitopen=\"18.25.134.227:22\",permitopen=\"18.4.60.84:47301\",permitopen=\"pastebin.xvm.mit.edu:22\",permitopen=\"hyades.mit.edu:47301\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFQXxbEeAZywfsQt/WRbFgYHKhTNjcQP7wLmFVnvHxpt radar-security-watch@box"
    # vps-hub only: the box agent and the Mac's dedicated vps-hub key.
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINaVVumZREGAsE6kC0BdPYgcylrrVtXZFgLm8qp3JsMb box@grok-bot-vm-353483708"
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEctUwAnenMPBTnUER+av7j7Z79anThVkNt6Ymxz8fUQ djbclark-mac-vps-hub"
  ];

  # Same dedicated Mac key already listed for root, so BatchMode login as
  # djbclark works. Merges with the keys in modules/users.nix (the Mac
  # id_ed25519 there is passphrase-protected and needs the agent).
  users.users.djbclark.openssh.authorizedKeys.keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEctUwAnenMPBTnUER+av7j7Z79anThVkNt6Ymxz8fUQ djbclark-mac-vps-hub"
  ];

  services.openssh = {
    enable = true;
    settings = {
      PermitRootLogin = "prohibit-password";
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      AuthenticationMethods = "publickey";
      # nixathena's krb5 module later appends "GSSAPIAuthentication yes" via
      # extraConfig. This GSSAPI OpenSSH build uses the first occurrence, and
      # settings are written first, so this "no" wins. Logins are keys only
      # (no host keytab, no Kerberos SSH).
      GSSAPIAuthentication = false;
      # Phase C of docs/plans/vps-primary-athena.md (2026-10-15).
      AllowUsers = [
        "root"
        "djbclark"
        "esekla"
      ];
      MaxAuthTries = 3;
      LoginGraceTime = 30;
      # 2026-11-12 hardening (ssh-audit 3.x and its OpenSSH hardening guide, Mozilla OpenSSH
      # guidelines). Every client in use runs OpenSSH 9.x/10.x with ed25519 keys.
      # Kex: post-quantum hybrids only. Dropped: curve25519-sha256 (ssh-audit I.1),
      # its libssh.org alias, and diffie-hellman-group-exchange-sha256 (only a
      # 2048-bit modulus in practice).
      KexAlgorithms = [
        "mlkem768x25519-sha256"
        "sntrup761x25519-sha512"
        "sntrup761x25519-sha512@openssh.com"
      ];
      Ciphers = [
        "chacha20-poly1305@openssh.com"
        "aes256-gcm@openssh.com"
        "aes128-gcm@openssh.com"
        "aes256-ctr"
        "aes192-ctr"
        "aes128-ctr"
      ];
      Macs = [
        "hmac-sha2-512-etm@openssh.com"
        "hmac-sha2-256-etm@openssh.com"
        "umac-128-etm@openssh.com"
      ];
      # No NIST ECDSA. Comma-joined strings: the module comma-joins lists only for
      # Ciphers, KexAlgorithms and Macs.
      HostKeyAlgorithms = "sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256";
      PubkeyAcceptedAlgorithms = "sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256";
      # Drop clients that stop answering (not idle ones) after 3 x 5 min.
      ClientAliveInterval = 300;
      ClientAliveCountMax = 3;
      Compression = false;
      X11Forwarding = false;
      # TCP forwarding stays on: the radar key's permitopen tunnels to MIT hosts need it.
    };
    # Host keys: ed25519 plus the existing RSA 4096 (ssh-audit accepts >= 3072); no ECDSA.
    hostKeys = [
      { type = "ed25519"; path = "/etc/ssh/ssh_host_ed25519_key"; }
      { type = "rsa"; bits = 4096; path = "/etc/ssh/ssh_host_rsa_key"; }
    ];
    # OpenSSH's default PerSourcePenalties stay on for the public address; the
    # tailnet (the Mac's fleet-watch probes and pushes) is never penalised. No
    # backticks or $ here: the module pastes this through a shell heredoc.
    extraConfig = ''
      PerSourcePenaltyExemptList 100.64.0.0/10,fd7a:115c:a1e0::/48
      # Zak DonGia's account (Daniel approved 2026-12-21): no agent forwarding or tunnels, and
      # local TCP forwarding only to the loopback IMAPS (993) and static site preview (8088).
      Match User esekla
        AllowAgentForwarding no
        PermitTunnel no
        AllowTcpForwarding local
        PermitOpen 127.0.0.1:993 127.0.0.1:8088 127.0.0.1:8089 [::1]:993 [::1]:8088 [::1]:8089
    '';
  };

  # fail2ban (2026-11-12): bans sources that keep failing sshd auth on the public address,
  # on top of OpenSSH's built-in PerSourcePenalties (short, in-memory). Uses the NixOS
  # default sshd jail (systemd journal backend) and the iptables-multiport action, since
  # this host's firewall is the iptables backend. Ban 1h, doubling per repeat up to a week.
  # The tailnet (Mac, box route, fleet-watch) is never banned; the box's public egress
  # changes address, so it relies on key auth only ever offering one key.
  services.fail2ban = {
    enable = true;
    maxretry = 5;
    bantime = "1h";
    bantime-increment = {
      enable = true;
      maxtime = "168h";
      overalljails = true;
    };
    ignoreIP = [
      "100.64.0.0/10"
      "fd7a:115c:a1e0::/48"
    ];
  };

  # nodejs_24: `npm install -g` scripts of the agents start with `#!/usr/bin/env node`.
  # Dev tools for the projects with live agents (2026-12-03). Hub only; the shared
  # slim set in modules/packages.nix stays as it is. Swift and Xcode (CodexBar) and
  # the Android SDK (plektra, shizuku) are Mac builds and are not here.
  environment.systemPackages = [
    pkgs.vim
    pkgs.python3
    pkgs.nodejs_24
    pkgs.just
    pkgs.rustc
    pkgs.cargo
    pkgs.go
    pkgs.jdk
    pkgs.gradle
    pkgs.cmake
    pkgs.gnumake
    pkgs.gcc
    pkgs.pkg-config
    pkgs.sqlite
    pkgs.bun
    pkgs.pnpm
    pkgs.age
    pkgs.sops
    pkgs.gnupg
    pkgs.protobuf
  ];

  # Joined to the tailnet 2026-10-13 with a one-time tagged auth key
  # (tag:server: no key expiry); node state lives in /var/lib/tailscale.
  # Public SSH on 22 stays open until the tailnet path is proven.
  # Exit node (2026-10-17): the Mac routes through here while GlobalProtect breaks its
  # path to MITnet (home ISP SYNs to forgejo.mit.edu go unanswered; this host reaches it).
  # "server" turns on IPv4/IPv6 forwarding; the route still needs approving once in the
  # admin console (the policy has no autoApprovers).
  # Subnet route 18.0.0.0/8 (2026-10-18): the Mac now sends only MITnet here and the rest
  # direct; the full exit node hairpinned everything via Nuremberg (~240 ms, 30% loss).
  # The exit node stays advertised as a fallback.
  # 2026-10-23: GlobalProtect removed; MITnet now reaches the tailnet through
  # pastebin.xvm.mit.edu (an XVM VM on MITnet advertising 18.0.0.0/8). This host's
  # own SYNs to 18/8 were timing out. The empty --advertise-routes= drops 18/8
  # (tailscale set only changes the flags given), the exit node stays.
  # 2026-10-23 (later): no longer an exit node either; instead this host accepts
  # pastebin.xvm's 18.0.0.0/8 route so it reaches MITnet over the tailnet again.
  # useRoutingFeatures "both": "server" keeps forwarding on, "client" sets the
  # reverse-path check to loose so replies from 18/8 via tailscale0 are not dropped.
  # 2026-12-19 (VPS-HUB-DNS-FLAKINESS): pass --accept-dns=false so Tailscale stops
  # pushing `~.` / DefaultRoute=yes onto tailscale0 (which routed all public DNS
  # through 100.100.100.100 and caused UDP+EDNS0 degradation flaps and intermittent
  # lookup failures). tailscale-split-dns below keeps *.greyhound-sidemirror.ts.net
  # routed exclusively to MagicDNS (100.100.100.100 / fd7a:115c:a1e0::53).
  services.tailscale = {
    enable = true;
    openFirewall = true;
    useRoutingFeatures = "both";
    extraSetFlags = [
      "--advertise-exit-node=false"
      "--advertise-routes="
      "--accept-routes"
      "--accept-dns=false"
    ];
  };

  systemd.services.tailscale-split-dns = {
    description = "Configure systemd-resolved split DNS for tailscale0 (MagicDNS suffix only)";
    after = [
      "tailscaled.service"
      "tailscaled-set.service"
      "systemd-resolved.service"
    ];
    wants = [
      "tailscaled.service"
      "tailscaled-set.service"
    ];
    requires = [ "systemd-resolved.service" ];
    partOf = [
      "tailscaled.service"
      "systemd-resolved.service"
    ];
    wantedBy = [
      "multi-user.target"
      "tailscaled.service"
      "systemd-resolved.service"
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      for _ in $(${pkgs.coreutils}/bin/seq 1 30); do
        if ${pkgs.systemd}/bin/resolvectl status tailscale0 >/dev/null 2>&1; then
          break
        fi
        ${pkgs.coreutils}/bin/sleep 1
      done
      ${pkgs.systemd}/bin/resolvectl status tailscale0 >/dev/null 2>&1
      ${pkgs.systemd}/bin/resolvectl dns tailscale0 100.100.100.100 fd7a:115c:a1e0::53
      ${pkgs.systemd}/bin/resolvectl domain tailscale0 greyhound-sidemirror.ts.net
      ${pkgs.systemd}/bin/resolvectl default-route tailscale0 false
      ${pkgs.systemd}/bin/resolvectl llmnr tailscale0 false
      ${pkgs.systemd}/bin/resolvectl mdns tailscale0 false
    '';
  };

  systemd.tmpfiles.rules = [
    "d /var/lib/gradle-cache 0750 gradle-cache gradle-cache -"
    "d /var/lib/aiuse-cookie-drop 0770 djbclark users -"
    # Scheduled clean-up (systemd-tmpfiles-clean.timer, daily), 2026-10-31: the agents' download caches on the
    # home volume (73% full) and /tmp. An entry goes when its mtime, atime and ctime are all older than the age,
    # so anything in use stays. NixOS's packaged rule is `q /tmp 1777 root root 10d`; this one (the earliest file
    # name wins) is stricter. The packaged rules already keep ssh-*, sshauth.*, tmux-* and systemd-private-*;
    # krb5cc_* are Athena ticket caches.
    "e /home/djbclark/.cache - - - 14d"
    "e /home/djbclark/.npm/_cacache - - - 14d"
    "q /tmp 1777 root root 3d"
    "x /tmp/krb5cc_*"
  ];

  virtualisation.podman.enable = true;

  # The agents (Paseo and everything it starts) run as `djbclark` (declared in modules/users.nix: uid 1000, so the
  # volume's files keep their owner on a rebuilt host), whose home is /home/djbclark on its own Hetzner Volume
  # (below): every agent login and install lives there. createHome is off: the home is the volume's root, and a
  # mount that failed must not leave an empty home on the root disk (paseo requires the mount, below).
  users.users.djbclark.createHome = true; # vps-hub: home on the root disk (no volume)
  # Anthropic's native Claude Code installer, run once as djbclark, puts its binary in ~/.local/bin.
  environment.localBinInPath = true;
  # Login shells of djbclark only (the guard on the user name keeps it from touching anyone else): npm
  # global installs go to ~/.local (npm's default prefix is the read-only Node store path), the
  # system CA bundle for Python's stdlib (uv-managed interpreters look in hashed links NixOS does not
  # create), and the one D-Bus session bus below.
  environment.extraInit = ''
    if [ "$(${pkgs.coreutils}/bin/id -un 2>/dev/null)" = djbclark ]; then
      export NPM_CONFIG_PREFIX=/home/djbclark/.local
      export PATH=/home/djbclark/.local/bin:"$PATH"
      export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
      export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/agent-session-bus/bus
      export ANDROID_SDK_ROOT=/home/djbclark/Android/Sdk
      export ANDROID_HOME=/home/djbclark/Android/Sdk
      export PATH="$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$PATH"
    fi
  '';
  # One D-Bus session bus for the agents. Without a login session an agent that looks up a keyring
  # (Copilot CLI, Hermes, gh) autolaunches a dbus-daemon that never exits (22 had piled up in a
  # day). Paseo's agents use it through DBUS_SESSION_BUS_ADDRESS below.
  systemd.services.agent-session-bus = {
    description = "D-Bus session bus for the agents (djbclark)";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      ExecStart = "${pkgs.dbus}/bin/dbus-daemon --session --nofork --nopidfile --address=unix:path=/run/agent-session-bus/bus";
      User = "djbclark";
      Group = "users";
      RuntimeDirectory = "agent-session-bus";
      RuntimeDirectoryMode = "0700";
      Restart = "on-failure";
      RestartSec = 5;
    };
  };

  # User-scoped provisioning shared with the Mac role. The condition allows
  # bootstrapping NixOS before the ADE checkout contains the installer.
  systemd.services.ade-paseo-host-parity = {
    description = "Provision the ADE environment for Paseo agents";
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = "/home/djbclark/src/djbclark-ade/bin/ade_parity_install.py";
    environment = {
      HOME = "/home/djbclark";
      PATH = "/home/djbclark/.local/bin:${lib.makeBinPath [ pkgs.coreutils pkgs.git pkgs.gnused pkgs.python3 pkgs.ripgrep ]}:/run/current-system/sw/bin";
    };
    serviceConfig = {
      Type = "oneshot";
      User = "djbclark";
      ExecStart = "${pkgs.python3}/bin/python3 /home/djbclark/src/djbclark-ade/bin/ade-user-install host-parity --claude-account pro --apply --json";
    };
  };

  # Paseo (github.com/getpaseo/paseo), the agent workspace and the only interface to the agents
  # (djbclark, 2026-10-25). It runs as djbclark, so its agents use the logins in /home/djbclark
  # (docs/paseo.md); state in /home/djbclark/.paseo. Tailnet
  # 7263 serves the web UI, the apps and the CLI. No password and no relay: the tailnet is the only
  # boundary, and it must never be funnelled. Built by Forgejo CI (forgejo.mit.edu/djbclark/paseo-nix).
  # docs/paseo.md.
  services.paseo = {
    enable = true;
    package = paseo-nix.packages.x86_64-linux.paseo-bin;
    user = "djbclark";
    hostnames = [ "vps-hub.greyhound-sidemirror.ts.net" ];
    extraPackages = [
      pkgs.git
      pkgs.gh
      pkgs.ripgrep
    ];
    slice = "agents.slice";
    tailscaleServe.enable = true;
    # Use the one session bus above, or Copilot/Hermes keyring lookups autolaunch dbus-daemons that
    # never exit (djbclark-ade-9e, 2026-10-18).
    environment.DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/agent-session-bus/bus";
  };

  # Memory cap for Paseo and the agents it starts: vps-hub has 23 GiB RAM and runs
  # multiple concurrent leads/workers plus Athena and the Gradle cache (the previous 3G cap
  # inherited from vps-primary was full even idle and pushed 3.3 GiB into swap).
  systemd.slices.agents = {
    description = "Agent workspace (Paseo) and its agents";
    sliceConfig = {
      MemoryHigh = "16G";
      MemoryMax = "18G";
    };
  };
  systemd.services.paseo = {
    wants = [ "agent-session-bus.service" ];
    after = [ "agent-session-bus.service" ];
  };

  # Downloaded generic-glibc agent binaries such as native Claude Code use nix-ld.
  programs.nix-ld.enable = true;

  nix.settings.experimental-features = [
    "nix-command"
    "flakes"
  ];

  # Builds from git like vps-primary (2026-11-09): git+https://github.com/frdminc/site-djbclark, branch deploy-vps-hub, flake in
  # nixos/. Deploy = `git push origin master:deploy-vps-hub`, then `systemctl start nixos-upgrade` on the host (or wait
  # for the 04:00 run). nixpkgs and bot-briefs are exactly nixos/flake.lock. Kernel/initrd changes reboot only inside
  # the 03:00-05:00 window. The private runtime config stays on the host (services.briefs.configFile).
  # Use a registry name: the auto-upgrade module inserts the flake reference into
  # its shell script without quoting, where the URL's "&" would split the command.
  nix.registry.vps-hub-config.to = {
    type = "git";
    url = "https://github.com/frdminc/site-djbclark";
    ref = "deploy-vps-hub";
    dir = "nixos";
  };

  system.autoUpgrade = {
    enable = true;
    operation = "switch";
    flake = "vps-hub-config#vps-hub";
    upgrade = false;
    dates = "04:00";
    randomizedDelaySec = "45min";
    fixedRandomDelay = true;
    persistent = true;
    allowReboot = true;
    rebootWindow = {
      lower = "03:00";
      upper = "05:00";
    };
  };

  # SearXNG/Hyades egress proxy, vps-hub leg (2026-11-09; ../modules/google-proxy.nix). Secret: /etc/tinyproxy-google.auth
  # (root 0600, copied by hand). Hyades must be pointed at 91.90.82.78 for this leg to carry traffic.
  services.google-proxy = {
    publicInterface = "ens18";
    proxyIp = "91.90.82.78";
    # Google-only relay to the home proxy on defeat (2026-12-04; operator-approved plan, PR 349).
    # Secret: /etc/tinyproxy-home-upstream.auth (root 0600, written over ssh stdin).
    homeLeg.enable = true;
  };

  # Keep rollbacks (14 days of generations) but bound disk use.
  nix.gc = {
    automatic = true;
    dates = "weekly";
    options = "--delete-older-than 14d";
  };
  nix.optimise.automatic = true;
  boot.loader.grub.configurationLimit = 10;

  # Journal cap and sync interval moved to ./reboot-resilience.nix (1G, SyncIntervalSec=1s, 2026-12-30).

  # tendcf's CFEngine fork: package and work directory only. cf-execd stays off: tendcf
  # enforces nothing on a Nix host (tendcf spec D3; djbclark go-ahead 2026-11-01).
  services.cfengine-tendcf.enable = true;
  services.cfengine-tendcf.execd.enable = false;
  services.locate.enable = true;
  services.locate.package = pkgs.plocate;

  system.stateVersion = "26.05";
}
