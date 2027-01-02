# Maynard Chess mailing list on vps-hub (2026-12-20, cut over to apex domain 2026-12-25):
# Mailman 3 (Postorius + HyperKitty) for maynard-chess@maynardchess.club, migrated from MIT Mailman 2.1.
#
# - Mail: Postfix on public TCP 25 as mx.maynardchess.club, accepting maynardchess.club through
#   Mailman's generated relay_domains/transport_maps (LMTP to Mailman). Non-list addresses on
#   maynardchess.club (including djbclark@maynardchess.club) are forwarded via a PCRE virtual_alias_maps
#   catch-all to djbclark@gmail.com, replacing Cloudflare Email Routing on the apex.
# - DKIM: when sesRelayEnabled is true, Amazon SES Easy DKIM signs maynardchess.club and OpenDKIM is
#   disabled, because SES rewrites headers and the additional local signature fails verification.
#   Otherwise OpenDKIM signs maynardchess.club with selector "lists", RSA 2048, key generated on the host
#   in /var/lib/opendkim/keys (outside the Nix store; retained for rollback). Print the DNS TXT with: mailman-dkim-dns
# - STARTTLS: a self-signed certificate generated on the host in /var/lib/postfix-tls. The only ACME setup on
#   vps-hub is ade-nats-cloud's DNS-01 for cloud-nats.fiefd.com, whose Cloudflare token covers fiefd.com, not
#   maynardchess.club, and inbound port 80 is closed, so no ACME certificate is requested here.
# - Web UI (Daniel, 2026-12-20): https://mail.maynardchess.club/ has a landing page whose only link is
#   /mailman/ (Postorius, accounts and admin, served under /mailman/); https://forums.maynardchess.club/
#   redirects to HyperKitty at /archives/. Both names are Cloudflare Tunnel public hostnames to the same
#   loopback nginx + uwsgi on 127.0.0.1:8088 (public 443 stays with ade-nats-cloud/nats-server).
#   uwsgi keeps the app at / (virtualRoot "/"), so Mailman's internal archiver
#   http://localhost:18507/archives/ is unaffected; nginx strips the /mailman prefix on the mail host and
#   passes SCRIPT_NAME=/mailman so Django builds /mailman/... links there.
#   The tunnel runs from a token in
#   /etc/credstore/cloudflared-mailman-token (root 0600, placed by hand, never in git); until that file
#   exists the unit is skipped by ConditionPathExists and a path unit starts it when the file appears.
# - List privacy (hidden roster, members-only archives) and the MIT settings/members are applied after deploy
#   by ./mailman/mailman-import-mit.py, not declaratively.
{
  config,
  pkgs,
  lib,
  ...
}:

let
  listDomain = "maynardchess.club";
  # SMTP name (MX target, SPF, PTR): never proxied, so Cloudflare cannot intercept port 25.
  mailHost = "mx.maynardchess.club";
  # Public web names, both proxied through the Cloudflare Tunnel to loopback nginx.
  mailWebHost = "mail.maynardchess.club";
  forumsWebHost = "forums.maynardchess.club";
  webPort = 8088;
  dkimSelector = "lists";
  dkimDir = "/var/lib/opendkim/keys";
  milterPort = 8891;
  tlsDir = "/var/lib/postfix-tls";
  tunnelToken = "/etc/credstore/cloudflared-mailman-token";

  # SES relay for @maynardchess.club outbound uses the dedicated SES-only AWS account, which has
  # SES production access in us-east-1 (granted 2026-12-29). Daniel decided on 2026-12-28 not to
  # use AWS account djbcmit.
  sesRelayEnabled = true;
  sesRelayHost = "[email-smtp.us-east-1.amazonaws.com]:587";
  # Root-only credential file (root 0600, placed by hand, never in git or the Nix store).
  # Accepted formats: "user:pass" on line 1, or username on line 1 and password on line 2.
  sesSmtpCreds = "/etc/credstore/ses-smtp";
  # Non-secret sender-dependent relay map for SES (referenced only when sesRelayEnabled is true).
  sesSenderRelay = pkgs.writeText "postfix-ses-sender-relay" ''
    @${listDomain} ${sesRelayHost}
  '';

  # Require verified TLS only for the SES next hop; all other destinations keep the NixOS default.
  sesTlsPolicy = pkgs.writeText "postfix-ses-tls-policy" ''
    ${sesRelayHost} secure match=nexthop
  '';

  # Catch-all for maynardchess.club: keep all maynard-chess* Mailman addresses (including +VERP/+confirm)
  # unchanged so transport_maps delivers them to LMTP, and forward djbclark@maynardchess.club and any other
  # non-list address on maynardchess.club to djbclark@gmail.com.
  virtualCatchall = pkgs.writeText "postfix-virtual-maynardchess-catchall" ''
    /^(maynard-chess(-(bounces|confirm|join|leave|owner|request|subscribe|unsubscribe))?(\+[^@]*)?@maynardchess\.club)$/ $1
    /^djbclark(\+[^@]*)?@maynardchess\.club$/ djbclark@gmail.com
    /^.+@maynardchess\.club$/ djbclark@gmail.com
  '';

  # Landing page for https://mail.maynardchess.club/: its only link goes to /mailman/.
  landingPage = pkgs.writeTextDir "index.html" ''
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Maynard Chess Mail</title>
    <style>
      body { font-family: system-ui, sans-serif; margin: 4rem auto; max-width: 32rem; padding: 0 1rem; text-align: center; }
      a.button { display: inline-block; padding: 0.75rem 1.5rem; border-radius: 0.5rem; background: #2b5d34; color: #fff; text-decoration: none; font-size: 1.25rem; }
    </style>
    </head>
    <body>
    <h1>Maynard Chess Mail</h1>
    <p><a class="button" href="/mailman/">Mailman</a></p>
    </body>
    </html>
  '';

  uwsgiSocket = "unix:/run/mailman-web.socket";
  # Maple-and-walnut club theme. Base templates are derived from the installed
  # Mailman packages so upstream template changes are retained on upgrade.
  clubTheme = ./mailman/club-theme;
  # Google OAuth client for Mailman social login: canonical copy root 0600 in credstore,
  # runtime copy readable only by mailman-web.
  googleOAuthCredstore = "/etc/credstore/maynardchess-google-oauth.json";
  googleOAuthRuntime = "/var/lib/mailman-web/google-oauth.json";
  # Microsoft and Yahoo OAuth clients (COD-139, 2026-12-31): same layout as Google.
  # Each provider stays disabled until its root-only credstore file exists.
  microsoftOAuthCredstore = "/etc/credstore/maynardchess-microsoft-oauth.json";
  microsoftOAuthRuntime = "/var/lib/mailman-web/microsoft-oauth.json";
  yahooOAuthCredstore = "/etc/credstore/maynardchess-yahoo-oauth.json";
  yahooOAuthRuntime = "/var/lib/mailman-web/yahoo-oauth.json";
  clubCssVersion = builtins.substring 0 12 (builtins.hashFile "sha256" ./mailman/club-theme/static/maynardchess/club.css);
  clubTemplates = pkgs.runCommand "maynardchess-mailman-templates" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    python3 ${clubTheme}/build-templates.py \
      ${config.services.mailman.packageSet.postorius} \
      ${config.services.mailman.packageSet.hyperkitty} \
      ${clubTheme}/templates \
      $out \
      ${clubCssVersion}
  '';

  dkimDns = pkgs.writeShellApplication {
    name = "mailman-dkim-dns";
    runtimeInputs = [
      pkgs.openssl
      pkgs.coreutils
    ];
    text = ''
      key="${dkimDir}/${dkimSelector}.private"
      if [ ! -r "$key" ]; then
        echo "mailman-dkim-dns: $key not readable (run as root after opendkim has started)" >&2
        exit 1
      fi
      p=$(openssl rsa -in "$key" -pubout -outform DER 2>/dev/null | openssl base64 -A)
      bits=$(openssl rsa -in "$key" -noout -text 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit.*/\1/p' | head -n1)
      echo "# ${dkimSelector}._domainkey.${listDomain} (RSA $bits-bit)"
      echo '${dkimSelector}._domainkey.${listDomain}. IN TXT "v=DKIM1; k=rsa; p='"$p"'"'
      echo "# Cloudflare: type TXT, name ${dkimSelector}._domainkey, content:"
      echo "v=DKIM1; k=rsa; p=$p"
    '';
  };
in
{
  imports = lib.optional sesRelayEnabled {
    services.postfix.settings.main = {
      # Envelope sender for list mail is maynard-chess-bounces@maynardchess.club (VERP), which
      # matches @maynardchess.club so it relays via SES, and bounces return to that address which
      # transport_maps delivers to Mailman LMTP; a custom MAIL FROM domain must therefore stay a
      # subdomain that does not interfere, or be omitted.
      sender_dependent_relayhost_maps = [ "texthash:${sesSenderRelay}" ];
      smtp_sender_dependent_authentication = true;
      smtp_sasl_auth_enable = true;
      smtp_sasl_password_maps = [ "texthash:/run/postfix-ses/sasl_passwd" ];
      # Allow SES LOGIN/PLAIN only after the server certificate has been verified.
      smtp_sasl_tls_verified_security_options = "noanonymous";
      smtp_tls_policy_maps = [ "texthash:${sesTlsPolicy}" ];
    };

    # Generate /run/postfix-ses/sasl_passwd (root:postfix 0640) at runtime from /etc/credstore/ses-smtp
    # (root 0600, placed by hand, never in git or the Nix store). Kept outside /var/lib/postfix/conf,
    # which postfix-setup wipes and recreates, and generated before postfix starts. If sesRelayEnabled is true and the credential file is missing, ConditionPathExists
    # skips this unit cleanly and /run/postfix-ses/sasl_passwd remains absent (Postfix starts and
    # outbound SES delivery defers until credentials are placed and this unit runs).
    systemd.services.postfix-ses-sasl = {
      description = "Generate Postfix SES SASL password map from ${sesSmtpCreds}";
      after = [ "postfix-setup.service" ];
      requires = [ "postfix-setup.service" ];
      before = [ "postfix.service" ];
      requiredBy = [ "postfix.service" ];
      unitConfig.ConditionPathExists = sesSmtpCreds;
      path = [ pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        RuntimeDirectory = "postfix-ses";
        RuntimeDirectoryMode = "0750";
        Group = "postfix";
      };
      script = ''
        set -euo pipefail
        umask 027
        line1=""
        line2=""
        {
          IFS= read -r line1 || true
          IFS= read -r line2 || true
        } < ${sesSmtpCreds}
        line1=$(printf '%s' "$line1" | tr -d '\r')
        line2=$(printf '%s' "$line2" | tr -d '\r')
        if [ -n "$line2" ]; then
          creds="$line1:$line2"
        else
          creds="$line1"
        fi
        case "$creds" in
          ?*:*?) ;;
          *)
            echo "postfix-ses-sasl: ${sesSmtpCreds} must be 'user:pass' or username on line 1 and password on line 2" >&2
            exit 1
            ;;
        esac
        tmp=$(mktemp /run/postfix-ses/.sasl_passwd.XXXXXX)
        printf '@%s %s\n' '${listDomain}' "$creds" > "$tmp"
        chown root:postfix "$tmp"
        chmod 0640 "$tmp"
        mv -f "$tmp" /run/postfix-ses/sasl_passwd
      '';
    };
  };

  services.postfix = {
    enable = true;
    settings.main = {
      myhostname = mailHost;
      mydomain = "maynardchess.club";
      # Only local system mail is delivered locally; list mail goes to Mailman through relay_domains.
      mydestination = [
        "$myhostname"
        "localhost.$mydomain"
        "localhost"
      ];
      inet_interfaces = "all";
      # Required by the Mailman module (nixpkgs nixos/modules/services/mail/mailman.nix assertions).
      relay_domains = [ "hash:/var/lib/mailman/data/postfix_domains" ];
      transport_maps = [ "hash:/var/lib/mailman/data/postfix_lmtp" ];
      local_recipient_maps = [
        "hash:/var/lib/mailman/data/postfix_lmtp"
        "proxy:unix:passwd.byname"
        "$alias_maps"
      ];
      virtual_alias_maps = [ "pcre:${virtualCatchall}" ];
      # Inbound STARTTLS (opportunistic) with the host-generated self-signed certificate.
      smtpd_tls_chain_files = [
        "${tlsDir}/mail.key"
        "${tlsDir}/mail.crt"
      ];
      smtpd_tls_security_level = "may";
      smtpd_tls_loglevel = 1;
      # Local DKIM signing of outbound and locally generated mail, only when not using SES.
      smtpd_milters = lib.optional (!sesRelayEnabled) "inet:127.0.0.1:${toString milterPort}";
      non_smtpd_milters = lib.optional (!sesRelayEnabled) "inet:127.0.0.1:${toString milterPort}";
      milter_default_action = "accept";
      # Conservative outbound pacing for the ~121-member Mailman list to avoid Gmail/Yahoo
      # throttling; prefer IPv4 for outbound delivery.
      smtp_destination_rate_delay = "15s";
      smtp_destination_concurrency_limit = 1;
      smtp_destination_recipient_limit = 5;
      smtp_address_preference = "ipv4";
      initial_destination_concurrency = 1;
      default_destination_concurrency_failed_cohort_limit = 3;
      minimal_backoff_time = "600s";
      maximal_backoff_time = "3600s";
    };
  };

  systemd.services.postfix-tls-cert = {
    description = "Generate the self-signed STARTTLS certificate for ${mailHost}";
    before = [
      "postfix-setup.service"
      "postfix.service"
    ];
    requiredBy = [ "postfix-setup.service" ];
    path = [ pkgs.openssl ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      install -d -m 0750 -o root -g postfix ${tlsDir}
      if [ ! -s ${tlsDir}/mail.key ] || [ ! -s ${tlsDir}/mail.crt ]; then
        umask 027
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -subj "/CN=${mailHost}" -addext "subjectAltName=DNS:${mailHost}" \
          -keyout ${tlsDir}/mail.key -out ${tlsDir}/mail.crt
      fi
      chown root:postfix ${tlsDir}/mail.key ${tlsDir}/mail.crt
      chmod 0640 ${tlsDir}/mail.key
      chmod 0644 ${tlsDir}/mail.crt
    '';
  };

  services.opendkim = {
    enable = !sesRelayEnabled;
    selector = dkimSelector;
    domains = "csl:${listDomain}";
    keyPath = dkimDir;
    socket = "inet:${toString milterPort}@127.0.0.1";
    settings = {
      Mode = "s";
      Canonicalization = "relaxed/simple";
      OversignHeaders = "From";
      # Log signing results and reasons to the journal.
      Syslog = "yes";
      SyslogSuccess = "yes";
      LogWhy = "yes";
    };
  };

  # OpenDKIM's own preStart generates a 1024-bit key; create a 2048-bit key first so it keeps ours.
  systemd.services.opendkim-key-2048 = lib.mkIf (!sesRelayEnabled) {
    description = "Generate the RSA 2048-bit DKIM key for ${listDomain}";
    before = [ "opendkim.service" ];
    requiredBy = [ "opendkim.service" ];
    path = [
      pkgs.opendkim
      pkgs.openssl
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      install -d -m 0700 -o opendkim -g opendkim ${dkimDir}
      if [ ! -s ${dkimDir}/${dkimSelector}.private ]; then
        ( cd ${dkimDir} && umask 077 && opendkim-genkey --bits=2048 -s ${dkimSelector} -d ${listDomain} )
        chown opendkim:opendkim ${dkimDir}/${dkimSelector}.private ${dkimDir}/${dkimSelector}.txt
      fi
    '';
  };

  services.mailman = {
    enable = true;
    siteOwner = "djbclark@gmail.com";
    webHosts = [
      mailWebHost
      forumsWebHost
    ];
    serve.enable = true;
    hyperkitty.enable = true;
    webSettings = {
      # cloudflared -> loopback nginx is plain HTTP; trust the tunnel's forwarded scheme so Django
      # builds https:// links and accepts the https origin on form posts.
      SECURE_PROXY_SSL_HEADER = [
        "HTTP_X_FORWARDED_PROTO"
        "https"
      ];
      CSRF_TRUSTED_ORIGINS = [
        "https://${mailWebHost}"
        "https://${forumsWebHost}"
      ];
      ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https";
      STATICFILES_DIRS = [ "${clubTheme}/static" ];
      DEFAULT_FROM_EMAIL = "noreply@${listDomain}";
    };
  };

  # mail.maynardchess.club: landing page at /, Mailman web UI under /mailman/.
  services.nginx.virtualHosts.${mailWebHost}.locations = {
    "= /" = {
      root = landingPage;
      extraConfig = "try_files /index.html =404;";
    };
    # Everything else outside /mailman/ and /static/ goes back to the landing page.
    "/" = {
      uwsgiPass = lib.mkForce null;
      return = "302 /";
    };
    "= /mailman" = {
      return = "301 /mailman/";
    };
    # COD-136: the bare /mailman/ and the list index send signed-out visitors to
    # "There are currently no mailing lists." Send them to the club list instead.
    # Exact matches win over the /mailman/ prefix, so every other Mailman path is unchanged.
    "= /mailman/" = {
      return = "302 /mailman/postorius/lists/maynard-chess.maynardchess.club/";
    };
    "= /mailman/mailman3/lists/" = {
      return = "302 /mailman/postorius/lists/maynard-chess.maynardchess.club/";
    };
    "= /mailman/mailman3/lists" = {
      return = "302 /mailman/postorius/lists/maynard-chess.maynardchess.club/";
    };
    "/mailman/" = {
      uwsgiPass = uwsgiSocket;
      # A location that sets any uwsgi_param drops the http-level uwsgi_params (REQUEST_METHOD,
      # PATH_INFO, ...), so include them again here.
      extraConfig = ''
        include ${pkgs.nginx}/conf/uwsgi_params;
        rewrite ^/mailman(/.*)$ $1 break;
        uwsgi_param SCRIPT_NAME /mailman;
        uwsgi_param HTTP_X_FORWARDED_PROTO https;
      '';
    };
    # Django's STATIC_URL is /static/ on both hosts (not prefixed by SCRIPT_NAME).
    "/static/".alias = "/var/lib/mailman-web-static/";
    # Harmless alias in case a page ever refers to static files under the prefix.
    "/mailman/static/".alias = "/var/lib/mailman-web-static/";
  };

  # forums.maynardchess.club: HyperKitty forum interface; / goes to /archives/.
  services.nginx.virtualHosts.${forumsWebHost}.locations = {
    "= /" = {
      return = "302 /archives/";
    };
    # COD-136: "Manage lists" in the forum navbar opens the empty list index.
    "= /mailman3/lists/" = {
      return = "302 /postorius/lists/maynard-chess.maynardchess.club/";
    };
    "= /mailman3/lists" = {
      return = "302 /postorius/lists/maynard-chess.maynardchess.club/";
    };
    # Same uwsgi_params re-include as above (location-level uwsgi_param drops inherited ones).
    "/".extraConfig = ''
      include ${pkgs.nginx}/conf/uwsgi_params;
      uwsgi_param HTTP_X_FORWARDED_PROTO https;
    '';
  };

  # Keep Django's Site (used for absolute archive links in mail) on the forums host, and map the
  # lists.maynardchess.club mail domain to it. Idempotent.
  systemd.services.mailman-web-site = {
    description = "Point the mailman-web Django Site at ${forumsWebHost}";
    after = [ "mailman-web-setup.service" ];
    requires = [ "mailman-web-setup.service" ];
    before = [
      "mailman-uwsgi.service"
      "hyperkitty.service"
    ];
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      User = config.services.mailman.webUser;
      Group = "mailman";
      WorkingDirectory = "/var/lib/mailman-web";
    };
    path = [
      (config.services.mailman.packageSet.buildEnvs { withHyperkitty = true; }).webEnv
      pkgs.coreutils
    ];
    script = ''
      mailman-web shell -c '
      from django.contrib.sites.models import Site
      from django_mailman3.models import MailDomain
      site, _ = Site.objects.update_or_create(id=1, defaults={"domain": "${forumsWebHost}", "name": "Maynard Chess forums"})
      MailDomain.objects.update_or_create(mail_domain="${listDomain}", defaults={"site": site})
      print("site", site.domain)
      '
    '';
  };

  # Loopback only: never bind nginx on public or tailnet addresses (public 443 is ade-nats-cloud).
  services.nginx = {
    defaultListenAddresses = [
      "127.0.0.1"
      "[::1]"
    ];
    defaultHTTPListenPort = webPort;
    # nginx listens on 8088 behind the tunnel; keep its own redirects (e.g. /mailman -> /mailman/)
    # relative so they never expose :8088 or http:// to browsers.
    appendHttpConfig = ''
      absolute_redirect off;
    '';
  };

  systemd.services.cloudflared-mailman = {
    description = "Cloudflare Tunnel for https://${mailWebHost} and https://${forumsWebHost} -> 127.0.0.1:${toString webPort}";
    after = [
      "network-online.target"
      "nginx.service"
    ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = tunnelToken;
    restartIfChanged = true;
    # Restart after systemd reloads so the credential path unit cannot start the old unit.
    stopIfChanged = false;
    serviceConfig = {
      LoadCredential = [ "tunnel-token:${tunnelToken}" ];
      ExecStart = "${pkgs.cloudflared}/bin/cloudflared tunnel --no-autoupdate run --token-file %d/tunnel-token";
      Restart = "on-failure";
      RestartSec = "10s";
      DynamicUser = true;
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
    };
  };
  # Start the tunnel as soon as the token file is placed (no reboot needed).
  systemd.paths.cloudflared-mailman = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = tunnelToken;
  };

  networking.firewall.allowedTCPPorts = [ 25 ];

  # Install the club's confirmation email template on every boot and configuration change.
  # Mailman reads this file from its mutable template directory.
  systemd.services.mailman-club-confirmation = {
    description = "Install the Maynard Chess subscription confirmation email";
    after = [ "local-fs.target" ];
    before = [ "mailman.service" ];
    wantedBy = [
      "multi-user.target"
      "mailman.service"
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      User = "mailman";
      Group = "mailman";
      UMask = "0027";
      ExecStop = "${pkgs.coreutils}/bin/rm -f /var/lib/mailman/templates/lists/maynard-chess.${listDomain}/en/list:user:action:subscribe.txt";
    };
    path = [ pkgs.coreutils ];
    script = ''
      dir=/var/lib/mailman/templates/lists/maynard-chess.${listDomain}/en
      mkdir -p "$dir"
      install -m 0640 \
        ${clubTheme}/confirmation-subscribe.txt \
        "$dir/.list-user-action-subscribe.tmp"
      mv -f "$dir/.list-user-action-subscribe.tmp" "$dir/list:user:action:subscribe.txt"
    '';
  };

  # Add the club templates ahead of the application templates while retaining
  # mailman-web's default template loaders and context processors across upgrades.
  environment.etc."mailman3/settings.py".text = lib.mkAfter ''
    TEMPLATES[0]["DIRS"] = ["${clubTemplates}", *TEMPLATES[0].get("DIRS", [])]

    # Forum display: reflow plain-text paragraphs and remember format=flowed
    # separately from the archived messages.
    import sys as _mc_sys
    _mc_sys.path.insert(0, "${clubTemplates}")
    TEMPLATES[0] = dict(TEMPLATES[0])
    TEMPLATES[0]["OPTIONS"] = dict(TEMPLATES[0].get("OPTIONS", {}))
    TEMPLATES[0]["OPTIONS"]["libraries"] = {
        **TEMPLATES[0]["OPTIONS"].get("libraries", {}),
        "maynardchess_reflow": "maynardchess_reflow",
        "maynardchess_attachments": "maynardchess_attachments",
    }
    MIDDLEWARE = [
        *MIDDLEWARE,
        "maynardchess_reflow.ReflowMetadataMiddleware",
        "maynardchess_attachments.AttachmentResponseMiddleware",
        # /latest Download button: cover the whole current month (COD-136).
        "maynardchess_latest_export.LatestExportMonthMiddleware",
    ]

    # Google sign-in for the Maynard Chess list (Daniel, 2026-12-31): the two-click
    # "Join with Google" flow. Only Google is enabled. The OAuth client ID and secret are
    # read at startup from ${googleOAuthRuntime}, a copy of the root-only credstore file
    # ${googleOAuthCredstore} made by mailman-google-oauth.service, so they never enter git
    # or the Nix store. Until that file exists, Google stays disabled and the site is unchanged.
    SOCIALACCOUNT_LOGIN_ON_GET = True
    _mc_google_oauth = "${googleOAuthRuntime}"
    if os.path.exists(_mc_google_oauth):
        import json as _mc_json
        with open(_mc_google_oauth) as _mc_f:
            _mc_google = _mc_json.load(_mc_f)
        _mc_google = _mc_google.get("web", _mc_google.get("installed", _mc_google))
        if _mc_google.get("client_id") and _mc_google.get("client_secret"):
            if "allauth.socialaccount.providers.google" not in INSTALLED_APPS:
                INSTALLED_APPS = list(INSTALLED_APPS) + ["allauth.socialaccount.providers.google"]
            SOCIALACCOUNT_PROVIDERS = dict(SOCIALACCOUNT_PROVIDERS)
            SOCIALACCOUNT_PROVIDERS["google"] = dict(
                SOCIALACCOUNT_PROVIDERS.get("google", {}),
                SCOPE=["email", "profile"],
                AUTH_PARAMS={"access_type": "online"},
                APPS=[{
                    "client_id": _mc_google["client_id"],
                    "secret": _mc_google["client_secret"],
                    "key": "",
                }],
            )
        del _mc_google, _mc_f

    # Microsoft and Yahoo sign-in for the Maynard Chess list (Daniel, 2026-12-31).
    # Each provider is enabled only when its runtime credential file exists and
    # holds a client_id and client_secret, so the site is unchanged until the
    # OAuth apps are registered and the files are placed.
    # Email verification differs by provider:
    # - Yahoo returns the OIDC email_verified claim, and allauth's Yahoo provider
    #   marks the email verified only when that claim is true.
    # - Microsoft Graph returns mail/userPrincipalName with no verification
    #   signal, and the mail attribute can be set by a tenant admin (nOAuth,
    #   CVE-2023-36871). Microsoft emails are therefore left unverified
    #   (VERIFIED_EMAIL stays false): no auto-link, and the normal confirm-by-email
    #   flow applies before the address is attached to the core member.
    _mc_extra_oauth = [
        ("microsoft", "${microsoftOAuthRuntime}", ["User.Read"], {"TENANT": "consumers"}),
        ("yahoo", "${yahooOAuthRuntime}", ["openid", "profile", "email"], {}),
    ]
    for _mc_name, _mc_path, _mc_scope, _mc_extra in _mc_extra_oauth:
        if not os.path.exists(_mc_path):
            continue
        import json as _mc_json2
        try:
            with open(_mc_path) as _mc_f2:
                _mc_cred = _mc_json2.load(_mc_f2)
        except (OSError, ValueError):
            continue
        # A JSON file of the wrong shape (null, a list, or {"web": null}) must
        # leave only this provider disabled, not stop the settings from loading.
        if not isinstance(_mc_cred, dict):
            continue
        _mc_cred = _mc_cred.get("web", _mc_cred.get("installed", _mc_cred))
        if not isinstance(_mc_cred, dict):
            continue
        if _mc_cred.get("client_id") and _mc_cred.get("client_secret"):
            _mc_app_name = "allauth.socialaccount.providers." + _mc_name
            if _mc_app_name not in INSTALLED_APPS:
                INSTALLED_APPS = list(INSTALLED_APPS) + [_mc_app_name]
            SOCIALACCOUNT_PROVIDERS = dict(SOCIALACCOUNT_PROVIDERS)
            SOCIALACCOUNT_PROVIDERS[_mc_name] = dict(
                SOCIALACCOUNT_PROVIDERS.get(_mc_name, {}),
                SCOPE=_mc_scope,
                APPS=[{
                    "client_id": _mc_cred["client_id"],
                    "secret": _mc_cred["client_secret"],
                    "key": "",
                }],
                **_mc_extra
            )
    del _mc_extra_oauth

    # Link social sign-in to existing accounts by provider-verified email
    # (Daniel, 2026-12-31). Existing list members who never had a web account
    # already get a new web account whose verified address django_mailman3
    # attaches to their existing core address and membership. These settings
    # cover someone who already has a web account (for example a password
    # account) and later signs in with Google, or later Microsoft or Yahoo,
    # using the same address: allauth logs them into that account and connects
    # the social account, instead of stopping at the email-conflict page.
    # allauth only matches emails the provider reports as verified.
    SOCIALACCOUNT_EMAIL_AUTHENTICATION = True
    SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = True
    # allauth also matches addresses the local account never confirmed. The
    # adapter removes such a claim from an account verified under another
    # address, so the address owner gets their own account instead of it.
    SOCIALACCOUNT_ADAPTER = "maynardchess_social_adapter.SocialAccountAdapter"

    # If that existing web account never confirmed its email, allauth connects
    # the social account but then stops at the confirmation page, because the
    # local email is still unverified. The provider has verified the same
    # address, so if the account has no verified address at all,
    # maynardchess_social marks it verified, drops any unconfirmed local password
    # and removes the social accounts attached before (a Microsoft sign-up saves
    # its SocialAccount before the address is confirmed).
    _mc_sys.path.insert(0, "${./mailman/social-login}")
    import maynardchess_social as _mc_social
    _mc_social.connect()
    # Record those removals (ids only) using whichever of these handlers the
    # effective Mailman settings define (NixOS removes the "file" handler).
    _mc_log_handlers = [
        h for h in ("console", "file") if h in LOGGING.get("handlers", {})
    ]
    if not _mc_log_handlers:
        LOGGING = dict(LOGGING)
        LOGGING["handlers"] = dict(LOGGING.get("handlers", {}))
        LOGGING["handlers"]["maynardchess_social_console"] = {
            "class": "logging.StreamHandler",
        }
        _mc_log_handlers = ["maynardchess_social_console"]
    LOGGING["loggers"]["maynardchess_social"] = {
        "handlers": _mc_log_handlers,
        "level": "INFO",
        "propagate": False,
    }
  '';

  # Copy the Google OAuth client from credstore into a mailman-web-readable file before
  # mailman-web starts. Skipped while the credstore file is absent.
  systemd.services.mailman-google-oauth = {
    description = "Install the Google OAuth client for Mailman web social login";
    before = [
      "mailman-web-setup.service"
      "mailman-uwsgi.service"
      "hyperkitty.service"
    ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = googleOAuthCredstore;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    path = [ pkgs.coreutils ];
    script = ''
      install -m 0600 -o ${config.services.mailman.webUser} -g mailman \
        ${googleOAuthCredstore} ${googleOAuthRuntime}
    '';
  };

  # Copy the Microsoft and Yahoo OAuth clients from credstore into
  # mailman-web-readable files before mailman-web starts. Each is skipped while
  # its credstore file is absent.
  systemd.services.mailman-microsoft-oauth = {
    description = "Install the Microsoft OAuth client for Mailman web social login";
    before = [
      "mailman-web-setup.service"
      "mailman-uwsgi.service"
      "hyperkitty.service"
    ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = microsoftOAuthCredstore;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    path = [ pkgs.coreutils ];
    script = ''
      install -m 0600 -o ${config.services.mailman.webUser} -g mailman \
        ${microsoftOAuthCredstore} ${microsoftOAuthRuntime}
    '';
  };

  systemd.services.mailman-yahoo-oauth = {
    description = "Install the Yahoo OAuth client for Mailman web social login";
    before = [
      "mailman-web-setup.service"
      "mailman-uwsgi.service"
      "hyperkitty.service"
    ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = yahooOAuthCredstore;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    path = [ pkgs.coreutils ];
    script = ''
      install -m 0600 -o ${config.services.mailman.webUser} -g mailman \
        ${yahooOAuthCredstore} ${yahooOAuthRuntime}
    '';
  };

  environment.systemPackages = [
    dkimDns
    pkgs.opendkim
  ];
}
