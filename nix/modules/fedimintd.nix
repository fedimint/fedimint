{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    concatLists
    filterAttrs
    mapAttrs'
    mapAttrsToList
    mkEnableOption
    mkIf
    mkOption
    mkPackageOption
    nameValuePair
    types
    ;

  nginxVhostOptions =
    (import "${pkgs.path}/nixos/modules/services/web-servers/nginx/vhost-options.nix" {
      inherit config lib pkgs;
    }).options;
  nginxCertificateOptions = [
    "sslCertificate"
    "sslCertificateKey"
  ];

  fedimintdOpts =
    {
      config,
      lib,
      name,
      ...
    }:
    {
      options = {
        enable = mkEnableOption "fedimintd";

        package = mkPackageOption pkgs "fedimint" { };

        passwordUi = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Password for the guardian admin UI login form. Falls back to password.private file in data dir if not set, then to passwordless mode.";
          example = "my-secure-password";
        };

        passwordApi = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Password for authenticating admin RPCs on the public API (WS/iroh). Never falls back to disk: when unset, admin RPCs return 401 unconditionally.";
          example = "my-secure-password";
        };

        environment = mkOption {
          type = types.attrsOf types.str;
          description = "Extra Environment variables to pass to the fedimintd.";
          default = {
            RUST_BACKTRACE = "1";
            RUST_LIB_BACKTRACE = "0";
          };
          example = {
            RUST_LOG = "info,fm=debug";
            RUST_BACKTRACE = "1";
            RUST_LIB_BACKTRACE = "0";
          };
        };

        p2p = {
          openFirewall = mkOption {
            type = types.bool;
            default = true;
            description = "Opens port in firewall for fedimintd's p2p port (both TCP and UDP)";
          };
          port = mkOption {
            type = types.port;
            default = 8173;
            description = "Port to bind on for p2p connections from peers (both TCP and UDP)";
          };
          bind = mkOption {
            type = types.str;
            default = "0.0.0.0";
            description = "Address to bind on for p2p connections from peers (both TCP and UDP)";
          };
          url = mkOption {
            type = types.nullOr types.str;
            example = "fedimint://p2p.myfedimint.com:8173";
            description = ''
              Public address for p2p connections from peers (if TCP is used)
            '';
          };
        };
        api_ws = {
          openFirewall = mkOption {
            type = types.bool;
            default = false;
            description = "Opens TCP port in firewall for fedimintd's Websocket API";
          };
          port = mkOption {
            type = types.port;
            default = 8174;
            description = "TCP Port to bind on for API connections relayed by the reverse proxy/tls terminator.";
          };
          bind = mkOption {
            type = types.str;
            default = "127.0.0.1";
            description = "Address to bind on for API connections relied by the reverse proxy/tls terminator.";
          };
          url = mkOption {
            type = types.nullOr types.str;
            description = ''
              Public URL of the API address of the reverse proxy/tls terminator. Usually starting with `wss://`.
            '';
          };
        };
        api_iroh = {
          openFirewall = mkOption {
            type = types.bool;
            default = true;
            description = "Opens UDP port in firewall for fedimintd's API Iroh endpoint";
          };
          port = mkOption {
            type = types.port;
            default = 8174;
            description = "UDP Port to bind Iroh endpoint for API connections";
          };
          bind = mkOption {
            type = types.str;
            default = "0.0.0.0";
            description = "Address to bind on for Iroh endpoint for API connections";
          };
        };
        # The transitional Iroh API listener serves the separate Iroh API
        # identity that fedimintd 0.12.0 through 0.13.0 advertised to clients,
        # and always runs until a later release removes it.
        api_iroh_next = {
          enable = mkOption {
            type = types.nullOr types.bool;
            default = null;
            visible = false;
            description = ''
              Deprecated: current fedimintd releases ignore it and always run
              the transitional Iroh API listener. When set, it is still passed
              on as FM_IROH_NEXT_ENABLE so that an older pinned `package`
              keeps behaving as configured.
            '';
          };
          openFirewall = mkOption {
            type = types.bool;
            default = true;
            description = ''
              Opens the UDP port for fedimintd's transitional Iroh API
              endpoint. While the deprecated `enable` is set to false the port
              stays closed, as it was before; to keep it closed after removing
              `enable`, set this to false.
            '';
          };
          port = mkOption {
            type = types.port;
            default = 8184;
            description = "UDP port to bind the transitional Iroh API endpoint";
          };
          bind = mkOption {
            type = types.str;
            default = "0.0.0.0";
            description = "Address to bind the transitional Iroh API endpoint";
          };
        };
        ui = {
          openFirewall = mkOption {
            type = types.bool;
            default = false;
            description = "Opens TCP port in firewall for built-in UI";
          };
          port = mkOption {
            type = types.port;
            default = 8175;
            description = "TCP Port to bind on for UI connections";
          };
          bind = mkOption {
            type = types.str;
            default = "127.0.0.1";
            description = "Address to bind on for UI connections";
          };
        };
        bitcoin = {
          network = mkOption {
            type = types.str;
            default = "signet";
            example = "bitcoin";
            description = "Bitcoin network to participate in.";
          };

          bitcoindUrl = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "http://127.0.0.1:38332";
            description = ''
              Bitcoind RPC URL. With esploraUrl also configured, reads prefer
              bitcoind and retry individual failures on Esplora. Block counts
              use Esplora while bitcoind reports initial block download.
              Broadcast is bitcoind-first, not simultaneous.
            '';
          };

          bitcoindUser = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "bitcoin";
            description = "Bitcoind RPC user";
          };

          bitcoindPassword = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "Bitcoind RPC password";
          };

          bitcoindSecretFile = mkOption {
            type = types.nullOr types.path;
            default = null;
            description = ''
              If set the URL specified in `bitcoin.bitcoindUrl` will get the content of
              this file added as an URL password, so `http://user@example.com` will turn
              into `http://user:SOMESECRET@example.com`.

              Example:

              `/etc/nix-bitcoin-secrets/bitcoin-rpcpassword-public` (for nix-bitcoin default)
            '';
          };

          esploraUrl = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "https://mempool.space/signet/api";
            description = ''
              Trusted Esplora HTTP base URL. Esplora is trusted for chain
              selection and can bootstrap while bitcoind is offline. In hybrid
              mode construction does not probe or compare endpoint chain
              identities; both backends must be trusted to serve the intended
              chain. Transactions go to Esplora only after a primary broadcast
              error. Public services can correlate guardian queries and see
              fallback transactions.
            '';
          };

        };

        consensus.finalityDelay = mkOption {
          type = types.ints.unsigned;
          default = 10;
          description = "Consensus peg-in finality delay.";
        };

        dataDir = mkOption {
          type = types.path;
          default = "/var/lib/fedimintd-${name}/";
          readOnly = true;
          description = ''
            Path to the data dir fedimintd will use to store its data.
            Note that due to using the DynamicUser feature of systemd, this value should not be changed
            and is set to be read only.
          '';
        };

        nginx = {
          enable = mkOption {
            type = types.bool;
            default = false;
            description = ''
              Whether to configure nginx for fedimintd
            '';
          };
          fqdn = mkOption {
            type = types.str;
            example = "api.myfedimint.com";
            description = "Public domain of the API address of the reverse proxy/tls terminator.";
          };
          path_ui = mkOption {
            type = types.str;
            example = "/";
            default = "/";
            description = "Path to host the built-in UI on and forward to the daemon's api port";
          };
          path_ws = mkOption {
            type = types.str;
            example = "/";
            default = "/ws/";
            description = "Path to host the API on and forward to the daemon's api port";
          };
          config = mkOption {
            type = types.submodule {
              options =
                nginxVhostOptions
                // lib.genAttrs nginxCertificateOptions (
                  name:
                  # nginx can supply these from ACME; they're optional in our overrides.
                  nginxVhostOptions.${name}
                  // {
                    type = types.nullOr nginxVhostOptions.${name}.type;
                    default = null;
                  }
                );
            };
            default = { };
            description = "Overrides to the nginx vhost section for api";
          };
        };
      };
    };
in
{
  options = {
    services.fedimintd = mkOption {
      type = types.attrsOf (types.submodule fedimintdOpts);
      default = { };
      description = "Specification of one or more fedimintd instances.";
    };
  };

  config =
    let
      eachFedimintd = filterAttrs (fedimintdName: cfg: cfg.enable) config.services.fedimintd;
      eachFedimintdNginx = filterAttrs (fedimintdName: cfg: cfg.nginx.enable) eachFedimintd;
    in
    mkIf (eachFedimintd != { }) {

      warnings = lib.concatLists (
        lib.mapAttrsToList (
          fedimintdName: cfg:
          lib.optional (cfg.api_iroh_next.enable != null)
            "services.fedimintd.${fedimintdName}.api_iroh_next.enable is deprecated: the transitional Iroh API listener always runs. Remove the setting, and set api_iroh_next.openFirewall = false to keep its port closed."
        ) eachFedimintd
      );

      assertions = [
        {
          assertion = lib.all (cfg: (cfg.bitcoin.bitcoindUrl != null || cfg.bitcoin.esploraUrl != null)) (
            lib.mapAttrsToList (name: cfg: cfg) eachFedimintd
          );
          message = "Either bitcoindUrl or esploraUrl must be set for each fedimintd instance";
        }
      ];

      networking.firewall.allowedTCPPorts = concatLists (
        mapAttrsToList (
          fedimintdName: cfg:
          (
            lib.optional cfg.api_ws.openFirewall cfg.api_ws.port
            ++ lib.optional cfg.p2p.openFirewall cfg.p2p.port
            ++ lib.optional cfg.ui.openFirewall cfg.ui.port
          )
        ) eachFedimintd
      );

      networking.firewall.allowedUDPPorts = concatLists (
        mapAttrsToList (
          fedimintdName: cfg:
          (
            lib.optional cfg.api_iroh.openFirewall cfg.api_iroh.port
            # Keep the firewall decision of configurations that turned the
            # listener off with the deprecated option.
            ++ lib.optional (
              cfg.api_iroh_next.openFirewall && cfg.api_iroh_next.enable != false
            ) cfg.api_iroh_next.port
            ++ lib.optional cfg.p2p.openFirewall cfg.p2p.port
          )
        ) eachFedimintd
      );

      systemd.services = mapAttrs' (
        fedimintdName: cfg:
        (nameValuePair "fedimintd-${fedimintdName}" (
          let
            startScript = pkgs.writeShellScriptBin "fedimintd" ''
              exec ${cfg.package}/bin/fedimintd
            '';
          in
          {
            description = "Fedimint Server";
            documentation = [ "https://github.com/fedimint/fedimint/" ];
            wantedBy = [ "multi-user.target" ];
            environment = lib.mkMerge [
              {
                FM_PASSWORD_UI = lib.mkIf (cfg.passwordUi != null) cfg.passwordUi;
                FM_PASSWORD_API = lib.mkIf (cfg.passwordApi != null) cfg.passwordApi;
                FM_BIND_P2P = "${cfg.p2p.bind}:${toString cfg.p2p.port}";
                FM_BIND_API_WS = "${cfg.api_ws.bind}:${toString cfg.api_ws.port}";
                FM_BIND_API_IROH = "${cfg.api_iroh.bind}:${toString cfg.api_iroh.port}";
                FM_BIND_UI = "${cfg.ui.bind}:${toString cfg.ui.port}";
                FM_DATA_DIR = cfg.dataDir;
                FM_BITCOIN_NETWORK = cfg.bitcoin.network;
              }

              (filterAttrs (_: value: value != null) {
                FM_BITCOIND_URL = cfg.bitcoin.bitcoindUrl;
                FM_ESPLORA_URL = cfg.bitcoin.esploraUrl;
                FM_BITCOIND_URL_PASSWORD_FILE = cfg.bitcoin.bitcoindSecretFile;
                FM_BITCOIND_USERNAME = cfg.bitcoin.bitcoindUser;
                FM_BITCOIND_PASSWORD = cfg.bitcoin.bitcoindPassword;
              })

              (lib.optionalAttrs (cfg.p2p.url != null) {
                FM_P2P_URL = cfg.p2p.url;
              })

              (lib.optionalAttrs (cfg.api_ws.url != null) {
                FM_API_URL = cfg.api_ws.url;
              })

              {
                FM_BIND_API_NEXT = "${cfg.api_iroh_next.bind}:${toString cfg.api_iroh_next.port}";
              }

              # Older daemons read this; current ones ignore it with a warning.
              (lib.optionalAttrs (cfg.api_iroh_next.enable != null) {
                FM_IROH_NEXT_ENABLE = lib.boolToString cfg.api_iroh_next.enable;
              })

              cfg.environment
            ];
            serviceConfig = {
              DynamicUser = true;

              StateDirectory = "fedimintd-${fedimintdName}";
              StateDirectoryMode = "0700";
              ExecStart = "${startScript}/bin/fedimintd";

              Restart = "always";
              RestartSec = 10;
              StartLimitBurst = 5;
              UMask = "007";
              LimitNOFILE = "100000";

              LockPersonality = true;
              MemoryDenyWriteExecute = true;
              NoNewPrivileges = true;
              PrivateDevices = true;
              PrivateMounts = true;
              PrivateTmp = true;
              ProtectClock = true;
              ProtectControlGroups = true;
              ProtectHostname = true;
              ProtectKernelLogs = true;
              ProtectKernelModules = true;
              ProtectKernelTunables = true;
              ProtectSystem = "full";
              RestrictAddressFamilies = [
                "AF_INET"
                "AF_INET6"
                "AF_NETLINK"
              ];
              RestrictNamespaces = true;
              RestrictRealtime = true;
              SocketBindAllow = [
                "tcp:${builtins.toString cfg.p2p.port}"
                "udp:${builtins.toString cfg.p2p.port}"
                "tcp:${builtins.toString cfg.api_ws.port}"
                "tcp:${builtins.toString cfg.ui.port}"
                "udp:${builtins.toString cfg.api_iroh.port}"
                "udp:${builtins.toString cfg.api_iroh_next.port}"
              ];
              SystemCallArchitectures = "native";
              SystemCallFilter = [
                "@system-service"
                "~@privileged"
              ];
            };
          }
        ))
      ) eachFedimintd;

      services.nginx.virtualHosts = mapAttrs' (
        fedimintdName: cfg:
        (nameValuePair cfg.nginx.fqdn (
          lib.mkMerge [
            (lib.mapAttrsRecursive (_: lib.mkDefault) (
              filterAttrs (
                name: value: !(builtins.elem name nginxCertificateOptions) || value != null
              ) cfg.nginx.config
            ))

            {
              enableACME = true;
              forceSSL = true;
              locations.${cfg.nginx.path_ws} = {
                proxyPass = "http://127.0.0.1:${builtins.toString cfg.api_ws.port}/";
                proxyWebsockets = true;
                extraConfig = ''
                  proxy_pass_header Authorization;
                '';
              };
              locations.${cfg.nginx.path_ui} = {
                proxyPass = "http://127.0.0.1:${builtins.toString cfg.ui.port}/";
                # The recommended include sets Host to $host, which drops the port.
                recommendedProxySettings = false;
                extraConfig = ''
                  proxy_pass_header Authorization;
                  # The UI compares Origin with the browser-facing Host.
                  proxy_set_header Host $http_host;
                ''
                + lib.optionalString config.services.nginx.recommendedProxySettings ''
                  proxy_set_header X-Real-IP $remote_addr;
                  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
                  proxy_set_header X-Forwarded-Proto $scheme;
                  proxy_set_header X-Forwarded-Host $host;
                  proxy_set_header X-Forwarded-Server $hostname;
                '';
              };
            }
          ]
        ))
      ) eachFedimintdNginx;
    };

  meta.maintainers = with lib.maintainers; [ dpc ];
}
