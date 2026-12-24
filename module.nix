# NixOS module for ndi (Nix Desktop Isolation).
# Flip services.ndi.enable = false to turn everything off cleanly.
{ config, lib, pkgs, ndiPackage, waySecurePackage, ... }:

let
  cfg = config.services.ndi;
  inherit (lib) mkEnableOption mkIf mkOption types;

  user = config.users.users.${cfg.user};
  group = config.users.groups.${user.group};
  uid = user.uid;
  gid = group.gid;
  home = user.home;
  configDir = if cfg.configDir != null then cfg.configDir else "${home}/.config/ndi";
  projectsDir = if cfg.projectsDir != null then cfg.projectsDir else "${home}/projects";

  # Minimal boot policy: host is unconfined (profile 0), profile 1 enforces
  # file (minus ioctl/getattr noise) + network, and /run/ndi/ndi-daemon is the
  # fixed TOMOYO manager path so policy/daemon updates never require a reboot.
  bootPolicy = pkgs.runCommand "ndi-tomoyo-boot-policy" { } ''
    mkdir -p "$out"
    cat > "$out/profile" <<'EOF'
    PROFILE_VERSION=20150505
    0-CONFIG={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG={ mode=disabled grant_log=no reject_log=yes }
    1-CONFIG::file={ mode=enforcing grant_log=no reject_log=yes }
    1-CONFIG::file::ioctl={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::file::getattr={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::file::mount={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::file::unmount={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::file::pivot_root={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::file::chroot={ mode=disabled grant_log=no reject_log=no }
    1-CONFIG::network={ mode=enforcing grant_log=no reject_log=yes }
    EOF
    cat > "$out/exception_policy" <<'EOF'
    keep_domain any from <kernel>
    EOF
    cat > "$out/domain_policy" <<'EOF'
    <kernel>
    use_profile 0
    EOF
    cat > "$out/manager" <<'EOF'
    /run/ndi/ndi-daemon
    EOF
  '';

  tomoyoLoader = pkgs.stdenv.mkDerivation {
    pname = "ndi-tomoyo-loader";
    version = "0.1.0";
    dontUnpack = true;
    buildInputs = [ pkgs.glibc.static ];
    buildPhase = ''
      $CC -O2 -static -DTOMOYO_POLICY_DIR='"${bootPolicy}"' \
        ${./c/tomoyo-loader.c} -o ndi-tomoyo-loader
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      install -m 0755 ndi-tomoyo-loader "$out/bin/"
    '';
  };

  allPkgs =
    (config.environment.systemPackages or [ ])
    ++ (config.users.users.${cfg.user}.packages or [ ]);

  pkgManifest = pkgs.writeText "ndi-pkg-manifest.json" (builtins.toJSON (
    map (p: {
      out = toString p;
      bin = toString (lib.getBin p);
    }) (builtins.filter (p: lib.isDerivation p) allPkgs)
  ));

  excludeFile = pkgs.writeText "ndi-exclude.json" (builtins.toJSON cfg.excludeApps);
  neverWrapFile = pkgs.writeText "ndi-never-wrap.json" (builtins.toJSON cfg.neverWrapBins);
  aliasesFile = pkgs.writeText "ndi-aliases.json" (builtins.toJSON cfg.appAliases);

  guiWrappers = pkgs.runCommand "ndi-gui-wrappers" { } ''
    ${ndiPackage}/bin/ndi-wrap-gui \
      --manifest="${pkgManifest}" \
      --exclude="${excludeFile}" \
      --never-wrap="${neverWrapFile}" \
      --aliases="${aliasesFile}" \
      --ndi-app-bin="${ndiPackage}/bin/ndi-app" \
      --shell="${pkgs.runtimeShell}" \
      --out="$out"
  '';

  xdgOpen = pkgs.writeShellScriptBin "xdg-open" ''
    if [ -z "''${NDI_SCOPE:-}" ]; then
      exec ${pkgs.xdg-utils}/bin/xdg-open "$@"
    fi
    case "''${1-}" in
      --help|--manual|--version) exec ${pkgs.xdg-utils}/bin/xdg-open "$@" ;;
    esac
    exec ${ndiPackage}/bin/ndi-open "$@"
  '';

  renderPolicy = p:
    lib.concatStringsSep "\n" (
      lib.optional (p.gpu or false) "gpu"
      ++ lib.optional (p.audio or false) "audio"
      ++ lib.optional (p.camera or false) "camera"
      ++ lib.optional (p.ownBwrap or false) "own-bwrap"
      ++ lib.optional (p.internet or false) "internet"
      ++ lib.optional (p.localhost or false) "localhost"
      ++ lib.optional (p.proxyLocalhost or false) "proxy-localhost"
      ++ lib.optional ((p.agent or null) != null && p.agent != "") "agent ${p.agent}"
      ++ map (x: "ro ${x}") (p.ro or [ ])
      ++ map (x: "rw ${x}") (p.rw or [ ])
      ++ map (x: "deny ${x}") (p.deny or [ ])
      ++ map (x: "unix ${x}") (p.unix or [ ])
      ++ map (x: "dbus talk ${x}") (p.dbusTalk or [ ])
      ++ map (x: "dbus own ${x}") (p.dbusOwn or [ ])
      ++ map (x: "session-shell ${x}") (p.sessionShells or [ ])
      ++ map (x: "exact ${x}") (p.exactPaths or [ ])
      ++ map (x: "block-exec-env ${x}") (p.blockExecEnv or [ ])
      ++ map (x: "proxy ${x}") (p.proxies or [ ])
      ++ map (x: "proxy-list ${x}") (p.proxyLists or [ ])
      ++ lib.optional ((p.extraConfig or "") != "") p.extraConfig
    ) + "\n";

  programPolicySubmodule = types.submodule {
    options = {
      ro = mkOption { type = types.listOf types.str; default = [ ]; };
      rw = mkOption { type = types.listOf types.str; default = [ ]; };
      deny = mkOption { type = types.listOf types.str; default = [ ]; };
      unix = mkOption { type = types.listOf types.str; default = [ ]; };
      dbusTalk = mkOption { type = types.listOf types.str; default = [ ]; };
      dbusOwn = mkOption { type = types.listOf types.str; default = [ ]; };
      gpu = mkOption { type = types.bool; default = false; };
      camera = mkOption { type = types.bool; default = false; };
      internet = mkOption { type = types.bool; default = false; };
      localhost = mkOption { type = types.bool; default = false; };
      extraConfig = mkOption { type = types.lines; default = ""; };
    };
  };

  renderSystemdVal = v:
    if builtins.isBool v then (if v then "yes" else "no") else toString v;

  renderSystemdDropin = attrs:
    "[Service]\n"
    + lib.concatStringsSep "\n" (
      lib.mapAttrsToList (k: v: "${k}=${renderSystemdVal v}") attrs
    ) + "\n";

  allExemptTargets =
    cfg.hardenServices.exemptPrefixes
    ++ cfg.hardenServices.exemptServices
    ++ cfg.hardenServices.extraExemptServices;

  exemptResetAttrs = lib.mapAttrs (_: _: "no") cfg.hardenServices.defaults;

  isExemptService = name:
    builtins.elem name (cfg.hardenServices.exemptServices ++ cfg.hardenServices.extraExemptServices)
    || lib.any (p: lib.hasPrefix p name) cfg.hardenServices.exemptPrefixes;

  # Preserve stronger per-unit ProtectSystem / ProtectHome settings from
  # config.systemd.services so service.d/10-ndi-hardening.conf never downgrades them.
  preservedServiceDropins =
    let
      extractStronger = _name: svc:
        let
          sc = svc.serviceConfig or { };
          ps = sc.ProtectSystem or null;
          ph = sc.ProtectHome or null;
        in
        (lib.optionalAttrs (ps == "strict") { ProtectSystem = "strict"; })
        // (lib.optionalAttrs (ph == "read-only" || ph == "tmpfs") { ProtectHome = ph; });
    in
    lib.filterAttrs
      (name: attrs: attrs != { } && !(isExemptService name))
      (lib.mapAttrs extractStronger config.systemd.services);

  systemdHardeningPkg = pkgs.runCommand "ndi-systemd-hardening" { } ''
    mkdir -p "$out/etc/systemd/system/service.d"
    cat > "$out/etc/systemd/system/service.d/10-ndi-hardening.conf" <<'EOF'
    ${renderSystemdDropin cfg.hardenServices.defaults}EOF

    ${lib.concatMapStringsSep "\n" (target: ''
      mkdir -p "$out/etc/systemd/system/${target}.service.d"
      cat > "$out/etc/systemd/system/${target}.service.d/20-ndi-exempt.conf" <<'EOF'
      ${renderSystemdDropin exemptResetAttrs}EOF
    '') allExemptTargets}

    ${lib.concatStringsSep "\n" (lib.mapAttrsToList (name: attrs: ''
      mkdir -p "$out/etc/systemd/system/${name}.service.d"
      cat > "$out/etc/systemd/system/${name}.service.d/15-ndi-preserve.conf" <<'EOF'
      ${renderSystemdDropin attrs}EOF
    '') preservedServiceDropins)}

    ${lib.concatStringsSep "\n" (lib.mapAttrsToList (name: attrs: ''
      mkdir -p "$out/etc/systemd/system/${name}.service.d"
      cat > "$out/etc/systemd/system/${name}.service.d/zz-ndi-override.conf" <<'EOF'
      ${renderSystemdDropin attrs}EOF
    '') cfg.hardenServices.serviceOverrides)}
  '';
in
{
  options.services.ndi = {
    enable = mkEnableOption "ndi (Nix Desktop Isolation): TOMOYO MAC + bubblewrap GUI sandboxing + CLI project isolation";

    user = mkOption {
      type = types.str;
      description = "Primary desktop user account protected by ndi.";
    };

    configDir = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Plain-text policy directory (defaults to ~/.config/ndi).";
    };

    projectsDir = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Default directory where projects live (defaults to ~/projects).";
    };

    projectSuspendTimeout = mkOption {
      type = types.int;
      default = 60;
      description = "Idle seconds after detaching a CLI project before systemd freezes its cgroup and reclaims RAM to swap (0 disables).";
    };

    kernel = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Enable TOMOYO in the NixOS kernel with the instant-wakeup patch and minimal boot loader.";
      };
      package = mkOption {
        type = types.package;
        default = pkgs.linuxPackages_latest.kernel;
        defaultText = lib.literalExpression "pkgs.linuxPackages_latest.kernel";
        description = "Upstream kernel package to build with TOMOYO support.";
      };
    };

    autoWrapGuiApps = mkOption {
      type = types.bool;
      default = true;
      description = "Automatically wrap all GUI applications from systemPackages and user packages via /run/current-system/ndi.";
    };

    excludeApps = mkOption {
      type = types.listOf types.str;
      default = [
        "foot" "footclient" "foot-server"
        "org.freedesktop.Xwayland" "Xwayland"
        "xdg-desktop-portal-gtk"
        "gammastep" "gammastep-indicator"
        "networkmanager_dmenu" "nm-applet" "nm-connection-editor"
        "blueman-manager" "blueman-adapters"
        "nixos-manual" "arandr" "qt5ct" "qt6ct" "kvantummanager"
        "nvidia-settings" "auto-cpufreq-gtk"
      ];
      description = "GUI app names or .desktop stems to exclude from automatic ndi wrapping.";
    };

    neverWrapBins = mkOption {
      type = types.listOf types.str;
      default = [
        "env" "python" "python3" "perl" "ruby" "node" "awk" "sed"
        "sway" "swaybg" "swaybar" "swayidle" "swaylock" "swaymsg"
        "Hyprland" "hyprctl" "eww" "i3status" "fuzzel" "foot"
        "footclient" "tmux" "ndi"
        "ndi-daemon" "ndi-app" "ndi-project" "ndi-proxy" "ndi-agent"
        "ndi-broker" "ndi-open" "ndi-prompt" "ndi-wrap-gui"
        "ndi-tomoyo-exec" "ndi-pick-path"
      ];
      description = "Executable basenames that must never receive bin/ shims in /run/current-system/ndi/bin.";
    };

    appAliases = mkOption {
      type = types.attrsOf types.str;
      default = {
        pcbnew = "kicad";
        eeschema = "kicad";
        gerbview = "kicad";
        pcb_calculator = "kicad";
        bitmap2component = "kicad";
        ebook-edit = "calibre";
        ebook-viewer = "calibre";
        lrfviewer = "calibre";
      };
      description = "Map secondary suite executable/app names or .desktop stems to a shared ndi GUI app sandbox (e.g. pcbnew/eeschema -> kicad).";
    };

    seedApps = mkOption {
      type = types.attrsOf types.lines;
      default = { };
      description = "Optional starter plain-text policies seeded to ~/.config/ndi/apps/<name> on first launch if missing.";
    };

    programs = mkOption {
      type = types.attrsOf programPolicySubmodule;
      default = { };
      description = "Global per-program Nix policies rendered to /etc/ndi/defaults/programs/<name> and applied across all projects.";
    };

    presets = {
      podman.enable = mkOption {
        type = types.bool;
        default = true;
        description = "Enable the built-in rootless podman/docker per-program TOMOYO policy preset under services.ndi.programs.podman.";
      };
    };

    appHooks = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          preStart = mkOption {
            type = types.nullOr (types.either types.path types.package);
            default = null;
            description = "Executable run on the host before launching the app sandbox (receives NDI_APP, NDI_APP_HOME, NDI_HOOK_PHASE and phase arg).";
          };
          postStop = mkOption {
            type = types.nullOr (types.either types.path types.package);
            default = null;
            description = "Executable run on the host after the app sandbox exits (receives NDI_APP, NDI_APP_HOME, NDI_HOOK_PHASE and phase arg).";
          };
        };
      });
      default = { };
      description = "Host-side lifecycle hooks installed to /etc/ndi/hooks/<app>/{pre-start,post-stop}.";
    };

    hardenServices = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Apply wildcard default systemd hardening to all .service units via /etc/systemd/system/service.d/10-ndi-hardening.conf.";
      };

      defaults = mkOption {
        type = types.attrsOf (types.oneOf [ types.bool types.str ]);
        default = {
          ProtectHome = true;
          ProtectSystem = "full";
          PrivateTmp = true;
          NoNewPrivileges = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          ProtectControlGroups = true;
          LockPersonality = true;
          RestrictSUIDSGID = true;
        };
        description = "Default [Service] hardening directives installed in /etc/systemd/system/service.d/10-ndi-hardening.conf.";
      };

      exemptPrefixes = mkOption {
        type = types.listOf types.str;
        default = [
          "systemd-"
          "user@"
          "user-runtime-dir@"
          "getty@"
          "autovt@"
          "serial-getty@"
          "container-getty@"
          "modprobe@"
          "home-manager-"
          "network-addresses-"
          "initrd-"
          "plymouth-"
          "nixos-"
        ];
        description = "Systemd dash-separated prefixes and templates exempted from wildcard hardening via <prefix>.service.d/20-ndi-exempt.conf.";
      };

      exemptServices = mkOption {
        type = types.listOf types.str;
        default = [
          "nix-daemon"
          "ndi-daemon"
          "suid-sgid-wrappers"
          "dbus-broker"
          "dbus"
          "polkit"
          "rtkit-daemon"
          "udisks2"
          "NetworkManager"
          "NetworkManager-dispatcher"
          "NetworkManager-wait-online"
          "wpa_supplicant"
          "firewall"
          "sway"
          "display-manager"
          "cpufreq"
          "auto-cpufreq"
          "libvirtd"
          "libvirtd-config"
          "libvirt-guests"
          "virtqemud"
          "virtlockd"
          "virtlogd"
          "virtlxcd"
          "virtsecretd"
          "virtvboxd"
          "virtxend"
          "vboxnet0"
          "podman"
          "docker"
          "waydroid-container"
          "nvidia-container-toolkit-cdi-generator"
          "nh-clean"
          "post-boot"
          "prepare-kexec"
          "generate-shutdown-ramfs"
          "kmod-static-nodes"
          "reload-systemd-vconsole-setup"
          "rescue"
          "emergency"
          "mkswap-swapfile"
          "fstrim"
          "linger-users"
        ];
        description = "Core system, session, and hypervisor services exempted from wildcard hardening.";
      };

      extraExemptServices = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Additional service names (without .service) to exempt from wildcard hardening.";
      };

      serviceOverrides = mkOption {
        type = types.attrsOf (types.attrsOf (types.oneOf [ types.bool types.str ]));
        default =
          let
            strictVendor = cfg.hardenServices.defaults // { ProtectSystem = "strict"; };
          in
          {
            systemd-resolved = strictVendor;
            systemd-timesyncd = strictVendor;
            systemd-oomd = strictVendor;
            systemd-hostnamed = strictVendor;
          };
        description = "Per-service [Service] drop-in overrides written to <name>.service.d/zz-ndi-override.conf.";
      };
    };

    defaults = {
      base = {
        ro = mkOption {
          type = types.listOf types.str;
          default = [
            "/nix/store" "/etc" "/proc" "/sys"
            "/run/current-system" "/run/wrappers"
            "/run/opengl-driver" "/run/opengl-driver-32"
            "/run/systemd/resolve" "/run/udev"
            "/bin" "/usr" "/lib" "/lib64"
          ];
          description = "Shared baseline read-only OS paths allowed across all ndi domains.";
        };
        rw = mkOption {
          type = types.listOf types.str;
          default = [
            "/dev/null" "/dev/zero" "/dev/full" "/dev/random" "/dev/urandom"
            "/dev/tty" "/dev/ptmx" "/dev/pts/*" "/dev/shm/*"
            "proc:/$/uid_map" "proc:/$/gid_map" "proc:/$/setgroups"
            "proc:/$/oom_score_adj" "proc:/$/oom_adj" "proc:/$/clear_refs"
            "proc:/$/task/$/comm"
          ];
          description = "Shared baseline read-write devices and per-child proc knobs allowed across all ndi domains.";
        };
        unix = mkOption {
          type = types.listOf types.str;
          default = [ "/var/run/nscd/socket" "/run/nscd/socket" ];
          description = "Shared baseline unix sockets allowed across all ndi domains.";
        };
        sessionShells = mkOption {
          type = types.listOf types.str;
          default = [ "tmux" "zsh" "bash" "sh" "dash" "fish" "nu" "env" ];
          description = "Session containers/shells folded into the project base domain instead of creating trapping /prog/<name> subdomains.";
        };
        exactPaths = mkOption {
          type = types.listOf types.str;
          default = [
            "~/.password-store"
            "~/.password-store-*"
            "~/.gnupg"
            "~/.ssh"
            "~/.config/sops"
          ];
          description = "Sensitive path roots under which interactive Allow/Deny-always prompts keep the exact file instead of widening to the parent directory.";
        };
        blockExecEnv = mkOption {
          type = types.listOf types.str;
          default = [
            "LD_PRELOAD"
            "LD_AUDIT"
            "LD_LIBRARY_PATH"
            "GCONV_PATH"
            "BASH_ENV"
            "ENV"
            "SHELLOPTS"
            "BASH_FUNC_*"
            "PYTHONPATH"
            "PYTHONSTARTUP"
            "PYTHONHOME"
            "PYTHONINSPECT"
            "NODE_OPTIONS"
            "PERL5OPT"
            "RUBYOPT"
            "PASSWORD_STORE_DIR"
            "PASSWORD_STORE_GPG_OPTS"
          ];
          description = "Environment variables (exact or '*' wildcard) that prevent a project process from elevating into a /prog/<prog> subdomain on execve (falls back to keeping the project base domain).";
        };
      };

      project = {
        ro = mkOption { type = types.listOf types.str; default = [ ]; };
        rw = mkOption { type = types.listOf types.str; default = [ "~/Downloads" "/tmp" ]; };
        deny = mkOption { type = types.listOf types.str; default = [ ]; };
        unix = mkOption { type = types.listOf types.str; default = [ "/tmp/*" "@*/bus/*/*" ]; };
        dbusTalk = mkOption {
          type = types.listOf types.str;
          default = [ "org.freedesktop.portal.Desktop" ];
        };
        gpgDecrypt = mkOption { type = types.listOf types.str; default = [ ]; };
        gpgSign = mkOption { type = types.listOf types.str; default = [ ]; };
        gpgAuth = mkOption { type = types.listOf types.str; default = [ ]; };
        gpu = mkOption { type = types.bool; default = false; };
        camera = mkOption { type = types.bool; default = false; };
        internet = mkOption { type = types.bool; default = false; };
        localhost = mkOption { type = types.bool; default = false; };
        proxyLocalhost = mkOption { type = types.bool; default = false; };
        proxies = mkOption { type = types.listOf types.str; default = [ ]; };
        proxyLists = mkOption { type = types.listOf types.str; default = [ ]; };
        agent = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Default main agent driver for CLI projects (e.g. agy-freehand, freehand).";
        };
        extraConfig = mkOption { type = types.lines; default = ""; };
      };

      app = {
        ro = mkOption {
          type = types.listOf types.str;
          default = [
            "~/.config/fontconfig"
            "~/.config/gtk-3.0"
            "~/.config/gtk-4.0"
            "~/.config/qt5ct"
            "~/.config/qt6ct"
            "~/.config/Kvantum"
            "~/.local/share/fonts"
            "~/.local/share/icons"
            "~/.icons"
            "~/.themes"
            "~/.gtkrc-2.0"
          ];
        };
        rw = mkOption { type = types.listOf types.str; default = [ ]; };
        deny = mkOption { type = types.listOf types.str; default = [ ]; };
        unix = mkOption { type = types.listOf types.str; default = [ ]; };
        dbusTalk = mkOption {
          type = types.listOf types.str;
          default = [ "org.freedesktop.Notifications" "org.freedesktop.portal.*" ];
        };
        dbusOwn = mkOption { type = types.listOf types.str; default = [ ]; };
        gpgDecrypt = mkOption { type = types.listOf types.str; default = [ ]; };
        gpgSign = mkOption { type = types.listOf types.str; default = [ ]; };
        gpgAuth = mkOption { type = types.listOf types.str; default = [ ]; };
        gpu = mkOption { type = types.bool; default = true; };
        audio = mkOption { type = types.bool; default = true; };
        camera = mkOption { type = types.bool; default = false; };
        internet = mkOption { type = types.bool; default = false; };
        localhost = mkOption { type = types.bool; default = false; };
        ownBwrap = mkOption {
          type = types.bool;
          default = false;
          description = "App manages its own nested bubblewrap/namespace sandbox (e.g. Steam/pressure-vessel); skip outer bwrap and rely on TOMOYO.";
        };
        extraConfig = mkOption { type = types.lines; default = ""; };
      };
    };
  };

  config = mkIf cfg.enable {
    services.ndi.programs.podman = mkIf cfg.presets.podman.enable {
      localhost = lib.mkDefault true;
      ro = [
        "dev(*,*):/nix/store/"
        "dev(*,*):/etc/"
      ];
      rw = [
        # Rootless container storage, config, cache, state, and temp extraction dirs.
        "~/.local/share/containers"
        "~/.config/containers"
        "~/.cache/containers"
        "~/.local/state/containers"
        "/var/tmp"
        # Backing filesystem paths seen across container mount namespaces (pivot_root).
        # Covers both ${home}/... (root fs) and /${user.name}/... (separate /home mount/subvol).
        "dev(*,*):/tmp/"
        "dev(*,*):/var/tmp/"
        "dev(*,*):${home}/.local/share/containers/"
        "dev(*,*):${home}/.config/containers/"
        "dev(*,*):${home}/.cache/containers/"
        "dev(*,*):${home}/.local/state/containers/"
        "dev(*,*):/${user.name}/.local/share/containers/"
        "dev(*,*):/${user.name}/.config/containers/"
        "dev(*,*):/${user.name}/.cache/containers/"
        "dev(*,*):/${user.name}/.local/state/containers/"
        "dev(*,*):/run/user/${toString uid}/containers/"
        "dev(*,*):/run/user/${toString uid}/libpod/"
        "dev(*,*):/run/user/${toString uid}/crun/"
        "dev(*,*):/run/user/${toString uid}/netns/"
        "dev(*,*):/run/user/${toString uid}/podman/"
        "dev(*,*):/run/user/${toString uid}/storage/"
        # Container virtual filesystems, devices, namespace sysctls, and user cgroup v2 subtree.
        "tmpfs:/"
        "overlay:/"
        "fuse:/"
        "cgroup2:/"
        "mqueue:/"
        "proc:/sys/net/"
        "proc:/sys/kernel/"
        "/dev/net"
        "/dev/fuse"
        "/dev/mqueue"
        "/dev/console"
        "/sys/fs/cgroup/user.slice/user-${toString uid}.slice/user@${toString uid}.service"
        # Container rootfs directories (root-owned on host via Linux DAC; writable inside userns/overlay).
        "/var"
        "/opt"
        "/root"
        "/sbin"
        "/srv"
        "/mnt"
        "/media"
        "/etc"
        "/usr"
        "/bin"
        "/lib"
        "/lib64"
        "/lib32"
        "/libx32"
        "/app"
        "/work"
        "/workspace"
        "/src"
        "/build"
        "/data"
        "/code"
        "/project"
        # Safe container runtime subdirs (never blanket /run or /run/user/<uid>).
        "/run/lock"
        "/run/containers"
        "/run/libpod"
        "/run/crun"
        "/run/netns"
        "/run/podman"
        "/run/user/0"
        "/run/user/${toString uid}/containers"
        "/run/user/${toString uid}/libpod"
        "/run/user/${toString uid}/crun"
        "/run/user/${toString uid}/netns"
        "/run/user/${toString uid}/podman"
        "/run/user/${toString uid}/storage"
      ];
      unix = [
        "/dev/log"
        "/run/systemd/journal/socket"
        "/run/systemd/journal/dev-log"
        "/proc/self/fd/*"
        "/run/user/0/*"
        "/run/user/${toString uid}/containers/*"
        "/run/user/${toString uid}/libpod/*"
        "/run/user/${toString uid}/crun/*"
        "/run/user/${toString uid}/podman/*"
        "/run/user/${toString uid}/storage/*"
        "/run/podman/*"
        "/run/containers/*"
        "/run/libpod/*"
        "/run/crun/*"
        "tmpfs:/*"
      ];
      deny = [
        "dbus talk org.freedesktop.systemd1"
        "unix /run/dbus/system_bus_socket"
        "unix /var/run/dbus/system_bus_socket"
        "unix /run/systemd/private"
        "unix /run/user/${toString uid}/systemd/private"
        "unix /run/user/${toString uid}/bus"
      ];
    };

    assertions = [
      {
        assertion = user.uid != null && user.uid != 0;
        message = "services.ndi.user must be a non-root user with a numeric uid";
      }
    ];

    boot.kernelPackages = mkIf cfg.kernel.enable (pkgs.linuxPackagesFor cfg.kernel.package);
    boot.kernelPatches = mkIf cfg.kernel.enable [
      {
        name = "ndi-tomoyo-answer-wakeup";
        patch = ./patches/tomoyo-answer-wakeup.patch;
      }
      {
        name = "ndi-tomoyo-config";
        patch = null;
        structuredExtraConfig = {
          SECURITY_TOMOYO = lib.kernel.yes;
          SECURITY_LANDLOCK = lib.kernel.yes;
          SECURITY_TOMOYO_INSECURE_BUILTIN_SETTING = lib.kernel.no;
          SECURITY_TOMOYO_OMIT_USERSPACE_LOADER = lib.kernel.no;
        };
      }
    ];
    security.lsm = mkIf cfg.kernel.enable (lib.mkForce [ "landlock" "yama" "tomoyo" "bpf" ]);
    boot.kernelParams = mkIf cfg.kernel.enable [
      "TOMOYO_trigger=/init"
      "TOMOYO_loader=${tomoyoLoader}/bin/ndi-tomoyo-loader"
    ];
    boot.initrd.systemd.storePaths = mkIf cfg.kernel.enable [ tomoyoLoader bootPolicy ];

    environment.systemPackages =
      [
        ndiPackage
        (lib.hiPrio xdgOpen)
        pkgs.bubblewrap
        pkgs.fuzzel
        pkgs.foot
        pkgs.tmux
        pkgs.libnotify
        pkgs.tun2socks
        pkgs.iproute2
        waySecurePackage
      ];

    environment.sessionVariables = {
      NDI_CONFIG_DIR = configDir;
      NDI_PROJECTS_DIR = projectsDir;
      NDI_PROJECT_DEFAULTS = "/etc/ndi/defaults/project";
      NDI_APP_DEFAULTS = "/etc/ndi/defaults/app";
      NDI_HOOKS_DIR = "/etc/ndi/hooks";
      NDI_SUSPEND_TIMEOUT = toString cfg.projectSuspendTimeout;
      NDI_TUN2SOCKS_BIN = "${pkgs.tun2socks}/bin/tun2socks";
      NDI_IP_BIN = "${pkgs.iproute2}/bin/ip";
    };

    system.systemBuilderCommands = mkIf cfg.autoWrapGuiApps ''
      ln -s ${guiWrappers} $out/ndi
    '';
    environment.profiles = mkIf cfg.autoWrapGuiApps (lib.mkBefore [ "/run/current-system/ndi" ]);

    environment.etc =
      {
        "ndi/defaults/base".text = renderPolicy cfg.defaults.base;
        "ndi/defaults/project".text = renderPolicy cfg.defaults.project;
        "ndi/defaults/app".text = renderPolicy cfg.defaults.app;
      }
      // lib.mapAttrs' (name: pol:
        lib.nameValuePair "ndi/defaults/programs/${name}" { text = renderPolicy pol; }
      ) cfg.programs
      // lib.mapAttrs' (name: text:
        lib.nameValuePair "ndi/seeds/${name}" { inherit text; }
      ) cfg.seedApps
      // lib.concatMapAttrs (name: hooks:
        lib.optionalAttrs (hooks.preStart != null) {
          "ndi/hooks/${name}/pre-start".source = hooks.preStart;
        }
        // lib.optionalAttrs (hooks.postStop != null) {
          "ndi/hooks/${name}/post-stop".source = hooks.postStop;
        }
      ) cfg.appHooks;

    systemd.packages = lib.optional cfg.hardenServices.enable systemdHardeningPkg;

    systemd.tmpfiles.rules = [
      "d /run/ndi 0755 root root - -"
      "d /tmp/ndi 1777 root root - -"
    ];

    systemd.services.ndi-daemon = {
      description = "ndi TOMOYO policy syncer and query broker";
      wantedBy = [ "multi-user.target" ];
      after = [ "systemd-tmpfiles-setup.service" ];
      restartTriggers = [
        ndiPackage
        config.environment.etc."ndi/defaults/base".source
        config.environment.etc."ndi/defaults/project".source
        config.environment.etc."ndi/defaults/app".source
      ] ++ map (name: config.environment.etc."ndi/defaults/programs/${name}".source) (builtins.attrNames cfg.programs);
      serviceConfig = {
        ExecStartPre = [
          "${pkgs.coreutils}/bin/install -d -m 0755 -o root -g root /run/ndi"
          "${pkgs.coreutils}/bin/install -m 0755 -o root -g root ${ndiPackage}/bin/ndi-daemon /run/ndi/ndi-daemon"
          "${pkgs.coreutils}/bin/rm -f /run/ndi/ctl.sock"
        ];
        ExecStart = "/run/ndi/ndi-daemon --uid ${toString uid} --gid ${toString gid} --home ${home} --config ${configDir} --projects ${projectsDir} --base-defaults /etc/ndi/defaults/base --project-defaults /etc/ndi/defaults/project --app-defaults /etc/ndi/defaults/app --program-defaults /etc/ndi/defaults/programs --socket /run/ndi/ctl.sock";
        Restart = "on-failure";
        RestartSec = 2;
      };
    };

    systemd.user.services.ndi-prompt = {
      description = "ndi interactive permission prompt UI";
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      wantedBy = [ "graphical-session.target" "sway-session.target" ];
      serviceConfig = {
        ExecStart = "${ndiPackage}/bin/ndi-prompt";
        Environment = [
          "NDI_CONFIG_DIR=${configDir}"
          "NDI_PROJECTS_DIR=${projectsDir}"
          "PATH=${lib.makeBinPath [ ndiPackage pkgs.fuzzel pkgs.foot pkgs.bash pkgs.coreutils pkgs.libnotify ]}:/etc/profiles/per-user/${user.name}/bin:/run/current-system/sw/bin"
        ];
        Restart = "on-failure";
        RestartSec = 2;
      };
    };

    systemd.user.services.ndi-broker = {
      description = "ndi inter-project agent and picker broker";
      wantedBy = [ "default.target" ];
      serviceConfig = {
        ExecStart = "${ndiPackage}/bin/ndi-broker";
        Environment = [
          "NDI_CONFIG_DIR=${configDir}"
          "NDI_PROJECTS_DIR=${projectsDir}"
          "NDI_PROJECT_DEFAULTS=/etc/ndi/defaults/project"
          "NDI_APP_DEFAULTS=/etc/ndi/defaults/app"
          "NDI_SUSPEND_TIMEOUT=${toString cfg.projectSuspendTimeout}"
          "NDI_TUN2SOCKS_BIN=${pkgs.tun2socks}/bin/tun2socks"
          "NDI_IP_BIN=${pkgs.iproute2}/bin/ip"
          "PATH=${lib.makeBinPath [ ndiPackage pkgs.tmux pkgs.fuzzel pkgs.foot pkgs.bash pkgs.coreutils pkgs.libnotify ]}:/etc/profiles/per-user/${user.name}/bin:/run/current-system/sw/bin"
        ];
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
