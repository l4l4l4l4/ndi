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

  # Auto-wrap all GUI applications found in systemPackages and user packages
  # without mutating those lists (zero infinite recursion, clean off-switch).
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

  guiWrappers = pkgs.runCommand "ndi-gui-wrappers" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    python3 - "${pkgManifest}" "${excludeFile}" "${ndiPackage}/bin/ndi" "${pkgs.runtimeShell}" "$out" <<'PY'
    import json, os, shlex, stat, sys
    from pathlib import Path

    manifest = json.loads(Path(sys.argv[1]).read_text())
    excludes = set(json.loads(Path(sys.argv[2]).read_text()))
    ndi_bin = sys.argv[3]
    runtime_shell = sys.argv[4]
    out_dir = Path(sys.argv[5])
    apps_out = out_dir / "share" / "applications"
    bin_out = out_dir / "bin"
    apps_out.mkdir(parents=True, exist_ok=True)
    bin_out.mkdir(parents=True, exist_ok=True)

    # Generic shells, interpreters, desktop plumbing, and WM tools must NEVER
    # get bin/ shims in /run/current-system/ndi/bin (otherwise PATH + envfs
    # breaks /bin/sh with ELOOP or wraps session infrastructure).
    SHELL_BINS = {"sh", "bash", "zsh", "dash", "fish", "ash", "ksh", "csh", "tcsh"}
    SKIP_DESKTOP_BINS = {
        "xdg-open", "gio", "dbus-send", "dbus-launch", "systemd-run",
        "systemctl", "su", "sudo", "doas", "pkexec", "true", "false",
    }
    NEVER_WRAP_BINS = SHELL_BINS | SKIP_DESKTOP_BINS | {
        "env", "python", "python3", "perl", "ruby", "node", "awk", "sed",
        "sway", "swaybg", "swaybar", "swayidle", "swaylock", "swaymsg",
        "Hyprland", "hyprctl", "eww", "i3status", "fuzzel", "foot",
        "footclient", "tmux", "ndi",
    }

    # Index available package binaries for resolving bare Exec= names.
    bin_map = {}
    for entry in manifest:
        bdir = Path(entry["bin"]) / "bin"
        if bdir.is_dir():
            for child in bdir.iterdir():
                bin_map.setdefault(child.name, str(child))

    wrapped_bins = set()
    seen_desktop = set()

    def safe_app_name(name: str) -> str:
        out = []
        for ch in name.lower():
            if ch.isalnum() or ch in "._-":
                out.append(ch)
            else:
                out.append("-")
        return "".join(out).strip("-") or "app"

    def parse_desktop(path: Path):
        lines = path.read_text(errors="replace").splitlines()
        in_main = False
        terminal = False
        nodisplay = False
        hidden = False
        dtype = ""
        main_exec = ""
        for raw in lines:
            s = raw.strip()
            if s.startswith("[") and s.endswith("]"):
                in_main = (s == "[Desktop Entry]")
                continue
            if not in_main or "=" not in raw or s.startswith("#"):
                continue
            k, v = raw.split("=", 1)
            k, v = k.strip(), v.strip()
            if k == "Type":
                dtype = v
            elif k == "Terminal" and v.lower() == "true":
                terminal = True
            elif k == "NoDisplay" and v.lower() == "true":
                nodisplay = True
            elif k == "Hidden" and v.lower() == "true":
                hidden = True
            elif k == "Exec" and not main_exec:
                main_exec = v
        return lines, dtype, terminal, nodisplay, hidden, main_exec

    def extract_cmd(exec_val: str):
        try:
            tokens = shlex.split(exec_val)
        except ValueError:
            tokens = exec_val.split()
        idx = 0
        # Skip leading env VAR=val prefixes
        if idx < len(tokens) and os.path.basename(tokens[idx]) == "env":
            idx += 1
            while idx < len(tokens) and ("=" in tokens[idx] or tokens[idx].startswith("-")):
                idx += 1
        if idx >= len(tokens):
            return None, None
        return tokens[idx], tokens

    def resolve_exec(cmd: str, pkg_bin: Path):
        if os.path.isabs(cmd):
            return cmd
        local = pkg_bin / "bin" / cmd
        if local.exists():
            return str(local)
        return bin_map.get(cmd, cmd)

    def rewrite_exec_line(val: str, app_name: str, pkg_bin: Path) -> str:
        cmd, tokens = extract_cmd(val)
        if not cmd:
            return val
        resolved = resolve_exec(cmd, pkg_bin)
        # Preserve desktop field codes (%u, %U, %f, %F, etc.) verbatim.
        if tokens and tokens[0] == cmd:
            after = val[len(cmd):].lstrip() if val.startswith(cmd) else " ".join(tokens[1:])
            return f"{ndi_bin} app {app_name} -- {resolved}" + (f" {after}" if after else "")
        if tokens and os.path.basename(tokens[0]) == "env":
            # Replace bare command after `env VAR=val ...` with its resolved store path.
            idx = 1
            while idx < len(tokens) and ("=" in tokens[idx] or tokens[idx].startswith("-")):
                idx += 1
            if idx < len(tokens):
                new_toks = [resolve_exec(tokens[0], pkg_bin)] + tokens[1:idx] + [resolved] + tokens[idx+1:]
                return f"{ndi_bin} app {app_name} -- " + " ".join(new_toks)
        return f"{ndi_bin} app {app_name} -- {val}"

    for entry in manifest:
        out_p = Path(entry["out"])
        bin_p = Path(entry["bin"])
        app_dir = out_p / "share" / "applications"
        if not app_dir.is_dir():
            continue
        for desktop in sorted(app_dir.glob("*.desktop")):
            if desktop.name in seen_desktop:
                continue
            stem = desktop.stem
            lines, dtype, terminal, nodisplay, hidden, main_exec = parse_desktop(desktop)
            if dtype != "Application" or terminal or nodisplay or hidden or not main_exec:
                continue
            cmd, _ = extract_cmd(main_exec)
            if not cmd:
                continue
            bin_name = os.path.basename(cmd)
            if bin_name in SKIP_DESKTOP_BINS:
                continue
            # If a .desktop entry invokes a shell (e.g. emacsclient.desktop -> sh -c ...),
            # name the sandbox after the .desktop stem and never create a bin/<shell> shim.
            app_name = safe_app_name(stem if bin_name in SHELL_BINS else bin_name)
            if bin_name in excludes or stem in excludes or app_name in excludes:
                continue

            seen_desktop.add(desktop.name)
            new_lines = []
            for raw in lines:
                if raw.startswith("Exec="):
                    val = raw[len("Exec="):]
                    new_lines.append("Exec=" + rewrite_exec_line(val, app_name, bin_p))
                elif raw.startswith("TryExec=") or raw.startswith("DBusActivatable="):
                    continue
                else:
                    new_lines.append(raw)
            (apps_out / desktop.name).write_text("\n".join(new_lines) + "\n")

            real_bin = resolve_exec(cmd, bin_p)
            if (
                bin_name not in NEVER_WRAP_BINS
                and bin_name not in wrapped_bins
                and os.path.isabs(real_bin)
                and "/" not in bin_name
            ):
                wrapped_bins.add(bin_name)
                shim = bin_out / bin_name
                shim.write_text(
                    f"#!{runtime_shell}\n"
                    f'if [ -n "''${{NDI_SCOPE:-}}" ]; then exec {shlex.quote(real_bin)} "$@"; fi\n'
                    f'exec {shlex.quote(ndi_bin)} app {shlex.quote(app_name)} -- {shlex.quote(real_bin)} "$@"\n'
                )
                shim.chmod(0o755)

    # Hard safety assertion: never allow shells or plumbing shims into ndi/bin.
    bad = sorted(NEVER_WRAP_BINS.intersection(p.name for p in bin_out.iterdir()))
    if bad:
        raise SystemExit(f"ndi-gui-wrappers: refused forbidden bin shims: {bad}")
    PY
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

    waySecure.enable = mkOption {
      type = types.bool;
      default = true;
      description = "Use way-secure for Wayland wp-security-context-v1 isolation of GUI apps.";
    };

    autoWrapGuiApps = mkOption {
      type = types.bool;
      default = true;
      description = "Automatically wrap all GUI applications from systemPackages and user packages via /run/current-system/ndi.";
    };

    excludeApps = mkOption {
      type = types.listOf types.str;
      default = [
        "foot"
        "footclient"
        "foot-server"
        "org.freedesktop.Xwayland"
        "Xwayland"
        "xdg-desktop-portal-gtk"
        "gammastep"
        "gammastep-indicator"
        "networkmanager_dmenu"
        "nm-applet"
        "nm-connection-editor"
        "blueman-manager"
        "blueman-adapters"
        "nixos-manual"
        "arandr"
        "qt5ct"
        "qt6ct"
        "kvantummanager"
        "nvidia-settings"
        "auto-cpufreq-gtk"
      ];
      description = "GUI app names or .desktop stems to exclude from automatic ndi wrapping (session infrastructure).";
    };

    seedApps = mkOption {
      type = types.attrsOf types.lines;
      default = { };
      description = "Optional starter plain-text policies seeded to ~/.config/ndi/apps/<name> on first launch if missing.";
    };

    defaults = {
      project = {
        ro = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Default read-only paths/globs granted to all CLI projects.";
        };
        rw = mkOption {
          type = types.listOf types.str;
          default = [ "~/Downloads" "/tmp" ];
          description = "Default read-write paths/globs granted to all CLI projects (in addition to project root and per-project tmp/state).";
        };
        unix = mkOption {
          type = types.listOf types.str;
          default = [ "/tmp/*" "@*/bus/*/*" ];
          description = "Default unix socket paths/globs granted to all CLI projects.";
        };
        internet = mkOption {
          type = types.bool;
          default = false;
          description = "Whether CLI projects have internet access by default.";
        };
        extraConfig = mkOption {
          type = types.lines;
          default = "";
          description = "Extra plain-text ndi policy lines applied to all CLI projects by default.";
        };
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
          description = "Default read-only paths/globs granted to all sandboxed GUI apps.";
        };
        rw = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Default read-write paths/globs granted to all sandboxed GUI apps (in addition to isolated app home and private /tmp).";
        };
        unix = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Default unix socket paths/globs granted to all sandboxed GUI apps.";
        };
        dbusTalk = mkOption {
          type = types.listOf types.str;
          default = [
            "org.freedesktop.Notifications"
            "org.freedesktop.portal.*"
          ];
          description = "Default D-Bus --talk names granted to all sandboxed GUI apps.";
        };
        dbusOwn = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Default D-Bus --own names granted to all sandboxed GUI apps.";
        };
        gpu = mkOption {
          type = types.bool;
          default = true;
          description = "Whether sandboxed GUI apps get GPU access by default.";
        };
        audio = mkOption {
          type = types.bool;
          default = true;
          description = "Whether sandboxed GUI apps get audio (PipeWire/Pulse) access by default.";
        };
        internet = mkOption {
          type = types.bool;
          default = false;
          description = "Whether sandboxed GUI apps have internet access by default.";
        };
        extraConfig = mkOption {
          type = types.lines;
          default = "";
          description = "Extra plain-text ndi policy lines applied to all sandboxed GUI apps by default.";
        };
      };
    };

    hardenServices = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = "Apply safe baseline systemd hardening (ProtectHome, PrivateTmp, NoNewPrivileges, ProtectKernel*, etc.) to enabled non-core services.";
      };
      extraServices = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Additional systemd service unit names (without .service) to harden with the baseline profile.";
      };
      excludeServices = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Systemd service names (without .service) to skip when hardenServices.enable is true.";
      };
    };
  };

  config = mkIf cfg.enable {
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
        pkgs.bubblewrap
        pkgs.xdg-dbus-proxy
        pkgs.fuzzel
        pkgs.foot
        pkgs.tmux
        pkgs.libnotify
      ]
      ++ lib.optional cfg.waySecure.enable waySecurePackage;

    environment.sessionVariables = {
      NDI_CONFIG_DIR = configDir;
      NDI_PROJECTS_DIR = projectsDir;
      NDI_PROJECT_DEFAULTS = "/etc/ndi/defaults/project";
      NDI_APP_DEFAULTS = "/etc/ndi/defaults/app";
    };

    # Expose auto-wrapped GUI apps ahead of /etc/profiles/per-user and /run/current-system/sw.
    system.systemBuilderCommands = mkIf cfg.autoWrapGuiApps ''
      ln -s ${guiWrappers} $out/ndi
    '';
    environment.profiles = mkIf cfg.autoWrapGuiApps (lib.mkBefore [ "/run/current-system/ndi" ]);

    # Generated default policies + optional starter templates for first-run seeding.
    environment.etc =
      let
        renderPolicy = p:
          lib.concatStringsSep "\n" (
            lib.optional (p.gpu or false) "gpu"
            ++ lib.optional (p.audio or false) "audio"
            ++ lib.optional (p.internet or false) "internet"
            ++ map (x: "ro ${x}") (p.ro or [ ])
            ++ map (x: "rw ${x}") (p.rw or [ ])
            ++ map (x: "unix ${x}") (p.unix or [ ])
            ++ map (x: "dbus talk ${x}") (p.dbusTalk or [ ])
            ++ map (x: "dbus own ${x}") (p.dbusOwn or [ ])
            ++ lib.optional ((p.extraConfig or "") != "") p.extraConfig
          ) + "\n";
      in
      {
        "ndi/defaults/project".text = renderPolicy cfg.defaults.project;
        "ndi/defaults/app".text = renderPolicy cfg.defaults.app;
      }
      // lib.mapAttrs' (name: text:
        lib.nameValuePair "ndi/seeds/${name}" { inherit text; }
      ) cfg.seedApps;

    systemd.tmpfiles.rules = [
      "d /run/ndi 0755 root root - -"
      "d /tmp/ndi 1777 root root - -"
    ];

    # Root policy syncer + interactive TOMOYO query broker.
    # Copied to fixed path /run/ndi/ndi-daemon so switches never require rebooting.
    systemd.services =
      let
        # Common non-core daemons checked via their NixOS enable flags (avoids
        # reading config.systemd.services, so zero infinite recursion).
        autoHardened = builtins.filter (name: !(builtins.elem name cfg.hardenServices.excludeServices)) (
          lib.optionals (config.services.transmission.enable or false) [ "transmission" ]
          ++ lib.optionals (config.services.avahi.enable or false) [ "avahi-daemon" ]
          ++ lib.optionals (config.services.slskd.enable or false) [ "slskd" ]
          ++ lib.optionals (config.services.acpid.enable or false) [ "acpid" ]
          ++ lib.optionals (config.services.atd.enable or false) [ "atd" ]
          ++ lib.optionals (config.services.yggdrasil.enable or false) [ "yggdrasil" ]
          ++ cfg.hardenServices.extraServices
        );
        baselineHardening = {
          serviceConfig = {
            ProtectHome = lib.mkDefault true;
            ProtectSystem = lib.mkDefault "full";
            PrivateTmp = lib.mkDefault true;
            NoNewPrivileges = lib.mkDefault true;
            ProtectKernelTunables = lib.mkDefault true;
            ProtectKernelModules = lib.mkDefault true;
            ProtectKernelLogs = lib.mkDefault true;
            ProtectControlGroups = lib.mkDefault true;
            LockPersonality = lib.mkDefault true;
            RestrictSUIDSGID = lib.mkDefault true;
          };
        };
        hardenedUnits = lib.optionalAttrs cfg.hardenServices.enable (
          lib.genAttrs autoHardened (_: baselineHardening)
        );
      in
      hardenedUnits
      // {
        ndi-daemon = {
          description = "ndi TOMOYO policy syncer and query broker";
          wantedBy = [ "multi-user.target" ];
          after = [ "systemd-tmpfiles-setup.service" ];
          restartTriggers = [
            ndiPackage
            config.environment.etc."ndi/defaults/project".source
            config.environment.etc."ndi/defaults/app".source
          ];
          serviceConfig = {
            ExecStartPre = [
              "${pkgs.coreutils}/bin/install -d -m 0755 -o root -g root /run/ndi"
              "${pkgs.coreutils}/bin/install -m 0755 -o root -g root ${ndiPackage}/bin/ndi-daemon /run/ndi/ndi-daemon"
              "${pkgs.coreutils}/bin/rm -f /run/ndi/ctl.sock"
            ];
            ExecStart = "/run/ndi/ndi-daemon --uid ${toString uid} --gid ${toString gid} --home ${home} --config ${configDir} --projects ${projectsDir} --project-defaults /etc/ndi/defaults/project --app-defaults /etc/ndi/defaults/app --socket /run/ndi/ctl.sock";
            Restart = "on-failure";
            RestartSec = 2;
          };
        };
      };

    # User-session fuzzel prompt listener.
    systemd.user.services.ndi-prompt = {
      description = "ndi interactive permission prompt UI";
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      wantedBy = [ "graphical-session.target" "sway-session.target" ];
      serviceConfig = {
        ExecStart = "${ndiPackage}/bin/ndi prompt";
        Environment = [
          "NDI_CONFIG_DIR=${configDir}"
          "NDI_PROJECTS_DIR=${projectsDir}"
          "PATH=${lib.makeBinPath [ ndiPackage pkgs.fuzzel pkgs.foot pkgs.bash pkgs.coreutils pkgs.libnotify ]}:/etc/profiles/per-user/${user}/bin:/run/current-system/sw/bin"
        ];
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
