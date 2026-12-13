# ndi — Nix Desktop Isolation

Simple, auditable, snappy desktop sandboxing for NixOS:
- **GUI apps**: automatically wrapped in `bubblewrap` + built-in interactive D-Bus filtering proxy + `way-secure` + a dedicated kernel TOMOYO domain (`<kernel> /iso/app/<app>`).
- **CLI projects**: `Win+Enter` (`ndi pick`) opens a fast host terminal (`foot` + isolated `tmux`) running directly under a per-project / per-project-program TOMOYO domain (`<kernel> /iso/project/<name>` and `<kernel> /iso/project/<name> /prog/<prog>`).
- **Single source of truth**: plain-text files in `~/.config/ndi/` (zero JSON). Every approved interactive TOMOYO prompt appends directly to `~/.config/ndi/` and pushes live into kernel memory.
- **Native speed**: all granted rules live in kernel TOMOYO `domain_policy` — zero userspace round-trips on normal operations.

## First-Time Install

1. Add `ndi` to your NixOS `flake.nix`:

```nix
{
  inputs.ndi.url = "path:/home/boobay/projects/ndi";

  outputs = { nixpkgs, ndi, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ndi.nixosModules.default
        {
          services.ndi = {
            enable = true; # flip to false to disable completely
            user = "youruser";
            # projectsDir = "/home/youruser/projects";
            # configDir = "/home/youruser/.config/ndi";
          };
        }
      ];
    };
  };
}
```

2. Bind `ndi` in your WM config (Sway example):

```sway
for_window [app_id="ndi-path-picker"] floating enable, move position center
bindsym $mod+Return exec ndi pick
bindsym $mod+g      exec ndi edit
```

3. Run `nixos-rebuild switch` and **reboot once** to boot the TOMOYO-enabled kernel with the instant-wakeup patch. (If you launch an app before rebooting, `ndi` fails closed with a clear message.) After that reboot, policy/config/daemon changes apply live without rebooting.

## Plain-Text Config Format (`~/.config/ndi/`)

```text
~/.config/ndi/
├── apps/
│   └── chromium
└── projects/
    └── my-app/
        ├── _project        # shared project rules + root dir
        └── git             # per-program rules inside my-app
```

One directive per line (`#` comments):

```text
root ~/projects/my-app
ro ~/notes
rw ~/Downloads
internet
proxy socks5h://user:pass@1.2.3.4:1080#nl1
proxy-list ~/proxies.txt
host-localhost
unix /run/user/1000/gnupg/S.gpg-agent.ssh
gpg decrypt AABBCCDDEEFF00112233445566778899AABBCCDD
gpg sign 11223344556677889900AABBCCDDEEFF11223344
deny gpg sign *
dbus talk org.freedesktop.Notifications
dbus own org.chromium.Chromium.*
deny dbus talk org.freedesktop.secrets
gpu
audio
```

## CLI

- `ndi pick` — pick an existing project or create a new one (`Win+Enter`)
- `ndi app <name> [-- cmd]` — run a GUI app sandboxed
- `ndi project <name> [-- cmd]` — open a project terminal or run a command inside it (supports `--proxy` / `--proxy-list`)
- `ndi proxy [status|set|add|clear]` — manage rotating network proxies for a project live
- `ndi edit` — edit a policy file or grant a folder/internet (`Win+G`)
- `ndi status` — inspect TOMOYO status, loaded apps/projects, and audit systemd service hardening
- `ndi reload` — sync `~/.config/ndi` into kernel TOMOYO immediately (also auto-synced every 2s)
- `ndi raw <cmd>` — escape hatch to run an auto-wrapped command unsandboxed
