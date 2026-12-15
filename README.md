# ndi

`ndi` (Nix Desktop Isolation) is a NixOS module and CLI for sandboxing desktop applications and per-project shell environments.

GUI applications are wrapped in `bubblewrap`, an interactive D-Bus filtering proxy, `way-secure`, and a dedicated kernel TOMOYO domain (`<kernel> /iso/app/<app>`).
CLI project sessions run in an isolated `foot` + `tmux` environment under per-project and per-program TOMOYO domains (`<kernel> /iso/project/<name>` and `<kernel> /iso/project/<name> /prog/<prog>`).

Policy files under `~/.config/ndi/` are plain text and act as the single source of truth.
Approving an interactive prompt appends the rule to `~/.config/ndi/` and loads it into kernel TOMOYO `domain_policy` directly, so permitted operations execute in kernel space with no userspace round-trips.
Network isolation is fail-closed via dedicated network namespaces and a built-in proxy forwarder (`netproxy`).

## Installation

Add `ndi` to your NixOS flake:

```nix
{
  inputs.ndi.url = "github:l4l4l4l4/ndi";

  outputs = { nixpkgs, ndi, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ndi.nixosModules.default
        {
          services.ndi = {
            enable = true;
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

Optional Sway keybindings:

```sway
for_window [app_id="ndi-path-picker"] floating enable, move position center
bindsym $mod+Return exec ndi pick
bindsym $mod+g      exec ndi edit
```

Run `nixos-rebuild switch` and reboot once to boot the TOMOYO-enabled kernel with the instant-wakeup patch.
If a sandboxed application is launched before that reboot, `ndi` fails closed rather than running unconfined.
Subsequent policy and daemon updates apply live without rebooting.

## Policy format

```text
~/.config/ndi/
├── apps/
│   └── chromium
└── projects/
    └── my-app/
        ├── _project        # shared project rules and root directory
        └── git             # per-program rules inside my-app
```

Each policy file uses one directive per line (`#` starts a comment):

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

- `ndi pick` — select an existing project or create a new one.
- `ndi app <name> [-- cmd]` — launch a sandboxed GUI application.
- `ndi project <name> [-- cmd]` — open a project shell or run a command inside it (`--proxy`, `--proxy-list`).
- `ndi proxy [status|set|add|clear]` — manage rotating network proxies for a project live.
- `ndi edit` — edit a policy file or grant path/network access.
- `ndi status` — inspect TOMOYO state, loaded domains, and systemd service hardening.
- `ndi reload` — sync `~/.config/ndi/` into kernel TOMOYO immediately (also synced automatically every 2s).
- `ndi raw <cmd>` — escape hatch to run an auto-wrapped binary unsandboxed.
