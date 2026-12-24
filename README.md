# ndi

`ndi` (Nix Desktop Isolation) is a NixOS module and CLI for sandboxing desktop applications and per-project shell environments with kernel TOMOYO MAC. Everything fails closed: no raw Wayland/D-Bus fallbacks, no stale policy fallbacks, and no running unconfined before TOMOYO is active.

- **GUI apps**: auto-wrapped in `bubblewrap`, mandatory `way-secure` (`wp-security-context-v1`), an interactive D-Bus filtering proxy, fail-closed GPG/SSH gating, and a dedicated TOMOYO domain (`<kernel> /iso/app/<app>`).
- **CLI projects**: isolated `foot` + `tmux` sessions under per-project and per-program TOMOYO domains (`<kernel> /iso/project/<name>` and `.../prog/<prog>`), with automatic idle cgroup freeze/swap reclaim, fail-closed proxy network namespaces (`netproxy`), persistent per-project agent sessions with a standalone `ndi broker` service, and a built-in rootless `podman`/`docker` preset.
- **GPG & SSH**: sandboxes get a public-only `GNUPGHOME` (`no-autostart`, never copying `private-keys-v1.d`) wired to GnuPG's built-in restricted `S.gpg-agent.extra` socket (which blocks key export/delete/passwd/admin commands in `gpg-agent` itself) and gated fail-closed by TOMOYO `unix` rules. SSH stays gated fail-closed by TOMOYO (`unix /run/user/<uid>/gnupg/S.gpg-agent.ssh` or `ssh-agent` with `ssh-add -c` / `pinentry` confirmation).
- **Plain-text policies**: `~/.config/ndi/` is the single source of truth. Approving an interactive `fuzzel` prompt appends the rule and syncs it into kernel TOMOYO `domain_policy` directly — no userspace round-trips after approval.

## Installation

Pin `ndi` with `npins`:

```sh
npins add github l4l4l4l4 ndi --branch main
```

Import `nixos-module.nix` in your NixOS configuration:

```nix
{
  imports = [ "${sources.ndi}/nixos-module.nix" ];

  services.ndi = {
    enable = true;
    user = "youruser";
    # projectsDir = "/home/youruser/projects";
    # configDir = "/home/youruser/.config/ndi";
    # projectSuspendTimeout = 60; # idle seconds before freezing a detached project (0 disables)
    # presets.podman.enable = true; # built-in rootless podman/docker program policy
    # defaults.project.agent = "agy-freehand";
    # programs.podman.internet = true;
  };
}
```

Optional Sway keybindings:

```sway
for_window [app_id="ndi-path-picker"] floating enable, move position center
bindsym $mod+Return exec ndi pick
bindsym $mod+g      exec ndi edit
```

Run `nixos-rebuild switch` and reboot once to load the TOMOYO-enabled kernel with the instant-wakeup patch. Before that reboot, `ndi` fails closed rather than running unconfined. Subsequent policy and daemon updates apply live without rebooting.

Build standalone:

```sh
nix-build
```

## Usage

```sh
# Pick or create a project (shows live agent status)
ndi pick

# Open a project terminal or run a one-off command inside it
ndi project myapp
ndi project myapp -- cargo test
ndi project myapp --proxy socks5h://user:pass@1.2.3.4:1080#nl1

# Manage rotating network proxies for a project live
ndi proxy status
ndi proxy set socks5h://1.2.3.4:1080
ndi proxy add --list ~/proxies.txt
ndi proxy clear

# Manage a project's persistent main agent session & talk across projects
ndi agent run
ndi agent status
ndi ask other-project "What port does the API listen on?"
ndi send other-project "Rebase onto main when ready"

# Launch a sandboxed GUI app or run an auto-wrapped binary unsandboxed
ndi app chromium -- https://example.com
ndi raw chromium

# Edit/grant policies and inspect system state
ndi edit
ndi grant --app chromium ro ~/docs
ndi reload
ndi status
```

## Policy format

```text
~/.config/ndi/
├── apps/
│   └── chromium
├── programs/
│   └── git             # global per-program rules across all projects
└── projects/
    └── myapp/
        ├── _project    # shared project rules and root directory
        └── podman      # per-program rules inside myapp
```

One directive per line (`#` starts a comment):

```text
root ~/projects/myapp
ro ~/notes
rw ~/Downloads
deny ~/.ssh
internet
localhost
host-localhost
proxy socks5h://user:pass@1.2.3.4:1080#nl1
proxy-list ~/proxies.txt
unix /run/user/1000/gnupg/S.gpg-agent.extra
unix /run/user/1000/gnupg/S.gpg-agent.ssh
dbus talk org.freedesktop.Notifications
dbus own org.chromium.Chromium.*
deny dbus talk org.freedesktop.secrets
agent agy-freehand
agent-talk other-project
gpu
audio
camera
```
