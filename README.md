# ndi

`ndi` (Nix Desktop Isolation) is a NixOS module and suite of composable Unix-style CLI binaries for sandboxing desktop applications and per-project shell environments with kernel TOMOYO MAC. Everything fails closed: no raw Wayland/D-Bus fallbacks, no stale policy fallbacks, and no running unconfined before TOMOYO is active.

- **GUI apps (`ndi-app`, `ndi-wrap-gui`)**: auto-wrapped in `bubblewrap`, mandatory `way-secure` (`wp-security-context-v1`), an interactive D-Bus filtering proxy, fail-closed GPG/SSH gating, and a dedicated TOMOYO domain (`<kernel> /iso/app/<app>`). Apps that ship their own nested namespace/bubblewrap sandbox (e.g. Steam/pressure-vessel) opt in explicitly via `own-bwrap`.
- **CLI projects (`ndi-project`, `ndi-proxy`, `ndi-agent`, `ndi-broker`)**: isolated `foot` + `tmux` sessions under per-project and per-program TOMOYO domains (`<kernel> /iso/project/<name>` and `.../prog/<prog>`), with automatic idle cgroup freeze/swap reclaim, fail-closed proxy network namespaces (`ndi-proxy`), persistent per-project agent sessions (`ndi-agent`), a standalone inter-project broker service (`ndi-broker`), and a built-in rootless `podman`/`docker` preset.
- **GPG & SSH**: sandboxes get a public-only `GNUPGHOME` (`no-autostart`, never copying `private-keys-v1.d`) wired to GnuPG's built-in restricted `S.gpg-agent.extra` socket (which blocks key export/delete/passwd/admin commands in `gpg-agent` itself) and gated fail-closed by TOMOYO `unix` rules. SSH stays gated fail-closed by TOMOYO (`unix /run/user/<uid>/gnupg/S.gpg-agent.ssh` or `ssh-agent` with `ssh-add -c` / `pinentry` confirmation).
- **Plain-text policies (`ndi-daemon`, `ndi-prompt`)**: `~/.config/ndi/` is the single source of truth. Approving an interactive `fuzzel` prompt (`ndi-prompt`), editing (`ndi-prompt edit`), granting (`ndi-prompt grant`), or reloading (`ndi reload`) syncs rules directly into kernel TOMOYO `domain_policy` via `ndi-daemon` — no userspace round-trips after approval and no background root polling of user home directories.

## Architecture (Standalone Binaries)

All utilities live in this monorepo as focused, independently testable binaries with strict package boundaries, plus a thin `ndi` convenience dispatcher:

| Binary | Role |
| --- | --- |
| `ndi-daemon` | Root TOMOYO policy syncer and kernel `/sys/kernel/security/tomoyo/query` broker |
| `ndi-app` | Bubblewrap + `way-secure` + D-Bus proxy + TOMOYO launcher for GUI apps |
| `ndi-project` | TOMOYO-confined project workspaces, tmux/systemd scope lifecycle, and fuzzel picker |
| `ndi-proxy` | Per-project fail-closed rotating SOCKS5/HTTP proxy network namespace manager (`netproxy`) |
| `ndi-agent` | Persistent per-project coding agent session pinning, keepalive, and tmux integration |
| `ndi-broker` | Host-side inter-project agent IPC and picker delegation daemon (`ask`/`send`/`pick`) |
| `ndi-prompt` | Interactive TOMOYO/D-Bus/agent `fuzzel` prompt UI, policy editor (`edit`), and `grant` |
| `ndi-open` | Minimal D-Bus desktop portal (`OpenURI`/`OpenFile`) client for confined scopes |
| `ndi-wrap-gui` | Build-time generator for `/run/current-system/ndi` GUI shims and `.desktop` wrappers |
| `ndi` | Thin convenience dispatcher (`ndi app` → `ndi-app`, `ndi pick` → `ndi-project pick`, etc.) plus `status`, `reload`, and `raw` |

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
bindsym $mod+Return exec ndi-project pick
bindsym $mod+g      exec ndi-prompt edit
```

Run `nixos-rebuild switch` and reboot once to load the TOMOYO-enabled kernel with the instant-wakeup patch. Before that reboot, `ndi` fails closed rather than running unconfined. Subsequent policy and daemon updates apply live without rebooting.

Build standalone:

```sh
nix-build
```

## Usage

Every command works via its standalone `ndi-*` binary or through the `ndi` dispatcher:

```sh
# Pick or create a project (shows live agent status)
ndi pick                     # or: ndi-project pick

# Open a project terminal or run a one-off command inside it
ndi project myapp            # or: ndi-project myapp
ndi project myapp -- cargo test
ndi project myapp --proxy socks5h://user:pass@1.2.3.4:1080#nl1

# Manage rotating network proxies for a project live
ndi proxy status             # or: ndi-proxy status
ndi proxy set socks5h://1.2.3.4:1080
ndi proxy add --list ~/proxies.txt
ndi proxy clear

# Manage a project's persistent main agent session & talk across projects
ndi agent run                # or: ndi-agent run
ndi agent status
ndi ask other-project "What port does the API listen on?"
ndi send other-project "Rebase onto main when ready"

# Launch a sandboxed GUI app or run an auto-wrapped binary unsandboxed
ndi app chromium -- https://example.com   # or: ndi-app chromium -- ...
ndi raw chromium

# Edit/grant policies and inspect system state
ndi edit                     # or: ndi-prompt edit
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
own-bwrap
```
