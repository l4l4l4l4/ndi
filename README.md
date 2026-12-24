# ndi

Nix Desktop Isolation — TOMOYO MAC + bubblewrap sandboxing for NixOS GUI apps and per-project workspace isolation for CLI apps.

![ndi demo](demo.gif)

- **GUI apps**: `bubblewrap` + `way-secure` + D-Bus filtering proxy + TOMOYO (`own-bwrap` for apps with their own nested bwrap).
- **Projects**: per-project/per-program TOMOYO domains, `tmux` + systemd cgroup freeze, optional rotating proxy netns (`ndi-proxy`), and persistent agent sessions (`ndi-agent` / `ndi-broker`).
- **Policies**: plain text in `~/.config/ndi/`, synced live into kernel TOMOYO via `ndi-daemon` (`ndi reload` or interactive `fuzzel` prompts).

## NixOS Setup

```sh
npins add github l4l4l4l4 ndi --branch main
```

```nix
{
  imports = [ "${sources.ndi}/nixos-module.nix" ];

  services.ndi = {
    enable = true;
    user = "youruser";
  };
}
```

Optional Sway bindings:

```sway
for_window [app_id="ndi-path-picker"] floating enable, move position center
bindsym $mod+Return exec ndi-project pick
bindsym $mod+g      exec ndi-prompt edit
```

Rebuild and reboot once to boot the TOMOYO-patched kernel. After that, policy and daemon updates apply live.

## Usage

Each tool is a standalone `ndi-*` binary (`ndi-app`, `ndi-project`, `ndi-proxy`, `ndi-agent`, `ndi-broker`, `ndi-prompt`, `ndi-open`, `ndi-wrap-gui`, `ndi-daemon`), also reachable via the `ndi` dispatcher:

```sh
ndi pick                                  # pick or create a project
ndi project myapp [-- cargo test]         # open project terminal or run cmd
ndi proxy [status|set|add|clear]          # manage project proxy netns
ndi agent [run|status|tmux]               # manage project main agent
ndi ask other-project "question"          # message another project's agent
ndi app chromium -- https://example.com   # run sandboxed GUI app
ndi raw chromium                          # bypass GUI wrapper
ndi edit | ndi grant --app foo ro ~/dir   # edit policies
ndi reload | ndi status                   # sync TOMOYO / inspect state
```

## Policy Format

Files live in `~/.config/ndi/{apps/<app>,programs/<prog>,projects/<name>/{_project,<prog>}}`, one directive per line:

```text
root ~/projects/myapp
ro ~/notes
rw ~/Downloads
deny ~/.ssh
internet
localhost
proxy-localhost
proxy socks5h://user:pass@1.2.3.4:1080#nl1
proxy-list ~/proxies.txt
unix /run/user/1000/gnupg/S.gpg-agent.extra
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
