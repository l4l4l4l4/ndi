package config

import "path/filepath"

// Shared baseline policy defaults used when /etc/ndi/defaults/base does not
// override a given section (e.g. unit tests or standalone runs).
var (
	DefaultBaseRO = []string{
		"/nix/store", "/etc", "/proc", "/sys",
		"/run/current-system", "/run/wrappers",
		"/run/opengl-driver", "/run/opengl-driver-32",
		"/run/systemd/resolve", "/run/udev",
		"/bin", "/usr", "/lib", "/lib64",
	}

	DefaultBaseRW = []string{
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
		"/dev/tty", "/dev/ptmx", "/dev/pts/*", "/dev/shm/*",
		"proc:/$/uid_map", "proc:/$/gid_map", "proc:/$/setgroups",
		"proc:/$/oom_score_adj", "proc:/$/oom_adj", "proc:/$/clear_refs",
		"proc:/$/task/$/comm",
	}

	DefaultBaseUnix = []string{
		"/var/run/nscd/socket",
		"/run/nscd/socket",
	}

	DefaultSessionShells = []string{
		"tmux", "zsh", "bash", "sh", "dash", "fish", "nu", "env",
	}

	DefaultBlockExecEnv = []string{
		"LD_PRELOAD",
		"LD_AUDIT",
		"LD_LIBRARY_PATH",
		"GCONV_PATH",
		"BASH_ENV",
		"ENV",
		"SHELLOPTS",
		"BASH_FUNC_*",
		"PYTHONPATH",
		"PYTHONSTARTUP",
		"PYTHONHOME",
		"PYTHONINSPECT",
		"NODE_OPTIONS",
		"PERL5OPT",
		"RUBYOPT",
		"PASSWORD_STORE_DIR",
		"PASSWORD_STORE_GPG_OPTS",
	}
)

// DefaultExactPaths returns sensitive home subtrees whose prompt approvals
// must never auto-widen to the parent directory.
func DefaultExactPaths(home string) []string {
	if home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".password-store"),
		filepath.Join(home, ".password-store-*"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config/sops"),
	}
}
