//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const sandboxExecPath = "/usr/bin/sandbox-exec"

// PlatformStatus reports macOS Seatbelt availability.
func PlatformStatus() (Status, error) {
	if _, err := os.Stat(sandboxExecPath); err != nil {
		return Status{
			Backend:   "seatbelt",
			Supported: false,
			Detail:    "/usr/bin/sandbox-exec not found",
		}, nil
	}
	return Status{
		Backend:     "seatbelt",
		Supported:   true,
		EnforcesFS:  true,
		EnforcesTCP: true,
		EnforcesUDP: true,
		Detail:      "macOS Seatbelt (/usr/bin/sandbox-exec)",
	}, nil
}

// ExecSandboxed resolves symlinks (critical on macOS where /tmp -> /private/tmp
// and /var -> /private/var), builds an ephemeral SBPL profile, and execs
// /usr/bin/sandbox-exec around the target command.
func ExecSandboxed(cfg Config, argv []string, env []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("no command specified")
	}
	if _, err := os.Stat(sandboxExecPath); err != nil {
		return fmt.Errorf("seatbelt binary missing: %w", err)
	}

	binPath, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("lookup %q: %w", argv[0], err)
	}

	resolvedCfg := Config{
		ReadOnlyPaths:     resolveDarwinPaths(cfg.ReadOnlyPaths),
		ReadWritePaths:    resolveDarwinPaths(cfg.ReadWritePaths),
		EnforceTCP:        cfg.EnforceTCP,
		AllowConnectPorts: cfg.AllowConnectPorts,
		AllowListenPorts:  cfg.AllowListenPorts,
		BlockUDP:          cfg.BlockUDP,
	}

	profile := BuildSBPLProfile(resolvedCfg)
	execArgv := make([]string, 0, len(argv)+3)
	execArgv = append(execArgv, sandboxExecPath, "-p", profile, binPath)
	execArgv = append(execArgv, argv[1:]...)

	return syscall.Exec(sandboxExecPath, execArgv, env)
}

func resolveDarwinPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths)*2)
	out := make([]string, 0, len(paths)*2)
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			continue
		}
		add(p)
		if real, err := filepath.EvalSymlinks(p); err == nil {
			add(real)
		}
	}
	return out
}
