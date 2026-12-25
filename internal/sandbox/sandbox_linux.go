//go:build linux

package sandbox

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
)

// PlatformStatus probes the Linux kernel for Landlock ABI and seccomp support.
func PlatformStatus() (Status, error) {
	abi, err := LandlockABI()
	if err != nil {
		return Status{}, err
	}
	if abi < 1 {
		return Status{
			Backend:   "landlock",
			Supported: false,
			Detail:    "kernel does not support Landlock (requires Linux 5.13+)",
		}, nil
	}
	return Status{
		Backend:     "landlock",
		Supported:   true,
		EnforcesFS:  true,
		EnforcesTCP: abi >= 4,
		EnforcesUDP: true,
		Detail:      fmt.Sprintf("Landlock ABI v%d + seccomp-bpf", abi),
	}, nil
}

// ExecSandboxed locks the current OS thread, resolves the target binary,
// applies Landlock FS+TCP and optional seccomp-bpf UDP blocking, and replaces
// the process via syscall.Exec.
func ExecSandboxed(cfg Config, argv []string, env []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("no command specified")
	}

	// Resolve binary path BEFORE restricting filesystem (still within PATH).
	binPath, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("lookup %q: %w", argv[0], err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := ApplyLandlock(cfg); err != nil {
		return fmt.Errorf("apply landlock: %w", err)
	}
	if cfg.BlockUDP {
		if err := BlockUDP(); err != nil {
			return fmt.Errorf("apply seccomp UDP block: %w", err)
		}
	}

	return syscall.Exec(binPath, argv, env)
}
