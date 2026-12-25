//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1
	landlockRuleNetPort          = 2

	prSetNoNewPrivs = 38
	oPath           = 0x200000 // Linux O_PATH (same on amd64 & arm64)

	// Landlock filesystem access flags (ABI v1..v3).
	fsExecute    uint64 = 1 << 0
	fsWriteFile  uint64 = 1 << 1
	fsReadFile   uint64 = 1 << 2
	fsReadDir    uint64 = 1 << 3
	fsRemoveDir  uint64 = 1 << 4
	fsRemoveFile uint64 = 1 << 5
	fsMakeChar   uint64 = 1 << 6
	fsMakeDir    uint64 = 1 << 7
	fsMakeReg    uint64 = 1 << 8
	fsMakeSock   uint64 = 1 << 9
	fsMakeFifo   uint64 = 1 << 10
	fsMakeBlock  uint64 = 1 << 11
	fsMakeSym    uint64 = 1 << 12
	fsRefer      uint64 = 1 << 13 // ABI v2+
	fsTruncate   uint64 = 1 << 14 // ABI v3+

	// Landlock network access flags (ABI v4+).
	netBindTCP    uint64 = 1 << 0
	netConnectTCP uint64 = 1 << 1
)

type landlockRulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
}

type landlockNetPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

// LandlockABI returns the kernel's supported Landlock ABI version (0 if unsupported).
func LandlockABI() (int, error) {
	r1, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		0,
		0,
		landlockCreateRulesetVersion,
	)
	if errno != 0 {
		if errno == syscall.ENOSYS || errno == syscall.EOPNOTSUPP {
			return 0, nil
		}
		return 0, fmt.Errorf("landlock ABI probe failed: %w", errno)
	}
	return int(r1), nil
}

func handledAccessFSForABI(abi int) uint64 {
	flags := fsExecute | fsWriteFile | fsReadFile | fsReadDir |
		fsRemoveDir | fsRemoveFile | fsMakeChar | fsMakeDir |
		fsMakeReg | fsMakeSock | fsMakeFifo | fsMakeBlock | fsMakeSym
	if abi >= 2 {
		flags |= fsRefer
	}
	if abi >= 3 {
		flags |= fsTruncate
	}
	return flags
}

func readOnlyAccess(abi int, isDir bool) uint64 {
	if isDir {
		return fsExecute | fsReadFile | fsReadDir
	}
	return fsExecute | fsReadFile
}

func readWriteAccess(abi int, isDir bool) uint64 {
	if !isDir {
		flags := fsExecute | fsReadFile | fsWriteFile
		if abi >= 3 {
			flags |= fsTruncate
		}
		return flags
	}
	return handledAccessFSForABI(abi)
}

func setNoNewPrivs() error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

// ApplyLandlock enforces filesystem (ABI v1+) and TCP port (ABI v4+) restrictions
// on the calling OS thread and all future children.
func ApplyLandlock(cfg Config) error {
	abi, err := LandlockABI()
	if err != nil {
		return err
	}
	if abi < 1 {
		return errors.New("kernel does not support Landlock")
	}

	attr := landlockRulesetAttr{
		HandledAccessFS: handledAccessFSForABI(abi),
	}
	attrSize := uintptr(8)
	if abi >= 4 && cfg.EnforceTCP {
		attr.HandledAccessNet = netBindTCP | netConnectTCP
		attrSize = 16
	}

	rulesetFd, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(rulesetFd))

	for _, p := range cfg.ReadOnlyPaths {
		if err := addPathRule(int(rulesetFd), p, abi, false); err != nil {
			return fmt.Errorf("landlock RO %q: %w", p, err)
		}
	}
	for _, p := range cfg.ReadWritePaths {
		if err := addPathRule(int(rulesetFd), p, abi, true); err != nil {
			return fmt.Errorf("landlock RW %q: %w", p, err)
		}
	}

	if abi >= 4 && cfg.EnforceTCP {
		for _, port := range cfg.AllowConnectPorts {
			if err := addNetPortRule(int(rulesetFd), port, netConnectTCP); err != nil {
				return fmt.Errorf("landlock connect port %d: %w", port, err)
			}
		}
		for _, port := range cfg.AllowListenPorts {
			if err := addNetPortRule(int(rulesetFd), port, netBindTCP); err != nil {
				return fmt.Errorf("landlock bind port %d: %w", port, err)
			}
		}
	}

	if err := setNoNewPrivs(); err != nil {
		return err
	}

	_, _, errno = syscall.Syscall(sysLandlockRestrictSelf, rulesetFd, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addPathRule(rulesetFd int, path string, abi int, writable bool) error {
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Skip optional system paths that don't exist on this host.
		}
		return err
	}

	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer syscall.Close(fd)

	var access uint64
	if writable {
		access = readWriteAccess(abi, fi.IsDir())
	} else {
		access = readOnlyAccess(abi, fi.IsDir())
	}

	// struct landlock_path_beneath_attr is packed (12 bytes: uint64 + int32).
	var packed [12]byte
	binary.LittleEndian.PutUint64(packed[0:8], access)
	binary.LittleEndian.PutUint32(packed[8:12], uint32(int32(fd)))

	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFd),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&packed[0])),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func addNetPortRule(rulesetFd int, port uint16, access uint64) error {
	rule := landlockNetPortAttr{
		AllowedAccess: access,
		Port:          uint64(port),
	}
	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFd),
		landlockRuleNetPort,
		uintptr(unsafe.Pointer(&rule)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
