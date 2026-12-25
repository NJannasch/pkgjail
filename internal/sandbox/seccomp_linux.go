//go:build linux

package sandbox

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	prSetSeccomp      = 22
	seccompModeFilter = 2

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000

	auditArchX86_64  = 0xc000003e
	auditArchAArch64 = 0xc00000b7

	bpfLD  = 0x00
	bpfW   = 0x00
	bpfABS = 0x20
	bpfALU = 0x04
	bpfAND = 0x50
	bpfK   = 0x00
	bpfJMP = 0x05
	bpfJEQ = 0x10
	bpfRET = 0x06

	seccompDataOffsetNr    = 0
	seccompDataOffsetArch  = 4
	seccompDataOffsetArg0  = 16
	seccompDataOffsetArg1  = 24
	sockTypeMask           = 0xff
)

type sockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *sockFilter
}

// BlockUDP installs a minimal seccomp-bpf filter that returns EPERM for
// socket(AF_INET|AF_INET6, SOCK_DGRAM, ...). This prevents DNS exfiltration
// both to external resolvers and to local systemd-resolved (127.0.0.53:53),
// while keeping AF_UNIX sockets and TCP (restricted by Landlock) working.
func BlockUDP() error {
	var arch, sysSocket uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = auditArchX86_64
		sysSocket = 41
	case "arm64":
		arch = auditArchAArch64
		sysSocket = 198
	default:
		return fmt.Errorf("seccomp UDP filter unsupported on GOARCH=%s", runtime.GOARCH)
	}

	if err := setNoNewPrivs(); err != nil {
		return err
	}

	eperm := uint32(seccompRetErrno | uint32(syscall.EPERM))

	filter := []sockFilter{
		// 0: load arch
		{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetArch},
		// 1: if arch == expected -> 3, else -> 2
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: arch},
		// 2: reject unexpected compat arch
		{Code: bpfRET | bpfK, K: eperm},
		// 3: load syscall nr
		{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetNr},
		// 4: if nr == SYS_SOCKET -> 5, else -> 11 (ALLOW)
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 6, K: sysSocket},
		// 5: load args[0] (domain)
		{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetArg0},
		// 6: if domain == AF_INET -> 8, else -> 7
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: uint32(syscall.AF_INET)},
		// 7: if domain == AF_INET6 -> 8, else -> 11 (ALLOW)
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 3, K: uint32(syscall.AF_INET6)},
		// 8: load args[1] (type)
		{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetArg1},
		// 9: type &= 0xFF (strip SOCK_NONBLOCK / SOCK_CLOEXEC)
		{Code: bpfALU | bpfAND | bpfK, K: sockTypeMask},
		// 10: if type == SOCK_DGRAM -> 12 (EPERM), else -> 11 (ALLOW)
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: uint32(syscall.SOCK_DGRAM)},
		// 11: allow
		{Code: bpfRET | bpfK, K: seccompRetAllow},
		// 12: deny with EPERM
		{Code: bpfRET | bpfK, K: eperm},
	}

	prog := sockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}

	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRCTL,
		prSetSeccomp,
		seccompModeFilter,
		uintptr(unsafe.Pointer(&prog)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", errno)
	}
	return nil
}
