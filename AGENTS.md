# pkgjail — Repository Guidance

Zero-dependency Go CLI that sandboxes package managers (`pip`, `uv`, `npm`, `pnpm`, `cargo`) using Linux Landlock (FS + TCP ABI v4), seccomp-bpf UDP blocking, an ephemeral domain-allowlist loopback proxy, environment scrubbing, and post-install persistence scanning.

## Principles
- **Zero external dependencies:** `go.mod` must remain standard-library-only (`CGO_ENABLED=0`).
- **Fail closed:** Never silently degrade network or filesystem enforcement without an explicit flag or warning.
- **Linux-first:** Sandbox enforcement uses direct Linux syscalls (`landlock_*`, `prctl` + `SECCOMP_MODE_FILTER`) via the re-exec child pattern (`runtime.LockOSThread()` + `syscall.Exec`).

## Verification
```bash
go test -v ./...
make build
```
