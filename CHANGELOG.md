# Changelog

All notable changes to `pkgjail` are documented in this file.

## [0.2.0] - 2026-12-25

### Added
- **Composite GitHub Action (`action.yml`):** Installs a SHA256-verified, version-pinned `pkgjail` binary (using the checked-in `install.sh`, defaulting to `v0.2.0`) and optionally runs a command inside `pkgjail`.
- **Built-in `go` preset:** Allows `proxy.golang.org` + `sum.golang.org`, `~/go/pkg/mod`, and `~/.cache/go-build` (plus `GOPATH`/`GOMODCACHE`/`GOCACHE`/`GOTOOLCHAIN` in env allowlist).
- **Example `pkgjail.yaml`:** Added read-only gitconfig allowlist in the repo root so `go build` VCS stamping works out of the box.
- **Release version stamping:** `release.yml` injects `-X main.version=<tag>` at build time.

## [0.1.0] - 2026-12-25

### Added
- **Zero-dependency Go CLI (`CGO_ENABLED=0`, 0 external modules):** Single static binary (~5.4 MB) for Linux (`amd64`/`arm64`) and macOS (`amd64`/`arm64`), running 100% unprivileged with ~5 ms startup overhead.
- **4-Layer Kernel & User-Space Sandbox:**
  1. **Filesystem Isolation:** Linux Landlock (ABI v1–v8) and macOS Seatbelt (`/usr/bin/sandbox-exec`) allowing read-write only to CWD, `$VIRTUAL_ENV`, package cache, and a private `TMPDIR` while denying `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `/proc`, and sibling repos.
  2. **Network Isolation:** Ephemeral `127.0.0.1` HTTP/HTTPS `CONNECT` domain-allowlist proxy (rejecting raw IP literals and metadata endpoints), Linux Landlock ABI v4 `CONNECT_TCP` port restriction, and a 13-instruction seccomp-bpf filter blocking `AF_INET`/`AF_INET6` `SOCK_DGRAM` sockets (closing UDP/DNS exfiltration including `127.0.0.53:53`).
  3. **Environment Scrubbing:** Strict allowlist-only environment passing with forced `HTTP_PROXY`/`HTTPS_PROXY` and `NODE_USE_ENV_PROXY=1`.
  4. **Post-Install Persistence Scanner:** Fast (<20 ms) pre/post diff of `.venv`, `venv`, `$VIRTUAL_ENV`, and `node_modules/.bin` flagging newly added or modified executable `.pth` files, `sitecustomize.py`/`usercustomize.py`, and binary shims.
- **Built-in Presets:** `pip`, `uv`, `npm`, `pnpm`, `cargo`, `mvn`/`mvnw`, and `generic`.
- **Runtime App Isolation:** `--allow-listen-port` and `--allow-connect-port` flags for running downstream servers (e.g., FastAPI/`uvicorn` + local Postgres/Redis) inside `pkgjail`.
- **YAML Config Support:** Auto-discovered `pkgjail.yaml` in CWD or explicit `-c`/`--config <file>` for private Artifactory/Nexus mirrors, custom paths, ports, and env vars.
- **Installer & CI/CD:** SHA256-verifying `install.sh`, SHA-pinned GitHub Actions CI (`ubuntu-24.04` + `macos-latest`), and automated multi-arch GitHub Releases with `checksums.txt`.
