# pkgjail

[![Guide](https://img.shields.io/badge/sandboxing%20guide-njannasch.dev-10b981)](https://njannasch.dev/guides/sandboxing-ai-agents-linux/)

**Sandbox `pip`, `uv`, `npm`, `pnpm`, `cargo`, `go`, `mvn` — and your Python/Node apps — without Docker, VMs, or root.**

A single ~5 MB static binary written in pure Go standard library (**0 external dependencies** in `go.mod`). Runs in **~5 ms** using native Linux Landlock + seccomp-bpf and macOS Seatbelt.

Engineering write-ups: [Linux AI Agent Sandboxing Guide](https://njannasch.dev/guides/sandboxing-ai-agents-linux/) · [Catching PyPI Supply-Chain Attacks on a Mini PC](https://njannasch.dev/blog/catching-pypi-supply-chain-attacks-mini-pc/).

![pkgjail 4-layer architecture](docs/architecture.png)

---

## Why `pkgjail`?

When you run `pip install`, `uv sync`, or `npm install`, third-party packages can execute arbitrary code (`setup.py`, `postinstall`, `build.rs`) with **your full user permissions** — reading `~/.ssh`, `~/.aws`, sibling repos, and environment secrets, then sending them to Telegram, `webhook.site`, or via DNS queries.

`pkgjail` puts a lightweight kernel jail around the command in **4 layers**:

| Layer | What It Allows | What It Blocks |
| :--- | :--- | :--- |
| **1. Filesystem** (Landlock / Seatbelt) | Current project dir, `$VIRTUAL_ENV`, package cache, private `TMPDIR` | `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.npmrc`, `~/.pypirc`, `/proc`, sibling repos, `~/.bashrc` |
| **2. Network** (Loopback Proxy + Kernel TCP + Seccomp UDP) | Outbound HTTPS **only** to the package registry (`pypi.org`, `registry.npmjs.org`, `crates.io`) via a local allowlist proxy | Direct TCP `443`, raw IPs, `api.telegram.org`, `webhook.site`, and **UDP/DNS exfiltration** (including `127.0.0.53:53`) |
| **3. Environment** (Allowlist Scrubber) | Safe basics (`PATH`, `HOME`, `LANG`, `VIRTUAL_ENV`) + forced `HTTP(S)_PROXY` | `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, and all other host secrets |
| **4. Post-Install Scan** (<20 ms diff) | Normal packages & wheels | Flags newly dropped executable `.pth` files, `sitecustomize.py`, and unexpected `bin/` shims |

> **Honest limitation:** Install-time sandboxing stops malicious install hooks and catches `.pth` persistence, **not** clean prebuilt wheels whose payload only fires later during normal `import` (e.g., `adalflow`). To contain runtime/import-time payloads too, run your app itself inside `pkgjail` (see [Runtime Isolation](#run-apps--web-servers-runtime-isolation)).

---

## Install (No Root Required)

### Option 1 — Prebuilt Static Binary (Linux & macOS, SHA256-verified)

```bash
curl -fsSL https://raw.githubusercontent.com/NJannasch/pkgjail/main/install.sh | sh
```

Downloads `pkgjail_<os>_<arch>` + `checksums.txt` from GitHub Releases, verifies SHA256, and installs to `~/.local/bin/pkgjail`.

### Option 2 — Build From Source via Go (0 External Dependencies)

```bash
go install github.com/NJannasch/pkgjail/cmd/pkgjail@latest
```

### Option 3 — Local Checkout

```bash
make build && make test && make install
```

---

## Quickstart

### Wrap Package Managers Directly

```bash
pkgjail pip install requests
pkgjail uv pip install fastapi
pkgjail npm install
pkgjail pnpm install
pkgjail cargo build
```

Preview the exact sandbox policy without executing anything:

```bash
pkgjail --dry-run uv pip install requests
```

### Use Transparently via Shell Aliases

Add to `~/.bashrc` or `~/.zshrc`:

```bash
alias pip='pkgjail pip'
alias pip3='pkgjail pip3'
alias uv='pkgjail uv'
alias npm='pkgjail npm'
alias pnpm='pkgjail pnpm'
```

*(Need to bypass once? Prefix with a backslash: `\npm install`.)*

### Run Apps & Web Servers (Runtime Isolation)

You can also jail a downstream app (like FastAPI / `uvicorn`) so a compromised dependency firing at `import` or request time still cannot read host secrets or exfiltrate data:

```bash
pkgjail \
  --allow-listen-port 8000 \
  --allow-connect-port 5432 \
  --allow-domain api.openai.com \
  --pass-env OPENAI_API_KEY \
  --pass-env DATABASE_URL \
  -- uvicorn app:app --host 127.0.0.1 --port 8000
```

### Config File (`--config` or `--trust-cwd-config`)

For private Artifactory/Nexus mirrors, Maven, prebuilt binary downloads (`esbuild`, `sharp`, `playwright`), or team-wide policies, pass **`--config /path/to/policy.yaml`** (or opt into a trusted project-local `pkgjail.yaml` with **`--trust-cwd-config`** — untrusted repo configs in the current directory are ignored by default):

```yaml
# pkgjail.yaml
allow_domains:
  - artifactory.internal.corp
  - "*.maven.internal.corp"
  - objects.githubusercontent.com

allow_rw:
  - ~/.m2/repository

allow_listen_ports:
  - 8000

allow_connect_ports:
  - 5432

pass_env:
  - UV_INDEX_URL
  - ARTIFACTORY_USER
```

```bash
# Explicitly trust a project-local ./pkgjail.yaml in a trusted repo
pkgjail --trust-cwd-config uv sync

# Or point to a shared company/team config file (recommended)
pkgjail --config ~/.config/pkgjail/artifactory.yaml mvn test
```

### Use in GitHub Actions / CI

Pin the composite GitHub Action by commit SHA (it installs the SHA256-verified binary pinned to that release via the checked-in `install.sh`):

```yaml
- name: Install dependencies (sandboxed)
  uses: NJannasch/pkgjail@v0.3.0 # pin to commit SHA in production
  with:
    run: uv sync   # or: npm ci / cargo fetch --locked / go mod download
```

Or omit `run:` to just put `pkgjail` onto `PATH` for subsequent steps:

```yaml
- uses: NJannasch/pkgjail@v0.3.0 # pin to commit SHA in production
- run: pkgjail npm ci
```

---

## Performance & Requirements

- **Overhead:** ~5 ms startup, **0%** steady-state CPU/RAM/HTTP overhead (native host execution after `exec`).
- **Linux:** Kernel **5.13+** (Landlock FS) — **6.7+ recommended** for kernel TCP port enforcement (ABI v4+). Works unprivileged even on Ubuntu 24.04+ with `apparmor_restrict_unprivileged_userns=1`.
- **macOS:** macOS **12+** (Intel & Apple Silicon) via built-in Seatbelt (`/usr/bin/sandbox-exec`), unprivileged.
- **Windows:** Supported via **WSL2** (native Windows without admin cannot enforce per-process TCP filtering).
- **Build:** Go 1.22+, `CGO_ENABLED=0`, zero external dependencies.

---

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE) for details.
