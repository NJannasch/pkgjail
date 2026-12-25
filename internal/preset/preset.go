package preset

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Preset defines default domains and cache/toolchain paths for a package manager.
type Preset struct {
	Name       string
	Domains    []string
	CachePaths []string // RW paths under $HOME
	ToolRO     []string // RO toolchain paths under $HOME (interpreters/shims)
}

// SystemReadOnlyPaths are standard OS read-only paths needed by runtimes.
// Note: /etc/resolv.conf is intentionally omitted when UDP/DNS is blocked,
// since the unsandboxed parent proxy performs DNS resolution for allowed domains.
func SystemReadOnlyPaths(allowUDP bool) []string {
	if runtime.GOOS == "darwin" {
		paths := []string{
			"/usr",
			"/bin",
			"/sbin",
			"/System",
			"/Library/Frameworks",
			"/Library/Developer",
			"/opt/homebrew",
			"/usr/local",
			"/private/etc/ssl",
			"/private/etc/localtime",
			"/private/etc/hosts",
			"/dev/random",
			"/dev/urandom",
			"/dev/zero",
			"/dev/dtracehelper",
		}
		if allowUDP {
			paths = append(paths, "/private/etc/resolv.conf")
		}
		return paths
	}
	paths := []string{
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib64",
		"/etc/ssl",
		"/etc/ca-certificates",
		"/etc/pki",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/passwd",
		"/etc/group",
		"/etc/nsswitch.conf",
		"/etc/hosts",
		"/etc/localtime",
		"/etc/mime.types",
		"/dev/urandom",
		"/dev/zero",
	}
	if allowUDP {
		paths = append(paths, "/etc/resolv.conf")
	}
	return paths
}

// SystemReadWritePaths are minimal device nodes that tools expect to open RW.
func SystemReadWritePaths() []string {
	return []string{
		"/dev/null",
		"/dev/tty",
	}
}

// ForCommand selects a built-in preset based on argv[0].
func ForCommand(cmd string, home string) Preset {
	base := filepath.Base(cmd)
	base = strings.TrimSpace(base)

	join := func(parts ...string) string {
		if home == "" {
			return ""
		}
		all := append([]string{home}, parts...)
		return filepath.Join(all...)
	}

	switch base {
	case "pip", "pip3", "pip3.10", "pip3.11", "pip3.12", "pip3.13":
		return Preset{
			Name:    "pip",
			Domains: []string{"pypi.org", "files.pythonhosted.org", "pypi.python.org"},
			CachePaths: nonEmpty(
				join(".cache", "pip"),
				darwinOnly(join("Library", "Caches", "pip")),
			),
			ToolRO: nonEmpty(
				join(".local", "bin"),
				join(".pyenv", "versions"),
				join(".local", "share", "uv", "python"),
			),
		}
	case "uv":
		return Preset{
			Name:    "uv",
			Domains: []string{"pypi.org", "files.pythonhosted.org", "pypi.python.org"},
			CachePaths: nonEmpty(
				join(".cache", "uv"),
				join(".local", "share", "uv", "python"),
				darwinOnly(join("Library", "Caches", "uv")),
			),
			ToolRO: nonEmpty(
				join(".local", "bin"),
				join(".cargo", "bin"),
				join(".pyenv", "versions"),
			),
		}
	case "npm", "npx":
		return Preset{
			Name:    "npm",
			Domains: []string{"registry.npmjs.org"},
			CachePaths: nonEmpty(
				join(".npm"),
				join(".cache", "npm"),
			),
			ToolRO: nonEmpty(
				join(".nvm", "versions"),
				join(".fnm"),
				join(".volta"),
				join(".local", "bin"),
			),
		}
	case "pnpm":
		return Preset{
			Name:    "pnpm",
			Domains: []string{"registry.npmjs.org"},
			CachePaths: nonEmpty(
				join(".local", "share", "pnpm"),
				join(".cache", "pnpm"),
				darwinOnly(join("Library", "pnpm")),
				darwinOnly(join("Library", "Caches", "pnpm")),
			),
			ToolRO: nonEmpty(
				join(".nvm", "versions"),
				join(".fnm"),
				join(".volta"),
				join(".local", "bin"),
			),
		}
	case "cargo":
		return Preset{
			Name:    "cargo",
			Domains: []string{"crates.io", "static.crates.io", "index.crates.io"},
			CachePaths: nonEmpty(
				join(".cargo", "registry"),
				join(".cargo", "git"),
			),
			ToolRO: nonEmpty(
				join(".cargo", "bin"),
				join(".rustup"),
			),
		}
	case "mvn", "mvnw":
		return Preset{
			Name:    "maven",
			Domains: []string{"repo.maven.apache.org", "repo1.maven.org"},
			CachePaths: nonEmpty(
				join(".m2", "repository"),
			),
			ToolRO: nonEmpty(
				join(".sdkman"),
				join(".local", "bin"),
			),
		}
	case "go":
		return Preset{
			Name:    "go",
			Domains: []string{"proxy.golang.org", "sum.golang.org"},
			CachePaths: nonEmpty(
				join("go", "pkg", "mod"),
				join(".cache", "go-build"),
				darwinOnly(join("Library", "Caches", "go-build")),
			),
			ToolRO: nonEmpty(
				join("go", "bin"),
				join(".local", "bin"),
			),
		}
	default:
		return Preset{
			Name:    "generic",
			Domains: nil,
			ToolRO: nonEmpty(
				join(".local", "bin"),
				join(".cargo", "bin"),
			),
		}
	}
}

// EnsureDir creates a cache directory if its parent exists, so Landlock can
// bind a path rule to it before exec.
func EnsureDir(path string) {
	if path == "" {
		return
	}
	_ = os.MkdirAll(path, 0o755)
}

func darwinOnly(s string) string {
	if runtime.GOOS == "darwin" {
		return s
	}
	return ""
}

func nonEmpty(items ...string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
