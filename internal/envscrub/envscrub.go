package envscrub

import (
	"os"
	"sort"
	"strings"
)

// DefaultAllowlist is the minimal set of non-secret environment variables
// passed to sandboxed package managers.
var DefaultAllowlist = []string{
	"PATH",
	"HOME",
	"USER",
	"LOGNAME",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
	"TERM",
	"TZ",
	"SHELL",
	"XDG_CACHE_HOME",
	"XDG_CONFIG_HOME",
	"XDG_DATA_HOME",
	"VIRTUAL_ENV",
	"CONDA_PREFIX",
	"UV_CACHE_DIR",
	"UV_PYTHON",
	"UV_PROJECT_ENVIRONMENT",
	"PIP_CACHE_DIR",
	"NPM_CONFIG_CACHE",
	"CARGO_HOME",
	"RUSTUP_HOME",
	"GOPATH",
	"GOMODCACHE",
	"GOCACHE",
	"GOTOOLCHAIN",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
}

// Build constructs a scrubbed environment containing only allowlisted keys,
// forced proxy settings, and a private temporary directory.
func Build(extraPass []string, proxyURL string, tmpDir string, extraSet map[string]string) []string {
	allowed := make(map[string]bool, len(DefaultAllowlist)+len(extraPass))
	for _, k := range DefaultAllowlist {
		allowed[k] = true
	}
	for _, k := range extraPass {
		k = strings.TrimSpace(k)
		if k != "" {
			allowed[k] = true
		}
	}

	envMap := make(map[string]string)
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		if allowed[k] {
			envMap[k] = kv[idx+1:]
		}
	}

	// Force all proxy-aware clients through the ephemeral loopback allowlist proxy.
	if proxyURL != "" {
		envMap["HTTP_PROXY"] = proxyURL
		envMap["HTTPS_PROXY"] = proxyURL
		envMap["http_proxy"] = proxyURL
		envMap["https_proxy"] = proxyURL
		envMap["ALL_PROXY"] = proxyURL
		envMap["all_proxy"] = proxyURL
		envMap["NO_PROXY"] = ""
		envMap["no_proxy"] = ""
		// Node 22+/24+ built-in fetch() requires this to respect HTTP(S)_PROXY.
		envMap["NODE_USE_ENV_PROXY"] = "1"
	}

	if tmpDir != "" {
		envMap["TMPDIR"] = tmpDir
		envMap["TEMP"] = tmpDir
		envMap["TMP"] = tmpDir
	}

	for k, v := range extraSet {
		envMap[k] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}
