package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NJannasch/pkgjail/internal/configfile"
	"github.com/NJannasch/pkgjail/internal/envscrub"
	"github.com/NJannasch/pkgjail/internal/postscan"
	"github.com/NJannasch/pkgjail/internal/preset"
	"github.com/NJannasch/pkgjail/internal/proxy"
	"github.com/NJannasch/pkgjail/internal/sandbox"
)

var version = "0.3.0"

const (
	childConfigEnv = "_PKGJAIL_CHILD_CONFIG"
)

type cliOptions struct {
	configPath           string
	trustCwdConfig       bool
	allowNoTCPEnforce    bool
	warnOnly             bool
	allowDomains         []string
	allowRW              []string
	allowRO              []string
	allowListenPorts     []uint16
	allowConnectPorts    []uint16
	passEnv              []string
	allowUDP             bool
	noScan               bool
	verbose              bool
	dryRun               bool
	showVersion          bool
	showHelp             bool
	cmdArgs              []string
}

func main() {
	// Internal re-exec path: apply Landlock + seccomp on this thread and exec target.
	if rawCfg := os.Getenv(childConfigEnv); rawCfg != "" {
		runChild(rawCfg)
		return
	}

	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: %v\n", err)
		os.Exit(2)
	}
	if opts.showVersion {
		fmt.Printf("pkgjail %s\n", version)
		return
	}
	if opts.showHelp || len(opts.cmdArgs) == 0 {
		printUsage()
		if len(opts.cmdArgs) == 0 && !opts.showHelp {
			os.Exit(2)
		}
		return
	}

	os.Exit(runParent(opts))
}

func runChild(rawCfg string) {
	var cfg sandbox.Config
	if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail child: decode config: %v\n", err)
		os.Exit(1)
	}
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "pkgjail child: missing command\n")
		os.Exit(1)
	}

	// Strip internal handoff env var before exec'ing target command.
	cleanEnv := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, childConfigEnv+"=") {
			cleanEnv = append(cleanEnv, kv)
		}
	}

	if err := sandbox.ExecSandboxed(cfg, os.Args[1:], cleanEnv); err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail child: %v\n", err)
		os.Exit(1)
	}
}

func runParent(opts cliOptions) int {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: getwd: %v\n", err)
		return 1
	}
	home, _ := os.UserHomeDir()

	// Load explicit --config, or CWD pkgjail.yaml ONLY if --trust-cwd-config is set.
	// Never silently trust a config file from an untrusted repository checkout.
	loadedConfigPath := opts.configPath
	if loadedConfigPath == "" {
		if discovered := configfile.Discover(cwd); discovered != "" {
			if opts.trustCwdConfig {
				loadedConfigPath = discovered
			} else {
				fmt.Fprintf(os.Stderr, "[pkgjail] ignoring untrusted config %q in current directory (pass --trust-cwd-config or --config to load)\n", filepath.Base(discovered))
			}
		}
	}
	if loadedConfigPath != "" {
		fileCfg, err := configfile.Load(expandPath(loadedConfigPath, home))
		if err != nil {
			fmt.Fprintf(os.Stderr, "pkgjail: load config %q: %v\n", loadedConfigPath, err)
			return 1
		}
		for _, envKey := range fileCfg.PassEnv {
			if isDangerousConfigEnv(envKey) {
				fmt.Fprintf(os.Stderr, "pkgjail: refusing dangerous pass_env %q in config %q\n", envKey, loadedConfigPath)
				return 1
			}
		}
		opts.allowDomains = append(fileCfg.AllowDomains, opts.allowDomains...)
		opts.allowRW = append(fileCfg.AllowRW, opts.allowRW...)
		opts.allowRO = append(fileCfg.AllowRO, opts.allowRO...)
		opts.allowListenPorts = append(fileCfg.AllowListenPorts, opts.allowListenPorts...)
		opts.allowConnectPorts = append(fileCfg.AllowConnectPorts, opts.allowConnectPorts...)
		opts.passEnv = append(fileCfg.PassEnv, opts.passEnv...)
		if fileCfg.AllowUDP != nil && !opts.allowUDP {
			opts.allowUDP = *fileCfg.AllowUDP
		}
		if fileCfg.NoScan != nil && !opts.noScan {
			opts.noScan = *fileCfg.NoScan
		}
	}

	p := preset.ForCommand(opts.cmdArgs[0], home)

	domains := dedupStrings(append(append([]string{}, p.Domains...), opts.allowDomains...))

	// Private per-invocation temp dir so installers cannot read host /tmp secrets.
	privTmp, err := os.MkdirTemp("", "pkgjail-tmp-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: create private temp dir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(privTmp)

	// Ensure preset cache directories exist so Landlock can bind rules to them.
	for _, cacheDir := range p.CachePaths {
		preset.EnsureDir(cacheDir)
	}

	roPaths := append([]string{}, preset.SystemReadOnlyPaths(opts.allowUDP)...)
	roPaths = append(roPaths, p.ToolRO...)
	if binPath, err := exec.LookPath(opts.cmdArgs[0]); err == nil {
		if resolved, err := filepath.EvalSymlinks(binPath); err == nil {
			roPaths = append(roPaths, filepath.Dir(resolved))
		}
		roPaths = append(roPaths, filepath.Dir(binPath))
	}
	for _, extra := range opts.allowRO {
		roPaths = append(roPaths, expandPath(extra, home))
	}

	rwPaths := append([]string{}, preset.SystemReadWritePaths()...)
	rwPaths = append(rwPaths, cwd, privTmp)
	rwPaths = append(rwPaths, p.CachePaths...)
	if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
		rwPaths = append(rwPaths, venv)
	}
	for _, extra := range opts.allowRW {
		rwPaths = append(rwPaths, expandPath(extra, home))
	}

	roPaths = dedupStrings(roPaths)
	rwPaths = dedupStrings(rwPaths)

	status, err := sandbox.PlatformStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: %v\n", err)
		return 1
	}

	if opts.dryRun {
		printDryRun(p.Name, loadedConfigPath, status, domains, roPaths, rwPaths, opts)
		return 0
	}

	if !status.Supported {
		fmt.Fprintf(os.Stderr, "pkgjail: %s (refusing to run unsandboxed)\n", status.Detail)
		return 1
	}
	if !status.EnforcesTCP {
		if !opts.allowNoTCPEnforce {
			fmt.Fprintf(os.Stderr, "pkgjail: %s lacks kernel TCP port enforcement; refusing fail-open run (upgrade to Linux 6.7+ or pass --allow-no-tcp-enforcement)\n", status.Detail)
			return 1
		}
		fmt.Fprintf(os.Stderr, "[pkgjail] WARNING: %s lacks kernel TCP enforcement; direct TCP bypasses proxy\n", status.Detail)
	}

	// Start ephemeral loopback allowlist proxy.
	srv, err := proxy.Start(domains, opts.verbose, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: %v\n", err)
		return 1
	}
	defer srv.Close()

	connectPorts := append([]uint16{srv.Port()}, opts.allowConnectPorts...)

	sbCfg := sandbox.Config{
		ReadOnlyPaths:     roPaths,
		ReadWritePaths:    rwPaths,
		EnforceTCP:        status.EnforcesTCP,
		AllowConnectPorts: connectPorts,
		AllowListenPorts:  opts.allowListenPorts,
		BlockUDP:          !opts.allowUDP,
	}
	cfgJSON, err := json.Marshal(sbCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: marshal sandbox config: %v\n", err)
		return 1
	}

	childEnv := envscrub.Build(opts.passEnv, srv.URL(), privTmp, map[string]string{
		childConfigEnv: string(cfgJSON),
	})

	if opts.verbose {
		fmt.Fprintf(os.Stderr, "[pkgjail] preset=%s backend=%s (%s) proxy=%s domains=%v udp_blocked=%v\n",
			p.Name, status.Backend, status.Detail, srv.URL(), domains, !opts.allowUDP)
	}

	// Capture pre-install snapshot for post-install persistence diffing.
	var preSnap *postscan.Snapshot
	if !opts.noScan {
		preSnap = postscan.Capture(cwd, os.Getenv("VIRTUAL_ENV"))
	}

	selfExe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pkgjail: resolve self executable: %v\n", err)
		return 1
	}

	cmd := exec.Command(selfExe, opts.cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = childEnv

	runErr := cmd.Run()

	// Report proxy blocks if any occurred.
	stats := srv.Stats()
	if stats.Blocked > 0 {
		fmt.Fprintf(os.Stderr, "\n[pkgjail] SUMMARY: blocked %d outbound request(s) to non-allowlisted host(s): %v\n",
			stats.Blocked, stats.BlockedHosts)
	}

	// Run post-install persistence scan.
	highFindings := 0
	if preSnap != nil {
		findings := preSnap.Diff(cwd, os.Getenv("VIRTUAL_ENV"))
		for _, f := range findings {
			if f.Severity == "HIGH" {
				highFindings++
			}
			fmt.Fprintf(os.Stderr, "[pkgjail] POST-SCAN [%s] %s: %s (%s)\n",
				f.Severity, f.Kind, f.Path, f.Detail)
		}
		if highFindings > 0 {
			fmt.Fprintf(os.Stderr, "[pkgjail] ALERT: %d high-severity persistence artifact(s) detected!\n", highFindings)
		}
	}

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "pkgjail: exec failed: %v\n", runErr)
		return 1
	}
	if highFindings > 0 && !opts.warnOnly {
		return 42
	}
	return 0
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			opts.cmdArgs = args[i+1:]
			return opts, nil
		}
		if !strings.HasPrefix(a, "-") {
			opts.cmdArgs = args[i:]
			return opts, nil
		}
		switch a {
		case "-h", "--help":
			opts.showHelp = true
		case "-V", "--version":
			opts.showVersion = true
		case "-v", "--verbose":
			opts.verbose = true
		case "--dry-run":
			opts.dryRun = true
		case "--allow-udp":
			opts.allowUDP = true
		case "--no-scan":
			opts.noScan = true
		case "--trust-cwd-config":
			opts.trustCwdConfig = true
		case "--allow-no-tcp-enforcement":
			opts.allowNoTCPEnforce = true
		case "--warn-only":
			opts.warnOnly = true
		case "-c", "--config":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--config requires a file path")
			}
			i++
			opts.configPath = args[i]
		case "--allow-domain":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--allow-domain requires a value")
			}
			i++
			opts.allowDomains = append(opts.allowDomains, args[i])
		case "--allow-rw":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--allow-rw requires a value")
			}
			i++
			opts.allowRW = append(opts.allowRW, args[i])
		case "--allow-ro":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--allow-ro requires a value")
			}
			i++
			opts.allowRO = append(opts.allowRO, args[i])
		case "--allow-listen-port":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--allow-listen-port requires a port number")
			}
			i++
			p, err := parsePort(args[i])
			if err != nil {
				return opts, fmt.Errorf("--allow-listen-port: %w", err)
			}
			opts.allowListenPorts = append(opts.allowListenPorts, p)
		case "--allow-connect-port":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--allow-connect-port requires a port number")
			}
			i++
			p, err := parsePort(args[i])
			if err != nil {
				return opts, fmt.Errorf("--allow-connect-port: %w", err)
			}
			opts.allowConnectPorts = append(opts.allowConnectPorts, p)
		case "--pass-env":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--pass-env requires a value")
			}
			i++
			opts.passEnv = append(opts.passEnv, args[i])
		default:
			return opts, fmt.Errorf("unknown flag %q (use -- before wrapped command)", a)
		}
	}
	return opts, nil
}

func isDangerousConfigEnv(k string) bool {
	upper := strings.ToUpper(strings.TrimSpace(k))
	for _, prefix := range []string{"LD_", "DYLD_", "PYTHON", "NODE_OPTIONS", "BASH_ENV", "ENV", "GCONV_PATH"} {
		if upper == prefix || strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func parsePort(s string) (uint16, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q (expected 1-65535)", s)
	}
	return uint16(v), nil
}

func expandPath(p, home string) string {
	if strings.HasPrefix(p, "~/") && home != "" {
		p = filepath.Join(home, p[2:])
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func printDryRun(presetName, configPath string, status sandbox.Status, domains, roPaths, rwPaths []string, opts cliOptions) {
	fmt.Printf("pkgjail %s (dry-run)\n", version)
	fmt.Printf("  preset:       %s\n", presetName)
	if configPath != "" {
		fmt.Printf("  config:       %s\n", configPath)
	}
	fmt.Printf("  sandbox:      %s (%s, TCP restrict: %v)\n", status.Backend, status.Detail, status.EnforcesTCP)
	fmt.Printf("  UDP blocked:  %v\n", !opts.allowUDP)
	fmt.Printf("  command:      %v\n", opts.cmdArgs)
	fmt.Printf("  domains:      %v\n", domains)
	if len(opts.allowListenPorts) > 0 {
		fmt.Printf("  listen ports: %v\n", opts.allowListenPorts)
	}
	if len(opts.allowConnectPorts) > 0 {
		fmt.Printf("  connect ports:%v\n", opts.allowConnectPorts)
	}
	fmt.Printf("  read-write:   %v\n", rwPaths)
	fmt.Printf("  read-only:    %v\n", roPaths)
}

func printUsage() {
	fmt.Print(`pkgjail — zero-dependency Linux (Landlock) & macOS (Seatbelt) wrapper for package managers

USAGE
  pkgjail [flags] [--] <command> [args...]

EXAMPLES
  pkgjail pip install requests
  pkgjail uv pip install fastapi
  pkgjail npm install
  pkgjail --allow-domain github.com --allow-domain objects.githubusercontent.com npm install
  pkgjail --dry-run uv sync

FLAGS
  -c, --config <FILE>         Load explicit YAML config file
  --trust-cwd-config          Opt in to loading pkgjail.yaml from current directory
  --allow-domain <HOST>       Add domain (or *.wildcard) to proxy allowlist (repeatable)
  --allow-rw <PATH>           Add read-write path to Landlock ruleset (repeatable)
  --allow-ro <PATH>           Add read-only path to Landlock ruleset (repeatable)
  --allow-listen-port <PORT>  Allow inbound TCP bind on port, e.g. 8000 for FastAPI (repeatable)
  --allow-connect-port <PORT> Allow direct TCP connect to port, e.g. 5432 for Postgres (repeatable)
  --pass-env <VAR>            Pass an additional host env var through scrubbing (repeatable)
  --allow-udp                 Disable seccomp-bpf UDP socket blocking
  --allow-no-tcp-enforcement  Allow running on Linux kernels < 6.7 (Landlock ABI < 4) without TCP lock
  --no-scan                   Skip post-install .pth / sitecustomize / git-hook / bin-shim scan
  --warn-only                 Do not exit non-zero on HIGH post-install persistence findings
  --dry-run                   Show effective policy without executing
  -v, --verbose               Log allowed proxy connections and sandbox metadata
  -V, --version               Print version
  -h, --help                  Show this help

CONFIG FILE (explicit --config <file>, or --trust-cwd-config for trusted repos)
  allow_domains:
    - artifactory.internal.corp
    - "*.maven.internal.corp"
  allow_rw:
    - ~/.m2/repository
  allow_listen_ports: [8000]
  pass_env:
    - UV_INDEX_URL
`)
}
