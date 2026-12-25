package configfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkgjail.yaml")

	content := `
# Private Artifactory + Maven + FastAPI example
allow_domains:
  - artifactory.internal.corp  # private mirror
  - "*.maven.internal.corp"

allow_rw: [./custom-cache, "~/.m2/repository"]
allow_ro:
  - /opt/company-certs

allow_listen_ports:
  - 8000
allow_connect_ports: [5432, 6379]

pass_env:
  - UV_INDEX_URL
  - ARTIFACTORY_USER

allow_udp: false
no_scan: true
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := Discover(dir); got != path {
		t.Fatalf("Discover(%q) = %q, want %q", dir, got, path)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if len(cfg.AllowDomains) != 2 || cfg.AllowDomains[0] != "artifactory.internal.corp" || cfg.AllowDomains[1] != "*.maven.internal.corp" {
		t.Errorf("unexpected AllowDomains: %v", cfg.AllowDomains)
	}
	if len(cfg.AllowRW) != 2 || cfg.AllowRW[0] != "./custom-cache" || cfg.AllowRW[1] != "~/.m2/repository" {
		t.Errorf("unexpected AllowRW: %v", cfg.AllowRW)
	}
	if len(cfg.AllowRO) != 1 || cfg.AllowRO[0] != "/opt/company-certs" {
		t.Errorf("unexpected AllowRO: %v", cfg.AllowRO)
	}
	if len(cfg.AllowListenPorts) != 1 || cfg.AllowListenPorts[0] != 8000 {
		t.Errorf("unexpected AllowListenPorts: %v", cfg.AllowListenPorts)
	}
	if len(cfg.AllowConnectPorts) != 2 || cfg.AllowConnectPorts[0] != 5432 || cfg.AllowConnectPorts[1] != 6379 {
		t.Errorf("unexpected AllowConnectPorts: %v", cfg.AllowConnectPorts)
	}
	if len(cfg.PassEnv) != 2 || cfg.PassEnv[0] != "UV_INDEX_URL" {
		t.Errorf("unexpected PassEnv: %v", cfg.PassEnv)
	}
	if cfg.AllowUDP == nil || *cfg.AllowUDP != false {
		t.Errorf("expected AllowUDP=false, got %v", cfg.AllowUDP)
	}
	if cfg.NoScan == nil || *cfg.NoScan != true {
		t.Errorf("expected NoScan=true, got %v", cfg.NoScan)
	}
}
