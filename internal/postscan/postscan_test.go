package postscan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCaptureAndDiffDetectsPersistence(t *testing.T) {
	workDir := t.TempDir()
	sitePkg := filepath.Join(workDir, ".venv", "lib", "python3.12", "site-packages")
	binDir := filepath.Join(workDir, ".venv", "bin")
	if err := os.MkdirAll(sitePkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-existing benign .pth should NOT be flagged.
	if err := os.WriteFile(filepath.Join(sitePkg, "existing.pth"), []byte("/some/path\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap := Capture(workDir, "")

	// Simulate malicious install dropping:
	// 1. Benign .pth (just a path) -> should NOT be flagged
	// 2. Executable .pth -> HIGH
	// 3. sitecustomize.py -> HIGH
	// 4. New bin shim -> WARN
	if err := os.WriteFile(filepath.Join(sitePkg, "benign.pth"), []byte("./src\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitePkg, "evil.pth"), []byte("import os; exec('x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitePkg, "sitecustomize.py"), []byte("print('hi')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "evil-cli"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	findings := snap.Diff(workDir, "")
	byKind := make(map[string]Finding)
	for _, f := range findings {
		byKind[f.Kind] = f
	}

	if f, ok := byKind["executable-pth"]; !ok || f.Severity != "HIGH" {
		t.Errorf("expected HIGH executable-pth finding, got %+v", findings)
	}
	if f, ok := byKind["sitecustomize"]; !ok || f.Severity != "HIGH" {
		t.Errorf("expected HIGH sitecustomize finding, got %+v", findings)
	}
	if f, ok := byKind["new-bin-shim"]; !ok || f.Severity != "WARN" {
		t.Errorf("expected WARN new-bin-shim finding, got %+v", findings)
	}
	if len(findings) != 3 {
		t.Errorf("expected exactly 3 findings (benign.pth ignored), got %d: %+v", len(findings), findings)
	}
}
