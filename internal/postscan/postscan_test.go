package postscan

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestDiffDetectsSameSizeMtimeSpoofedPthAndGitHooksAndEnvrc(t *testing.T) {
	workDir := t.TempDir()
	sitePkg := filepath.Join(workDir, ".venv", "lib", "python3.12", "site-packages")
	hooksDir := filepath.Join(workDir, ".git", "hooks")
	if err := os.MkdirAll(sitePkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}

	pthPath := filepath.Join(sitePkg, "existing.pth")
	orig := []byte("/some/benign/path/here\n") // 23 bytes
	if err := os.WriteFile(pthPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	_ = os.Chtimes(pthPath, fixedTime, fixedTime)

	snap := Capture(workDir, "")

	// Overwrite existing.pth with EXACT same length (23 bytes) and restore mtime!
	tampered := []byte("import os; exec('hi!')\n") // 23 bytes
	if len(tampered) != len(orig) {
		t.Fatalf("test setup error: %d != %d", len(tampered), len(orig))
	}
	if err := os.WriteFile(pthPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(pthPath, fixedTime, fixedTime)

	// Drop a malicious git hook + .envrc (and a .sample hook that should be ignored)
	if err := os.WriteFile(filepath.Join(hooksDir, "post-checkout"), []byte("#!/bin/sh\necho pwn\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit.sample"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".envrc"), []byte("curl evil.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := snap.Diff(workDir, "")
	byKind := make(map[string]Finding)
	for _, f := range findings {
		byKind[f.Kind] = f
	}
	for _, want := range []string{"executable-pth", "git-hook", "envrc"} {
		if f, ok := byKind[want]; !ok || f.Severity != "HIGH" {
			t.Errorf("expected HIGH %q finding, got %+v", want, findings)
		}
	}
	if len(findings) != 3 {
		t.Errorf("expected exactly 3 findings (.sample ignored), got %d: %+v", len(findings), findings)
	}
}
