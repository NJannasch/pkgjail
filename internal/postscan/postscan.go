package postscan

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Finding describes a suspicious or notable persistence artifact introduced
// during a package manager run.
type Finding struct {
	Severity string // "HIGH", "WARN"
	Kind     string // "executable-pth", "sitecustomize", "new-bin-shim"
	Path     string
	Detail   string
}

type fileMeta struct {
	size    int64
	modTime time.Time
}

// Snapshot captures the state of high-risk persistence locations before install.
type Snapshot struct {
	roots []string
	files map[string]fileMeta
}

var suspiciousPthTokens = []string{
	"import ",
	"__import__",
	"exec(",
	"eval(",
	"compile(",
	"subprocess",
	"os.system",
	"os.popen",
	"base64",
	"urllib",
	"socket",
	"http.client",
}

// Capture records existing files under project virtualenvs and node_modules/.bin.
func Capture(workDir string, virtualEnv string) *Snapshot {
	roots := candidateRoots(workDir, virtualEnv)
	snap := &Snapshot{
		roots: roots,
		files: make(map[string]fileMeta),
	}
	for _, root := range roots {
		walkRoot(root, func(path string, info fs.FileInfo) {
			snap.files[path] = fileMeta{size: info.Size(), modTime: info.ModTime()}
		})
	}
	return snap
}

// Diff compares the current filesystem against the pre-install snapshot and
// returns findings for newly added or modified persistence files.
func (s *Snapshot) Diff(workDir string, virtualEnv string) []Finding {
	roots := candidateRoots(workDir, virtualEnv)
	seen := make(map[string]bool)
	var findings []Finding

	for _, root := range roots {
		if seen[root] {
			continue
		}
		seen[root] = true

		walkRoot(root, func(path string, info fs.FileInfo) {
			prev, existed := s.files[path]
			if existed && prev.size == info.Size() && prev.modTime.Equal(info.ModTime()) {
				return
			}

			base := filepath.Base(path)
			lower := strings.ToLower(base)

			switch {
			case lower == "sitecustomize.py" || lower == "usercustomize.py":
				findings = append(findings, Finding{
					Severity: "HIGH",
					Kind:     "sitecustomize",
					Path:     path,
					Detail:   "newly added or modified Python startup hook",
				})
			case strings.HasSuffix(lower, ".pth"):
				if hit := scanExecutablePth(path); hit != "" {
					findings = append(findings, Finding{
						Severity: "HIGH",
						Kind:     "executable-pth",
						Path:     path,
						Detail:   "executable code in .pth file (" + hit + ")",
					})
				}
			case isBinShim(path):
				findings = append(findings, Finding{
					Severity: "WARN",
					Kind:     "new-bin-shim",
					Path:     path,
					Detail:   "new executable shim installed",
				})
			}
		})
	}

	return findings
}

func candidateRoots(workDir string, virtualEnv string) []string {
	candidates := []string{
		filepath.Join(workDir, ".venv"),
		filepath.Join(workDir, "venv"),
		filepath.Join(workDir, "node_modules", ".bin"),
	}
	if virtualEnv != "" {
		candidates = append(candidates, virtualEnv)
	}

	var existing []string
	dedup := make(map[string]bool)
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil || dedup[abs] {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			dedup[abs] = true
			existing = append(existing, abs)
		}
	}
	return existing
}

func walkRoot(root string, fn func(path string, info fs.FileInfo)) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			// Skip deep package internals that cannot contain .pth/sitecustomize/bin shims.
			if name == "__pycache__" || name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		// Only inspect files we care about to keep diffing <20 ms even on huge venvs.
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".pth") ||
			lower == "sitecustomize.py" ||
			lower == "usercustomize.py" ||
			isBinShim(path) {
			if info, err := d.Info(); err == nil {
				fn(path, info)
			}
		}
		return nil
	})
}

func isBinShim(path string) bool {
	parent := filepath.Base(filepath.Dir(path))
	return parent == "bin" || parent == ".bin"
}

func scanExecutablePth(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		for _, tok := range suspiciousPthTokens {
			if strings.Contains(lower, tok) {
				return tok
			}
		}
	}
	return ""
}
