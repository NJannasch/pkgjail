package postscan

import (
	"bufio"
	"crypto/sha256"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Finding describes a suspicious or notable persistence artifact introduced
// during a package manager run.
type Finding struct {
	Severity string // "HIGH", "WARN"
	Kind     string // "executable-pth", "sitecustomize", "git-hook", "envrc", "new-bin-shim"
	Path     string
	Detail   string
}

type fileMeta struct {
	size   int64
	sha256 [32]byte
}

// Snapshot captures cryptographic hashes of high-risk persistence locations
// before install so same-size or mtime-spoofed edits are still detected.
type Snapshot struct {
	roots []string
	files map[string]fileMeta
}

var suspiciousPthTokens = []string{
	"import ",
	"import\t",
	"importlib",
	"__import__",
	"__builtins__",
	"getattr(",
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
	"ctypes",
	"pty",
	"shlex",
}

// Capture records existing persistence-sensitive files under project virtualenvs,
// node_modules/.bin, .git/hooks, and .envrc.
func Capture(workDir string, virtualEnv string) *Snapshot {
	roots := candidateRoots(workDir, virtualEnv)
	snap := &Snapshot{
		roots: roots,
		files: make(map[string]fileMeta),
	}
	for _, root := range roots {
		walkRoot(root, func(path string, info fs.FileInfo) {
			if h, ok := hashFile(path, info.Size()); ok {
				snap.files[path] = fileMeta{size: info.Size(), sha256: h}
			}
		})
	}
	captureSingleFiles(workDir, snap.files)
	return snap
}

// Diff compares the current filesystem against the pre-install snapshot using
// SHA-256 content hashes and returns findings for newly added or modified
// persistence files.
func (s *Snapshot) Diff(workDir string, virtualEnv string) []Finding {
	roots := candidateRoots(workDir, virtualEnv)
	seen := make(map[string]bool)
	var findings []Finding

	checkPath := func(path string, info fs.FileInfo) {
		h, ok := hashFile(path, info.Size())
		if !ok {
			return
		}
		if prev, existed := s.files[path]; existed && prev.size == info.Size() && prev.sha256 == h {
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
		case isGitHook(path):
			findings = append(findings, Finding{
				Severity: "HIGH",
				Kind:     "git-hook",
				Path:     path,
				Detail:   "newly added or modified Git hook",
			})
		case lower == ".envrc":
			findings = append(findings, Finding{
				Severity: "HIGH",
				Kind:     "envrc",
				Path:     path,
				Detail:   "newly added or modified direnv .envrc file",
			})
		case isBinShim(path):
			findings = append(findings, Finding{
				Severity: "WARN",
				Kind:     "new-bin-shim",
				Path:     path,
				Detail:   "new or modified executable shim",
			})
		}
	}

	for _, root := range roots {
		if seen[root] {
			continue
		}
		seen[root] = true
		walkRoot(root, checkPath)
	}

	for _, p := range singleWatchFiles(workDir) {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			checkPath(p, info)
		}
	}

	return findings
}

func singleWatchFiles(workDir string) []string {
	abs, err := filepath.Abs(workDir)
	if err != nil {
		return nil
	}
	return []string{filepath.Join(abs, ".envrc")}
}

func captureSingleFiles(workDir string, out map[string]fileMeta) {
	for _, p := range singleWatchFiles(workDir) {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			if h, ok := hashFile(p, info.Size()); ok {
				out[p] = fileMeta{size: info.Size(), sha256: h}
			}
		}
	}
}

func candidateRoots(workDir string, virtualEnv string) []string {
	candidates := []string{
		filepath.Join(workDir, ".venv"),
		filepath.Join(workDir, "venv"),
		filepath.Join(workDir, "node_modules", ".bin"),
		filepath.Join(workDir, ".git", "hooks"),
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
	isHooksRoot := isGitHooksDir(root)
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "__pycache__" || (name == ".git" && !isHooksRoot) {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".pth") ||
			lower == "sitecustomize.py" ||
			lower == "usercustomize.py" ||
			isBinShim(path) ||
			isGitHook(path) {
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

func isGitHooksDir(dir string) bool {
	return filepath.Base(dir) == "hooks" && filepath.Base(filepath.Dir(dir)) == ".git"
}

func isGitHook(path string) bool {
	if !isGitHooksDir(filepath.Dir(path)) {
		return false
	}
	// Ignore default git sample hooks.
	return !strings.HasSuffix(strings.ToLower(filepath.Base(path)), ".sample")
}

func hashFile(path string, size int64) ([32]byte, bool) {
	var zero [32]byte
	// Cap single-file hash at 16 MiB to keep post-scan fast.
	if size > 16*1024*1024 {
		return zero, false
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 16*1024*1024)); err != nil {
		return zero, false
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, true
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
