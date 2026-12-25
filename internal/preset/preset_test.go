package preset

import (
	"slices"
	"testing"
)

func TestForCommandPresets(t *testing.T) {
	cases := []struct {
		cmd        string
		wantName   string
		wantDomain string
	}{
		{"pip", "pip", "pypi.org"},
		{"/usr/bin/pip3", "pip", "files.pythonhosted.org"},
		{"uv", "uv", "pypi.org"},
		{"npm", "npm", "registry.npmjs.org"},
		{"pnpm", "pnpm", "registry.npmjs.org"},
		{"cargo", "cargo", "crates.io"},
		{"mvn", "maven", "repo.maven.apache.org"},
		{"go", "go", "proxy.golang.org"},
		{"python3", "generic", ""},
	}

	for _, tc := range cases {
		p := ForCommand(tc.cmd, "/home/tester")
		if p.Name != tc.wantName {
			t.Errorf("ForCommand(%q).Name = %q, want %q", tc.cmd, p.Name, tc.wantName)
		}
		if tc.wantDomain != "" && !slices.Contains(p.Domains, tc.wantDomain) {
			t.Errorf("ForCommand(%q).Domains = %v, missing %q", tc.cmd, p.Domains, tc.wantDomain)
		}
		if tc.wantDomain == "" && len(p.Domains) != 0 {
			t.Errorf("ForCommand(%q).Domains = %v, want empty", tc.cmd, p.Domains)
		}
	}
}
