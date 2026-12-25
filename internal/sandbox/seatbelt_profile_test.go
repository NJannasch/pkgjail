package sandbox

import (
	"strings"
	"testing"
)

func TestBuildSBPLProfile(t *testing.T) {
	profile := BuildSBPLProfile(Config{
		ReadOnlyPaths:     []string{"/usr", "/opt/homebrew"},
		ReadWritePaths:    []string{"/Users/dev/project", "/private/tmp/pkgjail-123"},
		EnforceTCP:        true,
		AllowConnectPorts: []uint16{43210},
		AllowListenPorts:  []uint16{8000},
		BlockUDP:          true,
	})

	mustContain := []string{
		"(version 1)",
		"(deny default)",
		`(allow file-read* (subpath "/usr"))`,
		`(allow file-read* (subpath "/opt/homebrew"))`,
		`(allow file-read* file-write* (subpath "/Users/dev/project"))`,
		`(allow network-outbound (remote tcp "localhost:43210"))`,
		`(allow network-inbound (local tcp "*:8000"))`,
		`(allow network-bind (local tcp "*:8000"))`,
	}
	for _, want := range mustContain {
		if !strings.Contains(profile, want) {
			t.Errorf("SBPL profile missing %q\nprofile:\n%s", want, profile)
		}
	}

	mustNotContain := []string{
		"mDNSResponder",
		"remote udp",
	}
	for _, bad := range mustNotContain {
		if strings.Contains(profile, bad) {
			t.Errorf("SBPL profile should not contain %q when BlockUDP=true\nprofile:\n%s", bad, profile)
		}
	}
}
