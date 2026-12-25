package sandbox

import (
	"fmt"
	"strings"
)

// BuildSBPLProfile renders a macOS Seatbelt (sandbox-exec) SBPL profile from cfg.
// Kept platform-independent so it can be unit-tested on any OS.
func BuildSBPLProfile(cfg Config) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n\n")

	// Core process execution & runtime metadata (no file-read-data on denied dirs).
	b.WriteString("(allow process-exec*)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow signal (target same-sandbox))\n")
	b.WriteString("(allow process-info* (target same-sandbox))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow file-read-metadata)\n")
	b.WriteString("(allow pseudo-tty)\n")

	// Minimal mach services needed for TLS trust evaluation; mDNSResponder is
	// intentionally omitted when BlockUDP is true to close DNS exfiltration.
	b.WriteString("(allow mach-lookup\n")
	b.WriteString("  (global-name \"com.apple.SecurityServer\")\n")
	b.WriteString("  (global-name \"com.apple.trustd.agent\")\n")
	b.WriteString("  (global-name \"com.apple.SystemConfiguration.configd\"))\n\n")

	// Read-only paths.
	for _, p := range cfg.ReadOnlyPaths {
		if p == "" {
			continue
		}
		fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", quoteSBPL(p))
	}

	// Read-write paths.
	for _, p := range cfg.ReadWritePaths {
		if p == "" {
			continue
		}
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", quoteSBPL(p))
	}
	b.WriteString("\n")

	// Network rules: allow TCP strictly to the local proxy / explicitly allowed ports.
	if cfg.EnforceTCP {
		for _, port := range cfg.AllowConnectPorts {
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", port)
		}
		for _, port := range cfg.AllowListenPorts {
			fmt.Fprintf(&b, "(allow network-inbound (local tcp \"*:%d\"))\n", port)
			fmt.Fprintf(&b, "(allow network-bind (local tcp \"*:%d\"))\n", port)
		}
	} else {
		b.WriteString("(allow network-outbound (remote tcp \"*:*\"))\n")
	}

	if !cfg.BlockUDP {
		b.WriteString("(allow network-outbound (remote udp \"*:*\"))\n")
		b.WriteString("(allow file-read* (literal \"/var/run/mDNSResponder\"))\n")
		b.WriteString("(allow file-read* (literal \"/private/var/run/mDNSResponder\"))\n")
	}

	return b.String()
}

// quoteSBPL quotes a path safely for macOS SBPL without relying on Go's %q
// escape extensions (\xNN / \uNNNN), stripping NUL and control characters.
func quoteSBPL(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}
