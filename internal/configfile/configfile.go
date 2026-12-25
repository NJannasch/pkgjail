package configfile

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config represents optional project or user policy overrides loaded from
// pkgjail.yaml (or --config <path>).
type Config struct {
	AllowDomains      []string
	AllowRW           []string
	AllowRO           []string
	AllowListenPorts  []uint16
	AllowConnectPorts []uint16
	PassEnv           []string
	AllowUDP          *bool
	NoScan            *bool
}

// DefaultNames lists the config filenames auto-discovered in CWD, in order.
var DefaultNames = []string{
	"pkgjail.yaml",
	"pkgjail.yml",
	".pkgjail.yaml",
	".pkgjail.yml",
	".pkgjail",
}

// Discover searches dir for the first existing default config file.
// Returns "" if none exists.
func Discover(dir string) string {
	for _, name := range DefaultNames {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// Load parses a pkgjail YAML config (or legacy space-delimited .pkgjail file)
// using zero external dependencies.
func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()

	var cfg Config
	var currentListKey string

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := stripComment(sc.Text())
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		// YAML list item under the active section key: "  - value"
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if currentListKey == "" {
				return cfg, fmt.Errorf("%s:%d: list item without section key", path, lineNo)
			}
			val := unquote(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
			if val != "" {
				if err := appendValue(&cfg, currentListKey, val); err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
			}
			continue
		}

		// YAML key: value (or key: followed by list items)
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			key := normalizeKey(trimmed[:idx])
			rest := strings.TrimSpace(trimmed[idx+1:])
			currentListKey = ""

			if rest == "" {
				// Start of a block list (e.g. "allow_domains:")
				if !isListKey(key) {
					return cfg, fmt.Errorf("%s:%d: unknown or non-list section %q", path, lineNo, key)
				}
				currentListKey = key
				continue
			}

			// Flow list: [a, b, c]
			if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
				if !isListKey(key) {
					return cfg, fmt.Errorf("%s:%d: key %q does not accept a list", path, lineNo, key)
				}
				inner := strings.TrimSpace(rest[1 : len(rest)-1])
				if inner != "" {
					for _, part := range strings.Split(inner, ",") {
						val := unquote(strings.TrimSpace(part))
						if val != "" {
							if err := appendValue(&cfg, key, val); err != nil {
								return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
							}
						}
					}
				}
				continue
			}

			// Scalar value (bool or single-item shorthand)
			val := unquote(rest)
			if err := setScalar(&cfg, key, val); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			continue
		}

		// Legacy flat directive format: "allow-domain host.example.com"
		currentListKey = ""
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 {
			key := normalizeKey(fields[0])
			val := unquote(fields[1])
			if err := setScalar(&cfg, key, val); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			continue
		}

		return cfg, fmt.Errorf("%s:%d: invalid syntax %q", path, lineNo, trimmed)
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func normalizeKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.ReplaceAll(k, "-", "_")
	switch k {
	case "allow_domain":
		return "allow_domains"
	case "allow_listen_port":
		return "allow_listen_ports"
	case "allow_connect_port":
		return "allow_connect_ports"
	default:
		return k
	}
}

func isListKey(k string) bool {
	switch k {
	case "allow_domains", "allow_rw", "allow_ro", "allow_listen_ports", "allow_connect_ports", "pass_env":
		return true
	default:
		return false
	}
}

func appendValue(cfg *Config, key, val string) error {
	switch key {
	case "allow_domains":
		cfg.AllowDomains = append(cfg.AllowDomains, val)
	case "allow_rw":
		cfg.AllowRW = append(cfg.AllowRW, val)
	case "allow_ro":
		cfg.AllowRO = append(cfg.AllowRO, val)
	case "pass_env":
		cfg.PassEnv = append(cfg.PassEnv, val)
	case "allow_listen_ports":
		p, err := parsePort(val)
		if err != nil {
			return err
		}
		cfg.AllowListenPorts = append(cfg.AllowListenPorts, p)
	case "allow_connect_ports":
		p, err := parsePort(val)
		if err != nil {
			return err
		}
		cfg.AllowConnectPorts = append(cfg.AllowConnectPorts, p)
	default:
		return fmt.Errorf("unknown key %q", key)
	}
	return nil
}

func setScalar(cfg *Config, key, val string) error {
	switch key {
	case "allow_udp":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("allow_udp: invalid boolean %q", val)
		}
		cfg.AllowUDP = &b
		return nil
	case "no_scan":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("no_scan: invalid boolean %q", val)
		}
		cfg.NoScan = &b
		return nil
	default:
		if isListKey(key) {
			return appendValue(cfg, key, val)
		}
		return fmt.Errorf("unknown key %q", key)
	}
}

func parsePort(s string) (uint16, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q (expected 1-65535)", s)
	}
	return uint16(v), nil
}

// stripComment removes # comments outside single or double quotes.
func stripComment(line string) string {
	var inSingle, inDouble bool
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
