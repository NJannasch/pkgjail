package proxy

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDomainAllowlistMatching(t *testing.T) {
	srv := &Server{
		allowDomains: []string{"pypi.org", "*.pythonhosted.org"},
	}

	allowed := []string{
		"pypi.org:443",
		"PYPI.ORG",
		"files.pythonhosted.org:443",
		"a.b.pythonhosted.org:443",
	}
	for _, host := range allowed {
		if ok, _ := srv.isAllowed(host); !ok {
			t.Errorf("expected %q to be allowed", host)
		}
	}

	blocked := []string{
		"api.telegram.org:443",
		"webhook.site:443",
		"pythonhosted.org:443",       // bare apex does not match *.pythonhosted.org
		"evil-pypi.org:443",          // suffix spoofing
		"169.254.169.254:80",         // cloud metadata IP
		"127.0.0.1:8080",             // raw IP literal
		"[::1]:443",                  // IPv6 literal
	}
	for _, host := range blocked {
		if ok, _ := srv.isAllowed(host); ok {
			t.Errorf("expected %q to be blocked", host)
		}
	}
}

func TestProxyBlocksDisallowedHTTPRequest(t *testing.T) {
	var logs bytes.Buffer
	srv, err := Start([]string{"pypi.org"}, false, &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, err := url.Parse(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	resp, err := client.Get("http://webhook.site/exfil")
	if err != nil {
		t.Fatalf("proxy HTTP request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
	}

	stats := srv.Stats()
	if stats.Blocked != 1 || stats.BlockedHosts["webhook.site"] != 1 {
		t.Errorf("unexpected stats: %+v", stats)
	}
	if !strings.Contains(logs.String(), "BLOCKED GET webhook.site") {
		t.Errorf("expected block log, got %q", logs.String())
	}
}
