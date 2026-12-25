package proxy

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func TestIsBlockedAddrRejectsPrivateAndMetadataIPs(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isBlockedAddr(addr) {
			t.Errorf("expected %s to be blocked as non-public IP", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "151.101.0.223", "2a04:4e42::223"}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isBlockedAddr(addr) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestProxyRejectsConnectNon443Port(t *testing.T) {
	var logs bytes.Buffer
	srv, err := Start([]string{"pypi.org"}, false, &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("CONNECT pypi.org:22 HTTP/1.1\r\nHost: pypi.org:22\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for CONNECT pypi.org:22, got %d", resp.StatusCode)
	}
}

func TestProxyRejectsMismatchedHostHeader(t *testing.T) {
	var logs bytes.Buffer
	srv, err := Start([]string{"pypi.org"}, false, &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "http://pypi.org/simple/", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for mismatched Host/URI, got %d (%s)", rec.Code, rec.Body.String())
	}
}
