package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Stats summarizes proxy allow/block decisions during a run.
type Stats struct {
	Allowed      int
	Blocked      int
	BlockedHosts map[string]int
}

// Server is an ephemeral loopback HTTP/CONNECT proxy that enforces a strict
// domain allowlist and blocks raw IP literals.
type Server struct {
	allowDomains []string
	verbose      bool
	logWriter    io.Writer

	ln   net.Listener
	srv  *http.Server
	port uint16

	mu           sync.Mutex
	allowed      int
	blocked      int
	blockedHosts map[string]int
}

// Start binds an ephemeral loopback port (127.0.0.1:0) and starts serving.
func Start(allowDomains []string, verbose bool, logWriter io.Writer) (*Server, error) {
	if logWriter == nil {
		logWriter = os.Stderr
	}
	normalized := make([]string, 0, len(allowDomains))
	for _, d := range allowDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			normalized = append(normalized, d)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback proxy: %w", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)

	s := &Server{
		allowDomains: normalized,
		verbose:      verbose,
		logWriter:    logWriter,
		ln:           ln,
		port:         uint16(tcpAddr.Port),
		blockedHosts: make(map[string]int),
	}
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		_ = s.srv.Serve(ln)
	}()

	return s, nil
}

// Port returns the ephemeral loopback port the proxy is listening on.
func (s *Server) Port() uint16 {
	return s.port
}

// URL returns the proxy URL suitable for HTTP_PROXY / HTTPS_PROXY.
func (s *Server) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", s.port)
}

// Close shuts down the proxy server.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// Stats returns a snapshot of proxy allow/block counts.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]int, len(s.blockedHosts))
	for k, v := range s.blockedHosts {
		cp[k] = v
	}
	return Stats{
		Allowed:      s.allowed,
		Blocked:      s.blocked,
		BlockedHosts: cp,
	}
}

func (s *Server) isAllowed(hostport string) (bool, string) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "" {
		return false, host
	}
	// Reject raw IP literals (prevents IP-based C2 and metadata/LAN SSRF).
	if net.ParseIP(host) != nil {
		return false, host
	}
	for _, pattern := range s.allowDomains {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true, host
			}
		} else if host == pattern {
			return true, host
		}
	}
	return false, host
}

func (s *Server) recordAllowed(method, target string) {
	s.mu.Lock()
	s.allowed++
	s.mu.Unlock()
	if s.verbose {
		fmt.Fprintf(s.logWriter, "[pkgjail] ALLOW %s %s\n", method, target)
	}
}

func (s *Server) recordBlocked(method, target, host string) {
	s.mu.Lock()
	s.blocked++
	if host == "" {
		host = target
	}
	s.blockedHosts[host]++
	s.mu.Unlock()
	fmt.Fprintf(s.logWriter, "[pkgjail] BLOCKED %s %s (not in allowlist)\n", method, target)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	ok, host := s.isAllowed(target)
	if !ok {
		s.recordBlocked("CONNECT", target, host)
		http.Error(w, "pkgjail: domain not in allowlist", http.StatusForbidden)
		return
	}

	upstream, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		http.Error(w, fmt.Sprintf("pkgjail: upstream dial failed: %v", err), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "pkgjail: hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}

	s.recordAllowed("CONNECT", target)
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	ok, cleanHost := s.isAllowed(host)
	if !ok {
		s.recordBlocked(r.Method, host, cleanHost)
		http.Error(w, "pkgjail: domain not in allowlist", http.StatusForbidden)
		return
	}
	s.recordAllowed(r.Method, host)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")

	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("pkgjail: upstream request failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
