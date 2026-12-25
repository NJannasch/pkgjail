package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	maxConcurrentRequests = 64
	maxHeaderBytes        = 1 << 20 // 1 MiB
	dialTimeout           = 15 * time.Second
)

// Stats summarizes proxy allow/block decisions during a run.
type Stats struct {
	Allowed      int
	Blocked      int
	BlockedHosts map[string]int
}

// Server is an ephemeral loopback HTTP/CONNECT proxy that enforces a strict
// domain allowlist, blocks raw IP literals, validates resolved IPs against
// private/loopback/link-local ranges (anti-DNS-rebinding SSRF), and restricts
// CONNECT to HTTPS port 443.
type Server struct {
	allowDomains []string
	verbose      bool
	logWriter    io.Writer

	ln        net.Listener
	srv       *http.Server
	transport *http.Transport
	sem       chan struct{}
	port      uint16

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
		sem:          make(chan struct{}, maxConcurrentRequests),
		port:         uint16(tcpAddr.Port),
		blockedHosts: make(map[string]int),
	}
	s.transport = &http.Transport{
		DialContext:           s.dialSafe,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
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
	s.transport.CloseIdleConnections()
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

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// isBlockedAddr rejects loopback, private, link-local (incl. 169.254.169.254),
// CGNAT, multicast, and unspecified addresses to stop DNS-rebinding SSRF.
func isBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return true
	}
	return false
}

// dialSafe resolves the target hostname once, rejects any private/loopback/
// link-local IP (defeating DNS rebinding), and dials the validated IP directly.
func (s *Server) dialSafe(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if net.ParseIP(host) != nil {
		return nil, fmt.Errorf("raw IP target %q blocked", host)
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	for _, ip := range ips {
		if isBlockedAddr(ip) {
			return nil, fmt.Errorf("resolved IP %s for %q is private/non-public (blocked)", ip, host)
		}
	}

	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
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
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		http.Error(w, "pkgjail: proxy concurrency limit exceeded", http.StatusTooManyRequests)
		return
	}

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
	_, port, err := net.SplitHostPort(target)
	if err != nil || port != "443" {
		s.recordBlocked("CONNECT", target, target)
		http.Error(w, "pkgjail: CONNECT allowed only to port 443", http.StatusForbidden)
		return
	}
	ok, host := s.isAllowed(target)
	if !ok {
		s.recordBlocked("CONNECT", target, host)
		http.Error(w, "pkgjail: domain not in allowlist", http.StatusForbidden)
		return
	}

	upstream, err := s.dialSafe(r.Context(), "tcp", target)
	if err != nil {
		if strings.Contains(err.Error(), "private/non-public") || strings.Contains(err.Error(), "raw IP") {
			s.recordBlocked("CONNECT", target, host)
			http.Error(w, "pkgjail: "+err.Error(), http.StatusForbidden)
			return
		}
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

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != "" && r.Host != "" && !strings.EqualFold(r.URL.Host, r.Host) {
		s.recordBlocked(r.Method, r.URL.Host, r.Host)
		http.Error(w, "pkgjail: mismatched Host and request-target", http.StatusBadRequest)
		return
	}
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
	for _, h := range hopByHopHeaders {
		outReq.Header.Del(h)
	}

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		if strings.Contains(err.Error(), "private/non-public") || strings.Contains(err.Error(), "raw IP") {
			s.recordBlocked(r.Method, host, cleanHost)
			http.Error(w, "pkgjail: "+err.Error(), http.StatusForbidden)
			return
		}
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
