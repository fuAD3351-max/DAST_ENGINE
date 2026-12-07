// Vantage egress proxy — a scope-enforcing HTTP/HTTPS forward proxy.
//
// Engines run with HTTP_PROXY/HTTPS_PROXY pointed at this process. Every request
// (including the CONNECT target for TLS) is checked against the scope rules; a
// request outside scope is refused with 403 and never forwarded. This gives the
// same scope guarantee to containerized/native engines that the native Python
// engines get from the in-process ScopedHttpClient.
//
// Two defences beyond the plain scope check:
//   - HTTPS CONNECT is permitted only for hosts covered by a host-level include
//     and untouched by any exclude, because the tunneled path/method cannot be
//     inspected (see ScopeEngine.ConnectAllowed).
//   - Every outbound dial resolves the host and refuses connections to private/
//     internal addresses that scope does not explicitly allow, pinning the dial
//     to the validated IP. This closes DNS-rebinding to loopback/link-local/
//     metadata endpoints.
//
// Scope rules are loaded from a JSON file matching contracts/scope-rule.schema
// (an array of ScopeRule), given by -rules. Authorization is asserted by the
// orchestrator that launches the proxy (-authorized, default true).
//
// Standard library only — no external dependencies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

type config struct {
	addr       string
	rulesPath  string
	authorized bool
}

func loadRules(path string) ([]ScopeRule, error) {
	data, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, err
	}
	var rules []ScopeRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, err
	}
	return rules, nil
}

type proxy struct {
	scope     *ScopeEngine
	transport *http.Transport
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	target := r.URL.String()
	if d := p.scope.Check(target, r.Method); !d.Allowed {
		http.Error(w, "out of scope: "+d.Reason, http.StatusForbidden)
		log.Printf("DENY %s %s (%s)", r.Method, target, d.Reason)
		return
	}
	r.RequestURI = ""
	resp, err := p.transport.RoundTrip(r)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	// For HTTPS the URL is host:port. The tunneled request line is invisible, so
	// only host-level scope can be enforced here (ConnectAllowed fails closed for
	// path/method-scoped hosts).
	host, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, portStr = r.Host, "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port == 0 {
		port = 443
	}
	if d := p.scope.ConnectAllowed(host, port); !d.Allowed {
		http.Error(w, "out of scope: "+d.Reason, http.StatusForbidden)
		log.Printf("DENY CONNECT %s (%s)", r.Host, d.Reason)
		return
	}
	// DNS-rebinding defence: resolve, reject internal addresses not in scope, and
	// pin the dial to the validated IP.
	dialAddr, derr := p.safeResolve(host, portStr)
	if derr != nil {
		http.Error(w, "blocked: "+derr.Error(), http.StatusForbidden)
		log.Printf("DENY CONNECT %s (%s)", r.Host, derr.Error())
		return
	}
	upstream, err := net.DialTimeout("tcp", dialAddr, 15*time.Second)
	if err != nil {
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		upstream.Close()
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go pipe(upstream, client)
	go pipe(client, upstream)
}

// safeResolve resolves host and returns a validated host:port to dial. A literal
// was already scope-checked by the caller. A DNS name is rejected if it resolves
// only to private/internal addresses that scope does not explicitly allow; the
// first acceptable address is pinned so a later re-resolution cannot rebind.
func (p *proxy) safeResolve(host, port string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(host, port), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("dns resolution failed for %s", host)
	}
	for _, ip := range ips {
		if isPrivateLiteral(ip.String()) && !p.scope.AllowsPrivateIP(ip) {
			continue // skip internal address not in scope (rebinding attempt)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	return "", fmt.Errorf("%s resolves only to private/internal addresses not in scope", host)
}

func (p *proxy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialAddr, derr := p.safeResolve(host, port)
	if derr != nil {
		return nil, derr
	}
	var d net.Dialer
	return d.DialContext(ctx, network, dialAddr)
}

func pipe(dst io.WriteCloser, src io.ReadCloser) {
	defer dst.Close()
	defer src.Close()
	_, _ = io.Copy(dst, src)
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.addr, "addr", "127.0.0.1:8081", "listen address")
	flag.StringVar(&cfg.rulesPath, "rules", "", "path to scope-rules JSON (contracts/scope-rule)")
	flag.BoolVar(&cfg.authorized, "authorized", true, "target authorization already verified")
	flag.Parse()

	if cfg.rulesPath == "" {
		log.Fatal("-rules is required (a JSON array of scope rules)")
	}
	rules, err := loadRules(cfg.rulesPath)
	if err != nil {
		log.Fatalf("loading rules: %v", err)
	}
	p := &proxy{scope: NewScopeEngine(rules, cfg.authorized)}
	p.transport = &http.Transport{Proxy: nil, DisableKeepAlives: false, DialContext: p.dialContext}
	log.Printf("vantage egress proxy on %s enforcing %d scope rule(s)", cfg.addr, len(rules))
	srv := &http.Server{Addr: cfg.addr, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
