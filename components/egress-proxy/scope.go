// Package main implements Vantage's scope-enforcing egress proxy.
//
// This is the Go counterpart to the Python ScopeEngine. Both consume the same
// scope-rule contract (contracts/scope-rule.schema.json), so the enforcement
// semantics match across languages: excludes beat includes, nothing outside the
// include set is allowed, request paths are normalized (so dot-segments and
// percent-encoding cannot dodge an exclude), path prefixes match on segment
// boundaries, and private/loopback address literals are refused unless a rule
// *explicitly* opts into that private address (a broad/public CIDR never does).
// Keeping this in Go lets it sit on the hot path (every engine's traffic) with
// minimal overhead and no runtime dependencies.
package main

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// ScopeRule mirrors contracts/scope-rule.schema.json.
type ScopeRule struct {
	Kind       string   `json:"kind"`        // "include" | "exclude"
	Host       string   `json:"host"`        // exact, *.wildcard, IP, or CIDR
	Schemes    []string `json:"schemes"`     // http/https/ws/wss
	Ports      []int    `json:"ports"`       // nil => default port for scheme only
	PathPrefix string   `json:"path_prefix"` // must start with /
	PathRegex  *string  `json:"path_regex"`
	Methods    []string `json:"methods"` // nil => any
}

// Decision is the result of a scope check.
type Decision struct {
	Allowed bool
	Reason  string
	Rule    int
}

var defaultPorts = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443}

// ScopeEngine enforces a set of rules. Construct with NewScopeEngine.
type ScopeEngine struct {
	rules      []ScopeRule
	authorized bool
	regexCache map[string]*regexp.Regexp
}

// NewScopeEngine builds an engine from rules. authorized should reflect that the
// orchestrator already verified the target's authorization before dispatch.
func NewScopeEngine(rules []ScopeRule, authorized bool) *ScopeEngine {
	return &ScopeEngine{rules: rules, authorized: authorized, regexCache: map[string]*regexp.Regexp{}}
}

type parsedURL struct {
	scheme   string
	host     string
	port     int
	path     string // raw path as sent
	normPath string // percent-decoded, dot-segment-resolved
	method   string
}

func parseURL(raw, method string) (parsedURL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return parsedURL{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	port := 0
	if p := u.Port(); p != "" {
		n, err := net.LookupPort("tcp", p)
		if err != nil {
			return parsedURL{}, false
		}
		port = n
	} else if dp, ok := defaultPorts[scheme]; ok {
		port = dp
	}
	if port == 0 {
		return parsedURL{}, false
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	m := ""
	if method != "" {
		m = strings.ToUpper(method)
	}
	return parsedURL{scheme, host, port, path, normalizePath(path), m}, true
}

// normalizePath percent-decodes and resolves . / .. segments, so scope rules are
// evaluated on the resource the server will actually serve.
func normalizePath(p string) string {
	decoded := p
	for i := 0; i < 3; i++ {
		n, err := url.PathUnescape(decoded)
		if err != nil || n == decoded {
			break
		}
		decoded = n
	}
	var segs []string
	for _, seg := range strings.Split(decoded, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, seg)
		}
	}
	norm := "/" + strings.Join(segs, "/")
	if len(segs) > 0 && !strings.HasSuffix(norm, "/") &&
		(strings.HasSuffix(decoded, "/") || strings.HasSuffix(decoded, "/.") || strings.HasSuffix(decoded, "/..")) {
		norm += "/"
	}
	return norm
}

// pathPrefixMatches is a segment-aware prefix match so "/api" does not match
// "/api-secret".
func pathPrefixMatches(path, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || strings.HasSuffix(prefix, "/") || path[len(prefix)] == '/'
}

func isPrivateLiteral(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// networkIsPrivate reports whether a CIDR is confined to private address space,
// so that only an explicitly-private CIDR counts as a private opt-in (a public
// or default-route CIDR such as 0.0.0.0/0 does not).
func networkIsPrivate(n *net.IPNet) bool {
	ip := n.IP
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// ruleOptsIntoPrivate reports whether an include rule explicitly names the
// private address ip (as a literal or a private CIDR that contains it).
func ruleOptsIntoPrivate(r ScopeRule, ip net.IP) bool {
	if ip == nil {
		return false
	}
	if strings.Contains(r.Host, "/") {
		_, cidr, err := net.ParseCIDR(r.Host)
		if err != nil {
			return false
		}
		return cidr.Contains(ip) && networkIsPrivate(cidr)
	}
	lit := net.ParseIP(r.Host)
	return lit != nil && lit.Equal(ip)
}

func hostMatches(ruleHost, host string) bool {
	if ruleHost == host {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") {
		suffix := ruleHost[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && host != suffix[1:]
	}
	addr := net.ParseIP(host)
	if addr == nil {
		return false
	}
	if strings.Contains(ruleHost, "/") {
		_, cidr, err := net.ParseCIDR(ruleHost)
		if err != nil {
			return false
		}
		return cidr.Contains(addr)
	}
	ruleIP := net.ParseIP(ruleHost)
	return ruleIP != nil && ruleIP.Equal(addr)
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func ruleSchemes(r ScopeRule) []string {
	if len(r.Schemes) == 0 {
		return []string{"https", "http"}
	}
	return r.Schemes
}

// hostPortMatches checks scheme+host+port only (ignores path/method). Used for
// CONNECT, where the tunneled path/method are not visible.
func (e *ScopeEngine) hostPortMatches(r ScopeRule, u parsedURL) bool {
	if !containsStr(ruleSchemes(r), u.scheme) {
		return false
	}
	if !hostMatches(r.Host, u.host) {
		return false
	}
	if r.Ports != nil {
		return containsInt(r.Ports, u.port)
	}
	return u.port == defaultPorts[u.scheme]
}

func isHostLevel(r ScopeRule) bool {
	return (r.PathPrefix == "" || r.PathPrefix == "/") && r.PathRegex == nil && r.Methods == nil
}

func (e *ScopeEngine) ruleMatches(r ScopeRule, u parsedURL, path string) bool {
	if !e.hostPortMatches(r, u) {
		return false
	}
	prefix := r.PathPrefix
	if prefix == "" {
		prefix = "/"
	}
	if !pathPrefixMatches(path, prefix) {
		return false
	}
	if r.PathRegex != nil {
		re := e.regexCache[*r.PathRegex]
		if re == nil {
			c, err := regexp.Compile(*r.PathRegex)
			if err != nil {
				return false
			}
			re = c
			e.regexCache[*r.PathRegex] = c
		}
		if !re.MatchString(path) {
			return false
		}
	}
	if r.Methods != nil && u.method != "" && !containsStr(r.Methods, u.method) {
		return false
	}
	return true
}

func (e *ScopeEngine) excluded(r ScopeRule, u parsedURL) bool {
	return strings.ToLower(r.Kind) == "exclude" &&
		(e.ruleMatches(r, u, u.path) || e.ruleMatches(r, u, u.normPath))
}

func (e *ScopeEngine) included(r ScopeRule, u parsedURL) bool {
	return strings.ToLower(r.Kind) != "exclude" && e.ruleMatches(r, u, u.normPath)
}

// allowsPrivateHost reports whether an include rule both matches u and
// explicitly opts into the (private) address of u.host.
func (e *ScopeEngine) allowsPrivateHost(u parsedURL, ip net.IP) bool {
	for _, r := range e.rules {
		if e.included(r, u) && ruleOptsIntoPrivate(r, ip) {
			return true
		}
	}
	return false
}

// AllowsPrivateIP reports whether any include rule explicitly opts into ip. Used
// by the proxy to decide whether a resolved private address is in scope (DNS
// rebinding defence).
func (e *ScopeEngine) AllowsPrivateIP(ip net.IP) bool {
	for _, r := range e.rules {
		if strings.ToLower(r.Kind) == "exclude" {
			continue
		}
		if ruleOptsIntoPrivate(r, ip) {
			return true
		}
	}
	return false
}

// Check decides whether a URL+method is in scope.
func (e *ScopeEngine) Check(rawURL, method string) Decision {
	if !e.authorized {
		return Decision{false, "target has no valid authorization record", -1}
	}
	u, ok := parseURL(rawURL, method)
	if !ok {
		return Decision{false, "unparseable or portless url", -1}
	}
	if isPrivateLiteral(u.host) && !e.allowsPrivateHost(u, net.ParseIP(u.host)) {
		return Decision{false, "private/loopback address not explicitly in scope", -1}
	}
	for i, r := range e.rules {
		if e.excluded(r, u) {
			return Decision{false, "excluded by rule", i}
		}
	}
	for i, r := range e.rules {
		if e.included(r, u) {
			return Decision{true, "included by rule", i}
		}
	}
	return Decision{false, "not covered by any include rule", -1}
}

// ConnectAllowed decides whether an HTTPS CONNECT tunnel to host:port may be
// established. Because the tunneled request path and method are invisible, path-
// and method-scoped rules cannot be enforced over the tunnel; this fails closed:
// a host touched by any exclude, or covered only by path/method-restricted
// includes, is refused rather than silently tunneled with path scope bypassed.
func (e *ScopeEngine) ConnectAllowed(host string, port int) Decision {
	if !e.authorized {
		return Decision{false, "target has no valid authorization record", -1}
	}
	u := parsedURL{scheme: "https", host: strings.TrimRight(strings.ToLower(host), "."), port: port, path: "/", normPath: "/"}
	if isPrivateLiteral(u.host) && !e.allowsPrivateHost(u, net.ParseIP(u.host)) {
		return Decision{false, "private/loopback address not explicitly in scope", -1}
	}
	for i, r := range e.rules {
		if strings.ToLower(r.Kind) == "exclude" && e.hostPortMatches(r, u) {
			return Decision{false, "host has an exclude rule; HTTPS CONNECT cannot enforce path scope", i}
		}
	}
	for i, r := range e.rules {
		if strings.ToLower(r.Kind) != "exclude" && e.hostPortMatches(r, u) && isHostLevel(r) {
			return Decision{true, "host-level include", i}
		}
	}
	return Decision{false, "no host-level include; path/method-scoped host cannot be tunneled over HTTPS CONNECT", -1}
}

// Allows is a boolean convenience over Check.
func (e *ScopeEngine) Allows(rawURL, method string) bool {
	return e.Check(rawURL, method).Allowed
}
