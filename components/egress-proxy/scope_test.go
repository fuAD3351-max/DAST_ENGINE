package main

import (
	"net"
	"testing"
)

func rule(kind, host string, schemes []string, prefix string) ScopeRule {
	return ScopeRule{Kind: kind, Host: host, Schemes: schemes, PathPrefix: prefix}
}

func TestUnauthorizedDeniesEverything(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", nil, "/")}, false)
	if e.Allows("https://app.example.com/", "GET") {
		t.Fatal("unauthorized target must deny")
	}
}

func TestIncludeAndExclude(t *testing.T) {
	rules := []ScopeRule{
		rule("include", "app.example.com", nil, "/"),
		rule("exclude", "app.example.com", nil, "/admin"),
	}
	e := NewScopeEngine(rules, true)
	if !e.Allows("https://app.example.com/x", "GET") {
		t.Fatal("in-scope path should be allowed")
	}
	if e.Allows("https://app.example.com/admin/panel", "GET") {
		t.Fatal("excluded path should be denied")
	}
}

func TestExcludeBeatsIncludeOrderIndependent(t *testing.T) {
	rules := []ScopeRule{
		rule("exclude", "app.example.com", nil, "/admin"),
		rule("include", "app.example.com", nil, "/"),
	}
	e := NewScopeEngine(rules, true)
	if e.Allows("https://app.example.com/admin", "GET") {
		t.Fatal("exclude must win regardless of order")
	}
}

func TestOutOfScopeHostDenied(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", nil, "/")}, true)
	if e.Allows("https://evil.example.com/", "GET") {
		t.Fatal("out-of-scope host must be denied")
	}
}

func TestWildcardSubdomain(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "*.example.com", nil, "/")}, true)
	if !e.Allows("https://api.example.com/", "GET") {
		t.Fatal("subdomain should match wildcard")
	}
	if e.Allows("https://example.com/", "GET") {
		t.Fatal("apex must not match *.example.com")
	}
}

func TestPrivateAddressBlockedWithoutOptIn(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", nil, "/")}, true)
	if e.Allows("https://127.0.0.1/", "GET") || e.Allows("https://10.0.0.5/", "GET") {
		t.Fatal("private literals must be blocked without opt-in")
	}
}

func TestPrivateAddressAllowedWithCIDR(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{{Kind: "include", Host: "10.0.0.0/8", Schemes: []string{"https"}, PathPrefix: "/"}}, true)
	if !e.Allows("https://10.0.0.5/", "GET") {
		t.Fatal("explicit CIDR should allow private address")
	}
}

func TestSchemeEnforced(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", []string{"https"}, "/")}, true)
	if e.Allows("http://app.example.com/", "GET") {
		t.Fatal("scheme not in rule must be denied")
	}
}

func TestDefaultPortOnly(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", []string{"https"}, "/")}, true)
	if e.Allows("https://app.example.com:8443/", "GET") {
		t.Fatal("non-default port without explicit ports rule must be denied")
	}
}

func TestBroadCidrDoesNotOptInPrivate(t *testing.T) {
	// A public/default-route CIDR must NOT open internal addresses.
	e := NewScopeEngine([]ScopeRule{{Kind: "include", Host: "0.0.0.0/0", Schemes: []string{"http", "https"}, PathPrefix: "/"}}, true)
	if e.Allows("http://169.254.169.254/latest/meta-data/", "GET") {
		t.Fatal("0.0.0.0/0 must not opt into link-local metadata")
	}
	if e.Allows("http://127.0.0.1/", "GET") {
		t.Fatal("0.0.0.0/0 must not opt into loopback")
	}
}

func TestExcludeNotDodgedByTraversalOrEncoding(t *testing.T) {
	rules := []ScopeRule{
		rule("exclude", "app.example.com", []string{"https"}, "/admin/"),
		rule("include", "app.example.com", []string{"https"}, "/"),
	}
	e := NewScopeEngine(rules, true)
	for _, u := range []string{
		"https://app.example.com/x/../admin/panel",
		"https://app.example.com/x/%2e%2e/admin/panel",
	} {
		if e.Allows(u, "GET") {
			t.Fatalf("traversal/encoding must not dodge exclude: %s", u)
		}
	}
	if !e.Allows("https://app.example.com/public", "GET") {
		t.Fatal("in-scope path should still be allowed")
	}
}

func TestPrefixSegmentBoundary(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "h.test", []string{"https"}, "/api")}, true)
	if e.Allows("https://h.test/api-secret", "GET") {
		t.Fatal("/api must not match /api-secret")
	}
	if !e.Allows("https://h.test/api/users", "GET") {
		t.Fatal("/api/users should match /api")
	}
}

func TestAllowsPrivateIP(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{{Kind: "include", Host: "10.0.0.0/8", Schemes: []string{"https"}, PathPrefix: "/"}}, true)
	if !e.AllowsPrivateIP(net.ParseIP("10.0.0.5")) {
		t.Fatal("explicit private CIDR should opt in the resolved IP")
	}
	pub := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", nil, "/")}, true)
	if pub.AllowsPrivateIP(net.ParseIP("127.0.0.1")) {
		t.Fatal("a hostname include must not opt into private IPs")
	}
}

func TestConnectHostLevelOnly(t *testing.T) {
	// host-level include -> CONNECT allowed
	hostLevel := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", []string{"https"}, "/")}, true)
	if !hostLevel.ConnectAllowed("app.example.com", 443).Allowed {
		t.Fatal("host-level include should permit CONNECT")
	}
	// path-scoped include only -> CONNECT refused (path scope unenforceable)
	pathScoped := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", []string{"https"}, "/api/")}, true)
	if pathScoped.ConnectAllowed("app.example.com", 443).Allowed {
		t.Fatal("path-scoped host must not be tunnelable via CONNECT")
	}
	// exclude present -> CONNECT refused
	excluded := NewScopeEngine([]ScopeRule{
		rule("include", "app.example.com", []string{"https"}, "/"),
		rule("exclude", "app.example.com", []string{"https"}, "/admin/"),
	}, true)
	if excluded.ConnectAllowed("app.example.com", 443).Allowed {
		t.Fatal("host with an exclude must not be tunnelable via CONNECT")
	}
}

func TestConnectPrivateGuard(t *testing.T) {
	e := NewScopeEngine([]ScopeRule{rule("include", "app.example.com", []string{"https"}, "/")}, true)
	if e.ConnectAllowed("127.0.0.1", 443).Allowed {
		t.Fatal("CONNECT to loopback must be refused without opt-in")
	}
}
