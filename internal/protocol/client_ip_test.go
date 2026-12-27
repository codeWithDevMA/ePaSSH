package protocol

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveClientIPTrustAndSpoofingProtection(t *testing.T) {
	tunnelReq := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	tunnelReq.RemoteAddr = "127.0.0.1:43210"
	tunnelReq.Header.Set("CF-Connecting-IP", "41.100.22.33")
	tunnelReq.Header.Set("X-Forwarded-For", "198.51.100.1, 127.0.0.1")
	if got := resolveClientIP(tunnelReq, nil); got != "41.100.22.33" {
		t.Fatalf("expected loopback tunnel to honor CF-Connecting-IP, got %q", got)
	}

	// Configured reverse proxy IP (e.g. WSL host bridge for cloudflared.exe) is trusted.
	wslBridgeReq := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	wslBridgeReq.RemoteAddr = "172.24.16.1:51234"
	wslBridgeReq.Header.Set("CF-Connecting-IP", "105.100.10.9")
	if got := resolveClientIP(wslBridgeReq, []string{"172.24.16.1"}); got != "105.100.10.9" {
		t.Fatalf("expected configured trusted proxy to honor CF-Connecting-IP, got %q", got)
	}

	// Direct external client trying to spoof CF-Connecting-IP or X-Forwarded-For must be ignored.
	spoofReq := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	spoofReq.RemoteAddr = "203.0.113.55:55555"
	spoofReq.Header.Set("CF-Connecting-IP", "41.100.22.33")
	spoofReq.Header.Set("X-Forwarded-For", "41.100.22.33")
	if got := resolveClientIP(spoofReq, []string{"172.24.16.1"}); got != "203.0.113.55" {
		t.Fatalf("expected untrusted peer to ignore forwarding headers, got %q", got)
	}

	// CIDR trusted proxy matches any peer inside the subnet (IPv4 and IPv6).
	cidrV4Req := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	cidrV4Req.RemoteAddr = "172.24.19.42:51234"
	cidrV4Req.Header.Set("X-Forwarded-For", "198.51.100.77, 172.24.19.42")
	if got := resolveClientIP(cidrV4Req, []string{"172.24.0.0/16"}); got != "198.51.100.77" {
		t.Fatalf("expected CIDR IPv4 trusted proxy to honor X-Forwarded-For, got %q", got)
	}
	cidrV4Outside := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	cidrV4Outside.RemoteAddr = "172.25.0.1:51234"
	cidrV4Outside.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if got := resolveClientIP(cidrV4Outside, []string{"172.24.0.0/16", "invalid-cidr/99"}); got != "172.25.0.1" {
		t.Fatalf("expected peer outside CIDR to ignore forwarding headers, got %q", got)
	}
	cidrV6Req := httptest.NewRequest(http.MethodPost, "/epassh/gateway", nil)
	cidrV6Req.RemoteAddr = "[fd00:1234::42]:51234"
	cidrV6Req.Header.Set("CF-Connecting-IP", "2001:db8::9")
	if got := resolveClientIP(cidrV6Req, []string{"fd00:1234::/32"}); got != "2001:db8::9" {
		t.Fatalf("expected CIDR IPv6 trusted proxy to honor CF-Connecting-IP, got %q", got)
	}
}

func TestIPMatchesIPv4ExactAndIPv6Slash64(t *testing.T) {
	if !ipMatches("41.100.22.33", "41.100.22.33") {
		t.Fatal("expected exact IPv4 match")
	}
	if !ipMatches("::ffff:41.100.22.33", "41.100.22.33") {
		t.Fatal("expected IPv4-mapped IPv6 to match IPv4")
	}
	if ipMatches("41.100.22.33", "41.100.22.34") {
		t.Fatal("expected different IPv4 to fail")
	}

	// Same /64 prefix on home router with SLAAC suffixes.
	if !ipMatches("2001:db8:abcd:0012::1111", "2001:db8:abcd:0012:9abc:def0:1234:5678") {
		t.Fatal("expected same IPv6 /64 prefix to match")
	}
	// Different /64 prefix must fail.
	if ipMatches("2001:db8:abcd:0012::1111", "2001:db8:abcd:0013::1111") {
		t.Fatal("expected different IPv6 /64 prefix to fail")
	}
	// Mixed families must fail.
	if ipMatches("41.100.22.33", "2001:db8:abcd:0012::1") {
		t.Fatal("expected IPv4 vs IPv6 to fail")
	}
	if ipMatches("", "41.100.22.33") {
		t.Fatal("expected empty IP to fail closed")
	}
}
