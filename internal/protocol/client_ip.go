package protocol

import (
	"crypto/subtle"
	"net/http"
	"net/netip"
	"strings"
)

// resolveClientIP mirrors ePass-package's ClientIpResolver:
// CF-Connecting-IP and X-Forwarded-For are honored only when the direct TCP
// peer is loopback (e.g. same-host Caddy/Nginx/cloudflared) or explicitly
// listed in trustedProxies, preventing header spoofing on direct connections.
func resolveClientIP(r *http.Request, trustedProxies []string) string {
	peer, ok := parsePeerIP(r.RemoteAddr)
	if !ok {
		return ""
	}

	if isTrustedForwarder(peer, trustedProxies) {
		if cf := normalizeIP(r.Header.Get("CF-Connecting-IP")); cf != "" {
			return cf
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			for _, candidate := range strings.Split(xff, ",") {
				if norm := normalizeIP(candidate); norm != "" {
					return norm
				}
			}
		}
	}

	return peer.String()
}

// ipMatches enforces exact IPv4 match and /64 prefix match for IPv6 so devices
// behind the same home IPv6 router share a network despite SLAAC suffixes.
func ipMatches(expectedIP, actualIP string) bool {
	exp, okA := parseNormalizedAddr(expectedIP)
	act, okB := parseNormalizedAddr(actualIP)
	if !okA || !okB {
		return false
	}

	if exp.Is4() && act.Is4() {
		return exp == act
	}
	if exp.Is6() && act.Is6() {
		a := exp.As16()
		b := act.As16()
		return subtle.ConstantTimeCompare(a[:8], b[:8]) == 1
	}
	return false
}

func normalizeIP(raw string) string {
	addr, ok := parseNormalizedAddr(raw)
	if !ok {
		return ""
	}
	return addr.String()
}

func parsePeerIP(remoteAddr string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	return parseNormalizedAddr(strings.Trim(trimmed, "[]"))
}

func parseNormalizedAddr(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func isTrustedForwarder(peer netip.Addr, trustedProxies []string) bool {
	if peer.IsLoopback() {
		return true
	}
	peer = peer.WithZone("").Unmap()
	for _, raw := range trustedProxies {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			if pfx, err := netip.ParsePrefix(trimmed); err == nil && pfx.IsValid() && pfx.Masked().Contains(peer) {
				return true
			}
			continue
		}
		if trusted, ok := parseNormalizedAddr(trimmed); ok && trusted == peer {
			return true
		}
	}
	return false
}
