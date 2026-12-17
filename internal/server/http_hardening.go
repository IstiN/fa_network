package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// maxJSONBody bounds every REST JSON body (webhooks additionally enforce
// their own 1 MiB cap before signature verification). Unbounded public
// decoders (join!) were an unauthenticated memory/connection DoS vector.
const maxJSONBody = 1 << 20

// limitJSONBody caps request bodies for API mutations. WebSocket upgrade
// and GET/DELETE requests are unaffected; long-lived sockets must not see
// read deadlines, which is why the HTTP server sets only header/idle
// timeouts (cmd/server).
func limitJSONBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			if strings.HasPrefix(r.URL.Path, "/api/") && r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// clientIP is the stable throttle identity: RemoteAddr carries a source
// PORT, so keying on it let attackers reset join-password counters by
// reconnecting. Behind Cloud Run the load balancer appends the real
// client to X-Forwarded-For; its first hop is the client. Direct clients
// (tests, no proxy) fall back to the RemoteAddr host.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	// Cloud Run's front end APPENDS the real client address to any
	// client-supplied X-Forwarded-For and connects from a link-local peer.
	// Only the rightmost hop is trustworthy; the leftmost entry is attacker
	// controlled and must never key lockouts or rate limits.
	if peer != nil && (peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast()) {
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			p := strings.TrimSpace(parts[i])
			if p == "" {
				continue
			}
			if ip := net.ParseIP(p); ip != nil {
				return ip.String()
			}
			break
		}
	}
	return host
}

// limitKey groups IPv6 clients by their /64 for lockouts (#331): one device
// can rotate addresses inside its /64 per request, which would otherwise reset
// the join-password failure counter. IPv4 (and IPv4-mapped) addresses are
// returned unchanged; unparsable input is returned as-is.
func limitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	pfx, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return pfx.String()
}
