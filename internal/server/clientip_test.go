package server

import (
	"net/http/httptest"
	"testing"
)

func TestClientIPUsesRightmostTrustedHop(t *testing.T) {
	cases := []struct{ remote, xff, want string }{
		{"169.254.169.126:1234", "6.6.6.6, 198.51.100.9", "198.51.100.9"},
		{"169.254.169.126:1234", "198.51.100.9", "198.51.100.9"},
		{"169.254.169.126:1234", "", "169.254.169.126"},
		{"203.0.113.5:80", "6.6.6.6", "203.0.113.5"},
		{"10.0.0.2:80", "1.2.3.4, junk", "10.0.0.2"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := clientIP(r); got != tc.want {
			t.Errorf("remote=%s xff=%q: got %q want %q", tc.remote, tc.xff, got, tc.want)
		}
	}
}
