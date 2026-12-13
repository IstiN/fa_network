package server

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

// TestRevokeDropsRosterProjection — §9: a revoked device must vanish
// from the NETWORK roster (not just the account list): the retained
// offline projection rows die with the revoke, and a later snapshot
// never resurrects them.
func TestRevokeDropsRosterProjection(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")
	netID := dev.PersonalNetwork.ID

	rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/roster",
		map[string]any{"sessions": []map[string]any{
			{"id": "s1", "state": "live", "networks": []string{netID}, "title": "work"},
		}}, jwt)
	if rec.Code != 200 {
		t.Fatalf("roster patch: %d %s", rec.Code, rec.Body.String())
	}
	var before struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, env.do("GET", "/api/networks/"+netID+"/devices", nil, jwt), &before)
	if len(before.Devices) != 1 {
		t.Fatalf("roster before revoke: %d", len(before.Devices))
	}

	if rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, jwt); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}

	var after struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, env.do("GET", "/api/networks/"+netID+"/devices", nil, jwt), &after)
	if len(after.Devices) != 0 {
		t.Fatalf("revoked device still in roster: %+v", after.Devices)
	}
	// The account list stays audit-honest (revokedAt), not hidden.
	var account struct {
		Devices []struct {
			DeviceID  string     `json:"deviceId"`
			RevokedAt *time.Time `json:"revokedAt"`
		} `json:"devices"`
	}
	decodeBody(t, env.do("GET", "/api/devices", nil, jwt), &account)
	if len(account.Devices) != 1 || account.Devices[0].RevokedAt == nil {
		t.Fatalf("account list must keep the revoked row with revokedAt: %+v", account.Devices)
	}
}

// TestRevokedDeviceCannotRepatchRoster — a revoked device rejects roster
// patches even for its owner (404, no oracle): no path can resurrect a
// revoked device's projection rows in a network roster.
func TestRevokedDeviceCannotRepatchRoster(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")
	netID := dev.PersonalNetwork.ID

	if rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, jwt); rec.Code != 200 {
		t.Fatalf("revoke: %d", rec.Code)
	}
	rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/roster",
		map[string]any{"sessions": []map[string]any{
			{"id": "s1", "state": "live", "networks": []string{netID}, "title": "zombie"},
		}}, jwt)
	if rec.Code != 404 {
		t.Fatalf("revoked roster patch: %d %s (want 404)", rec.Code, rec.Body.String())
	}
	var roster struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, env.do("GET", "/api/networks/"+netID+"/devices", nil, jwt), &roster)
	if len(roster.Devices) != 0 {
		t.Fatalf("revoked device resurrected in roster: %+v", roster.Devices)
	}
}

// TestGetDeviceRosterServerTruth — GET /api/devices/{id}/roster returns
// the SERVER-side projection (the truth a connector diffs against after
// a restart), device-token self access included; a revoked device reads
// as 404.
func TestGetDeviceRosterServerTruth(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")
	netID := dev.PersonalNetwork.ID

	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/roster", map[string]any{
		"sessions": []map[string]any{
			{"id": "s1", "state": "live", "networks": []string{netID}, "title": "network-redesign"},
		},
	}, jwt); rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}

	var got struct {
		Sessions []map[string]any `json:"sessions"`
		Agents   []map[string]any `json:"agents"`
	}
	// Owner JWT path.
	decodeBody(t, env.do("GET", "/api/devices/"+dev.DeviceID+"/roster", nil, jwt), &got)
	if len(got.Sessions) != 1 || got.Sessions[0]["title"] != "network-redesign" {
		t.Fatalf("server-truth sessions: %+v", got.Sessions)
	}
	// Device-token self path.
	decodeBody(t, env.do("GET", "/api/devices/"+dev.DeviceID+"/roster", nil, dev.DeviceToken), &got)
	if len(got.Sessions) != 1 {
		t.Fatalf("device-token view: %+v", got)
	}
	// Foreign device → 403 (self only), unknown → 404.
	if rec := env.do("GET", "/api/devices/other-id/roster", nil, dev.DeviceToken); rec.Code != 403 {
		t.Fatalf("foreign token read: %d", rec.Code)
	}
	// Revoked → 404 for the owner.
	if rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, jwt); rec.Code != 200 {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := env.do("GET", "/api/devices/"+dev.DeviceID+"/roster", nil, jwt); rec.Code != 404 {
		t.Fatalf("revoked read: %d", rec.Code)
	}
}

// TestEnrollIdempotencyKey — a replayed enroll body (same account +
// same client key) returns the SAME device without a second token or a
// duplicate row; different keys still create distinct devices.
func TestEnrollIdempotencyKey(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")

	first := env.do("POST", "/api/devices/enroll", map[string]any{
		"name": "browser", "platform": "web", "idempotencyKey": "k-1",
	}, jwt)
	if first.Code != 201 {
		t.Fatalf("first enroll: %d %s", first.Code, first.Body.String())
	}
	var one deviceEnrollBody
	decodeBody(t, first, &one)

	replay := env.do("POST", "/api/devices/enroll", map[string]any{
		"name": "browser", "platform": "web", "idempotencyKey": "k-1",
	}, jwt)
	if replay.Code != 200 {
		t.Fatalf("replay enroll: %d %s", replay.Code, replay.Body.String())
	}
	var two deviceEnrollBody
	decodeBody(t, replay, &two)
	if two.DeviceID != one.DeviceID {
		t.Fatalf("replay device = %q, want %q", two.DeviceID, one.DeviceID)
	}
	if two.DeviceToken != "" {
		t.Fatalf("replay must not mint a second token")
	}
	devices, err := env.st.DevicesOfUser(t.Context(), "alice")
	if err != nil || len(devices) != 1 {
		t.Fatalf("want exactly one device row, got %d (%v)", len(devices), err)
	}

	// A different key still creates a new device (two real machines).
	other := env.do("POST", "/api/devices/enroll", map[string]any{
		"name": "browser", "platform": "web", "idempotencyKey": "k-2",
	}, jwt)
	if other.Code != 201 {
		t.Fatalf("second key enroll: %d %s", other.Code, other.Body.String())
	}
}

// TestRevokeIdempotent — DELETE reached its end state on the first call;
// a replay is 200, not 404, and the device stays out of the auth index.
func TestRevokeIdempotent(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "desktop")

	rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, jwt)
	if rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, jwt)
	if rec.Code != 200 {
		t.Fatalf("revoke replay: %d %s (want idempotent 200)", rec.Code, rec.Body.String())
	}
	hash := sha256.Sum256([]byte(dev.DeviceToken))
	if _, err := env.st.DeviceByTokenHash(t.Context(), hash[:]); err == nil {
		t.Fatal("revoked device must not resolve by token")
	}
}

// TestEnrollValidation — the 400 classes of the enroll body (long
// name/platform/key, control characters) stay rejectable before any
// device row is created.
func TestEnrollValidation(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	cases := []map[string]any{
		{"name": strings.Repeat("x", 129)},
		{"platform": strings.Repeat("x", 33)},
		{"idempotencyKey": strings.Repeat("x", 129)},
		{"name": "bad\x00name"},
		{"platform": "bad\x01platform"},
	}
	for _, body := range cases {
		rec := env.do("POST", "/api/devices/enroll", body, jwt)
		if rec.Code != 400 {
			t.Fatalf("enroll %v: %d %s (want 400)", body, rec.Code, rec.Body.String())
		}
	}
}
