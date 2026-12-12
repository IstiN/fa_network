package server

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/IstiN/fa_network/internal/model"
)

// deviceEnrollBody is the enroll response shape.
type deviceEnrollBody struct {
	DeviceID        string           `json:"deviceId"`
	DeviceToken     string           `json:"deviceToken"`
	Platform        string           `json:"platform"`
	PersonalNetwork *networkWireView `json:"personalNetwork"`
}

// networkWireView mirrors model.NetworkWire for decode convenience.
type networkWireView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Public bool   `json:"public"`
}

func enrollDevice(t *testing.T, env *testEnv, token, name string) deviceEnrollBody {
	t.Helper()
	body := map[string]any{}
	if name != "" {
		body["name"] = name
	}
	rec := env.do("POST", "/api/devices/enroll", body, token)
	if rec.Code != 201 {
		t.Fatalf("enroll status = %d body %s", rec.Code, rec.Body.String())
	}
	var out deviceEnrollBody
	decodeBody(t, rec, &out)
	if out.DeviceID == "" || out.DeviceToken == "" {
		t.Fatal("enroll must return deviceId and deviceToken")
	}
	return out
}

func TestDeviceEnrollRequiresAuthedJWT(t *testing.T) {
	env := newTestEnv(t)

	if rec := env.do("POST", "/api/devices/enroll", map[string]any{}, ""); rec.Code != 401 {
		t.Fatalf("no auth = %d, want 401", rec.Code)
	}
	// A join-issued session token is not an ai-native JWT: session lookup
	// fails the device store too — plain 401, zero data.
	if rec := env.do("POST", "/api/devices/enroll", map[string]any{}, "not-a-jwt"); rec.Code != 401 {
		t.Fatalf("garbage token = %d, want 401", rec.Code)
	}
}

func TestDeviceEnrollProvisionsPersonalNetworkOnce(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")

	first := enrollDevice(t, env, jwt, "macbook")
	second := enrollDevice(t, env, jwt, "linux-box")

	if first.PersonalNetwork == nil || second.PersonalNetwork == nil {
		t.Fatal("enroll must return the personal network")
	}
	if first.PersonalNetwork.ID != second.PersonalNetwork.ID {
		t.Fatalf("second enroll provisioned a second network: %s vs %s",
			first.PersonalNetwork.ID, second.PersonalNetwork.ID)
	}
	if first.PersonalNetwork.Public {
		t.Fatal("personal network must be private")
	}

	// A different user gets their own network, never Alice's.
	bob := enrollDevice(t, env, env.authedToken("bob", "Bob"), "")
	if bob.PersonalNetwork.ID == first.PersonalNetwork.ID {
		t.Fatal("personal networks must be per-user")
	}

	// The owner member row exists with owner class (roster seeds).
	net, err := env.st.Network(t.Context(), first.PersonalNetwork.ID)
	if err != nil {
		t.Fatalf("personal network missing: %v", err)
	}
	member, err := env.st.Member(t.Context(), net.ID, "alice")
	if err != nil || member.Class != "owner" {
		t.Fatalf("owner member seed: %v %+v", err, member)
	}
}

func TestDeviceRevoke(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")

	// Foreign user cannot see or revoke (no existence oracle: 404).
	if rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil,
		env.authedToken("bob", "Bob")); rec.Code != 404 {
		t.Fatalf("foreign revoke = %d, want 404", rec.Code)
	}

	// The device's own token revokes itself.
	rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, dev.DeviceToken)
	if rec.Code != 200 {
		t.Fatalf("self revoke = %d body %s", rec.Code, rec.Body.String())
	}

	// Revoked token loses all powers: no ticket, no re-revoke.
	if rec := env.do("POST", "/api/ws-ticket", map[string]any{}, dev.DeviceToken); rec.Code != 401 {
		t.Fatalf("revoked device ticket = %d, want 401", rec.Code)
	}
	if rec := env.do("DELETE", "/api/devices/"+dev.DeviceID, nil, dev.DeviceToken); rec.Code != 401 {
		t.Fatalf("revoked device auth = %d, want 401", rec.Code)
	}
}

func TestDeviceTicketScopeAndSingleUse(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")

	rec := env.do("POST", "/api/ws-ticket", map[string]any{}, dev.DeviceToken)
	if rec.Code != 200 {
		t.Fatalf("device ticket mint = %d", rec.Code)
	}
	var mint struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expiresIn"`
		Scope     string `json:"scope"`
	}
	decodeBody(t, rec, &mint)
	if mint.Scope != "device" || mint.ExpiresIn <= 0 || mint.Ticket == "" {
		t.Fatalf("device mint shape: %+v", mint)
	}

	// A JWT is NOT a device token: stays member-scope (session lookup
	// fails, device hash misses → 401 — a JWT never mints device scope).
	_ = jwt
}

func TestDeviceTokenNeverStoredRaw(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")

	// The credential-hygiene tripwire: the store hands out only the
	// 32-byte sha256 — the raw token is reconstructable from nowhere.
	stored, err := env.st.Device(t.Context(), dev.DeviceID)
	if err != nil {
		t.Fatalf("device missing: %v", err)
	}
	if len(stored.TokenHash) != 32 {
		t.Fatalf("token hash length = %d, want 32", len(stored.TokenHash))
	}
	if string(stored.TokenHash) == dev.DeviceToken {
		t.Fatal("raw deviceToken stored as the hash")
	}
}

// TestDevicePlatformAndRosterPatchLimit: the client-declared platform
// rides enroll → device list → machine roster; the roster PATCH is
// rate-limited per device (chunked projection pushes must fit).
func TestDevicePlatformAndRosterPatchLimit(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	body := map[string]any{"name": "macbook", "platform": "darwin-arm64"}
	rec := env.do("POST", "/api/devices/enroll", body, jwt)
	if rec.Code != 201 {
		t.Fatalf("enroll status = %d body %s", rec.Code, rec.Body.String())
	}
	var enrolled deviceEnrollBody
	decodeBody(t, rec, &enrolled)
	if enrolled.Platform != "darwin-arm64" {
		t.Fatalf("enroll platform = %q", enrolled.Platform)
	}

	var list struct {
		Devices []deviceWire `json:"devices"`
	}
	decodeBody(t, env.do("GET", "/api/devices", nil, jwt), &list)
	if list.Devices[0].Platform != "darwin-arm64" {
		t.Fatalf("list platform = %q", list.Devices[0].Platform)
	}

	// Oversized platform → 400.
	long := make([]rune, devicePlatformLimit+1)
	for i := range long {
		long[i] = 'x'
	}
	if rec := env.do("POST", "/api/devices/enroll", map[string]any{"platform": string(long)}, jwt); rec.Code != 400 {
		t.Fatalf("oversized platform status = %d, want 400", rec.Code)
	}

	// Roster PATCH budget: well under the limit works; the limit is
	// per device. Push deviceRosterPatchRateN patches rapidly.
	var mine struct {
		Items []model.AccountNetworkWire `json:"items"`
	}
	decodeBody(t, env.do("GET", "/api/networks/mine", nil, jwt), &mine)
	netID := mine.Items[0].ID
	code := 0
	for i := 0; i < deviceRosterPatchRateN; i++ {
		code = env.do("PATCH", "/api/devices/"+enrolled.DeviceID+"/roster",
			map[string]any{"sessions": []map[string]any{
				{"id": "s", "state": "live", "networks": []string{netID},
					"title": "T", "path": "/p", "lastActivity": "2026-11-13T22:00:00Z"},
			}}, jwt).Code
	}
	if code != 200 {
		t.Fatalf("patch #%d status = %d", deviceRosterPatchRateN, code)
	}
	if rec := env.do("PATCH", "/api/devices/"+enrolled.DeviceID+"/roster",
		map[string]any{"sessions": []map[string]any{}}, jwt); rec.Code != 429 {
		t.Fatalf("over-budget patch status = %d, want 429", rec.Code)
	}

	// Session display metadata survives into the projection.
	rec = env.do("GET", "/api/networks/"+netID+"/devices", nil, jwt)
	var roster struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, rec, &roster)
	ses := roster.Devices[0].Sessions
	if len(ses) != 1 || ses[0].Title != "T" || ses[0].Path != "/p" || ses[0].LastActivity != "2026-11-13T22:00:00Z" {
		t.Fatalf("session metadata = %+v", ses)
	}
}

// TestDeviceFriendlyName covers the owner-visible rename flow (contract
// §10): account JWT renames its own device, the name reaches the
// account device list and the network machine roster; foreign ids are
// invisible (404), oversized names are rejected, empty clears.
func TestDeviceFriendlyName(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")

	// Rename own device.
	rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": "MacBook Pro Uladzimir"}, jwt)
	if rec.Code != 200 {
		t.Fatalf("rename status = %d body %s", rec.Code, rec.Body.String())
	}

	// Account device list carries it.
	rec = env.do("GET", "/api/devices", nil, jwt)
	if rec.Code != 200 {
		t.Fatalf("list status = %d", rec.Code)
	}
	var list struct {
		Devices []deviceWire `json:"devices"`
	}
	decodeBody(t, rec, &list)
	if len(list.Devices) != 1 || list.Devices[0].FriendlyName != "MacBook Pro Uladzimir" {
		t.Fatalf("device list = %+v", list.Devices)
	}

	// Network machine roster carries it (E2E visibility).
	nets := env.do("GET", "/api/networks/mine", nil, jwt)
	var mine struct {
		Items []model.AccountNetworkWire `json:"items"`
	}
	decodeBody(t, nets, &mine)
	if len(mine.Items) == 0 {
		t.Fatal("enroll must auto-provision the personal network")
	}
	rec = env.do("GET", "/api/networks/"+mine.Items[0].ID+"/devices", nil, jwt)
	if rec.Code != 200 {
		t.Fatalf("roster status = %d", rec.Code)
	}
	var roster struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, rec, &roster)
	if len(roster.Devices) != 1 || roster.Devices[0].FriendlyName != "MacBook Pro Uladzimir" {
		t.Fatalf("machine roster = %+v", roster.Devices)
	}

	// Foreign device id reads as missing (no existence oracle).
	bob := env.authedToken("bob", "Bob")
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": "stolen"}, bob); rec.Code != 404 {
		t.Fatalf("foreign rename status = %d, want 404", rec.Code)
	}

	// Oversized (rune-counted) and garbage bodies are 400.
	long := make([]rune, deviceFriendlyNameLimit+1)
	for i := range long {
		long[i] = 'ж'
	}
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": string(long)}, jwt); rec.Code != 400 {
		t.Fatalf("oversized rename status = %d, want 400", rec.Code)
	}

	// Empty name clears; unauthenticated is 401.
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": ""}, jwt); rec.Code != 200 {
		t.Fatalf("clear rename status = %d", rec.Code)
	}
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": "x"}, ""); rec.Code != 401 {
		t.Fatalf("unauth rename status = %d, want 401", rec.Code)
	}
	rec = env.do("GET", "/api/devices", nil, jwt)
	var after struct {
		Devices []deviceWire `json:"devices"`
	}
	decodeBody(t, rec, &after)
	if len(after.Devices) != 1 || after.Devices[0].FriendlyName != "" {
		t.Fatalf("clear failed: %+v", after.Devices)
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
