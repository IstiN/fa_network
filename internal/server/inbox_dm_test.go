package server

import (
	"net/http"
	"testing"

	"github.com/IstiN/fa_network/internal/model"
)

// TestInboxDMUnreadLifecycle — server-side read/unread for DM
// conversations: agent rows carry unreadCount + dmChannelId, the first
// aggregate fetch baselines history (no flood), PATCH read works on the
// dm: channel id with the same monotonic semantics as channels, and the
// cursor is per-user (another account neither sees nor marks it).
func TestInboxDMUnreadLifecycle(t *testing.T) {
	env := newTestEnv(t)
	alice := env.authedToken("alice", "Alice")
	bob := env.authedToken("bob", "Bob")
	channel := "dm:user:alice:agentA@devX"

	seed := func(id string) {
		t.Helper()
		_, err := env.st.AppendEnvelope(t.Context(), &model.Envelope{
			ChannelID: channel, ID: id, SenderID: "user:alice", Payload: "sealed-" + id,
		})
		if err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("d1")
	seed("d2")

	dmRow := func(out inboxResponse) *inboxItem {
		t.Helper()
		for i, it := range out.Items {
			if it.Kind == "agent" && it.ID == "agentA" {
				return &out.Items[i]
			}
		}
		return nil
	}

	// First aggregate fetch baselines: existing history is not unread.
	row := dmRow(getInbox(t, env, alice, "", 0))
	if row == nil || row.UnreadCount == nil || *row.UnreadCount != 0 {
		t.Fatalf("baseline dm row: %+v", row)
	}
	if row.DmChannelID != channel {
		t.Fatalf("dmChannelId = %q, want %q", row.DmChannelID, channel)
	}
	if row.LastEnvelope == nil || row.LastEnvelope.Payload != "sealed-d2" {
		t.Fatalf("lastEnvelope = %+v", row.LastEnvelope)
	}

	// New DM → unread 1.
	seed("d3")
	row = dmRow(getInbox(t, env, alice, "", 0))
	if row == nil || row.UnreadCount == nil || *row.UnreadCount != 1 {
		t.Fatalf("after d3: %+v", row)
	}

	// Mark read by envelopeId on the dm channel id.
	rec := env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"envelopeId": "d3"}, alice)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("dm mark read: %d (%s)", rec.Code, rec.Body.String())
	}
	if row = dmRow(getInbox(t, env, alice, "", 0)); row.UnreadCount == nil || *row.UnreadCount != 0 {
		t.Fatalf("after dm mark read: %+v", row)
	}

	// Monotonic: marking an older envelope never rewinds.
	seed("d4")
	rec = env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"envelopeId": "d1"}, alice)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("older dm mark read: %d", rec.Code)
	}
	if row = dmRow(getInbox(t, env, alice, "", 0)); row.UnreadCount == nil || *row.UnreadCount != 1 {
		t.Fatalf("older mark must not rewind: %+v", row)
	}

	// Scope: bob neither sees the conversation nor can mark it.
	if row = dmRow(getInbox(t, env, bob, "", 0)); row != nil && row.DmChannelID == channel {
		t.Fatalf("bob must not see alice's dm conversation: %+v", row)
	}
	rec = env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"all": true}, bob)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign dm mark read: %d, want 404", rec.Code)
	}

	// The same 4xx classes as channels, on the dm path: invalid body
	// and a foreign/unknown envelope id.
	rec = env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"nope": 1}, alice)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dm invalid body: %d, want 400", rec.Code)
	}
	rec = env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"envelopeId": "ghost"}, alice)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dm unknown envelopeId: %d, want 400", rec.Code)
	}

	// seq on the dm path: explicit position read (idempotent replay).
	rec = env.do(http.MethodPatch, "/api/channels/"+channel+"/read", map[string]any{"seq": 4}, alice)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("dm seq mark read: %d", rec.Code)
	}
	if row = dmRow(getInbox(t, env, alice, "", 0)); row.UnreadCount == nil || *row.UnreadCount != 0 {
		t.Fatalf("after dm seq mark read: %+v", row)
	}
}

// TestInboxDMMergesIntoRosterRow — a dm conversation folds into the
// matching roster agent row (no duplicate agent lines); a conversation
// without a roster row still emits a badge row.
func TestInboxDMMergesIntoRosterRow(t *testing.T) {
	env := newTestEnv(t)
	owner := env.authedToken("owner1", "Owner One")
	netID := env.createNetwork(t, owner, "dm-merge-net", "secret123")
	env.createChannel(t, netID, "general", owner)
	// Guest join creates the roster agent row "kb-agent".
	env.join(t, netID, "secret123", "kb-agent", "")

	channel := "dm:user:owner1:kb-agent@devX"
	if _, err := env.st.AppendEnvelope(t.Context(), &model.Envelope{
		ChannelID: channel, ID: "m1", SenderID: "user:owner1", Payload: "sealed-m1",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	out := getInbox(t, env, owner, "", 0)
	var kbRows int
	for _, it := range out.Items {
		if it.Kind != "agent" || it.Title != "kb-agent" {
			continue
		}
		kbRows++
		if it.UnreadCount == nil || *it.UnreadCount != 0 {
			t.Fatalf("merged kb-agent unread: %+v (baseline must hold)", it)
		}
		if it.DmChannelID != channel {
			t.Fatalf("merged kb-agent dmChannelId: %+v", it)
		}
		if it.Presence == "" {
			t.Fatalf("merged row lost the roster presence hint: %+v", it)
		}
	}
	if kbRows != 1 {
		t.Fatalf("want exactly one kb-agent row, got %d: %+v", kbRows, out.Items)
	}
}

// TestInboxDMRowHumanTitleAndDevice — a DM row carries the HUMAN session
// title from the roster projection (never the raw uuid) plus the device
// id and its friendly label, so the same agent on several machines stays
// distinguishable in All/Chats.
func TestInboxDMRowHumanTitleAndDevice(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "EPBYGROW03B0")
	netID := dev.PersonalNetwork.ID
	const sessionID = "01a1ceda-c767-7e9e-b16b-203817f2a9c2"

	// Roster session metadata: the human title lives here.
	rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/roster", map[string]any{
		"sessions": []map[string]any{
			{"id": sessionID, "state": "live", "networks": []string{netID}, "title": "network-redesign"},
		},
	}, jwt)
	if rec.Code != 200 {
		t.Fatalf("roster patch: %d %s", rec.Code, rec.Body.String())
	}
	// Owner-set friendly device label.
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": "workbook"}, jwt); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}

	channel := "dm:user:alice:" + sessionID + "@" + dev.DeviceID
	if _, err := env.st.AppendEnvelope(t.Context(), &model.Envelope{
		ChannelID: channel, ID: "m1", SenderID: "user:alice", Payload: "sealed-m1",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	var row *inboxItem
	out := getInbox(t, env, jwt, "", 0)
	for i, it := range out.Items {
		if it.Kind == "agent" && it.ID == sessionID {
			row = &out.Items[i]
		}
	}
	if row == nil {
		t.Fatalf("dm row missing: %+v", out.Items)
	}
	if row.Title != "network-redesign" {
		t.Fatalf("title = %q, want the human session title", row.Title)
	}
	if row.DeviceID != dev.DeviceID || row.DeviceName != "workbook" {
		t.Fatalf("device label: id=%q name=%q", row.DeviceID, row.DeviceName)
	}

	// A row with no session metadata keeps an EMPTY title (client shows
	// the short id) — never the raw uuid.
	ghost := "dm:user:alice:deadbeef-0000@devX"
	if _, err := env.st.AppendEnvelope(t.Context(), &model.Envelope{
		ChannelID: ghost, ID: "g1", SenderID: "user:alice", Payload: "sealed-g1",
	}); err != nil {
		t.Fatalf("seed ghost: %v", err)
	}
	out = getInbox(t, env, jwt, "", 0)
	for _, it := range out.Items {
		if it.Kind == "agent" && it.ID == "deadbeef-0000" {
			if it.Title != "" {
				t.Fatalf("unknown-session title = %q, want empty", it.Title)
			}
			return
		}
	}
	t.Fatalf("ghost dm row missing: %+v", out.Items)
}
