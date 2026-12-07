package server

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IstiN/fa_network/internal/model"
	"github.com/coder/websocket"
)

// TestDeviceWSRosterSnapshotCarriesMachines: the device-WS roster
// snapshot must include the machines of the device's networks with
// server-inferred presence (contract §4/§5) — REST parity, self
// included (the client filters).
func TestDeviceWSRosterSnapshotCarriesMachines(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	devA := enrollDevice(t, env, jwt, "macbook")
	devB := enrollDevice(t, env, jwt, "cli-box")

	if rec := env.do("PATCH", "/api/devices/"+devB.DeviceID+"/name",
		map[string]any{"name": "MacBook Pro"}, jwt); rec.Code != 200 {
		t.Fatalf("rename status = %d", rec.Code)
	}

	dcA := dialDeviceWS(t, env, devA.DeviceToken)
	roster := dcA.hello(devA.DeviceID, 1)
	if len(roster) == 0 || roster[0].Network == "" {
		t.Fatal("hello must produce a roster snapshot")
	}
	if len(roster[0].Devices) != 2 {
		t.Fatalf("snapshot machines = %+v, want both devices", roster[0].Devices)
	}
	byID := map[string]networkDeviceRosterWire{}
	for _, d := range roster[0].Devices {
		byID[d.DeviceID] = d
	}
	a, okA := byID[devA.DeviceID]
	b, okB := byID[devB.DeviceID]
	if !okA || !okB {
		t.Fatalf("snapshot missing machines: %+v", roster[0].Devices)
	}
	if a.Presence != MachineOnline {
		t.Fatalf("self machine = %q, want online", a.Presence)
	}
	if b.Presence != MachineOffline {
		t.Fatalf("idle machine = %q, want offline", b.Presence)
	}
	if b.FriendlyName != "MacBook Pro" {
		t.Fatalf("machine friendlyName = %q", b.FriendlyName)
	}
}

// TestDeviceWSPresenceFrameUpdatesProjection: a kind=presence frame
// from the connector updates the same server-side projection as the
// REST roster patch (merge semantics).
func TestDeviceWSPresenceFrameUpdatesProjection(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")

	var mine struct {
		Items []model.AccountNetworkWire `json:"items"`
	}
	decodeBody(t, env.do("GET", "/api/networks/mine", nil, jwt), &mine)

	dc := dialDeviceWS(t, env, dev.DeviceToken)
	dc.hello(dev.DeviceID, 1)
	dc.send(deviceFrame{
		V: 1, Kind: kindPresence, MsgID: "pr-1",
		Agents:   []deviceAgentWire{{Name: "alf", State: "live", Exposed: exposedTrue()}},
		Sessions: []deviceSessionWire{{ID: "s1", State: SessionLive, Networks: []string{mine.Items[0].ID}}},
	})
	// The server reads frames sequentially on this socket: waiting for
	// the pong of a follow-up ping proves the presence frame has been
	// applied before the REST read (no sleeps).
	dc.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-1"})
	if f := dc.next("pong"); f.RefID != "barrier-1" {
		t.Fatalf("barrier pong refId = %q", f.RefID)
	}

	rec := env.do("GET", "/api/networks/"+mine.Items[0].ID+"/devices", nil, jwt)
	var roster struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, rec, &roster)
	if len(roster.Devices) != 1 {
		t.Fatalf("roster = %+v", roster.Devices)
	}
	d := roster.Devices[0]
	if len(d.Agents) != 1 || d.Agents[0].Name != "alf" || (d.Agents[0].Exposed != nil && !*d.Agents[0].Exposed) {
		t.Fatalf("agents = %+v", d.Agents)
	}
	if len(d.Sessions) != 1 || d.Sessions[0].ID != "s1" {
		t.Fatalf("sessions = %+v", d.Sessions)
	}
}

// TestDeviceWSMachineFlipFanout: when a device's machine state flips,
// live sibling sockets sharing a network receive the presence frame
// (dial → online reaches later dials via the snapshot; clean close →
// offline is pushed).
// closeWS closes the socket cleanly (close frame) — the server infers
// offline immediately.
func (c *deviceWSClient) closeWS() {
	_ = c.conn.Close(websocket.StatusNormalClosure, "test done")
}

func TestDeviceWSMachineFlipFanout(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	devA := enrollDevice(t, env, jwt, "macbook")
	devB := enrollDevice(t, env, jwt, "cli-box")

	dcB := dialDeviceWS(t, env, devB.DeviceToken)
	dcB.hello(devB.DeviceID, 1)

	// A dials: B must receive the online flip.
	dcA := dialDeviceWS(t, env, devA.DeviceToken)
	flip := dcB.next("presence")
	if len(flip.Devices) != 1 || flip.Devices[0].DeviceID != devA.DeviceID ||
		flip.Devices[0].Presence != MachineOnline {
		t.Fatalf("online flip = %+v", flip.Devices)
	}
	if flip.Network == "" {
		t.Fatal("flip frame must carry its network id")
	}

	// A closes cleanly: B must receive the offline flip.
	dcA.closeWS()
	flip = dcB.next("presence")
	if len(flip.Devices) != 1 || flip.Devices[0].DeviceID != devA.DeviceID ||
		flip.Devices[0].Presence != MachineOffline {
		t.Fatalf("offline flip = %+v", flip.Devices)
	}
}

// TestDisplayStringSanitization: client-declared display strings
// (enroll name/platform, friendlyName, roster session title/path)
// reject control characters and bidi overrides — the UI renders them
// verbatim. WS presence frames skip invalid entries (no 400 channel).
func TestDisplayStringSanitization(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")

	// Enroll: RTL override in name → 400; control char in platform → 400.
	if rec := env.do("POST", "/api/devices/enroll",
		map[string]any{"name": "box\u202Eevil"}, jwt); rec.Code != 400 {
		t.Fatalf("bidi name status = %d, want 400", rec.Code)
	}
	if rec := env.do("POST", "/api/devices/enroll",
		map[string]any{"name": "ok", "platform": "da\x00rwin"}, jwt); rec.Code != 400 {
		t.Fatalf("control platform status = %d, want 400", rec.Code)
	}

	dev := enrollDevice(t, env, jwt, "macbook")

	// Rename with control char → 400.
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/name",
		map[string]any{"name": "x\x1b[31m"}, jwt); rec.Code != 400 {
		t.Fatalf("control friendlyName status = %d, want 400", rec.Code)
	}

	// Roster PATCH with bidi title → 400.
	var mine struct {
		Items []model.AccountNetworkWire `json:"items"`
	}
	decodeBody(t, env.do("GET", "/api/networks/mine", nil, jwt), &mine)
	if rec := env.do("PATCH", "/api/devices/"+dev.DeviceID+"/roster",
		map[string]any{"sessions": []map[string]any{
			{"id": "s", "state": "live", "networks": []string{mine.Items[0].ID}, "title": "t\u202D"},
		}}, jwt); rec.Code != 400 {
		t.Fatalf("bidi title status = %d, want 400", rec.Code)
	}

	// WS presence frame with an invalid agent name: the valid sibling
	// entry applies, the invalid one is skipped.
	dc := dialDeviceWS(t, env, dev.DeviceToken)
	dc.hello(dev.DeviceID, 1)
	dc.send(deviceFrame{V: 1, Kind: kindPresence, MsgID: "pr-2",
		Agents: []deviceAgentWire{
			{Name: "good", State: "live", Exposed: exposedTrue()},
			{Name: "ba\x00d", State: "live", Exposed: exposedTrue()},
		}})
	dc.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-2"})
	if f := dc.next("pong"); f.RefID != "barrier-2" {
		t.Fatalf("barrier pong refId = %q", f.RefID)
	}
	rec := env.do("GET", "/api/networks/"+mine.Items[0].ID+"/devices", nil, jwt)
	var roster struct {
		Devices []networkDeviceRosterWire `json:"devices"`
	}
	decodeBody(t, rec, &roster)
	if len(roster.Devices[0].Agents) != 1 || roster.Devices[0].Agents[0].Name != "good" {
		t.Fatalf("agents = %+v, want only the valid entry", roster.Devices[0].Agents)
	}
}

// TestRenameFanout: renaming a device pushes a presence frame to live
// sibling sockets — open UIs update without a roster re-GET.
func TestRenameFanout(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	devA := enrollDevice(t, env, jwt, "macbook")
	devB := enrollDevice(t, env, jwt, "cli-box")

	dcB := dialDeviceWS(t, env, devB.DeviceToken)
	dcB.hello(devB.DeviceID, 1)

	if rec := env.do("PATCH", "/api/devices/"+devA.DeviceID+"/name",
		map[string]any{"name": "Renamed Box"}, jwt); rec.Code != 200 {
		t.Fatalf("rename status = %d", rec.Code)
	}
	flip := dcB.next("presence")
	if len(flip.Devices) != 1 || flip.Devices[0].DeviceID != devA.DeviceID ||
		flip.Devices[0].FriendlyName != "Renamed Box" || flip.Devices[0].Presence != MachineOffline {
		t.Fatalf("rename fanout = %+v", flip.Devices)
	}
}

// TestDeviceWSCatalogFanout: a connector presence update (WS frame or
// REST roster patch) is fanned out to live sibling sockets sharing a
// network as a presence frame whose devices[] entry carries the
// agent/session catalog (contract §8 additive keys — the incremental
// counterpart of the roster snapshot). The originator device is
// skipped (it knows its own state).
func TestDeviceWSCatalogFanout(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	devA := enrollDevice(t, env, jwt, "macbook")
	devB := enrollDevice(t, env, jwt, "cli-box")

	var mine struct {
		Items []model.AccountNetworkWire `json:"items"`
	}
	decodeBody(t, env.do("GET", "/api/networks/mine", nil, jwt), &mine)
	netID := mine.Items[0].ID

	dcB := dialDeviceWS(t, env, devB.DeviceToken)
	dcB.hello(devB.DeviceID, 1)
	dcA := dialDeviceWS(t, env, devA.DeviceToken)
	dcA.hello(devA.DeviceID, 1)

	// WS path: A publishes its catalog; B receives it as a presence
	// frame with agents/sessions for the shared network.
	dcA.send(deviceFrame{
		V: 1, Kind: kindPresence, MsgID: "cat-1",
		Agents:   []deviceAgentWire{{Name: "alf", State: "live"}},
		Sessions: []deviceSessionWire{{ID: "s1", State: SessionLive, Networks: []string{netID}}},
	})
	dcA.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-cat"})
	if f := dcA.next("pong"); f.RefID != "barrier-cat" {
		t.Fatalf("barrier pong refId = %q", f.RefID)
	}
	got := dcB.next("presence")
	for got.Devices[0].DeviceID == devB.DeviceID || len(got.Devices[0].Agents) == 0 {
		got = dcB.next("presence")
	}
	e := got.Devices[0]
	if e.DeviceID != devA.DeviceID || e.Presence != MachineOnline {
		t.Fatalf("catalog fanout entry = %+v", e)
	}
	if len(e.Agents) != 1 || e.Agents[0].Name != "alf" || e.Agents[0].State != "live" {
		t.Fatalf("fanout agents = %+v", e.Agents)
	}
	if len(e.Sessions) != 1 || e.Sessions[0].ID != "s1" {
		t.Fatalf("fanout sessions = %+v", e.Sessions)
	}
	if got.Network != netID {
		t.Fatalf("fanout network = %q, want %q", got.Network, netID)
	}

	// Self-skip: A must NOT receive its own catalog fanout — the next
	// presence frames on A before the pong barrier would fail this.
	dcA.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-self"})
	for {
		f := dcA.nextAny()
		if f.Kind == "pong" && f.RefID == "barrier-self" {
			break
		}
		if f.Kind == kindPresence && len(f.Devices) > 0 && f.Devices[0].DeviceID == devA.DeviceID && len(f.Devices[0].Agents) > 0 {
			t.Fatalf("originator received own catalog fanout: %+v", f.Devices[0])
		}
	}

	// REST path: an owner roster PATCH fans out the same way.
	if rec := env.do("PATCH", "/api/devices/"+devA.DeviceID+"/roster",
		map[string]any{"agents": []map[string]any{{"name": "bob", "state": "busy"}}}, jwt); rec.Code != 200 {
		t.Fatalf("roster patch status = %d", rec.Code)
	}
	got = dcB.next("presence")
	for got.Devices[0].DeviceID == devB.DeviceID || len(got.Devices[0].Agents) == 0 {
		got = dcB.next("presence")
	}
	// Roster patches merge (same projection as the WS path): the fanned
	// catalog must contain bob alongside the earlier alf.
	names := map[string]bool{}
	for _, a := range got.Devices[0].Agents {
		names[a.Name] = true
	}
	if !names["bob"] || !names["alf"] {
		t.Fatalf("patch fanout agents = %+v", got.Devices[0].Agents)
	}
}

// TestRosterPatchNoopAndRetryAfter (contract §8): a byte-identical
// re-PATCH is a 200 no-op (no second sibling fanout); a throttled
// patch carries Retry-After so clients can budget.
func TestRosterPatchNoopAndRetryAfter(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	devA := enrollDevice(t, env, jwt, "macbook")
	devB := enrollDevice(t, env, jwt, "cli-box")

	dcB := dialDeviceWS(t, env, devB.DeviceToken)
	dcB.hello(devB.DeviceID, 1)
	dcA := dialDeviceWS(t, env, devA.DeviceToken)
	dcA.hello(devA.DeviceID, 1)

	body := map[string]any{"agents": []map[string]any{{"name": "alf", "state": "live"}}}
	if rec := env.do("PATCH", "/api/devices/"+devA.DeviceID+"/roster", body, jwt); rec.Code != 200 {
		t.Fatalf("first patch = %d", rec.Code)
	}
	got := dcB.next("presence")
	for len(got.Devices[0].Agents) == 0 {
		got = dcB.next("presence")
	}
	if len(got.Devices[0].Agents) != 1 {
		t.Fatalf("first fanout agents = %+v", got.Devices[0].Agents)
	}
	// Identical re-PATCH: 200 but NO second fanout — the next frame on
	// B is the pong of a barrier sent after the patch, proving nothing
	// presence-shaped was pushed in between.
	dcA.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-noop"})
	if f := dcA.next("pong"); f.RefID != "barrier-noop" {
		t.Fatalf("barrier pong refId = %q", f.RefID)
	}
	if rec := env.do("PATCH", "/api/devices/"+devA.DeviceID+"/roster", body, jwt); rec.Code != 200 {
		t.Fatalf("noop patch = %d", rec.Code)
	}
	dcB.send(deviceFrame{V: 1, Kind: "ping", MsgID: "barrier-b"})
	for {
		f := dcB.nextAny()
		if f.Kind == "pong" && f.RefID == "barrier-b" {
			break
		}
		if f.Kind == kindPresence && len(f.Devices) > 0 && f.Devices[0].DeviceID == devA.DeviceID {
			t.Fatalf("noop patch fanned out: %+v", f.Devices[0])
		}
	}
	// A DIFFERENT body fans out again (hash mismatch).
	body2 := map[string]any{"agents": []map[string]any{{"name": "alf", "state": "busy"}}}
	if rec := env.do("PATCH", "/api/devices/"+devA.DeviceID+"/roster", body2, jwt); rec.Code != 200 {
		t.Fatalf("changed patch = %d", rec.Code)
	}
	got = dcB.next("presence")
	for len(got.Devices[0].Agents) == 0 {
		got = dcB.next("presence")
	}
	if got.Devices[0].Agents[0].State != "busy" {
		t.Fatalf("changed fanout state = %+v", got.Devices[0].Agents)
	}
	// Burn the device's patch budget; the 429 must carry Retry-After.
	var rec *httptest.ResponseRecorder
	for i := 0; i < deviceRosterPatchRateN+5; i++ {
		rec = env.do("PATCH", "/api/devices/"+devB.DeviceID+"/roster", body2, jwt)
		if rec.Code == http.StatusTooManyRequests {
			break
		}
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after budget burn, got %d", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Fatal("429 without Retry-After header")
	}
}

// TestDeviceMailObservability (post-incident §1–§4): the push log
// distinguishes handed-to-socket (mode=pushed) from offline-queued
// (mode=boxed); the resume line counts unacked backlog; a shed is
// logged instead of staying silent.
func TestDeviceMailObservability(t *testing.T) {
	env := newTestEnv(t)
	jwt := env.authedToken("alice", "Alice")
	dev := enrollDevice(t, env, jwt, "macbook")
	box := env.srv.deviceMail.of(dev.DeviceID)

	// Capture the server's log stream for the assertions below.
	var logBuf lockedBuffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev) })
	logs := func() string { return logBuf.String() }

	// mode=boxed: no socket yet — enqueue-only.
	env.srv.pushMailFrame(dev.DeviceID, nil, deviceFrame{V: 1, Kind: "mail", MsgID: "obs-1", Seq: 1, Channel: "dm:x", Ciphertext: "ct"})
	if logged := logs(); !strings.Contains(logged, "ev=dm-box") || !strings.Contains(logged, "dev="+dev.DeviceID) {
		t.Fatalf("dm-box trace missing: %q", logged)
	}

	// mode=pushed: live socket receives; the same hello also resumes the
	// boxed backlog (obs-1) — both log lines on one reconnect.
	dc := dialDeviceWS(t, env, dev.DeviceToken)
	// CI race: the upgrade may complete before the server goroutine
	// registers the conn — pushing against a nil conn would box instead
	// of push. Wait for the registration, not for a sleep.
	var live *deviceConn
	for deadline := time.Now().Add(2 * time.Second); live == nil; {
		live = env.srv.deviceConns.OfDevice(dev.DeviceID)
		if live == nil {
			if time.Now().After(deadline) {
				t.Fatal("device conn never registered")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	env.srv.pushMailFrame(dev.DeviceID, live, deviceFrame{V: 1, Kind: "mail", MsgID: "obs-2", Seq: 2, Channel: "dm:x", Ciphertext: "ct"})
	dc.hello(dev.DeviceID, 1)
	if f := dc.next("mail"); f.MsgID != "obs-2" && f.MsgID != "obs-1" {
		t.Fatalf("got %q, want obs-1/obs-2", f.MsgID)
	}
	if !waitForLog(logs, "ev=dm-push") {
		t.Fatal("dm-push trace not logged")
	}
	// Backlog at hello time: obs-1 (boxed) + obs-2 (same hello resumes it).
	if !waitForLog(logs, "ev=dm-resume") || !strings.Contains(logs(), "n=2") || !strings.Contains(logs(), "ids=obs-1,obs-2") {
		t.Fatal("dm-resume trace not logged with the id list")
	}

	// Ack the resumed dm frame: the trace carries the refId as msgId.
	dc.ack("obs-1")
	if !waitForLog(logs, "ev=dm-ack") {
		t.Fatal("dm-ack trace not logged")
	}
	if l := logs(); !strings.Contains(l, "msgId=obs-1") || !strings.Contains(l, "dev="+dev.DeviceID) || !strings.Contains(l, "ch=dm:x") {
		t.Fatalf("dm-ack trace missing fields: %q", l)
	}

	// Client-initiated close handshake: ev=socket-close who=client.
	dc.closeClean()
	if !waitForLog(logs, "ev=socket-close") || !strings.Contains(logs(), "who=client") {
		t.Fatalf("socket-close trace wrong; log tail=%q", tail600(logs()))
	}

	// shed: overflow past the cap logs the dropped oldest.
	for i := 0; i <= 512; i++ {
		box.Enqueue(deviceFrame{V: 1, Kind: "mail", MsgID: fmt.Sprintf("obs-fill-%d", i), Seq: int64(2 + i), Channel: "dm:x", Ciphertext: "ct"})
	}
	if logged := logs(); !strings.Contains(logged, "ev=dm-shed") || !strings.Contains(logged, "dev="+dev.DeviceID) || !strings.Contains(logged, "msgId=obs-fill-0") {
		t.Fatal("dm-shed trace missing or wrong frame dropped")
	}
}

// tail600 is the log tail for failure dumps.
func tail600(s string) string {
	if len(s) > 600 {
		return s[len(s)-600:]
	}
	return s
}

// waitForLog polls the captured stream — the server logs from its own
// goroutine, so a received frame does not guarantee the line is out.
func waitForLog(logs func() string, substr string) bool {
	for deadline := time.Now().Add(2 * time.Second); ; {
		if strings.Contains(logs(), substr) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// lockedBuffer is a minimal concurrency-safe log sink.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
