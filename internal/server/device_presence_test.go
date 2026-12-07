package server

import (
	"testing"
	"time"
)

// TestDeviceGraceSweeper covers the degraded → offline inference: the
// grace window holds, expiry flips, online devices never flip.
func TestDeviceGraceSweeper(t *testing.T) {
	e := newDeviceExposure()
	now := time.Now()

	e.SetMachine("d-live", MachineOnline, now)
	e.SetMachine("d-deg", MachineDegraded, now)

	// Within the grace window: nothing flips.
	flipped := e.SweeperTick(now.Add(44 * time.Second))
	if len(flipped) != 0 {
		t.Fatalf("early tick flipped %v", flipped)
	}
	if m, _, _ := e.Roster("d-deg", "", time.Now()); m != MachineDegraded {
		t.Fatalf("degraded lost early: %q", m)
	}

	// Past the grace window: only the degraded device flips.
	flipped = e.SweeperTick(now.Add(46 * time.Second))
	if len(flipped) != 1 || flipped[0] != "d-deg" {
		t.Fatalf("flipped = %v, want d-deg", flipped)
	}
	if m, _, _ := e.Roster("d-deg", "", time.Now()); m != MachineOffline {
		t.Fatalf("degraded did not expire: %q", m)
	}
	if m, _, _ := e.Roster("d-live", "", time.Now()); m != MachineOnline {
		t.Fatalf("online device flipped: %q", m)
	}

	// An offline device stays offline (no double flips).
	if flipped = e.SweeperTick(now.Add(90 * time.Second)); len(flipped) != 0 {
		t.Fatalf("re-flip = %v", flipped)
	}
}

// TestPresenceKeepsRosterDMPub (phone "no roster dmPub", 2026-12-07):
// presence frames carry agents as {name,state} only; dmPub arrives via
// roster PATCH. Replace-semantics wiped the key on every presence
// frame — online always, dmPub never, on every client. Empty incoming
// dmPub must preserve the stored key; a non-empty one rotates it.
func TestPresenceKeepsRosterDMPub(t *testing.T) {
	e := newDeviceExposure()
	now := time.Now()
	const dev = "d1"
	const pub = "[REDACTED:High-Entropy-String]"

	// Roster PATCH delivers the key; a presence frame without dmPub
	// arrives one second later (the production interleaving).
	e.ApplyPresence(dev, rosterWriterPatch, []deviceAgentWire{{Name: "agent-a", State: "online", DMPub: pub}}, nil, now)
	e.ApplyPresence(dev, rosterWriterPatch, []deviceAgentWire{{Name: "agent-a", State: "online"}}, nil, now.Add(time.Second))
	_, agents, _ := e.Roster(dev, "n1", now.Add(2*time.Second))
	if len(agents) != 1 || agents[0].DMPub != pub {
		t.Fatalf("dmPub wiped by presence frame: %+v", agents)
	}

	// A fresh agent that never had a key stays empty (no phantom key),
	// and a non-empty dmPub rotates the stored one.
	e.ApplyPresence(dev, rosterWriterPatch, []deviceAgentWire{{Name: "agent-b", State: "online"}}, nil, now.Add(3*time.Second))
	e.ApplyPresence(dev, rosterWriterPatch, []deviceAgentWire{{Name: "agent-a", State: "online", DMPub: "[REDACTED:High-Entropy-String]"}}, nil, now.Add(4*time.Second))
	_, agents, _ = e.Roster(dev, "n1", now.Add(5*time.Second))
	byName := map[string]string{}
	for _, a := range agents {
		byName[a.Name] = a.DMPub
	}
	if byName["agent-a"] != "[REDACTED:High-Entropy-String]" {
		t.Fatalf("rotation not applied: %q", byName["agent-a"])
	}
	if byName["agent-b"] != "" {
		t.Fatalf("phantom dmPub on keyless agent: %q", byName["agent-b"])
	}
}

// TestSessionMergePreservesRichRows (2026-12-07 trace): old clients'
// presence heartbeats carry bare {id,state} rows; last-write-wins wiped
// title/networks of the roster-PATCH row, and networks=[] hid the
// session from every network. Empty incoming fields must preserve the
// stored ones; retraction (offline+networks=[]) still deletes.
func TestSessionMergePreservesRichRows(t *testing.T) {
	e := newDeviceExposure()
	now := time.Now()
	const dev = "d1"
	rich := deviceSessionWire{ID: "s1", State: "live", Title: "network_poc",
		Path: "/tmp/x", Networks: []string{"n1"}, LastActivity: "2026-12-07T09:00:00Z"}

	// Rich roster row, then a bare {id,state} heartbeat: title/networks
	// survive, the session stays visible in n1.
	e.ApplyPresence(dev, rosterWriterPatch, nil, []deviceSessionWire{rich}, now)
	e.ApplyPresence(dev, rosterWriterPatch, nil, []deviceSessionWire{{ID: "s1", State: "live"}}, now.Add(time.Second))
	_, _, sessions := e.Roster(dev, "n1", now.Add(2*time.Second))
	if len(sessions) != 1 || sessions[0].Title != "network_poc" || sessions[0].Path != "/tmp/x" {
		t.Fatalf("stripped heartbeat wiped the rich row: %+v", sessions)
	}
	if sessions[0].LastActivity != "2026-12-07T09:00:00Z" {
		t.Fatalf("lastActivity not preserved: %+v", sessions[0])
	}

	// Rename and exposure change (non-empty fields) still replace.
	e.ApplyPresence(dev, rosterWriterPatch, nil, []deviceSessionWire{{ID: "s1", State: "live", Title: "renamed",
		Networks: []string{"n2"}}}, now.Add(3*time.Second))
	_, _, sessions = e.Roster(dev, "n2", now.Add(4*time.Second))
	if len(sessions) != 1 || sessions[0].Title != "renamed" {
		t.Fatalf("rename/exposure change not applied: %+v", sessions)
	}
	_, _, sessions = e.Roster(dev, "n1", now.Add(4*time.Second))
	if len(sessions) != 0 {
		t.Fatalf("old network exposure survived the change: %+v", sessions)
	}

	// Retraction (offline + networks=[]) still deletes outright.
	e.ApplyPresence(dev, rosterWriterPatch, nil, []deviceSessionWire{{ID: "s1", State: "offline"}}, now.Add(5*time.Second))
	_, _, sessions = e.Roster(dev, "n2", now.Add(6*time.Second))
	if len(sessions) != 0 {
		t.Fatalf("retraction did not delete: %+v", sessions)
	}

	// A fresh bare row (no stored predecessor) gains no phantom fields.
	e.ApplyPresence(dev, rosterWriterPatch, nil, []deviceSessionWire{{ID: "s2", State: "live"}}, now.Add(7*time.Second))
	_, _, sessions = e.Roster(dev, "n1", now.Add(8*time.Second))
	if len(sessions) != 0 {
		t.Fatalf("phantom networks on a fresh bare row: %+v", sessions)
	}
}

// TestRetractionPublisherScoped (2026-12-07, peer-approved design): a
// device-WS connection retracts ONLY its own rows; roster PATCH is
// device-authoritative. Old clients' catalog-wide stop()/fan-out
// retractions can no longer delete the daemon's PATCH-written rows.
func TestRetractionPublisherScoped(t *testing.T) {
	e := newDeviceExposure()
	now := time.Now()
	const dev = "d1"
	live := func(id string) []deviceSessionWire {
		return []deviceSessionWire{{ID: id, State: "live", Title: "t-" + id, Networks: []string{"n1"}}}
	}
	retract := func(id string) []deviceSessionWire {
		return []deviceSessionWire{{ID: id, State: "offline"}} // offline + networks=[] = retraction
	}
	visible := func(at time.Time) int {
		_, _, sessions := e.Roster(dev, "n1", at)
		return len(sessions)
	}

	// PATCH-written rich row: a WS retraction from any conn is ignored;
	// a PATCH retraction (device-authoritative) deletes it.
	e.ApplyPresence(dev, rosterWriterPatch, nil, live("s1"), now)
	e.ApplyPresence(dev, "c-old", nil, retract("s1"), now.Add(time.Second))
	if visible(now.Add(2*time.Second)) != 1 {
		t.Fatal("WS retraction deleted a PATCH-owned row")
	}
	e.ApplyPresence(dev, rosterWriterPatch, nil, retract("s1"), now.Add(3*time.Second))
	if visible(now.Add(4*time.Second)) != 0 {
		t.Fatal("PATCH retraction did not delete")
	}

	// A WS conn retracts its OWN row, never another conn's.
	e.ApplyPresence(dev, "c1", nil, live("s2"), now.Add(5*time.Second))
	e.ApplyPresence(dev, "c2", nil, retract("s2"), now.Add(6*time.Second))
	if visible(now.Add(7*time.Second)) != 1 {
		t.Fatal("foreign conn retraction deleted the row")
	}
	e.ApplyPresence(dev, "c1", nil, retract("s2"), now.Add(8*time.Second))
	if visible(now.Add(9*time.Second)) != 0 {
		t.Fatal("own conn retraction did not delete")
	}

	// Ownership transfer: a WS row rewritten by PATCH becomes
	// PATCH-owned — the old conn's retraction is ignored.
	e.ApplyPresence(dev, "c1", nil, live("s3"), now.Add(10*time.Second))
	e.ApplyPresence(dev, rosterWriterPatch, nil, live("s3"), now.Add(11*time.Second))
	e.ApplyPresence(dev, "c1", nil, retract("s3"), now.Add(12*time.Second))
	if visible(now.Add(13*time.Second)) != 1 {
		t.Fatal("old conn retracted a PATCH-owned row")
	}
}
