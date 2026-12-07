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
	e.ApplyPresence(dev, []deviceAgentWire{{Name: "agent-a", State: "online", DMPub: pub}}, nil, now)
	e.ApplyPresence(dev, []deviceAgentWire{{Name: "agent-a", State: "online"}}, nil, now.Add(time.Second))
	_, agents, _ := e.Roster(dev, "n1", now.Add(2*time.Second))
	if len(agents) != 1 || agents[0].DMPub != pub {
		t.Fatalf("dmPub wiped by presence frame: %+v", agents)
	}

	// A fresh agent that never had a key stays empty (no phantom key),
	// and a non-empty dmPub rotates the stored one.
	e.ApplyPresence(dev, []deviceAgentWire{{Name: "agent-b", State: "online"}}, nil, now.Add(3*time.Second))
	e.ApplyPresence(dev, []deviceAgentWire{{Name: "agent-a", State: "online", DMPub: "[REDACTED:High-Entropy-String]"}}, nil, now.Add(4*time.Second))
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
