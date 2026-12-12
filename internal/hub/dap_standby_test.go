package hub

import (
	"context"
	"testing"
	"time"
)

// A superseded instance must stop dialing (no eviction ping-pong) and
// resume once it regains the lease.
func TestDapStandbyParksAndResumes(t *testing.T) {
	standbyPoll = 5 * time.Millisecond
	stub := newHubStub(t)
	client, err := NewDapClient(DapConfig{
		URL: stub.url(), MasterSecret: "test-master-secret", Name: "relay-standby",
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	client.backoffInit = time.Millisecond
	client.backoffMax = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = client.Run(ctx) }()
	defer client.Close(context.Background())

	waitFor(t, 3*time.Second, client.Online, "online")
	client.SetStandby(true)
	waitFor(t, 3*time.Second, func() bool { return !client.Online() }, "offline after standby")
	n := stub.connCount()
	time.Sleep(150 * time.Millisecond)
	if got := stub.connCount(); got != n {
		t.Fatalf("parked client dialed again: conns %d -> %d", n, got)
	}
	client.SetStandby(false)
	waitFor(t, 3*time.Second, client.Online, "online after resume")
}
