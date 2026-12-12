package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeLeaser struct {
	mu  sync.Mutex
	ok  bool
	err error
}

func (f *fakeLeaser) set(ok bool, err error) { f.mu.Lock(); f.ok, f.err = ok, err; f.mu.Unlock() }
func (f *fakeLeaser) ClaimRelayLease(context.Context, string, int64, time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ok, f.err
}

type fakeStandby struct {
	mu sync.Mutex
	v  bool
}

func (f *fakeStandby) SetStandby(v bool) { f.mu.Lock(); f.v = v; f.mu.Unlock() }
func (f *fakeStandby) get() bool         { f.mu.Lock(); defer f.mu.Unlock(); return f.v }

func TestClaimOnceOwnerAndLoser(t *testing.T) {
	l, c := &fakeLeaser{ok: true}, &fakeStandby{}
	st := claimOnce(context.Background(), l, c, "h", 1, time.Minute, nil)
	if c.get() || !*st {
		t.Fatalf("owner must not be on standby")
	}
	l.set(false, nil)
	st = claimOnce(context.Background(), l, c, "h", 1, time.Minute, st)
	if !c.get() || *st {
		t.Fatalf("loser must go on standby")
	}
}

func TestClaimOnceDBErrorKeepsState(t *testing.T) {
	l, c := &fakeLeaser{ok: false}, &fakeStandby{}
	st := claimOnce(context.Background(), l, c, "h", 1, time.Minute, nil)
	if !c.get() {
		t.Fatalf("loser on standby")
	}
	l.set(true, errors.New("db down"))
	st = claimOnce(context.Background(), l, c, "h", 1, time.Minute, st)
	if !c.get() || *st {
		t.Fatalf("a DB blip must not flip the state")
	}
}

func TestClaimOnceFirstErrorFailsOpen(t *testing.T) {
	l, c := &fakeLeaser{err: errors.New("db down")}, &fakeStandby{v: true}
	claimOnce(context.Background(), l, c, "h", 1, time.Minute, nil)
	if c.get() {
		t.Fatalf("first-claim failure must fail open (relay connects)")
	}
}

func TestSuperviseRelayLeaseFlipsToStandby(t *testing.T) {
	l, c := &fakeLeaser{ok: true}, &fakeStandby{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	superviseRelayLease(ctx, l, c, 1, 5*time.Millisecond, time.Minute)
	if c.get() {
		t.Fatalf("starts as owner")
	}
	l.set(false, nil)
	deadline := time.Now().Add(2 * time.Second)
	for !c.get() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !c.get() {
		t.Fatalf("lost lease must park the relay")
	}
}

type leaserStandby struct {
	*fakeLeaser
	*fakeStandby
}

func TestWireRelayLeaseOnlyWhenBothSidesSupportIt(t *testing.T) {
	both := leaserStandby{&fakeLeaser{ok: false}, &fakeStandby{}}
	wireRelayLease(both, both)
	if !both.get() {
		t.Fatalf("a losing instance must be parked immediately")
	}
	plain := &fakeStandby{}
	wireRelayLease(struct{}{}, plain) // store without lease support: no-op
	wireRelayLease(&fakeLeaser{ok: false}, struct{}{})
	if plain.get() {
		t.Fatalf("no lease support must leave the relay running")
	}
}
