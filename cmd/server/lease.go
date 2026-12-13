package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"time"
)

const (
	leaseTTL      = 45 * time.Second
	leaseInterval = 10 * time.Second
)

// relayLeaser is implemented by the Postgres store.
type relayLeaser interface {
	ClaimRelayLease(ctx context.Context, holder string, bootMs int64, ttl time.Duration) (bool, error)
}

// standbyer is implemented by the dap client.
type standbyer interface{ SetStandby(bool) }

// superviseRelayLease keeps exactly one fa-network instance connected to
// the dap hub (newest boot wins). It claims once synchronously — so a
// superseded instance never dials at all — then renews every interval. A DB
// error keeps the previous state (no flapping on a blip).
func superviseRelayLease(ctx context.Context, l relayLeaser, c standbyer, bootMs int64, every, ttl time.Duration) {
	holder := newHolderID()
	state := claimOnce(ctx, l, c, holder, bootMs, ttl, nil)
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				state = claimOnce(ctx, l, c, holder, bootMs, ttl, state)
			}
		}
	}()
}

func claimOnce(ctx context.Context, l relayLeaser, c standbyer, holder string, bootMs int64, ttl time.Duration, prev *bool) *bool {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ok, err := l.ClaimRelayLease(cctx, holder, bootMs, ttl)
	if err != nil {
		log.Printf("relay lease: claim failed (keeping state): %v", err)
		if prev == nil { // first claim failed: fail open so the relay still connects
			ok = true
		} else {
			return prev
		}
	}
	if prev == nil || *prev != ok {
		log.Printf("relay lease: owner=%v holder=%s", ok, holder)
	}
	c.SetStandby(!ok)
	return &ok
}

func newHolderID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// wireRelayLease enforces one live hub session per relay identity: the
// newest instance owns it (Postgres lease), superseded instances park
// instead of evicting. A no-op only for stores that can't take part.
//
// A hub client without standby support (the offline stub used when
// FA_NETWORK_DAP_URL is unset) still claims and heartbeats the lease: a
// freshly booted stub revision (e.g. a frozen Cloud Run during a cutover)
// must take the lease from an older dap-connected instance on the same DB
// so that instance parks and lets go of the hub identity.
func wireRelayLease(st any, hubClient any) {
	l, okL := st.(relayLeaser)
	if !okL {
		return
	}
	c, okC := hubClient.(standbyer)
	if !okC {
		c = offlineStandby{}
	}
	superviseRelayLease(context.Background(), l, c, time.Now().UnixMilli(), leaseInterval, leaseTTL)
}

// offlineStandby lets a client with no hub connection hold the lease;
// parking it is a no-op because it never dials.
type offlineStandby struct{}

func (offlineStandby) SetStandby(bool) {}
