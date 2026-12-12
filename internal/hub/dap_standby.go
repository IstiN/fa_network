package hub

import (
	"context"
	"errors"
	"time"

	"github.com/coder/websocket"
)

// standbyPoll is how often a parked client re-checks whether it may dial.
var standbyPoll = 2 * time.Second

// errStandby marks a connect attempt abandoned because this instance lost
// the relay lease to a newer one (see SetStandby).
var errStandby = errors.New("standby: another instance owns the relay identity")

// SetStandby parks (true) or resumes (false) the relay connection. The hub
// allows ONE live session per agent identity (a second hello evicts the
// first), so when two fa-network instances overlap (Cloud Run keeps the old
// revision's instance alive after a deploy) both reconnect every 30s and
// evict each other forever. The instance that loses the lease calls
// SetStandby(true): the live socket is closed and no new dial happens until
// SetStandby(false).
func (d *DapClient) SetStandby(v bool) {
	if d.standby.Swap(v) == v {
		return
	}
	d.logf("dap: standby=%v", v)
	if !v {
		return
	}
	d.connMu.Lock()
	conn := d.conn
	d.connMu.Unlock()
	if conn != nil {
		_ = conn.Close(websocket.StatusGoingAway, "standby")
	}
}

// Standby reports whether the client is parked (tests, diagnostics).
func (d *DapClient) Standby() bool { return d.standby.Load() }

// parked sleeps one poll interval; it returns non-nil only when Run must
// stop (ctx cancelled); a closed client also stops it via isClosed.
func (d *DapClient) parked(ctx context.Context) error {
	select {
	case <-d.closed:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(standbyPoll):
	}
	return nil
}
