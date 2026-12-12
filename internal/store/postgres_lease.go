package store

import (
	"context"
	"time"
)

// pgLeaseSchema holds the single-row relay lease. The dap hub allows one
// live session per relay identity, so exactly one fa-network instance may
// hold the hub connection at a time (see hub.DapClient.SetStandby).
const pgLeaseSchema = `
CREATE TABLE IF NOT EXISTS relay_lease (
  id INT PRIMARY KEY,
  holder TEXT NOT NULL,
  boot_ms BIGINT NOT NULL,
  beat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

// ClaimRelayLease claims or renews the relay lease for holder. The NEWEST
// boot wins: a freshly deployed instance (larger bootMs) takes the lease
// from an older one that Cloud Run has not yet reaped; an older instance can
// only (re)take it when the current holder stopped heartbeating for ttl.
// It reports whether holder owns the lease after the call.
func (p *PGStore) ClaimRelayLease(ctx context.Context, holder string, bootMs int64, ttl time.Duration) (bool, error) {
	res, err := p.db.ExecContext(ctx, `
INSERT INTO relay_lease (id, holder, boot_ms, beat_at)
VALUES (1, $1, $2, now())
ON CONFLICT (id) DO UPDATE
  SET holder = EXCLUDED.holder, boot_ms = EXCLUDED.boot_ms, beat_at = now()
  WHERE relay_lease.holder = EXCLUDED.holder
     OR relay_lease.boot_ms < EXCLUDED.boot_ms
     OR relay_lease.beat_at < now() - make_interval(secs => $3::float8)`,
		holder, bootMs, ttl.Seconds())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
