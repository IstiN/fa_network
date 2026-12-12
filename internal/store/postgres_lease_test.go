package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// Opt-in like the contract leg: FA_NETWORK_TEST_PG_URL.
func TestRelayLeaseNewestBootWins(t *testing.T) {
	url := os.Getenv("FA_NETWORK_TEST_PG_URL")
	if url == "" {
		t.Skip("FA_NETWORK_TEST_PG_URL not set")
	}
	ctx := context.Background()
	s, err := NewPostgres(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close(ctx)
	if _, err := s.db.ExecContext(ctx, "DELETE FROM relay_lease"); err != nil {
		t.Fatal(err)
	}
	claim := func(h string, boot int64, ttl time.Duration) bool {
		ok, err := s.ClaimRelayLease(ctx, h, boot, ttl)
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		return ok
	}
	if !claim("old", 100, time.Minute) {
		t.Fatal("first claim wins")
	}
	if !claim("old", 100, time.Minute) {
		t.Fatal("holder renews")
	}
	if !claim("new", 200, time.Minute) {
		t.Fatal("newer boot takes over")
	}
	if claim("old", 100, time.Minute) {
		t.Fatal("older boot must not steal from a live newer holder")
	}
	time.Sleep(1100 * time.Millisecond)
	if !claim("old", 100, time.Second) {
		t.Fatal("older boot may reclaim once the holder is stale")
	}
}
