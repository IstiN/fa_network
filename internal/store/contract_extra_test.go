package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/IstiN/fa_network/internal/model"
)

// contractDMInbox exercises the DM-inbox seam: baseline (no flood),
// per-user scoping, unread accrual and monotonic mark-read.
func contractDMInbox(t *testing.T, newStore func(t *testing.T) Store, ctx context.Context) {
	t.Run("dm inbox conversations baseline unread scope", func(t *testing.T) {
		s := newStore(t)
		defer s.Close(ctx)
		seed := func(ch, id string) {
			_, err := s.AppendEnvelope(ctx, &model.Envelope{
				ChannelID: ch, ID: id, SenderID: "user:u1", Payload: "sealed-" + id,
			})
			if err != nil {
				t.Fatalf("seed %s/%s: %v", ch, id, err)
			}
		}
		seed("dm:user:u1:agentA@devX", "d1")
		seed("dm:user:u1:agentA@devX", "d2")
		seed("dm:user:u2:agentB@devY", "e1")

		// First aggregate fetch baselines: pre-existing history is not
		// unread; u1 sees only their own conversation, u2 theirs.
		own, err := s.DMInboxEntries(ctx, "u1")
		if err != nil || len(own) != 1 {
			t.Fatalf("u1 dm entries: %v %+v", err, own)
		}
		if own[0].Channel.ID != "dm:user:u1:agentA@devX" || own[0].Channel.Name != "agentA" {
			t.Fatalf("dm row keys: %+v", own[0].Channel)
		}
		if own[0].UnreadCount != 0 || own[0].LastEnvelope == nil {
			t.Fatalf("baseline: unread=%d env=%+v", own[0].UnreadCount, own[0].LastEnvelope)
		}
		foreign, err := s.DMInboxEntries(ctx, "u2")
		if err != nil || len(foreign) != 1 || foreign[0].Channel.Name != "agentB" {
			t.Fatalf("u2 dm entries: %v %+v", err, foreign)
		}

		// New envelope → unread 1 for the owner only.
		seed("dm:user:u1:agentA@devX", "d3")
		own, err = s.DMInboxEntries(ctx, "u1")
		if err != nil || len(own) != 1 || own[0].UnreadCount != 1 {
			t.Fatalf("after d3: %v %+v", err, own)
		}
		other, err := s.DMInboxEntries(ctx, "u2")
		if err != nil || len(other) != 1 || other[0].UnreadCount != 0 {
			t.Fatalf("u2 must not see u1 traffic: %v %+v", err, other)
		}

		// MarkRead is monotonic and scope-true.
		if err := s.MarkRead(ctx, "u1", "dm:user:u1:agentA@devX", 3); err != nil {
			t.Fatalf("mark read: %v", err)
		}
		own, err = s.DMInboxEntries(ctx, "u1")
		if err != nil || own[0].UnreadCount != 0 {
			t.Fatalf("after mark read: %v %+v", err, own)
		}
	})
}

// contractDeviceEnrollKey exercises the enroll-idempotency lookup:
// account-scoped, empty keys never match, revoked rows never match.
func contractDeviceEnrollKey(t *testing.T, newStore func(t *testing.T) Store, ctx context.Context) {
	t.Run("device enroll key idempotency lookup", func(t *testing.T) {
		s := newStore(t)
		defer s.Close(ctx)
		now := time.Now()
		d := &model.Device{ID: "dev-k", UserID: "owner", Name: "web", TokenHash: []byte{9}, EnrollKey: "key-1", CreatedAt: now}
		if err := s.CreateDevice(ctx, d); err != nil {
			t.Fatalf("create: %v", err)
		}
		got, err := s.DeviceByEnrollKey(ctx, "owner", "key-1")
		if err != nil || got.ID != "dev-k" || got.EnrollKey != "key-1" {
			t.Fatalf("lookup: %v %+v", err, got)
		}
		// Account-scoped: another user's key never matches.
		if _, err := s.DeviceByEnrollKey(ctx, "someone-else", "key-1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("foreign key err = %v, want NotFound", err)
		}
		// Empty key never matches (a replay needs an explicit key).
		if _, err := s.DeviceByEnrollKey(ctx, "owner", ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("empty key err = %v, want NotFound", err)
		}
		// Revoked rows never match (a revoked device cannot be replayed
		// into existence).
		if err := s.RevokeDevice(ctx, "dev-k", now); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		if _, err := s.DeviceByEnrollKey(ctx, "owner", "key-1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("revoked key err = %v, want NotFound", err)
		}
	})
}
