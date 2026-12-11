// Package store defines the fa_network persistence contract and its
// implementations. The relay-only invariant holds at this boundary too:
// payloads are stored as opaque ciphertext and never inspected.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/IstiN/fa_network/internal/model"
)

// ErrNotFound is returned for every missing-entity lookup (generic 404,
// no existence oracle).
var ErrNotFound = errors.New("not found")

// ErrConflict signals a unique-violation (e.g. network name taken).
var ErrConflict = errors.New("conflict")

// Networks persists networks and their join-secret hashes.
type Networks interface {
	CreateNetwork(ctx context.Context, n *model.Network) error
	Network(ctx context.Context, id string) (*model.Network, error)
	NetworkByName(ctx context.Context, name string) (*model.Network, error)
	UpdateNetwork(ctx context.Context, n *model.Network) error
	DeleteNetwork(ctx context.Context, id string) error
	// InactiveNetworks lists networks with no member-session activity
	// since cutoff (retention sweeper input).
	InactiveNetworks(ctx context.Context, cutoff time.Time) ([]string, error)
	AllNetworks(ctx context.Context) ([]*model.Network, error)
	// PublicNetworks lists opt-in catalog entries keyset-paginated by
	// (createdAt, id): rows strictly after (after, afterID), oldest
	// first. Zero after = first page. Callers pass limit+1 to detect
	// a next page.
	PublicNetworks(ctx context.Context, after time.Time, afterID string, limit int) ([]*model.Network, error)
	// MemberCount reports how many members a network has (catalog stat).
	MemberCount(ctx context.Context, networkID string) (int, error)
	// PersonalNetwork returns the user's auto-provisioned personal
	// network (ErrNotFound when none exists yet — first device enroll
	// or first login to the network surface).
	PersonalNetwork(ctx context.Context, userID string) (*model.Network, error)
}

// Devices persists enrolled connector hosts (machines) of a user
// (machine-connector contract §1). The device token is stored only as
// its sha256 hash — the raw bearer is returned once at enroll.
type Devices interface {
	CreateDevice(ctx context.Context, d *model.Device) error
	Device(ctx context.Context, deviceID string) (*model.Device, error)
	// DeviceByTokenHash resolves a device by sha256(deviceToken) — the
	// auth path for device-scoped WS tickets and REST. Revoked devices
	// resolve to ErrNotFound (revocation == deletion for auth).
	DeviceByTokenHash(ctx context.Context, hash []byte) (*model.Device, error)
	// DeviceByEnrollKey resolves the enroll-idempotency lookup: the
	// account's non-revoked device that was created with this client
	// key. Empty keys and unknown keys are ErrNotFound.
	DeviceByEnrollKey(ctx context.Context, userID, key string) (*model.Device, error)
	DevicesOfUser(ctx context.Context, userID string) ([]*model.Device, error)
	// RenameDevice sets the account-scoped friendly display name
	// (owner UX; '' clears). ErrNotFound when the device is unknown,
	// revoked, or not owned by userID — a foreign id is invisible.
	RenameDevice(ctx context.Context, userID, deviceID, name string) error
	// RevokeDevice stamps revocation: live sockets are kicked and
	// future ticket mints/redeems rejected.
	RevokeDevice(ctx context.Context, deviceID string, at time.Time) error
}

// Members persists per-network member identities.
type Members interface {
	UpsertMember(ctx context.Context, m *model.Member) error
	Member(ctx context.Context, networkID, memberID string) (*model.Member, error)
	Members(ctx context.Context, networkID string) ([]*model.Member, error)
	MemberByName(ctx context.Context, networkID, displayName string) (*model.Member, error)
	UpdateMemberPresence(ctx context.Context, networkID, memberID, presence string) error
	DeleteMember(ctx context.Context, networkID, memberID string) error
	// AccountNetworks lists every network the user has a membership row
	// in (any class — owner/admin/member/guest/agent rows alike, private
	// and public networks), newest network first, id DESC as the stable
	// tie-break (GET /api/networks/mine).
	AccountNetworks(ctx context.Context, userID string) ([]*model.AccountNetwork, error)
}

// Channels persists channel metadata (retentionDays included).
type Channels interface {
	CreateChannel(ctx context.Context, c *model.Channel) error
	Channel(ctx context.Context, id string) (*model.Channel, error)
	ChannelByName(ctx context.Context, networkID, name string) (*model.Channel, error)
	Channels(ctx context.Context, networkID string) ([]*model.Channel, error)
	UpdateChannel(ctx context.Context, c *model.Channel) error
	DeleteChannel(ctx context.Context, id string) error
	// ChannelsWithRetention lists channels having a retentionDays value
	// (envelope expiry sweep input).
	ChannelsWithRetention(ctx context.Context) ([]*model.Channel, error)
}

// Envelopes persists opaque ciphertext envelopes with id-dedup per channel.
type Envelopes interface {
	// AppendEnvelope stores e unless (channel, id) already exists
	// (at-least-once dedup); returns stored=true when newly written.
	AppendEnvelope(ctx context.Context, e *model.Envelope) (bool, error)
	// Envelopes returns one history page in chat order: no cursor = the
	// LATEST page, a cursor = the page strictly older than it. Items are
	// ascending within the page; NextCursor points to older messages.
	Envelopes(ctx context.Context, channelID, before string, limit int) (*model.Page[model.Envelope], error)
	// EnvelopeByID resolves one stored envelope (ErrNotFound when the id
	// is unknown in the channel — read cursors reject foreign ids).
	EnvelopeByID(ctx context.Context, channelID, id string) (*model.Envelope, error)
	DeleteEnvelopesBefore(ctx context.Context, channelID string, cutoff time.Time) (int64, error)
	DeleteEnvelopes(ctx context.Context, channelID string) error
	// ChannelBytes is the per-channel stored-byte guard (abuse cap).
	ChannelBytes(ctx context.Context, channelID string) (int64, error)
}

// ReadState persists per-USER channel read cursors (cross-device unread:
// the position belongs to the account, not a device). Positions are the
// envelope Seq — monotonic inside a channel, never moved backwards.
type ReadState interface {
	// ReadCursor returns the user's stored position (0 = never read).
	ReadCursor(ctx context.Context, userID, channelID string) (int64, error)
	// MarkRead advances the cursor to seq, clamped to the channel's
	// current max and never backwards.
	MarkRead(ctx context.Context, userID, channelID string, seq int64) error
	// BaselineRead materializes the cursor at the channel's current max
	// when the user has no row yet (unread-0 history on first aggregate
	// fetch); a no-op when a row exists. Returns the effective cursor.
	BaselineRead(ctx context.Context, userID, channelID string) (int64, error)
	// ChannelMaxSeq is the channel's newest envelope Seq (0 when empty).
	ChannelMaxSeq(ctx context.Context, channelID string) (int64, error)
}

// Inbox aggregates the caller's channel conversations across EVERY
// network they hold a membership row in (account-scoped like
// AccountNetworks). Payloads stay opaque — the server counts rows, it
// never reads content.
type Inbox interface {
	// InboxEntries returns every channel conversation (capped at
	// inboxMaxEntries) with the newest envelope and the per-user unread
	// count; order is assembly-defined (the handler sorts and paginates).
	InboxEntries(ctx context.Context, userID string) ([]*model.InboxEntry, error)
	// DMInboxEntries returns the caller's DM conversations — virtual
	// channels `dm:user:<uid>:<agent>@<device>` — with the newest
	// envelope and per-user unread count. Channel.Name carries the
	// agent id, Channel.ID the full dm channel id; Channel.NetworkID is
	// empty (DMs are not network rows). Same first-touch baseline as
	// InboxEntries: no row yet → cursor at the conversation's max, so
	// counts are final (no historical unread flood).
	DMInboxEntries(ctx context.Context, userID string) ([]*model.InboxEntry, error)
}

// Sessions persists browser session tokens (activity = retention clock).
type Sessions interface {
	CreateSession(ctx context.Context, s *model.Session) error
	Session(ctx context.Context, token string) (*model.Session, error)
	TouchSession(ctx context.Context, token string, at time.Time) error
	DeleteSession(ctx context.Context, token string) error
	DeleteSessionsOfMember(ctx context.Context, networkID, memberID string) error
	// SessionsOfNetwork lists active sessions (fan-out and drain).
	SessionsOfNetwork(ctx context.Context, networkID string) ([]*model.Session, error)
	DeleteSessionsOfNetwork(ctx context.Context, networkID string) error
}

// Wakeups persists wake-up webhook registrations and the dispatch log.
type Wakeups interface {
	UpsertWakeup(ctx context.Context, w *model.WakeupRegistration) error
	Wakeup(ctx context.Context, networkID, agentID string) (*model.WakeupRegistration, error)
	DeleteWakeup(ctx context.Context, networkID, agentID string) error
	LogDispatch(ctx context.Context, networkID string, d *model.WakeupDispatch) error
	Dispatches(ctx context.Context, networkID, cursor string, limit int) (*model.Page[model.WakeupDispatch], error)
}

// AgentDrops persists PER-NETWORK roster exclusions for pure dap hub
// agents: a manager hides an agent only in their own network, never in
// other tenants' rosters (cross-tenant isolation).
type AgentDrops interface {
	DropAgent(ctx context.Context, networkID, agentID string) error
	// DroppedAgents returns networkID -> dropped agentIDs (relay startup).
	DroppedAgents(ctx context.Context) (map[string][]string, error)
}

// AgentOwnership records which network enrolled an agent name. It gates
// secret rotation (re-enroll) and hub-admin eviction: only the owning
// network may perform either.
type AgentOwnership interface {
	// ClaimAgentOwner reserves agentName for networkID (first-come).
	// Re-claiming by the same network is a no-op; another network gets
	// ErrConflict.
	ClaimAgentOwner(ctx context.Context, networkID, agentName string) error
	// AgentOwner returns the owning networkID (ErrNotFound = unowned,
	// e.g. agents enrolled directly on the hub or before this registry).
	AgentOwner(ctx context.Context, agentName string) (string, error)
	// NetworkAgentNames returns the agent names this network enrolled —
	// the roster/presence projection set (review #16: hub agents are
	// visible only inside the network that owns them).
	NetworkAgentNames(ctx context.Context, networkID string) ([]string, error)
}

// Store composes every persistence facet. One handle per process.
type Store interface {
	Networks
	Members
	Channels
	Envelopes
	ReadState
	Inbox
	Sessions
	Wakeups
	AgentDrops
	AgentOwnership
	Devices
	// TouchActivity stamps network session activity (retention clock).
	TouchActivity(ctx context.Context, networkID string, at time.Time) error
	// DeleteNetworkData wipes a whole network (retention cleanup).
	DeleteNetworkData(ctx context.Context, networkID string) error
	// Close releases resources.
	Close(ctx context.Context) error
}

// IsNotFold reports whether err is or wraps ErrNotFound.
func IsNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

// IsConflict reports whether err is or wraps ErrConflict.
func IsConflict(err error) bool { return errors.Is(err, ErrConflict) }

func notFound(what, id string) error {
	return fmt.Errorf("%s %q: %w", what, id, ErrNotFound)
}
