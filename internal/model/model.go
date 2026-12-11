// Package model holds the fa_network domain types shared by the HTTP/WS
// surface, the stores, and the dap hub client. Everything here is
// relay-only: message payloads are opaque ciphertext, never plaintext.
package model

import "time"

// Identity classes carried by session tokens (two-class access ruling).
const (
	ClassOwner  = "owner"
	ClassAdmin  = "admin"
	ClassMember = "member"
	ClassGuest  = "guest"
	ClassAgent  = "agent"
)

// Presence states for members and agents.
const (
	PresenceLive    = "live"
	PresenceBusy    = "busy"
	PresenceOffline = "offline"
)

// Identity is the authenticated principal attached to a request.
type Identity struct {
	ID          string
	Class       string
	DisplayName string
	// AuthName is the locked auth-service name for authed joiners.
	AuthName string
	// NetworkID scopes member-scoped identities to one network.
	NetworkID string
}

// Network kinds. Empty kind = a classic join-by-password network;
// personal networks are auto-provisioned per user (machine-connector
// contract §2) and never use join passwords.
const (
	NetworkShared   = "shared"
	NetworkPersonal = "personal"
)

// Network is a joinable group of channels and members.
type Network struct {
	ID             string
	Name           string
	OwnerID        string
	Admins         []string
	PublicChannels []string
	// Public lists the network in the discovery catalog (opt-in
	// metadata; listing never relaxes the join password).
	Public bool
	// Kind is "" (legacy shared) or "personal" (auto-provisioned,
	// owner-exclusive; join-by-password does not apply).
	Kind      string
	CreatedAt time.Time
	// PasswordHash is scrypt(salt, password), never returned by the API.
	PasswordHash []byte
	PasswordSalt []byte
}

// Member is one identity enrolled in a network.
type Member struct {
	ID          string
	NetworkID   string
	Class       string
	DisplayName string
	Presence    string
	// Access is computed at roster assembly time (never persisted).
	Access *AccessWire
}

// AccountNetwork is one row of an authenticated account's network list:
// the network itself plus the caller's membership class in it (every
// membership row, private and public networks alike).
type AccountNetwork struct {
	Network     *Network
	MemberClass string
}

// InboxEntry is one channel conversation of the aggregate inbox: the
// channel, its newest envelope (nil when empty — previews decrypt
// client-side, the payload stays opaque), and the per-user unread count
// (envelopes with Seq beyond the user's read cursor).
type InboxEntry struct {
	Channel      *Channel
	LastEnvelope *Envelope
	UnreadCount  int
}

// Channel is a dap channel mirrored by the relay.
type Channel struct {
	ID            string
	NetworkID     string
	Name          string
	Public        bool
	ACL           []string
	RetentionDays *int
}

// Envelope is an opaque E2E ciphertext message (relay-only invariant).
type Envelope struct {
	ID        string
	ChannelID string
	SenderID  string
	// SenderKey is the sender's X25519 pubkey (base64) when known — public
	// directory material (dap whois), never message content (law #1).
	SenderKey string
	// SenderName is the enrolled hub display name of the sender when the
	// relay knows it (presence cache) — a roster-ish render hint (issue #2),
	// never message content.
	SenderName string
	Payload    string
	Mentions   []string
	CreatedAt  time.Time
	// Seq is the store's monotonic position inside the channel
	// (relay-internal: read cursors and unread counts order by it; never
	// part of any wire response).
	Seq int64
}

// Device is one enrolled connector host (machine) of a user
// (machine-connector contract §1). TokenHash is sha256(deviceToken):
// the token itself is returned once at enroll and never stored —
// credential hygiene matches the relay-only posture.
type Device struct {
	ID           string
	UserID       string
	Name         string
	Platform     string // client-declared host platform ('' unknown)
	FriendlyName string // owner-set display name ('' = unset)
	TokenHash    []byte
	// EnrollKey is the client-supplied idempotency key of the enroll
	// call ('' when not provided) — replaying the same key returns the
	// SAME device instead of enrolling a duplicate.
	EnrollKey string
	CreatedAt time.Time
	RevokedAt *time.Time
}

// Session is a browser session token issued by join (memory only, E7).
type Session struct {
	Token     string
	NetworkID string
	MemberID  string
	CreatedAt time.Time
	LastSeen  time.Time
}

// WakeupRegistration is the webhook contract for offline wake-ups.
// The dispatch payload is identity-only — never message content (law #3).
type WakeupRegistration struct {
	NetworkID       string
	AgentID         string
	URL             string
	SecretHash      []byte
	DebounceSeconds int
	WakeType        string // '' | desktop | push | extension (payload type hint)
	CreatedAt       time.Time
}

// WakeupDispatch is one audit-trail entry of a wake-up dispatch.
type WakeupDispatch struct {
	AgentID string
	At      time.Time
	Outcome string
	Note    string
}

// Wakeup outcomes for the dispatch log.
const (
	OutcomeDelivered     = "delivered"
	OutcomeTargetDown    = "target_down"
	OutcomeSkippedOnline = "skipped_online"
	OutcomeBackoff       = "backoff"
)
