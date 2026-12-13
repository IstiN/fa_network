package model

import (
	"strings"
	"time"
)

// API wire shapes — JSON field names follow docs/openapi.yaml exactly.

// ErrorWire is the RFC-style error envelope of the spec.
type ErrorWire struct {
	Error ErrorBody `json:"error"`
}

// ErrorBody carries the machine code and human message.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NetworkWire is the public Network projection (no password material).
type NetworkWire struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	OwnerID        string    `json:"ownerId"`
	Admins         []string  `json:"admins,omitempty"`
	PublicChannels []string  `json:"publicChannels"`
	Public         bool      `json:"public"`
	CreatedAt      time.Time `json:"createdAt"`
}

// NetworkWireOf projects a Network for the API.
func NetworkWireOf(n *Network) NetworkWire {
	return NetworkWire{
		ID:             n.ID,
		Name:           n.Name,
		OwnerID:        n.OwnerID,
		Admins:         n.Admins,
		PublicChannels: n.PublicChannels,
		Public:         n.Public,
		CreatedAt:      n.CreatedAt,
	}
}

// PublicNetworkWire is the discovery-catalog projection: no secrets,
// no membership material, no owner identity.
type PublicNetworkWire struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	PublicChannels int    `json:"publicChannels"`
	MemberCount    int    `json:"memberCount"`
}

// AccountNetworkWire is the authenticated account-discovery projection
// (GET /api/networks/mine): minimal network facts plus the caller's
// membership class. Never carries secrets, owner/admin identity, channel
// material, or session tokens.
type AccountNetworkWire struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Public      bool   `json:"public"`
	MemberClass string `json:"memberClass"`
}

// AccountNetworkWireOf projects an AccountNetwork for the API.
func AccountNetworkWireOf(an *AccountNetwork) AccountNetworkWire {
	return AccountNetworkWire{
		ID:          an.Network.ID,
		Name:        an.Network.Name,
		Public:      an.Network.Public,
		MemberClass: an.MemberClass,
	}
}

// MemberWire is the roster projection.
type MemberWire struct {
	ID          string `json:"id"`
	Class       string `json:"class"`
	DisplayName string `json:"displayName"`
	Presence    string `json:"presence"`
	// Access is the member's effective channel scope (additive; omitted
	// when it could not be computed).
	Access *AccessWire `json:"access,omitempty"`
}

// AccessWire describes roster scope: "network" = every channel of the
// network is readable/writable per channel ACLs (owner/admin always);
// "channels" = restricted, ChannelIDs lists the accessible channels
// (open ones plus those whose ACL names the member).
type AccessWire struct {
	Scope      string   `json:"scope"`
	ChannelIDs []string `json:"channelIds,omitempty"`
}

// MemberWireOf projects a Member for the API.
func MemberWireOf(m *Member) MemberWire {
	return MemberWire{
		ID:          m.ID,
		Class:       m.Class,
		DisplayName: m.DisplayName,
		Presence:    m.Presence,
		Access:      m.Access,
	}
}

// ChannelWire is the public Channel projection.
type ChannelWire struct {
	ID            string   `json:"id"`
	NetworkID     string   `json:"networkId"`
	Name          string   `json:"name"`
	Public        bool     `json:"public"`
	ACL           []string `json:"acl,omitempty"`
	RetentionDays *int     `json:"retentionDays,omitempty"`
}

// ChannelWireOf projects a Channel for the API.
func ChannelWireOf(c *Channel) ChannelWire {
	return ChannelWire{
		ID:            c.ID,
		NetworkID:     c.NetworkID,
		Name:          c.Name,
		Public:        c.Public,
		ACL:           c.ACL,
		RetentionDays: c.RetentionDays,
	}
}

// EnvelopeWire is the opaque envelope projection.
type EnvelopeWire struct {
	ID        string `json:"id"`
	ChannelID string `json:"channelId"`
	SenderID  string `json:"senderId"`
	// SenderKey: sender X25519 pubkey (base64), when known to the relay.
	SenderKey string `json:"senderKey,omitempty"`
	// SenderName: enrolled hub name of the sender, when known (issue #2).
	SenderName string    `json:"senderName,omitempty"`
	Payload    string    `json:"payload"`
	Mentions   []string  `json:"mentions,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// EnvelopeWireOf projects an Envelope for the API.
func EnvelopeWireOf(e *Envelope) EnvelopeWire {
	return EnvelopeWire{
		ID:         e.ID,
		ChannelID:  e.ChannelID,
		SenderID:   e.SenderID,
		SenderKey:  e.SenderKey,
		SenderName: e.SenderName,
		Payload:    e.Payload,
		Mentions:   e.Mentions,
		CreatedAt:  e.CreatedAt,
	}
}

// IdentityWire is the join-response identity projection.
type IdentityWire struct {
	ID          string `json:"id"`
	Class       string `json:"class"`
	DisplayName string `json:"displayName"`
	AuthName    string `json:"authName,omitempty"`
}

// AgentWire is the agent roster projection.
type AgentWire struct {
	AgentID          string `json:"agentId"`
	DisplayName      string `json:"displayName"`
	Presence         string `json:"presence"`
	WakeupRegistered bool   `json:"wakeupRegistered"`
	// LastSeen is the hub's last-activity time when the relay knows one
	// (roster render hint; zero/omitted otherwise).
	LastSeen *time.Time `json:"lastSeen,omitempty"`
}

// WakeupRegistrationWire hides the stored secret (never returned).
type WakeupRegistrationWire struct {
	URL             string    `json:"url"`
	DebounceSeconds int       `json:"debounceSeconds"`
	WakeType        string    `json:"wakeType,omitempty"` // desktop | push | extension
	CreatedAt       time.Time `json:"createdAt"`
}

// InboxItemWire is one conversation of the aggregate inbox: a channel
// (with unread + opaque last envelope for client-side preview decrypt)
// or a roster agent (presence-only, no unread). Sorted by lastActivity
// DESC with (kind, networkId, id) as the stable tie-break.
type InboxItemWire struct {
	Kind      string    `json:"kind"` // "channel" | "agent"
	NetworkID string    `json:"networkId"`
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	// LastActivity is RFC3339; null for empty channels and agents
	// without a hub lastSeen (agent rows with a DM conversation use the
	// newest DM envelope time).
	LastActivity *time.Time    `json:"lastActivity"`
	UnreadCount  *int          `json:"unreadCount,omitempty"` // channels and DM agents
	LastEnvelope *EnvelopeWire `json:"lastEnvelope,omitempty"` // channels and DM agents
	// DmChannelID is the conversation id to read-mark (PATCH
	// /api/channels/{id}/read); set on agent rows that have a DM
	// thread with the caller. Empty on plain channel rows and agents
	// without DM history.
	DmChannelID string `json:"dmChannelId,omitempty"`
	// DeviceID/DeviceName label the device behind an agent-row DM
	// conversation (the same agent may run on several machines): the
	// entry's device id and its owner-set friendly name (falling back
	// to the enroll host name). Empty on plain channel rows.
	DeviceID   string `json:"deviceId,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
	// Presence is the roster hint for agent entries ("" on channels).
	Presence string `json:"presence,omitempty"`
}

// InboxResponseWire is the GET /api/inbox envelope. NextCursor is the
// opaque continuation token (absent on the last page).
type InboxResponseWire struct {
	Items      []InboxItemWire `json:"items"`
	NextCursor string          `json:"nextCursor,omitempty"`
}

// WakeupDispatchWire is one dispatch-log entry.
type WakeupDispatchWire struct {
	AgentID string    `json:"agentId"`
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Note    string    `json:"note,omitempty"`
}

// JoinCredentialsWire carries the out-of-band join secret once, at create.
type JoinCredentialsWire struct {
	NetworkID string `json:"networkId"`
	Password  string `json:"password"`
}

// Page is a generic cursor page.
type Page[T any] struct {
	Items      []T
	NextCursor string
}

// DedupeMentions normalizes a mentions list: trim, drop empties, de-dupe.
func DedupeMentions(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, m := range in {
		if key := strings.TrimSpace(m); key != "" && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}
