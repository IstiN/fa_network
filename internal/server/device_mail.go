package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/IstiN/fa_network/internal/model"
	"github.com/IstiN/fa_network/internal/store"
)

// Envelope v1 mail routing (machine-connector contract §3).
//
// Upstream (device → server): route by (network, channel, to), dedup by
// msgId (= envelope id, the at-least-once key on every hop), preserve
// per-sender order (one read pump per socket processes frames
// sequentially; the store stamps Seq under its own lock). The server
// never reads ciphertext (relay-only law) — every rejection below is
// STRUCTURAL (contract v1.1 §6): membership, channel existence, class
// write guard, exposed-sender check. Content ACL lives on the connector.
//
// Downstream (server → device): one mail frame per envelope for every
// live device socket whose user holds membership in the network — the
// connector muxes channel mail for its exposed agents plus DM (phase C).

// deviceMailErr is the structural-rejection frame (refId = the msgId).
func (s *Server) deviceMailErr(dc *deviceConn, msgID, code string) {
	s.deviceSend(dc, deviceFrame{V: 1, Kind: kindError, RefID: msgID,
		TS: s.cfg.Now().UTC().Format(time.RFC3339), Ciphertext: `{"code":"` + code + `"}`})
}

// mailTarget resolves the structural ACL for one upstream mail frame:
// the routable channel + canonical sender, or a rejection code (§6 —
// all structural: membership, channel existence, class guard, exposure).
func (s *Server) mailTarget(ctx context.Context, dc *deviceConn, f deviceFrame) (*model.Channel, string, string) {
	// Membership: the device speaks for its user — no membership row, no
	// route (not-member-network negative).
	member, err := s.st.Member(ctx, f.Network, dc.device.UserID)
	if err != nil {
		return nil, "", "not_a_member"
	}
	channel, err := s.deviceChannel(ctx, f.Network, f.Channel)
	if err != nil || channel.NetworkID != f.Network {
		return nil, "", "unknown_channel"
	}
	// Law 4: public channels are showcases — write for owners/admins.
	if channel.Public && !isManagerClass(member.Class) {
		return nil, "", "channel_read_only"
	}
	// Exposed-sender check: the connector may speak as its user or as an
	// agent it currently exposes (never-exposed from = structural reject).
	from := s.canonicalFrom(dc, f.From)
	if from == "" {
		return nil, "", "sender_not_exposed"
	}
	return channel, from, ""
}

// deviceMailRoute validates and relays one upstream mail frame.
func (s *Server) deviceMailRoute(ctx context.Context, dc *deviceConn, f deviceFrame) {
	// Shape: msgId (the dedup + fanet1 frameId), network, channel and
	// ciphertext are all required for channel mail (contract §3).
	if f.MsgID == "" || f.Network == "" || f.Channel == "" || f.Ciphertext == "" {
		s.deviceMailErr(dc, f.MsgID, "invalid_mail")
		return
	}
	if strings.HasPrefix(f.Channel, "dm:") {
		s.deviceDMRoute(ctx, dc, f)
		return
	}
	channel, from, code := s.mailTarget(ctx, dc, f)
	if code != "" {
		s.deviceMailErr(dc, f.MsgID, code)
		return
	}

	env := &model.Envelope{
		ID:        f.MsgID,
		ChannelID: channel.ID,
		SenderID:  from,
		Payload:   f.Ciphertext,
		CreatedAt: s.cfg.Now(),
	}
	stored, err := s.st.AppendEnvelope(ctx, env)
	if err != nil {
		s.deviceMailErr(dc, f.MsgID, "store_error")
		return
	}
	if !stored {
		// Duplicate msgId: the first copy is already live and will be
		// (re)delivered — at-least-once upstream of the ack. No error.
		return
	}
	// The store owns Seq: read the persisted row so the device fanout
	// carries the authoritative position (AppendEnvelope does not stamp
	// the caller's struct).
	if storedEnv, err := s.st.EnvelopeByID(ctx, channel.ID, env.ID); err == nil {
		env = storedEnv
	}
	s.relay.Outbound(ctx, env)
	s.relay.Mentions(ctx, channel.NetworkID, env)
	s.sessions.FanoutEnvelope(channel.NetworkID, model.EnvelopeWireOf(env))
	s.fanoutDeviceMail(channel.NetworkID, env)
}

// canonicalFrom resolves the wire `from` address against this device's
// exposure state: "user:<id>" (self) or an exposed agent address.
// Empty = rejected sender (not exposed / foreign address).
func (s *Server) canonicalFrom(dc *deviceConn, from string) string {
	if from == "user:"+dc.device.UserID {
		return dc.device.UserID
	}
	addr, ok := strings.CutPrefix(from, "agent:")
	if ok && s.deviceExposure.ExposedAgent(dc.device.ID, addr) {
		return addr
	}
	return ""
}

// fanoutDeviceMail enqueues one stored envelope to every live device
// socket whose user is a member of the network (the connector acks after
// its local write; unacked frames ride the per-device mailbox).
func (s *Server) fanoutDeviceMail(networkID string, env *model.Envelope) {
	frame := deviceFrame{
		V: 1, Kind: kindMail, MsgID: env.ID, Network: networkID,
		Channel: env.ChannelID, From: env.SenderID,
		TS: env.CreatedAt.UTC().Format(time.RFC3339), Seq: env.Seq,
		Ciphertext: env.Payload,
	}
	for _, dc := range s.deviceConns.OfUsers(s.memberUserIDs(networkID)) {
		s.pushMailFrame(dc.device.ID, dc, frame)
	}
}

// memberUserIDs lists the user ids holding membership rows in a network.
func (s *Server) memberUserIDs(networkID string) []string {
	members, err := s.st.Members(context.Background(), networkID)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.ID)
	}
	return ids
}

// deviceChannel resolves a mail target by id, falling back to name
// (contract §3: "group channel id"; names keep CLI/connector ergonomics).
func (s *Server) deviceChannel(ctx context.Context, networkID, idOrName string) (*model.Channel, error) {
	ch, err := s.st.Channel(ctx, idOrName)
	if err == nil {
		return ch, nil
	}
	if !store.IsNotFound(err) {
		return nil, err
	}
	return s.st.ChannelByName(ctx, networkID, idOrName)
}

// deviceMailbox holds a device's unacked mail for redelivery in seq
// order (contract AC5: kill upstream, send, restore — nothing lost).
// In-memory by design for now: durable mail already lives in the
// per-channel envelope store; this buffer only covers the redelivery
// window of a reconnecting connector on the same process.
type deviceMailbox struct {
	mu      sync.Mutex
	pending []deviceFrame
	// shed, when set, observes every oldest-frame drop (cap overflow):
	// identity metadata only — a silent shed is indistinguishable from
	// an acked frame in post-incident log forensics.
	shed func(deviceFrame)
}

// Enqueue holds one mail frame for (re)delivery.
func (m *deviceMailbox) Enqueue(f deviceFrame) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pending) >= deviceMailboxCap {
		dropped := m.pending[0]
		m.pending = m.pending[1:] // shed oldest under abuse
		if m.shed != nil {
			m.shed(dropped)
		}
	}
	m.pending = append(m.pending, f)
}

// Ack drops the frame whose msgId == refID (acked after local write)
// and returns it — the caller traces dm acks from the removed frame
// (channel-mail acks stay untraced: high-frequency, no forensic value).
func (m *deviceMailbox) Ack(refID string) (deviceFrame, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, f := range m.pending {
		if f.MsgID == refID {
			m.pending = append(m.pending[:i], m.pending[i+1:]...)
			return f, true
		}
	}
	return deviceFrame{}, false
}

// Redeliver returns unacked mail in seq order (older first).
func (m *deviceMailbox) Redeliver() []deviceFrame {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]deviceFrame, len(m.pending))
	copy(out, m.pending)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Seq < out[j-1].Seq; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// deviceMailboxes is the per-device mailbox set.
type deviceMailboxes struct {
	mu   sync.Mutex
	byID map[string]*deviceMailbox
}

func newDeviceMailboxes() *deviceMailboxes {
	return &deviceMailboxes{byID: map[string]*deviceMailbox{}}
}

// Drop forgets a device's mailbox (revocation).
func (m *deviceMailboxes) Drop(deviceID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.byID, deviceID)
}

func (m *deviceMailboxes) of(deviceID string) *deviceMailbox {
	m.mu.Lock()
	defer m.mu.Unlock()
	box, ok := m.byID[deviceID]
	if !ok {
		box = &deviceMailbox{}
		box.shed = func(dropped deviceFrame) {
			dmTrace("dm-shed", dropped.MsgID, "dev", deviceID, "from", dropped.From)
		}
		m.byID[deviceID] = box
	}
	return box
}
