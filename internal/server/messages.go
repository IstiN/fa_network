package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/IstiN/fa_network/internal/model"
)

const maxEnvelopePayloadBytes = 256 << 10

type envelopeInput struct {
	ID        string   `json:"id"`
	Payload   string   `json:"payload"`
	SenderKey string   `json:"senderKey,omitempty"`
	Mentions  []string `json:"mentions,omitempty"`
}

// getMessages implements GET /api/channels/{id}/messages — opaque envelope
// history (AC-B4: payloads are ciphertext, this server never decrypts).
// A public channel of a public network is also readable with NO token
// (showcase browsing); every other anonymous case is the generic 404 so
// no channel existence or class leaks (E1).
func (s *Server) getMessages(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.PathValue("channelId"), "dm:") {
		s.serveDMMessages(w, r, r.PathValue("channelId"))
		return
	}
	channel := s.loadChannel(w, r)
	if channel == nil {
		return
	}
	if bearerToken(r) == "" {
		s.serveShowcaseMessages(w, r, channel)
		return
	}
	if s.resolveIdentity(w, r, channel.NetworkID) == nil {
		return
	}
	s.writeEnvelopePage(w, r, channel)
}

// writeEnvelopePage renders one history page of envelope wires. The
// cursor is a numeric seq keyset: a malformed cursor restarts at the
// latest page (a 404 class of one, eliminated — clients that reset on
// 404 keep working; gap cursors after retention always resolve).
func (s *Server) writeEnvelopePage(w http.ResponseWriter, r *http.Request, channel *model.Channel) {
	limit := queryInt(r, "limit", 50)
	if limit > 200 {
		limit = 200
	}
	cursor := r.URL.Query().Get("cursor")
	if _, err := strconv.ParseInt(cursor, 10, 64); cursor != "" && err != nil {
		cursor = ""
	}
	page, err := s.st.Envelopes(r.Context(), channel.ID, cursor, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "store error")
		return
	}
	items := make([]model.EnvelopeWire, 0, len(page.Items))
	for _, e := range page.Items {
		items = append(items, model.EnvelopeWireOf(&e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "nextCursor": page.NextCursor})
}

// serveShowcaseMessages answers anonymous reads of public showcase
// channels. Anything that is not (public channel && public network) gets
// the generic 404 — indistinguishable from a nonexistent channel (E1).
func (s *Server) serveShowcaseMessages(w http.ResponseWriter, r *http.Request, channel *model.Channel) {
	ip := strings.Split(r.RemoteAddr, ":")[0]
	if !s.limiter.Allow("showcase:"+ip, catalogRateMax, catalogRateWindow) {
		writeErrorRetry(w, http.StatusTooManyRequests, CodeThrottled, "slow down", 60)
		return
	}
	if !channel.Public || !s.networkIsPublic(r, channel.NetworkID) {
		writeError(w, http.StatusNotFound, CodeNotFound, "unknown channel")
		return
	}
	s.writeEnvelopePage(w, r, channel)
}

// networkIsPublic reports whether the network opted into the public
// catalog (and therefore into anonymous showcase reads).
func (s *Server) networkIsPublic(r *http.Request, networkID string) bool {
	network, err := s.st.Network(r.Context(), networkID)
	return err == nil && network.Public
}

// sendMessage implements POST — relay-accept with public-channel write
// guard (AC-B5: non-owner write into a public channel → 403
// channel_read_only). The payload is never parsed; @tag addressing rides
// in `mentions` as agent ids (identity metadata, never content).
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request) {
	channel := s.loadChannel(w, r)
	if channel == nil {
		return
	}
	idn := s.resolveIdentity(w, r, channel.NetworkID)
	if idn == nil {
		return
	}
	var req envelopeInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validEnvelopeInput(&req) {
		writeError(w, http.StatusBadRequest, CodeInvalidCreds, "invalid envelope")
		return
	}
	if channel.Public && !isManagerClass(idn.class()) {
		writeError(w, http.StatusForbidden, CodeChannelReadOnly, "public channel is read-only for non-owners")
		return
	}
	if !s.sendAllowed(w, r, idn, channel.ID) {
		return
	}
	env := newEnvelope(req, channel, idn, s.cfg.Now())
	stored, err := s.st.AppendEnvelope(r.Context(), env)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "store error")
		return
	}
	if stored {
		// The id is the at-least-once dedup key on every hop (AC-B7): a
		// retried send (same id) relays nothing — the first copy is live.
		s.relay.Outbound(r.Context(), env)
		s.relay.Mentions(r.Context(), channel.NetworkID, env)
		s.sessions.FanoutEnvelope(channel.NetworkID, model.EnvelopeWireOf(env))
		s.fanoutDeviceMail(channel.NetworkID, env)
	}
	if !stored {
		// id-dedup: a retry (same msgId) relayed nothing — trace so the
		// line shows the duplicate was seen and counted (dm only).
		traceDM("dm-dup", env)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusAccepted, model.EnvelopeWireOf(env))
}

// newEnvelope stamps the wire input into a stored envelope. DM sends
// are traced identity-only (never ciphertext): pairs with the relay's
// dm-in trace so a lost-DM report decides which hop dropped it
// (dm-send seen + no device-mail = server bug; dm-send absent = the
// send never reached the server).
func newEnvelope(req envelopeInput, channel *model.Channel, idn *identity, now time.Time) *model.Envelope {
	if strings.HasPrefix(channel.ID, "dm:") {
		dmTrace("dm-send", req.ID, "ch", channel.ID, "from", idn.member.ID)
	}
	return &model.Envelope{
		ID:        req.ID,
		ChannelID: channel.ID,
		SenderID:  idn.member.ID,
		SenderKey: req.SenderKey,
		Payload:   req.Payload,
		Mentions:  model.DedupeMentions(req.Mentions),
		CreatedAt: now,
	}
}

// traceDM emits one dm-trace line for dm channels only — a no-op for
// channel mail, whose ack/dup volume carries no forensic value.
func traceDM(ev string, env *model.Envelope) {
	if strings.HasPrefix(env.ChannelID, "dm:") {
		dmTrace(ev, env.ID, "ch", env.ChannelID, "from", env.SenderID)
	}
}

// sendAllowed combines the member rate limit and the channel byte cap.
func (s *Server) sendAllowed(w http.ResponseWriter, r *http.Request, idn *identity, channelID string) bool {
	if !s.limiter.Allow("send|"+idn.member.ID, 20, time.Minute) {
		writeErrorRetry(w, http.StatusTooManyRequests, CodeThrottled, "sends throttled", 5)
		return false
	}
	over, err := s.overByteCap(r.Context(), channelID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "store error")
		return false
	}
	if over {
		writeErrorRetry(w, http.StatusTooManyRequests, CodeThrottled, "channel storage cap reached", 300)
		return false
	}
	return true
}

// overByteCap enforces the per-channel stored-byte abuse guard.
func (s *Server) overByteCap(ctx context.Context, channelID string) (bool, error) {
	total, err := s.st.ChannelBytes(ctx, channelID)
	if err != nil {
		return false, err
	}
	return total > s.cfg.ChannelBytesCap, nil
}

// validEnvelopeInput enforces the EnvelopeInput contract: non-empty id,
// base64 payload within the cap. The content itself stays opaque.
func validEnvelopeInput(req *envelopeInput) bool {
	if req.ID == "" || len(req.ID) > 64 {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(req.Payload)
	if err != nil || len(raw) > maxEnvelopePayloadBytes {
		return false
	}
	return validSenderKey(req.SenderKey)
}

// validSenderKey: optional X25519 pubkey (base64, 32 raw bytes). Pure
// directory metadata — the payload stays opaque.
func validSenderKey(key string) bool {
	if key == "" {
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(raw) <= 64
}

func queryInt(r *http.Request, key string, fallback int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
