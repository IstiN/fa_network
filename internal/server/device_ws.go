package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/IstiN/fa_network/internal/model"
)

// Device WS protocol (machine-connector contract §3/§4): one upstream
// socket per device speaking envelope v1 frames. The server never
// inspects ciphertext — routing, dedup and delivery bookkeeping only
// (relay-only law).
const (
	// deviceHeartbeat bounds idle sockets; ~20s per contract §4.
	deviceHeartbeat = 20 * time.Second
	// deviceGhostAfter drops half-open sockets (two missed beats).
	deviceGhostAfter = 45 * time.Second
	// deviceWSFrameLimit bounds one device frame. The envelope contract
	// allows 256 KiB payloads (maxEnvelopePayloadBytes); base64 on the
	// wire expands them ~1.37x, so the DEFAULT coder/websocket read
	// limit (32768) rejected legal mail frames by killing the socket —
	// the 6db619e2 crash-loop ("message too big: read limited at
	// 32769 bytes", one dial per publish). 512 KiB covers the largest
	// legal frame with envelope-field slack and stays bounded.
	deviceWSFrameLimit = 512 << 10
	// deviceHelloTimeout bounds how long a socket may sit before hello.
	deviceHelloTimeout = 10 * time.Second
	// deviceMailboxCap bounds unacked mail held per device.
	deviceMailboxCap = 512
)

// deviceFrame is one envelope v1 wire frame (contract §3). msgId doubles
// as the fanet1 frameId inside ciphertext (contract v1.1 §3): the server
// redelivers frames byte-for-byte and never mints or rewrites msgIds.
type deviceFrame struct {
	V          int    `json:"v"`
	Kind       string `json:"kind"`
	MsgID      string `json:"msgId,omitempty"`
	RefID      string `json:"refId,omitempty"`
	Network    string `json:"network,omitempty"`
	Channel    string `json:"channel,omitempty"`
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	TS         string `json:"ts,omitempty"`
	Seq        int64  `json:"seq,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	// roster-only: public directory entries (names/presence/classes —
	// never message content), plaintext like the member-WS roster.
	Entries []model.MemberWire `json:"entries,omitempty"`
	// Machines: roster snapshot + presence-flip entries (contract §4/§5
	// — deviceId/name/friendlyName/machine presence + exposed
	// agents/sessions; same shape as the network machine roster).
	Devices []networkDeviceRosterWire `json:"devices,omitempty"`
	// presence-only (§5): agent states + exposed session leases riding
	// inside the machine presence frame.
	Agents   []deviceAgentWire   `json:"agents,omitempty"`
	Sessions []deviceSessionWire `json:"sessions,omitempty"`
	// hello-only fields
	DeviceID     string `json:"deviceId,omitempty"`
	RosterDigest string `json:"rosterDigest,omitempty"`
}

// device frame kinds (contract §3).
const (
	kindHello    = "hello"
	kindHelloOK  = "hello_ok"
	kindMail     = "mail"
	kindRoster   = "roster"
	kindAck      = "ack"
	kindWake     = "wake_hint"
	kindPing     = "ping"
	kindPong     = "pong"
	kindError    = "error"
	kindPresence = "presence"
)

// deviceConn is one live device socket.
// newConnID mints a short random publisher id for one device
// connection: retraction scoping compares it, never the device id.
func newConnID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type deviceConn struct {
	id        string // per-connection publisher id (retraction scoping)
	device    *model.Device
	send      chan deviceFrame
	done      chan struct{}
	closeConn func()
	mu        sync.Mutex
	lastPong  time.Time
	openedAt  time.Time
}

// markPong records inbound activity (any frame counts).
func (c *deviceConn) markPong(at time.Time) {
	c.mu.Lock()
	c.lastPong = at
	c.mu.Unlock()
}

// silentFor reports whether the socket missed its heartbeat window.
func (c *deviceConn) silentFor(at, after time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastPong.Before(after)
}

// DeviceRegistry tracks live device sockets — one upstream per device
// (contract §10). The ESTABLISHED socket wins: a duplicate dial is
// refused with close code 4001 (duplicate device connection) instead
// of evicting — N misbehaving clients can no longer ping-pong each
// other off the device. A client killed without a close frame leaves
// a zombie socket that the ping-ghost sweep removes within ~45s; the
// refused dialer retries after a backoff and then succeeds.
type DeviceRegistry struct {
	mu   sync.Mutex
	cons map[string]*deviceConn
}

// CloseDuplicateDevice is the WebSocket close code sent to a dial that
// arrives while the device's socket is already established.
const CloseDuplicateDevice = 4001

// NewDeviceRegistry returns an empty registry.
func NewDeviceRegistry() *DeviceRegistry {
	return &DeviceRegistry{cons: map[string]*deviceConn{}}
}

// Add registers conn for its device. If the device already has a live
// socket, the new conn is refused (the caller closes it with 4001);
// the established socket keeps the device.
func (r *DeviceRegistry) Add(conn *deviceConn) (refused bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.cons[conn.device.ID]; ok && old != conn {
		return true
	}
	r.cons[conn.device.ID] = conn
	return false
}

// Remove deregisters conn when it is still the live one.
func (r *DeviceRegistry) Remove(conn *deviceConn) {
	r.mu.Lock()
	if cur, ok := r.cons[conn.device.ID]; ok && cur == conn {
		delete(r.cons, conn.device.ID)
	}
	r.mu.Unlock()
}

// Online reports whether the device has a live socket.
func (r *DeviceRegistry) Online(deviceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.cons[deviceID]
	return ok
}

// OfUsers returns the live sockets of the given users (device mail
// fanout: one frame per member device per envelope).
func (r *DeviceRegistry) OfUsers(userIDs []string) []*deviceConn {
	want := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		want[id] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*deviceConn
	for _, conn := range r.cons {
		if want[conn.device.UserID] {
			out = append(out, conn)
		}
	}
	return out
}

// OfDevice returns the live socket of one device (nil when offline) —
// DM fanout targets the dm device directly.
func (r *DeviceRegistry) OfDevice(deviceID string) *deviceConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cons[deviceID]
}

// All returns every live device socket (sweeper broadcasts).
func (r *DeviceRegistry) All() []*deviceConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*deviceConn, 0, len(r.cons))
	for _, conn := range r.cons {
		out = append(out, conn)
	}
	return out
}

// Kick force-closes a device's socket (revocation path).
func (r *DeviceRegistry) Kick(deviceID string) {
	r.mu.Lock()
	conn, ok := r.cons[deviceID]
	delete(r.cons, deviceID)
	r.mu.Unlock()
	if ok {
		conn.closeConn()
	}
}

// serveDeviceWS runs the device protocol path of GET /ws after a
// device-scope ticket redeemed deviceToken. The token is re-resolved:
// a revocation between ticket mint and upgrade must fail closed.
func (s *Server) serveDeviceWS(w http.ResponseWriter, r *http.Request, deviceToken string) {
	device := s.deviceByToken(r.Context(), deviceToken)
	if device == nil {
		writeError(w, http.StatusUnauthorized, CodeUnauthorized, "invalid device token")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: s.corsOrigins})
	if err != nil {
		return
	}
	conn.SetReadLimit(deviceWSFrameLimit)
	dc := &deviceConn{
		id:        newConnID(),
		device:    device,
		send:      make(chan deviceFrame, 64),
		done:      make(chan struct{}),
		closeConn: func() { _ = conn.CloseNow() },
		openedAt:  s.cfg.Now(),
		lastPong:  time.Now(),
	}
	if s.deviceConns.Add(dc) {
		// Contract §10: the established socket keeps the device. Refuse
		// the duplicate with a dedicated close code so well-behaved
		// clients stop dialing (a zombie predecessor is swept by the
		// ping-ghost timeout; the refused dialer retries after a backoff).
		dmTrace("socket-close", "-", "dev", device.ID, "code", "4001", "reason", "duplicate-device-connection", "who", "server", "durMs", "0")
		_ = conn.Close(websocket.StatusCode(CloseDuplicateDevice), "duplicate device connection")
		return
	}
	box := s.deviceMail.of(device.ID)
	s.setMachineAndFanout(device, MachineOnline)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	writeDone := make(chan struct{})
	go s.deviceWriteLoop(ctx, conn, dc, box)

	if !s.deviceHandshake(ctx, conn, dc, box) {
		s.setMachineAndFanout(device, MachineOffline)
		dc.closeConn()
		<-writeDone
		return
	}
	readPumpErr := s.deviceReadPump(ctx, conn, dc, box)
	dc.closeConn()
	s.deviceConns.Remove(dc)
	s.traceSocketClose(dc, readPumpErr)
	// Machine-state inference on socket loss (§5): a clean close (the
	// connector sent a close frame) deregisters immediately; an abnormal
	// drop (network gone, process killed) opens the degraded grace
	// window — local agents keep working while it runs.
	if isCleanWSClose(readPumpErr) {
		s.setMachineAndFanout(device, MachineOffline)
	} else {
		s.setMachineAndFanout(device, MachineDegraded)
	}
	<-writeDone
}

// isCleanWSClose reports whether the socket ended with a close frame
// (intentional teardown) rather than a transport-level drop.
func isCleanWSClose(err error) bool {
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		return ce.Code == websocket.StatusNormalClosure || ce.Code == websocket.StatusGoingAway
	}
	return false
}

// deviceHandshake waits for hello, replies hello_ok + roster snapshot
// and redelivers unacked mail in seq order (contract §4).
func (s *Server) deviceHandshake(ctx context.Context, conn *websocket.Conn, dc *deviceConn, box *deviceMailbox) bool {
	deadline, cancel := context.WithTimeout(ctx, deviceHelloTimeout)
	defer cancel()
	for {
		_, raw, err := conn.Read(deadline)
		if err != nil {
			return false
		}
		var f deviceFrame
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		dc.markPong(s.cfg.Now())
		switch f.Kind {
		case kindPing:
			s.deviceSend(dc, deviceFrame{V: 1, Kind: kindPong, MsgID: newToken(), RefID: f.MsgID, TS: s.cfg.Now().UTC().Format(time.RFC3339)})
		case kindHello:
			s.deviceSend(dc, deviceFrame{V: 1, Kind: kindHelloOK, MsgID: newToken(), RefID: f.MsgID, TS: s.cfg.Now().UTC().Format(time.RFC3339)})
			s.deviceRosterSnapshot(dc)
			backlog := box.Redeliver()
			for _, mail := range backlog {
				s.deviceSend(dc, mail)
			}
			if len(backlog) > 0 {
				ids := make([]string, len(backlog))
				for i, mail := range backlog {
					ids[i] = mail.MsgID
				}
				dmTrace("dm-resume", ids[0], "dev", dc.device.ID, "n", strconv.Itoa(len(backlog)), "ids", strings.Join(ids, ","))
			}
			return true
		}
	}
}

// socketCloseFrame extracts the peer's close frame (status name +
// reason) from a coder/websocket read error — Read does not surface a
// matchable *websocket.CloseError, it strings the frame into the error.
var socketCloseFrame = regexp.MustCompile(`received close frame: status = (\w+) and reason = "([^"]*)"`)

// traceSocketClose logs the terminal read error in dm-trace shape.
// who=client when the peer ran the close handshake (its status/reason
// survive in the read error); who=upstream for abnormal drops (EOF,
// reset, our own CloseNow after a ghost verdict — nothing arrives).
// The ~5min iPhone close cadence resolves here: an upstream reap
// carries no close frame, a client-initiated teardown does.
func (s *Server) traceSocketClose(dc *deviceConn, err error) {
	dur := strconv.FormatInt(time.Since(dc.openedAt).Milliseconds(), 10)
	if err != nil && socketCloseFrame != nil {
		if m := socketCloseFrame.FindStringSubmatch(err.Error()); m != nil {
			dmTrace("socket-close", "-", "dev", dc.device.ID,
				"code", m[1], "reason", m[2], "who", "client", "durMs", dur)
			return
		}
	}
	dmTrace("socket-close", "-", "dev", dc.device.ID, "code", "-",
		"reason", errorText(err), "who", "upstream", "durMs", dur)
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// deviceRosterSnapshot pushes one roster frame per network of the
// device's user (personal networks first). Exposure filtering arrives
// with the roster-patch endpoint (contract §6, phase B).
func (s *Server) deviceRosterSnapshot(dc *deviceConn) {
	ctx := context.Background()
	networks, err := s.st.AccountNetworks(ctx, dc.device.UserID)
	if err != nil {
		return
	}
	for _, an := range networks {
		members, _ := s.st.Members(ctx, an.Network.ID)
		members = append(members, s.relay.hubAgentMembers(ctx, an.Network.ID, members)...)
		s.relay.decorateAccess(ctx, members)
		entries := make([]model.MemberWire, 0, len(members))
		for _, m := range members {
			entries = append(entries, model.MemberWireOf(m))
		}
		s.deviceSend(dc, deviceFrame{
			V: 1, Kind: kindRoster, MsgID: newToken(),
			Network: an.Network.ID, TS: s.cfg.Now().UTC().Format(time.RFC3339),
			Entries: entries,
			Devices: s.snapshotDeviceMachines(ctx, an.Network.ID),
		})
	}
}

// deviceWriteLoop pumps frames and the heartbeat; the ghost check drops
// half-open sockets (two missed beats).
func (s *Server) deviceWriteLoop(ctx context.Context, conn *websocket.Conn, dc *deviceConn, box *deviceMailbox) {
	defer close(dc.done)
	ticker := time.NewTicker(deviceHeartbeat)
	defer ticker.Stop()
	for {
		select {
		case f := <-dc.send:
			if err := s.deviceWrite(conn, f); err != nil {
				return
			}
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.deviceSendPing(conn, dc) {
				return
			}
		}
	}
}

// deviceSendPing emits a ping; true = the socket is a ghost.
func (s *Server) deviceSendPing(conn *websocket.Conn, dc *deviceConn) bool {
	if err := s.deviceWrite(conn, deviceFrame{V: 1, Kind: kindPing, MsgID: newToken()}); err != nil {
		return true
	}
	return dc.silentFor(time.Now(), time.Now().Add(-deviceGhostAfter))
}

// deviceWrite serializes one frame to the socket.
func (s *Server) deviceWrite(conn *websocket.Conn, f deviceFrame) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, raw)
}

// deviceSend queues a frame; a full buffer or closed socket must never
// block the routing path.
func (s *Server) deviceSend(dc *deviceConn, f deviceFrame) {
	select {
	case dc.send <- f:
	default:
	}
}

// pushMailFrame delivers one mail frame through the per-device
// mailbox: enqueued for the §4 resume push (ack removes), pushed when
// a live socket exists, enqueued-only while the device is offline (the
// DM-loss fix: offline addressees no longer depend on client-side
// sync). The log line carries identity metadata only — msgId/from/to
// and channel kind, never ciphertext (relay-only law).
func (s *Server) pushMailFrame(deviceID string, dc *deviceConn, f deviceFrame) {
	box := s.deviceMail.of(deviceID)
	box.Enqueue(f)
	if f.Kind == kindMail {
		if strings.HasPrefix(f.Channel, "dm:") {
			ev := "dm-box" // offline: queued for the resume push only
			if dc != nil {
				ev = "dm-push" // live socket: handed to the send pump now
			}
			dmTrace(ev, f.MsgID, "dev", deviceID, "from", f.From, "ch", f.Channel)
		} else {
			log.Printf("device-mail dev=%s msgId=%s from=%s kind=channel", deviceID, f.MsgID, f.From)
		}
	}
	if dc != nil {
		s.deviceSend(dc, f)
	}
}

// deviceReadPump routes inbound frames until disconnect, reporting the
// terminal read error (clean-close inference upstream).
func (s *Server) deviceReadPump(ctx context.Context, conn *websocket.Conn, dc *deviceConn, box *deviceMailbox) error {
	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var f deviceFrame
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		dc.markPong(s.cfg.Now())
		switch f.Kind {
		case kindPing:
			s.deviceSend(dc, deviceFrame{V: 1, Kind: kindPong, MsgID: newToken(), RefID: f.MsgID, TS: s.cfg.Now().UTC().Format(time.RFC3339)})
		case kindAck:
			if acked, ok := box.Ack(f.RefID); ok && strings.HasPrefix(acked.Channel, "dm:") {
				dmTrace("dm-ack", f.RefID, "dev", dc.device.ID, "ch", acked.Channel)
			}
		case kindMail:
			s.deviceMailRoute(ctx, dc, f)
		case kindPresence:
			traceRosterSessions("presence-apply", dc.device.ID, dc.id, f.Sessions)
			s.deviceExposure.ApplyPresence(dc.device.ID, dc.id, f.Agents, f.Sessions, s.cfg.Now())
			s.agentsFanout(dc.device)
		default:
			// hello outside handshake, unknown kinds: ignore (log-free
			// noise discipline; the connector retries with hello).
		}
	}
}
