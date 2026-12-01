package server

import (
	"log"
	"strings"
	"time"
)

// dmTrace emits one line of the owner-directed unified DM tracing
// format (2026-12-01: "не понимаем где проблема → обложиться логами
// везде"): the client-side connector daemon and the mobile app emit
// the same `[dm-trace] <ISO-ms UTC> hop=<hop> msgId=<id> k=v` shape,
// so `grep <msgId>` across connector.log, device log, and Cloud Run
// stdout reconstructs the whole delivery line. Identity metadata
// only — never ciphertext (relay-only law).
//
// Server events (hop=relay): dm-in, dm-send, dm-dup, dm-push, dm-box,
// dm-shed, dm-resume, dm-ack, socket-close.
func dmTrace(ev, msgID string, kv ...string) {
	var b strings.Builder
	b.WriteString("[dm-trace] ")
	b.WriteString(time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
	b.WriteString(" hop=relay msgId=")
	b.WriteString(msgID)
	b.WriteString(" ev=")
	b.WriteString(ev)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString(" ")
		b.WriteString(kv[i])
		b.WriteString("=")
		b.WriteString(kv[i+1])
	}
	log.Print(b.String())
}
