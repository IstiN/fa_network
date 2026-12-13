package server

import "sort"

// Projection returns the device's currently projected rows across ALL
// networks — the server-truth a connector diffs against (a fresh
// in-memory projection after a restart would otherwise never receive
// the rows the daemon considers unchanged). Order is deterministic.
func (e *DeviceExposure) Projection(deviceID string) (agents []deviceAgentWire, sessions []deviceSessionWire) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st, ok := e.byDevice[deviceID]
	if !ok {
		return nil, nil
	}
	agents = make([]deviceAgentWire, 0, len(st.agents))
	for _, a := range st.agents {
		agents = append(agents, a)
	}
	sessions = make([]deviceSessionWire, 0, len(st.sessions))
	for _, s := range st.sessions {
		sessions = append(sessions, s)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	return agents, sessions
}

// SessionTitle returns the published session title of a device's
// session (” when the session or title is unknown) — the human label
// behind a device-session DM conversation.
func (e *DeviceExposure) SessionTitle(deviceID, sessionID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if st, ok := e.byDevice[deviceID]; ok {
		if ses, ok := st.sessions[sessionID]; ok {
			return ses.Title
		}
	}
	return ""
}
