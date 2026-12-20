package stp

import (
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
)

// screen applies the signaling screener to an inbound SCCP message and
// reports whether it may be routed. Dropped messages are counted by the
// engine per rule; the log line carries only masked identifiers.
func (s *Server) screen(opc uint32, m *sccp.Message) bool {
	snap := s.Store.Load()
	if snap == nil {
		s.Stats.Dropped.Add(1)
		return false
	}
	if err := s.Sec.Sync(snap.Version, &snap.Value.Security); err != nil {
		s.Log.Error("security policy rejected, keeping previous", "err", err)
	}
	v := s.Sec.Screen(opc, m)
	if v.Allow {
		return true
	}
	s.Stats.Dropped.Add(1)
	s.Log.Debug("signaling screening drop", "opc", opc, "rule", v.Rule,
		"calling_gt", security.MaskDigits(m.Calling.Digits), "called_gt", security.MaskDigits(m.Called.Digits))
	return false
}
