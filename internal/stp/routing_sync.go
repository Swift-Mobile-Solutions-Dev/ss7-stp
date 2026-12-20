package stp

import (
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
)

// EnableRouting installs the MAP router and GTT engine from the current
// config snapshot and makes both follow later snapshots (hot reload). It must
// be called before Serve.
func (s *Server) EnableRouting() error {
	snap := s.Store.Load()
	if snap == nil {
		return errNoConfig
	}
	sec := &snap.Value.STP
	mt, err := sec.MAPTable()
	if err != nil {
		return err
	}
	gt, err := sec.GTTTable()
	if err != nil {
		return err
	}
	s.MAP = maprouter.New(mt, maprouter.NewTracker(sec.MAP.MaxTransactions, sec.MAP.TransactionTTL, nil))
	s.GTT = gtt.NewEngine()
	s.GTT.Reload(gt)
	s.routeVer.Store(snap.Version)
	s.hot.Store(true)
	return nil
}

// syncRouting swaps in the MAP and GTT tables of a newer config snapshot. The
// common case (no change) is two atomic loads. An invalid table keeps the
// previous one in service. In-flight TCAP transactions are preserved.
func (s *Server) syncRouting() {
	if !s.hot.Load() {
		return
	}
	snap := s.Store.Load()
	if snap == nil || snap.Version == s.routeVer.Load() {
		return
	}
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if snap.Version == s.routeVer.Load() {
		return
	}
	sec := &snap.Value.STP
	mt, merr := sec.MAPTable()
	gt, gerr := sec.GTTTable()
	if merr != nil || gerr != nil {
		s.Log.Error("routing tables rejected, keeping previous", "map_err", merr, "gtt_err", gerr)
	} else {
		s.MAP.Reload(mt)
		s.GTT.Reload(gt)
		s.Log.Info("routing tables reloaded", "version", snap.Version)
	}
	s.routeVer.Store(snap.Version)
}
