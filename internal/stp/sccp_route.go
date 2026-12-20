package stp

import (
	"errors"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// siSCCP is the MTP3 service indicator for SCCP.
const siSCCP = 3

// SCCPStats counts SCCP routing outcomes.
type SCCPStats struct {
	Routed, Malformed, Unroutable, Returned atomic.Uint64
	// GTTHit and GTTMiss count plain GT translations that did / did not find
	// a route (MAP-rule routing is counted separately by maprouter).
	GTTHit, GTTMiss atomic.Uint64
	// ToCongested counts messages forwarded toward a destination that is
	// currently marked congested (SCON).
	ToCongested atomic.Uint64
}

// routeSCCP handles one inbound DATA payload: decode, GTT, forward. On a
// routing failure it returns a UDTS/XUDTS to the originator when the sender
// asked for return-on-error. Malformed or unroutable traffic is counted and
// dropped; nothing here panics on bad input.
func (s *Server) routeSCCP(from *ASP, d *m3ua.ProtocolData) {
	s.syncRouting()
	if d.SI != siSCCP {
		s.Stats.Dropped.Add(1)
		return
	}
	m, err := sccp.Decode(d.Data)
	if err != nil {
		s.SCCP.Malformed.Add(1)
		return
	}
	if s.Sec != nil && !s.screen(d.OPC, m) {
		return
	}
	// Application-aware (TCAP/MAP key) routing takes precedence over GTT;
	// when no MAP rule applies the message falls through to GTT.
	var res *gtt.Result
	if s.MAP != nil {
		dec, merr := s.MAP.Route(m, d.OPC, s.Dest)
		switch {
		case merr != nil:
			err = merr
		case dec != nil:
			res = &gtt.Result{DPC: dec.DPC, Msg: dec.Msg, Rule: dec.Rule}
		}
	}
	if res == nil && err == nil {
		if s.GTT == nil {
			s.Stats.Dropped.Add(1)
			return
		}
		res, err = s.GTT.Route(m, s.Dest)
		if err != nil {
			s.SCCP.GTTMiss.Add(1)
		} else {
			s.SCCP.GTTHit.Add(1)
		}
	}
	if err != nil {
		s.SCCP.Unroutable.Add(1)
		var re *gtt.RouteError
		if errors.As(err, &re) {
			s.returnToSender(from, d, m, re.Cause)
		}
		return
	}
	if res.Local {
		s.Stats.Dropped.Add(1) // no local SCCP users yet
		return
	}
	onDrop := func() {
		s.SCCP.Unroutable.Add(1)
		s.returnToSender(from, d, m, sccp.CauseMTPFailure)
	}
	if err := s.forwardQ(from, res.DPC, d, res.Msg, onDrop); err != nil {
		s.SCCP.Unroutable.Add(1)
		s.returnToSender(from, d, m, sccp.CauseMTPFailure)
		return
	}
	s.SCCP.Routed.Add(1)
}

func (s *Server) returnToSender(from *ASP, d *m3ua.ProtocolData, m *sccp.Message, cause sccp.ReturnCause) {
	r := sccp.NewReturn(m, cause)
	if r == nil || from == nil {
		return
	}
	b, err := r.Marshal()
	if err != nil {
		return
	}
	snap := s.Store.Load()
	if snap == nil {
		return
	}
	back := &m3ua.ProtocolData{
		OPC: snap.Value.STP.PointCode, DPC: d.OPC,
		SI: siSCCP, NI: d.NI, MP: d.MP, SLS: d.SLS, Data: b,
	}
	if from.SendData(back) == nil {
		s.SCCP.Returned.Add(1)
	}
}

var (
	errNoActiveASP = errors.New("stp: no active ASP for destination")
	errLoop        = errors.New("stp: destination is the originating ASP")
)

// forward sends the translated message toward dpc through an active ASP of
// the peer configured for that point code.
func (s *Server) forward(from *ASP, dpc uint32, d *m3ua.ProtocolData, m *sccp.Message) error {
	return s.forwardQ(from, dpc, d, m, nil)
}

// forwardQ is forward with a callback run if the message is queued during
// AS-Pending and later dropped (T(r) expiry).
func (s *Server) forwardQ(from *ASP, dpc uint32, d *m3ua.ProtocolData, m *sccp.Message, onDrop func()) error {
	snap := s.Store.Load()
	if snap == nil {
		return errNoActiveASP
	}
	name, ok := snap.Value.STP.DestinationPeers[dpc]
	if !ok {
		return errNoActiveASP
	}
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	out := &m3ua.ProtocolData{OPC: d.OPC, DPC: dpc, SI: siSCCP, NI: d.NI, MP: d.MP, SLS: d.SLS, Data: b}
	if s.Dest.Congested(dpc) {
		s.SCCP.ToCongested.Add(1)
	}
	// The AS applies its traffic mode (override/loadshare/broadcast), SLS
	// selection with failover, hairpin protection and AS-Pending queueing.
	return s.as(name).Send(out, from, onDrop)
}
