package stp

import "github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"

// rcAllowed reports whether the message's Routing Context is permitted. It
// fails closed: when AllowedRCs is configured, a missing RC is rejected.
func (a *ASP) rcAllowed(m *m3ua.Message) bool {
	if len(a.cfg.AllowedRCs) == 0 {
		return true
	}
	rc, ok := m.U32(m3ua.TagRoutingContext)
	if !ok {
		return false
	}
	for _, v := range a.cfg.AllowedRCs {
		if v == rc {
			return true
		}
	}
	return false
}

func (a *ASP) handleData(m *m3ua.Message, st ASPState) {
	if m.Type != m3ua.TypeDATA {
		a.unexpected(m)
		return
	}
	if st != ASPActive {
		// Fail closed: traffic on a non-active ASP is dropped.
		a.cfg.Stats.Dropped.Add(1)
		_ = a.send(m3ua.NewERR(m3ua.ErrUnexpectedMessage))
		return
	}
	if !a.rcAllowed(m) {
		a.cfg.Stats.Dropped.Add(1)
		_ = a.send(m3ua.NewERR(m3ua.ErrInvalidRoutingCtx))
		return
	}
	d, err := m.ProtocolData()
	if err != nil {
		a.cfg.Stats.Malformed.Add(1)
		_ = a.send(m3ua.NewERR(m3ua.ErrInvalidParamValue))
		return
	}
	a.cfg.Stats.DataIn.Add(1)
	if a.cfg.OnData != nil {
		a.cfg.OnData(a, d)
	}
}

// pcAllowed screens an affected point code. Fail closed: without an AllowPC
// screen no peer-supplied point code is accepted.
func (a *ASP) pcAllowed(pc uint32) bool {
	return a.cfg.AllowPC != nil && a.cfg.AllowPC(pc)
}

func (a *ASP) handleSSNM(m *m3ua.Message, st ASPState) {
	if st == ASPDown {
		a.unexpected(m)
		return
	}
	pcs, err := m.AffectedPCs()
	if err != nil {
		a.cfg.Stats.Malformed.Add(1)
		_ = a.send(m3ua.NewERR(m3ua.ErrMissingParameter))
		return
	}
	if a.cfg.Dest == nil {
		return
	}
	rejected := false
	for _, p := range pcs {
		if !a.pcAllowed(p.PC) {
			a.cfg.Stats.Dropped.Add(1)
			rejected = true
			continue
		}
		ok := true
		changed := a.cfg.Dest.changes(m.Type, p.PC)
		switch m.Type {
		case m3ua.TypeDUNA:
			ok = a.cfg.Dest.Set(p.PC, DestUnavailable)
			a.cfg.Stats.DUNA.Add(1)
		case m3ua.TypeDAVA:
			ok = a.cfg.Dest.Set(p.PC, DestAvailable)
			a.cfg.Stats.DAVA.Add(1)
		case m3ua.TypeDUPU:
			ok = a.cfg.Dest.Set(p.PC, DestUserUnavailable)
		case m3ua.TypeDAUD:
			_ = a.send(m3ua.NewSSNM(a.cfg.Dest.AuditReply(p.PC), a.cfg.RoutingCtx, p))
		case m3ua.TypeSCON:
			ok = a.cfg.Dest.SetCongested(p.PC, true)
		default:
			a.unexpected(m)
			return
		}
		if !ok { // destination table full
			a.cfg.Stats.Dropped.Add(1)
			rejected = true
		} else if changed && a.cfg.OnSSNM != nil {
			a.cfg.OnSSNM(a, m.Type, p)
		}
	}
	if rejected {
		// One ERR per message regardless of how many PCs were refused.
		_ = a.send(m3ua.NewERR(m3ua.ErrInvalidParamValue))
	}
}
