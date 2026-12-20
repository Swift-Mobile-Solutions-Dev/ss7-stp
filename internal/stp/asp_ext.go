package stp

import (
	"errors"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// Role returns the side of the association this endpoint plays.
func (a *ASP) Role() Role { return a.cfg.Role }

// Peer returns the configured peer name of the association.
func (a *ASP) Peer() string { return a.cfg.Name }

// TrafficMode returns the traffic mode negotiated by the last ASPAC (or the
// configured default before any).
func (a *ASP) TrafficMode() uint32 {
	if m := a.tm.Load(); m != 0 {
		return m
	}
	return a.cfg.TrafficMode
}

// ErrNotSG is returned when an SG-only message is requested in the ASP role.
var ErrNotSG = errors.New("stp: operation requires the SG role")

// Notify sends NTFY to the peer ASP (SG role only; RFC 4666 §3.8.2).
func (a *ASP) Notify(statusType, info uint16) error {
	if a.cfg.Role != RoleSG {
		return ErrNotSG
	}
	a.ordMu.Lock()
	defer a.ordMu.Unlock()
	if a.State() == ASPDown {
		return ErrNotActive
	}
	return a.send(m3ua.NewNTFY(statusType, info))
}

// demote moves an Active ASP to Inactive because another ASP took over in
// Override mode, telling it with NTFY(Alternate ASP Active).
func (a *ASP) demote() {
	if a.State() != ASPActive {
		return
	}
	a.set(ASPInactive)
	_ = a.Notify(m3ua.StatusTypeOther, m3ua.StatusAltASPActive)
}

// SendSSNM sends a DUNA/DAVA/DUPU/SCON for pc to an Active peer.
func (a *ASP) SendSSNM(t m3ua.Type, pc m3ua.AffectedPC) error {
	if a.State() != ASPActive {
		return ErrNotActive
	}
	return a.send(m3ua.NewSSNM(t, a.cfg.RoutingCtx, pc))
}

// Drain starts a graceful shutdown of traffic on this association: the SG
// announces AS-Inactive with NTFY, the ASP role sends ASPIA.
func (a *ASP) Drain() error {
	if a.State() == ASPDown {
		return nil
	}
	if a.cfg.Role == RoleSG {
		return a.Notify(m3ua.StatusTypeASStateChange, m3ua.StatusASInactive)
	}
	return a.Inactivate()
}
