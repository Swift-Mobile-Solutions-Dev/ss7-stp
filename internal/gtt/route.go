package gtt

import (
	"fmt"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// Availability reports whether a destination point code may be used. It is
// satisfied by stp.DestTable. A nil Availability treats every DPC as up.
type Availability interface {
	Available(pc uint32) bool
}

// RouteError describes why a message could not be routed. Cause is the SCCP
// return cause to place in a UDTS/XUDTS.
type RouteError struct {
	Cause  sccp.ReturnCause
	Reason string
}

func (e *RouteError) Error() string { return "gtt: " + e.Reason }

func fail(c sccp.ReturnCause, f string, a ...any) *RouteError {
	return &RouteError{Cause: c, Reason: fmt.Sprintf(f, a...)}
}

// Result is a successful routing decision.
type Result struct {
	// Local is true when the message is addressed to this node (route on SSN
	// without a point code); no MTP3 forwarding is needed.
	Local bool
	DPC   uint32
	// Msg is the message to forward: a copy with the translated called
	// address and decremented hop counter. The input is never modified.
	Msg  *sccp.Message
	Rule string // matched rule name; empty when no translation happened
}

// Route translates m. Messages already routed on SSN are forwarded as-is
// (decrementing nothing); GT-routed messages are translated through the table.
// For XUDT the hop counter is decremented and the message is refused when it
// reaches zero.
func (e *Engine) Route(m *sccp.Message, av Availability) (*Result, error) {
	out := m.Clone()
	if out.Extended() {
		if out.HopCounter <= 1 {
			return nil, fail(sccp.CauseHopCounterViolation, "hop counter exhausted")
		}
		out.HopCounter--
	}
	called := &out.Called
	if called.RouteOnSSN {
		if !called.HasPC {
			return &Result{Local: true, Msg: out}, nil
		}
		if av != nil && !av.Available(called.PC) {
			return nil, fail(sccp.CauseMTPFailure, "dpc %d unavailable", called.PC)
		}
		return &Result{DPC: called.PC, Msg: out}, nil
	}
	if called.GTI == sccp.GTINone {
		return nil, fail(sccp.CauseNoTranslationNature, "route on GT without global title")
	}
	c, bucket := e.tbl.Load().lookup(called)
	if c == nil {
		if bucket {
			return nil, fail(sccp.CauseNoTranslationAddress, "no translation for %s", called.Digits)
		}
		return nil, fail(sccp.CauseNoTranslationNature, "no translation for TT=%d NP=%d NAI=%d", called.TT, called.NP, called.NAI)
	}
	d, ok := c.pick(av, &e.Stats)
	if !ok {
		return nil, fail(sccp.CauseMTPFailure, "rule %q: no available destination", c.Name)
	}
	digits, err := c.Rewrite.apply(called.Digits)
	if err != nil {
		return nil, fail(sccp.CauseErrorInLocalProc, "rule %q: %v", c.Name, err)
	}
	called.Digits = digits
	called.HasPC, called.PC = true, d.DPC
	ssn := d.SSN
	if c.SSNOverride != 0 {
		ssn = c.SSNOverride
	}
	if ssn != 0 {
		called.HasSSN, called.SSN = true, ssn
		called.RouteOnSSN = true
	}
	return &Result{DPC: d.DPC, Msg: out, Rule: c.Name}, nil
}

func (r Rewrite) apply(d string) (string, error) {
	if r.Strip > len(d) {
		return "", fmt.Errorf("cannot strip %d digits from %d", r.Strip, len(d))
	}
	out := r.Prepend + d[r.Strip:]
	if out == "" {
		return "", fmt.Errorf("rewrite produced empty global title")
	}
	return out, nil
}

// Congestion is optionally implemented by an Availability (stp.DestTable) to
// report SCCP/MTP3 congestion (SCON) of a destination.
type Congestion interface {
	Congested(pc uint32) bool
}

// Stats counts congestion-aware routing decisions.
type Stats struct {
	// AvoidedCongested counts picks where a congested destination was
	// skipped in favour of an uncongested one in the same priority group.
	AvoidedCongested atomic.Uint64
	// CongestedFallback counts picks that had to use a congested destination
	// because no uncongested one was available in the group.
	CongestedFallback atomic.Uint64
}

// pick selects a destination: the lowest-priority group that has an available
// member wins (failover); within the group uncongested members are preferred
// and congested ones are used only when none else is available; members are
// chosen by weighted round-robin.
func (c *compiled) pick(av Availability, st *Stats) (Destination, bool) {
	cg, _ := av.(Congestion)
	for _, g := range c.groups {
		var live, clear []Destination
		for _, d := range g {
			if av == nil || av.Available(d.DPC) {
				live = append(live, d)
				if cg == nil || !cg.Congested(d.DPC) {
					clear = append(clear, d)
				}
			}
		}
		if len(live) == 0 {
			continue
		}
		if len(clear) > 0 && len(clear) < len(live) {
			st.AvoidedCongested.Add(1)
			live = clear
		} else if len(clear) == 0 {
			st.CongestedFallback.Add(1)
		}
		total := 0
		for _, d := range live {
			total += d.Weight
		}
		n := int(c.counter.Add(1)-1) % total
		for _, d := range live {
			if n < d.Weight {
				return d, true
			}
			n -= d.Weight
		}
	}
	return Destination{}, false
}
