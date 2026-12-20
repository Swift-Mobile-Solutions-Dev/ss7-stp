package stp

import (
	"context"
	"time"
)

// aspdnGrace bounds how long Drain waits for ASPDN-ACKs before closing.
const aspdnGrace = 250 * time.Millisecond

// Draining reports whether a graceful shutdown is in progress.
func (s *Server) Draining() bool { return s.draining.Load() }

// liveASPs returns every live association.
func (s *Server) liveASPs() []*ASP {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*ASP
	for _, m := range s.live {
		for a := range m {
			out = append(out, a)
		}
	}
	return out
}

// Drain performs a graceful shutdown bounded by timeout (or ctx):
//  1. /readyz turns unready and no new associations or TCAP Begin dialogues
//     are accepted;
//  2. every association is told to stop sending traffic (NTFY AS-Inactive in
//     the SG role, ASPIA in the ASP role);
//  3. in-flight tracked dialogues may complete until timeout;
//  4. ASP-role associations send ASPDN, then every association is closed.
//
// Drain returns once associations are closed; Serve then returns.
func (s *Server) Drain(ctx context.Context, timeout time.Duration) {
	if !s.draining.CompareAndSwap(false, true) {
		return
	}
	s.Log.Info("draining", "timeout", timeout)
	if s.MAP != nil {
		s.MAP.SetDraining(true)
	}
	s.lnMu.Lock()
	if s.ln != nil {
		_ = s.ln.Close() // stop accepting new associations
	}
	s.lnMu.Unlock()
	for _, a := range s.liveASPs() {
		_ = a.Drain()
	}

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if n := s.waitDialogues(dctx); n > 0 {
		s.Log.Warn("drain timeout, dialogues still in flight", "dialogues", n)
	}

	live := s.liveASPs()
	var asps []*ASP
	for _, a := range live {
		if a.Role() == RoleASP && a.Down() == nil {
			asps = append(asps, a)
		}
	}
	grace := time.After(aspdnGrace)
wait:
	for _, a := range asps {
		// ASPDN-ACK moves the ASP to Down without closing the association.
		for a.State() != ASPDown {
			select {
			case <-a.Done():
			case <-grace:
				break wait
			case <-ctx.Done():
				break wait
			case <-time.After(5 * time.Millisecond):
				continue
			}
			break
		}
	}
	for _, a := range live {
		a.Close()
	}
}

// waitDialogues blocks until no tracked TCAP dialogue is in flight or ctx
// ends, returning how many remain.
func (s *Server) waitDialogues(ctx context.Context) int {
	if s.MAP == nil {
		return 0
	}
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		n := s.MAP.InFlight()
		if n == 0 {
			return 0
		}
		select {
		case <-ctx.Done():
			return n
		case <-t.C:
		}
	}
}
