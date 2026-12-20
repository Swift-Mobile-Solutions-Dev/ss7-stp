package stp

import (
	"context"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// DialFunc opens one association toward a peer (e.g. m3ua.DialSCTPMulti).
type DialFunc func(ctx context.Context) (m3ua.Conn, error)

// RunOutbound keeps an ASP-role association to peer o.Peer established until
// ctx ends or the server drains: it dials, sends ASPUP/ASPAC, and after a
// failure or loss redials with exponential backoff (ReconnectMin..Max).
func (s *Server) RunOutbound(ctx context.Context, o OutboundPeer, dial DialFunc) {
	minB, maxB := o.ReconnectMin, o.ReconnectMax
	if minB <= 0 {
		minB = DefaultReconnectMin
	}
	if maxB <= 0 {
		maxB = DefaultReconnectMax
	}
	if maxB < minB {
		maxB = minB
	}
	backoff := minB
	for ctx.Err() == nil && !s.draining.Load() {
		c, err := dial(ctx)
		if err != nil {
			s.Log.Warn("outbound dial failed", "peer", o.Peer, "err", err, "retry_in", backoff)
			if !sleep(ctx, backoff) {
				return
			}
			if backoff *= 2; backoff > maxB {
				backoff = maxB
			}
			continue
		}
		backoff = minB
		if snap := s.Store.Load(); snap != nil {
			s.runASP(ctx, c, o.Peer, snap.Value, RoleASP)
		}
		_ = c.Close()
		if !sleep(ctx, backoff) {
			return
		}
	}
}

// sleep waits d or until ctx ends; it reports whether the full wait elapsed.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
