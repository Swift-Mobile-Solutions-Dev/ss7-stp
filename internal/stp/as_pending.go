package stp

import (
	"errors"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// ErrQueueFull is returned when the AS-Pending queue is at capacity.
var ErrQueueFull = errors.New("stp: as-pending queue full")

// queued is a message held while the AS is Pending. onDrop (optional) runs if
// the message is discarded, so the caller can return a UDTS.
type queued struct {
	d      *m3ua.ProtocolData
	onDrop func()
}

// SetRecovery enables AS-Pending: when the last Active ASP is lost the AS
// stays Pending for tr (RFC 4666 T(r)), queueing up to maxQueue messages.
// tr <= 0 disables AS-Pending.
func (a *AS) SetRecovery(tr time.Duration, maxQueue int) {
	a.mu.Lock()
	a.tr, a.maxQ = tr, maxQueue
	a.mu.Unlock()
}

// Pending reports the number of queued messages.
func (a *AS) Pending() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.queue)
}

// transition derives the next AS state given the members and the pending
// condition, arming or cancelling T(r). It returns messages to flush on
// recovery. Callers hold a.mu.
func (a *AS) transition(old ASState) (ASState, []queued) {
	base := a.base()
	switch {
	case base == ASActive:
		var flush []queued
		if a.pending {
			a.pending = false
			a.pendGen++
			if a.timer != nil {
				a.timer.Stop()
			}
			flush, a.queue = a.queue, nil
		}
		return base, flush
	case a.pending:
		return ASPending, nil
	case old == ASActive && a.tr > 0:
		a.pending = true
		a.pendGen++
		gen := a.pendGen
		a.timer = time.AfterFunc(a.tr, func() { a.expire(gen) })
		return ASPending, nil
	}
	return base, nil
}

// expire ends AS-Pending after T(r): queued messages are dropped and the AS
// settles to its member-derived state.
func (a *AS) expire(gen uint64) {
	a.mu.Lock()
	if !a.pending || a.pendGen != gen {
		a.mu.Unlock()
		return
	}
	a.pending = false
	dropped := a.queue
	a.queue = nil
	old := ASState(a.state.Load())
	next := a.base()
	a.state.Store(int32(next))
	cb, tr := a.onChg, a.onTrans
	a.mu.Unlock()

	if old != next {
		if tr != nil {
			tr(old, next)
		}
		if cb != nil {
			cb(next)
		}
	}
	a.drop(dropped)
}

func (a *AS) drop(q []queued) {
	a.Stats.QueueDropped.Add(uint64(len(q)))
	for _, m := range q {
		if m.onDrop != nil {
			m.onDrop()
		}
	}
}

// flush delivers messages queued while Pending after an ASP recovered.
func (a *AS) flush(q []queued) {
	for _, m := range q {
		if err := a.Send(m.d, nil, nil); err != nil {
			a.drop([]queued{m})
			continue
		}
		a.Stats.Flushed.Add(1)
	}
}

// enqueue holds d while the AS is Pending.
func (a *AS) enqueue(d *m3ua.ProtocolData, onDrop func()) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.pending {
		return errNoActiveASP
	}
	if len(a.queue) >= a.maxQ {
		a.Stats.Overflow.Add(1)
		return ErrQueueFull
	}
	a.queue = append(a.queue, queued{d, onDrop})
	a.Stats.Queued.Add(1)
	return nil
}

// Send delivers d according to the AS traffic mode:
//   - Loadshare/Override: the member selected by SLS; if its send fails the
//     next active members are tried (failover).
//   - Broadcast: every active member (success if at least one accepted it).
//
// exclude is never used (hairpin protection). While AS-Pending the message
// is queued; onDrop runs if it is later discarded.
func (a *AS) Send(d *m3ua.ProtocolData, exclude *ASP, onDrop func()) error {
	active := a.ActiveASPs()
	n := len(active)
	if n == 0 {
		return a.enqueue(d, onDrop)
	}
	if a.TrafficMode() == m3ua.TrafficBroadcast {
		sent, skipped := false, false
		for _, p := range active {
			if p == exclude {
				skipped = true
				continue
			}
			if p.SendData(d) == nil {
				sent = true
			} else {
				a.Stats.Failover.Add(1)
			}
		}
		switch {
		case sent:
			return nil
		case skipped && n == 1:
			return errLoop
		}
		return ErrNotActive
	}
	// ActiveASPs is ordered, so one SLS always selects the same member.
	start := int(d.SLS) % n
	var last error = ErrNotActive
	for i := 0; i < n; i++ {
		p := active[(start+i)%n]
		if p == exclude {
			if i == 0 {
				return errLoop
			}
			continue
		}
		if last = p.SendData(d); last == nil {
			return nil
		}
		a.Stats.Failover.Add(1)
	}
	return last
}
