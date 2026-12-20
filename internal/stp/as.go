package stp

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// ASState is the Application Server state (RFC 4666 §4.3.1).
type ASState int32

// AS states.
const (
	ASDown ASState = iota
	ASInactive
	ASActive
	ASPending
)

func (s ASState) String() string {
	switch s {
	case ASInactive:
		return "inactive"
	case ASActive:
		return "active"
	case ASPending:
		return "pending"
	default:
		return "down"
	}
}

// ASStats counts AS-Pending queue and traffic-mode events.
type ASStats struct {
	Queued       atomic.Uint64 // messages held while AS-Pending
	Flushed      atomic.Uint64 // queued messages delivered after recovery
	QueueDropped atomic.Uint64 // queued messages dropped on T(r) expiry or flush failure
	Overflow     atomic.Uint64 // messages refused because the queue was full
	Failover     atomic.Uint64 // loadshare/broadcast sends retried on another ASP
	Demoted      atomic.Uint64 // override: previous active ASP moved to Inactive
}

// AS aggregates the ASPs serving one Application Server. The AS is Active
// while at least one member ASP is Active, Inactive while at least one is
// Inactive, otherwise Down. With a recovery timer T(r) the AS enters Pending
// when its last Active ASP leaves; see as_pending.go.
type AS struct {
	Name  string
	Stats ASStats

	mu      sync.Mutex
	asps    map[*ASP]ASPState
	state   atomic.Int32
	mode    atomic.Uint32 // traffic mode of the last ASPAC (0 = loadshare)
	fixed   uint32        // configured traffic mode (0 = follow ASPAC)
	onChg   func(ASState)
	onTrans func(old, next ASState)

	tr      time.Duration // T(r); 0 disables AS-Pending
	maxQ    int
	pending bool
	pendGen uint64
	timer   *time.Timer
	queue   []queued
}

// NewAS creates an AS; onChange (optional) is invoked on transitions, outside
// of the AS lock.
func NewAS(name string, onChange func(ASState)) *AS {
	return &AS{Name: name, asps: map[*ASP]ASPState{}, onChg: onChange}
}

// State returns the current AS state.
func (a *AS) State() ASState { return ASState(a.state.Load()) }

// SetTrafficMode fixes the traffic mode (0 = follow the mode of each ASPAC).
func (a *AS) SetTrafficMode(mode uint32) {
	a.mu.Lock()
	a.fixed = mode
	a.mu.Unlock()
}

// TrafficMode returns the effective traffic mode (loadshare by default).
func (a *AS) TrafficMode() uint32 {
	if m := a.mode.Load(); m != 0 {
		return m
	}
	return m3ua.TrafficLoadshare
}

// SetTransitionHook registers a callback receiving (old, new) AS states.
func (a *AS) SetTransitionHook(f func(old, next ASState)) {
	a.mu.Lock()
	a.onTrans = f
	a.mu.Unlock()
}

// base computes the aggregate state from the members. Callers hold a.mu.
func (a *AS) base() ASState {
	next := ASDown
	for _, st := range a.asps {
		switch st {
		case ASPActive:
			return ASActive
		case ASPInactive:
			next = ASInactive
		}
	}
	return next
}

// Update records the state of one member ASP and recomputes the AS state.
// A Down member is removed. In Override mode activating a member moves the
// previously active member to Inactive (NTFY Alternate ASP Active).
func (a *AS) Update(p *ASP, s ASPState) {
	a.mu.Lock()
	if s == ASPDown {
		delete(a.asps, p)
	} else {
		a.asps[p] = s
	}
	var demote []*ASP
	if s == ASPActive {
		if a.fixed != 0 {
			a.mode.Store(a.fixed)
		} else {
			a.mode.Store(p.TrafficMode())
		}
		if a.TrafficMode() == m3ua.TrafficOverride {
			for q, st := range a.asps {
				if q != p && st == ASPActive {
					a.asps[q] = ASPInactive
					demote = append(demote, q)
				}
			}
		}
	}
	old := ASState(a.state.Load())
	next, flush := a.transition(old)
	a.state.Store(int32(next))
	cb, tr := a.onChg, a.onTrans
	a.mu.Unlock()

	a.Stats.Demoted.Add(uint64(len(demote)))
	for _, q := range demote {
		q.demote()
	}
	if old != next {
		if tr != nil {
			tr(old, next)
		}
		if cb != nil {
			cb(next)
		}
	}
	a.flush(flush)
}

// ActiveASPs returns the members currently Active, ordered by ASP creation
// id so index-based selection (e.g. by SLS) is deterministic.
func (a *AS) ActiveASPs() []*ASP { return a.members(ASPActive) }

// Members returns every member that is up (Inactive or Active).
func (a *AS) Members() []*ASP { return a.members(ASPInactive) }

func (a *AS) members(min ASPState) []*ASP {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []*ASP
	for p, s := range a.asps {
		if s >= min {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// Track subscribes to p's events and mirrors them into the AS until p ends.
func (a *AS) Track(p *ASP) {
	go func() {
		for {
			select {
			case s := <-p.Events():
				a.Update(p, s)
			case <-p.Done():
				a.Update(p, ASPDown)
				return
			}
		}
	}()
}
