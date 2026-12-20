package stp

import (
	"sort"
	"sync"
	"sync/atomic"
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

// AS aggregates the ASPs serving one Application Server. The AS is Active
// while at least one member ASP is Active, Inactive while at least one is
// Inactive, otherwise Down.
type AS struct {
	Name string

	mu    sync.Mutex
	asps  map[*ASP]ASPState
	state atomic.Int32
	onChg func(ASState)
}

// NewAS creates an AS; onChange (optional) is invoked on transitions, outside
// of the AS lock.
func NewAS(name string, onChange func(ASState)) *AS {
	return &AS{Name: name, asps: map[*ASP]ASPState{}, onChg: onChange}
}

// State returns the current AS state.
func (a *AS) State() ASState { return ASState(a.state.Load()) }

// Update records the state of one member ASP and recomputes the AS state.
// A Down member is removed.
func (a *AS) Update(p *ASP, s ASPState) {
	a.mu.Lock()
	if s == ASPDown {
		delete(a.asps, p)
	} else {
		a.asps[p] = s
	}
	next := ASDown
	for _, st := range a.asps {
		switch st {
		case ASPActive:
			next = ASActive
		case ASPInactive:
			if next != ASActive {
				next = ASInactive
			}
		}
	}
	old := ASState(a.state.Swap(int32(next)))
	cb := a.onChg
	a.mu.Unlock()
	if old != next && cb != nil {
		cb(next)
	}
}

// ActiveASPs returns the members currently Active, ordered by ASP creation
// id so index-based selection (e.g. by SLS) is deterministic.
func (a *AS) ActiveASPs() []*ASP {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []*ASP
	for p, s := range a.asps {
		if s == ASPActive {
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
