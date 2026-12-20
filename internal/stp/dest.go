package stp

import (
	"sync"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// DestState is the MTP3 availability of a destination point code.
type DestState int32

// Destination states. Unknown point codes are treated as unavailable
// (fail closed) until explicitly marked available.
const (
	DestUnavailable DestState = iota
	DestAvailable
	DestUserUnavailable
)

func (s DestState) String() string {
	switch s {
	case DestAvailable:
		return "available"
	case DestUserUnavailable:
		return "user-unavailable"
	default:
		return "unavailable"
	}
}

type destEntry struct {
	state     DestState
	congested bool
}

// DestTable tracks DPC availability (DUNA/DAVA/DUPU/SCON). Safe for
// concurrent use.
type DestTable struct {
	mu  sync.RWMutex
	m   map[uint32]destEntry
	max int
}

// DefaultMaxDestEntries bounds the table so a peer cannot grow it without limit.
const DefaultMaxDestEntries = 65536

// NewDestTable returns an empty table bounded by DefaultMaxDestEntries.
func NewDestTable() *DestTable { return NewDestTableLimit(DefaultMaxDestEntries) }

// NewDestTableLimit returns an empty table holding at most max entries.
func NewDestTableLimit(max int) *DestTable {
	return &DestTable{m: map[uint32]destEntry{}, max: max}
}

// Set records the state of pc and clears congestion on availability changes.
// It returns false (and changes nothing) if pc is new and the table is full.
func (t *DestTable) Set(pc uint32, s DestState) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[pc]; !ok && len(t.m) >= t.max {
		return false
	}
	t.m[pc] = destEntry{state: s}
	return true
}

// SetCongested marks congestion for pc. It returns false if pc is new and the
// table is full.
func (t *DestTable) SetCongested(pc uint32, c bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[pc]
	if !ok && len(t.m) >= t.max {
		return false
	}
	e.congested = c
	t.m[pc] = e
	return true
}

// Len returns the number of tracked destinations.
func (t *DestTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.m)
}

// State returns the state of pc (unavailable if unknown).
func (t *DestTable) State(pc uint32) DestState {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.m[pc].state
}

// Congested reports congestion for pc.
func (t *DestTable) Congested(pc uint32) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.m[pc].congested
}

// Available reports whether pc may be used for routing.
func (t *DestTable) Available(pc uint32) bool { return t.State(pc) == DestAvailable }

// AuditReply returns the SSNM type to answer a DAUD for pc.
func (t *DestTable) AuditReply(pc uint32) m3ua.Type {
	if t.Available(pc) {
		return m3ua.TypeDAVA
	}
	return m3ua.TypeDUNA
}
