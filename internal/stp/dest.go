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
	mu sync.RWMutex
	m  map[uint32]destEntry
}

// NewDestTable returns an empty table.
func NewDestTable() *DestTable { return &DestTable{m: map[uint32]destEntry{}} }

// Set records the state of pc and clears congestion on availability changes.
func (t *DestTable) Set(pc uint32, s DestState) {
	t.mu.Lock()
	t.m[pc] = destEntry{state: s}
	t.mu.Unlock()
}

// SetCongested marks congestion for pc.
func (t *DestTable) SetCongested(pc uint32, c bool) {
	t.mu.Lock()
	e := t.m[pc]
	e.congested = c
	t.m[pc] = e
	t.mu.Unlock()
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
