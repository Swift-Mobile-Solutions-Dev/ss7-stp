package stp

import (
	"sort"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// changes reports whether applying an SSNM of type t for pc would alter the
// table (new destination, different availability, or newly congested). DAUD
// never changes state.
func (t *DestTable) changes(typ m3ua.Type, pc uint32) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, known := t.m[pc]
	switch typ {
	case m3ua.TypeDUNA:
		return !known || e.state != DestUnavailable
	case m3ua.TypeDAVA:
		return !known || e.state != DestAvailable
	case m3ua.TypeDUPU:
		return !known || e.state != DestUserUnavailable
	case m3ua.TypeSCON:
		return !e.congested
	}
	return false
}

// DestInfo describes one tracked destination for metrics.
type DestInfo struct {
	PC        uint32
	State     DestState
	Congested bool
}

// Snapshot returns all tracked destinations ordered by point code.
func (t *DestTable) Snapshot() []DestInfo {
	t.mu.RLock()
	out := make([]DestInfo, 0, len(t.m))
	for pc, e := range t.m {
		out = append(out, DestInfo{pc, e.state, e.congested})
	}
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PC < out[j].PC })
	return out
}
