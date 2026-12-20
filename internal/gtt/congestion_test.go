package gtt

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

type fakeAv struct{ down, cong map[uint32]bool }

func (f fakeAv) Available(pc uint32) bool { return !f.down[pc] }
func (f fakeAv) Congested(pc uint32) bool { return f.cong[pc] }

func congestionEngine(t *testing.T) *Engine {
	t.Helper()
	tb, err := Build([]Rule{{Name: "r", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "99999",
		Dests: []Destination{{DPC: 2002, SSN: 6}, {DPC: 2003, SSN: 6}, {DPC: 2004, SSN: 6, Priority: 1}}}})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	e.Reload(tb)
	return e
}

func routeDPC(t *testing.T, e *Engine, av Availability) uint32 {
	t.Helper()
	m := &sccp.Message{Type: sccp.TypeUDT,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: "999990001"},
		Calling: sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 8}, Data: []byte{1}}
	r, err := e.Route(m, av)
	if err != nil {
		t.Fatal(err)
	}
	return r.DPC
}

func TestCongestedDestinationAvoided(t *testing.T) {
	e := congestionEngine(t)
	av := fakeAv{cong: map[uint32]bool{2002: true}}
	for i := 0; i < 10; i++ {
		if dpc := routeDPC(t, e, av); dpc != 2003 {
			t.Fatalf("routed to %d, want uncongested 2003", dpc)
		}
	}
	if e.Stats.AvoidedCongested.Load() != 10 || e.Stats.CongestedFallback.Load() != 0 {
		t.Fatalf("stats = %d/%d", e.Stats.AvoidedCongested.Load(), e.Stats.CongestedFallback.Load())
	}
}

func TestCongestedFallbackWhenNoUncongested(t *testing.T) {
	e := congestionEngine(t)
	av := fakeAv{cong: map[uint32]bool{2002: true, 2003: true}}
	dpc := routeDPC(t, e, av)
	if dpc != 2002 && dpc != 2003 {
		t.Fatalf("routed to %d, want a congested member of the primary group", dpc)
	}
	if e.Stats.CongestedFallback.Load() != 1 {
		t.Fatalf("fallback = %d", e.Stats.CongestedFallback.Load())
	}
}

func TestCongestionStillHonoursAvailabilityAndPriority(t *testing.T) {
	e := congestionEngine(t)
	// Primary group unavailable: priority 1 wins, congested or not.
	av := fakeAv{down: map[uint32]bool{2002: true, 2003: true}, cong: map[uint32]bool{2004: true}}
	if dpc := routeDPC(t, e, av); dpc != 2004 {
		t.Fatalf("routed to %d, want 2004", dpc)
	}
	// An Availability without congestion support behaves as before.
	type plain struct{ Availability }
	if dpc := routeDPC(t, e, plain{fakeAv{}}); dpc != 2002 && dpc != 2003 {
		t.Fatalf("routed to %d", dpc)
	}
}
