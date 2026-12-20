package gtt

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// BenchmarkRoute measures the hot-path GT translation (allocations included).
func BenchmarkRoute(b *testing.B) {
	e := engine(b,
		Rule{Name: "e164-gb", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "44", Dests: []Destination{{DPC: 10, SSN: 6}}},
		Rule{Name: "e164-gb-mob", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "447", Dests: []Destination{{DPC: 11, SSN: 7}}},
		Rule{Name: "imsi", NP: sccp.NPE212, NAI: AnyNAI, Prefix: "00101", Dests: []Destination{{DPC: 13, SSN: 6}}},
	)
	m := msg(sccp.TypeUDT, sccp.NPE164, "447700900123")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Route(m, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRouteMiss measures the unroutable path.
func BenchmarkRouteMiss(b *testing.B) {
	e := engine(b, Rule{Name: "a", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "44", Dests: []Destination{{DPC: 10}}})
	m := msg(sccp.TypeUDT, sccp.NPE164, "99999000123")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = e.Route(m, nil)
	}
}
