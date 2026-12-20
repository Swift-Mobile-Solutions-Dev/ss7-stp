package stp

import (
	"os"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

func TestAllowlistsCachedPerSnapshot(t *testing.T) {
	s := newTestServer(t)
	snap := s.Store.Load()
	a := s.allowlists(snap)
	if a == nil || a.cidrs == nil || a.pcs == nil {
		t.Fatal("allowlists not compiled")
	}
	if b := s.allowlists(snap); b != a {
		t.Fatal("allowlists rebuilt for same snapshot version")
	}
	if n := testing.AllocsPerRun(100, func() { _ = s.allowPC(1) }); n != 0 {
		t.Fatalf("allowPC allocs = %v, want 0", n)
	}
	raw, _ := os.ReadFile("../../configs/example.yaml")
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Update(c, append(raw, 0x0a)); err != nil {
		t.Fatal(err)
	}
	if b := s.allowlists(s.Store.Load()); b == a || b.version == a.version {
		t.Fatal("allowlists not rebuilt on new snapshot")
	}
	if (&Server{Store: config.NewStore[*Config]()}).allowPC(1) {
		t.Fatal("nil snapshot must fail closed")
	}
}
