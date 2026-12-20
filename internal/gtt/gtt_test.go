package gtt

import (
	"errors"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

type avail map[uint32]bool

func (a avail) Available(pc uint32) bool { return a[pc] }

func msg(typ uint8, np uint8, digits string) *sccp.Message {
	return &sccp.Message{
		Type: typ, Handling: sccp.HandlingReturnOnError, HopCounter: 5,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: np, NAI: 4, Digits: digits},
		Calling: sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 8, HasPC: true, PC: 1},
		Data:    []byte{1},
	}
}

func engine(t testing.TB, rules ...Rule) *Engine {
	t.Helper()
	tb, err := Build(rules)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	e.Reload(tb)
	return e
}

func TestLongestPrefixAcrossPlans(t *testing.T) {
	e := engine(t,
		Rule{Name: "e164-gb", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "44", Dests: []Destination{{DPC: 10, SSN: 6}}},
		Rule{Name: "e164-gb-mob", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "447", Dests: []Destination{{DPC: 11, SSN: 7}}},
		Rule{Name: "e214", NP: sccp.NPE214, NAI: AnyNAI, Prefix: "1202555", Dests: []Destination{{DPC: 12, SSN: 6}}},
		Rule{Name: "imsi", NP: sccp.NPE212, NAI: AnyNAI, Prefix: "00101", Dests: []Destination{{DPC: 13, SSN: 6}}},
	)
	cases := []struct {
		np     uint8
		digits string
		rule   string
		dpc    uint32
		ssn    uint8
	}{
		{sccp.NPE164, "447700900123", "e164-gb-mob", 11, 7},
		{sccp.NPE164, "442071234567", "e164-gb", 10, 6},
		{sccp.NPE214, "12025550123", "e214", 12, 6},
		{sccp.NPE212, "001010000000001", "imsi", 13, 6},
	}
	for _, c := range cases {
		r, err := e.Route(msg(sccp.TypeUDT, c.np, c.digits), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.digits, err)
		}
		if r.Rule != c.rule || r.DPC != c.dpc || r.Msg.Called.SSN != c.ssn || !r.Msg.Called.RouteOnSSN || r.Msg.Called.PC != c.dpc {
			t.Errorf("%s: got %+v called %+v", c.digits, r, r.Msg.Called)
		}
	}
}

func TestUnroutableReturnsUDTS(t *testing.T) {
	e := engine(t, Rule{Name: "a", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "44", Dests: []Destination{{DPC: 10}}})
	for _, c := range []struct {
		np    uint8
		d     string
		cause sccp.ReturnCause
	}{
		{sccp.NPE164, "49123", sccp.CauseNoTranslationAddress},
		{sccp.NPE214, "49123", sccp.CauseNoTranslationNature},
	} {
		m := msg(sccp.TypeUDT, c.np, c.d)
		_, err := e.Route(m, nil)
		var re *RouteError
		if !errors.As(err, &re) || re.Cause != c.cause {
			t.Fatalf("%s: %v", c.d, err)
		}
		ret := sccp.NewReturn(m, re.Cause)
		if ret == nil || ret.Type != sccp.TypeUDTS || ret.ReturnCause != c.cause {
			t.Fatalf("bad return %+v", ret)
		}
		if _, err := ret.Marshal(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDigitRewrite(t *testing.T) {
	e := engine(t,
		Rule{Name: "strip", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "0044", Rewrite: Rewrite{Strip: 4, Prepend: "44"}, Dests: []Destination{{DPC: 1}}},
		Rule{Name: "repl", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "1555", Rewrite: ReplacePrefix("1555", "1202"), Dests: []Destination{{DPC: 1}}},
		Rule{Name: "bad", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "9", Rewrite: Rewrite{Strip: 9}, Dests: []Destination{{DPC: 1}}},
	)
	r, _ := e.Route(msg(sccp.TypeUDT, sccp.NPE164, "00447700900"), nil)
	if r.Msg.Called.Digits != "447700900" {
		t.Errorf("strip/prepend: %s", r.Msg.Called.Digits)
	}
	r, _ = e.Route(msg(sccp.TypeUDT, sccp.NPE164, "15550123"), nil)
	if r.Msg.Called.Digits != "12020123" {
		t.Errorf("replace: %s", r.Msg.Called.Digits)
	}
	in := msg(sccp.TypeUDT, sccp.NPE164, "15550123")
	_, _ = e.Route(in, nil)
	if in.Called.Digits != "15550123" || in.Called.HasPC {
		t.Error("input mutated")
	}
	_, err := e.Route(msg(sccp.TypeUDT, sccp.NPE164, "91"), nil)
	if err == nil {
		t.Error("expected rewrite error")
	}
}

func TestSSNOverrideAndNAI(t *testing.T) {
	e := engine(t,
		Rule{Name: "any", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "44", Dests: []Destination{{DPC: 1, SSN: 6}}},
		Rule{Name: "intl", NP: sccp.NPE164, NAI: 4, Prefix: "44", SSNOverride: 9, Dests: []Destination{{DPC: 2, SSN: 6}}},
	)
	r, _ := e.Route(msg(sccp.TypeUDT, sccp.NPE164, "4412"), nil)
	if r.Rule != "intl" || r.Msg.Called.SSN != 9 {
		t.Errorf("%+v", r)
	}
	m := msg(sccp.TypeUDT, sccp.NPE164, "4412")
	m.Called.NAI = 3
	r, _ = e.Route(m, nil)
	if r.Rule != "any" {
		t.Errorf("%+v", r)
	}
}

func TestFailoverAndLoadSharing(t *testing.T) {
	e := engine(t, Rule{Name: "r", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "1", Dests: []Destination{
		{DPC: 1, Priority: 0, Weight: 3}, {DPC: 2, Priority: 0, Weight: 1}, {DPC: 3, Priority: 1},
	}})
	route := func(av Availability) uint32 {
		r, err := e.Route(msg(sccp.TypeUDT, sccp.NPE164, "123"), av)
		if err != nil {
			return 0
		}
		return r.DPC
	}
	counts := map[uint32]int{}
	up := avail{1: true, 2: true, 3: true}
	for i := 0; i < 400; i++ {
		counts[route(up)]++
	}
	if counts[1] != 300 || counts[2] != 100 || counts[3] != 0 {
		t.Errorf("load share: %v", counts)
	}
	if got := route(avail{2: true, 3: true}); got != 2 {
		t.Errorf("primary member down: %d", got)
	}
	if got := route(avail{3: true}); got != 3 {
		t.Errorf("failover to backup: %d", got)
	}
	_, err := e.Route(msg(sccp.TypeUDT, sccp.NPE164, "123"), avail{})
	var re *RouteError
	if !errors.As(err, &re) || re.Cause != sccp.CauseMTPFailure {
		t.Errorf("all down: %v", err)
	}
}

func TestHopCounter(t *testing.T) {
	e := engine(t, Rule{Name: "r", NP: sccp.NPE164, NAI: AnyNAI, Prefix: "1", Dests: []Destination{{DPC: 1}}})
	m := msg(sccp.TypeXUDT, sccp.NPE164, "123")
	m.HopCounter = 3
	r, err := e.Route(m, nil)
	if err != nil || r.Msg.HopCounter != 2 {
		t.Fatalf("%v %+v", err, r)
	}
	for _, hc := range []uint8{1, 0} {
		m.HopCounter = hc
		_, err = e.Route(m, nil)
		var re *RouteError
		if !errors.As(err, &re) || re.Cause != sccp.CauseHopCounterViolation {
			t.Errorf("hc=%d: %v", hc, err)
		}
	}
	// Loop: a message forwarded repeatedly eventually expires.
	m.HopCounter = sccp.MaxHopCounter
	cur, hops := m, 0
	for {
		r, err := e.Route(cur, nil)
		if err != nil {
			break
		}
		cur, hops = r.Msg, hops+1
		cur.Called.RouteOnSSN, cur.Called.HasPC = false, false // simulate a looping GT
	}
	if hops != int(sccp.MaxHopCounter)-1 {
		t.Errorf("hops=%d", hops)
	}
}

func TestRouteOnSSN(t *testing.T) {
	e := NewEngine()
	m := msg(sccp.TypeUDT, 0, "1")
	m.Called = sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 6}
	if r, err := e.Route(m, nil); err != nil || !r.Local {
		t.Errorf("local: %v %+v", err, r)
	}
	m.Called.HasPC, m.Called.PC = true, 77
	if r, err := e.Route(m, avail{77: true}); err != nil || r.DPC != 77 {
		t.Errorf("direct: %v %+v", err, r)
	}
	if _, err := e.Route(m, avail{}); err == nil {
		t.Error("unavailable DPC accepted")
	}
	m.Called = sccp.Address{}
	m.Called.GTI = sccp.GTINone
	if _, err := e.Route(m, nil); err == nil {
		t.Error("route on GT without GT accepted")
	}
}

func TestBuildErrors(t *testing.T) {
	d := []Destination{{DPC: 1}}
	for name, rs := range map[string][]Rule{
		"no name":   {{NAI: AnyNAI, Prefix: "1", Dests: d}},
		"no dests":  {{Name: "a", NAI: AnyNAI, Prefix: "1"}},
		"bad pfx":   {{Name: "a", NAI: AnyNAI, Prefix: "1x", Dests: d}},
		"bad dpc":   {{Name: "a", NAI: AnyNAI, Prefix: "1", Dests: []Destination{{DPC: 0x4000}}}},
		"dup name":  {{Name: "a", NAI: AnyNAI, Prefix: "1", Dests: d}, {Name: "a", NAI: AnyNAI, Prefix: "2", Dests: d}},
		"dup pfx":   {{Name: "a", NAI: AnyNAI, Prefix: "1", Dests: d}, {Name: "b", NAI: AnyNAI, Prefix: "1", Dests: d}},
		"bad nai":   {{Name: "a", NAI: 200, Prefix: "1", Dests: d}},
		"neg strip": {{Name: "a", NAI: AnyNAI, Prefix: "1", Rewrite: Rewrite{Strip: -1}, Dests: d}},
	} {
		if _, err := Build(rs); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
