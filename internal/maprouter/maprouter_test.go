package maprouter

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// Documentation values only: test IMSIs (00101.../99999...), fictional MSISDNs.
const (
	imsiA  = "001010123456789" // HLR A
	imsiB  = "999990123456789" // HLR B
	msisdn = "99999100200"     // served by HLR C
	scaX   = "99999000111"     // SMSC

	pcOrig = 2001
	pcHLRA = 3001
	pcHLRB = 3002
	pcSMSC = 3003
	pcHLRC = 3004
)

var mobility = []int{OpUpdateLocation, OpCancelLocation, OpInsertSubscriberData, OpSendAuthenticationInfo, OpUpdateGprsLocation}

func testRouter(t testing.TB, tr *Tracker) *Router {
	t.Helper()
	tbl, err := Build([]Rule{
		{Name: "hlr-a", Ops: mobility, Key: KeyIMSI, Prefix: "00101", DPC: pcHLRA, SSN: 6},
		{Name: "hlr-b", Ops: mobility, Key: KeyIMSI, Prefix: "99999", DPC: pcHLRB, SSN: 6, CalledGT: "99999000001"},
		{Name: "smsc", Ops: []int{OpMOForwardSM, OpMTForwardSM}, Key: KeySCA, Prefix: "99999000", DPC: pcSMSC, SSN: 8},
		{Name: "hlr-c", Ops: []int{OpSendRoutingInfoForSM}, Key: KeyMSISDN, Prefix: "999991", DPC: pcHLRC, SSN: 6},
	})
	if err != nil {
		t.Fatal(err)
	}
	return New(tbl, tr)
}

func tlv(tag byte, c ...[]byte) []byte { return tcap.AppendTLV(nil, tag, bytes.Join(c, nil)) }

// params builds the MAP argument for op with the given keys (golden layouts
// from 3GPP TS 29.002).
func params(op int, imsi, msisdn, sca string) []byte {
	switch op {
	case OpUpdateLocation, OpUpdateGprsLocation:
		return tlv(0x30, tlv(0x04, EncodeIMSI(imsi)), tlv(0x04, EncodeAddress("99999000222")))
	case OpCancelLocation:
		return tlv(0x30, tlv(0x30, tlv(0x04, EncodeIMSI(imsi)), tlv(0x04, []byte{1, 2, 3, 4}))) // imsi-WithLMSI
	case OpSendAuthenticationInfo:
		return tlv(0x30, tlv(0x04, EncodeIMSI(imsi)), tlv(0x02, []byte{3}))
	case OpInsertSubscriberData:
		return tlv(0x30, tlv(0x80, EncodeIMSI(imsi)), tlv(0x81, EncodeAddress("99999000333")))
	case OpSendRoutingInfoForSM:
		return tlv(0x30, tlv(0x80, EncodeAddress(msisdn)), tlv(0x81, []byte{0xFF}), tlv(0x82, EncodeAddress(sca)))
	case OpMTForwardSM:
		return tlv(0x30, tlv(0x80, EncodeIMSI(imsi)), tlv(0x84, EncodeAddress(sca)), tlv(0x04, []byte{0, 1}))
	case OpMOForwardSM:
		return tlv(0x30, tlv(0x84, EncodeAddress(sca)), tlv(0x82, EncodeAddress(msisdn)), tlv(0x04, []byte{0, 1}), tlv(0x04, EncodeIMSI(imsi)))
	}
	return nil
}

func begin(op int, otid byte, imsi, ms, sca string) *tcap.Message {
	return &tcap.Message{
		Type: tcap.Begin, OTID: []byte{0, 0, 0, otid},
		Dialogue: &tcap.Dialogue{Type: tcap.AARQ, AppContext: tcap.MAPNetworkLocUpV3},
		Components: []tcap.Component{{Type: tcap.Invoke, HasInvokeID: true, InvokeID: 1,
			HasOpCode: true, OpCode: op, Param: params(op, imsi, ms, sca)}},
	}
}

func toSCCP(t testing.TB, m *tcap.Message, gt string) *sccp.Message {
	t.Helper()
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &sccp.Message{
		Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: gt},
		Calling: sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: "99999777000", RouteOnSSN: true, HasSSN: true, SSN: 7},
		Data:    b,
	}
}

func TestGoldenExtraction(t *testing.T) {
	imsi, err := hex.DecodeString("00010121436587f9")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeIMSI(imsi); err != nil || got != imsiA {
		t.Fatalf("golden IMSI: %q %v", got, err)
	}
	tests := []struct {
		name string
		op   int
		want Keys
	}{
		{"UpdateLocation", OpUpdateLocation, Keys{IMSI: imsiA}},
		{"CancelLocation", OpCancelLocation, Keys{IMSI: imsiA}},
		{"InsertSubscriberData", OpInsertSubscriberData, Keys{IMSI: imsiA}},
		{"SendAuthenticationInfo", OpSendAuthenticationInfo, Keys{IMSI: imsiA}},
		{"UpdateGprsLocation", OpUpdateGprsLocation, Keys{IMSI: imsiA}},
		{"SendRoutingInfoForSM", OpSendRoutingInfoForSM, Keys{MSISDN: msisdn, SCA: scaX}},
		{"MT-ForwardSM", OpMTForwardSM, Keys{IMSI: imsiA, SCA: scaX}},
		{"MO-ForwardSM", OpMOForwardSM, Keys{IMSI: imsiA, MSISDN: msisdn, SCA: scaX}},
	}
	for _, tc := range tests {
		c := tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: tc.op, Param: params(tc.op, imsiA, msisdn, scaX)}
		tc.want.Op = tc.op
		got, ok, err := Extract(&c)
		if !ok || err != nil || got != tc.want {
			t.Errorf("%s: got %+v ok=%v err=%v, want %+v", tc.name, got, ok, err, tc.want)
		}
		if OpName(tc.op) != tc.name {
			t.Errorf("%s: OpName %q", tc.name, OpName(tc.op))
		}
	}
	// MAP v1/v2 argument forms: bare IMSI.
	for _, op := range []int{OpCancelLocation, OpSendAuthenticationInfo} {
		c := tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: op, Param: tlv(0x04, EncodeIMSI(imsiA))}
		if k, _, err := Extract(&c); err != nil || k.IMSI != imsiA {
			t.Errorf("op %d bare IMSI: %+v %v", op, k, err)
		}
	}
}

func TestExtractMalformed(t *testing.T) {
	bad := [][]byte{
		tlv(0x30, tlv(0x04, []byte{0x1A, 0x2B, 0x3C})),      // non-decimal nibbles
		tlv(0x30, tlv(0x04, []byte{0x00})),                  // too short
		tlv(0x30, tlv(0x04, bytes.Repeat([]byte{0x11}, 9))), // too long
		{0x30, 0x05, 0x04},                                  // truncated
		{0x30, 0x80, 0x04, 0x00, 0x00, 0x00},                // indefinite
		tlv(0x04, EncodeIMSI(imsiA)),                        // valid bare IMSI, used below with SRI-SM (wants SEQUENCE)
	}
	for i, p := range bad {
		for op := range opNames {
			c := tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: op, Param: p}
			_, _, _ = Extract(&c) // must not panic
		}
		c := tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: OpUpdateLocation, Param: p}
		if i < 5 {
			if _, ok, err := Extract(&c); !ok || !errors.Is(err, ErrMalformed) {
				t.Errorf("case %d: err=%v ok=%v", i, err, ok)
			}
		}
	}
	if _, ok, _ := Extract(&tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: 99}); ok {
		t.Error("unsupported op reported ok")
	}
	if _, ok, _ := Extract(&tcap.Component{Type: tcap.ReturnResultLast, HasOpCode: true, OpCode: 2}); ok {
		t.Error("non-invoke reported ok")
	}
}

func TestRouteOperationsAndDialogue(t *testing.T) {
	tests := []struct {
		name  string
		op    int
		imsi  string
		ms    string
		sca   string
		wantP uint32
		rule  string
	}{
		{"UL->A", OpUpdateLocation, imsiA, "", "", pcHLRA, "hlr-a"},
		{"UL->B", OpUpdateLocation, imsiB, "", "", pcHLRB, "hlr-b"},
		{"CL", OpCancelLocation, imsiA, "", "", pcHLRA, "hlr-a"},
		{"ISD", OpInsertSubscriberData, imsiB, "", "", pcHLRB, "hlr-b"},
		{"SAI", OpSendAuthenticationInfo, imsiA, "", "", pcHLRA, "hlr-a"},
		{"UGL", OpUpdateGprsLocation, imsiB, "", "", pcHLRB, "hlr-b"},
		{"SRI-SM", OpSendRoutingInfoForSM, "", msisdn, scaX, pcHLRC, "hlr-c"},
		{"MT-FSM", OpMTForwardSM, imsiA, "", scaX, pcSMSC, "smsc"},
		{"MO-FSM", OpMOForwardSM, imsiA, msisdn, scaX, pcSMSC, "smsc"},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := testRouter(t, nil)
			otid := byte(i + 1)
			in := toSCCP(t, begin(tc.op, otid, tc.imsi, tc.ms, tc.sca), "99999000999") // shared sponsor GT
			orig := in.Clone()
			d, err := r.Route(in, pcOrig, nil)
			if err != nil || d == nil {
				t.Fatalf("begin: %v %v", d, err)
			}
			if d.DPC != tc.wantP || d.Rule != tc.rule || !d.Msg.Called.HasPC || d.Msg.Called.PC != tc.wantP {
				t.Fatalf("decision %+v called %+v", d, d.Msg.Called)
			}
			if !bytes.Equal(d.Msg.Data, orig.Data) || in.Called != orig.Called {
				t.Fatal("input mutated or TCAP payload altered")
			}
			if r.Tracker.Len() != 1 {
				t.Fatalf("tracker len %d", r.Tracker.Len())
			}

			// Reply Continue from the destination: not rerouted, but learned.
			dtid := []byte{0, 0, 9, otid}
			cont := &tcap.Message{Type: tcap.Continue, OTID: dtid, DTID: []byte{0, 0, 0, otid}}
			if d, err := r.Route(toSCCP(t, cont, "99999777000"), tc.wantP, nil); d != nil || err != nil {
				t.Fatalf("reply: %v %v", d, err)
			}
			// Originator's follow-up carries only the destination's TID: same destination.
			follow := &tcap.Message{Type: tcap.Continue, OTID: []byte{0, 0, 0, otid}, DTID: dtid}
			d, err = r.Route(toSCCP(t, follow, "99999000999"), pcOrig, nil)
			if err != nil || d == nil || d.DPC != tc.wantP || d.Msg.Called.PC != tc.wantP {
				t.Fatalf("follow-up: %+v %v", d, err)
			}
			end := &tcap.Message{Type: tcap.End, DTID: dtid}
			if d, err = r.Route(toSCCP(t, end, "99999000999"), pcOrig, nil); err != nil || d == nil || d.DPC != tc.wantP {
				t.Fatalf("end: %+v %v", d, err)
			}
			if r.Tracker.Len() != 0 {
				t.Fatalf("transaction not released: %d", r.Tracker.Len())
			}
			if d, _ := r.Route(toSCCP(t, end, "99999000999"), pcOrig, nil); d != nil {
				t.Fatal("End after release was routed")
			}
		})
	}
}

func TestRewriteGTAndSSN(t *testing.T) {
	r := testRouter(t, nil)
	d, err := r.Route(toSCCP(t, begin(OpUpdateLocation, 1, imsiB, "", ""), "99999000999"), pcOrig, nil)
	if err != nil || d == nil {
		t.Fatal(d, err)
	}
	c := d.Msg.Called
	if c.Digits != "99999000001" || !c.RouteOnSSN || c.SSN != 6 || c.PC != pcHLRB {
		t.Fatalf("called %+v", c)
	}
}

func TestAbortReleasesAndNoRulePasses(t *testing.T) {
	r := testRouter(t, nil)
	if _, err := r.Route(toSCCP(t, begin(OpUpdateLocation, 1, imsiA, "", ""), "1"), pcOrig, nil); err != nil {
		t.Fatal(err)
	}
	ab := &tcap.Message{Type: tcap.Abort, DTID: []byte{0, 0, 0, 1}}
	if d, _ := r.Route(toSCCP(t, ab, "1"), pcHLRA, nil); d != nil { // abort from destination
		t.Fatal("reply routed by MAP")
	}
	if r.Tracker.Len() != 0 {
		t.Fatal("abort did not release")
	}
	// IMSI with no matching rule falls through to GTT.
	if d, err := r.Route(toSCCP(t, begin(OpUpdateLocation, 2, "310150123456789", "", ""), "1"), pcOrig, nil); d != nil || err != nil {
		t.Fatalf("unexpected %v %v", d, err)
	}
}

func TestPassThroughCases(t *testing.T) {
	r := testRouter(t, nil)
	m := toSCCP(t, begin(OpUpdateLocation, 1, imsiA, "", ""), "1")
	m.Called.RouteOnSSN, m.Called.HasSSN, m.Called.SSN = true, true, 6
	if d, err := r.Route(m, pcOrig, nil); d != nil || err != nil {
		t.Fatal("route-on-SSN must not be inspected")
	}
	m = toSCCP(t, begin(OpUpdateLocation, 1, imsiA, "", ""), "1")
	m.Data = []byte{0xFF, 0x00, 0x01}
	if d, err := r.Route(m, pcOrig, nil); d != nil || err != nil || r.Stats.Malformed.Load() != 1 {
		t.Fatalf("malformed TCAP: %v %v malformed=%d", d, err, r.Stats.Malformed.Load())
	}
	// Malformed MAP argument inside valid TCAP.
	b := begin(OpUpdateLocation, 1, imsiA, "", "")
	b.Components[0].Param = []byte{0x30, 0x03, 0x04, 0x01, 0x00}
	if d, err := r.Route(toSCCP(t, b, "1"), pcOrig, nil); d != nil || err != nil || r.Stats.Malformed.Load() != 2 {
		t.Fatalf("malformed MAP: %v %v", d, err)
	}
}

type avail map[uint32]bool

func (a avail) Available(pc uint32) bool { return a[pc] }

func TestUnavailableAndHopCounter(t *testing.T) {
	r := testRouter(t, nil)
	_, err := r.Route(toSCCP(t, begin(OpUpdateLocation, 1, imsiA, "", ""), "1"), pcOrig, avail{})
	var re *gtt.RouteError
	if !errors.As(err, &re) || re.Cause != sccp.CauseMTPFailure {
		t.Fatalf("want MTP failure, got %v", err)
	}
	if r.Tracker.Len() != 0 {
		t.Fatal("failed route must not be tracked")
	}
	m := toSCCP(t, begin(OpUpdateLocation, 2, imsiA, "", ""), "1")
	m.Type, m.HopCounter = sccp.TypeXUDT, 1
	_, err = r.Route(m, pcOrig, avail{pcHLRA: true})
	if !errors.As(err, &re) || re.Cause != sccp.CauseHopCounterViolation {
		t.Fatalf("want hop violation, got %v", err)
	}
	m.HopCounter = 5
	d, err := r.Route(m, pcOrig, avail{pcHLRA: true})
	if err != nil || d.Msg.HopCounter != 4 || m.HopCounter != 5 {
		t.Fatalf("hop: %+v %v", d, err)
	}
}

func TestBuildRejects(t *testing.T) {
	ok := Rule{Name: "a", Key: KeyIMSI, Prefix: "001", DPC: 1}
	for name, rs := range map[string][]Rule{
		"noname":   {{Key: KeyIMSI, Prefix: "1", DPC: 1}},
		"dup name": {ok, ok},
		"dup pfx":  {ok, {Name: "b", Key: KeyIMSI, Prefix: "001", DPC: 2}},
		"badkey":   {{Name: "a", Prefix: "1", DPC: 1}},
		"nopfx":    {{Name: "a", Key: KeyIMSI, DPC: 1}},
		"dpc0":     {{Name: "a", Key: KeyIMSI, Prefix: "1"}},
		"dpc big":  {{Name: "a", Key: KeyIMSI, Prefix: "1", DPC: 1 << 14}},
		"badop":    {{Name: "a", Key: KeyIMSI, Prefix: "1", DPC: 1, Ops: []int{99}}},
	} {
		if _, err := Build(rs); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Same prefix is fine for disjoint operations.
	if _, err := Build([]Rule{
		{Name: "a", Key: KeyIMSI, Prefix: "1", DPC: 1, Ops: []int{OpUpdateLocation}},
		{Name: "b", Key: KeyIMSI, Prefix: "1", DPC: 2, Ops: []int{OpCancelLocation}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKeyKind("nope"); err == nil {
		t.Error("ParseKeyKind accepted junk")
	}
}

// hairpinRouter builds a router from rules for the zero-GT MO-SMS hairpin tests.
func hairpinRouter(t *testing.T, rules ...Rule) *Router {
	t.Helper()
	tbl, err := Build(rules)
	if err != nil {
		t.Fatal(err)
	}
	return New(tbl, nil)
}

func moBegin(t *testing.T, otid byte) *sccp.Message {
	t.Helper()
	return toSCCP(t, begin(OpMOForwardSM, otid, imsiA, msisdn, scaX), scaX)
}

func TestLoopGuardFallsThroughToGTT(t *testing.T) {
	const pcLocal, pcSponsor = 4001, 4002
	r := hairpinRouter(t, Rule{Name: "intercept", Ops: []int{OpMOForwardSM}, Key: KeySCA, Prefix: "99999000", DPC: pcLocal, SSN: 8})
	d, err := r.Route(moBegin(t, 1), pcSponsor, nil)
	if err != nil || d == nil || d.DPC != pcLocal {
		t.Fatalf("sponsor leg: %+v %v", d, err)
	}
	// The hairpinned leg arrives from the rule's own DPC: no MAP routing.
	d, err = r.Route(moBegin(t, 2), pcLocal, nil)
	if err != nil || d != nil {
		t.Fatalf("hairpin leg looped: %+v %v", d, err)
	}
	if r.Stats.Routed.Load() != 1 || r.Stats.Passed.Load() != 1 {
		t.Errorf("stats routed=%d passed=%d", r.Stats.Routed.Load(), r.Stats.Passed.Load())
	}
}

func TestSourceOPCScoping(t *testing.T) {
	r := hairpinRouter(t, Rule{Name: "scoped", Ops: []int{OpMOForwardSM}, Key: KeySCA, Prefix: "99999000", DPC: 4001, SourceOPCs: []uint32{4002, 4003}})
	for _, from := range []uint32{4002, 4003} {
		if d, err := r.Route(moBegin(t, 1), from, nil); err != nil || d == nil || d.DPC != 4001 {
			t.Errorf("from %d: %+v %v", from, d, err)
		}
	}
	if d, err := r.Route(moBegin(t, 2), 4009, nil); err != nil || d != nil {
		t.Errorf("non-matching source routed: %+v %v", d, err)
	}
}

func TestDisjointSourceOPCRules(t *testing.T) {
	base := Rule{Ops: []int{OpMOForwardSM}, Key: KeySCA, Prefix: "99999000"}
	mk := func(name string, dpc uint32, src ...uint32) Rule {
		r := base
		r.Name, r.DPC, r.SourceOPCs = name, dpc, src
		return r
	}
	r := hairpinRouter(t, mk("a", 4001, 4002), mk("b", 4005, 4003))
	if d, _ := r.Route(moBegin(t, 1), 4002, nil); d == nil || d.DPC != 4001 {
		t.Errorf("rule a: %+v", d)
	}
	if d, _ := r.Route(moBegin(t, 2), 4003, nil); d == nil || d.DPC != 4005 {
		t.Errorf("rule b: %+v", d)
	}
	for name, rs := range map[string][]Rule{
		"overlap":      {mk("a", 4001, 4002, 4003), mk("b", 4005, 4003)},
		"both open":    {mk("a", 4001), mk("b", 4005)},
		"open+scoped":  {mk("a", 4001), mk("b", 4005, 4003)},
		"scoped+open":  {mk("a", 4001, 4003), mk("b", 4005)},
		"identical":    {mk("a", 4001, 4002), mk("b", 4001, 4002)},
		"bad source":   {mk("a", 4001, 0)},
		"bad source 2": {mk("a", 4001, 1<<14)},
	} {
		if _, err := Build(rs); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestTrackerTTLAndBound(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	adv := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	tr := NewTracker(2, 10*time.Second, clock)
	tgt := Target{DPC: pcHLRA}
	for i := byte(1); i <= 3; i++ {
		tr.Begin(pcOrig, []byte{i}, tgt, "r")
	}
	if tr.Len() != 2 || tr.Stats.Evicted.Load() != 1 {
		t.Fatalf("bound: len=%d evicted=%d", tr.Len(), tr.Stats.Evicted.Load())
	}
	if _, ok := tr.Update(pcHLRA, &tcap.Message{Type: tcap.Continue, DTID: []byte{1}}); ok {
		t.Fatal("oldest entry should have been evicted")
	}
	adv(6 * time.Second)
	if _, ok := tr.Update(pcHLRA, &tcap.Message{Type: tcap.Continue, DTID: []byte{2}, OTID: []byte{9}}); !ok {
		t.Fatal("entry 2 should be live and refreshed")
	}
	adv(6 * time.Second) // entry 3 is now 12s old, entry 2 only 6s since refresh
	if tr.Len() != 1 || tr.Stats.Expired.Load() != 1 {
		t.Fatalf("expiry: len=%d expired=%d", tr.Len(), tr.Stats.Expired.Load())
	}
	adv(time.Minute)
	if n := tr.Sweep(); n != 1 || tr.Len() != 0 {
		t.Fatalf("sweep: %d", n)
	}
}

func TestTrackerCollision(t *testing.T) {
	tr := NewTracker(10, time.Minute, nil)
	tgt := Target{DPC: pcHLRA}
	if !tr.Begin(1, []byte{7}, tgt, "r") || tr.Begin(2, []byte{7}, tgt, "r") {
		t.Fatal("different originator with same dest+OTID must be refused")
	}
	if !tr.Begin(1, []byte{7}, tgt, "r") || tr.Len() != 1 {
		t.Fatal("same originator reusing OTID must replace")
	}
	if tr.Stats.Collisions.Load() != 1 {
		t.Fatal("collision not counted")
	}
}

func TestConcurrentRouting(t *testing.T) {
	r := testRouter(t, NewTracker(64, time.Minute, nil))
	tbl, _ := Build([]Rule{{Name: "hlr-a", Key: KeyIMSI, Prefix: "00101", DPC: pcHLRA}})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				otid := byte(i)
				_, _ = r.Route(toSCCP(t, begin(OpUpdateLocation, otid, imsiA, "", ""), "1"), uint32(100+g), nil)
				c := &tcap.Message{Type: tcap.Continue, OTID: []byte{byte(g), otid}, DTID: []byte{0, 0, 0, otid}}
				_, _ = r.Route(toSCCP(t, c, "1"), pcHLRA, nil)
				e := &tcap.Message{Type: tcap.End, DTID: []byte{byte(g), otid}}
				_, _ = r.Route(toSCCP(t, e, "1"), uint32(100+g), nil)
				if i%50 == 0 {
					r.Reload(tbl)
				}
				r.Tracker.Sweep()
			}
		}(g)
	}
	wg.Wait()
	if r.Tracker.Len() > 64 {
		t.Fatalf("tracker exceeded bound: %d", r.Tracker.Len())
	}
}

// FuzzExtractMAP feeds arbitrary bytes through TCAP decode and MAP key
// extraction for every supported operation; nothing may panic.
func FuzzExtractMAP(f *testing.F) {
	for op := range opNames {
		f.Add(op, params(op, imsiA, msisdn, scaX))
	}
	f.Add(OpUpdateLocation, []byte{0x30, 0x80, 0x04, 0x01, 0x00, 0x00, 0x00})
	f.Add(OpCancelLocation, []byte{0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x00})
	f.Fuzz(func(t *testing.T, op int, param []byte) {
		c := tcap.Component{Type: tcap.Invoke, HasOpCode: true, OpCode: op, Param: param}
		k, ok, err := Extract(&c)
		if ok && err == nil {
			for _, s := range []string{k.IMSI, k.MSISDN, k.SCA} {
				for _, ch := range s {
					if ch < '0' || ch > '9' {
						t.Fatalf("non-digit in %q", s)
					}
				}
			}
		}
	})
}

// FuzzRoute drives the full inspection path with arbitrary SCCP user data.
func FuzzRoute(f *testing.F) {
	f.Add(params(OpUpdateLocation, imsiA, "", ""))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := testRouter(t, nil)
		m := &sccp.Message{Type: sccp.TypeUDT,
			Called: sccp.Address{GTI: sccp.GTI4, NP: 1, NAI: 4, Digits: "1"}, Data: data}
		_, _ = r.Route(m, pcOrig, nil)
	})
}
