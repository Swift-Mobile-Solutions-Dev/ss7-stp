package security

import (
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

const (
	opHome    = 2001 // trusted, documentation point code
	opVisited = 2002 // untrusted
)

func baseCfg() *Config {
	return &Config{
		Enabled:     true,
		CallingGTs:  []string{"99999", "00101"},
		CalledGTs:   []string{"99999"},
		TrustedOPCs: []uint32{opHome},
		OriginBindings: map[uint32][]string{
			opHome:    {"99999"},
			opVisited: {"00101"},
		},
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func engine(t testing.TB, cfg *Config) (*Engine, *clock) {
	t.Helper()
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	e := newEngine(clk.now)
	if err := e.Sync(1, cfg); err != nil {
		t.Fatal(err)
	}
	return e, clk
}

func msg(t testing.TB, calling, called string, ops ...int) *sccp.Message {
	t.Helper()
	tm := &tcap.Message{Type: tcap.Begin, OTID: []byte{0, 0, 0, 1}}
	for i, op := range ops {
		tm.Components = append(tm.Components, tcap.Component{
			Type: tcap.Invoke, HasInvokeID: true, InvokeID: i + 1, HasOpCode: true, OpCode: op,
		})
	}
	b, err := tm.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &sccp.Message{
		Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: called},
		Calling: sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: calling},
		Data:    b,
	}
}

func TestFailClosedWithoutPolicy(t *testing.T) {
	e := NewEngine()
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); v.Allow || v.Rule != ReasonNoPolicy {
		t.Fatalf("got %+v", v)
	}
}

func TestDisabledSectionPasses(t *testing.T) {
	e, _ := engine(t, &Config{})
	if v := e.Screen(opVisited, msg(t, "1", "2", 71)); !v.Allow {
		t.Fatalf("disabled section must not screen: %+v", v)
	}
}

func TestEmptyListsDenyEverything(t *testing.T) {
	e, _ := engine(t, &Config{Enabled: true, AllowUnboundOrigin: true})
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); v.Allow || v.Rule != ReasonCallingGT {
		t.Fatalf("got %+v", v)
	}
}

func TestGTAllowlists(t *testing.T) {
	e, _ := engine(t, baseCfg())
	cases := []struct {
		name            string
		opc             uint32
		calling, called string
		rule            string // "" = allowed
	}{
		{"ok", opHome, "99999100", "99999200", ""},
		{"calling not listed", opHome, "55555100", "99999200", ReasonCallingGT},
		{"called not listed", opHome, "99999100", "55555200", ReasonCalledGT},
		{"no calling gt", opHome, "", "99999200", ReasonCallingGT},
		{"no called gt", opHome, "99999100", "", ReasonCalledGT},
	}
	for _, c := range cases {
		v := e.Screen(c.opc, msg(t, c.calling, c.called, 2))
		if (c.rule == "") != v.Allow || v.Rule != c.rule {
			t.Errorf("%s: got %+v want rule %q", c.name, v, c.rule)
		}
	}
}

func TestRestrictedOpsFromUntrusted(t *testing.T) {
	e, _ := engine(t, baseCfg())
	for _, op := range DefaultRestrictedOps {
		if v := e.Screen(opVisited, msg(t, "00101100", "99999200", op)); v.Allow || v.Rule != ReasonRestrictedOp {
			t.Errorf("op %d from untrusted: %+v", op, v)
		}
		if v := e.Screen(opHome, msg(t, "99999100", "99999200", op)); !v.Allow {
			t.Errorf("op %d from trusted: %+v", op, v)
		}
	}
	// A restricted op hidden behind a benign one in the same dialogue.
	if v := e.Screen(opVisited, msg(t, "00101100", "99999200", 2, 71)); v.Allow {
		t.Error("restricted op after benign op must be dropped")
	}
	// UpdateLocation / SendAuthenticationInfo are not restricted.
	for _, op := range []int{2, 56, 45} {
		if v := e.Screen(opVisited, msg(t, "00101100", "99999200", op)); !v.Allow {
			t.Errorf("op %d: %+v", op, v)
		}
	}
}

func TestRestrictedOpsOverride(t *testing.T) {
	cfg := baseCfg()
	cfg.RestrictedOps = []int{56}
	e, _ := engine(t, cfg)
	if v := e.Screen(opVisited, msg(t, "00101100", "99999200", 56)); v.Allow {
		t.Error("overridden op must be restricted")
	}
	if v := e.Screen(opVisited, msg(t, "00101100", "99999200", 71)); !v.Allow {
		t.Error("override replaces the defaults")
	}
}

func TestOriginMismatch(t *testing.T) {
	e, _ := engine(t, baseCfg())
	// Visited OPC claiming a home-network calling GT (spoofing).
	if v := e.Screen(opVisited, msg(t, "99999100", "99999200", 2)); v.Allow || v.Rule != ReasonOriginMismatch {
		t.Fatalf("got %+v", v)
	}
	// Unbound OPC is dropped unless explicitly allowed.
	if v := e.Screen(2003, msg(t, "99999100", "99999200", 2)); v.Allow || v.Rule != ReasonOriginMismatch {
		t.Fatalf("unbound: %+v", v)
	}
	cfg := baseCfg()
	cfg.AllowUnboundOrigin = true
	e2, _ := engine(t, cfg)
	if v := e2.Screen(2003, msg(t, "99999100", "99999200", 2)); !v.Allow {
		t.Fatalf("unbound allowed: %+v", v)
	}
}

func TestMalformedTCAPUntrusted(t *testing.T) {
	e, _ := engine(t, baseCfg())
	m := msg(t, "00101100", "99999200", 2)
	m.Data = []byte{0x62, 0xff, 0x01}
	if v := e.Screen(opVisited, m); v.Allow || v.Rule != ReasonMalformedTCAP {
		t.Fatalf("untrusted: %+v", v)
	}
	m2 := msg(t, "99999100", "99999200", 2)
	m2.Data = []byte{0x62, 0xff, 0x01}
	if v := e.Screen(opHome, m2); !v.Allow {
		t.Fatalf("trusted: %+v", v)
	}
}

func TestPeerRateLimit(t *testing.T) {
	cfg := baseCfg()
	cfg.PeerRate = RateConfig{Rate: 10, Burst: 3}
	e, clk := engine(t, cfg)
	m := msg(t, "00101100", "99999200", 2)
	for i := 0; i < 3; i++ {
		if v := e.Screen(opVisited, m); !v.Allow {
			t.Fatalf("burst msg %d: %+v", i, v)
		}
	}
	if v := e.Screen(opVisited, m); v.Allow || v.Rule != ReasonPeerRate {
		t.Fatalf("over burst: %+v", v)
	}
	// Buckets are per OPC.
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); !v.Allow {
		t.Fatalf("other peer: %+v", v)
	}
	clk.add(200 * time.Millisecond) // refills 2 tokens
	for i := 0; i < 2; i++ {
		if v := e.Screen(opVisited, m); !v.Allow {
			t.Fatalf("refilled msg %d: %+v", i, v)
		}
	}
	if v := e.Screen(opVisited, m); v.Allow {
		t.Fatal("bucket should be empty again")
	}
}

func TestOpVelocityLimit(t *testing.T) {
	cfg := baseCfg()
	cfg.OpRates = map[int]RateConfig{45: {Rate: 1, Burst: 2}}
	e, _ := engine(t, cfg)
	sri := msg(t, "00101100", "99999200", 45)
	for i := 0; i < 2; i++ {
		if v := e.Screen(opVisited, sri); !v.Allow {
			t.Fatalf("msg %d: %+v", i, v)
		}
	}
	if v := e.Screen(opVisited, sri); v.Allow || v.Rule != ReasonOpRate {
		t.Fatalf("got %+v", v)
	}
	// Other opcodes are unaffected.
	if v := e.Screen(opVisited, msg(t, "00101100", "99999200", 2)); !v.Allow {
		t.Fatalf("other op: %+v", v)
	}
}

type denyOp struct{ op int }

func (d denyOp) Name() string { return "denyop" }
func (d denyOp) Screen(ev *Event) Verdict {
	for _, o := range ev.Ops {
		if o == d.op {
			return Drop("")
		}
	}
	return Allow
}

func TestCustomHook(t *testing.T) {
	e, _ := engine(t, baseCfg())
	e.AddHook(denyOp{56})
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 56)); v.Allow || v.Rule != "hook_denyop" {
		t.Fatalf("got %+v", v)
	}
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); !v.Allow {
		t.Fatalf("got %+v", v)
	}
}

func TestSyncReloadAndInvalid(t *testing.T) {
	e, _ := engine(t, baseCfg())
	bad := baseCfg()
	bad.CallingGTs = []string{"not-digits"}
	if err := e.Sync(2, bad); err == nil {
		t.Fatal("invalid config must error")
	}
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); !v.Allow {
		t.Fatal("previous policy must stay in force")
	}
	tight := baseCfg()
	tight.CallingGTs = []string{"11111"}
	if err := e.Sync(3, tight); err != nil {
		t.Fatal(err)
	}
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); v.Allow {
		t.Fatal("reloaded policy must apply")
	}
	if err := e.Sync(2, baseCfg()); err != nil { // stale version ignored
		t.Fatal(err)
	}
	if v := e.Screen(opHome, msg(t, "99999100", "99999200", 2)); v.Allow {
		t.Fatal("stale snapshot must not replace newer policy")
	}
}

func TestConfigValidate(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"bad gt":       func(c *Config) { c.CallingGTs = []string{"12x"} },
		"bad op":       func(c *Config) { c.RestrictedOps = []int{300} },
		"empty bind":   func(c *Config) { c.OriginBindings = map[uint32][]string{1: nil} },
		"rate no brst": func(c *Config) { c.PeerRate = RateConfig{Rate: 5} },
		"neg rate":     func(c *Config) { c.OpRates = map[int]RateConfig{2: {Rate: -1, Burst: 1}} },
	} {
		c := baseCfg()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if err := baseCfg().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCounters(t *testing.T) {
	e, _ := engine(t, baseCfg())
	e.Screen(opHome, msg(t, "99999100", "99999200", 2, 56))
	e.Screen(opVisited, msg(t, "00101100", "99999200", 71))
	ops := e.OpCounts()
	if len(ops) != 3 || ops[0] != (OpCount{2, 1}) || ops[1] != (OpCount{56, 1}) || ops[2] != (OpCount{71, 1}) {
		t.Fatalf("op counts %+v", ops)
	}
	d := e.Drops()
	if len(d) != 1 || d[0] != (Counter{ReasonRestrictedOp, 1}) {
		t.Fatalf("drops %+v", d)
	}
	if e.Screened.Load() != 2 || e.Passed.Load() != 1 {
		t.Fatalf("screened %d passed %d", e.Screened.Load(), e.Passed.Load())
	}
}

func TestConcurrentScreen(t *testing.T) {
	cfg := baseCfg()
	cfg.PeerRate = RateConfig{Rate: 1000, Burst: 1000}
	e, _ := engine(t, cfg)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			m := msg(t, "00101100", "99999200", 2, 45)
			for i := 0; i < 200; i++ {
				e.Screen(opVisited, m)
				if i%50 == 0 {
					_ = e.Sync(uint64(10+g*10+i), cfg)
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkScreen(b *testing.B) {
	e, _ := engine(b, baseCfg())
	m := msg(b, "00101100", "99999200", 2)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Screen(opVisited, m)
	}
}
