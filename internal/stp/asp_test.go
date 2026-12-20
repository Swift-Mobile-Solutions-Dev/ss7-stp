package stp

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

func waitState(t *testing.T, a *ASP, want ASPState) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if a.State() == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("state = %v, want %v", a.State(), want)
}

type pair struct {
	sg, asp *ASP
	reg     *peer.Registry
	got     chan *m3ua.ProtocolData
	dest    *DestTable
	cancel  context.CancelFunc
}

func newPair(t *testing.T, hb time.Duration) *pair {
	t.Helper()
	c1, c2 := m3ua.Pipe()
	p := &pair{reg: peer.NewRegistry(), got: make(chan *m3ua.ProtocolData, 4), dest: NewDestTable()}
	p.sg = NewASP(c1, ASPConfig{Name: "asp-doc", Registry: p.reg, Heartbeat: hb,
		OnData: func(_ *ASP, d *m3ua.ProtocolData) { p.got <- d }})
	p.asp = NewASP(c2, ASPConfig{Name: "sg-doc", Dest: p.dest, Role: RoleASP,
		AllowPC: func(pc uint32) bool { return pc == 2001 }})
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go func() { _ = p.sg.Run(ctx) }()
	go func() { _ = p.asp.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-p.sg.Done(); <-p.asp.Done() })
	return p
}

func TestLifecycle(t *testing.T) {
	p := newPair(t, 0)
	if err := p.asp.SendData(&m3ua.ProtocolData{}); err != ErrNotActive {
		t.Fatalf("send while down: %v", err)
	}
	if err := p.asp.Up(); err != nil {
		t.Fatal(err)
	}
	waitState(t, p.sg, ASPInactive)
	waitState(t, p.asp, ASPInactive)
	if i, _ := p.reg.Get("asp-doc"); i.State != peer.Degraded {
		t.Fatalf("registry state %v", i.State)
	}

	if err := p.asp.Activate(); err != nil {
		t.Fatal(err)
	}
	waitState(t, p.sg, ASPActive)
	waitState(t, p.asp, ASPActive)
	if !p.reg.IsUp("asp-doc") {
		t.Fatal("registry should report up")
	}

	want := &m3ua.ProtocolData{OPC: 1001, DPC: 1002, SI: 3, NI: 2, Data: []byte("tcap")}
	if err := p.asp.SendData(want); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-p.got:
		if d.OPC != 1001 || string(d.Data) != "tcap" {
			t.Fatalf("data %+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no data")
	}

	// BEAT is answered with BEAT-ACK echoing data; the SG should stay active.
	if err := m3ua.Send(p.sg.conn, m3ua.NewASPSM(m3ua.TypeBEAT, m3ua.Param{Tag: m3ua.TagHeartbeatData, Value: []byte{1}})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	waitState(t, p.asp, ASPActive)

	if err := p.asp.Down(); err != nil {
		t.Fatal(err)
	}
	waitState(t, p.sg, ASPDown)
	waitState(t, p.asp, ASPDown)
	if p.reg.IsUp("asp-doc") {
		t.Fatal("registry should report down")
	}
}

func TestDataDroppedWhenNotActive(t *testing.T) {
	p := newPair(t, 0)
	_ = p.asp.Up()
	waitState(t, p.sg, ASPInactive)
	// Bypass the local state guard to emulate a misbehaving peer.
	_ = m3ua.Send(p.asp.conn, m3ua.NewData(&m3ua.ProtocolData{DPC: 1}, nil))
	time.Sleep(50 * time.Millisecond)
	if p.sg.cfg.Stats.Dropped.Load() != 1 {
		t.Fatalf("dropped = %d", p.sg.cfg.Stats.Dropped.Load())
	}
	select {
	case <-p.got:
		t.Fatal("data delivered while inactive")
	default:
	}
}

func TestSSNMUpdatesDestinations(t *testing.T) {
	p := newPair(t, 0)
	_ = p.asp.Up()
	waitState(t, p.asp, ASPInactive)
	const pc = 2001
	if p.dest.Available(pc) {
		t.Fatal("unknown pc must be unavailable")
	}
	_ = m3ua.Send(p.sg.conn, m3ua.NewSSNM(m3ua.TypeDAVA, nil, m3ua.AffectedPC{PC: pc}))
	waitDest(t, p.dest, pc, DestAvailable)
	_ = m3ua.Send(p.sg.conn, m3ua.NewSSNM(m3ua.TypeDUNA, nil, m3ua.AffectedPC{PC: pc}))
	waitDest(t, p.dest, pc, DestUnavailable)
	_ = m3ua.Send(p.sg.conn, m3ua.NewSSNM(m3ua.TypeDUPU, nil, m3ua.AffectedPC{PC: pc}))
	waitDest(t, p.dest, pc, DestUserUnavailable)

	// A point code outside the allowlist is ignored and counted as a drop.
	_ = m3ua.Send(p.sg.conn, m3ua.NewSSNM(m3ua.TypeDAVA, nil, m3ua.AffectedPC{PC: 2999}))
	for i := 0; i < 500 && p.asp.cfg.Stats.Dropped.Load() == 0; i++ {
		time.Sleep(2 * time.Millisecond)
	}
	if p.asp.cfg.Stats.Dropped.Load() != 1 || p.dest.Available(2999) || p.dest.Len() != 1 {
		t.Fatalf("unscreened pc accepted: dropped=%d len=%d", p.asp.cfg.Stats.Dropped.Load(), p.dest.Len())
	}
}

func TestDestTableCap(t *testing.T) {
	d := NewDestTableLimit(2)
	if !d.Set(1, DestAvailable) || !d.Set(2, DestAvailable) {
		t.Fatal("set within cap failed")
	}
	if d.Set(3, DestAvailable) || d.SetCongested(3, true) || d.Len() != 2 {
		t.Fatal("table grew past cap")
	}
	if !d.Set(1, DestUnavailable) { // existing entries remain updatable
		t.Fatal("update of existing entry refused")
	}
}

func TestUnsolicitedAcksIgnoredOnSGSide(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	sg := NewASP(c1, ASPConfig{Name: "sg-side"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sg.Run(ctx) }()
	drain := func() {
		for {
			if _, err := c2.ReadMessage(); err != nil {
				return
			}
		}
	}
	go drain()

	// Unsolicited ACKs while Down must not change state.
	_ = m3ua.Send(c2, m3ua.NewASPSM(m3ua.TypeASPUPAck))
	_ = m3ua.Send(c2, m3ua.NewASPTM(m3ua.TypeASPACAck))
	time.Sleep(50 * time.Millisecond)
	if sg.State() != ASPDown {
		t.Fatalf("state = %v after unsolicited ACKs", sg.State())
	}

	// Properly up (Inactive); an unsolicited ASPAC-ACK must not activate.
	_ = m3ua.Send(c2, m3ua.NewASPSM(m3ua.TypeASPUP))
	waitState(t, sg, ASPInactive)
	_ = m3ua.Send(c2, m3ua.NewASPTM(m3ua.TypeASPACAck))
	time.Sleep(50 * time.Millisecond)
	if sg.State() != ASPInactive {
		t.Fatalf("state = %v, want inactive", sg.State())
	}
	if sg.cfg.Stats.Unexpected.Load() != 3 {
		t.Fatalf("unexpected = %d", sg.cfg.Stats.Unexpected.Load())
	}
}

func TestASPRoleRejectsUnsolicitedAck(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	asp := NewASP(c1, ASPConfig{Name: "asp-side", Role: RoleASP})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = asp.Run(ctx) }()
	go func() {
		for {
			if _, err := c2.ReadMessage(); err != nil {
				return
			}
		}
	}()
	_ = m3ua.Send(c2, m3ua.NewASPSM(m3ua.TypeASPUPAck)) // we never sent ASPUP
	time.Sleep(50 * time.Millisecond)
	if asp.State() != ASPDown {
		t.Fatalf("state = %v", asp.State())
	}
}

func TestASPUPTimeoutClosesIdleAssociation(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	defer c2.Close()
	sg := NewASP(c1, ASPConfig{Name: "idle", ASPUPTimeout: 30 * time.Millisecond}) // no heartbeat
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sg.Run(ctx) }()
	select {
	case <-sg.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("association that never sent ASPUP was not closed")
	}
}

func TestDataRoutingContextEnforced(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	got := make(chan *m3ua.ProtocolData, 2)
	sg := NewASP(c1, ASPConfig{Name: "rc", AllowedRCs: []uint32{1},
		OnData: func(_ *ASP, d *m3ua.ProtocolData) { got <- d }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sg.Run(ctx) }()
	_ = m3ua.Send(c2, m3ua.NewASPSM(m3ua.TypeASPUP))
	_, _ = m3ua.Recv(c2)
	_ = m3ua.Send(c2, m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(1)))
	_, _ = m3ua.Recv(c2)
	waitState(t, sg, ASPActive)

	bad := uint32(42)
	for _, rc := range []*uint32{nil, &bad} { // missing and wrong RC
		_ = m3ua.Send(c2, m3ua.NewData(&m3ua.ProtocolData{OPC: 1, DPC: 2}, rc))
		if m, err := m3ua.Recv(c2); err != nil || m.Type != m3ua.TypeERR {
			t.Fatalf("got %v %v", m, err)
		} else if v, ok := m.Find(m3ua.TagErrorCode); !ok || len(v) != 4 || binary.BigEndian.Uint32(v) != 0x19 {
			t.Fatalf("bad-RC ERR code = %x, want 0x19 (Invalid Routing Context)", v)
		}
	}
	if sg.cfg.Stats.Dropped.Load() != 2 {
		t.Fatalf("dropped = %d", sg.cfg.Stats.Dropped.Load())
	}
	good := uint32(1)
	_ = m3ua.Send(c2, m3ua.NewData(&m3ua.ProtocolData{OPC: 1, DPC: 2}, &good))
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("valid-RC data not delivered")
	}
}

func waitDest(t *testing.T, d *DestTable, pc uint32, want DestState) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if d.State(pc) == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("dest %d = %v want %v", pc, d.State(pc), want)
}

func TestHeartbeatTimeoutClosesAssociation(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	reg := peer.NewRegistry()
	sg := NewASP(c1, ASPConfig{Name: "silent", Registry: reg, Heartbeat: 20 * time.Millisecond, BeatTimeout: 40 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sg.Run(ctx) }()
	// Peer brings the ASP up, then ignores everything (drains but never answers).
	_ = m3ua.Send(c2, m3ua.NewASPSM(m3ua.TypeASPUP))
	go func() {
		for {
			if _, err := c2.ReadMessage(); err != nil {
				return
			}
		}
	}()
	select {
	case <-sg.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat timeout did not terminate association")
	}
	if reg.IsUp("silent") || sg.State() != ASPDown {
		t.Fatal("expected down after timeout")
	}
}

func TestMalformedCounted(t *testing.T) {
	c1, c2 := m3ua.Pipe()
	sg := NewASP(c1, ASPConfig{Name: "x"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sg.Run(ctx) }()
	// Valid frame length, invalid parameter.
	_ = c2.WriteMessage([]byte{1, 0, 3, 1, 0, 0, 0, 12, 0, 6, 0, 2})
	time.Sleep(50 * time.Millisecond)
	if sg.cfg.Stats.Malformed.Load() != 1 {
		t.Fatalf("malformed = %d", sg.cfg.Stats.Malformed.Load())
	}
}

func TestASAggregation(t *testing.T) {
	var last ASState
	as := NewAS("as-doc", func(s ASState) { last = s })
	a, b := &ASP{}, &ASP{}
	as.Update(a, ASPInactive)
	if as.State() != ASInactive || last != ASInactive {
		t.Fatalf("state %v", as.State())
	}
	as.Update(b, ASPActive)
	if as.State() != ASActive || len(as.ActiveASPs()) != 1 {
		t.Fatalf("state %v", as.State())
	}
	as.Update(b, ASPDown)
	as.Update(a, ASPDown)
	if as.State() != ASDown {
		t.Fatalf("state %v", as.State())
	}
}
