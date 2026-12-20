package stp

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// rawPeer is an SG-side ASP tracked by an AS plus the remote end of its
// association, on which tests read every message the STP sends.
type rawPeer struct {
	sg *ASP
	as *AS
	c  m3ua.Conn
	rx chan *m3ua.Message
}

func newRawPeer(t *testing.T, as *AS, name string) *rawPeer {
	t.Helper()
	c1, c2 := m3ua.Pipe()
	p := &rawPeer{c: c2, as: as, rx: make(chan *m3ua.Message, 64)}
	p.sg = NewASP(c1, ASPConfig{Name: name})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = p.sg.Run(ctx) }()
	as.Track(p.sg)
	go func() {
		for {
			m, err := m3ua.Recv(c2)
			if err != nil {
				return
			}
			p.rx <- m
		}
	}()
	t.Cleanup(func() { cancel(); _ = c2.Close(); <-p.sg.Done() })
	return p
}

// next waits for a message satisfying pred, skipping others.
func (p *rawPeer) next(t *testing.T, pred func(*m3ua.Message) bool) *m3ua.Message {
	t.Helper()
	dl := time.After(2 * time.Second)
	for {
		select {
		case m := <-p.rx:
			if pred(m) {
				return m
			}
		case <-dl:
			t.Fatal("timed out waiting for message")
			return nil
		}
	}
}

func ofType(ty m3ua.Type) func(*m3ua.Message) bool {
	return func(m *m3ua.Message) bool { return m.Type == ty }
}

// activate runs ASPUP/ASPAC with the given traffic mode (0 = no parameter).
func (p *rawPeer) activate(t *testing.T, mode uint32) {
	t.Helper()
	_ = m3ua.Send(p.c, m3ua.NewASPSM(m3ua.TypeASPUP))
	p.next(t, ofType(m3ua.TypeASPUPAck))
	var params []m3ua.Param
	if mode != 0 {
		params = append(params, m3ua.TrafficModeParam(mode))
	}
	_ = m3ua.Send(p.c, m3ua.NewASPTM(m3ua.TypeASPAC, params...))
	p.next(t, ofType(m3ua.TypeASPACAck))
	waitState(t, p.sg, ASPActive)
	// The AS learns of the state change asynchronously via Track.
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(time.Millisecond) {
		for _, a := range p.as.ActiveASPs() {
			if a == p.sg {
				return
			}
		}
	}
	t.Fatal("AS did not register the active ASP")
}

func status(m *m3ua.Message) (typ, info uint16) {
	v, ok := m.Find(m3ua.TagStatus)
	if !ok || len(v) != 4 {
		return 0, 0
	}
	return uint16(v[0])<<8 | uint16(v[1]), uint16(v[2])<<8 | uint16(v[3])
}

func waitAS(t *testing.T, as *AS, want ASState) {
	t.Helper()
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(time.Millisecond) {
		if as.State() == want {
			return
		}
	}
	t.Fatalf("AS state = %v, want %v", as.State(), want)
}

func pd(sls uint8) *m3ua.ProtocolData {
	return &m3ua.ProtocolData{OPC: 2001, DPC: 2002, SI: 3, NI: 2, SLS: sls, Data: []byte{1}}
}

func isData(m *m3ua.Message) bool { return m.Type == m3ua.TypeDATA }

func TestOverrideDemotesPreviousActiveASP(t *testing.T) {
	as := NewAS("as-doc", nil)
	p1, p2 := newRawPeer(t, as, "a"), newRawPeer(t, as, "a")
	p1.activate(t, m3ua.TrafficOverride)
	p2.activate(t, m3ua.TrafficOverride)

	m := p1.next(t, func(m *m3ua.Message) bool { return m.Type == m3ua.TypeNTFY })
	if ty, info := status(m); ty != m3ua.StatusTypeOther || info != m3ua.StatusAltASPActive {
		t.Fatalf("ntfy = %d/%d, want Other/Alternate ASP Active", ty, info)
	}
	waitState(t, p1.sg, ASPInactive)
	if act := as.ActiveASPs(); len(act) != 1 || act[0] != p2.sg {
		t.Fatalf("active = %v, want only the new ASP", act)
	}
	if as.Stats.Demoted.Load() != 1 {
		t.Fatalf("demoted = %d", as.Stats.Demoted.Load())
	}
	// All traffic, whatever the SLS, goes to the single active ASP.
	for sls := uint8(0); sls < 4; sls++ {
		if err := as.Send(pd(sls), nil, nil); err != nil {
			t.Fatal(err)
		}
		p2.next(t, isData)
	}
}

func TestLoadshareSLSAndFailover(t *testing.T) {
	as := NewAS("as-doc", nil)
	p1, p2 := newRawPeer(t, as, "a"), newRawPeer(t, as, "a")
	p1.activate(t, m3ua.TrafficLoadshare)
	p2.activate(t, m3ua.TrafficLoadshare)
	if len(as.ActiveASPs()) != 2 {
		t.Fatal("want two active ASPs")
	}
	for sls, p := range []*rawPeer{p1, p2} {
		if err := as.Send(pd(uint8(sls)), nil, nil); err != nil {
			t.Fatal(err)
		}
		p.next(t, isData)
	}
	// Break ASP 1's transport: SLS 0 now fails over to ASP 2.
	_ = p1.sg.conn.Close()
	for i := 0; i < 3; i++ {
		if err := as.Send(pd(0), nil, nil); err != nil {
			t.Fatalf("failover send: %v", err)
		}
		p2.next(t, isData)
	}
}

func TestLoadshareFailoverWhenSendFails(t *testing.T) {
	as := NewAS("as-doc", nil)
	good := newRawPeer(t, as, "a")
	good.activate(t, m3ua.TrafficLoadshare)
	// A member whose SendData fails but that the AS still believes Active.
	c1, c2 := m3ua.Pipe()
	_ = c2.Close()
	bad := NewASP(c1, ASPConfig{Name: "a"})
	bad.state.Store(int32(ASPActive))
	as.mu.Lock()
	as.asps[bad] = ASPActive
	as.mu.Unlock()
	bad.seq = 0 // sorts first: SLS 0 selects it
	if act := as.ActiveASPs(); act[0] != bad {
		t.Fatal("bad ASP should sort first")
	}
	if err := as.Send(pd(0), nil, nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	good.next(t, isData)
	if as.Stats.Failover.Load() != 1 {
		t.Fatalf("failover = %d", as.Stats.Failover.Load())
	}
}

func TestBroadcastFansOut(t *testing.T) {
	as := NewAS("as-doc", nil)
	p1, p2 := newRawPeer(t, as, "a"), newRawPeer(t, as, "a")
	p1.activate(t, m3ua.TrafficBroadcast)
	p2.activate(t, m3ua.TrafficBroadcast)
	if err := as.Send(pd(0), nil, nil); err != nil {
		t.Fatal(err)
	}
	p1.next(t, isData)
	p2.next(t, isData)
	if err := as.Send(pd(1), p1.sg, nil); err != nil { // excluded sender is skipped
		t.Fatal(err)
	}
	p2.next(t, isData)
}

func TestFixedTrafficModeOverridesASPAC(t *testing.T) {
	as := NewAS("as-doc", nil)
	as.SetTrafficMode(m3ua.TrafficBroadcast)
	p := newRawPeer(t, as, "a")
	p.activate(t, m3ua.TrafficLoadshare)
	if as.TrafficMode() != m3ua.TrafficBroadcast {
		t.Fatalf("mode = %d", as.TrafficMode())
	}
}

func TestPendingQueueFlushesOnRecovery(t *testing.T) {
	as := NewAS("as-doc", nil)
	as.SetRecovery(2*time.Second, 2)
	p1 := newRawPeer(t, as, "a")
	p1.activate(t, 0)
	_ = p1.c.Close() // last active ASP drops
	waitAS(t, as, ASPending)

	var dropped atomic.Int32
	drop := func() { dropped.Add(1) }
	for i := 0; i < 2; i++ {
		if err := as.Send(pd(uint8(i)), nil, drop); err != nil {
			t.Fatalf("queue %d: %v", i, err)
		}
	}
	if err := as.Send(pd(2), nil, drop); err != ErrQueueFull {
		t.Fatalf("overflow err = %v", err)
	}
	if as.Pending() != 2 || as.Stats.Overflow.Load() != 1 {
		t.Fatalf("pending=%d overflow=%d", as.Pending(), as.Stats.Overflow.Load())
	}

	p2 := newRawPeer(t, as, "a") // recovery before T(r) expires
	p2.activate(t, 0)
	p2.next(t, isData)
	p2.next(t, isData)
	waitAS(t, as, ASActive)
	for dl := time.Now().Add(2 * time.Second); as.Stats.Flushed.Load() < 2 && time.Now().Before(dl); {
		time.Sleep(time.Millisecond)
	}
	if as.Stats.Flushed.Load() != 2 || dropped.Load() != 0 || as.Pending() != 0 {
		t.Fatalf("flushed=%d dropped=%d pending=%d", as.Stats.Flushed.Load(), dropped.Load(), as.Pending())
	}
}

func TestPendingExpiryDropsQueue(t *testing.T) {
	as := NewAS("as-doc", nil)
	as.SetRecovery(60*time.Millisecond, 8)
	p := newRawPeer(t, as, "a")
	p.activate(t, 0)
	_ = p.c.Close()
	waitAS(t, as, ASPending)
	dropped := make(chan struct{}, 1)
	if err := as.Send(pd(0), nil, func() { dropped <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dropped:
	case <-time.After(2 * time.Second):
		t.Fatal("queued message not dropped on T(r) expiry")
	}
	waitAS(t, as, ASDown)
	if as.Stats.QueueDropped.Load() != 1 || as.Pending() != 0 {
		t.Fatalf("dropped=%d pending=%d", as.Stats.QueueDropped.Load(), as.Pending())
	}
	if err := as.Send(pd(0), nil, nil); err != errNoActiveASP {
		t.Fatalf("send after expiry = %v", err)
	}
}

func TestPendingDisabledGoesStraightDown(t *testing.T) {
	as := NewAS("as-doc", nil)
	as.SetRecovery(0, 0)
	p := newRawPeer(t, as, "a")
	p.activate(t, 0)
	_ = p.c.Close()
	waitAS(t, as, ASDown)
	if err := as.Send(pd(0), nil, nil); err != errNoActiveASP {
		t.Fatalf("err = %v", err)
	}
}

func TestServerEmitsNTFYOnASStateChange(t *testing.T) {
	s := newTestServer(t)
	a, b := m3ua.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.handleConn(ctx, fakeConn{a, &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 2905}})
		close(done)
	}()
	defer func() { cancel(); <-done }()
	rx := make(chan *m3ua.Message, 16)
	go func() {
		for {
			m, err := m3ua.Recv(b)
			if err != nil {
				return
			}
			rx <- m
		}
	}()
	want := func(ty m3ua.Type, info uint16) {
		t.Helper()
		dl := time.After(2 * time.Second)
		for {
			select {
			case m := <-rx:
				if m.Type != m3ua.TypeNTFY {
					continue
				}
				if st, i := status(m); st != m3ua.StatusTypeASStateChange || i != info {
					t.Fatalf("ntfy %d/%d, want AS-state %d", st, i, info)
				}
				return
			case <-dl:
				t.Fatalf("no NTFY %d", info)
			}
		}
	}
	_ = m3ua.Send(b, m3ua.NewASPSM(m3ua.TypeASPUP))
	want(m3ua.TypeNTFY, m3ua.StatusASInactive)
	_ = m3ua.Send(b, m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(1)))
	want(m3ua.TypeNTFY, m3ua.StatusASActive)
	_ = m3ua.Send(b, m3ua.NewASPTM(m3ua.TypeASPIA, m3ua.RoutingContextParam(1)))
	want(m3ua.TypeNTFY, m3ua.StatusASPending)
}
