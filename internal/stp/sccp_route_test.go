package stp

import (
	"context"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// activePair returns an SG-side ASP (the server's view) and the remote ASP,
// both Active; data received by the remote ASP is delivered on the channel.
func activePair(t *testing.T) (sg *ASP, got chan *m3ua.ProtocolData) {
	t.Helper()
	c1, c2 := m3ua.Pipe()
	got = make(chan *m3ua.ProtocolData, 4)
	sg = NewASP(c1, ASPConfig{Name: "sg"})
	asp := NewASP(c2, ASPConfig{Name: "asp", Role: RoleASP,
		OnData: func(_ *ASP, d *m3ua.ProtocolData) { got <- d }})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = sg.Run(ctx) }()
	go func() { _ = asp.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-sg.Done(); <-asp.Done() })
	if err := asp.Up(); err != nil {
		t.Fatal(err)
	}
	waitState(t, sg, ASPInactive)
	if err := asp.Activate(); err != nil {
		t.Fatal(err)
	}
	waitState(t, sg, ASPActive)
	waitState(t, asp, ASPActive)
	return sg, got
}

func sccpData(t *testing.T, digits string) *m3ua.ProtocolData {
	t.Helper()
	m := &sccp.Message{
		Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: digits},
		Calling: sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 8},
		Data:    []byte{0x62},
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &m3ua.ProtocolData{OPC: 2001, DPC: 1000, SI: 3, NI: 2, Data: b}
}

func recv(t *testing.T, ch chan *m3ua.ProtocolData) *m3ua.ProtocolData {
	t.Helper()
	select {
	case d := <-ch:
		return d
	case <-time.After(2 * time.Second):
		t.Fatal("no data")
		return nil
	}
}

func TestForwardSLSStableAndNoHairpin(t *testing.T) {
	s := newTestServer(t)
	sg1, rx1 := activePair(t)
	sg2, rx2 := activePair(t)
	as := s.as("asp-b")
	as.Update(sg1, ASPActive)
	as.Update(sg2, ASPActive)
	act := as.ActiveASPs()
	if len(act) != 2 || act[0] != sg1 || act[1] != sg2 {
		t.Fatalf("unstable order: %v", act)
	}
	m := &sccp.Message{Type: sccp.TypeUDT,
		Called:  sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 6},
		Calling: sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 8}, Data: []byte{1}}
	rx := map[uint8]chan *m3ua.ProtocolData{0: rx1, 1: rx2}
	for sls := uint8(0); sls < 2; sls++ {
		for i := 0; i < 3; i++ {
			d := &m3ua.ProtocolData{OPC: 2001, SI: 3, NI: 2, SLS: sls}
			if err := s.forward(nil, 2002, d, m); err != nil {
				t.Fatal(err)
			}
			recv(t, rx[sls]) // same ASP every time
		}
	}
	// Hairpin refused: SLS 0 selects sg1, which is also the sender.
	d := &m3ua.ProtocolData{OPC: 2001, SI: 3, NI: 2, SLS: 0}
	if err := s.forward(sg1, 2002, d, m); err != errLoop {
		t.Fatalf("hairpin err = %v", err)
	}
}

func TestServerRoutesSCCPAndReturnsOnError(t *testing.T) {
	s := newTestServer(t)
	tb, err := gtt.Build([]gtt.Rule{{Name: "gb", NP: sccp.NPE164, NAI: gtt.AnyNAI, Prefix: "44",
		Dests: []gtt.Destination{{DPC: 2002, SSN: 6}}}})
	if err != nil {
		t.Fatal(err)
	}
	s.GTT = gtt.NewEngine()
	s.GTT.Reload(tb)

	origin, originRx := activePair(t)
	dest, destRx := activePair(t)
	s.as("asp-b").Track(dest)
	waitAS := time.Now().Add(2 * time.Second)
	for len(s.as("asp-b").ActiveASPs()) == 0 && time.Now().Before(waitAS) {
		time.Sleep(2 * time.Millisecond)
	}
	s.Dest.Set(2002, DestAvailable)

	// Routable: forwarded to the destination peer with translated address.
	s.onData(origin, sccpData(t, "447700900"))
	d := recv(t, destRx)
	m, err := sccp.Decode(d.Data)
	if err != nil || d.DPC != 2002 || m.Called.PC != 2002 || m.Called.SSN != 6 {
		t.Fatalf("forwarded %+v %+v %v", d, m, err)
	}

	// Unroutable GT: UDTS returned to the originator.
	s.onData(origin, sccpData(t, "49123"))
	d = recv(t, originRx)
	m, err = sccp.Decode(d.Data)
	if err != nil || m.Type != sccp.TypeUDTS || m.ReturnCause != sccp.CauseNoTranslationAddress || d.DPC != 2001 {
		t.Fatalf("return %+v %+v %v", d, m, err)
	}

	// Destination down: MTP failure return.
	s.Dest.Set(2002, DestUnavailable)
	s.onData(origin, sccpData(t, "447700900"))
	d = recv(t, originRx)
	if m, _ = sccp.Decode(d.Data); m == nil || m.ReturnCause != sccp.CauseMTPFailure {
		t.Fatalf("mtp failure return: %+v", m)
	}

	// Garbage is counted, never panics.
	s.onData(origin, &m3ua.ProtocolData{OPC: 2001, SI: 3, Data: []byte{0xff, 1, 2}})
	if s.SCCP.Malformed.Load() != 1 || s.SCCP.Routed.Load() != 1 || s.SCCP.Returned.Load() != 2 {
		t.Errorf("stats: malformed=%d routed=%d returned=%d", s.SCCP.Malformed.Load(), s.SCCP.Routed.Load(), s.SCCP.Returned.Load())
	}
}
