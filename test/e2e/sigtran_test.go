package e2e

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

const quickRecovery = "heartbeat_interval: 100ms\n  recovery_timer: 200ms"

// expectSSNM waits for a propagated SSNM of type ty for pc, skipping others.
func (n *node) expectSSNM(ty m3ua.Type, pc uint32) {
	n.t.Helper()
	dl := time.After(wait)
	for {
		select {
		case m := <-n.ssnmIn:
			if pcs, err := m.AffectedPCs(); err == nil && m.Type == ty && len(pcs) == 1 && pcs[0].PC == pc {
				return
			}
		case <-dl:
			n.t.Fatalf("%s: timed out waiting for SSNM type %d for pc %d", n.name, ty, pc)
		}
	}
}

// expectNoSSNM asserts no SSNM of type ty for pc arrives shortly.
func (n *node) expectNoSSNM(ty m3ua.Type, pc uint32) {
	n.t.Helper()
	dl := time.After(150 * time.Millisecond)
	for {
		select {
		case m := <-n.ssnmIn:
			if pcs, err := m.AffectedPCs(); err == nil && m.Type == ty && len(pcs) == 1 && pcs[0].PC == pc {
				n.t.Fatalf("%s: unexpected SSNM type %d for pc %d", n.name, ty, pc)
			}
		case <-dl:
			return
		}
	}
}

// drainNTFY discards queued NTFY notifications.
func (n *node) drainNTFY() {
	for {
		select {
		case <-n.ntfy:
		default:
			return
		}
	}
}

// sendSLS sends a UDT with an explicit Signalling Link Selection value.
func (n *node) sendSLS(sls uint8, called sccp.Address, payload []byte) {
	n.t.Helper()
	m := &sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called: called, Calling: gtAddr(sccp.NPE164, 4, n.gt), Data: payload}
	b, err := m.Marshal()
	if err != nil {
		n.t.Fatal(err)
	}
	rc := uint32(routingContext)
	n.send(m3ua.NewData(&m3ua.ProtocolData{OPC: n.pc, DPC: stpPC, SI: 3, NI: 2, SLS: sls, Data: b}, &rc))
}

func (n *node) expectNTFY(typ, info uint16) {
	n.t.Helper()
	dl := time.After(wait)
	for {
		select {
		case m := <-n.ntfy:
			v, _ := m.Find(m3ua.TagStatus)
			if len(v) == 4 && uint16(v[0])<<8|uint16(v[1]) == typ && uint16(v[2])<<8|uint16(v[3]) == info {
				return
			}
		case <-dl:
			n.t.Fatalf("%s: timed out waiting for NTFY %d/%d", n.name, typ, info)
		}
	}
}

func TestSSNMPropagatedToOtherActiveASPs(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	vlr.expectSSNM(m3ua.TypeDAVA, hlrAPC) // hlr-a's own attach DAVA

	a.ssnm(m3ua.TypeDUNA, hlrAPC)
	vlr.expectSSNM(m3ua.TypeDUNA, hlrAPC)
	a.expectNoSSNM(m3ua.TypeDUNA, hlrAPC) // never echoed to its originator

	a.ssnm(m3ua.TypeSCON, hlrBPC)
	vlr.expectSSNM(m3ua.TypeSCON, hlrBPC)
	eventually(t, "congestion recorded", func() bool { return s.srv.Dest.Congested(hlrBPC) })
	if s.metric(`ss7stp_dest_congested{dpc="2003"}`) != 1 {
		t.Fatal("congestion metric missing")
	}

	// A repeat that changes nothing is not propagated again.
	a.ssnm(m3ua.TypeDUNA, hlrAPC)
	vlr.expectNoSSNM(m3ua.TypeDUNA, hlrAPC)
	if s.metric("ss7stp_ssnm_propagated_total") < 2 {
		t.Fatal("propagation counter not incremented")
	}
}

func TestASLossGeneratesDUNAThenDAVA(t *testing.T) {
	s := newStack(t)
	s.reload("heartbeat_interval: 100ms", quickRecovery)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	vlr.expectSSNM(m3ua.TypeDAVA, hlrAPC)

	a.close()
	// AS-Pending first: nothing is announced while T(r) runs ...
	eventually(t, "as pending", func() bool { return s.metric(`ss7stp_as_state{peer="hlr-a",state="pending"}`) == 3 })
	// ... and once it expires the destination is declared unavailable.
	vlr.expectSSNM(m3ua.TypeDUNA, hlrAPC)
	eventually(t, "dest unavailable", func() bool { return !s.srv.Dest.Available(hlrAPC) })

	// The peer returns: the destination comes back and DAVA is propagated.
	a2 := s.connect("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	a2.send(m3ua.NewASPSM(m3ua.TypeASPUP))
	a2.expectCtl(m3ua.TypeASPUPAck)
	a2.send(m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(routingContext)))
	a2.expectCtl(m3ua.TypeASPACAck)
	vlr.expectSSNM(m3ua.TypeDAVA, hlrAPC)
	eventually(t, "dest available", s.destAvailable(hlrAPC))
}

func TestASPendingQueueFlushedOnRecovery(t *testing.T) {
	s := newStack(t)
	s.reload("heartbeat_interval: 100ms", "heartbeat_interval: 100ms\n  recovery_timer: 2s")
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)

	a.close()
	eventually(t, "as pending", func() bool { return s.metric(`ss7stp_as_state{peer="hlr-a",state="pending"}`) == 3 })
	updateLocation(t, vlr, 7, imsiA) // key-routed to hlr-a: queued, not failed
	eventually(t, "queued", func() bool { return s.metric(`ss7stp_as_pending_queue{peer="hlr-a"}`) == 1 })

	a2 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	req := a2.recv()
	if req.TCAP == nil || req.TCAP.Type != tcap.Begin {
		t.Fatalf("flushed message is %+v", req.SCCP)
	}
	a2.replyEnd(req)
	if r := vlr.recv(); r.TCAP == nil || r.TCAP.Type != tcap.End {
		t.Fatalf("expected End, got %+v", r.SCCP)
	}
	if s.metric("ss7stp_as_pending_flushed_total") != 1 {
		t.Fatal("flush not counted")
	}
}

func TestASPendingExpiryReturnsUDTS(t *testing.T) {
	s := newStack(t)
	s.reload("heartbeat_interval: 100ms", "heartbeat_interval: 100ms\n  recovery_timer: 300ms")
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)

	a.close()
	eventually(t, "as pending", func() bool { return s.metric(`ss7stp_as_state{peer="hlr-a",state="pending"}`) == 3 })
	updateLocation(t, vlr, 8, imsiA)
	expectUDTS(t, vlr, sccp.CauseMTPFailure) // after T(r) expires
	if s.metric("ss7stp_as_pending_dropped_total") != 1 {
		t.Fatal("drop not counted")
	}
}

func TestOverrideTrafficModeNotifiesAlternateASP(t *testing.T) {
	s := newStack(t)
	s.reload("heartbeat_interval: 100ms", "heartbeat_interval: 100ms\n  traffic_modes: {hlr-a: override}")
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a1 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	a1.expectNTFY(uint16(m3ua.StatusTypeASStateChange), m3ua.StatusASActive)

	a2 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT) // standby takes over
	a1.expectNTFY(m3ua.StatusTypeOther, m3ua.StatusAltASPActive)

	updateLocation(t, vlr, 9, imsiA)
	req := a2.recv() // only the new active ASP carries traffic
	a1.expectNone()
	a2.replyEnd(req)
	vlr.recv()

	// A fixed mode refuses ASPAC requests for another mode.
	a3 := s.connect("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	a3.send(m3ua.NewASPSM(m3ua.TypeASPUP))
	a3.expectCtl(m3ua.TypeASPUPAck)
	a3.send(m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.TrafficModeParam(m3ua.TrafficLoadshare), m3ua.RoutingContextParam(routingContext)))
	a3.expectCtl(m3ua.TypeERR)
}

func TestBroadcastTrafficModeFansOut(t *testing.T) {
	s := newStack(t)
	s.reload("heartbeat_interval: 100ms", "heartbeat_interval: 100ms\n  traffic_modes: {hlr-a: broadcast}")
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a1 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	a2 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	updateLocation(t, vlr, 10, imsiA)
	if r := a1.recv(); r.TCAP == nil || r.TCAP.Type != tcap.Begin {
		t.Fatalf("a1 got %+v", r.SCCP)
	}
	if r := a2.recv(); r.TCAP == nil || r.TCAP.Type != tcap.Begin {
		t.Fatalf("a2 got %+v", r.SCCP)
	}
}

func TestLoadshareDistributesAcrossASPs(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a1 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	a2 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	for sls := uint8(0); sls < 2; sls++ {
		vlr.sendSLS(sls, e214(untranslatableGT), begin(t, uint32(20+sls), tcap.MAPNetworkLocUpV3, maprouter.OpUpdateLocation, imsiArg(imsiA)))
	}
	a1.recv()
	a2.recv() // one message each, selected by SLS
}

func TestGracefulDrain(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)

	updateLocation(t, vlr, 30, imsiA) // dialogue in flight
	req := a.recv()
	vlr.drainNTFY() // discard the AS-state NTFYs of the bring-up
	a.drainNTFY()

	done := make(chan struct{})
	go func() {
		s.srv.Drain(context.Background(), 5*time.Second)
		close(done)
	}()
	eventually(t, "draining", s.srv.Draining)

	rec := httptest.NewRecorder()
	s.srv.HTTPHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != 503 {
		t.Fatalf("/readyz = %d while draining", rec.Code)
	}
	vlr.expectNTFY(m3ua.StatusTypeASStateChange, m3ua.StatusASInactive)
	a.expectNTFY(m3ua.StatusTypeASStateChange, m3ua.StatusASInactive)

	// New dialogues are refused ...
	updateLocation(t, vlr, 31, imsiA)
	expectUDTS(t, vlr, sccp.CauseNetworkCongestion)
	select {
	case <-done:
		t.Fatal("drain finished with a dialogue still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	// ... while the in-flight one completes, which ends the drain.
	a.replyEnd(req)
	if r := vlr.recv(); r.TCAP == nil || r.TCAP.Type != tcap.End {
		t.Fatalf("in-flight dialogue not completed: %+v", r.SCCP)
	}
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("drain did not finish after the dialogue completed")
	}
	if s.metric("ss7stp_draining") != 1 {
		t.Fatal("draining gauge not set")
	}
}

func TestDrainTimeoutClosesAssociations(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	updateLocation(t, vlr, 40, imsiA)
	a.recv() // never answered

	start := time.Now()
	s.srv.Drain(context.Background(), 200*time.Millisecond)
	if d := time.Since(start); d < 150*time.Millisecond || d > 2*time.Second {
		t.Fatalf("drain took %v", d)
	}
	eventually(t, "associations closed", func() bool { return !s.srv.Registry.IsUp("hlr-a") })
}
