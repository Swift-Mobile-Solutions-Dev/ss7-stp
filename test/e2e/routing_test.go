package e2e

import (
	"bytes"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

func TestM3UABringupAndHeartbeat(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)

	if got := s.metric(`ss7stp_peer_up{peer="vlr"}`); got != 1 {
		t.Fatalf("peer_up(vlr) = %v", got)
	}
	// STP-originated BEAT keepalives are answered and keep the ASP active.
	eventually(t, "two STP BEATs", func() bool { return vlr.beats.Load() >= 2 })
	if !s.srv.Registry.IsUp("vlr") {
		t.Fatal("vlr dropped despite answering BEAT")
	}
	// Node-originated BEAT is acknowledged with the same heartbeat data.
	probe := m3ua.Param{Tag: m3ua.TagHeartbeatData, Value: []byte("probe")}
	vlr.send(m3ua.NewASPSM(m3ua.TypeBEAT, probe))
	ack := vlr.expectCtl(m3ua.TypeBEATAck)
	if v, _ := ack.Find(m3ua.TagHeartbeatData); !bytes.Equal(v, probe.Value) {
		t.Fatalf("BEAT-Ack data = %q", v)
	}
	// An association from an address outside the allowlist is refused.
	s.connect("intruder", "203.0.113.77", 2500, "9999990001")
	eventually(t, "association rejected", func() bool { return s.metric("ss7stp_assoc_rejected_total") == 1 })
}

func TestGTTRoutingE214AndE164(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	b := s.attach("hlr-b", ipHLRB, hlrBPC, hlrBGT)

	cases := []struct {
		name      string
		called    sccp.Address
		to, other *node
		wantDPC   uint32
	}{
		{"E.214 -> HLR-A", e214("99999101123456"), a, b, hlrAPC},
		{"E.214 -> HLR-B", e214("99999102123456"), b, a, hlrBPC},
		{"E.164 -> HLR-A", e164("9999910555"), a, b, hlrAPC},
		{"E.164 -> HLR-B", e164("9999920555"), b, a, hlrBPC},
	}
	for i, c := range cases {
		vlr.sendUDT(c.called, opaque(t, uint32(i+1)))
		d := c.to.recv()
		if d.PD.OPC != vlrPC || d.PD.DPC != c.wantDPC || !d.SCCP.Called.HasPC || d.SCCP.Called.PC != c.wantDPC || d.SCCP.Called.SSN != 6 {
			t.Errorf("%s: forwarded %+v called %+v", c.name, d.PD, d.SCCP.Called)
		}
		if d.TCAP.Type != tcap.Begin {
			t.Errorf("%s: TCAP %s", c.name, d.TCAP.Type)
		}
		c.other.expectNone()
	}
	if got := s.metric("ss7stp_sccp_gtt_hit_total"); got != float64(len(cases)) {
		t.Errorf("gtt_hit = %v", got)
	}

	// Allowed GT range without a translation: UDTS back to the originator.
	vlr.sendUDT(e164("9999999"), opaque(t, 99))
	d := vlr.recv()
	if d.SCCP.Type != sccp.TypeUDTS || d.SCCP.ReturnCause != sccp.CauseNoTranslationAddress || d.PD.DPC != vlrPC {
		t.Fatalf("expected UDTS(no translation), got %+v %+v", d.PD, d.SCCP)
	}
	if s.metric("ss7stp_sccp_gtt_miss_total") != 1 || s.metric("ss7stp_sccp_udts_total") != 1 {
		t.Error("gtt miss / udts telemetry not incremented")
	}
}

func TestMAPOperationsRoutedToMatchingHLR(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	b := s.attach("hlr-b", ipHLRB, hlrBPC, hlrBGT)

	// The Called GT is deliberately untranslatable: the MAP key decides.
	untranslatable := e214(untranslatableGT)
	cases := []struct {
		name      string
		op        int
		ctx       tcap.OID
		arg       []byte
		called    sccp.Address
		to, other *node
		dpc       uint32
	}{
		{"UpdateLocation IMSI-A", maprouter.OpUpdateLocation, tcap.MAPNetworkLocUpV3, imsiArg(imsiA), untranslatable, a, b, hlrAPC},
		{"UpdateLocation IMSI-B", maprouter.OpUpdateLocation, tcap.MAPNetworkLocUpV3, imsiArg(imsiB), untranslatable, b, a, hlrBPC},
		{"SendAuthenticationInfo IMSI-A", maprouter.OpSendAuthenticationInfo, tcap.MAPInfoRetrievalV3, imsiArg(imsiA), untranslatable, a, b, hlrAPC},
		{"SendAuthenticationInfo IMSI-B", maprouter.OpSendAuthenticationInfo, tcap.MAPInfoRetrievalV3, imsiArg(imsiB), untranslatable, b, a, hlrBPC},
		{"SRI-SM MSISDN-A", maprouter.OpSendRoutingInfoForSM, tcap.MAPShortMsgGatewayV3, sriSMArg(msisdnA, scaA), e164(msisdnA), a, b, hlrAPC},
		{"SRI-SM MSISDN-B", maprouter.OpSendRoutingInfoForSM, tcap.MAPShortMsgGatewayV3, sriSMArg(msisdnB, scaA), e164(msisdnB), b, a, hlrBPC},
		{"MT-FSM IMSI-A", maprouter.OpMTForwardSM, tcap.MAPShortMsgMTV3, mtFSMArg(imsiA, scaA), e164(msisdnA), a, b, hlrAPC},
		{"MT-FSM IMSI-B", maprouter.OpMTForwardSM, tcap.MAPShortMsgMTV3, mtFSMArg(imsiB, scaA), e164(msisdnB), b, a, hlrBPC},
	}
	for i, c := range cases {
		otid := uint32(0x1000 + i)
		vlr.sendUDT(c.called, begin(t, otid, c.ctx, c.op, c.arg))
		req := c.to.recv()
		if req.PD.DPC != c.dpc || !req.SCCP.Called.HasPC || req.SCCP.Called.PC != c.dpc || req.SCCP.Called.SSN != 6 {
			t.Errorf("%s: misrouted %+v %+v", c.name, req.PD, req.SCCP.Called)
		}
		if req.TCAP.Type != tcap.Begin || req.TCAP.Components[0].OpCode != c.op {
			t.Errorf("%s: forwarded TCAP %+v", c.name, req.TCAP)
		}
		c.other.expectNone()
		if got := s.srv.MAP.Tracker.Len(); got != 1 {
			t.Errorf("%s: %d tracked transactions after Begin, want 1", c.name, got)
		}

		// The End returns to the VLR and closes the tracked dialogue.
		c.to.replyEnd(req)
		resp := vlr.recv()
		if resp.PD.OPC != c.dpc || resp.TCAP.Type != tcap.End || !bytes.Equal(resp.TCAP.DTID, req.TCAP.OTID) {
			t.Errorf("%s: response %+v %+v", c.name, resp.PD, resp.TCAP)
		}
		if rc := resp.TCAP.Components; len(rc) != 1 || rc[0].Type != tcap.ReturnResultLast || rc[0].OpCode != c.op {
			t.Errorf("%s: response components %+v", c.name, rc)
		}
		eventually(t, c.name+": dialogue closed", func() bool { return s.srv.MAP.Tracker.Len() == 0 })
	}
	if got := s.metric("ss7stp_map_routed_total"); got != float64(len(cases)) {
		t.Errorf("map_routed = %v, want %d", got, len(cases))
	}
}
