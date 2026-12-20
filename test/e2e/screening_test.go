package e2e

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

func drops(s *stack, rule string) float64 {
	return s.metric(`ss7stp_screen_drop_total{rule="` + rule + `"}`)
}

func isd(t *testing.T, otid uint32) []byte {
	return begin(t, otid, tcap.MAPSubscriberDataMngtV3, maprouter.OpInsertSubscriberData, isdArg(imsiA))
}

func TestScreeningDropsUnauthorizedTraffic(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	partner := s.attach("partner", ipPartner, partnerPC, partnerGT)

	// Control: the partner may use ordinary operations with its own GT.
	updateLocation(t, partner, 1, imsiA)
	a.replyEnd(a.recv())
	if r := partner.recv(); r.TCAP == nil || r.TCAP.Type != tcap.End || r.PD.DPC != partnerPC {
		t.Fatalf("partner control flow failed: %+v", r.SCCP)
	}
	// Control: the trusted home HLR may send InsertSubscriberData to the VLR.
	a.sendUDT(e164(vlrGT), isd(t, 10))
	if d := vlr.recv(); d.TCAP.Components[0].OpCode != maprouter.OpInsertSubscriberData {
		t.Fatalf("trusted ISD not delivered: %+v", d.TCAP)
	}

	// FS.11: the same operation from the untrusted partner is dropped.
	partner.sendUDT(e164(vlrGT), isd(t, 11))
	eventually(t, "restricted op dropped", func() bool { return drops(s, "restricted_op_untrusted") == 1 })
	vlr.expectNone()

	// Calling GT outside the permitted ranges.
	partner.sendSCCP(&sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called: e214(untranslatableGT), Calling: e164("4470090001"),
		Data: begin(t, 12, tcap.MAPNetworkLocUpV3, maprouter.OpUpdateLocation, imsiArg(imsiA))})
	eventually(t, "calling GT dropped", func() bool { return drops(s, "calling_gt_not_allowed") == 1 })

	// Called GT outside the permitted ranges.
	partner.sendUDT(e164("4470090002"), opaque(t, 13))
	eventually(t, "called GT dropped", func() bool { return drops(s, "called_gt_not_allowed") == 1 })

	// Spoofing: a permitted GT that is bound to a different OPC (the VLR's).
	partner.sendSCCP(&sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called: e214(untranslatableGT), Calling: e164(vlrGT),
		Data: begin(t, 14, tcap.MAPNetworkLocUpV3, maprouter.OpUpdateLocation, imsiArg(imsiA))})
	eventually(t, "origin mismatch dropped", func() bool { return drops(s, "origin_mismatch") == 1 })

	a.expectNone()
	if got := s.metric(`ss7stp_map_opcode_total{opcode="7"}`); got != 2 {
		t.Errorf("ISD opcode counter = %v, want 2", got)
	}
	if s.metric("ss7stp_screen_passed_total") >= s.metric("ss7stp_screen_total") {
		t.Error("screened/passed counters inconsistent")
	}

	// Unauthorized OPC: an associated peer using a point code that is not on
	// the allowlist has its DATA dropped before screening.
	rogue := s.connect("rogue", ipRogue, roguePC, "9999990001")
	rogue.send(m3ua.NewASPSM(m3ua.TypeASPUP))
	rogue.expectCtl(m3ua.TypeASPUPAck)
	rogue.send(m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(routingContext)))
	rogue.expectCtl(m3ua.TypeASPACAck)
	screened, dropped := s.metric("ss7stp_screen_total"), s.metric("ss7stp_m3ua_dropped_total")
	rogue.sendUDT(e164(hlrAGT), opaque(t, 20))
	eventually(t, "rogue OPC dropped", func() bool { return s.metric("ss7stp_m3ua_dropped_total") == dropped+1 })
	if s.metric("ss7stp_screen_total") != screened {
		t.Error("rogue OPC traffic must be dropped before screening")
	}
	a.expectNone()
}
