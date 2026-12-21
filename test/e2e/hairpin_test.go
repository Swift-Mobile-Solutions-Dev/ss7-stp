package e2e

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// moFSMArg is MO-ForwardSM { sm-RP-DA sca, sm-RP-OA msisdn, sm-RP-UI }.
func moFSMArg(sca, msisdn string) []byte {
	b := tcap.AppendTLV(nil, 0x84, maprouter.EncodeAddress(sca))
	b = tcap.AppendTLV(b, 0x82, maprouter.EncodeAddress(msisdn))
	b = tcap.AppendTLV(b, 0x04, []byte{0x00})
	return tcap.AppendTLV(nil, 0x30, b)
}

// TestZeroGTMOSMSHairpinIsLoopFree proves the zero-GT MO-SMS hairpin:
// sponsor OPC (VLR, 2001) -> STP intercepts to the local SMSC (HLR-A node,
// 2002) -> local SMSC hairpins the MO-ForwardSM (same sponsor SMSC GT) -> STP
// forwards it by GTT to the sponsor SMSC (partner, 2004), not back to 2002.
func TestZeroGTMOSMSHairpinIsLoopFree(t *testing.T) {
	s := newStack(t)
	s.reload("  map:\n    rules:\n",
		"  map:\n    rules:\n"+
			"      - {name: mo-sms-intercept, ops: [46], key: sca, prefix: \"9999940\", dpc: 2002, ssn: 8, source_opcs: [2001]}\n")
	sponsor := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	local := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	smsc := s.attach("partner", ipPartner, partnerPC, partnerGT)

	const sponsorSMSC = "9999940001"
	arg := moFSMArg(sponsorSMSC, msisdnA)

	// A-leg: addressed to the sponsor SMSC GT, intercepted to the local SMSC.
	sponsor.sendUDT(e164(sponsorSMSC), begin(t, 0x2000, tcap.MAPShortMsgMOV3, maprouter.OpMOForwardSM, arg))
	a := local.recv()
	if a.PD.DPC != hlrAPC || a.SCCP.Called.Digits != sponsorSMSC || a.TCAP.Components[0].OpCode != maprouter.OpMOForwardSM {
		t.Fatalf("A-leg misrouted: %+v %+v", a.PD, a.SCCP.Called)
	}
	smsc.expectNone()

	// B-leg: the local SMSC hairpins with the same sponsor SMSC GT.
	local.sendUDT(e164(sponsorSMSC), begin(t, 0x3000, tcap.MAPShortMsgMOV3, maprouter.OpMOForwardSM, arg))
	b := smsc.recv()
	if b.PD.DPC != partnerPC || b.PD.OPC != hlrAPC || b.TCAP.Components[0].OpCode != maprouter.OpMOForwardSM {
		t.Fatalf("B-leg misrouted: %+v", b.PD)
	}
	local.expectNone()

	if got := s.metric("ss7stp_map_routed_total"); got != 1 {
		t.Errorf("map_routed = %v, want 1 (hairpin leg must not match)", got)
	}
}
