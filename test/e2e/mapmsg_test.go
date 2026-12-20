package e2e

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// Documentation Global Titles and test subscribers.
const (
	vlrGT     = "9999900001"
	hlrAGT    = "9999910001"
	hlrBGT    = "9999920001"
	partnerGT = "9999940001"

	imsiA = "001010000000001" // homed on HLR-A
	imsiB = "001020000000002" // homed on HLR-B

	msisdnA = "99999100123" // HLR-A numbering range
	msisdnB = "99999200456" // HLR-B numbering range
	scaA    = "9999950001"  // service centre address

	// untranslatableGT is inside the permitted GT range but matches no GTT
	// rule, so only MAP key routing can deliver traffic addressed to it.
	untranslatableGT = "999990000"
)

func gtAddr(np, nai uint8, digits string) sccp.Address {
	return sccp.Address{GTI: sccp.GTI4, NP: np, NAI: nai, Digits: digits, HasSSN: true, SSN: 7}
}

func e164(d string) sccp.Address { return gtAddr(sccp.NPE164, 4, d) }
func e214(d string) sccp.Address { return gtAddr(sccp.NPE214, 4, d) }

// begin builds a TCAP Begin with one Invoke.
func begin(t *testing.T, otid uint32, ctx tcap.OID, op int, param []byte) []byte {
	t.Helper()
	m := &tcap.Message{Type: tcap.Begin,
		OTID:     []byte{byte(otid >> 24), byte(otid >> 16), byte(otid >> 8), byte(otid)},
		Dialogue: &tcap.Dialogue{Type: tcap.AARQ, AppContext: ctx},
		Components: []tcap.Component{{Type: tcap.Invoke, HasInvokeID: true, InvokeID: 1,
			HasOpCode: true, OpCode: op, Param: param}}}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func imsiArg(imsi string) []byte {
	return tcap.AppendTLV(nil, 0x30, tcap.AppendTLV(nil, 0x04, maprouter.EncodeIMSI(imsi)))
}

func sriSMArg(msisdn, sca string) []byte {
	b := tcap.AppendTLV(nil, 0x80, maprouter.EncodeAddress(msisdn))
	b = tcap.AppendTLV(b, 0x82, maprouter.EncodeAddress(sca))
	return tcap.AppendTLV(nil, 0x30, b)
}

// mtFSMArg is MT-ForwardSM { sm-RP-DA imsi, sm-RP-OA sca, sm-RP-UI }.
func mtFSMArg(imsi, sca string) []byte {
	b := tcap.AppendTLV(nil, 0x80, maprouter.EncodeIMSI(imsi))
	b = tcap.AppendTLV(b, 0x84, maprouter.EncodeAddress(sca))
	b = tcap.AppendTLV(b, 0x04, []byte{0x00})
	return tcap.AppendTLV(nil, 0x30, b)
}

// isdArg is InsertSubscriberData { imsi [0] }.
func isdArg(imsi string) []byte {
	return tcap.AppendTLV(nil, 0x30, tcap.AppendTLV(nil, 0x80, maprouter.EncodeIMSI(imsi)))
}

// opaque is a TCAP Begin whose operation MAP routing does not claim, so only
// plain GTT decides where it goes.
func opaque(t *testing.T, otid uint32) []byte {
	return begin(t, otid, tcap.MAPNetworkLocUpV3, 99, nil)
}
