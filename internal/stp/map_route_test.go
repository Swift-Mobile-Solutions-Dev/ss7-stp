package stp

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

func mapBegin(t *testing.T, imsi string) *m3ua.ProtocolData {
	t.Helper()
	imsiTLV := tcap.AppendTLV(nil, 0x04, maprouter.EncodeIMSI(imsi))
	tm := &tcap.Message{Type: tcap.Begin, OTID: []byte{0, 0, 0, 1},
		Dialogue: &tcap.Dialogue{Type: tcap.AARQ, AppContext: tcap.MAPNetworkLocUpV3},
		Components: []tcap.Component{{Type: tcap.Invoke, HasInvokeID: true, InvokeID: 1,
			HasOpCode: true, OpCode: maprouter.OpUpdateLocation, Param: tcap.AppendTLV(nil, 0x30, imsiTLV)}}}
	payload, err := tm.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	m := &sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: "99999000999"},
		Calling: sccp.Address{RouteOnSSN: true, HasSSN: true, SSN: 7},
		Data:    payload}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &m3ua.ProtocolData{OPC: 2001, DPC: 1000, SI: 3, NI: 2, Data: b}
}

func TestServerRoutesMAPByIMSI(t *testing.T) {
	s := newTestServer(t)
	tbl, err := maprouter.Build([]maprouter.Rule{{Name: "hlr", Key: maprouter.KeyIMSI, Prefix: "00101",
		Ops: []int{maprouter.OpUpdateLocation}, DPC: 2002, SSN: 6}})
	if err != nil {
		t.Fatal(err)
	}
	s.MAP = maprouter.New(tbl, nil)
	s.GTT = gtt.NewEngine() // empty: anything MAP does not claim is unroutable

	origin, originRx := activePair(t)
	dest, destRx := activePair(t)
	s.as("asp-b").Track(dest)
	for dl := time.Now().Add(2 * time.Second); len(s.as("asp-b").ActiveASPs()) == 0 && time.Now().Before(dl); {
		time.Sleep(2 * time.Millisecond)
	}
	s.Dest.Set(2002, DestAvailable)

	in := mapBegin(t, "001010123456789")
	s.onData(origin, in)
	d := recv(t, destRx)
	got, err := sccp.Decode(d.Data)
	if err != nil || d.DPC != 2002 || got.Called.PC != 2002 || got.Called.SSN != 6 {
		t.Fatalf("forwarded %+v %+v %v", d, got, err)
	}
	orig, _ := sccp.Decode(in.Data)
	if !bytes.Equal(got.Data, orig.Data) {
		t.Fatal("TCAP payload must be forwarded untouched")
	}
	if s.MAP.Tracker.Len() != 1 || s.MAP.Stats.Routed.Load() != 1 {
		t.Fatalf("tracker=%d routed=%d", s.MAP.Tracker.Len(), s.MAP.Stats.Routed.Load())
	}

	// No MAP rule and no GTT entry: UDTS back to the originator.
	s.onData(origin, mapBegin(t, "310150123456789"))
	r := recv(t, originRx)
	if m, err := sccp.Decode(r.Data); err != nil || m.Type != sccp.TypeUDTS {
		t.Fatalf("return %+v %v", m, err)
	}
}

func TestMAPConfigValidation(t *testing.T) {
	base := "stp: {point_code: 1, listen: '192.0.2.1:2905', map: {rules: [%s]}}\n"
	for name, rule := range map[string]string{
		"badkey": "{name: a, key: nope, prefix: '1', dpc: 5}",
		"nodpc":  "{name: a, key: imsi, prefix: '1'}",
		"badop":  "{name: a, key: imsi, prefix: '1', dpc: 5, ops: [999]}",
	} {
		c, err := Parse([]byte(replaceRule(base, rule)))
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	c, err := Parse([]byte(replaceRule(base, "{name: a, key: imsi, prefix: '00101', dpc: 5, ops: [2, 3]}")))
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.STP.NewMAPRouter(); err != nil || r == nil {
		t.Fatalf("router: %v %v", r, err)
	}
}

func replaceRule(format, rule string) string { return fmt.Sprintf(format, rule) }
