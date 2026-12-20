package security

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// pipeline runs raw bytes through the whole inbound path: M3UA -> SCCP ->
// TCAP -> MAP key extraction, plus signaling screening. It must never panic.
func pipeline(e *Engine, b []byte) {
	mm, err := m3ua.Decode(b)
	if err != nil {
		return
	}
	d, err := mm.ProtocolData()
	if err != nil {
		return
	}
	sm, err := sccp.Decode(d.Data)
	if err != nil {
		return
	}
	e.Screen(d.OPC, sm)
	if t, err := tcap.Decode(sm.Data); err == nil {
		for i := range t.Components {
			_, _, _ = maprouter.Extract(&t.Components[i])
		}
	}
}

// FuzzPipeline is the combined M3UA -> SCCP -> TCAP/MAP fuzz target.
func FuzzPipeline(f *testing.F) {
	e, _ := engine(f, baseCfg())
	e.AddHook(denyOp{56})

	sm := msg(f, "00101100", "99999200", 2, 71)
	sb, err := sm.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	rc := uint32(1)
	enc, err := m3ua.NewData(&m3ua.ProtocolData{OPC: opVisited, DPC: 1000, SI: 3, NI: 2, Data: sb}, &rc).Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(enc)
	f.Add(enc[:len(enc)/2])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) { pipeline(e, b) })
}

func TestPipelineSeedPasses(t *testing.T) {
	e, _ := engine(t, baseCfg())
	sm := msg(t, "00101100", "99999200", 71)
	sb, _ := sm.Marshal()
	enc, err := m3ua.NewData(&m3ua.ProtocolData{OPC: opVisited, DPC: 1000, SI: 3, NI: 2, Data: sb}, nil).Encode()
	if err != nil {
		t.Fatal(err)
	}
	pipeline(e, enc)
	if d := e.Drops(); len(d) != 1 || d[0].Name != ReasonRestrictedOp {
		t.Fatalf("drops %+v", d)
	}
}
