package m3ua

import (
	"bytes"
	"reflect"
	"testing"
)

func rc(v uint32) *uint32 { return &v }

func allMessages() map[string]*Message {
	pd := &ProtocolData{OPC: 100, DPC: 200, SI: 3, NI: 2, MP: 0, SLS: 5, Data: []byte{1, 2, 3, 4, 5}}
	hb := Param{Tag: TagHeartbeatData, Value: []byte{9, 8, 7}}
	pcs := []AffectedPC{{Mask: 0, PC: 1001}, {Mask: 0, PC: 1002}}
	return map[string]*Message{
		"ASPUP":     NewASPSM(TypeASPUP),
		"ASPUP-ACK": NewASPSM(TypeASPUPAck),
		"ASPDN":     NewASPSM(TypeASPDN),
		"ASPDN-ACK": NewASPSM(TypeASPDNAck),
		"BEAT":      NewASPSM(TypeBEAT, hb),
		"BEAT-ACK":  NewASPSM(TypeBEATAck, hb),
		"ASPAC":     NewASPTM(TypeASPAC, TrafficModeParam(TrafficLoadshare), RoutingContextParam(1)),
		"ASPAC-ACK": NewASPTM(TypeASPACAck, TrafficModeParam(TrafficLoadshare)),
		"ASPIA":     NewASPTM(TypeASPIA),
		"ASPIA-ACK": NewASPTM(TypeASPIAAck),
		"ERR":       NewERR(ErrUnexpectedMessage),
		"NTFY":      NewNTFY(StatusTypeASStateChange, StatusASActive),
		"DUNA":      NewSSNM(TypeDUNA, rc(1), pcs...),
		"DAVA":      NewSSNM(TypeDAVA, nil, pcs...),
		"DAUD":      NewSSNM(TypeDAUD, nil, pcs[0]),
		"SCON":      NewSSNM(TypeSCON, nil, pcs[0]),
		"DUPU":      NewSSNM(TypeDUPU, nil, pcs[0]),
		"DATA":      NewData(pd, rc(7)),
	}
}

func TestRoundTrip(t *testing.T) {
	for name, m := range allMessages() {
		b, err := m.Encode()
		if err != nil {
			t.Fatalf("%s: encode: %v", name, err)
		}
		if len(b)%4 != 0 {
			t.Fatalf("%s: unpadded length %d", name, len(b))
		}
		got, err := Decode(b)
		if err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		if got.Class != m.Class || got.Type != m.Type || len(got.Params) != len(m.Params) {
			t.Fatalf("%s: mismatch %v vs %v", name, got, m)
		}
		for i := range m.Params {
			if got.Params[i].Tag != m.Params[i].Tag || !bytes.Equal(got.Params[i].Value, m.Params[i].Value) {
				t.Fatalf("%s: param %d mismatch", name, i)
			}
		}
	}
}

func TestProtocolDataRoundTrip(t *testing.T) {
	in := &ProtocolData{OPC: 0x112233, DPC: 0x445566, SI: 3, NI: 2, MP: 1, SLS: 9, Data: []byte("abc")}
	b, _ := NewData(in, nil).Encode()
	m, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := m.ProtocolData()
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("got %+v err %v", out, err)
	}
}

func TestAffectedPCs(t *testing.T) {
	m := NewSSNM(TypeDUNA, nil, AffectedPC{Mask: 2, PC: 0xabcdef})
	got, err := m.AffectedPCs()
	if err != nil || len(got) != 1 || got[0].PC != 0xabcdef || got[0].Mask != 2 {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestDecodeMalformed(t *testing.T) {
	good, _ := allMessages()["DATA"].Encode()
	cases := map[string][]byte{
		"empty":        nil,
		"short":        {1, 0, 0},
		"badversion":   append([]byte{2}, good[1:]...),
		"truncated":    good[:len(good)-1],
		"trailing":     append(append([]byte{}, good...), 0, 0, 0, 0),
		"paramlen<4":   {1, 0, 1, 1, 0, 0, 0, 12, 0, 6, 0, 2},
		"paramoverrun": {1, 0, 1, 1, 0, 0, 0, 12, 0, 6, 0, 99},
	}
	for n, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: expected error", n)
		}
	}
	if _, err := ParseProtocolData([]byte{1, 2}); err == nil {
		t.Error("short protocol data accepted")
	}
}

func TestStreamConn(t *testing.T) {
	a, b := Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = Send(a, NewASPSM(TypeASPUP)) }()
	m, err := Recv(b)
	if err != nil || m.Class != ClassASPSM || m.Type != TypeASPUP {
		t.Fatalf("got %v err %v", m, err)
	}
}

func FuzzDecodeM3UA(f *testing.F) {
	for _, m := range allMessages() {
		b, _ := m.Encode()
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0, 1, 1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		_, _ = m.ProtocolData()
		_, _ = m.AffectedPCs()
		out, err := m.Encode()
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if _, err := Decode(out); err != nil {
			t.Fatalf("re-decode: %v", err)
		}
	})
}
