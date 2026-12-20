package tcap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const goldenBegin = "6237" + "480400000001" +
	"6b1e281c060700118605010101a01160" + "0f800207" + "80a10906070400000100" + "0103" +
	"6c0fa10d020101020102" + "300504" + "0300" + "01f1"

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoldenBegin(t *testing.T) {
	raw := mustHex(t, goldenBegin)
	m, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != Begin || !bytes.Equal(m.OTID, []byte{0, 0, 0, 1}) || m.DTID != nil {
		t.Fatalf("bad header: %+v", m)
	}
	if m.Dialogue == nil || m.Dialogue.Type != AARQ || m.Dialogue.AppContext != MAPNetworkLocUpV3 {
		t.Fatalf("bad dialogue: %+v", m.Dialogue)
	}
	if len(m.Components) != 1 {
		t.Fatalf("components: %d", len(m.Components))
	}
	c := m.Components[0]
	if c.Type != Invoke || c.InvokeID != 1 || !c.HasOpCode || c.OpCode != 2 {
		t.Fatalf("bad component: %+v", c)
	}
	if !bytes.Equal(c.Param, mustHex(t, "30050403 0001f1")) {
		t.Fatalf("param %x", c.Param)
	}
	out, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("round trip\n got %x\nwant %x", out, raw)
	}
}

func TestRoundTripAllTypes(t *testing.T) {
	param := []byte{0x30, 0x00}
	msgs := []*Message{
		{Type: Begin, OTID: []byte{1, 2, 3, 4}, Components: []Component{
			{Type: Invoke, HasInvokeID: true, InvokeID: 5, HasLinked: true, LinkedID: 3, HasOpCode: true, OpCode: 56, Param: param}}},
		{Type: Continue, OTID: []byte{9}, DTID: []byte{1, 2, 3, 4},
			Dialogue: &Dialogue{Type: AARE, AppContext: MAPInfoRetrievalV3},
			Components: []Component{
				{Type: ReturnResultLast, HasInvokeID: true, InvokeID: 1, HasOpCode: true, OpCode: 56, Param: param},
				{Type: ReturnResultNotLast, HasInvokeID: true, InvokeID: 2},
			}},
		{Type: End, DTID: []byte{7, 7}, Components: []Component{
			{Type: ReturnError, HasInvokeID: true, InvokeID: 128, ErrorCode: 1, Param: param},
			{Type: Reject, ProblemType: 0x81, Problem: 1},
			{Type: Reject, HasInvokeID: true, InvokeID: -1, ProblemType: 0x80, Problem: 0},
		}},
		{Type: Abort, DTID: []byte{1}, HasPAbortCause: true, PAbortCause: 2},
		{Type: Abort, DTID: []byte{1}, Dialogue: &Dialogue{Type: ABRT}},
	}
	for i, m := range msgs {
		b, err := m.Marshal()
		if err != nil {
			t.Fatalf("%d: marshal: %v", i, err)
		}
		d, err := Decode(b)
		if err != nil {
			t.Fatalf("%d: decode: %v", i, err)
		}
		b2, err := d.Marshal()
		if err != nil || !bytes.Equal(b, b2) {
			t.Fatalf("%d: re-encode mismatch: %x vs %x (%v)", i, b, b2, err)
		}
		if d.Type != m.Type || len(d.Components) != len(m.Components) {
			t.Fatalf("%d: %+v", i, d)
		}
	}
}

func TestDecodeRejects(t *testing.T) {
	good := mustHex(t, goldenBegin)
	cases := map[string][]byte{
		"empty":      nil,
		"one byte":   {0x62},
		"bad type":   {0x61, 0x00},
		"indefinite": {0x62, 0x80, 0x48, 0x01, 0x01, 0x00, 0x00},
		"long len":   {0x62, 0x85, 0, 0, 0, 0, 1},
		"huge len":   {0x62, 0x84, 0xFF, 0xFF, 0xFF, 0xFF},
		"trailing":   append(append([]byte{}, good...), 0),
		"no otid":    {0x62, 0x00},
		"bad tid":    {0x62, 0x07, 0x48, 0x05, 1, 2, 3, 4, 5},
		"cont no dt": {0x65, 0x03, 0x48, 0x01, 0x01},
		"hightag":    {0x62, 0x03, 0x1F, 0x01, 0x00},
	}
	for i := 1; i < len(good); i++ {
		cases["trunc"+string(rune('a'+i%26))+hex.EncodeToString(good[:i])] = good[:i]
	}
	for n, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: expected error", n)
		}
	}
}

func TestDeepNestingBounded(t *testing.T) {
	b := []byte{0x00, 0x00}
	for i := 0; i < 5000; i++ {
		b = AppendTLV(nil, 0x30, b)
	}
	m := AppendTLV(nil, 0x62, AppendTLV(append([]byte{}, 0x48, 0x01, 0x01), 0x6C, AppendTLV(nil, 0xA1, b)))
	if _, err := Decode(m); !errors.Is(err, ErrBadComp) {
		t.Fatalf("want ErrBadComp, got %v", err)
	}
}

func TestOID(t *testing.T) {
	for _, o := range []OID{DialogueAS, MAPNetworkLocUpV3, MAPShortMsgMTV3, "2.999.3"} {
		b, err := encodeOID(o)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeOID(b)
		if err != nil || got != o {
			t.Fatalf("%s -> %x -> %s (%v)", o, b, got, err)
		}
	}
	for _, bad := range []string{"", "1", "3.1", "1.40", "a.b", "1.2.99999999999"} {
		if _, err := encodeOID(OID(bad)); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
	if _, err := decodeOID([]byte{0x81}); err == nil {
		t.Error("unterminated arc accepted")
	}
}

func TestEncodeInt(t *testing.T) {
	for _, v := range []int{0, 1, 127, 128, 255, 256, -1, -128, -129, 65535, 1 << 20} {
		got, err := DecodeInt(EncodeInt(v))
		if err != nil || got != v {
			t.Errorf("%d -> %d (%v)", v, got, err)
		}
	}
}

func FuzzDecodeTCAP(f *testing.F) {
	f.Add(mustHex(f, goldenBegin))
	f.Add([]byte{0x62, 0x80, 0x48, 0x01, 0x01, 0x00, 0x00})
	f.Add([]byte{0x65, 0x06, 0x48, 0x01, 0x01, 0x49, 0x01, 0x02})
	f.Add([]byte{0x67, 0x05, 0x49, 0x01, 0x01, 0x4A, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		// Anything that decodes must re-encode without panicking.
		_, _ = m.Marshal()
	})
}
