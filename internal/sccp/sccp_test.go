package sccp

import (
	"reflect"
	"testing"
)

func TestAddressRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		a    Address
	}{
		{"gti0 ssn", Address{RouteOnSSN: true, HasSSN: true, SSN: 6, HasPC: true, PC: 0x1234}},
		{"gti1 odd", Address{HasSSN: true, SSN: 8, GTI: GTI1, NAI: 4, Digits: "447700900"}},
		{"gti1 even", Address{GTI: GTI1, NAI: 3, Digits: "44770090"}},
		{"gti2 odd", Address{GTI: GTI2, TT: 5, Digits: "99999"}},
		{"gti2 even", Address{GTI: GTI2, TT: 5, Digits: "9999"}},
		{"gti3 odd e164", Address{GTI: GTI3, TT: 0, NP: NPE164, Digits: "12025550123"}},
		{"gti3 even e214", Address{GTI: GTI3, TT: 0, NP: NPE214, Digits: "88221234"}},
		{"gti4 odd imsi", Address{HasSSN: true, SSN: 6, HasPC: true, PC: 99, GTI: GTI4, NP: NPE212, NAI: 7, Digits: "001010000000001"}},
		{"gti4 even", Address{GTI: GTI4, NP: NPE164, NAI: 4, Digits: "1202555012"}},
	}
	for _, c := range cases {
		b, err := c.a.Marshal()
		if err != nil {
			t.Fatalf("%s: marshal: %v", c.name, err)
		}
		got, err := ParseAddress(b)
		if err != nil {
			t.Fatalf("%s: parse: %v", c.name, err)
		}
		if !reflect.DeepEqual(got, c.a) {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.a)
		}
	}
}

func TestBCDEncoding(t *testing.T) {
	a := Address{GTI: GTI3, NP: NPE164, Digits: "123"}
	b, _ := a.Marshal()
	// ind, TT, NP/ES(odd=1), digits 0x21 0x03
	want := []byte{0x0C, 0x00, 0x11, 0x21, 0x03}
	if !reflect.DeepEqual(b, want) {
		t.Fatalf("odd: %x want %x", b, want)
	}
	a.Digits = "1234"
	b, _ = a.Marshal()
	want = []byte{0x0C, 0x00, 0x12, 0x21, 0x43}
	if !reflect.DeepEqual(b, want) {
		t.Fatalf("even: %x want %x", b, want)
	}
}

func TestAddressErrors(t *testing.T) {
	bad := []Address{
		{GTI: 5},
		{GTI: GTI3, NP: 1, Digits: ""},
		{GTI: GTI3, NP: 1, Digits: "12x"},
		{HasPC: true, PC: 0x4000},
		{GTI: GTI4, NAI: 0x80, Digits: "1"},
	}
	for i, a := range bad {
		if _, err := a.Marshal(); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
	for _, b := range [][]byte{nil, {0x80}, {0x01, 0x00}, {0x14}, {0x40}, {0x0C, 0, 0x13, 0x21}, {0x00, 0x00}} {
		if _, err := ParseAddress(b); err == nil {
			t.Errorf("%x: expected error", b)
		}
	}
}

func sample(typ uint8) *Message {
	return &Message{
		Type: typ, Class: 0, Handling: HandlingReturnOnError, HopCounter: 7,
		Called:  Address{GTI: GTI4, NP: NPE164, NAI: 4, Digits: "12025550123", HasSSN: true, SSN: 6},
		Calling: Address{RouteOnSSN: true, HasSSN: true, SSN: 8, HasPC: true, PC: 100},
		Data:    []byte{0x62, 0x01, 0x02},
	}
}

func TestMessageRoundTrip(t *testing.T) {
	for _, typ := range []uint8{TypeUDT, TypeUDTS, TypeXUDT, TypeXUDTS} {
		m := sample(typ)
		if typ == TypeUDTS || typ == TypeXUDTS {
			m.ReturnCause = CauseNoTranslationAddress
			m.Handling = 0
		}
		if typ == TypeUDT || typ == TypeUDTS {
			m.HopCounter = 0
		}
		if typ == TypeXUDT {
			m.Optional = []OptionalParam{{Tag: 0x05, Value: []byte{1, 2}}}
		}
		b, err := m.Marshal()
		if err != nil {
			t.Fatalf("%#x marshal: %v", typ, err)
		}
		got, err := Decode(b)
		if err != nil {
			t.Fatalf("%#x decode: %v", typ, err)
		}
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%#x: got %+v want %+v", typ, got, m)
		}
	}
}

func TestDecodeMalformed(t *testing.T) {
	good, _ := sample(TypeXUDT).Marshal()
	for i := 0; i < len(good); i++ {
		if _, err := Decode(good[:i]); err == nil {
			t.Errorf("truncated to %d: expected error", i)
		}
	}
	if _, err := Decode([]byte{0x01, 0, 0, 0, 0}); err != ErrBadType {
		t.Errorf("type: %v", err)
	}
	hc0 := append([]byte(nil), good...)
	hc0[2] = 0
	if _, err := Decode(hc0); err != ErrBadHopCount {
		t.Errorf("hop: %v", err)
	}
}

func TestNewReturn(t *testing.T) {
	m := sample(TypeUDT)
	r := NewReturn(m, CauseNoTranslationAddress)
	if r == nil || r.Type != TypeUDTS || r.ReturnCause != CauseNoTranslationAddress {
		t.Fatalf("bad return: %+v", r)
	}
	if !reflect.DeepEqual(r.Called, m.Calling) || !reflect.DeepEqual(r.Calling, m.Called) {
		t.Error("addresses not swapped")
	}
	if _, err := r.Marshal(); err != nil {
		t.Fatal(err)
	}
	x := NewReturn(sample(TypeXUDT), CauseHopCounterViolation)
	if x == nil || x.Type != TypeXUDTS || x.HopCounter != MaxHopCounter {
		t.Fatalf("bad xudts: %+v", x)
	}
	m.Handling = 0
	if NewReturn(m, 0) != nil {
		t.Error("returned without return-on-error")
	}
	if NewReturn(r, 0) != nil {
		t.Error("service message returned")
	}
}

func FuzzDecodeSCCP(f *testing.F) {
	for _, typ := range []uint8{TypeUDT, TypeUDTS, TypeXUDT, TypeXUDTS} {
		if b, err := sample(typ).Marshal(); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Add([]byte{0x11, 0x80, 0x0F, 0x04, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		// Anything that decodes must re-encode without panicking.
		_, _ = m.Marshal()
		_ = NewReturn(m, CauseUnqualified)
	})
}
