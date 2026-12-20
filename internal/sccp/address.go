// Package sccp implements ITU-T Q.713 connectionless SCCP messages (UDT, UDTS,
// XUDT, XUDTS) and Called/Calling Party Address coding. Decoders never panic
// on malformed input; they return an error instead.
package sccp

import (
	"errors"
	"fmt"
)

// Numbering plans (Q.713 §3.4.2.3.3).
const (
	NPUnknown uint8 = 0
	NPE164    uint8 = 1 // ISDN/telephony
	NPE212    uint8 = 6 // land mobile (IMSI)
	NPE214    uint8 = 7 // ISDN/mobile (MGT)
)

// Global title indicators (ITU, Q.713 §3.4.1).
const (
	GTINone uint8 = 0 // no global title
	GTI1    uint8 = 1 // NAI + digits
	GTI2    uint8 = 2 // TT + digits
	GTI3    uint8 = 3 // TT + NP/ES + digits
	GTI4    uint8 = 4 // TT + NP/ES + NAI + digits
)

// Encoding schemes.
const (
	esBCDOdd  uint8 = 1
	esBCDEven uint8 = 2
)

// Errors returned by the codec.
var (
	ErrShort       = errors.New("sccp: truncated message")
	ErrBadPointer  = errors.New("sccp: invalid pointer")
	ErrBadAddress  = errors.New("sccp: invalid address")
	ErrBadType     = errors.New("sccp: unsupported message type")
	ErrBadDigits   = errors.New("sccp: invalid global title digits")
	ErrTooLong     = errors.New("sccp: field too long")
	ErrBadHopCount = errors.New("sccp: invalid hop counter")
)

// Address is a Called or Calling Party Address.
type Address struct {
	RouteOnSSN bool // routing indicator: true = route on SSN, false = route on GT
	HasPC      bool
	PC         uint32 // 14-bit ITU point code
	HasSSN     bool
	SSN        uint8

	GTI    uint8  // 0..4
	TT     uint8  // GTI 2,3,4
	NP     uint8  // GTI 3,4
	NAI    uint8  // GTI 1,4 (7 bits)
	Digits string // 0-9 (A-F tolerated on decode)
}

const hexDigits = "0123456789ABCDEF"

func nibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func encodeBCD(d string) ([]byte, error) {
	if d == "" {
		return nil, ErrBadDigits
	}
	out := make([]byte, (len(d)+1)/2)
	for i := 0; i < len(d); i++ {
		n, ok := nibble(d[i])
		if !ok {
			return nil, ErrBadDigits
		}
		if i%2 == 0 {
			out[i/2] = n
		} else {
			out[i/2] |= n << 4
		}
	}
	return out, nil
}

func decodeBCD(b []byte, odd bool) (string, error) {
	if len(b) == 0 {
		return "", ErrBadDigits
	}
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, hexDigits[v&0x0F], hexDigits[v>>4])
	}
	if odd {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return "", ErrBadDigits
	}
	return string(out), nil
}

// Marshal encodes the address (without the leading length octet).
func (a *Address) Marshal() ([]byte, error) {
	if a.GTI > GTI4 {
		return nil, fmt.Errorf("%w: GTI %d", ErrBadAddress, a.GTI)
	}
	ind := a.GTI << 2
	if a.HasPC {
		ind |= 0x01
	}
	if a.HasSSN {
		ind |= 0x02
	}
	if a.RouteOnSSN {
		ind |= 0x40
	}
	b := []byte{ind}
	if a.HasPC {
		if a.PC > 0x3FFF {
			return nil, fmt.Errorf("%w: point code %d exceeds 14 bits", ErrBadAddress, a.PC)
		}
		b = append(b, byte(a.PC), byte(a.PC>>8))
	}
	if a.HasSSN {
		b = append(b, a.SSN)
	}
	if a.GTI == GTINone {
		if a.Digits != "" {
			return nil, ErrBadAddress
		}
		return b, nil
	}
	if a.NAI > 0x7F {
		return nil, fmt.Errorf("%w: NAI %d", ErrBadAddress, a.NAI)
	}
	if a.NP > 0x0F {
		return nil, fmt.Errorf("%w: NP %d", ErrBadAddress, a.NP)
	}
	bcd, err := encodeBCD(a.Digits)
	if err != nil {
		return nil, err
	}
	odd := len(a.Digits)%2 == 1
	es := esBCDEven
	if odd {
		es = esBCDOdd
	}
	switch a.GTI {
	case GTI1:
		n := a.NAI
		if odd {
			n |= 0x80
		}
		b = append(b, n)
	case GTI2:
		b = append(b, a.TT)
	case GTI3:
		b = append(b, a.TT, a.NP<<4|es)
	case GTI4:
		b = append(b, a.TT, a.NP<<4|es, a.NAI)
	}
	b = append(b, bcd...)
	if len(b) > 255 {
		return nil, ErrTooLong
	}
	return b, nil
}

// ParseAddress decodes an address (without the leading length octet).
//
// For GTI 2 the odd/even indication is not carried on the wire; a trailing
// zero filler nibble is treated as filler.
func ParseAddress(b []byte) (Address, error) {
	var a Address
	if len(b) < 1 {
		return a, ErrShort
	}
	ind := b[0]
	if ind&0x80 != 0 {
		return a, fmt.Errorf("%w: reserved bit set", ErrBadAddress)
	}
	a.HasPC = ind&0x01 != 0
	a.HasSSN = ind&0x02 != 0
	a.GTI = (ind >> 2) & 0x0F
	a.RouteOnSSN = ind&0x40 != 0
	if a.GTI > GTI4 {
		return a, fmt.Errorf("%w: GTI %d", ErrBadAddress, a.GTI)
	}
	p := 1
	if a.HasPC {
		if len(b) < p+2 {
			return a, ErrShort
		}
		a.PC = uint32(b[p]) | uint32(b[p+1]&0x3F)<<8
		p += 2
	}
	if a.HasSSN {
		if len(b) < p+1 {
			return a, ErrShort
		}
		a.SSN = b[p]
		p++
	}
	if a.RouteOnSSN && !a.HasSSN {
		return a, fmt.Errorf("%w: route-on-SSN without SSN", ErrBadAddress)
	}
	if a.GTI == GTINone {
		if p != len(b) {
			return a, fmt.Errorf("%w: trailing bytes", ErrBadAddress)
		}
		return a, nil
	}
	odd, hdr := false, 0
	switch a.GTI {
	case GTI1:
		hdr = 1
	case GTI2:
		hdr = 1
	case GTI3:
		hdr = 2
	case GTI4:
		hdr = 3
	}
	if len(b) < p+hdr+1 {
		return a, ErrShort
	}
	h := b[p : p+hdr]
	switch a.GTI {
	case GTI1:
		odd = h[0]&0x80 != 0
		a.NAI = h[0] & 0x7F
	case GTI2:
		a.TT = h[0]
	case GTI3, GTI4:
		a.TT = h[0]
		a.NP = h[1] >> 4
		switch h[1] & 0x0F {
		case esBCDOdd:
			odd = true
		case esBCDEven:
		default:
			return a, fmt.Errorf("%w: encoding scheme %d", ErrBadAddress, h[1]&0x0F)
		}
		if a.GTI == GTI4 {
			a.NAI = h[2] & 0x7F
		}
	}
	data := b[p+hdr:]
	if a.GTI == GTI2 && data[len(data)-1]>>4 == 0 {
		odd = true
	}
	d, err := decodeBCD(data, odd)
	if err != nil {
		return a, err
	}
	a.Digits = d
	return a, nil
}
