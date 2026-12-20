package sccp

import "fmt"

// Message types (Q.713 Table 1).
const (
	TypeUDT   uint8 = 0x09
	TypeUDTS  uint8 = 0x0A
	TypeXUDT  uint8 = 0x11
	TypeXUDTS uint8 = 0x12
)

// ReturnCause is the SCCP return cause of UDTS/XUDTS (Q.713 §3.12).
type ReturnCause uint8

// Return causes.
const (
	CauseNoTranslationNature  ReturnCause = 0x00
	CauseNoTranslationAddress ReturnCause = 0x01
	CauseSubsystemCongestion  ReturnCause = 0x02
	CauseSubsystemFailure     ReturnCause = 0x03
	CauseUnequippedUser       ReturnCause = 0x04
	CauseMTPFailure           ReturnCause = 0x05
	CauseNetworkCongestion    ReturnCause = 0x06
	CauseUnqualified          ReturnCause = 0x07
	CauseErrorInTransport     ReturnCause = 0x08
	CauseErrorInLocalProc     ReturnCause = 0x09
	CauseNoReassembly         ReturnCause = 0x0A
	CauseSCCPFailure          ReturnCause = 0x0B
	CauseHopCounterViolation  ReturnCause = 0x0C
	CauseSegmentationNotSupp  ReturnCause = 0x0D
	CauseSegmentationFailure  ReturnCause = 0x0E
)

// HandlingReturnOnError is the message handling value requesting return of
// the message on error.
const HandlingReturnOnError uint8 = 0x8

// MaxHopCounter is the initial hop counter value.
const MaxHopCounter uint8 = 15

// OptionalParam is one XUDT/XUDTS optional parameter (excluding end-of-optional).
type OptionalParam struct {
	Tag   uint8
	Value []byte
}

// Message is a connectionless SCCP message.
type Message struct {
	Type        uint8
	Class       uint8       // protocol class (UDT/XUDT)
	Handling    uint8       // message handling (UDT/XUDT)
	ReturnCause ReturnCause // UDTS/XUDTS
	HopCounter  uint8       // XUDT/XUDTS
	Called      Address
	Calling     Address
	Data        []byte
	Optional    []OptionalParam // XUDT/XUDTS
}

// Extended reports whether m is XUDT or XUDTS.
func (m *Message) Extended() bool { return m.Type == TypeXUDT || m.Type == TypeXUDTS }

// IsService reports whether m is UDTS or XUDTS (never returned on error).
func (m *Message) IsService() bool { return m.Type == TypeUDTS || m.Type == TypeXUDTS }

// ReturnOnError reports whether the sender asked for return on error.
func (m *Message) ReturnOnError() bool {
	return !m.IsService() && m.Handling == HandlingReturnOnError
}

// Clone returns a deep copy.
func (m *Message) Clone() *Message {
	c := *m
	c.Data = append([]byte(nil), m.Data...)
	if m.Optional != nil {
		c.Optional = make([]OptionalParam, len(m.Optional))
		for i, o := range m.Optional {
			c.Optional[i] = OptionalParam{o.Tag, append([]byte(nil), o.Value...)}
		}
	}
	return &c
}

// Marshal encodes the message.
func (m *Message) Marshal() ([]byte, error) {
	if len(m.Data) == 0 || len(m.Data) > 255 {
		return nil, fmt.Errorf("%w: data length %d", ErrTooLong, len(m.Data))
	}
	called, err := m.Called.Marshal()
	if err != nil {
		return nil, err
	}
	calling, err := m.Calling.Marshal()
	if err != nil {
		return nil, err
	}
	var hdr []byte // fixed part after type
	switch m.Type {
	case TypeUDT:
		hdr = []byte{m.Handling<<4 | m.Class&0x0F}
	case TypeUDTS:
		hdr = []byte{byte(m.ReturnCause)}
	case TypeXUDT:
		hdr = []byte{m.Handling<<4 | m.Class&0x0F, m.HopCounter}
	case TypeXUDTS:
		hdr = []byte{byte(m.ReturnCause), m.HopCounter}
	default:
		return nil, ErrBadType
	}
	if m.Extended() && (m.HopCounter < 1 || m.HopCounter > MaxHopCounter) {
		return nil, ErrBadHopCount
	}
	var opt []byte
	if m.Extended() && len(m.Optional) > 0 {
		for _, o := range m.Optional {
			if o.Tag == 0 || len(o.Value) > 255 {
				return nil, ErrTooLong
			}
			opt = append(opt, o.Tag, byte(len(o.Value)))
			opt = append(opt, o.Value...)
		}
		opt = append(opt, 0)
	}
	nptr := 3
	if m.Extended() {
		nptr = 4
	}
	b := []byte{m.Type}
	b = append(b, hdr...)
	pbase := len(b)
	b = append(b, make([]byte, nptr)...)
	// Pointers are relative to their own octet.
	for i, v := range [][]byte{called, calling, m.Data} {
		if len(v) > 255 {
			return nil, ErrTooLong
		}
		off := len(b) - (pbase + i)
		if off > 255 {
			return nil, ErrTooLong
		}
		b[pbase+i] = byte(off)
		b = append(b, byte(len(v)))
		b = append(b, v...)
	}
	if m.Extended() {
		if opt != nil {
			off := len(b) - (pbase + 3)
			if off > 255 {
				return nil, ErrTooLong
			}
			b[pbase+3] = byte(off)
			b = append(b, opt...)
		}
	}
	return b, nil
}

// variable reads the length-prefixed variable part addressed by the pointer
// octet at index p.
func variable(b []byte, p int) ([]byte, error) {
	if p >= len(b) {
		return nil, ErrShort
	}
	if b[p] == 0 {
		return nil, ErrBadPointer
	}
	t := p + int(b[p])
	if t >= len(b) {
		return nil, ErrBadPointer
	}
	n := int(b[t])
	if n == 0 || t+1+n > len(b) {
		return nil, ErrBadPointer
	}
	return b[t+1 : t+1+n], nil
}

// Decode parses a connectionless SCCP message. It never panics.
func Decode(b []byte) (*Message, error) {
	if len(b) < 1 {
		return nil, ErrShort
	}
	m := &Message{Type: b[0]}
	p := 1 // next fixed-part index
	need := func(n int) error {
		if len(b) < p+n {
			return ErrShort
		}
		return nil
	}
	switch m.Type {
	case TypeUDT:
		if err := need(1); err != nil {
			return nil, err
		}
		m.Class, m.Handling = b[p]&0x0F, b[p]>>4
		p++
	case TypeUDTS:
		if err := need(1); err != nil {
			return nil, err
		}
		m.ReturnCause = ReturnCause(b[p])
		p++
	case TypeXUDT:
		if err := need(2); err != nil {
			return nil, err
		}
		m.Class, m.Handling, m.HopCounter = b[p]&0x0F, b[p]>>4, b[p+1]
		p += 2
	case TypeXUDTS:
		if err := need(2); err != nil {
			return nil, err
		}
		m.ReturnCause, m.HopCounter = ReturnCause(b[p]), b[p+1]
		p += 2
	default:
		return nil, ErrBadType
	}
	nptr := 3
	if m.Extended() {
		nptr = 4
	}
	if err := need(nptr); err != nil {
		return nil, err
	}
	var err error
	var raw [3][]byte
	for i := range raw {
		if raw[i], err = variable(b, p+i); err != nil {
			return nil, err
		}
	}
	if m.Called, err = ParseAddress(raw[0]); err != nil {
		return nil, err
	}
	if m.Calling, err = ParseAddress(raw[1]); err != nil {
		return nil, err
	}
	m.Data = append([]byte(nil), raw[2]...)
	if m.Extended() {
		if m.HopCounter < 1 || m.HopCounter > MaxHopCounter {
			return nil, ErrBadHopCount
		}
		if ptr := b[p+3]; ptr != 0 {
			if m.Optional, err = parseOptional(b, p+3+int(ptr)); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

func parseOptional(b []byte, i int) ([]OptionalParam, error) {
	var out []OptionalParam
	for {
		if i >= len(b) {
			return nil, ErrShort
		}
		tag := b[i]
		if tag == 0 {
			return out, nil
		}
		if i+1 >= len(b) {
			return nil, ErrShort
		}
		n := int(b[i+1])
		if i+2+n > len(b) {
			return nil, ErrShort
		}
		if len(out) >= 32 {
			return nil, ErrTooLong
		}
		out = append(out, OptionalParam{tag, append([]byte(nil), b[i+2:i+2+n]...)})
		i += 2 + n
	}
}

// NewReturn builds the UDTS/XUDTS answering m with cause. It returns nil when
// m must not be returned (service message or return-on-error not requested).
// Called and Calling are swapped so the answer routes back to the originator.
func NewReturn(m *Message, cause ReturnCause) *Message {
	if !m.ReturnOnError() {
		return nil
	}
	r := &Message{
		Type: TypeUDTS, ReturnCause: cause,
		Called: m.Calling, Calling: m.Called,
		Data: append([]byte(nil), m.Data...),
	}
	if m.Extended() {
		r.Type = TypeXUDTS
		r.HopCounter = MaxHopCounter
	}
	return r
}
