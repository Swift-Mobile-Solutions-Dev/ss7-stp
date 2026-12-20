// Package tcap implements an ITU-T Q.773 TCAP codec (ASN.1 BER): transaction
// portion (Begin/Continue/End/Abort with OTID/DTID), dialogue portion
// (application context name) and component portion (Invoke, ReturnResultLast,
// ReturnResultNotLast, ReturnError, Reject).
//
// Decoders never panic: malformed, truncated or indefinite-length input
// yields an error. Only definite-length encodings with single-octet tags are
// accepted; nesting is structurally bounded.
package tcap

import "fmt"

// MsgType is the transaction portion message type tag.
type MsgType uint8

// Message types (Q.773, APPLICATION class, constructed).
const (
	Begin    MsgType = 0x62
	End      MsgType = 0x64
	Continue MsgType = 0x65
	Abort    MsgType = 0x67
)

func (t MsgType) String() string {
	switch t {
	case Begin:
		return "Begin"
	case End:
		return "End"
	case Continue:
		return "Continue"
	case Abort:
		return "Abort"
	}
	return fmt.Sprintf("MsgType(0x%02x)", uint8(t))
}

// Tags within the transaction portion.
const (
	tagOTID       = 0x48
	tagDTID       = 0x49
	tagPAbort     = 0x4A
	tagDialogue   = 0x6B
	tagComponents = 0x6C
	tagExternal   = 0x28
	tagOIDUniv    = 0x06
	tagSeq        = 0x30
	tagInt        = 0x02
	tagNull       = 0x05
)

// MaxComponents bounds the components accepted in one message.
const MaxComponents = 32

// Message is a decoded TCAP message.
type Message struct {
	Type MsgType
	OTID []byte // 1..4 octets; Begin and Continue
	DTID []byte // 1..4 octets; Continue, End and Abort

	Dialogue   *Dialogue // optional dialogue portion
	Components []Component

	// PAbortCause is set for an Abort carrying a P-Abort cause.
	PAbortCause    uint8
	HasPAbortCause bool
}

// Decode parses a complete TCAP message.
func Decode(b []byte) (*Message, error) {
	tag, content, rest, err := ReadTLV(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, ErrTrailing
	}
	m := &Message{Type: MsgType(tag)}
	switch m.Type {
	case Begin, End, Continue, Abort:
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrBadType, tag)
	}
	kids, err := Children(content, MaxComponents+8)
	if err != nil {
		return nil, err
	}
	for _, k := range kids {
		switch k.Tag {
		case tagOTID:
			if m.OTID, err = tid(k.Content); err != nil {
				return nil, err
			}
		case tagDTID:
			if m.DTID, err = tid(k.Content); err != nil {
				return nil, err
			}
		case tagDialogue:
			if m.Dialogue, err = decodeDialogue(k.Content); err != nil {
				return nil, err
			}
		case tagComponents:
			if m.Components, err = decodeComponents(k.Content); err != nil {
				return nil, err
			}
		case tagPAbort:
			if len(k.Content) != 1 {
				return nil, ErrBadMessage
			}
			m.PAbortCause, m.HasPAbortCause = k.Content[0], true
		}
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	return m, nil
}

func tid(c []byte) ([]byte, error) {
	if len(c) < 1 || len(c) > 4 {
		return nil, ErrBadTID
	}
	return append([]byte(nil), c...), nil
}

func (m *Message) check() error {
	switch m.Type {
	case Begin:
		if m.OTID == nil {
			return fmt.Errorf("%w: Begin without OTID", ErrBadMessage)
		}
	case Continue:
		if m.OTID == nil || m.DTID == nil {
			return fmt.Errorf("%w: Continue needs OTID and DTID", ErrBadMessage)
		}
	case End, Abort:
		if m.DTID == nil {
			return fmt.Errorf("%w: %s without DTID", ErrBadMessage, m.Type)
		}
	}
	return nil
}

// Marshal encodes the message.
func (m *Message) Marshal() ([]byte, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	var body []byte
	if m.OTID != nil && m.Type != End && m.Type != Abort {
		if len(m.OTID) > 4 {
			return nil, ErrBadTID
		}
		body = AppendTLV(body, tagOTID, m.OTID)
	}
	if m.DTID != nil && m.Type != Begin {
		if len(m.DTID) > 4 {
			return nil, ErrBadTID
		}
		body = AppendTLV(body, tagDTID, m.DTID)
	}
	if m.Type == Abort && m.HasPAbortCause {
		body = AppendTLV(body, tagPAbort, []byte{m.PAbortCause})
	}
	if m.Dialogue != nil {
		d, err := m.Dialogue.marshal()
		if err != nil {
			return nil, err
		}
		body = AppendTLV(body, tagDialogue, d)
	}
	if len(m.Components) > 0 {
		if len(m.Components) > MaxComponents {
			return nil, ErrTooMany
		}
		var cs []byte
		for i := range m.Components {
			c, err := m.Components[i].marshal()
			if err != nil {
				return nil, err
			}
			cs = append(cs, c...)
		}
		body = AppendTLV(body, tagComponents, cs)
	}
	switch m.Type {
	case Begin, End, Continue, Abort:
		return AppendTLV(nil, byte(m.Type), body), nil
	}
	return nil, ErrBadType
}
