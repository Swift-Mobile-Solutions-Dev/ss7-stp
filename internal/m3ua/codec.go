package m3ua

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Decode errors. Decoding never panics on malformed input.
var (
	ErrShort      = errors.New("m3ua: short message")
	ErrVersion    = errors.New("m3ua: unsupported version")
	ErrLength     = errors.New("m3ua: invalid length")
	ErrParam      = errors.New("m3ua: malformed parameter")
	ErrTooLarge   = errors.New("m3ua: message too large")
	ErrBadPayload = errors.New("m3ua: malformed protocol data")
)

func pad4(n int) int { return (n + 3) &^ 3 }

// Encode serialises the message with 4-byte parameter padding.
func (m *Message) Encode() ([]byte, error) {
	n := HeaderLen
	for _, p := range m.Params {
		if len(p.Value)+4 > 0xffff {
			return nil, ErrParam
		}
		n += pad4(4 + len(p.Value))
	}
	if n > MaxMessageLen {
		return nil, ErrTooLarge
	}
	b := make([]byte, n)
	b[0] = Version
	b[2] = byte(m.Class)
	b[3] = byte(m.Type)
	binary.BigEndian.PutUint32(b[4:], uint32(n))
	off := HeaderLen
	for _, p := range m.Params {
		binary.BigEndian.PutUint16(b[off:], p.Tag)
		binary.BigEndian.PutUint16(b[off+2:], uint16(4+len(p.Value)))
		copy(b[off+4:], p.Value)
		off += pad4(4 + len(p.Value))
	}
	return b, nil
}

// Decode parses one complete M3UA message. Trailing bytes are rejected.
func Decode(b []byte) (*Message, error) {
	if len(b) < HeaderLen {
		return nil, ErrShort
	}
	if b[0] != Version {
		return nil, ErrVersion
	}
	l := binary.BigEndian.Uint32(b[4:])
	if l < HeaderLen || l > MaxMessageLen || int(l) != len(b) {
		return nil, fmt.Errorf("%w: %d", ErrLength, l)
	}
	m := &Message{Class: Class(b[2]), Type: Type(b[3])}
	for off := HeaderLen; off < len(b); {
		if len(b)-off < 4 {
			return nil, ErrParam
		}
		tag := binary.BigEndian.Uint16(b[off:])
		pl := int(binary.BigEndian.Uint16(b[off+2:]))
		if pl < 4 || off+pl > len(b) {
			return nil, ErrParam
		}
		v := make([]byte, pl-4)
		copy(v, b[off+4:off+pl])
		m.Params = append(m.Params, Param{Tag: tag, Value: v})
		next := off + pad4(pl)
		if next > len(b) {
			return nil, ErrParam
		}
		off = next
	}
	return m, nil
}

// ProtocolData is the DATA message Protocol Data parameter (RFC 4666 §3.3.1).
type ProtocolData struct {
	OPC, DPC uint32
	SI, NI   uint8
	MP, SLS  uint8
	Data     []byte
}

// Marshal encodes the Protocol Data parameter value.
func (d *ProtocolData) Marshal() []byte {
	b := make([]byte, 12+len(d.Data))
	binary.BigEndian.PutUint32(b[0:], d.OPC)
	binary.BigEndian.PutUint32(b[4:], d.DPC)
	b[8], b[9], b[10], b[11] = d.SI, d.NI, d.MP, d.SLS
	copy(b[12:], d.Data)
	return b
}

// ParseProtocolData decodes a Protocol Data parameter value.
func ParseProtocolData(b []byte) (*ProtocolData, error) {
	if len(b) < 12 {
		return nil, ErrBadPayload
	}
	d := &ProtocolData{
		OPC: binary.BigEndian.Uint32(b[0:]),
		DPC: binary.BigEndian.Uint32(b[4:]),
		SI:  b[8], NI: b[9], MP: b[10], SLS: b[11],
		Data: append([]byte(nil), b[12:]...),
	}
	return d, nil
}

// NewData builds a DATA message.
func NewData(d *ProtocolData, rc *uint32) *Message {
	m := &Message{Class: ClassTransfer, Type: TypeDATA}
	if rc != nil {
		m.Params = append(m.Params, u32Param(TagRoutingContext, *rc))
	}
	m.Params = append(m.Params, Param{Tag: TagProtocolData, Value: d.Marshal()})
	return m
}

// ProtocolData extracts the Protocol Data from a DATA message.
func (m *Message) ProtocolData() (*ProtocolData, error) {
	v, ok := m.Find(TagProtocolData)
	if !ok {
		return nil, ErrBadPayload
	}
	return ParseProtocolData(v)
}

func u32Param(tag uint16, v uint32) Param {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return Param{Tag: tag, Value: b}
}

// U32 reads a 4-byte parameter value.
func (m *Message) U32(tag uint16) (uint32, bool) {
	v, ok := m.Find(tag)
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

// AffectedPC is one entry of an Affected Point Code parameter (mask + PC).
type AffectedPC struct {
	Mask uint8
	PC   uint32
}

// NewSSNM builds DUNA/DAVA/DAUD/SCON/DUPU with affected point codes.
func NewSSNM(t Type, rc *uint32, pcs ...AffectedPC) *Message {
	m := &Message{Class: ClassSSNM, Type: t}
	if rc != nil {
		m.Params = append(m.Params, u32Param(TagRoutingContext, *rc))
	}
	b := make([]byte, 4*len(pcs))
	for i, p := range pcs {
		binary.BigEndian.PutUint32(b[4*i:], uint32(p.Mask)<<24|p.PC&0xffffff)
	}
	return &Message{Class: ClassSSNM, Type: t, Params: append(m.Params, Param{Tag: TagAffectedPC, Value: b})}
}

// AffectedPCs parses the Affected Point Code parameter.
func (m *Message) AffectedPCs() ([]AffectedPC, error) {
	v, ok := m.Find(TagAffectedPC)
	if !ok || len(v)%4 != 0 {
		return nil, ErrParam
	}
	out := make([]AffectedPC, 0, len(v)/4)
	for i := 0; i < len(v); i += 4 {
		w := binary.BigEndian.Uint32(v[i:])
		out = append(out, AffectedPC{Mask: uint8(w >> 24), PC: w & 0xffffff})
	}
	return out, nil
}

// Simple constructors for ASPSM/ASPTM/MGMT messages.

// NewASPSM builds an ASPSM message with optional heartbeat data / ASP id.
func NewASPSM(t Type, params ...Param) *Message {
	return &Message{Class: ClassASPSM, Type: t, Params: params}
}

// NewASPTM builds an ASPTM message.
func NewASPTM(t Type, params ...Param) *Message {
	return &Message{Class: ClassASPTM, Type: t, Params: params}
}

// NewERR builds an ERR message.
func NewERR(code uint32) *Message {
	return &Message{Class: ClassMGMT, Type: TypeERR, Params: []Param{u32Param(TagErrorCode, code)}}
}

// NewNTFY builds a NTFY message.
func NewNTFY(statusType, info uint16) *Message {
	v := make([]byte, 4)
	binary.BigEndian.PutUint16(v, statusType)
	binary.BigEndian.PutUint16(v[2:], info)
	return &Message{Class: ClassMGMT, Type: TypeNTFY, Params: []Param{{Tag: TagStatus, Value: v}}}
}

// TrafficModeParam builds a Traffic Mode Type parameter.
func TrafficModeParam(mode uint32) Param { return u32Param(TagTrafficMode, mode) }

// RoutingContextParam builds a Routing Context parameter.
func RoutingContextParam(rc uint32) Param { return u32Param(TagRoutingContext, rc) }
