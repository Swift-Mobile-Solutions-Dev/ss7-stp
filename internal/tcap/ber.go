package tcap

import "errors"

// Errors returned by the codec. Decoders never panic on malformed input.
var (
	ErrTruncated  = errors.New("tcap: truncated BER element")
	ErrBadLength  = errors.New("tcap: invalid BER length")
	ErrIndefinite = errors.New("tcap: indefinite-length BER not supported")
	ErrBadTag     = errors.New("tcap: unsupported BER tag")
	ErrTrailing   = errors.New("tcap: trailing bytes")
	ErrBadType    = errors.New("tcap: unsupported message type")
	ErrBadMessage = errors.New("tcap: malformed message")
	ErrBadTID     = errors.New("tcap: invalid transaction id")
	ErrBadComp    = errors.New("tcap: malformed component")
	ErrBadDialog  = errors.New("tcap: malformed dialogue portion")
	ErrBadOID     = errors.New("tcap: malformed object identifier")
	ErrTooMany    = errors.New("tcap: too many components")
	ErrEncode     = errors.New("tcap: cannot encode")
)

// maxLenOctets bounds the number of length octets in long-form lengths.
const maxLenOctets = 4

// ReadTLV parses one BER element with a single-octet tag and a definite
// length from b. It returns the tag, the content and the remaining bytes.
// The content aliases b.
func ReadTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, ErrTruncated
	}
	tag = b[0]
	if tag&0x1F == 0x1F {
		return 0, nil, nil, ErrBadTag // multi-octet tag numbers are not used by TCAP/MAP
	}
	l := int(b[1])
	p := 2
	if l&0x80 != 0 {
		n := l & 0x7F
		if n == 0 {
			return 0, nil, nil, ErrIndefinite
		}
		if n > maxLenOctets {
			return 0, nil, nil, ErrBadLength
		}
		if len(b) < p+n {
			return 0, nil, nil, ErrTruncated
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[p+i])
		}
		p += n
		if l < 0 {
			return 0, nil, nil, ErrBadLength
		}
	}
	if l > len(b)-p {
		return 0, nil, nil, ErrTruncated
	}
	return tag, b[p : p+l], b[p+l:], nil
}

// Element is one decoded BER child.
type Element struct {
	Tag     byte
	Content []byte
	Raw     []byte // complete TLV including header
}

// Children splits constructed content into its direct child TLVs, failing
// with ErrTooMany when more than max children are present.
func Children(content []byte, max int) ([]Element, error) {
	var out []Element
	for len(content) > 0 {
		if len(out) >= max {
			return nil, ErrTooMany
		}
		t, c, rest, err := ReadTLV(content)
		if err != nil {
			return nil, err
		}
		out = append(out, Element{Tag: t, Content: c, Raw: content[:len(content)-len(rest)]})
		content = rest
	}
	return out, nil
}

func appendLen(b []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(b, byte(n))
	case n <= 0xFF:
		return append(b, 0x81, byte(n))
	case n <= 0xFFFF:
		return append(b, 0x82, byte(n>>8), byte(n))
	default:
		return append(b, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
}

// AppendTLV appends a definite-length TLV.
func AppendTLV(b []byte, tag byte, content []byte) []byte {
	b = append(b, tag)
	b = appendLen(b, len(content))
	return append(b, content...)
}

// DecodeInt decodes a signed BER INTEGER of at most four octets.
func DecodeInt(c []byte) (int, error) {
	if len(c) == 0 || len(c) > 4 {
		return 0, ErrBadComp
	}
	v := int(int8(c[0]))
	for _, x := range c[1:] {
		v = v<<8 | int(x)
	}
	return v, nil
}

// EncodeInt returns the minimal two's-complement encoding of v.
func EncodeInt(v int) []byte {
	b := []byte{byte(v)}
	for v > 127 || v < -128 {
		v >>= 8
		b = append([]byte{byte(v)}, b...)
	}
	return b
}
