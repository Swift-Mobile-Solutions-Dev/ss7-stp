package tcap

// ComponentType is the component tag (context class, constructed).
type ComponentType uint8

// Component types (Q.773).
const (
	Invoke              ComponentType = 0xA1
	ReturnResultLast    ComponentType = 0xA2
	ReturnError         ComponentType = 0xA3
	Reject              ComponentType = 0xA4
	ReturnResultNotLast ComponentType = 0xA7
)

func (t ComponentType) String() string {
	switch t {
	case Invoke:
		return "Invoke"
	case ReturnResultLast:
		return "ReturnResultLast"
	case ReturnError:
		return "ReturnError"
	case Reject:
		return "Reject"
	case ReturnResultNotLast:
		return "ReturnResultNotLast"
	}
	return "Component(?)"
}

// Component is one decoded component. Operation and error codes are local
// (INTEGER) values, as used by MAP.
type Component struct {
	Type ComponentType

	InvokeID    int
	HasInvokeID bool // false for a Reject carrying NULL
	LinkedID    int
	HasLinked   bool // Invoke only

	OpCode    int
	HasOpCode bool // Invoke, ReturnResult*
	ErrorCode int  // ReturnError

	// ProblemType is the Reject problem tag (0x80 general, 0x81 invoke,
	// 0x82 return result, 0x83 return error) and Problem its value.
	ProblemType uint8
	Problem     uint8

	// Param is the raw TLV of the parameter (any tag), or nil.
	Param []byte
}

func decodeComponents(c []byte) ([]Component, error) {
	kids, err := Children(c, MaxComponents)
	if err != nil {
		return nil, err
	}
	out := make([]Component, 0, len(kids))
	for _, k := range kids {
		comp, err := decodeComponent(k)
		if err != nil {
			return nil, err
		}
		out = append(out, comp)
	}
	return out, nil
}

func decodeComponent(e Element) (Component, error) {
	c := Component{Type: ComponentType(e.Tag)}
	switch c.Type {
	case Invoke, ReturnResultLast, ReturnResultNotLast, ReturnError, Reject:
	default:
		return c, ErrBadComp
	}
	f, err := Children(e.Content, 8)
	if err != nil || len(f) == 0 {
		return c, ErrBadComp
	}
	switch f[0].Tag {
	case tagInt:
		if c.InvokeID, err = DecodeInt(f[0].Content); err != nil {
			return c, ErrBadComp
		}
		c.HasInvokeID = true
	case tagNull:
		if c.Type != Reject || len(f[0].Content) != 0 {
			return c, ErrBadComp
		}
	default:
		return c, ErrBadComp
	}
	f = f[1:]
	switch c.Type {
	case Invoke:
		if len(f) > 0 && f[0].Tag == 0x80 {
			if c.LinkedID, err = DecodeInt(f[0].Content); err != nil {
				return c, ErrBadComp
			}
			c.HasLinked = true
			f = f[1:]
		}
		if len(f) == 0 || f[0].Tag != tagInt {
			return c, ErrBadComp
		}
		if c.OpCode, err = DecodeInt(f[0].Content); err != nil {
			return c, ErrBadComp
		}
		c.HasOpCode = true
		if len(f) > 2 {
			return c, ErrBadComp
		}
		if len(f) == 2 {
			c.Param = f[1].Raw
		}
	case ReturnResultLast, ReturnResultNotLast:
		if len(f) == 0 {
			return c, nil
		}
		if len(f) != 1 || f[0].Tag != tagSeq {
			return c, ErrBadComp
		}
		in, err := Children(f[0].Content, 3)
		if err != nil || len(in) == 0 || in[0].Tag != tagInt || len(in) > 2 {
			return c, ErrBadComp
		}
		if c.OpCode, err = DecodeInt(in[0].Content); err != nil {
			return c, ErrBadComp
		}
		c.HasOpCode = true
		if len(in) == 2 {
			c.Param = in[1].Raw
		}
	case ReturnError:
		if len(f) < 1 || len(f) > 2 || f[0].Tag != tagInt {
			return c, ErrBadComp
		}
		if c.ErrorCode, err = DecodeInt(f[0].Content); err != nil {
			return c, ErrBadComp
		}
		if len(f) == 2 {
			c.Param = f[1].Raw
		}
	case Reject:
		if len(f) != 1 || f[0].Tag < 0x80 || f[0].Tag > 0x83 || len(f[0].Content) != 1 {
			return c, ErrBadComp
		}
		c.ProblemType, c.Problem = f[0].Tag, f[0].Content[0]
	}
	return c, nil
}

func (c *Component) marshal() ([]byte, error) {
	var body []byte
	switch {
	case c.HasInvokeID:
		body = AppendTLV(body, tagInt, EncodeInt(c.InvokeID))
	case c.Type == Reject:
		body = AppendTLV(body, tagNull, nil)
	default:
		return nil, ErrEncode
	}
	switch c.Type {
	case Invoke:
		if !c.HasOpCode {
			return nil, ErrEncode
		}
		if c.HasLinked {
			body = AppendTLV(body, 0x80, EncodeInt(c.LinkedID))
		}
		body = AppendTLV(body, tagInt, EncodeInt(c.OpCode))
		body = append(body, c.Param...)
	case ReturnResultLast, ReturnResultNotLast:
		if c.HasOpCode {
			in := AppendTLV(nil, tagInt, EncodeInt(c.OpCode))
			in = append(in, c.Param...)
			body = AppendTLV(body, tagSeq, in)
		}
	case ReturnError:
		body = AppendTLV(body, tagInt, EncodeInt(c.ErrorCode))
		body = append(body, c.Param...)
	case Reject:
		if c.ProblemType < 0x80 || c.ProblemType > 0x83 {
			return nil, ErrEncode
		}
		body = AppendTLV(body, c.ProblemType, []byte{c.Problem})
	default:
		return nil, ErrEncode
	}
	return AppendTLV(nil, byte(c.Type), body), nil
}
