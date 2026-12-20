package tcap

// DialogueType identifies the dialogue APDU carried in the dialogue portion.
type DialogueType uint8

// Dialogue APDU tags (Q.773, APPLICATION class).
const (
	AARQ DialogueType = 0x60 // dialogue request
	AARE DialogueType = 0x61 // dialogue response
	ABRT DialogueType = 0x64 // dialogue abort
)

// Dialogue is the decoded dialogue portion.
type Dialogue struct {
	Type DialogueType
	// AppContext is the application context name (AARQ/AARE).
	AppContext OID
}

// decodeDialogue parses EXTERNAL { dialogue-as-id, [0] dialogue APDU }.
func decodeDialogue(c []byte) (*Dialogue, error) {
	ext, err := Children(c, 2)
	if err != nil || len(ext) != 1 || ext[0].Tag != tagExternal {
		return nil, ErrBadDialog
	}
	kids, err := Children(ext[0].Content, 4)
	if err != nil {
		return nil, ErrBadDialog
	}
	var apdu []byte
	var haveOID, haveAPDU bool
	for _, k := range kids {
		switch k.Tag {
		case tagOIDUniv:
			o, err := decodeOID(k.Content)
			if err != nil || o != DialogueAS {
				return nil, ErrBadDialog // only structured dialogue is supported
			}
			haveOID = true
		case 0xA0: // single-ASN1-type
			apdu, haveAPDU = k.Content, true
		}
	}
	if !haveOID || !haveAPDU {
		return nil, ErrBadDialog
	}
	tag, body, rest, err := ReadTLV(apdu)
	if err != nil || len(rest) != 0 {
		return nil, ErrBadDialog
	}
	d := &Dialogue{Type: DialogueType(tag)}
	switch d.Type {
	case AARQ, AARE, ABRT:
	default:
		return nil, ErrBadDialog
	}
	fields, err := Children(body, 8)
	if err != nil {
		return nil, ErrBadDialog
	}
	for _, f := range fields {
		if f.Tag != 0xA1 || d.Type == ABRT {
			continue
		}
		t, oc, rest, err := ReadTLV(f.Content)
		if err != nil || t != tagOIDUniv || len(rest) != 0 {
			return nil, ErrBadDialog
		}
		if d.AppContext, err = decodeOID(oc); err != nil {
			return nil, ErrBadDialog
		}
	}
	return d, nil
}

func (d *Dialogue) marshal() ([]byte, error) {
	var body []byte
	switch d.Type {
	case AARQ:
		body = AppendTLV(body, 0x80, []byte{0x07, 0x80}) // protocol-version v1
	case AARE:
		body = AppendTLV(body, 0x80, []byte{0x07, 0x80})
	case ABRT:
	default:
		return nil, ErrBadDialog
	}
	if d.Type != ABRT {
		oc, err := encodeOID(d.AppContext)
		if err != nil {
			return nil, err
		}
		body = AppendTLV(body, 0xA1, AppendTLV(nil, tagOIDUniv, oc))
	}
	if d.Type == AARE {
		// result accepted, result-source-diagnostic dialogue-service-user null
		body = AppendTLV(body, 0xA2, AppendTLV(nil, tagInt, []byte{0}))
		body = AppendTLV(body, 0xA3, AppendTLV(nil, 0xA1, AppendTLV(nil, tagInt, []byte{0})))
	}
	apdu := AppendTLV(nil, byte(d.Type), body)
	oid, err := encodeOID(DialogueAS)
	if err != nil {
		return nil, err
	}
	ext := AppendTLV(nil, tagOIDUniv, oid)
	ext = AppendTLV(ext, 0xA0, apdu)
	return AppendTLV(nil, tagExternal, ext), nil
}
