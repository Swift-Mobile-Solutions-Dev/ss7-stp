package tcap

import (
	"strconv"
	"strings"
)

// OID is an object identifier in dotted form, e.g. "0.4.0.0.1.0.1.3".
type OID string

// Well-known object identifiers.
const (
	// DialogueAS is the dialogue-as-id (Q.773) of the EXTERNAL in the dialogue portion.
	DialogueAS OID = "0.0.17.773.1.1.1"
	// MAPNetworkLocUpV3 is the MAP network-loc-up context v3 (3GPP TS 29.002 Annex B).
	MAPNetworkLocUpV3 OID = "0.4.0.0.1.0.1.3"
	// MAPInfoRetrievalV3 is the MAP infoRetrieval context v3.
	MAPInfoRetrievalV3 OID = "0.4.0.0.1.0.14.3"
	// MAPLocationCancellationV3 is the MAP locationCancellation context v3.
	MAPLocationCancellationV3 OID = "0.4.0.0.1.0.2.3"
	// MAPSubscriberDataMngtV3 is the MAP subscriberDataManagement context v3.
	MAPSubscriberDataMngtV3 OID = "0.4.0.0.1.0.3.3"
	// MAPGprsLocationUpdateV3 is the MAP gprsLocationUpdate context v3.
	MAPGprsLocationUpdateV3 OID = "0.4.0.0.1.0.32.3"
	// MAPShortMsgGatewayV3 is the MAP shortMsgGateway context v3 (SRI-SM).
	MAPShortMsgGatewayV3 OID = "0.4.0.0.1.0.20.3"
	// MAPShortMsgMOV3 is the MAP shortMsgMO-Relay context v3.
	MAPShortMsgMOV3 OID = "0.4.0.0.1.0.21.3"
	// MAPShortMsgMTV3 is the MAP shortMsgMT-Relay context v3.
	MAPShortMsgMTV3 OID = "0.4.0.0.1.0.25.3"
)

func encodeOID(o OID) ([]byte, error) {
	parts := strings.Split(string(o), ".")
	if len(parts) < 2 {
		return nil, ErrBadOID
	}
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, ErrBadOID
		}
		arcs[i] = v
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, ErrBadOID
	}
	out := appendBase128(nil, arcs[0]*40+arcs[1])
	for _, a := range arcs[2:] {
		out = appendBase128(out, a)
	}
	return out, nil
}

func appendBase128(b []byte, v uint64) []byte {
	var tmp [10]byte
	i := len(tmp) - 1
	tmp[i] = byte(v & 0x7F)
	for v >>= 7; v > 0; v >>= 7 {
		i--
		tmp[i] = byte(v&0x7F) | 0x80
	}
	return append(b, tmp[i:]...)
}

func decodeOID(c []byte) (OID, error) {
	if len(c) == 0 {
		return "", ErrBadOID
	}
	var sb strings.Builder
	var v uint64
	first := true
	for i, x := range c {
		if v > 1<<(32-7) {
			return "", ErrBadOID // arc exceeds 32 bits
		}
		v = v<<7 | uint64(x&0x7F)
		if x&0x80 != 0 {
			if i == len(c)-1 {
				return "", ErrBadOID
			}
			continue
		}
		if first {
			a := v / 40
			if a > 2 {
				a = 2
			}
			sb.WriteString(strconv.FormatUint(a, 10))
			sb.WriteByte('.')
			sb.WriteString(strconv.FormatUint(v-a*40, 10))
			first = false
		} else {
			sb.WriteByte('.')
			sb.WriteString(strconv.FormatUint(v, 10))
		}
		v = 0
	}
	return OID(sb.String()), nil
}
