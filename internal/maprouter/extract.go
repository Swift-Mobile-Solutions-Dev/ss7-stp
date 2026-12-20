// Package maprouter extracts subscriber keys (IMSI, MSISDN, Service Centre
// Address) from 3GPP TS 29.002 MAP operations carried in TCAP and routes on
// them: it picks the destination by key prefix when the SCCP Called Party GT
// alone is ambiguous, rewrites the Called Party Address / DPC, and tracks TCAP
// transactions so Continue/End/Abort follow the same dialogue.
//
// Nothing here panics on malformed MAP/BER input; errors are returned and
// the caller counts and drops.
package maprouter

import (
	"errors"
	"fmt"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// MAP operation codes (3GPP TS 29.002 §17.7.1).
const (
	OpUpdateLocation         = 2
	OpCancelLocation         = 3
	OpInsertSubscriberData   = 7
	OpUpdateGprsLocation     = 23
	OpMTForwardSM            = 44
	OpSendRoutingInfoForSM   = 45
	OpMOForwardSM            = 46
	OpSendAuthenticationInfo = 56
)

var opNames = map[int]string{
	OpUpdateLocation:         "UpdateLocation",
	OpCancelLocation:         "CancelLocation",
	OpInsertSubscriberData:   "InsertSubscriberData",
	OpUpdateGprsLocation:     "UpdateGprsLocation",
	OpMTForwardSM:            "MT-ForwardSM",
	OpSendRoutingInfoForSM:   "SendRoutingInfoForSM",
	OpMOForwardSM:            "MO-ForwardSM",
	OpSendAuthenticationInfo: "SendAuthenticationInfo",
}

// OpName returns the operation name, or "" if the opcode is unsupported.
func OpName(op int) string { return opNames[op] }

// Supported reports whether op is an operation Extract understands.
func Supported(op int) bool { _, ok := opNames[op]; return ok }

// ErrMalformed is returned for MAP parameters that cannot be parsed.
var ErrMalformed = errors.New("maprouter: malformed MAP parameter")

// Keys are the subscriber keys found in one MAP invoke. Empty means absent.
type Keys struct {
	Op     int
	IMSI   string
	MSISDN string
	SCA    string // Service Centre Address
}

const (
	maxIMSIDigits   = 15
	maxAddrDigits   = 20
	maxParamKids    = 16
	maxWrapperDepth = 3
)

// ASN.1 tags used by the supported MAP arguments.
const (
	tagOctets = 0x04 // universal OCTET STRING (IMSI)
	tagSeq    = 0x30
	tagCtx0   = 0x80
	tagCtx2   = 0x82
	tagCtx4   = 0x84
)

// Extract returns the subscriber keys of an Invoke component. ok is false
// when the operation is not one of the supported MAP operations.
func Extract(c *tcap.Component) (k Keys, ok bool, err error) {
	if c.Type != tcap.Invoke || !c.HasOpCode || !Supported(c.OpCode) {
		return k, false, nil
	}
	k.Op = c.OpCode
	if len(c.Param) == 0 {
		return k, true, nil // no argument: nothing to key on
	}
	tag, content, rest, err := tcap.ReadTLV(c.Param)
	if err != nil || len(rest) != 0 {
		return k, true, fmt.Errorf("%w: bad argument encoding", ErrMalformed)
	}
	switch c.OpCode {
	case OpUpdateLocation, OpUpdateGprsLocation, OpCancelLocation, OpSendAuthenticationInfo:
		k.IMSI, err = leadingIMSI(tag, content, tagOctets)
	case OpInsertSubscriberData:
		k.IMSI, err = leadingIMSI(tag, content, tagCtx0)
	case OpSendRoutingInfoForSM:
		err = extractSRISM(&k, tag, content)
	case OpMTForwardSM:
		err = extractFSM(&k, tag, content, false)
	case OpMOForwardSM:
		err = extractFSM(&k, tag, content, true)
	}
	return k, true, err
}

// leadingIMSI finds the IMSI that opens an argument. The argument is either
// the IMSI itself (MAP v1/v2) or a (possibly wrapped) SEQUENCE whose first
// element is the IMSI. A first element with another tag means the IMSI is
// absent (it is OPTIONAL in InsertSubscriberData).
func leadingIMSI(tag byte, content []byte, want byte) (string, error) {
	for depth := 0; ; depth++ {
		if tag&0x20 == 0 { // primitive
			if tag != want {
				return "", nil
			}
			return decodeIMSI(content)
		}
		if tag != tagSeq {
			return "", nil // constructed element that is not an IMSI wrapper
		}
		if depth >= maxWrapperDepth {
			return "", ErrMalformed
		}
		t, c, _, err := tcap.ReadTLV(content)
		if err != nil {
			if len(content) == 0 {
				return "", nil // empty SEQUENCE
			}
			return "", fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		tag, content = t, c
	}
}

func extractSRISM(k *Keys, tag byte, content []byte) error {
	if tag != tagSeq {
		return ErrMalformed
	}
	kids, err := tcap.Children(content, maxParamKids)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	for _, e := range kids {
		switch e.Tag {
		case tagCtx0:
			if k.MSISDN, err = decodeAddress(e.Content); err != nil {
				return err
			}
		case tagCtx2:
			if k.SCA, err = decodeAddress(e.Content); err != nil {
				return err
			}
		}
	}
	return nil
}

// extractFSM handles MT-/MO-ForwardSM: SEQUENCE { sm-RP-DA, sm-RP-OA,
// sm-RP-UI, ... [imsi for MO] } where DA/OA are CHOICEs tagged imsi [0],
// msisdn [2] or serviceCentreAddress [4].
func extractFSM(k *Keys, tag byte, content []byte, mo bool) error {
	if tag != tagSeq {
		return ErrMalformed
	}
	kids, err := tcap.Children(content, maxParamKids)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	for i, e := range kids {
		if i < 2 { // sm-RP-DA, sm-RP-OA
			switch e.Tag {
			case tagCtx0:
				k.IMSI, err = decodeIMSI(e.Content)
			case tagCtx2:
				k.MSISDN, err = decodeAddress(e.Content)
			case tagCtx4:
				k.SCA, err = decodeAddress(e.Content)
			}
		} else if mo && i == 3 && e.Tag == tagOctets { // optional trailing IMSI
			k.IMSI, err = decodeIMSI(e.Content)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// decodeIMSI decodes a TBCD IMSI (3GPP TS 29.002 IMSI: 3..8 octets).
func decodeIMSI(b []byte) (string, error) {
	if len(b) < 3 || len(b) > 8 {
		return "", fmt.Errorf("%w: IMSI length %d", ErrMalformed, len(b))
	}
	s, err := tbcd(b, maxIMSIDigits)
	if err != nil || len(s) < 5 {
		return "", fmt.Errorf("%w: IMSI digits", ErrMalformed)
	}
	return s, nil
}

// decodeAddress decodes an AddressString / ISDN-AddressString: one
// extension/TON/NPI octet followed by TBCD digits.
func decodeAddress(b []byte) (string, error) {
	if len(b) < 2 || len(b) > 1+maxAddrDigits/2 || b[0]&0x80 == 0 {
		return "", fmt.Errorf("%w: address string", ErrMalformed)
	}
	s, err := tbcd(b[1:], maxAddrDigits)
	if err != nil {
		return "", err
	}
	return s, nil
}

// tbcd decodes telephony BCD (low nibble first). A single trailing 0xF
// filler is allowed; other non-decimal nibbles are rejected.
func tbcd(b []byte, maxDigits int) (string, error) {
	out := make([]byte, 0, len(b)*2)
	for i, v := range b {
		lo, hi := v&0x0F, v>>4
		if lo > 9 {
			return "", ErrMalformed
		}
		out = append(out, '0'+lo)
		if hi == 0x0F && i == len(b)-1 {
			break
		}
		if hi > 9 {
			return "", ErrMalformed
		}
		out = append(out, '0'+hi)
	}
	if len(out) == 0 || len(out) > maxDigits {
		return "", ErrMalformed
	}
	return string(out), nil
}

// EncodeIMSI encodes digits as a TBCD IMSI (for tests and tooling).
func EncodeIMSI(d string) []byte { return encodeTBCD(d) }

// EncodeAddress encodes digits as an international ISDN-AddressString.
func EncodeAddress(d string) []byte { return append([]byte{0x91}, encodeTBCD(d)...) }

func encodeTBCD(d string) []byte {
	out := make([]byte, (len(d)+1)/2)
	for i := 0; i < len(d); i++ {
		n := d[i] - '0'
		if i%2 == 0 {
			out[i/2] = n
		} else {
			out[i/2] |= n << 4
		}
	}
	if len(d)%2 == 1 {
		out[len(out)-1] |= 0xF0
	}
	return out
}
