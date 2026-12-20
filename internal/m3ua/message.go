// Package m3ua implements the RFC 4666 M3UA wire codec and a transport
// abstraction that runs over SCTP (PPID 3) or any in-memory stream.
package m3ua

import "fmt"

// Version is the M3UA protocol version (release 1).
const Version = 1

// PPIDM3UA is the SCTP payload protocol identifier for M3UA.
const PPIDM3UA = 3

// HeaderLen is the length of the M3UA common header.
const HeaderLen = 8

// MaxMessageLen bounds accepted messages (fail closed on oversize input).
const MaxMessageLen = 65535

// Class is the M3UA message class.
type Class uint8

// Message classes (RFC 4666 §3.1.3).
const (
	ClassMGMT     Class = 0
	ClassTransfer Class = 1
	ClassSSNM     Class = 2
	ClassASPSM    Class = 3
	ClassASPTM    Class = 4
)

// Type is the message type within a class.
type Type uint8

// MGMT messages.
const (
	TypeERR  Type = 0
	TypeNTFY Type = 1
)

// Transfer messages.
const TypeDATA Type = 1

// SSNM messages.
const (
	TypeDUNA Type = 1
	TypeDAVA Type = 2
	TypeDAUD Type = 3
	TypeSCON Type = 4
	TypeDUPU Type = 5
	TypeDRST Type = 6
)

// ASPSM messages.
const (
	TypeASPUP    Type = 1
	TypeASPDN    Type = 2
	TypeBEAT     Type = 3
	TypeASPUPAck Type = 4
	TypeASPDNAck Type = 5
	TypeBEATAck  Type = 6
)

// ASPTM messages.
const (
	TypeASPAC    Type = 1
	TypeASPIA    Type = 2
	TypeASPACAck Type = 3
	TypeASPIAAck Type = 4
)

// Parameter tags (RFC 4666 §3.2).
const (
	TagInfoString      uint16 = 0x0004
	TagRoutingContext  uint16 = 0x0006
	TagDiagnosticInfo  uint16 = 0x0007
	TagHeartbeatData   uint16 = 0x0009
	TagTrafficMode     uint16 = 0x000b
	TagErrorCode       uint16 = 0x000c
	TagStatus          uint16 = 0x000d
	TagASPIdentifier   uint16 = 0x0011
	TagAffectedPC      uint16 = 0x0012
	TagCorrelationID   uint16 = 0x0013
	TagNetworkAppear   uint16 = 0x0200
	TagUserCause       uint16 = 0x0204
	TagCongestion      uint16 = 0x0205
	TagConcernedDest   uint16 = 0x0206
	TagRoutingKey      uint16 = 0x0207
	TagRegResult       uint16 = 0x0208
	TagDeregResult     uint16 = 0x0209
	TagLocalRoutingKey uint16 = 0x020a
	TagDestPC          uint16 = 0x020b
	TagServiceInd      uint16 = 0x020c
	TagOriginPCList    uint16 = 0x020e
	TagProtocolData    uint16 = 0x0210
	TagRegStatus       uint16 = 0x0212
	TagDeregStatus     uint16 = 0x0213
)

// Traffic mode types.
const (
	TrafficOverride  uint32 = 1
	TrafficLoadshare uint32 = 2
	TrafficBroadcast uint32 = 3
)

// Error codes (RFC 4666 §3.8.1).
const (
	ErrInvalidVersion       uint32 = 0x01
	ErrUnsupportedClass     uint32 = 0x03
	ErrUnsupportedType      uint32 = 0x04
	ErrUnsupportedTraffic   uint32 = 0x05
	ErrUnexpectedMessage    uint32 = 0x06
	ErrProtocolError        uint32 = 0x07
	ErrInvalidRoutingCtx    uint32 = 0x09
	ErrInvalidStreamID      uint32 = 0x0a
	ErrRefusedMgmtBlocking  uint32 = 0x0d
	ErrASPIdentRequired     uint32 = 0x0e
	ErrInvalidASPIdentifier uint32 = 0x0f
	ErrInvalidParamValue    uint32 = 0x11
	ErrParamFieldError      uint32 = 0x12
	ErrUnexpectedParam      uint32 = 0x13
	ErrDestinationStatusUnk uint32 = 0x14
	ErrInvalidNetworkApp    uint32 = 0x15
	ErrMissingParameter     uint32 = 0x16
	ErrInvalidRoutingKey    uint32 = 0x17
	ErrNoConfiguredAS       uint32 = 0x18
)

// Notify status types/infos.
const (
	StatusTypeASStateChange uint16 = 1
	StatusTypeOther         uint16 = 2

	StatusASInactive uint16 = 2
	StatusASActive   uint16 = 3
	StatusASPending  uint16 = 4

	StatusInsufficientASPs uint16 = 1
	StatusAltASPActive     uint16 = 2
	StatusASPFailure       uint16 = 3
)

// Param is a raw TLV parameter. Value excludes the 4-byte header and padding.
type Param struct {
	Tag   uint16
	Value []byte
}

// Message is a decoded M3UA message.
type Message struct {
	Class  Class
	Type   Type
	Params []Param
}

// Key identifies a (class,type) pair.
func (m *Message) Key() uint16 { return uint16(m.Class)<<8 | uint16(m.Type) }

// Find returns the first parameter with tag.
func (m *Message) Find(tag uint16) ([]byte, bool) {
	for _, p := range m.Params {
		if p.Tag == tag {
			return p.Value, true
		}
	}
	return nil, false
}

func (m *Message) String() string {
	return fmt.Sprintf("m3ua{class=%d type=%d params=%d}", m.Class, m.Type, len(m.Params))
}
