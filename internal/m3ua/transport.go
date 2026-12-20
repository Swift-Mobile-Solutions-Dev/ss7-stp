package m3ua

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// Conn exchanges whole M3UA messages. Implementations must be safe for one
// concurrent reader and multiple concurrent writers.
type Conn interface {
	// ReadMessage returns the next raw M3UA message (one full PDU).
	ReadMessage() ([]byte, error)
	// WriteMessage sends one raw M3UA PDU.
	WriteMessage(b []byte) error
	Close() error
	RemoteAddr() net.Addr
}

// Listener accepts M3UA connections.
type Listener interface {
	Accept(ctx context.Context) (Conn, error)
	Close() error
	Addr() net.Addr
}

// Dialer opens M3UA connections.
type Dialer interface {
	Dial(ctx context.Context, addr string) (Conn, error)
}

// StreamConn adapts a byte stream (TCP, net.Pipe, ...) to Conn by framing on
// the M3UA length field. It is used for tests and loopback; production uses SCTP.
type StreamConn struct {
	c   net.Conn
	wmu sync.Mutex
}

// NewStreamConn wraps c.
func NewStreamConn(c net.Conn) *StreamConn { return &StreamConn{c: c} }

// ReadMessage reads one length-framed PDU, rejecting oversize/invalid lengths.
func (s *StreamConn) ReadMessage() ([]byte, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(s.c, h[:]); err != nil {
		return nil, err
	}
	l := binary.BigEndian.Uint32(h[4:])
	if l < HeaderLen || l > MaxMessageLen {
		return nil, ErrLength
	}
	b := make([]byte, l)
	copy(b, h[:])
	if _, err := io.ReadFull(s.c, b[HeaderLen:]); err != nil {
		return nil, err
	}
	return b, nil
}

// WriteMessage writes one PDU.
func (s *StreamConn) WriteMessage(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.c.Write(b)
	return err
}

// Close closes the stream.
func (s *StreamConn) Close() error { return s.c.Close() }

// RemoteAddr returns the peer address.
func (s *StreamConn) RemoteAddr() net.Addr { return s.c.RemoteAddr() }

// Pipe returns two connected in-memory Conns.
func Pipe() (Conn, Conn) {
	a, b := net.Pipe()
	return NewStreamConn(a), NewStreamConn(b)
}

// Send encodes and writes m.
func Send(c Conn, m *Message) error {
	b, err := m.Encode()
	if err != nil {
		return err
	}
	return c.WriteMessage(b)
}

// Recv reads and decodes one message.
func Recv(c Conn) (*Message, error) {
	b, err := c.ReadMessage()
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// ErrUnsupported is returned when SCTP is unavailable on this platform.
var ErrUnsupported = errors.New("m3ua: sctp not supported on this platform")
