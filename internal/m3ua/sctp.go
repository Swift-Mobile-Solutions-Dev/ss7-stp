package m3ua

import (
	"context"
	"io"
	"net"

	"github.com/ishidawataru/sctp"
)

// SCTPConn is an M3UA Conn over a one-to-one SCTP association (PPID 3).
// SCTP preserves message boundaries so no extra framing is needed.
type SCTPConn struct {
	c      *sctp.SCTPConn
	stream uint16
}

func newSCTPConn(c *sctp.SCTPConn) *SCTPConn { return &SCTPConn{c: c} }

// ReadMessage reads one SCTP message. Messages not carried with PPID 3 are
// dropped (fail closed) and reading continues.
func (s *SCTPConn) ReadMessage() ([]byte, error) {
	buf := make([]byte, MaxMessageLen+1)
	for {
		n, info, err := s.c.SCTPRead(buf)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, io.EOF
		}
		if info != nil && info.PPID != PPIDM3UA {
			continue
		}
		if n > MaxMessageLen {
			return nil, ErrTooLarge
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

// WriteMessage sends b with PPID 3. Management and ASPSM/ASPTM messages use
// stream 0 per RFC 4666 §4.5; DATA is sent on the configured stream.
func (s *SCTPConn) WriteMessage(b []byte) error {
	stream := uint16(0)
	if len(b) > 2 && Class(b[2]) == ClassTransfer {
		stream = s.stream
	}
	_, err := s.c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: stream, PPID: PPIDM3UA})
	return err
}

// Close closes the association.
func (s *SCTPConn) Close() error { return s.c.Close() }

// RemoteAddr returns the peer address.
func (s *SCTPConn) RemoteAddr() net.Addr { return s.c.RemoteAddr() }

// SCTPListener accepts SCTP associations.
type SCTPListener struct{ ln *sctp.SCTPListener }

// ListenSCTP listens on addr ("host:port").
func ListenSCTP(addr string) (*SCTPListener, error) {
	a, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	ln, err := sctp.ListenSCTP("sctp", a)
	if err != nil {
		return nil, err
	}
	return &SCTPListener{ln: ln}, nil
}

// Accept waits for an association; ctx cancellation closes the listener.
func (l *SCTPListener) Accept(ctx context.Context) (Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = l.ln.Close() })
	defer stop()
	c, err := l.ln.AcceptSCTP()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return newSCTPConn(c), nil
}

// Close stops listening.
func (l *SCTPListener) Close() error { return l.ln.Close() }

// Addr returns the bound address.
func (l *SCTPListener) Addr() net.Addr { return l.ln.Addr() }

// SCTPDialer dials SCTP associations.
type SCTPDialer struct{}

// Dial connects to addr ("host:port").
func (SCTPDialer) Dial(ctx context.Context, addr string) (Conn, error) {
	a, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	type res struct {
		c   *sctp.SCTPConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sctp.DialSCTP("sctp", nil, a)
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return newSCTPConn(r.c), nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}
