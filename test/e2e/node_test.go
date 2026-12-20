package e2e

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// node is a simulated SIGTRAN ASP (VLR/MSC, HLR or SMSC) written directly
// against the M3UA codec, independent of the server's own ASP implementation.
type node struct {
	t    *testing.T
	name string
	pc   uint32
	gt   string // the node's own E.164 Global Title
	conn m3ua.Conn

	data   chan *m3ua.ProtocolData // inbound DATA
	ctl    chan *m3ua.Message      // everything else (ACKs, ERR, BEATAck)
	ntfy   chan *m3ua.Message      // NTFY notifications
	ssnmIn chan *m3ua.Message      // SSNM (DUNA/DAVA/...) propagated by the STP
	beats  atomic.Int32            // BEATs received from the STP (answered)
}

// attach opens an association from ip, brings the ASP up and active and
// announces its own point code as available (DAVA).
func (s *stack) attach(name, ip string, pc uint32, gt string) *node {
	s.t.Helper()
	n := s.connect(name, ip, pc, gt)
	n.send(m3ua.NewASPSM(m3ua.TypeASPUP))
	n.expectCtl(m3ua.TypeASPUPAck)
	n.send(m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(routingContext)))
	n.expectCtl(m3ua.TypeASPACAck)
	eventually(s.t, name+" active", func() bool { return s.srv.Registry.IsUp(name) })
	n.ssnm(m3ua.TypeDAVA, pc)
	eventually(s.t, name+" dpc available", s.destAvailable(pc))
	return n
}

// connect opens the association without any M3UA signalling.
func (s *stack) connect(name, ip string, pc uint32, gt string) *node {
	s.t.Helper()
	n := &node{t: s.t, name: name, pc: pc, gt: gt, conn: s.ln.dial(ip),
		data: make(chan *m3ua.ProtocolData, 32), ctl: make(chan *m3ua.Message, 32),
		ntfy: make(chan *m3ua.Message, 32), ssnmIn: make(chan *m3ua.Message, 32)}
	go n.readLoop()
	s.t.Cleanup(func() { _ = n.conn.Close() })
	return n
}

func (n *node) readLoop() {
	for {
		m, err := m3ua.Recv(n.conn)
		if err != nil {
			return
		}
		switch {
		case m.Class == m3ua.ClassTransfer && m.Type == m3ua.TypeDATA:
			if d, err := m.ProtocolData(); err == nil {
				n.data <- d
			}
		case m.Class == m3ua.ClassASPSM && m.Type == m3ua.TypeBEAT:
			n.beats.Add(1)
			_ = m3ua.Send(n.conn, &m3ua.Message{Class: m3ua.ClassASPSM, Type: m3ua.TypeBEATAck, Params: m.Params})
		case m.Class == m3ua.ClassMGMT && m.Type == m3ua.TypeNTFY:
			select { // AS state notifications are asserted via ntfy only
			case n.ntfy <- m:
			default:
			}
		case m.Class == m3ua.ClassSSNM:
			select {
			case n.ssnmIn <- m:
			default:
			}
		default:
			n.ctl <- m
		}
	}
}

func (n *node) send(m *m3ua.Message) {
	n.t.Helper()
	if err := m3ua.Send(n.conn, m); err != nil {
		n.t.Fatalf("%s: send: %v", n.name, err)
	}
}

// ssnm sends a DUNA/DAVA for pc.
func (n *node) ssnm(t m3ua.Type, pc uint32) {
	rc := uint32(routingContext)
	n.send(m3ua.NewSSNM(t, &rc, m3ua.AffectedPC{PC: pc}))
}

func (n *node) expectCtl(t m3ua.Type) *m3ua.Message {
	n.t.Helper()
	select {
	case m := <-n.ctl:
		if m.Type != t {
			n.t.Fatalf("%s: got %s, want type %d", n.name, m, t)
		}
		return m
	case <-time.After(wait):
		n.t.Fatalf("%s: timed out waiting for message type %d", n.name, t)
		return nil
	}
}

// close drops the association (link down).
func (n *node) close() { _ = n.conn.Close() }

// delivery is one SCCP/TCAP message received by a node.
type delivery struct {
	PD   *m3ua.ProtocolData
	SCCP *sccp.Message
	TCAP *tcap.Message
}

func (n *node) recv() *delivery {
	n.t.Helper()
	select {
	case d := <-n.data:
		m, err := sccp.Decode(d.Data)
		if err != nil {
			n.t.Fatalf("%s: bad SCCP: %v", n.name, err)
		}
		dl := &delivery{PD: d, SCCP: m}
		if !m.IsService() {
			if dl.TCAP, err = tcap.Decode(m.Data); err != nil {
				n.t.Fatalf("%s: bad TCAP: %v", n.name, err)
			}
		}
		return dl
	case <-time.After(wait):
		n.t.Fatalf("%s: timed out waiting for DATA", n.name)
		return nil
	}
}

// expectNone asserts that no DATA arrives within a short grace period.
func (n *node) expectNone() {
	n.t.Helper()
	select {
	case d := <-n.data:
		n.t.Fatalf("%s: unexpected DATA %+v", n.name, d)
	case <-time.After(150 * time.Millisecond):
	}
}

// sendUDT sends one SCCP UDT (return-on-error) toward the STP.
func (n *node) sendUDT(called sccp.Address, payload []byte) {
	n.t.Helper()
	m := &sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called: called, Calling: gtAddr(sccp.NPE164, 4, n.gt), Data: payload}
	n.sendSCCP(m)
}

func (n *node) sendSCCP(m *sccp.Message) {
	n.t.Helper()
	b, err := m.Marshal()
	if err != nil {
		n.t.Fatal(err)
	}
	rc := uint32(routingContext)
	n.send(m3ua.NewData(&m3ua.ProtocolData{OPC: n.pc, DPC: stpPC, SI: 3, NI: 2, Data: b}, &rc))
}

// replyEnd answers a received Begin with a TCAP End carrying a
// ReturnResultLast for the same operation, addressed to the request's
// Calling Party GT.
func (n *node) replyEnd(req *delivery) {
	n.t.Helper()
	op := req.TCAP.Components[0].OpCode
	end := &tcap.Message{Type: tcap.End, DTID: req.TCAP.OTID,
		Components: []tcap.Component{{Type: tcap.ReturnResultLast, HasInvokeID: true, InvokeID: 1,
			HasOpCode: true, OpCode: op, Param: tcap.AppendTLV(nil, 0x30, nil)}}}
	payload, err := end.Marshal()
	if err != nil {
		n.t.Fatal(err)
	}
	n.sendUDT(req.SCCP.Calling, payload)
}
