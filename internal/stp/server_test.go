package stp

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestExampleConfigValid(t *testing.T) {
	raw, err := os.ReadFile("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if n, ok := c.PeerForAddr(mustAddr("198.51.100.10")); !ok || n != "asp-a" {
		t.Fatalf("peer lookup: %q %v", n, ok)
	}
}

func TestConfigRejects(t *testing.T) {
	for name, y := range map[string]string{
		"empty":     "",
		"unknown":   "bogus: 1\n",
		"nopc":      "stp: {listen: '192.0.2.1:2905'}\n",
		"badlisten": "stp: {point_code: 1, listen: nope}\n",
		"dpc0":      "stp: {point_code: 1, listen: '192.0.2.1:2905', destination_peers: {0: a}}\npeers: [{name: a, address: '192.0.2.2:2905'}]\n",
		"dpc14bit":  "stp: {point_code: 1, listen: '192.0.2.1:2905', destination_peers: {16384: a}}\npeers: [{name: a, address: '192.0.2.2:2905'}]\n",
		"unkpeer":   "stp: {point_code: 1, listen: '192.0.2.1:2905', destination_peers: {2002: ghost}}\npeers: [{name: a, address: '192.0.2.2:2905'}]\n",
	} {
		c, err := Parse([]byte(y))
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

type fakeConn struct {
	m3ua.Conn
	addr net.Addr
}

func (f fakeConn) RemoteAddr() net.Addr { return f.addr }

func newTestServer(t *testing.T) *Server {
	t.Helper()
	raw, _ := os.ReadFile("../../configs/example.yaml")
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	store := config.NewStore[*Config]()
	if _, err := store.Update(c, raw); err != nil {
		t.Fatal(err)
	}
	return NewServer(store, nil)
}

func TestServerAllowlistFailClosed(t *testing.T) {
	s := newTestServer(t)
	a, b := m3ua.Pipe()
	defer b.Close()
	s.handleConn(context.Background(), fakeConn{a, &net.TCPAddr{IP: net.ParseIP("192.0.2.99"), Port: 2905}})
	if s.Rejected.Load() != 1 {
		t.Fatalf("rejected = %d", s.Rejected.Load())
	}
}

func TestServerAcceptsKnownPeer(t *testing.T) {
	s := newTestServer(t)
	a, b := m3ua.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.handleConn(ctx, fakeConn{a, &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 2905}})
		close(done)
	}()
	_ = m3ua.Send(b, m3ua.NewASPSM(m3ua.TypeASPUP))
	if m, err := m3ua.Recv(b); err != nil || m.Type != m3ua.TypeASPUPAck {
		t.Fatalf("got %v %v", m, err)
	}
	_ = m3ua.Send(b, m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(1)))
	m, err := m3ua.Recv(b)
	if err == nil && m.Type == m3ua.TypeNTFY { // AS-Inactive follows ASPUP-ACK
		m, err = m3ua.Recv(b)
	}
	if err != nil || m.Type != m3ua.TypeASPACAck {
		t.Fatalf("got %v %v", m, err)
	}
	if !s.Registry.IsUp("asp-a") {
		t.Fatal("peer should be up in registry")
	}
	// Wrong routing context is refused.
	_ = m3ua.Send(b, m3ua.NewASPTM(m3ua.TypeASPAC, m3ua.RoutingContextParam(42)))
	m, err = m3ua.Recv(b)
	if err == nil && m.Type == m3ua.TypeNTFY { // AS-Active follows ASPAC-ACK
		m, err = m3ua.Recv(b)
	}
	if err != nil || m.Type != m3ua.TypeERR {
		t.Fatalf("got %v %v", m, err)
	}
	// DATA from a point code outside the allowlist is dropped.
	rc := uint32(1)
	_ = m3ua.Send(b, m3ua.NewData(&m3ua.ProtocolData{OPC: 9999, DPC: 1000}, &rc))
	deadline := time.Now().Add(2 * time.Second)
	for s.Stats.Dropped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s.Stats.Dropped.Load() != 1 {
		t.Fatal("data from non-allowlisted OPC not dropped")
	}
	cancel()
	<-done
}

type strAddr string

func (strAddr) Network() string  { return "sctp" }
func (s strAddr) String() string { return string(s) }

func TestRemoteIPsMultiHomed(t *testing.T) {
	ips, ok := remoteIPs(strAddr("198.51.100.10/192.0.2.99:2905"))
	if !ok || len(ips) != 2 || ips[1].String() != "192.0.2.99" {
		t.Fatalf("%v %v", ips, ok)
	}
	if ips, ok = remoteIPs(strAddr("[2001:db8::1]/198.51.100.10:2905")); !ok || len(ips) != 2 {
		t.Fatalf("%v %v", ips, ok)
	}
	if _, ok = remoteIPs(strAddr("198.51.100.10/bogus:2905")); ok {
		t.Fatal("unparsable address accepted")
	}
}

func TestServerRejectsIfAnyRemoteAddrNotAllowed(t *testing.T) {
	s := newTestServer(t)
	a, b := m3ua.Pipe()
	defer b.Close()
	// Primary is a known peer; the secondary address is not allowlisted.
	s.handleConn(context.Background(), fakeConn{a, strAddr("198.51.100.10/192.0.2.99:2905")})
	if s.Rejected.Load() != 1 {
		t.Fatalf("rejected = %d", s.Rejected.Load())
	}
}

func TestServerPerPeerLimitAndRegistry(t *testing.T) {
	s := newTestServer(t)
	cfg := s.Store.Load().Value
	cfg.STP.MaxAssociationsPerPeer = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 2905}
	var peers []m3ua.Conn
	dones := make([]chan struct{}, 3)
	for i := range dones {
		a, b := m3ua.Pipe()
		peers = append(peers, b)
		dones[i] = make(chan struct{})
		go func() { s.handleConn(ctx, fakeConn{a, addr}); close(dones[i]) }()
		if i < 2 {
			_ = m3ua.Send(b, m3ua.NewASPSM(m3ua.TypeASPUP))
			if m, err := m3ua.Recv(b); err != nil || m.Type != m3ua.TypeASPUPAck {
				t.Fatalf("assoc %d: %v %v", i, m, err)
			}
		}
	}
	select { // third is refused
	case <-dones[2]:
	case <-time.After(2 * time.Second):
		t.Fatal("third association not rejected")
	}
	if s.Rejected.Load() != 1 {
		t.Fatalf("rejected = %d", s.Rejected.Load())
	}
	// Closing one association must not mark the peer down while another is live.
	_ = peers[0].Close()
	<-dones[0]
	if i, _ := s.Registry.Get("asp-a"); i.State == peer.Down {
		t.Fatal("peer marked down while another association is live")
	}
	_ = peers[1].Close()
	<-dones[1]
	if i, _ := s.Registry.Get("asp-a"); i.State != peer.Down {
		t.Fatalf("peer state %v, want down", i.State)
	}
}

func TestHTTPEndpoints(t *testing.T) {
	s := newTestServer(t)
	h := s.HTTPHandler()
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		return w
	}
	if get("/healthz").Code != 200 {
		t.Fatal("healthz")
	}
	if get("/readyz").Code != 503 {
		t.Fatal("readyz should be 503 before serving")
	}
	s.ready.Store(true)
	if get("/readyz").Code != 200 {
		t.Fatal("readyz should be 200")
	}
	if !strings.Contains(get("/metrics").Body.String(), "ss7stp_config_version 1") {
		t.Fatal("metrics missing config version")
	}
}
