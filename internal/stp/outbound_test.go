package stp

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

func outboundServer(t *testing.T) *Server {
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

// sgSide answers the ASP-role handshake on conn and reports every ASPSM/ASPTM
// request type it saw, replying with the matching ACK.
func sgSide(conn m3ua.Conn, seen chan<- string) {
	for {
		m, err := m3ua.Recv(conn)
		if err != nil {
			return
		}
		var ack *m3ua.Message
		var name string
		switch {
		case m.Class == m3ua.ClassASPSM && m.Type == m3ua.TypeASPUP:
			ack, name = m3ua.NewASPSM(m3ua.TypeASPUPAck), "ASPUP"
		case m.Class == m3ua.ClassASPTM && m.Type == m3ua.TypeASPAC:
			ack, name = m3ua.NewASPTM(m3ua.TypeASPACAck, m.Params...), "ASPAC"
		case m.Class == m3ua.ClassASPTM && m.Type == m3ua.TypeASPIA:
			ack, name = m3ua.NewASPTM(m3ua.TypeASPIAAck, m.Params...), "ASPIA"
		case m.Class == m3ua.ClassASPSM && m.Type == m3ua.TypeASPDN:
			ack, name = m3ua.NewASPSM(m3ua.TypeASPDNAck), "ASPDN"
		}
		if ack != nil {
			_ = m3ua.Send(conn, ack)
			seen <- name
		}
	}
}

func TestOutboundReconnectBackoffAndDrain(t *testing.T) {
	s := outboundServer(t)
	var attempts atomic.Int32
	seen := make(chan string, 16)
	dial := func(context.Context) (m3ua.Conn, error) {
		if attempts.Add(1) <= 2 {
			return nil, errors.New("connect refused")
		}
		a, b := m3ua.Pipe()
		go sgSide(b, seen)
		return a, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.RunOutbound(ctx, OutboundPeer{Peer: "asp-a", ReconnectMin: time.Millisecond, ReconnectMax: 5 * time.Millisecond}, dial)
	}()

	expect := func(want string) {
		t.Helper()
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
		}
	}
	expect("ASPUP") // after two failed dials with backoff
	expect("ASPAC")
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
	for dl := time.Now().Add(2 * time.Second); !s.Registry.IsUp("asp-a") && time.Now().Before(dl); {
		time.Sleep(2 * time.Millisecond)
	}
	if !s.Registry.IsUp("asp-a") {
		t.Fatal("outbound peer should be up")
	}

	// Graceful drain: ASPIA then ASPDN, then the association is closed and
	// the outbound loop stops redialing.
	s.Drain(context.Background(), time.Second)
	expect("ASPIA")
	expect("ASPDN")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("outbound loop still running after drain")
	}
	if s.Ready() {
		t.Fatal("server must be unready while draining")
	}
}

func TestOutboundRedialsAfterLoss(t *testing.T) {
	s := outboundServer(t)
	conns := make(chan m3ua.Conn, 4)
	seen := make(chan string, 16)
	dial := func(context.Context) (m3ua.Conn, error) {
		a, b := m3ua.Pipe()
		go sgSide(b, seen)
		conns <- b
		return a, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.RunOutbound(ctx, OutboundPeer{Peer: "asp-a", ReconnectMin: time.Millisecond}, dial)
	first := <-conns
	_ = first.Close() // SG drops the association
	select {
	case <-conns:
	case <-time.After(3 * time.Second):
		t.Fatal("no redial after association loss")
	}
}
