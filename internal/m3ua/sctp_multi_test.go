package m3ua

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestMultiAddrValidation(t *testing.T) {
	if _, err := ListenSCTPMulti(nil, 2905); err != ErrNoAddresses {
		t.Fatalf("err = %v", err)
	}
	if _, err := multiAddr([]string{"not-an-ip"}, 2905); err == nil {
		t.Fatal("non-IP accepted")
	}
	if _, err := multiAddr([]string{"192.0.2.1"}, 70000); err == nil {
		t.Fatal("bad port accepted")
	}
	a, err := multiAddr([]string{"192.0.2.1", "198.51.100.1"}, 2905)
	if err != nil || len(a.IPAddrs) != 2 || a.Port != 2905 {
		t.Fatalf("addr = %+v, %v", a, err)
	}
	if _, err := DialSCTPMulti(context.Background(), nil, nil, 2905); err != ErrNoAddresses {
		t.Fatalf("dial err = %v", err)
	}
}

// TestSCTPMultiLoopback exercises bindx/connectx when the kernel supports
// SCTP; it skips otherwise.
func TestSCTPMultiLoopback(t *testing.T) {
	ln, err := ListenSCTPMulti([]string{"127.0.0.1"}, 0)
	if err != nil {
		t.Skipf("sctp unavailable: %v", err)
	}
	defer ln.Close()
	_, ps, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Skipf("addr %q: %v", ln.Addr(), err)
	}
	port, _ := strconv.Atoi(ps)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	acc := make(chan Conn, 1)
	go func() {
		if c, err := ln.Accept(ctx); err == nil {
			acc <- c
		}
	}()
	c, err := DialSCTPMulti(ctx, []string{"127.0.0.1"}, []string{"127.0.0.1"}, port)
	if err != nil {
		t.Skipf("sctp dial unavailable: %v", err)
	}
	defer c.Close()
	select {
	case s := <-acc:
		_ = s.Close()
	case <-ctx.Done():
		t.Fatal("accept timed out")
	}
}
