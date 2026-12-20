package m3ua

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/ishidawataru/sctp"
)

// ErrNoAddresses is returned when a multi-homed helper receives no hosts.
var ErrNoAddresses = errors.New("m3ua: no addresses given")

// multiAddr resolves literal IP hosts into one multi-homed SCTP address.
func multiAddr(hosts []string, port int) (*sctp.SCTPAddr, error) {
	if len(hosts) == 0 {
		return nil, ErrNoAddresses
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("m3ua: invalid port %d", port)
	}
	a := &sctp.SCTPAddr{Port: port}
	for _, h := range hosts {
		ip := net.ParseIP(h)
		if ip == nil {
			return nil, fmt.Errorf("m3ua: %q is not an IP address", h)
		}
		a.IPAddrs = append(a.IPAddrs, net.IPAddr{IP: ip})
	}
	return a, nil
}

// ListenSCTPMulti listens on every host of a multi-homed endpoint at port
// (sctp_bindx). A single host behaves like ListenSCTP.
func ListenSCTPMulti(hosts []string, port int) (*SCTPListener, error) {
	a, err := multiAddr(hosts, port)
	if err != nil {
		return nil, err
	}
	ln, err := sctp.ListenSCTP("sctp", a)
	if err != nil {
		return nil, err
	}
	return &SCTPListener{ln: ln}, nil
}

// DialSCTPMulti connects to a multi-homed peer (sctp_connectx), optionally
// binding the given local hosts first. ctx cancellation aborts the attempt.
func DialSCTPMulti(ctx context.Context, localHosts, remoteHosts []string, port int) (Conn, error) {
	raddr, err := multiAddr(remoteHosts, port)
	if err != nil {
		return nil, err
	}
	var laddr *sctp.SCTPAddr
	if len(localHosts) > 0 {
		if laddr, err = multiAddr(localHosts, 0); err != nil {
			return nil, err
		}
	}
	return dialSCTP(ctx, laddr, raddr)
}

func dialSCTP(ctx context.Context, laddr, raddr *sctp.SCTPAddr) (Conn, error) {
	type res struct {
		c   *sctp.SCTPConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sctp.DialSCTP("sctp", laddr, raddr)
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
