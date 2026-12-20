package main

import (
	"context"
	"sync"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/stp"
)

// listen binds the SCTP endpoint: multi-homed (sctp_bindx) when more than one
// local address is configured, otherwise the classic single address.
func listen(s *stp.Section) (m3ua.Listener, error) {
	if s.Multihomed() || s.Listen == "" || s.ListenPort != 0 {
		hosts, port := s.ListenHosts()
		return m3ua.ListenSCTPMulti(hosts, port)
	}
	return m3ua.ListenSCTP(s.Listen)
}

// startOutbound launches one ASP-role dialer per stp.outbound entry; each
// connects to every address of its peer (sctp_connectx) and reconnects with
// backoff until ctx ends.
func startOutbound(ctx context.Context, srv *stp.Server, cfg *stp.Config, wg *sync.WaitGroup) {
	for _, o := range cfg.STP.Outbound {
		remote, port, err := cfg.RemoteHosts(o.Peer)
		if err != nil {
			srv.Log.Error("outbound peer invalid", "peer", o.Peer, "err", err)
			continue
		}
		local := o.LocalAddresses
		dial := func(ctx context.Context) (m3ua.Conn, error) {
			return m3ua.DialSCTPMulti(ctx, local, remote, port)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.RunOutbound(ctx, o, dial)
		}()
	}
}
