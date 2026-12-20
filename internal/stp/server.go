package stp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// Server accepts M3UA associations (SG role), enforcing fail-closed peer
// allowlists taken from the hot-reloadable config snapshot.
type Server struct {
	Store    *config.Store[*Config]
	Registry *peer.Registry
	Dest     *DestTable
	Stats    *Stats
	Log      *slog.Logger

	Rejected atomic.Uint64
	ready    atomic.Bool

	mu  sync.Mutex
	ass map[string]*AS
}

// NewServer builds a Server.
func NewServer(store *config.Store[*Config], log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{Store: store, Registry: peer.NewRegistry(), Dest: NewDestTable(), Stats: &Stats{}, Log: log, ass: map[string]*AS{}}
}

func (s *Server) as(name string) *AS {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.ass[name]
	if !ok {
		a = NewAS(name, nil)
		s.ass[name] = a
	}
	return a
}

// Serve accepts connections from ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln m3ua.Listener) error {
	s.ready.Store(true)
	defer s.ready.Store(false)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleConn(ctx, c)
		}()
	}
}

func remoteIP(a net.Addr) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	if ta, ok := a.(interface{ AddrPort() netip.AddrPort }); ok {
		return ta.AddrPort().Addr(), true
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		h = a.String()
	}
	// SCTP multi-homed addresses print as "ip1/ip2:port"; use the primary.
	for i := 0; i < len(h); i++ {
		if h[i] == '/' {
			h = h[:i]
			break
		}
	}
	ip, err := netip.ParseAddr(h)
	return ip, err == nil
}

func (s *Server) handleConn(ctx context.Context, c m3ua.Conn) {
	defer c.Close()
	snap := s.Store.Load()
	if snap == nil {
		s.Rejected.Add(1)
		return
	}
	cfg := snap.Value
	ip, ok := remoteIP(c.RemoteAddr())
	if !ok {
		s.Rejected.Add(1)
		return
	}
	name, known := cfg.PeerForAddr(ip)
	al, err := allowlist.New(allowlist.Spec{CIDRs: cfg.Allowlist.CIDRs})
	if !known || err != nil || !al.AllowAddr(ip) {
		s.Rejected.Add(1)
		s.Log.Warn("association rejected", "remote", ip.String())
		return
	}
	asp := NewASP(c, ASPConfig{
		Name: name, Heartbeat: cfg.STP.HeartbeatInterval, BeatTimeout: cfg.STP.HeartbeatTimeout,
		Registry: s.Registry, Logger: s.Log, Dest: s.Dest, Stats: s.Stats,
		AllowedRCs: cfg.STP.RoutingContexts, OnData: s.onData,
	})
	s.as(name).Track(asp)
	s.Log.Info("association established", "peer", name)
	err = asp.Run(ctx)
	s.Registry.RecordRestart(name)
	s.Log.Info("association closed", "peer", name, "err", err)
}

// onData screens inbound DATA against the point-code allowlist. Forwarding
// (SCCP/TCAP/MAP routing) is implemented by later milestones.
func (s *Server) onData(_ *ASP, d *m3ua.ProtocolData) {
	snap := s.Store.Load()
	if snap == nil {
		s.Stats.Dropped.Add(1)
		return
	}
	al, err := allowlist.New(allowlist.Spec{PointCodes: snap.Value.Allowlist.PointCodes})
	if err != nil || !al.AllowPointCode(d.OPC) {
		s.Stats.Dropped.Add(1)
	}
}

// Ready reports whether the listener is serving and a config is loaded.
func (s *Server) Ready() bool { return s.ready.Load() && s.Store.Load() != nil }

// HTTPHandler serves /healthz, /readyz and /metrics.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.Ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("/metrics", s.metrics)
	return mux
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	c := func(name string, v uint64) {
		fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", name, name, v)
	}
	c("ss7stp_assoc_rejected_total", s.Rejected.Load())
	c("ss7stp_m3ua_malformed_total", s.Stats.Malformed.Load())
	c("ss7stp_m3ua_unexpected_total", s.Stats.Unexpected.Load())
	c("ss7stp_m3ua_data_in_total", s.Stats.DataIn.Load())
	c("ss7stp_m3ua_data_out_total", s.Stats.DataOut.Load())
	c("ss7stp_m3ua_dropped_total", s.Stats.Dropped.Load())
	c("ss7stp_config_rejected_total", s.Store.Errors())
	if snap := s.Store.Load(); snap != nil {
		fmt.Fprintf(w, "# TYPE ss7stp_config_version gauge\nss7stp_config_version %d\n", snap.Version)
	}
	fmt.Fprint(w, "# TYPE ss7stp_peer_up gauge\n")
	for _, p := range s.Registry.List() {
		v := 0
		if p.State == peer.Up {
			v = 1
		}
		fmt.Fprintf(w, "ss7stp_peer_up{peer=%q} %d\n", p.Name, v)
	}
}

// ListenHTTP serves the HTTP handler until ctx is cancelled.
func (s *Server) ListenHTTP(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: s.HTTPHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
