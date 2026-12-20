package stp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
)

// Server accepts M3UA associations (SG role), enforcing fail-closed peer
// allowlists taken from the hot-reloadable config snapshot.
type Server struct {
	Store    *config.Store[*Config]
	Registry *peer.Registry
	Dest     *DestTable
	Stats    *Stats
	Log      *slog.Logger
	// GTT, when set, routes inbound SCCP traffic. SCCP counts the outcomes.
	GTT  *gtt.Engine
	SCCP SCCPStats
	// MAP, when set, applies TCAP/MAP key routing ahead of GTT.
	MAP *maprouter.Router
	// Sec, when set, screens inbound SCCP/MAP traffic (fail closed) ahead of
	// MAP and GTT routing.
	Sec *security.Engine

	Rejected atomic.Uint64
	ready    atomic.Bool

	active atomic.Int64 // accepted connections currently being served

	draining atomic.Bool // graceful shutdown in progress (see Drain)
	lnMu     sync.Mutex
	ln       m3ua.Listener
	// SSNM counts SSNM generated for other ASPs; Congestion counts routing
	// toward congested destinations.
	SSNM     SSNMStats
	downByAS map[uint32]bool // DPCs marked unavailable because their AS was lost

	hot      atomic.Bool   // routing tables follow config snapshots (EnableRouting)
	routeVer atomic.Uint64 // snapshot version the routing tables were built from
	routeMu  sync.Mutex    // serializes table rebuilds

	compiled atomic.Pointer[compiledAL] // allowlists for the latest snapshot

	mu   sync.Mutex
	ass  map[string]*AS
	live map[string]map[*ASP]ASPState // live associations per peer name
}

var errNoConfig = errors.New("stp: no configuration loaded")

// NewServer builds a Server.
func NewServer(store *config.Store[*Config], log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{Store: store, Registry: peer.NewRegistry(), Dest: NewDestTable(), Stats: &Stats{}, Log: log, ass: map[string]*AS{}, live: map[string]map[*ASP]ASPState{}, downByAS: map[uint32]bool{}}
}

func (s *Server) as(name string) *AS {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.ass[name]
	if !ok {
		a = NewAS(name, func(st ASState) { s.notifyAS(name, st) })
		a.SetTransitionHook(func(old, next ASState) { s.onASTransition(name, old, next) })
		if snap := s.Store.Load(); snap != nil {
			s.configureAS(a, name, snap.Value)
		} else {
			a.SetRecovery(DefaultRecoveryTimer, DefaultPendingQueueLen)
		}
		s.ass[name] = a
	}
	return a
}

// Serve accepts connections from ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln m3ua.Listener) error {
	s.ready.Store(true)
	defer s.ready.Store(false)
	s.lnMu.Lock()
	s.ln = ln
	s.lnMu.Unlock()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || s.draining.Load() {
				return nil
			}
			return err
		}
		if s.draining.Load() { // no new associations while draining
			_ = c.Close()
			continue
		}
		// Bound goroutines/associations before spawning anything.
		max := int64(DefaultMaxAssociations)
		if snap := s.Store.Load(); snap != nil && snap.Value.STP.MaxAssociations > 0 {
			max = int64(snap.Value.STP.MaxAssociations)
		}
		if s.active.Add(1) > max {
			s.active.Add(-1)
			s.reject(c.RemoteAddr(), "total association limit")
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.active.Add(-1)
			s.handleConn(ctx, c)
		}()
	}
}

// remoteIPs returns every remote address of the association. SCTP
// multi-homed addresses print as "ip1/ip2:port" (IPv6 as "[ip]"); all of them
// are returned and ok is false if any cannot be parsed or none are present.
func remoteIPs(a net.Addr) ([]netip.Addr, bool) {
	if a == nil {
		return nil, false
	}
	if ta, ok := a.(interface{ AddrPort() netip.AddrPort }); ok {
		return []netip.Addr{ta.AddrPort().Addr()}, true
	}
	str := a.String()
	h := str
	if i := strings.LastIndexByte(str, ':'); i >= 0 && !strings.HasSuffix(str, "]") {
		h = str[:i]
	}
	var out []netip.Addr
	for _, part := range strings.Split(h, "/") {
		part = strings.TrimSuffix(strings.TrimPrefix(part, "["), "]")
		ip, err := netip.ParseAddr(part)
		if err != nil {
			return nil, false
		}
		out = append(out, ip)
	}
	return out, len(out) > 0
}

// peerState aggregates all live associations of a peer into the registry:
// Up if any is Active, Degraded if any is Inactive, otherwise Down. Callers
// hold s.mu.
func (s *Server) peerState(name string) {
	st := peer.Down
	for _, v := range s.live[name] {
		switch v {
		case ASPActive:
			st = peer.Up
		case ASPInactive:
			if st != peer.Up {
				st = peer.Degraded
			}
		}
	}
	s.Registry.SetState(name, st)
}

// compiledAL holds allowlists compiled once per config snapshot version. A nil
// list means compilation failed and must be treated as deny-all.
type compiledAL struct {
	version uint64
	cidrs   *allowlist.List
	pcs     *allowlist.List
}

// allowlists returns the compiled allowlists for the current snapshot,
// rebuilding them only when the snapshot version changes. It returns nil when
// no snapshot is loaded (fail closed).
func (s *Server) allowlists(snap *config.Snapshot[*Config]) *compiledAL {
	if snap == nil {
		return nil
	}
	if c := s.compiled.Load(); c != nil && c.version == snap.Version {
		return c
	}
	c := &compiledAL{version: snap.Version}
	if l, err := allowlist.New(allowlist.Spec{CIDRs: snap.Value.Allowlist.CIDRs}); err == nil {
		c.cidrs = l
	}
	if l, err := allowlist.New(allowlist.Spec{PointCodes: snap.Value.Allowlist.PointCodes}); err == nil {
		c.pcs = l
	}
	// Only publish if not older than what is cached.
	for {
		old := s.compiled.Load()
		if old != nil && old.version >= c.version {
			if old.version == c.version {
				return old
			}
			return c
		}
		if s.compiled.CompareAndSwap(old, c) {
			return c
		}
	}
}

func (s *Server) allowPC(pc uint32) bool {
	c := s.allowlists(s.Store.Load())
	return c != nil && c.pcs != nil && c.pcs.AllowPointCode(pc)
}

func (s *Server) reject(remote any, why string) {
	s.Rejected.Add(1)
	s.Log.Warn("association rejected", "remote", remote, "reason", why)
}

func (s *Server) handleConn(ctx context.Context, c m3ua.Conn) {
	defer c.Close()
	snap := s.Store.Load()
	if snap == nil {
		s.Rejected.Add(1)
		return
	}
	cfg := snap.Value
	ips, ok := remoteIPs(c.RemoteAddr())
	if !ok {
		s.Rejected.Add(1)
		return
	}
	cal := s.allowlists(snap)
	if cal == nil || cal.cidrs == nil {
		s.reject(ips, "allowlist")
		return
	}
	al := cal.cidrs
	// Every remote address of a (possibly multi-homed) association must be
	// allowlisted and belong to the same configured peer.
	var name string
	for i, ip := range ips {
		n, known := cfg.PeerForAddr(ip)
		if !known || !al.AllowAddr(ip) || (i > 0 && n != name) {
			s.reject(ips, "address not allowed")
			return
		}
		name = n
	}
	s.runASP(ctx, c, name, cfg, RoleSG)
}

// runASP drives one association of peer name in the given role until it ends.
// The caller closes c.
func (s *Server) runASP(ctx context.Context, c m3ua.Conn, name string, cfg *Config, role Role) {
	perPeer := cfg.STP.MaxAssociationsPerPeer
	if perPeer == 0 {
		perPeer = DefaultMaxAssociationsPerPeer
	}
	mode := cfg.STP.TrafficModeFor(name)
	asp := NewASP(c, ASPConfig{
		Name: name, Heartbeat: cfg.STP.HeartbeatInterval, BeatTimeout: cfg.STP.HeartbeatTimeout,
		Registry: s.Registry, Logger: s.Log, Dest: s.Dest, Stats: s.Stats,
		AllowedRCs: cfg.STP.RoutingContexts, OnData: s.onData,
		Role: role, AutoActivate: role == RoleASP,
		TrafficMode: mode, ForceTrafficMode: mode != 0 && role == RoleSG,
		OnSSNM:  s.onSSNM,
		AllowPC: s.allowPC, ASPUPTimeout: cfg.STP.ASPUPTimeout,
		OnState: func(a *ASP, st ASPState) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, live := s.live[name][a]; live {
				s.live[name][a] = st
				s.peerState(name)
			}
		},
	})
	s.mu.Lock()
	if len(s.live[name]) >= perPeer {
		s.mu.Unlock()
		s.reject(name, "per-peer association limit")
		return
	}
	if s.live[name] == nil {
		s.live[name] = map[*ASP]ASPState{}
	}
	s.live[name][asp] = ASPDown
	s.mu.Unlock()

	s.configureAS(s.as(name), name, cfg)
	s.as(name).Track(asp)
	s.Log.Info("association established", "peer", name, "role", role)
	if role == RoleASP {
		go func() { _ = asp.Up() }()
	}
	err := asp.Run(ctx)

	s.mu.Lock()
	delete(s.live[name], asp)
	last := len(s.live[name]) == 0
	if last {
		delete(s.live, name)
	}
	s.peerState(name)
	s.mu.Unlock()
	if last { // only the final association's loss is a peer restart
		s.Registry.RecordRestart(name)
	}
	s.Log.Info("association closed", "peer", name, "err", err)
}

// onData screens inbound DATA against the point-code allowlist. Forwarding
// (SCCP/TCAP/MAP routing) is implemented by later milestones.
func (s *Server) onData(from *ASP, d *m3ua.ProtocolData) {
	if !s.allowPC(d.OPC) {
		s.Stats.Dropped.Add(1)
		return
	}
	if s.GTT != nil || s.MAP != nil || s.Sec != nil {
		s.routeSCCP(from, d)
	}
}

// Ready reports whether the listener is serving and a config is loaded.
func (s *Server) Ready() bool {
	return s.ready.Load() && !s.draining.Load() && s.Store.Load() != nil
}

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
	c("ss7stp_sccp_routed_total", s.SCCP.Routed.Load())
	c("ss7stp_sccp_malformed_total", s.SCCP.Malformed.Load())
	c("ss7stp_sccp_unroutable_total", s.SCCP.Unroutable.Load())
	c("ss7stp_sccp_returned_total", s.SCCP.Returned.Load())
	if m := s.MAP; m != nil {
		c("ss7stp_map_routed_total", m.Stats.Routed.Load())
		c("ss7stp_map_followed_total", m.Stats.Followed.Load())
		c("ss7stp_map_passed_total", m.Stats.Passed.Load())
		c("ss7stp_map_malformed_total", m.Stats.Malformed.Load())
		c("ss7stp_map_untracked_total", m.Stats.Untracked.Load())
		c("ss7stp_map_unroutable_total", m.Stats.Unroutable.Load())
		c("ss7stp_tcap_tx_evicted_total", m.Tracker.Stats.Evicted.Load())
		c("ss7stp_tcap_tx_expired_total", m.Tracker.Stats.Expired.Load())
		fmt.Fprintf(w, "# TYPE ss7stp_tcap_tx_active gauge\nss7stp_tcap_tx_active %d\n", m.Tracker.Len())
	}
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
	s.carrierMetrics(w)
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
