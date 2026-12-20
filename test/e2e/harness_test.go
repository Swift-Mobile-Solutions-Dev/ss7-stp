// Package e2e runs the real ss7-stp server (config provider, M3UA/ASP state
// machines, screening, MAP router, GTT) against independent simulated
// VLR/MSC and HLR/SMSC SIGTRAN nodes. Associations are carried over an
// in-memory transport that presents a distinct RFC 5737 source address per
// node, so the suite needs neither SCTP kernel support nor privileges.
package e2e

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/stp"
)

// Topology (documentation values, see testdata/stp.yaml).
const (
	stpPC     = 1000
	vlrPC     = 2001
	hlrAPC    = 2002
	hlrBPC    = 2003
	partnerPC = 2004
	roguePC   = 2999 // not allowlisted

	ipVLR     = "198.51.100.10"
	ipHLRA    = "198.51.100.20"
	ipHLRB    = "198.51.100.30"
	ipPartner = "198.51.100.40"
	ipRogue   = "198.51.100.50"

	routingContext = 1
)

const wait = 3 * time.Second

// memListener is an in-memory m3ua.Listener.
type memListener struct {
	ch   chan m3ua.Conn
	done chan struct{}
	once sync.Once
}

type addrConn struct {
	m3ua.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func (l *memListener) Accept(ctx context.Context) (m3ua.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *memListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *memListener) Addr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2905} }

// dial returns the client end of a new association whose server end reports
// ip as its remote address.
func (l *memListener) dial(ip string) m3ua.Conn {
	srvSide, cli := m3ua.Pipe()
	l.ch <- addrConn{srvSide, &net.TCPAddr{IP: net.ParseIP(ip), Port: 2905}}
	return cli
}

// stack is a running ss7-stp under test.
type stack struct {
	t     *testing.T
	srv   *stp.Server
	store *config.Store[*stp.Config]
	ln    *memListener
	path  string
	text  string // current configuration file contents
}

func newStack(t *testing.T) *stack {
	t.Helper()
	raw, err := os.ReadFile("testdata/stp.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := &stack{t: t, text: string(raw), path: filepath.Join(t.TempDir(), "stp.yaml"),
		ln: &memListener{ch: make(chan m3ua.Conn), done: make(chan struct{})}}
	if err := os.WriteFile(s.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(security.NewMaskingHandler(slog.NewTextHandler(io.Discard, nil)))
	s.store = config.NewStore[*stp.Config]()
	prov := yamlprovider.New(s.path, s.store, stp.Parse, yamlprovider.WithLogger(log), yamlprovider.WithSIGHUP(false))
	ctx, cancel := context.WithCancel(context.Background())
	if err := prov.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s.srv = stp.NewServer(s.store, log)
	if err := s.srv.EnableRouting(); err != nil {
		t.Fatal(err)
	}
	if s.store.Load().Value.Security.Enabled {
		s.srv.Sec = security.NewEngine()
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = s.srv.Serve(ctx, s.ln) }()
	t.Cleanup(func() { cancel(); _ = s.ln.Close(); <-served })
	t.Cleanup(func() {
		if t.Failed() { // aid diagnosis: dump all telemetry
			rec := httptest.NewRecorder()
			s.srv.HTTPHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
			t.Logf("metrics at failure:\n%s", rec.Body.String())
		}
	})
	eventually(t, "server ready", s.srv.Ready)
	return s
}

// reload rewrites the config file (old -> new) and waits for the provider to
// publish the new snapshot.
func (s *stack) reload(old, repl string) {
	s.t.Helper()
	if !strings.Contains(s.text, old) {
		s.t.Fatalf("config does not contain %q", old)
	}
	s.rewrite(strings.Replace(s.text, old, repl, 1))
}

func (s *stack) rewrite(text string) {
	s.t.Helper()
	before := s.store.Load().Version
	rejected := s.store.Errors()
	if err := os.WriteFile(s.path, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
	eventually(s.t, "config reloaded", func() bool {
		return s.store.Load().Version > before || s.store.Errors() > rejected
	})
	s.text = text
}

// metric returns the value of a Prometheus series, e.g.
// `ss7stp_screen_drop_total{rule="origin_mismatch"}`; absent series read 0.
func (s *stack) metric(series string) float64 {
	rec := httptest.NewRecorder()
	s.srv.HTTPHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
			return f
		}
	}
	return 0
}

func (s *stack) destAvailable(pc uint32) func() bool {
	return func() bool { return s.srv.Dest.Available(pc) }
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for dl := time.Now().Add(wait); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}
