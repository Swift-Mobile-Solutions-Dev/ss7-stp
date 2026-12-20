package stp

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

func screenedServer(t *testing.T, logBuf *bytes.Buffer) *Server {
	t.Helper()
	raw, _ := os.ReadFile("../../configs/example.yaml")
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	c.Security = security.Config{
		Enabled:        true,
		CallingGTs:     []string{"99999", "00101"},
		CalledGTs:      []string{"99999"},
		TrustedOPCs:    []uint32{2001},
		OriginBindings: map[uint32][]string{2001: {"99999"}, 2002: {"00101"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	if _, err := s.Store.Update(c, raw); err != nil {
		t.Fatal(err)
	}
	s.Sec = security.NewEngine()
	s.GTT = gtt.NewEngine() // empty table: allowed traffic is a GTT miss
	if logBuf != nil {
		h := slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})
		s.Log = slog.New(security.NewMaskingHandler(h))
	}
	return s
}

func opData(t *testing.T, opc uint32, calling, called string, op int) *m3ua.ProtocolData {
	t.Helper()
	tm := &tcap.Message{Type: tcap.Begin, OTID: []byte{0, 0, 0, 1}, Components: []tcap.Component{
		{Type: tcap.Invoke, HasInvokeID: true, InvokeID: 1, HasOpCode: true, OpCode: op}}}
	payload, err := tm.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	m := &sccp.Message{Type: sccp.TypeUDT, Handling: sccp.HandlingReturnOnError,
		Called:  sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: called},
		Calling: sccp.Address{GTI: sccp.GTI4, NP: sccp.NPE164, NAI: 4, Digits: calling},
		Data:    payload}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &m3ua.ProtocolData{OPC: opc, DPC: 1000, SI: 3, NI: 2, Data: b}
}

func TestServerScreeningDropsAndMetrics(t *testing.T) {
	var logs bytes.Buffer
	s := screenedServer(t, &logs)

	// ProvideSubscriberInfo from an untrusted OPC: blocked before routing.
	s.onData(nil, opData(t, 2002, "00101555123456", "99999000111", 70))
	// Calling GT spoofed for the OPC: origin mismatch.
	s.onData(nil, opData(t, 2002, "99999000777", "99999000111", 2))
	// Allowed (benign op): reaches GTT, which has no route -> miss.
	s.onData(nil, opData(t, 2002, "00101555123456", "99999000111", 2))
	// Trusted OPC may use a restricted op.
	s.onData(nil, opData(t, 2001, "99999000777", "99999000111", 70))

	if got := s.Sec.Passed.Load(); got != 2 {
		t.Fatalf("passed = %d, want 2", got)
	}
	if got := s.SCCP.GTTMiss.Load(); got != 2 {
		t.Fatalf("gtt miss = %d, want 2", got)
	}
	if got := s.Stats.Dropped.Load(); got != 2 {
		t.Fatalf("dropped = %d, want 2", got)
	}

	rec := httptest.NewRecorder()
	s.HTTPHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`ss7stp_screen_drop_total{rule="restricted_op_untrusted"} 1`,
		`ss7stp_screen_drop_total{rule="origin_mismatch"} 1`,
		`ss7stp_map_opcode_total{opcode="70"} 2`,
		`ss7stp_map_opcode_total{opcode="2"} 2`,
		"ss7stp_sccp_gtt_miss_total 2",
		"ss7stp_sccp_gtt_hit_total 0",
		"ss7stp_m3ua_duna_total 0",
		"ss7stp_m3ua_dava_total 0",
		"ss7stp_sccp_udts_total",
		"ss7stp_peer_beat_rtt_seconds",
		"ss7stp_asp_state",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}

	out := logs.String()
	if !strings.Contains(out, "signaling screening drop") {
		t.Fatalf("expected a drop log line, got %q", out)
	}
	for _, raw := range []string{"00101555123456", "99999000777", "99999000111"} {
		if strings.Contains(out, raw) {
			t.Errorf("raw identifier %q in logs: %s", raw, out)
		}
	}
}

func TestServerScreeningFailClosedWithoutPolicy(t *testing.T) {
	// An engine that never received a policy snapshot must drop everything.
	e := security.NewEngine()
	if v := e.Screen(2001, &sccp.Message{Type: sccp.TypeUDT}); v.Allow {
		t.Fatal("engine without policy must drop")
	}
}

func exampleYAML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSecurityConfigValidation(t *testing.T) {
	y := exampleYAML(t)
	y = strings.Replace(y, "enabled: false", "enabled: true", 1)
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("example security section must validate: %v", err)
	}
	c.Security.CallingGTs = []string{"abc"}
	if c.Validate() == nil {
		t.Fatal("invalid GT prefix must be rejected")
	}
}
