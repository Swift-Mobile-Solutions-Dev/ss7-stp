package stp

import (
	"fmt"
	"io"
	"sort"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

// carrierMetrics writes the carrier-hardening metrics in Prometheus text
// format: per-ASP state, BEAT RTT, SSNM counters, GTT hit/miss, per-MAP-opcode
// counters and signaling-screening drops. Label values are configured peer
// names, numeric ids and rule names — never subscriber identifiers.
func (s *Server) carrierMetrics(w io.Writer) {
	c := func(name string, v uint64) {
		fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", name, name, v)
	}
	c("ss7stp_m3ua_duna_total", s.Stats.DUNA.Load())
	c("ss7stp_m3ua_dava_total", s.Stats.DAVA.Load())
	c("ss7stp_sccp_gtt_hit_total", s.SCCP.GTTHit.Load())
	c("ss7stp_sccp_gtt_miss_total", s.SCCP.GTTMiss.Load())
	c("ss7stp_sccp_udts_total", s.SCCP.Returned.Load())

	// Peer BEAT round-trip time.
	fmt.Fprint(w, "# TYPE ss7stp_peer_beat_rtt_seconds gauge\n")
	for _, p := range s.Registry.List() {
		if p.State != peer.Down || p.RTT > 0 {
			fmt.Fprintf(w, "ss7stp_peer_beat_rtt_seconds{peer=%q} %g\n", p.Name, p.RTT.Seconds())
		}
	}

	// Per-ASP state (0 down, 1 inactive, 2 active).
	type aspRow struct {
		peer string
		id   uint64
		st   ASPState
	}
	var rows []aspRow
	s.mu.Lock()
	for name, m := range s.live {
		for a, st := range m {
			rows = append(rows, aspRow{name, a.seq, st})
		}
	}
	s.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].peer != rows[j].peer {
			return rows[i].peer < rows[j].peer
		}
		return rows[i].id < rows[j].id
	})
	fmt.Fprint(w, "# TYPE ss7stp_asp_state gauge\n")
	for _, r := range rows {
		fmt.Fprintf(w, "ss7stp_asp_state{peer=%q,asp=\"%d\",state=%q} %d\n", r.peer, r.id, r.st.String(), int(r.st))
	}

	s.sigtranMetrics(w, c)

	sec := s.Sec
	if sec == nil {
		return
	}
	c("ss7stp_screen_total", sec.Screened.Load())
	c("ss7stp_screen_passed_total", sec.Passed.Load())
	fmt.Fprint(w, "# TYPE ss7stp_screen_drop_total counter\n")
	for _, d := range sec.Drops() {
		fmt.Fprintf(w, "ss7stp_screen_drop_total{rule=%q} %d\n", d.Name, d.Value)
	}
	fmt.Fprint(w, "# TYPE ss7stp_map_opcode_total counter\n")
	for _, o := range sec.OpCounts() {
		fmt.Fprintf(w, "ss7stp_map_opcode_total{opcode=\"%d\"} %d\n", o.Op, o.Value)
	}
}
