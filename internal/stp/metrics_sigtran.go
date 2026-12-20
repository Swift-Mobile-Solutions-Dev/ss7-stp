package stp

import (
	"fmt"
	"io"
	"sort"
)

// sigtranMetrics writes AS state/traffic-mode/pending, SSNM propagation,
// congestion and drain metrics. Labels are configured peer names and numeric
// point codes only.
func (s *Server) sigtranMetrics(w io.Writer, c func(string, uint64)) {
	s.mu.Lock()
	names := make([]string, 0, len(s.ass))
	ass := make(map[string]*AS, len(s.ass))
	for n, a := range s.ass {
		names = append(names, n)
		ass[n] = a
	}
	s.mu.Unlock()
	sort.Strings(names)

	fmt.Fprint(w, "# TYPE ss7stp_as_state gauge\n")
	for _, n := range names {
		a := ass[n]
		fmt.Fprintf(w, "ss7stp_as_state{peer=%q,state=%q} %d\n", n, a.State().String(), int(a.State()))
	}
	fmt.Fprint(w, "# TYPE ss7stp_as_traffic_mode gauge\n")
	for _, n := range names {
		fmt.Fprintf(w, "ss7stp_as_traffic_mode{peer=%q} %d\n", n, ass[n].TrafficMode())
	}
	fmt.Fprint(w, "# TYPE ss7stp_as_pending_queue gauge\n")
	var queued, flushed, dropped, overflow, failover, demoted uint64
	for _, n := range names {
		a := ass[n]
		fmt.Fprintf(w, "ss7stp_as_pending_queue{peer=%q} %d\n", n, a.Pending())
		queued += a.Stats.Queued.Load()
		flushed += a.Stats.Flushed.Load()
		dropped += a.Stats.QueueDropped.Load()
		overflow += a.Stats.Overflow.Load()
		failover += a.Stats.Failover.Load()
		demoted += a.Stats.Demoted.Load()
	}
	c("ss7stp_as_pending_queued_total", queued)
	c("ss7stp_as_pending_flushed_total", flushed)
	c("ss7stp_as_pending_dropped_total", dropped)
	c("ss7stp_as_pending_overflow_total", overflow)
	c("ss7stp_as_failover_total", failover)
	c("ss7stp_as_override_demoted_total", demoted)

	c("ss7stp_ssnm_propagated_total", s.SSNM.Propagated.Load())
	c("ss7stp_ssnm_propagate_failed_total", s.SSNM.Failed.Load())
	c("ss7stp_ntfy_sent_total", s.SSNM.NTFY.Load())

	c("ss7stp_sccp_to_congested_total", s.SCCP.ToCongested.Load())
	if g := s.GTT; g != nil {
		c("ss7stp_gtt_congested_avoided_total", g.Stats.AvoidedCongested.Load())
		c("ss7stp_gtt_congested_fallback_total", g.Stats.CongestedFallback.Load())
	}
	fmt.Fprint(w, "# TYPE ss7stp_dest_congested gauge\n")
	for _, d := range s.Dest.Snapshot() {
		v := 0
		if d.Congested {
			v = 1
		}
		fmt.Fprintf(w, "ss7stp_dest_congested{dpc=\"%d\"} %d\n", d.PC, v)
	}
	if m := s.MAP; m != nil {
		c("ss7stp_map_drained_total", m.Stats.Drained.Load())
	}
	d := 0
	if s.Draining() {
		d = 1
	}
	fmt.Fprintf(w, "# TYPE ss7stp_draining gauge\nss7stp_draining %d\n", d)
}
