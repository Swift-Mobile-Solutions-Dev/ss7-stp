package e2e

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// updateLocation sends an UpdateLocation for imsi from the VLR.
func updateLocation(t *testing.T, vlr *node, otid uint32, imsi string) {
	t.Helper()
	vlr.sendUDT(e214(untranslatableGT), begin(t, otid, tcap.MAPNetworkLocUpV3, maprouter.OpUpdateLocation, imsiArg(imsi)))
}

// expectUDTS asserts the VLR receives a UDTS with the given cause.
func expectUDTS(t *testing.T, vlr *node, cause sccp.ReturnCause) {
	t.Helper()
	d := vlr.recv()
	if d.SCCP.Type != sccp.TypeUDTS || d.SCCP.ReturnCause != cause || d.PD.DPC != vlrPC {
		t.Fatalf("expected UDTS cause %d, got %+v %+v", cause, d.PD, d.SCCP)
	}
}

// roundTrip drives one UpdateLocation through to the End at the VLR.
func roundTrip(t *testing.T, vlr, hlr *node, otid uint32, imsi string) {
	t.Helper()
	updateLocation(t, vlr, otid, imsi)
	hlr.replyEnd(hlr.recv())
	if r := vlr.recv(); r.TCAP == nil || r.TCAP.Type != tcap.End {
		t.Fatalf("expected End, got %+v", r.SCCP)
	}
}

func TestHLRDownFailoverAndRecovery(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	b := s.attach("hlr-b", ipHLRB, hlrBPC, hlrBGT)

	roundTrip(t, vlr, a, 1, imsiA)

	// HLR-A reports itself unreachable (DUNA): a key-routed MAP operation has
	// no alternative and comes back as UDTS (MTP failure) ...
	a.ssnm(m3ua.TypeDUNA, hlrAPC)
	eventually(t, "DUNA applied", func() bool { return !s.srv.Dest.Available(hlrAPC) })
	updateLocation(t, vlr, 2, imsiA)
	expectUDTS(t, vlr, sccp.CauseMTPFailure)
	a.expectNone()

	// ... while a GTT rule with a secondary destination fails over to HLR-B.
	vlr.sendUDT(e164("9999930777"), opaque(t, 3))
	if d := b.recv(); d.PD.DPC != hlrBPC || d.SCCP.Called.PC != hlrBPC {
		t.Fatalf("failover delivery %+v %+v", d.PD, d.SCCP.Called)
	}

	// DAVA restores HLR-A: both the MAP rule and the primary GTT path recover.
	a.ssnm(m3ua.TypeDAVA, hlrAPC)
	eventually(t, "DAVA applied", s.destAvailable(hlrAPC))
	roundTrip(t, vlr, a, 4, imsiA)
	vlr.sendUDT(e164("9999930777"), opaque(t, 5))
	if d := a.recv(); d.PD.DPC != hlrAPC {
		t.Fatalf("primary not restored: %+v", d.PD)
	}
	if s.metric("ss7stp_m3ua_duna_total") != 1 || s.metric("ss7stp_m3ua_dava_total") < 2 {
		t.Error("DUNA/DAVA telemetry not incremented")
	}

	// The association itself drops: the peer goes down and traffic is returned.
	a.close()
	eventually(t, "hlr-a down", func() bool { return !s.srv.Registry.IsUp("hlr-a") })
	if s.metric(`ss7stp_peer_up{peer="hlr-a"}`) != 0 {
		t.Error("peer_up(hlr-a) should be 0")
	}
	updateLocation(t, vlr, 6, imsiA)
	expectUDTS(t, vlr, sccp.CauseMTPFailure)
	roundTrip(t, vlr, b, 7, imsiB) // HLR-B is unaffected

	// HLR-A reconnects and service resumes.
	a2 := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	roundTrip(t, vlr, a2, 8, imsiA)
}

func TestConfigHotReloadShiftsPrefix(t *testing.T) {
	s := newStack(t)
	vlr := s.attach("vlr", ipVLR, vlrPC, vlrGT)
	a := s.attach("hlr-a", ipHLRA, hlrAPC, hlrAGT)
	b := s.attach("hlr-b", ipHLRB, hlrBPC, hlrBGT)

	roundTrip(t, vlr, a, 1, imsiA)
	vlr.sendUDT(e164("9999910555"), opaque(t, 2))
	if d := a.recv(); d.PD.DPC != hlrAPC {
		t.Fatalf("pre-reload GTT: %+v", d.PD)
	}

	// A dialogue opened before the reload still completes with its HLR.
	updateLocation(t, vlr, 3, imsiA)
	inflight := a.recv()
	version := s.metric("ss7stp_config_version")

	// Shift the 00101 IMSI prefix and the 9999910 E.164 range to HLR-B.
	s.reload(`key: imsi, prefix: "00101", dpc: 2002`, `key: imsi, prefix: "00101", dpc: 2003`)
	s.reload(`prefix: "9999910", dests: [{dpc: 2002`, `prefix: "9999910", dests: [{dpc: 2003`)
	if s.metric("ss7stp_config_version") <= version {
		t.Fatal("config_version did not advance")
	}

	a.replyEnd(inflight)
	if r := vlr.recv(); r.TCAP == nil || r.TCAP.Type != tcap.End {
		t.Fatalf("in-flight dialogue broken by reload: %+v", r.SCCP)
	}
	roundTrip(t, vlr, b, 4, imsiA) // same IMSI, now served by HLR-B
	vlr.sendUDT(e164("9999910555"), opaque(t, 5))
	if d := b.recv(); d.PD.DPC != hlrBPC {
		t.Fatalf("post-reload GTT: %+v", d.PD)
	}
	a.expectNone()

	// A malformed update is rejected and the previous tables stay in service.
	s.rewrite("stp: {bogus: true}\n")
	if s.metric("ss7stp_config_rejected_total") < 1 {
		t.Fatal("invalid config not counted as rejected")
	}
	roundTrip(t, vlr, b, 6, imsiA)
}
