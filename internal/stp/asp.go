// Package stp implements the ASP/AS and MTP3 point-code state machines that
// sit on top of the M3UA transport.
package stp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// ASPState is the ASP state per RFC 4666 §4.3.2.
type ASPState int32

// ASP states. The zero value is Down (fail closed).
const (
	ASPDown ASPState = iota
	ASPInactive
	ASPActive
)

func (s ASPState) String() string {
	switch s {
	case ASPInactive:
		return "inactive"
	case ASPActive:
		return "active"
	default:
		return "down"
	}
}

// DataHandler receives validated inbound DATA.
type DataHandler func(asp *ASP, d *m3ua.ProtocolData)

// ASPConfig configures an ASP endpoint (one SCTP association).
type ASPConfig struct {
	Name         string // peer registry name
	Heartbeat    time.Duration
	BeatTimeout  time.Duration
	RoutingCtx   *uint32
	TrafficMode  uint32
	Registry     *peer.Registry
	Logger       *slog.Logger
	OnData       DataHandler
	Dest         *DestTable
	Stats        *Stats
	AllowedRCs   []uint32 // empty: accept any routing context
	AutoActivate bool     // ASP role: send ASPAC automatically after ASPUP-ACK

	// Role selects which side of the association this endpoint plays. The
	// zero value is RoleSG (fail closed: ACKs are never trusted by default).
	Role Role
	// AllowPC screens point codes in peer-supplied SSNM messages. Nil denies all.
	AllowPC func(pc uint32) bool
	// ASPUPTimeout closes the association if it sits in ASP-Down this long
	// (including before the first ASPUP). 0 selects DefaultASPUPTimeout;
	// negative disables the deadline.
	ASPUPTimeout time.Duration
	// OnState, if set, receives every state change and replaces the direct
	// per-peer Registry state updates (used to aggregate multiple associations).
	OnState func(a *ASP, s ASPState)
	// ForceTrafficMode rejects an ASPAC requesting a mode other than TrafficMode.
	ForceTrafficMode bool
	// OnSSNM, if set, is called for each accepted DUNA/DAVA/DUPU/SCON affected
	// point code whose destination state changed.
	OnSSNM func(a *ASP, t m3ua.Type, pc m3ua.AffectedPC)
}

// Role is the side of the M3UA association an endpoint plays.
type Role int

// Roles.
const (
	RoleSG  Role = iota // accepts ASPUP/ASPAC/ASPIA/ASPDN, sends their ACKs
	RoleASP             // sends requests, accepts only ACKs that answer them
)

// DefaultASPUPTimeout is the default ASP-Down deadline.
const DefaultASPUPTimeout = 30 * time.Second

// pending-request bits (ASP role).
const (
	pendUp uint32 = 1 << iota
	pendAC
	pendIA
	pendDN
)

// Stats holds drop/traffic telemetry.
type Stats struct {
	Malformed, Unexpected, DataIn, DataOut, Dropped atomic.Uint64
	// DUNA and DAVA count accepted destination unavailable/available messages.
	DUNA, DAVA atomic.Uint64
}

// ASP drives one M3UA association through the ASP state machine. It can act
// as the ASP (client) or as the SG side (server) of the association.
type ASP struct {
	seq   uint64 // creation-ordered id, gives AS members a stable order
	cfg   ASPConfig
	conn  m3ua.Conn
	log   *slog.Logger
	state atomic.Int32
	tm    atomic.Uint32 // traffic mode of the last ASPAC
	// ordMu orders ASPSM/ASPTM replies before any NTFY they trigger.
	ordMu sync.Mutex

	mu       sync.Mutex
	lastRecv time.Time
	beatSent time.Time
	waitBeat bool
	upTimer  *time.Timer
	finished bool

	pending atomic.Uint32

	closeOnce sync.Once
	done      chan struct{}
	events    chan ASPState
}

var aspSeq atomic.Uint64

// ErrNotActive is returned when sending DATA on a non-active ASP.
var ErrNotActive = errors.New("stp: asp not active")

// NewASP wraps conn. Call Run to process the association.
func NewASP(conn m3ua.Conn, cfg ASPConfig) *ASP {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Stats == nil {
		cfg.Stats = &Stats{}
	}
	if cfg.ASPUPTimeout == 0 {
		cfg.ASPUPTimeout = DefaultASPUPTimeout
	}
	if cfg.TrafficMode == 0 {
		cfg.TrafficMode = m3ua.TrafficLoadshare
	}
	a := &ASP{seq: aspSeq.Add(1), cfg: cfg, conn: conn, log: cfg.Logger, done: make(chan struct{}), events: make(chan ASPState, 16)}
	if cfg.Registry != nil {
		cfg.Registry.Register(cfg.Name)
	}
	return a
}

// State returns the current ASP state.
func (a *ASP) State() ASPState { return ASPState(a.state.Load()) }

// Events delivers state transitions (best effort, non-blocking).
func (a *ASP) Events() <-chan ASPState { return a.events }

// Done is closed once the association has terminated.
func (a *ASP) Done() <-chan struct{} { return a.done }

func (a *ASP) set(s ASPState) {
	old := ASPState(a.state.Swap(int32(s)))
	if old == s {
		return
	}
	if s == ASPDown {
		a.armUpTimer()
	} else {
		a.disarmUpTimer()
	}
	if a.cfg.OnState != nil {
		a.cfg.OnState(a, s)
	} else if r := a.cfg.Registry; r != nil {
		switch s {
		case ASPActive:
			r.SetState(a.cfg.Name, peer.Up)
		case ASPInactive:
			r.SetState(a.cfg.Name, peer.Degraded)
		default:
			r.SetState(a.cfg.Name, peer.Down)
		}
	}
	select {
	case a.events <- s:
	default:
	}
}

func (a *ASP) send(m *m3ua.Message) error { return m3ua.Send(a.conn, m) }

func (a *ASP) rcParams() []m3ua.Param {
	if a.cfg.RoutingCtx == nil {
		return nil
	}
	return []m3ua.Param{m3ua.RoutingContextParam(*a.cfg.RoutingCtx)}
}

// request sends m, recording bit as pending so only a matching ACK is accepted.
func (a *ASP) request(bit uint32, m *m3ua.Message) error {
	a.pending.Or(bit)
	if err := a.send(m); err != nil {
		a.pending.And(^bit)
		return err
	}
	return nil
}

// takePending consumes a pending request bit (ASP role ACK validation).
func (a *ASP) takePending(bit uint32) bool {
	return a.cfg.Role == RoleASP && a.pending.And(^bit)&bit != 0
}

// Up sends ASPUP (ASP role).
func (a *ASP) Up() error { return a.request(pendUp, m3ua.NewASPSM(m3ua.TypeASPUP)) }

// Activate sends ASPAC (ASP role).
func (a *ASP) Activate() error {
	return a.request(pendAC, m3ua.NewASPTM(m3ua.TypeASPAC, append([]m3ua.Param{m3ua.TrafficModeParam(a.cfg.TrafficMode)}, a.rcParams()...)...))
}

// Inactivate sends ASPIA (ASP role).
func (a *ASP) Inactivate() error {
	return a.request(pendIA, m3ua.NewASPTM(m3ua.TypeASPIA, a.rcParams()...))
}

// Down sends ASPDN (ASP role).
func (a *ASP) Down() error { return a.request(pendDN, m3ua.NewASPSM(m3ua.TypeASPDN)) }

func (a *ASP) armUpTimer() {
	d := a.cfg.ASPUPTimeout
	if d <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finished {
		return
	}
	if a.upTimer != nil {
		a.upTimer.Stop()
	}
	a.upTimer = time.AfterFunc(d, func() {
		if a.State() == ASPDown {
			a.log.Warn("aspup timeout", "peer", a.cfg.Name)
			a.Close()
		}
	})
}

func (a *ASP) disarmUpTimer() {
	a.mu.Lock()
	if a.upTimer != nil {
		a.upTimer.Stop()
	}
	a.mu.Unlock()
}

// finish stops timers for good; called once from Run.
func (a *ASP) finish() {
	a.mu.Lock()
	a.finished = true
	if a.upTimer != nil {
		a.upTimer.Stop()
	}
	a.mu.Unlock()
}

// SendData transmits a DATA message; only allowed while ACTIVE.
func (a *ASP) SendData(d *m3ua.ProtocolData) error {
	if a.State() != ASPActive {
		a.cfg.Stats.Dropped.Add(1)
		return ErrNotActive
	}
	if err := a.send(m3ua.NewData(d, a.cfg.RoutingCtx)); err != nil {
		return err
	}
	a.cfg.Stats.DataOut.Add(1)
	return nil
}

// Close terminates the association.
func (a *ASP) Close() {
	a.closeOnce.Do(func() {
		_ = a.conn.Close()
	})
}

// Run reads messages until ctx is cancelled or the association fails. It
// also drives BEAT keepalives. It always leaves the ASP in the Down state.
func (a *ASP) Run(ctx context.Context) error {
	defer close(a.done)
	defer a.finish()
	defer a.set(ASPDown)
	a.touch()
	a.armUpTimer() // an association that never sends ASPUP is closed
	stop := context.AfterFunc(ctx, a.Close)
	defer stop()
	if a.cfg.Heartbeat > 0 {
		go a.heartbeat(ctx)
	}
	for {
		raw, err := a.conn.ReadMessage()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		a.touch()
		m, err := m3ua.Decode(raw)
		if err != nil {
			a.cfg.Stats.Malformed.Add(1)
			a.log.Warn("m3ua decode failed", "peer", a.cfg.Name, "err", err)
			if errors.Is(err, m3ua.ErrVersion) {
				_ = a.send(m3ua.NewERR(m3ua.ErrInvalidVersion))
			}
			continue
		}
		a.handle(m)
	}
}

func (a *ASP) touch() {
	a.mu.Lock()
	a.lastRecv = time.Now()
	a.waitBeat = false
	a.mu.Unlock()
}

func (a *ASP) heartbeat(ctx context.Context) {
	t := time.NewTicker(a.cfg.Heartbeat)
	defer t.Stop()
	timeout := a.cfg.BeatTimeout
	if timeout <= 0 {
		timeout = 2 * a.cfg.Heartbeat
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.done:
			return
		case <-t.C:
		}
		if a.State() == ASPDown {
			continue
		}
		a.mu.Lock()
		idle := time.Since(a.lastRecv)
		waiting := a.waitBeat
		sentAt := a.beatSent
		a.mu.Unlock()
		if waiting && time.Since(sentAt) >= timeout {
			a.log.Warn("heartbeat timeout", "peer", a.cfg.Name)
			a.Close()
			return
		}
		if idle >= a.cfg.Heartbeat && !waiting {
			a.mu.Lock()
			a.waitBeat, a.beatSent = true, time.Now()
			a.mu.Unlock()
			_ = a.send(m3ua.NewASPSM(m3ua.TypeBEAT, m3ua.Param{Tag: m3ua.TagHeartbeatData, Value: []byte("ss7-stp")}))
		}
	}
}

func (a *ASP) unexpected(m *m3ua.Message) {
	a.cfg.Stats.Unexpected.Add(1)
	a.log.Warn("unexpected m3ua message", "peer", a.cfg.Name, "msg", m.String(), "state", a.State())
	_ = a.send(m3ua.NewERR(m3ua.ErrUnexpectedMessage))
}

func (a *ASP) handle(m *m3ua.Message) {
	st := a.State()
	switch m.Class {
	case m3ua.ClassASPSM:
		a.ordMu.Lock() // NTFY for the state change follows the ACK
		a.handleASPSM(m, st)
		a.ordMu.Unlock()
	case m3ua.ClassASPTM:
		a.ordMu.Lock()
		a.handleASPTM(m, st)
		a.ordMu.Unlock()
	case m3ua.ClassTransfer:
		a.handleData(m, st)
	case m3ua.ClassSSNM:
		a.handleSSNM(m, st)
	case m3ua.ClassMGMT:
		a.handleMGMT(m)
	default:
		a.cfg.Stats.Unexpected.Add(1)
		_ = a.send(m3ua.NewERR(m3ua.ErrUnsupportedClass))
	}
}

func (a *ASP) handleASPSM(m *m3ua.Message, st ASPState) {
	switch m.Type {
	case m3ua.TypeASPUP: // SG side
		if a.cfg.Role != RoleSG {
			a.unexpected(m)
			return
		}
		if st == ASPDown {
			a.set(ASPInactive)
		}
		_ = a.send(m3ua.NewASPSM(m3ua.TypeASPUPAck))
	case m3ua.TypeASPUPAck: // ASP side, only in answer to our ASPUP
		if !a.takePending(pendUp) {
			a.unexpected(m)
			return
		}
		if st == ASPDown {
			a.set(ASPInactive)
		}
		if a.cfg.AutoActivate {
			_ = a.Activate()
		}
	case m3ua.TypeASPDN: // SG side
		if a.cfg.Role != RoleSG {
			a.unexpected(m)
			return
		}
		a.set(ASPDown)
		_ = a.send(m3ua.NewASPSM(m3ua.TypeASPDNAck))
	case m3ua.TypeASPDNAck: // ASP side, only in answer to our ASPDN
		if !a.takePending(pendDN) {
			a.unexpected(m)
			return
		}
		a.set(ASPDown)
	case m3ua.TypeBEAT:
		if st == ASPDown {
			a.unexpected(m)
			return
		}
		_ = a.send(&m3ua.Message{Class: m3ua.ClassASPSM, Type: m3ua.TypeBEATAck, Params: m.Params})
	case m3ua.TypeBEATAck:
		if a.cfg.Registry != nil {
			a.mu.Lock()
			rtt := time.Since(a.beatSent)
			a.mu.Unlock()
			a.cfg.Registry.ObserveRTT(a.cfg.Name, rtt)
		}
	default:
		a.unexpected(m)
	}
}

func (a *ASP) handleASPTM(m *m3ua.Message, st ASPState) {
	switch m.Type {
	case m3ua.TypeASPAC: // SG side
		if a.cfg.Role != RoleSG || st == ASPDown {
			a.unexpected(m)
			return
		}
		if !a.rcAllowed(m) {
			_ = a.send(m3ua.NewERR(m3ua.ErrInvalidRoutingCtx))
			return
		}
		tm, ok := m.U32(m3ua.TagTrafficMode)
		if !ok {
			tm = a.cfg.TrafficMode
		}
		if tm < m3ua.TrafficOverride || tm > m3ua.TrafficBroadcast ||
			(a.cfg.ForceTrafficMode && tm != a.cfg.TrafficMode) {
			_ = a.send(m3ua.NewERR(m3ua.ErrUnsupportedTraffic))
			return
		}
		a.tm.Store(tm)
		a.set(ASPActive)
		ack := []m3ua.Param{m3ua.TrafficModeParam(tm)}
		if rc, ok := m.Find(m3ua.TagRoutingContext); ok {
			ack = append(ack, m3ua.Param{Tag: m3ua.TagRoutingContext, Value: rc})
		}
		_ = a.send(m3ua.NewASPTM(m3ua.TypeASPACAck, ack...))
	case m3ua.TypeASPACAck: // ASP side, only in answer to our ASPAC
		if !a.takePending(pendAC) || st == ASPDown {
			a.unexpected(m)
			return
		}
		a.set(ASPActive)
	case m3ua.TypeASPIA: // SG side
		if a.cfg.Role != RoleSG || st == ASPDown {
			a.unexpected(m)
			return
		}
		a.set(ASPInactive)
		_ = a.send(m3ua.NewASPTM(m3ua.TypeASPIAAck, m.Params...))
	case m3ua.TypeASPIAAck: // ASP side, only in answer to our ASPIA
		if !a.takePending(pendIA) || st == ASPDown {
			a.unexpected(m)
			return
		}
		a.set(ASPInactive)
	default:
		a.unexpected(m)
	}
}

func (a *ASP) handleMGMT(m *m3ua.Message) {
	switch m.Type {
	case m3ua.TypeERR:
		code, _ := m.U32(m3ua.TagErrorCode)
		a.log.Warn("peer reported m3ua error", "peer", a.cfg.Name, "code", fmt.Sprintf("0x%02x", code))
	case m3ua.TypeNTFY:
		a.log.Info("m3ua notify", "peer", a.cfg.Name)
	default:
		a.unexpected(m)
	}
}
