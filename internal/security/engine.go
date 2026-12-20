package security

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// Drop reasons of the built-in baseline rules.
const (
	ReasonNoPolicy       = "no_policy"
	ReasonCallingGT      = "calling_gt_not_allowed"
	ReasonCalledGT       = "called_gt_not_allowed"
	ReasonRestrictedOp   = "restricted_op_untrusted"
	ReasonOriginMismatch = "origin_mismatch"
	ReasonMalformedTCAP  = "malformed_tcap_untrusted"
	ReasonPeerRate       = "peer_rate_limit"
	ReasonOpRate         = "op_rate_limit"
)

// Event is what a Hook sees for one SCCP message.
type Event struct {
	OPC     uint32
	Calling *sccp.Address
	Called  *sccp.Address
	// Ops are the MAP opcodes of the Invoke components, when the payload is
	// valid TCAP (TCAPValid). Hooks must not retain or modify it.
	Ops       []int
	TCAPValid bool
	Trusted   bool // OPC is in security.trusted_opcs
}

// Verdict is the outcome of screening. The zero value drops (fail closed).
type Verdict struct {
	Allow bool
	// Rule names the rule that dropped the message (a metric label).
	Rule string
}

// Allow is the pass verdict.
var Allow = Verdict{Allow: true}

// Drop returns a drop verdict attributed to rule.
func Drop(rule string) Verdict { return Verdict{Rule: rule} }

// Hook is a pluggable screening rule (e.g. a vendor GSMA FS.11/FS.19
// implementation). Hooks run after the baseline rules, must be safe for
// concurrent use and must not block.
type Hook interface {
	Name() string
	Screen(*Event) Verdict
}

type policy struct {
	version uint64
	c       *compiled // nil: screening disabled in this snapshot
}

// Engine screens SCCP messages against the hot-reloadable policy.
type Engine struct {
	state atomic.Pointer[policy]
	lim   *limiter

	hookMu sync.Mutex
	hooks  atomic.Pointer[[]Hook]

	Screened atomic.Uint64
	Passed   atomic.Uint64

	drops sync.Map // reason -> *atomic.Uint64
	ops   [256]atomic.Uint64
}

// NewEngine returns an Engine with no policy: until Sync installs one every
// message is dropped (fail closed).
func NewEngine() *Engine { return newEngine(time.Now) }

func newEngine(now func() time.Time) *Engine {
	return &Engine{lim: newLimiter(now)}
}

// AddHook appends a custom screening hook.
func (e *Engine) AddHook(h Hook) {
	e.hookMu.Lock()
	defer e.hookMu.Unlock()
	var cur []Hook
	if p := e.hooks.Load(); p != nil {
		cur = *p
	}
	next := append(append([]Hook(nil), cur...), h)
	e.hooks.Store(&next)
}

// Sync installs cfg for the given snapshot version unless that version (or a
// newer one) is already installed. A disabled section turns screening off;
// an invalid one keeps the previous policy and returns the error.
func (e *Engine) Sync(version uint64, cfg *Config) error {
	if p := e.state.Load(); p != nil && p.version >= version {
		return nil
	}
	np := &policy{version: version}
	if cfg != nil && cfg.Enabled {
		c, err := cfg.compile()
		if err != nil {
			return err
		}
		np.c = c
	}
	for {
		old := e.state.Load()
		if old != nil && old.version >= version {
			return nil
		}
		if e.state.CompareAndSwap(old, np) {
			return nil
		}
	}
}

func (e *Engine) drop(rule string) Verdict {
	c, ok := e.drops.Load(rule)
	if !ok {
		c, _ = e.drops.LoadOrStore(rule, new(atomic.Uint64))
	}
	c.(*atomic.Uint64).Add(1)
	return Drop(rule)
}

// invokeOps returns the MAP opcodes of Invoke components and whether the
// payload decoded as TCAP. buf avoids allocation for the common case.
func invokeOps(m *sccp.Message, buf []int) ([]int, bool) {
	if m.IsService() {
		return buf, false
	}
	t, err := tcap.Decode(m.Data)
	if err != nil {
		return buf, false
	}
	for i := range t.Components {
		if c := &t.Components[i]; c.Type == tcap.Invoke && c.HasOpCode {
			buf = append(buf, c.OpCode)
		}
	}
	return buf, true
}

// Screen applies the baseline rules and hooks to m received from opc.
func (e *Engine) Screen(opc uint32, m *sccp.Message) Verdict {
	e.Screened.Add(1)
	var buf [8]int
	ops, valid := invokeOps(m, buf[:0])
	for _, op := range ops {
		if op >= 0 && op < len(e.ops) {
			e.ops[op].Add(1)
		}
	}
	p := e.state.Load()
	if p == nil {
		return e.drop(ReasonNoPolicy)
	}
	c := p.c
	if c == nil {
		e.Passed.Add(1)
		return Allow
	}
	_, trusted := c.trusted[opc]
	if v := e.baseline(c, opc, m, ops, valid, trusted); !v.Allow {
		return v
	}
	if hp := e.hooks.Load(); hp != nil {
		ev := &Event{OPC: opc, Calling: &m.Calling, Called: &m.Called, Ops: ops, TCAPValid: valid, Trusted: trusted}
		for _, h := range *hp {
			if v := h.Screen(ev); !v.Allow {
				name := v.Rule
				if name == "" {
					name = "hook_" + h.Name()
				}
				return e.drop(name)
			}
		}
	}
	e.Passed.Add(1)
	return Allow
}

func (e *Engine) baseline(c *compiled, opc uint32, m *sccp.Message, ops []int, valid, trusted bool) Verdict {
	if !c.calling.AllowIMSI(m.Calling.Digits) {
		return e.drop(ReasonCallingGT)
	}
	if !c.called.AllowIMSI(m.Called.Digits) {
		return e.drop(ReasonCalledGT)
	}
	// Calling GT must be consistent with the originating point code.
	if b, ok := c.bindings[opc]; ok {
		if !b.AllowIMSI(m.Calling.Digits) {
			return e.drop(ReasonOriginMismatch)
		}
	} else if !c.allowUnbound {
		return e.drop(ReasonOriginMismatch)
	}
	if !trusted {
		if !valid && !m.IsService() {
			return e.drop(ReasonMalformedTCAP)
		}
		for _, op := range ops {
			if _, bad := c.restricted[op]; bad {
				return e.drop(ReasonRestrictedOp)
			}
		}
	}
	if !e.lim.allow(limitKey{opc, -1}, c.peerRate) {
		return e.drop(ReasonPeerRate)
	}
	for _, op := range ops {
		if rc, ok := c.opRates[op]; ok && !e.lim.allow(limitKey{opc, op}, rc) {
			return e.drop(ReasonOpRate)
		}
	}
	return Allow
}

// Counter is a named metric value.
type Counter struct {
	Name  string
	Value uint64
}

// Drops returns the per-rule drop counters, sorted by name.
func (e *Engine) Drops() []Counter {
	var out []Counter
	e.drops.Range(func(k, v any) bool {
		out = append(out, Counter{k.(string), v.(*atomic.Uint64).Load()})
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// OpCount is the number of MAP Invoke components seen for an opcode.
type OpCount struct {
	Op    int
	Value uint64
}

// OpCounts returns the non-zero per-opcode counters in opcode order.
func (e *Engine) OpCounts() []OpCount {
	var out []OpCount
	for op := range e.ops {
		if n := e.ops[op].Load(); n > 0 {
			out = append(out, OpCount{op, n})
		}
	}
	return out
}
