package maprouter

import (
	"fmt"
	"sort"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// KeyKind selects which subscriber key a rule matches on.
type KeyKind uint8

// Key kinds.
const (
	KeyIMSI KeyKind = iota + 1
	KeyMSISDN
	KeySCA
)

func (k KeyKind) String() string {
	switch k {
	case KeyIMSI:
		return "imsi"
	case KeyMSISDN:
		return "msisdn"
	case KeySCA:
		return "sca"
	}
	return "?"
}

// ParseKeyKind parses "imsi", "msisdn" or "sca".
func ParseKeyKind(s string) (KeyKind, error) {
	switch s {
	case "imsi":
		return KeyIMSI, nil
	case "msisdn":
		return KeyMSISDN, nil
	case "sca":
		return KeySCA, nil
	}
	return 0, fmt.Errorf("maprouter: unknown key %q (want imsi, msisdn or sca)", s)
}

func (k KeyKind) of(keys *Keys) string {
	switch k {
	case KeyIMSI:
		return keys.IMSI
	case KeyMSISDN:
		return keys.MSISDN
	case KeySCA:
		return keys.SCA
	}
	return ""
}

// Rule routes MAP invokes whose Key starts with Prefix to a destination.
type Rule struct {
	Name   string
	Ops    []int // MAP opcodes; empty = every supported operation
	Key    KeyKind
	Prefix string
	DPC    uint32
	// SSN, if non-zero, is set (route-on-SSN) in the Called Party Address.
	SSN uint8
	// CalledGT, if non-empty, replaces the Called Party GT digits.
	CalledGT string
	// SourceOPCs, if non-empty, restricts the rule to messages received from
	// one of these originating point codes. Empty matches any source OPC
	// (except the automatic loop guard: a rule never applies to a message
	// that already arrives from the rule's own DPC).
	SourceOPCs []uint32
}

func (r *Rule) applies(from uint32) bool {
	if r.DPC == from {
		return false // loop guard
	}
	if len(r.SourceOPCs) == 0 {
		return true
	}
	for _, pc := range r.SourceOPCs {
		if pc == from {
			return true
		}
	}
	return false
}

// disjoint reports whether two source-OPC scopes can never match the same
// message. An empty scope matches everything, so it is never disjoint.
func disjoint(a, b []uint32) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return false
			}
		}
	}
	return true
}

type opKey struct {
	op   int
	kind KeyKind
}

// Table is an immutable compiled rule set.
type Table struct {
	tries map[opKey]*routing.DigitTrie
	rules map[string]Rule
	// groups holds the rule names sharing one (op, key, prefix), in config order.
	groups map[string][]string
	n      int
}

// Len returns the number of rules.
func (t *Table) Len() int { return t.n }

// Build validates and compiles rules.
func Build(rules []Rule) (*Table, error) {
	t := &Table{tries: map[opKey]*routing.DigitTrie{}, rules: map[string]Rule{}, groups: map[string][]string{}}
	for i, r := range rules {
		if r.Name == "" {
			return nil, fmt.Errorf("maprouter: rule %d: name required", i)
		}
		if _, dup := t.rules[r.Name]; dup {
			return nil, fmt.Errorf("maprouter: duplicate rule name %q", r.Name)
		}
		if r.Key < KeyIMSI || r.Key > KeySCA {
			return nil, fmt.Errorf("maprouter: rule %q: invalid key kind", r.Name)
		}
		if r.Prefix == "" {
			return nil, fmt.Errorf("maprouter: rule %q: prefix required", r.Name)
		}
		if r.DPC == 0 || r.DPC > 0x3FFF {
			return nil, fmt.Errorf("maprouter: rule %q: DPC %d must be in 1..16383", r.Name, r.DPC)
		}
		for _, pc := range r.SourceOPCs {
			if pc == 0 || pc > 0x3FFF {
				return nil, fmt.Errorf("maprouter: rule %q: source OPC %d must be in 1..16383", r.Name, pc)
			}
		}
		ops := r.Ops
		for _, op := range ops {
			if !Supported(op) {
				return nil, fmt.Errorf("maprouter: rule %q: unsupported opcode %d", r.Name, op)
			}
		}
		if len(ops) == 0 {
			for op := range opNames {
				ops = append(ops, op)
			}
			sort.Ints(ops)
		}
		for _, op := range ops {
			ok := opKey{op, r.Key}
			id := fmt.Sprintf("%d/%d/%s", op, r.Key, r.Prefix)
			for _, prev := range t.groups[id] {
				if !disjoint(t.rules[prev].SourceOPCs, r.SourceOPCs) {
					return nil, fmt.Errorf("maprouter: rule %q duplicates %s prefix %q of %q", r.Name, r.Key, r.Prefix, prev)
				}
			}
			first := len(t.groups[id]) == 0
			t.groups[id] = append(t.groups[id], r.Name)
			if !first {
				continue // trie entry already present for this group
			}
			tr := t.tries[ok]
			if tr == nil {
				tr = routing.NewDigitTrie()
				t.tries[ok] = tr
			}
			if err := tr.Insert(routing.Route{Match: r.Prefix, Target: id, Name: r.Name}); err != nil {
				return nil, fmt.Errorf("maprouter: rule %q: %w", r.Name, err)
			}
		}
		t.rules[r.Name] = r
		t.n++
	}
	return t, nil
}

// lookup returns the rule matching k that applies to a message from point
// code from. Rules targeting from itself are skipped (loop guard), as are
// rules scoped to other source OPCs.
func (t *Table) lookup(k *Keys, from uint32) (Rule, bool) {
	for kind := KeyIMSI; kind <= KeySCA; kind++ {
		v := kind.of(k)
		tr := t.tries[opKey{k.Op, kind}]
		if v == "" || tr == nil {
			continue
		}
		r, ok := tr.Lookup(v)
		if !ok {
			continue
		}
		for _, name := range t.groups[r.Target] {
			if rule := t.rules[name]; rule.applies(from) {
				return rule, true
			}
		}
	}
	return Rule{}, false
}

// Stats counts routing outcomes.
type Stats struct {
	Routed     atomic.Uint64 // routed by a MAP rule
	Followed   atomic.Uint64 // routed by transaction tracking
	Passed     atomic.Uint64 // no rule applied; left to GTT
	Malformed  atomic.Uint64 // TCAP/MAP decode failures (left to GTT)
	Untracked  atomic.Uint64 // Begin routed but not tracked (OTID collision)
	Unroutable atomic.Uint64 // rule matched but destination unusable
	Drained    atomic.Uint64 // new dialogues refused while draining
}

// Router applies MAP rules and tracks transactions. The rule table is
// swapped atomically, so Reload is safe while traffic flows.
type Router struct {
	Tracker *Tracker
	Stats   Stats
	tbl     atomic.Pointer[Table]

	draining atomic.Bool
}

// SetDraining makes the router refuse new TCAP Begin dialogues (graceful
// shutdown); follow-up messages of tracked dialogues keep flowing.
func (r *Router) SetDraining(v bool) { r.draining.Store(v) }

// InFlight returns the number of live tracked dialogues.
func (r *Router) InFlight() int { return r.Tracker.Len() }

// New returns a Router with tracker (NewTracker defaults if nil) and table.
func New(t *Table, tr *Tracker) *Router {
	if tr == nil {
		tr = NewTracker(0, 0, nil)
	}
	r := &Router{Tracker: tr}
	if t == nil {
		t, _ = Build(nil)
	}
	r.tbl.Store(t)
	return r
}

// Reload atomically replaces the rule table.
func (r *Router) Reload(t *Table) { r.tbl.Store(t) }

// Decision is a MAP routing result.
type Decision struct {
	DPC  uint32
	Msg  *sccp.Message // copy with rewritten Called Party and decremented hop counter
	Rule string
}

// Route applies application-aware routing to an SCCP message received from
// point code from. It returns (nil, nil) when MAP routing does not apply and
// the caller should fall back to plain GTT; a *gtt.RouteError when a rule
// applies but the message cannot be delivered. The input is never modified.
func (r *Router) Route(m *sccp.Message, from uint32, av gtt.Availability) (*Decision, error) {
	if m.IsService() || m.Called.RouteOnSSN || m.Called.GTI == sccp.GTINone {
		return nil, nil // only GT-routed user data is inspected
	}
	t, err := tcap.Decode(m.Data)
	if err != nil {
		r.Stats.Malformed.Add(1)
		return nil, nil
	}
	if t.Type == tcap.Begin {
		if r.draining.Load() {
			r.Stats.Drained.Add(1)
			return nil, &gtt.RouteError{Cause: sccp.CauseNetworkCongestion, Reason: "maprouter: draining, new dialogues refused"}
		}
		return r.routeBegin(m, t, from, av)
	}
	e, ok := r.Tracker.Update(from, t)
	if !ok || from != e.Orig {
		// Unknown dialogue, or a reply from the destination: plain GTT
		// returns it to the originator's address.
		r.Stats.Passed.Add(1)
		return nil, nil
	}
	d, err := r.apply(m, e.Target, e.Rule, av)
	if err == nil {
		r.Stats.Followed.Add(1)
	}
	return d, err
}

func (r *Router) routeBegin(m *sccp.Message, t *tcap.Message, from uint32, av gtt.Availability) (*Decision, error) {
	for i := range t.Components {
		keys, ok, err := Extract(&t.Components[i])
		if !ok {
			continue
		}
		if err != nil {
			r.Stats.Malformed.Add(1)
			return nil, nil
		}
		rule, found := r.tbl.Load().lookup(&keys, from)
		if !found {
			continue
		}
		tgt := Target{DPC: rule.DPC, SSN: rule.SSN, CalledGT: rule.CalledGT}
		d, err := r.apply(m, tgt, rule.Name, av)
		if err != nil {
			return nil, err
		}
		if !r.Tracker.Begin(from, t.OTID, tgt, rule.Name) {
			r.Stats.Untracked.Add(1)
		}
		r.Stats.Routed.Add(1)
		return d, nil
	}
	r.Stats.Passed.Add(1)
	return nil, nil
}

// apply rewrites the Called Party Address and hop counter.
func (r *Router) apply(m *sccp.Message, tgt Target, rule string, av gtt.Availability) (*Decision, error) {
	fail := func(c sccp.ReturnCause, why string) (*Decision, error) {
		r.Stats.Unroutable.Add(1)
		return nil, &gtt.RouteError{Cause: c, Reason: fmt.Sprintf("maprouter: rule %q: %s", rule, why)}
	}
	if av != nil && !av.Available(tgt.DPC) {
		return fail(sccp.CauseMTPFailure, fmt.Sprintf("dpc %d unavailable", tgt.DPC))
	}
	out := m.Clone()
	if out.Extended() {
		if out.HopCounter <= 1 {
			return fail(sccp.CauseHopCounterViolation, "hop counter exhausted")
		}
		out.HopCounter--
	}
	c := &out.Called
	c.HasPC, c.PC = true, tgt.DPC
	if tgt.SSN != 0 {
		c.HasSSN, c.SSN, c.RouteOnSSN = true, tgt.SSN, true
	}
	if tgt.CalledGT != "" {
		c.Digits = tgt.CalledGT
	}
	return &Decision{DPC: tgt.DPC, Msg: out, Rule: rule}, nil
}
