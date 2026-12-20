// Package gtt implements Global Title Translation for SCCP: longest-prefix
// matching on the Called Party Address (E.164, E.214 and E.212/IMSI prefixes),
// optional digit rewrite, SSN override, weighted load-sharing with failover
// across destination point codes, and XUDT hop-counter loop prevention.
//
// A Table is immutable once built; publish it through Engine, which swaps
// snapshots atomically for hot reload.
package gtt

import (
	"fmt"
	"sort"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// AnyNAI makes a rule match every nature of address.
const AnyNAI int = -1

// Destination is one translation target.
type Destination struct {
	DPC      uint32
	SSN      uint8 // 0 = leave the SSN unchanged
	Priority int   // lower value is tried first (0 = primary, 1 = secondary...)
	Weight   int   // load-share weight within a priority (<=0 means 1)
}

// Rewrite modifies the called GT digits: Strip leading digits, then Prepend.
type Rewrite struct {
	Strip   int
	Prepend string
}

// ReplacePrefix returns a Rewrite replacing old with repl.
func ReplacePrefix(old, repl string) Rewrite { return Rewrite{Strip: len(old), Prepend: repl} }

// Rule is one GTT entry.
type Rule struct {
	Name   string
	TT     uint8
	NP     uint8
	NAI    int    // AnyNAI or 0..127
	Prefix string // digit prefix of the called GT
	// SSNOverride, if non-zero, replaces the SSN of every destination.
	SSNOverride uint8
	Rewrite     Rewrite
	Dests       []Destination
}

type key struct {
	tt, np uint8
	nai    int
}

type compiled struct {
	Rule
	groups  [][]Destination // by ascending priority
	counter atomic.Uint64
}

// Table is an immutable set of compiled rules.
type Table struct {
	tries map[key]*routing.DigitTrie
	rules map[string]*compiled
}

// Build validates rules and compiles a Table.
func Build(rules []Rule) (*Table, error) {
	t := &Table{tries: map[key]*routing.DigitTrie{}, rules: map[string]*compiled{}}
	for i, r := range rules {
		if r.Name == "" {
			return nil, fmt.Errorf("gtt: rule %d: name required", i)
		}
		if _, dup := t.rules[r.Name]; dup {
			return nil, fmt.Errorf("gtt: duplicate rule name %q", r.Name)
		}
		if len(r.Dests) == 0 {
			return nil, fmt.Errorf("gtt: rule %q: no destinations", r.Name)
		}
		if r.NAI != AnyNAI && (r.NAI < 0 || r.NAI > 0x7F) {
			return nil, fmt.Errorf("gtt: rule %q: invalid NAI %d", r.Name, r.NAI)
		}
		if r.Rewrite.Strip < 0 {
			return nil, fmt.Errorf("gtt: rule %q: negative strip", r.Name)
		}
		for _, d := range r.Dests {
			if d.DPC > 0x3FFF {
				return nil, fmt.Errorf("gtt: rule %q: DPC %d exceeds 14 bits", r.Name, d.DPC)
			}
		}
		c := &compiled{Rule: r, groups: group(r.Dests)}
		k := key{r.TT, r.NP, r.NAI}
		tr := t.tries[k]
		if tr == nil {
			tr = routing.NewDigitTrie()
			t.tries[k] = tr
		}
		if err := tr.Insert(routing.Route{Match: r.Prefix, Target: r.Name, Name: r.Name}); err != nil {
			return nil, fmt.Errorf("gtt: rule %q: %w", r.Name, err)
		}
		t.rules[r.Name] = c
	}
	// A rule shadowed by an identical prefix/key would never be selected.
	for _, c := range t.rules {
		tr := t.tries[key{c.TT, c.NP, c.NAI}]
		if m, _ := tr.Lookup(c.Prefix); m.Target != c.Name {
			return nil, fmt.Errorf("gtt: rule %q duplicates the prefix of %q", c.Name, m.Target)
		}
	}
	return t, nil
}

func group(ds []Destination) [][]Destination {
	s := append([]Destination(nil), ds...)
	sort.SliceStable(s, func(i, j int) bool { return s[i].Priority < s[j].Priority })
	var out [][]Destination
	for i, d := range s {
		if d.Weight <= 0 {
			d.Weight = 1
		}
		if i == 0 || s[i-1].Priority != d.Priority {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], d)
	}
	return out
}

// Len returns the number of rules.
func (t *Table) Len() int { return len(t.rules) }

// lookup finds the rule for a called address. found distinguishes "no rules
// for this TT/NP/NAI" from "no prefix matched".
func (t *Table) lookup(a *sccp.Address) (c *compiled, bucket bool) {
	for _, nai := range [2]int{int(a.NAI), AnyNAI} {
		if a.GTI != sccp.GTI1 && a.GTI != sccp.GTI4 && nai != AnyNAI {
			continue // NAI not carried by this GTI
		}
		tr := t.tries[key{a.TT, a.NP, nai}]
		if tr == nil {
			continue
		}
		bucket = true
		if r, ok := tr.Lookup(a.Digits); ok {
			return t.rules[r.Target], true
		}
	}
	return nil, bucket
}

// Engine holds the active Table.
type Engine struct {
	tbl atomic.Pointer[Table]
	// Stats counts congestion-aware routing decisions.
	Stats Stats
}

// NewEngine returns an Engine with an empty table (everything unroutable).
func NewEngine() *Engine {
	e := &Engine{}
	e.tbl.Store(&Table{tries: map[key]*routing.DigitTrie{}, rules: map[string]*compiled{}})
	return e
}

// Reload atomically replaces the table.
func (e *Engine) Reload(t *Table) { e.tbl.Store(t) }

// Table returns the current snapshot.
func (e *Engine) Table() *Table { return e.tbl.Load() }
