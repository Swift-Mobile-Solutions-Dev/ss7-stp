package stp

import (
	"fmt"
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/gtt"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/sccp"
)

// GTTSection configures SCCP Global Title Translation (hot-reloadable).
type GTTSection struct {
	Rules []GTTRule `yaml:"rules"`
}

// GTTRule is one translation entry: Called Party GT prefix -> destinations.
type GTTRule struct {
	Name string `yaml:"name"`
	TT   uint8  `yaml:"tt"`
	// NP is the numbering plan: e164 | e212 | e214 | unknown.
	NP string `yaml:"np"`
	// NAI restricts the match to one nature of address; omitted matches any.
	NAI    *int   `yaml:"nai"`
	Prefix string `yaml:"prefix"`
	// Strip leading digits then Prepend, applied to the translated GT.
	Strip   int    `yaml:"strip"`
	Prepend string `yaml:"prepend"`
	// SSNOverride replaces the SSN of every destination when non-zero.
	SSNOverride uint8     `yaml:"ssn_override"`
	Dests       []GTTDest `yaml:"dests"`
}

// GTTDest is one destination; lower Priority is tried first (failover),
// Weight load-shares within a priority.
type GTTDest struct {
	DPC      uint32 `yaml:"dpc"`
	SSN      uint8  `yaml:"ssn"`
	Priority int    `yaml:"priority"`
	Weight   int    `yaml:"weight"`
}

func parseNP(s string) (uint8, error) {
	switch strings.ToLower(s) {
	case "e164":
		return sccp.NPE164, nil
	case "e212":
		return sccp.NPE212, nil
	case "e214":
		return sccp.NPE214, nil
	case "", "unknown":
		return sccp.NPUnknown, nil
	}
	return 0, fmt.Errorf("unknown numbering plan %q (want e164, e212, e214 or unknown)", s)
}

// GTTTable compiles the configured rules.
func (s *Section) GTTTable() (*gtt.Table, error) {
	rules := make([]gtt.Rule, 0, len(s.GTT.Rules))
	for _, r := range s.GTT.Rules {
		np, err := parseNP(r.NP)
		if err != nil {
			return nil, fmt.Errorf("stp.gtt.rules %q: %w", r.Name, err)
		}
		nai := gtt.AnyNAI
		if r.NAI != nil {
			nai = *r.NAI
		}
		dests := make([]gtt.Destination, 0, len(r.Dests))
		for _, d := range r.Dests {
			dests = append(dests, gtt.Destination{DPC: d.DPC, SSN: d.SSN, Priority: d.Priority, Weight: d.Weight})
		}
		rules = append(rules, gtt.Rule{
			Name: r.Name, TT: r.TT, NP: np, NAI: nai, Prefix: r.Prefix,
			SSNOverride: r.SSNOverride, Rewrite: gtt.Rewrite{Strip: r.Strip, Prepend: r.Prepend}, Dests: dests,
		})
	}
	t, err := gtt.Build(rules)
	if err != nil {
		return nil, fmt.Errorf("stp.gtt: %w", err)
	}
	return t, nil
}
