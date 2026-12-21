package stp

import (
	"fmt"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/maprouter"
)

// MAPSection configures application-aware MAP routing (TCAP/MAP key routing
// ahead of plain GTT).
type MAPSection struct {
	// MaxTransactions bounds the TCAP transaction tracker (default 100000).
	MaxTransactions int `yaml:"max_transactions"`
	// TransactionTTL expires idle transactions (default 30s).
	TransactionTTL time.Duration `yaml:"transaction_ttl"`
	Rules          []MAPRule     `yaml:"rules"`
}

// MAPRule routes MAP operations by a subscriber key prefix.
type MAPRule struct {
	Name string `yaml:"name"`
	// Ops are MAP opcodes (e.g. 2 UpdateLocation, 45 SRI-SM); empty = all supported.
	Ops    []int  `yaml:"ops"`
	Key    string `yaml:"key"` // imsi | msisdn | sca
	Prefix string `yaml:"prefix"`
	DPC    uint32 `yaml:"dpc"`
	SSN    uint8  `yaml:"ssn"`
	// CalledGT optionally replaces the SCCP Called Party GT digits.
	CalledGT string `yaml:"called_gt"`
	// SourceOPCs optionally restricts the rule to messages received from these
	// originating point codes. Rules sharing (ops, key, prefix) must have
	// disjoint source_opcs.
	SourceOPCs []uint32 `yaml:"source_opcs"`
}

// MAPTable compiles the configured rules.
func (s *Section) MAPTable() (*maprouter.Table, error) {
	rules := make([]maprouter.Rule, 0, len(s.MAP.Rules))
	for _, r := range s.MAP.Rules {
		k, err := maprouter.ParseKeyKind(r.Key)
		if err != nil {
			return nil, fmt.Errorf("stp.map.rules %q: %w", r.Name, err)
		}
		rules = append(rules, maprouter.Rule{Name: r.Name, Ops: r.Ops, Key: k, Prefix: r.Prefix, DPC: r.DPC, SSN: r.SSN, CalledGT: r.CalledGT, SourceOPCs: r.SourceOPCs})
	}
	return maprouter.Build(rules)
}

// NewMAPRouter builds a MAP router from the configuration, or nil when no
// rules are configured.
func (s *Section) NewMAPRouter() (*maprouter.Router, error) {
	if len(s.MAP.Rules) == 0 {
		return nil, nil
	}
	t, err := s.MAPTable()
	if err != nil {
		return nil, err
	}
	return maprouter.New(t, maprouter.NewTracker(s.MAP.MaxTransactions, s.MAP.TransactionTTL, nil)), nil
}

func (s *Section) validateMAP() error {
	if s.MAP.MaxTransactions < 0 || s.MAP.TransactionTTL < 0 {
		return fmt.Errorf("stp.map: limits must not be negative")
	}
	if _, err := s.MAPTable(); err != nil {
		return err
	}
	return nil
}
