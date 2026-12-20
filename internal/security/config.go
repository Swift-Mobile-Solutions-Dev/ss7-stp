// Package security implements fail-closed SS7 signaling screening: Calling /
// Called Party Global Title allowlists, GSMA FS.11 / FS.19 style baseline
// rules (restricted MAP operations from untrusted originators, Calling GT vs.
// OPC consistency, per-peer rate limits) and a pluggable Hook interface.
//
// Peer IP/CIDR and OPC allowlists are enforced by the STP server through
// roaming-core's allowlist package; this package adds the SCCP/MAP layer.
// Nothing here panics on malformed input.
package security

import (
	"errors"
	"fmt"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
)

// Default restricted MAP operations (3GPP TS 29.002 local opcodes): the
// classic GSMA FS.11 category-1 "never from an external network" set.
var DefaultRestrictedOps = []int{
	7,  // insertSubscriberData
	62, // anyTimeSubscriptionInterrogation
	65, // anyTimeModification
	70, // provideSubscriberInfo
	71, // anyTimeInterrogation
}

// Config is the `security` section of the STP configuration. When Enabled is
// false the screener is not installed at all. When Enabled, every list is
// fail-closed: an empty list denies everything it governs.
type Config struct {
	Enabled bool `yaml:"enabled"`

	// CallingGTs / CalledGTs are digit prefixes of permitted SCCP Calling /
	// Called Party Global Titles.
	CallingGTs []string `yaml:"calling_gts"`
	CalledGTs  []string `yaml:"called_gts"`

	// TrustedOPCs may originate restricted operations (home network nodes).
	TrustedOPCs []uint32 `yaml:"trusted_opcs"`
	// RestrictedOps overrides DefaultRestrictedOps when non-empty.
	RestrictedOps []int `yaml:"restricted_ops"`

	// OriginBindings maps an OPC to the Calling GT prefixes it may use
	// (origin-mismatch check). An OPC without a binding is dropped unless
	// AllowUnboundOrigin is set.
	OriginBindings     map[uint32][]string `yaml:"origin_bindings"`
	AllowUnboundOrigin bool                `yaml:"allow_unbound_origin"`

	// PeerRate limits messages per second per originating OPC (0 = off).
	PeerRate RateConfig `yaml:"peer_rate"`
	// OpRates limits individual MAP opcodes per OPC (velocity checks).
	OpRates map[int]RateConfig `yaml:"op_rates"`
}

// RateConfig is a token bucket: Rate tokens/second with the given Burst.
type RateConfig struct {
	Rate  float64 `yaml:"rate"`
	Burst int     `yaml:"burst"`
}

// Validate checks the section.
func (c *Config) Validate() error {
	if c == nil || !c.Enabled {
		return nil
	}
	if _, err := c.compile(); err != nil {
		return fmt.Errorf("security: %w", err)
	}
	return nil
}

// compiled is the immutable, lookup-ready form of Config.
type compiled struct {
	calling, called *allowlist.List
	trusted         map[uint32]struct{}
	restricted      map[int]struct{}
	bindings        map[uint32]*allowlist.List
	allowUnbound    bool
	peerRate        RateConfig
	opRates         map[int]RateConfig
}

func prefixList(p []string) (*allowlist.List, error) {
	return allowlist.New(allowlist.Spec{IMSIPrefixes: p})
}

func (r RateConfig) validate(what string) error {
	if r.Rate < 0 || r.Burst < 0 || (r.Rate > 0 && r.Burst == 0) {
		return fmt.Errorf("%s: rate must be >= 0 and burst >= 1 when rate is set", what)
	}
	return nil
}

func (c *Config) compile() (*compiled, error) {
	var err error
	out := &compiled{
		trusted: map[uint32]struct{}{}, restricted: map[int]struct{}{},
		bindings: map[uint32]*allowlist.List{}, allowUnbound: c.AllowUnboundOrigin,
		peerRate: c.PeerRate, opRates: c.OpRates,
	}
	if out.calling, err = prefixList(c.CallingGTs); err != nil {
		return nil, fmt.Errorf("calling_gts: %w", err)
	}
	if out.called, err = prefixList(c.CalledGTs); err != nil {
		return nil, fmt.Errorf("called_gts: %w", err)
	}
	for _, pc := range c.TrustedOPCs {
		out.trusted[pc] = struct{}{}
	}
	ops := c.RestrictedOps
	if len(ops) == 0 {
		ops = DefaultRestrictedOps
	}
	for _, op := range ops {
		if op < 0 || op > 255 {
			return nil, fmt.Errorf("restricted_ops: opcode %d out of range", op)
		}
		out.restricted[op] = struct{}{}
	}
	for opc, p := range c.OriginBindings {
		if len(p) == 0 {
			return nil, fmt.Errorf("origin_bindings: opc %d has no prefixes", opc)
		}
		if out.bindings[opc], err = prefixList(p); err != nil {
			return nil, fmt.Errorf("origin_bindings: opc %d: %w", opc, err)
		}
	}
	if err := c.PeerRate.validate("peer_rate"); err != nil {
		return nil, err
	}
	for op, r := range c.OpRates {
		if op < 0 || op > 255 {
			return nil, fmt.Errorf("op_rates: opcode %d out of range", op)
		}
		if err := r.validate(fmt.Sprintf("op_rates[%d]", op)); err != nil {
			return nil, err
		}
	}
	if out.calling == nil || out.called == nil {
		return nil, errors.New("internal: nil allowlist")
	}
	return out, nil
}

// bucketIdle is how long a rate-limit bucket may sit unused before it is
// eligible for eviction.
const bucketIdle = 10 * time.Minute
