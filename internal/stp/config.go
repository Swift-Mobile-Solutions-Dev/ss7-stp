package stp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
)

// Config extends the shared roaming-core schema with STP settings.
type Config struct {
	config.Config `yaml:",inline"`
	STP           Section `yaml:"stp"`
	// Security configures SCCP/MAP signaling screening (optional).
	Security security.Config `yaml:"security"`
}

// Section holds STP-specific settings.
type Section struct {
	PointCode         uint32        `yaml:"point_code"`
	NetworkIndicator  uint8         `yaml:"network_indicator"`
	Listen            string        `yaml:"listen"`      // SCTP listen address (host:port)
	HTTPListen        string        `yaml:"http_listen"` // health/metrics address
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	HeartbeatTimeout  time.Duration `yaml:"heartbeat_timeout"`
	RoutingContexts   []uint32      `yaml:"routing_contexts"`

	// DestinationPeers maps a destination point code to the configured peer
	// that carries traffic toward it (used when forwarding translated SCCP).
	DestinationPeers map[uint32]string `yaml:"destination_peers"`

	// MAP configures application-aware MAP routing (optional).
	MAP MAPSection `yaml:"map"`

	// GTT configures SCCP Global Title Translation (optional).
	GTT GTTSection `yaml:"gtt"`

	// ASPUPTimeout closes associations that stay ASP-Down this long (default 30s).
	ASPUPTimeout time.Duration `yaml:"aspup_timeout"`
	// MaxAssociations caps concurrent associations in total (default 256).
	MaxAssociations int `yaml:"max_associations"`
	// MaxAssociationsPerPeer caps concurrent associations per peer (default 4).
	MaxAssociationsPerPeer int `yaml:"max_associations_per_peer"`
}

// Defaults applied when the corresponding Section field is zero.
const (
	DefaultMaxAssociations        = 256
	DefaultMaxAssociationsPerPeer = 4
)

// Parse strictly decodes the STP configuration (unknown fields are errors).
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: empty document")
		}
		return nil, fmt.Errorf("config: parse yaml: %w", err)
	}
	return &c, nil
}

// Validate implements config.Validator.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	if err := c.Config.Validate(); err != nil {
		return err
	}
	s := &c.STP
	if s.PointCode == 0 || s.PointCode > 0xffffff {
		return errors.New("stp.point_code must be in 1..16777215")
	}
	if s.NetworkIndicator > 3 {
		return errors.New("stp.network_indicator must be 0..3")
	}
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("stp.listen: %w", err)
	}
	if s.HTTPListen != "" {
		if _, _, err := net.SplitHostPort(s.HTTPListen); err != nil {
			return fmt.Errorf("stp.http_listen: %w", err)
		}
	}
	known := make(map[string]struct{}, len(c.Peers))
	for _, p := range c.Peers {
		known[p.Name] = struct{}{}
	}
	for dpc, name := range s.DestinationPeers {
		if dpc == 0 || dpc > 0x3fff {
			return fmt.Errorf("stp.destination_peers: dpc %d must be in 1..16383", dpc)
		}
		if _, ok := known[name]; !ok {
			return fmt.Errorf("stp.destination_peers: dpc %d refers to unknown peer %q", dpc, name)
		}
	}
	if err := c.Security.Validate(); err != nil {
		return err
	}
	if err := s.validateMAP(); err != nil {
		return err
	}
	if _, err := s.GTTTable(); err != nil {
		return err
	}
	if s.HeartbeatInterval < 0 || s.HeartbeatTimeout < 0 {
		return errors.New("stp heartbeat durations must not be negative")
	}
	if s.ASPUPTimeout < 0 || s.MaxAssociations < 0 || s.MaxAssociationsPerPeer < 0 {
		return errors.New("stp aspup_timeout and association limits must not be negative")
	}
	return nil
}

// PeerForAddr returns the configured peer whose address host equals ip.
func (c *Config) PeerForAddr(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	for _, p := range c.Peers {
		host := p.Address
		if h, _, err := net.SplitHostPort(p.Address); err == nil {
			host = h
		}
		if a, err := netip.ParseAddr(host); err == nil && a.Unmap() == ip {
			return p.Name, true
		}
	}
	return "", false
}
