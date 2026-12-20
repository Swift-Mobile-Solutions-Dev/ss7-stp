package stp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/m3ua"
)

// Defaults for the carrier-grade SIGTRAN options.
const (
	DefaultRecoveryTimer    = 2 * time.Second
	DefaultPendingQueueLen  = 1024
	DefaultDrainTimeout     = 10 * time.Second
	DefaultReconnectMin     = time.Second
	DefaultReconnectMax     = 30 * time.Second
	defaultOutboundPortFall = 2905
)

// OutboundPeer configures an outbound association dialed in the ASP role.
// The remote addresses are the peer's address plus its peer_addresses.
type OutboundPeer struct {
	Peer           string        `yaml:"peer"`
	LocalAddresses []string      `yaml:"local_addresses"` // optional multi-homed local bind
	ReconnectMin   time.Duration `yaml:"reconnect_min"`   // default 1s
	ReconnectMax   time.Duration `yaml:"reconnect_max"`   // default 30s
}

// ParseTrafficMode maps a traffic mode name to its RFC 4666 value.
func ParseTrafficMode(s string) (uint32, error) {
	switch s {
	case "override":
		return m3ua.TrafficOverride, nil
	case "loadshare":
		return m3ua.TrafficLoadshare, nil
	case "broadcast":
		return m3ua.TrafficBroadcast, nil
	}
	return 0, fmt.Errorf("unknown traffic mode %q (want override, loadshare or broadcast)", s)
}

// TrafficModeFor returns the configured traffic mode of peer (0 = follow ASPAC).
func (s *Section) TrafficModeFor(peer string) uint32 {
	m, err := ParseTrafficMode(s.TrafficModes[peer])
	if err != nil {
		return 0
	}
	return m
}

// RecoveryTimerValue returns T(r); 0 means AS-Pending is disabled.
func (s *Section) RecoveryTimerValue() time.Duration {
	switch {
	case s.RecoveryTimer < 0:
		return 0
	case s.RecoveryTimer == 0:
		return DefaultRecoveryTimer
	}
	return s.RecoveryTimer
}

// PendingQueueLen returns the bounded AS-Pending queue length.
func (s *Section) PendingQueueLen() int {
	if s.PendingQueueSize <= 0 {
		return DefaultPendingQueueLen
	}
	return s.PendingQueueSize
}

// DrainTimeoutValue returns the graceful-drain bound.
func (s *Section) DrainTimeoutValue() time.Duration {
	if s.DrainTimeout <= 0 {
		return DefaultDrainTimeout
	}
	return s.DrainTimeout
}

// ListenHosts returns every local IP to bind and the SCTP port. The host of
// Listen (if any) comes first, then ListenAddresses, without duplicates.
func (s *Section) ListenHosts() ([]string, int) {
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	port := s.ListenPort
	if s.Listen != "" {
		if h, p, err := net.SplitHostPort(s.Listen); err == nil {
			add(h)
			if port == 0 {
				port, _ = strconv.Atoi(p)
			}
		}
	}
	for _, h := range s.ListenAddresses {
		add(h)
	}
	return hosts, port
}

// Multihomed reports whether more than one local address is configured.
func (s *Section) Multihomed() bool {
	h, _ := s.ListenHosts()
	return len(h) > 1
}

func (s *Section) validateListen() error {
	if s.Listen == "" && len(s.ListenAddresses) == 0 {
		return errors.New("stp.listen or stp.listen_addresses is required")
	}
	if s.ListenPort < 0 || s.ListenPort > 65535 {
		return errors.New("stp.listen_port must be in 0..65535")
	}
	if s.Listen != "" {
		_, p, err := net.SplitHostPort(s.Listen)
		if err != nil {
			return fmt.Errorf("stp.listen: %w", err)
		}
		if n, _ := strconv.Atoi(p); s.ListenPort != 0 && n != 0 && n != s.ListenPort {
			return errors.New("stp.listen port conflicts with stp.listen_port")
		}
	}
	for _, h := range s.ListenAddresses {
		if _, err := netip.ParseAddr(h); err != nil {
			return fmt.Errorf("stp.listen_addresses: %q is not an IP address", h)
		}
	}
	if len(s.ListenAddresses) > 0 {
		if _, port := s.ListenHosts(); port <= 0 {
			return errors.New("stp.listen_addresses requires stp.listen_port (or a port in stp.listen)")
		}
	}
	return nil
}

// validateMultiHoming checks peer_addresses, traffic_modes and outbound.
func (c *Config) validateMultiHoming() error {
	s := &c.STP
	known := map[string]bool{}
	owner := map[netip.Addr]string{}
	claim := func(peerName, addr string) error {
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("peer %q: %q is not an IP address", peerName, addr)
		}
		ip = ip.Unmap()
		if o, dup := owner[ip]; dup && o != peerName {
			return fmt.Errorf("address %s is configured for both peer %q and %q", ip, o, peerName)
		}
		owner[ip] = peerName
		return nil
	}
	for _, p := range c.Peers {
		known[p.Name] = true
		// Primary addresses were not previously required to be IPs: only
		// reject a primary that is an IP already owned by another peer.
		if _, ok := c.PeerForAddr(addrOf(p.Address)); ok {
			if err := claim(p.Name, p.Address); err != nil {
				return err
			}
		}
	}
	for name, addrs := range s.PeerAddresses {
		if !known[name] {
			return fmt.Errorf("stp.peer_addresses: unknown peer %q", name)
		}
		for _, a := range addrs {
			if err := claim(name, a); err != nil {
				return fmt.Errorf("stp.peer_addresses: %w", err)
			}
		}
	}
	for name, mode := range s.TrafficModes {
		if !known[name] {
			return fmt.Errorf("stp.traffic_modes: unknown peer %q", name)
		}
		if _, err := ParseTrafficMode(mode); err != nil {
			return fmt.Errorf("stp.traffic_modes[%s]: %w", name, err)
		}
	}
	for i, o := range s.Outbound {
		if !known[o.Peer] {
			return fmt.Errorf("stp.outbound[%d]: unknown peer %q", i, o.Peer)
		}
		for _, h := range o.LocalAddresses {
			if _, err := netip.ParseAddr(h); err != nil {
				return fmt.Errorf("stp.outbound[%d].local_addresses: %q is not an IP address", i, h)
			}
		}
		if o.ReconnectMin < 0 || o.ReconnectMax < 0 || (o.ReconnectMax > 0 && o.ReconnectMin > o.ReconnectMax) {
			return fmt.Errorf("stp.outbound[%d]: invalid reconnect backoff", i)
		}
		if _, _, err := c.RemoteHosts(o.Peer); err != nil {
			return fmt.Errorf("stp.outbound[%d]: %w", i, err)
		}
	}
	return nil
}

// RemoteHosts returns every IP of the named peer and the SCTP port of its
// primary address (2905 when the address has no port).
func (c *Config) RemoteHosts(peerName string) ([]string, int, error) {
	for _, p := range c.Peers {
		if p.Name != peerName {
			continue
		}
		host, port := p.Address, defaultOutboundPortFall
		if h, ps, err := net.SplitHostPort(p.Address); err == nil {
			host = h
			if n, err := strconv.Atoi(ps); err == nil && n > 0 {
				port = n
			}
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, 0, fmt.Errorf("peer %q address %q is not an IP", peerName, p.Address)
		}
		hosts := []string{host}
		for _, a := range c.STP.PeerAddresses[peerName] {
			if h, _, err := net.SplitHostPort(a); err == nil {
				a = h
			}
			hosts = append(hosts, a)
		}
		return hosts, port, nil
	}
	return nil, 0, fmt.Errorf("unknown peer %q", peerName)
}

// addrOf parses the host of addr, returning the zero Addr if it is not an IP.
func addrOf(addr string) netip.Addr {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	a, _ := netip.ParseAddr(host)
	return a
}
