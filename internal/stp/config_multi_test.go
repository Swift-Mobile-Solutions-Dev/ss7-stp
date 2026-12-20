package stp

import (
	"strings"
	"testing"
	"time"
)

const multiBase = `
stp:
  point_code: 1000
  listen: "192.0.2.10:2905"
  listen_addresses: ["198.51.100.1"]
  peer_addresses:
    asp-a: ["198.51.100.11", "203.0.113.11:2905"]
  traffic_modes: {asp-a: override}
  recovery_timer: 500ms
  drain_timeout: 3s
  outbound:
    - {peer: asp-a, local_addresses: ["192.0.2.10"], reconnect_min: 10ms, reconnect_max: 50ms}
peers:
  - {name: asp-a, address: "198.51.100.10:2905"}
  - {name: asp-b, address: "203.0.113.10:2905"}
allowlist: {cidrs: ["198.51.100.0/24", "203.0.113.0/24"], point_codes: [2001]}
`

func parseValid(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMultiHomedConfig(t *testing.T) {
	c := parseValid(t, multiBase)
	for _, ip := range []string{"198.51.100.10", "198.51.100.11", "203.0.113.11"} {
		if n, ok := c.PeerForAddr(mustAddr(ip)); !ok || n != "asp-a" {
			t.Errorf("%s -> %q %v, want asp-a", ip, n, ok)
		}
	}
	if n, ok := c.PeerForAddr(mustAddr("203.0.113.10")); !ok || n != "asp-b" {
		t.Errorf("asp-b primary -> %q %v", n, ok)
	}
	if _, ok := c.PeerForAddr(mustAddr("198.51.100.99")); ok {
		t.Error("unconfigured address matched a peer")
	}
	hosts, port := c.STP.ListenHosts()
	if len(hosts) != 2 || hosts[0] != "192.0.2.10" || hosts[1] != "198.51.100.1" || port != 2905 || !c.STP.Multihomed() {
		t.Errorf("listen hosts = %v:%d", hosts, port)
	}
	if got := c.STP.RecoveryTimerValue(); got != 500*time.Millisecond {
		t.Errorf("T(r) = %v", got)
	}
	if got := c.STP.DrainTimeoutValue(); got != 3*time.Second {
		t.Errorf("drain = %v", got)
	}
	rh, rp, err := c.RemoteHosts("asp-a")
	if err != nil || rp != 2905 || len(rh) != 3 || rh[2] != "203.0.113.11" {
		t.Errorf("remote hosts = %v %d %v", rh, rp, err)
	}
	if m := c.STP.TrafficModeFor("asp-a"); m != 1 {
		t.Errorf("mode = %d", m)
	}
}

func TestConfigDefaultsBackwardCompatible(t *testing.T) {
	var s Section
	if s.RecoveryTimerValue() != DefaultRecoveryTimer || s.DrainTimeoutValue() != DefaultDrainTimeout ||
		s.PendingQueueLen() != DefaultPendingQueueLen || s.TrafficModeFor("x") != 0 {
		t.Fatal("unexpected defaults")
	}
	s.RecoveryTimer = -1
	if s.RecoveryTimerValue() != 0 {
		t.Fatal("negative recovery_timer must disable AS-Pending")
	}
}

func TestMultiHomedConfigRejects(t *testing.T) {
	for name, repl := range map[string][2]string{
		"unknown peer addrs": {"asp-a: [\"198.51.100.11\"", "ghost: [\"198.51.100.11\""},
		"bad peer ip":        {"\"198.51.100.11\"", "\"not-an-ip\""},
		"dup across peers":   {"\"198.51.100.11\"", "\"203.0.113.10\""},
		"bad mode":           {"override", "sideways"},
		"bad listen addr":    {"[\"198.51.100.1\"]", "[\"nope\"]"},
		"bad outbound peer":  {"{peer: asp-a,", "{peer: ghost,"},
		"bad backoff":        {"reconnect_min: 10ms, reconnect_max: 50ms", "reconnect_min: 1s, reconnect_max: 50ms"},
		"port conflict":      {"listen_addresses:", "listen_port: 2906\n  listen_addresses:"},
		"neg drain":          {"drain_timeout: 3s", "drain_timeout: -3s"},
	} {
		c, err := Parse([]byte(strings.Replace(multiBase, repl[0], repl[1], 1)))
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestListenAddressesOnly(t *testing.T) {
	y := strings.Replace(multiBase, "listen: \"192.0.2.10:2905\"", "listen_port: 2905", 1)
	c := parseValid(t, y)
	if h, p := c.STP.ListenHosts(); len(h) != 1 || p != 2905 {
		t.Fatalf("hosts = %v:%d", h, p)
	}
	// Addresses without any port are refused.
	y = strings.Replace(multiBase, "listen: \"192.0.2.10:2905\"", "listen_port: 0", 1)
	c, err := Parse([]byte(y))
	if err == nil {
		err = c.Validate()
	}
	if err == nil {
		t.Fatal("missing port accepted")
	}
}
