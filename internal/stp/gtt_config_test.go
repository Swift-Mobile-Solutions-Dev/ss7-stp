package stp

import (
	"strings"
	"testing"
)

func TestGTTConfigValidation(t *testing.T) {
	base := "stp: {point_code: 1, listen: '192.0.2.1:2905', gtt: {rules: [%s]}}\n"
	for name, rule := range map[string]string{
		"badnp":   "{name: a, np: x25, prefix: '1', dests: [{dpc: 5}]}",
		"nodests": "{name: a, np: e164, prefix: '1'}",
		"dpc14":   "{name: a, np: e164, prefix: '1', dests: [{dpc: 16384}]}",
		"noname":  "{np: e164, prefix: '1', dests: [{dpc: 5}]}",
	} {
		c, err := Parse([]byte(strings.Replace(base, "%s", rule, 1)))
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	good := "{name: a, np: e214, nai: 4, prefix: '1', dests: [{dpc: 5, ssn: 6}, {dpc: 6, priority: 1}]}"
	c, err := Parse([]byte(strings.Replace(base, "%s", good, 1)))
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	if tb, err := c.STP.GTTTable(); err != nil || tb.Len() != 1 {
		t.Fatalf("table: %v %v", tb, err)
	}
}
