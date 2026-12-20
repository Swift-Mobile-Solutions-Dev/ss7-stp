package security

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

const (
	testIMSI   = "001010000000001"
	testMSISDN = "99999000123"
)

func TestMaskDigits(t *testing.T) {
	for in, want := range map[string]string{
		testIMSI:                    "001************",
		"imsi=" + testIMSI + " ok":  "imsi=001************ ok",
		"pc 2001 ssn 6":             "pc 2001 ssn 6",
		testMSISDN + "," + testIMSI: "999********,001************",
		"":                          "",
		"1234567":                   "1234567",
		"12345678":                  "123*****",
	} {
		if got := MaskDigits(in); got != want {
			t.Errorf("MaskDigits(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaskingHandlerHidesIdentifiers(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewMaskingHandler(slog.NewJSONHandler(&buf, nil))).With("imsi", testIMSI)
	log.Info("update location for "+testMSISDN,
		"msisdn", testMSISDN,
		"calling_gt", int64(99999000123),
		"nested", slog.GroupValue(slog.String("imsi", testIMSI)),
		"err", errString("failed for "+testIMSI),
		"pc", 2001,
	)
	log.WithGroup("g").Warn("x", "digits", testMSISDN)
	out := buf.String()
	for _, raw := range []string{testIMSI, testMSISDN, "99999000123"} {
		if strings.Contains(out, raw) {
			t.Fatalf("raw identifier %q leaked in log output:\n%s", raw, out)
		}
	}
	if !strings.Contains(out, `"pc":2001`) {
		t.Errorf("short numbers must survive masking:\n%s", out)
	}
	if !strings.Contains(out, "001************") {
		t.Errorf("expected masked IMSI:\n%s", out)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
