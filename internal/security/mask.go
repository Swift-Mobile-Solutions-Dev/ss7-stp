package security

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// minMaskRun is the shortest digit run treated as a subscriber identifier
// (IMSI/MSISDN/E.164 GT). Shorter runs (point codes, SSNs, counters) are kept.
const minMaskRun = 8

// keepDigits is how many leading digits (country / network code) survive
// masking.
const keepDigits = 3

// MaskDigits masks every run of minMaskRun or more digits in s, keeping only
// the first keepDigits digits: "001010000000001" -> "001************".
func MaskDigits(s string) string {
	var b strings.Builder
	masked := false
	for i := 0; i < len(s); {
		digit := s[i] >= '0' && s[i] <= '9'
		j := i
		for j < len(s) && (s[j] >= '0' && s[j] <= '9') == digit {
			j++
		}
		seg := s[i:j]
		if digit && len(seg) >= minMaskRun {
			masked = true
			b.WriteString(seg[:keepDigits])
			b.WriteString(strings.Repeat("*", len(seg)-keepDigits))
		} else {
			b.WriteString(seg)
		}
		i = j
	}
	if !masked {
		return s
	}
	return b.String()
}

// sensitiveKey reports whether a log attribute key names a subscriber
// identifier, whose numeric values are masked regardless of length.
func sensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"imsi", "msisdn", "gt", "digits"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

func maskValue(key string, v slog.Value) slog.Value {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		s := v.String()
		if sensitiveKey(key) && allDigits(s) && len(s) > keepDigits {
			return slog.StringValue(s[:keepDigits] + strings.Repeat("*", len(s)-keepDigits))
		}
		return slog.StringValue(MaskDigits(s))
	case slog.KindInt64, slog.KindUint64:
		if sensitiveKey(key) {
			s := fmt.Sprint(v.Any())
			if len(s) > keepDigits {
				return slog.StringValue(s[:keepDigits] + strings.Repeat("*", len(s)-keepDigits))
			}
		}
		return v
	case slog.KindGroup:
		attrs := v.Group()
		out := make([]slog.Attr, len(attrs))
		for i, a := range attrs {
			out[i] = maskAttr(a)
		}
		return slog.GroupValue(out...)
	case slog.KindAny:
		s := fmt.Sprint(v.Any())
		if m := MaskDigits(s); m != s {
			return slog.StringValue(m)
		}
		return v
	}
	return v
}

func allDigits(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	if err == nil {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func maskAttr(a slog.Attr) slog.Attr {
	return slog.Attr{Key: a.Key, Value: maskValue(a.Key, a.Value)}
}

type maskHandler struct{ next slog.Handler }

// NewMaskingHandler wraps h so that IMSIs, MSISDNs and other long digit runs
// never reach the log output in clear text.
func NewMaskingHandler(h slog.Handler) slog.Handler { return maskHandler{h} }

func (m maskHandler) Enabled(ctx context.Context, l slog.Level) bool { return m.next.Enabled(ctx, l) }

func (m maskHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, MaskDigits(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(maskAttr(a))
		return true
	})
	return m.next.Handle(ctx, nr)
}

func (m maskHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = maskAttr(a)
	}
	return maskHandler{m.next.WithAttrs(out)}
}

func (m maskHandler) WithGroup(name string) slog.Handler { return maskHandler{m.next.WithGroup(name)} }
