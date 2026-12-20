package security

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type limitKey struct {
	opc uint32
	op  int // -1 = whole-peer bucket
}

// limiter is a set of token buckets keyed by (OPC, op). Keys are bounded:
// only allowlisted OPCs and configured opcodes reach it, and idle buckets are
// pruned.
type limiter struct {
	mu      sync.Mutex
	buckets map[limitKey]*bucket
	now     func() time.Time
	lastGC  time.Time
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{buckets: map[limitKey]*bucket{}, now: now}
}

// allow takes one token from the bucket for k; a zero Rate always allows.
func (l *limiter) allow(k limitKey, rc RateConfig) bool {
	if rc.Rate <= 0 {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastGC) > bucketIdle {
		for key, b := range l.buckets {
			if now.Sub(b.last) > bucketIdle {
				delete(l.buckets, key)
			}
		}
		l.lastGC = now
	}
	b, ok := l.buckets[k]
	if !ok {
		b = &bucket{tokens: float64(rc.Burst), last: now}
		l.buckets[k] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * rc.Rate
		if max := float64(rc.Burst); b.tokens > max {
			b.tokens = max
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
