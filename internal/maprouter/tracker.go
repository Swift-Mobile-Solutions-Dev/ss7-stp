package maprouter

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/tcap"
)

// Defaults for NewTracker when a limit is not positive.
const (
	DefaultMaxTransactions = 100000
	DefaultTransactionTTL  = 30 * time.Second
)

// Entry describes one tracked TCAP transaction between an originator and the
// destination chosen for its Begin.
type Entry struct {
	Orig, Dest       uint32 // originating point code, chosen destination DPC
	OrigTID, DestTID string // DestTID is learned from the first Continue
	Target           Target // where to send the originator's follow-up messages
	Rule             string
}

// Target is the Called Party rewrite applied to a transaction's messages.
type Target struct {
	DPC      uint32
	SSN      uint8  // 0 = leave unchanged
	CalledGT string // "" = leave the GT digits unchanged
}

type tkey struct {
	pc  uint32 // point code of the sender of the message being matched
	tid string // DTID carried by that message
}

type tentry struct {
	Entry
	expiry time.Time
	keys   []tkey
	el     *list.Element
}

// TrackerStats counts tracker events.
type TrackerStats struct {
	Evicted, Expired, Collisions atomic.Uint64
}

// Tracker is a bounded, TTL-expiring TCAP transaction table, safe for
// concurrent use. Every entry is reachable under the key "message from PC P
// carrying DTID T": (Dest, OTID of Begin) for replies, and (Orig, OTID of
// the first Continue) for the originator's follow-ups.
//
// Insertion/refresh order equals expiry order (the TTL is constant), so a
// FIFO list gives O(1) pruning and eviction of the oldest entry when full.
type Tracker struct {
	Stats TrackerStats

	max int
	ttl time.Duration
	now func() time.Time

	mu  sync.Mutex
	m   map[tkey]*tentry
	lru *list.List // front = oldest
}

// NewTracker returns a Tracker holding at most max transactions for ttl each.
// now may be nil (time.Now).
func NewTracker(max int, ttl time.Duration, now func() time.Time) *Tracker {
	if max <= 0 {
		max = DefaultMaxTransactions
	}
	if ttl <= 0 {
		ttl = DefaultTransactionTTL
	}
	if now == nil {
		now = time.Now
	}
	return &Tracker{max: max, ttl: ttl, now: now, m: map[tkey]*tentry{}, lru: list.New()}
}

// Len returns the number of live transactions.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune()
	return t.lru.Len()
}

// Sweep removes expired transactions and returns how many were removed.
func (t *Tracker) Sweep() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.prune()
}

// prune drops expired entries from the front. Callers hold t.mu.
func (t *Tracker) prune() int {
	now, n := t.now(), 0
	for el := t.lru.Front(); el != nil; el = t.lru.Front() {
		e := el.Value.(*tentry)
		if now.Before(e.expiry) {
			break
		}
		t.remove(e)
		t.Stats.Expired.Add(1)
		n++
	}
	return n
}

func (t *Tracker) remove(e *tentry) {
	for _, k := range e.keys {
		if t.m[k] == e {
			delete(t.m, k)
		}
	}
	t.lru.Remove(e.el)
}

func (t *Tracker) touch(e *tentry) {
	e.expiry = t.now().Add(t.ttl)
	t.lru.MoveToBack(e.el)
}

// Begin records a dialogue-initiating message from orig with the given OTID
// that was routed to tgt. It reports false when an unexpired transaction from
// a different originator already uses the same destination and OTID (replies
// would be ambiguous); the message should still be routed, untracked.
func (t *Tracker) Begin(orig uint32, otid []byte, tgt Target, rule string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune()
	k := tkey{tgt.DPC, string(otid)}
	if old, ok := t.m[k]; ok {
		if old.Orig != orig {
			t.Stats.Collisions.Add(1)
			return false
		}
		t.remove(old) // originator reused the OTID: the old dialogue is dead
	}
	for t.lru.Len() >= t.max {
		t.remove(t.lru.Front().Value.(*tentry))
		t.Stats.Evicted.Add(1)
	}
	e := &tentry{Entry: Entry{Orig: orig, Dest: tgt.DPC, OrigTID: string(otid), Target: tgt, Rule: rule}, keys: []tkey{k}}
	e.el = t.lru.PushBack(e)
	t.m[k] = e
	t.touch(e)
	return true
}

// Update matches a Continue/End/Abort sent by point code from against the
// table and advances the transaction: a Continue from the destination
// teaches the destination's TID, End/Abort end the transaction, and any
// match refreshes the TTL. It returns a copy of the entry as it was matched.
func (t *Tracker) Update(from uint32, m *tcap.Message) (Entry, bool) {
	if m.Type == tcap.Begin || m.DTID == nil {
		return Entry{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune()
	e, ok := t.m[tkey{from, string(m.DTID)}]
	if !ok {
		return Entry{}, false
	}
	got := e.Entry
	switch {
	case m.Type == tcap.End || m.Type == tcap.Abort:
		t.remove(e)
		return got, true
	case m.Type == tcap.Continue && from == e.Dest && e.DestTID == "" && m.OTID != nil:
		k := tkey{e.Orig, string(m.OTID)}
		if _, taken := t.m[k]; !taken {
			e.DestTID = string(m.OTID)
			e.keys = append(e.keys, k)
			t.m[k] = e
		}
	}
	t.touch(e)
	return got, true
}
