package honeypot

import (
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
)

// Deterministic keys and entropy, shared by the tests and the vectors.
func seed(tag string) []byte { s := sha256.Sum256([]byte(tag)); return s[:] }

func entropyOf(tag string) (e [32]byte) { copy(e[:], seed(tag)); return e }

func mustIssuer(t testing.TB, keyID uint8, tag string) *Issuer {
	t.Helper()
	is, err := NewIssuer(keyID, seed(tag))
	if err != nil {
		t.Fatal(err)
	}
	return is
}

const (
	mainTag  = "honeypot test main"
	otherTag = "honeypot test other"
)

var chest = Spec{Series: "acme/season-1/gold", Meta: []byte(`{"name":"Gold chest"}`), Size: 64}

// signTicket signs a ticket the way a dishonest issuer could.
func (is *Issuer) signTicket(t Ticket) []byte {
	sig, _ := is.sign.SignDeterministic(t.signed(), nil)
	return sig
}

// assigned is a chest that belongs to a user.
func assigned(user string) Spec {
	s := chest
	s.Props = map[string]string{PropUser: user}
	return s
}

// sealAt seals with fixed entropy.
func sealAt(t testing.TB, is *Issuer, tag string, spec Spec, payload []byte) Box {
	t.Helper()
	plain, err := pad(payload, spec.Size)
	if err != nil {
		t.Fatal(err)
	}
	return is.seal(entropyOf(tag), spec, plain)
}

// memLedger is the smallest Ledger; a real one is the two statements in the spec.
type memLedger struct {
	mu   sync.Mutex
	rows map[[32]byte]*ledgerRow
	err  error
}

type ledgerRow struct {
	rev     uint32
	owner   string
	claimed bool
}

func newLedger() *memLedger { return &memLedger{rows: map[[32]byte]*ledgerRow{}} }

func (l *memLedger) row(id [32]byte, rev uint32) *ledgerRow {
	r, ok := l.rows[id]
	if !ok {
		r = &ledgerRow{rev: rev}
		l.rows[id] = r
	}
	return r
}

func (l *memLedger) Claim(id [32]byte, rev uint32, owner string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return "", l.err
	}
	r := l.row(id, rev)
	if r.rev > rev {
		return "", ErrStale
	}
	if !r.claimed {
		r.owner, r.claimed = owner, true
	}
	return r.owner, nil
}

func (l *memLedger) Advance(id [32]byte, rev uint32) (uint32, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return 0, l.err
	}
	r := l.row(id, rev)
	r.rev = max(r.rev, rev) + 1
	return r.rev, nil
}

// gold is a blueprint with a rare item, and a longer id for the rare one.
func gold(t testing.TB) Blueprint {
	t.Helper()
	bp, err := NewBlueprint(chest.Series, chest.Meta, []Item{{"wooden sword", 900, 0}, {"silver shield", 99, 0}, {"legendary sword of the first dawn", 1, 0}})
	if err != nil {
		t.Fatal(err)
	}
	return bp
}

// failReader is an RNG that has run dry.
type failReader struct{}

var errRNG = errors.New("rng failed")

func (failReader) Read([]byte) (int, error) { return 0, errRNG }

// memCaps is the smallest Caps; a real one is the statements in the spec.
type memCaps struct {
	mu    sync.Mutex
	taken map[string]uint64
	caps  map[string]uint32
	draws map[string]uint64
	full  map[string]bool
	err   error
	// liar says an item is gone when asked to Take, but never lists it sold out.
	liar bool
}

func newCaps() *memCaps {
	return &memCaps{taken: map[string]uint64{}, caps: map[string]uint32{}, draws: map[string]uint64{}, full: map[string]bool{}}
}

func (c *memCaps) SoldOut([32]byte) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	var out []string
	for id := range c.full {
		out = append(out, id)
	}
	return out, nil
}

func (c *memCaps) Take(_ [32]byte, item string, cap uint32, draw [32]byte) (uint64, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, false, c.err
	}
	if c.liar {
		return 0, false, nil
	}
	key := item + string(draw[:])
	if serial, ok := c.draws[key]; ok {
		return serial, true, nil
	}
	if cap > 0 && c.taken[item] >= uint64(cap) {
		return 0, false, nil
	}
	c.taken[item]++
	if cap > 0 && c.taken[item] == uint64(cap) {
		c.full[item] = true
	}
	c.draws[key] = c.taken[item]
	return c.taken[item], true, nil
}

// memBook is the smallest Book; a real one is the statements in the spec. Its
// clock is now, which the tests move.
type memBook struct {
	mu     sync.Mutex
	now    uint64
	rows   map[[32]byte]*bookRow
	trades map[[32]byte]bookTrade
	spends map[spend][32]byte
	err    error
}

type bookRow struct {
	rev     uint32
	owner   string
	claimed bool
	traded  uint32 // the revision the last trade left the box at
	lockTo  HolderID
	lockRes [32]byte
	lockEnd uint64
}

type spend struct {
	box [32]byte
	rev uint32
}

type bookTrade struct {
	raw []byte
	at  uint64
}

func newBook(now uint64) *memBook {
	return &memBook{now: now, rows: map[[32]byte]*bookRow{}, trades: map[[32]byte]bookTrade{}, spends: map[spend][32]byte{}}
}

// row reads a box's row, making it if it is new.
func (b *memBook) row(id [32]byte, rev uint32) *bookRow {
	r, ok := b.rows[id]
	if !ok {
		r = &bookRow{rev: rev}
		b.rows[id] = r
	}
	return r
}

func (b *memBook) locked(r *bookRow) bool { return r.lockEnd > b.now }

func (b *memBook) Claim(id [32]byte, rev uint32, owner string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return "", b.err
	}
	r := b.row(id, rev)
	if r.rev > rev {
		return "", ErrStale
	}
	if !r.claimed {
		if b.locked(r) {
			return "", ErrLocked
		}
		r.owner, r.claimed = owner, true
	}
	return r.owner, nil
}

func (b *memBook) Advance(id [32]byte, rev uint32) (uint32, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return 0, b.err
	}
	r := b.row(id, rev)
	if b.locked(r) {
		return 0, ErrLocked
	}
	if rev < r.traded {
		return 0, ErrStale
	}
	r.rev = max(r.rev, rev) + 1
	return r.rev, nil
}

func (b *memBook) Lock(id [32]byte, rev uint32, to HolderID, reservation [32]byte, expires uint64) (uint64, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return 0, false, b.err
	}
	if expires <= b.now {
		return 0, false, ErrExpired
	}
	r := b.row(id, rev)
	if r.rev > rev {
		return 0, false, ErrStale
	}
	switch {
	case !b.locked(r):
		r.lockTo, r.lockRes, r.lockEnd = to, reservation, expires
	case r.lockTo == to && r.lockRes == reservation:
		r.lockEnd = max(r.lockEnd, expires)
	default:
		return 0, false, ErrLocked
	}
	r.rev = rev
	return r.lockEnd, r.claimed, nil
}

func (b *memBook) Settle(s Settlement) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return 0, b.err
	}
	if t, ok := b.trades[s.Trade]; ok {
		return t.at, nil
	}
	if b.now < s.NotBefore {
		return 0, ErrEarly
	}
	if b.now >= s.Expires {
		return 0, ErrExpired
	}
	// Check every box before touching any: all of them move, or none. Every
	// box that moved on is listed, so a proof is never hidden behind another.
	c := &Conflict{}
	for _, m := range s.Moves {
		if r, ok := b.rows[m.Box]; ok && r.rev > m.Revision {
			moved := Moved{Box: m.Box}
			if id, ok := b.spends[spend{m.Box, m.Revision}]; ok {
				moved.Trade = b.trades[id].raw
			}
			c.Moved = append(c.Moved, moved)
		}
	}
	if c.Moved != nil {
		return 0, c
	}
	// A refusal for good comes before one that a retry can get past.
	for _, m := range s.Moves {
		if r, ok := b.rows[m.Box]; ok && m.Sealed && r.claimed {
			return 0, ErrOpened
		}
	}
	for _, m := range s.Moves {
		if r, ok := b.rows[m.Box]; ok && b.locked(r) && (r.lockTo != m.To || m.Reservation == nil || *m.Reservation != r.lockRes) {
			return 0, ErrLocked
		}
	}
	for _, m := range s.Moves {
		r := b.row(m.Box, m.Revision)
		r.rev, r.traded, r.lockEnd = m.Revision+1, m.Revision+1, 0
		b.spends[spend{m.Box, m.Revision}] = s.Trade
	}
	b.trades[s.Trade] = bookTrade{s.Raw, b.now}
	return b.now, nil
}

// Holders and issuers of the trading tests and vectors.
const (
	seasonTag = "honeypot test season 2"
	day       = 86400
	t0        = 1767225600 // 2026-01-01, when the tests trade
)

func mustHolder(t testing.TB, tag string) *Holder {
	t.Helper()
	h, err := NewHolder(seed(tag))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// held is a chest that belongs to a holder key.
func held(h *Holder) Spec {
	s := chest
	s.Props = map[string]string{PropHolder: h.ID().String()}
	return s
}

// signedBy signs a trade by each holder in turn.
func signedBy(t testing.TB, tr Trade, hs ...*Holder) Trade {
	t.Helper()
	for _, h := range hs {
		var err error
		if tr, err = h.Sign(tr); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func mustTrade(t testing.TB, terms Terms) Trade {
	t.Helper()
	tr, err := NewTrade(terms)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}
