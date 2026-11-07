package honeypot

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// market is everything a trade between alice and bob needs: alice's sword,
// bob's shield, which he opened, and his gem, sealed under the key of another
// season. Each of them made a reservation, for the other to lock under.
type market struct {
	is, s2            *Issuer
	alice, bob, carol *Holder
	book              *memBook
	sword, shield     Box
	gem               Box
	shieldKey         []byte
	keys              map[uint8][]byte
	aliceRes, bobRes  [32]byte
}

func newMarket(t testing.TB) *market {
	t.Helper()
	m := &market{
		is: mustIssuer(t, 1, mainTag), s2: mustIssuer(t, 2, seasonTag),
		alice: mustHolder(t, "honeypot test alice"), bob: mustHolder(t, "honeypot test bob"), carol: mustHolder(t, "honeypot test carol"),
		book:     newBook(t0),
		aliceRes: entropyOf("alice reservation"), bobRes: entropyOf("bob reservation"),
	}
	m.keys = map[uint8][]byte{1: m.is.Public(), 2: m.s2.Public()}
	m.sword = sealAt(t, m.is, "sword", held(m.alice), []byte("wooden sword"))
	m.shield = sealAt(t, m.is, "shield", held(m.bob), []byte("silver shield"))
	m.gem = sealAt(t, m.s2, "gem", held(m.bob), []byte("gem"))
	key, err := m.is.Release(m.book, m.shield, m.bob.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	m.shieldKey = key
	return m
}

// terms: alice's sword for bob's shield and gem, and 5 EUR, for a day. With
// locks (sword, shield, gem), the trade relies on them.
func (m *market) terms(locks ...Lock) Terms {
	lots := []Lot{{Box: m.sword}, {Box: m.shield, OpenKey: m.shieldKey}, {Box: m.gem}}
	for i := range locks {
		lots[i].Lock = &locks[i]
	}
	return Terms{
		A: m.alice.ID(), B: m.bob.ID(),
		FromA: lots[:1], FromB: lots[1:],
		NotBefore: t0, Expires: t0 + day, Memo: "bob also pays 5 EUR",
	}
}

func (m *market) boxes() []Box { return []Box{m.sword, m.shield, m.gem} }

func (m *market) signed(t testing.TB, locks ...Lock) Trade {
	return signedBy(t, mustTrade(t, m.terms(locks...)), m.alice, m.bob)
}

func (m *market) settle(tr Trade, boxes ...Box) (Settled, error) {
	if boxes == nil {
		boxes = m.boxes()
	}
	return Settle(m.book, tr, boxes, m.is, m.s2)
}

// sale is a trade in which alice gives her sword to someone, for nothing in
// the system, relying on a lock if one is given.
func (m *market) sale(t testing.TB, to *Holder, notBefore, expires uint64, memo string, lock ...Lock) Trade {
	t.Helper()
	lot := Lot{Box: m.sword}
	if lock != nil {
		lot.Lock = &lock[0]
	}
	tr := mustTrade(t, Terms{A: m.alice.ID(), B: to.ID(), FromA: []Lot{lot}, NotBefore: notBefore, Expires: expires, Memo: memo})
	return signedBy(t, tr, m.alice, to)
}

func (m *market) lock(t testing.TB, is *Issuer, b Box, holder, to *Holder, res [32]byte, expires uint64) Lock {
	t.Helper()
	l, err := is.Lock(m.book, b, holder.ID(), to.ID(), res, expires)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// locks locks every box of the trade for its receiver, under the receiver's
// reservation, until the given times.
func (m *market) locks(t testing.TB, sword, shield, gem uint64) []Lock {
	return []Lock{
		m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, sword),
		m.lock(t, m.is, m.shield, m.bob, m.alice, m.aliceRes, shield),
		m.lock(t, m.s2, m.gem, m.bob, m.alice, m.aliceRes, gem),
	}
}

// holding is what either device holds: the boxes, the locks, and both
// reservations, its own and the one of the locks it took.
func (m *market) holding(locks ...Lock) Holding {
	return Holding{Boxes: m.boxes(), Locks: locks, Reservations: [][32]byte{m.aliceRes, m.bobRes}}
}

func (m *market) assess(t testing.TB, tr Trade, h Holding, now uint64) Assessment {
	t.Helper()
	a, err := tr.Assess(m.keys, h, now)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestHolder(t *testing.T) {
	_, err := NewHolder(make([]byte, 31))
	want(t, err, ErrKeySize)
	a, again, b := mustHolder(t, "a"), mustHolder(t, "a"), mustHolder(t, "b")
	if !bytes.Equal(a.Public(), again.Public()) || bytes.Equal(a.Public(), b.Public()) || len(a.Public()) != PublicKeySize {
		t.Fatal("a secret must always give the same holder, and only that one")
	}
	if a.ID() != HolderOf(a.Public()) || a.ID() == HolderID(sha256.Sum256(a.Public())) {
		t.Fatal("the id is the tagged hash of the public key")
	}
	if s := a.ID().String(); len(s) != 64 || strings.ToLower(s) != s {
		t.Fatal(s)
	}
	// The holder key is not the issuer's: the same seed gives another key.
	if bytes.Equal(a.Public(), mustIssuer(t, 1, "a").Public()) {
		t.Fatal("holder and issuer keys must be apart")
	}
}

func TestHolderProof(t *testing.T) {
	a, b := mustHolder(t, "a"), mustHolder(t, "b")
	sig, err := a.Prove("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyProof(a.Public(), "alice", sig) {
		t.Fatal("a proof verifies")
	}
	again, _ := a.Prove("alice")
	if !bytes.Equal(again, sig) {
		t.Fatal("one proof per account")
	}
	for name, ok := range map[string]bool{
		"another account": VerifyProof(a.Public(), "mallory", sig),
		"another key":     VerifyProof(b.Public(), "alice", sig),
		"too long":        VerifyProof(a.Public(), strings.Repeat("x", 256), sig),
		"not text":        VerifyProof(a.Public(), "\xff", sig),
	} {
		if ok {
			t.Fatalf("%s verified", name)
		}
	}
	// A proof is no trade signature, and a trade signature no proof.
	msg, _ := proofOf(a.ID(), "alice")
	plain, _ := a.sign.SignDeterministic(msg, holderContext)
	if VerifyProof(a.Public(), "alice", plain) {
		t.Fatal("a signature under the trade context proves nothing")
	}
	if _, err := a.Prove(strings.Repeat("x", 256)); !errors.Is(err, ErrTrade) {
		t.Fatalf("%v", err)
	}
}

func TestHolderProperty(t *testing.T) {
	m := newMarket(t)
	id := m.alice.ID().String()
	for name, props := range map[string]map[string]string{
		"no holder":       nil,
		"userId as well":  {PropHolder: id, PropUser: "alice"},
		"upper case":      {PropHolder: strings.ToUpper(id)},
		"short":           {PropHolder: id[:62]},
		"not hex":         {PropHolder: "zz" + id[2:]},
		"only the userId": {PropUser: "alice"},
	} {
		s := chest
		s.Props = props
		b := sealAt(t, m.is, "x", s, nil)
		_, err := NewTrade(Terms{A: m.alice.ID(), B: m.bob.ID(), FromA: []Lot{{Box: b}}, NotBefore: t0, Expires: t0 + day})
		if !errors.Is(err, ErrHolder) {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = m.is.Lock(m.book, b, m.alice.ID(), m.bob.ID(), m.bobRes, t0+day)
		if !errors.Is(err, ErrHolder) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestNewTrade(t *testing.T) {
	m := newMarket(t)
	tr := mustTrade(t, m.terms())
	if len(tr.Gives) != 3 || !slices.IsSortedFunc(tr.Gives, func(x, y Give) int { return bytes.Compare(x.Box[:], y.Box[:]) }) {
		t.Fatal("gives must be sorted by box id")
	}
	for _, g := range tr.Gives {
		switch g.Box {
		case m.sword.ID():
			if g.From != 0 || g.OpenKey != nil || g.Reservation != nil {
				t.Fatal("sword")
			}
		case m.shield.ID():
			if g.From != 1 || !bytes.Equal(g.OpenKey, m.shieldKey) {
				t.Fatal("shield")
			}
		case m.gem.ID():
			if g.From != 1 || g.OpenKey != nil {
				t.Fatal("gem")
			}
		}
	}
	if tr.Reservations() != nil {
		t.Fatal("no locks, no reservations")
	}
	locks := m.locks(t, t0+day, t0+day, t0+day)
	locked := mustTrade(t, m.terms(locks...))
	if got := locked.Reservations(); len(got) != 3 || !slices.Contains(got, m.aliceRes) || !slices.Contains(got, m.bobRes) {
		t.Fatal("a trade names the reservation of each lock it relies on")
	}

	bad := m.terms()
	bad.FromA = []Lot{{Box: m.gem}}
	_, err := NewTrade(bad)
	want(t, err, ErrNotOwner)
	bad = m.terms()
	bad.FromB = []Lot{{Box: m.shield, OpenKey: m.is.Key(m.sword)}}
	_, err = NewTrade(bad)
	want(t, err, ErrWrongKey)
	bad = m.terms()
	bad.FromB = []Lot{{Box: m.gem}, {Box: m.gem}}
	_, err = NewTrade(bad)
	want(t, err, ErrTrade)
	// A lock must be the one of that box, at that revision, between these two.
	for name, l := range map[string]Lock{
		"of another box":      locks[1],
		"for carol":           relock(m, locks[0], func(l *Lock) { l.Counterparty = m.carol.ID() }),
		"from bob":            relock(m, locks[0], func(l *Lock) { l.Holder = m.bob.ID() }),
		"at another revision": relock(m, locks[0], func(l *Lock) { l.Revision = 1 }),
	} {
		terms := m.terms()
		terms.FromA = []Lot{{Box: m.sword, Lock: &l}}
		if _, err := NewTrade(terms); !errors.Is(err, ErrLock) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	for name, change := range map[string]func(*Terms){
		"nothing given":   func(x *Terms) { x.FromA, x.FromB = nil, nil },
		"empty window":    func(x *Terms) { x.Expires = x.NotBefore },
		"window reversed": func(x *Terms) { x.Expires = x.NotBefore - 1 },
		"past MaxTime":    func(x *Terms) { x.Expires = MaxTime + 1 },
		"one party twice": func(x *Terms) { x.B, x.FromB = x.A, nil },
		"memo not text":   func(x *Terms) { x.Memo = "\xff" },
		"memo too long":   func(x *Terms) { x.Memo = strings.Repeat("m", 65536) },
	} {
		terms := m.terms()
		change(&terms)
		if _, err := NewTrade(terms); !errors.Is(err, ErrTrade) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Rules NewTrade cannot break by itself, on a trade made by hand.
	for name, change := range map[string]func(*Trade){
		"from neither party": func(x *Trade) { x.Gives[0].From = 2 },
		"short open key":     func(x *Trade) { x.Gives[0].OpenKey = make([]byte, 31) },
	} {
		tr := mustTrade(t, m.terms())
		tr.Gives = slices.Clone(tr.Gives)
		change(&tr)
		if !errors.Is(tr.checkForm(), ErrTrade) {
			t.Fatal(name)
		}
	}
	// At most 255 gives.
	many := func(n int) Trade {
		tr := Trade{NotBefore: 1, Expires: 2, Parties: [2]HolderID{{1}, {2}}, Gives: make([]Give, n)}
		for i := range tr.Gives {
			tr.Gives[i].Box[0] = byte(i)
		}
		return tr
	}
	if many(255).checkForm() != nil || many(256).checkForm() == nil {
		t.Fatal("255 gives at most")
	}
}

func TestTradeEncoding(t *testing.T) {
	m := newMarket(t)
	draft := mustTrade(t, m.terms(m.locks(t, t0+day, t0+day, t0+day)...))
	half := signedBy(t, draft, m.alice)
	full := signedBy(t, half, m.bob)
	if draft.ID() != full.ID() {
		t.Fatal("a signature must not change the id")
	}
	for _, tr := range []Trade{draft, half, full, signedBy(t, draft, m.bob), m.signed(t)} {
		got, err := DecodeTrade(tr.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Encode(), tr.Encode()) || got.ID() != tr.ID() {
			t.Fatal("a trade has one byte form")
		}
	}
	raw := full.Encode()
	_, err := DecodeTrade(nil)
	want(t, err, ErrShort)
	_, err = DecodeTrade(append([]byte("HPTRD999"), raw[8:]...))
	want(t, err, ErrTag)
	_, err = DecodeTrade(append(bytes.Clone(raw), 0))
	want(t, err, ErrTrailing)
	for n := range raw {
		if _, err := DecodeTrade(raw[:n]); err == nil {
			t.Fatalf("truncated to %d bytes and decoded", n)
		}
	}
	body := draft.body()
	first := 8 + 8 + 8 + 32 + 32 + 2 + len(draft.Memo) + 1 // the first give
	keyed := 0
	if draft.Gives[0].OpenKey != nil {
		keyed = 32
	}
	for name, bad := range map[string][]byte{
		"signature flag 2":  append(bytes.Clone(body), 2, 0),
		"open key flag 2":   flipTo(body, first+37, 2),
		"reserved flag 2":   flipTo(body, first+38+keyed, 2),
		"no gives":          append(append(bytes.Clone(body[:first-1]), 0), 0, 0),
		"window reversed":   append(swap(body, 8, 16, 8), 0, 0),
		"no signature flag": bytes.Clone(body),
	} {
		_, err := DecodeTrade(bad)
		if name == "no signature flag" {
			want(t, err, ErrShort)
			continue
		}
		if !errors.Is(err, ErrTrade) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Two gives out of order: swap the first two.
	unsorted := mustTrade(t, m.terms())
	unsorted.Gives = slices.Clone(unsorted.Gives)
	unsorted.Gives[0], unsorted.Gives[1] = unsorted.Gives[1], unsorted.Gives[0]
	_, err = DecodeTrade(unsorted.Encode())
	want(t, err, ErrTrade)

	// Every byte of what both sign is covered.
	for i := range body {
		bad := bytes.Clone(raw)
		bad[i] ^= 1
		if tr, err := DecodeTrade(bad); err == nil {
			if _, err := tr.Assess(m.keys, m.holding(), t0); err == nil {
				t.Fatalf("flipped byte %d of the trade still assesses", i)
			}
		}
	}
}

func flipTo(b []byte, i int, v byte) []byte {
	out := bytes.Clone(b)
	out[i] = v
	return out
}

func swap(b []byte, i, j, n int) []byte {
	out := bytes.Clone(b)
	copy(out[i:i+n], b[j:j+n])
	copy(out[j:j+n], b[i:i+n])
	return out
}

func TestSign(t *testing.T) {
	m := newMarket(t)
	tr := mustTrade(t, m.terms())
	_, err := m.carol.Sign(tr)
	want(t, err, ErrNotParty)
	bad := tr
	bad.Expires = bad.NotBefore
	_, err = m.alice.Sign(bad)
	want(t, err, ErrTrade)
	a := signedBy(t, tr, m.alice)
	if !a.Sigs[0].signed() || a.Sigs[1].signed() || tr.Sigs[0].signed() {
		t.Fatal("alice signs as party A, on a copy")
	}
	if b := signedBy(t, tr, m.bob); b.Sigs[0].signed() || !b.Sigs[1].signed() {
		t.Fatal("bob signs as party B")
	}
	if again := signedBy(t, tr, m.alice); !bytes.Equal(again.Encode(), a.Encode()) {
		t.Fatal("one trade, one signature")
	}
	// A holder key made to sign the same bytes for something else, with no
	// context, does not give a trade signature.
	plain, _ := m.alice.sign.SignDeterministic(tr.body(), nil)
	forged := tr
	forged.Sigs[0] = Signature{Public: m.alice.Public(), Sig: plain}
	_, err = forged.Assess(m.keys, m.holding(), t0)
	want(t, err, ErrSignature)
}

func TestAssessStatus(t *testing.T) {
	m := newMarket(t)
	locks := m.locks(t, t0+3600, t0+7200, t0+2*day)
	draft := mustTrade(t, m.terms(locks...))
	full := signedBy(t, draft, m.alice, m.bob)
	for name, c := range map[string]struct {
		tr   Trade
		h    Holding
		now  uint64
		want Status
	}{
		"nobody signed":                 {draft, m.holding(locks...), t0, StatusDraft},
		"alice signed":                  {signedBy(t, draft, m.alice), m.holding(locks...), t0, StatusOffered},
		"bob signed":                    {signedBy(t, draft, m.bob), m.holding(locks...), t0, StatusOffered},
		"both signed, no locks shown":   {full, m.holding(), t0, StatusAccepted},
		"no reservations on the device": {full, Holding{Boxes: m.boxes(), Locks: locks}, t0, StatusAccepted},
		"before the window":             {full, m.holding(locks...), t0 - 1, StatusAccepted},
		"at the end of the window":      {full, m.holding(locks...), t0 + day, StatusExpired},
		"offered, then expired":         {signedBy(t, draft, m.alice), m.holding(), t0 + 2*day, StatusExpired},
		"a trade that names no locks":   {m.signed(t), m.holding(locks...), t0, StatusAccepted},
	} {
		a := m.assess(t, c.tr, c.h, c.now)
		if a.Status != c.want || a.Deadline != t0+day {
			t.Fatalf("%s: %v %d", name, a.Status, a.Deadline)
		}
	}
	if a := m.assess(t, full, m.holding(), t0); len(a.Unlocked) != 3 {
		t.Fatal("an accepted trade lists what is not locked")
	}

	// Everything locked: locked until the first lock ends.
	a := m.assess(t, full, m.holding(locks...), t0)
	if a.Status != StatusLocked || a.Deadline != t0+3600 || a.Unlocked != nil {
		t.Fatalf("%v %d %v", a.Status, a.Deadline, a.Unlocked)
	}
	// Without the sword's lock, it is only accepted.
	if a := m.assess(t, full, m.holding(locks[1:]...), t0); a.Status != StatusAccepted || len(a.Unlocked) != 1 || a.Unlocked[0] != m.sword.ID() {
		t.Fatalf("%v %v", a.Status, a.Unlocked)
	}
	// Once the sword's lock is over, too.
	if a := m.assess(t, full, m.holding(locks...), t0+3600); a.Status != StatusAccepted || len(a.Unlocked) != 1 {
		t.Fatalf("%v", a.Status)
	}
	// Without bob's reservation, the sword's lock does not count on this device.
	h := m.holding(locks...)
	h.Reservations = [][32]byte{m.aliceRes}
	if a := m.assess(t, full, h, t0); a.Status != StatusAccepted || len(a.Unlocked) != 1 || a.Unlocked[0] != m.sword.ID() {
		t.Fatalf("%v", a.Status)
	}

	// Settled: the receipt is final, even on a copy only one party signed.
	done, err := m.settle(full)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range []Trade{full, signedBy(t, draft, m.alice), draft} {
		h := m.holding()
		h.Receipt = &done.Receipt
		if a := m.assess(t, tr, h, t0+30*day); a.Status != StatusSettled {
			t.Fatalf("%v", a.Status)
		}
	}
}

func TestAssessLocks(t *testing.T) {
	m := newMarket(t)
	// Locks that outlast the trade: its own end is the deadline.
	locks := m.locks(t, t0+2*day, t0+2*day, t0+2*day)
	full := m.signed(t, locks...)
	if a := m.assess(t, full, m.holding(locks...), t0); a.Status != StatusLocked || a.Deadline != t0+day {
		t.Fatalf("%v %d", a.Status, a.Deadline)
	}
	only := func(sword Lock) Holding { return m.holding(sword, locks[1], locks[2]) }
	forged := locks[0]
	forged.Sig = bytes.Clone(forged.Sig)
	forged.Sig[0] ^= 1
	byOtherKey := locks[0]
	byOtherKey.KeyID = 2
	byOtherKey.Sig = m.s2.signMsg(byOtherKey.signed())
	for name, l := range map[string]Lock{
		"forged":                  forged,
		"under another key":       byOtherKey,
		"for carol":               relock(m, locks[0], func(l *Lock) { l.Counterparty = m.carol.ID() }),
		"from carol":              relock(m, locks[0], func(l *Lock) { l.Holder = m.carol.ID() }),
		"at another revision":     relock(m, locks[0], func(l *Lock) { l.Revision = 1 }),
		"of another box":          relock(m, locks[0], func(l *Lock) { l.Box = m.shield.ID() }),
		"under another reservati": relock(m, locks[0], func(l *Lock) { l.Reservation = m.aliceRes }),
		"over by the device time": relock(m, locks[0], func(l *Lock) { l.Expires = t0 }),
	} {
		a := m.assess(t, full, only(l), t0)
		if a.Status != StatusAccepted || len(a.Unlocked) != 1 || a.Unlocked[0] != m.sword.ID() {
			t.Fatalf("%s: %v %v", name, a.Status, a.Unlocked)
		}
	}
	// A genuine lock that says a box given sealed was opened: the trade can
	// never settle, whoever the lock is for.
	opened := relock(m, locks[0], func(l *Lock) { l.Opened, l.Counterparty = true, m.carol.ID() })
	for _, tr := range []Trade{full, mustTrade(t, m.terms())} {
		_, err := tr.Assess(m.keys, only(opened), t0)
		want(t, err, ErrOpened)
	}
	// The shield was opened, and is given with its key: that is fine.
	if !locks[1].Opened || locks[0].Opened || locks[2].Opened {
		t.Fatal("a lock states whether its box was opened")
	}
}

// relock is a lock the issuer signed with something changed.
func relock(m *market, l Lock, change func(*Lock)) Lock {
	change(&l)
	l.Sig = m.is.signMsg(l.signed())
	return l
}

func TestAssessRejects(t *testing.T) {
	m := newMarket(t)
	full := m.signed(t)
	other := mustIssuer(t, 1, otherTag)
	forgedSword := sealAt(t, other, "sword", held(m.alice), []byte("wooden sword"))
	rewritten, err := m.is.Rewrite(newLedger(), m.sword, m.sword.Props)
	if err != nil {
		t.Fatal(err)
	}
	with := func(boxes ...Box) Holding { return Holding{Boxes: boxes} }
	for name, c := range map[string]struct {
		boxes []Box
		err   error
	}{
		"a box missing":         {[]Box{m.sword, m.shield}, ErrMismatch},
		"a box too many":        {append(m.boxes(), m.sword), ErrMismatch},
		"one box twice":         {[]Box{m.sword, m.sword, m.gem}, ErrMismatch},
		"another revision":      {[]Box{rewritten, m.shield, m.gem}, ErrMismatch},
		"a forged box":          {[]Box{forgedSword, m.shield, m.gem}, ErrMismatch},
		"an unknown issuer key": {[]Box{m.sword, m.shield, sealAt(t, mustIssuer(t, 3, seasonTag), "gem", held(m.bob), []byte("gem"))}, ErrMismatch},
	} {
		_, err := full.Assess(m.keys, with(c.boxes...), t0)
		if !errors.Is(err, c.err) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A box with the right id but a signature that does not hold.
	broken := m.sword
	broken.Sig = make([]byte, SigSize)
	_, err = full.Assess(m.keys, with(broken, m.shield, m.gem), t0)
	want(t, err, ErrSignature)
	_, err = full.Assess(map[uint8][]byte{1: m.is.Public()}, m.holding(), t0)
	want(t, err, ErrUnknownKey)

	// A box that moved to someone else since, but kept its revision: only a
	// cheating issuer could make one.
	moved := m.sword
	moved.Props = map[string]string{PropHolder: m.carol.ID().String()}
	moved.Sig = m.is.signBox(moved)
	_, err = full.Assess(m.keys, with(moved, m.shield, m.gem), t0)
	want(t, err, ErrNotOwner)
	userBox := m.sword
	userBox.Props = map[string]string{PropHolder: m.alice.ID().String(), PropUser: "alice"}
	userBox.Sig = m.is.signBox(userBox)
	_, err = full.Assess(m.keys, with(userBox, m.shield, m.gem), t0)
	want(t, err, ErrHolder)

	// The open key must be the shield's own.
	wrongKey := mustTrade(t, m.terms())
	wrongKey.Gives = slices.Clone(wrongKey.Gives)
	for i := range wrongKey.Gives {
		if wrongKey.Gives[i].Box == m.shield.ID() {
			wrongKey.Gives[i].OpenKey = m.is.Key(m.sword)
		}
	}
	_, err = wrongKey.Assess(m.keys, m.holding(), t0)
	want(t, err, ErrWrongKey)

	// Signatures: tampered, by another key, or for another trade.
	tampered := full
	tampered.Sigs[1].Sig = bytes.Clone(full.Sigs[1].Sig)
	tampered.Sigs[1].Sig[0] ^= 1
	swapped := full
	swapped.Sigs[1] = signedBy(t, mustTrade(t, Terms{A: m.alice.ID(), B: m.carol.ID(), FromA: []Lot{{Box: m.sword}}, NotBefore: t0, Expires: t0 + day}), m.carol).Sigs[1]
	elsewhere := full
	terms := m.terms()
	terms.Memo = "something else"
	elsewhere.Sigs[1] = signedBy(t, mustTrade(t, terms), m.bob).Sigs[1]
	for name, tr := range map[string]Trade{"tampered": tampered, "carol's key": swapped, "another trade": elsewhere} {
		_, err := tr.Assess(m.keys, m.holding(), t0)
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := m.settle(tr); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s, settle: %v", name, err)
		}
	}
	bad := full
	bad.Expires = bad.NotBefore
	_, err = bad.Assess(m.keys, m.holding(), t0)
	want(t, err, ErrTrade)

	// Receipts: for another trade, under another key, or forged.
	done, err := m.settle(full)
	if err != nil {
		t.Fatal(err)
	}
	r := done.Receipt
	otherTrade := r
	otherTrade.Trade[0] ^= 1
	otherKey := r
	otherKey.KeyID = 3 - r.KeyID
	forged := r
	forged.Sig = make([]byte, SigSize)
	for name, c := range map[string]struct {
		r   Receipt
		err error
	}{"another trade": {otherTrade, ErrReceipt}, "another key": {otherKey, ErrReceipt}, "forged": {forged, ErrSignature}} {
		h := m.holding()
		h.Receipt = &c.r
		_, err := full.Assess(m.keys, h, t0)
		if !errors.Is(err, c.err) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestSettle(t *testing.T) {
	m := newMarket(t)
	full := m.signed(t)
	done, err := m.settle(full)
	if err != nil {
		t.Fatal(err)
	}
	if done.Receipt.SettledAt != t0 || done.Receipt.Trade != full.ID() || done.Receipt.Verify(m.keys) != nil {
		t.Fatal("receipt")
	}
	got, err := DecodeReceipt(done.Receipt.Encode())
	if err != nil || !bytes.Equal(got.Encode(), done.Receipt.Encode()) {
		t.Fatal(err)
	}
	// Each box is at its next revision, held by its receiver, with the same
	// contents and the same open key, and nothing else changed.
	receivers := map[[32]byte]*Holder{m.sword.ID(): m.bob, m.shield.ID(): m.alice, m.gem.ID(): m.alice}
	old := map[[32]byte]Box{m.sword.ID(): m.sword, m.shield.ID(): m.shield, m.gem.ID(): m.gem}
	for i, b := range done.Boxes {
		if b.ID() != full.Gives[i].Box {
			t.Fatal("boxes come in the order of the gives")
		}
		before := old[b.ID()]
		if b.Verify(m.keys) != nil || !b.Supersedes(before) || b.Revision != before.Revision+1 {
			t.Fatal("not the next revision")
		}
		if b.Props[PropHolder] != receivers[b.ID()].ID().String() || len(b.Props) != len(before.Props) {
			t.Fatalf("%v", b.Props)
		}
	}
	if m.sword.Props[PropHolder] != m.alice.ID().String() {
		t.Fatal("settling must not touch the boxes it started from")
	}
	if done.Receipt.KeyID != done.Boxes[0].KeyID {
		t.Fatal("the receipt is under the key of the first box")
	}

	// Settling again gives the very same bytes, even after a box moved on.
	again, err := m.settle(full)
	if err != nil || !bytes.Equal(again.Receipt.Encode(), done.Receipt.Encode()) {
		t.Fatal(err)
	}
	for i := range again.Boxes {
		if !bytes.Equal(again.Boxes[i].Encode(), done.Boxes[i].Encode()) {
			t.Fatal("a retry must sign the same boxes")
		}
	}

	// The gem went sealed: alice can claim it, at its new revision only. Bob's
	// old copy is stale, and his new one is not his.
	byID := map[[32]byte]Box{}
	for _, b := range done.Boxes {
		byID[b.ID()] = b
	}
	gem, shield, sword := byID[m.gem.ID()], byID[m.shield.ID()], byID[m.sword.ID()]
	_, err = m.s2.Release(m.book, m.gem, m.bob.ID().String())
	want(t, err, ErrStale)
	_, err = m.s2.Release(m.book, gem, m.bob.ID().String())
	want(t, err, ErrNotOwner)
	key, err := m.s2.Release(m.book, gem, m.alice.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := gem.Open(m.keys, key); err != nil || string(payload) != "gem" {
		t.Fatalf("%q %v", payload, err)
	}
	// The shield went with its key, which still opens it.
	if payload, err := shield.Open(m.keys, m.shieldKey); err != nil || string(payload) != "silver shield" {
		t.Fatal(err)
	}
	// What bob received, he can trade on: the sword at revision 1.
	onward := signedBy(t, mustTrade(t, Terms{A: m.bob.ID(), B: m.carol.ID(), FromA: []Lot{{Box: sword}}, NotBefore: t0, Expires: t0 + day}), m.bob, m.carol)
	if _, err := Settle(m.book, onward, []Box{sword}, m.is); err != nil {
		t.Fatal(err)
	}
	if again, err := m.settle(full); err != nil || !bytes.Equal(again.Receipt.Encode(), done.Receipt.Encode()) {
		t.Fatal("a settled trade stays settled", err)
	}
}

func TestSettleRefuses(t *testing.T) {
	m := newMarket(t)
	full := m.signed(t)
	_, err := m.settle(signedBy(t, mustTrade(t, m.terms()), m.alice))
	want(t, err, ErrUnsigned)
	_, err = m.settle(full, m.sword, m.shield)
	want(t, err, ErrMismatch)
	_, err = Settle(m.book, full, m.boxes(), m.is)
	want(t, err, ErrUnknownKey)
	if len(m.book.trades) != 0 {
		t.Fatal("a refused trade reached the book")
	}

	m.book.now = t0 - 1
	_, err = m.settle(full)
	want(t, err, ErrEarly)
	m.book.now = t0 + day
	_, err = m.settle(full)
	want(t, err, ErrExpired)
	m.book.now = t0
	m.book.err = errors.New("db down")
	_, err = m.settle(full)
	want(t, err, m.book.err)
	m.book.err = nil

	// A sealed box that was opened since cannot go sealed.
	_, err = m.s2.Release(m.book, m.gem, m.bob.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.settle(full)
	want(t, err, ErrOpened)
	if len(m.book.trades) != 0 || m.book.rows[m.sword.ID()] != nil {
		t.Fatal("a refused trade moved a box")
	}
	// A box locked for someone else as well: the refusal for good comes first.
	m.lock(t, m.is, m.sword, m.alice, m.carol, entropyOf("carol reservation"), t0+day)
	_, err = m.settle(full)
	want(t, err, ErrOpened)
}

// The attack this is all about: a trade both sides signed, then the same box
// traded to someone else.
func TestDoubleSpend(t *testing.T) {
	m := newMarket(t)
	withBob := m.signed(t)
	if a := m.assess(t, withBob, m.holding(), t0); a.Status != StatusAccepted {
		t.Fatal("not locked, so only accepted")
	}
	// Alice sells the sword again, to carol, while bound to bob, and carol
	// gets to the issuer first.
	withCarol := m.sale(t, m.carol, t0, t0+2*day, "carol pays 50 EUR")
	if _, err := Settle(m.book, withCarol, []Box{m.sword}, m.is); err != nil {
		t.Fatal(err)
	}
	_, err := m.settle(withBob)
	var c *Conflict
	if !errors.As(err, &c) || !errors.Is(err, ErrSpent) || !errors.Is(err, ErrEquivocation) || err.Error() != ErrEquivocation.Error() {
		t.Fatalf("%v", err)
	}
	if len(c.Moved) != 1 || c.Moved[0].Box != m.sword.ID() || !bytes.Equal(c.Proof, c.Moved[0].Trade) {
		t.Fatal("conflict")
	}
	// The proof is portable: the two trades, and nothing else.
	proof, err := DecodeTrade(c.Proof)
	if err != nil {
		t.Fatal(err)
	}
	if who, ok := Equivocates(withBob, proof); !ok || who != m.alice.ID() {
		t.Fatal("alice signed both")
	}
	// Bob's side did not move.
	if r := m.book.rows[m.gem.ID()]; r != nil {
		t.Fatal("a refused trade moved a box")
	}
}

// Every box that moved on is reported, so a proof is never hidden behind
// another conflict.
func TestConflictListsEveryBox(t *testing.T) {
	m := newMarket(t)
	withAlice := m.signed(t)
	// The sword was rewritten, which proves nothing...
	if _, err := m.is.Rewrite(m.book, m.sword, m.sword.Props); err != nil {
		t.Fatal(err)
	}
	// ... and bob sold the gem to carol meanwhile, which does.
	toCarol := signedBy(t, mustTrade(t, Terms{A: m.bob.ID(), B: m.carol.ID(), FromA: []Lot{{Box: m.gem}}, NotBefore: t0, Expires: t0 + day}), m.bob, m.carol)
	if _, err := Settle(m.book, toCarol, []Box{m.gem}, m.s2); err != nil {
		t.Fatal(err)
	}
	_, err := m.settle(withAlice)
	var c *Conflict
	if !errors.As(err, &c) || len(c.Moved) != 2 || !errors.Is(err, ErrEquivocation) {
		t.Fatalf("%v", err)
	}
	proof, _ := DecodeTrade(c.Proof)
	if who, ok := Equivocates(withAlice, proof); !ok || who != m.bob.ID() {
		t.Fatal("the proof is against bob")
	}
}

func TestSpentWithoutFraud(t *testing.T) {
	// Sold before the trade was made: the window of the first sale ended
	// before this one began, so alice may not have known it settled.
	m := newMarket(t)
	m.book.now = t0 - 2*day
	before := m.sale(t, m.carol, t0-3*day, t0-day, "")
	if _, err := Settle(m.book, before, []Box{m.sword}, m.is); err != nil {
		t.Fatal(err)
	}
	m.book.now = t0
	_, err := m.settle(m.signed(t))
	if !errors.Is(err, ErrSpent) || errors.Is(err, ErrEquivocation) || err.Error() != ErrSpent.Error() {
		t.Fatalf("%v", err)
	}

	// The same counterparty both times: bob signed both, so no one is cheated.
	m = newMarket(t)
	first := m.signed(t)
	terms := m.terms()
	terms.Memo = "bob pays 6 EUR"
	second := signedBy(t, mustTrade(t, terms), m.alice, m.bob)
	if _, err := m.settle(second); err != nil {
		t.Fatal(err)
	}
	_, err = m.settle(first)
	if !errors.Is(err, ErrSpent) || errors.Is(err, ErrEquivocation) {
		t.Fatalf("%v", err)
	}

	// Rewritten by the issuer: no trade to show.
	m = newMarket(t)
	if _, err := m.is.Rewrite(m.book, m.sword, m.sword.Props); err != nil {
		t.Fatal(err)
	}
	_, err = m.settle(m.signed(t))
	var c *Conflict
	if !errors.As(err, &c) || c.Moved[0].Trade != nil || c.Proof != nil {
		t.Fatalf("%v", err)
	}

	// A trade on record that does not decode, as after a broken backup.
	m = newMarket(t)
	if _, err := Settle(m.book, m.sale(t, m.carol, t0, t0+day, ""), []Box{m.sword}, m.is); err != nil {
		t.Fatal(err)
	}
	for id := range m.book.trades {
		m.book.trades[id] = bookTrade{raw: []byte("junk")}
	}
	_, err = m.settle(m.signed(t))
	if !errors.As(err, &c) || c.Proof != nil {
		t.Fatalf("%v", err)
	}
}

// A trade that waits for another's window to end cannot settle inside it.
func TestLaterWindowWaits(t *testing.T) {
	m := newMarket(t)
	withBob := m.signed(t)
	later := m.sale(t, m.carol, t0+day, t0+2*day, "")
	_, err := Settle(m.book, later, []Box{m.sword}, m.is)
	want(t, err, ErrEarly)
	if _, ok := Equivocates(withBob, later); ok {
		t.Fatal("windows that only touch do not overlap")
	}
	if _, err := m.settle(withBob); err != nil {
		t.Fatal(err)
	}
}

func TestLock(t *testing.T) {
	m := newMarket(t)
	l := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+day)
	if l.Verify(m.keys) != nil || l.Box != m.sword.ID() || l.Revision != 0 || l.Holder != m.alice.ID() || l.Counterparty != m.bob.ID() ||
		l.Reservation != m.bobRes || l.Expires != t0+day || l.Opened {
		t.Fatalf("%+v", l)
	}
	got, err := DecodeLock(l.Encode())
	if err != nil || !bytes.Equal(got.Encode(), l.Encode()) {
		t.Fatal(err)
	}

	// Who may lock what.
	_, err = m.is.Lock(m.book, m.sword, m.bob.ID(), m.carol.ID(), m.bobRes, t0+day)
	want(t, err, ErrNotOwner)
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.alice.ID(), m.bobRes, t0+day)
	want(t, err, ErrTrade)
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.bob.ID(), m.bobRes, MaxTime+1)
	want(t, err, ErrTrade)
	_, err = m.is.Lock(m.book, m.gem, m.bob.ID(), m.alice.ID(), m.aliceRes, t0+day)
	want(t, err, ErrUnknownKey)
	_, err = m.is.Lock(m.book, sealAt(t, mustIssuer(t, 1, otherTag), "x", held(m.alice), nil), m.alice.ID(), m.bob.ID(), m.bobRes, t0+day)
	want(t, err, ErrSignature)
	_, err = m.is.Lock(m.book, m.shield, m.bob.ID(), m.alice.ID(), m.aliceRes, t0)
	want(t, err, ErrExpired)
	m.book.err = errors.New("db down")
	_, err = m.is.Lock(m.book, m.shield, m.bob.ID(), m.alice.ID(), m.aliceRes, t0+day)
	want(t, err, m.book.err)
	m.book.err = nil

	// Asking again: the same lock. Longer: extended. Shorter: never.
	same := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+day)
	longer := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+2*day)
	shorter := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+3600)
	if !bytes.Equal(same.Encode(), l.Encode()) || longer.Expires != t0+2*day || shorter.Expires != t0+2*day {
		t.Fatal("a lock is never shortened")
	}

	// Under the lock, alice cannot move, open or change the sword, nor lock it
	// again for bob under another reservation.
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.carol.ID(), m.bobRes, t0+day)
	want(t, err, ErrLocked)
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.bob.ID(), m.aliceRes, t0+day)
	want(t, err, ErrLocked)
	_, err = m.is.Release(m.book, m.sword, m.alice.ID().String())
	want(t, err, ErrLocked)
	_, err = m.is.Rewrite(m.book, m.sword, m.sword.Props)
	want(t, err, ErrLocked)
	_, err = Settle(m.book, m.sale(t, m.carol, t0, t0+day, ""), []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	// Nor give it to bob in a trade that does not name the reservation, or
	// names another.
	_, err = Settle(m.book, m.sale(t, m.bob, t0, t0+day, "no lock"), []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	other := relock(m, l, func(l *Lock) { l.Reservation = m.aliceRes })
	_, err = Settle(m.book, m.sale(t, m.bob, t0, t0+day, "another lock", other), []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	// The trade that names it gets it.
	if _, err := Settle(m.book, m.sale(t, m.bob, t0, t0+day, "", l), []Box{m.sword}, m.is); err != nil {
		t.Fatal(err)
	}
	// Settling used the lock up: the sword is at revision 1, free.
	if r := m.book.rows[m.sword.ID()]; r.rev != 1 || r.lockEnd != 0 {
		t.Fatal("the lock outlived its trade")
	}
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.bob.ID(), m.bobRes, t0+day)
	want(t, err, ErrStale)

	// A claim already on record is still answered under a lock: a retry is safe.
	shield := m.lock(t, m.is, m.shield, m.bob, m.alice, m.aliceRes, t0+day)
	if !shield.Opened {
		t.Fatal("the shield was opened")
	}
	key, err := m.is.Release(m.book, m.shield, m.bob.ID().String())
	if err != nil || !bytes.Equal(key, m.shieldKey) {
		t.Fatal(err)
	}
	// Once the lock is over, everything is possible again.
	m.book.now = t0 + day
	if _, err := m.is.Lock(m.book, m.shield, m.bob.ID(), m.carol.ID(), entropyOf("carol reservation"), t0+2*day); err != nil {
		t.Fatal(err)
	}
}

// A locked trade cannot be undone by the giver, by any means, until the lock
// ends.
func TestLockedTradeHolds(t *testing.T) {
	m := newMarket(t)
	m.book.now = t0 - 3600 // the locks are taken at home, online
	locks := m.locks(t, t0+day, t0+day, t0+day)
	m.book.now = t0
	withBob := m.signed(t, locks...) // then the trade is made, offline
	if a := m.assess(t, withBob, m.holding(locks...), t0); a.Status != StatusLocked {
		t.Fatalf("%v", a.Status)
	}
	// Alice tries everything.
	_, err := Settle(m.book, m.sale(t, m.carol, t0, t0+day, ""), []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	_, err = m.is.Release(m.book, m.sword, m.alice.ID().String())
	want(t, err, ErrLocked)
	_, err = m.is.Rewrite(m.book, m.sword, nil)
	want(t, err, ErrLocked)
	_, err = m.is.Lock(m.book, m.sword, m.alice.ID(), m.carol.ID(), entropyOf("carol reservation"), t0+2*day)
	want(t, err, ErrLocked)
	// Even a trade with bob, for less: it does not name his reservation.
	_, err = Settle(m.book, m.sale(t, m.bob, t0, t0+day, "for nothing"), []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	// Bob too: the gem stays sealed, and his for alice.
	_, err = m.s2.Release(m.book, m.gem, m.bob.ID().String())
	want(t, err, ErrLocked)
	// Hours later, still offline until then, bob submits.
	m.book.now = t0 + day - 1
	if _, err := m.settle(withBob); err != nil {
		t.Fatal(err)
	}
}

// Two trades both relying on the same locks, as after a renegotiation. Only one
// can settle, so a device spends a reservation on one trade: the other is not
// locked on it, and it never signs a second (spec "The device").
func TestRenegotiation(t *testing.T) {
	m := newMarket(t)
	locks := m.locks(t, t0+day, t0+day, t0+day)
	first := m.signed(t, locks...)
	terms := m.terms(locks...)
	terms.FromB, terms.Memo = nil, "bob pays 20 EUR"
	second := signedBy(t, mustTrade(t, terms), m.alice)
	// Bob's store: both reservations, spent on the first trade. For the second,
	// his device passes only what it may still spend: nothing.
	if a := m.assess(t, second, Holding{Boxes: []Box{m.sword}, Locks: locks}, t0); a.Status != StatusOffered {
		t.Fatalf("%v", a.Status)
	}
	full := signedBy(t, second, m.bob) // what a device that broke the rule would get
	if a := m.assess(t, full, Holding{Boxes: []Box{m.sword}, Locks: locks}, t0); a.Status != StatusAccepted {
		t.Fatalf("%v", a.Status)
	}
	if !slices.Contains(full.Reservations(), m.bobRes) {
		t.Fatal("the second trade names bob's reservation, already spent on the first")
	}
	// A version that names no reservation cannot move the sword while it is
	// locked, so it cannot undo the first.
	terms.FromA = []Lot{{Box: m.sword}}
	unlocked := signedBy(t, mustTrade(t, terms), m.alice, m.bob)
	_, err := Settle(m.book, unlocked, []Box{m.sword}, m.is)
	want(t, err, ErrLocked)
	if _, err := m.settle(first); err != nil {
		t.Fatal(err)
	}
}

// A lock that a trade already used, shown again with an old copy of the box.
func TestLockReplay(t *testing.T) {
	m := newMarket(t)
	l := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+day)
	sold := m.sale(t, m.bob, t0, t0+day, "", l)
	if _, err := Settle(m.book, sold, []Box{m.sword}, m.is); err != nil {
		t.Fatal(err)
	}
	again := m.sale(t, m.bob, t0, t0+day, "once more", l)
	// Bob's device spent his reservation on the first sale: it does not count.
	if a := m.assess(t, again, Holding{Boxes: []Box{m.sword}, Locks: []Lock{l}}, t0); a.Status != StatusAccepted {
		t.Fatalf("%v", a.Status)
	}
	// Had it lost its store, it would not hold the reservation at all: the same.
	_, err := Settle(m.book, again, []Box{m.sword}, m.is)
	want(t, err, ErrSpent)
}

// A rewrite from a copy older than a trade would undo the trade: the book
// refuses it. Rewrites among themselves still retry as before.
func TestRewriteCannotUndoATrade(t *testing.T) {
	m := newMarket(t)
	done, err := Settle(m.book, m.sale(t, m.bob, t0, t0+day, ""), []Box{m.sword}, m.is)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.is.Rewrite(m.book, m.sword, map[string]string{PropHolder: m.carol.ID().String()})
	want(t, err, ErrStale)
	sword := done.Boxes[0]
	up, err := m.is.Rewrite(m.book, sword, map[string]string{PropHolder: m.bob.ID().String(), "level": "2"})
	if err != nil || up.Revision != 2 {
		t.Fatal(err)
	}
	if again, err := m.is.Rewrite(m.book, sword, up.Props); err != nil || again.Revision != 3 {
		t.Fatal("a lost response is retried from the same base", err)
	}
}

// A trade whose window has not begun is not locked: it could only settle
// later, and maybe never.
func TestLockedNeedsAnOpenWindow(t *testing.T) {
	m := newMarket(t)
	locks := m.locks(t, t0+day, t0+day, t0+day)
	terms := m.terms(locks...)
	terms.NotBefore, terms.Expires = t0+day-1, t0+day
	tr := signedBy(t, mustTrade(t, terms), m.alice, m.bob)
	if a := m.assess(t, tr, m.holding(locks...), t0); a.Status != StatusAccepted || a.Unlocked != nil {
		t.Fatalf("%v", a.Status)
	}
	if a := m.assess(t, tr, m.holding(locks...), t0+day-1); a.Status != StatusLocked {
		t.Fatalf("%v", a.Status)
	}
}

func TestLockDecode(t *testing.T) {
	m := newMarket(t)
	raw := m.lock(t, m.is, m.sword, m.alice, m.bob, m.bobRes, t0+day).Encode()
	_, err := DecodeLock(append(bytes.Clone(raw), 0))
	want(t, err, ErrTrailing)
	_, err = DecodeLock(append([]byte("HPLCK999"), raw[8:]...))
	want(t, err, ErrTag)
	for n := range raw {
		if _, err := DecodeLock(raw[:n]); err == nil {
			t.Fatalf("truncated to %d bytes and decoded", n)
		}
	}
	const holder, counterparty, expires = 8 + 1 + 32 + 4, 8 + 1 + 32 + 4 + 32, 8 + 1 + 32 + 4 + 32 + 32 + 32
	for name, bad := range map[string][]byte{
		"opened flag 2":    flipTo(raw, expires+8, 2),
		"after MaxTime":    flipTo(raw, expires, 0x01),
		"for its holder":   append(append(bytes.Clone(raw[:counterparty]), raw[holder:counterparty]...), raw[counterparty+32:]...),
		"truncated opened": raw[:expires+8],
	} {
		if _, err := DecodeLock(bad); err == nil {
			t.Fatalf("%s: decoded", name)
		}
	}
	l, _ := DecodeLock(flipTo(raw, expires+8, 1))
	if !l.Opened || l.Verify(m.keys) == nil {
		t.Fatal("the opened flag is signed")
	}
}

func TestReceiptDecode(t *testing.T) {
	m := newMarket(t)
	done, err := m.settle(m.signed(t))
	if err != nil {
		t.Fatal(err)
	}
	raw := done.Receipt.Encode()
	_, err = DecodeReceipt(append(bytes.Clone(raw), 0))
	want(t, err, ErrTrailing)
	_, err = DecodeReceipt(flipTo(raw, 8+1+32, 0x01))
	want(t, err, ErrTrade)
	for n := range raw {
		if _, err := DecodeReceipt(raw[:n]); err == nil {
			t.Fatalf("truncated to %d bytes and decoded", n)
		}
	}
	// A receipt is not a lock, and a lock is not a receipt.
	_, err = DecodeLock(raw)
	want(t, err, ErrTag)
}

func TestEquivocates(t *testing.T) {
	m := newMarket(t)
	withBob := m.signed(t)
	withCarol := m.sale(t, m.carol, t0+3600, t0+2*day, "")
	if who, ok := Equivocates(withBob, withCarol); !ok || who != m.alice.ID() {
		t.Fatal("overlapping windows, two counterparties")
	}
	if who, ok := Equivocates(withCarol, withBob); !ok || who != m.alice.ID() {
		t.Fatal("either order")
	}
	unsigned := mustTrade(t, Terms{A: m.alice.ID(), B: m.carol.ID(), FromA: []Lot{{Box: m.sword}}, NotBefore: t0, Expires: t0 + day})
	carolOnly := signedBy(t, unsigned, m.carol)
	forged := carolOnly
	forged.Sigs[0] = withBob.Sigs[0]
	bad := withCarol
	bad.Expires = bad.NotBefore
	rewritten, err := m.is.Rewrite(newLedger(), m.sword, m.sword.Props)
	if err != nil {
		t.Fatal(err)
	}
	nextRevision := signedBy(t, mustTrade(t, Terms{A: m.alice.ID(), B: m.carol.ID(), FromA: []Lot{{Box: rewritten}}, NotBefore: t0, Expires: t0 + day}), m.alice)
	reversed := signedBy(t, mustTrade(t, Terms{A: m.carol.ID(), B: m.alice.ID(), FromB: []Lot{{Box: m.sword}}, NotBefore: t0, Expires: t0 + day}), m.alice)
	for name, c := range map[string]struct {
		y     Trade
		proof bool
	}{
		"not signed by alice":         {carolOnly, false},
		"alice's signature moved":     {forged, false},
		"malformed":                   {bad, false},
		"after the window":            {m.sale(t, m.carol, t0+day, t0+2*day, ""), false},
		"before the window":           {m.sale(t, m.carol, t0-day, t0, ""), false},
		"at the next revision":        {nextRevision, false},
		"the same counterparty":       {m.sale(t, m.bob, t0, t0+day, ""), false},
		"alice as the second party":   {reversed, true},
		"one second of overlap":       {m.sale(t, m.carol, t0+day-1, t0+2*day, ""), true},
		"only signed by alice, to me": {signedBy(t, unsigned, m.alice), true},
	} {
		if _, ok := Equivocates(withBob, c.y); ok != c.proof {
			t.Fatalf("%s: %v", name, ok)
		}
	}
}

func TestSettleRace(t *testing.T) {
	m := newMarket(t)
	full := m.signed(t)
	var wg sync.WaitGroup
	receipts := make([][]byte, 8)
	for i := range receipts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done, err := m.settle(full)
			if err != nil {
				t.Error(err)
				return
			}
			receipts[i] = done.Receipt.Encode()
		}()
	}
	wg.Wait()
	for _, r := range receipts {
		if !bytes.Equal(r, receipts[0]) {
			t.Fatal("one trade, one receipt")
		}
	}

	// Eight trades of one sword: one wins.
	m = newMarket(t)
	var won sync.Map
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := m.sale(t, m.bob, t0, t0+day, fmt.Sprint("offer ", i))
			if _, err := Settle(m.book, tr, []Box{m.sword}, m.is); err == nil {
				won.Store(i, true)
			} else if !errors.Is(err, ErrSpent) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	n := 0
	won.Range(func(_, _ any) bool { n++; return true })
	if n != 1 {
		t.Fatalf("%d trades moved one sword", n)
	}
}

func TestStatusNames(t *testing.T) {
	var names []string
	for s := StatusDraft; s <= StatusExpired+1; s++ {
		names = append(names, s.String())
	}
	if got := strings.Join(names, " "); got != "draft offered accepted locked settled expired unknown" {
		t.Fatal(got)
	}
}
