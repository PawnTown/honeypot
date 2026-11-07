package honeypot

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"unicode/utf8"
)

// TagTrade starts every trade (spec "Naming").
const TagTrade = "HPTRD001"

// MaxTime is the latest time a trade, lock or receipt can name, in unix
// seconds: 2^53 - 1, so that every language reads it exactly.
const MaxTime = 1<<53 - 1

var (
	// ErrTrade is a trade, lock or receipt that breaks the rules of its form.
	ErrTrade = errors.New("honeypot: malformed trade")
	// ErrMismatch is a set of boxes other than the ones a trade gives, at its
	// revisions.
	ErrMismatch = errors.New("honeypot: boxes do not match the trade")
	// ErrUnsigned is a trade that is not signed by both parties.
	ErrUnsigned = errors.New("honeypot: trade is not signed by both parties")
	// ErrReceipt is a receipt for another trade, or signed under another key
	// than the one of the trade's first box.
	ErrReceipt = errors.New("honeypot: receipt is not for this trade")
	// ErrOpened is a box a trade gives sealed, though it has been opened.
	ErrOpened = errors.New("honeypot: box was opened, but the trade gives it sealed")
	// ErrLock is a lock put into a trade for another box, revision or party.
	ErrLock = errors.New("honeypot: lock does not match the trade")
)

// Give is one box changing hands in a trade.
type Give struct {
	Box      [32]byte // its box_id
	Revision uint32   // the revision it is given at: the trade fails if the box has moved on
	From     uint8    // 0: Parties[0] gives it to Parties[1]. 1: the other way
	// OpenKey is nil for a box given sealed: the book refuses the trade if it
	// was ever opened. A box that was opened is given with its open key, so the
	// receiver sees what it is before signing.
	OpenKey []byte
	// Reservation is that of the box's lock, which a trade must name to move
	// a locked box. Nil if the trade does not rely on a lock for it.
	Reservation *[32]byte
}

// Signature is a holder's signature on a trade, with its public key. The zero
// value is no signature.
type Signature struct {
	Public []byte
	Sig    []byte
}

func (s Signature) signed() bool { return len(s.Sig) > 0 }

func (s Signature) verify(id HolderID, body []byte) bool {
	return HolderOf(s.Public) == id && verifyIn(holderContext, s.Public, body, s.Sig)
}

// Trade is two holders exchanging boxes, all or nothing (spec "Trading"). Both
// sign it, offline if need be, and the issuer settles it. It names each box by
// id and revision; the boxes travel with it.
type Trade struct {
	NotBefore uint64 // unix seconds: it cannot settle before
	Expires   uint64 // unix seconds: nor from then on
	Parties   [2]HolderID
	// Memo is anything else the parties agreed, such as a payment outside the
	// system. Both sign it, and nothing checks it.
	Memo  string
	Gives []Give // sorted by box id, at least one
	Sigs  [2]Signature
}

// Lot is a box a party puts into a trade, as its holder has it, its open key
// if it was opened, and its lock if it has one for the other party.
type Lot struct {
	Box     Box
	OpenKey []byte
	Lock    *Lock
}

// Terms are what two holders agree to exchange, for NewTrade.
type Terms struct {
	A, B      HolderID
	FromA     []Lot  // what A gives B
	FromB     []Lot  // what B gives A
	NotBefore uint64 // unix seconds
	Expires   uint64 // unix seconds, after NotBefore
	Memo      string
}

// NewTrade writes terms down as a trade, unsigned. Each box must be held by
// the party that gives it, and each open key must be the box's own. It does
// not verify the boxes against the issuer: Assess does.
func NewTrade(terms Terms) (Trade, error) {
	t := Trade{NotBefore: terms.NotBefore, Expires: terms.Expires, Parties: [2]HolderID{terms.A, terms.B}, Memo: terms.Memo}
	for from, lots := range [][]Lot{terms.FromA, terms.FromB} {
		for _, lot := range lots {
			holder, err := holderOf(lot.Box)
			if err != nil {
				return Trade{}, err
			}
			if holder != t.Parties[from] {
				return Trade{}, ErrNotOwner
			}
			if lot.OpenKey != nil {
				if err := lot.Box.VerifyKey(lot.OpenKey); err != nil {
					return Trade{}, err
				}
			}
			g := Give{Box: lot.Box.ID(), Revision: lot.Box.Revision, From: uint8(from), OpenKey: lot.OpenKey}
			if l := lot.Lock; l != nil {
				if l.Box != g.Box || l.Revision != g.Revision || l.Holder != t.Parties[from] || l.Counterparty != t.Parties[1-from] {
					return Trade{}, ErrLock
				}
				r := l.Reservation
				g.Reservation = &r
			}
			t.Gives = append(t.Gives, g)
		}
	}
	slices.SortFunc(t.Gives, func(x, y Give) int { return bytes.Compare(x.Box[:], y.Box[:]) })
	if err := t.checkForm(); err != nil {
		return Trade{}, err
	}
	return t, nil
}

// checkForm is the rules that give a trade one byte form, whoever signed it.
func (t Trade) checkForm() error {
	if t.NotBefore >= t.Expires || t.Expires > MaxTime || t.Parties[0] == t.Parties[1] ||
		len(t.Memo) > math.MaxUint16 || !utf8.ValidString(t.Memo) || len(t.Gives) == 0 || len(t.Gives) > math.MaxUint8 {
		return ErrTrade
	}
	for i, g := range t.Gives {
		if g.From > 1 || (g.OpenKey != nil && len(g.OpenKey) != KeySize) || (i > 0 && bytes.Compare(g.Box[:], t.Gives[i-1].Box[:]) <= 0) {
			return ErrTrade
		}
	}
	return nil
}

// body is what both parties sign.
func (t Trade) body() []byte {
	out := appendU64([]byte(TagTrade), t.NotBefore)
	out = appendU64(out, t.Expires)
	out = append(append(out, t.Parties[0][:]...), t.Parties[1][:]...)
	out = append(appendU16(out, uint16(len(t.Memo))), t.Memo...)
	out = append(out, byte(len(t.Gives)))
	for _, g := range t.Gives {
		out = appendU32(append(out, g.Box[:]...), g.Revision)
		out = append(appendFlag(append(out, g.From), g.OpenKey != nil), g.OpenKey...)
		out = appendFlag(out, g.Reservation != nil)
		if g.Reservation != nil {
			out = append(out, g.Reservation[:]...)
		}
	}
	return out
}

// Reservations are those the trade names, which a device spends by signing it
// (spec "The device").
func (t Trade) Reservations() [][32]byte {
	var out [][32]byte
	for _, g := range t.Gives {
		if g.Reservation != nil {
			out = append(out, *g.Reservation)
		}
	}
	return out
}

// ID identifies a trade: the hash of what both sign. Signatures leave it as it
// is, so every copy of a trade has one id, signed or not.
func (t Trade) ID() [32]byte { return sha256.Sum256(t.body()) }

// Encode is the trade as it travels: what both sign, then the signature of
// each party, or a zero byte where there is none yet.
func (t Trade) Encode() []byte {
	out := t.body()
	for _, s := range t.Sigs {
		out = appendFlag(out, s.signed())
		if s.signed() {
			out = append(append(out, s.Public...), s.Sig...)
		}
	}
	return out
}

// DecodeTrade decodes one trade and checks its form. It does not verify the
// signatures: Assess does.
func DecodeTrade(raw []byte) (Trade, error) {
	r := &reader{b: raw}
	r.tag(TagTrade)
	t := Trade{NotBefore: r.u64(), Expires: r.u64(), Parties: [2]HolderID{r.array32(), r.array32()}}
	t.Memo = string(r.take(int(r.u16())))
	n := int(r.u8())
	for range n {
		g := Give{Box: r.array32(), Revision: r.u32(), From: r.u8()}
		if r.flag() {
			g.OpenKey = r.take(KeySize)
		}
		if r.flag() {
			res := r.array32()
			g.Reservation = &res
		}
		t.Gives = append(t.Gives, g)
	}
	for i := range t.Sigs {
		if r.flag() {
			t.Sigs[i] = Signature{Public: r.take(PublicKeySize), Sig: r.take(SigSize)}
		}
	}
	if r.err == nil && len(r.b) != 0 {
		r.err = ErrTrailing
	}
	if r.err != nil {
		return Trade{}, r.err
	}
	if err := t.checkForm(); err != nil {
		return Trade{}, err
	}
	return t, nil
}

// check is everything about a trade that needs no book: its form, every
// signature it has, and that the boxes are the ones it gives, at its
// revisions, genuine, held by the party that gives them, with their own open
// keys. It returns the boxes in the order of the gives.
func (t Trade) check(keys map[uint8][]byte, boxes []Box) ([]Box, error) {
	if err := t.checkForm(); err != nil {
		return nil, err
	}
	body := t.body()
	for i, s := range t.Sigs {
		if s.signed() && !s.verify(t.Parties[i], body) {
			return nil, ErrSignature
		}
	}
	if len(boxes) != len(t.Gives) {
		return nil, ErrMismatch
	}
	byID := make(map[[32]byte]Box, len(boxes))
	for _, b := range boxes {
		byID[b.ID()] = b
	}
	given := make([]Box, len(t.Gives))
	for i, g := range t.Gives {
		b, ok := byID[g.Box]
		if !ok || b.Revision != g.Revision {
			return nil, ErrMismatch
		}
		if err := b.Verify(keys); err != nil {
			return nil, err
		}
		holder, err := holderOf(b)
		if err != nil {
			return nil, err
		}
		if holder != t.Parties[g.From] {
			return nil, ErrNotOwner
		}
		if g.OpenKey != nil {
			if err := b.VerifyKey(g.OpenKey); err != nil {
				return nil, err
			}
		}
		given[i] = b
	}
	return given, nil
}

// Status is how far a trade has come, as far as a party can tell from what it
// holds, with no issuer to ask (spec "Status").
type Status uint8

const (
	// StatusDraft: nobody has signed it yet.
	StatusDraft Status = iota
	// StatusOffered: one party signed it, and is bound by it until it expires.
	// The other has not signed, as far as this copy shows.
	StatusOffered
	// StatusAccepted: both signed it, but it is not locked, or its window has
	// not begun. It is not final: a box can still move first, and then the
	// trade fails. Hand nothing over outside the system on the strength of it.
	StatusAccepted
	// StatusLocked: both signed it, its window is open, and every box in it is
	// locked for its receiver under a reservation this device holds. It
	// settles if it reaches the issuer before Deadline.
	StatusLocked
	// StatusSettled: the issuer's receipt says it settled. Final.
	StatusSettled
	// StatusExpired: its window is over and this copy has no receipt. It
	// either settled in time, or it never will: only the issuer can tell which.
	StatusExpired
)

var statusNames = [...]string{"draft", "offered", "accepted", "locked", "settled", "expired"}

func (s Status) String() string {
	if int(s) >= len(statusNames) {
		return "unknown"
	}
	return statusNames[s]
}

// Holding is what a device holds about a trade, for Assess.
type Holding struct {
	Boxes   []Box    // the boxes the trade gives, as they were given
	Locks   []Lock   // locks of those boxes
	Receipt *Receipt // the issuer's receipt, once there is one
	// Reservations are those in the device's store that this trade may spend:
	// made by the device, or of a lock it took, and spent on no other trade
	// (spec "The device"). A lock counts only under one of them, so a device
	// that lost its store sees nothing as locked.
	Reservations [][32]byte
}

// Assessment is what a party can know about a trade offline.
type Assessment struct {
	Status Status
	// Deadline is when it stops being able to settle, by the issuer's clock: the
	// first of its locks to expire for StatusLocked, and Expires otherwise.
	Deadline uint64
	// Unlocked are the boxes with no lock that counts, for StatusAccepted.
	Unlocked [][32]byte
}

// Assess says how far a trade has come, from what a device holds. now is the
// device's clock, in unix seconds. An error means the trade cannot settle as
// it is: do not sign it, and hand nothing over for it.
func (t Trade) Assess(keys map[uint8][]byte, h Holding, now uint64) (Assessment, error) {
	given, err := t.check(keys, h.Boxes)
	if err != nil {
		return Assessment{}, err
	}
	if r := h.Receipt; r != nil {
		if r.Trade != t.ID() || r.KeyID != given[0].KeyID {
			return Assessment{}, ErrReceipt
		}
		if err := r.Verify(keys); err != nil {
			return Assessment{}, err
		}
		return Assessment{Status: StatusSettled, Deadline: t.Expires}, nil
	}
	// Locks count before anyone signs: one can show that a box was opened.
	deadline := t.Expires
	var unlocked [][32]byte
	for i, g := range t.Gives {
		until, err := lockedUntil(keys, h, t, g, given[i], now)
		if err != nil {
			return Assessment{}, err
		}
		if until == 0 {
			unlocked = append(unlocked, g.Box)
		} else {
			deadline = min(deadline, until)
		}
	}
	a, b := t.Sigs[0].signed(), t.Sigs[1].signed()
	switch {
	case now >= t.Expires:
		return Assessment{Status: StatusExpired, Deadline: t.Expires}, nil
	case !a && !b:
		return Assessment{Status: StatusDraft, Deadline: t.Expires}, nil
	case !a || !b:
		return Assessment{Status: StatusOffered, Deadline: t.Expires}, nil
	case len(unlocked) > 0 || now < t.NotBefore:
		return Assessment{Status: StatusAccepted, Deadline: t.Expires, Unlocked: unlocked}, nil
	}
	return Assessment{Status: StatusLocked, Deadline: deadline}, nil
}

// lockedUntil is how long a give is locked for its receiver, by a lock the
// issuer signed under the reservation the trade names for it, which the
// device holds: 0 if it is not. A genuine lock that shows a box given sealed
// was opened means the trade can never settle.
func lockedUntil(keys map[uint8][]byte, h Holding, t Trade, g Give, b Box, now uint64) (uint64, error) {
	var until uint64
	for _, l := range h.Locks {
		if l.Box != g.Box || l.KeyID != b.KeyID || l.Verify(keys) != nil {
			continue
		}
		if l.Opened && g.OpenKey == nil {
			return 0, ErrOpened
		}
		if g.Reservation != nil && l.Reservation == *g.Reservation && slices.Contains(h.Reservations, l.Reservation) &&
			l.Revision == g.Revision && l.Holder == t.Parties[g.From] && l.Counterparty == t.Parties[1-g.From] && now < l.Expires {
			until = max(until, l.Expires)
		}
	}
	return until, nil
}

// Equivocates is the proof that a holder tried to trade one box twice: it
// signed both trades, each giving the same box at the same revision, to two
// different counterparties, in windows that overlap. It returns that holder.
// Anyone can check it, with nothing but the two trades. Trades of one box with
// the same counterparty are no proof: that counterparty signed both too.
func Equivocates(x, y Trade) (HolderID, bool) {
	if x.checkForm() != nil || y.checkForm() != nil || x.NotBefore >= y.Expires || y.NotBefore >= x.Expires {
		return HolderID{}, false
	}
	for _, gx := range x.Gives {
		for _, gy := range y.Gives {
			holder := x.Parties[gx.From]
			if gx.Box != gy.Box || gx.Revision != gy.Revision || holder != y.Parties[gy.From] || x.Parties[1-gx.From] == y.Parties[1-gy.From] {
				continue
			}
			if x.Sigs[gx.From].verify(holder, x.body()) && y.Sigs[gy.From].verify(holder, y.body()) {
				return holder, true
			}
		}
	}
	return HolderID{}, false
}
