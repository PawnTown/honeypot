package honeypot

import (
	"errors"
	"maps"
)

// Tags of the issuer's trade documents (spec "Naming").
const (
	TagLock    = "HPLCK001"
	TagReceipt = "HPRCT001"
)

var (
	// ErrLocked is a box under a lock: only a trade with the counterparty it is
	// locked for can move it until the lock expires, and nothing can open or
	// rewrite it.
	ErrLocked = errors.New("honeypot: box is locked for a trade")
	// ErrEarly is a trade before its window.
	ErrEarly = errors.New("honeypot: trade cannot settle yet")
	// ErrExpired is a trade after its window, or a lock that would end before
	// it starts.
	ErrExpired = errors.New("honeypot: past the end of its window")
	// ErrSpent is a trade with a box that moved on first: see Conflict.
	ErrSpent = errors.New("honeypot: a box in this trade has moved on")
	// ErrEquivocation is ErrSpent where a box moved in a trade that its holder
	// signed while bound by this one: see Equivocates.
	ErrEquivocation = errors.New("honeypot: the holder traded this box to someone else")
)

// Lock is the issuer's promise that a box goes to one counterparty, in one
// trade, or to nobody until it expires (spec "Locks"). It also states, from
// the book, that the box is at this revision with this holder, and whether it
// was opened.
type Lock struct {
	KeyID        uint8
	Box          [32]byte
	Revision     uint32
	Holder       HolderID
	Counterparty HolderID
	// Reservation is 32 random bytes from the counterparty's device. Until the
	// lock expires, only a trade that names it moves the box, and a device
	// signs one trade per reservation.
	Reservation [32]byte
	Expires     uint64 // unix seconds, by the issuer's clock
	Opened      bool   // the box had been claimed when it was locked
	Sig         []byte
}

func (l Lock) signed() []byte {
	out := append(append([]byte(TagLock), l.KeyID), l.Box[:]...)
	out = append(appendU32(out, l.Revision), l.Holder[:]...)
	out = append(append(out, l.Counterparty[:]...), l.Reservation[:]...)
	return appendFlag(appendU64(out, l.Expires), l.Opened)
}

// Encode is the lock as it travels.
func (l Lock) Encode() []byte { return append(l.signed(), l.Sig...) }

// DecodeLock decodes one lock.
func DecodeLock(raw []byte) (Lock, error) {
	r := &reader{b: raw}
	r.tag(TagLock)
	l := Lock{KeyID: r.u8(), Box: r.array32(), Revision: r.u32(), Holder: r.array32(), Counterparty: r.array32(), Reservation: r.array32(), Expires: r.u64(), Opened: r.flag()}
	l.Sig = r.take(SigSize)
	if r.err == nil && len(r.b) != 0 {
		r.err = ErrTrailing
	}
	if r.err == nil && (l.Expires > MaxTime || l.Holder == l.Counterparty) {
		r.err = ErrTrade
	}
	if r.err != nil {
		return Lock{}, r.err
	}
	return l, nil
}

// Verify checks the lock against the pinned public keys of the issuer.
func (l Lock) Verify(keys map[uint8][]byte) error {
	return verifyFrom(keys, l.KeyID, l.signed(), l.Sig)
}

// Receipt is the issuer's word that a trade settled, and when (spec
// "Settling"). It is signed under the key of the trade's first box.
type Receipt struct {
	KeyID     uint8
	Trade     [32]byte
	SettledAt uint64 // unix seconds, by the issuer's clock
	Sig       []byte
}

func (r Receipt) signed() []byte {
	return appendU64(append(append([]byte(TagReceipt), r.KeyID), r.Trade[:]...), r.SettledAt)
}

// Encode is the receipt as it travels.
func (r Receipt) Encode() []byte { return append(r.signed(), r.Sig...) }

// DecodeReceipt decodes one receipt.
func DecodeReceipt(raw []byte) (Receipt, error) {
	r := &reader{b: raw}
	r.tag(TagReceipt)
	rc := Receipt{KeyID: r.u8(), Trade: r.array32(), SettledAt: r.u64()}
	rc.Sig = r.take(SigSize)
	if r.err == nil && len(r.b) != 0 {
		r.err = ErrTrailing
	}
	if r.err == nil && rc.SettledAt > MaxTime {
		r.err = ErrTrade
	}
	if r.err != nil {
		return Receipt{}, r.err
	}
	return rc, nil
}

// Verify checks the receipt against the pinned public keys of the issuer.
// Assess also checks that it belongs to the trade.
func (r Receipt) Verify(keys map[uint8][]byte) error {
	return verifyFrom(keys, r.KeyID, r.signed(), r.Sig)
}

// Book is a Ledger that also keeps locks and settles trades (spec "The
// book"). Its clock is the one that counts: it alone decides whether a lock
// or a trade has expired. Claim and Advance refuse a box under a lock with
// ErrLocked, except that Claim still answers with an owner already on record.
// Advance also refuses, with ErrStale, a revision below the one the last trade
// of the box left it at, so that no rewrite from an old copy undoes a trade.
type Book interface {
	Ledger
	// Lock atomically locks a box at revision rev for the holder to, under a
	// reservation, until expires, and returns the expiry on record and whether
	// the box was claimed. Asking again for the same holder and reservation
	// keeps the later expiry. It returns ErrExpired if expires is not after
	// now, ErrStale if a revision above rev is on record, and ErrLocked if
	// another lock has not expired.
	Lock(id [32]byte, rev uint32, to HolderID, reservation [32]byte, expires uint64) (uint64, bool, error)
	// Settle atomically moves every box of a trade on to its next revision,
	// or none, and returns when the trade settled. A trade on record returns
	// the time it settled, whatever else. Otherwise it returns, in this order,
	// ErrEarly or ErrExpired outside the window, a *Conflict listing every box
	// that moved on from its revision, ErrOpened if a box given sealed was
	// claimed, and ErrLocked if a box is under a lock the move does not match,
	// by receiver and reservation: the refusals for good come first.
	Settle(s Settlement) (uint64, error)
}

// Settlement is a trade as the book sees it.
type Settlement struct {
	Trade     [32]byte // the trade's id
	Raw       []byte   // the encoded trade, kept as proof against its holders
	NotBefore uint64
	Expires   uint64
	Moves     []Move // sorted by box id
}

// Move is one box changing hands.
type Move struct {
	Box         [32]byte
	Revision    uint32    // it must still be at this revision
	To          HolderID  // a lock for anyone else refuses it
	Reservation *[32]byte // a lock under any other reservation refuses it
	Sealed      bool      // it must never have been claimed
}

// Moved is a box that moved on before a trade could settle.
type Moved struct {
	Box   [32]byte
	Trade []byte // the settled trade that moved it on, nil if it was not a trade
}

// Conflict is a trade that cannot settle because boxes in it moved on first.
// It is ErrSpent, and ErrEquivocation too if Proof is set: the settled trade
// that, with the refused one, proves a holder signed one box away twice
// (Equivocates).
type Conflict struct {
	Moved []Moved // every box that moved on, in the order of the trade
	Proof []byte
}

func (c *Conflict) Error() string {
	if c.Proof != nil {
		return ErrEquivocation.Error()
	}
	return ErrSpent.Error()
}

// Is makes a Conflict match ErrSpent, and ErrEquivocation if it is one.
func (c *Conflict) Is(target error) bool {
	return target == ErrSpent || (c.Proof != nil && target == ErrEquivocation)
}

// Lock locks a box for a counterparty, under a reservation the counterparty's
// device made, until expires (spec "Locks"): until then only a trade with that
// counterparty that names the reservation moves it, nobody can open it, and
// nobody can rewrite it, so the trade can be relied on offline. holder is who
// the application authenticated, and must hold the box. Asking again returns
// the same lock, or one with a later expiry. It never shortens a lock someone
// may already rely on.
func (is *Issuer) Lock(book Book, b Box, holder, to HolderID, reservation [32]byte, expires uint64) (Lock, error) {
	if err := b.Verify(is.keys()); err != nil {
		return Lock{}, err
	}
	owner, err := holderOf(b)
	if err != nil {
		return Lock{}, err
	}
	if owner != holder {
		return Lock{}, ErrNotOwner
	}
	if to == holder || expires > MaxTime {
		return Lock{}, ErrTrade
	}
	until, opened, err := book.Lock(b.ID(), b.Revision, to, reservation, expires)
	if err != nil {
		return Lock{}, err
	}
	l := Lock{KeyID: is.KeyID, Box: b.ID(), Revision: b.Revision, Holder: holder, Counterparty: to, Reservation: reservation, Expires: until, Opened: opened}
	l.Sig = is.signMsg(l.signed())
	return l, nil
}

// Settled is a trade the issuer settled: its receipt, and every box at its
// next revision with its receiver as holder, in the order of the gives.
type Settled struct {
	Receipt Receipt
	Boxes   []Box
}

// Settle carries out a trade signed by both parties (spec "Settling"): every
// box moves to its receiver at its next revision, or none does. issuers are
// the issuers of the boxes, so one trade can mix boxes of several keys, and the
// receipt is signed under the key of the trade's first box. The same trade
// settles once, and settling it again returns the same result, so either
// party can submit it, and retry.
func Settle(book Book, t Trade, boxes []Box, issuers ...*Issuer) (Settled, error) {
	by := map[uint8]*Issuer{}
	keys := map[uint8][]byte{}
	for _, is := range issuers {
		by[is.KeyID], keys[is.KeyID] = is, is.Public()
	}
	given, err := t.check(keys, boxes)
	if err != nil {
		return Settled{}, err
	}
	if !t.Sigs[0].signed() || !t.Sigs[1].signed() {
		return Settled{}, ErrUnsigned
	}
	s := Settlement{Trade: t.ID(), Raw: t.Encode(), NotBefore: t.NotBefore, Expires: t.Expires}
	for _, g := range t.Gives {
		s.Moves = append(s.Moves, Move{Box: g.Box, Revision: g.Revision, To: t.Parties[1-g.From], Reservation: g.Reservation, Sealed: g.OpenKey == nil})
	}
	at, err := book.Settle(s)
	if c := (*Conflict)(nil); errors.As(err, &c) {
		for _, m := range c.Moved {
			if other, derr := DecodeTrade(m.Trade); derr == nil && c.Proof == nil {
				if _, fraud := Equivocates(other, t); fraud {
					c.Proof = m.Trade
				}
			}
		}
	}
	if err != nil {
		return Settled{}, err
	}
	out := Settled{Receipt: Receipt{KeyID: given[0].KeyID, Trade: s.Trade, SettledAt: at}}
	out.Receipt.Sig = by[given[0].KeyID].signMsg(out.Receipt.signed())
	for i, g := range t.Gives {
		b := given[i]
		b.Revision++
		b.Props = maps.Clone(b.Props)
		b.Props[PropHolder] = t.Parties[1-g.From].String()
		b.Sig = by[b.KeyID].signBox(b)
		out.Boxes = append(out.Boxes, b)
	}
	return out, nil
}
