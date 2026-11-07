package honeypot

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"unicode/utf8"
)

// PropHolder is the property that gives a box to a holder key (spec "Holders"):
// only that key can trade the box, and Release gives the open key to that
// holder only. A box that can be traded has it, and no userId.
const PropHolder = "holder"

// Derivation and hash tags (spec "Naming").
const (
	tagHolderSign = "HPHSGN01"
	tagHolderID   = "HPHLD001"
)

// TagProof starts what a holder signs to prove its key belongs to an account
// (spec "Holders"), and is the ML-DSA context of that signature.
const TagProof = "HPPRF001"

var (
	// ErrHolder is a box that cannot be traded: it has no holder, a holder that
	// is not 64 lowercase hex digits, or a userId as well.
	ErrHolder = errors.New("honeypot: box has no holder, or also a userId")
	// ErrNotParty is a holder signing a trade it is not a party to.
	ErrNotParty = errors.New("honeypot: holder is not a party to this trade")
)

// holderContext is the ML-DSA context of every holder signature, so a holder key
// used for anything else, against the rules, still cannot be made to sign a trade.
var holderContext = &mldsa.Options{Context: TagTrade}

// proofContext keeps a proof apart from a trade by its context as well as by
// its tag.
var proofContext = &mldsa.Options{Context: TagProof}

// HolderID names a holder: the hash of its public key. The holder property
// holds it as lowercase hex.
type HolderID [32]byte

// String is the id as the holder property holds it: 64 lowercase hex digits.
func (id HolderID) String() string { return hex.EncodeToString(id[:]) }

// HolderOf is the id of a holder public key.
func HolderOf(public []byte) HolderID {
	return sha256.Sum256(append([]byte(tagHolderID), public...))
}

// Holder is a key that holds boxes and signs trades for them (spec "Holders").
// It lives on the player's device, and the issuer never sees its secret.
type Holder struct {
	sign *mldsa.PrivateKey
}

// NewHolder makes a holder from a secret of 32 bytes from a CSPRNG, kept on
// the device. The same secret always gives the same holder.
func NewHolder(secret []byte) (*Holder, error) {
	if len(secret) != KeySize {
		return nil, ErrKeySize
	}
	sign, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), kdf(secret, tagHolderSign)) // 32 bytes cannot fail
	return &Holder{sign: sign}, nil
}

// Public is the holder's public key, which travels with its signatures.
func (h *Holder) Public() []byte { return h.sign.PublicKey().Bytes() }

// ID is the holder's id, for the holder property of its boxes.
func (h *Holder) ID() HolderID { return HolderOf(h.Public()) }

// Sign adds the holder's signature to a trade it is a party to. A signature is
// a binding offer until the trade expires. It checks nothing but the form:
// follow the rules of spec "The device" first, with Assess.
func (h *Holder) Sign(t Trade) (Trade, error) {
	if err := t.checkForm(); err != nil {
		return Trade{}, err
	}
	i := slices.Index(t.Parties[:], h.ID())
	if i < 0 {
		return Trade{}, ErrNotParty
	}
	sig, _ := h.sign.SignDeterministic(t.body(), holderContext) // a short context cannot fail
	t.Sigs[i] = Signature{Public: h.Public(), Sig: sig}
	return t, nil
}

// proofOf is what a holder signs to prove its key belongs to an account.
func proofOf(id HolderID, account string) ([]byte, error) {
	if len(account) > math.MaxUint8 || !utf8.ValidString(account) {
		return nil, ErrTrade
	}
	out := append(append([]byte(TagProof), id[:]...), byte(len(account)))
	return append(out, account...), nil
}

// Prove signs, with the holder key, that it belongs to account: what an issuer
// asks for before it registers the key, so that nobody registers a key that
// is not theirs. account is at most 255 bytes of UTF-8.
func (h *Holder) Prove(account string) ([]byte, error) {
	msg, err := proofOf(h.ID(), account)
	if err != nil {
		return nil, err
	}
	sig, _ := h.sign.SignDeterministic(msg, proofContext) // a short context cannot fail
	return sig, nil
}

// VerifyProof checks a holder's proof that its public key belongs to account.
func VerifyProof(public []byte, account string, sig []byte) bool {
	msg, err := proofOf(HolderOf(public), account)
	return err == nil && verifyIn(proofContext, public, msg, sig)
}

// holderOf is the holder a box belongs to.
func holderOf(b Box) (HolderID, error) {
	text, ok := b.Props[PropHolder]
	_, user := b.Props[PropUser]
	raw, err := hex.DecodeString(text)
	if !ok || user || err != nil || len(raw) != len(HolderID{}) || hex.EncodeToString(raw) != text {
		return HolderID{}, ErrHolder
	}
	return HolderID(raw), nil
}
