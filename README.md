<p align="center">
  <img src="assets/logo.png" alt="Honeypot" width="300">
</p>

# Honeypot

**The Honeypot protocol**: post-quantum safe lootboxes whose contents are fixed at
creation and readable only with a key.

A **blueprint** publishes which items a box can hold and how likely each one is, as
exact whole-number odds, with an optional cap per item. An issuer draws an item and
seals it into a box. Anyone can verify that the box is genuine against the issuer's
public key, and read its public properties, such as who it belongs to. Only the
issuer can change those. Nobody can read the contents or test a guess of what is
inside. One key opens the box, and that key is not stored anywhere: the issuer derives
it from its main key and the box whenever it is needed. A player who takes part in the
draw can prove afterwards that the issuer did not choose the item.

| Step | Who | Needs |
|---|---|---|
| publish a blueprint | issuer | nothing secret |
| draw a box | issuer, and the player if present | main key, the blueprint, a counter if it has caps |
| seal a box by hand | issuer | main key |
| verify a box, read its properties | anyone | issuer public key |
| rewrite properties | issuer | main key, a ledger |
| derive the open key | issuer | main key, the box |
| check a key against a box | anyone | the box, the open key |
| open a box | anyone | issuer public key, the box, the open key |
| claim a box, once | whoever grants the contents | a ledger, one row per box rewritten or opened |
| make a holder key | player's device | 32 random bytes, kept on the device |
| write, check and sign a trade | each holder, offline | its holder key, the boxes, the issuer public key |
| lock a box for a counterparty | issuer, asked by the holder | main key, a book |
| settle a trade | issuer | main key, a book: the ledger, with locks and trades |

A key opens exactly one box. It cannot be made to work only once, since nobody
can stop a second decryption, so the single claim is enforced by the ledger. The
same goes for properties: an old signed copy of a box stays valid forever, so
whether a property is still the latest takes the ledger too. What a box holds, how
it looks and what opening it grants is up to each application, in its **series
profile**.

**Ownership and trading.** A box can belong to a **holder**, a key that lives on the
player's device. Two holders **trade** boxes all or nothing: both sign the trade,
offline if need be, and the issuer settles it once either of them is online. Two
signatures alone are only `accepted`, never final, because offline nothing can stop
the giver from selling the same box to someone else first; if they do within the
trade's window, the two signed trades are proof. A **lock**, taken online in advance
under a reservation the counterparty's device made, holds each box for that one
counterparty and one trade, so a trade signed offline is `locked`: it settles if it
reaches the issuer before the deadline, whatever the giver does. Only the issuer's
receipt makes it `settled`.

| Status | The device holds | Can it still fail? | Hand over money outside the app? |
|---|---|---|---|
| `offered` | one signature | yes | no |
| `accepted` | both signatures | **yes**: a box can move first | **no** |
| `locked` | both signatures, and a lock for every box | only if it misses the deadline | yes, if it gets online in time |
| `settled` | the issuer's receipt | no | yes |

Post-quantum: boxes are signed with ML-DSA-65 (FIPS 204), and everything else is
symmetric (HMAC-SHA-256, AES-256-GCM). A box holds no public-key encryption, so
recording boxes today does not help anyone read them later. A box is about 3.4 KB.

Status: **draft, not audited**. The specification is still moving. Go and Dart
implement all of it, trading included; the vectors pin the bytes for other languages. Not designed yet: proof of
a whole batch to the public (see "Planned").

## Install

| Language | Package |
|---|---|
| Go 1.27 or later | `go get github.com/PawnTown/honeypot/go@latest` |
| Dart 3.10 or later, Flutter | `honeypot: {git: {url: https://github.com/PawnTown/honeypot, path: dart}}` in `pubspec.yaml` |

Go has no dependencies: ML-DSA comes from `crypto/mldsa` in the standard library.
Dart is pure Dart, with ML-DSA from `pqcrypto` (see [`dart/`](dart)).

```go
issuer, _ := honeypot.NewIssuer(1, mainKey)

// The odds: 90 %, 9.9 %, 0.1 %, exactly. A cap is optional, here 10 legendary swords.
blueprint, _ := honeypot.NewBlueprint("acme/season-1/gold", nil, []honeypot.Item{
	{ID: "wooden sword", Weight: 900},
	{ID: "silver shield", Weight: 99},
	{ID: "legendary sword", Weight: 1, Cap: 10},
})
props := map[string]string{honeypot.PropUser: "alice"}

// A draw in one call, with no player present. The issuer is trusted here.
// caps counts capped items. It can be nil for a blueprint with no caps.
box, _ := issuer.Mint(rand.Reader, caps, blueprint, props)

// A draw the issuer cannot steer: each side commits before seeing the other's part.
keys := map[uint8][]byte{1: issuer.Public()}
request, _ := honeypot.NewDrawRequest(rand.Reader)                              // player
ticket, _ := issuer.Ticket(rand.Reader, caps, blueprint, request.Commit, props) // issuer
err := ticket.Verify(keys, blueprint, request.Commit)                           // player
odds := ticket.Available(blueprint)                                             // player
box, _ = issuer.Redeem(caps, ticket, blueprint, request.Input)                  // issuer
err = box.VerifyTicket(keys, ticket)                                            // player

// Anyone: genuine, belongs to alice, contents unknown.
err = box.Verify(keys)
owner := box.Props[honeypot.PropUser]

// Only the main key can rewrite. Same id, same contents, same open key.
box, err = issuer.Rewrite(ledger, box, map[string]string{honeypot.PropUser: "bob"})

// Later: the key is derived, one claim per box, old revisions refused.
openKey, err := issuer.Release(ledger, box, "bob")

// The item and its serial, recomputed from the key and the input under the odds.
drawn, err := box.OpenItem(keys, blueprint, openKey)
```

Trading, with boxes whose `holder` property is the id of a key on each device:

```go
alice, _ := honeypot.NewHolder(aliceSecret) // on alice's phone; bob has his own
// Online, the day before, if they will be offline: bob's device makes a reservation
// (32 random bytes it keeps) and sends it to alice, whose sword is locked under it.
swordLock, _ := issuer.Lock(book, sword, alice.ID(), bob.ID(), bobReservation, midnight)

// At the table, offline: write the trade down, check it, sign it.
trade, _ := honeypot.NewTrade(honeypot.Terms{
	A: alice.ID(), B: bob.ID(),
	FromA:     []honeypot.Lot{{Box: sword, Lock: &swordLock}},
	FromB:     []honeypot.Lot{{Box: shield, OpenKey: shieldKey, Lock: &shieldLock}}, // opened: shown with its key
	NotBefore: now, Expires: midnight, Memo: "bob also pays 5 EUR",
})
trade, _ = alice.Sign(trade)
// Bob's device, before it signs: the reservations it may still spend on this trade.
held := honeypot.Holding{Boxes: boxes, Locks: locks, Reservations: spendable}
a, err := trade.Assess(keys, held, now) // a.Status: offered
trade, _ = bob.Sign(trade)              // after saving its reservations as spent on this trade
a, err = trade.Assess(keys, held, now)  // a.Status: locked, until a.Deadline

// Either of them, once online. Retrying is safe; a double sale fails as a *Conflict.
done, err := honeypot.Settle(book, trade, boxes, issuer) // done.Receipt, done.Boxes
```

The rules a device follows for itself, such as one trade per reservation, are in
the spec, "The device".

Read the docs and open a box yourself: **[pawntown.github.io/honeypot](https://pawntown.github.io/honeypot/)**, with a
[live demo](https://pawntown.github.io/honeypot/demo.html) that runs the real protocol in your browser, every payload
byte by byte, and an attack gallery.

## Layout

| Path | What |
|---|---|
| [`spec/HONEYPOT.md`](spec/HONEYPOT.md) | the protocol |
| [`vectors/`](vectors) | conformance test vectors every implementation must pass |
| [`go/`](go) | Go implementation (`github.com/PawnTown/honeypot/go`), 100 % test coverage |
| [`dart/`](dart) | Dart implementation, for Flutter and the VM, 100 % test coverage |
| [`site/`](site) | the docs site and demo (`node site/build.mjs --serve`), published to GitHub Pages |

## Docs site

```bash
node site/build.mjs --serve              # http://localhost:4321/
node --test site/test/vectors.test.mjs   # the demo's JavaScript against the vectors
```

Plain HTML from `site/pages/*.mjs`, with no build dependencies. The byte pictures are
drawn from `vectors/core.json`, so they always match the libraries. A push to `main`
publishes it (`.github/workflows/pages.yml`). The demo signs with `@noble/post-quantum`,
vendored in `site/assets/vendor/`.

## Go

```bash
cd go
go test -cover ./...
go test . -update     # regenerate the vectors
```

## Dart

```bash
cd dart
dart test
tool/coverage.sh      # fails below 100 % lines, branches, functions
```

## Planned

- a series manifest: proof of a whole batch to everyone
- trades among three or more holders
- `js/`
- `rust/`

## License

MIT, see [LICENSE](LICENSE). `site/assets/vendor/noble.js` bundles `@noble/post-quantum` and
`@noble/hashes` by Paul Miller (MIT).
