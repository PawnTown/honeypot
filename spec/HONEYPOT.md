# The Honeypot protocol (draft)

Status: draft, 2026-11-06. Not audited. Implemented in `go/` and `dart/`, pinned
by `vectors/`. Scope: any system that hands out sealed contents, such as game
loot, collectibles, coupons or mystery rewards, and lets players own and trade
them. What a box holds and what opening it grants is up to the application.

## Goal

A box is sealed once and its contents never change. Everyone can see that the
box is genuine and read its public properties, such as who it belongs to. Nobody
can tell or test what is inside, and one key opens it.

The issuer keeps a single secret, the **main key**. Open keys are not stored
anywhere: the issuer derives one from the main key and the box whenever it is
needed, and it comes out the same every time.

A **blueprint** publishes what a box can hold and how likely each item is, with an
optional cap on how many of an item will ever exist. A box drawn from it gets an
item with exactly those odds, and a player who takes part in the draw can prove
afterwards that the issuer did not choose the item.

A box can belong to a **holder**, a key on the player's device, and two holders
can **trade** boxes, all or nothing, signing offline if need be. A trade is
final only once the issuer settles it, and a device always knows how far a
trade has come: signed by both, locked so that it cannot fail, or settled. See
"Trading".

The protocol is post-quantum safe. See "Post-quantum".

```
issuer                                         player, or anyone
  main key
     |
     |  seal(payload, properties)
     v
    box  ----------------------------------->  verify(box, issuer public key)
                                                  genuine, userId readable,
                                                  contents unknown
  rewrite(box, properties)
    box, revision + 1  --------------------->  same id, same contents, new owner
                                                  ... pays, plays, waits ...
         <----------- box, "open it" --------
  claim(box id, revision, owner)   one row, once
  key = derive(main key, box)
         ------------- open key ------------>  verify(box, open key)
                                               open(box, open key) = payload
```

## What a box can prove

| | Box alone | Box and open key |
|---|---|---|
| the issuer sealed it, and it is unchanged | yes | yes |
| the contents were fixed when it was sealed | yes | yes |
| its properties, and that the issuer stated them | yes | yes |
| what the contents are | no | yes |
| whether a guess of the contents is right | no | yes |
| whether two boxes hold the same thing | no | yes |
| this key belongs to this box | | yes |
| this key opens no other box | | yes |
| these properties are still the latest | no | no: the ledger does, see "Old revisions" |
| who holds it, so who alone can trade it | yes | yes |
| that a trade of it will go through | no | no: a lock does until it expires, a receipt for good, see "Trading" |
| the box was opened only once | no | no: the ledger does, see "One time" |
| when it was sealed | no | no: signatures say what, never when |
| the item follows from the published odds | no | yes, for a drawn box |
| the issuer did not choose the item | no | yes, for the player who took part in the draw |

The last row matters. A sealed box stops the issuer changing what is inside. Only a
draw with the player taking part stops the issuer choosing it to begin with. See
"Drawing".

## Keys

One function derives everything:

```
KDF(key, tag, data...) = HMAC-SHA-256(key, tag | data...)
```

The **main key** is 32 bytes from a CSPRNG. It is not a passphrase: `KDF` adds no
stretching. It splits into two independent keys:

```
sign_seed = KDF(main, "HPSIGN01")    ML-DSA-65 seed (FIPS 204), signs boxes
open_root = KDF(main, "HPROOT01")    derives open keys
```

The ML-DSA-65 public key, 1952 bytes, is what verifiers pin, under a one-byte
`key_id`. Apps pin the keys they accept (rotation: ship the next key before using
it).

| Who | Holds | Can |
|---|---|---|
| issuer | main key | seal boxes, rewrite properties, derive any open key, lock and settle trades |
| player's device | a holder key, see "Holders" | sign trades of the boxes it holds |
| player, game, anyone | public key | verify a box, read its properties, check a key, open with a key, check a trade |

Rotate the main key per season or per series. Whoever has a main key can read
every box sealed under it, seal new ones and rewrite any property, so its reach
should stay small.

## Sealing a box

```
input:  key_id, series, meta, properties, size, payload,
        entropy [32] from a CSPRNG

plain      = u16(len(payload)) | payload | zeros, exactly `size` bytes
prefix     = "HPBOX001" | key_id u8 | series (u8 length + bytes)
             | meta (u16 length + bytes) | 0x00
nonce      = KDF(open_root, "HPNONC01", entropy, prefix, plain), first 16 bytes
header     = prefix | nonce
key_input  = SHA-256(header)

open_key   = KDF(open_root, "HPKEY001", key_input)
enc_key    = KDF(open_key, "HPENC001")
key_commit = KDF(open_key, "HPCOMT01")
ct         = AES-256-GCM(enc_key, nonce = 12 zero bytes, aad = key_input, plain)

sealed     = header | key_commit | ct (u16 length + bytes)
box_id     = SHA-256(sealed)

signed     = sealed | revision u32 | properties      revision starts at 0
sig        = ML-DSA-65(sign_seed, signed)
box        = signed | sig
```

The `0x00` says the box was sealed by hand. A drawn box differs in three places,
see "Drawing". Integers are big-endian. A box is 3393 bytes plus series, meta and
size, a drawn box 98 more plus 2 per sold out item, and each property adds 3 bytes
plus its name and value.

`sig` is ML-DSA.Sign of FIPS 204 with an empty context, in its deterministic
variant, so one box at one revision has one signature and the vectors reproduce.
A hedged signature verifies the same way; an issuer on hardware exposed to fault
attacks should prefer it.

| Field | Public meaning |
|---|---|
| `key_id` | which main key sealed it |
| `series` | namespace and kind of box, `acme/season-1/gold`, at most 255 bytes |
| `meta` | anything else public that must never change: name, tier. Opaque, at most 65535 bytes |
| `nonce` | makes the box unique, looks random |
| `key_commit` | pins the one open key |
| `ct` | the contents |
| `revision`, `properties` | see "Properties" |

Why each part is the way it is:

- **The key comes from the header, not the whole box.** The ciphertext needs the
  key, so the key cannot depend on the ciphertext. The header holds every fixed
  field that exists before encryption, so changing any of them gives another key.
- **`box_id` covers the ciphertext.** The id names the contents as well as the
  box, so a holder who keeps 32 bytes can tell that the contents never changed,
  through any number of rewrites.
- **`size` is fixed per series.** A ciphertext is as long as its plaintext. If a
  legendary item took more bytes than a common one, the size of the box would
  tell. Every box in a series uses the same `size`, large enough for its largest
  payload. A payload that does not fit is an error. `size` is at most 65519.
- **The nonce depends on the payload.** One open key must never encrypt two
  plaintexts, because AES-GCM with one key and one nonce fails badly. With the
  plaintext in the nonce, an RNG that repeats itself can at worst produce the
  same box twice. It also makes sealing deterministic for the test vectors.
- **The AEAD nonce can be zero** because an open key encrypts exactly one thing.
- **`key_commit` is required.** AES-GCM alone does not commit to its key: someone
  who picks the keys can make one ciphertext that decrypts under two of them, to
  two different payloads. The signed commitment rules that out, which is what
  makes the contents fixed. `KDF` with a 32-byte key cannot collide without a
  SHA-256 collision, and open keys must be exactly 32 bytes.

A box has one byte form: the lengths have one encoding, properties have one
order, and decoding rejects trailing bytes and any other tag.

## Blueprints

A blueprint is the public list of what a box can hold and how likely each item is.

```
blueprint    = "HPBLP001" | series (u8 length + bytes) | meta (u16 length + bytes)
               | count u16 | item...
item         = id (u8 length + UTF-8) | weight u32 | cap u32     cap 0: no limit
blueprint_id = SHA-256(blueprint)
```

| Item | Weight | Chance | Cap |
|---|---|---|---|
| `legendary sword` | 1 | 1 / 1000 = 0.1 % | 10 |
| `silver shield` | 99 | 99 / 1000 = 9.9 % | none |
| `wooden sword` | 900 | 900 / 1000 = 90 % | none |

- **Odds are whole numbers.** The chance of an item is exactly `weight / total`.
  There is no floating point, so nothing rounds and every language gets the same
  result.
- **Items are sorted by the bytes of their id,** with no duplicates and no empty
  ids, 1 to 65535 of them. Decoding rejects anything else, so a blueprint has one
  byte form and one id.
- **A weight is at least 1.** An item that can never come up cannot be listed, so a
  blueprint cannot advertise a prize that does not exist.
- **The id is the hash.** A blueprint has no signature of its own: the signed ticket
  and box name its `blueprint_id`, and any bytes that hash to it are the real thing.
  Other odds are another id. Publish the ids in use, so players can tell that
  everyone gets the same odds.

A box drawn from a blueprint takes its `series` and `meta`. Its payload is
`serial u64 | item id`, padded to `10 + longest id`, so all its boxes are the same
size. The serial is 0 unless the blueprint has caps. Item ids are public, so anything
secret per box, such as a coupon code, stays with the
application and is handed out when the claim goes through. Boxes sealed by hand are
still possible, but they do not prove any odds.

## Drawing

### The pick

The item follows from the open key and an `input`, with nothing else involved:

```
items  = the blueprint's items, without those the draw lists as sold out
total  = sum of their weights
reject = 2^64 mod total
for j = 0, 1, ...:
  x = first 8 bytes, big-endian, of
      KDF(open_key, "HPROLL01", blueprint_id, input, u32(j))
  if x >= reject: r = x mod total, stop
item = the item at r: walk items in order, subtract each weight
       from r until r is below the next weight
```

`x mod total` alone would be biased, because 2^64 does not divide evenly by `total`.
Dropping the lowest `2^64 mod total` values leaves a range that does, so `r` is
exactly uniform. No blueprint rejects more than 1 draw in 65536.

### Who chooses: nobody

If only the issuer supplies randomness, nobody can tell whether it minted until it
liked the result. So a player who is present adds their own, and each side commits
before it sees the other's part:

```
player                                        issuer
input  = 32 bytes from a CSPRNG
commit = KDF(input, "HPINPT01")
        ------- commit, blueprint id ------->
                                              prefix: ... | 0x01 | blueprint_id | commit | sold_out
                                              nonce  = KDF(open_root, "HPNONC01", entropy, prefix)
                                              open_key, key_commit from them, as in sealing
        <------------- ticket ---------------
ticket checks out
        --------------- input -------------->
                                              commit and ticket check out
                                              item = pick(open_key, input)
                                              box, with input in the signed part
        <-------- box, still closed ---------
box is the one the ticket promised
    ... the usual claim and release ...
item = pick(open_key, input), and it must equal the payload
```

```
ticket = "HPTKT001" | header | key_commit | properties | sig     ML-DSA-65
sealed = header | key_commit | input [32] | ct (u16 length + bytes)
```

`input` goes outside the header, so the open key is fixed before it is known. The
draw is fair if either side is honest:

- **An honest player:** the input is random and hidden when the issuer signs
  `key_commit`, and `key_commit` admits one key. The issuer cannot aim for an item,
  whatever key it picks.
- **An honest issuer:** the player's input is fixed by `commit` before the ticket
  exists, and the open key stays secret until the claim. The player cannot aim for
  an item either, or see it before the claim.

`commit` admits one input, so a ticket gives one box, and asking again returns the
very same box. With no caps, neither side keeps any state. Give out one ticket per
purchase.

The input is public from then on. It reveals nothing without the open key. Testing a
guess of the item still needs the 256-bit key.

### Without a player

`Mint` draws in one call, for boxes with nobody there to take part, such as rewards
from a server. The issuer plays both sides with a fresh input.

| | `Mint` | Ticket and `Redeem` |
|---|---|---|
| odds exact | yes | yes |
| nobody without the main key can predict the item | yes | yes |
| after opening, anyone can recompute the item from the key and the input | yes | yes |
| the issuer cannot choose the item | **no**: it could mint until it likes one | yes |
| works with no player present | yes | no |

Outsiders cannot tell the two apart, because only the player knows the input was
theirs. The proof is for the player in the draw. An issuer and a fake player of its
own can still choose an item, and the public cannot see that.

### What a draw cannot do

- **The issuer can refuse.** It sees the result once it has the input, and could
  decline to fill a box with a rare item. No two-party protocol can prevent that, but
  the refusal is visible: the player holds a signed ticket that was not honoured. The
  rule for clients: after a failure, retry with the same ticket and the same input,
  and never accept a replacement ticket for one that failed. A purchase should be
  refunded and counted if a ticket is not honoured.
- **An input must be fresh.** Once an issuer knows an input, it can pick a nonce that
  suits it. A client makes a new input for every draw.
- **Draws are independent.** A chance of 0.1 % does not mean exactly 1 in 1000 boxes:
  there can be more or fewer. An upper limit is what a cap is for.

## Caps

A cap is optional and set per item: at most this many will ever exist. Most items
need none, and a blueprint with no caps needs no state at all. Caps are part of the
blueprint, so they are public and in its id. To limit a whole run, cap every item.

### How a cap works

```
sold_out = positions of the items at their cap, read when the ticket is made
           u16 count | u16 position..., ascending, signed in the ticket and box
item     = pick(open_key, input), over the items not in sold_out
serial   = Take(blueprint_id, item, cap, SHA-256(header))
payload  = serial u64 | item id
```

- **What is sold out is fixed before the result can be known.** It is signed in the
  ticket before the issuer sees the input, so the player reads the exact odds of this
  draw first (`Ticket.Available`) and can walk away. Whatever is left keeps its weight
  over a smaller total, which is still exact. Only an item with a cap can be listed,
  and something must be left.
- **The issuer never swaps an item.** If a draw lands on an item that sold out after
  the ticket was signed, there is no second try: `Redeem` returns `ErrSoldOut` and the
  ticket is refunded. The item in a box is always exactly what the key and input give,
  caps or no caps. The next ticket must list the item as sold out. A client should
  check that, since otherwise the issuer just refused a win. `Mint` starts a new draw
  by itself.
- **The serial is the proof of the cap.** Every capped item is numbered from 1 to its
  cap, hidden in the payload until opening, and `OpenItem` checks the range. Two boxes
  with one serial of one item, or a serial above the cap, are signed proof of fraud,
  once their holders compare them. This is what `legendary sword #7 of 10` means.
- **Every draw takes a serial, whatever the item.** A blueprint with caps calls `Take`
  once per draw, so a slow response does not reveal a capped item. This costs one row
  per draw, and only for such a blueprint. Items with no cap are numbered too.

```sql
CREATE TABLE honeypot_caps (
  blueprint_id bytea  NOT NULL,
  item         text   NOT NULL,
  cap          bigint NOT NULL,
  taken        bigint NOT NULL,
  PRIMARY KEY (blueprint_id, item)
);
CREATE TABLE honeypot_units (
  blueprint_id bytea  NOT NULL,
  item         text   NOT NULL,
  serial       bigint NOT NULL,
  draw         bytea  NOT NULL,
  PRIMARY KEY (blueprint_id, item, serial),
  UNIQUE (blueprint_id, item, draw)
);

-- SoldOut(blueprint_id)
SELECT item FROM honeypot_caps
WHERE blueprint_id = $1 AND cap > 0 AND taken >= cap;

-- Take(blueprint_id, item, cap, draw): the serial. No row back: sold out.
-- On a unique violation, a retry of this draw won a race: run it again.
WITH prior AS (
  SELECT serial FROM honeypot_units
  WHERE blueprint_id = $1 AND item = $2 AND draw = $4
), bump AS (
  INSERT INTO honeypot_caps (blueprint_id, item, cap, taken)
  SELECT $1, $2, $3, 1 WHERE NOT EXISTS (SELECT 1 FROM prior)
  ON CONFLICT (blueprint_id, item) DO UPDATE
    SET taken = honeypot_caps.taken + 1
    WHERE honeypot_caps.cap = 0 OR honeypot_caps.taken < honeypot_caps.cap
  RETURNING taken
), unit AS (
  INSERT INTO honeypot_units (blueprint_id, item, serial, draw)
  SELECT $1, $2, taken, $4 FROM bump
  RETURNING serial
)
SELECT serial FROM prior UNION ALL SELECT serial FROM unit;
```

### What a cap cannot do

- **"Sold out" is the issuer's word.** It can list an item as sold out early, or draw
  capped items for itself until they run out, and nothing proves otherwise. The list
  is signed and comes before the result, so this cannot target a winning draw, and it
  shows: tickets given out at about the same time should agree.
- **Never publish live counts.** If "4 left" turns into "3 left" just after a draw,
  that player knows what is in their box without a key. Publish only that an item has
  sold out. Even that hints to whoever drew the last one, so publish it with a delay.
- **A unit in a box nobody opens stays taken.** A cap limits how many exist, not how
  many are in use.
- **A cap is an upper limit.** The series can end before it is reached.

## Properties

Properties are public facts about a box: who it belongs to, its level, whether it
was traded. Anyone can read them from the box, with no key and no server, and
verify them with the public key. Only the main key can change them.

```
properties = count u8 | entry...
entry      = name (u8 length + UTF-8) | value (u16 length + UTF-8)
```

Entries are sorted by the bytes of their name, with no duplicates and no empty
names, at most 255 of them. Values are text, so any tool can show them. Decoding
rejects anything else, so properties have one byte form.

The protocol knows two names. **`userId`**: a box that has it goes to that user
only (see "Opening"). **`holder`**: a box that has it belongs to a holder key,
which alone can trade it (see "Holders"). A box with neither goes to whoever
claims it first. All other names are up to the series profile.

| | `series`, `meta` | properties |
|---|---|---|
| readable by anyone, no key needed | yes | yes |
| signed by the issuer | yes | yes |
| can change | never: another value is another box with another key | with the main key: next revision, new signature |
| format | opaque | named text |

Use `meta` for what must never change, even by the issuer, and properties for what
should be able to.

Properties are public, for as long as anyone keeps a copy. Use an opaque `userId`,
not an e-mail address, and put nothing in them that says what the box holds.

### Rewriting

```
rewrite(box, properties):
  verify the box against the issuer's own public key
  revision = ledger.advance(box_id, box.revision)
  sig      = ML-DSA-65(sign_seed, sealed | revision u32 | properties)
```

A rewrite replaces all properties and signs again. `sealed` does not change, so
the box keeps its `box_id`, its open key and its contents. Rewriting cannot change
what is inside: other contents would be another `box_id`.

A rewrite does not take back an open key that was already released.

### Old revisions

**A signature cannot expire.** After a rewrite, the old revision still verifies
forever, and anyone may have kept a copy. `Verify` proves "the issuer stated this
at revision N". It cannot prove that N is the latest, and no check on the box
alone can. If it matters, the check needs newer information:

| Who is checking | How |
|---|---|
| the issuer releasing a key | the ledger refuses a revision below the one on record, built into `Release` |
| anyone holding two copies | the higher revision of the same `box_id` wins (`Supersedes`) |
| a trade | the book settles a box only at the revision on record, see "Settling" |
| a service acting on a property | asks the issuer or the ledger for the current revision of `box_id` |
| an offline device about to trade | a lock: the issuer's word, from the ledger, that the box is current and stays so, see "Locks" |
| an offline device | a profile can add an `expires` property and re-sign regularly, which limits the window but does not close it |

Treat a property read from a box alone as "true at some point". Two signed copies
of one `box_id` at one revision with different properties are portable proof that
the issuer cheated.

## Verifying

Two checks, and neither says what is inside.

**Against the issuer's public key:** `ML-DSA-65.verify(public[key_id], signed, sig)`
with an empty context. It covers everything in the box, including the revision and
the properties.

**Against an open key:** `key_commit == KDF(open_key, "HPCOMT01")`, in constant
time. Together they chain: the public key vouches for the box, and the box
vouches for the key. An open key needs no signature of its own.

### Why the contents cannot be checked

Box contents come from small sets. If a box published `SHA-256(payload)`, anyone
could hash `"sword"`, `"shield"` and every other item until one matched: the
contents would be sealed in name only.

So no public field can be computed from the payload without a secret. Testing a
guess needs `open_root` (nonce), or the 256-bit open key (`key_commit`, `ct`),
and neither can be searched for. Sealing the same payload twice gives two boxes
that have nothing in common.

## Opening

Opening is `AES-256-GCM.open` with the keys above, after verifying the box and
the open key. The payload is then read back from `plain`. Length past the end, or
a nonzero byte in the padding, is an error, so a plaintext has one byte form.

The issuer derives the open key when asked. The rules:

1. **The box first.** The player gets and verifies the box before paying or
   committing to anything. A box that arrives only after the purchase proves
   nothing about what was bought.
2. **The claim before the key.** The issuer verifies the signature, checks that
   `userId` or `holder`, if the box has one, is the one asking, checks the
   application's rules, records the claim, and only then derives the key. A box
   under a lock cannot be claimed (see "Locks").
3. **A retry is safe.** The same owner asking again gets the same key, since it
   is derived and not used up. A lost response costs nothing.

### One time

A key opens one box, and that much is mathematics: `open_key` depends on the
header, and only one key passes the box's `key_commit`.

A key cannot be made to work only once. Nothing stops someone who has a box and
its key from decrypting again, or from passing the key on, and no stateless
check can tell a first use from a replay. So "one time" is a rule about the claim
and needs one piece of state, one row per box that was rewritten or opened:

```sql
CREATE TABLE honeypot_boxes (
  box_id   bytea  PRIMARY KEY,
  revision bigint NOT NULL,
  owner    text
);

-- Advance(box_id, revision): the next revision.
INSERT INTO honeypot_boxes (box_id, revision) VALUES ($1, $2 + 1)
ON CONFLICT (box_id) DO UPDATE
  SET revision = GREATEST(honeypot_boxes.revision, $2) + 1
RETURNING revision;

-- Claim(box_id, revision, owner): the owner on record.
-- No row back: a newer revision exists, the box is stale.
INSERT INTO honeypot_boxes (box_id, revision, owner) VALUES ($1, $2, $3)
ON CONFLICT (box_id) DO UPDATE
  SET owner = COALESCE(honeypot_boxes.owner, $3)
  WHERE honeypot_boxes.revision <= $2
RETURNING owner;
```

Keys stay unstored, and a box that was neither rewritten nor opened costs nothing.
This is the `Ledger` of the library, and `Release` is the rule in code. A claim is
final: rewriting a box later does not open it a second time. Losing the ledger
makes old revisions and spent boxes valid again, so back it up like the data it is.

A leaked key shows the contents but does not grant them, because the grant goes
through the ledger. A service that grants items needs only the public key and the
ledger: verify, open, claim. It never holds a secret.

Identify a box by `box_id`, never by its bytes or its signature. Both change with
every rewrite, and a dishonest signer can make a second valid signature for one
box, which must not count as a second box.

## Holders

A box can belong to a key instead of an account. A **holder** is an ML-DSA-65
key pair made on the player's device from 32 bytes of a CSPRNG, which never
leave it:

```
holder_seed = KDF(secret, "HPHSGN01")            ML-DSA-65 seed (FIPS 204)
holder_id   = SHA-256("HPHLD001" | holder public key)
```

The property **`holder`** gives a box to a holder. Its value is `holder_id` as
64 lowercase hex digits. The issuer sets it like any other property: when it
seals or draws the box, or in a rewrite.

The application registers which holder public key belongs to which account,
and asks the key to prove it first:

```
proof = "HPPRF001" | holder_id [32] | account (u8 length + UTF-8)
sig   = ML-DSA-65(holder key, proof), context "HPPRF001"
```

A key is bound to the first account that proves it, for good. An account that
replaces its key keeps the old one too: whatever is still on its way to the old
key reaches that account, and nobody else can take the old key up. A box that
names an old key is rewritten to the new one.

A box with a `holder`:

- **can be traded,** if it has no `userId` as well. A trade moves `holder`, and
  a `userId` left behind would still claim the box, so a box with both is
  refused.
- **is released to that holder only.** `Release` compares `holder` with the
  claimant as it compares `userId`; the application authenticates the
  claimant as the account that holds the key.

A holder key signs trades and its proofs, and nothing else. Its signatures
use the ML-DSA context `HPTRD001` and `HPPRF001`, so even a key an application
also used for something else, against this rule, cannot be made to sign a
trade there.

One holder key per account, on one device, is simplest. A lost device means a
new key: the issuer rewrites the old holder's boxes to the new one (see "What
trading cannot do").

**Opening a held box reveals it; it grants nothing by itself.** What the box
holds belongs to whoever holds the box: the `holder` at the revision on
record. The claim still records who opened it first, so that a box given
sealed is known to be sealed, and a later holder gets the open key with the
trade, not from `Release`. A series that grants something used up on opening,
such as a coupon, should not let a box be traded once opened.

## Trading

A trade is two holders exchanging boxes, all or nothing. Both sign it, offline
if need be, and the issuer settles it when either of them is online. It is how
a holder moves a box.

```
holder A                         holder B                          issuer
  terms: the boxes, a window,
  a memo
  sign(trade)  ---- trade, A's boxes ---->
                                   assess: checks out
                                   sign(trade)
               <--- B's signature, B's boxes
                    ... either of them, once online ...  -------->  settle
                                                                    book: every box
                                                                    moves, or none
               <---------------- receipt, the boxes re-signed ----
```

### The trade

```
trade_body = "HPTRD001" | not_before u64 | expires u64 | holder A [32] | holder B [32]
             | memo (u16 length + UTF-8) | count u8 | give...
give       = box_id [32] | revision u32 | from u8
             | opened u8 | open_key [32] if opened
             | reserved u8 | reservation [32] if reserved
trade_id   = SHA-256(trade_body)

trade      = trade_body | signature of A | signature of B
signature  = 0x00                                            none yet
           | 0x01 | holder public key [1952] | sig [3309]     ML-DSA-65 over trade_body,
                                                             context "HPTRD001"
```

- **`from`** is 0 if A gives the box to B, and 1 for the other way. One side may
  give nothing, for a gift or for something paid outside the system, but at
  least one box changes hands, and at most 255.
- **Gives are sorted by `box_id`,** with no box twice. A and B differ, and
  `not_before < expires`. Times are unix seconds, at most 2^53 - 1, so every
  language reads them exactly. Every flag is 0 or 1. Decoding rejects anything
  else, so a trade has one byte form.
- **The window** `[not_before, expires)` is when the trade can settle, by the
  issuer's clock. A signature binds its holder for the whole window.
- **The revision** names the exact state of a box, the properties the receiver
  saw. The trade settles only if every box is still at its revision.
- **Sealed or opened.** A box given sealed (`opened` = 0) must never have been
  claimed: the book refuses the trade otherwise, so nobody can sell a box as a
  mystery after looking inside. A box that was opened goes with its open key,
  which anyone checks against `key_commit`, so the receiver sees what it is
  before signing.
- **The reservation** is that of the box's lock, if the trade relies on one
  (see "Locks"). A locked box moves only in a trade that names its lock's
  reservation.
- **The memo** is anything else the two agreed, such as "B pays A 5 EUR". Both
  sign it, and nothing checks it: it is a record for a dispute, not a promise
  the protocol keeps.
- **The boxes travel with the trade.** It names them; each giver hands over
  their boxes as they hold them, so the other side can verify them against the
  issuer's key, offline. Locks travel the same way.

Signatures leave `trade_id` as it is, so every copy of a trade has one id.

### Status

What a device can tell from what it holds, with no issuer to ask (`Assess`):

| Status | The device holds | Can it still fail? | Hand anything over outside the system? |
|---|---|---|---|
| `draft` | the trade, unsigned | | no |
| `offered` | one signature | yes: the other side may never sign | no |
| `accepted` | both signatures, but not locked, or the window has not begun | **yes**, see below | **no** |
| `locked` | both signatures, an open window, and for every box a lock that counts on this device | only if it does not reach the issuer before the deadline, or the issuer refuses, which shows | yes, if it will be online before the deadline |
| `settled` | the issuer's receipt | no: final | yes |
| `expired` | a trade past `expires`, and no receipt | it settled in time, or it never will: only the issuer can say | |

When a trade reaches the issuer, the answer is a receipt, or a refusal with its
reason (see "Settling"): **failed**.

`accepted` is the honest word for two signatures offline: both sides agreed,
and nothing yet stops a box from moving first. Until it settles, it fails if:

- the giver trades a box in it to someone else, and that trade settles first.
  If the two windows overlap, the two signed trades are proof (see "Trading a
  box twice");
- the box had moved on before the trade was made, and the giver showed an old
  copy. No proof: the giver may not have known that an earlier trade settled;
- the giver opens a box it gave sealed;
- the issuer rewrites a box, for instance in an account recovery;
- a box is locked for someone else until the window is over.

None of this can happen to a trade that is `locked` on a device that follows
"The device". A device shows `accepted` as **not final**, and never as done.

Offline, nothing better than a lock is possible. Two devices that share no
state cannot stop a holder from signing one box away twice; only something
that both trust and that keeps state can, and offline that has to be arranged
in advance. That is a lock.

### Locks

A lock is the issuer's promise, made online and in advance, that a box goes to
one counterparty, in one trade, or to nobody, until it expires.

```
lock = "HPLCK001" | key_id u8 | box_id [32] | revision u32 | holder [32]
       | counterparty [32] | reservation [32] | expires u64 | opened u8 | sig     ML-DSA-65
```

The **reservation** is 32 random bytes the counterparty's device makes and
keeps (see "The device"), and sends to the holder in advance. The holder asks
for the lock under it, and the application authenticates the holder, as for
`Release`. The issuer verifies the box and its `holder`, and the book records
the lock if the box is at that revision and has no unexpired lock. Then, until
`expires` by the book's clock:

- the box moves only in a trade that gives it to `counterparty` and names the
  reservation;
- nobody can claim the box. A claim already on record still gets its answer,
  so a lost response can be retried;
- nobody can rewrite it, not even the issuer's own tools;
- nobody can lock it again, for anyone, under any other reservation.

Asking again for the same counterparty and reservation keeps the later expiry:
a lock someone may already rely on is never shortened. The trade that settles
uses the lock up.

The lock is signed under the box's own `key_id`, and states what no copy of a
box can prove offline (see "Old revisions"): the box is at this revision, with
this holder, and it was or was not opened.

Why the reservation: a lock for a counterparty alone would let another trade
with the same counterparty use it up, such as an earlier version of the same
deal, or an old trade shown again. With a reservation, every trade that can
move the box during the lock names it, and a device signs at most one of them.

A **lock counts** on a device for a give if it verifies, is under the box's
`key_id`, names the box at the trade's revision, the giver as holder, the
receiver as counterparty, the reservation the give names, expires after now,
and that reservation is one the device may spend on this trade. A trade is
**locked** on that device if both signed it, `not_before <= now`, and a lock
counts for every box in it. Its **deadline** is the earliest of those expiries
and `expires`. A lock that verifies and says a box given sealed was opened
means the trade can never settle.

Two players who plan to trade at a club with no network exchange reservations
and lock their boxes for each other at home, until midnight. At the club they
sign offline and both devices show `locked`, so a payment in cash is safe.
Either of them submits before midnight. The cost: each box is held for that
one counterparty and that one trade until the lock expires, whether they trade
or not.

### The device

The protocol's offline promises rest on a few rules that a holder's device
follows for itself. `Assess` cannot see past what it is given, so the
application has to keep these. `margin` is the clock skew the application
allows, an hour, say.

1. **Check before signing.** `Assess` must not fail, and the window must start
   near now: `now - margin <= not_before <= now + margin`.
2. **Never sign what would be proof against you.** For every trade the device
   signed and still keeps, `Equivocates(new, kept)` must be false: no trade
   that gives one of the same boxes, at the same revision, to someone else,
   for a window that overlaps. Not even after the kept one was refused. This
   is exactly the condition of the proof, so a device that follows it can
   never be framed.
3. **One trade per reservation, spent before signing.** The device keeps a
   **store** of reservations: those it made, for others to lock under, and
   those of the locks it took. Each is unspent, or spent on one trade. It signs
   a trade that names a reservation only if that reservation is in its store
   and unspent or spent on this trade, and it records the spend, durably and
   in one step with that check, before the signature leaves the device.
   `Assess` gets the reservations the trade may spend, and a lock counts only
   under one of them.
4. **The store and the holder secret stay on the device.** Keep both in
   storage that is neither backed up nor synced nor carried over to a new
   phone (on iOS a keychain item that is "this device only", on Android a
   keystore key and a directory left out of backups). A restored or new
   device then has a new holder key and an empty store: it sees nothing as
   locked, which is safe, where a store restored from an old backup could
   count a reservation it already spent.
5. **Keep every signed trade, its boxes and its locks** until `margin` after it
   expires, and the receipt for good. Rule 2 needs them, and rule 1 makes
   anything older irrelevant: a new trade cannot start before `now - margin`.
6. **A fresh reservation for every counterparty and every deal,** and no lock
   taken under a reservation that is already in the store. A spent reservation
   stays spent even if the other side never signs, and its boxes stay locked
   until the lock expires.
7. **Submit, and keep at it.** Every trade both signed goes to the issuer as
   soon as the device is online, and again after every failure that a retry
   can get past, until there is a receipt or a refusal for good. Both sides
   submit; settling twice is harmless. A trade that expired with no receipt
   is asked about, since only the issuer knows whether it settled.
8. **Hold what is not settled.** Until a trade has its receipt or a refusal
   for good, the device shows it as not verified by the issuer, whatever its
   status. What it gives stays reserved: never offered elsewhere, never opened
   if given sealed. What it receives shows as incoming and cannot be used or
   traded on; its signed copies still name the giver anyway. A refusal returns
   both sides to where they were.

Why each matters: without 3, a device could be shown a lock that a trade it
signed earlier already used, or sign two versions of one deal, and either one
could settle. Without 4, a reinstalled device would trust reservations it may
have spent. Without 1, 2 and 5, an honest holder could sign what reads as a
double sale. Without 7, an `accepted` trade stays open to a double sale for longer
than it has to, and a `locked` one can miss its deadline. Without 8, a player
could use or pass on something the trade may still take back.

### Settling

```
settle(trade, boxes):
  verify as Assess does, and both signatures are present
  book, atomically:
    the trade is on record: return when it settled
    not_before <= now < expires, by the book's clock
    every box, before changing anything:
      every box that moved on from its revision: spent, with the trade that moved each
      a lock the move does not match, by receiver and reservation: locked
      given sealed, but claimed: opened
    every box: revision + 1, lock removed, (box_id, revision) -> trade_id
    keep the trade as signed, and now
  every box re-signed: revision + 1, holder = the receiver, nothing else changed
  receipt = "HPRCT001" | key_id u8 | trade_id [32] | settled_at u64 | sig     ML-DSA-65
```

- **All or nothing.** The book checks every box before it touches any.
- **Once.** A trade on record returns when it settled, so a retry, or both
  sides submitting, gives the same receipt and the same boxes: signatures are
  deterministic and the next revision is exactly one up.
- **Final.** The book refuses any rewrite that starts from a revision below the
  one a trade left the box at, so no tool working from an old copy can undo a
  trade. Rewrites among themselves still retry from an old base, as before.
- **Several keys.** One trade can mix boxes of several `key_id`s if one book
  holds them all, as after a rotation. Each box is re-signed under its own key.
  The receipt is signed under the key of the trade's first box, so it comes
  from an issuer the boxes already trust.
- **What changes** is `holder` and the revision. The contents, `box_id` and the
  open key stay. A box received can be traded on once the trade settled, not
  before: until then its signed copy still names the giver.
- **The receipt is final.** An online party hands it and the re-signed boxes to
  the other, who can verify both offline: `settled`.

| Refusal | Why | Again? |
|---|---|---|
| early | before `not_before` | later, within the window |
| expired | at or after `expires` | never |
| locked | a box is locked for someone else, or under another reservation | after that lock, within the window |
| opened | a box given sealed has been claimed | never |
| spent | boxes moved on first. The book lists each, with the trade that moved it if a trade did | never |
| equivocation | spent, and one of those trades was signed by the same holder for an overlapping window, to someone else: proof | never |

The book lists every box that moved on, not only the first, so a proof is never
hidden behind a box that moved for another reason.

### Trading a box twice

The case that matters most: A and B both sign, and A then sells the same box to
C.

**The proof** is two trades, both signed by one holder, each giving the same
box at the same revision from that holder, to two different counterparties,
for windows that overlap. Anyone can check it with the two trades and nothing
else (`Equivocates`). A device that follows rules 1, 2 and 5 of "The device"
never makes one.

- **Why windows.** A holder may offer a box, see the offer lapse, and offer it
  again, which is no fraud. Two windows that overlap are two binding offers at
  once.
- **Why `not_before` is enforced.** A holder cannot dodge the proof by signing
  the second trade for a later window: then it cannot settle until the first
  window is over. And since the other side's device signs no trade whose
  window starts later than now, a second trade whose window ends before the
  first one starts could only have settled before the first was signed: that
  is a stale copy, not a double sale.
- **Why one counterparty is no proof.** Two trades of one box with B are a
  renegotiation. B signed both, so B chose; whichever settles first wins. With
  a lock, only the one that spent B's reservation can move the box.

When B's trade fails as `equivocation`, the book returns the trade that won,
and B holds A's two signatures. The trade that won stays settled: C may be
honest, and a settled trade that could be undone would make `settled` mean
nothing. What follows, a ban, a refund, compensation, is the application's
policy.

A stale copy, where the box moved in a trade whose window ended before this one
began, fails as `spent` with no proof: the holder may not have known the other
side settled.

### What trading cannot do

- **Stop a double sale offline without a lock.** Only a lock can. Without one,
  the status is `accepted`, and must read as not final.
- **Make the exchange fair.** Someone signs first. The second signer can keep
  their signature back and decide, until `expires`, whether to settle: a free
  option on the first signer's boxes. Keep windows short when someone is
  online, and no longer than needed when not.
- **Make the issuer settle.** It can refuse, or rewrite a box first: it holds
  the main key. A refusal shows, as a signed lock and a signed trade
  unhonoured. Two locks of one box at once, or a lock and a trade settled
  within it that does not name its reservation, all signed by the issuer, are
  proof that it cheated.
- **Stop other rewrites from failing an accepted trade.** If the application
  rewrites a box when its holder asks, for an upgrade or an account recovery,
  that is a way to fail an accepted trade with no proof. Move boxes only
  through trades where possible, and hold recovery back for the longest window
  allowed, unless the key was stolen. A lock blocks all of it.
- **Protect a stolen holder key.** It can sign away every box it holds. Rotate
  it: rewrite its boxes to a new holder.
- **Tell two devices apart.** One holder key on two devices breaks rules 2 and
  3: they can sign conflicting trades by mistake, which reads as fraud, and
  each can spend the same reservation once. That is why rule 4 keeps the key
  on one device.
- **Trust the device's clock.** Statuses use it; the book's decides. Leave a
  margin before a deadline, and set the clock when online.
- **Mix books.** Every key a device pins for trading must belong to one issuer
  with one book: a receipt under one key says that the book of that key moved
  every box.
- **Enforce the memo.** A payment outside the system is between the parties.
  The memo shows what they signed.

### The book

A ledger that trades is a **book**. It has one clock, its own, for every check
(`now` below), and adds to the table of "One time":

```sql
ALTER TABLE honeypot_boxes
  ADD COLUMN traded           bigint NOT NULL DEFAULT 0,  -- the revision the last trade left
  ADD COLUMN lock_to          bytea,                      -- the counterparty of a lock
  ADD COLUMN lock_reservation bytea,
  ADD COLUMN lock_expires     bigint;                     -- unix seconds
CREATE TABLE honeypot_trades (
  trade_id   bytea  PRIMARY KEY,
  trade      bytea  NOT NULL,      -- as signed: proof against its holders
  settled_at bigint NOT NULL
);
CREATE TABLE honeypot_spends (
  box_id   bytea  NOT NULL,
  revision bigint NOT NULL,        -- the revision a trade moved it on from
  trade_id bytea  NOT NULL REFERENCES honeypot_trades,
  PRIMARY KEY (box_id, revision)
);

-- now: floor(extract(epoch FROM now()))::bigint

-- Advance and Claim respect locks, and Advance respects trades.
-- No row back from Advance: locked, or below the last trade; read the row to tell.
-- No row back from Claim: stale, or locked and unclaimed; read the row to tell.
INSERT INTO honeypot_boxes (box_id, revision) VALUES ($1, $2 + 1)
ON CONFLICT (box_id) DO UPDATE
  SET revision = GREATEST(honeypot_boxes.revision, $2) + 1
  WHERE COALESCE(honeypot_boxes.lock_expires, 0) <= now AND honeypot_boxes.traded <= $2
RETURNING revision;

INSERT INTO honeypot_boxes (box_id, revision, owner) VALUES ($1, $2, $3)
ON CONFLICT (box_id) DO UPDATE
  SET owner = COALESCE(honeypot_boxes.owner, $3)
  WHERE honeypot_boxes.revision <= $2
    AND (honeypot_boxes.owner IS NOT NULL OR COALESCE(honeypot_boxes.lock_expires, 0) <= now)
RETURNING owner;

-- Lock(box_id, revision, to, reservation, expires): the expiry on record, and
-- whether the box was claimed. Refuse expires <= now first. No row back:
-- stale, or locked by another lock.
INSERT INTO honeypot_boxes (box_id, revision, lock_to, lock_reservation, lock_expires)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (box_id) DO UPDATE
  SET revision = $2, lock_to = $3, lock_reservation = $4,
      lock_expires = CASE WHEN COALESCE(honeypot_boxes.lock_expires, 0) > now
                          THEN GREATEST(honeypot_boxes.lock_expires, $5) ELSE $5 END
  WHERE honeypot_boxes.revision <= $2
    AND (COALESCE(honeypot_boxes.lock_expires, 0) <= now
         OR (honeypot_boxes.lock_to = $3 AND honeypot_boxes.lock_reservation = $4))
RETURNING lock_expires, owner IS NOT NULL;

-- Settle: one transaction. First every box, in box_id order, so that two
-- settlements never deadlock:
INSERT INTO honeypot_boxes (box_id, revision) VALUES ($box, $rev) ON CONFLICT DO NOTHING;
SELECT revision, owner, lock_to, lock_reservation, lock_expires
FROM honeypot_boxes WHERE box_id = $box FOR UPDATE;
-- Then, in this order, ROLLBACK and answer:
--   SELECT settled_at FROM honeypot_trades WHERE trade_id = $id    a row: that time
--   now < not_before: early. now >= expires: expired
--   every box with revision > $rev: spent, each with the trade that moved it:
--     SELECT trade FROM honeypot_spends JOIN honeypot_trades USING (trade_id)
--     WHERE box_id = $box AND revision = $rev
--   any box with $sealed AND owner IS NOT NULL: opened
--   any box with lock_expires > now AND (lock_to <> $to OR $reservation IS NULL
--     OR lock_reservation <> $reservation): locked
--   (the refusals for good come before the one a retry can get past)
-- Otherwise:
INSERT INTO honeypot_trades (trade_id, trade, settled_at) VALUES ($id, $trade, now);
-- and for each box, then COMMIT:
UPDATE honeypot_boxes
SET revision = $rev + 1, traded = $rev + 1, lock_to = NULL, lock_reservation = NULL, lock_expires = NULL
WHERE box_id = $box;
INSERT INTO honeypot_spends (box_id, revision, trade_id) VALUES ($box, $rev, $id);
```

These statements replace those of "One time" for every box: a book's Advance
and Claim must respect locks and trades, and `Rewrite` and `Release` take a
book wherever trading is on. This is the `Book` of the libraries. Its rows
outlive the boxes: the trades
are the proof of a double sale, and losing them makes a settled revision
settle again. Back it up with the rest of the ledger.

## Post-quantum

A large quantum computer breaks elliptic curves and RSA (Shor), and speeds up key
search (Grover) and, on paper, hash collisions. Honeypot uses no scheme Shor
breaks:

| Used for | Primitive | Against a quantum computer |
|---|---|---|
| signatures: boxes, tickets, holders' trades, locks, receipts | ML-DSA-65 (FIPS 204) | built for it, NIST category 3 |
| key derivation, draw | HMAC-SHA-256 with 256-bit keys | Grover leaves about 2^128 work |
| contents | AES-256-GCM | Grover leaves about 2^128 work, category 5 |
| `box_id`, `key_commit` binding | SHA-256 | collisions rate category 2 |

**Contents cannot be harvested.** A box uses no public-key encryption, only keys
from `open_root`. Someone who records a box today learns nothing about its
contents when quantum computers arrive, even with the issuer's public key.

**Collisions only matter to a cheating issuer.** Nobody else can sign a box, so
only the issuer gains from two keys or two ciphertexts that hash alike. The known
quantum collision attack needs about 2^85 queries and as much quantum memory, no
cheaper in practice than the classical 2^128.

**The rest of the path matters too.** The protocol cannot protect what it does not
touch:

- Deliver open keys over TLS with a post-quantum key exchange (X25519MLKEM768, the
  default in Go since 1.24). Otherwise someone recording the traffic can recover
  released keys later.
- Pinned public keys must reach verifiers in a way that cannot be forged: ship
  them in the app, and sign the app or the key list with a post-quantum scheme
  once your platform offers one.
- A KMS holding the main key should be reached over the same kind of channel.

## Series profile

Everything that is policy rather than protocol belongs to the application. A
series publishes its choices, and `series` names them:

| Choice | Example |
|---|---|
| what is in a box | a blueprint, and what its item ids mean |
| who takes part in a draw | the player with a ticket, or the server with `Mint` |
| payload format and `size`, for boxes sealed by hand | item id, JSON, a hash pointing at larger content; 256 |
| `meta` format | `{"name":"Gold chest"}` |
| property names | `userId`, `level`, `expires` |
| caps, and how sold out items are announced | `legendary sword`: 10, on the odds page after an hour |
| who owns a box | `userId` from sealing on, set later by a rewrite, a holder key (`holder`), or whoever claims first |
| whether a box can be traded, before and after opening | with `holder`, by trades; a rewrite of `userId`; or none at all |
| holder keys | one per account, registered by the application; how a lost one is replaced |
| trade windows and lock lengths | 10 minutes when one side is online, until midnight when not; locks of at most 7 days |
| what a settled trade allows outside the system | a payment in the memo, between the parties |
| what opening grants, and whether it can be undone | the ledger row is final, refunds are the application's |
| when a box expires | checked before the claim |

Nothing private goes in `meta`, `series` or properties: they are public and signed,
and they must not say what is in the box. A public tier is fine if the tier is
meant to be public.

## Audit

The split in "Keys" allows an audit after a series closes. Publishing the
`open_root` of a retired `key_id` lets anyone derive every open key and read every
box, while `sign_seed` stays secret, so nobody can forge a box. Each derived key
is checked against its `key_commit`, so a false root is caught at once. Only do
this when no unopened box under that key still matters.

## Attacks

| Attack | Stopped by |
|---|---|
| Read a box without the key | AES-256-GCM under a key only the main key can derive |
| Record boxes now, read them with a quantum computer later | no public-key encryption in a box, AES-256 and HMAC keys hold |
| Forge a box with a quantum computer | ML-DSA-65 |
| Test a guess of the contents | nothing public is a function of the payload without a secret |
| Tell the rare item by the size of the box | one `size` per series |
| Compare boxes to find equal contents | every box has its own nonce, key and ciphertext |
| Issuer swaps the contents after the sale | the ciphertext and `key_commit` are signed, and `box_id` covers them |
| Issuer swaps the contents in a rewrite | other contents are another `box_id`, which the holder sees |
| Issuer sends a different key that decrypts to something cheaper | `key_commit` admits one key |
| Use one box's key on another | each box has its own key, and `key_commit` rejects the other |
| Move a ciphertext into another box | the signature, and `key_input` as associated data |
| Forge a box | ML-DSA-65, and the pinned public key |
| Set your own `userId`, or change any property | the signature covers them, and only the main key signs |
| Claim a box assigned to someone else | `Release` compares `userId` |
| Keep a copy, give the box away, then open it with the copy | the ledger refuses the old revision |
| Show an old copy to a service as proof of ownership | **only stopped if the service checks freshness**: see "Old revisions" |
| Issuer signs two different states at one revision | `Advance` hands each revision out once; if both exist anyway, they are proof of fraud |
| Issuer seals two contents under one header | they have different `box_id`s, and the two boxes are proof of fraud |
| Claim twice with a second signature | `box_id` leaves out the signature |
| Two players claim at once | `Claim` is atomic: one row, one winner |
| Open the box, then refuse to pay | payment comes before the claim |
| Feed a key server fake boxes | signature first: a fake never reaches the ledger or the derivation |
| Ask for keys of boxes you do not own | the claim checks the owner; never expose `Key` directly |
| Steal a key in transit | it shows the contents but grants nothing: the ledger holds the owner. Use post-quantum TLS |
| RNG repeats itself | the nonce depends on the plaintext, so one key never encrypts two |
| Main key stolen | **not stopped**: every box under it is readable and forgeable, every property rewritable. Keep it in a KMS, rotate it per series |
| Issuer picks the item, or mints until it likes one | the ticket: the key is signed before the input is known. **Not stopped with `Mint`** |
| Player aims for an item | `commit` fixes the input before the ticket exists, and the open key stays secret |
| Player asks for two boxes on one ticket | `commit` admits one input, and asking again gives the same box |
| Issuer sends a box other than the promised one | `VerifyTicket`: another header or `key_commit` is rejected |
| Issuer delivers another item than the draw gave | `OpenItem` recomputes it: a mismatch is signed proof of fraud |
| Issuer rounds odds in its favour, modulo bias, float error | whole-number weights and rejection: exact |
| Issuer makes more of a capped item than the cap | a serial above the cap, or two boxes with one serial: signed proof of fraud when compared |
| Issuer swaps a winning draw for another item, saying it sold out | no second try: the item must be what the key and input give, or the ticket is refused and refunded |
| Issuer calls an item sold out after seeing the result | the list is signed in the ticket, before the input |
| Issuer lists an item with no cap as sold out, or everything | `Ticket.Verify` rejects it |
| Issuer lists a capped item as sold out too early, or keeps units for itself | **not stopped, only visible**: tickets should agree with each other |
| Tell a capped item by a slow response | every draw of such a blueprint calls `Take` once. Some difference may remain, so deliver boxes with a queue if it matters |
| Watch a live count to learn what is in a box | **up to the application**: never publish live counts |
| Exhaust a cap by asking twice with one ticket | `Take` is keyed by the draw: a retry keeps its serial |
| Issuer shows one blueprint and draws from another | the signed box names the `blueprint_id`, and `OpenItem` checks it |
| Issuer gives some players worse odds | each box names its blueprint: publish the ids in use. **Otherwise not stopped** |
| Issuer lists a prize that cannot come up | a weight is at least 1, though a tiny weight is allowed: read the odds |
| Issuer refuses to fill a box with a rare item | **not stopped, only visible**: a signed ticket left unhonoured |
| Issuer and a fake player of its own choose an item | **not stopped**: the public cannot tell |
| Time the draw to guess the item | **not claimed**: the walk over the items is not constant time. It takes nanoseconds next to a signature, but limit how often one ticket can be redeemed |
| Both sign a trade, then the giver sells the box to someone else | **offline without a lock, not stopped**: the status is `accepted`, which is not final. If the windows overlap, the two signed trades are proof. With a lock, the book refuses the other trade |
| Sell a box that already moved on, from an old copy | the book settles each revision once: `spent`. Offline only a lock shows the box is current |
| Sell a box as sealed after looking inside | the book refuses a box given sealed that was claimed, and a lock says whether it was |
| Open, rewrite or lock again a box under a lock | the book refuses all three until the lock expires |
| Shorten a lock the counterparty relies on | asking again keeps the later expiry |
| Use a lock up with another trade with the same counterparty, such as an older version of the deal | the box moves only in a trade that names the lock's reservation, and a device signs one trade per reservation |
| Show a lock again that a trade already used, with an old copy | the device spent the reservation on that trade, so the lock does not count; a device that lost its store holds no reservation at all |
| Undo a settled trade with a rewrite from an old copy | the book refuses a rewrite from below the revision a trade left |
| Hide a proof behind another refusal | the book lists every box that moved on, with the trade that moved it |
| Frame an honest holder, with a refused trade or a window that starts earlier | a device signs nothing that `Equivocates` with a trade it keeps, keeps them until `margin` after they expire, and signs no window that starts more than `margin` away from now |
| Sign twice with one reservation, after a crash between signing and saving | the spend is saved before the signature leaves the device |
| Show `locked` for a trade whose window opens later | `locked` needs `not_before <= now` |
| Make a holder key sign a trade through another use of it | holder signatures use the ML-DSA context `HPTRD001`, and the key signs nothing else |
| Give a box you do not hold | the signed `holder` of the box must be the giver |
| Trade a box while a `userId` still claims it | a box with a `userId` cannot be traded |
| Forge a signature, take one from another trade, or swap the public key | ML-DSA-65 over `trade_body`, and the key must hash to the party's id |
| Change a trade after the other side signed | both sign every byte of `trade_body` |
| Settle half a trade | the book checks every box before it moves any |
| Settle one trade twice, or both sides at once | a trade on record returns its receipt, and the boxes are re-signed the same |
| Replay a trade after its boxes moved on | it settled once; any other trade of the same revisions is `spent` |
| Dodge the proof with a later window | `not_before` is enforced: the later trade cannot settle within the first window |
| Keep your signature back and settle only if prices move | **not stopped**: a free option until `expires`. Keep windows short |
| Open a box after trading it away sealed | `Release` compares `holder`, and the old revision is stale |
| A receipt for another trade, or from another issuer | the receipt names `trade_id`, under the key of the trade's first box |
| A lock from another issuer's key | it must be under the box's own `key_id` |
| Fail an accepted trade by opening, rewriting or recovering a box | **not stopped, no proof**: `accepted` is not final, and a lock blocks all of it |
| Issuer locks a box twice at once, or settles against its own lock | two signed documents are proof of fraud |
| Holder key stolen | **not stopped**: it can sign away every box it holds. Rotate it |
| Register someone else's key, or a key its account replaced, and receive what is on its way to it | a key is registered only with its proof, and stays bound to its first account for good |

## Considered and dropped

- **Ed25519, or any elliptic curve signature.** 64 bytes against 3309, but Shor
  breaks them: anyone could forge boxes and rewrite properties from the public key.
- **Ed25519 alongside ML-DSA (hybrid).** Forging would need both broken, for 64
  more bytes. Worth revisiting. Dropped for now because a signature break only
  allows forgery, the contents stay hidden and rotation repairs it, and a second
  scheme is one more thing every implementation must agree on.
- **ML-DSA-44.** 2420-byte signatures and 1312-byte keys, category 2, and what the
  Go documentation suggests for most applications. ML-DSA-65 costs 889 bytes more
  per box. It was chosen for the margin against progress on lattices, since there
  is no hybrid to fall back on.
- **SLH-DSA (FIPS 205).** Rests on hashes alone and has 32-byte keys, but signatures
  start at 7856 bytes and it is slow to sign, which hurts when minting in bulk.
- **LMS and XMSS.** Stateful: signing twice with one state breaks them, and a
  restored backup is enough to do that.
- **Floating point odds, or `x mod total` alone.** Both are off by a little, and
  floats differ between platforms, so nobody could recompute a draw exactly.
- **Falling back to another item when a draw lands on a sold out one.** The natural
  choice, but then the issuer could turn any win into a loss by saying "sold out",
  after seeing the result. A refusal costs it the sale and shows.
- **Reserving units when a ticket is made.** It would avoid refusals, but with 10 units
  left and 1000 tickets open, most tickets would lose their chance at the item, and
  abandoned tickets would hold units forever.
- **The item only in the key, with no ciphertext.** The item follows from the key and
  the input, so a drawn box does not strictly need a payload. It keeps one so that a
  key decrypts a box the same way everywhere, and `OpenItem` checks that they agree.
- **A separate secret for the draw.** It would add a second commitment to every box.
  The open key is already secret until the claim and committed in advance.
- **VRF for the draw.** It would prove a roll without a player, but the input could
  still be ground. There is also no standard post-quantum VRF.
- **Putting properties in `meta`.** `meta` is in the header and so in the key: a
  change would give another key and break the box.
- **A separate signed record for properties.** The box would need a second signature
  of 3309 bytes, and properties would no longer be on the box.
- **A random key per box, in a table.** Simple, but every box needs a secret row
  from sealing until opening, and it can be lost or leaked row by row.
- **`SHA-256(payload)` as the commitment.** Checkable, see above. Adding a salt
  means keeping or sending the salt; `key_commit` and the signed ciphertext
  already bind the contents.
- **VRF, BLS or X25519 for the open key.** Shor breaks all of them. They would also
  let the key verify without the box, which the signed `key_commit` already gives.
- **ChaCha20-Poly1305.** As strong, but neither Go's standard library nor WebCrypto
  has it.
- **Final offline trades without a lock.** Two devices that share nothing cannot
  stop a holder from signing one box away twice. A secure element with a counter
  could, but phones offer no ML-DSA in theirs, their attestation is not
  post-quantum, and a rooted phone defeats it.
- **Cancelling a signed trade.** The other side may hold both signatures and rely
  on them: a cancel is the very failure the status exists to rule out. A
  signature binds until `expires`.
- **A signed decline, to free an offer early.** A party could sign both a decline
  and an acceptance, and the blame for a double sale would move. Short windows do
  the same with less.
- **The first trade signed wins.** Signatures say what, never when. The first
  settled wins, and overlapping windows are the proof.
- **Undoing the trade that won a double sale.** Its counterparty may be honest, and
  `settled` must stay final.
- **Chains of transfers, each signed on offline.** No more safety than one trade,
  and a longer chain to unwind when a fork shows up.
- **A lock for one trade, or for whoever comes first.** The trade does not exist
  yet when the lock is taken, and a lock for anyone guarantees no one. The
  reservation binds the lock to the one trade the counterparty's device signs.
- **A lock for a counterparty alone.** Another trade with the same counterparty
  could use it up, an old version of the deal or a used lock shown again, and
  the trade the device showed as locked would fail.
- **A device that remembers which locks it relied on.** The obvious way to count
  a lock once, but a device that lost that memory would trust a used lock. A
  reservation counts only if the device has it, so losing the store is safe.
- **A signed holder certificate per account.** Rotation would be cheaper, but an old
  certificate is the old revision problem again. The holder is on the box.
- **`userId` and `holder` together.** A trade moves the holder, and the `userId`
  left behind would still claim the box.

## Planned

- **Series manifest:** a signed Merkle root over all boxes of a series, fixed before
  the first sale, with public randomness mixed in afterwards (a beacon). It would
  prove a batch to everyone, not only to one player, including that a cap was really
  reached, and cover draws with no player present. It can also take the signature off
  each box, leaving a Merkle path of hashes, about 640 bytes for a million boxes.
- **Trades among three or more holders,** such as a ring of swaps, settled as one.
- **A key server without signing power:** a service holding only `open_root` can
  release keys but cannot seal boxes or rewrite properties. The derivation already
  allows it.

## Naming

`HPBOX001` starts every box and `HPTKT001` every ticket, `HPLCK001` every lock and
`HPRCT001` every receipt, the issuer's signed messages, and each is what the
signature covers first, so a signature for one never verifies as another.
`HPTRD001` starts every trade and `HPPRF001` every proof, the only things a
holder signs, and each is the ML-DSA context of its signature too. `HPBLP001` starts
every blueprint, and `HPHLD001` the hash of a holder's public key. The derivation
tags (`HPSIGN01`, `HPROOT01`, `HPNONC01`, `HPKEY001`, `HPENC001`, `HPCOMT01`,
`HPINPT01`, `HPROLL01`, `HPHSGN01`) keep each key apart.
All are versioned: a change to a layout gets a new tag, so old and new boxes can
never be confused.
