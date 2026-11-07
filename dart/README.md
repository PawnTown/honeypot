# honeypot (Dart)

Dart implementation of the Honeypot protocol (`../spec/HONEYPOT.md`), byte-for-byte
pinned to the Go library by the vectors in `../vectors`. Pure Dart: it runs in
Flutter apps and on the Dart VM. It has both sides: the player's checks, and the
issuer with its main key, with a ledger and caps in memory for tests.

| For | Package |
|---|---|
| ML-DSA-65 (FIPS 204) | [`pqcrypto`](https://pub.dev/packages/pqcrypto), pure Dart. Its deterministic signatures match the vectors byte for byte |
| AES-256-GCM | [`pointycastle`](https://pub.dev/packages/pointycastle) |
| HMAC-SHA-256, SHA-256 | [`crypto`](https://pub.dev/packages/crypto) |

```bash
dart pub get
dart test
tool/coverage.sh     # fails below 100 % lines, branches, functions
```

In a Flutter app, depend on it by git or path:

```yaml
dependencies:
  honeypot:
    git:
      url: https://github.com/PawnTown/honeypot
      path: dart
```

```dart
final issuer = Issuer(1, mainKey);
final blueprint = newBlueprint('acme/season-1/gold', null, const [
  Item('wooden sword', 900),
  Item('silver shield', 99),
  Item('legendary sword', 1, 10), // a cap: at most 10
]);
final keys = {1: issuer.publicKey};

// A draw the issuer cannot steer: each side commits before seeing the other's part.
final request = newDrawRequest();                                                  // player
final ticket = await issuer.ticket(blueprint, request.commit, caps: caps);           // issuer
ticket.verify(keys, blueprint, request.commit);                                    // player
final box = await issuer.redeem(ticket, blueprint, request.input, caps: caps);      // issuer
box.verifyTicket(keys, ticket);                                                    // player

// Later: the key, once per box, and the item recomputed from it under the odds.
final openKey = await issuer.release(ledger, box, 'alice');
final drawn = box.openItem(keys, blueprint, openKey); // drawn.item, drawn.serial
```

Trading, on the player's device, with boxes whose `holder` is the hex of a holder id:

```dart
final me = Holder(secret); // 32 random bytes, kept in the keychain
var trade = newTrade(a: me.id, b: theirId, fromA: [Lot(sword, lock: swordLock)],
    fromB: [Lot(shield, openKey: shieldKey, lock: shieldLock)],
    notBefore: now, expires: midnight, memo: 'they also pay 5 EUR');
// spendable: the reservations in this device's store not spent on another trade.
final held = Holding(boxes: boxes, locks: locks, reservations: spendable);
final a = trade.assess(keys, held, now: now); // throws if it can never settle
// First save trade.reservations as spent on trade.id, durably; then sign.
trade = me.sign(trade);
// Show a.status as it is: only Status.locked and Status.settled are safe to act on.
```

The device's rules (one trade per reservation, spent before signing; a holder
secret and store kept in device-only storage, never in a backup; no trade that
`equivocates` with one it keeps) are in the spec, "The device". The server settles with
`settle(book, trade, boxes, [issuer])`, and locks with
`issuer.lock(book, box, holder, counterparty, reservation, expires)`.

Every check throws a `HoneypotError` with the message of the Go library. There is
one instance of each, so compare with `==`.

How it differs from Go:

- `Ledger`, `Book` and `Caps` may answer with a `Future`, since a real one is a database.
  So the issuer's methods that use them return futures. The player's checks are
  synchronous.
- Serials are `BigInt`, since they are `u64`. Times are `int` unix seconds, which
  the protocol keeps below 2^53, so they are exact on the web too.
- A conflict in settling throws a `Conflict`, which carries the trade that won.
- A blueprint's series must be UTF-8: a Dart string cannot hold anything else.

## Speed

ML-DSA in pure Dart is fast enough for a player. On an Apple M-series machine:

| | AOT (Flutter release) | JIT (`dart test`) |
|---|---|---|
| decode and verify a box | 1.2 ms | 1.5 ms, 11 ms the first time |
| decode and `openItem` | 1.3 ms | 2.1 ms, 12 ms the first time |
| sign (issuer) | 6.8 ms | |

`test/timing_test.dart` prints the JIT numbers. On a phone, run the checks off
the UI isolate (`Isolate.run`), so an animation never waits for them.
