part of '../honeypot.dart';

/// The issuer's promise that a box goes to one counterparty, in one trade, or
/// to nobody until it expires (spec "Locks"). It also states, from the book,
/// that the box is at this revision with this holder, and whether it was
/// opened.
class Lock {
  Lock({
    required this.keyId,
    required this.box,
    required this.revision,
    required this.holder,
    required this.counterparty,
    required this.reservation,
    required this.expires,
    required this.opened,
    required this.sig,
  });

  final int keyId;
  final Uint8List box;
  final int revision;
  final Uint8List holder;
  final Uint8List counterparty;

  /// 32 random bytes from the counterparty's device. Until the lock expires,
  /// only a trade that names it moves the box, and a device signs one trade
  /// per reservation.
  final Uint8List reservation;

  /// Unix seconds, by the issuer's clock.
  final int expires;

  /// The box had been claimed when it was locked.
  final bool opened;
  final Uint8List sig;

  /// What the signature covers.
  Uint8List get signed => _cat([ascii.encode(tagLock), _u8(keyId), box, _u32(revision), holder, counterparty, reservation, _time(expires), _flag(opened)]);

  /// The lock as it travels.
  Uint8List encode() => _cat([signed, sig]);

  /// Checks the lock against the pinned public keys of the issuer.
  void verify(Map<int, List<int>> keys) => _verifyFrom(keys, keyId, signed, sig);

  bool _genuine(Map<int, List<int>> keys) {
    try {
      verify(keys);
      return true;
    } on HoneypotError {
      return false;
    }
  }

  Lock _withSig(Uint8List sig) => Lock(
    keyId: keyId,
    box: box,
    revision: revision,
    holder: holder,
    counterparty: counterparty,
    reservation: reservation,
    expires: expires,
    opened: opened,
    sig: sig,
  );
}

/// Decodes one lock.
Lock decodeLock(List<int> raw) {
  final r = _Reader(raw)..tag(tagLock);
  final l = Lock(
    keyId: r.u8(),
    box: r.take(32),
    revision: r.u32(),
    holder: r.take(32),
    counterparty: r.take(32),
    reservation: r.take(32),
    expires: r.time(),
    opened: r.flag(),
    sig: r.take(sigSize),
  );
  r.done();
  if (l.expires > maxTime || _same(l.holder, l.counterparty)) throw HoneypotError.trade;
  return l;
}

/// The issuer's word that a trade settled, and when (spec "Settling"). It is
/// signed under the key of the trade's first box.
class Receipt {
  Receipt({required this.keyId, required this.trade, required this.settledAt, required this.sig});

  final int keyId;
  final Uint8List trade;

  /// Unix seconds, by the issuer's clock.
  final int settledAt;
  final Uint8List sig;

  /// What the signature covers.
  Uint8List get signed => _cat([ascii.encode(tagReceipt), _u8(keyId), trade, _time(settledAt)]);

  /// The receipt as it travels.
  Uint8List encode() => _cat([signed, sig]);

  /// Checks the receipt against the pinned public keys of the issuer.
  /// [Trade.assess] also checks that it belongs to the trade.
  void verify(Map<int, List<int>> keys) => _verifyFrom(keys, keyId, signed, sig);
}

/// Decodes one receipt.
Receipt decodeReceipt(List<int> raw) {
  final r = _Reader(raw)..tag(tagReceipt);
  final rc = Receipt(keyId: r.u8(), trade: r.take(32), settledAt: r.time(), sig: r.take(sigSize));
  r.done();
  if (rc.settledAt > maxTime) throw HoneypotError.trade;
  return rc;
}

/// A [Ledger] that also keeps locks and settles trades (spec "The book"). Its
/// clock is the one that counts: it alone decides whether a lock or a trade
/// has expired. Claim and advance refuse a box under a lock with
/// [HoneypotError.locked], except that claim still answers with an owner
/// already on record. Advance also refuses, with [HoneypotError.stale], a
/// revision below the one the last trade of the box left it at, so that no
/// rewrite from an old copy undoes a trade. Either method may return a
/// [Future].
abstract interface class Book implements Ledger {
  /// Atomically locks a box at [revision] for the holder [to], under a
  /// [reservation], until [expires], and returns the expiry on record and
  /// whether the box was claimed. Asking again for the same holder and
  /// reservation keeps the later expiry. Throws [HoneypotError.expired] if
  /// [expires] is not after now, [HoneypotError.stale] if a revision above
  /// [revision] is on record, and [HoneypotError.locked] if another lock has
  /// not expired.
  FutureOr<({int expires, bool opened})> lock(Uint8List id, int revision, Uint8List to, Uint8List reservation, int expires);

  /// Atomically moves every box of a trade on to its next revision, or none,
  /// and returns when the trade settled. A trade on record returns the time it
  /// settled, whatever else. Otherwise it throws, in this order,
  /// [HoneypotError.early] or [HoneypotError.expired] outside the window, a
  /// [Conflict] listing every box that moved on from its revision,
  /// [HoneypotError.opened] if a box given sealed was claimed, and
  /// [HoneypotError.locked] if a box is under a lock the move does not match,
  /// by receiver and reservation: the refusals for good come first.
  FutureOr<int> settle(Settlement s);
}

/// A trade as the book sees it.
class Settlement {
  const Settlement({required this.trade, required this.raw, required this.notBefore, required this.expires, required this.moves});

  /// The trade's id.
  final Uint8List trade;

  /// The encoded trade, kept as proof against its holders.
  final Uint8List raw;
  final int notBefore;
  final int expires;

  /// Sorted by box id.
  final List<Move> moves;
}

/// One box changing hands.
class Move {
  const Move({required this.box, required this.revision, required this.to, this.reservation, required this.sealed});

  final Uint8List box;

  /// It must still be at this revision.
  final int revision;

  /// A lock for anyone else refuses it.
  final Uint8List to;

  /// A lock under any other reservation refuses it.
  final Uint8List? reservation;

  /// It must never have been claimed.
  final bool sealed;
}

/// A box that moved on before a trade could settle.
class Moved {
  const Moved(this.box, [this.trade]);

  final Uint8List box;

  /// The settled trade that moved it on, null if it was not a trade.
  final Uint8List? trade;
}

/// A trade that cannot settle because boxes in it moved on first: its [error]
/// is [HoneypotError.spent], or [HoneypotError.equivocation] if there is a
/// [proof]: the settled trade that, with the refused one, proves a holder
/// signed one box away twice ([equivocates]).
class Conflict implements Exception {
  const Conflict(this.moved, [this.proof]);

  /// Every box that moved on, in the order of the trade.
  final List<Moved> moved;
  final Uint8List? proof;

  HoneypotError get error => proof == null ? HoneypotError.spent : HoneypotError.equivocation;

  @override
  String toString() => error.toString();
}

/// A trade the issuer settled: its receipt, and every box at its next revision
/// with its receiver as holder, in the order of the gives.
class Settled {
  const Settled(this.receipt, this.boxes);

  final Receipt receipt;
  final List<Box> boxes;
}

/// Carries out a trade signed by both parties (spec "Settling"): every box
/// moves to its receiver at its next revision, or none does. [issuers] are the
/// issuers of the boxes, so one trade can mix boxes of several keys, and the
/// receipt is signed under the key of the trade's first box. The same trade
/// settles once, and settling it again returns the same result, so either
/// party can submit it, and retry.
Future<Settled> settle(Book book, Trade t, List<Box> boxes, List<Issuer> issuers) async {
  final by = {for (final i in issuers) i.keyId: i};
  final given = _check(t, {for (final i in issuers) i.keyId: i.publicKey}, boxes);
  if (t.sigs.contains(null)) throw HoneypotError.unsigned;
  final id = t.id;
  final settlement = Settlement(
    trade: id,
    raw: t.encode(),
    notBefore: t.notBefore,
    expires: t.expires,
    moves: [for (final g in t.gives) Move(box: g.box, revision: g.revision, to: t.parties[1 - g.from], reservation: g.reservation, sealed: g.openKey == null)],
  );
  final int at;
  try {
    at = await book.settle(settlement);
  } on Conflict catch (c) {
    throw Conflict(c.moved, c.moved.map((m) => m.trade).firstWhere((other) => _proves(other, t), orElse: () => null));
  }
  final receipt = Receipt(keyId: given[0].keyId, trade: id, settledAt: at, sig: Uint8List(0));
  return Settled(Receipt(keyId: receipt.keyId, trade: id, settledAt: at, sig: by[receipt.keyId]!.sign(receipt.signed)), [
    for (var i = 0; i < t.gives.length; i++) by[given[i].keyId]!._handOver(given[i], t.parties[1 - t.gives[i].from]),
  ]);
}

/// Whether the trade that moved a box proves that a holder signed one box away
/// twice.
bool _proves(Uint8List? other, Trade t) {
  if (other == null) return false;
  try {
    return equivocates(decodeTrade(other), t) != null;
  } on HoneypotError {
    return false;
  }
}
