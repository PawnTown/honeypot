part of '../honeypot.dart';

/// One box changing hands in a trade.
class Give {
  const Give({required this.box, required this.revision, required this.from, this.openKey, this.reservation});

  /// Its box_id.
  final Uint8List box;

  /// The revision it is given at: the trade fails if the box has moved on.
  final int revision;

  /// 0: `parties[0]` gives it to `parties[1]`. 1: the other way.
  final int from;

  /// Null for a box given sealed: the book refuses the trade if it was ever
  /// opened. A box that was opened is given with its open key, so the
  /// receiver sees what it is before signing.
  final Uint8List? openKey;

  /// That of the box's lock, which a trade must name to move a locked box.
  /// Null if the trade does not rely on a lock for it.
  final Uint8List? reservation;
}

/// A holder's signature on a trade, with its public key.
class Signature {
  const Signature(this.publicKey, this.sig);

  final Uint8List publicKey;
  final Uint8List sig;

  bool _verify(List<int> id, Uint8List body) =>
      _same(holderId(publicKey), id) && MlDsa.verify(publicKey, body, sig, DilithiumParams.mlDsa65, ctx: _holderContext);
}

/// Two holders exchanging boxes, all or nothing (spec "Trading"). Both sign
/// it, offline if need be, and the issuer settles it. It names each box by id
/// and revision; the boxes travel with it.
///
/// The constructor checks nothing: build one with [newTrade] or [decodeTrade].
class Trade {
  Trade({required this.notBefore, required this.expires, required this.parties, this.memo = '', required this.gives, this.sigs = const [null, null]});

  /// Unix seconds: it cannot settle before.
  final int notBefore;

  /// Unix seconds: nor from then on.
  final int expires;

  /// The two holder ids, A and B.
  final List<Uint8List> parties;

  /// Anything else the parties agreed, such as a payment outside the system.
  /// Both sign it, and nothing checks it.
  final String memo;

  /// Sorted by box id, at least one.
  final List<Give> gives;

  /// The signature of A and of B, or null where there is none yet.
  final List<Signature?> sigs;

  /// The same trade with one more signature.
  Trade withSig(int party, Signature s) =>
      Trade(notBefore: notBefore, expires: expires, parties: parties, memo: memo, gives: gives, sigs: [for (var i = 0; i < 2; i++) i == party ? s : sigs[i]]);

  /// What both parties sign.
  Uint8List get body => _cat([
    ascii.encode(tagTrade),
    _time(notBefore),
    _time(expires),
    parties[0],
    parties[1],
    _u16(utf8.encode(memo).length),
    utf8.encode(memo),
    _u8(gives.length),
    for (final g in gives) ...[
      g.box,
      _u32(g.revision),
      _u8(g.from),
      _flag(g.openKey != null),
      g.openKey ?? const <int>[],
      _flag(g.reservation != null),
      g.reservation ?? const <int>[],
    ],
  ]);

  /// Those the trade names, which a device spends by signing it (spec "The
  /// device").
  List<Uint8List> get reservations => [for (final g in gives) ?g.reservation];

  /// Identifies a trade: the hash of what both sign. Signatures leave it as it
  /// is, so every copy of a trade has one id, signed or not.
  Uint8List get id => sha256(body);

  /// The trade as it travels: what both sign, then the signature of each
  /// party, or a zero byte where there is none yet.
  Uint8List encode() => _cat([
    body,
    for (final s in sigs) s == null ? _u8(0) : _cat([_u8(1), s.publicKey, s.sig]),
  ]);

  /// How far the trade has come, from what a device holds. [now] is the
  /// device's clock, in unix seconds. Throws if the trade cannot settle as it
  /// is: then do not sign it, and hand nothing over for it.
  Assessment assess(Map<int, List<int>> keys, Holding h, {required int now}) {
    final given = _check(this, keys, h.boxes);
    final receipt = h.receipt;
    if (receipt != null) {
      if (!_same(receipt.trade, id) || receipt.keyId != given[0].keyId) throw HoneypotError.receipt;
      receipt.verify(keys);
      return Assessment(Status.settled, expires);
    }
    // Locks count before anyone signs: one can show that a box was opened.
    var deadline = expires;
    final unlocked = <Uint8List>[];
    for (var i = 0; i < gives.length; i++) {
      final until = _lockedUntil(keys, h, this, gives[i], given[i], now);
      if (until == 0) {
        unlocked.add(gives[i].box);
      } else {
        deadline = min(deadline, until);
      }
    }
    final signed = sigs.where((s) => s != null).length;
    if (now >= expires) return Assessment(Status.expired, expires);
    if (signed < 2) return Assessment(signed == 0 ? Status.draft : Status.offered, expires);
    if (unlocked.isNotEmpty || now < notBefore) return Assessment(Status.accepted, expires, List.unmodifiable(unlocked));
    return Assessment(Status.locked, deadline);
  }
}

/// A box a party puts into a trade, as its holder has it, its open key if it
/// was opened, and its lock if it has one for the other party.
class Lot {
  const Lot(this.box, {this.openKey, this.lock});

  final Box box;
  final List<int>? openKey;
  final Lock? lock;
}

/// Writes down a trade, unsigned: holder [a] gives [fromA] to holder [b], and
/// [b] gives [fromB] to [a], between [notBefore] and [expires], in unix
/// seconds. Each box must be held by the party that gives it, and each open
/// key must be the box's own. It does not verify the boxes against the issuer:
/// [Trade.assess] does.
Trade newTrade({
  required List<int> a,
  required List<int> b,
  List<Lot> fromA = const [],
  List<Lot> fromB = const [],
  required int notBefore,
  required int expires,
  String memo = '',
}) {
  final parties = [Uint8List.fromList(a), Uint8List.fromList(b)];
  final gives = <Give>[];
  for (final (from, lots) in [(0, fromA), (1, fromB)]) {
    for (final lot in lots) {
      if (!_same(_holderOf(lot.box), parties[from])) throw HoneypotError.notOwner;
      final key = lot.openKey;
      if (key != null) lot.box.verifyKey(key);
      final l = lot.lock;
      final fits =
          l == null ||
          (_same(l.box, lot.box.id) && l.revision == lot.box.revision && _same(l.holder, parties[from]) && _same(l.counterparty, parties[1 - from]));
      if (!fits) throw HoneypotError.lock;
      gives.add(
        Give(box: lot.box.id, revision: lot.box.revision, from: from, openKey: key == null ? null : Uint8List.fromList(key), reservation: l?.reservation),
      );
    }
  }
  gives.sort((x, y) => _compare(x.box, y.box));
  final t = Trade(notBefore: notBefore, expires: expires, parties: List.unmodifiable(parties), memo: memo, gives: List.unmodifiable(gives));
  _checkForm(t);
  return t;
}

/// Decodes one trade and checks its form. It does not verify the signatures:
/// [Trade.assess] does.
Trade decodeTrade(List<int> raw) {
  final r = _Reader(raw)..tag(tagTrade);
  final notBefore = r.time();
  final expires = r.time();
  final parties = List<Uint8List>.unmodifiable([r.take(32), r.take(32)]);
  final memo = r.take(r.u16());
  final n = r.u8();
  final gives = <Give>[];
  for (var i = 0; i < n && r.err == null; i++) {
    final box = r.take(32);
    final revision = r.u32();
    final from = r.u8();
    final openKey = r.flag() ? r.take(keySize) : null;
    gives.add(Give(box: box, revision: revision, from: from, openKey: openKey, reservation: r.flag() ? r.take(32) : null));
  }
  final sigs = [for (var i = 0; i < 2; i++) r.flag() ? Signature(r.take(publicKeySize), r.take(sigSize)) : null];
  r.done();
  final text = _text(memo);
  if (text == null) throw HoneypotError.trade;
  final t = Trade(notBefore: notBefore, expires: expires, parties: parties, memo: text, gives: List.unmodifiable(gives), sigs: List.unmodifiable(sigs));
  _checkForm(t);
  return t;
}

/// The rules that give a trade one byte form, whoever signed it.
void _checkForm(Trade t) {
  final ok =
      t.parties.length == 2 &&
      t.sigs.length == 2 &&
      t.parties.every((p) => p.length == 32) &&
      !_same(t.parties[0], t.parties[1]) &&
      0 <= t.notBefore &&
      t.notBefore < t.expires &&
      t.expires <= maxTime &&
      _validString(t.memo) &&
      utf8.encode(t.memo).length <= 65535 &&
      t.gives.isNotEmpty &&
      t.gives.length <= 255;
  if (!ok) throw HoneypotError.trade;
  for (var i = 0; i < t.gives.length; i++) {
    final g = t.gives[i];
    final key = g.openKey;
    final fine =
        g.box.length == 32 &&
        (g.from == 0 || g.from == 1) &&
        g.revision >= 0 &&
        g.revision <= 0xffffffff &&
        (key == null || key.length == keySize) &&
        (g.reservation == null || g.reservation!.length == 32) &&
        (i == 0 || _compare(g.box, t.gives[i - 1].box) > 0);
    if (!fine) throw HoneypotError.trade;
  }
}

/// Everything about a trade that needs no book: its form, every signature it
/// has, and that the boxes are the ones it gives, at its revisions, genuine,
/// held by the party that gives them, with their own open keys. It returns the
/// boxes in the order of the gives.
List<Box> _check(Trade t, Map<int, List<int>> keys, List<Box> boxes) {
  _checkForm(t);
  final body = t.body;
  for (var i = 0; i < 2; i++) {
    final s = t.sigs[i];
    if (s != null && !s._verify(t.parties[i], body)) throw HoneypotError.signature;
  }
  if (boxes.length != t.gives.length) throw HoneypotError.mismatch;
  final byId = {for (final b in boxes) toHex(b.id): b};
  return [for (final g in t.gives) _given(t, g, byId[toHex(g.box)], keys)];
}

Box _given(Trade t, Give g, Box? b, Map<int, List<int>> keys) {
  if (b == null || b.revision != g.revision) throw HoneypotError.mismatch;
  b.verify(keys);
  if (!_same(_holderOf(b), t.parties[g.from])) throw HoneypotError.notOwner;
  final key = g.openKey;
  if (key != null) b.verifyKey(key);
  return b;
}

/// How far a trade has come, as far as a party can tell from what it holds,
/// with no issuer to ask (spec "Status"). There is one instance of each, so
/// compare with ==.
final class Status {
  Status._(this.name);

  /// The status as the spec and the vectors name it.
  final String name;

  /// Nobody has signed it yet.
  static final draft = Status._('draft');

  /// One party signed it, and is bound by it until it expires. The other has
  /// not signed, as far as this copy shows.
  static final offered = Status._('offered');

  /// Both signed it, but it is not locked, or its window has not begun. It is
  /// not final: a box can still move first, and then the trade fails. Hand
  /// nothing over outside the system on the strength of it.
  static final accepted = Status._('accepted');

  /// Both signed it, its window is open, and every box in it is locked for
  /// its receiver under a reservation this device holds. It settles if it
  /// reaches the issuer before [Assessment.deadline].
  static final locked = Status._('locked');

  /// The issuer's receipt says it settled. Final.
  static final settled = Status._('settled');

  /// Its window is over and this copy has no receipt. It either settled in
  /// time, or it never will: only the issuer can tell which.
  static final expired = Status._('expired');

  /// Every status, in order.
  static final List<Status> values = List.unmodifiable([draft, offered, accepted, locked, settled, expired]);

  @override
  String toString() => name;
}

/// What a device holds about a trade, for [Trade.assess].
class Holding {
  const Holding({required this.boxes, this.locks = const [], this.receipt, this.reservations = const []});

  /// The boxes the trade gives, as they were given.
  final List<Box> boxes;

  /// Locks of those boxes.
  final List<Lock> locks;

  /// The issuer's receipt, once there is one.
  final Receipt? receipt;

  /// Those in the device's store that this trade may spend: made by the
  /// device, or of a lock it took, and spent on no other trade (spec "The
  /// device"). A lock counts only under one of them, so a device that lost its
  /// store sees nothing as locked.
  final List<List<int>> reservations;
}

/// What a party can know about a trade offline.
class Assessment {
  const Assessment(this.status, this.deadline, [this.unlocked = const []]);

  final Status status;

  /// When it stops being able to settle, by the issuer's clock: the first of
  /// its locks to expire for [Status.locked], and [Trade.expires] otherwise.
  final int deadline;

  /// The boxes with no lock that counts, for [Status.accepted].
  final List<Uint8List> unlocked;
}

/// How long a give is locked for its receiver, by a lock the issuer signed
/// under the reservation the trade names for it, which the device holds: 0 if
/// it is not. A genuine lock that shows a box given sealed was opened means the
/// trade can never settle.
int _lockedUntil(Map<int, List<int>> keys, Holding h, Trade t, Give g, Box b, int now) {
  var until = 0;
  final named = g.reservation;
  for (final l in h.locks) {
    if (!_same(l.box, g.box) || l.keyId != b.keyId || !l._genuine(keys)) continue;
    if (l.opened && g.openKey == null) throw HoneypotError.opened;
    final applies =
        named != null &&
        _same(l.reservation, named) &&
        h.reservations.any((r) => _same(r, named)) &&
        l.revision == g.revision &&
        _same(l.holder, t.parties[g.from]) &&
        _same(l.counterparty, t.parties[1 - g.from]) &&
        now < l.expires;
    if (applies) until = max(until, l.expires);
  }
  return until;
}

/// The proof that a holder tried to trade one box twice: it signed both
/// trades, each giving the same box at the same revision, to two different
/// counterparties, in windows that overlap. Returns that holder, or null.
/// Anyone can check it, with nothing but the two trades. Trades of one box
/// with the same counterparty are no proof: that counterparty signed both too.
Uint8List? equivocates(Trade x, Trade y) {
  try {
    _checkForm(x);
    _checkForm(y);
  } on HoneypotError {
    return null;
  }
  if (x.notBefore >= y.expires || y.notBefore >= x.expires) return null;
  for (final gx in x.gives) {
    for (final gy in y.gives) {
      final holder = x.parties[gx.from];
      final same =
          _same(gx.box, gy.box) && gx.revision == gy.revision && _same(holder, y.parties[gy.from]) && !_same(x.parties[1 - gx.from], y.parties[1 - gy.from]);
      if (same && _signedBy(x, gx.from, holder) && _signedBy(y, gy.from, holder)) return holder;
    }
  }
  return null;
}

bool _signedBy(Trade t, int party, List<int> holder) {
  final s = t.sigs[party];
  return s != null && s._verify(holder, t.body);
}
