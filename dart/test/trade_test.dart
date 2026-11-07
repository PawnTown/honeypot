// Holders, trades, locks and settling: the Go tests in trade_test.go.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:honeypot/honeypot.dart';
import 'package:pqcrypto/pqcrypto.dart' show DilithiumParams, MlDsa;
import 'package:test/test.dart';

import 'helpers.dart';

const t0 = 1767225600; // 2026-01-01, when the tests trade
const day = 86400;

final _holders = <String, Holder>{};
Holder holderOf(String name) => _holders.putIfAbsent(name, () => Holder(seed('honeypot test $name')));

/// A chest that belongs to a holder key.
Spec held(Holder h) => withProps({propHolder: toHex(h.id)});

/// Everything a trade between alice and bob needs: alice's sword, bob's shield,
/// which he opened, and his gem, sealed under the key of another season. Each
/// of them made a reservation, for the other to lock under.
class Market {
  Market() {
    sword = sealAt(issuer, 'sword', held(alice), utf8.encode('wooden sword'));
    shield = sealAt(issuer, 'shield', held(bob), utf8.encode('silver shield'));
    gem = sealAt(season, 'gem', held(bob), utf8.encode('gem'));
  }

  final issuer = issuerOf();
  final season = issuerOf(2, 'honeypot test season 2');
  final alice = holderOf('alice'), bob = holderOf('bob'), carol = holderOf('carol');
  final aliceRes = entropyOf('alice reservation'), bobRes = entropyOf('bob reservation');
  var now = t0;
  late final book = MemBook(clock: () => now);
  late final Box sword, shield, gem;
  late final Uint8List shieldKey;
  late final Map<int, List<int>> keys = {...issuer.keys, ...season.keys};

  Future<Market> ready() async {
    shieldKey = await issuer.release(book, shield, toHex(bob.id));
    return this;
  }

  List<Box> get boxes => [sword, shield, gem];

  /// Alice's sword for bob's shield and gem, and 5 EUR, for a day. With locks
  /// (sword, shield, gem), the trade relies on them.
  Trade terms({String memo = 'bob also pays 5 EUR', List<Lock> locks = const []}) {
    Lock? at(int i) => i < locks.length ? locks[i] : null;
    return newTrade(
      a: alice.id,
      b: bob.id,
      fromA: [Lot(sword, lock: at(0))],
      fromB: [
        Lot(shield, openKey: shieldKey, lock: at(1)),
        Lot(gem, lock: at(2)),
      ],
      notBefore: t0,
      expires: t0 + day,
      memo: memo,
    );
  }

  Trade signed([List<Lock> locks = const []]) => bob.sign(alice.sign(terms(locks: locks)));

  Future<Settled> settleIt(Trade t, [List<Box>? those]) => settle(book, t, those ?? boxes, [issuer, season]);

  /// A trade in which alice gives her sword to someone, for nothing in the
  /// system, relying on a lock if one is given.
  Trade sale(Holder to, int notBefore, int expires, [String memo = '', Lock? lock]) => to.sign(
    alice.sign(
      newTrade(
        a: alice.id,
        b: to.id,
        fromA: [Lot(sword, lock: lock)],
        notBefore: notBefore,
        expires: expires,
        memo: memo,
      ),
    ),
  );

  /// Every box of the trade locked for its receiver, under the receiver's
  /// reservation.
  Future<List<Lock>> locks(int sword, int shield, int gem) async => [
    await issuer.lock(book, this.sword, alice.id, bob.id, bobRes, sword),
    await issuer.lock(book, this.shield, bob.id, alice.id, aliceRes, shield),
    await season.lock(book, this.gem, bob.id, alice.id, aliceRes, gem),
  ];

  /// What either device holds: the boxes, the locks, and both reservations.
  Holding holding({List<Lock> locks = const [], Receipt? receipt, List<List<int>>? reservations, List<Box>? those}) =>
      Holding(boxes: those ?? boxes, locks: locks, receipt: receipt, reservations: reservations ?? [aliceRes, bobRes]);

  Assessment assess(Trade t, {List<Lock> locks = const [], Receipt? receipt, List<List<int>>? reservations, int at = t0}) => t.assess(
    keys,
    holding(locks: locks, receipt: receipt, reservations: reservations),
    now: at,
  );

  /// A lock the issuer signed with something changed.
  Lock relock(
    Lock l, {
    Uint8List? holder,
    Uint8List? counterparty,
    Uint8List? reservation,
    int? revision,
    Uint8List? box,
    int? expires,
    bool? opened,
    int? keyId,
  }) {
    final out = Lock(
      keyId: keyId ?? l.keyId,
      box: box ?? l.box,
      revision: revision ?? l.revision,
      holder: holder ?? l.holder,
      counterparty: counterparty ?? l.counterparty,
      reservation: reservation ?? l.reservation,
      expires: expires ?? l.expires,
      opened: opened ?? l.opened,
      sig: Uint8List(0),
    );
    return Lock(
      keyId: out.keyId,
      box: out.box,
      revision: out.revision,
      holder: out.holder,
      counterparty: out.counterparty,
      reservation: out.reservation,
      expires: out.expires,
      opened: out.opened,
      sig: (out.keyId == 1 ? issuer : season).sign(out.signed),
    );
  }
}

Future<Market> market() => Market().ready();

String hex(List<int> b) => toHex(b);

void main() {
  test('holders', () {
    expect(() => Holder(Uint8List(31)), fails(HoneypotError.keySize));
    final a = Holder(seed('a')), again = Holder(seed('a')), b = Holder(seed('b'));
    expect(a.publicKey, again.publicKey);
    expect(a.publicKey, isNot(b.publicKey));
    expect(a.publicKey, hasLength(publicKeySize));
    expect(a.id, holderId(a.publicKey));
    expect(a.id, isNot(sha256(a.publicKey)));
    expect(a.publicKey, isNot(Issuer(1, seed('a')).publicKey));
  });

  test('a holder proves its key belongs to an account', () {
    final a = Holder(seed('a')), b = Holder(seed('b'));
    final sig = a.prove('alice');
    expect(verifyProof(a.publicKey, 'alice', sig), isTrue);
    expect(hex(a.prove('alice')), hex(sig));
    expect(verifyProof(a.publicKey, 'mallory', sig), isFalse);
    expect(verifyProof(b.publicKey, 'alice', sig), isFalse);
    expect(verifyProof(a.publicKey, 'x' * 256, sig), isFalse);
    expect(verifyProof(a.publicKey, '\uD800', sig), isFalse);
    expect(() => a.prove('x' * 256), fails(HoneypotError.trade));
  });

  test('only a box with a holder and no userId can be traded', () async {
    final m = await market();
    final id = hex(m.alice.id);
    for (final props in <Map<String, String>>[
      {},
      {propHolder: id, propUser: 'alice'},
      {propHolder: id.toUpperCase()},
      {propHolder: id.substring(2)},
      {propHolder: 'zz${id.substring(2)}'},
      {propUser: 'alice'},
    ]) {
      final b = sealAt(m.issuer, 'x', withProps(props), []);
      expect(() => newTrade(a: m.alice.id, b: m.bob.id, fromA: [Lot(b)], notBefore: t0, expires: t0 + day), fails(HoneypotError.holder));
      await expectLater(m.issuer.lock(m.book, b, m.alice.id, m.bob.id, m.bobRes, t0 + day), fails(HoneypotError.holder));
    }
  });

  test('newTrade', () async {
    final m = await market();
    final t = m.terms();
    expect(t.gives, hasLength(3));
    for (var i = 1; i < 3; i++) {
      expect(hex(t.gives[i - 1].box).compareTo(hex(t.gives[i].box)), lessThan(0));
    }
    for (final g in t.gives) {
      if (hex(g.box) == hex(m.sword.id)) expect((g.from, g.openKey, g.reservation), (0, null, null));
      if (hex(g.box) == hex(m.shield.id)) expect((g.from, hex(g.openKey!)), (1, hex(m.shieldKey)));
      if (hex(g.box) == hex(m.gem.id)) expect((g.from, g.openKey), (1, null));
    }
    expect(t.reservations, isEmpty);
    final locks = await m.locks(t0 + day, t0 + day, t0 + day);
    expect(m.terms(locks: locks).reservations.map(hex).toSet(), {hex(m.aliceRes), hex(m.bobRes)});
    for (final bad in [locks[1], m.relock(locks[0], counterparty: m.carol.id), m.relock(locks[0], holder: m.bob.id), m.relock(locks[0], revision: 1)]) {
      expect(
        () => newTrade(
          a: m.alice.id,
          b: m.bob.id,
          fromA: [Lot(m.sword, lock: bad)],
          notBefore: t0,
          expires: t0 + day,
        ),
        fails(HoneypotError.lock),
      );
    }

    Trade make({List<Lot>? fromA, List<Lot>? fromB, List<int>? b, int notBefore = t0, int expires = t0 + day, String memo = ''}) =>
        newTrade(a: m.alice.id, b: b ?? m.bob.id, fromA: fromA ?? [Lot(m.sword)], fromB: fromB ?? [], notBefore: notBefore, expires: expires, memo: memo);
    expect(() => make(fromA: [Lot(m.gem)]), fails(HoneypotError.notOwner));
    expect(() => make(fromB: [Lot(m.shield, openKey: m.issuer.key(m.sword))]), fails(HoneypotError.wrongKey));
    expect(() => make(fromB: [Lot(m.gem), Lot(m.gem)]), fails(HoneypotError.trade));
    expect(() => make(fromA: []), fails(HoneypotError.trade));
    expect(() => make(expires: t0), fails(HoneypotError.trade));
    expect(() => make(notBefore: -1), fails(HoneypotError.trade));
    expect(() => make(expires: maxTime + 1), fails(HoneypotError.trade));
    expect(make(expires: maxTime).expires, maxTime);
    expect(() => make(b: m.alice.id), fails(HoneypotError.trade));
    expect(() => make(memo: '\uD800'), fails(HoneypotError.trade));
    expect(() => make(memo: 'm' * 65536), fails(HoneypotError.trade));
    expect(make(memo: 'm' * 65535).memo, hasLength(65535));

    // Rules newTrade cannot break by itself, on a trade made by hand.
    Trade by({List<Give>? gives, List<Uint8List>? parties, List<Signature?>? sigs}) =>
        Trade(notBefore: t0, expires: t0 + day, parties: parties ?? t.parties, gives: gives ?? t.gives, sigs: sigs ?? const [null, null]);
    final g = t.gives[0];
    Give give({Uint8List? box, int? revision, int? from, Uint8List? openKey, Uint8List? reservation}) => Give(
      box: box ?? g.box,
      revision: revision ?? g.revision,
      from: from ?? g.from,
      openKey: openKey ?? g.openKey,
      reservation: reservation ?? g.reservation,
    );
    for (final bad in [
      by(parties: [m.alice.id]),
      by(parties: [m.alice.id, Uint8List(31)]),
      by(sigs: const [null]),
      by(gives: [give(from: 2)]),
      by(gives: [give(from: -1)]),
      by(gives: [give(box: Uint8List(31))]),
      by(gives: [give(revision: -1)]),
      by(gives: [give(revision: 0x100000000)]),
      by(gives: [give(openKey: Uint8List(31))]),
      by(gives: [give(reservation: Uint8List(31))]),
      by(gives: [t.gives[1], t.gives[0]]),
    ]) {
      expect(() => m.alice.sign(bad), fails(HoneypotError.trade));
    }
    expect(m.alice.sign(by(gives: [give(revision: 0xffffffff, reservation: m.bobRes)])).gives[0].revision, 0xffffffff);
    List<Give> many(int n) => [for (var i = 0; i < n; i++) Give(box: Uint8List(32)..[0] = i, revision: 0, from: 0)];
    expect(m.alice.sign(by(gives: many(255))).gives, hasLength(255));
    expect(() => m.alice.sign(by(gives: many(256))), fails(HoneypotError.trade));
  });

  test('a trade has one byte form, and every byte is signed', () async {
    final m = await market();
    final draft = m.terms(locks: await m.locks(t0 + day, t0 + day, t0 + day));
    final half = m.alice.sign(draft);
    final full = m.bob.sign(half);
    expect(hex(draft.id), hex(full.id));
    for (final t in [draft, half, full, m.bob.sign(draft), m.signed()]) {
      final got = decodeTrade(t.encode());
      expect(hex(got.encode()), hex(t.encode()));
      expect(got.memo, t.memo);
    }
    final raw = full.encode();
    expect(() => decodeTrade([]), fails(HoneypotError.short));
    expect(() => decodeTrade([...ascii.encode('HPTRD999'), ...raw.sublist(8)]), fails(HoneypotError.tag));
    expect(() => decodeTrade([...raw, 0]), fails(HoneypotError.trailing));
    for (var n = 0; n < raw.length; n += 97) {
      expect(() => decodeTrade(raw.sublist(0, n)), throwsA(isA<HoneypotError>()), reason: 'cut at $n');
    }
    final body = draft.body;
    final first = 8 + 8 + 8 + 64 + 2 + utf8.encode(draft.memo).length + 1;
    final keyed = draft.gives[0].openKey == null ? 0 : 32;
    expect(() => decodeTrade([...body, 2, 0]), fails(HoneypotError.trade));
    expect(() => decodeTrade([...body, 0, 2]), fails(HoneypotError.trade));
    expect(() => decodeTrade(Uint8List.fromList(body)..[first + 37] = 2), fails(HoneypotError.trade));
    expect(() => decodeTrade(Uint8List.fromList(body)..[first + 38 + keyed] = 2), fails(HoneypotError.trade));
    expect(() => decodeTrade([...body.sublist(0, first - 1), 0, 0, 0]), fails(HoneypotError.trade));
    expect(() => decodeTrade([...body.sublist(0, 8), ...body.sublist(16, 24), ...body.sublist(8, 16), ...body.sublist(24), 0, 0]), fails(HoneypotError.trade));
    expect(() => decodeTrade(Uint8List.fromList([...body, 0, 0])..[16] = 0x20), fails(HoneypotError.trade));
    expect(() => decodeTrade(Uint8List.fromList([...body, 0, 0])..[first - 2] = 0xff), fails(HoneypotError.trade));
    for (var i = 0; i < body.length; i += 3) {
      try {
        decodeTrade(flip(raw, i)).assess(m.keys, m.holding(), now: t0);
      } on HoneypotError {
        continue;
      }
      fail('flipped byte $i still assesses');
    }
  });

  test('signing', () async {
    final m = await market();
    final t = m.terms();
    expect(() => m.carol.sign(t), fails(HoneypotError.notParty));
    final a = m.alice.sign(t);
    expect((a.sigs[0] != null, a.sigs[1], t.sigs[0]), (true, null, null));
    final b = m.bob.sign(t);
    expect((b.sigs[0], b.sigs[1] != null), (null, true));
    expect(hex(m.alice.sign(t).encode()), hex(a.encode()));
  });

  test('status', () async {
    final m = await market();
    final locks = await m.locks(t0 + 3600, t0 + 7200, t0 + 2 * day);
    final draft = m.terms(locks: locks);
    final full = m.bob.sign(m.alice.sign(draft));
    for (final (t, ls, reservations, at, status) in [
      (draft, locks, null, t0, Status.draft),
      (m.alice.sign(draft), locks, null, t0, Status.offered),
      (m.bob.sign(draft), locks, null, t0, Status.offered),
      (full, const <Lock>[], null, t0, Status.accepted),
      (full, locks, const <List<int>>[], t0, Status.accepted),
      (full, locks, null, t0 - 1, Status.accepted),
      (full, locks, null, t0 + day, Status.expired),
      (m.alice.sign(draft), const <Lock>[], null, t0 + 2 * day, Status.expired),
      (m.signed(), locks, null, t0, Status.accepted),
    ]) {
      final a = m.assess(t, locks: ls, reservations: reservations, at: at);
      expect((a.status, a.deadline), (status, t0 + day));
    }
    expect(m.assess(full).unlocked, hasLength(3));

    final locked = m.assess(full, locks: locks);
    expect((locked.status, locked.deadline, locked.unlocked.length), (Status.locked, t0 + 3600, 0));
    final noSword = m.assess(full, locks: locks.sublist(1));
    expect((noSword.status, noSword.unlocked.map(hex).join()), (Status.accepted, hex(m.sword.id)));
    expect(m.assess(full, locks: locks, at: t0 + 3600).status, Status.accepted);
    final onlyAlice = m.assess(full, locks: locks, reservations: [m.aliceRes]);
    expect((onlyAlice.status, onlyAlice.unlocked.map(hex).join()), (Status.accepted, hex(m.sword.id)));

    final done = await m.settleIt(full);
    for (final t in [full, m.alice.sign(draft), draft]) {
      expect(m.assess(t, receipt: done.receipt, at: t0 + 30 * day).status, Status.settled);
    }
  });

  test('which locks count', () async {
    final m = await market();
    final locks = await m.locks(t0 + 2 * day, t0 + 2 * day, t0 + 2 * day);
    final full = m.signed(locks);
    expect((m.assess(full, locks: locks).status, m.assess(full, locks: locks).deadline), (Status.locked, t0 + day));
    List<Lock> only(Lock sword) => [sword, locks[1], locks[2]];
    final l = locks[0];
    final forged = Lock(
      keyId: l.keyId,
      box: l.box,
      revision: l.revision,
      holder: l.holder,
      counterparty: l.counterparty,
      reservation: l.reservation,
      expires: l.expires,
      opened: l.opened,
      sig: flip(l.sig, 0),
    );
    for (final bad in [
      forged,
      m.relock(l, keyId: 2),
      m.relock(l, counterparty: m.carol.id),
      m.relock(l, holder: m.carol.id),
      m.relock(l, revision: 1),
      m.relock(l, box: m.shield.id),
      m.relock(l, reservation: m.aliceRes),
      m.relock(l, expires: t0),
    ]) {
      final a = m.assess(full, locks: only(bad));
      expect((a.status, a.unlocked.map(hex).join()), (Status.accepted, hex(m.sword.id)));
    }
    final opened = m.relock(l, opened: true, counterparty: m.carol.id);
    for (final t in [full, m.terms()]) {
      expect(() => m.assess(t, locks: only(opened)), fails(HoneypotError.opened));
    }
    expect([for (final l in locks) l.opened], [false, true, false]);
  });

  test('what assess refuses', () async {
    final m = await market();
    final full = m.signed();
    final rewritten = await m.issuer.rewrite(MemLedger(), m.sword, m.sword.props);
    Assessment with_(List<Box> boxes) => full.assess(m.keys, m.holding(those: boxes), now: t0);
    for (final boxes in [
      [m.sword, m.shield],
      [...m.boxes, m.sword],
      [m.sword, m.sword, m.gem],
      [rewritten, m.shield, m.gem],
      [sealAt(issuerOf(1, otherTag), 'sword', held(m.alice), utf8.encode('wooden sword')), m.shield, m.gem],
    ]) {
      expect(() => with_(boxes), fails(HoneypotError.mismatch));
    }
    expect(() => with_([m.sword.copyWith(sig: Uint8List(sigSize)), m.shield, m.gem]), fails(HoneypotError.signature));
    expect(() => full.assess(m.issuer.keys, m.holding(), now: t0), fails(HoneypotError.unknownKey));
    Box resigned(Box b, Map<String, String> props) {
      final out = b.copyWith(props: props);
      return out.copyWith(sig: m.issuer.signBox(out));
    }

    expect(
      () => with_([
        resigned(m.sword, {propHolder: hex(m.carol.id)}),
        m.shield,
        m.gem,
      ]),
      fails(HoneypotError.notOwner),
    );
    expect(
      () => with_([
        resigned(m.sword, {propHolder: hex(m.alice.id), propUser: 'alice'}),
        m.shield,
        m.gem,
      ]),
      fails(HoneypotError.holder),
    );

    final wrongKey = Trade(
      notBefore: full.notBefore,
      expires: full.expires,
      parties: full.parties,
      gives: [for (final g in full.gives) Give(box: g.box, revision: g.revision, from: g.from, openKey: g.openKey == null ? null : m.issuer.key(m.sword))],
    );
    expect(() => wrongKey.assess(m.keys, m.holding(), now: t0), fails(HoneypotError.wrongKey));

    final bobs = full.sigs[1]!;
    final carols = m.carol.sign(newTrade(a: m.alice.id, b: m.carol.id, fromA: [Lot(m.sword)], notBefore: t0, expires: t0 + day)).sigs[1]!;
    final other = m.bob.sign(m.terms(memo: 'something else')).sigs[1]!;
    final noContext = MlDsa.signDeterministic(
      MlDsa.generateKeyPairSeeded(
        DilithiumParams.mlDsa65,
        crypto.Hmac(crypto.sha256, seed('honeypot test bob')).convert(utf8.encode('HPHSGN01')).bytes as Uint8List,
      ).$2,
      full.body,
      DilithiumParams.mlDsa65,
    );
    for (final s in [Signature(bobs.publicKey, flip(bobs.sig, 0)), carols, other, Signature(bobs.publicKey, noContext)]) {
      final bad = full.withSig(1, s);
      expect(() => bad.assess(m.keys, m.holding(), now: t0), fails(HoneypotError.signature));
      await expectLater(m.settleIt(bad), fails(HoneypotError.signature));
    }

    final done = await m.settleIt(full);
    final r = done.receipt;
    for (final (bad, error) in [
      (Receipt(keyId: r.keyId, trade: flip(r.trade, 0), settledAt: r.settledAt, sig: r.sig), HoneypotError.receipt),
      (Receipt(keyId: 3 - r.keyId, trade: r.trade, settledAt: r.settledAt, sig: r.sig), HoneypotError.receipt),
      (Receipt(keyId: r.keyId, trade: r.trade, settledAt: r.settledAt, sig: Uint8List(sigSize)), HoneypotError.signature),
    ]) {
      expect(() => m.assess(full, receipt: bad), fails(error));
    }
  });

  test('settling', () async {
    final m = await market();
    final full = m.signed();
    final done = await m.settleIt(full);
    expect((done.receipt.settledAt, hex(done.receipt.trade)), (t0, hex(full.id)));
    done.receipt.verify(m.keys);
    expect(hex(decodeReceipt(done.receipt.encode()).encode()), hex(done.receipt.encode()));
    final receivers = {hex(m.sword.id): m.bob, hex(m.shield.id): m.alice, hex(m.gem.id): m.alice};
    final old = {for (final b in m.boxes) hex(b.id): b};
    for (var i = 0; i < done.boxes.length; i++) {
      final b = done.boxes[i];
      final before = old[hex(b.id)]!;
      expect(hex(b.id), hex(full.gives[i].box));
      b.verify(m.keys);
      expect((b.supersedes(before), b.revision), (true, before.revision + 1));
      expect(b.props, {propHolder: hex(receivers[hex(b.id)]!.id)});
    }
    expect(m.sword.props[propHolder], hex(m.alice.id));
    expect(done.receipt.keyId, done.boxes[0].keyId);

    final again = await m.settleIt(full);
    expect(hex(again.receipt.encode()), hex(done.receipt.encode()));
    expect([for (final b in again.boxes) hex(b.encode())], [for (final b in done.boxes) hex(b.encode())]);

    final gem = done.boxes.firstWhere((b) => hex(b.id) == hex(m.gem.id));
    await expectLater(m.season.release(m.book, m.gem, hex(m.bob.id)), fails(HoneypotError.stale));
    await expectLater(m.season.release(m.book, gem, hex(m.bob.id)), fails(HoneypotError.notOwner));
    expect(utf8.decode(gem.open(m.keys, await m.season.release(m.book, gem, hex(m.alice.id)))), 'gem');
    final shield = done.boxes.firstWhere((b) => hex(b.id) == hex(m.shield.id));
    expect(utf8.decode(shield.open(m.keys, m.shieldKey)), 'silver shield');

    final sword = done.boxes.firstWhere((b) => hex(b.id) == hex(m.sword.id));
    final onward = m.carol.sign(m.bob.sign(newTrade(a: m.bob.id, b: m.carol.id, fromA: [Lot(sword)], notBefore: t0, expires: t0 + day)));
    await settle(m.book, onward, [sword], [m.issuer]);
    expect(hex((await m.settleIt(full)).receipt.encode()), hex(done.receipt.encode()));
  });

  test('what settling refuses', () async {
    final m = await market();
    final full = m.signed();
    await expectLater(m.settleIt(m.alice.sign(m.terms())), fails(HoneypotError.unsigned));
    await expectLater(m.settleIt(full, [m.sword, m.shield]), fails(HoneypotError.mismatch));
    await expectLater(settle(m.book, full, m.boxes, [m.issuer]), fails(HoneypotError.unknownKey));
    expect(m.book.trades, 0);
    m.now = t0 - 1;
    await expectLater(m.settleIt(full), fails(HoneypotError.early));
    m.now = t0 + day;
    await expectLater(m.settleIt(full), fails(HoneypotError.expired));
    m.now = t0;
    await m.season.release(m.book, m.gem, hex(m.bob.id));
    await expectLater(m.settleIt(full), fails(HoneypotError.opened));
    expect((m.book.trades, m.book.length), (0, 2));
    await m.issuer.lock(m.book, m.sword, m.alice.id, m.carol.id, entropyOf('carol reservation'), t0 + day);
    await expectLater(m.settleIt(full), fails(HoneypotError.opened));
  });

  test('a box sold twice: the trade fails, with proof', () async {
    final m = await market();
    final withBob = m.signed();
    expect(m.assess(withBob).status, Status.accepted);
    final withCarol = m.sale(m.carol, t0, t0 + 2 * day, 'carol pays 50 EUR');
    await settle(m.book, withCarol, [m.sword], [m.issuer]);
    try {
      await m.settleIt(withBob);
      fail('settled');
    } on Conflict catch (c) {
      expect((c.moved.length, hex(c.moved[0].box), hex(c.proof!), c.error), (1, hex(m.sword.id), hex(c.moved[0].trade!), HoneypotError.equivocation));
      expect(c.toString(), 'honeypot: ${HoneypotError.equivocation.message}');
      expect(hex(equivocates(withBob, decodeTrade(c.proof!))!), hex(m.alice.id));
    }
    expect(m.book.length, 2);
  });

  test('every box that moved on is listed, so no proof hides behind another', () async {
    final m = await market();
    final withAlice = m.signed();
    await m.issuer.rewrite(m.book, m.sword, m.sword.props);
    final toCarol = m.carol.sign(m.bob.sign(newTrade(a: m.bob.id, b: m.carol.id, fromA: [Lot(m.gem)], notBefore: t0, expires: t0 + day)));
    await settle(m.book, toCarol, [m.gem], [m.season]);
    try {
      await m.settleIt(withAlice);
      fail('settled');
    } on Conflict catch (c) {
      expect((c.moved.length, c.error), (2, HoneypotError.equivocation));
      expect(hex(equivocates(withAlice, decodeTrade(c.proof!))!), hex(m.bob.id));
    }
  });

  test('a box that moved first, with no fraud', () async {
    var m = await market();
    m.now = t0 - 2 * day;
    await settle(m.book, m.sale(m.carol, t0 - 3 * day, t0 - day), [m.sword], [m.issuer]);
    m.now = t0;
    await expectLater(
      m.settleIt(m.signed()),
      throwsA(isA<Conflict>().having((c) => (c.proof, c.error, '$c'), 'error', (null, HoneypotError.spent, 'honeypot: ${HoneypotError.spent.message}'))),
    );

    m = await market();
    final first = m.signed();
    await m.settleIt(m.bob.sign(m.alice.sign(m.terms(memo: 'bob pays 6 EUR'))));
    await expectLater(m.settleIt(first), throwsA(isA<Conflict>().having((c) => c.proof, 'proof', null)));

    m = await market();
    await m.issuer.rewrite(m.book, m.sword, m.sword.props);
    await expectLater(m.settleIt(m.signed()), throwsA(isA<Conflict>().having((c) => (c.moved[0].trade, c.proof), 'trade', (null, null))));

    // A trade on record that does not decode, as after a broken backup.
    m = await market();
    await expectLater(settle(_JunkBook(m.book), m.signed(), m.boxes, [m.issuer, m.season]), throwsA(isA<Conflict>().having((c) => c.proof, 'proof', null)));
  });

  test('a trade that waits for another window cannot settle inside it', () async {
    final m = await market();
    final withBob = m.signed();
    final later = m.sale(m.carol, t0 + day, t0 + 2 * day);
    await expectLater(settle(m.book, later, [m.sword], [m.issuer]), fails(HoneypotError.early));
    expect(equivocates(withBob, later), isNull);
    await m.settleIt(withBob);
  });

  test('locks', () async {
    final m = await market();
    final l = await m.issuer.lock(m.book, m.sword, m.alice.id, m.bob.id, m.bobRes, t0 + day);
    l.verify(m.keys);
    expect(
      (hex(l.box), l.revision, hex(l.holder), hex(l.counterparty), hex(l.reservation), l.expires, l.opened),
      (hex(m.sword.id), 0, hex(m.alice.id), hex(m.bob.id), hex(m.bobRes), t0 + day, false),
    );
    expect(hex(decodeLock(l.encode()).encode()), hex(l.encode()));

    Future<Lock> lock(Box b, Holder holder, List<int> to, List<int> res, int expires, [Issuer? by]) =>
        (by ?? m.issuer).lock(m.book, b, holder.id, to, res, expires);
    await expectLater(lock(m.sword, m.bob, m.carol.id, m.bobRes, t0 + day), fails(HoneypotError.notOwner));
    await expectLater(lock(m.sword, m.alice, m.alice.id, m.bobRes, t0 + day), fails(HoneypotError.trade));
    await expectLater(lock(m.sword, m.alice, Uint8List(31), m.bobRes, t0 + day), fails(HoneypotError.trade));
    await expectLater(lock(m.sword, m.alice, m.bob.id, Uint8List(31), t0 + day), fails(HoneypotError.trade));
    await expectLater(lock(m.sword, m.alice, m.bob.id, m.bobRes, -1), fails(HoneypotError.trade));
    await expectLater(lock(m.sword, m.alice, m.bob.id, m.bobRes, maxTime + 1), fails(HoneypotError.trade));
    await expectLater(lock(m.gem, m.bob, m.alice.id, m.aliceRes, t0 + day), fails(HoneypotError.unknownKey));
    await expectLater(lock(sealAt(issuerOf(1, otherTag), 'x', held(m.alice), []), m.alice, m.bob.id, m.bobRes, t0 + day), fails(HoneypotError.signature));
    await expectLater(lock(m.shield, m.bob, m.alice.id, m.aliceRes, t0), fails(HoneypotError.expired));

    final same = await lock(m.sword, m.alice, m.bob.id, m.bobRes, t0 + day);
    final longer = await lock(m.sword, m.alice, m.bob.id, m.bobRes, t0 + 2 * day);
    final shorter = await lock(m.sword, m.alice, m.bob.id, m.bobRes, t0 + 3600);
    expect((hex(same.encode()), longer.expires, shorter.expires), (hex(l.encode()), t0 + 2 * day, t0 + 2 * day));

    await expectLater(lock(m.sword, m.alice, m.carol.id, m.bobRes, t0 + day), fails(HoneypotError.locked));
    await expectLater(lock(m.sword, m.alice, m.bob.id, m.aliceRes, t0 + day), fails(HoneypotError.locked));
    await expectLater(m.issuer.release(m.book, m.sword, hex(m.alice.id)), fails(HoneypotError.locked));
    await expectLater(m.issuer.rewrite(m.book, m.sword, m.sword.props), fails(HoneypotError.locked));
    await expectLater(settle(m.book, m.sale(m.carol, t0, t0 + day), [m.sword], [m.issuer]), fails(HoneypotError.locked));
    await expectLater(settle(m.book, m.sale(m.bob, t0, t0 + day, 'no lock'), [m.sword], [m.issuer]), fails(HoneypotError.locked));
    final other = m.relock(l, reservation: m.aliceRes);
    await expectLater(settle(m.book, m.sale(m.bob, t0, t0 + day, 'another lock', other), [m.sword], [m.issuer]), fails(HoneypotError.locked));
    await settle(m.book, m.sale(m.bob, t0, t0 + day, '', l), [m.sword], [m.issuer]);
    await expectLater(lock(m.sword, m.alice, m.bob.id, m.bobRes, t0 + day), fails(HoneypotError.stale));

    final shield = await lock(m.shield, m.bob, m.alice.id, m.aliceRes, t0 + day);
    expect(shield.opened, isTrue);
    expect(await m.issuer.release(m.book, m.shield, hex(m.bob.id)), m.shieldKey);
    m.now = t0 + day;
    await lock(m.shield, m.bob, m.carol.id, entropyOf('carol reservation'), t0 + 2 * day);
  });

  test('a locked trade holds, whatever the giver does', () async {
    final m = await market();
    m.now = t0 - 3600;
    final locks = await m.locks(t0 + day, t0 + day, t0 + day);
    m.now = t0;
    final withBob = m.signed(locks);
    expect(m.assess(withBob, locks: locks).status, Status.locked);
    await expectLater(settle(m.book, m.sale(m.carol, t0, t0 + day), [m.sword], [m.issuer]), fails(HoneypotError.locked));
    await expectLater(m.issuer.release(m.book, m.sword, hex(m.alice.id)), fails(HoneypotError.locked));
    await expectLater(m.issuer.rewrite(m.book, m.sword, {}), fails(HoneypotError.locked));
    await expectLater(m.issuer.lock(m.book, m.sword, m.alice.id, m.carol.id, entropyOf('carol reservation'), t0 + 2 * day), fails(HoneypotError.locked));
    await expectLater(settle(m.book, m.sale(m.bob, t0, t0 + day, 'for nothing'), [m.sword], [m.issuer]), fails(HoneypotError.locked));
    await expectLater(m.season.release(m.book, m.gem, hex(m.bob.id)), fails(HoneypotError.locked));
    m.now = t0 + day - 1;
    await m.settleIt(withBob);
  });

  test('a renegotiation cannot undo a locked trade', () async {
    final m = await market();
    final locks = await m.locks(t0 + day, t0 + day, t0 + day);
    final first = m.signed(locks);
    final second = m.alice.sign(
      newTrade(
        a: m.alice.id,
        b: m.bob.id,
        fromA: [Lot(m.sword, lock: locks[0])],
        notBefore: t0,
        expires: t0 + day,
        memo: 'bob pays 20 EUR',
      ),
    );
    final h = Holding(boxes: [m.sword], locks: locks);
    expect(second.assess(m.keys, h, now: t0).status, Status.offered);
    final full = m.bob.sign(second);
    expect(full.assess(m.keys, h, now: t0).status, Status.accepted);
    expect(full.reservations.map(hex), contains(hex(m.bobRes)));
    final unlocked = m.sale(m.bob, t0, t0 + day, 'bob pays 20 EUR');
    await expectLater(settle(m.book, unlocked, [m.sword], [m.issuer]), fails(HoneypotError.locked));
    await m.settleIt(first);
  });

  test('a lock already used, shown again with an old copy', () async {
    final m = await market();
    final l = await m.issuer.lock(m.book, m.sword, m.alice.id, m.bob.id, m.bobRes, t0 + day);
    await settle(m.book, m.sale(m.bob, t0, t0 + day, '', l), [m.sword], [m.issuer]);
    final again = m.sale(m.bob, t0, t0 + day, 'once more', l);
    expect(
      again
          .assess(
            m.keys,
            Holding(boxes: [m.sword], locks: [l]),
            now: t0,
          )
          .status,
      Status.accepted,
    );
    await expectLater(settle(m.book, again, [m.sword], [m.issuer]), throwsA(isA<Conflict>()));
  });

  test('a rewrite from a copy older than a trade is refused', () async {
    final m = await market();
    final done = await settle(m.book, m.sale(m.bob, t0, t0 + day), [m.sword], [m.issuer]);
    await expectLater(m.issuer.rewrite(m.book, m.sword, {propHolder: hex(m.carol.id)}), fails(HoneypotError.stale));
    final sword = done.boxes[0];
    final up = await m.issuer.rewrite(m.book, sword, {propHolder: hex(m.bob.id), 'level': '2'});
    expect(up.revision, 2);
    expect((await m.issuer.rewrite(m.book, sword, up.props)).revision, 3);
  });

  test('a trade whose window has not begun is not locked', () async {
    final m = await market();
    final locks = await m.locks(t0 + day, t0 + day, t0 + day);
    final t = m.bob.sign(
      m.alice.sign(
        newTrade(
          a: m.alice.id,
          b: m.bob.id,
          fromA: [Lot(m.sword, lock: locks[0])],
          fromB: [
            Lot(m.shield, openKey: m.shieldKey, lock: locks[1]),
            Lot(m.gem, lock: locks[2]),
          ],
          notBefore: t0 + day - 1,
          expires: t0 + day,
        ),
      ),
    );
    final early = m.assess(t, locks: locks);
    expect((early.status, early.unlocked.length), (Status.accepted, 0));
    expect(m.assess(t, locks: locks, at: t0 + day - 1).status, Status.locked);
  });

  test('decoding locks and receipts', () async {
    final m = await market();
    final l = await m.issuer.lock(m.book, m.sword, m.alice.id, m.bob.id, m.bobRes, t0 + day);
    final raw = l.encode();
    expect(() => decodeLock([...raw, 0]), fails(HoneypotError.trailing));
    expect(() => decodeLock([...ascii.encode('HPLCK999'), ...raw.sublist(8)]), fails(HoneypotError.tag));
    for (var n = 0; n < raw.length; n += 89) {
      expect(() => decodeLock(raw.sublist(0, n)), throwsA(isA<HoneypotError>()));
    }
    const holder = 8 + 1 + 32 + 4, counterparty = holder + 32, expires = counterparty + 64;
    expect(() => decodeLock(Uint8List.fromList(raw)..[expires + 8] = 2), fails(HoneypotError.trade));
    expect(() => decodeLock(Uint8List.fromList(raw)..[expires] = 1), fails(HoneypotError.trade));
    expect(
      () => decodeLock([...raw.sublist(0, counterparty), ...raw.sublist(holder, counterparty), ...raw.sublist(counterparty + 32)]),
      fails(HoneypotError.trade),
    );
    final opened = decodeLock(Uint8List.fromList(raw)..[expires + 8] = 1);
    expect(opened.opened, isTrue);
    expect(() => opened.verify(m.keys), fails(HoneypotError.signature));

    final done = await m.settleIt(m.sale(m.bob, t0, t0 + day, '', l), [m.sword]);
    final receipt = done.receipt.encode();
    expect(() => decodeReceipt([...receipt, 0]), fails(HoneypotError.trailing));
    expect(() => decodeReceipt(Uint8List.fromList(receipt)..[8 + 1 + 32] = 1), fails(HoneypotError.trade));
    for (var n = 0; n < receipt.length; n += 89) {
      expect(() => decodeReceipt(receipt.sublist(0, n)), throwsA(isA<HoneypotError>()));
    }
    expect(() => decodeLock(receipt), fails(HoneypotError.tag));
  });

  test('equivocation', () async {
    final m = await market();
    final withBob = m.signed();
    final withCarol = m.sale(m.carol, t0 + 3600, t0 + 2 * day);
    expect(hex(equivocates(withBob, withCarol)!), hex(m.alice.id));
    expect(hex(equivocates(withCarol, withBob)!), hex(m.alice.id));
    final unsigned = newTrade(a: m.alice.id, b: m.carol.id, fromA: [Lot(m.sword)], notBefore: t0, expires: t0 + day);
    final carolOnly = m.carol.sign(unsigned);
    final rewritten = await m.issuer.rewrite(MemLedger(), m.sword, m.sword.props);
    final nextRevision = m.alice.sign(newTrade(a: m.alice.id, b: m.carol.id, fromA: [Lot(rewritten)], notBefore: t0, expires: t0 + day));
    final reversed = m.alice.sign(newTrade(a: m.carol.id, b: m.alice.id, fromB: [Lot(m.sword)], notBefore: t0, expires: t0 + day));
    final malformed = Trade(notBefore: t0, expires: t0, parties: withCarol.parties, gives: withCarol.gives, sigs: withCarol.sigs);
    for (final (y, proof) in [
      (carolOnly, false),
      (carolOnly.withSig(0, withBob.sigs[0]!), false),
      (malformed, false),
      (m.sale(m.carol, t0 + day, t0 + 2 * day), false),
      (m.sale(m.carol, t0 - day, t0), false),
      (nextRevision, false),
      (m.sale(m.bob, t0, t0 + day), false),
      (reversed, true),
      (m.sale(m.carol, t0 + day - 1, t0 + 2 * day), true),
      (m.alice.sign(unsigned), true),
    ]) {
      expect(equivocates(withBob, y) != null, proof);
    }
  });

  test('one trade settles once, and one box moves once', () async {
    var m = await market();
    final full = m.signed();
    final receipts = await Future.wait([for (var i = 0; i < 4; i++) m.settleIt(full)]);
    expect({for (final r in receipts) hex(r.receipt.encode())}, hasLength(1));
    m = await market();
    var won = 0;
    for (var i = 0; i < 4; i++) {
      try {
        await settle(m.book, m.sale(m.bob, t0, t0 + day, 'offer $i'), [m.sword], [m.issuer]);
        won++;
      } on Conflict {
        continue;
      }
    }
    expect(won, 1);
  });

  test('status names', () {
    expect(Status.values.map((s) => '$s'), ['draft', 'offered', 'accepted', 'locked', 'settled', 'expired']);
  });

  test('the system clock', () {
    expect(MemBook().clock(), closeTo(DateTime.now().millisecondsSinceEpoch ~/ 1000, 5));
  });
}

/// A book whose record of a settled trade is broken.
class _JunkBook implements Book {
  _JunkBook(this.inner);

  final MemBook inner;

  @override
  String claim(Uint8List id, int revision, String owner) => inner.claim(id, revision, owner);

  @override
  int advance(Uint8List id, int revision) => inner.advance(id, revision);

  @override
  ({int expires, bool opened}) lock(Uint8List id, int revision, Uint8List to, Uint8List reservation, int expires) =>
      inner.lock(id, revision, to, reservation, expires);

  @override
  int settle(Settlement s) => throw Conflict([Moved(s.moves[0].box, utf8.encode('junk'))]);
}
