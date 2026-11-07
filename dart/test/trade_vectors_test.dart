// The trading vectors: every byte here must match the Go library, which writes
// them (go test . -update in go/).
import 'dart:convert';
import 'dart:io';

import 'package:honeypot/honeypot.dart';
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  final v = jsonDecode(File('../vectors/trade.json').readAsStringSync()) as Map<String, dynamic>;
  final issuers = {
    for (final i in (v['issuers'] as List).cast<Map<String, dynamic>>()) i['key_id'] as int: Issuer(i['key_id'] as int, fromHex(i['main_key'] as String)),
  };
  final keys = {for (final i in issuers.values) i.keyId: i.publicKey};
  final holders = (v['holders'] as Map<String, dynamic>).map((name, h) => MapEntry(name, Holder(fromHex(h['secret'] as String))));
  final boxVectors = (v['boxes'] as Map<String, dynamic>).cast<String, Map<String, dynamic>>();
  final boxes = boxVectors.map((name, b) => MapEntry(name, decodeBox(fromHex(b['box'] as String))));
  final trade = v['trade'] as Map<String, dynamic>;
  List<String> names(Object? list) => (list as List? ?? const []).cast<String>();
  final all = [
    for (final n in [...names(trade['from_a']), ...names(trade['from_b'])]) boxes[n]!,
  ];
  final locks = (v['locks'] as Map<String, dynamic>).map((name, s) => MapEntry(name, decodeLock(fromHex(s as String))));
  final receipt = decodeReceipt(fromHex(v['settled']['receipt'] as String));
  Trade decoded(String name) => decodeTrade(fromHex(trade[name] as String));
  final reservations = (v['reservations'] as Map<String, dynamic>).map((name, r) => MapEntry(name, fromHex(r as String)));

  test('holders', () {
    for (final MapEntry(key: name, value: h) in (v['holders'] as Map<String, dynamic>).entries) {
      expect(toHex(holders[name]!.publicKey), h['public'], reason: name);
      expect(toHex(holders[name]!.id), h['id'], reason: name);
      expect(toHex(holderId(fromHex(h['public'] as String))), h['id'], reason: name);
      expect(toHex(holders[name]!.prove(name)), h['proof'], reason: name);
      expect(verifyProof(fromHex(h['public'] as String), name, fromHex(h['proof'] as String)), isTrue, reason: name);
    }
  });

  test('boxes held by holder keys', () {
    for (final MapEntry(key: name, value: b) in boxVectors.entries) {
      final spec = withProps({propHolder: toHex(holders[b['holder']]!.id)});
      final sealed = issuers[b['key_id']]!.seal(spec, fromHex(b['payload'] as String), entropy: fromHex(b['entropy'] as String));
      expect(toHex(sealed.encode()), b['box'], reason: name);
      expect(toHex(sealed.id), b['box_id'], reason: name);
    }
  });

  test('the trade, as written and signed', () {
    Lot lot(String n) => Lot(boxes[n]!, openKey: names(trade['open']).contains(n) ? fromHex(boxVectors[n]!['open_key'] as String) : null, lock: locks[n]);
    final draft = newTrade(
      a: holders[trade['a']]!.id,
      b: holders[trade['b']]!.id,
      fromA: [for (final n in names(trade['from_a'])) lot(n)],
      fromB: [for (final n in names(trade['from_b'])) lot(n)],
      notBefore: trade['not_before'] as int,
      expires: trade['expires'] as int,
      memo: trade['memo'] as String,
    );
    expect(toHex(draft.body), trade['body']);
    expect(toHex(draft.id), trade['id']);
    expect(toHex(draft.encode()), trade['draft']);
    final half = holders[trade['a']]!.sign(draft);
    expect(toHex(half.encode()), trade['signed_by_alice']);
    expect(toHex(holders[trade['b']]!.sign(half).encode()), trade['signed']);
    for (final name in ['draft', 'signed_by_alice', 'signed']) {
      expect(toHex(decoded(name).encode()), trade[name], reason: name);
      expect(toHex(decoded(name).id), trade['id'], reason: name);
    }
  });

  test('the book: locks, then settling', () async {
    var now = v['locked_at'] as int;
    final book = MemBook(clock: () => now);
    final shield = boxVectors['shield']!;
    expect(toHex(await issuers[1]!.release(book, boxes['shield']!, toHex(holders[shield['holder']]!.id))), shield['open_key']);
    final expires = v['lock_expires'] as int;
    final t = decoded('signed');
    for (final name in ['sword', 'shield', 'gem']) {
      final b = boxes[name]!;
      final g = t.gives.firstWhere((g) => toHex(g.box) == toHex(b.id));
      final l = await issuers[b.keyId]!.lock(book, b, t.parties[g.from], t.parties[1 - g.from], g.reservation!, expires);
      expect(toHex(l.encode()), v['locks'][name], reason: name);
    }
    now = v['settled_at'] as int;
    final done = await settle(book, t, all, issuers.values.toList());
    expect(toHex(done.receipt.encode()), v['settled']['receipt']);
    expect([for (final b in done.boxes) toHex(b.encode())], v['settled']['boxes']);
    receipt.verify(keys);
    for (final l in locks.values) {
      l.verify(keys);
    }
  });

  test('statuses', () {
    for (final c in (v['statuses'] as List).cast<Map<String, dynamic>>()) {
      final name = c['name'] as String;
      final h = Holding(
        boxes: all,
        locks: [for (final n in names(c['locks'])) locks[n]!],
        receipt: c['receipt'] == true ? receipt : null,
        reservations: [for (final n in names(c['reservations'])) reservations[n]!],
      );
      final a = decoded(c['trade'] as String).assess(keys, h, now: c['now'] as int);
      expect(a.status.name, c['status'], reason: name);
      expect(a.deadline, c['deadline'], reason: name);
      expect([for (final b in a.unlocked) toHex(b)], [for (final n in names(c['unlocked'])) toHex(boxes[n]!.id)], reason: name);
    }
  });

  test('equivocation', () {
    final e = v['equivocation'] as Map<String, dynamic>;
    final signed = decoded('signed');
    expect(toHex(equivocates(signed, decodeTrade(fromHex(e['proof']['trade'] as String)))!), e['proof']['holder']);
    expect(equivocates(signed, decodeTrade(fromHex(e['no_proof'] as String))), isNull);
  });

  test('what must be rejected', () {
    final invalid = v['invalid'] as Map<String, dynamic>;
    for (final MapEntry(key: name, value: s) in (invalid['undecodable'] as Map<String, dynamic>).entries) {
      expect(() => decodeTrade(fromHex(s as String)), throwsA(isA<HoneypotError>()), reason: name);
    }
    for (final MapEntry(key: name, value: s) in (invalid['bad_signature'] as Map<String, dynamic>).entries) {
      final t = decodeTrade(fromHex(s as String));
      expect(
        () => t.assess(keys, Holding(boxes: all), now: trade['not_before'] as int),
        throwsA(isA<HoneypotError>()),
        reason: name,
      );
    }
    for (final MapEntry(key: name, value: s) in (invalid['locks_undecodable'] as Map<String, dynamic>).entries) {
      expect(() => decodeLock(fromHex(s as String)), throwsA(isA<HoneypotError>()), reason: name);
    }
    for (final MapEntry(key: name, value: s) in (invalid['receipts_undecodable'] as Map<String, dynamic>).entries) {
      expect(() => decodeReceipt(fromHex(s as String)), throwsA(isA<HoneypotError>()), reason: name);
    }
  });
}
