part of '../honeypot.dart';

/// The smallest [Ledger], in memory, for tests and demos. A real one is the two
/// statements in the spec ("One time").
class MemLedger implements Ledger {
  final Map<String, ({int revision, String? owner})> _rows = {};

  /// How many boxes have a row.
  int get length => _rows.length;

  @override
  String claim(Uint8List id, int revision, String owner) {
    final key = toHex(id);
    final row = _rows[key] ?? (revision: revision, owner: null);
    if (row.revision > revision) throw HoneypotError.stale;
    final claimed = row.owner ?? owner;
    _rows[key] = (revision: row.revision, owner: claimed);
    return claimed;
  }

  @override
  int advance(Uint8List id, int revision) {
    final key = toHex(id);
    final row = _rows[key] ?? (revision: revision, owner: null);
    final next = max(row.revision, revision) + 1;
    _rows[key] = (revision: next, owner: row.owner);
    return next;
  }
}

/// The smallest [Caps], in memory, for tests and demos, for one blueprint at a
/// time. A real one is the statements in the spec ("Caps").
class MemCaps implements Caps {
  final Map<String, BigInt> _taken = {};
  final Map<String, BigInt> _draws = {};
  final Set<String> _full = {};

  /// How many units of [item] were handed out.
  BigInt taken(String item) => _taken[item] ?? BigInt.zero;

  @override
  List<String> soldOut(Uint8List blueprintId) => [..._full];

  /// The next serial, or null once the cap is reached. A retry keeps its serial.
  @override
  BigInt? take(Uint8List blueprintId, String item, int cap, Uint8List draw) {
    final key = '$item:${toHex(draw)}';
    if (_draws[key] case final serial?) return serial;
    final next = taken(item) + BigInt.one;
    if (cap > 0 && next > BigInt.from(cap)) return null;
    _taken[item] = next;
    if (cap > 0 && next == BigInt.from(cap)) _full.add(item);
    _draws[key] = next;
    return next;
  }
}

/// The smallest [Book], in memory, for tests and demos. A real one is the
/// statements in the spec ("The book"). [clock] is its time, in unix seconds:
/// the system's unless given. It reads it once per call.
class MemBook implements Book {
  MemBook({int Function()? clock}) : clock = clock ?? _systemTime;

  final int Function() clock;
  final Map<String, _BookRow> _rows = {};
  final Map<String, ({Uint8List raw, int at})> _trades = {};
  final Map<String, String> _spends = {};

  /// How many boxes have a row.
  int get length => _rows.length;

  /// How many trades settled.
  int get trades => _trades.length;

  _BookRow _row(Uint8List id, int revision) => _rows.putIfAbsent(toHex(id), () => _BookRow(revision));

  @override
  String claim(Uint8List id, int revision, String owner) {
    final r = _row(id, revision);
    if (r.revision > revision) throw HoneypotError.stale;
    if (r.owner == null) {
      if (r.lockEnd > clock()) throw HoneypotError.locked;
      r.owner = owner;
    }
    return r.owner!;
  }

  @override
  int advance(Uint8List id, int revision) {
    final r = _row(id, revision);
    if (r.lockEnd > clock()) throw HoneypotError.locked;
    if (revision < r.traded) throw HoneypotError.stale;
    r.revision = max(r.revision, revision) + 1;
    return r.revision;
  }

  @override
  ({int expires, bool opened}) lock(Uint8List id, int revision, Uint8List to, Uint8List reservation, int expires) {
    final now = clock();
    if (expires <= now) throw HoneypotError.expired;
    final r = _row(id, revision);
    if (r.revision > revision) throw HoneypotError.stale;
    if (r.lockEnd <= now) {
      r
        ..lockTo = to
        ..lockReservation = reservation
        ..lockEnd = expires;
    } else if (_same(r.lockTo!, to) && _same(r.lockReservation!, reservation)) {
      r.lockEnd = max(r.lockEnd, expires);
    } else {
      throw HoneypotError.locked;
    }
    r.revision = revision;
    return (expires: r.lockEnd, opened: r.owner != null);
  }

  @override
  int settle(Settlement s) {
    if (_trades[toHex(s.trade)] case final t?) return t.at;
    final now = clock();
    if (now < s.notBefore) throw HoneypotError.early;
    if (now >= s.expires) throw HoneypotError.expired;
    // Check every box before touching any: all of them move, or none. Every
    // box that moved on is listed, so a proof is never hidden behind another.
    final moved = [
      for (final m in s.moves)
        if (_rows[toHex(m.box)] case final r? when r.revision > m.revision) Moved(m.box, _trades[_spends['${toHex(m.box)}:${m.revision}']]?.raw),
    ];
    if (moved.isNotEmpty) throw Conflict(moved);
    // A refusal for good comes before one that a retry can get past.
    for (final m in s.moves) {
      if (_rows[toHex(m.box)] case final r? when m.sealed && r.owner != null) throw HoneypotError.opened;
    }
    for (final m in s.moves) {
      final res = m.reservation;
      if (_rows[toHex(m.box)] case final r? when r.lockEnd > now && (!_same(r.lockTo!, m.to) || res == null || !_same(r.lockReservation!, res))) {
        throw HoneypotError.locked;
      }
    }
    for (final m in s.moves) {
      _row(m.box, m.revision)
        ..revision = m.revision + 1
        ..traded = m.revision + 1
        ..lockEnd = 0;
      _spends['${toHex(m.box)}:${m.revision}'] = toHex(s.trade);
    }
    _trades[toHex(s.trade)] = (raw: s.raw, at: now);
    return now;
  }
}

class _BookRow {
  _BookRow(this.revision);

  int revision;
  String? owner;

  /// The revision the last trade left the box at.
  int traded = 0;
  Uint8List? lockTo;
  Uint8List? lockReservation;
  int lockEnd = 0;
}

int _systemTime() => DateTime.now().millisecondsSinceEpoch ~/ 1000;
