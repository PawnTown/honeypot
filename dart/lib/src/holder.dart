part of '../honeypot.dart';

/// A key that holds boxes and signs trades for them (spec "Holders"). It lives
/// on the player's device, and the issuer never sees its secret.
class Holder {
  Holder._(this.publicKey, this._secretKey);

  /// Makes a holder from a secret of 32 bytes from a CSPRNG, kept on the
  /// device. The same secret always gives the same holder.
  factory Holder(List<int> secret) {
    if (secret.length != keySize) throw HoneypotError.keySize;
    final (pk, sk) = MlDsa.generateKeyPairSeeded(DilithiumParams.mlDsa65, _kdf(secret, _tagHolderSign));
    return Holder._(pk, sk);
  }

  /// The holder's public key, which travels with its signatures.
  final Uint8List publicKey;
  final Uint8List _secretKey;

  /// The holder's id. Its hex is the holder property of its boxes.
  Uint8List get id => holderId(publicKey);

  /// Adds the holder's signature to a trade it is a party to. A signature is a
  /// binding offer until the trade expires. It checks nothing but the form:
  /// follow the rules of spec "The device" first, with [Trade.assess].
  Trade sign(Trade t) {
    _checkForm(t);
    final me = id;
    final i = t.parties.indexWhere((p) => _same(p, me));
    if (i < 0) throw HoneypotError.notParty;
    return t.withSig(i, Signature(publicKey, MlDsa.signDeterministic(_secretKey, t.body, DilithiumParams.mlDsa65, ctx: _holderContext)));
  }
}

/// The ML-DSA context of every holder signature, so a holder key used for
/// anything else, against the rules, still cannot be made to sign a trade.
final Uint8List _holderContext = ascii.encode(tagTrade);

/// The id of a holder public key: its tagged hash.
Uint8List holderId(List<int> publicKey) => sha256([...ascii.encode(_tagHolderId), ...publicKey]);

final _holderText = RegExp(r'^[0-9a-f]{64}$');

/// The holder a box belongs to, if it can be traded: a holder that is 64
/// lowercase hex digits, and no userId.
Uint8List _holderOf(Box b) {
  final text = b.props[propHolder];
  if (text == null || b.props.containsKey(propUser) || !_holderText.hasMatch(text)) throw HoneypotError.holder;
  return fromHex(text);
}
