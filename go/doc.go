// Package honeypot is the Go reference implementation of the Honeypot protocol
// (spec/HONEYPOT.md): the main key, sealing boxes, blueprints with exact odds and
// the draw that picks from them, verifying a box against the issuer's public key
// or an open key, public properties only the issuer can rewrite, deriving open
// keys lazily, opening, and the one-time release. And trading: holder keys,
// trades both holders sign offline, locks, settling, the status of a trade as
// far as a device can tell, and proof of a double sale. It is post-quantum
// safe: everything is signed with ML-DSA-65 and everything else is symmetric.
//
// Everything here is byte-for-byte pinned by the vectors in ../vectors; any
// other implementation must reproduce them.
package honeypot
