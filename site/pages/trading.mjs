// Holders, trades, locks and settling: spec "Holders" and "Trading".
export default {
  title: "Ownership and trading",
  nav: "Trading",
  lead: "A box can belong to a key on the player's device. Two holders trade boxes all or nothing, signing offline if need be, and every device knows how far a trade has come.",
  body: ({ layout, sequence, callout, esc, vectors }) => {
    const v = vectors.trade;
    const statuses = v.statuses.map((s) => `<tr><td>${esc(s.name)}</td><td><code>${s.status}</code></td></tr>`).join("");
    return `
<h2>Holders</h2>
<p>A <strong>holder</strong> is an ML-DSA-65 key pair made on the player's device from 32 random bytes, which never leave it. Its id is the hash of its public key. The property <code>holder</code> gives a box to a holder: only that key can trade it, and <code>Release</code> opens it for that holder only.</p>
<pre><code>holder_seed = KDF(secret, "HPHSGN01")
holder_id   = SHA-256("HPHLD001" | public key)
box.props["holder"] = hex(holder_id)</code></pre>
<p>A box with a <code>holder</code> and a <code>userId</code> cannot be traded: a trade moves the holder, and the <code>userId</code> left behind would still claim the box.</p>

<h2>A trade</h2>
${layout(
  "Trade",
  [
    { name: "tag", size: 8, kind: "magic", note: "HPTRD001" },
    { name: "not before", size: 8, kind: "int" },
    { name: "expires", size: 8, kind: "int" },
    { name: "holder A", size: 32, kind: "hash" },
    { name: "holder B", size: 32, kind: "hash" },
    { name: "memo", size: "2 + memo", kind: "text" },
    { name: "gives", size: "1 + 39 each, +32 opened, +32 locked", kind: "arg", note: "box id, revision, from, open key, reservation" },
    { name: "signature A", size: "1 + 5261", kind: "sig" },
    { name: "signature B", size: "1 + 5261", kind: "sig" },
  ],
  { caption: "Both sign everything before the signatures. Its hash is the trade id, the same on every copy, signed or not." },
)}
<ul>
<li><strong>All or nothing.</strong> Any boxes of A for any boxes of B. One side may give nothing, for a gift or a payment outside the system.</li>
<li><strong>The exact state.</strong> Each box is named with its revision: the trade settles only if every box is still there.</li>
<li><strong>Sealed or opened.</strong> A box given sealed must never have been opened, or the trade is refused. An opened box goes with its open key, so the receiver sees what it is before signing.</li>
<li><strong>A reservation per locked box.</strong> The trade names the reservation of each lock it relies on: a locked box moves only in a trade that names it.</li>
<li><strong>A window.</strong> The trade can settle from <code>not before</code> until <code>expires</code>, by the issuer's clock. A signature binds its holder for all of it.</li>
<li><strong>A memo.</strong> What else they agreed, such as "bob pays 5 EUR". Both sign it; nothing checks it.</li>
</ul>

<h2>The status</h2>
<p>What a device can tell from what it holds, with no server to ask:</p>
<table>
<tr><th>Status</th><th>The device holds</th><th>Can it still fail?</th><th>Hand over money outside the app?</th></tr>
<tr><td><code>draft</code></td><td>the trade, unsigned</td><td></td><td>no</td></tr>
<tr><td><code>offered</code></td><td>one signature</td><td>yes: the other side may never sign</td><td>no</td></tr>
<tr><td><code>accepted</code></td><td>both signatures, but not locked, or the window has not begun</td><td><strong>yes</strong>: a box can move first</td><td><strong>no</strong></td></tr>
<tr><td><code>locked</code></td><td>both signatures, an open window, and for every box a lock under a reservation this device holds</td><td>only if it misses the deadline, or the issuer refuses, which shows</td><td>yes, if it gets online in time</td></tr>
<tr><td><code>settled</code></td><td>the issuer's receipt</td><td>no: final</td><td>yes</td></tr>
<tr><td><code>expired</code></td><td>a trade past its window, no receipt</td><td>it settled in time or never will: ask the issuer</td><td></td></tr>
</table>
${callout(
  "warn",
  "Accepted is not done",
  `<p>Two signatures offline mean both sides agreed, and nothing more. Until the trade settles, it fails if the giver trades a box to someone else first, showed an old copy of a box that had already moved, opens a box it gave sealed, or the issuer rewrites a box. Show <code>accepted</code> as not final, and never hand anything over for it.</p>`,
)}
<p>Nothing better is possible offline. Two devices that share no state cannot stop a holder from signing one box away twice: that takes something both trust and that keeps state, and offline it has to be arranged in advance. That is a lock.</p>

<h2>Locks</h2>
<p>A lock is the issuer's promise, made online and in advance, that a box goes to one counterparty, in one trade, or to nobody until it expires. The counterparty's device makes a <strong>reservation</strong>, 32 random bytes it keeps, and the lock is taken under it. Until the lock expires, by the book's clock, the box moves only in a trade that names that reservation, nobody can open it, nobody can rewrite it, and nobody can lock it again. Asking again never shortens a lock.</p>
<p>A device signs one trade per reservation, and counts a lock only under a reservation it holds and has not spent on another trade. So an older version of the deal, or a lock a trade already used, never shows as locked, and a device that lost its store sees nothing as locked rather than too much.</p>
${layout(
  "Lock",
  [
    { name: "tag", size: 8, kind: "magic", note: "HPLCK001" },
    { name: "key id", size: 1, kind: "int" },
    { name: "box id", size: 32, kind: "hash" },
    { name: "revision", size: 4, kind: "int" },
    { name: "holder", size: 32, kind: "hash" },
    { name: "counterparty", size: 32, kind: "hash" },
    { name: "reservation", size: 32, kind: "key" },
    { name: "expires", size: 8, kind: "int" },
    { name: "opened", size: 1, kind: "int" },
    { name: "signature", size: 3309, kind: "sig" },
  ],
  { caption: "Signed under the box's own key. It also says what no copy of a box can prove offline: the box is current, and whether it was opened." },
)}
${sequence(
  [
    { id: "a", label: "Alice", tone: "white" },
    { id: "i", label: "Issuer", tone: "server" },
    { id: "b", label: "Bob", tone: "white" },
  ],
  [
    { note: { at: "a", text: "at home, online" } },
    { arrows: [{ from: "b", to: "a", label: "bob's reservation", tone: "plain" }] },
    { arrows: [{ from: "a", to: "i", label: "lock the sword for bob under it, till midnight", tone: "plain" }] },
    { arrows: [{ from: "i", to: "a", label: "lock, signed", tone: "ok" }] },
    { note: { at: "b", text: "the same for his shield" } },
    { note: { at: "a", text: "at the club, offline" } },
    { arrows: [{ from: "a", to: "b", label: "trade, signed, the sword, its lock", tone: "plain" }] },
    { note: { at: "b", text: "assess: locked, until midnight" } },
    { arrows: [{ from: "b", to: "a", label: "his signature, the shield, its lock", tone: "ok" }] },
    { note: { at: "a", text: "locked: cash is safe" } },
    { arrows: [{ from: "b", to: "i", label: "the trade, once online", tone: "ok" }] },
    { arrows: [{ from: "i", to: "b", label: "receipt, both boxes re-signed", tone: "ok" }] },
  ],
  { title: "Locks taken in advance make an offline trade safe to act on." },
)}

<h2>Settling</h2>
<p>The issuer checks everything a device checked, then the book checks every box before it moves any: still at its revision, no lock for anyone but its receiver, never opened if given sealed, and the window open. Every box moves one revision up with its receiver as holder, or none does, and the issuer signs a receipt. Settling again returns the same receipt and boxes, so either side may submit, and retry.</p>
<table>
<tr><th>Refusal</th><th>Why</th><th>Again?</th></tr>
<tr><td>early</td><td>before the window</td><td>later</td></tr>
<tr><td>expired</td><td>after the window</td><td>never</td></tr>
<tr><td>locked</td><td>a box is locked for someone else, or under another reservation</td><td>after that lock</td></tr>
<tr><td>opened</td><td>a box given sealed was opened</td><td>never</td></tr>
<tr><td>spent</td><td>boxes moved first: the book lists each</td><td>never</td></tr>
<tr><td>equivocation</td><td>a box moved first, in a trade the same holder signed for an overlapping window, to someone else</td><td>never, and the two trades are proof</td></tr>
</table>

<h2>Trading a box twice</h2>
<p>Alice and bob both sign; then alice sells the same sword to carol, who reaches the issuer first. Carol's trade settles, and stays settled: carol may be honest. Bob's fails as <code>equivocation</code>, and the issuer hands him the trade that won. With his own, he holds two trades that alice signed, giving the same sword at the same revision to two people, for windows that overlap. Anyone can check that with the two trades and nothing else.</p>
${callout(
  "rule",
  "What a device never does",
  `<p>It signs nothing that, with a trade it signed and still keeps, would be proof against it, even if that trade was refused. It signs no trade whose window starts far from now, and keeps signed trades until a margin after they expire. It spends a reservation on one trade, and saves the spend before the signature leaves. It keeps its holder key and reservations on the device, never in a backup.</p>`,
)}
<p>Windows make the proof fair. A holder may offer a box, see the offer lapse and offer it again. And because <code>not before</code> is enforced, a second trade signed for a later window cannot settle inside the first one.</p>

<h2>What it cannot do</h2>
<ul>
<li><strong>Stop a double sale offline without a lock.</strong> Without one, the status is <code>accepted</code>.</li>
<li><strong>Make the exchange fair.</strong> Someone signs first, and the second signer can hold their signature back and decide later whether to settle. Keep windows short.</li>
<li><strong>Make the issuer settle.</strong> A refusal shows: a signed lock and a signed trade unhonoured.</li>
<li><strong>Protect a stolen holder key</strong>, or tell two devices that share one apart.</li>
</ul>

<h2>The vectors</h2>
<p><code>vectors/trade.json</code> pins every byte: two issuers, three holders, alice's sword for bob's opened shield and his sealed gem from another season, the locks, the receipt, and the status at each stage:</p>
<table>
<tr><th>Stage</th><th>Status</th></tr>
${statuses}
</table>
`;
  },
};
