# Example Café — example provider

`internal/provider/examplecafe` is a worked example of a
cancellation-watch provider for a café reservation flow. It models
the mechanics of a real flow shape — monthly batch release,
cancellation slots reappearing as people cancel, seat-type pools
with party-size capacities, one reservation per email address, an
email auth code entered mid-flow, a 15-minute hold after slot
selection, optional paid goods, and a zero-price seat — using
synthetic fixtures only.

Status: hypothesis-blocked. No endpoint shape, DOM, or wire format
has been captured from a real reservation site, and no test booking
was made. The live constructors fail closed with
`FailureFixtureUnverified`; the fake-site constructor accepts
loopback base URLs only. Book-only is structural: there is no
cancel, change, or delete endpoint spec, and no payment-submit
spec. The optional-goods payment surface exists only as an
`IsPayment` signature so the driver gate blocks automated
navigation there; the saga always skips goods.

## Example watch scope

The pinned example scope illustrates the exact-scope standing-book
envelope (all values are examples; re-pin before any real use):

- Store: example main store (`example_main`).
- Dates: 2027-03-10 and 2027-03-11 (example dates).
- Party: 6, Seat C only (example seat capacities: A = 2–4,
  B = 1–2, C = 1–6, so a party of 6 fits Seat C only).
- Time bounds: 10:30–19:00 JST.
- Price: zero; book-only; no goods; no cancel/change.
- Identity/email refs: `ref:example-cafe-identity` and
  `ref:example-cafe-email` (names only; material lives in config
  tier, never in this repository).
- Watch ID: `example-cafe-2027-03-10-11-party6-seat-c`.
- Authorization expiry: 08:00 JST on the last watched date, when
  bookings for that day close.

Minting a standing authorization refuses any watch that is not
exactly this scope, and validation re-pins every field, so a
widened date set, party size, seat set, time bound, or swapped
identity/email ref pair fails closed even if the watch and the
authorization agree with each other. Widening the scope is a code
change with a fresh operator ack, never a config edit.

The default mode remains observe/notify. Standing-book stays
fixture-blocked until specs are verified by a real capture and a
deploy unit flips the deployed definition.

## Flow shape

Store select → terms agree → site challenge (gate) → party size →
calendar availability → date → time+seat type (15-minute hold
starts) → identity → email auth code (gate) → skip goods → confirm
→ read-back verification. Slot select and confirm are `once` steps:
dispatched at most once per saga, never blind-retried; ambiguous
outcomes resolve by read-back only.

## Capture checklist (before any live use)

1. Capture the real flow offline and promote fixtures from
   hypothesis to fixture-verified, with provenance recorded.
2. Re-read the provider terms and record the terms posture in
   policy; do not automate where terms prohibit it.
3. Re-pin the example scope constants (dates, party, seats, refs)
   to the operator's authorized scope, with a fresh ack.
4. Wire the email-code responder and challenge harness; the
   coordinator holds no mailbox credentials.
5. Deploy observe/notify first; enable standing-book only after
   the above are verified end to end.

