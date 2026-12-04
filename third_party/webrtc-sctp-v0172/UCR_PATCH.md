Source: published webrtc-sctp 0.17.2, SHA256 1c4b637f0d8eb96d900ac0f79b3060ddd21ca88dfefa467e96e67ab0016f2574.

Initial upstream timer changes: src/timer/rtx_timer.rs
- RTO_INITIAL 3000 -> 400 ms. RFC 9260 says 1 s; a 1 s first timer fires after
  a 1000 ms media lifetime and the chunk is abandoned instead of
  retransmitted. The default lifetime is 1600 ms so the browser's second
  try (1000 ms) still fits. 400 ms matches RTO.Min and still clears the 200 ms delayed ACK.
- RTO_MIN 1000 -> 400 ms (same floor as the dcsctp stack in Chromium; above
  the 200 ms delayed-ACK timer so it does not cause spurious retransmissions).
- src/timer/timer_test.rs expectation for the small-RTT sequence updated, and
  the UCR initial-value test expects 400 ms.

Why: measured on the relay+loss stand, ICE_CONNECTED->data channel open took
3025-3027 ms whenever one SCTP/DCEP packet was lost (the old 3 s RTO.Initial).
A 1 s initial timer still misses the media lifetime, so a lost fragment is
never retransmitted. Field dumps 2026-11-30 (both browsers on TURN) showed
~40 % of video frames missing and a keyframe resync about once a second.
No protocol, crypto, or wire-format change.
Revisit when upstream exposes RTO configuration.

2026-12-04: pending_queue.rs separates ordered and unordered admission locks and
byte budgets (96/32 KiB in production, unchanged 128 KiB total). A normal UCR
DataChannel message is admitted atomically within its class; SCTP fragment
selection and TSN assignment are unchanged. This reserves unordered capacity
for current lossy audio when video uses ordered timed delivery; it is not a
per-stream priority guarantee or congestion-window reservation. Large legacy
messages retain streaming admission. Regression exercises saturation of ordered
admission while unordered capacity remains available.

Stream writes now reserve the entire message before assigning SSN and accounting
buffered bytes, with a second state check at admission. Cancellation before
commit leaves no partial message or phantom buffered amount. Messages above
the class capacity fail explicitly; UCR's 16000-byte messages fit both classes.

Association scheduling reserves up to one DATA payload MTU (at most one quarter
of the effective window) before starting ordered application DATA when an
unordered writable stream exists. Existing fragmented messages, DCEP, and
small-window progress are preserved. No additional cwnd/rwnd credit is created;
retransmission congestion control is unchanged. The zero-window probe is not
used to bypass a voluntary reservation. This is delivery-class headroom,
not per-stream bandwidth isolation or a guarantee against network loss.
