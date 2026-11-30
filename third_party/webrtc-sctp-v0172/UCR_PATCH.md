Source: published webrtc-sctp 0.17.2, SHA256 1c4b637f0d8eb96d900ac0f79b3060ddd21ca88dfefa467e96e67ab0016f2574.

Only change to upstream crate files: src/timer/rtx_timer.rs
- RTO_INITIAL 3000 -> 1000 ms (RFC 9260 section 6.3.1, RTO.Initial = 1 s).
- RTO_MIN 1000 -> 400 ms (same floor as the dcsctp stack in Chromium; above
  the 200 ms delayed-ACK timer so it does not cause spurious retransmissions).
- src/timer/timer_test.rs expectation for the small-RTT sequence updated.

Why: measured on the relay+loss stand, ICE_CONNECTED->data channel open took
3025-3027 ms whenever one SCTP/DCEP packet was lost (RTO.Initial), and a 1 s
RTO floor made timer-driven retransmission useless for deadline-bounded media
(UCR_WEBRTC_E2EE_MEDIA_DEADLINE_MS, default 250 ms since patch 0013; =0/off opts out). No protocol, crypto, or wire-format change.
Revisit when upstream exposes RTO configuration.
