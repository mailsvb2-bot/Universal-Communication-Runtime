# ICE send overlap

Source is the crates.io webrtc-ice 0.17.2 archive, SHA-256
`5b7fd30f52e6fda8664779b84b7904b2553b76fee24d9ca665e774ae32b13f53`.
Upstream webrtc-rs/webrtc commit 1da3fe8ee84db8d266322cbcfcb357c745959a8e,
directory ice. Both Cargo roots use this copy. Upstream licenses are included.

The normal restart immediately closes every socket. The opt-in wrapper in
`ucr-webrtc` scopes overlap to one connected native RTP peer's restart.
`agent/mod.rs` transfers the recently active nominated UDP candidate to
`agent/handover.rs` before clearing ICE state. The old receive loop is stopped.
`agent/agent_transport.rs` copies PT 111 packets only once another pair is
selected. Both writes use the original SRTP bytes under the same DTLS
association. The primary write has no dependency on the old path. A single
pending copy is allowed and excess copies are dropped. Failure and shutdown
in `agent/agent_internal.rs` revoke the writer. It expires 1200 ms after
restart even if gathering never finishes.

The SFU can only copy downlink packets. The remote browser may already have
closed its old socket. Browser JavaScript cannot select two interfaces for
an outgoing SRTP packet. No overlap is available on a failed old route or
when the new nomination takes the whole window. Receiver SRTP replay checks
and E2EE frame counters are unchanged.

Run `cargo test --locked -p ucr-webrtc --test opus_overlap` to exercise three
local ICE agents with byte comparisons, video exclusion and expiry.

## Authenticated first-valid-pair nomination wake

The controlling agent's successful response handler already validates STUN
message integrity, the pending transaction/destination and the candidate pair.
When that response first makes the best current pair valid, its existing
candidate-type nomination waits have elapsed and no pair is selected or
nominated, wake the serialized connectivity-check owner via its capacity-one
channel. The owner still re-evaluates the checklist and sends the ordinary
USE-CANDIDATE request; the response to that nomination is still required.
Duplicate successes, non-eligible pairs, active nominations and already
selected routes do not wake the owner. No consent timeout, retry budget,
nomination priority or privacy policy changes. This removes a scheduler wait,
not the actual network checks; it is not a guarantee of seamless handover.
