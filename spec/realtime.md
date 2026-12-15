# Realtime Conference Transport

Status: **contract-stable / bounded runtime and browser-mobile transport implemented; Production certification pending**.

The public realtime boundary is `ucr.v1.RealtimeService`. It exposes conference join/session liveness plus uplink/downlink of already-encrypted MLS group-media frames. It is a transport/service boundary over the canonical Conference/SFU implementation, not a new Call, Group, membership, authorization, crypto, Delivery or recording owner.

## Join URL and authentication

`ConferenceService.IssueJoinUrl` issues a short-lived, single-participant session grant only after current Call/Group authorization succeeds. The join URL carries the signed credential in its URL fragment, not the query string. Browser clients extract the fragment locally and present the credential through Authorization metadata when calling the realtime boundary. Gateways must redact the credential and full join URL from access logs, metrics, errors and traces.

A grant is bound to exact TenantScope, Call ID, participant, **active canonical Device ID**, session ID and expiry. Join issuance resolves the Device and its Principal→Identity association before signing; realtime attendance therefore never invents a synthetic source device. It cannot be widened by client-provided request fields. Expired, malformed, wrong-scope, wrong-call or wrong-session credentials fail closed. Production signing keys are deployment secrets, never protocol payloads.

When a valid grant has a future `not_before`, the reference browser client enters a waiting-room state instead of treating the grant as an error. It keeps the bearer in the fragment, does not call realtime APIs early, and automatically attempts admission when the signed window opens. Universal grant issuance is intentionally separate from the operator `entry_open` gate: a personalized attendee grant may be created while entry is closed. At realtime admission, active Attendees receive a retryable temporary-unavailable result until `entry_open=true`; Owner/Host/Moderator/Speaker roles are not held by the attendee gate so they can enter and operate the room. The browser maps that retryable result to `waiting_room` and retries at a bounded interval without redeeming a single-use grant before admission succeeds. Expiry, removal, revocation and other policy failures still fail closed.

## Device-bound MLS bootstrap

After realtime admission, an authenticated endpoint may call `GetMlsBootstrap` using only its
existing scope/call/session coordinates. The request does not accept a Device ID. The server derives
the exact active Device from signed realtime claims, revalidates the live realtime session and
Conference admission, resolves the canonical Group from the Conference snapshot, and reads bootstrap
material only through the canonical `GroupMlsBootstrapStore`.

The response contains the Welcome recorded for that exact admitted Device, followed by only the
subsequent MLS commits needed to reach the current canonical Group crypto state. Before returning the
projection, RealtimeService verifies that its final epoch and state reference exactly match the same
Conference snapshot that authorized the session. A missing exact-device admission mapping returns no
bootstrap rather than guessing from another Device or historic Welcome.

Bootstrap history is bounded to `MAX_MLS_BOOTSTRAP_COMMITS = 64` and an aggregate
`MAX_MLS_BOOTSTRAP_BYTES = 8 MiB` for Welcome plus commits; exceeding either bound fails
explicitly instead of producing an unbounded response. The projection contains no MLS exporter,
traffic secret, private signing key, or endpoint wrapping key. Production runtime wires this read
path to the same `SqliteLocalStore` that owns the canonical MLS transition log; there is no second
MLS database or browser-specific server owner. The reference browser gateway exposes the same
authenticated projection at `POST /v1/realtime/mls-bootstrap`, forwards the existing bearer and
scope/call/session tuple unchanged, and returns Welcome/commit bytes as Base64 with `Cache-Control:
no-store`. It does not accept a Device ID or any endpoint secret from browser JSON.

Pre-v49 transitions remain preserved but are not backfilled with guessed Device mappings because the
historic target Device cannot be reconstructed safely from Welcome bytes alone. Such endpoints must
be re-admitted through a new canonical MLS transition before the device-bound bootstrap projection is
available.

## Media path

`PublishMedia` accepts only `SfuForwardEnvelope`, whose payload is already endpoint-encrypted and source-signed. The runtime revalidates the authenticated session Principal/Device against the frame header and canonical Call/Group/MLS state before delegating to `SfuRuntime`.

`SubscribeMedia` streams only encrypted envelopes selected for the authenticated recipient. Subscription preference remains owned by `ConferenceSubscriptionSet`; receiving a stream never grants membership or media permission. Backpressure is bounded and explicit. A full per-session queue rejects new forwarding work rather than buffering without bound.

The reference browser/mobile binding is `ucr-realtime-web`: it serves a self-contained join client plus bounded JSON/protobuf POST uplink and authenticated streaming/SSE downlink over a loopback listener. The public edge must terminate HTTPS and proxy only to that loopback boundary. The join client reads the signed grant from the URL fragment, derives only the non-secret routing coordinates needed for the request, and never places the bearer token in the request URL.

A dropped browser downlink may be reattached to the exact still-authenticated realtime session without redeeming the join grant again. The registry creates a fresh bounded queue only after the prior receiver is actually closed, advances the session sequence, and emits the canonical `reconnected` attendance transition; a competing live second consumer is rejected. The browser retries the media stream after temporary network loss and `offline -> online` transitions while the signed session remains valid. This preserves one-time join-grant semantics while allowing transport reconnection.

The production realtime daemon also runs a bounded terminal-cleanup sweep. It snapshots only current
non-expired local session claims plus Calls represented in the shared ephemeral Conference runtime
state, resolves their durable Call/Universal Conference authority, and reaps local WebRTC/session
state when the Call is already terminated or the Universal Conference is `ending|ended`. It appends
the canonical left-attendance transition and clears exact-Call ephemeral Conference state. Legacy or
non-Universal Calls are not inferred as closed. When the optional horizontal-SFU placement lifecycle
is enabled, terminal cleanup enters the same serialized placement transition used by join/leave,
queues the exact Call in the existing bounded cleanup-retry coordinates before removing sessions,
releases placement after the final local session is gone, acknowledges the retry coordinate only
after successful release, and clears ephemeral Conference state last. A transient placement-release
failure therefore remains retryable and cannot silently leak capacity or race a fresh placement.
The worker logs counts only, never IDs, join grants, TURN credentials, media material or participant
data.

The same authenticated session now owns the WebRTC signalling lifecycle. `StartWebRtc`, `SetWebRtcRemoteDescription`, `AddWebRtcIceCandidate`, and `CloseWebRtc` are methods of the existing `ucr.v1.RealtimeService`; they do not introduce a second signalling/authentication owner. Each call revalidates the signed grant, exact scope/call/session tuple, accepted Conference participant and active realtime registry session before touching ephemeral peer state. Blocking peer-engine operations execute outside the Tokio gRPC executor.

Browser-origin policy is fail-closed. Same-origin browser requests are accepted by exact `Origin` + `Host` match. Additional embedding/application origins must be enumerated in `UCR_REALTIME_ALLOWED_ORIGINS`; wildcard origins are rejected. Allowed cross-origin responses echo only the validated exact origin, include `Vary: Origin`, and expose only the bounded POST/OPTIONS + Authorization/Content-Type preflight surface. A disallowed browser origin is rejected before bearer-token or request-body processing.

## Attendance

Successful realtime join, explicit leave, reconnect restoration and first media-ready transition append canonical `EventEnvelope` records using these versioned event types:

- `ucr.conference.attendance.joined.v1`
- `ucr.conference.attendance.left.v1`
- `ucr.conference.attendance.reconnected.v1`
- `ucr.conference.attendance.media_ready.v1`

The payload is `ConferenceAttendanceEvent`. Attendance uses the canonical Event journal/subscription pipeline; no second attendance database is introduced. Heartbeats are liveness input and need not become durable attendance events by default.

## WebRTC / ICE / TURN provider boundary

`ucr-webrtc` defines the universal WebRTC transport provider boundary without becoming a second Call, Conference, SFU, membership or authorization owner. It models bounded SDP offer/answer exchange, trickle ICE candidates, ICE transport policy and deployment-supplied STUN/TURN server configuration. TURN usernames and credentials are transport secrets: model debug output redacts credential material and the provider contract does not persist them.

The canonical protocol exposes three capability identifiers: `ucr.realtime.webrtc.browser`, `ucr.realtime.webrtc.ice`, and `ucr.realtime.webrtc.turn`. They are currently reported as `Prepared`, not `Production`. `PreparedWebRtcProvider` validates the contract and fails closed with `TemporarilyUnavailable`; it deliberately does not pretend that a live peer connection exists.

The provider lifecycle is ephemeral: create session, apply remote description, add remote candidate, and close session. Closing provider state does not end the canonical Call. A concrete WebRTC engine adapter must remain beneath this boundary and must preserve UCR ownership of signalling policy, authorization, Conference lifecycle and encrypted media routing.

`LiveWebRtcProvider` is the first concrete engine adapter. It runs `webrtc-rs 0.17.2` on an isolated bounded worker, caps both queued commands and live peer sessions, maps deployment STUN/TURN settings into the engine, creates receive-only audio and video transceivers, emits a fully gathered SDP offer, applies a remote offer/answer and trickle ICE candidates, and closes ephemeral peer state deterministically. The synchronous provider contract never calls `block_on` inside an application Tokio runtime.

The authenticated RealtimeService signalling surface and reference browser camera/microphone client are now implemented. Realtime admission and media authority are deliberately separate server projections: admission controls **when** Conference media may run, while the effective media policy controls **what** the participant may publish after admission. Join and Heartbeat expose both projections from canonical Conference state. The browser therefore remains in a media-free waiting room until `ADMITTED`, then obtains the server offer and per-session ICE servers, creates a native `RTCPeerConnection`, and requests only the endpoint capture currently allowed by the server. Universal Conference audio is allowed only when the participant is not server-muted and may publish audio, camera only when camera + video publication are allowed, and screen sharing only when the independent screen-share permission is allowed. A view-only attendee does not receive gratuitous camera/microphone permission prompts. Policy is refreshed on heartbeat; revoked media authority stops the corresponding local capture and disables the control without creating a second browser-side role authority. Heartbeat also revalidates accepted participant state, so removal or loss of Conference admission ends local capture/session rather than leaving denied capture running. The browser sends its SDP answer and trickle ICE candidates, supports microphone/camera toggles and device selection, and performs bounded reconnect using the same still-valid realtime session. Signalling responses that may contain TURN credentials are `Cache-Control: no-store`.

Network recovery prefers an in-place authenticated ICE restart. `RestartWebRtc` revalidates the signed scope, call and session binding. The service requires the current `offer_id` even though protobuf marks the field optional for decoding. The live provider checks it on the same serialized worker that changes ICE. A successful restart supplies fresh session-bounded TURN credentials when configured and returns an offer with a new `offer_id`. Replies, trickled candidates, further restarts and cleanup must identify that offer. The ID never confers authority.

The browser applies the offer to its existing `RTCPeerConnection`, preserving the joined session and end-to-end cryptographic state. The private native RTP path requires relay evidence on the selected pair. A call receiving audio verifies renewed authenticated audio and playout progress when available. A full WebRTC transport rebuild remains a bounded fallback. When the browser actually goes offline during a Direct Call, the client stops capture, retires the local peer and waits for an admitted heartbeat before resuming. Device changes can also require a new peer. See [the handover regression scenarios](../docs/testing/secure-call-handover.md).

The reference browser also supports endpoint-only screen capture through `getDisplayMedia` when
the browser and endpoint E2EE adapter both support live source updates. Screen capture is previewed
locally and handed to the adapter as `screenStream`; it is stopped deterministically when the
browser ends sharing, the participant leaves, the E2EE DataChannel closes, the page is torn down,
or the server-projected screen-share authority is revoked. Explicit Leave stops local display
capture before any best-effort server shutdown request, so a stalled network cleanup cannot keep
the screen capture alive. The screen track is never attached to server-visible RTP. Browsers
without display-capture support (including mobile environments where the API is unavailable) keep
the control disabled. Screen-share authority is distinct from camera authority: the canonical
Universal Conference participant profile projects `screen_share_allowed` to the independent
server permission, Join/Heartbeat project that effective decision to the browser, and every
authenticated screen-share envelope is still revalidated at the realtime/SFU boundary. Browser UI
state is therefore privacy-preserving advice, never the authorization owner.

Conference media uses the server-created ordered DataChannel `ucr.e2ee.media.v1`, not raw browser RTP. The transport-neutral `SfuForwardEnvelope` wire v1 codec is owned by `ucr-protocol`; WebRTC owns only bounded 16,000-byte chunking/reassembly and delegates envelope encode/decode back to that protocol owner. The TypeScript endpoint mirror is byte-for-byte locked to the Rust codec by a fixed cross-language Conformance vector. The server canonical-validates the reassembled envelope, binds it to the active scope/call/session, revalidates current grant/device/publish policy, and routes the unchanged ciphertext through the existing `ConferenceRuntime -> SfuRuntime` path. Downlink ciphertext is chunked through the same DataChannel. The reference browser deliberately does not call `pc.addTrack(...)` and rejects unexpected RTP tracks, so endpoint camera/microphone samples are not exposed to the server merely because WebRTC signalling is connected.

Endpoint cryptography remains an endpoint responsibility. The TypeScript SDK now defines the versioned browser adapter contract `ucr.endpoint-e2ee.v1`; v1 requires `start`, `onEnvelope` and `stop`, with optional live `updateSources`. The reference browser accepts this v1 contract and temporarily preserves the previous unversioned hook shape for backwards compatibility, but rejects unknown explicit contract versions instead of silently guessing semantics. The adapter receives the local `MediaStream` plus a bounded `sendEnvelope` callback and is responsible for producing/opening canonical encrypted envelopes using endpoint-held MLS/group-media key material. If that adapter is absent or fails, the browser keeps the transport connected but publishes no media. UCR runtime/provider code receives neither exporter secrets nor plaintext media.

The shared crypto layer now also exposes endpoint-only group-media seal/open primitives that reuse the canonical MLS-derived traffic-key, AAD and Ed25519 source-signature contracts without depending on server-side stores or authorization state. This is the intended bridge surface for browser/native endpoint runtimes; membership and permission authority remain outside the primitive and must be supplied by canonical endpoint state.

Phase 43 now also executes controlled loopback ICE/DTLS connectivity evidence using the concrete `LiveWebRtcProvider` against an independent `webrtc-rs` peer. The test completes a real SDP offer/answer negotiation to `RTCPeerConnectionState::Connected`, restarts ICE on the same UCR `SessionId`, proves that the restarted offer carries a fresh ICE username fragment, answers that offer on the same independent peer, and requires the connection to remain live. This closes the in-process concrete-engine negotiation/restart evidence gap; it does not prove live public TURN traversal, WAN path handover, browser/native endpoint interoperability, or Internet-facing deployment behavior.

This still does **not** promote the public WebRTC capabilities above `Prepared`. Production maturity continues to require a concrete browser/native endpoint E2EE adapter with interoperable crypto evidence, live public TURN traversal evidence, broader ICE-restart/network-adversity proof across real network paths, browser/mobile interoperability, media-to-SFU load/backpressure evidence, and protected release evidence.

TURN credentials are issued per realtime session through `TurnRestCredentialIssuer`, never as a repository/static client password. The issuer follows coturn TURN REST shared-secret semantics: the username is `expiry_unix_seconds:session_id`, the credential is Base64(HMAC-SHA1(shared_secret, username)), TTL is bounded to 30–3600 seconds, and the in-memory shared secret is zeroized on drop. Realtime signalling additionally caps the issued TURN expiry at the signed realtime-session expiry and refuses fresh TURN issuance when less than the minimum 30-second credential lifetime remains. Credential/debug output is redacted. This closes credential issuance semantics but does not by itself make ICE/TURN connectivity Production; that still requires a live TURN deployment and interoperability evidence.

The production realtime daemon accepts STUN URLs from `UCR_WEBRTC_STUN_URLS` and TURN URLs from `UCR_WEBRTC_TURN_URLS`. TURN configuration requires `UCR_WEBRTC_TURN_SECRET_HEX`; `UCR_WEBRTC_TURN_TTL_SECONDS` defaults to 300 seconds and remains bounded by the provider policy. `UCR_WEBRTC_RELAY_ONLY=true` enforces relay-only ICE. Invalid or inconsistent ICE configuration fails daemon startup rather than silently falling back to static or unauthenticated credentials.

## Production boundary

A Production claim requires: bounded session/queue limits, authenticated public TLS edge, secret rotation, expiry/replay tests, concurrent join/leave tests, SFU backpressure evidence, restart behavior, browser/mobile interoperability tests, real ICE/STUN/TURN connectivity and protected release evidence. Contract presence alone is not a Production claim.
