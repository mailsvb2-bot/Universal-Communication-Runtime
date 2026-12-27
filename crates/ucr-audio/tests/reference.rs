use std::sync::atomic::{AtomicBool, Ordering};

use ucr_audio::{
    AudioCapabilityProvider, AudioError, AudioNegotiationResolver, AudioRuntime,
    PreparedAudioCapabilities, ResolvedAudioNegotiation,
};
use ucr_core::{AuthorizationEvaluator, CallStore, ConversationStore, GroupStore};
use ucr_model::{
    AudioChannelLayout, AudioCodecConfig, AudioFrameDuration, AudioStreamDescriptor, AudioStreamId,
    AuthorizationRequest, CallId, CallParticipant, CallParticipantState, CallParticipantUpdateKind,
    CallSession, CallSignal, CallSignalKind, CallSignallingState, CallTerminationReason,
    CapabilityDescriptor, ConversationId, ConversationKind, ConversationRecord, ConversationRef,
    DeliveryPolicy, EventId, GroupChange, GroupChangeKind, GroupCryptoState, GroupHistoryPolicy,
    GroupId, GroupMediaState, GroupOwnership, GroupRecord, GroupRole, OpaqueId, PrincipalId,
    PrincipalKind, PrincipalRef, ProtocolExtension, ScopedPrincipal, TenantId, TenantScope,
};
use ucr_protocol::{
    AUDIO_MEDIA_CAPABILITY, CanonicalError, CanonicalErrorCode, CryptoSuite,
    MANDATORY_AUDIO_SAMPLE_RATE_HZ, NegotiationResultEnvelope, OPUS_AUDIO_CODEC_CAPABILITY,
    ProtocolVersion, phase20_audio_capabilities,
};
use ucr_storage_memory::MemoryLocalStore;

#[derive(Debug, Clone, Copy)]
struct AllowAll;

impl AuthorizationEvaluator for AllowAll {
    fn authorize(&self, _request: &AuthorizationRequest) -> Result<(), CanonicalError> {
        Ok(())
    }
}

#[derive(Debug)]
struct ToggleAuthorization(AtomicBool);

impl AuthorizationEvaluator for ToggleAuthorization {
    fn authorize(&self, _request: &AuthorizationRequest) -> Result<(), CanonicalError> {
        if self.0.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied))
        }
    }
}

#[derive(Debug)]
struct ToggleCapabilities(AtomicBool);

impl AudioCapabilityProvider for ToggleCapabilities {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor> {
        if self.0.load(Ordering::SeqCst) {
            phase20_audio_capabilities()
        } else {
            Vec::new()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CriticalCapabilities;

impl AudioCapabilityProvider for CriticalCapabilities {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor> {
        let mut capabilities = phase20_audio_capabilities();
        capabilities[0].extensions.push(ProtocolExtension {
            name: "vendor.audio.required-semantics".to_owned(),
            critical: true,
            payload: Vec::new(),
        });
        capabilities
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NegotiationMode {
    Valid,
    Missing,
    MissingAudio,
    WrongCodec,
    CriticalCapabilityExtension,
}

#[derive(Debug, Clone)]
struct TestNegotiations {
    mode: NegotiationMode,
    participants: Vec<PrincipalRef>,
}

fn negotiations_with_mode(call: &CallSession, mode: NegotiationMode) -> TestNegotiations {
    TestNegotiations {
        mode,
        participants: call
            .participants
            .iter()
            .filter(|participant| {
                participant.state == CallParticipantState::Accepted
                    && participant.left_revision.is_none()
            })
            .map(|participant| participant.principal.clone())
            .collect(),
    }
}

fn negotiations_for(call: &CallSession) -> TestNegotiations {
    negotiations_with_mode(call, NegotiationMode::Valid)
}

impl AudioNegotiationResolver for TestNegotiations {
    fn resolve_audio_negotiation(
        &self,
        requested_scope: &TenantScope,
        call_id: &CallId,
        negotiation_ref: &OpaqueId,
        negotiation_generation: u64,
    ) -> Result<Option<ResolvedAudioNegotiation>, CanonicalError> {
        if self.mode == NegotiationMode::Missing {
            return Ok(None);
        }
        let mut capabilities = phase20_audio_capabilities();
        if self.mode == NegotiationMode::MissingAudio {
            capabilities.retain(|capability| capability.id != AUDIO_MEDIA_CAPABILITY);
        }
        if self.mode == NegotiationMode::CriticalCapabilityExtension {
            capabilities[0].extensions.push(ProtocolExtension {
                name: "vendor.audio.remote-required".to_owned(),
                critical: true,
                payload: b"required".to_vec(),
            });
        }
        let mut selected_codec = opus_codec();
        if self.mode == NegotiationMode::WrongCodec {
            selected_codec.frame_duration = AudioFrameDuration::Ms40;
        }
        Ok(Some(ResolvedAudioNegotiation {
            scope: requested_scope.clone(),
            call_id: call_id.clone(),
            negotiation_ref: negotiation_ref.clone(),
            negotiation_generation,
            result: NegotiationResultEnvelope {
                version: ProtocolVersion::new(1, 0),
                capabilities,
                extensions: Vec::new(),
                transcript_binding: Vec::new(),
                crypto_suite: CryptoSuite::UcrV1,
            },
            selected_codec,
            negotiated_participants: self.participants.clone(),
        }))
    }
}

fn opus_codec() -> AudioCodecConfig {
    AudioCodecConfig {
        codec_capability_id: OPUS_AUDIO_CODEC_CAPABILITY.to_owned(),
        sample_rate_hz: MANDATORY_AUDIO_SAMPLE_RATE_HZ,
        channel_layout: AudioChannelLayout::Mono,
        frame_duration: AudioFrameDuration::Ms20,
    }
}

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test id")
}

fn scope() -> TenantScope {
    TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-audio")),
        namespace_id: None,
    }
}

fn subject(id: &str) -> ScopedPrincipal {
    ScopedPrincipal {
        scope: scope(),
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid(id)),
            kind: PrincipalKind::Person,
        },
    }
}

fn signal(session: &CallSession, id: &str, kind: CallSignalKind) -> CallSignal {
    CallSignal {
        event_id: EventId::from_opaque(oid(id)),
        scope: session.scope.clone(),
        call_id: session.call_id.clone(),
        expected_revision: session.revision,
        kind,
    }
}

fn direct_call(
    install_media_negotiation: bool,
) -> (
    MemoryLocalStore,
    CallSession,
    ScopedPrincipal,
    ScopedPrincipal,
) {
    let store = MemoryLocalStore::default();
    let alice = subject("alice-audio");
    let bob = subject("bob-audio");
    let conversation = ConversationRecord {
        scope: scope(),
        conversation: ConversationRef {
            conversation_id: ConversationId::from_opaque(oid("conversation-audio")),
            kind: ConversationKind::Direct,
        },
        parent_conversation_id: None,
    };
    let session = CallSession {
        scope: scope(),
        call_id: CallId::from_opaque(oid("call-audio")),
        conversation: conversation.conversation.clone(),
        initiated_by: alice.principal.clone(),
        participants: vec![
            CallParticipant {
                principal: alice.principal.clone(),
                state: CallParticipantState::Accepted,
                joined_revision: 0,
                left_revision: None,
            },
            CallParticipant {
                principal: bob.principal.clone(),
                state: CallParticipantState::Invited,
                joined_revision: 0,
                left_revision: None,
            },
        ],
        signalling_state: CallSignallingState::Inviting,
        reconnecting_participant: None,
        media_negotiation_ref: None,
        media_negotiation_generation: 0,
        replication_generation: 0,
        revision: 0,
        termination_reason: None,
    };
    store
        .persist_conversation(&conversation)
        .expect("conversation");
    store.create_call(&alice, &session).expect("call");
    store
        .apply_call_signal(
            &bob,
            &signal(&session, "accept-audio", CallSignalKind::Accept),
        )
        .expect("accept");
    let mut active = store.call(&scope(), &session.call_id).unwrap().unwrap();
    assert_eq!(active.signalling_state, CallSignallingState::Active);
    if install_media_negotiation {
        store
            .apply_call_signal(
                &alice,
                &signal(
                    &active,
                    "install-audio-negotiation",
                    CallSignalKind::MediaRenegotiation {
                        negotiation_ref: oid("audio-negotiation-v1"),
                    },
                ),
            )
            .expect("install media negotiation");
        active = store.call(&scope(), &session.call_id).unwrap().unwrap();
    }
    (store, active, alice, bob)
}

fn active_call() -> (
    MemoryLocalStore,
    CallSession,
    ScopedPrincipal,
    ScopedPrincipal,
) {
    direct_call(true)
}

#[allow(clippy::too_many_lines)]
fn active_group_call() -> (
    MemoryLocalStore,
    CallSession,
    ScopedPrincipal,
    ScopedPrincipal,
    ScopedPrincipal,
    GroupRecord,
) {
    let store = MemoryLocalStore::default();
    let alice = subject("alice-group-audio");
    let bob = subject("bob-group-audio");
    let charlie = subject("charlie-group-audio");
    let conversation = ConversationRecord {
        scope: scope(),
        conversation: ConversationRef {
            conversation_id: ConversationId::from_opaque(oid("conversation-group-audio")),
            kind: ConversationKind::PrivateGroup,
        },
        parent_conversation_id: None,
    };
    let group = GroupRecord {
        scope: scope(),
        group_id: GroupId::from_opaque(oid("group-audio")),
        conversation: conversation.conversation.clone(),
        ownership: GroupOwnership::PersonOwned(alice.principal.clone()),
        history_policy: GroupHistoryPolicy::FullHistory,
        delivery_policy: DeliveryPolicy::Durable,
        crypto_state: GroupCryptoState {
            capability_id: None,
            epoch: 0,
            state_ref: None,
        },
        public_policy: None,
        media_state: GroupMediaState::Idle,
        bridge_mappings: Vec::new(),
        replication_generation: 0,
        revision: 0,
    };
    store
        .create_group(&conversation, &group, &alice)
        .expect("group");
    for (revision, id, member) in [
        (0, "add-bob-group-audio", bob.principal.clone()),
        (1, "add-charlie-group-audio", charlie.principal.clone()),
    ] {
        store
            .apply_group_change(
                &alice,
                &GroupChange {
                    event_id: EventId::from_opaque(oid(id)),
                    scope: scope(),
                    group_id: group.group_id.clone(),
                    expected_revision: revision,
                    kind: GroupChangeKind::AddMember {
                        member,
                        role: GroupRole::Member,
                    },
                    next_crypto_state: None,
                },
            )
            .expect("add group member");
    }
    let session = CallSession {
        scope: scope(),
        call_id: CallId::from_opaque(oid("call-group-audio")),
        conversation: conversation.conversation,
        initiated_by: alice.principal.clone(),
        participants: vec![
            CallParticipant {
                principal: alice.principal.clone(),
                state: CallParticipantState::Accepted,
                joined_revision: 0,
                left_revision: None,
            },
            CallParticipant {
                principal: bob.principal.clone(),
                state: CallParticipantState::Invited,
                joined_revision: 0,
                left_revision: None,
            },
            CallParticipant {
                principal: charlie.principal.clone(),
                state: CallParticipantState::Invited,
                joined_revision: 0,
                left_revision: None,
            },
        ],
        signalling_state: CallSignallingState::Inviting,
        reconnecting_participant: None,
        media_negotiation_ref: None,
        media_negotiation_generation: 0,
        replication_generation: 0,
        revision: 0,
        termination_reason: None,
    };
    store.create_call(&alice, &session).expect("group call");
    store
        .apply_call_signal(
            &bob,
            &signal(&session, "bob-accept-group-audio", CallSignalKind::Accept),
        )
        .expect("bob accept");
    let after_bob = store.call(&scope(), &session.call_id).unwrap().unwrap();
    store
        .apply_call_signal(
            &charlie,
            &signal(
                &after_bob,
                "charlie-accept-group-audio",
                CallSignalKind::Accept,
            ),
        )
        .expect("charlie accept");
    let active = store.call(&scope(), &session.call_id).unwrap().unwrap();
    assert_eq!(active.signalling_state, CallSignallingState::Active);
    store
        .apply_call_signal(
            &alice,
            &signal(
                &active,
                "install-group-audio-negotiation",
                CallSignalKind::MediaRenegotiation {
                    negotiation_ref: oid("group-audio-negotiation-v1"),
                },
            ),
        )
        .expect("install group media negotiation");
    let active = store.call(&scope(), &session.call_id).unwrap().unwrap();
    (store, active, alice, bob, charlie, group)
}

fn descriptor(call: &CallSession, source: &ScopedPrincipal) -> AudioStreamDescriptor {
    AudioStreamDescriptor {
        scope: call.scope.clone(),
        call_id: call.call_id.clone(),
        stream_id: AudioStreamId::from_opaque(oid("audio-stream")),
        source: source.principal.clone(),
        codec: opus_codec(),
        negotiation_ref: call
            .media_negotiation_ref
            .clone()
            .expect("audio requires canonical media negotiation"),
        negotiation_generation: call.media_negotiation_generation,
    }
}

#[test]
fn direct_call_encodes_and_decodes_real_opus_without_media_brain_duplication() {
    let (store, call, alice, bob) = active_call();
    let negotiations = negotiations_for(&call);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    let descriptor = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &descriptor).expect("sender");
    let mut receiver = runtime.open_receiver(&bob, &descriptor).expect("receiver");

    let pcm = vec![0_i16; 960];
    let frame = sender.encode_pcm(&pcm).expect("encode");
    assert!(!frame.payload.is_empty());
    assert_eq!(frame.sequence, 0);
    assert_eq!(frame.media_timestamp_samples, 0);
    assert!(!format!("{frame:?}").contains(&format!("{:?}", frame.payload)));

    let decoded = receiver.decode_frame(&frame).expect("decode");
    assert_eq!(decoded.len(), pcm.len());
    assert_eq!(
        receiver.decode_frame(&frame),
        Err(AudioError::DuplicateOrOutOfOrder)
    );
}
#[test]
fn live_opus_sender_accepts_bounded_adaptive_bitrate_changes_without_wire_redefinition() {
    let (store, call, alice, bob) = active_call();
    let negotiations = negotiations_for(&call);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    let descriptor = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &descriptor).expect("sender");
    let mut receiver = runtime.open_receiver(&bob, &descriptor).expect("receiver");
    let pcm = vec![0_i16; 960];

    sender
        .set_target_bitrate_bps(48_000)
        .expect("normal adaptive bitrate");
    sender.update_packet_loss(Some(900)).expect("9% loss");
    sender.update_packet_loss(Some(3_000)).expect("bounded FEC");
    assert!(sender.update_packet_loss(Some(10_001)).is_err());
    sender.update_packet_loss(None).expect("route reset");
    let normal = sender.encode_pcm(&pcm).expect("normal frame");
    assert_eq!(
        receiver.decode_frame(&normal).expect("decode normal").len(),
        pcm.len()
    );

    sender
        .set_target_bitrate_bps(16_000)
        .expect("low adaptive bitrate");
    let low = sender.encode_pcm(&pcm).expect("low frame");
    assert_eq!(low.sequence, normal.sequence + 1);
    assert_eq!(
        receiver.decode_frame(&low).expect("decode low").len(),
        pcm.len()
    );
    assert_eq!(
        sender.set_target_bitrate_bps(5_999),
        Err(AudioError::BitrateOutOfRange)
    );
}

#[test]
fn media_renegotiation_invalidates_open_audio_stream_before_next_frame() {
    let (store, call, alice, _bob) = active_call();
    let negotiations = negotiations_for(&call);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    let descriptor = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &descriptor).expect("sender");

    store
        .apply_call_signal(
            &alice,
            &signal(
                &call,
                "renegotiate-audio",
                CallSignalKind::MediaRenegotiation {
                    negotiation_ref: oid("audio-negotiation-v2"),
                },
            ),
        )
        .expect("renegotiate");

    assert_eq!(
        sender.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::NegotiationGenerationMismatch)
    );
}
#[test]
fn terminated_call_revokes_open_audio_sender_before_next_frame() {
    let (store, call, alice, _bob) = active_call();
    let negotiations = negotiations_for(&call);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    let descriptor = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &descriptor).expect("sender");

    store
        .apply_call_signal(
            &alice,
            &signal(
                &call,
                "terminate-audio",
                CallSignalKind::Terminate {
                    reason: CallTerminationReason::Completed,
                },
            ),
        )
        .expect("terminate");

    assert!(matches!(
        sender.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::CallUnavailable | AudioError::CallNotActive)
    ));
}
#[test]
fn group_audio_reuses_group_call_authority_and_revokes_open_sender_on_removal() {
    let (store, call, alice, _bob, charlie, group) = active_group_call();
    let negotiations = negotiations_for(&call);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    let mut stream = descriptor(&call, &charlie);
    stream.stream_id = AudioStreamId::from_opaque(oid("group-audio-stream"));
    let mut sender = runtime
        .open_sender(&charlie, &stream)
        .expect("group sender");
    let mut receiver = runtime
        .open_receiver(&alice, &stream)
        .expect("group receiver");

    let frame = sender.encode_pcm(&vec![0_i16; 960]).expect("group encode");
    assert_eq!(
        receiver.decode_frame(&frame).expect("group decode").len(),
        960
    );

    store
        .apply_group_change(
            &alice,
            &GroupChange {
                event_id: EventId::from_opaque(oid("remove-charlie-group-audio")),
                scope: scope(),
                group_id: group.group_id,
                expected_revision: 2,
                kind: GroupChangeKind::RemoveMember {
                    member: charlie.principal,
                },
                next_crypto_state: None,
            },
        )
        .expect("remove source from group");

    assert!(matches!(
        sender.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::CallUnavailable
            | AudioError::SubjectNotAccepted
            | AudioError::SourceNotAccepted)
    ));
    assert!(matches!(
        receiver.decode_frame(&frame),
        Err(AudioError::CallUnavailable | AudioError::SourceNotAccepted)
    ));
}
#[test]
fn runtime_capability_revocation_stops_an_already_open_sender() {
    let (store, call, alice, _bob) = active_call();
    let negotiations = negotiations_for(&call);
    let capabilities = ToggleCapabilities(AtomicBool::new(true));
    let runtime = AudioRuntime::new(&AllowAll, &store, &capabilities, &negotiations);
    let stream = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &stream).expect("sender");
    sender.encode_pcm(&vec![0_i16; 960]).expect("first frame");

    capabilities.0.store(false, Ordering::SeqCst);
    assert_eq!(
        sender.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::CapabilityUnavailable)
    );
}
#[test]
fn invited_group_participant_cannot_receive_active_call_audio_before_accepting() {
    let (store, call, alice, _bob, _charlie, group) = active_group_call();
    let negotiations = negotiations_for(&call);
    let dave = subject("dave-group-audio");
    store
        .apply_group_change(
            &alice,
            &GroupChange {
                event_id: EventId::from_opaque(oid("add-dave-group-audio")),
                scope: scope(),
                group_id: group.group_id,
                expected_revision: 2,
                kind: GroupChangeKind::AddMember {
                    member: dave.principal.clone(),
                    role: GroupRole::Member,
                },
                next_crypto_state: None,
            },
        )
        .expect("add invited listener to group");
    store
        .apply_call_signal(
            &alice,
            &signal(
                &call,
                "invite-dave-to-active-audio-call",
                CallSignalKind::ParticipantUpdate {
                    participant: dave.principal.clone(),
                    kind: CallParticipantUpdateKind::Add,
                },
            ),
        )
        .expect("invite listener to active call");
    let current = store.call(&scope(), &call.call_id).unwrap().unwrap();
    let stream = descriptor(&current, &alice);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    assert_eq!(
        runtime.open_receiver(&dave, &stream).map(|_| ()),
        Err(AudioError::SubjectNotAccepted)
    );
}
#[test]
fn unsupported_critical_audio_capability_extension_fails_closed() {
    let (store, call, alice, _bob) = active_call();
    let negotiations = negotiations_for(&call);
    let stream = descriptor(&call, &alice);
    let runtime = AudioRuntime::new(&AllowAll, &store, &CriticalCapabilities, &negotiations);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::CapabilityUnavailable)
    );
}
#[test]
fn runtime_permission_revocation_stops_an_already_open_sender() {
    let (store, call, alice, _bob) = active_call();
    let negotiations = negotiations_for(&call);
    let authorization = ToggleAuthorization(AtomicBool::new(true));
    let runtime = AudioRuntime::new(
        &authorization,
        &store,
        &PreparedAudioCapabilities,
        &negotiations,
    );
    let stream = descriptor(&call, &alice);
    let mut sender = runtime.open_sender(&alice, &stream).expect("sender");
    sender.encode_pcm(&vec![0_i16; 960]).expect("first frame");

    authorization.0.store(false, Ordering::SeqCst);
    assert_eq!(
        sender.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::Authorization(CanonicalError::new(
            CanonicalErrorCode::PermissionDenied
        )))
    );
}
#[test]
fn active_call_without_canonical_media_negotiation_cannot_open_audio() {
    let (store, call, alice, _bob) = direct_call(false);
    let negotiations = negotiations_for(&call);
    assert!(call.media_negotiation_ref.is_none());
    let stream = AudioStreamDescriptor {
        scope: call.scope.clone(),
        call_id: call.call_id.clone(),
        stream_id: AudioStreamId::from_opaque(oid("unnegotiated-audio-stream")),
        source: alice.principal.clone(),
        codec: opus_codec(),
        negotiation_ref: oid("fabricated-negotiation-ref"),
        negotiation_generation: call.media_negotiation_generation,
    };
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::MissingNegotiation)
    );
}
#[test]
fn negotiated_result_must_include_audio_and_exact_selected_codec() {
    let (store, call, alice, _bob) = active_call();
    let stream = descriptor(&call, &alice);
    for (mode, expected) in [
        (
            NegotiationMode::MissingAudio,
            AudioError::NegotiatedCapabilityUnavailable,
        ),
        (
            NegotiationMode::WrongCodec,
            AudioError::NegotiatedCodecMismatch,
        ),
    ] {
        let negotiations = negotiations_with_mode(&call, mode);
        let runtime =
            AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
        assert_eq!(
            runtime.open_sender(&alice, &stream).map(|_| ()),
            Err(expected)
        );
    }
}

#[test]
fn remote_critical_negotiated_capability_extension_fails_closed() {
    let (store, call, alice, _bob) = active_call();
    let stream = descriptor(&call, &alice);
    let negotiations = negotiations_with_mode(&call, NegotiationMode::CriticalCapabilityExtension);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::UnsupportedNegotiationExtension)
    );
}

#[test]
fn missing_resolved_negotiation_fails_closed_even_when_call_ref_exists() {
    let (store, call, alice, _bob) = active_call();
    let stream = descriptor(&call, &alice);
    let negotiations = negotiations_with_mode(&call, NegotiationMode::Missing);
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &negotiations);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::MissingNegotiation)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn newly_accepted_group_participant_requires_fresh_media_negotiation() {
    let (store, call, alice, _bob, _charlie, group) = active_group_call();
    let negotiations_v1 = negotiations_for(&call);
    let stream_v1 = descriptor(&call, &alice);
    let runtime_v1 = AudioRuntime::new(
        &AllowAll,
        &store,
        &PreparedAudioCapabilities,
        &negotiations_v1,
    );
    let mut sender_v1 = runtime_v1
        .open_sender(&alice, &stream_v1)
        .expect("sender before membership change");
    sender_v1
        .encode_pcm(&vec![0_i16; 960])
        .expect("media before join");

    let dave = subject("dave-accepted-audio");
    store
        .apply_group_change(
            &alice,
            &GroupChange {
                event_id: EventId::from_opaque(oid("add-dave-negotiation-binding")),
                scope: scope(),
                group_id: group.group_id,
                expected_revision: 2,
                kind: GroupChangeKind::AddMember {
                    member: dave.principal.clone(),
                    role: GroupRole::Member,
                },
                next_crypto_state: None,
            },
        )
        .expect("add dave to group");
    store
        .apply_call_signal(
            &alice,
            &signal(
                &call,
                "invite-dave-negotiation-binding",
                CallSignalKind::ParticipantUpdate {
                    participant: dave.principal.clone(),
                    kind: CallParticipantUpdateKind::Add,
                },
            ),
        )
        .expect("invite dave to call");

    // Inviting a participant does not alter the Accepted set, so existing media remains valid.
    sender_v1
        .encode_pcm(&vec![0_i16; 960])
        .expect("media while dave remains invited");

    let invited = store.call(&scope(), &call.call_id).unwrap().unwrap();
    store
        .apply_call_signal(
            &dave,
            &signal(
                &invited,
                "dave-accept-negotiation-binding",
                CallSignalKind::Accept,
            ),
        )
        .expect("dave accepts");
    let accepted = store.call(&scope(), &call.call_id).unwrap().unwrap();
    assert_eq!(
        accepted.media_negotiation_ref, call.media_negotiation_ref,
        "signalling participant acceptance does not itself invent media negotiation"
    );

    assert_eq!(
        sender_v1.encode_pcm(&vec![0_i16; 960]),
        Err(AudioError::NegotiatedParticipantSetMismatch)
    );
    let old_stream = descriptor(&accepted, &alice);
    assert_eq!(
        runtime_v1.open_receiver(&dave, &old_stream).map(|_| ()),
        Err(AudioError::NegotiatedParticipantSetMismatch)
    );

    store
        .apply_call_signal(
            &alice,
            &signal(
                &accepted,
                "renegotiate-after-dave-accept",
                CallSignalKind::MediaRenegotiation {
                    negotiation_ref: oid("audio-negotiation-with-dave"),
                },
            ),
        )
        .expect("fresh negotiation after accepted set changed");
    let renewed = store.call(&scope(), &call.call_id).unwrap().unwrap();
    let negotiations_v2 = negotiations_for(&renewed);
    let stream_v2 = descriptor(&renewed, &alice);
    let runtime_v2 = AudioRuntime::new(
        &AllowAll,
        &store,
        &PreparedAudioCapabilities,
        &negotiations_v2,
    );
    let mut sender_v2 = runtime_v2
        .open_sender(&alice, &stream_v2)
        .expect("sender after fresh negotiation");
    let frame = sender_v2
        .encode_pcm(&vec![0_i16; 960])
        .expect("media after fresh negotiation");
    let mut dave_receiver = runtime_v2
        .open_receiver(&dave, &stream_v2)
        .expect("new accepted participant after fresh negotiation");
    assert_eq!(dave_receiver.decode_frame(&frame).unwrap().len(), 960);
}

#[test]
fn duplicate_or_incomplete_negotiated_participant_set_fails_closed() {
    let (store, call, alice, _bob) = active_call();
    let stream = descriptor(&call, &alice);

    let mut duplicate = negotiations_for(&call);
    duplicate.participants.push(alice.principal.clone());
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &duplicate);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::NegotiatedParticipantsInvalid)
    );

    let mut incomplete = negotiations_for(&call);
    incomplete.participants.pop();
    let runtime = AudioRuntime::new(&AllowAll, &store, &PreparedAudioCapabilities, &incomplete);
    assert_eq!(
        runtime.open_sender(&alice, &stream).map(|_| ()),
        Err(AudioError::NegotiatedParticipantSetMismatch)
    );
}
