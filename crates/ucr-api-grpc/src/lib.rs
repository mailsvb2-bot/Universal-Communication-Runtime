#![forbid(unsafe_code)]

use std::{fmt, sync::Arc};

use tonic::{Request, Response, Status, metadata::MetadataMap};
use ucr_core::{
    AtomicTrustedDeviceEnrollmentStore, AuthorizationEvaluator, CallStore, CanonicalTransportError,
    ClassifiedTransportFailure, CommandAcceptanceStore, CommunicationIntentStore,
    ConversationStore, DeviceLifecycleStore, EventApiIngress, EventAppendStatus,
    EventCursorRejection, EventDeliveryClock, EventSubscriptionStore,
    ExternalIdentityBindingLookup, ExternalIdentityBindingStore, GroupMessageStore, IdentityStore,
    IntegrationIngress, MAX_RECORDING_PROVIDER_EXPORT_BYTES,
    MAX_RECORDING_PROVIDER_MEDIA_TYPE_BYTES, MessageStore, RouteCandidate, ServiceAuditStore,
    ServiceCredentialSecret, ServiceCredentialStore, ServicePrincipalRequestGate,
    ServiceQuotaClock, ServiceQuotaStore, StoreForwardStore, SyncStore, SyncTransition,
    TransportFailureDisposition, TransportProvider, TrustedSigningKeyStore,
};
use ucr_group_mls::{
    MAX_MLS_BOOTSTRAP_BYTES, MAX_MLS_BOOTSTRAP_COMMITS, MAX_MLS_KEY_PACKAGE_BYTES,
};
use ucr_model::{
    ActorId, ActorKind, AttachmentId, AuthorizationRequest, CallId, CallParticipant,
    CallParticipantState, CallParticipantUpdateKind, CallReconnectPhase, CallSession, CallSignal,
    CallSignalKind, CallSignallingState, CallTerminationReason, CommandEnvelope, CommandId,
    CommunicationIntent, ConversationId, ConversationKind, ConversationRecord, ConversationRef,
    CorrelationContext, CryptoSuite, DeliveryId, DeliveryPolicy, DeliveryState, DeviceDescriptor,
    DeviceId, DeviceLifecycleState, DeviceRef, EndpointAddress, EndpointId, EventConsumerCursor,
    EventDeadLetter, EventDeliveryBatch, EventDeliveryFailureKind, EventEnvelope, EventPollResult,
    EventSubscription, EventSubscriptionId, EventSubscriptionMode, EventSubscriptionStart,
    ExternalIdentityBinding, ExternalMessageMapping, GroupBridgeMapping, GroupChange,
    GroupChangeKind, GroupCryptoState, GroupHistoryPolicy, GroupId, GroupMediaState,
    GroupMemberState, GroupMembership, GroupOwnership, GroupPermission, GroupRecord, GroupRole,
    IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord, IntegrationId,
    IntentConstraints, IntentId, KeyId, KeyPurpose, MessageCryptoMetadata, MessageEnvelope,
    MessageId, MessageRelation, MessageRelationKind, MessageSignature, NamespaceId, OpaqueId,
    OriginRef, PrincipalId, PrincipalKind, PrincipalRef, ProtocolExtension, ProtocolVersion,
    PublicGroupDiscovery, PublicGroupJoinPolicy, PublicGroupPolicy, PublicKeyDescriptor,
    ServiceAuditOperationRef, ServiceCredentialId, SessionId, StoreForwardId, StoreForwardJob,
    StoreForwardPolicy, SyncCheckpoint, SyncLinkKind, SyncMode, SyncSelection, SyncSession,
    SyncState, TenantId, TenantScope,
};
use ucr_protocol::{
    AcknowledgementEnvelope, CanonicalError, CanonicalErrorCode, CommandReceipt,
    CommandReceiptStatus, EXTERNAL_MESSAGE_ID_LIMIT, EXTERNAL_MESSAGE_MAPPING_LIMIT,
    LOCAL_TRANSPORT_USE_PERMISSION, MAX_COMMAND_PAYLOAD_LEN, MAX_EVENT_BATCH_ITEMS,
    MAX_EVENT_DELIVERY_BATCH_BYTES, MAX_EVENT_DELIVERY_SIZE, MAX_EVENT_INTEGRITY_METADATA_LEN,
    MAX_EVENT_PAYLOAD_LEN, MAX_EXTENSION_PAYLOAD_LEN, MAX_IDEMPOTENCY_KEY_LEN,
    MAX_INTENT_POLICY_VALUE_LEN, MAX_INTENT_TRANSPORT_CONSTRAINTS, MAX_NAMESPACED_IDENTIFIER_LEN,
    MAX_PROTOCOL_EXTENSIONS, MESSAGE_ATTACHMENT_LIMIT, MESSAGE_CRYPTO_METADATA_LIMIT,
    MESSAGE_RELATION_LIMIT, SERVICE_AUDIT_LOCAL_TRANSPORT_TRANSMIT_OPERATION_KIND,
    SIGNATURE_ALGORITHM_ID, SIGNATURE_LEN, acknowledgement_for, error_envelope_from_canonical,
    validate_endpoint_address,
};
use ucr_store_forward::StoreForwardIngress;
use ucr_transport_internet::{LOCAL_TCP_CAPABILITY, LocalTransportProvider};

/// Generated Rust mapping of the versioned public `ucr.v1` protobuf/gRPC contract.
#[allow(clippy::all, clippy::pedantic)]
pub mod pb {
    tonic::include_proto!("ucr.v1");
}

mod machine_api_auth;
pub use machine_api_auth::MachineTokenVerificationKeyProvider;
mod mutation_idempotency;

mod attachment_service;
pub use attachment_service::{GrpcAttachmentService, attachment_service_server};

mod mesh_service;
pub use mesh_service::{
    AuthenticatedMeshPeerSession, GrpcMeshService, MeshPeerSessionResolver, mesh_service_server,
};

mod recovery_service;
pub use recovery_service::{GrpcRecoveryService, recovery_service_server};

mod conference_service;
pub use conference_service::{GrpcConferenceService, conference_service_server};

mod attendance_handoff;
mod realtime_service;
pub use realtime_service::{
    GrpcRealtimeService, REALTIME_AUTHORIZATION_METADATA_KEY, RealtimeCleanupSweep,
    RealtimeSfuMediaRouter, RealtimeSfuPlacementLifecycle, RealtimeValidatedMediaObserver,
    RealtimeWebRtcDependencies, realtime_service_server,
};

mod recording_service;
pub use recording_service::{
    GrpcRecordingService, RecordingMediaProviderResolver, RecordingRetentionSweep,
    expire_due_recordings_once, recording_export_issued_event, recording_provider_ready_event,
    recording_service_server,
};

mod universal_conference_service;
pub use universal_conference_service::{
    AttendanceLiveSession, ConferenceAttendanceLiveReader, FirstPartyRoomJoinAttempt,
    GrpcUniversalConferenceService, UniversalConferenceRuntimeCapabilities,
    canonical_universal_conference_lifecycle_event, issue_authenticated_first_party_room_join,
    prepare_authenticated_first_party_room_call, universal_conference_service_server,
};

mod operator_runtime_service;
pub use operator_runtime_service::{
    GrpcOperatorRuntimeService, MAX_OPERATOR_SFU_LEASE_TTL_MS, MIN_OPERATOR_SFU_LEASE_TTL_MS,
    OperatorRuntimeHealthSource, OperatorSfuClusterControl, OperatorSfuClusterError,
    OperatorSfuNodeHeartbeat, operator_runtime_service_server,
};

mod sfu_placement_service;
pub use sfu_placement_service::{GrpcSfuPlacementService, sfu_placement_service_server};

mod sfu_node_media_service;
pub use sfu_node_media_service::{
    GrpcSfuNodeMediaService, SFU_NODE_RECEIPT_CHANNEL_CAPACITY, sfu_node_media_service_server,
};

mod sfu_node_media_client;
pub use sfu_node_media_client::{
    GrpcSfuNodeMediaClient, SfuNodeMediaClientError, SfuNodeMediaClientTlsConfig,
};

mod sfu_placement_media_router;
pub use sfu_placement_media_router::{
    PlacementAwareSfuNodeRouter, SfuPlacementForwardResult, SfuPlacementMediaRouterError,
    SfuPlacementRoutingPolicy,
};

mod machine_auth_service;
pub use machine_auth_service::{
    GrpcMachineAuthService, MachineAuthDiscovery, machine_auth_service_server,
};

pub const SERVICE_CREDENTIAL_ID_METADATA_KEY: &str = "ucr-service-credential-id-bin";
pub const SERVICE_CREDENTIAL_SECRET_METADATA_KEY: &str = "ucr-service-credential-secret-bin";
pub const GRPC_DIAGNOSTIC_DOMAIN: &str = "ucr.grpc.binding";
const PROTOBUF_TAG_MAX_BYTES: usize = 2;
const PROTOBUF_U32_MAX_BYTES: usize = 5;
const PROTOBUF_U64_MAX_BYTES: usize = 10;
const PROTOBUF_I64_MAX_BYTES: usize = 10;
const PROTOBUF_ENUM_MAX_BYTES: usize = 1;
const PROTOBUF_LEN_PREFIX_MAX_BYTES: usize = 5;
const PROTOBUF_BOOL_MAX_BYTES: usize = 1;
const OPAQUE_ID_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + OpaqueId::MAX_LEN;
const OPAQUE_ID_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + OPAQUE_ID_WIRE_MAX_BYTES;
const TENANT_SCOPE_WIRE_MAX_BYTES: usize = 2 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const TENANT_SCOPE_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + TENANT_SCOPE_WIRE_MAX_BYTES;
const NAMESPACED_STRING_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_NAMESPACED_IDENTIFIER_LEN;
const POLICY_STRING_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_INTENT_POLICY_VALUE_LEN;
const COMMAND_PAYLOAD_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_COMMAND_PAYLOAD_LEN;
const IDEMPOTENCY_KEY_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_IDEMPOTENCY_KEY_LEN;
const ENUM_FIELD_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES + PROTOBUF_ENUM_MAX_BYTES;
const U32_FIELD_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES + PROTOBUF_U32_MAX_BYTES;
const U64_FIELD_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES + PROTOBUF_U64_MAX_BYTES;
const I64_FIELD_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES + PROTOBUF_I64_MAX_BYTES;
const CORRELATION_WIRE_MAX_BYTES: usize =
    2 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES + IDEMPOTENCY_KEY_FIELD_WIRE_MAX_BYTES;
const CORRELATION_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + CORRELATION_WIRE_MAX_BYTES;
const PROTOCOL_VERSION_WIRE_MAX_BYTES: usize = 2 * U32_FIELD_WIRE_MAX_BYTES;
const PROTOCOL_VERSION_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + PROTOCOL_VERSION_WIRE_MAX_BYTES;
const EXTENSION_WIRE_MAX_BYTES: usize = NAMESPACED_STRING_FIELD_WIRE_MAX_BYTES
    + PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_BOOL_MAX_BYTES
    + PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_LEN_PREFIX_MAX_BYTES
    + MAX_EXTENSION_PAYLOAD_LEN;
const EXTENSION_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + EXTENSION_WIRE_MAX_BYTES;
const COMMAND_ENVELOPE_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + NAMESPACED_STRING_FIELD_WIRE_MAX_BYTES
    + COMMAND_PAYLOAD_FIELD_WIRE_MAX_BYTES
    + CORRELATION_FIELD_WIRE_MAX_BYTES
    + PROTOCOL_VERSION_FIELD_WIRE_MAX_BYTES
    + MAX_PROTOCOL_EXTENSIONS * EXTENSION_FIELD_WIRE_MAX_BYTES;
const INTEGRATION_COMMAND_REQUEST_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + COMMAND_ENVELOPE_WIRE_MAX_BYTES;

const EVENT_PAYLOAD_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_EVENT_PAYLOAD_LEN;
const EVENT_INTEGRITY_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MAX_EVENT_INTEGRITY_METADATA_LEN;

const CONVERSATION_REF_WIRE_MAX_BYTES: usize =
    OPAQUE_ID_FIELD_WIRE_MAX_BYTES + ENUM_FIELD_WIRE_MAX_BYTES;
const CONVERSATION_REF_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + CONVERSATION_REF_WIRE_MAX_BYTES;
const ACTOR_REF_WIRE_MAX_BYTES: usize =
    2 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES + ENUM_FIELD_WIRE_MAX_BYTES;
const ACTOR_REF_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + ACTOR_REF_WIRE_MAX_BYTES;
const DEVICE_REF_WIRE_MAX_BYTES: usize = 2 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const DEVICE_REF_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + DEVICE_REF_WIRE_MAX_BYTES;
const EVENT_ENVELOPE_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + NAMESPACED_STRING_FIELD_WIRE_MAX_BYTES
    + EVENT_PAYLOAD_FIELD_WIRE_MAX_BYTES
    + U64_FIELD_WIRE_MAX_BYTES
    + CORRELATION_FIELD_WIRE_MAX_BYTES
    + PROTOCOL_VERSION_FIELD_WIRE_MAX_BYTES
    + EVENT_INTEGRITY_FIELD_WIRE_MAX_BYTES
    + MAX_PROTOCOL_EXTENSIONS * EXTENSION_FIELD_WIRE_MAX_BYTES
    + ACTOR_REF_FIELD_WIRE_MAX_BYTES
    + DEVICE_REF_FIELD_WIRE_MAX_BYTES
    + I64_FIELD_WIRE_MAX_BYTES;
const EVENT_PUBLISH_REQUEST_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + EVENT_ENVELOPE_WIRE_MAX_BYTES;
const EVENT_ENVELOPE_WIRE_OVERHEAD_MAX_BYTES: usize =
    EVENT_ENVELOPE_WIRE_MAX_BYTES - MAX_EVENT_DELIVERY_SIZE;
const EVENT_CURSOR_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_LEN_PREFIX_MAX_BYTES
    + ucr_protocol::MAX_EVENT_CONSUMER_CURSOR_LEN;
const EVENT_CURSOR_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + EVENT_CURSOR_WIRE_MAX_BYTES;
const EVENT_BATCH_EVENT_FIELD_OVERHEAD_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES;
const EVENT_DELIVERY_BATCH_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + MAX_EVENT_DELIVERY_BATCH_BYTES
    + MAX_EVENT_BATCH_ITEMS
        * (EVENT_ENVELOPE_WIRE_OVERHEAD_MAX_BYTES + EVENT_BATCH_EVENT_FIELD_OVERHEAD_MAX_BYTES)
    + EVENT_CURSOR_FIELD_WIRE_MAX_BYTES
    + U32_FIELD_WIRE_MAX_BYTES;
const EVENT_POLL_RESPONSE_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + EVENT_DELIVERY_BATCH_WIRE_MAX_BYTES;
const ORIGIN_REF_WIRE_MAX_BYTES: usize = 3 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const ORIGIN_REF_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + ORIGIN_REF_WIRE_MAX_BYTES;
const MESSAGE_RELATION_WIRE_MAX_BYTES: usize =
    ENUM_FIELD_WIRE_MAX_BYTES + OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const MESSAGE_RELATION_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MESSAGE_RELATION_WIRE_MAX_BYTES;
const EXTERNAL_MESSAGE_ID_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + EXTERNAL_MESSAGE_ID_LIMIT;
const EXTERNAL_MESSAGE_MAPPING_WIRE_MAX_BYTES: usize =
    OPAQUE_ID_FIELD_WIRE_MAX_BYTES + EXTERNAL_MESSAGE_ID_FIELD_WIRE_MAX_BYTES;
const EXTERNAL_MESSAGE_MAPPING_FIELD_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_LEN_PREFIX_MAX_BYTES
    + EXTERNAL_MESSAGE_MAPPING_WIRE_MAX_BYTES;
const MESSAGE_CRYPTO_METADATA_FIELD_BYTES_MAX: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MESSAGE_CRYPTO_METADATA_LIMIT;
const MESSAGE_CRYPTO_METADATA_WIRE_MAX_BYTES: usize = ENUM_FIELD_WIRE_MAX_BYTES
    + OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + MESSAGE_CRYPTO_METADATA_FIELD_BYTES_MAX;
const MESSAGE_CRYPTO_METADATA_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MESSAGE_CRYPTO_METADATA_WIRE_MAX_BYTES;
const SIGNATURE_ALGORITHM_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + SIGNATURE_ALGORITHM_ID.len();
const SIGNATURE_BYTES_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + SIGNATURE_LEN;
const MESSAGE_SIGNATURE_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + SIGNATURE_ALGORITHM_FIELD_WIRE_MAX_BYTES
    + U32_FIELD_WIRE_MAX_BYTES
    + SIGNATURE_BYTES_FIELD_WIRE_MAX_BYTES;
const MESSAGE_SIGNATURE_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MESSAGE_SIGNATURE_WIRE_MAX_BYTES;
const MESSAGE_ENVELOPE_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + CONVERSATION_REF_FIELD_WIRE_MAX_BYTES
    + ACTOR_REF_FIELD_WIRE_MAX_BYTES
    + DEVICE_REF_FIELD_WIRE_MAX_BYTES
    + U64_FIELD_WIRE_MAX_BYTES
    + COMMAND_PAYLOAD_FIELD_WIRE_MAX_BYTES
    + ENUM_FIELD_WIRE_MAX_BYTES
    + CORRELATION_FIELD_WIRE_MAX_BYTES
    + MAX_PROTOCOL_EXTENSIONS * EXTENSION_FIELD_WIRE_MAX_BYTES
    + ORIGIN_REF_FIELD_WIRE_MAX_BYTES
    + I64_FIELD_WIRE_MAX_BYTES
    + MESSAGE_ATTACHMENT_LIMIT * OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + MESSAGE_RELATION_LIMIT * MESSAGE_RELATION_FIELD_WIRE_MAX_BYTES
    + MESSAGE_CRYPTO_METADATA_FIELD_WIRE_MAX_BYTES
    + ENUM_FIELD_WIRE_MAX_BYTES
    + EXTERNAL_MESSAGE_MAPPING_LIMIT * EXTERNAL_MESSAGE_MAPPING_FIELD_WIRE_MAX_BYTES
    + MESSAGE_SIGNATURE_FIELD_WIRE_MAX_BYTES
    + OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const INTEGRATION_MESSAGE_REQUEST_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + MESSAGE_ENVELOPE_WIRE_MAX_BYTES;

const INTENT_CONSTRAINTS_WIRE_MAX_BYTES: usize = MAX_INTENT_TRANSPORT_CONSTRAINTS
    * NAMESPACED_STRING_FIELD_WIRE_MAX_BYTES
    + 2 * POLICY_STRING_FIELD_WIRE_MAX_BYTES
    + U64_FIELD_WIRE_MAX_BYTES
    + U32_FIELD_WIRE_MAX_BYTES;
const INTENT_CONSTRAINTS_FIELD_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + INTENT_CONSTRAINTS_WIRE_MAX_BYTES;
const COMMUNICATION_INTENT_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + COMMAND_PAYLOAD_FIELD_WIRE_MAX_BYTES
    + INTENT_CONSTRAINTS_FIELD_WIRE_MAX_BYTES
    + CORRELATION_FIELD_WIRE_MAX_BYTES
    + MAX_PROTOCOL_EXTENSIONS * EXTENSION_FIELD_WIRE_MAX_BYTES;
const INTEGRATION_INTENT_REQUEST_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + COMMUNICATION_INTENT_WIRE_MAX_BYTES;

const fn max4(left: usize, middle: usize, right: usize, fourth: usize) -> usize {
    let first_pair = if left > middle { left } else { middle };
    let second_pair = if right > fourth { right } else { fourth };
    if first_pair > second_pair {
        first_pair
    } else {
        second_pair
    }
}

/// Finite receive budget for every canonical Phase-13 Integration and Phase-14 Event request.
///
/// The payload-bearing maxima are Command, Message, Communication Intent, and Event.
/// Each upper bound is derived from canonical field/count limits plus protobuf tag/varint bounds;
/// smaller Identity, binding, Conversation, subscription, cursor, and lookup requests fit beneath
/// the same ceiling.
const REALTIME_MLS_KEY_PACKAGE_REQUEST_WIRE_MAX_BYTES: usize = TENANT_SCOPE_FIELD_WIRE_MAX_BYTES
    + 2 * OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_LEN_PREFIX_MAX_BYTES
    + MAX_MLS_KEY_PACKAGE_BYTES;

pub const GRPC_MAX_DECODING_MESSAGE_SIZE: usize = max4(
    INTEGRATION_COMMAND_REQUEST_WIRE_MAX_BYTES,
    INTEGRATION_MESSAGE_REQUEST_WIRE_MAX_BYTES,
    INTEGRATION_INTENT_REQUEST_WIRE_MAX_BYTES,
    if EVENT_PUBLISH_REQUEST_WIRE_MAX_BYTES > REALTIME_MLS_KEY_PACKAGE_REQUEST_WIRE_MAX_BYTES {
        EVENT_PUBLISH_REQUEST_WIRE_MAX_BYTES
    } else {
        REALTIME_MLS_KEY_PACKAGE_REQUEST_WIRE_MAX_BYTES
    },
);
const _: () = assert!(GRPC_MAX_DECODING_MESSAGE_SIZE >= INTEGRATION_COMMAND_REQUEST_WIRE_MAX_BYTES);
const _: () = assert!(GRPC_MAX_DECODING_MESSAGE_SIZE >= INTEGRATION_MESSAGE_REQUEST_WIRE_MAX_BYTES);
const _: () = assert!(GRPC_MAX_DECODING_MESSAGE_SIZE >= INTEGRATION_INTENT_REQUEST_WIRE_MAX_BYTES);
const _: () = assert!(GRPC_MAX_DECODING_MESSAGE_SIZE >= EVENT_PUBLISH_REQUEST_WIRE_MAX_BYTES);
const _: () =
    assert!(GRPC_MAX_DECODING_MESSAGE_SIZE >= REALTIME_MLS_KEY_PACKAGE_REQUEST_WIRE_MAX_BYTES);

const RECORDING_EXPORT_ARTIFACT_WIRE_MAX_BYTES: usize = 2
    * (PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES)
    + MAX_RECORDING_PROVIDER_MEDIA_TYPE_BYTES
    + MAX_RECORDING_PROVIDER_EXPORT_BYTES;
const RECORDING_EXPORT_RESPONSE_WIRE_MAX_BYTES: usize = PROTOBUF_TAG_MAX_BYTES
    + PROTOBUF_LEN_PREFIX_MAX_BYTES
    + RECORDING_EXPORT_ARTIFACT_WIRE_MAX_BYTES;

const REALTIME_MLS_CRYPTO_STATE_WIRE_MAX_BYTES: usize =
    U64_FIELD_WIRE_MAX_BYTES + OPAQUE_ID_FIELD_WIRE_MAX_BYTES;
const REALTIME_MLS_BOOTSTRAP_COMMIT_OVERHEAD_MAX_BYTES: usize = 3
    * (PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES)
    + REALTIME_MLS_CRYPTO_STATE_WIRE_MAX_BYTES;
const REALTIME_MLS_BOOTSTRAP_WIRE_MAX_BYTES: usize = OPAQUE_ID_FIELD_WIRE_MAX_BYTES
    + MAX_MLS_BOOTSTRAP_BYTES
    + 3 * (PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES)
    + 2 * REALTIME_MLS_CRYPTO_STATE_WIRE_MAX_BYTES
    + MAX_MLS_BOOTSTRAP_COMMITS * REALTIME_MLS_BOOTSTRAP_COMMIT_OVERHEAD_MAX_BYTES;
const REALTIME_MLS_BOOTSTRAP_RESPONSE_WIRE_MAX_BYTES: usize =
    PROTOBUF_TAG_MAX_BYTES + PROTOBUF_LEN_PREFIX_MAX_BYTES + REALTIME_MLS_BOOTSTRAP_WIRE_MAX_BYTES;

/// Finite send budget for public responses. Event delivery and device-bound MLS bootstrap are
/// independently bounded semantic payloads; the transport ceiling covers the larger wire shape.
pub const REALTIME_MLS_KEY_PACKAGE_MAX_BYTES: usize = MAX_MLS_KEY_PACKAGE_BYTES;

pub const GRPC_MAX_ENCODING_MESSAGE_SIZE: usize = max4(
    EVENT_POLL_RESPONSE_WIRE_MAX_BYTES,
    MESSAGE_ENVELOPE_WIRE_MAX_BYTES,
    RECORDING_EXPORT_RESPONSE_WIRE_MAX_BYTES,
    REALTIME_MLS_BOOTSTRAP_RESPONSE_WIRE_MAX_BYTES,
);
const _: () = assert!(GRPC_MAX_ENCODING_MESSAGE_SIZE >= MESSAGE_ENVELOPE_WIRE_MAX_BYTES);
const _: () = assert!(GRPC_MAX_ENCODING_MESSAGE_SIZE >= COMMUNICATION_INTENT_WIRE_MAX_BYTES);
const _: () = assert!(GRPC_MAX_ENCODING_MESSAGE_SIZE >= RECORDING_EXPORT_RESPONSE_WIRE_MAX_BYTES);
const _: () =
    assert!(GRPC_MAX_ENCODING_MESSAGE_SIZE >= REALTIME_MLS_BOOTSTRAP_RESPONSE_WIRE_MAX_BYTES);

/// Thin Phase-13 gRPC adapter over the canonical Integration ingress.
pub struct GrpcIntegrationService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcIntegrationService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcIntegrationService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcIntegrationService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcIntegrationService")
            .finish_non_exhaustive()
    }
}

/// Builds the generated gRPC server with a bounded request budget compatible with every
/// canonical Phase-13 Integration request. TLS/listener policy belongs to the deployment layer.
#[must_use]
pub fn integration_service_server<C, A, S>(
    service: GrpcIntegrationService<C, A, S>,
) -> pb::integration_service_server::IntegrationServiceServer<GrpcIntegrationService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + CommandAcceptanceStore
        + IdentityStore
        + ExternalIdentityBindingStore
        + ConversationStore
        + MessageStore
        + CommunicationIntentStore
        + 'static,
{
    pb::integration_service_server::IntegrationServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

/// Adds the binding-specific Service Principal credential to one outgoing gRPC request.
/// The secret is binary metadata, marked sensitive, and never enters the protobuf body.
pub fn attach_service_credential<T>(
    request: &mut Request<T>,
    credential_id: &ServiceCredentialId,
    secret: &ServiceCredentialSecret,
) {
    let mut credential_id_value =
        tonic::metadata::BinaryMetadataValue::from_bytes(credential_id.as_opaque().as_wire_bytes());
    credential_id_value.set_sensitive(true);
    request
        .metadata_mut()
        .insert_bin(SERVICE_CREDENTIAL_ID_METADATA_KEY, credential_id_value);

    let mut secret_value = tonic::metadata::BinaryMetadataValue::from_bytes(secret.as_bytes());
    secret_value.set_sensitive(true);
    request
        .metadata_mut()
        .insert_bin(SERVICE_CREDENTIAL_SECRET_METADATA_KEY, secret_value);
}

#[tonic::async_trait]
impl<C, A, S> pb::integration_service_server::IntegrationService for GrpcIntegrationService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + CommandAcceptanceStore
        + IdentityStore
        + ExternalIdentityBindingStore
        + ConversationStore
        + MessageStore
        + CommunicationIntentStore
        + 'static,
{
    async fn submit_command(
        &self,
        request: Request<pb::IntegrationCommandRequest>,
    ) -> Result<Response<pb::IntegrationCommandResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let command = body
            .command
            .ok_or_else(invalid_argument)
            .and_then(decode_command);

        let result = match (credentials, command) {
            (Ok((credential_id, secret)), Ok(command)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .submit_command(&command.scope, &credential_id, &secret, &command)
                    .map(pb_command_receipt)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationCommandResponse {
            result: Some(match result {
                Ok(receipt) => pb::integration_command_response::Result::Receipt(receipt),
                Err(error) => pb::integration_command_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn create_identity(
        &self,
        request: Request<pb::IntegrationCreateIdentityRequest>,
    ) -> Result<Response<pb::IntegrationCreateIdentityResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let identity = body
            .identity
            .ok_or_else(invalid_argument)
            .and_then(decode_identity_record);

        let result = match (credentials, identity) {
            (Ok((credential_id, secret)), Ok(identity)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .create_identity(&identity.scope, &credential_id, &secret, &identity)
                    .map(|identity| pb_identity_record(&identity))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationCreateIdentityResponse {
            result: Some(match result {
                Ok(identity) => {
                    pb::integration_create_identity_response::Result::Identity(identity)
                }
                Err(error) => {
                    pb::integration_create_identity_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn link_identity(
        &self,
        request: Request<pb::IntegrationLinkIdentityRequest>,
    ) -> Result<Response<pb::IntegrationLinkIdentityResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let binding = body
            .binding
            .ok_or_else(invalid_argument)
            .and_then(decode_external_identity_binding);

        let result = match (credentials, binding) {
            (Ok((credential_id, secret)), Ok(binding)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .link_identity(&binding.scope, &credential_id, &secret, &binding)
                    .map(pb_external_identity_binding)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationLinkIdentityResponse {
            result: Some(match result {
                Ok(binding) => pb::integration_link_identity_response::Result::Binding(binding),
                Err(error) => {
                    pb::integration_link_identity_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_identity(
        &self,
        request: Request<pb::IntegrationGetIdentityRequest>,
    ) -> Result<Response<pb::IntegrationGetIdentityResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let lookup = decode_identity_lookup(body);

        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, identity_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_identity(&scope, &credential_id, &secret, &scope, &identity_id)
                    .map(|identity| pb_identity_record(&identity))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationGetIdentityResponse {
            result: Some(match result {
                Ok(identity) => pb::integration_get_identity_response::Result::Identity(identity),
                Err(error) => pb::integration_get_identity_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn resolve_identity_binding(
        &self,
        request: Request<pb::IntegrationResolveIdentityBindingRequest>,
    ) -> Result<Response<pb::IntegrationResolveIdentityBindingResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let lookup = decode_external_identity_binding_lookup(body);

        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, integration_id, namespace, entity_id))) => {
                let lookup = ExternalIdentityBindingLookup::new(
                    &scope,
                    &integration_id,
                    &namespace,
                    &entity_id,
                );
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .resolve_identity_binding(&scope, &credential_id, &secret, lookup)
                    .map(pb_external_identity_binding)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(
            pb::IntegrationResolveIdentityBindingResponse {
                result: Some(match result {
                    Ok(binding) => {
                        pb::integration_resolve_identity_binding_response::Result::Binding(binding)
                    }
                    Err(error) => pb::integration_resolve_identity_binding_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }

    async fn create_conversation(
        &self,
        request: Request<pb::IntegrationCreateConversationRequest>,
    ) -> Result<Response<pb::IntegrationCreateConversationResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let conversation = body
            .conversation
            .ok_or_else(invalid_argument)
            .and_then(decode_conversation_record);

        let result = match (credentials, conversation) {
            (Ok((credential_id, secret)), Ok(conversation)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .create_conversation(
                        &conversation.scope,
                        &credential_id,
                        &secret,
                        &conversation,
                    )
                    .map(|conversation| pb_conversation_record(&conversation))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationCreateConversationResponse {
            result: Some(match result {
                Ok(conversation) => {
                    pb::integration_create_conversation_response::Result::Conversation(conversation)
                }
                Err(error) => {
                    pb::integration_create_conversation_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_conversation(
        &self,
        request: Request<pb::IntegrationGetConversationRequest>,
    ) -> Result<Response<pb::IntegrationGetConversationResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_conversation_lookup(request.into_inner());

        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, conversation_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_conversation(&scope, &credential_id, &secret, &scope, &conversation_id)
                    .map(|conversation| pb_conversation_record(&conversation))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationGetConversationResponse {
            result: Some(match result {
                Ok(conversation) => {
                    pb::integration_get_conversation_response::Result::Conversation(conversation)
                }
                Err(error) => {
                    pb::integration_get_conversation_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn send_message(
        &self,
        request: Request<pb::IntegrationSendMessageRequest>,
    ) -> Result<Response<pb::IntegrationSendMessageResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let message = body
            .message
            .ok_or_else(invalid_argument)
            .and_then(decode_message_envelope);

        let result = match (credentials, message) {
            (Ok((credential_id, secret)), Ok(message)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .send_message(&message.scope, &credential_id, &secret, &message)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationSendMessageResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::integration_send_message_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::integration_send_message_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_message(
        &self,
        request: Request<pb::IntegrationGetMessageRequest>,
    ) -> Result<Response<pb::IntegrationGetMessageResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_message_lookup(request.into_inner());

        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, message_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_message(&scope, &credential_id, &secret, &scope, &message_id)
                    .map(|message| pb_message_envelope(&message))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::IntegrationGetMessageResponse {
            result: Some(match result {
                Ok(message) => pb::integration_get_message_response::Result::Message(message),
                Err(error) => pb::integration_get_message_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn create_communication_intent(
        &self,
        request: Request<pb::IntegrationCreateCommunicationIntentRequest>,
    ) -> Result<Response<pb::IntegrationCreateCommunicationIntentResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let intent = body
            .intent
            .ok_or_else(invalid_argument)
            .and_then(decode_communication_intent);

        let result = match (credentials, intent) {
            (Ok((credential_id, secret)), Ok(intent)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .create_communication_intent(&intent.scope, &credential_id, &secret, &intent)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(
            pb::IntegrationCreateCommunicationIntentResponse {
                result: Some(match result {
                    Ok(acknowledgement) => {
                        pb::integration_create_communication_intent_response::Result::Acknowledgement(
                            acknowledgement,
                        )
                    }
                    Err(error) => {
                        pb::integration_create_communication_intent_response::Result::Error(
                            pb_error(error),
                        )
                    }
                }),
            },
        ))
    }

    async fn get_communication_intent(
        &self,
        request: Request<pb::IntegrationGetCommunicationIntentRequest>,
    ) -> Result<Response<pb::IntegrationGetCommunicationIntentResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_communication_intent_lookup(request.into_inner());

        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, intent_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_communication_intent(&scope, &credential_id, &secret, &scope, &intent_id)
                    .map(|intent| pb_communication_intent(&intent))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(
            pb::IntegrationGetCommunicationIntentResponse {
                result: Some(match result {
                    Ok(intent) => {
                        pb::integration_get_communication_intent_response::Result::Intent(intent)
                    }
                    Err(error) => pb::integration_get_communication_intent_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }
}

/// Thin Phase-40 gRPC binding over the existing Service Principal gate and canonical Group owners.
pub struct GrpcGroupService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcGroupService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcGroupService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcGroupService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcGroupService")
            .finish_non_exhaustive()
    }
}

/// Builds the public Group gRPC server over the existing canonical Group/Message owners.
#[must_use]
pub fn group_service_server<C, A, S>(
    service: GrpcGroupService<C, A, S>,
) -> pb::group_service_server::GroupServiceServer<GrpcGroupService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + GroupMessageStore + 'static,
{
    pb::group_service_server::GroupServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::group_service_server::GroupService for GrpcGroupService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + GroupMessageStore + 'static,
{
    async fn create_group(
        &self,
        request: Request<pb::GroupCreateRequest>,
    ) -> Result<Response<pb::GroupCreateResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let conversation = body
            .conversation
            .ok_or_else(invalid_argument)
            .and_then(decode_conversation_record);
        let group = body
            .group
            .ok_or_else(invalid_argument)
            .and_then(decode_group_record);
        let result = match (credentials, conversation, group) {
            (Ok((credential_id, secret)), Ok(conversation), Ok(group)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .create_group(&group.scope, &credential_id, &secret, &conversation, &group)
                    .map(|group| pb_group_record(&group))
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupCreateResponse {
            result: Some(match result {
                Ok(group) => pb::group_create_response::Result::Group(group),
                Err(error) => pb::group_create_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_group(
        &self,
        request: Request<pb::GroupGetRequest>,
    ) -> Result<Response<pb::GroupGetResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_group_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, group_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_group(&scope, &credential_id, &secret, &scope, &group_id)
                    .map(|group| pb_group_record(&group))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupGetResponse {
            result: Some(match result {
                Ok(group) => pb::group_get_response::Result::Group(group),
                Err(error) => pb::group_get_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_membership(
        &self,
        request: Request<pb::GroupGetMembershipRequest>,
    ) -> Result<Response<pb::GroupGetMembershipResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_group_membership_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, group_id, member))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_group_membership(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &group_id,
                        &member,
                    )
                    .map(|membership| pb_group_membership(&membership))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupGetMembershipResponse {
            result: Some(match result {
                Ok(membership) => pb::group_get_membership_response::Result::Membership(membership),
                Err(error) => pb::group_get_membership_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn list_memberships(
        &self,
        request: Request<pb::GroupListMembershipsRequest>,
    ) -> Result<Response<pb::GroupListMembershipsResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_group_memberships_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, group_id, max_items))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .list_group_memberships(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &group_id,
                        max_items,
                    )
                    .map(|memberships| pb::GroupMembershipList {
                        memberships: memberships.iter().map(pb_group_membership).collect(),
                    })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupListMembershipsResponse {
            result: Some(match result {
                Ok(memberships) => {
                    pb::group_list_memberships_response::Result::Memberships(memberships)
                }
                Err(error) => pb::group_list_memberships_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn apply_change(
        &self,
        request: Request<pb::GroupApplyChangeRequest>,
    ) -> Result<Response<pb::GroupApplyChangeResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let change = request
            .into_inner()
            .change
            .ok_or_else(invalid_argument)
            .and_then(decode_group_change);
        let result = match (credentials, change) {
            (Ok((credential_id, secret)), Ok(change)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .apply_group_change(&change.scope, &credential_id, &secret, &change)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupApplyChangeResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::group_apply_change_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::group_apply_change_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn send_group_message(
        &self,
        request: Request<pb::GroupSendMessageRequest>,
    ) -> Result<Response<pb::GroupSendMessageResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let message = request
            .into_inner()
            .message
            .ok_or_else(invalid_argument)
            .and_then(decode_message_envelope);
        let result = match (credentials, message) {
            (Ok((credential_id, secret)), Ok(message)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .send_group_message(&message.scope, &credential_id, &secret, &message)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupSendMessageResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::group_send_message_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::group_send_message_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_group_message(
        &self,
        request: Request<pb::GroupGetMessageRequest>,
    ) -> Result<Response<pb::GroupGetMessageResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_group_message_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, message_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_group_message(&scope, &credential_id, &secret, &scope, &message_id)
                    .map(|message| pb_message_envelope(&message))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::GroupGetMessageResponse {
            result: Some(match result {
                Ok(message) => pb::group_get_message_response::Result::Message(message),
                Err(error) => pb::group_get_message_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

/// Thin Phase-40 gRPC binding over the existing Service Principal gate and canonical Device owner.
pub struct GrpcDeviceService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcDeviceService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcDeviceService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcDeviceService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcDeviceService")
            .finish_non_exhaustive()
    }
}

/// Builds the public Device lifecycle gRPC server over the existing canonical Device owner.
#[must_use]
pub fn device_service_server<C, A, S>(
    service: GrpcDeviceService<C, A, S>,
) -> pb::device_service_server::DeviceServiceServer<GrpcDeviceService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + DeviceLifecycleStore
        + TrustedSigningKeyStore
        + AtomicTrustedDeviceEnrollmentStore
        + 'static,
{
    pb::device_service_server::DeviceServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::device_service_server::DeviceService for GrpcDeviceService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + DeviceLifecycleStore
        + TrustedSigningKeyStore
        + AtomicTrustedDeviceEnrollmentStore
        + 'static,
{
    async fn register_device(
        &self,
        request: Request<pb::DeviceRegisterRequest>,
    ) -> Result<Response<pb::DeviceRegisterResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let scope = body
            .scope
            .ok_or_else(invalid_argument)
            .and_then(decode_scope);
        let device = body
            .device
            .ok_or_else(invalid_argument)
            .and_then(decode_device_descriptor);
        let result = match (credentials, scope, device) {
            (Ok((credential_id, secret)), Ok(scope), Ok(device)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .register_device(&scope, &credential_id, &secret, &scope, &device)
                    .map(|device| pb_device_descriptor(&device))
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::DeviceRegisterResponse {
            result: Some(match result {
                Ok(device) => pb::device_register_response::Result::Device(device),
                Err(error) => pb::device_register_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn enroll_trusted_device(
        &self,
        request: Request<pb::DeviceEnrollTrustedRequest>,
    ) -> Result<Response<pb::DeviceEnrollTrustedResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let scope = body
            .scope
            .ok_or_else(invalid_argument)
            .and_then(decode_scope);
        let device = body
            .device
            .ok_or_else(invalid_argument)
            .and_then(decode_device_descriptor);
        let signer = body
            .signing_key
            .ok_or_else(invalid_argument)
            .and_then(decode_public_key_descriptor);
        let result = match (credentials, scope, device, signer) {
            (Ok((credential_id, secret)), Ok(scope), Ok(device), Ok(signer)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .enroll_new_trusted_device(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &device,
                        &signer,
                    )
                    .map(|device| pb_device_descriptor(&device))
            }
            (Err(error), _, _, _)
            | (_, Err(error), _, _)
            | (_, _, Err(error), _)
            | (_, _, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::DeviceEnrollTrustedResponse {
            result: Some(match result {
                Ok(device) => pb::device_enroll_trusted_response::Result::Device(device),
                Err(error) => pb::device_enroll_trusted_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_device(
        &self,
        request: Request<pb::DeviceGetRequest>,
    ) -> Result<Response<pb::DeviceGetResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_device_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, device_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_device(&scope, &credential_id, &secret, &scope, &device_id)
                    .map(|device| pb_device_descriptor(&device))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::DeviceGetResponse {
            result: Some(match result {
                Ok(device) => pb::device_get_response::Result::Device(device),
                Err(error) => pb::device_get_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn provision_trusted_signing_key(
        &self,
        request: Request<pb::DeviceProvisionTrustedSigningKeyRequest>,
    ) -> Result<Response<pb::DeviceProvisionTrustedSigningKeyResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let scope = body
            .scope
            .ok_or_else(invalid_argument)
            .and_then(decode_scope);
        let descriptor = body
            .signing_key
            .ok_or_else(invalid_argument)
            .and_then(decode_public_key_descriptor);
        let result = match (credentials, scope, descriptor) {
            (Ok((credential_id, secret)), Ok(scope), Ok(descriptor)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .provision_trusted_device_signing_key(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &descriptor,
                    )
                    .map(|key| pb_public_key_descriptor(&key))
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(
            pb::DeviceProvisionTrustedSigningKeyResponse {
                result: Some(match result {
                    Ok(key) => {
                        pb::device_provision_trusted_signing_key_response::Result::SigningKey(key)
                    }
                    Err(error) => pb::device_provision_trusted_signing_key_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }

    async fn get_active_trusted_signing_key(
        &self,
        request: Request<pb::DeviceGetActiveTrustedSigningKeyRequest>,
    ) -> Result<Response<pb::DeviceGetActiveTrustedSigningKeyResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let body = request.into_inner();
        let scope = body
            .scope
            .ok_or_else(invalid_argument)
            .and_then(decode_scope);
        let device_id = decode_opaque(body.device_id).map(DeviceId::from_opaque);
        let result = match (credentials, scope, device_id) {
            (Ok((credential_id, secret)), Ok(scope), Ok(device_id)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_active_trusted_device_signing_key(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &device_id,
                    )
                    .map(|key| pb_public_key_descriptor(&key))
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(
            pb::DeviceGetActiveTrustedSigningKeyResponse {
                result: Some(match result {
                    Ok(key) => {
                        pb::device_get_active_trusted_signing_key_response::Result::SigningKey(key)
                    }
                    Err(error) => {
                        pb::device_get_active_trusted_signing_key_response::Result::Error(pb_error(
                            error,
                        ))
                    }
                }),
            },
        ))
    }

    async fn revoke_device(
        &self,
        request: Request<pb::DeviceRevokeRequest>,
    ) -> Result<Response<pb::DeviceRevokeResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_device_revoke(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, device_id, identity_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .revoke_device(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &device_id,
                        &identity_id,
                    )
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::DeviceRevokeResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::device_revoke_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::device_revoke_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

/// Thin Phase-40 gRPC binding over the existing Service Principal gate and canonical Sync owner.
pub struct GrpcSyncService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcSyncService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcSyncService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcSyncService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcSyncService")
            .finish_non_exhaustive()
    }
}

/// Builds the public Sync gRPC server over the existing canonical Sync owner.
#[must_use]
pub fn sync_service_server<C, A, S>(
    service: GrpcSyncService<C, A, S>,
) -> pb::sync_service_server::SyncServiceServer<GrpcSyncService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + SyncStore + 'static,
{
    pb::sync_service_server::SyncServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::sync_service_server::SyncService for GrpcSyncService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + SyncStore + 'static,
{
    async fn create_sync_session(
        &self,
        request: Request<pb::SyncCreateRequest>,
    ) -> Result<Response<pb::SyncCreateResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let session = request
            .into_inner()
            .session
            .ok_or_else(invalid_argument)
            .and_then(decode_sync_session);
        let result = match (credentials, session) {
            (Ok((credential_id, secret)), Ok(session)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .create_sync_session(&session.scope, &credential_id, &secret, &session)
                    .map(|session| pb_sync_session(&session))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::SyncCreateResponse {
            result: Some(match result {
                Ok(session) => pb::sync_create_response::Result::Session(session),
                Err(error) => pb::sync_create_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_sync_session(
        &self,
        request: Request<pb::SyncGetRequest>,
    ) -> Result<Response<pb::SyncGetResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_sync_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, session_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_sync_session(&scope, &credential_id, &secret, &scope, &session_id)
                    .map(|session| pb_sync_session(&session))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::SyncGetResponse {
            result: Some(match result {
                Ok(session) => pb::sync_get_response::Result::Session(session),
                Err(error) => pb::sync_get_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn transition_sync(
        &self,
        request: Request<pb::SyncTransitionRequest>,
    ) -> Result<Response<pb::SyncTransitionResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let transition = decode_sync_transition(request.into_inner());
        let result = match (credentials, transition) {
            (Ok((credential_id, secret)), Ok((scope, session_id, expected_state, next_state))) => {
                let transition =
                    SyncTransition::new(&scope, &session_id, expected_state, next_state);
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .transition_sync(&scope, &credential_id, &secret, &transition)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::SyncTransitionResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::sync_transition_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::sync_transition_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn record_sync_checkpoint(
        &self,
        request: Request<pb::SyncRecordCheckpointRequest>,
    ) -> Result<Response<pb::SyncRecordCheckpointResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let checkpoint = request
            .into_inner()
            .checkpoint
            .ok_or_else(invalid_argument)
            .and_then(decode_sync_checkpoint);
        let result = match (credentials, checkpoint) {
            (Ok((credential_id, secret)), Ok(checkpoint)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .record_sync_checkpoint(&checkpoint.scope, &credential_id, &secret, &checkpoint)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::SyncRecordCheckpointResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::sync_record_checkpoint_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::sync_record_checkpoint_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_latest_sync_checkpoint(
        &self,
        request: Request<pb::SyncGetLatestCheckpointRequest>,
    ) -> Result<Response<pb::SyncGetLatestCheckpointResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_sync_checkpoint_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, session_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_latest_sync_checkpoint(
                        &scope,
                        &credential_id,
                        &secret,
                        &scope,
                        &session_id,
                    )
                    .map(|checkpoint| pb_sync_checkpoint(&checkpoint))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::SyncGetLatestCheckpointResponse {
            result: Some(match result {
                Ok(checkpoint) => {
                    pb::sync_get_latest_checkpoint_response::Result::Checkpoint(checkpoint)
                }
                Err(error) => {
                    pb::sync_get_latest_checkpoint_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }
}

/// Thin Phase-40 gRPC binding over the existing Store-and-Forward owner.
pub struct GrpcStoreForwardService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcStoreForwardService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcStoreForwardService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcStoreForwardService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcStoreForwardService")
            .finish_non_exhaustive()
    }
}

/// Builds the public Store-and-Forward gRPC server over the canonical scheduler owner.
#[must_use]
pub fn store_forward_service_server<C, A, S>(
    service: GrpcStoreForwardService<C, A, S>,
) -> pb::store_forward_service_server::StoreForwardServiceServer<GrpcStoreForwardService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: StoreForwardStore + ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + 'static,
{
    pb::store_forward_service_server::StoreForwardServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::store_forward_service_server::StoreForwardService
    for GrpcStoreForwardService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: StoreForwardStore + ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + 'static,
{
    async fn enqueue(
        &self,
        request: Request<pb::StoreForwardEnqueueRequest>,
    ) -> Result<Response<pb::StoreForwardEnqueueResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let job = request
            .into_inner()
            .job
            .ok_or_else(invalid_argument)
            .and_then(decode_store_forward_job);
        let result = match (credentials, job) {
            (Ok((credential_id, secret)), Ok(job)) => {
                StoreForwardIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .enqueue(&job.scope, &credential_id, &secret, &job)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::StoreForwardEnqueueResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::store_forward_enqueue_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::store_forward_enqueue_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_status(
        &self,
        request: Request<pb::StoreForwardGetStatusRequest>,
    ) -> Result<Response<pb::StoreForwardGetStatusResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_store_forward_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, store_forward_id))) => {
                StoreForwardIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_job(&scope, &credential_id, &secret, &scope, &store_forward_id)
                    .map(|job| pb_store_forward_status(&job))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::StoreForwardGetStatusResponse {
            result: Some(match result {
                Ok(status) => pb::store_forward_get_status_response::Result::Status(status),
                Err(error) => pb::store_forward_get_status_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

/// Thin Phase-40 public binding over the existing Phase-16 local/direct transport provider.
pub struct GrpcLocalTransportService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
    provider: Arc<LocalTransportProvider>,
}

impl<C, A, S> GrpcLocalTransportService<C, A, S> {
    #[must_use]
    pub const fn new(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        provider: Arc<LocalTransportProvider>,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            provider,
        }
    }
}

impl<C, A, S> Clone for GrpcLocalTransportService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
            provider: Arc::clone(&self.provider),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcLocalTransportService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcLocalTransportService")
            .finish_non_exhaustive()
    }
}

/// Builds the public Local Transport service without owning listener, discovery, or routing state.
#[must_use]
pub fn local_transport_service_server<C, A, S>(
    service: GrpcLocalTransportService<C, A, S>,
) -> pb::local_transport_service_server::LocalTransportServiceServer<
    GrpcLocalTransportService<C, A, S>,
>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + 'static,
{
    pb::local_transport_service_server::LocalTransportServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::local_transport_service_server::LocalTransportService
    for GrpcLocalTransportService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + 'static,
{
    async fn transmit(
        &self,
        request: Request<pb::LocalTransportTransmitRequest>,
    ) -> Result<Response<pb::LocalTransportTransmitResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let decoded = decode_local_transport_request(request.into_inner());
        let result = match (credentials, decoded) {
            (Ok((credential_id, secret)), Ok((scope, route, encrypted_envelope))) => {
                let operation = ServiceAuditOperationRef {
                    operation_kind: SERVICE_AUDIT_LOCAL_TRANSPORT_TRANSMIT_OPERATION_KIND
                        .to_owned(),
                    operation_id: route.endpoint_id.as_opaque().clone(),
                };
                let admission = ServicePrincipalRequestGate::new(
                    &*self.clock,
                    &*self.authorization,
                    &*self.store,
                )
                .authenticate_request_for_operation(
                    &scope,
                    &credential_id,
                    &secret,
                    LOCAL_TRANSPORT_USE_PERMISSION,
                    &scope,
                    &operation,
                )
                .and_then(|request| {
                    request.authorize(&AuthorizationRequest {
                        subject: request.subject().clone(),
                        permission: LOCAL_TRANSPORT_USE_PERMISSION.to_owned(),
                        resource_scope: scope.clone(),
                    })
                });
                match admission {
                    Ok(()) => {
                        let provider = Arc::clone(&self.provider);
                        match tokio::task::spawn_blocking(move || {
                            provider.transmit_classified(&scope, &route, &encrypted_envelope)
                        })
                        .await
                        {
                            Ok(Ok(())) => LocalTransportPublicResult::Accepted,
                            Ok(Err(failure)) => {
                                LocalTransportPublicResult::TransportFailure(failure)
                            }
                            Err(_) => LocalTransportPublicResult::TransportFailure(
                                ClassifiedTransportFailure::acceptance_unknown(
                                    CanonicalTransportError::Internal,
                                ),
                            ),
                        }
                    }
                    Err(error) => LocalTransportPublicResult::AdmissionFailure(error),
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                LocalTransportPublicResult::AdmissionFailure(error)
            }
        };
        Ok(Response::new(pb_local_transport_response(result)))
    }
}

#[derive(Clone, Copy, Debug)]
enum LocalTransportPublicResult {
    Accepted,
    AdmissionFailure(CanonicalError),
    TransportFailure(ClassifiedTransportFailure),
}

fn decode_local_transport_request(
    value: pb::LocalTransportTransmitRequest,
) -> Result<(TenantScope, RouteCandidate, Vec<u8>), CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let route = value.route.ok_or_else(invalid_argument)?;
    let address = route.address.ok_or_else(invalid_argument)?;
    let address = EndpointAddress {
        scheme: address.scheme,
        value: address.value,
    };
    validate_endpoint_address(&address).map_err(|_| invalid_argument())?;
    Ok((
        scope,
        RouteCandidate {
            endpoint_id: EndpointId::from_opaque(decode_opaque(route.destination_endpoint_id)?),
            transport_capability: LOCAL_TCP_CAPABILITY.to_owned(),
            address,
        },
        value.encrypted_envelope,
    ))
}

fn pb_local_transport_response(
    result: LocalTransportPublicResult,
) -> pb::LocalTransportTransmitResponse {
    use pb::local_transport_transmit_response::Result;
    let result = match result {
        LocalTransportPublicResult::Accepted => Result::Accepted(pb::LocalTransportAccepted {}),
        LocalTransportPublicResult::AdmissionFailure(error) => {
            Result::Failure(pb::LocalTransportFailure {
                error: Some(pb_error(error)),
                disposition: pb::LocalTransportFailureDisposition::NotAccepted as i32,
            })
        }
        LocalTransportPublicResult::TransportFailure(failure) => {
            Result::Failure(pb::LocalTransportFailure {
                error: Some(pb_error(canonical_transport_error(failure.error))),
                disposition: match failure.disposition {
                    TransportFailureDisposition::NotAccepted => {
                        pb::LocalTransportFailureDisposition::NotAccepted
                    }
                    TransportFailureDisposition::AcceptanceUnknown => {
                        pb::LocalTransportFailureDisposition::AcceptanceUnknown
                    }
                } as i32,
            })
        }
    };
    pb::LocalTransportTransmitResponse {
        result: Some(result),
    }
}

const fn canonical_transport_error(error: CanonicalTransportError) -> CanonicalError {
    let code = match error {
        CanonicalTransportError::Unavailable => CanonicalErrorCode::TemporarilyUnavailable,
        CanonicalTransportError::Timeout => CanonicalErrorCode::DeadlineExceeded,
        CanonicalTransportError::Rejected => CanonicalErrorCode::InvalidArgument,
        CanonicalTransportError::PolicyDenied => CanonicalErrorCode::PolicyDenied,
        CanonicalTransportError::UnsupportedCapability => CanonicalErrorCode::CapabilityMismatch,
        CanonicalTransportError::ResourceExhausted => CanonicalErrorCode::ResourceExhausted,
        CanonicalTransportError::MalformedResponse => CanonicalErrorCode::IntegrityFailure,
        CanonicalTransportError::Internal => CanonicalErrorCode::Internal,
    };
    CanonicalError::new(code)
}

/// Thin Phase-19 gRPC binding over the existing `ServicePrincipal` request gate and `CallStore` owner.
pub struct GrpcCallService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<C, A, S> GrpcCallService<C, A, S> {
    #[must_use]
    pub const fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
        }
    }
}

impl<C, A, S> Clone for GrpcCallService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcCallService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcCallService")
            .finish_non_exhaustive()
    }
}

/// Builds the generated Phase-19 Call signalling gRPC server. The shared request budget is larger
/// than the bounded Call contract. Listener/TLS/media transport remain outside this binding.
#[must_use]
pub fn call_service_server<C, A, S>(
    service: GrpcCallService<C, A, S>,
) -> pb::call_service_server::CallServiceServer<GrpcCallService<C, A, S>>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + CallStore + 'static,
{
    pb::call_service_server::CallServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::call_service_server::CallService for GrpcCallService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore + CallStore + 'static,
{
    async fn start_call(
        &self,
        request: Request<pb::CallStartRequest>,
    ) -> Result<Response<pb::CallStartResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let session = request
            .into_inner()
            .session
            .ok_or_else(invalid_argument)
            .and_then(decode_call_session);
        let result = match (credentials, session) {
            (Ok((credential_id, secret)), Ok(session)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .start_call(&session.scope, &credential_id, &secret, &session)
                    .map(|call| pb_call_session(&call))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::CallStartResponse {
            result: Some(match result {
                Ok(call) => pb::call_start_response::Result::Call(call),
                Err(error) => pb::call_start_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_call(
        &self,
        request: Request<pb::CallGetRequest>,
    ) -> Result<Response<pb::CallGetResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_call_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, call_id))) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .get_call(&scope, &credential_id, &secret, &scope, &call_id)
                    .map(|call| pb_call_session(&call))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::CallGetResponse {
            result: Some(match result {
                Ok(call) => pb::call_get_response::Result::Call(call),
                Err(error) => pb::call_get_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn signal_call(
        &self,
        request: Request<pb::CallSignalRequest>,
    ) -> Result<Response<pb::CallSignalResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let signal = request
            .into_inner()
            .signal
            .ok_or_else(invalid_argument)
            .and_then(decode_call_signal);
        let result = match (credentials, signal) {
            (Ok((credential_id, secret)), Ok(signal)) => {
                IntegrationIngress::new(&*self.clock, &*self.authorization, &*self.store)
                    .signal_call(&signal.scope, &credential_id, &secret, &signal)
                    .map(pb_acknowledgement)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::CallSignalResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::call_signal_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::call_signal_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

/// Thin Phase-14 gRPC adapter over the canonical Event API ingress.
pub struct GrpcEventService<Q, E, A, S> {
    quota_clock: Arc<Q>,
    event_clock: Arc<E>,
    authorization: Arc<A>,
    store: Arc<S>,
}

impl<Q, E, A, S> GrpcEventService<Q, E, A, S> {
    #[must_use]
    pub const fn new(
        quota_clock: Arc<Q>,
        event_clock: Arc<E>,
        authorization: Arc<A>,
        store: Arc<S>,
    ) -> Self {
        Self {
            quota_clock,
            event_clock,
            authorization,
            store,
        }
    }
}

impl<Q, E, A, S> Clone for GrpcEventService<Q, E, A, S> {
    fn clone(&self) -> Self {
        Self {
            quota_clock: Arc::clone(&self.quota_clock),
            event_clock: Arc::clone(&self.event_clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
        }
    }
}

impl<Q, E, A, S> fmt::Debug for GrpcEventService<Q, E, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcEventService")
            .finish_non_exhaustive()
    }
}

/// Builds the generated Phase-14 Event gRPC server with the shared canonical request budget.
/// TLS/listener/Internet policy remains a deployment/Phase-15 concern.
#[must_use]
pub fn event_service_server<Q, E, A, S>(
    service: GrpcEventService<Q, E, A, S>,
) -> pb::event_service_server::EventServiceServer<GrpcEventService<Q, E, A, S>>
where
    Q: ServiceQuotaClock + 'static,
    E: EventDeliveryClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + EventSubscriptionStore
        + 'static,
{
    pb::event_service_server::EventServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<Q, E, A, S> pb::event_service_server::EventService for GrpcEventService<Q, E, A, S>
where
    Q: ServiceQuotaClock + 'static,
    E: EventDeliveryClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + EventSubscriptionStore
        + 'static,
{
    async fn publish_event(
        &self,
        request: Request<pb::EventPublishRequest>,
    ) -> Result<Response<pb::EventPublishResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let event = request
            .into_inner()
            .event
            .ok_or_else(invalid_argument)
            .and_then(decode_event_envelope);
        let result = match (credentials, event) {
            (Ok((credential_id, secret)), Ok(event)) => EventApiIngress::new(
                &*self.quota_clock,
                &*self.event_clock,
                &*self.authorization,
                &*self.store,
            )
            .publish_event(&event.scope, &credential_id, &secret, &event)
            .map(|status| pb_event_publish_receipt(&event, status)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventPublishResponse {
            result: Some(match result {
                Ok(receipt) => pb::event_publish_response::Result::Receipt(receipt),
                Err(error) => pb::event_publish_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn create_subscription(
        &self,
        request: Request<pb::EventCreateSubscriptionRequest>,
    ) -> Result<Response<pb::EventCreateSubscriptionResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let subscription = request
            .into_inner()
            .subscription
            .ok_or_else(invalid_argument)
            .and_then(decode_event_subscription);
        let result = match (credentials, subscription) {
            (Ok((credential_id, secret)), Ok(subscription)) => EventApiIngress::new(
                &*self.quota_clock,
                &*self.event_clock,
                &*self.authorization,
                &*self.store,
            )
            .create_subscription(&subscription.scope, &credential_id, &secret, &subscription)
            .map(|value| pb_event_subscription(&value)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventCreateSubscriptionResponse {
            result: Some(match result {
                Ok(subscription) => {
                    pb::event_create_subscription_response::Result::Subscription(subscription)
                }
                Err(error) => {
                    pb::event_create_subscription_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_subscription(
        &self,
        request: Request<pb::EventGetSubscriptionRequest>,
    ) -> Result<Response<pb::EventGetSubscriptionResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_event_subscription_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id))) => EventApiIngress::new(
                &*self.quota_clock,
                &*self.event_clock,
                &*self.authorization,
                &*self.store,
            )
            .get_subscription(&scope, &credential_id, &secret, &scope, &subscription_id)
            .map(|value| pb_event_subscription(&value)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventGetSubscriptionResponse {
            result: Some(match result {
                Ok(subscription) => {
                    pb::event_get_subscription_response::Result::Subscription(subscription)
                }
                Err(error) => pb::event_get_subscription_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn poll_events(
        &self,
        request: Request<pb::EventPollRequest>,
    ) -> Result<Response<pb::EventPollResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let poll = decode_event_poll(request.into_inner());
        let result = match (credentials, poll) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id, max_items))) => {
                EventApiIngress::new(
                    &*self.quota_clock,
                    &*self.event_clock,
                    &*self.authorization,
                    &*self.store,
                )
                .poll_events(
                    &scope,
                    &credential_id,
                    &secret,
                    &scope,
                    &subscription_id,
                    max_items,
                )
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventPollResponse {
            result: Some(match result {
                Ok(EventPollResult::Empty) => {
                    pb::event_poll_response::Result::Empty(pb::EventPollEmpty {})
                }
                Ok(EventPollResult::RetryAfter { retry_after_ms }) => {
                    pb::event_poll_response::Result::RetryAfter(pb::EventPollRetryAfter {
                        retry_after_ms,
                    })
                }
                Ok(EventPollResult::Batch(batch)) => {
                    pb::event_poll_response::Result::Batch(pb_event_delivery_batch(&batch))
                }
                Err(error) => pb::event_poll_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn acknowledge_events(
        &self,
        request: Request<pb::EventAcknowledgeRequest>,
    ) -> Result<Response<pb::EventAcknowledgeResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let acknowledgement = decode_event_acknowledgement(request.into_inner());
        let result = match (credentials, acknowledgement) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id, cursor))) => {
                EventApiIngress::new(
                    &*self.quota_clock,
                    &*self.event_clock,
                    &*self.authorization,
                    &*self.store,
                )
                .acknowledge_events(
                    &scope,
                    &credential_id,
                    &secret,
                    &scope,
                    &subscription_id,
                    &cursor,
                )
                .map(|_| {
                    pb_acknowledgement(acknowledgement_for(subscription_id.as_opaque().clone()))
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventAcknowledgeResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::event_acknowledge_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::event_acknowledge_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn reject_events(
        &self,
        request: Request<pb::EventRejectRequest>,
    ) -> Result<Response<pb::EventRejectResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let rejection = decode_event_rejection(request.into_inner());
        let result = match (credentials, rejection) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id, cursor, failure_kind))) => {
                EventApiIngress::new(
                    &*self.quota_clock,
                    &*self.event_clock,
                    &*self.authorization,
                    &*self.store,
                )
                .reject_events(
                    &scope,
                    &credential_id,
                    &secret,
                    EventCursorRejection {
                        scope: &scope,
                        subscription_id: &subscription_id,
                        cursor: &cursor,
                        failure_kind,
                    },
                )
                .map(|_| {
                    pb_acknowledgement(acknowledgement_for(subscription_id.as_opaque().clone()))
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventRejectResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::event_reject_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::event_reject_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn replay_subscription(
        &self,
        request: Request<pb::EventReplayRequest>,
    ) -> Result<Response<pb::EventReplayResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let replay = decode_event_replay(request.into_inner());
        let result = match (credentials, replay) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id, replay_id))) => {
                EventApiIngress::new(
                    &*self.quota_clock,
                    &*self.event_clock,
                    &*self.authorization,
                    &*self.store,
                )
                .replay_subscription(
                    &scope,
                    &credential_id,
                    &secret,
                    &scope,
                    &subscription_id,
                    &replay_id,
                )
                .map(|_| {
                    pb_acknowledgement(acknowledgement_for(subscription_id.as_opaque().clone()))
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventReplayResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::event_replay_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::event_replay_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn list_dead_letters(
        &self,
        request: Request<pb::EventListDeadLettersRequest>,
    ) -> Result<Response<pb::EventListDeadLettersResponse>, Status> {
        let credentials = decode_credentials(request.metadata());
        let lookup = decode_event_dead_letter_lookup(request.into_inner());
        let result = match (credentials, lookup) {
            (Ok((credential_id, secret)), Ok((scope, subscription_id, max_items))) => {
                EventApiIngress::new(
                    &*self.quota_clock,
                    &*self.event_clock,
                    &*self.authorization,
                    &*self.store,
                )
                .list_dead_letters(
                    &scope,
                    &credential_id,
                    &secret,
                    &scope,
                    &subscription_id,
                    max_items,
                )
                .map(|dead_letters| pb::EventDeadLetterList {
                    dead_letters: dead_letters.iter().map(pb_event_dead_letter).collect(),
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::EventListDeadLettersResponse {
            result: Some(match result {
                Ok(dead_letters) => {
                    pb::event_list_dead_letters_response::Result::DeadLetters(dead_letters)
                }
                Err(error) => pb::event_list_dead_letters_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

fn decode_event_envelope(value: pb::EventEnvelope) -> Result<EventEnvelope, CanonicalError> {
    Ok(EventEnvelope {
        event_id: ucr_model::EventId::from_opaque(decode_opaque(value.event_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        event_type: value.event_type,
        payload: value.payload,
        actor: decode_actor_ref(value.actor.ok_or_else(invalid_argument)?)?,
        source_device: decode_device_ref(value.source_device.ok_or_else(invalid_argument)?)?,
        wall_time_unix_ms: value.wall_time_unix_ms,
        logical_order: value.logical_order,
        correlation: decode_correlation(value.correlation.ok_or_else(invalid_argument)?)?,
        schema_version: decode_protocol_version(value.schema_version.ok_or_else(invalid_argument)?),
        integrity_metadata: value.integrity_metadata,
        extensions: value.extensions.into_iter().map(decode_extension).collect(),
    })
}

fn decode_event_subscription(
    value: pb::EventSubscription,
) -> Result<EventSubscription, CanonicalError> {
    Ok(EventSubscription {
        subscription_id: EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        mode: decode_event_subscription_mode(value.mode)?,
        webhook_uri: value.webhook_uri,
        event_types: value.event_types,
        max_in_flight: value.max_in_flight,
        max_attempts: value.max_attempts,
        start: decode_event_subscription_start(value.start)?,
    })
}

fn decode_event_subscription_mode(value: i32) -> Result<EventSubscriptionMode, CanonicalError> {
    match pb::EventSubscriptionMode::try_from(value).map_err(|_| invalid_argument())? {
        pb::EventSubscriptionMode::Unspecified => Err(invalid_argument()),
        pb::EventSubscriptionMode::DurableStream => Ok(EventSubscriptionMode::DurableStream),
        pb::EventSubscriptionMode::Webhook => Ok(EventSubscriptionMode::Webhook),
    }
}

fn decode_event_subscription_start(value: i32) -> Result<EventSubscriptionStart, CanonicalError> {
    match pb::EventSubscriptionStart::try_from(value).map_err(|_| invalid_argument())? {
        pb::EventSubscriptionStart::Unspecified => Err(invalid_argument()),
        pb::EventSubscriptionStart::Beginning => Ok(EventSubscriptionStart::Beginning),
        pb::EventSubscriptionStart::Latest => Ok(EventSubscriptionStart::Latest),
    }
}

fn decode_event_failure_kind(value: i32) -> Result<EventDeliveryFailureKind, CanonicalError> {
    match pb::EventDeliveryFailureKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::EventDeliveryFailureKind::Unspecified => Err(invalid_argument()),
        pb::EventDeliveryFailureKind::Retryable => Ok(EventDeliveryFailureKind::Retryable),
        pb::EventDeliveryFailureKind::Permanent => Ok(EventDeliveryFailureKind::Permanent),
    }
}

fn decode_event_subscription_lookup(
    value: pb::EventGetSubscriptionRequest,
) -> Result<(TenantScope, EventSubscriptionId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
    ))
}

fn decode_event_poll(
    value: pb::EventPollRequest,
) -> Result<(TenantScope, EventSubscriptionId, usize), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        usize::try_from(value.max_items).map_err(|_| invalid_argument())?,
    ))
}

fn decode_event_cursor(value: pb::EventConsumerCursor) -> EventConsumerCursor {
    EventConsumerCursor { token: value.token }
}

fn decode_event_acknowledgement(
    value: pb::EventAcknowledgeRequest,
) -> Result<(TenantScope, EventSubscriptionId, EventConsumerCursor), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        decode_event_cursor(value.cursor.ok_or_else(invalid_argument)?),
    ))
}

fn decode_event_rejection(
    value: pb::EventRejectRequest,
) -> Result<
    (
        TenantScope,
        EventSubscriptionId,
        EventConsumerCursor,
        EventDeliveryFailureKind,
    ),
    CanonicalError,
> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        decode_event_cursor(value.cursor.ok_or_else(invalid_argument)?),
        decode_event_failure_kind(value.failure_kind)?,
    ))
}

fn decode_event_replay(
    value: pb::EventReplayRequest,
) -> Result<(TenantScope, EventSubscriptionId, OpaqueId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        decode_opaque(value.replay_id)?,
    ))
}

fn decode_event_dead_letter_lookup(
    value: pb::EventListDeadLettersRequest,
) -> Result<(TenantScope, EventSubscriptionId, usize), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        EventSubscriptionId::from_opaque(decode_opaque(value.subscription_id)?),
        usize::try_from(value.max_items).map_err(|_| invalid_argument())?,
    ))
}

fn pb_event_envelope(value: &EventEnvelope) -> pb::EventEnvelope {
    pb::EventEnvelope {
        event_id: Some(pb_opaque(value.event_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        event_type: value.event_type.clone(),
        payload: value.payload.clone(),
        logical_order: value.logical_order,
        correlation: Some(pb_correlation(&value.correlation)),
        schema_version: Some(pb_protocol_version(value.schema_version)),
        integrity_metadata: value.integrity_metadata.clone(),
        extensions: value.extensions.iter().cloned().map(pb_extension).collect(),
        actor: Some(pb_actor_ref(&value.actor)),
        source_device: Some(pb_device_ref(&value.source_device)),
        wall_time_unix_ms: value.wall_time_unix_ms,
    }
}

fn pb_event_subscription_mode(value: EventSubscriptionMode) -> i32 {
    match value {
        EventSubscriptionMode::DurableStream => pb::EventSubscriptionMode::DurableStream as i32,
        EventSubscriptionMode::Webhook => pb::EventSubscriptionMode::Webhook as i32,
    }
}

fn pb_event_subscription_start(value: EventSubscriptionStart) -> i32 {
    match value {
        EventSubscriptionStart::Beginning => pb::EventSubscriptionStart::Beginning as i32,
        EventSubscriptionStart::Latest => pb::EventSubscriptionStart::Latest as i32,
    }
}

fn pb_event_failure_kind(value: EventDeliveryFailureKind) -> i32 {
    match value {
        EventDeliveryFailureKind::Retryable => pb::EventDeliveryFailureKind::Retryable as i32,
        EventDeliveryFailureKind::Permanent => pb::EventDeliveryFailureKind::Permanent as i32,
    }
}

fn pb_event_subscription(value: &EventSubscription) -> pb::EventSubscription {
    pb::EventSubscription {
        subscription_id: Some(pb_opaque(value.subscription_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        mode: pb_event_subscription_mode(value.mode),
        webhook_uri: value.webhook_uri.clone(),
        event_types: value.event_types.clone(),
        max_in_flight: value.max_in_flight,
        max_attempts: value.max_attempts,
        start: pb_event_subscription_start(value.start),
    }
}

fn pb_event_delivery_batch(value: &EventDeliveryBatch) -> pb::EventDeliveryBatch {
    pb::EventDeliveryBatch {
        subscription_id: Some(pb_opaque(value.subscription_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        events: value.events.iter().map(pb_event_envelope).collect(),
        cursor: Some(pb::EventConsumerCursor {
            token: value.cursor.token.clone(),
        }),
        attempt: value.attempt,
    }
}

fn pb_event_dead_letter(value: &EventDeadLetter) -> pb::EventDeadLetter {
    pb::EventDeadLetter {
        subscription_id: Some(pb_opaque(value.subscription_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        event: Some(pb_event_envelope(&value.event)),
        attempts: value.attempts,
        failure_kind: pb_event_failure_kind(value.failure_kind),
    }
}

fn pb_event_publish_receipt(
    event: &EventEnvelope,
    status: EventAppendStatus,
) -> pb::EventPublishReceipt {
    let result = match status {
        EventAppendStatus::Appended => pb::EventAppendResult::Appended,
        EventAppendStatus::Duplicate => pb::EventAppendResult::Duplicate,
    };
    pb::EventPublishReceipt {
        event_id: Some(pb_opaque(event.event_id.as_opaque())),
        result: result as i32,
    }
}

fn invalid_argument() -> CanonicalError {
    CanonicalError::new(CanonicalErrorCode::InvalidArgument)
}

fn unauthenticated() -> CanonicalError {
    CanonicalError::new(CanonicalErrorCode::Unauthenticated)
}

fn decode_credentials(
    metadata: &MetadataMap,
) -> Result<(ServiceCredentialId, ServiceCredentialSecret), CanonicalError> {
    let credential_id = metadata
        .get_bin(SERVICE_CREDENTIAL_ID_METADATA_KEY)
        .ok_or_else(unauthenticated)?
        .to_bytes()
        .map_err(|_| unauthenticated())?;
    let credential_id = OpaqueId::from_wire_bytes(credential_id.as_ref())
        .map(ServiceCredentialId::from_opaque)
        .map_err(|_| unauthenticated())?;

    let secret = metadata
        .get_bin(SERVICE_CREDENTIAL_SECRET_METADATA_KEY)
        .ok_or_else(unauthenticated)?
        .to_bytes()
        .map_err(|_| unauthenticated())?;
    let secret: [u8; 32] = secret.as_ref().try_into().map_err(|_| unauthenticated())?;
    Ok((credential_id, ServiceCredentialSecret::from_bytes(secret)))
}

fn decode_command(value: pb::CommandEnvelope) -> Result<CommandEnvelope, CanonicalError> {
    Ok(CommandEnvelope {
        command_id: CommandId::from_opaque(decode_opaque(value.command_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        command_type: value.command_type,
        payload: value.payload,
        correlation: decode_correlation(value.correlation.ok_or_else(invalid_argument)?)?,
        schema_version: decode_protocol_version(value.schema_version.ok_or_else(invalid_argument)?),
        extensions: value.extensions.into_iter().map(decode_extension).collect(),
    })
}

fn decode_scope(value: pb::TenantScope) -> Result<TenantScope, CanonicalError> {
    Ok(TenantScope {
        tenant_id: TenantId::from_opaque(decode_opaque(value.tenant_id)?),
        namespace_id: value
            .namespace_id
            .map(|value| decode_opaque(Some(value)).map(NamespaceId::from_opaque))
            .transpose()?,
    })
}

fn decode_identity_record(value: pb::IdentityRecord) -> Result<IdentityRecord, CanonicalError> {
    Ok(IdentityRecord {
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        identity_id: IdentityId::from_opaque(decode_opaque(value.identity_id)?),
        ownership: decode_identity_ownership(value.ownership)?,
        evidence: decode_identity_evidence(value.evidence)?,
        expires_at_unix_ms: value.expires_at_unix_ms,
    })
}

fn decode_identity_ownership(value: i32) -> Result<IdentityOwnership, CanonicalError> {
    match pb::IdentityOwnership::try_from(value).map_err(|_| invalid_argument())? {
        pb::IdentityOwnership::Unspecified => Err(invalid_argument()),
        pb::IdentityOwnership::UcrNative => Ok(IdentityOwnership::UcrNative),
        pb::IdentityOwnership::UserManaged => Ok(IdentityOwnership::UserManaged),
        pb::IdentityOwnership::PlatformManaged => Ok(IdentityOwnership::PlatformManaged),
        pb::IdentityOwnership::OrganizationManaged => Ok(IdentityOwnership::OrganizationManaged),
        pb::IdentityOwnership::Federated => Ok(IdentityOwnership::Federated),
        pb::IdentityOwnership::Temporary => Ok(IdentityOwnership::Temporary),
    }
}

fn decode_identity_evidence(value: i32) -> Result<IdentityEvidence, CanonicalError> {
    match pb::IdentityEvidence::try_from(value).map_err(|_| invalid_argument())? {
        pb::IdentityEvidence::Unspecified => Err(invalid_argument()),
        pb::IdentityEvidence::Unverified => Ok(IdentityEvidence::Unverified),
        pb::IdentityEvidence::SelfAsserted => Ok(IdentityEvidence::SelfAsserted),
        pb::IdentityEvidence::DeviceVerified => Ok(IdentityEvidence::DeviceVerified),
        pb::IdentityEvidence::ContactVerified => Ok(IdentityEvidence::ContactVerified),
        pb::IdentityEvidence::OrganizationVerified => Ok(IdentityEvidence::OrganizationVerified),
        pb::IdentityEvidence::ExternalProviderVerified => {
            Ok(IdentityEvidence::ExternalProviderVerified)
        }
    }
}

fn decode_external_identity_binding(
    value: pb::ExternalIdentityBinding,
) -> Result<ExternalIdentityBinding, CanonicalError> {
    Ok(ExternalIdentityBinding {
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        integration_id: IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        external_namespace: value.external_namespace,
        external_entity_id: value.external_entity_id,
        identity_id: IdentityId::from_opaque(decode_opaque(value.identity_id)?),
    })
}

fn decode_identity_lookup(
    value: pb::IntegrationGetIdentityRequest,
) -> Result<(TenantScope, IdentityId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        IdentityId::from_opaque(decode_opaque(value.identity_id)?),
    ))
}

fn decode_external_identity_binding_lookup(
    value: pb::IntegrationResolveIdentityBindingRequest,
) -> Result<(TenantScope, IntegrationId, String, Vec<u8>), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        value.external_namespace,
        value.external_entity_id,
    ))
}

fn decode_principal_ref(value: pb::PrincipalRef) -> Result<PrincipalRef, CanonicalError> {
    Ok(PrincipalRef {
        principal_id: PrincipalId::from_opaque(decode_opaque(value.principal_id)?),
        kind: match pb::PrincipalKind::try_from(value.kind).map_err(|_| invalid_argument())? {
            pb::PrincipalKind::Unspecified => return Err(invalid_argument()),
            pb::PrincipalKind::Person => PrincipalKind::Person,
            pb::PrincipalKind::Device => PrincipalKind::Device,
            pb::PrincipalKind::ServiceAccount => PrincipalKind::ServiceAccount,
            pb::PrincipalKind::AiAgent => PrincipalKind::AiAgent,
            pb::PrincipalKind::Bot => PrincipalKind::Bot,
            pb::PrincipalKind::Organization => PrincipalKind::Organization,
            pb::PrincipalKind::Automation => PrincipalKind::Automation,
            pb::PrincipalKind::ExternalPlatform => PrincipalKind::ExternalPlatform,
        },
    })
}

fn decode_group_role(value: i32) -> Result<GroupRole, CanonicalError> {
    match pb::GroupRole::try_from(value).map_err(|_| invalid_argument())? {
        pb::GroupRole::Unspecified => Err(invalid_argument()),
        pb::GroupRole::Owner => Ok(GroupRole::Owner),
        pb::GroupRole::Admin => Ok(GroupRole::Admin),
        pb::GroupRole::Member => Ok(GroupRole::Member),
    }
}

fn decode_group_history_policy(
    value: pb::GroupHistoryPolicy,
) -> Result<GroupHistoryPolicy, CanonicalError> {
    match pb::GroupHistoryPolicyKind::try_from(value.kind).map_err(|_| invalid_argument())? {
        pb::GroupHistoryPolicyKind::Unspecified => Err(invalid_argument()),
        pb::GroupHistoryPolicyKind::NoHistory => Ok(GroupHistoryPolicy::NoHistory),
        pb::GroupHistoryPolicyKind::FromJoin => Ok(GroupHistoryPolicy::FromJoin),
        pb::GroupHistoryPolicyKind::LastNMessages => value
            .last_n_messages
            .map(GroupHistoryPolicy::LastNMessages)
            .ok_or_else(invalid_argument),
        pb::GroupHistoryPolicyKind::FromTimestamp => value
            .from_timestamp_unix_ms
            .map(GroupHistoryPolicy::FromTimestamp)
            .ok_or_else(invalid_argument),
        pb::GroupHistoryPolicyKind::FullHistory => Ok(GroupHistoryPolicy::FullHistory),
        pb::GroupHistoryPolicyKind::Custom => value
            .custom_policy
            .map(GroupHistoryPolicy::CustomPolicy)
            .ok_or_else(invalid_argument),
    }
}

fn decode_public_group_policy(
    value: pb::PublicGroupPolicy,
) -> Result<PublicGroupPolicy, CanonicalError> {
    let join_policy = match pb::PublicGroupJoinPolicy::try_from(value.join_policy)
        .map_err(|_| invalid_argument())?
    {
        pb::PublicGroupJoinPolicy::Unspecified => return Err(invalid_argument()),
        pb::PublicGroupJoinPolicy::Open => PublicGroupJoinPolicy::Open,
        pb::PublicGroupJoinPolicy::ApprovalRequired => PublicGroupJoinPolicy::ApprovalRequired,
        pb::PublicGroupJoinPolicy::InviteOnly => PublicGroupJoinPolicy::InviteOnly,
    };
    let discovery = match pb::PublicGroupDiscovery::try_from(value.discovery)
        .map_err(|_| invalid_argument())?
    {
        pb::PublicGroupDiscovery::Unspecified => return Err(invalid_argument()),
        pb::PublicGroupDiscovery::Unlisted => PublicGroupDiscovery::Unlisted,
        pb::PublicGroupDiscovery::Discoverable => PublicGroupDiscovery::Discoverable,
    };
    Ok(PublicGroupPolicy {
        join_policy,
        discovery,
        indexed: value.indexed,
    })
}

fn decode_group_crypto_state(
    value: pb::GroupCryptoState,
) -> Result<GroupCryptoState, CanonicalError> {
    Ok(GroupCryptoState {
        capability_id: value.capability_id,
        epoch: value.epoch,
        state_ref: value
            .state_ref
            .map(|value| decode_opaque(Some(value)))
            .transpose()?,
    })
}

fn decode_group_bridge_mapping(
    value: pb::GroupBridgeMapping,
) -> Result<GroupBridgeMapping, CanonicalError> {
    Ok(GroupBridgeMapping {
        integration_id: IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        external_group_id: value.external_group_id,
    })
}

fn decode_group_ownership(value: pb::GroupOwnership) -> Result<GroupOwnership, CanonicalError> {
    match pb::GroupOwnershipKind::try_from(value.kind).map_err(|_| invalid_argument())? {
        pb::GroupOwnershipKind::Unspecified => Err(invalid_argument()),
        pb::GroupOwnershipKind::PersonOwned => Ok(GroupOwnership::PersonOwned(
            decode_principal_ref(value.owner.ok_or_else(invalid_argument)?)?,
        )),
        pb::GroupOwnershipKind::OrganizationOwned => Ok(GroupOwnership::OrganizationOwned(
            decode_principal_ref(value.owner.ok_or_else(invalid_argument)?)?,
        )),
        pb::GroupOwnershipKind::SharedAdmin => Ok(GroupOwnership::SharedAdmin),
        pb::GroupOwnershipKind::OwnerlessFederated => Ok(GroupOwnership::OwnerlessFederated),
        pb::GroupOwnershipKind::Temporary => Ok(GroupOwnership::Temporary {
            owner: value.owner.map(decode_principal_ref).transpose()?,
            expires_at_unix_ms: value.expires_at_unix_ms.ok_or_else(invalid_argument)?,
        }),
    }
}

fn decode_group_record(value: pb::GroupRecord) -> Result<GroupRecord, CanonicalError> {
    Ok(GroupRecord {
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        group_id: GroupId::from_opaque(decode_opaque(value.group_id)?),
        conversation: decode_conversation_ref(value.conversation.ok_or_else(invalid_argument)?)?,
        ownership: decode_group_ownership(value.ownership.ok_or_else(invalid_argument)?)?,
        history_policy: decode_group_history_policy(
            value.history_policy.ok_or_else(invalid_argument)?,
        )?,
        delivery_policy: decode_delivery_policy(value.delivery_policy)?,
        crypto_state: decode_group_crypto_state(value.crypto_state.ok_or_else(invalid_argument)?)?,
        public_policy: value
            .public_policy
            .map(decode_public_group_policy)
            .transpose()?,
        media_state: match pb::GroupMediaState::try_from(value.media_state)
            .map_err(|_| invalid_argument())?
        {
            pb::GroupMediaState::Unspecified => return Err(invalid_argument()),
            pb::GroupMediaState::Idle => GroupMediaState::Idle,
        },
        bridge_mappings: value
            .bridge_mappings
            .into_iter()
            .map(decode_group_bridge_mapping)
            .collect::<Result<_, _>>()?,
        replication_generation: value.replication_generation,
        revision: value.revision,
    })
}

fn decode_group_lookup(
    value: pb::GroupGetRequest,
) -> Result<(TenantScope, GroupId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.group_id)?),
    ))
}

fn decode_group_membership_lookup(
    value: pb::GroupGetMembershipRequest,
) -> Result<(TenantScope, GroupId, PrincipalRef), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.group_id)?),
        decode_principal_ref(value.member.ok_or_else(invalid_argument)?)?,
    ))
}

fn decode_group_memberships_lookup(
    value: pb::GroupListMembershipsRequest,
) -> Result<(TenantScope, GroupId, usize), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.group_id)?),
        usize::try_from(value.max_items).map_err(|_| invalid_argument())?,
    ))
}

fn decode_group_message_lookup(
    value: pb::GroupGetMessageRequest,
) -> Result<(TenantScope, MessageId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        MessageId::from_opaque(decode_opaque(value.message_id)?),
    ))
}

fn decode_group_change(value: pb::OfflineGroupChange) -> Result<GroupChange, CanonicalError> {
    let kind = value.kind.ok_or_else(invalid_argument)?;
    Ok(GroupChange {
        event_id: ucr_model::EventId::from_opaque(decode_opaque(value.event_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        group_id: GroupId::from_opaque(decode_opaque(value.group_id)?),
        expected_revision: value.expected_revision,
        kind: match kind {
            pb::offline_group_change::Kind::AddMember(value) => GroupChangeKind::AddMember {
                member: decode_principal_ref(value.member.ok_or_else(invalid_argument)?)?,
                role: decode_group_role(value.role)?,
            },
            pb::offline_group_change::Kind::RemoveMember(value) => GroupChangeKind::RemoveMember {
                member: decode_principal_ref(value.member.ok_or_else(invalid_argument)?)?,
            },
            pb::offline_group_change::Kind::ChangeRole(value) => GroupChangeKind::ChangeRole {
                member: decode_principal_ref(value.member.ok_or_else(invalid_argument)?)?,
                role: decode_group_role(value.role)?,
            },
            pb::offline_group_change::Kind::TransferOwnership(value) => {
                GroupChangeKind::TransferOwnership {
                    new_owner: decode_principal_ref(value.new_owner.ok_or_else(invalid_argument)?)?,
                }
            }
            pb::offline_group_change::Kind::SetHistoryPolicy(value) => {
                GroupChangeKind::SetHistoryPolicy {
                    policy: decode_group_history_policy(
                        value.policy.ok_or_else(invalid_argument)?,
                    )?,
                }
            }
            pb::offline_group_change::Kind::SetPublicPolicy(value) => {
                GroupChangeKind::SetPublicPolicy {
                    policy: decode_public_group_policy(value.policy.ok_or_else(invalid_argument)?)?,
                }
            }
            pb::offline_group_change::Kind::SetDeliveryPolicy(value) => {
                GroupChangeKind::SetDeliveryPolicy {
                    policy: decode_delivery_policy(value.policy)?,
                }
            }
            pb::offline_group_change::Kind::AddBridgeMapping(value) => {
                GroupChangeKind::AddBridgeMapping {
                    mapping: decode_group_bridge_mapping(
                        value.mapping.ok_or_else(invalid_argument)?,
                    )?,
                }
            }
            pb::offline_group_change::Kind::RemoveBridgeMapping(value) => {
                GroupChangeKind::RemoveBridgeMapping {
                    integration_id: IntegrationId::from_opaque(decode_opaque(
                        value.integration_id,
                    )?),
                    external_group_id: value.external_group_id,
                }
            }
        },
        next_crypto_state: value
            .next_crypto_state
            .map(decode_group_crypto_state)
            .transpose()?,
    })
}

fn decode_call_session(value: pb::CallSession) -> Result<CallSession, CanonicalError> {
    Ok(CallSession {
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        call_id: CallId::from_opaque(decode_opaque(value.call_id)?),
        conversation: decode_conversation_ref(value.conversation.ok_or_else(invalid_argument)?)?,
        initiated_by: decode_principal_ref(value.initiated_by.ok_or_else(invalid_argument)?)?,
        participants: value
            .participants
            .into_iter()
            .map(decode_call_participant)
            .collect::<Result<Vec<_>, _>>()?,
        signalling_state: decode_call_signalling_state(value.signalling_state)?,
        reconnecting_participant: value
            .reconnecting_participant
            .map(decode_principal_ref)
            .transpose()?,
        media_negotiation_ref: value
            .media_negotiation_ref
            .map(|value| decode_opaque(Some(value)))
            .transpose()?,
        media_negotiation_generation: value.media_negotiation_generation,
        replication_generation: value.replication_generation,
        revision: value.revision,
        termination_reason: value
            .termination_reason
            .map(decode_call_termination_reason)
            .transpose()?,
    })
}

fn decode_call_participant(value: pb::CallParticipant) -> Result<CallParticipant, CanonicalError> {
    Ok(CallParticipant {
        principal: decode_principal_ref(value.principal.ok_or_else(invalid_argument)?)?,
        state: match pb::CallParticipantState::try_from(value.state)
            .map_err(|_| invalid_argument())?
        {
            pb::CallParticipantState::Unspecified => return Err(invalid_argument()),
            pb::CallParticipantState::Invited => CallParticipantState::Invited,
            pb::CallParticipantState::Ringing => CallParticipantState::Ringing,
            pb::CallParticipantState::Accepted => CallParticipantState::Accepted,
            pb::CallParticipantState::Rejected => CallParticipantState::Rejected,
            pb::CallParticipantState::Busy => CallParticipantState::Busy,
            pb::CallParticipantState::Left => CallParticipantState::Left,
        },
        joined_revision: value.joined_revision,
        left_revision: value.left_revision,
    })
}

fn decode_call_signalling_state(value: i32) -> Result<CallSignallingState, CanonicalError> {
    match pb::CallSignallingState::try_from(value).map_err(|_| invalid_argument())? {
        pb::CallSignallingState::Unspecified => Err(invalid_argument()),
        pb::CallSignallingState::Inviting => Ok(CallSignallingState::Inviting),
        pb::CallSignallingState::Ringing => Ok(CallSignallingState::Ringing),
        pb::CallSignallingState::Active => Ok(CallSignallingState::Active),
        pb::CallSignallingState::Reconnecting => Ok(CallSignallingState::Reconnecting),
        pb::CallSignallingState::Terminated => Ok(CallSignallingState::Terminated),
    }
}

fn decode_call_termination_reason(value: i32) -> Result<CallTerminationReason, CanonicalError> {
    match pb::CallTerminationReason::try_from(value).map_err(|_| invalid_argument())? {
        pb::CallTerminationReason::Unspecified => Err(invalid_argument()),
        pb::CallTerminationReason::Rejected => Ok(CallTerminationReason::Rejected),
        pb::CallTerminationReason::Busy => Ok(CallTerminationReason::Busy),
        pb::CallTerminationReason::Cancelled => Ok(CallTerminationReason::Cancelled),
        pb::CallTerminationReason::TimedOut => Ok(CallTerminationReason::TimedOut),
        pb::CallTerminationReason::Completed => Ok(CallTerminationReason::Completed),
        pb::CallTerminationReason::Failed => Ok(CallTerminationReason::Failed),
    }
}

fn decode_call_lookup(value: pb::CallGetRequest) -> Result<(TenantScope, CallId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        CallId::from_opaque(decode_opaque(value.call_id)?),
    ))
}

fn decode_call_signal(value: pb::CallSignal) -> Result<CallSignal, CanonicalError> {
    let kind = value.kind.ok_or_else(invalid_argument)?;
    Ok(CallSignal {
        event_id: ucr_model::EventId::from_opaque(decode_opaque(value.event_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        call_id: CallId::from_opaque(decode_opaque(value.call_id)?),
        expected_revision: value.expected_revision,
        kind: match kind {
            pb::call_signal::Kind::Ringing(_) => CallSignalKind::Ringing,
            pb::call_signal::Kind::Accept(_) => CallSignalKind::Accept,
            pb::call_signal::Kind::Reject(_) => CallSignalKind::Reject,
            pb::call_signal::Kind::Busy(_) => CallSignalKind::Busy,
            pb::call_signal::Kind::Cancel(_) => CallSignalKind::Cancel,
            pb::call_signal::Kind::Timeout(_) => CallSignalKind::Timeout,
            pb::call_signal::Kind::Reconnect(value) => CallSignalKind::Reconnect {
                phase: match pb::CallReconnectPhase::try_from(value.phase)
                    .map_err(|_| invalid_argument())?
                {
                    pb::CallReconnectPhase::Unspecified => return Err(invalid_argument()),
                    pb::CallReconnectPhase::Started => CallReconnectPhase::Started,
                    pb::CallReconnectPhase::Restored => CallReconnectPhase::Restored,
                },
            },
            pb::call_signal::Kind::ParticipantUpdate(value) => CallSignalKind::ParticipantUpdate {
                participant: decode_principal_ref(value.participant.ok_or_else(invalid_argument)?)?,
                kind: match pb::CallParticipantUpdateKind::try_from(value.kind)
                    .map_err(|_| invalid_argument())?
                {
                    pb::CallParticipantUpdateKind::Unspecified => return Err(invalid_argument()),
                    pb::CallParticipantUpdateKind::Add => CallParticipantUpdateKind::Add,
                    pb::CallParticipantUpdateKind::Remove => CallParticipantUpdateKind::Remove,
                },
            },
            pb::call_signal::Kind::MediaRenegotiation(value) => {
                CallSignalKind::MediaRenegotiation {
                    negotiation_ref: decode_opaque(value.negotiation_ref)?,
                }
            }
            pb::call_signal::Kind::Terminate(value) => CallSignalKind::Terminate {
                reason: decode_call_termination_reason(value.reason)?,
            },
        },
    })
}

fn decode_conversation_record(
    value: pb::ConversationRecord,
) -> Result<ConversationRecord, CanonicalError> {
    Ok(ConversationRecord {
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        conversation: decode_conversation_ref(value.conversation.ok_or_else(invalid_argument)?)?,
        parent_conversation_id: value
            .parent_conversation_id
            .map(|value| decode_opaque(Some(value)).map(ConversationId::from_opaque))
            .transpose()?,
    })
}

fn decode_conversation_ref(value: pb::ConversationRef) -> Result<ConversationRef, CanonicalError> {
    Ok(ConversationRef {
        conversation_id: ConversationId::from_opaque(decode_opaque(value.conversation_id)?),
        kind: decode_conversation_kind(value.kind)?,
    })
}

fn decode_conversation_kind(value: i32) -> Result<ConversationKind, CanonicalError> {
    match pb::ConversationKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::ConversationKind::Unspecified => Err(invalid_argument()),
        pb::ConversationKind::Direct => Ok(ConversationKind::Direct),
        pb::ConversationKind::PrivateGroup => Ok(ConversationKind::PrivateGroup),
        pb::ConversationKind::PublicGroup => Ok(ConversationKind::PublicGroup),
        pb::ConversationKind::Broadcast => Ok(ConversationKind::Broadcast),
        pb::ConversationKind::Community => Ok(ConversationKind::Community),
        pb::ConversationKind::Room => Ok(ConversationKind::Room),
        pb::ConversationKind::Topic => Ok(ConversationKind::Topic),
        pb::ConversationKind::Thread => Ok(ConversationKind::Thread),
        pb::ConversationKind::System => Ok(ConversationKind::System),
    }
}

fn decode_actor_ref(value: pb::ActorRef) -> Result<ucr_model::ActorRef, CanonicalError> {
    Ok(ucr_model::ActorRef {
        actor_id: ActorId::from_opaque(decode_opaque(value.actor_id)?),
        kind: decode_actor_kind(value.kind)?,
        on_behalf_of: value
            .on_behalf_of
            .map(|value| decode_opaque(Some(value)).map(PrincipalId::from_opaque))
            .transpose()?,
    })
}

fn decode_actor_kind(value: i32) -> Result<ActorKind, CanonicalError> {
    match pb::ActorKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::ActorKind::Unspecified => Err(invalid_argument()),
        pb::ActorKind::Person => Ok(ActorKind::Person),
        pb::ActorKind::AiAgent => Ok(ActorKind::AiAgent),
        pb::ActorKind::Bot => Ok(ActorKind::Bot),
        pb::ActorKind::Organization => Ok(ActorKind::Organization),
        pb::ActorKind::System => Ok(ActorKind::System),
    }
}

fn decode_device_ref(value: pb::DeviceRef) -> Result<DeviceRef, CanonicalError> {
    Ok(DeviceRef {
        device_id: DeviceId::from_opaque(decode_opaque(value.device_id)?),
        identity_id: IdentityId::from_opaque(decode_opaque(value.identity_id)?),
    })
}

fn decode_public_key_descriptor(
    value: pb::PublicKeyDescriptor,
) -> Result<PublicKeyDescriptor, CanonicalError> {
    let purpose = match pb::KeyPurpose::try_from(value.purpose).map_err(|_| invalid_argument())? {
        pb::KeyPurpose::Signing => KeyPurpose::Signing,
        pb::KeyPurpose::KeyAgreement => KeyPurpose::KeyAgreement,
        pb::KeyPurpose::Unspecified => return Err(invalid_argument()),
    };
    Ok(PublicKeyDescriptor {
        key_id: KeyId::from_opaque(decode_opaque(value.key_id)?),
        device_id: DeviceId::from_opaque(decode_opaque(value.device_id)?),
        purpose,
        algorithm_id: value.algorithm_id,
        algorithm_version: value.algorithm_version,
        key_format_version: value.key_format_version,
        public_key: value.public_key,
    })
}

fn pb_public_key_descriptor(value: &PublicKeyDescriptor) -> pb::PublicKeyDescriptor {
    pb::PublicKeyDescriptor {
        key_id: Some(pb_opaque(value.key_id.as_opaque())),
        device_id: Some(pb_opaque(value.device_id.as_opaque())),
        purpose: match value.purpose {
            KeyPurpose::Signing => pb::KeyPurpose::Signing as i32,
            KeyPurpose::KeyAgreement => pb::KeyPurpose::KeyAgreement as i32,
        },
        algorithm_id: value.algorithm_id.clone(),
        algorithm_version: value.algorithm_version,
        key_format_version: value.key_format_version,
        public_key: value.public_key.clone(),
    }
}

fn decode_device_descriptor(
    value: pb::DeviceDescriptor,
) -> Result<DeviceDescriptor, CanonicalError> {
    Ok(DeviceDescriptor {
        device_id: DeviceId::from_opaque(decode_opaque(value.device_id)?),
        identity_id: IdentityId::from_opaque(decode_opaque(value.identity_id)?),
        state: decode_device_lifecycle_state(value.state)?,
    })
}

fn decode_device_lifecycle_state(value: i32) -> Result<DeviceLifecycleState, CanonicalError> {
    match pb::DeviceLifecycleState::try_from(value).map_err(|_| invalid_argument())? {
        pb::DeviceLifecycleState::Unspecified => Err(invalid_argument()),
        pb::DeviceLifecycleState::Active => Ok(DeviceLifecycleState::Active),
        pb::DeviceLifecycleState::Stale => Ok(DeviceLifecycleState::Stale),
        pb::DeviceLifecycleState::ReverificationRequired => {
            Ok(DeviceLifecycleState::ReverificationRequired)
        }
        pb::DeviceLifecycleState::Expired => Ok(DeviceLifecycleState::Expired),
        pb::DeviceLifecycleState::Revoked => Ok(DeviceLifecycleState::Revoked),
    }
}

fn decode_device_lookup(
    value: pb::DeviceGetRequest,
) -> Result<(TenantScope, DeviceId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        DeviceId::from_opaque(decode_opaque(value.device_id)?),
    ))
}

fn decode_device_revoke(
    value: pb::DeviceRevokeRequest,
) -> Result<(TenantScope, DeviceId, IdentityId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        DeviceId::from_opaque(decode_opaque(value.device_id)?),
        IdentityId::from_opaque(decode_opaque(value.expected_identity_id)?),
    ))
}

fn decode_sync_session(value: pb::SyncSession) -> Result<SyncSession, CanonicalError> {
    Ok(SyncSession {
        session_id: SessionId::from_opaque(decode_opaque(value.session_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        source_endpoint_id: EndpointId::from_opaque(decode_opaque(value.source_endpoint_id)?),
        target_endpoint_id: EndpointId::from_opaque(decode_opaque(value.target_endpoint_id)?),
        link_kind: decode_sync_link_kind(value.link_kind)?,
        selection: decode_sync_selection(value.selection.ok_or_else(invalid_argument)?)?,
        state: decode_sync_state(value.state)?,
    })
}

fn decode_sync_selection(value: pb::SyncSelection) -> Result<SyncSelection, CanonicalError> {
    Ok(SyncSelection {
        mode: decode_sync_mode(value.mode)?,
        conversation_ids: value
            .conversation_ids
            .into_iter()
            .map(|value| decode_opaque(Some(value)).map(ConversationId::from_opaque))
            .collect::<Result<Vec<_>, _>>()?,
    })
}

fn decode_sync_link_kind(value: i32) -> Result<SyncLinkKind, CanonicalError> {
    match pb::SyncLinkKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::SyncLinkKind::Unspecified => Err(invalid_argument()),
        pb::SyncLinkKind::DeviceDevice => Ok(SyncLinkKind::DeviceDevice),
        pb::SyncLinkKind::DeviceNode => Ok(SyncLinkKind::DeviceNode),
        pb::SyncLinkKind::PeerPeer => Ok(SyncLinkKind::PeerPeer),
        pb::SyncLinkKind::DeviceCloud => Ok(SyncLinkKind::DeviceCloud),
    }
}

fn decode_sync_mode(value: i32) -> Result<SyncMode, CanonicalError> {
    match pb::SyncMode::try_from(value).map_err(|_| invalid_argument())? {
        pb::SyncMode::Unspecified => Err(invalid_argument()),
        pb::SyncMode::Full => Ok(SyncMode::Full),
        pb::SyncMode::Partial => Ok(SyncMode::Partial),
    }
}

fn decode_sync_state(value: i32) -> Result<SyncState, CanonicalError> {
    match pb::SyncState::try_from(value).map_err(|_| invalid_argument())? {
        pb::SyncState::Unspecified => Err(invalid_argument()),
        pb::SyncState::Prepared => Ok(SyncState::Prepared),
        pb::SyncState::Active => Ok(SyncState::Active),
        pb::SyncState::Paused => Ok(SyncState::Paused),
        pb::SyncState::Completed => Ok(SyncState::Completed),
        pb::SyncState::Cancelled => Ok(SyncState::Cancelled),
        pb::SyncState::Failed => Ok(SyncState::Failed),
    }
}

fn decode_sync_lookup(
    value: pb::SyncGetRequest,
) -> Result<(TenantScope, SessionId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        SessionId::from_opaque(decode_opaque(value.session_id)?),
    ))
}

fn decode_sync_transition(
    value: pb::SyncTransitionRequest,
) -> Result<(TenantScope, SessionId, SyncState, SyncState), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        SessionId::from_opaque(decode_opaque(value.session_id)?),
        decode_sync_state(value.expected_state)?,
        decode_sync_state(value.next_state)?,
    ))
}

fn decode_sync_checkpoint(value: pb::SyncCheckpoint) -> Result<SyncCheckpoint, CanonicalError> {
    Ok(SyncCheckpoint {
        session_id: SessionId::from_opaque(decode_opaque(value.session_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        generation: value.generation,
        resume_token: value.resume_token,
        applied_items: value.applied_items,
    })
}

fn decode_sync_checkpoint_lookup(
    value: pb::SyncGetLatestCheckpointRequest,
) -> Result<(TenantScope, SessionId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        SessionId::from_opaque(decode_opaque(value.session_id)?),
    ))
}

fn decode_store_forward_policy(
    value: pb::StoreForwardPolicy,
) -> Result<StoreForwardPolicy, CanonicalError> {
    Ok(StoreForwardPolicy {
        max_delivery_attempts: u16::try_from(value.max_delivery_attempts)
            .map_err(|_| invalid_argument())?,
        base_retry_delay_ms: value.base_retry_delay_ms,
        max_retry_delay_ms: value.max_retry_delay_ms,
        lease_duration_ms: value.lease_duration_ms,
        expires_at_unix_ms: value.expires_at_unix_ms,
    })
}

fn decode_store_forward_job(value: pb::StoreForwardJob) -> Result<StoreForwardJob, CanonicalError> {
    Ok(StoreForwardJob {
        store_forward_id: StoreForwardId::from_opaque(decode_opaque(value.store_forward_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        intent_id: IntentId::from_opaque(decode_opaque(value.intent_id)?),
        message_id: MessageId::from_opaque(decode_opaque(value.message_id)?),
        encrypted_envelope: value.encrypted_envelope,
        policy: decode_store_forward_policy(value.policy.ok_or_else(invalid_argument)?)?,
        attempts_used: u16::try_from(value.attempts_used).map_err(|_| invalid_argument())?,
        next_attempt_at_unix_ms: value.next_attempt_at_unix_ms,
        last_delivery_id: value
            .last_delivery_id
            .map(|value| decode_opaque(Some(value)).map(DeliveryId::from_opaque))
            .transpose()?,
    })
}

fn decode_store_forward_lookup(
    value: pb::StoreForwardGetStatusRequest,
) -> Result<(TenantScope, StoreForwardId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        StoreForwardId::from_opaque(decode_opaque(value.store_forward_id)?),
    ))
}

fn decode_origin_ref(value: pb::OriginRef) -> Result<OriginRef, CanonicalError> {
    Ok(OriginRef {
        principal_id: value
            .principal_id
            .map(|value| decode_opaque(Some(value)).map(PrincipalId::from_opaque))
            .transpose()?,
        endpoint_id: value
            .endpoint_id
            .map(|value| decode_opaque(Some(value)).map(EndpointId::from_opaque))
            .transpose()?,
        integration_id: value
            .integration_id
            .map(|value| decode_opaque(Some(value)).map(IntegrationId::from_opaque))
            .transpose()?,
    })
}

fn decode_delivery_policy(value: i32) -> Result<DeliveryPolicy, CanonicalError> {
    match pb::DeliveryPolicy::try_from(value).map_err(|_| invalid_argument())? {
        pb::DeliveryPolicy::Unspecified => Err(invalid_argument()),
        pb::DeliveryPolicy::BestEffort => Ok(DeliveryPolicy::BestEffort),
        pb::DeliveryPolicy::Durable => Ok(DeliveryPolicy::Durable),
        pb::DeliveryPolicy::Urgent => Ok(DeliveryPolicy::Urgent),
        pb::DeliveryPolicy::Expiring => Ok(DeliveryPolicy::Expiring),
        pb::DeliveryPolicy::LocalOnly => Ok(DeliveryPolicy::LocalOnly),
        pb::DeliveryPolicy::DirectOnly => Ok(DeliveryPolicy::DirectOnly),
        pb::DeliveryPolicy::NoRelay => Ok(DeliveryPolicy::NoRelay),
        pb::DeliveryPolicy::NoExternalBridge => Ok(DeliveryPolicy::NoExternalBridge),
        pb::DeliveryPolicy::PrivateNetworkOnly => Ok(DeliveryPolicy::PrivateNetworkOnly),
    }
}

fn decode_delivery_state(value: i32) -> Result<DeliveryState, CanonicalError> {
    match pb::DeliveryState::try_from(value).map_err(|_| invalid_argument())? {
        pb::DeliveryState::Unspecified => Err(invalid_argument()),
        pb::DeliveryState::Created => Ok(DeliveryState::Created),
        pb::DeliveryState::Persisted => Ok(DeliveryState::Persisted),
        pb::DeliveryState::Encrypted => Ok(DeliveryState::Encrypted),
        pb::DeliveryState::Queued => Ok(DeliveryState::Queued),
        pb::DeliveryState::RoutePlanned => Ok(DeliveryState::RoutePlanned),
        pb::DeliveryState::InFlight => Ok(DeliveryState::InFlight),
        pb::DeliveryState::Acknowledged => Ok(DeliveryState::Acknowledged),
        pb::DeliveryState::Delivered => Ok(DeliveryState::Delivered),
        pb::DeliveryState::Read => Ok(DeliveryState::Read),
        pb::DeliveryState::Failed => Ok(DeliveryState::Failed),
        pb::DeliveryState::Expired => Ok(DeliveryState::Expired),
    }
}

fn decode_message_relation(value: pb::MessageRelation) -> Result<MessageRelation, CanonicalError> {
    Ok(MessageRelation {
        kind: decode_message_relation_kind(value.kind)?,
        target_message_id: MessageId::from_opaque(decode_opaque(value.target_message_id)?),
    })
}

fn decode_message_relation_kind(value: i32) -> Result<MessageRelationKind, CanonicalError> {
    match pb::MessageRelationKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::MessageRelationKind::Unspecified => Err(invalid_argument()),
        pb::MessageRelationKind::Reply => Ok(MessageRelationKind::Reply),
        pb::MessageRelationKind::Quote => Ok(MessageRelationKind::Quote),
        pb::MessageRelationKind::Edit => Ok(MessageRelationKind::Edit),
        pb::MessageRelationKind::Reaction => Ok(MessageRelationKind::Reaction),
        pb::MessageRelationKind::ThreadParent => Ok(MessageRelationKind::ThreadParent),
        pb::MessageRelationKind::Forward => Ok(MessageRelationKind::Forward),
        pb::MessageRelationKind::Reference => Ok(MessageRelationKind::Reference),
    }
}

fn decode_external_message_mapping(
    value: pb::ExternalMessageMapping,
) -> Result<ExternalMessageMapping, CanonicalError> {
    Ok(ExternalMessageMapping {
        integration_id: IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        external_message_id: value.external_message_id,
    })
}

fn decode_crypto_suite(value: i32) -> Result<CryptoSuite, CanonicalError> {
    match pb::CryptoSuite::try_from(value).map_err(|_| invalid_argument())? {
        pb::CryptoSuite::Unspecified => Err(invalid_argument()),
        pb::CryptoSuite::UcrV1 => Ok(CryptoSuite::UcrV1),
    }
}

fn decode_message_crypto_metadata(
    value: pb::MessageCryptoMetadata,
) -> Result<MessageCryptoMetadata, CanonicalError> {
    Ok(MessageCryptoMetadata {
        suite: decode_crypto_suite(value.suite)?,
        key_id: value
            .key_id
            .map(|value| decode_opaque(Some(value)).map(KeyId::from_opaque))
            .transpose()?,
        opaque_metadata: value.opaque_metadata,
    })
}

fn decode_message_signature(
    value: pb::MessageSignature,
) -> Result<MessageSignature, CanonicalError> {
    Ok(MessageSignature {
        key_id: KeyId::from_opaque(decode_opaque(value.key_id)?),
        algorithm_id: value.algorithm_id,
        algorithm_version: value.algorithm_version,
        signature: value.signature,
    })
}

fn decode_message_envelope(value: pb::MessageEnvelope) -> Result<MessageEnvelope, CanonicalError> {
    Ok(MessageEnvelope {
        message_id: MessageId::from_opaque(decode_opaque(value.message_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        conversation: decode_conversation_ref(value.conversation.ok_or_else(invalid_argument)?)?,
        author: decode_actor_ref(value.author.ok_or_else(invalid_argument)?)?,
        author_device: decode_device_ref(value.author_device.ok_or_else(invalid_argument)?)?,
        created_at_unix_ms: value.created_at_unix_ms,
        logical_order: value.logical_order,
        content: value.content,
        attachment_ids: value
            .attachment_ids
            .into_iter()
            .map(|value| decode_opaque(Some(value)).map(AttachmentId::from_opaque))
            .collect::<Result<_, _>>()?,
        reply_to: value
            .reply_to
            .map(|value| decode_opaque(Some(value)).map(MessageId::from_opaque))
            .transpose()?,
        relations: value
            .relations
            .into_iter()
            .map(decode_message_relation)
            .collect::<Result<_, _>>()?,
        crypto_metadata: value
            .crypto_metadata
            .map(decode_message_crypto_metadata)
            .transpose()?,
        delivery_policy: decode_delivery_policy(value.delivery_policy)?,
        delivery_state: decode_delivery_state(value.delivery_state)?,
        origin: decode_origin_ref(value.origin.ok_or_else(invalid_argument)?)?,
        correlation: decode_correlation(value.correlation.ok_or_else(invalid_argument)?)?,
        extensions: value.extensions.into_iter().map(decode_extension).collect(),
        external_mappings: value
            .external_mappings
            .into_iter()
            .map(decode_external_message_mapping)
            .collect::<Result<_, _>>()?,
        signature: value.signature.map(decode_message_signature).transpose()?,
    })
}

fn decode_intent_constraints(value: pb::IntentConstraints) -> IntentConstraints {
    IntentConstraints {
        allowed_transport_capabilities: value.allowed_transport_capabilities,
        forbidden_transport_capabilities: value.forbidden_transport_capabilities,
        privacy_profile: value.privacy_profile,
        region_constraint: value.region_constraint,
        max_cost_microunits: value.max_cost_microunits,
        priority_class: value.priority_class,
    }
}

fn decode_communication_intent(
    value: pb::CommunicationIntent,
) -> Result<CommunicationIntent, CanonicalError> {
    Ok(CommunicationIntent {
        intent_id: IntentId::from_opaque(decode_opaque(value.intent_id)?),
        scope: decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        target_identity_id: IdentityId::from_opaque(decode_opaque(value.target_identity_id)?),
        payload: value.payload,
        constraints: decode_intent_constraints(value.constraints.ok_or_else(invalid_argument)?),
        correlation: decode_correlation(value.correlation.ok_or_else(invalid_argument)?)?,
        extensions: value.extensions.into_iter().map(decode_extension).collect(),
    })
}

fn decode_conversation_lookup(
    value: pb::IntegrationGetConversationRequest,
) -> Result<(TenantScope, ConversationId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        ConversationId::from_opaque(decode_opaque(value.conversation_id)?),
    ))
}

fn decode_message_lookup(
    value: pb::IntegrationGetMessageRequest,
) -> Result<(TenantScope, MessageId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        MessageId::from_opaque(decode_opaque(value.message_id)?),
    ))
}

fn decode_communication_intent_lookup(
    value: pb::IntegrationGetCommunicationIntentRequest,
) -> Result<(TenantScope, IntentId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        IntentId::from_opaque(decode_opaque(value.intent_id)?),
    ))
}

fn decode_correlation(value: pb::Correlation) -> Result<CorrelationContext, CanonicalError> {
    Ok(CorrelationContext {
        correlation_id: decode_opaque(value.correlation_id)?,
        causation_id: value
            .causation_id
            .map(|value| decode_opaque(Some(value)))
            .transpose()?,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_protocol_version(value: pb::ProtocolVersion) -> ProtocolVersion {
    ProtocolVersion::new(value.major, value.minor)
}

fn decode_extension(value: pb::Extension) -> ProtocolExtension {
    ProtocolExtension {
        name: value.name,
        critical: value.critical,
        payload: value.payload,
    }
}

fn decode_opaque(value: Option<pb::OpaqueId>) -> Result<OpaqueId, CanonicalError> {
    let value = value.ok_or_else(invalid_argument)?;
    OpaqueId::from_wire_bytes(&value.value).map_err(CanonicalError::from)
}

fn pb_opaque(value: &OpaqueId) -> pb::OpaqueId {
    pb::OpaqueId {
        value: value.as_wire_bytes().to_vec(),
    }
}

fn pb_protocol_version(value: ProtocolVersion) -> pb::ProtocolVersion {
    pb::ProtocolVersion {
        major: value.major,
        minor: value.minor,
    }
}

fn pb_extension(value: ProtocolExtension) -> pb::Extension {
    pb::Extension {
        name: value.name,
        critical: value.critical,
        payload: value.payload,
    }
}

fn pb_identity_record(value: &IdentityRecord) -> pb::IdentityRecord {
    pb::IdentityRecord {
        scope: Some(pb_scope(&value.scope)),
        identity_id: Some(pb_opaque(value.identity_id.as_opaque())),
        ownership: match value.ownership {
            IdentityOwnership::UcrNative => pb::IdentityOwnership::UcrNative,
            IdentityOwnership::UserManaged => pb::IdentityOwnership::UserManaged,
            IdentityOwnership::PlatformManaged => pb::IdentityOwnership::PlatformManaged,
            IdentityOwnership::OrganizationManaged => pb::IdentityOwnership::OrganizationManaged,
            IdentityOwnership::Federated => pb::IdentityOwnership::Federated,
            IdentityOwnership::Temporary => pb::IdentityOwnership::Temporary,
        } as i32,
        evidence: match value.evidence {
            IdentityEvidence::Unverified => pb::IdentityEvidence::Unverified,
            IdentityEvidence::SelfAsserted => pb::IdentityEvidence::SelfAsserted,
            IdentityEvidence::DeviceVerified => pb::IdentityEvidence::DeviceVerified,
            IdentityEvidence::ContactVerified => pb::IdentityEvidence::ContactVerified,
            IdentityEvidence::OrganizationVerified => pb::IdentityEvidence::OrganizationVerified,
            IdentityEvidence::ExternalProviderVerified => {
                pb::IdentityEvidence::ExternalProviderVerified
            }
        } as i32,
        expires_at_unix_ms: value.expires_at_unix_ms,
    }
}

fn pb_external_identity_binding(value: ExternalIdentityBinding) -> pb::ExternalIdentityBinding {
    pb::ExternalIdentityBinding {
        scope: Some(pb_scope(&value.scope)),
        integration_id: Some(pb_opaque(value.integration_id.as_opaque())),
        external_namespace: value.external_namespace,
        external_entity_id: value.external_entity_id,
        identity_id: Some(pb_opaque(value.identity_id.as_opaque())),
    }
}

fn pb_principal_ref(value: &PrincipalRef) -> pb::PrincipalRef {
    pb::PrincipalRef {
        principal_id: Some(pb_opaque(value.principal_id.as_opaque())),
        kind: (match value.kind {
            PrincipalKind::Person => pb::PrincipalKind::Person,
            PrincipalKind::Device => pb::PrincipalKind::Device,
            PrincipalKind::ServiceAccount => pb::PrincipalKind::ServiceAccount,
            PrincipalKind::AiAgent => pb::PrincipalKind::AiAgent,
            PrincipalKind::Bot => pb::PrincipalKind::Bot,
            PrincipalKind::Organization => pb::PrincipalKind::Organization,
            PrincipalKind::Automation => pb::PrincipalKind::Automation,
            PrincipalKind::ExternalPlatform => pb::PrincipalKind::ExternalPlatform,
        }) as i32,
    }
}

fn pb_group_role(value: GroupRole) -> i32 {
    (match value {
        GroupRole::Owner => pb::GroupRole::Owner,
        GroupRole::Admin => pb::GroupRole::Admin,
        GroupRole::Member => pb::GroupRole::Member,
    }) as i32
}

fn pb_group_permission(value: GroupPermission) -> i32 {
    (match value {
        GroupPermission::SendMessage => pb::GroupPermission::SendMessage,
        GroupPermission::ReadHistory => pb::GroupPermission::ReadHistory,
        GroupPermission::ManageMembers => pb::GroupPermission::ManageMembers,
        GroupPermission::ManageRoles => pb::GroupPermission::ManageRoles,
        GroupPermission::ManageGroup => pb::GroupPermission::ManageGroup,
        GroupPermission::TransferOwnership => pb::GroupPermission::TransferOwnership,
    }) as i32
}

fn pb_group_history_policy(value: &GroupHistoryPolicy) -> pb::GroupHistoryPolicy {
    let (kind, last_n_messages, from_timestamp_unix_ms, custom_policy) = match value {
        GroupHistoryPolicy::NoHistory => (pb::GroupHistoryPolicyKind::NoHistory, None, None, None),
        GroupHistoryPolicy::FromJoin => (pb::GroupHistoryPolicyKind::FromJoin, None, None, None),
        GroupHistoryPolicy::LastNMessages(value) => (
            pb::GroupHistoryPolicyKind::LastNMessages,
            Some(*value),
            None,
            None,
        ),
        GroupHistoryPolicy::FromTimestamp(value) => (
            pb::GroupHistoryPolicyKind::FromTimestamp,
            None,
            Some(*value),
            None,
        ),
        GroupHistoryPolicy::FullHistory => {
            (pb::GroupHistoryPolicyKind::FullHistory, None, None, None)
        }
        GroupHistoryPolicy::CustomPolicy(value) => (
            pb::GroupHistoryPolicyKind::Custom,
            None,
            None,
            Some(value.clone()),
        ),
    };
    pb::GroupHistoryPolicy {
        kind: kind as i32,
        last_n_messages,
        from_timestamp_unix_ms,
        custom_policy,
    }
}

fn pb_public_group_policy(value: &PublicGroupPolicy) -> pb::PublicGroupPolicy {
    pb::PublicGroupPolicy {
        join_policy: (match value.join_policy {
            PublicGroupJoinPolicy::Open => pb::PublicGroupJoinPolicy::Open,
            PublicGroupJoinPolicy::ApprovalRequired => pb::PublicGroupJoinPolicy::ApprovalRequired,
            PublicGroupJoinPolicy::InviteOnly => pb::PublicGroupJoinPolicy::InviteOnly,
        }) as i32,
        discovery: (match value.discovery {
            PublicGroupDiscovery::Unlisted => pb::PublicGroupDiscovery::Unlisted,
            PublicGroupDiscovery::Discoverable => pb::PublicGroupDiscovery::Discoverable,
        }) as i32,
        indexed: value.indexed,
    }
}

fn pb_group_crypto_state(value: &GroupCryptoState) -> pb::GroupCryptoState {
    pb::GroupCryptoState {
        capability_id: value.capability_id.clone(),
        epoch: value.epoch,
        state_ref: value.state_ref.as_ref().map(pb_opaque),
    }
}

fn pb_group_bridge_mapping(value: &GroupBridgeMapping) -> pb::GroupBridgeMapping {
    pb::GroupBridgeMapping {
        integration_id: Some(pb_opaque(value.integration_id.as_opaque())),
        external_group_id: value.external_group_id.clone(),
    }
}

fn pb_group_ownership(value: &GroupOwnership) -> pb::GroupOwnership {
    match value {
        GroupOwnership::PersonOwned(owner) => pb::GroupOwnership {
            kind: pb::GroupOwnershipKind::PersonOwned as i32,
            owner: Some(pb_principal_ref(owner)),
            expires_at_unix_ms: None,
        },
        GroupOwnership::OrganizationOwned(owner) => pb::GroupOwnership {
            kind: pb::GroupOwnershipKind::OrganizationOwned as i32,
            owner: Some(pb_principal_ref(owner)),
            expires_at_unix_ms: None,
        },
        GroupOwnership::SharedAdmin => pb::GroupOwnership {
            kind: pb::GroupOwnershipKind::SharedAdmin as i32,
            owner: None,
            expires_at_unix_ms: None,
        },
        GroupOwnership::OwnerlessFederated => pb::GroupOwnership {
            kind: pb::GroupOwnershipKind::OwnerlessFederated as i32,
            owner: None,
            expires_at_unix_ms: None,
        },
        GroupOwnership::Temporary {
            owner,
            expires_at_unix_ms,
        } => pb::GroupOwnership {
            kind: pb::GroupOwnershipKind::Temporary as i32,
            owner: owner.as_ref().map(pb_principal_ref),
            expires_at_unix_ms: Some(*expires_at_unix_ms),
        },
    }
}

fn pb_group_record(value: &GroupRecord) -> pb::GroupRecord {
    pb::GroupRecord {
        scope: Some(pb_scope(&value.scope)),
        group_id: Some(pb_opaque(value.group_id.as_opaque())),
        conversation: Some(pb_conversation_ref(&value.conversation)),
        ownership: Some(pb_group_ownership(&value.ownership)),
        history_policy: Some(pb_group_history_policy(&value.history_policy)),
        delivery_policy: pb_delivery_policy(value.delivery_policy),
        crypto_state: Some(pb_group_crypto_state(&value.crypto_state)),
        public_policy: value.public_policy.as_ref().map(pb_public_group_policy),
        media_state: match value.media_state {
            GroupMediaState::Idle => pb::GroupMediaState::Idle as i32,
        },
        bridge_mappings: value
            .bridge_mappings
            .iter()
            .map(pb_group_bridge_mapping)
            .collect(),
        replication_generation: value.replication_generation,
        revision: value.revision,
    }
}

fn pb_group_membership(value: &GroupMembership) -> pb::GroupMembership {
    pb::GroupMembership {
        scope: Some(pb_scope(&value.scope)),
        group_id: Some(pb_opaque(value.group_id.as_opaque())),
        member: Some(pb_principal_ref(&value.member)),
        role: pb_group_role(value.role),
        permissions: value
            .permissions
            .iter()
            .copied()
            .map(pb_group_permission)
            .collect(),
        state: (match value.state {
            GroupMemberState::Active => pb::GroupMemberState::Active,
            GroupMemberState::Removed => pb::GroupMemberState::Removed,
        }) as i32,
        joined_revision: value.joined_revision,
        removed_revision: value.removed_revision,
        history_floor_logical_order: value.history_floor_logical_order,
    }
}

fn pb_call_session(value: &CallSession) -> pb::CallSession {
    pb::CallSession {
        scope: Some(pb_scope(&value.scope)),
        call_id: Some(pb_opaque(value.call_id.as_opaque())),
        conversation: Some(pb_conversation_ref(&value.conversation)),
        initiated_by: Some(pb_principal_ref(&value.initiated_by)),
        participants: value
            .participants
            .iter()
            .map(|participant| pb::CallParticipant {
                principal: Some(pb_principal_ref(&participant.principal)),
                state: (match participant.state {
                    CallParticipantState::Invited => pb::CallParticipantState::Invited,
                    CallParticipantState::Ringing => pb::CallParticipantState::Ringing,
                    CallParticipantState::Accepted => pb::CallParticipantState::Accepted,
                    CallParticipantState::Rejected => pb::CallParticipantState::Rejected,
                    CallParticipantState::Busy => pb::CallParticipantState::Busy,
                    CallParticipantState::Left => pb::CallParticipantState::Left,
                }) as i32,
                joined_revision: participant.joined_revision,
                left_revision: participant.left_revision,
            })
            .collect(),
        signalling_state: (match value.signalling_state {
            CallSignallingState::Inviting => pb::CallSignallingState::Inviting,
            CallSignallingState::Ringing => pb::CallSignallingState::Ringing,
            CallSignallingState::Active => pb::CallSignallingState::Active,
            CallSignallingState::Reconnecting => pb::CallSignallingState::Reconnecting,
            CallSignallingState::Terminated => pb::CallSignallingState::Terminated,
        }) as i32,
        reconnecting_participant: value
            .reconnecting_participant
            .as_ref()
            .map(pb_principal_ref),
        media_negotiation_ref: value.media_negotiation_ref.as_ref().map(pb_opaque),
        media_negotiation_generation: value.media_negotiation_generation,
        replication_generation: value.replication_generation,
        revision: value.revision,
        termination_reason: value.termination_reason.map(|reason| {
            (match reason {
                CallTerminationReason::Rejected => pb::CallTerminationReason::Rejected,
                CallTerminationReason::Busy => pb::CallTerminationReason::Busy,
                CallTerminationReason::Cancelled => pb::CallTerminationReason::Cancelled,
                CallTerminationReason::TimedOut => pb::CallTerminationReason::TimedOut,
                CallTerminationReason::Completed => pb::CallTerminationReason::Completed,
                CallTerminationReason::Failed => pb::CallTerminationReason::Failed,
            }) as i32
        }),
    }
}

fn pb_conversation_kind(value: ConversationKind) -> i32 {
    (match value {
        ConversationKind::Direct => pb::ConversationKind::Direct,
        ConversationKind::PrivateGroup => pb::ConversationKind::PrivateGroup,
        ConversationKind::PublicGroup => pb::ConversationKind::PublicGroup,
        ConversationKind::Broadcast => pb::ConversationKind::Broadcast,
        ConversationKind::Community => pb::ConversationKind::Community,
        ConversationKind::Room => pb::ConversationKind::Room,
        ConversationKind::Topic => pb::ConversationKind::Topic,
        ConversationKind::Thread => pb::ConversationKind::Thread,
        ConversationKind::System => pb::ConversationKind::System,
    }) as i32
}

fn pb_conversation_ref(value: &ConversationRef) -> pb::ConversationRef {
    pb::ConversationRef {
        conversation_id: Some(pb_opaque(value.conversation_id.as_opaque())),
        kind: pb_conversation_kind(value.kind),
    }
}

fn pb_conversation_record(value: &ConversationRecord) -> pb::ConversationRecord {
    pb::ConversationRecord {
        scope: Some(pb_scope(&value.scope)),
        conversation: Some(pb_conversation_ref(&value.conversation)),
        parent_conversation_id: value
            .parent_conversation_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
    }
}

fn pb_actor_kind(value: ActorKind) -> i32 {
    (match value {
        ActorKind::Person => pb::ActorKind::Person,
        ActorKind::AiAgent => pb::ActorKind::AiAgent,
        ActorKind::Bot => pb::ActorKind::Bot,
        ActorKind::Organization => pb::ActorKind::Organization,
        ActorKind::System => pb::ActorKind::System,
    }) as i32
}

fn pb_actor_ref(value: &ucr_model::ActorRef) -> pb::ActorRef {
    pb::ActorRef {
        actor_id: Some(pb_opaque(value.actor_id.as_opaque())),
        kind: pb_actor_kind(value.kind),
        on_behalf_of: value
            .on_behalf_of
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
    }
}

fn pb_device_ref(value: &DeviceRef) -> pb::DeviceRef {
    pb::DeviceRef {
        device_id: Some(pb_opaque(value.device_id.as_opaque())),
        identity_id: Some(pb_opaque(value.identity_id.as_opaque())),
    }
}

fn pb_device_descriptor(value: &DeviceDescriptor) -> pb::DeviceDescriptor {
    pb::DeviceDescriptor {
        device_id: Some(pb_opaque(value.device_id.as_opaque())),
        identity_id: Some(pb_opaque(value.identity_id.as_opaque())),
        state: pb_device_lifecycle_state(value.state),
    }
}

fn pb_device_lifecycle_state(value: DeviceLifecycleState) -> i32 {
    (match value {
        DeviceLifecycleState::Active => pb::DeviceLifecycleState::Active,
        DeviceLifecycleState::Stale => pb::DeviceLifecycleState::Stale,
        DeviceLifecycleState::ReverificationRequired => {
            pb::DeviceLifecycleState::ReverificationRequired
        }
        DeviceLifecycleState::Expired => pb::DeviceLifecycleState::Expired,
        DeviceLifecycleState::Revoked => pb::DeviceLifecycleState::Revoked,
    }) as i32
}

fn pb_sync_session(value: &SyncSession) -> pb::SyncSession {
    pb::SyncSession {
        session_id: Some(pb_opaque(value.session_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        source_endpoint_id: Some(pb_opaque(value.source_endpoint_id.as_opaque())),
        target_endpoint_id: Some(pb_opaque(value.target_endpoint_id.as_opaque())),
        link_kind: pb_sync_link_kind(value.link_kind),
        selection: Some(pb_sync_selection(&value.selection)),
        state: pb_sync_state(value.state),
    }
}

fn pb_sync_selection(value: &SyncSelection) -> pb::SyncSelection {
    pb::SyncSelection {
        mode: pb_sync_mode(value.mode),
        conversation_ids: value
            .conversation_ids
            .iter()
            .map(|id| pb_opaque(id.as_opaque()))
            .collect(),
    }
}

fn pb_sync_link_kind(value: SyncLinkKind) -> i32 {
    (match value {
        SyncLinkKind::DeviceDevice => pb::SyncLinkKind::DeviceDevice,
        SyncLinkKind::DeviceNode => pb::SyncLinkKind::DeviceNode,
        SyncLinkKind::PeerPeer => pb::SyncLinkKind::PeerPeer,
        SyncLinkKind::DeviceCloud => pb::SyncLinkKind::DeviceCloud,
    }) as i32
}

fn pb_sync_mode(value: SyncMode) -> i32 {
    (match value {
        SyncMode::Full => pb::SyncMode::Full,
        SyncMode::Partial => pb::SyncMode::Partial,
    }) as i32
}

fn pb_sync_state(value: SyncState) -> i32 {
    (match value {
        SyncState::Prepared => pb::SyncState::Prepared,
        SyncState::Active => pb::SyncState::Active,
        SyncState::Paused => pb::SyncState::Paused,
        SyncState::Completed => pb::SyncState::Completed,
        SyncState::Cancelled => pb::SyncState::Cancelled,
        SyncState::Failed => pb::SyncState::Failed,
    }) as i32
}

fn pb_sync_checkpoint(value: &SyncCheckpoint) -> pb::SyncCheckpoint {
    pb::SyncCheckpoint {
        session_id: Some(pb_opaque(value.session_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        generation: value.generation,
        resume_token: value.resume_token.clone(),
        applied_items: value.applied_items,
    }
}

fn pb_store_forward_status(value: &StoreForwardJob) -> pb::StoreForwardStatus {
    pb::StoreForwardStatus {
        store_forward_id: Some(pb_opaque(value.store_forward_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        intent_id: Some(pb_opaque(value.intent_id.as_opaque())),
        message_id: Some(pb_opaque(value.message_id.as_opaque())),
        attempts_used: u32::from(value.attempts_used),
        next_attempt_at_unix_ms: value.next_attempt_at_unix_ms,
        last_delivery_id: value
            .last_delivery_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
        expires_at_unix_ms: value.policy.expires_at_unix_ms,
    }
}

fn pb_origin_ref(value: &OriginRef) -> pb::OriginRef {
    pb::OriginRef {
        principal_id: value
            .principal_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
        endpoint_id: value
            .endpoint_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
        integration_id: value
            .integration_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
    }
}

fn pb_delivery_policy(value: DeliveryPolicy) -> i32 {
    (match value {
        DeliveryPolicy::BestEffort => pb::DeliveryPolicy::BestEffort,
        DeliveryPolicy::Durable => pb::DeliveryPolicy::Durable,
        DeliveryPolicy::Urgent => pb::DeliveryPolicy::Urgent,
        DeliveryPolicy::Expiring => pb::DeliveryPolicy::Expiring,
        DeliveryPolicy::LocalOnly => pb::DeliveryPolicy::LocalOnly,
        DeliveryPolicy::DirectOnly => pb::DeliveryPolicy::DirectOnly,
        DeliveryPolicy::NoRelay => pb::DeliveryPolicy::NoRelay,
        DeliveryPolicy::NoExternalBridge => pb::DeliveryPolicy::NoExternalBridge,
        DeliveryPolicy::PrivateNetworkOnly => pb::DeliveryPolicy::PrivateNetworkOnly,
    }) as i32
}

fn pb_delivery_state(value: DeliveryState) -> i32 {
    (match value {
        DeliveryState::Created => pb::DeliveryState::Created,
        DeliveryState::Persisted => pb::DeliveryState::Persisted,
        DeliveryState::Encrypted => pb::DeliveryState::Encrypted,
        DeliveryState::Queued => pb::DeliveryState::Queued,
        DeliveryState::RoutePlanned => pb::DeliveryState::RoutePlanned,
        DeliveryState::InFlight => pb::DeliveryState::InFlight,
        DeliveryState::Acknowledged => pb::DeliveryState::Acknowledged,
        DeliveryState::Delivered => pb::DeliveryState::Delivered,
        DeliveryState::Read => pb::DeliveryState::Read,
        DeliveryState::Failed => pb::DeliveryState::Failed,
        DeliveryState::Expired => pb::DeliveryState::Expired,
    }) as i32
}

fn pb_message_relation_kind(value: MessageRelationKind) -> i32 {
    (match value {
        MessageRelationKind::Reply => pb::MessageRelationKind::Reply,
        MessageRelationKind::Quote => pb::MessageRelationKind::Quote,
        MessageRelationKind::Edit => pb::MessageRelationKind::Edit,
        MessageRelationKind::Reaction => pb::MessageRelationKind::Reaction,
        MessageRelationKind::ThreadParent => pb::MessageRelationKind::ThreadParent,
        MessageRelationKind::Forward => pb::MessageRelationKind::Forward,
        MessageRelationKind::Reference => pb::MessageRelationKind::Reference,
    }) as i32
}

fn pb_message_relation(value: &MessageRelation) -> pb::MessageRelation {
    pb::MessageRelation {
        kind: pb_message_relation_kind(value.kind),
        target_message_id: Some(pb_opaque(value.target_message_id.as_opaque())),
    }
}

fn pb_external_message_mapping(value: &ExternalMessageMapping) -> pb::ExternalMessageMapping {
    pb::ExternalMessageMapping {
        integration_id: Some(pb_opaque(value.integration_id.as_opaque())),
        external_message_id: value.external_message_id.clone(),
    }
}

fn pb_crypto_suite(value: CryptoSuite) -> i32 {
    (match value {
        CryptoSuite::UcrV1 => pb::CryptoSuite::UcrV1,
    }) as i32
}

fn pb_message_crypto_metadata(value: &MessageCryptoMetadata) -> pb::MessageCryptoMetadata {
    pb::MessageCryptoMetadata {
        suite: pb_crypto_suite(value.suite),
        key_id: value.key_id.as_ref().map(|id| pb_opaque(id.as_opaque())),
        opaque_metadata: value.opaque_metadata.clone(),
    }
}

fn pb_message_signature(value: &MessageSignature) -> pb::MessageSignature {
    pb::MessageSignature {
        key_id: Some(pb_opaque(value.key_id.as_opaque())),
        algorithm_id: value.algorithm_id.clone(),
        algorithm_version: value.algorithm_version,
        signature: value.signature.clone(),
    }
}

fn pb_correlation(value: &CorrelationContext) -> pb::Correlation {
    pb::Correlation {
        correlation_id: Some(pb_opaque(&value.correlation_id)),
        causation_id: value.causation_id.as_ref().map(pb_opaque),
        idempotency_key: value.idempotency_key.clone(),
    }
}

fn pb_message_envelope(value: &MessageEnvelope) -> pb::MessageEnvelope {
    pb::MessageEnvelope {
        message_id: Some(pb_opaque(value.message_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        conversation: Some(pb_conversation_ref(&value.conversation)),
        author: Some(pb_actor_ref(&value.author)),
        author_device: Some(pb_device_ref(&value.author_device)),
        logical_order: value.logical_order,
        content: value.content.clone(),
        delivery_policy: pb_delivery_policy(value.delivery_policy),
        correlation: Some(pb_correlation(&value.correlation)),
        extensions: value.extensions.iter().cloned().map(pb_extension).collect(),
        origin: Some(pb_origin_ref(&value.origin)),
        created_at_unix_ms: value.created_at_unix_ms,
        attachment_ids: value
            .attachment_ids
            .iter()
            .map(|id| pb_opaque(id.as_opaque()))
            .collect(),
        relations: value.relations.iter().map(pb_message_relation).collect(),
        crypto_metadata: value
            .crypto_metadata
            .as_ref()
            .map(pb_message_crypto_metadata),
        delivery_state: pb_delivery_state(value.delivery_state),
        external_mappings: value
            .external_mappings
            .iter()
            .map(pb_external_message_mapping)
            .collect(),
        signature: value.signature.as_ref().map(pb_message_signature),
        reply_to: value.reply_to.as_ref().map(|id| pb_opaque(id.as_opaque())),
    }
}

fn pb_intent_constraints(value: &IntentConstraints) -> pb::IntentConstraints {
    pb::IntentConstraints {
        allowed_transport_capabilities: value.allowed_transport_capabilities.clone(),
        forbidden_transport_capabilities: value.forbidden_transport_capabilities.clone(),
        privacy_profile: value.privacy_profile.clone(),
        region_constraint: value.region_constraint.clone(),
        max_cost_microunits: value.max_cost_microunits,
        priority_class: value.priority_class,
    }
}

fn pb_communication_intent(value: &CommunicationIntent) -> pb::CommunicationIntent {
    pb::CommunicationIntent {
        intent_id: Some(pb_opaque(value.intent_id.as_opaque())),
        scope: Some(pb_scope(&value.scope)),
        target_identity_id: Some(pb_opaque(value.target_identity_id.as_opaque())),
        payload: value.payload.clone(),
        constraints: Some(pb_intent_constraints(&value.constraints)),
        correlation: Some(pb_correlation(&value.correlation)),
        extensions: value.extensions.iter().cloned().map(pb_extension).collect(),
    }
}

fn pb_acknowledgement(value: AcknowledgementEnvelope) -> pb::AcknowledgementEnvelope {
    pb::AcknowledgementEnvelope {
        acknowledged_id: Some(pb_opaque(&value.acknowledged_id)),
        schema_version: Some(pb_protocol_version(value.schema_version)),
        extensions: value.extensions.into_iter().map(pb_extension).collect(),
    }
}

fn pb_scope(value: &TenantScope) -> pb::TenantScope {
    pb::TenantScope {
        tenant_id: Some(pb_opaque(value.tenant_id.as_opaque())),
        namespace_id: value
            .namespace_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
    }
}

fn pb_command_receipt(value: CommandReceipt) -> pb::CommandReceipt {
    let status = match value.status {
        CommandReceiptStatus::Accepted => pb::CommandReceiptStatus::Accepted,
        CommandReceiptStatus::Duplicate => pb::CommandReceiptStatus::Duplicate,
    };
    pb::CommandReceipt {
        command_id: Some(pb_opaque(value.command_id.as_opaque())),
        status: status as i32,
        original_command_id: value
            .original_command_id
            .as_ref()
            .map(|id| pb_opaque(id.as_opaque())),
        schema_version: Some(pb_protocol_version(value.schema_version)),
        extensions: value.extensions.into_iter().map(pb_extension).collect(),
    }
}

fn pb_error(error: CanonicalError) -> pb::ErrorEnvelope {
    let envelope = error_envelope_from_canonical(error, GRPC_DIAGNOSTIC_DOMAIN);
    pb::ErrorEnvelope {
        code: envelope.code,
        retryable: envelope.retryable,
        retry_after_ms: envelope.retry_after_ms,
        diagnostic_domain: envelope.diagnostic_domain,
        extensions: envelope.extensions.into_iter().map(pb_extension).collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Request, transport::Server};
    use ucr_core::{
        CommunicationIntentStore, ConversationStore, IdentityStore, MessageStore,
        PermissionGrantStore, ServiceAuditStore, ServiceCredentialSecret, ServiceCredentialStore,
        ServiceQuotaStore, StoreForwardStore, SystemEventDeliveryClock, SystemServiceQuotaClock,
        issue_service_credential,
    };
    use ucr_model::{
        IdentityId, NamespaceId, OpaqueId, PermissionGrant, PermissionScope, PrincipalId,
        PrincipalKind, PrincipalRef, ScopedPrincipal, ServiceAuditOperationRef,
        ServiceAuditOutcome, ServiceQuotaPolicy, StoreForwardId, TenantId, TenantScope,
    };
    use ucr_protocol::{
        ALGORITHM_VERSION, CALL_OBSERVE_PERMISSION, CALL_SIGNAL_PERMISSION, CALL_START_PERMISSION,
        COMMAND_ACCEPT_PERMISSION, COMMUNICATION_INTENT_READ_PERMISSION,
        COMMUNICATION_INTENT_WRITE_PERMISSION, CONVERSATION_READ_PERMISSION,
        CONVERSATION_WRITE_PERMISSION, DEFAULT_MAX_PAYLOAD_LEN, DEVICE_READ_PERMISSION,
        DEVICE_REGISTER_PERMISSION, DEVICE_REVOKE_PERMISSION, EVENT_APPEND_PERMISSION,
        EVENT_CONSUME_PERMISSION, EVENT_DEAD_LETTER_READ_PERMISSION, EVENT_REPLAY_PERMISSION,
        EVENT_SUBSCRIBE_PERMISSION, EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_READ_PERMISSION, EXTERNAL_MESSAGE_ID_LIMIT,
        EXTERNAL_MESSAGE_MAPPING_LIMIT, GROUP_CREATE_PERMISSION, GROUP_MANAGE_PERMISSION,
        GROUP_READ_PERMISSION, IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION,
        KEY_FORMAT_VERSION, MAX_COMMAND_PAYLOAD_LEN, MAX_EVENT_INTEGRITY_METADATA_LEN,
        MAX_EVENT_PAYLOAD_LEN, MAX_EXTENSION_PAYLOAD_LEN, MAX_IDEMPOTENCY_KEY_LEN,
        MAX_INTENT_POLICY_VALUE_LEN, MAX_INTENT_TRANSPORT_CONSTRAINTS,
        MAX_NAMESPACED_IDENTIFIER_LEN, MAX_PROTOCOL_EXTENSIONS, MESSAGE_ATTACHMENT_LIMIT,
        MESSAGE_CRYPTO_METADATA_LIMIT, MESSAGE_READ_PERMISSION, MESSAGE_RELATION_LIMIT,
        MESSAGE_WRITE_PERMISSION, SERVICE_AUDIT_GROUP_CREATE_OPERATION_KIND,
        SERVICE_AUDIT_STORE_FORWARD_ENQUEUE_OPERATION_KIND,
        SERVICE_AUDIT_STORE_FORWARD_READ_OPERATION_KIND, SERVICE_AUDIT_SYNC_CREATE_OPERATION_KIND,
        SIGNATURE_ALGORITHM_ID, SIGNATURE_LEN, STORE_FORWARD_READ_PERMISSION,
        STORE_FORWARD_WRITE_PERMISSION, SYNC_READ_PERMISSION, SYNC_WRITE_PERMISSION,
        TRUSTED_SIGNING_KEY_PROVISION_PERMISSION, TRUSTED_SIGNING_KEY_READ_PERMISSION,
        validate_communication_intent, validate_event, validate_message,
    };
    use ucr_storage_memory::MemoryLocalStore;

    use super::{
        GRPC_MAX_DECODING_MESSAGE_SIZE, GRPC_MAX_ENCODING_MESSAGE_SIZE, GrpcCallService,
        GrpcDeviceService, GrpcEventService, GrpcGroupService, GrpcIntegrationService,
        GrpcStoreForwardService, GrpcSyncService, SERVICE_CREDENTIAL_ID_METADATA_KEY,
        SERVICE_CREDENTIAL_SECRET_METADATA_KEY, attach_service_credential, call_service_server,
        decode_call_session, decode_command, decode_communication_intent,
        decode_conversation_record, decode_event_envelope, decode_message_envelope,
        decode_principal_ref, device_service_server, event_service_server, group_service_server,
        integration_service_server, pb, pb_call_session, store_forward_service_server,
        sync_service_server,
    };

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid opaque id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-grpc")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-grpc"))),
        }
    }

    fn subject() -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("service-grpc")),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn pb_id(value: &str) -> pb::OpaqueId {
        pb::OpaqueId {
            value: value.as_bytes().to_vec(),
        }
    }

    fn wire_device(device_id: &str, identity_id: &str) -> pb::DeviceDescriptor {
        pb::DeviceDescriptor {
            device_id: Some(pb_id(device_id)),
            identity_id: Some(pb_id(identity_id)),
            state: pb::DeviceLifecycleState::Active as i32,
        }
    }

    fn wire_sync_session(session_id: &str) -> pb::SyncSession {
        pb::SyncSession {
            session_id: Some(pb_id(session_id)),
            scope: Some(wire_scope()),
            source_endpoint_id: Some(pb_id("endpoint-device-a")),
            target_endpoint_id: Some(pb_id("endpoint-device-b")),
            link_kind: pb::SyncLinkKind::DeviceDevice as i32,
            selection: Some(pb::SyncSelection {
                mode: pb::SyncMode::Partial as i32,
                conversation_ids: vec![pb_id("conversation-z"), pb_id("conversation-a")],
            }),
            state: pb::SyncState::Prepared as i32,
        }
    }

    fn budget_pb_id(prefix: &str, index: usize) -> pb::OpaqueId {
        let stem = format!("{prefix}-{index}-");
        assert!(stem.len() <= OpaqueId::MAX_LEN);
        pb::OpaqueId {
            value: format!("{stem}{}", "x".repeat(OpaqueId::MAX_LEN - stem.len())).into_bytes(),
        }
    }

    fn budget_namespaced(prefix: &str, index: usize) -> String {
        let stem = format!("{prefix}.{index}.");
        assert!(stem.len() <= MAX_NAMESPACED_IDENTIFIER_LEN);
        format!(
            "{stem}{}",
            "a".repeat(MAX_NAMESPACED_IDENTIFIER_LEN - stem.len())
        )
    }

    fn budget_extensions(prefix: &str) -> Vec<pb::Extension> {
        (0..MAX_PROTOCOL_EXTENSIONS)
            .map(|index| pb::Extension {
                name: budget_namespaced(prefix, index),
                critical: false,
                payload: vec![0x42; MAX_EXTENSION_PAYLOAD_LEN],
            })
            .collect()
    }

    fn budget_correlation(prefix: &str) -> pb::Correlation {
        pb::Correlation {
            correlation_id: Some(budget_pb_id(prefix, 0)),
            causation_id: Some(budget_pb_id(prefix, 1)),
            idempotency_key: Some("i".repeat(MAX_IDEMPOTENCY_KEY_LEN)),
        }
    }

    fn maximum_message_for_decode_budget() -> pb::MessageEnvelope {
        pb::MessageEnvelope {
            message_id: Some(budget_pb_id("message", 0)),
            scope: Some(pb::TenantScope {
                tenant_id: Some(budget_pb_id("tenant", 0)),
                namespace_id: Some(budget_pb_id("namespace", 0)),
            }),
            conversation: Some(pb::ConversationRef {
                conversation_id: Some(budget_pb_id("conversation", 0)),
                kind: pb::ConversationKind::Direct as i32,
            }),
            author: Some(pb::ActorRef {
                actor_id: Some(budget_pb_id("actor", 0)),
                kind: pb::ActorKind::Person as i32,
                on_behalf_of: Some(budget_pb_id("delegator", 0)),
            }),
            author_device: Some(pb::DeviceRef {
                device_id: Some(budget_pb_id("device", 0)),
                identity_id: Some(budget_pb_id("author-identity", 0)),
            }),
            logical_order: u64::MAX,
            content: vec![0x5a; DEFAULT_MAX_PAYLOAD_LEN as usize],
            delivery_policy: pb::DeliveryPolicy::Durable as i32,
            correlation: Some(budget_correlation("message-correlation")),
            extensions: budget_extensions("vendor.grpc_message_budget"),
            origin: Some(pb::OriginRef {
                principal_id: Some(budget_pb_id("principal", 0)),
                endpoint_id: Some(budget_pb_id("endpoint", 0)),
                integration_id: Some(budget_pb_id("origin-integration", 0)),
            }),
            created_at_unix_ms: i64::MIN,
            attachment_ids: (0..MESSAGE_ATTACHMENT_LIMIT)
                .map(|index| budget_pb_id("attachment", index))
                .collect(),
            relations: (0..MESSAGE_RELATION_LIMIT)
                .map(|index| pb::MessageRelation {
                    kind: pb::MessageRelationKind::Reference as i32,
                    target_message_id: Some(budget_pb_id("relation-target", index)),
                })
                .collect(),
            crypto_metadata: Some(pb::MessageCryptoMetadata {
                suite: pb::CryptoSuite::UcrV1 as i32,
                key_id: Some(budget_pb_id("crypto-key", 0)),
                opaque_metadata: vec![0x6b; MESSAGE_CRYPTO_METADATA_LIMIT],
            }),
            delivery_state: pb::DeliveryState::Created as i32,
            external_mappings: (0..EXTERNAL_MESSAGE_MAPPING_LIMIT)
                .map(|index| pb::ExternalMessageMapping {
                    integration_id: Some(budget_pb_id("mapping-integration", index)),
                    external_message_id: vec![0x80; EXTERNAL_MESSAGE_ID_LIMIT],
                })
                .collect(),
            signature: Some(pb::MessageSignature {
                key_id: Some(budget_pb_id("signature-key", 0)),
                algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
                algorithm_version: ALGORITHM_VERSION,
                signature: vec![0x7a; SIGNATURE_LEN],
            }),
            reply_to: None,
        }
    }

    fn maximum_intent_for_decode_budget() -> pb::CommunicationIntent {
        pb::CommunicationIntent {
            intent_id: Some(budget_pb_id("intent", 0)),
            scope: Some(pb::TenantScope {
                tenant_id: Some(budget_pb_id("tenant", 0)),
                namespace_id: Some(budget_pb_id("namespace", 0)),
            }),
            target_identity_id: Some(budget_pb_id("target-identity", 0)),
            payload: vec![0x5a; DEFAULT_MAX_PAYLOAD_LEN as usize],
            constraints: Some(pb::IntentConstraints {
                allowed_transport_capabilities: (0..MAX_INTENT_TRANSPORT_CONSTRAINTS)
                    .map(|index| budget_namespaced("ucr.transport.grpc_budget", index))
                    .collect(),
                forbidden_transport_capabilities: Vec::new(),
                privacy_profile: Some("p".repeat(MAX_INTENT_POLICY_VALUE_LEN)),
                region_constraint: Some("r".repeat(MAX_INTENT_POLICY_VALUE_LEN)),
                max_cost_microunits: Some(u64::MAX),
                priority_class: Some(u32::MAX),
            }),
            correlation: Some(budget_correlation("intent-correlation")),
            extensions: budget_extensions("vendor.grpc_intent_budget"),
        }
    }

    fn maximum_event_for_decode_budget() -> pb::EventEnvelope {
        pb::EventEnvelope {
            event_id: Some(budget_pb_id("event", 0)),
            scope: Some(pb::TenantScope {
                tenant_id: Some(budget_pb_id("tenant", 0)),
                namespace_id: Some(budget_pb_id("namespace", 0)),
            }),
            event_type: budget_namespaced("vendor.grpc_event_budget", 0),
            payload: vec![0x5a; MAX_EVENT_PAYLOAD_LEN],
            logical_order: u64::MAX,
            correlation: Some(budget_correlation("event-correlation")),
            schema_version: Some(pb::ProtocolVersion {
                major: u32::MAX,
                minor: u32::MAX,
            }),
            integrity_metadata: vec![0x6b; MAX_EVENT_INTEGRITY_METADATA_LEN],
            extensions: budget_extensions("vendor.grpc_event_extension_budget"),
            actor: Some(pb::ActorRef {
                actor_id: Some(budget_pb_id("event-actor", 0)),
                kind: pb::ActorKind::System as i32,
                on_behalf_of: Some(budget_pb_id("event-delegator", 0)),
            }),
            source_device: Some(pb::DeviceRef {
                device_id: Some(budget_pb_id("event-device", 0)),
                identity_id: Some(budget_pb_id("event-identity", 0)),
            }),
            wall_time_unix_ms: i64::MIN,
        }
    }

    fn wire_scope() -> pb::TenantScope {
        pb::TenantScope {
            tenant_id: Some(pb_id("tenant-grpc")),
            namespace_id: Some(pb_id("namespace-grpc")),
        }
    }

    fn identity(
        id: &str,
        ownership: pb::IdentityOwnership,
        evidence: pb::IdentityEvidence,
    ) -> pb::IdentityRecord {
        pb::IdentityRecord {
            scope: Some(wire_scope()),
            identity_id: Some(pb_id(id)),
            ownership: ownership as i32,
            evidence: evidence as i32,
            expires_at_unix_ms: None,
        }
    }

    fn binding(identity_id: &str, external_entity_id: Vec<u8>) -> pb::ExternalIdentityBinding {
        pb::ExternalIdentityBinding {
            scope: Some(wire_scope()),
            integration_id: Some(pb_id("integration-grpc")),
            external_namespace: "vendor.example.customer".to_owned(),
            external_entity_id,
            identity_id: Some(pb_id(identity_id)),
        }
    }

    fn conversation(id: &str, kind: pb::ConversationKind) -> pb::ConversationRecord {
        pb::ConversationRecord {
            scope: Some(wire_scope()),
            conversation: Some(pb::ConversationRef {
                conversation_id: Some(pb_id(id)),
                kind: kind as i32,
            }),
            parent_conversation_id: None,
        }
    }

    fn group(id: &str, conversation_id: &str) -> pb::GroupRecord {
        pb::GroupRecord {
            scope: Some(wire_scope()),
            group_id: Some(pb_id(id)),
            conversation: Some(pb::ConversationRef {
                conversation_id: Some(pb_id(conversation_id)),
                kind: pb::ConversationKind::PrivateGroup as i32,
            }),
            ownership: Some(pb::GroupOwnership {
                kind: pb::GroupOwnershipKind::SharedAdmin as i32,
                owner: None,
                expires_at_unix_ms: None,
            }),
            history_policy: Some(pb::GroupHistoryPolicy {
                kind: pb::GroupHistoryPolicyKind::FullHistory as i32,
                last_n_messages: None,
                from_timestamp_unix_ms: None,
                custom_policy: None,
            }),
            delivery_policy: pb::DeliveryPolicy::Durable as i32,
            crypto_state: Some(pb::GroupCryptoState {
                capability_id: None,
                epoch: 0,
                state_ref: None,
            }),
            public_policy: None,
            media_state: pb::GroupMediaState::Idle as i32,
            bridge_mappings: Vec::new(),
            replication_generation: 0,
            revision: 0,
        }
    }

    fn call_session(id: &str, conversation_id: &str) -> pb::CallSession {
        pb::CallSession {
            scope: Some(wire_scope()),
            call_id: Some(pb_id(id)),
            conversation: Some(pb::ConversationRef {
                conversation_id: Some(pb_id(conversation_id)),
                kind: pb::ConversationKind::Direct as i32,
            }),
            initiated_by: Some(pb::PrincipalRef {
                principal_id: Some(pb_id("service-grpc")),
                kind: pb::PrincipalKind::ServiceAccount as i32,
            }),
            participants: vec![
                pb::CallParticipant {
                    principal: Some(pb::PrincipalRef {
                        principal_id: Some(pb_id("service-grpc")),
                        kind: pb::PrincipalKind::ServiceAccount as i32,
                    }),
                    state: pb::CallParticipantState::Accepted as i32,
                    joined_revision: 0,
                    left_revision: None,
                },
                pb::CallParticipant {
                    principal: Some(pb::PrincipalRef {
                        principal_id: Some(pb_id("remote-person")),
                        kind: pb::PrincipalKind::Person as i32,
                    }),
                    state: pb::CallParticipantState::Invited as i32,
                    joined_revision: 0,
                    left_revision: None,
                },
            ],
            signalling_state: pb::CallSignallingState::Inviting as i32,
            reconnecting_participant: None,
            media_negotiation_ref: None,
            media_negotiation_generation: 0,
            replication_generation: 0,
            revision: 0,
            termination_reason: None,
        }
    }

    #[test]
    fn reconnect_owner_round_trips_public_call_wire_shape() {
        let mut wire = call_session("wire-reconnect-call", "wire-reconnect-conversation");
        wire.participants[1].state = pb::CallParticipantState::Accepted as i32;
        wire.signalling_state = pb::CallSignallingState::Reconnecting as i32;
        let reconnecting = wire.participants[1].principal.clone();
        wire.reconnecting_participant = reconnecting.clone();

        let decoded = decode_call_session(wire).expect("decode");
        let canonical = ucr_protocol::canonical_call_session(&decoded).expect("canonical");
        assert_eq!(
            canonical.reconnecting_participant,
            Some(
                decode_principal_ref(reconnecting.clone().expect("principal")).expect("principal")
            )
        );
        let encoded = pb_call_session(&canonical);
        assert_eq!(encoded.reconnecting_participant, reconnecting);
    }

    fn cancel_call_signal(id: &str, call_id: &str) -> pb::CallSignal {
        pb::CallSignal {
            event_id: Some(pb_id(id)),
            scope: Some(wire_scope()),
            call_id: Some(pb_id(call_id)),
            expected_revision: 0,
            kind: Some(pb::call_signal::Kind::Cancel(pb::CallEmptySignal {})),
        }
    }

    fn message(
        id: &str,
        conversation_id: &str,
        content: &[u8],
        external_message_id: Vec<u8>,
    ) -> pb::MessageEnvelope {
        pb::MessageEnvelope {
            message_id: Some(pb_id(id)),
            scope: Some(wire_scope()),
            conversation: Some(pb::ConversationRef {
                conversation_id: Some(pb_id(conversation_id)),
                kind: pb::ConversationKind::Direct as i32,
            }),
            author: Some(pb::ActorRef {
                actor_id: Some(pb_id("actor-grpc")),
                kind: pb::ActorKind::Person as i32,
                on_behalf_of: None,
            }),
            author_device: Some(pb::DeviceRef {
                device_id: Some(pb_id("device-grpc")),
                identity_id: Some(pb_id("identity-grpc-author")),
            }),
            logical_order: 7,
            content: content.to_vec(),
            delivery_policy: pb::DeliveryPolicy::Durable as i32,
            correlation: Some(pb::Correlation {
                correlation_id: Some(pb_id("correlation-message-grpc")),
                causation_id: None,
                idempotency_key: Some(format!("message-key-{id}")),
            }),
            extensions: vec![pb::Extension {
                name: "vendor.example.message".to_owned(),
                critical: false,
                payload: vec![0, 255, 128, 77],
            }],
            origin: Some(pb::OriginRef {
                principal_id: Some(pb_id("service-grpc")),
                endpoint_id: None,
                integration_id: Some(pb_id("integration-grpc")),
            }),
            created_at_unix_ms: 1_700_000_000_123,
            attachment_ids: Vec::new(),
            relations: Vec::new(),
            crypto_metadata: None,
            delivery_state: pb::DeliveryState::Created as i32,
            external_mappings: vec![pb::ExternalMessageMapping {
                integration_id: Some(pb_id("integration-grpc")),
                external_message_id,
            }],
            signature: None,
            reply_to: None,
        }
    }

    fn intent(id: &str, payload: &[u8]) -> pb::CommunicationIntent {
        pb::CommunicationIntent {
            intent_id: Some(pb_id(id)),
            scope: Some(wire_scope()),
            target_identity_id: Some(pb_id("identity-grpc-target")),
            payload: payload.to_vec(),
            constraints: Some(pb::IntentConstraints {
                allowed_transport_capabilities: vec!["ucr.transport.direct".to_owned()],
                forbidden_transport_capabilities: vec!["ucr.transport.relay".to_owned()],
                privacy_profile: Some("ucr.privacy.private".to_owned()),
                region_constraint: Some("ee".to_owned()),
                max_cost_microunits: Some(42),
                priority_class: Some(2),
            }),
            correlation: Some(pb::Correlation {
                correlation_id: Some(pb_id("correlation-intent-grpc")),
                causation_id: Some(pb_id("cause-intent-grpc")),
                idempotency_key: Some(format!("intent-key-{id}")),
            }),
            extensions: vec![pb::Extension {
                name: "vendor.example.intent".to_owned(),
                critical: false,
                payload: vec![0, 255, 128, 73],
            }],
        }
    }

    fn event(id: &str, payload: &[u8]) -> pb::EventEnvelope {
        pb::EventEnvelope {
            event_id: Some(pb_id(id)),
            scope: Some(wire_scope()),
            event_type: "ucr.message.created".to_owned(),
            payload: payload.to_vec(),
            logical_order: 11,
            correlation: Some(pb::Correlation {
                correlation_id: Some(pb_id(&format!("correlation-{id}"))),
                causation_id: None,
                idempotency_key: None,
            }),
            schema_version: Some(pb::ProtocolVersion { major: 1, minor: 0 }),
            integrity_metadata: vec![0x91, 0x92],
            extensions: vec![pb::Extension {
                name: "vendor.example.event".to_owned(),
                critical: false,
                payload: vec![0, 255, 128, 69],
            }],
            actor: Some(pb::ActorRef {
                actor_id: Some(pb_id("actor-event-grpc")),
                kind: pb::ActorKind::System as i32,
                on_behalf_of: Some(pb_id("service-grpc")),
            }),
            source_device: Some(pb::DeviceRef {
                device_id: Some(pb_id("device-event-grpc")),
                identity_id: Some(pb_id("identity-event-grpc")),
            }),
            wall_time_unix_ms: 1_700_000_000_456,
        }
    }

    fn subscription(id: &str, max_attempts: u32) -> pb::EventSubscription {
        pb::EventSubscription {
            subscription_id: Some(pb_id(id)),
            scope: Some(wire_scope()),
            mode: pb::EventSubscriptionMode::DurableStream as i32,
            webhook_uri: None,
            event_types: vec!["ucr.message.created".to_owned()],
            max_in_flight: 1,
            max_attempts,
            start: pb::EventSubscriptionStart::Beginning as i32,
        }
    }

    fn command(id: &str, key: &str, payload: &[u8]) -> pb::CommandEnvelope {
        pb::CommandEnvelope {
            command_id: Some(pb_id(id)),
            scope: Some(pb::TenantScope {
                tenant_id: Some(pb_id("tenant-grpc")),
                namespace_id: Some(pb_id("namespace-grpc")),
            }),
            command_type: "ucr.message.send".to_owned(),
            payload: payload.to_vec(),
            correlation: Some(pb::Correlation {
                correlation_id: Some(pb_id("correlation-grpc")),
                causation_id: None,
                idempotency_key: Some(key.to_owned()),
            }),
            schema_version: Some(pb::ProtocolVersion { major: 1, minor: 0 }),
            extensions: Vec::new(),
        }
    }

    fn seed_with_permissions(
        store: &MemoryLocalStore,
        permissions: &[&str],
    ) -> (ucr_model::ServiceCredentialId, ServiceCredentialSecret) {
        let subject = subject();
        let (record, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&record)
            .expect("persist credential");
        for permission in permissions {
            store
                .grant_permission(&PermissionGrant {
                    grantee: subject.clone(),
                    permission: (*permission).to_owned(),
                    scope: PermissionScope::Exact(scope()),
                })
                .expect("grant permission");
        }
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject,
                max_requests: 64,
                window_ms: 60_000,
            })
            .expect("install quota");
        (record.credential_id, secret)
    }

    fn seed_subject_with_permissions(
        store: &MemoryLocalStore,
        subject: ScopedPrincipal,
        permissions: &[&str],
    ) -> (ucr_model::ServiceCredentialId, ServiceCredentialSecret) {
        let (record, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&record)
            .expect("persist credential");
        for permission in permissions {
            store
                .grant_permission(&PermissionGrant {
                    grantee: subject.clone(),
                    permission: (*permission).to_owned(),
                    scope: PermissionScope::Exact(scope()),
                })
                .expect("grant permission");
        }
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject,
                max_requests: 64,
                window_ms: 60_000,
            })
            .expect("install quota");
        (record.credential_id, secret)
    }

    fn seed(store: &MemoryLocalStore) -> (ucr_model::ServiceCredentialId, ServiceCredentialSecret) {
        seed_with_permissions(store, &[COMMAND_ACCEPT_PERMISSION])
    }

    async fn client_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::integration_service_client::IntegrationServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let address = listener.local_addr().expect("listener address");
        let incoming = TcpListenerStream::new(listener);
        let service = GrpcIntegrationService::new(
            Arc::new(SystemServiceQuotaClock),
            Arc::clone(&store),
            store,
        );
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(integration_service_server(service))
                .serve_with_incoming(incoming)
                .await
        });
        let client = pb::integration_service_client::IntegrationServiceClient::connect(format!(
            "http://{address}"
        ))
        .await
        .expect("connect loopback client")
        .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (client, server)
    }

    async fn group_client_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::group_service_client::GroupServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind Group loopback listener");
        let address = listener.local_addr().expect("Group listener address");
        let incoming = TcpListenerStream::new(listener);
        let service =
            GrpcGroupService::new(Arc::new(SystemServiceQuotaClock), Arc::clone(&store), store);
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(group_service_server(service))
                .serve_with_incoming(incoming)
                .await
        });
        let client =
            pb::group_service_client::GroupServiceClient::connect(format!("http://{address}"))
                .await
                .expect("connect Group loopback client")
                .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (client, server)
    }

    async fn multidevice_clients_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::device_service_client::DeviceServiceClient<tonic::transport::Channel>,
        pb::sync_service_client::SyncServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind multi-device loopback listener");
        let address = listener
            .local_addr()
            .expect("multi-device listener address");
        let incoming = TcpListenerStream::new(listener);
        let device_service = GrpcDeviceService::new(
            Arc::new(SystemServiceQuotaClock),
            Arc::clone(&store),
            Arc::clone(&store),
        );
        let sync_service =
            GrpcSyncService::new(Arc::new(SystemServiceQuotaClock), Arc::clone(&store), store);
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(device_service_server(device_service))
                .add_service(sync_service_server(sync_service))
                .serve_with_incoming(incoming)
                .await
        });
        let endpoint = format!("http://{address}");
        let device_client =
            pb::device_service_client::DeviceServiceClient::connect(endpoint.clone())
                .await
                .expect("connect Device loopback client")
                .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        let sync_client = pb::sync_service_client::SyncServiceClient::connect(endpoint)
            .await
            .expect("connect Sync loopback client")
            .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (device_client, sync_client, server)
    }

    async fn store_forward_client_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::store_forward_service_client::StoreForwardServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind StoreForward loopback listener");
        let address = listener
            .local_addr()
            .expect("StoreForward listener address");
        let incoming = TcpListenerStream::new(listener);
        let service = GrpcStoreForwardService::new(
            Arc::new(SystemServiceQuotaClock),
            Arc::clone(&store),
            store,
        );
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(store_forward_service_server(service))
                .serve_with_incoming(incoming)
                .await
        });
        let client = pb::store_forward_service_client::StoreForwardServiceClient::connect(format!(
            "http://{address}"
        ))
        .await
        .expect("connect StoreForward loopback client")
        .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (client, server)
    }

    async fn call_client_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::call_service_client::CallServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind Call loopback listener");
        let address = listener.local_addr().expect("Call listener address");
        let incoming = TcpListenerStream::new(listener);
        let service =
            GrpcCallService::new(Arc::new(SystemServiceQuotaClock), Arc::clone(&store), store);
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(call_service_server(service))
                .serve_with_incoming(incoming)
                .await
        });
        let client =
            pb::call_service_client::CallServiceClient::connect(format!("http://{address}"))
                .await
                .expect("connect Call loopback client")
                .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (client, server)
    }

    async fn event_client_and_server(
        store: Arc<MemoryLocalStore>,
    ) -> (
        pb::event_service_client::EventServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind Event loopback listener");
        let address = listener.local_addr().expect("Event listener address");
        let incoming = TcpListenerStream::new(listener);
        let service = GrpcEventService::new(
            Arc::new(SystemServiceQuotaClock),
            Arc::new(SystemEventDeliveryClock),
            Arc::clone(&store),
            store,
        );
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(event_service_server(service))
                .serve_with_incoming(incoming)
                .await
        });
        let client =
            pb::event_service_client::EventServiceClient::connect(format!("http://{address}"))
                .await
                .expect("connect Event loopback client")
                .max_decoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE);
        (client, server)
    }

    type TestCallClient = pb::call_service_client::CallServiceClient<tonic::transport::Channel>;

    fn assert_canonical_start_participant_order(started: &pb::CallSession) {
        assert_eq!(started.participants.len(), 2);
        let participant_id = |index: usize| {
            started.participants[index]
                .principal
                .as_ref()
                .and_then(|principal| principal.principal_id.as_ref())
                .map(|id| id.value.as_slice())
        };
        assert_eq!(participant_id(0), Some(b"remote-person".as_slice()));
        assert_eq!(participant_id(1), Some(b"service-grpc".as_slice()));
    }

    async fn start_cancel_get_call(
        client: &mut TestCallClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        call_id: &str,
    ) {
        let mut start = Request::new(pb::CallStartRequest {
            session: Some(call_session(call_id, "call-conversation-grpc")),
        });
        attach_service_credential(&mut start, credential_id, secret);
        let response = client
            .start_call(start)
            .await
            .expect("start call application response")
            .into_inner();
        let started = match response.result.expect("start result") {
            pb::call_start_response::Result::Call(call) => call,
            pb::call_start_response::Result::Error(error) => {
                panic!("start call failed: {}", error.code)
            }
        };
        assert_eq!(
            started.signalling_state,
            pb::CallSignallingState::Inviting as i32
        );
        assert_eq!(started.revision, 0);
        assert_canonical_start_participant_order(&started);

        let cancel = cancel_call_signal("call-cancel-grpc", call_id);
        for expected_duplicate in [false, true] {
            let mut request = Request::new(pb::CallSignalRequest {
                signal: Some(cancel.clone()),
            });
            attach_service_credential(&mut request, credential_id, secret);
            let response = client
                .signal_call(request)
                .await
                .expect("signal application response")
                .into_inner();
            let acknowledgement = match response.result.expect("signal result") {
                pb::call_signal_response::Result::Acknowledgement(value) => value,
                pb::call_signal_response::Result::Error(error) => {
                    panic!(
                        "signal failed duplicate={expected_duplicate}: {}",
                        error.code
                    )
                }
            };
            assert_eq!(
                acknowledgement
                    .acknowledged_id
                    .expect("acknowledged id")
                    .value,
                b"call-cancel-grpc"
            );
        }

        let mut retry_start = Request::new(pb::CallStartRequest {
            session: Some(call_session(call_id, "call-conversation-grpc")),
        });
        attach_service_credential(&mut retry_start, credential_id, secret);
        let response = client
            .start_call(retry_start)
            .await
            .expect("retry StartCall application response")
            .into_inner();
        let accepted_origin = match response.result.expect("retry StartCall result") {
            pb::call_start_response::Result::Call(call) => call,
            pb::call_start_response::Result::Error(error) => {
                panic!(
                    "retry StartCall after lifecycle progress failed: {}",
                    error.code
                )
            }
        };
        assert_eq!(
            accepted_origin.signalling_state,
            pb::CallSignallingState::Inviting as i32
        );
        assert_eq!(accepted_origin.revision, 0);

        let mut lookup = Request::new(pb::CallGetRequest {
            scope: Some(wire_scope()),
            call_id: Some(pb_id(call_id)),
        });
        attach_service_credential(&mut lookup, credential_id, secret);
        let response = client
            .get_call(lookup)
            .await
            .expect("get call response")
            .into_inner();
        let ended = match response.result.expect("get result") {
            pb::call_get_response::Result::Call(call) => call,
            pb::call_get_response::Result::Error(error) => {
                panic!("get call failed: {}", error.code)
            }
        };
        assert_eq!(
            ended.signalling_state,
            pb::CallSignallingState::Terminated as i32
        );
        assert_eq!(
            ended.termination_reason,
            Some(pb::CallTerminationReason::Cancelled as i32)
        );
        assert_eq!(ended.revision, 1);
    }

    async fn assert_call_non_disclosure(
        store: &MemoryLocalStore,
        client: &mut TestCallClient,
        credential_id: &ucr_model::ServiceCredentialId,
        call_id: &str,
    ) {
        let attacker = ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("service-grpc-attacker")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let (attacker_id, attacker_secret) =
            seed_subject_with_permissions(store, attacker, &[CALL_OBSERVE_PERMISSION]);
        let mut attacker_lookup = Request::new(pb::CallGetRequest {
            scope: Some(wire_scope()),
            call_id: Some(pb_id(call_id)),
        });
        attach_service_credential(&mut attacker_lookup, &attacker_id, &attacker_secret);
        let response = client
            .get_call(attacker_lookup)
            .await
            .expect("non-participant response")
            .into_inner();
        let error = match response.result.expect("non-participant result") {
            pb::call_get_response::Result::Error(error) => error,
            pb::call_get_response::Result::Call(_) => {
                panic!("non-participant disclosed call existence")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::NotFound as i32);

        let mut bad_secret = Request::new(pb::CallGetRequest {
            scope: Some(wire_scope()),
            call_id: Some(pb_id(call_id)),
        });
        attach_service_credential(
            &mut bad_secret,
            credential_id,
            &ServiceCredentialSecret::from_bytes([0x44; 32]),
        );
        let response = client
            .get_call(bad_secret)
            .await
            .expect("bad credential response")
            .into_inner();
        let error = match response.result.expect("bad credential result") {
            pb::call_get_response::Result::Error(error) => error,
            pb::call_get_response::Result::Call(_) => panic!("bad credential disclosed call"),
        };
        assert_eq!(error.code, pb::ErrorCode::Unauthenticated as i32);
    }

    type TestGroupClient = pb::group_service_client::GroupServiceClient<tonic::transport::Channel>;

    async fn assert_group_create_requires_conversation_write(
        client: &mut TestGroupClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        conversation: pb::ConversationRecord,
        group: pb::GroupRecord,
    ) {
        let mut request = Request::new(pb::GroupCreateRequest {
            conversation: Some(conversation),
            group: Some(group),
        });
        attach_service_credential(&mut request, credential_id, secret);
        let response = client
            .create_group(request)
            .await
            .expect("Group create application response")
            .into_inner();
        let error = match response.result.expect("Group create result") {
            pb::group_create_response::Result::Error(error) => error,
            pb::group_create_response::Result::Group(_) => {
                panic!("Group creation bypassed conversation.write")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
    }

    async fn create_read_and_list_group(
        client: &mut TestGroupClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        conversation: pb::ConversationRecord,
        group: pb::GroupRecord,
    ) {
        let mut create = Request::new(pb::GroupCreateRequest {
            conversation: Some(conversation),
            group: Some(group),
        });
        attach_service_credential(&mut create, credential_id, secret);
        let response = client
            .create_group(create)
            .await
            .expect("Group create response after permission grant")
            .into_inner();
        let created = match response.result.expect("Group create success result") {
            pb::group_create_response::Result::Group(group) => group,
            pb::group_create_response::Result::Error(error) => {
                panic!("Group create failed after both permissions: {}", error.code)
            }
        };
        assert_eq!(created.revision, 0);
        assert_eq!(created.replication_generation, 0);

        let mut get = Request::new(pb::GroupGetRequest {
            scope: Some(wire_scope()),
            group_id: Some(pb_id("group-grpc")),
        });
        attach_service_credential(&mut get, credential_id, secret);
        let response = client
            .get_group(get)
            .await
            .expect("GetGroup response")
            .into_inner();
        match response.result.expect("GetGroup result") {
            pb::group_get_response::Result::Group(group) => {
                assert_eq!(group.revision, 0);
                assert_eq!(group.group_id.expect("group id").value, b"group-grpc");
            }
            pb::group_get_response::Result::Error(error) => {
                panic!("GetGroup failed: {}", error.code)
            }
        }

        let mut list = Request::new(pb::GroupListMembershipsRequest {
            scope: Some(wire_scope()),
            group_id: Some(pb_id("group-grpc")),
            max_items: 8,
        });
        attach_service_credential(&mut list, credential_id, secret);
        let response = client
            .list_memberships(list)
            .await
            .expect("ListMemberships response")
            .into_inner();
        let memberships = match response.result.expect("ListMemberships result") {
            pb::group_list_memberships_response::Result::Memberships(value) => value.memberships,
            pb::group_list_memberships_response::Result::Error(error) => {
                panic!("ListMemberships failed: {}", error.code)
            }
        };
        assert_eq!(memberships.len(), 1);
        assert_eq!(memberships[0].role, pb::GroupRole::Admin as i32);
        assert_eq!(
            memberships[0]
                .member
                .as_ref()
                .and_then(|member| member.principal_id.as_ref())
                .map(|id| id.value.as_slice()),
            Some(b"service-grpc".as_slice())
        );
    }

    async fn change_and_round_trip_group_message(
        client: &mut TestGroupClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let mut change = Request::new(pb::GroupApplyChangeRequest {
            change: Some(pb::OfflineGroupChange {
                event_id: Some(pb_id("group-change-grpc")),
                scope: Some(wire_scope()),
                group_id: Some(pb_id("group-grpc")),
                expected_revision: 0,
                kind: Some(pb::offline_group_change::Kind::SetDeliveryPolicy(
                    pb::GroupSetDeliveryPolicyChange {
                        policy: pb::DeliveryPolicy::BestEffort as i32,
                    },
                )),
                next_crypto_state: None,
            }),
        });
        attach_service_credential(&mut change, credential_id, secret);
        let response = client
            .apply_change(change)
            .await
            .expect("ApplyChange response")
            .into_inner();
        match response.result.expect("ApplyChange result") {
            pb::group_apply_change_response::Result::Acknowledgement(value) => assert_eq!(
                value.acknowledged_id.expect("change id").value,
                b"group-change-grpc"
            ),
            pb::group_apply_change_response::Result::Error(error) => {
                panic!("ApplyChange failed: {}", error.code)
            }
        }

        let mut group_message = message(
            "group-message-grpc",
            "group-conversation-grpc",
            b"group payload",
            b"group-external".to_vec(),
        );
        group_message
            .conversation
            .as_mut()
            .expect("conversation")
            .kind = pb::ConversationKind::PrivateGroup as i32;
        group_message.delivery_policy = pb::DeliveryPolicy::BestEffort as i32;
        let mut send = Request::new(pb::GroupSendMessageRequest {
            message: Some(group_message),
        });
        attach_service_credential(&mut send, credential_id, secret);
        let response = client
            .send_group_message(send)
            .await
            .expect("SendGroupMessage response")
            .into_inner();
        match response.result.expect("SendGroupMessage result") {
            pb::group_send_message_response::Result::Acknowledgement(value) => assert_eq!(
                value.acknowledged_id.expect("message id").value,
                b"group-message-grpc"
            ),
            pb::group_send_message_response::Result::Error(error) => {
                panic!("SendGroupMessage failed: {}", error.code)
            }
        }

        let mut get_message = Request::new(pb::GroupGetMessageRequest {
            scope: Some(wire_scope()),
            message_id: Some(pb_id("group-message-grpc")),
        });
        attach_service_credential(&mut get_message, credential_id, secret);
        let response = client
            .get_group_message(get_message)
            .await
            .expect("GetGroupMessage response")
            .into_inner();
        match response.result.expect("GetGroupMessage result") {
            pb::group_get_message_response::Result::Message(message) => {
                assert_eq!(message.content, b"group payload");
                assert_eq!(
                    message.delivery_policy,
                    pb::DeliveryPolicy::BestEffort as i32
                );
            }
            pb::group_get_message_response::Result::Error(error) => {
                panic!("GetGroupMessage failed: {}", error.code)
            }
        }
    }

    type TestDeviceClient =
        pb::device_service_client::DeviceServiceClient<tonic::transport::Channel>;
    type TestSyncClient = pb::sync_service_client::SyncServiceClient<tonic::transport::Channel>;

    async fn register_and_read_multidevice(
        devices: &mut TestDeviceClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let mut register = Request::new(pb::DeviceRegisterRequest {
            scope: Some(wire_scope()),
            device: Some(wire_device("device-multi-grpc", "identity-multi-grpc")),
        });
        attach_service_credential(&mut register, credential_id, secret);
        let response = devices
            .register_device(register)
            .await
            .expect("RegisterDevice transport")
            .into_inner();
        let registered = match response.result.expect("RegisterDevice result") {
            pb::device_register_response::Result::Device(device) => device,
            pb::device_register_response::Result::Error(error) => {
                panic!("RegisterDevice failed: {}", error.code)
            }
        };
        assert_eq!(registered.state, pb::DeviceLifecycleState::Active as i32);

        let mut get_device = Request::new(pb::DeviceGetRequest {
            scope: Some(wire_scope()),
            device_id: Some(pb_id("device-multi-grpc")),
        });
        attach_service_credential(&mut get_device, credential_id, secret);
        let response = devices
            .get_device(get_device)
            .await
            .expect("GetDevice transport")
            .into_inner();
        match response.result.expect("GetDevice result") {
            pb::device_get_response::Result::Device(device) => assert_eq!(
                device.identity_id.expect("device identity").value,
                b"identity-multi-grpc"
            ),
            pb::device_get_response::Result::Error(error) => {
                panic!("GetDevice failed: {}", error.code)
            }
        }
    }

    // Public gRPC end-to-end Device→canonical trusted key provisioning/read.
    // The Service Principal credential, quota/audit and exact permissions are
    // reused; neither signing seed nor phone identity appears in these RPCs.
    async fn provision_and_read_trusted_device_key(
        devices: &mut TestDeviceClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let wire_key = pb::PublicKeyDescriptor {
            key_id: Some(pb_id("trusted-device-key-grpc")),
            device_id: Some(pb_id("device-multi-grpc")),
            purpose: pb::KeyPurpose::Signing as i32,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: vec![7; 32],
        };
        for _ in 0..2 {
            // An identical retry cannot create a second trusted-key owner.
            let mut provision = Request::new(pb::DeviceProvisionTrustedSigningKeyRequest {
                scope: Some(wire_scope()),
                signing_key: Some(wire_key.clone()),
            });
            attach_service_credential(&mut provision, credential_id, secret);
            let answer = devices
                .provision_trusted_signing_key(provision)
                .await
                .expect("ProvisionTrustedSigningKey transport")
                .into_inner();
            match answer.result.expect("ProvisionTrustedSigningKey result") {
                pb::device_provision_trusted_signing_key_response::Result::SigningKey(value) => {
                    assert_eq!(value.public_key, vec![7; 32]);
                    assert_eq!(
                        value.device_id.expect("trusted device ID").value,
                        b"device-multi-grpc"
                    );
                }
                pb::device_provision_trusted_signing_key_response::Result::Error(error) => {
                    panic!("canonical trusted key provisioning denied: {}", error.code);
                }
            }
        }
        let mut read = Request::new(pb::DeviceGetActiveTrustedSigningKeyRequest {
            scope: Some(wire_scope()),
            device_id: Some(pb_id("device-multi-grpc")),
        });
        attach_service_credential(&mut read, credential_id, secret);
        let current = devices
            .get_active_trusted_signing_key(read)
            .await
            .expect("GetActiveTrustedSigningKey transport")
            .into_inner();
        match current.result.expect("GetActiveTrustedSigningKey result") {
            pb::device_get_active_trusted_signing_key_response::Result::SigningKey(key) => {
                assert_eq!(
                    key.key_id.expect("key id").value,
                    b"trusted-device-key-grpc"
                );
                assert_eq!(key.public_key, vec![7; 32]);
            }
            pb::device_get_active_trusted_signing_key_response::Result::Error(error) => {
                panic!("canonical active key read denied: {}", error.code)
            }
        }
    }

    async fn create_and_read_sync_session(
        sync: &mut TestSyncClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let mut create_sync = Request::new(pb::SyncCreateRequest {
            session: Some(wire_sync_session("sync-multi-grpc")),
        });
        attach_service_credential(&mut create_sync, credential_id, secret);
        let response = sync
            .create_sync_session(create_sync)
            .await
            .expect("CreateSyncSession transport")
            .into_inner();
        let created = match response.result.expect("CreateSyncSession result") {
            pb::sync_create_response::Result::Session(session) => session,
            pb::sync_create_response::Result::Error(error) => {
                panic!("CreateSyncSession failed: {}", error.code)
            }
        };
        let selection = created.selection.expect("canonical selection");
        assert_eq!(selection.conversation_ids[0].value, b"conversation-a");
        assert_eq!(selection.conversation_ids[1].value, b"conversation-z");
        assert_eq!(created.state, pb::SyncState::Prepared as i32);
    }

    fn assert_sync_create_audit(store: &MemoryLocalStore) {
        let operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_SYNC_CREATE_OPERATION_KIND.to_owned(),
            operation_id: oid("sync-multi-grpc"),
        };
        let records = store
            .service_audit_records_for_operation(&scope(), &operation, 8)
            .expect("Sync create audit");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].permission, SYNC_WRITE_PERMISSION);
        assert_eq!(records[0].outcome, ServiceAuditOutcome::Authorized);
    }

    async fn transition_checkpoint_and_read_sync(
        sync: &mut TestSyncClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let mut transition = Request::new(pb::SyncTransitionRequest {
            scope: Some(wire_scope()),
            session_id: Some(pb_id("sync-multi-grpc")),
            expected_state: pb::SyncState::Prepared as i32,
            next_state: pb::SyncState::Active as i32,
        });
        attach_service_credential(&mut transition, credential_id, secret);
        let response = sync
            .transition_sync(transition)
            .await
            .expect("TransitionSync transport")
            .into_inner();
        match response.result.expect("TransitionSync result") {
            pb::sync_transition_response::Result::Acknowledgement(ack) => assert_eq!(
                ack.acknowledged_id.expect("session id").value,
                b"sync-multi-grpc"
            ),
            pb::sync_transition_response::Result::Error(error) => {
                panic!("TransitionSync failed: {}", error.code)
            }
        }

        let token = vec![0x00, 0xff, 0x10, 0x7f];
        let mut checkpoint = Request::new(pb::SyncRecordCheckpointRequest {
            checkpoint: Some(pb::SyncCheckpoint {
                session_id: Some(pb_id("sync-multi-grpc")),
                scope: Some(wire_scope()),
                generation: 1,
                resume_token: token.clone(),
                applied_items: 3,
            }),
        });
        attach_service_credential(&mut checkpoint, credential_id, secret);
        let response = sync
            .record_sync_checkpoint(checkpoint)
            .await
            .expect("RecordSyncCheckpoint transport")
            .into_inner();
        assert!(matches!(
            response.result.expect("RecordSyncCheckpoint result"),
            pb::sync_record_checkpoint_response::Result::Acknowledgement(_)
        ));

        let mut get_checkpoint = Request::new(pb::SyncGetLatestCheckpointRequest {
            scope: Some(wire_scope()),
            session_id: Some(pb_id("sync-multi-grpc")),
        });
        attach_service_credential(&mut get_checkpoint, credential_id, secret);
        let response = sync
            .get_latest_sync_checkpoint(get_checkpoint)
            .await
            .expect("GetLatestSyncCheckpoint transport")
            .into_inner();
        match response.result.expect("GetLatestSyncCheckpoint result") {
            pb::sync_get_latest_checkpoint_response::Result::Checkpoint(checkpoint) => {
                assert_eq!(checkpoint.generation, 1);
                assert_eq!(checkpoint.resume_token, token);
                assert_eq!(checkpoint.applied_items, 3);
            }
            pb::sync_get_latest_checkpoint_response::Result::Error(error) => {
                panic!("GetLatestSyncCheckpoint failed: {}", error.code)
            }
        }

        let mut get_sync = Request::new(pb::SyncGetRequest {
            scope: Some(wire_scope()),
            session_id: Some(pb_id("sync-multi-grpc")),
        });
        attach_service_credential(&mut get_sync, credential_id, secret);
        let response = sync
            .get_sync_session(get_sync)
            .await
            .expect("GetSyncSession transport")
            .into_inner();
        match response.result.expect("GetSyncSession result") {
            pb::sync_get_response::Result::Session(session) => {
                assert_eq!(session.state, pb::SyncState::Active as i32);
            }
            pb::sync_get_response::Result::Error(error) => {
                panic!("GetSyncSession failed: {}", error.code)
            }
        }
    }

    async fn revoke_and_read_multidevice(
        devices: &mut TestDeviceClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let mut revoke = Request::new(pb::DeviceRevokeRequest {
            scope: Some(wire_scope()),
            device_id: Some(pb_id("device-multi-grpc")),
            expected_identity_id: Some(pb_id("identity-multi-grpc")),
        });
        attach_service_credential(&mut revoke, credential_id, secret);
        let response = devices
            .revoke_device(revoke)
            .await
            .expect("RevokeDevice transport")
            .into_inner();
        assert!(matches!(
            response.result.expect("RevokeDevice result"),
            pb::device_revoke_response::Result::Acknowledgement(_)
        ));

        let mut revoked_lookup = Request::new(pb::DeviceGetRequest {
            scope: Some(wire_scope()),
            device_id: Some(pb_id("device-multi-grpc")),
        });
        attach_service_credential(&mut revoked_lookup, credential_id, secret);
        let response = devices
            .get_device(revoked_lookup)
            .await
            .expect("Get revoked Device transport")
            .into_inner();
        match response.result.expect("Get revoked Device result") {
            pb::device_get_response::Result::Device(device) => {
                assert_eq!(device.state, pb::DeviceLifecycleState::Revoked as i32);
            }
            pb::device_get_response::Result::Error(error) => {
                panic!("Get revoked Device failed: {}", error.code)
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn multidevice_device_lifecycle_and_sync_checkpoint_round_trip_over_public_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let permissions = [
            DEVICE_REGISTER_PERMISSION,
            DEVICE_READ_PERMISSION,
            DEVICE_REVOKE_PERMISSION,
            TRUSTED_SIGNING_KEY_PROVISION_PERMISSION,
            TRUSTED_SIGNING_KEY_READ_PERMISSION,
            SYNC_WRITE_PERMISSION,
            SYNC_READ_PERMISSION,
        ];
        let (credential_id, secret) = seed_with_permissions(&store, &permissions);
        let (mut devices, mut sync, server) =
            multidevice_clients_and_server(Arc::clone(&store)).await;

        register_and_read_multidevice(&mut devices, &credential_id, &secret).await;
        provision_and_read_trusted_device_key(&mut devices, &credential_id, &secret).await;
        create_and_read_sync_session(&mut sync, &credential_id, &secret).await;
        assert_sync_create_audit(&store);
        transition_checkpoint_and_read_sync(&mut sync, &credential_id, &secret).await;
        revoke_and_read_multidevice(&mut devices, &credential_id, &secret).await;
        server.abort();
    }

    type TestStoreForwardClient =
        pb::store_forward_service_client::StoreForwardServiceClient<tonic::transport::Channel>;

    fn seed_store_forward_owners(store: &MemoryLocalStore) {
        store
            .persist_conversation(
                &decode_conversation_record(conversation(
                    "offline-conversation-grpc",
                    pb::ConversationKind::Direct,
                ))
                .expect("decode offline conversation"),
            )
            .expect("persist offline conversation");
        store
            .persist_message(
                &decode_message_envelope(message(
                    "offline-message-grpc",
                    "offline-conversation-grpc",
                    b"offline payload",
                    b"offline-external-message".to_vec(),
                ))
                .expect("decode offline message"),
            )
            .expect("persist offline message");
        store
            .persist_communication_intent(
                &decode_communication_intent(intent("offline-intent-grpc", b"offline intent"))
                    .expect("decode offline intent"),
            )
            .expect("persist offline intent");
    }

    fn wire_store_forward_job(encrypted_envelope: Vec<u8>) -> pb::StoreForwardJob {
        pb::StoreForwardJob {
            store_forward_id: Some(pb_id("store-forward-grpc")),
            scope: Some(wire_scope()),
            intent_id: Some(pb_id("offline-intent-grpc")),
            message_id: Some(pb_id("offline-message-grpc")),
            encrypted_envelope,
            policy: Some(pb::StoreForwardPolicy {
                max_delivery_attempts: 3,
                base_retry_delay_ms: 100,
                max_retry_delay_ms: 1_000,
                lease_duration_ms: 30_000,
                expires_at_unix_ms: Some(1_800_000_000_000),
            }),
            attempts_used: 0,
            next_attempt_at_unix_ms: 1_700_000_001_000,
            last_delivery_id: None,
        }
    }

    async fn enqueue_store_forward_job(
        client: &mut TestStoreForwardClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        job: pb::StoreForwardJob,
    ) {
        let mut request = Request::new(pb::StoreForwardEnqueueRequest { job: Some(job) });
        attach_service_credential(&mut request, credential_id, secret);
        let response = client
            .enqueue(request)
            .await
            .expect("StoreForward enqueue transport")
            .into_inner();
        match response.result.expect("StoreForward enqueue result") {
            pb::store_forward_enqueue_response::Result::Acknowledgement(acknowledgement) => {
                assert_eq!(
                    acknowledgement
                        .acknowledged_id
                        .expect("StoreForward acknowledged id")
                        .value,
                    b"store-forward-grpc"
                );
            }
            pb::store_forward_enqueue_response::Result::Error(error) => {
                panic!("StoreForward enqueue failed: {}", error.code)
            }
        }
    }

    async fn assert_store_forward_read_permission_and_status(
        store: &MemoryLocalStore,
        client: &mut TestStoreForwardClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
    ) {
        let request_body = || pb::StoreForwardGetStatusRequest {
            scope: Some(wire_scope()),
            store_forward_id: Some(pb_id("store-forward-grpc")),
        };
        let mut denied_request = Request::new(request_body());
        attach_service_credential(&mut denied_request, credential_id, secret);
        let denied = client
            .get_status(denied_request)
            .await
            .expect("StoreForward denied status transport")
            .into_inner();
        assert!(matches!(
            denied.result,
            Some(pb::store_forward_get_status_response::Result::Error(error))
                if error.code == pb::ErrorCode::PermissionDenied as i32
        ));

        store
            .grant_permission(&PermissionGrant {
                grantee: subject(),
                permission: STORE_FORWARD_READ_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant StoreForward read");
        let mut status_request = Request::new(request_body());
        attach_service_credential(&mut status_request, credential_id, secret);
        let response = client
            .get_status(status_request)
            .await
            .expect("StoreForward status transport")
            .into_inner();
        let status = match response.result.expect("StoreForward status result") {
            pb::store_forward_get_status_response::Result::Status(status) => status,
            pb::store_forward_get_status_response::Result::Error(error) => {
                panic!("StoreForward status failed: {}", error.code)
            }
        };
        assert_eq!(
            status
                .store_forward_id
                .expect("StoreForward status id")
                .value,
            b"store-forward-grpc"
        );
        assert_eq!(status.attempts_used, 0);
        assert_eq!(status.next_attempt_at_unix_ms, 1_700_000_001_000);
        assert!(status.last_delivery_id.is_none());
        assert_eq!(status.expires_at_unix_ms, Some(1_800_000_000_000));
    }

    fn assert_store_forward_owner_and_audit(store: &MemoryLocalStore, encrypted_envelope: &[u8]) {
        let stored = store
            .store_forward_job(
                &scope(),
                &StoreForwardId::from_opaque(oid("store-forward-grpc")),
            )
            .expect("StoreForward canonical owner read")
            .expect("StoreForward canonical job");
        assert_eq!(stored.encrypted_envelope, encrypted_envelope);

        let enqueue_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_STORE_FORWARD_ENQUEUE_OPERATION_KIND.to_owned(),
            operation_id: oid("store-forward-grpc"),
        };
        let enqueue_audit = store
            .service_audit_records_for_operation(&scope(), &enqueue_operation, 8)
            .expect("StoreForward enqueue audit");
        assert_eq!(enqueue_audit.len(), 1);
        assert_eq!(enqueue_audit[0].permission, STORE_FORWARD_WRITE_PERMISSION);
        assert_eq!(enqueue_audit[0].outcome, ServiceAuditOutcome::Authorized);

        let read_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_STORE_FORWARD_READ_OPERATION_KIND.to_owned(),
            operation_id: oid("store-forward-grpc"),
        };
        let read_audit = store
            .service_audit_records_for_operation(&scope(), &read_operation, 8)
            .expect("StoreForward read audit");
        assert_eq!(read_audit.len(), 2);
        assert!(read_audit.iter().any(|record| {
            record.permission == STORE_FORWARD_READ_PERMISSION
                && record.outcome == ServiceAuditOutcome::PermissionDenied
        }));
        assert!(read_audit.iter().any(|record| {
            record.permission == STORE_FORWARD_READ_PERMISSION
                && record.outcome == ServiceAuditOutcome::Authorized
        }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn store_forward_enqueue_status_permission_and_audit_round_trip_over_public_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) =
            seed_with_permissions(&store, &[STORE_FORWARD_WRITE_PERMISSION]);
        seed_store_forward_owners(&store);
        let (mut client, server) = store_forward_client_and_server(Arc::clone(&store)).await;
        let encrypted_envelope = vec![0x00, 0xff, 0x42, 0x7f];

        enqueue_store_forward_job(
            &mut client,
            &credential_id,
            &secret,
            wire_store_forward_job(encrypted_envelope.clone()),
        )
        .await;
        assert_store_forward_read_permission_and_status(
            &store,
            &mut client,
            &credential_id,
            &secret,
        )
        .await;
        assert_store_forward_owner_and_audit(&store, &encrypted_envelope);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn group_create_compound_permissions_consume_one_request_quota_and_audit_both() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[GROUP_CREATE_PERMISSION, CONVERSATION_WRITE_PERMISSION],
        );
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject(),
                max_requests: 1,
                window_ms: 60_000,
            })
            .expect("restrict create quota to one RPC");
        let (mut client, server) = group_client_and_server(Arc::clone(&store)).await;
        let mut create = Request::new(pb::GroupCreateRequest {
            conversation: Some(conversation(
                "group-quota-conversation-grpc",
                pb::ConversationKind::PrivateGroup,
            )),
            group: Some(group("group-quota-grpc", "group-quota-conversation-grpc")),
        });
        attach_service_credential(&mut create, &credential_id, &secret);
        let response = client
            .create_group(create)
            .await
            .expect("one-quota Group create response")
            .into_inner();
        match response.result.expect("one-quota Group create result") {
            pb::group_create_response::Result::Group(group) => {
                assert_eq!(group.group_id.expect("group id").value, b"group-quota-grpc");
            }
            pb::group_create_response::Result::Error(error) => {
                panic!(
                    "compound Group create consumed quota more than once: {}",
                    error.code
                )
            }
        }

        let operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_GROUP_CREATE_OPERATION_KIND.to_owned(),
            operation_id: oid("group-quota-grpc"),
        };
        let records = store
            .service_audit_records_for_operation(&scope(), &operation, 8)
            .expect("Group create audit records");
        assert_eq!(records.len(), 2);
        let mut permissions = records
            .iter()
            .map(|record| (record.permission.as_str(), record.outcome))
            .collect::<Vec<_>>();
        permissions.sort_unstable_by_key(|(permission, _)| *permission);
        assert_eq!(
            permissions,
            vec![
                (
                    CONVERSATION_WRITE_PERMISSION,
                    ServiceAuditOutcome::Authorized
                ),
                (GROUP_CREATE_PERMISSION, ServiceAuditOutcome::Authorized),
            ]
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn group_create_requires_both_permissions_then_round_trips_over_public_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                GROUP_CREATE_PERMISSION,
                GROUP_READ_PERMISSION,
                GROUP_MANAGE_PERMISSION,
                MESSAGE_WRITE_PERMISSION,
                MESSAGE_READ_PERMISSION,
            ],
        );
        let (mut client, server) = group_client_and_server(Arc::clone(&store)).await;
        let conversation = conversation(
            "group-conversation-grpc",
            pb::ConversationKind::PrivateGroup,
        );
        let group = group("group-grpc", "group-conversation-grpc");

        assert_group_create_requires_conversation_write(
            &mut client,
            &credential_id,
            &secret,
            conversation.clone(),
            group.clone(),
        )
        .await;
        store
            .grant_permission(&PermissionGrant {
                grantee: subject(),
                permission: CONVERSATION_WRITE_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant conversation.write");
        create_read_and_list_group(&mut client, &credential_id, &secret, conversation, group).await;
        change_and_round_trip_group_message(&mut client, &credential_id, &secret).await;
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn call_start_cancel_duplicate_get_and_non_disclosure_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let permissions = [
            CALL_START_PERMISSION,
            CALL_OBSERVE_PERMISSION,
            CALL_SIGNAL_PERMISSION,
        ];
        let (credential_id, secret) = seed_with_permissions(&store, &permissions);
        let conversation = conversation("call-conversation-grpc", pb::ConversationKind::Direct);
        store
            .persist_conversation(
                &decode_conversation_record(conversation).expect("decode conversation"),
            )
            .expect("persist conversation");
        let (mut client, server) = call_client_and_server(Arc::clone(&store)).await;
        let call_id = "call-session-grpc";
        start_cancel_get_call(&mut client, &credential_id, &secret, call_id).await;
        assert_call_non_disclosure(&store, &mut client, &credential_id, call_id).await;
        server.abort();
    }

    #[test]
    fn credential_metadata_is_binary_exact_and_secret_is_sensitive() {
        let credential_id = ucr_model::ServiceCredentialId::from_opaque(
            OpaqueId::new("credential-é").expect("utf8 credential id"),
        );
        let secret = ServiceCredentialSecret::from_bytes([0xa5; 32]);
        let mut request = Request::new(());
        attach_service_credential(&mut request, &credential_id, &secret);

        let id = request
            .metadata()
            .get_bin(SERVICE_CREDENTIAL_ID_METADATA_KEY)
            .expect("credential id metadata");
        assert_eq!(
            id.to_bytes().expect("decode credential id").as_ref(),
            credential_id.as_opaque().as_wire_bytes()
        );
        assert!(id.is_sensitive());

        let secret_value = request
            .metadata()
            .get_bin(SERVICE_CREDENTIAL_SECRET_METADATA_KEY)
            .expect("credential secret metadata");
        assert_eq!(
            secret_value.to_bytes().expect("decode secret").as_ref(),
            secret.as_bytes()
        );
        assert!(secret_value.is_sensitive());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn permission_denial_over_grpc_cannot_bypass_core_or_create_ghost_acceptance() {
        let store = Arc::new(MemoryLocalStore::default());
        let subject = subject();
        let (record, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&record)
            .expect("persist credential");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 16,
                window_ms: 60_000,
            })
            .expect("install quota");
        let credential_id = record.credential_id;
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let wire = command(
            "command-grpc-denied",
            "grpc-denied-key",
            b"permission boundary",
        );

        let mut denied = Request::new(pb::IntegrationCommandRequest {
            command: Some(wire.clone()),
        });
        attach_service_credential(&mut denied, &credential_id, &secret);
        let response = client
            .submit_command(denied)
            .await
            .expect("permission denial is canonical application response")
            .into_inner();
        let error = match response.result.expect("denied response result") {
            pb::integration_command_response::Result::Error(error) => error,
            pb::integration_command_response::Result::Receipt(_) => panic!("permission bypassed"),
        };
        assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);

        store
            .grant_permission(&PermissionGrant {
                grantee: subject,
                permission: COMMAND_ACCEPT_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant command permission");
        let mut retry = Request::new(pb::IntegrationCommandRequest {
            command: Some(wire),
        });
        attach_service_credential(&mut retry, &credential_id, &secret);
        let response = client
            .submit_command(retry)
            .await
            .expect("authorized retry succeeds")
            .into_inner();
        let receipt = match response.result.expect("authorized retry result") {
            pb::integration_command_response::Result::Receipt(receipt) => receipt,
            pb::integration_command_response::Result::Error(error) => {
                panic!("authorized retry failed: {}", error.code)
            }
        };
        assert_eq!(receipt.status, pb::CommandReceiptStatus::Accepted as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn submit_command_round_trips_over_real_grpc_and_deduplicates() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed(&store);
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let wire_command = command("command-grpc", "grpc-key", b"hello over grpc");

        let mut first = Request::new(pb::IntegrationCommandRequest {
            command: Some(wire_command.clone()),
        });
        attach_service_credential(&mut first, &credential_id, &secret);
        let first = client
            .submit_command(first)
            .await
            .expect("gRPC submit succeeds")
            .into_inner();
        let receipt = match first.result.expect("response result") {
            pb::integration_command_response::Result::Receipt(receipt) => receipt,
            pb::integration_command_response::Result::Error(error) => {
                panic!("unexpected canonical error: {}", error.code)
            }
        };
        assert_eq!(receipt.status, pb::CommandReceiptStatus::Accepted as i32);

        let mut duplicate = Request::new(pb::IntegrationCommandRequest {
            command: Some(wire_command),
        });
        attach_service_credential(&mut duplicate, &credential_id, &secret);
        let duplicate = client
            .submit_command(duplicate)
            .await
            .expect("duplicate gRPC submit succeeds")
            .into_inner();
        let receipt = match duplicate.result.expect("duplicate response result") {
            pb::integration_command_response::Result::Receipt(receipt) => receipt,
            pb::integration_command_response::Result::Error(error) => {
                panic!("unexpected duplicate error: {}", error.code)
            }
        };
        assert_eq!(receipt.status, pb::CommandReceiptStatus::Duplicate as i32);
        server.abort();
    }

    #[test]
    fn grpc_decode_budget_contains_maximum_canonical_command_wire_size() {
        use prost::Message as _;
        use ucr_protocol::canonical_command;

        fn opaque_bytes(fill: u8) -> pb::OpaqueId {
            pb::OpaqueId {
                value: vec![fill; OpaqueId::MAX_LEN],
            }
        }

        fn max_namespaced(prefix: &str, suffix: usize) -> String {
            let stem = format!("{prefix}{suffix}-");
            assert!(stem.len() <= MAX_NAMESPACED_IDENTIFIER_LEN);
            format!(
                "{stem}{}",
                "a".repeat(MAX_NAMESPACED_IDENTIFIER_LEN - stem.len())
            )
        }

        let extensions = (0..MAX_PROTOCOL_EXTENSIONS)
            .map(|index| pb::Extension {
                name: max_namespaced("vendor.grpc_budget.", index),
                critical: true,
                payload: vec![0x42; MAX_EXTENSION_PAYLOAD_LEN],
            })
            .collect::<Vec<_>>();
        let wire = pb::CommandEnvelope {
            command_id: Some(opaque_bytes(b'c')),
            scope: Some(pb::TenantScope {
                tenant_id: Some(opaque_bytes(b't')),
                namespace_id: Some(opaque_bytes(b'n')),
            }),
            command_type: max_namespaced("vendor.command.", 0),
            payload: vec![0x5a; MAX_COMMAND_PAYLOAD_LEN],
            correlation: Some(pb::Correlation {
                correlation_id: Some(opaque_bytes(b'r')),
                causation_id: Some(opaque_bytes(b'a')),
                idempotency_key: Some("i".repeat(MAX_IDEMPOTENCY_KEY_LEN)),
            }),
            schema_version: Some(pb::ProtocolVersion {
                major: u32::MAX,
                minor: u32::MAX,
            }),
            extensions,
        };

        let canonical = decode_command(wire.clone()).expect("maximum command remains canonical");
        canonical_command(&canonical).expect("maximum command validates in protocol owner");
        let request = pb::IntegrationCommandRequest {
            command: Some(wire),
        };
        assert!(request.encoded_len() <= GRPC_MAX_DECODING_MESSAGE_SIZE);
    }

    #[test]
    fn grpc_decode_budget_contains_maximum_canonical_message_wire_size() {
        use prost::Message as _;

        let mut request = pb::IntegrationSendMessageRequest {
            message: Some(maximum_message_for_decode_budget()),
        };
        let encoded_len = request.encoded_len();
        let decoded = decode_message_envelope(request.message.take().expect("maximum message"))
            .expect("maximum message decodes");
        validate_message(&decoded).expect("maximum message remains canonical");
        assert!(encoded_len <= GRPC_MAX_DECODING_MESSAGE_SIZE);
    }

    #[test]
    fn grpc_decode_budget_contains_maximum_canonical_intent_wire_size() {
        use prost::Message as _;

        let mut request = pb::IntegrationCreateCommunicationIntentRequest {
            intent: Some(maximum_intent_for_decode_budget()),
        };
        let encoded_len = request.encoded_len();
        let decoded = decode_communication_intent(request.intent.take().expect("maximum intent"))
            .expect("maximum intent decodes");
        validate_communication_intent(&decoded).expect("maximum intent remains canonical");
        assert!(encoded_len <= GRPC_MAX_DECODING_MESSAGE_SIZE);
    }

    #[test]
    fn grpc_decode_budget_contains_maximum_canonical_event_wire_size() {
        use prost::Message as _;

        let mut request = pb::EventPublishRequest {
            event: Some(maximum_event_for_decode_budget()),
        };
        let encoded_len = request.encoded_len();
        let decoded = decode_event_envelope(request.event.take().expect("maximum event"))
            .expect("maximum event decodes");
        validate_event(&decoded).expect("maximum event remains canonical");
        assert!(encoded_len <= GRPC_MAX_DECODING_MESSAGE_SIZE);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grpc_binding_does_not_reintroduce_tonic_four_mib_default() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed(&store);
        let (mut client, server) = client_and_server(store).await;
        let payload = vec![0x5a; 5 * 1024 * 1024];
        let mut request = Request::new(pb::IntegrationCommandRequest {
            command: Some(command(
                "command-grpc-five-mib",
                "grpc-five-mib-key",
                &payload,
            )),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .submit_command(request)
            .await
            .expect("canonical payload above Tonic default must pass")
            .into_inner();
        let receipt = match response.result.expect("large command response") {
            pb::integration_command_response::Result::Receipt(receipt) => receipt,
            pb::integration_command_response::Result::Error(error) => {
                panic!("large canonical command rejected: {}", error.code)
            }
        };
        assert_eq!(receipt.status, pb::CommandReceiptStatus::Accepted as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bad_credentials_and_malformed_body_return_canonical_errors_without_ghost_acceptance() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed(&store);
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;

        let mut wrong_secret = Request::new(pb::IntegrationCommandRequest {
            command: Some(command("command-bad-secret", "bad-secret-key", b"payload")),
        });
        attach_service_credential(
            &mut wrong_secret,
            &credential_id,
            &ServiceCredentialSecret::from_bytes([0x11; 32]),
        );
        let response = client
            .submit_command(wrong_secret)
            .await
            .expect("canonical auth error is an application response")
            .into_inner();
        let error = match response.result.expect("auth error result") {
            pb::integration_command_response::Result::Error(error) => error,
            pb::integration_command_response::Result::Receipt(_) => panic!("bad secret accepted"),
        };
        assert_eq!(error.code, pb::ErrorCode::Unauthenticated as i32);

        let mut retry = Request::new(pb::IntegrationCommandRequest {
            command: Some(command("command-bad-secret", "bad-secret-key", b"payload")),
        });
        attach_service_credential(&mut retry, &credential_id, &secret);
        let retry = client
            .submit_command(retry)
            .await
            .expect("correct retry after bad secret")
            .into_inner();
        let receipt = match retry.result.expect("retry result") {
            pb::integration_command_response::Result::Receipt(receipt) => receipt,
            pb::integration_command_response::Result::Error(error) => {
                panic!("correct retry failed: {}", error.code)
            }
        };
        assert_eq!(receipt.status, pb::CommandReceiptStatus::Accepted as i32);

        let mut malformed = Request::new(pb::IntegrationCommandRequest { command: None });
        attach_service_credential(&mut malformed, &credential_id, &secret);
        let response = client
            .submit_command(malformed)
            .await
            .expect("canonical malformed error is an application response")
            .into_inner();
        let error = match response.result.expect("malformed error result") {
            pb::integration_command_response::Result::Error(error) => error,
            pb::integration_command_response::Result::Receipt(_) => {
                panic!("malformed body accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::InvalidArgument as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identity_create_retry_get_and_semantic_conflict_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let wire = identity(
            "identity-grpc",
            pb::IdentityOwnership::UserManaged,
            pb::IdentityEvidence::SelfAsserted,
        );

        for attempt in 0..2 {
            let mut request = Request::new(pb::IntegrationCreateIdentityRequest {
                identity: Some(wire.clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .create_identity(request)
                .await
                .expect("create/retry is canonical application response")
                .into_inner();
            let created = match response.result.expect("identity result") {
                pb::integration_create_identity_response::Result::Identity(identity) => identity,
                pb::integration_create_identity_response::Result::Error(error) => {
                    panic!("identity attempt {attempt} failed: {}", error.code)
                }
            };
            assert_eq!(created, wire);
        }

        let mut changed = wire.clone();
        changed.ownership = pb::IdentityOwnership::PlatformManaged as i32;
        let mut request = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(changed),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .create_identity(request)
            .await
            .expect("semantic conflict is application response")
            .into_inner();
        let error = match response.result.expect("conflict result") {
            pb::integration_create_identity_response::Result::Error(error) => error,
            pb::integration_create_identity_response::Result::Identity(_) => {
                panic!("identity semantic rewrite was accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::Conflict as i32);

        let mut request = Request::new(pb::IntegrationGetIdentityRequest {
            scope: Some(wire_scope()),
            identity_id: Some(pb_id("identity-grpc")),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .get_identity(request)
            .await
            .expect("authorized get succeeds")
            .into_inner();
        let fetched = match response.result.expect("get result") {
            pb::integration_get_identity_response::Result::Identity(identity) => identity,
            pb::integration_get_identity_response::Result::Error(error) => {
                panic!("get failed: {}", error.code)
            }
        };
        assert_eq!(fetched, wire);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identity_link_retry_resolve_preserves_opaque_external_entity_bytes() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                IDENTITY_CREATE_PERMISSION,
                EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION,
                EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
            ],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let target = identity(
            "identity-grpc-binding",
            pb::IdentityOwnership::Federated,
            pb::IdentityEvidence::ExternalProviderVerified,
        );
        let mut create = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(target),
        });
        attach_service_credential(&mut create, &credential_id, &secret);
        let response = client
            .create_identity(create)
            .await
            .expect("target identity creation")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_create_identity_response::Result::Identity(
                _
            ))
        ));

        let opaque_entity = vec![0x00, 0xff, 0x80, 0x58, 0x01];
        let wire = binding("identity-grpc-binding", opaque_entity.clone());
        for attempt in 0..2 {
            let mut request = Request::new(pb::IntegrationLinkIdentityRequest {
                binding: Some(wire.clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .link_identity(request)
                .await
                .expect("link/retry is application response")
                .into_inner();
            let linked = match response.result.expect("link result") {
                pb::integration_link_identity_response::Result::Binding(binding) => binding,
                pb::integration_link_identity_response::Result::Error(error) => {
                    panic!("link attempt {attempt} failed: {}", error.code)
                }
            };
            assert_eq!(linked.external_entity_id, opaque_entity);
        }

        let mut resolve = Request::new(pb::IntegrationResolveIdentityBindingRequest {
            scope: Some(wire_scope()),
            integration_id: Some(pb_id("integration-grpc")),
            external_namespace: "vendor.example.customer".to_owned(),
            external_entity_id: opaque_entity.clone(),
        });
        attach_service_credential(&mut resolve, &credential_id, &secret);
        let response = client
            .resolve_identity_binding(resolve)
            .await
            .expect("resolve succeeds")
            .into_inner();
        let resolved = match response.result.expect("resolve result") {
            pb::integration_resolve_identity_binding_response::Result::Binding(binding) => binding,
            pb::integration_resolve_identity_binding_response::Result::Error(error) => {
                panic!("resolve failed: {}", error.code)
            }
        };
        assert_eq!(resolved.external_entity_id, opaque_entity);
        assert_eq!(resolved, wire);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identity_permission_denial_and_bad_secret_never_create_ghost_identity() {
        let store = Arc::new(MemoryLocalStore::default());
        let subject = subject();
        let (record, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&record)
            .expect("persist credential");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 64,
                window_ms: 60_000,
            })
            .expect("install quota");
        let credential_id = record.credential_id;
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;

        let denied_id = "identity-grpc-denied";
        let denied_wire = identity(
            denied_id,
            pb::IdentityOwnership::UcrNative,
            pb::IdentityEvidence::Unverified,
        );
        let mut denied = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(denied_wire.clone()),
        });
        attach_service_credential(&mut denied, &credential_id, &secret);
        let response = client
            .create_identity(denied)
            .await
            .expect("permission denial is application response")
            .into_inner();
        let error = match response.result.expect("denied result") {
            pb::integration_create_identity_response::Result::Error(error) => error,
            pb::integration_create_identity_response::Result::Identity(_) => {
                panic!("denial bypassed")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        assert!(
            store
                .identity(&scope(), &IdentityId::from_opaque(oid(denied_id)))
                .expect("read durable owner")
                .is_none()
        );

        store
            .grant_permission(&PermissionGrant {
                grantee: subject,
                permission: IDENTITY_CREATE_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant identity create");

        let bad_secret_id = "identity-grpc-bad-secret";
        let bad_secret_wire = identity(
            bad_secret_id,
            pb::IdentityOwnership::UserManaged,
            pb::IdentityEvidence::SelfAsserted,
        );
        let mut bad_secret = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(bad_secret_wire.clone()),
        });
        attach_service_credential(
            &mut bad_secret,
            &credential_id,
            &ServiceCredentialSecret::from_bytes([0x31; 32]),
        );
        let response = client
            .create_identity(bad_secret)
            .await
            .expect("bad secret is application response")
            .into_inner();
        let error = match response.result.expect("bad-secret result") {
            pb::integration_create_identity_response::Result::Error(error) => error,
            pb::integration_create_identity_response::Result::Identity(_) => {
                panic!("bad secret accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::Unauthenticated as i32);
        assert!(
            store
                .identity(&scope(), &IdentityId::from_opaque(oid(bad_secret_id)))
                .expect("read durable owner")
                .is_none()
        );

        for wire in [denied_wire, bad_secret_wire] {
            let mut retry = Request::new(pb::IntegrationCreateIdentityRequest {
                identity: Some(wire.clone()),
            });
            attach_service_credential(&mut retry, &credential_id, &secret);
            let response = client
                .create_identity(retry)
                .await
                .expect("correct retry succeeds")
                .into_inner();
            assert!(matches!(
                response.result,
                Some(pb::integration_create_identity_response::Result::Identity(identity)) if identity == wire
            ));
        }
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identity_reads_hide_existence_until_authorized_and_authorized_absence_is_not_found() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(&store, &[IDENTITY_CREATE_PERMISSION]);
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let existing_id = "identity-grpc-private";
        let mut create = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(identity(
                existing_id,
                pb::IdentityOwnership::UserManaged,
                pb::IdentityEvidence::ContactVerified,
            )),
        });
        attach_service_credential(&mut create, &credential_id, &secret);
        let response = client
            .create_identity(create)
            .await
            .expect("create existing identity")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_create_identity_response::Result::Identity(
                _
            ))
        ));

        for id in [existing_id, "identity-grpc-missing"] {
            let mut lookup = Request::new(pb::IntegrationGetIdentityRequest {
                scope: Some(wire_scope()),
                identity_id: Some(pb_id(id)),
            });
            attach_service_credential(&mut lookup, &credential_id, &secret);
            let response = client
                .get_identity(lookup)
                .await
                .expect("unauthorized lookup is application response")
                .into_inner();
            let error = match response.result.expect("lookup result") {
                pb::integration_get_identity_response::Result::Error(error) => error,
                pb::integration_get_identity_response::Result::Identity(_) => {
                    panic!("unauthorized lookup disclosed existence")
                }
            };
            assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        }

        store
            .grant_permission(&PermissionGrant {
                grantee: subject(),
                permission: IDENTITY_READ_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant identity read");
        let mut missing = Request::new(pb::IntegrationGetIdentityRequest {
            scope: Some(wire_scope()),
            identity_id: Some(pb_id("identity-grpc-missing")),
        });
        attach_service_credential(&mut missing, &credential_id, &secret);
        let response = client
            .get_identity(missing)
            .await
            .expect("authorized missing lookup is application response")
            .into_inner();
        let error = match response.result.expect("missing result") {
            pb::integration_get_identity_response::Result::Error(error) => error,
            pb::integration_get_identity_response::Result::Identity(_) => {
                panic!("missing identity fabricated")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::NotFound as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_identity_enum_values_are_invalid_argument_without_ghost_and_valid_retry_succeeds()
     {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(&store, &[IDENTITY_CREATE_PERMISSION]);
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let id = "identity-grpc-malformed";

        let mut unspecified = identity(
            id,
            pb::IdentityOwnership::Unspecified,
            pb::IdentityEvidence::SelfAsserted,
        );
        let mut unknown = identity(
            id,
            pb::IdentityOwnership::UserManaged,
            pb::IdentityEvidence::SelfAsserted,
        );
        unknown.evidence = 9_999;
        for malformed in [&mut unspecified, &mut unknown] {
            let mut request = Request::new(pb::IntegrationCreateIdentityRequest {
                identity: Some((*malformed).clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .create_identity(request)
                .await
                .expect("malformed enum is application response")
                .into_inner();
            let error = match response.result.expect("malformed result") {
                pb::integration_create_identity_response::Result::Error(error) => error,
                pb::integration_create_identity_response::Result::Identity(_) => {
                    panic!("malformed identity accepted")
                }
            };
            assert_eq!(error.code, pb::ErrorCode::InvalidArgument as i32);
            assert!(
                store
                    .identity(&scope(), &IdentityId::from_opaque(oid(id)))
                    .expect("read durable owner")
                    .is_none()
            );
        }

        let valid = identity(
            id,
            pb::IdentityOwnership::UserManaged,
            pb::IdentityEvidence::SelfAsserted,
        );
        let mut retry = Request::new(pb::IntegrationCreateIdentityRequest {
            identity: Some(valid.clone()),
        });
        attach_service_credential(&mut retry, &credential_id, &secret);
        let response = client
            .create_identity(retry)
            .await
            .expect("valid retry succeeds")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_create_identity_response::Result::Identity(identity)) if identity == valid
        ));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn conversation_create_retry_get_conflict_and_non_disclosure_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[CONVERSATION_WRITE_PERMISSION, CONVERSATION_READ_PERMISSION],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let created = conversation("conversation-grpc", pb::ConversationKind::Direct);

        for _ in 0..2 {
            let mut request = Request::new(pb::IntegrationCreateConversationRequest {
                conversation: Some(created.clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .create_conversation(request)
                .await
                .expect("conversation create is application response")
                .into_inner();
            assert!(matches!(
                response.result,
                Some(pb::integration_create_conversation_response::Result::Conversation(value))
                    if value == created
            ));
        }

        let mut lookup = Request::new(pb::IntegrationGetConversationRequest {
            scope: Some(wire_scope()),
            conversation_id: Some(pb_id("conversation-grpc")),
        });
        attach_service_credential(&mut lookup, &credential_id, &secret);
        let response = client
            .get_conversation(lookup)
            .await
            .expect("conversation get")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_get_conversation_response::Result::Conversation(value))
                if value == created
        ));

        let changed = conversation("conversation-grpc", pb::ConversationKind::Broadcast);
        let mut conflict = Request::new(pb::IntegrationCreateConversationRequest {
            conversation: Some(changed),
        });
        attach_service_credential(&mut conflict, &credential_id, &secret);
        let response = client
            .create_conversation(conflict)
            .await
            .expect("conversation conflict is application response")
            .into_inner();
        let error = match response.result.expect("conflict result") {
            pb::integration_create_conversation_response::Result::Error(error) => error,
            pb::integration_create_conversation_response::Result::Conversation(_) => {
                panic!("conflicting conversation accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::Conflict as i32);
        server.abort();

        let hidden_store = Arc::new(MemoryLocalStore::default());
        let (hidden_credential, hidden_secret) =
            seed_with_permissions(&hidden_store, &[CONVERSATION_WRITE_PERMISSION]);
        let record = ucr_model::ConversationRecord {
            scope: scope(),
            conversation: ucr_model::ConversationRef {
                conversation_id: ucr_model::ConversationId::from_opaque(oid("conversation-hidden")),
                kind: ucr_model::ConversationKind::Direct,
            },
            parent_conversation_id: None,
        };
        hidden_store
            .persist_conversation(&record)
            .expect("seed hidden conversation");
        let (mut hidden_client, hidden_server) = client_and_server(Arc::clone(&hidden_store)).await;
        for id in ["conversation-hidden", "conversation-absent"] {
            let mut request = Request::new(pb::IntegrationGetConversationRequest {
                scope: Some(wire_scope()),
                conversation_id: Some(pb_id(id)),
            });
            attach_service_credential(&mut request, &hidden_credential, &hidden_secret);
            let response = hidden_client
                .get_conversation(request)
                .await
                .expect("unauthorized lookup is application response")
                .into_inner();
            let error = match response.result.expect("lookup result") {
                pb::integration_get_conversation_response::Result::Error(error) => error,
                pb::integration_get_conversation_response::Result::Conversation(_) => {
                    panic!("unauthorized lookup disclosed existence")
                }
            };
            assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        }
        hidden_server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn message_send_retry_get_preserves_opaque_mapping_and_service_principal_provenance() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                CONVERSATION_WRITE_PERMISSION,
                MESSAGE_WRITE_PERMISSION,
                MESSAGE_READ_PERMISSION,
            ],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;

        let mut create_conversation = Request::new(pb::IntegrationCreateConversationRequest {
            conversation: Some(conversation(
                "conversation-message-grpc",
                pb::ConversationKind::Direct,
            )),
        });
        attach_service_credential(&mut create_conversation, &credential_id, &secret);
        client
            .create_conversation(create_conversation)
            .await
            .expect("create conversation for message");

        let opaque_external = vec![0, 255, 128, 77, 1];
        let sent = message(
            "message-grpc",
            "conversation-message-grpc",
            b"hello over grpc",
            opaque_external.clone(),
        );
        for _ in 0..2 {
            let mut request = Request::new(pb::IntegrationSendMessageRequest {
                message: Some(sent.clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .send_message(request)
                .await
                .expect("message send is application response")
                .into_inner();
            let acknowledgement = match response.result.expect("send result") {
                pb::integration_send_message_response::Result::Acknowledgement(value) => value,
                pb::integration_send_message_response::Result::Error(error) => {
                    panic!("message send failed: {error:?}")
                }
            };
            assert_eq!(acknowledgement.acknowledged_id, Some(pb_id("message-grpc")));
        }

        let mut lookup = Request::new(pb::IntegrationGetMessageRequest {
            scope: Some(wire_scope()),
            message_id: Some(pb_id("message-grpc")),
        });
        attach_service_credential(&mut lookup, &credential_id, &secret);
        let response = client
            .get_message(lookup)
            .await
            .expect("message get")
            .into_inner();
        let persisted = match response.result.expect("message result") {
            pb::integration_get_message_response::Result::Message(value) => value,
            pb::integration_get_message_response::Result::Error(error) => {
                panic!("message lookup failed: {error:?}")
            }
        };
        assert_eq!(persisted.content, b"hello over grpc");
        assert_eq!(
            persisted.external_mappings[0].external_message_id,
            opaque_external
        );
        assert_eq!(
            persisted.origin.expect("origin").principal_id,
            Some(pb_id("service-grpc"))
        );
        assert_eq!(
            persisted.delivery_state,
            pb::DeliveryState::Persisted as i32
        );

        let changed = message(
            "message-grpc",
            "conversation-message-grpc",
            b"different payload",
            vec![9],
        );
        let mut conflict = Request::new(pb::IntegrationSendMessageRequest {
            message: Some(changed),
        });
        attach_service_credential(&mut conflict, &credential_id, &secret);
        let response = client
            .send_message(conflict)
            .await
            .expect("message conflict response")
            .into_inner();
        let error = match response.result.expect("conflict result") {
            pb::integration_send_message_response::Result::Error(error) => error,
            pb::integration_send_message_response::Result::Acknowledgement(_) => {
                panic!("conflicting message accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::Conflict as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn message_provenance_denial_creates_no_ghost_and_valid_retry_succeeds() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[CONVERSATION_WRITE_PERMISSION, MESSAGE_WRITE_PERMISSION],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let mut create_conversation = Request::new(pb::IntegrationCreateConversationRequest {
            conversation: Some(conversation(
                "conversation-provenance-grpc",
                pb::ConversationKind::Direct,
            )),
        });
        attach_service_credential(&mut create_conversation, &credential_id, &secret);
        client
            .create_conversation(create_conversation)
            .await
            .expect("create conversation");

        let mut denied = message(
            "message-provenance-grpc",
            "conversation-provenance-grpc",
            b"provenance",
            vec![1, 2, 3],
        );
        denied.origin.as_mut().expect("origin").principal_id = Some(pb_id("other-service"));
        let mut request = Request::new(pb::IntegrationSendMessageRequest {
            message: Some(denied),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .send_message(request)
            .await
            .expect("provenance denial response")
            .into_inner();
        let error = match response.result.expect("denial result") {
            pb::integration_send_message_response::Result::Error(error) => error,
            pb::integration_send_message_response::Result::Acknowledgement(_) => {
                panic!("provenance mismatch accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        assert!(
            store
                .message(
                    &scope(),
                    &ucr_model::MessageId::from_opaque(oid("message-provenance-grpc"))
                )
                .expect("read message owner")
                .is_none()
        );

        let mut valid = Request::new(pb::IntegrationSendMessageRequest {
            message: Some(message(
                "message-provenance-grpc",
                "conversation-provenance-grpc",
                b"provenance",
                vec![1, 2, 3],
            )),
        });
        attach_service_credential(&mut valid, &credential_id, &secret);
        let response = client
            .send_message(valid)
            .await
            .expect("valid retry")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_send_message_response::Result::Acknowledgement(_))
        ));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn message_reads_hide_existence_until_authorized_and_then_return_not_found() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[CONVERSATION_WRITE_PERMISSION, MESSAGE_WRITE_PERMISSION],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;

        let mut create_conversation = Request::new(pb::IntegrationCreateConversationRequest {
            conversation: Some(conversation(
                "conversation-read-hide-grpc",
                pb::ConversationKind::Direct,
            )),
        });
        attach_service_credential(&mut create_conversation, &credential_id, &secret);
        client
            .create_conversation(create_conversation)
            .await
            .expect("create conversation");
        let mut send = Request::new(pb::IntegrationSendMessageRequest {
            message: Some(message(
                "message-read-hide-grpc",
                "conversation-read-hide-grpc",
                b"hidden",
                vec![7, 8, 9],
            )),
        });
        attach_service_credential(&mut send, &credential_id, &secret);
        client
            .send_message(send)
            .await
            .expect("seed hidden message");

        for id in ["message-read-hide-grpc", "message-read-absent-grpc"] {
            let mut request = Request::new(pb::IntegrationGetMessageRequest {
                scope: Some(wire_scope()),
                message_id: Some(pb_id(id)),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .get_message(request)
                .await
                .expect("unauthorized read is application response")
                .into_inner();
            let error = match response.result.expect("read result") {
                pb::integration_get_message_response::Result::Error(error) => error,
                pb::integration_get_message_response::Result::Message(_) => {
                    panic!("unauthorized message read disclosed existence")
                }
            };
            assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        }

        store
            .grant_permission(&PermissionGrant {
                grantee: subject(),
                permission: MESSAGE_READ_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant message read");
        let mut missing = Request::new(pb::IntegrationGetMessageRequest {
            scope: Some(wire_scope()),
            message_id: Some(pb_id("message-read-absent-grpc")),
        });
        attach_service_credential(&mut missing, &credential_id, &secret);
        let response = client
            .get_message(missing)
            .await
            .expect("authorized missing read")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_get_message_response::Result::Error(error))
                if error.code == pb::ErrorCode::NotFound as i32
        ));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn communication_intent_create_retry_get_and_conflict_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                COMMUNICATION_INTENT_WRITE_PERMISSION,
                COMMUNICATION_INTENT_READ_PERMISSION,
            ],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let created = intent("intent-grpc", &[0, 255, 128, 73, 1]);

        for _ in 0..2 {
            let mut request = Request::new(pb::IntegrationCreateCommunicationIntentRequest {
                intent: Some(created.clone()),
            });
            attach_service_credential(&mut request, &credential_id, &secret);
            let response = client
                .create_communication_intent(request)
                .await
                .expect("intent create")
                .into_inner();
            let acknowledgement = match response.result.expect("intent result") {
                pb::integration_create_communication_intent_response::Result::Acknowledgement(
                    value,
                ) => value,
                pb::integration_create_communication_intent_response::Result::Error(error) => {
                    panic!("intent create failed: {error:?}")
                }
            };
            assert_eq!(acknowledgement.acknowledged_id, Some(pb_id("intent-grpc")));
        }

        let mut lookup = Request::new(pb::IntegrationGetCommunicationIntentRequest {
            scope: Some(wire_scope()),
            intent_id: Some(pb_id("intent-grpc")),
        });
        attach_service_credential(&mut lookup, &credential_id, &secret);
        let response = client
            .get_communication_intent(lookup)
            .await
            .expect("intent get")
            .into_inner();
        let persisted = match response.result.expect("get result") {
            pb::integration_get_communication_intent_response::Result::Intent(value) => value,
            pb::integration_get_communication_intent_response::Result::Error(error) => {
                panic!("intent lookup failed: {error:?}")
            }
        };
        assert_eq!(persisted.payload, vec![0, 255, 128, 73, 1]);
        assert_eq!(persisted.constraints, created.constraints);
        assert_eq!(persisted.correlation, created.correlation);
        assert_eq!(persisted.extensions, created.extensions);

        let mut changed = created.clone();
        changed.payload = b"changed".to_vec();
        let mut conflict = Request::new(pb::IntegrationCreateCommunicationIntentRequest {
            intent: Some(changed),
        });
        attach_service_credential(&mut conflict, &credential_id, &secret);
        let response = client
            .create_communication_intent(conflict)
            .await
            .expect("intent conflict response")
            .into_inner();
        let error = match response.result.expect("conflict result") {
            pb::integration_create_communication_intent_response::Result::Error(error) => error,
            pb::integration_create_communication_intent_response::Result::Acknowledgement(_) => {
                panic!("conflicting intent accepted")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::Conflict as i32);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn communication_intent_reads_hide_existence_until_authorized() {
        let hidden_store = Arc::new(MemoryLocalStore::default());
        let (hidden_credential, hidden_secret) =
            seed_with_permissions(&hidden_store, &[COMMUNICATION_INTENT_WRITE_PERMISSION]);
        let (mut hidden_client, hidden_server) = client_and_server(Arc::clone(&hidden_store)).await;
        let mut create = Request::new(pb::IntegrationCreateCommunicationIntentRequest {
            intent: Some(intent("intent-hidden", b"hidden")),
        });
        attach_service_credential(&mut create, &hidden_credential, &hidden_secret);
        hidden_client
            .create_communication_intent(create)
            .await
            .expect("seed hidden intent");
        for id in ["intent-hidden", "intent-absent"] {
            let mut request = Request::new(pb::IntegrationGetCommunicationIntentRequest {
                scope: Some(wire_scope()),
                intent_id: Some(pb_id(id)),
            });
            attach_service_credential(&mut request, &hidden_credential, &hidden_secret);
            let response = hidden_client
                .get_communication_intent(request)
                .await
                .expect("unauthorized lookup")
                .into_inner();
            let error = match response.result.expect("lookup result") {
                pb::integration_get_communication_intent_response::Result::Error(error) => error,
                pb::integration_get_communication_intent_response::Result::Intent(_) => {
                    panic!("unauthorized intent lookup disclosed existence")
                }
            };
            assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        }
        hidden_server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_message_enum_is_invalid_argument_without_ghost_state() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(&store, &[MESSAGE_WRITE_PERMISSION]);
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;
        let mut malformed = message(
            "message-malformed-grpc",
            "conversation-malformed-message-grpc",
            b"bad enum",
            vec![1],
        );
        malformed.delivery_policy = 9_999;
        let mut request = Request::new(pb::IntegrationSendMessageRequest {
            message: Some(malformed),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .send_message(request)
            .await
            .expect("malformed message response")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_send_message_response::Result::Error(error))
                if error.code == pb::ErrorCode::InvalidArgument as i32
        ));
        assert!(
            store
                .message(
                    &scope(),
                    &ucr_model::MessageId::from_opaque(oid("message-malformed-grpc"))
                )
                .expect("message owner")
                .is_none()
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_remaining_rpc_shapes_are_invalid_argument_without_ghost_state() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                CONVERSATION_WRITE_PERMISSION,
                MESSAGE_WRITE_PERMISSION,
                COMMUNICATION_INTENT_WRITE_PERMISSION,
            ],
        );
        let (mut client, server) = client_and_server(Arc::clone(&store)).await;

        let mut bad_conversation = conversation(
            "conversation-malformed-grpc",
            pb::ConversationKind::Unspecified,
        );
        bad_conversation
            .conversation
            .as_mut()
            .expect("conversation")
            .kind = 9_999;
        let mut request = Request::new(pb::IntegrationCreateConversationRequest {
            conversation: Some(bad_conversation),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .create_conversation(request)
            .await
            .expect("malformed conversation response")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_create_conversation_response::Result::Error(error))
                if error.code == pb::ErrorCode::InvalidArgument as i32
        ));
        assert!(
            store
                .conversation(
                    &scope(),
                    &ucr_model::ConversationId::from_opaque(oid("conversation-malformed-grpc"))
                )
                .expect("conversation owner")
                .is_none()
        );

        let mut malformed_intent = intent("intent-malformed-grpc", b"bad");
        malformed_intent.constraints = None;
        let mut request = Request::new(pb::IntegrationCreateCommunicationIntentRequest {
            intent: Some(malformed_intent),
        });
        attach_service_credential(&mut request, &credential_id, &secret);
        let response = client
            .create_communication_intent(request)
            .await
            .expect("malformed intent response")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::integration_create_communication_intent_response::Result::Error(error))
                if error.code == pb::ErrorCode::InvalidArgument as i32
        ));
        assert!(
            store
                .communication_intent(
                    &scope(),
                    &ucr_model::IntentId::from_opaque(oid("intent-malformed-grpc"))
                )
                .expect("intent owner")
                .is_none()
        );
        server.abort();
    }
    type EventGrpcClient = pb::event_service_client::EventServiceClient<tonic::transport::Channel>;

    async fn grpc_create_event_subscription(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        value: pb::EventSubscription,
    ) {
        let mut request = Request::new(pb::EventCreateSubscriptionRequest {
            subscription: Some(value),
        });
        attach_service_credential(&mut request, credential_id, secret);
        let response = client
            .create_subscription(request)
            .await
            .expect("create Event subscription transport")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::event_create_subscription_response::Result::Subscription(_))
        ));
    }

    async fn grpc_publish_event(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        value: pb::EventEnvelope,
    ) -> pb::EventPublishReceipt {
        let mut request = Request::new(pb::EventPublishRequest { event: Some(value) });
        attach_service_credential(&mut request, credential_id, secret);
        let response = client
            .publish_event(request)
            .await
            .expect("publish Event transport")
            .into_inner();
        match response.result.expect("publish Event result") {
            pb::event_publish_response::Result::Receipt(receipt) => receipt,
            pb::event_publish_response::Result::Error(error) => {
                panic!("unexpected Event publish error: {}", error.code)
            }
        }
    }

    async fn grpc_poll_event_subscription(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        subscription_id: &str,
    ) -> pb::EventPollResponse {
        let mut request = Request::new(pb::EventPollRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id(subscription_id)),
            max_items: 1,
        });
        attach_service_credential(&mut request, credential_id, secret);
        client
            .poll_events(request)
            .await
            .expect("poll Event subscription transport")
            .into_inner()
    }

    fn require_event_batch(response: pb::EventPollResponse) -> pb::EventDeliveryBatch {
        match response.result.expect("Event poll result") {
            pb::event_poll_response::Result::Batch(batch) => batch,
            other => panic!("expected Event batch, got {other:?}"),
        }
    }

    async fn grpc_ack_event_batch(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        subscription_id: &str,
        cursor: pb::EventConsumerCursor,
    ) {
        let mut request = Request::new(pb::EventAcknowledgeRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id(subscription_id)),
            cursor: Some(cursor),
        });
        attach_service_credential(&mut request, credential_id, secret);
        assert!(matches!(
            client
                .acknowledge_events(request)
                .await
                .expect("Event ack transport")
                .into_inner()
                .result,
            Some(pb::event_acknowledge_response::Result::Acknowledgement(_))
        ));
    }

    async fn grpc_reject_event_batch_permanently(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        subscription_id: &str,
        cursor: Option<pb::EventConsumerCursor>,
    ) {
        let mut request = Request::new(pb::EventRejectRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id(subscription_id)),
            cursor,
            failure_kind: pb::EventDeliveryFailureKind::Permanent as i32,
        });
        attach_service_credential(&mut request, credential_id, secret);
        client
            .reject_events(request)
            .await
            .expect("permanent Event reject transport");
    }

    async fn grpc_event_dead_letters(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        subscription_id: &str,
    ) -> pb::EventDeadLetterList {
        let mut request = Request::new(pb::EventListDeadLettersRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id(subscription_id)),
            max_items: 8,
        });
        attach_service_credential(&mut request, credential_id, secret);
        match client
            .list_dead_letters(request)
            .await
            .expect("Event DLQ list transport")
            .into_inner()
            .result
            .expect("Event DLQ list result")
        {
            pb::event_list_dead_letters_response::Result::DeadLetters(list) => list,
            pb::event_list_dead_letters_response::Result::Error(error) => {
                panic!("unexpected Event DLQ list error: {}", error.code)
            }
        }
    }

    async fn grpc_replay_event_subscription(
        client: &mut EventGrpcClient,
        credential_id: &ucr_model::ServiceCredentialId,
        secret: &ServiceCredentialSecret,
        subscription_id: &str,
        replay_id: &str,
    ) {
        let mut request = Request::new(pb::EventReplayRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id(subscription_id)),
            replay_id: Some(pb_id(replay_id)),
        });
        attach_service_credential(&mut request, credential_id, secret);
        client
            .replay_subscription(request)
            .await
            .expect("Event replay transport");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn event_publish_poll_backpressure_ack_and_duplicate_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                EVENT_APPEND_PERMISSION,
                EVENT_SUBSCRIBE_PERMISSION,
                EVENT_CONSUME_PERMISSION,
            ],
        );
        let (mut client, server) = event_client_and_server(store).await;
        grpc_create_event_subscription(
            &mut client,
            &credential_id,
            &secret,
            subscription("subscription-grpc", 3),
        )
        .await;

        let wire_event = event("event-grpc", b"event-payload");
        for expected in [
            pb::EventAppendResult::Appended,
            pb::EventAppendResult::Duplicate,
        ] {
            let receipt =
                grpc_publish_event(&mut client, &credential_id, &secret, wire_event.clone()).await;
            assert_eq!(receipt.result, expected as i32);
        }

        let first_batch = require_event_batch(
            grpc_poll_event_subscription(&mut client, &credential_id, &secret, "subscription-grpc")
                .await,
        );
        assert_eq!(first_batch.events.len(), 1);
        assert_eq!(first_batch.events[0].payload, b"event-payload");
        let first_cursor = first_batch.cursor.clone().expect("first cursor");
        let repeated_batch = require_event_batch(
            grpc_poll_event_subscription(&mut client, &credential_id, &secret, "subscription-grpc")
                .await,
        );
        assert_eq!(repeated_batch.cursor.as_ref(), Some(&first_cursor));
        assert_eq!(repeated_batch.attempt, first_batch.attempt);
        grpc_ack_event_batch(
            &mut client,
            &credential_id,
            &secret,
            "subscription-grpc",
            first_cursor,
        )
        .await;
        assert!(matches!(
            grpc_poll_event_subscription(
                &mut client,
                &credential_id,
                &secret,
                "subscription-grpc",
            )
            .await
            .result,
            Some(pb::event_poll_response::Result::Empty(_))
        ));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn event_permanent_reject_dead_letter_and_replay_round_trip_over_grpc() {
        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                EVENT_APPEND_PERMISSION,
                EVENT_SUBSCRIBE_PERMISSION,
                EVENT_CONSUME_PERMISSION,
                EVENT_REPLAY_PERMISSION,
                EVENT_DEAD_LETTER_READ_PERMISSION,
            ],
        );
        let (mut client, server) = event_client_and_server(store).await;
        grpc_create_event_subscription(
            &mut client,
            &credential_id,
            &secret,
            subscription("subscription-dlq-grpc", 4),
        )
        .await;
        grpc_publish_event(
            &mut client,
            &credential_id,
            &secret,
            event("event-dlq-grpc", b"dlq-payload"),
        )
        .await;
        let batch = require_event_batch(
            grpc_poll_event_subscription(
                &mut client,
                &credential_id,
                &secret,
                "subscription-dlq-grpc",
            )
            .await,
        );
        grpc_reject_event_batch_permanently(
            &mut client,
            &credential_id,
            &secret,
            "subscription-dlq-grpc",
            batch.cursor,
        )
        .await;
        let dead_letters = grpc_event_dead_letters(
            &mut client,
            &credential_id,
            &secret,
            "subscription-dlq-grpc",
        )
        .await;
        assert_eq!(dead_letters.dead_letters.len(), 1);
        assert_eq!(
            dead_letters.dead_letters[0].failure_kind,
            pb::EventDeliveryFailureKind::Permanent as i32
        );
        grpc_replay_event_subscription(
            &mut client,
            &credential_id,
            &secret,
            "subscription-dlq-grpc",
            "replay-dlq-grpc",
        )
        .await;
        let replayed_batch = require_event_batch(
            grpc_poll_event_subscription(
                &mut client,
                &credential_id,
                &secret,
                "subscription-dlq-grpc",
            )
            .await,
        );
        assert_eq!(replayed_batch.events.len(), 1);
        assert_eq!(replayed_batch.events[0].payload, b"dlq-payload");
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn event_permission_denial_hides_subscription_and_large_event_exceeds_tonic_default() {
        let hidden_store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) =
            seed_with_permissions(&hidden_store, &[EVENT_APPEND_PERMISSION]);
        let (mut hidden_client, hidden_server) = event_client_and_server(hidden_store).await;
        let mut hidden = Request::new(pb::EventGetSubscriptionRequest {
            scope: Some(wire_scope()),
            subscription_id: Some(pb_id("hidden-subscription")),
        });
        attach_service_credential(&mut hidden, &credential_id, &secret);
        let hidden = hidden_client
            .get_subscription(hidden)
            .await
            .expect("permission denial remains canonical response")
            .into_inner();
        let error = match hidden.result.expect("hidden result") {
            pb::event_get_subscription_response::Result::Error(error) => error,
            pb::event_get_subscription_response::Result::Subscription(_) => {
                panic!("unauthorized caller disclosed subscription")
            }
        };
        assert_eq!(error.code, pb::ErrorCode::PermissionDenied as i32);
        hidden_server.abort();

        let store = Arc::new(MemoryLocalStore::default());
        let (credential_id, secret) = seed_with_permissions(
            &store,
            &[
                EVENT_APPEND_PERMISSION,
                EVENT_SUBSCRIBE_PERMISSION,
                EVENT_CONSUME_PERMISSION,
            ],
        );
        let (mut client, server) = event_client_and_server(store).await;
        grpc_create_event_subscription(
            &mut client,
            &credential_id,
            &secret,
            subscription("subscription-five-mib", 2),
        )
        .await;
        let large_payload = vec![0x5a; 5 * 1024 * 1024];
        let mut publish = Request::new(pb::EventPublishRequest {
            event: Some(event("event-five-mib", &large_payload)),
        });
        attach_service_credential(&mut publish, &credential_id, &secret);
        let response = client
            .publish_event(publish)
            .await
            .expect("Event above Tonic default must pass")
            .into_inner();
        assert!(matches!(
            response.result,
            Some(pb::event_publish_response::Result::Receipt(_))
        ));
        let batch = require_event_batch(
            grpc_poll_event_subscription(
                &mut client,
                &credential_id,
                &secret,
                "subscription-five-mib",
            )
            .await,
        );
        assert_eq!(batch.events.len(), 1);
        assert_eq!(batch.events[0].payload.len(), large_payload.len());
        assert_eq!(batch.events[0].payload, large_payload);
        server.abort();
    }
}
