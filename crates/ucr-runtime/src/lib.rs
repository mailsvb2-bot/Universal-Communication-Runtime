#![forbid(unsafe_code)]

pub mod bridge_registry;
pub mod bridge_rpc;
pub mod bridge_supervisor;
mod first_party_media;
mod first_party_web;

use std::{
    net::SocketAddr,
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_stream::StreamExt as _;
use tonic::transport::{
    Certificate, Identity, Server, ServerTlsConfig,
    server::{Connected, TcpIncoming},
};
use ucr_api_grpc::{
    GrpcAttachmentService, GrpcCallService, GrpcConferenceService, GrpcDeviceService,
    GrpcEventService, GrpcGroupService, GrpcIntegrationService, GrpcMachineAuthService,
    GrpcOperatorRuntimeService, GrpcRealtimeService, GrpcRecordingService, GrpcRecoveryService,
    GrpcSfuNodeMediaService, GrpcSfuPlacementService, GrpcStoreForwardService, GrpcSyncService,
    GrpcUniversalConferenceService, MachineAuthDiscovery, MachineTokenVerificationKeyProvider,
    OperatorRuntimeHealthSource, OperatorSfuClusterControl, OperatorSfuClusterError,
    OperatorSfuNodeHeartbeat, PlacementAwareSfuNodeRouter, RealtimeSfuMediaRouter,
    RealtimeSfuPlacementLifecycle, RealtimeValidatedMediaObserver, RealtimeWebRtcDependencies,
    RecordingMediaProviderResolver, SfuNodeMediaClientTlsConfig, SfuPlacementRoutingPolicy,
    UniversalConferenceRuntimeCapabilities, attachment_service_server, call_service_server,
    conference_service_server, device_service_server, event_service_server,
    expire_due_recordings_once, group_service_server, integration_service_server,
    machine_auth_service_server, operator_runtime_service_server, pb, realtime_service_server,
    recording_provider_ready_event, recording_service_server, recovery_service_server,
    sfu_node_media_service_server, sfu_placement_service_server, store_forward_service_server,
    sync_service_server, universal_conference_service_server,
};
use ucr_conference::ConferenceRuntimeState;
use ucr_core::{
    DeviceReverificationVerificationError, DeviceReverificationVerifier, DurableStoreError,
    EventWebhookDispatcher, MAX_ACTIVE_RECORDINGS_PER_CALL, MAX_RECORDING_PROVIDER_OPERATION_BATCH,
    MAX_RECORDING_RETENTION_BATCH, RecordingMediaProvider, RecordingProviderCaptureContext,
    RecordingProviderDispatchSweep, RecordingProviderError, RecordingProviderHealth,
    RecordingProviderOperation, RecordingProviderOperationState, RecordingProviderOperationStore,
    RecordingProviderRequest, RecordingStore, RecoveryAuthorityVerificationError,
    RecoveryAuthorityVerifier, StorageHealth, StorageProvider, SystemEventDeliveryClock,
    SystemServiceQuotaClock, WebhookDispatchOutcome,
    dispatch_recording_provider_operations_with_ready_once, generate_opaque_id,
    recover_recording_provider_ready_events_once,
};
use ucr_crypto::{
    MAX_MACHINE_TOKEN_TTL_SECONDS, MachineTokenPolicy, MachineTokenPublicKeySet,
    MachineTokenSigningKey,
};
use ucr_model::{
    DeviceDescriptor, EncryptedGroupMediaFrame, EventEnvelope, EventSubscriptionId,
    IceTransportPolicy, KeyId, NamespaceId, OpaqueId, RecoveryPlan, RecoveryRequest,
    SfuForwardEnvelope, TenantId, TenantScope,
};
use ucr_protocol::{CanonicalError, CanonicalErrorCode};
use ucr_realtime::{JoinTokenIssuer, JoinTokenKey, RealtimeSessionRegistry};
use ucr_secrets::{MAX_SECRET_BYTES, SecretHandle, SecretProvider, SecretPurpose};
use ucr_sfu::{
    SfuClusterDirectory, SfuForwardSink, SfuForwardSinkError, SfuNodeCapacitySnapshot,
    SfuNodeDescriptor, SfuPlacementError, SfuPlacementPolicy, SfuValidatedSourceFrame,
};
use ucr_storage_sqlite::{
    RECORDING_PROVIDER_WORKER_KIND, RECORDING_RETENTION_WORKER_KIND, SqliteLocalStore,
    WEBHOOK_DELIVERY_WORKER_KIND, bridge_ingress_worker_kind,
};
use ucr_webhook::{
    HardenedWebhookSink, NativeTlsWebhookExecutor, SystemWebhookDnsResolver, WebhookSigningSecret,
};
use ucr_webrtc::{
    LIVE_WEBRTC_E2EE_INGRESS_CAPACITY, LIVE_WEBRTC_MAX_SESSIONS, LiveWebRtcProvider,
    TransportIngressAuthority, TurnRestCredentialIssuer, TurnRestSecret, WebRtcE2eeIngressFrame,
    WebRtcProvider, WebRtcProviderError, WebRtcSessionConfigFactory,
};

pub const DEFAULT_RUNTIME_BIND: &str = "127.0.0.1:50051";
pub const DEFAULT_OPERATOR_BIND: &str = "127.0.0.1:50052";
pub const RUNTIME_MODE: &str = "local-daemon";

const WEBHOOK_DISPATCH_TARGET_PAGE: usize = 128;
pub const DEFAULT_WEBHOOK_WORKER_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub const MIN_WEBHOOK_WORKER_POLL_INTERVAL: Duration = Duration::from_millis(100);
pub const MAX_WEBHOOK_WORKER_POLL_INTERVAL: Duration = Duration::from_mins(1);
const WEBHOOK_WORKER_LEASE_DURATION_MS: i64 = 120_000;

pub const DEFAULT_RECORDING_RETENTION_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub const MIN_RECORDING_RETENTION_POLL_INTERVAL: Duration = Duration::from_millis(100);
pub const MAX_RECORDING_RETENTION_POLL_INTERVAL: Duration = Duration::from_mins(1);
const RECORDING_RETENTION_WORKER_LEASE_DURATION_MS: i64 = 120_000;
pub const DEFAULT_RECORDING_PROVIDER_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub const MIN_RECORDING_PROVIDER_POLL_INTERVAL: Duration = Duration::from_millis(100);
pub const MAX_RECORDING_PROVIDER_POLL_INTERVAL: Duration = Duration::from_mins(1);
const RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS: i64 = 120_000;
const DEFAULT_SFU_PLACEMENT_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_REALTIME_CLEANUP_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct WebhookWorkerSweep {
    targets: usize,
    delivered: usize,
    retry_scheduled: usize,
    dead_lettered: usize,
    rejected: usize,
}

#[derive(Clone)]
enum MachineAuthSigningConfig {
    Static {
        signing_key: Arc<MachineTokenSigningKey>,
        verification_keys: Arc<MachineTokenPublicKeySet>,
    },
    Provider {
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
    },
}

impl core::fmt::Debug for MachineAuthSigningConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Static { .. } => formatter
                .debug_struct("MachineAuthSigningConfig")
                .field("mode", &"static")
                .field("material", &"<redacted>")
                .finish_non_exhaustive(),
            Self::Provider { handle, .. } => formatter
                .debug_struct("MachineAuthSigningConfig")
                .field("mode", &"provider")
                .field("handle", handle)
                .field("material", &"<redacted>")
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MachineAuthRuntimeConfig {
    policy: MachineTokenPolicy,
    signing: MachineAuthSigningConfig,
    discovery: MachineAuthDiscovery,
}

impl MachineAuthRuntimeConfig {
    /// Builds the loopback machine-auth daemon configuration from a deployment-owned stable
    /// Ed25519 seed. Public URLs must be HTTPS because external reachability belongs behind a
    /// trusted TLS edge.
    ///
    /// # Errors
    /// Rejects malformed identifiers, non-HTTPS public URLs, empty audience, or invalid TTL.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        signing_key_id: impl Into<String>,
        signing_seed: [u8; 32],
        token_endpoint: impl Into<String>,
        jwks_uri: impl Into<String>,
        max_ttl_seconds: u32,
    ) -> Result<Self, String> {
        let issuer = issuer.into();
        let audience = audience.into();
        let token_endpoint = token_endpoint.into();
        let jwks_uri = jwks_uri.into();
        validate_public_https_url(&issuer, "machine token issuer")?;
        validate_public_https_url(&token_endpoint, "machine token endpoint")?;
        validate_public_https_url(&jwks_uri, "machine token JWKS URI")?;
        if audience.is_empty() || audience.chars().any(char::is_whitespace) {
            return Err(
                "machine token audience must be a non-empty token without whitespace".to_owned(),
            );
        }
        if max_ttl_seconds == 0 || max_ttl_seconds > MAX_MACHINE_TOKEN_TTL_SECONDS {
            return Err(format!(
                "machine token max TTL must be between 1 and {MAX_MACHINE_TOKEN_TTL_SECONDS} seconds"
            ));
        }
        let key_id = KeyId::from_opaque(runtime_opaque(
            &signing_key_id.into(),
            "machine token signing key id",
        )?);
        let signing_key = Arc::new(MachineTokenSigningKey::from_seed(key_id, signing_seed));
        let verification_keys = Arc::new(
            MachineTokenPublicKeySet::new(vec![signing_key.public_key()])
                .map_err(|error| format!("build machine token verification key set: {error:?}"))?,
        );
        Ok(Self {
            policy: MachineTokenPolicy {
                issuer,
                audience,
                max_ttl_seconds,
            },
            signing: MachineAuthSigningConfig::Static {
                signing_key,
                verification_keys,
            },
            discovery: MachineAuthDiscovery {
                token_endpoint,
                jwks_uri,
            },
        })
    }

    /// Builds machine-auth configuration backed by the shared secret provider.
    ///
    /// # Errors
    /// Rejects invalid URLs/policy, a wrong-purpose handle, unavailable provider material, or a
    /// signing seed that is not exactly 32 bytes.
    pub fn with_secret_provider(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
        token_endpoint: impl Into<String>,
        jwks_uri: impl Into<String>,
        max_ttl_seconds: u32,
    ) -> Result<Self, String> {
        if handle.purpose != SecretPurpose::MachineTokenSigning {
            return Err(
                "machine token signing handle must use MachineTokenSigning purpose".to_owned(),
            );
        }
        let active = provider
            .active_secret_set(&handle)
            .map_err(|error| format!("resolve machine token signing secret: {error:?}"))?;
        if active.current.material.as_bytes().len() != 32
            || active
                .previous
                .as_ref()
                .is_some_and(|version| version.material.as_bytes().len() != 32)
        {
            return Err("machine token signing secret must be exactly 32 bytes".to_owned());
        }

        let issuer = issuer.into();
        let audience = audience.into();
        let token_endpoint = token_endpoint.into();
        let jwks_uri = jwks_uri.into();
        validate_public_https_url(&issuer, "machine token issuer")?;
        validate_public_https_url(&token_endpoint, "machine token endpoint")?;
        validate_public_https_url(&jwks_uri, "machine token JWKS URI")?;
        if audience.is_empty() || audience.chars().any(char::is_whitespace) {
            return Err(
                "machine token audience must be a non-empty token without whitespace".to_owned(),
            );
        }
        if max_ttl_seconds == 0 || max_ttl_seconds > MAX_MACHINE_TOKEN_TTL_SECONDS {
            return Err(format!(
                "machine token max TTL must be between 1 and {MAX_MACHINE_TOKEN_TTL_SECONDS} seconds"
            ));
        }

        Ok(Self {
            policy: MachineTokenPolicy {
                issuer,
                audience,
                max_ttl_seconds,
            },
            signing: MachineAuthSigningConfig::Provider { provider, handle },
            discovery: MachineAuthDiscovery {
                token_endpoint,
                jwks_uri,
            },
        })
    }

    /// Adds one deployment-owned previous signing key for a bounded rotation overlap window.
    ///
    /// New tokens continue to be signed only by the active key. The previous private seed is used
    /// only long enough to derive its public verification key and is zeroized by
    /// `MachineTokenSigningKey::from_seed` before this function returns.
    ///
    /// # Errors
    /// Rejects malformed or duplicate key identifiers.
    pub fn with_previous_signing_key(
        mut self,
        previous_key_id: impl Into<String>,
        previous_seed: [u8; 32],
    ) -> Result<Self, String> {
        let previous_key_id = KeyId::from_opaque(runtime_opaque(
            &previous_key_id.into(),
            "previous machine token signing key id",
        )?);
        let previous_key = MachineTokenSigningKey::from_seed(previous_key_id, previous_seed);
        let MachineAuthSigningConfig::Static {
            verification_keys, ..
        } = &mut self.signing
        else {
            return Err(
                "previous machine token key is managed by SecretProvider in provider mode"
                    .to_owned(),
            );
        };
        let mut updated = (**verification_keys).clone();
        updated
            .insert(previous_key.public_key())
            .map_err(|error| format!("add previous machine token verification key: {error:?}"))?;
        *verification_keys = Arc::new(updated);
        Ok(self)
    }
}

#[derive(Clone)]
enum MachineBearerVerificationConfig {
    Static(Arc<MachineTokenPublicKeySet>),
    Provider(Arc<dyn MachineTokenVerificationKeyProvider>),
}

impl core::fmt::Debug for MachineBearerVerificationConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Static(keys) => formatter
                .debug_tuple("Static")
                .field(&keys.keys().len())
                .finish(),
            Self::Provider(_) => formatter
                .debug_tuple("Provider")
                .field(&"<dynamic>")
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MachineBearerRuntimeConfig {
    policy: MachineTokenPolicy,
    verification: MachineBearerVerificationConfig,
}

impl MachineBearerRuntimeConfig {
    /// Builds verifier-only machine Bearer configuration for the public API process.
    ///
    /// This type contains public verification material only. The private signing seed remains
    /// isolated in the machine-auth daemon.
    ///
    /// # Errors
    /// Rejects a non-HTTPS issuer, malformed audience, invalid TTL, or an empty key set.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        max_ttl_seconds: u32,
        verification_keys: MachineTokenPublicKeySet,
    ) -> Result<Self, String> {
        let issuer = issuer.into();
        let audience = audience.into();
        validate_public_https_url(&issuer, "machine token issuer")?;
        if audience.is_empty() || audience.chars().any(char::is_whitespace) {
            return Err(
                "machine token audience must be a non-empty token without whitespace".to_owned(),
            );
        }
        if max_ttl_seconds == 0 || max_ttl_seconds > MAX_MACHINE_TOKEN_TTL_SECONDS {
            return Err(format!(
                "machine token max TTL must be between 1 and {MAX_MACHINE_TOKEN_TTL_SECONDS} seconds"
            ));
        }
        if verification_keys.keys().is_empty() {
            return Err("machine token verification key set must not be empty".to_owned());
        }
        Ok(Self {
            policy: MachineTokenPolicy {
                issuer,
                audience,
                max_ttl_seconds,
            },
            verification: MachineBearerVerificationConfig::Static(Arc::new(verification_keys)),
        })
    }

    /// Builds machine Bearer verification over a dynamically reloaded public-key provider.
    ///
    /// # Errors
    /// Rejects invalid policy or an unavailable/empty provider key set.
    pub fn with_verification_provider(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        max_ttl_seconds: u32,
        provider: Arc<dyn MachineTokenVerificationKeyProvider>,
    ) -> Result<Self, String> {
        let issuer = issuer.into();
        let audience = audience.into();
        validate_public_https_url(&issuer, "machine token issuer")?;
        if audience.is_empty() || audience.chars().any(char::is_whitespace) {
            return Err(
                "machine token audience must be a non-empty token without whitespace".to_owned(),
            );
        }
        if max_ttl_seconds == 0 || max_ttl_seconds > MAX_MACHINE_TOKEN_TTL_SECONDS {
            return Err(format!(
                "machine token max TTL must be between 1 and {MAX_MACHINE_TOKEN_TTL_SECONDS} seconds"
            ));
        }
        let keys = provider
            .current_verification_keys()
            .map_err(|error| format!("resolve machine token verification keys: {error:?}"))?;
        if keys.keys().is_empty() {
            return Err("machine token verification key set must not be empty".to_owned());
        }
        Ok(Self {
            policy: MachineTokenPolicy {
                issuer,
                audience,
                max_ttl_seconds,
            },
            verification: MachineBearerVerificationConfig::Provider(provider),
        })
    }
}

#[derive(Clone)]
pub struct SfuNodeMediaRuntimeConfig {
    bind: SocketAddr,
    provider: Arc<dyn SecretProvider>,
    certificate_handle: SecretHandle,
    private_key_handle: SecretHandle,
    client_ca_pem: Arc<[u8]>,
    previous_client_ca_pem: Option<Arc<[u8]>>,
}

impl core::fmt::Debug for SfuNodeMediaRuntimeConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SfuNodeMediaRuntimeConfig")
            .field("bind", &self.bind)
            .field("certificate_handle", &self.certificate_handle)
            .field("private_key_handle", &self.private_key_handle)
            .field("client_ca", &"<redacted-public-trust-material>")
            .finish_non_exhaustive()
    }
}

impl SfuNodeMediaRuntimeConfig {
    /// Builds the private horizontal-SFU node listener configuration.
    ///
    /// The server identity is resolved through the shared `SecretProvider`. Client trust anchors are
    /// public deployment material but remain bounded and are supplied explicitly so this listener
    /// cannot silently trust the system root store.
    ///
    /// # Errors
    /// Rejects public/unspecified binds, wrong-purpose handles, unavailable secret material, or
    /// empty/oversized client trust anchors.
    pub fn new(
        bind: SocketAddr,
        provider: Arc<dyn SecretProvider>,
        certificate_handle: SecretHandle,
        private_key_handle: SecretHandle,
        client_ca_pem: Vec<u8>,
        previous_client_ca_pem: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        validate_private_sfu_node_bind(bind)?;
        if certificate_handle.purpose != SecretPurpose::TlsCertificate {
            return Err("SFU node certificate handle must use TlsCertificate purpose".to_owned());
        }
        if private_key_handle.purpose != SecretPurpose::TlsPrivateKey {
            return Err("SFU node private key handle must use TlsPrivateKey purpose".to_owned());
        }
        provider
            .active_secret_set(&certificate_handle)
            .map_err(|error| format!("resolve SFU node certificate secret: {error:?}"))?;
        provider
            .active_secret_set(&private_key_handle)
            .map_err(|error| format!("resolve SFU node private-key secret: {error:?}"))?;
        validate_sfu_node_ca(&client_ca_pem)?;
        if let Some(previous) = previous_client_ca_pem.as_deref() {
            validate_sfu_node_ca(previous)?;
        }
        Ok(Self {
            bind,
            provider,
            certificate_handle,
            private_key_handle,
            client_ca_pem: Arc::from(client_ca_pem),
            previous_client_ca_pem: previous_client_ca_pem.map(Arc::from),
        })
    }

    fn tls_server(&self) -> Result<Server, String> {
        // The full workspace also contains dependencies that enable another rustls backend.
        // Select the same provider as the canonical HTTPS edge before Tonic builds TLS state.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certificates = self
            .provider
            .active_secret_set(&self.certificate_handle)
            .map_err(|error| format!("resolve SFU node certificate secret: {error:?}"))?;
        let private_keys = self
            .provider
            .active_secret_set(&self.private_key_handle)
            .map_err(|error| format!("resolve SFU node private-key secret: {error:?}"))?;

        let certificate_versions = std::iter::once(&certificates.current)
            .chain(certificates.previous.iter())
            .collect::<Vec<_>>();
        let private_key_versions = std::iter::once(&private_keys.current)
            .chain(private_keys.previous.iter())
            .collect::<Vec<_>>();
        let mut trust = self.client_ca_pem.as_ref().to_vec();
        if let Some(previous) = &self.previous_client_ca_pem {
            trust.extend_from_slice(b"\n");
            trust.extend_from_slice(previous);
        }

        for certificate in certificate_versions {
            for private_key in &private_key_versions {
                let tls = ServerTlsConfig::new()
                    .identity(Identity::from_pem(
                        certificate.material.as_bytes(),
                        private_key.material.as_bytes(),
                    ))
                    .client_ca_root(Certificate::from_pem(trust.clone()));
                if let Ok(server) = Server::builder().tls_config(tls) {
                    return Ok(server);
                }
            }
        }
        Err("no active SFU node TLS certificate/private-key pair is valid".to_owned())
    }
}

fn validate_sfu_node_ca(value: &[u8]) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SECRET_BYTES {
        Err("SFU node client CA material must be non-empty and bounded".to_owned())
    } else {
        Ok(())
    }
}

fn validate_private_sfu_node_bind(bind: SocketAddr) -> Result<(), String> {
    let private = match bind.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        std::net::IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    };
    if private {
        Ok(())
    } else {
        Err("SFU node media listener must bind loopback or private network address".to_owned())
    }
}

#[derive(Debug, Clone)]
pub struct SfuPlacementMediaRuntimeConfig {
    node_tls: SfuNodeMediaClientTlsConfig,
    policy: SfuPlacementRoutingPolicy,
}

impl SfuPlacementMediaRuntimeConfig {
    #[must_use]
    pub fn new(node_tls: SfuNodeMediaClientTlsConfig, policy: SfuPlacementRoutingPolicy) -> Self {
        Self { node_tls, policy }
    }
}

#[derive(Clone)]
pub struct RealtimeRuntimeConfig {
    join_issuer: Arc<JoinTokenIssuer>,
    webrtc_config: Arc<WebRtcSessionConfigFactory>,
    browser_realtime_gateway: bool,
    sfu_node_media: Option<SfuNodeMediaRuntimeConfig>,
    sfu_placement_lifecycle: bool,
    sfu_placement_media: Option<SfuPlacementMediaRuntimeConfig>,
}

impl core::fmt::Debug for RealtimeRuntimeConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RealtimeRuntimeConfig")
            .field("join_issuer", &"<redacted-provider-aware>")
            .field("webrtc_config", &self.webrtc_config)
            .field("browser_realtime_gateway", &self.browser_realtime_gateway)
            .field("sfu_node_media", &self.sfu_node_media)
            .field("sfu_placement_lifecycle", &self.sfu_placement_lifecycle)
            .field("sfu_placement_media", &self.sfu_placement_media)
            .finish()
    }
}

impl RealtimeRuntimeConfig {
    /// Builds the loopback realtime service configuration. The join base URL must be HTTPS even
    /// though the daemon itself stays loopback-only; a trusted TLS edge terminates public traffic.
    ///
    /// # Errors
    /// Rejects an invalid public join URL.
    pub fn new(join_base_url: impl Into<String>, join_token_key: [u8; 32]) -> Result<Self, String> {
        let join_token_key = JoinTokenKey::from_bytes(join_token_key);
        let join_issuer = JoinTokenIssuer::new(join_token_key, join_base_url)
            .map_err(|error| format!("invalid realtime join configuration: {error:?}"))?;
        Ok(Self {
            join_issuer: Arc::new(join_issuer),
            webrtc_config: Arc::new(WebRtcSessionConfigFactory::default()),
            browser_realtime_gateway: false,
            sfu_node_media: None,
            sfu_placement_lifecycle: false,
            sfu_placement_media: None,
        })
    }

    /// Builds realtime configuration using the shared rotation-safe join-signing provider.
    ///
    /// # Errors
    /// Rejects an invalid join URL, wrong-purpose handle, unavailable provider, or malformed key.
    pub fn with_join_secret_provider(
        join_base_url: impl Into<String>,
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
    ) -> Result<Self, String> {
        let join_issuer = JoinTokenIssuer::with_secret_provider(provider, handle, join_base_url)
            .map_err(|error| format!("invalid realtime join provider configuration: {error:?}"))?;
        Ok(Self {
            join_issuer: Arc::new(join_issuer),
            webrtc_config: Arc::new(WebRtcSessionConfigFactory::default()),
            browser_realtime_gateway: false,
            sfu_node_media: None,
            sfu_placement_lifecycle: false,
            sfu_placement_media: None,
        })
    }

    #[must_use]
    pub fn with_browser_realtime_gateway(mut self, enabled: bool) -> Self {
        self.browser_realtime_gateway = enabled;
        self
    }

    #[must_use]
    pub fn with_sfu_node_media(mut self, config: SfuNodeMediaRuntimeConfig) -> Self {
        self.sfu_node_media = Some(config);
        self
    }

    /// Enables the pre-production Call placement lifecycle gate.
    ///
    /// This does not advertise horizontal SFU capability by itself: media forwarding/failover must
    /// still be proven separately. When enabled, realtime join fails closed until healthy SFU
    /// capacity has been registered through the private operator plane.
    #[must_use]
    pub fn with_sfu_placement_lifecycle(mut self, enabled: bool) -> Self {
        self.sfu_placement_lifecycle = enabled;
        self
    }

    /// Enables placement-aware forwarding of canonically validated realtime media batches.
    ///
    /// This remains pre-production and does not advertise the public horizontal-SFU capability.
    #[must_use]
    pub fn with_sfu_placement_media(mut self, config: SfuPlacementMediaRuntimeConfig) -> Self {
        self.sfu_placement_media = Some(config);
        self
    }

    #[must_use]
    fn universal_conference_capabilities(&self) -> UniversalConferenceRuntimeCapabilities {
        UniversalConferenceRuntimeCapabilities {
            browser_realtime_gateway: self.browser_realtime_gateway,
            production_webrtc: false,
            turn: self.webrtc_config.has_turn(),
            recording: false,
            horizontal_sfu: false,
        }
    }

    /// Adds deployment STUN/TURN configuration for browser/mobile peer connections.
    ///
    /// # Errors
    /// Rejects invalid ICE URLs, TURN without a secret, invalid TTL, or excessive server counts.
    pub fn with_webrtc_ice(
        self,
        stun_urls: Vec<String>,
        turn_urls: Vec<String>,
        turn_rest_secret: Option<[u8; 32]>,
        turn_ttl_seconds: u32,
        relay_only: bool,
    ) -> Result<Self, String> {
        let turn_issuer = turn_rest_secret
            .map(TurnRestSecret::from_bytes)
            .map(TurnRestCredentialIssuer::new);
        self.with_webrtc_ice_issuer(
            stun_urls,
            turn_urls,
            turn_issuer,
            turn_ttl_seconds,
            relay_only,
        )
    }

    /// Adds deployment STUN/TURN configuration using the shared rotation-safe TURN root provider.
    ///
    /// # Errors
    /// Rejects invalid ICE settings, wrong-purpose/unavailable provider state, or malformed material.
    pub fn with_webrtc_ice_secret_provider(
        self,
        stun_urls: Vec<String>,
        turn_urls: Vec<String>,
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
        turn_ttl_seconds: u32,
        relay_only: bool,
    ) -> Result<Self, String> {
        let turn_issuer = TurnRestCredentialIssuer::with_secret_provider(provider, handle)
            .map_err(|error| format!("invalid TURN secret provider configuration: {error:?}"))?;
        self.with_webrtc_ice_issuer(
            stun_urls,
            turn_urls,
            Some(turn_issuer),
            turn_ttl_seconds,
            relay_only,
        )
    }

    fn with_webrtc_ice_issuer(
        mut self,
        stun_urls: Vec<String>,
        turn_urls: Vec<String>,
        turn_issuer: Option<TurnRestCredentialIssuer>,
        turn_ttl_seconds: u32,
        relay_only: bool,
    ) -> Result<Self, String> {
        let ice_transport_policy = if relay_only {
            IceTransportPolicy::RelayOnly
        } else {
            IceTransportPolicy::All
        };
        self.webrtc_config = Arc::new(
            WebRtcSessionConfigFactory::new(
                stun_urls,
                turn_urls,
                turn_issuer,
                turn_ttl_seconds,
                ice_transport_policy,
            )
            .map_err(|error| format!("invalid WebRTC ICE configuration: {error:?}"))?,
        );
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeDiagnostics {
    pub schema_version: u32,
    pub storage_health: StorageHealth,
    pub runtime_mode: &'static str,
    pub bridge_ingress_lease_active: bool,
    pub bridge_ingress_active_leases: usize,
}

impl RuntimeDiagnostics {
    #[must_use]
    pub fn json(&self) -> String {
        format!(
            "{{\"runtime_mode\":\"{}\",\"schema_version\":{},\"storage_health\":\"{}\",\"bridge_ingress_lease_active\":{},\"bridge_ingress_active_leases\":{}}}",
            self.runtime_mode,
            self.schema_version,
            health_label(self.storage_health),
            self.bridge_ingress_lease_active,
            self.bridge_ingress_active_leases
        )
    }

    #[must_use]
    pub fn prometheus(&self) -> String {
        let healthy = u8::from(self.storage_health == StorageHealth::Healthy);
        format!(
            "# TYPE ucr_runtime_up gauge\n\
             ucr_runtime_up 1\n\
             # TYPE ucr_storage_schema_version gauge\n\
             ucr_storage_schema_version {}\n\
             # TYPE ucr_storage_healthy gauge\n\
             ucr_storage_healthy {}\n\
             # TYPE ucr_bridge_ingress_lease_active gauge\n\
             ucr_bridge_ingress_lease_active {}\n\
             # TYPE ucr_bridge_ingress_active_leases gauge\n\
             ucr_bridge_ingress_active_leases {}\n",
            self.schema_version,
            healthy,
            u8::from(self.bridge_ingress_lease_active),
            self.bridge_ingress_active_leases
        )
    }
}

#[derive(Debug)]
struct RecordingProviderRegistrationState {
    holder_id: String,
    provider: Arc<dyn RecordingMediaProvider>,
}

type RecordingProviderRegistry = Arc<Mutex<Option<RecordingProviderRegistrationState>>>;

#[derive(Debug, Clone)]
struct RuntimeRecordingProviderResolver {
    store: Arc<SqliteLocalStore>,
    registry: RecordingProviderRegistry,
}

impl RecordingMediaProviderResolver for RuntimeRecordingProviderResolver {
    fn current_recording_provider(
        &self,
    ) -> Result<Arc<dyn RecordingMediaProvider>, CanonicalError> {
        let (holder_id, provider) = {
            let registry = self
                .registry
                .lock()
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
            let registration = registry
                .as_ref()
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
            (
                registration.holder_id.clone(),
                Arc::clone(&registration.provider),
            )
        };
        let now_unix_ms = runtime_now_unix_ms()
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        let lease = self
            .store
            .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
            .map_err(map_recording_capture_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        if lease.holder_id != holder_id || lease.lease_expires_unix_ms <= now_unix_ms {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        if provider.health() == RecordingProviderHealth::Unavailable {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        Ok(provider)
    }
}

#[derive(Debug)]
struct RecordingProviderRegistration {
    registry: RecordingProviderRegistry,
    holder_id: String,
}

impl Drop for RecordingProviderRegistration {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.registry.lock()
            && slot
                .as_ref()
                .is_some_and(|registration| registration.holder_id == self.holder_id)
        {
            *slot = None;
        }
    }
}

struct RecordingProviderWorkerLeaseGuard {
    store: Arc<SqliteLocalStore>,
    holder_id: String,
    released: bool,
}

impl RecordingProviderWorkerLeaseGuard {
    fn new(store: Arc<SqliteLocalStore>, holder_id: String) -> Self {
        Self {
            store,
            holder_id,
            released: false,
        }
    }

    fn release(&mut self) -> Result<(), String> {
        if self.released {
            return Ok(());
        }
        let released = self
            .store
            .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, &self.holder_id)
            .map_err(|error| format!("release recording provider worker lease: {error:?}"))?;
        if !released {
            return Err("recording provider worker durable lease was lost or expired".to_owned());
        }
        self.released = true;
        Ok(())
    }
}

impl Drop for RecordingProviderWorkerLeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = self
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, &self.holder_id);
        }
    }
}

#[derive(Debug)]
struct RuntimeRecordingMediaObserver {
    store: Arc<SqliteLocalStore>,
    recording_provider: RecordingProviderRegistry,
}

impl RuntimeRecordingMediaObserver {
    fn capture_encrypted_frame(
        &self,
        frame: &EncryptedGroupMediaFrame,
    ) -> Result<(), CanonicalError> {
        let active = self
            .store
            .active_recordings_for_call(
                &frame.header.scope,
                &frame.header.call_id,
                MAX_ACTIVE_RECORDINGS_PER_CALL,
            )
            .map_err(map_recording_capture_store_error)?;
        if active.is_empty() {
            return Ok(());
        }

        let now_unix_ms = runtime_now_unix_ms()
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        let mut capturable = Vec::with_capacity(active.len());
        for recording in active {
            if recording.expires_at_unix_ms <= now_unix_ms {
                continue;
            }
            let start = self
                .store
                .latest_recording_provider_operation(
                    &recording.scope,
                    &recording.recording_id,
                    RecordingProviderOperation::Start,
                    recording.revision,
                )
                .map_err(map_recording_capture_store_error)?
                .filter(|record| {
                    record.request.call_id == recording.call_id
                        && record.request.expires_at_unix_ms == recording.expires_at_unix_ms
                });
            match start {
                Some(record) if record.state == RecordingProviderOperationState::Applied => {
                    capturable.push((recording, record.request.lifecycle_revision));
                }
                Some(record) if record.state == RecordingProviderOperationState::Pending => {
                    return Err(CanonicalError::new(
                        CanonicalErrorCode::TemporarilyUnavailable,
                    ));
                }
                Some(_) | None => {
                    return Err(CanonicalError::new(CanonicalErrorCode::Internal));
                }
            }
        }
        if capturable.is_empty() {
            return Ok(());
        }

        let (holder_id, provider) = {
            let registry = self
                .recording_provider
                .lock()
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
            let registration = registry
                .as_ref()
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
            (
                registration.holder_id.clone(),
                Arc::clone(&registration.provider),
            )
        };

        let lease = self
            .store
            .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
            .map_err(map_recording_capture_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        if lease.holder_id != holder_id || lease.lease_expires_unix_ms <= now_unix_ms {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        if provider.health() == RecordingProviderHealth::Unavailable {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }

        for (recording, provider_start_revision) in capturable {
            let context = RecordingProviderCaptureContext::for_session_with_lifecycle_revision(
                &recording,
                provider_start_revision,
            );
            provider
                .capture_encrypted_frame(&context, frame)
                .map_err(map_recording_capture_provider_error)?;
        }
        Ok(())
    }
}

impl RealtimeValidatedMediaObserver for RuntimeRecordingMediaObserver {
    fn observe_validated_media(
        &self,
        frame: &SfuValidatedSourceFrame,
    ) -> Result<(), CanonicalError> {
        self.capture_encrypted_frame(&frame.envelope().frame)
    }
}

const fn map_recording_capture_store_error(error: DurableStoreError) -> CanonicalError {
    CanonicalError::new(match error {
        DurableStoreError::InvalidRecord => CanonicalErrorCode::InvalidArgument,
        DurableStoreError::Conflict => CanonicalErrorCode::Conflict,
        DurableStoreError::Full => CanonicalErrorCode::ResourceExhausted,
        DurableStoreError::Unavailable => CanonicalErrorCode::TemporarilyUnavailable,
        DurableStoreError::PermissionDenied => CanonicalErrorCode::PermissionDenied,
        DurableStoreError::Corrupt
        | DurableStoreError::UnsupportedSchemaVersion
        | DurableStoreError::ForeignStore
        | DurableStoreError::Internal => CanonicalErrorCode::Internal,
    })
}

const fn map_recording_capture_provider_error(error: RecordingProviderError) -> CanonicalError {
    CanonicalError::new(match error {
        RecordingProviderError::Conflict => CanonicalErrorCode::Conflict,
        RecordingProviderError::CapacityExceeded => CanonicalErrorCode::ResourceExhausted,
        RecordingProviderError::TemporarilyUnavailable => {
            CanonicalErrorCode::TemporarilyUnavailable
        }
        RecordingProviderError::PolicyDenied => CanonicalErrorCode::PolicyDenied,
        RecordingProviderError::Internal => CanonicalErrorCode::Internal,
    })
}

#[derive(Debug)]
pub struct ProductionRuntime {
    store: Arc<SqliteLocalStore>,
    recording_provider: RecordingProviderRegistry,
}

struct PreparedRealtimeRuntime {
    clock: Arc<SystemServiceQuotaClock>,
    event_clock: Arc<SystemEventDeliveryClock>,
    store: Arc<SqliteLocalStore>,
    authorization: Arc<SqliteLocalStore>,
    conference_state: Arc<ConferenceRuntimeState>,
    runtime_capabilities: UniversalConferenceRuntimeCapabilities,
    sfu_node_media_config: Option<SfuNodeMediaRuntimeConfig>,
    sfu_placement_service: GrpcSfuPlacementService<SystemServiceQuotaClock>,
    realtime_service:
        GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    sfu_expiry_task: Option<tokio::task::JoinHandle<()>>,
    cleanup_task: tokio::task::JoinHandle<()>,
    bridge_task: tokio::task::JoinHandle<()>,
    sfu_node_media_service: Option<GrpcSfuNodeMediaService<SqliteLocalStore, SqliteLocalStore>>,
    operator_health: Arc<ProductionOperatorHealthSource>,
    join_issuer: Arc<JoinTokenIssuer>,
}

#[derive(Debug)]
struct RealtimeOperatorHealth {
    registry: Arc<RealtimeSessionRegistry>,
    live_provider: Arc<LiveWebRtcProvider>,
    turn_configured: bool,
}

#[derive(Debug)]
struct ProductionOperatorHealthSource {
    store: Arc<SqliteLocalStore>,
    realtime: Option<RealtimeOperatorHealth>,
    sfu_cluster: Option<Arc<Mutex<SfuClusterDirectory>>>,
    recording_provider: RecordingProviderRegistry,
}

impl ProductionOperatorHealthSource {
    fn basic(store: Arc<SqliteLocalStore>, recording_provider: RecordingProviderRegistry) -> Self {
        Self {
            store,
            realtime: None,
            sfu_cluster: None,
            recording_provider,
        }
    }

    fn realtime(
        store: Arc<SqliteLocalStore>,
        registry: Arc<RealtimeSessionRegistry>,
        live_provider: Arc<LiveWebRtcProvider>,
        turn_configured: bool,
        sfu_cluster: Arc<Mutex<SfuClusterDirectory>>,
        recording_provider: RecordingProviderRegistry,
    ) -> Self {
        Self {
            store,
            realtime: Some(RealtimeOperatorHealth {
                registry,
                live_provider,
                turn_configured,
            }),
            sfu_cluster: Some(sfu_cluster),
            recording_provider,
        }
    }
}

impl OperatorRuntimeHealthSource for ProductionOperatorHealthSource {
    fn snapshot(&self) -> pb::OperatorRuntimeHealthResponse {
        let realtime = operator_realtime_health(self.realtime.as_ref());
        pb::OperatorRuntimeHealthResponse {
            api: Some(operator_component(
                pb::OperatorComponentStatus::Healthy,
                "private loopback operator API is serving",
            )),
            sfu: Some(realtime.sfu),
            turn: Some(realtime.turn),
            storage: Some(operator_storage_health(self.store.as_ref())),
            webhook_worker: Some(operator_webhook_worker_health(self.store.as_ref())),
            recorder: Some(operator_recording_provider_health(
                self.store.as_ref(),
                &self.recording_provider,
            )),
            capacity: Some(realtime.capacity),
        }
    }
}

impl OperatorSfuClusterControl for ProductionOperatorHealthSource {
    fn heartbeat_sfu_node(
        &self,
        heartbeat: OperatorSfuNodeHeartbeat,
    ) -> Result<SfuNodeCapacitySnapshot, OperatorSfuClusterError> {
        let cluster = self
            .sfu_cluster
            .as_ref()
            .ok_or(OperatorSfuClusterError::NotConfigured)?;
        let now_unix_ms =
            runtime_now_unix_ms().map_err(|_| OperatorSfuClusterError::Unavailable)?;
        let lease_expires_at_unix_ms = now_unix_ms
            .checked_add(i64::from(heartbeat.lease_ttl_ms))
            .ok_or(OperatorSfuClusterError::InvalidNode)?;
        let endpoint = heartbeat.endpoint;
        let node = SfuNodeDescriptor {
            node_id: heartbeat.node_id,
            region: heartbeat.region,
            state: heartbeat.state,
            active_sessions: heartbeat.active_sessions,
            max_sessions: heartbeat.max_sessions,
            lease_expires_at_unix_ms,
        };
        let mut directory = cluster
            .lock()
            .map_err(|_| OperatorSfuClusterError::Unavailable)?;
        directory.prune_expired_nodes(now_unix_ms);
        directory
            .upsert_node_with_endpoint(node.clone(), endpoint)
            .map_err(map_sfu_cluster_error)?;
        directory
            .node_with_capacity(&node.node_id)
            .ok_or(OperatorSfuClusterError::InvalidNode)
    }

    fn drain_sfu_node(
        &self,
        node_id: &OpaqueId,
    ) -> Result<SfuNodeCapacitySnapshot, OperatorSfuClusterError> {
        let cluster = self
            .sfu_cluster
            .as_ref()
            .ok_or(OperatorSfuClusterError::NotConfigured)?;
        let now_unix_ms =
            runtime_now_unix_ms().map_err(|_| OperatorSfuClusterError::Unavailable)?;
        let mut directory = cluster
            .lock()
            .map_err(|_| OperatorSfuClusterError::Unavailable)?;
        directory.prune_expired_nodes(now_unix_ms);
        directory
            .mark_draining(node_id)
            .map_err(map_sfu_cluster_error)?;
        directory
            .node_with_capacity(node_id)
            .ok_or(OperatorSfuClusterError::InvalidNode)
    }

    fn list_sfu_nodes(&self) -> Result<Vec<SfuNodeCapacitySnapshot>, OperatorSfuClusterError> {
        let cluster = self
            .sfu_cluster
            .as_ref()
            .ok_or(OperatorSfuClusterError::NotConfigured)?;
        let now_unix_ms =
            runtime_now_unix_ms().map_err(|_| OperatorSfuClusterError::Unavailable)?;
        let mut directory = cluster
            .lock()
            .map_err(|_| OperatorSfuClusterError::Unavailable)?;
        directory.prune_expired_nodes(now_unix_ms);
        Ok(directory.nodes_with_capacity())
    }
}

const fn map_sfu_cluster_error(error: SfuPlacementError) -> OperatorSfuClusterError {
    match error {
        SfuPlacementError::InvalidNode | SfuPlacementError::InvalidEndpoint => {
            OperatorSfuClusterError::InvalidNode
        }
        SfuPlacementError::EndpointUnavailable | SfuPlacementError::NoHealthyCapacity => {
            OperatorSfuClusterError::Unavailable
        }
    }
}

#[derive(Debug)]
struct OperatorRealtimeHealthSnapshot {
    sfu: pb::OperatorComponentHealth,
    turn: pb::OperatorComponentHealth,
    capacity: pb::OperatorCapacityStatus,
}

fn operator_webhook_worker_health(store: &SqliteLocalStore) -> pb::OperatorComponentHealth {
    let Ok(now_unix_ms) = runtime_now_unix_ms() else {
        return operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "webhook delivery worker health clock is unavailable",
        );
    };
    operator_webhook_worker_health_at(store, now_unix_ms)
}

fn operator_webhook_worker_health_at(
    store: &SqliteLocalStore,
    now_unix_ms: i64,
) -> pb::OperatorComponentHealth {
    match store.runtime_worker_lease(WEBHOOK_DELIVERY_WORKER_KIND) {
        Ok(Some(lease)) if lease.lease_expires_unix_ms > now_unix_ms => operator_component(
            pb::OperatorComponentStatus::Healthy,
            "webhook delivery worker durable lease is active",
        ),
        Ok(Some(_)) => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "webhook delivery worker durable lease has expired",
        ),
        Ok(None) => operator_component(
            pb::OperatorComponentStatus::NotConfigured,
            "webhook delivery worker has no durable lease",
        ),
        Err(_) => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "webhook delivery worker lease health check failed",
        ),
    }
}

fn operator_recording_provider_health(
    store: &SqliteLocalStore,
    registry: &RecordingProviderRegistry,
) -> pb::OperatorComponentHealth {
    let Ok(now_unix_ms) = runtime_now_unix_ms() else {
        return operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "recording provider health clock is unavailable",
        );
    };
    operator_recording_provider_health_at(store, registry, now_unix_ms)
}

fn operator_recording_provider_health_at(
    store: &SqliteLocalStore,
    registry: &RecordingProviderRegistry,
    now_unix_ms: i64,
) -> pb::OperatorComponentHealth {
    let Ok(registration) = registry.lock() else {
        return operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "recording provider health registry is unavailable",
        );
    };
    let Some(registration) = registration.as_ref() else {
        return operator_component(
            pb::OperatorComponentStatus::NotConfigured,
            "recording provider is not configured",
        );
    };
    let lease = match store.runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND) {
        Ok(Some(lease))
            if lease.holder_id == registration.holder_id
                && lease.lease_expires_unix_ms > now_unix_ms =>
        {
            lease
        }
        Ok(Some(_)) => {
            return operator_component(
                pb::OperatorComponentStatus::Unavailable,
                "recording provider durable worker lease is not owned by this runtime",
            );
        }
        Ok(None) => {
            return operator_component(
                pb::OperatorComponentStatus::Unavailable,
                "recording provider durable worker lease is missing",
            );
        }
        Err(_) => {
            return operator_component(
                pb::OperatorComponentStatus::Unavailable,
                "recording provider durable worker lease health check failed",
            );
        }
    };
    debug_assert!(lease.lease_expires_unix_ms > now_unix_ms);
    match registration.provider.health() {
        RecordingProviderHealth::Healthy => operator_component(
            pb::OperatorComponentStatus::Healthy,
            "recording provider reports healthy",
        ),
        RecordingProviderHealth::Degraded => operator_component(
            pb::OperatorComponentStatus::Degraded,
            "recording provider reports degraded",
        ),
        RecordingProviderHealth::Unavailable => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "recording provider reports unavailable",
        ),
    }
}

fn operator_storage_health(store: &SqliteLocalStore) -> pb::OperatorComponentHealth {
    match store.health() {
        Ok(StorageHealth::Healthy) => operator_component(
            pb::OperatorComponentStatus::Healthy,
            "durable storage is healthy",
        ),
        Ok(StorageHealth::ReadOnly) => operator_component(
            pb::OperatorComponentStatus::Degraded,
            "durable storage is read-only",
        ),
        Ok(StorageHealth::Unavailable) => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "durable storage is unavailable",
        ),
        Ok(StorageHealth::Corrupt) => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "durable storage is corrupt",
        ),
        Err(_) => operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "durable storage health check failed",
        ),
    }
}

fn operator_realtime_health(
    realtime: Option<&RealtimeOperatorHealth>,
) -> OperatorRealtimeHealthSnapshot {
    let Some(realtime) = realtime else {
        return OperatorRealtimeHealthSnapshot {
            sfu: operator_component(
                pb::OperatorComponentStatus::NotConfigured,
                "realtime/SFU runtime is not enabled",
            ),
            turn: operator_component(
                pb::OperatorComponentStatus::NotConfigured,
                "TURN is not configured",
            ),
            capacity: pb::OperatorCapacityStatus {
                status: pb::OperatorComponentStatus::NotConfigured as i32,
                active_realtime_sessions: 0,
                max_realtime_sessions: 0,
                available_realtime_sessions: 0,
            },
        };
    };

    let sfu = if realtime.live_provider.is_available() {
        operator_component(
            pb::OperatorComponentStatus::Healthy,
            "encrypted SFU/WebRTC transport worker is available",
        )
    } else {
        operator_component(
            pb::OperatorComponentStatus::Unavailable,
            "encrypted SFU/WebRTC transport worker is unavailable",
        )
    };
    let turn = if realtime.turn_configured {
        operator_component(
            pb::OperatorComponentStatus::Unverified,
            "TURN configured but network reachability is unverified",
        )
    } else {
        operator_component(
            pb::OperatorComponentStatus::NotConfigured,
            "TURN is not configured",
        )
    };
    OperatorRealtimeHealthSnapshot {
        sfu,
        turn,
        capacity: realtime_capacity(&realtime.registry),
    }
}

fn operator_component(
    status: pb::OperatorComponentStatus,
    detail: &str,
) -> pb::OperatorComponentHealth {
    pb::OperatorComponentHealth {
        status: status as i32,
        detail: detail.to_owned(),
    }
}

fn unavailable_realtime_capacity() -> pb::OperatorCapacityStatus {
    pb::OperatorCapacityStatus {
        status: pb::OperatorComponentStatus::Unavailable as i32,
        active_realtime_sessions: 0,
        max_realtime_sessions: u32::try_from(LIVE_WEBRTC_MAX_SESSIONS).unwrap_or(u32::MAX),
        available_realtime_sessions: 0,
    }
}

fn realtime_capacity(registry: &RealtimeSessionRegistry) -> pb::OperatorCapacityStatus {
    let Ok(now_unix_ms) = runtime_now_unix_ms() else {
        return unavailable_realtime_capacity();
    };
    let Ok(active) = registry.active_session_count_at(now_unix_ms) else {
        return unavailable_realtime_capacity();
    };
    let maximum = LIVE_WEBRTC_MAX_SESSIONS;
    let available = maximum.saturating_sub(active);
    let status = if active >= maximum {
        pb::OperatorComponentStatus::Degraded
    } else {
        pb::OperatorComponentStatus::Healthy
    };
    pb::OperatorCapacityStatus {
        status: status as i32,
        active_realtime_sessions: u32::try_from(active).unwrap_or(u32::MAX),
        max_realtime_sessions: u32::try_from(maximum).unwrap_or(u32::MAX),
        available_realtime_sessions: u32::try_from(available).unwrap_or(u32::MAX),
    }
}

/// Returns the owner-scoped evaluator when `poller` is the `Person` that owns the
/// personal-account registration `integration`; otherwise `None` (durable grants only).
fn personal_owner_poll_authorization<'a>(
    store: &'a SqliteLocalStore,
    poller: &ucr_model::ScopedPrincipal,
    integration: &ucr_model::IntegrationId,
) -> Result<Option<crate::bridge_supervisor::PersonalBridgeOwnerAuthorization<'a>>, String> {
    use ucr_core::BridgeRegistrationStore as _;
    if poller.principal.kind != ucr_model::PrincipalKind::Person {
        return Ok(None);
    }
    let Some(registration) = store
        .bridge_registration(&poller.scope, integration)
        .map_err(|error| format!("load bridge registration: {error:?}"))?
    else {
        return Ok(None);
    };
    if registration.account_mode == ucr_model::AccountMode::Personal
        && registration.owner_principal_id.as_ref() == Some(&poller.principal.principal_id)
    {
        Ok(Some(
            crate::bridge_supervisor::PersonalBridgeOwnerAuthorization::new(store, poller.clone()),
        ))
    } else {
        Ok(None)
    }
}

/// Persists a message that the personal-account owner sent from the external messenger itself
/// (for example from the Telegram app). The author is the owner, the author device is the
/// non-device external sentinel (the message did not come from a UCR device), origin names the
/// external integration and the message carries the `BridgedExternal` provenance extension, with
/// no crypto metadata and no signature. Because origin names the integration, the loop guard never
/// relays it back to that integration.
fn persist_bridge_attachment_payload(
    store: &SqliteLocalStore,
    scope: &ucr_model::TenantScope,
    attachment_id: &ucr_model::AttachmentId,
    payload: &ucr_model::BridgeAttachmentPayload,
) -> Result<(), ucr_bridge::BridgeError> {
    use sha2::{Digest as _, Sha256};
    use ucr_core::AttachmentStore as _;
    const CHUNK_SIZE: usize = 65_536;
    if payload.data.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENT_BYTES {
        return Err(ucr_bridge::BridgeError::EventBindingMismatch);
    }
    let content_sha: [u8; 32] = Sha256::digest(&payload.data).into();
    let size_bytes = u64::try_from(payload.data.len())
        .map_err(|_| ucr_bridge::BridgeError::EventBindingMismatch)?;
    let chunk_size_bytes =
        u32::try_from(CHUNK_SIZE).map_err(|_| ucr_bridge::BridgeError::EventBindingMismatch)?;
    let chunk_count = if payload.data.is_empty() {
        0
    } else {
        u32::try_from(payload.data.len().div_ceil(CHUNK_SIZE))
            .map_err(|_| ucr_bridge::BridgeError::EventBindingMismatch)?
    };
    let descriptor = ucr_model::AttachmentDescriptor {
        attachment_id: attachment_id.clone(),
        scope: scope.clone(),
        content_id: ucr_model::AttachmentContentId {
            sha256: content_sha,
        },
        size_bytes,
        chunk_size_bytes,
        chunk_count,
        media_type: payload.media_type.clone(),
        file_name: payload.file_name.clone(),
    };
    store.persist_attachment_descriptor(&descriptor)?;
    for (idx, slice) in payload.data.chunks(CHUNK_SIZE).enumerate() {
        let index =
            u32::try_from(idx).map_err(|_| ucr_bridge::BridgeError::EventBindingMismatch)?;
        let offset_bytes = u64::from(index) * u64::from(chunk_size_bytes);
        let chunk_sha: [u8; 32] = Sha256::digest(slice).into();
        let chunk = ucr_model::AttachmentChunk {
            attachment_id: attachment_id.clone(),
            index,
            offset_bytes,
            bytes: slice.to_vec(),
            sha256: chunk_sha,
        };
        store.persist_attachment_chunk(scope, &chunk)?;
    }
    Ok(())
}

fn persist_personal_owner_external_message_with_attachments(
    authorization: &dyn ucr_core::AuthorizationEvaluator,
    store: &SqliteLocalStore,
    owner: &ucr_model::ScopedPrincipal,
    event: &ucr_model::BridgeInboundEvent,
    attachment_ids: Vec<ucr_model::AttachmentId>,
) -> Result<ucr_core::DurableRecordStatus, ucr_bridge::BridgeError> {
    use ucr_bridge::BridgeError;
    use ucr_core::GroupStore as _;
    use ucr_model::DeliveryPolicy;
    let map_overlay = |error: ucr_overlay::OverlayError| match error {
        ucr_overlay::OverlayError::Authorization(error) => BridgeError::Authorization(error),
        ucr_overlay::OverlayError::Store(error) => BridgeError::Store(error),
        _ => BridgeError::EventBindingMismatch,
    };
    // Same admission checks as OverlayRuntime::persist_personal_inbound_message.
    ucr_overlay::OverlayRuntime::new(&AuthRef(authorization), store)
        .resolve_inbound_text(owner, event)
        .map_err(map_overlay)?
        .ok_or(BridgeError::EventBindingMismatch)?;
    let group = store
        .group_for_bridge_mapping(
            &event.scope,
            &event.integration_id,
            &event.external_conversation_id,
        )?
        .ok_or(BridgeError::EventBindingMismatch)?;
    if group.crypto_state.capability_id.is_some()
        || matches!(
            group.delivery_policy,
            DeliveryPolicy::LocalOnly
                | DeliveryPolicy::PrivateNetworkOnly
                | DeliveryPolicy::NoExternalBridge
        )
    {
        return Err(BridgeError::ExternalBridgeForbidden);
    }
    for permission in [
        ucr_protocol::MESSAGE_WRITE_PERMISSION,
        ucr_protocol::BRIDGE_INGRESS_AUTHOR_PERMISSION,
    ] {
        authorization
            .authorize(&ucr_model::AuthorizationRequest {
                subject: owner.clone(),
                permission: permission.to_owned(),
                resource_scope: event.scope.clone(),
            })
            .map_err(BridgeError::Authorization)?;
    }
    let message_id = ucr_protocol::bridge_inbound_message_id(event)
        .map_err(|_| BridgeError::EventBindingMismatch)?;
    let message = ucr_model::MessageEnvelope {
        correlation: ucr_model::CorrelationContext {
            correlation_id: message_id.as_opaque().clone(),
            causation_id: None,
            idempotency_key: Some(message_id.as_opaque().as_str().to_owned()),
        },
        message_id,
        scope: event.scope.clone(),
        conversation: group.conversation.clone(),
        author: ucr_model::ActorRef {
            actor_id: ucr_model::ActorId::from_opaque(
                owner.principal.principal_id.as_opaque().clone(),
            ),
            kind: ucr_model::ActorKind::Person,
            on_behalf_of: None,
        },
        author_device: ucr_model::DeviceRef {
            device_id: ucr_protocol::bridge_external_device_id(&event.integration_id),
            identity_id: ucr_protocol::bridge_external_identity_id(&event.integration_id),
        },
        created_at_unix_ms: event.occurred_at_unix_ms,
        logical_order: 0,
        content: event.payload.clone(),
        attachment_ids,
        reply_to: None,
        relations: vec![],
        crypto_metadata: None,
        delivery_policy: group.delivery_policy,
        delivery_state: ucr_model::DeliveryState::Created,
        origin: ucr_model::OriginRef {
            principal_id: Some(owner.principal.principal_id.clone()),
            endpoint_id: None,
            integration_id: Some(event.integration_id.clone()),
        },
        extensions: vec![ucr_protocol::bridge_external_provenance_extension()],
        external_mappings: vec![ucr_model::ExternalMessageMapping {
            integration_id: event.integration_id.clone(),
            external_message_id: event.external_event_id.clone(),
        }],
        signature: None,
    };
    ucr_core::AuthorizedDurableRuntime::new(&AuthRef(authorization), store)
        .persist_group_message_with_next_logical_order(owner, &message)
        .map(|(status, _)| status)
        .map_err(|error| match error {
            ucr_core::AuthorizedMutationError::Authorization(error) => {
                BridgeError::Authorization(error)
            }
            ucr_core::AuthorizedMutationError::Store(error) => BridgeError::Store(error),
        })
}

/// Sized adapter so a selected authorization evaluator can be passed behind a trait object.
#[derive(Clone, Copy)]
struct AuthRef<'a>(&'a dyn ucr_core::AuthorizationEvaluator);

impl core::fmt::Debug for AuthRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthRef")
    }
}

impl ucr_core::AuthorizationEvaluator for AuthRef<'_> {
    fn authorize(
        &self,
        request: &ucr_model::AuthorizationRequest,
    ) -> Result<(), ucr_protocol::CanonicalError> {
        self.0.authorize(request)
    }
}

/// Holds the per-integration bridge ingress lease for one personal outbound send and releases it
/// on drop, including on every error path.
struct PersonalOutboundIngressLease<'a> {
    store: &'a SqliteLocalStore,
    lease_kind: String,
    holder: String,
}

impl<'a> PersonalOutboundIngressLease<'a> {
    fn acquire(
        store: &'a SqliteLocalStore,
        scope: &ucr_model::TenantScope,
        integration: &ucr_model::IntegrationId,
    ) -> Result<Self, ucr_bridge::BridgeError> {
        use ucr_bridge::BridgeError;
        let lease_kind = bridge_ingress_worker_kind(scope, integration);
        let holder = generate_opaque_id()
            .map_err(|_| BridgeError::Store(ucr_core::DurableStoreError::Unavailable))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let now = runtime_now_unix_ms()
                .map_err(|_| BridgeError::Store(ucr_core::DurableStoreError::Unavailable))?;
            if store
                .try_acquire_runtime_worker_lease(&lease_kind, holder.as_str(), now, 300_000)
                .map_err(BridgeError::Store)?
            {
                return Ok(Self {
                    store,
                    lease_kind,
                    holder: holder.as_str().to_owned(),
                });
            }
            if std::time::Instant::now() >= deadline {
                // Nothing was sent or stored; the caller may retry with the same idempotency key.
                return Err(BridgeError::ActionInFlight);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for PersonalOutboundIngressLease<'_> {
    fn drop(&mut self) {
        let _ = self
            .store
            .release_runtime_worker_lease(&self.lease_kind, &self.holder);
    }
}

impl ProductionRuntime {
    /// Initializes a durable UCR `SQLite` database without creating credentials, identities,
    /// permissions, test transports, or other development bootstrap state.
    ///
    /// # Errors
    /// Returns explicit storage/migration/health failures.
    pub fn initialize_database(path: impl AsRef<Path>) -> Result<RuntimeDiagnostics, String> {
        let store = SqliteLocalStore::open(path)
            .map_err(|error| format!("initialize durable store: {error:?}"))?;
        diagnostics_for(&store)
    }

    /// Opens an already initialized durable database for the local-daemon runtime.
    ///
    /// New databases must be initialized explicitly so `serve` cannot silently create an empty
    /// production state or development credentials.
    ///
    /// # Errors
    /// Fails closed for a missing path, unsafe/corrupt schema, or unhealthy durable store.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(
                "production runtime requires an explicitly initialized database".to_owned(),
            );
        }
        let store = Arc::new(
            SqliteLocalStore::open(path)
                .map_err(|error| format!("open durable store: {error:?}"))?,
        );
        let diagnostics = diagnostics_for(store.as_ref())?;
        if diagnostics.storage_health != StorageHealth::Healthy {
            return Err("production runtime refuses an unhealthy durable store".to_owned());
        }
        Ok(Self {
            store,
            recording_provider: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns redaction-safe operational health and schema diagnostics only.
    ///
    /// # Errors
    /// Returns explicit durable-store health/metadata failures.
    pub fn diagnostics(&self) -> Result<RuntimeDiagnostics, String> {
        diagnostics_for(self.store.as_ref())
    }

    /// Returns only the live lease status for an explicitly selected integration.
    ///
    /// # Errors
    /// Returns durable storage or runtime clock failures.
    pub fn bridge_ingress_lease_active_for(
        &self,
        scope: &TenantScope,
        integration: &ucr_model::IntegrationId,
    ) -> Result<bool, String> {
        let now = runtime_now_unix_ms()?;
        self.store
            .runtime_worker_lease(&bridge_ingress_worker_kind(scope, integration))
            .map(|lease| lease.is_some_and(|lease| lease.lease_expires_unix_ms > now))
            .map_err(|error| format!("read scoped bridge lease: {error:?}"))
    }

    /// Operator-visible ingress halt for one integration (status API).
    ///
    /// # Errors
    /// Returns durable storage failures or permission denial for unknown integrations.
    pub fn bridge_ingress_halt_for(
        &self,
        scope: &TenantScope,
        integration: &ucr_model::IntegrationId,
    ) -> Result<Option<ucr_model::BridgeIngressHalt>, String> {
        ucr_core::BridgeIngressStore::bridge_ingress_halt(self.store.as_ref(), scope, integration)
            .map_err(|error| format!("read bridge ingress halt: {error:?}"))
    }

    /// Explicit operator acknowledgement of provider-confirmed history loss.
    /// Uses the canonical `acknowledge_history_gap` (management + read
    /// permission, exact checkpoint, live provider confirmation); the commit
    /// clears the halt and the worker resumes on its next attempt.
    ///
    /// # Errors
    /// Returns authorization, provider, conflict or storage failures.
    pub fn acknowledge_bridge_history_gap(
        &self,
        operator: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
    ) -> Result<(), String> {
        let store = self.store.as_ref();
        let lease_kind = bridge_ingress_worker_kind(&operator.scope, integration);
        let holder =
            generate_opaque_id().map_err(|_| "generate bridge worker lease holder".to_owned())?;
        if !store
            .try_acquire_runtime_worker_lease(
                &lease_kind,
                holder.as_str(),
                runtime_now_unix_ms()?,
                120_000,
            )
            .map_err(|error| format!("bridge lease: {error:?}"))?
        {
            return Err("bridge integration is busy".to_owned());
        }
        let result = (|| {
            let expected = ucr_core::BridgeIngressStore::bridge_ingress_checkpoint(
                store,
                &operator.scope,
                integration,
            )
            .map_err(|error| format!("read bridge checkpoint: {error:?}"))?;
            ucr_bridge::BridgeRuntime::new(store, store)
                .acknowledge_history_gap(operator, integration, provider, &expected)
                .map(|_| ())
                .map_err(|error| format!("acknowledge bridge history gap: {error:?}"))
        })();
        let released = store
            .release_runtime_worker_lease(&lease_kind, holder.as_str())
            .map_err(|error| format!("release bridge lease: {error:?}"))?;
        if !released {
            return Err("bridge lease lost; check durable checkpoint".to_owned());
        }
        result
    }

    /// Execute one bounded bridge ingress page against the production durable store.
    ///
    /// The caller supplies an authorized polling principal and an explicitly configured
    /// external identity namespace. Ambiguous identities or devices fail closed.
    /// A busy integration or transient provider error returns `Ok(None)` for bounded retry.
    /// # Errors
    /// Returns provider, mapping, authorization, lease or durable storage failures.
    pub fn dispatch_bridge_ingress_once(
        &self,
        poller: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        namespace: &str,
    ) -> Result<Option<usize>, String> {
        self.dispatch_bridge_ingress_once_with_personal_enabled(
            poller,
            integration,
            provider,
            namespace,
            bridge_registry::personal_bridges_enabled_from_env(),
        )
    }

    /// Same as `dispatch_bridge_ingress_once`, with explicit control over the personal-bridge
    /// feature flag so callers and tests can verify fail-closed gating deterministically.
    ///
    /// # Errors
    /// Returns provider, mapping, authorization, lease or durable storage failures.
    pub fn dispatch_bridge_ingress_once_with_personal_enabled(
        &self,
        poller: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        namespace: &str,
        personal_bridges_enabled: bool,
    ) -> Result<Option<usize>, String> {
        Self::dispatch_bridge_ingress_once_with_personal_enabled_for_store(
            self.store.as_ref(),
            poller,
            integration,
            provider,
            namespace,
            personal_bridges_enabled,
        )
    }

    /// Runs one canonical, lease-guarded bridge ingress attempt directly against `store`.
    /// Used by both `ProductionRuntime::dispatch_bridge_ingress_once` and
    /// `PersonalBridgeSessionSupervisor::poll_personal_ingress_once` so there is strictly one
    /// canonical poller owner and lease per integration.
    ///
    /// # Errors
    /// Returns provider, mapping, authorization, lease or durable storage failures.
    #[allow(clippy::too_many_lines)]
    /// Runs one canonical, lease-guarded personal-bridge ingress attempt using a `BridgeDriver`
    /// so inline inbound attachments are persisted into canonical `AttachmentStore` and linked
    /// via `MessageEnvelope.attachment_ids`.
    ///
    /// # Errors
    /// Returns provider, mapping, authorization, lease or durable storage failures.
    pub fn dispatch_personal_bridge_ingress_once_with_driver(
        store: &SqliteLocalStore,
        poller: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        driver: &dyn ucr_bridge::BridgeDriver,
        namespace: &str,
        personal_bridges_enabled: bool,
    ) -> Result<Option<usize>, String> {
        #[derive(Debug)]
        struct RichAttachmentCaptureProvider<'a> {
            driver: &'a dyn ucr_bridge::BridgeDriver,
            captured: std::sync::Mutex<
                std::collections::HashMap<Vec<u8>, Vec<ucr_model::BridgeAttachmentPayload>>,
            >,
        }
        impl ucr_bridge::BridgeProvider for RichAttachmentCaptureProvider<'_> {
            fn manifest(&self) -> ucr_model::BridgeProviderManifest {
                self.driver.manifest()
            }
            fn history_gap_recovery_cursor(
                &self,
                cursor: &ucr_model::BridgeEventCursor,
            ) -> Result<ucr_model::BridgeEventCursor, ucr_bridge::BridgeProviderFailure>
            {
                self.driver.history_gap_recovery_cursor(cursor)
            }
            fn execute(
                &self,
                action: &ucr_model::BridgeAction,
            ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure>
            {
                self.driver.execute(action)
            }
            fn poll_events(
                &self,
                scope: &ucr_model::TenantScope,
                integration_id: &ucr_model::IntegrationId,
                cursor: Option<&ucr_model::BridgeEventCursor>,
                limit: usize,
            ) -> Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeProviderFailure> {
                let rich = self.driver.poll_events_with_attachments(
                    scope,
                    integration_id,
                    cursor,
                    limit,
                )?;
                let mut map = self
                    .captured
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut events = Vec::with_capacity(rich.events.len());
                for item in rich.events {
                    if !item.attachments.is_empty() {
                        map.insert(item.event.external_event_id.clone(), item.attachments);
                    }
                    events.push(item.event);
                }
                Ok(ucr_model::BridgeEventPage {
                    events,
                    next_cursor: rich.next_cursor,
                })
            }
        }
        let capture = RichAttachmentCaptureProvider {
            driver,
            captured: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        Self::dispatch_bridge_ingress_once_with_attachments_map(
            store,
            poller,
            integration,
            &capture,
            namespace,
            personal_bridges_enabled,
            Some(&capture.captured),
        )
    }

    /// Same as `dispatch_bridge_ingress_once_with_personal_enabled`, using an explicit store.
    ///
    /// # Errors
    /// Returns provider, mapping, authorization, lease or durable storage failures.
    pub fn dispatch_bridge_ingress_once_with_personal_enabled_for_store(
        store: &SqliteLocalStore,
        poller: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        namespace: &str,
        personal_bridges_enabled: bool,
    ) -> Result<Option<usize>, String> {
        Self::dispatch_bridge_ingress_once_with_attachments_map(
            store,
            poller,
            integration,
            provider,
            namespace,
            personal_bridges_enabled,
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_bridge_ingress_once_with_attachments_map(
        store: &SqliteLocalStore,
        poller: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        namespace: &str,
        personal_bridges_enabled: bool,
        captured_attachments: Option<
            &std::sync::Mutex<
                std::collections::HashMap<Vec<u8>, Vec<ucr_model::BridgeAttachmentPayload>>,
            >,
        >,
    ) -> Result<Option<usize>, String> {
        use ucr_core::{
            BridgeAccountSessionStore, BridgeExternalContactStore, BridgeRegistrationStore,
            ExternalIdentityBindingStore, PrincipalIdentityLookupStore,
        };
        use ucr_model::{
            AccountMode, BridgeAuthState, BridgeExternalContact, PrincipalKind, PrincipalRef,
            ScopedPrincipal,
        };
        const LEASE_MS: i64 = 120_000;
        let lease_kind = bridge_ingress_worker_kind(&poller.scope, integration);
        let holder =
            generate_opaque_id().map_err(|_| "generate bridge worker lease holder".to_owned())?;
        if !store
            .try_acquire_runtime_worker_lease(
                &lease_kind,
                holder.as_str(),
                runtime_now_unix_ms()?,
                LEASE_MS,
            )
            .map_err(|error| format!("bridge lease: {error:?}"))?
        {
            return Ok(None);
        }
        let lease_lost = std::cell::Cell::new(false);
        // A first-party owner polling its own active personal integration is authorized as that
        // owner (see PersonalBridgeOwnerAuthorization); every other poller keeps deny-by-default
        // durable grants unchanged.
        let owner_authorization = personal_owner_poll_authorization(store, poller, integration)?;
        let authorization: &dyn ucr_core::AuthorizationEvaluator = match &owner_authorization {
            Some(owner_authorization) => owner_authorization,
            None => store,
        };
        let overlay_authorization = AuthRef(authorization);
        let overlay = ucr_overlay::OverlayRuntime::new(&overlay_authorization, store);
        let result = ucr_bridge::BridgeRuntime::new(&AuthRef(authorization), store).process_ingress_page(
            poller,
            integration,
            provider,
            100,
            |event| {
                use ucr_bridge::BridgeError;
                let now = runtime_now_unix_ms()
                    .map_err(|_| BridgeError::Store(DurableStoreError::Unavailable))?;
                if !store.renew_runtime_worker_lease(&lease_kind, holder.as_str(), now, LEASE_MS)? {
                    lease_lost.set(true);
                    return Err(BridgeError::Store(DurableStoreError::Conflict));
                }
                Self::authorize_bridge_identity_reads(authorization, poller, &event.scope)?;
                let registration = store
                    .bridge_registration(&event.scope, integration)?
                    .ok_or(BridgeError::RegistrationUnavailable)?;
                match registration.account_mode {
                    AccountMode::Bot => {
                        let external = event
                            .external_actor_id
                            .as_deref()
                            .ok_or(BridgeError::EventBindingMismatch)?;
                        let identity = store
                            .external_identity_binding(
                                &event.scope,
                                integration,
                                namespace,
                                external,
                            )?
                            .ok_or(BridgeError::EventBindingMismatch)?;
                        let principals = store.principal_identity_bindings_for_identity_kind(
                            &event.scope,
                            &identity.identity_id,
                            PrincipalKind::Person,
                            2,
                        )?;
                        let [principal] = principals.as_slice() else {
                            return Err(BridgeError::EventBindingMismatch);
                        };
                        // The message came from the external bridge, not from a UCR device of the
                        // sender. Requiring exactly one active device dropped messages of users
                        // with several devices (or none), and picking one device would attribute
                        // the message to a device that did not send it. The overlay records the
                        // non-device external sentinel and keeps every binding check.
                        let sender = ScopedPrincipal {
                            scope: event.scope.clone(),
                            principal: principal.principal.clone(),
                        };
                        overlay
                            .persist_inbound_message(&sender, event, namespace)
                            .map_err(|error| match error {
                                ucr_overlay::OverlayError::Authorization(error) => {
                                    BridgeError::Authorization(error)
                                }
                                ucr_overlay::OverlayError::Store(error) => {
                                    BridgeError::Store(error)
                                }
                                _ => BridgeError::EventBindingMismatch,
                            })?;
                        Ok(())
                    }
                    AccountMode::Personal => {
                        if !personal_bridges_enabled {
                            return Err(BridgeError::ExternalBridgeForbidden);
                        }
                        let owner_id = registration
                            .owner_principal_id
                            .as_ref()
                            .ok_or(BridgeError::EventBindingMismatch)?;
                        let session = store
                            .bridge_account_session(&event.scope, owner_id, integration)?
                            .ok_or(BridgeError::RegistrationInactive)?;
                        if session.auth_state != BridgeAuthState::Active {
                            return Err(BridgeError::RegistrationInactive);
                        }
                        let owner_principal = PrincipalRef {
                            principal_id: owner_id.clone(),
                            kind: PrincipalKind::Person,
                        };
                        let owner_sent_externally = event.external_actor_id.as_deref()
                            == Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR);
                        if owner_sent_externally
                            && store.bridge_action_accepted_external_message(
                                &event.scope,
                                integration,
                                &event.external_event_id,
                            )?
                        {
                            // Echo of a message UCR itself delivered through this integration:
                            // the canonical owner message already exists, do not import it again.
                            // Matching uses only a recorded provider id, including a WhatsApp
                            // client id persisted before send. Telegram random_id is not echoed
                            // on later polls, so a Telegram crash-window echo without an accepted
                            // server id is imported rather than guessed from content.
                            return Ok(());
                        }
                        if let Some(external_peer) = event
                            .external_actor_id
                            .as_deref()
                            .filter(|_| !owner_sent_externally)
                        {
                            let contact = BridgeExternalContact {
                                scope: event.scope.clone(),
                                owner_principal_id: owner_id.clone(),
                                integration_id: integration.clone(),
                                external_peer_id: external_peer.to_vec(),
                                display_name: None,
                                updated_at_unix_ms: now,
                            };
                            store.upsert_bridge_external_contact(&contact)?;
                        }
                        let owner_scoped = ScopedPrincipal {
                            scope: event.scope.clone(),
                            principal: owner_principal,
                        };
                        // A dialog that was never opened in UCR still gets its canonical external
                        // overlay group, so background receive never stalls on an unbound dialog.
                        {
                            use ucr_core::GroupStore as _;
                            if store
                                .group_for_bridge_mapping(
                                    &event.scope,
                                    integration,
                                    &event.external_conversation_id,
                                )?
                                .is_none()
                            {
                                crate::bridge_supervisor::PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
                                    store,
                                    &event.scope,
                                    owner_id,
                                    integration,
                                    &event.external_conversation_id,
                                )
                                .map_err(|_| BridgeError::EventBindingMismatch)?;
                            }
                        }
                        let inbound_attachments = captured_attachments
                            .and_then(|m| {
                                m.lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&event.external_event_id)
                            })
                            .unwrap_or_default();
                        let mut attachment_ids = Vec::with_capacity(inbound_attachments.len());
                        for (idx, att) in inbound_attachments.iter().enumerate() {
                            let idx_u32 = u32::try_from(idx)
                                .map_err(|_| BridgeError::EventBindingMismatch)?;
                            let att_id = ucr_protocol::bridge_inbound_attachment_id(
                                &event.scope,
                                integration,
                                &event.external_event_id,
                                idx_u32,
                            )
                            .map_err(|_| BridgeError::EventBindingMismatch)?;
                            persist_bridge_attachment_payload(store, &event.scope, &att_id, att)?;
                            attachment_ids.push(att_id);
                        }
                        let persisted = if owner_sent_externally {
                            persist_personal_owner_external_message_with_attachments(
                                authorization,
                                store,
                                &owner_scoped,
                                event,
                                attachment_ids,
                            )
                        } else {
                            overlay
                                .persist_personal_inbound_message_with_attachments(
                                    &owner_scoped,
                                    event,
                                    attachment_ids,
                                )
                                .map_err(|error| match error {
                                    ucr_overlay::OverlayError::Authorization(error) => {
                                        BridgeError::Authorization(error)
                                    }
                                    ucr_overlay::OverlayError::Store(error) => BridgeError::Store(error),
                                    _ => BridgeError::EventBindingMismatch,
                                })
                        };
                        persisted?;
                        Ok(())
                    }
                }
            },
            || {
                let now = runtime_now_unix_ms()
                    .map_err(|_| ucr_bridge::BridgeError::Store(DurableStoreError::Unavailable))?;
                if !store.renew_runtime_worker_lease(&lease_kind, holder.as_str(), now, LEASE_MS)? {
                    lease_lost.set(true);
                    return Err(ucr_bridge::BridgeError::Store(DurableStoreError::Conflict));
                }
                Ok(())
            },
        );
        let released = store
            .release_runtime_worker_lease(&lease_kind, holder.as_str())
            .map_err(|error| format!("release bridge lease: {error:?}"))?;
        if !released || lease_lost.get() {
            // No checkpoint is advanced after failed renewal. The next attempt
            // reacquires the scoped lease and resumes from the durable checkpoint.
            return Ok(None);
        }
        bridge_ingress_attempt_outcome(result)
    }

    /// Loop and cross-channel echo guard for outbound bridge delivery.
    ///
    /// Returns `true` (must skip outbound delivery) when:
    /// - the canonical message originated from `target_integration`, or
    /// - the message already carries an external mapping to `target_integration`, or
    /// - the message is already tagged `BridgedExternal` from another external integration
    ///   (preventing cross-channel relay echo storms in multi-channel overlay groups).
    #[must_use]
    pub fn should_skip_bridge_outbound_for_loop(
        message: &ucr_model::MessageEnvelope,
        target_integration: &ucr_model::IntegrationId,
    ) -> bool {
        if message.origin.integration_id.as_ref() == Some(target_integration) {
            return true;
        }
        if message
            .external_mappings
            .iter()
            .any(|mapping| &mapping.integration_id == target_integration)
        {
            return true;
        }
        message.origin.integration_id.is_some()
            && message
                .extensions
                .iter()
                .any(|ext| ext.name == ucr_protocol::BRIDGE_PROVENANCE_EXTENSION_NAME)
    }

    /// Dispatches one idempotent outbound text reply for an active personal-account bridge
    /// integration through canonical `BridgeRuntime::execute` and the durable `bridge_actions`
    /// ledger. Strictly gated off unless `personal_bridges_enabled` is true.
    ///
    /// # Errors
    /// Fails closed when personal bridges are disabled, the integration is not owned/active,
    /// the target external conversation is not bound to an allowed non-E2EE overlay group,
    /// loop/echo protection triggers, or `BridgeRuntime::execute` rejects the action.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn dispatch_personal_bridge_outbound_text_with_flag(
        store: &SqliteLocalStore,
        owner: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        external_target: &[u8],
        text: &str,
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
        personal_bridges_enabled: bool,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, ucr_bridge::BridgeError> {
        Self::dispatch_personal_bridge_outbound_internal(
            store,
            owner,
            integration,
            provider,
            external_target,
            text,
            &[],
            idempotency_key,
            canonical_message_id,
            owner_device,
            personal_bridges_enabled,
        )
    }

    /// Dispatches one personal-account outbound message with optional inline attachments through
    /// canonical `AttachmentStore` and `BridgeRuntime::execute`.
    ///
    /// # Errors
    /// Fails closed when personal bridges are disabled, inputs are invalid, or driver rejects.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_personal_bridge_outbound_with_attachments_and_flag(
        store: &SqliteLocalStore,
        owner: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        driver: &dyn ucr_bridge::BridgeDriver,
        external_target: &[u8],
        text: &str,
        attachments: &[ucr_model::BridgeAttachmentPayload],
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
        personal_bridges_enabled: bool,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, ucr_bridge::BridgeError> {
        #[derive(Debug)]
        struct AttachmentExecuteAdapter<'a> {
            driver: &'a dyn ucr_bridge::BridgeDriver,
            attachments: &'a [ucr_model::BridgeAttachmentPayload],
        }
        impl ucr_bridge::BridgeProvider for AttachmentExecuteAdapter<'_> {
            fn manifest(&self) -> ucr_model::BridgeProviderManifest {
                self.driver.manifest()
            }
            fn execute(
                &self,
                action: &ucr_model::BridgeAction,
            ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure>
            {
                self.driver
                    .execute_with_attachments(action, self.attachments)
            }
            fn execute_with_planned_outbound_id(
                &self,
                action: &ucr_model::BridgeAction,
                planned_external_message_id: Option<&[u8]>,
            ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure>
            {
                self.driver
                    .execute_with_attachments_and_planned_outbound_id(
                        action,
                        self.attachments,
                        planned_external_message_id,
                    )
            }
            fn poll_events(
                &self,
                scope: &ucr_model::TenantScope,
                integration_id: &ucr_model::IntegrationId,
                cursor: Option<&ucr_model::BridgeEventCursor>,
                limit: usize,
            ) -> Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeProviderFailure> {
                self.driver
                    .poll_events(scope, integration_id, cursor, limit)
            }
        }
        let adapter = AttachmentExecuteAdapter {
            driver,
            attachments,
        };
        Self::dispatch_personal_bridge_outbound_internal(
            store,
            owner,
            integration,
            &adapter,
            external_target,
            text,
            attachments,
            idempotency_key,
            canonical_message_id,
            owner_device,
            personal_bridges_enabled,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn dispatch_personal_bridge_outbound_internal(
        store: &SqliteLocalStore,
        owner: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        external_target: &[u8],
        text: &str,
        attachments: &[ucr_model::BridgeAttachmentPayload],
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
        personal_bridges_enabled: bool,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, ucr_bridge::BridgeError> {
        use ucr_bridge::BridgeError;
        use ucr_core::{
            BridgeAccountSessionStore as _, BridgeRegistrationStore as _, GroupStore as _,
            MessageStore as _,
        };
        use ucr_model::{
            AccountMode, BridgeAction, BridgeAuthState, BridgeCapability, CorrelationContext,
            DeliveryPolicy, PrincipalKind,
        };
        if !personal_bridges_enabled {
            return Err(BridgeError::ExternalBridgeForbidden);
        }
        if owner.principal.kind != PrincipalKind::Person
            || external_target.is_empty()
            || (text.is_empty() && attachments.is_empty())
            || attachments.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENTS
            || idempotency_key.trim().is_empty()
        {
            return Err(BridgeError::MessageBindingMismatch);
        }
        let registration = store
            .bridge_registration(&owner.scope, integration)?
            .ok_or(BridgeError::RegistrationInactive)?;
        if registration.account_mode != AccountMode::Personal
            || registration.owner_principal_id.as_ref() != Some(&owner.principal.principal_id)
        {
            return Err(BridgeError::ExternalBridgeForbidden);
        }
        let session = store
            .bridge_account_session(&owner.scope, &owner.principal.principal_id, integration)?
            .ok_or(BridgeError::RegistrationInactive)?;
        if session.auth_state != BridgeAuthState::Active {
            return Err(BridgeError::RegistrationInactive);
        }
        let group = store
            .group_for_bridge_mapping(&owner.scope, integration, external_target)?
            .ok_or(BridgeError::EventBindingMismatch)?;
        if group.crypto_state.capability_id.is_some()
            || matches!(
                group.delivery_policy,
                DeliveryPolicy::LocalOnly
                    | DeliveryPolicy::PrivateNetworkOnly
                    | DeliveryPolicy::NoExternalBridge
            )
        {
            return Err(BridgeError::ExternalBridgeForbidden);
        }
        if let Some(device) = owner_device {
            use ucr_core::{DeviceLifecycleStore as _, PrincipalIdentityLookupStore as _};
            let descriptor = store
                .device(&owner.scope, &device.device_id)?
                .ok_or(BridgeError::MessageBindingMismatch)?;
            if descriptor.identity_id != device.identity_id
                || descriptor.state != ucr_model::DeviceLifecycleState::Active
            {
                return Err(BridgeError::MessageBindingMismatch);
            }
            let principals = store.principal_identity_bindings_for_identity_kind(
                &owner.scope,
                &device.identity_id,
                PrincipalKind::Person,
                2,
            )?;
            if principals.len() != 1 || principals[0].principal != owner.principal {
                return Err(BridgeError::MessageBindingMismatch);
            }
        }
        // Hold the per-integration ingress lease from before the canonical reply is stored until
        // the ledger transition to `accepted`. The provider can expose the echo of this send as
        // soon as it accepts it, but no ingress poll of this integration can run until the
        // external message id is recorded as accepted, so the echo is recognised and not imported
        // a second time. Taking the lease first also means a busy reply stores nothing.
        let lease = PersonalOutboundIngressLease::acquire(store, &owner.scope, integration)?;
        let action_id =
            ucr_protocol::bridge_outbound_action_id(&owner.scope, integration, idempotency_key);
        let mut attachment_ids = Vec::with_capacity(attachments.len());
        for (idx, att) in attachments.iter().enumerate() {
            let idx_u32 = u32::try_from(idx).map_err(|_| BridgeError::MessageBindingMismatch)?;
            let att_id =
                ucr_protocol::bridge_outbound_attachment_id(&owner.scope, &action_id, idx_u32)
                    .map_err(|_| BridgeError::MessageBindingMismatch)?;
            persist_bridge_attachment_payload(store, &owner.scope, &att_id, att)?;
            attachment_ids.push(att_id);
        }
        let resolved_message_id = if let Some(msg_id) = canonical_message_id {
            let msg = store
                .message(&owner.scope, msg_id)?
                .ok_or(BridgeError::MessageBindingMismatch)?;
            if Self::should_skip_bridge_outbound_for_loop(&msg, integration) {
                return Err(BridgeError::ExternalBridgeForbidden);
            }
            msg_id.clone()
        } else {
            let msg_id = ucr_model::MessageId::from_opaque(action_id.as_opaque().clone());
            if store.message(&owner.scope, &msg_id)?.is_none() {
                let now = runtime_now_unix_ms()
                    .map_err(|_| BridgeError::Store(ucr_core::DurableStoreError::Unavailable))?;
                let envelope = ucr_model::MessageEnvelope {
                    correlation: CorrelationContext {
                        correlation_id: msg_id.as_opaque().clone(),
                        causation_id: None,
                        idempotency_key: Some(idempotency_key.to_owned()),
                    },
                    message_id: msg_id.clone(),
                    scope: owner.scope.clone(),
                    conversation: group.conversation.clone(),
                    author: ucr_model::ActorRef {
                        actor_id: ucr_model::ActorId::from_opaque(
                            owner.principal.principal_id.as_opaque().clone(),
                        ),
                        kind: ucr_model::ActorKind::Person,
                        on_behalf_of: Some(owner.principal.principal_id.clone()),
                    },
                    // The owner wrote this message from a server-verified first-party session, so
                    // record that session's confirmed device. It stays unsigned (signature None),
                    // so it is never presented as a device-signed message. Without a confirmed
                    // device the non-device external sentinel is used instead of guessing one.
                    author_device: owner_device
                        .cloned()
                        .unwrap_or_else(|| ucr_model::DeviceRef {
                            device_id: ucr_protocol::bridge_external_device_id(integration),
                            identity_id: ucr_protocol::bridge_external_identity_id(integration),
                        }),
                    created_at_unix_ms: now,
                    logical_order: 0,
                    content: text.as_bytes().to_vec(),
                    attachment_ids: attachment_ids.clone(),
                    reply_to: None,
                    relations: vec![],
                    crypto_metadata: None,
                    delivery_policy: group.delivery_policy,
                    delivery_state: ucr_model::DeliveryState::Created,
                    origin: ucr_model::OriginRef {
                        principal_id: Some(owner.principal.principal_id.clone()),
                        endpoint_id: None,
                        integration_id: None,
                    },
                    extensions: vec![],
                    external_mappings: vec![],
                    signature: None,
                };
                let owner_authorization =
                    crate::bridge_supervisor::PersonalBridgeOwnerAuthorization::new(
                        store,
                        owner.clone(),
                    );
                ucr_core::AuthorizedDurableRuntime::new(&owner_authorization, store)
                    .persist_group_message_with_next_logical_order(owner, &envelope)
                    .map_err(|err| match err {
                        ucr_core::AuthorizedMutationError::Authorization(e) => {
                            BridgeError::Authorization(e)
                        }
                        ucr_core::AuthorizedMutationError::Store(e) => BridgeError::Store(e),
                    })?;
            }
            msg_id
        };
        let action = BridgeAction {
            correlation: CorrelationContext {
                correlation_id: action_id.as_opaque().clone(),
                causation_id: None,
                idempotency_key: Some(idempotency_key.to_owned()),
            },
            action_id,
            scope: owner.scope.clone(),
            integration_id: integration.clone(),
            capability: if attachment_ids.is_empty() {
                BridgeCapability::Text
            } else {
                BridgeCapability::Files
            },
            external_target: external_target.to_vec(),
            canonical_message_id: Some(resolved_message_id),
            provider_payload: text.as_bytes().to_vec(),
            attachment_ids,
        };
        let owner_authorization =
            crate::bridge_supervisor::PersonalBridgeOwnerAuthorization::new(store, owner.clone());
        let planned_provider = PlannedOutboundProvider {
            inner: provider,
            store,
        };
        let outcome = ucr_bridge::BridgeRuntime::new(&owner_authorization, store).execute(
            owner,
            &action,
            &planned_provider,
        );
        // `lease` is released here, after the ledger records the acceptance and its external id.
        drop(lease);
        outcome
    }
}

/// Persists a `WhatsApp` client message id before the driver send, then forwards that id.
#[derive(Debug)]
struct PlannedOutboundProvider<'a> {
    inner: &'a dyn ucr_bridge::BridgeProvider,
    store: &'a SqliteLocalStore,
}

impl ucr_bridge::BridgeProvider for PlannedOutboundProvider<'_> {
    fn manifest(&self) -> ucr_model::BridgeProviderManifest {
        self.inner.manifest()
    }

    fn execute(
        &self,
        action: &ucr_model::BridgeAction,
    ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure> {
        self.execute_with_planned_outbound_id(action, None)
    }

    fn execute_with_planned_outbound_id(
        &self,
        action: &ucr_model::BridgeAction,
        _planned_external_message_id: Option<&[u8]>,
    ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure> {
        let planned = planned_whatsapp_outbound_external_id(
            &self.inner.manifest().provider_id,
            &action.external_target,
        )?;
        if let Some(planned_id) = planned.as_deref() {
            self.store
                .record_planned_bridge_action_external_message_id(
                    &action.scope,
                    &action.action_id,
                    planned_id,
                )
                .map_err(|_| {
                    ucr_bridge::BridgeProviderFailure::NotAccepted(
                        ucr_bridge::BridgeProviderFailureKind::Unavailable,
                    )
                })?;
        }
        self.inner
            .execute_with_planned_outbound_id(action, planned.as_deref())
    }

    fn poll_events(
        &self,
        scope: &ucr_model::TenantScope,
        integration_id: &ucr_model::IntegrationId,
        cursor: Option<&ucr_model::BridgeEventCursor>,
        limit: usize,
    ) -> Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeProviderFailure> {
        self.inner.poll_events(scope, integration_id, cursor, limit)
    }
}

fn planned_whatsapp_outbound_external_id(
    provider_id: &str,
    external_target: &[u8],
) -> Result<Option<Vec<u8>>, ucr_bridge::BridgeProviderFailure> {
    if provider_id != "vendor.whatsapp.personal" {
        return Ok(None);
    }
    let target = std::str::from_utf8(external_target).map_err(|_| {
        ucr_bridge::BridgeProviderFailure::NotAccepted(
            ucr_bridge::BridgeProviderFailureKind::Rejected,
        )
    })?;
    let Some(jid) = target.strip_prefix("wa:jid:") else {
        return Err(ucr_bridge::BridgeProviderFailure::NotAccepted(
            ucr_bridge::BridgeProviderFailureKind::Rejected,
        ));
    };
    if jid.is_empty() || jid.contains(':') {
        return Err(ucr_bridge::BridgeProviderFailure::NotAccepted(
            ucr_bridge::BridgeProviderFailureKind::Rejected,
        ));
    }
    let mut raw = [0_u8; 9];
    getrandom::fill(&mut raw).map_err(|_| {
        ucr_bridge::BridgeProviderFailure::NotAccepted(
            ucr_bridge::BridgeProviderFailureKind::Unavailable,
        )
    })?;
    let mut message_id = String::from("3EB0");
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(message_id, "{byte:02X}");
    }
    Ok(Some(format!("wa:msg:{jid}:{message_id}").into_bytes()))
}

impl ProductionRuntime {
    /// Exposes the underlying durable `SQLite` store for canonical runtime workers.
    #[must_use]
    pub fn sqlite_store(&self) -> &SqliteLocalStore {
        self.store.as_ref()
    }

    /// Runs `dispatch_personal_bridge_outbound_text_with_flag` using `UCR_ENABLE_PERSONAL_BRIDGES`.
    ///
    /// # Errors
    /// Same as `dispatch_personal_bridge_outbound_text_with_flag`.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_personal_bridge_outbound_text(
        &self,
        owner: &ucr_model::ScopedPrincipal,
        integration: &ucr_model::IntegrationId,
        provider: &dyn ucr_bridge::BridgeProvider,
        external_target: &[u8],
        text: &str,
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, ucr_bridge::BridgeError> {
        Self::dispatch_personal_bridge_outbound_text_with_flag(
            self.store.as_ref(),
            owner,
            integration,
            provider,
            external_target,
            text,
            idempotency_key,
            canonical_message_id,
            owner_device,
            crate::bridge_registry::personal_bridges_enabled_from_env(),
        )
    }

    fn authorize_bridge_identity_reads(
        authorization: &dyn ucr_core::AuthorizationEvaluator,
        poller: &ucr_model::ScopedPrincipal,
        scope: &ucr_model::TenantScope,
    ) -> Result<(), ucr_bridge::BridgeError> {
        for permission in [
            ucr_protocol::EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
            ucr_protocol::IDENTITY_READ_PERMISSION,
            ucr_protocol::DEVICE_READ_PERMISSION,
        ] {
            ucr_core::AuthorizationEvaluator::authorize(
                authorization,
                &ucr_model::AuthorizationRequest {
                    subject: poller.clone(),
                    permission: permission.to_owned(),
                    resource_scope: scope.clone(),
                },
            )
            .map_err(ucr_bridge::BridgeError::Authorization)?;
        }
        Ok(())
    }

    /// Executes one durable webhook-delivery attempt for an existing Event subscription.
    ///
    /// The canonical Event subscription remains the sole owner of retry/cursor/DLQ state. The
    /// signing key is supplied by the operator for this process invocation and is never persisted.
    ///
    /// # Errors
    /// Rejects invalid identifiers, missing/corrupt subscriptions, unsafe destinations, DNS/TLS
    /// failures and durable-store failures without exposing payloads or signing material.
    pub fn dispatch_webhook_once(
        &self,
        tenant_id: &str,
        namespace_id: Option<&str>,
        subscription_id: &str,
        signing_key: [u8; 32],
    ) -> Result<WebhookDispatchOutcome, String> {
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(runtime_opaque(tenant_id, "tenant id")?),
            namespace_id: namespace_id
                .map(|value| runtime_opaque(value, "namespace id").map(NamespaceId::from_opaque))
                .transpose()?,
        };
        let subscription_id =
            EventSubscriptionId::from_opaque(runtime_opaque(subscription_id, "subscription id")?);
        let clock = SystemEventDeliveryClock;
        let sink = HardenedWebhookSink::new(
            SystemWebhookDnsResolver,
            NativeTlsWebhookExecutor::default(),
            WebhookSigningSecret::from_bytes(signing_key),
        );
        EventWebhookDispatcher::new(&clock, self.store.as_ref(), &sink)
            .dispatch_once(&scope, &subscription_id)
            .map_err(|error| format!("dispatch durable webhook: {error:?}"))
    }

    /// Executes one durable webhook-delivery attempt with the shared secret provider.
    ///
    /// The provider-backed sink resolves the current `WebhookSigning` version for each attempt,
    /// so rotations take effect without recreating the runtime or persisting key material.
    ///
    /// # Errors
    /// Fails closed when the provider handle is unavailable, wrong-purpose, malformed, or when
    /// normal webhook delivery validation fails.
    pub fn dispatch_webhook_once_with_secret_provider(
        &self,
        tenant_id: &str,
        namespace_id: Option<&str>,
        subscription_id: &str,
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
    ) -> Result<WebhookDispatchOutcome, String> {
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(runtime_opaque(tenant_id, "tenant id")?),
            namespace_id: namespace_id
                .map(|value| runtime_opaque(value, "namespace id").map(NamespaceId::from_opaque))
                .transpose()?,
        };
        let subscription_id =
            EventSubscriptionId::from_opaque(runtime_opaque(subscription_id, "subscription id")?);
        let clock = SystemEventDeliveryClock;
        let sink = HardenedWebhookSink::with_secret_provider(
            SystemWebhookDnsResolver,
            NativeTlsWebhookExecutor::default(),
            provider,
            handle,
        )
        .map_err(|error| format!("configure webhook signing provider: {error:?}"))?;
        EventWebhookDispatcher::new(&clock, self.store.as_ref(), &sink)
            .dispatch_once(&scope, &subscription_id)
            .map_err(|error| format!("dispatch durable webhook: {error:?}"))
    }

    /// Runs the production webhook worker over all canonical Service Account-owned webhook
    /// subscriptions in the durable `SQLite` store.
    ///
    /// Discovery is bounded and paginated. The worker does not own retry, cursor or dead-letter
    /// state: every attempt is delegated to `EventWebhookDispatcher`, which revalidates the exact
    /// durable owner immediately before polling or network I/O. The signing key remains process
    /// memory only and is zeroized with the sink on shutdown.
    ///
    /// # Errors
    /// Rejects unsafe polling intervals and stops on durable-store/worker infrastructure failures.
    pub async fn run_webhook_worker(
        self: Arc<Self>,
        signing_key: [u8; 32],
        poll_interval: Duration,
    ) -> Result<(), String> {
        if !(MIN_WEBHOOK_WORKER_POLL_INTERVAL..=MAX_WEBHOOK_WORKER_POLL_INTERVAL)
            .contains(&poll_interval)
        {
            return Err("webhook worker poll interval must be between 100 ms and 60 s".to_owned());
        }

        let holder_id = generate_opaque_id()
            .map_err(|_| "generate webhook worker lease holder id".to_owned())?
            .as_str()
            .to_owned();
        let now_unix_ms = runtime_now_unix_ms()?;
        let acquired = self
            .store
            .try_acquire_runtime_worker_lease(
                WEBHOOK_DELIVERY_WORKER_KIND,
                &holder_id,
                now_unix_ms,
                WEBHOOK_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("acquire webhook worker durable lease: {error:?}"))?;
        if !acquired {
            return Err("another webhook worker holds the durable delivery lease".to_owned());
        }

        let clock = SystemEventDeliveryClock;
        let sink = HardenedWebhookSink::new(
            SystemWebhookDnsResolver,
            NativeTlsWebhookExecutor::default(),
            WebhookSigningSecret::from_bytes(signing_key),
        );
        println!(
            "UCR_WEBHOOK_WORKER_READY poll_interval_ms={}",
            poll_interval.as_millis()
        );

        loop {
            let sweep = match self.dispatch_webhook_sweep(clock, &sink, &holder_id) {
                Ok(sweep) => sweep,
                Err(error) => {
                    let _ = self
                        .store
                        .release_runtime_worker_lease(WEBHOOK_DELIVERY_WORKER_KIND, &holder_id);
                    return Err(error);
                }
            };
            if sweep.delivered > 0
                || sweep.retry_scheduled > 0
                || sweep.dead_lettered > 0
                || sweep.rejected > 0
            {
                println!(
                    "UCR_WEBHOOK_WORKER_SWEEP targets={} delivered={} retry_scheduled={} dead_lettered={} rejected={}",
                    sweep.targets,
                    sweep.delivered,
                    sweep.retry_scheduled,
                    sweep.dead_lettered,
                    sweep.rejected,
                );
            }

            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| format!("webhook worker shutdown signal: {error}"))?;
                    self.store
                        .release_runtime_worker_lease(WEBHOOK_DELIVERY_WORKER_KIND, &holder_id)
                        .map_err(|error| format!("release webhook worker durable lease: {error:?}"))?;
                    println!("UCR_WEBHOOK_WORKER_STOPPED");
                    return Ok(());
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
        }
    }

    /// Runs the production webhook worker using the shared rotation-safe signing provider.
    ///
    /// The current webhook signing version is resolved for every delivery attempt. Provider
    /// outages fail closed through the canonical retry path rather than falling back to a stale key.
    ///
    /// # Errors
    /// Rejects unsafe polling intervals, provider configuration failures, lease loss, and durable
    /// worker failures.
    pub async fn run_webhook_worker_with_secret_provider(
        self: Arc<Self>,
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
        poll_interval: Duration,
    ) -> Result<(), String> {
        if !(MIN_WEBHOOK_WORKER_POLL_INTERVAL..=MAX_WEBHOOK_WORKER_POLL_INTERVAL)
            .contains(&poll_interval)
        {
            return Err("webhook worker poll interval must be between 100 ms and 60 s".to_owned());
        }

        let clock = SystemEventDeliveryClock;
        let sink = HardenedWebhookSink::with_secret_provider(
            SystemWebhookDnsResolver,
            NativeTlsWebhookExecutor::default(),
            provider,
            handle,
        )
        .map_err(|error| format!("configure webhook signing provider: {error:?}"))?;

        let holder_id = generate_opaque_id()
            .map_err(|_| "generate webhook worker lease holder id".to_owned())?
            .as_str()
            .to_owned();
        let now_unix_ms = runtime_now_unix_ms()?;
        let acquired = self
            .store
            .try_acquire_runtime_worker_lease(
                WEBHOOK_DELIVERY_WORKER_KIND,
                &holder_id,
                now_unix_ms,
                WEBHOOK_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("acquire webhook worker durable lease: {error:?}"))?;
        if !acquired {
            return Err("another webhook worker holds the durable delivery lease".to_owned());
        }
        println!(
            "UCR_WEBHOOK_WORKER_READY poll_interval_ms={}",
            poll_interval.as_millis()
        );

        loop {
            let sweep = match self.dispatch_webhook_sweep(clock, &sink, &holder_id) {
                Ok(sweep) => sweep,
                Err(error) => {
                    let _ = self
                        .store
                        .release_runtime_worker_lease(WEBHOOK_DELIVERY_WORKER_KIND, &holder_id);
                    return Err(error);
                }
            };
            if sweep.delivered > 0
                || sweep.retry_scheduled > 0
                || sweep.dead_lettered > 0
                || sweep.rejected > 0
            {
                println!(
                    "UCR_WEBHOOK_WORKER_SWEEP targets={} delivered={} retry_scheduled={} dead_lettered={} rejected={}",
                    sweep.targets,
                    sweep.delivered,
                    sweep.retry_scheduled,
                    sweep.dead_lettered,
                    sweep.rejected,
                );
            }

            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| format!("webhook worker shutdown signal: {error}"))?;
                    self.store
                        .release_runtime_worker_lease(WEBHOOK_DELIVERY_WORKER_KIND, &holder_id)
                        .map_err(|error| format!("release webhook worker durable lease: {error:?}"))?;
                    println!("UCR_WEBHOOK_WORKER_STOPPED");
                    return Ok(());
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
        }
    }

    fn register_recording_provider(
        &self,
        provider: Arc<dyn RecordingMediaProvider>,
        holder_id: &str,
    ) -> Result<RecordingProviderRegistration, String> {
        let mut slot = self
            .recording_provider
            .lock()
            .map_err(|_| "recording provider health registry is unavailable".to_owned())?;
        if slot.is_some() {
            return Err(
                "recording provider health registry already has an active provider".to_owned(),
            );
        }
        *slot = Some(RecordingProviderRegistrationState {
            holder_id: holder_id.to_owned(),
            provider,
        });
        Ok(RecordingProviderRegistration {
            registry: Arc::clone(&self.recording_provider),
            holder_id: holder_id.to_owned(),
        })
    }

    /// Executes one bounded durable Recording provider-operation sweep.
    ///
    /// This method does not enable Recording capability by itself. A deployment must provide a
    /// concrete `RecordingMediaProvider`; the durable outbox remains the retry/idempotency owner.
    ///
    /// # Errors
    /// Returns durable-store failures without dropping pending provider operations.
    pub fn dispatch_recording_provider_once(
        &self,
        provider: &dyn RecordingMediaProvider,
    ) -> Result<RecordingProviderDispatchSweep, String> {
        let now_unix_ms = runtime_now_unix_ms()?;
        dispatch_recording_provider_operations_with_ready_once(
            self.store.as_ref(),
            provider,
            now_unix_ms,
            MAX_RECORDING_PROVIDER_OPERATION_BATCH,
            |request, ready_at_unix_ms, recovered_after_upgrade| {
                self.recording_provider_ready_event(
                    request,
                    ready_at_unix_ms,
                    recovered_after_upgrade,
                )
            },
        )
        .map_err(|error| format!("dispatch recording provider operations: {error:?}"))
    }

    fn recording_provider_ready_event(
        &self,
        request: &RecordingProviderRequest,
        ready_at_unix_ms: i64,
        recovered_after_upgrade: bool,
    ) -> Result<EventEnvelope, DurableStoreError> {
        let recording = self
            .store
            .recording(&request.scope, &request.recording_id)?
            .ok_or(DurableStoreError::Conflict)?;
        recording_provider_ready_event(
            &recording,
            request,
            ready_at_unix_ms,
            recovered_after_upgrade,
        )
        .map_err(|_| DurableStoreError::InvalidRecord)
    }

    /// Runs the durable Recording provider-operation dispatcher with single-owner lease semantics.
    ///
    /// The canonical Recording lifecycle and outbox remain durable owners. This worker only drains
    /// already-authorized Start/Stop/Delete provider obligations. A provider failure follows the
    /// existing bounded retry/terminal-failure policy and survives process restart.
    ///
    /// This method does not advertise Recording capability: a deployment still needs a concrete
    /// media provider, capture/finalization path, encrypted storage, export/deletion authorization
    /// and conformance evidence before `recording=true` is valid.
    ///
    /// # Errors
    /// Rejects unsafe polling intervals, a competing live worker, lease loss, clock failures, or
    /// durable outbox failures.
    pub async fn run_recording_provider_worker(
        self: Arc<Self>,
        provider: Arc<dyn RecordingMediaProvider>,
        poll_interval: Duration,
    ) -> Result<(), String> {
        if !(MIN_RECORDING_PROVIDER_POLL_INTERVAL..=MAX_RECORDING_PROVIDER_POLL_INTERVAL)
            .contains(&poll_interval)
        {
            return Err(
                "recording provider poll interval must be between 100 ms and 60 s".to_owned(),
            );
        }

        let holder_id = generate_opaque_id()
            .map_err(|_| "generate recording provider worker lease holder id".to_owned())?
            .as_str()
            .to_owned();
        let now_unix_ms = runtime_now_unix_ms()?;
        let acquired = self
            .store
            .try_acquire_runtime_worker_lease(
                RECORDING_PROVIDER_WORKER_KIND,
                &holder_id,
                now_unix_ms,
                RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("acquire recording provider worker lease: {error:?}"))?;
        if !acquired {
            return Err("another recording provider worker holds the durable lease".to_owned());
        }

        let mut lease_guard =
            RecordingProviderWorkerLeaseGuard::new(Arc::clone(&self.store), holder_id.clone());
        let provider_registration =
            self.register_recording_provider(Arc::clone(&provider), &holder_id)?;

        println!(
            "UCR_RECORDING_PROVIDER_WORKER_READY provider={} poll_interval_ms={}",
            provider.provider_id(),
            poll_interval.as_millis()
        );

        loop {
            self.renew_recording_provider_worker_lease(&holder_id)?;
            let now_unix_ms = runtime_now_unix_ms()?;
            let recovered = recover_recording_provider_ready_events_once(
                self.store.as_ref(),
                now_unix_ms,
                MAX_RECORDING_PROVIDER_OPERATION_BATCH,
                |request, ready_at_unix_ms, recovered_after_upgrade| {
                    self.recording_provider_ready_event(
                        request,
                        ready_at_unix_ms,
                        recovered_after_upgrade,
                    )
                },
            )
            .map_err(|error| format!("recover recording provider ready events: {error:?}"))?;
            let sweep = dispatch_recording_provider_operations_with_ready_once(
                self.store.as_ref(),
                provider.as_ref(),
                now_unix_ms,
                MAX_RECORDING_PROVIDER_OPERATION_BATCH,
                |request, ready_at_unix_ms, recovered_after_upgrade| {
                    self.recording_provider_ready_event(
                        request,
                        ready_at_unix_ms,
                        recovered_after_upgrade,
                    )
                },
            )
            .map_err(|error| format!("dispatch recording provider operations: {error:?}"))?;
            if recovered > 0 || sweep.examined > 0 {
                println!(
                    "UCR_RECORDING_PROVIDER_SWEEP recovered_ready={} examined={} applied={} retried={} failed={}",
                    recovered, sweep.examined, sweep.applied, sweep.retried, sweep.failed
                );
            }

            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| format!("recording provider shutdown signal: {error}"))?;
                    drop(provider_registration);
                    lease_guard.release()?;
                    println!("UCR_RECORDING_PROVIDER_WORKER_STOPPED");
                    return Ok(());
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
        }
    }

    fn renew_recording_provider_worker_lease(&self, holder_id: &str) -> Result<(), String> {
        let now_unix_ms = runtime_now_unix_ms()?;
        let renewed = self
            .store
            .renew_runtime_worker_lease(
                RECORDING_PROVIDER_WORKER_KIND,
                holder_id,
                now_unix_ms,
                RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("renew recording provider worker lease: {error:?}"))?;
        if renewed {
            Ok(())
        } else {
            Err("recording provider worker durable lease was lost or expired".to_owned())
        }
    }

    /// Runs the durable finite-retention executor for Recording lifecycle state.
    ///
    /// The worker owns no recording/media state. It only discovers bounded due snapshots and
    /// delegates each candidate to the canonical atomic expiry+Event transition. A durable worker
    /// lease prevents concurrent active workers against the same `SQLite` store.
    ///
    /// # Errors
    /// Rejects unsafe polling intervals, lease loss, clock failures, and durable-store errors.
    pub async fn run_recording_retention_worker(
        self: Arc<Self>,
        poll_interval: Duration,
    ) -> Result<(), String> {
        if !(MIN_RECORDING_RETENTION_POLL_INTERVAL..=MAX_RECORDING_RETENTION_POLL_INTERVAL)
            .contains(&poll_interval)
        {
            return Err(
                "recording retention poll interval must be between 100 ms and 60 s".to_owned(),
            );
        }

        let holder_id = generate_opaque_id()
            .map_err(|_| "generate recording retention worker lease holder id".to_owned())?
            .as_str()
            .to_owned();
        let now_unix_ms = runtime_now_unix_ms()?;
        let acquired = self
            .store
            .try_acquire_runtime_worker_lease(
                RECORDING_RETENTION_WORKER_KIND,
                &holder_id,
                now_unix_ms,
                RECORDING_RETENTION_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("acquire recording retention worker lease: {error:?}"))?;
        if !acquired {
            return Err("another recording retention worker holds the durable lease".to_owned());
        }

        println!(
            "UCR_RECORDING_RETENTION_WORKER_READY poll_interval_ms={}",
            poll_interval.as_millis()
        );

        loop {
            if let Err(error) = self.renew_recording_retention_worker_lease(&holder_id) {
                let _ = self
                    .store
                    .release_runtime_worker_lease(RECORDING_RETENTION_WORKER_KIND, &holder_id);
                return Err(error);
            }
            let now_unix_ms = match runtime_now_unix_ms() {
                Ok(now_unix_ms) => now_unix_ms,
                Err(error) => {
                    let _ = self
                        .store
                        .release_runtime_worker_lease(RECORDING_RETENTION_WORKER_KIND, &holder_id);
                    return Err(error);
                }
            };
            let sweep = match expire_due_recordings_once(
                self.store.as_ref(),
                now_unix_ms,
                MAX_RECORDING_RETENTION_BATCH,
            ) {
                Ok(sweep) => sweep,
                Err(error) => {
                    let _ = self
                        .store
                        .release_runtime_worker_lease(RECORDING_RETENTION_WORKER_KIND, &holder_id);
                    return Err(format!("expire due recordings: {error:?}"));
                }
            };
            if sweep.examined > 0 {
                println!(
                    "UCR_RECORDING_RETENTION_SWEEP examined={} expired={} stale={}",
                    sweep.examined, sweep.expired, sweep.stale
                );
            }

            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    if let Err(error) = result {
                        let _ = self.store.release_runtime_worker_lease(
                            RECORDING_RETENTION_WORKER_KIND,
                            &holder_id,
                        );
                        return Err(format!("recording retention shutdown signal: {error}"));
                    }
                    self.store
                        .release_runtime_worker_lease(RECORDING_RETENTION_WORKER_KIND, &holder_id)
                        .map_err(|error| format!("release recording retention worker lease: {error:?}"))?;
                    println!("UCR_RECORDING_RETENTION_WORKER_STOPPED");
                    return Ok(());
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
        }
    }

    fn renew_recording_retention_worker_lease(&self, holder_id: &str) -> Result<(), String> {
        let now_unix_ms = runtime_now_unix_ms()?;
        let renewed = self
            .store
            .renew_runtime_worker_lease(
                RECORDING_RETENTION_WORKER_KIND,
                holder_id,
                now_unix_ms,
                RECORDING_RETENTION_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("renew recording retention worker lease: {error:?}"))?;
        if renewed {
            Ok(())
        } else {
            Err("recording retention worker durable lease was lost or expired".to_owned())
        }
    }

    fn dispatch_webhook_sweep(
        &self,
        clock: SystemEventDeliveryClock,
        sink: &HardenedWebhookSink<SystemWebhookDnsResolver, NativeTlsWebhookExecutor>,
        holder_id: &str,
    ) -> Result<WebhookWorkerSweep, String> {
        self.renew_webhook_worker_lease(holder_id)?;
        let dispatcher = EventWebhookDispatcher::new(&clock, self.store.as_ref(), sink);
        let mut after = None;
        let mut sweep = WebhookWorkerSweep::default();

        loop {
            let targets = self
                .store
                .service_webhook_dispatch_targets(after.as_ref(), WEBHOOK_DISPATCH_TARGET_PAGE)
                .map_err(|error| format!("enumerate durable webhook targets: {error:?}"))?;
            if targets.is_empty() {
                break;
            }

            for (scope, subscription_id) in &targets {
                self.renew_webhook_worker_lease(holder_id)?;
                sweep.targets = sweep.targets.saturating_add(1);
                match dispatcher.dispatch_once(scope, subscription_id) {
                    Ok(WebhookDispatchOutcome::Delivered) => {
                        sweep.delivered = sweep.delivered.saturating_add(1);
                    }
                    Ok(WebhookDispatchOutcome::RetryScheduled) => {
                        sweep.retry_scheduled = sweep.retry_scheduled.saturating_add(1);
                    }
                    Ok(WebhookDispatchOutcome::DeadLettered) => {
                        sweep.dead_lettered = sweep.dead_lettered.saturating_add(1);
                    }
                    Ok(
                        WebhookDispatchOutcome::Idle | WebhookDispatchOutcome::RetryAfter { .. },
                    ) => {}
                    Err(
                        DurableStoreError::InvalidRecord
                        | DurableStoreError::Conflict
                        | DurableStoreError::PermissionDenied,
                    ) => {
                        sweep.rejected = sweep.rejected.saturating_add(1);
                    }
                    Err(error) => {
                        return Err(format!("dispatch durable webhook target: {error:?}"));
                    }
                }
            }

            if targets.len() < WEBHOOK_DISPATCH_TARGET_PAGE {
                break;
            }
            after = targets.last().cloned();
        }

        Ok(sweep)
    }

    fn renew_webhook_worker_lease(&self, holder_id: &str) -> Result<(), String> {
        let now_unix_ms = runtime_now_unix_ms()?;
        let renewed = self
            .store
            .renew_runtime_worker_lease(
                WEBHOOK_DELIVERY_WORKER_KIND,
                holder_id,
                now_unix_ms,
                WEBHOOK_WORKER_LEASE_DURATION_MS,
            )
            .map_err(|error| format!("renew webhook worker durable lease: {error:?}"))?;
        if renewed {
            Ok(())
        } else {
            Err("webhook worker durable lease was lost or expired".to_owned())
        }
    }

    /// Serves the existing public UCR gRPC contract as a durable local daemon.
    ///
    /// Phase 45 deliberately refuses non-loopback plaintext binds. A future remote-service mode
    /// requires an explicit authenticated TLS/public-listener boundary rather than silently
    /// widening this local IPC surface.
    ///
    /// # Errors
    /// Returns explicit bind, storage, or gRPC server errors.
    pub async fn serve(self: Arc<Self>, bind: SocketAddr) -> Result<(), String> {
        self.serve_api(bind, None, None).await
    }

    /// Serves the canonical API plus the private operator API on a separate loopback listener.
    ///
    /// # Errors
    /// Returns explicit bind, storage, or gRPC server errors.
    pub async fn serve_with_operator(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: SocketAddr,
    ) -> Result<(), String> {
        self.serve_api(bind, None, Some(operator_bind)).await
    }

    /// Serves the canonical API with verifier-only machine Bearer support.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_with_machine_bearer(
        self: Arc<Self>,
        bind: SocketAddr,
        machine_bearer: MachineBearerRuntimeConfig,
    ) -> Result<(), String> {
        self.serve_api(bind, Some(machine_bearer), None).await
    }

    /// Serves the canonical API with machine Bearer support and a separately bound private
    /// operator API.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_with_machine_bearer_and_operator(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: SocketAddr,
        machine_bearer: MachineBearerRuntimeConfig,
    ) -> Result<(), String> {
        self.serve_api(bind, Some(machine_bearer), Some(operator_bind))
            .await
    }

    async fn serve_api(
        self: Arc<Self>,
        bind: SocketAddr,
        machine_bearer: Option<MachineBearerRuntimeConfig>,
        operator_bind: Option<SocketAddr>,
    ) -> Result<(), String> {
        validate_local_bind(bind)?;
        let diagnostics = self.diagnostics()?;
        if diagnostics.storage_health != StorageHealth::Healthy {
            return Err("production runtime refuses unhealthy storage".to_owned());
        }

        let listener = TcpListener::bind(bind)
            .await
            .map_err(|error| format!("bind local runtime API: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("resolve local runtime API: {error}"))?;
        println!("UCR_RUNTIME_READY endpoint=http://{address}");
        println!("UCR_RUNTIME_MODE={RUNTIME_MODE} storage=sqlite auth=required test_mode=false");

        let incoming = grpc_incoming(listener);
        let operator_incoming = match operator_bind {
            Some(operator_bind) => Some(
                bind_private_operator_listener(bind, operator_bind, "api")
                    .await?
                    .0,
            ),
            None => None,
        };
        let clock = Arc::new(SystemServiceQuotaClock);
        let event_clock = Arc::new(SystemEventDeliveryClock);
        let store = Arc::clone(&self.store);
        let authorization = Arc::clone(&self.store);
        let conference_state = Arc::new(ConferenceRuntimeState::new());
        let operator_health = Arc::new(ProductionOperatorHealthSource::basic(
            Arc::clone(&store),
            Arc::clone(&self.recording_provider),
        ));
        let public_server = serve_api_public_services(
            clock,
            event_clock,
            store,
            authorization,
            conference_state,
            machine_bearer,
            incoming,
        );

        match operator_incoming {
            Some(operator_incoming) => {
                let operator_server =
                    serve_basic_operator_services(operator_health, operator_incoming);
                tokio::try_join!(public_server, operator_server)
                    .map(|_| ())
                    .map_err(|error| format!("local runtime/operator API server: {error}"))
            }
            None => public_server
                .await
                .map_err(|error| format!("local runtime API server: {error}")),
        }
    }

    /// Serves the canonical machine-auth gRPC service on a loopback-only listener.
    ///
    /// The signing key is deployment-owned and stable across restart. Public OAuth2/JWKS
    /// reachability belongs to a separate trusted HTTPS gateway; this method never exposes
    /// plaintext remotely.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_machine_auth(
        self: Arc<Self>,
        bind: SocketAddr,
        config: MachineAuthRuntimeConfig,
    ) -> Result<(), String> {
        self.serve_machine_auth_inner(bind, None, config).await
    }

    /// Serves machine-auth plus the private operator API on a separate loopback listener.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_machine_auth_with_operator(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: SocketAddr,
        config: MachineAuthRuntimeConfig,
    ) -> Result<(), String> {
        self.serve_machine_auth_inner(bind, Some(operator_bind), config)
            .await
    }

    async fn serve_machine_auth_inner(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: Option<SocketAddr>,
        config: MachineAuthRuntimeConfig,
    ) -> Result<(), String> {
        validate_local_bind(bind)?;
        if self.diagnostics()?.storage_health != StorageHealth::Healthy {
            return Err("production runtime refuses unhealthy storage".to_owned());
        }

        let listener = TcpListener::bind(bind)
            .await
            .map_err(|error| format!("bind local machine-auth API: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("resolve local machine-auth API: {error}"))?;
        println!("UCR_MACHINE_AUTH_READY endpoint=http://{address} tls_edge=required");
        println!("UCR_RUNTIME_MODE={RUNTIME_MODE} machine_auth=true test_mode=false");

        let incoming = grpc_incoming(listener);
        let operator_incoming = match operator_bind {
            Some(operator_bind) => Some(
                bind_private_operator_listener(bind, operator_bind, "machine-auth")
                    .await?
                    .0,
            ),
            None => None,
        };
        let clock = Arc::new(SystemServiceQuotaClock);
        let store = Arc::clone(&self.store);
        let operator_health = Arc::new(ProductionOperatorHealthSource::basic(
            Arc::clone(&store),
            Arc::clone(&self.recording_provider),
        ));
        let service = match config.signing {
            MachineAuthSigningConfig::Static {
                signing_key,
                verification_keys,
            } => GrpcMachineAuthService::new(
                clock,
                Arc::clone(&store),
                store,
                signing_key,
                verification_keys,
                config.policy,
                config.discovery,
            ),
            MachineAuthSigningConfig::Provider { provider, handle } => {
                GrpcMachineAuthService::with_secret_provider(
                    clock,
                    Arc::clone(&store),
                    store,
                    provider,
                    handle,
                    config.policy,
                    config.discovery,
                )?
            }
        };

        let public_server = Server::builder()
            .add_service(machine_auth_service_server(service))
            .serve_with_incoming(incoming);
        match operator_incoming {
            Some(operator_incoming) => {
                let operator_server =
                    serve_basic_operator_services(operator_health, operator_incoming);
                tokio::try_join!(public_server, operator_server)
                    .map(|_| ())
                    .map_err(|error| format!("local machine-auth/operator API server: {error}"))
            }
            None => public_server
                .await
                .map_err(|error| format!("local machine-auth API server: {error}")),
        }
    }

    /// Serves the canonical API plus Conference join and Realtime media on a loopback-only
    /// listener. Public reachability belongs to a separate authenticated TLS reverse proxy or
    /// gateway; this method never opens plaintext on a non-loopback address.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_realtime(
        self: Arc<Self>,
        bind: SocketAddr,
        config: RealtimeRuntimeConfig,
    ) -> Result<(), String> {
        Box::pin(self.serve_realtime_inner(bind, None, config, None)).await
    }

    /// Serves realtime plus a separately bound private operator/SFU placement API.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_realtime_with_operator(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: SocketAddr,
        config: RealtimeRuntimeConfig,
    ) -> Result<(), String> {
        Box::pin(self.serve_realtime_inner(bind, Some(operator_bind), config, None)).await
    }

    /// Serves realtime plus Universal Conference with verifier-only machine Bearer support.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_realtime_with_machine_bearer(
        self: Arc<Self>,
        bind: SocketAddr,
        config: RealtimeRuntimeConfig,
        machine_bearer: MachineBearerRuntimeConfig,
    ) -> Result<(), String> {
        Box::pin(self.serve_realtime_inner(bind, None, config, Some(machine_bearer))).await
    }

    /// Serves realtime with machine Bearer support and a separately bound private operator/SFU
    /// placement API.
    ///
    /// # Errors
    /// Returns explicit configuration, bind, storage, or gRPC server errors.
    pub async fn serve_realtime_with_machine_bearer_and_operator(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: SocketAddr,
        config: RealtimeRuntimeConfig,
        machine_bearer: MachineBearerRuntimeConfig,
    ) -> Result<(), String> {
        Box::pin(self.serve_realtime_inner(bind, Some(operator_bind), config, Some(machine_bearer)))
            .await
    }

    async fn serve_realtime_inner(
        self: Arc<Self>,
        bind: SocketAddr,
        operator_bind: Option<SocketAddr>,
        config: RealtimeRuntimeConfig,
        machine_bearer: Option<MachineBearerRuntimeConfig>,
    ) -> Result<(), String> {
        if config.sfu_placement_media.is_some() && !config.sfu_placement_lifecycle {
            return Err(
                "SFU placement media routing requires the placement lifecycle gate".to_owned(),
            );
        }
        let (incoming, operator_incoming) = self
            .prepare_realtime_listeners(bind, operator_bind, config.sfu_placement_lifecycle)
            .await?;
        let resolved_operator_endpoint = operator_incoming.as_ref().map(|(_, address)| *address);
        let PreparedRealtimeRuntime {
            clock,
            event_clock,
            store,
            authorization,
            conference_state,
            runtime_capabilities,
            sfu_node_media_config,
            sfu_placement_service,
            realtime_service,
            sfu_expiry_task,
            cleanup_task,
            bridge_task,
            sfu_node_media_service,
            operator_health,
            join_issuer,
        } = self.prepare_realtime_runtime(config, resolved_operator_endpoint)?;

        let recording_provider_resolver: Arc<dyn RecordingMediaProviderResolver> =
            Arc::new(RuntimeRecordingProviderResolver {
                store: Arc::clone(&store),
                registry: Arc::clone(&self.recording_provider),
            });
        let first_party_config = first_party_web::Configuration::from_env()?;
        let first_party_store = Arc::clone(&store);
        let first_party_issuer = Arc::clone(&join_issuer);
        // Share the exact configured Realtime/provider owner with the BFF so
        // a terminal first-party Direct Call can await the same close/retry
        // boundary used by the gRPC cleanup worker.
        let first_party_realtime_service = realtime_service.clone();
        let first_party_listener = async move {
            if let Some(config) = first_party_config {
                first_party_web::serve(
                    config,
                    first_party_store,
                    first_party_issuer,
                    first_party_realtime_service,
                )
                .await
            } else {
                std::future::pending::<Result<(), String>>().await
            }
        };
        let services = RealtimeServerServices {
            clock,
            event_clock,
            store,
            authorization,
            conference_state,
            runtime_capabilities,
            join_issuer,
            machine_bearer,
            recording_provider_resolver,
            realtime_service,
        };
        let public_server = serve_realtime_services(services, incoming);
        let public_and_operator = async move {
            match operator_incoming {
                Some((operator_incoming, _operator_endpoint)) => {
                    let operator_server = serve_realtime_operator_services(
                        operator_health,
                        sfu_placement_service,
                        operator_incoming,
                    );
                    tokio::try_join!(public_server, operator_server)
                        .map(|_| ())
                        .map_err(|error| format!("local realtime/operator API server: {error}"))
                }
                None => public_server
                    .await
                    .map_err(|error| format!("local realtime API server: {error}")),
            }
        };
        let public_and_first_party =
            async move { tokio::try_join!(public_and_operator, first_party_listener).map(|_| ()) };
        // Keep the composed public/first-party listener future off the stack: the
        // first-party route tree makes this future large even before SFU is enabled.
        let public_and_first_party = Box::pin(public_and_first_party);
        let server_result = match (sfu_node_media_config, sfu_node_media_service) {
            (Some(config), Some(service)) => tokio::try_join!(
                public_and_first_party,
                serve_sfu_node_media_services(config, service)
            )
            .map(|_| ()),
            (None, None) => public_and_first_party.await,
            _ => Err("SFU node media runtime configuration mismatch".to_owned()),
        };
        bridge_task.abort();
        cleanup_task.abort();
        if let Some(task) = sfu_expiry_task {
            task.abort();
        }
        server_result
    }

    fn prepare_realtime_runtime(
        &self,
        config: RealtimeRuntimeConfig,
        resolved_operator_endpoint: Option<SocketAddr>,
    ) -> Result<PreparedRealtimeRuntime, String> {
        let clock = Arc::new(SystemServiceQuotaClock);
        let event_clock = Arc::new(SystemEventDeliveryClock);
        let store = Arc::clone(&self.store);
        let authorization = Arc::clone(&self.store);
        let conference_state = Arc::new(ConferenceRuntimeState::new());
        let runtime_capabilities = config.universal_conference_capabilities();
        let sfu_node_media_config = config.sfu_node_media.clone();
        let sfu_placement_lifecycle = config.sfu_placement_lifecycle;
        let sfu_placement_media_config = config.sfu_placement_media.clone();
        let dependencies = realtime_dependencies(config)?;
        let join_issuer = Arc::clone(&dependencies.join_issuer);
        let registry = Arc::clone(&dependencies.registry);
        let sfu_cluster = Arc::new(Mutex::new(SfuClusterDirectory::default()));
        let operator_health = realtime_operator_health(
            &store,
            &registry,
            &dependencies.live_provider,
            runtime_capabilities.turn,
            &sfu_cluster,
            &self.recording_provider,
        );
        let lifecycle_placement_policy =
            sfu_placement_media_config
                .as_ref()
                .map(|config| SfuPlacementPolicy {
                    preferred_region: config.policy.preferred_region.clone(),
                    allow_cross_region_failover: config.policy.allow_cross_region_failover,
                });
        let sfu_placement_service = if let Some(policy) = lifecycle_placement_policy {
            GrpcSfuPlacementService::with_lifecycle_policy(
                Arc::clone(&clock),
                Arc::clone(&sfu_cluster),
                policy,
            )
        } else {
            GrpcSfuPlacementService::new(Arc::clone(&clock), Arc::clone(&sfu_cluster))
        };
        let recording_media_observer: Arc<dyn RealtimeValidatedMediaObserver> =
            Arc::new(RuntimeRecordingMediaObserver {
                store: Arc::clone(&store),
                recording_provider: Arc::clone(&self.recording_provider),
            });
        let realtime_service = GrpcRealtimeService::with_webrtc(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
            Arc::clone(&join_issuer),
            Arc::clone(&registry),
            Arc::clone(&conference_state),
            dependencies.webrtc,
        )
        .with_mls_bootstrap_store(Arc::clone(&store))
        .with_mls_admission_store(Arc::clone(&store))
        .with_validated_media_observer(recording_media_observer);
        let (realtime_service, sfu_expiry_task) = configure_sfu_placement_lifecycle(
            realtime_service,
            &sfu_placement_service,
            sfu_placement_lifecycle,
        );
        let realtime_service = configure_sfu_placement_media_router(
            realtime_service,
            resolved_operator_endpoint,
            sfu_placement_media_config,
        )?;
        let cleanup_task = spawn_realtime_cleanup_worker(&realtime_service);
        if ucr_webrtc::rtp_media_transport_enabled_from_env() {
            install_encrypted_rtp_route_authority(
                &registry,
                &realtime_service,
                dependencies.live_provider.route_refresh_signal(),
            );
        }
        let bridge_task = spawn_webrtc_e2ee_bridge(
            dependencies.e2ee_ingress,
            &dependencies.live_provider,
            &registry,
            &realtime_service,
        );
        let sfu_node_media_service = sfu_node_media_config.as_ref().map(|_| {
            let sink: Arc<dyn SfuForwardSink> = Arc::new(WebRtcE2eeForwardSink {
                registry: Arc::clone(&registry),
                provider: Arc::clone(&dependencies.live_provider),
                source_authority: None,
            });
            GrpcSfuNodeMediaService::new(Arc::clone(&authorization), Arc::clone(&store), sink)
        });

        Ok(PreparedRealtimeRuntime {
            clock,
            event_clock,
            store,
            authorization,
            conference_state,
            runtime_capabilities,
            sfu_node_media_config,
            sfu_placement_service,
            realtime_service,
            sfu_expiry_task,
            cleanup_task,
            bridge_task,
            sfu_node_media_service,
            operator_health,
            join_issuer,
        })
    }

    async fn prepare_realtime_listeners(
        &self,
        bind: SocketAddr,
        operator_bind: Option<SocketAddr>,
        sfu_placement_lifecycle: bool,
    ) -> Result<(TcpIncoming, Option<(TcpIncoming, SocketAddr)>), String> {
        validate_local_bind(bind)?;
        if sfu_placement_lifecycle && operator_bind.is_none() {
            return Err(
                "SFU placement lifecycle requires the private realtime operator plane".to_owned(),
            );
        }
        if self.diagnostics()?.storage_health != StorageHealth::Healthy {
            return Err("production runtime refuses unhealthy storage".to_owned());
        }

        let listener = TcpListener::bind(bind)
            .await
            .map_err(|error| format!("bind local realtime API: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("resolve local realtime API: {error}"))?;
        println!("UCR_REALTIME_READY endpoint=http://{address}");
        println!("UCR_RUNTIME_MODE={RUNTIME_MODE} realtime=true tls_edge=required test_mode=false");
        let incoming = grpc_incoming(listener);
        let operator_incoming = bind_realtime_operator_listener(bind, operator_bind).await?;
        Ok((incoming, operator_incoming))
    }
}

async fn bind_realtime_operator_listener(
    public_bind: SocketAddr,
    operator_bind: Option<SocketAddr>,
) -> Result<Option<(TcpIncoming, SocketAddr)>, String> {
    let Some(operator_bind) = operator_bind else {
        return Ok(None);
    };
    bind_private_operator_listener(public_bind, operator_bind, "realtime")
        .await
        .map(Some)
}

// Plan administration uses the durable owner without requiring possession of a
// recovery secret. Execution must remain unavailable until the host supplies
// real independent proof providers; ordinary service permissions are not proof.
#[derive(Debug)]
struct UnconfiguredRecoveryProofProvider;

impl RecoveryAuthorityVerifier for UnconfiguredRecoveryProofProvider {
    fn verify_authority(
        &self,
        _plan: &RecoveryPlan,
        _request: &RecoveryRequest,
    ) -> Result<(), RecoveryAuthorityVerificationError> {
        Err(RecoveryAuthorityVerificationError::Unavailable)
    }
}

impl DeviceReverificationVerifier for UnconfiguredRecoveryProofProvider {
    fn verify_reverification(
        &self,
        _device: &DeviceDescriptor,
    ) -> Result<(), DeviceReverificationVerificationError> {
        Err(DeviceReverificationVerificationError::Unavailable)
    }
}

async fn serve_api_public_services(
    clock: Arc<SystemServiceQuotaClock>,
    event_clock: Arc<SystemEventDeliveryClock>,
    store: Arc<SqliteLocalStore>,
    authorization: Arc<SqliteLocalStore>,
    conference_state: Arc<ConferenceRuntimeState>,
    machine_bearer: Option<MachineBearerRuntimeConfig>,
    incoming: TcpIncoming,
) -> Result<(), tonic::transport::Error> {
    let mut universal_service = GrpcUniversalConferenceService::with_state(
        Arc::clone(&clock),
        Arc::clone(&authorization),
        Arc::clone(&store),
        Arc::clone(&conference_state),
    );
    let attachment_service =
        configured_attachment_service(&clock, &authorization, &store, machine_bearer.as_ref());
    if let Some(config) = machine_bearer {
        match config.verification {
            MachineBearerVerificationConfig::Static(keys) => {
                universal_service = universal_service.with_machine_bearer_auth(keys, config.policy);
            }
            MachineBearerVerificationConfig::Provider(provider) => {
                universal_service =
                    universal_service.with_machine_bearer_auth_provider(provider, config.policy);
            }
        }
    }

    Server::builder()
        .add_service(integration_service_server(GrpcIntegrationService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(attachment_service_server(attachment_service))
        .add_service(recovery_service_server(GrpcRecoveryService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
            Arc::new(UnconfiguredRecoveryProofProvider),
            Arc::new(UnconfiguredRecoveryProofProvider),
        )))
        .add_service(group_service_server(GrpcGroupService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(device_service_server(GrpcDeviceService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(sync_service_server(GrpcSyncService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(call_service_server(GrpcCallService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(conference_service_server(
            GrpcConferenceService::with_state(
                Arc::clone(&clock),
                Arc::clone(&authorization),
                Arc::clone(&store),
                Arc::clone(&conference_state),
            ),
        ))
        .add_service(universal_conference_service_server(universal_service))
        .add_service(event_service_server(GrpcEventService::new(
            Arc::clone(&clock),
            event_clock,
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(store_forward_service_server(GrpcStoreForwardService::new(
            clock,
            authorization,
            store,
        )))
        .serve_with_incoming(incoming)
        .await
}

struct RealtimeServerServices {
    clock: Arc<SystemServiceQuotaClock>,
    event_clock: Arc<SystemEventDeliveryClock>,
    store: Arc<SqliteLocalStore>,
    authorization: Arc<SqliteLocalStore>,
    conference_state: Arc<ConferenceRuntimeState>,
    runtime_capabilities: UniversalConferenceRuntimeCapabilities,
    join_issuer: Arc<JoinTokenIssuer>,
    machine_bearer: Option<MachineBearerRuntimeConfig>,
    recording_provider_resolver: Arc<dyn RecordingMediaProviderResolver>,
    realtime_service:
        GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
}

async fn serve_realtime_services(
    services: RealtimeServerServices,
    incoming: TcpIncoming,
) -> Result<(), tonic::transport::Error> {
    let RealtimeServerServices {
        clock,
        event_clock,
        store,
        authorization,
        conference_state,
        runtime_capabilities,
        join_issuer,
        machine_bearer,
        recording_provider_resolver,
        realtime_service,
    } = services;
    let mut universal_service =
        GrpcUniversalConferenceService::with_state_join_issuer_and_runtime_capabilities(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
            Arc::clone(&conference_state),
            Arc::clone(&join_issuer),
            runtime_capabilities,
        );
    let mut recording_service = GrpcRecordingService::new(
        Arc::clone(&clock),
        Arc::clone(&authorization),
        Arc::clone(&store),
        Arc::clone(&join_issuer),
        runtime_capabilities.recording,
    )
    .with_recording_provider_resolver(recording_provider_resolver);
    let attachment_service =
        configured_attachment_service(&clock, &authorization, &store, machine_bearer.as_ref());
    (universal_service, recording_service) =
        apply_realtime_machine_bearer(universal_service, recording_service, machine_bearer);

    Server::builder()
        .add_service(integration_service_server(GrpcIntegrationService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(attachment_service_server(attachment_service))
        .add_service(recovery_service_server(GrpcRecoveryService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
            Arc::new(UnconfiguredRecoveryProofProvider),
            Arc::new(UnconfiguredRecoveryProofProvider),
        )))
        .add_service(group_service_server(GrpcGroupService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(device_service_server(GrpcDeviceService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(sync_service_server(GrpcSyncService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(call_service_server(GrpcCallService::new(
            Arc::clone(&clock),
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(conference_service_server(
            GrpcConferenceService::with_state_and_join_issuer(
                Arc::clone(&clock),
                Arc::clone(&authorization),
                Arc::clone(&store),
                Arc::clone(&conference_state),
                Arc::clone(&join_issuer),
            ),
        ))
        .add_service(realtime_service_server(realtime_service))
        .add_service(universal_conference_service_server(universal_service))
        .add_service(recording_service_server(recording_service))
        .add_service(event_service_server(GrpcEventService::new(
            Arc::clone(&clock),
            event_clock,
            Arc::clone(&authorization),
            Arc::clone(&store),
        )))
        .add_service(store_forward_service_server(GrpcStoreForwardService::new(
            clock,
            authorization,
            store,
        )))
        .serve_with_incoming(incoming)
        .await
}

/// The one way runtime gRPC listeners accept connections. `serve_with_incoming`
/// ignores the builder's `tcp_nodelay`, so it is set here: gRPC responses are
/// several HTTP/2 frame writes and Nagle would hold them for the peer's delayed
/// ACK (~40 ms on Linux, up to 200 ms on Windows) on every call-setup request.
fn grpc_incoming(listener: TcpListener) -> TcpIncoming {
    TcpIncoming::from(listener).with_nodelay(Some(true))
}

async fn bind_private_operator_listener(
    public_bind: SocketAddr,
    operator_bind: SocketAddr,
    mode: &str,
) -> Result<(TcpIncoming, SocketAddr), String> {
    validate_local_bind(operator_bind)?;
    if public_bind == operator_bind && public_bind.port() != 0 {
        return Err("operator bind must be different from the public runtime bind".to_owned());
    }
    let listener = TcpListener::bind(operator_bind)
        .await
        .map_err(|error| format!("bind private operator API: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("resolve private operator API: {error}"))?;
    println!("UCR_OPERATOR_READY endpoint=http://{address} mode={mode} private=true");
    Ok((grpc_incoming(listener), address))
}

async fn serve_sfu_node_media_services(
    config: SfuNodeMediaRuntimeConfig,
    service: GrpcSfuNodeMediaService<SqliteLocalStore, SqliteLocalStore>,
) -> Result<(), String> {
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|error| format!("bind private SFU node media listener: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("resolve private SFU node media listener: {error}"))?;
    println!("UCR_SFU_NODE_MEDIA_READY endpoint=https://{address} private=true mtls=required");
    serve_sfu_node_media_listener(config, service, listener).await
}

#[derive(Debug)]
struct SfuNodeMediaConnection {
    stream: TcpStream,
    closed: Option<oneshot::Sender<()>>,
}

impl SfuNodeMediaConnection {
    fn new(stream: TcpStream, closed: oneshot::Sender<()>) -> Self {
        Self {
            stream,
            closed: Some(closed),
        }
    }
}

impl Drop for SfuNodeMediaConnection {
    fn drop(&mut self) {
        if let Some(closed) = self.closed.take() {
            let _ = closed.send(());
        }
    }
}

impl Connected for SfuNodeMediaConnection {
    type ConnectInfo = <TcpStream as Connected>::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.stream.connect_info()
    }
}

impl AsyncRead for SfuNodeMediaConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for SfuNodeMediaConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, buffer)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

async fn serve_sfu_node_media_listener(
    config: SfuNodeMediaRuntimeConfig,
    service: GrpcSfuNodeMediaService<SqliteLocalStore, SqliteLocalStore>,
    listener: TcpListener,
) -> Result<(), String> {
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| format!("accept private SFU node media connection: {error}"))?;
        let connection_config = config.clone();
        let connection_service = service.clone();
        tokio::spawn(async move {
            let mut server = match connection_config.tls_server() {
                Ok(server) => server,
                Err(error) => {
                    eprintln!("ucr-runtime: reject SFU node media connection: {error}");
                    return;
                }
            };
            let (closed_tx, closed_rx) = oneshot::channel();
            let connection = SfuNodeMediaConnection::new(stream, closed_tx);
            let incoming = tokio_stream::once(Ok::<_, std::io::Error>(connection)).chain(
                tokio_stream::pending::<Result<SfuNodeMediaConnection, std::io::Error>>(),
            );
            if let Err(error) = server
                .add_service(sfu_node_media_service_server(connection_service))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = closed_rx.await;
                })
                .await
            {
                eprintln!("ucr-runtime: SFU node media connection closed: {error}");
            }
        });
    }
}

async fn serve_basic_operator_services(
    operator_health: Arc<ProductionOperatorHealthSource>,
    incoming: TcpIncoming,
) -> Result<(), tonic::transport::Error> {
    Server::builder()
        .add_service(operator_runtime_service_server(
            GrpcOperatorRuntimeService::new(operator_health),
        ))
        .serve_with_incoming(incoming)
        .await
}

async fn serve_realtime_operator_services(
    operator_health: Arc<ProductionOperatorHealthSource>,
    sfu_placement_service: GrpcSfuPlacementService<SystemServiceQuotaClock>,
    incoming: TcpIncoming,
) -> Result<(), tonic::transport::Error> {
    Server::builder()
        .add_service(operator_runtime_service_server(
            GrpcOperatorRuntimeService::new(operator_health),
        ))
        .add_service(sfu_placement_service_server(sfu_placement_service))
        .serve_with_incoming(incoming)
        .await
}

fn configured_attachment_service(
    clock: &Arc<SystemServiceQuotaClock>,
    authorization: &Arc<SqliteLocalStore>,
    store: &Arc<SqliteLocalStore>,
    machine_bearer: Option<&MachineBearerRuntimeConfig>,
) -> GrpcAttachmentService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore> {
    let service = GrpcAttachmentService::new(
        Arc::clone(clock),
        Arc::clone(authorization),
        Arc::clone(store),
    );
    match machine_bearer {
        None => service,
        Some(config) => match &config.verification {
            MachineBearerVerificationConfig::Static(keys) => {
                service.with_machine_bearer_auth(Arc::clone(keys), config.policy.clone())
            }
            MachineBearerVerificationConfig::Provider(provider) => service
                .with_machine_bearer_auth_provider(Arc::clone(provider), config.policy.clone()),
        },
    }
}

fn apply_realtime_machine_bearer(
    mut universal_service: GrpcUniversalConferenceService<
        SystemServiceQuotaClock,
        SqliteLocalStore,
        SqliteLocalStore,
    >,
    mut recording_service: GrpcRecordingService<
        SystemServiceQuotaClock,
        SqliteLocalStore,
        SqliteLocalStore,
    >,
    machine_bearer: Option<MachineBearerRuntimeConfig>,
) -> (
    GrpcUniversalConferenceService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    GrpcRecordingService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) {
    if let Some(config) = machine_bearer {
        match config.verification {
            MachineBearerVerificationConfig::Static(keys) => {
                universal_service = universal_service
                    .with_machine_bearer_auth(Arc::clone(&keys), config.policy.clone());
                recording_service = recording_service.with_machine_bearer_auth(keys, config.policy);
            }
            MachineBearerVerificationConfig::Provider(provider) => {
                universal_service = universal_service.with_machine_bearer_auth_provider(
                    Arc::clone(&provider),
                    config.policy.clone(),
                );
                recording_service =
                    recording_service.with_machine_bearer_auth_provider(provider, config.policy);
            }
        }
    }
    (universal_service, recording_service)
}

struct RealtimeRuntimeDependencies {
    join_issuer: Arc<JoinTokenIssuer>,
    registry: Arc<RealtimeSessionRegistry>,
    webrtc: RealtimeWebRtcDependencies,
    live_provider: Arc<LiveWebRtcProvider>,
    e2ee_ingress: tokio::sync::mpsc::Receiver<WebRtcE2eeIngressFrame>,
}

fn realtime_dependencies(
    config: RealtimeRuntimeConfig,
) -> Result<RealtimeRuntimeDependencies, String> {
    let RealtimeRuntimeConfig {
        join_issuer,
        webrtc_config,
        browser_realtime_gateway: _,
        sfu_node_media: _,
        sfu_placement_lifecycle,
        sfu_placement_media: _,
    } = config;
    let (e2ee_ingress_tx, e2ee_ingress) =
        tokio::sync::mpsc::channel(LIVE_WEBRTC_E2EE_INGRESS_CAPACITY);
    let live_provider = Arc::new(
        LiveWebRtcProvider::with_e2ee_ingress(e2ee_ingress_tx)
            .map_err(|error| format!("start live WebRTC provider: {error:?}"))?,
    );
    let provider: Arc<dyn WebRtcProvider> = live_provider.clone();
    let registry = if sfu_placement_lifecycle {
        RealtimeSessionRegistry::with_expired_call_cleanup(
            ucr_realtime::MAX_REALTIME_SESSIONS,
            ucr_realtime::DEFAULT_REALTIME_QUEUE_CAPACITY,
        )
    } else {
        RealtimeSessionRegistry::default()
    };
    Ok(RealtimeRuntimeDependencies {
        join_issuer,
        registry: Arc::new(registry),
        webrtc: RealtimeWebRtcDependencies::new(provider, webrtc_config),
        live_provider,
        e2ee_ingress,
    })
}

#[derive(Debug)]
struct WebRtcE2eeForwardSink {
    registry: Arc<RealtimeSessionRegistry>,
    provider: Arc<LiveWebRtcProvider>,
    source_authority: Option<TransportIngressAuthority>,
}

impl SfuForwardSink for WebRtcE2eeForwardSink {
    fn forward_encrypted(
        &self,
        target: &ucr_model::SfuForwardTarget,
        envelope: &SfuForwardEnvelope,
    ) -> Result<(), SfuForwardSinkError> {
        self.prepare_forward(target, envelope)()
    }

    fn prepare_forward<'a>(
        &'a self,
        target: &'a ucr_model::SfuForwardTarget,
        envelope: &'a SfuForwardEnvelope,
    ) -> ucr_sfu::PreparedSfuForward<'a> {
        // Preparation only obtains immutable offer IDs; it never sends media.
        let prepared = (|| {
            if self
                .source_authority
                .as_ref()
                .is_some_and(|source| !source.is_current())
            {
                return Err(SfuForwardSinkError::Unavailable);
            }
            let sessions = self.recipient_sessions(target, envelope)?;
            let mut offers = Vec::with_capacity(sessions.len());
            for session_id in sessions {
                let offer = self.provider.media_offer_id(&session_id);
                offers.push((session_id, offer));
            }
            Ok(offers)
        })();
        Box::new(move || {
            let offers = prepared?;
            // Session expiry, Leave and recipient replacement must still be
            // checked at actual acceptance; newly joined sessions are not part
            // of this prepared frame.
            let sessions = self.recipient_sessions(target, envelope)?;
            let mut destinations = Vec::with_capacity(offers.len());
            let mut failure = None;
            let mut saw_backpressure = false;
            for (session_id, offer) in offers {
                if !sessions.contains(&session_id) {
                    continue;
                }
                match offer {
                    Ok(offer_id) => destinations.push((session_id, offer_id)),
                    Err(WebRtcProviderError::SessionUnavailable) => {}
                    Err(WebRtcProviderError::CapacityExceeded) => saw_backpressure = true,
                    Err(error) => failure = Some(map_webrtc_sink_error(error)),
                }
            }
            // All admitted peers receive their command before any receipt is
            // awaited. A congested device cannot delay submission to another.
            // The canonical SFU fence remains held through the shared deadline.
            let mut accepted = false;
            let results = match &self.source_authority {
                Some(source) => {
                    self.provider
                        .send_e2ee_fanout_from_transport(&destinations, envelope, source)
                }
                None => self
                    .provider
                    .send_e2ee_fanout_if_offers_match(&destinations, envelope),
            };
            for result in results {
                match result {
                    Ok(()) => accepted = true,
                    Err(WebRtcProviderError::SessionUnavailable) => {}
                    Err(WebRtcProviderError::CapacityExceeded) => saw_backpressure = true,
                    Err(error) => failure = Some(map_webrtc_sink_error(error)),
                }
            }
            if accepted {
                Ok(())
            } else if let Some(error) = failure {
                Err(error)
            } else if saw_backpressure {
                Err(SfuForwardSinkError::Backpressure)
            } else {
                Err(SfuForwardSinkError::Unavailable)
            }
        })
    }
}

impl WebRtcE2eeForwardSink {
    fn recipient_sessions(
        &self,
        target: &ucr_model::SfuForwardTarget,
        envelope: &SfuForwardEnvelope,
    ) -> Result<Vec<ucr_model::SessionId>, SfuForwardSinkError> {
        let now_unix_ms = runtime_now_unix_ms().map_err(|_| SfuForwardSinkError::Unavailable)?;
        let sessions = self
            .registry
            .active_session_ids_for_recipient(
                &envelope.frame.header.scope,
                &envelope.frame.header.call_id,
                &target.recipient,
                now_unix_ms,
            )
            .map_err(|_| SfuForwardSinkError::Unavailable)?;
        if sessions.is_empty() {
            return Err(SfuForwardSinkError::Unavailable);
        }
        Ok(sessions)
    }
}

fn realtime_operator_health(
    store: &Arc<SqliteLocalStore>,
    registry: &Arc<RealtimeSessionRegistry>,
    live_provider: &Arc<LiveWebRtcProvider>,
    turn_configured: bool,
    sfu_cluster: &Arc<Mutex<SfuClusterDirectory>>,
    recording_provider: &RecordingProviderRegistry,
) -> Arc<ProductionOperatorHealthSource> {
    Arc::new(ProductionOperatorHealthSource::realtime(
        Arc::clone(store),
        Arc::clone(registry),
        Arc::clone(live_provider),
        turn_configured,
        Arc::clone(sfu_cluster),
        Arc::clone(recording_provider),
    ))
}

fn configure_sfu_placement_media_router(
    realtime_service: GrpcRealtimeService<
        SystemServiceQuotaClock,
        SqliteLocalStore,
        SqliteLocalStore,
    >,
    operator_bind: Option<SocketAddr>,
    config: Option<SfuPlacementMediaRuntimeConfig>,
) -> Result<GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>, String>
{
    let Some(config) = config else {
        return Ok(realtime_service);
    };
    let operator_endpoint = operator_bind.ok_or_else(|| {
        "SFU placement media routing requires the private realtime operator plane".to_owned()
    })?;
    let router = PlacementAwareSfuNodeRouter::connect_lazy(
        operator_endpoint,
        config.node_tls,
        config.policy,
    )
    .map_err(|error| format!("configure SFU placement media router: {error:?}"))?;
    let router: Arc<dyn RealtimeSfuMediaRouter> = Arc::new(router);
    Ok(realtime_service.with_sfu_media_router(router))
}

fn configure_sfu_placement_lifecycle(
    realtime_service: GrpcRealtimeService<
        SystemServiceQuotaClock,
        SqliteLocalStore,
        SqliteLocalStore,
    >,
    sfu_placement_service: &GrpcSfuPlacementService<SystemServiceQuotaClock>,
    enabled: bool,
) -> (
    GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    Option<tokio::task::JoinHandle<()>>,
) {
    if !enabled {
        return (realtime_service, None);
    }
    let lifecycle: Arc<dyn RealtimeSfuPlacementLifecycle> = Arc::new(sfu_placement_service.clone());
    let realtime_service = realtime_service.with_sfu_placement_lifecycle(lifecycle);
    let task = spawn_sfu_placement_expiry_sweeper(
        realtime_service.clone(),
        DEFAULT_SFU_PLACEMENT_EXPIRY_SWEEP_INTERVAL,
    );
    (realtime_service, Some(task))
}

fn spawn_realtime_cleanup_worker(
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_realtime_cleanup_worker(service.clone()))
}

async fn run_realtime_cleanup_worker(
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) {
    let mut ticker = tokio::time::interval(DEFAULT_REALTIME_CLEANUP_POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first interval tick is immediate. Run the durable Call cleanup on
    // startup too: a terminated Call may predate this realtime process.
    let mut last_grant_sweep: Option<std::time::Instant> = None;
    loop {
        ticker.tick().await;
        // The partial expiry index excludes already-redacted tombstones.
        // Drain all currently available batches without holding a SQLite
        // transaction across yields. A finite per-tick work budget protects
        // the concurrent SFU cleanup; an unfinished backlog retries on the
        // NEXT tick, not after another 30-second retention delay.
        if last_grant_sweep.is_none_or(|last| last.elapsed() >= Duration::from_secs(30)) {
            last_grant_sweep = Some(std::time::Instant::now());
            if let Ok(now_unix_ms) = runtime_now_unix_ms() {
                for batch in 0..16 {
                    match service.prune_expired_join_grants_at(now_unix_ms) {
                        Ok(count) if count < 4096 => break,
                        Ok(_) => {
                            if batch == 15 {
                                last_grant_sweep = None;
                                eprintln!("UCR_REALTIME_EXPIRED_GRANT_PRIVACY_CLEANUP_BACKLOG");
                            } else {
                                tokio::task::yield_now().await;
                            }
                        }
                        Err(_) => {
                            last_grant_sweep = None;
                            eprintln!("UCR_REALTIME_EXPIRED_GRANT_PRIVACY_CLEANUP_UNAVAILABLE");
                            break;
                        }
                    }
                }
            }
        }
        match service.cleanup_closed_conferences_once().await {
            Ok(sweep) => {
                if sweep.closed_calls > 0
                    || sweep.sessions_reaped > 0
                    || sweep.ephemeral_entries_removed > 0
                {
                    println!(
                        "UCR_REALTIME_CLEANUP_SWEEP inspected_calls={} closed_calls={} sessions_reaped={} ephemeral_entries_removed={}",
                        sweep.inspected_calls,
                        sweep.closed_calls,
                        sweep.sessions_reaped,
                        sweep.ephemeral_entries_removed,
                    );
                }
            }
            Err(_) => eprintln!("UCR_REALTIME_CLEANUP_UNAVAILABLE"),
        }
    }
}

fn spawn_sfu_placement_expiry_sweeper(
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_sfu_placement_expiry_sweeper(service, interval))
}

async fn run_sfu_placement_expiry_sweeper(
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let Ok(now_unix_ms) = runtime_now_unix_ms() else {
            continue;
        };
        let _ = service.sweep_expired_sfu_placements_at(now_unix_ms).await;
    }
}

/// Counters are process-global and contain no peer IDs or ciphertext.
static WEBRTC_E2EE_LANE_AUDIO_FULL: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_LANE_VIDEO_FULL: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_LANE_AUDIO_STALE: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_LANE_VIDEO_STALE: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_LANE_CLOSED: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_FORWARD_FAILURE: AtomicU64 = AtomicU64::new(0);
static WEBRTC_E2EE_BLOCKING_JOIN_FAILURE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRtcE2eeRoutingCounters {
    pub ingress: ucr_webrtc::WebRtcE2eeIngressDrops,
    pub audio_lane_full: u64,
    pub video_lane_full: u64,
    pub audio_stale: u64,
    pub video_stale: u64,
    pub lane_closed: u64,
    pub forward_failures: u64,
    pub worker_join_failures: u64,
}

#[must_use]
pub fn webrtc_e2ee_routing_counters() -> WebRtcE2eeRoutingCounters {
    WebRtcE2eeRoutingCounters {
        ingress: ucr_webrtc::ingress_drop_counters(),
        audio_lane_full: WEBRTC_E2EE_LANE_AUDIO_FULL.load(Ordering::Relaxed),
        video_lane_full: WEBRTC_E2EE_LANE_VIDEO_FULL.load(Ordering::Relaxed),
        audio_stale: WEBRTC_E2EE_LANE_AUDIO_STALE.load(Ordering::Relaxed),
        video_stale: WEBRTC_E2EE_LANE_VIDEO_STALE.load(Ordering::Relaxed),
        lane_closed: WEBRTC_E2EE_LANE_CLOSED.load(Ordering::Relaxed),
        forward_failures: WEBRTC_E2EE_FORWARD_FAILURE.load(Ordering::Relaxed),
        worker_join_failures: WEBRTC_E2EE_BLOCKING_JOIN_FAILURE.load(Ordering::Relaxed),
    }
}

/// PROTOTYPE (`UCR_MEDIA_TRANSPORT=rtp`, default off): the SFU forwards a
/// publisher's E2EE-transformed RTP only to the other active sessions of the
/// same canonical Call, and only while the publisher passes the canonical
/// live publish checks. Decisions are computed here, off the peer-engine
/// runtime, every `RTP_ROUTE_REFRESH` and expire after `RTP_ROUTE_MAX_AGE`.
/// Confidentiality never depends on this routing: frames are sealed with the
/// endpoint MLS key before packetization.
fn install_encrypted_rtp_route_authority(
    registry: &Arc<RealtimeSessionRegistry>,
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    physical_route_changed: Arc<tokio::sync::Notify>,
) {
    let registry = Arc::clone(registry);
    let service = service.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(ucr_webrtc::RTP_ROUTE_REFRESH);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_report = ucr_webrtc::rtp_forward_counters();
        let mut ticks = 0_u32;
        let mut last_tick = std::time::Instant::now();
        loop {
            // The one coalesced wake is only an optimization: never grant
            // transport routes here or skip the periodic fail-closed refresh.
            // A wake during computation leaves one permit for the next
            // iteration; no parallel route evaluator can be started.
            tokio::select! {
                _ = tick.tick() => {}
                _ = physical_route_changed.notified() => {}
            }
            ticks = ticks.wrapping_add(1);
            // A 250 ms tick that arrives seconds late means this process (or
            // the whole host/VM) did not run: routes expired fail-closed and
            // peers saw the same pause. Logged so such stalls are never
            // mistaken for a media-path defect.
            let since = last_tick.elapsed();
            last_tick = std::time::Instant::now();
            if since >= ucr_webrtc::RTP_ROUTE_WARN_AGE {
                eprintln!(
                    "UCR_RTP_PROTO loop_pause_ms={} unix={}",
                    since.as_millis(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs())
                );
            }
            if ticks.is_multiple_of(20) {
                // Content-free prototype evidence: what the SFU relays is sealed.
                let now = ucr_webrtc::rtp_forward_counters();
                if now != last_report {
                    eprintln!(
                        "UCR_RTP_PROTO forwarded={} unrouted={} pli_relayed={} pli_write_timeouts={} audio_sealed={}/{} video_frame_starts_sealed={}/{} padding_only={} video_gap={} video_late={} sub_nacked={} resent={} unrecoverable={} loss_reports={} loss_stale={} loss_relayed={} loss_relay_timeouts={} route_publish_max_ms={} route_publish_late={} route_publish_expired={} live_stream_flows={:?}",
                        now.forwarded_packets,
                        now.unrouted_packets,
                        now.relayed_keyframe_requests,
                        now.keyframe_write_timeouts,
                        now.audio_packets_sealed,
                        now.audio_packets,
                        now.video_frame_starts_sealed,
                        now.video_frame_starts,
                        now.empty_payloads,
                        now.video_gap_seqs,
                        now.video_late_packets,
                        now.subscriber_nacked_packets,
                        now.resent_packets,
                        now.unrecoverable_gaps,
                        now.subscriber_loss_reports,
                        now.stale_loss_reports,
                        now.relayed_loss_reports,
                        now.loss_relay_timeouts,
                        now.route_publish_max_ms,
                        now.route_publish_late,
                        now.route_publish_expired,
                        now.active_stream_flows
                    );
                    last_report = now;
                }
            }
            let registry = Arc::clone(&registry);
            let service = service.clone();
            refresh_encrypted_rtp_routes(registry, service, ticks).await;
        }
    });
}

async fn refresh_encrypted_rtp_routes(
    registry: Arc<RealtimeSessionRegistry>,
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    ticks: u32,
) {
    let queued_at = std::time::Instant::now();
    let mut worker = tokio::task::spawn_blocking(move || {
        let started_at = std::time::Instant::now();
        let result = evaluate_encrypted_rtp_routes(&registry, &service);
        (
            started_at.saturating_duration_since(queued_at),
            started_at.elapsed(),
            result,
        )
    });
    // A warning must never start another publisher or renew any stale
    // route. Still wait for the same worker before the next cycle.
    let result = tokio::select! {
        result = &mut worker => result,
        () = tokio::time::sleep(ucr_webrtc::RTP_ROUTE_WARN_AGE) => {
            eprintln!("UCR_RTP_PROTO route_refresh_pending_ms=750");
            worker.await
        }
    };
    match result {
        Ok((queued, elapsed, counts)) => {
            if queued + elapsed >= ucr_webrtc::RTP_ROUTE_WARN_AGE
                || counts.registry_failed
                || counts.clock_failed
                || (ticks.is_multiple_of(20) && counts.publishers > 0)
            {
                eprintln!(
                    "UCR_RTP_PROTO route_queue_ms={} route_compute_ms={} publishers={} no_recipient={} denied={} quota_errors={} registry_failed={} clock_failed={}",
                    queued.as_millis(),
                    elapsed.as_millis(),
                    counts.publishers,
                    counts.no_recipient,
                    counts.denied,
                    counts.quota_errors,
                    counts.registry_failed,
                    counts.clock_failed
                );
            }
        }
        Err(error) => {
            eprintln!(
                "UCR_RTP_PROTO route_worker_failed cancelled={} panic={}",
                error.is_cancelled(),
                error.is_panic()
            );
        }
    }
}

#[derive(Default)]
struct RtpRouteEvaluation {
    publishers: usize,
    no_recipient: usize,
    denied: usize,
    quota_errors: usize,
    registry_failed: bool,
    clock_failed: bool,
}

fn evaluate_encrypted_rtp_routes(
    registry: &RealtimeSessionRegistry,
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) -> RtpRouteEvaluation {
    let publishers = ucr_webrtc::rtp_publisher_sessions();
    let mut counts = RtpRouteEvaluation {
        publishers: publishers.len(),
        ..RtpRouteEvaluation::default()
    };
    if publishers.is_empty() {
        return counts;
    }
    // Sessions that currently own a live RTP peer (the only possible recipients).
    let live = publishers.clone();
    let Ok(now_unix_ms) = runtime_now_unix_ms() else {
        counts.clock_failed = true;
        return counts;
    };
    let Ok(active) = registry.active_claims_at(now_unix_ms) else {
        counts.registry_failed = true;
        return counts;
    };
    for publisher in publishers {
        let mut own = active
            .iter()
            .filter(|claims| claims.session_id == publisher);
        let (Some(claims), None) = (own.next(), own.next()) else {
            counts.denied += 1;
            ucr_webrtc::set_rtp_routes(&publisher, None, None, None, None);
            continue;
        };
        // Experimental path supports exactly one other participant and no group mixing.
        if !claims.uses_joined_connection_lifetime() {
            counts.denied += 1;
            ucr_webrtc::set_rtp_routes(&publisher, None, None, None, None);
            continue;
        }
        let Some(recipient) = encrypted_rtp_route_recipient(&active, claims, &live) else {
            counts.no_recipient += 1;
            ucr_webrtc::set_rtp_routes(
                &publisher,
                Some(Vec::new()),
                Some(Vec::new()),
                Some(Vec::new()),
                None,
            );
            continue;
        };
        let targets = vec![recipient.session_id.clone()];
        // Per media kind: the publisher's send permission AND the recipient's
        // receive permission, as the DataChannel SFU path requires.
        let mut allowed = |kind| {
            let permitted = service
                .authorize_encrypted_rtp_publish(claims, kind)
                .is_ok()
                && service
                    .authorize_encrypted_rtp_receive(recipient, kind)
                    .is_ok();
            if !permitted {
                counts.denied += 1;
            }
            permitted.then(|| targets.clone())
        };
        // Screen uses its own canonical publish policy and the Video receive policy.
        let screen_allowed = service
            .authorize_encrypted_rtp_screen_publish(claims)
            .is_ok()
            && service
                .authorize_encrypted_rtp_receive(recipient, ucr_model::MediaKind::Video)
                .is_ok();
        let audio = allowed(ucr_model::MediaKind::Audio);
        let video = allowed(ucr_model::MediaKind::Video);
        if !screen_allowed {
            counts.denied += 1;
        }
        let charge = service.encrypted_rtp_bandwidth_charge(claims).ok();
        if charge.is_none() {
            counts.quota_errors += 1;
        }
        ucr_webrtc::set_rtp_routes(
            &publisher,
            audio,
            video,
            screen_allowed.then(|| targets.clone()),
            charge,
        );
    }
    counts
}

/// The single counterpart of a Direct Call publisher on the experimental RTP
/// path (exactly one other participant Device, no group mixing).
///
/// A re-admission (page reload, `/start` recovery, a killed mobile tab) issues
/// a NEW Join with a new `SessionId`, while the previous session of the same
/// Device stays in the registry until `CONNECTED_HEARTBEAT_GRACE_MS` (120 s)
/// because no Leave was sent. Counting every session of the Call made such a
/// Call look like three parties, so BOTH directions lost their routes for up
/// to two minutes after any recovery. Instead:
/// - only sessions that currently own a live RTP peer can receive;
/// - the publisher's own Device (an older tab of itself) is never a recipient;
/// - several live sessions of the same counterpart Device collapse to its
///   newest Join (latest `issued_at`, then latest registry position);
/// - anything other than exactly one counterpart Device still fails closed.
///
/// Authorization is unchanged: the caller still checks publish/receive
/// permission of the chosen recipient for every media kind.
fn encrypted_rtp_route_recipient<'a>(
    active: &'a [ucr_realtime::RealtimeSessionClaims],
    publisher: &ucr_realtime::RealtimeSessionClaims,
    live: &[ucr_model::SessionId],
) -> Option<&'a ucr_realtime::RealtimeSessionClaims> {
    let device = |claims: &ucr_realtime::RealtimeSessionClaims| {
        (
            claims.participant.principal_id.clone(),
            claims.device_id.clone(),
        )
    };
    let own = device(publisher);
    let mut newest: Vec<(usize, &'a ucr_realtime::RealtimeSessionClaims)> = Vec::new();
    for (index, other) in active.iter().enumerate() {
        if other.scope != publisher.scope
            || other.call_id != publisher.call_id
            || other.session_id == publisher.session_id
            || device(other) == own
            || !live.contains(&other.session_id)
        {
            continue;
        }
        match newest
            .iter_mut()
            .find(|(_, current)| device(current) == device(other))
        {
            Some(slot) => {
                if (other.issued_at_unix_ms, index) >= (slot.1.issued_at_unix_ms, slot.0) {
                    *slot = (index, other);
                }
            }
            None => newest.push((index, other)),
        }
    }
    match newest.as_slice() {
        [(_, recipient)] => Some(*recipient),
        _ => None,
    }
}

fn spawn_webrtc_e2ee_bridge(
    ingress: tokio::sync::mpsc::Receiver<WebRtcE2eeIngressFrame>,
    provider: &Arc<LiveWebRtcProvider>,
    registry: &Arc<RealtimeSessionRegistry>,
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_webrtc_e2ee_bridge(
        ingress,
        Arc::clone(provider),
        Arc::clone(registry),
        service.clone(),
    ))
}

/// One canonical session router; the independent bounded queues only protect
/// low-latency Opus from large encrypted video. They never decrypt or authorize.
async fn run_webrtc_e2ee_bridge(
    mut ingress: tokio::sync::mpsc::Receiver<WebRtcE2eeIngressFrame>,
    provider: Arc<LiveWebRtcProvider>,
    registry: Arc<RealtimeSessionRegistry>,
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) {
    type Lane = (
        tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>,
        tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>,
        std::time::Instant,
    );
    let mut lanes: std::collections::HashMap<ucr_model::SessionId, Lane> =
        std::collections::HashMap::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    loop {
        let frame = tokio::select! {
            frame = ingress.recv() => {
                let Some(frame) = frame else { break };
                frame
            }
            _ = cleanup.tick() => {
                lanes.retain(|_, (audio, video, last)| {
                    (!audio.is_closed() || !video.is_closed())
                        && last.elapsed() < Duration::from_mins(2)
                });
                continue;
            }
        };
        if !frame.transport_is_current() {
            match frame.envelope.frame.header.media_kind {
                ucr_model::MediaKind::Audio => &WEBRTC_E2EE_LANE_AUDIO_STALE,
                ucr_model::MediaKind::Video => &WEBRTC_E2EE_LANE_VIDEO_STALE,
            }
            .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        lanes.retain(|_, (audio, video, _)| !audio.is_closed() || !video.is_closed());
        let session_id = frame.session_id.clone();
        if !lanes.contains_key(&session_id) && lanes.len() >= LIVE_WEBRTC_MAX_SESSIONS {
            // Cap per-session workers and reclaim the least recently used one.
            if let Some(oldest) = lanes
                .iter()
                .min_by_key(|(_, (_, _, last))| *last)
                .map(|(id, _)| id.clone())
            {
                lanes.remove(&oldest);
            }
        }
        let activity = std::time::Instant::now();
        let (audio_tx, video_tx, last_activity) = lanes.entry(session_id).or_insert_with(|| {
            // The audio lane remains deep enough for short bursts, but video
            // must NOT accumulate two seconds of obsolete reference frames.
            // Keep the original shared ingress bound and a separate, shallow
            // per-session video lane. Overflow is counted and never delays Opus.
            let (audio_tx, audio_rx) =
                tokio::sync::mpsc::channel(LIVE_WEBRTC_E2EE_INGRESS_CAPACITY / 2);
            let (video_tx, video_rx) =
                tokio::sync::mpsc::channel(LIVE_WEBRTC_E2EE_VIDEO_LANE_CAPACITY);
            tokio::spawn(run_webrtc_e2ee_session_lane(
                audio_rx,
                video_rx,
                Arc::clone(&provider),
                Arc::clone(&registry),
                service.clone(),
            ));
            (audio_tx, video_tx, activity)
        });
        *last_activity = activity;
        let is_audio = frame.envelope.frame.header.media_kind == ucr_model::MediaKind::Audio;
        let lane = if is_audio { audio_tx } else { video_tx };
        if let Err(error) = lane.try_send(frame) {
            match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    if is_audio {
                        WEBRTC_E2EE_LANE_AUDIO_FULL.fetch_add(1, Ordering::Relaxed);
                    } else {
                        WEBRTC_E2EE_LANE_VIDEO_FULL.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    WEBRTC_E2EE_LANE_CLOSED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

const LIVE_WEBRTC_E2EE_VIDEO_LANE_CAPACITY: usize = 8;

/// Newest Opus frames retained per stream when the worker falls behind.
/// Three 20 ms frames is 60 ms of speech, not a second of stale audio.
const LIVE_WEBRTC_E2EE_FRESH_AUDIO: usize = 3;

struct BacklogMeta {
    audio: bool,
    stream: String,
    sequence: u64,
    keyframe: bool,
}

fn backlog_meta(frame: &WebRtcE2eeIngressFrame) -> BacklogMeta {
    let header = &frame.envelope.frame.header;
    BacklogMeta {
        audio: header.media_kind == ucr_model::MediaKind::Audio,
        stream: header.stream_id.as_str().to_owned(),
        sequence: header.sequence,
        keyframe: header.keyframe,
    }
}

/// Indexes to forward, in per-stream sequence order, and how many were dropped.
///
/// Audio keeps only the newest frames so a slow authorization/SCTP worker cannot
/// play speech that is already a second old. Video drops frames older than a
/// keyframe already waiting in this batch; later deltas stay in order.
fn low_latency_keep(items: &[BacklogMeta]) -> (Vec<usize>, u64) {
    if items.is_empty() {
        return (Vec::new(), 0);
    }
    let mut streams: Vec<&str> = Vec::new();
    let mut grouped: Vec<Vec<usize>> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if let Some(group) = streams
            .iter()
            .position(|stream| *stream == item.stream.as_str())
        {
            grouped[group].push(index);
        } else {
            streams.push(item.stream.as_str());
            grouped.push(vec![index]);
        }
    }
    let mut keep = Vec::new();
    for mut ordered in grouped {
        ordered.sort_by_key(|&index| items[index].sequence);
        if items[ordered[0]].audio {
            let start = ordered.len().saturating_sub(LIVE_WEBRTC_E2EE_FRESH_AUDIO);
            keep.extend_from_slice(&ordered[start..]);
        } else if let Some(key_index) = ordered.iter().rev().find(|&&index| items[index].keyframe) {
            let key_sequence = items[*key_index].sequence;
            keep.extend(
                ordered
                    .into_iter()
                    .filter(|&index| items[index].sequence >= key_sequence),
            );
        } else {
            keep.extend(ordered);
        }
    }
    let dropped = u64::try_from(items.len().saturating_sub(keep.len())).unwrap_or(u64::MAX);
    (keep, dropped)
}

fn drain_ready<T>(first: T, inbound: &mut tokio::sync::mpsc::Receiver<T>) -> Vec<T> {
    let mut batch = vec![first];
    let ready = inbound.len();
    for _ in 0..ready {
        let Ok(next) = inbound.try_recv() else { break };
        batch.push(next);
    }
    batch
}

fn take_fresh_batch(batch: Vec<WebRtcE2eeIngressFrame>) -> (Vec<WebRtcE2eeIngressFrame>, u64) {
    let meta: Vec<BacklogMeta> = batch.iter().map(backlog_meta).collect();
    let (indexes, dropped) = low_latency_keep(&meta);
    let mut slots: Vec<Option<WebRtcE2eeIngressFrame>> = batch.into_iter().map(Some).collect();
    let kept = indexes
        .into_iter()
        .filter_map(|index| slots[index].take())
        .collect();
    (kept, dropped)
}

// Execute exactly one authorized SFU forward through the existing route.
async fn forward_webrtc_e2ee_lane_frame(
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    registry: &Arc<RealtimeSessionRegistry>,
    provider: &Arc<LiveWebRtcProvider>,
    frame: WebRtcE2eeIngressFrame,
) {
    if service.has_sfu_media_router() {
        if route_webrtc_e2ee_frame_via_configured_route(service, registry, provider, &frame)
            .await
            .is_err()
        {
            WEBRTC_E2EE_FORWARD_FAILURE.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        let provider = Arc::clone(provider);
        let registry = Arc::clone(registry);
        let service = service.clone();
        match tokio::task::spawn_blocking(move || {
            route_webrtc_e2ee_frame(&service, &registry, &provider, &frame)
        })
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(())) => {
                WEBRTC_E2EE_FORWARD_FAILURE.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                WEBRTC_E2EE_BLOCKING_JOIN_FAILURE.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

// Each media kind has one sequential consumer. A pending video forward
// cannot stop the audio consumer from reaching canonical authorization.
// Both remain owned by the same session task; no detached per-frame workers.
async fn consume_webrtc_e2ee_lane<T, F, Fut>(
    mut inbound: tokio::sync::mpsc::Receiver<T>,
    mut forward: F,
) where
    F: FnMut(Vec<T>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    while let Some(frame) = inbound.recv().await {
        forward(drain_ready(frame, &mut inbound)).await;
    }
}

async fn forward_webrtc_e2ee_fresh_batch(
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    registry: &Arc<RealtimeSessionRegistry>,
    provider: &Arc<LiveWebRtcProvider>,
    batch: Vec<WebRtcE2eeIngressFrame>,
    stale: &AtomicU64,
) {
    let before = batch.len();
    let batch: Vec<_> = batch
        .into_iter()
        .filter(WebRtcE2eeIngressFrame::transport_is_current)
        .collect();
    let retired = u64::try_from(before - batch.len()).unwrap_or(u64::MAX);
    let (fresh, dropped) = take_fresh_batch(batch);
    stale.fetch_add(dropped.saturating_add(retired), Ordering::Relaxed);
    for frame in fresh {
        forward_webrtc_e2ee_lane_frame(service, registry, provider, frame).await;
    }
}

async fn run_webrtc_e2ee_session_lane(
    audio: tokio::sync::mpsc::Receiver<WebRtcE2eeIngressFrame>,
    video: tokio::sync::mpsc::Receiver<WebRtcE2eeIngressFrame>,
    provider: Arc<LiveWebRtcProvider>,
    registry: Arc<RealtimeSessionRegistry>,
    service: GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
) {
    tokio::join!(
        consume_webrtc_e2ee_lane(audio, |batch| {
            forward_webrtc_e2ee_fresh_batch(
                &service,
                &registry,
                &provider,
                batch,
                &WEBRTC_E2EE_LANE_AUDIO_STALE,
            )
        }),
        consume_webrtc_e2ee_lane(video, |batch| {
            forward_webrtc_e2ee_fresh_batch(
                &service,
                &registry,
                &provider,
                batch,
                &WEBRTC_E2EE_LANE_VIDEO_STALE,
            )
        }),
    );
}

#[cfg(test)]
mod webrtc_e2ee_lane_tests {
    use super::*;

    #[tokio::test]
    async fn audio_progresses_while_video_forward_is_pending() {
        let (atx, audio) = tokio::sync::mpsc::channel(2);
        let (vtx, video) = tokio::sync::mpsc::channel(2);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (delivered_tx, delivered_rx) = tokio::sync::oneshot::channel();
        let mut entered = Some(entered_tx);
        let mut release = Some(release_rx);
        let mut delivered = Some(delivered_tx);
        let worker = tokio::spawn(async move {
            tokio::join!(
                consume_webrtc_e2ee_lane(audio, |batch| {
                    let delivered = delivered.take().expect("one audio batch");
                    async move {
                        delivered.send(batch).expect("audio receiver");
                    }
                }),
                consume_webrtc_e2ee_lane(video, |batch| {
                    let entered = entered.take().expect("one video batch");
                    let release = release.take().expect("one video release");
                    async move {
                        assert_eq!(batch, vec![7]);
                        entered.send(()).expect("video started");
                        release.await.expect("release video");
                    }
                }),
            );
        });
        vtx.send(7).await.expect("enqueue video");
        entered_rx.await.expect("video in flight");
        atx.send(9).await.expect("enqueue audio");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), delivered_rx)
                .await
                .expect("audio must not wait for video")
                .expect("audio delivered"),
            vec![9]
        );
        release_tx.send(()).expect("release video");
        drop(atx);
        drop(vtx);
        worker.await.expect("both consumers retired");
    }

    #[test]
    fn stale_audio_collapses_to_the_newest_frames() {
        let items: Vec<BacklogMeta> = (1..=10)
            .map(|sequence| BacklogMeta {
                audio: true,
                stream: "mic".to_owned(),
                sequence,
                keyframe: false,
            })
            .collect();
        let (keep, dropped) = low_latency_keep(&items);
        assert_eq!(dropped, 7);
        assert_eq!(keep, vec![7, 8, 9]);
        assert_eq!(LIVE_WEBRTC_E2EE_FRESH_AUDIO, 3);
    }

    #[test]
    fn queued_keyframe_drops_only_older_video() {
        let items = vec![
            BacklogMeta {
                audio: false,
                stream: "cam".to_owned(),
                sequence: 1,
                keyframe: false,
            },
            BacklogMeta {
                audio: false,
                stream: "cam".to_owned(),
                sequence: 2,
                keyframe: false,
            },
            BacklogMeta {
                audio: false,
                stream: "cam".to_owned(),
                sequence: 3,
                keyframe: true,
            },
            BacklogMeta {
                audio: false,
                stream: "cam".to_owned(),
                sequence: 4,
                keyframe: false,
            },
        ];
        let (keep, dropped) = low_latency_keep(&items);
        assert_eq!(dropped, 2);
        assert_eq!(keep, vec![2, 3]);
    }
}

async fn route_webrtc_e2ee_frame_via_configured_route(
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    registry: &Arc<RealtimeSessionRegistry>,
    provider: &Arc<LiveWebRtcProvider>,
    frame: &WebRtcE2eeIngressFrame,
) -> Result<usize, ()> {
    if !frame.transport_is_current() {
        return Err(());
    }
    let now_unix_ms = runtime_now_unix_ms().map_err(|_| ())?;
    let header = &frame.envelope.frame.header;
    let claims = registry
        .active_claims_for_ingress(
            &frame.session_id,
            &header.scope,
            &header.call_id,
            now_unix_ms,
        )
        .map_err(|_| ())?;
    let sink = WebRtcE2eeForwardSink {
        registry: Arc::clone(registry),
        provider: Arc::clone(provider),
        source_authority: Some(frame.transport_authority()),
    };
    service
        .forward_authenticated_e2ee_media_via_configured_route(&claims, &frame.envelope, &sink)
        .await
        .map_err(|_| ())
}

fn route_webrtc_e2ee_frame(
    service: &GrpcRealtimeService<SystemServiceQuotaClock, SqliteLocalStore, SqliteLocalStore>,
    registry: &Arc<RealtimeSessionRegistry>,
    provider: &Arc<LiveWebRtcProvider>,
    frame: &WebRtcE2eeIngressFrame,
) -> Result<usize, ()> {
    if !frame.transport_is_current() {
        return Err(());
    }
    let now_unix_ms = runtime_now_unix_ms().map_err(|_| ())?;
    let header = &frame.envelope.frame.header;
    let claims = registry
        .active_claims_for_ingress(
            &frame.session_id,
            &header.scope,
            &header.call_id,
            now_unix_ms,
        )
        .map_err(|_| ())?;
    let sink = WebRtcE2eeForwardSink {
        registry: Arc::clone(registry),
        provider: Arc::clone(provider),
        source_authority: Some(frame.transport_authority()),
    };
    service
        .forward_authenticated_e2ee_media(&claims, &frame.envelope, &sink)
        .map_err(|_| ())
}

const fn map_webrtc_sink_error(error: WebRtcProviderError) -> SfuForwardSinkError {
    match error {
        WebRtcProviderError::CapacityExceeded => SfuForwardSinkError::Backpressure,
        WebRtcProviderError::SessionUnavailable
        | WebRtcProviderError::TemporarilyUnavailable
        | WebRtcProviderError::Internal => SfuForwardSinkError::Unavailable,
        WebRtcProviderError::InvalidProtocol(_) | WebRtcProviderError::Conflict => {
            SfuForwardSinkError::Rejected
        }
    }
}

fn runtime_now_unix_ms() -> Result<i64, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes unix epoch".to_owned())?
        .as_millis();
    i64::try_from(millis).map_err(|_| "system clock exceeds realtime range".to_owned())
}

/// Refuses plaintext remote exposure for the Phase-45 local-daemon production boundary.
///
/// # Errors
/// Returns an error for every non-loopback bind.
pub fn validate_local_bind(bind: SocketAddr) -> Result<(), String> {
    if bind.ip().is_loopback() {
        Ok(())
    } else {
        Err("production local-daemon API requires a loopback bind".to_owned())
    }
}

fn validate_public_https_url(value: &str, label: &str) -> Result<(), String> {
    if value.starts_with("https://")
        && value.len() > "https://".len()
        && !value.chars().any(char::is_whitespace)
    {
        Ok(())
    } else {
        Err(format!("{label} must be an absolute HTTPS URL"))
    }
}

fn runtime_opaque(value: &str, label: &str) -> Result<OpaqueId, String> {
    OpaqueId::new(value.to_owned()).map_err(|_| format!("invalid {label}"))
}

fn bridge_ingress_attempt_outcome(
    result: Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeError>,
) -> Result<Option<usize>, String> {
    use ucr_bridge::{BridgeError, BridgeProviderFailureKind};
    match result {
        Ok(page) => Ok(Some(page.events.len())),
        Err(BridgeError::Provider(
            BridgeProviderFailureKind::Unavailable
            | BridgeProviderFailureKind::Backpressure
            | BridgeProviderFailureKind::RateLimited
            // Halt already recorded by BridgeRuntime; the worker keeps a slow,
            // bounded re-check and resumes on its own once an operator
            // acknowledges the gap.
            | BridgeProviderFailureKind::HistoryGap,
        )) => Ok(None),
        Err(error) => Err(format!("bridge ingress: {error:?}")),
    }
}

fn diagnostics_for(store: &SqliteLocalStore) -> Result<RuntimeDiagnostics, String> {
    let schema_version = store
        .schema_version()
        .map_err(|error| format!("read durable schema version: {error:?}"))?;
    let storage_health = store
        .health()
        .map_err(|error| format!("read durable storage health: {error:?}"))?;
    let bridge_ingress_active_leases = store
        .active_bridge_ingress_lease_count(runtime_now_unix_ms()?)
        .map_err(|error| format!("read bridge ingress leases: {error:?}"))?;
    Ok(RuntimeDiagnostics {
        schema_version,
        storage_health,
        runtime_mode: RUNTIME_MODE,
        bridge_ingress_lease_active: bridge_ingress_active_leases > 0,
        bridge_ingress_active_leases,
    })
}

const fn health_label(health: StorageHealth) -> &'static str {
    match health {
        StorageHealth::Healthy => "healthy",
        StorageHealth::ReadOnly => "read_only",
        StorageHealth::Unavailable => "unavailable",
        StorageHealth::Corrupt => "corrupt",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp_claims(
        principal: &str,
        device: &str,
        session: &str,
        issued: i64,
    ) -> ucr_realtime::RealtimeSessionClaims {
        let id = |value: &str| ucr_model::OpaqueId::new(value.to_owned()).expect("opaque id");
        ucr_realtime::RealtimeSessionClaims {
            scope: ucr_model::TenantScope {
                tenant_id: ucr_model::TenantId::from_opaque(id("tenant")),
                namespace_id: None,
            },
            call_id: ucr_model::CallId::from_opaque(id("fp-m-route-call")),
            participant: ucr_model::PrincipalRef {
                principal_id: ucr_model::PrincipalId::from_opaque(id(principal)),
                kind: ucr_model::PrincipalKind::Person,
            },
            device_id: Some(ucr_model::DeviceId::from_opaque(id(device))),
            session_id: ucr_model::SessionId::from_opaque(id(session)),
            issued_at_unix_ms: issued,
            not_before_unix_ms: issued,
            expires_at_unix_ms: issued + 600_000,
            use_policy: ucr_realtime::JoinGrantUsePolicy::SingleUse,
        }
    }

    #[test]
    fn rtp_route_survives_readmission_of_either_side() {
        let a = rtp_claims("alice", "alice-phone", "a-1", 1_000);
        let b_old = rtp_claims("bob", "bob-pc", "b-1", 1_000);
        let b_new = rtp_claims("bob", "bob-pc", "b-2", 50_000);
        let a_new = rtp_claims("alice", "alice-phone", "a-2", 60_000);
        let live = |list: &[&ucr_realtime::RealtimeSessionClaims]| {
            list.iter()
                .map(|c| c.session_id.clone())
                .collect::<Vec<_>>()
        };
        // Plain 1:1.
        let active = vec![a.clone(), b_old.clone()];
        assert_eq!(
            encrypted_rtp_route_recipient(&active, &a, &live(&[&a, &b_old])).map(|c| &c.session_id),
            Some(&b_old.session_id)
        );
        // Bob re-admitted (reload / recovery): his old session is still in the
        // registry for up to 120 s and may still hold a peer. Alice must route
        // to Bob's NEWEST Join, not drop every route.
        let active = vec![a.clone(), b_old.clone(), b_new.clone()];
        assert_eq!(
            encrypted_rtp_route_recipient(&active, &a, &live(&[&a, &b_old, &b_new]))
                .map(|c| &c.session_id),
            Some(&b_new.session_id)
        );
        // Bob's new session must not count his own stale session as a party.
        assert_eq!(
            encrypted_rtp_route_recipient(&active, &b_new, &live(&[&a, &b_old, &b_new]))
                .map(|c| &c.session_id),
            Some(&a.session_id)
        );
        // A session without a live RTP peer can never be the recipient.
        assert_eq!(
            encrypted_rtp_route_recipient(&active, &a, &live(&[&a, &b_old])).map(|c| &c.session_id),
            Some(&b_old.session_id)
        );
        // Both re-admitted.
        let active = vec![a.clone(), b_old.clone(), b_new.clone(), a_new.clone()];
        assert_eq!(
            encrypted_rtp_route_recipient(&active, &a_new, &live(&[&a, &b_new, &a_new]))
                .map(|c| &c.session_id),
            Some(&b_new.session_id)
        );
    }

    #[test]
    fn rtp_route_still_fails_closed_for_groups_and_other_calls() {
        let a = rtp_claims("alice", "alice-phone", "a-1", 1_000);
        let b = rtp_claims("bob", "bob-pc", "b-1", 1_000);
        let c = rtp_claims("carol", "carol-pc", "c-1", 1_000);
        let all = [a.clone(), b.clone(), c.clone()];
        let live: Vec<_> = all.iter().map(|x| x.session_id.clone()).collect();
        assert!(
            encrypted_rtp_route_recipient(&all, &a, &live).is_none(),
            "three Devices = group"
        );
        // A second Device of the same principal is a distinct party, not a duplicate.
        let b2 = rtp_claims("bob", "bob-tablet", "b-9", 2_000);
        let set = [a.clone(), b.clone(), b2.clone()];
        let live: Vec<_> = set.iter().map(|x| x.session_id.clone()).collect();
        assert!(encrypted_rtp_route_recipient(&set, &a, &live).is_none());
        // Another Call never counts.
        let mut other = rtp_claims("bob", "bob-pc", "b-x", 9_000);
        other.call_id = ucr_model::CallId::from_opaque(
            ucr_model::OpaqueId::new("fp-m-other".to_owned()).expect("id"),
        );
        let set = [a.clone(), other.clone()];
        let live: Vec<_> = set.iter().map(|x| x.session_id.clone()).collect();
        assert!(encrypted_rtp_route_recipient(&set, &a, &live).is_none());
        // Alone in the Call.
        assert!(
            encrypted_rtp_route_recipient(
                std::slice::from_ref(&a),
                &a,
                std::slice::from_ref(&a.session_id)
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn grpc_incoming_accepts_with_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let mut incoming = grpc_incoming(listener);
        let _client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let accepted = incoming
            .next()
            .await
            .expect("connection")
            .expect("accepted");
        assert!(
            accepted.nodelay().expect("nodelay"),
            "gRPC responses must not wait for the peer's delayed ACK"
        );
    }
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use ucr_secrets::{InMemorySecretProvider, SecretMaterial, SecretVersion};

    struct TestMtlsMaterial {
        ca: String,
        server_certificate: String,
        server_private_key: String,
        rotated_server_certificate: String,
        rotated_server_private_key: String,
        client_certificate: String,
        client_private_key: String,
    }

    fn test_mtls_leaf(
        ca: &rcgen::Certificate,
        ca_key: &KeyPair,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
    ) -> (String, String) {
        let mut params =
            CertificateParams::new(vec![name.to_owned()]).expect("test certificate name");
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.extended_key_usages.push(usage);
        let key = KeyPair::generate().expect("test leaf key");
        let certificate = params
            .signed_by(&key, ca, ca_key)
            .expect("test leaf certificate");
        (certificate.pem(), key.serialize_pem())
    }

    fn test_mtls_material() -> TestMtlsMaterial {
        let mut ca_params = CertificateParams::new(Vec::new()).expect("test CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
        let ca_key = KeyPair::generate().expect("test CA key");
        let ca = ca_params.self_signed(&ca_key).expect("test CA certificate");
        let (server_certificate_pem, server_private_key_pem) = test_mtls_leaf(
            &ca,
            &ca_key,
            "localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (rotated_server_certificate_pem, rotated_server_private_key_pem) = test_mtls_leaf(
            &ca,
            &ca_key,
            "rotated.localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (client_certificate_pem, client_private_key_pem) = test_mtls_leaf(
            &ca,
            &ca_key,
            "ucr-sfu-client",
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        TestMtlsMaterial {
            ca: ca.pem(),
            server_certificate: server_certificate_pem,
            server_private_key: server_private_key_pem,
            rotated_server_certificate: rotated_server_certificate_pem,
            rotated_server_private_key: rotated_server_private_key_pem,
            client_certificate: client_certificate_pem,
            client_private_key: client_private_key_pem,
        }
    }

    fn test_sfu_node_tls_config_with_provider(
        material: &TestMtlsMaterial,
    ) -> (
        SfuNodeMediaRuntimeConfig,
        Arc<InMemorySecretProvider>,
        SecretHandle,
        SecretHandle,
    ) {
        let provider = Arc::new(InMemorySecretProvider::default());
        let certificate_handle = SecretHandle {
            secret_id: OpaqueId::new("sfu-test-certificate").expect("certificate secret id"),
            purpose: SecretPurpose::TlsCertificate,
        };
        let private_key_handle = SecretHandle {
            secret_id: OpaqueId::new("sfu-test-private-key").expect("private key secret id"),
            purpose: SecretPurpose::TlsPrivateKey,
        };
        provider
            .provision(
                certificate_handle.clone(),
                SecretVersion {
                    version_id: OpaqueId::new("cert-v1").expect("certificate version id"),
                    material: SecretMaterial::new(material.server_certificate.as_bytes().to_vec())
                        .expect("certificate material"),
                },
            )
            .expect("provision certificate");
        provider
            .provision(
                private_key_handle.clone(),
                SecretVersion {
                    version_id: OpaqueId::new("key-v1").expect("private key version id"),
                    material: SecretMaterial::new(material.server_private_key.as_bytes().to_vec())
                        .expect("private key material"),
                },
            )
            .expect("provision private key");
        let provider_boundary: Arc<dyn SecretProvider> = provider.clone();
        let config = SfuNodeMediaRuntimeConfig::new(
            "127.0.0.1:0".parse().expect("private bind"),
            provider_boundary,
            certificate_handle.clone(),
            private_key_handle.clone(),
            material.ca.as_bytes().to_vec(),
            None,
        )
        .expect("SFU node TLS config");
        (config, provider, certificate_handle, private_key_handle)
    }

    fn test_sfu_node_tls_config(material: &TestMtlsMaterial) -> SfuNodeMediaRuntimeConfig {
        test_sfu_node_tls_config_with_provider(material).0
    }

    #[derive(Debug)]
    struct AcceptAllSfuSink;

    impl SfuForwardSink for AcceptAllSfuSink {
        fn forward_encrypted(
            &self,
            _target: &ucr_model::SfuForwardTarget,
            _envelope: &SfuForwardEnvelope,
        ) -> Result<(), SfuForwardSinkError> {
            Ok(())
        }
    }

    #[test]
    fn private_sfu_node_listener_rejects_public_or_unspecified_bind() {
        assert!(
            validate_private_sfu_node_bind("127.0.0.1:7001".parse().expect("loopback")).is_ok()
        );
        assert!(validate_private_sfu_node_bind("10.42.0.8:7001".parse().expect("private")).is_ok());
        assert!(validate_private_sfu_node_bind("8.8.8.8:7001".parse().expect("public")).is_err());
        assert!(
            validate_private_sfu_node_bind("0.0.0.0:7001".parse().expect("unspecified")).is_err()
        );
    }

    #[tokio::test]
    async fn private_sfu_node_listener_observes_rotated_server_identity_on_new_connection() {
        let initial = test_mtls_material();
        let (config, provider, certificate_handle, private_key_handle) =
            test_sfu_node_tls_config_with_provider(&initial);
        let listener = TcpListener::bind(config.bind)
            .await
            .expect("bind reloadable SFU node listener");
        let address = listener.local_addr().expect("SFU node listener address");
        let path = std::env::temp_dir().join(format!(
            "ucr-runtime-sfu-reload-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        let store = Arc::new(SqliteLocalStore::open(&path).expect("open store"));
        let sink: Arc<dyn SfuForwardSink> = Arc::new(AcceptAllSfuSink);
        let service = GrpcSfuNodeMediaService::new(Arc::clone(&store), Arc::clone(&store), sink);
        let server_task = tokio::spawn(serve_sfu_node_media_listener(config, service, listener));

        let client_certificate = initial.client_certificate.clone();
        let client_private_key = initial.client_private_key.clone();
        let connect = |server_ca: String, server_name: &'static str| {
            let client_certificate = client_certificate.clone();
            let client_private_key = client_private_key.clone();
            async move {
                let uri = format!("https://127.0.0.1:{}", address.port());
                let tls = tonic::transport::ClientTlsConfig::new()
                    .ca_certificate(Certificate::from_pem(server_ca))
                    .domain_name(server_name)
                    .identity(Identity::from_pem(
                        client_certificate.as_bytes(),
                        client_private_key.as_bytes(),
                    ));
                let channel = tonic::transport::Endpoint::from_shared(uri)
                    .expect("endpoint")
                    .tls_config(tls)
                    .expect("TLS config")
                    .connect()
                    .await
                    .expect("mTLS channel");
                let mut client =
                    pb::sfu_node_media_service_client::SfuNodeMediaServiceClient::new(channel);
                client
                    .forward_encrypted(tokio_stream::empty::<pb::SfuNodeEncryptedMedia>())
                    .await
                    .expect("mTLS request");
            }
        };

        connect(initial.ca.clone(), "localhost").await;

        provider
            .rotate(
                &certificate_handle,
                SecretVersion {
                    version_id: OpaqueId::new("cert-v2").expect("certificate version id"),
                    material: SecretMaterial::new(
                        initial.rotated_server_certificate.as_bytes().to_vec(),
                    )
                    .expect("certificate material"),
                },
            )
            .expect("rotate server certificate");
        provider
            .rotate(
                &private_key_handle,
                SecretVersion {
                    version_id: OpaqueId::new("key-v2").expect("private key version id"),
                    material: SecretMaterial::new(
                        initial.rotated_server_private_key.as_bytes().to_vec(),
                    )
                    .expect("private key material"),
                },
            )
            .expect("rotate server private key");

        connect(initial.ca.clone(), "rotated.localhost").await;

        server_task.abort();
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn private_sfu_node_listener_enforces_real_mtls_handshake() {
        let material = test_mtls_material();
        let config = test_sfu_node_tls_config(&material);
        let listener = TcpListener::bind(config.bind)
            .await
            .expect("bind SFU node listener");
        let address = listener.local_addr().expect("SFU node listener address");
        let path = std::env::temp_dir().join(format!(
            "ucr-runtime-sfu-mtls-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        let store = Arc::new(SqliteLocalStore::open(&path).expect("open store"));
        let sink: Arc<dyn SfuForwardSink> = Arc::new(AcceptAllSfuSink);
        let service = GrpcSfuNodeMediaService::new(Arc::clone(&store), Arc::clone(&store), sink);
        let mut server = config.tls_server().expect("SFU node TLS server");
        let server_task = tokio::spawn(async move {
            server
                .add_service(sfu_node_media_service_server(service))
                .serve_with_incoming(grpc_incoming(listener))
                .await
        });

        let uri = format!("https://127.0.0.1:{}", address.port());
        let unauthenticated_tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(material.ca.as_bytes()))
            .domain_name("localhost");
        let unauthenticated_rejected = match tonic::transport::Endpoint::from_shared(uri.clone())
            .expect("unauthenticated endpoint")
            .tls_config(unauthenticated_tls)
            .expect("unauthenticated TLS config")
            .connect()
            .await
        {
            Err(_) => true,
            Ok(channel) => {
                let mut client =
                    pb::sfu_node_media_service_client::SfuNodeMediaServiceClient::new(channel);
                client
                    .forward_encrypted(tokio_stream::empty::<pb::SfuNodeEncryptedMedia>())
                    .await
                    .is_err()
            }
        };
        assert!(
            unauthenticated_rejected,
            "server accepted an SFU node RPC without a client certificate"
        );

        let authenticated_tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(material.ca.as_bytes()))
            .domain_name("localhost")
            .identity(Identity::from_pem(
                material.client_certificate.as_bytes(),
                material.client_private_key.as_bytes(),
            ));
        let channel = tonic::transport::Endpoint::from_shared(uri)
            .expect("authenticated endpoint")
            .tls_config(authenticated_tls)
            .expect("authenticated TLS config")
            .connect()
            .await
            .expect("mutually authenticated channel");
        let mut client = pb::sfu_node_media_service_client::SfuNodeMediaServiceClient::new(channel);
        client
            .forward_encrypted(tokio_stream::empty::<pb::SfuNodeEncryptedMedia>())
            .await
            .expect("mTLS request reaches peer-certificate-gated service");

        server_task.abort();
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[derive(Debug)]
    struct RecordingHealthTestProvider(RecordingProviderHealth);

    impl ucr_core::RecordingMediaProvider for RecordingHealthTestProvider {
        fn provider_id(&self) -> &'static str {
            "test.recording-health"
        }

        fn health(&self) -> RecordingProviderHealth {
            self.0
        }

        fn apply(
            &self,
            _request: &ucr_core::RecordingProviderRequest,
        ) -> Result<(), ucr_core::RecordingProviderError> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct RecordingCaptureTestProvider {
        health: RecordingProviderHealth,
        captures: Mutex<Vec<(String, u64, u64)>>,
    }

    impl RecordingCaptureTestProvider {
        fn new(health: RecordingProviderHealth) -> Self {
            Self {
                health,
                captures: Mutex::new(Vec::new()),
            }
        }

        fn captures(&self) -> Vec<(String, u64, u64)> {
            self.captures.lock().expect("capture lock").clone()
        }
    }

    impl ucr_core::RecordingMediaProvider for RecordingCaptureTestProvider {
        fn provider_id(&self) -> &'static str {
            "test.recording-capture"
        }

        fn health(&self) -> RecordingProviderHealth {
            self.health
        }

        fn apply(
            &self,
            _request: &ucr_core::RecordingProviderRequest,
        ) -> Result<(), ucr_core::RecordingProviderError> {
            Ok(())
        }

        fn capture_encrypted_frame(
            &self,
            context: &ucr_core::RecordingProviderCaptureContext,
            frame: &ucr_model::EncryptedGroupMediaFrame,
        ) -> Result<(), ucr_core::RecordingProviderError> {
            self.captures.lock().expect("capture lock").push((
                context.recording_id.as_opaque().as_str().to_owned(),
                context.lifecycle_revision,
                frame.header.sequence,
            ));
            Ok(())
        }
    }

    fn recording_capture_scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(
                OpaqueId::new("recording-capture-tenant").expect("id"),
            ),
            namespace_id: None,
        }
    }

    fn recording_capture_call_id() -> ucr_model::CallId {
        ucr_model::CallId::from_opaque(OpaqueId::new("recording-capture-call").expect("id"))
    }

    fn recording_capture_host() -> ucr_model::ScopedPrincipal {
        ucr_model::ScopedPrincipal {
            scope: recording_capture_scope(),
            principal: ucr_model::PrincipalRef {
                principal_id: ucr_model::PrincipalId::from_opaque(
                    OpaqueId::new("recording-capture-host").expect("id"),
                ),
                kind: ucr_model::PrincipalKind::Person,
            },
        }
    }

    fn install_recording_capture_call(store: &SqliteLocalStore) {
        let host = recording_capture_host();
        let conversation = ucr_model::ConversationRecord {
            scope: recording_capture_scope(),
            conversation: ucr_model::ConversationRef {
                conversation_id: ucr_model::ConversationId::from_opaque(
                    OpaqueId::new("recording-capture-conversation").expect("id"),
                ),
                kind: ucr_model::ConversationKind::Direct,
            },
            parent_conversation_id: None,
        };
        ucr_core::ConversationStore::persist_conversation(store, &conversation)
            .expect("persist recording capture conversation");
        let call = ucr_model::CallSession {
            scope: recording_capture_scope(),
            call_id: recording_capture_call_id(),
            conversation: conversation.conversation,
            initiated_by: host.principal.clone(),
            participants: vec![
                ucr_model::CallParticipant {
                    principal: host.principal.clone(),
                    state: ucr_model::CallParticipantState::Accepted,
                    joined_revision: 0,
                    left_revision: None,
                },
                ucr_model::CallParticipant {
                    principal: ucr_model::PrincipalRef {
                        principal_id: ucr_model::PrincipalId::from_opaque(
                            OpaqueId::new("recording-capture-guest").expect("id"),
                        ),
                        kind: ucr_model::PrincipalKind::Person,
                    },
                    state: ucr_model::CallParticipantState::Invited,
                    joined_revision: 0,
                    left_revision: None,
                },
            ],
            signalling_state: ucr_model::CallSignallingState::Inviting,
            reconnecting_participant: None,
            media_negotiation_ref: None,
            media_negotiation_generation: 0,
            replication_generation: 0,
            revision: 0,
            termination_reason: None,
        };
        ucr_core::CallStore::create_call(store, &host, &call)
            .expect("persist recording capture call");
    }

    fn recording_capture_ready_session(requested_at_unix_ms: i64) -> ucr_model::RecordingSession {
        let host = recording_capture_host();
        ucr_model::RecordingSession {
            scope: recording_capture_scope(),
            recording_id: ucr_model::RecordingId::from_opaque(
                OpaqueId::new("recording-capture-id").expect("id"),
            ),
            call_id: recording_capture_call_id(),
            requested_by: host.principal,
            policy: ucr_model::RecordingPolicy {
                require_all_participant_consent: false,
                notify_all_participants: true,
                retention_seconds: 3_600,
                policy_reference: None,
            },
            state: ucr_model::RecordingState::Ready,
            consents: Vec::new(),
            requested_at_unix_ms,
            started_at_unix_ms: None,
            stopped_at_unix_ms: None,
            expires_at_unix_ms: requested_at_unix_ms + 3_600_000,
            revision: 1,
        }
    }

    fn recording_capture_start_event(
        ready: &ucr_model::RecordingSession,
        now_unix_ms: i64,
    ) -> ucr_model::EventEnvelope {
        ucr_model::EventEnvelope {
            event_id: ucr_model::EventId::from_opaque(
                OpaqueId::new("recording-capture-start-event").expect("id"),
            ),
            scope: ready.scope.clone(),
            event_type: "ucr.recording.started".to_owned(),
            payload: vec![1],
            actor: ucr_model::ActorRef {
                actor_id: ucr_model::ActorId::from_opaque(
                    OpaqueId::new("recording-capture-actor").expect("id"),
                ),
                kind: ucr_model::ActorKind::System,
                on_behalf_of: Some(ready.requested_by.principal_id.clone()),
            },
            source_device: ucr_model::DeviceRef {
                device_id: ucr_model::DeviceId::from_opaque(
                    OpaqueId::new("recording-capture-event-device").expect("id"),
                ),
                identity_id: ucr_model::IdentityId::from_opaque(
                    OpaqueId::new("recording-capture-event-identity").expect("id"),
                ),
            },
            wall_time_unix_ms: now_unix_ms,
            logical_order: ready.revision + 1,
            correlation: ucr_model::CorrelationContext {
                correlation_id: OpaqueId::new("recording-capture-correlation").expect("id"),
                causation_id: None,
                idempotency_key: Some("recording-capture-start".to_owned()),
            },
            schema_version: ucr_model::ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    fn recording_capture_stop_event(
        active: &ucr_model::RecordingSession,
        now_unix_ms: i64,
    ) -> ucr_model::EventEnvelope {
        ucr_model::EventEnvelope {
            event_id: ucr_model::EventId::from_opaque(
                OpaqueId::new("recording-capture-stop-event").expect("id"),
            ),
            scope: active.scope.clone(),
            event_type: "ucr.recording.stopped".to_owned(),
            payload: vec![2],
            actor: ucr_model::ActorRef {
                actor_id: ucr_model::ActorId::from_opaque(
                    OpaqueId::new("recording-capture-stop-actor").expect("id"),
                ),
                kind: ucr_model::ActorKind::System,
                on_behalf_of: Some(active.requested_by.principal_id.clone()),
            },
            source_device: ucr_model::DeviceRef {
                device_id: ucr_model::DeviceId::from_opaque(
                    OpaqueId::new("recording-capture-stop-device").expect("id"),
                ),
                identity_id: ucr_model::IdentityId::from_opaque(
                    OpaqueId::new("recording-capture-stop-identity").expect("id"),
                ),
            },
            wall_time_unix_ms: now_unix_ms,
            logical_order: active.revision + 1,
            correlation: ucr_model::CorrelationContext {
                correlation_id: OpaqueId::new("recording-capture-stop-correlation").expect("id"),
                causation_id: None,
                idempotency_key: Some("recording-capture-stop".to_owned()),
            },
            schema_version: ucr_model::ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    fn install_active_recording_at(
        store: &SqliteLocalStore,
        requested_at_unix_ms: i64,
    ) -> ucr_model::RecordingSession {
        install_recording_capture_call(store);
        let ready = recording_capture_ready_session(requested_at_unix_ms);
        store
            .persist_recording(&ready)
            .expect("persist ready recording");
        let start_at_unix_ms = requested_at_unix_ms + 100;
        let event = recording_capture_start_event(&ready, start_at_unix_ms);
        store
            .start_recording_with_event_and_provider_operation(
                &ready.scope,
                &ready.recording_id,
                ready.revision,
                start_at_unix_ms,
                &event,
            )
            .expect("start recording with provider operation")
    }

    fn install_active_recording(store: &SqliteLocalStore) -> ucr_model::RecordingSession {
        let now_unix_ms = runtime_now_unix_ms().expect("clock");
        install_active_recording_at(store, now_unix_ms.saturating_sub(1_000))
    }

    fn recording_capture_frame(sequence: u64) -> EncryptedGroupMediaFrame {
        EncryptedGroupMediaFrame {
            header: ucr_model::GroupMediaFrameHeader {
                scope: recording_capture_scope(),
                call_id: recording_capture_call_id(),
                group_id: ucr_model::GroupId::from_opaque(
                    OpaqueId::new("recording-capture-group").expect("id"),
                ),
                stream_id: OpaqueId::new("recording-capture-stream").expect("id"),
                source: ucr_model::PrincipalRef {
                    principal_id: ucr_model::PrincipalId::from_opaque(
                        OpaqueId::new("recording-capture-source").expect("id"),
                    ),
                    kind: ucr_model::PrincipalKind::Person,
                },
                source_device_id: ucr_model::DeviceId::from_opaque(
                    OpaqueId::new("recording-capture-device").expect("id"),
                ),
                negotiation_ref: OpaqueId::new("recording-capture-negotiation").expect("id"),
                negotiation_generation: 1,
                crypto_epoch: 2,
                crypto_state_ref: OpaqueId::new("recording-capture-crypto").expect("id"),
                crypto_suite: ucr_model::CryptoSuite::UcrV1,
                header_version: ucr_protocol::GROUP_MEDIA_FRAME_HEADER_V1,
                media_kind: ucr_model::MediaKind::Audio,
                video_source_kind: None,
                sequence,
                media_timestamp: sequence,
                keyframe: false,
            },
            nonce: [7_u8; 24],
            ciphertext: vec![1, 2, 3, 4],
            source_signature: ucr_model::GroupMediaSourceSignature {
                key_id: KeyId::from_opaque(OpaqueId::new("recording-capture-key").expect("id")),
                algorithm_id: "test.signature".to_owned(),
                algorithm_version: 1,
                signature: vec![9],
            },
        }
    }

    fn recording_health_runtime(label: &str) -> (std::path::PathBuf, ProductionRuntime) {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-provider-health-{label}-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = ProductionRuntime::open_existing(&path).expect("open runtime");
        (path, runtime)
    }

    #[test]
    fn recording_capture_is_optional_without_active_recording_and_required_when_active() {
        let (path, runtime) = recording_health_runtime("capture-optional");
        let observer = RuntimeRecordingMediaObserver {
            store: Arc::clone(&runtime.store),
            recording_provider: Arc::clone(&runtime.recording_provider),
        };
        let frame = recording_capture_frame(41);
        assert_eq!(observer.capture_encrypted_frame(&frame), Ok(()));

        let active = install_active_recording(runtime.store.as_ref());
        assert_eq!(active.state, ucr_model::RecordingState::Active);
        assert_eq!(
            observer.capture_encrypted_frame(&frame),
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );

        let stopped = runtime
            .store
            .stop_recording(
                &active.scope,
                &active.recording_id,
                active.revision,
                runtime_now_unix_ms().expect("clock"),
            )
            .expect("stop recording");
        assert_eq!(stopped.state, ucr_model::RecordingState::Stopped);
        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(42)),
            Ok(())
        );

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_capture_stops_at_expiry_without_waiting_for_retention_sweep() {
        let (path, runtime) = recording_health_runtime("capture-expired");
        let active = install_active_recording_at(runtime.store.as_ref(), 1_000);
        assert_eq!(active.state, ucr_model::RecordingState::Active);
        assert!(
            runtime_now_unix_ms().expect("clock") >= active.expires_at_unix_ms,
            "test fixture must already be past the recording expiry"
        );
        assert_eq!(
            runtime
                .store
                .active_recordings_for_call(
                    &active.scope,
                    &active.call_id,
                    MAX_ACTIVE_RECORDINGS_PER_CALL,
                )
                .expect("active lookup")
                .len(),
            1,
            "retention sweep has intentionally not transitioned the ACTIVE row yet"
        );

        let observer = RuntimeRecordingMediaObserver {
            store: Arc::clone(&runtime.store),
            recording_provider: Arc::clone(&runtime.recording_provider),
        };
        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(45)),
            Ok(())
        );

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_capture_reaches_live_provider_and_fails_closed_after_lease_takeover() {
        let (path, runtime) = recording_health_runtime("capture-live-provider");
        let active = install_active_recording(runtime.store.as_ref());
        assert_eq!(active.state, ucr_model::RecordingState::Active);
        let observer = RuntimeRecordingMediaObserver {
            store: Arc::clone(&runtime.store),
            recording_provider: Arc::clone(&runtime.recording_provider),
        };

        let now = runtime_now_unix_ms().expect("clock");
        let holder_id = "recording-capture-holder";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    holder_id,
                    now,
                    RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
                )
                .expect("acquire provider lease")
        );
        let provider = Arc::new(RecordingCaptureTestProvider::new(
            RecordingProviderHealth::Healthy,
        ));
        let registration = runtime
            .register_recording_provider(provider.clone(), holder_id)
            .expect("register capture provider");

        let frame = recording_capture_frame(42);
        assert_eq!(
            observer.capture_encrypted_frame(&frame),
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        let sweep = runtime
            .dispatch_recording_provider_once(provider.as_ref())
            .expect("dispatch provider start");
        assert_eq!(sweep.applied, 1);
        assert_eq!(observer.capture_encrypted_frame(&frame), Ok(()));
        assert_eq!(
            provider.captures(),
            vec![("recording-capture-id".to_owned(), 2, 42)]
        );

        assert!(
            runtime
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, holder_id)
                .expect("release original lease")
        );
        let replacement_holder = "recording-capture-replacement";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    replacement_holder,
                    now,
                    RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
                )
                .expect("acquire replacement lease")
        );
        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(43)),
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(provider.captures().len(), 1);

        drop(registration);
        assert!(
            runtime
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, replacement_holder,)
                .expect("release replacement lease")
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_capture_survives_active_consent_revision_change() {
        let (path, runtime) = recording_health_runtime("capture-consent-revision");
        install_recording_capture_call(runtime.store.as_ref());
        let now = runtime_now_unix_ms().expect("clock");
        let mut ready = recording_capture_ready_session(now.saturating_sub(1_000));
        ready.consents.push(ucr_model::RecordingConsent {
            participant: ready.requested_by.clone(),
            state: ucr_model::RecordingConsentState::Granted,
            decided_at_unix_ms: ready.requested_at_unix_ms,
        });
        runtime
            .store
            .persist_recording(&ready)
            .expect("persist ready recording");
        let start_at_unix_ms = ready.requested_at_unix_ms + 100;
        let event = recording_capture_start_event(&ready, start_at_unix_ms);
        let active = runtime
            .store
            .start_recording_with_event_and_provider_operation(
                &ready.scope,
                &ready.recording_id,
                ready.revision,
                start_at_unix_ms,
                &event,
            )
            .expect("start recording with provider operation");
        assert_eq!(active.state, ucr_model::RecordingState::Active);
        assert_eq!(active.revision, 2);

        let observer = RuntimeRecordingMediaObserver {
            store: Arc::clone(&runtime.store),
            recording_provider: Arc::clone(&runtime.recording_provider),
        };
        let holder_id = "recording-capture-consent-revision";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    holder_id,
                    now,
                    RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
                )
                .expect("acquire provider lease")
        );
        let provider = Arc::new(RecordingCaptureTestProvider::new(
            RecordingProviderHealth::Healthy,
        ));
        let registration = runtime
            .register_recording_provider(provider.clone(), holder_id)
            .expect("register capture provider");
        let sweep = runtime
            .dispatch_recording_provider_once(provider.as_ref())
            .expect("dispatch provider start");
        assert_eq!(sweep.applied, 1);

        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(50)),
            Ok(())
        );
        assert_eq!(
            provider.captures(),
            vec![("recording-capture-id".to_owned(), 2, 50)]
        );

        let revised = runtime
            .store
            .set_recording_consent(
                &active.scope,
                &active.recording_id,
                active.revision,
                &active.requested_by,
                ucr_model::RecordingConsentState::Granted,
                now,
            )
            .expect("refresh granted consent");
        assert_eq!(revised.state, ucr_model::RecordingState::Active);
        assert_eq!(revised.revision, 3);

        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(51)),
            Ok(())
        );
        assert_eq!(
            provider.captures(),
            vec![
                ("recording-capture-id".to_owned(), 2, 50),
                ("recording-capture-id".to_owned(), 2, 51),
            ]
        );

        drop(registration);
        assert!(
            runtime
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, holder_id)
                .expect("release provider lease")
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_capture_rejects_unavailable_provider_before_side_effect() {
        let (path, runtime) = recording_health_runtime("capture-unavailable");
        let active = install_active_recording(runtime.store.as_ref());
        assert_eq!(active.state, ucr_model::RecordingState::Active);
        let observer = RuntimeRecordingMediaObserver {
            store: Arc::clone(&runtime.store),
            recording_provider: Arc::clone(&runtime.recording_provider),
        };
        let now = runtime_now_unix_ms().expect("clock");
        let holder_id = "recording-capture-unavailable";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    holder_id,
                    now,
                    RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
                )
                .expect("acquire provider lease")
        );
        let provider = Arc::new(RecordingCaptureTestProvider::new(
            RecordingProviderHealth::Unavailable,
        ));
        let registration = runtime
            .register_recording_provider(provider.clone(), holder_id)
            .expect("register unavailable provider");
        let sweep = runtime
            .dispatch_recording_provider_once(provider.as_ref())
            .expect("dispatch provider start");
        assert_eq!(sweep.applied, 1);

        assert_eq!(
            observer.capture_encrypted_frame(&recording_capture_frame(44)),
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert!(provider.captures().is_empty());

        drop(registration);
        assert!(
            runtime
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, holder_id)
                .expect("release provider lease")
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_provider_stop_commits_ready_event_atomically() {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-ready-dispatch-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = ProductionRuntime::open_existing(&path).expect("open runtime");
        let active = install_active_recording(runtime.store.as_ref());
        let stop_at_unix_ms = runtime_now_unix_ms().expect("clock");
        let stop_event = recording_capture_stop_event(&active, stop_at_unix_ms);
        let stopped = runtime
            .store
            .stop_recording_with_event_and_provider_operation(
                &active.scope,
                &active.recording_id,
                active.revision,
                stop_at_unix_ms,
                &stop_event,
            )
            .expect("stop with provider operation");
        assert_eq!(stopped.state, ucr_model::RecordingState::Stopped);

        let provider = RecordingWorkerTestProvider;
        let sweep = runtime
            .dispatch_recording_provider_once(&provider)
            .expect("dispatch provider operations");
        assert_eq!(sweep.failed, 0);
        let ready_events = ucr_core::EventJournalStore::events_for_types(
            runtime.store.as_ref(),
            &stopped.scope,
            &["ucr.recording.ready"],
            10,
        )
        .expect("ready events");
        assert_eq!(ready_events.len(), 1);
        assert_eq!(ready_events[0].logical_order, stopped.revision);
        assert_eq!(ready_events[0].actor.kind, ucr_model::ActorKind::System);
        assert_eq!(
            ready_events[0].actor.on_behalf_of,
            Some(stopped.requested_by.principal_id.clone())
        );

        let stop_request = ucr_core::RecordingProviderRequest::for_session(
            &stopped,
            ucr_core::RecordingProviderOperation::Stop,
        );
        let applied = runtime
            .store
            .recording_provider_operation(&stop_request)
            .expect("stop operation")
            .expect("stop operation exists");
        assert_eq!(
            applied.state,
            ucr_core::RecordingProviderOperationState::Applied
        );
        assert!(
            runtime
                .store
                .recording_provider_stops_needing_ready_event(10)
                .expect("recovery candidates")
                .is_empty()
        );

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_provider_ready_recovery_does_not_repeat_provider_stop() {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-ready-recovery-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = ProductionRuntime::open_existing(&path).expect("open runtime");
        let active = install_active_recording(runtime.store.as_ref());
        let stop_at_unix_ms = runtime_now_unix_ms().expect("clock");
        let stop_event = recording_capture_stop_event(&active, stop_at_unix_ms);
        let stopped = runtime
            .store
            .stop_recording_with_event_and_provider_operation(
                &active.scope,
                &active.recording_id,
                active.revision,
                stop_at_unix_ms,
                &stop_event,
            )
            .expect("stop with provider operation");
        let stop_request = ucr_core::RecordingProviderRequest::for_session(
            &stopped,
            ucr_core::RecordingProviderOperation::Stop,
        );
        runtime
            .store
            .mark_recording_provider_operation_applied(&stop_request)
            .expect("simulate legacy applied stop");

        let recovered = recover_recording_provider_ready_events_once(
            runtime.store.as_ref(),
            stop_at_unix_ms + 1,
            MAX_RECORDING_PROVIDER_OPERATION_BATCH,
            |request, ready_at_unix_ms, recovered_after_upgrade| {
                runtime.recording_provider_ready_event(
                    request,
                    ready_at_unix_ms,
                    recovered_after_upgrade,
                )
            },
        )
        .expect("recover ready event");
        assert_eq!(recovered, 1);
        let ready_events = ucr_core::EventJournalStore::events_for_types(
            runtime.store.as_ref(),
            &stopped.scope,
            &["ucr.recording.ready"],
            10,
        )
        .expect("ready events");
        assert_eq!(ready_events.len(), 1);
        assert!(
            runtime
                .store
                .recording_provider_stops_needing_ready_event(10)
                .expect("recovery candidates")
                .is_empty()
        );

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_provider_health_maps_provider_state_only_with_live_matching_lease() {
        let (path, runtime) = recording_health_runtime("mapping");
        let not_configured = operator_recording_provider_health_at(
            runtime.store.as_ref(),
            &runtime.recording_provider,
            1_000,
        );
        assert_eq!(
            not_configured.status,
            pb::OperatorComponentStatus::NotConfigured as i32
        );

        for (index, (health, expected)) in [
            (
                RecordingProviderHealth::Healthy,
                pb::OperatorComponentStatus::Healthy,
            ),
            (
                RecordingProviderHealth::Degraded,
                pb::OperatorComponentStatus::Degraded,
            ),
            (
                RecordingProviderHealth::Unavailable,
                pb::OperatorComponentStatus::Unavailable,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let now = 10_000 + i64::try_from(index).expect("test index") * 10_000;
            let holder_id = format!("recording-health-holder-{index}");
            assert!(
                runtime
                    .store
                    .try_acquire_runtime_worker_lease(
                        RECORDING_PROVIDER_WORKER_KIND,
                        &holder_id,
                        now,
                        1_000,
                    )
                    .expect("acquire provider lease")
            );
            let registration = runtime
                .register_recording_provider(
                    Arc::new(RecordingHealthTestProvider(health)),
                    &holder_id,
                )
                .expect("register provider");
            let recorder = operator_recording_provider_health_at(
                runtime.store.as_ref(),
                &runtime.recording_provider,
                now + 500,
            );
            assert_eq!(recorder.status, expected as i32);
            assert!(!recorder.detail.contains("test.recording-health"));
            assert!(!recorder.detail.contains(&holder_id));
            drop(registration);
            assert!(
                runtime
                    .store
                    .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, &holder_id)
                    .expect("release provider lease")
            );
        }

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_provider_health_fails_closed_after_lease_expiry_or_takeover() {
        let (path, runtime) = recording_health_runtime("lease");
        let holder_id = "recording-health-original";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    holder_id,
                    10_000,
                    1_000,
                )
                .expect("acquire provider lease")
        );
        let registration = runtime
            .register_recording_provider(
                Arc::new(RecordingHealthTestProvider(
                    RecordingProviderHealth::Healthy,
                )),
                holder_id,
            )
            .expect("register provider");

        let healthy = operator_recording_provider_health_at(
            runtime.store.as_ref(),
            &runtime.recording_provider,
            10_500,
        );
        assert_eq!(healthy.status, pb::OperatorComponentStatus::Healthy as i32);

        let expired = operator_recording_provider_health_at(
            runtime.store.as_ref(),
            &runtime.recording_provider,
            11_000,
        );
        assert_eq!(
            expired.status,
            pb::OperatorComponentStatus::Unavailable as i32
        );

        let replacement_holder = "recording-health-replacement";
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    replacement_holder,
                    11_000,
                    1_000,
                )
                .expect("replace expired provider lease")
        );
        let stale = operator_recording_provider_health_at(
            runtime.store.as_ref(),
            &runtime.recording_provider,
            11_100,
        );
        assert_eq!(
            stale.status,
            pb::OperatorComponentStatus::Unavailable as i32
        );
        assert!(!stale.detail.contains(holder_id));
        assert!(!stale.detail.contains(replacement_holder));

        drop(registration);
        let cleared = operator_recording_provider_health_at(
            runtime.store.as_ref(),
            &runtime.recording_provider,
            11_100,
        );
        assert_eq!(
            cleared.status,
            pb::OperatorComponentStatus::NotConfigured as i32
        );
        assert!(
            runtime
                .store
                .release_runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND, replacement_holder)
                .expect("release replacement lease")
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[derive(Debug)]
    struct RecordingWorkerTestProvider;

    impl ucr_core::RecordingMediaProvider for RecordingWorkerTestProvider {
        fn provider_id(&self) -> &'static str {
            "test.recording-worker"
        }

        fn health(&self) -> ucr_core::RecordingProviderHealth {
            ucr_core::RecordingProviderHealth::Healthy
        }

        fn apply(
            &self,
            _request: &ucr_core::RecordingProviderRequest,
        ) -> Result<(), ucr_core::RecordingProviderError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn recording_provider_worker_rejects_unsafe_poll_interval_before_side_effects() {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-provider-poll-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = Arc::new(ProductionRuntime::open_existing(&path).expect("open runtime"));
        let error = Arc::clone(&runtime)
            .run_recording_provider_worker(
                Arc::new(RecordingWorkerTestProvider),
                Duration::from_millis(99),
            )
            .await
            .expect_err("unsafe polling interval must fail closed");
        assert!(error.contains("between 100 ms and 60 s"));
        assert!(
            runtime
                .store
                .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
                .expect("worker lease lookup")
                .is_none()
        );
        assert!(
            runtime
                .recording_provider
                .lock()
                .expect("provider health registry")
                .is_none()
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn recording_provider_worker_refuses_competing_live_lease() {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-provider-lease-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = Arc::new(ProductionRuntime::open_existing(&path).expect("open runtime"));
        let now = runtime_now_unix_ms().expect("clock");
        assert!(
            runtime
                .store
                .try_acquire_runtime_worker_lease(
                    RECORDING_PROVIDER_WORKER_KIND,
                    "existing-recording-provider-worker",
                    now,
                    RECORDING_PROVIDER_WORKER_LEASE_DURATION_MS,
                )
                .expect("seed competing lease")
        );

        let error = Arc::clone(&runtime)
            .run_recording_provider_worker(
                Arc::new(RecordingWorkerTestProvider),
                DEFAULT_RECORDING_PROVIDER_POLL_INTERVAL,
            )
            .await
            .expect_err("second worker must fail closed");
        assert!(error.contains("another recording provider worker holds the durable lease"));
        let lease = runtime
            .store
            .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
            .expect("worker lease lookup")
            .expect("existing lease retained");
        assert_eq!(lease.holder_id, "existing-recording-provider-worker");
        assert!(
            runtime
                .recording_provider
                .lock()
                .expect("provider health registry")
                .is_none()
        );
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn recording_provider_worker_cancellation_releases_lease_and_registration() {
        let path = std::env::temp_dir().join(format!(
            "ucr-recording-provider-cancel-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize store");
        let runtime = Arc::new(ProductionRuntime::open_existing(&path).expect("open runtime"));
        let task = tokio::spawn(Arc::clone(&runtime).run_recording_provider_worker(
            Arc::new(RecordingWorkerTestProvider),
            DEFAULT_RECORDING_PROVIDER_POLL_INTERVAL,
        ));

        let mut ready = false;
        for _ in 0..200 {
            let lease_present = runtime
                .store
                .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
                .expect("worker lease lookup")
                .is_some();
            let provider_present = runtime
                .recording_provider
                .lock()
                .expect("provider health registry")
                .is_some();
            if lease_present && provider_present {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ready, "recording provider worker never became ready");

        task.abort();
        let cancelled = task.await.expect_err("worker task must be cancelled");
        assert!(cancelled.is_cancelled());
        assert!(
            runtime
                .store
                .runtime_worker_lease(RECORDING_PROVIDER_WORKER_KIND)
                .expect("worker lease lookup after cancellation")
                .is_none(),
            "cancelled worker must release the durable lease immediately"
        );
        assert!(
            runtime
                .recording_provider
                .lock()
                .expect("provider health registry after cancellation")
                .is_none(),
            "cancelled worker must unregister the in-process provider"
        );

        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn private_operator_listener_reports_resolved_ephemeral_address() {
        let public_bind: SocketAddr = "127.0.0.1:55051".parse().expect("public bind");
        let operator_bind: SocketAddr = "127.0.0.1:0".parse().expect("operator bind");
        let (_incoming, resolved) =
            bind_private_operator_listener(public_bind, operator_bind, "test")
                .await
                .expect("bind ephemeral operator listener");

        assert!(resolved.ip().is_loopback());
        assert_ne!(resolved.port(), 0);
    }

    #[tokio::test]
    async fn private_operator_listener_rejects_public_bind_alias() {
        let bind: SocketAddr = "127.0.0.1:55051".parse().expect("bind");
        let error = bind_private_operator_listener(bind, bind, "test")
            .await
            .expect_err("same public/operator bind must fail closed");
        assert!(error.contains("operator bind must be different"));
    }

    fn static_machine_auth_verification_keys(
        config: &MachineAuthRuntimeConfig,
    ) -> &MachineTokenPublicKeySet {
        match &config.signing {
            MachineAuthSigningConfig::Static {
                verification_keys, ..
            } => verification_keys,
            MachineAuthSigningConfig::Provider { .. } => {
                panic!("expected static machine auth config")
            }
        }
    }

    #[test]
    fn machine_auth_config_requires_https_and_redacts_signing_key() {
        let config = MachineAuthRuntimeConfig::new(
            "https://auth.example.test",
            "ucr-api",
            "key-2026-09",
            [7_u8; 32],
            "https://auth.example.test/oauth2/token",
            "https://auth.example.test/.well-known/jwks.json",
            900,
        )
        .expect("machine auth config")
        .with_previous_signing_key("key-2026-08", [6_u8; 32])
        .expect("previous signing key");
        assert_eq!(
            static_machine_auth_verification_keys(&config).keys().len(),
            2
        );
        assert_eq!(
            static_machine_auth_verification_keys(&config).keys()[0]
                .key_id
                .as_opaque()
                .as_str(),
            "key-2026-09"
        );
        assert_eq!(
            static_machine_auth_verification_keys(&config).keys()[1]
                .key_id
                .as_opaque()
                .as_str(),
            "key-2026-08"
        );
        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("[7, 7, 7"));
        assert!(
            MachineAuthRuntimeConfig::new(
                "http://auth.example.test",
                "ucr-api",
                "key-a",
                [1_u8; 32],
                "https://auth.example.test/oauth2/token",
                "https://auth.example.test/.well-known/jwks.json",
                900,
            )
            .is_err()
        );
    }

    #[test]
    fn machine_auth_overlap_is_restart_stable_and_retirement_is_explicit() {
        let build = || {
            MachineAuthRuntimeConfig::new(
                "https://auth.example.test",
                "ucr-api",
                "key-active",
                [9_u8; 32],
                "https://auth.example.test/oauth2/token",
                "https://auth.example.test/.well-known/jwks.json",
                900,
            )
            .expect("active machine auth config")
            .with_previous_signing_key("key-previous", [8_u8; 32])
            .expect("previous signing key")
        };

        let before_restart = build();
        let after_restart = build();
        assert_eq!(
            static_machine_auth_verification_keys(&before_restart),
            static_machine_auth_verification_keys(&after_restart)
        );
        assert_eq!(
            static_machine_auth_verification_keys(&after_restart)
                .keys()
                .len(),
            2
        );

        let retired = MachineAuthRuntimeConfig::new(
            "https://auth.example.test",
            "ucr-api",
            "key-active",
            [9_u8; 32],
            "https://auth.example.test/oauth2/token",
            "https://auth.example.test/.well-known/jwks.json",
            900,
        )
        .expect("retired previous key config");
        assert_eq!(
            static_machine_auth_verification_keys(&retired).keys().len(),
            1
        );
        assert_eq!(
            static_machine_auth_verification_keys(&retired).keys()[0]
                .key_id
                .as_opaque()
                .as_str(),
            "key-active"
        );
    }

    #[test]
    fn realtime_capability_projection_defaults_fail_closed_and_derives_turn() {
        let base = RealtimeRuntimeConfig::new("https://conference.example.test/join", [3_u8; 32])
            .expect("realtime config");
        let default_capabilities = base.universal_conference_capabilities();
        assert!(!default_capabilities.browser_realtime_gateway);
        assert!(!default_capabilities.production_webrtc);
        assert!(!default_capabilities.turn);
        assert!(!default_capabilities.recording);
        assert!(!default_capabilities.horizontal_sfu);

        let configured = base
            .with_webrtc_ice(
                Vec::new(),
                vec!["turns:turn.example.test:5349?transport=tcp".to_owned()],
                Some([4_u8; 32]),
                300,
                false,
            )
            .expect("TURN config")
            .with_browser_realtime_gateway(true)
            .with_sfu_placement_lifecycle(true);
        assert!(configured.sfu_placement_lifecycle);
        let capabilities = configured.universal_conference_capabilities();
        assert!(capabilities.browser_realtime_gateway);
        assert!(!capabilities.production_webrtc);
        assert!(capabilities.turn);
        assert!(!capabilities.recording);
        assert!(!capabilities.horizontal_sfu);
    }

    #[test]
    fn production_local_daemon_refuses_remote_plaintext_bind() {
        let loopback: SocketAddr = "127.0.0.1:50051".parse().expect("loopback");
        let remote: SocketAddr = "0.0.0.0:50051".parse().expect("remote");
        assert_eq!(validate_local_bind(loopback), Ok(()));
        assert!(validate_local_bind(remote).is_err());
    }

    #[test]
    fn webhook_worker_health_reflects_durable_lease_without_exposing_holder() {
        let path = std::env::temp_dir().join(format!(
            "ucr-runtime-worker-health-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        let store = SqliteLocalStore::open(&path).expect("open store");

        let absent = operator_webhook_worker_health_at(&store, 1_000);
        assert_eq!(
            absent.status,
            pb::OperatorComponentStatus::NotConfigured as i32
        );

        assert!(
            store
                .try_acquire_runtime_worker_lease(
                    WEBHOOK_DELIVERY_WORKER_KIND,
                    "worker-private-id",
                    1_000,
                    1_000,
                )
                .expect("acquire lease")
        );
        let healthy = operator_webhook_worker_health_at(&store, 1_500);
        assert_eq!(healthy.status, pb::OperatorComponentStatus::Healthy as i32);
        assert!(!healthy.detail.contains("worker-private-id"));

        let expired = operator_webhook_worker_health_at(&store, 2_000);
        assert_eq!(
            expired.status,
            pb::OperatorComponentStatus::Unavailable as i32
        );
        assert!(!expired.detail.contains("worker-private-id"));

        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn operator_sfu_control_registers_lists_and_drains_only_in_realtime_runtime() {
        let path = std::env::temp_dir().join(format!(
            "ucr-runtime-sfu-control-{}-{}.sqlite",
            std::process::id(),
            runtime_now_unix_ms().expect("clock")
        ));
        let store = Arc::new(SqliteLocalStore::open(&path).expect("open store"));
        let heartbeat = OperatorSfuNodeHeartbeat {
            node_id: OpaqueId::new("sfu-eu-1").expect("node id"),
            region: "eu-west-1".to_owned(),
            state: ucr_sfu::SfuNodeState::Healthy,
            active_sessions: 2,
            max_sessions: 100,
            lease_ttl_ms: 30_000,
            endpoint: ucr_sfu::SfuNodeEndpoint::new("127.0.0.1:7001".parse().expect("endpoint"))
                .expect("valid endpoint"),
        };

        let recording_provider = Arc::new(Mutex::new(None));
        let basic = ProductionOperatorHealthSource::basic(
            Arc::clone(&store),
            Arc::clone(&recording_provider),
        );
        assert_eq!(
            basic.heartbeat_sfu_node(heartbeat.clone()),
            Err(OperatorSfuClusterError::NotConfigured)
        );

        let realtime = ProductionOperatorHealthSource::realtime(
            Arc::clone(&store),
            Arc::new(RealtimeSessionRegistry::new(8, 2)),
            Arc::new(LiveWebRtcProvider::new().expect("live provider")),
            false,
            Arc::new(Mutex::new(SfuClusterDirectory::default())),
            recording_provider,
        );
        let registered = realtime
            .heartbeat_sfu_node(heartbeat)
            .expect("register heartbeat");
        assert_eq!(registered.node.node_id.as_str(), "sfu-eu-1");
        assert_eq!(registered.node.active_sessions, 2);
        assert_eq!(registered.reserved_sessions, 0);
        assert_eq!(registered.effective_sessions, 2);
        assert!(registered.node.lease_expires_at_unix_ms > 0);

        let nodes = realtime.list_sfu_nodes().expect("list nodes");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node.node_id.as_str(), "sfu-eu-1");
        assert_eq!(nodes[0].reserved_sessions, 0);
        assert_eq!(nodes[0].effective_sessions, 2);

        let drained = realtime
            .drain_sfu_node(&OpaqueId::new("sfu-eu-1").expect("node id"))
            .expect("drain node");
        assert_eq!(drained.node.state, ucr_sfu::SfuNodeState::Draining);
        assert_eq!(drained.reserved_sessions, 0);
        assert_eq!(drained.effective_sessions, 2);

        drop(realtime);
        drop(basic);
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[derive(Debug)]
    struct IngressAcceptanceProvider {
        page: ucr_model::BridgeEventPage,
        manifest: ucr_model::BridgeProviderManifest,
    }

    impl ucr_bridge::BridgeProvider for IngressAcceptanceProvider {
        fn manifest(&self) -> ucr_model::BridgeProviderManifest {
            self.manifest.clone()
        }

        fn execute(
            &self,
            _: &ucr_model::BridgeAction,
        ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure>
        {
            panic!("ingress must not execute outbound actions")
        }

        fn poll_events(
            &self,
            _: &TenantScope,
            _: &ucr_model::IntegrationId,
            _: Option<&ucr_model::BridgeEventCursor>,
            _: usize,
        ) -> Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeProviderFailure> {
            Ok(self.page.clone())
        }
    }

    fn ingress_grant(
        store: &SqliteLocalStore,
        subject: &ucr_model::ScopedPrincipal,
        permission: &str,
    ) {
        use ucr_core::PermissionGrantStore;
        store
            .grant_permission(&ucr_model::PermissionGrant {
                grantee: subject.clone(),
                permission: permission.to_owned(),
                scope: ucr_model::PermissionScope::Exact(subject.scope.clone()),
            })
            .expect("grant");
    }

    fn ingress_acceptance_provider(
        scope: &TenantScope,
        integration: &ucr_model::IntegrationId,
    ) -> IngressAcceptanceProvider {
        use ucr_model::{
            BridgeCapability, BridgeDataPermission, BridgeEventCursor, BridgeEventPage,
            BridgeInboundEvent, BridgeProviderManifest, ProtocolVersion,
        };
        IngressAcceptanceProvider {
            manifest: BridgeProviderManifest {
                provider_id: "vendor.test.ingress".to_owned(),
                sdk_min: ucr_protocol::BRIDGE_SDK_VERSION,
                sdk_max: ucr_protocol::BRIDGE_SDK_VERSION,
                protocol_min: ProtocolVersion::new(1, 0),
                protocol_max: ProtocolVersion::new(1, 0),
                capabilities: vec![BridgeCapability::Text],
                permissions: vec![
                    BridgeDataPermission::MessageContent,
                    BridgeDataPermission::ExternalIdentityReferences,
                    BridgeDataPermission::InboundEvents,
                ],
                extensions: vec![],
            },
            page: BridgeEventPage {
                events: vec![BridgeInboundEvent {
                    scope: scope.clone(),
                    integration_id: integration.clone(),
                    external_event_id: b"event".to_vec(),
                    external_conversation_id: b"room".to_vec(),
                    external_actor_id: Some(b"actor".to_vec()),
                    capability: BridgeCapability::Text,
                    payload: b"hello".to_vec(),
                    occurred_at_unix_ms: 1_700_000_000_001,
                }],
                next_cursor: Some(BridgeEventCursor {
                    token: b"cursor-1".to_vec(),
                }),
            },
        }
    }

    fn provision_ingress_sender(
        store: &SqliteLocalStore,
        sender: &ucr_model::ScopedPrincipal,
        events: &[ucr_model::BridgeInboundEvent],
    ) {
        use ucr_core::{
            DeviceLifecycleStore, ExternalIdentityBindingStore, GroupStore, IdentityStore,
            PrincipalIdentityBindingStore,
        };
        use ucr_model::{
            ConversationId, ConversationKind, ConversationRecord, ConversationRef, DeliveryPolicy,
            DeviceId, DeviceLifecycleState, ExternalIdentityBinding, GroupBridgeMapping,
            GroupCryptoState, GroupHistoryPolicy, GroupId, GroupMediaState, GroupOwnership,
            GroupRecord, IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord,
            PrincipalIdentityBinding,
        };
        let scope = sender.scope.clone();
        let identity_id = IdentityId::from_opaque(OpaqueId::new("identity").expect("id"));
        store
            .persist_identity(&IdentityRecord {
                scope: scope.clone(),
                identity_id: identity_id.clone(),
                ownership: IdentityOwnership::PlatformManaged,
                evidence: IdentityEvidence::ExternalProviderVerified,
                expires_at_unix_ms: None,
            })
            .expect("identity");
        for event in events {
            store
                .persist_external_identity_binding(&ExternalIdentityBinding {
                    scope: scope.clone(),
                    integration_id: event.integration_id.clone(),
                    external_namespace: "vendor.test.actor".to_owned(),
                    external_entity_id: event.external_actor_id.clone().expect("external actor"),
                    identity_id: identity_id.clone(),
                })
                .expect("external binding");
        }
        store
            .persist_principal_identity_binding(&PrincipalIdentityBinding {
                scope: scope.clone(),
                principal: sender.principal.clone(),
                identity_id: identity_id.clone(),
            })
            .expect("principal binding");
        store
            .register_device(
                &scope,
                &DeviceDescriptor {
                    device_id: DeviceId::from_opaque(OpaqueId::new("device").expect("id")),
                    identity_id,
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("device");
        let conversation = ConversationRef {
            conversation_id: ConversationId::from_opaque(OpaqueId::new("conv").expect("id")),
            kind: ConversationKind::PrivateGroup,
        };
        store
            .create_group(
                &ConversationRecord {
                    scope: scope.clone(),
                    conversation: conversation.clone(),
                    parent_conversation_id: None,
                },
                &GroupRecord {
                    scope,
                    group_id: GroupId::from_opaque(OpaqueId::new("group").expect("id")),
                    conversation,
                    ownership: GroupOwnership::PersonOwned(sender.principal.clone()),
                    history_policy: GroupHistoryPolicy::FullHistory,
                    delivery_policy: DeliveryPolicy::Durable,
                    crypto_state: GroupCryptoState {
                        capability_id: None,
                        epoch: 0,
                        state_ref: None,
                    },
                    public_policy: None,
                    media_state: GroupMediaState::Idle,
                    bridge_mappings: events
                        .iter()
                        .map(|event| GroupBridgeMapping {
                            integration_id: event.integration_id.clone(),
                            external_group_id: event.external_conversation_id.clone(),
                        })
                        .collect(),
                    replication_generation: 0,
                    revision: 0,
                },
                sender,
            )
            .expect("group");
    }

    fn grant_ingress_prerequisites(
        store: &SqliteLocalStore,
        poller: &ucr_model::ScopedPrincipal,
        sender: &ucr_model::ScopedPrincipal,
    ) {
        for permission in [
            ucr_protocol::BRIDGE_EVENTS_READ_PERMISSION,
            ucr_protocol::BRIDGE_REGISTRATION_READ_PERMISSION,
            ucr_protocol::EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
            ucr_protocol::IDENTITY_READ_PERMISSION,
            ucr_protocol::DEVICE_READ_PERMISSION,
        ] {
            ingress_grant(store, poller, permission);
        }
        for permission in [
            ucr_protocol::BRIDGE_EVENTS_READ_PERMISSION,
            ucr_protocol::GROUP_READ_PERMISSION,
            ucr_protocol::MESSAGE_WRITE_PERMISSION,
        ] {
            ingress_grant(store, sender, permission);
        }
    }

    #[test]
    fn production_bridge_ingress_requires_author_grant_and_replays_after_reopen() {
        use ucr_core::{BridgeIngressStore, BridgeRegistrationStore, MessageStore};
        use ucr_model::{
            BridgeEventCursor, BridgeRegistration, BridgeRegistrationState, IntegrationId,
            PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal,
        };
        let path = std::env::temp_dir().join(format!(
            "ucr-bridge-acceptance-{}.sqlite",
            generate_opaque_id().expect("id").as_str()
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize");
        let runtime = ProductionRuntime::open_existing(&path).expect("runtime");
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(OpaqueId::new("tenant").expect("id")),
            namespace_id: None,
        };
        let sender = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(OpaqueId::new("sender").expect("id")),
                kind: PrincipalKind::Person,
            },
        };
        let poller = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(OpaqueId::new("poller").expect("id")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let integration = IntegrationId::from_opaque(OpaqueId::new("integration").expect("id"));
        let mut provider = ingress_acceptance_provider(&scope, &integration);
        let store = runtime.store.as_ref();
        store
            .install_bridge_registration(&BridgeRegistration {
                scope: scope.clone(),
                integration_id: integration.clone(),
                manifest: provider.manifest.clone(),
                state: BridgeRegistrationState::Active,
                generation: 1,
                account_mode: ucr_model::AccountMode::Bot,
                owner_principal_id: None,
            })
            .expect("registration");
        provision_ingress_sender(store, &sender, &provider.page.events);
        grant_ingress_prerequisites(store, &poller, &sender);
        let id = ucr_protocol::bridge_inbound_message_id(&provider.page.events[0]).expect("id");
        let initial = store
            .bridge_ingress_checkpoint(&scope, &integration)
            .expect("checkpoint");
        assert!(
            runtime
                .dispatch_bridge_ingress_once(&poller, &integration, &provider, "vendor.test.actor")
                .is_err()
        );
        assert_eq!(store.message(&scope, &id), Ok(None));
        assert_eq!(
            store.bridge_ingress_checkpoint(&scope, &integration),
            Ok(initial)
        );
        ingress_grant(
            store,
            &sender,
            ucr_protocol::BRIDGE_INGRESS_AUTHOR_PERMISSION,
        );
        assert_eq!(
            runtime.dispatch_bridge_ingress_once(
                &poller,
                &integration,
                &provider,
                "vendor.test.actor"
            ),
            Ok(Some(1))
        );
        let message = store.message(&scope, &id).expect("read").expect("message");
        assert_eq!(message.content, b"hello");
        assert_eq!(message.logical_order, 1);
        assert_eq!(
            store
                .bridge_ingress_checkpoint(&scope, &integration)
                .expect("checkpoint")
                .cursor,
            provider.page.next_cursor
        );
        drop(runtime);
        let runtime = ProductionRuntime::open_existing(&path).expect("reopen");
        provider.page.next_cursor = Some(BridgeEventCursor {
            token: b"cursor-2".to_vec(),
        });
        assert_eq!(
            runtime.dispatch_bridge_ingress_once(
                &poller,
                &integration,
                &provider,
                "vendor.test.actor"
            ),
            Ok(Some(0))
        );
        assert_eq!(runtime.store.message(&scope, &id), Ok(Some(message)));
        drop(runtime);
        let _ = std::fs::remove_file(path);
    }

    #[derive(Debug)]
    struct BridgePollGate {
        entered: std::sync::mpsc::Sender<()>,
        released: Mutex<bool>,
        wake: std::sync::Condvar,
    }

    impl BridgePollGate {
        fn enter(&self) {
            self.entered.send(()).expect("poll entered");
            let (released, _) = self
                .wake
                .wait_timeout_while(
                    self.released.lock().expect("gate"),
                    Duration::from_secs(30),
                    |released| !*released,
                )
                .expect("wait for concurrent polls");
            assert!(*released, "concurrent polls did not release");
        }

        fn release(&self) {
            *self.released.lock().expect("gate") = true;
            self.wake.notify_all();
        }
    }

    #[derive(Debug)]
    struct BridgeTestClient {
        gate: Option<Arc<BridgePollGate>>,
        fail: bool,
    }

    impl BridgeTestClient {
        fn enter(&self) {
            if let Some(gate) = &self.gate {
                gate.enter();
            }
        }
    }

    impl ucr_bridge_telegram::TelegramApiClient for BridgeTestClient {
        fn send_text(
            &self,
            _: &ucr_bridge_telegram::TelegramChatTarget,
            _: &str,
        ) -> Result<ucr_bridge_telegram::TelegramSentMessage, ucr_bridge_telegram::TelegramApiFailure>
        {
            panic!("ingress must not send")
        }

        fn poll_text_updates(
            &self,
            _: Option<i64>,
            _: usize,
        ) -> Result<ucr_bridge_telegram::TelegramUpdateBatch, ucr_bridge_telegram::TelegramApiFailure>
        {
            self.enter();
            if self.fail {
                return Err(ucr_bridge_telegram::TelegramApiFailure::RateLimited);
            }
            Ok(ucr_bridge_telegram::TelegramUpdateBatch {
                updates: vec![ucr_bridge_telegram::TelegramTextUpdate {
                    update_id: 1,
                    chat_id: 42,
                    actor_id: Some(7),
                    text: "telegram".to_owned(),
                    occurred_at_unix_seconds: 1_700_000_000,
                }],
                next_offset: Some(2),
            })
        }
    }

    impl ucr_bridge_vk::VkApiClient for BridgeTestClient {
        fn send_text(
            &self,
            _: ucr_bridge_vk::VkPeerTarget,
            _: i32,
            _: &str,
        ) -> Result<ucr_bridge_vk::VkSentMessage, ucr_bridge_vk::VkApiFailure> {
            panic!("ingress must not send")
        }

        fn poll_text_events(
            &self,
            _: Option<&str>,
            _: usize,
        ) -> Result<ucr_bridge_vk::VkEventBatch, ucr_bridge_vk::VkApiFailure> {
            self.enter();
            Ok(ucr_bridge_vk::VkEventBatch {
                events: vec![ucr_bridge_vk::VkTextEvent {
                    event_id: "1".to_owned(),
                    peer_id: 42,
                    actor_id: 7,
                    text: "vk".to_owned(),
                    occurred_at_unix_seconds: 1_700_000_000,
                }],
                next_cursor: "2".to_owned(),
            })
        }
    }

    impl ucr_bridge_max::MaxApiClient for BridgeTestClient {
        fn send_text(
            &self,
            _: ucr_bridge_max::MaxTarget,
            _: &str,
        ) -> Result<ucr_bridge_max::MaxSentMessage, ucr_bridge_max::MaxApiFailure> {
            panic!("ingress must not send")
        }

        fn poll_text_updates(
            &self,
            _: Option<i64>,
            _: usize,
        ) -> Result<ucr_bridge_max::MaxUpdateBatch, ucr_bridge_max::MaxApiFailure> {
            self.enter();
            Ok(ucr_bridge_max::MaxUpdateBatch {
                updates: vec![ucr_bridge_max::MaxTextUpdate {
                    event_id: "1".to_owned(),
                    chat_id: 42,
                    actor_id: Some(7),
                    text: "max".to_owned(),
                    occurred_at_unix_ms: 1_700_000_000_000,
                }],
                next_marker: Some(2),
            })
        }
    }

    fn bridge_test_providers(
        gate: Option<&Arc<BridgePollGate>>,
        fail_telegram: bool,
    ) -> [Box<dyn ucr_bridge::BridgeProvider>; 3] {
        let client = |fail| BridgeTestClient {
            gate: gate.cloned(),
            fail,
        };
        [
            Box::new(ucr_bridge_telegram::TelegramProvider::new(client(
                fail_telegram,
            ))),
            Box::new(ucr_bridge_vk::VkProvider::new(client(false))),
            Box::new(ucr_bridge_max::MaxProvider::new(client(false))),
        ]
    }

    fn run_concurrent_bridge_polls(
        path: &Path,
        observer: &ProductionRuntime,
        poller: &ucr_model::ScopedPrincipal,
        integrations: &[ucr_model::IntegrationId; 3],
        healthy: &[Box<dyn ucr_bridge::BridgeProvider>; 3],
    ) -> Vec<Result<Option<usize>, String>> {
        let runners: Vec<_> = (0..3)
            .map(|_| ProductionRuntime::open_existing(path).expect("independent runtime"))
            .collect();
        let (entered, receiver) = std::sync::mpsc::channel();
        let gate = Arc::new(BridgePollGate {
            entered,
            released: Mutex::new(false),
            wake: std::sync::Condvar::new(),
        });
        let providers = bridge_test_providers(Some(&gate), true);
        std::thread::scope(|threads| {
            let handles: Vec<_> = runners
                .iter()
                .zip(integrations)
                .zip(&providers)
                .map(|((runner, integration), provider)| {
                    threads.spawn(move || {
                        runner.dispatch_bridge_ingress_once(
                            poller,
                            integration,
                            provider.as_ref(),
                            "vendor.test.actor",
                        )
                    })
                })
                .collect();
            let all_entered =
                (0..3).all(|_| receiver.recv_timeout(Duration::from_secs(10)).is_ok());
            let diagnostics = observer.diagnostics();
            let scoped: Vec<_> = integrations
                .iter()
                .map(|integration| {
                    observer.bridge_ingress_lease_active_for(&poller.scope, integration)
                })
                .collect();
            let contender = observer.dispatch_bridge_ingress_once(
                poller,
                &integrations[0],
                healthy[0].as_ref(),
                "vendor.test.actor",
            );
            gate.release();
            assert!(all_entered, "three provider polls must overlap");
            assert_eq!(
                diagnostics
                    .expect("diagnostics")
                    .bridge_ingress_active_leases,
                3
            );
            assert_eq!(scoped, vec![Ok(true), Ok(true), Ok(true)]);
            assert_eq!(contender, Ok(None), "same integration must not poll twice");
            handles
                .into_iter()
                .map(|handle| handle.join().expect("worker"))
                .collect::<Vec<_>>()
        })
    }

    fn assert_bridge_ingress_order(
        store: &SqliteLocalStore,
        scope: &TenantScope,
        events: &[ucr_model::BridgeInboundEvent],
    ) {
        use ucr_core::MessageStore;

        let telegram_id = ucr_protocol::bridge_inbound_message_id(&events[0]).expect("id");
        let mut orders = Vec::new();
        for event in events {
            let id = ucr_protocol::bridge_inbound_message_id(event).expect("id");
            let message = store.message(scope, &id).expect("read").expect("message");
            assert_eq!(message.content, event.payload);
            assert_eq!(
                message.origin.integration_id.as_ref(),
                Some(&event.integration_id)
            );
            orders.push(message.logical_order);
        }
        orders.sort_unstable();
        assert_eq!(orders, vec![1, 2, 3]);
        assert_eq!(
            store
                .message(scope, &telegram_id)
                .expect("read")
                .expect("message")
                .logical_order,
            3
        );
    }

    #[test]
    fn production_bridge_ingress_runs_three_real_adapters_concurrently_and_recovers() {
        use ucr_core::{BridgeIngressStore, BridgeRegistrationStore, MessageStore};
        use ucr_model::{
            BridgeRegistration, BridgeRegistrationState, IntegrationId, PrincipalId, PrincipalKind,
            PrincipalRef, ScopedPrincipal,
        };

        let path = std::env::temp_dir().join(format!(
            "ucr-bridge-concurrent-{}.sqlite",
            generate_opaque_id().expect("id").as_str()
        ));
        ProductionRuntime::initialize_database(&path).expect("initialize");
        let observer = ProductionRuntime::open_existing(&path).expect("runtime");
        let store = observer.store.as_ref();
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(OpaqueId::new("tenant").expect("id")),
            namespace_id: None,
        };
        let principal = |name, kind| ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(OpaqueId::new(name).expect("id")),
                kind,
            },
        };
        let sender = principal("sender", PrincipalKind::Person);
        let poller = principal("poller", PrincipalKind::ServiceAccount);
        let integrations = ["telegram", "vk", "max"]
            .map(|name| IntegrationId::from_opaque(OpaqueId::new(name).expect("id")));
        let healthy = bridge_test_providers(None, false);
        let mut pages = Vec::new();
        for (integration, provider) in integrations.iter().zip(&healthy) {
            store
                .install_bridge_registration(&BridgeRegistration {
                    scope: scope.clone(),
                    integration_id: integration.clone(),
                    manifest: provider.manifest(),
                    state: BridgeRegistrationState::Active,
                    generation: 1,
                    account_mode: ucr_model::AccountMode::Bot,
                    owner_principal_id: None,
                })
                .expect("registration");
            pages.push(
                provider
                    .poll_events(&scope, integration, None, 100)
                    .expect("page"),
            );
        }
        let events: Vec<_> = pages.iter().flat_map(|page| page.events.clone()).collect();
        provision_ingress_sender(store, &sender, &events);
        grant_ingress_prerequisites(store, &poller, &sender);
        ingress_grant(
            store,
            &sender,
            ucr_protocol::BRIDGE_INGRESS_AUTHOR_PERMISSION,
        );

        let initial = store
            .bridge_ingress_checkpoint(&scope, &integrations[0])
            .expect("checkpoint");
        let results =
            run_concurrent_bridge_polls(&path, &observer, &poller, &integrations, &healthy);
        assert_eq!(results, vec![Ok(None), Ok(Some(1)), Ok(Some(1))]);
        assert_eq!(
            store.bridge_ingress_checkpoint(&scope, &integrations[0]),
            Ok(initial)
        );
        assert_eq!(
            observer
                .diagnostics()
                .expect("diagnostics")
                .bridge_ingress_active_leases,
            0
        );
        for (integration, page) in integrations.iter().zip(&pages).skip(1) {
            assert_eq!(
                store
                    .bridge_ingress_checkpoint(&scope, integration)
                    .expect("checkpoint")
                    .cursor,
                page.next_cursor
            );
        }
        let telegram_id = ucr_protocol::bridge_inbound_message_id(&events[0]).expect("id");
        assert_eq!(store.message(&scope, &telegram_id), Ok(None));
        assert_eq!(
            observer.dispatch_bridge_ingress_once(
                &poller,
                &integrations[0],
                healthy[0].as_ref(),
                "vendor.test.actor",
            ),
            Ok(Some(1))
        );
        assert_bridge_ingress_order(store, &scope, &events);
        drop(observer);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bridge_ingress_retries_only_transient_provider_failures() {
        use ucr_bridge::{BridgeError, BridgeProviderFailureKind};
        for kind in [
            BridgeProviderFailureKind::Unavailable,
            BridgeProviderFailureKind::Backpressure,
            BridgeProviderFailureKind::RateLimited,
        ] {
            assert_eq!(
                bridge_ingress_attempt_outcome(Err(BridgeError::Provider(kind))),
                Ok(None)
            );
        }
        for error in [
            BridgeError::Provider(BridgeProviderFailureKind::Rejected),
            BridgeError::EventBindingMismatch,
            BridgeError::Store(DurableStoreError::Conflict),
            BridgeError::Store(DurableStoreError::Unavailable),
            BridgeError::RegistrationInactive,
        ] {
            assert!(bridge_ingress_attempt_outcome(Err(error)).is_err());
        }
        assert_eq!(
            bridge_ingress_attempt_outcome(Ok(ucr_model::BridgeEventPage {
                events: vec![],
                next_cursor: None,
            })),
            Ok(Some(0))
        );
    }

    #[test]
    fn diagnostics_and_metrics_are_metadata_only() {
        let diagnostics = RuntimeDiagnostics {
            schema_version: 31,
            storage_health: StorageHealth::Healthy,
            runtime_mode: RUNTIME_MODE,
            bridge_ingress_lease_active: false,
            bridge_ingress_active_leases: 0,
        };
        let json = diagnostics.json();
        let metrics = diagnostics.prometheus();

        assert!(json.contains("storage_health"));
        assert!(metrics.contains("ucr_runtime_up 1"));
        for forbidden in ["message", "payload", "credential", "secret", "private_key"] {
            assert!(!json.contains(forbidden));
            assert!(!metrics.contains(forbidden));
        }
    }
}
