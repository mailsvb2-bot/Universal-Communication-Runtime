#![forbid(unsafe_code)]

mod aead;
mod agreement;
mod bridge_session;
mod confirmation;
mod endpoint_state;
mod group_media;
#[cfg(feature = "hybrid-pqc")]
mod hybrid_pqc;
mod kdf;
mod key_provider;
mod machine_token;
mod media_e2ee;
mod message_signature;
mod recovery;
mod rng;
mod session;
mod signing;
mod transcript;
mod trusted_key;

pub use aead::{AeadError, Ciphertext, TrafficKey};
pub use agreement::{AgreementError, AgreementKeyPair, AgreementPublicKey};
pub use bridge_session::{
    BRIDGE_SESSION_KEY_LEN, BRIDGE_SESSION_NONCE_LEN, BridgeSessionCryptoError,
    BridgeSessionWrappingKey, MAX_BRIDGE_SESSION_PLAINTEXT_LEN, bridge_session_aad,
    open_bridge_session_blob, seal_bridge_session_blob,
};
pub use confirmation::{ConfirmationError, ConfirmationKey, ConfirmationTag};
pub use endpoint_state::{
    ENDPOINT_STATE_KEY_LEN, ENDPOINT_STATE_NONCE_LEN, EndpointStateError, EndpointStateWrappingKey,
    MAX_ENDPOINT_STATE_PLAINTEXT_LEN, SealedEndpointState, open_endpoint_state,
    seal_endpoint_state,
};
pub use group_media::{
    EndpointGroupMediaCryptoError, EndpointGroupMediaWireError, GroupMediaEpochSecret,
    GroupMediaKeyError, GroupMediaSigningKeyHandle, derive_group_media_traffic_key,
    open_endpoint_group_media_payload, open_endpoint_group_media_wire,
    seal_endpoint_group_media_payload, seal_endpoint_group_media_wire,
};
#[cfg(feature = "hybrid-pqc")]
pub use hybrid_pqc::{
    HYBRID_CIPHERTEXT_LEN, HYBRID_KEM_COMBINER_DOMAIN, HYBRID_PQC_SUITE_ID,
    HYBRID_PUBLIC_KEY_LEN, HYBRID_SHARED_SECRET_LEN, HybridCiphertext, HybridKemError,
    HybridKeyPair, HybridPublicKey, HybridSharedSecret, MLKEM768_CIPHERTEXT_LEN,
    MLKEM768_ENCAPSULATION_KEY_LEN, X25519_PUBLIC_KEY_LEN, combine_hybrid_secrets,
    encapsulate_hybrid, encapsulate_hybrid_deterministic,
};
pub use kdf::DerivationError;
pub use key_provider::SigningKeyHandle;
pub use machine_token::{
    AccessTokenIssueRequest, MAX_MACHINE_TOKEN_AUDIENCE_LEN, MAX_MACHINE_TOKEN_BYTES,
    MAX_MACHINE_TOKEN_ISSUER_LEN, MAX_MACHINE_TOKEN_JWKS_BYTES, MAX_MACHINE_TOKEN_PUBLIC_KEYS,
    MAX_MACHINE_TOKEN_SCOPE_LEN, MAX_MACHINE_TOKEN_SCOPES, MAX_MACHINE_TOKEN_TTL_SECONDS,
    MachineAccessToken, MachineTokenError, MachineTokenKeyResolver, MachineTokenKeySetError,
    MachineTokenPolicy, MachineTokenPublicKey, MachineTokenPublicKeySet, MachineTokenSigningKey,
    VerifiedMachineAccessToken, issue_machine_access_token, verify_machine_access_token,
};
pub use media_e2ee::{
    MEDIA_E2EE_HANDSHAKE_V1_DOMAIN, MediaE2eeBindingError, bind_media_e2ee_transcript,
};
pub use message_signature::{
    MessageSignatureVerificationError, TrustedMessageSignatureError, verify_message_signature,
    verify_message_signature_with_trust,
};
pub use recovery::{
    MAX_RECOVERY_MATERIAL_LEN, RECOVERY_NONCE_LEN, RECOVERY_PACKAGE_FORMAT_VERSION,
    RECOVERY_SECRET_LEN, RecoveryPackageError, RecoverySecret, open_recovery_material,
    seal_recovery_material,
};
pub use rng::{RandomError, generate_handshake_nonce};
pub use session::{
    EstablishedSession, PendingSession, ReplayError, ReplayProtector, SessionError,
    SessionHandshakeInput, SessionRole, TrustedSessionError, TrustedSessionHandshakeInput,
    begin_session, begin_session_with_trusted_peer,
};
#[cfg(feature = "hybrid-pqc")]
pub use session::{HybridSessionHandshakeInput, begin_hybrid_pqc_session};
pub use signing::{
    MESSAGE_SIGNATURE_V1_DOMAIN, SignatureBytes, SignatureError, SigningKeyMaterial,
    VerifyingKeyBytes, verify_group_media_binding_signature, verify_message_binding_signature,
    verify_transcript_signature,
};
pub use transcript::{TranscriptBinding, TranscriptError, bind_handshake_transcript};
pub use trusted_key::{TrustedKeyResolutionError, TrustedSigningKeyResolver};

pub use ucr_protocol::{
    AEAD_ALGORITHM_ID, AGREEMENT_ALGORITHM_ID, ALGORITHM_VERSION, CRYPTO_SUITE_ID,
    KDF_ALGORITHM_ID, KEY_FORMAT_VERSION, SIGNATURE_ALGORITHM_ID,
};

#[cfg(test)]
mod tests;
