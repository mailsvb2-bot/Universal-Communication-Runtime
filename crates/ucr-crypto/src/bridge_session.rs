use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use ucr_model::{IntegrationId, PrincipalId, TenantScope};
use ucr_protocol::MAX_BRIDGE_SESSION_BLOB_LEN;

pub const BRIDGE_SESSION_KEY_LEN: usize = 32;
pub const BRIDGE_SESSION_NONCE_LEN: usize = 24;
const BRIDGE_SESSION_HEADER_LEN: usize = 4 + BRIDGE_SESSION_NONCE_LEN;
const AEAD_TAG_LEN: usize = 16;
pub const MAX_BRIDGE_SESSION_PLAINTEXT_LEN: usize =
    MAX_BRIDGE_SESSION_BLOB_LEN - BRIDGE_SESSION_HEADER_LEN - AEAD_TAG_LEN;
const BRIDGE_SESSION_AAD_DOMAIN: &[u8] = b"UCR-BRIDGE-SESSION-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeSessionCryptoError {
    InvalidKey,
    InvalidKeyVersion,
    PayloadTooLarge,
    MalformedCiphertext,
    KeyVersionMismatch,
    OsRandomUnavailable,
    EncryptionFailed,
    DecryptionFailed,
}

pub struct BridgeSessionWrappingKey(Zeroizing<[u8; BRIDGE_SESSION_KEY_LEN]>);

impl core::fmt::Debug for BridgeSessionWrappingKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_tuple("BridgeSessionWrappingKey")
            .field(&"<secret>")
            .finish()
    }
}

impl BridgeSessionWrappingKey {
    /// Imports a 32-byte wrapping key for `bridge_account_sessions` AEAD storage.
    ///
    /// # Errors
    /// Rejects the all-zero sentinel key.
    pub fn import(bytes: [u8; BRIDGE_SESSION_KEY_LEN]) -> Result<Self, BridgeSessionCryptoError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(BridgeSessionCryptoError::InvalidKey);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }
}

/// Builds domain-separated AAD binding a bridge session ciphertext strictly to
/// `(scope, owner_principal_id, integration_id, key_version)`.
#[must_use]
pub fn bridge_session_aad(
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    key_version: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(BRIDGE_SESSION_AAD_DOMAIN);
    push_len_prefixed(&mut aad, scope.tenant_id.as_opaque().as_str().as_bytes());
    match &scope.namespace_id {
        Some(ns) => {
            aad.push(1);
            push_len_prefixed(&mut aad, ns.as_opaque().as_str().as_bytes());
        }
        None => aad.push(0),
    }
    push_len_prefixed(&mut aad, owner_principal_id.as_opaque().as_str().as_bytes());
    push_len_prefixed(&mut aad, integration_id.as_opaque().as_str().as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encrypts an opaque personal-account driver session blob with XChaCha20-Poly1305.
/// Output wire layout: `key_version(4 BE) || nonce(24) || ciphertext+tag`.
///
/// # Errors
/// Fails closed on zero key version, oversized plaintext, RNG error, or AEAD failure.
pub fn seal_bridge_session_blob(
    key: &BridgeSessionWrappingKey,
    key_version: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BridgeSessionCryptoError> {
    if key_version == 0 {
        return Err(BridgeSessionCryptoError::InvalidKeyVersion);
    }
    if plaintext.len() > MAX_BRIDGE_SESSION_PLAINTEXT_LEN {
        return Err(BridgeSessionCryptoError::PayloadTooLarge);
    }
    let mut nonce = [0_u8; BRIDGE_SESSION_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| BridgeSessionCryptoError::OsRandomUnavailable)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.0.as_ref())
        .map_err(|_| BridgeSessionCryptoError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::try_from(&nonce[..])
                .map_err(|_| BridgeSessionCryptoError::EncryptionFailed)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| BridgeSessionCryptoError::EncryptionFailed)?;
    let mut out = Vec::with_capacity(BRIDGE_SESSION_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates an opaque personal-account driver session blob.
///
/// # Errors
/// Fails closed on malformed input, key-version mismatch, wrong AAD, or tampered ciphertext.
pub fn open_bridge_session_blob(
    key: &BridgeSessionWrappingKey,
    expected_key_version: u32,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BridgeSessionCryptoError> {
    if expected_key_version == 0 {
        return Err(BridgeSessionCryptoError::InvalidKeyVersion);
    }
    if sealed.len() < BRIDGE_SESSION_HEADER_LEN + AEAD_TAG_LEN
        || sealed.len() > MAX_BRIDGE_SESSION_BLOB_LEN
    {
        return Err(BridgeSessionCryptoError::MalformedCiphertext);
    }
    let version = u32::from_be_bytes([sealed[0], sealed[1], sealed[2], sealed[3]]);
    if version != expected_key_version {
        return Err(BridgeSessionCryptoError::KeyVersionMismatch);
    }
    let nonce = &sealed[4..BRIDGE_SESSION_HEADER_LEN];
    let ciphertext = &sealed[BRIDGE_SESSION_HEADER_LEN..];
    let cipher = XChaCha20Poly1305::new_from_slice(key.0.as_ref())
        .map_err(|_| BridgeSessionCryptoError::DecryptionFailed)?;
    let plaintext = cipher
        .decrypt(
            &XNonce::try_from(nonce).map_err(|_| BridgeSessionCryptoError::DecryptionFailed)?,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| BridgeSessionCryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}
