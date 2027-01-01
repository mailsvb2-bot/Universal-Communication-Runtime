//! Hybrid Post-Quantum Key Encapsulation Mechanism: X25519 + ML-KEM-768 (FIPS 203).
//!
//! Combines classical RFC 7748 X25519 ECDH with NIST FIPS 203 ML-KEM-768 using a
//! domain-separated HKDF-SHA256 combiner that binds both shared secrets, the full
//! hybrid ciphertext, and the recipient's full hybrid public key:
//!
//! ```text
//! IKM  = X25519_SS (32 B) || MLKEM768_SS (32 B)
//! salt = "UCR-HYBRID-KEM-X25519-MLKEM768-V1\0"
//! info = "UCR-HYBRID-KEM-X25519-MLKEM768-V1\0"
//!        || ct_x25519 (32 B) || ct_mlkem768 (1088 B)
//!        || pk_x25519 (32 B) || pk_mlkem768 (1184 B)
//! ss   = HKDF-SHA256(salt, IKM, info, 32)
//! ```
//!
//! This follows `draft-ietf-tls-hybrid-design` / X-Wing / NIST SP 800-227 hybrid
//! KEM combiner principles so the combined secret retains IND-CCA2 security as long
//! as *either* X25519 or ML-KEM-768 remains secure.
//!
//! Note on UCR Stage 3 scope:
//! - Frame E2EE remains 256-bit `XChaCha20-Poly1305` (~128-bit PQ confidentiality).
//! - Per-frame source authentication remains 64-byte `Ed25519` (no ML-DSA on media frames).
//! - Transport DTLS 1.3 (`webrtc-rs 0.22`) remains deferred until upstream leaves alpha.

use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::AgreementPublicKey;

/// Canonical identifier for UCR's hybrid post-quantum KEM suite.
pub const HYBRID_PQC_SUITE_ID: &str = "UCR-HYBRID-X25519-MLKEM768-HKDF-SHA256-V1";

/// Domain separation label for the hybrid X25519 + ML-KEM-768 HKDF-SHA256 combiner.
pub const HYBRID_KEM_COMBINER_DOMAIN: &[u8] = b"UCR-HYBRID-KEM-X25519-MLKEM768-V1\0";

/// Length in bytes of an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of a FIPS 203 ML-KEM-768 encapsulation key.
pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Length in bytes of a FIPS 203 ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Wire length in bytes of a combined X25519 + ML-KEM-768 public key.
pub const HYBRID_PUBLIC_KEY_LEN: usize = X25519_PUBLIC_KEY_LEN + MLKEM768_ENCAPSULATION_KEY_LEN;

/// Wire length in bytes of a combined X25519 + ML-KEM-768 ciphertext.
pub const HYBRID_CIPHERTEXT_LEN: usize = X25519_PUBLIC_KEY_LEN + MLKEM768_CIPHERTEXT_LEN;

/// Length in bytes of the combined hybrid shared secret.
pub const HYBRID_SHARED_SECRET_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKemError {
    OsRandomUnavailable,
    NonContributoryX25519Key,
    InvalidMlKemPublicKey,
    InvalidWireLength,
    CombinerExpandFailed,
}

/// Combined recipient public key: X25519 (32 B) || ML-KEM-768 encapsulation key (1184 B).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    x25519: AgreementPublicKey,
    mlkem768: Box<[u8; MLKEM768_ENCAPSULATION_KEY_LEN]>,
}

impl core::fmt::Debug for HybridPublicKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HybridPublicKey")
            .field("x25519", &self.x25519)
            .field("mlkem768_len", &self.mlkem768.len())
            .finish()
    }
}

impl HybridPublicKey {
    /// Returns the classical X25519 public key component.
    #[must_use]
    pub const fn x25519(&self) -> AgreementPublicKey {
        self.x25519
    }

    /// Returns the FIPS 203 ML-KEM-768 encapsulation key bytes.
    #[must_use]
    pub fn mlkem768_bytes(&self) -> &[u8; MLKEM768_ENCAPSULATION_KEY_LEN] {
        &self.mlkem768
    }

    /// Serializes the hybrid public key as `x25519 (32 B) || mlkem768_ek (1184 B)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.x25519.0);
        out.extend_from_slice(self.mlkem768.as_ref());
        out
    }

    /// Parses and validates a serialized hybrid public key.
    ///
    /// Performs the FIPS 203 encapsulation key modulus check on the ML-KEM-768 component.
    ///
    /// # Errors
    /// Returns `InvalidWireLength` if the slice is not exactly 1216 bytes, or
    /// `InvalidMlKemPublicKey` if the ML-KEM-768 encapsulation key fails FIPS 203 validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        if bytes.len() != HYBRID_PUBLIC_KEY_LEN {
            return Err(HybridKemError::InvalidWireLength);
        }
        let x25519_bytes: [u8; X25519_PUBLIC_KEY_LEN] =
            bytes[..X25519_PUBLIC_KEY_LEN]
                .try_into()
                .map_err(|_| HybridKemError::InvalidWireLength)?;
        let mlkem_slice = &bytes[X25519_PUBLIC_KEY_LEN..];
        let mlkem_array: [u8; MLKEM768_ENCAPSULATION_KEY_LEN] = mlkem_slice
            .try_into()
            .map_err(|_| HybridKemError::InvalidWireLength)?;

        // Validate the ML-KEM-768 encapsulation key per FIPS 203 §7.2.
        let ek_arr = ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(mlkem_slice)
            .map_err(|_| HybridKemError::InvalidWireLength)?;
        let _validated = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| HybridKemError::InvalidMlKemPublicKey)?;

        Ok(Self {
            x25519: AgreementPublicKey(x25519_bytes),
            mlkem768: Box::new(mlkem_array),
        })
    }
}

/// Combined hybrid ciphertext: X25519 ephemeral public key (32 B) || ML-KEM-768 ciphertext (1088 B).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridCiphertext {
    x25519_ephemeral: AgreementPublicKey,
    mlkem768_ct: Box<[u8; MLKEM768_CIPHERTEXT_LEN]>,
}

impl core::fmt::Debug for HybridCiphertext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HybridCiphertext")
            .field("x25519_ephemeral", &self.x25519_ephemeral)
            .field("mlkem768_ct_len", &self.mlkem768_ct.len())
            .finish()
    }
}

impl HybridCiphertext {
    /// Returns the ephemeral X25519 public key component.
    #[must_use]
    pub const fn x25519_ephemeral(&self) -> AgreementPublicKey {
        self.x25519_ephemeral
    }

    /// Returns the FIPS 203 ML-KEM-768 ciphertext bytes.
    #[must_use]
    pub fn mlkem768_bytes(&self) -> &[u8; MLKEM768_CIPHERTEXT_LEN] {
        &self.mlkem768_ct
    }

    /// Serializes the hybrid ciphertext as `x25519_ephemeral (32 B) || mlkem768_ct (1088 B)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_CIPHERTEXT_LEN);
        out.extend_from_slice(&self.x25519_ephemeral.0);
        out.extend_from_slice(self.mlkem768_ct.as_ref());
        out
    }

    /// Parses a serialized hybrid ciphertext.
    ///
    /// # Errors
    /// Returns `InvalidWireLength` if the slice is not exactly 1120 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        if bytes.len() != HYBRID_CIPHERTEXT_LEN {
            return Err(HybridKemError::InvalidWireLength);
        }
        let x25519_bytes: [u8; X25519_PUBLIC_KEY_LEN] =
            bytes[..X25519_PUBLIC_KEY_LEN]
                .try_into()
                .map_err(|_| HybridKemError::InvalidWireLength)?;
        let mlkem_ct: [u8; MLKEM768_CIPHERTEXT_LEN] = bytes[X25519_PUBLIC_KEY_LEN..]
            .try_into()
            .map_err(|_| HybridKemError::InvalidWireLength)?;
        Ok(Self {
            x25519_ephemeral: AgreementPublicKey(x25519_bytes),
            mlkem768_ct: Box::new(mlkem_ct),
        })
    }
}

/// Zeroized 32-byte combined hybrid shared secret.
pub struct HybridSharedSecret(Zeroizing<[u8; HYBRID_SHARED_SECRET_LEN]>);

impl core::fmt::Debug for HybridSharedSecret {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_tuple("HybridSharedSecret")
            .field(&"<secret>")
            .finish()
    }
}

impl HybridSharedSecret {
    /// Returns the combined 32-byte shared secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_SHARED_SECRET_LEN] {
        &self.0
    }
}

/// Hybrid X25519 + ML-KEM-768 decapsulation key pair.
///
/// Both secret components (`StaticSecret` and `DecapsulationKey<MlKem768>`) are
/// zeroized on drop.
pub struct HybridKeyPair {
    x25519_secret: StaticSecret,
    mlkem768_dk: DecapsulationKey<MlKem768>,
    public: HybridPublicKey,
}

impl core::fmt::Debug for HybridKeyPair {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HybridKeyPair")
            .field("x25519_secret", &"<secret>")
            .field("mlkem768_dk", &"<secret>")
            .field("public", &self.public)
            .finish()
    }
}

impl HybridKeyPair {
    /// Generates a fresh hybrid X25519 + ML-KEM-768 key pair from the OS CSPRNG.
    ///
    /// # Errors
    /// Returns `OsRandomUnavailable` if the platform CSPRNG fails.
    pub fn generate() -> Result<Self, HybridKemError> {
        let mut x25519_seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(x25519_seed.as_mut()).map_err(|_| HybridKemError::OsRandomUnavailable)?;
        let mut mlkem_seed = Zeroizing::new([0_u8; 64]);
        getrandom::fill(mlkem_seed.as_mut()).map_err(|_| HybridKemError::OsRandomUnavailable)?;
        Self::from_seeds(*x25519_seed, *mlkem_seed)
    }

    /// Deterministically derives a hybrid key pair from explicit 32-byte X25519
    /// and 64-byte FIPS 203 ML-KEM-768 seeds.
    ///
    /// Intended for deterministic test vectors and reproducible key-derivation audits.
    ///
    /// # Errors
    /// Returns `InvalidMlKemPublicKey` if internal key export ever fails length checks.
    pub fn from_seeds(
        mut x25519_seed: [u8; 32],
        mut mlkem_seed: [u8; 64],
    ) -> Result<Self, HybridKemError> {
        let x25519_secret = StaticSecret::from(x25519_seed);
        x25519_seed.zeroize();
        let x25519_pub = AgreementPublicKey(PublicKey::from(&x25519_secret).to_bytes());

        let seed = Seed::from(mlkem_seed);
        mlkem_seed.zeroize();
        let mlkem768_dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek_bytes = mlkem768_dk.encapsulation_key().to_bytes();
        let mlkem_pub: [u8; MLKEM768_ENCAPSULATION_KEY_LEN] = ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| HybridKemError::InvalidMlKemPublicKey)?;

        Ok(Self {
            x25519_secret,
            mlkem768_dk,
            public: HybridPublicKey {
                x25519: x25519_pub,
                mlkem768: Box::new(mlkem_pub),
            },
        })
    }

    /// Returns the combined public key for sharing with peers.
    #[must_use]
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Decapsulates a hybrid ciphertext into the combined 32-byte shared secret.
    ///
    /// Rejects non-contributory X25519 ephemeral keys explicitly; for ML-KEM-768,
    /// FIPS 203 implicit rejection returns a pseudorandom secret on tampered
    /// ciphertexts which is then bound into the HKDF-SHA256 combiner along with
    /// `ct || pk`.
    ///
    /// # Errors
    /// Returns `NonContributoryX25519Key` for low-order X25519 ephemeral keys or
    /// `CombinerExpandFailed` if HKDF expansion fails.
    pub fn decapsulate(
        &self,
        ciphertext: &HybridCiphertext,
    ) -> Result<HybridSharedSecret, HybridKemError> {
        let peer_ephemeral = PublicKey::from(ciphertext.x25519_ephemeral.0);
        let x25519_shared = self.x25519_secret.diffie_hellman(&peer_ephemeral);
        if !x25519_shared.was_contributory() {
            return Err(HybridKemError::NonContributoryX25519Key);
        }
        let x25519_ss = Zeroizing::new(*x25519_shared.as_bytes());

        let ct_arr =
            ml_kem::kem::Ciphertext::<MlKem768>::try_from(ciphertext.mlkem768_ct.as_slice())
                .map_err(|_| HybridKemError::InvalidWireLength)?;
        let mlkem_shared = self.mlkem768_dk.decapsulate(&ct_arr);
        let mlkem_ss_bytes: [u8; 32] = mlkem_shared
            .as_slice()
            .try_into()
            .map_err(|_| HybridKemError::CombinerExpandFailed)?;
        let mlkem_ss = Zeroizing::new(mlkem_ss_bytes);

        combine_hybrid_secrets(&x25519_ss, &mlkem_ss, ciphertext, &self.public)
    }
}

/// Encapsulates a fresh hybrid shared secret to a recipient's `HybridPublicKey`.
///
/// # Errors
/// Fails closed if OS randomness is unavailable, the recipient's X25519 public key
/// is non-contributory, or the ML-KEM-768 encapsulation key fails FIPS 203 validation.
pub fn encapsulate_hybrid(
    peer_public: &HybridPublicKey,
) -> Result<(HybridCiphertext, HybridSharedSecret), HybridKemError> {
    let mut x25519_ephemeral_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(x25519_ephemeral_seed.as_mut())
        .map_err(|_| HybridKemError::OsRandomUnavailable)?;
    let mut mlkem_randomness = Zeroizing::new([0_u8; 32]);
    getrandom::fill(mlkem_randomness.as_mut()).map_err(|_| HybridKemError::OsRandomUnavailable)?;
    encapsulate_hybrid_deterministic(peer_public, *x25519_ephemeral_seed, *mlkem_randomness)
}

/// Deterministic hybrid encapsulation for test vectors and reproducible audits.
///
/// # Errors
/// Fails closed if the recipient's X25519 key is non-contributory or the ML-KEM-768
/// key fails FIPS 203 validation.
pub fn encapsulate_hybrid_deterministic(
    peer_public: &HybridPublicKey,
    mut x25519_ephemeral_seed: [u8; 32],
    mut mlkem_randomness: [u8; 32],
) -> Result<(HybridCiphertext, HybridSharedSecret), HybridKemError> {
    let ephemeral_secret = StaticSecret::from(x25519_ephemeral_seed);
    x25519_ephemeral_seed.zeroize();
    let ephemeral_public = AgreementPublicKey(PublicKey::from(&ephemeral_secret).to_bytes());

    let peer_x25519 = PublicKey::from(peer_public.x25519.0);
    let x25519_shared = ephemeral_secret.diffie_hellman(&peer_x25519);
    if !x25519_shared.was_contributory() {
        mlkem_randomness.zeroize();
        return Err(HybridKemError::NonContributoryX25519Key);
    }
    let x25519_ss = Zeroizing::new(*x25519_shared.as_bytes());

    let ek_arr =
        ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(peer_public.mlkem768.as_slice())
            .map_err(|_| HybridKemError::InvalidWireLength)?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| {
        mlkem_randomness.zeroize();
        HybridKemError::InvalidMlKemPublicKey
    })?;

    let m = B32::from(mlkem_randomness);
    mlkem_randomness.zeroize();
    let (mlkem_ct_arr, mlkem_shared) = ek.encapsulate_deterministic(&m);

    let mlkem_ct: [u8; MLKEM768_CIPHERTEXT_LEN] = mlkem_ct_arr
        .as_slice()
        .try_into()
        .map_err(|_| HybridKemError::InvalidWireLength)?;
    let mlkem_ss_bytes: [u8; 32] = mlkem_shared
        .as_slice()
        .try_into()
        .map_err(|_| HybridKemError::CombinerExpandFailed)?;
    let mlkem_ss = Zeroizing::new(mlkem_ss_bytes);

    let ciphertext = HybridCiphertext {
        x25519_ephemeral: ephemeral_public,
        mlkem768_ct: Box::new(mlkem_ct),
    };
    let shared_secret = combine_hybrid_secrets(&x25519_ss, &mlkem_ss, &ciphertext, peer_public)?;
    Ok((ciphertext, shared_secret))
}

/// Domain-separated HKDF-SHA256 hybrid KEM combiner binding
/// `X25519_SS || MLKEM768_SS || ct || pk`.
///
/// # Errors
/// Returns `CombinerExpandFailed` if HKDF expansion fails.
pub fn combine_hybrid_secrets(
    x25519_ss: &[u8; 32],
    mlkem768_ss: &[u8; 32],
    ciphertext: &HybridCiphertext,
    recipient_public: &HybridPublicKey,
) -> Result<HybridSharedSecret, HybridKemError> {
    let mut ikm = Zeroizing::new([0_u8; 64]);
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem768_ss);

    let hkdf = Hkdf::<Sha256>::new(Some(HYBRID_KEM_COMBINER_DOMAIN), ikm.as_ref());

    let info_len = HYBRID_KEM_COMBINER_DOMAIN.len() + HYBRID_CIPHERTEXT_LEN + HYBRID_PUBLIC_KEY_LEN;
    let mut info = Vec::with_capacity(info_len);
    info.extend_from_slice(HYBRID_KEM_COMBINER_DOMAIN);
    info.extend_from_slice(&ciphertext.x25519_ephemeral.0);
    info.extend_from_slice(ciphertext.mlkem768_ct.as_ref());
    info.extend_from_slice(&recipient_public.x25519.0);
    info.extend_from_slice(recipient_public.mlkem768.as_ref());

    let mut output = Zeroizing::new([0_u8; HYBRID_SHARED_SECRET_LEN]);
    hkdf.expand(&info, output.as_mut())
        .map_err(|_| HybridKemError::CombinerExpandFailed)?;
    info.zeroize();

    Ok(HybridSharedSecret(output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AgreementKeyPair, GroupMediaEpochSecret, HybridSessionHandshakeInput, ReplayError,
        ReplayProtector, SessionHandshakeInput, SessionRole, SigningKeyMaterial, TranscriptBinding,
        VerifyingKeyBytes, begin_hybrid_pqc_session, begin_session, bind_handshake_transcript,
    };
    use std::collections::HashSet;
    use std::sync::Mutex;
    use ucr_model::{
        CallId, CryptoSuite, DeviceId, GroupId, GroupMediaE2eeContext, MediaKind, OpaqueId,
        PrincipalId, PrincipalKind, PrincipalRef, TenantId, TenantScope,
    };

    #[derive(Debug, Default)]
    struct TestReplay {
        seen: Mutex<HashSet<([u8; 32], [u8; 32])>>,
    }

    impl ReplayProtector for TestReplay {
        fn record_once(
            &self,
            peer_verifying_key: &VerifyingKeyBytes,
            binding: &TranscriptBinding,
        ) -> Result<(), ReplayError> {
            let mut guard = self.seen.lock().map_err(|_| ReplayError::Internal)?;
            if !guard.insert((peer_verifying_key.0, *binding.as_bytes())) {
                return Err(ReplayError::Replayed);
            }
            Ok(())
        }
    }

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("opaque id")
    }

    #[test]
    fn hybrid_x25519_mlkem768_round_trip_and_wire_codec() {
        let recipient = HybridKeyPair::generate().expect("keygen must succeed");
        let pk_wire = recipient.public_key().to_bytes();
        assert_eq!(pk_wire.len(), HYBRID_PUBLIC_KEY_LEN);
        let parsed_pk = HybridPublicKey::from_bytes(&pk_wire).expect("pk decode must succeed");
        assert_eq!(&parsed_pk, recipient.public_key());

        let (ct, sender_ss) = encapsulate_hybrid(&parsed_pk).expect("encaps must succeed");
        let ct_wire = ct.to_bytes();
        assert_eq!(ct_wire.len(), HYBRID_CIPHERTEXT_LEN);
        let parsed_ct = HybridCiphertext::from_bytes(&ct_wire).expect("ct decode must succeed");
        assert_eq!(parsed_ct, ct);

        let receiver_ss = recipient
            .decapsulate(&parsed_ct)
            .expect("decaps must succeed");
        assert_eq!(sender_ss.as_bytes(), receiver_ss.as_bytes());
        assert_ne!(sender_ss.as_bytes(), &[0_u8; 32]);
    }

    #[test]
    fn tampered_mlkem_ciphertext_produces_mismatched_secret() {
        let recipient = HybridKeyPair::generate().expect("keygen");
        let (ct, sender_ss) = encapsulate_hybrid(recipient.public_key()).expect("encaps");

        let mut ct_bytes = ct.to_bytes();
        // Flip a bit inside the ML-KEM-768 ciphertext portion (after 32-byte X25519 ephemeral key).
        ct_bytes[X25519_PUBLIC_KEY_LEN + 17] ^= 0x80;
        let tampered_ct = HybridCiphertext::from_bytes(&ct_bytes).expect("wire length still valid");

        // FIPS 203 implicit rejection returns a pseudorandom secret, which combined with
        // the tampered ct produces a completely different hybrid shared secret.
        let receiver_ss = recipient
            .decapsulate(&tampered_ct)
            .expect("implicit rejection does not error");
        assert_ne!(sender_ss.as_bytes(), receiver_ss.as_bytes());
    }

    #[test]
    fn tampered_x25519_ephemeral_and_low_order_key_rejected() {
        let recipient = HybridKeyPair::generate().expect("keygen");
        let (ct, sender_ss) = encapsulate_hybrid(recipient.public_key()).expect("encaps");

        // 1. Flip a bit in the X25519 ephemeral public key.
        let mut ct_bytes = ct.to_bytes();
        ct_bytes[0] ^= 0x01;
        let tampered_ct = HybridCiphertext::from_bytes(&ct_bytes).expect("wire decode");
        if let Ok(receiver_ss) = recipient.decapsulate(&tampered_ct) {
            assert_ne!(sender_ss.as_bytes(), receiver_ss.as_bytes());
        }

        // 2. All-zero low-order X25519 ephemeral public key must be rejected explicitly.
        let mut zero_x25519_ct_bytes = ct.to_bytes();
        zero_x25519_ct_bytes[..X25519_PUBLIC_KEY_LEN].fill(0);
        let zero_ct = HybridCiphertext::from_bytes(&zero_x25519_ct_bytes).expect("wire decode");
        assert_eq!(
            recipient.decapsulate(&zero_ct).unwrap_err(),
            HybridKemError::NonContributoryX25519Key
        );

        // 3. All-zero recipient X25519 public key must be rejected during encapsulation.
        let mut bad_pk_bytes = recipient.public_key().to_bytes();
        bad_pk_bytes[..X25519_PUBLIC_KEY_LEN].fill(0);
        let bad_pk = HybridPublicKey::from_bytes(&bad_pk_bytes).expect("mlkem part valid");
        assert_eq!(
            encapsulate_hybrid(&bad_pk).unwrap_err(),
            HybridKemError::NonContributoryX25519Key
        );
    }

    #[test]
    fn wrong_decapsulation_key_produces_mismatched_secret() {
        let recipient = HybridKeyPair::generate().expect("recipient keygen");
        let wrong_recipient = HybridKeyPair::generate().expect("wrong keygen");
        let (ct, sender_ss) = encapsulate_hybrid(recipient.public_key()).expect("encaps");
        let wrong_ss = wrong_recipient.decapsulate(&ct).expect("decaps");
        assert_ne!(sender_ss.as_bytes(), wrong_ss.as_bytes());
    }

    #[test]
    fn invalid_wire_lengths_and_corrupted_mlkem_public_key_rejected() {
        assert_eq!(
            HybridPublicKey::from_bytes(&[0_u8; 32]).unwrap_err(),
            HybridKemError::InvalidWireLength
        );
        assert_eq!(
            HybridCiphertext::from_bytes(&[0_u8; 32]).unwrap_err(),
            HybridKemError::InvalidWireLength
        );

        // All 0xFF bytes in the ML-KEM-768 encapsulation key have 12-bit coefficients 4095 >= q (3329),
        // which MUST fail FIPS 203 §7.2 modulus validation.
        let mut invalid_mlkem_pk = vec![0xFF_u8; HYBRID_PUBLIC_KEY_LEN];
        invalid_mlkem_pk[..X25519_PUBLIC_KEY_LEN].fill(0x42);
        assert_eq!(
            HybridPublicKey::from_bytes(&invalid_mlkem_pk).unwrap_err(),
            HybridKemError::InvalidMlKemPublicKey
        );
    }

    #[test]
    fn deterministic_combiner_vectors_and_full_input_domain_binding() {
        let kp = HybridKeyPair::from_seeds([0x11_u8; 32], [0x22_u8; 64]).expect("seed keygen");
        let (ct1, ss1) =
            encapsulate_hybrid_deterministic(kp.public_key(), [0x33_u8; 32], [0x44_u8; 32])
                .expect("det encaps 1");
        let (ct2, ss2) =
            encapsulate_hybrid_deterministic(kp.public_key(), [0x33_u8; 32], [0x44_u8; 32])
                .expect("det encaps 2");
        assert_eq!(ct1, ct2);
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());

        let decapped = kp.decapsulate(&ct1).expect("decaps");
        assert_eq!(ss1.as_bytes(), decapped.as_bytes());

        // Direct combiner sensitivity: mutating ANY single component (x25519_ss, mlkem_ss, ct, pk)
        // must change the combined output.
        let x_ss = [0xAA_u8; 32];
        let pq_ss = [0xBB_u8; 32];
        let base = combine_hybrid_secrets(&x_ss, &pq_ss, &ct1, kp.public_key()).expect("base");

        let mut x_ss_mod = x_ss;
        x_ss_mod[0] ^= 1;
        assert_ne!(
            base.as_bytes(),
            combine_hybrid_secrets(&x_ss_mod, &pq_ss, &ct1, kp.public_key())
                .expect("x mod")
                .as_bytes()
        );

        let mut pq_ss_mod = pq_ss;
        pq_ss_mod[31] ^= 1;
        assert_ne!(
            base.as_bytes(),
            combine_hybrid_secrets(&x_ss, &pq_ss_mod, &ct1, kp.public_key())
                .expect("pq mod")
                .as_bytes()
        );

        let mut ct_mod_bytes = ct1.to_bytes();
        ct_mod_bytes[HYBRID_CIPHERTEXT_LEN - 1] ^= 1;
        let ct_mod = HybridCiphertext::from_bytes(&ct_mod_bytes).expect("ct mod");
        assert_ne!(
            base.as_bytes(),
            combine_hybrid_secrets(&x_ss, &pq_ss, &ct_mod, kp.public_key())
                .expect("ct mod combine")
                .as_bytes()
        );

        let other_kp = HybridKeyPair::from_seeds([0x55_u8; 32], [0x66_u8; 64]).expect("other kp");
        assert_ne!(
            base.as_bytes(),
            combine_hybrid_secrets(&x_ss, &pq_ss, &ct1, other_kp.public_key())
                .expect("pk mod combine")
                .as_bytes()
        );
    }

    #[test]
    fn hybrid_pqc_session_handshake_establishes_encrypted_channel() {
        let alice_signing = SigningKeyMaterial::generate().expect("alice sign");
        let bob_signing = SigningKeyMaterial::generate().expect("bob sign");
        let alice_agreement = AgreementKeyPair::generate().expect("alice ag");
        let bob_agreement = AgreementKeyPair::generate().expect("bob ag");
        let alice_pub = alice_agreement.public_key();
        let bob_pub = bob_agreement.public_key();

        let binding = bind_handshake_transcript(
            b"initiator-hello-pqc",
            b"responder-hello-pqc",
            b"negotiated-pqc-1",
            alice_pub,
            bob_pub,
        )
        .expect("transcript binding");

        let alice_sig = alice_signing.sign_transcript(&binding);
        let bob_sig = bob_signing.sign_transcript(&binding);

        let pq_kp = HybridKeyPair::generate().expect("pq keygen");
        let (pq_ct, alice_pq_ss) = encapsulate_hybrid(pq_kp.public_key()).expect("pq encaps");
        let bob_pq_ss = pq_kp.decapsulate(&pq_ct).expect("pq decaps");

        let alice_pending = begin_hybrid_pqc_session(
            alice_agreement,
            HybridSessionHandshakeInput {
                classical: SessionHandshakeInput {
                    suite: CryptoSuite::UcrV1,
                    role: SessionRole::Initiator,
                    peer_agreement: bob_pub,
                    initiator_public: alice_pub,
                    responder_public: bob_pub,
                    trusted_peer_verifying_key: bob_signing.verifying_key(),
                    peer_signature: bob_sig,
                    binding,
                },
                hybrid_shared_secret: &alice_pq_ss,
            },
            &TestReplay::default(),
        )
        .expect("initiator hybrid session");

        let bob_pending = begin_hybrid_pqc_session(
            bob_agreement,
            HybridSessionHandshakeInput {
                classical: SessionHandshakeInput {
                    suite: CryptoSuite::UcrV1,
                    role: SessionRole::Responder,
                    peer_agreement: alice_pub,
                    initiator_public: alice_pub,
                    responder_public: bob_pub,
                    trusted_peer_verifying_key: alice_signing.verifying_key(),
                    peer_signature: alice_sig,
                    binding,
                },
                hybrid_shared_secret: &bob_pq_ss,
            },
            &TestReplay::default(),
        )
        .expect("responder hybrid session");

        let alice_confirm = alice_pending.local_confirmation_tag().expect("alice tag");
        let bob_confirm = bob_pending.local_confirmation_tag().expect("bob tag");

        let alice_est = alice_pending
            .confirm_peer(bob_confirm)
            .expect("alice confirm");
        let bob_est = bob_pending
            .confirm_peer(alice_confirm)
            .expect("bob confirm");

        let ct = alice_est
            .encrypt_outbound(b"post-quantum hardened media control", b"aad")
            .expect("encrypt");
        let pt = bob_est.decrypt_inbound(&ct, b"aad").expect("decrypt");
        assert_eq!(pt, b"post-quantum hardened media control");
    }

    #[test]
    fn hybrid_pqc_session_rejects_classical_peer_cross_talk() {
        let alice_signing = SigningKeyMaterial::generate().expect("alice sign");
        let bob_signing = SigningKeyMaterial::generate().expect("bob sign");
        let alice_agreement = AgreementKeyPair::generate().expect("alice ag");
        let bob_agreement = AgreementKeyPair::generate().expect("bob ag");
        let alice_pub = alice_agreement.public_key();
        let bob_pub = bob_agreement.public_key();

        let binding = bind_handshake_transcript(
            b"initiator-hello-pqc-2",
            b"responder-hello-pqc-2",
            b"negotiated-pqc-2",
            alice_pub,
            bob_pub,
        )
        .expect("transcript binding");

        let alice_sig = alice_signing.sign_transcript(&binding);
        let bob_sig = bob_signing.sign_transcript(&binding);

        let pq_kp = HybridKeyPair::generate().expect("pq keygen");
        let (_pq_ct, pq_ss) = encapsulate_hybrid(pq_kp.public_key()).expect("pq encaps");

        let classical_alice = begin_session(
            alice_agreement,
            SessionHandshakeInput {
                suite: CryptoSuite::UcrV1,
                role: SessionRole::Initiator,
                peer_agreement: bob_pub,
                initiator_public: alice_pub,
                responder_public: bob_pub,
                trusted_peer_verifying_key: bob_signing.verifying_key(),
                peer_signature: bob_sig,
                binding,
            },
            &TestReplay::default(),
        )
        .expect("classical init");

        let hybrid_bob = begin_hybrid_pqc_session(
            bob_agreement,
            HybridSessionHandshakeInput {
                classical: SessionHandshakeInput {
                    suite: CryptoSuite::UcrV1,
                    role: SessionRole::Responder,
                    peer_agreement: alice_pub,
                    initiator_public: alice_pub,
                    responder_public: bob_pub,
                    trusted_peer_verifying_key: alice_signing.verifying_key(),
                    peer_signature: alice_sig,
                    binding,
                },
                hybrid_shared_secret: &pq_ss,
            },
            &TestReplay::default(),
        )
        .expect("hybrid resp");

        let classical_tag = classical_alice
            .local_confirmation_tag()
            .expect("classical tag");
        assert!(hybrid_bob.confirm_peer(classical_tag).is_err());
    }

    #[test]
    fn group_media_epoch_secret_binds_hybrid_pqc_secret() {
        let base_epoch = GroupMediaEpochSecret::from_exporter_bytes([0x77_u8; 32]);
        let kp = HybridKeyPair::generate().expect("keygen");
        let (_ct, pq_ss) = encapsulate_hybrid(kp.public_key()).expect("encaps");

        let bound_a = base_epoch
            .bind_hybrid_pqc_secret(&pq_ss, b"group-1:epoch-4")
            .expect("bind a");
        let bound_b = base_epoch
            .bind_hybrid_pqc_secret(&pq_ss, b"group-1:epoch-4")
            .expect("bind b");
        let bound_other_ctx = base_epoch
            .bind_hybrid_pqc_secret(&pq_ss, b"group-1:epoch-5")
            .expect("bind other ctx");

        let context = GroupMediaE2eeContext {
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(oid("tenant-pqc")),
                namespace_id: None,
            },
            call_id: CallId::from_opaque(oid("call-pqc")),
            group_id: GroupId::from_opaque(oid("group-pqc")),
            negotiation_ref: oid("neg-pqc"),
            negotiation_generation: 1,
            crypto_epoch: 4,
            crypto_state_ref: oid("state-ref-4"),
            crypto_suite: CryptoSuite::UcrV1,
        };
        let source = PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("alice")),
            kind: PrincipalKind::Person,
        };
        let device = DeviceId::from_opaque(oid("device-1"));
        let stream = oid("audio-main");

        let key_base = crate::derive_group_media_traffic_key(
            &base_epoch,
            &context,
            &source,
            &device,
            &stream,
            MediaKind::Audio,
        )
        .expect("key base");
        let key_a = crate::derive_group_media_traffic_key(
            &bound_a,
            &context,
            &source,
            &device,
            &stream,
            MediaKind::Audio,
        )
        .expect("key a");
        let key_b = crate::derive_group_media_traffic_key(
            &bound_b,
            &context,
            &source,
            &device,
            &stream,
            MediaKind::Audio,
        )
        .expect("key b");
        let key_other = crate::derive_group_media_traffic_key(
            &bound_other_ctx,
            &context,
            &source,
            &device,
            &stream,
            MediaKind::Audio,
        )
        .expect("key other");

        let ct = key_a.encrypt(b"frame", b"aad").expect("encrypt");
        assert_eq!(
            key_b.decrypt(&ct, b"aad").expect("decrypt with b"),
            b"frame"
        );
        assert!(key_base.decrypt(&ct, b"aad").is_err());
        assert!(key_other.decrypt(&ct, b"aad").is_err());
    }
}
