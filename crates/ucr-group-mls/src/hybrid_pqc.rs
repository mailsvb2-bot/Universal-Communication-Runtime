//! Hybrid Post-Quantum MLS integration via RFC 9420 External PSK injection.
//!
//! ## Architectural Rationale (UCR Stage 3)
//!
//! - `openmls 0.9.0` exposes PQ ciphersuites only behind the provisional
//!   `draft-ietf-mls-pq-ciphersuites` feature, whose `openmls_rust_crypto` backend
//!   pulls in `ml-dsa` and `hpke-rs-rust-crypto/experimental` (and does not support
//!   `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` in `RustCrypto::supports()`).
//! - By contrast, RFC 9420 External PSKs (`PreSharedKeyId::external`) are a
//!   standardized, stable mechanism in `openmls 0.9.0` that mixes a 32-byte
//!   `X25519 + ML-KEM-768` hybrid shared secret directly into the MLS epoch key
//!   schedule (`psk_secret` -> `init_secret` -> `epoch_secret` -> `exporter_secret`)
//!   while keeping UCR's canonical `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
//!   ciphersuite, 256-bit `XChaCha20-Poly1305` frame E2EE, and 64-byte per-frame
//!   `Ed25519` signatures 100% intact.
//! - Existing non-PQ clients remain 100% backward-compatible because this module is
//!   compiled only under the opt-in `hybrid-pqc` Cargo feature (off by default) and
//!   governed by `HybridPqcMlsPolicy::Disabled` by default at runtime.
//! - Transport DTLS 1.3 (`ucr-webrtc` pinned to `webrtc = "=0.17.2"`) remains
//!   explicitly deferred until `webrtc-rs 0.22` exits alpha; this layer provides
//!   end-to-end Harvest-Now-Decrypt-Later (HNDL) resistance at the MLS/media key
//!   schedule independently of transport DTLS.

use openmls::prelude::{ExternalPsk, MlsGroup, PreSharedKeyId, Psk};
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use ucr_crypto::{HybridCiphertext, HybridSharedSecret};
use ucr_model::{GroupId, TenantScope};

use crate::{
    GroupMlsError, MLS_CIPHERSUITE, MlsCommitArtifacts, MlsDeviceAdmission, current_group_signer,
    decode_key_package, mls_group_id, pending_artifacts,
};

/// Domain separator for deterministic RFC 9420 External PSK identifiers derived
/// from a hybrid `X25519 + ML-KEM-768` encapsulation.
pub const HYBRID_PQC_MLS_PSK_DOMAIN: &[u8] = b"UCR-MLS-HYBRID-PQC-PSK-V1\0";

/// Runtime opt-in policy for hybrid post-quantum MLS PSK injection.
///
/// Defaults to `Disabled` so existing classical MLS groups continue with zero
/// behavioral change unless hybrid PQ negotiation is explicitly enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HybridPqcMlsPolicy {
    #[default]
    Disabled,
    Enabled,
}

impl HybridPqcMlsPolicy {
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Derives a deterministic, domain-separated 32-byte RFC 9420 External PSK ID
/// bound to the exact UCR tenant scope, group ID, current MLS epoch, and hybrid
/// KEM ciphertext.
#[must_use]
pub fn derive_hybrid_pqc_psk_id(
    scope: &TenantScope,
    group_id: &GroupId,
    epoch: u64,
    ciphertext: &HybridCiphertext,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(HYBRID_PQC_MLS_PSK_DOMAIN);
    hasher.update(mls_group_id(scope, group_id));
    hasher.update(epoch.to_be_bytes());
    hasher.update(ciphertext.to_bytes());
    hasher.finalize().to_vec()
}

/// Stores a hybrid `X25519 + ML-KEM-768` shared secret as an RFC 9420 External
/// PSK in the `OpenMLS` provider's keystore (both `SQLite` and browser WASM memory
/// storage are supported).
///
/// Both the committer and every peer processing the resulting Commit or Welcome
/// must install the same `(psk_id, hybrid_secret)` before processing.
///
/// # Errors
/// Returns `GroupMlsError::OpenMls` if `OpenMLS` cannot construct or store the PSK.
pub fn install_hybrid_pqc_psk<P: OpenMlsProvider>(
    provider: &P,
    psk_id: &[u8],
    hybrid_secret: &HybridSharedSecret,
) -> Result<PreSharedKeyId, GroupMlsError> {
    let pre_shared_key_id = PreSharedKeyId::new(
        MLS_CIPHERSUITE,
        provider.rand(),
        Psk::External(ExternalPsk::new(psk_id.to_vec())),
    )
    .map_err(|_| GroupMlsError::OpenMls)?;
    pre_shared_key_id
        .store(provider, hybrid_secret.as_bytes())
        .map_err(|_| GroupMlsError::OpenMls)?;
    Ok(pre_shared_key_id)
}

/// Stages an atomic RFC 9420 MLS Commit that performs a `TreeKEM` self-update AND
/// injects the hybrid `X25519 + ML-KEM-768` External PSK into the next epoch's
/// key schedule.
///
/// Peers that have installed the matching `(psk_id, hybrid_secret)` via
/// `install_hybrid_pqc_psk` process the resulting commit with standard
/// `crate::process_commit` and export identical post-quantum-hardened media
/// secrets via `crate::export_group_media_secret`.
///
/// # Errors
/// Fails closed on storage, signing, or `OpenMLS` commit-builder errors.
pub fn stage_hybrid_pqc_rekey<P: OpenMlsProvider>(
    provider: &P,
    group: &mut MlsGroup,
    scope: &TenantScope,
    group_id: &GroupId,
    psk_id: &[u8],
    hybrid_secret: &HybridSharedSecret,
) -> Result<MlsCommitArtifacts, GroupMlsError> {
    let signer = current_group_signer(provider, group)?;
    let pre_shared_key_id = install_hybrid_pqc_psk(provider, psk_id, hybrid_secret)?;
    let bundle = group
        .commit_builder()
        .propose_psks(vec![pre_shared_key_id])
        .map_err(|_| GroupMlsError::OpenMls)?
        .force_self_update(true)
        .load_psks(provider.storage())
        .map_err(|_| GroupMlsError::OpenMls)?
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .map_err(|_| GroupMlsError::OpenMls)?
        .stage_commit(provider)
        .map_err(|_| GroupMlsError::OpenMls)?;
    let welcome = bundle.to_welcome_msg();
    let commit = bundle.into_commit();
    pending_artifacts(scope, group_id, group, &commit, welcome.as_ref())
}

/// Stages an atomic RFC 9420 Add-member Commit hardened with a hybrid
/// `X25519 + ML-KEM-768` External PSK.
///
/// The admitted device installs `(psk_id, hybrid_secret)` via
/// `install_hybrid_pqc_psk` before calling standard `crate::join_from_welcome`.
///
/// # Errors
/// Fails closed on invalid key package, device identity mismatch, or `OpenMLS` failure.
pub fn stage_add_member_with_hybrid_pqc_psk<P: OpenMlsProvider>(
    provider: &P,
    group: &mut MlsGroup,
    scope: &TenantScope,
    group_id: &GroupId,
    admission: &MlsDeviceAdmission,
    psk_id: &[u8],
    hybrid_secret: &HybridSharedSecret,
) -> Result<MlsCommitArtifacts, GroupMlsError> {
    let key_package = decode_key_package(
        provider,
        scope,
        &admission.device_id,
        &admission.key_package,
    )?;
    let signer = current_group_signer(provider, group)?;
    let pre_shared_key_id = install_hybrid_pqc_psk(provider, psk_id, hybrid_secret)?;
    let bundle = group
        .commit_builder()
        .propose_adds(vec![key_package])
        .propose_psks(vec![pre_shared_key_id])
        .map_err(|_| GroupMlsError::OpenMls)?
        .force_self_update(true)
        .load_psks(provider.storage())
        .map_err(|_| GroupMlsError::OpenMls)?
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .map_err(|_| GroupMlsError::OpenMls)?
        .stage_commit(provider)
        .map_err(|_| GroupMlsError::OpenMls)?;
    let welcome = bundle.to_welcome_msg();
    let commit = bundle.into_commit();
    pending_artifacts(scope, group_id, group, &commit, welcome.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        browser_memory_provider, create_device_key_package, create_group, current_crypto_state,
        decode_key_package, export_group_media_secret, join_from_welcome, merge_pending,
        process_commit, stage_add_member, stage_rekey,
    };
    use ucr_crypto::{
        HybridKeyPair, SigningKeyMaterial, encapsulate_hybrid, open_endpoint_group_media_wire,
        seal_endpoint_group_media_wire,
    };
    use ucr_model::{
        CallId, CryptoSuite, DeviceId, GroupMediaE2eeContext, GroupMediaFrameHeader, KeyId,
        MediaKind, OpaqueId, PrincipalId, PrincipalKind, PrincipalRef, TenantId,
    };

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("opaque id")
    }

    fn test_scope_and_group() -> (TenantScope, GroupId) {
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-pqc-mls")),
            namespace_id: None,
        };
        let group_id = GroupId::from_opaque(oid("group-pqc-mls"));
        (scope, group_id)
    }

    #[test]
    fn default_hybrid_pqc_policy_is_disabled() {
        assert!(!HybridPqcMlsPolicy::default().is_enabled());
        assert!(HybridPqcMlsPolicy::Enabled.is_enabled());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hybrid_pqc_psk_rekey_round_trip_and_group_media_e2ee_in_browser_provider() {
        let (scope, group_id) = test_scope_and_group();
        let alice_dev = DeviceId::from_opaque(oid("alice-dev-1"));
        let bob_dev = DeviceId::from_opaque(oid("bob-dev-1"));

        let alice_provider = browser_memory_provider();
        let bob_provider = browser_memory_provider();

        let alice_kp =
            create_device_key_package(&alice_provider, &scope, &alice_dev).expect("alice kp");
        let (mut alice_group, _init_state) = create_group(
            &alice_provider,
            &scope,
            &group_id,
            &alice_dev,
            &alice_kp.signer_public_key,
        )
        .expect("create group");
        let bob_kp =
            create_device_key_package(&bob_provider, &scope, &bob_dev).expect("bob key package");
        let bob_decoded_kp =
            decode_key_package(&alice_provider, &scope, &bob_dev, &bob_kp.bytes).expect("decode");

        let add_artifacts = stage_add_member(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &bob_decoded_kp,
        )
        .expect("stage add bob");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &add_artifacts.next_crypto_state,
        )
        .expect("merge add");
        let mut bob_group = join_from_welcome(
            &bob_provider,
            &scope,
            &group_id,
            add_artifacts.welcome.as_deref().expect("welcome"),
            &add_artifacts.next_crypto_state,
        )
        .expect("bob join");

        // Establish a hybrid X25519 + ML-KEM-768 shared secret between Alice and Bob.
        let bob_pq_kp = HybridKeyPair::generate().expect("bob pq keygen");
        let (pq_ct, alice_pq_ss) =
            encapsulate_hybrid(bob_pq_kp.public_key()).expect("alice pq encaps");
        let bob_pq_ss = bob_pq_kp.decapsulate(&pq_ct).expect("bob pq decaps");

        let epoch_before = current_crypto_state(&scope, &group_id, &alice_group)
            .expect("state")
            .epoch;
        let psk_id = derive_hybrid_pqc_psk_id(&scope, &group_id, epoch_before, &pq_ct);

        // Bob installs the hybrid PQ PSK before processing Alice's PQ-hardened commit.
        install_hybrid_pqc_psk(&bob_provider, &psk_id, &bob_pq_ss).expect("bob install psk");

        let pq_artifacts = stage_hybrid_pqc_rekey(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &psk_id,
            &alice_pq_ss,
        )
        .expect("stage hybrid pqc rekey");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &pq_artifacts.next_crypto_state,
        )
        .expect("alice merge pq rekey");

        process_commit(
            &bob_provider,
            &mut bob_group,
            &scope,
            &group_id,
            &pq_artifacts.commit,
            &pq_artifacts.next_crypto_state,
        )
        .expect("bob process pq rekey");

        // Both export identical PQ-hardened GroupMediaEpochSecret and exchange
        // XChaCha20-Poly1305 + Ed25519 media frames unchanged.
        let alice_secret = export_group_media_secret(
            &alice_provider,
            &alice_group,
            &scope,
            &group_id,
            &pq_artifacts.next_crypto_state,
        )
        .expect("alice export");
        let bob_secret = export_group_media_secret(
            &bob_provider,
            &bob_group,
            &scope,
            &group_id,
            &pq_artifacts.next_crypto_state,
        )
        .expect("bob export");

        let context = GroupMediaE2eeContext {
            scope: scope.clone(),
            call_id: CallId::from_opaque(oid("call-pqc-mls")),
            group_id: group_id.clone(),
            negotiation_ref: oid("neg-pqc-mls"),
            negotiation_generation: 1,
            crypto_epoch: pq_artifacts.next_crypto_state.epoch,
            crypto_state_ref: pq_artifacts
                .next_crypto_state
                .state_ref
                .clone()
                .expect("state ref"),
            crypto_suite: CryptoSuite::UcrV1,
        };
        let header = GroupMediaFrameHeader {
            scope: context.scope.clone(),
            call_id: context.call_id.clone(),
            group_id: context.group_id.clone(),
            stream_id: oid("audio-1"),
            source: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("alice")),
                kind: PrincipalKind::Person,
            },
            source_device_id: alice_dev,
            negotiation_ref: context.negotiation_ref.clone(),
            negotiation_generation: context.negotiation_generation,
            crypto_epoch: context.crypto_epoch,
            crypto_state_ref: context.crypto_state_ref.clone(),
            crypto_suite: context.crypto_suite,
            header_version: 2,
            media_kind: MediaKind::Audio,
            video_source_kind: None,
            sequence: 1,
            media_timestamp: 48_000,
            keyframe: false,
        };
        let signer = SigningKeyMaterial::generate().expect("frame signer");
        let wire = seal_endpoint_group_media_wire(
            &alice_secret,
            &context,
            header,
            b"opus-frame-pq-protected",
            KeyId::from_opaque(oid("signing-key-1")),
            &signer,
        )
        .expect("seal frame");
        let opened_plaintext =
            open_endpoint_group_media_wire(&bob_secret, &context, &wire, signer.verifying_key())
                .expect("open frame");
        assert_eq!(opened_plaintext, b"opus-frame-pq-protected");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn missing_or_wrong_hybrid_pqc_psk_fails_closed_on_commit_processing() {
        let (scope, group_id) = test_scope_and_group();
        let alice_dev = DeviceId::from_opaque(oid("alice-dev-2"));
        let bob_dev = DeviceId::from_opaque(oid("bob-dev-2"));
        let charlie_dev = DeviceId::from_opaque(oid("charlie-dev-2"));

        let alice_provider = browser_memory_provider();
        let bob_provider = browser_memory_provider();
        let charlie_provider = browser_memory_provider();

        let alice_kp =
            create_device_key_package(&alice_provider, &scope, &alice_dev).expect("alice kp");
        let (mut alice_group, _) = create_group(
            &alice_provider,
            &scope,
            &group_id,
            &alice_dev,
            &alice_kp.signer_public_key,
        )
        .expect("create");
        let bob_kp = create_device_key_package(&bob_provider, &scope, &bob_dev).expect("bob kp");
        let charlie_kp =
            create_device_key_package(&charlie_provider, &scope, &charlie_dev).expect("charlie kp");

        let bob_decoded =
            decode_key_package(&alice_provider, &scope, &bob_dev, &bob_kp.bytes).expect("decode b");
        let add_bob = stage_add_member(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &bob_decoded,
        )
        .expect("add bob");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &add_bob.next_crypto_state,
        )
        .expect("merge bob");
        let mut bob_group = join_from_welcome(
            &bob_provider,
            &scope,
            &group_id,
            add_bob.welcome.as_deref().expect("w"),
            &add_bob.next_crypto_state,
        )
        .expect("bob join");

        let charlie_decoded =
            decode_key_package(&alice_provider, &scope, &charlie_dev, &charlie_kp.bytes)
                .expect("decode c");
        let add_charlie = stage_add_member(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &charlie_decoded,
        )
        .expect("add charlie");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &add_charlie.next_crypto_state,
        )
        .expect("merge charlie");
        process_commit(
            &bob_provider,
            &mut bob_group,
            &scope,
            &group_id,
            &add_charlie.commit,
            &add_charlie.next_crypto_state,
        )
        .expect("bob process charlie");
        let mut charlie_group = join_from_welcome(
            &charlie_provider,
            &scope,
            &group_id,
            add_charlie.welcome.as_deref().expect("w2"),
            &add_charlie.next_crypto_state,
        )
        .expect("charlie join");

        let kp = HybridKeyPair::generate().expect("pq kp");
        let (ct, alice_pq_ss) = encapsulate_hybrid(kp.public_key()).expect("encaps");
        let psk_id = derive_hybrid_pqc_psk_id(&scope, &group_id, 2, &ct);

        // Bob has NO PQ PSK installed; Charlie has a WRONG PQ PSK installed.
        let wrong_kp = HybridKeyPair::generate().expect("wrong kp");
        let (_wrong_ct, wrong_ss) =
            encapsulate_hybrid(wrong_kp.public_key()).expect("wrong encaps");
        install_hybrid_pqc_psk(&charlie_provider, &psk_id, &wrong_ss).expect("charlie wrong psk");

        let pq_commit = stage_hybrid_pqc_rekey(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &psk_id,
            &alice_pq_ss,
        )
        .expect("stage pq rekey");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &pq_commit.next_crypto_state,
        )
        .expect("merge");

        // Bob MUST fail closed (missing PSK).
        assert!(
            process_commit(
                &bob_provider,
                &mut bob_group,
                &scope,
                &group_id,
                &pq_commit.commit,
                &pq_commit.next_crypto_state,
            )
            .is_err()
        );

        // Charlie MUST fail closed (confirmation tag / epoch secret mismatch from wrong PSK).
        assert!(
            process_commit(
                &charlie_provider,
                &mut charlie_group,
                &scope,
                &group_id,
                &pq_commit.commit,
                &pq_commit.next_crypto_state,
            )
            .is_err()
        );
    }

    #[test]
    fn add_member_with_hybrid_pqc_psk_admits_joining_device() {
        let (scope, group_id) = test_scope_and_group();
        let alice_dev = DeviceId::from_opaque(oid("alice-dev-3"));
        let bob_dev = DeviceId::from_opaque(oid("bob-dev-3"));

        let alice_provider = browser_memory_provider();
        let bob_provider = browser_memory_provider();

        let alice_kp =
            create_device_key_package(&alice_provider, &scope, &alice_dev).expect("alice kp");
        let (mut alice_group, _) = create_group(
            &alice_provider,
            &scope,
            &group_id,
            &alice_dev,
            &alice_kp.signer_public_key,
        )
        .expect("create");
        let bob_kp = create_device_key_package(&bob_provider, &scope, &bob_dev).expect("bob kp");

        let bob_pq_kp = HybridKeyPair::generate().expect("bob pq kp");
        let (pq_ct, alice_pq_ss) = encapsulate_hybrid(bob_pq_kp.public_key()).expect("encaps");
        let bob_pq_ss = bob_pq_kp.decapsulate(&pq_ct).expect("decaps");
        let psk_id = derive_hybrid_pqc_psk_id(&scope, &group_id, 0, &pq_ct);

        install_hybrid_pqc_psk(&bob_provider, &psk_id, &bob_pq_ss).expect("bob install psk");

        let admission = MlsDeviceAdmission {
            device_id: bob_dev,
            key_package: bob_kp.bytes,
        };
        let artifacts = stage_add_member_with_hybrid_pqc_psk(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &admission,
            &psk_id,
            &alice_pq_ss,
        )
        .expect("stage add with pq psk");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &artifacts.next_crypto_state,
        )
        .expect("merge");

        let bob_group = join_from_welcome(
            &bob_provider,
            &scope,
            &group_id,
            artifacts.welcome.as_deref().expect("welcome"),
            &artifacts.next_crypto_state,
        )
        .expect("bob join with pq psk");

        // Verify both can export from the PQ-hardened epoch and that classical stage_rekey still works.
        let _alice_s = export_group_media_secret(
            &alice_provider,
            &alice_group,
            &scope,
            &group_id,
            &artifacts.next_crypto_state,
        )
        .expect("alice export");
        let _bob_s = export_group_media_secret(
            &bob_provider,
            &bob_group,
            &scope,
            &group_id,
            &artifacts.next_crypto_state,
        )
        .expect("bob export");

        let classical_rekey =
            stage_rekey(&alice_provider, &mut alice_group, &scope, &group_id).expect("rekey");
        assert_eq!(classical_rekey.next_crypto_state.epoch, 2);
    }

    #[cfg(feature = "sqlite-storage")]
    #[test]
    fn hybrid_pqc_psk_rekey_works_with_sqlite_storage_provider() {
        let (scope, group_id) = test_scope_and_group();
        let alice_dev = DeviceId::from_opaque(oid("alice-sql"));
        let bob_dev = DeviceId::from_opaque(oid("bob-sql"));

        let mut alice_conn = rusqlite::Connection::open_in_memory().expect("alice db");
        let mut bob_conn = rusqlite::Connection::open_in_memory().expect("bob db");
        crate::initialize_sqlite_storage(&mut alice_conn).expect("init alice db");
        crate::initialize_sqlite_storage(&mut bob_conn).expect("init bob db");

        let alice_provider = crate::sqlite_provider(&alice_conn);
        let bob_provider = crate::sqlite_provider(&bob_conn);

        let alice_kp =
            create_device_key_package(&alice_provider, &scope, &alice_dev).expect("alice kp");
        let (mut alice_group, _) = create_group(
            &alice_provider,
            &scope,
            &group_id,
            &alice_dev,
            &alice_kp.signer_public_key,
        )
        .expect("create");
        let bob_kp = create_device_key_package(&bob_provider, &scope, &bob_dev).expect("bob kp");
        let bob_decoded =
            decode_key_package(&alice_provider, &scope, &bob_dev, &bob_kp.bytes).expect("decode");
        let add = stage_add_member(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &bob_decoded,
        )
        .expect("add");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &add.next_crypto_state,
        )
        .expect("merge");
        let mut bob_group = join_from_welcome(
            &bob_provider,
            &scope,
            &group_id,
            add.welcome.as_deref().expect("w"),
            &add.next_crypto_state,
        )
        .expect("join");

        let bob_pq = HybridKeyPair::generate().expect("pq");
        let (ct, alice_ss) = encapsulate_hybrid(bob_pq.public_key()).expect("encaps");
        let bob_ss = bob_pq.decapsulate(&ct).expect("decaps");
        let psk_id = derive_hybrid_pqc_psk_id(&scope, &group_id, 1, &ct);

        install_hybrid_pqc_psk(&bob_provider, &psk_id, &bob_ss).expect("bob install");
        let pq_rekey = stage_hybrid_pqc_rekey(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &psk_id,
            &alice_ss,
        )
        .expect("stage pq");
        merge_pending(
            &alice_provider,
            &mut alice_group,
            &scope,
            &group_id,
            &pq_rekey.next_crypto_state,
        )
        .expect("merge pq");
        process_commit(
            &bob_provider,
            &mut bob_group,
            &scope,
            &group_id,
            &pq_rekey.commit,
            &pq_rekey.next_crypto_state,
        )
        .expect("bob process pq");
    }
}
