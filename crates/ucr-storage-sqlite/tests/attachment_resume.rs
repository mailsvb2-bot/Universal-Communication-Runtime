use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use rusqlite::Connection;
use ucr_core::{AttachmentStore, DurableRecordStatus, StorageProvider};
use ucr_model::{AttachmentDescriptor, AttachmentId, OpaqueId, TenantId, TenantScope};
use ucr_protocol::{attachment_content_id, canonical_attachment_chunk};
use ucr_storage_sqlite::{SQLITE_SCHEMA_VERSION, SqliteLocalStore, UCR_SQLITE_APPLICATION_ID};

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct TestDb(PathBuf);

impl TestDb {
    fn new() -> Self {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "ucr-attachment-resume-{}-{sequence}.sqlite3",
            std::process::id()
        )))
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

fn scope() -> TenantScope {
    TenantScope {
        tenant_id: TenantId::from_opaque(OpaqueId::new("tenant-a").expect("tenant id")),
        namespace_id: None,
    }
}

fn descriptor(bytes: &[u8]) -> AttachmentDescriptor {
    AttachmentDescriptor {
        attachment_id: AttachmentId::from_opaque(
            OpaqueId::new("attachment-a").expect("attachment id"),
        ),
        scope: scope(),
        content_id: attachment_content_id(bytes),
        size_bytes: u64::try_from(bytes.len()).expect("fixture length"),
        chunk_size_bytes: 4,
        chunk_count: 2,
        media_type: Some("application/octet-stream".to_owned()),
        file_name: Some("restart.bin".to_owned()),
    }
}

#[test]
fn sqlite_attachment_resume_state_survives_restart() {
    let db = TestDb::new();
    let bytes = b"abcdefgh";
    let descriptor = descriptor(bytes);
    let first =
        canonical_attachment_chunk(descriptor.attachment_id.clone(), 0, 0, bytes[..4].to_vec());
    let second =
        canonical_attachment_chunk(descriptor.attachment_id.clone(), 1, 4, bytes[4..].to_vec());

    {
        let store = SqliteLocalStore::open(&db.0).expect("open store");
        assert_eq!(
            store.schema_version(),
            Ok(SQLITE_SCHEMA_VERSION),
            "new store must initialize current schema"
        );
        assert_eq!(
            store.persist_attachment_descriptor(&descriptor),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_attachment_chunk(&descriptor.scope, &first),
            Ok(DurableRecordStatus::Persisted)
        );
    }

    {
        let store = SqliteLocalStore::open(&db.0).expect("reopen store");
        assert_eq!(
            store.attachment_descriptor(&descriptor.scope, &descriptor.attachment_id),
            Ok(Some(descriptor.clone()))
        );
        assert_eq!(
            store.attachment_chunk(&descriptor.scope, &descriptor.attachment_id, 0),
            Ok(Some(first.clone()))
        );
        assert_eq!(
            store.attachment_chunk(&descriptor.scope, &descriptor.attachment_id, 1),
            Ok(None)
        );
        assert_eq!(
            store.persist_attachment_chunk(&descriptor.scope, &first),
            Ok(DurableRecordStatus::Duplicate)
        );
        assert_eq!(
            store.persist_attachment_chunk(&descriptor.scope, &second),
            Ok(DurableRecordStatus::Persisted)
        );
    }

    {
        let store = SqliteLocalStore::open(&db.0).expect("reopen completed store");
        assert_eq!(
            store.attachment_chunk(&descriptor.scope, &descriptor.attachment_id, 1),
            Ok(Some(second))
        );
    }
}

#[test]
fn sqlite_v44_migrates_to_v45_without_inventing_attachment_state() {
    let db = TestDb::new();

    {
        let store = SqliteLocalStore::open(&db.0).expect("initialize current store");
        assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    {
        let connection = Connection::open(&db.0).expect("open raw store");
        connection
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 DROP TABLE IF EXISTS personal_bridge_dialog_reads; DROP TABLE IF EXISTS bridge_external_contacts; DROP TABLE IF EXISTS bridge_account_sessions; DROP TABLE IF EXISTS bridge_registration_accounts; DROP TABLE IF EXISTS bridge_ingress_halts; DROP TABLE IF EXISTS bridge_inbound_seen_v61; DROP TABLE IF EXISTS bridge_inbound_seen;
                 DROP TABLE IF EXISTS bridge_ingress_checkpoints;
                 -- Remove newer objects when constructing the v44 fixture.
                 -- This is an authentic pre-v52 historical database. A recovery
                 -- credential table from a current fixture must not survive:
                 -- silently accepting it would bypass the v51->v52 migration.
                 DROP TABLE IF EXISTS endpoint_mls_key_package_offers;
                 DROP TABLE IF EXISTS first_party_recovery_credentials;
                 DROP TRIGGER IF EXISTS authz_rev_calls_ins; DROP TRIGGER IF EXISTS authz_rev_calls_upd; DROP TRIGGER IF EXISTS authz_rev_calls_del; DROP TRIGGER IF EXISTS authz_rev_call_participants_ins; DROP TRIGGER IF EXISTS authz_rev_call_participants_upd; DROP TRIGGER IF EXISTS authz_rev_call_participants_del; DROP TRIGGER IF EXISTS authz_rev_call_permission_grants_ins; DROP TRIGGER IF EXISTS authz_rev_call_permission_grants_upd; DROP TRIGGER IF EXISTS authz_rev_call_permission_grants_del; DROP TRIGGER IF EXISTS authz_rev_permission_grants_ins; DROP TRIGGER IF EXISTS authz_rev_permission_grants_upd; DROP TRIGGER IF EXISTS authz_rev_permission_grants_del; DROP TRIGGER IF EXISTS authz_rev_groups_ins; DROP TRIGGER IF EXISTS authz_rev_groups_upd; DROP TRIGGER IF EXISTS authz_rev_groups_del; DROP TRIGGER IF EXISTS authz_rev_group_memberships_ins; DROP TRIGGER IF EXISTS authz_rev_group_memberships_upd; DROP TRIGGER IF EXISTS authz_rev_group_memberships_del; DROP TRIGGER IF EXISTS authz_rev_group_mls_transitions_ins; DROP TRIGGER IF EXISTS authz_rev_group_mls_transitions_upd; DROP TRIGGER IF EXISTS authz_rev_group_mls_transitions_del; DROP TRIGGER IF EXISTS authz_rev_group_mls_transition_admissions_ins; DROP TRIGGER IF EXISTS authz_rev_group_mls_transition_admissions_upd; DROP TRIGGER IF EXISTS authz_rev_group_mls_transition_admissions_del; DROP TRIGGER IF EXISTS authz_rev_server_mls_custody_quarantine_ins; DROP TRIGGER IF EXISTS authz_rev_server_mls_custody_quarantine_upd; DROP TRIGGER IF EXISTS authz_rev_server_mls_custody_quarantine_del; DROP TRIGGER IF EXISTS authz_rev_devices_ins; DROP TRIGGER IF EXISTS authz_rev_devices_upd; DROP TRIGGER IF EXISTS authz_rev_devices_del; DROP TRIGGER IF EXISTS authz_rev_trusted_signing_keys_ins; DROP TRIGGER IF EXISTS authz_rev_trusted_signing_keys_upd; DROP TRIGGER IF EXISTS authz_rev_trusted_signing_keys_del; DROP TRIGGER IF EXISTS authz_rev_principal_identity_bindings_ins; DROP TRIGGER IF EXISTS authz_rev_principal_identity_bindings_upd; DROP TRIGGER IF EXISTS authz_rev_principal_identity_bindings_del; DROP TRIGGER IF EXISTS authz_rev_identities_ins; DROP TRIGGER IF EXISTS authz_rev_identities_upd; DROP TRIGGER IF EXISTS authz_rev_identities_del; DROP TRIGGER IF EXISTS authz_rev_external_identity_bindings_ins; DROP TRIGGER IF EXISTS authz_rev_external_identity_bindings_upd; DROP TRIGGER IF EXISTS authz_rev_external_identity_bindings_del; DROP TRIGGER IF EXISTS authz_rev_organization_managed_devices_ins; DROP TRIGGER IF EXISTS authz_rev_organization_managed_devices_upd; DROP TRIGGER IF EXISTS authz_rev_organization_managed_devices_del; DROP TRIGGER IF EXISTS authz_rev_organization_managed_identities_ins; DROP TRIGGER IF EXISTS authz_rev_organization_managed_identities_upd; DROP TRIGGER IF EXISTS authz_rev_organization_managed_identities_del; DROP TRIGGER IF EXISTS authz_rev_organization_mode_profiles_ins; DROP TRIGGER IF EXISTS authz_rev_organization_mode_profiles_upd; DROP TRIGGER IF EXISTS authz_rev_organization_mode_profiles_del; DROP TRIGGER IF EXISTS authz_rev_service_credentials_ins; DROP TRIGGER IF EXISTS authz_rev_service_credentials_upd; DROP TRIGGER IF EXISTS authz_rev_service_credentials_del; DROP TRIGGER IF EXISTS authz_rev_conference_join_grants_ins;
                 DROP TRIGGER IF EXISTS authz_rev_conference_join_grants_upd;
                 DROP TRIGGER IF EXISTS authz_rev_conference_join_grants_del;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conferences_ins;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conferences_upd;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conferences_del;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conference_participants_ins;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conference_participants_upd;
                 DROP TRIGGER IF EXISTS authz_rev_universal_conference_participants_del;
                 DROP TABLE IF EXISTS authorization_revision;
                 DROP TABLE IF EXISTS first_party_sessions;
                 DROP TABLE IF EXISTS first_party_signup_admissions;
                 DROP TRIGGER IF EXISTS call_permission_grants_revoke_on_terminate;
                 DROP TRIGGER IF EXISTS call_permission_grants_revoke_on_leave;
                 DROP TABLE IF EXISTS call_permission_grants;
                 DROP INDEX IF EXISTS conference_join_grants_expiry;
                 DROP INDEX IF EXISTS conference_join_grants_pending_redaction;
                 ALTER TABLE conference_join_grants DROP COLUMN metadata_redacted;
                 DROP INDEX IF EXISTS group_mls_transition_admissions_device;
                 DROP TABLE IF EXISTS group_mls_transition_admissions;
                 DROP INDEX IF EXISTS recording_provider_ready_recovery;
                 DROP INDEX IF EXISTS recording_provider_operations_due;
                 DROP TABLE IF EXISTS recording_provider_operations;
                 DROP TABLE IF EXISTS universal_conference_metadata;
                 DROP TABLE IF EXISTS attachment_chunks;
                 DROP TABLE IF EXISTS attachments;
                 PRAGMA foreign_keys=ON;",
            )
            .expect("remove post-v44 objects");
        connection
            .pragma_update(None, "application_id", UCR_SQLITE_APPLICATION_ID)
            .expect("preserve UCR store ownership");
        connection
            .pragma_update(None, "user_version", 44_u32)
            .expect("simulate exact v44 store");
    }

    let migrated = SqliteLocalStore::open(&db.0).expect("migrate v44 through current");
    assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    let descriptor = descriptor(b"abcdefgh");
    assert_eq!(
        migrated.attachment_descriptor(&descriptor.scope, &descriptor.attachment_id),
        Ok(None)
    );
    assert_eq!(
        migrated.persist_attachment_descriptor(&descriptor),
        Ok(DurableRecordStatus::Persisted)
    );
}
