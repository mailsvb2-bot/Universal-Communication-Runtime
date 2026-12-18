//! Owner read markers for personal-bridge external dialogs (schema v63, additive).
//!
//! One row per (scope, owner, integration, external conversation) stores the highest canonical
//! `logical_order` the owner has seen by opening the dialog. Messages are never modified.

use rusqlite::{OptionalExtension, Transaction, params};
use ucr_core::DurableStoreError;
use ucr_model::{ConversationId, IntegrationId, PrincipalId, TenantScope};

use super::{SqliteLocalStore, map_schema_change_error, map_sqlite_error, namespace_storage_key};

const V63_OBJECTS_SQL: &str = "
CREATE TABLE personal_bridge_dialog_reads (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL CHECK(owner_principal_id<>''),
    integration_id TEXT NOT NULL,
    external_conversation_id BLOB NOT NULL CHECK(length(external_conversation_id) BETWEEN 1 AND 4096),
    last_read_logical_order BLOB NOT NULL CHECK(length(last_read_logical_order)=8),
    updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, owner_principal_id, integration_id, external_conversation_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>''))
) WITHOUT ROWID;
";

pub(super) fn create_v63_objects(transaction: &Transaction<'_>) -> Result<(), DurableStoreError> {
    transaction
        .execute_batch(V63_OBJECTS_SQL)
        .map_err(|e| map_schema_change_error(&e))
}

pub(super) fn verify_v63_objects(
    connection: &rusqlite::Connection,
) -> Result<(), DurableStoreError> {
    super::verify_table_columns(
        connection,
        "personal_bridge_dialog_reads",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("owner_principal_id", "TEXT", 1, 4),
            ("integration_id", "TEXT", 1, 5),
            ("external_conversation_id", "BLOB", 1, 6),
            ("last_read_logical_order", "BLOB", 1, 0),
            ("updated_at_unix_ms", "INTEGER", 1, 0),
        ],
    )
}

/// Unread state of one external dialog for its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PersonalBridgeDialogUnread {
    /// Messages from the external peer newer than the owner's read marker.
    pub unread_count: u64,
    /// Highest canonical logical order in the dialog, if any message exists.
    pub latest_logical_order: Option<u64>,
}

fn decode_order(bytes: Vec<u8>) -> Result<u64, DurableStoreError> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| DurableStoreError::Corrupt)?;
    Ok(u64::from_be_bytes(array))
}

impl SqliteLocalStore {
    /// Counts peer messages of one bound external dialog that are newer than the owner's marker.
    ///
    /// Messages authored by the owner (replies from UCR and messages sent from the external
    /// messenger itself) never count as unread.
    ///
    /// # Errors
    /// Returns storage failures.
    pub fn personal_bridge_dialog_unread(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        conversation_id: &ConversationId,
    ) -> Result<PersonalBridgeDialogUnread, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let connection = self.lock_connection()?;
        let marker: Option<Vec<u8>> = connection
            .query_row(
                "SELECT r.last_read_logical_order FROM personal_bridge_dialog_reads r
                 JOIN group_bridge_mappings m
                   ON m.tenant_id=r.tenant_id AND m.namespace_present=r.namespace_present
                  AND m.namespace_id=r.namespace_id AND m.integration_id=r.integration_id
                  AND m.external_group_id=r.external_conversation_id
                 JOIN groups g
                   ON g.tenant_id=m.tenant_id AND g.namespace_present=m.namespace_present
                  AND g.namespace_id=m.namespace_id AND g.group_id=m.group_id
                 WHERE r.tenant_id=?1 AND r.namespace_present=?2 AND r.namespace_id=?3
                   AND r.owner_principal_id=?4 AND r.integration_id=?5 AND g.conversation_id=?6
                 LIMIT 1",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str(),
                    conversation_id.as_opaque().as_str(),
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        let marker = marker.map_or(Ok([0_u8; 8]), |bytes| {
            <[u8; 8]>::try_from(bytes).map_err(|_| DurableStoreError::Corrupt)
        })?;
        let unread: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3
                   AND conversation_id=?4 AND logical_order > ?5 AND author_id <> ?6",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    conversation_id.as_opaque().as_str(),
                    marker.as_slice(),
                    owner_principal_id.as_opaque().as_str(),
                ],
                |row| row.get(0),
            )
            .map_err(|e| map_sqlite_error(&e))?;
        let latest: Option<Vec<u8>> = connection
            .query_row(
                "SELECT MAX(logical_order) FROM messages
                 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3
                   AND conversation_id=?4",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    conversation_id.as_opaque().as_str(),
                ],
                |row| row.get(0),
            )
            .map_err(|e| map_sqlite_error(&e))?;
        Ok(PersonalBridgeDialogUnread {
            unread_count: u64::try_from(unread).unwrap_or(0),
            latest_logical_order: latest.map(decode_order).transpose()?,
        })
    }

    /// Moves the owner's read marker of one external dialog forward to `logical_order`.
    /// The marker never moves backwards.
    ///
    /// # Errors
    /// Returns storage failures.
    pub fn mark_personal_bridge_dialog_read(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_conversation_id: &[u8],
        logical_order: u64,
        now_unix_ms: i64,
    ) -> Result<(), DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let connection = self.lock_connection()?;
        connection
            .execute(
                "INSERT INTO personal_bridge_dialog_reads(
                    tenant_id, namespace_present, namespace_id, owner_principal_id, integration_id,
                    external_conversation_id, last_read_logical_order, updated_at_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(tenant_id, namespace_present, namespace_id, owner_principal_id,
                             integration_id, external_conversation_id)
                 DO UPDATE SET last_read_logical_order=excluded.last_read_logical_order,
                               updated_at_unix_ms=excluded.updated_at_unix_ms
                 WHERE excluded.last_read_logical_order > personal_bridge_dialog_reads.last_read_logical_order",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str(),
                    external_conversation_id,
                    logical_order.to_be_bytes().as_slice(),
                    now_unix_ms.max(0),
                ],
            )
            .map_err(|e| map_sqlite_error(&e))?;
        Ok(())
    }

    /// Returns true when an imported owner message from the external messenger is the echo of a
    /// message UCR delivered through this integration (its external id is recorded as accepted).
    ///
    /// # Errors
    /// Returns storage failures.
    pub fn message_is_echo_of_accepted_bridge_action(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        message_id: &ucr_model::MessageId,
    ) -> Result<bool, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let connection = self.lock_connection()?;
        connection
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM message_external_mappings x
                   JOIN bridge_actions a
                     ON a.tenant_id=x.tenant_id AND a.namespace_present=x.namespace_present
                    AND a.namespace_id=x.namespace_id AND a.integration_id=x.integration_id
                   WHERE x.tenant_id=?1 AND x.namespace_present=?2 AND x.namespace_id=?3
                     AND x.message_id=?4 AND x.integration_id=?5
                     AND a.state='accepted' AND a.external_message_id=x.external_message_id)",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    message_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str(),
                ],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| map_sqlite_error(&e))
    }
}

#[cfg(test)]
mod tests {
    use crate::{SQLITE_SCHEMA_VERSION, SqliteLocalStore, message_store::tests::TestDb};
    use ucr_core::StorageProvider as _;

    #[test]
    fn v62_store_migrates_additively_to_v63_read_markers() {
        let db = TestDb::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            connection
                .execute_batch(
                    "DROP TABLE personal_bridge_dialog_reads; PRAGMA user_version=62;",
                )
                .expect("rewind to v62");
        }
        let migrated = SqliteLocalStore::open(db.path()).expect("migrate v62 to v63");
        assert_eq!(migrated.schema_version(), Ok(63));
        let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        let exists: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='personal_bridge_dialog_reads')",
                [],
                |row| row.get(0),
            )
            .expect("table check");
        assert!(exists);
        // Existing v62 bridge tables are untouched.
        let sessions: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='bridge_account_sessions')",
                [],
                |row| row.get(0),
            )
            .expect("table check");
        assert!(sessions);
    }
}
