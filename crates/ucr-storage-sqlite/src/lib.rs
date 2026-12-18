#![forbid(unsafe_code)]

mod anti_entropy_store;
mod attachment_store;
mod authorization_revision_store;
mod bridge_store;
mod call_permission_grant_store;
mod call_store;
mod command_store;
mod conference_join_grant_store;
mod delivery_store;
mod device_store;
mod endpoint_mls_offer_store;
mod event_journal;
mod event_subscription_store;
mod federation_store;
mod first_party_account_store;
mod first_party_session_store;
mod group_mls_store;
mod group_store;
mod identity_binding_store;
mod identity_store;
mod intent_store;
mod mesh_store;
mod message_store;
mod offline_group_store;
mod organization_store;
mod permission_store;
mod personal_bridge_read_store;
mod personal_node_store;
mod principal_identity_binding_store;
mod recording_provider_store;
mod recording_store;
mod recovery_plan;
mod replay;
mod runtime_worker_store;
mod service_control_store;
mod service_credential_store;
mod store_forward_store;
mod sync_store;
mod trusted_key_store;
mod universal_conference_store;

pub use endpoint_mls_offer_store::EndpointMlsKeyPackageOffer;
pub use first_party_session_store::{FirstPartySessionRecord, NewFirstPartySession};

pub use runtime_worker_store::{
    RECORDING_PROVIDER_WORKER_KIND, RECORDING_RETENTION_WORKER_KIND, RuntimeWorkerLease,
    WEBHOOK_DELIVERY_WORKER_KIND, bridge_ingress_worker_kind,
};

use std::{fmt, path::Path, sync::Mutex, time::Duration};

use rusqlite::{
    Connection, Error as SqliteError, ErrorCode, OptionalExtension, Transaction,
    TransactionBehavior, params,
};
use ucr_core::{
    CommandAcceptanceStore, DurableStoreError, LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE,
    LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD, StorageHealth, StorageProvider, generate_opaque_id,
};
use ucr_model::{CommandEnvelope, CommandId, OpaqueId, TenantScope};
use ucr_protocol::{
    CommandError, CommandReceipt, accepted_command_receipt, canonical_command,
    duplicate_command_receipt,
};

const SQLITE_SCHEMA_V1: u32 = 1;
const SQLITE_SCHEMA_V2: u32 = 2;
const SQLITE_SCHEMA_V3: u32 = 3;
const SQLITE_SCHEMA_V4: u32 = 4;
const SQLITE_SCHEMA_V5: u32 = 5;
const SQLITE_SCHEMA_V6: u32 = 6;
const SQLITE_SCHEMA_V7: u32 = 7;
const SQLITE_SCHEMA_V8: u32 = 8;
const SQLITE_SCHEMA_V9: u32 = 9;
const SQLITE_SCHEMA_V10: u32 = 10;
const SQLITE_SCHEMA_V11: u32 = 11;
const SQLITE_SCHEMA_V12: u32 = 12;
const SQLITE_SCHEMA_V13: u32 = 13;
const SQLITE_SCHEMA_V14: u32 = 14;
const SQLITE_SCHEMA_V15: u32 = 15;
const SQLITE_SCHEMA_V16: u32 = 16;
const SQLITE_SCHEMA_V17: u32 = 17;
const SQLITE_SCHEMA_V18: u32 = 18;
const SQLITE_SCHEMA_V19: u32 = 19;
const SQLITE_SCHEMA_V20: u32 = 20;
const SQLITE_SCHEMA_V21: u32 = 21;
const SQLITE_SCHEMA_V22: u32 = 22;
const SQLITE_SCHEMA_V23: u32 = 23;
const SQLITE_SCHEMA_V24: u32 = 24;
const SQLITE_SCHEMA_V25: u32 = 25;
const SQLITE_SCHEMA_V26: u32 = 26;
const SQLITE_SCHEMA_V27: u32 = 27;
const SQLITE_SCHEMA_V28: u32 = 28;
const SQLITE_SCHEMA_V29: u32 = 29;
const SQLITE_SCHEMA_V30: u32 = 30;
const SQLITE_SCHEMA_V31: u32 = 31;
const SQLITE_SCHEMA_V32: u32 = 32;
const SQLITE_SCHEMA_V33: u32 = 33;
const SQLITE_SCHEMA_V34: u32 = 34;
const SQLITE_SCHEMA_V35: u32 = 35;
const SQLITE_SCHEMA_V36: u32 = 36;
const SQLITE_SCHEMA_V37: u32 = 37;
const SQLITE_SCHEMA_V38: u32 = 38;
const SQLITE_SCHEMA_V39: u32 = 39;
const SQLITE_SCHEMA_V40: u32 = 40;
const SQLITE_SCHEMA_V41: u32 = 41;
const SQLITE_SCHEMA_V42: u32 = 42;
const SQLITE_SCHEMA_V43: u32 = 43;
const SQLITE_SCHEMA_V44: u32 = 44;
const SQLITE_SCHEMA_V45: u32 = 45;
const SQLITE_SCHEMA_V46: u32 = 46;
const SQLITE_SCHEMA_V47: u32 = 47;
const SQLITE_SCHEMA_V48: u32 = 48;
const SQLITE_SCHEMA_V49: u32 = 49;
const SQLITE_SCHEMA_V50: u32 = 50;
const SQLITE_SCHEMA_V51: u32 = 51;
const SQLITE_SCHEMA_V52: u32 = 52;
const SQLITE_SCHEMA_V53: u32 = 53;
const SQLITE_SCHEMA_V54: u32 = 54;
const SQLITE_SCHEMA_V55: u32 = 55;
const SQLITE_SCHEMA_V56: u32 = 56;
const SQLITE_SCHEMA_V57: u32 = 57;
const SQLITE_SCHEMA_V58: u32 = 58;
const SQLITE_SCHEMA_V59: u32 = 59;
const SQLITE_SCHEMA_V60: u32 = 60;
const SQLITE_SCHEMA_V61: u32 = 61;
const SQLITE_SCHEMA_V62: u32 = 62;
const SQLITE_SCHEMA_V63: u32 = 63;
pub const SQLITE_SCHEMA_VERSION: u32 = 63;
pub const UCR_SQLITE_APPLICATION_ID: u32 = 0x5543_5231;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const V2_OBJECTS_SQL: &str = "
CREATE UNIQUE INDEX accepted_commands_scope_command_id
ON accepted_commands(tenant_id, namespace_present, namespace_id, command_id);

CREATE TABLE events (
    journal_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
    namespace_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload BLOB NOT NULL,
    actor_id TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    on_behalf_of TEXT,
    source_device_id TEXT NOT NULL,
    source_identity_id TEXT NOT NULL,
    wall_time_unix_ms INTEGER NOT NULL,
    logical_order BLOB NOT NULL CHECK(length(logical_order) = 8),
    correlation_id TEXT NOT NULL,
    causation_id TEXT,
    idempotency_key TEXT,
    schema_major INTEGER NOT NULL,
    schema_minor INTEGER NOT NULL,
    integrity_metadata BLOB NOT NULL,
    UNIQUE(tenant_id, namespace_present, namespace_id, event_id),
    CHECK((namespace_present = 0 AND namespace_id = '') OR
          (namespace_present = 1 AND namespace_id <> ''))
);

CREATE TABLE command_terminal_events (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
    namespace_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    terminal_event_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, command_id),
    UNIQUE(tenant_id, namespace_present, namespace_id, terminal_event_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, command_id)
        REFERENCES accepted_commands(tenant_id, namespace_present, namespace_id, command_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, terminal_event_id)
        REFERENCES events(tenant_id, namespace_present, namespace_id, event_id),
    CHECK((namespace_present = 0 AND namespace_id = '') OR
          (namespace_present = 1 AND namespace_id <> ''))
);";

const V3_OBJECTS_SQL: &str = "
CREATE TABLE handshake_replay (
    peer_verifying_key BLOB NOT NULL CHECK(length(peer_verifying_key) = 32),
    transcript_binding BLOB NOT NULL CHECK(length(transcript_binding) = 32),
    PRIMARY KEY(peer_verifying_key, transcript_binding)
 ) WITHOUT ROWID;";

const V4_OBJECTS_SQL: &str = "
CREATE TABLE recovery_plans (
    plan_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
    namespace_id TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    historical_access TEXT NOT NULL CHECK(historical_access IN ('none', 'explicit_encrypted_recovery')),
    trust_model TEXT NOT NULL CHECK(trust_model IN ('user_controlled', 'organization_managed')),
    recovered_device_state TEXT NOT NULL CHECK(recovered_device_state = 'reverification_required'),
    UNIQUE(tenant_id, namespace_present, namespace_id, identity_id, plan_id),
    CHECK((namespace_present = 0 AND namespace_id = '') OR
          (namespace_present = 1 AND namespace_id <> ''))
) WITHOUT ROWID;

CREATE TABLE recovery_authorities (
    plan_id TEXT NOT NULL,
    method TEXT NOT NULL,
    authority_id TEXT NOT NULL,
    PRIMARY KEY(plan_id, method, authority_id),
    FOREIGN KEY(plan_id) REFERENCES recovery_plans(plan_id) ON DELETE CASCADE,
    CHECK(method IN ('recovery_code', 'recovery_key', 'trusted_device', 'hardware_backed', 'encrypted_backup', 'organization_managed')),
    CHECK((method IN ('recovery_code', 'recovery_key', 'encrypted_backup') AND authority_id = '') OR
          (method IN ('trusted_device', 'hardware_backed', 'organization_managed') AND authority_id <> ''))
) WITHOUT ROWID;

CREATE TABLE active_recovery_plans (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
    namespace_id TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    plan_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, identity_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, identity_id, plan_id)
        REFERENCES recovery_plans(tenant_id, namespace_present, namespace_id, identity_id, plan_id)
        ON DELETE CASCADE,
    CHECK((namespace_present = 0 AND namespace_id = '') OR
          (namespace_present = 1 AND namespace_id <> ''))
) WITHOUT ROWID;";

pub struct SqliteLocalStore {
    connection: Mutex<Connection>,
    // Same durable database, independent connection for the external handoff fence.
    authorization_fence_connection: Option<Mutex<permission_store::AuthorizationFence>>,
}

impl fmt::Debug for SqliteLocalStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqliteLocalStore")
            .field("connection", &"<sqlite>")
            .finish()
    }
}

impl SqliteLocalStore {
    /// Opens or initializes the local `SQLite` store.
    ///
    /// # Errors
    /// Fails explicitly for open/configuration/migration errors. A database
    /// newer than this binary is never silently downgraded.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DurableStoreError> {
        let path = path.as_ref();
        prepare_new_store_file(path)?;
        let mut connection = Connection::open(path).map_err(|error| map_sqlite_error(&error))?;
        configure_safe_connection(&connection)?;
        preflight_store_ownership(&connection)?;
        configure_durability(&connection)?;
        initialize_or_validate_schema(&mut connection)?;
        group_mls_store::backfill_legacy_host_quarantine(&connection)?;
        initialize_or_validate_group_mls_storage(&mut connection)?;
        harden_store_permissions(path)?;
        // Keep the bounded per-connection SQL statement cache large enough for
        // interleaved media authorization and session/control reads. No rows or
        // authorization decisions are cached here.
        connection.set_prepared_statement_cache_capacity(64);
        // WAL readers can continue while the authorization handoff owns the
        // database writer reservation. Never create a second database here.
        let authorization_fence_connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|error| map_sqlite_error(&error))?;
        configure_safe_connection(&authorization_fence_connection)?;
        preflight_store_ownership(&authorization_fence_connection)?;
        authorization_revision_store::verify_v59_objects(&authorization_fence_connection)?;
        authorization_fence_connection
            .busy_timeout(Duration::from_millis(100))
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(Self {
            connection: Mutex::new(connection),
            authorization_fence_connection: Some(Mutex::new(
                permission_store::AuthorizationFence::new(authorization_fence_connection),
            )),
        })
    }

    fn lock_connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>, DurableStoreError> {
        self.connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)
    }
}

impl StorageProvider for SqliteLocalStore {
    fn schema_version(&self) -> Result<u32, DurableStoreError> {
        let connection = self.lock_connection()?;
        read_schema_version(&connection)
    }

    fn health(&self) -> Result<StorageHealth, DurableStoreError> {
        let connection = self.lock_connection()?;
        let result: String = connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|error| map_sqlite_error(&error))?;
        if result == "ok" {
            Ok(StorageHealth::Healthy)
        } else {
            Ok(StorageHealth::Corrupt)
        }
    }
}

impl CommandAcceptanceStore for SqliteLocalStore {
    fn accept_command_with_legacy_reservation(
        &self,
        command: &CommandEnvelope,
        legacy_idempotency_key: &str,
    ) -> Result<CommandReceipt, DurableStoreError> {
        let command = canonical_command(command).map_err(map_command_error)?;
        let legacy_incoming = legacy_command_view(&command, legacy_idempotency_key)?;
        let derived_key = command
            .correlation
            .idempotency_key
            .as_deref()
            .ok_or(DurableStoreError::InvalidRecord)?;

        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;

        if let Some(receipt) =
            protect_legacy_idempotency_key(&transaction, &legacy_incoming, legacy_idempotency_key)?
        {
            transaction
                .commit()
                .map_err(|error| map_sqlite_error(&error))?;
            return Ok(receipt);
        }

        let receipt = accept_command_in_transaction(&transaction, &command, derived_key)?;
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(receipt)
    }

    fn accept_command(
        &self,
        command: &CommandEnvelope,
    ) -> Result<CommandReceipt, DurableStoreError> {
        let command = canonical_command(command).map_err(map_command_error)?;
        let idempotency_key = command
            .correlation
            .idempotency_key
            .as_deref()
            .ok_or(DurableStoreError::InvalidRecord)?;
        let namespace = namespace_storage_key(&command.scope);
        let tenant = command.scope.tenant_id.as_opaque().as_str();
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;
        let existing = transaction
            .query_row(
                "SELECT command_id, command_type, payload FROM accepted_commands \
                 WHERE tenant_id = ?1 AND namespace_present = ?2 \
                 AND namespace_id = ?3 AND idempotency_key = ?4",
                params![tenant, namespace.present, namespace.value, idempotency_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| map_sqlite_error(&error))?;

        if let Some((original_id, command_type, payload)) = existing {
            let original_command_id = CommandId::from_opaque(
                OpaqueId::new(original_id).map_err(|_| DurableStoreError::Corrupt)?,
            );
            let protocol = command_store::load_protocol_metadata(
                &transaction,
                &command.scope,
                &original_command_id,
            )?
            .ok_or(DurableStoreError::Corrupt)?;
            let receipt = duplicate_receipt(
                &command,
                original_command_id,
                &command_type,
                &payload,
                &protocol,
            )?;
            transaction
                .commit()
                .map_err(|error| map_sqlite_error(&error))?;
            return Ok(receipt);
        }

        let command_id_exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM accepted_commands \
                 WHERE tenant_id = ?1 AND namespace_present = ?2 \
                 AND namespace_id = ?3 AND command_id = ?4)",
                params![
                    tenant,
                    namespace.present,
                    namespace.value,
                    command.command_id.as_opaque().as_str()
                ],
                |row| row.get(0),
            )
            .map_err(|error| map_sqlite_error(&error))?;
        if command_id_exists {
            return Err(DurableStoreError::Conflict);
        }

        transaction
            .execute(
                "INSERT INTO accepted_commands (
                    tenant_id, namespace_present, namespace_id, idempotency_key,
                    command_id, command_type, payload
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    tenant,
                    namespace.present,
                    namespace.value,
                    idempotency_key,
                    command.command_id.as_opaque().as_str(),
                    command.command_type.as_str(),
                    command.payload.as_slice(),
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
        command_store::insert_protocol_metadata(&transaction, &command)?;
        #[cfg(test)]
        test_pause_command_acceptance_before_commit(&command.command_id);
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;

        Ok(accepted_command_receipt(command.command_id.clone()))
    }
}
fn legacy_command_view(
    command: &CommandEnvelope,
    legacy_idempotency_key: &str,
) -> Result<CommandEnvelope, DurableStoreError> {
    let mut legacy_incoming = command.clone();
    legacy_incoming.correlation.idempotency_key = Some(legacy_idempotency_key.to_owned());
    canonical_command(&legacy_incoming).map_err(map_command_error)
}

fn protect_legacy_idempotency_key(
    transaction: &Transaction<'_>,
    legacy_incoming: &CommandEnvelope,
    legacy_idempotency_key: &str,
) -> Result<Option<CommandReceipt>, DurableStoreError> {
    if let Some((original_id, command_type, payload)) =
        load_accepted_command(transaction, &legacy_incoming.scope, legacy_idempotency_key)?
    {
        if command_type == LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE
            && payload.as_slice() == LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD
        {
            return Ok(None);
        }
        let original_command_id = decode_stored_command_id(&original_id)?;
        let protocol = command_store::load_protocol_metadata(
            transaction,
            &legacy_incoming.scope,
            &original_command_id,
        )?
        .ok_or(DurableStoreError::Corrupt)?;
        return duplicate_receipt(
            legacy_incoming,
            original_command_id,
            &command_type,
            &payload,
            &protocol,
        )
        .map(Some);
    }

    let reservation_id =
        CommandId::from_opaque(generate_opaque_id().map_err(|_| DurableStoreError::Internal)?);
    let mut reservation = legacy_incoming.clone();
    reservation.command_id = reservation_id.clone();
    LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE.clone_into(&mut reservation.command_type);
    reservation.payload = LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD.to_vec();
    reservation.correlation.correlation_id = reservation_id.as_opaque().clone();
    reservation.correlation.causation_id = None;
    let reservation = canonical_command(&reservation).map_err(map_command_error)?;
    insert_accepted_command(transaction, &reservation, legacy_idempotency_key)?;
    Ok(None)
}

fn accept_command_in_transaction(
    transaction: &Transaction<'_>,
    command: &CommandEnvelope,
    idempotency_key: &str,
) -> Result<CommandReceipt, DurableStoreError> {
    if let Some((original_id, command_type, payload)) =
        load_accepted_command(transaction, &command.scope, idempotency_key)?
    {
        let original_command_id = decode_stored_command_id(&original_id)?;
        let protocol = command_store::load_protocol_metadata(
            transaction,
            &command.scope,
            &original_command_id,
        )?
        .ok_or(DurableStoreError::Corrupt)?;
        return duplicate_receipt(
            command,
            original_command_id,
            &command_type,
            &payload,
            &protocol,
        );
    }

    insert_accepted_command(transaction, command, idempotency_key)?;
    Ok(accepted_command_receipt(command.command_id.clone()))
}

fn load_accepted_command(
    transaction: &Transaction<'_>,
    scope: &TenantScope,
    idempotency_key: &str,
) -> Result<Option<(String, String, Vec<u8>)>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let tenant = scope.tenant_id.as_opaque().as_str();
    transaction
        .query_row(
            "SELECT command_id, command_type, payload FROM accepted_commands
             WHERE tenant_id = ?1 AND namespace_present = ?2
               AND namespace_id = ?3 AND idempotency_key = ?4",
            params![tenant, namespace.present, namespace.value, idempotency_key],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|error| map_sqlite_error(&error))
}

fn decode_stored_command_id(value: &str) -> Result<CommandId, DurableStoreError> {
    OpaqueId::new(value.to_owned())
        .map(CommandId::from_opaque)
        .map_err(|_| DurableStoreError::Corrupt)
}

fn insert_accepted_command(
    transaction: &Transaction<'_>,
    command: &CommandEnvelope,
    idempotency_key: &str,
) -> Result<(), DurableStoreError> {
    let namespace = namespace_storage_key(&command.scope);
    let tenant = command.scope.tenant_id.as_opaque().as_str();
    let command_id_exists: bool = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM accepted_commands
             WHERE tenant_id = ?1 AND namespace_present = ?2
               AND namespace_id = ?3 AND command_id = ?4)",
            params![
                tenant,
                namespace.present,
                namespace.value,
                command.command_id.as_opaque().as_str()
            ],
            |row| row.get(0),
        )
        .map_err(|error| map_sqlite_error(&error))?;
    if command_id_exists {
        return Err(DurableStoreError::Conflict);
    }

    transaction
        .execute(
            "INSERT INTO accepted_commands (
                tenant_id, namespace_present, namespace_id, idempotency_key,
                command_id, command_type, payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tenant,
                namespace.present,
                namespace.value,
                idempotency_key,
                command.command_id.as_opaque().as_str(),
                command.command_type.as_str(),
                command.payload.as_slice(),
            ],
        )
        .map_err(|error| map_sqlite_error(&error))?;
    command_store::insert_protocol_metadata(transaction, command)
}

#[derive(Debug)]
struct NamespaceStorageKey<'a> {
    present: i64,
    value: &'a str,
}

fn namespace_storage_key(scope: &TenantScope) -> NamespaceStorageKey<'_> {
    match scope.namespace_id.as_ref() {
        Some(namespace_id) => NamespaceStorageKey {
            present: 1,
            value: namespace_id.as_opaque().as_str(),
        },
        None => NamespaceStorageKey {
            present: 0,
            value: "",
        },
    }
}

fn duplicate_receipt(
    incoming: &CommandEnvelope,
    original_id: CommandId,
    original_type: &str,
    original_payload: &[u8],
    original_protocol: &command_store::StoredCommandProtocol,
) -> Result<CommandReceipt, DurableStoreError> {
    if original_type != incoming.command_type
        || original_payload != incoming.payload
        || original_protocol.schema_version != incoming.schema_version
        || original_protocol.extensions != incoming.extensions
    {
        return Err(DurableStoreError::Conflict);
    }
    Ok(duplicate_command_receipt(
        incoming.command_id.clone(),
        original_id,
    ))
}

#[cfg(test)]
fn test_pause_command_acceptance_before_commit(command_id: &CommandId) {
    use std::{fs, thread, time::Duration};

    let Some(expected_id) = std::env::var_os("UCR_TEST_PROCESS_KILL_COMMAND_ID") else {
        return;
    };
    if command_id.as_opaque().as_str() != expected_id.to_string_lossy() {
        return;
    }
    let ready_path = std::env::var_os("UCR_TEST_PROCESS_KILL_READY_PATH")
        .expect("process-kill child must provide ready path");
    fs::write(ready_path, b"before-commit").expect("signal process-kill parent");
    loop {
        thread::sleep(Duration::from_mins(1));
    }
}

fn configure_safe_connection(connection: &Connection) -> Result<(), DurableStoreError> {
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|error| map_sqlite_error(&error))?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| map_sqlite_error(&error))?;
    connection
        .pragma_update(None, "trusted_schema", "OFF")
        .map_err(|error| map_sqlite_error(&error))?;
    Ok(())
}

fn preflight_store_ownership(connection: &Connection) -> Result<(), DurableStoreError> {
    let application_id = read_application_id(connection)?;
    let version = read_schema_version(connection)?;

    if application_id == 0 && version == 0 {
        return if count_user_tables(connection)? == 0 {
            Ok(())
        } else {
            Err(DurableStoreError::ForeignStore)
        };
    }
    if application_id != UCR_SQLITE_APPLICATION_ID {
        return Err(DurableStoreError::ForeignStore);
    }
    if version > SQLITE_SCHEMA_VERSION {
        return Err(DurableStoreError::UnsupportedSchemaVersion);
    }
    Ok(())
}

fn initialize_or_validate_group_mls_storage(
    connection: &mut Connection,
) -> Result<(), DurableStoreError> {
    ucr_group_mls::initialize_sqlite_storage(connection)
        .map_err(|_| DurableStoreError::Internal)?;
    ucr_group_mls::verify_sqlite_storage(connection).map_err(|_| DurableStoreError::Corrupt)
}

fn configure_durability(connection: &Connection) -> Result<(), DurableStoreError> {
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .map_err(|error| map_sqlite_error(&error))?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|error| map_sqlite_error(&error))?;
    // Explicitly overwrite deleted payloads in SQLite database pages instead
    // of leaving recoverable values in the main-file freelist. This is NOT
    // sufficient for WAL, backups, snapshots or flash forensic erasure.
    connection
        .pragma_update(None, "secure_delete", "ON")
        .map_err(|error| map_sqlite_error(&error))?;
    Ok(())
}
fn initialize_or_validate_schema(connection: &mut Connection) -> Result<(), DurableStoreError> {
    let application_id = read_application_id(connection)?;
    let version = read_schema_version(connection)?;

    if application_id == 0 && version == 0 {
        if count_user_tables(connection)? != 0 {
            return Err(DurableStoreError::ForeignStore);
        }
        return initialize_schema_v23(connection);
    }
    if application_id != UCR_SQLITE_APPLICATION_ID {
        return Err(DurableStoreError::ForeignStore);
    }
    if version > SQLITE_SCHEMA_VERSION {
        return Err(DurableStoreError::UnsupportedSchemaVersion);
    }
    if version == SQLITE_SCHEMA_VERSION {
        return verify_schema_v63(connection);
    }
    migrate_known_schema_to_current(connection, version)
}

fn migrate_known_schema_to_current(
    connection: &mut Connection,
    mut version: u32,
) -> Result<(), DurableStoreError> {
    while version < SQLITE_SCHEMA_VERSION {
        match version {
            SQLITE_SCHEMA_V1 => migrate_v1_to_v2(connection)?,
            SQLITE_SCHEMA_V2 => migrate_v2_to_v3(connection)?,
            SQLITE_SCHEMA_V3 => migrate_v3_to_v4(connection)?,
            SQLITE_SCHEMA_V4 => migrate_v4_to_v5(connection)?,
            SQLITE_SCHEMA_V5 => migrate_v5_to_v6(connection)?,
            SQLITE_SCHEMA_V6 => migrate_v6_to_v7(connection)?,
            SQLITE_SCHEMA_V7 => migrate_v7_to_v8(connection)?,
            SQLITE_SCHEMA_V8 => migrate_v8_to_v9(connection)?,
            SQLITE_SCHEMA_V9 => migrate_v9_to_v10(connection)?,
            SQLITE_SCHEMA_V10 => migrate_v10_to_v11(connection)?,
            SQLITE_SCHEMA_V11 => migrate_v11_to_v12(connection)?,
            SQLITE_SCHEMA_V12 => migrate_v12_to_v13(connection)?,
            SQLITE_SCHEMA_V13 => migrate_v13_to_v14(connection)?,
            SQLITE_SCHEMA_V14 => migrate_v14_to_v15(connection)?,
            SQLITE_SCHEMA_V15 => migrate_v15_to_v16(connection)?,
            SQLITE_SCHEMA_V16 => migrate_v16_to_v17(connection)?,
            SQLITE_SCHEMA_V17 => migrate_v17_to_v18(connection)?,
            SQLITE_SCHEMA_V18 => migrate_v18_to_v19(connection)?,
            SQLITE_SCHEMA_V19 => migrate_v19_to_v20(connection)?,
            SQLITE_SCHEMA_V20 => migrate_v20_to_v21(connection)?,
            SQLITE_SCHEMA_V21 => migrate_v21_to_v22(connection)?,
            SQLITE_SCHEMA_V22 => migrate_v22_to_v23(connection)?,
            SQLITE_SCHEMA_V23 => migrate_v23_to_v24(connection)?,
            SQLITE_SCHEMA_V24 => migrate_v24_to_v25(connection)?,
            SQLITE_SCHEMA_V25 => migrate_v25_to_v26(connection)?,
            SQLITE_SCHEMA_V26 => migrate_v26_to_v27(connection)?,
            SQLITE_SCHEMA_V27 => migrate_v27_to_v28(connection)?,
            SQLITE_SCHEMA_V28 => migrate_v28_to_v29(connection)?,
            SQLITE_SCHEMA_V29 => migrate_v29_to_v30(connection)?,
            SQLITE_SCHEMA_V30 => migrate_v30_to_v31(connection)?,
            SQLITE_SCHEMA_V31 => migrate_v31_to_v32(connection)?,
            SQLITE_SCHEMA_V32 => migrate_v32_to_v33(connection)?,
            SQLITE_SCHEMA_V33 => migrate_v33_to_v34(connection)?,
            SQLITE_SCHEMA_V34 => migrate_v34_to_v35(connection)?,
            SQLITE_SCHEMA_V35 => migrate_v35_to_v36(connection)?,
            SQLITE_SCHEMA_V36 => migrate_v36_to_v37(connection)?,
            SQLITE_SCHEMA_V37 => migrate_v37_to_v38(connection)?,
            SQLITE_SCHEMA_V38 => migrate_v38_to_v39(connection)?,
            SQLITE_SCHEMA_V39 => migrate_v39_to_v40(connection)?,
            SQLITE_SCHEMA_V40 => migrate_v40_to_v41(connection)?,
            SQLITE_SCHEMA_V41 => migrate_v41_to_v42(connection)?,
            SQLITE_SCHEMA_V42 => migrate_v42_to_v43(connection)?,
            SQLITE_SCHEMA_V43 => migrate_v43_to_v44(connection)?,
            SQLITE_SCHEMA_V44 => migrate_v44_to_v45(connection)?,
            SQLITE_SCHEMA_V45 => migrate_v45_to_v46(connection)?,
            SQLITE_SCHEMA_V46 => migrate_v46_to_v47(connection)?,
            SQLITE_SCHEMA_V47 => migrate_v47_to_v48(connection)?,
            SQLITE_SCHEMA_V48 => migrate_v48_to_v49(connection)?,
            SQLITE_SCHEMA_V49 => migrate_v49_to_v50(connection)?,
            SQLITE_SCHEMA_V50 => migrate_v50_to_v51(connection)?,
            SQLITE_SCHEMA_V51 => migrate_v51_to_v52(connection)?,
            SQLITE_SCHEMA_V52 => migrate_v52_to_v53(connection)?,
            SQLITE_SCHEMA_V53 => migrate_v53_to_v54(connection)?,
            SQLITE_SCHEMA_V54 => migrate_v54_to_v55(connection)?,
            SQLITE_SCHEMA_V55 => migrate_v55_to_v56(connection)?,
            SQLITE_SCHEMA_V56 => migrate_v56_to_v57(connection)?,
            SQLITE_SCHEMA_V57 => migrate_v57_to_v58(connection)?,
            SQLITE_SCHEMA_V58 => migrate_v58_to_v59(connection)?,
            SQLITE_SCHEMA_V59 => migrate_v59_to_v60(connection)?,
            SQLITE_SCHEMA_V60 => migrate_v60_to_v61(connection)?,
            SQLITE_SCHEMA_V61 => migrate_v61_to_v62(connection)?,
            SQLITE_SCHEMA_V62 => migrate_v62_to_v63(connection)?,
            _ => return Err(DurableStoreError::UnsupportedSchemaVersion),
        }
        version += 1;
    }
    verify_schema_v63(connection)
}

fn verify_schema_v62(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v61(connection)?;
    bridge_store::verify_v62_objects(connection)
}

fn verify_schema_v63(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v62(connection)?;
    personal_bridge_read_store::verify_v63_objects(connection)
}

/// Additive migration: owner read markers for personal-bridge external dialogs.
fn migrate_v62_to_v63(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v62(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sqlite_error(&e))?;
    personal_bridge_read_store::create_v63_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V63)
        .map_err(|e| map_sqlite_error(&e))?;
    transaction.commit().map_err(|e| map_sqlite_error(&e))?;
    verify_schema_v63(connection)
}

fn migrate_v61_to_v62(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v61(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sqlite_error(&e))?;
    bridge_store::create_v62_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V62)
        .map_err(|e| map_sqlite_error(&e))?;
    transaction.commit().map_err(|e| map_sqlite_error(&e))?;
    verify_schema_v62(connection)
}

fn verify_schema_v61(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v59(connection)?;
    bridge_store::verify_v61_objects(connection)
}
fn migrate_v60_to_v61(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v60(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sqlite_error(&e))?;
    bridge_store::create_v61_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V61)
        .map_err(|e| map_sqlite_error(&e))?;
    transaction.commit().map_err(|e| map_sqlite_error(&e))?;
    verify_schema_v61(connection)
}

fn verify_schema_v60(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v59(connection)?;
    bridge_store::verify_v60_objects(connection)
}
fn migrate_v59_to_v60(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v59(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sqlite_error(&e))?;
    bridge_store::create_v60_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V60)
        .map_err(|e| map_sqlite_error(&e))?;
    transaction.commit().map_err(|e| map_sqlite_error(&e))?;
    verify_schema_v60(connection)
}

fn migrate_v58_to_v59(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v58(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    authorization_revision_store::create_v59_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V59)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v59(connection)
}

fn migrate_v57_to_v58(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v57(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    authorization_revision_store::create_v58_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V58)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v58(connection)
}

fn migrate_v56_to_v57(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v56(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    first_party_session_store::create_v57_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V57)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v57(connection)
}

fn migrate_v55_to_v56(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v55(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    call_permission_grant_store::create_v56_objects(&transaction)?;
    // Revoke historic implicit tenant-wide media grants atomically with the
    // version bump: v56 must never be observable with them still present.
    call_permission_grant_store::revoke_legacy_implicit_media_grants(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V56)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v56(connection)
}

fn migrate_v54_to_v55(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v54(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    conference_join_grant_store::create_v55_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V55)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v55(connection)
}

fn migrate_v53_to_v54(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v53(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    group_mls_store::create_v54_objects(&transaction)?;
    // Persist historic server-host quarantine atomically with the schema
    // version bump. A crash must never leave v54 marked usable without holds.
    group_mls_store::backfill_legacy_host_quarantine(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V54)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v54(connection)
}

fn migrate_v52_to_v53(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v52(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    endpoint_mls_offer_store::create_v53_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V53)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v53(connection)
}

fn migrate_v51_to_v52(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v51(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    first_party_account_store::create_v52_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V52)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v52(connection)
}

fn migrate_v50_to_v51(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v50(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    conference_join_grant_store::create_v51_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V51)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v51(connection)
}

fn migrate_v49_to_v50(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v49(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    group_mls_store::create_v50_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V50)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v50(connection)
}

fn migrate_v48_to_v49(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v48(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    group_mls_store::create_v49_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V49)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v49(connection)
}

fn migrate_v47_to_v48(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v47(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    recording_provider_store::create_v48_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V48)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v48(connection)
}

fn migrate_v46_to_v47(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v46(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    recording_provider_store::create_v47_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V47)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v47(connection)
}

fn verify_schema_v58(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v57(connection)?;
    authorization_revision_store::verify_v58_objects(connection)
}

fn verify_schema_v59(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v58(connection)?;
    authorization_revision_store::verify_v59_objects(connection)
}

fn verify_schema_v57(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v56(connection)?;
    first_party_session_store::verify_v57_objects(connection)
}

fn verify_schema_v56(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v55(connection)?;
    call_permission_grant_store::verify_v56_objects(connection)
}

fn verify_schema_v55(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v54(connection)?;
    conference_join_grant_store::verify_v55_objects(connection)
}

fn verify_schema_v54(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v53(connection)?;
    group_mls_store::verify_v54_objects(connection)
}

fn verify_schema_v53(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v52(connection)?;
    endpoint_mls_offer_store::verify_v53_objects(connection)
}

fn verify_schema_v52(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v51(connection)?;
    first_party_account_store::verify_v52_objects(connection)
}

fn verify_schema_v51(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v50(connection)?;
    conference_join_grant_store::verify_v51_objects(connection)
}

fn verify_schema_v50(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v49(connection)?;
    group_mls_store::verify_v50_objects(connection)
}

fn verify_schema_v49(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v48(connection)?;
    group_mls_store::verify_v49_objects(connection)
}

fn verify_schema_v48(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v46(connection)?;
    recording_provider_store::verify_v48_objects(connection)
}

fn verify_schema_v47(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v46(connection)?;
    recording_provider_store::verify_v47_objects(connection)
}

fn verify_schema_v46(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v45(connection)?;
    universal_conference_store::verify_v46_objects(connection)
}

fn verify_schema_v45(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v44(connection)?;
    attachment_store::verify_v45_objects(connection)
}

fn verify_schema_v44(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v43(connection)?;
    service_control_store::verify_v44_objects(connection)
}

fn verify_schema_v43(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v42(connection)?;
    runtime_worker_store::verify_v43_objects(connection)
}

fn verify_schema_v42(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    service_control_store::verify_v42_objects(connection)
}

fn verify_schema_v41(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    service_control_store::verify_v41_objects(connection)
}

fn verify_schema_v40(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    service_control_store::verify_v40_objects(connection)
}

fn verify_schema_v39(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    service_control_store::verify_v39_objects(connection)
}

fn verify_schema_v38(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    service_control_store::verify_v38_objects(connection)
}

fn verify_schema_v37(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v36(connection)?;
    service_control_store::verify_v37_objects(connection)
}

fn verify_schema_v36(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v35(connection)?;
    event_subscription_store::verify_v36_objects(connection)
}

fn verify_schema_v35(connection: &Connection) -> Result<(), DurableStoreError> {
    universal_conference_store::verify_schema_v35(connection)?;
    recording_store::verify_v33_objects(connection)?;
    conference_join_grant_store::verify_v34_objects(connection)
}

fn initialize_schema_v23(connection: &mut Connection) -> Result<(), DurableStoreError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .execute_batch(
            "CREATE TABLE accepted_commands (
                tenant_id TEXT NOT NULL,
                namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
                namespace_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                command_id TEXT NOT NULL,
                command_type TEXT NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (tenant_id, namespace_present, namespace_id, idempotency_key),
                CHECK((namespace_present = 0 AND namespace_id = '') OR
                      (namespace_present = 1 AND namespace_id <> ''))
            ) WITHOUT ROWID;",
        )
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .execute_batch(V2_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    transaction
        .execute_batch(V3_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    transaction
        .execute_batch(V4_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    message_store::create_v5_objects(&transaction)?;
    delivery_store::create_v6_objects(&transaction)?;
    sync_store::create_v7_objects(&transaction)?;
    event_journal::create_v8_objects(&transaction)?;
    command_store::create_v9_objects(&transaction)?;
    message_store::create_v10_objects(&transaction)?;
    trusted_key_store::create_v11_objects(&transaction)?;
    permission_store::create_v12_objects(&transaction)?;
    service_credential_store::create_v13_objects(&transaction)?;
    service_control_store::create_v14_objects(&transaction)?;
    device_store::create_v15_objects(&transaction)?;
    intent_store::create_v16_objects(&transaction)?;
    service_control_store::create_v17_objects(&transaction)?;
    identity_binding_store::create_v18_objects(&transaction)?;
    identity_store::create_v19_objects(&transaction)?;
    event_subscription_store::create_v20_objects(&transaction)?;
    group_store::create_v21_objects(&transaction)?;
    call_store::create_v22_objects(&transaction)?;
    offline_group_store::create_v23_objects(&transaction)?;
    store_forward_store::create_v24_objects(&transaction)?;
    mesh_store::create_v25_objects(&transaction)?;
    principal_identity_binding_store::create_v26_objects(&transaction)?;
    bridge_store::create_v27_objects(&transaction)?;
    group_store::create_v28_objects(&transaction)?;
    offline_group_store::create_v28_objects(&transaction)?;
    federation_store::create_v29_objects(&transaction)?;
    personal_node_store::create_v30_objects(&transaction)?;
    organization_store::create_v31_objects(&transaction)?;
    universal_conference_store::create_v32_objects(&transaction)?;
    recording_store::create_v33_objects(&transaction)?;
    conference_join_grant_store::create_v34_objects(&transaction)?;
    universal_conference_store::create_v35_objects(&transaction)?;
    event_subscription_store::create_v36_objects(&transaction)?;
    service_control_store::create_v37_objects(&transaction)?;
    service_control_store::backfill_v37_rate_limits(&transaction)?;
    service_control_store::create_v38_objects(&transaction)?;
    service_control_store::create_v39_objects(&transaction)?;
    service_control_store::create_v40_objects(&transaction)?;
    service_control_store::create_v41_objects(&transaction)?;
    service_control_store::create_v42_objects(&transaction)?;
    runtime_worker_store::create_v43_objects(&transaction)?;
    service_control_store::create_v44_objects(&transaction)?;
    attachment_store::create_v45_objects(&transaction)?;
    universal_conference_store::create_v46_objects(&transaction)?;
    recording_provider_store::create_v47_objects(&transaction)?;
    recording_provider_store::create_v48_objects(&transaction)?;
    group_mls_store::create_v49_objects(&transaction)?;
    group_mls_store::create_v50_objects(&transaction)?;
    conference_join_grant_store::create_v51_objects(&transaction)?;
    first_party_account_store::create_v52_objects(&transaction)?;
    endpoint_mls_offer_store::create_v53_objects(&transaction)?;
    group_mls_store::create_v54_objects(&transaction)?;
    conference_join_grant_store::create_v55_objects(&transaction)?;
    call_permission_grant_store::create_v56_objects(&transaction)?;
    first_party_session_store::create_v57_objects(&transaction)?;
    authorization_revision_store::create_v58_objects(&transaction)?;
    authorization_revision_store::create_v59_objects(&transaction)?;
    bridge_store::create_v60_objects(&transaction)?;
    bridge_store::create_v61_objects(&transaction)?;
    bridge_store::create_v62_objects(&transaction)?;
    personal_bridge_read_store::create_v63_objects(&transaction)?;
    transaction
        .pragma_update(None, "application_id", UCR_SQLITE_APPLICATION_ID)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_VERSION)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    // Verify the FULL current shape, so a fresh database can never be stamped
    // current while missing a newer object.
    verify_schema_v63(connection)
}

fn migrate_v1_to_v2(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_accepted_commands_schema(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .execute_batch(V2_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V2)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v2(connection)
}

fn migrate_v2_to_v3(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v2(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .execute_batch(V3_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V3)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v3(connection)
}

fn migrate_v3_to_v4(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v3(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .execute_batch(V4_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V4)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v4(connection)
}

fn migrate_v4_to_v5(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v4(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    message_store::create_v5_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V5)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    message_store::verify_schema_v5(connection)
}

fn migrate_v5_to_v6(connection: &mut Connection) -> Result<(), DurableStoreError> {
    message_store::verify_schema_v5(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    delivery_store::create_v6_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V6)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    delivery_store::verify_schema_v6(connection)
}

fn migrate_v6_to_v7(connection: &mut Connection) -> Result<(), DurableStoreError> {
    delivery_store::verify_schema_v6(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    sync_store::create_v7_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V7)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    sync_store::verify_schema_v7(connection)
}

fn migrate_v7_to_v8(connection: &mut Connection) -> Result<(), DurableStoreError> {
    sync_store::verify_schema_v7(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    event_journal::create_v8_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V8)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    event_journal::verify_schema_v8(connection)
}

fn migrate_v8_to_v9(connection: &mut Connection) -> Result<(), DurableStoreError> {
    event_journal::verify_schema_v8(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    command_store::create_v9_objects(&transaction)?;
    command_store::backfill_legacy_v8_commands(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V9)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    command_store::verify_schema_v9(connection)
}

fn migrate_v9_to_v10(connection: &mut Connection) -> Result<(), DurableStoreError> {
    command_store::verify_schema_v9(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    message_store::create_v10_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V10)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    message_store::verify_schema_v10(connection)
}

fn migrate_v10_to_v11(connection: &mut Connection) -> Result<(), DurableStoreError> {
    message_store::verify_schema_v10(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    trusted_key_store::create_v11_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V11)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    trusted_key_store::verify_schema_v11(connection)
}

fn migrate_v11_to_v12(connection: &mut Connection) -> Result<(), DurableStoreError> {
    trusted_key_store::verify_schema_v11(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    permission_store::create_v12_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V12)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    permission_store::verify_schema_v12(connection)
}

fn migrate_v12_to_v13(connection: &mut Connection) -> Result<(), DurableStoreError> {
    permission_store::verify_schema_v12(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_credential_store::create_v13_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V13)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    service_credential_store::verify_schema_v13(connection)
}

fn migrate_v13_to_v14(connection: &mut Connection) -> Result<(), DurableStoreError> {
    service_credential_store::verify_schema_v13(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v14_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V14)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::verify_schema_v14(connection)
}

fn migrate_v14_to_v15(connection: &mut Connection) -> Result<(), DurableStoreError> {
    service_control_store::verify_schema_v14(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    device_store::create_v15_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V15)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    device_store::verify_schema_v15(connection)
}

fn migrate_v15_to_v16(connection: &mut Connection) -> Result<(), DurableStoreError> {
    device_store::verify_schema_v15(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    intent_store::create_v16_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V16)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    intent_store::verify_schema_v16(connection)
}

fn migrate_v16_to_v17(connection: &mut Connection) -> Result<(), DurableStoreError> {
    intent_store::verify_schema_v16(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v17_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V17)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::verify_schema_v17(connection)
}

fn migrate_v17_to_v18(connection: &mut Connection) -> Result<(), DurableStoreError> {
    service_control_store::verify_schema_v17(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    identity_binding_store::create_v18_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V18)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    identity_binding_store::verify_schema_v18(connection)
}

fn migrate_v18_to_v19(connection: &mut Connection) -> Result<(), DurableStoreError> {
    identity_binding_store::verify_schema_v18(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    identity_store::create_v19_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V19)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    identity_store::verify_schema_v19(connection)
}

fn migrate_v19_to_v20(connection: &mut Connection) -> Result<(), DurableStoreError> {
    identity_store::verify_schema_v19(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    event_subscription_store::create_v20_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V20)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    event_subscription_store::verify_schema_v20(connection)
}

fn migrate_v20_to_v21(connection: &mut Connection) -> Result<(), DurableStoreError> {
    event_subscription_store::verify_schema_v20(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    group_store::create_v21_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V21)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    group_store::verify_schema_v21(connection)
}

fn migrate_v21_to_v22(connection: &mut Connection) -> Result<(), DurableStoreError> {
    group_store::verify_schema_v21(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    call_store::create_v22_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V22)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    call_store::verify_schema_v22(connection)
}

fn migrate_v22_to_v23(connection: &mut Connection) -> Result<(), DurableStoreError> {
    call_store::verify_schema_v22(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    offline_group_store::create_v23_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V23)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    offline_group_store::verify_schema_v23(connection)
}

fn migrate_v23_to_v24(connection: &mut Connection) -> Result<(), DurableStoreError> {
    offline_group_store::verify_schema_v23(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    store_forward_store::create_v24_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V24)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    store_forward_store::verify_schema_v24(connection)
}

fn migrate_v24_to_v25(connection: &mut Connection) -> Result<(), DurableStoreError> {
    store_forward_store::verify_schema_v24(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    mesh_store::create_v25_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V25)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    mesh_store::verify_schema_v25(connection)
}

fn migrate_v25_to_v26(connection: &mut Connection) -> Result<(), DurableStoreError> {
    mesh_store::verify_schema_v25(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    principal_identity_binding_store::create_v26_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V26)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    principal_identity_binding_store::verify_schema_v26(connection)
}

fn migrate_v26_to_v27(connection: &mut Connection) -> Result<(), DurableStoreError> {
    principal_identity_binding_store::verify_schema_v26(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    bridge_store::create_v27_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V27)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    bridge_store::verify_schema_v27(connection)
}

fn migrate_v27_to_v28(connection: &mut Connection) -> Result<(), DurableStoreError> {
    bridge_store::verify_schema_v27(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    group_store::create_v28_objects(&transaction)?;
    offline_group_store::create_v28_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V28)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    offline_group_store::verify_schema_v28(connection)
}

fn migrate_v28_to_v29(connection: &mut Connection) -> Result<(), DurableStoreError> {
    offline_group_store::verify_schema_v28(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    federation_store::create_v29_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V29)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    federation_store::verify_schema_v29(connection)
}

fn migrate_v29_to_v30(connection: &mut Connection) -> Result<(), DurableStoreError> {
    federation_store::verify_schema_v29(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    personal_node_store::create_v30_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V30)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    personal_node_store::verify_schema_v30(connection)
}

fn migrate_v30_to_v31(connection: &mut Connection) -> Result<(), DurableStoreError> {
    personal_node_store::verify_schema_v30(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    organization_store::create_v31_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V31)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    organization_store::verify_schema_v31(connection)
}

fn migrate_v31_to_v32(connection: &mut Connection) -> Result<(), DurableStoreError> {
    organization_store::verify_schema_v31(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    universal_conference_store::create_v32_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V32)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    universal_conference_store::verify_schema_v32(connection)
}

fn migrate_v32_to_v33(connection: &mut Connection) -> Result<(), DurableStoreError> {
    universal_conference_store::verify_schema_v32(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    recording_store::create_v33_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V33)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    recording_store::verify_schema_v33(connection)
}

fn migrate_v33_to_v34(connection: &mut Connection) -> Result<(), DurableStoreError> {
    recording_store::verify_schema_v33(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    conference_join_grant_store::create_v34_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V34)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    conference_join_grant_store::verify_schema_v34(connection)
}

fn migrate_v34_to_v35(connection: &mut Connection) -> Result<(), DurableStoreError> {
    conference_join_grant_store::verify_schema_v34(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    universal_conference_store::create_v35_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V35)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v35(connection)
}

fn verify_schema_v2(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_accepted_commands_schema(connection)?;
    verify_table_columns(
        connection,
        "events",
        &[
            ("journal_seq", "INTEGER", 0, 1),
            ("tenant_id", "TEXT", 1, 0),
            ("namespace_present", "INTEGER", 1, 0),
            ("namespace_id", "TEXT", 1, 0),
            ("event_id", "TEXT", 1, 0),
            ("event_type", "TEXT", 1, 0),
            ("payload", "BLOB", 1, 0),
            ("actor_id", "TEXT", 1, 0),
            ("actor_kind", "TEXT", 1, 0),
            ("on_behalf_of", "TEXT", 0, 0),
            ("source_device_id", "TEXT", 1, 0),
            ("source_identity_id", "TEXT", 1, 0),
            ("wall_time_unix_ms", "INTEGER", 1, 0),
            ("logical_order", "BLOB", 1, 0),
            ("correlation_id", "TEXT", 1, 0),
            ("causation_id", "TEXT", 0, 0),
            ("idempotency_key", "TEXT", 0, 0),
            ("schema_major", "INTEGER", 1, 0),
            ("schema_minor", "INTEGER", 1, 0),
            ("integrity_metadata", "BLOB", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "command_terminal_events",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("command_id", "TEXT", 1, 4),
            ("terminal_event_id", "TEXT", 1, 0),
        ],
    )?;
    let index_exists: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = ?1)",
            ["accepted_commands_scope_command_id"],
            |row| row.get(0),
        )
        .map_err(|error| map_sqlite_error(&error))?;
    if !index_exists {
        return Err(DurableStoreError::Corrupt);
    }
    let mut foreign_key_check = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| map_sqlite_error(&error))?;
    let mut violations = foreign_key_check
        .query([])
        .map_err(|error| map_sqlite_error(&error))?;
    if violations
        .next()
        .map_err(|error| map_sqlite_error(&error))?
        .is_some()
    {
        return Err(DurableStoreError::Corrupt);
    }
    Ok(())
}

fn verify_schema_v3(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v2(connection)?;
    verify_table_columns(
        connection,
        "handshake_replay",
        &[
            ("peer_verifying_key", "BLOB", 1, 1),
            ("transcript_binding", "BLOB", 1, 2),
        ],
    )
}

fn verify_schema_v4(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_schema_v3(connection)?;
    verify_table_columns(
        connection,
        "recovery_plans",
        &[
            ("plan_id", "TEXT", 1, 1),
            ("tenant_id", "TEXT", 1, 0),
            ("namespace_present", "INTEGER", 1, 0),
            ("namespace_id", "TEXT", 1, 0),
            ("identity_id", "TEXT", 1, 0),
            ("historical_access", "TEXT", 1, 0),
            ("trust_model", "TEXT", 1, 0),
            ("recovered_device_state", "TEXT", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "recovery_authorities",
        &[
            ("plan_id", "TEXT", 1, 1),
            ("method", "TEXT", 1, 2),
            ("authority_id", "TEXT", 1, 3),
        ],
    )?;
    verify_table_columns(
        connection,
        "active_recovery_plans",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("identity_id", "TEXT", 1, 4),
            ("plan_id", "TEXT", 1, 0),
        ],
    )?;
    let mut foreign_key_check = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| map_sqlite_error(&error))?;
    if foreign_key_check
        .query([])
        .map_err(|error| map_sqlite_error(&error))?
        .next()
        .map_err(|error| map_sqlite_error(&error))?
        .is_some()
    {
        return Err(DurableStoreError::Corrupt);
    }
    Ok(())
}

fn verify_accepted_commands_schema(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_table_columns(
        connection,
        "accepted_commands",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("idempotency_key", "TEXT", 1, 4),
            ("command_id", "TEXT", 1, 0),
            ("command_type", "TEXT", 1, 0),
            ("payload", "BLOB", 1, 0),
        ],
    )
}

fn migrate_v35_to_v36(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v35(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    event_subscription_store::create_v36_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V36)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v36(connection)
}

fn migrate_v36_to_v37(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v36(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v37_objects(&transaction)?;
    service_control_store::backfill_v37_rate_limits(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V37)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v37(connection)
}

fn migrate_v37_to_v38(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v37(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v38_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V38)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v38(connection)
}

fn migrate_v38_to_v39(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v38(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v39_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V39)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v39(connection)
}

fn migrate_v39_to_v40(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v39(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v40_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V40)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v40(connection)
}

fn migrate_v40_to_v41(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v40(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v41_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V41)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v41(connection)
}

fn migrate_v41_to_v42(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v41(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v42_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V42)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v42(connection)
}

fn migrate_v42_to_v43(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v42(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    runtime_worker_store::create_v43_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V43)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v43(connection)
}

fn migrate_v43_to_v44(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v43(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    service_control_store::create_v44_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V44)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v44(connection)
}

fn migrate_v44_to_v45(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v44(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    attachment_store::create_v45_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V45)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v45(connection)
}

fn migrate_v45_to_v46(connection: &mut Connection) -> Result<(), DurableStoreError> {
    verify_schema_v45(connection)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| map_sqlite_error(&error))?;
    universal_conference_store::create_v46_objects(&transaction)?;
    transaction
        .pragma_update(None, "user_version", SQLITE_SCHEMA_V46)
        .map_err(|error| map_sqlite_error(&error))?;
    transaction
        .commit()
        .map_err(|error| map_sqlite_error(&error))?;
    verify_schema_v46(connection)
}

fn verify_table_columns(
    connection: &Connection,
    table: &str,
    expected: &[(&str, &str, i64, i64)],
) -> Result<(), DurableStoreError> {
    let sql = format!("PRAGMA table_info('{table}')");
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| map_sqlite_error(&error))?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(|error| map_sqlite_error(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| map_sqlite_error(&error))?;
    if actual.len() != expected.len()
        || actual.iter().zip(expected).any(|(actual, expected)| {
            actual.0 != expected.0
                || actual.1 != expected.1
                || actual.2 != expected.2
                || actual.3 != expected.3
        })
    {
        return Err(DurableStoreError::Corrupt);
    }
    Ok(())
}

fn count_user_tables(connection: &Connection) -> Result<u32, DurableStoreError> {
    connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| map_sqlite_error(&error))
}

fn read_application_id(connection: &Connection) -> Result<u32, DurableStoreError> {
    connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(|error| map_sqlite_error(&error))
}

fn read_schema_version(connection: &Connection) -> Result<u32, DurableStoreError> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| map_sqlite_error(&error))
}

const fn map_command_error(error: CommandError) -> DurableStoreError {
    match error {
        CommandError::IdempotencyConflict => DurableStoreError::Conflict,
        CommandError::InvalidCommandType
        | CommandError::MissingIdempotencyKey
        | CommandError::EmptyIdempotencyKey
        | CommandError::IdempotencyKeyTooLong
        | CommandError::PayloadTooLarge
        | CommandError::InvalidSchemaVersion
        | CommandError::InvalidExtension
        | CommandError::DuplicateExtension
        | CommandError::TooManyExtensions
        | CommandError::ExtensionPayloadTooLarge => DurableStoreError::InvalidRecord,
    }
}

fn map_schema_change_error(error: &SqliteError) -> DurableStoreError {
    match error {
        SqliteError::SqliteFailure(details, _)
            if details.code == ErrorCode::ConstraintViolation =>
        {
            DurableStoreError::Corrupt
        }
        _ => map_sqlite_error(error),
    }
}

const fn map_sqlite_error(error: &SqliteError) -> DurableStoreError {
    match error {
        SqliteError::SqliteFailure(details, _) => match details.code {
            ErrorCode::DiskFull => DurableStoreError::Full,
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => DurableStoreError::Corrupt,
            ErrorCode::ReadOnly
            | ErrorCode::PermissionDenied
            | ErrorCode::AuthorizationForStatementDenied => DurableStoreError::PermissionDenied,
            ErrorCode::DatabaseBusy
            | ErrorCode::DatabaseLocked
            | ErrorCode::SystemIoFailure
            | ErrorCode::CannotOpen => DurableStoreError::Unavailable,
            _ => DurableStoreError::Internal,
        },
        SqliteError::QueryReturnedNoRows => DurableStoreError::Corrupt,
        _ => DurableStoreError::Internal,
    }
}

#[cfg(unix)]
fn prepare_new_store_file(path: &Path) -> Result<(), DurableStoreError> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(map_io_error(&error)),
    }
}

#[cfg(not(unix))]
fn prepare_new_store_file(_path: &Path) -> Result<(), DurableStoreError> {
    Ok(())
}

#[cfg(unix)]
fn harden_store_permissions(path: &Path) -> Result<(), DurableStoreError> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let mut permissions = fs::metadata(path)
        .map_err(|error| map_io_error(&error))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).map_err(|error| map_io_error(&error))
}

#[cfg(not(unix))]
fn harden_store_permissions(_path: &Path) -> Result<(), DurableStoreError> {
    Ok(())
}

fn map_io_error(error: &std::io::Error) -> DurableStoreError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        DurableStoreError::PermissionDenied
    } else {
        DurableStoreError::Unavailable
    }
}

#[cfg(test)]
fn test_restore_v49_mls_transition_shape(connection: &Connection) -> Result<(), rusqlite::Error> {
    connection.execute_batch(
        "PRAGMA foreign_keys=OFF;

         DROP TRIGGER IF EXISTS event_id_owner_group_mls_transitions;
         DROP TRIGGER IF EXISTS event_id_owner_events;
         DROP TRIGGER IF EXISTS event_id_owner_group_changes;
         DROP TRIGGER IF EXISTS event_id_owner_call_signals;

         CREATE TABLE group_mls_transition_admissions_v49_backup AS
         SELECT tenant_id, namespace_present, namespace_id, event_id, device_id
         FROM group_mls_transition_admissions;

         CREATE TABLE group_mls_transitions_v49 (
             tenant_id TEXT NOT NULL,
             namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
             namespace_id TEXT NOT NULL,
             event_id TEXT NOT NULL,
             group_id TEXT NOT NULL,
             actor_device_id TEXT NOT NULL,
             request_fingerprint BLOB NOT NULL CHECK(length(request_fingerprint)=32),
             commit_bytes BLOB NOT NULL CHECK(length(commit_bytes) BETWEEN 1 AND 2097152),
             welcome_bytes BLOB CHECK(welcome_bytes IS NULL OR length(welcome_bytes) BETWEEN 1 AND 2097152),
             crypto_epoch BLOB NOT NULL CHECK(length(crypto_epoch)=8),
             crypto_state_ref TEXT NOT NULL,
             PRIMARY KEY(tenant_id, namespace_present, namespace_id, event_id),
             FOREIGN KEY(tenant_id, namespace_present, namespace_id, event_id)
               REFERENCES group_changes(tenant_id, namespace_present, namespace_id, event_id)
               ON DELETE CASCADE,
             CHECK((namespace_present = 0 AND namespace_id = '') OR
                   (namespace_present = 1 AND namespace_id <> ''))
         ) WITHOUT ROWID;

         INSERT INTO group_mls_transitions_v49 (
             tenant_id, namespace_present, namespace_id, event_id, group_id,
             actor_device_id, request_fingerprint, commit_bytes, welcome_bytes,
             crypto_epoch, crypto_state_ref
         )
         SELECT tenant_id, namespace_present, namespace_id, event_id, group_id,
                actor_device_id, request_fingerprint, commit_bytes, welcome_bytes,
                crypto_epoch, crypto_state_ref
         FROM group_mls_transitions;

         DROP INDEX IF EXISTS group_mls_transition_admissions_device;
         DROP TABLE group_mls_transition_admissions;
         DROP TABLE group_mls_transitions;
         ALTER TABLE group_mls_transitions_v49 RENAME TO group_mls_transitions;

         CREATE TABLE group_mls_transition_admissions (
             tenant_id TEXT NOT NULL,
             namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
             namespace_id TEXT NOT NULL,
             event_id TEXT NOT NULL,
             device_id TEXT NOT NULL,
             PRIMARY KEY(tenant_id, namespace_present, namespace_id, event_id, device_id),
             FOREIGN KEY(tenant_id, namespace_present, namespace_id, event_id)
               REFERENCES group_mls_transitions(tenant_id, namespace_present, namespace_id, event_id)
               ON DELETE CASCADE,
             CHECK((namespace_present = 0 AND namespace_id = '') OR
                   (namespace_present = 1 AND namespace_id <> ''))
         ) WITHOUT ROWID;

         INSERT INTO group_mls_transition_admissions (
             tenant_id, namespace_present, namespace_id, event_id, device_id
         )
         SELECT tenant_id, namespace_present, namespace_id, event_id, device_id
         FROM group_mls_transition_admissions_v49_backup;

         DROP TABLE group_mls_transition_admissions_v49_backup;

         CREATE INDEX group_mls_transition_admissions_device
         ON group_mls_transition_admissions(
             tenant_id, namespace_present, namespace_id, device_id, event_id
         );

         CREATE TRIGGER event_id_owner_events BEFORE INSERT ON events
         WHEN EXISTS(SELECT 1 FROM group_changes WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
           OR EXISTS(SELECT 1 FROM call_signals WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
         BEGIN SELECT RAISE(ABORT, 'ucr event id already reserved'); END;

         CREATE TRIGGER event_id_owner_group_changes BEFORE INSERT ON group_changes
         WHEN EXISTS(SELECT 1 FROM events WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
           OR EXISTS(SELECT 1 FROM call_signals WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
         BEGIN SELECT RAISE(ABORT, 'ucr event id already reserved'); END;

         CREATE TRIGGER event_id_owner_call_signals BEFORE INSERT ON call_signals
         WHEN EXISTS(SELECT 1 FROM events WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
           OR EXISTS(SELECT 1 FROM group_changes WHERE tenant_id=NEW.tenant_id AND namespace_present=NEW.namespace_present AND namespace_id=NEW.namespace_id AND event_id=NEW.event_id)
         BEGIN SELECT RAISE(ABORT, 'ucr event id already reserved'); END;

         PRAGMA foreign_keys=ON;",
    )
}

#[cfg(test)]
fn test_remove_v60_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    connection.execute_batch(
        "DROP TABLE IF EXISTS personal_bridge_dialog_reads; DROP TABLE IF EXISTS bridge_external_contacts; DROP TABLE IF EXISTS bridge_account_sessions; DROP TABLE IF EXISTS bridge_registration_accounts; DROP TABLE IF EXISTS bridge_ingress_halts; DROP TABLE IF EXISTS bridge_inbound_seen_v61;",
    )
}

#[cfg(test)]
fn test_remove_v59_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v60_objects(connection)?;
    connection.execute_batch("DROP TABLE IF EXISTS bridge_inbound_seen; DROP TABLE IF EXISTS bridge_ingress_checkpoints;")?;
    connection.execute_batch(&authorization_revision_store::test_drop_v59_sql())
}

#[cfg(test)]
fn test_remove_v58_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v59_objects(connection)?;
    connection.execute_batch(&authorization_revision_store::test_drop_sql())
}

#[cfg(test)]
fn test_remove_v57_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v58_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS first_party_sessions;
         DROP TABLE IF EXISTS first_party_signup_admissions;",
    )
}

#[cfg(test)]
fn test_remove_v56_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v57_objects(connection)?;
    connection.execute_batch(
        "DROP TRIGGER IF EXISTS call_permission_grants_revoke_on_terminate;
         DROP TRIGGER IF EXISTS call_permission_grants_revoke_on_leave;
         DROP TABLE IF EXISTS call_permission_grants;",
    )
}

#[cfg(test)]
fn test_remove_v53_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v56_objects(connection)?;
    connection.execute_batch("DROP TABLE IF EXISTS endpoint_mls_key_package_offers;")
}

#[cfg(test)]
fn test_remove_v52_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v53_objects(connection)?;
    // Synthetic historical databases start from a fresh current schema.
    // Remove the recovery credential table before stamping them as v51 or
    // older. Production migrations must NEVER silently ignore this table.
    connection.execute_batch("DROP TABLE IF EXISTS first_party_recovery_credentials;")
}

#[cfg(test)]
fn test_remove_v49_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v52_objects(connection)?;
    // A historical-schema fixture must first remove every newer schema
    // object. Otherwise v50->v51 tries to recreate an index left over from
    // the fresh v51 database and fails with an unrelated migration error.
    connection.execute_batch(
        "DROP INDEX IF EXISTS conference_join_grants_expiry;
         DROP INDEX IF EXISTS conference_join_grants_pending_redaction;
         ALTER TABLE conference_join_grants DROP COLUMN metadata_redacted;",
    )?;
    test_restore_v49_mls_transition_shape(connection)?;
    connection.execute_batch(
        "DROP INDEX IF EXISTS group_mls_transition_admissions_device;
         DROP TABLE IF EXISTS group_mls_transition_admissions;",
    )
}

#[cfg(test)]
fn test_remove_v48_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v49_objects(connection)?;
    let provider_table_exists: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_schema
            WHERE type='table' AND name='recording_provider_operations'
        )",
        [],
        |row| row.get(0),
    )?;
    if !provider_table_exists {
        return Ok(());
    }

    let mut statement = connection.prepare("PRAGMA table_info(recording_provider_operations)")?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
    let mut has_ready_marker = false;
    for column in columns {
        if column? == "ready_event_emitted" {
            has_ready_marker = true;
            break;
        }
    }
    drop(statement);

    if has_ready_marker {
        connection.execute_batch(
            "DROP INDEX IF EXISTS recording_provider_ready_recovery;
             ALTER TABLE recording_provider_operations DROP COLUMN ready_event_emitted;",
        )?;
    } else {
        connection.execute_batch("DROP INDEX IF EXISTS recording_provider_ready_recovery;")?;
    }
    Ok(())
}

#[cfg(test)]
fn test_remove_v47_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v48_objects(connection)?;
    connection.execute_batch(
        "DROP INDEX IF EXISTS recording_provider_operations_due;
         DROP TABLE IF EXISTS recording_provider_operations;",
    )
}

#[cfg(test)]
fn test_remove_v46_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v47_objects(connection)?;
    connection.execute_batch("DROP TABLE IF EXISTS universal_conference_metadata;")
}

#[cfg(test)]
fn test_remove_v45_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v46_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS attachment_chunks;
         DROP TABLE IF EXISTS attachments;",
    )
}

#[cfg(test)]
fn test_remove_v44_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v45_objects(connection)?;
    connection.execute_batch(
        "DROP TRIGGER IF EXISTS service_audit_authentication_no_update;
         DROP TRIGGER IF EXISTS service_audit_authentication_no_delete;
         DROP TABLE IF EXISTS service_audit_authentication;",
    )
}

#[cfg(test)]
fn test_remove_v38_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v44_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS runtime_worker_leases;
         DROP TABLE IF EXISTS service_recording_usage;
         DROP TABLE IF EXISTS service_resource_quota_policies;",
    )
}

#[cfg(test)]
fn test_remove_v37_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v38_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS service_rate_limit_usage;
         DROP TABLE IF EXISTS service_rate_limit_policies;",
    )
}

#[cfg(test)]
fn test_remove_v36_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v37_objects(connection)?;
    connection.execute_batch("DROP TABLE IF EXISTS event_subscription_owners;")
}

#[cfg(test)]
fn test_remove_v35_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v36_objects(connection)?;
    connection.execute_batch(
        "ALTER TABLE universal_conference_participants
         DROP COLUMN screen_share_allowed;",
    )
}

#[cfg(test)]
fn test_remove_v34_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v35_objects(connection)?;
    connection.execute_batch(
        "DROP INDEX IF EXISTS conference_join_grants_conference;
         DROP TABLE IF EXISTS conference_join_grants;",
    )
}

#[cfg(test)]
fn test_remove_v33_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v34_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS recording_consents;
         DROP TABLE IF EXISTS recordings;",
    )
}

#[cfg(test)]
fn test_remove_v32_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v33_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS universal_conference_participants;
         DROP TABLE IF EXISTS universal_conferences;",
    )
}

#[cfg(test)]
fn test_remove_v31_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v32_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS organization_managed_devices;
         DROP TABLE IF EXISTS organization_managed_identities;
         DROP TABLE IF EXISTS organization_mode_profiles;",
    )
}

#[cfg(test)]
fn test_remove_v30_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v31_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS personal_node_objects;
         DROP TABLE IF EXISTS personal_node_profiles;",
    )
}

#[cfg(test)]
fn test_remove_v29_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v30_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS federation_peer_capabilities;
         DROP TABLE IF EXISTS federation_peers;",
    )
}

#[cfg(test)]
fn test_remove_v28_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v29_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS offline_group_bridge_changes;
         DROP TABLE IF EXISTS offline_group_change_sequence;
         DROP INDEX IF EXISTS group_bridge_mappings_external_endpoint;",
    )
}

#[cfg(test)]
fn test_remove_v27_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v28_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS bridge_actions;
         DROP TABLE IF EXISTS bridge_registration_extensions;
         DROP TABLE IF EXISTS bridge_registration_permissions;
         DROP TABLE IF EXISTS bridge_registration_capabilities;
         DROP TABLE IF EXISTS bridge_registrations;",
    )
}

#[cfg(test)]
fn test_remove_v26_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v27_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS group_mls_transitions;
         DROP TABLE IF EXISTS principal_identity_bindings;
         DROP TABLE IF EXISTS openmls_epoch_keys_pairs;
         DROP TABLE IF EXISTS openmls_group_data;
         DROP TABLE IF EXISTS openmls_group_data_new;
         DROP TABLE IF EXISTS openmls_key_packages;
         DROP TABLE IF EXISTS openmls_own_leaf_nodes;
         DROP TABLE IF EXISTS openmls_proposals;
         DROP TABLE IF EXISTS openmls_psks;
         DROP TABLE IF EXISTS openmls_signature_keys;
         DROP TABLE IF EXISTS openmls_encryption_keys;
         DROP TABLE IF EXISTS vc_emulation_group_secrets;
         DROP TABLE IF EXISTS vc_emulation_bindings;
         DROP TABLE IF EXISTS registered_vc_emulation_epochs;
         DROP TABLE IF EXISTS vc_operation_trees;
         DROP TABLE IF EXISTS vc_retained_key_package_material;
         DROP TABLE IF EXISTS openmls_sqlite_storage_migrations;",
    )
}

#[cfg(test)]
fn test_remove_v20_objects(connection: &Connection) -> Result<(), rusqlite::Error> {
    test_remove_v26_objects(connection)?;
    connection.execute_batch(
        "DROP TABLE IF EXISTS mesh_group_message_hops;
         DROP TABLE IF EXISTS store_forward_jobs;
         DROP TABLE IF EXISTS store_forward_tombstones;
         DROP TABLE IF EXISTS offline_group_messages;
         DROP TABLE IF EXISTS offline_group_changes;
         DROP TRIGGER IF EXISTS event_id_owner_events;
         DROP TRIGGER IF EXISTS event_id_owner_group_changes;
         DROP TRIGGER IF EXISTS event_id_owner_call_signals;
         DROP TABLE IF EXISTS call_signals;
         DROP TABLE IF EXISTS call_participants;
         DROP TABLE IF EXISTS calls;
         DROP TABLE IF EXISTS group_changes;
         DROP TABLE IF EXISTS group_bridge_mappings;
         DROP TABLE IF EXISTS group_memberships;
         DROP TABLE IF EXISTS groups;
         DROP TABLE IF EXISTS event_dead_letters;
         DROP TABLE IF EXISTS event_subscription_active_batches;
         DROP TABLE IF EXISTS event_subscription_filters;
         DROP TABLE IF EXISTS event_subscriptions;",
    )
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        process::Command,
        sync::{
            Arc, Barrier,
            atomic::{AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use ucr_core::{
        CommandAcceptanceStore, CommandOutcomeStore, CommunicationIntentStore, ConversationStore,
        DurableStoreError, EventAppendStatus, EventJournalStore, ExternalIdentityBindingLookup,
        ExternalIdentityBindingStore, IdentityStore, IntegrationCommandIngress, IntegrationIngress,
        MessageStore, PermissionGrantStore, ServiceAuditStore, ServiceCredentialStore,
        ServiceQuotaStore, StorageHealth, StorageProvider, SystemServiceQuotaClock,
        issue_service_credential,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, CommandEnvelope, CommandId, CommunicationIntent,
        ConversationId, ConversationKind, ConversationRecord, ConversationRef, CorrelationContext,
        DeliveryPolicy, DeliveryState, DeviceId, DeviceRef, EventEnvelope, EventId,
        ExternalIdentityBinding, IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord,
        IntegrationId, IntentConstraints, IntentId, MessageEnvelope, MessageId, NamespaceId,
        OpaqueId, OriginRef, PermissionGrant, PermissionScope, PrincipalId, PrincipalKind,
        PrincipalRef, ProtocolExtension, ProtocolVersion, ScopedPrincipal,
        ServiceAuditOperationRef, ServiceAuditOutcome, ServiceQuotaPolicy, TenantId, TenantScope,
    };
    use ucr_protocol::{
        COMMAND_ACCEPT_PERMISSION, COMMUNICATION_INTENT_READ_PERMISSION,
        COMMUNICATION_INTENT_WRITE_PERMISSION, CONVERSATION_READ_PERMISSION,
        CONVERSATION_WRITE_PERMISSION, CommandReceiptStatus, DEFAULT_MAX_PAYLOAD_LEN,
        EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION, MAX_PROTOCOL_EXTENSIONS,
        MESSAGE_READ_PERMISSION, MESSAGE_WRITE_PERMISSION, SERVICE_AUDIT_COMMAND_OPERATION_KIND,
        SERVICE_AUDIT_COMMUNICATION_INTENT_CREATE_OPERATION_KIND,
        SERVICE_AUDIT_COMMUNICATION_INTENT_READ_OPERATION_KIND,
        SERVICE_AUDIT_CONVERSATION_CREATE_OPERATION_KIND,
        SERVICE_AUDIT_CONVERSATION_READ_OPERATION_KIND,
        SERVICE_AUDIT_EXTERNAL_IDENTITY_LINK_OPERATION_KIND,
        SERVICE_AUDIT_EXTERNAL_IDENTITY_READ_OPERATION_KIND,
        SERVICE_AUDIT_IDENTITY_READ_OPERATION_KIND, SERVICE_AUDIT_MESSAGE_READ_OPERATION_KIND,
        SERVICE_AUDIT_MESSAGE_SEND_OPERATION_KIND, canonical_communication_intent,
    };

    use super::{
        SQLITE_SCHEMA_V45, SQLITE_SCHEMA_V46, SQLITE_SCHEMA_V51, SQLITE_SCHEMA_VERSION,
        SqliteLocalStore, UCR_SQLITE_APPLICATION_ID, first_party_account_store,
        test_remove_v52_objects,
    };

    static TEST_DB_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }
    struct TestDbPath(PathBuf);

    impl TestDbPath {
        fn new() -> Self {
            let sequence = TEST_DB_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ucr-storage-{}-{sequence}.sqlite3",
                std::process::id()
            ));
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDbPath {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
            let _ = fs::remove_file(format!("{}-wal", self.0.display()));
            let _ = fs::remove_file(format!("{}-shm", self.0.display()));
        }
    }

    fn command(id: &str, key: &str, payload: &[u8], namespace: Option<&str>) -> CommandEnvelope {
        CommandEnvelope {
            command_id: CommandId::from_opaque(opaque(id)),
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(opaque("tenant-a")),
                namespace_id: namespace.map(|value| NamespaceId::from_opaque(opaque(value))),
            },
            command_type: "ucr.message.send".to_owned(),
            payload: payload.to_vec(),
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-a"),
                causation_id: None,
                idempotency_key: Some(key.to_owned()),
            },
            schema_version: ProtocolVersion::new(1, 0),
            extensions: Vec::new(),
        }
    }

    fn public_message(
        scope: &TenantScope,
        conversation: &ConversationRecord,
        origin_principal_id: &PrincipalId,
        id: &str,
        content: &[u8],
    ) -> MessageEnvelope {
        MessageEnvelope {
            message_id: MessageId::from_opaque(opaque(id)),
            scope: scope.clone(),
            conversation: conversation.conversation.clone(),
            author: ActorRef {
                actor_id: ActorId::from_opaque(opaque("actor-message-api")),
                kind: ActorKind::Person,
                on_behalf_of: None,
            },
            author_device: DeviceRef {
                device_id: DeviceId::from_opaque(opaque("device-message-api")),
                identity_id: IdentityId::from_opaque(opaque("identity-message-api")),
            },
            created_at_unix_ms: 1_788_640_000_000,
            logical_order: 1,
            content: content.to_vec(),
            attachment_ids: Vec::new(),
            reply_to: None,
            relations: Vec::new(),
            crypto_metadata: None,
            delivery_policy: DeliveryPolicy::Durable,
            delivery_state: DeliveryState::Created,
            origin: OriginRef {
                principal_id: Some(origin_principal_id.clone()),
                endpoint_id: None,
                integration_id: None,
            },
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-message-api"),
                causation_id: None,
                idempotency_key: Some(format!("message-api-key-{id}")),
            },
            extensions: Vec::new(),
            external_mappings: Vec::new(),
            signature: None,
        }
    }

    fn public_intent(scope: &TenantScope, id: &str, payload: &[u8]) -> CommunicationIntent {
        CommunicationIntent {
            intent_id: IntentId::from_opaque(opaque(id)),
            scope: scope.clone(),
            target_identity_id: IdentityId::from_opaque(opaque("identity-intent-api-target")),
            payload: payload.to_vec(),
            constraints: IntentConstraints {
                allowed_transport_capabilities: vec![
                    "ucr.transport.wifi".to_owned(),
                    "ucr.transport.direct".to_owned(),
                ],
                forbidden_transport_capabilities: vec!["ucr.transport.bridge".to_owned()],
                privacy_profile: Some("vendor.example.private".to_owned()),
                region_constraint: Some("region-eu".to_owned()),
                max_cost_microunits: Some(u64::MAX),
                priority_class: Some(9),
            },
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-intent-api"),
                causation_id: None,
                idempotency_key: Some(format!("intent-api-key-{id}")),
            },
            extensions: vec![
                ProtocolExtension {
                    name: "vendor.example.z".to_owned(),
                    critical: false,
                    payload: b"z".to_vec(),
                },
                ProtocolExtension {
                    name: "ucr.intent.a".to_owned(),
                    critical: false,
                    payload: b"a".to_vec(),
                },
            ],
        }
    }

    fn service_subject(scope: &TenantScope, id: &str) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(opaque(id)),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn exact_grant(
        subject: &ScopedPrincipal,
        permission: &str,
        scope: &TenantScope,
    ) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(scope.clone()),
        }
    }

    fn assert_single_operation_audit(
        store: &SqliteLocalStore,
        scope: &TenantScope,
        operation: &ServiceAuditOperationRef,
        context: &str,
    ) {
        let rows = store
            .service_audit_records_for_operation(scope, operation, 4)
            .unwrap_or_else(|error| panic!("{context}: {error:?}"));
        assert_eq!(rows.len(), 1, "{context}");
    }

    fn grant_exact_permission(
        store: &SqliteLocalStore,
        subject: &ScopedPrincipal,
        permission: &str,
        scope: &TenantScope,
        context: &str,
    ) {
        store
            .grant_permission(&exact_grant(subject, permission, scope))
            .unwrap_or_else(|error| panic!("{context}: {error:?}"));
    }

    fn seed_conversation_api_fixture(
        store: &SqliteLocalStore,
        subject: &ScopedPrincipal,
        credential: &ucr_model::ServiceCredentialRecord,
        scope: &TenantScope,
        quota: &ServiceQuotaPolicy,
    ) {
        store
            .provision_service_credential(credential)
            .expect("persist credential");
        grant_exact_permission(
            store,
            subject,
            CONVERSATION_WRITE_PERMISSION,
            scope,
            "persist conversation write permission",
        );
        grant_exact_permission(
            store,
            subject,
            CONVERSATION_READ_PERMISSION,
            scope,
            "persist conversation read permission",
        );
        store
            .set_service_quota_policy(quota)
            .expect("persist quota");
    }

    fn seed_message_api_fixture(
        store: &SqliteLocalStore,
        subject: &ScopedPrincipal,
        credential: &ucr_model::ServiceCredentialRecord,
        scope: &TenantScope,
        conversation: &ConversationRecord,
    ) {
        store
            .provision_service_credential(credential)
            .expect("persist message API credential");
        grant_exact_permission(
            store,
            subject,
            MESSAGE_WRITE_PERMISSION,
            scope,
            "persist message write permission",
        );
        grant_exact_permission(
            store,
            subject,
            MESSAGE_READ_PERMISSION,
            scope,
            "persist message read permission",
        );
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 4,
                window_ms: 60_000,
            })
            .expect("persist message API quota");
        store
            .persist_conversation(conversation)
            .expect("persist message API conversation");
    }

    fn seed_intent_api_fixture(
        store: &SqliteLocalStore,
        subject: &ScopedPrincipal,
        credential: &ucr_model::ServiceCredentialRecord,
        scope: &TenantScope,
    ) {
        store
            .provision_service_credential(credential)
            .expect("persist intent API credential");
        grant_exact_permission(
            store,
            subject,
            COMMUNICATION_INTENT_WRITE_PERMISSION,
            scope,
            "persist intent write permission",
        );
        grant_exact_permission(
            store,
            subject,
            COMMUNICATION_INTENT_READ_PERMISSION,
            scope,
            "persist intent read permission",
        );
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 4,
                window_ms: 60_000,
            })
            .expect("persist intent API quota");
    }

    fn seed_identity_read_fixture(
        store: &SqliteLocalStore,
        subject: &ScopedPrincipal,
        credential: &ucr_model::ServiceCredentialRecord,
        identity: &IdentityRecord,
        binding: &ExternalIdentityBinding,
    ) {
        store
            .provision_service_credential(credential)
            .expect("persist credential");
        grant_exact_permission(
            store,
            subject,
            IDENTITY_READ_PERMISSION,
            &subject.scope,
            "persist identity read permission",
        );
        grant_exact_permission(
            store,
            subject,
            EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
            &subject.scope,
            "persist binding read permission",
        );
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 4,
                window_ms: 60_000,
            })
            .expect("persist quota");
        store.persist_identity(identity).expect("persist identity");
        store
            .persist_external_identity_binding(binding)
            .expect("persist binding");
    }

    fn event(id: &str, causation: &str, payload: &[u8]) -> EventEnvelope {
        EventEnvelope {
            event_id: EventId::from_opaque(opaque(id)),
            scope: command("scope-source", "scope-key", b"", Some("namespace-a")).scope,
            event_type: "ucr.command.completed".to_owned(),
            payload: payload.to_vec(),
            actor: ActorRef {
                actor_id: ActorId::from_opaque(opaque("actor-a")),
                kind: ActorKind::System,
                on_behalf_of: None,
            },
            source_device: DeviceRef {
                device_id: DeviceId::from_opaque(opaque("device-a")),
                identity_id: IdentityId::from_opaque(opaque("identity-a")),
            },
            wall_time_unix_ms: 1_788_330_000_000,
            logical_order: 1,
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-a"),
                causation_id: Some(opaque(causation)),
                idempotency_key: None,
            },
            schema_version: ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    fn create_v1_store(path: &std::path::Path) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(path).expect("open v1 fixture");
        connection
            .execute_batch(
                "CREATE TABLE accepted_commands (
                    tenant_id TEXT NOT NULL,
                    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
                    namespace_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    command_type TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    PRIMARY KEY (tenant_id, namespace_present, namespace_id, idempotency_key),
                    CHECK((namespace_present = 0 AND namespace_id = '') OR
                          (namespace_present = 1 AND namespace_id <> ''))
                ) WITHOUT ROWID;",
            )
            .expect("create v1 schema");
        connection
            .pragma_update(None, "application_id", UCR_SQLITE_APPLICATION_ID)
            .expect("set application id");
        connection
            .pragma_update(None, "user_version", 1_u32)
            .expect("set v1 version");
        connection
    }
    #[test]
    fn expired_join_grant_metadata_is_scrubbed_in_sqlite_and_stays_revoked() {
        use ucr_core::ConferenceJoinGrantStore;

        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open real SQLite schema");
        {
            let connection = store.lock_connection().expect("lock");
            // Minimal fixture for the exact grant table, without constructing
            // unrelated conference/group participants. This setting applies
            // only to the isolated test connection.
            connection
                .execute_batch("PRAGMA foreign_keys=OFF;")
                .expect("test fixture");
            for (session_id, expires_at) in [("expired", 200_i64), ("live", 400_i64)] {
                connection
                    .execute(
                        "INSERT INTO conference_join_grants (
                          tenant_id, namespace_present, namespace_id, session_id,
                          conference_id, integration_id, call_id, participant_kind,
                          participant_id, device_id, issued_at_unix_ms,
                          not_before_unix_ms, expires_at_unix_ms, use_policy,
                          revoked, redeemed
                        ) VALUES ('tenant', 0, '', ?1, 'conference', 'integration',
                                  'call', 'person', 'participant', 'device',
                                  100, 100, ?2, 'single_use', 0, 0)",
                        rusqlite::params![session_id, expires_at],
                    )
                    .expect("fixture grant");
            }
        }
        assert_eq!(
            store.prune_expired_conference_join_grants(-1),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(store.prune_expired_conference_join_grants(199), Ok(0));
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(1));
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(0));
        drop(store);
        // Independently inspect actual bytes of the on-disk SQLite database,
        // rather than reading only an in-process cached projection.
        let reopened = rusqlite::Connection::open(db.path()).expect("reopen database");
        let old: i64 = reopened
            .query_row(
                "SELECT COUNT(*) FROM conference_join_grants WHERE session_id='expired'",
                [],
                |row| row.get(0),
            )
            .expect("expired count");
        let live: i64 = reopened
            .query_row(
                "SELECT COUNT(*) FROM conference_join_grants WHERE session_id='live'",
                [],
                |row| row.get(0),
            )
            .expect("active count");
        assert_eq!(old, 1, "expired session ID tombstone must be retained");
        let sanitized: (String, String, String, String, i64, i64) = reopened
            .query_row(
                "SELECT call_id, integration_id, participant_id, device_id,
                        revoked, redeemed
                 FROM conference_join_grants WHERE session_id='expired'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .expect("sanitized durable tombstone");
        assert_eq!(
            sanitized,
            (
                "expired".into(),
                "expired".into(),
                "expired".into(),
                "expired".into(),
                1,
                1,
            ),
            "retained tombstone must not reveal original Call/Device/participant"
        );
        assert_eq!(live, 1, "valid session admission must not be removed");
    }

    #[test]
    fn expired_join_grant_cleanup_is_indexed_bounded_and_drains_backlog() {
        use ucr_core::ConferenceJoinGrantStore;

        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open real SQLite");
        {
            let connection = store.lock_connection().expect("lock");
            connection
                .execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")
                .expect("fixture transaction");
            for sequence in 0..4_100 {
                connection
                    .execute(
                        "INSERT INTO conference_join_grants (
                           tenant_id, namespace_present, namespace_id, session_id,
                           conference_id, integration_id, call_id, participant_kind,
                           participant_id, device_id, issued_at_unix_ms,
                           not_before_unix_ms, expires_at_unix_ms, use_policy,
                           revoked, redeemed
                         ) VALUES ('tenant', 0, '', ?1, 'conference', 'integration',
                                   'call', 'person', 'participant', 'device',
                                   100, 100, 200, 'single_use', 0, 0)",
                        [format!("session-{sequence}")],
                    )
                    .expect("seed expired grant");
            }
            connection.execute_batch("COMMIT;").expect("commit fixture");
            let plan: String = connection
                .query_row(
                    "EXPLAIN QUERY PLAN SELECT session_id
                     FROM conference_join_grants INDEXED BY conference_join_grants_pending_redaction
                     WHERE expires_at_unix_ms <= 200
                       AND metadata_redacted=0
                     LIMIT 4096",
                    [],
                    |row| row.get(3),
                )
                .expect("indexed grant expiry planner");
            assert!(
                plan.contains("conference_join_grants_pending_redaction"),
                "must traverse only outstanding redactions, plan: {plan}"
            );
        }
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(4096));
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(4));
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(0));
        let connection = store.lock_connection().expect("inspect tombstones");
        let retained: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM conference_join_grants
                 WHERE revoked=1 AND redeemed=1 AND integration_id='expired'
                   AND call_id='expired' AND participant_id='expired'
                   AND device_id='expired' AND metadata_redacted=1",
                [],
                |row| row.get(0),
            )
            .expect("retained anti-replay rows");
        assert_eq!(
            retained, 4_100,
            "no session id may be reused after redaction"
        );
    }

    #[test]
    fn sqlite_store_initializes_schema_and_is_healthy() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(store.health(), Ok(StorageHealth::Healthy));
        let connection = store.lock_connection().expect("open");
        let secure_delete: i64 = connection
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .expect("read secure_delete");
        assert_eq!(
            secure_delete, 1,
            "sensitive SQLite row deletion must zero freed pages"
        );
        assert_eq!(
            super::conference_join_grant_store::verify_v51_objects(&connection),
            Ok(())
        );
    }

    #[test]
    fn fresh_v53_endpoint_mls_schema_reopens_without_false_corruption() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create fresh v53 store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
            let connection = store.lock_connection().expect("lock fresh store");
            assert_eq!(
                super::endpoint_mls_offer_store::verify_v53_objects(&connection),
                Ok(())
            );
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen fresh v53 store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
    }

    #[test]
    fn v56_to_v59_first_party_session_and_auth_revision_migration_reopens() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create canonical current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open v56 fixture");
            super::test_remove_v57_objects(&connection).expect("remove post-v56 objects");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V56)
                .expect("stamp v56 fixture");
            assert_eq!(super::verify_schema_v56(&connection), Ok(()));
        }
        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v56 to v59");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
            let connection = migrated.lock_connection().expect("lock migrated store");
            assert_eq!(super::verify_schema_v59(&connection), Ok(()));
            assert_eq!(
                super::first_party_session_store::verify_v57_objects(&connection),
                Ok(())
            );
            assert_eq!(
                super::authorization_revision_store::verify_v59_objects(&connection),
                Ok(())
            );
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen v59 migration");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
    }

    #[test]
    fn v57_to_v59_auth_revision_migration_reopens() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create canonical current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open v57 fixture");
            super::test_remove_v58_objects(&connection).expect("remove v58 objects");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V57)
                .expect("stamp v57 fixture");
            assert_eq!(super::verify_schema_v57(&connection), Ok(()));
        }
        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v57 to v59");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
            let connection = migrated.lock_connection().expect("lock migrated store");
            assert_eq!(super::verify_schema_v59(&connection), Ok(()));
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen v59 migration");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
    }

    #[test]
    fn v58_to_v59_join_grant_revision_migration_reopens() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create canonical current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open v58 fixture");
            super::test_remove_v59_objects(&connection).expect("remove v59 join-grant triggers");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V58)
                .expect("stamp v58 fixture");
            assert_eq!(super::verify_schema_v58(&connection), Ok(()));
        }
        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v58 to v59");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
            let connection = migrated.lock_connection().expect("lock migrated store");
            assert_eq!(super::verify_schema_v59(&connection), Ok(()));
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen v59 migration");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
    }

    #[test]
    fn v52_to_v53_endpoint_mls_schema_migration_is_atomic_and_reopens() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open v52 fixture");
            super::test_remove_v53_objects(&connection).expect("restore v52 table shape");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V52)
                .expect("stamp v52 fixture");
        }
        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v52 to v53");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
            let connection = migrated.lock_connection().expect("lock migrated store");
            assert_eq!(
                super::endpoint_mls_offer_store::verify_v53_objects(&connection),
                Ok(())
            );
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen migrated v53 store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    #[test]
    fn v51_to_v52_recovery_schema_migration_is_exact_and_starts_without_accounts() {
        let db = TestDbPath::new();
        let original = SqliteLocalStore::open(db.path()).expect("create canonical current schema");
        assert_eq!(original.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        drop(original);
        {
            let connection =
                rusqlite::Connection::open(db.path()).expect("open historical fixture");
            test_remove_v52_objects(&connection).expect("restore genuine v51 schema objects");
            connection
                .pragma_update(None, "user_version", SQLITE_SCHEMA_V51)
                .expect("set v51 marker");
        }
        let migrated = SqliteLocalStore::open(db.path()).expect("migrate true v51 to v52");
        assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        let connection = migrated.lock_connection().expect("lock migrated store");
        assert_eq!(
            first_party_account_store::verify_v52_objects(&connection),
            Ok(())
        );
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM first_party_recovery_credentials",
                [],
                |row| row.get(0),
            )
            .expect("check no fabricated recovery authority");
        assert_eq!(count, 0);
    }

    #[test]
    fn v50_to_v51_grant_expiry_index_migration_preserves_existing_store() {
        let db = TestDbPath::new();
        let original = SqliteLocalStore::open(db.path()).expect("initialize");
        assert_eq!(original.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        drop(original);

        // Simulate the immediately preceding canonical schema. A production
        // migration may ONLY add the index; authorization rows are untouched.
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open old schema");
            super::test_remove_v52_objects(&connection).expect("restore v50 fixture tables");
            connection
                .execute_batch(
                    "DROP INDEX conference_join_grants_expiry;
                     DROP INDEX conference_join_grants_pending_redaction;
                     ALTER TABLE conference_join_grants DROP COLUMN metadata_redacted;
                     PRAGMA user_version=50;",
                )
                .expect("restore schema 50 fixture");
        }
        let migrated = SqliteLocalStore::open(db.path()).expect("migrate to v51");
        assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        let connection = migrated.lock_connection().expect("lock migrated schema");
        assert_eq!(
            super::conference_join_grant_store::verify_v51_objects(&connection),
            Ok(())
        );
    }

    #[test]
    fn accepted_command_is_deduplicated_after_restart() {
        let db = TestDbPath::new();
        let first = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            let accepted = store.accept_command(&first).expect("accept command");
            assert_eq!(accepted.status, CommandReceiptStatus::Accepted);
            assert_eq!(accepted.schema_version, ProtocolVersion::new(1, 0));
            assert!(accepted.extensions.is_empty());
        }

        let retry = command("command-b", "retry-a", b"payload", Some("namespace-a"));
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        let duplicate = reopened.accept_command(&retry).expect("deduplicate retry");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(duplicate.original_command_id, Some(first.command_id));
        assert_eq!(duplicate.schema_version, ProtocolVersion::new(1, 0));
        assert!(duplicate.extensions.is_empty());
    }

    #[test]
    fn utf8_opaque_ids_survive_restart_without_normalization() {
        let db = TestDbPath::new();
        let mut composed = command(
            "команда-é",
            "retry-unicode",
            b"payload",
            Some("пространство-é"),
        );
        composed.scope.tenant_id = TenantId::from_opaque(opaque("арендатор-é"));
        composed.correlation.correlation_id = opaque("корреляция-é");
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            assert_eq!(
                store
                    .accept_command(&composed)
                    .expect("accept unicode command")
                    .status,
                CommandReceiptStatus::Accepted
            );
        }
        let retry = {
            let mut value = command(
                "команда-повтор-é",
                "retry-unicode",
                b"payload",
                Some("пространство-é"),
            );
            value.scope.tenant_id = TenantId::from_opaque(opaque("арендатор-é"));
            value.correlation.correlation_id = opaque("другая-корреляция-é");
            value
        };
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen unicode store");
        let duplicate = reopened
            .accept_command(&retry)
            .expect("deduplicate unicode retry");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(
            duplicate.original_command_id,
            Some(composed.command_id.clone())
        );
        assert_eq!(
            duplicate
                .original_command_id
                .expect("original")
                .as_opaque()
                .as_wire_bytes(),
            "команда-é".as_bytes()
        );

        let mut decomposed_scope = command("command-decomposed", "retry-unicode", b"payload", None);
        let decomposed_tenant = format!("арендатор-e{}", '\u{301}');
        decomposed_scope.scope.tenant_id = TenantId::from_opaque(opaque(&decomposed_tenant));
        assert_eq!(
            reopened
                .accept_command(&decomposed_scope)
                .expect("distinct decomposed tenant")
                .status,
            CommandReceiptStatus::Accepted
        );
    }

    #[test]
    fn command_protocol_semantics_survive_restart_and_extension_order_is_canonical() {
        let db = TestDbPath::new();
        let mut first = command(
            "command-ext-a",
            "retry-ext",
            b"payload",
            Some("namespace-a"),
        );
        first.extensions = vec![
            ProtocolExtension {
                name: "vendor.example.z".to_owned(),
                critical: false,
                payload: b"z".to_vec(),
            },
            ProtocolExtension {
                name: "ucr.example.a".to_owned(),
                critical: true,
                payload: b"a".to_vec(),
            },
        ];
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            assert_eq!(
                store.accept_command(&first).expect("accept").status,
                CommandReceiptStatus::Accepted
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        let mut reordered = command(
            "command-ext-b",
            "retry-ext",
            b"payload",
            Some("namespace-a"),
        );
        reordered.extensions = first.extensions.clone();
        reordered.extensions.reverse();
        assert_eq!(
            reopened
                .accept_command(&reordered)
                .expect("deduplicate")
                .status,
            CommandReceiptStatus::Duplicate
        );

        let mut changed_extension = reordered.clone();
        changed_extension.command_id = CommandId::from_opaque(opaque("command-ext-c"));
        changed_extension.extensions[0].payload.push(b'!');
        assert_eq!(
            reopened.accept_command(&changed_extension),
            Err(DurableStoreError::Conflict)
        );

        let mut changed_schema = reordered;
        changed_schema.command_id = CommandId::from_opaque(opaque("command-ext-d"));
        changed_schema.schema_version = ProtocolVersion::new(1, 1);
        assert_eq!(
            reopened.accept_command(&changed_schema),
            Err(DurableStoreError::Conflict)
        );
        drop(reopened);

        let connection = rusqlite::Connection::open(db.path()).expect("inspect command extensions");
        let names: Vec<String> = {
            let mut statement = connection
                .prepare(
                    "SELECT name FROM command_extensions
                     WHERE command_id='command-ext-a' ORDER BY position",
                )
                .expect("prepare");
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .expect("query")
                .collect::<Result<Vec<_>, _>>()
                .expect("rows")
        };
        assert_eq!(names, vec!["ucr.example.a", "vendor.example.z"]);
    }

    #[test]
    fn v8_to_v9_migration_backfills_legacy_command_protocol_semantics() {
        let db = TestDbPath::new();
        let legacy = command(
            "command-pre-v9",
            "retry-pre-v9",
            b"legacy",
            Some("namespace-a"),
        );
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            store
                .accept_command(&legacy)
                .expect("accept legacy command");
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            crate::test_remove_v20_objects(&connection).expect("remove future v20 objects");
            connection
                .execute_batch(
                    "PRAGMA foreign_keys=OFF;
                     DROP TABLE IF EXISTS store_forward_jobs; DROP TABLE IF EXISTS store_forward_tombstones; DROP TABLE identities; DROP TABLE external_identity_bindings; DROP TABLE service_audit_operations; DROP TABLE communication_intent_extensions; DROP TABLE communication_intent_transports; DROP TABLE communication_intents; DROP TABLE devices; DROP TRIGGER service_audit_no_update; DROP TRIGGER service_audit_no_delete; DROP INDEX service_audit_scope_sequence; DROP TABLE service_audit_records; DROP TABLE service_quota_usage; DROP TABLE service_quota_policies; DROP TABLE service_credentials; DROP TABLE permission_grants; DROP TABLE trusted_signing_keys;
                     DROP TABLE message_extensions;
                     DROP TABLE command_extensions;
                     DROP TABLE command_protocol_metadata;
                     DROP TABLE IF EXISTS group_changes; DROP TABLE IF EXISTS group_bridge_mappings; DROP TABLE IF EXISTS group_memberships; DROP TABLE IF EXISTS groups; PRAGMA user_version=8;",
                )
                .expect("simulate exact v8 command shape");
        }

        let migrated = SqliteLocalStore::open(db.path()).expect("migrate v8 to v9");
        assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        let retry = command(
            "command-pre-v9-retry",
            "retry-pre-v9",
            b"legacy",
            Some("namespace-a"),
        );
        assert_eq!(
            migrated
                .accept_command(&retry)
                .expect("legacy duplicate")
                .status,
            CommandReceiptStatus::Duplicate
        );
        let mut changed_schema = retry;
        changed_schema.command_id = CommandId::from_opaque(opaque("command-pre-v9-changed"));
        changed_schema.schema_version = ProtocolVersion::new(1, 1);
        assert_eq!(
            migrated.accept_command(&changed_schema),
            Err(DurableStoreError::Conflict)
        );
        drop(migrated);

        let connection = rusqlite::Connection::open(db.path()).expect("inspect migrated metadata");
        let version: (i64, i64) = connection
            .query_row(
                "SELECT schema_major, schema_minor FROM command_protocol_metadata
                 WHERE command_id='command-pre-v9'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("backfilled version");
        assert_eq!(version, (1, 0));
        let extensions: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM command_extensions WHERE command_id='command-pre-v9'",
                [],
                |row| row.get(0),
            )
            .expect("extension count");
        assert_eq!(extensions, 0);
    }

    #[test]
    fn missing_command_protocol_metadata_is_rejected_on_reopen() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store
                .accept_command(&command(
                    "command-corrupt-protocol",
                    "retry-corrupt-protocol",
                    b"payload",
                    Some("namespace-a"),
                ))
                .expect("accept command");
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            connection
                .execute_batch(
                    "PRAGMA foreign_keys=OFF;
                     DELETE FROM command_protocol_metadata
                     WHERE command_id='command-corrupt-protocol';",
                )
                .expect("remove protocol metadata");
        }
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }

    #[test]
    fn idempotency_conflict_survives_restart() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store
                .accept_command(&command(
                    "command-a",
                    "retry-a",
                    b"payload-a",
                    Some("namespace-a"),
                ))
                .expect("accept command");
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        assert_eq!(
            reopened.accept_command(&command(
                "command-b",
                "retry-a",
                b"payload-b",
                Some("namespace-a"),
            )),
            Err(DurableStoreError::Conflict)
        );
    }
    #[test]
    fn namespace_none_and_named_namespace_are_distinct_keys() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let tenant_root = command("command-a", "same-key", b"root", None);
        let namespace = command("command-b", "same-key", b"namespace", Some("namespace-a"));
        assert_eq!(
            store
                .accept_command(&tenant_root)
                .expect("accept root")
                .status,
            CommandReceiptStatus::Accepted
        );
        assert_eq!(
            store
                .accept_command(&namespace)
                .expect("accept namespace")
                .status,
            CommandReceiptStatus::Accepted
        );
    }

    #[test]
    fn v48_store_migrates_device_bound_mls_admission_index_to_v49_and_reopens_cleanly() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open current store");
            super::test_remove_v49_objects(&connection).expect("remove v49 objects");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V48)
                .expect("mark exact v48");
        }

        let migrated = SqliteLocalStore::open(db.path()).expect("migrate v48 to v49");
        assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        drop(migrated);

        {
            let connection = rusqlite::Connection::open(db.path()).expect("inspect migrated store");
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM sqlite_schema
                        WHERE type='table' AND name='group_mls_transition_admissions'
                    )",
                    [],
                    |row| row.get(0),
                )
                .expect("admission table existence");
            assert!(exists);
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen migrated v49 store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    #[test]
    fn v47_store_migrates_ready_marker_to_v48_and_reopens_cleanly() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open current store");
            super::test_remove_v49_objects(&connection).expect("remove v49 objects");
            connection
                .pragma_update(None, "user_version", super::SQLITE_SCHEMA_V47)
                .expect("simulate committed v48 objects before version bump");
        }

        // Restore the exact committed v47 table shape by removing the v48-only marker through a
        // table rebuild, then prove the normal v47 -> v48 migration and reopen path.
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open partial store");
            connection
                .execute_batch(
                    "DROP INDEX IF EXISTS recording_provider_ready_recovery;
                     DROP INDEX IF EXISTS recording_provider_operations_due;
                     ALTER TABLE recording_provider_operations RENAME TO recording_provider_operations_v48;
                     CREATE TABLE recording_provider_operations (
                         tenant_id TEXT NOT NULL,
                         namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0, 1)),
                         namespace_id TEXT NOT NULL,
                         recording_id TEXT NOT NULL,
                         lifecycle_revision BLOB NOT NULL CHECK(length(lifecycle_revision) = 8),
                         operation TEXT NOT NULL CHECK(operation IN ('start','stop','delete')),
                         call_id TEXT NOT NULL,
                         expires_at_unix_ms INTEGER NOT NULL,
                         state TEXT NOT NULL CHECK(state IN ('pending','applied','failed')),
                         attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 4294967295),
                         available_at_unix_ms INTEGER NOT NULL,
                         PRIMARY KEY(
                             tenant_id, namespace_present, namespace_id, recording_id,
                             lifecycle_revision, operation
                         ),
                         FOREIGN KEY(tenant_id, namespace_present, namespace_id, recording_id)
                             REFERENCES recordings(tenant_id, namespace_present, namespace_id, recording_id)
                             ON DELETE CASCADE,
                         CHECK((namespace_present = 0 AND namespace_id = '') OR
                               (namespace_present = 1 AND namespace_id <> ''))
                     ) WITHOUT ROWID;
                     INSERT INTO recording_provider_operations (
                         tenant_id, namespace_present, namespace_id, recording_id,
                         lifecycle_revision, operation, call_id, expires_at_unix_ms,
                         state, attempts, available_at_unix_ms
                     )
                     SELECT tenant_id, namespace_present, namespace_id, recording_id,
                            lifecycle_revision, operation, call_id, expires_at_unix_ms,
                            state, attempts, available_at_unix_ms
                     FROM recording_provider_operations_v48;
                     DROP TABLE recording_provider_operations_v48;
                     CREATE INDEX recording_provider_operations_due
                         ON recording_provider_operations(state, available_at_unix_ms);",
                )
                .expect("rebuild exact v47 provider table");
        }

        let recovered = SqliteLocalStore::open(db.path()).expect("migrate v47 to v48");
        assert_eq!(recovered.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        drop(recovered);

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen recovered store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    #[test]
    fn v46_store_migrates_recording_provider_outbox_to_v47_and_reopens_cleanly() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw v47 store");
            super::test_remove_v49_objects(&connection).expect("remove v49 objects");
            connection
                .execute_batch(
                    "DROP INDEX recording_provider_operations_due;
                     DROP TABLE recording_provider_operations;",
                )
                .expect("remove v47 objects");
            connection
                .pragma_update(None, "user_version", SQLITE_SCHEMA_V46)
                .expect("mark exact v46");
        }

        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v46 to v47");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("inspect migrated store");
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM sqlite_schema
                        WHERE type='table' AND name='recording_provider_operations'
                    )",
                    [],
                    |row| row.get(0),
                )
                .expect("outbox table existence");
            assert!(exists);
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen migrated v47 store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    #[test]
    fn v45_store_migrates_metadata_table_to_v46_and_reopens_cleanly() {
        let db = TestDbPath::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw v46 store");
            crate::test_remove_v46_objects(&connection).expect("remove v46 objects");
            connection
                .pragma_update(None, "user_version", SQLITE_SCHEMA_V45)
                .expect("mark exact v45");
        }

        {
            let migrated = SqliteLocalStore::open(db.path()).expect("migrate v45 to v46");
            assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("inspect migrated store");
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM sqlite_schema
                        WHERE type='table' AND name='universal_conference_metadata'
                    )",
                    [],
                    |row| row.get(0),
                )
                .expect("metadata table existence");
            assert!(exists);
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen migrated v46 store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
    }

    #[test]
    fn v1_store_migrates_and_preserves_command_deduplication() {
        let db = TestDbPath::new();
        let connection = create_v1_store(db.path());
        connection
            .execute(
                "INSERT INTO accepted_commands VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    "tenant-a",
                    1_i64,
                    "namespace-a",
                    "retry-a",
                    "command-a",
                    "ucr.message.send",
                    b"payload".as_slice()
                ],
            )
            .expect("insert v1 acceptance");
        drop(connection);

        let store = SqliteLocalStore::open(db.path()).expect("migrate v1");
        assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        let retry = command("command-b", "retry-a", b"payload", Some("namespace-a"));
        let receipt = store
            .accept_command(&retry)
            .expect("deduplicate migrated command");
        assert_eq!(receipt.status, CommandReceiptStatus::Duplicate);
        assert_eq!(
            receipt.original_command_id,
            Some(CommandId::from_opaque(opaque("command-a")))
        );
    }

    #[test]
    fn v1_duplicate_scoped_command_ids_block_migration_without_version_bump() {
        let db = TestDbPath::new();
        let connection = create_v1_store(db.path());
        for key in ["retry-a", "retry-b"] {
            connection
                .execute(
                    "INSERT INTO accepted_commands VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        "tenant-a",
                        1_i64,
                        "namespace-a",
                        key,
                        "command-a",
                        "ucr.message.send",
                        b"payload".as_slice()
                    ],
                )
                .expect("insert duplicate command id fixture");
        }
        drop(connection);
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
        let reopened = rusqlite::Connection::open(db.path()).expect("reopen v1 fixture");
        let version: u32 = reopened
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("read user version");
        assert_eq!(version, 1);
    }

    #[test]
    fn oversized_persisted_command_extension_set_is_rejected_on_reopen() {
        let db = TestDbPath::new();
        let value = command(
            "command-extension-budget",
            "retry-extension-budget",
            b"payload",
            Some("namespace-a"),
        );
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store.accept_command(&value).expect("accept command");
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            for position in 0..=MAX_PROTOCOL_EXTENSIONS {
                connection
                    .execute(
                        "INSERT INTO command_extensions (
                            tenant_id, namespace_present, namespace_id, command_id,
                            position, name, critical, payload
                         ) VALUES (?1,1,?2,?3,?4,?5,0,?6)",
                        rusqlite::params![
                            "tenant-a",
                            "namespace-a",
                            value.command_id.as_opaque().as_str(),
                            i64::try_from(position).expect("position"),
                            format!("vendor.example.command-{position}"),
                            Vec::<u8>::new(),
                        ],
                    )
                    .expect("insert corrupt command extension");
            }
        }
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }

    #[test]
    fn oversized_persisted_event_extension_set_is_rejected_on_reopen() {
        let db = TestDbPath::new();
        let value = event("event-extension-budget", "command-a", b"payload");
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store.append_event(&value).expect("append event");
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            for position in 0..=MAX_PROTOCOL_EXTENSIONS {
                connection
                    .execute(
                        "INSERT INTO event_extensions (
                            tenant_id, namespace_present, namespace_id, event_id,
                            position, name, critical, payload
                         ) VALUES (?1,1,?2,?3,?4,?5,0,?6)",
                        rusqlite::params![
                            "tenant-a",
                            "namespace-a",
                            value.event_id.as_opaque().as_str(),
                            i64::try_from(position).expect("position"),
                            format!("vendor.example.event-{position}"),
                            Vec::<u8>::new(),
                        ],
                    )
                    .expect("insert corrupt event extension");
            }
        }
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }

    #[test]
    fn event_append_survives_restart_and_is_idempotent() {
        let db = TestDbPath::new();
        let first = event("event-a", "command-a", b"done");
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            assert_eq!(store.append_event(&first), Ok(EventAppendStatus::Appended));
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        assert_eq!(
            reopened.append_event(&first),
            Ok(EventAppendStatus::Duplicate)
        );
        let changed = event("event-a", "command-a", b"changed");
        assert_eq!(
            reopened.append_event(&changed),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn principal_event_projection_filters_unrelated_history_before_bound() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let event_type = "ucr.conference.attendance.joined.v1";
        let target = PrincipalRef {
            principal_id: PrincipalId::from_opaque(opaque("attendance-target")),
            kind: PrincipalKind::Person,
        };
        let other = PrincipalRef {
            principal_id: PrincipalId::from_opaque(opaque("attendance-other")),
            kind: PrincipalKind::Person,
        };

        for id in [
            "attendance-other-a",
            "attendance-other-b",
            "attendance-other-c",
        ] {
            let mut unrelated = event(id, "attendance-unrelated", b"unrelated");
            unrelated.event_type = event_type.to_owned();
            unrelated.actor = ActorRef {
                actor_id: ActorId::from_opaque(other.principal_id.as_opaque().clone()),
                kind: ActorKind::Person,
                on_behalf_of: None,
            };
            store.append_event(&unrelated).expect("append unrelated");
        }

        let mut relevant = event("attendance-target-a", "attendance-target", b"target");
        relevant.event_type = event_type.to_owned();
        relevant.actor = ActorRef {
            actor_id: ActorId::from_opaque(target.principal_id.as_opaque().clone()),
            kind: ActorKind::Person,
            on_behalf_of: None,
        };
        store.append_event(&relevant).expect("append target");

        let projected = store
            .events_for_types_by_principal(&relevant.scope, &[event_type], &target, 2)
            .expect("principal projection");
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].event_id, relevant.event_id);
    }

    #[test]
    fn terminal_link_creation_is_appended_even_when_event_already_exists() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let accepted = command(
            "command-preexisting",
            "retry-preexisting",
            b"payload",
            Some("namespace-a"),
        );
        let terminal = event("event-preexisting", "command-preexisting", b"done");
        store.accept_command(&accepted).expect("accepted");
        assert_eq!(
            store.append_event(&terminal),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.terminal_event(&accepted.scope, &accepted.command_id),
            Ok(Some(terminal.event_id.clone()))
        );
    }

    #[test]
    fn terminal_event_survives_restart_and_retry() {
        let db = TestDbPath::new();
        let accepted = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        let terminal = event("event-a", "command-a", b"done");
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store.accept_command(&accepted).expect("accept command");
            assert_eq!(
                store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
                Ok(EventAppendStatus::Appended)
            );
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        assert_eq!(
            reopened.terminal_event(&accepted.scope, &accepted.command_id),
            Ok(Some(terminal.event_id.clone()))
        );
        assert_eq!(
            reopened.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Ok(EventAppendStatus::Duplicate)
        );
    }

    #[test]
    fn terminal_event_requires_accepted_command_and_matching_causation() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let accepted = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        let terminal = event("event-a", "command-a", b"done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Err(DurableStoreError::InvalidRecord)
        );
        store.accept_command(&accepted).expect("accept command");
        let wrong = event("event-b", "command-b", b"done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &wrong),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn second_terminal_event_for_same_command_conflicts() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let accepted = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        store.accept_command(&accepted).expect("accept command");
        store
            .record_terminal_event(
                &accepted.scope,
                &accepted.command_id,
                &event("event-a", "command-a", b"done"),
            )
            .expect("record terminal");
        assert_eq!(
            store.record_terminal_event(
                &accepted.scope,
                &accepted.command_id,
                &event("event-b", "command-a", b"done-again"),
            ),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn scoped_command_id_reuse_conflicts_even_with_new_idempotency_key() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        store
            .accept_command(&command(
                "command-a",
                "retry-a",
                b"payload",
                Some("namespace-a"),
            ))
            .expect("accept command");
        assert_eq!(
            store.accept_command(&command(
                "command-a",
                "retry-b",
                b"payload",
                Some("namespace-a"),
            )),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn newer_schema_is_rejected_without_downgrade() {
        let db = TestDbPath::new();
        let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        connection
            .pragma_update(None, "application_id", UCR_SQLITE_APPLICATION_ID)
            .expect("set ucr application id");
        connection
            .pragma_update(None, "user_version", SQLITE_SCHEMA_VERSION + 1)
            .expect("set future version");
        drop(connection);
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::UnsupportedSchemaVersion)
        );
    }

    #[test]
    fn corrupt_database_fails_explicitly() {
        let db = TestDbPath::new();
        fs::write(db.path(), b"not-a-sqlite-database").expect("write corrupt db");
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }

    #[test]
    fn foreign_key_violation_is_rejected_on_reopen() {
        let db = TestDbPath::new();
        let accepted = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        let terminal = event("event-a", "command-a", b"done");
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store.accept_command(&accepted).expect("accept command");
            store
                .record_terminal_event(&accepted.scope, &accepted.command_id, &terminal)
                .expect("record terminal");
        }
        let raw = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        raw.pragma_update(None, "foreign_keys", "OFF")
            .expect("disable foreign keys for corruption fixture");
        raw.execute("DELETE FROM events WHERE event_id = ?1", ["event-a"])
            .expect("create dangling terminal link");
        drop(raw);
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }

    #[test]
    fn sqlite_disk_full_maps_to_explicit_full_failure() {
        let sqlite_error = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            None,
        );
        assert_eq!(
            super::map_sqlite_error(&sqlite_error),
            DurableStoreError::Full
        );
    }

    #[test]
    fn sqlite_storage_full_rolls_back_command_acceptance_atomically() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open capacity-limited store");
        {
            let connection = store.connection.lock().expect("lock capacity connection");
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .expect("checkpoint before capacity limit");
            let page_count: i64 = connection
                .pragma_query_value(None, "page_count", |row| row.get(0))
                .expect("read current page count");
            connection
                .pragma_update(None, "max_page_count", page_count)
                .expect("set exact page ceiling");
            let max_page_count: i64 = connection
                .pragma_query_value(None, "max_page_count", |row| row.get(0))
                .expect("read page ceiling");
            assert_eq!(max_page_count, page_count);
        }

        let large_payload = vec![0xA5; DEFAULT_MAX_PAYLOAD_LEN as usize];
        let full_attempt = command(
            "storage-full-large",
            "storage-full-key",
            &large_payload,
            Some("namespace-a"),
        );
        assert_eq!(
            store.accept_command(&full_attempt),
            Err(DurableStoreError::Full)
        );

        drop(store);
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen after capacity failure");
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
        let recovery = command(
            "storage-full-recovery",
            "storage-full-key",
            b"after-full",
            Some("namespace-a"),
        );
        let accepted = reopened
            .accept_command(&recovery)
            .expect("accept after capacity returns");
        assert_eq!(accepted.status, CommandReceiptStatus::Accepted);
        let retry = command(
            "storage-full-retry",
            "storage-full-key",
            b"after-full",
            Some("namespace-a"),
        );
        let duplicate = reopened
            .accept_command(&retry)
            .expect("deduplicate recovery");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(duplicate.original_command_id, Some(recovery.command_id));
    }
    #[test]
    fn foreign_sqlite_database_is_not_adopted_or_mutated() {
        let db = TestDbPath::new();
        let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        connection
            .execute("CREATE TABLE foreign_data(value TEXT NOT NULL)", [])
            .expect("create foreign table");
        let journal_before: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("read foreign journal mode");
        drop(connection);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(db.path())
                .expect("foreign metadata")
                .permissions();
            permissions.set_mode(0o640);
            fs::set_permissions(db.path(), permissions).expect("set foreign permissions");
        }
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::ForeignStore)
        );
        let reopened = rusqlite::Connection::open(db.path()).expect("reopen foreign sqlite");
        let journal_after: String = reopened
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("read unchanged journal mode");
        assert_eq!(journal_after, journal_before);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(db.path())
                .expect("foreign metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640);
        }
    }

    #[test]
    fn concurrent_acceptance_has_single_winner() {
        let db = TestDbPath::new();
        drop(SqliteLocalStore::open(db.path()).expect("initialize store"));
        let barrier = Arc::new(Barrier::new(3));
        let run = |id: &'static str, payload: &'static [u8]| {
            let path = db.path().to_owned();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let store = SqliteLocalStore::open(path).expect("open concurrent store");
                barrier.wait();
                store.accept_command(&command(id, "racing-key", payload, Some("namespace-a")))
            })
        };
        let first = run("command-a", b"payload-a");
        let second = run("command-b", b"payload-b");
        barrier.wait();
        let results = [
            first.join().expect("first thread"),
            second.join().expect("second thread"),
        ];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(DurableStoreError::Conflict)))
                .count(),
            1
        );
    }
    #[test]
    fn concurrent_terminal_events_have_single_winner() {
        let db = TestDbPath::new();
        let accepted = command("command-a", "retry-a", b"payload", Some("namespace-a"));
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            store.accept_command(&accepted).expect("accept command");
        }
        let barrier = Arc::new(Barrier::new(3));
        let run = |event_id: &'static str| {
            let path = db.path().to_owned();
            let scope = accepted.scope.clone();
            let command_id = accepted.command_id.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let store = SqliteLocalStore::open(path).expect("open concurrent store");
                barrier.wait();
                store.record_terminal_event(
                    &scope,
                    &command_id,
                    &event(event_id, "command-a", event_id.as_bytes()),
                )
            })
        };
        let first = run("event-a");
        let second = run("event-b");
        barrier.wait();
        let results = [
            first.join().expect("first terminal thread"),
            second.join().expect("second terminal thread"),
        ];
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(EventAppendStatus::Appended)))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(DurableStoreError::Conflict)))
                .count(),
            1
        );
    }

    #[test]
    fn sqlite_connection_uses_required_durability_pragmas() {
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let connection = store.connection.lock().expect("lock sqlite");
        let journal: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("journal mode");
        let synchronous: i64 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .expect("synchronous");
        let foreign_keys: i64 = connection
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .expect("foreign keys");
        let trusted_schema: i64 = connection
            .pragma_query_value(None, "trusted_schema", |row| row.get(0))
            .expect("trusted schema");
        let application_id: u32 = connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .expect("application id");
        assert_eq!(journal.to_ascii_lowercase(), "wal");
        assert_eq!(synchronous, 2);
        assert_eq!(foreign_keys, 1);
        assert_eq!(trusted_schema, 0);
        assert_eq!(application_id, UCR_SQLITE_APPLICATION_ID);
    }

    #[test]
    fn uncommitted_acceptance_does_not_survive_reopen() {
        let db = TestDbPath::new();
        drop(SqliteLocalStore::open(db.path()).expect("initialize store"));
        let mut raw = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        {
            let tx = raw
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .expect("begin transaction");
            tx.execute(
                "INSERT INTO accepted_commands (tenant_id, namespace_present, namespace_id, idempotency_key, command_id, command_type, payload) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params!["tenant-a", "namespace-a", "rollback-key", "command-a", "ucr.message.send", b"old".as_slice()],
            ).expect("insert uncommitted row");
        }
        drop(raw);
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        let receipt = reopened
            .accept_command(&command(
                "command-b",
                "rollback-key",
                b"new",
                Some("namespace-a"),
            ))
            .expect("accept after rollback");
        assert_eq!(receipt.status, CommandReceiptStatus::Accepted);
    }
    #[test]
    fn process_kill_child_runs_real_accept_command() {
        if std::env::var_os("UCR_TEST_PROCESS_KILL_CHILD").is_none() {
            return;
        }
        let db_path = PathBuf::from(
            std::env::var_os("UCR_TEST_PROCESS_KILL_DB_PATH")
                .expect("process-kill child database path"),
        );
        let store = SqliteLocalStore::open(db_path).expect("open process-kill child store");
        let interrupted = command(
            "process-kill-original",
            "process-kill-key",
            b"before-kill",
            Some("namespace-a"),
        );
        let outcome = store.accept_command(&interrupted);
        panic!("process-kill hook returned unexpectedly: {outcome:?}");
    }

    #[test]
    fn mid_operation_process_kill_rolls_back_command_acceptance_atomically() {
        let db = TestDbPath::new();
        drop(SqliteLocalStore::open(db.path()).expect("initialize process-kill store"));
        let ready_path = PathBuf::from(format!("{}.kill-ready", db.path().display()));
        let _ = fs::remove_file(&ready_path);

        let mut child = Command::new(std::env::current_exe().expect("current test binary"))
            .arg("--exact")
            .arg("tests::process_kill_child_runs_real_accept_command")
            .arg("--nocapture")
            .env("UCR_TEST_PROCESS_KILL_CHILD", "1")
            .env("UCR_TEST_PROCESS_KILL_DB_PATH", db.path())
            .env("UCR_TEST_PROCESS_KILL_COMMAND_ID", "process-kill-original")
            .env("UCR_TEST_PROCESS_KILL_READY_PATH", &ready_path)
            .spawn()
            .expect("spawn process-kill child");

        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready_path.exists() {
            if let Some(status) = child.try_wait().expect("poll process-kill child") {
                panic!("process-kill child exited before commit boundary: {status}");
            }
            assert!(
                Instant::now() < deadline,
                "process-kill child never reached pre-commit boundary"
            );
            thread::sleep(Duration::from_millis(10));
        }

        child.kill().expect("kill child at pre-commit boundary");
        let status = child.wait().expect("wait for killed child");
        assert!(!status.success());
        let _ = fs::remove_file(&ready_path);

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen after process kill");
        assert_eq!(reopened.health(), Ok(StorageHealth::Healthy));
        let recovery = command(
            "process-kill-recovery",
            "process-kill-key",
            b"after-kill",
            Some("namespace-a"),
        );
        let accepted = reopened
            .accept_command(&recovery)
            .expect("accept same idempotency key after killed transaction");
        assert_eq!(accepted.status, CommandReceiptStatus::Accepted);
        let retry = command(
            "process-kill-retry",
            "process-kill-key",
            b"after-kill",
            Some("namespace-a"),
        );
        let duplicate = reopened
            .accept_command(&retry)
            .expect("deduplicate post-kill recovery");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(duplicate.original_command_id, Some(recovery.command_id));
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_database_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let db = TestDbPath::new();
        drop(SqliteLocalStore::open(db.path()).expect("open store"));
        let mode = fs::metadata(db.path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    #[test]
    fn schema_shape_drift_is_rejected_even_at_known_version() {
        let db = TestDbPath::new();
        drop(SqliteLocalStore::open(db.path()).expect("initialize store"));
        let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
        connection
            .execute(
                "ALTER TABLE accepted_commands ADD COLUMN unexpected TEXT",
                [],
            )
            .expect("alter schema");
        drop(connection);
        assert_eq!(
            SqliteLocalStore::open(db.path()).err(),
            Some(DurableStoreError::Corrupt)
        );
    }
    #[cfg(unix)]
    #[test]
    fn sqlite_sidecar_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let db = TestDbPath::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        store
            .accept_command(&command(
                "command-a",
                "sidecar-key",
                b"payload",
                Some("namespace-a"),
            ))
            .expect("write record");
        for suffix in ["-wal", "-shm"] {
            let path = PathBuf::from(format!("{}{suffix}", db.path().display()));
            if path.exists() {
                let mode = fs::metadata(path)
                    .expect("sidecar metadata")
                    .permissions()
                    .mode()
                    & 0o077;
                assert_eq!(mode, 0);
            }
        }
    }

    #[test]
    fn authorization_revision_moves_on_grant_and_revoke_and_survives_restart() {
        use ucr_core::AuthorizationEvaluator;
        let db = TestDbPath::new();
        let scope = command("revision-scope", "revision-scope-key", b"", Some("ns-rev")).scope;
        let subject = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(opaque("revision-subject")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let grant = PermissionGrant {
            grantee: subject,
            permission: COMMAND_ACCEPT_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope),
        };
        let store = SqliteLocalStore::open(db.path()).expect("open");
        let initial = store.authorization_revision().expect("sqlite is cacheable");
        assert_eq!(
            store.authorization_revision(),
            Some(initial),
            "reads never bump"
        );
        store.grant_permission(&grant).expect("grant");
        let granted = store.authorization_revision().expect("revision");
        assert!(granted > initial, "grant must bump");
        store.revoke_permission(&grant).expect("revoke");
        let revoked = store.authorization_revision().expect("revision");
        assert!(revoked > granted, "revoke must bump");
        drop(store);
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen");
        assert_eq!(reopened.authorization_revision(), Some(revoked), "durable");
    }

    #[test]
    fn authorization_revision_tracks_cross_connection_join_grant_revoke() {
        use ucr_core::{AuthorizationEvaluator, ConferenceJoinGrantStore};
        use ucr_model::SessionId;

        let db = TestDbPath::new();
        let scope = command(
            "join-revision-scope",
            "join-revision-scope-key",
            b"",
            Some("ns-join-revision"),
        )
        .scope;
        let session_id = SessionId::from_opaque(opaque("join-revision-session"));
        let first = SqliteLocalStore::open(db.path()).expect("first connection");
        let second = SqliteLocalStore::open(db.path()).expect("independent revoke connection");
        let before_insert = first.authorization_revision().expect("initial revision");

        // Isolate the revision trigger from FK setup: the behavior under test is
        // the canonical grant row's INSERT/UPDATE lifecycle, not conference creation.
        // Production writers still persist this same row under their normal FK checks.
        let raw = rusqlite::Connection::open(db.path()).expect("raw grant fixture connection");
        raw.pragma_update(None, "foreign_keys", "OFF")
            .expect("isolate fixture from group foreign key setup");
        raw.execute(
            "INSERT INTO conference_join_grants (
                tenant_id, namespace_present, namespace_id, session_id, conference_id,
                integration_id, call_id, participant_kind, participant_id, device_id,
                issued_at_unix_ms, not_before_unix_ms, expires_at_unix_ms, use_policy,
                revoked, redeemed, metadata_redacted, media_group_id
             ) VALUES (?1, ?2, ?3, ?4, NULL, 'ucr-first-party-direct-media',
                       'fp-m-join-revision', 'person', 'join-revision-person',
                       'join-revision-device', 1, 1, 9999999999999, 'reusable',
                       0, 0, 0, 'join-revision-group')",
            rusqlite::params![
                scope.tenant_id.as_opaque().as_str(),
                i64::from(scope.namespace_id.is_some()),
                scope
                    .namespace_id
                    .as_ref()
                    .map_or("", |id| id.as_opaque().as_str()),
                session_id.as_opaque().as_str(),
            ],
        )
        .expect("insert canonical grant row");
        drop(raw);

        let inserted = first.authorization_revision().expect("insert revision");
        assert!(
            inserted > before_insert,
            "grant insertion must advance revision"
        );
        second
            .revoke_conference_join_grant(&scope, &session_id)
            .expect("revoke canonical Join grant from second connection");
        let revoked = first
            .authorization_revision()
            .expect("cross-process revoke revision");
        assert!(
            revoked > inserted,
            "Join grant revoke must advance shared revision"
        );

        let mut sink_invoked = false;
        assert_eq!(
            AuthorizationEvaluator::with_authorization_revision_fence(
                &first,
                inserted,
                &mut || {
                    sink_invoked = true;
                    Ok(())
                },
            ),
            Err(DurableStoreError::Conflict),
            "a cross-connection Join revoke between preflight and sink must stale the captured revision"
        );
        assert!(
            !sink_invoked,
            "stale Join grant must not reach the recipient sink"
        );
    }

    fn assert_authorization_read_during_handoff(
        store: &std::sync::Arc<SqliteLocalStore>,
        expected: u64,
    ) {
        use ucr_core::AuthorizationEvaluator;

        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let reader_store = std::sync::Arc::clone(store);
        let reader = std::thread::spawn(move || {
            read_tx
                .send(reader_store.authorization_revision())
                .expect("reader");
        });
        assert_eq!(
            read_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("normal authorization reads must not block behind transport"),
            Some(expected)
        );
        reader.join().expect("reader thread");
    }

    fn assert_revoked_revision_rejects_handoff(path: &std::path::Path, expected: u64) {
        use ucr_core::AuthorizationEvaluator;

        let reopened = SqliteLocalStore::open(path).expect("reopen");
        assert!(
            reopened.authorization_revision().expect("new revision") > expected,
            "the committed revoke advances the canonical revision"
        );
        let mut stale_sink_invoked = false;
        assert_eq!(
            AuthorizationEvaluator::with_authorization_revision_fence(
                &reopened,
                expected,
                &mut || {
                    stale_sink_invoked = true;
                    Ok(())
                },
            ),
            Err(DurableStoreError::Conflict),
            "a stale revision must reject the sink callback"
        );
        assert!(!stale_sink_invoked);
    }

    #[test]
    fn authorization_revision_fence_blocks_cross_connection_revoke_until_sink_returns() {
        use ucr_core::{AuthorizationEvaluator, PermissionGrantStore};

        let db = TestDbPath::new();
        let scope = command("fence-scope", "fence-scope-key", b"", Some("ns-fence")).scope;
        let subject = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(opaque("fence-subject")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let grant = PermissionGrant {
            grantee: subject,
            permission: COMMAND_ACCEPT_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope),
        };
        let first =
            std::sync::Arc::new(SqliteLocalStore::open(db.path()).expect("first connection"));
        let second = SqliteLocalStore::open(db.path()).expect("independent connection");
        first.grant_permission(&grant).expect("initial grant");
        let expected = first.authorization_revision().expect("revision");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let fence_store = std::sync::Arc::clone(&first);
        let fence = std::thread::spawn(move || {
            let mut action = || {
                entered_tx
                    .send(())
                    .map_err(|_| DurableStoreError::Internal)?;
                release_rx.recv().map_err(|_| DurableStoreError::Internal)?;
                Ok(())
            };
            AuthorizationEvaluator::with_authorization_revision_fence(
                &*fence_store,
                expected,
                &mut action,
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("fence acquired before sink acceptance");

        assert_authorization_read_during_handoff(&first, expected);

        // Another media lane must enter while the first is still executing.
        // A stale revision must never join the same cohort.
        assert_eq!(
            AuthorizationEvaluator::with_authorization_revision_fence(
                &*first,
                expected.saturating_add(1),
                &mut || panic!("stale revision admitted"),
            ),
            Err(DurableStoreError::Conflict)
        );
        let (audio_entered_tx, audio_entered_rx) = std::sync::mpsc::channel();
        let (audio_release_tx, audio_release_rx) = std::sync::mpsc::channel();
        let audio_store = std::sync::Arc::clone(&first);
        let audio = std::thread::spawn(move || {
            AuthorizationEvaluator::with_authorization_revision_fence(
                &*audio_store,
                expected,
                &mut || {
                    audio_entered_tx.send(()).expect("audio entered");
                    audio_release_rx.recv().expect("release audio");
                    Ok(())
                },
            )
        });
        audio_entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("audio must enter while video holds its fence");

        let (writer_started_tx, writer_started_rx) = std::sync::mpsc::channel();
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            writer_started_tx.send(()).expect("writer started");
            second
                .revoke_permission(&grant)
                .expect("cross-connection revoke");
            writer_done_tx.send(()).expect("writer committed");
        });
        writer_started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("revoke thread started");
        assert!(
            writer_done_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "a separate SQLite connection cannot commit revoke during sink acceptance"
        );

        release_tx.send(()).expect("release sink acceptance");
        assert_eq!(fence.join().expect("fence thread"), Ok(()));
        assert!(
            writer_done_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "revocation must still wait for the remaining audio lease"
        );
        audio_release_tx.send(()).expect("release audio");
        assert_eq!(audio.join().expect("audio thread"), Ok(()));
        writer.join().expect("writer thread");
        writer_done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("revoke commits after the fence releases");

        assert_revoked_revision_rejects_handoff(db.path(), expected);
    }

    #[test]
    fn integration_command_ingress_deduplicates_after_sqlite_restart() {
        let db = TestDbPath::new();
        let scope = command(
            "integration-scope",
            "integration-scope-key",
            b"",
            Some("namespace-integration"),
        )
        .scope;
        let subject = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(opaque("service-integration-sqlite")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let grant = PermissionGrant {
            grantee: subject.clone(),
            permission: COMMAND_ACCEPT_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope.clone()),
        };
        let quota = ServiceQuotaPolicy {
            subject: subject.clone(),
            max_requests: 4,
            window_ms: 60_000,
        };
        let value = CommandEnvelope {
            scope: scope.clone(),
            ..command(
                "integration-command-sqlite",
                "integration-command-key",
                b"persist me",
                Some("namespace-integration"),
            )
        };

        {
            let store = SqliteLocalStore::open(db.path()).expect("open integration store");
            store
                .provision_service_credential(&credential)
                .expect("persist credential");
            store.grant_permission(&grant).expect("persist permission");
            store
                .set_service_quota_policy(&quota)
                .expect("persist quota");
            let ingress = IntegrationCommandIngress::new(&SystemServiceQuotaClock, &store, &store);
            assert_eq!(
                ingress
                    .submit_command(&scope, &credential.credential_id, &secret, &value)
                    .expect("first command")
                    .status,
                CommandReceiptStatus::Accepted
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen integration store");
        let ingress =
            IntegrationCommandIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        assert_eq!(
            ingress
                .submit_command(&scope, &credential.credential_id, &secret, &value)
                .expect("retry after restart")
                .status,
            CommandReceiptStatus::Duplicate
        );
        let audit = reopened
            .service_audit_records(&scope, 4)
            .expect("read restart-safe admission audit");
        assert_eq!(audit.len(), 2);
        assert!(
            audit
                .iter()
                .all(|record| record.outcome == ServiceAuditOutcome::Authorized)
        );
        let operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMAND_OPERATION_KIND.to_owned(),
            operation_id: value.command_id.as_opaque().clone(),
        };
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&operation))
        );
        assert_eq!(
            reopened
                .service_audit_records_for_operation(&scope, &operation, 4)
                .expect("exact command audit after restart")
                .len(),
            2
        );
    }

    #[test]
    fn integration_identity_read_side_survives_sqlite_restart_through_canonical_owners() {
        let db = TestDbPath::new();
        let scope = command(
            "identity-read-scope",
            "identity-read-scope-key",
            b"",
            Some("namespace-identity-read"),
        )
        .scope;
        let subject = service_subject(&scope, "service-identity-read-sqlite");
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let identity = IdentityRecord {
            scope: scope.clone(),
            identity_id: IdentityId::from_opaque(opaque("identity-read-target")),
            ownership: IdentityOwnership::UserManaged,
            evidence: IdentityEvidence::SelfAsserted,
            expires_at_unix_ms: None,
        };
        let binding = ExternalIdentityBinding {
            scope: scope.clone(),
            integration_id: IntegrationId::from_opaque(opaque("integration-read-api")),
            external_namespace: "vendor.example.account".to_owned(),
            external_entity_id: b"Sensitive-External-42".to_vec(),
            identity_id: identity.identity_id.clone(),
        };

        {
            let store = SqliteLocalStore::open(db.path()).expect("open read-side fixture");
            seed_identity_read_fixture(&store, &subject, &credential, &identity, &binding);
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen read-side fixture");
        let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        assert_eq!(
            ingress
                .get_identity(
                    &scope,
                    &credential.credential_id,
                    &secret,
                    &scope,
                    &identity.identity_id,
                )
                .expect("public identity read after restart"),
            identity
        );
        assert_eq!(
            ingress
                .resolve_identity_binding(
                    &scope,
                    &credential.credential_id,
                    &secret,
                    ExternalIdentityBindingLookup::new(
                        &scope,
                        &binding.integration_id,
                        &binding.external_namespace,
                        &binding.external_entity_id,
                    ),
                )
                .expect("public binding resolution after restart"),
            binding
        );

        let identity_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_IDENTITY_READ_OPERATION_KIND.to_owned(),
            operation_id: identity.identity_id.as_opaque().clone(),
        };
        let binding_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_EXTERNAL_IDENTITY_READ_OPERATION_KIND.to_owned(),
            operation_id: binding.integration_id.as_opaque().clone(),
        };
        assert_single_operation_audit(
            &reopened,
            &scope,
            &identity_operation,
            "identity read audit after restart",
        );
        assert_single_operation_audit(
            &reopened,
            &scope,
            &binding_operation,
            "binding read audit after restart",
        );
    }

    #[test]
    fn integration_conversation_api_survives_sqlite_restart_through_canonical_owner() {
        let db = TestDbPath::new();
        let scope = command(
            "conversation-api-scope",
            "conversation-api-scope-key",
            b"",
            Some("namespace-conversation-api"),
        )
        .scope;
        let subject = service_subject(&scope, "service-conversation-api-sqlite");
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let conversation = ConversationRecord {
            scope: scope.clone(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(opaque("conversation-api-root")),
                kind: ConversationKind::Direct,
            },
            parent_conversation_id: None,
        };
        let quota = ServiceQuotaPolicy {
            subject: subject.clone(),
            max_requests: 4,
            window_ms: 60_000,
        };

        {
            let store = SqliteLocalStore::open(db.path()).expect("open conversation API store");
            seed_conversation_api_fixture(&store, &subject, &credential, &scope, &quota);
            let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &store, &store);
            assert_eq!(
                ingress
                    .create_conversation(&scope, &credential.credential_id, &secret, &conversation,)
                    .expect("first public conversation create"),
                conversation
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen conversation API store");
        let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        assert_eq!(
            ingress
                .get_conversation(
                    &scope,
                    &credential.credential_id,
                    &secret,
                    &scope,
                    &conversation.conversation.conversation_id,
                )
                .expect("public conversation read after restart"),
            conversation
        );
        assert_eq!(
            ingress
                .create_conversation(&scope, &credential.credential_id, &secret, &conversation,)
                .expect("idempotent public conversation create after restart"),
            conversation
        );
        assert_eq!(
            reopened
                .conversation(&scope, &conversation.conversation.conversation_id)
                .expect("canonical conversation lookup after restart"),
            Some(conversation.clone())
        );

        let create_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_CONVERSATION_CREATE_OPERATION_KIND.to_owned(),
            operation_id: conversation
                .conversation
                .conversation_id
                .as_opaque()
                .clone(),
        };
        let read_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_CONVERSATION_READ_OPERATION_KIND.to_owned(),
            operation_id: conversation
                .conversation
                .conversation_id
                .as_opaque()
                .clone(),
        };
        assert_eq!(
            reopened
                .service_audit_records_for_operation(&scope, &create_operation, 4)
                .expect("restart-safe conversation create audit")
                .len(),
            2
        );
        assert_single_operation_audit(
            &reopened,
            &scope,
            &read_operation,
            "conversation read audit after restart",
        );
    }

    #[test]
    fn integration_message_api_survives_sqlite_restart_through_canonical_owner() {
        let db = TestDbPath::new();
        let scope = command(
            "message-api-scope",
            "message-api-scope-key",
            b"",
            Some("namespace-message-api"),
        )
        .scope;
        let subject = service_subject(&scope, "service-message-api-sqlite");
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let conversation = ConversationRecord {
            scope: scope.clone(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(opaque("conversation-message-api")),
                kind: ConversationKind::Direct,
            },
            parent_conversation_id: None,
        };
        let value = public_message(
            &scope,
            &conversation,
            &subject.principal.principal_id,
            "message-api-root",
            b"restart-safe",
        );

        {
            let store = SqliteLocalStore::open(db.path()).expect("open message API store");
            seed_message_api_fixture(&store, &subject, &credential, &scope, &conversation);
            let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &store, &store);
            let acknowledgement = ingress
                .send_message(&scope, &credential.credential_id, &secret, &value)
                .expect("first public message send");
            assert_eq!(
                acknowledgement.acknowledged_id,
                value.message_id.as_opaque().clone()
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen message API store");
        let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        let loaded = ingress
            .get_message(
                &scope,
                &credential.credential_id,
                &secret,
                &scope,
                &value.message_id,
            )
            .expect("public message read after restart");
        assert_eq!(loaded.delivery_state, DeliveryState::Persisted);
        assert_eq!(loaded.content, value.content);
        assert_eq!(
            ingress
                .send_message(&scope, &credential.credential_id, &secret, &value)
                .expect("idempotent public message send after restart")
                .acknowledged_id,
            value.message_id.as_opaque().clone()
        );
        assert_eq!(
            reopened
                .message(&scope, &value.message_id)
                .expect("canonical message lookup after restart"),
            Some(loaded)
        );

        let send_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_MESSAGE_SEND_OPERATION_KIND.to_owned(),
            operation_id: value.message_id.as_opaque().clone(),
        };
        let read_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_MESSAGE_READ_OPERATION_KIND.to_owned(),
            operation_id: value.message_id.as_opaque().clone(),
        };
        assert_eq!(
            reopened
                .service_audit_records_for_operation(&scope, &send_operation, 4)
                .expect("restart-safe message send audit")
                .len(),
            2
        );
        assert_single_operation_audit(
            &reopened,
            &scope,
            &read_operation,
            "message read audit after restart",
        );
    }

    #[test]
    fn integration_communication_intent_api_survives_sqlite_restart_through_canonical_owner() {
        let db = TestDbPath::new();
        let scope = command(
            "intent-api-scope",
            "intent-api-scope-key",
            b"",
            Some("namespace-intent-api"),
        )
        .scope;
        let subject = service_subject(&scope, "service-intent-api-sqlite");
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let value = public_intent(&scope, "intent-api-root", b"route this intent");
        let expected = canonical_communication_intent(&value).expect("canonical intent");

        {
            let store = SqliteLocalStore::open(db.path()).expect("open intent API store");
            seed_intent_api_fixture(&store, &subject, &credential, &scope);
            let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &store, &store);
            assert_eq!(
                ingress
                    .create_communication_intent(&scope, &credential.credential_id, &secret, &value)
                    .expect("first public intent create")
                    .acknowledged_id,
                value.intent_id.as_opaque().clone()
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen intent API store");
        let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        assert_eq!(
            ingress
                .get_communication_intent(
                    &scope,
                    &credential.credential_id,
                    &secret,
                    &scope,
                    &value.intent_id,
                )
                .expect("public intent read after restart"),
            expected
        );
        let mut reordered = value.clone();
        reordered
            .constraints
            .allowed_transport_capabilities
            .reverse();
        reordered.extensions.reverse();
        assert_eq!(
            ingress
                .create_communication_intent(
                    &scope,
                    &credential.credential_id,
                    &secret,
                    &reordered,
                )
                .expect("canonical duplicate intent after restart")
                .acknowledged_id,
            value.intent_id.as_opaque().clone()
        );
        let mut changed = value.clone();
        changed.payload.push(b'!');
        let conflict = ingress
            .create_communication_intent(&scope, &credential.credential_id, &secret, &changed)
            .expect_err("changed Intent semantics conflict after restart");
        assert_eq!(conflict.code, ucr_protocol::CanonicalErrorCode::Conflict);
        assert_eq!(
            reopened
                .communication_intent(&scope, &value.intent_id)
                .expect("canonical intent lookup after restart"),
            Some(expected)
        );

        let create_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMUNICATION_INTENT_CREATE_OPERATION_KIND.to_owned(),
            operation_id: value.intent_id.as_opaque().clone(),
        };
        let read_operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMUNICATION_INTENT_READ_OPERATION_KIND.to_owned(),
            operation_id: value.intent_id.as_opaque().clone(),
        };
        assert_eq!(
            reopened
                .service_audit_records_for_operation(&scope, &create_operation, 4)
                .expect("restart-safe intent create audit")
                .len(),
            3
        );
        assert_single_operation_audit(
            &reopened,
            &scope,
            &read_operation,
            "intent read audit after restart",
        );
    }

    #[test]
    fn integration_link_identity_ingress_survives_sqlite_restart_without_parallel_owner() {
        let db = TestDbPath::new();
        let scope = command(
            "identity-api-scope",
            "identity-api-scope-key",
            b"",
            Some("namespace-identity-api"),
        )
        .scope;
        let subject = service_subject(&scope, "service-identity-api-sqlite");
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        let identity_create_grant = exact_grant(&subject, IDENTITY_CREATE_PERMISSION, &scope);
        let binding_grant =
            exact_grant(&subject, EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION, &scope);
        let quota = ServiceQuotaPolicy {
            subject: subject.clone(),
            max_requests: 4,
            window_ms: 60_000,
        };
        let identity = IdentityRecord {
            scope: scope.clone(),
            identity_id: IdentityId::from_opaque(opaque("identity-api-target")),
            ownership: IdentityOwnership::UcrNative,
            evidence: IdentityEvidence::Unverified,
            expires_at_unix_ms: None,
        };
        let binding = ExternalIdentityBinding {
            scope: scope.clone(),
            integration_id: IntegrationId::from_opaque(opaque("integration-identity-api")),
            external_namespace: "vendor.example.account".to_owned(),
            external_entity_id: b"Opaque-External-Account-77".to_vec(),
            identity_id: identity.identity_id.clone(),
        };

        {
            let store = SqliteLocalStore::open(db.path()).expect("open identity API store");
            store
                .provision_service_credential(&credential)
                .expect("persist credential");
            store
                .grant_permission(&identity_create_grant)
                .expect("persist identity create permission");
            store
                .grant_permission(&binding_grant)
                .expect("persist binding link permission");
            store
                .set_service_quota_policy(&quota)
                .expect("persist quota");
            let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &store, &store);
            assert_eq!(
                ingress
                    .create_identity(&scope, &credential.credential_id, &secret, &identity)
                    .expect("first public root identity create"),
                identity
            );
            assert_eq!(
                ingress
                    .link_identity(&scope, &credential.credential_id, &secret, &binding)
                    .expect("first public identity link"),
                binding
            );
        }

        let reopened = SqliteLocalStore::open(db.path()).expect("reopen identity API store");
        let ingress = IntegrationIngress::new(&SystemServiceQuotaClock, &reopened, &reopened);
        assert_eq!(
            reopened.identity(&scope, &identity.identity_id),
            Ok(Some(identity.clone()))
        );
        assert_eq!(
            ingress
                .link_identity(&scope, &credential.credential_id, &secret, &binding)
                .expect("idempotent public identity link after restart"),
            binding
        );
        assert_eq!(
            reopened
                .external_identity_binding(
                    &binding.scope,
                    &binding.integration_id,
                    &binding.external_namespace,
                    &binding.external_entity_id,
                )
                .expect("restart-safe binding lookup"),
            Some(binding.clone())
        );
        let operation = ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_EXTERNAL_IDENTITY_LINK_OPERATION_KIND.to_owned(),
            operation_id: binding.identity_id.as_opaque().clone(),
        };
        let audit = reopened
            .service_audit_records_for_operation(&scope, &operation, 4)
            .expect("restart-safe identity-link audit");
        assert_eq!(audit.len(), 2);
        assert!(
            audit
                .iter()
                .all(|record| record.outcome == ServiceAuditOutcome::Authorized)
        );
    }
}
