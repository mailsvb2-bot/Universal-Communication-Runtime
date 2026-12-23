use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use ucr_core::{
    BridgeAccountSessionStore, BridgeActionStore, BridgeExternalContactStore,
    BridgeRegistrationStore, DurableRecordStatus, DurableStoreError,
};
use ucr_model::{
    AccountMode, BridgeAccountSession, BridgeActionId, BridgeActionRecord, BridgeActionState,
    BridgeAuthState, BridgeCapability, BridgeDataPermission, BridgeDegradation,
    BridgeDegradationReason, BridgeExternalContact, BridgeProviderAcceptance,
    BridgeProviderManifest, BridgeRegistration, BridgeRegistrationState, IntegrationId,
    NamespaceId, OpaqueId, PrincipalId, ProtocolExtension, ProtocolVersion, TenantId, TenantScope,
};
use ucr_protocol::{
    bridge_manifest_supports, canonical_bridge_registration, validate_bridge_action_record,
    validate_bridge_action_transition, validate_bridge_registration_transition,
};

use super::{
    SqliteLocalStore, map_schema_change_error, map_sqlite_error, namespace_storage_key,
    verify_table_columns,
};

const V27_OBJECTS_SQL: &str = r"
CREATE TABLE bridge_registrations (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    sdk_min_major INTEGER NOT NULL CHECK(sdk_min_major BETWEEN 0 AND 4294967295),
    sdk_min_minor INTEGER NOT NULL CHECK(sdk_min_minor BETWEEN 0 AND 4294967295),
    sdk_max_major INTEGER NOT NULL CHECK(sdk_max_major BETWEEN 0 AND 4294967295),
    sdk_max_minor INTEGER NOT NULL CHECK(sdk_max_minor BETWEEN 0 AND 4294967295),
    protocol_min_major INTEGER NOT NULL CHECK(protocol_min_major BETWEEN 0 AND 4294967295),
    protocol_min_minor INTEGER NOT NULL CHECK(protocol_min_minor BETWEEN 0 AND 4294967295),
    protocol_max_major INTEGER NOT NULL CHECK(protocol_max_major BETWEEN 0 AND 4294967295),
    protocol_max_minor INTEGER NOT NULL CHECK(protocol_max_minor BETWEEN 0 AND 4294967295),
    state TEXT NOT NULL CHECK(state IN ('active','disabled','revoked')),
    generation BLOB NOT NULL CHECK(length(generation)=8),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, integration_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>''))
) WITHOUT ROWID;

CREATE TABLE bridge_registration_capabilities (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL,
    namespace_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    capability INTEGER NOT NULL CHECK(capability BETWEEN 1 AND 13),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, integration_id, capability),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id)
      ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE bridge_registration_permissions (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL,
    namespace_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    permission INTEGER NOT NULL CHECK(permission BETWEEN 1 AND 4),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, integration_id, permission),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id)
      ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE bridge_registration_extensions (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL,
    namespace_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    extension_index INTEGER NOT NULL CHECK(extension_index>=0),
    name TEXT NOT NULL,
    critical INTEGER NOT NULL CHECK(critical IN (0,1)),
    payload BLOB NOT NULL,
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, integration_id, extension_index),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id)
      ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE bridge_actions (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    capability INTEGER NOT NULL CHECK(capability BETWEEN 1 AND 13),
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    state TEXT NOT NULL CHECK(state IN ('prepared','in_flight','accepted','failed_not_accepted','acceptance_unknown')),
    external_message_id BLOB,
    degradation_requested INTEGER CHECK(degradation_requested IS NULL OR degradation_requested BETWEEN 1 AND 13),
    degradation_fallback INTEGER CHECK(degradation_fallback IS NULL OR degradation_fallback BETWEEN 1 AND 13),
    degradation_reason TEXT CHECK(degradation_reason IS NULL OR degradation_reason IN ('unsupported_capability','policy_restricted','provider_limited')),
    generation BLOB NOT NULL CHECK(length(generation)=8),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, action_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>''))
) WITHOUT ROWID;
";

pub(super) fn create_v27_objects(transaction: &Transaction<'_>) -> Result<(), DurableStoreError> {
    transaction
        .execute_batch(V27_OBJECTS_SQL)
        .map_err(|error| map_schema_change_error(&error))
}

pub(super) fn verify_schema_v27(connection: &Connection) -> Result<(), DurableStoreError> {
    super::principal_identity_binding_store::verify_schema_v26(connection)?;
    verify_v27_table_shapes(connection)?;
    verify_v27_registration_rows(connection)?;
    verify_v27_action_rows(connection)
}

fn verify_v27_table_shapes(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_table_columns(
        connection,
        "bridge_registrations",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("provider_id", "TEXT", 1, 0),
            ("sdk_min_major", "INTEGER", 1, 0),
            ("sdk_min_minor", "INTEGER", 1, 0),
            ("sdk_max_major", "INTEGER", 1, 0),
            ("sdk_max_minor", "INTEGER", 1, 0),
            ("protocol_min_major", "INTEGER", 1, 0),
            ("protocol_min_minor", "INTEGER", 1, 0),
            ("protocol_max_major", "INTEGER", 1, 0),
            ("protocol_max_minor", "INTEGER", 1, 0),
            ("state", "TEXT", 1, 0),
            ("generation", "BLOB", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_registration_capabilities",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("capability", "INTEGER", 1, 5),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_registration_permissions",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("permission", "INTEGER", 1, 5),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_registration_extensions",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("extension_index", "INTEGER", 1, 5),
            ("name", "TEXT", 1, 0),
            ("critical", "INTEGER", 1, 0),
            ("payload", "BLOB", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_actions",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("action_id", "TEXT", 1, 4),
            ("integration_id", "TEXT", 1, 0),
            ("capability", "INTEGER", 1, 0),
            ("fingerprint", "BLOB", 1, 0),
            ("state", "TEXT", 1, 0),
            ("external_message_id", "BLOB", 0, 0),
            ("degradation_requested", "INTEGER", 0, 0),
            ("degradation_fallback", "INTEGER", 0, 0),
            ("degradation_reason", "TEXT", 0, 0),
            ("generation", "BLOB", 1, 0),
        ],
    )
}

fn verify_v27_registration_rows(connection: &Connection) -> Result<(), DurableStoreError> {
    let mut statement = connection
        .prepare("SELECT tenant_id, namespace_present, namespace_id, integration_id FROM bridge_registrations")
        .map_err(|error| map_sqlite_error(&error))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|error| map_sqlite_error(&error))?;
    for row in rows {
        let (tenant, present, namespace, integration) =
            row.map_err(|error| map_sqlite_error(&error))?;
        let scope = stored_scope(&tenant, present, &namespace)?;
        let integration_id = IntegrationId::from_opaque(parse_id(&integration)?);
        load_registration_from(connection, &scope, &integration_id)?
            .ok_or(DurableStoreError::Corrupt)?;
    }
    Ok(())
}

fn verify_v27_action_rows(connection: &Connection) -> Result<(), DurableStoreError> {
    let mut statement = connection
        .prepare("SELECT tenant_id, namespace_present, namespace_id, action_id FROM bridge_actions")
        .map_err(|error| map_sqlite_error(&error))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|error| map_sqlite_error(&error))?;
    for row in rows {
        let (tenant, present, namespace, action) = row.map_err(|error| map_sqlite_error(&error))?;
        let scope = stored_scope(&tenant, present, &namespace)?;
        let action_id = BridgeActionId::from_opaque(parse_id(&action)?);
        let record =
            load_action_from(connection, &scope, &action_id)?.ok_or(DurableStoreError::Corrupt)?;
        let registration = load_registration_from(connection, &scope, &record.integration_id)?
            .ok_or(DurableStoreError::Corrupt)?;
        if !bridge_manifest_supports(&registration.manifest, record.capability) {
            return Err(DurableStoreError::Corrupt);
        }
    }
    Ok(())
}

impl BridgeRegistrationStore for SqliteLocalStore {
    fn install_bridge_registration(
        &self,
        registration: &BridgeRegistration,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical = canonical_bridge_registration(registration)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        if canonical.generation != 1 || canonical.state != BridgeRegistrationState::Active {
            return Err(DurableStoreError::InvalidRecord);
        }
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;
        if let Some(existing) =
            load_registration_from(&transaction, &canonical.scope, &canonical.integration_id)?
        {
            return if existing == canonical {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        insert_registration(&transaction, &canonical)?;
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(DurableRecordStatus::Persisted)
    }

    fn bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeRegistration>, DurableStoreError> {
        let connection = self.lock_connection()?;
        load_registration_from(&connection, scope, integration_id)
    }

    fn transition_bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        expected_generation: u64,
        next_state: BridgeRegistrationState,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;
        let current = load_registration_from(&transaction, scope, integration_id)?
            .ok_or(DurableStoreError::InvalidRecord)?;
        if current.generation != expected_generation {
            if current.generation == expected_generation.saturating_add(1)
                && current.state == next_state
            {
                return Ok(DurableRecordStatus::Duplicate);
            }
            return Err(DurableStoreError::Conflict);
        }
        validate_bridge_registration_transition(current.state, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(DurableStoreError::Full)?;
        let namespace = namespace_storage_key(scope);
        transaction
            .execute(
                "UPDATE bridge_registrations SET state=?5, generation=?6 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    integration_id.as_opaque().as_str(),
                    encode_registration_state(next_state),
                    encode_u64(next_generation),
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(DurableRecordStatus::Persisted)
    }
}

impl BridgeActionStore for SqliteLocalStore {
    fn prepare_bridge_action(
        &self,
        record: &BridgeActionRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_bridge_action_record(record).map_err(|_| DurableStoreError::InvalidRecord)?;
        if record.generation != 1
            || record.state != BridgeActionState::Prepared
            || record.acceptance.is_some()
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;
        let registration =
            load_registration_from(&transaction, &record.scope, &record.integration_id)?
                .ok_or(DurableStoreError::PermissionDenied)?;
        if registration.state != BridgeRegistrationState::Active
            || !bridge_manifest_supports(&registration.manifest, record.capability)
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if let Some(existing) = load_action_from(&transaction, &record.scope, &record.action_id)? {
            return if existing == *record {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let namespace = namespace_storage_key(&record.scope);
        transaction
            .execute(
                "INSERT INTO bridge_actions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL,NULL,?9)",
                params![
                    record.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    record.action_id.as_opaque().as_str(),
                    record.integration_id.as_opaque().as_str(),
                    encode_capability(record.capability),
                    record.fingerprint.as_slice(),
                    encode_action_state(record.state),
                    encode_u64(record.generation),
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(DurableRecordStatus::Persisted)
    }

    fn bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
    ) -> Result<Option<BridgeActionRecord>, DurableStoreError> {
        let connection = self.lock_connection()?;
        load_action_from(&connection, scope, action_id)
    }

    fn transition_bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
        expected_generation: u64,
        expected_state: BridgeActionState,
        next_state: BridgeActionState,
        acceptance: Option<&BridgeProviderAcceptance>,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite_error(&error))?;
        let current = load_action_from(&transaction, scope, action_id)?
            .ok_or(DurableStoreError::InvalidRecord)?;
        let desired_acceptance = acceptance.cloned();
        if current.generation != expected_generation || current.state != expected_state {
            if current.generation == expected_generation.saturating_add(1)
                && current.state == next_state
                && current.acceptance == desired_acceptance
            {
                return Ok(DurableRecordStatus::Duplicate);
            }
            return Err(DurableStoreError::Conflict);
        }
        let registration = load_registration_from(&transaction, scope, &current.integration_id)?
            .ok_or(DurableStoreError::PermissionDenied)?;
        if expected_state != BridgeActionState::InFlight
            && (registration.state != BridgeRegistrationState::Active
                || !bridge_manifest_supports(&registration.manifest, current.capability))
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        validate_bridge_action_transition(current.state, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(DurableStoreError::Full)?;
        let mut next = current.clone();
        next.state = next_state;
        next.generation = next_generation;
        next.acceptance.clone_from(&desired_acceptance);
        validate_bridge_action_record(&next).map_err(|_| DurableStoreError::InvalidRecord)?;
        let namespace = namespace_storage_key(scope);
        let acceptance_columns = encode_acceptance_columns(desired_acceptance.as_ref());
        transaction
            .execute(
                "UPDATE bridge_actions SET state=?5, external_message_id=?6, degradation_requested=?7, degradation_fallback=?8, degradation_reason=?9, generation=?10 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND action_id=?4",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    action_id.as_opaque().as_str(),
                    encode_action_state(next_state),
                    acceptance_columns.external_message_id,
                    acceptance_columns.degradation_requested,
                    acceptance_columns.degradation_fallback,
                    acceptance_columns.degradation_reason,
                    encode_u64(next_generation),
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite_error(&error))?;
        Ok(DurableRecordStatus::Persisted)
    }
}

fn insert_registration(
    transaction: &Transaction<'_>,
    registration: &BridgeRegistration,
) -> Result<(), DurableStoreError> {
    let namespace = namespace_storage_key(&registration.scope);
    let manifest = &registration.manifest;
    transaction
        .execute(
            "INSERT INTO bridge_registrations VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![
                registration.scope.tenant_id.as_opaque().as_str(),
                namespace.present,
                namespace.value,
                registration.integration_id.as_opaque().as_str(),
                manifest.provider_id,
                i64::from(manifest.sdk_min.major),
                i64::from(manifest.sdk_min.minor),
                i64::from(manifest.sdk_max.major),
                i64::from(manifest.sdk_max.minor),
                i64::from(manifest.protocol_min.major),
                i64::from(manifest.protocol_min.minor),
                i64::from(manifest.protocol_max.major),
                i64::from(manifest.protocol_max.minor),
                encode_registration_state(registration.state),
                encode_u64(registration.generation),
            ],
        )
        .map_err(|error| map_sqlite_error(&error))?;
    for capability in &manifest.capabilities {
        transaction
            .execute(
                "INSERT INTO bridge_registration_capabilities VALUES (?1,?2,?3,?4,?5)",
                params![
                    registration.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    registration.integration_id.as_opaque().as_str(),
                    encode_capability(*capability)
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
    }
    for permission in &manifest.permissions {
        transaction
            .execute(
                "INSERT INTO bridge_registration_permissions VALUES (?1,?2,?3,?4,?5)",
                params![
                    registration.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    registration.integration_id.as_opaque().as_str(),
                    encode_permission(*permission)
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
    }
    for (index, extension) in manifest.extensions.iter().enumerate() {
        transaction
            .execute(
                "INSERT INTO bridge_registration_extensions VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    registration.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    registration.integration_id.as_opaque().as_str(),
                    i64::try_from(index).map_err(|_| DurableStoreError::Full)?,
                    extension.name,
                    i64::from(extension.critical),
                    extension.payload
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
    }
    if has_table(transaction, "bridge_registration_accounts")? {
        transaction
            .execute(
                "INSERT INTO bridge_registration_accounts VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    registration.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    registration.integration_id.as_opaque().as_str(),
                    encode_account_mode(registration.account_mode),
                    registration
                        .owner_principal_id
                        .as_ref()
                        .map(|id| id.as_opaque().as_str()),
                ],
            )
            .map_err(|error| map_sqlite_error(&error))?;
    }
    Ok(())
}

pub(super) fn load_registration_from(
    connection: &Connection,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<Option<BridgeRegistration>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let row = connection
        .query_row(
            "SELECT provider_id,sdk_min_major,sdk_min_minor,sdk_max_major,sdk_max_minor,protocol_min_major,protocol_min_minor,protocol_max_major,protocol_max_minor,state,generation FROM bridge_registrations WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
            params![scope.tenant_id.as_opaque().as_str(), namespace.present, namespace.value, integration_id.as_opaque().as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?, row.get::<_, i64>(4)?, row.get::<_, i64>(5)?, row.get::<_, i64>(6)?, row.get::<_, i64>(7)?, row.get::<_, i64>(8)?, row.get::<_, String>(9)?, row.get::<_, Vec<u8>>(10)?)),
        )
        .optional()
        .map_err(|error| map_sqlite_error(&error))?;
    let Some((
        provider_id,
        sdk_min_major,
        sdk_min_minor,
        sdk_max_major,
        sdk_max_minor,
        protocol_min_major,
        protocol_min_minor,
        protocol_max_major,
        protocol_max_minor,
        state,
        generation,
    )) = row
    else {
        return Ok(None);
    };
    let (account_mode, owner_principal_id) =
        load_registration_account_meta(connection, scope, integration_id)?;
    let registration = BridgeRegistration {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        manifest: BridgeProviderManifest {
            provider_id,
            sdk_min: version(sdk_min_major, sdk_min_minor)?,
            sdk_max: version(sdk_max_major, sdk_max_minor)?,
            protocol_min: version(protocol_min_major, protocol_min_minor)?,
            protocol_max: version(protocol_max_major, protocol_max_minor)?,
            capabilities: load_capabilities(connection, scope, integration_id)?,
            permissions: load_permissions(connection, scope, integration_id)?,
            extensions: load_extensions(connection, scope, integration_id)?,
        },
        state: decode_registration_state(&state)?,
        generation: decode_u64(&generation)?,
        account_mode,
        owner_principal_id,
    };
    canonical_bridge_registration(&registration)
        .map_err(|_| DurableStoreError::Corrupt)
        .map(Some)
}

fn load_capabilities(
    connection: &Connection,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<Vec<BridgeCapability>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let mut statement = connection.prepare("SELECT capability FROM bridge_registration_capabilities WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4 ORDER BY capability").map_err(|error| map_sqlite_error(&error))?;
    let rows = statement
        .query_map(
            params![
                scope.tenant_id.as_opaque().as_str(),
                namespace.present,
                namespace.value,
                integration_id.as_opaque().as_str()
            ],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|error| map_sqlite_error(&error))?;
    rows.map(|row| decode_capability(row.map_err(|error| map_sqlite_error(&error))?))
        .collect()
}

fn load_permissions(
    connection: &Connection,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<Vec<BridgeDataPermission>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let mut statement = connection.prepare("SELECT permission FROM bridge_registration_permissions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4 ORDER BY permission").map_err(|error| map_sqlite_error(&error))?;
    let rows = statement
        .query_map(
            params![
                scope.tenant_id.as_opaque().as_str(),
                namespace.present,
                namespace.value,
                integration_id.as_opaque().as_str()
            ],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|error| map_sqlite_error(&error))?;
    rows.map(|row| decode_permission(row.map_err(|error| map_sqlite_error(&error))?))
        .collect()
}

fn load_extensions(
    connection: &Connection,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<Vec<ProtocolExtension>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let mut statement = connection.prepare("SELECT name,critical,payload FROM bridge_registration_extensions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4 ORDER BY extension_index").map_err(|error| map_sqlite_error(&error))?;
    let rows = statement
        .query_map(
            params![
                scope.tenant_id.as_opaque().as_str(),
                namespace.present,
                namespace.value,
                integration_id.as_opaque().as_str()
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .map_err(|error| map_sqlite_error(&error))?;
    rows.map(|row| {
        let (name, critical, payload) = row.map_err(|error| map_sqlite_error(&error))?;
        let critical = match critical {
            0 => false,
            1 => true,
            _ => return Err(DurableStoreError::Corrupt),
        };
        Ok(ProtocolExtension {
            name,
            critical,
            payload,
        })
    })
    .collect()
}

fn load_action_from(
    connection: &Connection,
    scope: &TenantScope,
    action_id: &BridgeActionId,
) -> Result<Option<BridgeActionRecord>, DurableStoreError> {
    let namespace = namespace_storage_key(scope);
    let row = connection.query_row(
        "SELECT integration_id,capability,fingerprint,state,external_message_id,degradation_requested,degradation_fallback,degradation_reason,generation FROM bridge_actions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND action_id=?4",
        params![scope.tenant_id.as_opaque().as_str(), namespace.present, namespace.value, action_id.as_opaque().as_str()],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, String>(3)?, row.get::<_, Option<Vec<u8>>>(4)?, row.get::<_, Option<i64>>(5)?, row.get::<_, Option<i64>>(6)?, row.get::<_, Option<String>>(7)?, row.get::<_, Vec<u8>>(8)?)),
    ).optional().map_err(|error| map_sqlite_error(&error))?;
    let Some((
        integration,
        capability,
        fingerprint,
        state,
        external_message_id,
        degradation_requested,
        degradation_fallback,
        degradation_reason,
        generation,
    )) = row
    else {
        return Ok(None);
    };
    let record = BridgeActionRecord {
        scope: scope.clone(),
        action_id: action_id.clone(),
        integration_id: IntegrationId::from_opaque(parse_id(&integration)?),
        capability: decode_capability(capability)?,
        fingerprint: fingerprint
            .try_into()
            .map_err(|_| DurableStoreError::Corrupt)?,
        state: decode_action_state(&state)?,
        acceptance: decode_acceptance_columns(
            decode_action_state(&state)?,
            external_message_id,
            degradation_requested,
            degradation_fallback,
            degradation_reason.as_deref(),
        )?,
        generation: decode_u64(&generation)?,
    };
    validate_bridge_action_record(&record).map_err(|_| DurableStoreError::Corrupt)?;
    Ok(Some(record))
}

fn stored_scope(
    tenant: &str,
    present: i64,
    namespace: &str,
) -> Result<TenantScope, DurableStoreError> {
    let namespace_id = match (present, namespace.is_empty()) {
        (0, true) => None,
        (1, false) => Some(NamespaceId::from_opaque(parse_id(namespace)?)),
        _ => return Err(DurableStoreError::Corrupt),
    };
    Ok(TenantScope {
        tenant_id: TenantId::from_opaque(parse_id(tenant)?),
        namespace_id,
    })
}
fn parse_id(value: &str) -> Result<OpaqueId, DurableStoreError> {
    OpaqueId::new(value).map_err(|_| DurableStoreError::Corrupt)
}
fn version(major: i64, minor: i64) -> Result<ProtocolVersion, DurableStoreError> {
    Ok(ProtocolVersion::new(
        u32::try_from(major).map_err(|_| DurableStoreError::Corrupt)?,
        u32::try_from(minor).map_err(|_| DurableStoreError::Corrupt)?,
    ))
}
const fn encode_u64(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}
fn decode_u64(value: &[u8]) -> Result<u64, DurableStoreError> {
    Ok(u64::from_be_bytes(
        value.try_into().map_err(|_| DurableStoreError::Corrupt)?,
    ))
}
const fn encode_registration_state(value: BridgeRegistrationState) -> &'static str {
    match value {
        BridgeRegistrationState::Active => "active",
        BridgeRegistrationState::Disabled => "disabled",
        BridgeRegistrationState::Revoked => "revoked",
    }
}
fn decode_registration_state(value: &str) -> Result<BridgeRegistrationState, DurableStoreError> {
    match value {
        "active" => Ok(BridgeRegistrationState::Active),
        "disabled" => Ok(BridgeRegistrationState::Disabled),
        "revoked" => Ok(BridgeRegistrationState::Revoked),
        _ => Err(DurableStoreError::Corrupt),
    }
}
const fn encode_action_state(value: BridgeActionState) -> &'static str {
    match value {
        BridgeActionState::Prepared => "prepared",
        BridgeActionState::InFlight => "in_flight",
        BridgeActionState::Accepted => "accepted",
        BridgeActionState::FailedNotAccepted => "failed_not_accepted",
        BridgeActionState::AcceptanceUnknown => "acceptance_unknown",
    }
}
fn decode_action_state(value: &str) -> Result<BridgeActionState, DurableStoreError> {
    match value {
        "prepared" => Ok(BridgeActionState::Prepared),
        "in_flight" => Ok(BridgeActionState::InFlight),
        "accepted" => Ok(BridgeActionState::Accepted),
        "failed_not_accepted" => Ok(BridgeActionState::FailedNotAccepted),
        "acceptance_unknown" => Ok(BridgeActionState::AcceptanceUnknown),
        _ => Err(DurableStoreError::Corrupt),
    }
}
const fn encode_capability(value: BridgeCapability) -> i64 {
    value as i64
}
fn decode_capability(value: i64) -> Result<BridgeCapability, DurableStoreError> {
    match value {
        1 => Ok(BridgeCapability::Text),
        2 => Ok(BridgeCapability::Edit),
        3 => Ok(BridgeCapability::Delete),
        4 => Ok(BridgeCapability::Reaction),
        5 => Ok(BridgeCapability::Files),
        6 => Ok(BridgeCapability::Audio),
        7 => Ok(BridgeCapability::Video),
        8 => Ok(BridgeCapability::Group),
        9 => Ok(BridgeCapability::Presence),
        10 => Ok(BridgeCapability::Typing),
        11 => Ok(BridgeCapability::Calls),
        12 => Ok(BridgeCapability::Threads),
        13 => Ok(BridgeCapability::Reply),
        _ => Err(DurableStoreError::Corrupt),
    }
}
const fn encode_permission(value: BridgeDataPermission) -> i64 {
    value as i64
}
fn decode_permission(value: i64) -> Result<BridgeDataPermission, DurableStoreError> {
    match value {
        1 => Ok(BridgeDataPermission::MessageContent),
        2 => Ok(BridgeDataPermission::AttachmentReferences),
        3 => Ok(BridgeDataPermission::ExternalIdentityReferences),
        4 => Ok(BridgeDataPermission::InboundEvents),
        _ => Err(DurableStoreError::Corrupt),
    }
}

#[derive(Debug)]
struct BridgeAcceptanceColumns {
    external_message_id: Option<Vec<u8>>,
    degradation_requested: Option<i64>,
    degradation_fallback: Option<i64>,
    degradation_reason: Option<&'static str>,
}

fn encode_acceptance_columns(
    acceptance: Option<&BridgeProviderAcceptance>,
) -> BridgeAcceptanceColumns {
    let Some(acceptance) = acceptance else {
        return BridgeAcceptanceColumns {
            external_message_id: None,
            degradation_requested: None,
            degradation_fallback: None,
            degradation_reason: None,
        };
    };
    let (degradation_requested, degradation_fallback, degradation_reason) = acceptance
        .degradation
        .as_ref()
        .map_or((None, None, None), |degradation| {
            (
                Some(encode_capability(degradation.requested)),
                degradation.fallback.map(encode_capability),
                Some(encode_degradation_reason(degradation.reason)),
            )
        });
    BridgeAcceptanceColumns {
        external_message_id: acceptance.external_message_id.clone(),
        degradation_requested,
        degradation_fallback,
        degradation_reason,
    }
}

fn decode_acceptance_columns(
    state: BridgeActionState,
    external_message_id: Option<Vec<u8>>,
    requested: Option<i64>,
    fallback: Option<i64>,
    reason: Option<&str>,
) -> Result<Option<BridgeProviderAcceptance>, DurableStoreError> {
    if state != BridgeActionState::Accepted {
        if external_message_id.is_some()
            || requested.is_some()
            || fallback.is_some()
            || reason.is_some()
        {
            return Err(DurableStoreError::Corrupt);
        }
        return Ok(None);
    }
    let degradation = match (requested, fallback, reason) {
        (None, None, None) => None,
        (Some(requested), fallback, Some(reason)) => Some(BridgeDegradation {
            requested: decode_capability(requested)?,
            fallback: fallback.map(decode_capability).transpose()?,
            reason: decode_degradation_reason(reason)?,
        }),
        _ => return Err(DurableStoreError::Corrupt),
    };
    Ok(Some(BridgeProviderAcceptance {
        external_message_id,
        degradation,
    }))
}

const fn encode_degradation_reason(value: BridgeDegradationReason) -> &'static str {
    match value {
        BridgeDegradationReason::UnsupportedCapability => "unsupported_capability",
        BridgeDegradationReason::PolicyRestricted => "policy_restricted",
        BridgeDegradationReason::ProviderLimited => "provider_limited",
    }
}

fn decode_degradation_reason(value: &str) -> Result<BridgeDegradationReason, DurableStoreError> {
    match value {
        "unsupported_capability" => Ok(BridgeDegradationReason::UnsupportedCapability),
        "policy_restricted" => Ok(BridgeDegradationReason::PolicyRestricted),
        "provider_limited" => Ok(BridgeDegradationReason::ProviderLimited),
        _ => Err(DurableStoreError::Corrupt),
    }
}

const V60_OBJECTS_SQL: &str = r"
CREATE TABLE bridge_ingress_checkpoints (
 tenant_id TEXT NOT NULL, namespace_present INTEGER NOT NULL, namespace_id TEXT NOT NULL,
 integration_id TEXT NOT NULL, cursor BLOB CHECK(cursor IS NULL OR length(cursor) BETWEEN 1 AND 512),
 generation BLOB NOT NULL CHECK(length(generation)=8),
 history_gaps BLOB NOT NULL CHECK(length(history_gaps)=8),
 PRIMARY KEY(tenant_id,namespace_present,namespace_id,integration_id),
 FOREIGN KEY(tenant_id,namespace_present,namespace_id,integration_id)
 REFERENCES bridge_registrations(tenant_id,namespace_present,namespace_id,integration_id)
) WITHOUT ROWID;
CREATE TABLE bridge_inbound_seen (
 tenant_id TEXT NOT NULL, namespace_present INTEGER NOT NULL, namespace_id TEXT NOT NULL,
 integration_id TEXT NOT NULL, external_event_id BLOB NOT NULL CHECK(length(external_event_id) BETWEEN 1 AND 2048),
 fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
 PRIMARY KEY(tenant_id,namespace_present,namespace_id,integration_id,external_event_id),
 FOREIGN KEY(tenant_id,namespace_present,namespace_id,integration_id)
 REFERENCES bridge_ingress_checkpoints(tenant_id,namespace_present,namespace_id,integration_id)
) WITHOUT ROWID;
";

// v61: inbound dedupe keys are stored as domain-separated SHA-256 hashes of
// the provider event id (never the raw id) with a first-seen time for bounded
// persistent dedupe; operator-visible ingress halts get their own small table.
const V61_OBJECTS_SQL: &str = r"
CREATE TABLE bridge_inbound_seen_v61 (
 tenant_id TEXT NOT NULL, namespace_present INTEGER NOT NULL, namespace_id TEXT NOT NULL,
 integration_id TEXT NOT NULL, event_key BLOB NOT NULL CHECK(length(event_key)=32),
 fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
 seen_at_unix_ms INTEGER NOT NULL CHECK(seen_at_unix_ms>=0),
 PRIMARY KEY(tenant_id,namespace_present,namespace_id,integration_id,event_key),
 FOREIGN KEY(tenant_id,namespace_present,namespace_id,integration_id)
 REFERENCES bridge_ingress_checkpoints(tenant_id,namespace_present,namespace_id,integration_id)
) WITHOUT ROWID;
CREATE TABLE bridge_ingress_halts (
 tenant_id TEXT NOT NULL, namespace_present INTEGER NOT NULL, namespace_id TEXT NOT NULL,
 integration_id TEXT NOT NULL,
 reason TEXT NOT NULL CHECK(reason IN ('history_gap_requires_ack')),
 since_unix_ms INTEGER NOT NULL CHECK(since_unix_ms>=0),
 PRIMARY KEY(tenant_id,namespace_present,namespace_id,integration_id),
 FOREIGN KEY(tenant_id,namespace_present,namespace_id,integration_id)
 REFERENCES bridge_registrations(tenant_id,namespace_present,namespace_id,integration_id)
) WITHOUT ROWID;
";

/// Default maximum number of hashed inbound dedupe keys kept per integration in
/// `bridge_inbound_seen_v61`. Bounds storage growth while preserving anti-replay across a large
/// recent window (canonical deterministic `message_id` also remains idempotent in `messages`).
pub const DEFAULT_BRIDGE_INBOUND_SEEN_MAX_ENTRIES: usize = 50_000;
/// Minimum number of newest hashed dedupe keys always retained per integration before age-based
/// pruning is allowed to evict old rows.
pub const DEFAULT_BRIDGE_INBOUND_SEEN_MIN_RETAIN: usize = 10_000;
/// Default age threshold (30 days) for pruning excess rows beyond `DEFAULT_BRIDGE_INBOUND_SEEN_MIN_RETAIN`.
pub const DEFAULT_BRIDGE_INBOUND_SEEN_MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

fn prune_bridge_inbound_seen_in_tx(
    tx: &Transaction<'_>,
    tenant: &str,
    ns: &crate::NamespaceStorageKey<'_>,
    integration_id: &str,
    max_entries: usize,
    min_retain: usize,
    max_age_ms: i64,
    now_unix_ms: i64,
) -> Result<usize, DurableStoreError> {
    let total: i64 = tx
        .query_row(
            "SELECT count(*) FROM bridge_inbound_seen_v61 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
            params![tenant, ns.present, ns.value, integration_id],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_error(&e))?;
    let max_keep = i64::try_from(max_entries).unwrap_or(i64::MAX);
    let min_keep = i64::try_from(min_retain.min(max_entries)).unwrap_or(max_keep);
    if total <= min_keep {
        return Ok(0);
    }
    let mut removed: usize = 0;
    if max_age_ms > 0 {
        let cutoff = now_unix_ms.saturating_sub(max_age_ms);
        let age_budget = total - min_keep;
        if age_budget > 0 {
            let deleted = tx
                .execute(
                    "DELETE FROM bridge_inbound_seen_v61
                     WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4
                       AND event_key IN (
                           SELECT event_key FROM bridge_inbound_seen_v61
                           WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4
                             AND seen_at_unix_ms < ?5
                           ORDER BY seen_at_unix_ms ASC, event_key ASC
                           LIMIT ?6
                       )",
                    params![tenant, ns.present, ns.value, integration_id, cutoff, age_budget],
                )
                .map_err(|e| map_sqlite_error(&e))?;
            removed = removed.saturating_add(deleted);
        }
    }
    let remaining = total.saturating_sub(i64::try_from(removed).unwrap_or(i64::MAX));
    if remaining > max_keep {
        let overflow = remaining - max_keep;
        let deleted = tx
            .execute(
                "DELETE FROM bridge_inbound_seen_v61
                 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4
                   AND event_key IN (
                       SELECT event_key FROM bridge_inbound_seen_v61
                       WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4
                       ORDER BY seen_at_unix_ms ASC, event_key ASC
                       LIMIT ?5
                   )",
                params![tenant, ns.present, ns.value, integration_id, overflow],
            )
            .map_err(|e| map_sqlite_error(&e))?;
        removed = removed.saturating_add(deleted);
    }
    Ok(removed)
}

fn store_now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// Creates v61 objects and moves every v60 dedupe row to its hashed key. Rows
/// migrated from v60 get the migration time as first-seen metadata. The raw-id table
/// is dropped; with `secure_delete=ON` its pages are overwritten.
pub(super) fn create_v61_objects(transaction: &Transaction<'_>) -> Result<(), DurableStoreError> {
    transaction
        .execute_batch(V61_OBJECTS_SQL)
        .map_err(|e| map_schema_change_error(&e))?;
    let now = store_now_unix_ms();
    {
        let mut statement = transaction
            .prepare("SELECT tenant_id,namespace_present,namespace_id,integration_id,external_event_id,fingerprint FROM bridge_inbound_seen")
            .map_err(|e| map_sqlite_error(&e))?;
        let rows = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(|e| map_sqlite_error(&e))?;
        for row in rows {
            let (tenant, present, namespace, integration, external, fingerprint) =
                row.map_err(|e| map_sqlite_error(&e))?;
            let key = ucr_protocol::bridge_inbound_dedupe_key(&external);
            transaction
                .execute(
                    "INSERT INTO bridge_inbound_seen_v61 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        tenant,
                        present,
                        namespace,
                        integration,
                        key.as_slice(),
                        fingerprint,
                        now
                    ],
                )
                .map_err(|e| map_sqlite_error(&e))?;
        }
    }
    transaction
        .execute_batch("DROP TABLE bridge_inbound_seen;")
        .map_err(|e| map_schema_change_error(&e))
}

pub(super) fn verify_v61_objects(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_checkpoint_table(connection)?;
    verify_table_columns(
        connection,
        "bridge_inbound_seen_v61",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("event_key", "BLOB", 1, 5),
            ("fingerprint", "BLOB", 1, 0),
            ("seen_at_unix_ms", "INTEGER", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_ingress_halts",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("reason", "TEXT", 1, 0),
            ("since_unix_ms", "INTEGER", 1, 0),
        ],
    )?;
    let raw_ids_left: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='bridge_inbound_seen'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_error(&e))?;
    if raw_ids_left != 0 {
        return Err(DurableStoreError::Corrupt);
    }
    Ok(())
}

fn verify_checkpoint_table(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_table_columns(
        connection,
        "bridge_ingress_checkpoints",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("cursor", "BLOB", 0, 0),
            ("generation", "BLOB", 1, 0),
            ("history_gaps", "BLOB", 1, 0),
        ],
    )
}

pub(super) fn create_v60_objects(transaction: &Transaction<'_>) -> Result<(), DurableStoreError> {
    transaction
        .execute_batch(V60_OBJECTS_SQL)
        .map_err(|e| map_schema_change_error(&e))
}
pub(super) fn verify_v60_objects(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_table_columns(
        connection,
        "bridge_ingress_checkpoints",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("cursor", "BLOB", 0, 0),
            ("generation", "BLOB", 1, 0),
            ("history_gaps", "BLOB", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_inbound_seen",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("external_event_id", "BLOB", 1, 5),
            ("fingerprint", "BLOB", 1, 0),
        ],
    )
}
fn load_ingress(
    connection: &Connection,
    scope: &TenantScope,
    integration: &IntegrationId,
) -> Result<ucr_model::BridgeIngressCheckpoint, DurableStoreError> {
    let ns = namespace_storage_key(scope);
    let row=connection.query_row("SELECT cursor,generation,history_gaps FROM bridge_ingress_checkpoints WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
        params![scope.tenant_id.as_opaque().as_str(),ns.present,ns.value,integration.as_opaque().as_str()],
        |r|Ok((r.get::<_,Option<Vec<u8>>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?)))
        .optional().map_err(|e|map_sqlite_error(&e))?;
    let Some((cursor, generation, gaps)) = row else {
        return Ok(ucr_model::BridgeIngressCheckpoint::default());
    };
    let checkpoint = ucr_model::BridgeIngressCheckpoint {
        cursor: cursor.map(|token| ucr_model::BridgeEventCursor { token }),
        generation: decode_u64(&generation)?,
        history_gaps: decode_u64(&gaps)?,
    };
    if checkpoint.generation == 0 || checkpoint.history_gaps > checkpoint.generation {
        return Err(DurableStoreError::Corrupt);
    }
    if let Some(cursor) = &checkpoint.cursor {
        ucr_protocol::validate_bridge_event_cursor(cursor)
            .map_err(|_| DurableStoreError::Corrupt)?;
    }
    Ok(checkpoint)
}
impl ucr_core::BridgeIngressStore for SqliteLocalStore {
    fn bridge_ingress_checkpoint(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<ucr_model::BridgeIngressCheckpoint, DurableStoreError> {
        let connection = self.lock_connection()?;
        if load_registration_from(&connection, scope, integration)?.is_none() {
            return Err(DurableStoreError::PermissionDenied);
        }
        load_ingress(&connection, scope, integration)
    }
    fn commit_bridge_ingress(
        &self,
        registration: &BridgeRegistration,
        expected: &ucr_model::BridgeIngressCheckpoint,
        page: &ucr_model::BridgeEventPage,
        history_gap: bool,
    ) -> Result<ucr_model::BridgeEventPage, DurableStoreError> {
        let next =
            ucr_protocol::bridge_ingress_transition(registration, expected, page, history_gap)
                .map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut connection = self.lock_connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        let scope = &registration.scope;
        let integration = &registration.integration_id;
        if load_registration_from(&tx, scope, integration)?.as_ref() != Some(registration)
            || registration.state != BridgeRegistrationState::Active
            || !ucr_protocol::bridge_manifest_allows_data(
                &registration.manifest,
                BridgeDataPermission::InboundEvents,
            )
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if load_ingress(&tx, scope, integration)? != *expected {
            return Err(DurableStoreError::Conflict);
        }
        let ns = namespace_storage_key(scope);
        let tenant = scope.tenant_id.as_opaque().as_str();
        let id = integration.as_opaque().as_str();
        let now = store_now_unix_ms();
        if !history_gap && load_halt(&tx, scope, integration)?.is_some() {
            return Err(DurableStoreError::Conflict);
        }
        // Keep hashed replay tombstones until a provider-specific replay bound is proven.
        if next == *expected {
            return Ok(ucr_model::BridgeEventPage {
                events: vec![],
                next_cursor: next.cursor,
            });
        }
        tx.execute("INSERT INTO bridge_ingress_checkpoints VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(tenant_id,namespace_present,namespace_id,integration_id) DO UPDATE SET cursor=excluded.cursor,generation=excluded.generation,history_gaps=excluded.history_gaps",
            params![tenant,ns.present,ns.value,id,next.cursor.as_ref().map(|c|c.token.as_slice()),encode_u64(next.generation),encode_u64(next.history_gaps)])
            .map_err(|e|map_sqlite_error(&e))?;
        let mut events = Vec::new();
        for event in &page.events {
            let hash = ucr_protocol::bridge_inbound_fingerprint(event)
                .map_err(|_| DurableStoreError::InvalidRecord)?;
            let key = ucr_protocol::bridge_inbound_dedupe_key(&event.external_event_id);
            let previous=tx.query_row("SELECT fingerprint FROM bridge_inbound_seen_v61 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4 AND event_key=?5",
                params![tenant,ns.present,ns.value,id,key.as_slice()],|r|r.get::<_,Vec<u8>>(0)).optional().map_err(|e|map_sqlite_error(&e))?;
            if let Some(previous) = previous {
                if previous.as_slice() != hash {
                    return Err(DurableStoreError::Conflict);
                }
                continue;
            }
            tx.execute(
                "INSERT INTO bridge_inbound_seen_v61 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    tenant,
                    ns.present,
                    ns.value,
                    id,
                    key.as_slice(),
                    hash.as_slice(),
                    now
                ],
            )
            .map_err(|e| map_sqlite_error(&e))?;
            events.push(event.clone());
        }
        if !events.is_empty() {
            let _ = prune_bridge_inbound_seen_in_tx(
                &tx,
                tenant,
                &ns,
                id,
                DEFAULT_BRIDGE_INBOUND_SEEN_MAX_ENTRIES,
                DEFAULT_BRIDGE_INBOUND_SEEN_MIN_RETAIN,
                DEFAULT_BRIDGE_INBOUND_SEEN_MAX_AGE_MS,
                now,
            )?;
        }
        if history_gap {
            tx.execute("DELETE FROM bridge_ingress_halts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
                params![tenant,ns.present,ns.value,id]).map_err(|e|map_sqlite_error(&e))?;
        }
        tx.commit().map_err(|e| map_sqlite_error(&e))?;
        Ok(ucr_model::BridgeEventPage {
            events,
            next_cursor: next.cursor,
        })
    }
    fn record_bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
        expected: &ucr_model::BridgeIngressCheckpoint,
        reason: ucr_model::BridgeIngressHaltReason,
        now_unix_ms: i64,
    ) -> Result<(), DurableStoreError> {
        let mut connection = self.lock_connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        if load_registration_from(&tx, scope, integration)?.is_none() {
            return Err(DurableStoreError::PermissionDenied);
        }
        if load_ingress(&tx, scope, integration)? != *expected {
            return Err(DurableStoreError::Conflict);
        }
        if load_halt(&tx, scope, integration)?.is_some() {
            return Ok(());
        }
        let ns = namespace_storage_key(scope);
        let reason = match reason {
            ucr_model::BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement => {
                "history_gap_requires_ack"
            }
        };
        tx.execute(
            "INSERT OR IGNORE INTO bridge_ingress_halts VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                scope.tenant_id.as_opaque().as_str(),
                ns.present,
                ns.value,
                integration.as_opaque().as_str(),
                reason,
                now_unix_ms.max(0)
            ],
        )
        .map_err(|e| map_sqlite_error(&e))?;
        tx.commit().map_err(|e| map_sqlite_error(&e))
    }
    fn bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<Option<ucr_model::BridgeIngressHalt>, DurableStoreError> {
        let connection = self.lock_connection()?;
        if load_registration_from(&connection, scope, integration)?.is_none() {
            return Err(DurableStoreError::PermissionDenied);
        }
        load_halt(&connection, scope, integration)
    }
}

fn load_halt(
    connection: &Connection,
    scope: &TenantScope,
    integration: &IntegrationId,
) -> Result<Option<ucr_model::BridgeIngressHalt>, DurableStoreError> {
    let ns = namespace_storage_key(scope);
    let row = connection
        .query_row(
            "SELECT reason,since_unix_ms FROM bridge_ingress_halts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
            params![scope.tenant_id.as_opaque().as_str(), ns.present, ns.value, integration.as_opaque().as_str()],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_error(&e))?;
    row.map(|(reason, since)| {
        let reason = match reason.as_str() {
            "history_gap_requires_ack" => {
                ucr_model::BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement
            }
            _ => return Err(DurableStoreError::Corrupt),
        };
        Ok(ucr_model::BridgeIngressHalt {
            reason,
            since_unix_ms: since,
        })
    })
    .transpose()
}

// v62: additive personal-account bridge tables: registration account mode & owner,
// AEAD-encrypted personal sessions isolated by (tenant, namespace, owner, integration),
// and external bridged contacts bound to the session owner.
const V62_OBJECTS_SQL: &str = r"
CREATE TABLE bridge_registration_accounts (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    integration_id TEXT NOT NULL,
    account_mode TEXT NOT NULL CHECK(account_mode IN ('bot','personal')),
    owner_principal_id TEXT,
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, integration_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>'')),
    CHECK((account_mode='bot' AND owner_principal_id IS NULL) OR
          (account_mode='personal' AND owner_principal_id IS NOT NULL AND owner_principal_id<>''))
) WITHOUT ROWID;
CREATE TABLE bridge_account_sessions (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL CHECK(owner_principal_id<>''),
    integration_id TEXT NOT NULL,
    account_mode TEXT NOT NULL CHECK(account_mode IN ('bot','personal')),
    auth_state TEXT NOT NULL CHECK(auth_state IN ('unlinked','awaiting_phone','awaiting_qr','awaiting_otp','awaiting_2fa','active','reauth_required','revoked')),
    key_version INTEGER NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
    encrypted_session_blob BLOB NOT NULL,
    external_account_id BLOB,
    updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
    generation BLOB NOT NULL CHECK(length(generation)=8),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, owner_principal_id, integration_id),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>''))
) WITHOUT ROWID;
CREATE TABLE bridge_external_contacts (
    tenant_id TEXT NOT NULL,
    namespace_present INTEGER NOT NULL CHECK(namespace_present IN (0,1)),
    namespace_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL CHECK(owner_principal_id<>''),
    integration_id TEXT NOT NULL,
    external_peer_key BLOB NOT NULL CHECK(length(external_peer_key)=32),
    external_peer_id BLOB NOT NULL CHECK(length(external_peer_id)>0),
    display_name TEXT,
    updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
    PRIMARY KEY(tenant_id, namespace_present, namespace_id, owner_principal_id, integration_id, external_peer_key),
    FOREIGN KEY(tenant_id, namespace_present, namespace_id, integration_id)
      REFERENCES bridge_registrations(tenant_id, namespace_present, namespace_id, integration_id),
    CHECK((namespace_present=0 AND namespace_id='') OR
          (namespace_present=1 AND namespace_id<>''))
) WITHOUT ROWID;
";

pub(super) fn create_v62_objects(transaction: &Transaction<'_>) -> Result<(), DurableStoreError> {
    transaction
        .execute_batch(V62_OBJECTS_SQL)
        .map_err(|e| map_schema_change_error(&e))
}

pub(super) fn verify_v62_objects(connection: &Connection) -> Result<(), DurableStoreError> {
    verify_table_columns(
        connection,
        "bridge_registration_accounts",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("integration_id", "TEXT", 1, 4),
            ("account_mode", "TEXT", 1, 0),
            ("owner_principal_id", "TEXT", 0, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_account_sessions",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("owner_principal_id", "TEXT", 1, 4),
            ("integration_id", "TEXT", 1, 5),
            ("account_mode", "TEXT", 1, 0),
            ("auth_state", "TEXT", 1, 0),
            ("key_version", "INTEGER", 1, 0),
            ("encrypted_session_blob", "BLOB", 1, 0),
            ("external_account_id", "BLOB", 0, 0),
            ("updated_at_unix_ms", "INTEGER", 1, 0),
            ("generation", "BLOB", 1, 0),
        ],
    )?;
    verify_table_columns(
        connection,
        "bridge_external_contacts",
        &[
            ("tenant_id", "TEXT", 1, 1),
            ("namespace_present", "INTEGER", 1, 2),
            ("namespace_id", "TEXT", 1, 3),
            ("owner_principal_id", "TEXT", 1, 4),
            ("integration_id", "TEXT", 1, 5),
            ("external_peer_key", "BLOB", 1, 6),
            ("external_peer_id", "BLOB", 1, 0),
            ("display_name", "TEXT", 0, 0),
            ("updated_at_unix_ms", "INTEGER", 1, 0),
        ],
    )
}

fn has_table(connection: &Connection, table: &str) -> Result<bool, DurableStoreError> {
    connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            params![table],
            |_| Ok(()),
        )
        .optional()
        .map(|row| row.is_some())
        .map_err(|e| map_sqlite_error(&e))
}

fn encode_account_mode(mode: AccountMode) -> &'static str {
    match mode {
        AccountMode::Bot => "bot",
        AccountMode::Personal => "personal",
    }
}

fn decode_account_mode(raw: &str) -> Result<AccountMode, DurableStoreError> {
    match raw {
        "bot" => Ok(AccountMode::Bot),
        "personal" => Ok(AccountMode::Personal),
        _ => Err(DurableStoreError::Corrupt),
    }
}

fn encode_auth_state(state: BridgeAuthState) -> &'static str {
    match state {
        BridgeAuthState::Unlinked => "unlinked",
        BridgeAuthState::AwaitingPhone => "awaiting_phone",
        BridgeAuthState::AwaitingQr => "awaiting_qr",
        BridgeAuthState::AwaitingOtp => "awaiting_otp",
        BridgeAuthState::Awaiting2fa => "awaiting_2fa",
        BridgeAuthState::Active => "active",
        BridgeAuthState::ReauthRequired => "reauth_required",
        BridgeAuthState::Revoked => "revoked",
    }
}

fn decode_auth_state(raw: &str) -> Result<BridgeAuthState, DurableStoreError> {
    match raw {
        "unlinked" => Ok(BridgeAuthState::Unlinked),
        "awaiting_phone" => Ok(BridgeAuthState::AwaitingPhone),
        "awaiting_qr" => Ok(BridgeAuthState::AwaitingQr),
        "awaiting_otp" => Ok(BridgeAuthState::AwaitingOtp),
        "awaiting_2fa" => Ok(BridgeAuthState::Awaiting2fa),
        "active" => Ok(BridgeAuthState::Active),
        "reauth_required" => Ok(BridgeAuthState::ReauthRequired),
        "revoked" => Ok(BridgeAuthState::Revoked),
        _ => Err(DurableStoreError::Corrupt),
    }
}

fn load_registration_account_meta(
    connection: &Connection,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<(AccountMode, Option<PrincipalId>), DurableStoreError> {
    if !has_table(connection, "bridge_registration_accounts")? {
        return Ok((AccountMode::Bot, None));
    }
    let namespace = namespace_storage_key(scope);
    let row = connection
        .query_row(
            "SELECT account_mode, owner_principal_id FROM bridge_registration_accounts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4",
            params![
                scope.tenant_id.as_opaque().as_str(),
                namespace.present,
                namespace.value,
                integration_id.as_opaque().as_str()
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_error(&e))?;
    match row {
        None => Ok((AccountMode::Bot, None)),
        Some((mode_str, owner_opt)) => {
            let mode = decode_account_mode(&mode_str)?;
            let owner = owner_opt
                .map(|raw| OpaqueId::new(raw).map(PrincipalId::from_opaque))
                .transpose()
                .map_err(|_| DurableStoreError::Corrupt)?;
            Ok((mode, owner))
        }
    }
}

fn decode_scope(
    tenant: String,
    namespace_present: i64,
    namespace_id: String,
) -> Result<TenantScope, DurableStoreError> {
    let tenant_id =
        TenantId::from_opaque(OpaqueId::new(tenant).map_err(|_| DurableStoreError::Corrupt)?);
    let namespace_id = match namespace_present {
        0 => None,
        1 => Some(NamespaceId::from_opaque(
            OpaqueId::new(namespace_id).map_err(|_| DurableStoreError::Corrupt)?,
        )),
        _ => return Err(DurableStoreError::Corrupt),
    };
    Ok(TenantScope {
        tenant_id,
        namespace_id,
    })
}

type SessionRowTuple = (
    String,
    i64,
    String,
    String,
    String,
    String,
    String,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Vec<u8>,
);

fn decode_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRowTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn build_account_session(raw: SessionRowTuple) -> Result<BridgeAccountSession, DurableStoreError> {
    let (
        tenant,
        ns_present,
        ns_id,
        owner,
        integration,
        mode,
        auth_state,
        key_version,
        blob,
        external_account_id,
        updated_at,
        generation,
    ) = raw;
    let session = BridgeAccountSession {
        scope: decode_scope(tenant, ns_present, ns_id)?,
        owner_principal_id: PrincipalId::from_opaque(
            OpaqueId::new(owner).map_err(|_| DurableStoreError::Corrupt)?,
        ),
        integration_id: IntegrationId::from_opaque(
            OpaqueId::new(integration).map_err(|_| DurableStoreError::Corrupt)?,
        ),
        account_mode: decode_account_mode(&mode)?,
        auth_state: decode_auth_state(&auth_state)?,
        key_version: u32::try_from(key_version).map_err(|_| DurableStoreError::Corrupt)?,
        encrypted_session_blob: blob,
        external_account_id,
        updated_at_unix_ms: updated_at,
        generation: decode_u64(&generation)?,
    };
    ucr_protocol::validate_bridge_account_session(&session)
        .map_err(|_| DurableStoreError::Corrupt)?;
    Ok(session)
}

impl BridgeAccountSessionStore for SqliteLocalStore {
    fn upsert_bridge_account_session(
        &self,
        session: &BridgeAccountSession,
        expected_generation: Option<u64>,
    ) -> Result<BridgeAccountSession, DurableStoreError> {
        ucr_protocol::validate_bridge_account_session(session)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let namespace = namespace_storage_key(&session.scope);
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        if load_registration_from(&tx, &session.scope, &session.integration_id)?.is_none() {
            return Err(DurableStoreError::PermissionDenied);
        }
        let existing_row = tx
            .query_row(
                "SELECT tenant_id,namespace_present,namespace_id,owner_principal_id,integration_id,account_mode,auth_state,key_version,encrypted_session_blob,external_account_id,updated_at_unix_ms,generation FROM bridge_account_sessions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5",
                params![
                    session.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    session.owner_principal_id.as_opaque().as_str(),
                    session.integration_id.as_opaque().as_str()
                ],
                decode_session_row,
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?
            .map(build_account_session)
            .transpose()?;

        let stored = match (existing_row, expected_generation) {
            (None, None) => {
                if session.generation != 1 {
                    return Err(DurableStoreError::InvalidRecord);
                }
                tx.execute(
                    "INSERT INTO bridge_account_sessions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                    params![
                        session.scope.tenant_id.as_opaque().as_str(),
                        namespace.present,
                        namespace.value,
                        session.owner_principal_id.as_opaque().as_str(),
                        session.integration_id.as_opaque().as_str(),
                        encode_account_mode(session.account_mode),
                        encode_auth_state(session.auth_state),
                        i64::from(session.key_version),
                        session.encrypted_session_blob,
                        session.external_account_id,
                        session.updated_at_unix_ms,
                        encode_u64(1),
                    ],
                )
                .map_err(|e| map_sqlite_error(&e))?;
                session.clone()
            }
            (Some(existing), Some(expected)) => {
                if existing.generation != expected {
                    return Err(DurableStoreError::Conflict);
                }
                ucr_protocol::validate_bridge_auth_transition(
                    existing.auth_state,
                    session.auth_state,
                )
                .map_err(|_| DurableStoreError::InvalidRecord)?;
                let next_gen = expected
                    .checked_add(1)
                    .ok_or(DurableStoreError::InvalidRecord)?;
                tx.execute(
                    "UPDATE bridge_account_sessions SET account_mode=?6, auth_state=?7, key_version=?8, encrypted_session_blob=?9, external_account_id=?10, updated_at_unix_ms=?11, generation=?12 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5",
                    params![
                        session.scope.tenant_id.as_opaque().as_str(),
                        namespace.present,
                        namespace.value,
                        session.owner_principal_id.as_opaque().as_str(),
                        session.integration_id.as_opaque().as_str(),
                        encode_account_mode(session.account_mode),
                        encode_auth_state(session.auth_state),
                        i64::from(session.key_version),
                        session.encrypted_session_blob,
                        session.external_account_id,
                        session.updated_at_unix_ms,
                        encode_u64(next_gen),
                    ],
                )
                .map_err(|e| map_sqlite_error(&e))?;
                let mut updated = session.clone();
                updated.generation = next_gen;
                updated
            }
            (Some(_), None) | (None, Some(_)) => return Err(DurableStoreError::Conflict),
        };
        tx.commit().map_err(|e| map_sqlite_error(&e))?;
        Ok(stored)
    }

    fn bridge_account_session(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeAccountSession>, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        guard
            .query_row(
                "SELECT tenant_id,namespace_present,namespace_id,owner_principal_id,integration_id,account_mode,auth_state,key_version,encrypted_session_blob,external_account_id,updated_at_unix_ms,generation FROM bridge_account_sessions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str()
                ],
                decode_session_row,
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?
            .map(build_account_session)
            .transpose()
    }

    fn list_bridge_account_sessions_for_owner(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let mut stmt = guard
            .prepare("SELECT tenant_id,namespace_present,namespace_id,owner_principal_id,integration_id,account_mode,auth_state,key_version,encrypted_session_blob,external_account_id,updated_at_unix_ms,generation FROM bridge_account_sessions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 ORDER BY integration_id")
            .map_err(|e| map_sqlite_error(&e))?;
        let rows = stmt
            .query_map(
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str()
                ],
                decode_session_row,
            )
            .map_err(|e| map_sqlite_error(&e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(build_account_session(
                row.map_err(|e| map_sqlite_error(&e))?,
            )?);
        }
        Ok(out)
    }

    fn list_active_personal_bridge_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let mut stmt = guard
            .prepare("SELECT tenant_id,namespace_present,namespace_id,owner_principal_id,integration_id,account_mode,auth_state,key_version,encrypted_session_blob,external_account_id,updated_at_unix_ms,generation FROM bridge_account_sessions WHERE account_mode='personal' AND auth_state='active' ORDER BY tenant_id,namespace_present,namespace_id,owner_principal_id,integration_id LIMIT ?1")
            .map_err(|e| map_sqlite_error(&e))?;
        let rows = stmt
            .query_map(params![limit_i64], decode_session_row)
            .map_err(|e| map_sqlite_error(&e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(build_account_session(
                row.map_err(|e| map_sqlite_error(&e))?,
            )?);
        }
        Ok(out)
    }
}

impl SqliteLocalStore {
    /// Returns `true` when `owner_principal_id` owns at least one active personal-account bridge
    /// registration in `scope`.
    ///
    /// # Errors
    /// Returns explicit storage failures.
    pub fn personal_bridge_registration_owned_by(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
    ) -> Result<bool, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        guard
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM bridge_registrations r JOIN bridge_registration_accounts a USING(tenant_id,namespace_present,namespace_id,integration_id) WHERE r.tenant_id=?1 AND r.namespace_present=?2 AND r.namespace_id=?3 AND a.account_mode='personal' AND a.owner_principal_id=?4 AND r.state='active')",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                ],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| map_sqlite_error(&e))
    }

    /// Returns `true` when an accepted outbound bridge action of `integration_id` was assigned
    /// exactly `external_message_id` by the provider. Used to recognise the echo of a message
    /// that UCR itself sent, so it is not imported a second time.
    ///
    /// # Errors
    /// Returns explicit storage failures.
    /// Prunes excess `bridge_inbound_seen_v61` rows for one integration while preserving at least
    /// `min_retain.min(max_entries)` newest keys and capping total rows at `max_entries`.
    ///
    /// # Errors
    /// Returns explicit storage failures.
    pub fn prune_bridge_inbound_seen_for_integration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        max_entries: usize,
        min_retain: usize,
        max_age_ms: i64,
        now_unix_ms: i64,
    ) -> Result<usize, DurableStoreError> {
        let ns = namespace_storage_key(scope);
        let mut connection = self.lock_connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        let removed = prune_bridge_inbound_seen_in_tx(
            &tx,
            scope.tenant_id.as_opaque().as_str(),
            &ns,
            integration_id.as_opaque().as_str(),
            max_entries,
            min_retain,
            max_age_ms,
            now_unix_ms,
        )?;
        tx.commit().map_err(|e| map_sqlite_error(&e))?;
        Ok(removed)
    }

    /// Reconciles an owner-outgoing echo whose outbound bridge action was interrupted in the crash
    /// window between provider acceptance and recording `state = 'accepted'` (leaving the action in
    /// `in_flight` or `acceptance_unknown` with `external_message_id IS NULL`).
    ///
    /// Matches at most one unresolved outbound action together with one unmapped UCR-originated
    /// owner message in the same mapped external dialog with identical payload, atomically binds
    /// `external_event_id` to both records, and returns `Ok(true)` so the duplicate echo is
    /// suppressed without suppressing genuine separate messages sent directly from the external app.
    ///
    /// # Errors
    /// Returns explicit storage failures.
    pub fn reconcile_personal_outbound_echo(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_conversation_id: &[u8],
        external_event_id: &[u8],
        payload: &[u8],
    ) -> Result<bool, DurableStoreError> {
        if external_conversation_id.is_empty() || external_event_id.is_empty() {
            return Ok(false);
        }
        let namespace = namespace_storage_key(scope);
        let tenant = scope.tenant_id.as_opaque().as_str();
        let integration = integration_id.as_opaque().as_str();
        let owner = owner_principal_id.as_opaque().as_str();
        let mut connection = self.lock_connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        let conversation_id: Option<String> = tx
            .query_row(
                "SELECT g.conversation_id
                 FROM group_bridge_mappings m
                 JOIN groups g
                   ON g.tenant_id = m.tenant_id
                  AND g.namespace_present = m.namespace_present
                  AND g.namespace_id = m.namespace_id
                  AND g.group_id = m.group_id
                 WHERE m.tenant_id = ?1
                   AND m.namespace_present = ?2
                   AND m.namespace_id = ?3
                   AND m.integration_id = ?4
                   AND m.external_group_id = ?5",
                params![
                    tenant,
                    namespace.present,
                    namespace.value,
                    integration,
                    external_conversation_id,
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        let Some(conversation_id) = conversation_id else {
            return Ok(false);
        };
        let unresolved: Option<(String, Vec<u8>)> = tx
            .query_row(
                "SELECT action_id, generation
                 FROM bridge_actions
                 WHERE tenant_id = ?1
                   AND namespace_present = ?2
                   AND namespace_id = ?3
                   AND integration_id = ?4
                   AND state IN ('in_flight', 'acceptance_unknown')
                   AND external_message_id IS NULL
                 ORDER BY generation ASC, action_id ASC
                 LIMIT 1",
                params![tenant, namespace.present, namespace.value, integration],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        let Some((action_id, raw_generation)) = unresolved else {
            return Ok(false);
        };
        let candidate_message_id: Option<String> = tx
            .query_row(
                "SELECT m.message_id
                 FROM messages m
                 WHERE m.tenant_id = ?1
                   AND m.namespace_present = ?2
                   AND m.namespace_id = ?3
                   AND m.conversation_id = ?4
                   AND m.author_id = ?5
                   AND m.origin_integration_id IS NULL
                   AND m.content = ?6
                   AND NOT EXISTS (
                       SELECT 1 FROM message_external_mappings e
                       WHERE e.tenant_id = m.tenant_id
                         AND e.namespace_present = m.namespace_present
                         AND e.namespace_id = m.namespace_id
                         AND e.message_id = m.message_id
                         AND e.integration_id = ?7
                   )
                 ORDER BY m.logical_order ASC
                 LIMIT 1",
                params![
                    tenant,
                    namespace.present,
                    namespace.value,
                    conversation_id,
                    owner,
                    payload,
                    integration,
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        let Some(message_id) = candidate_message_id else {
            return Ok(false);
        };
        let next_generation = decode_u64(&raw_generation)?
            .checked_add(1)
            .ok_or(DurableStoreError::Corrupt)?;
        tx.execute(
            "INSERT INTO message_external_mappings (
                 tenant_id, namespace_present, namespace_id, message_id, integration_id, external_message_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                tenant,
                namespace.present,
                namespace.value,
                message_id,
                integration,
                external_event_id,
            ],
        )
        .map_err(|e| map_sqlite_error(&e))?;
        tx.execute(
            "UPDATE bridge_actions
             SET state = 'accepted', external_message_id = ?1, generation = ?2
             WHERE tenant_id = ?3
               AND namespace_present = ?4
               AND namespace_id = ?5
               AND action_id = ?6",
            params![
                external_event_id,
                encode_u64(next_generation),
                tenant,
                namespace.present,
                namespace.value,
                action_id,
            ],
        )
        .map_err(|e| map_sqlite_error(&e))?;
        tx.commit().map_err(|e| map_sqlite_error(&e))?;
        Ok(true)
    }

    pub fn bridge_action_accepted_external_message(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        external_message_id: &[u8],
    ) -> Result<bool, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        guard
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM bridge_actions WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND integration_id=?4 AND state='accepted' AND external_message_id=?5)",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    integration_id.as_opaque().as_str(),
                    external_message_id,
                ],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| map_sqlite_error(&e))
    }
}

impl BridgeExternalContactStore for SqliteLocalStore {
    fn upsert_bridge_external_contact(
        &self,
        contact: &BridgeExternalContact,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        ucr_protocol::validate_bridge_external_contact(contact)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let namespace = namespace_storage_key(&contact.scope);
        let peer_key = ucr_protocol::bridge_external_peer_key(&contact.external_peer_id);
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_error(&e))?;
        if load_registration_from(&tx, &contact.scope, &contact.integration_id)?.is_none() {
            return Err(DurableStoreError::PermissionDenied);
        }
        let existing: Option<(Vec<u8>, Option<String>, i64)> = tx
            .query_row(
                "SELECT external_peer_id, display_name, updated_at_unix_ms FROM bridge_external_contacts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5 AND external_peer_key=?6",
                params![
                    contact.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    contact.owner_principal_id.as_opaque().as_str(),
                    contact.integration_id.as_opaque().as_str(),
                    peer_key.as_slice()
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        let status = if let Some((existing_id, existing_name, existing_ts)) = existing {
            if existing_id == contact.external_peer_id
                && existing_name == contact.display_name
                && existing_ts == contact.updated_at_unix_ms
            {
                DurableRecordStatus::Duplicate
            } else {
                tx.execute(
                    "UPDATE bridge_external_contacts SET external_peer_id=?7, display_name=?8, updated_at_unix_ms=?9 WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5 AND external_peer_key=?6",
                    params![
                        contact.scope.tenant_id.as_opaque().as_str(),
                        namespace.present,
                        namespace.value,
                        contact.owner_principal_id.as_opaque().as_str(),
                        contact.integration_id.as_opaque().as_str(),
                        peer_key.as_slice(),
                        contact.external_peer_id,
                        contact.display_name,
                        contact.updated_at_unix_ms,
                    ],
                )
                .map_err(|e| map_sqlite_error(&e))?;
                DurableRecordStatus::Persisted
            }
        } else {
            tx.execute(
                "INSERT INTO bridge_external_contacts VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    contact.scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    contact.owner_principal_id.as_opaque().as_str(),
                    contact.integration_id.as_opaque().as_str(),
                    peer_key.as_slice(),
                    contact.external_peer_id,
                    contact.display_name,
                    contact.updated_at_unix_ms,
                ],
            )
            .map_err(|e| map_sqlite_error(&e))?;
            DurableRecordStatus::Persisted
        };
        tx.commit().map_err(|e| map_sqlite_error(&e))?;
        Ok(status)
    }

    fn bridge_external_contact(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_peer_id: &[u8],
    ) -> Result<Option<BridgeExternalContact>, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let peer_key = ucr_protocol::bridge_external_peer_key(external_peer_id);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let row: Option<(Vec<u8>, Option<String>, i64)> = guard
            .query_row(
                "SELECT external_peer_id, display_name, updated_at_unix_ms FROM bridge_external_contacts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5 AND external_peer_key=?6",
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str(),
                    peer_key.as_slice()
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_error(&e))?;
        Ok(row.map(
            |(peer_id, display_name, updated_at_unix_ms)| BridgeExternalContact {
                scope: scope.clone(),
                owner_principal_id: owner_principal_id.clone(),
                integration_id: integration_id.clone(),
                external_peer_id: peer_id,
                display_name,
                updated_at_unix_ms,
            },
        ))
    }

    fn list_bridge_external_contacts(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        limit: usize,
    ) -> Result<Vec<BridgeExternalContact>, DurableStoreError> {
        let namespace = namespace_storage_key(scope);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let guard = self
            .connection
            .lock()
            .map_err(|_| DurableStoreError::Internal)?;
        let mut stmt = guard
            .prepare("SELECT external_peer_id, display_name, updated_at_unix_ms FROM bridge_external_contacts WHERE tenant_id=?1 AND namespace_present=?2 AND namespace_id=?3 AND owner_principal_id=?4 AND integration_id=?5 ORDER BY external_peer_id LIMIT ?6")
            .map_err(|e| map_sqlite_error(&e))?;
        let rows = stmt
            .query_map(
                params![
                    scope.tenant_id.as_opaque().as_str(),
                    namespace.present,
                    namespace.value,
                    owner_principal_id.as_opaque().as_str(),
                    integration_id.as_opaque().as_str(),
                    limit_i64
                ],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .map_err(|e| map_sqlite_error(&e))?;
        let mut out = Vec::new();
        for row in rows {
            let (external_peer_id, display_name, updated_at_unix_ms) =
                row.map_err(|e| map_sqlite_error(&e))?;
            out.push(BridgeExternalContact {
                scope: scope.clone(),
                owner_principal_id: owner_principal_id.clone(),
                integration_id: integration_id.clone(),
                external_peer_id,
                display_name,
                updated_at_unix_ms,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SQLITE_SCHEMA_V26, SQLITE_SCHEMA_VERSION, message_store::tests::TestDb};
    use ucr_core::{BridgeActionStore, BridgeRegistrationStore, StorageProvider};
    use ucr_model::{
        BridgeActionId, BridgeActionRecord, BridgeActionState, BridgeCapability,
        BridgeDataPermission, BridgeProviderManifest, BridgeRegistration, BridgeRegistrationState,
        IntegrationId, NamespaceId, OpaqueId, ProtocolVersion, TenantId, TenantScope,
    };
    use ucr_protocol::BRIDGE_SDK_VERSION;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("test id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("bridge-tenant")),
            namespace_id: Some(NamespaceId::from_opaque(oid("bridge-namespace"))),
        }
    }

    fn integration(value: &str) -> IntegrationId {
        IntegrationId::from_opaque(oid(value))
    }

    fn manifest(capabilities: Vec<BridgeCapability>) -> BridgeProviderManifest {
        BridgeProviderManifest {
            provider_id: "vendor.reference.bridge".to_owned(),
            sdk_min: BRIDGE_SDK_VERSION,
            sdk_max: BRIDGE_SDK_VERSION,
            protocol_min: ProtocolVersion::new(1, 0),
            protocol_max: ProtocolVersion::new(1, 0),
            capabilities,
            permissions: vec![
                BridgeDataPermission::MessageContent,
                BridgeDataPermission::InboundEvents,
            ],
            extensions: vec![],
        }
    }

    fn registration(id: &str, capabilities: Vec<BridgeCapability>) -> BridgeRegistration {
        BridgeRegistration {
            scope: scope(),
            integration_id: integration(id),
            manifest: manifest(capabilities),
            state: BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Bot,
            owner_principal_id: None,
        }
    }

    fn action(
        id: &str,
        integration_id: &IntegrationId,
        capability: BridgeCapability,
    ) -> BridgeActionRecord {
        BridgeActionRecord {
            scope: scope(),
            action_id: BridgeActionId::from_opaque(oid(id)),
            integration_id: integration_id.clone(),
            capability,
            fingerprint: [0x5a; 32],
            state: BridgeActionState::Prepared,
            acceptance: None,
            generation: 1,
        }
    }

    fn provider_acceptance(id: &[u8]) -> BridgeProviderAcceptance {
        BridgeProviderAcceptance {
            external_message_id: Some(id.to_vec()),
            degradation: None,
        }
    }

    #[test]
    fn ingress_checkpoint_reopens_and_rejects_redefined_event() {
        use ucr_core::BridgeIngressStore;
        use ucr_model::{BridgeEventCursor, BridgeEventPage, BridgeInboundEvent};
        let db = TestDb::new();
        let reg = registration("ingress-restart", vec![BridgeCapability::Text]);
        let page = BridgeEventPage {
            events: vec![BridgeInboundEvent {
                scope: reg.scope.clone(),
                integration_id: reg.integration_id.clone(),
                external_event_id: b"event".to_vec(),
                external_conversation_id: b"chat".to_vec(),
                external_actor_id: None,
                capability: BridgeCapability::Text,
                payload: b"hello".to_vec(),
                occurred_at_unix_ms: 1_700_000_000_000,
            }],
            next_cursor: Some(BridgeEventCursor {
                token: b"1".to_vec(),
            }),
        };
        {
            let store = SqliteLocalStore::open(db.path()).expect("open");
            store.install_bridge_registration(&reg).expect("register");
            let initial = store
                .bridge_ingress_checkpoint(&reg.scope, &reg.integration_id)
                .expect("initial");
            assert_eq!(
                store.commit_bridge_ingress(&reg, &initial, &page, false),
                Ok(page.clone())
            );
        }
        let store = SqliteLocalStore::open(db.path()).expect("reopen");
        let checkpoint = store
            .bridge_ingress_checkpoint(&reg.scope, &reg.integration_id)
            .expect("checkpoint");
        assert_eq!(checkpoint.cursor, page.next_cursor);
        let mut changed = page.clone();
        changed.events[0].payload = b"changed".to_vec();
        changed.next_cursor = Some(BridgeEventCursor {
            token: b"2".to_vec(),
        });
        assert_eq!(
            store.commit_bridge_ingress(&reg, &checkpoint, &changed, false),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.bridge_ingress_checkpoint(&reg.scope, &reg.integration_id),
            Ok(checkpoint.clone())
        );
        let gap = BridgeEventPage {
            events: vec![],
            next_cursor: Some(BridgeEventCursor {
                token: b"3".to_vec(),
            }),
        };
        store
            .commit_bridge_ingress(&reg, &checkpoint, &gap, true)
            .expect("gap");
        assert_eq!(
            store
                .bridge_ingress_checkpoint(&reg.scope, &reg.integration_id)
                .expect("gap checkpoint")
                .history_gaps,
            1
        );
    }

    #[test]
    fn bridge_registration_and_action_lifecycle_survive_restart() {
        let db = TestDb::new();
        let integration_id = integration("bridge-restart");
        let action_id = BridgeActionId::from_opaque(oid("bridge-action-restart"));
        {
            let store = SqliteLocalStore::open(db.path()).expect("open store");
            let registration = registration("bridge-restart", vec![BridgeCapability::Text]);
            assert_eq!(
                store.install_bridge_registration(&registration),
                Ok(DurableRecordStatus::Persisted)
            );
            assert_eq!(
                store.install_bridge_registration(&registration),
                Ok(DurableRecordStatus::Duplicate)
            );
            let record = action(
                "bridge-action-restart",
                &integration_id,
                BridgeCapability::Text,
            );
            assert_eq!(
                store.prepare_bridge_action(&record),
                Ok(DurableRecordStatus::Persisted)
            );
            assert_eq!(
                store.transition_bridge_action(
                    &scope(),
                    &action_id,
                    1,
                    BridgeActionState::Prepared,
                    BridgeActionState::InFlight,
                    None,
                ),
                Ok(DurableRecordStatus::Persisted)
            );
            assert_eq!(
                store.transition_bridge_action(
                    &scope(),
                    &action_id,
                    2,
                    BridgeActionState::InFlight,
                    BridgeActionState::Accepted,
                    Some(&provider_acceptance(b"provider-message-1")),
                ),
                Ok(DurableRecordStatus::Persisted)
            );
        }
        let reopened = SqliteLocalStore::open(db.path()).expect("reopen store");
        assert_eq!(reopened.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        let registration = reopened
            .bridge_registration(&scope(), &integration_id)
            .expect("read registration")
            .expect("registration exists");
        assert_eq!(registration.state, BridgeRegistrationState::Active);
        assert_eq!(registration.generation, 1);
        let record = reopened
            .bridge_action(&scope(), &action_id)
            .expect("read action")
            .expect("action exists");
        assert_eq!(record.state, BridgeActionState::Accepted);
        assert_eq!(record.generation, 3);
        assert_eq!(
            record
                .acceptance
                .as_ref()
                .and_then(|value| value.external_message_id.as_deref()),
            Some(b"provider-message-1".as_slice())
        );
        assert_eq!(
            reopened.transition_bridge_action(
                &scope(),
                &action_id,
                2,
                BridgeActionState::InFlight,
                BridgeActionState::Accepted,
                Some(&provider_acceptance(b"provider-message-1")),
            ),
            Ok(DurableRecordStatus::Duplicate)
        );
    }

    #[test]
    fn disabled_or_unsupported_bridge_cannot_start_provider_action() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let integration_id = integration("bridge-disabled");
        let registration = registration("bridge-disabled", vec![BridgeCapability::Text]);
        store
            .install_bridge_registration(&registration)
            .expect("install registration");
        let unsupported = action(
            "bridge-action-unsupported",
            &integration_id,
            BridgeCapability::Video,
        );
        assert_eq!(
            store.prepare_bridge_action(&unsupported),
            Err(DurableStoreError::PermissionDenied)
        );
        assert_eq!(
            store.transition_bridge_registration(
                &scope(),
                &integration_id,
                1,
                BridgeRegistrationState::Disabled,
            ),
            Ok(DurableRecordStatus::Persisted)
        );
        let disabled = action(
            "bridge-action-disabled",
            &integration_id,
            BridgeCapability::Text,
        );
        assert_eq!(
            store.prepare_bridge_action(&disabled),
            Err(DurableStoreError::PermissionDenied)
        );
    }

    #[test]
    fn revoked_registration_and_unknown_acceptance_are_terminal() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(db.path()).expect("open store");
        let integration_id = integration("bridge-terminal");
        store
            .install_bridge_registration(&registration(
                "bridge-terminal",
                vec![BridgeCapability::Text],
            ))
            .expect("install registration");
        let action_id = BridgeActionId::from_opaque(oid("bridge-action-unknown"));
        store
            .prepare_bridge_action(&action(
                "bridge-action-unknown",
                &integration_id,
                BridgeCapability::Text,
            ))
            .expect("prepare action");
        store
            .transition_bridge_action(
                &scope(),
                &action_id,
                1,
                BridgeActionState::Prepared,
                BridgeActionState::InFlight,
                None,
            )
            .expect("start action");
        store
            .transition_bridge_action(
                &scope(),
                &action_id,
                2,
                BridgeActionState::InFlight,
                BridgeActionState::AcceptanceUnknown,
                None,
            )
            .expect("record ambiguity");
        assert_eq!(
            store.transition_bridge_action(
                &scope(),
                &action_id,
                3,
                BridgeActionState::AcceptanceUnknown,
                BridgeActionState::InFlight,
                None,
            ),
            Err(DurableStoreError::InvalidRecord)
        );
        store
            .transition_bridge_registration(
                &scope(),
                &integration_id,
                1,
                BridgeRegistrationState::Revoked,
            )
            .expect("revoke registration");
        assert_eq!(
            store.transition_bridge_registration(
                &scope(),
                &integration_id,
                2,
                BridgeRegistrationState::Active,
            ),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn migration_v26_to_v27_invents_no_bridge_state() {
        let db = TestDb::new();
        {
            let store = SqliteLocalStore::open(db.path()).expect("create current store");
            assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        }
        {
            let connection = rusqlite::Connection::open(db.path()).expect("open raw sqlite");
            crate::test_remove_v27_objects(&connection).expect("remove v27 objects");
            connection
                .pragma_update(None, "user_version", SQLITE_SCHEMA_V26)
                .expect("downgrade schema marker to v26");
        }
        let migrated = SqliteLocalStore::open(db.path()).expect("migrate v26 to v27");
        assert_eq!(migrated.schema_version(), Ok(SQLITE_SCHEMA_VERSION));
        assert_eq!(
            migrated.bridge_registration(&scope(), &integration("missing")),
            Ok(None)
        );
        assert_eq!(
            migrated.bridge_action(
                &scope(),
                &BridgeActionId::from_opaque(oid("missing-action")),
            ),
            Ok(None)
        );
    }
}
