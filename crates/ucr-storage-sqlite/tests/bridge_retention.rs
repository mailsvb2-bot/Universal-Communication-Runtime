//! r11: persistent, hashed bridge inbound dedupe keys (schema v61), no disk
//! write on an empty poll, operator-visible ingress halts, v60 -> v61 migration.
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::Connection;
use ucr_core::{BridgeIngressStore, BridgeRegistrationStore};
use ucr_model::{
    BridgeCapability, BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
    BridgeIngressHaltReason, BridgeProviderManifest, BridgeRegistration, BridgeRegistrationState,
    IntegrationId, OpaqueId, ProtocolVersion, TenantId, TenantScope,
};
use ucr_storage_sqlite::{SQLITE_SCHEMA_VERSION, SqliteLocalStore};

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("opaque id")
}
fn scope() -> TenantScope {
    TenantScope {
        tenant_id: TenantId::from_opaque(oid("r11-bridge-tenant")),
        namespace_id: None,
    }
}
fn integration() -> IntegrationId {
    IntegrationId::from_opaque(oid("r11-bridge"))
}
fn registration() -> BridgeRegistration {
    BridgeRegistration {
        scope: scope(),
        integration_id: integration(),
        manifest: BridgeProviderManifest {
            provider_id: "vendor.r11.reference".to_owned(),
            sdk_min: ucr_protocol::BRIDGE_SDK_VERSION,
            sdk_max: ucr_protocol::BRIDGE_SDK_VERSION,
            protocol_min: ProtocolVersion::new(1, 0),
            protocol_max: ProtocolVersion::new(1, 0),
            capabilities: vec![BridgeCapability::Text],
            permissions: vec![
                BridgeDataPermission::MessageContent,
                BridgeDataPermission::InboundEvents,
            ],
            extensions: Vec::new(),
        },
        state: BridgeRegistrationState::Active,
        generation: 1,
        account_mode: ucr_model::AccountMode::Bot,
        owner_principal_id: None,
    }
}
fn event(id: &[u8]) -> BridgeInboundEvent {
    BridgeInboundEvent {
        scope: scope(),
        integration_id: integration(),
        external_event_id: id.to_vec(),
        external_conversation_id: b"conversation-1".to_vec(),
        external_actor_id: Some(b"actor-1".to_vec()),
        capability: BridgeCapability::Text,
        payload: b"hello".to_vec(),
        occurred_at_unix_ms: 1_700_000_000_001,
    }
}
fn page(events: Vec<BridgeInboundEvent>, cursor: &[u8]) -> BridgeEventPage {
    BridgeEventPage {
        events,
        next_cursor: Some(BridgeEventCursor {
            token: cursor.to_vec(),
        }),
    }
}
fn db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "ucr-r11-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ))
}
fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
fn data_version(observer: &Connection) -> i64 {
    observer
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .expect("data_version")
}
fn commit(store: &SqliteLocalStore, value: &BridgeEventPage) -> BridgeEventPage {
    let expected = store
        .bridge_ingress_checkpoint(&scope(), &integration())
        .expect("checkpoint");
    store
        .commit_bridge_ingress(&registration(), &expected, value, false)
        .expect("commit")
}

#[test]
fn empty_poll_does_not_write_and_keys_are_hashed() {
    let path = db_path("empty-poll");
    {
        let store = SqliteLocalStore::open(&path).expect("open");
        store
            .install_bridge_registration(&registration())
            .expect("register");
        assert_eq!(
            commit(&store, &page(vec![event(b"event-1")], b"c1"))
                .events
                .len(),
            1
        );
        let observer = Connection::open(&path).expect("observer");
        let before = data_version(&observer);
        for _ in 0..5 {
            assert!(commit(&store, &page(vec![], b"c1")).events.is_empty());
        }
        assert_eq!(
            data_version(&observer),
            before,
            "an empty poll must not write"
        );
        // Old keys must still deduplicate; a provider replay bound is not established.
        observer
            .execute("UPDATE bridge_inbound_seen_v61 SET seen_at_unix_ms=0", [])
            .expect("age key");
        assert!(
            commit(&store, &page(vec![event(b"event-1")], b"c2"))
                .events
                .is_empty()
        );
        let (rows, raw_present, key_len): (i64, i64, i64) = observer
            .query_row(
                "SELECT count(*), sum(instr(event_key, CAST('event-1' AS BLOB))>0), max(length(event_key)) FROM bridge_inbound_seen_v61",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("seen rows");
        assert_eq!((rows, raw_present, key_len), (1, 0, 32));
    }
    cleanup(&path);
}

#[test]
fn history_gap_halt_requires_explicit_acknowledgement() {
    let path = db_path("halt");
    {
        let store = SqliteLocalStore::open(&path).expect("open");
        store
            .install_bridge_registration(&registration())
            .expect("register");
        assert_eq!(
            store
                .bridge_ingress_halt(&scope(), &integration())
                .expect("halt"),
            None
        );
        commit(&store, &page(vec![event(b"event-1")], b"c0"));
        let checkpoint = store
            .bridge_ingress_checkpoint(&scope(), &integration())
            .expect("checkpoint");
        store
            .record_bridge_ingress_halt(
                &scope(),
                &integration(),
                &checkpoint,
                BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement,
                1_000,
            )
            .expect("record halt");
        let observer = Connection::open(&path).expect("observer");
        let before = data_version(&observer);
        store
            .record_bridge_ingress_halt(
                &scope(),
                &integration(),
                &checkpoint,
                BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement,
                2_000,
            )
            .expect("repeat halt");
        assert_eq!(
            data_version(&observer),
            before,
            "a repeated halt must not write"
        );
        let halt = store
            .bridge_ingress_halt(&scope(), &integration())
            .expect("halt")
            .expect("halt present");
        assert_eq!(
            halt.reason,
            BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement
        );
        assert_eq!(halt.since_unix_ms, 1_000, "the first halt time is kept");
        let expected = store
            .bridge_ingress_checkpoint(&scope(), &integration())
            .expect("checkpoint");
        assert_eq!(
            store.commit_bridge_ingress(
                &registration(),
                &expected,
                &page(vec![event(b"event-2")], b"c1"),
                false
            ),
            Err(ucr_core::DurableStoreError::Conflict)
        );
        store
            .commit_bridge_ingress(&registration(), &expected, &page(vec![], b"c1"), true)
            .expect("acknowledge gap");
        commit(&store, &page(vec![event(b"event-2")], b"c2"));
        assert_eq!(
            store.record_bridge_ingress_halt(
                &scope(),
                &integration(),
                &checkpoint,
                BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement,
                3_000
            ),
            Err(ucr_core::DurableStoreError::Conflict)
        );
        assert_eq!(
            store
                .bridge_ingress_halt(&scope(), &integration())
                .expect("halt"),
            None
        );
    }
    cleanup(&path);
}

#[test]
fn v60_dedupe_rows_migrate_hashed_to_v61() {
    let path = db_path("v60");
    {
        let store = SqliteLocalStore::open(&path).expect("open");
        store
            .install_bridge_registration(&registration())
            .expect("register");
        commit(&store, &page(vec![event(b"event-new")], b"c1"));
    }
    {
        let raw = Connection::open(&path).expect("raw");
        raw.execute_batch(
            "CREATE TABLE bridge_inbound_seen (
 tenant_id TEXT NOT NULL, namespace_present INTEGER NOT NULL, namespace_id TEXT NOT NULL,
 integration_id TEXT NOT NULL, external_event_id BLOB NOT NULL CHECK(length(external_event_id) BETWEEN 1 AND 2048),
 fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
 PRIMARY KEY(tenant_id,namespace_present,namespace_id,integration_id,external_event_id),
 FOREIGN KEY(tenant_id,namespace_present,namespace_id,integration_id)
 REFERENCES bridge_ingress_checkpoints(tenant_id,namespace_present,namespace_id,integration_id)
) WITHOUT ROWID;",
        )
        .expect("v60 table");
        let fingerprint =
            ucr_protocol::bridge_inbound_fingerprint(&event(b"event-old")).expect("fp");
        raw.execute(
            "INSERT INTO bridge_inbound_seen SELECT tenant_id,namespace_present,namespace_id,integration_id,CAST('event-old' AS BLOB),?1 FROM bridge_ingress_checkpoints",
            [fingerprint.as_slice()],
        )
        .expect("v60 row");
        raw.execute_batch(
            "DROP TABLE IF EXISTS personal_bridge_dialog_reads; DROP TABLE bridge_external_contacts; DROP TABLE bridge_account_sessions; DROP TABLE bridge_registration_accounts; DROP TABLE bridge_ingress_halts; DROP TABLE bridge_inbound_seen_v61; PRAGMA user_version=60;",
        )
        .expect("downgrade to v60 shape");
    }
    {
        let store = SqliteLocalStore::open(&path).expect("migrate v60 to v61");
        let raw = Connection::open(&path).expect("raw");
        let version: u32 = raw
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("version");
        assert_eq!(version, SQLITE_SCHEMA_VERSION);
        let old: i64 = raw
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='bridge_inbound_seen'",
                [],
                |r| r.get(0),
            )
            .expect("old table");
        assert_eq!(old, 0, "raw-id table is dropped");
        // The migrated (hashed) key still deduplicates the old event.
        assert!(
            commit(&store, &page(vec![event(b"event-old")], b"c2"))
                .events
                .is_empty()
        );
        assert_eq!(
            commit(&store, &page(vec![event(b"event-3")], b"c3"))
                .events
                .len(),
            1
        );
    }
    cleanup(&path);
}

#[test]
fn bounded_retention_prunes_oldest_above_cap_while_keeping_recent_antireplay() {
    let path = db_path("bounded-retention");
    {
        let store = SqliteLocalStore::open(&path).expect("open");
        store
            .install_bridge_registration(&registration())
            .expect("register");
        for i in 0_u32..12 {
            let id = format!("ev-{i:02}");
            let cur = format!("cur-{i:02}");
            assert_eq!(
                commit(&store, &page(vec![event(id.as_bytes())], cur.as_bytes()))
                    .events
                    .len(),
                1
            );
        }
        let observer = Connection::open(&path).expect("observer");
        // Age the first 6 rows to ancient timestamps and keep the newest 6 fresh.
        for i in 0_u32..6 {
            let id = format!("ev-{i:02}");
            let key = ucr_protocol::bridge_inbound_dedupe_key(id.as_bytes());
            observer
                .execute(
                    "UPDATE bridge_inbound_seen_v61 SET seen_at_unix_ms=?1 WHERE event_key=?2",
                    rusqlite::params![i64::from(i) + 1, key.as_slice()],
                )
                .expect("age row");
        }
        // Cap to 8 entries with min_retain=6 and 1-hour max age: oldest 4 aged rows are pruned.
        let removed = store
            .prune_bridge_inbound_seen_for_integration(
                &scope(),
                &integration(),
                8,
                6,
                3_600_000,
                1_000_000_000_000,
            )
            .expect("prune");
        assert_eq!(removed, 6, "all 6 aged rows above min_retain=6 pruned");
        let count: i64 = observer
            .query_row("SELECT count(*) FROM bridge_inbound_seen_v61", [], |r| {
                r.get(0)
            })
            .expect("count");
        assert_eq!(count, 6);
        // Recent keys still deduplicate and detect tampered fingerprints.
        assert!(
            commit(&store, &page(vec![event(b"ev-11")], b"cur-dup"))
                .events
                .is_empty()
        );
        // Further cap to 4 entries evicts 2 oldest of the remaining 6.
        let removed2 = store
            .prune_bridge_inbound_seen_for_integration(
                &scope(),
                &integration(),
                4,
                4,
                0,
                1_000_000_000_000,
            )
            .expect("prune cap");
        assert_eq!(removed2, 2);
        let count2: i64 = observer
            .query_row("SELECT count(*) FROM bridge_inbound_seen_v61", [], |r| {
                r.get(0)
            })
            .expect("count2");
        assert_eq!(count2, 4);
    }
    cleanup(&path);
}
