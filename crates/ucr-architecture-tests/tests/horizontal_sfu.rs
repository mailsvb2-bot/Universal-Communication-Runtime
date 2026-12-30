use std::{fs, path::PathBuf};

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    fs::read_to_string(workspace().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

#[test]
fn horizontal_sfu_placement_remains_ephemeral_and_non_authoritative() {
    let sfu = read("crates/ucr-sfu/src/lib.rs");
    let spec = read("spec/sfu.md");

    assert!(sfu.contains("pub struct SfuClusterDirectory"));
    assert!(sfu.contains("pub struct SfuNodeDescriptor"));
    assert!(sfu.contains("pub enum SfuNodeState"));
    assert!(sfu.contains("pub fn place_session"));
    assert!(sfu.contains("pub fn mark_draining"));
    assert!(sfu.contains("pub fn release_session"));
    assert!(sfu.contains("reservations: BTreeMap<String, u32>"));
    assert!(sfu.contains("pub struct SfuNodeCapacitySnapshot"));
    assert!(sfu.contains("pub fn nodes_with_capacity"));
    assert!(sfu.contains("active_sessions"));
    assert!(sfu.contains("u64::from(self.reserved_sessions"));
    assert!(sfu.contains("placement_score"));
    assert!(spec.contains("Horizontal placement foundation"));
    assert!(spec.contains("Worker heartbeat"));
    assert!(spec.contains("coordinator reservations"));

    for forbidden in [
        "ConferenceStore",
        "DeliveryStore",
        "RecordingStore",
        "MessageStore",
        "GroupStore for SfuClusterDirectory",
    ] {
        assert!(
            !sfu.contains(forbidden),
            "horizontal placement gained forbidden canonical ownership: {forbidden}"
        );
    }
}

#[test]
fn horizontal_sfu_operator_control_wires_heartbeat_list_and_drain_without_public_claim() {
    let operator = read("proto/ucr/v1/operator_runtime.proto");
    let api = read("crates/ucr-api-grpc/src/operator_runtime_service.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let spec = read("spec/sfu.md");
    let spec_words = spec.split_whitespace().collect::<Vec<_>>().join(" ");

    for rpc in ["HeartbeatSfuNode", "DrainSfuNode", "ListSfuNodes"] {
        assert!(operator.contains(rpc), "missing operator SFU RPC {rpc}");
    }
    assert!(operator.contains("endpoint_ip"));
    assert!(operator.contains("endpoint_port"));
    assert!(operator.contains("reserved_sessions"));
    assert!(operator.contains("effective_sessions"));
    assert!(api.contains("OperatorSfuClusterControl"));
    assert!(runtime.contains("sfu_cluster: Some"));
    assert!(runtime.contains("SfuClusterDirectory::default()"));
    assert!(runtime.contains("heartbeat_sfu_node"));
    assert!(runtime.contains("prune_expired_nodes"));
    assert!(runtime.contains("mark_draining"));
    assert!(spec.contains("Workers must re-register after process restart"));
    assert!(spec.contains("`ResolveNode` separately resolves"));
    assert!(spec_words.contains("receiving network boundary is now concrete"));
    assert!(spec_words.contains("outbound node client tied to `SfuPlacementService.ResolveNode`"));
}

#[test]
fn horizontal_sfu_capability_stays_fail_closed_until_transport_is_wired() {
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let spec = read("spec/universal-conference-api.md");

    assert!(runtime.contains("horizontal_sfu: false"));
    assert!(spec.contains(
        "Recording and horizontal-SFU remain false until corresponding providers are wired"
    ));
}

#[test]
fn horizontal_sfu_node_media_contract_is_private_ciphertext_only_and_non_authoritative() {
    let sfu_proto = read("proto/ucr/v1/sfu.proto");
    let spec = read("spec/sfu.md");
    let spec_words = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    let adr = read("docs/adr/0113-horizontal-sfu-node-media-infrastructure-trust.md");
    let universal = read("proto/ucr/v1/universal_conference.proto");
    let realtime = read("proto/ucr/v1/realtime.proto");

    assert!(sfu_proto.contains("service SfuNodeMediaService"));
    assert!(sfu_proto.contains("rpc ForwardEncrypted(stream SfuNodeEncryptedMedia)"));
    assert!(sfu_proto.contains("SfuForwardTarget target = 2"));
    assert!(sfu_proto.contains("SfuForwardEnvelope envelope = 3"));
    assert!(sfu_proto.contains("SFU_NODE_FORWARD_STATUS_BACKPRESSURE"));
    assert!(spec_words.contains("private mTLS node listener for this exact service"));
    assert!(spec_words.contains("explicitly configured client CA roots"));
    assert!(spec.contains("not canonical Delivery"));
    assert!(adr.contains("Status: Accepted"));
    assert!(adr.contains("not UCR"));
    assert!(adr.contains("tenant Service Accounts"));

    for forbidden in [
        "plaintext_media",
        "media_private_key",
        "traffic_key",
        "service_credential_secret",
        "join_token",
    ] {
        assert!(
            !sfu_proto.contains(forbidden),
            "private SFU node wire gained forbidden secret/plaintext field: {forbidden}"
        );
    }
    assert!(!universal.contains("SfuNodeMediaService"));
    assert!(!realtime.contains("SfuNodeMediaService"));
}

#[test]
fn horizontal_sfu_node_identity_does_not_reuse_tenant_machine_auth() {
    let adr = read("docs/adr/0113-horizontal-sfu-node-media-infrastructure-trust.md");
    let machine_token = read("crates/ucr-crypto/src/machine_token.rs");

    assert!(machine_token.contains("PrincipalKind::ServiceAccount"));
    assert!(machine_token.contains("tenant_id"));
    assert!(
        adr.contains("machine access tokens authenticate tenant-scoped canonical Service Accounts")
    );
    assert!(adr.contains("infrastructure node identity"));
}

#[test]
fn horizontal_sfu_node_media_service_requires_tls_peer_and_revalidates_canonical_media() {
    let api = read("crates/ucr-api-grpc/src/sfu_node_media_service.rs");
    let manifest = read("crates/ucr-api-grpc/Cargo.toml");

    assert!(manifest.contains("\"tls-ring\""));
    assert!(api.contains("require_mtls_peer(&request)?;"));
    assert!(api.contains(".peer_certs()"));
    assert!(api.contains("SfuRuntime::new"));
    assert!(api.contains("forward_selected"));
    assert!(api.contains("PreparedGroupMediaE2eeCapabilities"));
    assert!(api.contains("PreparedSfuCapabilities"));
    assert!(api.contains("SFU_NODE_RECEIPT_CHANNEL_CAPACITY"));
    assert!(api.contains("SfuForwardSinkError::Backpressure"));
    assert!(api.contains("Status::unauthenticated"));
    assert!(!api.contains("MachineAccessToken"));
    assert!(!api.contains("ServiceCredentialSecret"));
}

#[test]
fn horizontal_sfu_async_handoff_separates_validation_from_transport_acceptance() {
    let sfu = read("crates/ucr-sfu/src/lib.rs");
    let conference = read("crates/ucr-conference/src/lib.rs");
    let spec = read("spec/sfu.md");

    assert!(sfu.contains("pub struct SfuValidatedForwardBatch"));
    assert!(sfu.contains("pub fn prepare_forward_selected"));
    assert!(sfu.contains("pub fn dispatch_validated_forward_batch"));
    assert!(sfu.contains("envelope: SfuForwardEnvelope"));
    assert!(sfu.contains("targets: Vec<SfuForwardTarget>"));
    assert!(conference.contains("pub fn prepare_forward"));
    assert!(conference.contains("Result<Option<SfuValidatedForwardBatch>, ConferenceError>"));
    assert!(conference.contains("self.subscribers_for_source"));
    assert!(conference.contains("dispatch_validated_forward_batch(&sfu, &batch, sink)"));
    assert!(spec.contains("immutable validated forward batch"));
    assert!(spec.contains("canonical Conference subscription selection"));
    assert!(spec.contains("local queue admission"));
    assert!(spec.contains("remote `Accepted`"));
}

#[test]
fn horizontal_sfu_remote_ingress_rechecks_authority_and_stale_receipts_fail_closed() {
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let node = read("crates/ucr-api-grpc/src/sfu_node_media_service.rs");

    // The remote node must independently validate current canonical media
    // authority at ingress, rather than trusting the source node's batch.
    assert!(node.contains("let runtime = SfuRuntime::new("));
    assert!(node.contains("runtime.forward_selected("));

    // An async remote receipt cannot promote a session to media-ready after
    // its Call, Device, durable Join grant or realtime lease was revoked.
    let receipt = realtime
        .find("let outcome = router.forward_validated_batch(&batch).await?;")
        .expect("horizontal SFU receipt boundary");
    let ready = realtime[receipt..]
        .find("self.append_attendance(&transition)?;")
        .expect("media-ready attendance boundary");
    let completion = &realtime[receipt..receipt + ready];
    assert!(completion.contains("self.require_live_transport_claims(claims)?;"));
    assert!(completion.contains(".require_active_session(claims, self.now()?)"));
}

#[test]
fn local_sfu_sink_acceptance_is_held_inside_revision_fence_before_media_ready() {
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let local = realtime
        .split("    pub fn forward_authenticated_e2ee_media(")
        .nth(1)
        .expect("local encrypted SFU media route");
    let revision = local
        .find("let expected_authorization_revision =")
        .expect("preflight authorization revision");
    let preflight = local
        .find("self.require_live_transport_claims(claims)?;")
        .expect("live signed Join and Device preflight");
    let dispatch = local
        .find("dispatch_validated_forward_batch_at_revision(")
        .expect("revision-fenced local SFU sink boundary");
    let ready = local
        .find(".mark_media_ready(claims, self.now()?)")
        .expect("local media-ready transition");
    assert!(revision < preflight && preflight < dispatch && dispatch < ready);

    let completion = &local[dispatch..ready];
    assert!(completion.contains("expected_authorization_revision"));
    assert!(completion.contains("sink,"));
    assert!(completion.contains("self.require_live_transport_claims(claims)?;"));
    assert!(completion.contains(".require_active_session(claims, self.now()?)"));

    let sfu = read("crates/ucr-sfu/src/lib.rs");
    let fence = sfu
        .split("pub fn dispatch_validated_forward_batch_at_revision<")
        .nth(1)
        .expect("canonical SFU revision-fenced dispatcher");
    let fence = fence
        .split("\nfn validate_selected_recipients(")
        .next()
        .expect("bounded dispatcher implementation");
    assert!(fence.contains(".with_authorization_revision_fence(expected_revision, &mut ||"));
    let prepare = fence
        .find("sink.prepare_forward(target, &batch.envelope)")
        .expect("side-effect-free transport preparation");
    let revalidate = fence
        .find("runtime.prepare_forward_selected(")
        .expect("live authority revalidation after preparation");
    let lock = fence
        .find(".with_authorization_revision_fence(expected_revision, &mut ||")
        .expect("authorization fence");
    let take = fence
        .find("prepared.take().ok_or(DurableStoreError::Internal)?")
        .expect("single-use acceptance");
    let accept = fence
        .find("sink_result = Some(accept());")
        .expect("acceptance");
    assert!(prepare < revalidate && revalidate < lock && lock < take && take < accept);
}

#[test]
fn horizontal_sfu_node_media_listener_is_private_mtls_and_not_a_public_capability_claim() {
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let runtime_main = read("crates/ucr-runtime/src/main.rs");
    let manifest = read("crates/ucr-runtime/Cargo.toml");
    let spec = read("spec/sfu.md");

    assert!(manifest.contains("\"tls-ring\""));
    assert!(runtime.contains("pub struct SfuNodeMediaRuntimeConfig"));
    assert!(runtime.contains("validate_private_sfu_node_bind"));
    assert!(runtime.contains("ServerTlsConfig::new()"));
    assert!(runtime.contains(".client_ca_root("));
    assert!(runtime.contains("sfu_node_media_service_server(service)"));
    assert!(runtime.contains("UCR_SFU_NODE_MEDIA_READY"));
    assert!(runtime.contains("horizontal_sfu: false"));
    assert!(runtime_main.contains("UCR_SFU_NODE_BIND"));
    assert!(runtime_main.contains("UCR_SFU_NODE_CERT_FILE"));
    assert!(runtime_main.contains("UCR_SFU_NODE_KEY_FILE"));
    assert!(runtime_main.contains("UCR_SFU_NODE_CLIENT_CA_FILE"));
    assert!(runtime_main.contains("ReloadingFileTlsSecretProvider"));
    assert!(spec.contains("private mTLS node listener"));
    assert!(spec.contains("outbound node client"));
}

#[test]
fn horizontal_sfu_outbound_node_client_is_mtls_receipt_driven_and_still_fail_closed() {
    let client = read("crates/ucr-api-grpc/src/sfu_node_media_client.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let spec = read("spec/sfu.md");
    let adr = read("docs/adr/0113-horizontal-sfu-node-media-infrastructure-trust.md");

    assert!(client.contains("pub struct SfuNodeMediaClientTlsConfig"));
    assert!(client.contains("pub struct GrpcSfuNodeMediaClient"));
    assert!(client.contains("SfuValidatedForwardBatch"));
    assert!(client.contains("ClientTlsConfig::new()"));
    assert!(client.contains(".identity(Identity::from_pem("));
    assert!(client.contains(".ca_certificate(Certificate::from_pem("));
    assert!(client.contains("forward_batch"));
    assert!(client.contains("receipt.stream_sequence"));
    assert!(client.contains("SfuNodeForwardStatus::Backpressure"));
    assert!(client.contains("accepted_before_failure"));
    assert!(client.contains("active_secret_set"));
    assert!(runtime.contains("horizontal_sfu: false"));
    assert!(spec.contains("outbound mTLS node client foundation"));
    assert!(adr.contains("outbound client now consumes only"));
}

#[test]
fn horizontal_sfu_placement_router_binds_resolve_node_to_outbound_mtls_without_overclaim() {
    let router = read("crates/ucr-api-grpc/src/sfu_placement_media_router.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let spec = read("spec/sfu.md");

    assert!(router.contains("pub struct PlacementAwareSfuNodeRouter"));
    assert!(router.contains(".place_call(pb::SfuPlaceCallRequest"));
    assert!(router.contains(".resolve_node(pb::SfuResolveNodeRequest"));
    assert!(router.contains("SfuValidatedForwardBatch"));
    assert!(router.contains("self.node_tls"));
    assert!(router.contains(".connect(resolved.endpoint.address)"));
    assert!(router.contains(".forward_batch(batch)"));
    assert!(router.contains("route_node.value != selected_pb.value"));
    assert!(router.contains("is_private_node_endpoint"));
    assert!(router.contains("requires a loopback operator endpoint"));
    assert!(runtime.contains("horizontal_sfu: false"));
    assert!(spec.contains("placement-aware outbound router"));
    assert!(spec.contains("realtime-session binding"));
}

#[test]
fn horizontal_sfu_realtime_lifecycle_uses_the_canonical_session_registry_and_stays_fail_closed() {
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let registry = read("crates/ucr-realtime/src/lib.rs");
    let placement = read("crates/ucr-api-grpc/src/sfu_placement_service.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let runtime_main = read("crates/ucr-runtime/src/main.rs");
    let spec = read("spec/sfu.md");

    assert!(realtime.contains("pub trait RealtimeSfuPlacementLifecycle"));
    let ensure_index = realtime
        .find("self.ensure_sfu_call_placement(&claims).await")
        .expect("placement ensure");
    let join_index = realtime
        .find("self.registry.join(claims.clone(), now_unix_ms)")
        .expect("registry join");
    assert!(
        ensure_index < join_index,
        "placement must fail before reconnect/session registry mutation"
    );
    assert!(realtime.contains("admit_realtime_session_with_sfu_placement"));
    assert!(realtime.contains("leave_realtime_session_with_sfu_placement"));
    assert!(realtime.contains("sfu_placement_transition_guard"));
    assert!(realtime.contains("release_sfu_call_placement_if_inactive"));
    // Rollback is now a generation-fenced operation. A stale async failure
    // must never evict a newer Join or release its shared SFU placement.
    // Both an authority failure before journal submission and an ambiguous
    // journal append after confirmed admission retire the same generation.
    let compact_realtime: String = realtime.chars().filter(|ch| !ch.is_whitespace()).collect();
    assert!(
        compact_realtime
            .contains("retire_failed_realtime_join(&claims,outcome.join_generation,now,false,)")
            && compact_realtime
                .contains("retire_failed_realtime_join(&claims,outcome.join_generation,now,true,)"),
        "both failed Join paths must retire the exact generation through canonical Leave"
    );
    assert!(
        realtime.contains("leave_realtime_session_with_sfu_placement(\n                claims,"),
        "failed Join cleanup must use the existing Leave and provider-close owner"
    );
    assert!(
        realtime.contains("leave_if_sequence(claims, expected_session_sequence, now_unix_ms)"),
        "canonical Leave must atomically check the registry Join-generation fence"
    );
    assert!(
        registry.contains("pub fn current_join_generation(")
            && registry.contains("join_generation: u64"),
        "connection leases must be distinct from mutable attendance sequence"
    );
    assert!(realtime.contains("release_sfu_call_placement_if_inactive"));
    assert!(registry.contains("pub fn active_call_session_count_at"));
    assert!(registry.contains("with_expired_call_cleanup"));
    assert!(registry.contains("track_expired_call_cleanup"));
    assert!(registry.contains("expired_call_cleanup_candidates_at"));
    assert!(registry.contains("acknowledge_expired_call_cleanup"));
    assert!(
        placement.contains("impl<C> RealtimeSfuPlacementLifecycle for GrpcSfuPlacementService<C>")
    );
    assert!(placement.contains("release_session_if_present"));
    assert!(registry.contains("pub fn active_call_session_count_at"));
    assert!(runtime.contains("with_sfu_placement_lifecycle"));
    assert!(runtime.contains("horizontal_sfu: false"));
    let machine_auth_start = runtime
        .find("async fn serve_machine_auth_inner(")
        .expect("machine auth serve");
    let realtime_start = runtime
        .find("async fn serve_realtime_inner(")
        .expect("realtime serve");
    assert!(
        machine_auth_start < realtime_start,
        "expected machine-auth serve before realtime serve in runtime source"
    );
    assert!(
        !runtime[machine_auth_start..realtime_start].contains("sfu_placement_lifecycle"),
        "SFU placement lifecycle gate must never cross-wire into machine-auth config"
    );
    assert!(
        runtime[realtime_start..].contains(".prepare_realtime_listeners("),
        "realtime serve must route listener setup through the guarded preparation path"
    );
    assert!(
        runtime[realtime_start..].contains("if sfu_placement_lifecycle && operator_bind.is_none()"),
        "realtime listener preparation must fail closed without its private operator plane"
    );
    assert!(runtime_main.contains("UCR_SFU_PLACEMENT_LIFECYCLE_ENABLED"));
    assert!(runtime.contains("DEFAULT_SFU_PLACEMENT_EXPIRY_SWEEP_INTERVAL"));
    assert!(runtime.contains("RealtimeSessionRegistry::with_expired_call_cleanup"));
    assert!(runtime.contains("spawn_sfu_placement_expiry_sweeper"));
    assert!(realtime.contains("sweep_expired_sfu_placements_at"));
    assert!(
        spec.contains("The realtime-session binding now has an explicit optional lifecycle gate")
    );
    assert!(spec.contains("bounded expiry sweeper"));
    assert!(spec.contains("cleanup candidate remains pending until"));
}

#[test]
fn horizontal_sfu_realtime_publication_uses_validated_placement_router_and_stays_fail_closed() {
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let router = read("crates/ucr-api-grpc/src/sfu_placement_media_router.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let runtime_main = read("crates/ucr-runtime/src/main.rs");
    let spec = read("spec/sfu.md");

    assert!(realtime.contains("pub trait RealtimeSfuMediaRouter"));
    assert!(realtime.contains("pub fn with_sfu_media_router"));
    assert!(realtime.contains("forward_authenticated_e2ee_media_via_configured_route"));
    assert!(realtime.contains("prepare_observed_forward(claims, device_id, envelope)"));
    assert!(realtime.contains(".validate_source_frame(&actor_for(claims), device_id, envelope)"));
    assert!(realtime.contains(".prepare_forward_from_validated_source(validated)"));
    assert!(realtime.contains("router.forward_validated_batch(&batch).await"));
    assert!(realtime.contains("SfuValidatedForwardBatch"));

    let placement = read("crates/ucr-api-grpc/src/sfu_placement_service.rs");
    assert!(placement.contains("lifecycle_policy: Option<SfuPlacementPolicy>"));
    assert!(placement.contains("let policy = self.lifecycle_policy.clone().unwrap_or_default()"));
    assert!(placement.contains(".place_session(scope, call_id, &policy"));

    assert!(router.contains("pub fn connect_lazy"));
    assert!(router.contains("impl RealtimeSfuMediaRouter for PlacementAwareSfuNodeRouter"));
    assert!(router.contains("let mut router = self.clone();"));
    assert!(router.contains(".forward_batch(batch)"));
    assert!(router.contains("requires a loopback operator endpoint"));

    assert!(runtime.contains("pub struct SfuPlacementMediaRuntimeConfig"));
    assert!(runtime.contains("configure_sfu_placement_media_router"));
    assert!(runtime.contains("lifecycle_placement_policy"));
    assert!(runtime.contains("GrpcSfuPlacementService::with_lifecycle_policy"));
    assert!(runtime.contains("resolved_operator_endpoint"));
    assert!(runtime.contains("operator_incoming.as_ref().map(|(_, address)| *address)"));
    assert!(runtime.contains("PlacementAwareSfuNodeRouter::connect_lazy"));
    assert!(runtime.contains("with_sfu_media_router"));
    assert!(runtime.contains("route_webrtc_e2ee_frame_via_configured_route"));
    assert!(runtime.contains("SFU placement media routing requires the placement lifecycle gate"));
    assert!(runtime.contains("horizontal_sfu: false"));

    assert!(runtime_main.contains("UCR_SFU_PLACEMENT_MEDIA_ENABLED"));
    assert!(runtime_main.contains("UCR_SFU_ROUTER_CLIENT_CERT_FILE"));
    assert!(runtime_main.contains("UCR_SFU_ROUTER_CLIENT_KEY_FILE"));
    assert!(runtime_main.contains("UCR_SFU_ROUTER_SERVER_CA_FILE"));
    assert!(runtime_main.contains("UCR_SFU_ROUTER_SERVER_NAME"));

    assert!(spec.contains("placement-aware realtime media routing gate"));
    assert!(spec.contains("gRPC `PublishMedia`"));
    assert!(spec.contains("WebRTC E2EE ingress"));
    assert!(spec.contains("horizontal_sfu"));
}

#[test]
fn horizontal_sfu_drain_and_failure_migration_is_bounded_and_keeps_canonical_owners() {
    let sfu = read("crates/ucr-sfu/src/lib.rs");
    let spec = read("spec/sfu.md");

    assert!(sfu.contains("fn migrate_session_placement"));
    assert!(sfu.contains("current.state == SfuNodeState::Draining"));
    assert!(sfu.contains("self.reserve_session(&selected_id)?;"));
    assert!(sfu.contains("self.release_reservation(current_node_id)"));
    assert!(sfu.contains("return Err(SfuPlacementError::NoHealthyCapacity)"));

    assert!(spec.contains("placement resolution attempts exactly one bounded migration"));
    assert!(
        spec.contains(
            "destination reservation is acquired before the source reservation is released"
        )
    );
    assert!(spec.contains("canonical Call/session authority"));
    assert!(
        spec.contains("Production horizontal SFU still requires real browser/WebRTC load evidence")
    );
}

#[test]
fn horizontal_sfu_node_identity_reload_is_live_for_new_connections() {
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let client = read("crates/ucr-api-grpc/src/sfu_node_media_client.rs");
    let spec = read("spec/sfu.md");
    let adr = read("docs/adr/0113-horizontal-sfu-node-media-infrastructure-trust.md");

    assert!(runtime.contains("serve_sfu_node_media_listener"));
    assert!(runtime.contains("let connection_config = config.clone();"));
    assert!(runtime.contains("connection_config.tls_server()"));
    assert!(
        runtime.contains(
            "private_sfu_node_listener_observes_rotated_server_identity_on_new_connection"
        )
    );

    assert!(client.contains("provider: Arc<dyn SecretProvider>"));
    assert!(client.contains("active_secret_set(&self.certificate_handle)"));
    assert!(client.contains("active_secret_set(&self.private_key_handle)"));
    assert!(
        client.contains("outbound_node_client_observes_rotated_identity_without_reconstruction")
    );

    assert!(spec.contains("fresh certificate/private-key snapshot for every newly"));
    assert!(spec.contains("provider failure rejects only the new connection"));
    assert!(adr.contains("fresh mTLS server"));
    assert!(runtime.contains("horizontal_sfu: false"));
}

#[test]
fn terminal_conference_cleanup_reuses_serialized_sfu_placement_retry_path() {
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let registry = read("crates/ucr-realtime/src/lib.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let spec = read("spec/realtime.md");

    assert!(realtime.contains("cleanup_closed_conferences_once"));
    assert!(realtime.contains("sfu_placement_transition_guard(&scope, &call_id).await"));
    assert!(realtime.contains("queue_call_cleanup_candidate(&scope, &call_id)"));
    assert!(realtime.contains("release_call_placement(&scope, &call_id).await"));
    assert!(realtime.contains("acknowledge_expired_call_cleanup(&scope, &call_id)"));
    assert!(registry.contains("pub fn queue_call_cleanup_candidate"));
    assert!(runtime.contains("spawn_realtime_cleanup_worker"));
    assert!(runtime.contains("cleanup_task.abort()"));
    assert!(spec.contains("same serialized placement transition used by join/leave"));
    assert!(spec.contains("cannot silently leak capacity or race a fresh placement"));
}

#[test]
fn horizontal_sfu_scale_gate_exercises_encrypted_fanout_without_claiming_browser_load() {
    let scale = read("crates/ucr-sfu/tests/scale_matrix.rs");
    let gate = read("tools/horizontal_sfu_scale_gate.py");
    let workflow = read(".github/workflows/phase45-production-hardening.yml");
    let spec = read("spec/sfu.md");
    let runtime = read("crates/ucr-runtime/src/lib.rs");

    for marker in [
        "assert_encrypted_fanout_scale(10, 1)",
        "assert_encrypted_fanout_scale(100, 2)",
        "assert_encrypted_fanout_scale(500, 4)",
        "assert_encrypted_fanout_scale(1000, 8)",
        "accepted_before_failure: 128",
    ] {
        assert!(scale.contains(marker), "missing scale marker: {marker}");
    }
    for marker in [
        "ucr.horizontal-sfu-scale-evidence.v1",
        "browser_webrtc_end_to_end_proven",
        "wan_capacity_proven",
        "requirement_55_status",
        "\"participants\": 1000",
        "\"publishers\": 8",
    ] {
        assert!(gate.contains(marker), "missing evidence marker: {marker}");
    }
    assert!(gate.contains("\"requirement_55_status\": \"partial\""));
    assert!(gate.contains("\"browser_webrtc_end_to_end_proven\": False"));
    assert!(gate.contains("def _build_test_binary(root: Path) -> Path:"));
    assert!(gate.contains("[str(test_binary), test_name, \"--exact\"]"));
    assert!(workflow.contains("Horizontal SFU encrypted-fanout scale gate"));
    assert!(workflow.contains("horizontal-sfu-scale-evidence.json"));
    assert!(spec.contains("7,992 recipient fan-out attempts per sample"));
    assert!(spec.contains("real browser/WebRTC load evidence"));
    assert!(runtime.contains("horizontal_sfu: false"));
}
