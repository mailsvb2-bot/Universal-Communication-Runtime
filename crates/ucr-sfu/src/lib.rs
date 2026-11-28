#![forbid(unsafe_code)]

use core::fmt;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use ucr_core::{
    AuthorizationEvaluator, CallStore, DeviceLifecycleStore, DurableStoreError, GroupStore,
    PrincipalIdentityBindingStore,
};
use ucr_crypto::TrustedSigningKeyResolver;
use ucr_media_e2ee::{
    GroupMediaE2eeCapabilityProvider, GroupMediaE2eeError, validate_group_media_source_frame,
};
use ucr_model::{
    AuthorizationRequest, CallParticipantState, CapabilityDescriptor, CapabilityMaturity, DeviceId,
    GroupMemberState, MediaKind, ScopedPrincipal, SfuForwardEnvelope, SfuForwardTarget,
    VideoSourceKind,
};
use ucr_protocol::{
    AUDIO_RECEIVE_PERMISSION, AUDIO_SEND_PERMISSION, CanonicalError, GROUP_MEDIA_E2EE_CAPABILITY,
    MAX_CALL_PARTICIPANTS, SCREEN_SHARE_SEND_PERMISSION, SFU_MEDIA_CAPABILITY, SfuProtocolError,
    VIDEO_RECEIVE_PERMISSION, VIDEO_SEND_PERMISSION, canonical_capabilities,
    canonical_sfu_forward_envelope, phase29_sfu_capabilities,
};

pub const MAX_SFU_CLUSTER_NODES: usize = 256;
pub const MAX_SFU_REGION_BYTES: usize = 64;

/// Ephemeral health state for one SFU worker in a horizontal deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfuNodeState {
    Healthy,
    Draining,
    Unavailable,
}

/// Private routable media endpoint for one ephemeral SFU worker.
///
/// This is infrastructure-only routing metadata. It is never part of the public Conference API and
/// carries no tenant, participant, media-key, plaintext-media, or provider credential data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfuNodeEndpoint {
    pub address: SocketAddr,
}

impl SfuNodeEndpoint {
    /// Creates a routable endpoint from an already-parsed socket address.
    ///
    /// # Errors
    /// Rejects zero ports and unspecified/multicast/broadcast IP targets.
    pub fn new(address: SocketAddr) -> Result<Self, SfuPlacementError> {
        let ip = address.ip();
        let invalid_ip = ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(value) if value.is_broadcast());
        if address.port() == 0 || invalid_ip {
            return Err(SfuPlacementError::InvalidEndpoint);
        }
        Ok(Self { address })
    }
}

/// Ephemeral operator-supplied description of one SFU worker.
///
/// This is infrastructure routing state only. It is not a durable Conference roster, membership
/// record, media archive, or authorization source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuNodeDescriptor {
    pub node_id: ucr_model::OpaqueId,
    pub region: String,
    pub state: SfuNodeState,
    pub active_sessions: u32,
    pub max_sessions: u32,
    pub lease_expires_at_unix_ms: i64,
}

impl SfuNodeDescriptor {
    fn is_live_at(&self, now_unix_ms: i64) -> bool {
        self.lease_expires_at_unix_ms > now_unix_ms && self.state != SfuNodeState::Unavailable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuNodeCapacitySnapshot {
    pub node: SfuNodeDescriptor,
    pub reserved_sessions: u32,
    pub effective_sessions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuPlacementPolicy {
    pub preferred_region: Option<String>,
    pub allow_cross_region_failover: bool,
}

impl Default for SfuPlacementPolicy {
    fn default() -> Self {
        Self {
            preferred_region: None,
            allow_cross_region_failover: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuPlacementDecision {
    pub node_id: ucr_model::OpaqueId,
    pub retained_sticky_placement: bool,
    pub crossed_region: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfuPlacementError {
    InvalidNode,
    InvalidEndpoint,
    EndpointUnavailable,
    NoHealthyCapacity,
}

/// Ephemeral horizontal-SFU placement directory.
///
/// The directory owns no canonical Call, Conference, membership, permission or media state. It
/// keeps only an in-process Call-to-worker placement map so stickiness cannot be forged by a caller.
/// Worker-reported active load and coordinator-owned placement reservations remain separate: a
/// heartbeat must never erase capacity already reserved by the coordinator. New placement never
/// targets draining/unavailable/expired/full nodes. If the sticky node is gone or unhealthy,
/// deterministic rendezvous-style scoring selects a healthy replacement.
#[derive(Debug, Default)]
pub struct SfuClusterDirectory {
    nodes: BTreeMap<String, SfuNodeDescriptor>,
    endpoints: BTreeMap<String, SfuNodeEndpoint>,
    placements: BTreeMap<Vec<u8>, String>,
    reservations: BTreeMap<String, u32>,
}

impl SfuClusterDirectory {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
            && self.endpoints.is_empty()
            && self.placements.is_empty()
            && self.reservations.is_empty()
    }

    fn reserved_sessions(&self, node_id: &str) -> u32 {
        self.reservations.get(node_id).copied().unwrap_or(0)
    }

    fn effective_sessions(&self, node: &SfuNodeDescriptor) -> u64 {
        u64::from(node.active_sessions) + u64::from(self.reserved_sessions(node.node_id.as_str()))
    }

    fn accepts_new_session_at(&self, node: &SfuNodeDescriptor, now_unix_ms: i64) -> bool {
        node.is_live_at(now_unix_ms)
            && node.state == SfuNodeState::Healthy
            && node.max_sessions > 0
            && self.effective_sessions(node) < u64::from(node.max_sessions)
    }

    fn reserve_session(&mut self, node_id: &str) -> Result<(), SfuPlacementError> {
        let reserved = self.reserved_sessions(node_id);
        let next = reserved
            .checked_add(1)
            .ok_or(SfuPlacementError::NoHealthyCapacity)?;
        self.reservations.insert(node_id.to_owned(), next);
        Ok(())
    }

    fn release_reservation(&mut self, node_id: &str) -> Result<(), SfuPlacementError> {
        let reserved = self
            .reservations
            .get_mut(node_id)
            .ok_or(SfuPlacementError::InvalidNode)?;
        if *reserved == 0 {
            return Err(SfuPlacementError::InvalidNode);
        }
        *reserved -= 1;
        if *reserved == 0 {
            self.reservations.remove(node_id);
        }
        Ok(())
    }

    /// Registers or refreshes one ephemeral worker heartbeat.
    ///
    /// # Errors
    /// Rejects invalid/oversized region labels, zero capacity, over-capacity counters,
    /// non-positive leases, or a new node beyond the bounded cluster directory limit.
    pub fn upsert_node(&mut self, node: SfuNodeDescriptor) -> Result<(), SfuPlacementError> {
        if node.region.is_empty()
            || node.region.len() > MAX_SFU_REGION_BYTES
            || node.max_sessions == 0
            || node.active_sessions > node.max_sessions
            || node.lease_expires_at_unix_ms <= 0
            || (!self.nodes.contains_key(node.node_id.as_str())
                && self.nodes.len() >= MAX_SFU_CLUSTER_NODES)
        {
            return Err(SfuPlacementError::InvalidNode);
        }
        let node_id = node.node_id.as_str().to_owned();
        self.nodes.insert(node_id.clone(), node);
        self.endpoints.remove(&node_id);
        Ok(())
    }

    /// Registers or refreshes one worker together with its private media-routing endpoint.
    ///
    /// Endpoint and worker metadata share this same ephemeral directory so placement and routing
    /// cannot silently diverge into separate sources of truth.
    ///
    /// # Errors
    /// Returns the same node-validation errors as `upsert_node` and rejects an invalid endpoint
    /// before mutating either map.
    pub fn upsert_node_with_endpoint(
        &mut self,
        node: SfuNodeDescriptor,
        endpoint: SfuNodeEndpoint,
    ) -> Result<(), SfuPlacementError> {
        SfuNodeEndpoint::new(endpoint.address)?;
        let node_id = node.node_id.as_str().to_owned();
        self.upsert_node(node)?;
        self.endpoints.insert(node_id, endpoint);
        Ok(())
    }

    /// Resolves a private endpoint only for a currently live worker.
    ///
    /// Draining workers remain resolvable for already-sticky Calls, while unavailable/expired
    /// workers fail closed. This method does not select a node; selection remains owned by
    /// `place_session`.
    ///
    /// # Errors
    /// Returns `InvalidNode` for an unknown worker or `EndpointUnavailable` when the worker is
    /// expired/unavailable or has no registered endpoint.
    pub fn resolve_live_endpoint(
        &self,
        node_id: &ucr_model::OpaqueId,
        now_unix_ms: i64,
    ) -> Result<SfuNodeEndpoint, SfuPlacementError> {
        let node = self
            .nodes
            .get(node_id.as_str())
            .ok_or(SfuPlacementError::InvalidNode)?;
        if !node.is_live_at(now_unix_ms) {
            return Err(SfuPlacementError::EndpointUnavailable);
        }
        self.endpoints
            .get(node_id.as_str())
            .copied()
            .ok_or(SfuPlacementError::EndpointUnavailable)
    }

    #[must_use]
    pub fn node(&self, node_id: &ucr_model::OpaqueId) -> Option<SfuNodeDescriptor> {
        self.nodes.get(node_id.as_str()).cloned()
    }

    #[must_use]
    pub fn nodes(&self) -> Vec<SfuNodeDescriptor> {
        self.nodes.values().cloned().collect()
    }

    #[must_use]
    pub fn node_with_capacity(
        &self,
        node_id: &ucr_model::OpaqueId,
    ) -> Option<SfuNodeCapacitySnapshot> {
        self.nodes
            .get(node_id.as_str())
            .map(|node| SfuNodeCapacitySnapshot {
                node: node.clone(),
                reserved_sessions: self.reserved_sessions(node.node_id.as_str()),
                effective_sessions: self.effective_sessions(node),
            })
    }

    #[must_use]
    pub fn nodes_with_capacity(&self) -> Vec<SfuNodeCapacitySnapshot> {
        self.nodes
            .values()
            .map(|node| SfuNodeCapacitySnapshot {
                node: node.clone(),
                reserved_sessions: self.reserved_sessions(node.node_id.as_str()),
                effective_sessions: self.effective_sessions(node),
            })
            .collect()
    }

    /// Removes workers whose heartbeat lease has expired and clears any sticky placements that
    /// referenced them. This keeps the bounded ephemeral directory reusable across worker churn.
    pub fn prune_expired_nodes(&mut self, now_unix_ms: i64) -> usize {
        let expired = self
            .nodes
            .iter()
            .filter_map(|(node_id, node)| {
                (node.lease_expires_at_unix_ms <= now_unix_ms).then_some(node_id.clone())
            })
            .collect::<Vec<_>>();
        if expired.is_empty() {
            return 0;
        }
        for node_id in &expired {
            self.nodes.remove(node_id);
            self.endpoints.remove(node_id);
            self.reservations.remove(node_id);
        }
        self.placements.retain(|_, assigned_node_id| {
            !expired.iter().any(|node_id| node_id == assigned_node_id)
        });
        expired.len()
    }

    pub fn remove_node(&mut self, node_id: &ucr_model::OpaqueId) {
        self.nodes.remove(node_id.as_str());
        self.endpoints.remove(node_id.as_str());
        self.reservations.remove(node_id.as_str());
        self.placements
            .retain(|_, assigned_node_id| assigned_node_id != node_id.as_str());
    }

    /// Marks a live worker as draining. Existing sticky sessions may remain on it, while new
    /// placements immediately stop selecting it.
    ///
    /// # Errors
    /// Returns `InvalidNode` when the worker is unknown.
    pub fn mark_draining(
        &mut self,
        node_id: &ucr_model::OpaqueId,
    ) -> Result<(), SfuPlacementError> {
        let node = self
            .nodes
            .get_mut(node_id.as_str())
            .ok_or(SfuPlacementError::InvalidNode)?;
        node.state = SfuNodeState::Draining;
        Ok(())
    }

    fn select_placement_candidate(
        &self,
        key: &[u8],
        policy: &SfuPlacementPolicy,
        now_unix_ms: i64,
        excluded_node_id: Option<&str>,
    ) -> Result<(String, String, ucr_model::OpaqueId), SfuPlacementError> {
        let mut candidates = self
            .nodes
            .values()
            .filter(|node| self.accepts_new_session_at(node, now_unix_ms))
            .filter(|node| excluded_node_id != Some(node.node_id.as_str()))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return Err(SfuPlacementError::NoHealthyCapacity);
        }

        let preferred = policy.preferred_region.as_deref();
        if let Some(region) = preferred {
            let has_preferred = candidates.iter().any(|node| node.region == region);
            if has_preferred {
                candidates.retain(|node| node.region == region);
            } else if !policy.allow_cross_region_failover {
                return Err(SfuPlacementError::NoHealthyCapacity);
            }
        }

        let selected = candidates
            .into_iter()
            .max_by_key(|node| placement_score(key, node.node_id.as_wire_bytes()))
            .ok_or(SfuPlacementError::NoHealthyCapacity)?;
        Ok((
            selected.node_id.as_str().to_owned(),
            selected.region.clone(),
            selected.node_id.clone(),
        ))
    }

    fn migrate_session_placement(
        &mut self,
        key: &[u8],
        current_node_id: &str,
        policy: &SfuPlacementPolicy,
        now_unix_ms: i64,
    ) -> Result<Option<SfuPlacementDecision>, SfuPlacementError> {
        let (selected_id, selected_region, selected_node_id) = match self
            .select_placement_candidate(key, policy, now_unix_ms, Some(current_node_id))
        {
            Ok(selected) => selected,
            Err(SfuPlacementError::NoHealthyCapacity) => return Ok(None),
            Err(error) => return Err(error),
        };

        self.reserve_session(&selected_id)?;
        if let Err(error) = self.release_reservation(current_node_id) {
            let _ = self.release_reservation(&selected_id);
            return Err(error);
        }
        self.placements.insert(key.to_vec(), selected_id);
        let preferred = policy.preferred_region.as_deref();
        Ok(Some(SfuPlacementDecision {
            node_id: selected_node_id,
            retained_sticky_placement: false,
            crossed_region: preferred.is_some_and(|region| selected_region != region),
        }))
    }

    /// Places one already-authorized canonical Call and reserves capacity for a fresh placement.
    ///
    /// Stickiness is resolved only from this directory's ephemeral Call-to-worker map; callers
    /// cannot claim an arbitrary current worker. Healthy sticky placement is retained while its
    /// policy remains valid. A draining sticky worker is migrated on the next placement attempt
    /// when policy-compliant healthy capacity exists; if no replacement exists, the still-live
    /// draining worker is retained rather than disrupting the Call. Unavailable/policy-invalid
    /// stickiness fails closed when no replacement exists. Migration reserves the destination
    /// before releasing the source reservation, so bounded failover cannot transiently overbook or
    /// lose the last viable placement.
    ///
    /// # Errors
    /// Returns `NoHealthyCapacity` when a fresh or unusable sticky placement has no policy-compliant
    /// live worker capacity, or an invariant error when reservation accounting is inconsistent.
    pub fn place_session(
        &mut self,
        scope: &ucr_model::TenantScope,
        call_id: &ucr_model::CallId,
        policy: &SfuPlacementPolicy,
        now_unix_ms: i64,
    ) -> Result<SfuPlacementDecision, SfuPlacementError> {
        let key = placement_key(scope, call_id);
        if let Some(current_node_id) = self.placements.get(&key).cloned() {
            if let Some(current) = self.nodes.get(&current_node_id).cloned() {
                let preferred = policy.preferred_region.as_deref();
                let crossed_region = preferred.is_some_and(|region| current.region != region);
                let policy_allows_current = !crossed_region || policy.allow_cross_region_failover;
                let current_capacity_valid = current.active_sessions <= current.max_sessions;

                if current.is_live_at(now_unix_ms)
                    && current.state == SfuNodeState::Healthy
                    && current_capacity_valid
                    && policy_allows_current
                {
                    return Ok(SfuPlacementDecision {
                        node_id: current.node_id,
                        retained_sticky_placement: true,
                        crossed_region,
                    });
                }

                if current.is_live_at(now_unix_ms)
                    && current.state == SfuNodeState::Draining
                    && current_capacity_valid
                    && policy_allows_current
                {
                    if let Some(migrated) =
                        self.migrate_session_placement(&key, &current_node_id, policy, now_unix_ms)?
                    {
                        return Ok(migrated);
                    }
                    return Ok(SfuPlacementDecision {
                        node_id: current.node_id,
                        retained_sticky_placement: true,
                        crossed_region,
                    });
                }
            }

            if let Some(migrated) =
                self.migrate_session_placement(&key, &current_node_id, policy, now_unix_ms)?
            {
                return Ok(migrated);
            }
            return Err(SfuPlacementError::NoHealthyCapacity);
        }

        let (selected_id, selected_region, selected_node_id) =
            self.select_placement_candidate(&key, policy, now_unix_ms, None)?;
        self.reserve_session(&selected_id)?;
        self.placements.insert(key, selected_id);
        let preferred = policy.preferred_region.as_deref();
        Ok(SfuPlacementDecision {
            node_id: selected_node_id,
            retained_sticky_placement: false,
            crossed_region: preferred.is_some_and(|region| selected_region != region),
        })
    }

    /// Releases one previously reserved horizontal-SFU session slot.
    ///
    /// # Errors
    /// Returns `InvalidNode` when the Call has no placement or its worker/reservation invariant is
    /// unavailable.
    pub fn release_session(
        &mut self,
        scope: &ucr_model::TenantScope,
        call_id: &ucr_model::CallId,
    ) -> Result<(), SfuPlacementError> {
        if self.release_session_if_present(scope, call_id)? {
            Ok(())
        } else {
            Err(SfuPlacementError::InvalidNode)
        }
    }

    /// Idempotently releases a Call placement when one exists.
    ///
    /// `Ok(false)` means there was no Call placement, which is safe for retry/rollback cleanup.
    /// A present placement with a missing worker or reservation still fails closed rather than
    /// being mistaken for an idempotent retry.
    ///
    /// # Errors
    /// Returns `InvalidNode` when a present placement violates worker/reservation accounting.
    pub fn release_session_if_present(
        &mut self,
        scope: &ucr_model::TenantScope,
        call_id: &ucr_model::CallId,
    ) -> Result<bool, SfuPlacementError> {
        let key = placement_key(scope, call_id);
        let Some(node_id) = self.placements.get(&key).cloned() else {
            return Ok(false);
        };
        if !self.nodes.contains_key(&node_id) {
            return Err(SfuPlacementError::InvalidNode);
        }
        self.release_reservation(&node_id)?;
        self.placements.remove(&key);
        Ok(true)
    }
}

fn placement_key(scope: &ucr_model::TenantScope, call_id: &ucr_model::CallId) -> Vec<u8> {
    let mut key = Vec::new();
    key.extend_from_slice(scope.tenant_id.as_opaque().as_wire_bytes());
    key.push(0);
    if let Some(namespace_id) = scope.namespace_id.as_ref() {
        key.extend_from_slice(namespace_id.as_opaque().as_wire_bytes());
    }
    key.push(0);
    key.extend_from_slice(call_id.as_opaque().as_wire_bytes());
    key
}

fn placement_score(key: &[u8], node_id: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    for byte in node_id {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    // SplitMix64 finalization gives the rendezvous comparison strong avalanche behavior even when
    // worker IDs share long prefixes such as sfu-1, sfu-2, sfu-3 and sfu-4.
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfuForwardSinkError {
    Unavailable,
    Backpressure,
    Rejected,
}

/// Infrastructure handoff for one already-encrypted group-media frame and one ephemeral recipient.
///
/// Implementations receive no plaintext media or key material. Returning success means only that
/// the SFU routing sink accepted this ciphertext for that recipient; it is not Delivery/Read
/// evidence and does not create durable Conference/subscription state. The call runs while the
/// canonical authorization revision fence is held, so implementations MUST be bounded and MUST
/// NOT re-enter the canonical authorization store.
/// Single-use transport acceptance operation. Preparation must not emit media or
/// consume quota; only invocation under the authorization fence may do so.
pub type PreparedSfuForward<'a> = Box<dyn FnOnce() -> Result<(), SfuForwardSinkError> + Send + 'a>;

pub trait SfuForwardSink: fmt::Debug + Send + Sync {
    /// Resolve transport metadata without emitting ciphertext. The returned operation
    /// must recheck ephemeral transport authority at acceptance.
    fn prepare_forward<'a>(
        &'a self,
        target: &'a SfuForwardTarget,
        envelope: &'a SfuForwardEnvelope,
    ) -> PreparedSfuForward<'a> {
        Box::new(move || self.forward_encrypted(target, envelope))
    }

    /// Forwards one canonical encrypted envelope without mutating authenticated frame fields.
    ///
    /// # Errors
    /// Returns bounded infrastructure acceptance/backpressure failures.
    fn forward_encrypted(
        &self,
        target: &SfuForwardTarget,
        envelope: &SfuForwardEnvelope,
    ) -> Result<(), SfuForwardSinkError>;
}

pub trait SfuCapabilityProvider: fmt::Debug + Send + Sync {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PreparedSfuCapabilities;

impl SfuCapabilityProvider for PreparedSfuCapabilities {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor> {
        phase29_sfu_capabilities()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfuForwardOutcome {
    pub accepted_recipients: usize,
}

/// Immutable canonical SFU routing work validated against current Call/Group/Device authority.
///
/// The constructor is private: callers can inspect the canonical encrypted envelope and ephemeral
/// targets, but cannot manufacture a batch that bypasses `SfuRuntime` validation. Horizontal
/// transports may await real remote acceptance for these targets before reporting success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuValidatedForwardBatch {
    envelope: SfuForwardEnvelope,
    targets: Vec<SfuForwardTarget>,
}

impl SfuValidatedForwardBatch {
    #[must_use]
    pub fn envelope(&self) -> &SfuForwardEnvelope {
        &self.envelope
    }

    #[must_use]
    pub fn targets(&self) -> &[SfuForwardTarget] {
        &self.targets
    }

    #[must_use]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }
}

/// One source-authenticated canonical encrypted frame after Call/Group/Device/MLS validation.
///
/// This intentionally carries no recipient set. Recording/composition observers can consume the
/// source frame independently from live subscription fan-out without receiving media plaintext or
/// endpoint key material.
pub struct SfuValidatedSourceFrame {
    envelope: SfuForwardEnvelope,
    call: ucr_model::CallSession,
}

impl fmt::Debug for SfuValidatedSourceFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SfuValidatedSourceFrame")
            .finish_non_exhaustive()
    }
}

impl SfuValidatedSourceFrame {
    #[must_use]
    pub fn envelope(&self) -> &SfuForwardEnvelope {
        &self.envelope
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuError {
    Protocol(SfuProtocolError),
    MediaE2ee(GroupMediaE2eeError),
    Authorization(CanonicalError),
    Store(DurableStoreError),
    CapabilityUnavailable,
    AuthorizationFenceUnavailable,
    AuthorizationFenceStale,
    SourceMismatch,
    RecipientMembershipUnavailable,
    NoRecipients,
    TooManyRecipients,
    InvalidRecipientSet,
    Sink {
        accepted_before_failure: usize,
        error: SfuForwardSinkError,
    },
}

impl From<SfuProtocolError> for SfuError {
    fn from(error: SfuProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<GroupMediaE2eeError> for SfuError {
    fn from(error: GroupMediaE2eeError) -> Self {
        Self::MediaE2ee(error)
    }
}

impl From<DurableStoreError> for SfuError {
    fn from(error: DurableStoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug)]
pub struct SfuRuntime<'a, A, S, E, C> {
    authorization: &'a A,
    store: &'a S,
    group_e2ee_capabilities: &'a E,
    sfu_capabilities: &'a C,
}

impl<'a, A, S, E, C> SfuRuntime<'a, A, S, E, C> {
    #[must_use]
    pub const fn new(
        authorization: &'a A,
        store: &'a S,
        group_e2ee_capabilities: &'a E,
        sfu_capabilities: &'a C,
    ) -> Self {
        Self {
            authorization,
            store,
            group_e2ee_capabilities,
            sfu_capabilities,
        }
    }
}

impl<A, S, E, C> SfuRuntime<'_, A, S, E, C>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
    E: GroupMediaE2eeCapabilityProvider,
    C: SfuCapabilityProvider,
{
    /// Fans one source-authenticated MLS-backed group-media ciphertext out to the current accepted
    /// Call participants without decrypting it.
    ///
    /// All Group membership and send/receive permission checks are completed before the first sink
    /// side effect. The sink calls are then bounded by the canonical Call participant ceiling. A
    /// sink failure can therefore report an explicit partial-acceptance count rather than claiming
    /// rollback or exactly-once semantics that infrastructure cannot provide.
    ///
    /// # Errors
    /// Fails closed on stale/revoked Group/Call/Device/MLS authority, source signature forgery,
    /// spoofed source/device, lost permission, malformed ciphertext, recipient membership drift,
    /// unavailable capability, or sink failure.
    pub fn forward(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
        sink: &dyn SfuForwardSink,
    ) -> Result<SfuForwardOutcome, SfuError> {
        let batch = self.prepare_forward(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
        )?;
        dispatch_validated_forward_batch(self, &batch, sink)
    }

    /// Validates and canonicalizes one encrypted frame for current accepted Call participants
    /// without performing a routing side effect.
    ///
    /// This is the async horizontal-SFU handoff boundary: callers may await concrete remote node
    /// receipts for the returned immutable batch rather than treating local queue admission as
    /// remote acceptance.
    ///
    /// # Errors
    /// Fails closed on the same canonical authority and media validation errors as `forward`.
    pub fn prepare_forward(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
    ) -> Result<SfuValidatedForwardBatch, SfuError> {
        self.prepare_forward_impl(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
            None,
        )
    }

    /// Validates one source-authenticated encrypted frame without deriving or requiring recipients.
    ///
    /// This is the canonical observer boundary for recording/composition infrastructure. It proves
    /// source/device binding, current Call/Group/MLS authority, source signature and publish
    /// permission, but performs no routing/storage side effect and does not depend on subscriber
    /// presence.
    ///
    /// # Errors
    /// Fails closed on the same source authority/media validation failures as `forward` before
    /// recipient selection.
    pub fn validate_source_frame(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
    ) -> Result<SfuValidatedSourceFrame, SfuError> {
        self.validate_source_frame_impl(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
        )
    }

    /// Consumes one source-validation token and derives an explicitly selected recipient batch.
    ///
    /// The token can only be constructed by `validate_source_frame`; consuming it avoids repeating
    /// source/device/MLS/signature/send authorization on a frame-rate-sensitive path. Recipient
    /// membership and receive permission are still checked before the first sink side effect.
    ///
    /// # Errors
    /// Rejects invalid recipients, stale recipient membership/permission, or bounded fan-out state.
    pub fn prepare_forward_selected_from_validated_source(
        &self,
        validated: SfuValidatedSourceFrame,
        recipients: &[ucr_model::PrincipalRef],
    ) -> Result<SfuValidatedForwardBatch, SfuError> {
        self.prepare_forward_from_validated_impl(validated, Some(recipients))
    }

    /// Fans one source-authenticated encrypted frame only to the explicitly selected current Call
    /// recipients. This is the scalable Phase-30 integration point: recipient selection is owned by
    /// the Conference coordinator, while SFU still revalidates canonical Call/Group/permission
    /// authority and never trusts the selection as authorization evidence.
    ///
    /// # Errors
    /// Rejects empty/duplicate/source-containing/non-participant recipient sets, stale authority,
    /// lost permissions, malformed ciphertext, or sink failure.
    pub fn forward_selected(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
        recipients: &[ucr_model::PrincipalRef],
        sink: &dyn SfuForwardSink,
    ) -> Result<SfuForwardOutcome, SfuError> {
        let batch = self.prepare_forward_selected(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
            recipients,
        )?;
        dispatch_validated_forward_batch(self, &batch, sink)
    }

    /// Validates and canonicalizes one encrypted frame for an explicitly selected current
    /// recipient set without performing any routing side effect.
    ///
    /// # Errors
    /// Rejects the same invalid recipient, authority and media states as `forward_selected`.
    pub fn prepare_forward_selected(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
        recipients: &[ucr_model::PrincipalRef],
    ) -> Result<SfuValidatedForwardBatch, SfuError> {
        self.prepare_forward_impl(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
            Some(recipients),
        )
    }

    fn validate_source_frame_impl(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
    ) -> Result<SfuValidatedSourceFrame, SfuError> {
        let (context, canonical) = canonical_sfu_forward_envelope(envelope)?;
        if authenticated_source.scope != context.scope
            || authenticated_source.principal != canonical.frame.header.source
            || authenticated_source_device_id != &canonical.frame.header.source_device_id
        {
            return Err(SfuError::SourceMismatch);
        }
        require_sfu_capability(self.sfu_capabilities)?;
        require_group_e2ee_capability(self.group_e2ee_capabilities)?;
        let call = validate_group_media_source_frame(self.store, &context, &canonical.frame)?;
        let (send, _) = permissions(
            canonical.frame.header.media_kind,
            canonical.frame.header.video_source_kind,
        );
        self.authorization
            .authorize_in_call(
                &AuthorizationRequest {
                    subject: authenticated_source.clone(),
                    permission: send.to_owned(),
                    resource_scope: context.scope,
                },
                &call.call_id,
            )
            .map_err(SfuError::Authorization)?;
        Ok(SfuValidatedSourceFrame {
            envelope: canonical,
            call,
        })
    }

    fn prepare_forward_impl(
        &self,
        authenticated_source: &ScopedPrincipal,
        authenticated_source_device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
        selected_recipients: Option<&[ucr_model::PrincipalRef]>,
    ) -> Result<SfuValidatedForwardBatch, SfuError> {
        let validated = self.validate_source_frame_impl(
            authenticated_source,
            authenticated_source_device_id,
            envelope,
        )?;
        self.prepare_forward_from_validated_impl(validated, selected_recipients)
    }

    // Do not cache authorization in a validated frame: Hangup or revoke may
    // occur between source validation and the recipient fan-out.
    fn recheck_source_before_fanout(
        &self,
        source: &ScopedPrincipal,
        call_id: &ucr_model::CallId,
        send_permission: &str,
    ) -> Result<(), SfuError> {
        let live_call = self
            .store
            .call_for_participant(source, &source.scope, call_id)?
            .ok_or(SfuError::SourceMismatch)?;
        if live_call.signalling_state != ucr_model::CallSignallingState::Active
            || !live_call.participants.iter().any(|participant| {
                participant.principal == source.principal
                    && participant.state == CallParticipantState::Accepted
                    && participant.left_revision.is_none()
            })
        {
            return Err(SfuError::SourceMismatch);
        }
        self.authorization
            .authorize_in_call(
                &AuthorizationRequest {
                    subject: source.clone(),
                    permission: send_permission.to_owned(),
                    resource_scope: source.scope.clone(),
                },
                &live_call.call_id,
            )
            .map_err(SfuError::Authorization)?;
        Ok(())
    }

    fn prepare_forward_from_validated_impl(
        &self,
        validated: SfuValidatedSourceFrame,
        selected_recipients: Option<&[ucr_model::PrincipalRef]>,
    ) -> Result<SfuValidatedForwardBatch, SfuError> {
        let SfuValidatedSourceFrame {
            envelope: canonical,
            call,
        } = validated;
        let authenticated_source = ScopedPrincipal {
            scope: canonical.frame.header.scope.clone(),
            principal: canonical.frame.header.source.clone(),
        };
        let (send, receive) = permissions(
            canonical.frame.header.media_kind,
            canonical.frame.header.video_source_kind,
        );

        self.recheck_source_before_fanout(&authenticated_source, &call.call_id, send)?;

        let recipients = if let Some(selected) = selected_recipients {
            validate_selected_recipients(&call, &authenticated_source.principal, selected)?;
            selected.to_vec()
        } else {
            call.participants
                .iter()
                .filter(|participant| {
                    participant.principal != authenticated_source.principal
                        && participant.state == CallParticipantState::Accepted
                        && participant.left_revision.is_none()
                })
                .map(|participant| participant.principal.clone())
                .collect::<Vec<_>>()
        };
        if recipients.is_empty() {
            return Err(SfuError::NoRecipients);
        }
        if recipients.len() > MAX_CALL_PARTICIPANTS.saturating_sub(1) {
            return Err(SfuError::TooManyRecipients);
        }

        let mut targets = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let membership = self
                .store
                .group_membership_for_active_member(
                    &authenticated_source,
                    &canonical.frame.header.scope,
                    &canonical.frame.header.group_id,
                    &recipient,
                )?
                .ok_or(SfuError::RecipientMembershipUnavailable)?;
            if membership.state != GroupMemberState::Active {
                return Err(SfuError::RecipientMembershipUnavailable);
            }
            let target_principal = ScopedPrincipal {
                scope: canonical.frame.header.scope.clone(),
                principal: recipient.clone(),
            };
            // Recipient Call authority can change between source validation
            // and fan-out. Recheck the canonical recipient-scoped Call before
            // accepting a ciphertext target; never rely on a stale snapshot.
            let recipient_call = self
                .store
                .call_for_participant(
                    &target_principal,
                    &canonical.frame.header.scope,
                    &call.call_id,
                )?
                .ok_or(SfuError::RecipientMembershipUnavailable)?;
            if recipient_call.signalling_state != ucr_model::CallSignallingState::Active
                || !recipient_call.participants.iter().any(|participant| {
                    participant.principal == recipient
                        && participant.state == CallParticipantState::Accepted
                        && participant.left_revision.is_none()
                })
            {
                return Err(SfuError::RecipientMembershipUnavailable);
            }
            self.authorization
                .authorize_in_call(
                    &AuthorizationRequest {
                        subject: target_principal,
                        permission: receive.to_owned(),
                        resource_scope: canonical.frame.header.scope.clone(),
                    },
                    &recipient_call.call_id,
                )
                .map_err(SfuError::Authorization)?;
            targets.push(SfuForwardTarget { recipient });
        }

        Ok(SfuValidatedForwardBatch {
            envelope: canonical,
            targets,
        })
    }
}

/// Dispatches an encrypted batch only through the canonical live SFU runtime.
///
/// A prepared batch is NOT a durable permission grant. This standalone entry point captures the
/// authorization revision before its per-target revalidation and uses that same revision through
/// every sink acceptance.
///
/// Callers that performed additional session-scoped authentication before this boundary MUST use
/// `dispatch_validated_forward_batch_at_revision` with a revision captured before that
/// authentication. Otherwise a session revoke between preflight and this function could be
/// mistaken for the new baseline.
///
/// # Errors
/// Rejects stale/revoked authority before the next sink call, or returns the exact
/// partial-acceptance count and bounded sink error from the first failed target.
pub fn dispatch_validated_forward_batch<A, S, E, C>(
    runtime: &SfuRuntime<'_, A, S, E, C>,
    batch: &SfuValidatedForwardBatch,
    sink: &dyn SfuForwardSink,
) -> Result<SfuForwardOutcome, SfuError>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
    E: GroupMediaE2eeCapabilityProvider,
    C: SfuCapabilityProvider,
{
    let expected_revision = runtime
        .authorization
        .authorization_revision()
        .ok_or(SfuError::AuthorizationFenceUnavailable)?;
    dispatch_validated_forward_batch_at_revision(runtime, batch, expected_revision, sink)
}

/// Dispatches an encrypted batch against the authorization revision captured by its caller.
///
/// This is the session-scoped boundary: the caller captures the revision before checking signed
/// Join, Device, Call and media admission. The same revision is held through every actual sink
/// acceptance, so a cross-process revoke between preflight and fan-out cannot become the new
/// baseline. The callback remains bounded and MUST NOT re-enter the canonical authorization store.
///
/// # Errors
/// Rejects any authorization mutation since `expected_revision` before the next sink call, or
/// returns the exact partial-acceptance count and bounded sink error from the first failed target.
pub fn dispatch_validated_forward_batch_at_revision<A, S, E, C>(
    runtime: &SfuRuntime<'_, A, S, E, C>,
    batch: &SfuValidatedForwardBatch,
    expected_revision: u64,
    sink: &dyn SfuForwardSink,
) -> Result<SfuForwardOutcome, SfuError>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
    E: GroupMediaE2eeCapabilityProvider,
    C: SfuCapabilityProvider,
{
    let source = ScopedPrincipal {
        scope: batch.envelope.frame.header.scope.clone(),
        principal: batch.envelope.frame.header.source.clone(),
    };
    let device_id = &batch.envelope.frame.header.source_device_id;
    for (accepted, target) in batch.targets.iter().enumerate() {
        // Resolve transport metadata before live authorization revalidation and the
        // database fence. No ciphertext may be accepted during preparation.
        let mut prepared = Some(sink.prepare_forward(target, &batch.envelope));
        let current = runtime.prepare_forward_selected(
            &source,
            device_id,
            &batch.envelope,
            std::slice::from_ref(&target.recipient),
        )?;
        if current.targets.as_slice() != std::slice::from_ref(target)
            || current.envelope != batch.envelope
        {
            return Err(SfuError::SourceMismatch);
        }
        let mut sink_result = None;
        runtime
            .authorization
            .with_authorization_revision_fence(expected_revision, &mut || {
                let accept = prepared.take().ok_or(DurableStoreError::Internal)?;
                sink_result = Some(accept());
                Ok(())
            })
            .map_err(|error| match error {
                DurableStoreError::Conflict => SfuError::AuthorizationFenceStale,
                DurableStoreError::PermissionDenied => SfuError::AuthorizationFenceUnavailable,
                other => SfuError::Store(other),
            })?;
        match sink_result {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                return Err(SfuError::Sink {
                    accepted_before_failure: accepted,
                    error,
                });
            }
            None => return Err(SfuError::AuthorizationFenceUnavailable),
        }
    }
    Ok(SfuForwardOutcome {
        accepted_recipients: batch.targets.len(),
    })
}

fn validate_selected_recipients(
    call: &ucr_model::CallSession,
    source: &ucr_model::PrincipalRef,
    recipients: &[ucr_model::PrincipalRef],
) -> Result<(), SfuError> {
    if recipients.is_empty() || recipients.len() > MAX_CALL_PARTICIPANTS.saturating_sub(1) {
        return Err(SfuError::InvalidRecipientSet);
    }
    let mut unique = std::collections::HashSet::with_capacity(recipients.len());
    for recipient in recipients {
        if recipient == source || !unique.insert(recipient) {
            return Err(SfuError::InvalidRecipientSet);
        }
        let accepted = call.participants.iter().any(|participant| {
            participant.principal == *recipient
                && participant.state == CallParticipantState::Accepted
                && participant.left_revision.is_none()
        });
        if !accepted {
            return Err(SfuError::InvalidRecipientSet);
        }
    }
    Ok(())
}

fn require_sfu_capability<C: SfuCapabilityProvider>(capabilities: &C) -> Result<(), SfuError> {
    require_capability(&capabilities.current_capabilities(), SFU_MEDIA_CAPABILITY)
}

fn require_group_e2ee_capability<C: GroupMediaE2eeCapabilityProvider>(
    capabilities: &C,
) -> Result<(), SfuError> {
    require_capability(
        &capabilities.current_capabilities(),
        GROUP_MEDIA_E2EE_CAPABILITY,
    )
}

fn require_capability(
    capabilities: &[CapabilityDescriptor],
    required: &str,
) -> Result<(), SfuError> {
    let capabilities =
        canonical_capabilities(capabilities).map_err(|_| SfuError::CapabilityUnavailable)?;
    if capabilities.iter().any(|capability| {
        capability.id == required
            && matches!(
                capability.maturity,
                CapabilityMaturity::Prepared
                    | CapabilityMaturity::Beta
                    | CapabilityMaturity::Production
            )
            && capability
                .extensions
                .iter()
                .all(|extension| !extension.critical)
    }) {
        Ok(())
    } else {
        Err(SfuError::CapabilityUnavailable)
    }
}

const fn permissions(
    media_kind: MediaKind,
    video_source_kind: Option<VideoSourceKind>,
) -> (&'static str, &'static str) {
    match (media_kind, video_source_kind) {
        (MediaKind::Video, Some(VideoSourceKind::ScreenShare)) => {
            (SCREEN_SHARE_SEND_PERMISSION, VIDEO_RECEIVE_PERMISSION)
        }
        (MediaKind::Video, _) => (VIDEO_SEND_PERMISSION, VIDEO_RECEIVE_PERMISSION),
        (MediaKind::Audio, _) => (AUDIO_SEND_PERMISSION, AUDIO_RECEIVE_PERMISSION),
    }
}

#[cfg(test)]
mod horizontal_placement_tests {
    use std::net::SocketAddr;

    use super::{
        MAX_SFU_CLUSTER_NODES, SfuClusterDirectory, SfuNodeDescriptor, SfuNodeEndpoint,
        SfuNodeState, SfuPlacementError, SfuPlacementPolicy,
    };
    use ucr_model::{CallId, NamespaceId, OpaqueId, TenantId, TenantScope};

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("opaque id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(opaque("tenant-a")),
            namespace_id: Some(NamespaceId::from_opaque(opaque("namespace-a"))),
        }
    }

    fn call(value: &str) -> CallId {
        CallId::from_opaque(opaque(value))
    }

    fn node(
        id: &str,
        region: &str,
        state: SfuNodeState,
        active_sessions: u32,
        max_sessions: u32,
        lease_expires_at_unix_ms: i64,
    ) -> SfuNodeDescriptor {
        SfuNodeDescriptor {
            node_id: opaque(id),
            region: region.to_owned(),
            state,
            active_sessions,
            max_sessions,
            lease_expires_at_unix_ms,
        }
    }

    #[test]
    fn endpointless_worker_refresh_cannot_leave_a_stale_route() {
        let mut directory = SfuClusterDirectory::default();
        let node_id = opaque("sfu-refresh");
        directory
            .upsert_node_with_endpoint(
                node("sfu-refresh", "eu", SfuNodeState::Healthy, 0, 100, 20_000),
                SfuNodeEndpoint::new("127.0.0.1:7002".parse().expect("socket")).expect("endpoint"),
            )
            .expect("node endpoint");
        directory
            .upsert_node(node(
                "sfu-refresh",
                "eu",
                SfuNodeState::Healthy,
                1,
                100,
                30_000,
            ))
            .expect("endpointless refresh");
        assert_eq!(
            directory.resolve_live_endpoint(&node_id, 10_000),
            Err(SfuPlacementError::EndpointUnavailable)
        );
    }

    #[test]
    fn private_endpoint_resolution_follows_node_lease_and_removal() {
        let mut directory = SfuClusterDirectory::default();
        let node_id = opaque("sfu-route");
        directory
            .upsert_node_with_endpoint(
                node("sfu-route", "eu", SfuNodeState::Healthy, 0, 100, 10_000),
                SfuNodeEndpoint::new("127.0.0.1:7001".parse().expect("socket")).expect("endpoint"),
            )
            .expect("node endpoint");

        assert_eq!(
            directory
                .resolve_live_endpoint(&node_id, 9_999)
                .expect("live endpoint")
                .address,
            "127.0.0.1:7001".parse::<SocketAddr>().expect("socket")
        );
        assert_eq!(
            directory.resolve_live_endpoint(&node_id, 10_000),
            Err(SfuPlacementError::EndpointUnavailable)
        );
        assert_eq!(directory.prune_expired_nodes(10_000), 1);
        assert_eq!(
            directory.resolve_live_endpoint(&node_id, 10_000),
            Err(SfuPlacementError::InvalidNode)
        );
        assert!(directory.is_empty());
    }

    #[test]
    fn idempotent_release_distinguishes_absence_from_broken_accounting() {
        let mut directory = SfuClusterDirectory::default();
        let call_id = call("release-call");
        directory
            .upsert_node(node(
                "sfu-release",
                "eu",
                SfuNodeState::Healthy,
                0,
                10,
                10_000,
            ))
            .expect("node");
        directory
            .place_session(&scope(), &call_id, &SfuPlacementPolicy::default(), 100)
            .expect("placement");

        assert!(
            directory
                .release_session_if_present(&scope(), &call_id)
                .expect("first release")
        );
        assert!(
            !directory
                .release_session_if_present(&scope(), &call_id)
                .expect("retry release")
        );
        assert_eq!(
            directory.release_session(&scope(), &call_id),
            Err(SfuPlacementError::InvalidNode)
        );
    }

    #[test]
    fn deterministic_placement_is_sticky_without_mutating_call_state() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("sfu-a", "eu", SfuNodeState::Healthy, 1, 100, 10_000))
            .expect("node a");
        directory
            .upsert_node(node("sfu-b", "eu", SfuNodeState::Healthy, 1, 100, 10_000))
            .expect("node b");

        let first = directory
            .place_session(
                &scope(),
                &call("call-a"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("placement");
        assert!(!first.retained_sticky_placement);

        let sticky = directory
            .place_session(
                &scope(),
                &call("call-a"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("sticky");
        assert_eq!(sticky.node_id, first.node_id);
        assert!(sticky.retained_sticky_placement);
    }

    #[test]
    fn draining_node_migrates_existing_session_and_receives_no_new_placement() {
        let mut directory = SfuClusterDirectory::default();
        let draining_id = opaque("sfu-drain");
        directory
            .upsert_node(node(
                draining_id.as_str(),
                "eu",
                SfuNodeState::Healthy,
                0,
                100,
                10_000,
            ))
            .expect("draining candidate");
        let initial = directory
            .place_session(
                &scope(),
                &call("call-draining"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("initial placement");
        assert_eq!(initial.node_id, draining_id);

        directory
            .upsert_node(node("sfu-new", "eu", SfuNodeState::Healthy, 0, 100, 10_000))
            .expect("new candidate");
        directory
            .mark_draining(&draining_id)
            .expect("mark draining");

        let migrated = directory
            .place_session(
                &scope(),
                &call("call-draining"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("migrate draining placement");
        assert_eq!(migrated.node_id.as_str(), "sfu-new");
        assert!(!migrated.retained_sticky_placement);
        assert_eq!(
            directory
                .node_with_capacity(&draining_id)
                .expect("draining capacity")
                .reserved_sessions,
            0
        );
        assert_eq!(
            directory
                .node_with_capacity(&opaque("sfu-new"))
                .expect("replacement capacity")
                .reserved_sessions,
            1
        );

        let fresh = directory
            .place_session(
                &scope(),
                &call("call-fresh"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("fresh placement");
        assert_eq!(fresh.node_id.as_str(), "sfu-new");
        assert!(!fresh.retained_sticky_placement);
    }

    #[test]
    fn draining_node_retains_existing_session_when_no_replacement_capacity_exists() {
        let mut directory = SfuClusterDirectory::default();
        let draining_id = opaque("sfu-drain-only");
        directory
            .upsert_node(node(
                draining_id.as_str(),
                "eu",
                SfuNodeState::Healthy,
                0,
                1,
                10_000,
            ))
            .expect("draining candidate");
        directory
            .place_session(
                &scope(),
                &call("call-draining-only"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("initial placement");
        directory
            .upsert_node(node("sfu-full", "eu", SfuNodeState::Healthy, 1, 1, 10_000))
            .expect("full replacement");
        directory
            .mark_draining(&draining_id)
            .expect("mark draining");

        let retained = directory
            .place_session(
                &scope(),
                &call("call-draining-only"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("retain draining placement");
        assert_eq!(retained.node_id, draining_id);
        assert!(retained.retained_sticky_placement);
        assert_eq!(
            directory
                .node_with_capacity(&draining_id)
                .expect("draining capacity")
                .reserved_sessions,
            1
        );
        assert_eq!(
            directory
                .node_with_capacity(&opaque("sfu-full"))
                .expect("full capacity")
                .reserved_sessions,
            0
        );
    }

    #[test]
    fn expired_or_unavailable_sticky_node_fails_over_to_live_capacity() {
        let mut directory = SfuClusterDirectory::default();
        let expired = opaque("sfu-expired");
        directory
            .upsert_node(node(
                expired.as_str(),
                "eu",
                SfuNodeState::Healthy,
                0,
                100,
                10_000,
            ))
            .expect("initial node");
        let initial = directory
            .place_session(
                &scope(),
                &call("call-failover"),
                &SfuPlacementPolicy::default(),
                50,
            )
            .expect("initial placement");
        assert_eq!(initial.node_id, expired);

        directory
            .upsert_node(node(
                expired.as_str(),
                "eu",
                SfuNodeState::Healthy,
                1,
                100,
                99,
            ))
            .expect("expire node");
        directory
            .upsert_node(node(
                "sfu-live",
                "eu",
                SfuNodeState::Healthy,
                0,
                100,
                10_000,
            ))
            .expect("live node");

        let decision = directory
            .place_session(
                &scope(),
                &call("call-failover"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("failover");
        assert_eq!(decision.node_id.as_str(), "sfu-live");
        assert!(!decision.retained_sticky_placement);
    }

    #[test]
    fn unavailable_sticky_preserves_source_reservation_until_failover_can_commit() {
        let mut directory = SfuClusterDirectory::default();
        let failed = opaque("sfu-unavailable");
        directory
            .upsert_node(node(
                failed.as_str(),
                "eu",
                SfuNodeState::Healthy,
                0,
                1,
                10_000,
            ))
            .expect("initial node");
        directory
            .place_session(
                &scope(),
                &call("call-unavailable"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("initial placement");

        directory
            .upsert_node(node(
                failed.as_str(),
                "eu",
                SfuNodeState::Unavailable,
                0,
                1,
                10_000,
            ))
            .expect("mark unavailable");
        directory
            .upsert_node(node("sfu-full", "eu", SfuNodeState::Healthy, 1, 1, 10_000))
            .expect("full replacement");

        assert_eq!(
            directory.place_session(
                &scope(),
                &call("call-unavailable"),
                &SfuPlacementPolicy::default(),
                100,
            ),
            Err(SfuPlacementError::NoHealthyCapacity)
        );
        assert_eq!(
            directory
                .node_with_capacity(&failed)
                .expect("failed node accounting")
                .reserved_sessions,
            1
        );
        assert_eq!(
            directory
                .node_with_capacity(&opaque("sfu-full"))
                .expect("full node accounting")
                .reserved_sessions,
            0
        );

        directory
            .upsert_node(node("sfu-full", "eu", SfuNodeState::Healthy, 0, 1, 20_000))
            .expect("replacement recovers capacity");
        let migrated = directory
            .place_session(
                &scope(),
                &call("call-unavailable"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("retry migration");
        assert_eq!(migrated.node_id.as_str(), "sfu-full");
        assert!(!migrated.retained_sticky_placement);
        assert_eq!(
            directory
                .node_with_capacity(&failed)
                .expect("failed node accounting")
                .reserved_sessions,
            0
        );
        assert_eq!(
            directory
                .node_with_capacity(&opaque("sfu-full"))
                .expect("replacement accounting")
                .reserved_sessions,
            1
        );
    }

    #[test]
    fn removing_worker_clears_stale_stickiness_and_allows_fresh_failover() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("sfu-old", "eu", SfuNodeState::Healthy, 0, 100, 10_000))
            .expect("old node");
        let initial = directory
            .place_session(
                &scope(),
                &call("call-remove"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("initial placement");
        assert_eq!(initial.node_id.as_str(), "sfu-old");

        directory.remove_node(&initial.node_id);
        directory
            .upsert_node(node("sfu-new", "eu", SfuNodeState::Healthy, 0, 100, 10_000))
            .expect("new node");
        let failover = directory
            .place_session(
                &scope(),
                &call("call-remove"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("fresh failover");
        assert_eq!(failover.node_id.as_str(), "sfu-new");
        assert!(!failover.retained_sticky_placement);
    }

    #[test]
    fn region_policy_fails_closed_without_allowed_cross_region_capacity() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("sfu-us", "us", SfuNodeState::Healthy, 1, 100, 10_000))
            .expect("us node");
        let strict = SfuPlacementPolicy {
            preferred_region: Some("eu".to_owned()),
            allow_cross_region_failover: false,
        };
        assert_eq!(
            directory.place_session(&scope(), &call("call-region"), &strict, 100),
            Err(SfuPlacementError::NoHealthyCapacity)
        );

        let permissive = SfuPlacementPolicy {
            allow_cross_region_failover: true,
            ..strict
        };
        let decision = directory
            .place_session(&scope(), &call("call-region"), &permissive, 100)
            .expect("cross-region failover");
        assert_eq!(decision.node_id.as_str(), "sfu-us");
        assert!(decision.crossed_region);
    }

    #[test]
    fn fresh_placement_reserves_and_release_returns_capacity() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("single", "eu", SfuNodeState::Healthy, 0, 1, 10_000))
            .expect("single node");

        let first = directory
            .place_session(
                &scope(),
                &call("call-one"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("first placement");
        assert_eq!(first.node_id.as_str(), "single");
        assert_eq!(
            directory.place_session(
                &scope(),
                &call("call-two"),
                &SfuPlacementPolicy::default(),
                100,
            ),
            Err(SfuPlacementError::NoHealthyCapacity)
        );

        directory
            .release_session(&scope(), &call("call-one"))
            .expect("release capacity");
        let second = directory
            .place_session(
                &scope(),
                &call("call-two"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("second placement");
        assert_eq!(second.node_id.as_str(), "single");
    }

    #[test]
    fn heartbeat_cannot_erase_coordinator_capacity_reservation() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("single", "eu", SfuNodeState::Healthy, 0, 1, 10_000))
            .expect("single node");
        directory
            .place_session(
                &scope(),
                &call("call-one"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("first placement");

        directory
            .upsert_node(node("single", "eu", SfuNodeState::Healthy, 0, 1, 20_000))
            .expect("worker heartbeat refresh");
        let snapshot = directory
            .node_with_capacity(&opaque("single"))
            .expect("capacity snapshot");
        assert_eq!(snapshot.node.active_sessions, 0);
        assert_eq!(snapshot.reserved_sessions, 1);
        assert_eq!(snapshot.effective_sessions, 1);

        assert_eq!(
            directory.place_session(
                &scope(),
                &call("call-two"),
                &SfuPlacementPolicy::default(),
                100,
            ),
            Err(SfuPlacementError::NoHealthyCapacity)
        );

        directory
            .release_session(&scope(), &call("call-one"))
            .expect("release coordinator reservation");
        directory
            .place_session(
                &scope(),
                &call("call-two"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("capacity is reusable after release");
    }

    #[test]
    fn worker_reported_load_and_pending_reservations_are_counted_conservatively() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("node", "eu", SfuNodeState::Healthy, 0, 2, 10_000))
            .expect("node");
        directory
            .place_session(
                &scope(),
                &call("reserved"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("reservation");

        directory
            .upsert_node(node("node", "eu", SfuNodeState::Healthy, 1, 2, 20_000))
            .expect("worker heartbeat");
        assert_eq!(
            directory.place_session(
                &scope(),
                &call("second"),
                &SfuPlacementPolicy::default(),
                100,
            ),
            Err(SfuPlacementError::NoHealthyCapacity)
        );

        directory
            .release_session(&scope(), &call("reserved"))
            .expect("release reservation");
        directory
            .place_session(
                &scope(),
                &call("second"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("one reported active plus one reservation fits");
    }

    #[test]
    fn rendezvous_distribution_does_not_collapse_common_prefix_workers() {
        let mut counts = std::collections::BTreeMap::<String, usize>::new();
        for index in 0..1_024_u32 {
            let mut directory = SfuClusterDirectory::default();
            for id in ["sfu-1", "sfu-2", "sfu-3", "sfu-4"] {
                directory
                    .upsert_node(node(id, "eu", SfuNodeState::Healthy, 0, 2_000, 10_000))
                    .expect("worker");
            }
            let decision = directory
                .place_session(
                    &scope(),
                    &call(&format!("call-{index}")),
                    &SfuPlacementPolicy::default(),
                    100,
                )
                .expect("placement");
            *counts
                .entry(decision.node_id.as_str().to_owned())
                .or_default() += 1;
        }

        assert_eq!(counts.len(), 4);
        for (node_id, count) in counts {
            assert!(
                (160..=352).contains(&count),
                "rendezvous distribution collapsed for {node_id}: {count}"
            );
        }
    }

    #[test]
    fn expired_worker_pruning_reclaims_capacity_and_stale_stickiness() {
        let mut directory = SfuClusterDirectory::default();
        directory
            .upsert_node(node("expired", "eu", SfuNodeState::Healthy, 0, 100, 100))
            .expect("expired node");
        directory
            .place_session(
                &scope(),
                &call("stale-call"),
                &SfuPlacementPolicy::default(),
                50,
            )
            .expect("initial placement");
        directory
            .upsert_node(node("live", "eu", SfuNodeState::Healthy, 0, 100, 10_000))
            .expect("live node");

        assert_eq!(directory.prune_expired_nodes(100), 1);
        assert!(directory.node(&opaque("expired")).is_none());

        let replacement = directory
            .place_session(
                &scope(),
                &call("stale-call"),
                &SfuPlacementPolicy::default(),
                100,
            )
            .expect("fresh placement after prune");
        assert_eq!(replacement.node_id.as_str(), "live");
        assert!(!replacement.retained_sticky_placement);
    }

    #[test]
    fn cluster_directory_rejects_unbounded_worker_registration() {
        let mut directory = SfuClusterDirectory::default();
        for index in 0..MAX_SFU_CLUSTER_NODES {
            directory
                .upsert_node(node(
                    &format!("sfu-{index}"),
                    "eu",
                    SfuNodeState::Healthy,
                    0,
                    100,
                    10_000,
                ))
                .expect("bounded node");
        }
        assert_eq!(directory.nodes().len(), MAX_SFU_CLUSTER_NODES);
        assert_eq!(
            directory.upsert_node(node(
                "sfu-overflow",
                "eu",
                SfuNodeState::Healthy,
                0,
                100,
                10_000,
            )),
            Err(SfuPlacementError::InvalidNode)
        );

        directory
            .upsert_node(node("sfu-0", "eu", SfuNodeState::Draining, 1, 100, 20_000))
            .expect("existing node refresh remains allowed");
        assert_eq!(
            directory.node(&opaque("sfu-0")).expect("node").state,
            SfuNodeState::Draining
        );
    }

    #[test]
    fn invalid_or_full_nodes_never_become_new_placements() {
        let mut directory = SfuClusterDirectory::default();
        assert_eq!(
            directory.upsert_node(node("bad", "", SfuNodeState::Healthy, 0, 10, 10_000)),
            Err(SfuPlacementError::InvalidNode)
        );
        directory
            .upsert_node(node("full", "eu", SfuNodeState::Healthy, 10, 10, 10_000))
            .expect("full node registration");
        assert_eq!(
            directory.place_session(
                &scope(),
                &call("call-full"),
                &SfuPlacementPolicy::default(),
                100,
            ),
            Err(SfuPlacementError::NoHealthyCapacity)
        );
    }
}

/// Authority facts of one fan-out target that a successful re-check proved at a
/// given authorization revision. Everything the per-target re-check depends on
/// besides durable state is part of the key; durable state is covered by the
/// revision pair (evaluator, store).
#[derive(Debug, Clone, PartialEq)]
struct SfuAuthorityKey {
    target: SfuForwardTarget,
    scope: ucr_model::TenantScope,
    call_id: ucr_model::CallId,
    group_id: ucr_model::GroupId,
    source: ucr_model::PrincipalRef,
    source_device_id: DeviceId,
    negotiation_ref: ucr_model::OpaqueId,
    negotiation_generation: u64,
    crypto_epoch: u64,
    crypto_state_ref: ucr_model::OpaqueId,
}

/// Optional bounded SFU authority-key observation cache for embedders.
///
/// Entries are diagnostic only: no cached key can authorize a media sink.
/// Every forwarding attempt still passes the canonical revision-fenced
/// dispatcher, including when both authority revisions remain unchanged.
/// The production gRPC runtime does not enable this observation cache.
#[derive(Debug, Default)]
pub struct SfuAuthorizationCache {
    entries: std::sync::Mutex<SfuAuthorizationCacheState>,
}

#[derive(Debug, Default)]
struct SfuAuthorizationCacheState {
    revision: Option<(u64, u64)>,
    proved: Vec<SfuAuthorityKey>,
    hits: u64,
}

impl SfuAuthorizationCache {
    /// Bound on remembered targets; one Call never has more recipients.
    const MAX_ENTRIES: usize = MAX_CALL_PARTICIPANTS * 4;

    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Legacy embedder setting for optional cache observations. The production
    /// media path never enables this cache or skips live authorization.
    #[must_use]
    pub fn enabled_from_env() -> bool {
        std::env::var("UCR_SFU_AUTH_CACHE").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on"
            )
        })
    }

    /// Number of stable authority-key observations (not authorization skips).
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.entries.lock().map_or(0, |state| state.hits)
    }

    fn lookup(&self, revision: (u64, u64), key: &SfuAuthorityKey) -> bool {
        let Ok(mut state) = self.entries.lock() else {
            return false;
        };
        if state.revision != Some(revision) {
            state.revision = Some(revision);
            state.proved.clear();
            return false;
        }
        let hit = state.proved.iter().any(|proved| proved == key);
        if hit {
            state.hits = state.hits.saturating_add(1);
        }
        hit
    }

    fn remember(&self, revision: (u64, u64), key: SfuAuthorityKey) {
        let Ok(mut state) = self.entries.lock() else {
            return;
        };
        if state.revision != Some(revision) {
            // Authority moved while we were checking: do not remember a proof
            // made against an older snapshot.
            return;
        }
        if state.proved.len() >= Self::MAX_ENTRIES {
            state.proved.clear();
        }
        state.proved.push(key);
    }
}

/// Same fail-closed delivery contract as [`dispatch_validated_forward_batch`].
/// Cache entries are non-authoritative diagnostics and never skip the live
/// revision-fenced authorization and recipient checks.
///
/// # Errors
/// Same as [`dispatch_validated_forward_batch`].
pub fn dispatch_validated_forward_batch_cached<A, S, E, C>(
    runtime: &SfuRuntime<'_, A, S, E, C>,
    cache: &SfuAuthorizationCache,
    batch: &SfuValidatedForwardBatch,
    sink: &dyn SfuForwardSink,
) -> Result<SfuForwardOutcome, SfuError>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver
        + AuthorizationEvaluator,
    E: GroupMediaE2eeCapabilityProvider,
    C: SfuCapabilityProvider,
{
    let store = runtime.store;
    dispatch_validated_forward_batch_cached_with(
        runtime,
        cache,
        &|| store.authorization_revision(),
        batch,
        sink,
    )
}

/// Same as [`dispatch_validated_forward_batch_cached`] for embedders whose
/// store type is not statically an [`AuthorizationEvaluator`]: the caller
/// supplies the store's monotonic authorization revision for cache bookkeeping.
/// `None` disables bookkeeping, but cannot bypass the live authorization fence.
///
/// # Errors
/// Same as [`dispatch_validated_forward_batch`].
pub fn dispatch_validated_forward_batch_cached_with<A, S, E, C>(
    runtime: &SfuRuntime<'_, A, S, E, C>,
    cache: &SfuAuthorizationCache,
    store_revision: &dyn Fn() -> Option<u64>,
    batch: &SfuValidatedForwardBatch,
    sink: &dyn SfuForwardSink,
) -> Result<SfuForwardOutcome, SfuError>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
    E: GroupMediaE2eeCapabilityProvider,
    C: SfuCapabilityProvider,
{
    // The cache may record a stable authority key, but a cache hit is never
    // authorization to emit media. Source, recipient and revocation state must
    // be checked by the same revision-fenced dispatcher used by uncached calls.
    // An absent store revision disables only cache bookkeeping, not the fence.
    let revision = runtime
        .authorization
        .authorization_revision()
        .zip(store_revision());
    let outcome = dispatch_validated_forward_batch(runtime, batch, sink)?;
    if let Some(revision) = revision {
        let header = &batch.envelope.frame.header;
        for target in &batch.targets {
            let key = SfuAuthorityKey {
                target: target.clone(),
                scope: header.scope.clone(),
                call_id: header.call_id.clone(),
                group_id: header.group_id.clone(),
                source: header.source.clone(),
                source_device_id: header.source_device_id.clone(),
                negotiation_ref: header.negotiation_ref.clone(),
                negotiation_generation: header.negotiation_generation,
                crypto_epoch: header.crypto_epoch,
                crypto_state_ref: header.crypto_state_ref.clone(),
            };
            if !cache.lookup(revision, &key) {
                cache.remember(revision, key);
            }
        }
    }
    Ok(outcome)
}
