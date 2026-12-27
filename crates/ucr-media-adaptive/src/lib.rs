use ucr_model::{
    AdaptiveMediaDecision, AdaptiveMediaStage, AdaptiveMediaTelemetry, MediaThermalState,
};
use ucr_protocol::{
    ADAPTIVE_DEGRADE_CONFIRM_SAMPLES, ADAPTIVE_RECOVERY_CONFIRM_SAMPLES,
    AdaptiveMediaProtocolError, adaptive_media_pressures, one_step_better,
    reference_deferred_fallbacks, reference_opus_target_bitrate, reference_stage_for_telemetry,
    reference_video_config, stage_requires_media_renegotiation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveMediaError {
    Protocol(AdaptiveMediaProtocolError),
}

impl From<AdaptiveMediaProtocolError> for AdaptiveMediaError {
    fn from(error: AdaptiveMediaProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// Ephemeral Phase-23 controller. It owns hysteresis only: no Call, route, transport, crypto,
/// persistence, or delivery authority is duplicated here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptiveMediaController {
    current_stage: AdaptiveMediaStage,
    pending_stage: Option<AdaptiveMediaStage>,
    pending_samples: u8,
    loss_basis_points: Option<u32>,
    slides: bool,
}

impl AdaptiveMediaController {
    #[must_use]
    pub const fn new(initial_stage: AdaptiveMediaStage) -> Self {
        Self {
            current_stage: initial_stage,
            pending_stage: None,
            pending_samples: 0,
            loss_basis_points: None,
            slides: false,
        }
    }

    #[must_use]
    pub const fn current_stage(&self) -> AdaptiveMediaStage {
        self.current_stage
    }

    /// Discard samples owned by the previous transport or source.
    pub fn reset_network_history(&mut self) {
        self.loss_basis_points = None;
        self.clear_pending();
    }

    /// Observes one bounded telemetry sample and returns the currently actionable media decision.
    ///
    /// Degradation is confirmed faster than recovery; a critical thermal signal or loss of any
    /// sustainable realtime profile applies immediately. Recovery advances only one quality rung at
    /// a time. This prevents a single optimistic sample from jumping from fallback to high video.
    ///
    /// # Errors
    /// Returns canonical telemetry/profile validation failures without mutating controller state.
    pub fn observe(
        &mut self,
        telemetry: &AdaptiveMediaTelemetry,
    ) -> Result<AdaptiveMediaDecision, AdaptiveMediaError> {
        let mut recommended = reference_stage_for_telemetry(telemetry)?;
        let pressures = adaptive_media_pressures(telemetry)?;
        let previous = self.current_stage;

        let current = u32::from(telemetry.packet_loss_basis_points);
        let loss = (35 * current + 65 * self.loss_basis_points.unwrap_or(current) + 50) / 100;
        let mut smoothed = telemetry.clone();
        smoothed.packet_loss_basis_points = u16::try_from(loss).unwrap_or(u16::MAX);
        if current <= 1_500 {
            recommended = reference_stage_for_telemetry(&smoothed)?;
        }
        let mut local = telemetry.clone();
        local.packet_loss_basis_points = 0;
        local.estimated_bandwidth_bps = 5_000_000;
        let local_allows_video = reference_stage_for_telemetry(&local)? < AdaptiveMediaStage::Audio;
        self.loss_basis_points = Some(loss);
        let slides = previous < AdaptiveMediaStage::Audio
            && local_allows_video
            && telemetry.estimated_bandwidth_bps >= 60_000
            && current <= 1_500
            && (telemetry.estimated_bandwidth_bps <= 110_000 || (800..=1_400).contains(&loss));
        if slides {
            self.current_stage = AdaptiveMediaStage::VideoLowFps;
            self.clear_pending();
        } else if previous >= AdaptiveMediaStage::Audio
            && recommended < AdaptiveMediaStage::Audio
            && loss >= 500
        {
            self.clear_pending();
        } else if self.slides && recommended >= AdaptiveMediaStage::Audio {
            self.current_stage = recommended;
            self.clear_pending();
        } else if recommended == self.current_stage {
            self.clear_pending();
        } else if recommended > self.current_stage {
            let required = if recommended == AdaptiveMediaStage::EventualFallbackRequired
                || telemetry.thermal_state == MediaThermalState::Critical
            {
                1
            } else {
                ADAPTIVE_DEGRADE_CONFIRM_SAMPLES
            };
            if self.record_pending(recommended) >= required {
                self.current_stage = recommended;
                self.clear_pending();
            }
        } else if self.record_pending(recommended) >= ADAPTIVE_RECOVERY_CONFIRM_SAMPLES {
            self.current_stage = one_step_better(self.current_stage);
            self.clear_pending();
        }

        let keep_slides = slides
            || (self.slides
                && self.current_stage == AdaptiveMediaStage::VideoLowFps
                && recommended < AdaptiveMediaStage::VideoLowFps);
        let profile_changed = self.slides != keep_slides;
        self.slides = keep_slides;
        let changed = previous != self.current_stage || profile_changed;
        let mut decision = self.decision(previous, changed, pressures)?;
        decision.requires_media_renegotiation |= profile_changed;
        if self.slides
            && let Some(video) = &mut decision.video
        {
            video.width = 160;
            video.height = 90;
            video.frame_rate = 2;
            video.target_bitrate_bps = 16_000;
        }
        if self.current_stage < AdaptiveMediaStage::AudioLowBitrate && loss > 200 {
            decision.opus_target_bitrate_bps =
                Some(decision.opus_target_bitrate_bps.unwrap_or(0).max(28_000));
        }
        Ok(decision)
    }

    fn record_pending(&mut self, stage: AdaptiveMediaStage) -> u8 {
        if self.pending_stage == Some(stage) {
            self.pending_samples = self.pending_samples.saturating_add(1);
        } else {
            self.pending_stage = Some(stage);
            self.pending_samples = 1;
        }
        self.pending_samples
    }

    fn clear_pending(&mut self) {
        self.pending_stage = None;
        self.pending_samples = 0;
    }

    fn decision(
        &self,
        previous: AdaptiveMediaStage,
        changed: bool,
        pressures: Vec<ucr_model::AdaptiveMediaPressure>,
    ) -> Result<AdaptiveMediaDecision, AdaptiveMediaError> {
        Ok(AdaptiveMediaDecision {
            stage: self.current_stage,
            changed,
            requires_media_renegotiation: changed
                && stage_requires_media_renegotiation(previous, self.current_stage),
            video: reference_video_config(self.current_stage)?,
            opus_target_bitrate_bps: reference_opus_target_bitrate(self.current_stage),
            deferred_fallbacks: reference_deferred_fallbacks(self.current_stage),
            pressures,
        })
    }
}

/// An already-authorized, already-encrypted quality layer advertised by the existing media owner.
/// This is selection metadata only: no stream, route, key, subscription or permission authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerVideoLayer {
    pub spatial_id: u8,
    pub width: u32,
    pub height: u32,
    pub frame_rate: u32,
    pub bitrate_bps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerLayerSelectionError {
    TooManyLayers,
    InvalidLayer,
    DuplicateLayer,
    InvalidViewport,
}

/// Pick the highest actually available decodable quality layer for **one viewer**.
/// Callers must first validate subscription permission and E2EE/epoch bindings through canonical
/// owners. This helper cannot authorize a feed or cause a transport switch.
///
/// A thumbnail has no reason to consume a Full HD layer; a pinned Full HD viewport gets the
/// highest fitting layer if the adaptive network/device stage permits it. Participant count,
/// room name and the words "webinar" / "conference" are intentionally not inputs.
///
/// A missing fitting layer is returned as None, never faked by an upscaled source.
/// Audio-only stages also select no video. Invalid/duplicate metadata fails closed.
/// No layer is synthesized and no plaintext access is required.
///
/// # Errors
/// Returns a bounded metadata error for invalid viewport dimensions, more than eight layers,
/// malformed layer properties, or duplicate spatial IDs.
pub fn select_viewer_video_layer(
    stage: AdaptiveMediaStage,
    viewport_width: u32,
    viewport_height: u32,
    layers: &[ViewerVideoLayer],
) -> Result<Option<ViewerVideoLayer>, ViewerLayerSelectionError> {
    if viewport_width == 0
        || viewport_height == 0
        || viewport_width > 7680
        || viewport_height > 4320
    {
        return Err(ViewerLayerSelectionError::InvalidViewport);
    }
    if layers.len() > 8 {
        return Err(ViewerLayerSelectionError::TooManyLayers);
    }
    for (i, layer) in layers.iter().enumerate() {
        if layer.width == 0
            || layer.height == 0
            || layer.width > 7680
            || layer.height > 4320
            || layer.frame_rate == 0
            || layer.frame_rate > 120
            || layer.bitrate_bps == 0
            || layer.bitrate_bps > 100_000_000
        {
            return Err(ViewerLayerSelectionError::InvalidLayer);
        }
        if layers[..i]
            .iter()
            .any(|prior| prior.spatial_id == layer.spatial_id)
        {
            return Err(ViewerLayerSelectionError::DuplicateLayer);
        }
    }

    let config =
        reference_video_config(stage).map_err(|_| ViewerLayerSelectionError::InvalidLayer)?;
    let Some(ceiling) = config else {
        return Ok(None);
    };
    let max_width = viewport_width.min(ceiling.width);
    let max_height = viewport_height.min(ceiling.height);
    Ok(layers
        .iter()
        .copied()
        .filter(|layer| {
            layer.width <= max_width
                && layer.height <= max_height
                && layer.bitrate_bps <= ceiling.target_bitrate_bps
                && layer.frame_rate <= ceiling.frame_rate
        })
        .max_by_key(|layer| {
            (
                u64::from(layer.width) * u64::from(layer.height),
                layer.frame_rate,
                layer.bitrate_bps,
            )
        }))
}

/// Ephemeral per-subscriber hysteresis. Quality drop and authorization-driven removal are
/// immediate; restoration to a better *actually available* layer requires two valid observations.
/// Never owns subscription, Call, E2EE epoch, codec, transport or publisher state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerLayerController {
    selected: Option<ViewerVideoLayer>,
    pending_improvement: Option<ViewerVideoLayer>,
    improvement_samples: u8,
}

impl ViewerLayerController {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            selected: None,
            pending_improvement: None,
            improvement_samples: 0,
        }
    }

    #[must_use]
    pub const fn selected(&self) -> Option<ViewerVideoLayer> {
        self.selected
    }

    /// Recompute one subscriber's layer from already-authorized advertised options.
    ///
    /// # Errors
    /// Returns bounded metadata errors without changing the current selection.
    pub fn observe(
        &mut self,
        stage: AdaptiveMediaStage,
        viewport_width: u32,
        viewport_height: u32,
        layers: &[ViewerVideoLayer],
    ) -> Result<Option<ViewerVideoLayer>, ViewerLayerSelectionError> {
        let preferred = select_viewer_video_layer(stage, viewport_width, viewport_height, layers)?;
        let Some(candidate) = preferred else {
            self.selected = None;
            self.pending_improvement = None;
            self.improvement_samples = 0;
            return Ok(None);
        };
        let current = self.selected;
        let current_still_suitable = current.is_some_and(|old| {
            layers.contains(&old)
                && old.width <= viewport_width
                && old.height <= viewport_height
                && reference_video_config(stage).is_ok_and(|cfg| {
                    cfg.is_some_and(|cap| {
                        old.width <= cap.width
                            && old.height <= cap.height
                            && old.frame_rate <= cap.frame_rate
                            && old.bitrate_bps <= cap.target_bitrate_bps
                    })
                })
        });
        if !current_still_suitable {
            self.selected = Some(candidate);
            self.pending_improvement = None;
            self.improvement_samples = 0;
            return Ok(self.selected);
        }
        if current == Some(candidate) {
            self.pending_improvement = None;
            self.improvement_samples = 0;
            return Ok(self.selected);
        }
        let Some(current) = current else {
            return Ok(self.selected);
        };
        let candidate_pixels = u64::from(candidate.width) * u64::from(candidate.height);
        let current_pixels = u64::from(current.width) * u64::from(current.height);
        if (
            candidate_pixels,
            candidate.frame_rate,
            candidate.bitrate_bps,
        ) < (current_pixels, current.frame_rate, current.bitrate_bps)
        {
            self.selected = Some(candidate);
            self.pending_improvement = None;
            self.improvement_samples = 0;
        } else if self.pending_improvement == Some(candidate) {
            self.improvement_samples = self.improvement_samples.saturating_add(1);
            if self.improvement_samples >= 2 {
                self.selected = Some(candidate);
                self.pending_improvement = None;
                self.improvement_samples = 0;
            }
        } else {
            self.pending_improvement = Some(candidate);
            self.improvement_samples = 1;
        }
        Ok(self.selected)
    }
}

impl Default for ViewerLayerController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use ucr_model::{
        AdaptiveMediaPressure, AdaptiveMediaStage, AdaptiveMediaTelemetry, DeferredMediaFallback,
        MediaThermalState,
    };

    use super::AdaptiveMediaController;

    #[test]
    fn slide_profile_and_recovery_follow_network_history() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video480p);
        let mut network = ideal();
        network.packet_loss_basis_points = 900;
        let decision = controller.observe(&network).expect("slides");
        let video = decision.video.expect("moving camera");
        assert_eq!((video.frame_rate, video.target_bitrate_bps), (2, 16_000));
        assert!(ucr_protocol::canonical_video_codec_config(&video).is_ok());
        assert_eq!(decision.opus_target_bitrate_bps, Some(28_000));
        network.estimated_bandwidth_bps = 0;
        assert!(
            controller
                .observe(&network)
                .expect("offline")
                .video
                .is_none()
        );
        controller.reset_network_history();
        network = ideal();
        network.packet_loss_basis_points = 600;
        let mut paused = AdaptiveMediaController::new(AdaptiveMediaStage::Audio);
        for _ in 0..10 {
            assert!(
                paused
                    .observe(&network)
                    .expect("hysteresis")
                    .video
                    .is_none()
            );
        }
    }

    #[test]
    fn viewer_quality_follows_viewport_and_telemetry_not_conference_label_or_count() {
        let layers = [
            super::ViewerVideoLayer {
                spatial_id: 0,
                width: 640,
                height: 360,
                frame_rate: 15,
                bitrate_bps: 300_000,
            },
            super::ViewerVideoLayer {
                spatial_id: 1,
                width: 1280,
                height: 720,
                frame_rate: 30,
                bitrate_bps: 1_800_000,
            },
            super::ViewerVideoLayer {
                spatial_id: 2,
                width: 1920,
                height: 1080,
                frame_rate: 30,
                bitrate_bps: 3_500_000,
            },
        ];
        let pick = |stage, width, height| {
            super::select_viewer_video_layer(stage, width, height, &layers).expect("valid")
        };
        assert_eq!(
            pick(AdaptiveMediaStage::Video1080p, 1920, 1080),
            Some(layers[2])
        );
        assert_eq!(
            pick(AdaptiveMediaStage::Video1080p, 1280, 720),
            Some(layers[1])
        );
        assert_eq!(
            pick(AdaptiveMediaStage::Video1080p, 640, 360),
            Some(layers[0])
        );
        assert_eq!(
            pick(AdaptiveMediaStage::Video720p, 1920, 1080),
            Some(layers[1])
        );
        assert_eq!(
            pick(AdaptiveMediaStage::Video480p, 1920, 1080),
            Some(layers[0])
        );
        assert_eq!(pick(AdaptiveMediaStage::Audio, 1920, 1080), None);
        assert_eq!(
            pick(AdaptiveMediaStage::EventualFallbackRequired, 1920, 1080),
            None
        );
    }

    #[test]
    fn viewer_quality_never_invents_full_hd_or_accepts_untrusted_layer_metadata() {
        use super::{
            ViewerLayerSelectionError as Error, ViewerVideoLayer as Layer,
            select_viewer_video_layer as select,
        };
        let small = Layer {
            spatial_id: 0,
            width: 640,
            height: 360,
            frame_rate: 15,
            bitrate_bps: 300_000,
        };
        assert_eq!(
            select(AdaptiveMediaStage::Video1080p, 1920, 1080, &[small]),
            Ok(Some(small))
        );
        assert_eq!(
            select(AdaptiveMediaStage::Video1080p, 1920, 1080, &[]),
            Ok(None)
        );
        assert_eq!(
            select(AdaptiveMediaStage::Video1080p, 0, 1080, &[small]),
            Err(Error::InvalidViewport)
        );
        assert_eq!(
            select(AdaptiveMediaStage::Video1080p, 1920, 1080, &[small, small]),
            Err(Error::DuplicateLayer)
        );
        assert_eq!(
            select(
                AdaptiveMediaStage::Video1080p,
                1920,
                1080,
                &[Layer {
                    bitrate_bps: 0,
                    ..small
                }]
            ),
            Err(Error::InvalidLayer)
        );
        assert_eq!(
            select(AdaptiveMediaStage::Video1080p, 1920, 1080, &[small; 9]),
            Err(Error::TooManyLayers)
        );
        assert_eq!(
            select(
                AdaptiveMediaStage::Video1080p,
                1920,
                1080,
                &[Layer {
                    spatial_id: 1,
                    width: 3840,
                    height: 2160,
                    frame_rate: 60,
                    bitrate_bps: 12_000_000
                }]
            ),
            Ok(None)
        );
    }

    #[test]
    fn quality_selection_scales_across_thousand_independent_viewers_without_a_room_mode() {
        let layers = [
            super::ViewerVideoLayer {
                spatial_id: 0,
                width: 640,
                height: 360,
                frame_rate: 12,
                bitrate_bps: 300_000,
            },
            super::ViewerVideoLayer {
                spatial_id: 1,
                width: 1280,
                height: 720,
                frame_rate: 30,
                bitrate_bps: 1_800_000,
            },
            super::ViewerVideoLayer {
                spatial_id: 2,
                width: 1920,
                height: 1080,
                frame_rate: 30,
                bitrate_bps: 3_500_000,
            },
        ];
        for viewer in 0..1_000 {
            let (stage, width, height, expected) = match viewer % 4 {
                0 => (AdaptiveMediaStage::Video1080p, 1920, 1080, Some(layers[2])),
                1 => (AdaptiveMediaStage::Video720p, 1920, 1080, Some(layers[1])),
                2 => (AdaptiveMediaStage::Video1080p, 640, 360, Some(layers[0])),
                _ => (AdaptiveMediaStage::Audio, 1920, 1080, None),
            };
            assert_eq!(
                super::select_viewer_video_layer(stage, width, height, &layers),
                Ok(expected),
                "unexpected layer for viewer {viewer}"
            );
        }
    }

    #[test]
    fn subscriber_switches_down_immediately_and_up_only_after_stable_samples() {
        let lower = super::ViewerVideoLayer {
            spatial_id: 0,
            width: 640,
            height: 360,
            frame_rate: 12,
            bitrate_bps: 300_000,
        };
        let higher = super::ViewerVideoLayer {
            spatial_id: 1,
            width: 1920,
            height: 1080,
            frame_rate: 30,
            bitrate_bps: 3_500_000,
        };
        let layers = [lower, higher];
        let mut receiver = super::ViewerLayerController::new();
        let observe = |controller: &mut super::ViewerLayerController, stage| {
            controller
                .observe(stage, 1920, 1080, &layers)
                .expect("bounded viewer quality")
        };
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::Video1080p),
            Some(higher)
        );
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::VideoLowFps),
            Some(lower)
        );
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::Video1080p),
            Some(lower)
        );
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::VideoLowFps),
            Some(lower)
        );
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::Video1080p),
            Some(lower)
        );
        assert_eq!(
            observe(&mut receiver, AdaptiveMediaStage::Video1080p),
            Some(higher)
        );
        assert_eq!(observe(&mut receiver, AdaptiveMediaStage::Audio), None);
        assert_eq!(receiver.selected(), None);
    }

    #[test]
    fn subscriber_selection_rejects_invalid_updates_without_changing_running_layer() {
        let valid = super::ViewerVideoLayer {
            spatial_id: 0,
            width: 640,
            height: 360,
            frame_rate: 12,
            bitrate_bps: 300_000,
        };
        let mut receiver = super::ViewerLayerController::default();
        assert_eq!(
            receiver.observe(AdaptiveMediaStage::Video1080p, 640, 360, &[valid]),
            Ok(Some(valid))
        );
        assert_eq!(
            receiver.observe(AdaptiveMediaStage::Video1080p, 0, 360, &[valid]),
            Err(super::ViewerLayerSelectionError::InvalidViewport)
        );
        assert_eq!(receiver.selected(), Some(valid));
        assert_eq!(
            receiver.observe(AdaptiveMediaStage::Video1080p, 640, 360, &[]),
            Ok(None)
        );
        assert_eq!(receiver.selected(), None);
    }

    fn ideal() -> AdaptiveMediaTelemetry {
        AdaptiveMediaTelemetry {
            estimated_bandwidth_bps: 8_000_000,
            packet_loss_basis_points: 20,
            jitter_ms: 10,
            rtt_ms: 40,
            cpu_utilization_percent: 30,
            gpu_utilization_percent: Some(25),
            battery_percent: 90,
            external_power: false,
            thermal_state: MediaThermalState::Nominal,
        }
    }

    #[test]
    fn degradation_requires_confirmation_but_recovery_is_slower_and_stepwise() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video1080p);
        let mut poor = ideal();
        poor.estimated_bandwidth_bps = 1_400_000;
        assert_eq!(
            controller.observe(&poor).expect("one").stage,
            AdaptiveMediaStage::Video1080p
        );
        let degraded = controller.observe(&poor).expect("two");
        assert_eq!(degraded.stage, AdaptiveMediaStage::Video480p);
        assert!(degraded.changed);
        assert!(degraded.requires_media_renegotiation);

        for _ in 0..3 {
            assert_eq!(
                controller.observe(&ideal()).expect("recover hold").stage,
                AdaptiveMediaStage::Video480p
            );
        }
        assert_eq!(
            controller.observe(&ideal()).expect("recover").stage,
            AdaptiveMediaStage::Video720p
        );
    }

    #[test]
    fn one_bad_sample_does_not_flap_quality() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video720p);
        let mut poor = ideal();
        poor.jitter_ms = 110;
        assert_eq!(
            controller.observe(&poor).expect("poor").stage,
            AdaptiveMediaStage::Video720p
        );
        assert_eq!(
            controller.observe(&ideal()).expect("good").stage,
            AdaptiveMediaStage::Video720p
        );
    }

    #[test]
    fn contradictory_sample_resets_pending_degradation_evidence() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video720p);
        let mut poor = ideal();
        poor.jitter_ms = 110;
        assert_eq!(
            controller.observe(&poor).expect("poor one").stage,
            AdaptiveMediaStage::Video720p
        );
        assert_eq!(
            controller.observe(&ideal()).expect("reset").stage,
            AdaptiveMediaStage::Video720p
        );
        assert_eq!(
            controller.observe(&poor).expect("poor after reset").stage,
            AdaptiveMediaStage::Video720p
        );
        assert_eq!(
            controller.observe(&poor).expect("poor confirmed").stage,
            AdaptiveMediaStage::VideoLowFps
        );
    }

    #[test]
    fn invalid_telemetry_does_not_mutate_hysteresis_state() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video1080p);
        let mut poor = ideal();
        poor.estimated_bandwidth_bps = 1_400_000;
        assert_eq!(
            controller.observe(&poor).expect("pending").stage,
            AdaptiveMediaStage::Video1080p
        );
        let mut invalid = poor.clone();
        invalid.cpu_utilization_percent = 101;
        assert!(controller.observe(&invalid).is_err());
        assert_eq!(
            controller
                .observe(&poor)
                .expect("confirmed after invalid")
                .stage,
            AdaptiveMediaStage::Video480p
        );
    }

    #[test]
    fn critical_thermal_pressure_degrades_immediately_without_touching_security() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::Video1080p);
        let mut hot = ideal();
        hot.thermal_state = MediaThermalState::Critical;
        let decision = controller.observe(&hot).expect("hot");
        assert_eq!(decision.stage, AdaptiveMediaStage::AudioLowBitrate);
        assert_eq!(decision.opus_target_bitrate_bps, Some(16_000));
        assert!(decision.pressures.contains(&AdaptiveMediaPressure::Thermal));
    }

    #[test]
    fn loss_of_realtime_capacity_stops_at_explicit_eventual_boundary() {
        let mut controller = AdaptiveMediaController::new(AdaptiveMediaStage::AudioLowBitrate);
        let mut offline = ideal();
        offline.estimated_bandwidth_bps = 0;
        let decision = controller.observe(&offline).expect("fallback");
        assert_eq!(decision.stage, AdaptiveMediaStage::EventualFallbackRequired);
        assert_eq!(
            decision.deferred_fallbacks,
            vec![
                DeferredMediaFallback::VoiceMessage,
                DeferredMediaFallback::Text,
                DeferredMediaFallback::StoreAndForward,
            ]
        );
        assert!(!decision.requires_media_renegotiation);
    }
}
