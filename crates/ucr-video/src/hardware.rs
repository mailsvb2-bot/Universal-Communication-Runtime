//! Mobile encoder boundary. Only compressed frames leave this module, for
//! authorization and sealing by the existing endpoint media owner.
use super::{
    BitRate, Encoder, EncoderConfig, FrameRate, FrameType, MAX_ENCODED_VIDEO_FRAME_BYTES,
    OpenH264API, Profile, YUVBuffer,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareCodecKind {
    H264Baseline,
    H264High,
    Av1Main,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareEncoderConfig {
    pub codec: HardwareCodecKind,
    pub width: u32,
    pub height: u32,
    pub bitrate_bps: u32,
    pub fps: u8,
    pub temporal_layers: u8,
}

impl HardwareEncoderConfig {
    fn pixels(self) -> Result<usize, &'static str> {
        if !(16..=4096).contains(&self.width)
            || !(16..=4096).contains(&self.height)
            || !self.width.is_multiple_of(2)
            || !self.height.is_multiple_of(2)
            || !(1..=120).contains(&self.fps)
            || !(1..=3).contains(&self.temporal_layers)
            || !(1..=100_000_000).contains(&self.bitrate_bps)
        {
            return Err("unsupported encoder configuration");
        }
        usize::try_from(self.width * self.height).map_err(|_| "invalid NV12 dimensions")
    }
}

#[derive(Debug)]
pub struct EncodedHardwareFrame {
    pub bytes: Vec<u8>,
    pub is_keyframe: bool,
    pub temporal_layer: u8,
    pub timestamp_us: u64,
}

/// Implemented by the host's `VideoToolbox` or `MediaCodec` adapter.
pub trait VideoHardwareBackend: Send {
    fn is_hardware_accelerated(&self) -> bool;
    /// # Errors
    /// Rejects unsupported configurations.
    fn reconfigure(&mut self, config: HardwareEncoderConfig) -> Result<(), &'static str>;
    fn request_keyframe(&mut self);
    /// # Errors
    /// Rejects invalid NV12 input or a failed encode.
    fn encode_nv12(
        &mut self,
        nv12_planes: &[u8],
        timestamp_us: u64,
    ) -> Result<Vec<EncodedHardwareFrame>, &'static str>;
}

/// Re-encode the input on a hardware failure, never return a partial
/// hardware result. The fallback must support the negotiated codec.
pub struct FallbackVideoEncoder {
    hardware: Option<Box<dyn VideoHardwareBackend>>,
    software: Option<Encoder>,
    config: Option<HardwareEncoderConfig>,
    need_key: bool,
}

impl core::fmt::Debug for FallbackVideoEncoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FallbackVideoEncoder")
            .field("config", &self.config)
            .field("accelerated", &self.is_hardware_accelerated())
            .finish_non_exhaustive()
    }
}

impl FallbackVideoEncoder {
    #[must_use]
    pub fn new(hardware: Option<Box<dyn VideoHardwareBackend>>) -> Self {
        Self {
            hardware,
            software: None,
            config: None,
            need_key: true,
        }
    }

    fn activate_software(&mut self, config: HardwareEncoderConfig) -> Result<(), &'static str> {
        self.hardware = None;
        self.software = None;
        self.need_key = true;
        let profile = match config.codec {
            HardwareCodecKind::H264Baseline => Profile::Baseline,
            HardwareCodecKind::H264High => Profile::High,
            HardwareCodecKind::Av1Main => return Err("no negotiated AV1 software encoder"),
        };
        let settings = EncoderConfig::new()
            .profile(profile)
            .bitrate(BitRate::from_bps(config.bitrate_bps))
            .max_frame_rate(FrameRate::from_hz(f32::from(config.fps)));
        self.software = Some(
            Encoder::with_api_config(OpenH264API::from_source(), settings)
                .map_err(|_| "software encoder unavailable")?,
        );
        Ok(())
    }
}

impl VideoHardwareBackend for FallbackVideoEncoder {
    fn is_hardware_accelerated(&self) -> bool {
        self.hardware
            .as_ref()
            .is_some_and(|hw| hw.is_hardware_accelerated())
    }

    fn reconfigure(&mut self, config: HardwareEncoderConfig) -> Result<(), &'static str> {
        self.config = None;
        config.pixels()?;
        if !self
            .hardware
            .as_mut()
            .is_some_and(|hw| hw.is_hardware_accelerated() && hw.reconfigure(config).is_ok())
        {
            self.activate_software(config)?;
        }
        self.config = Some(config);
        self.request_keyframe();
        Ok(())
    }

    fn request_keyframe(&mut self) {
        self.need_key = true;
        if let Some(hw) = self.hardware.as_mut() {
            hw.request_keyframe();
        }
    }

    fn encode_nv12(
        &mut self,
        input: &[u8],
        timestamp_us: u64,
    ) -> Result<Vec<EncodedHardwareFrame>, &'static str> {
        let config = self.config.ok_or("encoder is not configured")?;
        let pixels = config.pixels()?;
        if input.len() != pixels + pixels / 2 {
            return Err("invalid NV12 length");
        }
        if let Some(hw) = self.hardware.as_mut() {
            if let Ok(frames) = hw.encode_nv12(input, timestamp_us)
                && frames
                    .first()
                    .is_none_or(|frame| !self.need_key || frame.is_keyframe)
                && frames.iter().all(|frame| {
                    !frame.bytes.is_empty()
                        && frame.bytes.len() <= MAX_ENCODED_VIDEO_FRAME_BYTES
                        && frame.temporal_layer < config.temporal_layers
                        && (!frame.is_keyframe || frame.temporal_layer == 0)
                        && frame.timestamp_us <= timestamp_us
                })
            {
                if !frames.is_empty() {
                    self.need_key = false;
                }
                return Ok(frames);
            }
            self.activate_software(config)?;
        }
        let encoder = self
            .software
            .as_mut()
            .ok_or("no compatible software encoder")?;
        // NV12's interleaved chroma becomes planar I420 for OpenH264.
        let mut yuv = Vec::with_capacity(input.len());
        yuv.extend_from_slice(&input[..pixels]);
        yuv.extend(input[pixels..].iter().step_by(2).copied());
        yuv.extend(input[pixels + 1..].iter().step_by(2).copied());
        let yuv = YUVBuffer::from_vec(yuv, config.width as usize, config.height as usize);
        if self.need_key {
            encoder.force_intra_frame();
        }
        let frame = encoder.encode(&yuv).map_err(|_| "software encode failed")?;
        let is_keyframe = matches!(frame.frame_type(), FrameType::IDR | FrameType::I);
        let bytes = frame.to_vec();
        if bytes.is_empty()
            || bytes.len() > MAX_ENCODED_VIDEO_FRAME_BYTES
            || self.need_key && !is_keyframe
        {
            self.need_key = true;
            return Err("invalid software frame");
        }
        self.need_key = false;
        Ok(vec![EncodedHardwareFrame {
            bytes,
            is_keyframe,
            temporal_layer: 0,
            timestamp_us,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Failing;
    impl VideoHardwareBackend for Failing {
        fn is_hardware_accelerated(&self) -> bool {
            true
        }
        fn reconfigure(&mut self, _: HardwareEncoderConfig) -> Result<(), &'static str> {
            Ok(())
        }
        fn request_keyframe(&mut self) {}
        fn encode_nv12(
            &mut self,
            _: &[u8],
            _: u64,
        ) -> Result<Vec<EncodedHardwareFrame>, &'static str> {
            Err("unavailable")
        }
    }
    const CONFIG: HardwareEncoderConfig = HardwareEncoderConfig {
        codec: HardwareCodecKind::H264Baseline,
        width: 320,
        height: 180,
        bitrate_bps: 250_000,
        fps: 24,
        temporal_layers: 1,
    };

    #[test]
    fn nv12_fallback_restarts_with_an_encoded_reference() {
        let mut encoder = FallbackVideoEncoder::new(Some(Box::new(Failing)));
        encoder.reconfigure(CONFIG).unwrap();
        assert!(encoder.encode_nv12(&[0; 2], 0).is_err());
        assert!(encoder.is_hardware_accelerated());
        let input = vec![128; 320 * 180 * 3 / 2];
        let result = encoder.encode_nv12(&input, 123).unwrap();
        assert!(!encoder.is_hardware_accelerated());
        assert_eq!(result.len(), 1);
        assert!(result[0].is_keyframe);
        assert_eq!(result[0].timestamp_us, 123);
        assert!(result[0].bytes.starts_with(&[0, 0, 0, 1]));
        assert!(
            encoder
                .reconfigure(HardwareEncoderConfig {
                    width: 319,
                    ..CONFIG
                })
                .is_err()
        );
        assert!(encoder.encode_nv12(&input, 124).is_err());
    }
    #[test]
    fn no_codec_substitution_on_av1_failure() {
        let mut encoder = FallbackVideoEncoder::new(Some(Box::new(Failing)));
        encoder
            .reconfigure(HardwareEncoderConfig {
                codec: HardwareCodecKind::Av1Main,
                ..CONFIG
            })
            .unwrap();
        assert!(
            encoder
                .encode_nv12(&vec![128; 320 * 180 * 3 / 2], 1)
                .is_err()
        );
    }
}
