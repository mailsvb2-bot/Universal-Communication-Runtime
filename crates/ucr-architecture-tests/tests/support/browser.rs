pub const CLIENT: &str = concat!(
    include_str!("../../../ucr-realtime-web/static/client.html"),
    include_str!("../../../ucr-realtime-web/static/media_diagnostics.js"),
    include_str!("../../../ucr-realtime-web/static/transport_route.js"),
    include_str!("../../../ucr-realtime-web/static/media_audio.js"),
    include_str!("../../../ucr-realtime-web/static/media_rtp_observation.js"),
    include_str!("../../../ucr-realtime-web/static/webrtc_session.js"),
    include_str!("../../../ucr-realtime-web/static/media_visual.js"),
    include_str!("../../../ucr-realtime-web/static/media_devices.js"),
    include_str!("../../../ucr-realtime-web/static/media_peer.js"),
    include_str!("../../../ucr-realtime-web/static/media_recovery.js"),
    include_str!("../../../ucr-realtime-web/static/client.js"),
);
