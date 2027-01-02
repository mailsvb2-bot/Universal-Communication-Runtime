pub const CLIENT: &str = concat!(
    include_str!("../../../ucr-realtime-web/static/client.html"),
    include_str!("../../../ucr-realtime-web/static/peer_stats_reader.js"),
    include_str!("../../../ucr-realtime-web/static/media_diagnostics.js"),
    include_str!("../../../ucr-realtime-web/static/transport_leg_owner.js"),
    include_str!("../../../ucr-realtime-web/static/standby_transport.js"),
    include_str!("../../../ucr-realtime-web/static/webrtc_session.js"),
    include_str!("../../../ucr-realtime-web/static/client.js"),
);
