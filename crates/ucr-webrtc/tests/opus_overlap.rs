//! Exercise the real ICE writer with two distinct nominated loopback routes.
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};
use webrtc::{
    ice::{
        agent::{Agent, agent_config::AgentConfig, handover::with_opus_overlap},
        candidate::{Candidate, CandidateType, candidate_base::unmarshal_candidate},
        network_type::NetworkType,
    },
    util::Conn,
};

async fn agent() -> Agent {
    Agent::new(AgentConfig {
        network_types: vec![NetworkType::Udp4],
        candidate_types: vec![CandidateType::Host],
        include_loopback: true,
        ip_filter: Arc::new(Some(Box::new(|ip| ip.is_loopback()))),
        ..Default::default()
    })
    .await
    .unwrap()
}

async fn gather(from: &Agent, to: &Agent) {
    let (tx, mut rx) = mpsc::channel(1);
    from.on_candidate(Box::new(move |candidate| {
        let tx = tx.clone();
        Box::pin(async move {
            if candidate.is_none() {
                tx.send(()).await.unwrap();
            }
        })
    }));
    from.gather_candidates().unwrap();
    rx.recv().await.unwrap();
    for c in from.get_local_candidates().await.unwrap() {
        let remote: Arc<dyn Candidate + Send + Sync> =
            Arc::new(unmarshal_candidate(&c.marshal()).unwrap());
        to.add_remote_candidate(&remote).unwrap();
    }
}

async fn check_packet(rx: &impl Conn, expected: &[u8]) {
    let mut buffer = [0; 128];
    let len = timeout(Duration::from_millis(400), rx.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], expected);
}

#[tokio::test]
async fn copies_only_opus_during_restart_overlap() {
    timeout(Duration::from_secs(8), async {
        let (sender, old, new) = (agent().await, agent().await, agent().await);
        gather(&sender, &old).await;
        gather(&old, &sender).await;
        let (a, b) = sender.get_local_user_credentials().await;
        let (c, d) = old.get_local_user_credentials().await;
        let (_tx, rx) = mpsc::channel(1);
        let (_tx2, rx2) = mpsc::channel(1);
        let (tx, first) = tokio::try_join!(sender.dial(rx, c, d), old.accept(rx2, a, b)).unwrap();
        let mut opus = [0x55; 48];
        opus[..4].copy_from_slice(&[0x80, 0xef, 0xff, 0xff]);
        tx.send(&opus).await.unwrap();
        check_packet(&*first, &opus).await;

        with_opus_overlap(sender.restart(String::new(), String::new()))
            .await
            .unwrap();
        let (a, b) = sender.get_local_user_credentials().await;
        let (c, d) = new.get_local_user_credentials().await;
        sender.set_remote_credentials(c, d).await.unwrap();
        gather(&sender, &new).await;
        gather(&new, &sender).await;
        let (_tx3, rx3) = mpsc::channel(1);
        let second = new.accept(rx3, a, b).await.unwrap();
        while sender.get_selected_candidate_pair().is_none() {
            sleep(Duration::from_millis(5)).await;
        }
        let mut video = opus;
        video[1] = 96;
        tx.send(&video).await.unwrap();
        check_packet(&*second, &video).await;
        opus[2..4].fill(0);
        tx.send(&opus).await.unwrap();
        check_packet(&*first, &opus).await;
        check_packet(&*second, &opus).await;
        sleep(Duration::from_millis(1201)).await;
        tx.send(&opus).await.unwrap();
        check_packet(&*second, &opus).await;
        assert!(
            timeout(Duration::from_millis(50), first.recv(&mut [0; 128]))
                .await
                .is_err()
        );
        sender.close().await.unwrap();
        old.close().await.unwrap();
        new.close().await.unwrap();
    })
    .await
    .unwrap();
}
