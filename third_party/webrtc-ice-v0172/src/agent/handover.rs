//! Optional, send-only SRTP overlap for the UCR SFU. ICE restart retains
//! the DTLS association, and SRTP protection has already run at this layer.
use super::*;
use tokio::time::timeout_at;

tokio::task_local! { static OPUS_RESTART: (); }

/// Opt in only for a connected peer with the fixed UCR Opus payload type.
pub async fn with_opus_overlap<F: Future>(restart: F) -> F::Output {
    OPUS_RESTART.scope((), restart).await
}

const WINDOW: Duration = Duration::from_millis(1200);

pub(crate) struct Overlap {
    deadline: Instant,
    old: (SocketAddr, SocketAddr),
    tx: mpsc::Sender<Vec<u8>>,
}

impl Overlap {
    fn start(pair: Arc<CandidatePair>) -> Arc<Self> {
        let deadline = Instant::now() + WINDOW;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1);
        let old = (pair.local.addr(), pair.remote.addr());
        // A slow TURN relay must never backpressure the new route. Dropping
        // the sender on close, failure or a second restart retires this task.
        tokio::spawn(async move {
            while let Ok(Some(packet)) = timeout_at(deadline, rx.recv()).await {
                if rx.is_closed() || Instant::now() >= deadline {
                    break;
                }
                if !matches!(timeout_at(deadline, pair.write(&packet)).await, Ok(Ok(_))) {
                    break;
                }
            }
            let _ = pair.local.close().await;
        });
        Arc::new(Self { deadline, old, tx })
    }

    pub(super) fn copy_opus(&self, selected: &CandidatePair, packet: &[u8]) {
        // RTP version and PT are visible in SRTP. Exclude RTCP, DTLS, STUN,
        // SCTP, video, and identical address pairs. Never re-encrypt or reseal.
        if packet.len() >= 12
            && packet[0] >> 6 == 2
            && packet[1] & 0x7f == 111
            && Instant::now() < self.deadline
            && self.old != (selected.local.addr(), selected.remote.addr())
        {
            if let Ok(slot) = self.tx.try_reserve() {
                slot.send(packet.to_vec());
            }
        }
    }
}

impl AgentInternal {
    pub(super) async fn prepare_overlap(&self) {
        self.agent_conn.overlap.store(None);
        if OPUS_RESTART.try_with(|_| ()).is_err()
            || self.connection_state.load(Ordering::SeqCst) != ConnectionState::Connected as u8
        {
            return;
        }
        let Some(pair) = self.agent_conn.get_selected_pair() else {
            return;
        };
        if !pair.nominated.load(Ordering::SeqCst)
            || !pair.local.network_type().is_udp()
            || !matches!(pair.remote.last_received().elapsed(), Ok(age) if age <= Duration::from_secs(2))
        {
            return;
        }
        let mut locals = self.local_candidates.lock().await;
        for candidates in locals.values_mut() {
            if let Some(i) = candidates.iter().position(|c| Arc::ptr_eq(c, &pair.local)) {
                // Relinquish this socket to the bounded writer. Its receive
                // loop cannot participate in ICE checks for the next epoch.
                pair.local.get_closed_ch().lock().await.take();
                candidates.swap_remove(i);
                self.agent_conn.overlap.store(Some(Overlap::start(pair)));
                return;
            }
        }
    }
}
