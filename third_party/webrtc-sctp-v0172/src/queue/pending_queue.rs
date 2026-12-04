use std::collections::VecDeque;
use std::sync::atomic::Ordering;

use portable_atomic::{AtomicBool, AtomicUsize};
use tokio::sync::{Mutex, Semaphore};
use util::sync::RwLock;

use crate::chunk::chunk_payload_data::ChunkPayloadData;

// TODO: benchmark performance between multiple Atomic+Mutex vs one Mutex<PendingQueueInternal>

// Some tests push a lot of data before starting to process any data...
#[cfg(test)]
const QUEUE_BYTES_LIMIT: usize = 128 * 1024 * 1024;
/// Maximum size of the pending queue, in bytes.
#[cfg(not(test))]
const QUEUE_BYTES_LIMIT: usize = 128 * 1024;
/// Reserve one quarter of pending capacity for unordered traffic. The total
/// production bound remains 128 KiB; the two classes cannot hold each other's
/// admission lock while waiting for capacity.
const UNORDERED_RESERVE: usize = QUEUE_BYTES_LIMIT / 4;

/// Basic queue for either ordered or unordered chunks.
pub(crate) type PendingBaseQueue = VecDeque<ChunkPayloadData>;

/// A queue for both ordered and unordered chunks.
#[derive(Debug)]
pub(crate) struct PendingQueue {
    // These two fields limit appending bytes to the queue
    // This two step process is necessary because
    // A) We need backpressure which the semaphore applies by limiting the total amount of bytes via the permits
    // B) The chunks of one fragmented message need to be put in direct sequence into the queue which the lock guarantees
    //
    // The semaphore is not inside the lock because the permits need to be returned without needing a lock on the semaphore
    ordered_lock: Mutex<()>,
    unordered_lock: Mutex<()>,
    ordered_capacity: Semaphore,
    unordered_capacity: Semaphore,
    ordered_limit: usize,
    unordered_limit: usize,

    unordered_queue: RwLock<PendingBaseQueue>,
    ordered_queue: RwLock<PendingBaseQueue>,
    queue_len: AtomicUsize,
    n_bytes: AtomicUsize,
    selected: AtomicBool,
    unordered_is_selected: AtomicBool,
}

impl Default for PendingQueue {
    fn default() -> Self {
        PendingQueue::new()
    }
}

impl PendingQueue {
    pub(crate) fn new() -> Self {
        Self::with_limits(QUEUE_BYTES_LIMIT - UNORDERED_RESERVE, UNORDERED_RESERVE)
    }

    pub(crate) fn with_limits(ordered_limit: usize, unordered_limit: usize) -> Self {
        Self {
            ordered_lock: Mutex::default(),
            unordered_lock: Mutex::default(),
            ordered_capacity: Semaphore::new(ordered_limit),
            unordered_capacity: Semaphore::new(unordered_limit),
            ordered_limit,
            unordered_limit,
            unordered_queue: Default::default(),
            ordered_queue: Default::default(),
            queue_len: Default::default(),
            n_bytes: Default::default(),
            selected: Default::default(),
            unordered_is_selected: Default::default(),
        }
    }

    fn admission(&self, unordered: bool) -> (&Mutex<()>, &Semaphore, usize) {
        if unordered {
            (
                &self.unordered_lock,
                &self.unordered_capacity,
                self.unordered_limit,
            )
        } else {
            (
                &self.ordered_lock,
                &self.ordered_capacity,
                self.ordered_limit,
            )
        }
    }

    /// Publish counters while holding the same queue write lock as insertion.
    /// The association cannot pop a newly visible chunk before it is counted.
    fn publish(&self, chunks: Vec<ChunkPayloadData>, bytes: usize, unordered: bool) {
        let queue = if unordered {
            &self.unordered_queue
        } else {
            &self.ordered_queue
        };
        let mut queue = queue.write();
        self.n_bytes.fetch_add(bytes, Ordering::SeqCst);
        self.queue_len.fetch_add(chunks.len(), Ordering::SeqCst);
        queue.extend(chunks);
    }

    /// Commit the caller's stream state and the complete message in one
    /// non-yielding section after capacity is reserved. Dropping a waiting
    /// future leaves both the queue and the stream's accounting unchanged.
    pub(crate) async fn append_message(
        &self,
        mut chunks: Vec<ChunkPayloadData>,
        commit: impl FnOnce(&mut [ChunkPayloadData]) -> crate::error::Result<()>,
    ) -> crate::error::Result<()> {
        let Some(first) = chunks.first() else {
            return Ok(());
        };
        let unordered = first.unordered;
        assert!(chunks.iter().all(|c| c.unordered == unordered));
        let total = chunks.iter().map(|c| c.user_data.len()).sum::<usize>();
        let (lock, capacity, limit) = self.admission(unordered);
        if total > limit {
            return Err(crate::error::Error::ErrOutboundPacketTooLarge);
        }
        let _guard = lock.lock().await;
        let permits = capacity.acquire_many(total as u32).await.unwrap();
        commit(&mut chunks)?;
        permits.forget();
        self.publish(chunks, total, unordered);
        Ok(())
    }

    pub(crate) async fn push(&self, c: ChunkPayloadData) {
        self.append(vec![c]).await;
    }

    /// Preserve contiguous fragments within each delivery class. Normal
    /// DataChannel messages (UCR <= 16000 bytes) are admitted atomically.
    /// Larger legacy messages retain the upstream streaming append path.
    pub(crate) async fn append(&self, chunks: Vec<ChunkPayloadData>) {
        let Some(first) = chunks.first() else {
            return;
        };
        let unordered = first.unordered;
        assert!(chunks.iter().all(|c| c.unordered == unordered));
        let total = chunks.iter().map(|c| c.user_data.len()).sum::<usize>();
        let (lock, capacity, limit) = self.admission(unordered);
        let _guard = lock.lock().await;
        if total <= limit {
            let permits = capacity.acquire_many(total as u32).await.unwrap();
            permits.forget();
            self.publish(chunks, total, unordered);
        } else {
            // No other message of this class may interleave its fragments.
            for chunk in chunks {
                let bytes = chunk.user_data.len();
                let permits = capacity.acquire_many(bytes as u32).await.unwrap();
                permits.forget();
                self.publish(vec![chunk], bytes, unordered);
            }
        }
    }

    pub(crate) fn peek(&self) -> Option<ChunkPayloadData> {
        if self.selected.load(Ordering::SeqCst) {
            if self.unordered_is_selected.load(Ordering::SeqCst) {
                let unordered_queue = self.unordered_queue.read();
                return unordered_queue.front().cloned();
            } else {
                let ordered_queue = self.ordered_queue.read();
                return ordered_queue.front().cloned();
            }
        }

        let c = {
            let unordered_queue = self.unordered_queue.read();
            unordered_queue.front().cloned()
        };

        if c.is_some() {
            return c;
        }

        let ordered_queue = self.ordered_queue.read();
        ordered_queue.front().cloned()
    }

    pub(crate) fn pop(
        &self,
        beginning_fragment: bool,
        unordered: bool,
    ) -> Option<ChunkPayloadData> {
        let popped = if self.selected.load(Ordering::SeqCst) {
            let popped = if self.unordered_is_selected.load(Ordering::SeqCst) {
                let mut unordered_queue = self.unordered_queue.write();
                unordered_queue.pop_front()
            } else {
                let mut ordered_queue = self.ordered_queue.write();
                ordered_queue.pop_front()
            };
            if let Some(p) = &popped {
                if p.ending_fragment {
                    self.selected.store(false, Ordering::SeqCst);
                }
            }
            popped
        } else {
            if !beginning_fragment {
                return None;
            }
            if unordered {
                let popped = {
                    let mut unordered_queue = self.unordered_queue.write();
                    unordered_queue.pop_front()
                };
                if let Some(p) = &popped {
                    if !p.ending_fragment {
                        self.selected.store(true, Ordering::SeqCst);
                        self.unordered_is_selected.store(true, Ordering::SeqCst);
                    }
                }
                popped
            } else {
                let popped = {
                    let mut ordered_queue = self.ordered_queue.write();
                    ordered_queue.pop_front()
                };
                if let Some(p) = &popped {
                    if !p.ending_fragment {
                        self.selected.store(true, Ordering::SeqCst);
                        self.unordered_is_selected.store(false, Ordering::SeqCst);
                    }
                }
                popped
            }
        };

        if let Some(p) = &popped {
            let user_data_len = p.user_data.len();
            self.n_bytes.fetch_sub(user_data_len, Ordering::SeqCst);
            self.queue_len.fetch_sub(1, Ordering::SeqCst);
            self.admission(p.unordered).1.add_permits(user_data_len);
        }

        popped
    }

    pub(crate) fn get_num_bytes(&self) -> usize {
        self.n_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn len(&self) -> usize {
        self.queue_len.load(Ordering::SeqCst)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use bytes::Bytes;
    use std::time::Duration;

    fn chunk(id: u32, unordered: bool, bytes: usize) -> ChunkPayloadData {
        ChunkPayloadData {
            tsn: id,
            unordered,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from(vec![0; bytes]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn saturated_ordered_admission_does_not_block_unordered() {
        let queue = PendingQueue::with_limits(96, 32);
        queue.push(chunk(1, false, 96)).await;
        let mut blocked = Box::pin(queue.push(chunk(2, false, 16)));
        tokio::select! {
            _ = &mut blocked => panic!("ordered capacity must remain bounded"),
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        tokio::time::timeout(Duration::from_millis(100), queue.push(chunk(3, true, 32)))
            .await
            .expect("unordered reserve remains independently usable");
        assert_eq!(queue.get_num_bytes(), 128);
        assert_eq!(queue.peek().unwrap().tsn, 3);
        assert_eq!(queue.pop(true, true).unwrap().tsn, 3);
        assert_eq!(queue.pop(true, false).unwrap().tsn, 1);
        blocked.await;
        assert_eq!(queue.pop(true, false).unwrap().tsn, 2);
        assert!(queue.is_empty());
        assert_eq!(queue.get_num_bytes(), 0);
    }
}
