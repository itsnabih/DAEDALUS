use std::sync::Arc;
use std::time::Duration;

use daedalus_core::config::{LabyrinthConfig, LimitsConfig};
use daedalus_core::types::ActorId;
use moka::sync::Cache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Memory-bounded adaptive trickle-streaming controller (Plane 4).
///
/// Enforces both a global concurrency cap (`max_concurrent_trickles`) and a
/// per-subnet cap (`max_trickles_per_subnet`), and tracks observed client
/// early-EOF timeouts so future responses target `0.85 * observed_timeout`.
pub struct TrickleController {
    global_semaphore: Arc<Semaphore>,
    subnet_semaphores: Cache<String, Arc<Semaphore>>,
    max_per_subnet: usize,
    observed_timeouts: Cache<ActorId, Duration>,
    pub default_chunk_bytes: usize,
    pub default_delay_ms: u64,
}

impl TrickleController {
    pub fn new(limits: &LimitsConfig, labyrinth: &LabyrinthConfig) -> Self {
        let observed_timeouts = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();

        Self {
            global_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_trickles)),
            subnet_semaphores: Cache::builder()
                .max_capacity(limits.max_tracked_actors)
                .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
                .build(),
            max_per_subnet: limits.max_trickles_per_subnet,
            observed_timeouts,
            default_chunk_bytes: labyrinth.default_trickle_chunk_bytes,
            default_delay_ms: labyrinth.default_trickle_delay_ms,
        }
    }

    /// Attempt to acquire both global and per-subnet trickle permits without blocking.
    pub fn try_acquire(
        &self,
        ip_prefix: &str,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let global = Arc::clone(&self.global_semaphore)
            .try_acquire_owned()
            .ok()?;
        let subnet_sem = self
            .subnet_semaphores
            .get_with_by_ref(ip_prefix, || Arc::new(Semaphore::new(self.max_per_subnet)));
        let subnet = subnet_sem.try_acquire_owned().ok()?;
        Some((global, subnet))
    }

    /// Record an observed early-EOF / client abort duration for timeout adaptation.
    pub fn record_client_timeout(&self, actor_id: ActorId, elapsed: Duration) {
        self.observed_timeouts.insert(actor_id, elapsed);
    }

    /// Compute the target trickle duration (`0.85 * observed_timeout`) if known.
    pub fn target_duration(&self, actor_id: &ActorId) -> Option<Duration> {
        self.observed_timeouts
            .get(actor_id)
            .map(|d| d.mul_f64(0.85))
    }
}
