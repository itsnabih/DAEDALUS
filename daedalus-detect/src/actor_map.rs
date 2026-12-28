use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use daedalus_core::config::LimitsConfig;
use daedalus_core::types::ActorId;
use moka::sync::Cache;

/// Bounded per-actor state with atomic updates: capacity-capped, evicted when idle,
/// and locked per actor so concurrent requests never lose each other's changes.
pub struct ActorMap<T>(Cache<ActorId, Arc<Mutex<T>>>);

impl<T: Default + Send + 'static> ActorMap<T> {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self(
            Cache::builder()
                .max_capacity(limits.max_tracked_actors)
                .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
                .build(),
        )
    }

    pub fn with<R>(&self, actor: &ActorId, f: impl FnOnce(&mut T) -> R) -> R {
        let slot = self.0.get_with_by_ref(actor, Default::default);
        let mut state = slot.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut state)
    }
}
