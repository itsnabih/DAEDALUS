use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use daedalus_core::config::{LabyrinthConfig, LimitsConfig};
use daedalus_core::types::{ActorId, LabyrinthBody};
use futures_util::Stream;
use moka::sync::Cache;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Longest time a response is stretched over while the client's timeout is unknown.
const MAX_DURATION: Duration = Duration::from_secs(60);
/// Clients that vanish sooner did not time out (HEAD requests, connection races).
const MIN_TIMEOUT: Duration = Duration::from_secs(1);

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
    chunk_bytes: usize,
}

impl TrickleController {
    pub fn new(limits: &LimitsConfig, labyrinth: &LabyrinthConfig) -> Self {
        let ttl = Duration::from_secs(limits.actor_ttl_secs);
        Self {
            global_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_trickles)),
            subnet_semaphores: Cache::builder()
                .max_capacity(limits.max_tracked_actors)
                .time_to_idle(ttl)
                .build(),
            max_per_subnet: limits.max_trickles_per_subnet,
            observed_timeouts: Cache::builder()
                .max_capacity(limits.max_tracked_actors)
                .time_to_idle(ttl)
                .build(),
            chunk_bytes: labyrinth.default_trickle_chunk_bytes.max(3),
        }
    }

    /// Attempt to acquire both global and per-subnet trickle permits without blocking.
    fn try_acquire(&self, ip_prefix: &str) -> Option<[OwnedSemaphorePermit; 2]> {
        let global = Arc::clone(&self.global_semaphore)
            .try_acquire_owned()
            .ok()?;
        let subnet = self
            .subnet_semaphores
            .get_with_by_ref(ip_prefix, || Arc::new(Semaphore::new(self.max_per_subnet)))
            .try_acquire_owned()
            .ok()?;
        Some([global, subnet])
    }

    /// Stream `body` in 32–64 byte chunks with Gaussian pauses around `delay_ms`. Large
    /// bodies use bigger chunks so the whole response ends before the client gives up.
    /// Without a free slot the body is sent at full speed.
    pub fn stream(
        self: &Arc<Self>,
        actor: &ActorId,
        body: LabyrinthBody,
        delay_ms: u64,
    ) -> TrickleStream {
        let (len, source): (usize, Box<dyn Iterator<Item = Bytes> + Send>) = match body {
            LabyrinthBody::Full(bytes) => (bytes.len(), Box::new(std::iter::once(bytes))),
            LabyrinthBody::Lazy { approx_len, chunks } => (approx_len, chunks),
        };
        let delay = Duration::from_millis(delay_ms);
        let permits = (delay_ms > 0)
            .then(|| self.try_acquire(&actor.ip_prefix))
            .flatten();
        let now = Instant::now();
        let pace = permits.map(|permits| {
            let steps = len.div_ceil(self.chunk_bytes).max(1) as u32;
            let limit = self
                .observed_timeouts
                .get(actor)
                .map_or(MAX_DURATION, |timeout| timeout.mul_f64(0.85));
            let duration = delay.saturating_mul(steps).min(limit);
            let affordable = (duration.as_secs_f64() / delay.as_secs_f64()).max(1.0);
            Pace {
                delay,
                deadline: now + duration,
                chunk_bytes: self.chunk_bytes.max((len as f64 / affordable) as usize),
                timer: Box::pin(tokio::time::sleep_until(now)),
                _permits: permits,
            }
        });
        TrickleStream {
            source,
            current: Bytes::new(),
            pace,
            rng: StdRng::from_entropy(),
            controller: Arc::clone(self),
            actor: actor.clone(),
            started: now,
            finished: false,
        }
    }
}

struct Pace {
    delay: Duration,
    /// From here on the remainder is sent at once.
    deadline: Instant,
    chunk_bytes: usize,
    timer: Pin<Box<Sleep>>,
    _permits: [OwnedSemaphorePermit; 2],
}

/// Response body produced by [`TrickleController::stream`].
pub struct TrickleStream {
    source: Box<dyn Iterator<Item = Bytes> + Send>,
    current: Bytes,
    pace: Option<Pace>,
    rng: StdRng,
    controller: Arc<TrickleController>,
    actor: ActorId,
    started: Instant,
    finished: bool,
}

/// `mean` with a standard deviation of a quarter, limited to twice the mean.
fn gaussian_jitter(rng: &mut impl Rng, mean: Duration) -> Duration {
    let radius = (-2.0 * (1.0 - rng.gen::<f64>()).ln()).sqrt();
    let normal = radius * (std::f64::consts::TAU * rng.gen::<f64>()).cos();
    mean.mul_f64((1.0 + 0.25 * normal).clamp(0.0, 2.0))
}

impl Stream for TrickleStream {
    type Item = Bytes;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        let this = self.get_mut();
        while this.current.is_empty() {
            match this.source.next() {
                Some(chunk) => this.current = chunk,
                None => {
                    this.finished = true;
                    return Poll::Ready(None);
                }
            }
        }
        let Some(pace) = &mut this.pace else {
            return Poll::Ready(Some(std::mem::take(&mut this.current)));
        };
        ready!(pace.timer.as_mut().poll(cx));
        let now = Instant::now();
        if now >= pace.deadline {
            return Poll::Ready(Some(std::mem::take(&mut this.current)));
        }
        let size = pace.chunk_bytes;
        let size = this.rng.gen_range(size * 2 / 3..=size * 4 / 3);
        let chunk = this.current.split_to(size.min(this.current.len()));
        let wake = now + gaussian_jitter(&mut this.rng, pace.delay);
        pace.timer.as_mut().reset(wake.min(pace.deadline));
        Poll::Ready(Some(chunk))
    }
}

impl Drop for TrickleStream {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        if self.pace.is_some() && !self.finished && elapsed >= MIN_TIMEOUT {
            self.controller
                .observed_timeouts
                .insert(self.actor.clone(), elapsed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;

    use super::*;

    fn actor() -> ActorId {
        ActorId {
            ip_prefix: "203.0.113.0/24".into(),
            ja4_hash: "t".into(),
            ja4h_hash: "h".into(),
            session_token: None,
        }
    }

    fn controller(per_subnet: usize) -> Arc<TrickleController> {
        let limits = LimitsConfig {
            max_trickles_per_subnet: per_subnet,
            ..Default::default()
        };
        Arc::new(TrickleController::new(&limits, &LabyrinthConfig::default()))
    }

    fn body(len: usize) -> LabyrinthBody {
        LabyrinthBody::Full(vec![b'a'; len].into())
    }

    #[tokio::test(start_paused = true)]
    async fn paces_small_chunks_and_delivers_everything() {
        let start = Instant::now();
        let stream = controller(1).stream(&actor(), body(960), 450);
        let chunks: Vec<Bytes> = stream.collect().await;
        assert_eq!(chunks.iter().map(Bytes::len).sum::<usize>(), 960);
        assert!(chunks[..5].iter().all(|c| (32..=64).contains(&c.len())));
        let secs = start.elapsed().as_secs_f64();
        assert!((5.0..=9.1).contains(&secs), "{secs}");
    }

    #[tokio::test(start_paused = true)]
    async fn finishes_just_before_the_observed_client_timeout() {
        let controller = controller(1);
        let mut stream = controller.stream(&actor(), body(100_000), 450);
        let client = async { while stream.next().await.is_some() {} };
        let aborted = tokio::time::timeout(Duration::from_secs(10), client).await;
        assert!(aborted.is_err());
        drop(stream);

        let start = Instant::now();
        let stream = controller.stream(&actor(), body(100_000), 450);
        let received: usize = stream
            .map(|c| c.len())
            .fold(0, |a, b| async move { a + b })
            .await;
        assert_eq!(received, 100_000);
        let secs = start.elapsed().as_secs_f64();
        assert!((6.5..=8.6).contains(&secs), "{secs}");
    }

    #[tokio::test(start_paused = true)]
    async fn exceeding_the_subnet_cap_sends_at_full_speed() {
        let controller = controller(1);
        let slow = controller.stream(&actor(), body(960), 450);
        let start = Instant::now();
        let fast = controller.stream(&actor(), body(960), 450);
        assert_eq!(fast.collect::<Vec<_>>().await.len(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
        drop(slow);
        let next = controller.stream(&actor(), body(960), 450);
        assert!(next.pace.is_some(), "permits are returned");
    }
}
