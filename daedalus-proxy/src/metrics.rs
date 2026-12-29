//! Operational metrics in the Prometheus text format, served on an internal address.

use std::fmt::{Display, Write};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::Enforcement;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::{AdminEvent, CanaryHitEvent, HoneyTokenEvent, TtpEvent};
use daedalus_core::traits::TelemetrySink;
use daedalus_core::types::{DefenseAction, DefenseMode, SignalVector};
use daedalus_telemetry::TokenRegistry;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::admin::Observer;
use crate::AppState;

const PATH: &str = "/metrics";
const MAX_CONNECTIONS: usize = 16;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const ERROR_PAUSE: Duration = Duration::from_millis(50);

/// In the order of the `DefenseMode` variants.
const MODES: [&str; 4] = ["transparent", "shadow", "friction", "labyrinth"];
const ACTIONS: [&str; 3] = ["forward", "pow", "labyrinth"];
const STATUS_CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];
/// Upper bounds in seconds.
const BUCKETS: [f64; 13] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct Histogram {
    /// Observations per bucket; the last one holds everything beyond the bounds.
    buckets: [Counter; BUCKETS.len() + 1],
    sum_micros: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        self.buckets[BUCKETS.partition_point(|bound| *bound < seconds)].inc();
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }
}

/// Event counters, updated without locks on the request path.
#[derive(Default)]
pub struct Metrics {
    requests: [[Counter; ACTIONS.len()]; MODES.len()],
    signals: [Counter; SignalVector::NAMES.len()],
    /// Forwarded without judgement because of `[exemptions]`.
    pub exempt: Counter,
    tokens_issued: Counter,
    tokens_used: Counter,
    pub pow_solved: Counter,
    pub pow_rejected: Counter,
    pub upstream_failed: Counter,
    pub upstream_timeout: Counter,
    upstream_status: [Counter; STATUS_CLASSES.len()],
    /// Until the head of the backend's response.
    pub upstream_seconds: Histogram,
    /// The same requests including the proxy's own work.
    pub forward_seconds: Histogram,
}

impl Metrics {
    pub fn upstream_responded(&self, status: StatusCode, elapsed: Duration) {
        let class = usize::from(status.as_u16() / 100).saturating_sub(1);
        if let Some(counter) = self.upstream_status.get(class) {
            counter.inc();
        }
        self.upstream_seconds.observe(elapsed);
    }

    /// The totals shown by the operator console.
    pub fn overview(&self) -> serde_json::Value {
        let requests: u64 = self.requests.iter().flatten().map(Counter::get).sum();
        let signals = SignalVector::NAMES.iter().zip(&self.signals);
        let signals: serde_json::Map<_, _> = signals
            .map(|(name, counter)| (name.to_string(), counter.get().into()))
            .collect();
        let errors = [
            &self.upstream_failed,
            &self.upstream_timeout,
            &self.upstream_status[4],
        ];
        serde_json::json!({
            "requests": requests,
            "signals": signals,
            "upstream_errors": errors.map(Counter::get).iter().sum::<u64>(),
            "tokens_used": self.tokens_used.get(),
        })
    }

    fn count(&self, event: &TtpEvent) {
        let action = match event.action {
            DefenseAction::ForwardToUpstream { .. } => 0,
            DefenseAction::ServeWasmPow { .. } => 1,
            DefenseAction::RouteToLabyrinth { .. } => 2,
        };
        self.requests[event.mode as usize][action].inc();
        for (counter, value) in self.signals.iter().zip(event.signals.values()) {
            if value > 0.0 {
                counter.inc();
            }
        }
    }
}

/// Counts events on their way to the log and keeps issued honey-tokens on disk.
pub struct MeteredSink {
    pub inner: Arc<dyn TelemetrySink>,
    pub metrics: Arc<Metrics>,
    pub registry: Option<TokenRegistry>,
    pub normal_sample_rate: u32,
    pub observer: Option<Observer>,
}

/// Whether to log this event, thinning out inconspicuous ones. Whole actors are kept or left
/// out, so that logged visits stay complete.
fn sample(event: &mut TtpEvent, rate: u32) -> bool {
    let is_normal = event.mode == DefenseMode::TransparentPass
        && event.signals.values().iter().all(|value| *value == 0.0);
    if !is_normal {
        return true;
    }
    event.sample_rate = rate;
    let mut hasher = DefaultHasher::new();
    event.actor_key.hash(&mut hasher);
    hasher.finish().is_multiple_of(u64::from(rate.max(1)))
}

#[async_trait]
impl TelemetrySink for MeteredSink {
    fn emit_ttp(&self, mut event: TtpEvent) {
        self.metrics.count(&event);
        if let Some(observer) = &self.observer {
            observer.request(&event);
        }
        if sample(&mut event, self.normal_sample_rate) {
            self.inner.emit_ttp(event);
        }
    }

    fn emit_canary_hit(&self, event: CanaryHitEvent) {
        self.metrics.tokens_used.inc();
        if let Some(observer) = &self.observer {
            observer.token_used(&event);
        }
        self.inner.emit_canary_hit(event);
    }

    fn emit_honey_token(&self, event: HoneyTokenEvent) {
        self.metrics.tokens_issued.inc();
        if let Some(registry) = &self.registry {
            registry.record(event.clone());
        }
        self.inner.emit_honey_token(event);
    }

    fn emit_admin(&self, event: AdminEvent) {
        self.inner.emit_admin(event);
    }

    fn dropped(&self) -> u64 {
        self.inner.dropped()
    }

    async fn flush(&self) {
        if let Some(registry) = &self.registry {
            registry.flush().await;
        }
        self.inner.flush().await;
    }
}

#[derive(Default)]
struct Page(String);

impl Page {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    /// `labels` is empty or a complete `{...}` group.
    fn sample(&mut self, name: &str, labels: &str, value: impl Display) {
        let _ = writeln!(self.0, "{name}{labels} {value}");
    }

    fn single(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.family(name, kind, help);
        self.sample(name, "", value);
    }

    fn histogram(&mut self, name: &str, help: &str, histogram: &Histogram) {
        self.family(name, "histogram", help);
        let bucket = format!("{name}_bucket");
        let mut total = 0;
        for (i, counter) in histogram.buckets.iter().enumerate() {
            total += counter.get();
            let bound = BUCKETS.get(i).map_or("+Inf".to_string(), f64::to_string);
            self.sample(&bucket, &format!("{{le=\"{bound}\"}}"), total);
        }
        let sum = histogram.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        self.sample(&format!("{name}_sum"), "", sum);
        self.sample(&format!("{name}_count"), "", total);
    }
}

/// All metrics as one Prometheus page. Visits every tracked actor.
pub fn render(state: &AppState) -> String {
    let metrics = &state.metrics;
    let mut page = Page::default();
    let name = "daedalus_enforcement";
    page.family(name, "gauge", "1 for the enforcement level in force.");
    for level in [
        Enforcement::Monitor,
        Enforcement::Challenge,
        Enforcement::Full,
    ] {
        let labels = format!("{{level=\"{}\"}}", level.name());
        let active = level == state.controls.level();
        page.sample(name, &labels, u8::from(active));
    }

    let name = "daedalus_requests_total";
    let help = "Judged requests by defense mode and action taken.";
    page.family(name, "counter", help);
    for (mode, actions) in MODES.iter().zip(&metrics.requests) {
        for (action, counter) in ACTIONS.iter().zip(actions) {
            let labels = format!("{{mode=\"{mode}\",action=\"{action}\"}}");
            page.sample(name, &labels, counter.get());
        }
    }
    page.single(
        "daedalus_exempt_requests_total",
        "counter",
        "Requests forwarded unjudged because of an exemption.",
        metrics.exempt.get(),
    );
    let name = "daedalus_signals_total";
    page.family(name, "counter", "Requests that raised a detection signal.");
    for (signal, counter) in SignalVector::NAMES.iter().zip(&metrics.signals) {
        page.sample(name, &format!("{{signal=\"{signal}\"}}"), counter.get());
    }
    let name = "daedalus_actors";
    page.family(name, "gauge", "Tracked actors by current defense mode.");
    for (mode, count) in MODES.iter().zip(state.detection.actors_by_mode()) {
        page.sample(name, &format!("{{mode=\"{mode}\"}}"), count);
    }

    let name = "daedalus_pow_solutions_total";
    page.family(name, "counter", "Submitted Proof-of-Work solutions.");
    page.sample(name, "{result=\"solved\"}", metrics.pow_solved.get());
    page.sample(name, "{result=\"rejected\"}", metrics.pow_rejected.get());
    let name = "daedalus_honey_tokens_total";
    page.family(name, "counter", "Honey-tokens issued and seen in use.");
    page.sample(name, "{event=\"issued\"}", metrics.tokens_issued.get());
    page.sample(name, "{event=\"used\"}", metrics.tokens_used.get());

    let name = "daedalus_upstream_responses_total";
    page.family(name, "counter", "Backend responses by status class.");
    for (class, counter) in STATUS_CLASSES.iter().zip(&metrics.upstream_status) {
        page.sample(name, &format!("{{class=\"{class}\"}}"), counter.get());
    }
    let name = "daedalus_upstream_errors_total";
    page.family(name, "counter", "Requests the backend did not answer.");
    page.sample(name, "{kind=\"failed\"}", metrics.upstream_failed.get());
    page.sample(name, "{kind=\"timeout\"}", metrics.upstream_timeout.get());
    page.histogram(
        "daedalus_upstream_seconds",
        "Time until the backend's response head.",
        &metrics.upstream_seconds,
    );
    page.histogram(
        "daedalus_forward_seconds",
        "Time until the response head of forwarded requests, detection included.",
        &metrics.forward_seconds,
    );

    let limit = state.config.limits.max_connections;
    let open = limit.saturating_sub(state.connection_slots.available_permits());
    let help = "Open client connections.";
    page.single("daedalus_connections", "gauge", help, open);
    let help = "Limit of client connections.";
    page.single("daedalus_connections_max", "gauge", help, limit);
    page.single(
        "daedalus_telemetry_dropped_total",
        "counter",
        "Telemetry events lost to a full queue.",
        state.telemetry.dropped(),
    );
    page.0
}

/// Serve `/metrics` on `addr` forever.
pub async fn run(state: Arc<AppState>, addr: &str) -> Result<()> {
    let addr: SocketAddr = addr.parse().map_err(|err| {
        DaedalusError::Config(format!("invalid metrics.listen_addr `{addr}`: {err}"))
    })?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "metrics listener started");
    if !addr.ip().is_loopback() {
        tracing::warn!(%addr, "metrics have no authentication; keep this address private");
    }
    serve(state, listener).await;
    Ok(())
}

/// Serve `/metrics` on an already bound listener forever.
pub async fn serve(state: Arc<AppState>, listener: TcpListener) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("connection semaphore is never closed");
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                tracing::warn!(error = %err, "metrics accept failed");
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            }
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| answer(req, Arc::clone(&state)));
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service);
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "metrics connection closed with error");
            }
        });
    }
}

async fn answer(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::http::Error> {
    if req.uri().path() != PATH || !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::default());
    }
    // Counting up to `max_tracked_actors` entries would hold up requests on this thread.
    match tokio::task::spawn_blocking(move || render(&state)).await {
        Ok(page) => Response::builder()
            .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .body(Full::from(page)),
        Err(_) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_are_cumulative() {
        let histogram = Histogram::default();
        for millis in [1, 2, 2, 30_000] {
            histogram.observe(Duration::from_millis(millis));
        }
        let mut page = Page::default();
        page.histogram("h", "x", &histogram);
        for line in [
            "h_bucket{le=\"0.001\"} 1",
            "h_bucket{le=\"0.0025\"} 3",
            "h_bucket{le=\"10\"} 3",
            "h_bucket{le=\"+Inf\"} 4",
            "h_sum 30.005",
            "h_count 4",
        ] {
            assert!(page.0.lines().any(|l| l == line), "{line}\n{}", page.0);
        }
    }
}
