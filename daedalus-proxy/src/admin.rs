//! Operator console: a small web UI on its own thread and its own, internal address.
//!
//! It can switch the defense off, so it must stay out of reach and must not reveal the
//! product to whoever finds it, such as a compromised backend on the same host:
//! - never served by the public listeners, and only on loopback unless configured otherwise;
//! - answers only to loopback host names, which defeats DNS rebinding;
//! - before login, everything it serves is an anonymous sign-in form;
//! - one session at a time, sent in a header that other sites cannot forge;
//! - everything attackers control is delivered as JSON and displayed as text.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use daedalus_core::config::Enforcement;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::{AdminEvent, CanaryHitEvent, TtpEvent};
use daedalus_core::types::{ActorId, DefenseMode, ManualRule, SignalVector};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;

use crate::AppState;

const MIN_TOKEN: usize = 32;
const MAX_CONNECTIONS: usize = 8;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Clients that stop reading must not keep the few connections.
const CONNECTION_MAX: Duration = Duration::from_secs(600);
const ERROR_PAUSE: Duration = Duration::from_millis(50);
const MAX_BODY: usize = 4096;
/// Slows guessing down without locking the operator out.
const FAILED_LOGIN_DELAY: Duration = Duration::from_secs(1);
/// A closed tab frees the only seat after this time.
const SESSION_IDLE: Duration = Duration::from_secs(180);
const SESSION_MAX: Duration = Duration::from_secs(8 * 3600);
/// Counting actors visits all of them.
const ACTOR_COUNT_AGE: Duration = Duration::from_secs(5);
const MAX_RULE_MINUTES: i64 = 7 * 24 * 60;

const QUEUE: usize = 1024;
const MAX_SUSPECTS: usize = 300;
const MAX_EVIDENCE: usize = 12;
const MAX_ADDRESSES: usize = 5;
const MAX_HITS: usize = 50;
const MAX_TEXT: usize = 200;

const LOGIN_HTML: &str = include_str!("../assets/admin/login.html");
const LOGIN_JS: &str = include_str!("../assets/admin/login.js");
const LOGIN_CSS: &str = include_str!("../assets/admin/login.css");
const APP_JS: &str = include_str!("../assets/admin/app.js");
const APP_CSS: &str = include_str!("../assets/admin/app.css");
const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// What the console shows of a conspicuous request or a used honey-token.
pub enum Sighting {
    Request {
        actor: String,
        ip: String,
        user_agent: Option<String>,
        line: Evidence,
        mode: DefenseMode,
        signals: SignalVector,
    },
    TokenUsed(Value),
}

pub struct Evidence {
    at: DateTime<Utc>,
    method: String,
    path: String,
    status: u16,
    score: f64,
}

fn shorten(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

/// Request-path side of the console: drops sightings rather than waiting.
pub struct Observer(mpsc::Sender<Sighting>);

impl Observer {
    pub fn new() -> (Self, mpsc::Receiver<Sighting>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        (Self(tx), rx)
    }

    pub fn request(&self, event: &TtpEvent) {
        let is_normal = event.mode == DefenseMode::TransparentPass
            && event.signals.values().iter().all(|value| *value == 0.0);
        if is_normal {
            return;
        }
        // Reserve first: during a flood there is nothing to copy the event for.
        if let Ok(slot) = self.0.try_reserve() {
            slot.send(Sighting::Request {
                actor: event.actor_key.clone(),
                ip: event.client_ip.clone(),
                user_agent: event.user_agent.as_deref().map(shorten),
                line: Evidence {
                    at: event.timestamp,
                    method: shorten(&event.method),
                    path: shorten(&event.path),
                    status: event.status,
                    score: event.score,
                },
                mode: event.mode,
                signals: event.signals.clone(),
            });
        }
    }

    pub fn token_used(&self, event: &CanaryHitEvent) {
        let _ = self.0.try_send(Sighting::TokenUsed(json!({
            "at": event.timestamp,
            "kind": event.canary_kind,
            "actor": event.attributed_actor_key,
            "ip": event.source_ip,
            "channel": event.channel,
            "path": shorten(&event.request_path),
        })));
    }
}

struct Suspect {
    user_agent: Option<String>,
    addresses: Vec<String>,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    sightings: u64,
    peak: DefenseMode,
    signals: [u64; SignalVector::NAMES.len()],
    evidence: VecDeque<(Evidence, Vec<&'static str>)>,
}

#[derive(Default)]
struct Board {
    suspects: HashMap<String, Suspect>,
    hits: VecDeque<Value>,
}

impl Board {
    fn add(&mut self, sighting: Sighting) {
        let (actor, ip, user_agent, line, mode, signals) = match sighting {
            Sighting::Request {
                actor,
                ip,
                user_agent,
                line,
                mode,
                signals,
            } => (actor, ip, user_agent, line, mode, signals),
            Sighting::TokenUsed(hit) => {
                self.hits.push_front(hit);
                self.hits.truncate(MAX_HITS);
                return;
            }
        };
        if self.suspects.len() >= MAX_SUSPECTS && !self.suspects.contains_key(&actor) {
            // The least suspicious first, so that a flood of new actors cannot hide one.
            let rank = |(_, s): &(&String, &Suspect)| (s.peak, s.last);
            let least = self
                .suspects
                .iter()
                .min_by_key(rank)
                .map(|(k, _)| k.clone());
            if let Some(key) = least {
                self.suspects.remove(&key);
            }
        }
        let suspect = self.suspects.entry(actor).or_insert_with(|| Suspect {
            user_agent,
            addresses: Vec::new(),
            first: line.at,
            last: line.at,
            sightings: 0,
            peak: mode,
            signals: Default::default(),
            evidence: VecDeque::new(),
        });
        if suspect.addresses.len() < MAX_ADDRESSES && !suspect.addresses.contains(&ip) {
            suspect.addresses.push(ip);
        }
        suspect.last = line.at;
        suspect.sightings += 1;
        suspect.peak = suspect.peak.max(mode);
        let mut raised = Vec::new();
        for (i, value) in signals.values().into_iter().enumerate() {
            if value > 0.0 {
                suspect.signals[i] += 1;
                raised.push(SignalVector::NAMES[i]);
            }
        }
        suspect.evidence.push_front((line, raised));
        if suspect.evidence.len() > MAX_EVIDENCE {
            // Keep what raised a signal over what merely followed it.
            let plain = suspect.evidence.iter().rposition(|(_, r)| r.is_empty());
            suspect.evidence.remove(plain.unwrap_or(MAX_EVIDENCE));
        }
    }
}

struct Session {
    /// SHA-256 of the bearer token.
    digest: [u8; 32],
    /// Unguessable path segment of the console's own files.
    assets: String,
    started: Instant,
    seen: Instant,
}

impl Session {
    fn is_alive(&self) -> bool {
        self.seen.elapsed() < SESSION_IDLE && self.started.elapsed() < SESSION_MAX
    }
}

struct Console {
    state: Arc<AppState>,
    token: [u8; 32],
    board: Mutex<Board>,
    session: Mutex<Option<Session>>,
    actors: Mutex<Option<(Instant, [u64; 4])>>,
    started: DateTime<Utc>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn random_key() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Read and check the settings. An unsafe console is an error rather than a warning.
pub fn check(state: &AppState) -> Result<Option<(SocketAddr, String)>> {
    let config = &state.config.admin;
    let Some(addr) = &config.listen_addr else {
        return Ok(None);
    };
    let fail = |problem: String| Err(DaedalusError::Config(problem));
    let addr: SocketAddr = match addr.parse() {
        Ok(addr) => addr,
        Err(err) => return fail(format!("invalid admin.listen_addr `{addr}`: {err}")),
    };
    if !addr.ip().is_loopback() && !config.allow_non_loopback {
        return fail(format!(
            "admin.listen_addr `{addr}` is not a loopback address; use an SSH tunnel to reach it"
        ));
    }
    let name = &config.token_env;
    let token = std::env::var(name).unwrap_or_default();
    if token.len() < MIN_TOKEN || token.starts_with("replace-with") {
        return fail(format!(
            "`{name}` must be a random secret of at least {MIN_TOKEN} characters (openssl rand -hex 32)"
        ));
    }
    if std::env::var(&state.config.server.secret_key_env).is_ok_and(|secret| secret == token) {
        return fail(format!("`{name}` must differ from the HMAC secret"));
    }
    Ok(Some((addr, token)))
}

/// Serve the console on a thread of its own, so that it never competes with requests for
/// the proxy's worker threads.
pub fn spawn(
    state: Arc<AppState>,
    listener: std::net::TcpListener,
    token: &str,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sightings = lock(&state.sightings).take();
    let console = Arc::new(Console {
        state,
        token: digest(token),
        board: Mutex::default(),
        session: Mutex::default(),
        actors: Mutex::default(),
        started: Utc::now(),
    });
    std::thread::Builder::new()
        .name("admin".to_string())
        .spawn(move || {
            runtime.block_on(async move {
                let collector = Arc::clone(&console);
                tokio::spawn(async move {
                    let Some(mut sightings) = sightings else {
                        return;
                    };
                    while let Some(sighting) = sightings.recv().await {
                        lock(&collector.board).add(sighting);
                    }
                });
                match TcpListener::from_std(listener) {
                    Ok(listener) => serve(console, listener).await,
                    Err(err) => tracing::error!(error = %err, "admin console failed"),
                }
            });
        })?;
    Ok(())
}

async fn serve(console: Arc<Console>, listener: TcpListener) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("connection semaphore is never closed");
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::warn!(error = %err, "admin accept failed");
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            }
        };
        let console = Arc::clone(&console);
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| {
                let console = Arc::clone(&console);
                async move { Ok::<_, std::convert::Infallible>(console.answer(req, peer).await) }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service);
            if let Ok(Err(err)) = timeout(CONNECTION_MAX, conn).await {
                tracing::debug!(error = %err, "admin connection closed with error");
            }
        });
    }
}

type Reply = Response<Full<Bytes>>;

fn reply(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header("cache-control", "no-store")
        .header("content-security-policy", POLICY)
        .header("cross-origin-opener-policy", "same-origin")
        .header("cross-origin-resource-policy", "same-origin")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(Full::new(body.into()))
        .expect("static response head")
}

fn json_reply(status: StatusCode, value: &Value) -> Reply {
    reply(status, "application/json", value.to_string())
}

fn refuse(status: StatusCode) -> Reply {
    json_reply(status, &json!({}))
}

/// Whether the request was made by our own page under a loopback name.
fn is_local(headers: &HeaderMap) -> bool {
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let Some(host) = text(HOST) else {
        return false;
    };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let is_same_origin = match headers.get(ORIGIN) {
        None => true,
        Some(origin) => origin.as_bytes() == format!("http://{host}").as_bytes(),
    };
    let site = headers.get("sec-fetch-site").map(|v| v.as_bytes());
    ["127.0.0.1", "localhost", "[::1]"].contains(&name)
        && is_same_origin
        && matches!(site, None | Some(b"same-origin" | b"none"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetLevel {
    level: Enforcement,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetRule {
    actor: String,
    /// `None` removes the rule.
    rule: Option<ManualRule>,
    #[serde(default)]
    minutes: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reset {
    actor: String,
}

async fn read<T: for<'a> Deserialize<'a>>(req: Request<Incoming>) -> Option<T> {
    let kind = req.headers().get(CONTENT_TYPE)?;
    if kind.as_bytes() != b"application/json" {
        return None;
    }
    let body = Limited::new(req.into_body(), MAX_BODY).collect();
    let body = timeout(READ_TIMEOUT, body).await.ok()?.ok()?;
    serde_json::from_slice(&body.to_bytes()).ok()
}

impl Console {
    async fn answer(&self, req: Request<Incoming>, peer: SocketAddr) -> Reply {
        if !is_local(req.headers()) {
            return refuse(StatusCode::NOT_FOUND);
        }
        let path = req.uri().path().to_string();
        match (req.method(), path.as_str()) {
            (&Method::GET, "/") => return reply(StatusCode::OK, HTML, LOGIN_HTML),
            (&Method::GET, "/s.js") => return reply(StatusCode::OK, JS, LOGIN_JS),
            (&Method::GET, "/s.css") => return reply(StatusCode::OK, CSS, LOGIN_CSS),
            (&Method::GET, _) if path.starts_with("/a/") => return self.asset(&path),
            (&Method::POST, "/api/login") => return self.login(req, peer).await,
            _ => {}
        }
        if !self.is_signed_in(req.headers()) {
            return refuse(StatusCode::UNAUTHORIZED);
        }
        match (req.method(), path.as_str()) {
            (&Method::GET, "/api/state") => json_reply(StatusCode::OK, &self.overview()),
            (&Method::POST, "/api/logout") => {
                *lock(&self.session) = None;
                self.audit(peer, "logout", None, None);
                refuse(StatusCode::OK)
            }
            (&Method::POST, "/api/level") => match read::<SetLevel>(req).await {
                Some(SetLevel { level }) => {
                    self.state.controls.set_level(level);
                    self.audit(
                        peer,
                        "set-enforcement",
                        None,
                        Some(level.name().to_string()),
                    );
                    refuse(StatusCode::OK)
                }
                None => refuse(StatusCode::BAD_REQUEST),
            },
            (&Method::POST, "/api/rule") => match read(req).await {
                Some(change) => self.set_rule(change, peer),
                None => refuse(StatusCode::BAD_REQUEST),
            },
            (&Method::POST, "/api/reset") => {
                let target = read::<Reset>(req).await;
                match target.and_then(|reset| ActorId::from_key(&reset.actor)) {
                    Some(actor) => {
                        self.state.detection.forget(&actor);
                        self.audit(peer, "reset-score", Some(actor.canonical_key()), None);
                        refuse(StatusCode::OK)
                    }
                    None => refuse(StatusCode::BAD_REQUEST),
                }
            }
            _ => refuse(StatusCode::NOT_FOUND),
        }
    }

    /// The console's own files, which only the holder of the session can name.
    fn asset(&self, path: &str) -> Reply {
        let name = lock(&self.session).as_ref().and_then(|session| {
            let rest = path.strip_prefix("/a/")?;
            let (key, name) = rest.split_once('/')?;
            let is_genuine = digest(key) == digest(&session.assets);
            (session.is_alive() && is_genuine).then(|| name.to_string())
        });
        match name.as_deref() {
            Some("app.js") => reply(StatusCode::OK, JS, APP_JS),
            Some("app.css") => reply(StatusCode::OK, CSS, APP_CSS),
            _ => refuse(StatusCode::NOT_FOUND),
        }
    }

    async fn login(&self, req: Request<Incoming>, peer: SocketAddr) -> Reply {
        let Some(login) = read::<Login>(req).await else {
            return refuse(StatusCode::BAD_REQUEST);
        };
        // Comparing digests tells an attacker nothing about the token itself.
        if digest(&login.token) != self.token {
            self.audit(peer, "login-failed", None, None);
            tokio::time::sleep(FAILED_LOGIN_DELAY).await;
            return refuse(StatusCode::UNAUTHORIZED);
        }
        let (token, assets) = (random_key(), random_key());
        {
            let mut session = lock(&self.session);
            if session.as_ref().is_some_and(Session::is_alive) {
                drop(session);
                self.audit(peer, "login-refused", None, Some("seat taken".to_string()));
                return refuse(StatusCode::CONFLICT);
            }
            let now = Instant::now();
            *session = Some(Session {
                digest: digest(&token),
                assets: assets.clone(),
                started: now,
                seen: now,
            });
        }
        self.audit(peer, "login", None, None);
        json_reply(StatusCode::OK, &json!({"token": token, "assets": assets}))
    }

    fn is_signed_in(&self, headers: &HeaderMap) -> bool {
        let bearer = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let Some(token) = bearer.and_then(|v| v.strip_prefix("Bearer ")) else {
            return false;
        };
        let mut session = lock(&self.session);
        match session.as_mut() {
            Some(s) if s.is_alive() && s.digest == digest(token) => {
                s.seen = Instant::now();
                true
            }
            _ => false,
        }
    }

    fn set_rule(&self, change: SetRule, peer: SocketAddr) -> Reply {
        let Some(actor) = ActorId::from_key(&change.actor) else {
            return refuse(StatusCode::BAD_REQUEST);
        };
        if change.rule.is_some() && !(1..=MAX_RULE_MINUTES).contains(&change.minutes) {
            return refuse(StatusCode::BAD_REQUEST);
        }
        let until = Utc::now() + TimeDelta::minutes(change.minutes);
        let rule = change.rule.map(|rule| (rule, until));
        if !self.state.controls.set_rule(actor, rule) {
            return refuse(StatusCode::INSUFFICIENT_STORAGE);
        }
        let (action, detail) = match change.rule {
            Some(ManualRule::Allow) => ("allow-actor", Some(format!("{} min", change.minutes))),
            Some(ManualRule::Trap) => ("trap-actor", Some(format!("{} min", change.minutes))),
            None => ("remove-rule", None),
        };
        self.audit(peer, action, Some(change.actor), detail);
        refuse(StatusCode::OK)
    }

    /// Recorded twice: a scan can crowd entries out of the event log's queue.
    fn audit(
        &self,
        peer: SocketAddr,
        action: &'static str,
        actor: Option<String>,
        detail: Option<String>,
    ) {
        tracing::warn!(%peer, action, ?actor, ?detail, "admin console");
        self.state.telemetry.emit_admin(AdminEvent {
            timestamp: Utc::now(),
            source_ip: peer.ip().to_canonical().to_string(),
            action: action.to_string(),
            actor_key: actor,
            detail,
        });
    }

    fn actors_by_mode(&self) -> [u64; 4] {
        let mut cached = lock(&self.actors);
        match *cached {
            Some((at, counts)) if at.elapsed() < ACTOR_COUNT_AGE => counts,
            _ => {
                let counts = self.state.detection.actors_by_mode();
                *cached = Some((Instant::now(), counts));
                counts
            }
        }
    }

    fn overview(&self) -> Value {
        let state = &self.state;
        let rules = state.controls.rules();
        let suspects: Vec<Value> = {
            let board = lock(&self.board);
            let entries = board.suspects.iter().map(|(key, suspect)| {
                let current = ActorId::from_key(key).and_then(|a| state.detection.standing(&a));
                let (score, mode) = current.unwrap_or((0.0, DefenseMode::TransparentPass));
                let signals = SignalVector::NAMES.iter().zip(suspect.signals);
                let signals: HashMap<_, _> = signals.filter(|(_, count)| *count > 0).collect();
                let evidence = suspect.evidence.iter().map(|(line, raised)| {
                    json!({
                        "at": line.at,
                        "method": line.method,
                        "path": line.path,
                        "status": line.status,
                        "score": line.score,
                        "signals": raised,
                    })
                });
                json!({
                    "actor": key,
                    "user_agent": suspect.user_agent,
                    "addresses": suspect.addresses,
                    "first": suspect.first,
                    "last": suspect.last,
                    "sightings": suspect.sightings,
                    "score": score,
                    "mode": mode as u8,
                    "signals": signals,
                    "evidence": evidence.collect::<Vec<_>>(),
                })
            });
            entries.collect()
        };
        let rules: Vec<Value> = rules
            .into_iter()
            .map(|(actor, rule, until)| {
                json!({"actor": actor.canonical_key(), "rule": rule, "until": until})
            })
            .collect();
        let limit = state.config.limits.max_connections;
        json!({
            "now": Utc::now(),
            "started": self.started,
            "level": state.controls.level(),
            "configured_level": state.config.server.enforcement,
            "actors": self.actors_by_mode(),
            "connections": limit.saturating_sub(state.connection_slots.available_permits()),
            "max_connections": limit,
            "dropped": state.telemetry.dropped(),
            "metrics": state.metrics.overview(),
            "suspects": suspects,
            "rules": rules,
            "hits": lock(&self.board).hits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_page_under_a_loopback_name_is_local() {
        let check = |pairs: &[(&'static str, &str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, value.parse().unwrap());
            }
            is_local(&headers)
        };
        assert!(check(&[("host", "127.0.0.1:9200")]));
        assert!(check(&[("host", "[::1]:9200")]));
        let host = ("host", "localhost:9200");
        assert!(check(&[
            host,
            ("origin", "http://localhost:9200"),
            ("sec-fetch-site", "same-origin")
        ]));
        assert!(!check(&[]));
        assert!(!check(&[("host", "evil.example:9200")]), "DNS rebinding");
        assert!(!check(&[("host", "127.0.0.1.evil.example")]));
        assert!(!check(&[host, ("origin", "http://localhost:3000")]));
        assert!(!check(&[host, ("origin", "null")]));
        assert!(!check(&[host, ("sec-fetch-site", "cross-site")]));
    }

    #[test]
    fn a_flood_of_new_actors_hides_neither_culprits_nor_eats_memory() {
        let mut board = Board::default();
        let sighting = |actor: String, mode| Sighting::Request {
            actor,
            ip: "192.0.2.1".to_string(),
            user_agent: None,
            line: Evidence {
                at: Utc::now(),
                method: "GET".to_string(),
                path: "/".to_string(),
                status: 200,
                score: 0.5,
            },
            mode,
            signals: SignalVector::default(),
        };
        let mut caught = sighting("culprit".to_string(), DefenseMode::CognitiveLabyrinth);
        if let Sighting::Request { signals, .. } = &mut caught {
            signals.f_dom_trap = 1.0;
        }
        board.add(caught);
        for _ in 1..100 {
            board.add(sighting(
                "culprit".to_string(),
                DefenseMode::CognitiveLabyrinth,
            ));
        }
        for i in 0..3 * MAX_SUSPECTS {
            board.add(sighting(i.to_string(), DefenseMode::ShadowObservation));
        }
        assert_eq!(board.suspects.len(), MAX_SUSPECTS);
        assert_eq!(board.suspects["culprit"].evidence.len(), MAX_EVIDENCE);
        assert_eq!(board.suspects["culprit"].sightings, 100);
        let (_, raised) = &board.suspects["culprit"].evidence[MAX_EVIDENCE - 1];
        assert_eq!(raised, &["dom_trap"], "outlives what followed it");
    }
}
