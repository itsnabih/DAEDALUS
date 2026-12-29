//! `daedalus report`: summarizes the event log to find false positives, and replays it with
//! other thresholds or weights before they go live.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use chrono::{DateTime, SecondsFormat, Utc};
use daedalus_core::config::{DaedalusConfig, ScoringConfig};
use daedalus_core::scoring::{ScoringEngine, ThreatScoreState};
use daedalus_core::types::{DefenseMode, SignalVector};
use daedalus_telemetry::logger::rotated_path;
use serde::Deserialize;

const USAGE: &str = "usage: daedalus report [--top N] [--actor KEY] [LOG]...";
const DEFAULT_TOP: usize = 20;
/// Remembered per actor.
const MAX_ADDRESSES: usize = 5;
const MAX_EVIDENCE: usize = 5;
/// Shifts of the friction and labyrinth thresholds to compare.
const SHIFTS: [f64; 4] = [-0.10, -0.05, 0.05, 0.10];

/// The fields of a logged request that the report needs.
#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "@timestamp")]
    timestamp: DateTime<Utc>,
    source: Source,
    http: Http,
    url: Url,
    user_agent: UserAgent,
    daedalus: Verdict,
}

#[derive(Deserialize)]
struct Source {
    ip: String,
}

#[derive(Deserialize)]
struct Http {
    request: HttpRequest,
    response: HttpResponse,
}

#[derive(Deserialize)]
struct HttpRequest {
    method: String,
}

#[derive(Deserialize)]
struct HttpResponse {
    status_code: u16,
}

#[derive(Deserialize)]
struct Url {
    path: String,
}

#[derive(Deserialize)]
struct UserAgent {
    original: Option<String>,
}

#[derive(Deserialize)]
struct Verdict {
    actor: String,
    mode: DefenseMode,
    score: f64,
    signals: SignalVector,
    /// This entry stands for so many requests.
    sample_rate: u32,
}

impl Entry {
    fn signal_names(&self) -> Vec<&'static str> {
        let values = self.daedalus.signals.values();
        let raised = SignalVector::NAMES.into_iter().zip(values);
        raised.filter(|(_, v)| *v > 0.0).map(|(n, _)| n).collect()
    }

    /// One line for humans.
    fn describe(&self) -> String {
        format!(
            "{} {} {} ({})",
            self.http.request.method,
            printable(&self.url.path),
            self.http.response.status_code,
            self.signal_names().join(", ")
        )
    }
}

/// Clients choose paths and user agents; keep their control characters off the terminal.
fn printable(text: &str) -> String {
    let short: String = text.chars().take(120).collect();
    short.escape_debug().to_string()
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

struct Actor {
    user_agent: Option<String>,
    addresses: BTreeSet<String>,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    requests: u64,
    not_found: u64,
    signals: [u64; SignalVector::NAMES.len()],
    evidence: Vec<String>,
    peak: f64,
    /// Number of logged requests before the first action.
    acted_after: Option<u64>,
    /// How many actors this one stands for: 1 unless only sampled entries were seen.
    weight: u32,
    /// Highest mode as logged.
    logged: DefenseMode,
    /// Per scenario: replayed state and highest mode.
    replayed: Vec<(ThreatScoreState, DefenseMode)>,
}

struct Scenario {
    name: String,
    engine: ScoringEngine,
}

fn scenarios(config: &ScoringConfig) -> Vec<Scenario> {
    let shifted = SHIFTS.iter().map(|shift| {
        let mut config = config.clone();
        let move_by = |value: f64| (value + shift).clamp(0.0, 1.0);
        config.threshold_friction = move_by(config.threshold_friction);
        config.threshold_labyrinth = move_by(config.threshold_labyrinth);
        (format!("thresholds {shift:+.2}"), config)
    });
    std::iter::once(("current configuration".to_string(), config.clone()))
        .chain(shifted)
        .map(|(name, config)| Scenario {
            name,
            engine: ScoringEngine::new(config),
        })
        .collect()
}

pub struct Report {
    scenarios: Vec<Scenario>,
    actor_ttl: Duration,
    /// Origin of the replayed clock.
    clock: Instant,
    span: Option<(DateTime<Utc>, DateTime<Utc>)>,
    entries: u64,
    skipped: u64,
    actors: HashMap<String, Actor>,
}

impl Report {
    pub fn new(config: &DaedalusConfig) -> Self {
        Self {
            scenarios: scenarios(&config.scoring),
            actor_ttl: Duration::from_secs(config.limits.actor_ttl_secs),
            clock: Instant::now(),
            span: None,
            entries: 0,
            skipped: 0,
            actors: HashMap::new(),
        }
    }

    /// Feed one line of the log. Entries of an actor must come in chronological order.
    pub fn add_line(&mut self, line: &[u8]) {
        match parse(line) {
            Line::Request(entry) => self.add(*entry),
            Line::Other => {}
            Line::Unreadable => self.skipped += 1,
        }
    }

    fn add(&mut self, entry: Entry) {
        self.entries += 1;
        let at = entry.timestamp;
        let (start, end) = self.span.unwrap_or((at, at));
        self.span = Some((start.min(at), end.max(at)));
        let now = self.clock + (at - start).to_std().unwrap_or_default();

        let verdict = &entry.daedalus;
        let count = self.scenarios.len();
        let actor = self
            .actors
            .entry(verdict.actor.clone())
            .or_insert_with(|| Actor {
                user_agent: entry.user_agent.original.clone(),
                addresses: BTreeSet::new(),
                first: at,
                last: at,
                requests: 0,
                not_found: 0,
                signals: Default::default(),
                evidence: Vec::new(),
                peak: 0.0,
                acted_after: None,
                weight: verdict.sample_rate,
                logged: DefenseMode::TransparentPass,
                replayed: vec![(ThreatScoreState::new(now), DefenseMode::TransparentPass); count],
            });
        if actor.addresses.len() < MAX_ADDRESSES {
            actor.addresses.insert(entry.source.ip.clone());
        }
        let idle = (at - actor.last).to_std().unwrap_or_default();
        actor.last = actor.last.max(at);
        actor.weight = actor.weight.min(verdict.sample_rate);
        if verdict.mode >= DefenseMode::SoftFriction {
            actor.acted_after.get_or_insert(actor.requests);
        }
        actor.requests += u64::from(verdict.sample_rate);
        actor.not_found += u64::from(entry.http.response.status_code == 404);
        actor.peak = actor.peak.max(verdict.score);
        actor.logged = actor.logged.max(verdict.mode);
        let mut raised = false;
        for (counter, value) in actor.signals.iter_mut().zip(verdict.signals.values()) {
            *counter += u64::from(value > 0.0);
            raised |= value > 0.0;
        }
        if raised && actor.evidence.len() < MAX_EVIDENCE {
            actor.evidence.push(entry.describe());
        }
        for (scenario, (state, highest)) in self.scenarios.iter().zip(&mut actor.replayed) {
            if idle > self.actor_ttl {
                *state = ThreatScoreState::new(now);
            }
            let mode = scenario.engine.update(state, &verdict.signals, now, false);
            *highest = (*highest).max(mode);
        }
    }

    /// Numbers of actors that reached the challenge at most, and the labyrinth.
    fn acted_on(&self, highest: impl Fn(&Actor) -> DefenseMode) -> (u64, u64) {
        let count = |mode| self.actors.values().filter(|a| highest(a) == mode).count() as u64;
        (
            count(DefenseMode::SoftFriction),
            count(DefenseMode::CognitiveLabyrinth),
        )
    }

    pub fn render(&self, top: usize) -> String {
        let mut out = String::new();
        let Some((start, end)) = self.span else {
            return "no requests in the log\n".to_string();
        };
        let requests: u64 = self.actors.values().map(|a| a.requests).sum();
        let actors: u64 = self.actors.values().map(|a| u64::from(a.weight)).sum();
        let _ = writeln!(out, "{} to {}", time(start), time(end));
        let _ = writeln!(
            out,
            "{} log entries for about {requests} requests by about {actors} actors",
            self.entries
        );
        if self.skipped > 0 {
            let _ = writeln!(
                out,
                "{} unreadable or outdated entries skipped",
                self.skipped
            );
        }

        let _ = writeln!(
            out,
            "\nACTORS TO ACT ON{:>21}{:>11}{:>9}",
            "challenge", "labyrinth", "share"
        );
        let logged = ("as logged", self.acted_on(|actor| actor.logged));
        let replayed = self.scenarios.iter().enumerate().map(|(i, scenario)| {
            let counts = self.acted_on(|actor| actor.replayed[i].1);
            (scenario.name.as_str(), counts)
        });
        for (name, (challenge, labyrinth)) in std::iter::once(logged).chain(replayed) {
            let share = 100.0 * (challenge + labyrinth) as f64 / actors as f64;
            let _ = writeln!(
                out,
                "  {name:<26}{challenge:>9}{labyrinth:>11}{share:>8.2}%"
            );
        }

        let _ = writeln!(
            out,
            "\nSIGNALS{:>21}{:>9}{:>13}",
            "requests", "actors", "to act on"
        );
        for (i, name) in SignalVector::NAMES.iter().enumerate() {
            let raised = || self.actors.values().filter(move |a| a.signals[i] > 0);
            let requests: u64 = raised().map(|a| a.signals[i]).sum();
            let acted = raised().filter(|a| a.acted_after.is_some()).count();
            let _ = writeln!(
                out,
                "  {name:<18}{requests:>8}{:>9}{acted:>13}",
                raised().count()
            );
        }

        let mut review: Vec<_> = self.actors.iter().collect();
        review.retain(|(_, actor)| actor.acted_after.is_some());
        // Persistent visitors first: the longer someone behaved, the likelier the mistake.
        review.sort_by_key(|(key, a)| (std::cmp::Reverse(a.acted_after), key.as_str()));
        let _ = writeln!(
            out,
            "\nREVIEW ({} of {}, most requests before the first action first)",
            top.min(review.len()),
            review.len()
        );
        for (key, actor) in review.into_iter().take(top) {
            let addresses: Vec<_> = actor.addresses.iter().map(String::as_str).collect();
            let signals = SignalVector::NAMES.iter().zip(actor.signals);
            let signals = signals.filter(|(_, count)| *count > 0);
            let signals: Vec<_> = signals.map(|(n, count)| format!("{n} {count}")).collect();
            let agent = actor.user_agent.as_deref().unwrap_or("-");
            let _ = writeln!(out, "\n  {}", printable(key));
            let _ = writeln!(out, "    user agent  {}", printable(agent));
            let _ = writeln!(out, "    addresses   {}", addresses.join(", "));
            let _ = writeln!(
                out,
                "    requests    {} ({} not found), {} before the first action, {} to {}",
                actor.requests,
                actor.not_found,
                actor.acted_after.unwrap_or_default(),
                time(actor.first),
                time(actor.last)
            );
            let _ = writeln!(out, "    peak score  {:.2}", actor.peak);
            let _ = writeln!(out, "    signals     {}", signals.join(", "));
            for line in &actor.evidence {
                let _ = writeln!(out, "      {line}");
            }
        }
        out
    }
}

enum Line {
    Request(Box<Entry>),
    /// Honey-token events and blank lines.
    Other,
    Unreadable,
}

fn parse(line: &[u8]) -> Line {
    #[derive(Deserialize)]
    struct Kind {
        event: Event,
    }
    #[derive(Deserialize)]
    struct Event {
        action: String,
    }
    if line.trim_ascii().is_empty() {
        return Line::Other;
    }
    match serde_json::from_slice::<Kind>(line) {
        Ok(kind) if kind.event.action != "http-request" => Line::Other,
        Ok(_) => serde_json::from_slice(line).map_or(Line::Unreadable, Line::Request),
        Err(_) => Line::Unreadable,
    }
}

/// `path` preceded by its rotated predecessors, oldest first.
fn with_rotated(path: &Path) -> Vec<PathBuf> {
    let rotated = (1..).map(|i| rotated_path(path, i));
    let mut files: Vec<_> = rotated.take_while(|p| p.exists()).collect();
    files.reverse();
    files.push(path.to_path_buf());
    files
}

/// Run the subcommand with the arguments following `report`.
pub fn run(config: &DaedalusConfig, args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let (mut top, mut only, mut logs) = (DEFAULT_TOP, None, Vec::new());
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--top" => top = args.next().and_then(|n| n.parse().ok()).context(USAGE)?,
            "--actor" => only = Some(args.next().context(USAGE)?),
            _ if arg.starts_with('-') => bail!(USAGE),
            _ => logs.push(PathBuf::from(arg)),
        }
    }
    if logs.is_empty() {
        logs.push(PathBuf::from(&config.telemetry.jsonl_path));
    }

    let mut report = Report::new(config);
    let mut out = io::stdout().lock();
    for path in logs.iter().flat_map(|path| with_rotated(path)) {
        let file = File::open(&path).with_context(|| format!("opening {}", path.display()))?;
        for line in BufReader::new(file).split(b'\n') {
            let line = line.with_context(|| format!("reading {}", path.display()))?;
            match (&only, parse(&line)) {
                (None, _) => report.add_line(&line),
                (Some(key), Line::Request(entry)) if entry.daedalus.actor == *key => {
                    let (at, score) = (time(entry.timestamp), entry.daedalus.score);
                    let text =
                        format!("{at} {} {score:.2} {}\n", entry.source.ip, entry.describe());
                    io::Write::write_all(&mut out, text.as_bytes())?;
                }
                _ => {}
            }
        }
    }
    if only.is_none() {
        io::Write::write_all(&mut out, report.render(top).as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn line(second: u32, actor: &str, fuzzer: f64, mode: &str, sample_rate: u32) -> Vec<u8> {
        json!({
            "@timestamp": format!("2026-01-01T00:00:{second:02}Z"),
            "event": {"action": "http-request"},
            "source": {"ip": "192.0.2.1"},
            "http": {"request": {"method": "GET"}, "response": {"status_code": 404}},
            "url": {"path": "/\u{1b}[2J"},
            "user_agent": {"original": null},
            "daedalus": {
                "actor": actor, "mode": mode, "score": 0.5, "sample_rate": sample_rate,
                "signals": {
                    "f_ja4_mismatch": 0.0, "f_cadence": 0.0, "f_rmc": 0.0, "f_bola": 0.0,
                    "f_fuzzer": fuzzer, "f_headless": 0.0, "f_dom_trap": 0.0, "f_spoof_bot": 0.0,
                },
            },
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn replays_the_log_with_other_thresholds() {
        let mut report = Report::new(&DaedalusConfig::default());
        // 0.45 per hit: 0.45 is harmless, about 0.63 deserves a challenge.
        report.add_line(&line(0, "scanner", 1.0, "ShadowObservation", 1));
        report.add_line(&line(1, "scanner", 0.4, "SoftFriction", 1));
        report.add_line(&line(2, "visitor", 0.0, "TransparentPass", 50));
        report.add_line(b"{\"event\":{\"action\":\"honey-token-issued\"}}");
        report.add_line(b"{\"@timest");
        let text = report.render(10);
        for part in [
            "3 log entries for about 52 requests by about 51 actors",
            "1 unreadable",
            "as logged                         1          0    1.96%",
            "current configuration             1          0    1.96%",
            "thresholds -0.10                  1          0",
            "thresholds +0.10                  0          0    0.00%",
            "1 before the first action",
            "signals     fuzzer 2",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        assert!(!text.contains('\u{1b}'), "control characters are escaped");
    }
}
