use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{RequestContext, ResponseSummary, SignalVector};

use crate::actor_map::ActorMap;
use crate::extract::{hash64, is_static_asset};

const NOT_FOUND_WINDOW: usize = 8;
const MIN_ASCENDING: usize = 6;
const DRIFT_WINDOW: Duration = Duration::from_secs(10);
const EXTENSION_WINDOW: Duration = Duration::from_secs(15);
const MIN_EXTENSIONS: usize = 4;
const MAX_EXTENSION_ENTRIES: usize = 32;
const MAX_PATH: usize = 256;
const BURST_WINDOW: Duration = Duration::from_secs(10);
const BURST_PATHS: usize = 20;
/// One random-looking 404 may be a stale link, so it only counts half.
const CALIBRATION_SIGNAL: f64 = 0.5;

/// 3D: Fuzzer & Auto-Calibration Probe Detector.
///
/// Detects:
/// 1. Calibration probes: random-looking path segments that return 404.
/// 2. Lexicographic drift: >= 6 of 8 consecutive 404 paths in ascending order within 10s
///    (longest ascending subsequence, so concurrent workers do not hide the order).
/// 3. Extension-permutation bursts: >= 4 distinct extensions on the same stem in 15s.
/// 4. Not-found bursts: >= 20 distinct 404 paths in 10s, which catches shuffled wordlists.
///
/// Missing static assets are ignored: a stale deploy or broken gallery causes those.
pub struct FuzzerEngine {
    actors: ActorMap<State>,
}

#[derive(Default)]
struct State {
    not_found: VecDeque<(Instant, String)>,
    extensions: VecDeque<(Instant, String, String)>,
    burst: HashSet<u64>,
    burst_started: Option<Instant>,
    /// Evidence from responses, reported with the actor's next request.
    pending: f64,
}

impl FuzzerEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            actors: ActorMap::new(limits),
        }
    }

    /// Shannon entropy (bits per character) for calibration-probe detection.
    pub fn shannon_entropy(segment: &str) -> f64 {
        let mut counts: HashMap<char, usize> = HashMap::new();
        for ch in segment.chars() {
            *counts.entry(ch).or_insert(0) += 1;
        }
        let len = segment.chars().count() as f64;
        counts
            .values()
            .map(|&c| {
                let p = c as f64 / len;
                -p * p.log2()
            })
            .sum()
    }

    /// Whether a path segment looks machine-generated.
    ///
    /// Entropy is bounded by `log2(len)`, so the blueprint's absolute limit of 3.8 bits can
    /// never match its own 9-character example. Shorter strings are judged relative to that
    /// bound and must also mix digits or upper case into the middle of words.
    pub fn is_random_segment(segment: &str) -> bool {
        segment.split(['-', '_', '.']).any(|part| {
            if part.len() < 8 || !part.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return false;
            }
            let bytes = part.as_bytes();
            let has_letter = bytes.iter().any(u8::is_ascii_alphabetic);
            let switches = bytes
                .windows(2)
                .filter(|w| {
                    w[0].is_ascii_digit() != w[1].is_ascii_digit()
                        || (w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
                })
                .count();
            let entropy = Self::shannon_entropy(part);
            let relative = entropy / (part.len() as f64).log2();
            has_letter && (entropy > 3.8 || (relative >= 0.7 && switches >= 3))
        })
    }
}

/// Length of the longest strictly ascending subsequence.
fn longest_ascending(paths: &VecDeque<(Instant, String)>) -> usize {
    let mut best: Vec<usize> = Vec::with_capacity(paths.len());
    for (i, (_, path)) in paths.iter().enumerate() {
        let longest = (0..i).filter(|&j| paths[j].1 < *path).map(|j| best[j]);
        best.push(longest.max().unwrap_or(0) + 1);
    }
    best.into_iter().max().unwrap_or(0)
}

/// Split `/dir/config.php.bak` into (`/dir/config`, `php.bak`).
fn split_extension(path: &str) -> Option<(&str, &str)> {
    let name_start = path.rfind('/')? + 1;
    let dot = path[name_start..].find('.')? + name_start;
    (dot > name_start && dot + 1 < path.len()).then(|| (&path[..dot], &path[dot + 1..]))
}

#[async_trait]
impl DetectionEngine for FuzzerEngine {
    fn name(&self) -> &'static str {
        "fuzzer"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let now = ctx.received_at;
        let candidate = split_extension(&ctx.path).filter(|_| ctx.path.len() <= MAX_PATH);
        let f_fuzzer = self.actors.with(&ctx.actor_id, |state| {
            let mut signal = std::mem::take(&mut state.pending);
            if let Some((stem, ext)) = candidate {
                let recent = &mut state.extensions;
                recent.retain(|(at, ..)| now.saturating_duration_since(*at) <= EXTENSION_WINDOW);
                if recent.len() == MAX_EXTENSION_ENTRIES {
                    recent.pop_front();
                }
                recent.push_back((now, stem.to_string(), ext.to_ascii_lowercase()));
                let distinct: HashSet<&str> = recent
                    .iter()
                    .filter(|(_, s, _)| s == stem)
                    .map(|(.., e)| e.as_str())
                    .collect();
                let only_assets = distinct.iter().all(|e| is_static_asset(&format!(".{e}")));
                if distinct.len() >= MIN_EXTENSIONS && !only_assets {
                    recent.retain(|(_, s, _)| s != stem);
                    signal = 1.0;
                }
            }
            signal.min(1.0)
        });
        SignalVector {
            f_fuzzer,
            ..Default::default()
        }
    }

    fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        if resp.status != 404 || is_static_asset(&ctx.path) {
            return;
        }
        let mut ends = ctx.path.trim_matches('/').split('/');
        let probe = [ends.next(), ends.next_back()]
            .into_iter()
            .flatten()
            .any(Self::is_random_segment);
        let path: String = ctx.path.chars().take(MAX_PATH).collect();

        self.actors.with(&ctx.actor_id, |state| {
            if probe {
                state.pending += CALIBRATION_SIGNAL;
            }
            let started = *state.burst_started.get_or_insert(ctx.received_at);
            if ctx.received_at.saturating_duration_since(started) > BURST_WINDOW {
                state.burst.clear();
                state.burst_started = Some(ctx.received_at);
            }
            state.burst.insert(hash64(&path));
            if state.burst.len() >= BURST_PATHS {
                state.burst.clear();
                state.burst_started = None;
                state.pending += 1.0;
            }

            // Responses finish out of order; keep the window in arrival order.
            let window = &mut state.not_found;
            let position = window.partition_point(|(at, _)| *at <= ctx.received_at);
            window.insert(position, (ctx.received_at, path));
            if window.len() > NOT_FOUND_WINDOW {
                window.pop_front();
            }
            let (Some((first, _)), Some((last, _))) = (window.front(), window.back()) else {
                return;
            };
            if window.len() == NOT_FOUND_WINDOW
                && last.saturating_duration_since(*first) <= DRIFT_WINDOW
                && longest_ascending(window) >= MIN_ASCENDING
            {
                window.clear();
                state.pending += 1.0;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::request;

    #[test]
    fn random_segments_are_told_apart_from_words() {
        for probe in [
            "k9x2m7q1p",
            "aZ3kQ9xLw2PfR7tB",
            "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        ] {
            assert!(FuzzerEngine::is_random_segment(probe), "{probe}");
        }
        for word in [
            "documents",
            "my-long-article-title-about-something",
            "20261228",
            "iphone15pro",
            "getUserProfile",
        ] {
            assert!(!FuzzerEngine::is_random_segment(word), "{word}");
        }
    }

    async fn scan(paths: &[&str], status: u16) -> f64 {
        let engine = FuzzerEngine::new(&LimitsConfig::default());
        let resp = ResponseSummary {
            status,
            content_type: None,
        };
        let mut max = 0.0f64;
        for path in paths.iter().chain([&"/end"]) {
            let ctx = request("GET", path);
            max = max.max(engine.inspect_request(&ctx).await.f_fuzzer);
            engine.observe_response(&ctx, &resp);
        }
        max
    }

    #[tokio::test]
    async fn detects_wordlist_order_despite_jitter() {
        let sorted = ["/a", "/c", "/b", "/d", "/e", "/g", "/f", "/h"];
        assert_eq!(scan(&sorted, 404).await, 1.0);
        assert_eq!(scan(&sorted, 200).await, 0.0);
        let shuffled = ["/h", "/b", "/g", "/a", "/f", "/c", "/e", "/d"];
        assert_eq!(scan(&shuffled, 404).await, 0.0);
        let images: Vec<String> = (1..9).map(|i| format!("/img{i}.png")).collect();
        let images: Vec<&str> = images.iter().map(String::as_str).collect();
        assert_eq!(scan(&images, 404).await, 0.0);
    }

    #[tokio::test]
    async fn detects_shuffled_wordlists_by_volume() {
        // 7 is coprime to 20 and keeps ascending runs below the drift threshold.
        let paths: Vec<String> = (0..20)
            .map(|i| format!("/w{:02}", 19 - i * 7 % 20))
            .collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        assert_eq!(scan(&paths, 404).await, 1.0);
        assert_eq!(scan(&paths[..19], 404).await, 0.0);
        assert_eq!(scan(&["/gone"; 40], 404).await, 0.0);
    }

    #[tokio::test]
    async fn detects_extension_permutations() {
        let burst = ["/config.bak", "/config.old", "/config.php", "/config.zip"];
        assert_eq!(scan(&burst, 200).await, 1.0);
        let assets = ["/app.js", "/app.css", "/app.map", "/app.png"];
        assert_eq!(scan(&assets, 200).await, 0.0);
    }

    #[tokio::test]
    async fn calibration_probe_counts_half() {
        assert_eq!(scan(&["/k9x2m7q1p"], 404).await, 0.5);
        assert_eq!(scan(&["/assets/index-k9x2m7q1p.js"], 404).await, 0.0);
    }
}
