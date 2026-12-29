//! Honey-tokens shaped like real credentials, and their attribution to the actor that
//! received them.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use moka::sync::Cache;
use serde_json::json;

use crate::config::CanaryConfig;
use crate::crypto::CryptoContext;
use crate::events::HoneyTokenEvent;
use crate::traits::TelemetrySink;
use crate::types::ActorId;

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub const MAX_REMEMBERED: u64 = 50_000;
/// Stolen keys are often tried days later.
pub const REMEMBER_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_WORDS: usize = 2048;
const MAX_WORD_LEN: usize = 4096;

/// A credential too short to carry its owner. The last characters authenticate the rest,
/// so genuine tokens are recognized even after a restart emptied the memory.
struct Shape {
    kind: &'static str,
    prefix: &'static str,
    alphabet: &'static [u8],
    id_len: usize,
    tag_len: usize,
}

const AWS_KEY: Shape = Shape {
    kind: "aws_access_key",
    prefix: "AKIA",
    alphabet: BASE32,
    id_len: 12,
    tag_len: 4,
};
const STRIPE_KEY: Shape = Shape {
    kind: "stripe_key",
    prefix: "sk_live_",
    alphabet: BASE62,
    id_len: 18,
    tag_len: 6,
};
const DNS_LABEL: Shape = Shape {
    kind: "dns_name",
    prefix: "",
    alphabet: BASE32_LOWER,
    id_len: 15,
    tag_len: 6,
};
const SHAPES: [&Shape; 3] = [&AWS_KEY, &STRIPE_KEY, &DNS_LABEL];

/// A honey-token found in outside traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundToken {
    pub token: String,
    pub kind: String,
    /// `None` if the token is genuine but no longer remembered. The telemetry log may still
    /// hold the matching issue record.
    pub actor_key: Option<String>,
}

/// Issues honey-tokens and recognizes them when they come back.
pub struct HoneyForge {
    crypto: Arc<CryptoContext>,
    /// Token to `ActorId::canonical_key`.
    issued: Cache<String, String>,
    telemetry: Arc<dyn TelemetrySink>,
    canary: CanaryConfig,
}

impl HoneyForge {
    pub fn new(
        crypto: Arc<CryptoContext>,
        telemetry: Arc<dyn TelemetrySink>,
        canary: CanaryConfig,
    ) -> Self {
        Self {
            crypto,
            issued: Cache::builder()
                .max_capacity(MAX_REMEMBERED)
                .time_to_live(REMEMBER_FOR)
                .build(),
            telemetry,
            canary,
        }
    }

    /// Remember tokens issued before a restart.
    pub fn restore(&self, tokens: impl IntoIterator<Item = HoneyTokenEvent>) {
        for event in tokens {
            self.issued.insert(event.token, event.actor_key);
        }
    }

    pub fn crypto(&self) -> &Arc<CryptoContext> {
        &self.crypto
    }

    fn letters(&self, purpose: &str, input: &str, alphabet: &[u8], len: usize) -> String {
        (0..len.div_ceil(32))
            .flat_map(|block| {
                self.crypto
                    .mac(format!("honey:{purpose}:{block}:{input}").as_bytes())
            })
            .take(len)
            .map(|b| char::from(alphabet[usize::from(b) % alphabet.len()]))
            .collect()
    }

    fn tag(&self, shape: &Shape, id: &str) -> String {
        let purpose = format!("{}-tag", shape.kind);
        self.letters(&purpose, id, shape.alphabet, shape.tag_len)
    }

    /// The actor's token of this shape, remembered for attribution.
    fn issue(&self, shape: &Shape, actor: &ActorId) -> String {
        let actor_key = actor.canonical_key();
        let id = self.letters(shape.kind, &actor_key, shape.alphabet, shape.id_len);
        let token = format!("{}{id}{}", shape.prefix, self.tag(shape, &id));
        let entry = self
            .issued
            .entry_by_ref(&token)
            .or_insert_with(|| actor_key.clone());
        if entry.is_fresh() {
            self.telemetry.emit_honey_token(HoneyTokenEvent {
                timestamp: Utc::now(),
                token: token.clone(),
                kind: shape.kind.to_string(),
                actor_key,
            });
        }
        token
    }

    pub fn aws_access_key(&self, actor: &ActorId) -> String {
        self.issue(&AWS_KEY, actor)
    }

    /// Never sent over the wire by AWS clients, hence neither tagged nor remembered.
    pub fn aws_secret_key(&self, actor: &ActorId) -> String {
        self.letters("aws-secret", &actor.canonical_key(), BASE62, 40)
    }

    pub fn stripe_key(&self, actor: &ActorId) -> String {
        self.issue(&STRIPE_KEY, actor)
    }

    /// JWT whose `jti` is a signed canary naming the actor.
    pub fn jwt(&self, actor: &ActorId, issuer: &str, scope: &str) -> String {
        let encode = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let head = encode(json!({"alg": "HS256", "typ": "JWT"}));
        let claims = encode(json!({
            "iss": issuer,
            "sub": "svc-reconciler",
            "scope": scope,
            "jti": self.crypto.encode_canary(&actor.canonical_key(), "jwt"),
        }));
        let signature = URL_SAFE_NO_PAD.encode(self.crypto.mac(claims.as_bytes()));
        format!("{head}.{claims}.{signature}")
    }

    /// Webhook on the canary listener, if its public address is configured.
    pub fn webhook_url(&self, actor: &ActorId) -> Option<String> {
        let base = self.canary.public_url.as_deref()?.trim_end_matches('/');
        let token = self
            .crypto
            .encode_canary(&actor.canonical_key(), "webhook_url");
        Some(format!("{base}/hooks/{token}"))
    }

    /// Host name whose mere resolution reaches the canary DNS listener.
    pub fn dns_host(&self, actor: &ActorId) -> Option<String> {
        let zone = self.canary.dns_zone.as_deref()?.trim_matches('.');
        Some(format!("{}.{zone}", self.issue(&DNS_LABEL, actor)))
    }

    /// Find honey-tokens in a URL, header, body or DNS name, including those wrapped in
    /// Base64 (JWT claims, HTTP Basic credentials).
    pub fn identify(&self, text: &str) -> Vec<FoundToken> {
        let mut found = Vec::new();
        self.scan(text, true, &mut found);
        let mut seen = HashSet::new();
        found.retain(|f| seen.insert(f.token.clone()));
        found
    }

    fn scan(&self, text: &str, unwrap: bool, found: &mut Vec<FoundToken>) {
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
        for word in text.split(|c| !is_word(c)).take(MAX_WORDS) {
            if word.len() < 16 || word.len() > MAX_WORD_LEN {
                continue;
            }
            if let Some(hit) = self.recognize(word) {
                found.push(hit);
            } else if unwrap {
                self.scan_decoded(URL_SAFE_NO_PAD.decode(word), found);
            }
        }
        if unwrap {
            // Standard Base64 may contain characters that separate words above.
            for part in text.split([' ', '"', ',']).take(MAX_WORDS) {
                if part.contains(['+', '/', '=']) && part.len() <= MAX_WORD_LEN {
                    self.scan_decoded(STANDARD.decode(part), found);
                    self.scan_decoded(STANDARD_NO_PAD.decode(part), found);
                }
            }
        }
    }

    fn scan_decoded(
        &self,
        decoded: Result<Vec<u8>, base64::DecodeError>,
        found: &mut Vec<FoundToken>,
    ) {
        if let Some(text) = decoded.ok().and_then(|raw| String::from_utf8(raw).ok()) {
            self.scan(&text, false, found);
        }
    }

    fn recognize(&self, word: &str) -> Option<FoundToken> {
        for shape in SHAPES {
            // Resolvers may randomize the case of DNS names.
            let is_dns = shape.kind == DNS_LABEL.kind;
            let token = if is_dns {
                word.to_ascii_lowercase()
            } else {
                word.to_string()
            };
            let Some((id, tag)) = token
                .strip_prefix(shape.prefix)
                .filter(|rest| rest.len() == shape.id_len + shape.tag_len)
                .and_then(|rest| rest.split_at_checked(shape.id_len))
            else {
                continue;
            };
            if self.tag(shape, id) == tag {
                let actor_key = self.issued.get(&token);
                return Some(FoundToken {
                    token,
                    kind: shape.kind.to_string(),
                    actor_key,
                });
            }
        }
        let (actor_key, kind) = self.crypto.decode_and_verify_canary(word)?;
        Some(FoundToken {
            token: word.to_string(),
            kind,
            actor_key: Some(actor_key),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::events::{CanaryHitEvent, TtpEvent};

    #[derive(Default)]
    struct Recorder(Mutex<Vec<HoneyTokenEvent>>);

    impl TelemetrySink for Recorder {
        fn emit_ttp(&self, _event: TtpEvent) {}
        fn emit_canary_hit(&self, _event: CanaryHitEvent) {}
        fn emit_honey_token(&self, event: HoneyTokenEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn forge(sink: Arc<Recorder>) -> HoneyForge {
        let canary = CanaryConfig {
            public_url: Some("http://c.example/".into()),
            dns_zone: Some("t.example".into()),
            ..Default::default()
        };
        HoneyForge::new(Arc::new(CryptoContext::new(vec![9; 32])), sink, canary)
    }

    fn actor(prefix: &str) -> ActorId {
        ActorId {
            ip_prefix: prefix.into(),
            ja4_hash: "a".into(),
            ja4h_hash: "b".into(),
            session_token: None,
        }
    }

    #[test]
    fn every_token_leads_back_to_its_actor() {
        let sink = Arc::new(Recorder::default());
        let forge = forge(Arc::clone(&sink));
        for actor in [actor("192.0.2.0/24"), actor("198.51.100.0/24")] {
            let aws = forge.aws_access_key(&actor);
            let stripe = forge.stripe_key(&actor);
            let basic = STANDARD.encode(format!("{stripe}:"));
            let uses = [
                format!("AWS4-HMAC-SHA256 Credential={aws}/20260101/eu-west-1/s3/aws4_request"),
                format!("Bearer {stripe}"),
                format!("Basic {basic}"),
                format!("Bearer {}", forge.jwt(&actor, "i", "s")),
                forge.webhook_url(&actor).unwrap(),
                forge.dns_host(&actor).unwrap().to_ascii_uppercase(),
                format!("{{\"key\":\"{aws}\"}}"),
            ];
            for text in uses {
                let found = forge.identify(&text);
                assert_eq!(found.len(), 1, "{text}");
                assert_eq!(found[0].actor_key, Some(actor.canonical_key()), "{text}");
            }
        }
        // Two actors with three remembered tokens each, recorded once.
        assert_eq!(sink.0.lock().unwrap().len(), 6);
    }

    #[test]
    fn genuine_tokens_survive_a_restart_and_fakes_do_not_match() {
        let sink = Arc::new(Recorder::default());
        let owner = actor("192.0.2.0/24");
        let token = forge(Arc::clone(&sink)).aws_access_key(&owner);
        let restarted = forge(Arc::clone(&sink));
        let found = restarted.identify(&token);
        assert_eq!(found[0].kind, "aws_access_key");
        assert_eq!(found[0].actor_key, None);
        let issued = sink.0.lock().unwrap().clone();
        restarted.restore(issued);
        let found = restarted.identify(&token);
        assert_eq!(found[0].actor_key, Some(owner.canonical_key()));
        restarted.aws_access_key(&owner);
        assert_eq!(sink.0.lock().unwrap().len(), 1, "not recorded again");
        for fake in [
            "AKIAIOSFODNN7EXAMPLE",
            concat!("sk_live", "_abcdefghijklmnopqrstuvwx"),
            "",
        ] {
            assert!(forge(Arc::default()).identify(fake).is_empty());
        }
    }
}
