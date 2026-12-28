use std::collections::HashMap;
use std::sync::Arc;

use daedalus_core::config::{LabyrinthConfig, LimitsConfig};
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};

use crate::anti_calibration::AntiCalibrationGenerator;
use crate::api_labyrinth::ApiLabyrinthGenerator;
use crate::chimera::TechStackChimeraGenerator;
use crate::html_labyrinth::HtmlLabyrinthGenerator;
use crate::js_poison::PoisonedJsGenerator;
use crate::trickle::TrickleController;
use crate::wasm_pow::WasmPowChallenge;

/// Plane 4 dispatcher combining deterministic HMAC-seeded generators,
/// bounded trickle streaming, and dynamic Wasm PoW challenges.
pub struct LabyrinthEngine {
    crypto: Arc<CryptoContext>,
    config: LabyrinthConfig,
    generators: HashMap<LabyrinthProfile, Arc<dyn LabyrinthGenerator>>,
    pub trickle: Arc<TrickleController>,
    pub wasm_pow: Arc<WasmPowChallenge>,
}

impl LabyrinthEngine {
    /// `error_envelope` is a sampled JSON error body of the real backend to imitate.
    pub fn new(
        crypto: Arc<CryptoContext>,
        config: LabyrinthConfig,
        limits: &LimitsConfig,
        error_envelope: Option<&str>,
    ) -> Self {
        let generators: [Arc<dyn LabyrinthGenerator>; 5] = [
            Arc::new(ApiLabyrinthGenerator::new(
                Arc::clone(&crypto),
                error_envelope,
            )),
            Arc::new(AntiCalibrationGenerator::new(Arc::clone(&crypto))),
            Arc::new(TechStackChimeraGenerator::new(Arc::clone(&crypto))),
            Arc::new(HtmlLabyrinthGenerator::new(
                Arc::clone(&crypto),
                config.enable_headless_gzip_drain,
            )),
            Arc::new(PoisonedJsGenerator::new(Arc::clone(&crypto))),
        ];
        Self {
            trickle: Arc::new(TrickleController::new(limits, &config)),
            wasm_pow: Arc::new(WasmPowChallenge::new(Arc::clone(&crypto))),
            crypto,
            config,
            generators: generators.into_iter().map(|g| (g.profile(), g)).collect(),
        }
    }

    /// Generator to use for this request: a recognizable URL (script, API document, leaked
    /// file) gets matching content, anything else follows the actor's assigned `profile`.
    pub fn resolve_profile(
        &self,
        profile: LabyrinthProfile,
        ctx: &RequestContext,
    ) -> LabyrinthProfile {
        use LabyrinthProfile::*;

        let path = ctx.path.as_str();
        if PoisonedJsGenerator::is_script_path(path) {
            return PoisonedJsExtractor;
        }
        if ApiLabyrinthGenerator::is_spec_path(path) {
            return AiAgentApiLabyrinth;
        }
        if self.config.enable_tech_chimera && TechStackChimeraGenerator::is_bait_path(path) {
            return TechStackChimera;
        }
        match profile {
            AntiCalibrationFuzzer if self.config.enable_anti_calibration => profile,
            _ if path.starts_with("/api/") => AiAgentApiLabyrinth,
            TechStackChimera if self.config.enable_tech_chimera => profile,
            InfiniteHtmlCrawler if self.config.enable_html_markov_stream => profile,
            _ => AiAgentApiLabyrinth,
        }
    }

    /// Derive a deterministic seed from the actor and URL and invoke the generator for
    /// `profile`, as returned by [`Self::resolve_profile`].
    pub async fn dispatch(
        &self,
        profile: LabyrinthProfile,
        ctx: &RequestContext,
    ) -> Result<LabyrinthResponse> {
        let generator = self.generators.get(&profile).ok_or_else(|| {
            DaedalusError::Labyrinth(format!("no generator registered for {:?}", profile))
        })?;
        // The query counts too, or fuzzing a parameter would yield identical answers.
        let seed = match &ctx.query {
            Some(query) => self
                .crypto
                .derive_seed(&ctx.actor_id, &format!("{}?{query}", ctx.path)),
            None => self.crypto.derive_seed(&ctx.actor_id, &ctx.path),
        };
        generator.generate(ctx, seed).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Instant;

    use daedalus_core::types::{ActorId, BotVerificationStatus, LabyrinthBody};
    use serde_json::Value;

    use super::*;

    fn engine() -> LabyrinthEngine {
        LabyrinthEngine::new(
            Arc::new(CryptoContext::new(vec![3; 32])),
            LabyrinthConfig::default(),
            &LimitsConfig::default(),
            Some(r#"{"status":404,"error":"nope"}"#),
        )
    }

    fn request(path: &str) -> RequestContext {
        RequestContext {
            client_ip: [203, 0, 113, 7].into(),
            actor_id: ActorId {
                ip_prefix: "203.0.113.0/24".into(),
                ja4_hash: "plain_http".into(),
                ja4h_hash: "h".into(),
                session_token: None,
            },
            method: "GET".into(),
            path: path.into(),
            query: None,
            user_agent: None,
            headers: Vec::new(),
            body: Default::default(),
            tcp_meta: None,
            bot_status: BotVerificationStatus::NotBot,
            bypass_authenticated: false,
            beacon_verified: false,
            labyrinth_url: false,
            received_at: Instant::now(),
        }
    }

    async fn serve(ctx: &RequestContext, profile: LabyrinthProfile) -> (LabyrinthResponse, String) {
        let engine = engine();
        let profile = engine.resolve_profile(profile, ctx);
        let mut resp = engine.dispatch(profile, ctx).await.unwrap();
        let empty = LabyrinthBody::Full(Default::default());
        let bytes = match std::mem::replace(&mut resp.body, empty) {
            LabyrinthBody::Full(bytes) => bytes.to_vec(),
            LabyrinthBody::Lazy { chunks, .. } => chunks.flatten().collect(),
        };
        (resp, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn api(ctx: &RequestContext) -> (u16, Value) {
        let (resp, body) = serve(ctx, LabyrinthProfile::AiAgentApiLabyrinth).await;
        (resp.status, serde_json::from_str(&body).unwrap())
    }

    #[tokio::test]
    async fn breadcrumbs_lead_ever_deeper() {
        let mut ctx = request("/api/users");
        let (status, body) = api(&ctx).await;
        assert_eq!(status, 400);
        assert_eq!(body["status"], 400, "backend envelope is imitated");
        assert!(body["error"].as_str().unwrap().contains("X-Internal-Scope"));

        let scope = body["details"]["accepted_scopes"][0].as_str().unwrap();
        ctx.headers.push(("x-internal-scope".into(), scope.into()));
        let (status, body) = api(&ctx).await;
        assert_eq!(status, 401);
        assert_eq!(body["details"]["expected_claims"]["scope"], scope);

        ctx.headers
            .push(("authorization".into(), "Bearer a.b.c".into()));
        let mut seen = HashSet::new();
        for level in 0..25 {
            let (status, body) = api(&ctx).await;
            assert_eq!(status, 200);
            assert_eq!(body.get("audit_trace").is_some(), level > 0);
            if level > 0 {
                let size = body["audit_trace"].to_string().len();
                assert!((16 * 1024..=64 * 1024).contains(&size), "{size}");
            }
            ctx.path = body["links"]["unredacted"].as_str().unwrap().to_string();
            assert!(ctx.path.len() < 300);
            assert!(engine().crypto.contains_issued_slug(&ctx.path));
            assert!(seen.insert(ctx.path.clone()), "loop at {}", ctx.path);
        }
    }

    #[tokio::test]
    async fn api_documents_and_scripts_agree() {
        let (_, spec) = api(&request("/openapi.json")).await;
        let operations: usize = spec["paths"]
            .as_object()
            .unwrap()
            .values()
            .map(|item| item.as_object().unwrap().len())
            .sum();
        assert!((30..=50).contains(&operations), "{operations}");
        let base = spec["servers"][0]["url"].as_str().unwrap();

        let profile = LabyrinthProfile::InfiniteHtmlCrawler;
        let (_, js) = serve(&request("/static/app.js"), profile).await;
        assert!(js.contains(base) && js.contains("AKIA"));
        assert!(js.ends_with("sourceMappingURL=app.js.map\n"));
        let (_, map) = serve(&request("/static/app.js.map"), profile).await;
        let map: Value = serde_json::from_str(&map).unwrap();
        assert_eq!(
            map["sources"].as_array().unwrap().len(),
            map["sourcesContent"].as_array().unwrap().len()
        );
        let (_, schema) = api(&request("/graphql")).await;
        assert_eq!(schema["data"]["__schema"]["queryType"]["name"], "Query");
    }

    #[tokio::test]
    async fn jwt_honey_token_names_its_actor() {
        use base64::Engine as _;
        let ctx = request("/app.js");
        let (_, js) = serve(&ctx, LabyrinthProfile::PoisonedJsExtractor).await;
        let token = js
            .split("token:\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap();
        let claims: Value = serde_json::from_slice(&claims).unwrap();
        let canary = claims["jti"].as_str().unwrap();
        let (actor, kind) = engine().crypto.decode_and_verify_canary(canary).unwrap();
        assert_eq!(
            (actor, kind.as_str()),
            (ctx.actor_id.canonical_key(), "jwt")
        );
    }

    #[tokio::test]
    async fn fuzzer_answers_share_no_common_shape() {
        let mut shapes = HashSet::new();
        let mut statuses = HashSet::new();
        for i in 0..100 {
            let ctx = request(&format!("/word{i}"));
            let (resp, body) = serve(&ctx, LabyrinthProfile::AntiCalibrationFuzzer).await;
            let redirect = matches!(resp.status, 301 | 302);
            assert_eq!(resp.headers.iter().any(|(k, _)| k == "location"), redirect);
            let words = body.split(' ').count();
            shapes.insert((body.len(), words, body.lines().count()));
            statuses.insert(resp.status);

            let (again, repeated) = serve(&ctx, LabyrinthProfile::AntiCalibrationFuzzer).await;
            assert_eq!((resp.status, body), (again.status, repeated));
        }
        assert!(shapes.len() > 95, "{}", shapes.len());
        assert_eq!(statuses.len(), 6);
    }

    #[tokio::test]
    async fn chimera_mixes_stacks_and_serves_bait() {
        let profile = LabyrinthProfile::TechStackChimera;
        let (resp, _) = serve(&request("/login"), profile).await;
        let servers = resp.headers.iter().filter(|(k, _)| k == "server").count();
        assert_eq!(servers, 1);
        assert!(resp.headers.len() >= 5);
        let (_, env) = serve(&request("/.env"), LabyrinthProfile::AntiCalibrationFuzzer).await;
        assert!(env.contains("AWS_ACCESS_KEY_ID=AKIA"));
    }

    #[tokio::test]
    async fn maze_pages_link_to_fresh_signed_urls() {
        let profile = LabyrinthProfile::InfiniteHtmlCrawler;
        let mut ctx = request("/");
        ctx.headers.push(("accept-encoding".into(), "gzip".into()));
        let (resp, html) = serve(&ctx, profile).await;
        assert!(resp.content_encoding.is_none(), "first page is harmless");
        let links: HashSet<&str> = html
            .split("<a href=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert!((15..=25).contains(&links.len()), "{}", links.len());
        let crypto = engine().crypto;
        assert!(links.iter().all(|l| crypto.contains_issued_slug(l)));

        ctx.labyrinth_url = true;
        let (resp, _) = serve(&ctx, profile).await;
        assert_eq!(resp.content_encoding.as_deref(), Some("gzip"));
    }
}
