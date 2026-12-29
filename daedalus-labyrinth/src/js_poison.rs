use std::sync::Arc;

use async_trait::async_trait;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::Result;
use daedalus_core::honey::HoneyForge;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde_json::json;

use crate::world::World;

/// Synthetic minified JavaScript & `.js.map` generator embedding fake internal routes and
/// honey-tokens tied to the originating `actor_id` for Plane 5 attribution.
pub struct PoisonedJsGenerator {
    crypto: Arc<CryptoContext>,
    honey: Arc<HoneyForge>,
}

impl PoisonedJsGenerator {
    pub fn new(honey: Arc<HoneyForge>) -> Self {
        Self {
            crypto: Arc::clone(honey.crypto()),
            honey,
        }
    }

    pub fn is_script_path(path: &str) -> bool {
        let path = path.to_ascii_lowercase();
        [".js", ".mjs", ".js.map"].iter().any(|e| path.ends_with(e))
    }

    fn bundle(&self, ctx: &RequestContext, rng: &mut ChaCha8Rng) -> String {
        let actor = &ctx.actor_id;
        let world = World::new(&self.crypto, actor);
        let mut js = format!(
            "!function(){{\"use strict\";var e={{api:\"{}\",scope:\"{}\",token:\"{}\"}},\
             t={{accessKeyId:\"{}\",secretAccessKey:\"{}\",region:\"eu-west-1\"}},n=\"{}\";",
            world.base,
            world.scope,
            self.honey.jwt(actor, &world.issuer, world.scope),
            self.honey.aws_access_key(actor),
            self.honey.aws_secret_key(actor),
            self.honey.stripe_key(actor),
        );
        if let Some(url) = self.honey.webhook_url(actor) {
            js.push_str(&format!("e.hook=\"{url}\";"));
        }
        if let Some(host) = self.honey.dns_host(actor) {
            js.push_str(&format!("e.cdn=\"https://{host}/\";"));
        }
        for (i, endpoint) in world.endpoints.iter().enumerate() {
            js.push_str(&format!(
                "function r{i}(r,o){{return fetch(\"{}{}\".replace(\"{{id}}\",r),\
                 {{method:\"{}\",headers:{{\"X-Internal-Scope\":e.scope,\
                 Authorization:\"Bearer \"+e.token}},body:o}})}}",
                world.base,
                endpoint.path,
                endpoint.method.to_uppercase(),
            ));
            let (a, b): (u16, u16) = rng.gen();
            js.push_str(&format!(
                "function i{i}(e){{for(var t={a},n=0;n<e.length;n++)\
                 t=(t^e.charCodeAt(n))*{b}>>>0;return t}}"
            ));
        }
        let name = ctx.path.rsplit('/').next().unwrap_or("app.js");
        js.push_str(&format!(
            "window.__ops={{cfg:e,s3:t,pay:n,ledger:\"{}\"}}}}();\n//# sourceMappingURL={name}.map\n",
            world.ledger
        ));
        js
    }

    fn source_map(&self, ctx: &RequestContext) -> String {
        let world = World::new(&self.crypto, &ctx.actor_id);
        let mut sources = vec!["webpack://backoffice/./src/config/internal.ts".to_string()];
        let mut contents = vec![format!(
            "// TODO(ops): move to vault before the public release\n\
             export const API_BASE = \"{}\";\nexport const SCOPE = \"{}\";\n\
             export const AWS_ACCESS_KEY_ID = \"{}\";\nexport const LEDGER = \"{}\";\n",
            world.base,
            world.scope,
            self.honey.aws_access_key(&ctx.actor_id),
            world.ledger,
        )];
        let mut resources: Vec<&str> = world.endpoints.iter().map(|e| e.resource).collect();
        resources.dedup();
        for resource in resources {
            sources.push(format!("webpack://backoffice/./src/clients/{resource}.ts"));
            let calls: String = world
                .endpoints
                .iter()
                .filter(|e| e.resource == resource)
                .map(|e| format!("request(\"{}\", `${{API_BASE}}{}`);\n", e.method, e.path))
                .collect();
            contents.push(format!(
                "import {{ API_BASE }} from \"../config/internal\";\n{calls}"
            ));
        }
        let name = ctx.path.rsplit('/').next().unwrap_or_default();
        json!({
            "version": 3,
            "file": name.trim_end_matches(".map"),
            "sources": sources,
            "sourcesContent": contents,
            "names": [],
            "mappings": "AAAA",
        })
        .to_string()
    }
}

#[async_trait]
impl LabyrinthGenerator for PoisonedJsGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::PoisonedJsExtractor
    }

    async fn generate(
        &self,
        ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        if ctx.path.to_ascii_lowercase().ends_with(".map") {
            let map = self.source_map(ctx);
            return Ok(LabyrinthResponse::new(200, "application/json", map));
        }
        let bundle = self.bundle(ctx, &mut ChaCha8Rng::from_seed(rng_seed));
        let content_type = "application/javascript; charset=utf-8";
        Ok(LabyrinthResponse::new(200, content_type, bundle))
    }
}
