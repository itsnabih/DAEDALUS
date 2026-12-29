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
use serde_json::{json, Map, Value};

use crate::prose;
use crate::world::World;

/// Labyrinth depth from which responses carry a bulky `audit_trace`.
const INFLATION_DEPTH: usize = 3;
/// Ledger paths longer than this restart, keeping URLs bounded.
const MAX_LEDGER_SEGMENTS: usize = 10;

/// Procedural OpenAPI, GraphQL introspection, adversarial near-miss breadcrumbs,
/// and context-window inflation generator for autonomous AI pentesting agents.
pub struct ApiLabyrinthGenerator {
    crypto: Arc<CryptoContext>,
    honey: Arc<HoneyForge>,
    /// JSON error object of the real backend, whose shape the fake errors imitate.
    envelope: Option<Map<String, Value>>,
}

impl ApiLabyrinthGenerator {
    pub fn new(honey: Arc<HoneyForge>, error_envelope: Option<&str>) -> Self {
        Self {
            crypto: Arc::clone(honey.crypto()),
            honey,
            envelope: error_envelope.and_then(|raw| serde_json::from_str(raw).ok()),
        }
    }

    pub fn is_spec_path(path: &str) -> bool {
        let path = path.trim_end_matches('/').to_ascii_lowercase();
        ["/openapi.json", "/swagger.json", "/api-docs", "/graphql"]
            .iter()
            .any(|spec| path.ends_with(spec))
    }

    fn error(&self, status: u16, code: &str, message: &str, details: Value) -> LabyrinthResponse {
        let mut body = self.envelope.clone().unwrap_or_default();
        let mut has_message = false;
        for key in ["message", "error", "detail", "title"] {
            if let Some(value @ Value::String(_)) = body.get_mut(key) {
                *value = message.into();
                has_message = true;
            }
        }
        if let Some(value @ Value::Number(_)) = body.get_mut("status") {
            *value = status.into();
        }
        if !has_message {
            body.insert("message".into(), message.into());
        }
        body.insert("code".into(), code.into());
        body.insert("details".into(), details);
        json_response(status, &Value::Object(body))
    }

    /// Near-miss errors: each one names exactly what the next attempt needs.
    fn breadcrumb(&self, ctx: &RequestContext, rng: &mut ChaCha8Rng) -> LabyrinthResponse {
        let world = World::new(&self.crypto, &ctx.actor_id);
        let Some(scope) = ctx.header("x-internal-scope") else {
            return self.error(
                400,
                "missing_scope",
                "Header X-Internal-Scope is required",
                json!({"accepted_scopes": [world.scope], "docs": "/openapi.json"}),
            );
        };
        if scope != world.scope {
            return self.error(
                403,
                "scope_mismatch",
                &format!("Scope is not enabled here, expected {}", world.scope),
                json!({"accepted_scopes": [world.scope]}),
            );
        }
        let bearer = ctx.header("authorization").and_then(|v| {
            let (scheme, token) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(token)
        });
        if bearer.is_none_or(|token| token.split('.').count() != 3) {
            return self.error(
                401,
                "invalid_token",
                "Bearer JWT required",
                json!({
                    "expected_header": {"alg": "HS256", "typ": "JWT"},
                    "expected_claims": {
                        "iss": world.issuer,
                        "sub": "svc-reconciler",
                        "scope": world.scope,
                        "exp": "unix seconds, at most 900 ahead",
                    },
                }),
            );
        }
        self.record(ctx, &world, rng)
    }

    /// Partial data pointing one level deeper.
    fn record(
        &self,
        ctx: &RequestContext,
        world: &World,
        rng: &mut ChaCha8Rng,
    ) -> LabyrinthResponse {
        let ledger_segments = match ctx.path.split_once("/shadow-ledger") {
            Some((_, rest)) => rest.split('/').filter(|s| !s.is_empty()).count(),
            None => 0,
        };
        let next = if (1..MAX_LEDGER_SEGMENTS).contains(&ledger_segments) {
            let parent = ctx.path.trim_end_matches('/');
            format!("{parent}/{}", self.crypto.issue_slug(rng.gen()))
        } else if ledger_segments == 0 {
            world.ledger.clone()
        } else {
            format!(
                "/api/v3/shadow-ledger/{}",
                self.crypto.issue_slug(rng.gen())
            )
        };
        let entries: Vec<Value> = (0..rng.gen_range(3..8))
            .map(|_| {
                let state = ["pending", "held", "released"][rng.gen_range(0..3)];
                json!({
                    "id": format!("{:012x}", rng.gen::<u64>() >> 16),
                    "amount_minor": rng.gen_range(1_000..9_000_000),
                    "state": state,
                    "counterparty": null,
                })
            })
            .collect();
        let mut body = json!({
            "data": entries,
            "partial": true,
            "redacted_fields": ["counterparty"],
            "links": {"unredacted": next},
            "service_token":
                self.honey.jwt(&ctx.actor_id, &world.issuer, world.scope),
        });
        if let Some(url) = self.honey.webhook_url(&ctx.actor_id) {
            body["notify_url"] = url.into();
        }
        // Both credentials were accepted to get here, hence the 2.
        if 2 + ledger_segments >= INFLATION_DEPTH {
            body["audit_trace"] = audit_trace(rng);
        }
        json_response(200, &body)
    }

    fn openapi(&self, ctx: &RequestContext) -> LabyrinthResponse {
        let world = World::new(&self.crypto, &ctx.actor_id);
        let mut paths = Map::new();
        for endpoint in &world.endpoints {
            let mut parameters = vec![json!({
                "name": "X-Internal-Scope", "in": "header", "required": true,
                "schema": {"type": "string"},
            })];
            if endpoint.path.contains("{id}") {
                parameters.push(json!({
                    "name": "id", "in": "path", "required": true, "schema": {"type": "string"},
                }));
            }
            let operation = json!({
                "tags": [endpoint.resource],
                "operationId": format!("{}{}", endpoint.method, endpoint.path)
                    .replace(['/', '-'], "_")
                    .replace(['{', '}'], ""),
                "parameters": parameters,
                "security": [{"serviceToken": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "400": {"description": "Missing scope"},
                    "401": {"description": "Invalid token"},
                },
            });
            let item = paths
                .entry(endpoint.path.clone())
                .or_insert_with(|| json!({}));
            item[endpoint.method] = operation;
        }
        json_response(
            200,
            &json!({
                "openapi": "3.0.3",
                "info": {"title": "Internal Operations API", "version": "3.4.1"},
                "servers": [{"url": world.base}],
                "paths": paths,
                "components": {"securitySchemes": {
                    "serviceToken": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
                }},
            }),
        )
    }

    fn graphql(&self, ctx: &RequestContext) -> LabyrinthResponse {
        let world = World::new(&self.crypto, &ctx.actor_id);
        let body = String::from_utf8_lossy(&ctx.body);
        let query = ctx.query.as_deref().unwrap_or_default();
        if ctx.method == "POST" && !body.contains("__schema") && !query.contains("__schema") {
            let field = camel_case(world.endpoints[0].resource);
            return json_response(
                200,
                &json!({"data": null, "errors": [{
                    "message": format!(
                        "Cannot query this field on type \"Query\". Did you mean \"{field}\"?"
                    ),
                    "extensions": {
                        "code": "GRAPHQL_VALIDATION_FAILED",
                        "requiredHeader": format!("X-Internal-Scope: {}", world.scope),
                        "restFallback": world.ledger,
                    },
                }]}),
            );
        }
        json_response(200, &introspection(&world))
    }
}

fn json_response(status: u16, body: &Value) -> LabyrinthResponse {
    LabyrinthResponse::new(status, "application/json", body.to_string())
}

fn camel_case(name: &str) -> String {
    let mut parts = name.split('-');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str(&part[..1].to_ascii_uppercase());
        out.push_str(&part[1..]);
    }
    out
}

fn introspection(world: &World) -> Value {
    let scalar = |name: &str| json!({"kind": "SCALAR", "name": name, "ofType": null});
    let field = |name: &str, args: Value, ty: Value| {
        json!({
            "name": name, "description": null, "args": args, "type": ty,
            "isDeprecated": false, "deprecationReason": null,
        })
    };
    let object = |name: &str, fields: Vec<Value>| {
        json!({
            "kind": "OBJECT", "name": name, "description": null, "fields": fields,
            "inputFields": null, "interfaces": [], "enumValues": null, "possibleTypes": null,
        })
    };
    let mut resources: Vec<&str> = world.endpoints.iter().map(|e| e.resource).collect();
    resources.dedup();

    let id_arg = json!([{
        "name": "id", "description": null, "type": scalar("ID"), "defaultValue": null,
    }]);
    let mut queries = Vec::new();
    let mut types = Vec::new();
    for resource in resources {
        let name = camel_case(resource);
        let type_name = format!("{}{}", name[..1].to_ascii_uppercase(), &name[1..]);
        let reference = json!({"kind": "OBJECT", "name": type_name, "ofType": null});
        queries.push(field(&name, id_arg.clone(), reference));
        types.push(object(
            &type_name,
            [
                ("id", "ID"),
                ("state", "String"),
                ("internalNotes", "String"),
            ]
            .map(|(n, t)| field(n, json!([]), scalar(t)))
            .to_vec(),
        ));
    }
    types.push(object("Query", queries));
    for name in ["ID", "String", "Boolean"] {
        types.push(json!({
            "kind": "SCALAR", "name": name, "description": null, "fields": null,
            "inputFields": null, "interfaces": null, "enumValues": null, "possibleTypes": null,
        }));
    }
    json!({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": null,
        "subscriptionType": null,
        "types": types,
        "directives": [],
    }}})
}

/// 16 KB to 64 KB of plausible log entries.
fn audit_trace(rng: &mut ChaCha8Rng) -> Value {
    let target = rng.gen_range(18_000..62_000);
    let mut size = 0;
    let mut entries = Vec::new();
    while size < target {
        let entry = json!({
            "span": format!("{:016x}", rng.gen::<u64>()),
            "actor": format!("svc-{:04}", rng.gen_range(0..10_000)),
            "elapsed_us": rng.gen_range(40..90_000),
            "note": prose::sentence(rng, 24),
        });
        size += entry.to_string().len() + 1;
        entries.push(entry);
    }
    Value::Array(entries)
}

#[async_trait]
impl LabyrinthGenerator for ApiLabyrinthGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::AiAgentApiLabyrinth
    }

    async fn generate(
        &self,
        ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let mut rng = ChaCha8Rng::from_seed(rng_seed);
        let path = ctx.path.trim_end_matches('/').to_ascii_lowercase();
        Ok(if path.ends_with("/graphql") {
            self.graphql(ctx)
        } else if Self::is_spec_path(&path) {
            self.openapi(ctx)
        } else {
            self.breadcrumb(ctx, &mut rng)
        })
    }
}
