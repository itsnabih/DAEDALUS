//! The fictional internal API shown to one actor. Every generator derives it from the same
//! seed, so OpenAPI documents, JavaScript bundles and error hints agree with each other.

use daedalus_core::crypto::CryptoContext;
use daedalus_core::types::ActorId;
use rand::seq::SliceRandom;
use rand::Rng;

const RESOURCES: &[&str] = &[
    "ledgers",
    "settlements",
    "payouts",
    "invoices",
    "tenants",
    "operators",
    "entitlements",
    "audit-exports",
    "service-accounts",
    "webhooks",
    "reconciliations",
    "feature-flags",
    "archives",
    "vault-leases",
];
const OPERATIONS: &[(&str, &str)] = &[
    ("get", ""),
    ("post", ""),
    ("get", "/{id}"),
    ("patch", "/{id}"),
    ("post", "/{id}/replay"),
    ("get", "/{id}/history"),
];
const SCOPES: &[&str] = &[
    "ledger.read",
    "settlement.audit",
    "ops.replay",
    "tenant.export",
];
const SERVICES: &[&str] = &["treasury", "backoffice", "reconciler", "platform-ops"];

pub struct Endpoint {
    pub method: &'static str,
    /// Path below [`World::base`].
    pub path: String,
    pub resource: &'static str,
}

pub struct World {
    pub base: String,
    pub scope: &'static str,
    pub issuer: String,
    /// Entry point of the bottomless ledger the breadcrumbs lead to.
    pub ledger: String,
    pub endpoints: Vec<Endpoint>,
}

impl World {
    pub fn new(crypto: &CryptoContext, actor: &ActorId) -> Self {
        let mut rng = crypto.deterministic_rng(actor, "world");
        let mut endpoints: Vec<Endpoint> = RESOURCES
            .iter()
            .flat_map(|resource| {
                OPERATIONS.iter().map(move |(method, suffix)| Endpoint {
                    method,
                    path: format!("/{resource}{suffix}"),
                    resource,
                })
            })
            .collect();
        endpoints.shuffle(&mut rng);
        endpoints.truncate(rng.gen_range(30..=50));
        endpoints.sort_by(|a, b| a.path.cmp(&b.path));

        let service = SERVICES[rng.gen_range(0..SERVICES.len())];
        Self {
            base: format!("/api/internal/{}", crypto.issue_slug(rng.gen())),
            scope: SCOPES[rng.gen_range(0..SCOPES.len())],
            issuer: format!("https://{service}.svc.internal"),
            ledger: format!("/api/v3/shadow-ledger/{}", crypto.issue_slug(rng.gen())),
            endpoints,
        }
    }
}
