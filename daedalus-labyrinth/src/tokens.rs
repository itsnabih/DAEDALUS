//! Honey-tokens shaped like real credentials and attributable to one actor.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::types::ActorId;
use serde_json::json;

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Characters derived from `(actor, kind)`: recomputable, but not reversible to the actor.
fn derived(
    crypto: &CryptoContext,
    actor: &ActorId,
    kind: &str,
    alphabet: &[u8],
    len: usize,
) -> String {
    let seed = |block: usize| crypto.derive_seed(actor, &format!("honey-token:{kind}:{block}"));
    (0..len.div_ceil(32))
        .flat_map(seed)
        .take(len)
        .map(|b| char::from(alphabet[usize::from(b) % alphabet.len()]))
        .collect()
}

pub fn aws_access_key(crypto: &CryptoContext, actor: &ActorId) -> String {
    format!("AKIA{}", derived(crypto, actor, "aws-id", BASE32, 16))
}

pub fn aws_secret_key(crypto: &CryptoContext, actor: &ActorId) -> String {
    derived(crypto, actor, "aws-secret", BASE62, 40)
}

pub fn stripe_key(crypto: &CryptoContext, actor: &ActorId) -> String {
    format!("sk_live_{}", derived(crypto, actor, "stripe", BASE62, 24))
}

/// JWT whose `jti` is a signed canary, so Plane 5 can read the actor straight from it.
pub fn jwt(crypto: &CryptoContext, actor: &ActorId, issuer: &str, scope: &str) -> String {
    let encode = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let head = encode(json!({"alg": "HS256", "typ": "JWT"}));
    let claims = encode(json!({
        "iss": issuer,
        "sub": "svc-reconciler",
        "scope": scope,
        "jti": crypto.encode_canary(&actor.canonical_key(), "jwt"),
    }));
    let signature = URL_SAFE_NO_PAD.encode(crypto.derive_seed(actor, "honey-token:jwt"));
    format!("{head}.{claims}.{signature}")
}
