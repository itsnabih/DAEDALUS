use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::types::{ActorId, LabyrinthResponse, RequestContext};
use sha2::{Digest, Sha256};

/// Where the interstitial posts its solution.
pub const CLEARANCE_PATH: &str = "/_b/clear";
/// Neutral name: it must not tell visitors which product is in front of the site.
const CLEARANCE_COOKIE_NAME: &str = "_cv";
const CLEARANCE_TTL_SECS: u64 = 900; // 15 minutes
const CHALLENGE_TTL_SECS: u64 = 300;

/// SHA-256 solver built from `daedalus-pow-wasm`.
const SOLVER: &[u8] = include_bytes!("../assets/pow.wasm");

const PAGE: &str = r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta name="robots" content="noindex">
<title>One moment</title></head>
<body style="font-family:sans-serif;text-align:center;margin-top:20vh">
<p id="m">Checking your connection&hellip;</p>
<noscript><p>Please enable JavaScript to continue.</p></noscript>
<script>(async()=>{const c="%CHALLENGE%",k="_cvn",fail=()=>{
document.getElementById("m").textContent="Verification failed. Please enable cookies or try again in a few minutes."};
try{const tries=+(sessionStorage.getItem(k)||0);if(tries>2){sessionStorage.removeItem(k);return fail()}
const w=(await WebAssembly.instantiate(Uint8Array.from(atob("%WASM%"),x=>x.charCodeAt(0)))).instance.exports;
new Uint8Array(w.memory.buffer,w.buf(),c.length).set(new TextEncoder().encode(c));
let n=0,r;while((r=w.solve(c.length,n,50000,%BITS%))===-1){n+=50000;await new Promise(f=>setTimeout(f))}
const q=await fetch("%PATH%",{method:"POST",body:c+":"+(r>>>0).toString(16).padStart(8,"0")});
if(!q.ok)return fail();sessionStorage.setItem(k,tries+1);location.reload()}catch(e){fail()}})()</script>
</body></html>"#;

/// Dynamic-difficulty WebAssembly SHA-256 Proof-of-Work interstitial served
/// during `DefenseMode::SoftFriction` (`0.55 < S(t) <= 0.75`).
///
/// Stateless: challenge (`{expiry}.{bits}.{signature}`) and clearance cookie
/// (`{expiry}.{signature}`) are signed and bound to the actor.
pub struct WasmPowChallenge {
    crypto: Arc<CryptoContext>,
    solver: String,
}

impl WasmPowChallenge {
    pub fn new(crypto: Arc<CryptoContext>) -> Self {
        Self {
            crypto,
            solver: STANDARD.encode(SOLVER),
        }
    }

    fn challenge_payload(actor_id: &ActorId, expiry: u64, bits: u8) -> Vec<u8> {
        format!("pow:{}:{expiry}:{bits}", actor_id.canonical_key()).into_bytes()
    }

    fn clearance_payload(actor_id: &ActorId, expiry: u64) -> Vec<u8> {
        format!("clearance:{}:{expiry}", actor_id.canonical_key()).into_bytes()
    }

    fn issue_challenge(&self, actor_id: &ActorId, bits: u8, now_unix: u64) -> String {
        let expiry = now_unix + CHALLENGE_TTL_SECS;
        let signature = self
            .crypto
            .sign_token(&Self::challenge_payload(actor_id, expiry, bits));
        format!("{expiry}.{bits}.{signature}")
    }

    /// Build the HTML challenge interstitial for a given leading-zero bit difficulty.
    /// Only page loads can solve it, so scripts get a retryable error status instead.
    pub fn render_challenge(
        &self,
        ctx: &RequestContext,
        difficulty_bits: u8,
        now_unix: u64,
    ) -> LabyrinthResponse {
        let is_page = ctx
            .header("accept")
            .is_some_and(|accept| accept.contains("text/html"));
        let html = PAGE
            .replace(
                "%CHALLENGE%",
                &self.issue_challenge(&ctx.actor_id, difficulty_bits, now_unix),
            )
            .replace("%BITS%", &difficulty_bits.to_string())
            .replace("%PATH%", CLEARANCE_PATH)
            .replace("%WASM%", &self.solver);
        let status = if is_page { 200 } else { 503 };
        let mut resp = LabyrinthResponse::new(status, "text/html; charset=utf-8", html);
        if !is_page {
            resp.headers.push(("retry-after".into(), "60".into()));
        }
        resp
    }

    /// Check a submitted `{challenge}:{nonce}` and return the `Set-Cookie` value on success.
    pub fn redeem(
        &self,
        actor_id: &ActorId,
        solution: &str,
        now_unix: u64,
        secure: bool,
    ) -> Option<String> {
        let (challenge, nonce) = solution.split_once(':')?;
        let mut parts = challenge.splitn(3, '.');
        let expiry: u64 = parts.next()?.parse().ok()?;
        let bits: u8 = parts.next()?.parse().ok()?;
        let signature = parts.next()?;
        let genuine = self
            .crypto
            .verify_token(&Self::challenge_payload(actor_id, expiry, bits), signature);
        if !genuine || expiry < now_unix || nonce.len() != 8 {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(solution.as_bytes()).into();
        let (head, _) = digest.split_at(16);
        let head = u128::from_be_bytes(head.try_into().ok()?);
        if head.leading_zeros() < u32::from(bits) {
            return None;
        }

        // Counted from the challenge, so replaying a solution cannot extend the clearance.
        let until = expiry - CHALLENGE_TTL_SECS + CLEARANCE_TTL_SECS;
        let signature = self
            .crypto
            .sign_token(&Self::clearance_payload(actor_id, until));
        Some(format!(
            "{CLEARANCE_COOKIE_NAME}={until}.{signature}; Max-Age={}; Path=/; HttpOnly; \
             SameSite=Lax{}",
            until - now_unix,
            if secure { "; Secure" } else { "" }
        ))
    }

    /// Whether the request carries a valid clearance cookie issued to its actor.
    pub fn is_cleared(&self, ctx: &RequestContext, now_unix: u64) -> bool {
        ctx.headers
            .iter()
            .filter(|(name, _)| name == "cookie")
            .flat_map(|(_, value)| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| *name == CLEARANCE_COOKIE_NAME)
            .filter_map(|(_, value)| value.split_once('.'))
            .any(|(until, signature)| {
                until.parse::<u64>().is_ok_and(|until| {
                    until >= now_unix
                        && self
                            .crypto
                            .verify_token(&Self::clearance_payload(&ctx.actor_id, until), signature)
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use wasmi::{Engine, Instance, Linker, Module, Store};

    use super::*;
    use crate::test_util::request;

    /// The embedded module, driven exactly like the page drives it.
    struct Solver {
        store: Store<()>,
        instance: Instance,
    }

    impl Solver {
        fn new() -> Self {
            let engine = Engine::default();
            let module = Module::new(&engine, SOLVER).unwrap();
            let mut store = Store::new(&engine, ());
            let instance = Linker::new(&engine)
                .instantiate_and_start(&mut store, &module)
                .unwrap();
            Self { store, instance }
        }

        fn solve(&mut self, challenge: &str, bits: u32) -> String {
            let Self { store, instance } = self;
            let buf = instance.get_typed_func::<(), u32>(&*store, "buf").unwrap();
            let offset = buf.call(&mut *store, ()).unwrap() as usize;
            let memory = instance.get_memory(&*store, "memory").unwrap();
            memory
                .write(&mut *store, offset, challenge.as_bytes())
                .unwrap();
            let nonce = instance
                .get_typed_func::<(u32, u32, u32, u32), u32>(&*store, "solve")
                .unwrap()
                .call(&mut *store, (challenge.len() as u32, 0, 1 << 20, bits))
                .unwrap();
            assert_ne!(nonce, u32::MAX);
            format!("{challenge}:{nonce:08x}")
        }
    }

    fn pow() -> WasmPowChallenge {
        WasmPowChallenge::new(Arc::new(CryptoContext::new(vec![5; 32])))
    }

    #[test]
    fn embedded_solver_agrees_with_sha256_for_every_padding_length() {
        let mut solver = Solver::new();
        for len in 1..=130 {
            let solution = solver.solve(&"c".repeat(len), 6);
            assert!(Sha256::digest(solution.as_bytes())[0] < 4, "length {len}");
        }
    }

    #[test]
    fn solution_earns_a_cookie_bound_to_actor_and_time() {
        let (pow, now) = (pow(), 1_000_000);
        let mut ctx = request("/");
        let solution = Solver::new().solve(&pow.issue_challenge(&ctx.actor_id, 10, now), 10);
        let cookie = pow.redeem(&ctx.actor_id, &solution, now, true).unwrap();
        assert!(cookie.ends_with("Max-Age=900; Path=/; HttpOnly; SameSite=Lax; Secure"));
        let replayed = pow.redeem(&ctx.actor_id, &solution, now + 200, true);
        assert!(replayed.unwrap().contains("Max-Age=700;"));

        assert!(!pow.is_cleared(&ctx, now));
        let pair = cookie.split(';').next().unwrap();
        ctx.headers.push(("cookie".into(), format!("a=1; {pair}")));
        assert!(pow.is_cleared(&ctx, now + 900));
        assert!(!pow.is_cleared(&ctx, now + 901));
        ctx.actor_id.ip_prefix = "198.51.100.0/24".into();
        assert!(!pow.is_cleared(&ctx, now));
        assert!(pow.redeem(&ctx.actor_id, &solution, now, true).is_none());
    }

    #[test]
    fn rejects_unsolved_expired_and_forged_challenges() {
        let (pow, now) = (pow(), 1_000_000);
        let actor = request("/").actor_id;
        let challenge = pow.issue_challenge(&actor, 24, now);
        let redeem = |solution: &str, at| pow.redeem(&actor, solution, at, false);
        assert!(redeem(&format!("{challenge}:00000000"), now).is_none());
        let easier = challenge.replacen(".24.", ".0.", 1);
        assert!(redeem(&format!("{easier}:00000000"), now).is_none());
        let free = pow.issue_challenge(&actor, 0, now);
        assert!(redeem(&format!("{free}:00000000"), now).is_some());
        assert!(redeem(&format!("{free}:00000000"), now + 301).is_none());
        for junk in ["", ":", "1.2.3:4", "a.b.c:00000000"] {
            assert!(redeem(junk, now).is_none());
        }
    }
}
