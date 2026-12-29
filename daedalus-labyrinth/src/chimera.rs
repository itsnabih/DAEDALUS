use std::sync::Arc;

use async_trait::async_trait;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::Result;
use daedalus_core::honey::HoneyForge;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{ActorId, LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::seq::SliceRandom;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde_json::json;

struct Stack {
    headers: &'static [(&'static str, &'static str)],
    /// Name of a session cookie the stack sets.
    cookie: Option<&'static str>,
    /// Markup that technology fingerprints look for.
    markup: &'static str,
}

const SERVERS: &[&str] = &[
    "Apache-Coyote/1.1",
    "Apache/2.4.49 (Unix)",
    "nginx/1.16.1",
    "Microsoft-IIS/8.5",
    "WebLogic Server 12.2.1.3",
];

const STACKS: &[Stack] = &[
    Stack {
        headers: &[("x-powered-by", "PHP/7.4.33")],
        cookie: Some("PHPSESSID"),
        markup: "<meta name=\"generator\" content=\"WordPress 5.7.1\">\
            <link rel=\"stylesheet\" href=\"/wp-content/themes/twentytwenty/style.css\">",
    },
    Stack {
        headers: &[("x-application-context", "application:prod:8080")],
        cookie: Some("JSESSIONID"),
        markup: "<!-- Struts 2.3.31 --><form action=\"/index.action\"></form>",
    },
    Stack {
        headers: &[("x-nextjs-cache", "MISS")],
        cookie: None,
        markup: "<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"page\":\"/\"}</script>",
    },
    Stack {
        headers: &[
            ("x-aspnet-version", "4.0.30319"),
            ("x-aspnetmvc-version", "5.2"),
        ],
        cookie: Some("ASP.NET_SessionId"),
        markup: "<input type=\"hidden\" name=\"__VIEWSTATE\" value=\"/wEPDwUKLTI2\">",
    },
    Stack {
        headers: &[("x-jenkins", "2.319"), ("x-hudson", "1.395")],
        cookie: None,
        markup: "<link rel=\"icon\" href=\"/static/jenkins/favicon.ico\">",
    },
    Stack {
        headers: &[("x-drupal-cache", "HIT")],
        cookie: None,
        markup: "<meta name=\"generator\" content=\"Drupal 8 (https://www.drupal.org)\">",
    },
];

/// Tech-Stack Chimera injector emitting conflicting framework headers, cookies,
/// and CVE bait signatures to exhaust scanners such as `nuclei`.
pub struct TechStackChimeraGenerator {
    crypto: Arc<CryptoContext>,
    honey: Arc<HoneyForge>,
}

impl TechStackChimeraGenerator {
    pub fn new(honey: Arc<HoneyForge>) -> Self {
        Self {
            crypto: Arc::clone(honey.crypto()),
            honey,
        }
    }

    /// Files and consoles that only scanners ask for.
    pub fn is_bait_path(path: &str) -> bool {
        let path = path.to_ascii_lowercase();
        path.ends_with("/.env")
            || ["/.git/", "/.aws/", "/actuator", "/wp-", "/phpinfo"]
                .iter()
                .any(|bait| path.contains(bait))
    }

    /// Content type and body of a leaked-looking file, if `path` names one.
    fn bait(&self, path: &str, actor: &ActorId) -> Option<(&'static str, String)> {
        let path = path.to_ascii_lowercase();
        let aws = || {
            let id = self.honey.aws_access_key(actor);
            (id, self.honey.aws_secret_key(actor))
        };
        Some(if path.ends_with("/.env") {
            let (id, secret) = aws();
            let mut body = format!(
                "APP_ENV=production\nAPP_DEBUG=true\nDB_HOST=10.20.4.17\nDB_USERNAME=app\n\
                 AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}\nSTRIPE_SECRET={}\n",
                self.honey.stripe_key(actor)
            );
            if let Some(url) = self.honey.webhook_url(actor) {
                body.push_str(&format!("AUDIT_WEBHOOK_URL={url}\n"));
            }
            if let Some(host) = self.honey.dns_host(actor) {
                body.push_str(&format!("REDIS_HOST={host}\n"));
            }
            ("text/plain", body)
        } else if path.contains("/.aws/") {
            let (id, secret) = aws();
            let body =
                format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n");
            ("text/plain", body)
        } else if path.ends_with("/.git/head") {
            ("text/plain", "ref: refs/heads/release\n".to_string())
        } else if path.ends_with("/.git/config") {
            let body = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
                [remote \"origin\"]\n\turl = https://git.svc.internal/platform/backoffice.git\n";
            ("text/plain", body.to_string())
        } else if path.contains("/actuator") {
            let (id, _) = aws();
            let body = json!({
                "_links": {
                    "self": {"href": "/actuator"},
                    "env": {"href": "/actuator/env"},
                    "heapdump": {"href": "/actuator/heapdump"},
                },
                "activeProfiles": ["prod"],
                "propertySources": [{"name": "systemEnvironment", "properties": {
                    "AWS_ACCESS_KEY_ID": {"value": id},
                    "SPRING_CLOUD_FUNCTION_VERSION": {"value": "3.2.2"},
                }}],
            });
            ("application/json", body.to_string())
        } else {
            return None;
        })
    }
}

#[async_trait]
impl LabyrinthGenerator for TechStackChimeraGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::TechStackChimera
    }

    async fn generate(
        &self,
        ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let mut rng = ChaCha8Rng::from_seed(rng_seed);
        let count = rng.gen_range(3..=4);
        let stacks: Vec<&Stack> = STACKS.choose_multiple(&mut rng, count).collect();

        let (content_type, body) = self.bait(&ctx.path, &ctx.actor_id).unwrap_or_else(|| {
            let markup: String = stacks.iter().map(|s| s.markup).collect();
            let body = format!(
                "<!DOCTYPE html><html><head><title>Sign in</title>{markup}</head><body>\
                 <h1>Service Status: Operational</h1><form method=\"post\" action=\"/portal/{}\">\
                 <input name=\"username\"><input name=\"password\" type=\"password\"></form>\
                 </body></html>",
                self.crypto.issue_slug(rng.gen())
            );
            ("text/html; charset=utf-8", body)
        });

        let mut resp = LabyrinthResponse::new(200, content_type, body);
        let mut add = |name: &str, value: String| resp.headers.push((name.to_string(), value));
        add("server", SERVERS[rng.gen_range(0..SERVERS.len())].into());
        for stack in stacks {
            for (name, value) in stack.headers {
                add(name, value.to_string());
            }
            if let Some(cookie) = stack.cookie {
                let id: u128 = rng.gen();
                add(
                    "set-cookie",
                    format!("{cookie}={id:032x}; Path=/; HttpOnly"),
                );
            }
        }
        Ok(resp)
    }
}
