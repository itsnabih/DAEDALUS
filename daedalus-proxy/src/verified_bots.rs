use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::VerifiedBotsConfig;
use daedalus_core::traits::BotVerifier;
use daedalus_core::types::BotVerificationStatus;
use ip_network_table::IpNetworkTable;
use moka::future::Cache;

const CLAIMED_BOT_TOKENS: &[&str] = &["Googlebot", "Bingbot", "Applebot"];

/// Verified Crawler Fast-Pass (Plane 2):
/// Combines an official crawler CIDR table (`ip_network_table`) with async
/// FCrDNS (`PTR -> A/AAAA`) cached for 24 hours in `moka`.
pub struct VerifiedBotChecker {
    enable_fcrdns: bool,
    allowed_suffixes: Vec<String>,
    _cidr_table: IpNetworkTable<String>,
    cache: Cache<IpAddr, BotVerificationStatus>,
}

impl VerifiedBotChecker {
    pub fn new(config: &VerifiedBotsConfig) -> Self {
        let cache = Cache::builder()
            .max_capacity(50_000)
            .time_to_live(Duration::from_secs(config.cache_ttl_secs))
            .build();

        // TODO (Phase 2): Load official Googlebot/Bingbot/Applebot IP prefixes
        // into `_cidr_table` (via embedded JSON snapshot or periodic refresh).
        Self {
            enable_fcrdns: config.enable_fcrdns,
            allowed_suffixes: config.allowed_suffixes.clone(),
            _cidr_table: IpNetworkTable::new(),
            cache,
        }
    }

    fn claimed_bot(user_agent: Option<&str>) -> Option<&'static str> {
        // Case-insensitive: Bing's real User-Agent says `bingbot`.
        let ua = user_agent?.to_ascii_lowercase();
        CLAIMED_BOT_TOKENS
            .iter()
            .copied()
            .find(|tok| ua.contains(&tok.to_ascii_lowercase()))
    }

    pub fn is_allowed_suffix(&self, hostname: &str) -> bool {
        let lower = hostname.trim_end_matches('.').to_ascii_lowercase();
        self.allowed_suffixes
            .iter()
            .any(|suffix| lower.ends_with(&suffix.to_ascii_lowercase()))
    }
}

#[async_trait]
impl BotVerifier for VerifiedBotChecker {
    async fn verify(&self, ip: IpAddr, user_agent: Option<&str>) -> BotVerificationStatus {
        let Some(bot_name) = Self::claimed_bot(user_agent) else {
            return BotVerificationStatus::NotBot;
        };

        if let Some(cached) = self.cache.get(&ip).await {
            return cached;
        }

        if !self.enable_fcrdns {
            return BotVerificationStatus::Unchecked;
        }

        // TODO (Phase 2):
        // 1. Check `_cidr_table.longest_match(ip)`.
        // 2. Run async FCrDNS via `hickory_resolver::TokioAsyncResolver`:
        //    PTR(ip) -> verify `is_allowed_suffix` -> forward A/AAAA == ip.
        // 3. Return `VerifiedOfficial` on success, `Spoofed` on mismatch, and cache result.
        let status = BotVerificationStatus::Unchecked;
        tracing::debug!(%ip, bot_name, "FCrDNS verification pending Phase 2 implementation");
        self.cache.insert(ip, status.clone()).await;
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claimed_bot_ignores_case() {
        let ua = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
        assert_eq!(VerifiedBotChecker::claimed_bot(Some(ua)), Some("Bingbot"));
        assert_eq!(VerifiedBotChecker::claimed_bot(Some("curl/8")), None);
    }
}
