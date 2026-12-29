use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::VerifiedBotsConfig;
use daedalus_core::traits::BotVerifier;
use daedalus_core::types::BotVerificationStatus;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use moka::future::Cache;
use serde::Deserialize;

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PTR_NAMES: usize = 4;

/// Crawler names with a snapshot of the address ranges their operators publish. Addresses
/// missing from an ageing snapshot are still verified through FCrDNS.
const CRAWLERS: &[(&str, &str)] = &[
    ("Googlebot", include_str!("crawler_ranges/googlebot.json")),
    ("Bingbot", include_str!("crawler_ranges/bingbot.json")),
    ("Applebot", include_str!("crawler_ranges/applebot.json")),
];

#[derive(Deserialize)]
struct RangeFile {
    prefixes: Vec<RangeEntry>,
}

#[derive(Deserialize)]
struct RangeEntry {
    #[serde(alias = "ipv4Prefix", alias = "ipv6Prefix")]
    prefix: String,
}

/// DNS queries needed for FCrDNS. An empty list means the name does not exist; an error
/// means the answer is unknown.
#[async_trait]
pub trait ReverseDns: Send + Sync {
    async fn names(&self, ip: IpAddr) -> Result<Vec<String>, NetError>;
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, NetError>;
}

fn empty_if_missing<T>(result: Result<Vec<T>, NetError>) -> Result<Vec<T>, NetError> {
    match result {
        Err(NetError::Dns(DnsError::NoRecordsFound(answer)))
            if matches!(
                answer.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ) =>
        {
            Ok(Vec::new())
        }
        other => other,
    }
}

#[async_trait]
impl ReverseDns for TokioResolver {
    async fn names(&self, ip: IpAddr) -> Result<Vec<String>, NetError> {
        let found = self.reverse_lookup(ip).await;
        empty_if_missing(found.map(|lookup| {
            let names = lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::PTR(name) => Some(name.0.to_utf8()),
                    _ => None,
                });
            names.collect()
        }))
    }

    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, NetError> {
        let found = self.lookup_ip(name).await;
        empty_if_missing(found.map(|l| l.iter().collect()))
    }
}

fn system_resolver() -> Result<TokioResolver, NetError> {
    let mut builder = TokioResolver::builder_tokio()?;
    // A crawler using IPv6 must be found even if its name also has IPv4 addresses.
    builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    builder.build()
}

/// Verified Crawler Fast-Pass (Plane 2):
/// Combines the operators' published CIDR ranges with async FCrDNS
/// (`PTR -> A/AAAA`) cached for 24 hours in `moka`.
pub struct VerifiedBotChecker {
    allowed_suffixes: Vec<String>,
    ranges: IpNetworkTable<&'static str>,
    dns: Option<Arc<dyn ReverseDns>>,
    cache: Cache<(IpAddr, &'static str), BotVerificationStatus>,
}

impl VerifiedBotChecker {
    pub fn new(config: &VerifiedBotsConfig) -> Self {
        let dns = config.enable_fcrdns.then(|| {
            system_resolver()
                .inspect_err(
                    |err| tracing::warn!(error = %err, "no system DNS resolver; FCrDNS disabled"),
                )
                .ok()
                .map(|resolver| Arc::new(resolver) as Arc<dyn ReverseDns>)
        });
        Self::with_dns(config, dns.flatten())
    }

    pub fn with_dns(config: &VerifiedBotsConfig, dns: Option<Arc<dyn ReverseDns>>) -> Self {
        let mut ranges = IpNetworkTable::new();
        for (name, json) in CRAWLERS {
            let file: RangeFile =
                serde_json::from_str(json).expect("embedded crawler ranges are valid JSON");
            for entry in file.prefixes {
                let network: IpNetwork = entry
                    .prefix
                    .parse()
                    .expect("embedded crawler ranges are valid CIDRs");
                ranges.insert(network, *name);
            }
        }
        Self {
            allowed_suffixes: config
                .allowed_suffixes
                .iter()
                .map(|s| format!(".{}", s.trim_start_matches('.').to_ascii_lowercase()))
                .collect(),
            ranges,
            dns,
            cache: Cache::builder()
                .max_capacity(50_000)
                .time_to_live(Duration::from_secs(config.cache_ttl_secs))
                .build(),
        }
    }

    fn claimed_bot(user_agent: Option<&str>) -> Option<&'static str> {
        // Case-insensitive: Bing's real User-Agent says `bingbot`.
        let ua = user_agent?.to_ascii_lowercase();
        CRAWLERS
            .iter()
            .map(|(name, _)| *name)
            .find(|name| ua.contains(&name.to_ascii_lowercase()))
    }

    pub fn is_allowed_suffix(&self, hostname: &str) -> bool {
        let lower = hostname.trim_end_matches('.').to_ascii_lowercase();
        self.allowed_suffixes.iter().any(|s| lower.ends_with(s))
    }

    /// Forward-confirmed reverse DNS: a name under an allowed suffix resolving back to `ip`.
    async fn fcrdns(&self, dns: &dyn ReverseDns, ip: IpAddr) -> Result<bool, NetError> {
        for name in dns.names(ip).await?.into_iter().take(MAX_PTR_NAMES) {
            if self.is_allowed_suffix(&name) && dns.addresses(&name).await?.contains(&ip) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[async_trait]
impl BotVerifier for VerifiedBotChecker {
    async fn verify(&self, ip: IpAddr, user_agent: Option<&str>) -> BotVerificationStatus {
        let Some(bot) = Self::claimed_bot(user_agent) else {
            return BotVerificationStatus::NotBot;
        };
        if self
            .ranges
            .longest_match(ip)
            .is_some_and(|(_, name)| *name == bot)
        {
            return BotVerificationStatus::VerifiedOfficial(bot.to_string());
        }
        let Some(dns) = &self.dns else {
            return BotVerificationStatus::Unchecked;
        };

        // Only definite answers are cached: a DNS outage must not brand a crawler as fake.
        let lookup = async {
            match tokio::time::timeout(DNS_TIMEOUT, self.fcrdns(dns.as_ref(), ip)).await {
                Ok(Ok(true)) => Ok(BotVerificationStatus::VerifiedOfficial(bot.to_string())),
                Ok(Ok(false)) => Ok(BotVerificationStatus::Spoofed(bot.to_string())),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err("timed out".to_string()),
            }
        };
        match self.cache.try_get_with((ip, bot), lookup).await {
            Ok(status) => status,
            Err(err) => {
                tracing::warn!(%ip, bot, error = %err, "crawler verification inconclusive");
                BotVerificationStatus::Unchecked
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BING: &str = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";

    /// `(PTR name, addresses that name resolves to)`; `None` simulates an outage.
    struct FakeDns(Option<(&'static str, Vec<IpAddr>)>);

    #[async_trait]
    impl ReverseDns for FakeDns {
        async fn names(&self, _ip: IpAddr) -> Result<Vec<String>, NetError> {
            match &self.0 {
                Some((name, _)) => Ok(vec![name.to_string()]),
                None => Err(NetError::Timeout),
            }
        }

        async fn addresses(&self, _name: &str) -> Result<Vec<IpAddr>, NetError> {
            Ok(self.0.as_ref().map(|r| r.1.clone()).unwrap_or_default())
        }
    }

    async fn check(ip: &str, dns: Option<(&'static str, Vec<IpAddr>)>) -> BotVerificationStatus {
        let config = VerifiedBotsConfig::default();
        let checker = VerifiedBotChecker::with_dns(&config, Some(Arc::new(FakeDns(dns))));
        checker.verify(ip.parse().unwrap(), Some(BING)).await
    }

    #[tokio::test]
    async fn verifies_by_range_then_fcrdns() {
        let verified = BotVerificationStatus::VerifiedOfficial("Bingbot".into());
        let spoofed = BotVerificationStatus::Spoofed("Bingbot".into());
        let ip = "192.0.2.9";
        let own: Vec<IpAddr> = vec![ip.parse().unwrap()];

        assert_eq!(check("157.55.39.1", None).await, verified);
        let real = Some(("msnbot.search.msn.com.", own.clone()));
        assert_eq!(check(ip, real).await, verified);
        let forged_ptr = Some(("msnbot.search.msn.com.", vec![]));
        assert_eq!(check(ip, forged_ptr).await, spoofed);
        let lookalike = Some(("evilsearch.msn.com.", own));
        assert_eq!(check(ip, lookalike).await, spoofed);
        assert_eq!(check(ip, None).await, BotVerificationStatus::Unchecked);
    }

    #[test]
    fn claimed_bot_ignores_case() {
        assert_eq!(VerifiedBotChecker::claimed_bot(Some(BING)), Some("Bingbot"));
        assert_eq!(VerifiedBotChecker::claimed_bot(Some("curl/8")), None);
    }

    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn system_dns_confirms_a_real_crawler() {
        let dns = system_resolver().unwrap();
        let ip = "66.249.66.1".parse().unwrap();
        let names = dns.names(ip).await.unwrap();
        assert!(names[0].contains("googlebot.com"), "{names:?}");
        assert!(dns.addresses(&names[0]).await.unwrap().contains(&ip));
        let missing = dns.addresses("does-not-exist.googlebot.com").await;
        assert!(missing.unwrap().is_empty());
    }
}
