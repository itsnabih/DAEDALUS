//! Traffic that is forwarded without being judged, such as webhooks and uptime monitors.

use std::net::IpAddr;

use daedalus_core::config::ExemptionsConfig;
use daedalus_core::error::{DaedalusError, Result};
use ip_network::IpNetwork;

/// A set of CIDR ranges.
#[derive(Debug, Default)]
pub struct AddressRanges(Vec<IpNetwork>);

impl AddressRanges {
    /// Parse CIDR ranges or single addresses; `key` names the setting in errors.
    pub fn parse(key: &str, entries: &[String]) -> Result<Self> {
        let parse = |entry: &String| {
            let single = entry.parse::<IpAddr>().map(IpNetwork::from);
            single
                .or_else(|_| entry.parse::<IpNetwork>())
                .map_err(|err| {
                    DaedalusError::Config(format!("invalid {key} entry `{entry}`: {err}"))
                })
        };
        entries.iter().map(parse).collect::<Result<_>>().map(Self)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|network| network.contains(ip))
    }
}

#[derive(Debug, Default)]
pub struct Exemptions {
    addresses: AddressRanges,
    /// Without trailing slash.
    paths: Vec<String>,
}

impl Exemptions {
    pub fn new(config: &ExemptionsConfig) -> Result<Self> {
        let paths = config.paths.iter().map(|path| {
            let trimmed = path.trim_end_matches('/');
            if trimmed.starts_with('/') && is_plain(trimmed) {
                return Ok(trimmed.to_string());
            }
            Err(DaedalusError::Config(format!(
                "invalid exemptions.paths entry `{path}`: expected a plain path below `/`"
            )))
        });
        Ok(Self {
            addresses: AddressRanges::parse("exemptions.ips", &config.ips)?,
            paths: paths.collect::<Result<_>>()?,
        })
    }

    /// Whether a request is exempt by its source or by its path and everything below it.
    pub fn cover(&self, client_ip: IpAddr, path: &str) -> bool {
        let is_below = |prefix: &String| {
            let rest = path.strip_prefix(prefix.as_str());
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        self.addresses.contains(client_ip) || is_plain(path) && self.paths.iter().any(is_below)
    }
}

/// Whether the backend cannot read this as another path: `/hook/../admin` and its encoded
/// forms must not borrow the exemption of `/hook`.
fn is_plain(path: &str) -> bool {
    !["..", "//", "/./", "%", "\\", ";"]
        .iter()
        .any(|part| path.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exemptions(ips: &[&str], paths: &[&str]) -> Result<Exemptions> {
        let owned = |list: &[&str]| list.iter().map(ToString::to_string).collect();
        Exemptions::new(&ExemptionsConfig {
            ips: owned(ips),
            paths: owned(paths),
        })
    }

    #[test]
    fn covers_listed_sources_and_paths_only() {
        let list = exemptions(&["192.0.2.0/24"], &["/hooks/", "/health"]).unwrap();
        let outside = "198.51.100.1".parse().unwrap();
        assert!(list.cover("192.0.2.7".parse().unwrap(), "/anything"));
        for path in ["/hooks", "/hooks/", "/hooks/pay/1", "/health"] {
            assert!(list.cover(outside, path), "{path}");
        }
        for path in [
            "/",
            "/hooks-admin",
            "/healthz",
            "/HOOKS",
            "/hooks/../admin",
            "/hooks/%2e%2e/admin",
            "/hooks/..;/admin",
            "/hooks//admin",
            "/hooks\\..\\admin",
        ] {
            assert!(!list.cover(outside, path), "{path}");
        }
        for path in ["/", "", "hooks", "/a/../b", "/a%2fb"] {
            assert!(exemptions(&[], &[path]).is_err(), "{path}");
        }
        assert!(exemptions(&["nonsense"], &[]).is_err());
    }
}
