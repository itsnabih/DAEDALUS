use std::sync::Arc;

use daedalus_core::config::HardeningConfig;
use daedalus_core::crypto::CryptoContext;

/// Signed bypass header validator (`X-Daedalus-Bypass: <hmac>`) for internal
/// CI/CD pipelines and authorized pentest teams (Blueprint §8.3).
pub struct BypassValidator {
    crypto: Arc<CryptoContext>,
    enabled: bool,
    header_name: String,
}

impl BypassValidator {
    pub fn new(crypto: Arc<CryptoContext>, config: HardeningConfig) -> Self {
        Self {
            crypto,
            enabled: config.enable_bypass_header,
            header_name: config.bypass_header.to_ascii_lowercase(),
        }
    }

    pub fn is_authorized(&self, headers: &[(String, String)]) -> bool {
        if !self.enabled {
            return false;
        }
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&self.header_name))
            .map(|(_, v)| self.crypto.verify_bypass_header(v))
            .unwrap_or(false)
    }
}
