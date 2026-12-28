use std::net::IpAddr;
use std::sync::Arc;

use daedalus_core::traits::TcpMetaProvider;
use daedalus_core::types::TcpMeta;

/// Cross-platform fallback when compiled without `--features ebpf` or on non-Linux hosts.
#[derive(Debug, Default)]
pub struct NoopSocketTcpMetaProvider;

impl TcpMetaProvider for NoopSocketTcpMetaProvider {
    fn lookup(&self, _ip: IpAddr) -> Option<TcpMeta> {
        None
    }
}

/// Linux eBPF map reader bridging Plane 1 (`daedalus-ebpf`) into Plane 2.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub struct EbpfTcpMetaProvider;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl TcpMetaProvider for EbpfTcpMetaProvider {
    fn lookup(&self, ip: IpAddr) -> Option<TcpMeta> {
        let _key = match ip {
            IpAddr::V4(v4) => daedalus_ebpf_common::IpKey::from_ipv4(v4.octets()),
            IpAddr::V6(v6) => daedalus_ebpf_common::IpKey::from_ipv6(v6.octets()),
        };
        // TODO (Phase 5): Read `TcpMetaRaw` from loaded `aya::maps::HashMap<IpKey, TcpMetaRaw>`.
        None
    }
}

/// Construct the platform-appropriate `TcpMetaProvider`.
pub fn default_provider() -> Arc<dyn TcpMetaProvider> {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        tracing::info!("using Linux eBPF TcpMetaProvider bridge (Phase 5 stub)");
        Arc::new(EbpfTcpMetaProvider)
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        tracing::info!("using cross-platform NoopSocketTcpMetaProvider fallback");
        Arc::new(NoopSocketTcpMetaProvider)
    }
}
