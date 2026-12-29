//! Plane 1 bridge: TCP SYN metadata of client connections.
//!
//! With `--features ebpf` on Linux and `[ebpf] interface` set, the XDP program is attached
//! and its map is read. Otherwise, or if that fails, Linux still provides the SYN through
//! the socket itself ([`saved_syn`]), without any privilege. Other systems have neither.

use std::net::SocketAddr;
use std::sync::Arc;

use daedalus_core::config::DaedalusConfig;
use daedalus_core::traits::TcpMetaProvider;
use daedalus_core::types::TcpMeta;

/// Used whenever the XDP program is not running.
#[derive(Debug, Default)]
pub struct NoopTcpMetaProvider;

impl TcpMetaProvider for NoopTcpMetaProvider {
    fn lookup(&self, _peer: SocketAddr) -> Option<TcpMeta> {
        None
    }
}

/// Construct the best `TcpMetaProvider` available. Must run inside a Tokio runtime.
pub fn provider(config: &DaedalusConfig) -> Arc<dyn TcpMetaProvider> {
    let Some(interface) = &config.ebpf.interface else {
        return Arc::new(NoopTcpMetaProvider);
    };
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    match xdp::XdpTcpMetaProvider::attach(interface, config) {
        Ok(provider) => return Arc::new(provider),
        Err(err) => tracing::error!(
            %interface,
            error = format!("{err:#}"),
            "XDP program not attached; continuing without kernel SYN rate limiting"
        ),
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    tracing::error!(%interface, "[ebpf] needs Linux and a build with `--features ebpf`; ignored");
    Arc::new(NoopTcpMetaProvider)
}

#[cfg(target_os = "linux")]
fn meta(raw: daedalus_ebpf_common::TcpMetaRaw, from_ebpf: bool) -> TcpMeta {
    TcpMeta {
        ip_ttl: raw.ip_ttl,
        tcp_window: raw.tcp_window,
        tcp_syn_options_hash: raw.tcp_syn_options_hash,
        from_ebpf,
    }
}

/// Ask the kernel to keep the SYN of every connection accepted from `listener`.
#[cfg(target_os = "linux")]
pub fn enable_saved_syn(listener: &tokio::net::TcpListener) {
    use std::os::fd::AsRawFd;
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is open and the pointer and length describe `on`.
    let result = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVE_SYN,
            std::ptr::from_ref(&on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    if result != 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!(error = %err, "TCP metadata unavailable");
    }
}

/// The SYN metadata of an accepted connection. The kernel hands it out only once.
#[cfg(target_os = "linux")]
pub fn saved_syn(stream: &tokio::net::TcpStream) -> Option<TcpMeta> {
    use std::os::fd::AsRawFd;
    let mut packet = [0u8; 256];
    let mut len = packet.len() as libc::socklen_t;
    // SAFETY: the descriptor is open and the kernel writes at most `len` bytes to `packet`.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            packet.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return None;
    }
    daedalus_ebpf_common::parse_syn(packet.get(..len as usize)?).map(|raw| meta(raw, false))
}

#[cfg(not(target_os = "linux"))]
pub fn enable_saved_syn(_listener: &tokio::net::TcpListener) {}

#[cfg(not(target_os = "linux"))]
pub fn saved_syn(_stream: &tokio::net::TcpStream) -> Option<TcpMeta> {
    None
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod xdp {
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use anyhow::Context;
    use aya::maps::{HashMap, MapData, PerCpuArray};
    use aya::programs::{Xdp, XdpFlags};
    use aya::{include_bytes_aligned, Ebpf, EbpfLoader};
    use daedalus_core::config::{DaedalusConfig, Enforcement};
    use daedalus_core::traits::TcpMetaProvider;
    use daedalus_core::types::TcpMeta;
    use daedalus_ebpf_common::{mapped_v4, FlowKey, TcpMetaRaw};

    /// Built from `daedalus-ebpf`; see the README for how to rebuild it.
    static PROGRAM: &[u8] = include_bytes_aligned!("../assets/daedalus.bpf.o");
    const REPORT_INTERVAL: Duration = Duration::from_secs(10);

    /// Reader of the XDP program's map. The program is detached when this is dropped.
    pub struct XdpTcpMetaProvider {
        flows: HashMap<MapData, FlowKey, TcpMetaRaw>,
        _program: Ebpf,
    }

    impl XdpTcpMetaProvider {
        pub fn attach(interface: &str, config: &DaedalusConfig) -> anyhow::Result<Self> {
            let listen: SocketAddr = config.server.listen_addr.parse().context("listen_addr")?;
            let port = listen.port();
            // A load balancer opens the connections of all clients from a few addresses.
            let behind_proxy = !config.server.trusted_proxies.is_empty();
            let rate = match config.ebpf.syn_rate_per_ip {
                rate if rate > 0 && config.server.enforcement == Enforcement::Monitor => {
                    tracing::warn!("enforcement is \"monitor\"; kernel SYN rate limit disabled");
                    0
                }
                rate if rate > 0 && behind_proxy => {
                    tracing::warn!("trusted_proxies is set; kernel SYN rate limit disabled");
                    0
                }
                rate => rate,
            };
            let cost_ns = 1_000_000_000u64.checked_div(rate.into()).unwrap_or(0);

            let mut ebpf = EbpfLoader::new()
                .set_global("LISTEN_PORT", &port, true)
                .set_global("SYN_COST_NS", &cost_ns, true)
                .load(PROGRAM)
                .context("loading eBPF object (needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)")?;
            let program: &mut Xdp = ebpf
                .program_mut("daedalus_xdp")
                .context("program missing")?
                .try_into()?;
            program.load().context("verifying XDP program")?;
            let mode = match program.attach(interface, XdpFlags::DRV_MODE) {
                Ok(_) => "native",
                // Works with every driver, but only after the kernel allocated a buffer.
                Err(_) => {
                    program
                        .attach(interface, XdpFlags::SKB_MODE)
                        .context("attaching XDP program")?;
                    "generic"
                }
            };
            let flows = HashMap::try_from(ebpf.take_map("TCP_META").context("map missing")?)?;
            let drops = PerCpuArray::try_from(ebpf.take_map("SYN_DROPS").context("map missing")?)?;
            tokio::spawn(report_drops(drops));
            tracing::info!(%interface, mode, port, syn_rate_per_ip = rate, "XDP program attached");
            Ok(Self {
                flows,
                _program: ebpf,
            })
        }
    }

    impl TcpMetaProvider for XdpTcpMetaProvider {
        fn lookup(&self, peer: SocketAddr) -> Option<TcpMeta> {
            let addr = match peer.ip().to_canonical() {
                IpAddr::V4(v4) => mapped_v4(v4.octets()),
                IpAddr::V6(v6) => v6.octets(),
            };
            let port = peer.port();
            let raw = self.flows.get(&FlowKey { addr, port }, 0).ok()?;
            Some(super::meta(raw, true))
        }
    }

    async fn report_drops(drops: PerCpuArray<MapData, u64>) {
        let mut reported = 0;
        let mut interval = tokio::time::interval(REPORT_INTERVAL);
        loop {
            interval.tick().await;
            let total = drops.get(&0, 0).map_or(reported, |cpus| cpus.iter().sum());
            if total > reported {
                let dropped = total - reported;
                tracing::warn!(dropped, "SYN flood: packets dropped in the kernel");
                reported = total;
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn sockets_reveal_their_syn() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).await.unwrap();
            enable_saved_syn(&listener);
            let _client = TcpStream::connect(listener.local_addr().unwrap()).await;
            let (stream, _) = listener.accept().await.unwrap();
            let meta = saved_syn(&stream).unwrap();
            assert_eq!(meta.ip_ttl, 64);
            assert!(meta.tcp_window > 0 && !meta.from_ebpf);
        }
    }
}
