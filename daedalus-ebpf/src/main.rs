#![no_std]
#![no_main]

//! Plane 1: Kernel Fast-Path XDP Program (Phase 5 skeleton).
//!
//! Planned responsibilities:
//! 1. Parse Ethernet -> IPv4/IPv6 -> TCP headers with bounds checks.
//! 2. Extract `ip_ttl`, `tcp_window`, and `tcp_syn_options_hash` into `TCP_META_MAP`
//!    (consumed by `daedalus-proxy/src/ebpf_bridge.rs`).
//! 3. Apply a per-IP SYN token bucket in `SYN_RATE_MAP` and return `XDP_DROP`
//!    when a source exceeds the configured volumetric threshold (> 1000 SYN/sec).

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use daedalus_ebpf_common::{IpKey, SynRateEntry, TcpMetaRaw};

const MAX_TRACKED_IPS: u32 = 131_072;

#[map]
static TCP_META_MAP: HashMap<IpKey, TcpMetaRaw> = HashMap::with_max_entries(MAX_TRACKED_IPS, 0);

#[map]
static SYN_RATE_MAP: HashMap<IpKey, SynRateEntry> = HashMap::with_max_entries(MAX_TRACKED_IPS, 0);

#[xdp]
pub fn daedalus_xdp(ctx: XdpContext) -> u32 {
    match try_daedalus_xdp(ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn try_daedalus_xdp(_ctx: XdpContext) -> Result<u32, ()> {
    // TODO (Phase 5):
    // - Bounds-checked Ethernet/IPv4/IPv6/TCP parsing.
    // - On TCP SYN: update SYN_RATE_MAP and drop if > 1000 SYN/sec.
    // - Store TcpMetaRaw (TTL, window, options hash) into TCP_META_MAP.
    Ok(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
