#![no_std]
#![no_main]

//! Plane 1: Kernel Fast-Path XDP Program.
//!
//! Looks only at TCP SYNs addressed to the proxy's port; everything else passes untouched.
//! 1. Drops SYNs from sources above the configured rate before the kernel allocates state.
//! 2. Records TTL, window and options of the others in `TCP_META`, which the proxy reads
//!    through `daedalus-proxy/src/ebpf_bridge.rs`.
//!
//! LRU maps keep floods from many (spoofed) sources from filling up the tables.

use core::mem::size_of;
use core::ptr::{addr_of, read_unaligned, read_volatile};

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::{LruHashMap, PerCpuArray};
use aya_ebpf::programs::XdpContext;
use daedalus_ebpf_common::{
    admit_syn, mapped_v4, rate_key, Addr, FlowKey, OptionsHasher, TcpMetaRaw,
};

const MAX_TRACKED: u32 = 131_072;

const ETH_IPV4: u16 = 0x0800;
const ETH_IPV6: u16 = 0x86dd;
const ETH_VLAN: u16 = 0x8100;
const PROTO_TCP: u8 = 6;
const FLAG_SYN: u8 = 0x02;
const FLAG_ACK: u8 = 0x10;

/// Set by the loader. Volatile reads keep the compiler from assuming these defaults.
#[no_mangle]
static LISTEN_PORT: u16 = 0;
#[no_mangle]
static SYN_COST_NS: u64 = 0;

#[map]
static TCP_META: LruHashMap<FlowKey, TcpMetaRaw> = LruHashMap::with_max_entries(MAX_TRACKED, 0);

#[map]
static SYN_RATE: LruHashMap<Addr, u64> = LruHashMap::with_max_entries(MAX_TRACKED, 0);

#[map]
static SYN_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[xdp]
pub fn daedalus_xdp(ctx: XdpContext) -> u32 {
    // `None` means a packet that is truncated or none of our business.
    inspect(&ctx).unwrap_or(xdp_action::XDP_PASS)
}

/// Bounds-checked read at a byte offset; packet data has no alignment guarantee.
#[inline(always)]
fn load<T: Copy>(ctx: &XdpContext, offset: usize) -> Option<T> {
    let start = ctx.data() + offset;
    if start + size_of::<T>() > ctx.data_end() {
        return None;
    }
    Some(unsafe { read_unaligned(start as *const T) })
}

#[inline(always)]
fn load_u16(ctx: &XdpContext, offset: usize) -> Option<u16> {
    load(ctx, offset).map(u16::from_be)
}

#[inline(always)]
fn inspect(ctx: &XdpContext) -> Option<u32> {
    let mut ip = 14;
    let mut ethertype = load_u16(ctx, 12)?;
    if ethertype == ETH_VLAN {
        ethertype = load_u16(ctx, 16)?;
        ip = 18;
    }
    let is_v6 = ethertype == ETH_IPV6;
    let (addr, ip_ttl, tcp): (Addr, u8, usize) = if is_v6 {
        if load::<u8>(ctx, ip + 6)? != PROTO_TCP {
            return None;
        }
        (load(ctx, ip + 8)?, load(ctx, ip + 7)?, ip + 40)
    } else if ethertype == ETH_IPV4 {
        // Later fragments carry no TCP header.
        let is_fragment = load_u16(ctx, ip + 6)? & 0x1fff != 0;
        if load::<u8>(ctx, ip + 9)? != PROTO_TCP || is_fragment {
            return None;
        }
        let header_len = ((load::<u8>(ctx, ip)? & 0x0f) as usize) * 4;
        let addr = mapped_v4(load(ctx, ip + 12)?);
        (addr, load(ctx, ip + 8)?, ip + header_len)
    } else {
        return None;
    };

    // Read as a whole: with one check per field the compiler merges the checks in a way that
    // the verifier cannot follow, because the offset is not constant.
    let header: [u8; 20] = load(ctx, tcp)?;
    let field = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let flags = header[13];
    let port = unsafe { read_volatile(addr_of!(LISTEN_PORT)) };
    if flags & (FLAG_SYN | FLAG_ACK) != FLAG_SYN || field(2) != port {
        return None;
    }

    if !is_within_rate(&rate_key(&addr, is_v6)) {
        if let Some(drops) = SYN_DROPS.get_ptr_mut(0) {
            unsafe { *drops += 1 };
        }
        return Some(xdp_action::XDP_DROP);
    }

    let options_len = ((header[12] >> 4) as usize * 4).saturating_sub(20);
    let mut options = OptionsHasher::new();
    // Option lists are padded to whole words. Single bytes would again confuse the verifier.
    'words: for word in 0..10 {
        if word * 4 >= options_len {
            break;
        }
        for byte in load::<[u8; 4]>(ctx, tcp + 20 + word * 4)? {
            if !options.push(byte) {
                break 'words;
            }
        }
    }
    let flow = FlowKey {
        addr,
        port: field(0),
    };
    let meta = TcpMetaRaw {
        tcp_syn_options_hash: options.finish(),
        tcp_window: field(14),
        ip_ttl,
        _pad: [0; 5],
    };
    // Losing a fingerprint is harmless: the proxy then asks the socket for it.
    let _ = TCP_META.insert(&flow, &meta, 0);
    Some(xdp_action::XDP_PASS)
}

/// CPUs racing on one entry may let a few extra SYNs through, which does not matter here.
#[inline(always)]
fn is_within_rate(source: &Addr) -> bool {
    let cost = unsafe { read_volatile(addr_of!(SYN_COST_NS)) };
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(state) = SYN_RATE.get_ptr_mut(source) {
        return match admit_syn(unsafe { *state }, now, cost) {
            Some(next) => {
                unsafe { *state = next };
                true
            }
            None => false,
        };
    }
    let _ = SYN_RATE.insert(source, &(now + cost), 0);
    true
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
