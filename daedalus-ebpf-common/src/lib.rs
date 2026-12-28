#![no_std]

//! Kernel/user-space ABI definitions for Plane 1 (eBPF/XDP).
//! Keep every struct `#[repr(C)]` with explicit padding and no heap types.

/// Normalized IPv4/IPv6 key for eBPF maps.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpKey {
    /// Network-order IPv4 address placed in the last 4 bytes for mapped addresses,
    /// or full 16-byte IPv6 address.
    pub addr: [u8; 16],
    /// `4` for IPv4, `6` for IPv6.
    pub family: u8,
    pub _pad: [u8; 3],
}

impl IpKey {
    pub const fn from_ipv4(octets: [u8; 4]) -> Self {
        let mut addr = [0u8; 16];
        addr[12] = octets[0];
        addr[13] = octets[1];
        addr[14] = octets[2];
        addr[15] = octets[3];
        Self {
            addr,
            family: 4,
            _pad: [0; 3],
        }
    }

    pub const fn from_ipv6(octets: [u8; 16]) -> Self {
        Self {
            addr: octets,
            family: 6,
            _pad: [0; 3],
        }
    }
}

/// Passive TCP SYN fingerprint extracted at XDP ingress.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpMetaRaw {
    pub tcp_syn_options_hash: u64,
    pub last_seen_ns: u64,
    pub tcp_window: u16,
    pub ip_ttl: u8,
    pub _pad: [u8; 5],
}

/// Per-IP token-bucket state for XDP SYN flood rate-limiting (> 1000 SYN/sec).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynRateEntry {
    pub window_start_ns: u64,
    pub syn_count: u32,
    pub dropped_count: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for IpKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TcpMetaRaw {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SynRateEntry {}
