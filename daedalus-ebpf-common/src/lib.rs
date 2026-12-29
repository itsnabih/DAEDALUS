#![no_std]

//! Kernel/user-space ABI and shared logic for Plane 1 (eBPF/XDP).
//! Keep every map type `#[repr(C)]` without implicit padding or heap types.
//! The logic lives here, not in `daedalus-ebpf`, so that it is unit-tested on any platform.

/// An IPv6 address, or an IPv4 address in its IPv4-mapped form (`::ffff:a.b.c.d`).
pub type Addr = [u8; 16];

pub const fn mapped_v4(v4: [u8; 4]) -> Addr {
    let [a, b, c, d] = v4;
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

/// Whose SYN budget an address uses: one IPv4 host, or a whole IPv6 /64, since every IPv6
/// client owns at least that many addresses.
#[inline(always)]
pub fn rate_key(addr: &Addr, is_v6: bool) -> Addr {
    let mut key = *addr;
    if is_v6 {
        let mut i = 8;
        while i < 16 {
            key[i] = 0;
            i += 1;
        }
    }
    key
}

/// Client side of a connection. Including the port keeps clients behind one NAT apart.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowKey {
    pub addr: Addr,
    /// Host byte order.
    pub port: u16,
}

/// Passive TCP SYN fingerprint extracted at XDP ingress.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpMetaRaw {
    pub tcp_syn_options_hash: u64,
    pub tcp_window: u16,
    pub ip_ttl: u8,
    pub _pad: [u8; 5],
}

/// Token bucket holding one second's worth of SYNs, stored as the time at which it would be
/// full again (GCRA). Returns the new state, or `None` if the SYN exceeds the budget.
/// A cost of 0 disables the limit.
#[inline(always)]
pub fn admit_syn(full_at_ns: u64, now_ns: u64, cost_ns: u64) -> Option<u64> {
    const BUCKET_NS: u64 = 1_000_000_000;
    let start = if full_at_ns > now_ns {
        full_at_ns
    } else {
        now_ns
    };
    if start - now_ns + cost_ns > BUCKET_NS {
        return None;
    }
    Some(start + cost_ns)
}

/// Incremental hash of the TCP options' order and window scale. Values that differ between
/// connections of one client (timestamps) or paths (MSS) are left out.
///
/// Fed byte by byte because the eBPF verifier rejects data-dependent jumps through a packet.
pub struct OptionsHasher {
    hash: u64,
    kind: u8,
    remaining: u8,
    expects_len: bool,
}

const KIND_END: u8 = 0;
const KIND_NOP: u8 = 1;
const KIND_WINDOW_SCALE: u8 = 3;

impl OptionsHasher {
    #[inline(always)]
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            hash: 0xcbf2_9ce4_8422_2325, // FNV-1a
            kind: KIND_NOP,
            remaining: 0,
            expects_len: false,
        }
    }

    #[inline(always)]
    fn mix(&mut self, byte: u8) {
        self.hash = (self.hash ^ byte as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }

    /// Returns `false` once the option list has ended.
    #[inline(always)]
    pub fn push(&mut self, byte: u8) -> bool {
        if self.expects_len {
            self.expects_len = false;
            if byte < 2 {
                return false;
            }
            self.remaining = byte - 2;
        } else if self.remaining > 0 {
            self.remaining -= 1;
            if self.kind == KIND_WINDOW_SCALE {
                self.mix(byte);
            }
        } else {
            if byte == KIND_END {
                return false;
            }
            self.mix(byte);
            self.kind = byte;
            self.expects_len = byte != KIND_NOP;
        }
        true
    }

    #[inline(always)]
    pub fn finish(self) -> u64 {
        self.hash
    }
}

/// Fingerprint a SYN given as raw IP and TCP headers (the kernel's `TCP_SAVED_SYN`).
pub fn parse_syn(packet: &[u8]) -> Option<TcpMetaRaw> {
    let (ip_ttl, tcp) = match packet.first()? >> 4 {
        4 => (
            *packet.get(8)?,
            packet.get(usize::from(packet[0] & 0x0f) * 4..)?,
        ),
        // Extension headers are practically absent from SYNs.
        6 if *packet.get(6)? == 6 => (*packet.get(7)?, packet.get(40..)?),
        _ => return None,
    };
    let header_len = usize::from(tcp.get(12)? >> 4) * 4;
    let mut options = OptionsHasher::new();
    for byte in tcp.get(20..header_len)? {
        if !options.push(*byte) {
            break;
        }
    }
    Some(TcpMetaRaw {
        tcp_syn_options_hash: options.finish(),
        tcp_window: u16::from_be_bytes([tcp[14], tcp[15]]),
        ip_ttl,
        _pad: [0; 5],
    })
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TcpMetaRaw {}

#[cfg(test)]
mod tests {
    use super::*;

    const LINUX: [u8; 20] = [
        2, 4, 5, 180, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7,
    ];

    fn hash(options: &[u8]) -> u64 {
        let mut hasher = OptionsHasher::new();
        for byte in options {
            if !hasher.push(*byte) {
                break;
            }
        }
        hasher.finish()
    }

    #[test]
    fn options_hash_ignores_timestamps_and_mss_only() {
        let mut other = LINUX;
        other[2..4].copy_from_slice(&[4, 200]);
        other[8..12].copy_from_slice(&[9, 9, 9, 9]);
        assert_eq!(hash(&LINUX), hash(&other));
        other[19] = 8;
        assert_ne!(hash(&LINUX), hash(&other), "window scale");
        let windows = [2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2];
        assert_ne!(hash(&LINUX), hash(&windows), "order");
        // A length below 2 is malformed and must end the list.
        assert_eq!(hash(&[2, 0, 7, 7]), hash(&[2, 1]));
    }

    #[test]
    fn bucket_allows_a_burst_then_the_steady_rate() {
        const COST: u64 = 1_000_000; // 1000 SYN/s
        let mut state = 0;
        let mut offer = |now: u64| match admit_syn(state, now, COST) {
            Some(next) => {
                state = next;
                true
            }
            None => false,
        };
        let start = 5_000_000_000;
        assert_eq!((0..5000).filter(|_| offer(start)).count(), 1000);
        // 10 000 SYN/s for one second afterwards: only the refill passes.
        let passed = (1..=10_000).filter(|i| offer(start + i * 100_000)).count();
        assert_eq!(passed, 1000);
        assert!((0..100_000).all(|_| admit_syn(start, start, 0).is_some()));
    }

    #[test]
    fn parses_v4_and_v6_syns_and_survives_truncation() {
        let mut tcp = [0u8; 40];
        tcp[12] = 10 << 4;
        tcp[14..16].copy_from_slice(&64_240u16.to_be_bytes());
        tcp[20..].copy_from_slice(&LINUX);

        let mut v4 = [0u8; 60];
        v4[0] = 0x45;
        v4[8] = 63;
        v4[20..].copy_from_slice(&tcp);
        let mut v6 = [0u8; 80];
        v6[0] = 0x60;
        v6[6] = 6;
        v6[7] = 63;
        v6[40..].copy_from_slice(&tcp);

        let meta = parse_syn(&v4).unwrap();
        assert_eq!((meta.ip_ttl, meta.tcp_window), (63, 64_240));
        assert_eq!(meta.tcp_syn_options_hash, hash(&LINUX));
        assert_eq!(parse_syn(&v6), Some(meta));
        for packet in [&v4[..], &v6[..]] {
            assert!((0..packet.len()).all(|n| parse_syn(&packet[..n]).is_none()));
        }
    }

    #[test]
    fn ipv6_clients_share_one_budget_per_64() {
        let mut a = [0x20; 16];
        let mut b = a;
        a[15] = 1;
        b[8] = 9;
        assert_eq!(rate_key(&a, true), rate_key(&b, true));
        let v4 = mapped_v4([192, 0, 2, 1]);
        assert_ne!(
            rate_key(&v4, false),
            rate_key(&mapped_v4([192, 0, 2, 2]), false)
        );
    }
}
