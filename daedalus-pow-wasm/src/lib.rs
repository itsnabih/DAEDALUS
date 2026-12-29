//! Finds a nonce such that `SHA-256("{challenge}:{nonce:08x}")` starts with enough zero bits.
#![no_std]

use core::ptr::{addr_of, addr_of_mut};

const MAX_CHALLENGE: usize = 256;
/// Challenge, separator, nonce and SHA-256 padding, rounded up to whole blocks.
const BUFFER: usize = 384;
const NOT_FOUND: u32 = u32::MAX;

static mut CHALLENGE: [u8; MAX_CHALLENGE] = [0; MAX_CHALLENGE];

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Where the page writes the challenge text.
#[no_mangle]
pub extern "C" fn buf() -> *mut u8 {
    addr_of_mut!(CHALLENGE).cast()
}

/// Try `count` nonces from `start`. Returns the solution or `u32::MAX`.
#[no_mangle]
pub extern "C" fn solve(len: usize, start: u32, count: u32, bits: u32) -> u32 {
    if len > MAX_CHALLENGE {
        return NOT_FOUND;
    }
    // SAFETY: wasm is single-threaded and the page never writes while `solve` runs.
    let challenge = unsafe { &*addr_of!(CHALLENGE) };
    let mut message = [0u8; BUFFER];
    message[..len].copy_from_slice(&challenge[..len]);
    message[len] = b':';
    let end = len + 9;
    message[end] = 0x80;
    let total = (end + 9).div_ceil(64) * 64;
    message[total - 8..total].copy_from_slice(&((end as u64) * 8).to_be_bytes());

    // Blocks before the one holding the nonce never change.
    let fixed = (len + 1) / 64 * 64;
    let mut prefix = INIT;
    for block in message[..fixed].chunks_exact(64) {
        compress(&mut prefix, block);
    }
    for nonce in start..start.saturating_add(count) {
        for i in 0..8 {
            message[len + 1 + i] = b"0123456789abcdef"[(nonce >> (28 - 4 * i) & 15) as usize];
        }
        let mut state = prefix;
        for block in message[fixed..total].chunks_exact(64) {
            compress(&mut state, block);
        }
        if leading_zeros(&state) >= bits {
            return nonce;
        }
    }
    NOT_FOUND
}

fn leading_zeros(state: &[u32; 8]) -> u32 {
    let mut zeros = 0;
    for word in state {
        zeros += word.leading_zeros();
        if *word != 0 {
            break;
        }
    }
    zeros
}

const INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}
