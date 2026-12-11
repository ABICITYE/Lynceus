use sha2::{Digest, Sha256};

pub mod adapter;
pub mod dispatch;
pub mod live_scan;
pub mod pq_custody;
pub mod resolver;
pub mod rpc;

/// Derives a canonical Solana Program Derived Address (PDA) and bump seed,
/// matching `Pubkey::find_program_address`.
pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> Option<([u8; 32], u8)> {
    for bump in (0u8..=255).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let candidate: [u8; 32] = hasher.finalize().into();
        if !is_ed25519_on_curve(&candidate) {
            return Some((candidate, bump));
        }
    }
    None
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn encode_base58(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &byte in bytes {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

/// Decodes a Base58-encoded 32-byte Solana public key, returning `None` if invalid or wrong length.
pub fn decode_base58_pubkey(input: &str) -> Option<[u8; 32]> {
    if input.is_empty() || input.len() > 44 {
        return None;
    }
    let zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(32);

    for ch in input.bytes() {
        let val = BASE58_ALPHABET.iter().position(|&c| c == ch)? as u32;
        let mut carry = val;
        for b in &mut bytes {
            carry += (*b as u32) * 58;
            *b = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }

    let total_len = zeros + bytes.len();
    if total_len != 32 {
        return None;
    }

    let mut out = [0u8; 32];
    for (idx, &b) in bytes.iter().rev().enumerate() {
        out[zeros + idx] = b;
    }
    Some(out)
}

/// Checks whether a 32-byte compressed Edwards Y coordinate lies on the Ed25519 curve
/// per RFC 8032 Section 5.1.3 (identical to `Pubkey::is_on_curve()`).
/// Off-curve addresses (such as valid Solana PDAs) have no corresponding Ed25519 private key.
pub fn is_ed25519_on_curve(pubkey: &[u8; 32]) -> bool {
    let sign = (pubkey[31] >> 7) & 1;
    let mut y_bytes = *pubkey;
    y_bytes[31] &= 0x7F;

    let y = Fe25519::from_le_bytes(&y_bytes);
    if !y.is_canonical() {
        return false;
    }

    let y2 = y.square();
    let u = y2.sub(&Fe25519::ONE);
    let v = Fe25519::EDWARDS_D.mul(&y2).add(&Fe25519::ONE);

    // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8) mod p
    let v2 = v.square();
    let v3 = v2.mul(&v);
    let v4 = v2.square();
    let v7 = v4.mul(&v3);
    let uv7 = u.mul(&v7);
    let mut x = u.mul(&v3).mul(&uv7.pow_p58());

    let vx2 = v.mul(&x.square());
    if vx2.ct_eq(&u) {
        // Valid root
    } else if vx2.ct_eq(&u.neg()) {
        x = x.mul(&Fe25519::SQRT_M1);
    } else {
        return false;
    }

    !(x.is_zero() && sign == 1)
}

/// Field element modulo p = 2^255 - 19 using 5x51-bit limbs in u128 arithmetic.
#[derive(Clone, Copy)]
struct Fe25519([u64; 5]);

impl Fe25519 {
    const MASK51: u64 = (1 << 51) - 1;
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    // d = -121665 / 121666 mod (2^255 - 19)
    const EDWARDS_D: Self = Self([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);
    // sqrt(-1) = 2^((p - 1) / 4) mod (2^255 - 19)
    const SQRT_M1: Self = Self([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    fn from_le_bytes(b: &[u8; 32]) -> Self {
        let load64 = |offset: usize| -> u64 {
            u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
        };
        let t0 = load64(0) & Self::MASK51;
        let t1 = (load64(6) >> 3) & Self::MASK51;
        let t2 = (load64(12) >> 6) & Self::MASK51;
        let t3 = (load64(19) >> 1) & Self::MASK51;
        let t4 = (load64(24) >> 12) & Self::MASK51;
        Self([t0, t1, t2, t3, t4])
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let f = self.reduce_canonical();
        let mut out = [0u8; 32];
        let mut acc: u128 = 0;
        let mut bits = 0u32;
        let mut out_idx = 0usize;
        for &limb in &f.0 {
            acc |= (limb as u128) << bits;
            bits += 51;
            while bits >= 8 && out_idx < 32 {
                out[out_idx] = (acc & 0xFF) as u8;
                acc >>= 8;
                bits -= 8;
                out_idx += 1;
            }
        }
        out
    }

    fn reduce_weak(mut h: [u128; 5]) -> Self {
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= Self::MASK51 as u128;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= Self::MASK51 as u128;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= Self::MASK51 as u128;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= Self::MASK51 as u128;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= Self::MASK51 as u128;
            h[0] += c4 * 19;
        }
        Self([
            h[0] as u64,
            h[1] as u64,
            h[2] as u64,
            h[3] as u64,
            h[4] as u64,
        ])
    }

    fn reduce_canonical(self) -> Self {
        let mut f = Self::reduce_weak([
            self.0[0] as u128,
            self.0[1] as u128,
            self.0[2] as u128,
            self.0[3] as u128,
            self.0[4] as u128,
        ]);
        // Subtract p = (2^51 - 19, 2^51 - 1, 2^51 - 1, 2^51 - 1, 2^51 - 1) if >= p
        let mut q = (f.0[0] + 19) >> 51;
        q = (f.0[1] + q) >> 51;
        q = (f.0[2] + q) >> 51;
        q = (f.0[3] + q) >> 51;
        q = (f.0[4] + q) >> 51;

        f.0[0] += 19 * q;
        let c0 = f.0[0] >> 51;
        f.0[0] &= Self::MASK51;
        f.0[1] += c0;
        let c1 = f.0[1] >> 51;
        f.0[1] &= Self::MASK51;
        f.0[2] += c1;
        let c2 = f.0[2] >> 51;
        f.0[2] &= Self::MASK51;
        f.0[3] += c2;
        let c3 = f.0[3] >> 51;
        f.0[3] &= Self::MASK51;
        f.0[4] = (f.0[4] + c3) & Self::MASK51;
        f
    }

    fn is_canonical(&self) -> bool {
        // Inputs are < 2^255; only values >= 2^255 - 19 fail canonical check
        !(self.0[4] == Self::MASK51
            && self.0[3] == Self::MASK51
            && self.0[2] == Self::MASK51
            && self.0[1] == Self::MASK51
            && self.0[0] >= Self::MASK51 - 18)
    }

    fn ct_eq(&self, other: &Self) -> bool {
        self.to_le_bytes() == other.to_le_bytes()
    }

    fn is_zero(&self) -> bool {
        self.ct_eq(&Self::ZERO)
    }

    fn add(&self, rhs: &Self) -> Self {
        Self::reduce_weak([
            (self.0[0] + rhs.0[0]) as u128,
            (self.0[1] + rhs.0[1]) as u128,
            (self.0[2] + rhs.0[2]) as u128,
            (self.0[3] + rhs.0[3]) as u128,
            (self.0[4] + rhs.0[4]) as u128,
        ])
    }

    fn sub(&self, rhs: &Self) -> Self {
        // Add 2*p to avoid underflow
        let p0 = (Self::MASK51 - 18) as u128 * 2;
        let p_hi = Self::MASK51 as u128 * 2;
        Self::reduce_weak([
            self.0[0] as u128 + p0 - rhs.0[0] as u128,
            self.0[1] as u128 + p_hi - rhs.0[1] as u128,
            self.0[2] as u128 + p_hi - rhs.0[2] as u128,
            self.0[3] as u128 + p_hi - rhs.0[3] as u128,
            self.0[4] as u128 + p_hi - rhs.0[4] as u128,
        ])
    }

    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let a = [
            self.0[0] as u128,
            self.0[1] as u128,
            self.0[2] as u128,
            self.0[3] as u128,
            self.0[4] as u128,
        ];
        let b = [
            rhs.0[0] as u128,
            rhs.0[1] as u128,
            rhs.0[2] as u128,
            rhs.0[3] as u128,
            rhs.0[4] as u128,
        ];
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let h0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let h1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let h2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let h3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let h4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
        Self::reduce_weak([h0, h1, h2, h3, h4])
    }

    fn square(&self) -> Self {
        self.mul(self)
    }

    /// Computes self^((p - 5) / 8) = self^(2^252 - 3) mod p.
    fn pow_p58(&self) -> Self {
        let mut t0 = self.square();
        let mut t1 = t0.square().square();
        t1 = self.mul(&t1);
        t0 = t0.mul(&t1);
        let t2 = t0.square();
        t1 = t1.mul(&t2);
        let mut t3 = t1.square();
        for _ in 1..5 {
            t3 = t3.square();
        }
        t1 = t3.mul(&t1);
        t3 = t1.square();
        for _ in 1..10 {
            t3 = t3.square();
        }
        t2_mul(&mut t3, &t1);
        let mut t4 = t3.square();
        for _ in 1..20 {
            t4 = t4.square();
        }
        t3 = t4.mul(&t3);
        for _ in 0..10 {
            t3 = t3.square();
        }
        t1 = t3.mul(&t1);
        t3 = t1.square();
        for _ in 1..50 {
            t3 = t3.square();
        }
        t2_mul(&mut t3, &t1);
        t4 = t3.square();
        for _ in 1..100 {
            t4 = t4.square();
        }
        t3 = t4.mul(&t3);
        for _ in 0..50 {
            t3 = t3.square();
        }
        t1 = t3.mul(&t1);
        t1 = t1.square().square();
        t1.mul(self)
    }
}

fn t2_mul(acc: &mut Fe25519, rhs: &Fe25519) {
    *acc = acc.mul(rhs);
}
