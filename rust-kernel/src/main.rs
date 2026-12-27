mod asic_sv;
mod checks;
mod circt_asm;
mod circt_core;
mod circt_progs_dsa;
mod circt_progs_ecc;
mod elf_rom;
mod mlir_builder;

use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

// ============================================================================
// Minimal BigUint (18 x u32 = 576 bits) for exact RFC 8032 & FIPS 186-5 reference
// ============================================================================
const NLIMBS: usize = 18;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Big([u32; NLIMBS]);

impl Big {
    const fn zero() -> Self {
        Self([0; NLIMBS])
    }
    const fn from_u32(v: u32) -> Self {
        let mut a = [0; NLIMBS];
        a[0] = v;
        Self(a)
    }
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::zero();
        for (i, &b) in bytes.iter().rev().enumerate() {
            out.0[i / 4] |= u32::from(b) << ((i % 4) * 8);
        }
        out
    }
    fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::zero();
        for (i, &b) in bytes.iter().enumerate() {
            out.0[i / 4] |= u32::from(b) << ((i % 4) * 8);
        }
        out
    }
    fn to_be_bytes(self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let byte = u8::try_from((self.0[i / 4] >> ((i % 4) * 8)) & 0xff).unwrap();
            out[len - 1 - i] = byte;
        }
        out
    }
    fn to_le_bytes(self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::try_from((self.0[i / 4] >> ((i % 4) * 8)) & 0xff).unwrap();
        }
        out
    }
    fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 32] >> (idx % 32)) & 1) != 0
    }
    fn is_zero(&self) -> bool {
        self.0.iter().all(|&x| x == 0)
    }
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..NLIMBS).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }
    fn add_raw(&self, rhs: &Self) -> (Self, u32) {
        let mut out = Self::zero();
        let mut carry = 0u64;
        for i in 0..NLIMBS {
            let sum = u64::from(self.0[i]) + u64::from(rhs.0[i]) + carry;
            out.0[i] = u32::try_from(sum & 0xffff_ffff).unwrap();
            carry = sum >> 32;
        }
        (out, u32::try_from(carry).unwrap())
    }
    fn sub_raw(&self, rhs: &Self) -> (Self, u32) {
        let mut out = Self::zero();
        let mut borrow = 0i64;
        for i in 0..NLIMBS {
            let diff = i64::from(self.0[i]) - i64::from(rhs.0[i]) - borrow;
            out.0[i] = u32::try_from(diff.cast_unsigned() & 0xffff_ffff).unwrap();
            borrow = i64::from(diff < 0);
        }
        (out, u32::try_from(borrow).unwrap())
    }
    fn add_mod(&self, rhs: &Self, modulus: &Self) -> Self {
        let (sum, carry) = self.add_raw(rhs);
        if carry != 0 || sum.cmp(modulus) != std::cmp::Ordering::Less {
            sum.sub_raw(modulus).0
        } else {
            sum
        }
    }
    fn sub_mod(&self, rhs: &Self, modulus: &Self) -> Self {
        if self.cmp(rhs) == std::cmp::Ordering::Less {
            let (diff, _) = rhs.sub_raw(self);
            modulus.sub_raw(&diff).0
        } else {
            self.sub_raw(rhs).0
        }
    }
    fn mul_mod(&self, rhs: &Self, modulus: &Self) -> Self {
        let mut prod = [0u32; NLIMBS * 2];
        for i in 0..NLIMBS {
            let mut carry = 0u64;
            for j in 0..NLIMBS {
                let term =
                    u64::from(prod[i + j]) + u64::from(self.0[i]) * u64::from(rhs.0[j]) + carry;
                prod[i + j] = u32::try_from(term & 0xffff_ffff).unwrap();
                carry = term >> 32;
            }
            prod[i + NLIMBS] = u32::try_from(carry).unwrap();
        }
        // Exact bitwise shift-subtract modulo m
        let mut rem = Self::zero();
        for bit_idx in (0..(NLIMBS * 64)).rev() {
            let mut carry = u64::from((prod[bit_idx / 32] >> (bit_idx % 32)) & 1);
            for limb in rem.0.iter_mut().take(NLIMBS) {
                let shifted = (u64::from(*limb) << 1) | carry;
                *limb = u32::try_from(shifted & 0xffff_ffff).unwrap();
                carry = shifted >> 32;
            }
            if carry != 0 || rem.cmp(modulus) != std::cmp::Ordering::Less {
                rem = rem.sub_raw(modulus).0;
            }
        }
        rem
    }
    fn pow_mod(&self, exp: &Self, modulus: &Self) -> Self {
        let mut res = Self::from_u32(1);
        let mut started = false;
        for i in (0..(NLIMBS * 32)).rev() {
            if started {
                res = res.mul_mod(&res, modulus);
            }
            if exp.bit(i) {
                started = true;
                res = res.mul_mod(self, modulus);
            }
        }
        res
    }
    fn inv_mod(&self, prime: &Self) -> Self {
        let p_minus_2 = prime.sub_raw(&Self::from_u32(2)).0;
        self.pow_mod(&p_minus_2, prime)
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    clean
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

// ============================================================================
// Standalone SHA-512 (FIPS 180-4) & SHAKE256 (FIPS 202) for reference
// ============================================================================
const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

fn sha512_32(msg: &[u8; 32]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    let mut block = [0u8; 128];
    block[..32].copy_from_slice(msg);
    block[32] = 0x80;
    block[126] = 0x01; // 256 bits = 0x0100
    block[127] = 0x00;

    let mut sched = [0u64; 80];
    for i in 0..16 {
        sched[i] = u64::from_be_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    for i in 16..80 {
        let s0 =
            sched[i - 15].rotate_right(1) ^ sched[i - 15].rotate_right(8) ^ (sched[i - 15] >> 7);
        let s1 =
            sched[i - 2].rotate_right(19) ^ sched[i - 2].rotate_right(61) ^ (sched[i - 2] >> 6);
        sched[i] = sched[i - 16]
            .wrapping_add(s0)
            .wrapping_add(sched[i - 7])
            .wrapping_add(s1);
    }
    let [
        mut st_a,
        mut st_b,
        mut st_c,
        mut st_d,
        mut st_e,
        mut st_f,
        mut st_g,
        mut st_h,
    ] = state;
    for i in 0..80 {
        let sigma1 = st_e.rotate_right(14) ^ st_e.rotate_right(18) ^ st_e.rotate_right(41);
        let ch = (st_e & st_f) ^ ((!st_e) & st_g);
        let t1 = st_h
            .wrapping_add(sigma1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(sched[i]);
        let sigma0 = st_a.rotate_right(28) ^ st_a.rotate_right(34) ^ st_a.rotate_right(39);
        let maj = (st_a & st_b) ^ (st_a & st_c) ^ (st_b & st_c);
        let t2 = sigma0.wrapping_add(maj);
        st_h = st_g;
        st_g = st_f;
        st_f = st_e;
        st_e = st_d.wrapping_add(t1);
        st_d = st_c;
        st_c = st_b;
        st_b = st_a;
        st_a = t1.wrapping_add(t2);
    }
    for (dst, add) in state
        .iter_mut()
        .zip([st_a, st_b, st_c, st_d, st_e, st_f, st_g, st_h])
    {
        *dst = dst.wrapping_add(add);
    }
    let mut out = [0u8; 64];
    for (i, &word) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut lfsr = 1u8;
    for _round in 0..24 {
        let mut parity = [0u64; 5];
        for col in 0..5 {
            parity[col] = st[col] ^ st[col + 5] ^ st[col + 10] ^ st[col + 15] ^ st[col + 20];
        }
        let mut theta_d = [0u64; 5];
        for col in 0..5 {
            theta_d[col] = parity[(col + 4) % 5] ^ parity[(col + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            st[i] ^= theta_d[i % 5];
        }
        // Rho + Pi via FIPS 202 cycle
        let mut col = 1usize;
        let mut row_idx = 0usize;
        let mut cur = st[1];
        for step in 0..24u32 {
            let next_col = row_idx;
            let next_row = (2 * col + 3 * row_idx) % 5;
            let rot = (((step + 1) * (step + 2)) / 2) % 64;
            let tmp = st[next_col + 5 * next_row];
            st[next_col + 5 * next_row] = cur.rotate_left(rot);
            cur = tmp;
            col = next_col;
            row_idx = next_row;
        }
        // Chi
        for r_idx in 0..5 {
            let row = [
                st[5 * r_idx],
                st[1 + 5 * r_idx],
                st[2 + 5 * r_idx],
                st[3 + 5 * r_idx],
                st[4 + 5 * r_idx],
            ];
            for c_idx in 0..5 {
                st[c_idx + 5 * r_idx] =
                    row[c_idx] ^ ((!row[(c_idx + 1) % 5]) & row[(c_idx + 2) % 5]);
            }
        }
        // Iota via 7-bit LFSR
        let mut rc = 0u64;
        for j in 0..7 {
            if (lfsr & 1) != 0 {
                rc |= 1u64 << ((1 << j) - 1);
            }
            let fb = (lfsr >> 7) & 1;
            lfsr = (lfsr << 1) ^ (fb * 0x71);
        }
        st[0] ^= rc;
    }
}

struct ShakeXof {
    st: [u64; 25],
    pos: usize,
    rate: usize,
}

impl ShakeXof {
    fn new(rate: usize, input: &[u8]) -> Self {
        let mut st = [0u64; 25];
        let mut pos = 0usize;
        for &b in input {
            st[pos / 8] ^= u64::from(b) << ((pos % 8) * 8);
            pos += 1;
            if pos == rate {
                keccak_f1600(&mut st);
                pos = 0;
            }
        }
        st[pos / 8] ^= 0x1fu64 << ((pos % 8) * 8);
        st[(rate - 1) / 8] ^= 0x80u64 << (((rate - 1) % 8) * 8);
        keccak_f1600(&mut st);
        Self { st, pos: 0, rate }
    }
    fn new_from_seed_and_tag(seed: &[u8; 32], tag: u8) -> Self {
        let mut buf = [0u8; 33];
        buf[..32].copy_from_slice(seed);
        buf[32] = tag;
        Self::new(136, &buf)
    }
    fn squeeze(&mut self, out: &mut [u8]) {
        for slot in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            let lane = self.st[self.pos / 8];
            let byte_val = (lane >> ((self.pos % 8) * 8)) & 0xff;
            *slot = u8::try_from(byte_val).unwrap();
            self.pos += 1;
        }
    }
}

// ============================================================================
// Ed25519 (RFC 8032 Sec 5.1.5)
// ============================================================================
type EdPoint = (Big, Big, Big, Big);

fn ed25519_params() -> (Big, Big, Big) {
    let mut prime = Big::zero();
    prime.0[0] = 0xffff_ffed;
    prime.0[1..7].fill(0xffff_ffff);
    prime.0[7] = 0x7fff_ffff;

    let inv_121666 = Big::from_u32(121_666).inv_mod(&prime);
    let d_pos = Big::from_u32(121_665).mul_mod(&inv_121666, &prime);
    let curve_d = prime.sub_mod(&d_pos, &prime);
    let two_d = curve_d.add_mod(&curve_d, &prime);
    (prime, curve_d, two_d)
}

fn ed25519_add(pt1: &EdPoint, pt2: &EdPoint, prime: &Big, two_d: &Big) -> EdPoint {
    let term_a = pt1
        .1
        .sub_mod(&pt1.0, prime)
        .mul_mod(&pt2.1.sub_mod(&pt2.0, prime), prime);
    let term_b = pt1
        .1
        .add_mod(&pt1.0, prime)
        .mul_mod(&pt2.1.add_mod(&pt2.0, prime), prime);
    let term_c = two_d.mul_mod(&pt1.3, prime).mul_mod(&pt2.3, prime);
    let z1_z2 = pt1.2.mul_mod(&pt2.2, prime);
    let term_d = z1_z2.add_mod(&z1_z2, prime);
    let term_e = term_b.sub_mod(&term_a, prime);
    let term_f = term_d.sub_mod(&term_c, prime);
    let term_g = term_d.add_mod(&term_c, prime);
    let term_h = term_b.add_mod(&term_a, prime);
    (
        term_e.mul_mod(&term_f, prime),
        term_g.mul_mod(&term_h, prime),
        term_f.mul_mod(&term_g, prime),
        term_e.mul_mod(&term_h, prime),
    )
}

fn ed25519_keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (prime, _curve_d, two_d) = ed25519_params();

    let base_x = Big::from_be_bytes(&hex_decode(
        "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a",
    ));
    let base_y = Big::from_u32(4).mul_mod(&Big::from_u32(5).inv_mod(&prime), &prime);

    let mut digest = sha512_32(seed);
    digest[0] &= 0xf8;
    digest[31] &= 0x7f;
    digest[31] |= 0x40;
    let scalar = Big::from_le_bytes(&digest[0..32]);

    let mut acc_pt = (Big::zero(), Big::from_u32(1), Big::from_u32(1), Big::zero());
    let base_pt = (
        base_x,
        base_y,
        Big::from_u32(1),
        base_x.mul_mod(&base_y, &prime),
    );
    for i in (0..=254).rev() {
        acc_pt = ed25519_add(&acc_pt, &acc_pt, &prime, &two_d);
        if scalar.bit(i) {
            acc_pt = ed25519_add(&acc_pt, &base_pt, &prime, &two_d);
        }
    }
    let z_inv = acc_pt.2.inv_mod(&prime);
    let aff_x = acc_pt.0.mul_mod(&z_inv, &prime);
    let aff_y = acc_pt.1.mul_mod(&z_inv, &prime);
    let mut pk = aff_y.to_le_bytes(32);
    if aff_x.bit(0) {
        pk[31] |= 0x80;
    }
    let mut sk = Vec::with_capacity(64);
    sk.extend_from_slice(seed);
    sk.extend_from_slice(&pk);
    (pk, sk)
}

// ============================================================================
// Short Weierstrass y^2 = x^3 - 3x + b (mod p) for P-256, P-384, P-521
// ============================================================================
struct WeierstrassCurve {
    byte_len: usize,
    bit_len: usize,
    p: Big,
    b: Big,
    n: Big,
    gx: Big,
    gy: Big,
}

impl WeierstrassCurve {
    fn double(&self, pt: (Big, Big, Big, bool)) -> (Big, Big, Big, bool) {
        let (x1, y1, z1, inf) = pt;
        if inf || y1.is_zero() {
            return (Big::zero(), Big::zero(), Big::zero(), true);
        }
        let prime = &self.p;
        let z2 = z1.mul_mod(&z1, prime);
        let t1 = x1.sub_mod(&z2, prime);
        let t2 = x1.add_mod(&z2, prime);
        let t3 = t1.mul_mod(&t2, prime);
        let slope = t3.add_mod(&t3, prime).add_mod(&t3, prime);

        let y2 = y1.mul_mod(&y1, prime);
        let xy2 = x1.mul_mod(&y2, prime);
        let two_xy2 = xy2.add_mod(&xy2, prime);
        let s_val = two_xy2.add_mod(&two_xy2, prime);

        let x3 = slope
            .mul_mod(&slope, prime)
            .sub_mod(&s_val, prime)
            .sub_mod(&s_val, prime);
        let y4 = y2.mul_mod(&y2, prime);
        let two_y4 = y4.add_mod(&y4, prime);
        let four_y4 = two_y4.add_mod(&two_y4, prime);
        let eight_y4 = four_y4.add_mod(&four_y4, prime);
        let y3 = slope
            .mul_mod(&s_val.sub_mod(&x3, prime), prime)
            .sub_mod(&eight_y4, prime);
        let yz = y1.mul_mod(&z1, prime);
        let z3 = yz.add_mod(&yz, prime);
        (x3, y3, z3, false)
    }

    fn add_affine(&self, pt: (Big, Big, Big, bool), qx: &Big, qy: &Big) -> (Big, Big, Big, bool) {
        let (x1, y1, z1, inf) = pt;
        if inf {
            return (*qx, *qy, Big::from_u32(1), false);
        }
        let prime = &self.p;
        let z2 = z1.mul_mod(&z1, prime);
        let u2 = qx.mul_mod(&z2, prime);
        let z3 = z2.mul_mod(&z1, prime);
        let s2 = qy.mul_mod(&z3, prime);
        let h_val = u2.sub_mod(&x1, prime);
        let r_val = s2.sub_mod(&y1, prime);
        if h_val.is_zero() {
            if r_val.is_zero() {
                return self.double(pt);
            }
            return (Big::zero(), Big::zero(), Big::zero(), true);
        }
        let h2 = h_val.mul_mod(&h_val, prime);
        let h3 = h2.mul_mod(&h_val, prime);
        let v_val = x1.mul_mod(&h2, prime);
        let x3 = r_val
            .mul_mod(&r_val, prime)
            .sub_mod(&h3, prime)
            .sub_mod(&v_val, prime)
            .sub_mod(&v_val, prime);
        let y3 = r_val
            .mul_mod(&v_val.sub_mod(&x3, prime), prime)
            .sub_mod(&y1.mul_mod(&h3, prime), prime);
        let z_out = z1.mul_mod(&h_val, prime);
        (x3, y3, z_out, false)
    }

    fn scalar_mul(&self, scalar: &Big, bx: &Big, by: &Big) -> (Big, Big, bool) {
        let mut acc = (Big::zero(), Big::zero(), Big::zero(), true);
        for i in (0..self.bit_len).rev() {
            acc = self.double(acc);
            if scalar.bit(i) {
                acc = self.add_affine(acc, bx, by);
            }
        }
        if acc.3 {
            return (Big::zero(), Big::zero(), true);
        }
        let zi = acc.2.inv_mod(&self.p);
        let zi2 = zi.mul_mod(&zi, &self.p);
        let zi3 = zi2.mul_mod(&zi, &self.p);
        (
            acc.0.mul_mod(&zi2, &self.p),
            acc.1.mul_mod(&zi3, &self.p),
            false,
        )
    }

    fn assert_on_curve(&self, x_coord: &Big, y_coord: &Big) {
        let prime = &self.p;
        let lhs = y_coord.mul_mod(y_coord, prime);
        let x2 = x_coord.mul_mod(x_coord, prime);
        let x3 = x2.mul_mod(x_coord, prime);
        let three_x = x_coord.add_mod(x_coord, prime).add_mod(x_coord, prime);
        let rhs = x3.sub_mod(&three_x, prime).add_mod(&self.b, prime);
        assert_eq!(lhs, rhs, "Point not on curve!");
    }

    fn keygen(&self, seed: &[u8; 32], algo_tag: u8) -> (Vec<u8>, Vec<u8>) {
        let mut xof = ShakeXof::new_from_seed_and_tag(seed, algo_tag);
        let mut buf = vec![0u8; self.byte_len];
        let scalar = loop {
            xof.squeeze(&mut buf);
            if self.bit_len == 521 {
                // FIPS 186-5 A.2.2 / A.4.2: keep leftmost 521 bits = BigEndian(buf) >> 7
                let mut carry = 0u8;
                for byte_slot in &mut buf {
                    let next_carry = *byte_slot << 1;
                    *byte_slot = (*byte_slot >> 7) | carry;
                    carry = next_carry;
                }
            }
            let cand = Big::from_be_bytes(&buf);
            if !cand.is_zero() && cand.cmp(&self.n) == std::cmp::Ordering::Less {
                break cand;
            }
        };
        let (qx, qy, inf) = self.scalar_mul(&scalar, &self.gx, &self.gy);
        assert!(!inf);
        self.assert_on_curve(&qx, &qy);
        let (_, _, inf_n) = self.scalar_mul(&self.n, &qx, &qy);
        assert!(inf_n, "[n]Q != O");

        let mut pk = Vec::with_capacity(1 + 2 * self.byte_len);
        pk.push(0x04);
        pk.extend_from_slice(&qx.to_be_bytes(self.byte_len));
        pk.extend_from_slice(&qy.to_be_bytes(self.byte_len));
        let sk = scalar.to_be_bytes(self.byte_len);
        (pk, sk)
    }
}

fn p256_curve() -> WeierstrassCurve {
    WeierstrassCurve {
        byte_len: 32,
        bit_len: 256,
        p: Big::from_be_bytes(&hex_decode(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        )),
        b: Big::from_be_bytes(&hex_decode(
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        )),
        n: Big::from_be_bytes(&hex_decode(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        )),
        gx: Big::from_be_bytes(&hex_decode(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        )),
        gy: Big::from_be_bytes(&hex_decode(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        )),
    }
}

fn p384_curve() -> WeierstrassCurve {
    WeierstrassCurve {
        byte_len: 48,
        bit_len: 384,
        p: Big::from_be_bytes(&hex_decode(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        )),
        b: Big::from_be_bytes(&hex_decode(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        )),
        n: Big::from_be_bytes(&hex_decode(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        )),
        gx: Big::from_be_bytes(&hex_decode(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        )),
        gy: Big::from_be_bytes(&hex_decode(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        )),
    }
}

fn p521_curve() -> WeierstrassCurve {
    WeierstrassCurve {
        byte_len: 66,
        bit_len: 521,
        p: Big::from_be_bytes(&hex_decode(
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        )),
        b: Big::from_be_bytes(&hex_decode(
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        )),
        n: Big::from_be_bytes(&hex_decode(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        )),
        gx: Big::from_be_bytes(&hex_decode(
            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        )),
        gy: Big::from_be_bytes(&hex_decode(
            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        )),
    }
}

fn self_test_kats() {
    // 1. RFC 8032 Sec 7.1 TV1 & TV2
    let tv1_seed: [u8; 32] =
        hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .unwrap();
    let tv1_pk = hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(ed25519_keygen(&tv1_seed).0, tv1_pk, "RFC 8032 TV1 failed");

    let tv2_seed: [u8; 32] =
        hex_decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
            .try_into()
            .unwrap();
    let tv2_pk = hex_decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    assert_eq!(ed25519_keygen(&tv2_seed).0, tv2_pk, "RFC 8032 TV2 failed");

    // 2. RFC 6979 A.2.5 (P-256) official keypair KAT
    let curve256 = p256_curve();
    let priv256 = Big::from_be_bytes(&hex_decode(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    ));
    let (x256, y256, inf256) = curve256.scalar_mul(&priv256, &curve256.gx, &curve256.gy);
    assert!(!inf256);
    assert_eq!(
        x256.to_be_bytes(32),
        hex_decode("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
        "RFC 6979 P-256 Ux failed"
    );
    assert_eq!(
        y256.to_be_bytes(32),
        hex_decode("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
        "RFC 6979 P-256 Uy failed"
    );

    // 3. RFC 6979 A.2.6 (P-384) & P-521 official keypair KATs
    let curve384 = p384_curve();
    let priv384 = Big::from_be_bytes(&hex_decode(
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
    ));
    let (x384, y384, inf384) = curve384.scalar_mul(&priv384, &curve384.gx, &curve384.gy);
    assert!(!inf384);
    assert_eq!(
        x384.to_be_bytes(48),
        hex_decode(
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
        ),
        "RFC 6979 P-384 Ux failed"
    );
    assert_eq!(
        y384.to_be_bytes(48),
        hex_decode(
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
        ),
        "RFC 6979 P-384 Uy failed"
    );

    let curve521 = p521_curve();
    let priv521 = Big::from_be_bytes(&hex_decode(
        "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
    ));
    let (x521, y521, inf521) = curve521.scalar_mul(&priv521, &curve521.gx, &curve521.gy);
    assert!(!inf521);
    assert_eq!(
        x521.to_be_bytes(66),
        hex_decode(
            "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4"
        ),
        "RFC 6979 P-521 Ux failed"
    );
    assert_eq!(
        y521.to_be_bytes(66),
        hex_decode(
            "00493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5"
        ),
        "RFC 6979 P-521 Uy failed"
    );
}

fn read_hex_file(path: &Path) -> Vec<u8> {
    fs::read_to_string(path)
        .unwrap()
        .split_whitespace()
        .map(|tok| u8::from_str_radix(tok, 16).unwrap())
        .collect()
}

const MLDSA_Q: i64 = 8_380_417;

fn unpack_bits(bytes: &[u8], width: usize, count: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(count);
    let mut bit_pos = 0usize;
    for _ in 0..count {
        let mut val = 0u32;
        for b in 0..width {
            let idx = bit_pos + b;
            let bit = (bytes[idx / 8] >> (idx % 8)) & 1;
            val |= u32::from(bit) << b;
        }
        bit_pos += width;
        out.push(val);
    }
    out
}

fn fips204_ntt(poly: &mut [i64; 256]) {
    let mut step_m = 0u8;
    let mut len = 128usize;
    while len >= 1 {
        for start in (0..256).step_by(2 * len) {
            step_m += 1;
            let rev = step_m.reverse_bits();
            let mut zeta = 1i64;
            let mut base = 1753i64;
            let mut exp = rev;
            while exp > 0 {
                if (exp & 1) != 0 {
                    zeta = (zeta * base).rem_euclid(MLDSA_Q);
                }
                base = (base * base).rem_euclid(MLDSA_Q);
                exp >>= 1;
            }
            for j in start..(start + len) {
                let term = (zeta * poly[j + len]).rem_euclid(MLDSA_Q);
                poly[j + len] = (poly[j] - term).rem_euclid(MLDSA_Q);
                poly[j] = (poly[j] + term).rem_euclid(MLDSA_Q);
            }
        }
        len >>= 1;
    }
}

fn expand_a_ntt(rho: &[u8], row: u8, col: u8) -> [i64; 256] {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = col;
    seed[33] = row;
    let mut xof = ShakeXof::new(168, &seed);
    let mut out = [0i64; 256];
    let mut idx = 0usize;
    let mut buf = [0u8; 3];
    while idx < 256 {
        xof.squeeze(&mut buf);
        let cand = i64::from(buf[0]) | (i64::from(buf[1]) << 8) | (i64::from(buf[2] & 0x7f) << 16);
        if cand < MLDSA_Q {
            out[idx] = cand;
            idx += 1;
        }
    }
    out
}

fn assert_mldsa_algebraic(
    pk: &[u8],
    sk: &[u8],
    rows_k: usize,
    cols_l: usize,
    eta: i64,
    w_eta: usize,
) {
    assert_eq!(pk.len(), 32 + rows_k * 320);
    let poly_eta_bytes = 32 * w_eta;
    assert_eq!(
        sk.len(),
        128 + (cols_l + rows_k) * poly_eta_bytes + rows_k * 416
    );

    let rho = &pk[0..32];
    assert_eq!(rho, &sk[0..32], "ML-DSA rho mismatch between pk and sk");

    let mut tr_exp = [0u8; 64];
    ShakeXof::new(136, pk).squeeze(&mut tr_exp);
    assert_eq!(&tr_exp[..], &sk[64..128], "ML-DSA tr != SHAKE256(pk, 64)");

    let s1_off = 128;
    let s2_off = s1_off + cols_l * poly_eta_bytes;
    let t0_off = s2_off + rows_k * poly_eta_bytes;

    let mut s1_ntt = vec![[0i64; 256]; cols_l];
    for (col, s1_poly) in s1_ntt.iter_mut().enumerate().take(cols_l) {
        let raw = unpack_bits(
            &sk[s1_off + col * poly_eta_bytes..][..poly_eta_bytes],
            w_eta,
            256,
        );
        for i in 0..256 {
            let coeff = eta - i64::from(raw[i]);
            assert!(
                coeff.abs() <= eta,
                "ML-DSA s1 infinity-norm bound violated: {coeff}"
            );
            s1_poly[i] = coeff.rem_euclid(MLDSA_Q);
        }
        fips204_ntt(s1_poly);
    }

    for row in 0..rows_k {
        let t1_raw = unpack_bits(&pk[32 + row * 320..][..320], 10, 256);
        let s2_raw = unpack_bits(
            &sk[s2_off + row * poly_eta_bytes..][..poly_eta_bytes],
            w_eta,
            256,
        );
        let t0_raw = unpack_bits(&sk[t0_off + row * 416..][..416], 13, 256);

        let mut rhs = [0i64; 256];
        for i in 0..256 {
            let s2_c = eta - i64::from(s2_raw[i]);
            assert!(
                s2_c.abs() <= eta,
                "ML-DSA s2 infinity-norm bound violated: {s2_c}"
            );
            let t0_c = 4096 - i64::from(t0_raw[i]);
            assert!(
                t0_c > -4096 && t0_c <= 4096,
                "ML-DSA t0 range violated: {t0_c}"
            );
            let t_full = (i64::from(t1_raw[i]) << 13) + t0_c;
            rhs[i] = (t_full - s2_c).rem_euclid(MLDSA_Q);
        }
        fips204_ntt(&mut rhs);

        let mut lhs = [0i64; 256];
        let row_u8 = u8::try_from(row).unwrap();
        for (col, s1_col) in s1_ntt.iter().enumerate().take(cols_l) {
            let col_u8 = u8::try_from(col).unwrap();
            let a_hat = expand_a_ntt(rho, row_u8, col_u8);
            for i in 0..256 {
                lhs[i] = (lhs[i] + a_hat[i] * s1_col[i]).rem_euclid(MLDSA_Q);
            }
        }
        assert_eq!(
            lhs, rhs,
            "ML-DSA Module-LWE equation A*s1 + s2 == t1*2^13 + t0 failed at row {row}"
        );
    }
}

fn decompress_ed25519_pubkey(pub_bytes: &[u8], prime: &Big, curve_d: &Big) -> (Big, Big) {
    let mut y_bytes = [0u8; 32];
    y_bytes.copy_from_slice(pub_bytes);
    let x_sign = (y_bytes[31] >> 7) != 0;
    y_bytes[31] &= 0x7f;
    let y_coord = Big::from_le_bytes(&y_bytes);
    assert!(
        y_coord.cmp(prime) == std::cmp::Ordering::Less,
        "Ed25519 non-canonical y >= p"
    );

    // RFC 8032 Sec 5.1.3 point decompression and curve-equation check: -x^2 + y^2 == 1 + d*x^2*y^2
    let y_sq = y_coord.mul_mod(&y_coord, prime);
    let num_u = y_sq.sub_mod(&Big::from_u32(1), prime);
    let den_v = curve_d
        .mul_mod(&y_sq, prime)
        .add_mod(&Big::from_u32(1), prime);
    let v_sq = den_v.mul_mod(&den_v, prime);
    let v_cb = v_sq.mul_mod(&den_v, prime);
    let v_p7 = v_cb.mul_mod(&v_sq, prime).mul_mod(&v_sq, prime);
    let uv7 = num_u.mul_mod(&v_p7, prime);
    let exp = prime.sub_raw(&Big::from_u32(5)).0;
    let mut exp_div8 = Big::zero();
    for i in 0..8 {
        exp_div8.0[i] = (exp.0[i] >> 3) | (if i < 7 { exp.0[i + 1] << 29 } else { 0 });
    }
    let mut x_coord = num_u
        .mul_mod(&v_cb, prime)
        .mul_mod(&uv7.pow_mod(&exp_div8, prime), prime);
    let vx2 = den_v.mul_mod(&x_coord.mul_mod(&x_coord, prime), prime);
    if vx2 != num_u {
        assert_eq!(
            vx2,
            prime.sub_mod(&num_u, prime),
            "Ed25519 point decompression: no square root"
        );
        let pm1 = prime.sub_raw(&Big::from_u32(1)).0;
        let mut exp_quarter = Big::zero();
        for i in 0..8 {
            exp_quarter.0[i] = (pm1.0[i] >> 2) | (if i < 7 { pm1.0[i + 1] << 30 } else { 0 });
        }
        let sqrt_m1 = Big::from_u32(2).pow_mod(&exp_quarter, prime);
        x_coord = x_coord.mul_mod(&sqrt_m1, prime);
    }
    if x_coord.bit(0) != x_sign {
        x_coord = prime.sub_mod(&x_coord, prime);
    }
    let x_sq = x_coord.mul_mod(&x_coord, prime);
    let lhs = y_sq.sub_mod(&x_sq, prime);
    let rhs = Big::from_u32(1).add_mod(&curve_d.mul_mod(&x_sq, prime).mul_mod(&y_sq, prime), prime);
    assert_eq!(
        lhs, rhs,
        "Ed25519 point fails curve equation -x^2 + y^2 = 1 + d*x^2*y^2"
    );
    assert!(
        !(x_coord.is_zero() && y_coord == Big::from_u32(1)),
        "Ed25519 public key is identity"
    );
    (x_coord, y_coord)
}

fn validate_ed25519_keypair(seed: &[u8; 32], raw: &[u8]) {
    assert_eq!(raw.len(), 96, "Ed25519 output length != 96");
    let pub_bytes = &raw[0..32];
    let sec_bytes = &raw[32..96];
    assert_eq!(&sec_bytes[0..32], seed, "Ed25519 sk seed prefix mismatch");
    assert_eq!(
        &sec_bytes[32..64],
        pub_bytes,
        "Ed25519 sk public suffix mismatch"
    );

    let (prime, curve_d, two_d) = ed25519_params();
    let (x_coord, y_coord) = decompress_ed25519_pubkey(pub_bytes, &prime, &curve_d);

    // Prime-order subgroup check: [L]A == (0, 1)
    let order_l = Big::from_be_bytes(&hex_decode(
        "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
    ));
    let pub_pt = (
        x_coord,
        y_coord,
        Big::from_u32(1),
        x_coord.mul_mod(&y_coord, &prime),
    );
    let mut acc_pt = (Big::zero(), Big::from_u32(1), Big::from_u32(1), Big::zero());
    for i in (0..=252).rev() {
        acc_pt = ed25519_add(&acc_pt, &acc_pt, &prime, &two_d);
        if order_l.bit(i) {
            acc_pt = ed25519_add(&acc_pt, &pub_pt, &prime, &two_d);
        }
    }
    let z_inv = acc_pt.2.inv_mod(&prime);
    assert!(
        acc_pt.0.mul_mod(&z_inv, &prime).is_zero(),
        "Ed25519 [L]A.x != 0"
    );
    assert_eq!(
        acc_pt.1.mul_mod(&z_inv, &prime),
        Big::from_u32(1),
        "Ed25519 [L]A.y != 1"
    );

    let (ref_pub, ref_sec) = ed25519_keygen(seed);
    assert_eq!(
        pub_bytes,
        ref_pub.as_slice(),
        "Ed25519 pk mismatch vs RFC 8032 derivation"
    );
    assert_eq!(
        sec_bytes,
        ref_sec.as_slice(),
        "Ed25519 sk mismatch vs RFC 8032 derivation"
    );
}

fn validate_weierstrass_keypair(
    curve: &WeierstrassCurve,
    algo_tag: u8,
    seed: &[u8; 32],
    raw: &[u8],
) {
    let blen = curve.byte_len;
    assert_eq!(
        raw.len(),
        1 + 3 * blen,
        "Weierstrass output length mismatch"
    );
    assert_eq!(raw[0], 0x04, "SEC 1 uncompressed point tag != 0x04");
    let x_slice = &raw[1..=blen];
    let y_slice = &raw[(1 + blen)..=(2 * blen)];
    let d_slice = &raw[(1 + 2 * blen)..=(3 * blen)];
    if curve.bit_len == 521 {
        assert_eq!(x_slice[0] & 0xfe, 0, "P-521 X upper padding bits non-zero");
        assert_eq!(y_slice[0] & 0xfe, 0, "P-521 Y upper padding bits non-zero");
        assert_eq!(d_slice[0] & 0xfe, 0, "P-521 d upper padding bits non-zero");
    }
    let pub_x = Big::from_be_bytes(x_slice);
    let pub_y = Big::from_be_bytes(y_slice);
    let scalar_d = Big::from_be_bytes(d_slice);
    assert!(
        !scalar_d.is_zero() && scalar_d.cmp(&curve.n) == std::cmp::Ordering::Less,
        "Scalar d out of [1, n-1]"
    );
    assert!(pub_x.cmp(&curve.p) == std::cmp::Ordering::Less, "X >= p");
    assert!(pub_y.cmp(&curve.p) == std::cmp::Ordering::Less, "Y >= p");
    curve.assert_on_curve(&pub_x, &pub_y);
    let (_, _, inf_n) = curve.scalar_mul(&curve.n, &pub_x, &pub_y);
    assert!(inf_n, "Subgroup check [n]Q == O failed");
    let (mul_x, mul_y, inf_d) = curve.scalar_mul(&scalar_d, &curve.gx, &curve.gy);
    assert!(
        !inf_d && mul_x == pub_x && mul_y == pub_y,
        "Discrete-log relation [d]G == Q failed"
    );
    let (ref_pub, ref_sec) = curve.keygen(seed, algo_tag);
    assert_eq!(
        &raw[..=(2 * blen)],
        ref_pub.as_slice(),
        "Weierstrass pk mismatch vs FIPS 186-5 A.2.2"
    );
    assert_eq!(
        d_slice,
        ref_sec.as_slice(),
        "Weierstrass sk mismatch vs FIPS 186-5 A.2.2"
    );
}

fn validate_hw_output(algo: u32, seed: &[u8; 32], raw: &[u8]) {
    let msg = b"nix-flake-check hardware key validity challenge";
    let bad_msg = b"nix-flake-check hardware key validity challengE";
    let rnd = [0xA5u8; 32];
    match algo {
        0 => {
            assert_eq!(raw.len(), 1312 + 2560);
            assert_mldsa_algebraic(&raw[..1312], &raw[1312..], 4, 4, 2, 3);
            let vk = ml_dsa_44::MLDSA44VerificationKey::new(raw[..1312].try_into().unwrap());
            let sk = ml_dsa_44::MLDSA44SigningKey::new(raw[1312..].try_into().unwrap());
            let sig = ml_dsa_44::sign(&sk, msg, b"", rnd).unwrap();
            ml_dsa_44::verify(&vk, msg, b"", &sig).expect("ML-DSA-44 hardware key verify failed");
            assert!(
                ml_dsa_44::verify(&vk, bad_msg, b"", &sig).is_err(),
                "ML-DSA-44 accepted tampered msg"
            );
            let exp = ml_dsa_44::generate_key_pair(*seed);
            assert_eq!(&raw[..1312], exp.verification_key.as_slice());
            assert_eq!(&raw[1312..], exp.signing_key.as_slice());
        }
        1 => {
            assert_eq!(raw.len(), 1952 + 4032);
            assert_mldsa_algebraic(&raw[..1952], &raw[1952..], 6, 5, 4, 4);
            let vk = ml_dsa_65::MLDSA65VerificationKey::new(raw[..1952].try_into().unwrap());
            let sk = ml_dsa_65::MLDSA65SigningKey::new(raw[1952..].try_into().unwrap());
            let sig = ml_dsa_65::sign(&sk, msg, b"", rnd).unwrap();
            ml_dsa_65::verify(&vk, msg, b"", &sig).expect("ML-DSA-65 hardware key verify failed");
            assert!(
                ml_dsa_65::verify(&vk, bad_msg, b"", &sig).is_err(),
                "ML-DSA-65 accepted tampered msg"
            );
            let exp = ml_dsa_65::generate_key_pair(*seed);
            assert_eq!(&raw[..1952], exp.verification_key.as_slice());
            assert_eq!(&raw[1952..], exp.signing_key.as_slice());
        }
        2 => {
            assert_eq!(raw.len(), 2592 + 4896);
            assert_mldsa_algebraic(&raw[..2592], &raw[2592..], 8, 7, 2, 3);
            let vk = ml_dsa_87::MLDSA87VerificationKey::new(raw[..2592].try_into().unwrap());
            let sk = ml_dsa_87::MLDSA87SigningKey::new(raw[2592..].try_into().unwrap());
            let sig = ml_dsa_87::sign(&sk, msg, b"", rnd).unwrap();
            ml_dsa_87::verify(&vk, msg, b"", &sig).expect("ML-DSA-87 hardware key verify failed");
            assert!(
                ml_dsa_87::verify(&vk, bad_msg, b"", &sig).is_err(),
                "ML-DSA-87 accepted tampered msg"
            );
            let exp = ml_dsa_87::generate_key_pair(*seed);
            assert_eq!(&raw[..2592], exp.verification_key.as_slice());
            assert_eq!(&raw[2592..], exp.signing_key.as_slice());
        }
        3 => validate_ed25519_keypair(seed, raw),
        4 => validate_weierstrass_keypair(&p256_curve(), 4, seed, raw),
        5 => validate_weierstrass_keypair(&p384_curve(), 5, seed, raw),
        6 => validate_weierstrass_keypair(&p521_curve(), 6, seed, raw),
        _ => panic!("Unsupported algo {algo}"),
    }
    println!(
        "VALIDATED algo {algo} ({} B): algebraic point/ring equations, subgroup order, KAT, and roundtrip OK",
        raw.len()
    );
}

fn write_hex_lines(path: &Path, pk: &[u8], sk: &[u8]) {
    let mut s = String::with_capacity((pk.len() + sk.len()) * 3);
    for &b in pk.iter().chain(sk.iter()) {
        writeln!(s, "{b:02x}").unwrap();
    }
    fs::write(path, s).unwrap();
}

fn generate_golden_files(out_dir: &Path) {
    fs::create_dir_all(out_dir).unwrap();

    let mut seed = [0u8; 32];
    for (i, slot) in seed.iter_mut().enumerate() {
        let idx = u8::try_from(i).unwrap();
        *slot = 0x42u8.wrapping_add(idx.wrapping_mul(17));
    }
    write_hex_lines(&out_dir.join("seed.hex"), &seed, &[]);

    let msg = b"iCE40UP5K hardware keygen verification";
    let sign_rnd = [0x55u8; 32];

    let kp44 = ml_dsa_44::generate_key_pair(seed);
    let sig44 = ml_dsa_44::sign(&kp44.signing_key, msg, b"", sign_rnd).unwrap();
    ml_dsa_44::verify(&kp44.verification_key, msg, b"", &sig44).unwrap();
    write_hex_lines(
        &out_dir.join("algo0_mldsa44.hex"),
        kp44.verification_key.as_slice(),
        kp44.signing_key.as_slice(),
    );
    println!(
        "algo 0 (ML-DSA-44): pk={}B sk={}B total={}B [sign+verify OK]",
        kp44.verification_key.as_slice().len(),
        kp44.signing_key.as_slice().len(),
        kp44.verification_key.as_slice().len() + kp44.signing_key.as_slice().len()
    );

    let kp65 = ml_dsa_65::generate_key_pair(seed);
    let sig65 = ml_dsa_65::sign(&kp65.signing_key, msg, b"", sign_rnd).unwrap();
    ml_dsa_65::verify(&kp65.verification_key, msg, b"", &sig65).unwrap();
    write_hex_lines(
        &out_dir.join("algo1_mldsa65.hex"),
        kp65.verification_key.as_slice(),
        kp65.signing_key.as_slice(),
    );
    println!(
        "algo 1 (ML-DSA-65): pk={}B sk={}B total={}B [sign+verify OK]",
        kp65.verification_key.as_slice().len(),
        kp65.signing_key.as_slice().len(),
        kp65.verification_key.as_slice().len() + kp65.signing_key.as_slice().len()
    );

    let kp87 = ml_dsa_87::generate_key_pair(seed);
    let sig87 = ml_dsa_87::sign(&kp87.signing_key, msg, b"", sign_rnd).unwrap();
    ml_dsa_87::verify(&kp87.verification_key, msg, b"", &sig87).unwrap();
    write_hex_lines(
        &out_dir.join("algo2_mldsa87.hex"),
        kp87.verification_key.as_slice(),
        kp87.signing_key.as_slice(),
    );
    println!(
        "algo 2 (ML-DSA-87): pk={}B sk={}B total={}B [sign+verify OK]",
        kp87.verification_key.as_slice().len(),
        kp87.signing_key.as_slice().len(),
        kp87.verification_key.as_slice().len() + kp87.signing_key.as_slice().len()
    );

    for (algo_num, label, file_name, (pk, sk)) in [
        (3, "Ed25519", "algo3_ed25519.hex", ed25519_keygen(&seed)),
        (4, "P-256", "algo4_p256.hex", p256_curve().keygen(&seed, 4)),
        (5, "P-384", "algo5_p384.hex", p384_curve().keygen(&seed, 5)),
        (6, "P-521", "algo6_p521.hex", p521_curve().keygen(&seed, 6)),
    ] {
        write_hex_lines(&out_dir.join(file_name), &pk, &sk);
        println!(
            "algo {algo_num} ({label}): pk={}B sk={}B total={}B",
            pk.len(),
            sk.len(),
            pk.len() + sk.len()
        );
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 {
        match args[1].as_str() {
            "--gen-circt-core" => {
                mlir_builder::run_gen_circt_core_cli(&args[2..]);
                return;
            }
            "--build-rom" => {
                elf_rom::run_build_rom_cli(&args[2..]);
                return;
            }
            "--check-pnr" => {
                checks::run_check_pnr_cli(&args[2..]);
                return;
            }
            "--check-stack" => {
                checks::run_check_stack_cli(&args[2..]);
                return;
            }
            "--validate" => {
                assert_eq!(
                    args.len(),
                    5,
                    "Usage: ml-dsa-87-kernel --validate <algo> <64-char-seed-hex> <key_hex_file>"
                );
                self_test_kats();
                let algo: u32 = args[2].parse().unwrap();
                let seed_vec = hex_decode(&args[3]);
                let seed: [u8; 32] = seed_vec.try_into().expect("Expected 32-byte seed hex");
                let raw = read_hex_file(Path::new(&args[4]));
                validate_hw_output(algo, &seed, &raw);
                return;
            }
            _ => {}
        }
    }

    self_test_kats();
    println!("KAT self-tests PASSED (RFC 8032 Ed25519 + RFC 6979 P-256/P-384/P-521).");
    let out_dir = if args.len() >= 3 && args[1] == "--gen-golden" {
        Path::new(&args[2]).to_path_buf()
    } else if args.len() > 1 {
        Path::new(&args[1]).to_path_buf()
    } else {
        Path::new("build/golden").to_path_buf()
    };
    generate_golden_files(&out_dir);
}
