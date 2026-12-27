//! 16-bit CIRCT microcode assembler, procedural outliner, and data ROM builder.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use crate::circt_core::{
    OP_ALU_IMM, OP_ALU_REG, OP_BIT, OP_BR_REL, OP_BYTE, OP_CALL, OP_DJNZ, OP_JMP, OP_LD32,
    OP_MAC_ROT, OP_MISC, OP_MOV11, OP_SET_IDX, OP_ST32,
};

// Condition codes for OP_BR_REL (cmd16[10:7], cmd16[11] = invert).
pub const C_Z: u16 = 0;
pub const C_CY: u16 = 1;
pub const C_NEG: u16 = 2;
pub const C_H_CT: u16 = 4;
pub const C_H_BLIND: u16 = 5;
pub const C_H_BOOL: u16 = 6;
pub const C_H_ARITH: u16 = 7;
pub const C_H_FAULT: u16 = 8;
pub const C_ALGO0: u16 = 9;
pub const C_ALGO1: u16 = 10;
pub const C_ALGO2: u16 = 11;
pub const C_ALGO3: u16 = 12;
pub const C_ALGO4: u16 = 13;
pub const C_ALGO5: u16 = 14;
pub const C_ALGO6: u16 = 15;

// ECC field register indices (0..15).
pub const R_P: usize = 0;
pub const R_GX: usize = 1;
pub const R_GY: usize = 2;
pub const R_GZ: usize = 3;
pub const R_GT: usize = 4;
pub const R_QX: usize = 5;
pub const R_QY: usize = 6;
pub const R_QZ: usize = 7;
pub const R_QT: usize = 8;
pub const R_BX: usize = 9;
pub const R_BY: usize = 10;
pub const R_BZ: usize = 11;
pub const R_BT: usize = 12;
pub const R_C: usize = 13;
pub const R_T0: usize = 14;
pub const R_T1: usize = 15;
pub const R_T2: usize = R_GT;
pub const R_T3: usize = R_QT;
pub const R_T4: usize = R_BT;
pub const R_N: usize = R_T1;

pub const F_END: u16 = 0xFFFF;

pub const fn fop(op: usize, d: usize, a: usize, b: usize) -> u16 {
    let word = ((op & 3) << 12) | ((d & 15) << 8) | ((a & 15) << 4) | (b & 15);
    let bytes = word.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

pub const fn f_add(d: usize, a: usize, b: usize) -> u16 {
    fop(0, d, a, b)
}

pub const fn f_sub(d: usize, a: usize, b: usize) -> u16 {
    fop(1, d, a, b)
}

pub const fn f_mul(d: usize, a: usize, b: usize) -> u16 {
    fop(2, d, a, b)
}

pub const fn f_inv(d: usize) -> u16 {
    fop(3, d, d, 0)
}

const RET16: u16 = (OP_MISC << 12) | (5 << 9) | 4;
const DONE16: u16 = (OP_MISC << 12) | (5 << 9);
const FAULT16: u16 = (OP_MISC << 12) | (5 << 9) | 1;

#[inline]
fn u16_checked(val: usize) -> u16 {
    u16::try_from(val).unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Parcel {
    Raw(u16),
    Tgt { op4: u16, tgt: String },
    Br { cond: u16, inv: bool, tgt: String },
}

fn is_hard_stop(p: &Parcel) -> bool {
    matches!(p, Parcel::Raw(w) if *w == RET16 || *w == DONE16 || *w == FAULT16)
}

fn can_outline_op(p: &Parcel) -> bool {
    match p {
        Parcel::Raw(w) => {
            if *w == RET16 || *w == DONE16 || *w == FAULT16 {
                return false;
            }
            let op = (*w >> 12) & 0xF;
            op != OP_JMP && op != OP_CALL && op != OP_DJNZ && op != OP_BR_REL
        }
        Parcel::Tgt { op4, .. } => *op4 == OP_CALL,
        Parcel::Br { .. } => false,
    }
}

/// Insertion-ordered map that preserves first-seen key order for deterministic outlining.
struct InsertionMap<K, V> {
    entries: Vec<(K, V)>,
    index: HashMap<K, usize>,
}

impl<K: Clone + Eq + Hash, V: Default> InsertionMap<K, V> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: HashMap::new(),
        }
    }

    fn get_or_default(&mut self, key: K) -> &mut V {
        if let Some(&idx) = self.index.get(&key) {
            return &mut self.entries[idx].1;
        }
        let idx = self.entries.len();
        self.entries.push((key.clone(), V::default()));
        self.index.insert(key, idx);
        &mut self.entries[idx].1
    }
}

struct OutlineChoice {
    seq: Vec<Parcel>,
    occs: Vec<usize>,
    is_tail: bool,
    term: Parcel,
}

/// Assembler for 16-bit CIRCT state-table parcels.
pub struct UAsm16 {
    ram_zp_base: usize,
    parcels: Vec<Parcel>,
    labels: HashMap<String, usize>,
}

impl UAsm16 {
    pub fn new(ram_zp_base: usize) -> Self {
        Self {
            ram_zp_base,
            parcels: Vec::new(),
            labels: HashMap::new(),
        }
    }

    pub fn label(&mut self, name: &str) {
        assert!(!self.labels.contains_key(name), "Duplicate label: {name}");
        self.labels.insert(name.to_string(), self.parcels.len());
    }

    pub fn emit16(&mut self, val16: u16) {
        self.parcels.push(Parcel::Raw(val16));
    }

    pub fn emit_tgt(&mut self, op4: u16, tgt: &str) {
        self.parcels.push(Parcel::Tgt {
            op4,
            tgt: tgt.to_string(),
        });
    }

    fn zp_off7(&self, addr: usize) -> u16 {
        if addr < 64 {
            return u16_checked(addr);
        }
        assert!(
            addr >= self.ram_zp_base && addr - self.ram_zp_base < 64,
            "Addr 0x{:x} outside ROM[0..63] / RAM_ZP[0..63] (zp=0x{:x})",
            addr,
            self.ram_zp_base
        );
        0x40 | u16_checked(addr - self.ram_zp_base)
    }

    // Flow control.
    pub fn jmp(&mut self, tgt: &str) {
        self.emit_tgt(OP_JMP, tgt);
    }

    pub fn call(&mut self, tgt: &str) {
        self.emit_tgt(OP_CALL, tgt);
    }

    pub fn djnz(&mut self, tgt: &str) {
        self.emit_tgt(OP_DJNZ, tgt);
    }

    pub fn skip_if(&mut self, cond: u16, inv: bool) {
        assert!(cond <= 15);
        let inv_bit = u16::from(inv);
        self.emit16((OP_BR_REL << 12) | (inv_bit << 11) | (cond << 7) | 2);
    }

    pub fn br(&mut self, cond: u16, tgt: &str, inv: bool) {
        assert!(cond <= 15);
        self.parcels.push(Parcel::Br {
            cond,
            inv,
            tgt: tgt.to_string(),
        });
    }

    // Immediate and 10-bit index setup.
    pub fn set_i0(&mut self, imm10: usize) {
        assert!(imm10 <= 0x3FF);
        self.emit16((OP_SET_IDX << 12) | u16_checked(imm10));
    }

    pub fn set_i1(&mut self, imm10: usize) {
        assert!(imm10 <= 0x3FF);
        self.emit16((OP_SET_IDX << 12) | (1 << 11) | u16_checked(imm10));
    }

    pub fn set_cnt(&mut self, imm9: usize) {
        assert!(imm9 <= 511);
        self.emit16((OP_MISC << 12) | (3 << 9) | u16_checked(imm9));
    }

    pub fn mov_imm(&mut self, imm11: usize) {
        assert!(imm11 <= 0x7FF);
        if imm11 <= 255 {
            self.emit16((OP_ALU_IMM << 12) | u16_checked(imm11));
        } else {
            self.emit16((OP_MOV11 << 12) | u16_checked(imm11));
        }
    }

    pub fn add_i0(&mut self, dst: usize, delta: i32) {
        assert!(dst <= 2 && (-64..=63).contains(&delta));
        let delta7 = u16::try_from(delta.cast_unsigned() & 0x7F).unwrap();
        self.emit16((OP_MISC << 12) | (u16_checked(dst) << 7) | delta7);
    }

    pub fn add_i1(&mut self, dst: usize, delta: i32) {
        assert!(dst <= 2 && (-64..=63).contains(&delta));
        let delta7 = u16::try_from(delta.cast_unsigned() & 0x7F).unwrap();
        self.emit16((OP_MISC << 12) | (1 << 9) | (u16_checked(dst) << 7) | delta7);
    }

    pub fn acc_to_i0(&mut self) {
        self.emit16((OP_MISC << 12) | (2 << 9) | 4);
    }

    pub fn acc_to_i1(&mut self) {
        self.emit16((OP_MISC << 12) | (2 << 9) | 5);
    }

    pub fn acc_to_cnt(&mut self) {
        self.emit16((OP_MISC << 12) | (2 << 9) | 6);
    }

    // 32-bit memory loads and stores.
    fn mem32(&mut self, op4: u16, sub: u16, addr_or_off: usize, am: u16) {
        let off7 = if am == 0 {
            self.zp_off7(addr_or_off)
        } else if am == 1 || am == 2 {
            assert!(addr_or_off <= 127);
            u16_checked(addr_or_off)
        } else {
            assert!(am == 3 && addr_or_off == 0);
            0
        };
        self.emit16((op4 << 12) | (sub << 9) | (am << 7) | off7);
    }

    pub fn ld_acc(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 0, a, am);
    }

    pub fn ld_mulb(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 1, a, am);
    }

    pub fn ld_add72(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 3, a, am);
    }

    pub fn ld_add32(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 4, a, am);
    }

    pub fn ld_sub32(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 5, a, am);
    }

    pub fn ld_adc32(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 6, a, am);
    }

    pub fn ld_sbc32(&mut self, a: usize, am: u16) {
        self.mem32(OP_LD32, 7, a, am);
    }

    pub fn st32(&mut self, a: usize, am: u16) {
        self.mem32(OP_ST32, 0, a, am);
    }

    pub fn st32_shr(&mut self, a: usize, am: u16) {
        self.mem32(OP_ST32, 1, a, am);
    }

    // Byte and halfword memory operations.
    pub fn ld_byte_i0(&mut self, boff7: usize) {
        assert!(boff7 <= 127);
        self.emit16((OP_BYTE << 12) | (1 << 7) | u16_checked(boff7));
    }

    pub fn st_byte_i0(&mut self, boff7: usize) {
        assert!(boff7 <= 127);
        self.emit16((OP_BYTE << 12) | (1 << 9) | (1 << 7) | u16_checked(boff7));
    }

    pub fn ld_byte_i01(&mut self) {
        self.emit16((OP_BYTE << 12) | (3 << 7));
    }

    pub fn st_byte_i01(&mut self) {
        self.emit16((OP_BYTE << 12) | (1 << 9) | (3 << 7));
    }

    pub fn ld_half16_i10(&mut self) {
        self.emit16((OP_BYTE << 12) | (2 << 9));
    }

    // ALU immediate (0..255).
    fn alu_i(&mut self, sub: u16, imm8: usize) {
        assert!(imm8 <= 255, "ALU imm8 out of range: {imm8}");
        self.emit16((OP_ALU_IMM << 12) | (sub << 9) | u16_checked(imm8));
    }

    pub fn add_imm(&mut self, v: usize) {
        self.alu_i(1, v);
    }

    pub fn sub_imm(&mut self, v: usize) {
        self.alu_i(2, v);
    }

    pub fn cmov_imm(&mut self, v: usize) {
        self.alu_i(4, v);
    }

    pub fn csub_imm(&mut self, v: usize) {
        self.alu_i(6, v);
    }

    // ALU register (src: 1=mul_b, 2=opa_lo, 3=idx0).
    fn alu_r(&mut self, sub: u16, src: u16, sbc: u16) {
        self.emit16((OP_ALU_REG << 12) | (sub << 9) | (sbc << 8) | (src & 3));
    }

    pub fn mov_mulb(&mut self) {
        self.alu_r(0, 1, 0);
    }

    pub fn mov_opa(&mut self) {
        self.alu_r(0, 2, 0);
    }

    pub fn mov_i0(&mut self) {
        self.alu_r(0, 3, 0);
    }

    pub fn add_mulb(&mut self) {
        self.alu_r(1, 1, 0);
    }

    pub fn sub_mulb(&mut self) {
        self.alu_r(2, 1, 0);
    }

    pub fn neg_mulb(&mut self) {
        self.alu_r(3, 1, 0);
    }

    pub fn cmov_mulb(&mut self) {
        self.alu_r(4, 1, 0);
    }

    pub fn cadd_mulb(&mut self) {
        self.alu_r(5, 1, 0);
    }

    pub fn csub_mulb(&mut self) {
        self.alu_r(6, 1, 0);
    }

    pub fn adc_mulb(&mut self) {
        self.alu_r(7, 1, 0);
    }

    // Bitwise logic.
    pub fn xor_imm(&mut self, v: usize) {
        assert!(v <= 255);
        self.emit16((OP_BIT << 12) | u16_checked(v));
    }

    pub fn and_imm(&mut self, v: usize) {
        assert!(v <= 255);
        self.emit16((OP_BIT << 12) | (1 << 9) | u16_checked(v));
    }

    pub fn or_imm(&mut self, v: usize) {
        assert!(v <= 255);
        self.emit16((OP_BIT << 12) | (2 << 9) | u16_checked(v));
    }

    pub fn xor_mulb(&mut self) {
        self.emit16((OP_BIT << 12) | (1 << 8) | 1);
    }

    pub fn xor_opa(&mut self) {
        self.emit16((OP_BIT << 12) | (1 << 8) | 2);
    }

    pub fn and_mulb(&mut self) {
        self.emit16((OP_BIT << 12) | (1 << 9) | (1 << 8) | 1);
    }

    pub fn or_mulb(&mut self) {
        self.emit16((OP_BIT << 12) | (2 << 9) | (1 << 8) | 1);
    }

    // MAC and rotator/shifter.
    pub fn mac_init(&mut self) {
        self.emit16(OP_MAC_ROT << 12);
    }

    pub fn rotl64_imm(&mut self, amt: usize) {
        self.emit16((OP_MAC_ROT << 12) | (2 << 9) | u16_checked(amt & 63));
    }

    pub fn rotl64_acc(&mut self) {
        self.emit16((OP_MAC_ROT << 12) | (2 << 9) | (1 << 8));
    }

    pub fn shlu64_acc(&mut self) {
        self.emit16((OP_MAC_ROT << 12) | (3 << 9) | (1 << 8));
    }

    pub fn shr32_imm(&mut self, r: usize) {
        assert!((1..=31).contains(&r));
        self.emit16((OP_MAC_ROT << 12) | (4 << 9) | u16_checked((64 - r) & 63));
    }

    pub fn shl32_imm(&mut self, r: usize) {
        assert!((1..=31).contains(&r));
        self.emit16((OP_MAC_ROT << 12) | (5 << 9) | u16_checked(r & 63));
    }

    // Transfers and carry operations.
    pub fn push_opa(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9));
    }

    pub fn zext_opa(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | 1);
    }

    pub fn set_mulb(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | 3);
    }

    pub fn shr_acc32(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | 4);
    }

    pub fn lsb_to_carry(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | 7);
    }

    pub fn inv_carry(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | (1 << 3) | 7);
    }

    pub fn msb_to_carry(&mut self) {
        self.emit16((OP_MISC << 12) | (4 << 9) | (2 << 3) | 7);
    }

    pub fn set_carry(&mut self, c: usize) {
        self.emit16((OP_MISC << 12) | (4 << 9) | (u16_checked(c & 1) << 5) | (3 << 3) | 7);
    }

    // System and return operations.
    pub fn done(&mut self) {
        self.emit16((OP_MISC << 12) | (5 << 9));
    }

    pub fn fault(&mut self) {
        self.emit16((OP_MISC << 12) | (5 << 9) | 1);
    }

    pub fn emit_acc(&mut self) {
        self.emit16((OP_MISC << 12) | (5 << 9) | 2);
    }

    pub fn read_lfsr(&mut self) {
        self.emit16((OP_MISC << 12) | (5 << 9) | 3);
    }

    pub fn ret(&mut self) {
        self.emit16((OP_MISC << 12) | (5 << 9) | 4);
    }

    fn compute_caller_depths(&self) -> Vec<i32> {
        let n = self.parcels.len();
        let mut depth = vec![-1i32; n];
        depth[self.labels["ENTRY"]] = 0;
        let mut changed = true;
        while changed {
            changed = false;
            for (i, p) in self.parcels.iter().enumerate() {
                let d = depth[i];
                if d < 0 || is_hard_stop(p) {
                    continue;
                }
                match p {
                    Parcel::Br { tgt, .. } => {
                        let t = self.labels[tgt];
                        if d > depth[t] {
                            depth[t] = d;
                            changed = true;
                        }
                        if i + 1 < n && d > depth[i + 1] {
                            depth[i + 1] = d;
                            changed = true;
                        }
                    }
                    Parcel::Tgt { op4, tgt } => {
                        let t = self.labels[tgt];
                        if (*op4 == OP_JMP || *op4 == OP_DJNZ) && d > depth[t] {
                            depth[t] = d;
                            changed = true;
                        } else if *op4 == OP_CALL && d + 1 > depth[t] {
                            depth[t] = d + 1;
                            changed = true;
                        }
                        if (*op4 == OP_DJNZ || *op4 == OP_CALL) && i + 1 < n && d > depth[i + 1] {
                            depth[i + 1] = d;
                            changed = true;
                        }
                    }
                    Parcel::Raw(w) => {
                        let op = (*w >> 12) & 0xF;
                        if op == OP_BR_REL {
                            for nx in [i + 1, i + 2] {
                                if nx < n && d > depth[nx] {
                                    depth[nx] = d;
                                    changed = true;
                                }
                            }
                        } else if i + 1 < n && d > depth[i + 1] {
                            depth[i + 1] = d;
                            changed = true;
                        }
                    }
                }
            }
        }
        depth
    }

    fn compute_call_heights(&self) -> Vec<i32> {
        let n = self.parcels.len();
        let mut height = vec![0i32; n];
        let mut changed = true;
        while changed {
            changed = false;
            for i in (0..n).rev() {
                let p = &self.parcels[i];
                if is_hard_stop(p) {
                    continue;
                }
                let mut h = height[i];
                match p {
                    Parcel::Br { tgt, .. } => {
                        h = h.max(height[self.labels[tgt]]);
                        if i + 1 < n {
                            h = h.max(height[i + 1]);
                        }
                    }
                    Parcel::Tgt { op4, tgt } => {
                        if *op4 == OP_JMP {
                            h = h.max(height[self.labels[tgt]]);
                        } else if *op4 == OP_DJNZ {
                            h = h.max(height[self.labels[tgt]]);
                            if i + 1 < n {
                                h = h.max(height[i + 1]);
                            }
                        } else if *op4 == OP_CALL {
                            h = h.max(1 + height[self.labels[tgt]]);
                            if i + 1 < n {
                                h = h.max(height[i + 1]);
                            }
                        }
                    }
                    Parcel::Raw(w) => {
                        let op = (*w >> 12) & 0xF;
                        if op == OP_BR_REL {
                            if i + 1 < n {
                                h = h.max(height[i + 1]);
                            }
                            if i + 2 < n {
                                h = h.max(height[i + 2]);
                            }
                        } else if i + 1 < n {
                            h = h.max(height[i + 1]);
                        }
                    }
                }
                if h > height[i] {
                    height[i] = h;
                    changed = true;
                }
            }
        }
        height
    }

    fn seq_call_height(&self, seq_slice: &[Parcel], height: &[i32]) -> i32 {
        let mut seq_call_h = 0i32;
        for x in seq_slice {
            if let Parcel::Tgt { op4, tgt } = x {
                if *op4 == OP_CALL {
                    seq_call_h = seq_call_h.max(1 + height[self.labels[tgt]]);
                }
            }
        }
        seq_call_h
    }

    fn find_best_outline(&self, depth: &[i32], height: &[i32]) -> Option<OutlineChoice> {
        let n = self.parcels.len();
        let mut after_skip = HashSet::new();
        for (i, p) in self.parcels.iter().enumerate() {
            if let Parcel::Raw(w) = p {
                if ((*w >> 12) & 0xF) == OP_BR_REL {
                    after_skip.insert(i + 1);
                }
            }
        }
        let lbl_positions: HashSet<usize> = self.labels.values().copied().collect();

        let mut best_gain: i64 = 0;
        let mut best: Option<OutlineChoice> = None;

        for slen in (2..=16).rev() {
            // Zero-stack-depth tail-merging: <seq> + <RET | JMP> -> JMP _TAIL
            let mut tail_map: InsertionMap<(Vec<Parcel>, Parcel), Vec<usize>> = InsertionMap::new();
            if n > slen {
                for i in 0..(n - slen) {
                    if after_skip.contains(&i) || depth[i] < 0 {
                        continue;
                    }
                    if (1..=slen).any(|off| {
                        lbl_positions.contains(&(i + off)) || after_skip.contains(&(i + off))
                    }) {
                        continue;
                    }
                    let term = &self.parcels[i + slen];
                    let is_tail_term = matches!(term, Parcel::Raw(w) if *w == RET16)
                        || matches!(term, Parcel::Tgt { op4, .. } if *op4 == OP_JMP);
                    let seq_slice = &self.parcels[i..(i + slen)];
                    if !is_tail_term || !seq_slice.iter().all(can_outline_op) {
                        continue;
                    }
                    if depth[i] + self.seq_call_height(seq_slice, height) > 3 {
                        continue;
                    }
                    let lst = tail_map.get_or_default((seq_slice.to_vec(), term.clone()));
                    if lst.is_empty() || i > lst[lst.len() - 1] + slen {
                        lst.push(i);
                    }
                }
            }
            for ((seq, term), occs) in tail_map.entries {
                let gain =
                    i64::try_from(occs.len() * slen).unwrap() - i64::try_from(slen + 1).unwrap();
                if gain > best_gain {
                    best_gain = gain;
                    best = Some(OutlineChoice {
                        seq,
                        occs,
                        is_tail: true,
                        term,
                    });
                }
            }

            // Call-depth-verified subroutine outlining: <seq> -> CALL _THUNK
            let mut occ_map: InsertionMap<Vec<Parcel>, Vec<usize>> = InsertionMap::new();
            if n >= slen {
                for i in 0..=(n - slen) {
                    if after_skip.contains(&i) || depth[i] < 0 {
                        continue;
                    }
                    if (1..slen).any(|off| {
                        lbl_positions.contains(&(i + off)) || after_skip.contains(&(i + off))
                    }) {
                        continue;
                    }
                    let seq_slice = &self.parcels[i..(i + slen)];
                    if !seq_slice.iter().all(can_outline_op) {
                        continue;
                    }
                    if depth[i] + 1 + self.seq_call_height(seq_slice, height) > 3 {
                        continue;
                    }
                    let lst = occ_map.get_or_default(seq_slice.to_vec());
                    if lst.is_empty() || i >= lst[lst.len() - 1] + slen {
                        lst.push(i);
                    }
                }
            }
            for (seq, occs) in occ_map.entries {
                let gain = i64::try_from(occs.len() * (slen - 1)).unwrap()
                    - i64::try_from(slen + 1).unwrap();
                if gain > best_gain {
                    best_gain = gain;
                    best = Some(OutlineChoice {
                        seq,
                        occs,
                        is_tail: false,
                        term: Parcel::Raw(RET16),
                    });
                }
            }
        }
        best
    }

    fn apply_outline(&mut self, choice: OutlineChoice, thunk_id: usize) {
        let n = self.parcels.len();
        let tname = if choice.is_tail {
            format!("_TAIL_{thunk_id}")
        } else {
            format!("_THUNK_{thunk_id}")
        };
        let rep_len = choice.seq.len() + usize::from(choice.is_tail);
        let rep_op = if choice.is_tail { OP_JMP } else { OP_CALL };
        let occ_set: HashSet<usize> = choice.occs.into_iter().collect();

        let mut inv_lbl: HashMap<usize, Vec<String>> = HashMap::new();
        for (nm, &pos) in &self.labels {
            inv_lbl.entry(pos).or_default().push(nm.clone());
        }

        let mut new_p = Vec::with_capacity(n);
        let mut new_lbl = HashMap::with_capacity(self.labels.len() + 1);
        let mut i = 0usize;
        while i < n {
            if let Some(names) = inv_lbl.get(&i) {
                for nm in names {
                    new_lbl.insert(nm.clone(), new_p.len());
                }
            }
            if occ_set.contains(&i) {
                new_p.push(Parcel::Tgt {
                    op4: rep_op,
                    tgt: tname.clone(),
                });
                i += rep_len;
            } else {
                new_p.push(self.parcels[i].clone());
                i += 1;
            }
        }
        if let Some(names) = inv_lbl.get(&n) {
            for nm in names {
                new_lbl.insert(nm.clone(), new_p.len());
            }
        }
        new_lbl.insert(tname, new_p.len());
        new_p.extend(choice.seq);
        new_p.push(choice.term);
        self.parcels = new_p;
        self.labels = new_lbl;
    }

    fn outline(&mut self) {
        let mut thunk_id = 0usize;
        loop {
            let depth = self.compute_caller_depths();
            let height = self.compute_call_heights();
            let Some(choice) = self.find_best_outline(&depth, &height) else {
                break;
            };
            thunk_id += 1;
            self.apply_outline(choice, thunk_id);
        }
    }

    fn resolve_branch_positions(&self) -> (HashMap<String, usize>, HashSet<usize>) {
        let mut long_brs: HashSet<usize> = HashSet::new();
        let pos_map = loop {
            let mut pos_map: HashMap<String, usize> = HashMap::with_capacity(self.labels.len());
            let mut cur = 0usize;
            let mut lbl_at_idx: HashMap<usize, Vec<&str>> = HashMap::new();
            for (name, &orig_idx) in &self.labels {
                lbl_at_idx.entry(orig_idx).or_default().push(name.as_str());
            }
            for (idx, p) in self.parcels.iter().enumerate() {
                if let Some(names) = lbl_at_idx.get(&idx) {
                    for &nm in names {
                        pos_map.insert(nm.to_string(), cur);
                    }
                }
                cur += if matches!(p, Parcel::Br { .. }) && long_brs.contains(&idx) {
                    2
                } else {
                    1
                };
            }
            if let Some(names) = lbl_at_idx.get(&self.parcels.len()) {
                for &nm in names {
                    pos_map.insert(nm.to_string(), cur);
                }
            }

            let mut changed = false;
            let mut cur = 0usize;
            for (idx, p) in self.parcels.iter().enumerate() {
                if let Parcel::Br { tgt, .. } = p {
                    if !long_brs.contains(&idx) {
                        let tval = i64::try_from(pos_map[tgt]).unwrap();
                        let rel = tval - i64::try_from(cur).unwrap();
                        if !(-64..=63).contains(&rel) {
                            long_brs.insert(idx);
                            changed = true;
                        }
                    }
                }
                cur += if matches!(p, Parcel::Br { .. }) && long_brs.contains(&idx) {
                    2
                } else {
                    1
                };
            }
            if !changed {
                break pos_map;
            }
        };
        (pos_map, long_brs)
    }

    pub fn assemble_parcels(
        &mut self,
        ucode_cap: usize,
    ) -> (Vec<u16>, usize, HashMap<String, usize>) {
        self.outline();
        let (pos_map, long_brs) = self.resolve_branch_positions();

        let mut resolved = Vec::with_capacity(self.parcels.len() + long_brs.len());
        let mut cur = 0usize;
        for (idx, p) in self.parcels.iter().enumerate() {
            match p {
                Parcel::Br { cond, inv, tgt } => {
                    let tval = pos_map[tgt];
                    if long_brs.contains(&idx) {
                        let not_inv = u16::from(!*inv);
                        resolved.push((OP_BR_REL << 12) | (not_inv << 11) | (*cond << 7) | 2);
                        assert!(tval < 2048);
                        resolved.push((OP_JMP << 12) | u16_checked(tval));
                        cur += 2;
                    } else {
                        let rel_i64 = i64::try_from(tval).unwrap() - i64::try_from(cur).unwrap();
                        let rel = u16::try_from(rel_i64.cast_unsigned() & 0x7F).unwrap();
                        let inv_bit = u16::from(*inv);
                        resolved.push((OP_BR_REL << 12) | (inv_bit << 11) | (*cond << 7) | rel);
                        cur += 1;
                    }
                }
                Parcel::Tgt { op4, tgt } => {
                    let tval = pos_map[tgt];
                    assert!(tval < 2048);
                    resolved.push((*op4 << 12) | u16_checked(tval));
                    cur += 1;
                }
                Parcel::Raw(w) => {
                    resolved.push(*w);
                    cur += 1;
                }
            }
        }

        let n_half = resolved.len();
        assert!(
            n_half <= ucode_cap,
            "Parcel count {n_half} exceeds ucode EBR capacity ({ucode_cap})"
        );
        let mut padded = resolved;
        padded.resize(ucode_cap, 0xF000);
        (padded, n_half, pos_map)
    }
}

// ---------------------------------------------------------------------------
// 1024-Word (8-EBR) Data Map: 444w ROM (0..443) + 580w RAM (444..1023)
// ---------------------------------------------------------------------------
pub const RAM_TOTAL_WORDS: usize = 580;

const COMMON_VARS: [&str; 16] = [
    "V_TMP0",
    "V_TMP1",
    "V_TMP2",
    "V_TMP3",
    "V_TMP4",
    "V_TMP5",
    "V_TMP6",
    "V_TMP7",
    "V_BMASK",
    "V_ST_NIB",
    "V_SETA_CNT",
    "V_K1",
    "V_K2",
    "V_K3",
    "V_K4",
    "V_K5",
];

const DSA_VARS: [&str; 17] = [
    "V_DSA_ROWS",
    "V_BP_BUF",
    "V_BP_BITS",
    "V_BP_HTR",
    "V_DSA_COLS",
    "V_DSA_ETA",
    "V_DSA_PASS",
    "V_DSA_R",
    "V_DSA_COL",
    "V_DSA_SH",
    "V_NTT_INV",
    "V_NTT_M",
    "V_NTT_STEP",
    "V_NTT_LEN",
    "V_NTT_START",
    "V_NTT_Z",
    "V_SETA_DST",
];

const ECC_VARS: [&str; 17] = [
    "V_ECC_ALGO",
    "V_ECC_L",
    "V_ECC_LM1",
    "V_ECC_BLEN",
    "V_ECC_P0INV",
    "V_ECC_TOPBIT",
    "V_ECC_BIT",
    "V_ECC_SH",
    "V_ECC_BMASKED",
    "V_ECC_CURS",
    "V_ECC_PT_ADD",
    "V_FPROG_IDX",
    "V_FOP_B",
    "V_FOP_A",
    "V_FOP_D",
    "V_ECC_INV_DST",
    "V_ECC_G_OFF",
];

pub fn make_layout(mem_words: usize) -> HashMap<String, usize> {
    let ram_base = mem_words - RAM_TOTAL_WORDS;
    let mut l = HashMap::new();
    for (i, nm) in COMMON_VARS.iter().enumerate() {
        l.insert((*nm).to_string(), ram_base + i);
    }
    for (i, nm) in DSA_VARS.iter().enumerate() {
        l.insert((*nm).to_string(), ram_base + 16 + i);
    }
    for (i, nm) in ECC_VARS.iter().enumerate() {
        l.insert((*nm).to_string(), ram_base + 16 + i);
    }

    // Disjoint-lifetime aliases.
    let v_ntt_m = l["V_NTT_M"];
    let v_ntt_step = l["V_NTT_STEP"];
    let v_fprog_idx = l["V_FPROG_IDX"];
    let v_ecc_curs = l["V_ECC_CURS"];
    l.insert("V_DMR_ACC".to_string(), v_ntt_m);
    l.insert("V_STEP_CNT".to_string(), v_ntt_step);
    l.insert("V_ECC_NLO_OFF".to_string(), v_fprog_idx);
    l.insert("V_SHA_WI".to_string(), v_ecc_curs);

    l.insert("RAM_ZP_BASE".to_string(), ram_base);
    l.insert("RAM_SEED".to_string(), ram_base + 33);
    l.insert("RAM_WORK_SP".to_string(), ram_base + 41);
    l.insert("RAM_KC".to_string(), ram_base + 93);

    let u_base = ram_base + 103;
    l.insert("RAM_TR_SP".to_string(), u_base);
    l.insert("RAM_EXPANDED".to_string(), u_base + 52);
    l.insert("RAM_ROW_TAG".to_string(), u_base + 84);
    l.insert("RAM_POLY24".to_string(), u_base + 92);
    l.insert("RAM_ACC24".to_string(), u_base + 284);

    l.insert("RAM_SHA_W".to_string(), u_base);
    l.insert("RAM_SHA_S".to_string(), u_base + 32);
    l.insert("RAM_SHA_T1".to_string(), u_base + 48);
    l.insert("RAM_SHA_T2".to_string(), u_base + 50);
    l.insert("RAM_SHA_FN".to_string(), u_base + 52);
    l.insert("RAM_SHA_TMP".to_string(), u_base + 54);

    let e_base = u_base + 48;
    l.insert("RAM_ECC_R".to_string(), e_base);
    l.insert("RAM_ECC_PROD".to_string(), e_base + 272);
    l.insert("RAM_ECC_DSCAL".to_string(), e_base + 306);
    l.insert("RAM_ECC_DS0".to_string(), e_base + 323);
    l.insert("RAM_ECC_DSHARE".to_string(), e_base + 340);
    l.insert("RAM_ECC_QACC".to_string(), e_base + 357);
    let ram_work_sp = l["RAM_WORK_SP"];
    l.insert("RAM_ECC_QSAVE".to_string(), ram_work_sp);

    assert!(l["RAM_KC"] + 10 <= u_base);
    assert!(e_base + 425 <= mem_words);
    assert!(u_base + 476 <= mem_words);
    l
}

pub fn pack_bytes_le(bs: &[u8]) -> Vec<u32> {
    let rem = (4 - (bs.len() & 3)) & 3;
    let mut pad = Vec::with_capacity(bs.len() + rem);
    pad.extend_from_slice(bs);
    pad.resize(bs.len() + rem, 0);
    pad.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

pub fn keccak_tables() -> (Vec<u32>, Vec<u32>) {
    let mut rc_words = Vec::with_capacity(48);
    let mut lfsr = 1u32;
    for _ in 0..24 {
        let mut rc64 = 0u64;
        for j in 0..7usize {
            if (lfsr & 1) != 0 {
                rc64 ^= 1u64 << ((1usize << j) - 1);
            }
            lfsr = ((lfsr << 1) ^ if (lfsr & 0x80) != 0 { 0x71 } else { 0 }) & 0xFF;
        }
        rc_words.push(u32::try_from(rc64 & 0xFFFF_FFFF).unwrap());
        rc_words.push(u32::try_from((rc64 >> 32) & 0xFFFF_FFFF).unwrap());
    }

    let mut rhopi_hw = Vec::with_capacity(24);
    let (mut x, mut y, mut rot) = (1usize, 0usize, 0usize);
    for t in 0..24usize {
        rot = (rot + t + 1) & 63;
        let (nx, ny) = (y, (2 * x + 3 * y) % 5);
        let word_idx = (nx + 5 * ny) * 2;
        rhopi_hw.push(u16_checked(((rot & 0xFF) << 8) | (word_idx & 0xFF)));
        x = nx;
        y = ny;
    }
    let rhopi_words = (0..12)
        .map(|i| u32::from(rhopi_hw[2 * i]) | (u32::from(rhopi_hw[2 * i + 1]) << 16))
        .collect();
    (rc_words, rhopi_words)
}

#[inline]
const fn inv_mod_2_32(p0: u32) -> u32 {
    let mut inv = 1u32;
    let mut step = 0;
    while step < 5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(p0.wrapping_mul(inv)));
        step += 1;
    }
    inv
}

fn alloc_words(rom: &mut Vec<u32>, r: &mut HashMap<String, usize>, name: &str, words: &[u32]) {
    let base = rom.len();
    r.insert(name.to_string(), base);
    rom.extend_from_slice(words);
}

fn populate_consts_and_keccak_rom(rom: &mut Vec<u32>, r: &mut HashMap<String, usize>, kc: usize) {
    let mldsa_q: u32 = 8_380_417;
    let qneginv: u32 = inv_mod_2_32(mldsa_q).wrapping_neg();
    let mont_one: u32 = u32::try_from((1u64 << 32) % u64::from(mldsa_q)).unwrap();
    let ed_p0: u32 = 0xFFFF_FFED;
    let ed_p0inv: u32 = inv_mod_2_32(ed_p0).wrapping_neg();
    assert_eq!(qneginv, 4_236_238_847);
    assert_eq!(mont_one, 4_193_792);
    assert_eq!(ed_p0inv, 0x286B_CA1B);

    // 1. Zero-page ROM constants (0..18).
    let consts: [(&str, u32); 19] = [
        ("C_MLDSA_Q", mldsa_q),
        ("C_QNEGINV", qneginv),
        ("C_MONT_ONE", mont_one),
        ("C_ZETA_ROOT", 2_091_667),
        ("C_INTT_SCALE", 41_978),
        ("C_ED_P0INV", ed_p0inv),
        ("C_FNV_INIT", 0x811C_9DC5),
        ("C_GOLDEN32", 0x9E37_79B9),
        ("C_MSB32", 0x8000_0000),
        ("C_MASK31", 0x7FFF_FFFF),
        ("C_ALLONES", 0xFFFF_FFFF),
        ("C_MASK13", 0x0000_1FFF),
        ("C_C4095", 4095),
        ("C_C4096", 4096),
        ("C_C256", 256),
        ("C_ED_P0", ed_p0),
        ("C_P384_P4", 0xFFFF_FFFE),
        ("C_ED_DDEN", 121_666),
        ("C_ED_GYW", 0x6666_6666),
    ];
    for (k, val) in consts {
        alloc_words(rom, r, k, &[val]);
    }
    assert!(rom.len() <= 64);

    // 2. Keccak tables.
    let (rc_words, rhopi_words) = keccak_tables();
    alloc_words(rom, r, "ROM_KECCAK_RC", &rc_words);
    alloc_words(rom, r, "ROM_KECCAK_RHOPI", &rhopi_words);

    let theta_nb: Vec<u32> = (0..5usize)
        .map(|x| {
            let hi = u32::try_from(kc + ((x + 4) % 5) * 2).unwrap();
            let lo = u32::try_from(kc + ((x + 1) % 5) * 2).unwrap();
            (hi << 16) | lo
        })
        .collect();
    alloc_words(rom, r, "ROM_THETA_NB", &theta_nb);

    let chi_idx10: Vec<u32> = (0..10usize)
        .map(|i| {
            let hi = u32::try_from(kc + ((i / 2 + 1) % 5) * 2 + (i & 1)).unwrap();
            let lo = u32::try_from(kc + ((i / 2 + 2) % 5) * 2 + (i & 1)).unwrap();
            (hi << 16) | lo
        })
        .collect();
    alloc_words(rom, r, "ROM_CHI_IDX10", &chi_idx10);
}

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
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

const CURVE_W_N_LO: [u8; 73] = [
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96,
    0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47,
    0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09,
];

const CURVE_ALL_G_BE: [u8; 324] = [
    0x21, 0x69, 0x36, 0xd3, 0xcd, 0x6e, 0x53, 0xfe, 0xc0, 0xa4, 0xe2, 0x31, 0xfd, 0xd6, 0xdc, 0x5c,
    0x69, 0x2c, 0xc7, 0x60, 0x95, 0x25, 0xa7, 0xb2, 0xc9, 0x56, 0x2d, 0x60, 0x8f, 0x25, 0xd5, 0x1a,
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
    0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23, 0x95,
    0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d,
    0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff,
    0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5,
    0xbd, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4,
    0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17,
    0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9, 0x01,
    0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76,
    0x9f, 0xd1, 0x66, 0x50,
];

fn populate_sha512_and_curve_rom(rom: &mut Vec<u32>, r: &mut HashMap<String, usize>) {
    let mut iv_hl = Vec::with_capacity(16);
    for v in SHA512_IV {
        iv_hl.push(u32::try_from(v >> 32).unwrap());
        iv_hl.push(u32::try_from(v & 0xFFFF_FFFF).unwrap());
    }
    let mut k_hl = Vec::with_capacity(160);
    for v in SHA512_K {
        k_hl.push(u32::try_from(v >> 32).unwrap());
        k_hl.push(u32::try_from(v & 0xFFFF_FFFF).unwrap());
    }

    alloc_words(
        rom,
        r,
        "ROM_SIGMA_SPEC",
        &[0x0087_0801, 0x0086_3D13, 0x0029_120E, 0x0027_221C],
    );
    alloc_words(
        rom,
        r,
        "ROM_ALL_META",
        &[
            u32::from_le_bytes([8, 32, 0, 0]),
            u32::from_le_bytes([8, 32, 32, 0]),
            u32::from_le_bytes([12, 48, 96, 16]),
            u32::from_le_bytes([17, 66, 192, 40]),
        ],
    );
    alloc_words(
        rom,
        r,
        "ROM_DSA_PARAMS",
        &[
            u32::from_le_bytes([4, 4, 2, 0]),
            u32::from_le_bytes([6, 5, 4, 0]),
            u32::from_le_bytes([8, 7, 2, 0]),
        ],
    );
    alloc_words(rom, r, "ROM_SHA512_IV", &iv_hl);
    alloc_words(rom, r, "ROM_SHA512_K", &k_hl);
    alloc_words(rom, r, "ROM_W_N_LO", &pack_bytes_le(&CURVE_W_N_LO));
    alloc_words(rom, r, "ROM_ALL_G_BE", &pack_bytes_le(&CURVE_ALL_G_BE));
}

const FPROG_TABLE: [(&str, &[u16]); 9] = [
    (
        "ED_INIT",
        &[
            f_mul(R_GX, R_GX, R_GZ),
            f_mul(R_GY, R_GY, R_GZ),
            f_mul(R_T0, R_T0, R_GZ),
            f_mul(R_T1, R_T1, R_GZ),
            f_mul(R_GZ, R_QZ, R_GZ),
            f_inv(R_T0),
            f_mul(R_T0, R_T0, R_T1),
            f_sub(R_C, R_GT, R_T0),
            f_add(R_C, R_C, R_C),
            f_mul(R_GT, R_GX, R_GY),
            F_END,
        ],
    ),
    (
        "W_INIT",
        &[
            f_mul(R_GX, R_GX, R_GZ),
            f_mul(R_GY, R_GY, R_GZ),
            f_mul(R_GZ, R_QZ, R_GZ),
            f_mul(R_T0, R_GX, R_GX),
            f_add(R_T1, R_GZ, R_GZ),
            f_add(R_T1, R_T1, R_GZ),
            f_sub(R_T0, R_T0, R_T1),
            f_mul(R_T0, R_T0, R_GX),
            f_mul(R_C, R_GY, R_GY),
            f_sub(R_C, R_C, R_T0),
            F_END,
        ],
    ),
    (
        "ED_ADD",
        &[
            f_sub(R_T0, R_QY, R_QX),
            f_sub(R_T1, R_BY, R_BX),
            f_mul(R_T0, R_T0, R_T1),
            f_add(R_T1, R_QY, R_QX),
            f_add(R_BX, R_BY, R_BX),
            f_mul(R_T1, R_T1, R_BX),
            f_mul(R_BX, R_QT, R_BT),
            f_mul(R_BX, R_BX, R_C),
            f_mul(R_BY, R_QZ, R_BZ),
            f_add(R_BY, R_BY, R_BY),
            f_sub(R_BZ, R_T1, R_T0),
            f_add(R_T1, R_T1, R_T0),
            f_sub(R_T0, R_BY, R_BX),
            f_add(R_BY, R_BY, R_BX),
            f_mul(R_QX, R_BZ, R_T0),
            f_mul(R_QY, R_BY, R_T1),
            f_mul(R_QZ, R_T0, R_BY),
            f_mul(R_QT, R_BZ, R_T1),
            F_END,
        ],
    ),
    (
        "W_ADD",
        &[
            f_mul(R_T0, R_QX, R_BX),
            f_mul(R_T1, R_QY, R_BY),
            f_mul(R_T2, R_QZ, R_BZ),
            f_add(R_T3, R_QX, R_QY),
            f_add(R_T4, R_BX, R_BY),
            f_mul(R_T3, R_T3, R_T4),
            f_add(R_T4, R_T0, R_T1),
            f_sub(R_T3, R_T3, R_T4),
            f_add(R_T4, R_QY, R_QZ),
            f_add(R_BY, R_BY, R_BZ),
            f_mul(R_T4, R_T4, R_BY),
            f_add(R_BY, R_T1, R_T2),
            f_sub(R_T4, R_T4, R_BY),
            f_add(R_QX, R_QX, R_QZ),
            f_add(R_BX, R_BX, R_BZ),
            f_mul(R_QX, R_QX, R_BX),
            f_add(R_BX, R_T0, R_T2),
            f_sub(R_QX, R_QX, R_BX),
            f_mul(R_BY, R_C, R_T2),
            f_sub(R_BY, R_QX, R_BY),
            f_add(R_BZ, R_BY, R_BY),
            f_add(R_BY, R_BY, R_BZ),
            f_add(R_QZ, R_T1, R_BY),
            f_sub(R_T1, R_T1, R_BY),
            f_mul(R_QY, R_C, R_QX),
            f_sub(R_QY, R_QY, R_T0),
            f_add(R_BX, R_T2, R_T2),
            f_add(R_BX, R_BX, R_T2),
            f_sub(R_QY, R_QY, R_BX),
            f_add(R_BX, R_QY, R_QY),
            f_add(R_QY, R_QY, R_BX),
            f_sub(R_T0, R_T0, R_T2),
            f_add(R_BX, R_T0, R_T0),
            f_add(R_T0, R_T0, R_BX),
            f_mul(R_QX, R_T3, R_QZ),
            f_mul(R_BX, R_T4, R_QY),
            f_sub(R_QX, R_QX, R_BX),
            f_mul(R_QY, R_T0, R_QY),
            f_mul(R_BX, R_T1, R_QZ),
            f_add(R_QY, R_QY, R_BX),
            f_mul(R_QZ, R_T4, R_T1),
            f_mul(R_BX, R_T3, R_T0),
            f_add(R_QZ, R_QZ, R_BX),
            F_END,
        ],
    ),
    (
        "Q_BLIND",
        &[
            f_mul(R_QX, R_QX, R_BZ),
            f_mul(R_QY, R_QY, R_BZ),
            f_mul(R_QZ, R_QZ, R_BZ),
            f_mul(R_QT, R_QT, R_BZ),
            F_END,
        ],
    ),
    (
        "TO_AFF",
        &[
            f_inv(R_QZ),
            f_mul(R_QX, R_QX, R_QZ),
            f_mul(R_QY, R_QY, R_QZ),
            F_END,
        ],
    ),
    (
        "ED_CHK",
        &[
            f_mul(R_T0, R_QX, R_QX),
            f_mul(R_T2, R_QY, R_QY),
            f_mul(R_T3, R_T0, R_T2),
            f_mul(R_T3, R_T3, R_C),
            f_add(R_T3, R_T3, R_GZ),
            f_add(R_T3, R_T3, R_GZ),
            f_sub(R_T0, R_T2, R_T0),
            f_add(R_T0, R_T0, R_T0),
            f_sub(R_T0, R_T0, R_T3),
            F_END,
        ],
    ),
    (
        "W_CHK",
        &[
            f_mul(R_T0, R_QX, R_QX),
            f_add(R_T2, R_GZ, R_GZ),
            f_add(R_T2, R_T2, R_GZ),
            f_sub(R_T0, R_T0, R_T2),
            f_mul(R_T0, R_T0, R_QX),
            f_add(R_T0, R_T0, R_C),
            f_mul(R_T2, R_QY, R_QY),
            f_sub(R_T0, R_T2, R_T0),
            F_END,
        ],
    ),
    (
        "FROM_MONT",
        &[f_mul(R_QX, R_QX, R_T1), f_mul(R_QY, R_QY, R_T1), F_END],
    ),
];

fn populate_fprog_rom(
    rom: &mut Vec<u32>,
    r: &mut HashMap<String, usize>,
) -> HashMap<String, usize> {
    let mut fprog_hw: Vec<u16> = Vec::new();
    let mut fprog_offs: HashMap<String, usize> = HashMap::new();
    for (nm, seq) in FPROG_TABLE {
        fprog_offs.insert(nm.to_string(), fprog_hw.len());
        fprog_hw.extend_from_slice(seq);
    }
    if (fprog_hw.len() & 1) != 0 {
        fprog_hw.push(F_END);
    }
    let fprog_words: Vec<u32> = fprog_hw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u32::from(c[0]) | (u32::from(c[1]) << 16))
        .collect();
    alloc_words(rom, r, "ROM_FPROG_BASE", &fprog_words);
    fprog_offs
}

pub struct RomUcodeResult {
    pub data_mem: Vec<u32>,
    pub ucode_parcels: Vec<u16>,
    pub rom_len: usize,
    pub ram_zp_base: usize,
    pub ram_seed_base: usize,
    pub entry_pc: usize,
    pub ucode_halfwords: usize,
}

pub fn build_rom_and_ucode(
    mem_words: usize,
    ucode_cap: usize,
    harden_mask: Option<u32>,
) -> RomUcodeResult {
    let l = make_layout(mem_words);
    let mut rom: Vec<u32> = Vec::new();
    let mut r: HashMap<String, usize> = HashMap::new();

    populate_consts_and_keccak_rom(&mut rom, &mut r, l["RAM_KC"]);
    populate_sha512_and_curve_rom(&mut rom, &mut r);
    let fprog_offs = populate_fprog_rom(&mut rom, &mut r);

    let ram_zp_base = l["RAM_ZP_BASE"];
    let ram_seed_base = l["RAM_SEED"];
    let rom_len = rom.len();
    assert!(
        rom_len <= ram_zp_base,
        "Data ROM {rom_len}w > {ram_zp_base}w"
    );

    let mut u = UAsm16::new(ram_zp_base);
    crate::circt_progs_dsa::emit_shared_and_mldsa(&mut u, &r, &l, &fprog_offs, harden_mask);
    crate::circt_progs_ecc::emit_ecc_and_entry(&mut u, &r, &l, &fprog_offs, harden_mask);
    let (ucode_parcels, ucode_halfwords, uc_labels) = u.assemble_parcels(ucode_cap);
    let entry_pc = uc_labels["ENTRY"];

    let mut data_mem = vec![0u32; mem_words];
    data_mem[..rom_len].copy_from_slice(&rom);

    RomUcodeResult {
        data_mem,
        ucode_parcels,
        rom_len,
        ram_zp_base,
        ram_seed_base,
        entry_pc,
        ucode_halfwords,
    }
}
