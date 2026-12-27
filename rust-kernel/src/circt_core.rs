//! Compact CPU-free CIRCT MLIR cryptographic hardware engine generator.
//!
//! Eliminates the RISC-V processor, RVC decompressor, register file, C call stack, and C firmware.
//! Drives a dedicated 16-bit synchronous state-table EBR port (`ucode_addr` -> `ucode_rdata`) in
//! parallel with a 1024x32-bit data EBR port (`mem_addr` -> `mem_rdata`).

use std::collections::HashMap;

use crate::mlir_builder::{Fsm, MLIRModule, Wire};

// 14 Dense 16-bit Micro-Opcodes (cmd16[15:12])
pub const OP_JMP: u16 = 0; // [10:0] target11
pub const OP_CALL: u16 = 1; // [10:0] target11
pub const OP_DJNZ: u16 = 2; // [10:0] target11
pub const OP_BR_REL: u16 = 3; // [11] inv, [10:7] cond4, [6:0] signed rel7 (-64..+63; rel7==2 == skip_if!)
pub const OP_SET_IDX: u16 = 4; // [11] reg(0=idx0, 1=idx1), [10:0] imm10_or_11
pub const OP_MOV11: u16 = 5; // [10:0] imm11 -> acc_lo <= zext32(imm11)
pub const OP_LD32: u16 = 6; // [11:9] sub, [8:7] am, [6:0] off7
pub const OP_ST32: u16 = 7; // [11:9] sub(0=ST32, 1=ST32_SHR), [8:7] am, [6:0] off7
pub const OP_BYTE: u16 = 8; // [11:9] sub(0=LD_BYTE, 1=ST_BYTE, 2=LD_HALF16), [8:7] am, [6:0] off7
pub const OP_ALU_IMM: u16 = 9; // [11:9] sub, [7:0] imm8
pub const OP_ALU_REG: u16 = 10; // [11:9] sub, [8] sbc_flag, [1:0] src(1=mul_b, 2=opa_lo, 3=idx0)
pub const OP_BIT: u16 = 11; // [11:9] sub(0=XOR, 1=AND, 2=OR), [8] is_reg, [7:0] imm8 / [1:0] src
pub const OP_MAC_ROT: u16 = 12; // [11:9] sub(0=MAC_INIT, 1=MAC_ACC, 2=ROTL64, 3=SHLU64, 4=SHRU32, 5=SHLU32), [8] use_acc, [5:0] amt6
pub const OP_MISC: u16 = 13; // [11:9] sub(0..3=IDX_OP, 4=XFER, 5=SYS)

const STAGE1_KEYS: [&str; 15] = [
    "alu_op",
    "alu_zlhs",
    "rhs_is_dec",
    "alu_sub",
    "alu_cin",
    "opa_we",
    "opa_mode",
    "opa_rot0",
    "acclo_we",
    "acclo_sel",
    "misc_b",
    "acchi_we",
    "acchi_sel",
    "mulb_we",
    "mulb_sel",
];

pub fn select_byte32(m: &mut MLIRModule, w: &Wire, boff2: &Wire) -> Wire {
    let b0 = m.extract(w, 0, 8);
    let b1 = m.extract(w, 8, 8);
    let b2 = m.extract(w, 16, 8);
    let b3 = m.extract(w, 24, 8);
    let s0_lo = m.extract(boff2, 0, 1);
    let lo = m.mux(&s0_lo, &b1, &b0);
    let s0_hi = m.extract(boff2, 0, 1);
    let hi = m.mux(&s0_hi, &b3, &b2);
    let s1 = m.extract(boff2, 1, 1);
    m.mux(&s1, &hi, &lo)
}

pub fn byte_strobe4(m: &mut MLIRModule, boff2: &Wire) -> Wire {
    let b0 = m.extract(boff2, 0, 1);
    let b1 = m.extract(boff2, 1, 1);
    let nb0 = m.not_(&b0);
    let nb1 = m.not_(&b1);
    let a3 = m.and_(&b1, &b0);
    let a2 = m.and_(&b1, &nb0);
    let a1 = m.and_(&nb1, &b0);
    let a0 = m.and_(&nb1, &nb0);
    m.concat(&[a3, a2, a1, a0])
}

pub fn rep_byte32(m: &mut MLIRModule, b8: &Wire) -> Wire {
    m.concat(&[b8.clone(), b8.clone(), b8.clone(), b8.clone()])
}

pub fn sext(m: &mut MLIRModule, w: &Wire, out_w: usize) -> Wire {
    if w.width == out_w {
        return w.clone();
    }
    let sign = m.extract(w, w.width - 1, 1);
    let rep = m.replicate(&sign, out_w - w.width);
    m.concat(&[rep, w.clone()])
}

struct CoreInputs {
    h_ct: Wire,
    h_macp: Wire,
    h_blind: Wire,
    h_bool: Wire,
    h_arith: Wire,
    h_fault: Wire,
    cmd16: Wire,
    rdata: Wire,
}

struct CoreRegs {
    algo_q: Wire,
    algo_n: String,
    pc: Wire,
    pc_n: String,
    ret0: Wire,
    ret0_n: String,
    ret1: Wire,
    ret1_n: String,
    ret2: Wire,
    ret2_n: String,
    op_a: Wire,
    op_a_n: String,
    acc_lo: Wire,
    acc_lo_n: String,
    acc_hi: Wire,
    acc_hi_n: String,
    dummy_acc: Wire,
    dummy_acc_n: String,
    mul_b: Wire,
    mul_b_n: String,
    idx0: Wire,
    idx0_n: String,
    idx1: Wire,
    idx1_n: String,
    cnt: Wire,
    cnt_n: String,
    ir: Wire,
    ir_n: String,
    boff_q: Wire,
    boff_q_n: String,
    dp_cnt: Wire,
    dp_cnt_n: String,
    dp_rem: Wire,
    dp_rem_n: String,
    rot_is_rl: Wire,
    rot_is_rl_n: String,
    rot_wb32: Wire,
    rot_wb32_n: String,
    carry_q: Wire,
    carry_q_n: String,
}

struct DecodeWires {
    acc_full: Wire,
    opa_lo: Wire,
    opa_hi: Wire,
    b_bit: Wire,
    do_dm: Wire,
    pc_inc: Wire,
    cnt_dec: Wire,
    dpcnt_dec: Wire,
    dpcnt_z: Wire,
    cmd_op: Wire,
    cmd_sub: Wire,
    cmd_b11: Wire,
    cmd_b8: Wire,
    cmd_am: Wire,
    cmd_imm8: Wire,
    cmd_imm11: Wire,
    br_take: Wire,
    pc_rel: Wire,
    alu_sum72: Wire,
    alu_cout: Wire,
    rdata_byte_q: Wire,
    is_set_idx: Wire,
    addr_sum10: Wire,
    mem_lane2: Wire,
}

struct Stage1Nexts {
    op_a: Wire,
    acc_lo: Wire,
    acc_hi: Wire,
    mul_b: Wire,
}

const CORE_PORTS: [(&str, &str, &str, usize); 25] = [
    ("in", "clk", "!seq.clock", 0),
    ("in", "rst", "i1", 1),
    ("in", "start", "i1", 1),
    ("in", "algo_sel", "i3", 3),
    ("in", "seed_we", "i1", 1),
    ("in", "seed_idx", "i5", 5),
    ("in", "seed_byte", "i8", 8),
    ("in", "ucode_rdata", "i16", 16),
    ("in", "mem_rdata", "i32", 32),
    ("in", "lfsr_in", "i32", 32),
    ("in", "harden_ct_timing", "i1", 1),
    ("in", "harden_mac_power", "i1", 1),
    ("in", "harden_ecc_blind", "i1", 1),
    ("in", "harden_bool_mask", "i1", 1),
    ("in", "harden_arith_mask", "i1", 1),
    ("in", "harden_fault_chk", "i1", 1),
    ("out", "ucode_addr", "i11", 11),
    ("out", "mem_addr", "i10", 10),
    ("out", "mem_wstrb", "i4", 4),
    ("out", "mem_wdata", "i32", 32),
    ("out", "key_byte", "i8", 8),
    ("out", "key_valid", "i1", 1),
    ("out", "done", "i1", 1),
    ("out", "fault_trig", "i1", 1),
    ("out", "dummy_obs", "i32", 32),
];

fn init_module_and_regs() -> (MLIRModule, Fsm, CoreInputs, CoreRegs) {
    let mut m = MLIRModule::new("pqc_ecc_circt_core", &CORE_PORTS);
    let mut fsm = Fsm::new(&mut m, 4);

    let inp = CoreInputs {
        h_ct: m.inp("harden_ct_timing"),
        h_macp: m.inp("harden_mac_power"),
        h_blind: m.inp("harden_ecc_blind"),
        h_bool: m.inp("harden_bool_mask"),
        h_arith: m.inp("harden_arith_mask"),
        h_fault: m.inp("harden_fault_chk"),
        cmd16: m.inp("ucode_rdata"),
        rdata: m.inp("mem_rdata"),
    };

    let (algo_q, algo_n) = m.reg("algo_q", 3, 0);
    let (pc, pc_n) = m.reg("pc", 11, 0);
    let (ret0, ret0_n) = m.reg("ret0", 11, 0);
    let (ret1, ret1_n) = m.reg("ret1", 11, 0);
    let (ret2, ret2_n) = m.reg("ret2", 11, 0);
    let (op_a, op_a_n) = m.reg("op_a", 64, 0);
    let (acc_lo, acc_lo_n) = m.reg("acc_lo", 32, 0);
    let (acc_hi, acc_hi_n) = m.reg("acc_hi", 40, 0);
    let (dummy_acc, dummy_acc_n) = m.reg("dummy_acc", 72, 0);
    let (mul_b, mul_b_n) = m.reg("mul_b", 32, 0);
    let (idx0, idx0_n) = m.reg("idx0", 10, 0);
    let (idx1, idx1_n) = m.reg("idx1", 10, 0);
    let (cnt, cnt_n) = m.reg("cnt", 10, 0);
    let (ir, ir_n) = m.reg("ir", 16, 0);
    let (boff_q, boff_q_n) = m.reg("boff_q", 2, 0);
    let (dp_cnt, dp_cnt_n) = m.reg("dp_cnt", 6, 0);
    let (dp_rem, dp_rem_n) = m.reg("dp_rem", 6, 0);
    let (rot_is_rl, rot_is_rl_n) = m.reg("rot_is_rl", 1, 0);
    let (rot_wb32, rot_wb32_n) = m.reg("rot_wb32", 1, 0);
    let (carry_q, carry_q_n) = m.reg("carry_q", 1, 0);

    for (q, nxt, w, _) in &m.regs {
        fsm.def_reg_target(nxt, Wire::new(q.clone(), *w));
    }

    let regs = CoreRegs {
        algo_q,
        algo_n,
        pc,
        pc_n,
        ret0,
        ret0_n,
        ret1,
        ret1_n,
        ret2,
        ret2_n,
        op_a,
        op_a_n,
        acc_lo,
        acc_lo_n,
        acc_hi,
        acc_hi_n,
        dummy_acc,
        dummy_acc_n,
        mul_b,
        mul_b_n,
        idx0,
        idx0_n,
        idx1,
        idx1_n,
        cnt,
        cnt_n,
        ir,
        ir_n,
        boff_q,
        boff_q_n,
        dp_cnt,
        dp_cnt_n,
        dp_rem,
        dp_rem_n,
        rot_is_rl,
        rot_is_rl_n,
        rot_wb32,
        rot_wb32_n,
        carry_q,
        carry_q_n,
    };
    (m, fsm, inp, regs)
}

fn init_fsm_default_outs(m: &mut MLIRModule, fsm: &mut Fsm) {
    let out_widths = [
        ("alu_op", 2),
        ("alu_zlhs", 1),
        ("rhs_is_dec", 1),
        ("alu_sub", 1),
        ("alu_cin", 1),
        ("fsm_wstrb", 4),
        ("w_is_byte", 1),
        ("key_valid", 1),
        ("done", 1),
        ("fault_trig", 1),
        ("opa_we", 1),
        ("opa_mode", 2),
        ("opa_rot0", 1),
        ("acclo_we", 1),
        ("acclo_sel", 2),
        ("misc_b", 1),
        ("acchi_we", 1),
        ("acchi_sel", 2),
        ("mulb_we", 1),
        ("mulb_sel", 2),
    ];
    for (name, width) in out_widths {
        let def_w = m.c(0, width);
        fsm.def_out(name, def_w);
    }
}

fn build_shared_addr_gen(
    m: &mut MLIRModule,
    regs: &CoreRegs,
    cmd_op: &Wire,
    cmd_sub: &Wire,
    cmd_am: &Wire,
    cmd_off7: &Wire,
    ram_zp_base: usize,
) -> (Wire, Wire, Wire) {
    let zero_2 = m.c(0, 2);
    let am_0 = m.eq(cmd_am, &zero_2);
    let one_2 = m.c(1, 2);
    let am_1 = m.eq(cmd_am, &one_2);
    let two_2 = m.c(2, 2);
    let am_2 = m.eq(cmd_am, &two_2);

    let c_set_idx = m.c(i128::from(OP_SET_IDX), 4);
    let is_set_idx = m.eq(cmd_op, &c_set_idx);
    let c_misc = m.c(i128::from(OP_MISC), 4);
    let is_misc = m.eq(cmd_op, &c_misc);
    let c_byte = m.c(i128::from(OP_BYTE), 4);
    let is_op_byte = m.eq(cmd_op, &c_byte);
    let two_3 = m.c(2, 3);
    let sub_eq_2 = m.eq(cmd_sub, &two_3);
    let is_half16 = m.and_(&is_op_byte, &sub_eq_2);

    let off7_b6 = m.extract(cmd_off7, 6, 1);
    let c_ram_zp = m.c(i128::try_from(ram_zp_base).unwrap(), 10);
    let zero_10 = m.c(0, 10);
    let zp_base10 = m.mux(&off7_b6, &c_ram_zp, &zero_10);
    let off7_low6 = m.extract(cmd_off7, 0, 6);
    let zp_off10 = m.zext(&off7_low6, 10);
    let off7_unsigned10 = m.zext(cmd_off7, 10);
    let off7_signed10 = sext(m, cmd_off7, 10);
    let cmd_imm10 = m.extract(&regs.ir, 0, 10);

    let ls_base_idx = m.mux(&am_2, &regs.idx1, &regs.idx0);
    let ls_base = m.mux(&am_0, &zp_base10, &ls_base_idx);
    let three_2 = m.c(3, 2);
    let am_3 = m.eq(cmd_am, &three_2);
    let ls_off_idx = m.mux(&am_3, &regs.idx1, &off7_unsigned10);
    let ls_off = m.mux(&am_0, &zp_off10, &ls_off_idx);

    let by_base = m.mux(&is_half16, &regs.idx1, &regs.idx0);
    let idx0_shr1 = m.extract(&regs.idx0, 1, 9);
    let idx0_half_off10 = m.zext(&idx0_shr1, 10);
    let off7_shr2 = m.extract(cmd_off7, 2, 5);
    let off7_word_off10 = m.zext(&off7_shr2, 10);
    let idx1_shr2 = m.extract(&regs.idx1, 2, 8);
    let idx1_word_off10 = m.zext(&idx1_shr2, 10);
    let by_off_byte = m.mux(&am_1, &off7_word_off10, &idx1_word_off10);
    let by_off = m.mux(&is_half16, &idx0_half_off10, &by_off_byte);

    let three_3 = m.c(3, 3);
    let misc_is_cnt = m.eq(cmd_sub, &three_3);
    let zero_idx10 = m.c(0, 10);
    let one_3 = m.c(1, 3);
    let sub_eq_1 = m.eq(cmd_sub, &one_3);
    let idx_base_01 = m.mux(&sub_eq_1, &regs.idx1, &regs.idx0);
    let idx_base = m.mux(&misc_is_cnt, &zero_idx10, &idx_base_01);

    let ir_low9 = m.extract(&regs.ir, 0, 9);
    let ir_low9_z10 = m.zext(&ir_low9, 10);
    let two_3_io = m.c(2, 3);
    let sub_eq_2_io = m.eq(cmd_sub, &two_3_io);
    let idx_off_012 = m.mux(&sub_eq_2_io, &regs.idx1, &off7_signed10);
    let idx_off = m.mux(&misc_is_cnt, &ir_low9_z10, &idx_off_012);

    let zero_db10 = m.c(0, 10);
    let base_byte_or_ls = m.mux(&is_op_byte, &by_base, &ls_base);
    let base_with_misc = m.mux(&is_misc, &idx_base, &base_byte_or_ls);
    let dec_base = m.mux(&is_set_idx, &zero_db10, &base_with_misc);

    let off_byte_or_ls = m.mux(&is_op_byte, &by_off, &ls_off);
    let off_with_misc = m.mux(&is_misc, &idx_off, &off_byte_or_ls);
    let dec_off = m.mux(&is_set_idx, &cmd_imm10, &off_with_misc);
    let addr_sum10 = m.add(&dec_base, &dec_off);

    let zero_1 = m.c(0, 1);
    let idx0_b0 = m.extract(&regs.idx0, 0, 1);
    let half_lane2 = m.concat(&[zero_1, idx0_b0]);
    let off7_low2 = m.extract(cmd_off7, 0, 2);
    let idx1_low2 = m.extract(&regs.idx1, 0, 2);
    let byte_lane2 = m.mux(&am_1, &off7_low2, &idx1_low2);
    let mem_lane2 = m.mux(&is_half16, &half_lane2, &byte_lane2);

    (is_set_idx, addr_sum10, mem_lane2)
}

fn build_decode_wires(
    m: &mut MLIRModule,
    fsm: &mut Fsm,
    inp: &CoreInputs,
    regs: &CoreRegs,
    ram_zp_base: usize,
) -> DecodeWires {
    let acc_full = m.concat(&[regs.acc_hi.clone(), regs.acc_lo.clone()]);
    let opa_lo = m.extract(&regs.op_a, 0, 32);
    let opa_hi = m.extract(&regs.op_a, 32, 32);
    let b_bit = m.extract(&regs.mul_b, 0, 1);
    let not_b_bit = m.not_(&b_bit);
    let do_dm = m.and_(&inp.h_macp, &not_b_bit);
    let c1_11 = m.c(1, 11);
    let pc_inc = m.add(&regs.pc, &c1_11);
    let c1_10 = m.c(1, 10);
    let cnt_dec = m.sub(&regs.cnt, &c1_10);
    let c1_6 = m.c(1, 6);
    let dpcnt_dec = m.sub(&regs.dp_cnt, &c1_6);
    let c0_6 = m.c(0, 6);
    let dpcnt_z = m.eq(&regs.dp_cnt, &c0_6);

    let cmd_op = m.extract(&regs.ir, 12, 4);
    let cmd_sub = m.extract(&regs.ir, 9, 3);
    let cmd_b11 = m.extract(&regs.ir, 11, 1);
    let cmd_b8 = m.extract(&regs.ir, 8, 1);
    let cmd_am = m.extract(&regs.ir, 7, 2);
    let cmd_off7 = m.extract(&regs.ir, 0, 7);
    let cmd_imm8 = m.extract(&regs.ir, 0, 8);
    let cmd_imm11 = m.extract(&regs.ir, 0, 11);

    let br_sel4 = m.extract(&regs.ir, 7, 4);
    let c0_32 = m.c(0, 32);
    let cond_acc_zero = m.eq(&regs.acc_lo, &c0_32);
    let cond_carry = regs.carry_q.clone();
    let cond_acc_neg = m.extract(&regs.acc_lo, 31, 1);
    let c0_10 = m.c(0, 10);
    let cond_idx0_zero = m.eq(&regs.idx0, &c0_10);
    let mut cur_bm = vec![
        cond_acc_zero,
        cond_carry,
        cond_acc_neg,
        cond_idx0_zero,
        inp.h_ct.clone(),
        inp.h_blind.clone(),
        inp.h_bool.clone(),
        inp.h_arith.clone(),
        inp.h_fault.clone(),
    ];
    for algo_id in 0..7i128 {
        let algo_const = m.c(algo_id, 3);
        cur_bm.push(m.eq(&regs.algo_q, &algo_const));
    }
    for lvl in 0..4 {
        let sel_bit = m.extract(&br_sel4, lvl, 1);
        let half = cur_bm.len() / 2;
        let mut nxt_bm = Vec::with_capacity(half);
        for k in 0..half {
            nxt_bm.push(m.mux(&sel_bit, &cur_bm[2 * k + 1], &cur_bm[2 * k]));
        }
        cur_bm = nxt_bm;
    }
    let br_take = m.xor(&cur_bm[0], &cmd_b11);
    let off7_s11 = sext(m, &cmd_off7, 11);
    let pc_rel = m.add(&regs.pc, &off7_s11);

    init_fsm_default_outs(m, fsm);

    let alu_sum72 = Wire::new("%alu_sum72", 72);
    let alu_cout = Wire::new("%alu_cout", 1);
    let rdata_byte_q = select_byte32(m, &inp.rdata, &regs.boff_q);
    let (is_set_idx, addr_sum10, mem_lane2) =
        build_shared_addr_gen(m, regs, &cmd_op, &cmd_sub, &cmd_am, &cmd_off7, ram_zp_base);

    DecodeWires {
        acc_full,
        opa_lo,
        opa_hi,
        b_bit,
        do_dm,
        pc_inc,
        cnt_dec,
        dpcnt_dec,
        dpcnt_z,
        cmd_op,
        cmd_sub,
        cmd_b11,
        cmd_b8,
        cmd_am,
        cmd_imm8,
        cmd_imm11,
        br_take,
        pc_rel,
        alu_sum72,
        alu_cout,
        rdata_byte_q,
        is_set_idx,
        addr_sum10,
        mem_lane2,
    }
}

fn emit_front_states(
    m: &mut MLIRModule,
    fsm: &mut Fsm,
    inp: &CoreInputs,
    regs: &CoreRegs,
    entry_pc: usize,
    ucode_ebrs: usize,
) {
    fsm.in_state(m, "S_IDLE", |fsm, m| {
        let start = m.inp("start");
        fsm.when(m, &start, |fsm, m| {
            let algo_sel = m.inp("algo_sel");
            fsm.set_r(&regs.algo_n, algo_sel);
            let c_entry = m.c(i128::try_from(entry_pc).unwrap(), 11);
            fsm.set_r(&regs.pc_n, c_entry);
            fsm.goto(m, "S_FETCH");
        });
    });

    fsm.in_state(m, "S_DONE", |fsm, m| {
        let one = m.c(1, 1);
        fsm.set_o("done", one);
        fsm.goto(m, "S_IDLE");
    });

    fsm.in_state(m, "S_FAULT", |fsm, m| {
        let one = m.c(1, 1);
        fsm.set_o("fault_trig", one);
        fsm.goto(m, "S_FAULT");
    });

    fsm.in_state(m, "S_FETCH", |fsm, m| {
        let oob_pc = if ucode_ebrs >= 8 {
            m.c(0, 1)
        } else {
            let pc_page = m.extract(&regs.pc, 8, 3);
            let c_ebrs = m.c(i128::try_from(ucode_ebrs).unwrap(), 3);
            m.uge(&pc_page, &c_ebrs)
        };
        fsm.when(m, &oob_pc, |fsm, m| {
            fsm.goto(m, "S_FAULT");
        });
        let ok_pc = m.not_(&oob_pc);
        fsm.when(m, &ok_pc, |fsm, m| {
            fsm.goto(m, "S_LATCH");
        });
    });

    fsm.in_state(m, "S_LATCH", |fsm, m| {
        fsm.set_r(&regs.ir_n, inp.cmd16.clone());
        fsm.goto(m, "S_DEC");
    });
}

fn emit_dec_flow_and_idx(
    fsm: &mut Fsm,
    m: &mut MLIRModule,
    regs: &CoreRegs,
    dec: &DecodeWires,
    is_op: &[Wire],
    is_sb: &[Wire],
) {
    let valid_op = m.any_of(is_op);
    let ir_low3 = m.extract(&regs.ir, 0, 3);
    let four_3 = m.c(4, 3);
    let ir_eq_4 = m.eq(&ir_low3, &four_3);
    let sb5_and_4 = m.and_(&is_sb[5], &ir_eq_4);
    let is_ret_sys = m.and_(&is_op[OP_MISC as usize], &sb5_and_4);
    let hold_or_flow = m.any_of(&[
        is_op[OP_JMP as usize].clone(),
        is_op[OP_CALL as usize].clone(),
        is_op[OP_DJNZ as usize].clone(),
        is_op[OP_BR_REL as usize].clone(),
        is_ret_sys,
    ]);

    let not_valid_op = m.not_(&valid_op);
    fsm.when(m, &not_valid_op, |fsm, m| {
        fsm.goto(m, "S_FAULT");
    });

    let not_hold = m.not_(&hold_or_flow);
    let adv_pc = m.and_(&valid_op, &not_hold);
    fsm.when(m, &adv_pc, |fsm, _m| {
        fsm.set_r(&regs.pc_n, dec.pc_inc.clone());
    });

    fsm.when(m, &is_op[OP_JMP as usize], |fsm, m| {
        fsm.set_r(&regs.pc_n, dec.cmd_imm11.clone());
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_CALL as usize], |fsm, m| {
        fsm.set_r(&regs.ret2_n, regs.ret1.clone());
        fsm.set_r(&regs.ret1_n, regs.ret0.clone());
        fsm.set_r(&regs.ret0_n, dec.pc_inc.clone());
        fsm.set_r(&regs.pc_n, dec.cmd_imm11.clone());
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_DJNZ as usize], |fsm, m| {
        let zero_10 = m.c(0, 10);
        let cnt_nz = m.ne(&regs.cnt, &zero_10);
        fsm.when(m, &cnt_nz, |fsm, _m| {
            fsm.set_r(&regs.cnt_n, dec.cnt_dec.clone());
        });
        let nxt_pc = m.mux(&cnt_nz, &dec.cmd_imm11, &dec.pc_inc);
        fsm.set_r(&regs.pc_n, nxt_pc);
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_BR_REL as usize], |fsm, m| {
        let nxt_pc = m.mux(&dec.br_take, &dec.pc_rel, &dec.pc_inc);
        fsm.set_r(&regs.pc_n, nxt_pc);
        fsm.goto(m, "S_FETCH");
    });

    let sb_0123 = m.any_of(&[
        is_sb[0].clone(),
        is_sb[1].clone(),
        is_sb[2].clone(),
        is_sb[3].clone(),
    ]);
    let is_idx_misc = m.and_(&is_op[OP_MISC as usize], &sb_0123);
    let is_idx_any = m.or_(&dec.is_set_idx, &is_idx_misc);
    fsm.when(m, &is_idx_any, |fsm, m| {
        let ir_b2 = m.extract(&regs.ir, 2, 1);
        let sb2_b2 = m.and_(&is_sb[2], &ir_b2);
        let from_acc = m.and_(&is_op[OP_MISC as usize], &sb2_b2);

        let two_2_mt = m.c(2, 2);
        let ir_low2 = m.extract(&regs.ir, 0, 2);
        let misc_tgt_012 = m.mux(&is_sb[2], &ir_low2, &dec.cmd_am);
        let misc_tgt = m.mux(&is_sb[3], &two_2_mt, &misc_tgt_012);

        let zero_1 = m.c(0, 1);
        let set_tgt2 = m.concat(&[zero_1, dec.cmd_b11.clone()]);
        let tgt2 = m.mux(&dec.is_set_idx, &set_tgt2, &misc_tgt);

        let acc_low10 = m.extract(&regs.acc_lo, 0, 10);
        let idx_val = m.mux(&from_acc, &acc_low10, &dec.addr_sum10);

        let zero_tgt = m.c(0, 2);
        let is_idx0_tgt = m.eq(&tgt2, &zero_tgt);
        fsm.when(m, &is_idx0_tgt, |fsm, _m| {
            fsm.set_r(&regs.idx0_n, idx_val.clone());
        });
        let one_tgt = m.c(1, 2);
        let is_idx1_tgt = m.eq(&tgt2, &one_tgt);
        fsm.when(m, &is_idx1_tgt, |fsm, _m| {
            fsm.set_r(&regs.idx1_n, idx_val.clone());
        });
        let two_tgt = m.c(2, 2);
        let is_cnt_tgt = m.eq(&tgt2, &two_tgt);
        fsm.when(m, &is_cnt_tgt, |fsm, _m| {
            fsm.set_r(&regs.cnt_n, idx_val.clone());
        });
        fsm.goto(m, "S_FETCH");
    });
}

fn emit_dec_mem_ops(
    fsm: &mut Fsm,
    m: &mut MLIRModule,
    regs: &CoreRegs,
    dec: &DecodeWires,
    is_op: &[Wire],
    is_sb: &[Wire],
) {
    fsm.when(m, &is_op[OP_MOV11 as usize], |fsm, m| {
        let alu_add32 = m.c(2, 2);
        fsm.set_o("alu_op", alu_add32);
        let zlhs_en = m.c(1, 1);
        fsm.set_o("alu_zlhs", zlhs_en);
        let rhs_dec = m.c(1, 1);
        fsm.set_o("rhs_is_dec", rhs_dec);
        let acclo_en = m.c(1, 1);
        fsm.set_o("acclo_we", acclo_en);
        let sel_sum = m.c(0, 2);
        fsm.set_o("acclo_sel", sel_sum);
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_LD32 as usize], |fsm, m| {
        fsm.goto(m, "S_LD32_WAIT");
    });

    fsm.when(m, &is_op[OP_ST32 as usize], |fsm, m| {
        let full_wstrb = m.c(0xF, 4);
        fsm.set_o("fsm_wstrb", full_wstrb);
        let word_mode = m.c(0, 1);
        fsm.set_o("w_is_byte", word_mode);
        fsm.when(m, &is_sb[1], |fsm, m| {
            let enable_low = m.c(1, 1);
            fsm.set_o("acclo_we", enable_low);
            let sel_lo_shr = m.c(1, 2);
            fsm.set_o("acclo_sel", sel_lo_shr);
            let enable_high = m.c(1, 1);
            fsm.set_o("acchi_we", enable_high);
            let sel_hi_shr = m.c(1, 2);
            fsm.set_o("acchi_sel", sel_hi_shr);
        });
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_BYTE as usize], |fsm, m| {
        fsm.when(m, &is_sb[1], |fsm, m| {
            let strb = byte_strobe4(m, &dec.mem_lane2);
            fsm.set_o("fsm_wstrb", strb);
            let byte_mode = m.c(1, 1);
            fsm.set_o("w_is_byte", byte_mode);
            fsm.goto(m, "S_FETCH");
        });
        let not_sb1 = m.not_(&is_sb[1]);
        fsm.when(m, &not_sb1, |fsm, m| {
            fsm.set_r(&regs.boff_q_n, dec.mem_lane2.clone());
            fsm.goto(m, "S_BYTE_WAIT");
        });
    });
}

fn emit_dec_alu_and_bit(
    fsm: &mut Fsm,
    m: &mut MLIRModule,
    regs: &CoreRegs,
    dec: &DecodeWires,
    is_op: &[Wire],
    is_sb: &[Wire],
) {
    let is_alu_any = m.or_(&is_op[OP_ALU_IMM as usize], &is_op[OP_ALU_REG as usize]);
    fsm.when(m, &is_alu_any, |fsm, m| {
        let zlhs_hi_subs = m.or_(&is_sb[3], &is_sb[4]);
        let is_z_lhs = m.or_(&is_sb[0], &zlhs_hi_subs);
        let sub_extra_subs = m.or_(&is_sb[3], &is_sb[6]);
        let is_sub_o = m.or_(&is_sb[2], &sub_extra_subs);
        let use_cin = is_sb[7].clone();
        let reg_b8 = m.and_(&is_op[OP_ALU_REG as usize], &dec.cmd_b8);
        let sbc_mode = m.and_(&use_cin, &reg_b8);
        let sub_eff = m.or_(&is_sub_o, &sbc_mode);
        let inv_carry = m.not_(&regs.carry_q);
        let cy_sbc = m.mux(&sbc_mode, &inv_carry, &regs.carry_q);
        let cin_eff = m.mux(&use_cin, &cy_sbc, &sub_eff);

        let alu_add32 = m.c(2, 2);
        fsm.set_o("alu_op", alu_add32);
        fsm.set_o("alu_zlhs", is_z_lhs);
        let rhs_dec = m.c(1, 1);
        fsm.set_o("rhs_is_dec", rhs_dec);
        fsm.set_o("alu_sub", sub_eff);
        fsm.set_o("alu_cin", cin_eff);

        let uncond_w = m.any_of(&[
            is_sb[0].clone(),
            is_sb[1].clone(),
            is_sb[2].clone(),
            is_sb[3].clone(),
            is_sb[7].clone(),
        ]);
        let cmov_cadd_subs = m.or_(&is_sb[4], &is_sb[5]);
        let take_on_carry = m.and_(&cmov_cadd_subs, &regs.carry_q);
        let take_on_cout = m.and_(&is_sb[6], &dec.alu_cout);
        let cond_write = m.or_(&take_on_carry, &take_on_cout);
        let acclo_we_v = m.or_(&uncond_w, &cond_write);
        fsm.set_o("acclo_we", acclo_we_v);
        let sel_sum = m.c(0, 2);
        fsm.set_o("acclo_sel", sel_sum);

        let adc_carry_subs = m.or_(&is_sb[1], &is_sb[7]);
        fsm.when(m, &adc_carry_subs, |fsm, m| {
            let not_cout = m.not_(&dec.alu_cout);
            let updated_carry = m.mux(&sbc_mode, &not_cout, &dec.alu_cout);
            fsm.set_r(&regs.carry_q_n, updated_carry);
        });
        let sub_borrow_subs = m.or_(&is_sb[2], &is_sb[3]);
        fsm.when(m, &sub_borrow_subs, |fsm, m| {
            let not_cout = m.not_(&dec.alu_cout);
            fsm.set_r(&regs.carry_q_n, not_cout);
        });
        fsm.goto(m, "S_FETCH");
    });

    fsm.when(m, &is_op[OP_BIT as usize], |fsm, m| {
        let one = m.c(1, 1);
        fsm.set_o("acclo_we", one);
        let sel_logic = m.c(2, 2);
        fsm.set_o("acclo_sel", sel_logic);
        fsm.goto(m, "S_FETCH");
    });
}

fn emit_dec_macrot(
    fsm: &mut Fsm,
    m: &mut MLIRModule,
    regs: &CoreRegs,
    dec: &DecodeWires,
    is_op: &[Wire],
    is_sb: &[Wire],
) {
    fsm.when(m, &is_op[OP_MAC_ROT as usize], |fsm, m| {
        fsm.when(m, &is_sb[0], |fsm, m| {
            let opa_en = m.c(1, 1);
            fsm.set_o("opa_we", opa_en);
            let opa_zext = m.c(1, 2);
            fsm.set_o("opa_mode", opa_zext);
            let acclo_en = m.c(1, 1);
            fsm.set_o("acclo_we", acclo_en);
            let sel_misc_zero = m.c(3, 2);
            fsm.set_o("acclo_sel", sel_misc_zero);
            let acchi_en = m.c(1, 1);
            fsm.set_o("acchi_we", acchi_en);
            let sel_hi_zero = m.c(2, 2);
            fsm.set_o("acchi_sel", sel_hi_zero);
            let zero_72 = m.c(0, 72);
            fsm.set_r(&regs.dummy_acc_n, zero_72);
            let cnt_31 = m.c(31, 6);
            fsm.set_r(&regs.dp_cnt_n, cnt_31);
            fsm.goto(m, "S_DP_MAC");
        });
        fsm.when(m, &is_sb[1], |fsm, m| {
            let cnt_31 = m.c(31, 6);
            fsm.set_r(&regs.dp_cnt_n, cnt_31);
            fsm.goto(m, "S_DP_MAC");
        });
        let is_rot_any = m.any_of(&[
            is_sb[2].clone(),
            is_sb[3].clone(),
            is_sb[4].clone(),
            is_sb[5].clone(),
        ]);
        fsm.when(m, &is_rot_any, |fsm, m| {
            let acc_low6 = m.extract(&regs.acc_lo, 0, 6);
            let ir_low6 = m.extract(&regs.ir, 0, 6);
            let eff_amt = m.mux(&dec.cmd_b8, &acc_low6, &ir_low6);
            let is_wb32 = m.or_(&is_sb[4], &is_sb[5]);
            fsm.when(m, &is_wb32, |fsm, m| {
                let opa_en = m.c(1, 1);
                fsm.set_o("opa_we", opa_en);
                let opa_zext = m.c(1, 2);
                fsm.set_o("opa_mode", opa_zext);
            });
            fsm.set_r(&regs.dp_cnt_n, eff_amt);
            let rem_63 = m.c(63, 6);
            fsm.set_r(&regs.dp_rem_n, rem_63);
            let is_rl = m.or_(&is_sb[2], &is_sb[4]);
            fsm.set_r(&regs.rot_is_rl_n, is_rl);
            fsm.set_r(&regs.rot_wb32_n, is_wb32);
            fsm.goto(m, "S_DP_ROT");
        });
    });
}

fn emit_dec_misc(
    fsm: &mut Fsm,
    m: &mut MLIRModule,
    regs: &CoreRegs,
    is_op: &[Wire],
    is_sb: &[Wire],
) {
    fsm.when(m, &is_op[OP_MISC as usize], |fsm, m| {
        let sel3 = m.extract(&regs.ir, 0, 3);
        let mut s_is = Vec::with_capacity(8);
        for k in 0..8i128 {
            let ck = m.c(k, 3);
            s_is.push(m.eq(&sel3, &ck));
        }
        fsm.when(m, &is_sb[4], |fsm, m| {
            fsm.when(m, &s_is[0], |fsm, m| {
                let en = m.c(1, 1);
                fsm.set_o("opa_we", en);
                let push_mode = m.c(2, 2);
                fsm.set_o("opa_mode", push_mode);
            });
            fsm.when(m, &s_is[1], |fsm, m| {
                let en = m.c(1, 1);
                fsm.set_o("opa_we", en);
                let zext_mode = m.c(1, 2);
                fsm.set_o("opa_mode", zext_mode);
            });
            fsm.when(m, &s_is[3], |fsm, m| {
                let en = m.c(1, 1);
                fsm.set_o("mulb_we", en);
                let from_acc = m.c(2, 2);
                fsm.set_o("mulb_sel", from_acc);
            });
            fsm.when(m, &s_is[4], |fsm, m| {
                let enable_low = m.c(1, 1);
                fsm.set_o("acclo_we", enable_low);
                let select_low = m.c(1, 2);
                fsm.set_o("acclo_sel", select_low);
                let enable_high = m.c(1, 1);
                fsm.set_o("acchi_we", enable_high);
                let select_high = m.c(1, 2);
                fsm.set_o("acchi_sel", select_high);
            });
            fsm.when(m, &s_is[5], |fsm, m| {
                let enable_low = m.c(1, 1);
                fsm.set_o("acclo_we", enable_low);
                let select_low = m.c(3, 2);
                fsm.set_o("acclo_sel", select_low);
                let enable_high = m.c(1, 1);
                fsm.set_o("acchi_we", enable_high);
                let select_high = m.c(2, 2);
                fsm.set_o("acchi_sel", select_high);
            });
            fsm.when(m, &s_is[7], |fsm, m| {
                let carry_mode = m.extract(&regs.ir, 3, 2);
                let cmode_from_bit0 = m.c(0, 2);
                let use_bit0_carry = m.eq(&carry_mode, &cmode_from_bit0);
                let acc_b0 = m.extract(&regs.acc_lo, 0, 1);
                let cmode_invert = m.c(1, 2);
                let use_inv_carry = m.eq(&carry_mode, &cmode_invert);
                let inv_carry = m.not_(&regs.carry_q);
                let cmode_from_sign = m.c(2, 2);
                let use_sign_carry = m.eq(&carry_mode, &cmode_from_sign);
                let acc_b31 = m.extract(&regs.acc_lo, 31, 1);
                let ir_b5 = m.extract(&regs.ir, 5, 1);
                let cy_sign_or_imm = m.mux(&use_sign_carry, &acc_b31, &ir_b5);
                let cy_inv_or_rest = m.mux(&use_inv_carry, &inv_carry, &cy_sign_or_imm);
                let next_carry = m.mux(&use_bit0_carry, &acc_b0, &cy_inv_or_rest);
                fsm.set_r(&regs.carry_q_n, next_carry);
            });
            fsm.goto(m, "S_FETCH");
        });

        fsm.when(m, &is_sb[5], |fsm, m| {
            fsm.when(m, &s_is[0], |fsm, m| {
                fsm.goto(m, "S_DONE");
            });
            fsm.when(m, &s_is[1], |fsm, m| {
                fsm.goto(m, "S_FAULT");
            });
            fsm.when(m, &s_is[2], |fsm, m| {
                let valid = m.c(1, 1);
                fsm.set_o("key_valid", valid);
                fsm.goto(m, "S_FETCH");
            });
            fsm.when(m, &s_is[3], |fsm, m| {
                let enable_low = m.c(1, 1);
                fsm.set_o("acclo_we", enable_low);
                let sel_misc = m.c(3, 2);
                fsm.set_o("acclo_sel", sel_misc);
                fsm.goto(m, "S_FETCH");
            });
            fsm.when(m, &s_is[4], |fsm, m| {
                fsm.set_r(&regs.pc_n, regs.ret0.clone());
                fsm.set_r(&regs.ret0_n, regs.ret1.clone());
                fsm.set_r(&regs.ret1_n, regs.ret2.clone());
                fsm.goto(m, "S_FETCH");
            });
        });
    });
}

fn emit_wait_states(m: &mut MLIRModule, fsm: &mut Fsm, regs: &CoreRegs, dec: &DecodeWires) {
    fsm.in_state(m, "S_LD32_WAIT", |fsm, m| {
        let mut ls = Vec::with_capacity(8);
        for k in 0..8i128 {
            let ck = m.c(k, 3);
            ls.push(m.eq(&dec.cmd_sub, &ck));
        }
        let is_sub_m = m.or_(&ls[5], &ls[7]);
        let use_cin = m.or_(&ls[6], &ls[7]);
        let inv_carry = m.not_(&regs.carry_q);
        let cy_sub = m.mux(&is_sub_m, &inv_carry, &regs.carry_q);
        let cin_val = m.mux(&use_cin, &cy_sub, &is_sub_m);

        let op_wide72 = m.c(1, 2);
        let op_narrow32 = m.c(2, 2);
        let alu_op_ld = m.mux(&ls[3], &op_wide72, &op_narrow32);
        fsm.set_o("alu_op", alu_op_ld);
        fsm.set_o("alu_zlhs", ls[0].clone());
        let rhs_from_mem = m.c(0, 1);
        fsm.set_o("rhs_is_dec", rhs_from_mem);
        fsm.set_o("alu_sub", is_sub_m.clone());
        fsm.set_o("alu_cin", cin_val);

        let not_ls1 = m.not_(&ls[1]);
        fsm.set_o("acclo_we", not_ls1);
        let sel_sum = m.c(0, 2);
        fsm.set_o("acclo_sel", sel_sum);
        fsm.when(m, &ls[1], |fsm, m| {
            let en = m.c(1, 1);
            fsm.set_o("mulb_we", en);
            let from_mem = m.c(1, 2);
            fsm.set_o("mulb_sel", from_mem);
        });
        fsm.when(m, &ls[3], |fsm, m| {
            let en = m.c(1, 1);
            fsm.set_o("acchi_we", en);
            let from_hi = m.c(0, 2);
            fsm.set_o("acchi_sel", from_hi);
        });
        let ls_4567 = m.any_of(&[ls[4].clone(), ls[5].clone(), ls[6].clone(), ls[7].clone()]);
        fsm.when(m, &ls_4567, |fsm, m| {
            let not_cout = m.not_(&dec.alu_cout);
            let updated_carry = m.mux(&is_sub_m, &not_cout, &dec.alu_cout);
            fsm.set_r(&regs.carry_q_n, updated_carry);
        });
        fsm.goto(m, "S_FETCH");
    });

    fsm.in_state(m, "S_BYTE_WAIT", |fsm, m| {
        let enable_low = m.c(1, 1);
        fsm.set_o("acclo_we", enable_low);
        let sel_misc = m.c(3, 2);
        fsm.set_o("acclo_sel", sel_misc);
        let misc_byte = m.c(1, 1);
        fsm.set_o("misc_b", misc_byte);
        fsm.goto(m, "S_FETCH");
    });
}

fn emit_datapath_states(
    m: &mut MLIRModule,
    fsm: &mut Fsm,
    inp: &CoreInputs,
    regs: &CoreRegs,
    dec: &DecodeWires,
) -> Wire {
    fsm.in_state(m, "S_DP_MAC", |fsm, m| {
        let opa_en = m.c(1, 1);
        fsm.set_o("opa_we", opa_en);
        let shift_mode = m.c(0, 2);
        fsm.set_o("opa_mode", shift_mode);
        let shift_zero = m.c(0, 1);
        fsm.set_o("opa_rot0", shift_zero);
        let mulb_en = m.c(1, 1);
        fsm.set_o("mulb_we", mulb_en);
        let shr_mode = m.c(0, 2);
        fsm.set_o("mulb_sel", shr_mode);
        fsm.when(m, &dec.b_bit, |fsm, m| {
            let enable_low = m.c(1, 1);
            fsm.set_o("acclo_we", enable_low);
            let select_low = m.c(0, 2);
            fsm.set_o("acclo_sel", select_low);
            let enable_high = m.c(1, 1);
            fsm.set_o("acchi_we", enable_high);
            let select_high = m.c(0, 2);
            fsm.set_o("acchi_sel", select_high);
        });
        fsm.when(m, &dec.do_dm, |fsm, _m| {
            fsm.set_r(&regs.dummy_acc_n, dec.alu_sum72.clone());
        });
        fsm.when(m, &dec.dpcnt_z, |fsm, m| {
            fsm.goto(m, "S_FETCH");
        });
        let not_dpcnt_z = m.not_(&dec.dpcnt_z);
        fsm.when(m, &not_dpcnt_z, |fsm, _m| {
            fsm.set_r(&regs.dp_cnt_n, dec.dpcnt_dec.clone());
        });
    });

    let zero_rem = m.c(0, 6);
    let dprem_z = m.eq(&regs.dp_rem, &zero_rem);
    let rot_done = m.mux(&inp.h_ct, &dprem_z, &dec.dpcnt_z);
    let sc_dp_rot = fsm.sc(m, "S_DP_ROT");
    let in_dp_rot = m.eq(&fsm.state_q, &sc_dp_rot);
    fsm.in_state(m, "S_DP_ROT", |fsm, m| {
        fsm.when(m, &rot_done, |fsm, m| {
            fsm.when(m, &regs.rot_wb32, |fsm, m| {
                let enable_low = m.c(1, 1);
                fsm.set_o("acclo_we", enable_low);
                let sel_misc = m.c(3, 2);
                fsm.set_o("acclo_sel", sel_misc);
            });
            fsm.goto(m, "S_FETCH");
        });
        let not_rot_done = m.not_(&rot_done);
        fsm.when(m, &not_rot_done, |fsm, m| {
            let one_rem = m.c(1, 6);
            let dprem_dec = m.sub(&regs.dp_rem, &one_rem);
            fsm.set_r(&regs.dp_rem_n, dprem_dec);
            let not_dpcnt_z = m.not_(&dec.dpcnt_z);
            fsm.when(m, &not_dpcnt_z, |fsm, m| {
                let opa_en = m.c(1, 1);
                fsm.set_o("opa_we", opa_en);
                let shift_mode = m.c(0, 2);
                fsm.set_o("opa_mode", shift_mode);
                fsm.set_o("opa_rot0", regs.rot_is_rl.clone());
                fsm.set_r(&regs.dp_cnt_n, dec.dpcnt_dec.clone());
            });
        });
    });

    in_dp_rot
}

fn build_alu_and_reg_nexts(
    m: &mut MLIRModule,
    fsm: &Fsm,
    inp: &CoreInputs,
    regs: &CoreRegs,
    dec: &DecodeWires,
    in_dp_rot: &Wire,
) -> Stage1Nexts {
    let reg_src2 = m.extract(&regs.ir, 0, 2);
    let src_one = m.c(1, 2);
    let rs_eq_1 = m.eq(&reg_src2, &src_one);
    let src_two = m.c(2, 2);
    let rs_eq_2 = m.eq(&reg_src2, &src_two);
    let idx0_z32 = m.zext(&regs.idx0, 32);
    let reg_rhs_23 = m.mux(&rs_eq_2, &dec.opa_lo, &idx0_z32);
    let reg_rhs = m.mux(&rs_eq_1, &regs.mul_b, &reg_rhs_23);

    let c_alureg = m.c(i128::from(OP_ALU_REG), 4);
    let op_eq_alureg = m.eq(&dec.cmd_op, &c_alureg);
    let c_bit = m.c(i128::from(OP_BIT), 4);
    let op_eq_bit = m.eq(&dec.cmd_op, &c_bit);
    let bit_is_reg = m.and_(&op_eq_bit, &dec.cmd_b8);
    let use_reg_rhs = m.or_(&op_eq_alureg, &bit_is_reg);

    let c_mov11 = m.c(i128::from(OP_MOV11), 4);
    let op_eq_mov11 = m.eq(&dec.cmd_op, &c_mov11);
    let ir_hi3 = m.extract(&regs.ir, 8, 3);
    let zero_hi3 = m.c(0, 3);
    let imm_hi3 = m.mux(&op_eq_mov11, &ir_hi3, &zero_hi3);
    let imm11_cat = m.concat(&[imm_hi3, dec.cmd_imm8.clone()]);
    let imm_rhs = m.zext(&imm11_cat, 32);
    let rhs32 = m.mux(&use_reg_rhs, &reg_rhs, &imm_rhs);

    let mut s1: HashMap<&str, Wire> = HashMap::with_capacity(STAGE1_KEYS.len());
    for &k in &STAGE1_KEYS {
        let (_, def_w, cases) = fsm
            .out_cases
            .iter()
            .find(|(n, _, _)| n == k)
            .unwrap_or_else(|| panic!("Missing stage1 out_case: {k}"));
        let w = Fsm::group_disjoint(m, k, def_w, cases);
        s1.insert(k, w);
    }

    let alu_rhs_mux = m.mux(&s1["rhs_is_dec"], &rhs32, &inp.rdata);

    let opa_mode = &s1["opa_mode"];
    let opa_low63 = m.extract(&regs.op_a, 0, 63);
    let opa_msb = m.extract(&regs.op_a, 63, 1);
    let opa_rot_bit = m.and_(&s1["opa_rot0"], &opa_msb);
    let opa_left = m.concat(&[opa_low63, opa_rot_bit]);
    let opa_mode_b1 = m.extract(opa_mode, 1, 1);
    let acc_opa_hi = m.concat(&[regs.acc_lo.clone(), dec.opa_hi.clone()]);
    let opa_mode_b0 = m.extract(opa_mode, 0, 1);
    let acclo_z64 = m.zext(&regs.acc_lo, 64);
    let opa_val_01 = m.mux(&opa_mode_b0, &acclo_z64, &opa_left);
    let opa_val = m.mux(&opa_mode_b1, &acc_opa_hi, &opa_val_01);
    let opa_nxt = m.mux(&s1["opa_we"], &opa_val, &regs.op_a);

    let zero_op = m.c(0, 2);
    let is_mac_op = m.eq(&s1["alu_op"], &zero_op);
    let one_op = m.c(1, 2);
    let is_add72_op = m.eq(&s1["alu_op"], &one_op);
    let zero_lhs32 = m.c(0, 32);
    let lhs32_eff = m.mux(&s1["alu_zlhs"], &zero_lhs32, &regs.acc_lo);
    let not_alu_rhs = m.not_(&alu_rhs_mux);
    let rhs32_eff = m.mux(&s1["alu_sub"], &not_alu_rhs, &alu_rhs_mux);
    let mac_lhs = m.mux(&dec.do_dm, &regs.dummy_acc, &dec.acc_full);

    let lhs32_z72 = m.zext(&lhs32_eff, 72);
    let lhs_wide_or_narrow = m.mux(&is_add72_op, &dec.acc_full, &lhs32_z72);
    let lhs72 = m.mux(&is_mac_op, &mac_lhs, &lhs_wide_or_narrow);

    let opa_z72 = m.zext(&regs.op_a, 72);
    let rdata_z72 = m.zext(&inp.rdata, 72);
    let rhs32_z72 = m.zext(&rhs32_eff, 72);
    let rhs_mem_or_narrow = m.mux(&is_add72_op, &rdata_z72, &rhs32_z72);
    let rhs72 = m.mux(&is_mac_op, &opa_z72, &rhs_mem_or_narrow);

    let two_op = m.c(2, 2);
    let is_alu32_op = m.eq(&s1["alu_op"], &two_op);
    let cin_z72 = m.zext(&s1["alu_cin"], 72);
    let zero_cin72 = m.c(0, 72);
    let cin72 = m.mux(&is_alu32_op, &cin_z72, &zero_cin72);

    let sum_ab = m.add(&lhs72, &rhs72);
    let real_sum72 = m.add(&sum_ab, &cin72);
    let real_res32 = m.extract(&real_sum72, 0, 32);
    let real_hi40 = m.extract(&real_sum72, 32, 40);
    m.bind_next("%alu_sum72", &real_sum72);
    m.bind_next("%alu_res32", &real_res32);
    m.bind_next("%alu_hi40", &real_hi40);
    let real_cout = m.extract(&real_sum72, 32, 1);
    m.bind_next("%alu_cout", &real_cout);

    let alu_wires = AluStage1Wires {
        rhs32: &rhs32,
        real_res32: &real_res32,
        real_hi40: &real_hi40,
        s1: &s1,
    };
    build_acc_and_mulb_muxes(m, inp, regs, dec, in_dp_rot, &alu_wires, opa_nxt)
}

struct AluStage1Wires<'a> {
    rhs32: &'a Wire,
    real_res32: &'a Wire,
    real_hi40: &'a Wire,
    s1: &'a HashMap<&'a str, Wire>,
}

fn build_acc_and_mulb_muxes(
    m: &mut MLIRModule,
    inp: &CoreInputs,
    regs: &CoreRegs,
    dec: &DecodeWires,
    in_dp_rot: &Wire,
    alu: &AluStage1Wires<'_>,
    opa_nxt: Wire,
) -> Stage1Nexts {
    let sub_b1 = m.extract(&dec.cmd_sub, 1, 1);
    let bitwise_inclusive_or = m.or_(&regs.acc_lo, alu.rhs32);
    let sub_b0 = m.extract(&dec.cmd_sub, 0, 1);
    let bitwise_and = m.and_(&regs.acc_lo, alu.rhs32);
    let xor_val = m.xor(&regs.acc_lo, alu.rhs32);
    let bitwise_xor_or_and = m.mux(&sub_b0, &bitwise_and, &xor_val);
    let log32_w = m.mux(&sub_b1, &bitwise_inclusive_or, &bitwise_xor_or_and);

    let two_hw = m.c(2, 3);
    let is_half_w = m.eq(&dec.cmd_sub, &two_hw);
    let boff_b0 = m.extract(&regs.boff_q, 0, 1);
    let rdata_hi16 = m.extract(&inp.rdata, 16, 16);
    let rdata_lo16 = m.extract(&inp.rdata, 0, 16);
    let hw16_w = m.mux(&boff_b0, &rdata_hi16, &rdata_lo16);
    let hw16_z32 = m.zext(&hw16_w, 32);
    let byte_z32 = m.zext(&dec.rdata_byte_q, 32);
    let b_or_h_w = m.mux(&is_half_w, &hw16_z32, &byte_z32);

    let h_mask_any = m.or_(&inp.h_bool, &inp.h_arith);
    let c_misc_lf = m.c(i128::from(OP_MISC), 4);
    let op_eq_misc_lf = m.eq(&dec.cmd_op, &c_misc_lf);
    let c5_3_lf = m.c(5, 3);
    let sub_eq_5_lf = m.eq(&dec.cmd_sub, &c5_3_lf);
    let is_sys_lf = m.and_(&op_eq_misc_lf, &sub_eq_5_lf);
    let enable_lfsr_read = m.and_(&h_mask_any, &is_sys_lf);
    let lfsr_input_wire = m.inp("lfsr_in");
    let zero_lf32 = m.c(0, 32);
    let lfsr_or_z = m.mux(&enable_lfsr_read, &lfsr_input_wire, &zero_lf32);
    let z_or_lfsr = m.mux(in_dp_rot, &dec.opa_lo, &lfsr_or_z);
    let misc_w = m.mux(&alu.s1["misc_b"], &b_or_h_w, &z_or_lfsr);

    let acclo_sel = &alu.s1["acclo_sel"];
    let acclo_low_pair_sel = m.extract(acclo_sel, 0, 1);
    let acchi_lo32 = m.extract(&regs.acc_hi, 0, 32);
    let acclo_01 = m.mux(&acclo_low_pair_sel, &acchi_lo32, alu.real_res32);
    let acclo_high_pair_sel = m.extract(acclo_sel, 0, 1);
    let acclo_23 = m.mux(&acclo_high_pair_sel, &misc_w, &log32_w);
    let acclo_upper_sel = m.extract(acclo_sel, 1, 1);
    let acclo_val = m.mux(&acclo_upper_sel, &acclo_23, &acclo_01);
    let acclo_nxt = m.mux(&alu.s1["acclo_we"], &acclo_val, &regs.acc_lo);

    let acchi_sel = &alu.s1["acchi_sel"];
    let acchi_zero_sel = m.extract(acchi_sel, 1, 1);
    let zero_40 = m.c(0, 40);
    let acchi_shift_sel = m.extract(acchi_sel, 0, 1);
    let acchi_hi8 = m.extract(&regs.acc_hi, 32, 8);
    let acchi_hi8_z40 = m.zext(&acchi_hi8, 40);
    let acchi_keep_or_sum = m.mux(&acchi_shift_sel, &acchi_hi8_z40, alu.real_hi40);
    let acchi_val = m.mux(&acchi_zero_sel, &zero_40, &acchi_keep_or_sum);
    let acchi_nxt = m.mux(&alu.s1["acchi_we"], &acchi_val, &regs.acc_hi);

    let mulb_sel = &alu.s1["mulb_sel"];
    let mulb_acc_sel = m.extract(mulb_sel, 1, 1);
    let mulb_mem_sel = m.extract(mulb_sel, 0, 1);
    let zero_mb1 = m.c(0, 1);
    let mulb_hi31 = m.extract(&regs.mul_b, 1, 31);
    let mulb_shr1 = m.concat(&[zero_mb1, mulb_hi31]);
    let mulb_mem_or_shr = m.mux(&mulb_mem_sel, &inp.rdata, &mulb_shr1);
    let mulb_val = m.mux(&mulb_acc_sel, &regs.acc_lo, &mulb_mem_or_shr);
    let mulb_nxt = m.mux(&alu.s1["mulb_we"], &mulb_val, &regs.mul_b);

    Stage1Nexts {
        op_a: opa_nxt,
        acc_lo: acclo_nxt,
        acc_hi: acchi_nxt,
        mul_b: mulb_nxt,
    }
}

fn bind_registers_and_emit(
    mut m: MLIRModule,
    fsm: &Fsm,
    inp: &CoreInputs,
    regs: CoreRegs,
    dec: &DecodeWires,
    nexts: &Stage1Nexts,
    ram_seed_base: usize,
) -> String {
    for (nxt_name, def_w, cases) in &fsm.reg_cases {
        if nxt_name == &regs.op_a_n {
            m.bind_next(nxt_name, &nexts.op_a);
        } else if nxt_name == &regs.acc_lo_n {
            m.bind_next(nxt_name, &nexts.acc_lo);
        } else if nxt_name == &regs.acc_hi_n {
            m.bind_next(nxt_name, &nexts.acc_hi);
        } else if nxt_name == &regs.mul_b_n {
            m.bind_next(nxt_name, &nexts.mul_b);
        } else {
            let val = Fsm::group_disjoint(&mut m, nxt_name, def_w, cases);
            m.bind_next(nxt_name, &val);
        }
    }

    let mut s2: HashMap<&str, Wire> = HashMap::new();
    for (k, def_w, cases) in &fsm.out_cases {
        if !STAGE1_KEYS.contains(&k.as_str()) {
            let w = Fsm::group_disjoint(&mut m, k, def_w, cases);
            s2.insert(k.as_str(), w);
        }
    }

    let acc_byte0 = m.extract(&regs.acc_lo, 0, 8);
    let rep_acc_byte0 = rep_byte32(&mut m, &acc_byte0);
    let fsm_wdata32 = m.mux(&s2["w_is_byte"], &rep_acc_byte0, &regs.acc_lo);

    let c_seed_base = m.c(i128::try_from(ram_seed_base).unwrap(), 10);
    let seed_idx = m.inp("seed_idx");
    let seed_idx_hi3 = m.extract(&seed_idx, 2, 3);
    let seed_idx_z10 = m.zext(&seed_idx_hi3, 10);
    let seed_waddr = m.add(&c_seed_base, &seed_idx_z10);
    let seed_idx_lo2 = m.extract(&seed_idx, 0, 2);
    let seed_wstrb = byte_strobe4(&mut m, &seed_idx_lo2);
    let seed_byte = m.inp("seed_byte");
    let seed_wdata = rep_byte32(&mut m, &seed_byte);

    let seed_we = m.inp("seed_we");
    let final_addr10 = m.mux(&seed_we, &seed_waddr, &dec.addr_sum10);
    let final_wstrb = m.mux(&seed_we, &seed_wstrb, &s2["fsm_wstrb"]);
    let final_wdata = m.mux(&seed_we, &seed_wdata, &fsm_wdata32);

    let dm_lo32 = m.extract(&regs.dummy_acc, 0, 32);
    let dm_mid32 = m.extract(&regs.dummy_acc, 32, 32);
    let dm_xor01 = m.xor(&dm_lo32, &dm_mid32);
    let dm_hi8 = m.extract(&regs.dummy_acc, 64, 8);
    let dm_hi8_z32 = m.zext(&dm_hi8, 32);
    let dm_fold = m.xor(&dm_xor01, &dm_hi8_z32);
    let zero_dm32 = m.c(0, 32);
    let dummy_lo = m.mux(&inp.h_macp, &dm_fold, &zero_dm32);

    println!(
        "Generated @pqc_ecc_circt_core with {} states and {} registers",
        fsm.state_ids.len(),
        m.regs.len()
    );
    let key_byte_out = m.extract(&regs.acc_lo, 0, 8);
    let emitted = m.emit(&[
        regs.pc,
        final_addr10,
        final_wstrb,
        final_wdata,
        key_byte_out,
        s2["key_valid"].clone(),
        s2["done"].clone(),
        s2["fault_trig"].clone(),
        dummy_lo,
    ]);
    format!("module {{\n{emitted}\n}}\n")
}

pub fn build_pqc_ecc_circt_module(
    ram_zp_base: usize,
    ram_seed_base: usize,
    entry_pc: usize,
    ucode_ebrs: usize,
) -> String {
    let (mut m, mut fsm, inp, regs) = init_module_and_regs();
    let dec = build_decode_wires(&mut m, &mut fsm, &inp, &regs, ram_zp_base);

    emit_front_states(&mut m, &mut fsm, &inp, &regs, entry_pc, ucode_ebrs);

    fsm.in_state(&mut m, "S_DEC", |fsm, m| {
        let mut is_op = Vec::with_capacity(14);
        for k in 0..14i128 {
            let ck = m.c(k, 4);
            is_op.push(m.eq(&dec.cmd_op, &ck));
        }
        let mut is_sb = Vec::with_capacity(8);
        for k in 0..8i128 {
            let ck = m.c(k, 3);
            is_sb.push(m.eq(&dec.cmd_sub, &ck));
        }
        emit_dec_flow_and_idx(fsm, m, &regs, &dec, &is_op, &is_sb);
        emit_dec_mem_ops(fsm, m, &regs, &dec, &is_op, &is_sb);
        emit_dec_alu_and_bit(fsm, m, &regs, &dec, &is_op, &is_sb);
        emit_dec_macrot(fsm, m, &regs, &dec, &is_op, &is_sb);
        emit_dec_misc(fsm, m, &regs, &is_op, &is_sb);
    });

    emit_wait_states(&mut m, &mut fsm, &regs, &dec);
    let in_dp_rot = emit_datapath_states(&mut m, &mut fsm, &inp, &regs, &dec);
    let nexts = build_alu_and_reg_nexts(&mut m, &fsm, &inp, &regs, &dec, &in_dp_rot);
    bind_registers_and_emit(m, &fsm, &inp, regs, &dec, &nexts, ram_seed_base)
}
