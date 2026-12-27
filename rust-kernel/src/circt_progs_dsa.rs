use std::collections::HashMap;

use crate::circt_asm::{
    C_ALGO0, C_ALGO1, C_ALGO2, C_CY, C_H_ARITH, C_H_BOOL, C_H_FAULT, C_NEG, C_Z, UAsm16,
};

#[derive(Clone, Copy)]
struct DsaHarden {
    mask: Option<u32>,
}

impl DsaHarden {
    fn any(self) -> bool {
        self.mask.is_none()
    }
    fn bool_mask(self) -> bool {
        self.mask.is_none_or(|m| (m & 0x08) != 0)
    }
    fn arith_mask(self) -> bool {
        self.mask.is_none_or(|m| (m & 0x10) != 0)
    }
    fn fault_chk(self) -> bool {
        self.mask.is_none_or(|m| (m & 0x40) != 0)
    }
}

fn emit_shared_leaf_utils(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: DsaHarden,
) {
    u.label("SUB_MEM_ZERO");
    u.mov_imm(0);
    u.label("SUB_MEM_FILL");
    u.st32(0, 1);
    u.add_i0(0, 1);
    u.djnz("SUB_MEM_FILL");
    u.ret();

    u.label("SUB_MEM_ONES");
    u.ld_acc(r["C_ALLONES"], 0);
    u.jmp("SUB_MEM_FILL");

    u.label("SUB_COPY_68");
    u.set_cnt(67);
    u.jmp("SUB_MEM_COPY");
    u.label("SUB_COPY_L");
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.label("SUB_MEM_COPY");
    u.ld_acc(0, 2);
    u.st32(0, 1);
    u.add_i1(1, 1);
    u.add_i0(0, 1);
    u.djnz("SUB_MEM_COPY");
    u.ret();

    u.label("SUB_CT_SELECT_L");
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.label("SUB_CT_SELECT");
    u.ld_mulb(0, 2);
    u.ld_acc(0, 1);
    u.cmov_mulb();
    u.st32(0, 1);
    u.add_i1(1, 1);
    u.add_i0(0, 1);
    u.djnz("SUB_CT_SELECT");
    u.ret();

    u.label("SUB_BIG_IS_ZERO_L");
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.label("SUB_BIG_IS_ZERO");
    u.mov_imm(0);
    u.set_mulb();
    u.label("BIZ_LP");
    u.ld_acc(0, 1);
    u.or_mulb();
    u.set_mulb();
    u.add_i0(0, 1);
    u.djnz("BIZ_LP");
    u.mov_mulb();
    u.ret();

    u.label("SUB_EMIT_32");
    u.set_i1(0);
    u.set_cnt(31);
    u.label("SUB_EMIT_BYTES");
    u.ld_byte_i01();
    u.emit_acc();
    u.add_i1(1, 1);
    u.djnz("SUB_EMIT_BYTES");
    u.ret();

    // Logical right shift op_a (zext32) by mul_b (0..31) into acc_lo.
    u.label("SUB_SHR32_DYN");
    u.mov_imm(64);
    u.sub_mulb();
    u.rotl64_acc();
    u.mov_opa();
    u.ret();

    // Increment V_SETA_CNT and set Z=1 when V_SETA_CNT == 256.
    u.label("SUB_INC_SETA256");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.add_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.ld_sub32(r["C_C256"], 0);
    u.ret();

    // Increment V_SETA_CNT and set Z=1 when V_SETA_CNT equals the limit in acc_lo.
    u.label("SUB_INC_SETA");
    u.set_mulb();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.add_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.sub_mulb();
    u.ret();

    if h.bool_mask() || h.arith_mask() {
        u.label("SUB_LATCH_MASK");
        u.read_lfsr();
        u.ld_mulb(r["C_GOLDEN32"], 0);
        u.xor_mulb();
        u.st32(l["V_BMASK"], 0);
        u.ret();
    }
}

fn emit_bool_mask_subs(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: DsaHarden,
) {
    if !h.bool_mask() {
        return;
    }
    u.label("SUB_BMASK_WORD");
    u.st32(l["V_TMP6"], 0);
    u.shl32_imm(3);
    u.set_mulb();
    u.ld_acc(l["V_TMP6"], 0);
    u.shl32_imm(11);
    u.zext_opa();
    u.ld_acc(r["C_ALLONES"], 0);
    u.xor_mulb();
    u.xor_opa();
    u.set_mulb();
    u.ld_acc(l["V_TMP6"], 0);
    u.xor_mulb();
    u.ld_mulb(l["V_BMASK"], 0);
    u.xor_mulb();
    u.set_mulb();
    u.shr32_imm(13);
    u.xor_mulb();
    u.set_mulb();
    u.shl32_imm(7);
    u.xor_mulb();
    u.ret();

    u.label("SUB_BMASK_BYTE");
    u.st32(l["V_TMP7"], 0);
    u.shr32_imm(2);
    u.call("SUB_BMASK_WORD");
    u.zext_opa();
    u.ld_acc(l["V_TMP7"], 0);
    u.and_imm(3);
    u.set_mulb();
    u.add_mulb();
    u.set_mulb();
    u.add_mulb();
    u.set_mulb();
    u.add_mulb();
    u.set_mulb();
    u.call("SUB_SHR32_DYN");
    u.and_imm(0xFF);
    u.ret();

    u.label("SUB_XOR_BMASK_SETA");
    if h.any() {
        u.skip_if(C_H_BOOL, false);
        u.ret();
    }
    u.st32(l["V_TMP5"], 0);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.call("SUB_BMASK_BYTE");
    u.ld_mulb(l["V_TMP5"], 0);
    u.xor_mulb();
    u.ret();
}

fn emit_keccak_theta(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    // Keccak-f[1600] over 50 words at V_TMP0 using private V_K1..V_K5.
    u.label("SUB_KECCAK");
    u.mov_imm(r["ROM_KECCAK_RC"]);
    u.st32(l["V_K1"], 0);

    u.label("KEC_RND");
    // 1. Theta column parity.
    u.set_i1(l["RAM_KC"]);
    u.ld_acc(l["V_TMP0"], 0);
    u.acc_to_i0();
    u.set_cnt(9);
    u.label("KEC_TH1");
    u.ld_acc(0, 1);
    u.ld_mulb(10, 1);
    u.xor_mulb();
    u.ld_mulb(20, 1);
    u.xor_mulb();
    u.ld_mulb(30, 1);
    u.xor_mulb();
    u.ld_mulb(40, 1);
    u.xor_mulb();
    u.st32(0, 2);
    u.add_i0(0, 1);
    u.add_i1(1, 1);
    u.djnz("KEC_TH1");

    // 2. Theta D.
    u.mov_imm(4);
    u.st32(l["V_K2"], 0);
    u.label("KEC_TH2X");
    u.ld_acc(l["V_K2"], 0);
    u.add_imm(r["ROM_THETA_NB"]);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.acc_to_i0();
    u.shr32_imm(16);
    u.acc_to_i1();
    u.ld_acc(0, 1);
    u.push_opa();
    u.ld_acc(1, 1);
    u.push_opa();
    u.rotl64_imm(1);
    u.mov_opa();
    u.ld_mulb(0, 2);
    u.xor_mulb();
    u.st32(l["V_K3"], 0);
    u.push_opa();
    u.mov_opa();
    u.ld_mulb(1, 2);
    u.xor_mulb();
    u.st32(l["V_K4"], 0);

    u.ld_acc(l["V_K2"], 0);
    u.shl32_imm(1);
    u.ld_add32(l["V_TMP0"], 0);
    u.acc_to_i0();
    u.set_cnt(4);
    u.label("KEC_TH2Y");
    u.ld_mulb(l["V_K3"], 0);
    u.ld_acc(0, 1);
    u.xor_mulb();
    u.st32(0, 1);
    u.ld_mulb(l["V_K4"], 0);
    u.ld_acc(1, 1);
    u.xor_mulb();
    u.st32(1, 1);
    u.add_i0(0, 10);
    u.djnz("KEC_TH2Y");
    u.ld_acc(l["V_K2"], 0);
    u.sub_imm(1);
    u.st32(l["V_K2"], 0);
    u.br(C_NEG, "KEC_TH2X", true);
}

fn emit_keccak_rhopi(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    // 3. Rho and Pi.
    u.ld_acc(l["V_TMP0"], 0);
    u.acc_to_i0();
    u.ld_acc(2, 1);
    u.st32(l["V_K2"], 0);
    u.ld_acc(3, 1);
    u.st32(l["V_K3"], 0);
    u.set_i0(0);
    u.set_cnt(23);
    u.label("KEC_RP");
    u.set_i1(r["ROM_KECCAK_RHOPI"]);
    u.ld_half16_i10();
    u.st32(l["V_K4"], 0);
    u.shr32_imm(8);
    u.st32(l["V_K5"], 0);
    u.ld_acc(l["V_K4"], 0);
    u.and_imm(0xFF);
    u.ld_add32(l["V_TMP0"], 0);
    u.acc_to_i1();
    u.ld_acc(l["V_K2"], 0);
    u.push_opa();
    u.ld_acc(l["V_K3"], 0);
    u.push_opa();
    u.ld_acc(l["V_K5"], 0);
    u.rotl64_acc();
    u.ld_acc(0, 2);
    u.st32(l["V_K2"], 0);
    u.mov_opa();
    u.st32(0, 2);
    u.push_opa();
    u.ld_acc(1, 2);
    u.st32(l["V_K3"], 0);
    u.mov_opa();
    u.st32(1, 2);
    u.add_i0(0, 1);
    u.djnz("KEC_RP");
}

fn emit_keccak_chi_iota(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    // 4. Chi.
    u.ld_acc(l["V_TMP0"], 0);
    u.st32(l["V_K2"], 0);
    u.label("KEC_CHIR");
    u.set_i0(l["RAM_KC"]);
    u.ld_acc(l["V_K2"], 0);
    u.acc_to_i1();
    u.set_cnt(9);
    u.label("KEC_CHICP");
    u.ld_acc(0, 2);
    u.st32(0, 1);
    u.add_i1(1, 1);
    u.add_i0(0, 1);
    u.djnz("KEC_CHICP");

    u.mov_imm(9);
    u.st32(l["V_K4"], 0);
    u.label("KEC_CHIC");
    u.ld_acc(l["V_K4"], 0);
    u.add_imm(r["ROM_CHI_IDX10"]);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.acc_to_i1();
    u.shr32_imm(16);
    u.acc_to_i0();
    u.ld_mulb(0, 1);
    u.ld_acc(r["C_ALLONES"], 0);
    u.xor_mulb();
    u.ld_mulb(0, 2);
    u.and_mulb();
    u.set_mulb();
    u.ld_acc(l["V_K4"], 0);
    u.acc_to_i1();
    u.set_i0(l["RAM_KC"]);
    u.ld_acc(0, 3);
    u.xor_mulb();
    u.set_mulb();
    u.ld_acc(l["V_K2"], 0);
    u.acc_to_i0();
    u.mov_mulb();
    u.st32(0, 3);
    u.ld_acc(l["V_K4"], 0);
    u.sub_imm(1);
    u.st32(l["V_K4"], 0);
    u.br(C_NEG, "KEC_CHIC", true);

    u.ld_acc(l["V_K2"], 0);
    u.add_imm(10);
    u.st32(l["V_K2"], 0);
    u.ld_sub32(l["V_TMP0"], 0);
    u.sub_imm(50);
    u.br(C_Z, "KEC_CHIR", true);

    // 5. Iota.
    u.ld_acc(l["V_K1"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_TMP0"], 0);
    u.acc_to_i1();
    u.ld_mulb(0, 1);
    u.ld_acc(0, 2);
    u.xor_mulb();
    u.st32(0, 2);
    u.ld_mulb(1, 1);
    u.ld_acc(1, 2);
    u.xor_mulb();
    u.st32(1, 2);
    u.ld_acc(l["V_K1"], 0);
    u.add_imm(2);
    u.st32(l["V_K1"], 0);
    u.sub_imm(r["ROM_KECCAK_RC"] + 48);
    u.br(C_Z, "KEC_RND", true);
    u.ret();
}

fn emit_sponge_init_absorb(u: &mut UAsm16, l: &HashMap<String, usize>, h: DsaHarden) {
    // Unified sponge helpers ([0..49]=state, [50]=position, [51]=rate).
    u.label("SUB_WORK_INIT");
    u.set_i0(l["RAM_WORK_SP"]);
    u.label("SUB_SP_INIT");
    u.st32(51, 1);
    u.mov_imm(0x80);
    u.st32(l["V_ST_NIB"], 0);
    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.set_cnt(50);
    u.jmp("SUB_MEM_ZERO");

    u.label("SUB_TR_ABSORB");
    u.set_i0(l["RAM_TR_SP"]);
    u.jmp("SUB_SP_ABSORB");
    u.label("SUB_WORK_ABSORB");
    u.set_i0(l["RAM_WORK_SP"]);
    u.label("SUB_SP_ABSORB");
    u.and_imm(0xFF);
    u.set_mulb();
    u.ld_acc(50, 1);
    u.acc_to_i1();
    u.ld_byte_i01();
    u.xor_mulb();
    u.st_byte_i01();
    u.ld_acc(50, 1);
    u.add_imm(1);
    u.st32(50, 1);
    u.ld_sub32(51, 1);
    u.skip_if(C_Z, false);
    u.ret();
    u.mov_imm(0);
    u.st32(50, 1);
    u.mov_i0();
    u.st32(l["V_TMP0"], 0);
    u.jmp("SUB_KECCAK");

    u.label("SUB_WORK_INIT_SEED32");
    u.set_i0(l["RAM_SEED"]);
    u.mov_imm(136);
    u.jmp("SUB_WIA_32");
    if h.arith_mask() {
        u.label("SUB_WORK_INIT_BMASK4");
        u.set_i0(l["V_BMASK"]);
        u.mov_imm(136);
        u.set_mulb();
        u.mov_imm(4);
        u.jmp("SUB_WORK_INIT_ABS");
    }
    u.label("SUB_WIA_32");
    u.set_mulb();
    u.mov_imm(32);
    u.label("SUB_WORK_INIT_ABS");
    u.st32(l["V_TMP5"], 0);
    u.mov_i0();
    u.st32(l["V_TMP4"], 0);
    u.mov_mulb();
    u.call("SUB_WORK_INIT");
    u.label("WAB_LP");
    u.ld_acc(l["V_TMP4"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.ld_byte_i01();
    u.call("SUB_WORK_ABSORB");
    u.ld_acc(l["V_TMP5"], 0);
    u.call("SUB_INC_SETA");
    u.br(C_Z, "WAB_LP", true);
    u.ret();
}

fn emit_sponge_finalize_squeeze(u: &mut UAsm16, l: &HashMap<String, usize>) {
    u.label("SUB_ABS2_FIN");
    u.st32(l["V_TMP4"], 0);
    u.mov_mulb();
    u.st32(l["V_SETA_CNT"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.call("SUB_WORK_ABSORB");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.label("SUB_ABS1_FIN");
    u.call("SUB_WORK_ABSORB");
    u.label("SUB_WORK_FINALIZE");
    u.set_i0(l["RAM_WORK_SP"]);
    u.label("SUB_SP_FINALIZE");
    u.mov_imm(0x80);
    u.st32(l["V_ST_NIB"], 0);
    u.ld_acc(50, 1);
    u.acc_to_i1();
    u.mov_imm(0);
    u.st32(50, 1);
    u.ld_byte_i01();
    u.xor_imm(0x1F);
    u.st_byte_i01();
    u.ld_acc(51, 1);
    u.sub_imm(1);
    u.acc_to_i1();
    u.ld_byte_i01();
    u.xor_imm(0x80);
    u.st_byte_i01();
    u.mov_i0();
    u.st32(l["V_TMP0"], 0);
    u.jmp("SUB_KECCAK");

    u.label("SUB_WORK_SQUEEZE");
    u.set_i0(l["RAM_WORK_SP"]);
    u.ld_acc(50, 1);
    u.ld_sub32(51, 1);
    u.br(C_Z, "WSQ_RD", true);
    u.mov_imm(0);
    u.st32(50, 1);
    u.mov_imm(l["RAM_WORK_SP"]);
    u.st32(l["V_TMP0"], 0);
    u.call("SUB_KECCAK");
    u.set_i0(l["RAM_WORK_SP"]);
    u.label("WSQ_RD");
    u.ld_acc(50, 1);
    u.acc_to_i1();
    u.add_imm(1);
    u.st32(50, 1);
    u.ld_byte_i01();
    u.ret();

    u.label("SUB_SQUEEZE_U24");
    u.call("SUB_WORK_SQUEEZE");
    u.st32(l["V_TMP4"], 0);
    u.call("SUB_WORK_SQUEEZE");
    u.shl32_imm(8);
    u.ld_mulb(l["V_TMP4"], 0);
    u.or_mulb();
    u.st32(l["V_TMP4"], 0);
    u.jmp("SUB_WORK_SQUEEZE");
}

fn emit_mldsa_poly24_and_mont(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
) {
    u.label("SUB_GET_DST_CNT_P24");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.label("SUB_GET_DST_P24");
    u.set_mulb();
    u.ld_acc(l["V_SETA_DST"], 0);
    u.acc_to_i0();
    u.mov_mulb();
    u.label("SUB_GET_POLY24");
    u.set_mulb();
    u.add_mulb();
    u.add_mulb();
    u.acc_to_i1();
    u.ld_byte_i01();
    u.st32(l["V_TMP6"], 0);
    u.add_i1(1, 1);
    u.ld_byte_i01();
    u.shl32_imm(8);
    u.ld_mulb(l["V_TMP6"], 0);
    u.or_mulb();
    u.st32(l["V_TMP6"], 0);
    u.add_i1(1, 1);
    u.ld_byte_i01();
    u.shl32_imm(16);
    u.ld_mulb(l["V_TMP6"], 0);
    u.or_mulb();
    u.ret();

    u.label("SUB_SET_DST_CNT_P24");
    u.ld_mulb(l["V_SETA_CNT"], 0);
    u.label("SUB_SET_DST_P24");
    u.st32(l["V_TMP6"], 0);
    u.ld_acc(l["V_SETA_DST"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_TMP6"], 0);
    u.label("SUB_SET_POLY24");
    u.st32(l["V_TMP6"], 0);
    u.mov_mulb();
    u.add_mulb();
    u.add_mulb();
    u.acc_to_i1();
    u.ld_acc(l["V_TMP6"], 0);
    u.msb_to_carry();
    u.ld_mulb(r["C_MLDSA_Q"], 0);
    u.cadd_mulb();
    u.csub_mulb();
    u.st32(l["V_TMP6"], 0);
    u.st_byte_i01();
    u.shr32_imm(8);
    u.add_i1(1, 1);
    u.st_byte_i01();
    u.ld_acc(l["V_TMP6"], 0);
    u.shr32_imm(16);
    u.add_i1(1, 1);
    u.st_byte_i01();
    u.ret();

    u.label("SUB_MONT_MUL_Q");
    u.mac_init();
    u.st32_shr(l["V_TMP6"], 0);
    u.st32(l["V_TMP7"], 0);
    u.ld_mulb(r["C_QNEGINV"], 0);
    u.ld_acc(l["V_TMP6"], 0);
    u.mac_init();
    u.set_mulb();
    u.ld_acc(r["C_MLDSA_Q"], 0);
    u.mac_init();
    u.ld_add72(l["V_TMP6"], 0);
    u.shr_acc32();
    u.ld_add32(l["V_TMP7"], 0);
    u.ld_mulb(r["C_MLDSA_Q"], 0);
    u.csub_mulb();
    u.ret();
}

fn emit_mldsa_bitpack(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    u.label("SUB_BP_RESET");
    u.mov_imm(0);
    u.st32(l["V_BP_BUF"], 0);
    u.st32(l["V_BP_BITS"], 0);
    u.st32(l["V_BP_HTR"], 0);
    u.ret();

    u.label("SUB_BP_PUSH8");
    u.st32(l["V_TMP6"], 0);
    u.mov_imm(8);
    u.jmp("SUB_BP_PUSH");
    u.label("SUB_BP_PUSH10");
    u.st32(l["V_TMP6"], 0);
    u.mov_imm(10);
    u.label("SUB_BP_PUSH");
    u.st32(l["V_TMP7"], 0);
    u.ld_acc(l["V_TMP6"], 0);
    u.zext_opa();
    u.ld_acc(l["V_BP_BITS"], 0);
    u.shlu64_acc();
    u.mov_opa();
    u.ld_mulb(l["V_BP_BUF"], 0);
    u.or_mulb();
    u.st32(l["V_BP_BUF"], 0);
    u.ld_acc(l["V_BP_BITS"], 0);
    u.ld_add32(l["V_TMP7"], 0);
    u.st32(l["V_BP_BITS"], 0);
    u.label("BP_LP");
    u.ld_acc(l["V_BP_BITS"], 0);
    u.sub_imm(8);
    u.skip_if(C_CY, true);
    u.ret();
    u.st32(l["V_BP_BITS"], 0);
    u.ld_acc(l["V_BP_BUF"], 0);
    u.emit_acc();
    u.ld_acc(l["V_BP_HTR"], 0);
    u.br(C_Z, "BP_SHF", false);
    u.ld_acc(l["V_BP_BUF"], 0);
    u.call("SUB_TR_ABSORB");
    u.label("BP_SHF");
    u.ld_acc(l["V_BP_BUF"], 0);
    u.shr32_imm(8);
    u.st32(l["V_BP_BUF"], 0);
    u.jmp("BP_LP");

    // Push 13-bit (4096 - t0) via SUB_BP_PUSH from t in V_TMP4 and t1 in acc_lo.
    u.label("SUB_EMIT_T0_COEFF");
    u.shl32_imm(13);
    u.set_mulb();
    u.ld_acc(l["V_TMP4"], 0);
    u.sub_mulb();
    u.set_mulb();
    u.ld_acc(r["C_C4096"], 0);
    u.sub_mulb();
    u.ld_mulb(r["C_MASK13"], 0);
    u.and_mulb();
    u.st32(l["V_TMP6"], 0);
    u.mov_imm(13);
    u.jmp("SUB_BP_PUSH");
}

fn emit_mldsa_ntt_setup_and_zeta(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
) {
    // Unified forward and inverse NTT on V_SETA_DST.
    u.label("SUB_NTT");
    u.ld_acc(l["V_NTT_INV"], 0);
    u.shl32_imm(8);
    u.st32(l["V_NTT_M"], 0);
    u.mov_imm(0);
    u.st32(l["V_NTT_STEP"], 0);

    u.label("NTT_STEP");
    u.ld_acc(l["V_NTT_INV"], 0);
    u.br(C_Z, "NTT_LF", false);
    u.mov_imm(1);
    u.zext_opa();
    u.ld_acc(l["V_NTT_STEP"], 0);
    u.shlu64_acc();
    u.mov_opa();
    u.jmp("NTT_LEN_OK");
    u.label("NTT_LF");
    u.mov_imm(128);
    u.zext_opa();
    u.ld_mulb(l["V_NTT_STEP"], 0);
    u.call("SUB_SHR32_DYN");
    u.label("NTT_LEN_OK");
    u.st32(l["V_NTT_LEN"], 0);
    u.mov_imm(0);
    u.st32(l["V_NTT_START"], 0);

    u.label("NTT_BLK");
    u.mov_imm(1);
    u.ld_sub32(l["V_NTT_INV"], 0);
    u.ld_sub32(l["V_NTT_INV"], 0);
    u.ld_add32(l["V_NTT_M"], 0);
    u.st32(l["V_NTT_M"], 0);
    u.st32(l["V_TMP2"], 0);
    u.set_cnt(7);
    u.ld_acc(r["C_MONT_ONE"], 0);
    u.st32(l["V_NTT_Z"], 0);
    u.label("NTT_ZLP");
    u.ld_mulb(l["V_NTT_Z"], 0);
    u.mov_mulb();
    u.call("SUB_MONT_MUL_Q");
    u.st32(l["V_NTT_Z"], 0);
    u.ld_acc(l["V_TMP2"], 0);
    u.lsb_to_carry();
    u.shr32_imm(1);
    u.st32(l["V_TMP2"], 0);
    u.br(C_CY, "NTT_ZNX", true);
    u.ld_mulb(l["V_NTT_Z"], 0);
    u.ld_acc(r["C_ZETA_ROOT"], 0);
    u.call("SUB_MONT_MUL_Q");
    u.st32(l["V_NTT_Z"], 0);
    u.label("NTT_ZNX");
    u.djnz("NTT_ZLP");
}

fn emit_mldsa_ntt_butterfly_and_scale(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
) {
    u.ld_acc(l["V_NTT_START"], 0);
    u.st32(l["V_TMP2"], 0);
    u.ld_acc(l["V_NTT_LEN"], 0);
    u.sub_imm(1);
    u.acc_to_cnt();
    u.label("NTT_BF");
    u.ld_acc(l["V_TMP2"], 0);
    u.call("SUB_GET_DST_P24");
    u.st32(l["V_TMP4"], 0);
    u.ld_acc(l["V_TMP2"], 0);
    u.ld_add32(l["V_NTT_LEN"], 0);
    u.call("SUB_GET_POLY24");
    u.st32(l["V_TMP5"], 0);

    u.ld_acc(l["V_NTT_INV"], 0);
    u.br(C_Z, "NTT_BFI", true);
    u.ld_mulb(l["V_NTT_Z"], 0);
    u.ld_acc(l["V_TMP5"], 0);
    u.call("SUB_MONT_MUL_Q");
    u.st32(l["V_TMP5"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.ld_sub32(l["V_TMP5"], 0);
    u.st32(l["V_TMP1"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.ld_add32(l["V_TMP5"], 0);
    u.jmp("NTT_BFW");

    u.label("NTT_BFI");
    u.ld_acc(l["V_TMP5"], 0);
    u.ld_sub32(l["V_TMP4"], 0);
    u.msb_to_carry();
    u.ld_mulb(r["C_MLDSA_Q"], 0);
    u.cadd_mulb();
    u.ld_mulb(l["V_NTT_Z"], 0);
    u.call("SUB_MONT_MUL_Q");
    u.st32(l["V_TMP1"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.ld_add32(l["V_TMP5"], 0);

    u.label("NTT_BFW");
    u.ld_mulb(l["V_TMP2"], 0);
    u.call("SUB_SET_DST_P24");
    u.ld_acc(l["V_TMP2"], 0);
    u.ld_add32(l["V_NTT_LEN"], 0);
    u.set_mulb();
    u.ld_acc(l["V_TMP1"], 0);
    u.call("SUB_SET_POLY24");

    u.ld_acc(l["V_TMP2"], 0);
    u.add_imm(1);
    u.st32(l["V_TMP2"], 0);
    u.djnz("NTT_BF");

    u.ld_acc(l["V_NTT_LEN"], 0);
    u.shl32_imm(1);
    u.ld_add32(l["V_NTT_START"], 0);
    u.st32(l["V_NTT_START"], 0);
    u.ld_sub32(r["C_C256"], 0);
    u.br(C_Z, "NTT_BLK", true);
    u.ld_acc(l["V_NTT_STEP"], 0);
    u.add_imm(1);
    u.st32(l["V_NTT_STEP"], 0);
    u.sub_imm(8);
    u.br(C_Z, "NTT_STEP", true);

    u.ld_acc(l["V_NTT_INV"], 0);
    u.skip_if(C_Z, true);
    u.ret();
    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("NTT_SCLP");
    u.call("SUB_GET_DST_CNT_P24");
    u.ld_mulb(r["C_INTT_SCALE"], 0);
    u.call("SUB_MONT_MUL_Q");
    u.call("SUB_SET_DST_CNT_P24");
    u.call("SUB_INC_SETA256");
    u.br(C_Z, "NTT_SCLP", true);
    u.ret();
}

fn emit_mldsa_sample_eta_init(u: &mut UAsm16, l: &HashMap<String, usize>, h: DsaHarden) {
    // Sample eta polynomial with domain separator in acc_lo and destination in V_SETA_DST.
    u.label("SUB_SAMPLE_ETA");
    u.st32(l["V_NTT_Z"], 0);
    u.set_i0(l["RAM_EXPANDED"] + 8);
    u.mov_imm(136);
    u.set_mulb();
    u.mov_imm(64);
    u.call("SUB_WORK_INIT_ABS");

    if h.bool_mask() {
        if h.any() {
            u.br(C_H_BOOL, "SETA_DOM", true);
        }
        u.mov_imm(0);
        u.st32(l["V_SETA_CNT"], 0);
        u.label("SETA_BM");
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.add_imm(32);
        u.call("SUB_BMASK_BYTE");
        u.set_mulb();
        u.set_i0(l["RAM_WORK_SP"]);
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.acc_to_i1();
        u.ld_byte_i01();
        u.xor_mulb();
        u.st_byte_i01();
        u.mov_imm(64);
        u.call("SUB_INC_SETA");
        u.br(C_Z, "SETA_BM", true);
    }

    u.label("SETA_DOM");
    u.mov_imm(0);
    u.set_mulb();
    u.ld_acc(l["V_NTT_Z"], 0);
    u.call("SUB_ABS2_FIN");
}

fn emit_mldsa_sample_eta_loop(u: &mut UAsm16, l: &HashMap<String, usize>) {
    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("SETA_CLP");
    u.label("SETA_TRY");
    u.ld_acc(l["V_ST_NIB"], 0);
    u.and_imm(0x80);
    u.br(C_Z, "SETA_HI", false);
    u.call("SUB_WORK_SQUEEZE");
    u.st32(l["V_TMP4"], 0);
    u.shr32_imm(4);
    u.st32(l["V_ST_NIB"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.and_imm(0x0F);
    u.st32(l["V_TMP4"], 0);
    u.jmp("SETA_NIB");
    u.label("SETA_HI");
    u.ld_acc(l["V_ST_NIB"], 0);
    u.st32(l["V_TMP4"], 0);
    u.mov_imm(0x80);
    u.st32(l["V_ST_NIB"], 0);

    u.label("SETA_NIB");
    u.ld_acc(l["V_DSA_ETA"], 0);
    u.sub_imm(2);
    u.br(C_Z, "SETA_E2", false);
    u.ld_acc(l["V_TMP4"], 0);
    u.sub_imm(9);
    u.br(C_CY, "SETA_TRY", true);
    u.mov_imm(4);
    u.ld_sub32(l["V_TMP4"], 0);
    u.jmp("SETA_GOT");
    u.label("SETA_E2");
    u.ld_acc(l["V_TMP4"], 0);
    u.sub_imm(15);
    u.br(C_CY, "SETA_TRY", true);
    u.ld_acc(l["V_TMP4"], 0);
    u.csub_imm(10);
    u.csub_imm(5);
    u.set_mulb();
    u.mov_imm(2);
    u.sub_mulb();

    u.label("SETA_GOT");
    u.st32(l["V_TMP5"], 0);
    u.ld_acc(l["V_SETA_DST"], 0);
    u.br(C_Z, "SETA_SK", false);
    u.call("SUB_GET_DST_CNT_P24");
    u.ld_add32(l["V_TMP5"], 0);
    u.call("SUB_SET_DST_CNT_P24");
    u.jmp("SETA_NX");

    u.label("SETA_SK");
    u.ld_acc(l["V_DSA_ETA"], 0);
    u.ld_sub32(l["V_TMP5"], 0);
    u.st32(l["V_TMP6"], 0);
    u.ld_acc(l["V_DSA_ETA"], 0);
    u.shr32_imm(2);
    u.add_imm(3);
    u.call("SUB_BP_PUSH");

    u.label("SETA_NX");
    u.call("SUB_INC_SETA256");
    u.br(C_Z, "SETA_CLP", true);
    u.ret();
}

fn emit_mldsa_entry_and_expand(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: DsaHarden,
) {
    // Entry point and ML-DSA-44 / -65 / -87 top-level schedule.
    u.label("ENTRY");
    u.br(C_ALGO0, "DSA_MAIN", false);
    u.br(C_ALGO1, "DSA_MAIN", false);
    u.br(C_ALGO2, "DSA_MAIN", false);
    u.jmp("ECC_MAIN");

    u.label("DSA_MAIN");
    u.mov_imm(0);
    u.skip_if(C_ALGO1, true);
    u.mov_imm(1);
    u.skip_if(C_ALGO2, true);
    u.mov_imm(2);
    u.add_imm(r["ROM_DSA_PARAMS"]);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.st32(l["V_TMP4"], 0);
    u.and_imm(0xFF);
    u.st32(l["V_DSA_ROWS"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.shr32_imm(8);
    u.and_imm(0xFF);
    u.st32(l["V_DSA_COLS"], 0);
    u.ld_acc(l["V_TMP4"], 0);
    u.shr32_imm(16);
    u.st32(l["V_DSA_ETA"], 0);

    if h.bool_mask() || h.arith_mask() {
        u.call("SUB_LATCH_MASK");
    }
    u.call("SUB_WORK_INIT_SEED32");
    u.ld_mulb(l["V_DSA_COLS"], 0);
    u.ld_acc(l["V_DSA_ROWS"], 0);
    u.call("SUB_ABS2_FIN");

    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("DSA_EXP");
    u.call("SUB_WORK_SQUEEZE");
    if h.bool_mask() {
        u.st32(l["V_TMP4"], 0);
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.sub_imm(32);
        u.ld_acc(l["V_TMP4"], 0);
        u.br(C_CY, "DSA_EXS", false);
        u.call("SUB_XOR_BMASK_SETA");
        u.label("DSA_EXS");
    }
    u.set_mulb();
    u.set_i0(l["RAM_EXPANDED"]);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.mov_mulb();
    u.st_byte_i01();
    u.mov_imm(128);
    u.call("SUB_INC_SETA");
    u.br(C_Z, "DSA_EXP", true);

    u.mov_imm(136);
    u.set_i0(l["RAM_TR_SP"]);
    u.call("SUB_SP_INIT");
    u.mov_imm(0);
    u.st32(l["V_DSA_PASS"], 0);

    u.label("DSA_PASS");
    u.call("SUB_BP_RESET");
    u.st32(l["V_DSA_R"], 0);
    u.ld_acc(l["V_DSA_PASS"], 0);
    u.br(C_Z, "DSA_ROW", true);

    u.mov_imm(1);
    u.st32(l["V_BP_HTR"], 0);
    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("DSA_RHOLP");
    u.set_i0(l["RAM_EXPANDED"]);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.ld_byte_i01();
    u.call("SUB_BP_PUSH8");
    u.mov_imm(32);
    u.call("SUB_INC_SETA");
    u.br(C_Z, "DSA_RHOLP", true);
}

fn emit_mldsa_row_and_arith_share(u: &mut UAsm16, l: &HashMap<String, usize>, h: DsaHarden) {
    u.label("DSA_ROW");
    u.ld_acc(l["V_DSA_R"], 0);
    u.ld_sub32(l["V_DSA_ROWS"], 0);
    u.br(C_Z, "DSA_PDONE", false);
    u.set_i0(l["RAM_ACC24"]);
    u.set_cnt(191);
    u.call("SUB_MEM_ZERO");
    u.mov_imm(0);
    u.st32(l["V_DSA_COL"], 0);

    u.label("DSA_COL");
    u.ld_acc(l["V_DSA_COL"], 0);
    u.ld_sub32(l["V_DSA_COLS"], 0);
    u.br(C_Z, "DSA_INTT", false);
    u.mov_imm(l["RAM_POLY24"]);
    u.st32(l["V_SETA_DST"], 0);
    if h.arith_mask() {
        u.mov_imm(0);
        u.st32(l["V_DSA_SH"], 0);
        if h.any() {
            u.br(C_H_ARITH, "DSA_NOAR", true);
        }

        u.label("DSA_SHLP");
        u.call("SUB_WORK_INIT_BMASK4");
        u.ld_acc(l["V_DSA_R"], 0);
        u.shl32_imm(4);
        u.ld_mulb(l["V_DSA_COL"], 0);
        u.or_mulb();
        u.call("SUB_WORK_ABSORB");
        u.mov_imm(0x5A);
        u.call("SUB_ABS1_FIN");

        u.mov_imm(0);
        u.st32(l["V_SETA_CNT"], 0);
        u.label("DSA_AMSQ");
        u.call("SUB_SQUEEZE_U24");
        u.and_imm(0x3F);
        u.shl32_imm(16);
        u.ld_mulb(l["V_TMP4"], 0);
        u.or_mulb();
        u.set_mulb();
        u.ld_acc(l["V_DSA_SH"], 0);
        u.lsb_to_carry();
        u.mov_mulb();
        u.skip_if(C_CY, false);
        u.neg_mulb();
        u.call("SUB_SET_DST_CNT_P24");
        u.call("SUB_INC_SETA256");
        u.br(C_Z, "DSA_AMSQ", true);
        u.ld_acc(l["V_DSA_SH"], 0);
        u.br(C_Z, "DSA_SAMPS1", false);
        u.jmp("DSA_FWNTT");
    }

    if !h.arith_mask() || h.any() {
        u.label("DSA_NOAR");
        u.set_i0(l["RAM_POLY24"]);
        u.set_cnt(191);
        u.call("SUB_MEM_ZERO");
    }
}

fn emit_mldsa_col_acc(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: DsaHarden,
) {
    u.label("DSA_SAMPS1");
    u.ld_acc(l["V_DSA_COL"], 0);
    u.call("SUB_SAMPLE_ETA");

    u.label("DSA_FWNTT");
    u.mov_imm(0);
    u.st32(l["V_NTT_INV"], 0);
    u.call("SUB_NTT");

    u.set_i0(l["RAM_EXPANDED"]);
    u.mov_imm(168);
    u.call("SUB_WIA_32");
    u.ld_mulb(l["V_DSA_R"], 0);
    u.ld_acc(l["V_DSA_COL"], 0);
    u.call("SUB_ABS2_FIN");

    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("DSA_EXLP");
    u.call("SUB_SQUEEZE_U24");
    u.and_imm(0x7F);
    u.shl32_imm(16);
    u.ld_mulb(l["V_TMP4"], 0);
    u.or_mulb();
    u.st32(l["V_TMP4"], 0);
    u.ld_sub32(r["C_MLDSA_Q"], 0);
    u.br(C_CY, "DSA_EXLP", true);

    u.call("SUB_GET_DST_CNT_P24");
    u.ld_mulb(l["V_TMP4"], 0);
    u.call("SUB_MONT_MUL_Q");
    u.st32(l["V_TMP4"], 0);
    u.set_i0(l["RAM_ACC24"]);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.call("SUB_GET_POLY24");
    u.ld_add32(l["V_TMP4"], 0);
    u.ld_mulb(l["V_SETA_CNT"], 0);
    u.call("SUB_SET_POLY24");
    u.call("SUB_INC_SETA256");
    u.br(C_Z, "DSA_EXLP", true);

    if h.arith_mask() {
        if h.any() {
            u.br(C_H_ARITH, "DSA_NXCOL", true);
        }
        u.ld_acc(l["V_DSA_SH"], 0);
        u.br(C_Z, "DSA_NXCOL", true);
        u.mov_imm(1);
        u.st32(l["V_DSA_SH"], 0);
        u.jmp("DSA_SHLP");
    }

    u.label("DSA_NXCOL");
    u.ld_acc(l["V_DSA_COL"], 0);
    u.add_imm(1);
    u.st32(l["V_DSA_COL"], 0);
    u.jmp("DSA_COL");
}

fn emit_mldsa_power2round(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: DsaHarden,
) {
    u.label("DSA_INTT");
    u.mov_imm(l["RAM_ACC24"]);
    u.st32(l["V_SETA_DST"], 0);
    u.mov_imm(1);
    u.st32(l["V_NTT_INV"], 0);
    u.call("SUB_NTT");
    u.ld_acc(l["V_DSA_COLS"], 0);
    u.ld_add32(l["V_DSA_R"], 0);
    u.call("SUB_SAMPLE_ETA");

    if h.fault_chk() {
        u.ld_acc(r["C_FNV_INIT"], 0);
        u.ld_mulb(l["V_DSA_R"], 0);
        u.xor_mulb();
        u.st32(l["V_DMR_ACC"], 0);
        u.mov_imm(0);
        u.st32(l["V_STEP_CNT"], 0);
        u.st32(l["V_TMP1"], 0);
    }
    u.label("DSA_P2R_GO");
    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);

    u.label("DSA_P2R");
    u.call("SUB_GET_DST_CNT_P24");
    u.st32(l["V_TMP4"], 0);
    u.ld_add32(r["C_C4095"], 0);
    u.shr32_imm(13);
    u.st32(l["V_TMP5"], 0);

    if h.fault_chk() {
        u.ld_acc(l["V_TMP1"], 0);
        u.br(C_Z, "DSA_EM_T0", true);
        if h.any() {
            u.br(C_H_FAULT, "DSA_P2REM", true);
        }
        u.ld_acc(l["V_STEP_CNT"], 0);
        u.add_imm(1);
        u.st32(l["V_STEP_CNT"], 0);
        u.ld_add32(l["V_TMP5"], 0);
        u.set_mulb();
        u.ld_acc(l["V_DMR_ACC"], 0);
        u.push_opa();
        u.push_opa();
        u.rotl64_imm(5);
        u.mov_opa();
        u.xor_mulb();
        u.st32(l["V_DMR_ACC"], 0);
    }

    u.label("DSA_P2REM");
    u.ld_acc(l["V_DSA_PASS"], 0);
    u.br(C_Z, "DSA_EMT1", false);
    if h.fault_chk() {
        if h.any() {
            u.br(C_H_FAULT, "DSA_P2RNX", false);
        } else {
            u.jmp("DSA_P2RNX");
        }
    }
    u.label("DSA_EM_T0");
    u.ld_acc(l["V_TMP5"], 0);
    u.call("SUB_EMIT_T0_COEFF");
    u.jmp("DSA_P2RNX");

    u.label("DSA_EMT1");
    u.ld_acc(l["V_TMP5"], 0);
    u.call("SUB_BP_PUSH10");

    u.label("DSA_P2RNX");
    u.call("SUB_INC_SETA256");
    u.br(C_Z, "DSA_P2R", true);

    if h.fault_chk() {
        u.ld_acc(l["V_TMP1"], 0);
        u.br(C_Z, "DSA_NXROW", true);
        if h.any() {
            u.br(C_H_FAULT, "DSA_NXROW", true);
        }
        u.ld_acc(l["V_STEP_CNT"], 0);
        u.ld_sub32(r["C_C256"], 0);
        u.skip_if(C_Z, false);
        u.fault();
        u.set_i0(l["RAM_ROW_TAG"]);
        u.ld_acc(l["V_DSA_R"], 0);
        u.acc_to_i1();
        u.ld_acc(l["V_DSA_PASS"], 0);
        u.br(C_Z, "DSA_SVTAG", false);
        u.ld_mulb(0, 3);
        u.ld_acc(l["V_DMR_ACC"], 0);
        u.sub_mulb();
        u.skip_if(C_Z, false);
        u.fault();
        u.mov_imm(1);
        u.st32(l["V_TMP1"], 0);
        u.jmp("DSA_P2R_GO");

        u.label("DSA_SVTAG");
        u.ld_acc(l["V_DMR_ACC"], 0);
        u.st32(0, 3);
    }

    u.label("DSA_NXROW");
    u.ld_acc(l["V_DSA_R"], 0);
    u.add_imm(1);
    u.st32(l["V_DSA_R"], 0);
    u.jmp("DSA_ROW");
}

fn emit_mldsa_sk_pack(u: &mut UAsm16, l: &HashMap<String, usize>, h: DsaHarden) {
    u.label("DSA_PDONE");
    u.ld_acc(l["V_DSA_PASS"], 0);
    u.skip_if(C_Z, false);
    u.done();

    u.set_i0(l["RAM_TR_SP"]);
    u.call("SUB_SP_FINALIZE");

    u.set_i0(l["RAM_EXPANDED"]);
    u.call("SUB_EMIT_32");

    u.mov_imm(96);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("DSA_SKK");
    u.set_i0(l["RAM_EXPANDED"]);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.ld_byte_i01();
    if h.bool_mask() {
        u.call("SUB_XOR_BMASK_SETA");
    }
    u.emit_acc();
    u.mov_imm(128);
    u.call("SUB_INC_SETA");
    u.br(C_Z, "DSA_SKK", true);

    u.set_i0(l["RAM_TR_SP"]);
    u.set_i1(0);
    u.set_cnt(63);
    u.call("SUB_EMIT_BYTES");

    u.call("SUB_BP_RESET");
    u.st32(l["V_DSA_COL"], 0);
    u.st32(l["V_SETA_DST"], 0);
    u.label("DSA_S12");
    u.ld_acc(l["V_DSA_COL"], 0);
    u.call("SUB_SAMPLE_ETA");
    u.ld_acc(l["V_DSA_COL"], 0);
    u.add_imm(1);
    u.st32(l["V_DSA_COL"], 0);
    u.ld_sub32(l["V_DSA_COLS"], 0);
    u.ld_sub32(l["V_DSA_ROWS"], 0);
    u.br(C_Z, "DSA_S12", true);

    u.mov_imm(1);
    u.st32(l["V_DSA_PASS"], 0);
    u.jmp("DSA_PASS");
}

pub fn emit_shared_and_mldsa(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    _fp: &HashMap<String, usize>,
    harden_mask: Option<u32>,
) {
    let h = DsaHarden { mask: harden_mask };

    emit_shared_leaf_utils(u, r, l, h);
    emit_bool_mask_subs(u, r, l, h);
    emit_keccak_theta(u, r, l);
    emit_keccak_rhopi(u, r, l);
    emit_keccak_chi_iota(u, r, l);
    emit_sponge_init_absorb(u, l, h);
    emit_sponge_finalize_squeeze(u, l);
    emit_mldsa_poly24_and_mont(u, r, l);
    emit_mldsa_bitpack(u, r, l);
    emit_mldsa_ntt_setup_and_zeta(u, r, l);
    emit_mldsa_ntt_butterfly_and_scale(u, r, l);
    emit_mldsa_sample_eta_init(u, l, h);
    emit_mldsa_sample_eta_loop(u, l);
    emit_mldsa_entry_and_expand(u, r, l, h);
    emit_mldsa_row_and_arith_share(u, l, h);
    emit_mldsa_col_acc(u, r, l, h);
    emit_mldsa_power2round(u, r, l, h);
    emit_mldsa_sk_pack(u, l, h);
}
