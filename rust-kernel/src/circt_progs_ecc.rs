use std::collections::HashMap;

use crate::circt_asm::{
    C_ALGO3, C_ALGO4, C_ALGO5, C_ALGO6, C_CY, C_H_ARITH, C_H_BLIND, C_H_BOOL, C_H_CT, C_H_FAULT,
    C_NEG, C_Z, R_BX, R_BZ, R_GX, R_GY, R_GZ, R_N, R_P, R_QX, R_QY, R_QZ, R_T0, R_T1, UAsm16,
};

#[derive(Clone, Copy)]
struct EccHarden {
    mask: Option<u32>,
}

impl EccHarden {
    fn any(self) -> bool {
        self.mask.is_none()
    }
    fn ct(self) -> bool {
        self.mask.is_none_or(|m| (m & 0x01) != 0)
    }
    fn blind(self) -> bool {
        self.mask.is_none_or(|m| (m & 0x04) != 0)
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

#[inline]
fn ecc_reg(l: &HashMap<String, usize>, reg: usize) -> usize {
    l["RAM_ECC_R"] + 17 * reg
}

fn emit_sha512_subs(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    // Byte-swap eight 32-bit words from [idx1] into [idx0].
    u.label("SUB_BSWAP8");
    u.set_cnt(7);
    u.label("BSW8_LP");
    u.ld_acc(0, 2);
    u.st_byte_i0(3);
    u.shr32_imm(8);
    u.st_byte_i0(2);
    u.shr32_imm(8);
    u.st_byte_i0(1);
    u.shr32_imm(8);
    u.st_byte_i0(0);
    u.add_i0(0, 1);
    u.add_i1(1, 1);
    u.djnz("BSW8_LP");
    u.ret();

    u.label("SUB_ADD_T1_BE");
    u.set_i0(l["RAM_SHA_T1"]);
    u.label("SUB_ADD64_BE");
    u.ld_mulb(1, 2);
    u.ld_acc(1, 1);
    u.add_mulb();
    u.st32(1, 1);
    u.ld_mulb(0, 2);
    u.ld_acc(0, 1);
    u.adc_mulb();
    u.st32(0, 1);
    u.ret();

    // Compute idx1 = RAM_SHA_W + 2 * ((V_SETA_CNT - acc_lo) & 15) and V_TMP0 = V_SHA_WI.
    u.label("SUB_SHA_WPTR");
    u.set_mulb();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_mulb();
    u.and_imm(15);
    u.shl32_imm(1);
    u.set_mulb();
    u.mov_imm(l["RAM_SHA_W"]);
    u.add_mulb();
    u.acc_to_i1();
    u.ld_acc(l["V_SHA_WI"], 0);
    u.st32(l["V_TMP0"], 0);
    u.acc_to_i0();
    u.ret();

    u.label("SUB_ADD_SIGMA");
    u.add_imm(r["ROM_SIGMA_SPEC"]);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.st32(l["V_TMP1"], 0);
    u.ld_acc(0, 2);
    u.st32(l["V_TMP2"], 0);
    u.ld_acc(1, 2);
    u.st32(l["V_TMP3"], 0);
    u.set_i0(l["RAM_SHA_TMP"]);
    u.mov_imm(0);
    u.st32(0, 1);
    u.st32(1, 1);
    u.set_cnt(2);

    u.label("SIG_LP");
    u.ld_acc(l["V_TMP1"], 0);
    u.and_imm(63);
    u.st32(l["V_TMP5"], 0);
    u.ld_acc(l["V_TMP3"], 0);
    u.push_opa();
    u.ld_acc(l["V_TMP2"], 0);
    u.push_opa();
    u.ld_mulb(l["V_TMP5"], 0);
    u.call("SUB_SHR32_DYN");
    u.st32(l["V_TMP6"], 0);
    u.push_opa();
    u.mov_opa();
    u.st32(l["V_TMP7"], 0);

    u.ld_acc(l["V_TMP1"], 0);
    u.and_imm(0x80);
    u.br(C_Z, "SIG_XOR", false);
    u.ld_acc(l["V_TMP2"], 0);
    u.zext_opa();
    u.ld_mulb(l["V_TMP5"], 0);
    u.call("SUB_SHR32_DYN");
    u.st32(l["V_TMP7"], 0);

    u.label("SIG_XOR");
    u.set_i0(l["RAM_SHA_TMP"]);
    u.ld_mulb(l["V_TMP7"], 0);
    u.ld_acc(0, 1);
    u.xor_mulb();
    u.st32(0, 1);
    u.ld_mulb(l["V_TMP6"], 0);
    u.ld_acc(1, 1);
    u.xor_mulb();
    u.st32(1, 1);
    u.ld_acc(l["V_TMP1"], 0);
    u.shr32_imm(8);
    u.st32(l["V_TMP1"], 0);
    u.djnz("SIG_LP");

    u.ld_acc(l["V_TMP0"], 0);
    u.acc_to_i0();
    u.set_i1(l["RAM_SHA_TMP"]);
    u.jmp("SUB_ADD64_BE");
}

fn emit_mod_addsub_subs(u: &mut UAsm16, l: &HashMap<String, usize>) {
    u.label("SUB_PROD_SUB");
    u.mov_imm(1);
    u.jmp("SUB_PROD_ADDSUB");
    u.label("SUB_PROD_ADD");
    u.mov_imm(0);
    u.label("SUB_PROD_ADDSUB");
    u.set_mulb();
    u.mov_imm(l["RAM_ECC_PROD"]);
    u.st32(l["V_TMP0"], 0);
    u.mov_mulb();
    u.label("SUB_BIG_ADDSUB");
    u.st32(l["V_TMP5"], 0);
    u.set_carry(0);
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.ld_acc(l["V_TMP0"], 0);
    u.st32(l["V_TMP6"], 0);
    u.label("BAS_LP");
    u.ld_acc(l["V_TMP5"], 0);
    u.br(C_Z, "BAS_ADD", false);
    u.ld_acc(0, 1);
    u.ld_sbc32(0, 2);
    u.jmp("BAS_ST");
    u.label("BAS_ADD");
    u.ld_acc(0, 1);
    u.ld_adc32(0, 2);
    u.label("BAS_ST");
    u.st32(l["V_TMP7"], 0);
    u.add_i0(0, 1);
    u.add_i1(1, 1);
    u.mov_i0();
    u.set_mulb();
    u.ld_acc(l["V_TMP6"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_TMP7"], 0);
    u.st32(0, 1);
    u.add_i0(0, 1);
    u.mov_i0();
    u.st32(l["V_TMP6"], 0);
    u.mov_mulb();
    u.acc_to_i0();
    u.djnz("BAS_LP");
    u.ret();

    u.label("SUB_FOP_SELF");
    u.st32(l["V_FOP_D"], 0);
    u.st32(l["V_FOP_A"], 0);
    u.st32(l["V_FOP_B"], 0);
    u.ret();

    u.label("SUB_FOP_ADDSUB");
    u.set_mulb();
    u.ld_acc(l["V_FOP_D"], 0);
    u.st32(l["V_TMP0"], 0);
    u.ld_acc(l["V_FOP_A"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_FOP_B"], 0);
    u.acc_to_i1();
    u.mov_mulb();
    u.jmp("SUB_BIG_ADDSUB");

    u.label("SUB_MOD_ADD");
    u.mov_imm(0);
    u.call("SUB_FOP_ADDSUB");
    u.mov_imm(0);
    u.cmov_imm(1);
    u.st32(l["V_TMP3"], 0);
    u.label("SUB_MOD_REDUCE_P");
    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i0();
    u.set_i1(ecc_reg(l, R_P));
    u.call("SUB_PROD_SUB");
    u.inv_carry();
    u.mov_imm(0);
    u.cmov_imm(1);
    u.ld_mulb(l["V_TMP3"], 0);
    u.or_mulb();
    u.lsb_to_carry();
    u.label("MOD_SEL_PROD");
    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i0();
    u.set_i1(l["RAM_ECC_PROD"]);
    u.jmp("SUB_CT_SELECT_L");

    u.label("SUB_MOD_SUB");
    u.mov_imm(1);
    u.call("SUB_FOP_ADDSUB");
    u.set_i1(ecc_reg(l, R_P));
    u.label("SUB_CT_CADD_MOD");
    u.mov_imm(0);
    u.cmov_imm(1);
    u.st32(l["V_TMP1"], 0);
    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i0();
    u.call("SUB_PROD_ADD");
    u.ld_acc(l["V_TMP1"], 0);
    u.lsb_to_carry();
    u.jmp("MOD_SEL_PROD");
}

fn emit_mont_mul_sub(u: &mut UAsm16, l: &HashMap<String, usize>) {
    u.label("SUB_ROW_MAC");
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.mov_imm(0);
    u.st32(l["V_TMP6"], 0);
    u.label("RMAC_LP");
    u.ld_mulb(0, 2);
    u.ld_acc(l["V_TMP2"], 0);
    u.mac_init();
    u.ld_add72(0, 1);
    u.ld_add72(l["V_TMP6"], 0);
    u.st32_shr(0, 1);
    u.st32(l["V_TMP6"], 0);
    u.add_i0(0, 1);
    u.add_i1(1, 1);
    u.djnz("RMAC_LP");
    u.ret();

    u.label("SUB_MONT_MUL");
    u.set_i0(l["RAM_ECC_PROD"]);
    u.set_cnt(33);
    u.call("SUB_MEM_ZERO");

    u.mov_imm(0);
    u.st32(l["V_TMP1"], 0);
    u.label("MM_RAW");
    u.ld_acc(l["V_FOP_A"], 0);
    u.ld_add32(l["V_TMP1"], 0);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.st32(l["V_TMP2"], 0);
    u.mov_imm(l["RAM_ECC_PROD"]);
    u.ld_add32(l["V_TMP1"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_FOP_B"], 0);
    u.acc_to_i1();
    u.call("SUB_ROW_MAC");
    u.st32(0, 1);
    u.ld_acc(l["V_TMP1"], 0);
    u.add_imm(1);
    u.st32(l["V_TMP1"], 0);
    u.ld_sub32(l["V_ECC_L"], 0);
    u.br(C_Z, "MM_RAW", true);

    u.mov_imm(0);
    u.st32(l["V_TMP3"], 0);
    u.st32(l["V_TMP1"], 0);
    u.label("MM_RED");
    u.mov_imm(l["RAM_ECC_PROD"]);
    u.ld_add32(l["V_TMP1"], 0);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.ld_mulb(l["V_ECC_P0INV"], 0);
    u.mac_init();
    u.st32(l["V_TMP2"], 0);
    u.set_i1(ecc_reg(l, R_P));
    u.call("SUB_ROW_MAC");
    u.st32(l["V_TMP4"], 0);

    u.ld_acc(l["V_ECC_LM1"], 0);
    u.ld_sub32(l["V_TMP1"], 0);
    u.acc_to_cnt();
    u.label("MM_CY");
    u.ld_acc(0, 1);
    u.ld_add32(l["V_TMP4"], 0);
    u.st32(0, 1);
    u.mov_imm(0);
    u.cmov_imm(1);
    u.st32(l["V_TMP4"], 0);
    u.add_i0(0, 1);
    u.djnz("MM_CY");

    u.label("MM_CYE");
    u.ld_acc(l["V_TMP3"], 0);
    u.ld_add32(l["V_TMP4"], 0);
    u.st32(l["V_TMP3"], 0);
    u.ld_acc(l["V_TMP1"], 0);
    u.add_imm(1);
    u.st32(l["V_TMP1"], 0);
    u.ld_sub32(l["V_ECC_L"], 0);
    u.br(C_Z, "MM_RED", true);

    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i0();
    u.mov_imm(l["RAM_ECC_PROD"]);
    u.ld_add32(l["V_ECC_L"], 0);
    u.acc_to_i1();
    u.call("SUB_COPY_L");
    u.jmp("SUB_MOD_REDUCE_P");
}

fn emit_scalar_bit_sub(u: &mut UAsm16, l: &HashMap<String, usize>, h: EccHarden) {
    u.label("SUB_SCALAR_BIT");
    u.st32(l["V_TMP5"], 0);
    u.shr32_imm(5);
    u.st32(l["V_TMP4"], 0);
    u.ld_add32(l["V_ECC_CURS"], 0);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.st32(l["V_TMP3"], 0);
    if h.bool_mask() {
        if h.any() {
            u.br(C_H_BOOL, "SB_GO", true);
        }
        u.ld_acc(l["V_ECC_BMASKED"], 0);
        u.br(C_Z, "SB_GO", false);
        u.ld_acc(l["V_TMP4"], 0);
        u.call("SUB_BMASK_WORD");
        u.ld_mulb(l["V_TMP3"], 0);
        u.xor_mulb();
        u.st32(l["V_TMP3"], 0);
        u.label("SB_GO");
    }
    u.ld_acc(l["V_TMP3"], 0);
    u.zext_opa();
    u.ld_acc(l["V_TMP5"], 0);
    u.and_imm(31);
    u.set_mulb();
    u.call("SUB_SHR32_DYN");
    u.lsb_to_carry();
    u.ret();
}

fn emit_fprog_interpreter(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    h: EccHarden,
) {
    // Map nibble (acc_lo & 15) to RAM_ECC_R + 17 * r in acc_lo.
    u.label("SUB_ECC_REG");
    u.and_imm(0x0F);
    u.set_mulb();
    u.shl32_imm(4);
    u.add_mulb();
    u.set_mulb();
    u.mov_imm(l["RAM_ECC_R"]);
    u.add_mulb();
    u.ret();

    u.label("SUB_POINT_ADD");
    u.set_i0(ecc_reg(l, R_BX));
    u.call("SUB_COPY_68");
    u.ld_acc(l["V_ECC_PT_ADD"], 0);

    u.label("SUB_FPROG");
    u.st32(l["V_FPROG_IDX"], 0);
    u.label("FP_LP");
    u.set_i1(r["ROM_FPROG_BASE"]);
    u.ld_acc(l["V_FPROG_IDX"], 0);
    u.acc_to_i0();
    u.add_imm(1);
    u.st32(l["V_FPROG_IDX"], 0);
    u.ld_half16_i10();
    u.st32(l["V_TMP7"], 0);
    u.add_imm(1);
    u.shr32_imm(16);
    u.skip_if(C_Z, false);
    u.ret();

    u.set_i0(l["V_FOP_B"]);
    u.set_cnt(2);
    u.label("FP_DEC");
    u.ld_acc(l["V_TMP7"], 0);
    u.call("SUB_ECC_REG");
    u.st32(0, 1);
    u.ld_acc(l["V_TMP7"], 0);
    u.shr32_imm(4);
    u.st32(l["V_TMP7"], 0);
    u.add_i0(0, 1);
    u.djnz("FP_DEC");

    u.and_imm(3);
    u.br(C_Z, "FP_ADD", false);
    u.sub_imm(1);
    u.br(C_Z, "FP_SUB", false);
    u.sub_imm(1);
    u.br(C_Z, "FP_MUL", false);

    // Inline F_INV at call depth 1.
    u.set_i0(ecc_reg(l, R_BX));
    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i1();
    u.call("SUB_COPY_L");
    u.ld_acc(l["V_FOP_D"], 0);
    u.acc_to_i0();
    u.set_i1(ecc_reg(l, R_GZ));
    u.call("SUB_COPY_L");
    u.ld_acc(l["V_FOP_D"], 0);
    u.st32(l["V_ECC_INV_DST"], 0);
    if h.bool_mask() {
        u.mov_imm(0);
        u.st32(l["V_ECC_BMASKED"], 0);
    }
    u.mov_imm(l["RAM_ECC_QSAVE"]);
    u.st32(l["V_ECC_CURS"], 0);
    u.acc_to_i0();
    u.set_i1(ecc_reg(l, R_P));
    u.call("SUB_COPY_L");
    u.set_i0(l["RAM_ECC_QSAVE"]);
    u.ld_acc(0, 1);
    u.sub_imm(2);
    u.st32(0, 1);
    u.ld_acc(l["V_ECC_L"], 0);
    u.shl32_imm(5);
    u.sub_imm(1);
    u.st32(l["V_SETA_CNT"], 0);

    u.label("FINV_LP");
    u.ld_acc(l["V_ECC_INV_DST"], 0);
    u.call("SUB_FOP_SELF");
    u.call("SUB_MONT_MUL");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.call("SUB_SCALAR_BIT");
    u.br(C_CY, "FINV_NX", true);
    u.ld_acc(l["V_ECC_INV_DST"], 0);
    u.call("SUB_FOP_SELF");
    u.mov_imm(ecc_reg(l, R_BX));
    u.st32(l["V_FOP_B"], 0);
    u.call("SUB_MONT_MUL");
    u.label("FINV_NX");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.br(C_NEG, "FP_LP", false);
    u.jmp("FINV_LP");

    u.label("FP_ADD");
    u.call("SUB_MOD_ADD");
    u.jmp("FP_LP");
    u.label("FP_SUB");
    u.call("SUB_MOD_SUB");
    u.jmp("FP_LP");
    u.label("FP_MUL");
    u.call("SUB_MONT_MUL");
    u.jmp("FP_LP");
}

fn emit_big_from_be_subs(u: &mut UAsm16, r: &HashMap<String, usize>, l: &HashMap<String, usize>) {
    u.label("SUB_LOAD_G_COORD");
    u.st32(l["V_TMP4"], 0);
    u.mov_imm(r["ROM_ALL_G_BE"]);
    u.st32(l["V_TMP3"], 0);
    u.mov_imm(0);
    u.st32(l["V_TMP7"], 0);
    u.ld_acc(l["V_ECC_BLEN"], 0);
    u.jmp("SUB_BIG_FROM_BE");

    // Squeeze big-endian bytes into dst V_TMP4 with byte length acc_lo.
    u.label("SUB_SQUEEZE_ECC_ODD");
    u.set_mulb();
    u.mov_imm(1);
    u.jmp("SQ_BE_GO");
    u.label("SUB_SQUEEZE_ECC_BE");
    u.set_mulb();
    u.mov_imm(0);
    u.label("SQ_BE_GO");
    u.st32(l["V_TMP7"], 0);
    u.mov_imm(0);
    u.st32(l["V_TMP3"], 0);
    u.mov_mulb();
    u.label("SUB_BIG_FROM_BE");
    u.st32(l["V_SETA_CNT"], 0);
    u.ld_acc(l["V_ECC_LM1"], 0);
    u.acc_to_cnt();
    u.ld_acc(l["V_TMP4"], 0);
    u.acc_to_i0();
    u.call("SUB_MEM_ZERO");
    u.jmp("BFBE_LP");
    u.label("SUB_BIG_OVERWRITE_BE");
    u.st32(l["V_SETA_CNT"], 0);
    u.label("BFBE_LP");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.ld_acc(l["V_TMP3"], 0);
    u.br(C_Z, "BFBE_SQ", false);
    u.acc_to_i0();
    u.ld_acc(l["V_TMP2"], 0);
    u.acc_to_i1();
    u.add_imm(1);
    u.st32(l["V_TMP2"], 0);
    u.ld_byte_i01();
    u.jmp("BFBE_ST");
    u.label("BFBE_SQ");
    u.call("SUB_WORK_SQUEEZE");
    u.label("BFBE_ST");
    u.set_mulb();
    u.ld_acc(l["V_TMP4"], 0);
    u.acc_to_i0();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.mov_mulb();
    u.st_byte_i01();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.br(C_Z, "BFBE_LP", true);
    u.ld_mulb(l["V_TMP7"], 0);
    u.ld_acc(0, 1);
    u.or_mulb();
    u.st32(0, 1);
    u.ret();
}

fn emit_big_emit_and_blind_subs(u: &mut UAsm16, l: &HashMap<String, usize>, h: EccHarden) {
    u.label("SUB_EMIT_BIG_BE");
    u.st32(l["V_TMP4"], 0);
    u.ld_acc(l["V_ECC_BLEN"], 0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("EMBE_LP");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.acc_to_i1();
    u.ld_acc(l["V_TMP4"], 0);
    u.acc_to_i0();
    u.ld_byte_i01();
    if h.bool_mask() {
        u.st32(l["V_TMP5"], 0);
        if h.any() {
            u.br(C_H_BOOL, "EMBE_O", true);
        }
        u.ld_acc(l["V_ECC_BMASKED"], 0);
        u.br(C_Z, "EMBE_O", false);
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.call("SUB_BMASK_BYTE");
        u.ld_mulb(l["V_TMP5"], 0);
        u.xor_mulb();
        u.st32(l["V_TMP5"], 0);
        u.label("EMBE_O");
        u.ld_acc(l["V_TMP5"], 0);
    }
    u.emit_acc();
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.br(C_Z, "EMBE_LP", true);
    u.ret();

    if h.blind() {
        u.label("SUB_ECC_BLIND_GEN");
        u.st32(l["V_TMP6"], 0);
        u.call("SUB_WORK_INIT_SEED32");
        u.ld_acc(l["V_ECC_SH"], 0);
        u.shl32_imm(4);
        u.or_imm(0x80);
        u.ld_mulb(l["V_ECC_ALGO"], 0);
        u.or_mulb();
        u.call("SUB_ABS1_FIN");
        u.ld_acc(l["V_TMP6"], 0);
        u.st32(l["V_TMP4"], 0);
        u.ld_acc(l["V_ECC_BLEN"], 0);
        u.sub_imm(2);
        u.jmp("SUB_SQUEEZE_ECC_ODD");
    }
}

fn emit_ecc_main_and_weierstrass_params(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
) {
    // Unified table-driven ECC schedule (Ed25519 = 3, P-256 = 4, P-384 = 5, P-521 = 6).
    u.label("ECC_MAIN");
    u.set_i0(l["RAM_SHA_W"]);
    u.set_cnt(472);
    u.call("SUB_MEM_ZERO");

    u.mov_imm(6);
    u.skip_if(C_ALGO5, true);
    u.mov_imm(5);
    u.skip_if(C_ALGO4, true);
    u.mov_imm(4);
    u.skip_if(C_ALGO3, true);
    u.mov_imm(3);
    u.st32(l["V_ECC_ALGO"], 0);
    u.sub_imm(3);
    u.add_imm(r["ROM_ALL_META"]);
    u.acc_to_i0();
    u.ld_acc(0, 1);
    u.st32(l["V_TMP7"], 0);
    u.and_imm(0xFF);
    u.st32(l["V_ECC_L"], 0);
    u.sub_imm(1);
    u.st32(l["V_ECC_LM1"], 0);
    u.ld_acc(l["V_TMP7"], 0);
    u.shr32_imm(8);
    u.and_imm(0xFF);
    u.st32(l["V_ECC_BLEN"], 0);
    u.ld_acc(l["V_TMP7"], 0);
    u.shr32_imm(16);
    u.and_imm(0xFF);
    u.st32(l["V_ECC_G_OFF"], 0);
    u.ld_acc(l["V_TMP7"], 0);
    u.shr32_imm(24);
    u.st32(l["V_ECC_NLO_OFF"], 0);

    u.br(C_ALGO3, "ECC_ED_DERIVE", false);

    // Weierstrass schedule (P-256, P-384, P-521).
    u.mov_imm(1);
    u.st32(l["V_ECC_P0INV"], 0);
    u.mov_imm(fp["W_ADD"]);
    u.st32(l["V_ECC_PT_ADD"], 0);
    u.ld_acc(l["V_ECC_BLEN"], 0);
    u.shl32_imm(3);
    u.sub_imm(1);
    u.skip_if(C_ALGO6, true);
    u.mov_imm(520);
    u.st32(l["V_ECC_TOPBIT"], 0);

    u.set_i0(ecc_reg(l, R_P));
    u.set_cnt(16);
    u.call("SUB_MEM_ONES");
    u.set_i0(ecc_reg(l, R_N));
    u.set_cnt(16);
    u.call("SUB_MEM_ONES");

    u.mov_imm(ecc_reg(l, R_N));
    u.st32(l["V_TMP4"], 0);
    u.mov_imm(r["ROM_W_N_LO"]);
    u.st32(l["V_TMP3"], 0);
    u.ld_acc(l["V_ECC_NLO_OFF"], 0);
    u.st32(l["V_TMP2"], 0);
    u.mov_imm(0);
    u.st32(l["V_TMP7"], 0);
    u.ld_acc(l["V_ECC_BLEN"], 0);
    u.shr32_imm(1);
    u.call("SUB_BIG_OVERWRITE_BE");

    u.set_i0(ecc_reg(l, R_P));
    u.br(C_ALGO5, "W_TW384", false);
    u.br(C_ALGO6, "W_TW521", false);
    u.mov_imm(0);
    u.st32(3, 1);
    u.st32(4, 1);
    u.st32(5, 1);
    u.mov_imm(1);
    u.st32(6, 1);
    u.set_i0(ecc_reg(l, R_N));
    u.mov_imm(0);
    u.st32(6, 1);
    u.jmp("W_LOAD_GY");
    u.label("W_TW384");
    u.mov_imm(0);
    u.st32(1, 1);
    u.st32(2, 1);
    u.ld_acc(r["C_P384_P4"], 0);
    u.st32(4, 1);
    u.jmp("W_LOAD_GY");
    u.label("W_TW521");
    u.mov_imm(0x1FF);
    u.st32(16, 1);
    u.set_i0(ecc_reg(l, R_N));
    u.st32(16, 1);
}

fn emit_weierstrass_scalar_cand(u: &mut UAsm16, l: &HashMap<String, usize>) {
    u.label("W_LOAD_GY");
    u.ld_acc(l["V_ECC_G_OFF"], 0);
    u.ld_add32(l["V_ECC_BLEN"], 0);
    u.st32(l["V_TMP2"], 0);
    u.mov_imm(ecc_reg(l, R_GY));
    u.call("SUB_LOAD_G_COORD");

    u.call("SUB_WORK_INIT_SEED32");
    u.ld_acc(l["V_ECC_ALGO"], 0);
    u.call("SUB_ABS1_FIN");

    u.label("WD_CAND");
    u.mov_imm(l["RAM_ECC_DSCAL"]);
    u.st32(l["V_TMP4"], 0);
    u.ld_acc(l["V_ECC_BLEN"], 0);
    u.call("SUB_SQUEEZE_ECC_BE");
    u.br(C_ALGO6, "WD_CHK", true);

    u.set_i0(l["RAM_ECC_DSCAL"]);
    u.set_cnt(16);
    u.label("WD_SHLP");
    u.ld_acc(0, 1);
    u.push_opa();
    u.ld_acc(1, 1);
    u.push_opa();
    u.rotl64_imm(57);
    u.mov_opa();
    u.st32(0, 1);
    u.add_i0(0, 1);
    u.djnz("WD_SHLP");

    u.label("WD_CHK");
    u.set_i0(l["RAM_ECC_DSCAL"]);
    u.call("SUB_BIG_IS_ZERO_L");
    u.br(C_Z, "WD_CAND", false);
    u.set_i0(l["RAM_ECC_DSCAL"]);
    u.set_i1(ecc_reg(l, R_N));
    u.call("SUB_PROD_SUB");
    u.br(C_CY, "WD_CAND", true);
    u.jmp("ECC_POST_D");
}

fn emit_ed25519_sha512_rounds(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
) {
    // Ed25519 schedule (SHA-512 and clamping).
    u.label("ECC_ED_DERIVE");
    u.ld_acc(r["C_ED_P0INV"], 0);
    u.st32(l["V_ECC_P0INV"], 0);
    u.mov_imm(254);
    u.st32(l["V_ECC_TOPBIT"], 0);
    u.mov_imm(fp["ED_ADD"]);
    u.st32(l["V_ECC_PT_ADD"], 0);

    u.set_i0(l["RAM_SHA_S"]);
    u.set_i1(r["ROM_SHA512_IV"]);
    u.set_cnt(15);
    u.call("SUB_MEM_COPY");
    u.set_i0(l["RAM_SHA_W"]);
    u.set_i1(l["RAM_SEED"]);
    u.call("SUB_BSWAP8");
    u.set_i0(l["RAM_SHA_W"]);
    u.ld_acc(r["C_MSB32"], 0);
    u.st32(8, 1);
    u.mov_imm(256);
    u.st32(31, 1);

    u.mov_imm(0);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("SHA_RND");
    u.mov_imm(0);
    u.call("SUB_SHA_WPTR");
    u.add_i1(0, 0);
    u.mov_i0();
    u.st32(l["V_SHA_WI"], 0);

    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_imm(16);
    u.br(C_CY, "SHA_CMP", false);
    u.mov_imm(7);
    u.call("SUB_SHA_WPTR");
    u.call("SUB_ADD64_BE");
    u.mov_imm(15);
    u.call("SUB_SHA_WPTR");
    u.mov_imm(0);
    u.call("SUB_ADD_SIGMA");
    u.mov_imm(2);
    u.call("SUB_SHA_WPTR");
    u.mov_imm(1);
    u.call("SUB_ADD_SIGMA");

    u.label("SHA_CMP");
    u.set_i0(l["RAM_SHA_T1"]);
    u.mov_imm(0);
    u.st32(0, 1);
    u.st32(1, 1);
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.shl32_imm(1);
    u.add_imm(r["ROM_SHA512_K"]);
    u.acc_to_i1();
    u.call("SUB_ADD_T1_BE");
    u.set_i1(l["RAM_SHA_S"] + 14);
    u.call("SUB_ADD_T1_BE");
    u.ld_acc(l["V_SHA_WI"], 0);
    u.acc_to_i1();
    u.call("SUB_ADD_T1_BE");
    u.mov_imm(l["RAM_SHA_T1"]);
    u.st32(l["V_TMP0"], 0);
    u.set_i1(l["RAM_SHA_S"] + 8);
    u.mov_imm(2);
    u.call("SUB_ADD_SIGMA");

    u.set_i0(l["RAM_SHA_S"]);
    u.set_i1(l["RAM_SHA_T2"]);
    u.set_cnt(1);
    u.label("SHA_CM");
    u.ld_mulb(12, 1);
    u.ld_acc(10, 1);
    u.xor_mulb();
    u.ld_mulb(8, 1);
    u.and_mulb();
    u.ld_mulb(12, 1);
    u.xor_mulb();
    u.st32(2, 2);
    u.ld_mulb(2, 1);
    u.ld_acc(0, 1);
    u.and_mulb();
    u.zext_opa();
    u.ld_acc(0, 1);
    u.xor_mulb();
    u.ld_mulb(4, 1);
    u.and_mulb();
    u.xor_opa();
    u.st32(0, 2);
    u.add_i0(0, 1);
    u.add_i1(1, 1);
    u.djnz("SHA_CM");

    u.set_i1(l["RAM_SHA_FN"]);
    u.call("SUB_ADD_T1_BE");
    u.mov_imm(l["RAM_SHA_T2"]);
    u.st32(l["V_TMP0"], 0);
    u.set_i1(l["RAM_SHA_S"]);
    u.mov_imm(3);
    u.call("SUB_ADD_SIGMA");
}

fn emit_ed25519_finalize_and_curve(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
) {
    u.set_i0(l["RAM_SHA_S"] + 15);
    u.set_i1(l["RAM_SHA_S"] + 13);
    u.set_cnt(13);
    u.label("SHA_SHF");
    u.ld_acc(0, 2);
    u.st32(0, 1);
    u.add_i0(0, -1);
    u.add_i1(1, -1);
    u.djnz("SHA_SHF");

    u.set_i0(l["RAM_SHA_S"] + 8);
    u.set_i1(l["RAM_SHA_T1"]);
    u.call("SUB_ADD64_BE");
    u.set_i1(l["RAM_SHA_T2"]);
    u.call("SUB_ADD_T1_BE");
    u.set_i0(l["RAM_SHA_S"]);
    u.set_i1(l["RAM_SHA_T1"]);
    u.set_cnt(1);
    u.call("SUB_MEM_COPY");

    u.mov_imm(80);
    u.call("SUB_INC_SETA");
    u.br(C_Z, "SHA_RND", true);

    u.set_i0(l["RAM_SHA_S"]);
    u.set_i1(r["ROM_SHA512_IV"]);
    u.set_cnt(3);
    u.label("SHA_FF");
    u.call("SUB_ADD64_BE");
    u.add_i0(0, 2);
    u.add_i1(1, 2);
    u.djnz("SHA_FF");

    u.set_i0(l["RAM_ECC_DSCAL"]);
    u.set_i1(l["RAM_SHA_S"]);
    u.call("SUB_BSWAP8");

    u.set_i0(l["RAM_ECC_DSCAL"]);
    u.ld_byte_i0(0);
    u.and_imm(0xF8);
    u.st_byte_i0(0);
    u.ld_byte_i0(31);
    u.and_imm(0x7F);
    u.or_imm(0x40);
    u.st_byte_i0(31);

    u.set_i0(ecc_reg(l, R_P));
    u.set_cnt(7);
    u.call("SUB_MEM_ONES");
    u.set_i0(ecc_reg(l, R_P));
    u.ld_acc(r["C_ED_P0"], 0);
    u.st32(0, 1);
    u.ld_acc(r["C_MASK31"], 0);
    u.st32(7, 1);
    u.set_i0(ecc_reg(l, R_GY));
    u.set_cnt(7);
    u.ld_acc(r["C_ED_GYW"], 0);
    u.call("SUB_MEM_FILL");
    u.set_i0(ecc_reg(l, R_GY));
    u.mov_imm(0x58);
    u.st_byte_i0(0);
    u.set_i0(ecc_reg(l, R_T0));
    u.ld_acc(r["C_ED_DDEN"], 0);
    u.st32(0, 1);
    u.sub_imm(1);
    u.st32(17, 1);
}

fn emit_ecc_mask_and_mont_init(
    u: &mut UAsm16,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
    h: EccHarden,
) {
    u.label("ECC_POST_D");
    if h.bool_mask() || h.arith_mask() {
        u.call("SUB_LATCH_MASK");
    }

    if h.arith_mask() {
        if h.any() {
            u.br(C_H_ARITH, "ECC_BOOL", true);
        }
        u.call("SUB_WORK_INIT_BMASK4");
        u.ld_acc(l["V_ECC_ALGO"], 0);
        u.or_imm(0xA0);
        u.call("SUB_ABS1_FIN");

        u.mov_imm(l["RAM_ECC_DSHARE"]);
        u.st32(l["V_TMP4"], 0);
        u.ld_acc(l["V_ECC_BLEN"], 0);
        u.sub_imm(2);
        u.skip_if(C_ALGO3, true);
        u.mov_imm(31);
        u.call("SUB_SQUEEZE_ECC_ODD");

        u.mov_imm(l["RAM_ECC_DS0"]);
        u.st32(l["V_TMP0"], 0);
        u.st32(l["V_FOP_D"], 0);
        u.set_i0(l["RAM_ECC_DSCAL"]);
        u.set_i1(l["RAM_ECC_DSHARE"]);
        u.mov_imm(1);
        u.call("SUB_BIG_ADDSUB");
        u.br(C_ALGO3, "ECC_BOOL", false);
        u.set_i1(ecc_reg(l, R_N));
        u.call("SUB_CT_CADD_MOD");
    }

    u.label("ECC_BOOL");
    if h.bool_mask() {
        if h.any() {
            u.br(C_H_BOOL, "ECC_GINIT", true);
        }
        u.mov_imm(0);
        u.st32(l["V_SETA_CNT"], 0);
        u.label("ECC_BMLP");
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.call("SUB_BMASK_WORD");
        u.set_mulb();
        u.set_i0(l["RAM_ECC_DSCAL"]);
        u.ld_acc(l["V_SETA_CNT"], 0);
        u.acc_to_i1();
        u.ld_acc(0, 3);
        u.xor_mulb();
        u.st32(0, 3);
        if h.arith_mask() {
            if h.any() {
                u.br(C_H_ARITH, "ECC_BMNX", true);
            }
            u.set_i0(l["RAM_ECC_DS0"]);
            u.ld_acc(0, 3);
            u.xor_mulb();
            u.st32(0, 3);
            u.label("ECC_BMNX");
        }
        u.ld_acc(l["V_ECC_L"], 0);
        u.call("SUB_INC_SETA");
        u.br(C_Z, "ECC_BMLP", true);
    }

    u.label("ECC_GINIT");
    u.ld_acc(l["V_ECC_G_OFF"], 0);
    u.st32(l["V_TMP2"], 0);
    u.mov_imm(ecc_reg(l, R_GX));
    u.call("SUB_LOAD_G_COORD");

    u.mov_imm(1);
    u.set_i0(ecc_reg(l, R_GZ));
    u.st32(0, 1);
    u.set_i0(ecc_reg(l, R_QZ));
    u.st32(0, 1);
    u.mov_imm(ecc_reg(l, R_GZ));
    u.call("SUB_FOP_SELF");
    u.ld_acc(l["V_ECC_L"], 0);
    u.shl32_imm(6);
    u.st32(l["V_SETA_CNT"], 0);
    u.label("ECC_R2LP");
    u.call("SUB_MOD_ADD");
    u.ld_acc(l["V_SETA_CNT"], 0);
    u.sub_imm(1);
    u.st32(l["V_SETA_CNT"], 0);
    u.br(C_Z, "ECC_R2LP", true);

    u.mov_imm(fp["W_INIT"]);
    u.skip_if(C_ALGO3, true);
    u.mov_imm(fp["ED_INIT"]);
    u.call("SUB_FPROG");
}

fn emit_ecc_scalar_share_init(
    u: &mut UAsm16,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
    h: EccHarden,
) {
    // Unified one-share or two-share scalar multiplication.
    u.mov_imm(0);
    u.st32(l["V_ECC_SH"], 0);
    u.label("ECC_SHIFT_TOP");
    if h.bool_mask() {
        u.mov_imm(1);
        u.st32(l["V_ECC_BMASKED"], 0);
    }
    u.mov_imm(l["RAM_ECC_DSCAL"]);
    if h.arith_mask() {
        if h.any() {
            u.br(C_H_ARITH, "ECC_SETCURS", true);
        }
        u.ld_acc(l["V_ECC_SH"], 0);
        u.br(C_Z, "ECC_SH0", false);
        if h.bool_mask() {
            u.mov_imm(0);
            u.st32(l["V_ECC_BMASKED"], 0);
        }
        u.mov_imm(l["RAM_ECC_DSHARE"]);
        u.jmp("ECC_SETCURS");
        u.label("ECC_SH0");
        u.mov_imm(l["RAM_ECC_DS0"]);
    }
    u.label("ECC_SETCURS");
    u.st32(l["V_ECC_CURS"], 0);
    u.ld_acc(l["V_ECC_TOPBIT"], 0);
    u.st32(l["V_ECC_BIT"], 0);
    if h.ct() && h.any() {
        u.br(C_H_CT, "ECC_VT", true);
    }

    if h.ct() {
        // Constant-time initialization.
        u.set_i0(ecc_reg(l, R_QX));
        u.set_cnt(67);
        u.call("SUB_MEM_ZERO");
        if h.blind() {
            if h.any() {
                u.br(C_H_BLIND, "CT_NOBL", true);
            }
            u.mov_imm(ecc_reg(l, R_QY));
            u.call("SUB_ECC_BLIND_GEN");
            if !h.blind() || h.any() {
                u.jmp("CT_EDZ");
            }
        }
        if !h.blind() || h.any() {
            u.label("CT_NOBL");
            u.set_i0(ecc_reg(l, R_QY));
            u.set_i1(ecc_reg(l, R_GZ));
            u.call("SUB_COPY_L");
        }
        u.label("CT_EDZ");
        u.br(C_ALGO3, "SC_LOOP", true);
        u.set_i0(ecc_reg(l, R_QZ));
        u.set_i1(ecc_reg(l, R_QY));
        u.call("SUB_COPY_L");
        if h.any() {
            u.jmp("SC_LOOP");
        }
    }

    if !h.ct() || h.any() {
        // Variable-time MSB scan and initialization.
        u.label("ECC_VT");
        u.ld_acc(l["V_ECC_BIT"], 0);
        u.br(C_Z, "VT_FOUND", false);
        u.call("SUB_SCALAR_BIT");
        u.br(C_CY, "VT_FOUND", false);
        u.ld_acc(l["V_ECC_BIT"], 0);
        u.sub_imm(1);
        u.st32(l["V_ECC_BIT"], 0);
        u.jmp("ECC_VT");
        u.label("VT_FOUND");
        u.set_i0(ecc_reg(l, R_QX));
        u.set_i1(ecc_reg(l, R_GX));
        u.call("SUB_COPY_68");
        if h.blind() {
            if h.any() {
                u.br(C_H_BLIND, "SC_NEXT", true);
            }
            u.mov_imm(ecc_reg(l, R_BZ));
            u.call("SUB_ECC_BLIND_GEN");
            u.mov_imm(fp["Q_BLIND"]);
            u.call("SUB_FPROG");
        }
        u.jmp("SC_NEXT");
    }
}

fn emit_ecc_scalar_bit_loop(u: &mut UAsm16, l: &HashMap<String, usize>, h: EccHarden) {
    // Unified constant-time and variable-time bit loop.
    u.label("SC_LOOP");
    u.ld_acc(l["V_ECC_BIT"], 0);
    u.br(C_NEG, "ECC_SHEND", false);
    u.set_i1(ecc_reg(l, R_QX));
    u.call("SUB_POINT_ADD");
    if h.ct() {
        if h.any() {
            u.br(C_H_CT, "SC_VT_ADD", true);
        }
        u.set_i0(l["RAM_ECC_QSAVE"]);
        u.set_i1(ecc_reg(l, R_QX));
        u.set_cnt(58);
        u.call("SUB_MEM_COPY");
        u.set_i1(ecc_reg(l, R_GX));
        u.call("SUB_POINT_ADD");
        u.ld_acc(l["V_ECC_BIT"], 0);
        u.call("SUB_SCALAR_BIT");
        u.inv_carry();
        u.set_i0(ecc_reg(l, R_QX));
        u.set_i1(l["RAM_ECC_QSAVE"]);
        u.set_cnt(58);
        u.call("SUB_CT_SELECT");
        if h.any() {
            u.jmp("SC_NEXT");
        }
    }
    if !h.ct() || h.any() {
        u.label("SC_VT_ADD");
        u.ld_acc(l["V_ECC_BIT"], 0);
        u.call("SUB_SCALAR_BIT");
        u.br(C_CY, "SC_NEXT", true);
        u.set_i1(ecc_reg(l, R_GX));
        u.call("SUB_POINT_ADD");
    }
    u.label("SC_NEXT");
    u.ld_acc(l["V_ECC_BIT"], 0);
    u.sub_imm(1);
    u.st32(l["V_ECC_BIT"], 0);
    u.jmp("SC_LOOP");

    u.label("ECC_SHEND");
    if h.arith_mask() {
        if h.any() {
            u.br(C_H_ARITH, "ECC_FPRE", true);
        }
        u.ld_acc(l["V_ECC_SH"], 0);
        u.br(C_Z, "ECC_SV0", false);
        u.set_i1(l["RAM_ECC_QACC"]);
        u.call("SUB_POINT_ADD");
        u.jmp("ECC_FPRE");
        u.label("ECC_SV0");
        u.set_i0(l["RAM_ECC_QACC"]);
        u.set_i1(ecc_reg(l, R_QX));
        u.call("SUB_COPY_68");
        u.mov_imm(1);
        u.st32(l["V_ECC_SH"], 0);
        u.jmp("ECC_SHIFT_TOP");
    }
}

fn emit_ecc_fault_affine_and_output(
    u: &mut UAsm16,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
    h: EccHarden,
) {
    u.label("ECC_FPRE");
    if h.fault_chk() {
        if h.any() {
            u.br(C_H_FAULT, "ECC_AFF", true);
        }
        u.ld_acc(l["V_ECC_BIT"], 0);
        u.add_imm(1);
        u.skip_if(C_Z, false);
        u.fault();
        u.set_i0(ecc_reg(l, R_QZ));
        u.call("SUB_BIG_IS_ZERO_L");
        u.skip_if(C_Z, true);
        u.fault();
    }

    u.label("ECC_AFF");
    u.mov_imm(fp["TO_AFF"]);
    u.call("SUB_FPROG");
    if h.fault_chk() {
        if h.any() {
            u.br(C_H_FAULT, "ECC_UNM", true);
        }
        u.mov_imm(fp["W_CHK"]);
        u.br(C_ALGO3, "ECC_CRUN", true);
        u.set_i0(ecc_reg(l, R_QX));
        u.call("SUB_BIG_IS_ZERO_L");
        u.skip_if(C_Z, true);
        u.fault();
        u.mov_imm(fp["ED_CHK"]);
        u.label("ECC_CRUN");
        u.call("SUB_FPROG");
        u.set_i0(ecc_reg(l, R_T0));
        u.call("SUB_BIG_IS_ZERO_L");
        u.skip_if(C_Z, false);
        u.fault();
    }

    u.label("ECC_UNM");
    u.set_i0(ecc_reg(l, R_T1) + 1);
    u.set_cnt(15);
    u.call("SUB_MEM_ZERO");
    u.set_i0(ecc_reg(l, R_T1));
    u.mov_imm(1);
    u.st32(0, 1);
    u.mov_imm(fp["FROM_MONT"]);
    u.call("SUB_FPROG");

    u.br(C_ALGO3, "ED_EMIT", false);
    u.mov_imm(0x04);
    u.emit_acc();
    if h.bool_mask() {
        u.mov_imm(0);
        u.st32(l["V_ECC_BMASKED"], 0);
    }
    u.mov_imm(ecc_reg(l, R_QX));
    u.call("SUB_EMIT_BIG_BE");
    u.mov_imm(ecc_reg(l, R_QY));
    u.call("SUB_EMIT_BIG_BE");
    if h.bool_mask() {
        u.mov_imm(1);
        u.st32(l["V_ECC_BMASKED"], 0);
    }
    u.mov_imm(l["RAM_ECC_DSCAL"]);
    u.call("SUB_EMIT_BIG_BE");
    u.done();

    u.label("ED_EMIT");
    u.set_i0(ecc_reg(l, R_QX));
    u.ld_acc(0, 1);
    u.and_imm(1);
    u.shl32_imm(7);
    u.set_mulb();
    u.set_i0(ecc_reg(l, R_QY));
    u.ld_byte_i0(31);
    u.or_mulb();
    u.st_byte_i0(31);
    u.set_i0(ecc_reg(l, R_QY));
    u.call("SUB_EMIT_32");
    u.set_i0(l["RAM_SEED"]);
    u.call("SUB_EMIT_32");
    u.set_i0(ecc_reg(l, R_QY));
    u.call("SUB_EMIT_32");
    u.done();
}

pub fn emit_ecc_and_entry(
    u: &mut UAsm16,
    r: &HashMap<String, usize>,
    l: &HashMap<String, usize>,
    fp: &HashMap<String, usize>,
    harden_mask: Option<u32>,
) {
    let h = EccHarden { mask: harden_mask };

    emit_sha512_subs(u, r, l);
    emit_mod_addsub_subs(u, l);
    emit_mont_mul_sub(u, l);
    emit_scalar_bit_sub(u, l, h);
    emit_fprog_interpreter(u, r, l, h);
    emit_big_from_be_subs(u, r, l);
    emit_big_emit_and_blind_subs(u, l, h);
    emit_ecc_main_and_weierstrass_params(u, r, l, fp);
    emit_weierstrass_scalar_cand(u, l);
    emit_ed25519_sha512_rounds(u, r, l, fp);
    emit_ed25519_finalize_and_curve(u, r, l);
    emit_ecc_mask_and_mont_init(u, l, fp, h);
    emit_ecc_scalar_share_init(u, l, fp, h);
    emit_ecc_scalar_bit_loop(u, l, h);
    emit_ecc_fault_affine_and_output(u, l, fp, h);
}
