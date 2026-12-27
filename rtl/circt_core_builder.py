"""Compact 10-state CPU-free CIRCT MLIR cryptographic hardware engine.

Eliminates the RISC-V processor, RVC decompressor, register file, C call stack, and C firmware.
Drives a dedicated 16-bit synchronous state-table EBR port (`ucode_addr` -> `ucode_rdata`) in
parallel with a 1024x32-bit data EBR port (`mem_addr` -> `mem_rdata`). Uses 14 EBRs and 1,273 LCs
at HARDEN_MASK=0x00, and 15 EBRs and 1,679 LCs at HARDEN_MASK=0x7F.
"""

from gen_circt_core import FSM, MLIRModule, Wire

# 14 Dense 16-bit Micro-Opcodes (cmd16[15:12])
OP_JMP = 0  # [10:0] target11
OP_CALL = 1  # [10:0] target11
OP_DJNZ = 2  # [10:0] target11
OP_BR_REL = (
    3  # [11] inv, [10:7] cond4, [6:0] signed rel7 (-64..+63; rel7==2 == skip_if!)
)
OP_SET_IDX = 4  # [11] reg(0=idx0, 1=idx1), [10:0] imm10_or_11
OP_MOV11 = 5  # [10:0] imm11 -> acc_lo <= zext32(imm11)
OP_LD32 = 6  # [11:9] sub, [8:7] am, [6:0] off7
OP_ST32 = 7  # [11:9] sub(0=ST32, 1=ST32_SHR), [8:7] am, [6:0] off7
OP_BYTE = 8  # [11:9] sub(0=LD_BYTE, 1=ST_BYTE, 2=LD_HALF16), [8:7] am, [6:0] off7
OP_ALU_IMM = 9  # [11:9] sub, [7:0] imm8
OP_ALU_REG = 10  # [11:9] sub, [8] sbc_flag, [1:0] src(1=mul_b, 2=opa_lo, 3=idx0)
OP_BIT = 11  # [11:9] sub(0=XOR, 1=AND, 2=OR), [8] is_reg, [7:0] imm8 / [1:0] src
OP_MAC_ROT = 12  # [11:9] sub(0=MAC_INIT, 1=MAC_ACC, 2=ROTL64, 3=SHLU64, 4=SHRU32, 5=SHLU32), [8] use_acc, [5:0] amt6
OP_MISC = 13  # [11:9] sub(0..3=IDX_OP, 4=XFER, 5=SYS)


def select_byte32(m: MLIRModule, w: Wire, boff2: Wire) -> Wire:
    b0, b1 = m.extract(w, 0, 8), m.extract(w, 8, 8)
    b2, b3 = m.extract(w, 16, 8), m.extract(w, 24, 8)
    lo = m.mux(m.extract(boff2, 0, 1), b1, b0)
    hi = m.mux(m.extract(boff2, 0, 1), b3, b2)
    return m.mux(m.extract(boff2, 1, 1), hi, lo)


def byte_strobe4(m: MLIRModule, boff2: Wire) -> Wire:
    b0, b1 = m.extract(boff2, 0, 1), m.extract(boff2, 1, 1)
    nb0, nb1 = m.not_(b0), m.not_(b1)
    return m.concat(
        m.and_(b1, b0),
        m.and_(b1, nb0),
        m.and_(nb1, b0),
        m.and_(nb1, nb0),
    )


def rep_byte32(m: MLIRModule, b8: Wire) -> Wire:
    return m.concat(b8, b8, b8, b8)


def sext(m: MLIRModule, w: Wire, out_w: int) -> Wire:
    if w.width == out_w:
        return w
    sign = m.extract(w, w.width - 1, 1)
    return m.concat(m.replicate(sign, out_w - w.width), w)


def build_pqc_ecc_circt_module(
    ram_zp_base: int,
    ram_seed_base: int,
    entry_pc: int,
    ucode_ebrs: int = 7,
) -> str:
    ports = [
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
    ]
    m = MLIRModule("pqc_ecc_circt_core", ports)
    fsm = FSM(m, width=4)  # 9 states (0..8)

    inp = m.inputs
    h_ct = inp["harden_ct_timing"]
    h_macp = inp["harden_mac_power"]
    h_blind = inp["harden_ecc_blind"]
    h_bool = inp["harden_bool_mask"]
    h_arith = inp["harden_arith_mask"]
    h_fault = inp["harden_fault_chk"]
    cmd16 = inp["ucode_rdata"]
    rdata = inp["mem_rdata"]

    # -----------------------------------------------------------------------
    # Minimal Unified Register Set
    # -----------------------------------------------------------------------
    algo_q, algo_n = m.reg("algo_q", 3)
    pc, pc_n = m.reg("pc", 11)
    ret0, ret0_n = m.reg("ret0", 11)
    ret1, ret1_n = m.reg("ret1", 11)
    ret2, ret2_n = m.reg("ret2", 11)

    op_a, op_a_n = m.reg("op_a", 64)
    acc_lo, acc_lo_n = m.reg("acc_lo", 32)
    acc_hi, acc_hi_n = m.reg("acc_hi", 40)
    dummy_acc, dummy_acc_n = m.reg("dummy_acc", 72)
    mul_b, mul_b_n = m.reg("mul_b", 32)

    idx0, idx0_n = m.reg("idx0", 10)
    idx1, idx1_n = m.reg("idx1", 10)
    cnt, cnt_n = m.reg("cnt", 10)
    ir, ir_n = m.reg("ir", 16)
    boff_q, boff_q_n = m.reg("boff_q", 2)

    dp_cnt, dp_cnt_n = m.reg("dp_cnt", 6)
    dp_rem, dp_rem_n = m.reg("dp_rem", 6)
    rot_is_rl, rot_is_rl_n = m.reg("rot_is_rl", 1)
    rot_wb32, rot_wb32_n = m.reg("rot_wb32", 1)
    carry_q, carry_q_n = m.reg("carry_q", 1)

    for q, nxt, w, _ in m.regs:
        fsm.def_reg_target(nxt, Wire(q, w))

    # -----------------------------------------------------------------------
    # Combinational Decode (driven directly by synchronous EBR output `cmd16`)
    # -----------------------------------------------------------------------
    acc_full = m.concat(acc_hi, acc_lo)
    opa_lo = m.extract(op_a, 0, 32)
    opa_hi = m.extract(op_a, 32, 32)
    b_bit = m.extract(mul_b, 0, 1)
    do_dm = m.and_(h_macp, m.not_(b_bit))
    pc_inc = m.add(pc, m.c(1, 11))
    cnt_dec = m.sub(cnt, m.c(1, 10))
    dpcnt_dec = m.sub(dp_cnt, m.c(1, 6))
    dpcnt_z = m.eq(dp_cnt, m.c(0, 6))

    cmd_op = m.extract(ir, 12, 4)
    cmd_sub = m.extract(ir, 9, 3)
    cmd_b11 = m.extract(ir, 11, 1)
    cmd_b8 = m.extract(ir, 8, 1)
    cmd_am = m.extract(ir, 7, 2)
    cmd_off7 = m.extract(ir, 0, 7)
    cmd_imm8 = m.extract(ir, 0, 8)
    cmd_imm11 = m.extract(ir, 0, 11)

    # 16-entry balanced condition mux + separate rel7 adder (keeps ret0/pc_inc cone tiny!)
    br_sel4 = m.extract(ir, 7, 4)
    br_map = [
        m.eq(acc_lo, m.c(0, 32)),
        carry_q,
        m.extract(acc_lo, 31, 1),
        m.eq(idx0, m.c(0, 10)),
        h_ct,
        h_blind,
        h_bool,
        h_arith,
        h_fault,
        m.eq(algo_q, m.c(0, 3)),
        m.eq(algo_q, m.c(1, 3)),
        m.eq(algo_q, m.c(2, 3)),
        m.eq(algo_q, m.c(3, 3)),
        m.eq(algo_q, m.c(4, 3)),
        m.eq(algo_q, m.c(5, 3)),
        m.eq(algo_q, m.c(6, 3)),
    ]
    cur_bm = list(br_map)
    for lvl in range(4):
        s_b = m.extract(br_sel4, lvl, 1)
        cur_bm = [
            m.mux(s_b, cur_bm[2 * k + 1], cur_bm[2 * k])
            for k in range(len(cur_bm) // 2)
        ]
    br_take = m.xor(cur_bm[0], cmd_b11)
    pc_rel = m.add(pc, sext(m, cmd_off7, 11))

    fsm.def_out("alu_op", m.c(0, 2))
    fsm.def_out("alu_zlhs", m.c(0, 1))
    fsm.def_out("rhs_is_dec", m.c(0, 1))
    fsm.def_out("alu_sub", m.c(0, 1))
    fsm.def_out("alu_cin", m.c(0, 1))
    fsm.def_out("fsm_wstrb", m.c(0, 4))
    fsm.def_out("w_is_byte", m.c(0, 1))
    fsm.def_out("key_valid", m.c(0, 1))
    fsm.def_out("done", m.c(0, 1))
    fsm.def_out("fault_trig", m.c(0, 1))

    fsm.def_out("opa_we", m.c(0, 1))
    fsm.def_out("opa_mode", m.c(0, 2))
    fsm.def_out("opa_rot0", m.c(0, 1))
    fsm.def_out("acclo_we", m.c(0, 1))
    fsm.def_out("acclo_sel", m.c(0, 2))
    fsm.def_out("misc_b", m.c(0, 1))
    fsm.def_out("acchi_we", m.c(0, 1))
    fsm.def_out("acchi_sel", m.c(0, 2))
    fsm.def_out("mulb_we", m.c(0, 1))
    fsm.def_out("mulb_sel", m.c(0, 2))

    alu_sum72 = Wire("%alu_sum72", 72)
    Wire("%alu_res32", 32)
    Wire("%alu_hi40", 40)
    alu_cout = Wire("%alu_cout", 1)

    rdata_byte_q = select_byte32(m, rdata, boff_q)

    # Shared 10-bit address generator for data memory (`addr_sum10`) & index ops (`addr_sum10`)
    am_0 = m.eq(cmd_am, m.c(0, 2))
    am_1 = m.eq(cmd_am, m.c(1, 2))
    am_2 = m.eq(cmd_am, m.c(2, 2))

    is_set_idx = m.eq(cmd_op, m.c(OP_SET_IDX, 4))
    is_misc = m.eq(cmd_op, m.c(OP_MISC, 4))
    is_op_byte = m.eq(cmd_op, m.c(OP_BYTE, 4))
    is_half16 = m.and_(is_op_byte, m.eq(cmd_sub, m.c(2, 3)))

    zp_base10 = m.mux(m.extract(cmd_off7, 6, 1), m.c(ram_zp_base, 10), m.c(0, 10))
    zp_off10 = m.zext(m.extract(cmd_off7, 0, 6), 10)
    off7_z10 = m.zext(cmd_off7, 10)
    off7_s10 = sext(m, cmd_off7, 10)
    cmd_imm10 = m.extract(ir, 0, 10)

    ls_base = m.mux(am_0, zp_base10, m.mux(am_2, idx1, idx0))
    ls_off = m.mux(am_0, zp_off10, m.mux(m.eq(cmd_am, m.c(3, 2)), idx1, off7_z10))

    by_base = m.mux(is_half16, idx1, idx0)
    by_off = m.mux(
        is_half16,
        m.zext(m.extract(idx0, 1, 9), 10),
        m.mux(
            am_1,
            m.zext(m.extract(cmd_off7, 2, 5), 10),
            m.zext(m.extract(idx1, 2, 8), 10),
        ),
    )

    misc_is_cnt = m.eq(cmd_sub, m.c(3, 3))
    idx_base = m.mux(
        misc_is_cnt, m.c(0, 10), m.mux(m.eq(cmd_sub, m.c(1, 3)), idx1, idx0)
    )
    idx_off = m.mux(
        misc_is_cnt,
        m.zext(m.extract(ir, 0, 9), 10),
        m.mux(m.eq(cmd_sub, m.c(2, 3)), idx1, off7_s10),
    )

    dec_base = m.mux(
        is_set_idx,
        m.c(0, 10),
        m.mux(is_misc, idx_base, m.mux(is_op_byte, by_base, ls_base)),
    )
    dec_off = m.mux(
        is_set_idx,
        cmd_imm10,
        m.mux(is_misc, idx_off, m.mux(is_op_byte, by_off, ls_off)),
    )
    addr_sum10 = m.add(dec_base, dec_off)

    dec_boff2 = m.mux(
        is_half16,
        m.concat(m.c(0, 1), m.extract(idx0, 0, 1)),
        m.mux(am_1, m.extract(cmd_off7, 0, 2), m.extract(idx1, 0, 2)),
    )

    # -----------------------------------------------------------------------
    # 9-State Hardware Engine (2 cycles/insn; pc stays steady across WAIT states!)
    # -----------------------------------------------------------------------
    with fsm.state("S_IDLE"), fsm.when(inp["start"]):
        fsm.set_r(algo_n, inp["algo_sel"])
        fsm.set_r(pc_n, m.c(entry_pc, 11))
        fsm.goto("S_FETCH")

    with fsm.state("S_DONE"):
        fsm.set_o("done", m.c(1, 1))
        fsm.goto("S_IDLE")

    with fsm.state("S_FAULT"):
        fsm.set_o("fault_trig", m.c(1, 1))
        fsm.goto("S_FAULT")

    with fsm.state("S_FETCH"):
        oob_pc = (
            m.c(0, 1)
            if ucode_ebrs >= 8
            else m.uge(m.extract(pc, 8, 3), m.c(ucode_ebrs, 3))
        )
        with fsm.when(oob_pc):
            fsm.goto("S_FAULT")
        with fsm.when(m.not_(oob_pc)):
            fsm.goto("S_LATCH")

    with fsm.state("S_LATCH"):
        fsm.set_r(ir_n, cmd16)
        fsm.goto("S_DEC")

    with fsm.state("S_DEC"):
        is_op = {k: m.eq(cmd_op, m.c(k, 4)) for k in range(14)}
        is_sb = {k: m.eq(cmd_sub, m.c(k, 3)) for k in range(8)}
        valid_op = m.any_of([is_op[k] for k in range(14)])

        is_ret_sys = m.and_(
            is_op[OP_MISC], m.and_(is_sb[5], m.eq(m.extract(ir, 0, 3), m.c(4, 3)))
        )
        hold_or_flow = m.any_of(
            [
                is_op[OP_JMP],
                is_op[OP_CALL],
                is_op[OP_DJNZ],
                is_op[OP_BR_REL],
                is_ret_sys,
            ]
        )

        with fsm.when(m.not_(valid_op)):
            fsm.goto("S_FAULT")

        with fsm.when(m.and_(valid_op, m.not_(hold_or_flow))):
            fsm.set_r(pc_n, pc_inc)

        # 0..3: Control Flow (JMP, CALL, DJNZ, BR_REL)
        with fsm.when(is_op[OP_JMP]):
            fsm.set_r(pc_n, cmd_imm11)
            fsm.goto("S_FETCH")

        with fsm.when(is_op[OP_CALL]):
            fsm.set_r(ret2_n, ret1)
            fsm.set_r(ret1_n, ret0)
            fsm.set_r(ret0_n, pc_inc)
            fsm.set_r(pc_n, cmd_imm11)
            fsm.goto("S_FETCH")

        with fsm.when(is_op[OP_DJNZ]):
            cnt_nz = m.ne(cnt, m.c(0, 10))
            with fsm.when(cnt_nz):
                fsm.set_r(cnt_n, cnt_dec)
            fsm.set_r(pc_n, m.mux(cnt_nz, cmd_imm11, pc_inc))
            fsm.goto("S_FETCH")

        with fsm.when(is_op[OP_BR_REL]):
            fsm.set_r(pc_n, m.mux(br_take, pc_rel, pc_inc))
            fsm.goto("S_FETCH")

        # 4 & 13(sub=0..3): Unified Single-Source Index Writer
        is_idx_misc = m.and_(
            is_op[OP_MISC], m.any_of([is_sb[0], is_sb[1], is_sb[2], is_sb[3]])
        )
        with fsm.when(m.or_(is_set_idx, is_idx_misc)):
            from_acc = m.and_(is_op[OP_MISC], m.and_(is_sb[2], m.extract(ir, 2, 1)))
            misc_tgt = m.mux(
                is_sb[3], m.c(2, 2), m.mux(is_sb[2], m.extract(ir, 0, 2), cmd_am)
            )
            tgt2 = m.mux(is_set_idx, m.concat(m.c(0, 1), cmd_b11), misc_tgt)
            idx_val = m.mux(from_acc, m.extract(acc_lo, 0, 10), addr_sum10)
            with fsm.when(m.eq(tgt2, m.c(0, 2))):
                fsm.set_r(idx0_n, idx_val)
            with fsm.when(m.eq(tgt2, m.c(1, 2))):
                fsm.set_r(idx1_n, idx_val)
            with fsm.when(m.eq(tgt2, m.c(2, 2))):
                fsm.set_r(cnt_n, idx_val)
            fsm.goto("S_FETCH")

        # 5: OP_MOV11
        with fsm.when(is_op[OP_MOV11]):
            fsm.set_o("alu_op", m.c(2, 2))
            fsm.set_o("alu_zlhs", m.c(1, 1))
            fsm.set_o("rhs_is_dec", m.c(1, 1))
            fsm.set_o("acclo_we", m.c(1, 1))
            fsm.set_o("acclo_sel", m.c(0, 2))
            fsm.goto("S_FETCH")

        # 6: OP_LD32 (pc held steady so ucode_rdata stays valid in S_LD32_WAIT!)
        with fsm.when(is_op[OP_LD32]):
            fsm.goto("S_LD32_WAIT")

        # 7: OP_ST32
        with fsm.when(is_op[OP_ST32]):
            fsm.set_o("fsm_wstrb", m.c(0xF, 4))
            fsm.set_o("w_is_byte", m.c(0, 1))
            with fsm.when(is_sb[1]):
                fsm.set_o("acclo_we", m.c(1, 1))
                fsm.set_o("acclo_sel", m.c(1, 2))
                fsm.set_o("acchi_we", m.c(1, 1))
                fsm.set_o("acchi_sel", m.c(1, 2))
            fsm.goto("S_FETCH")

        # 8: OP_BYTE
        with fsm.when(is_op[OP_BYTE]):
            with fsm.when(is_sb[1]):
                fsm.set_o("fsm_wstrb", byte_strobe4(m, dec_boff2))
                fsm.set_o("w_is_byte", m.c(1, 1))
                fsm.goto("S_FETCH")
            with fsm.when(m.not_(is_sb[1])):
                fsm.set_r(boff_q_n, dec_boff2)
                fsm.goto("S_BYTE_WAIT")

        # 9 & 10: OP_ALU_IMM & OP_ALU_REG
        is_alu_any = m.or_(is_op[OP_ALU_IMM], is_op[OP_ALU_REG])
        with fsm.when(is_alu_any):
            is_z_lhs = m.or_(is_sb[0], m.or_(is_sb[3], is_sb[4]))
            is_sub_o = m.or_(is_sb[2], m.or_(is_sb[3], is_sb[6]))
            use_cin = is_sb[7]
            sbc_mode = m.and_(use_cin, m.and_(is_op[OP_ALU_REG], cmd_b8))
            sub_eff = m.or_(is_sub_o, sbc_mode)
            cin_eff = m.mux(use_cin, m.mux(sbc_mode, m.not_(carry_q), carry_q), sub_eff)

            fsm.set_o("alu_op", m.c(2, 2))
            fsm.set_o("alu_zlhs", is_z_lhs)
            fsm.set_o("rhs_is_dec", m.c(1, 1))
            fsm.set_o("alu_sub", sub_eff)
            fsm.set_o("alu_cin", cin_eff)

            uncond_w = m.any_of([is_sb[0], is_sb[1], is_sb[2], is_sb[3], is_sb[7]])
            cond_cy = m.and_(m.or_(is_sb[4], is_sb[5]), carry_q)
            cond_co = m.and_(is_sb[6], alu_cout)
            fsm.set_o("acclo_we", m.or_(uncond_w, m.or_(cond_cy, cond_co)))
            fsm.set_o("acclo_sel", m.c(0, 2))

            with fsm.when(m.or_(is_sb[1], is_sb[7])):
                fsm.set_r(carry_q_n, m.mux(sbc_mode, m.not_(alu_cout), alu_cout))
            with fsm.when(m.or_(is_sb[2], is_sb[3])):
                fsm.set_r(carry_q_n, m.not_(alu_cout))
            fsm.goto("S_FETCH")

        # 11: OP_BIT
        with fsm.when(is_op[OP_BIT]):
            fsm.set_o("acclo_we", m.c(1, 1))
            fsm.set_o("acclo_sel", m.c(2, 2))
            fsm.goto("S_FETCH")

        # 12: OP_MAC_ROT (0=MAC_INIT, 1=MAC_ACC, 2=ROTL64, 3=SHLU64, 4=SHRU32, 5=SHLU32)
        with fsm.when(is_op[OP_MAC_ROT]):
            with fsm.when(is_sb[0]):
                fsm.set_o("opa_we", m.c(1, 1))
                fsm.set_o("opa_mode", m.c(1, 2))
                fsm.set_o("acclo_we", m.c(1, 1))
                fsm.set_o("acclo_sel", m.c(3, 2))
                fsm.set_o("acchi_we", m.c(1, 1))
                fsm.set_o("acchi_sel", m.c(2, 2))
                fsm.set_r(dummy_acc_n, m.c(0, 72))
                fsm.set_r(dp_cnt_n, m.c(31, 6))
                fsm.goto("S_DP_MAC")
            with fsm.when(is_sb[1]):
                fsm.set_r(dp_cnt_n, m.c(31, 6))
                fsm.goto("S_DP_MAC")
            is_rot_any = m.any_of([is_sb[2], is_sb[3], is_sb[4], is_sb[5]])
            with fsm.when(is_rot_any):
                eff_amt = m.mux(cmd_b8, m.extract(acc_lo, 0, 6), m.extract(ir, 0, 6))
                is_wb32 = m.or_(is_sb[4], is_sb[5])
                with fsm.when(is_wb32):
                    fsm.set_o("opa_we", m.c(1, 1))
                    fsm.set_o("opa_mode", m.c(1, 2))
                fsm.set_r(dp_cnt_n, eff_amt)
                fsm.set_r(dp_rem_n, m.c(63, 6))
                fsm.set_r(rot_is_rl_n, m.or_(is_sb[2], is_sb[4]))
                fsm.set_r(rot_wb32_n, is_wb32)
                fsm.goto("S_DP_ROT")

        # 13: OP_MISC (4=XFER, 5=SYS)
        with fsm.when(is_op[OP_MISC]):
            sel3 = m.extract(ir, 0, 3)
            s_is = {k: m.eq(sel3, m.c(k, 3)) for k in range(8)}
            with fsm.when(is_sb[4]):
                with fsm.when(s_is[0]):
                    fsm.set_o("opa_we", m.c(1, 1))
                    fsm.set_o("opa_mode", m.c(2, 2))
                with fsm.when(s_is[1]):
                    fsm.set_o("opa_we", m.c(1, 1))
                    fsm.set_o("opa_mode", m.c(1, 2))
                with fsm.when(s_is[3]):
                    fsm.set_o("mulb_we", m.c(1, 1))
                    fsm.set_o("mulb_sel", m.c(2, 2))
                with fsm.when(s_is[4]):
                    fsm.set_o("acclo_we", m.c(1, 1))
                    fsm.set_o("acclo_sel", m.c(1, 2))
                    fsm.set_o("acchi_we", m.c(1, 1))
                    fsm.set_o("acchi_sel", m.c(1, 2))
                with fsm.when(s_is[5]):
                    fsm.set_o("acclo_we", m.c(1, 1))
                    fsm.set_o("acclo_sel", m.c(3, 2))
                    fsm.set_o("acchi_we", m.c(1, 1))
                    fsm.set_o("acchi_sel", m.c(2, 2))
                with fsm.when(s_is[7]):
                    cm = m.extract(ir, 3, 2)
                    nc = m.mux(
                        m.eq(cm, m.c(0, 2)),
                        m.extract(acc_lo, 0, 1),
                        m.mux(
                            m.eq(cm, m.c(1, 2)),
                            m.not_(carry_q),
                            m.mux(
                                m.eq(cm, m.c(2, 2)),
                                m.extract(acc_lo, 31, 1),
                                m.extract(ir, 5, 1),
                            ),
                        ),
                    )
                    fsm.set_r(carry_q_n, nc)
                fsm.goto("S_FETCH")

            with fsm.when(is_sb[5]):
                with fsm.when(s_is[0]):
                    fsm.goto("S_DONE")
                with fsm.when(s_is[1]):
                    fsm.goto("S_FAULT")
                with fsm.when(s_is[2]):
                    fsm.set_o("key_valid", m.c(1, 1))
                    fsm.goto("S_FETCH")
                with fsm.when(s_is[3]):
                    fsm.set_o("acclo_we", m.c(1, 1))
                    fsm.set_o("acclo_sel", m.c(3, 2))
                    fsm.goto("S_FETCH")
                with fsm.when(s_is[4]):
                    fsm.set_r(pc_n, ret0)
                    fsm.set_r(ret0_n, ret1)
                    fsm.set_r(ret1_n, ret2)
                    fsm.goto("S_FETCH")

    with fsm.state("S_LD32_WAIT"):
        ls = {k: m.eq(cmd_sub, m.c(k, 3)) for k in range(8)}
        is_sub_m = m.or_(ls[5], ls[7])
        use_cin = m.or_(ls[6], ls[7])
        cin_val = m.mux(use_cin, m.mux(is_sub_m, m.not_(carry_q), carry_q), is_sub_m)

        fsm.set_o("alu_op", m.mux(ls[3], m.c(1, 2), m.c(2, 2)))
        fsm.set_o("alu_zlhs", ls[0])
        fsm.set_o("rhs_is_dec", m.c(0, 1))
        fsm.set_o("alu_sub", is_sub_m)
        fsm.set_o("alu_cin", cin_val)

        fsm.set_o("acclo_we", m.not_(ls[1]))
        fsm.set_o("acclo_sel", m.c(0, 2))
        with fsm.when(ls[1]):
            fsm.set_o("mulb_we", m.c(1, 1))
            fsm.set_o("mulb_sel", m.c(1, 2))
        with fsm.when(ls[3]):
            fsm.set_o("acchi_we", m.c(1, 1))
            fsm.set_o("acchi_sel", m.c(0, 2))
        with fsm.when(m.any_of([ls[4], ls[5], ls[6], ls[7]])):
            fsm.set_r(carry_q_n, m.mux(is_sub_m, m.not_(alu_cout), alu_cout))
        fsm.goto("S_FETCH")

    with fsm.state("S_BYTE_WAIT"):
        fsm.set_o("acclo_we", m.c(1, 1))
        fsm.set_o("acclo_sel", m.c(3, 2))
        fsm.set_o("misc_b", m.c(1, 1))
        fsm.goto("S_FETCH")

    with fsm.state("S_DP_MAC"):
        fsm.set_o("opa_we", m.c(1, 1))
        fsm.set_o("opa_mode", m.c(0, 2))
        fsm.set_o("opa_rot0", m.c(0, 1))
        fsm.set_o("mulb_we", m.c(1, 1))
        fsm.set_o("mulb_sel", m.c(0, 2))
        with fsm.when(b_bit):
            fsm.set_o("acclo_we", m.c(1, 1))
            fsm.set_o("acclo_sel", m.c(0, 2))
            fsm.set_o("acchi_we", m.c(1, 1))
            fsm.set_o("acchi_sel", m.c(0, 2))
        with fsm.when(do_dm):
            fsm.set_r(dummy_acc_n, alu_sum72)
        with fsm.when(dpcnt_z):
            fsm.goto("S_FETCH")
        with fsm.when(m.not_(dpcnt_z)):
            fsm.set_r(dp_cnt_n, dpcnt_dec)

    rot_done = m.mux(h_ct, m.eq(dp_rem, m.c(0, 6)), dpcnt_z)
    in_dp_rot = m.eq(fsm.state_q, fsm.sc("S_DP_ROT"))
    with fsm.state("S_DP_ROT"):
        with fsm.when(rot_done):
            with fsm.when(rot_wb32):
                fsm.set_o("acclo_we", m.c(1, 1))
                fsm.set_o("acclo_sel", m.c(3, 2))
            fsm.goto("S_FETCH")
        with fsm.when(m.not_(rot_done)):
            fsm.set_r(dp_rem_n, m.sub(dp_rem, m.c(1, 6)))
            with fsm.when(m.not_(dpcnt_z)):
                fsm.set_o("opa_we", m.c(1, 1))
                fsm.set_o("opa_mode", m.c(0, 2))
                fsm.set_o("opa_rot0", rot_is_rl)
                fsm.set_r(dp_cnt_n, dpcnt_dec)

    # Compact 32-bit RHS operand
    reg_src2 = m.extract(ir, 0, 2)
    reg_rhs = m.mux(
        m.eq(reg_src2, m.c(1, 2)),
        mul_b,
        m.mux(m.eq(reg_src2, m.c(2, 2)), opa_lo, m.zext(idx0, 32)),
    )
    use_reg_rhs = m.or_(
        m.eq(cmd_op, m.c(OP_ALU_REG, 4)), m.and_(m.eq(cmd_op, m.c(OP_BIT, 4)), cmd_b8)
    )
    imm_hi3 = m.mux(m.eq(cmd_op, m.c(OP_MOV11, 4)), m.extract(ir, 8, 3), m.c(0, 3))
    imm_rhs = m.zext(m.concat(imm_hi3, cmd_imm8), 32)
    rhs32 = m.mux(use_reg_rhs, reg_rhs, imm_rhs)

    # -----------------------------------------------------------------------
    # Finalization
    # -----------------------------------------------------------------------
    stage1_keys = [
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
    ]
    s1 = {}
    for k in stage1_keys:
        def_w, cases = fsm.out_cases[k]
        s1[k] = fsm._group_disjoint(k, def_w, cases)

    alu_rhs_mux = m.mux(s1["rhs_is_dec"], rhs32, rdata)

    om = s1["opa_mode"]
    opa_left = m.concat(
        m.extract(op_a, 0, 63), m.and_(s1["opa_rot0"], m.extract(op_a, 63, 1))
    )
    opa_val = m.mux(
        m.extract(om, 1, 1),
        m.concat(acc_lo, opa_hi),
        m.mux(m.extract(om, 0, 1), m.zext(acc_lo, 64), opa_left),
    )
    opa_nxt = m.mux(s1["opa_we"], opa_val, op_a)

    op0 = m.eq(s1["alu_op"], m.c(0, 2))
    op1 = m.eq(s1["alu_op"], m.c(1, 2))
    lhs32_eff = m.mux(s1["alu_zlhs"], m.c(0, 32), acc_lo)
    rhs32_eff = m.mux(s1["alu_sub"], m.not_(alu_rhs_mux), alu_rhs_mux)
    mac_lhs = m.mux(do_dm, dummy_acc, acc_full)

    lhs72 = m.mux(op0, mac_lhs, m.mux(op1, acc_full, m.zext(lhs32_eff, 72)))
    rhs72 = m.mux(
        op0, m.zext(op_a, 72), m.mux(op1, m.zext(rdata, 72), m.zext(rhs32_eff, 72))
    )
    cin72 = m.mux(m.eq(s1["alu_op"], m.c(2, 2)), m.zext(s1["alu_cin"], 72), m.c(0, 72))

    real_sum72 = m.add(m.add(lhs72, rhs72), cin72)
    real_res32 = m.extract(real_sum72, 0, 32)
    real_hi40 = m.extract(real_sum72, 32, 40)
    m.bind_next("%alu_sum72", real_sum72)
    m.bind_next("%alu_res32", real_res32)
    m.bind_next("%alu_hi40", real_hi40)
    m.bind_next("%alu_cout", m.extract(real_sum72, 32, 1))

    log32_w = m.mux(
        m.extract(cmd_sub, 1, 1),
        m.or_(acc_lo, rhs32),
        m.mux(m.extract(cmd_sub, 0, 1), m.and_(acc_lo, rhs32), m.xor(acc_lo, rhs32)),
    )

    is_half_w = m.eq(cmd_sub, m.c(2, 3))
    hw16_w = m.mux(
        m.extract(boff_q, 0, 1), m.extract(rdata, 16, 16), m.extract(rdata, 0, 16)
    )
    b_or_h_w = m.mux(is_half_w, m.zext(hw16_w, 32), m.zext(rdata_byte_q, 32))
    lfsr_en = m.and_(
        m.or_(h_bool, h_arith),
        m.and_(m.eq(cmd_op, m.c(OP_MISC, 4)), m.eq(cmd_sub, m.c(5, 3))),
    )
    z_or_lfsr = m.mux(in_dp_rot, opa_lo, m.mux(lfsr_en, inp["lfsr_in"], m.c(0, 32)))
    misc_w = m.mux(s1["misc_b"], b_or_h_w, z_or_lfsr)

    acclo_sel = s1["acclo_sel"]
    acclo_01 = m.mux(m.extract(acclo_sel, 0, 1), m.extract(acc_hi, 0, 32), real_res32)
    acclo_23 = m.mux(m.extract(acclo_sel, 0, 1), misc_w, log32_w)
    acclo_nxt = m.mux(
        s1["acclo_we"], m.mux(m.extract(acclo_sel, 1, 1), acclo_23, acclo_01), acc_lo
    )

    ahs = s1["acchi_sel"]
    ahi_val = m.mux(
        m.extract(ahs, 1, 1),
        m.c(0, 40),
        m.mux(m.extract(ahs, 0, 1), m.zext(m.extract(acc_hi, 32, 8), 40), real_hi40),
    )
    acchi_nxt = m.mux(s1["acchi_we"], ahi_val, acc_hi)

    mbs = s1["mulb_sel"]
    mb_val = m.mux(
        m.extract(mbs, 1, 1),
        acc_lo,
        m.mux(
            m.extract(mbs, 0, 1), rdata, m.concat(m.c(0, 1), m.extract(mul_b, 1, 31))
        ),
    )
    mulb_nxt = m.mux(s1["mulb_we"], mb_val, mul_b)

    custom_regs = {
        op_a_n: opa_nxt,
        acc_lo_n: acclo_nxt,
        acc_hi_n: acchi_nxt,
        mul_b_n: mulb_nxt,
    }
    for nxt_name, (def_w, cases) in fsm.reg_cases.items():
        if nxt_name in custom_regs:
            m.bind_next(nxt_name, custom_regs[nxt_name])
        else:
            val = fsm._group_disjoint(nxt_name, def_w, cases)
            m.bind_next(nxt_name, val)

    s2 = {}
    for k, (def_w, cases) in fsm.out_cases.items():
        if k not in stage1_keys:
            s2[k] = fsm._group_disjoint(k, def_w, cases)

    fsm_wdata32 = m.mux(s2["w_is_byte"], rep_byte32(m, m.extract(acc_lo, 0, 8)), acc_lo)

    seed_waddr = m.add(
        m.c(ram_seed_base, 10), m.zext(m.extract(inp["seed_idx"], 2, 3), 10)
    )
    seed_wstrb = byte_strobe4(m, m.extract(inp["seed_idx"], 0, 2))
    seed_wdata = rep_byte32(m, inp["seed_byte"])

    final_addr10 = m.mux(inp["seed_we"], seed_waddr, addr_sum10)
    final_wstrb = m.mux(inp["seed_we"], seed_wstrb, s2["fsm_wstrb"])
    final_wdata = m.mux(inp["seed_we"], seed_wdata, fsm_wdata32)

    dm_fold = m.xor(
        m.xor(m.extract(dummy_acc, 0, 32), m.extract(dummy_acc, 32, 32)),
        m.zext(m.extract(dummy_acc, 64, 8), 32),
    )
    dummy_lo = m.mux(h_macp, dm_fold, m.c(0, 32))

    print(
        f"Generated @pqc_ecc_circt_core with {len(fsm.state_ids)} states and {len(m.regs)} registers"
    )
    return (
        "module {\n"
        + m.emit(
            [
                pc,
                final_addr10,
                final_wstrb,
                final_wdata,
                m.extract(acc_lo, 0, 8),
                s2["key_valid"],
                s2["done"],
                s2["fault_trig"],
                dummy_lo,
            ]
        )
        + "\n}\n"
    )
