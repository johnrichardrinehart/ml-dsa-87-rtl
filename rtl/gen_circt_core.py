#!/usr/bin/env python3
"""Generate the CPU-free CIRCT MLIR hardware core and EBR images.

Outputs:
  1. rtl/circt_data_rom.hex  - 1024 x 32-bit (8-EBR) data image (439w ROM + 580w RAM)
  2. rtl/circt_ucode_rom.hex - 1536 or 1792 x 16-bit (6 or 7-EBR) state-transition parcel table
  3. rtl/pqc_ecc_core.mlir   - CPU-free CIRCT MLIR (hw/comb/seq dialects) hardware engine for
     ML-DSA-44 (0), ML-DSA-65 (1), ML-DSA-87 (2), Ed25519 (3), P-256 (4), P-384 (5), and P-521 (6)
     with 7-bit HARDEN_MASK parameterization (0x00..0x7F).
"""

import argparse
from pathlib import Path


# ---------------------------------------------------------------------------
# Type-Checked CIRCT MLIR (hw / comb / seq) Builder with CSE & Balanced Trees
# ---------------------------------------------------------------------------
class Wire:
    def __init__(self, name: str, width: int):
        self.name = name
        self.width = width

    def __repr__(self):
        return f"{self.name}:i{self.width}"


class MLIRModule:
    def __init__(self, name: str, ports):
        self.name = name
        self.ports = ports
        self.lines = []
        self.consts = {}
        self.cse = {}
        self.uid = 0
        self.regs = []
        self.inputs = {}
        for d, pname, _, w in ports:
            if d == "in" and w > 0:
                self.inputs[pname] = Wire(f"%{pname}", w)

    def _id(self, prefix="v") -> str:
        self.uid += 1
        return f"%{prefix}_{self.uid}"

    def c(self, val: int, width: int) -> Wire:
        mask = (1 << width) - 1
        uval = val & mask
        key = (uval, width)
        if key in self.consts:
            return self.consts[key]
        if width == 1:
            lit = "true" if uval else "false"
            nm = f"%c{'1' if uval else '0'}_i1"
            self.lines.append(f"    {nm} = hw.constant {lit}")
        else:
            sval = uval - (1 << width) if (uval & (1 << (width - 1))) else uval
            nm = f"%c{uval}_i{width}"
            self.lines.append(f"    {nm} = hw.constant {sval} : i{width}")
        w = Wire(nm, width)
        self.consts[key] = w
        return w

    def reg(self, name: str, width: int, rst_val: int = 0) -> tuple[Wire, str]:
        q_name = f"%{name}"
        nxt_name = f"%next_{name}"
        self.regs.append((q_name, nxt_name, width, rst_val))
        return Wire(q_name, width), nxt_name

    def bind_next(self, nxt_name: str, val: Wire):
        t = self.c(1, 1)
        self.lines.append(
            f"    {nxt_name} = comb.mux {t.name}, {val.name}, {val.name} : i{val.width}"
        )

    def binop(self, op: str, a: Wire, b: Wire) -> Wire:
        assert a.width == b.width, f"{op} width mismatch: {a} vs {b}"
        key = ("binop", op, a.name, b.name, a.width)
        if key in self.cse:
            return self.cse[key]
        r = self._id(op)
        self.lines.append(f"    {r} = comb.{op} {a.name}, {b.name} : i{a.width}")
        w = Wire(r, a.width)
        self.cse[key] = w
        return w

    def add(self, a: Wire, b: Wire) -> Wire:
        return self.binop("add", a, b)

    def sub(self, a: Wire, b: Wire) -> Wire:
        return self.binop("sub", a, b)

    def and_(self, a: Wire, b: Wire) -> Wire:
        return self.binop("and", a, b)

    def or_(self, a: Wire, b: Wire) -> Wire:
        return self.binop("or", a, b)

    def xor(self, a: Wire, b: Wire) -> Wire:
        return self.binop("xor", a, b)

    def shl(self, a: Wire, b: Wire) -> Wire:
        return self.binop("shl", a, b)

    def shru(self, a: Wire, b: Wire) -> Wire:
        return self.binop("shru", a, b)

    def not_(self, a: Wire) -> Wire:
        return self.xor(a, self.c((1 << a.width) - 1, a.width))

    def icmp(self, pred: str, a: Wire, b: Wire) -> Wire:
        assert a.width == b.width, f"icmp {pred} width mismatch: {a} vs {b}"
        key = ("icmp", pred, a.name, b.name, a.width)
        if key in self.cse:
            return self.cse[key]
        r = self._id(pred)
        self.lines.append(f"    {r} = comb.icmp {pred} {a.name}, {b.name} : i{a.width}")
        w = Wire(r, 1)
        self.cse[key] = w
        return w

    def eq(self, a: Wire, b: Wire) -> Wire:
        return self.icmp("eq", a, b)

    def ne(self, a: Wire, b: Wire) -> Wire:
        return self.icmp("ne", a, b)

    def ult(self, a: Wire, b: Wire) -> Wire:
        return self.icmp("ult", a, b)

    def uge(self, a: Wire, b: Wire) -> Wire:
        return self.icmp("uge", a, b)

    def mux(self, cond: Wire, tval: Wire, fval: Wire) -> Wire:
        assert cond.width == 1, f"mux cond must be i1, got {cond}"
        assert tval.width == fval.width, f"mux branch mismatch: {tval} vs {fval}"
        if tval.name == fval.name:
            return tval
        key = ("mux", cond.name, tval.name, fval.name, tval.width)
        if key in self.cse:
            return self.cse[key]
        r = self._id("mux")
        self.lines.append(
            f"    {r} = comb.mux {cond.name}, {tval.name}, {fval.name} : i{tval.width}"
        )
        w = Wire(r, tval.width)
        self.cse[key] = w
        return w

    def extract(self, a: Wire, low: int, width: int) -> Wire:
        assert low >= 0 and low + width <= a.width, (
            f"extract [{low}+:{width}] out of i{a.width}"
        )
        if low == 0 and width == a.width:
            return a
        key = ("ext", a.name, low, width)
        if key in self.cse:
            return self.cse[key]
        r = self._id("ext")
        self.lines.append(
            f"    {r} = comb.extract {a.name} from {low} : (i{a.width}) -> i{width}"
        )
        w = Wire(r, width)
        self.cse[key] = w
        return w

    def concat(self, *parts: Wire) -> Wire:
        assert len(parts) >= 1
        if len(parts) == 1:
            return parts[0]
        tot = sum(p.width for p in parts)
        key = ("cat", tuple(p.name for p in parts), tot)
        if key in self.cse:
            return self.cse[key]
        names = ", ".join(p.name for p in parts)
        types = ", ".join(f"i{p.width}" for p in parts)
        r = self._id("cat")
        self.lines.append(f"    {r} = comb.concat {names} : {types}")
        w = Wire(r, tot)
        self.cse[key] = w
        return w

    def replicate(self, bit1: Wire, count: int) -> Wire:
        assert bit1.width == 1 and count >= 1
        if count == 1:
            return bit1
        key = ("rep", bit1.name, count)
        if key in self.cse:
            return self.cse[key]
        r = self._id("rep")
        self.lines.append(f"    {r} = comb.replicate {bit1.name} : (i1) -> i{count}")
        w = Wire(r, count)
        self.cse[key] = w
        return w

    def or_tree(self, terms: list[Wire], width: int) -> Wire:
        if not terms:
            return self.c(0, width)
        cur = list(terms)
        while len(cur) > 1:
            nxt = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.or_(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def zext(self, a: Wire, width: int) -> Wire:
        assert width >= a.width
        if width == a.width:
            return a
        return self.concat(self.c(0, width - a.width), a)

    def any_of(self, conds: list[Wire]) -> Wire:
        if not conds:
            return self.c(0, 1)
        cur = list(conds)
        while len(cur) > 1:
            nxt = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.or_(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def emit(self, outputs: list[Wire]) -> str:
        pdefs = []
        for d, pname, tstr, _ in self.ports:
            pdefs.append(
                f"in %{pname} : {tstr}" if d == "in" else f"out {pname} : {tstr}"
            )
        hdr = f"  hw.module @{self.name}(" + ", ".join(pdefs) + ") {"
        reg_lines = []
        for q_name, nxt_name, w, rval in self.regs:
            rc = self.c(rval, w)
            reg_lines.append(
                f"    {q_name} = seq.compreg {nxt_name}, %clk reset %rst, {rc.name} : i{w}"
            )
        out_names = ", ".join(o.name for o in outputs)
        out_types = ", ".join(f"i{o.width}" for o in outputs)
        out_line = f"    hw.output {out_names} : {out_types}"
        const_lines = [line for line in self.lines if "= hw.constant " in line]
        body_lines = [line for line in self.lines if "= hw.constant " not in line]
        return "\n".join([hdr, *const_lines, *reg_lines, *body_lines, out_line, "  }"])


class FSM:
    """Action-grouping FSM builder that collapses identical SSA target updates into 1-bit OR strobes."""

    def __init__(self, m: MLIRModule, width: int = 4):
        self.m = m
        self.width = width
        self.state_q, self.state_nxt = m.reg("state", width, 0)
        self.state_ids = {"S_IDLE": 0}
        self.reg_cases = {}
        self.out_cases = {}
        self._cur_cond_stack = []
        self._cur_state_name = None

    def sid(self, name: str) -> int:
        if name not in self.state_ids:
            idx = len(self.state_ids)
            assert idx < (1 << self.width), (
                f"Exceeded {1 << self.width} states at {name}"
            )
            self.state_ids[name] = idx
        return self.state_ids[name]

    def sc(self, name: str) -> Wire:
        return self.m.c(self.sid(name), self.width)

    def def_reg_target(self, nxt_name: str, default_wire: Wire):
        self.reg_cases[nxt_name] = (default_wire, [])

    def def_out(self, name: str, default_wire: Wire):
        self.out_cases[name] = (default_wire, [])

    def cond(self) -> Wire:
        assert self._cur_cond_stack, "Outside state context"
        return self._cur_cond_stack[-1]

    class _Ctx:
        def __init__(self, fsm, c: Wire):
            self.fsm = fsm
            self.c = c

        def __enter__(self):
            self.fsm._cur_cond_stack.append(self.c)

        def __exit__(self, *args):
            self.fsm._cur_cond_stack.pop()

    def state(self, name: str):
        self._cur_state_name = name
        c = self.m.eq(self.state_q, self.sc(name))
        return self._Ctx(self, c)

    def when(self, sub_c: Wire):
        c = self.m.and_(self.cond(), sub_c)
        return self._Ctx(self, c)

    def set_r(self, nxt_name: str, val: Wire):
        default_w, lst = self.reg_cases[nxt_name]
        assert val.width == default_w.width, (
            f"Reg {nxt_name} width mismatch: {val} vs {default_w}"
        )
        lst.append((self._cur_state_name, len(self._cur_cond_stack), self.cond(), val))

    def set_o(self, out_name: str, val: Wire):
        default_w, lst = self.out_cases[out_name]
        assert val.width == default_w.width, (
            f"Out {out_name} width mismatch: {val} vs {default_w}"
        )
        lst.append((self._cur_state_name, len(self._cur_cond_stack), self.cond(), val))

    def goto(self, target_name: str):
        self.set_r(self.state_nxt, self.sc(target_name))

    def _group_disjoint(self, target_label: str, def_w: Wire, cases) -> Wire:
        by_st = {}
        for st_nm, depth, c, v in cases:
            by_st.setdefault(st_nm, []).append((depth, c, v))
        for st_nm, entries in by_st.items():
            if len(entries) > 1 and any(d == 1 for d, _, _ in entries):
                raise RuntimeError(
                    f"Overlapping assignments to {target_label} in state {st_nm}"
                )
        all_conds = []
        buckets = {}
        order = []
        zero_name = self.m.c(0, def_w.width).name
        for _, _, c, v in cases:
            if v.name == def_w.name:
                continue
            all_conds.append(c)
            if v.name == zero_name:
                continue
            if v.name not in buckets:
                buckets[v.name] = (v, [])
                order.append(v.name)
            buckets[v.name][1].append(c)
        if not all_conds:
            return def_w
        terms = []
        for nm in order:
            val_w, clist = buckets[nm]
            c_or = self.m.any_of(clist)
            mask = self.m.replicate(c_or, def_w.width)
            terms.append(self.m.and_(mask, val_w))
        or_val = self.m.or_tree(terms, def_w.width)
        if def_w.name == zero_name:
            return or_val
        any_en = self.m.any_of(all_conds)
        return self.m.mux(any_en, or_val, def_w)


# ---------------------------------------------------------------------------
# Cycle-Exact Behavioral Emulator of the 10-State v6.2 CIRCT Core
# ---------------------------------------------------------------------------
def emulate_circt_core(
    data_rom_init: list[int],
    ucode_rom: list[int],
    ram_zp_base: int,
    ram_seed_base: int,
    entry_pc: int,
    ucode_ebrs: int,
    algo_sel: int,
    seed_bytes: bytes,
    harden_mask: int = 0,
) -> tuple[bytes, int]:
    mem = list(data_rom_init)
    mem_words = len(mem)

    lfsr_q = 0x9E3779B9

    def step_lfsr(sb=None):
        nonlocal lfsr_q
        nxt = (lfsr_q >> 1) ^ (0x80200003 if (lfsr_q & 1) else 0)
        if sb is not None:
            nxt ^= sb & 0xFF
        lfsr_q = nxt & 0xFFFFFFFF

    for _ in range(5):
        step_lfsr()
    for idx, sb in enumerate(seed_bytes):
        w_addr = ram_seed_base + (idx >> 2)
        sh = (idx & 3) * 8
        mem[w_addr] = (mem[w_addr] & ~(0xFF << sh)) | ((sb & 0xFF) << sh)
        step_lfsr(sb)
    for _ in range(5):
        step_lfsr()

    h_ct = bool(harden_mask & 0x01)
    h_blind = bool(harden_mask & 0x04)
    h_bool = bool(harden_mask & 0x08)
    h_arith = bool(harden_mask & 0x10)
    h_fault = bool(harden_mask & 0x40)

    pc = entry_pc & 0x7FF
    ret0 = ret1 = ret2 = 0
    call_depth = 0

    op_a = 0
    acc = 0
    mul_b = 0
    idx0 = idx1 = 0
    cnt = 0
    carry_q = 0

    out = bytearray()
    steps = 0
    cycles = 1

    while True:
        steps += 1
        if steps > 90_000_000:
            raise RuntimeError(f"Emulator timeout at pc={pc}, out_len={len(out)}")
        if (pc >> 8) >= ucode_ebrs:
            raise RuntimeError(f"OOB PC page fault: pc={pc}")

        ir = ucode_rom[pc] & 0xFFFF
        op = (ir >> 12) & 0xF
        sub = (ir >> 9) & 0x7
        b11 = (ir >> 11) & 1
        b8 = (ir >> 8) & 1
        am = (ir >> 7) & 3
        off7 = ir & 0x7F
        imm8 = ir & 0xFF
        imm10 = ir & 0x3FF
        imm11 = ir & 0x7FF

        acc_lo = acc & 0xFFFFFFFF
        acc_hi = (acc >> 32) & 0xFFFFFFFFFF
        opa_lo = op_a & 0xFFFFFFFF
        opa_hi = (op_a >> 32) & 0xFFFFFFFF

        cycles += 3  # S_FETCH + S_LATCH + S_DEC
        step_lfsr()
        step_lfsr()
        step_lfsr()

        if op > 13:
            raise RuntimeError(f"Illegal op {op} (ir=0x{ir:04x}) at pc={pc}")

        off7_s10 = (off7 - 128) & 0x3FF if (off7 & 0x40) else off7
        off7_s11 = (off7 - 128) & 0x7FF if (off7 & 0x40) else off7
        zp_base = ram_zp_base if (off7 & 0x40) else 0
        zp_off = off7 & 0x3F
        ls_base = zp_base if am == 0 else (idx1 if am == 2 else idx0)
        ls_off = zp_off if am == 0 else (idx1 if am == 3 else off7)

        is_half16 = op == 8 and sub == 2
        by_base = idx1 if is_half16 else idx0
        by_off = (idx0 >> 1) if is_half16 else ((off7 >> 2) if am == 1 else (idx1 >> 2))

        idx_base = 0 if sub == 3 else (idx1 if sub == 1 else idx0)
        idx_off = (ir & 0x1FF) if sub == 3 else (idx1 if sub == 2 else off7_s10)

        if op == 4:
            addr10 = imm10
        elif op == 13:
            addr10 = (idx_base + idx_off) & 0x3FF
        elif op == 8:
            addr10 = (by_base + by_off) & 0x3FF
        else:
            addr10 = (ls_base + ls_off) & 0x3FF

        boff2 = (idx0 & 1) if is_half16 else ((off7 & 3) if am == 1 else (idx1 & 3))

        reg_src = ir & 3
        reg_rhs = mul_b if reg_src == 1 else (opa_lo if reg_src == 2 else idx0)
        use_reg = (op == 10) or (op == 11 and b8 == 1)
        imm_rhs = imm11 if op == 5 else imm8
        rhs32 = reg_rhs if use_reg else imm_rhs

        is_ret = op == 13 and sub == 5 and (ir & 7) == 4
        pc_inc = (pc + 1) & 0x7FF
        old_pc = pc
        if op not in (0, 1, 2, 3) and not is_ret:
            pc = pc_inc

        if op == 0:
            pc = imm11
        elif op == 1:
            call_depth += 1
            if call_depth > 3:
                raise RuntimeError(
                    f"3-level hardware stack overflow at pc={old_pc} -> {imm11}"
                )
            ret2, ret1, ret0 = ret1, ret0, pc_inc
            pc = imm11
        elif op == 2:
            if cnt != 0:
                cnt = (cnt - 1) & 0x3FF
                pc = imm11
            else:
                pc = pc_inc
        elif op == 3:
            c_idx = (ir >> 7) & 0xF
            cmap = [
                acc_lo == 0,
                bool(carry_q),
                bool((acc_lo >> 31) & 1),
                idx0 == 0,
                h_ct,
                h_blind,
                h_bool,
                h_arith,
                h_fault,
                algo_sel == 0,
                algo_sel == 1,
                algo_sel == 2,
                algo_sel == 3,
                algo_sel == 4,
                algo_sel == 5,
                algo_sel == 6,
            ]
            take = cmap[c_idx] ^ bool(b11)
            pc = ((old_pc + off7_s11) & 0x7FF) if take else pc_inc

        elif op == 4:
            if b11 == 0:
                idx0 = addr10
            else:
                idx1 = addr10

        elif op == 5:
            acc = (acc_hi << 32) | rhs32

        elif op == 6:
            cycles += 1
            step_lfsr()
            assert addr10 < mem_words, f"LD32 OOB 0x{addr10:x} at pc={old_pc}"
            rd = mem[addr10]
            if sub == 0:
                acc = (acc_hi << 32) | rd
            elif sub == 1:
                mul_b = rd
            elif sub == 3:
                acc = (acc + rd) & ((1 << 72) - 1)
            elif sub in (4, 5, 6, 7):
                is_sub = sub in (5, 7)
                use_cin = sub in (6, 7)
                cin = (
                    ((1 - carry_q) if is_sub else carry_q)
                    if use_cin
                    else (1 if is_sub else 0)
                )
                rhs_e = (rd ^ 0xFFFFFFFF) if is_sub else rd
                s = acc_lo + rhs_e + cin
                cout = (s >> 32) & 1
                carry_q = (1 - cout) if is_sub else cout
                acc = (acc_hi << 32) | (s & 0xFFFFFFFF)

        elif op == 7:
            assert ram_zp_base <= addr10 < mem_words, (
                f"ST32 to ROM/OOB 0x{addr10:x} at pc={old_pc}"
            )
            mem[addr10] = acc_lo
            if sub == 1:
                acc = acc >> 32

        elif op == 8:
            assert addr10 < mem_words, f"BYTE OOB 0x{addr10:x} at pc={old_pc}"
            if sub == 1:
                assert addr10 >= ram_zp_base, (
                    f"ST_BYTE to ROM 0x{addr10:x} at pc={old_pc}"
                )
                sh = boff2 * 8
                mem[addr10] = (mem[addr10] & ~(0xFF << sh)) | ((acc_lo & 0xFF) << sh)
            else:
                cycles += 1
                step_lfsr()
                rd = mem[addr10]
                v = (
                    ((rd >> (16 * (boff2 & 1))) & 0xFFFF)
                    if sub == 2
                    else ((rd >> (8 * boff2)) & 0xFF)
                )
                acc = (acc_hi << 32) | v

        elif op in (9, 10):
            is_z_lhs = sub in (0, 3, 4)
            is_sub_o = sub in (2, 3, 6)
            use_cin = sub == 7
            sbc_mode = use_cin and (op == 10) and bool(b8)
            sub_eff = is_sub_o or sbc_mode
            cin_eff = (
                ((1 - carry_q) if sbc_mode else carry_q)
                if use_cin
                else (1 if sub_eff else 0)
            )
            lhs_e = 0 if is_z_lhs else acc_lo
            rhs_e = (rhs32 ^ 0xFFFFFFFF) if sub_eff else rhs32
            s = lhs_e + rhs_e + cin_eff
            cout = (s >> 32) & 1
            we = (
                (sub in (0, 1, 2, 3, 7))
                or ((sub in (4, 5)) and bool(carry_q))
                or ((sub == 6) and bool(cout))
            )
            if we:
                acc = (acc_hi << 32) | (s & 0xFFFFFFFF)
            if sub in (1, 7):
                carry_q = (1 - cout) if sbc_mode else cout
            elif sub in (2, 3):
                carry_q = 1 - cout

        elif op == 11:
            if sub == 0:
                acc = (acc_hi << 32) | (acc_lo ^ rhs32)
            elif sub == 1:
                acc = (acc_hi << 32) | (acc_lo & rhs32)
            else:
                acc = (acc_hi << 32) | (acc_lo | rhs32)

        elif op == 12:
            if sub == 0:
                cycles += 32
                for _ in range(32):
                    step_lfsr()
                acc = (acc_lo * mul_b) & ((1 << 72) - 1)
                op_a = (acc_lo << 32) & 0xFFFFFFFFFFFFFFFF
                mul_b = 0
            elif sub == 1:
                cycles += 32
                for _ in range(32):
                    step_lfsr()
                acc = (acc + (op_a * mul_b)) & ((1 << 72) - 1)
                op_a = (op_a << 32) & 0xFFFFFFFFFFFFFFFF
                mul_b = 0
            elif sub in (2, 3, 4, 5):
                amt = (acc_lo & 63) if b8 else (ir & 63)
                wb32 = sub in (4, 5)
                is_rl = sub in (2, 4)
                if wb32:
                    op_a = acc_lo & 0xFFFFFFFF
                rcyc = 64 if h_ct else (amt + 1)
                cycles += rcyc
                for _ in range(rcyc):
                    step_lfsr()
                if amt > 0:
                    if is_rl:
                        op_a = (
                            (op_a << amt) | (op_a >> (64 - amt))
                        ) & 0xFFFFFFFFFFFFFFFF
                    else:
                        op_a = (op_a << amt) & 0xFFFFFFFFFFFFFFFF
                if wb32:
                    acc = (acc_hi << 32) | (op_a & 0xFFFFFFFF)

        elif op == 13:
            if sub in (0, 1, 2, 3):
                from_acc = (sub == 2) and bool((ir >> 2) & 1)
                tgt2 = 2 if sub == 3 else ((ir & 3) if sub == 2 else am)
                val10 = (acc_lo & 0x3FF) if from_acc else addr10
                if tgt2 == 0:
                    idx0 = val10
                elif tgt2 == 1:
                    idx1 = val10
                elif tgt2 == 2:
                    cnt = val10
            elif sub == 4:
                sel = ir & 7
                if sel == 0:
                    op_a = ((acc_lo & 0xFFFFFFFF) << 32) | opa_hi
                elif sel == 1:
                    op_a = acc_lo & 0xFFFFFFFF
                elif sel == 3:
                    mul_b = acc_lo
                elif sel == 4:
                    acc = acc >> 32
                elif sel == 5:
                    acc = 0
                elif sel == 7:
                    cm = (ir >> 3) & 3
                    if cm == 0:
                        carry_q = acc_lo & 1
                    elif cm == 1:
                        carry_q = 1 - carry_q
                    elif cm == 2:
                        carry_q = (acc_lo >> 31) & 1
                    else:
                        carry_q = (ir >> 5) & 1
            elif sub == 5:
                sel = ir & 7
                if sel == 0:
                    return bytes(out), cycles + 1
                elif sel == 1:
                    raise RuntimeError(f"Hardware FAULT triggered at pc={old_pc}")
                elif sel == 2:
                    out.append(acc_lo & 0xFF)
                elif sel == 3:
                    val = lfsr_q if (h_bool or h_arith) else 0
                    acc = (acc_hi << 32) | val
                elif sel == 4:
                    if call_depth <= 0:
                        raise RuntimeError(f"Hardware stack underflow at pc={old_pc}")
                    call_depth -= 1
                    pc = ret0
                    ret0, ret1 = ret1, ret2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mem-words", type=int, default=1024)
    ap.add_argument("--ucode-words", type=int, default=0)
    ap.add_argument("--harden-mask", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--out-data-rom", default="rtl/circt_data_rom.hex")
    ap.add_argument("--out-ucode-rom", default="rtl/circt_ucode_rom.hex")
    ap.add_argument("--out-mlir", default="rtl/pqc_ecc_core.mlir")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    from circt_core_builder import build_pqc_ecc_circt_module
    from circt_ucode_progs import build_rom_and_ucode

    ucode_words = (
        args.ucode_words
        if args.ucode_words > 0
        else (1536 if (args.harden_mask & 0x5C) == 0 else 1792)
    )
    assert ucode_words % 256 == 0
    ucode_ebrs = ucode_words // 256

    (
        data_mem,
        ucode_parcels,
        rom_len,
        ram_zp_base,
        ram_seed_base,
        entry_pc,
        ucode_halfwords,
        _,
        _L,
        _,
    ) = build_rom_and_ucode(args.mem_words, ucode_words, args.harden_mask)

    Path(args.out_data_rom).write_text("".join(f"{w:08x}\n" for w in data_mem))
    Path(args.out_ucode_rom).write_text("".join(f"{p:04x}\n" for p in ucode_parcels))
    print(
        f"Wrote {len(data_mem)}x32 data image ({len(data_mem) // 128} EBRs: {rom_len}w ROM + {len(data_mem) - ram_zp_base}w RAM, "
        f"{ram_zp_base - rom_len}w spare) and {len(ucode_parcels)}x16 ucode image ({ucode_ebrs} EBRs: "
        f"{ucode_halfwords}/{len(ucode_parcels)} parcels, {len(ucode_parcels) - ucode_halfwords} spare) "
        f"-> TOTAL = {len(data_mem) // 128 + ucode_ebrs} / 30 EBRs"
    )

    mlir_text = build_pqc_ecc_circt_module(
        ram_zp_base, ram_seed_base, entry_pc, ucode_ebrs
    )
    Path(args.out_mlir).write_text(mlir_text)
    print(
        f"Wrote CIRCT MLIR hardware core to {args.out_mlir} ({len(mlir_text.splitlines())} lines)"
    )

    if args.self_test:
        seed_hex = Path("rtl/golden/seed.hex").read_text().split()
        seed = bytes(int(x, 16) for x in seed_hex)
        gfiles = [
            "rtl/golden/algo0_mldsa44.hex",
            "rtl/golden/algo1_mldsa65.hex",
            "rtl/golden/algo2_mldsa87.hex",
            "rtl/golden/algo3_ed25519.hex",
            "rtl/golden/algo4_p256.hex",
            "rtl/golden/algo5_p384.hex",
            "rtl/golden/algo6_p521.hex",
        ]
        for hm in (0x00, 0x7F):
            print(f"=== Python Cycle-Exact Self-Test HARDEN_MASK=0x{hm:02x} ===")
            for algo in range(7):
                exp = bytes(int(x, 16) for x in Path(gfiles[algo]).read_text().split())
                got, cyc = emulate_circt_core(
                    data_mem,
                    ucode_parcels,
                    ram_zp_base,
                    ram_seed_base,
                    entry_pc,
                    ucode_ebrs,
                    algo,
                    seed,
                    hm,
                )
                if got != exp:
                    for bi in range(min(len(got), len(exp))):
                        if got[bi] != exp[bi]:
                            raise AssertionError(
                                f"FAIL algo {algo} HM=0x{hm:02x} at byte {bi}: "
                                f"got 0x{got[bi]:02x} exp 0x{exp[bi]:02x}"
                            )
                    raise AssertionError(
                        f"LEN FAIL algo {algo}: got {len(got)} exp {len(exp)}"
                    )
                print(f"  PASS algo {algo}: {len(got):5d} B bit-exact ({cyc:,} cyc)")


if __name__ == "__main__":
    main()
