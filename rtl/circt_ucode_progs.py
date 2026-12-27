"""Factored 16-bit cryptographic state-table and EBR ROM builder for the CPU-free CIRCT core.

Packs all seven algorithms (ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, P-256, P-384, P-521) and
all seven HARDEN_MASK bits (0x00..0x7F) into:
  - 6 or 7 x 256x16-bit read-only state-table EBRs (`ucode_mem`, 1,536 or 1,792 parcels)
  - 8 x 512x8-bit data EBRs (`mem`, 1,024 x 32-bit words: 444w ROM + 580w RAM)
Total memory usage is 14 / 30 EBRs at HARDEN_MASK=0x00 and 15 / 30 EBRs at HARDEN_MASK=0x7F.
"""

from circt_core_builder import (
    OP_ALU_IMM,
    OP_ALU_REG,
    OP_BIT,
    OP_BR_REL,
    OP_BYTE,
    OP_CALL,
    OP_DJNZ,
    OP_JMP,
    OP_LD32,
    OP_MAC_ROT,
    OP_MISC,
    OP_MOV11,
    OP_SET_IDX,
    OP_ST32,
)

# 16 Condition Codes for OP_BR_REL (cmd16[10:7], cmd16[11] = invert)
C_Z = 0  # acc_lo == 0
C_CY = 1  # carry_q == 1
C_NEG = 2  # acc_lo[31] == 1
C_I0Z = 3  # idx0 == 0
C_H_CT = 4
C_H_BLIND = 5
C_H_BOOL = 6
C_H_ARITH = 7
C_H_FAULT = 8
C_ALGO0 = 9
C_ALGO1 = 10
C_ALGO2 = 11
C_ALGO3 = 12
C_ALGO4 = 13
C_ALGO5 = 14
C_ALGO6 = 15

# ECC Field Register Indices (0..15)
R_P = 0
R_GX = 1
R_GY = 2
R_GZ = 3
R_GT = 4
R_QX = 5
R_QY = 6
R_QZ = 7
R_QT = 8
R_BX = 9
R_BY = 10
R_BZ = 11
R_BT = 12
R_C = 13
R_T0 = 14
R_T1 = 15
R_T2 = R_GT
R_T3 = R_QT
R_T4 = R_BT
R_N = R_T1


def fop(op: int, d: int, a: int, b: int) -> int:
    return ((op & 3) << 12) | ((d & 15) << 8) | ((a & 15) << 4) | (b & 15)


def f_add(d: int, a: int, b: int) -> int:
    return fop(0, d, a, b)


def f_sub(d: int, a: int, b: int) -> int:
    return fop(1, d, a, b)


def f_mul(d: int, a: int, b: int) -> int:
    return fop(2, d, a, b)


def f_inv(d: int) -> int:
    return fop(3, d, d, 0)


F_END = 0xFFFF


class UAsm16:
    """Assembler for dense 16-bit CIRCT state-table parcels."""

    def __init__(self, ram_zp_base: int):
        self.ram_zp_base = ram_zp_base
        self.parcels = []
        self.labels = {}

    def label(self, name: str):
        assert name not in self.labels, f"Duplicate label: {name}"
        self.labels[name] = len(self.parcels)

    def emit16(self, val16: int):
        assert 0 <= val16 <= 0xFFFF
        self.parcels.append(val16)

    def emit_tgt(self, op4: int, tgt):
        self.parcels.append((op4, tgt))

    def _zp_off7(self, addr: int) -> int:
        if 0 <= addr < 64:
            return addr
        off = addr - self.ram_zp_base
        assert 0 <= off < 64, (
            f"Addr 0x{addr:x} outside ROM[0..63] / RAM_ZP[0..63] (zp=0x{self.ram_zp_base:x})"
        )
        return 0x40 | off

    # Flow control
    def jmp(self, tgt):
        self.emit_tgt(OP_JMP, tgt)

    def call(self, tgt):
        self.emit_tgt(OP_CALL, tgt)

    def djnz(self, tgt):
        self.emit_tgt(OP_DJNZ, tgt)

    def skip_if(self, cond: int, inv: bool = False):
        assert 0 <= cond <= 15
        self.emit16((OP_BR_REL << 12) | ((1 if inv else 0) << 11) | (cond << 7) | 2)

    def br(self, cond: int, tgt, inv: bool = False):
        assert 0 <= cond <= 15
        self.parcels.append(("BR", cond, inv, tgt))

    # Immediate & 10-bit Index setup
    def set_i0(self, imm10: int):
        assert 0 <= imm10 <= 0x3FF
        self.emit16((OP_SET_IDX << 12) | imm10)

    def set_i1(self, imm10: int):
        assert 0 <= imm10 <= 0x3FF
        self.emit16((OP_SET_IDX << 12) | (1 << 11) | imm10)

    def set_cnt(self, imm9: int):
        assert 0 <= imm9 <= 511
        self.emit16((OP_MISC << 12) | (3 << 9) | imm9)

    def mov_imm(self, imm11: int):
        assert 0 <= imm11 <= 0x7FF
        if imm11 <= 255:
            self.emit16((OP_ALU_IMM << 12) | (0 << 9) | imm11)
        else:
            self.emit16((OP_MOV11 << 12) | imm11)

    def add_i0(self, dst: int, delta: int):
        assert 0 <= dst <= 2 and -64 <= delta <= 63
        self.emit16((OP_MISC << 12) | (0 << 9) | (dst << 7) | (delta & 0x7F))

    def add_i1(self, dst: int, delta: int):
        assert 0 <= dst <= 2 and -64 <= delta <= 63
        self.emit16((OP_MISC << 12) | (1 << 9) | (dst << 7) | (delta & 0x7F))

    def add_i01(self, dst: int):
        assert 0 <= dst <= 2
        self.emit16((OP_MISC << 12) | (2 << 9) | dst)

    def acc_to_i0(self):
        self.emit16((OP_MISC << 12) | (2 << 9) | 4 | 0)

    def acc_to_i1(self):
        self.emit16((OP_MISC << 12) | (2 << 9) | 4 | 1)

    def acc_to_cnt(self):
        self.emit16((OP_MISC << 12) | (2 << 9) | 4 | 2)

    # 32-bit Memory Loads & Stores
    def _mem32(self, op4: int, sub: int, addr_or_off: int, am: int):
        if am == 0:
            off7 = self._zp_off7(addr_or_off)
        elif am in (1, 2):
            assert 0 <= addr_or_off <= 127
            off7 = addr_or_off
        else:
            assert addr_or_off == 0
            off7 = 0
        self.emit16((op4 << 12) | (sub << 9) | (am << 7) | off7)

    def ld_acc(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 0, a, am)

    def ld_mulb(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 1, a, am)

    def ld_add72(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 3, a, am)

    def ld_add32(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 4, a, am)

    def ld_sub32(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 5, a, am)

    def ld_adc32(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 6, a, am)

    def ld_sbc32(self, a: int = 0, am: int = 0):
        self._mem32(OP_LD32, 7, a, am)

    def st32(self, a: int = 0, am: int = 0):
        self._mem32(OP_ST32, 0, a, am)

    def st32_shr(self, a: int = 0, am: int = 0):
        self._mem32(OP_ST32, 1, a, am)

    # Byte & Halfword Memory Ops
    def ld_byte_i0(self, boff7: int = 0):
        assert 0 <= boff7 <= 127
        self.emit16((OP_BYTE << 12) | (0 << 9) | (1 << 7) | boff7)

    def st_byte_i0(self, boff7: int = 0):
        assert 0 <= boff7 <= 127
        self.emit16((OP_BYTE << 12) | (1 << 9) | (1 << 7) | boff7)

    def ld_byte_i01(self):
        self.emit16((OP_BYTE << 12) | (0 << 9) | (3 << 7))

    def st_byte_i01(self):
        self.emit16((OP_BYTE << 12) | (1 << 9) | (3 << 7))

    def ld_half16_i10(self):
        self.emit16((OP_BYTE << 12) | (2 << 9))

    # ALU Immediate (0..255)
    def _alu_i(self, sub: int, imm8: int):
        assert 0 <= imm8 <= 255, f"ALU imm8 out of range: {imm8}"
        self.emit16((OP_ALU_IMM << 12) | (sub << 9) | imm8)

    def add_imm(self, v: int):
        self._alu_i(1, v)

    def sub_imm(self, v: int):
        self._alu_i(2, v)

    def neg_imm(self, v: int):
        self._alu_i(3, v)

    def cmov_imm(self, v: int):
        self._alu_i(4, v)

    def cadd_imm(self, v: int):
        self._alu_i(5, v)

    def csub_imm(self, v: int):
        self._alu_i(6, v)

    def adc_imm(self, v: int):
        self._alu_i(7, v)

    # ALU Register (src: 1=mul_b, 2=opa_lo, 3=idx0)
    def _alu_r(self, sub: int, src: int, sbc: int = 0):
        self.emit16((OP_ALU_REG << 12) | (sub << 9) | (sbc << 8) | (src & 3))

    def mov_mulb(self):
        self._alu_r(0, 1)

    def mov_opa(self):
        self._alu_r(0, 2)

    def mov_i0(self):
        self._alu_r(0, 3)

    def add_mulb(self):
        self._alu_r(1, 1)

    def add_opa(self):
        self._alu_r(1, 2)

    def add_i0r(self):
        self._alu_r(1, 3)

    def sub_mulb(self):
        self._alu_r(2, 1)

    def sub_opa(self):
        self._alu_r(2, 2)

    def neg_mulb(self):
        self._alu_r(3, 1)

    def cmov_mulb(self):
        self._alu_r(4, 1)

    def cadd_mulb(self):
        self._alu_r(5, 1)

    def csub_mulb(self):
        self._alu_r(6, 1)

    def adc_mulb(self):
        self._alu_r(7, 1, 0)

    def sbc_mulb(self):
        self._alu_r(7, 1, 1)

    # Bitwise Logic
    def xor_imm(self, v: int):
        assert 0 <= v <= 255
        self.emit16((OP_BIT << 12) | (0 << 9) | v)

    def and_imm(self, v: int):
        assert 0 <= v <= 255
        self.emit16((OP_BIT << 12) | (1 << 9) | v)

    def or_imm(self, v: int):
        assert 0 <= v <= 255
        self.emit16((OP_BIT << 12) | (2 << 9) | v)

    def xor_mulb(self):
        self.emit16((OP_BIT << 12) | (0 << 9) | (1 << 8) | 1)

    def xor_opa(self):
        self.emit16((OP_BIT << 12) | (0 << 9) | (1 << 8) | 2)

    def and_mulb(self):
        self.emit16((OP_BIT << 12) | (1 << 9) | (1 << 8) | 1)

    def or_mulb(self):
        self.emit16((OP_BIT << 12) | (2 << 9) | (1 << 8) | 1)

    def or_opa(self):
        self.emit16((OP_BIT << 12) | (2 << 9) | (1 << 8) | 2)

    # MAC & Rotator/Shifter (single-parcel SHRU32 / SHLU32!)
    def mac_init(self):
        self.emit16((OP_MAC_ROT << 12) | (0 << 9))

    def mac_acc(self):
        self.emit16((OP_MAC_ROT << 12) | (1 << 9))

    def rotl64_imm(self, amt: int):
        self.emit16((OP_MAC_ROT << 12) | (2 << 9) | (amt & 63))

    def rotl64_acc(self):
        self.emit16((OP_MAC_ROT << 12) | (2 << 9) | (1 << 8))

    def shlu64_imm(self, amt: int):
        self.emit16((OP_MAC_ROT << 12) | (3 << 9) | (amt & 63))

    def shlu64_acc(self):
        self.emit16((OP_MAC_ROT << 12) | (3 << 9) | (1 << 8))

    def shr32_imm(self, r: int):
        assert 1 <= r <= 31
        self.emit16((OP_MAC_ROT << 12) | (4 << 9) | ((64 - r) & 63))

    def shl32_imm(self, r: int):
        assert 1 <= r <= 31
        self.emit16((OP_MAC_ROT << 12) | (5 << 9) | (r & 63))

    # Transfers & Carry Ops
    def push_opa(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | 0)

    def zext_opa(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | 1)

    def set_mulb(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | 3)

    def shr_acc32(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | 4)

    def zero_acc72(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | 5)

    def lsb_to_carry(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | (0 << 3) | 7)

    def inv_carry(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | (1 << 3) | 7)

    def msb_to_carry(self):
        self.emit16((OP_MISC << 12) | (4 << 9) | (2 << 3) | 7)

    def set_carry(self, c: int):
        self.emit16((OP_MISC << 12) | (4 << 9) | ((c & 1) << 5) | (3 << 3) | 7)

    # System & Return
    def done(self):
        self.emit16((OP_MISC << 12) | (5 << 9) | 0)

    def fault(self):
        self.emit16((OP_MISC << 12) | (5 << 9) | 1)

    def emit_acc(self):
        self.emit16((OP_MISC << 12) | (5 << 9) | 2)

    def read_lfsr(self):
        self.emit16((OP_MISC << 12) | (5 << 9) | 3)

    def ret(self):
        self.emit16((OP_MISC << 12) | (5 << 9) | 4)

    def _outline(self):
        """Call-depth-verified procedural outliner (analogous to LLVM machine-outliner)."""
        from collections import defaultdict

        RET16 = (OP_MISC << 12) | (5 << 9) | 4
        DONE16 = (OP_MISC << 12) | (5 << 9) | 0
        FAULT16 = (OP_MISC << 12) | (5 << 9) | 1

        def is_term(p):
            return p in (RET16, DONE16, FAULT16) or (
                isinstance(p, tuple) and p[0] == OP_JMP
            )

        def can_outline_op(p):
            if p in (RET16, DONE16, FAULT16):
                return False
            if isinstance(p, tuple):
                return p[0] == OP_CALL  # straight-line ops + OP_CALL allowed!
            op = (p >> 12) & 0xF
            return op not in (OP_JMP, OP_CALL, OP_DJNZ, OP_BR_REL)

        thunk_id = 0
        while True:
            n = len(self.parcels)
            # 1. Exact per-parcel max caller depth (from ENTRY=0) and remaining call height
            # Propagate intra-procedural reachability first, then inter-procedural CALL edges
            depth = [-1] * n
            depth[self.labels["ENTRY"]] = 0
            changed = True
            while changed:
                changed = False
                for i, p in enumerate(self.parcels):
                    d = depth[i]
                    if d < 0:
                        continue
                    if p in (RET16, DONE16, FAULT16):
                        continue
                    if isinstance(p, tuple):
                        if p[0] == "BR":
                            t = self.labels[p[3]]
                            if d > depth[t]:
                                depth[t] = d
                                changed = True
                            if i + 1 < n and d > depth[i + 1]:
                                depth[i + 1] = d
                                changed = True
                        elif p[0] in (OP_JMP, OP_DJNZ):
                            t = self.labels[p[1]]
                            if d > depth[t]:
                                depth[t] = d
                                changed = True
                            if p[0] == OP_DJNZ and i + 1 < n and d > depth[i + 1]:
                                depth[i + 1] = d
                                changed = True
                        elif p[0] == OP_CALL:
                            t = self.labels[p[1]]
                            if d + 1 > depth[t]:
                                depth[t] = d + 1
                                changed = True
                            if i + 1 < n and d > depth[i + 1]:
                                depth[i + 1] = d
                                changed = True
                    else:
                        op = (p >> 12) & 0xF
                        if op == OP_BR_REL:  # skip_if (+2 or +1)
                            for nx in (i + 1, i + 2):
                                if nx < n and d > depth[nx]:
                                    depth[nx] = d
                                    changed = True
                        elif i + 1 < n and d > depth[i + 1]:
                            depth[i + 1] = d
                            changed = True

            # Remaining call height from each subroutine entry before RET
            height = [0] * n
            changed = True
            while changed:
                changed = False
                for i in range(n - 1, -1, -1):
                    p = self.parcels[i]
                    if p in (RET16, DONE16, FAULT16):
                        continue
                    h = height[i]
                    if isinstance(p, tuple):
                        if p[0] == "BR":
                            h = max(
                                h,
                                height[self.labels[p[3]]],
                                height[i + 1] if i + 1 < n else 0,
                            )
                        elif p[0] == OP_JMP:
                            h = max(h, height[self.labels[p[1]]])
                        elif p[0] == OP_DJNZ:
                            h = max(
                                h,
                                height[self.labels[p[1]]],
                                height[i + 1] if i + 1 < n else 0,
                            )
                        elif p[0] == OP_CALL:
                            h = max(
                                h,
                                1 + height[self.labels[p[1]]],
                                height[i + 1] if i + 1 < n else 0,
                            )
                    else:
                        op = (p >> 12) & 0xF
                        if op == OP_BR_REL:
                            h = max(
                                h,
                                height[i + 1] if i + 1 < n else 0,
                                height[i + 2] if i + 2 < n else 0,
                            )
                        elif i + 1 < n:
                            h = max(h, height[i + 1])
                    if h > height[i]:
                        height[i] = h
                        changed = True

            # Also prevent `skip_if` at i-1 from jumping into interior (or skipping whole thunk vs 1st insn!)
            # If i-1 is a `skip_if` (OP_BR_REL with rel=+2), then parcel i is the SINGLE skipped parcel,
            # so parcel i CANNOT be the start of a multi-parcel outlined thunk!
            after_skip = set()
            for i, p in enumerate(self.parcels):
                if not isinstance(p, tuple) and ((p >> 12) & 0xF) == OP_BR_REL:
                    after_skip.add(i + 1)

            lbl_positions = set(self.labels.values())
            best_gain = 0
            best_seq = None
            best_occs = None
            best_is_tail = False
            best_term = None

            for slen in range(16, 1, -1):
                # 1. Zero-stack-depth tail-merging: <seq> + <RET | JMP> -> JMP _TAIL
                tail_map = defaultdict(list)
                for i in range(n - slen):
                    if i in after_skip or depth[i] < 0:
                        continue
                    if any(
                        (i + off) in lbl_positions or (i + off) in after_skip
                        for off in range(1, slen + 1)
                    ):
                        continue
                    term = self.parcels[i + slen]
                    if not (
                        term == RET16 or (isinstance(term, tuple) and term[0] == OP_JMP)
                    ):
                        continue
                    seq = tuple(self.parcels[i : i + slen])
                    if not all(can_outline_op(x) for x in seq):
                        continue
                    seq_call_h = 0
                    for x in seq:
                        if isinstance(x, tuple) and x[0] == OP_CALL:
                            seq_call_h = max(seq_call_h, 1 + height[self.labels[x[1]]])
                    if depth[i] + seq_call_h > 3:
                        continue
                    key = (seq, term)
                    lst = tail_map[key]
                    if not lst or i >= lst[-1] + slen + 1:
                        lst.append(i)
                for (seq, term), occs in tail_map.items():
                    gain = len(occs) * slen - (slen + 1)
                    if gain > best_gain:
                        best_gain = gain
                        best_seq = seq
                        best_occs = occs
                        best_is_tail = True
                        best_term = term

                # 2. Call-depth-verified subroutine outlining: <seq> -> CALL _THUNK
                if slen < 2:
                    continue
                occ_map = defaultdict(list)
                for i in range(n - slen + 1):
                    if i in after_skip or depth[i] < 0:
                        continue
                    if any(
                        (i + off) in lbl_positions or (i + off) in after_skip
                        for off in range(1, slen)
                    ):
                        continue
                    seq = tuple(self.parcels[i : i + slen])
                    if not all(can_outline_op(x) for x in seq):
                        continue
                    seq_call_h = 0
                    for x in seq:
                        if isinstance(x, tuple) and x[0] == OP_CALL:
                            seq_call_h = max(seq_call_h, 1 + height[self.labels[x[1]]])
                    if depth[i] + 1 + seq_call_h > 3:
                        continue
                    lst = occ_map[seq]
                    if not lst or i >= lst[-1] + slen:
                        lst.append(i)
                for seq, occs in occ_map.items():
                    gain = len(occs) * (slen - 1) - (slen + 1)
                    if gain > best_gain:
                        best_gain = gain
                        best_seq = seq
                        best_occs = occs
                        best_is_tail = False
                        best_term = RET16

            if best_gain <= 0:
                break

            thunk_id += 1
            tname = f"_TAIL_{thunk_id}" if best_is_tail else f"_THUNK_{thunk_id}"
            rep_len = len(best_seq) + (1 if best_is_tail else 0)
            rep_op = OP_JMP if best_is_tail else OP_CALL
            occ_set = set(best_occs)
            inv_lbl = defaultdict(list)
            for nm, pos in self.labels.items():
                inv_lbl[pos].append(nm)
            new_p = []
            new_lbl = {}
            i = 0
            while i < n:
                for nm in inv_lbl.get(i, ()):
                    new_lbl[nm] = len(new_p)
                if i in occ_set:
                    new_p.append((rep_op, tname))
                    i += rep_len
                else:
                    new_p.append(self.parcels[i])
                    i += 1
            for nm in inv_lbl.get(n, ()):
                new_lbl[nm] = len(new_p)
            new_lbl[tname] = len(new_p)
            new_p.extend(best_seq)
            new_p.append(best_term)
            self.parcels = new_p
            self.labels = new_lbl

    def assemble_parcels(
        self, ucode_cap: int = 1792
    ) -> tuple[list[int], int, dict[str, int]]:
        self._outline()
        long_brs = set()
        while True:
            pos_map = {}
            cur = 0
            lbl_at_idx = {}
            for name, orig_idx in self.labels.items():
                lbl_at_idx.setdefault(orig_idx, []).append(name)
            for idx, p in enumerate(self.parcels):
                for nm in lbl_at_idx.get(idx, ()):
                    pos_map[nm] = cur
                cur += (
                    2
                    if (isinstance(p, tuple) and p[0] == "BR" and idx in long_brs)
                    else 1
                )
            for nm in lbl_at_idx.get(len(self.parcels), ()):
                pos_map[nm] = cur

            changed = False
            cur = 0
            for idx, p in enumerate(self.parcels):
                if isinstance(p, tuple) and p[0] == "BR" and idx not in long_brs:
                    _, _, _, tgt = p
                    tval = pos_map[tgt] if isinstance(tgt, str) else tgt
                    if not (-64 <= (tval - cur) <= 63):
                        long_brs.add(idx)
                        changed = True
                cur += (
                    2
                    if (isinstance(p, tuple) and p[0] == "BR" and idx in long_brs)
                    else 1
                )
            if not changed:
                break

        resolved = []
        cur = 0
        for idx, p in enumerate(self.parcels):
            if isinstance(p, tuple):
                if p[0] == "BR":
                    _, cond, inv, tgt = p
                    tval = pos_map[tgt] if isinstance(tgt, str) else tgt
                    if idx in long_brs:
                        not_inv = 0 if inv else 1
                        resolved.append(
                            (OP_BR_REL << 12) | (not_inv << 11) | (cond << 7) | 2
                        )
                        resolved.append((OP_JMP << 12) | tval)
                        cur += 2
                    else:
                        rel = (tval - cur) & 0x7F
                        resolved.append(
                            (OP_BR_REL << 12)
                            | ((1 if inv else 0) << 11)
                            | (cond << 7)
                            | rel
                        )
                        cur += 1
                else:
                    op4, tgt = p
                    tval = pos_map[tgt] if isinstance(tgt, str) else tgt
                    assert 0 <= tval < 2048
                    resolved.append((op4 << 12) | tval)
                    cur += 1
            else:
                resolved.append(p)
                cur += 1

        n_half = len(resolved)
        assert n_half <= ucode_cap, (
            f"Parcel count {n_half} exceeds ucode EBR capacity ({ucode_cap})"
        )
        padded = list(resolved) + [0xF000] * (ucode_cap - n_half)
        return padded, n_half, pos_map


# ---------------------------------------------------------------------------
# 1024-Word (8-EBR) Data Map: 444w ROM (0..443) + 580w RAM (444..1023)
# ---------------------------------------------------------------------------
RAM_TOTAL_WORDS = 580


def make_layout(mem_words: int = 1024) -> dict[str, int]:
    ram_base = mem_words - RAM_TOTAL_WORDS  # 444
    common_vars = [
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
    ]  # 16 (V_K1..V_K5 are private to SUB_KECCAK so sponge ops never clobber V_TMP1..7!)
    dsa_vars = [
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
    ]  # 17 -> 33 vars (0..32)
    ecc_vars = [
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
    ]  # 17 -> 33 vars (0..32)
    L = {}
    for i, nm in enumerate(common_vars):
        L[nm] = ram_base + i
    for i, nm in enumerate(dsa_vars):
        L[nm] = ram_base + 16 + i
    for i, nm in enumerate(ecc_vars):
        L[nm] = ram_base + 16 + i
    # Disjoint-lifetime aliases:
    L["V_DMR_ACC"] = L["V_NTT_M"]
    L["V_STEP_CNT"] = L["V_NTT_STEP"]
    L["V_ECC_NLO_OFF"] = L["V_FPROG_IDX"]
    L["V_SHA_WI"] = L["V_ECC_CURS"]

    L["RAM_ZP_BASE"] = ram_base  # 444
    L["RAM_SEED"] = ram_base + 33  # 8w (477..484, inside zero-page!)
    L["RAM_WORK_SP"] = ram_base + 41  # 52w (485..536: [0..49]=st, [50]=pos, [51]=rate)
    L["RAM_KC"] = ram_base + 93  # 10w (537..546)

    u_base = ram_base + 103  # 476w (547..1022)
    L["RAM_TR_SP"] = u_base  # 52w (547..598: [0..49]=st, [50]=pos, [51]=rate)
    L["RAM_EXPANDED"] = u_base + 52  # 32w (599..630)
    L["RAM_ROW_TAG"] = u_base + 84  # 8w  (631..638)
    L["RAM_POLY24"] = u_base + 92  # 192w (639..830)
    L["RAM_ACC24"] = u_base + 284  # 192w (831..1022)

    L["RAM_SHA_W"] = u_base  # 32w (547..578)
    L["RAM_SHA_S"] = u_base + 32  # 16w (579..594)
    L["RAM_SHA_T1"] = u_base + 48  # 2w
    L["RAM_SHA_T2"] = u_base + 50  # 2w
    L["RAM_SHA_FN"] = u_base + 52  # 2w
    L["RAM_SHA_TMP"] = u_base + 54  # 2w

    e_base = u_base + 48  # 595..1019 (425w)
    L["RAM_ECC_R"] = e_base  # 272w
    L["RAM_ECC_PROD"] = e_base + 272  # 34w
    L["RAM_ECC_DSCAL"] = e_base + 306  # 17w
    L["RAM_ECC_DS0"] = e_base + 323  # 17w
    L["RAM_ECC_DSHARE"] = e_base + 340  # 17w
    L["RAM_ECC_QACC"] = e_base + 357  # 68w
    L["RAM_ECC_QSAVE"] = L["RAM_WORK_SP"]  # 59w (485..543 < 595)
    assert L["RAM_KC"] + 10 <= u_base
    assert e_base + 425 <= mem_words
    assert u_base + 476 <= mem_words
    return L


def _pack_bytes_le(bs: list[int]) -> list[int]:
    pad = list(bs) + [0] * ((4 - (len(bs) & 3)) & 3)
    return [
        pad[i] | (pad[i + 1] << 8) | (pad[i + 2] << 16) | (pad[i + 3] << 24)
        for i in range(0, len(pad), 4)
    ]


def _keccak_tables() -> tuple[list[int], list[int]]:
    rc_words = []
    lfsr = 1
    for _ in range(24):
        rc64 = 0
        for j in range(7):
            if lfsr & 1:
                rc64 ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if (lfsr & 0x80) else 0)) & 0xFF
        rc_words.append(rc64 & 0xFFFFFFFF)
        rc_words.append((rc64 >> 32) & 0xFFFFFFFF)

    rhopi_hw = []
    x, y, rot = 1, 0, 0
    for t in range(24):
        rot = (rot + t + 1) & 63
        nx, ny = y, (2 * x + 3 * y) % 5
        word_idx = (nx + 5 * ny) * 2
        rhopi_hw.append(((rot & 0xFF) << 8) | (word_idx & 0xFF))
        x, y = nx, ny
    rhopi_words = [
        (rhopi_hw[2 * i] & 0xFFFF) | ((rhopi_hw[2 * i + 1] & 0xFFFF) << 16)
        for i in range(12)
    ]
    return rc_words, rhopi_words


def build_rom_and_ucode(
    mem_words: int = 1024, ucode_cap: int = 1792, harden_mask: int | None = None
):
    L = make_layout(mem_words)
    rom = []
    R = {}

    def alloc_words(name: str, words: list[int]) -> int:
        base = len(rom)
        R[name] = base
        rom.extend(w & 0xFFFFFFFF for w in words)
        return base

    # 1. Zero-Page ROM Constants (0..19)
    consts = {
        "C_MLDSA_Q": 8380417,
        "C_QNEGINV": 4236238847,
        "C_MONT_ONE": 4193792,
        "C_ZETA_ROOT": 2091667,
        "C_INTT_SCALE": 41978,
        "C_ED_P0INV": 0x286BCA1B,
        "C_FNV_INIT": 0x811C9DC5,
        "C_GOLDEN32": 0x9E3779B9,
        "C_MSB32": 0x80000000,
        "C_MASK31": 0x7FFFFFFF,
        "C_ALLONES": 0xFFFFFFFF,
        "C_MASK13": 0x00001FFF,
        "C_C4095": 4095,
        "C_C4096": 4096,
        "C_C256": 256,
        "C_ED_P0": 0xFFFFFFED,
        "C_P384_P4": 0xFFFFFFFE,
        "C_ED_DDEN": 121666,
        "C_ED_GYW": 0x66666666,
    }
    for k, val in consts.items():
        alloc_words(k, [val])
    assert len(rom) <= 64

    # 2. Keccak, SHA-512, Curve, and FPROG Tables (<= 444 ROM budget!)
    kc = L["RAM_KC"]
    rc_words, rhopi_words = _keccak_tables()
    alloc_words("ROM_KECCAK_RC", rc_words)
    alloc_words("ROM_KECCAK_RHOPI", rhopi_words)
    alloc_words(
        "ROM_THETA_NB",
        [((kc + ((x + 4) % 5) * 2) << 16) | (kc + ((x + 1) % 5) * 2) for x in range(5)],
    )
    alloc_words(
        "ROM_CHI_IDX10",
        [
            ((kc + ((i // 2 + 1) % 5) * 2 + (i & 1)) << 16)
            | (kc + ((i // 2 + 2) % 5) * 2 + (i & 1))
            for i in range(10)
        ],
    )

    sha512_iv = [
        0x6A09E667F3BCC908,
        0xBB67AE8584CAA73B,
        0x3C6EF372FE94F82B,
        0xA54FF53A5F1D36F1,
        0x510E527FADE682D1,
        0x9B05688C2B3E6C1F,
        0x1F83D9ABFB41BD6B,
        0x5BE0CD19137E2179,
    ]
    sha512_k = [
        0x428A2F98D728AE22,
        0x7137449123EF65CD,
        0xB5C0FBCFEC4D3B2F,
        0xE9B5DBA58189DBBC,
        0x3956C25BF348B538,
        0x59F111F1B605D019,
        0x923F82A4AF194F9B,
        0xAB1C5ED5DA6D8118,
        0xD807AA98A3030242,
        0x12835B0145706FBE,
        0x243185BE4EE4B28C,
        0x550C7DC3D5FFB4E2,
        0x72BE5D74F27B896F,
        0x80DEB1FE3B1696B1,
        0x9BDC06A725C71235,
        0xC19BF174CF692694,
        0xE49B69C19EF14AD2,
        0xEFBE4786384F25E3,
        0x0FC19DC68B8CD5B5,
        0x240CA1CC77AC9C65,
        0x2DE92C6F592B0275,
        0x4A7484AA6EA6E483,
        0x5CB0A9DCBD41FBD4,
        0x76F988DA831153B5,
        0x983E5152EE66DFAB,
        0xA831C66D2DB43210,
        0xB00327C898FB213F,
        0xBF597FC7BEEF0EE4,
        0xC6E00BF33DA88FC2,
        0xD5A79147930AA725,
        0x06CA6351E003826F,
        0x142929670A0E6E70,
        0x27B70A8546D22FFC,
        0x2E1B21385C26C926,
        0x4D2C6DFC5AC42AED,
        0x53380D139D95B3DF,
        0x650A73548BAF63DE,
        0x766A0ABB3C77B2A8,
        0x81C2C92E47EDAEE6,
        0x92722C851482353B,
        0xA2BFE8A14CF10364,
        0xA81A664BBC423001,
        0xC24B8B70D0F89791,
        0xC76C51A30654BE30,
        0xD192E819D6EF5218,
        0xD69906245565A910,
        0xF40E35855771202A,
        0x106AA07032BBD1B8,
        0x19A4C116B8D2D0C8,
        0x1E376C085141AB53,
        0x2748774CDF8EEB99,
        0x34B0BCB5E19B48A8,
        0x391C0CB3C5C95A63,
        0x4ED8AA4AE3418ACB,
        0x5B9CCA4F7763E373,
        0x682E6FF3D6B2B8A3,
        0x748F82EE5DEFB2FC,
        0x78A5636F43172F60,
        0x84C87814A1F0AB72,
        0x8CC702081A6439EC,
        0x90BEFFFA23631E28,
        0xA4506CEBDE82BDE9,
        0xBEF9A3F7B2C67915,
        0xC67178F2E372532B,
        0xCA273ECEEA26619C,
        0xD186B8C721C0C207,
        0xEADA7DD6CDE0EB1E,
        0xF57D4F7FEE6ED178,
        0x06F067AA72176FBA,
        0x0A637DC5A2C898A6,
        0x113F9804BEF90DAE,
        0x1B710B35131C471B,
        0x28DB77F523047D84,
        0x32CAAB7B40C72493,
        0x3C9EBE0A15C9BEBC,
        0x431D67C49C100D4C,
        0x4CC5D4BECB3E42B6,
        0x597F299CFC657E2A,
        0x5FCB6FAB3AD6FAEC,
        0x6C44198C4A475817,
    ]
    iv_hl, k_hl = [], []
    for v in sha512_iv:
        iv_hl.extend([(v >> 32) & 0xFFFFFFFF, v & 0xFFFFFFFF])
    for v in sha512_k:
        k_hl.extend([(v >> 32) & 0xFFFFFFFF, v & 0xFFFFFFFF])
    alloc_words("ROM_SIGMA_SPEC", [0x00870801, 0x00863D13, 0x0029120E, 0x0027221C])
    alloc_words(
        "ROM_ALL_META",
        [
            (0 << 24) | (0 << 16) | (32 << 8) | 8,
            (0 << 24) | (32 << 16) | (32 << 8) | 8,
            (16 << 24) | (96 << 16) | (48 << 8) | 12,
            (40 << 24) | (192 << 16) | (66 << 8) | 17,
        ],
    )
    alloc_words(
        "ROM_DSA_PARAMS",
        [
            (2 << 16) | (4 << 8) | 4,
            (4 << 16) | (5 << 8) | 6,
            (2 << 16) | (7 << 8) | 8,
        ],
    )
    alloc_words("ROM_SHA512_IV", iv_hl)
    alloc_words("ROM_SHA512_K", k_hl)

    w_n_lo = [
        0xBC,
        0xE6,
        0xFA,
        0xAD,
        0xA7,
        0x17,
        0x9E,
        0x84,
        0xF3,
        0xB9,
        0xCA,
        0xC2,
        0xFC,
        0x63,
        0x25,
        0x51,
        0xC7,
        0x63,
        0x4D,
        0x81,
        0xF4,
        0x37,
        0x2D,
        0xDF,
        0x58,
        0x1A,
        0x0D,
        0xB2,
        0x48,
        0xB0,
        0xA7,
        0x7A,
        0xEC,
        0xEC,
        0x19,
        0x6A,
        0xCC,
        0xC5,
        0x29,
        0x73,
        0xFA,
        0x51,
        0x86,
        0x87,
        0x83,
        0xBF,
        0x2F,
        0x96,
        0x6B,
        0x7F,
        0xCC,
        0x01,
        0x48,
        0xF7,
        0x09,
        0xA5,
        0xD0,
        0x3B,
        0xB5,
        0xC9,
        0xB8,
        0x89,
        0x9C,
        0x47,
        0xAE,
        0xBB,
        0x6F,
        0xB7,
        0x1E,
        0x91,
        0x38,
        0x64,
        0x09,
    ]
    all_g_be = [
        0x21,
        0x69,
        0x36,
        0xD3,
        0xCD,
        0x6E,
        0x53,
        0xFE,
        0xC0,
        0xA4,
        0xE2,
        0x31,
        0xFD,
        0xD6,
        0xDC,
        0x5C,
        0x69,
        0x2C,
        0xC7,
        0x60,
        0x95,
        0x25,
        0xA7,
        0xB2,
        0xC9,
        0x56,
        0x2D,
        0x60,
        0x8F,
        0x25,
        0xD5,
        0x1A,
        0x6B,
        0x17,
        0xD1,
        0xF2,
        0xE1,
        0x2C,
        0x42,
        0x47,
        0xF8,
        0xBC,
        0xE6,
        0xE5,
        0x63,
        0xA4,
        0x40,
        0xF2,
        0x77,
        0x03,
        0x7D,
        0x81,
        0x2D,
        0xEB,
        0x33,
        0xA0,
        0xF4,
        0xA1,
        0x39,
        0x45,
        0xD8,
        0x98,
        0xC2,
        0x96,
        0x4F,
        0xE3,
        0x42,
        0xE2,
        0xFE,
        0x1A,
        0x7F,
        0x9B,
        0x8E,
        0xE7,
        0xEB,
        0x4A,
        0x7C,
        0x0F,
        0x9E,
        0x16,
        0x2B,
        0xCE,
        0x33,
        0x57,
        0x6B,
        0x31,
        0x5E,
        0xCE,
        0xCB,
        0xB6,
        0x40,
        0x68,
        0x37,
        0xBF,
        0x51,
        0xF5,
        0xAA,
        0x87,
        0xCA,
        0x22,
        0xBE,
        0x8B,
        0x05,
        0x37,
        0x8E,
        0xB1,
        0xC7,
        0x1E,
        0xF3,
        0x20,
        0xAD,
        0x74,
        0x6E,
        0x1D,
        0x3B,
        0x62,
        0x8B,
        0xA7,
        0x9B,
        0x98,
        0x59,
        0xF7,
        0x41,
        0xE0,
        0x82,
        0x54,
        0x2A,
        0x38,
        0x55,
        0x02,
        0xF2,
        0x5D,
        0xBF,
        0x55,
        0x29,
        0x6C,
        0x3A,
        0x54,
        0x5E,
        0x38,
        0x72,
        0x76,
        0x0A,
        0xB7,
        0x36,
        0x17,
        0xDE,
        0x4A,
        0x96,
        0x26,
        0x2C,
        0x6F,
        0x5D,
        0x9E,
        0x98,
        0xBF,
        0x92,
        0x92,
        0xDC,
        0x29,
        0xF8,
        0xF4,
        0x1D,
        0xBD,
        0x28,
        0x9A,
        0x14,
        0x7C,
        0xE9,
        0xDA,
        0x31,
        0x13,
        0xB5,
        0xF0,
        0xB8,
        0xC0,
        0x0A,
        0x60,
        0xB1,
        0xCE,
        0x1D,
        0x7E,
        0x81,
        0x9D,
        0x7A,
        0x43,
        0x1D,
        0x7C,
        0x90,
        0xEA,
        0x0E,
        0x5F,
        0x00,
        0xC6,
        0x85,
        0x8E,
        0x06,
        0xB7,
        0x04,
        0x04,
        0xE9,
        0xCD,
        0x9E,
        0x3E,
        0xCB,
        0x66,
        0x23,
        0x95,
        0xB4,
        0x42,
        0x9C,
        0x64,
        0x81,
        0x39,
        0x05,
        0x3F,
        0xB5,
        0x21,
        0xF8,
        0x28,
        0xAF,
        0x60,
        0x6B,
        0x4D,
        0x3D,
        0xBA,
        0xA1,
        0x4B,
        0x5E,
        0x77,
        0xEF,
        0xE7,
        0x59,
        0x28,
        0xFE,
        0x1D,
        0xC1,
        0x27,
        0xA2,
        0xFF,
        0xA8,
        0xDE,
        0x33,
        0x48,
        0xB3,
        0xC1,
        0x85,
        0x6A,
        0x42,
        0x9B,
        0xF9,
        0x7E,
        0x7E,
        0x31,
        0xC2,
        0xE5,
        0xBD,
        0x66,
        0x01,
        0x18,
        0x39,
        0x29,
        0x6A,
        0x78,
        0x9A,
        0x3B,
        0xC0,
        0x04,
        0x5C,
        0x8A,
        0x5F,
        0xB4,
        0x2C,
        0x7D,
        0x1B,
        0xD9,
        0x98,
        0xF5,
        0x44,
        0x49,
        0x57,
        0x9B,
        0x44,
        0x68,
        0x17,
        0xAF,
        0xBD,
        0x17,
        0x27,
        0x3E,
        0x66,
        0x2C,
        0x97,
        0xEE,
        0x72,
        0x99,
        0x5E,
        0xF4,
        0x26,
        0x40,
        0xC5,
        0x50,
        0xB9,
        0x01,
        0x3F,
        0xAD,
        0x07,
        0x61,
        0x35,
        0x3C,
        0x70,
        0x86,
        0xA2,
        0x72,
        0xC2,
        0x40,
        0x88,
        0xBE,
        0x94,
        0x76,
        0x9F,
        0xD1,
        0x66,
        0x50,
    ]
    alloc_words("ROM_W_N_LO", _pack_bytes_le(w_n_lo))
    alloc_words("ROM_ALL_G_BE", _pack_bytes_le(all_g_be))

    progs = {
        "ED_INIT": [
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
        "W_INIT": [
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
        "ED_ADD": [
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
        "W_ADD": [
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
        "Q_BLIND": [
            f_mul(R_QX, R_QX, R_BZ),
            f_mul(R_QY, R_QY, R_BZ),
            f_mul(R_QZ, R_QZ, R_BZ),
            f_mul(R_QT, R_QT, R_BZ),
            F_END,
        ],
        "TO_AFF": [
            f_inv(R_QZ),
            f_mul(R_QX, R_QX, R_QZ),
            f_mul(R_QY, R_QY, R_QZ),
            F_END,
        ],
        "ED_CHK": [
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
        "W_CHK": [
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
        "FROM_MONT": [
            f_mul(R_QX, R_QX, R_T1),
            f_mul(R_QY, R_QY, R_T1),
            F_END,
        ],
    }
    fprog_hw = []
    fprog_offs = {}
    for nm, seq in progs.items():
        fprog_offs[nm] = len(fprog_hw)
        fprog_hw.extend(seq)
    if len(fprog_hw) & 1:
        fprog_hw.append(F_END)
    alloc_words(
        "ROM_FPROG_BASE",
        [
            (fprog_hw[i] & 0xFFFF) | ((fprog_hw[i + 1] & 0xFFFF) << 16)
            for i in range(0, len(fprog_hw), 2)
        ],
    )

    assert len(rom) <= L["RAM_ZP_BASE"], f"Data ROM {len(rom)}w > {L['RAM_ZP_BASE']}w"
    uc_parcels, uc_halfwords, uc_labels = _build_ucode(
        R, L, fprog_offs, ucode_cap, harden_mask
    )

    data_mem = [0] * mem_words
    for idx, w in enumerate(rom):
        data_mem[idx] = w

    return (
        data_mem,
        uc_parcels,
        len(rom),
        L["RAM_ZP_BASE"],
        L["RAM_SEED"],
        uc_labels["ENTRY"],
        uc_halfwords,
        R,
        L,
        uc_labels,
    )


def _build_ucode(
    R: dict[str, int],
    L: dict[str, int],
    FP: dict[str, int],
    ucode_cap: int = 1792,
    harden_mask: int | None = None,
):
    u = UAsm16(L["RAM_ZP_BASE"])

    def ecc_r(r):
        return L["RAM_ECC_R"] + 17 * r

    hm_any = harden_mask is None
    h_ct = hm_any or bool(harden_mask & 0x01)
    h_blind = hm_any or bool(harden_mask & 0x04)
    h_bool = hm_any or bool(harden_mask & 0x08)
    h_arith = hm_any or bool(harden_mask & 0x10)
    h_fault = hm_any or bool(harden_mask & 0x40)

    # =======================================================================
    # SHARED COMPACT LEAF & UTILITY SUBROUTINES (Call depth <= 3 everywhere!)
    # =======================================================================
    u.label("SUB_MEM_ZERO")
    u.mov_imm(0)
    u.label("SUB_MEM_FILL")
    u.st32(0, am=1)
    u.add_i0(0, 1)
    u.djnz("SUB_MEM_FILL")
    u.ret()

    u.label("SUB_MEM_ONES")
    u.ld_acc(R["C_ALLONES"])
    u.jmp("SUB_MEM_FILL")

    u.label("SUB_COPY_68")
    u.set_cnt(67)
    u.jmp("SUB_MEM_COPY")
    u.label("SUB_COPY_L")
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.label("SUB_MEM_COPY")
    u.ld_acc(0, am=2)
    u.st32(0, am=1)
    u.add_i1(1, 1)
    u.add_i0(0, 1)
    u.djnz("SUB_MEM_COPY")
    u.ret()

    u.label("SUB_CT_SELECT_L")
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.label("SUB_CT_SELECT")
    u.ld_mulb(0, am=2)
    u.ld_acc(0, am=1)
    u.cmov_mulb()
    u.st32(0, am=1)
    u.add_i1(1, 1)
    u.add_i0(0, 1)
    u.djnz("SUB_CT_SELECT")
    u.ret()

    u.label("SUB_BIG_IS_ZERO_L")
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.label("SUB_BIG_IS_ZERO")
    u.mov_imm(0)
    u.set_mulb()
    u.label("BIZ_LP")
    u.ld_acc(0, am=1)
    u.or_mulb()
    u.set_mulb()
    u.add_i0(0, 1)
    u.djnz("BIZ_LP")
    u.mov_mulb()
    u.ret()

    u.label("SUB_EMIT_32")
    u.set_i1(0)
    u.set_cnt(31)
    u.label("SUB_EMIT_BYTES")
    u.ld_byte_i01()
    u.emit_acc()
    u.add_i1(1, 1)
    u.djnz("SUB_EMIT_BYTES")
    u.ret()

    # SUB_SHR32_DYN: logical right shift op_a (zext32) by mul_b (0..31) -> acc_lo (leaf!)
    u.label("SUB_SHR32_DYN")
    u.mov_imm(64)
    u.sub_mulb()
    u.rotl64_acc()
    u.mov_opa()
    u.ret()

    # SUB_INC_SETA256: V_SETA_CNT++, compare against 256 -> Z=1 when V_SETA_CNT == 256 (leaf!)
    u.label("SUB_INC_SETA256")
    u.ld_acc(L["V_SETA_CNT"])
    u.add_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.ld_sub32(R["C_C256"])
    u.ret()

    # SUB_INC_SETA_IMM: limit in mul_b, V_SETA_CNT++ -> Z=1 when V_SETA_CNT == mul_b (leaf!)
    u.label("SUB_INC_SETA")
    u.set_mulb()
    u.ld_acc(L["V_SETA_CNT"])
    u.add_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.sub_mulb()
    u.ret()

    if h_bool or h_arith:
        u.label("SUB_LATCH_MASK")
        u.read_lfsr()
        u.ld_mulb(R["C_GOLDEN32"])
        u.xor_mulb()
        u.st32(L["V_BMASK"])
        u.ret()

    if h_bool:
        u.label("SUB_BMASK_WORD")
        u.st32(L["V_TMP6"])
        u.shl32_imm(3)
        u.set_mulb()
        u.ld_acc(L["V_TMP6"])
        u.shl32_imm(11)
        u.zext_opa()
        u.ld_acc(R["C_ALLONES"])
        u.xor_mulb()
        u.xor_opa()
        u.set_mulb()
        u.ld_acc(L["V_TMP6"])
        u.xor_mulb()
        u.ld_mulb(L["V_BMASK"])
        u.xor_mulb()
        u.set_mulb()
        u.shr32_imm(13)
        u.xor_mulb()
        u.set_mulb()
        u.shl32_imm(7)
        u.xor_mulb()
        u.ret()

        u.label("SUB_BMASK_BYTE")
        u.st32(L["V_TMP7"])
        u.shr32_imm(2)
        u.call("SUB_BMASK_WORD")
        u.zext_opa()
        u.ld_acc(L["V_TMP7"])
        u.and_imm(3)
        u.set_mulb()
        u.add_mulb()
        u.set_mulb()
        u.add_mulb()
        u.set_mulb()
        u.add_mulb()
        u.set_mulb()
        u.call("SUB_SHR32_DYN")
        u.and_imm(0xFF)
        u.ret()

        u.label("SUB_XOR_BMASK_SETA")
        if hm_any:
            u.skip_if(C_H_BOOL)
            u.ret()
        u.st32(L["V_TMP5"])
        u.ld_acc(L["V_SETA_CNT"])
        u.call("SUB_BMASK_BYTE")
        u.ld_mulb(L["V_TMP5"])
        u.xor_mulb()
        u.ret()

    # =======================================================================
    # KECCAK-f[1600] (50w state at V_TMP0, leaf! Uses private V_K1..V_K5!)
    # =======================================================================
    u.label("SUB_KECCAK")
    u.mov_imm(R["ROM_KECCAK_RC"])
    u.st32(L["V_K1"])

    u.label("KEC_RND")
    # 1. Theta column parity (flat 10-word loop)
    u.set_i1(L["RAM_KC"])
    u.ld_acc(L["V_TMP0"])
    u.acc_to_i0()
    u.set_cnt(9)
    u.label("KEC_TH1")
    u.ld_acc(0, am=1)
    u.ld_mulb(10, am=1)
    u.xor_mulb()
    u.ld_mulb(20, am=1)
    u.xor_mulb()
    u.ld_mulb(30, am=1)
    u.xor_mulb()
    u.ld_mulb(40, am=1)
    u.xor_mulb()
    u.st32(0, am=2)
    u.add_i0(0, 1)
    u.add_i1(1, 1)
    u.djnz("KEC_TH1")

    # 2. Theta D
    u.mov_imm(4)
    u.st32(L["V_K2"])
    u.label("KEC_TH2X")
    u.ld_acc(L["V_K2"])
    u.add_imm(R["ROM_THETA_NB"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.acc_to_i0()
    u.shr32_imm(16)
    u.acc_to_i1()
    u.ld_acc(0, am=1)
    u.push_opa()
    u.ld_acc(1, am=1)
    u.push_opa()
    u.rotl64_imm(1)
    u.mov_opa()
    u.ld_mulb(0, am=2)
    u.xor_mulb()
    u.st32(L["V_K3"])
    u.push_opa()
    u.mov_opa()
    u.ld_mulb(1, am=2)
    u.xor_mulb()
    u.st32(L["V_K4"])

    u.ld_acc(L["V_K2"])
    u.shl32_imm(1)
    u.ld_add32(L["V_TMP0"])
    u.acc_to_i0()
    u.set_cnt(4)
    u.label("KEC_TH2Y")
    u.ld_mulb(L["V_K3"])
    u.ld_acc(0, am=1)
    u.xor_mulb()
    u.st32(0, am=1)
    u.ld_mulb(L["V_K4"])
    u.ld_acc(1, am=1)
    u.xor_mulb()
    u.st32(1, am=1)
    u.add_i0(0, 10)
    u.djnz("KEC_TH2Y")
    u.ld_acc(L["V_K2"])
    u.sub_imm(1)
    u.st32(L["V_K2"])
    u.br(C_NEG, "KEC_TH2X", inv=True)

    # 3. Rho & Pi
    u.ld_acc(L["V_TMP0"])
    u.acc_to_i0()
    u.ld_acc(2, am=1)
    u.st32(L["V_K2"])
    u.ld_acc(3, am=1)
    u.st32(L["V_K3"])
    u.set_i0(0)
    u.set_cnt(23)
    u.label("KEC_RP")
    u.set_i1(R["ROM_KECCAK_RHOPI"])
    u.ld_half16_i10()
    u.st32(L["V_K4"])
    u.shr32_imm(8)
    u.st32(L["V_K5"])
    u.ld_acc(L["V_K4"])
    u.and_imm(0xFF)
    u.ld_add32(L["V_TMP0"])
    u.acc_to_i1()
    u.ld_acc(L["V_K2"])
    u.push_opa()
    u.ld_acc(L["V_K3"])
    u.push_opa()
    u.ld_acc(L["V_K5"])
    u.rotl64_acc()
    u.ld_acc(0, am=2)
    u.st32(L["V_K2"])
    u.mov_opa()
    u.st32(0, am=2)
    u.push_opa()
    u.ld_acc(1, am=2)
    u.st32(L["V_K3"])
    u.mov_opa()
    u.st32(1, am=2)
    u.add_i0(0, 1)
    u.djnz("KEC_RP")

    # 4. Chi
    u.ld_acc(L["V_TMP0"])
    u.st32(L["V_K2"])
    u.label("KEC_CHIR")
    u.set_i0(L["RAM_KC"])
    u.ld_acc(L["V_K2"])
    u.acc_to_i1()
    u.set_cnt(9)
    u.label("KEC_CHICP")
    u.ld_acc(0, am=2)
    u.st32(0, am=1)
    u.add_i1(1, 1)
    u.add_i0(0, 1)
    u.djnz("KEC_CHICP")

    u.mov_imm(9)
    u.st32(L["V_K4"])
    u.label("KEC_CHIC")
    u.ld_acc(L["V_K4"])
    u.add_imm(R["ROM_CHI_IDX10"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.acc_to_i1()
    u.shr32_imm(16)
    u.acc_to_i0()
    u.ld_mulb(0, am=1)
    u.ld_acc(R["C_ALLONES"])
    u.xor_mulb()
    u.ld_mulb(0, am=2)
    u.and_mulb()
    u.set_mulb()
    u.ld_acc(L["V_K4"])
    u.acc_to_i1()
    u.set_i0(L["RAM_KC"])
    u.ld_acc(0, am=3)
    u.xor_mulb()
    u.set_mulb()
    u.ld_acc(L["V_K2"])
    u.acc_to_i0()
    u.mov_mulb()
    u.st32(0, am=3)
    u.ld_acc(L["V_K4"])
    u.sub_imm(1)
    u.st32(L["V_K4"])
    u.br(C_NEG, "KEC_CHIC", inv=True)

    u.ld_acc(L["V_K2"])
    u.add_imm(10)
    u.st32(L["V_K2"])
    u.ld_sub32(L["V_TMP0"])
    u.sub_imm(50)
    u.br(C_Z, "KEC_CHIR", inv=True)

    # 5. Iota
    u.ld_acc(L["V_K1"])
    u.acc_to_i0()
    u.ld_acc(L["V_TMP0"])
    u.acc_to_i1()
    u.ld_mulb(0, am=1)
    u.ld_acc(0, am=2)
    u.xor_mulb()
    u.st32(0, am=2)
    u.ld_mulb(1, am=1)
    u.ld_acc(1, am=2)
    u.xor_mulb()
    u.st32(1, am=2)
    u.ld_acc(L["V_K1"])
    u.add_imm(2)
    u.st32(L["V_K1"])
    u.sub_imm(R["ROM_KECCAK_RC"] + 48)
    u.br(C_Z, "KEC_RND", inv=True)
    u.ret()

    # Unified Sponge Helpers ([0..49]=st, [50]=pos, [51]=rate)
    u.label("SUB_WORK_INIT")
    u.set_i0(L["RAM_WORK_SP"])
    u.label("SUB_SP_INIT")
    u.st32(51, am=1)
    u.mov_imm(0x80)
    u.st32(L["V_ST_NIB"])
    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.set_cnt(50)
    u.jmp("SUB_MEM_ZERO")

    u.label("SUB_TR_ABSORB")
    u.set_i0(L["RAM_TR_SP"])
    u.jmp("SUB_SP_ABSORB")
    u.label("SUB_WORK_ABSORB")
    u.set_i0(L["RAM_WORK_SP"])
    u.label("SUB_SP_ABSORB")
    u.and_imm(0xFF)
    u.set_mulb()
    u.ld_acc(50, am=1)
    u.acc_to_i1()
    u.ld_byte_i01()
    u.xor_mulb()
    u.st_byte_i01()
    u.ld_acc(50, am=1)
    u.add_imm(1)
    u.st32(50, am=1)
    u.ld_sub32(51, am=1)
    u.skip_if(C_Z)
    u.ret()
    u.mov_imm(0)
    u.st32(50, am=1)
    u.mov_i0()
    u.st32(L["V_TMP0"])
    u.jmp("SUB_KECCAK")

    u.label("SUB_WORK_INIT_SEED32")
    u.set_i0(L["RAM_SEED"])
    u.mov_imm(136)
    u.jmp("SUB_WIA_32")
    if h_arith:
        u.label("SUB_WORK_INIT_BMASK4")
        u.set_i0(L["V_BMASK"])
        u.mov_imm(136)
        u.set_mulb()
        u.mov_imm(4)
        u.jmp("SUB_WORK_INIT_ABS")
    u.label("SUB_WIA_32")
    u.set_mulb()
    u.mov_imm(32)
    u.label("SUB_WORK_INIT_ABS")
    u.st32(L["V_TMP5"])
    u.mov_i0()
    u.st32(L["V_TMP4"])
    u.mov_mulb()
    u.call("SUB_WORK_INIT")
    u.label("WAB_LP")
    u.ld_acc(L["V_TMP4"])
    u.acc_to_i0()
    u.ld_acc(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.ld_byte_i01()
    u.call("SUB_WORK_ABSORB")
    u.ld_acc(L["V_TMP5"])
    u.call("SUB_INC_SETA")
    u.br(C_Z, "WAB_LP", inv=True)
    u.ret()

    u.label("SUB_ABS2_FIN")
    u.st32(L["V_TMP4"])
    u.mov_mulb()
    u.st32(L["V_SETA_CNT"])
    u.ld_acc(L["V_TMP4"])
    u.call("SUB_WORK_ABSORB")
    u.ld_acc(L["V_SETA_CNT"])
    u.label("SUB_ABS1_FIN")
    u.call("SUB_WORK_ABSORB")
    u.label("SUB_WORK_FINALIZE")
    u.set_i0(L["RAM_WORK_SP"])
    u.label("SUB_SP_FINALIZE")
    u.mov_imm(0x80)
    u.st32(L["V_ST_NIB"])
    u.ld_acc(50, am=1)
    u.acc_to_i1()
    u.mov_imm(0)
    u.st32(50, am=1)
    u.ld_byte_i01()
    u.xor_imm(0x1F)
    u.st_byte_i01()
    u.ld_acc(51, am=1)
    u.sub_imm(1)
    u.acc_to_i1()
    u.ld_byte_i01()
    u.xor_imm(0x80)
    u.st_byte_i01()
    u.mov_i0()
    u.st32(L["V_TMP0"])
    u.jmp("SUB_KECCAK")

    u.label("SUB_WORK_SQUEEZE")
    u.set_i0(L["RAM_WORK_SP"])
    u.ld_acc(50, am=1)
    u.ld_sub32(51, am=1)
    u.br(C_Z, "WSQ_RD", inv=True)
    u.mov_imm(0)
    u.st32(50, am=1)
    u.mov_imm(L["RAM_WORK_SP"])
    u.st32(L["V_TMP0"])
    u.call("SUB_KECCAK")
    u.set_i0(L["RAM_WORK_SP"])
    u.label("WSQ_RD")
    u.ld_acc(50, am=1)
    u.acc_to_i1()
    u.add_imm(1)
    u.st32(50, am=1)
    u.ld_byte_i01()
    u.ret()

    u.label("SUB_SQUEEZE_U24")
    u.call("SUB_WORK_SQUEEZE")
    u.st32(L["V_TMP4"])
    u.call("SUB_WORK_SQUEEZE")
    u.shl32_imm(8)
    u.ld_mulb(L["V_TMP4"])
    u.or_mulb()
    u.st32(L["V_TMP4"])
    u.jmp("SUB_WORK_SQUEEZE")

    # =======================================================================
    # ML-DSA PRIMITIVES
    # =======================================================================
    u.label("SUB_GET_DST_CNT_P24")
    u.ld_acc(L["V_SETA_CNT"])
    u.label("SUB_GET_DST_P24")
    u.set_mulb()
    u.ld_acc(L["V_SETA_DST"])
    u.acc_to_i0()
    u.mov_mulb()
    u.label("SUB_GET_POLY24")
    u.set_mulb()
    u.add_mulb()
    u.add_mulb()
    u.acc_to_i1()
    u.ld_byte_i01()
    u.st32(L["V_TMP6"])
    u.add_i1(1, 1)
    u.ld_byte_i01()
    u.shl32_imm(8)
    u.ld_mulb(L["V_TMP6"])
    u.or_mulb()
    u.st32(L["V_TMP6"])
    u.add_i1(1, 1)
    u.ld_byte_i01()
    u.shl32_imm(16)
    u.ld_mulb(L["V_TMP6"])
    u.or_mulb()
    u.ret()

    u.label("SUB_SET_DST_CNT_P24")
    u.ld_mulb(L["V_SETA_CNT"])
    u.label("SUB_SET_DST_P24")
    u.st32(L["V_TMP6"])
    u.ld_acc(L["V_SETA_DST"])
    u.acc_to_i0()
    u.ld_acc(L["V_TMP6"])
    u.label("SUB_SET_POLY24")
    u.st32(L["V_TMP6"])
    u.mov_mulb()
    u.add_mulb()
    u.add_mulb()
    u.acc_to_i1()
    u.ld_acc(L["V_TMP6"])
    u.msb_to_carry()
    u.ld_mulb(R["C_MLDSA_Q"])
    u.cadd_mulb()
    u.csub_mulb()
    u.st32(L["V_TMP6"])
    u.st_byte_i01()
    u.shr32_imm(8)
    u.add_i1(1, 1)
    u.st_byte_i01()
    u.ld_acc(L["V_TMP6"])
    u.shr32_imm(16)
    u.add_i1(1, 1)
    u.st_byte_i01()
    u.ret()

    u.label("SUB_MONT_MUL_Q")
    u.mac_init()
    u.st32_shr(L["V_TMP6"])
    u.st32(L["V_TMP7"])
    u.ld_mulb(R["C_QNEGINV"])
    u.ld_acc(L["V_TMP6"])
    u.mac_init()
    u.set_mulb()
    u.ld_acc(R["C_MLDSA_Q"])
    u.mac_init()
    u.ld_add72(L["V_TMP6"])
    u.shr_acc32()
    u.ld_add32(L["V_TMP7"])
    u.ld_mulb(R["C_MLDSA_Q"])
    u.csub_mulb()
    u.ret()

    u.label("SUB_BP_RESET")
    u.mov_imm(0)
    u.st32(L["V_BP_BUF"])
    u.st32(L["V_BP_BITS"])
    u.st32(L["V_BP_HTR"])
    u.ret()

    u.label("SUB_BP_PUSH8")
    u.st32(L["V_TMP6"])
    u.mov_imm(8)
    u.jmp("SUB_BP_PUSH")
    u.label("SUB_BP_PUSH10")
    u.st32(L["V_TMP6"])
    u.mov_imm(10)
    u.label("SUB_BP_PUSH")
    u.st32(L["V_TMP7"])
    u.ld_acc(L["V_TMP6"])
    u.zext_opa()
    u.ld_acc(L["V_BP_BITS"])
    u.shlu64_acc()
    u.mov_opa()
    u.ld_mulb(L["V_BP_BUF"])
    u.or_mulb()
    u.st32(L["V_BP_BUF"])
    u.ld_acc(L["V_BP_BITS"])
    u.ld_add32(L["V_TMP7"])
    u.st32(L["V_BP_BITS"])
    u.label("BP_LP")
    u.ld_acc(L["V_BP_BITS"])
    u.sub_imm(8)
    u.skip_if(C_CY, inv=True)
    u.ret()
    u.st32(L["V_BP_BITS"])
    u.ld_acc(L["V_BP_BUF"])
    u.emit_acc()
    u.ld_acc(L["V_BP_HTR"])
    u.br(C_Z, "BP_SHF")
    u.ld_acc(L["V_BP_BUF"])
    u.call("SUB_TR_ABSORB")
    u.label("BP_SHF")
    u.ld_acc(L["V_BP_BUF"])
    u.shr32_imm(8)
    u.st32(L["V_BP_BUF"])
    u.jmp("BP_LP")

    # SUB_EMIT_T0_COEFF: t in V_TMP4, t1 in acc_lo -> pushes 13-bit (4096 - t0) via SUB_BP_PUSH
    u.label("SUB_EMIT_T0_COEFF")
    u.shl32_imm(13)
    u.set_mulb()
    u.ld_acc(L["V_TMP4"])
    u.sub_mulb()
    u.set_mulb()
    u.ld_acc(R["C_C4096"])
    u.sub_mulb()
    u.ld_mulb(R["C_MASK13"])
    u.and_mulb()
    u.st32(L["V_TMP6"])
    u.mov_imm(13)
    u.jmp("SUB_BP_PUSH")

    # SUB_NTT: unified forward / inverse NTT on V_SETA_DST
    u.label("SUB_NTT")
    u.ld_acc(L["V_NTT_INV"])
    u.shl32_imm(8)
    u.st32(L["V_NTT_M"])
    u.mov_imm(0)
    u.st32(L["V_NTT_STEP"])

    u.label("NTT_STEP")
    u.ld_acc(L["V_NTT_INV"])
    u.br(C_Z, "NTT_LF")
    u.mov_imm(1)
    u.zext_opa()
    u.ld_acc(L["V_NTT_STEP"])
    u.shlu64_acc()
    u.mov_opa()
    u.jmp("NTT_LEN_OK")
    u.label("NTT_LF")
    u.mov_imm(128)
    u.zext_opa()
    u.ld_mulb(L["V_NTT_STEP"])
    u.call("SUB_SHR32_DYN")
    u.label("NTT_LEN_OK")
    u.st32(L["V_NTT_LEN"])
    u.mov_imm(0)
    u.st32(L["V_NTT_START"])

    u.label("NTT_BLK")
    u.mov_imm(1)
    u.ld_sub32(L["V_NTT_INV"])
    u.ld_sub32(L["V_NTT_INV"])
    u.ld_add32(L["V_NTT_M"])
    u.st32(L["V_NTT_M"])
    u.st32(L["V_TMP2"])
    u.set_cnt(7)
    u.ld_acc(R["C_MONT_ONE"])
    u.st32(L["V_NTT_Z"])
    u.label("NTT_ZLP")
    u.ld_mulb(L["V_NTT_Z"])
    u.mov_mulb()
    u.call("SUB_MONT_MUL_Q")
    u.st32(L["V_NTT_Z"])
    u.ld_acc(L["V_TMP2"])
    u.lsb_to_carry()
    u.shr32_imm(1)
    u.st32(L["V_TMP2"])
    u.br(C_CY, "NTT_ZNX", inv=True)
    u.ld_mulb(L["V_NTT_Z"])
    u.ld_acc(R["C_ZETA_ROOT"])
    u.call("SUB_MONT_MUL_Q")
    u.st32(L["V_NTT_Z"])
    u.label("NTT_ZNX")
    u.djnz("NTT_ZLP")

    u.ld_acc(L["V_NTT_START"])
    u.st32(L["V_TMP2"])
    u.ld_acc(L["V_NTT_LEN"])
    u.sub_imm(1)
    u.acc_to_cnt()
    u.label("NTT_BF")
    u.ld_acc(L["V_TMP2"])
    u.call("SUB_GET_DST_P24")
    u.st32(L["V_TMP4"])
    u.ld_acc(L["V_TMP2"])
    u.ld_add32(L["V_NTT_LEN"])
    u.call("SUB_GET_POLY24")
    u.st32(L["V_TMP5"])

    u.ld_acc(L["V_NTT_INV"])
    u.br(C_Z, "NTT_BFI", inv=True)
    u.ld_mulb(L["V_NTT_Z"])
    u.ld_acc(L["V_TMP5"])
    u.call("SUB_MONT_MUL_Q")
    u.st32(L["V_TMP5"])
    u.ld_acc(L["V_TMP4"])
    u.ld_sub32(L["V_TMP5"])
    u.st32(L["V_TMP1"])
    u.ld_acc(L["V_TMP4"])
    u.ld_add32(L["V_TMP5"])
    u.jmp("NTT_BFW")

    u.label("NTT_BFI")
    u.ld_acc(L["V_TMP5"])
    u.ld_sub32(L["V_TMP4"])
    u.msb_to_carry()
    u.ld_mulb(R["C_MLDSA_Q"])
    u.cadd_mulb()
    u.ld_mulb(L["V_NTT_Z"])
    u.call("SUB_MONT_MUL_Q")
    u.st32(L["V_TMP1"])
    u.ld_acc(L["V_TMP4"])
    u.ld_add32(L["V_TMP5"])

    u.label("NTT_BFW")
    u.ld_mulb(L["V_TMP2"])
    u.call("SUB_SET_DST_P24")
    u.ld_acc(L["V_TMP2"])
    u.ld_add32(L["V_NTT_LEN"])
    u.set_mulb()
    u.ld_acc(L["V_TMP1"])
    u.call("SUB_SET_POLY24")

    u.ld_acc(L["V_TMP2"])
    u.add_imm(1)
    u.st32(L["V_TMP2"])
    u.djnz("NTT_BF")

    u.ld_acc(L["V_NTT_LEN"])
    u.shl32_imm(1)
    u.ld_add32(L["V_NTT_START"])
    u.st32(L["V_NTT_START"])
    u.ld_sub32(R["C_C256"])
    u.br(C_Z, "NTT_BLK", inv=True)
    u.ld_acc(L["V_NTT_STEP"])
    u.add_imm(1)
    u.st32(L["V_NTT_STEP"])
    u.sub_imm(8)
    u.br(C_Z, "NTT_STEP", inv=True)

    u.ld_acc(L["V_NTT_INV"])
    u.skip_if(C_Z, inv=True)
    u.ret()
    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("NTT_SCLP")
    u.call("SUB_GET_DST_CNT_P24")
    u.ld_mulb(R["C_INTT_SCALE"])
    u.call("SUB_MONT_MUL_Q")
    u.call("SUB_SET_DST_CNT_P24")
    u.call("SUB_INC_SETA256")
    u.br(C_Z, "NTT_SCLP", inv=True)
    u.ret()

    # SUB_SAMPLE_ETA: dom in acc_lo, dst in V_SETA_DST
    u.label("SUB_SAMPLE_ETA")
    u.st32(L["V_NTT_Z"])
    u.set_i0(L["RAM_EXPANDED"] + 8)
    u.mov_imm(136)
    u.set_mulb()
    u.mov_imm(64)
    u.call("SUB_WORK_INIT_ABS")

    if h_bool:
        if hm_any:
            u.br(C_H_BOOL, "SETA_DOM", inv=True)
        u.mov_imm(0)
        u.st32(L["V_SETA_CNT"])
        u.label("SETA_BM")
        u.ld_acc(L["V_SETA_CNT"])
        u.add_imm(32)
        u.call("SUB_BMASK_BYTE")
        u.set_mulb()
        u.set_i0(L["RAM_WORK_SP"])
        u.ld_acc(L["V_SETA_CNT"])
        u.acc_to_i1()
        u.ld_byte_i01()
        u.xor_mulb()
        u.st_byte_i01()
        u.mov_imm(64)
        u.call("SUB_INC_SETA")
        u.br(C_Z, "SETA_BM", inv=True)

    u.label("SETA_DOM")
    u.mov_imm(0)
    u.set_mulb()
    u.ld_acc(L["V_NTT_Z"])
    u.call("SUB_ABS2_FIN")

    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("SETA_CLP")
    u.label("SETA_TRY")
    u.ld_acc(L["V_ST_NIB"])
    u.and_imm(0x80)
    u.br(C_Z, "SETA_HI")
    u.call("SUB_WORK_SQUEEZE")
    u.st32(L["V_TMP4"])
    u.shr32_imm(4)
    u.st32(L["V_ST_NIB"])
    u.ld_acc(L["V_TMP4"])
    u.and_imm(0x0F)
    u.st32(L["V_TMP4"])
    u.jmp("SETA_NIB")
    u.label("SETA_HI")
    u.ld_acc(L["V_ST_NIB"])
    u.st32(L["V_TMP4"])
    u.mov_imm(0x80)
    u.st32(L["V_ST_NIB"])

    u.label("SETA_NIB")
    u.ld_acc(L["V_DSA_ETA"])
    u.sub_imm(2)
    u.br(C_Z, "SETA_E2")
    u.ld_acc(L["V_TMP4"])
    u.sub_imm(9)
    u.br(C_CY, "SETA_TRY", inv=True)
    u.mov_imm(4)
    u.ld_sub32(L["V_TMP4"])
    u.jmp("SETA_GOT")
    u.label("SETA_E2")
    u.ld_acc(L["V_TMP4"])
    u.sub_imm(15)
    u.br(C_CY, "SETA_TRY", inv=True)
    u.ld_acc(L["V_TMP4"])
    u.csub_imm(10)
    u.csub_imm(5)
    u.set_mulb()
    u.mov_imm(2)
    u.sub_mulb()

    u.label("SETA_GOT")
    u.st32(L["V_TMP5"])
    u.ld_acc(L["V_SETA_DST"])
    u.br(C_Z, "SETA_SK")
    u.call("SUB_GET_DST_CNT_P24")
    u.ld_add32(L["V_TMP5"])
    u.call("SUB_SET_DST_CNT_P24")
    u.jmp("SETA_NX")

    u.label("SETA_SK")
    u.ld_acc(L["V_DSA_ETA"])
    u.ld_sub32(L["V_TMP5"])
    u.st32(L["V_TMP6"])
    u.ld_acc(L["V_DSA_ETA"])
    u.shr32_imm(2)
    u.add_imm(3)
    u.call("SUB_BP_PUSH")

    u.label("SETA_NX")
    u.call("SUB_INC_SETA256")
    u.br(C_Z, "SETA_CLP", inv=True)
    u.ret()

    # =======================================================================
    # ENTRY & ML-DSA-44 / -65 / -87 TOP-LEVEL SCHEDULE
    # =======================================================================
    u.label("ENTRY")
    u.br(C_ALGO0, "DSA_MAIN")
    u.br(C_ALGO1, "DSA_MAIN")
    u.br(C_ALGO2, "DSA_MAIN")
    u.jmp("ECC_MAIN")

    u.label("DSA_MAIN")
    u.mov_imm(0)
    u.skip_if(C_ALGO1, inv=True)
    u.mov_imm(1)
    u.skip_if(C_ALGO2, inv=True)
    u.mov_imm(2)
    u.add_imm(R["ROM_DSA_PARAMS"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.st32(L["V_TMP4"])
    u.and_imm(0xFF)
    u.st32(L["V_DSA_ROWS"])
    u.ld_acc(L["V_TMP4"])
    u.shr32_imm(8)
    u.and_imm(0xFF)
    u.st32(L["V_DSA_COLS"])
    u.ld_acc(L["V_TMP4"])
    u.shr32_imm(16)
    u.st32(L["V_DSA_ETA"])

    if h_bool or h_arith:
        u.call("SUB_LATCH_MASK")
    u.call("SUB_WORK_INIT_SEED32")
    u.ld_mulb(L["V_DSA_COLS"])
    u.ld_acc(L["V_DSA_ROWS"])
    u.call("SUB_ABS2_FIN")

    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("DSA_EXP")
    u.call("SUB_WORK_SQUEEZE")
    if h_bool:
        u.st32(L["V_TMP4"])
        u.ld_acc(L["V_SETA_CNT"])
        u.sub_imm(32)
        u.ld_acc(L["V_TMP4"])
        u.br(C_CY, "DSA_EXS")
        u.call("SUB_XOR_BMASK_SETA")
        u.label("DSA_EXS")
    u.set_mulb()
    u.set_i0(L["RAM_EXPANDED"])
    u.ld_acc(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.mov_mulb()
    u.st_byte_i01()
    u.mov_imm(128)
    u.call("SUB_INC_SETA")
    u.br(C_Z, "DSA_EXP", inv=True)

    u.mov_imm(136)
    u.set_i0(L["RAM_TR_SP"])
    u.call("SUB_SP_INIT")
    u.mov_imm(0)
    u.st32(L["V_DSA_PASS"])

    u.label("DSA_PASS")
    u.call("SUB_BP_RESET")
    u.st32(L["V_DSA_R"])
    u.ld_acc(L["V_DSA_PASS"])
    u.br(C_Z, "DSA_ROW", inv=True)

    u.mov_imm(1)
    u.st32(L["V_BP_HTR"])
    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("DSA_RHOLP")
    u.set_i0(L["RAM_EXPANDED"])
    u.ld_acc(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.ld_byte_i01()
    u.call("SUB_BP_PUSH8")
    u.mov_imm(32)
    u.call("SUB_INC_SETA")
    u.br(C_Z, "DSA_RHOLP", inv=True)

    u.label("DSA_ROW")
    u.ld_acc(L["V_DSA_R"])
    u.ld_sub32(L["V_DSA_ROWS"])
    u.br(C_Z, "DSA_PDONE")
    u.set_i0(L["RAM_ACC24"])
    u.set_cnt(191)
    u.call("SUB_MEM_ZERO")
    u.mov_imm(0)
    u.st32(L["V_DSA_COL"])

    u.label("DSA_COL")
    u.ld_acc(L["V_DSA_COL"])
    u.ld_sub32(L["V_DSA_COLS"])
    u.br(C_Z, "DSA_INTT")
    u.mov_imm(L["RAM_POLY24"])
    u.st32(L["V_SETA_DST"])
    if h_arith:
        u.mov_imm(0)
        u.st32(L["V_DSA_SH"])
        if hm_any:
            u.br(C_H_ARITH, "DSA_NOAR", inv=True)

        u.label("DSA_SHLP")
        u.call("SUB_WORK_INIT_BMASK4")
        u.ld_acc(L["V_DSA_R"])
        u.shl32_imm(4)
        u.ld_mulb(L["V_DSA_COL"])
        u.or_mulb()
        u.call("SUB_WORK_ABSORB")
        u.mov_imm(0x5A)
        u.call("SUB_ABS1_FIN")

        u.mov_imm(0)
        u.st32(L["V_SETA_CNT"])
        u.label("DSA_AMSQ")
        u.call("SUB_SQUEEZE_U24")
        u.and_imm(0x3F)
        u.shl32_imm(16)
        u.ld_mulb(L["V_TMP4"])
        u.or_mulb()
        u.set_mulb()
        u.ld_acc(L["V_DSA_SH"])
        u.lsb_to_carry()
        u.mov_mulb()
        u.skip_if(C_CY)
        u.neg_mulb()
        u.call("SUB_SET_DST_CNT_P24")
        u.call("SUB_INC_SETA256")
        u.br(C_Z, "DSA_AMSQ", inv=True)
        u.ld_acc(L["V_DSA_SH"])
        u.br(C_Z, "DSA_SAMPS1")
        u.jmp("DSA_FWNTT")

    if not h_arith or hm_any:
        u.label("DSA_NOAR")
        u.set_i0(L["RAM_POLY24"])
        u.set_cnt(191)
        u.call("SUB_MEM_ZERO")

    u.label("DSA_SAMPS1")
    u.ld_acc(L["V_DSA_COL"])
    u.call("SUB_SAMPLE_ETA")

    u.label("DSA_FWNTT")
    u.mov_imm(0)
    u.st32(L["V_NTT_INV"])
    u.call("SUB_NTT")

    u.set_i0(L["RAM_EXPANDED"])
    u.mov_imm(168)
    u.call("SUB_WIA_32")
    u.ld_mulb(L["V_DSA_R"])
    u.ld_acc(L["V_DSA_COL"])
    u.call("SUB_ABS2_FIN")

    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("DSA_EXLP")
    u.call("SUB_SQUEEZE_U24")
    u.and_imm(0x7F)
    u.shl32_imm(16)
    u.ld_mulb(L["V_TMP4"])
    u.or_mulb()
    u.st32(L["V_TMP4"])
    u.ld_sub32(R["C_MLDSA_Q"])
    u.br(C_CY, "DSA_EXLP", inv=True)

    u.call("SUB_GET_DST_CNT_P24")
    u.ld_mulb(L["V_TMP4"])
    u.call("SUB_MONT_MUL_Q")
    u.st32(L["V_TMP4"])
    u.set_i0(L["RAM_ACC24"])
    u.ld_acc(L["V_SETA_CNT"])
    u.call("SUB_GET_POLY24")
    u.ld_add32(L["V_TMP4"])
    u.ld_mulb(L["V_SETA_CNT"])
    u.call("SUB_SET_POLY24")
    u.call("SUB_INC_SETA256")
    u.br(C_Z, "DSA_EXLP", inv=True)

    if h_arith:
        if hm_any:
            u.br(C_H_ARITH, "DSA_NXCOL", inv=True)
        u.ld_acc(L["V_DSA_SH"])
        u.br(C_Z, "DSA_NXCOL", inv=True)
        u.mov_imm(1)
        u.st32(L["V_DSA_SH"])
        u.jmp("DSA_SHLP")

    u.label("DSA_NXCOL")
    u.ld_acc(L["V_DSA_COL"])
    u.add_imm(1)
    u.st32(L["V_DSA_COL"])
    u.jmp("DSA_COL")

    u.label("DSA_INTT")
    u.mov_imm(L["RAM_ACC24"])
    u.st32(L["V_SETA_DST"])
    u.mov_imm(1)
    u.st32(L["V_NTT_INV"])
    u.call("SUB_NTT")
    u.ld_acc(L["V_DSA_COLS"])
    u.ld_add32(L["V_DSA_R"])
    u.call("SUB_SAMPLE_ETA")

    if h_fault:
        u.ld_acc(R["C_FNV_INIT"])
        u.ld_mulb(L["V_DSA_R"])
        u.xor_mulb()
        u.st32(L["V_DMR_ACC"])
        u.mov_imm(0)
        u.st32(L["V_STEP_CNT"])
        u.st32(L["V_TMP1"])
    u.label("DSA_P2R_GO")
    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])

    u.label("DSA_P2R")
    u.call("SUB_GET_DST_CNT_P24")
    u.st32(L["V_TMP4"])
    u.ld_add32(R["C_C4095"])
    u.shr32_imm(13)
    u.st32(L["V_TMP5"])

    if h_fault:
        u.ld_acc(L["V_TMP1"])
        u.br(C_Z, "DSA_EM_T0", inv=True)
        if hm_any:
            u.br(C_H_FAULT, "DSA_P2REM", inv=True)
        u.ld_acc(L["V_STEP_CNT"])
        u.add_imm(1)
        u.st32(L["V_STEP_CNT"])
        u.ld_add32(L["V_TMP5"])
        u.set_mulb()
        u.ld_acc(L["V_DMR_ACC"])
        u.push_opa()
        u.push_opa()
        u.rotl64_imm(5)
        u.mov_opa()
        u.xor_mulb()
        u.st32(L["V_DMR_ACC"])

    u.label("DSA_P2REM")
    u.ld_acc(L["V_DSA_PASS"])
    u.br(C_Z, "DSA_EMT1")
    if h_fault:
        if hm_any:
            u.br(C_H_FAULT, "DSA_P2RNX")
        else:
            u.jmp("DSA_P2RNX")
    u.label("DSA_EM_T0")
    u.ld_acc(L["V_TMP5"])
    u.call("SUB_EMIT_T0_COEFF")
    u.jmp("DSA_P2RNX")

    u.label("DSA_EMT1")
    u.ld_acc(L["V_TMP5"])
    u.call("SUB_BP_PUSH10")

    u.label("DSA_P2RNX")
    u.call("SUB_INC_SETA256")
    u.br(C_Z, "DSA_P2R", inv=True)

    if h_fault:
        u.ld_acc(L["V_TMP1"])
        u.br(C_Z, "DSA_NXROW", inv=True)
        if hm_any:
            u.br(C_H_FAULT, "DSA_NXROW", inv=True)
        u.ld_acc(L["V_STEP_CNT"])
        u.ld_sub32(R["C_C256"])
        u.skip_if(C_Z)
        u.fault()
        u.set_i0(L["RAM_ROW_TAG"])
        u.ld_acc(L["V_DSA_R"])
        u.acc_to_i1()
        u.ld_acc(L["V_DSA_PASS"])
        u.br(C_Z, "DSA_SVTAG")
        u.ld_mulb(0, am=3)
        u.ld_acc(L["V_DMR_ACC"])
        u.sub_mulb()
        u.skip_if(C_Z)
        u.fault()
        u.mov_imm(1)
        u.st32(L["V_TMP1"])
        u.jmp("DSA_P2R_GO")

        u.label("DSA_SVTAG")
        u.ld_acc(L["V_DMR_ACC"])
        u.st32(0, am=3)

    u.label("DSA_NXROW")
    u.ld_acc(L["V_DSA_R"])
    u.add_imm(1)
    u.st32(L["V_DSA_R"])
    u.jmp("DSA_ROW")

    u.label("DSA_PDONE")
    u.ld_acc(L["V_DSA_PASS"])
    u.skip_if(C_Z)
    u.done()

    u.set_i0(L["RAM_TR_SP"])
    u.call("SUB_SP_FINALIZE")

    u.set_i0(L["RAM_EXPANDED"])
    u.call("SUB_EMIT_32")

    u.mov_imm(96)
    u.st32(L["V_SETA_CNT"])
    u.label("DSA_SKK")
    u.set_i0(L["RAM_EXPANDED"])
    u.ld_acc(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.ld_byte_i01()
    if h_bool:
        u.call("SUB_XOR_BMASK_SETA")
    u.emit_acc()
    u.mov_imm(128)
    u.call("SUB_INC_SETA")
    u.br(C_Z, "DSA_SKK", inv=True)

    u.set_i0(L["RAM_TR_SP"])
    u.set_i1(0)
    u.set_cnt(63)
    u.call("SUB_EMIT_BYTES")

    u.call("SUB_BP_RESET")
    u.st32(L["V_DSA_COL"])
    u.st32(L["V_SETA_DST"])
    u.label("DSA_S12")
    u.ld_acc(L["V_DSA_COL"])
    u.call("SUB_SAMPLE_ETA")
    u.ld_acc(L["V_DSA_COL"])
    u.add_imm(1)
    u.st32(L["V_DSA_COL"])
    u.ld_sub32(L["V_DSA_COLS"])
    u.ld_sub32(L["V_DSA_ROWS"])
    u.br(C_Z, "DSA_S12", inv=True)

    u.mov_imm(1)
    u.st32(L["V_DSA_PASS"])
    u.jmp("DSA_PASS")

    # =======================================================================
    # ECC & SHA-512 SUBROUTINES (Call depth <= 3 strictly enforced!)
    # =======================================================================
    # SUB_BSWAP8: byte-swap 8 32-bit words from [idx1] into [idx0] (replaces SHA_LDW & SHA_OUT; leaf!)
    u.label("SUB_BSWAP8")
    u.set_cnt(7)
    u.label("BSW8_LP")
    u.ld_acc(0, am=2)
    u.st_byte_i0(3)
    u.shr32_imm(8)
    u.st_byte_i0(2)
    u.shr32_imm(8)
    u.st_byte_i0(1)
    u.shr32_imm(8)
    u.st_byte_i0(0)
    u.add_i0(0, 1)
    u.add_i1(1, 1)
    u.djnz("BSW8_LP")
    u.ret()

    u.label("SUB_ADD_T1_BE")
    u.set_i0(L["RAM_SHA_T1"])
    u.label("SUB_ADD64_BE")
    u.ld_mulb(1, am=2)
    u.ld_acc(1, am=1)
    u.add_mulb()
    u.st32(1, am=1)
    u.ld_mulb(0, am=2)
    u.ld_acc(0, am=1)
    u.adc_mulb()
    u.st32(0, am=1)
    u.ret()

    # SUB_SHA_WPTR: delta in acc_lo -> idx1 = RAM_SHA_W + 2 * ((V_SETA_CNT - delta) & 15), V_TMP0 = V_SHA_WI
    u.label("SUB_SHA_WPTR")
    u.set_mulb()
    u.ld_acc(L["V_SETA_CNT"])
    u.sub_mulb()
    u.and_imm(15)
    u.shl32_imm(1)
    u.set_mulb()
    u.mov_imm(L["RAM_SHA_W"])
    u.add_mulb()
    u.acc_to_i1()
    u.ld_acc(L["V_SHA_WI"])
    u.st32(L["V_TMP0"])
    u.acc_to_i0()
    u.ret()

    u.label("SUB_ADD_SIGMA")
    u.add_imm(R["ROM_SIGMA_SPEC"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.st32(L["V_TMP1"])
    u.ld_acc(0, am=2)
    u.st32(L["V_TMP2"])
    u.ld_acc(1, am=2)
    u.st32(L["V_TMP3"])
    u.set_i0(L["RAM_SHA_TMP"])
    u.mov_imm(0)
    u.st32(0, am=1)
    u.st32(1, am=1)
    u.set_cnt(2)

    u.label("SIG_LP")
    u.ld_acc(L["V_TMP1"])
    u.and_imm(63)
    u.st32(L["V_TMP5"])
    u.ld_acc(L["V_TMP3"])
    u.push_opa()
    u.ld_acc(L["V_TMP2"])
    u.push_opa()
    u.ld_mulb(L["V_TMP5"])
    u.call("SUB_SHR32_DYN")
    u.st32(L["V_TMP6"])
    u.push_opa()
    u.mov_opa()
    u.st32(L["V_TMP7"])

    u.ld_acc(L["V_TMP1"])
    u.and_imm(0x80)
    u.br(C_Z, "SIG_XOR")
    u.ld_acc(L["V_TMP2"])
    u.zext_opa()
    u.ld_mulb(L["V_TMP5"])
    u.call("SUB_SHR32_DYN")
    u.st32(L["V_TMP7"])

    u.label("SIG_XOR")
    u.set_i0(L["RAM_SHA_TMP"])
    u.ld_mulb(L["V_TMP7"])
    u.ld_acc(0, am=1)
    u.xor_mulb()
    u.st32(0, am=1)
    u.ld_mulb(L["V_TMP6"])
    u.ld_acc(1, am=1)
    u.xor_mulb()
    u.st32(1, am=1)
    u.ld_acc(L["V_TMP1"])
    u.shr32_imm(8)
    u.st32(L["V_TMP1"])
    u.djnz("SIG_LP")

    u.ld_acc(L["V_TMP0"])
    u.acc_to_i0()
    u.set_i1(L["RAM_SHA_TMP"])
    u.jmp("SUB_ADD64_BE")

    u.label("SUB_PROD_SUB")
    u.mov_imm(1)
    u.jmp("SUB_PROD_ADDSUB")
    u.label("SUB_PROD_ADD")
    u.mov_imm(0)
    u.label("SUB_PROD_ADDSUB")
    u.set_mulb()
    u.mov_imm(L["RAM_ECC_PROD"])
    u.st32(L["V_TMP0"])
    u.mov_mulb()
    u.label("SUB_BIG_ADDSUB")
    u.st32(L["V_TMP5"])
    u.set_carry(0)
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.ld_acc(L["V_TMP0"])
    u.st32(L["V_TMP6"])
    u.label("BAS_LP")
    u.ld_acc(L["V_TMP5"])
    u.br(C_Z, "BAS_ADD")
    u.ld_acc(0, am=1)
    u.ld_sbc32(0, am=2)
    u.jmp("BAS_ST")
    u.label("BAS_ADD")
    u.ld_acc(0, am=1)
    u.ld_adc32(0, am=2)
    u.label("BAS_ST")
    u.st32(L["V_TMP7"])
    u.add_i0(0, 1)
    u.add_i1(1, 1)
    u.mov_i0()
    u.set_mulb()
    u.ld_acc(L["V_TMP6"])
    u.acc_to_i0()
    u.ld_acc(L["V_TMP7"])
    u.st32(0, am=1)
    u.add_i0(0, 1)
    u.mov_i0()
    u.st32(L["V_TMP6"])
    u.mov_mulb()
    u.acc_to_i0()
    u.djnz("BAS_LP")
    u.ret()

    u.label("SUB_FOP_SELF")
    u.st32(L["V_FOP_D"])
    u.st32(L["V_FOP_A"])
    u.st32(L["V_FOP_B"])
    u.ret()

    u.label("SUB_FOP_ADDSUB")
    u.set_mulb()
    u.ld_acc(L["V_FOP_D"])
    u.st32(L["V_TMP0"])
    u.ld_acc(L["V_FOP_A"])
    u.acc_to_i0()
    u.ld_acc(L["V_FOP_B"])
    u.acc_to_i1()
    u.mov_mulb()
    u.jmp("SUB_BIG_ADDSUB")

    u.label("SUB_MOD_ADD")
    u.mov_imm(0)
    u.call("SUB_FOP_ADDSUB")
    u.mov_imm(0)
    u.cmov_imm(1)
    u.st32(L["V_TMP3"])
    u.label("SUB_MOD_REDUCE_P")
    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i0()
    u.set_i1(ecc_r(R_P))
    u.call("SUB_PROD_SUB")
    u.inv_carry()
    u.mov_imm(0)
    u.cmov_imm(1)
    u.ld_mulb(L["V_TMP3"])
    u.or_mulb()
    u.lsb_to_carry()
    u.label("MOD_SEL_PROD")
    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i0()
    u.set_i1(L["RAM_ECC_PROD"])
    u.jmp("SUB_CT_SELECT_L")

    u.label("SUB_MOD_SUB")
    u.mov_imm(1)
    u.call("SUB_FOP_ADDSUB")
    u.set_i1(ecc_r(R_P))
    u.label("SUB_CT_CADD_MOD")
    u.mov_imm(0)
    u.cmov_imm(1)
    u.st32(L["V_TMP1"])
    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i0()
    u.call("SUB_PROD_ADD")
    u.ld_acc(L["V_TMP1"])
    u.lsb_to_carry()
    u.jmp("MOD_SEL_PROD")

    u.label("SUB_ROW_MAC")
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.mov_imm(0)
    u.st32(L["V_TMP6"])
    u.label("RMAC_LP")
    u.ld_mulb(0, am=2)
    u.ld_acc(L["V_TMP2"])
    u.mac_init()
    u.ld_add72(0, am=1)
    u.ld_add72(L["V_TMP6"])
    u.st32_shr(0, am=1)
    u.st32(L["V_TMP6"])
    u.add_i0(0, 1)
    u.add_i1(1, 1)
    u.djnz("RMAC_LP")
    u.ret()

    u.label("SUB_MONT_MUL")
    u.set_i0(L["RAM_ECC_PROD"])
    u.set_cnt(33)
    u.call("SUB_MEM_ZERO")

    u.mov_imm(0)
    u.st32(L["V_TMP1"])
    u.label("MM_RAW")
    u.ld_acc(L["V_FOP_A"])
    u.ld_add32(L["V_TMP1"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.st32(L["V_TMP2"])
    u.mov_imm(L["RAM_ECC_PROD"])
    u.ld_add32(L["V_TMP1"])
    u.acc_to_i0()
    u.ld_acc(L["V_FOP_B"])
    u.acc_to_i1()
    u.call("SUB_ROW_MAC")
    u.st32(0, am=1)
    u.ld_acc(L["V_TMP1"])
    u.add_imm(1)
    u.st32(L["V_TMP1"])
    u.ld_sub32(L["V_ECC_L"])
    u.br(C_Z, "MM_RAW", inv=True)

    u.mov_imm(0)
    u.st32(L["V_TMP3"])
    u.st32(L["V_TMP1"])
    u.label("MM_RED")
    u.mov_imm(L["RAM_ECC_PROD"])
    u.ld_add32(L["V_TMP1"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.ld_mulb(L["V_ECC_P0INV"])
    u.mac_init()
    u.st32(L["V_TMP2"])
    u.set_i1(ecc_r(R_P))
    u.call("SUB_ROW_MAC")
    u.st32(L["V_TMP4"])

    u.ld_acc(L["V_ECC_LM1"])
    u.ld_sub32(L["V_TMP1"])
    u.acc_to_cnt()
    u.label("MM_CY")
    u.ld_acc(0, am=1)
    u.ld_add32(L["V_TMP4"])
    u.st32(0, am=1)
    u.mov_imm(0)
    u.cmov_imm(1)
    u.st32(L["V_TMP4"])
    u.add_i0(0, 1)
    u.djnz("MM_CY")

    u.label("MM_CYE")
    u.ld_acc(L["V_TMP3"])
    u.ld_add32(L["V_TMP4"])
    u.st32(L["V_TMP3"])
    u.ld_acc(L["V_TMP1"])
    u.add_imm(1)
    u.st32(L["V_TMP1"])
    u.ld_sub32(L["V_ECC_L"])
    u.br(C_Z, "MM_RED", inv=True)

    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i0()
    u.mov_imm(L["RAM_ECC_PROD"])
    u.ld_add32(L["V_ECC_L"])
    u.acc_to_i1()
    u.call("SUB_COPY_L")
    u.jmp("SUB_MOD_REDUCE_P")

    u.label("SUB_SCALAR_BIT")
    u.st32(L["V_TMP5"])
    u.shr32_imm(5)
    u.st32(L["V_TMP4"])
    u.ld_add32(L["V_ECC_CURS"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.st32(L["V_TMP3"])
    if h_bool:
        if hm_any:
            u.br(C_H_BOOL, "SB_GO", inv=True)
        u.ld_acc(L["V_ECC_BMASKED"])
        u.br(C_Z, "SB_GO")
        u.ld_acc(L["V_TMP4"])
        u.call("SUB_BMASK_WORD")
        u.ld_mulb(L["V_TMP3"])
        u.xor_mulb()
        u.st32(L["V_TMP3"])
        u.label("SB_GO")
    u.ld_acc(L["V_TMP3"])
    u.zext_opa()
    u.ld_acc(L["V_TMP5"])
    u.and_imm(31)
    u.set_mulb()
    u.call("SUB_SHR32_DYN")
    u.lsb_to_carry()
    u.ret()

    # SUB_ECC_REG: nibble in acc_lo (masked with 15) -> RAM_ECC_R + 17*r in acc_lo (leaf!)
    u.label("SUB_ECC_REG")
    u.and_imm(0x0F)
    u.set_mulb()
    u.shl32_imm(4)
    u.add_mulb()
    u.set_mulb()
    u.mov_imm(L["RAM_ECC_R"])
    u.add_mulb()
    u.ret()

    u.label("SUB_POINT_ADD")
    u.set_i0(ecc_r(R_BX))
    u.call("SUB_COPY_68")
    u.ld_acc(L["V_ECC_PT_ADD"])

    u.label("SUB_FPROG")
    u.st32(L["V_FPROG_IDX"])
    u.label("FP_LP")
    u.set_i1(R["ROM_FPROG_BASE"])
    u.ld_acc(L["V_FPROG_IDX"])
    u.acc_to_i0()
    u.add_imm(1)
    u.st32(L["V_FPROG_IDX"])
    u.ld_half16_i10()
    u.st32(L["V_TMP7"])
    u.add_imm(1)
    u.shr32_imm(16)
    u.skip_if(C_Z)
    u.ret()

    u.set_i0(L["V_FOP_B"])
    u.set_cnt(2)
    u.label("FP_DEC")
    u.ld_acc(L["V_TMP7"])
    u.call("SUB_ECC_REG")
    u.st32(0, am=1)
    u.ld_acc(L["V_TMP7"])
    u.shr32_imm(4)
    u.st32(L["V_TMP7"])
    u.add_i0(0, 1)
    u.djnz("FP_DEC")

    u.and_imm(3)
    u.br(C_Z, "FP_ADD")
    u.sub_imm(1)
    u.br(C_Z, "FP_SUB")
    u.sub_imm(1)
    u.br(C_Z, "FP_MUL")

    # Inline F_INV (depth 1 -> calls SUB_MONT_MUL / SUB_SCALAR_BIT at depth 2!)
    u.set_i0(ecc_r(R_BX))
    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i1()
    u.call("SUB_COPY_L")
    u.ld_acc(L["V_FOP_D"])
    u.acc_to_i0()
    u.set_i1(ecc_r(R_GZ))
    u.call("SUB_COPY_L")
    u.ld_acc(L["V_FOP_D"])
    u.st32(L["V_ECC_INV_DST"])
    if h_bool:
        u.mov_imm(0)
        u.st32(L["V_ECC_BMASKED"])
    u.mov_imm(L["RAM_ECC_QSAVE"])
    u.st32(L["V_ECC_CURS"])
    u.acc_to_i0()
    u.set_i1(ecc_r(R_P))
    u.call("SUB_COPY_L")
    u.set_i0(L["RAM_ECC_QSAVE"])
    u.ld_acc(0, am=1)
    u.sub_imm(2)
    u.st32(0, am=1)
    u.ld_acc(L["V_ECC_L"])
    u.shl32_imm(5)
    u.sub_imm(1)
    u.st32(L["V_SETA_CNT"])

    u.label("FINV_LP")
    u.ld_acc(L["V_ECC_INV_DST"])
    u.call("SUB_FOP_SELF")
    u.call("SUB_MONT_MUL")
    u.ld_acc(L["V_SETA_CNT"])
    u.call("SUB_SCALAR_BIT")
    u.br(C_CY, "FINV_NX", inv=True)
    u.ld_acc(L["V_ECC_INV_DST"])
    u.call("SUB_FOP_SELF")
    u.mov_imm(ecc_r(R_BX))
    u.st32(L["V_FOP_B"])
    u.call("SUB_MONT_MUL")
    u.label("FINV_NX")
    u.ld_acc(L["V_SETA_CNT"])
    u.sub_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.br(C_NEG, "FP_LP")
    u.jmp("FINV_LP")

    u.label("FP_ADD")
    u.call("SUB_MOD_ADD")
    u.jmp("FP_LP")
    u.label("FP_SUB")
    u.call("SUB_MOD_SUB")
    u.jmp("FP_LP")
    u.label("FP_MUL")
    u.call("SUB_MONT_MUL")
    u.jmp("FP_LP")

    u.label("SUB_LOAD_G_COORD")
    u.st32(L["V_TMP4"])
    u.mov_imm(R["ROM_ALL_G_BE"])
    u.st32(L["V_TMP3"])
    u.mov_imm(0)
    u.st32(L["V_TMP7"])
    u.ld_acc(L["V_ECC_BLEN"])
    u.jmp("SUB_BIG_FROM_BE")

    # SUB_SQUEEZE_ECC_ODD / SUB_SQUEEZE_ECC_BE: dst in V_TMP4, byte len in acc_lo (depth 1 -> SQUEEZE 2 -> KECCAK 3!)
    u.label("SUB_SQUEEZE_ECC_ODD")
    u.set_mulb()
    u.mov_imm(1)
    u.jmp("SQ_BE_GO")
    u.label("SUB_SQUEEZE_ECC_BE")
    u.set_mulb()
    u.mov_imm(0)
    u.label("SQ_BE_GO")
    u.st32(L["V_TMP7"])
    u.mov_imm(0)
    u.st32(L["V_TMP3"])
    u.mov_mulb()
    u.label("SUB_BIG_FROM_BE")
    u.st32(L["V_SETA_CNT"])
    u.ld_acc(L["V_ECC_LM1"])
    u.acc_to_cnt()
    u.ld_acc(L["V_TMP4"])
    u.acc_to_i0()
    u.call("SUB_MEM_ZERO")
    u.jmp("BFBE_LP")
    u.label("SUB_BIG_OVERWRITE_BE")
    u.st32(L["V_SETA_CNT"])
    u.label("BFBE_LP")
    u.ld_acc(L["V_SETA_CNT"])
    u.sub_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.ld_acc(L["V_TMP3"])
    u.br(C_Z, "BFBE_SQ")
    u.acc_to_i0()
    u.ld_acc(L["V_TMP2"])
    u.acc_to_i1()
    u.add_imm(1)
    u.st32(L["V_TMP2"])
    u.ld_byte_i01()
    u.jmp("BFBE_ST")
    u.label("BFBE_SQ")
    u.call("SUB_WORK_SQUEEZE")
    u.label("BFBE_ST")
    u.set_mulb()
    u.ld_acc(L["V_TMP4"])
    u.acc_to_i0()
    u.ld_acc(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.mov_mulb()
    u.st_byte_i01()
    u.ld_acc(L["V_SETA_CNT"])
    u.br(C_Z, "BFBE_LP", inv=True)
    u.ld_mulb(L["V_TMP7"])
    u.ld_acc(0, am=1)
    u.or_mulb()
    u.st32(0, am=1)
    u.ret()

    u.label("SUB_EMIT_BIG_BE")
    u.st32(L["V_TMP4"])
    u.ld_acc(L["V_ECC_BLEN"])
    u.st32(L["V_SETA_CNT"])
    u.label("EMBE_LP")
    u.ld_acc(L["V_SETA_CNT"])
    u.sub_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.acc_to_i1()
    u.ld_acc(L["V_TMP4"])
    u.acc_to_i0()
    u.ld_byte_i01()
    if h_bool:
        u.st32(L["V_TMP5"])
        if hm_any:
            u.br(C_H_BOOL, "EMBE_O", inv=True)
        u.ld_acc(L["V_ECC_BMASKED"])
        u.br(C_Z, "EMBE_O")
        u.ld_acc(L["V_SETA_CNT"])
        u.call("SUB_BMASK_BYTE")
        u.ld_mulb(L["V_TMP5"])
        u.xor_mulb()
        u.st32(L["V_TMP5"])
        u.label("EMBE_O")
        u.ld_acc(L["V_TMP5"])
    u.emit_acc()
    u.ld_acc(L["V_SETA_CNT"])
    u.br(C_Z, "EMBE_LP", inv=True)
    u.ret()

    if h_blind:
        u.label("SUB_ECC_BLIND_GEN")
        u.st32(L["V_TMP6"])
        u.call("SUB_WORK_INIT_SEED32")
        u.ld_acc(L["V_ECC_SH"])
        u.shl32_imm(4)
        u.or_imm(0x80)
        u.ld_mulb(L["V_ECC_ALGO"])
        u.or_mulb()
        u.call("SUB_ABS1_FIN")
        u.ld_acc(L["V_TMP6"])
        u.st32(L["V_TMP4"])
        u.ld_acc(L["V_ECC_BLEN"])
        u.sub_imm(2)
        u.jmp("SUB_SQUEEZE_ECC_ODD")

    # =======================================================================
    # UNIFIED TABLE-DRIVEN ECC SCHEDULE (Ed25519 = 3, P-256 = 4, P-384 = 5, P-521 = 6)
    # =======================================================================
    u.label("ECC_MAIN")
    u.set_i0(L["RAM_SHA_W"])
    u.set_cnt(472)
    u.call("SUB_MEM_ZERO")

    u.mov_imm(6)
    u.skip_if(C_ALGO5, inv=True)
    u.mov_imm(5)
    u.skip_if(C_ALGO4, inv=True)
    u.mov_imm(4)
    u.skip_if(C_ALGO3, inv=True)
    u.mov_imm(3)
    u.st32(L["V_ECC_ALGO"])
    u.sub_imm(3)
    u.add_imm(R["ROM_ALL_META"])
    u.acc_to_i0()
    u.ld_acc(0, am=1)
    u.st32(L["V_TMP7"])
    u.and_imm(0xFF)
    u.st32(L["V_ECC_L"])
    u.sub_imm(1)
    u.st32(L["V_ECC_LM1"])
    u.ld_acc(L["V_TMP7"])
    u.shr32_imm(8)
    u.and_imm(0xFF)
    u.st32(L["V_ECC_BLEN"])
    u.ld_acc(L["V_TMP7"])
    u.shr32_imm(16)
    u.and_imm(0xFF)
    u.st32(L["V_ECC_G_OFF"])
    u.ld_acc(L["V_TMP7"])
    u.shr32_imm(24)
    u.st32(L["V_ECC_NLO_OFF"])

    u.br(C_ALGO3, "ECC_ED_DERIVE")

    # --- Weierstrass (P-256 / P-384 / P-521) ---
    u.mov_imm(1)
    u.st32(L["V_ECC_P0INV"])
    u.mov_imm(FP["W_ADD"])
    u.st32(L["V_ECC_PT_ADD"])
    u.ld_acc(L["V_ECC_BLEN"])
    u.shl32_imm(3)
    u.sub_imm(1)
    u.skip_if(C_ALGO6, inv=True)
    u.mov_imm(520)
    u.st32(L["V_ECC_TOPBIT"])

    u.set_i0(ecc_r(R_P))
    u.set_cnt(16)
    u.call("SUB_MEM_ONES")
    u.set_i0(ecc_r(R_N))
    u.set_cnt(16)
    u.call("SUB_MEM_ONES")

    u.mov_imm(ecc_r(R_N))
    u.st32(L["V_TMP4"])
    u.mov_imm(R["ROM_W_N_LO"])
    u.st32(L["V_TMP3"])
    u.ld_acc(L["V_ECC_NLO_OFF"])
    u.st32(L["V_TMP2"])
    u.mov_imm(0)
    u.st32(L["V_TMP7"])
    u.ld_acc(L["V_ECC_BLEN"])
    u.shr32_imm(1)
    u.call("SUB_BIG_OVERWRITE_BE")

    u.set_i0(ecc_r(R_P))
    u.br(C_ALGO5, "W_TW384")
    u.br(C_ALGO6, "W_TW521")
    u.mov_imm(0)
    u.st32(3, am=1)
    u.st32(4, am=1)
    u.st32(5, am=1)
    u.mov_imm(1)
    u.st32(6, am=1)
    u.set_i0(ecc_r(R_N))
    u.mov_imm(0)
    u.st32(6, am=1)
    u.jmp("W_LOAD_GY")
    u.label("W_TW384")
    u.mov_imm(0)
    u.st32(1, am=1)
    u.st32(2, am=1)
    u.ld_acc(R["C_P384_P4"])
    u.st32(4, am=1)
    u.jmp("W_LOAD_GY")
    u.label("W_TW521")
    u.mov_imm(0x1FF)
    u.st32(16, am=1)
    u.set_i0(ecc_r(R_N))
    u.st32(16, am=1)

    u.label("W_LOAD_GY")
    u.ld_acc(L["V_ECC_G_OFF"])
    u.ld_add32(L["V_ECC_BLEN"])
    u.st32(L["V_TMP2"])
    u.mov_imm(ecc_r(R_GY))
    u.call("SUB_LOAD_G_COORD")

    u.call("SUB_WORK_INIT_SEED32")
    u.ld_acc(L["V_ECC_ALGO"])
    u.call("SUB_ABS1_FIN")

    u.label("WD_CAND")
    u.mov_imm(L["RAM_ECC_DSCAL"])
    u.st32(L["V_TMP4"])
    u.ld_acc(L["V_ECC_BLEN"])
    u.call("SUB_SQUEEZE_ECC_BE")
    u.br(C_ALGO6, "WD_CHK", inv=True)

    u.set_i0(L["RAM_ECC_DSCAL"])
    u.set_cnt(16)
    u.label("WD_SHLP")
    u.ld_acc(0, am=1)
    u.push_opa()
    u.ld_acc(1, am=1)
    u.push_opa()
    u.rotl64_imm(57)
    u.mov_opa()
    u.st32(0, am=1)
    u.add_i0(0, 1)
    u.djnz("WD_SHLP")

    u.label("WD_CHK")
    u.set_i0(L["RAM_ECC_DSCAL"])
    u.call("SUB_BIG_IS_ZERO_L")
    u.br(C_Z, "WD_CAND")
    u.set_i0(L["RAM_ECC_DSCAL"])
    u.set_i1(ecc_r(R_N))
    u.call("SUB_PROD_SUB")
    u.br(C_CY, "WD_CAND", inv=True)
    u.jmp("ECC_POST_D")

    # --- Ed25519 (algo 3): SHA-512 + Clamping ---
    u.label("ECC_ED_DERIVE")
    u.ld_acc(R["C_ED_P0INV"])
    u.st32(L["V_ECC_P0INV"])
    u.mov_imm(254)
    u.st32(L["V_ECC_TOPBIT"])
    u.mov_imm(FP["ED_ADD"])
    u.st32(L["V_ECC_PT_ADD"])

    u.set_i0(L["RAM_SHA_S"])
    u.set_i1(R["ROM_SHA512_IV"])
    u.set_cnt(15)
    u.call("SUB_MEM_COPY")
    u.set_i0(L["RAM_SHA_W"])
    u.set_i1(L["RAM_SEED"])
    u.call("SUB_BSWAP8")
    u.set_i0(L["RAM_SHA_W"])
    u.ld_acc(R["C_MSB32"])
    u.st32(8, am=1)
    u.mov_imm(256)
    u.st32(31, am=1)

    u.mov_imm(0)
    u.st32(L["V_SETA_CNT"])
    u.label("SHA_RND")
    u.mov_imm(0)
    u.call("SUB_SHA_WPTR")
    u.add_i1(0, 0)
    u.mov_i0()
    u.st32(L["V_SHA_WI"])

    u.ld_acc(L["V_SETA_CNT"])
    u.sub_imm(16)
    u.br(C_CY, "SHA_CMP")
    u.mov_imm(7)
    u.call("SUB_SHA_WPTR")
    u.call("SUB_ADD64_BE")
    u.mov_imm(15)
    u.call("SUB_SHA_WPTR")
    u.mov_imm(0)
    u.call("SUB_ADD_SIGMA")
    u.mov_imm(2)
    u.call("SUB_SHA_WPTR")
    u.mov_imm(1)
    u.call("SUB_ADD_SIGMA")

    u.label("SHA_CMP")
    u.set_i0(L["RAM_SHA_T1"])
    u.mov_imm(0)
    u.st32(0, am=1)
    u.st32(1, am=1)
    u.ld_acc(L["V_SETA_CNT"])
    u.shl32_imm(1)
    u.add_imm(R["ROM_SHA512_K"])
    u.acc_to_i1()
    u.call("SUB_ADD_T1_BE")
    u.set_i1(L["RAM_SHA_S"] + 14)
    u.call("SUB_ADD_T1_BE")
    u.ld_acc(L["V_SHA_WI"])
    u.acc_to_i1()
    u.call("SUB_ADD_T1_BE")
    u.mov_imm(L["RAM_SHA_T1"])
    u.st32(L["V_TMP0"])
    u.set_i1(L["RAM_SHA_S"] + 8)
    u.mov_imm(2)
    u.call("SUB_ADD_SIGMA")

    u.set_i0(L["RAM_SHA_S"])
    u.set_i1(L["RAM_SHA_T2"])
    u.set_cnt(1)
    u.label("SHA_CM")
    u.ld_mulb(12, am=1)
    u.ld_acc(10, am=1)
    u.xor_mulb()
    u.ld_mulb(8, am=1)
    u.and_mulb()
    u.ld_mulb(12, am=1)
    u.xor_mulb()
    u.st32(2, am=2)
    u.ld_mulb(2, am=1)
    u.ld_acc(0, am=1)
    u.and_mulb()
    u.zext_opa()
    u.ld_acc(0, am=1)
    u.xor_mulb()
    u.ld_mulb(4, am=1)
    u.and_mulb()
    u.xor_opa()
    u.st32(0, am=2)
    u.add_i0(0, 1)
    u.add_i1(1, 1)
    u.djnz("SHA_CM")

    u.set_i1(L["RAM_SHA_FN"])
    u.call("SUB_ADD_T1_BE")
    u.mov_imm(L["RAM_SHA_T2"])
    u.st32(L["V_TMP0"])
    u.set_i1(L["RAM_SHA_S"])
    u.mov_imm(3)
    u.call("SUB_ADD_SIGMA")

    u.set_i0(L["RAM_SHA_S"] + 15)
    u.set_i1(L["RAM_SHA_S"] + 13)
    u.set_cnt(13)
    u.label("SHA_SHF")
    u.ld_acc(0, am=2)
    u.st32(0, am=1)
    u.add_i0(0, -1)
    u.add_i1(1, -1)
    u.djnz("SHA_SHF")

    u.set_i0(L["RAM_SHA_S"] + 8)
    u.set_i1(L["RAM_SHA_T1"])
    u.call("SUB_ADD64_BE")
    u.set_i1(L["RAM_SHA_T2"])
    u.call("SUB_ADD_T1_BE")
    u.set_i0(L["RAM_SHA_S"])
    u.set_i1(L["RAM_SHA_T1"])
    u.set_cnt(1)
    u.call("SUB_MEM_COPY")

    u.mov_imm(80)
    u.call("SUB_INC_SETA")
    u.br(C_Z, "SHA_RND", inv=True)

    u.set_i0(L["RAM_SHA_S"])
    u.set_i1(R["ROM_SHA512_IV"])
    u.set_cnt(3)
    u.label("SHA_FF")
    u.call("SUB_ADD64_BE")
    u.add_i0(0, 2)
    u.add_i1(1, 2)
    u.djnz("SHA_FF")

    u.set_i0(L["RAM_ECC_DSCAL"])
    u.set_i1(L["RAM_SHA_S"])
    u.call("SUB_BSWAP8")

    u.set_i0(L["RAM_ECC_DSCAL"])
    u.ld_byte_i0(0)
    u.and_imm(0xF8)
    u.st_byte_i0(0)
    u.ld_byte_i0(31)
    u.and_imm(0x7F)
    u.or_imm(0x40)
    u.st_byte_i0(31)

    u.set_i0(ecc_r(R_P))
    u.set_cnt(7)
    u.call("SUB_MEM_ONES")
    u.set_i0(ecc_r(R_P))
    u.ld_acc(R["C_ED_P0"])
    u.st32(0, am=1)
    u.ld_acc(R["C_MASK31"])
    u.st32(7, am=1)
    u.set_i0(ecc_r(R_GY))
    u.set_cnt(7)
    u.ld_acc(R["C_ED_GYW"])
    u.call("SUB_MEM_FILL")
    u.set_i0(ecc_r(R_GY))
    u.mov_imm(0x58)
    u.st_byte_i0(0)
    u.set_i0(ecc_r(R_T0))
    u.ld_acc(R["C_ED_DDEN"])
    u.st32(0, am=1)
    u.sub_imm(1)
    u.st32(17, am=1)

    # =======================================================================
    # SHARED ECC MASKING, R^2 INIT, UNIFIED SCALAR LOOP, FAULT CHECK, EMISSION
    # =======================================================================
    u.label("ECC_POST_D")
    if h_bool or h_arith:
        u.call("SUB_LATCH_MASK")

    if h_arith:
        if hm_any:
            u.br(C_H_ARITH, "ECC_BOOL", inv=True)
        u.call("SUB_WORK_INIT_BMASK4")
        u.ld_acc(L["V_ECC_ALGO"])
        u.or_imm(0xA0)
        u.call("SUB_ABS1_FIN")

        u.mov_imm(L["RAM_ECC_DSHARE"])
        u.st32(L["V_TMP4"])
        u.ld_acc(L["V_ECC_BLEN"])
        u.sub_imm(2)
        u.skip_if(C_ALGO3, inv=True)
        u.mov_imm(31)
        u.call("SUB_SQUEEZE_ECC_ODD")

        u.mov_imm(L["RAM_ECC_DS0"])
        u.st32(L["V_TMP0"])
        u.st32(L["V_FOP_D"])
        u.set_i0(L["RAM_ECC_DSCAL"])
        u.set_i1(L["RAM_ECC_DSHARE"])
        u.mov_imm(1)
        u.call("SUB_BIG_ADDSUB")
        u.br(C_ALGO3, "ECC_BOOL")
        u.set_i1(ecc_r(R_N))
        u.call("SUB_CT_CADD_MOD")

    u.label("ECC_BOOL")
    if h_bool:
        if hm_any:
            u.br(C_H_BOOL, "ECC_GINIT", inv=True)
        u.mov_imm(0)
        u.st32(L["V_SETA_CNT"])
        u.label("ECC_BMLP")
        u.ld_acc(L["V_SETA_CNT"])
        u.call("SUB_BMASK_WORD")
        u.set_mulb()
        u.set_i0(L["RAM_ECC_DSCAL"])
        u.ld_acc(L["V_SETA_CNT"])
        u.acc_to_i1()
        u.ld_acc(0, am=3)
        u.xor_mulb()
        u.st32(0, am=3)
        if h_arith:
            if hm_any:
                u.br(C_H_ARITH, "ECC_BMNX", inv=True)
            u.set_i0(L["RAM_ECC_DS0"])
            u.ld_acc(0, am=3)
            u.xor_mulb()
            u.st32(0, am=3)
            u.label("ECC_BMNX")
        u.ld_acc(L["V_ECC_L"])
        u.call("SUB_INC_SETA")
        u.br(C_Z, "ECC_BMLP", inv=True)

    u.label("ECC_GINIT")
    u.ld_acc(L["V_ECC_G_OFF"])
    u.st32(L["V_TMP2"])
    u.mov_imm(ecc_r(R_GX))
    u.call("SUB_LOAD_G_COORD")

    u.mov_imm(1)
    u.set_i0(ecc_r(R_GZ))
    u.st32(0, am=1)
    u.set_i0(ecc_r(R_QZ))
    u.st32(0, am=1)
    u.mov_imm(ecc_r(R_GZ))
    u.call("SUB_FOP_SELF")
    u.ld_acc(L["V_ECC_L"])
    u.shl32_imm(6)
    u.st32(L["V_SETA_CNT"])
    u.label("ECC_R2LP")
    u.call("SUB_MOD_ADD")
    u.ld_acc(L["V_SETA_CNT"])
    u.sub_imm(1)
    u.st32(L["V_SETA_CNT"])
    u.br(C_Z, "ECC_R2LP", inv=True)

    u.mov_imm(FP["W_INIT"])
    u.skip_if(C_ALGO3, inv=True)
    u.mov_imm(FP["ED_INIT"])
    u.call("SUB_FPROG")

    # Unified 1/2-Share Scalar Multiplication
    u.mov_imm(0)
    u.st32(L["V_ECC_SH"])
    u.label("ECC_SHIFT_TOP")
    if h_bool:
        u.mov_imm(1)
        u.st32(L["V_ECC_BMASKED"])
    u.mov_imm(L["RAM_ECC_DSCAL"])
    if h_arith:
        if hm_any:
            u.br(C_H_ARITH, "ECC_SETCURS", inv=True)
        u.ld_acc(L["V_ECC_SH"])
        u.br(C_Z, "ECC_SH0")
        if h_bool:
            u.mov_imm(0)
            u.st32(L["V_ECC_BMASKED"])
        u.mov_imm(L["RAM_ECC_DSHARE"])
        u.jmp("ECC_SETCURS")
        u.label("ECC_SH0")
        u.mov_imm(L["RAM_ECC_DS0"])
    u.label("ECC_SETCURS")
    u.st32(L["V_ECC_CURS"])
    u.ld_acc(L["V_ECC_TOPBIT"])
    u.st32(L["V_ECC_BIT"])
    if h_ct and hm_any:
        u.br(C_H_CT, "ECC_VT", inv=True)

    if h_ct:
        # Constant-Time Init
        u.set_i0(ecc_r(R_QX))
        u.set_cnt(67)
        u.call("SUB_MEM_ZERO")
        if h_blind:
            if hm_any:
                u.br(C_H_BLIND, "CT_NOBL", inv=True)
            u.mov_imm(ecc_r(R_QY))
            u.call("SUB_ECC_BLIND_GEN")
            if not h_blind or hm_any:
                u.jmp("CT_EDZ")
        if not h_blind or hm_any:
            u.label("CT_NOBL")
            u.set_i0(ecc_r(R_QY))
            u.set_i1(ecc_r(R_GZ))
            u.call("SUB_COPY_L")
        u.label("CT_EDZ")
        u.br(C_ALGO3, "SC_LOOP", inv=True)
        u.set_i0(ecc_r(R_QZ))
        u.set_i1(ecc_r(R_QY))
        u.call("SUB_COPY_L")
        if hm_any:
            u.jmp("SC_LOOP")

    if not h_ct or hm_any:
        # Variable-Time MSB Scan & Init
        u.label("ECC_VT")
        u.ld_acc(L["V_ECC_BIT"])
        u.br(C_Z, "VT_FOUND")
        u.call("SUB_SCALAR_BIT")
        u.br(C_CY, "VT_FOUND")
        u.ld_acc(L["V_ECC_BIT"])
        u.sub_imm(1)
        u.st32(L["V_ECC_BIT"])
        u.jmp("ECC_VT")
        u.label("VT_FOUND")
        u.set_i0(ecc_r(R_QX))
        u.set_i1(ecc_r(R_GX))
        u.call("SUB_COPY_68")
        if h_blind:
            if hm_any:
                u.br(C_H_BLIND, "SC_NEXT", inv=True)
            u.mov_imm(ecc_r(R_BZ))
            u.call("SUB_ECC_BLIND_GEN")
            u.mov_imm(FP["Q_BLIND"])
            u.call("SUB_FPROG")
        u.jmp("SC_NEXT")

    # Unified CT / VT Bit Loop!
    u.label("SC_LOOP")
    u.ld_acc(L["V_ECC_BIT"])
    u.br(C_NEG, "ECC_SHEND")
    u.set_i1(ecc_r(R_QX))
    u.call("SUB_POINT_ADD")
    if h_ct:
        if hm_any:
            u.br(C_H_CT, "SC_VT_ADD", inv=True)
        u.set_i0(L["RAM_ECC_QSAVE"])
        u.set_i1(ecc_r(R_QX))
        u.set_cnt(58)
        u.call("SUB_MEM_COPY")
        u.set_i1(ecc_r(R_GX))
        u.call("SUB_POINT_ADD")
        u.ld_acc(L["V_ECC_BIT"])
        u.call("SUB_SCALAR_BIT")
        u.inv_carry()
        u.set_i0(ecc_r(R_QX))
        u.set_i1(L["RAM_ECC_QSAVE"])
        u.set_cnt(58)
        u.call("SUB_CT_SELECT")
        if hm_any:
            u.jmp("SC_NEXT")
    if not h_ct or hm_any:
        u.label("SC_VT_ADD")
        u.ld_acc(L["V_ECC_BIT"])
        u.call("SUB_SCALAR_BIT")
        u.br(C_CY, "SC_NEXT", inv=True)
        u.set_i1(ecc_r(R_GX))
        u.call("SUB_POINT_ADD")
    u.label("SC_NEXT")
    u.ld_acc(L["V_ECC_BIT"])
    u.sub_imm(1)
    u.st32(L["V_ECC_BIT"])
    u.jmp("SC_LOOP")

    u.label("ECC_SHEND")
    if h_arith:
        if hm_any:
            u.br(C_H_ARITH, "ECC_FPRE", inv=True)
        u.ld_acc(L["V_ECC_SH"])
        u.br(C_Z, "ECC_SV0")
        u.set_i1(L["RAM_ECC_QACC"])
        u.call("SUB_POINT_ADD")
        u.jmp("ECC_FPRE")
        u.label("ECC_SV0")
        u.set_i0(L["RAM_ECC_QACC"])
        u.set_i1(ecc_r(R_QX))
        u.call("SUB_COPY_68")
        u.mov_imm(1)
        u.st32(L["V_ECC_SH"])
        u.jmp("ECC_SHIFT_TOP")

    u.label("ECC_FPRE")
    if h_fault:
        if hm_any:
            u.br(C_H_FAULT, "ECC_AFF", inv=True)
        u.ld_acc(L["V_ECC_BIT"])
        u.add_imm(1)
        u.skip_if(C_Z)
        u.fault()
        u.set_i0(ecc_r(R_QZ))
        u.call("SUB_BIG_IS_ZERO_L")
        u.skip_if(C_Z, inv=True)
        u.fault()

    u.label("ECC_AFF")
    u.mov_imm(FP["TO_AFF"])
    u.call("SUB_FPROG")
    if h_fault:
        if hm_any:
            u.br(C_H_FAULT, "ECC_UNM", inv=True)
        u.mov_imm(FP["W_CHK"])
        u.br(C_ALGO3, "ECC_CRUN", inv=True)
        u.set_i0(ecc_r(R_QX))
        u.call("SUB_BIG_IS_ZERO_L")
        u.skip_if(C_Z, inv=True)
        u.fault()
        u.mov_imm(FP["ED_CHK"])
        u.label("ECC_CRUN")
        u.call("SUB_FPROG")
        u.set_i0(ecc_r(R_T0))
        u.call("SUB_BIG_IS_ZERO_L")
        u.skip_if(C_Z)
        u.fault()

    u.label("ECC_UNM")
    u.set_i0(ecc_r(R_T1) + 1)
    u.set_cnt(15)
    u.call("SUB_MEM_ZERO")
    u.set_i0(ecc_r(R_T1))
    u.mov_imm(1)
    u.st32(0, am=1)
    u.mov_imm(FP["FROM_MONT"])
    u.call("SUB_FPROG")

    u.br(C_ALGO3, "ED_EMIT")
    u.mov_imm(0x04)
    u.emit_acc()
    if h_bool:
        u.mov_imm(0)
        u.st32(L["V_ECC_BMASKED"])
    u.mov_imm(ecc_r(R_QX))
    u.call("SUB_EMIT_BIG_BE")
    u.mov_imm(ecc_r(R_QY))
    u.call("SUB_EMIT_BIG_BE")
    if h_bool:
        u.mov_imm(1)
        u.st32(L["V_ECC_BMASKED"])
    u.mov_imm(L["RAM_ECC_DSCAL"])
    u.call("SUB_EMIT_BIG_BE")
    u.done()

    u.label("ED_EMIT")
    u.set_i0(ecc_r(R_QX))
    u.ld_acc(0, am=1)
    u.and_imm(1)
    u.shl32_imm(7)
    u.set_mulb()
    u.set_i0(ecc_r(R_QY))
    u.ld_byte_i0(31)
    u.or_mulb()
    u.st_byte_i0(31)
    u.set_i0(ecc_r(R_QY))
    u.call("SUB_EMIT_32")
    u.set_i0(L["RAM_SEED"])
    u.call("SUB_EMIT_32")
    u.set_i0(ecc_r(R_QY))
    u.call("SUB_EMIT_32")
    u.done()

    return u.assemble_parcels(ucode_cap)
