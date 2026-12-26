#!/usr/bin/env python3
"""Minimal ELF32 RISC-V RV32IC relaxing linker and EBR hex image builder.

This tool links one relocatable ELF32 RV32IC object file into a flat memory image.
It relaxes call pairs and low-memory LUI+ADDI pairs into compact instructions.
It places .text.entry at 0x0000, followed by .rodata, .bss, and .text.
It also includes an RV32IC emulator that checks output against golden vectors.
"""

import argparse
import struct

# RISC-V relocation codes
R_RISCV_BRANCH = 16
R_RISCV_JAL = 17
R_RISCV_CALL = 18
R_RISCV_CALL_PLT = 19
R_RISCV_PCREL_HI20 = 23
R_RISCV_PCREL_LO12_I = 24
R_RISCV_PCREL_LO12_S = 25
R_RISCV_HI20 = 26
R_RISCV_LO12_I = 27
R_RISCV_LO12_S = 28
R_RISCV_RVC_BRANCH = 44
R_RISCV_RVC_JUMP = 45
R_RISCV_RELAX = 51

SHF_ALLOC = 0x2
SHT_NOBITS = 8
SHT_RELA = 4
SHT_SYMTAB = 2


def sign_ext(val: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (val & (mask - 1)) - (val & mask)


def encode_j(opcode: int, rd: int, imm: int) -> int:
    assert (imm & 1) == 0 and -1048576 <= imm <= 1048574, f"JAL imm out of range: {imm}"
    u = imm & 0x1FFFFF
    b20 = (u >> 20) & 1
    b10_1 = (u >> 1) & 0x3FF
    b11 = (u >> 11) & 1
    b19_12 = (u >> 12) & 0xFF
    return (
        (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | opcode
    )


def encode_b(base_insn: int, imm: int) -> int:
    assert (imm & 1) == 0 and -4096 <= imm <= 4094, f"BRANCH imm out of range: {imm}"
    u = imm & 0x1FFF
    b12 = (u >> 12) & 1
    b10_5 = (u >> 5) & 0x3F
    b4_1 = (u >> 1) & 0xF
    b11 = (u >> 11) & 1
    keep = base_insn & 0x01FFF07F
    return keep | (b12 << 31) | (b10_5 << 25) | (b4_1 << 8) | (b11 << 7)


def encode_cj(funct3: int, imm: int) -> int:
    assert (imm & 1) == 0 and -2048 <= imm <= 2046, f"RVC_JUMP imm out of range: {imm}"
    u = imm & 0xFFF
    offset = (
        (((u >> 11) & 1) << 10)
        | (((u >> 4) & 1) << 9)
        | (((u >> 8) & 3) << 7)
        | (((u >> 10) & 1) << 6)
        | (((u >> 6) & 1) << 5)
        | (((u >> 7) & 1) << 4)
        | (((u >> 1) & 7) << 1)
        | ((u >> 5) & 1)
    )
    return (funct3 << 13) | (offset << 2) | 0b01


def encode_cb(base_insn: int, imm: int) -> int:
    assert (imm & 1) == 0 and -256 <= imm <= 254, f"RVC_BRANCH imm out of range: {imm}"
    u = imm & 0x1FF
    hi = (((u >> 8) & 1) << 2) | ((u >> 3) & 3)
    lo = (((u >> 6) & 3) << 3) | (((u >> 1) & 3) << 1) | ((u >> 5) & 1)
    keep = base_insn & 0xE383
    return keep | (hi << 10) | (lo << 2)


def parse_elf32(data: bytes):
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise ValueError("Expected 32-bit little-endian ELF")
    e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<IIHHHHHH", data, 32
    )
    shdrs = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<10I", data, e_shoff + i * e_shentsize)
        shdrs.append(
            {
                "idx": i,
                "name_off": sh[0],
                "type": sh[1],
                "flags": sh[2],
                "addr": sh[3],
                "offset": sh[4],
                "size": sh[5],
                "link": sh[6],
                "info": sh[7],
                "align": max(sh[8], 1),
                "entsize": sh[9],
            }
        )
    shstr = data[
        shdrs[e_shstrndx]["offset"] : shdrs[e_shstrndx]["offset"]
        + shdrs[e_shstrndx]["size"]
    ]
    for s in shdrs:
        end = shstr.find(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"] : end].decode("utf-8")
        s["bytes"] = (
            b""
            if s["type"] == SHT_NOBITS
            else data[s["offset"] : s["offset"] + s["size"]]
        )

    syms = []
    for s in shdrs:
        if s["type"] == SHT_SYMTAB:
            strtab = shdrs[s["link"]]["bytes"]
            for i in range(0, s["size"], 16):
                st_name, st_val, st_size, st_info, _st_other, st_shndx = (
                    struct.unpack_from("<IIIBBH", s["bytes"], i)
                )
                end = strtab.find(b"\x00", st_name)
                name = strtab[st_name:end].decode("utf-8")
                syms.append(
                    {
                        "name": name,
                        "val": st_val,
                        "size": st_size,
                        "info": st_info,
                        "shndx": st_shndx,
                    }
                )
            break

    relas = {}
    for s in shdrs:
        if s["type"] == SHT_RELA:
            target_sec = s["info"]
            entries = []
            for i in range(0, s["size"], 12):
                r_off, r_info, r_add = struct.unpack_from("<IIi", s["bytes"], i)
                entries.append(
                    {
                        "offset": r_off,
                        "type": r_info & 0xFF,
                        "sym": r_info >> 8,
                        "addend": r_add,
                    }
                )
            relas[target_sec] = entries

    return shdrs, syms, relas


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def link_and_relax(
    elf_bytes: bytes,
    mem_top: int,
    seed_in_regs: bool = False,
    fixed_ws_size: int = 0,
    ws_base: int = 0x0280,
):
    shdrs, syms, relas = parse_elf32(elf_bytes)

    # Check undefined symbols
    for i, sym in enumerate(syms):
        if i > 0 and sym["shndx"] == 0 and sym["name"]:
            raise RuntimeError(f"Undefined symbol in firmware object: {sym['name']}")

    # Place .rodata and .bss before .text so low addresses relax LUI+ADDI to ADDI.
    entry_secs, text_secs, data_secs, bss_secs = [], [], [], []
    for s in shdrs:
        if not (s["flags"] & SHF_ALLOC) or s["size"] == 0:
            continue
        if s["name"] == ".text.entry":
            entry_secs.append(s["idx"])
        elif s["flags"] & 0x4:  # SHF_EXECINSTR
            text_secs.append(s["idx"])
        elif s["type"] == SHT_NOBITS:
            bss_secs.append(s["idx"])
        else:
            data_secs.append(s["idx"])

    ordered = entry_secs + data_secs + bss_secs + text_secs

    # Identify relaxable CALL sites and adjacent LUI+ADDI (HI20+LO12_I) sites per section
    call_sites = {}
    hi20_sites = {}
    for sec_idx in ordered:
        sec_relas = relas.get(sec_idx, [])
        relax_offs = {r["offset"] for r in sec_relas if r["type"] == R_RISCV_RELAX}
        by_off = {}
        for r in sec_relas:
            if r["type"] != R_RISCV_RELAX:
                by_off[r["offset"]] = r
        sites = {}
        hsites = {}
        raw = shdrs[sec_idx]["bytes"]
        for r in sec_relas:
            if (
                r["type"] in (R_RISCV_CALL, R_RISCV_CALL_PLT)
                and r["offset"] in relax_offs
            ):
                insn1 = struct.unpack_from("<I", raw, r["offset"] + 4)[0]
                assert (insn1 & 0x7F) == 0x67, "Expected JALR in CALL pair"
                rd = (insn1 >> 7) & 0x1F
                sites[r["offset"]] = {
                    "len": 8,
                    "rd": rd,
                    "sym": r["sym"],
                    "addend": r["addend"],
                }
            elif r["type"] == R_RISCV_HI20 and (r["offset"] + 4) in by_off:
                r2 = by_off[r["offset"] + 4]
                if (
                    r2["type"] == R_RISCV_LO12_I
                    and r2["sym"] == r["sym"]
                    and r2["addend"] == r["addend"]
                ):
                    i0, i1 = struct.unpack_from("<II", raw, r["offset"])
                    rd0 = (i0 >> 7) & 0x1F
                    rd1 = (i1 >> 7) & 0x1F
                    rs1 = (i1 >> 15) & 0x1F
                    # Safe iff i0 is LUI rd0 and i1 is ADDI rd0, rd0, lo12 (overwriting rd0!)
                    if (
                        (i0 & 0x7F) == 0x37
                        and (i1 & 0x707F) == 0x0013
                        and rd0 != 0
                        and rd1 == rd0
                        and rs1 == rd0
                    ):
                        hsites[r["offset"]] = {
                            "len": 8,
                            "rd": rd0,
                            "sym": r["sym"],
                            "addend": r["addend"],
                        }
        call_sites[sec_idx] = sites
        hi20_sites[sec_idx] = hsites

    def compute_maps():
        """Map original offset in each section -> relaxed offset, plus section base VMAs."""
        sec_maps = {}
        sec_relaxed_size = {}
        for sec_idx in ordered:
            s = shdrs[sec_idx]
            sites = call_sites[sec_idx]
            hsites = hi20_sites[sec_idx]
            if not sites and not hsites:
                sec_maps[sec_idx] = None
                sec_relaxed_size[sec_idx] = s["size"]
                continue
            omap = [0] * (s["size"] + 1)
            cur = 0
            pos = 0
            n = s["size"]
            while pos < n:
                omap[pos] = cur
                if pos in sites:
                    chunk_len = sites[pos]["len"]
                    for k in range(1, 8):
                        if pos + k <= n:
                            omap[pos + k] = cur + min(k, chunk_len)
                    cur += chunk_len
                    pos += 8
                elif pos in hsites:
                    chunk_len = hsites[pos]["len"]
                    for k in range(1, 8):
                        if pos + k <= n:
                            omap[pos + k] = cur + min(k, chunk_len)
                    cur += chunk_len
                    pos += 8
                else:
                    cur += 1
                    pos += 1
            omap[n] = cur
            sec_maps[sec_idx] = omap
            sec_relaxed_size[sec_idx] = cur

        sec_base = {}
        vma = 0
        rom_end = 0
        for sec_idx in ordered:
            s = shdrs[sec_idx]
            align = min(s["align"], 4)
            vma = align_up(vma, align)
            if (
                fixed_ws_size
                and (s["flags"] & 0x4)
                and s["name"] != ".text.entry"
                and vma < ws_base + fixed_ws_size
            ):
                assert vma <= ws_base, (
                    f".entry + .rodata overflowed 0x{ws_base:x} (got 0x{vma:x})"
                )
                vma = ws_base + fixed_ws_size
            sec_base[sec_idx] = vma
            vma += sec_relaxed_size[sec_idx]
            if s["type"] != SHT_NOBITS:
                rom_end = vma
        return sec_base, sec_maps, sec_relaxed_size, rom_end, vma

    def map_off(sec_idx: int, orig_off: int) -> int:
        m = sec_maps[sec_idx]
        return orig_off if m is None else m[orig_off]

    def sym_addr(sym_idx: int) -> int:
        sym = syms[sym_idx]
        shndx = sym["shndx"]
        if shndx == 0xFFF1:  # SHN_ABS
            return sym["val"]
        return sec_base[shndx] + map_off(shndx, sym["val"])

    # Iteratively relax CALL sites (8 -> 4 -> 2 bytes) and LUI+ADDI (8 -> 4 bytes) until fixed point
    while True:
        sec_base, sec_maps, sec_relaxed_size, rom_end, total_end = compute_maps()
        changed = False
        for sec_idx, sites in call_sites.items():
            for off, info in sites.items():
                pc = sec_base[sec_idx] + map_off(sec_idx, off)
                target = sym_addr(info["sym"]) + info["addend"]
                delta = target - pc
                rd = info["rd"]
                if rd in (0, 1) and -2048 <= delta <= 2046:
                    new_len = 2
                elif -1048576 <= delta <= 1048574:
                    new_len = 4
                else:
                    new_len = 8
                if new_len != info["len"]:
                    info["len"] = new_len
                    changed = True
        for _sec_idx, hsites in hi20_sites.items():
            for _off, info in hsites.items():
                target = sym_addr(info["sym"]) + info["addend"]
                new_len = 4 if (0 <= target < 0x0800) else 8
                if new_len != info["len"]:
                    info["len"] = new_len
                    changed = True
        if not changed:
            break

    sec_base, sec_maps, sec_relaxed_size, rom_end, total_end = compute_maps()

    # Materialize relaxed bytes per non-NOBITS section
    sec_bufs = {}
    for sec_idx in ordered:
        s = shdrs[sec_idx]
        if s["type"] == SHT_NOBITS:
            continue
        raw = s["bytes"]
        sites = call_sites[sec_idx]
        hsites = hi20_sites[sec_idx]
        out = bytearray()
        pos = 0
        while pos < len(raw):
            if pos in sites:
                info = sites[pos]
                pc = sec_base[sec_idx] + map_off(sec_idx, pos)
                target = sym_addr(info["sym"]) + info["addend"]
                delta = target - pc
                rd = info["rd"]
                if info["len"] == 2:
                    funct3 = 0b101 if rd == 0 else 0b001  # c.j or c.jal
                    out += struct.pack("<H", encode_cj(funct3, delta))
                elif info["len"] == 4:
                    out += struct.pack("<I", encode_j(0x6F, rd, delta))
                else:
                    out += raw[pos : pos + 8]
                pos += 8
            elif pos in hsites and hsites[pos]["len"] == 4:
                info = hsites[pos]
                target = sym_addr(info["sym"]) + info["addend"]
                assert 0 <= target < 0x0800
                rd = info["rd"]
                out += struct.pack(
                    "<I",
                    ((target & 0xFFF) << 20) | (0 << 15) | (0 << 12) | (rd << 7) | 0x13,
                )
                pos += 8
            else:
                out.append(raw[pos])
                pos += 1
        assert len(out) == sec_relaxed_size[sec_idx]
        sec_bufs[sec_idx] = out

    # Apply remaining relocations
    for sec_idx in ordered:
        if shdrs[sec_idx]["type"] == SHT_NOBITS:
            continue
        buf = sec_bufs[sec_idx]
        sites = call_sites[sec_idx]
        hsites = hi20_sites[sec_idx]
        sec_relas = relas.get(sec_idx, [])

        # Build lookup for PCREL_HI20 targets inside this section
        pcrel_hi_targets = {}
        for r in sec_relas:
            if r["type"] == R_RISCV_PCREL_HI20:
                p_hi = sec_base[sec_idx] + map_off(sec_idx, r["offset"])
                t_hi = sym_addr(r["sym"]) + r["addend"]
                pcrel_hi_targets[p_hi] = t_hi - p_hi

        for r in sec_relas:
            rtype = r["type"]
            if rtype == R_RISCV_RELAX:
                continue
            orig_off = r["offset"]
            if (
                rtype in (R_RISCV_CALL, R_RISCV_CALL_PLT)
                and orig_off in sites
                and sites[orig_off]["len"] < 8
            ):
                continue  # Already emitted as c.j / c.jal / jal
            if (
                rtype == R_RISCV_HI20
                and orig_off in hsites
                and hsites[orig_off]["len"] == 4
            ):
                continue  # Already emitted as 4-byte addi rd, x0, lo12
            if (
                rtype == R_RISCV_LO12_I
                and (orig_off - 4) in hsites
                and hsites[orig_off - 4]["len"] == 4
            ):
                continue  # Covered by relaxed 4-byte addi rd, x0, lo12

            off = map_off(sec_idx, orig_off)
            pc = sec_base[sec_idx] + off
            target = sym_addr(r["sym"]) + r["addend"]

            if rtype in (R_RISCV_CALL, R_RISCV_CALL_PLT):
                val = target - pc
                hi = (val + 0x800) >> 12
                lo = val - (hi << 12)
                i0, i1 = struct.unpack_from("<II", buf, off)
                i0 = (i0 & 0xFFF) | ((hi & 0xFFFFF) << 12)
                i1 = (i1 & 0xFFFFF) | ((lo & 0xFFF) << 20)
                struct.pack_into("<II", buf, off, i0, i1)
            elif rtype == R_RISCV_JAL:
                insn = struct.unpack_from("<I", buf, off)[0]
                rd = (insn >> 7) & 0x1F
                struct.pack_into("<I", buf, off, encode_j(0x6F, rd, target - pc))
            elif rtype == R_RISCV_BRANCH:
                insn = struct.unpack_from("<I", buf, off)[0]
                struct.pack_into("<I", buf, off, encode_b(insn, target - pc))
            elif rtype == R_RISCV_RVC_JUMP:
                insn = struct.unpack_from("<H", buf, off)[0]
                funct3 = (insn >> 13) & 0x7
                struct.pack_into("<H", buf, off, encode_cj(funct3, target - pc))
            elif rtype == R_RISCV_RVC_BRANCH:
                insn = struct.unpack_from("<H", buf, off)[0]
                struct.pack_into("<H", buf, off, encode_cb(insn, target - pc))
            elif rtype == R_RISCV_HI20:
                hi = (target + 0x800) >> 12
                insn = struct.unpack_from("<I", buf, off)[0]
                struct.pack_into(
                    "<I", buf, off, (insn & 0xFFF) | ((hi & 0xFFFFF) << 12)
                )
            elif rtype == R_RISCV_LO12_I:
                hi = (target + 0x800) >> 12
                lo = target - (hi << 12)
                insn = struct.unpack_from("<I", buf, off)[0]
                struct.pack_into(
                    "<I", buf, off, (insn & 0xFFFFF) | ((lo & 0xFFF) << 20)
                )
            elif rtype == R_RISCV_LO12_S:
                hi = (target + 0x800) >> 12
                lo = target - (hi << 12)
                insn = struct.unpack_from("<I", buf, off)[0]
                insn = (
                    (insn & 0x01FFF07F)
                    | (((lo >> 5) & 0x7F) << 25)
                    | ((lo & 0x1F) << 7)
                )
                struct.pack_into("<I", buf, off, insn)
            elif rtype == R_RISCV_PCREL_HI20:
                val = target - pc
                hi = (val + 0x800) >> 12
                insn = struct.unpack_from("<I", buf, off)[0]
                struct.pack_into(
                    "<I", buf, off, (insn & 0xFFF) | ((hi & 0xFFFFF) << 12)
                )
            elif rtype in (R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S):
                # target points to the PCREL_HI20 instruction VMA
                val = pcrel_hi_targets[target]
                hi = (val + 0x800) >> 12
                lo = val - (hi << 12)
                insn = struct.unpack_from("<I", buf, off)[0]
                if rtype == R_RISCV_PCREL_LO12_I:
                    insn = (insn & 0xFFFFF) | ((lo & 0xFFF) << 20)
                else:
                    insn = (
                        (insn & 0x01FFF07F)
                        | (((lo >> 5) & 0x7F) << 25)
                        | ((lo & 0x1F) << 7)
                    )
                struct.pack_into("<I", buf, off, insn)
            else:
                raise RuntimeError(f"Unhandled relocation type {rtype}")

    # Verify executable sections contain no unrelaxed AUIPC (0x17) instructions
    for sec_idx in entry_secs + text_secs:
        buf = sec_bufs[sec_idx]
        pos = 0
        while pos < len(buf):
            hw = buf[pos] | (buf[pos + 1] << 8)
            if (hw & 3) != 3:
                pos += 2
            else:
                insn = struct.unpack_from("<I", buf, pos)[0]
                if (insn & 0x7F) == 0x17:
                    pc_bad = sec_base[sec_idx] + pos
                    raise RuntimeError(
                        f"Unrelaxed AUIPC 0x{insn:08x} at PC=0x{pc_bad:04x}"
                    )
                pos += 4

    # Assemble flat ROM image
    rom = bytearray(rom_end)
    for sec_idx in ordered:
        if shdrs[sec_idx]["type"] != SHT_NOBITS:
            base = sec_base[sec_idx]
            b = sec_bufs[sec_idx]
            rom[base : base + len(b)] = b

    reserve = 128 if seed_in_regs else 160
    stack_top = mem_top - reserve
    bss_bytes = (
        fixed_ws_size if fixed_ws_size else sum(sec_relaxed_size[i] for i in bss_secs)
    )
    code_ro_bytes = total_end - bss_bytes
    stack_avail = stack_top - total_end
    stats = {
        "rom_bytes": code_ro_bytes,
        "image_end": rom_end,
        "bss_end": total_end,
        "bss_bytes": bss_bytes,
        "mem_top": mem_top,
        "stack_top": stack_top,
        "stack_avail": stack_avail,
        "ebrs_total": (mem_top + 511) // 512,
        "rom_ebrs": (code_ro_bytes + 511) // 512,
    }
    if stack_avail < 128:
        raise RuntimeError(
            f"Insufficient stack space ({stack_avail} B) for MEM_TOP=0x{mem_top:x}"
        )
    return bytes(rom), stats


def expand_rvc(c: int) -> int:
    """Expand a 16-bit RV32IC compressed instruction into an equivalent 32-bit RV32I encoding."""
    op = c & 0x3
    f3 = (c >> 13) & 0x7
    if op == 0b00:
        rd_p = ((c >> 2) & 0x7) + 8
        rs1_p = ((c >> 7) & 0x7) + 8
        if f3 == 0b000:  # c.addi4spn
            nzuimm = (
                (((c >> 11) & 0x3) << 4)
                | (((c >> 7) & 0xF) << 6)
                | (((c >> 6) & 1) << 2)
                | (((c >> 5) & 1) << 3)
            )
            assert nzuimm != 0
            return (nzuimm << 20) | (2 << 15) | (0 << 12) | (rd_p << 7) | 0x13
        if f3 == 0b010:  # c.lw
            uimm = (
                (((c >> 10) & 0x7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6)
            )
            return (uimm << 20) | (rs1_p << 15) | (2 << 12) | (rd_p << 7) | 0x03
        if f3 == 0b110:  # c.sw
            uimm = (
                (((c >> 10) & 0x7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6)
            )
            return (
                ((uimm >> 5) << 25)
                | (rd_p << 20)
                | (rs1_p << 15)
                | (2 << 12)
                | ((uimm & 0x1F) << 7)
                | 0x23
            )
    elif op == 0b01:
        rd = (c >> 7) & 0x1F
        if f3 == 0b000:  # c.addi / c.nop
            imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F), 6)
            return ((imm & 0xFFF) << 20) | (rd << 15) | (0 << 12) | (rd << 7) | 0x13
        if f3 in (0b001, 0b101):  # c.jal / c.j
            u = (
                (((c >> 12) & 1) << 11)
                | (((c >> 11) & 1) << 4)
                | (((c >> 9) & 3) << 8)
                | (((c >> 8) & 1) << 10)
                | (((c >> 7) & 1) << 6)
                | (((c >> 6) & 1) << 7)
                | (((c >> 3) & 7) << 1)
                | (((c >> 2) & 1) << 5)
            )
            imm = sign_ext(u, 12)
            link_rd = 1 if f3 == 0b001 else 0
            return encode_j(0x6F, link_rd, imm)
        if f3 == 0b010:  # c.li
            imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F), 6)
            return ((imm & 0xFFF) << 20) | (0 << 15) | (0 << 12) | (rd << 7) | 0x13
        if f3 == 0b011:
            if rd == 2:  # c.addi16sp
                u = (
                    (((c >> 12) & 1) << 9)
                    | (((c >> 6) & 1) << 4)
                    | (((c >> 5) & 1) << 6)
                    | (((c >> 3) & 3) << 7)
                    | (((c >> 2) & 1) << 5)
                )
                imm = sign_ext(u, 10)
                return ((imm & 0xFFF) << 20) | (2 << 15) | (0 << 12) | (2 << 7) | 0x13
            else:  # c.lui
                imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F), 6)
                return ((imm & 0xFFFFF) << 12) | (rd << 7) | 0x37
        if f3 == 0b100:
            f2 = (c >> 10) & 0x3
            rd_p = ((c >> 7) & 0x7) + 8
            rs2_p = ((c >> 2) & 0x7) + 8
            shamt = (((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F)
            if f2 == 0b00:  # c.srli
                return (shamt << 20) | (rd_p << 15) | (5 << 12) | (rd_p << 7) | 0x13
            if f2 == 0b01:  # c.srai
                return (
                    (0x20 << 25)
                    | (shamt << 20)
                    | (rd_p << 15)
                    | (5 << 12)
                    | (rd_p << 7)
                    | 0x13
                )
            if f2 == 0b10:  # c.andi
                imm = sign_ext(shamt, 6)
                return (
                    ((imm & 0xFFF) << 20)
                    | (rd_p << 15)
                    | (7 << 12)
                    | (rd_p << 7)
                    | 0x13
                )
            f1 = (c >> 5) & 0x3
            if f1 == 0b00:  # c.sub
                return (
                    (0x20 << 25)
                    | (rs2_p << 20)
                    | (rd_p << 15)
                    | (0 << 12)
                    | (rd_p << 7)
                    | 0x33
                )
            if f1 == 0b01:  # c.xor
                return (rs2_p << 20) | (rd_p << 15) | (4 << 12) | (rd_p << 7) | 0x33
            if f1 == 0b10:  # c.or
                return (rs2_p << 20) | (rd_p << 15) | (6 << 12) | (rd_p << 7) | 0x33
            if f1 == 0b11:  # c.and
                return (rs2_p << 20) | (rd_p << 15) | (7 << 12) | (rd_p << 7) | 0x33
        if f3 in (0b110, 0b111):  # c.beqz / c.bnez
            rs1_p = ((c >> 7) & 0x7) + 8
            u = (
                (((c >> 12) & 1) << 8)
                | (((c >> 10) & 3) << 3)
                | (((c >> 5) & 3) << 6)
                | (((c >> 3) & 3) << 1)
                | (((c >> 2) & 1) << 5)
            )
            imm = sign_ext(u, 9)
            bf3 = 0 if f3 == 0b110 else 1
            base = (rs1_p << 15) | (bf3 << 12) | 0x63
            return encode_b(base, imm)
    elif op == 0b10:
        rd = (c >> 7) & 0x1F
        rs2 = (c >> 2) & 0x1F
        if f3 == 0b000:  # c.slli
            shamt = (((c >> 12) & 1) << 5) | rs2
            return (shamt << 20) | (rd << 15) | (1 << 12) | (rd << 7) | 0x13
        if f3 == 0b010:  # c.lwsp
            uimm = (
                (((c >> 12) & 1) << 5) | (((c >> 4) & 7) << 2) | (((c >> 2) & 3) << 6)
            )
            return (uimm << 20) | (2 << 15) | (2 << 12) | (rd << 7) | 0x03
        if f3 == 0b100:
            bit12 = (c >> 12) & 1
            if bit12 == 0 and rs2 == 0:  # c.jr
                return (rd << 15) | (0 << 7) | 0x67
            if bit12 == 0:  # c.mv
                return (rs2 << 20) | (0 << 15) | (0 << 12) | (rd << 7) | 0x33
            if bit12 == 1 and rs2 == 0 and rd != 0:  # c.jalr
                return (rd << 15) | (1 << 7) | 0x67
            if bit12 == 1 and rs2 != 0:  # c.add
                return (rs2 << 20) | (rd << 15) | (0 << 12) | (rd << 7) | 0x33
        if f3 == 0b110:  # c.swsp
            uimm = (((c >> 9) & 0xF) << 2) | (((c >> 7) & 3) << 6)
            return (
                ((uimm >> 5) << 25)
                | (rs2 << 20)
                | (2 << 15)
                | (2 << 12)
                | ((uimm & 0x1F) << 7)
                | 0x23
            )
    raise RuntimeError(f"Unsupported RVC instruction 0x{c:04x}")


def verify_rv32ic_emu(
    rom: bytes, mem_top: int, algo: int, golden_path: str, seed_in_regs: bool = False
):
    """Fast RV32IC + MMIO emulator check to prove linked binary correctness."""
    mem = bytearray(mem_top)
    mem[: len(rom)] = rom
    seed_addr = (mem_top - 32) if seed_in_regs else (mem_top - 160)
    for i in range(32):
        mem[seed_addr + i] = (0x42 + i * 17) & 0xFF

    regs = [0] * 32
    pc = 0
    min_sp = mem_top
    op_a = 0
    acc = 0  # 72-bit unsigned
    start_bit = 1
    out = bytearray()
    done = False
    steps = 0

    while not done:
        steps += 1
        if steps > 100_000_000:
            raise RuntimeError("Emulator step limit exceeded")
        hw = mem[pc] | (mem[pc + 1] << 8)
        if (hw & 3) != 3:
            insn = expand_rvc(hw)
            next_pc = pc + 2
        else:
            insn = hw | (mem[pc + 2] << 16) | (mem[pc + 3] << 24)
            next_pc = pc + 4

        opcode = insn & 0x7F
        rd = (insn >> 7) & 0x1F
        f3 = (insn >> 12) & 0x7
        rs1 = (insn >> 15) & 0x1F
        rs2 = (insn >> 20) & 0x1F
        v1 = regs[rs1]
        v2 = regs[rs2]

        if opcode == 0x37:  # LUI
            if rd:
                regs[rd] = insn & 0xFFFFF000
        elif opcode == 0x17:  # AUIPC
            if rd:
                regs[rd] = (pc + (insn & 0xFFFFF000)) & 0xFFFFFFFF
        elif opcode == 0x6F:  # JAL
            u = (
                (((insn >> 31) & 1) << 20)
                | (((insn >> 12) & 0xFF) << 12)
                | (((insn >> 20) & 1) << 11)
                | (((insn >> 21) & 0x3FF) << 1)
            )
            if rd:
                regs[rd] = next_pc
            next_pc = (pc + sign_ext(u, 21)) & 0xFFFFFFFF
        elif opcode == 0x67:  # JALR
            imm = sign_ext(insn >> 20, 12)
            t = (v1 + imm) & 0xFFFFFFFE
            if rd:
                regs[rd] = next_pc
            next_pc = t
        elif opcode == 0x63:  # BRANCH
            u = (
                (((insn >> 31) & 1) << 12)
                | (((insn >> 7) & 1) << 11)
                | (((insn >> 25) & 0x3F) << 5)
                | (((insn >> 8) & 0xF) << 1)
            )
            take = (
                (f3 == 0 and v1 == v2)
                or (f3 == 1 and v1 != v2)
                or (f3 == 4 and sign_ext(v1, 32) < sign_ext(v2, 32))
                or (f3 == 5 and sign_ext(v1, 32) >= sign_ext(v2, 32))
                or (f3 == 6 and v1 < v2)
                or (f3 == 7 and v1 >= v2)
            )
            if take:
                next_pc = (pc + sign_ext(u, 13)) & 0xFFFFFFFF
        elif opcode == 0x03:  # LOAD
            addr = (v1 + sign_ext(insn >> 20, 12)) & 0xFFFFFFFF
            if addr >= 0x4000:
                off = addr & 0x1F
                if off == 0x00:
                    val = (start_bit << 3) | (algo & 7)
                elif off == 0x08:
                    val = acc & 0xFFFFFFFF
                elif off == 0x0C:
                    val = (acc >> 32) & 0xFFFFFFFF
                elif off == 0x10:
                    val = acc & 0xFFFFFFFF
                    acc >>= 32
                else:
                    raise RuntimeError(f"Bad MMIO read 0x{addr:x}")
            else:
                if f3 == 0:
                    val = sign_ext(mem[addr], 8) & 0xFFFFFFFF
                elif f3 == 1:
                    val = sign_ext(mem[addr] | (mem[addr + 1] << 8), 16) & 0xFFFFFFFF
                elif f3 == 2:
                    val = struct.unpack_from("<I", mem, addr)[0]
                elif f3 == 4:
                    val = mem[addr]
                elif f3 == 5:
                    val = mem[addr] | (mem[addr + 1] << 8)
                else:
                    raise RuntimeError(f"Bad load f3={f3}")
            if rd:
                regs[rd] = val
        elif opcode == 0x23:  # STORE
            imm = sign_ext(((insn >> 25) << 5) | ((insn >> 7) & 0x1F), 12)
            addr = (v1 + imm) & 0xFFFFFFFF
            if addr >= 0x4000:
                off = addr & 0x1F
                if off == 0x00:
                    if v2 & 0x100:
                        out.append(v2 & 0xFF)
                    if v2 & 0x200:
                        start_bit = 0
                        done = True
                elif off == 0x04:
                    amt = v2 & 63
                    v64 = acc & 0xFFFFFFFFFFFFFFFF
                    if amt:
                        v64 = ((v64 << amt) | (v64 >> (64 - amt))) & 0xFFFFFFFFFFFFFFFF
                    acc = (acc & ~0xFFFFFFFFFFFFFFFF) | v64
                elif off == 0x08:
                    op_a = v2
                elif off == 0x0C:
                    acc = v2
                elif off == 0x10:
                    acc = (acc & 0xFFFFFFFF) | ((v2 & 0xFFFFFFFF) << 32)
                elif off == 0x14:
                    acc = (acc + op_a * v2) & ((1 << 72) - 1)
                elif off == 0x18:
                    acc = (acc + ((op_a * v2) << 1)) & ((1 << 72) - 1)
                elif off == 0x1C:
                    prod = sign_ext(op_a, 32) * sign_ext(v2, 32)
                    k = sign_ext(((prod & 0xFFFFFFFF) * 58728449) & 0xFFFFFFFF, 32)
                    km = k * 8380417
                    res = ((prod >> 32) - (km >> 32)) & 0xFFFFFFFF
                    acc = (acc & ~0xFFFFFFFF) | res
                else:
                    raise RuntimeError(f"Bad MMIO write 0x{addr:x}")
            else:
                if f3 == 0:
                    mem[addr] = v2 & 0xFF
                elif f3 == 1:
                    struct.pack_into("<H", mem, addr, v2 & 0xFFFF)
                elif f3 == 2:
                    struct.pack_into("<I", mem, addr, v2)
                else:
                    raise RuntimeError(f"Bad store f3={f3}")
        elif opcode in (0x13, 0x33):
            is_reg = opcode == 0x33
            b = v2 if is_reg else (sign_ext(insn >> 20, 12) & 0xFFFFFFFF)
            f7 = (insn >> 25) & 0x7F
            if f3 == 0:
                val = (
                    (v1 - b) & 0xFFFFFFFF
                    if (is_reg and (f7 & 0x20))
                    else (v1 + b) & 0xFFFFFFFF
                )
            elif f3 == 1:
                val = (v1 << (b & 31)) & 0xFFFFFFFF
            elif f3 == 2:
                val = 1 if sign_ext(v1, 32) < sign_ext(b, 32) else 0
            elif f3 == 3:
                val = 1 if v1 < b else 0
            elif f3 == 4:
                val = v1 ^ b
            elif f3 == 5:
                sh = b & 31
                val = sign_ext(v1, 32) >> sh & 4294967295 if f7 & 32 else v1 >> sh
            elif f3 == 6:
                val = v1 | b
            elif f3 == 7:
                val = v1 & b
            if rd:
                regs[rd] = val
        else:
            raise RuntimeError(f"Unsupported opcode 0x{opcode:02x} at PC=0x{pc:x}")

        if pc >= 0x0A and regs[2] != 0 and regs[2] < min_sp:
            min_sp = regs[2]
        pc = next_pc

    with open(golden_path) as f:
        exp = bytes(int(tok, 16) for tok in f.read().split())
    stack_top_val = (mem_top - 128) if seed_in_regs else (mem_top - 160)
    if bytes(out) != exp:
        first_bad = next(
            (i for i, (a, b) in enumerate(zip(out, exp, strict=False)) if a != b),
            min(len(out), len(exp)),
        )
        used_stack = stack_top_val - min_sp
        raise RuntimeError(
            f"Golden mismatch for algo {algo} at byte {first_bad} "
            f"(got 0x{out[first_bad]:02x} exp 0x{exp[first_bad]:02x}, len {len(out)}/{len(exp)}, peak_stack={used_stack} B)"
        )
    used_stack = stack_top_val - min_sp
    print(
        f"EMU PASS algo {algo}: {len(out)} B bit-exact in {steps} insns (peak stack = {used_stack} B)"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_elf")
    ap.add_argument("output_hex")
    ap.add_argument("--mem-top", type=lambda x: int(x, 0), default=0x2400)
    ap.add_argument("--word-bits", type=int, choices=(16, 32), default=32)
    ap.add_argument("--pad-to-mem-top", action="store_true")
    ap.add_argument("--seed-in-regs", action="store_true")
    ap.add_argument("--fixed-ws-size", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--ws-base", type=lambda x: int(x, 0), default=0x0280)
    ap.add_argument("--verify-algo", type=int, default=None)
    ap.add_argument("--golden", type=str, default=None)
    args = ap.parse_args()

    with open(args.input_elf, "rb") as f:
        rom, stats = link_and_relax(
            f.read(), args.mem_top, args.seed_in_regs, args.fixed_ws_size, args.ws_base
        )

    print(
        f"Linked CODE+RO={stats['rom_bytes']} B, BSS={stats['bss_bytes']} B "
        f"(end=0x{stats['bss_end']:04x}), stack_avail={stats['stack_avail']} B, "
        f"MEM_TOP=0x{stats['mem_top']:04x} ({stats['ebrs_total']} EBRs)"
    )

    if args.verify_algo is not None:
        verify_rv32ic_emu(
            rom, args.mem_top, args.verify_algo, args.golden, args.seed_in_regs
        )

    total_len = (
        args.mem_top if args.pad_to_mem_top else align_up(len(rom), args.word_bits // 8)
    )
    img = rom.ljust(total_len, b"\x00")
    step = args.word_bits // 8
    fmt = "<H" if step == 2 else "<I"
    wfmt = "{:04x}\n" if step == 2 else "{:08x}\n"
    with open(args.output_hex, "w") as out:
        for i in range(0, len(img), step):
            (w,) = struct.unpack_from(fmt, img, i)
            out.write(wfmt.format(w))


if __name__ == "__main__":
    main()
