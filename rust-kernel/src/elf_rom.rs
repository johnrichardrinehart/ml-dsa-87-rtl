//! ELF32 RV32IC relaxing linker, RV32IC emulator, and EBR hex image builder.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const R_RISCV_BRANCH: u32 = 16;
const R_RISCV_JAL: u32 = 17;
const R_RISCV_CALL: u32 = 18;
const R_RISCV_CALL_PLT: u32 = 19;
const R_RISCV_PCREL_HI20: u32 = 23;
const R_RISCV_PCREL_LO12_I: u32 = 24;
const R_RISCV_PCREL_LO12_S: u32 = 25;
const R_RISCV_HI20: u32 = 26;
const R_RISCV_LO12_I: u32 = 27;
const R_RISCV_LO12_S: u32 = 28;
const R_RISCV_RVC_BRANCH: u32 = 44;
const R_RISCV_RVC_JUMP: u32 = 45;
const R_RISCV_RELAX: u32 = 51;

const SHF_ALLOC: u32 = 0x2;
const SHF_EXECINSTR: u32 = 0x4;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHN_ABS: u16 = 0xFFF1;

const MASK_72: u128 = (1u128 << 72) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomStats {
    pub rom_bytes: usize,
    pub image_end: usize,
    pub bss_end: usize,
    pub bss_bytes: usize,
    pub mem_top: usize,
    pub stack_top: usize,
    pub stack_avail: usize,
    pub ebrs_total: usize,
    pub rom_ebrs: usize,
}

struct RawShdr {
    name_off: usize,
    sh_type: u32,
    flags: u32,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
    align: usize,
}

struct SectionHeader {
    idx: usize,
    name: String,
    sh_type: u32,
    flags: u32,
    size: usize,
    link: usize,
    info: usize,
    align: usize,
    bytes: Vec<u8>,
}

struct ElfSym {
    name: String,
    val: usize,
    shndx: u16,
}

#[derive(Clone, Copy)]
struct ElfRela {
    offset: usize,
    rtype: u32,
    sym: usize,
    addend: i64,
}

#[derive(Clone, Copy)]
struct RelaxSite {
    len: usize,
    rd: u32,
    sym: usize,
    addend: i64,
}

type RelaxMap = BTreeMap<usize, BTreeMap<usize, RelaxSite>>;

#[inline]
const fn i64_low_u32(val: i64) -> u32 {
    let bytes = val.to_le_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
const fn i64_low_u16(val: i64) -> u16 {
    let bytes = val.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn sign_ext(val: u64, bits: u32) -> i64 {
    let mask = 1u64 << (bits - 1);
    i64::try_from(val & (mask - 1)).unwrap() - i64::try_from(val & mask).unwrap()
}

#[inline]
fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

fn encode_j(opcode: u32, rd: u32, imm: i64) -> u32 {
    assert!(
        (imm & 1) == 0 && (-1_048_576..=1_048_574).contains(&imm),
        "JAL imm out of range: {imm}"
    );
    let u = i64_low_u32(imm) & 0x1F_FFFF;
    let b20 = (u >> 20) & 1;
    let b10_1 = (u >> 1) & 0x3FF;
    let b11 = (u >> 11) & 1;
    let b19_12 = (u >> 12) & 0xFF;
    (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | opcode
}

fn encode_b(base_insn: u32, imm: i64) -> u32 {
    assert!(
        (imm & 1) == 0 && (-4096..=4094).contains(&imm),
        "BRANCH imm out of range: {imm}"
    );
    let u = i64_low_u32(imm) & 0x1FFF;
    let b12 = (u >> 12) & 1;
    let b10_5 = (u >> 5) & 0x3F;
    let b4_1 = (u >> 1) & 0xF;
    let b11 = (u >> 11) & 1;
    let keep = base_insn & 0x01FF_F07F;
    keep | (b12 << 31) | (b10_5 << 25) | (b4_1 << 8) | (b11 << 7)
}

fn encode_cj(funct3: u16, imm: i64) -> u16 {
    assert!(
        (imm & 1) == 0 && (-2048..=2046).contains(&imm),
        "RVC_JUMP imm out of range: {imm}"
    );
    let u = i64_low_u16(imm) & 0xFFF;
    let offset = (((u >> 11) & 1) << 10)
        | (((u >> 4) & 1) << 9)
        | (((u >> 8) & 3) << 7)
        | (((u >> 10) & 1) << 6)
        | (((u >> 6) & 1) << 5)
        | (((u >> 7) & 1) << 4)
        | (((u >> 1) & 7) << 1)
        | ((u >> 5) & 1);
    (funct3 << 13) | (offset << 2) | 0b01
}

fn encode_cb(base_insn: u16, imm: i64) -> u16 {
    assert!(
        (imm & 1) == 0 && (-256..=254).contains(&imm),
        "RVC_BRANCH imm out of range: {imm}"
    );
    let u = i64_low_u16(imm) & 0x1FF;
    let hi = (((u >> 8) & 1) << 2) | ((u >> 3) & 3);
    let lo = (((u >> 6) & 3) << 3) | (((u >> 1) & 3) << 1) | ((u >> 5) & 1);
    let keep = base_insn & 0xE383;
    keep | (hi << 10) | (lo << 2)
}

fn read_cstr(tab: &[u8], off: usize) -> String {
    let rest = &tab[off..];
    let end = rest
        .iter()
        .position(|&b| b == 0)
        .expect("Unterminated string in ELF string table");
    std::str::from_utf8(&rest[..end])
        .expect("Invalid UTF-8 in ELF string table")
        .to_string()
}

fn parse_elf32(
    data: &[u8],
) -> (
    Vec<SectionHeader>,
    Vec<ElfSym>,
    BTreeMap<usize, Vec<ElfRela>>,
) {
    assert!(
        data.len() >= 52 && &data[..4] == b"\x7fELF" && data[4] == 1 && data[5] == 1,
        "Expected 32-bit little-endian ELF"
    );
    let e_shoff = read_u32_le(data, 32) as usize;
    let e_shentsize = read_u16_le(data, 46) as usize;
    let e_shnum = read_u16_le(data, 48) as usize;
    let e_shstrndx = read_u16_le(data, 50) as usize;

    let mut raw_shdrs = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        raw_shdrs.push(RawShdr {
            name_off: read_u32_le(data, base) as usize,
            sh_type: read_u32_le(data, base + 4),
            flags: read_u32_le(data, base + 8),
            offset: read_u32_le(data, base + 16) as usize,
            size: read_u32_le(data, base + 20) as usize,
            link: read_u32_le(data, base + 24) as usize,
            info: read_u32_le(data, base + 28) as usize,
            align: (read_u32_le(data, base + 32) as usize).max(1),
        });
    }

    let shstr_hdr = &raw_shdrs[e_shstrndx];
    let shstr = &data[shstr_hdr.offset..shstr_hdr.offset + shstr_hdr.size];

    let mut shdrs = Vec::with_capacity(e_shnum);
    for (i, r) in raw_shdrs.iter().enumerate() {
        let name = read_cstr(shstr, r.name_off);
        let bytes = if r.sh_type == SHT_NOBITS {
            Vec::new()
        } else {
            data[r.offset..r.offset + r.size].to_vec()
        };
        shdrs.push(SectionHeader {
            idx: i,
            name,
            sh_type: r.sh_type,
            flags: r.flags,
            size: r.size,
            link: r.link,
            info: r.info,
            align: r.align,
            bytes,
        });
    }

    let mut syms = Vec::new();
    for s in &shdrs {
        if s.sh_type == SHT_SYMTAB {
            let strtab = &shdrs[s.link].bytes;
            for i in (0..s.size).step_by(16) {
                let st_name = read_u32_le(&s.bytes, i) as usize;
                let st_val = read_u32_le(&s.bytes, i + 4) as usize;
                let st_shndx = read_u16_le(&s.bytes, i + 14);
                let name = read_cstr(strtab, st_name);
                syms.push(ElfSym {
                    name,
                    val: st_val,
                    shndx: st_shndx,
                });
            }
            break;
        }
    }

    let mut relas = BTreeMap::new();
    for s in &shdrs {
        if s.sh_type == SHT_RELA {
            let target_sec = s.info;
            let mut entries = Vec::with_capacity(s.size / 12);
            for i in (0..s.size).step_by(12) {
                let r_off = read_u32_le(&s.bytes, i) as usize;
                let r_info = read_u32_le(&s.bytes, i + 4);
                let r_add = i64::from(read_i32_le(&s.bytes, i + 8));
                entries.push(ElfRela {
                    offset: r_off,
                    rtype: r_info & 0xFF,
                    sym: (r_info >> 8) as usize,
                    addend: r_add,
                });
            }
            relas.insert(target_sec, entries);
        }
    }

    (shdrs, syms, relas)
}

struct LayoutMaps {
    sec_base: BTreeMap<usize, usize>,
    sec_maps: BTreeMap<usize, Option<Vec<usize>>>,
    sec_relaxed_size: BTreeMap<usize, usize>,
    rom_end: usize,
    total_end: usize,
}

impl LayoutMaps {
    fn map_off(&self, sec_idx: usize, orig_off: usize) -> usize {
        match &self.sec_maps[&sec_idx] {
            None => orig_off,
            Some(m) => m[orig_off],
        }
    }

    fn pc_at(&self, sec_idx: usize, orig_off: usize) -> i64 {
        i64::try_from(self.sec_base[&sec_idx] + self.map_off(sec_idx, orig_off)).unwrap()
    }

    fn sym_addr(&self, syms: &[ElfSym], sym_idx: usize) -> i64 {
        let sym = &syms[sym_idx];
        if sym.shndx == SHN_ABS {
            return i64::try_from(sym.val).unwrap();
        }
        let shndx = usize::from(sym.shndx);
        i64::try_from(self.sec_base[&shndx] + self.map_off(shndx, sym.val)).unwrap()
    }
}

fn compute_maps(
    ordered: &[usize],
    shdrs: &[SectionHeader],
    call_sites: &RelaxMap,
    hi20_sites: &RelaxMap,
    fixed_ws_size: usize,
    ws_base: usize,
) -> LayoutMaps {
    let mut sec_maps = BTreeMap::new();
    let mut sec_relaxed_size = BTreeMap::new();

    for &sec_idx in ordered {
        let s = &shdrs[sec_idx];
        let sites = &call_sites[&sec_idx];
        let hsites = &hi20_sites[&sec_idx];
        if sites.is_empty() && hsites.is_empty() {
            sec_maps.insert(sec_idx, None);
            sec_relaxed_size.insert(sec_idx, s.size);
            continue;
        }
        let n = s.size;
        let mut omap = vec![0usize; n + 1];
        let mut cur = 0usize;
        let mut pos = 0usize;
        while pos < n {
            omap[pos] = cur;
            if let Some(site) = sites.get(&pos) {
                let chunk_len = site.len;
                for k in 1..8 {
                    if pos + k <= n {
                        omap[pos + k] = cur + k.min(chunk_len);
                    }
                }
                cur += chunk_len;
                pos += 8;
            } else if let Some(hsite) = hsites.get(&pos) {
                let chunk_len = hsite.len;
                for k in 1..8 {
                    if pos + k <= n {
                        omap[pos + k] = cur + k.min(chunk_len);
                    }
                }
                cur += chunk_len;
                pos += 8;
            } else {
                cur += 1;
                pos += 1;
            }
        }
        omap[n] = cur;
        sec_maps.insert(sec_idx, Some(omap));
        sec_relaxed_size.insert(sec_idx, cur);
    }

    let mut sec_base = BTreeMap::new();
    let mut vma = 0usize;
    let mut rom_end = 0usize;
    for &sec_idx in ordered {
        let s = &shdrs[sec_idx];
        let align = s.align.min(4);
        vma = align_up(vma, align);
        if fixed_ws_size != 0
            && (s.flags & SHF_EXECINSTR) != 0
            && s.name != ".text.entry"
            && vma < ws_base + fixed_ws_size
        {
            assert!(
                vma <= ws_base,
                ".entry + .rodata overflowed 0x{ws_base:x} (got 0x{vma:x})"
            );
            vma = ws_base + fixed_ws_size;
        }
        sec_base.insert(sec_idx, vma);
        vma += sec_relaxed_size[&sec_idx];
        if s.sh_type != SHT_NOBITS {
            rom_end = vma;
        }
    }

    LayoutMaps {
        sec_base,
        sec_maps,
        sec_relaxed_size,
        rom_end,
        total_end: vma,
    }
}

fn collect_relax_sites(
    ordered: &[usize],
    shdrs: &[SectionHeader],
    relas: &BTreeMap<usize, Vec<ElfRela>>,
) -> (RelaxMap, RelaxMap) {
    let mut call_sites: RelaxMap = BTreeMap::new();
    let mut hi20_sites: RelaxMap = BTreeMap::new();
    let empty_relas = Vec::new();

    for &sec_idx in ordered {
        let sec_relas = relas.get(&sec_idx).unwrap_or(&empty_relas);
        let relax_offs: BTreeSet<usize> = sec_relas
            .iter()
            .filter(|r| r.rtype == R_RISCV_RELAX)
            .map(|r| r.offset)
            .collect();
        let mut by_off: BTreeMap<usize, ElfRela> = BTreeMap::new();
        for &r in sec_relas {
            if r.rtype != R_RISCV_RELAX {
                by_off.insert(r.offset, r);
            }
        }
        let mut sites = BTreeMap::new();
        let mut hsites = BTreeMap::new();
        let raw = &shdrs[sec_idx].bytes;

        for &r in sec_relas {
            if (r.rtype == R_RISCV_CALL || r.rtype == R_RISCV_CALL_PLT)
                && relax_offs.contains(&r.offset)
            {
                let insn1 = read_u32_le(raw, r.offset + 4);
                assert_eq!(insn1 & 0x7F, 0x67, "Expected JALR in CALL pair");
                let rd = (insn1 >> 7) & 0x1F;
                sites.insert(
                    r.offset,
                    RelaxSite {
                        len: 8,
                        rd,
                        sym: r.sym,
                        addend: r.addend,
                    },
                );
            } else if r.rtype == R_RISCV_HI20 {
                if let Some(r2) = by_off.get(&(r.offset + 4)) {
                    if r2.rtype == R_RISCV_LO12_I && r2.sym == r.sym && r2.addend == r.addend {
                        let i0 = read_u32_le(raw, r.offset);
                        let i1 = read_u32_le(raw, r.offset + 4);
                        let rd0 = (i0 >> 7) & 0x1F;
                        let rd1 = (i1 >> 7) & 0x1F;
                        let rs1 = (i1 >> 15) & 0x1F;
                        if (i0 & 0x7F) == 0x37
                            && (i1 & 0x707F) == 0x0013
                            && rd0 != 0
                            && rd1 == rd0
                            && rs1 == rd0
                        {
                            hsites.insert(
                                r.offset,
                                RelaxSite {
                                    len: 8,
                                    rd: rd0,
                                    sym: r.sym,
                                    addend: r.addend,
                                },
                            );
                        }
                    }
                }
            }
        }
        call_sites.insert(sec_idx, sites);
        hi20_sites.insert(sec_idx, hsites);
    }
    (call_sites, hi20_sites)
}

fn relax_until_stable(
    ordered: &[usize],
    shdrs: &[SectionHeader],
    syms: &[ElfSym],
    call_sites: &mut RelaxMap,
    hi20_sites: &mut RelaxMap,
    fixed_ws_size: usize,
    ws_base: usize,
) -> LayoutMaps {
    loop {
        let maps = compute_maps(
            ordered,
            shdrs,
            call_sites,
            hi20_sites,
            fixed_ws_size,
            ws_base,
        );
        let mut changed = false;

        for (&sec_idx, sites) in call_sites.iter_mut() {
            for (&off, info) in sites.iter_mut() {
                let pc = maps.pc_at(sec_idx, off);
                let target = maps.sym_addr(syms, info.sym) + info.addend;
                let delta = target - pc;
                let new_len = if (info.rd == 0 || info.rd == 1) && (-2048..=2046).contains(&delta) {
                    2
                } else if (-1_048_576..=1_048_574).contains(&delta) {
                    4
                } else {
                    8
                };
                if new_len != info.len {
                    info.len = new_len;
                    changed = true;
                }
            }
        }

        for hsites in hi20_sites.values_mut() {
            for info in hsites.values_mut() {
                let target = maps.sym_addr(syms, info.sym) + info.addend;
                let new_len = if (0..0x0800).contains(&target) { 4 } else { 8 };
                if new_len != info.len {
                    info.len = new_len;
                    changed = true;
                }
            }
        }

        if !changed {
            return compute_maps(
                ordered,
                shdrs,
                call_sites,
                hi20_sites,
                fixed_ws_size,
                ws_base,
            );
        }
    }
}

fn materialize_relaxed_sections(
    ordered: &[usize],
    shdrs: &[SectionHeader],
    syms: &[ElfSym],
    maps: &LayoutMaps,
    call_sites: &RelaxMap,
    hi20_sites: &RelaxMap,
) -> BTreeMap<usize, Vec<u8>> {
    let mut sec_bufs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for &sec_idx in ordered {
        let s = &shdrs[sec_idx];
        if s.sh_type == SHT_NOBITS {
            continue;
        }
        let raw = &s.bytes;
        let sites = &call_sites[&sec_idx];
        let hsites = &hi20_sites[&sec_idx];
        let mut out = Vec::with_capacity(maps.sec_relaxed_size[&sec_idx]);
        let mut pos = 0usize;
        while pos < raw.len() {
            if let Some(info) = sites.get(&pos) {
                let pc = maps.pc_at(sec_idx, pos);
                let target = maps.sym_addr(syms, info.sym) + info.addend;
                let delta = target - pc;
                if info.len == 2 {
                    let funct3: u16 = if info.rd == 0 { 0b101 } else { 0b001 };
                    out.extend_from_slice(&encode_cj(funct3, delta).to_le_bytes());
                } else if info.len == 4 {
                    out.extend_from_slice(&encode_j(0x6F, info.rd, delta).to_le_bytes());
                } else {
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                pos += 8;
            } else if let Some(info) = hsites.get(&pos).filter(|h| h.len == 4) {
                let target = maps.sym_addr(syms, info.sym) + info.addend;
                assert!((0..0x0800).contains(&target));
                let insn = ((i64_low_u32(target) & 0xFFF) << 20) | (info.rd << 7) | 0x13;
                out.extend_from_slice(&insn.to_le_bytes());
                pos += 8;
            } else {
                out.push(raw[pos]);
                pos += 1;
            }
        }
        assert_eq!(out.len(), maps.sec_relaxed_size[&sec_idx]);
        sec_bufs.insert(sec_idx, out);
    }
    sec_bufs
}

fn apply_section_relocations(
    sec_idx: usize,
    buf: &mut [u8],
    sec_relas: &[ElfRela],
    syms: &[ElfSym],
    maps: &LayoutMaps,
    sites: &BTreeMap<usize, RelaxSite>,
    hsites: &BTreeMap<usize, RelaxSite>,
) {
    let mut pcrel_hi_targets: BTreeMap<i64, i64> = BTreeMap::new();
    for r in sec_relas {
        if r.rtype == R_RISCV_PCREL_HI20 {
            let p_hi = maps.pc_at(sec_idx, r.offset);
            let t_hi = maps.sym_addr(syms, r.sym) + r.addend;
            pcrel_hi_targets.insert(p_hi, t_hi - p_hi);
        }
    }

    for r in sec_relas {
        let rtype = r.rtype;
        if rtype == R_RISCV_RELAX {
            continue;
        }
        let orig_off = r.offset;
        let relaxed_call = (rtype == R_RISCV_CALL || rtype == R_RISCV_CALL_PLT)
            && sites.get(&orig_off).is_some_and(|s| s.len < 8);
        let relaxed_hi20 =
            rtype == R_RISCV_HI20 && hsites.get(&orig_off).is_some_and(|h| h.len == 4);
        let relaxed_lo12 = rtype == R_RISCV_LO12_I
            && orig_off >= 4
            && hsites.get(&(orig_off - 4)).is_some_and(|h| h.len == 4);
        if relaxed_call || relaxed_hi20 || relaxed_lo12 {
            continue;
        }

        let off = maps.map_off(sec_idx, orig_off);
        let pc = i64::try_from(maps.sec_base[&sec_idx] + off).unwrap();
        let target = maps.sym_addr(syms, r.sym) + r.addend;
        patch_single_reloc(buf, rtype, off, pc, target, &pcrel_hi_targets);
    }
}

fn patch_single_reloc(
    buf: &mut [u8],
    rtype: u32,
    off: usize,
    pc: i64,
    target: i64,
    pcrel_hi_targets: &BTreeMap<i64, i64>,
) {
    match rtype {
        R_RISCV_CALL | R_RISCV_CALL_PLT => {
            let val = target - pc;
            let hi = (val + 0x800) >> 12;
            let lo = val - (hi << 12);
            let i0 = (read_u32_le(buf, off) & 0xFFF) | ((i64_low_u32(hi) & 0xF_FFFF) << 12);
            let i1 = (read_u32_le(buf, off + 4) & 0xF_FFFF) | ((i64_low_u32(lo) & 0xFFF) << 20);
            write_u32_le(buf, off, i0);
            write_u32_le(buf, off + 4, i1);
        }
        R_RISCV_JAL => {
            let insn = read_u32_le(buf, off);
            let rd = (insn >> 7) & 0x1F;
            write_u32_le(buf, off, encode_j(0x6F, rd, target - pc));
        }
        R_RISCV_BRANCH => {
            let insn = read_u32_le(buf, off);
            write_u32_le(buf, off, encode_b(insn, target - pc));
        }
        R_RISCV_RVC_JUMP => {
            let insn = read_u16_le(buf, off);
            write_u16_le(buf, off, encode_cj((insn >> 13) & 0x7, target - pc));
        }
        R_RISCV_RVC_BRANCH => {
            let insn = read_u16_le(buf, off);
            write_u16_le(buf, off, encode_cb(insn, target - pc));
        }
        R_RISCV_HI20 => {
            let hi = (target + 0x800) >> 12;
            let insn = read_u32_le(buf, off);
            write_u32_le(
                buf,
                off,
                (insn & 0xFFF) | ((i64_low_u32(hi) & 0xF_FFFF) << 12),
            );
        }
        R_RISCV_LO12_I => {
            let hi = (target + 0x800) >> 12;
            let lo = target - (hi << 12);
            let insn = read_u32_le(buf, off);
            write_u32_le(
                buf,
                off,
                (insn & 0xF_FFFF) | ((i64_low_u32(lo) & 0xFFF) << 20),
            );
        }
        R_RISCV_LO12_S => {
            let hi = (target + 0x800) >> 12;
            let lo_u = i64_low_u32(target - (hi << 12));
            let insn = read_u32_le(buf, off);
            let patched =
                (insn & 0x01FF_F07F) | (((lo_u >> 5) & 0x7F) << 25) | ((lo_u & 0x1F) << 7);
            write_u32_le(buf, off, patched);
        }
        R_RISCV_PCREL_HI20 => {
            let val = target - pc;
            let hi = (val + 0x800) >> 12;
            let insn = read_u32_le(buf, off);
            write_u32_le(
                buf,
                off,
                (insn & 0xFFF) | ((i64_low_u32(hi) & 0xF_FFFF) << 12),
            );
        }
        R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
            let val = *pcrel_hi_targets
                .get(&target)
                .unwrap_or_else(|| panic!("Missing PCREL_HI20 at 0x{target:x}"));
            let hi = (val + 0x800) >> 12;
            let lo_u = i64_low_u32(val - (hi << 12));
            let insn = read_u32_le(buf, off);
            let patched = if rtype == R_RISCV_PCREL_LO12_I {
                (insn & 0xF_FFFF) | ((lo_u & 0xFFF) << 20)
            } else {
                (insn & 0x01FF_F07F) | (((lo_u >> 5) & 0x7F) << 25) | ((lo_u & 0x1F) << 7)
            };
            write_u32_le(buf, off, patched);
        }
        _ => panic!("Unhandled relocation type {rtype}"),
    }
}

fn assert_no_unrelaxed_auipc<'a>(
    exec_secs: impl Iterator<Item = &'a usize>,
    sec_bufs: &BTreeMap<usize, Vec<u8>>,
    maps: &LayoutMaps,
) {
    for &sec_idx in exec_secs {
        let buf = &sec_bufs[&sec_idx];
        let mut pos = 0usize;
        while pos < buf.len() {
            let hw = read_u16_le(buf, pos);
            if (hw & 3) == 3 {
                let insn = read_u32_le(buf, pos);
                if (insn & 0x7F) == 0x17 {
                    let pc_bad = maps.sec_base[&sec_idx] + pos;
                    panic!("Unrelaxed AUIPC 0x{insn:08x} at PC=0x{pc_bad:04x}");
                }
                pos += 4;
            } else {
                pos += 2;
            }
        }
    }
}

fn classify_alloc_sections(shdrs: &[SectionHeader]) -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    let mut entry_secs = Vec::new();
    let mut text_secs = Vec::new();
    let mut data_secs = Vec::new();
    let mut bss_secs = Vec::new();
    for s in shdrs {
        if (s.flags & SHF_ALLOC) == 0 || s.size == 0 {
            continue;
        }
        if s.name == ".text.entry" {
            entry_secs.push(s.idx);
        } else if (s.flags & SHF_EXECINSTR) != 0 {
            text_secs.push(s.idx);
        } else if s.sh_type == SHT_NOBITS {
            bss_secs.push(s.idx);
        } else {
            data_secs.push(s.idx);
        }
    }

    let mut ordered = Vec::new();
    ordered.extend_from_slice(&entry_secs);
    ordered.extend_from_slice(&data_secs);
    ordered.extend_from_slice(&bss_secs);
    ordered.extend_from_slice(&text_secs);

    let mut exec_secs = entry_secs;
    exec_secs.extend_from_slice(&text_secs);
    (ordered, exec_secs, bss_secs)
}

pub fn link_and_relax(
    elf_bytes: &[u8],
    mem_top: usize,
    seed_in_regs: bool,
    fixed_ws_size: usize,
    ws_base: usize,
) -> (Vec<u8>, RomStats) {
    let (shdrs, syms, relas) = parse_elf32(elf_bytes);
    for (i, sym) in syms.iter().enumerate() {
        assert!(
            !(i > 0 && sym.shndx == 0 && !sym.name.is_empty()),
            "Undefined symbol in firmware object: {}",
            sym.name
        );
    }

    let (ordered, exec_secs, bss_secs) = classify_alloc_sections(&shdrs);

    let (mut call_sites, mut hi20_sites) = collect_relax_sites(&ordered, &shdrs, &relas);
    let maps = relax_until_stable(
        &ordered,
        &shdrs,
        &syms,
        &mut call_sites,
        &mut hi20_sites,
        fixed_ws_size,
        ws_base,
    );
    let mut sec_bufs =
        materialize_relaxed_sections(&ordered, &shdrs, &syms, &maps, &call_sites, &hi20_sites);

    let empty_relas = Vec::new();
    for &sec_idx in &ordered {
        if shdrs[sec_idx].sh_type == SHT_NOBITS {
            continue;
        }
        let buf = sec_bufs.get_mut(&sec_idx).unwrap();
        let sec_relas = relas.get(&sec_idx).unwrap_or(&empty_relas);
        apply_section_relocations(
            sec_idx,
            buf,
            sec_relas,
            &syms,
            &maps,
            &call_sites[&sec_idx],
            &hi20_sites[&sec_idx],
        );
    }

    assert_no_unrelaxed_auipc(exec_secs.iter(), &sec_bufs, &maps);

    let mut rom = vec![0u8; maps.rom_end];
    for &sec_idx in &ordered {
        if shdrs[sec_idx].sh_type != SHT_NOBITS {
            let base = maps.sec_base[&sec_idx];
            let b = &sec_bufs[&sec_idx];
            rom[base..base + b.len()].copy_from_slice(b);
        }
    }

    let reserve: usize = if seed_in_regs { 128 } else { 160 };
    assert!(
        mem_top >= reserve,
        "MEM_TOP=0x{mem_top:x} smaller than reserve {reserve}"
    );
    let stack_top = mem_top - reserve;
    let bss_bytes: usize = if fixed_ws_size != 0 {
        fixed_ws_size
    } else {
        bss_secs.iter().map(|i| maps.sec_relaxed_size[i]).sum()
    };
    assert!(
        maps.total_end >= bss_bytes,
        "total_end {} smaller than bss_bytes {bss_bytes}",
        maps.total_end
    );
    let code_ro_bytes = maps.total_end - bss_bytes;
    assert!(
        stack_top >= maps.total_end + 128,
        "Insufficient stack space ({} B) for MEM_TOP=0x{mem_top:x}",
        stack_top.cast_signed() - maps.total_end.cast_signed()
    );
    let stack_avail = stack_top - maps.total_end;

    let stats = RomStats {
        rom_bytes: code_ro_bytes,
        image_end: maps.rom_end,
        bss_end: maps.total_end,
        bss_bytes,
        mem_top,
        stack_top,
        stack_avail,
        ebrs_total: mem_top.div_ceil(512),
        rom_ebrs: code_ro_bytes.div_ceil(512),
    };
    (rom, stats)
}

fn expand_rvc_q0(c: u16, f3: u16) -> Option<u32> {
    let rd_p = u32::from(((c >> 2) & 0x7) + 8);
    let rs1_p = u32::from(((c >> 7) & 0x7) + 8);
    match f3 {
        0b000 => {
            let nzuimm = u32::from(
                (((c >> 11) & 0x3) << 4)
                    | (((c >> 7) & 0xF) << 6)
                    | (((c >> 6) & 1) << 2)
                    | (((c >> 5) & 1) << 3),
            );
            assert!(nzuimm != 0, "Invalid c.addi4spn zero immediate");
            Some((nzuimm << 20) | (2 << 15) | (rd_p << 7) | 0x13)
        }
        0b010 => {
            let uimm =
                u32::from((((c >> 10) & 0x7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6));
            Some((uimm << 20) | (rs1_p << 15) | (2 << 12) | (rd_p << 7) | 0x03)
        }
        0b110 => {
            let uimm =
                u32::from((((c >> 10) & 0x7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6));
            Some(
                ((uimm >> 5) << 25)
                    | (rd_p << 20)
                    | (rs1_p << 15)
                    | (2 << 12)
                    | ((uimm & 0x1F) << 7)
                    | 0x23,
            )
        }
        _ => None,
    }
}

fn expand_rvc_q1(c: u16, f3: u16) -> Option<u32> {
    let rd = u32::from((c >> 7) & 0x1F);
    let imm6 = sign_ext(u64::from((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F)), 6);
    match f3 {
        0b000 => Some(((i64_low_u32(imm6) & 0xFFF) << 20) | (rd << 15) | (rd << 7) | 0x13),
        0b001 | 0b101 => {
            let u = u64::from(
                (((c >> 12) & 1) << 11)
                    | (((c >> 11) & 1) << 4)
                    | (((c >> 9) & 3) << 8)
                    | (((c >> 8) & 1) << 10)
                    | (((c >> 7) & 1) << 6)
                    | (((c >> 6) & 1) << 7)
                    | (((c >> 3) & 7) << 1)
                    | (((c >> 2) & 1) << 5),
            );
            Some(encode_j(0x6F, u32::from(f3 == 0b001), sign_ext(u, 12)))
        }
        0b010 => Some(((i64_low_u32(imm6) & 0xFFF) << 20) | (rd << 7) | 0x13),
        0b011 => {
            if rd == 2 {
                let u = u64::from(
                    (((c >> 12) & 1) << 9)
                        | (((c >> 6) & 1) << 4)
                        | (((c >> 5) & 1) << 6)
                        | (((c >> 3) & 3) << 7)
                        | (((c >> 2) & 1) << 5),
                );
                let imm = sign_ext(u, 10);
                Some(((i64_low_u32(imm) & 0xFFF) << 20) | (2 << 15) | (2 << 7) | 0x13)
            } else {
                Some(((i64_low_u32(imm6) & 0xF_FFFF) << 12) | (rd << 7) | 0x37)
            }
        }
        0b100 => {
            let f2 = (c >> 10) & 0x3;
            let rd_p = u32::from(((c >> 7) & 0x7) + 8);
            let rs2_p = u32::from(((c >> 2) & 0x7) + 8);
            let shamt = u32::from((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1F));
            match f2 {
                0b00 => Some((shamt << 20) | (rd_p << 15) | (5 << 12) | (rd_p << 7) | 0x13),
                0b01 => Some(
                    (0x20 << 25) | (shamt << 20) | (rd_p << 15) | (5 << 12) | (rd_p << 7) | 0x13,
                ),
                0b10 => {
                    let imm = sign_ext(u64::from(shamt), 6);
                    Some(
                        ((i64_low_u32(imm) & 0xFFF) << 20)
                            | (rd_p << 15)
                            | (7 << 12)
                            | (rd_p << 7)
                            | 0x13,
                    )
                }
                _ => match (c >> 5) & 0x3 {
                    0b00 => Some((0x20 << 25) | (rs2_p << 20) | (rd_p << 15) | (rd_p << 7) | 0x33),
                    0b01 => Some((rs2_p << 20) | (rd_p << 15) | (4 << 12) | (rd_p << 7) | 0x33),
                    0b10 => Some((rs2_p << 20) | (rd_p << 15) | (6 << 12) | (rd_p << 7) | 0x33),
                    _ => Some((rs2_p << 20) | (rd_p << 15) | (7 << 12) | (rd_p << 7) | 0x33),
                },
            }
        }
        0b110 | 0b111 => {
            let rs1_p = u32::from(((c >> 7) & 0x7) + 8);
            let u = u64::from(
                (((c >> 12) & 1) << 8)
                    | (((c >> 10) & 3) << 3)
                    | (((c >> 5) & 3) << 6)
                    | (((c >> 3) & 3) << 1)
                    | (((c >> 2) & 1) << 5),
            );
            let bf3 = u32::from(f3 != 0b110);
            Some(encode_b((rs1_p << 15) | (bf3 << 12) | 0x63, sign_ext(u, 9)))
        }
        _ => None,
    }
}

fn expand_rvc_q2(c: u16, f3: u16) -> Option<u32> {
    let rd = u32::from((c >> 7) & 0x1F);
    let rs2 = u32::from((c >> 2) & 0x1F);
    match f3 {
        0b000 => {
            let shamt = (u32::from((c >> 12) & 1) << 5) | rs2;
            Some((shamt << 20) | (rd << 15) | (1 << 12) | (rd << 7) | 0x13)
        }
        0b010 => {
            let uimm =
                u32::from((((c >> 12) & 1) << 5) | (((c >> 4) & 7) << 2) | (((c >> 2) & 3) << 6));
            Some((uimm << 20) | (2 << 15) | (2 << 12) | (rd << 7) | 0x03)
        }
        0b100 => {
            let bit12 = (c >> 12) & 1;
            if bit12 == 0 && rs2 == 0 {
                Some((rd << 15) | 0x67)
            } else if bit12 == 0 {
                Some((rs2 << 20) | (rd << 7) | 0x33)
            } else if rs2 == 0 && rd != 0 {
                Some((rd << 15) | (1 << 7) | 0x67)
            } else if rs2 != 0 {
                Some((rs2 << 20) | (rd << 15) | (rd << 7) | 0x33)
            } else {
                None
            }
        }
        0b110 => {
            let uimm = u32::from((((c >> 9) & 0xF) << 2) | (((c >> 7) & 3) << 6));
            Some(
                ((uimm >> 5) << 25)
                    | (rs2 << 20)
                    | (2 << 15)
                    | (2 << 12)
                    | ((uimm & 0x1F) << 7)
                    | 0x23,
            )
        }
        _ => None,
    }
}

fn expand_rvc(c: u16) -> u32 {
    let f3 = (c >> 13) & 0x7;
    let expanded = match c & 0x3 {
        0b00 => expand_rvc_q0(c, f3),
        0b01 => expand_rvc_q1(c, f3),
        0b10 => expand_rvc_q2(c, f3),
        _ => None,
    };
    expanded.unwrap_or_else(|| panic!("Unsupported RVC instruction 0x{c:04x}"))
}

fn parse_hex_bytes(text: &str, path: &Path) -> Vec<u8> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 1
        && tokens[0].len() > 2
        && !tokens[0].starts_with("0x")
        && !tokens[0].starts_with("0X")
        && tokens[0].len().is_multiple_of(2)
    {
        return (0..tokens[0].len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&tokens[0][i..i + 2], 16)
                    .unwrap_or_else(|e| panic!("Invalid hex byte in {}: {e}", path.display()))
            })
            .collect();
    }
    tokens
        .into_iter()
        .map(|tok| {
            let clean = tok
                .strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok);
            u8::from_str_radix(clean, 16)
                .unwrap_or_else(|e| panic!("Invalid hex token '{tok}' in {}: {e}", path.display()))
        })
        .collect()
}

fn load_seed_bytes(golden_path: &Path, seed_file: Option<&Path>) -> [u8; 32] {
    let candidate = if let Some(explicit) = seed_file {
        explicit.to_path_buf()
    } else {
        let parent_seed = match golden_path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join("seed.hex"),
            _ => PathBuf::from("seed.hex"),
        };
        if parent_seed.is_file() {
            parent_seed
        } else {
            PathBuf::from("rtl/golden/seed.hex")
        }
    };

    if seed_file.is_some() || candidate.is_file() {
        let text = fs::read_to_string(&candidate)
            .unwrap_or_else(|e| panic!("Failed to read seed file {}: {e}", candidate.display()));
        let raw = parse_hex_bytes(&text, &candidate);
        return raw.try_into().unwrap_or_else(|v: Vec<u8>| {
            panic!(
                "Expected 32 seed bytes in {}, got {}",
                candidate.display(),
                v.len()
            )
        });
    }

    let mut fallback = [0u8; 32];
    for (i, slot) in fallback.iter_mut().enumerate() {
        let idx = u8::try_from(i).unwrap();
        *slot = 0x42u8.wrapping_add(idx.wrapping_mul(17));
    }
    fallback
}

struct Rv32Emu {
    mem: Vec<u8>,
    regs: [u32; 32],
    pc: u32,
    min_sp: u32,
    op_a: u32,
    acc: u128,
    start_bit: u32,
    algo: u32,
    out: Vec<u8>,
    done: bool,
    steps: u64,
}

impl Rv32Emu {
    fn exec_load(&mut self, insn: u32, f3: u32, v1: u32) -> u32 {
        let offset = i64_low_u32(sign_ext(u64::from(insn >> 20), 12));
        let addr = v1.wrapping_add(offset);
        if addr >= 0x4000 {
            match addr & 0x1F {
                0x00 => (self.start_bit << 3) | (self.algo & 7),
                0x08 => u32::try_from(self.acc & 0xFFFF_FFFF).unwrap(),
                0x0C => u32::try_from((self.acc >> 32) & 0xFFFF_FFFF).unwrap(),
                0x10 => {
                    let lo = u32::try_from(self.acc & 0xFFFF_FFFF).unwrap();
                    self.acc >>= 32;
                    lo
                }
                _ => panic!("Bad MMIO read 0x{addr:x}"),
            }
        } else {
            let a = addr as usize;
            match f3 {
                0 => i32::from(self.mem[a].cast_signed()).cast_unsigned(),
                1 => i32::from(read_u16_le(&self.mem, a).cast_signed()).cast_unsigned(),
                2 => read_u32_le(&self.mem, a),
                4 => u32::from(self.mem[a]),
                5 => u32::from(read_u16_le(&self.mem, a)),
                _ => panic!("Bad load f3={f3}"),
            }
        }
    }

    fn exec_store(&mut self, insn: u32, f3: u32, v1: u32, v2: u32) {
        let raw_imm = u64::from(((insn >> 25) << 5) | ((insn >> 7) & 0x1F));
        let addr = v1.wrapping_add(i64_low_u32(sign_ext(raw_imm, 12)));
        if addr >= 0x4000 {
            match addr & 0x1F {
                0x00 => {
                    if (v2 & 0x100) != 0 {
                        self.out.push(u8::try_from(v2 & 0xFF).unwrap());
                    }
                    if (v2 & 0x200) != 0 {
                        self.start_bit = 0;
                        self.done = true;
                    }
                }
                0x04 => {
                    let amt = v2 & 63;
                    let low64 = u64::try_from(self.acc & 0xFFFF_FFFF_FFFF_FFFF).unwrap();
                    let rotated = low64.rotate_left(amt);
                    self.acc = (self.acc & !0xFFFF_FFFF_FFFF_FFFFu128) | u128::from(rotated);
                }
                0x08 => self.op_a = v2,
                0x0C => self.acc = u128::from(v2),
                0x10 => self.acc = (self.acc & 0xFFFF_FFFF) | (u128::from(v2) << 32),
                0x14 => self.acc = (self.acc + u128::from(self.op_a) * u128::from(v2)) & MASK_72,
                0x18 => {
                    self.acc =
                        (self.acc + ((u128::from(self.op_a) * u128::from(v2)) << 1)) & MASK_72;
                }
                0x1C => {
                    let prod = i64::from(self.op_a.cast_signed()) * i64::from(v2.cast_signed());
                    let prod_lo = i64_low_u32(prod).cast_signed();
                    let q_factor = i64::from(prod_lo.wrapping_mul(58_728_449));
                    let q_prod = q_factor * 8_380_417;
                    let diff = (prod >> 32) - (q_prod >> 32);
                    let res = u128::from(i64_low_u32(diff));
                    self.acc = (self.acc & !0xFFFF_FFFFu128) | res;
                }
                _ => panic!("Bad MMIO write 0x{addr:x}"),
            }
        } else {
            let a = addr as usize;
            match f3 {
                0 => self.mem[a] = u8::try_from(v2 & 0xFF).unwrap(),
                1 => write_u16_le(&mut self.mem, a, u16::try_from(v2 & 0xFFFF).unwrap()),
                2 => write_u32_le(&mut self.mem, a, v2),
                _ => panic!("Bad store f3={f3}"),
            }
        }
    }

    fn exec_alu(insn: u32, opcode: u32, f3: u32, v1: u32, v2: u32) -> u32 {
        let is_reg = opcode == 0x33;
        let rhs = if is_reg {
            v2
        } else {
            i64_low_u32(sign_ext(u64::from(insn >> 20), 12))
        };
        let f7 = (insn >> 25) & 0x7F;
        match f3 {
            0 => {
                if is_reg && (f7 & 0x20) != 0 {
                    v1.wrapping_sub(rhs)
                } else {
                    v1.wrapping_add(rhs)
                }
            }
            1 => v1 << (rhs & 31),
            2 => u32::from(v1.cast_signed() < rhs.cast_signed()),
            3 => u32::from(v1 < rhs),
            4 => v1 ^ rhs,
            5 => {
                let sh = rhs & 31;
                if (f7 & 0x20) != 0 {
                    (v1.cast_signed() >> sh).cast_unsigned()
                } else {
                    v1 >> sh
                }
            }
            6 => v1 | rhs,
            7 => v1 & rhs,
            _ => unreachable!(),
        }
    }

    fn step(&mut self) {
        self.steps += 1;
        assert!(self.steps <= 500_000_000, "Emulator step limit exceeded");

        let pc_idx = self.pc as usize;
        assert!(
            pc_idx + 2 <= self.mem.len(),
            "Instruction fetch out of bounds at PC=0x{:x}",
            self.pc
        );
        let hw = read_u16_le(&self.mem, pc_idx);
        let (insn, mut next_pc) = if (hw & 3) == 3 {
            assert!(
                pc_idx + 4 <= self.mem.len(),
                "32-bit instruction fetch out of bounds at PC=0x{:x}",
                self.pc
            );
            (read_u32_le(&self.mem, pc_idx), self.pc.wrapping_add(4))
        } else {
            (expand_rvc(hw), self.pc.wrapping_add(2))
        };

        let opcode = insn & 0x7F;
        let rd = ((insn >> 7) & 0x1F) as usize;
        let f3 = (insn >> 12) & 0x7;
        let v1 = self.regs[((insn >> 15) & 0x1F) as usize];
        let v2 = self.regs[((insn >> 20) & 0x1F) as usize];

        match opcode {
            0x37 => {
                if rd != 0 {
                    self.regs[rd] = insn & 0xFFFF_F000;
                }
            }
            0x17 => {
                if rd != 0 {
                    self.regs[rd] = self.pc.wrapping_add(insn & 0xFFFF_F000);
                }
            }
            0x6F => {
                let u = u64::from(
                    (((insn >> 31) & 1) << 20)
                        | (((insn >> 12) & 0xFF) << 12)
                        | (((insn >> 20) & 1) << 11)
                        | (((insn >> 21) & 0x3FF) << 1),
                );
                if rd != 0 {
                    self.regs[rd] = next_pc;
                }
                next_pc = self.pc.wrapping_add(i64_low_u32(sign_ext(u, 21)));
            }
            0x67 => {
                let imm = i64_low_u32(sign_ext(u64::from(insn >> 20), 12));
                let target = v1.wrapping_add(imm) & 0xFFFF_FFFE;
                if rd != 0 {
                    self.regs[rd] = next_pc;
                }
                next_pc = target;
            }
            0x63 => {
                let u = u64::from(
                    (((insn >> 31) & 1) << 12)
                        | (((insn >> 7) & 1) << 11)
                        | (((insn >> 25) & 0x3F) << 5)
                        | (((insn >> 8) & 0xF) << 1),
                );
                let take = match f3 {
                    0 => v1 == v2,
                    1 => v1 != v2,
                    4 => v1.cast_signed() < v2.cast_signed(),
                    5 => v1.cast_signed() >= v2.cast_signed(),
                    6 => v1 < v2,
                    7 => v1 >= v2,
                    _ => false,
                };
                if take {
                    next_pc = self.pc.wrapping_add(i64_low_u32(sign_ext(u, 13)));
                }
            }
            0x03 => {
                let val = self.exec_load(insn, f3, v1);
                if rd != 0 {
                    self.regs[rd] = val;
                }
            }
            0x23 => self.exec_store(insn, f3, v1, v2),
            0x13 | 0x33 => {
                let val = Self::exec_alu(insn, opcode, f3, v1, v2);
                if rd != 0 {
                    self.regs[rd] = val;
                }
            }
            _ => panic!("Unsupported opcode 0x{opcode:02x} at PC=0x{:x}", self.pc),
        }

        if self.pc >= 0x0A && self.regs[2] != 0 && self.regs[2] < self.min_sp {
            self.min_sp = self.regs[2];
        }
        self.pc = next_pc;
    }
}

pub fn verify_rv32ic_emu(
    rom: &[u8],
    mem_top: usize,
    algo: u32,
    golden_path: &Path,
    seed_in_regs: bool,
    seed_file: Option<&Path>,
) {
    assert!(rom.len() <= mem_top, "ROM image exceeds MEM_TOP");
    let mut mem = vec![0u8; mem_top];
    mem[..rom.len()].copy_from_slice(rom);

    let seed = load_seed_bytes(golden_path, seed_file);
    let seed_addr = if seed_in_regs {
        mem_top - 32
    } else {
        mem_top - 160
    };
    mem[seed_addr..seed_addr + 32].copy_from_slice(&seed);

    let mut emu = Rv32Emu {
        mem,
        regs: [0u32; 32],
        pc: 0,
        min_sp: u32::try_from(mem_top).unwrap(),
        op_a: 0,
        acc: 0,
        start_bit: 1,
        algo,
        out: Vec::new(),
        done: false,
        steps: 0,
    };
    while !emu.done {
        emu.step();
    }

    let golden_text = fs::read_to_string(golden_path)
        .unwrap_or_else(|e| panic!("Failed to read golden file {}: {e}", golden_path.display()));
    let exp = parse_hex_bytes(&golden_text, golden_path);
    let stack_top_val = u32::try_from(if seed_in_regs {
        mem_top - 128
    } else {
        mem_top - 160
    })
    .unwrap();
    let used_stack = stack_top_val.saturating_sub(emu.min_sp);

    if emu.out != exp {
        let first_bad = emu
            .out
            .iter()
            .zip(exp.iter())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| emu.out.len().min(exp.len()));
        let got_byte = emu.out.get(first_bad).copied().unwrap_or(0);
        let exp_byte = exp.get(first_bad).copied().unwrap_or(0);
        panic!(
            "Golden mismatch for algo {algo} at byte {first_bad} (got 0x{got_byte:02x} exp 0x{exp_byte:02x}, len {}/{}, peak_stack={used_stack} B)",
            emu.out.len(),
            exp.len()
        );
    }

    println!(
        "EMU PASS algo {algo}: {} B bit-exact in {} insns (peak stack = {used_stack} B)",
        emu.out.len(),
        emu.steps
    );
}

pub fn write_rom_hex(
    rom: &[u8],
    output_hex: &Path,
    mem_top: usize,
    word_bits: usize,
    pad_to_mem_top: bool,
) {
    assert!(
        word_bits == 16 || word_bits == 32,
        "Unsupported --word-bits {word_bits} (expected 16 or 32)"
    );
    let step = word_bits / 8;
    let total_len = if pad_to_mem_top {
        mem_top
    } else {
        align_up(rom.len(), step)
    };
    assert!(
        rom.len() <= total_len,
        "ROM size {} exceeds output image size {total_len}",
        rom.len()
    );

    let mut img = vec![0u8; total_len];
    img[..rom.len()].copy_from_slice(rom);

    let mut out = String::with_capacity((total_len / step) * (word_bits / 4 + 1));
    if step == 2 {
        for i in (0..img.len()).step_by(2) {
            let w = read_u16_le(&img, i);
            let _ = writeln!(out, "{w:04x}");
        }
    } else {
        for i in (0..img.len()).step_by(4) {
            let w = read_u32_le(&img, i);
            let _ = writeln!(out, "{w:08x}");
        }
    }
    fs::write(output_hex, out)
        .unwrap_or_else(|e| panic!("Failed to write {}: {e}", output_hex.display()));
}

fn parse_uint_auto(raw: &str, flag: &str) -> usize {
    let trimmed = raw.trim().replace('_', "");
    let s = trimmed.strip_prefix('+').unwrap_or(&trimmed);
    let res = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16)
    } else if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        usize::from_str_radix(oct, 8)
    } else if let Some(bin) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        usize::from_str_radix(bin, 2)
    } else {
        s.parse::<usize>()
    };
    res.unwrap_or_else(|e| panic!("Invalid integer '{raw}' for {flag}: {e}"))
}

struct BuildRomArgs {
    input_elf: PathBuf,
    output_hex: PathBuf,
    mem_top: usize,
    word_bits: usize,
    pad_to_mem_top: bool,
    seed_in_regs: bool,
    fixed_ws_size: usize,
    ws_base: usize,
    verify_algo: Option<u32>,
    golden: Option<PathBuf>,
    seed_file: Option<PathBuf>,
}

fn parse_build_rom_args(args: &[String]) -> BuildRomArgs {
    let mut positional: Vec<String> = Vec::new();
    let mut mem_top: usize = 0x2400;
    let mut word_bits: usize = 32;
    let mut pad_to_mem_top = false;
    let mut seed_in_regs = false;
    let mut fixed_ws_size: usize = 0;
    let mut ws_base: usize = 0x0280;
    let mut verify_algo: Option<u32> = None;
    let mut golden: Option<PathBuf> = None;
    let mut seed_file: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let (key, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let mut next_val = |flag: &str| -> String {
            if let Some(v) = inline_val {
                v.to_string()
            } else {
                i += 1;
                assert!(i < args.len(), "Missing value for {flag}");
                args[i].clone()
            }
        };

        match key {
            "--mem-top" => mem_top = parse_uint_auto(&next_val("--mem-top"), "--mem-top"),
            "--word-bits" => {
                word_bits = parse_uint_auto(&next_val("--word-bits"), "--word-bits");
                assert!(
                    word_bits == 16 || word_bits == 32,
                    "--word-bits must be 16 or 32, got {word_bits}"
                );
            }
            "--pad-to-mem-top" => {
                assert!(inline_val.is_none(), "--pad-to-mem-top takes no value");
                pad_to_mem_top = true;
            }
            "--seed-in-regs" => {
                assert!(inline_val.is_none(), "--seed-in-regs takes no value");
                seed_in_regs = true;
            }
            "--fixed-ws-size" => {
                fixed_ws_size = parse_uint_auto(&next_val("--fixed-ws-size"), "--fixed-ws-size");
            }
            "--ws-base" => ws_base = parse_uint_auto(&next_val("--ws-base"), "--ws-base"),
            "--verify-algo" => {
                let algo = parse_uint_auto(&next_val("--verify-algo"), "--verify-algo");
                verify_algo = Some(u32::try_from(algo).unwrap());
            }
            "--golden" => golden = Some(PathBuf::from(next_val("--golden"))),
            "--seed-file" => seed_file = Some(PathBuf::from(next_val("--seed-file"))),
            _ if key.starts_with('-') => panic!("Unknown --build-rom option: {arg}"),
            _ => positional.push(arg.clone()),
        }
        i += 1;
    }

    assert_eq!(
        positional.len(),
        2,
        "Usage: --build-rom <input_elf> <output_hex> [options]"
    );

    BuildRomArgs {
        input_elf: PathBuf::from(&positional[0]),
        output_hex: PathBuf::from(&positional[1]),
        mem_top,
        word_bits,
        pad_to_mem_top,
        seed_in_regs,
        fixed_ws_size,
        ws_base,
        verify_algo,
        golden,
        seed_file,
    }
}

pub fn run_build_rom_cli(args: &[String]) {
    let cfg = parse_build_rom_args(args);
    let elf_bytes = fs::read(&cfg.input_elf)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", cfg.input_elf.display()));
    let (rom, stats) = link_and_relax(
        &elf_bytes,
        cfg.mem_top,
        cfg.seed_in_regs,
        cfg.fixed_ws_size,
        cfg.ws_base,
    );
    assert!(
        stats.image_end <= stats.bss_end
            && stats.bss_end <= stats.stack_top
            && stats.rom_ebrs <= stats.ebrs_total
    );

    println!(
        "Linked CODE+RO={} B, BSS={} B (end=0x{:04x}), stack_avail={} B, MEM_TOP=0x{:04x} ({} EBRs)",
        stats.rom_bytes,
        stats.bss_bytes,
        stats.bss_end,
        stats.stack_avail,
        stats.mem_top,
        stats.ebrs_total
    );

    if let Some(algo) = cfg.verify_algo {
        let golden_path = cfg
            .golden
            .as_deref()
            .expect("--golden <path> is required when --verify-algo is set");
        verify_rv32ic_emu(
            &rom,
            cfg.mem_top,
            algo,
            golden_path,
            cfg.seed_in_regs,
            cfg.seed_file.as_deref(),
        );
    }

    write_rom_hex(
        &rom,
        &cfg.output_hex,
        cfg.mem_top,
        cfg.word_bits,
        cfg.pad_to_mem_top,
    );
}
