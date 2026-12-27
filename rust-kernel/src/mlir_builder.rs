//! CIRCT MLIR (`hw`, `comb`, `seq`) builder, action-grouping FSM generator,
//! cycle-exact v6.2 behavioral emulator, and CLI entry point.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

use crate::asic_sv::{AsicSramKind, generate_asic_sv_files};
use crate::circt_asm::RomUcodeResult;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wire {
    pub name: String,
    pub width: usize,
}

impl Wire {
    pub fn new(name: impl Into<String>, width: usize) -> Self {
        Self {
            name: name.into(),
            width,
        }
    }
}

impl fmt::Display for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:i{}", self.name, self.width)
    }
}

#[derive(Clone, Debug)]
pub struct FsmCase {
    pub state_name: String,
    pub depth: usize,
    pub cond: Wire,
    pub val: Wire,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CseKey {
    Binop {
        op: String,
        a: String,
        b: String,
        width: usize,
    },
    Icmp {
        pred: String,
        a: String,
        b: String,
        width: usize,
    },
    Mux {
        cond: String,
        tval: String,
        fval: String,
        width: usize,
    },
    Ext {
        a: String,
        low: usize,
        width: usize,
    },
    Cat {
        parts: Vec<String>,
        tot: usize,
    },
    Rep {
        bit1: String,
        count: usize,
    },
}

pub struct MLIRModule {
    pub name: String,
    pub ports: Vec<(String, String, String, usize)>,
    pub lines: Vec<String>,
    consts: HashMap<(u128, usize), Wire>,
    cse: HashMap<CseKey, Wire>,
    uid: usize,
    pub regs: Vec<(String, String, usize, i128)>,
    pub inputs: HashMap<String, Wire>,
}

impl MLIRModule {
    pub fn new(name: &str, ports: &[(&str, &str, &str, usize)]) -> Self {
        let mut inputs = HashMap::new();
        let mut owned_ports = Vec::with_capacity(ports.len());
        for &(d, pname, tstr, w) in ports {
            if d == "in" && w > 0 {
                inputs.insert(
                    pname.to_string(),
                    Wire {
                        name: format!("%{pname}"),
                        width: w,
                    },
                );
            }
            owned_ports.push((d.to_string(), pname.to_string(), tstr.to_string(), w));
        }
        Self {
            name: name.to_string(),
            ports: owned_ports,
            lines: Vec::new(),
            consts: HashMap::new(),
            cse: HashMap::new(),
            uid: 0,
            regs: Vec::new(),
            inputs,
        }
    }

    pub fn inp(&self, pname: &str) -> Wire {
        self.inputs
            .get(pname)
            .unwrap_or_else(|| panic!("Unknown input port: {pname}"))
            .clone()
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.uid += 1;
        format!("%{prefix}_{}", self.uid)
    }

    pub fn c(&mut self, val: i128, width: usize) -> Wire {
        assert!(
            (1..=128).contains(&width),
            "Invalid constant width: {width}"
        );
        let mask = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        let unsigned_val = val.cast_unsigned() & mask;
        let key = (unsigned_val, width);
        if let Some(w) = self.consts.get(&key) {
            return w.clone();
        }
        let nm = if width == 1 {
            let lit = if unsigned_val != 0 { "true" } else { "false" };
            let bit = if unsigned_val != 0 { '1' } else { '0' };
            let nm = format!("%c{bit}_i1");
            self.lines.push(format!("    {nm} = hw.constant {lit}"));
            nm
        } else {
            let signed_val: i128 = if width == 128 {
                unsigned_val.cast_signed()
            } else if (unsigned_val & (1u128 << (width - 1))) != 0 {
                let mag = (1u128 << width) - unsigned_val;
                -i128::try_from(mag).unwrap()
            } else {
                i128::try_from(unsigned_val).unwrap()
            };
            let nm = format!("%c{unsigned_val}_i{width}");
            self.lines
                .push(format!("    {nm} = hw.constant {signed_val} : i{width}"));
            nm
        };
        let w = Wire { name: nm, width };
        self.consts.insert(key, w.clone());
        w
    }

    pub fn reg(&mut self, name: &str, width: usize, rst_val: i128) -> (Wire, String) {
        let q_name = format!("%{name}");
        let nxt_name = format!("%next_{name}");
        self.regs
            .push((q_name.clone(), nxt_name.clone(), width, rst_val));
        (
            Wire {
                name: q_name,
                width,
            },
            nxt_name,
        )
    }

    pub fn bind_next(&mut self, nxt_name: &str, val: &Wire) {
        let t = self.c(1, 1);
        self.lines.push(format!(
            "    {nxt_name} = comb.mux {}, {}, {} : i{}",
            t.name, val.name, val.name, val.width
        ));
    }

    pub fn binop(&mut self, op: &str, a: &Wire, b: &Wire) -> Wire {
        assert_eq!(a.width, b.width, "{op} width mismatch: {a} vs {b}");
        let key = CseKey::Binop {
            op: op.to_string(),
            a: a.name.clone(),
            b: b.name.clone(),
            width: a.width,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let r = self.next_id(op);
        self.lines.push(format!(
            "    {r} = comb.{op} {}, {} : i{}",
            a.name, b.name, a.width
        ));
        let w = Wire {
            name: r,
            width: a.width,
        };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn add(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.binop("add", a, b)
    }

    pub fn sub(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.binop("sub", a, b)
    }

    pub fn and_(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.binop("and", a, b)
    }

    pub fn or_(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.binop("or", a, b)
    }

    pub fn xor(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.binop("xor", a, b)
    }

    pub fn not_(&mut self, a: &Wire) -> Wire {
        let mask = if a.width >= 127 {
            -1i128
        } else {
            (1i128 << a.width) - 1
        };
        let ones = self.c(mask, a.width);
        self.xor(a, &ones)
    }

    pub fn icmp(&mut self, pred: &str, a: &Wire, b: &Wire) -> Wire {
        assert_eq!(a.width, b.width, "icmp {pred} width mismatch: {a} vs {b}");
        let key = CseKey::Icmp {
            pred: pred.to_string(),
            a: a.name.clone(),
            b: b.name.clone(),
            width: a.width,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let r = self.next_id(pred);
        self.lines.push(format!(
            "    {r} = comb.icmp {pred} {}, {} : i{}",
            a.name, b.name, a.width
        ));
        let w = Wire { name: r, width: 1 };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn eq(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.icmp("eq", a, b)
    }

    pub fn ne(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.icmp("ne", a, b)
    }

    pub fn uge(&mut self, a: &Wire, b: &Wire) -> Wire {
        self.icmp("uge", a, b)
    }

    pub fn mux(&mut self, cond: &Wire, tval: &Wire, fval: &Wire) -> Wire {
        assert_eq!(cond.width, 1, "mux cond must be i1, got {cond}");
        assert_eq!(
            tval.width, fval.width,
            "mux branch mismatch: {tval} vs {fval}"
        );
        if tval.name == fval.name {
            return tval.clone();
        }
        let key = CseKey::Mux {
            cond: cond.name.clone(),
            tval: tval.name.clone(),
            fval: fval.name.clone(),
            width: tval.width,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let r = self.next_id("mux");
        self.lines.push(format!(
            "    {r} = comb.mux {}, {}, {} : i{}",
            cond.name, tval.name, fval.name, tval.width
        ));
        let w = Wire {
            name: r,
            width: tval.width,
        };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn extract(&mut self, a: &Wire, low: usize, width: usize) -> Wire {
        assert!(
            low + width <= a.width,
            "extract [{low}+:{width}] out of i{}",
            a.width
        );
        if low == 0 && width == a.width {
            return a.clone();
        }
        let key = CseKey::Ext {
            a: a.name.clone(),
            low,
            width,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let r = self.next_id("ext");
        self.lines.push(format!(
            "    {r} = comb.extract {} from {low} : (i{}) -> i{width}",
            a.name, a.width
        ));
        let w = Wire { name: r, width };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn concat(&mut self, parts: &[Wire]) -> Wire {
        assert!(!parts.is_empty(), "concat requires at least one wire");
        if parts.len() == 1 {
            return parts[0].clone();
        }
        let tot: usize = parts.iter().map(|p| p.width).sum();
        let part_names: Vec<String> = parts.iter().map(|p| p.name.clone()).collect();
        let key = CseKey::Cat {
            parts: part_names.clone(),
            tot,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let names = part_names.join(", ");
        let types = parts
            .iter()
            .map(|p| format!("i{}", p.width))
            .collect::<Vec<_>>()
            .join(", ");
        let r = self.next_id("cat");
        self.lines
            .push(format!("    {r} = comb.concat {names} : {types}"));
        let w = Wire {
            name: r,
            width: tot,
        };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn replicate(&mut self, bit1: &Wire, count: usize) -> Wire {
        assert!(bit1.width == 1 && count >= 1, "Invalid replicate args");
        if count == 1 {
            return bit1.clone();
        }
        let key = CseKey::Rep {
            bit1: bit1.name.clone(),
            count,
        };
        if let Some(w) = self.cse.get(&key) {
            return w.clone();
        }
        let r = self.next_id("rep");
        self.lines.push(format!(
            "    {r} = comb.replicate {} : (i1) -> i{count}",
            bit1.name
        ));
        let w = Wire {
            name: r,
            width: count,
        };
        self.cse.insert(key, w.clone());
        w
    }

    pub fn or_tree(&mut self, terms: &[Wire], width: usize) -> Wire {
        if terms.is_empty() {
            return self.c(0, width);
        }
        let mut cur: Vec<Wire> = terms.to_vec();
        while cur.len() > 1 {
            let mut nxt = Vec::with_capacity(cur.len().div_ceil(2));
            let mut i = 0;
            while i < cur.len() {
                if i + 1 < cur.len() {
                    nxt.push(self.or_(&cur[i], &cur[i + 1]));
                } else {
                    nxt.push(cur[i].clone());
                }
                i += 2;
            }
            cur = nxt;
        }
        cur.into_iter().next().unwrap()
    }

    pub fn zext(&mut self, a: &Wire, width: usize) -> Wire {
        assert!(width >= a.width, "zext target width {width} < {}", a.width);
        if width == a.width {
            return a.clone();
        }
        let pad = self.c(0, width - a.width);
        self.concat(&[pad, a.clone()])
    }

    pub fn any_of(&mut self, conds: &[Wire]) -> Wire {
        if conds.is_empty() {
            return self.c(0, 1);
        }
        let mut cur: Vec<Wire> = conds.to_vec();
        while cur.len() > 1 {
            let mut nxt = Vec::with_capacity(cur.len().div_ceil(2));
            let mut i = 0;
            while i < cur.len() {
                if i + 1 < cur.len() {
                    nxt.push(self.or_(&cur[i], &cur[i + 1]));
                } else {
                    nxt.push(cur[i].clone());
                }
                i += 2;
            }
            cur = nxt;
        }
        cur.into_iter().next().unwrap()
    }

    pub fn emit(&mut self, outputs: &[Wire]) -> String {
        let pdefs: Vec<String> = self
            .ports
            .iter()
            .map(|(d, pname, tstr, _)| {
                if d == "in" {
                    format!("in %{pname} : {tstr}")
                } else {
                    format!("out {pname} : {tstr}")
                }
            })
            .collect();
        let hdr = format!("  hw.module @{}({}) {{", self.name, pdefs.join(", "));

        let regs_snapshot = self.regs.clone();
        let mut reg_lines = Vec::with_capacity(regs_snapshot.len());
        for (q_name, nxt_name, w, rval) in regs_snapshot {
            let rc = self.c(rval, w);
            reg_lines.push(format!(
                "    {q_name} = seq.compreg {nxt_name}, %clk reset %rst, {} : i{w}",
                rc.name
            ));
        }

        let out_names = outputs
            .iter()
            .map(|o| o.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let out_types = outputs
            .iter()
            .map(|o| format!("i{}", o.width))
            .collect::<Vec<_>>()
            .join(", ");
        let out_line = format!("    hw.output {out_names} : {out_types}");

        let mut out_lines = Vec::with_capacity(self.lines.len() + reg_lines.len() + 3);
        out_lines.push(hdr);
        for l in &self.lines {
            if l.contains("= hw.constant ") {
                out_lines.push(l.clone());
            }
        }
        out_lines.extend(reg_lines);
        for l in &self.lines {
            if !l.contains("= hw.constant ") {
                out_lines.push(l.clone());
            }
        }
        out_lines.push(out_line);
        out_lines.push("  }".to_string());
        out_lines.join("\n")
    }
}

/// Action-grouping FSM builder that collapses identical SSA target updates into 1-bit OR strobes.
pub struct Fsm {
    pub width: usize,
    pub state_q: Wire,
    pub state_nxt: String,
    pub state_ids: Vec<(String, usize)>,
    pub reg_cases: Vec<(String, Wire, Vec<FsmCase>)>,
    pub out_cases: Vec<(String, Wire, Vec<FsmCase>)>,
    cur_cond_stack: Vec<Wire>,
    cur_state_name: Option<String>,
}

impl Fsm {
    pub fn new(m: &mut MLIRModule, width: usize) -> Self {
        let (state_q, state_nxt) = m.reg("state", width, 0);
        Self {
            width,
            state_q,
            state_nxt,
            state_ids: vec![("S_IDLE".to_string(), 0)],
            reg_cases: Vec::new(),
            out_cases: Vec::new(),
            cur_cond_stack: Vec::new(),
            cur_state_name: None,
        }
    }

    pub fn sid(&mut self, name: &str) -> usize {
        if let Some((_, id)) = self.state_ids.iter().find(|(n, _)| n == name) {
            return *id;
        }
        let idx = self.state_ids.len();
        assert!(
            idx < (1usize << self.width),
            "Exceeded {} states at {name}",
            1usize << self.width
        );
        self.state_ids.push((name.to_string(), idx));
        idx
    }

    pub fn sc(&mut self, m: &mut MLIRModule, name: &str) -> Wire {
        let id = i128::try_from(self.sid(name)).unwrap();
        m.c(id, self.width)
    }

    pub fn def_reg_target(&mut self, nxt_name: &str, default_wire: Wire) {
        if let Some(entry) = self.reg_cases.iter_mut().find(|(n, _, _)| n == nxt_name) {
            entry.1 = default_wire;
            entry.2.clear();
        } else {
            self.reg_cases
                .push((nxt_name.to_string(), default_wire, Vec::new()));
        }
    }

    pub fn def_out(&mut self, name: &str, default_wire: Wire) {
        if let Some(entry) = self.out_cases.iter_mut().find(|(n, _, _)| n == name) {
            entry.1 = default_wire;
            entry.2.clear();
        } else {
            self.out_cases
                .push((name.to_string(), default_wire, Vec::new()));
        }
    }

    pub fn cond(&self) -> Wire {
        self.cur_cond_stack
            .last()
            .expect("Outside state context")
            .clone()
    }

    pub fn in_state<F: FnOnce(&mut Fsm, &mut MLIRModule)>(
        &mut self,
        m: &mut MLIRModule,
        name: &str,
        f: F,
    ) {
        self.cur_state_name = Some(name.to_string());
        let sc_w = self.sc(m, name);
        let state_q = self.state_q.clone();
        let c = m.eq(&state_q, &sc_w);
        self.cur_cond_stack.push(c);
        f(self, m);
        self.cur_cond_stack.pop();
    }

    pub fn when<F: FnOnce(&mut Fsm, &mut MLIRModule)>(
        &mut self,
        m: &mut MLIRModule,
        sub_c: &Wire,
        f: F,
    ) {
        let cur = self.cond();
        let c = m.and_(&cur, sub_c);
        self.cur_cond_stack.push(c);
        f(self, m);
        self.cur_cond_stack.pop();
    }

    pub fn set_r(&mut self, nxt_name: &str, val: Wire) {
        let cond = self.cond();
        let depth = self.cur_cond_stack.len();
        let state_name = self
            .cur_state_name
            .clone()
            .expect("set_r called outside state context");
        let (_, default_w, lst) = self
            .reg_cases
            .iter_mut()
            .find(|(n, _, _)| n == nxt_name)
            .unwrap_or_else(|| panic!("Unknown reg target: {nxt_name}"));
        assert_eq!(
            val.width, default_w.width,
            "Reg {nxt_name} width mismatch: {val} vs {default_w}"
        );
        lst.push(FsmCase {
            state_name,
            depth,
            cond,
            val,
        });
    }

    pub fn set_o(&mut self, out_name: &str, val: Wire) {
        let cond = self.cond();
        let depth = self.cur_cond_stack.len();
        let state_name = self
            .cur_state_name
            .clone()
            .expect("set_o called outside state context");
        let (_, default_w, lst) = self
            .out_cases
            .iter_mut()
            .find(|(n, _, _)| n == out_name)
            .unwrap_or_else(|| panic!("Unknown out target: {out_name}"));
        assert_eq!(
            val.width, default_w.width,
            "Out {out_name} width mismatch: {val} vs {default_w}"
        );
        lst.push(FsmCase {
            state_name,
            depth,
            cond,
            val,
        });
    }

    pub fn goto(&mut self, m: &mut MLIRModule, target_name: &str) {
        let sc_w = self.sc(m, target_name);
        let state_nxt = self.state_nxt.clone();
        self.set_r(&state_nxt, sc_w);
    }

    pub fn group_disjoint(
        m: &mut MLIRModule,
        target_label: &str,
        def_w: &Wire,
        cases: &[FsmCase],
    ) -> Wire {
        let mut by_st: Vec<(&str, Vec<usize>)> = Vec::new();
        for case in cases {
            if let Some((_, depths)) = by_st
                .iter_mut()
                .find(|(st_nm, _)| *st_nm == case.state_name.as_str())
            {
                depths.push(case.depth);
            } else {
                by_st.push((case.state_name.as_str(), vec![case.depth]));
            }
        }
        for (st_nm, depths) in &by_st {
            assert!(
                !(depths.len() > 1 && depths.contains(&1)),
                "Overlapping assignments to {target_label} in state {st_nm}"
            );
        }

        let mut all_conds: Vec<Wire> = Vec::new();
        let mut buckets: Vec<(String, Wire, Vec<Wire>)> = Vec::new();
        let zero_name = m.c(0, def_w.width).name;

        for case in cases {
            if case.val.name == def_w.name {
                continue;
            }
            all_conds.push(case.cond.clone());
            if case.val.name == zero_name {
                continue;
            }
            if let Some((_, _, clist)) = buckets.iter_mut().find(|(nm, _, _)| *nm == case.val.name)
            {
                clist.push(case.cond.clone());
            } else {
                buckets.push((
                    case.val.name.clone(),
                    case.val.clone(),
                    vec![case.cond.clone()],
                ));
            }
        }

        if all_conds.is_empty() {
            return def_w.clone();
        }

        let mut terms = Vec::with_capacity(buckets.len());
        for (_, val_w, clist) in &buckets {
            let c_or = m.any_of(clist);
            let mask = m.replicate(&c_or, def_w.width);
            terms.push(m.and_(&mask, val_w));
        }
        let or_val = m.or_tree(&terms, def_w.width);
        if def_w.name == zero_name {
            return or_val;
        }
        let any_en = m.any_of(&all_conds);
        m.mux(&any_en, &or_val, def_w)
    }
}

const MASK72: u128 = (1u128 << 72) - 1;

fn step_lfsr(lfsr: &mut u32, sb: Option<u8>) {
    let mut nxt = (*lfsr >> 1) ^ if (*lfsr & 1) != 0 { 0x8020_0003 } else { 0 };
    if let Some(b) = sb {
        nxt ^= u32::from(b);
    }
    *lfsr = nxt;
}

struct DecodedInsn {
    ir: usize,
    op: usize,
    sub: usize,
    b11: usize,
    b8: usize,
    am: usize,
    imm11: usize,
    off7_s11: usize,
    addr10: usize,
    boff2: usize,
    rhs32: u32,
    acc_lo: u32,
    acc_hi: u128,
    opa_hi: u64,
    pc_inc: usize,
    old_pc: usize,
}

struct CirctEmu<'a> {
    mem: Vec<u32>,
    ucode_rom: &'a [u16],
    ram_zp_base: usize,
    ucode_ebrs: usize,
    algo: u32,
    harden_mask: u32,
    lfsr_q: u32,
    pc: usize,
    ret0: usize,
    ret1: usize,
    ret2: usize,
    call_depth: i32,
    op_a: u64,
    acc: u128,
    mul_b: u32,
    idx0: usize,
    idx1: usize,
    cnt: usize,
    carry_q: u64,
    out: Vec<u8>,
    steps: u64,
    cycles: u64,
}

impl<'a> CirctEmu<'a> {
    fn h_ct(&self) -> bool {
        (self.harden_mask & 0x01) != 0
    }
    fn h_blind(&self) -> bool {
        (self.harden_mask & 0x04) != 0
    }
    fn h_bool(&self) -> bool {
        (self.harden_mask & 0x08) != 0
    }
    fn h_arith(&self) -> bool {
        (self.harden_mask & 0x10) != 0
    }
    fn h_fault(&self) -> bool {
        (self.harden_mask & 0x40) != 0
    }

    fn new(
        rom: &'a RomUcodeResult,
        ucode_ebrs: usize,
        algo: u32,
        seed: &[u8],
        harden_mask: u32,
    ) -> Self {
        let mut mem = rom.data_mem.clone();
        let mut lfsr_q: u32 = 0x9E37_79B9;
        for _ in 0..5 {
            step_lfsr(&mut lfsr_q, None);
        }
        for (idx, &sb) in seed.iter().enumerate() {
            let w_addr = rom.ram_seed_base + (idx >> 2);
            let sh = (idx & 3) * 8;
            mem[w_addr] = (mem[w_addr] & !(0xFFu32 << sh)) | (u32::from(sb) << sh);
            step_lfsr(&mut lfsr_q, Some(sb));
        }
        for _ in 0..5 {
            step_lfsr(&mut lfsr_q, None);
        }

        Self {
            mem,
            ucode_rom: &rom.ucode_parcels,
            ram_zp_base: rom.ram_zp_base,
            ucode_ebrs,
            algo,
            harden_mask,
            lfsr_q,
            pc: rom.entry_pc & 0x7FF,
            ret0: 0,
            ret1: 0,
            ret2: 0,
            call_depth: 0,
            op_a: 0,
            acc: 0,
            mul_b: 0,
            idx0: 0,
            idx1: 0,
            cnt: 0,
            carry_q: 0,
            out: Vec::new(),
            steps: 0,
            cycles: 1,
        }
    }

    fn compute_addr_and_rel(&self, ir: usize) -> (usize, usize, usize) {
        let op = (ir >> 12) & 0xF;
        let sub = (ir >> 9) & 0x7;
        let am = (ir >> 7) & 3;
        let off7 = ir & 0x7F;
        let imm10 = ir & 0x3FF;

        let off7_s10 = if (off7 & 0x40) != 0 {
            off7.wrapping_sub(128) & 0x3FF
        } else {
            off7
        };
        let off7_s11 = if (off7 & 0x40) != 0 {
            off7.wrapping_sub(128) & 0x7FF
        } else {
            off7
        };
        let zp_base = if (off7 & 0x40) != 0 {
            self.ram_zp_base
        } else {
            0
        };
        let ls_base = if am == 0 {
            zp_base
        } else if am == 2 {
            self.idx1
        } else {
            self.idx0
        };
        let ls_off = if am == 0 {
            off7 & 0x3F
        } else if am == 3 {
            self.idx1
        } else {
            off7
        };

        let is_half16 = op == 8 && sub == 2;
        let by_base = if is_half16 { self.idx1 } else { self.idx0 };
        let by_off = if is_half16 {
            self.idx0 >> 1
        } else if am == 1 {
            off7 >> 2
        } else {
            self.idx1 >> 2
        };

        let idx_base = if sub == 3 {
            0
        } else if sub == 1 {
            self.idx1
        } else {
            self.idx0
        };
        let idx_off = if sub == 3 {
            ir & 0x1FF
        } else if sub == 2 {
            self.idx1
        } else {
            off7_s10
        };

        let addr10 = match op {
            4 => imm10,
            13 => (idx_base + idx_off) & 0x3FF,
            8 => (by_base + by_off) & 0x3FF,
            _ => (ls_base + ls_off) & 0x3FF,
        };
        let boff2 = if is_half16 {
            self.idx0 & 1
        } else if am == 1 {
            off7 & 3
        } else {
            self.idx1 & 3
        };
        (addr10, boff2, off7_s11)
    }

    fn decode_insn(&mut self) -> DecodedInsn {
        let ir = usize::from(self.ucode_rom[self.pc]);
        let op = (ir >> 12) & 0xF;
        let sub = (ir >> 9) & 0x7;
        let b11 = (ir >> 11) & 1;
        let b8 = (ir >> 8) & 1;
        let am = (ir >> 7) & 3;
        let imm8 = ir & 0xFF;
        let imm11 = ir & 0x7FF;

        let acc_lo = u32::try_from(self.acc & 0xFFFF_FFFF).unwrap();
        let acc_hi = (self.acc >> 32) & 0xFF_FFFF_FFFF;
        let opa_lo = u32::try_from(self.op_a & 0xFFFF_FFFF).unwrap();
        let opa_hi = (self.op_a >> 32) & 0xFFFF_FFFF;

        self.cycles += 3; // S_FETCH + S_LATCH + S_DEC
        step_lfsr(&mut self.lfsr_q, None);
        step_lfsr(&mut self.lfsr_q, None);
        step_lfsr(&mut self.lfsr_q, None);

        assert!(
            op <= 13,
            "Illegal op {op} (ir=0x{ir:04x}) at pc={}",
            self.pc
        );

        let (addr10, boff2, off7_s11) = self.compute_addr_and_rel(ir);

        let reg_rhs = match ir & 3 {
            1 => self.mul_b,
            2 => opa_lo,
            _ => u32::try_from(self.idx0).unwrap(),
        };
        let use_reg = (op == 10) || (op == 11 && b8 == 1);
        let imm_rhs = u32::try_from(if op == 5 { imm11 } else { imm8 }).unwrap();
        let rhs32 = if use_reg { reg_rhs } else { imm_rhs };

        let is_ret = op == 13 && sub == 5 && (ir & 7) == 4;
        let pc_inc = (self.pc + 1) & 0x7FF;
        let old_pc = self.pc;
        if !matches!(op, 0..=3) && !is_ret {
            self.pc = pc_inc;
        }

        DecodedInsn {
            ir,
            op,
            sub,
            b11,
            b8,
            am,
            imm11,
            off7_s11,
            addr10,
            boff2,
            rhs32,
            acc_lo,
            acc_hi,
            opa_hi,
            pc_inc,
            old_pc,
        }
    }

    fn exec_flow(&mut self, d: &DecodedInsn) {
        match d.op {
            0 => self.pc = d.imm11,
            1 => {
                self.call_depth += 1;
                assert!(
                    self.call_depth <= 3,
                    "3-level hardware stack overflow at pc={} -> {}",
                    d.old_pc,
                    d.imm11
                );
                self.ret2 = self.ret1;
                self.ret1 = self.ret0;
                self.ret0 = d.pc_inc;
                self.pc = d.imm11;
            }
            2 => {
                if self.cnt != 0 {
                    self.cnt = self.cnt.wrapping_sub(1) & 0x3FF;
                    self.pc = d.imm11;
                } else {
                    self.pc = d.pc_inc;
                }
            }
            3 => {
                let c_idx = (d.ir >> 7) & 0xF;
                let cmap = [
                    d.acc_lo == 0,
                    self.carry_q != 0,
                    ((d.acc_lo >> 31) & 1) != 0,
                    self.idx0 == 0,
                    self.h_ct(),
                    self.h_blind(),
                    self.h_bool(),
                    self.h_arith(),
                    self.h_fault(),
                    self.algo == 0,
                    self.algo == 1,
                    self.algo == 2,
                    self.algo == 3,
                    self.algo == 4,
                    self.algo == 5,
                    self.algo == 6,
                ];
                let take = cmap[c_idx] ^ (d.b11 != 0);
                self.pc = if take {
                    (d.old_pc + d.off7_s11) & 0x7FF
                } else {
                    d.pc_inc
                };
            }
            _ => unreachable!(),
        }
    }

    fn exec_ld32(&mut self, d: &DecodedInsn) {
        self.cycles += 1;
        step_lfsr(&mut self.lfsr_q, None);
        assert!(
            d.addr10 < self.mem.len(),
            "LD32 OOB 0x{:x} at pc={}",
            d.addr10,
            d.old_pc
        );
        let rd = self.mem[d.addr10];
        match d.sub {
            0 => self.acc = (d.acc_hi << 32) | u128::from(rd),
            1 => self.mul_b = rd,
            3 => self.acc = (self.acc + u128::from(rd)) & MASK72,
            4..=7 => {
                let is_sub = d.sub == 5 || d.sub == 7;
                let use_cin = d.sub == 6 || d.sub == 7;
                let cin = if use_cin {
                    if is_sub {
                        1 - self.carry_q
                    } else {
                        self.carry_q
                    }
                } else {
                    u64::from(is_sub)
                };
                let rhs_e = u64::from(if is_sub { rd ^ 0xFFFF_FFFF } else { rd });
                let sum = u64::from(d.acc_lo) + rhs_e + cin;
                let cout = (sum >> 32) & 1;
                self.carry_q = if is_sub { 1 - cout } else { cout };
                self.acc = (d.acc_hi << 32) | u128::from(sum & 0xFFFF_FFFF);
            }
            _ => {}
        }
    }

    fn exec_byte(&mut self, d: &DecodedInsn) {
        assert!(
            d.addr10 < self.mem.len(),
            "BYTE OOB 0x{:x} at pc={}",
            d.addr10,
            d.old_pc
        );
        if d.sub == 1 {
            assert!(
                d.addr10 >= self.ram_zp_base,
                "ST_BYTE to ROM 0x{:x} at pc={}",
                d.addr10,
                d.old_pc
            );
            let sh = d.boff2 * 8;
            self.mem[d.addr10] =
                (self.mem[d.addr10] & !(0xFFu32 << sh)) | ((d.acc_lo & 0xFF) << sh);
        } else {
            self.cycles += 1;
            step_lfsr(&mut self.lfsr_q, None);
            let rd = self.mem[d.addr10];
            let val = if d.sub == 2 {
                (rd >> (16 * (d.boff2 & 1))) & 0xFFFF
            } else {
                (rd >> (8 * d.boff2)) & 0xFF
            };
            self.acc = (d.acc_hi << 32) | u128::from(val);
        }
    }

    fn exec_alu(&mut self, d: &DecodedInsn) {
        let is_z_lhs = matches!(d.sub, 0 | 3 | 4);
        let is_sub_o = matches!(d.sub, 2 | 3 | 6);
        let use_cin = d.sub == 7;
        let sbc_mode = use_cin && (d.op == 10) && (d.b8 != 0);
        let sub_eff = is_sub_o || sbc_mode;
        let cin_eff = if use_cin {
            if sbc_mode {
                1 - self.carry_q
            } else {
                self.carry_q
            }
        } else {
            u64::from(sub_eff)
        };
        let lhs_e = if is_z_lhs { 0 } else { u64::from(d.acc_lo) };
        let rhs_e = u64::from(if sub_eff {
            d.rhs32 ^ 0xFFFF_FFFF
        } else {
            d.rhs32
        });
        let sum = lhs_e + rhs_e + cin_eff;
        let cout = (sum >> 32) & 1;
        let write_en = matches!(d.sub, 0..=3 | 7)
            || (matches!(d.sub, 4 | 5) && self.carry_q != 0)
            || (d.sub == 6 && cout != 0);
        if write_en {
            self.acc = (d.acc_hi << 32) | u128::from(sum & 0xFFFF_FFFF);
        }
        if d.sub == 1 || d.sub == 7 {
            self.carry_q = if sbc_mode { 1 - cout } else { cout };
        } else if d.sub == 2 || d.sub == 3 {
            self.carry_q = 1 - cout;
        }
    }

    fn exec_mac_rot(&mut self, d: &DecodedInsn) {
        match d.sub {
            0 => {
                self.cycles += 32;
                for _ in 0..32 {
                    step_lfsr(&mut self.lfsr_q, None);
                }
                self.acc = (u128::from(d.acc_lo) * u128::from(self.mul_b)) & MASK72;
                self.op_a = u64::from(d.acc_lo) << 32;
                self.mul_b = 0;
            }
            1 => {
                self.cycles += 32;
                for _ in 0..32 {
                    step_lfsr(&mut self.lfsr_q, None);
                }
                self.acc = (self.acc + u128::from(self.op_a) * u128::from(self.mul_b)) & MASK72;
                self.op_a <<= 32;
                self.mul_b = 0;
            }
            2..=5 => {
                let amt = if d.b8 != 0 {
                    d.acc_lo & 63
                } else {
                    u32::try_from(d.ir & 63).unwrap()
                };
                let wb32 = d.sub == 4 || d.sub == 5;
                let is_rl = d.sub == 2 || d.sub == 4;
                if wb32 {
                    self.op_a = u64::from(d.acc_lo);
                }
                let rcyc = if self.h_ct() { 64 } else { u64::from(amt) + 1 };
                self.cycles += rcyc;
                for _ in 0..rcyc {
                    step_lfsr(&mut self.lfsr_q, None);
                }
                if amt > 0 {
                    if is_rl {
                        self.op_a = self.op_a.rotate_left(amt);
                    } else {
                        self.op_a <<= amt;
                    }
                }
                if wb32 {
                    self.acc = (d.acc_hi << 32) | u128::from(self.op_a & 0xFFFF_FFFF);
                }
            }
            _ => {}
        }
    }

    fn exec_misc(&mut self, d: &DecodedInsn) -> bool {
        match d.sub {
            0..=3 => {
                let from_acc = (d.sub == 2) && (((d.ir >> 2) & 1) != 0);
                let tgt2 = if d.sub == 3 {
                    2
                } else if d.sub == 2 {
                    d.ir & 3
                } else {
                    d.am
                };
                let val10 = if from_acc {
                    usize::try_from(d.acc_lo & 0x3FF).unwrap()
                } else {
                    d.addr10
                };
                match tgt2 {
                    0 => self.idx0 = val10,
                    1 => self.idx1 = val10,
                    2 => self.cnt = val10,
                    _ => {}
                }
            }
            4 => match d.ir & 7 {
                0 => self.op_a = (u64::from(d.acc_lo) << 32) | d.opa_hi,
                1 => self.op_a = u64::from(d.acc_lo),
                3 => self.mul_b = d.acc_lo,
                4 => self.acc >>= 32,
                5 => self.acc = 0,
                7 => {
                    self.carry_q = match (d.ir >> 3) & 3 {
                        0 => u64::from(d.acc_lo & 1),
                        1 => 1 - self.carry_q,
                        2 => u64::from((d.acc_lo >> 31) & 1),
                        _ => u64::try_from((d.ir >> 5) & 1).unwrap(),
                    };
                }
                _ => {}
            },
            5 => match d.ir & 7 {
                0 => return true,
                1 => panic!("Hardware FAULT triggered at pc={}", d.old_pc),
                2 => self.out.push(u8::try_from(d.acc_lo & 0xFF).unwrap()),
                3 => {
                    let val = if self.h_bool() || self.h_arith() {
                        self.lfsr_q
                    } else {
                        0
                    };
                    self.acc = (d.acc_hi << 32) | u128::from(val);
                }
                4 => {
                    assert!(
                        self.call_depth > 0,
                        "Hardware stack underflow at pc={}",
                        d.old_pc
                    );
                    self.call_depth -= 1;
                    self.pc = self.ret0;
                    self.ret0 = self.ret1;
                    self.ret1 = self.ret2;
                }
                _ => {}
            },
            _ => {}
        }
        false
    }

    fn run(mut self) -> (Vec<u8>, u64) {
        loop {
            self.steps += 1;
            assert!(
                !(self.steps > 1_000_000_000 || self.cycles > 3_800_000_000),
                "Emulator timeout at pc={}, out_len={}",
                self.pc,
                self.out.len()
            );
            assert!(
                (self.pc >> 8) < self.ucode_ebrs,
                "OOB PC page fault: pc={}",
                self.pc
            );

            let d = self.decode_insn();
            match d.op {
                0..=3 => self.exec_flow(&d),
                4 => {
                    if d.b11 == 0 {
                        self.idx0 = d.addr10;
                    } else {
                        self.idx1 = d.addr10;
                    }
                }
                5 => self.acc = (d.acc_hi << 32) | u128::from(d.rhs32),
                6 => self.exec_ld32(&d),
                7 => {
                    assert!(
                        d.addr10 >= self.ram_zp_base && d.addr10 < self.mem.len(),
                        "ST32 to ROM/OOB 0x{:x} at pc={}",
                        d.addr10,
                        d.old_pc
                    );
                    self.mem[d.addr10] = d.acc_lo;
                    if d.sub == 1 {
                        self.acc >>= 32;
                    }
                }
                8 => self.exec_byte(&d),
                9 | 10 => self.exec_alu(&d),
                11 => {
                    let v = match d.sub {
                        0 => d.acc_lo ^ d.rhs32,
                        1 => d.acc_lo & d.rhs32,
                        _ => d.acc_lo | d.rhs32,
                    };
                    self.acc = (d.acc_hi << 32) | u128::from(v);
                }
                12 => self.exec_mac_rot(&d),
                13 => {
                    if self.exec_misc(&d) {
                        return (self.out, self.cycles + 1);
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

/// Cycle-exact behavioral emulator of the CPU-free v6.2 CIRCT hardware core.
pub fn emulate_circt_core(
    rom: &RomUcodeResult,
    ucode_ebrs: usize,
    algo: u32,
    seed: &[u8],
    harden_mask: u32,
) -> (Vec<u8>, u64) {
    CirctEmu::new(rom, ucode_ebrs, algo, seed, harden_mask).run()
}

fn parse_u32_auto(s: &str) -> u32 {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("Invalid hex u32 '{s}': {e}"))
    } else if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        u32::from_str_radix(bin, 2).unwrap_or_else(|e| panic!("Invalid binary u32 '{s}': {e}"))
    } else if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        u32::from_str_radix(oct, 8).unwrap_or_else(|e| panic!("Invalid octal u32 '{s}': {e}"))
    } else {
        t.parse::<u32>()
            .unwrap_or_else(|e| panic!("Invalid u32 '{s}': {e}"))
    }
}

fn parse_usize_auto(s: &str) -> usize {
    parse_u32_auto(s) as usize
}

fn write_text_creating_parent(path_str: &str, content: &str) {
    let p = Path::new(path_str);
    if let Some(parent) = p.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).unwrap_or_else(|e| {
            panic!(
                "Failed to create parent directory {}: {e}",
                parent.display()
            )
        });
    }
    fs::write(p, content).unwrap_or_else(|e| panic!("Failed to write {}: {e}", p.display()));
}

fn read_hex_bytes(path: &Path) -> Vec<u8> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()))
        .split_whitespace()
        .map(|tok| {
            u8::from_str_radix(tok, 16)
                .unwrap_or_else(|e| panic!("Invalid hex byte '{tok}' in {}: {e}", path.display()))
        })
        .collect()
}

fn take_flag_val(
    args: &[String],
    i: &mut usize,
    inline_val: Option<&str>,
    flag_name: &str,
) -> String {
    if let Some(v) = inline_val {
        v.to_string()
    } else {
        *i += 1;
        assert!(*i < args.len(), "Missing value for {flag_name}");
        args[*i].clone()
    }
}

struct GenCirctArgs {
    mem_words: usize,
    ucode_words: usize,
    harden_mask: u32,
    out_data_rom: Option<String>,
    out_ucode_rom: Option<String>,
    out_mlir: Option<String>,
    out_asic_sv_dir: Option<String>,
    emit_asic_sram_bb: bool,
    asic_sram_kind: AsicSramKind,
    self_test: bool,
    golden_dir: String,
}

fn apply_gen_circt_flag(
    cfg: &mut GenCirctArgs,
    ucode_words_arg: &mut usize,
    args: &[String],
    i: &mut usize,
) {
    let (flag, inline_val) = match args[*i].split_once('=') {
        Some((f, v)) => (f, Some(v)),
        None => (args[*i].as_str(), None),
    };
    match flag {
        "--mem-words" => {
            cfg.mem_words = parse_usize_auto(&take_flag_val(args, i, inline_val, "--mem-words"));
        }
        "--ucode-words" => {
            *ucode_words_arg =
                parse_usize_auto(&take_flag_val(args, i, inline_val, "--ucode-words"));
        }
        "--harden-mask" => {
            cfg.harden_mask = parse_u32_auto(&take_flag_val(args, i, inline_val, "--harden-mask"));
        }
        "--out-data-rom" => {
            cfg.out_data_rom = Some(take_flag_val(args, i, inline_val, "--out-data-rom"));
        }
        "--out-ucode-rom" => {
            cfg.out_ucode_rom = Some(take_flag_val(args, i, inline_val, "--out-ucode-rom"));
        }
        "--out-mlir" => {
            cfg.out_mlir = Some(take_flag_val(args, i, inline_val, "--out-mlir"));
        }
        "--out-asic-sv-dir" => {
            cfg.out_asic_sv_dir = Some(take_flag_val(args, i, inline_val, "--out-asic-sv-dir"));
        }
        "--emit-asic-sram-bb" => {
            assert!(inline_val.is_none(), "--emit-asic-sram-bb takes no value");
            cfg.emit_asic_sram_bb = true;
        }
        "--asic-sram-kind" => {
            cfg.asic_sram_kind =
                AsicSramKind::parse(&take_flag_val(args, i, inline_val, "--asic-sram-kind"));
        }
        "--golden-dir" => {
            cfg.golden_dir = take_flag_val(args, i, inline_val, "--golden-dir");
        }
        "--self-test" => {
            assert!(inline_val.is_none(), "--self-test takes no value");
            cfg.self_test = true;
        }
        other => panic!("Unknown flag in gen-circt-core CLI: {other}"),
    }
}

fn parse_gen_circt_args(args: &[String]) -> GenCirctArgs {
    let mut ucode_words_arg: usize = 0;
    let mut cfg = GenCirctArgs {
        mem_words: 1024,
        ucode_words: 0,
        harden_mask: 0,
        out_data_rom: None,
        out_ucode_rom: None,
        out_mlir: None,
        out_asic_sv_dir: None,
        emit_asic_sram_bb: false,
        asic_sram_kind: AsicSramKind::Behavioral,
        self_test: false,
        golden_dir: "build/golden".to_string(),
    };

    let mut i = usize::from(!args.is_empty() && !args[0].starts_with('-'));
    while i < args.len() {
        apply_gen_circt_flag(&mut cfg, &mut ucode_words_arg, args, &mut i);
        i += 1;
    }

    if !cfg.self_test
        && cfg.out_data_rom.is_none()
        && cfg.out_ucode_rom.is_none()
        && cfg.out_mlir.is_none()
        && cfg.out_asic_sv_dir.is_none()
    {
        cfg.out_data_rom = Some("build/circt_data_rom.hex".to_string());
        cfg.out_ucode_rom = Some("build/circt_ucode_rom.hex".to_string());
        cfg.out_mlir = Some("build/pqc_ecc_core.mlir".to_string());
    }

    cfg.ucode_words = if ucode_words_arg > 0 {
        ucode_words_arg
    } else if (cfg.harden_mask & 0x5C) == 0 {
        1536
    } else {
        1792
    };
    assert_eq!(
        cfg.ucode_words % 256,
        0,
        "ucode_words ({}) must be a multiple of 256",
        cfg.ucode_words
    );
    cfg
}

fn run_circt_self_test(mem_words: usize, golden_dir: &str) {
    let golden_path = Path::new(golden_dir);
    let seed = read_hex_bytes(&golden_path.join("seed.hex"));
    let gfiles = [
        "algo0_mldsa44.hex",
        "algo1_mldsa65.hex",
        "algo2_mldsa87.hex",
        "algo3_ed25519.hex",
        "algo4_p256.hex",
        "algo5_p384.hex",
        "algo6_p521.hex",
    ];
    for hm in [0x00u32, 0x7Fu32] {
        let hm_ucode_words = if (hm & 0x5C) == 0 { 1536 } else { 1792 };
        let hm_ucode_ebrs = hm_ucode_words / 256;
        let hm_res = crate::circt_asm::build_rom_and_ucode(mem_words, hm_ucode_words, Some(hm));
        println!("=== Rust Cycle-Exact Self-Test HARDEN_MASK=0x{hm:02x} ===");
        for (algo_idx, gfile) in gfiles.iter().enumerate() {
            let algo = u32::try_from(algo_idx).unwrap();
            let exp = read_hex_bytes(&golden_path.join(gfile));
            let (got, cyc) = emulate_circt_core(&hm_res, hm_ucode_ebrs, algo, &seed, hm);
            if got != exp {
                for bi in 0..got.len().min(exp.len()) {
                    assert!(
                        got[bi] == exp[bi],
                        "FAIL algo {algo} HM=0x{hm:02x} at byte {bi}: got 0x{:02x} exp 0x{:02x}",
                        got[bi],
                        exp[bi]
                    );
                }
                panic!("LEN FAIL algo {algo}: got {} exp {}", got.len(), exp.len());
            }
            println!(
                "  PASS algo {algo}: {:5} B bit-exact ({cyc} cyc)",
                got.len()
            );
        }
    }
}

pub fn run_gen_circt_core_cli(args: &[String]) {
    let cfg = parse_gen_circt_args(args);
    let ucode_ebrs = cfg.ucode_words / 256;
    let res = crate::circt_asm::build_rom_and_ucode(
        cfg.mem_words,
        cfg.ucode_words,
        Some(cfg.harden_mask),
    );

    if let Some(ref p) = cfg.out_data_rom {
        let mut buf = String::with_capacity(res.data_mem.len() * 9);
        for &w in &res.data_mem {
            writeln!(buf, "{w:08x}").unwrap();
        }
        write_text_creating_parent(p, &buf);
    }
    if let Some(ref p) = cfg.out_ucode_rom {
        let mut buf = String::with_capacity(res.ucode_parcels.len() * 5);
        for &parcel in &res.ucode_parcels {
            writeln!(buf, "{parcel:04x}").unwrap();
        }
        write_text_creating_parent(p, &buf);
    }
    if cfg.out_data_rom.is_some() || cfg.out_ucode_rom.is_some() {
        println!(
            "Wrote {}x32 data image ({} EBRs: {}w ROM + {}w RAM, {}w spare) and {}x16 ucode image ({} EBRs: {}/{} parcels, {} spare) -> TOTAL = {} / 30 EBRs",
            res.data_mem.len(),
            res.data_mem.len() / 128,
            res.rom_len,
            res.data_mem.len() - res.ram_zp_base,
            res.ram_zp_base - res.rom_len,
            res.ucode_parcels.len(),
            ucode_ebrs,
            res.ucode_halfwords,
            res.ucode_parcels.len(),
            res.ucode_parcels.len() - res.ucode_halfwords,
            res.data_mem.len() / 128 + ucode_ebrs,
        );
    }

    if let Some(ref p) = cfg.out_mlir {
        let mlir_text = crate::circt_core::build_pqc_ecc_circt_module(
            res.ram_zp_base,
            res.ram_seed_base,
            res.entry_pc,
            ucode_ebrs,
        );
        write_text_creating_parent(p, &mlir_text);
        println!(
            "Wrote CIRCT MLIR hardware core to {p} ({} lines)",
            mlir_text.lines().count()
        );
    }

    if let Some(ref dir) = cfg.out_asic_sv_dir {
        let dir_path = Path::new(dir);
        for (fname, content) in
            generate_asic_sv_files(&res, cfg.asic_sram_kind, cfg.emit_asic_sram_bb)
        {
            let full = dir_path.join(fname);
            write_text_creating_parent(full.to_str().unwrap(), &content);
        }
        println!(
            "Wrote ASIC SV modules ({:?}) to {dir} ({}w data ROM, {}hw ucode ROM, {}w SRAM)",
            cfg.asic_sram_kind,
            res.rom_len,
            res.ucode_halfwords,
            res.data_mem.len() - res.ram_zp_base,
        );
    }

    if cfg.self_test {
        run_circt_self_test(cfg.mem_words, &cfg.golden_dir);
    }
}
