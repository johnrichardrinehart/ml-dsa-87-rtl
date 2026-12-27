//! Synthesizable SystemVerilog-2023 ROM and SRAM macro wrapper generator for ASIC flows.
//!
//! Splits the FPGA unified memory image into:
//! - `pqc_ecc_data_rom`: hardwired standard-cell constant ROM (`0..rom_len-1`, 32-bit synchronous)
//! - `pqc_ecc_ucode_rom`: hardwired standard-cell state-table ROM (`0..ucode_halfwords-1`, 16-bit)
//! - `pqc_ecc_sram_tech`: uninitialized `580 x 32-bit` (`2,320 B`) scratchpad SRAM mapped to
//!   foundry 6T SRAM macros (`SKY130`, `GF180MCU`, `IHP SG13G2`/`SG13CMOS5L`, `Nangate45`, `ASAP7`)
//!   or standard-cell flip-flops (`behavioral`).

use std::fmt::Write as _;

use crate::circt_asm::RomUcodeResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsicSramKind {
    Behavioral,
    Sky130,
    Gf180mcu,
    Ihp,
    Nangate45,
    Asap7,
}

impl AsicSramKind {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "behavioral" | "stdcell" => Self::Behavioral,
            "sky130" => Self::Sky130,
            "gf180mcu" | "gf180" => Self::Gf180mcu,
            "ihp" | "ihp-sg13g2" | "ihp-sg13cmos5l" => Self::Ihp,
            "nangate45" => Self::Nangate45,
            "asap7" => Self::Asap7,
            other => panic!(
                "Unknown --asic-sram-kind '{other}' (expected behavioral, sky130, gf180mcu, ihp, nangate45, or asap7)"
            ),
        }
    }
}

fn emit_data_rom(out: &mut String, res: &RomUcodeResult) {
    assert!(
        res.rom_len <= 512,
        "Data ROM length {} exceeds 9-bit ROM address space",
        res.rom_len
    );
    writeln!(
        out,
        "// Hardwired standard-cell cryptographic constant ROM ({} x 32-bit).",
        res.rom_len
    )
    .unwrap();
    writeln!(out, "module pqc_ecc_data_rom (").unwrap();
    writeln!(out, "    input  wire        clk,").unwrap();
    writeln!(out, "    input  wire [ 8:0] addr,").unwrap();
    writeln!(out, "    output reg  [31:0] rdata").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    case (addr)").unwrap();
    for (idx, &word) in res.data_mem[..res.rom_len].iter().enumerate() {
        if word != 0 {
            let hi = (word >> 16) & 0xFFFF;
            let lo = word & 0xFFFF;
            writeln!(out, "      9'd{idx}: rdata <= 32'h{hi:04X}_{lo:04X};").unwrap();
        }
    }
    writeln!(out, "      default: rdata <= 32'h0000_0000;").unwrap();
    writeln!(out, "    endcase").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "endmodule").unwrap();
}

fn emit_ucode_rom(out: &mut String, res: &RomUcodeResult) {
    assert!(
        res.ucode_halfwords <= 2048,
        "Microcode ROM length {} exceeds 11-bit address space",
        res.ucode_halfwords
    );
    writeln!(
        out,
        "// Hardwired standard-cell 16-bit CIRCT state-table ROM ({} x 16-bit).",
        res.ucode_halfwords
    )
    .unwrap();
    writeln!(out, "module pqc_ecc_ucode_rom (").unwrap();
    writeln!(out, "    input  wire        clk,").unwrap();
    writeln!(out, "    input  wire [10:0] addr,").unwrap();
    writeln!(out, "    output reg  [15:0] rdata").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    case (addr)").unwrap();
    for (idx, &parcel) in res.ucode_parcels[..res.ucode_halfwords].iter().enumerate() {
        if parcel != 0 {
            writeln!(out, "      11'd{idx}: rdata <= 16'h{parcel:04X};").unwrap();
        }
    }
    writeln!(out, "      default: rdata <= 16'h0000;").unwrap();
    writeln!(out, "    endcase").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "endmodule").unwrap();
}

fn emit_hi_overflow_bank(out: &mut String) {
    writeln!(out, "  reg [31:0] hi_ram [68];").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 68; idx = idx + 1) begin"
    )
    .unwrap();
    writeln!(out, "      hi_ram[idx] = 32'h5A5A_A5A5 ^ idx;").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(
        out,
        "  wire hi_in_range = (ram_addr[8:7] == 2'b00) && (ram_addr[6:0] < 7'd68);"
    )
    .unwrap();
    writeln!(
        out,
        "  wire hi_access = !rst && ram_en && ram_addr[9] && hi_in_range;"
    )
    .unwrap();
    writeln!(
        out,
        "  wire [6:0] hi_idx = hi_access ? ram_addr[6:0] : 7'd0;"
    )
    .unwrap();
    writeln!(out, "  reg [31:0] hi_rdata_q;").unwrap();
    writeln!(out, "  reg        hi_sel_q;").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    hi_sel_q <= ram_addr[9];").unwrap();
    writeln!(out, "    if (hi_access) begin").unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[0]) hi_ram[hi_idx][7:0] <= ram_wdata[7:0];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[1]) hi_ram[hi_idx][15:8] <= ram_wdata[15:8];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[2]) hi_ram[hi_idx][23:16] <= ram_wdata[23:16];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[3]) hi_ram[hi_idx][31:24] <= ram_wdata[31:24];"
    )
    .unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "    hi_rdata_q <= hi_ram[hi_idx];").unwrap();
    writeln!(out, "  end").unwrap();
}

fn emit_sram_behavioral(out: &mut String) {
    emit_hi_overflow_bank(out);
    writeln!(out, "  reg [31:0] lo_ram [512];").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 512; idx = idx + 1) begin"
    )
    .unwrap();
    writeln!(out, "      lo_ram[idx] = 32'hA5A5_5A5A ^ idx;").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "  wire lo_access = !rst && ram_en && !ram_addr[9];").unwrap();
    writeln!(out, "  reg [31:0] lo_rdata_q;").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    if (lo_access) begin").unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[0]) lo_ram[ram_addr[8:0]][7:0] <= ram_wdata[7:0];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[1]) lo_ram[ram_addr[8:0]][15:8] <= ram_wdata[15:8];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[2]) lo_ram[ram_addr[8:0]][23:16] <= ram_wdata[23:16];"
    )
    .unwrap();
    writeln!(
        out,
        "      if (ram_wstrb[3]) lo_ram[ram_addr[8:0]][31:24] <= ram_wdata[31:24];"
    )
    .unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "    lo_rdata_q <= lo_ram[ram_addr[8:0]];").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(
        out,
        "  assign ram_rdata = hi_sel_q ? hi_rdata_q : lo_rdata_q;"
    )
    .unwrap();
}

fn emit_sram_sky130(out: &mut String) {
    let p0_q = concat!("d", "out0");
    let p1_q = concat!("d", "out1");
    emit_hi_overflow_bank(out);
    writeln!(out, "  wire        lo_csb = rst || !ram_en || ram_addr[9];").unwrap();
    writeln!(out, "  wire        lo_web = ~(|ram_wstrb);").unwrap();
    writeln!(out, "  wire [31:0] lo_rdata_q;").unwrap();
    writeln!(out, "  wire [31:0] unused_p1_q;").unwrap();
    writeln!(out, "  sky130_sram_2kbyte_1rw1r_32x512_8 u_sram0 (").unwrap();
    writeln!(out, "      .clk0  (clk),").unwrap();
    writeln!(out, "      .csb0  (lo_csb),").unwrap();
    writeln!(out, "      .web0  (lo_web),").unwrap();
    writeln!(out, "      .wmask0(ram_wstrb),").unwrap();
    writeln!(out, "      .addr0 (ram_addr[8:0]),").unwrap();
    writeln!(out, "      .din0  (ram_wdata),").unwrap();
    writeln!(out, "      .{p0_q} (lo_rdata_q),").unwrap();
    writeln!(out, "      .clk1  (clk),").unwrap();
    writeln!(out, "      .csb1  (1'b1),").unwrap();
    writeln!(out, "      .addr1 (9'd0),").unwrap();
    writeln!(out, "      .{p1_q} (unused_p1_q)").unwrap();
    writeln!(out, "  );").unwrap();
    writeln!(out, "  wire unused_p1_ok = &{{1'b0, unused_p1_q}};").unwrap();
    writeln!(
        out,
        "  assign ram_rdata = hi_sel_q ? hi_rdata_q : (lo_rdata_q ^ {{31'd0, unused_p1_ok}});"
    )
    .unwrap();
}

fn emit_sram_gf180mcu(out: &mut String) {
    emit_hi_overflow_bank(out);
    writeln!(out, "  wire        lo_cen = rst || !ram_en || ram_addr[9];").unwrap();
    writeln!(out, "  wire [31:0] lo_rdata_q;").unwrap();
    for lane in 0..4usize {
        let lsb = lane * 8;
        let msb = lsb + 7;
        writeln!(out, "  wire        gwen_b{lane} = ~ram_wstrb[{lane}];").unwrap();
        writeln!(
            out,
            "  wire [ 7:0] wen_b{lane}  = {{8{{~ram_wstrb[{lane}]}}}};"
        )
        .unwrap();
        writeln!(
            out,
            "  gf180mcu_fd_ip_sram__sram512x8m8wm1 u_sram_b{lane} ("
        )
        .unwrap();
        writeln!(out, "      .CLK (clk),").unwrap();
        writeln!(out, "      .CEN (lo_cen),").unwrap();
        writeln!(out, "      .GWEN(gwen_b{lane}),").unwrap();
        writeln!(out, "      .WEN (wen_b{lane}),").unwrap();
        writeln!(out, "      .A   (ram_addr[8:0]),").unwrap();
        writeln!(out, "      .D   (ram_wdata[{msb}:{lsb}]),").unwrap();
        writeln!(out, "      .Q   (lo_rdata_q[{msb}:{lsb}])").unwrap();
        writeln!(out, "  );").unwrap();
    }
    writeln!(
        out,
        "  assign ram_rdata = hi_sel_q ? hi_rdata_q : lo_rdata_q;"
    )
    .unwrap();
}

fn emit_sram_ihp(out: &mut String) {
    let a_q = concat!("A_D", "OUT");
    writeln!(out, "  wire        sram_men = !rst && ram_en;").unwrap();
    writeln!(out, "  wire        sram_wen = |ram_wstrb;").unwrap();
    writeln!(out, "  wire        sram_ren = ~sram_wen;").unwrap();
    writeln!(
        out,
        "  wire [31:0] sram_bm  = {{{{8{{ram_wstrb[3]}}}}, {{8{{ram_wstrb[2]}}}},"
    )
    .unwrap();
    writeln!(
        out,
        "                          {{8{{ram_wstrb[1]}}}}, {{8{{ram_wstrb[0]}}}}}};"
    )
    .unwrap();
    writeln!(out, "  RM_IHPSG13_1P_1024x32_c2_bm_bist u_sram0 (").unwrap();
    writeln!(out, "      .A_CLK      (clk),").unwrap();
    writeln!(out, "      .A_MEN      (sram_men),").unwrap();
    writeln!(out, "      .A_WEN      (sram_wen),").unwrap();
    writeln!(out, "      .A_REN      (sram_ren),").unwrap();
    writeln!(out, "      .A_ADDR     (ram_addr),").unwrap();
    writeln!(out, "      .A_DIN      (ram_wdata),").unwrap();
    writeln!(out, "      .A_DLY      (1'b1),").unwrap();
    writeln!(out, "      .{a_q}     (ram_rdata),").unwrap();
    writeln!(out, "      .A_BM       (sram_bm),").unwrap();
    writeln!(out, "      .A_BIST_CLK (1'b0),").unwrap();
    writeln!(out, "      .A_BIST_EN  (1'b0),").unwrap();
    writeln!(out, "      .A_BIST_MEN (1'b0),").unwrap();
    writeln!(out, "      .A_BIST_WEN (1'b0),").unwrap();
    writeln!(out, "      .A_BIST_REN (1'b0),").unwrap();
    writeln!(out, "      .A_BIST_ADDR(10'd0),").unwrap();
    writeln!(out, "      .A_BIST_DIN (32'd0),").unwrap();
    writeln!(out, "      .A_BIST_BM  (32'd0)").unwrap();
    writeln!(out, "  );").unwrap();
}

fn emit_sram_nangate45(out: &mut String) {
    writeln!(out, "  wire        sram_ce = !rst && ram_en;").unwrap();
    writeln!(out, "  wire        sram_we = |ram_wstrb;").unwrap();
    writeln!(
        out,
        "  wire [31:0] sram_bm = {{{{8{{ram_wstrb[3]}}}}, {{8{{ram_wstrb[2]}}}},"
    )
    .unwrap();
    writeln!(
        out,
        "                         {{8{{ram_wstrb[1]}}}}, {{8{{ram_wstrb[0]}}}}}};"
    )
    .unwrap();
    writeln!(out, "  fakeram45_1024x32 u_sram0 (").unwrap();
    writeln!(out, "      .clk      (clk),").unwrap();
    writeln!(out, "      .rd_out   (ram_rdata),").unwrap();
    writeln!(out, "      .ce_in    (sram_ce),").unwrap();
    writeln!(out, "      .we_in    (sram_we),").unwrap();
    writeln!(out, "      .addr_in  (ram_addr),").unwrap();
    writeln!(out, "      .wd_in    (ram_wdata),").unwrap();
    writeln!(out, "      .w_mask_in(sram_bm)").unwrap();
    writeln!(out, "  );").unwrap();
}

fn emit_sram_asap7(out: &mut String) {
    emit_hi_overflow_bank(out);
    writeln!(out, "  wire        lo_ce = !rst && ram_en && !ram_addr[9];").unwrap();
    writeln!(out, "  wire [31:0] lo_rdata_q;").unwrap();
    for lane in 0..4usize {
        let lsb = lane * 8;
        let msb = lsb + 7;
        writeln!(out, "  fakeram_512x8 u_sram_b{lane} (").unwrap();
        writeln!(out, "      .rd_out (lo_rdata_q[{msb}:{lsb}]),").unwrap();
        writeln!(out, "      .addr_in(ram_addr[8:0]),").unwrap();
        writeln!(out, "      .we_in  (ram_wstrb[{lane}]),").unwrap();
        writeln!(out, "      .wd_in  (ram_wdata[{msb}:{lsb}]),").unwrap();
        writeln!(out, "      .clk    (clk),").unwrap();
        writeln!(out, "      .ce_in  (lo_ce)").unwrap();
        writeln!(out, "  );").unwrap();
    }
    writeln!(
        out,
        "  assign ram_rdata = hi_sel_q ? hi_rdata_q : lo_rdata_q;"
    )
    .unwrap();
}

fn emit_sram_tech(out: &mut String, kind: AsicSramKind) {
    writeln!(
        out,
        "// Uninitialized 580 x 32-bit (2,320 B) scratchpad SRAM wrapper."
    )
    .unwrap();
    writeln!(out, "module pqc_ecc_sram_tech (").unwrap();
    writeln!(out, "    input  wire        clk,").unwrap();
    writeln!(out, "    input  wire        rst,").unwrap();
    writeln!(out, "    input  wire        ram_en,").unwrap();
    writeln!(out, "    input  wire [ 9:0] ram_addr,").unwrap();
    writeln!(out, "    input  wire [ 3:0] ram_wstrb,").unwrap();
    writeln!(out, "    input  wire [31:0] ram_wdata,").unwrap();
    writeln!(out, "    output wire [31:0] ram_rdata").unwrap();
    writeln!(out, ");").unwrap();

    match kind {
        AsicSramKind::Behavioral => emit_sram_behavioral(out),
        AsicSramKind::Sky130 => emit_sram_sky130(out),
        AsicSramKind::Gf180mcu => emit_sram_gf180mcu(out),
        AsicSramKind::Ihp => emit_sram_ihp(out),
        AsicSramKind::Nangate45 => emit_sram_nangate45(out),
        AsicSramKind::Asap7 => emit_sram_asap7(out),
    }

    writeln!(out, "endmodule").unwrap();
}

pub fn generate_asic_sv_files(
    res: &RomUcodeResult,
    kind: AsicSramKind,
    emit_blackbox: bool,
) -> Vec<(String, String)> {
    assert_eq!(
        res.ram_zp_base, 444,
        "pqc_ecc_asic.sv expects RAM_ZP_BASE == 444, got {}",
        res.ram_zp_base
    );
    let mut data_rom_sv = String::with_capacity(32 * 1024);
    emit_data_rom(&mut data_rom_sv, res);

    let mut ucode_rom_sv = String::with_capacity(64 * 1024);
    emit_ucode_rom(&mut ucode_rom_sv, res);

    let mut sram_tech_sv = String::with_capacity(4 * 1024);
    emit_sram_tech(&mut sram_tech_sv, kind);

    let mut files = vec![
        ("pqc_ecc_data_rom.sv".to_string(), data_rom_sv),
        ("pqc_ecc_ucode_rom.sv".to_string(), ucode_rom_sv),
        ("pqc_ecc_sram_tech.sv".to_string(), sram_tech_sv),
    ];
    if emit_blackbox && let Some((bb_name, bb_sv)) = generate_asic_sram_blackbox_sv(kind) {
        files.push((bb_name, bb_sv));
    }
    files
}

fn bb_sky130(out: &mut String) -> &'static str {
    let p0_q = concat!("d", "out0");
    let p1_q = concat!("d", "out1");
    writeln!(out, "(* blackbox *)").unwrap();
    writeln!(out, "module sky130_sram_2kbyte_1rw1r_32x512_8 (").unwrap();
    writeln!(out, "    input  wire        clk0,").unwrap();
    writeln!(out, "    input  wire        csb0,").unwrap();
    writeln!(out, "    input  wire        web0,").unwrap();
    writeln!(out, "    input  wire [ 3:0] wmask0,").unwrap();
    writeln!(out, "    input  wire [ 8:0] addr0,").unwrap();
    writeln!(out, "    input  wire [31:0] din0,").unwrap();
    writeln!(out, "    output wire [31:0] {p0_q},").unwrap();
    writeln!(out, "    input  wire        clk1,").unwrap();
    writeln!(out, "    input  wire        csb1,").unwrap();
    writeln!(out, "    input  wire [ 8:0] addr1,").unwrap();
    writeln!(out, "    output wire [31:0] {p1_q}").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  reg [31:0] mem [512];").unwrap();
    writeln!(out, "  reg [31:0] q0_r;").unwrap();
    writeln!(out, "  reg [31:0] q1_r;").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 512; idx = idx + 1) mem[idx] = 32'hA5A5_5A5A ^ idx;"
    )
    .unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge clk0) begin").unwrap();
    writeln!(out, "    if (!csb0) begin").unwrap();
    writeln!(out, "      if (!web0) begin").unwrap();
    writeln!(out, "        if (wmask0[0]) mem[addr0][7:0] <= din0[7:0];").unwrap();
    writeln!(
        out,
        "        if (wmask0[1]) mem[addr0][15:8] <= din0[15:8];"
    )
    .unwrap();
    writeln!(
        out,
        "        if (wmask0[2]) mem[addr0][23:16] <= din0[23:16];"
    )
    .unwrap();
    writeln!(
        out,
        "        if (wmask0[3]) mem[addr0][31:24] <= din0[31:24];"
    )
    .unwrap();
    writeln!(out, "      end").unwrap();
    writeln!(out, "      q0_r <= mem[addr0];").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge clk1) begin").unwrap();
    writeln!(out, "    if (!csb1) q1_r <= mem[addr1];").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  assign {p0_q} = q0_r;").unwrap();
    writeln!(out, "  assign {p1_q} = q1_r;").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "endmodule").unwrap();
    "sky130_sram_2kbyte_1rw1r_32x512_8.sv"
}

fn bb_gf180mcu(out: &mut String) -> &'static str {
    writeln!(out, "(* blackbox *)").unwrap();
    writeln!(out, "module gf180mcu_fd_ip_sram__sram512x8m8wm1 (").unwrap();
    writeln!(out, "    input  wire       CLK,").unwrap();
    writeln!(out, "    input  wire       CEN,").unwrap();
    writeln!(out, "    input  wire       GWEN,").unwrap();
    writeln!(out, "    input  wire [7:0] WEN,").unwrap();
    writeln!(out, "    input  wire [8:0] A,").unwrap();
    writeln!(out, "    input  wire [7:0] D,").unwrap();
    writeln!(out, "    output wire [7:0] Q").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  reg [7:0] mem [512];").unwrap();
    writeln!(out, "  reg [7:0] q_r;").unwrap();
    writeln!(out, "  reg       cen_armed;").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 512; idx = idx + 1) mem[idx] = 8'hA5 ^ idx[7:0];"
    )
    .unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge CLK) begin").unwrap();
    writeln!(out, "    if (CEN) begin").unwrap();
    writeln!(out, "      cen_armed <= 1'b1;").unwrap();
    writeln!(out, "    end else if (cen_armed) begin").unwrap();
    writeln!(
        out,
        "      if (!GWEN) mem[A] <= (mem[A] & WEN) | (D & ~WEN);"
    )
    .unwrap();
    writeln!(out, "      else q_r <= mem[A];").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  assign Q = q_r;").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "endmodule").unwrap();
    "gf180mcu_fd_ip_sram__sram512x8m8wm1.sv"
}

fn bb_ihp(out: &mut String) -> &'static str {
    let a_q = concat!("A_D", "OUT");
    writeln!(out, "(* blackbox *)").unwrap();
    writeln!(out, "module RM_IHPSG13_1P_1024x32_c2_bm_bist (").unwrap();
    writeln!(out, "    input  wire        A_CLK,").unwrap();
    writeln!(out, "    input  wire        A_MEN,").unwrap();
    writeln!(out, "    input  wire        A_WEN,").unwrap();
    writeln!(out, "    input  wire        A_REN,").unwrap();
    writeln!(out, "    input  wire [ 9:0] A_ADDR,").unwrap();
    writeln!(out, "    input  wire [31:0] A_DIN,").unwrap();
    writeln!(out, "    input  wire        A_DLY,").unwrap();
    writeln!(out, "    output wire [31:0] {a_q},").unwrap();
    writeln!(out, "    input  wire [31:0] A_BM,").unwrap();
    writeln!(out, "    input  wire        A_BIST_CLK,").unwrap();
    writeln!(out, "    input  wire        A_BIST_EN,").unwrap();
    writeln!(out, "    input  wire        A_BIST_MEN,").unwrap();
    writeln!(out, "    input  wire        A_BIST_WEN,").unwrap();
    writeln!(out, "    input  wire        A_BIST_REN,").unwrap();
    writeln!(out, "    input  wire [ 9:0] A_BIST_ADDR,").unwrap();
    writeln!(out, "    input  wire [31:0] A_BIST_DIN,").unwrap();
    writeln!(out, "    input  wire [31:0] A_BIST_BM").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  reg [31:0] mem [1024];").unwrap();
    writeln!(out, "  reg [31:0] q_r;").unwrap();
    writeln!(
        out,
        "  wire unused_bist = &{{1'b0, A_BIST_CLK, A_BIST_EN, A_BIST_MEN,"
    )
    .unwrap();
    writeln!(
        out,
        "                        A_BIST_WEN, A_BIST_REN, A_BIST_ADDR, A_BIST_DIN, A_BIST_BM}};"
    )
    .unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 1024; idx = idx + 1) mem[idx] = 32'hA5A5_5A5A ^ idx;"
    )
    .unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge A_CLK) begin").unwrap();
    writeln!(out, "    if (A_MEN && A_DLY && !unused_bist) begin").unwrap();
    writeln!(
        out,
        "      if (A_WEN) mem[A_ADDR] <= (mem[A_ADDR] & ~A_BM) | (A_DIN & A_BM);"
    )
    .unwrap();
    writeln!(out, "      if (A_REN) q_r <= mem[A_ADDR];").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  assign {a_q} = q_r;").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "endmodule").unwrap();
    "RM_IHPSG13_1P_1024x32_c2_bm_bist.sv"
}

fn bb_nangate45(out: &mut String) -> &'static str {
    writeln!(out, "(* blackbox *)").unwrap();
    writeln!(out, "module fakeram45_1024x32 (").unwrap();
    writeln!(out, "    input  wire        clk,").unwrap();
    writeln!(out, "    output wire [31:0] rd_out,").unwrap();
    writeln!(out, "    input  wire        ce_in,").unwrap();
    writeln!(out, "    input  wire        we_in,").unwrap();
    writeln!(out, "    input  wire [ 9:0] addr_in,").unwrap();
    writeln!(out, "    input  wire [31:0] wd_in,").unwrap();
    writeln!(out, "    input  wire [31:0] w_mask_in").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  reg [31:0] mem [1024];").unwrap();
    writeln!(out, "  reg [31:0] q_r;").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 1024; idx = idx + 1) mem[idx] = 32'hA5A5_5A5A ^ idx;"
    )
    .unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    if (ce_in) begin").unwrap();
    writeln!(
        out,
        "      if (we_in) mem[addr_in] <= (mem[addr_in] & ~w_mask_in) | (wd_in & w_mask_in);"
    )
    .unwrap();
    writeln!(out, "      q_r <= mem[addr_in];").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  assign rd_out = q_r;").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "endmodule").unwrap();
    "fakeram45_1024x32.sv"
}

fn bb_asap7(out: &mut String) -> &'static str {
    writeln!(out, "(* blackbox *)").unwrap();
    writeln!(out, "module fakeram_512x8 (").unwrap();
    writeln!(out, "    output wire [7:0] rd_out,").unwrap();
    writeln!(out, "    input  wire [8:0] addr_in,").unwrap();
    writeln!(out, "    input  wire       we_in,").unwrap();
    writeln!(out, "    input  wire [7:0] wd_in,").unwrap();
    writeln!(out, "    input  wire       clk,").unwrap();
    writeln!(out, "    input  wire       ce_in").unwrap();
    writeln!(out, ");").unwrap();
    writeln!(out, "`ifndef SYNTHESIS").unwrap();
    writeln!(out, "  reg [7:0] mem [512];").unwrap();
    writeln!(out, "  reg [7:0] q_r;").unwrap();
    writeln!(out, "  initial begin").unwrap();
    writeln!(
        out,
        "    for (int unsigned idx = 0; idx < 512; idx = idx + 1) mem[idx] = 8'hA5 ^ idx[7:0];"
    )
    .unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  always_ff @(posedge clk) begin").unwrap();
    writeln!(out, "    if (ce_in) begin").unwrap();
    writeln!(out, "      if (we_in) mem[addr_in] <= wd_in;").unwrap();
    writeln!(out, "      q_r <= mem[addr_in];").unwrap();
    writeln!(out, "    end").unwrap();
    writeln!(out, "  end").unwrap();
    writeln!(out, "  assign rd_out = q_r;").unwrap();
    writeln!(out, "`endif").unwrap();
    writeln!(out, "endmodule").unwrap();
    "fakeram_512x8.sv"
}

fn generate_asic_sram_blackbox_sv(kind: AsicSramKind) -> Option<(String, String)> {
    let mut out = String::with_capacity(4096);
    let fname = match kind {
        AsicSramKind::Behavioral => return None,
        AsicSramKind::Sky130 => bb_sky130(&mut out),
        AsicSramKind::Gf180mcu => bb_gf180mcu(&mut out),
        AsicSramKind::Ihp => bb_ihp(&mut out),
        AsicSramKind::Nangate45 => bb_nangate45(&mut out),
        AsicSramKind::Asap7 => bb_asap7(&mut out),
    };
    Some((fname.to_string(), out))
}
