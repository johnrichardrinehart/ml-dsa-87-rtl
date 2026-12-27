// Top-level ASIC key generator for 7 post-quantum and elliptic-curve algorithms.
// Separates read-only cryptographic constants and microcode into hardwired standard-cell ROMs
// (`pqc_ecc_data_rom`, `pqc_ecc_ucode_rom`) and maps the 580 x 32-bit (2,320 B) read-write
// workspace (`addr >= 444`) to uninitialized foundry 6T SRAM macros (`pqc_ecc_sram_tech`).
module pqc_ecc_asic #(
    parameter integer HARDEN_MASK = 0
) (
    input  wire       clk,
    input  wire       rst,
    input  wire       start,
    input  wire [2:0] algo_sel,
    input  wire [7:0] seed_byte,
    input  wire       seed_we,
    output reg  [7:0] key_byte,
    output reg        key_valid,
    output reg        done,
    output wire       fault
);
  localparam bit           HardenCtTiming    = (HARDEN_MASK & 32'h01) != 0;
  localparam bit           HardenMacPower    = (HARDEN_MASK & 32'h02) != 0;
  localparam bit           HardenEccBlind    = (HARDEN_MASK & 32'h04) != 0;
  localparam bit           HardenBoolMask    = (HARDEN_MASK & 32'h08) != 0;
  localparam bit           HardenArithMask   = (HARDEN_MASK & 32'h10) != 0;
  localparam bit           HardenGlitchSense = (HARDEN_MASK & 32'h20) != 0;
  localparam bit           HardenFaultCheck  = (HARDEN_MASK & 32'h40) != 0;
  localparam bit           HasMaskLfsr       = HardenBoolMask || HardenArithMask;
  localparam bit           HasFaultLockout   = HardenGlitchSense || HardenFaultCheck;
  localparam integer       CanaryStages      = 16;
  localparam logic   [9:0] RamBaseWord       = 10'd444;

  reg  [ 4:0] seed_idx;
  reg         busy_latched;
  reg  [ 2:0] algo_latched;

  wire [10:0] circt_ucode_addr;
  wire [15:0] ucode_rdata;
  wire [ 9:0] circt_data_addr;
  wire [ 3:0] core_mem_wstrb;
  wire [31:0] core_mem_wdata;
  wire [31:0] rom_rdata;
  wire [31:0] sram_rdata;
  reg         use_ram_q;

  wire        in_ram = (circt_data_addr >= RamBaseWord);
  wire [ 8:0] rom_addr = in_ram ? 9'd0 : circt_data_addr[8:0];
  wire [ 9:0] ram_addr = in_ram ? (circt_data_addr - RamBaseWord) : 10'd0;
  wire [ 3:0] ram_wstrb = in_ram ? core_mem_wstrb : 4'b0000;

  always_ff @(posedge clk) begin
    use_ram_q <= in_ram;
  end

  wire [31:0] mem_rdata = use_ram_q ? sram_rdata : rom_rdata;

  pqc_ecc_data_rom u_data_rom (
      .clk  (clk),
      .addr (rom_addr),
      .rdata(rom_rdata)
  );

  pqc_ecc_ucode_rom u_ucode_rom (
      .clk  (clk),
      .addr (circt_ucode_addr),
      .rdata(ucode_rdata)
  );

  pqc_ecc_sram_tech u_sram_tech (
      .clk      (clk),
      .rst      (rst),
      .ram_en   (in_ram),
      .ram_addr (ram_addr),
      .ram_wstrb(ram_wstrb),
      .ram_wdata(core_mem_wdata),
      .ram_rdata(sram_rdata)
  );

  wire [31:0] lfsr_rdata;
  generate
    if (HasMaskLfsr) begin : gen_mask_lfsr
      reg  [31:0] lfsr_q;
      wire [31:0] lfsr_poly = lfsr_q[0] ? 32'h8020_0003 : 32'h0000_0000;
      wire [31:0] lfsr_step = {1'b0, lfsr_q[31:1]} ^ lfsr_poly;
      always_ff @(posedge clk) begin
        if (rst) lfsr_q <= 32'h9E37_79B9;
        else if (seed_we) lfsr_q <= lfsr_step ^ {24'd0, seed_byte};
        else lfsr_q <= lfsr_step;
      end
      assign lfsr_rdata = lfsr_q;
    end else begin : gen_no_lfsr
      assign lfsr_rdata = 32'd0;
    end
  endgenerate

  wire        core_key_valid;
  wire [ 7:0] core_key_byte;
  wire        core_done;
  wire        core_fault_trig;
  wire [31:0] circt_dummy_obs;
  wire        dummy_keep_bit = ^circt_dummy_obs;

  wire        glitch_trig;
  generate
    if (HardenGlitchSense) begin : gen_glitch_sensor
      reg                   canary_armed;
      reg                   canary_launch;
      reg                   canary_trip_q;
      wire [CanaryStages:0] canary_net;
      assign canary_net[0] = canary_launch;

      genvar gi;
      for (gi = 0; gi < CanaryStages; gi = gi + 1) begin : gen_canary_inv
`ifdef SYNTHESIS
        (* keep = "true" *)wire canary_inv_a;
        (* keep = "true" *)wire canary_inv_b;
        assign canary_inv_a     = ~canary_net[gi];
        assign canary_inv_b     = ~canary_inv_a;
        assign canary_net[gi+1] = canary_inv_b;
`else
        assign canary_net[gi+1] = canary_net[gi];
`endif
      end

      (* keep = "true" *)reg       busy_latched_n;
      (* keep = "true" *)reg [2:0] algo_latched_n;

      always_ff @(posedge clk) begin
        if (rst) begin
          canary_armed   <= 1'b0;
          canary_launch  <= 1'b0;
          canary_trip_q  <= 1'b0;
          busy_latched_n <= 1'b1;
          algo_latched_n <= 3'b111;
        end else begin
          canary_armed  <= 1'b1;
          canary_launch <= ~canary_launch;
          if (canary_armed && (canary_net[CanaryStages] != canary_launch)) canary_trip_q <= 1'b1;
          if (start && !busy_latched) begin
            busy_latched_n <= 1'b0;
            algo_latched_n <= ~algo_sel;
          end else if (core_done) begin
            busy_latched_n <= 1'b1;
          end
        end
      end

      wire ctrl_parity_err = (busy_latched == busy_latched_n)
                                || (|(algo_latched ^ ~algo_latched_n));
      wire proto_glitch = busy_latched && (seed_we || start);
      assign glitch_trig = canary_trip_q || ctrl_parity_err || proto_glitch;
    end else begin : gen_no_glitch_sensor
      wire unused_glitch_in = &{1'b0, algo_latched};
      assign glitch_trig = unused_glitch_in;
    end
  endgenerate

  wire fault_locked;
  wire fault_q_wire;
  generate
    if (HasFaultLockout) begin : gen_fault_lockout
      wire fault_trig_any = glitch_trig || (HardenFaultCheck && core_fault_trig);
      reg  fault_q;
      always_ff @(posedge clk) begin
        if (rst) fault_q <= 1'b0;
        else if (fault_trig_any) fault_q <= 1'b1;
      end
      assign fault_locked = fault_q || fault_trig_any;
      assign fault_q_wire = fault_q;
      assign fault        = fault_q;
    end else begin : gen_no_fault_lockout
      wire unused_fault_in = &{1'b0, glitch_trig, core_fault_trig};
      assign fault_locked = unused_fault_in;
      assign fault_q_wire = 1'b0;
      assign fault        = 1'b0;
    end
  endgenerate

  always_ff @(posedge clk) begin
    if (rst || fault_locked) begin
      seed_idx     <= 5'd0;
      busy_latched <= 1'b0;
      algo_latched <= 3'd0;
      key_byte     <= 8'd0;
      key_valid    <= 1'b0;
      done         <= 1'b0;
    end else begin
      key_valid <= 1'b0;
      done      <= 1'b0;
      if (seed_we) seed_idx <= seed_idx + 5'd1;
      if (start && !busy_latched) begin
        busy_latched <= 1'b1;
        algo_latched <= algo_sel;
      end
      if (core_key_valid) begin
        key_valid <= 1'b1;
        key_byte  <= core_key_byte;
      end else if (HardenMacPower && seed_we && start) begin
        // Unreachable during valid protocol; preserves all 72 shadow MAC FFs in synthesis.
        key_byte[0] <= dummy_keep_bit;
      end
      if (core_done) begin
        done         <= 1'b1;
        busy_latched <= 1'b0;
      end
    end
  end

  pqc_ecc_circt_core u_circt_core (
      .clk              (clk),
      .rst              (rst || fault_q_wire),
      .start            (start && !busy_latched),
      .algo_sel         (algo_sel),
      .seed_we          (seed_we && !fault_q_wire),
      .seed_idx         (seed_idx),
      .seed_byte        (seed_byte),
      .ucode_rdata      (ucode_rdata),
      .mem_rdata        (mem_rdata),
      .lfsr_in          (lfsr_rdata),
      .harden_ct_timing (HardenCtTiming),
      .harden_mac_power (HardenMacPower),
      .harden_ecc_blind (HardenEccBlind),
      .harden_bool_mask (HardenBoolMask),
      .harden_arith_mask(HardenArithMask),
      .harden_fault_chk (HardenFaultCheck),
      .ucode_addr       (circt_ucode_addr),
      .mem_addr         (circt_data_addr),
      .mem_wstrb        (core_mem_wstrb),
      .mem_wdata        (core_mem_wdata),
      .key_byte         (core_key_byte),
      .key_valid        (core_key_valid),
      .done             (core_done),
      .fault_trig       (core_fault_trig),
      .dummy_obs        (circt_dummy_obs)
  );
endmodule
