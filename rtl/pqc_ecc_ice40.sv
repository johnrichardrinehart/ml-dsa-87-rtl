// Top-level iCE40UP5K-SG48 key generator for 7 post-quantum and elliptic-curve algorithms.
// Build-time parameters:
//   USE_RV32    (0 default = CPU-free 14/15-EBR CIRCT MLIR core; 1 = RV32IC softcore + CIRCT MAC)
//   MEM_WORDS   (1024 = 8 data EBRs for CPU-free CIRCT core; 2048/2560 = 16/20 EBRs for RV32IC)
//   UCODE_WORDS (1536 = 6 state-table EBRs at HARDEN_MASK=0; 1792 = 7 EBRs with masking/checks)
//   HARDEN_MASK (7-bit integer bitmask 0x00 .. 0x7F):
//     bit 0 (0x01): HARDEN_CT_TIMING    - fixed-latency shifts/rotates and branchless loops
//     bit 1 (0x02): HARDEN_MAC_POWER    - shadow 72-bit MAC accumulator for balanced switching
//     bit 2 (0x04): HARDEN_ECC_BLIND    - Coron projective coordinate randomization
//     bit 3 (0x08): HARDEN_BOOL_MASK    - hardware Galois LFSR and two-share Boolean masking
//     bit 4 (0x10): HARDEN_ARITH_MASK   - hardware Galois LFSR and two-share arithmetic masking
//     bit 5 (0x20): HARDEN_GLITCH_SENSE - LUT4 delay-line voltage/clock-glitch canary and sensors
//     bit 6 (0x40): HARDEN_FAULT_CHECK  - on-chip curve-equation, DMR, and loop-counter lockout
module pqc_ecc_ice40 #(
    parameter bit USE_RV32 = 1'b0,
    parameter integer MEM_WORDS = USE_RV32 ? 2048 : 1024,
    parameter integer UCODE_WORDS = 1536,
    parameter integer HARDEN_MASK = 0,
    parameter logic [8*256-1:0] ROM_HEX     = USE_RV32
        ? "build/fw_rom.hex"
        : "build/circt_data_rom.hex",
    parameter logic [8*256-1:0] UCODE_HEX = "build/circt_ucode_rom.hex"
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
  localparam integer ADDR_W              = $clog2(MEM_WORDS);
  localparam bit     HARDEN_CT_TIMING    = (HARDEN_MASK & 32'h01) != 0;
  localparam bit     HARDEN_MAC_POWER    = (HARDEN_MASK & 32'h02) != 0;
  localparam bit     HARDEN_ECC_BLIND    = (HARDEN_MASK & 32'h04) != 0;
  localparam bit     HARDEN_BOOL_MASK    = (HARDEN_MASK & 32'h08) != 0;
  localparam bit     HARDEN_ARITH_MASK   = (HARDEN_MASK & 32'h10) != 0;
  localparam bit     HARDEN_GLITCH_SENSE = (HARDEN_MASK & 32'h20) != 0;
  localparam bit     HARDEN_FAULT_CHECK  = (HARDEN_MASK & 32'h40) != 0;
  localparam bit     HAS_MASK_LFSR       = HARDEN_BOOL_MASK || HARDEN_ARITH_MASK;
  localparam bit     HAS_FAULT_LOCKOUT   = HARDEN_GLITCH_SENSE || HARDEN_FAULT_CHECK;
  localparam integer CANARY_STAGES       = 16;

  reg  [       4:0] seed_idx;
  reg               busy_latched;
  reg  [       2:0] algo_latched;

  wire [ADDR_W-1:0] ebr_addr;
  wire [       3:0] ebr_wstrb;
  wire [      31:0] ebr_wdata;
  reg  [      31:0] mem_rdata;

  (* no_rw_check *)reg  [      31:0] mem          [MEM_WORDS];
  initial $readmemh(ROM_HEX, mem);

  always @(posedge clk) begin
    if (ebr_wstrb[0]) mem[ebr_addr][7:0] <= ebr_wdata[7:0];
    if (ebr_wstrb[1]) mem[ebr_addr][15:8] <= ebr_wdata[15:8];
    if (ebr_wstrb[2]) mem[ebr_addr][23:16] <= ebr_wdata[23:16];
    if (ebr_wstrb[3]) mem[ebr_addr][31:24] <= ebr_wdata[31:24];
    mem_rdata <= mem[ebr_addr];
  end

  wire [31:0] lfsr_rdata;
  generate
    if (HAS_MASK_LFSR) begin : gen_mask_lfsr
      reg  [31:0] lfsr_q;
      wire [31:0] lfsr_poly = lfsr_q[0] ? 32'h8020_0003 : 32'h0000_0000;
      wire [31:0] lfsr_step = {1'b0, lfsr_q[31:1]} ^ lfsr_poly;
      always @(posedge clk) begin
        if (rst) lfsr_q <= 32'h9E37_79B9;
        else if (seed_we) lfsr_q <= lfsr_step ^ {24'd0, seed_byte};
        else lfsr_q <= lfsr_step;
      end
      assign lfsr_rdata = lfsr_q;
    end else begin : gen_no_lfsr
      assign lfsr_rdata = 32'd0;
    end
  endgenerate

  wire       core_key_valid;
  wire [7:0] core_key_byte;
  wire       core_done;
  wire       core_fault_trig;
  wire       core_cpu_trap;
  wire       dummy_keep_bit;

  wire       glitch_trig;
  generate
    if (HARDEN_GLITCH_SENSE) begin : gen_glitch_sensor
      reg                    canary_armed;
      reg                    canary_launch;
      reg                    canary_trip_q;
      wire [CANARY_STAGES:0] canary_net;
      assign canary_net[0] = canary_launch;

      genvar gi;
      for (gi = 0; gi < CANARY_STAGES; gi = gi + 1) begin : gen_canary_lut
`ifdef SYNTHESIS
        (* keep *) SB_LUT4 #(
            .LUT_INIT(16'hAAAA)
        ) u_dly (
            .I0(canary_net[gi]),
            .I1(1'b0),
            .I2(1'b0),
            .I3(1'b0),
            .O (canary_net[gi+1])
        );
`else
        assign canary_net[gi+1] = canary_net[gi];
`endif
      end

      (* keep *)reg       busy_latched_n;
      (* keep *)reg [2:0] algo_latched_n;

      always @(posedge clk) begin
        if (rst) begin
          canary_armed   <= 1'b0;
          canary_launch  <= 1'b0;
          canary_trip_q  <= 1'b0;
          busy_latched_n <= 1'b1;
          algo_latched_n <= 3'b111;
        end else begin
          canary_armed  <= 1'b1;
          canary_launch <= ~canary_launch;
          if (canary_armed && (canary_net[CANARY_STAGES] != canary_launch)) canary_trip_q <= 1'b1;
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
      assign glitch_trig = canary_trip_q || ctrl_parity_err || proto_glitch || core_cpu_trap;
    end else begin : gen_no_glitch_sensor
      wire unused_glitch_in = &{1'b0, core_cpu_trap, algo_latched};
      assign glitch_trig = unused_glitch_in;
    end
  endgenerate

  wire fault_locked;
  wire fault_q_wire;
  generate
    if (HAS_FAULT_LOCKOUT) begin : gen_fault_lockout
      wire fault_trig_any = glitch_trig || (HARDEN_FAULT_CHECK && core_fault_trig);
      reg  fault_q;
      always @(posedge clk) begin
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

  always @(posedge clk) begin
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
      end else if (!USE_RV32 && HARDEN_MAC_POWER && seed_we && start) begin
        // Unreachable during valid protocol; preserves all 72 shadow MAC FFs in synthesis.
        key_byte[0] <= dummy_keep_bit;
      end
      if (core_done) begin
        done         <= 1'b1;
        busy_latched <= 1'b0;
      end
    end
  end

  generate
    if (USE_RV32) begin : gen_rv32_arch
      wire mmio_valid;
      wire mmio_we;
      wire [2:0] mmio_addr;
      wire [31:0] mmio_wdata;
      wire is_ctrl = (mmio_addr == 3'd0);
      wire is_lfsr = HAS_MASK_LFSR && (mmio_addr == 3'd7);
      wire alu_cmd_valid = mmio_valid && !is_ctrl && !is_lfsr;
      wire [31:0] alu_rdata;
      wire alu_busy;
      wire [31:0] mmio_rdata    = is_ctrl ? {28'd0, busy_latched, algo_latched}
                                      : is_lfsr ? lfsr_rdata
                                      : alu_rdata;

      assign core_key_valid  = mmio_valid && mmio_we && is_ctrl && mmio_wdata[8];
      assign core_key_byte   = mmio_wdata[7:0];
      assign core_done       = mmio_valid && mmio_we && is_ctrl && mmio_wdata[9];
      assign core_fault_trig = mmio_valid && mmio_we && is_ctrl && mmio_wdata[10];
      assign dummy_keep_bit  = 1'b0;

      tiny_rv32 #(
          .MEM_WORDS          (MEM_WORDS),
          .HARDEN_CT_TIMING   (HARDEN_CT_TIMING),
          .HARDEN_GLITCH_SENSE(HARDEN_GLITCH_SENSE),
          .ADDR_W             (ADDR_W)
      ) u_cpu (
          .clk       (clk),
          .rst       (rst || seed_we || fault_q_wire),
          .seed_we   (seed_we && !fault_q_wire),
          .seed_idx  (seed_idx),
          .seed_byte (seed_byte),
          .mem_addr  (ebr_addr),
          .mem_wstrb (ebr_wstrb),
          .mem_wdata (ebr_wdata),
          .mem_rdata (mem_rdata),
          .mmio_valid(mmio_valid),
          .mmio_we   (mmio_we),
          .mmio_addr (mmio_addr),
          .mmio_wdata(mmio_wdata),
          .mmio_rdata(mmio_rdata),
          .alu_busy  (alu_busy),
          .cpu_trap  (core_cpu_trap)
      );

      crypto_alu u_crypto_alu (
          .clk             (clk),
          .rst             (rst || fault_q_wire),
          .harden_mac_power(HARDEN_MAC_POWER),
          .cmd_valid       (alu_cmd_valid && !fault_q_wire),
          .cmd_we          (mmio_we),
          .cmd_addr        (mmio_addr),
          .cmd_wdata       (mmio_wdata),
          .rdata           (alu_rdata),
          .busy            (alu_busy)
      );
    end else begin : gen_circt_fsm_arch
      wire [10:0] circt_ucode_addr;
      wire [9:0] circt_data_addr;
      wire [31:0] circt_dummy_obs;
      reg [15:0] ucode_rdata;

      (* no_rw_check *) reg [15:0] ucode_mem[UCODE_WORDS];
      initial $readmemh(UCODE_HEX, ucode_mem);
      always @(posedge clk) begin
        ucode_rdata <= ucode_mem[circt_ucode_addr];
      end

      assign ebr_addr       = circt_data_addr[ADDR_W-1:0];
      assign core_cpu_trap  = 1'b0;
      assign dummy_keep_bit = ^circt_dummy_obs;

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
          .harden_ct_timing (HARDEN_CT_TIMING),
          .harden_mac_power (HARDEN_MAC_POWER),
          .harden_ecc_blind (HARDEN_ECC_BLIND),
          .harden_bool_mask (HARDEN_BOOL_MASK),
          .harden_arith_mask(HARDEN_ARITH_MASK),
          .harden_fault_chk (HARDEN_FAULT_CHECK),
          .ucode_addr       (circt_ucode_addr),
          .mem_addr         (circt_data_addr),
          .mem_wstrb        (ebr_wstrb),
          .mem_wdata        (ebr_wdata),
          .key_byte         (core_key_byte),
          .key_valid        (core_key_valid),
          .done             (core_done),
          .fault_trig       (core_fault_trig),
          .dummy_obs        (circt_dummy_obs)
      );
    end
  endgenerate
endmodule
