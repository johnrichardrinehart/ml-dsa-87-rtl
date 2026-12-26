// Top-level iCE40UP5K-SG48 key generator supporting 7 PQC and ECC algorithms.
// Build-time parameters: MEM_WORDS (EBR depth, default 2048 = 16 EBRs) and SC_HARDENED (default 1'b0).
module pqc_ecc_ice40 #(
    parameter integer             MEM_WORDS   = 2048,
    parameter bit                 SC_HARDENED = 1'b0,
    parameter logic   [8*256-1:0] ROM_HEX     = "rtl/fw_rom.hex"
) (
    input  wire       clk,
    input  wire       rst,
    input  wire       start,
    input  wire [2:0] algo_sel,
    input  wire [7:0] seed_byte,
    input  wire       seed_we,
    output reg  [7:0] key_byte,
    output reg        key_valid,
    output reg        done
);
  localparam integer ADDR_W = $clog2(MEM_WORDS);

  reg  [       4:0] seed_idx;
  reg               start_latched;
  reg  [       2:0] algo_latched;

  wire [ADDR_W-1:0] ebr_addr;
  wire [       3:0] ebr_wstrb;
  wire [      31:0] ebr_wdata;
  reg  [      31:0] mem_rdata;

  (* no_rw_check *)reg  [      31:0] mem           [MEM_WORDS];
  initial $readmemh(ROM_HEX, mem);

  always @(posedge clk) begin
    if (ebr_wstrb[0]) mem[ebr_addr][7:0] <= ebr_wdata[7:0];
    if (ebr_wstrb[1]) mem[ebr_addr][15:8] <= ebr_wdata[15:8];
    if (ebr_wstrb[2]) mem[ebr_addr][23:16] <= ebr_wdata[23:16];
    if (ebr_wstrb[3]) mem[ebr_addr][31:24] <= ebr_wdata[31:24];
    mem_rdata <= mem[ebr_addr];
  end

  wire        mmio_valid;
  wire        mmio_we;
  wire [ 2:0] mmio_addr;
  wire [31:0] mmio_wdata;

  wire        is_ctrl = (mmio_addr == 3'd0);
  wire        alu_cmd_valid = mmio_valid && !is_ctrl;
  wire [31:0] alu_rdata;
  wire        alu_busy;
  wire [31:0] mmio_rdata = is_ctrl ? {28'd0, start_latched, algo_latched} : alu_rdata;

  always @(posedge clk) begin
    if (rst) begin
      seed_idx      <= 5'd0;
      start_latched <= 1'b0;
      algo_latched  <= 3'd0;
      key_byte      <= 8'd0;
      key_valid     <= 1'b0;
      done          <= 1'b0;
    end else begin
      key_valid <= 1'b0;
      done      <= 1'b0;
      if (seed_we) seed_idx <= seed_idx + 5'd1;
      if (start && !start_latched) begin
        start_latched <= 1'b1;
        algo_latched  <= algo_sel;
      end
      if (mmio_valid && mmio_we && is_ctrl) begin
        if (mmio_wdata[8]) begin
          key_valid <= 1'b1;
          key_byte  <= mmio_wdata[7:0];
        end
        if (mmio_wdata[9]) begin
          done          <= 1'b1;
          start_latched <= 1'b0;
        end
      end
    end
  end

  tiny_rv32 #(
      .MEM_WORDS  (MEM_WORDS),
      .SC_HARDENED(SC_HARDENED),
      .ADDR_W     (ADDR_W)
  ) u_cpu (
      .clk       (clk),
      .rst       (rst || seed_we),
      .seed_we   (seed_we),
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
      .alu_busy  (alu_busy)
  );

  crypto_alu u_crypto_alu (
      .clk        (clk),
      .rst        (rst),
      .sc_hardened(SC_HARDENED),
      .cmd_valid  (alu_cmd_valid),
      .cmd_we     (mmio_we),
      .cmd_addr   (mmio_addr),
      .cmd_wdata  (mmio_wdata),
      .rdata      (alu_rdata),
      .busy       (alu_busy)
  );
endmodule
