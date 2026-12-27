// Compact multi-cycle RV32IC processor with EBR-backed register file and shared 33-bit ALU/AGU.
// HARDEN_CT_TIMING enforces fixed 31-cycle shifts; HARDEN_GLITCH_SENSE enables opcode/PC traps.
module tiny_rv32 #(
    parameter integer MEM_WORDS           = 2048,
    parameter bit     HARDEN_CT_TIMING    = 1'b0,
    parameter bit     HARDEN_GLITCH_SENSE = 1'b0,
    parameter integer ADDR_W              = $clog2(MEM_WORDS)
) (
    input  wire              clk,
    input  wire              rst,
    input  wire              seed_we,
    input  wire [       4:0] seed_idx,
    input  wire [       7:0] seed_byte,
    output reg  [ADDR_W-1:0] mem_addr,
    output reg  [       3:0] mem_wstrb,
    output reg  [      31:0] mem_wdata,
    input  wire [      31:0] mem_rdata,
    output reg               mmio_valid,
    output reg               mmio_we,
    output wire [       2:0] mmio_addr,
    output wire [      31:0] mmio_wdata,
    input  wire [      31:0] mmio_rdata,
    input  wire              alu_busy,
    output wire              cpu_trap
);
  localparam logic   [       2:0] S_IF0       = 3'd0;
  localparam logic   [       2:0] S_IF1       = 3'd1;
  localparam logic   [       2:0] S_IF2       = 3'd2;
  localparam logic   [       2:0] S_RS1       = 3'd3;
  localparam logic   [       2:0] S_EXEC      = 3'd4;
  localparam logic   [       2:0] S_LOAD_WB   = 3'd5;
  localparam logic   [       2:0] S_ALU_WAIT  = 3'd6;
  localparam logic   [       2:0] S_SHIFT     = 3'd7;

  localparam integer              REG_BASE_I  = MEM_WORDS - 32;
  localparam integer              SEED_BASE_I = MEM_WORDS - 8;
  localparam logic   [ADDR_W-1:0] REG_BASE    = REG_BASE_I     [ADDR_W-1:0];
  localparam logic   [ADDR_W-1:0] SEED_BASE   = SEED_BASE_I    [ADDR_W-1:0];

  reg [       2:0] state;
  reg [ADDR_W+1:1] pc;
  reg [      31:0] ir;
  reg              inst_is_rvc;
  reg [      31:0] rs1_val;
  reg [       4:0] sh_rem;

  function automatic [ADDR_W-1:0] reg_addr(input logic [4:0] r);
    begin
      reg_addr = {REG_BASE[ADDR_W-1:5], r};
    end
  endfunction

  function automatic [31:0] expand_rvc(input logic [15:0] c);
    reg [4:0] rd_p, rs1_p, rd_full, rs2_full;
    reg [11:0] uimm_lw, uimm_lwsp, uimm_swsp;
    begin
      rd_p       = {2'b01, c[4:2]};
      rs1_p      = {2'b01, c[9:7]};
      rd_full    = c[11:7];
      rs2_full   = c[6:2];
      uimm_lw    = {5'd0, c[5], c[12:10], c[6], 2'b00};
      uimm_lwsp  = {4'd0, c[3:2], c[12], c[6:4], 2'b00};
      uimm_swsp  = {4'd0, c[8:7], c[12:9], 2'b00};
      expand_rvc = 32'h00000013;
      case (c[1:0])
        2'b00: begin
          case (c[15:13])
            3'b000: begin
              expand_rvc = {2'b00, c[10:7], c[12:11], c[5], c[6], 2'b00, 5'd2, 3'b000, rd_p, 7'h13};
            end
            3'b010:  expand_rvc = {uimm_lw, rs1_p, 3'b010, rd_p, 7'h03};
            3'b110: begin
              expand_rvc = {uimm_lw[11:5], rd_p, rs1_p, 3'b010, uimm_lw[4:0], 7'h23};
            end
            default: ;
          endcase
        end
        2'b01: begin
          case (c[15:13])
            3'b000: begin
              expand_rvc = {{7{c[12]}}, c[6:2], rd_full, 3'b000, rd_full, 7'h13};
            end
            3'b001: begin
              expand_rvc = {
                c[12],
                c[8],
                c[10:9],
                c[6],
                c[7],
                c[2],
                c[11],
                c[5:3],
                c[12],
                {8{c[12]}},
                5'd1,
                7'h6f
              };
            end
            3'b010:  expand_rvc = {{7{c[12]}}, c[6:2], 5'd0, 3'b000, rd_full, 7'h13};
            3'b011: begin
              expand_rvc = (rd_full == 5'd2)
                                ? {{3{c[12]}}, c[4:3], c[5], c[2], c[6], 4'b0000,
                                   5'd2, 3'b000, 5'd2, 7'h13}
                                : {{15{c[12]}}, c[6:2], rd_full, 7'h37};
            end
            3'b100: begin
              case (c[11:10])
                2'b00:   expand_rvc = {7'h00, c[6:2], rs1_p, 3'b101, rs1_p, 7'h13};
                2'b01:   expand_rvc = {7'h20, c[6:2], rs1_p, 3'b101, rs1_p, 7'h13};
                2'b10: begin
                  expand_rvc = {{7{c[12]}}, c[6:2], rs1_p, 3'b111, rs1_p, 7'h13};
                end
                2'b11: begin
                  case (c[6:5])
                    2'b00: begin
                      expand_rvc = {7'h20, rd_p, rs1_p, 3'b000, rs1_p, 7'h33};
                    end
                    2'b01: begin
                      expand_rvc = {7'h00, rd_p, rs1_p, 3'b100, rs1_p, 7'h33};
                    end
                    2'b10: begin
                      expand_rvc = {7'h00, rd_p, rs1_p, 3'b110, rs1_p, 7'h33};
                    end
                    2'b11: begin
                      expand_rvc = {7'h00, rd_p, rs1_p, 3'b111, rs1_p, 7'h33};
                    end
                    default: ;
                  endcase
                end
                default: ;
              endcase
            end
            3'b101: begin
              expand_rvc = {
                c[12],
                c[8],
                c[10:9],
                c[6],
                c[7],
                c[2],
                c[11],
                c[5:3],
                c[12],
                {8{c[12]}},
                5'd0,
                7'h6f
              };
            end
            3'b110, 3'b111: begin
              expand_rvc = {
                c[12],
                {2{c[12]}},
                c[12],
                c[6:5],
                c[2],
                5'd0,
                rs1_p,
                {2'b00, c[13]},
                c[11:10],
                c[4:3],
                c[12],
                7'h63
              };
            end
            default: ;
          endcase
        end
        2'b10: begin
          case (c[15:13])
            3'b000:  expand_rvc = {7'h00, rs2_full, rd_full, 3'b001, rd_full, 7'h13};
            3'b010:  expand_rvc = {uimm_lwsp, 5'd2, 3'b010, rd_full, 7'h03};
            3'b100: begin
              if (!c[12] && rs2_full == 5'd0) begin
                expand_rvc = {12'd0, rd_full, 3'b000, 5'd0, 7'h67};
              end else if (!c[12]) begin
                expand_rvc = {7'h00, rs2_full, 5'd0, 3'b000, rd_full, 7'h33};
              end else if (rs2_full == 5'd0) begin
                expand_rvc = {12'd0, rd_full, 3'b000, 5'd1, 7'h67};
              end else begin
                expand_rvc = {7'h00, rs2_full, rd_full, 3'b000, rd_full, 7'h33};
              end
            end
            3'b110: begin
              expand_rvc = {uimm_swsp[11:5], rs2_full, 5'd2, 3'b010, uimm_swsp[4:0], 7'h23};
            end
            default: ;
          endcase
        end
        default: ;
      endcase
    end
  endfunction

  wire [15:0] if1_hw = pc[1] ? mem_rdata[31:16] : mem_rdata[15:0];
  wire if1_is_rvc = (if1_hw[1:0] != 2'b11);
  wire if1_split32 = pc[1] & ~if1_is_rvc;
  wire [31:0] if1_ir = if1_is_rvc ? expand_rvc(if1_hw) : mem_rdata;
  wire [31:0] if2_ir = {mem_rdata[15:0], ir[15:0]};

  wire [6:0] opcode = ir[6:0];
  wire [4:0] rd = ir[11:7];
  wire [2:0] funct3 = ir[14:12];
  wire [4:0] rs2 = ir[24:20];
  wire funct7_5 = ir[30];

  wire is_store = (opcode == 7'h23);
  wire [31:0] imm_is = {{20{ir[31]}}, ir[31:25], is_store ? ir[11:7] : ir[24:20]};
  wire [ADDR_W+1:1] imm_b = {{(ADDR_W - 11) {ir[31]}}, ir[31], ir[7], ir[30:25], ir[11:8]};
  wire [31:0] imm_u = {ir[31:12], 12'd0};
  wire [ADDR_W+1:1] imm_j = {ir[ADDR_W+1:12], ir[20], ir[30:21]};

  wire [ADDR_W+1:0] pc_bytes = {pc, 1'b0};
  wire [ADDR_W+1:0] pc_step  = ((state == S_IF1) || inst_is_rvc)
        ? {{(ADDR_W){1'b0}}, 2'd2}
        : {{(ADDR_W-1){1'b0}}, 3'd4};
  wire [ADDR_W+1:0] seq_pc = pc_bytes + pc_step;

  // EBR word REG_BASE holds x0, initialized to 32'd0 and write-protected by rd_nz.
  wire [31:0] v1 = rs1_val;
  wire [31:0] v2 = mem_rdata;

  wire is_op_reg = (opcode == 7'h33);
  wire is_alu = (opcode == 7'h13) | is_op_reg;
  wire is_branch = (opcode == 7'h63);
  wire [31:0] alu_b = (is_op_reg | is_branch) ? v2 : imm_is;
  wire do_sub = is_branch | (is_op_reg & funct7_5) | (is_alu & (funct3[2:1] == 2'b01));
  wire [32:0] sum33 = {1'b0, v1} + {1'b0, do_sub ? ~alu_b : alu_b} + {32'd0, do_sub};
  wire lt_unsign = ~sum33[32];
  wire lt_signed = (v1[31] != alu_b[31]) ? v1[31] : lt_unsign;
  wire eq_flag = (sum33[31:0] == 32'd0);

  wire is_shift_op = is_alu && (funct3 == 3'b001 || funct3 == 3'b101);
  wire [31:0] sh_next_val = (funct3 == 3'b001)
        ? {rs1_val[30:0], 1'b0}
        : {funct7_5 & rs1_val[31], rs1_val[31:1]};

  reg [31:0] alu_out;
  always_comb begin
    case (funct3)
      3'b000:  alu_out = sum33[31:0];
      3'b010:  alu_out = {31'd0, lt_signed};
      3'b011:  alu_out = {31'd0, lt_unsign};
      3'b100:  alu_out = v1 ^ alu_b;
      3'b110:  alu_out = v1 | alu_b;
      3'b111:  alu_out = v1 & alu_b;
      default: alu_out = v1;
    endcase
  end

  reg br_take;
  always_comb begin
    case (funct3)
      3'b000:  br_take = eq_flag;
      3'b001:  br_take = ~eq_flag;
      3'b100:  br_take = lt_signed;
      3'b101:  br_take = ~lt_signed;
      3'b110:  br_take = lt_unsign;
      3'b111:  br_take = ~lt_unsign;
      default: br_take = 1'b0;
    endcase
  end

  wire [ADDR_W+1:0] eff_addr = sum33[ADDR_W+1:0];
  wire              is_mmio = sum33[14];
  assign mmio_addr  = eff_addr[4:2];
  assign mmio_wdata = v2;

  wire [15:0] ld_h = rs1_val[1] ? mem_rdata[31:16] : mem_rdata[15:0];
  wire [ 7:0] ld_b = rs1_val[0] ? ld_h[15:8] : ld_h[7:0];
  reg  [31:0] ld_val;
  always_comb begin
    case (funct3)
      3'b000:  ld_val = {{24{ld_b[7]}}, ld_b};
      3'b001:  ld_val = {{16{ld_h[15]}}, ld_h};
      3'b010:  ld_val = mem_rdata;
      3'b100:  ld_val = {24'd0, ld_b};
      3'b101:  ld_val = {16'd0, ld_h};
      default: ld_val = mem_rdata;
    endcase
  end

  wire [ 1:0] st_boff = seed_we ? seed_idx[1:0] : eff_addr[1:0];
  wire [ 7:0] st_bval = seed_we ? seed_byte : v2[7:0];
  reg  [ 3:0] st_strb;
  reg  [31:0] st_data;
  always_comb begin
    if (seed_we || funct3[1:0] == 2'b00) begin
      st_strb = 4'b0001 << st_boff;
      st_data = {4{st_bval}};
    end else if (funct3[1:0] == 2'b01) begin
      st_strb = eff_addr[1] ? 4'b1100 : 4'b0011;
      st_data = {2{v2[15:0]}};
    end else begin
      st_strb = 4'b1111;
      st_data = v2;
    end
  end

  wire [ADDR_W+1:1] pc_rel_off = (opcode == 7'h6f) ? imm_j : imm_b;
  wire [ADDR_W+1:1] pc_rel_tgt = pc + pc_rel_off;
  wire [ADDR_W+1:1] br_target = br_take ? pc_rel_tgt : seq_pc[ADDR_W+1:1];

  reg [31:0] exec_wb;
  always_comb begin
    case (opcode)
      7'h37: exec_wb = imm_u;
      7'h6f, 7'h67: exec_wb = {{(30 - ADDR_W) {1'b0}}, seq_pc};
      7'h03: exec_wb = mmio_rdata;
      default: exec_wb = alu_out;
    endcase
  end

  wire rd_nz = (rd != 5'd0);
  wire sh_done = HARDEN_CT_TIMING ? (sh_rem == 5'd0) : (rs2 == 5'd0);
  wire exec_sh0 = (!HARDEN_CT_TIMING) && (alu_b[4:0] == 5'd0);

  wire valid_exec_op = (opcode == 7'h37) || (opcode == 7'h6f) || (opcode == 7'h67)
                      || (opcode == 7'h63) || (opcode == 7'h03) || (opcode == 7'h23)
                      || (opcode == 7'h13) || (opcode == 7'h33);
  wire pc_oob_trap = (pc[ADDR_W+1:2] >= REG_BASE);
  wire rvc_zero_trap = (state == S_IF1) && !seed_we && (if1_hw == 16'h0000);
  wire bad_op_trap = (state == S_EXEC) && !seed_we && !valid_exec_op;
  assign cpu_trap = HARDEN_GLITCH_SENSE ? (pc_oob_trap || rvc_zero_trap || bad_op_trap) : 1'b0;

  always_comb begin
    mem_addr = pc[ADDR_W+1:2];
    mem_wstrb = 4'b0000;
    mem_wdata  = (seed_we || is_store) ? st_data
                   : (state == S_LOAD_WB)  ? ld_val
                   : (state == S_SHIFT)    ? rs1_val
                   : exec_wb;
    mmio_valid = 1'b0;
    mmio_we = 1'b0;

    if (seed_we) begin
      mem_addr  = {SEED_BASE[ADDR_W-1:3], seed_idx[4:2]};
      mem_wstrb = st_strb;
    end else begin
      case (state)
        S_IF0:   mem_addr = pc[ADDR_W+1:2];
        S_IF1:   mem_addr = if1_split32 ? seq_pc[ADDR_W+1:2] : reg_addr(if1_ir[19:15]);
        S_IF2:   mem_addr = reg_addr(if2_ir[19:15]);
        S_RS1:   mem_addr = reg_addr(rs2);
        S_EXEC: begin
          case (opcode)
            7'h37, 7'h6f, 7'h67: begin
              mem_addr  = reg_addr(rd);
              mem_wstrb = rd_nz ? 4'b1111 : 4'b0000;
            end
            7'h63: begin
              mem_addr = br_target[ADDR_W+1:2];
            end
            7'h13, 7'h33: begin
              if (!is_shift_op || exec_sh0) begin
                mem_addr  = reg_addr(rd);
                mem_wstrb = rd_nz ? 4'b1111 : 4'b0000;
              end
            end
            7'h03: begin
              if (is_mmio) begin
                mmio_valid = 1'b1;
                mem_addr   = reg_addr(rd);
                mem_wstrb  = rd_nz ? 4'b1111 : 4'b0000;
              end else begin
                mem_addr = eff_addr[ADDR_W+1:2];
              end
            end
            7'h23: begin
              if (is_mmio) begin
                mmio_valid = 1'b1;
                mmio_we    = 1'b1;
                // Keep rs2 driven on mem_rdata while multi-cycle crypto_alu runs.
                mem_addr = (eff_addr[4:2] == 3'd0)
                                    ? seq_pc[ADDR_W+1:2]
                                    : reg_addr(rs2);
              end else begin
                mem_addr  = eff_addr[ADDR_W+1:2];
                mem_wstrb = st_strb;
              end
            end
            default: ;
          endcase
        end
        S_SHIFT: begin
          mem_addr = reg_addr(rd);
          if (sh_done) mem_wstrb = rd_nz ? 4'b1111 : 4'b0000;
        end
        S_LOAD_WB: begin
          mem_addr  = reg_addr(rd);
          mem_wstrb = rd_nz ? 4'b1111 : 4'b0000;
        end
        S_ALU_WAIT: begin
          mem_addr = alu_busy ? reg_addr(rs2) : pc[ADDR_W+1:2];
        end
        default: ;
      endcase
    end
  end

  always @(posedge clk) begin
    if (rst) begin
      state       <= S_IF0;
      pc          <= {(ADDR_W + 1) {1'b0}};
      ir          <= 32'h00000013;
      inst_is_rvc <= 1'b0;
      rs1_val     <= 32'd0;
      sh_rem      <= 5'd0;
    end else begin
      case (state)
        S_IF0:   state <= S_IF1;
        S_IF1: begin
          if (if1_split32) begin
            ir[15:0] <= if1_hw;
            state    <= S_IF2;
          end else begin
            ir          <= if1_ir;
            inst_is_rvc <= if1_is_rvc;
            state       <= S_RS1;
          end
        end
        S_IF2: begin
          ir          <= if2_ir;
          inst_is_rvc <= 1'b0;
          state       <= S_RS1;
        end
        S_RS1: begin
          rs1_val <= mem_rdata;
          state   <= S_EXEC;
        end
        S_EXEC: begin
          case (opcode)
            7'h6f: begin
              pc <= pc_rel_tgt;
              state <= S_IF0;
            end
            7'h67: begin
              pc <= eff_addr[ADDR_W+1:1];
              state <= S_IF0;
            end
            7'h63: begin
              pc <= br_target;
              state <= S_IF1;
            end
            7'h03: begin
              if (is_mmio) begin
                pc    <= seq_pc[ADDR_W+1:1];
                state <= S_IF0;
              end else begin
                rs1_val[1:0] <= eff_addr[1:0];
                state        <= S_LOAD_WB;
              end
            end
            7'h23: begin
              pc <= seq_pc[ADDR_W+1:1];
              if (is_mmio) state <= (eff_addr[4:2] == 3'd0) ? S_IF1 : S_ALU_WAIT;
              else state <= S_IF0;
            end
            default: begin
              if (is_shift_op && !exec_sh0) begin
                if (HARDEN_CT_TIMING) sh_rem <= 5'd30;
                if (alu_b[4:0] != 5'd0) begin
                  ir[24:20] <= alu_b[4:0] - 5'd1;
                  rs1_val   <= sh_next_val;
                end else begin
                  ir[24:20] <= 5'd0;
                end
                state <= S_SHIFT;
              end else begin
                pc    <= seq_pc[ADDR_W+1:1];
                state <= S_IF0;
              end
            end
          endcase
        end
        S_SHIFT: begin
          if (sh_done) begin
            pc    <= seq_pc[ADDR_W+1:1];
            state <= S_IF0;
          end else begin
            if (HARDEN_CT_TIMING) sh_rem <= sh_rem - 5'd1;
            if (rs2 != 5'd0) begin
              ir[24:20] <= rs2 - 5'd1;
              rs1_val   <= sh_next_val;
            end
          end
        end
        S_LOAD_WB: begin
          pc    <= seq_pc[ADDR_W+1:1];
          state <= S_IF0;
        end
        S_ALU_WAIT: begin
          if (!alu_busy) state <= S_IF1;
        end
        default: state <= S_IF0;
      endcase
    end
  end
endmodule
