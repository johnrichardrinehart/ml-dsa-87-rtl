// RTL verification testbench for pqc_ecc_ice40 across all 7 algorithms.

`timescale 1ns / 1ps

module tb_pqc_ecc;
  reg        clk = 1'b0;
  reg        rst = 1'b1;
  reg        start = 1'b0;
  reg  [2:0] algo_sel = 3'd0;
  reg  [7:0] seed_byte = 8'd0;
  reg        seed_we = 1'b0;
  wire [7:0] key_byte;
  wire       key_valid;
  wire       done;
  wire       fault;

  pqc_ecc_ice40 #(
      .ROM_HEX  ("build/circt_data_rom.hex"),
      .UCODE_HEX("build/circt_ucode_rom.hex")
  ) dut (
      .clk      (clk),
      .rst      (rst),
      .start    (start),
      .algo_sel (algo_sel),
      .seed_byte(seed_byte),
      .seed_we  (seed_we),
      .key_byte (key_byte),
      .key_valid(key_valid),
      .done     (done),
      .fault    (fault)
  );

  always #5 clk = ~clk;

  reg [7:0] seed_mem [  32];
  reg [7:0] exp_algo0[3872];
  reg [7:0] exp_algo1[5984];
  reg [7:0] exp_algo2[7488];
  reg [7:0] exp_algo3[  96];
  reg [7:0] exp_algo4[  97];
  reg [7:0] exp_algo5[ 145];
  reg [7:0] exp_algo6[ 199];

  function automatic [7:0] get_expected(input integer algo, input integer idx);
    begin
      case (algo)
        0:       get_expected = exp_algo0[idx];
        1:       get_expected = exp_algo1[idx];
        2:       get_expected = exp_algo2[idx];
        3:       get_expected = exp_algo3[idx];
        4:       get_expected = exp_algo4[idx];
        5:       get_expected = exp_algo5[idx];
        6:       get_expected = exp_algo6[idx];
        default: get_expected = 8'h00;
      endcase
    end
  endfunction

  function automatic integer get_exp_len(input integer algo);
    begin
      case (algo)
        0:       get_exp_len = 3872;
        1:       get_exp_len = 5984;
        2:       get_exp_len = 7488;
        3:       get_exp_len = 96;
        4:       get_exp_len = 97;
        5:       get_exp_len = 145;
        6:       get_exp_len = 199;
        default: get_exp_len = 0;
      endcase
    end
  endfunction

  integer i, a, out_idx, exp_len;
  longint unsigned cyc;

  initial begin
    $readmemh("build/golden/seed.hex", seed_mem);
    $readmemh("build/golden/algo0_mldsa44.hex", exp_algo0);
    $readmemh("build/golden/algo1_mldsa65.hex", exp_algo1);
    $readmemh("build/golden/algo2_mldsa87.hex", exp_algo2);
    $readmemh("build/golden/algo3_ed25519.hex", exp_algo3);
    $readmemh("build/golden/algo4_p256.hex", exp_algo4);
    $readmemh("build/golden/algo5_p384.hex", exp_algo5);
    $readmemh("build/golden/algo6_p521.hex", exp_algo6);

    repeat (4) @(posedge clk);
    rst <= 1'b0;
    @(posedge clk);

    // Stream 32-byte seed over external pins
    for (i = 0; i < 32; i = i + 1) begin
      seed_we   <= 1'b1;
      seed_byte <= seed_mem[i];
      @(posedge clk);
    end
    seed_we <= 1'b0;
    repeat (4) @(posedge clk);

    // Run all 7 keygen algorithms sequentially on the same virtualized FPGA core
    for (a = 0; a < 7; a = a + 1) begin
      exp_len = get_exp_len(a);
      out_idx = 0;
      cyc     = 0;

      algo_sel <= a[2:0];
      start    <= 1'b1;
      @(posedge clk);
      start <= 1'b0;

      while (!done) begin
        @(posedge clk);
        cyc = cyc + 1;
        if (key_valid) begin
          if (out_idx >= exp_len) begin
            $display("FAIL algo %0d: extra byte emitted at idx %0d", a, out_idx);
            $fatal(1);
          end
          if (key_byte !== get_expected(a, out_idx)) begin
            $display("FAIL algo %0d byte %0d: got 0x%02x expected 0x%02x (cyc=%0d)", a, out_idx,
                     key_byte, get_expected(a, out_idx), cyc);
            $fatal(1);
          end
          out_idx = out_idx + 1;
        end
        if (cyc > 64'd1_500_000_000) begin
          $display("FAIL algo %0d: timeout after %0d cycles (out_idx=%0d/%0d)", a, cyc, out_idx,
                   exp_len);
          $fatal(1);
        end
      end

      // Check if key_valid pulsed on the same cycle as done
      if (out_idx != exp_len) begin
        $display("FAIL algo %0d: length mismatch got %0d expected %0d", a, out_idx, exp_len);
        $fatal(1);
      end
      $display("RTL PASS algo %0d: %0d bytes 100%% bit-exact (%0d cycles)", a, out_idx, cyc);
      repeat (10) @(posedge clk);
    end

    $display("ALL 7 ALGORITHMS (17,881 BYTES TOTAL) PASSED VERILATOR RTL SIMULATION!");
    $finish;
  end
endmodule
