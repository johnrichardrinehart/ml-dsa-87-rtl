// CIRCT MLIR hardware datapath for 32x32->72-bit shift-and-add multiply-accumulate (0 DSP blocks).
// Input harden_mac_power (HARDEN_MASK bit 1) enables a shadow 72-bit accumulator on 0 multiplier bits.
module {
  hw.module @crypto_alu(
    in  %clk              : !seq.clock,
    in  %rst              : i1,
    in  %harden_mac_power : i1,
    in  %cmd_valid        : i1,
    in  %cmd_we      : i1,
    in  %cmd_addr    : i3,
    in  %cmd_wdata   : i32,
    out rdata        : i32,
    out busy         : i1
  ) {
    %true    = hw.constant true
    %false   = hw.constant false
    %c2_i3   = hw.constant 2 : i3
    %c3_i3   = hw.constant 3 : i3
    %c4_i3   = hw.constant 4 : i3
    %c5_i3   = hw.constant 5 : i3
    %c6_i3   = hw.constant 6 : i3
    %c0_i5   = hw.constant 0 : i5
    %c1_i5   = hw.constant 1 : i5
    %c31_i5  = hw.constant 31 : i5
    %c0_i8   = hw.constant 0 : i8
    %c0_i27  = hw.constant 0 : i27
    %c0_i32  = hw.constant 0 : i32
    %c1_i32  = hw.constant 1 : i32
    %c0_i64  = hw.constant 0 : i64
    %c0_i72  = hw.constant 0 : i72

    %op_a      = seq.compreg %next_op_a,  %clk reset %rst, %c0_i64 : i64
    %acc       = seq.compreg %next_acc,   %clk reset %rst, %c0_i72 : i72
    %dummy_acc = seq.compreg %next_dummy, %clk reset %rst, %c0_i72 : i72
    %idx       = seq.compreg %next_idx,   %clk reset %rst, %c0_i5  : i5
    %is_busy   = seq.compreg %next_busy,  %clk reset %rst, %false  : i1

    %acc_lo   = comb.extract %acc from 0 : (i72) -> i32
    %dummy_lo = comb.extract %dummy_acc from 0 : (i72) -> i32

    %idle    = comb.xor %is_busy, %true : i1
    %fire    = comb.and %cmd_valid, %idle : i1
    %fire_we = comb.and %fire, %cmd_we : i1
    %not_we  = comb.xor %cmd_we, %true : i1
    %fire_re = comb.and %fire, %not_we : i1

    %is_a_lo    = comb.icmp eq %cmd_addr, %c2_i3 : i3
    %is_zero_hi = comb.icmp eq %cmd_addr, %c3_i3 : i3
    %is_hi_pop  = comb.icmp eq %cmd_addr, %c4_i3 : i3
    %is_mac     = comb.icmp eq %cmd_addr, %c5_i3 : i3
    %is_dpop    = comb.icmp eq %cmd_addr, %c6_i3 : i3

    %we_alo  = comb.and %fire_we, %is_a_lo : i1
    %we_zhi  = comb.and %fire_we, %is_zero_hi : i1
    %re_pop  = comb.and %fire_re, %is_hi_pop : i1
    %we_mac  = comb.and %fire_we, %is_mac : i1
    %re_dp0  = comb.and %fire_re, %is_dpop : i1
    %re_dpop = comb.and %harden_mac_power, %re_dp0 : i1

    %sh_amt    = comb.concat %c0_i27, %idx : i27, i5
    %b_sh      = comb.shru %cmd_wdata, %sh_amt : i32
    %b_m       = comb.and %b_sh, %c1_i32 : i32
    %b_bit     = comb.icmp ne %b_m, %c0_i32 : i32
    %not_b_bit = comb.xor %b_bit, %true : i1
    %do_add    = comb.and %is_busy, %b_bit : i1
    %busy_nb   = comb.and %is_busy, %not_b_bit : i1
    %do_dummy  = comb.and %harden_mac_power, %busy_nb : i1

    %add_lhs = comb.mux %do_dummy, %dummy_acc, %acc : i72
    %a_ext   = comb.concat %c0_i8, %op_a : i8, i64
    %acc_sum = comb.add %add_lhs, %a_ext : i72

    %idx_inc   = comb.add %idx, %c1_i5 : i5
    %next_idx  = comb.mux %is_busy, %idx_inc, %c0_i5 : i5
    %is_last   = comb.icmp eq %idx, %c31_i5 : i5
    %not_last  = comb.xor %is_last, %true : i1
    %stay_busy = comb.and %is_busy, %not_last : i1
    %next_busy = comb.or %we_mac, %stay_busy : i1

    %a_lo63    = comb.extract %op_a from 0 : (i64) -> i63
    %a_shl1    = comb.concat %a_lo63, %false : i63, i1
    %a_load    = comb.concat %c0_i32, %cmd_wdata : i32, i32
    %a_step    = comb.mux %is_busy, %a_shl1, %op_a : i64
    %next_op_a = comb.mux %we_alo, %a_load, %a_step : i64

    %acc_up40 = comb.extract %acc from 32 : (i72) -> i40
    %acc_pop  = comb.concat %c0_i32, %acc_up40 : i32, i40
    %ac_0     = comb.mux %re_pop, %acc_pop, %acc  : i72
    %ac_1     = comb.mux %do_add, %acc_sum, %ac_0 : i72
    %next_acc = comb.mux %we_zhi, %c0_i72,  %ac_1 : i72

    %dum_up40   = comb.extract %dummy_acc from 32 : (i72) -> i40
    %dum_pop    = comb.concat %c0_i32, %dum_up40 : i32, i40
    %dm_0       = comb.mux %re_dpop,  %dum_pop, %dummy_acc : i72
    %dm_1       = comb.mux %do_dummy, %acc_sum, %dm_0      : i72
    %next_dummy = comb.mux %we_zhi,   %c0_i72,  %dm_1      : i72

    %show_dummy = comb.and %harden_mac_power, %is_dpop : i1
    %out_rdata  = comb.mux %show_dummy, %dummy_lo, %acc_lo : i32

    hw.output %out_rdata, %is_busy : i32, i1
  }
}
