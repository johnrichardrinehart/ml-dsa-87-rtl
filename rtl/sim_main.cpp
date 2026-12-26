// Cycle-driven C++ testbench for both RTL and post-P&R icebox_vlog netlists.
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#endif
#include "Vpqc_ecc_ice40.h"
#ifndef POST_PNR
#include "Vpqc_ecc_ice40___024root.h"
#endif
#include "verilated.h"
#ifdef __clang__
#pragma clang diagnostic pop
#endif
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {

std::vector<uint8_t> load_hex(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        exit(1);
    }
    std::vector<uint8_t> v;
    char line[64];
    while (fgets(line, sizeof(line), f) != nullptr) {
        const char *p = line;
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            char *end = nullptr;
            const unsigned long b = strtoul(p, &end, 16);
            if (end == p) {
                break;
            }
            v.push_back(static_cast<uint8_t>(b));
            p = end;
        }
    }
    if (fclose(f) != 0) {
        perror(path);
        exit(1);
    }
    return v;
}

} // namespace

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    const int target_algo = (argc > 1) ? static_cast<int>(strtol(argv[1], nullptr, 10)) : -1;

    const char *const gfiles[7] = {
        "rtl/golden/algo0_mldsa44.hex", "rtl/golden/algo1_mldsa65.hex",
        "rtl/golden/algo2_mldsa87.hex", "rtl/golden/algo3_ed25519.hex",
        "rtl/golden/algo4_p256.hex",    "rtl/golden/algo5_p384.hex",
        "rtl/golden/algo6_p521.hex",
    };
    const std::vector<uint8_t> seed = load_hex("rtl/golden/seed.hex");

    auto *dut = new Vpqc_ecc_ice40;
    const auto tick = [&]() {
        dut->clk = 0;
        dut->eval();
        dut->clk = 1;
        dut->eval();
    };

    dut->rst = 1;
    dut->start = 0;
    dut->seed_we = 0;
    dut->algo_sel = 0;
    dut->seed_byte = 0;
    for (int i = 0; i < 4; i++) {
        tick();
    }
    dut->rst = 0;
    tick();

    for (size_t i = 0; i < 32; i++) {
        dut->seed_we = 1;
        dut->seed_byte = seed[i];
        tick();
    }
    dut->seed_we = 0;
    for (int i = 0; i < 4; i++) {
        tick();
    }

    const int a_start = (target_algo >= 0) ? target_algo : 0;
    const int a_end = (target_algo >= 0) ? target_algo : 6;

    for (int a = a_start; a <= a_end; a++) {
        if (a < 0 || a > 6) {
            (void)fprintf(stderr, "Invalid algo index %d\n", a);
            delete dut;
            return 1;
        }
        const std::vector<uint8_t> exp = load_hex(gfiles[static_cast<size_t>(a)]);
        size_t idx = 0;
        uint64_t cyc = 0;
#ifndef POST_PNR
        uint32_t min_sp = 0xFFFFFFFFu;
#endif

        dut->algo_sel = static_cast<uint8_t>(a);
        dut->start = 1;
        tick();
        dut->start = 0;

        while (!dut->done) {
            tick();
            cyc++;
#ifndef POST_PNR
            const uint32_t sp = dut->rootp->pqc_ecc_ice40__DOT__mem[2048 - 32 + 2];
            if (sp >= 0x400u && sp < min_sp) {
                min_sp = sp;
            }
#endif
            if (dut->key_valid) {
                if (idx >= exp.size() || dut->key_byte != exp[idx]) {
                    (void)fprintf(stderr,
                                  "FAIL algo %d at byte %zu: got 0x%02x exp 0x%02x (cyc=%llu)\n", a,
                                  idx, dut->key_byte, (idx < exp.size() ? exp[idx] : 0),
                                  static_cast<unsigned long long>(cyc));
                    delete dut;
                    return 1;
                }
                idx++;
            }
            if (cyc > 2500000000ULL) {
                (void)fprintf(stderr, "TIMEOUT algo %d at byte %zu/%zu\n", a, idx, exp.size());
                delete dut;
                return 1;
            }
        }
        if (idx != exp.size()) {
            (void)fprintf(stderr, "LEN FAIL algo %d: got %zu exp %zu\n", a, idx, exp.size());
            delete dut;
            return 1;
        }
#ifdef POST_PNR
        printf("POST-PNR BITSTREAM PASS algo %d: %5zu B bit-exact | %10llu cyc\n", a, idx,
               static_cast<unsigned long long>(cyc));
#else
        printf("RTL PASS algo %d: %5zu B bit-exact | %10llu cyc | min_sp=0x%04x (used=%u B)\n", a,
               idx, static_cast<unsigned long long>(cyc), min_sp, (0x1f80u - min_sp));
#endif
        if (fflush(stdout) != 0) {
            delete dut;
            return 1;
        }
        for (int i = 0; i < 8; i++) {
            tick();
        }
    }
    delete dut;
    return 0;
}
