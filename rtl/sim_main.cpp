// Cycle-driven C++ testbench for RTL and post-P&R icebox_vlog netlists.
// Supports both golden comparison (./Vsim [algo]) and arbitrary IV runs:
//   ./Vsim --algo <0..6> --seed-hex <64-hex-chars> --dump-key <out.hex> [--cycles-out <cyc.txt>]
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
#ifndef MEM_WORDS_PARAM
#define MEM_WORDS_PARAM 2048
#endif
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

std::vector<uint8_t> parse_seed_hex(const char *hex) {
    std::vector<uint8_t> out;
    const size_t len = strlen(hex);
    if (len != 64) {
        (void)fprintf(stderr, "Expected 64 hex chars for 32-byte seed, got %zu\n", len);
        exit(1);
    }
    for (size_t i = 0; i < 64; i += 2) {
        const char buf[3] = {hex[i], hex[i + 1], 0};
        out.push_back(static_cast<uint8_t>(strtoul(buf, nullptr, 16)));
    }
    return out;
}

} // namespace

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    int target_algo = -1;
    const char *seed_hex_arg = nullptr;
    const char *dump_key_path = nullptr;
    const char *cycles_out_path = nullptr;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--algo") == 0 && i + 1 < argc) {
            target_algo = static_cast<int>(strtol(argv[++i], nullptr, 10));
        } else if (strcmp(argv[i], "--seed-hex") == 0 && i + 1 < argc) {
            seed_hex_arg = argv[++i];
        } else if (strcmp(argv[i], "--dump-key") == 0 && i + 1 < argc) {
            dump_key_path = argv[++i];
        } else if (strcmp(argv[i], "--cycles-out") == 0 && i + 1 < argc) {
            cycles_out_path = argv[++i];
        } else if (argv[i][0] != '-') {
            target_algo = static_cast<int>(strtol(argv[i], nullptr, 10));
        }
    }

    const char *const gfiles[7] = {
        "rtl/golden/algo0_mldsa44.hex", "rtl/golden/algo1_mldsa65.hex",
        "rtl/golden/algo2_mldsa87.hex", "rtl/golden/algo3_ed25519.hex",
        "rtl/golden/algo4_p256.hex",    "rtl/golden/algo5_p384.hex",
        "rtl/golden/algo6_p521.hex",
    };
    const size_t exp_lens[7] = {3872, 5984, 7488, 96, 97, 145, 199};

    const std::vector<uint8_t> seed =
        seed_hex_arg ? parse_seed_hex(seed_hex_arg) : load_hex("rtl/golden/seed.hex");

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
        const auto ua = static_cast<size_t>(a);
        std::vector<uint8_t> exp;
        if (!dump_key_path) {
            exp = load_hex(gfiles[ua]);
        }
        std::vector<uint8_t> got;
        got.reserve(exp_lens[ua]);
        uint64_t cyc = 0;
#ifndef POST_PNR
        uint32_t min_sp = 0xFFFFFFFFu;
        const uint32_t stack_top = (MEM_WORDS_PARAM * 4u) - 128u;
#endif

        dut->algo_sel = static_cast<uint8_t>(a);
        dut->start = 1;
        tick();
        dut->start = 0;

        while (!dut->done) {
            tick();
            cyc++;
#ifndef POST_PNR
            const uint32_t sp = dut->rootp->pqc_ecc_ice40__DOT__mem[MEM_WORDS_PARAM - 32 + 2];
            if (sp >= 0x400u && sp < min_sp) {
                min_sp = sp;
            }
#endif
            if (dut->key_valid) {
                if (!dump_key_path) {
                    const size_t idx = got.size();
                    if (idx >= exp.size() || dut->key_byte != exp[idx]) {
                        (void)fprintf(
                            stderr, "FAIL algo %d at byte %zu: got 0x%02x exp 0x%02x (cyc=%llu)\n",
                            a, idx, dut->key_byte, (idx < exp.size() ? exp[idx] : 0),
                            static_cast<unsigned long long>(cyc));
                        delete dut;
                        return 1;
                    }
                }
                got.push_back(dut->key_byte);
            }
            if (cyc > 3500000000ULL) {
                (void)fprintf(stderr, "TIMEOUT algo %d at byte %zu/%zu\n", a, got.size(),
                              exp_lens[ua]);
                delete dut;
                return 1;
            }
        }
        if (got.size() != exp_lens[ua]) {
            (void)fprintf(stderr, "LEN FAIL algo %d: got %zu exp %zu\n", a, got.size(),
                          exp_lens[ua]);
            delete dut;
            return 1;
        }
        if (dump_key_path) {
            FILE *kf = fopen(dump_key_path, "w");
            if (!kf) {
                perror(dump_key_path);
                delete dut;
                return 1;
            }
            for (const uint8_t b : got) {
                if (fprintf(kf, "%02x\n", b) < 0) {
                    perror(dump_key_path);
                    (void)fclose(kf);
                    delete dut;
                    return 1;
                }
            }
            if (fclose(kf) != 0) {
                perror(dump_key_path);
                delete dut;
                return 1;
            }
        }
        if (cycles_out_path) {
            FILE *cf = fopen(cycles_out_path, "w");
            if (!cf) {
                perror(cycles_out_path);
                delete dut;
                return 1;
            }
            if (fprintf(cf, "%llu\n", static_cast<unsigned long long>(cyc)) < 0 ||
                fclose(cf) != 0) {
                perror(cycles_out_path);
                delete dut;
                return 1;
            }
        }
#ifdef POST_PNR
        printf("POST-PNR BITSTREAM PASS algo %d: %5zu B | %10llu cyc\n", a, got.size(),
               static_cast<unsigned long long>(cyc));
#else
        printf("RTL %s algo %d: %5zu B | %10llu cyc | min_sp=0x%04x (used=%u B)\n",
               dump_key_path ? "EMIT" : "PASS", a, got.size(), static_cast<unsigned long long>(cyc),
               min_sp, (stack_top - min_sp));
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
