// Freestanding RV32IC firmware for ML-DSA-44/65/87, Ed25519, P-256, P-384, and P-521 keygen.
// HARDEN_MASK selects orthogonal hardening features via individual bit flags (0x00 .. 0x7F).
#include <stddef.h>
#include <stdint.h>

#ifndef HARDEN_MASK
#define HARDEN_MASK 0
#endif

#define HARDEN_CT_TIMING (1u << 0u)    // 0x01: branchless reductions and fixed-length scalar loops
#define HARDEN_MAC_POWER (1u << 1u)    // 0x02: shadow 72-bit MAC carry balance (RTL)
#define HARDEN_ECC_BLIND (1u << 2u)    // 0x04: Coron projective coordinate randomization
#define HARDEN_BOOL_MASK (1u << 3u)    // 0x08: two-share Boolean masking of seeds and scalars
#define HARDEN_ARITH_MASK (1u << 4u)   // 0x10: two-share arithmetic masking of NTT polys/scalars
#define HARDEN_GLITCH_SENSE (1u << 5u) // 0x20: LUT delay-line canary and state glitch sensors (RTL)
#define HARDEN_FAULT_CHECK (1u << 6u)  // 0x40: on-chip curve-equation, DMR, and counter checks

#define H_CT ((((HARDEN_MASK) + 0u) & HARDEN_CT_TIMING) != 0u)
#define H_BLIND ((((HARDEN_MASK) + 0u) & HARDEN_ECC_BLIND) != 0u)
#define H_BOOL ((((HARDEN_MASK) + 0u) & HARDEN_BOOL_MASK) != 0u)
#define H_ARITH ((((HARDEN_MASK) + 0u) & HARDEN_ARITH_MASK) != 0u)
#define H_FAULT ((((HARDEN_MASK) + 0u) & HARDEN_FAULT_CHECK) != 0u)

#ifdef HOST_TEST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t hw_seed[32];
static uint8_t hw_out_buf[8192];
static uint32_t hw_out_len = 0;
static int hw_done = 0;
static int hw_fault = 0;
static uint32_t hw_op_a = 0;
static uint64_t hw_acc_lo = 0;
static uint32_t hw_acc_top = 0;
#if H_BOOL || H_ARITH
static uint32_t hw_lfsr = 0x9e3779b9u;
#endif

static void mmio_emit_byte(uint8_t b) {
    if (hw_out_len < sizeof(hw_out_buf)) {
        hw_out_buf[hw_out_len++] = b;
    }
}
static inline void mmio_signal_done(void) {
    hw_done = 1;
}
#if H_FAULT
static inline void fault_abort(void) {
    hw_fault = 1;
    abort();
}
#endif
#if H_BOOL || H_ARITH
static inline uint32_t mmio_read_lfsr(void) {
    hw_lfsr = (hw_lfsr >> 1u) ^ ((hw_lfsr & 1u) ? 0x80200003u : 0u);
    return hw_lfsr;
}
#endif
static inline const uint8_t *seed_ptr(void) {
    return hw_seed;
}
static inline void alu_set_a(uint32_t a) {
    hw_op_a = a;
}
static inline void alu_zero_acc(void) {
    hw_acc_lo = 0;
    hw_acc_top = 0;
}
static inline void alu_mac_u32(uint32_t b) {
    uint64_t p = (uint64_t)hw_op_a * (uint64_t)b;
    uint64_t s = hw_acc_lo + p;
    if (s < hw_acc_lo) {
        hw_acc_top++;
    }
    hw_acc_lo = s;
}
static inline uint32_t alu_pop_word(void) {
    uint32_t lo = (uint32_t)hw_acc_lo;
    hw_acc_lo = (hw_acc_lo >> 32u) | ((uint64_t)hw_acc_top << 32u);
    hw_acc_top = 0;
    return lo;
}
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline void host_mem_set(void *dst, uint8_t c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) {
        *p++ = c;
    }
}
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline void host_mem_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
}
#define mem_fill(d, c, n) host_mem_set((d), (uint8_t)(c), (size_t)(n))
#define mem_zero(d, n) host_mem_set((d), 0u, (size_t)(n))
#define mem_copy(d, s, n) host_mem_copy((d), (s), (size_t)(n))
#define NOINLINE
#define AINLINE inline
#else
#ifndef MEM_TOP
#define MEM_TOP 0x2000u
#endif
#define SEED_ADDR (MEM_TOP - 32u)
#define STACK_TOP (MEM_TOP - 128u)

#define REG32(addr) (*(volatile uint32_t *)(uintptr_t)(addr))
#define MMIO_CTRL REG32(0x4000u)
#define MMIO_A_LO REG32(0x4008u)
#define MMIO_ZERO_HI REG32(0x400Cu)
#define MMIO_SET_HI_POP REG32(0x4010u)
#define MMIO_MAC REG32(0x4014u)
#define MMIO_LFSR REG32(0x401Cu)

#define NOINLINE __attribute__((noinline))
#define AINLINE __attribute__((always_inline)) inline

static NOINLINE void *fw_memset(void *dst, int c, unsigned int n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) {
        *p++ = (uint8_t)c;
    }
    return dst;
}

static NOINLINE void *fw_memcpy(void *dst, const void *src, unsigned int n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

// NOLINTNEXTLINE(misc-use-internal-linkage)
__attribute__((used, alias("fw_memset"))) void *memset(void *dst, int c, unsigned int n);
// NOLINTNEXTLINE(misc-use-internal-linkage)
__attribute__((used, alias("fw_memcpy"))) void *memcpy(void *dst, const void *src, unsigned int n);

#define mem_fill(d, c, n) fw_memset((d), (c), (unsigned int)(n))
#define mem_zero(d, n) fw_memset((d), 0, (unsigned int)(n))
#define mem_copy(d, s, n) fw_memcpy((d), (s), (unsigned int)(n))

static NOINLINE void mmio_emit_byte(uint8_t b) {
    MMIO_CTRL = 0x100u | (uint32_t)b; // NOLINT(performance-no-int-to-ptr)
}
#if H_FAULT
static NOINLINE void fault_abort(void) {
    MMIO_CTRL = 0x400u; // NOLINT(performance-no-int-to-ptr)
    for (;;) {
    }
}
#endif
#if H_BOOL || H_ARITH
static AINLINE uint32_t mmio_read_lfsr(void) {
    return MMIO_LFSR; // NOLINT(performance-no-int-to-ptr)
}
#endif
static AINLINE const uint8_t *seed_ptr(void) {
    return (const uint8_t *)(uintptr_t)SEED_ADDR; // NOLINT(performance-no-int-to-ptr)
}

static AINLINE void alu_set_a(uint32_t a) {
    MMIO_A_LO = a; // NOLINT(performance-no-int-to-ptr)
}
static AINLINE void alu_zero_acc(void) {
    MMIO_ZERO_HI = 0; // NOLINT(performance-no-int-to-ptr)
}
static AINLINE void alu_mac_u32(uint32_t b) {
    MMIO_MAC = b; // NOLINT(performance-no-int-to-ptr)
}
static AINLINE uint32_t alu_pop_word(void) {
    return MMIO_SET_HI_POP; // NOLINT(performance-no-int-to-ptr)
}
#endif

// Branchless all-ones or all-zeros mask barrier that prevents compiler branch conversion.
static AINLINE uint32_t ct_mask_u32(uint32_t cond) {
    uint32_t m = -(uint32_t)(cond != 0u);
#ifndef HOST_TEST
    __asm__ volatile("" : "+r"(m)); // NOLINT(portability-no-assembler)
#endif
    return m;
}

#if H_CT || H_ARITH
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void ct_select_words(uint32_t *dst, const uint32_t *src, uint32_t cond,
                                     uint32_t n) {
    uint32_t m = ct_mask_u32(cond);
    for (uint32_t i = 0; i < n; i++) {
        dst[i] ^= (dst[i] ^ src[i]) & m;
    }
}
#endif

static NOINLINE uint64_t rotl64(uint32_t l, uint32_t h, uint32_t amt) {
    if (amt & 32u) {
        uint32_t t = l;
        l = h;
        h = t;
    }
    amt &= 31u;
    if (amt) {
        uint32_t r = 32u - amt;
        uint32_t nl = (l << amt) | (h >> r);
        h = (h << amt) | (l >> r);
        l = nl;
    }
    return ((uint64_t)h << 32u) | (uint64_t)l;
}

// Branchless signed Montgomery product (a * b * 2^-32) mod 8380417 via unsigned 32x32 MAC.
static NOINLINE int32_t alu_mont_mul_q(int32_t a, int32_t b) {
    alu_zero_acc();
    alu_set_a((uint32_t)a);
    alu_mac_u32((uint32_t)b);
    uint32_t plo = alu_pop_word(), phi = alu_pop_word();
    phi -= (uint32_t)b & ct_mask_u32(a < 0);
    phi -= (uint32_t)a & ct_mask_u32(b < 0);
    alu_zero_acc();
    alu_set_a(plo);
    alu_mac_u32(58728449u);
    int32_t k = (int32_t)alu_pop_word();
    alu_zero_acc();
    alu_set_a((uint32_t)k);
    alu_mac_u32(8380417u);
    (void)alu_pop_word();
    uint32_t km_hi = alu_pop_word() - (8380417u & ct_mask_u32(k < 0));
    return (int32_t)(phi - km_hi);
}

static NOINLINE void emit_buf(const uint8_t *p, uint32_t n) {
    while (n--) {
        mmio_emit_byte(*p++); // NOLINT(clang-analyzer-*.FixedAddressDereference)
    }
}

typedef struct {
    uint32_t st[50];
    uint8_t pos;
    uint8_t rate;
} sponge_t;

typedef struct {
    uint32_t buf;
    uint32_t bits;
    uint8_t also_hash_tr;
} bitpack_t;

enum {
    R_P = 0,
    R_GX = 1,
    R_GY = 2,
    R_GZ = 3,
    R_GT = 4,
    R_QX = 5,
    R_QY = 6,
    R_QZ = 7,
    R_QT = 8,
    R_BX = 9,
    R_BY = 10,
    R_BZ = 11,
    R_BT = 12,
    R_C = 13,
    R_T0 = 14,
    R_T1 = 15,
    R_T2 = R_GT,
    R_T3 = R_QT,
    R_T4 = R_BT,
    R_N = R_T1
};

// Shared workspace pinned to gp - 1024 for single-instruction gp-relative loads and stores.
struct ws_s {
    uint32_t kc[10];
    sponge_t work_sp;
#if H_BOOL || H_ARITH
    uint32_t bmask;
#endif
    union {
        struct {
            sponge_t tr_sp;
            bitpack_t bp;
            uint8_t poly[768];
            uint8_t acc[768];
            uint8_t expanded[128];
#if H_FAULT
            uint32_t row_tag[8];
#endif
            uint8_t st_nib;
            uint8_t rows;
            uint8_t cols;
            uint8_t eta;
        } dsa;
        struct {
            uint32_t R[16 * 17];
            uint32_t d_scal[17];
            uint32_t prod[34];
#if H_ARITH
            uint32_t d_s0[17];
            uint32_t d_share[17];
            uint32_t q_acc[4 * 17];
#endif
        } ecc;
    };
};

#ifdef HOST_TEST
static struct ws_s ws;
#else
// NOLINTNEXTLINE(misc-use-internal-linkage,portability-no-assembler)
register uint8_t *const gp_ptr __asm__("gp");
#define ws (*(struct ws_s *)(gp_ptr - 1024))
#endif

#define ECC_R(idx) (&ws.ecc.R[(ptrdiff_t)(idx) * 17])
#define ECC_QACC(idx) (&ws.ecc.q_acc[(ptrdiff_t)(idx) * 17])

#if H_BOOL || H_ARITH
static AINLINE void latch_hw_mask(void) {
    ws.bmask = mmio_read_lfsr() ^ 0x9e3779b9u;
}
#endif

#if H_BOOL
static NOINLINE uint32_t bmask_word(uint32_t w) {
    uint32_t x = ws.bmask ^ (w << 11u) ^ (w << 3u) ^ ~w;
    x ^= x >> 13u;
    return x ^ (x << 7u);
}

static NOINLINE uint8_t bmask_byte(uint32_t idx) {
    return (uint8_t)(bmask_word(idx >> 2u) >> ((idx & 3u) << 3u));
}
#endif

static NOINLINE uint32_t mod5(uint32_t v) {
    v -= 15u & ct_mask_u32(v >= 15u);
    v -= 10u & ct_mask_u32(v >= 10u);
    v -= 5u & ct_mask_u32(v >= 5u);
    return v;
}

static NOINLINE void keccak_f1600(uint32_t st[50]) {
    uint32_t lfsr = 1u;
    uint32_t *c = ws.kc;
    for (uint32_t rnd = 0; rnd < 24u; rnd++) {
        for (uint32_t x = 0; x < 5u; x++) {
            uint32_t lo = 0, hi = 0;
            for (uint32_t y = 0; y < 25u; y += 5u) {
                uint32_t k = (x + y) << 1u;
                lo ^= st[k];
                hi ^= st[k + 1u];
            }
            c[x << 1u] = lo;
            c[(x << 1u) + 1u] = hi;
        }
        for (uint32_t x = 0; x < 5u; x++) {
            uint32_t xm1 = mod5(x + 4u) << 1u;
            uint32_t xp1 = mod5(x + 1u) << 1u;
            uint64_t r64 = rotl64(c[xp1], c[xp1 + 1u], 1u);
            uint32_t rlo = (uint32_t)r64 ^ c[xm1];
            uint32_t rhi = (uint32_t)(r64 >> 32u) ^ c[xm1 + 1u];
            for (uint32_t y = 0; y < 25u; y += 5u) {
                uint32_t k = (x + y) << 1u;
                st[k] ^= rlo;
                st[k + 1u] ^= rhi;
            }
        }
        uint32_t x = 1u, y = 0u, cur_lo = st[2], cur_hi = st[3], rot = 0u;
        for (uint32_t t = 0; t < 24u; t++) {
            rot = (rot + t + 1u) & 63u;
            uint32_t nx = y, ny = mod5((x << 1u) + y + (y << 1u));
            uint32_t idx = (nx + ny + (ny << 2u)) << 1u;
            uint32_t nlo = st[idx], nhi = st[idx + 1u];
            uint64_t r64 = rotl64(cur_lo, cur_hi, rot);
            st[idx] = (uint32_t)r64;
            st[idx + 1u] = (uint32_t)(r64 >> 32u);
            cur_lo = nlo;
            cur_hi = nhi;
            x = nx;
            y = ny;
        }
        for (uint32_t row = 0; row < 50u; row += 10u) {
#pragma clang loop unroll(disable)
            for (uint32_t i = 0; i < 10u; i++) {
                c[i] = st[row + i];
            }
            for (uint32_t col = 0; col < 5u; col++) {
                uint32_t c1 = mod5(col + 1u) << 1u, c2 = mod5(col + 2u) << 1u, c0 = col << 1u;
                st[row + c0] = c[c0] ^ ((~c[c1]) & c[c2]);
                st[row + c0 + 1u] = c[c0 + 1u] ^ ((~c[c1 + 1u]) & c[c2 + 1u]);
            }
        }
        for (uint32_t j = 0; j < 7u; j++) {
            if (lfsr & 1u) {
                uint32_t bit = (1u << j) - 1u;
                st[bit >> 5u] ^= (1u << (bit & 31u));
            }
            lfsr = ((lfsr << 1u) ^ ((lfsr & 0x80u) ? 0x71u : 0u)) & 0xffu;
        }
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline void sponge_xor_byte(sponge_t *sp, uint8_t pos, uint8_t val) {
    uint32_t upos = pos;
    sp->st[upos >> 2u] ^= (uint32_t)val << ((upos & 3u) << 3u);
}

static NOINLINE void sponge_absorb_byte(sponge_t *sp, uint8_t b) {
    sponge_xor_byte(sp, sp->pos, b);
    if (++sp->pos == sp->rate) {
        keccak_f1600(sp->st);
        sp->pos = 0;
    }
}

static NOINLINE void sponge_finalize(sponge_t *sp) {
    sponge_xor_byte(sp, sp->pos, 0x1fu);
    sponge_xor_byte(sp, (uint8_t)(sp->rate - 1u), 0x80u);
    keccak_f1600(sp->st);
    sp->pos = 0;
}

static NOINLINE uint8_t sponge_squeeze_byte(sponge_t *sp) {
    if (sp->pos == sp->rate) {
        keccak_f1600(sp->st);
        sp->pos = 0;
    }
    uint32_t upos = sp->pos;
    uint8_t b = (uint8_t)(sp->st[upos >> 2u] >> ((upos & 3u) << 3u));
    sp->pos++;
    return b;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void sponge_init_absorb(uint8_t rate, const uint8_t *buf, uint32_t len, uint8_t b0,
                                        int b1) {
    mem_zero(&ws.work_sp, sizeof(sponge_t));
    ws.work_sp.rate = rate;
    for (uint32_t i = 0; i < len; i++) {
        sponge_absorb_byte(&ws.work_sp,
                           buf[i]); // NOLINT(clang-analyzer-*.FixedAddressDereference)
    }
#if H_BOOL
    if (buf == ws.dsa.expanded + 32) {
        for (uint32_t i = 0; i < 64u; i++) {
            sponge_xor_byte(&ws.work_sp, (uint8_t)i, bmask_byte(32u + i));
        }
    }
#endif
    sponge_absorb_byte(&ws.work_sp, b0);
    if (b1 >= 0) {
        sponge_absorb_byte(&ws.work_sp, (uint8_t)b1);
    }
    sponge_finalize(&ws.work_sp);
    ws.dsa.st_nib = 0x80u;
}

#define MLDSA_Q 8380417

static NOINLINE int32_t get_poly24(const uint8_t *p, uint32_t idx) {
    uint32_t o = idx + (idx << 1u);
    return (int32_t)((uint32_t)p[o] | ((uint32_t)p[o + 1u] << 8u) | ((uint32_t)p[o + 2u] << 16u));
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void set_poly24(uint8_t *p, uint32_t idx, int32_t v) {
    v += (int32_t)((uint32_t)MLDSA_Q & ct_mask_u32(v < 0));
    v -= (int32_t)((uint32_t)MLDSA_Q & ct_mask_u32(v >= MLDSA_Q));
    uint32_t uv = (uint32_t)v;
    uint32_t o = idx + (idx << 1u);
    p[o] = (uint8_t)uv;
    p[o + 1u] = (uint8_t)(uv >> 8u);
    p[o + 2u] = (uint8_t)(uv >> 16u);
}

// Unified forward and inverse NTT with on-the-fly zeta powers to omit the 1 KB zeta table.
static NOINLINE void poly_ntt_unified(uint8_t *p, int inv) {
    uint32_t m = inv ? 256u : 0u;
    for (uint32_t step = 0; step < 8u; step++) {
        uint32_t len = inv ? (1u << step) : (128u >> step);
        for (uint32_t start = 0; start < 256u; start += (len << 1u)) {
            uint32_t zm = inv ? --m : ++m;
            int32_t z = 4193792;
            for (uint32_t i = 0; i < 8u; i++) {
                z = alu_mont_mul_q(z, z);
                if ((zm >> i) & 1u) {
                    z = alu_mont_mul_q(z, 2091667);
                }
            }
            for (uint32_t j = start; j < start + len; j++) {
                int32_t a = get_poly24(p, j);
                int32_t b = get_poly24(p, j + len);
                if (!inv) {
                    int32_t t = alu_mont_mul_q(z, b);
                    set_poly24(p, j, a + t);
                    set_poly24(p, j + len, a - t);
                } else {
                    set_poly24(p, j, a + b);
                    set_poly24(p, j + len, alu_mont_mul_q(z, b - a));
                }
            }
        }
    }
    if (inv) {
        for (uint32_t i = 0; i < 256u; i++) {
            set_poly24(p, i, alu_mont_mul_q(get_poly24(p, i), 41978));
        }
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void bp_push(uint32_t val, uint32_t width) {
    ws.dsa.bp.buf |= (val << ws.dsa.bp.bits);
    ws.dsa.bp.bits += width;
    while (ws.dsa.bp.bits >= 8u) {
        uint8_t b = (uint8_t)ws.dsa.bp.buf;
        mmio_emit_byte(b);
        if (ws.dsa.bp.also_hash_tr) {
            sponge_absorb_byte(&ws.dsa.tr_sp, b);
        }
        ws.dsa.bp.buf >>= 8u;
        ws.dsa.bp.bits -= 8u;
    }
}

static NOINLINE int32_t next_eta_coeff(void) {
    for (;;) {
        uint32_t nib = ws.dsa.st_nib;
        if (nib & 0x80u) {
            uint32_t b = sponge_squeeze_byte(&ws.work_sp);
            nib = b & 0xfu;
            ws.dsa.st_nib = (uint8_t)(b >> 4u);
        } else {
            ws.dsa.st_nib = 0x80u;
        }
        if (ws.dsa.eta == 2u) {
            if (nib < 15u) {
                return 2 - (int32_t)mod5(nib);
            }
        } else if (nib < 9u) {
            return 4 - (int32_t)nib;
        }
    }
}

// Adds sampled coefficients into dst when dst is non-null. Otherwise bitpacks (eta - coeff) into
// sk.
static NOINLINE void sample_eta_poly(uint8_t *dst, uint32_t dom) {
    sponge_init_absorb(136u, ws.dsa.expanded + 32, 64u, (uint8_t)dom, 0);
    for (uint32_t c = 0; c < 256u; c++) {
        int32_t coeff = next_eta_coeff();
        if (dst) {
            set_poly24(dst, c, get_poly24(dst, c) + coeff);
        } else {
            uint32_t eta = ws.dsa.eta;
            bp_push((uint32_t)((int32_t)eta - coeff), (eta == 2u) ? 3u : 4u);
        }
    }
}

static NOINLINE void mldsa_acc_mul_a(uint32_t r, uint32_t col) {
    sponge_init_absorb(168u, ws.dsa.expanded, 32u, (uint8_t)col, (int)r);
    uint32_t c = 0;
    while (c < 256u) {
        uint32_t a_coeff = sponge_squeeze_byte(&ws.work_sp);
        a_coeff |= (uint32_t)sponge_squeeze_byte(&ws.work_sp) << 8u;
        a_coeff |= ((uint32_t)sponge_squeeze_byte(&ws.work_sp) & 0x7fu) << 16u;
        if (a_coeff < (uint32_t)MLDSA_Q) {
            int32_t prod = alu_mont_mul_q((int32_t)a_coeff, get_poly24(ws.dsa.poly, c));
            set_poly24(ws.dsa.acc, c, get_poly24(ws.dsa.acc, c) + prod);
            c++;
        }
    }
}

static NOINLINE void emit_t_rows(int is_t0) {
    uint32_t rows = ws.dsa.rows;
    uint32_t cols = ws.dsa.cols;
    mem_zero(&ws.dsa.bp, sizeof(bitpack_t));
    if (!is_t0) {
        ws.dsa.bp.also_hash_tr = 1;
        for (uint32_t i = 0; i < 32u; i++) {
            bp_push(ws.dsa.expanded[i], 8u);
        }
    }
    for (uint32_t r = 0; r < rows; r++) {
        mem_zero(ws.dsa.acc, 768u);
        for (uint32_t col = 0; col < cols; col++) {
#if H_ARITH
            for (uint32_t sh = 0; sh < 2u; sh++) {
                uint8_t tag = (uint8_t)((r << 4u) | col);
                sponge_init_absorb(136u, (const uint8_t *)&ws.bmask, 4u, tag, 0x5Au);
                for (uint32_t i = 0; i < 256u; i++) {
                    uint32_t m0 = sponge_squeeze_byte(&ws.work_sp);
                    uint32_t m1 = (uint32_t)sponge_squeeze_byte(&ws.work_sp) << 8u;
                    uint32_t m2 = ((uint32_t)sponge_squeeze_byte(&ws.work_sp) & 0x3fu) << 16u;
                    int32_t m = (int32_t)(m0 | m1 | m2);
                    set_poly24(ws.dsa.poly, i, sh ? m : -m);
                }
                if (sh == 0u) {
                    sample_eta_poly(ws.dsa.poly, col);
                }
                poly_ntt_unified(ws.dsa.poly, 0);
                mldsa_acc_mul_a(r, col);
            }
#else
            mem_zero(ws.dsa.poly, 768u);
            sample_eta_poly(ws.dsa.poly, col);
            poly_ntt_unified(ws.dsa.poly, 0);
            mldsa_acc_mul_a(r, col);
#endif
        }
        poly_ntt_unified(ws.dsa.acc, 1);
        sample_eta_poly(ws.dsa.acc, cols + r);

#if H_FAULT
        uint32_t dmr_acc = 0x811c9dc5u ^ r;
        uint32_t step_cnt = 0;
#endif
        for (uint32_t c = 0; c < 256u; c++) {
            uint32_t t = (uint32_t)get_poly24(ws.dsa.acc, c);
            uint32_t t1 = (t + 4095u) >> 13u;
#if H_FAULT
            step_cnt++;
            dmr_acc = ((dmr_acc << 5u) | (dmr_acc >> 27u)) ^ (t1 + step_cnt);
#endif
            if (!is_t0) {
                bp_push(t1 & 0x3ffu, 10u);
            }
#if !H_FAULT
            else {
                int32_t t0 = (int32_t)t - (int32_t)(t1 << 13u);
                bp_push((uint32_t)(4096 - t0) & 0x1fffu, 13u);
            }
#endif
        }
#if H_FAULT
        if (step_cnt != 256u) {
            fault_abort();
        }
        if (!is_t0) {
            ws.dsa.row_tag[r] = dmr_acc;
        } else {
            if (dmr_acc != ws.dsa.row_tag[r]) {
                fault_abort();
            }
            for (uint32_t c = 0; c < 256u; c++) {
                uint32_t t = (uint32_t)get_poly24(ws.dsa.acc, c);
                uint32_t t1 = (t + 4095u) >> 13u;
                int32_t t0 = (int32_t)t - (int32_t)(t1 << 13u);
                bp_push((uint32_t)(4096 - t0) & 0x1fffu, 13u);
            }
        }
#endif
    }
}

__attribute__((used, noinline)) void
mldsa_keygen(uint32_t algo) { // NOLINT(misc-use-internal-linkage)
    uint32_t rows = 4u + (algo << 1u);
    uint32_t cols = (algo == 0u) ? 4u : (algo == 1u) ? 5u : 7u;
    ws.dsa.rows = (uint8_t)rows;
    ws.dsa.cols = (uint8_t)cols;
    ws.dsa.eta = (algo == 1u) ? 4u : 2u;
#if H_BOOL || H_ARITH
    latch_hw_mask();
#endif

    sponge_init_absorb(136u, seed_ptr(), 32u, (uint8_t)rows, (int)cols);
    for (uint32_t i = 0; i < 128u; i++) {
        uint8_t b = sponge_squeeze_byte(&ws.work_sp);
#if H_BOOL
        if (i >= 32u) {
            b ^= bmask_byte(i);
        }
#endif
        ws.dsa.expanded[i] = b;
    }

    mem_zero(&ws.dsa.tr_sp, sizeof(sponge_t));
    ws.dsa.tr_sp.rate = 136u;
    emit_t_rows(0);
    sponge_finalize(&ws.dsa.tr_sp);

    emit_buf(ws.dsa.expanded, 32u);
#if H_BOOL
    for (uint32_t i = 96u; i < 128u; i++) {
        uint8_t b = ws.dsa.expanded[i];
#ifndef HOST_TEST
        __asm__ volatile("" : "+r"(b)); // NOLINT(portability-no-assembler)
#endif
        mmio_emit_byte(b ^ bmask_byte(i));
    }
#else
    emit_buf(ws.dsa.expanded + 96, 32u);
#endif
    for (uint32_t i = 0; i < 64u; i++) {
        mmio_emit_byte(sponge_squeeze_byte(&ws.dsa.tr_sp));
    }

    mem_zero(&ws.dsa.bp, sizeof(bitpack_t));
    uint32_t total_s = (uint32_t)ws.dsa.cols + (uint32_t)ws.dsa.rows;
    for (uint32_t idx = 0; idx < total_s; idx++) {
        sample_eta_poly(0, idx);
    }
    emit_t_rows(1);
}

static NOINLINE uint32_t big_is_zero(const uint32_t *a, uint32_t L) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < L; i++) {
        acc |= a[i];
    }
    return acc == 0u;
}

// NOLINTBEGIN(bugprone-easily-swappable-parameters)
static NOINLINE uint32_t big_add_sub(uint32_t *dst, const uint32_t *a, const uint32_t *b,
                                     uint32_t L, int sub) {
    // NOLINTEND(bugprone-easily-swappable-parameters)
    uint32_t c = 0;
    for (uint32_t i = 0; i < L; i++) {
        uint32_t ai = a[i], bi = b[i];
        if (sub) {
            uint32_t d1 = ai - bi;
            uint32_t d2 = d1 - c;
            c = (uint32_t)(ai < bi) | (uint32_t)(d1 < c);
            dst[i] = d2;
        } else {
            uint32_t s1 = ai + bi;
            uint32_t s2 = s1 + c;
            c = (uint32_t)(s1 < ai) | (uint32_t)(s2 < s1);
            dst[i] = s2;
        }
    }
    return c;
}

static NOINLINE void mod_add(uint32_t *dst, const uint32_t *a, const uint32_t *b, uint32_t L) {
    uint32_t c = big_add_sub(dst, a, b, L, 0);
    uint32_t b2 = big_add_sub(ws.ecc.prod, dst, ECC_R(R_P), L, 1);
#if H_CT
    ct_select_words(dst, ws.ecc.prod, c | (uint32_t)(b2 == 0u), L);
#else
    if (c || !b2) {
        mem_copy(dst, ws.ecc.prod, L << 2u);
    }
#endif
}

static NOINLINE void mod_sub(uint32_t *dst, const uint32_t *a, const uint32_t *b, uint32_t L) {
    uint32_t brw = big_add_sub(dst, a, b, L, 1);
#if H_CT
    big_add_sub(ws.ecc.prod, dst, ECC_R(R_P), L, 0);
    ct_select_words(dst, ws.ecc.prod, brw, L);
#else
    if (brw) {
        big_add_sub(dst, dst, ECC_R(R_P), L, 0);
    }
#endif
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void big_mul_raw(uint32_t *out, const uint32_t *a, const uint32_t *b, uint32_t L) {
    alu_zero_acc();
    uint32_t top = L << 1u;
    for (uint32_t k = 0; k < top; k++) {
        for (uint32_t i = 0; i < L; i++) {
            uint32_t j = k - i;
            if (j < L) {
                alu_set_a(a[i]);
                alu_mac_u32(b[j]);
            }
        }
        out[k] = alu_pop_word();
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void mont_mul(uint32_t *dst, const uint32_t *a, const uint32_t *b, uint32_t L,
                              uint32_t p0_inv) {
    uint32_t *T = ws.ecc.prod;
    big_mul_raw(T, a, b, L);
    uint32_t top_carry = 0;
    for (uint32_t i = 0; i < L; i++) {
        alu_zero_acc();
        alu_set_a(T[i]);
        alu_mac_u32(p0_inv);
        uint32_t m = alu_pop_word();
        alu_zero_acc();
        for (uint32_t j = 0; j < L; j++) {
            alu_set_a(ECC_R(R_P)[j]);
            alu_mac_u32(m);
            alu_set_a(1u);
            alu_mac_u32(T[i + j]);
            T[i + j] = alu_pop_word();
        }
        uint32_t c = alu_pop_word();
#if H_CT
        for (uint32_t k = i + L; k < (L << 1u); k++) {
#else
        for (uint32_t k = i + L; c && k < (L << 1u); k++) {
#endif
            uint32_t s = T[k] + c;
            c = (s < c);
            T[k] = s;
        }
        top_carry += c;
    }
    mem_copy(dst, T + L, L << 2u);
    uint32_t b2 = big_add_sub(T, dst, ECC_R(R_P), L, 1);
#if H_CT
    ct_select_words(dst, T, top_carry | (uint32_t)(b2 == 0u), L);
#else
    if (top_carry || !b2) {
        mem_copy(dst, T, L << 2u);
    }
#endif
}

// Inline barrier keeps (r << 4) + r as shift-add instead of __mulsi3 under -Oz.
static NOINLINE uint32_t *ecc_reg(uint32_t r) {
    uint32_t r16 = r << 4u;
#ifndef HOST_TEST
    __asm__ volatile("" : "+r"(r16)); // NOLINT(portability-no-assembler)
#endif
    return &ws.ecc.R[r16 + r];
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE uint32_t scalar_bit(const uint32_t *a, int bmasked, int bit) {
    uint32_t w = (uint32_t)bit >> 5u, sh = (uint32_t)bit & 31u;
    uint32_t b = (a[w] >> sh) & 1u;
#if H_BOOL
    if (bmasked) {
#ifndef HOST_TEST
        __asm__ volatile("" : "+r"(b)); // NOLINT(portability-no-assembler)
#endif
        b ^= (bmask_word(w) >> sh) & 1u;
    }
#else
    (void)bmasked;
#endif
    return b;
}

static NOINLINE void mont_inv(uint32_t *dst, uint32_t L, uint32_t p0_inv) {
    uint32_t *base = ECC_R(R_BX);
    mem_copy(base, dst, L << 2u);
    mem_copy(dst, ECC_R(R_GZ), L << 2u);
    uint32_t p0m2 = ECC_R(R_P)[0] - 2u;
    for (int bit = (int)(L << 5u) - 1; bit >= 0; bit--) {
        mont_mul(dst, dst, dst, L, p0_inv);
        uint32_t eb = (bit < 32) ? ((p0m2 >> (uint32_t)bit) & 1u) : scalar_bit(ECC_R(R_P), 0, bit);
        if (eb) {
            mont_mul(dst, dst, base, L, p0_inv);
        }
    }
}

#define FOP(op, d, a, b)                                                                           \
    ((uint16_t)((((uint32_t)(op)) << 12u) | (((uint32_t)(d)) << 8u) | (((uint32_t)(a)) << 4u) |    \
                ((uint32_t)(b))))
#define F_ADD(d, a, b) FOP(0u, d, a, b)
#define F_SUB(d, a, b) FOP(1u, d, a, b)
#define F_MUL(d, a, b) FOP(2u, d, a, b)
#define F_INV(d) FOP(3u, d, d, 0u)
#define F_END 0xffffu

static NOINLINE void run_fprog(const uint16_t *prog, uint32_t L, uint32_t p0_inv) {
    for (;;) {
        uint32_t ins = *prog++;
        if (ins == F_END) {
            break;
        }
        uint32_t *d = ecc_reg((ins >> 8u) & 15u);
        const uint32_t *a = ecc_reg((ins >> 4u) & 15u);
        const uint32_t *b = ecc_reg(ins & 15u);
        uint32_t op = ins >> 12u;
        if (op == 0u) {
            mod_add(d, a, b, L);
        } else if (op == 1u) {
            mod_sub(d, a, b, L);
        } else if (op == 2u) {
            mont_mul(d, a, b, L, p0_inv);
        } else {
            mont_inv(d, L, p0_inv);
        }
    }
}

static const uint16_t PROG_ED_INIT[] = {
    F_MUL(R_GX, R_GX, R_GZ),
    F_MUL(R_GY, R_GY, R_GZ),
    F_MUL(R_T0, R_T0, R_GZ),
    F_MUL(R_T1, R_T1, R_GZ),
    F_MUL(R_GZ, R_QZ, R_GZ),
    F_INV(R_T0),
    F_MUL(R_T0, R_T0, R_T1),
    F_SUB(R_C, R_GT, R_T0),
    F_ADD(R_C, R_C, R_C),
    F_MUL(R_GT, R_GX, R_GY),
    F_END,
};

// Complete unified Twisted Edwards addition (HWCD08): handles P1 == P2, P1 == O, and P1 != P2.
static const uint16_t PROG_ED_ADD[] = {
    F_SUB(R_T0, R_QY, R_QX),
    F_SUB(R_T1, R_BY, R_BX),
    F_MUL(R_T0, R_T0, R_T1),
    F_ADD(R_T1, R_QY, R_QX),
    F_ADD(R_BX, R_BY, R_BX),
    F_MUL(R_T1, R_T1, R_BX),
    F_MUL(R_BX, R_QT, R_BT),
    F_MUL(R_BX, R_BX, R_C),
    F_MUL(R_BY, R_QZ, R_BZ),
    F_ADD(R_BY, R_BY, R_BY),
    F_SUB(R_BZ, R_T1, R_T0),
    F_ADD(R_T1, R_T1, R_T0),
    F_SUB(R_T0, R_BY, R_BX),
    F_ADD(R_BY, R_BY, R_BX),
    F_MUL(R_QX, R_BZ, R_T0),
    F_MUL(R_QY, R_BY, R_T1),
    F_MUL(R_QZ, R_T0, R_BY),
    F_MUL(R_QT, R_BZ, R_T1),
    F_END,
};

// Computes G in Montgomery domain and derives curve constant b = GY^2 - GX*(GX^2 - 3) mod p.
static const uint16_t PROG_W_INIT[] = {
    F_MUL(R_GX, R_GX, R_GZ),
    F_MUL(R_GY, R_GY, R_GZ),
    F_MUL(R_GZ, R_QZ, R_GZ),
    F_MUL(R_T0, R_GX, R_GX),
    F_ADD(R_T1, R_GZ, R_GZ),
    F_ADD(R_T1, R_T1, R_GZ),
    F_SUB(R_T0, R_T0, R_T1),
    F_MUL(R_T0, R_T0, R_GX),
    F_MUL(R_C, R_GY, R_GY),
    F_SUB(R_C, R_C, R_T0),
    F_END,
};

// Complete unified short-Weierstrass addition for a = -3 (Renes-Costello-Batina 2016).
static const uint16_t PROG_W_ADD[] = {
    F_MUL(R_T0, R_QX, R_BX), F_MUL(R_T1, R_QY, R_BY),
    F_MUL(R_T2, R_QZ, R_BZ), F_ADD(R_T3, R_QX, R_QY),
    F_ADD(R_T4, R_BX, R_BY), F_MUL(R_T3, R_T3, R_T4),
    F_ADD(R_T4, R_T0, R_T1), F_SUB(R_T3, R_T3, R_T4),
    F_ADD(R_T4, R_QY, R_QZ), F_ADD(R_BY, R_BY, R_BZ),
    F_MUL(R_T4, R_T4, R_BY), F_ADD(R_BY, R_T1, R_T2),
    F_SUB(R_T4, R_T4, R_BY), F_ADD(R_QX, R_QX, R_QZ),
    F_ADD(R_BX, R_BX, R_BZ), F_MUL(R_QX, R_QX, R_BX),
    F_ADD(R_BX, R_T0, R_T2), F_SUB(R_QX, R_QX, R_BX),
    F_MUL(R_BY, R_C, R_T2),  F_SUB(R_BY, R_QX, R_BY),
    F_ADD(R_BZ, R_BY, R_BY), F_ADD(R_BY, R_BY, R_BZ),
    F_ADD(R_QZ, R_T1, R_BY), F_SUB(R_T1, R_T1, R_BY),
    F_MUL(R_QY, R_C, R_QX),  F_SUB(R_QY, R_QY, R_T0),
    F_ADD(R_BX, R_T2, R_T2), F_ADD(R_BX, R_BX, R_T2),
    F_SUB(R_QY, R_QY, R_BX), F_ADD(R_BX, R_QY, R_QY),
    F_ADD(R_QY, R_QY, R_BX), F_SUB(R_T0, R_T0, R_T2),
    F_ADD(R_BX, R_T0, R_T0), F_ADD(R_T0, R_T0, R_BX),
    F_MUL(R_QX, R_T3, R_QZ), F_MUL(R_BX, R_T4, R_QY),
    F_SUB(R_QX, R_QX, R_BX), F_MUL(R_QY, R_T0, R_QY),
    F_MUL(R_BX, R_T1, R_QZ), F_ADD(R_QY, R_QY, R_BX),
    F_MUL(R_QZ, R_T4, R_T1), F_MUL(R_BX, R_T3, R_T0),
    F_ADD(R_QZ, R_QZ, R_BX), F_END,
};

#if H_BLIND && !H_CT
static const uint16_t PROG_Q_BLIND[] = {
    F_MUL(R_QX, R_QX, R_BZ),
    F_MUL(R_QY, R_QY, R_BZ),
    F_MUL(R_QZ, R_QZ, R_BZ),
    F_MUL(R_QT, R_QT, R_BZ),
    F_END,
};
#endif

static const uint16_t PROG_TO_AFF[] = {
    F_INV(R_QZ),
    F_MUL(R_QX, R_QX, R_QZ),
    F_MUL(R_QY, R_QY, R_QZ),
    F_END,
};

#if H_FAULT
static const uint16_t PROG_ED_CHK[] = {
    F_MUL(R_T0, R_QX, R_QX), F_MUL(R_T2, R_QY, R_QY),
    F_MUL(R_T3, R_T0, R_T2), F_MUL(R_T3, R_T3, R_C),
    F_ADD(R_T3, R_T3, R_GZ), F_ADD(R_T3, R_T3, R_GZ),
    F_SUB(R_T0, R_T2, R_T0), F_ADD(R_T0, R_T0, R_T0),
    F_SUB(R_T0, R_T0, R_T3), F_END,
};

static const uint16_t PROG_W_CHK[] = {
    F_MUL(R_T0, R_QX, R_QX), F_ADD(R_T2, R_GZ, R_GZ), F_ADD(R_T2, R_T2, R_GZ),
    F_SUB(R_T0, R_T0, R_T2), F_MUL(R_T0, R_T0, R_QX), F_ADD(R_T0, R_T0, R_C),
    F_MUL(R_T2, R_QY, R_QY), F_SUB(R_T0, R_T2, R_T0), F_END,
};
#endif

static const uint16_t PROG_FROM_MONT[] = {
    F_MUL(R_QX, R_QX, R_T1),
    F_MUL(R_QY, R_QY, R_T1),
    F_END,
};

static const uint8_t SMALL_PRIMES[8] = {2, 3, 5, 7, 11, 13, 17, 19};
static const uint32_t SIGMA_SPEC[4] = {0x01070801u, 0x01063d13u, 0x0029120eu, 0x0027221cu};

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static NOINLINE void big_from_be(uint32_t *dst, const uint8_t *be, uint32_t blen, uint32_t L) {
    mem_zero(dst, L << 2u);
    for (int j = (int)blen - 1; j >= 0; j--) {
        uint32_t uj = (uint32_t)j;
        uint32_t b = be ? *be++ // NOLINT(clang-analyzer-*.FixedAddressDereference)
                        : sponge_squeeze_byte(&ws.work_sp);
        dst[uj >> 2u] |= b << ((uj & 3u) << 3u);
    }
}

// Derives SHA-512 IV and round constants on the fly from integer square and cube roots.
static NOINLINE void sha512_next_root(uint32_t deg, uint32_t dst[2]) {
    uint32_t p = ws.kc[8];
    for (;;) {
        p++;
        uint32_t ok = 1u;
        for (uint32_t i = 0; i < 8u; i++) {
            uint32_t d = SMALL_PRIMES[i];
            if (p == d) {
                break;
            }
            uint32_t r = p;
            while (r >= d) {
#ifndef HOST_TEST
                __asm__ volatile("" : "+r"(r)); // NOLINT(portability-no-assembler)
#endif
                r -= d;
            }
            if (r == 0u) {
                ok = 0u;
                break;
            }
        }
        if (ok) {
            break;
        }
    }
    ws.kc[8] = p;

    uint32_t *x = &ws.ecc.prod[0];
    uint32_t *target = &ws.ecc.prod[5];
    uint32_t *sq = &ws.ecc.prod[15];
    uint32_t *pw = &ws.ecc.prod[21];
    mem_zero(ws.ecc.prod, sizeof(uint32_t) * 31u);
    target[deg << 1u] = p;

    for (int b = 68; b >= 0; b--) {
        uint32_t ub = (uint32_t)b;
        x[ub >> 5u] |= (1u << (ub & 31u));
        big_mul_raw(sq, x, x, 3u);
        const uint32_t *val_ptr = sq;
        if (deg == 3u) {
            big_mul_raw(pw, sq, x, 5u);
            val_ptr = pw;
        }
        if (big_add_sub(ECC_R(3), target, val_ptr, (deg << 1u) + 1u, 1)) {
            x[ub >> 5u] &= ~(1u << (ub & 31u));
        }
    }
    dst[0] = x[1];
    dst[1] = x[0];
}

static NOINLINE void add64(uint32_t *dst, const uint32_t *src) {
    uint32_t nlo = dst[1] + src[1];
    dst[0] += src[0] + (nlo < dst[1]);
    dst[1] = nlo;
}

static NOINLINE void add_sigma(uint32_t *acc, const uint32_t *x, uint32_t spec_idx) {
    uint32_t spec = SIGMA_SPEC[spec_idx];
    uint32_t th = 0, tl = 0;
    for (uint32_t k = 0; k < 3u; k++) {
        uint32_t r = spec & 63u;
        uint32_t ah = x[0], al = x[1];
        if (k == 2u && (spec & 0x100u)) {
            al = (ah << (32u - r)) | (al >> r);
            ah >>= r;
        } else {
            uint64_t r64 = rotl64(al, ah, 64u - r);
            al = (uint32_t)r64;
            ah = (uint32_t)(r64 >> 32u);
        }
        th ^= ah;
        tl ^= al;
        spec >>= 8u;
    }
    ws.kc[6] = th;
    ws.kc[7] = tl;
    add64(acc, &ws.kc[6]);
}

static NOINLINE void sha512_add_iv(uint32_t *S) {
    ws.kc[8] = 1u;
    for (uint32_t i = 0; i < 16u; i += 2u) {
        sha512_next_root(2u, &ws.kc[0]);
        add64(&S[i], &ws.kc[0]);
    }
}

static NOINLINE void sha512_seed32(uint8_t *out_32) {
    mem_zero(&ws.ecc, sizeof(ws.ecc));
    uint32_t *W = ECC_R(0);
    uint32_t *S = ECC_R(2);
    uint32_t *t1 = &ws.kc[0];
    uint32_t *t2 = &ws.kc[2];
    uint32_t *fn = &ws.kc[4];

    sha512_add_iv(S);

    const uint8_t *sd = seed_ptr();
    for (uint32_t i = 0; i < 8u; i++) {
        big_from_be(&W[i], sd + (i << 2u), 4u, 1u);
    }
    W[8] = 0x80000000u;
    W[31] = 256u;

    ws.kc[8] = 1u;
    for (uint32_t i = 0; i < 80u; i++) {
        uint32_t *wi = &W[(i & 15u) << 1u];
        if (i >= 16u) {
            add64(wi, &W[((i - 7u) & 15u) << 1u]);
            add_sigma(wi, &W[((i - 15u) & 15u) << 1u], 0u);
            add_sigma(wi, &W[((i - 2u) & 15u) << 1u], 1u);
        }
        sha512_next_root(3u, t1);
        add64(t1, &S[14]);
        add64(t1, wi);
        add_sigma(t1, &S[8], 2u);
        for (uint32_t w = 0; w < 2u; w++) {
            fn[w] = S[12u + w] ^ (S[8u + w] & (S[10u + w] ^ S[12u + w]));
            t2[w] = (S[w] & (S[2u + w] | S[4u + w])) | (S[2u + w] & S[4u + w]);
        }
        add64(t1, fn);
        add_sigma(t2, &S[0], 3u);

#pragma clang loop unroll(disable)
        for (int k = 15; k >= 2; k--) {
            S[k] = S[k - 2];
        }
        add64(&S[8], t1);
        mem_copy(S, t1, 8u);
        add64(S, t2);
    }
    sha512_add_iv(S);
    for (uint32_t i = 0; i < 32u; i++) {
        out_32[i] = (uint8_t)(S[i >> 2u] >> ((~i & 3u) << 3u));
    }
    mem_zero(ws.ecc.R, sizeof(ws.ecc.R));
}

static const uint8_t ALL_META[4][5] = {
    {8, 32, 0, 0, 0},
    {8, 32, 16, 0, 16},
    {12, 48, 24, 16, 48},
    {17, 66, 33, 40, 96},
};
static const uint8_t W_N_LO[73] = {
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25,
    0x51, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0,
    0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73, 0xfa, 0x51, 0x86, 0x87, 0x83,
    0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9,
    0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09,
};
static const uint8_t ALL_G_BE[324] = {
    0x21, 0x69, 0x36, 0xd3, 0xcd, 0x6e, 0x53, 0xfe, 0xc0, 0xa4, 0xe2, 0x31, 0xfd, 0xd6, 0xdc, 0x5c,
    0x69, 0x2c, 0xc7, 0x60, 0x95, 0x25, 0xa7, 0xb2, 0xc9, 0x56, 0x2d, 0x60, 0x8f, 0x25, 0xd5, 0x1a,
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
    0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23, 0x95,
    0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d,
    0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff,
    0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5,
    0xbd, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4,
    0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17,
    0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9, 0x01,
    0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76,
    0x9f, 0xd1, 0x66, 0x50,
};

static NOINLINE void fprog_point_add(const uint32_t *src, const uint16_t *p_add, uint32_t L,
                                     uint32_t p0_inv) {
    mem_copy(ECC_R(R_BX), src, sizeof(uint32_t) * 4u * 17u);
    run_fprog(p_add, L, p0_inv);
}

static NOINLINE void emit_big_be(const uint32_t *src, uint32_t blen) {
    for (int i = (int)blen - 1; i >= 0; i--) {
        uint32_t ui = (uint32_t)i;
        uint32_t sh = (ui & 3u) << 3u;
        uint8_t b = (uint8_t)(src[ui >> 2u] >> sh);
#if H_BOOL
        if (src == ws.ecc.d_scal) {
#ifndef HOST_TEST
            __asm__ volatile("" : "+r"(b)); // NOLINT(portability-no-assembler)
#endif
            b ^= (uint8_t)(bmask_word(ui >> 2u) >> sh);
        }
#endif
        mmio_emit_byte(b);
    }
}

// Unified ECC key generation for Ed25519 (3), P-256 (4), P-384 (5), and P-521 (6).
__attribute__((used, noinline)) void
ecc_keygen_fw(uint32_t algo) { // NOLINT(misc-use-internal-linkage)
    const uint8_t *m = ALL_META[algo - 3u];
    uint32_t L = m[0], blen = m[1], p0_inv = 1u;
    int top_bit = (algo == 3u) ? 254 : (algo == 4u) ? 255 : (algo == 5u) ? 383 : 520;
    uint8_t *d_bytes = (uint8_t *)ws.ecc.d_scal;
    const uint8_t *g_be = ALL_G_BE + ((uint32_t)m[4] << 1u);

    if (algo == 3u) {
        sha512_seed32(d_bytes);
        d_bytes[0] &= 248u;
        d_bytes[31] = (d_bytes[31] & 127u) | 64u;
        p0_inv = 0x286BCA1Bu;
        mem_fill(ECC_R(R_P), 0xff, 32u);
        ECC_R(R_P)[0] = 0xffffffedu;
        ECC_R(R_P)[7] = 0x7fffffffu;
        mem_fill(ECC_R(R_GY), 0x66, 32u);
        ECC_R(R_GY)[0] = 0x66666658u;
        ECC_R(R_T0)[0] = 121666u;
        ECC_R(R_T1)[0] = 121665u;
    } else {
        sponge_init_absorb(136u, seed_ptr(), 32u, (uint8_t)algo, -1);
        mem_zero(&ws.ecc, sizeof(ws.ecc));
        uint32_t *P = ECC_R(R_P), *N = ECC_R(R_N);
        mem_fill(P, 0xff, 68u);
        mem_fill(N, 0xff, 68u);
        big_from_be(N, W_N_LO + m[3], m[2], ((uint32_t)m[2] + 3u) >> 2u);
        if (algo == 4u) {
            mem_zero(&P[3], 12u);
            P[6] = 1u;
            N[6] = 0u;
        } else if (algo == 5u) {
            mem_zero(&P[1], 8u);
            P[4] = 0xfffffffeu;
        } else {
            P[16] = N[16] = 0x1ffu;
            N[8] |= 0xffffff00u;
        }
        big_from_be(ECC_R(R_GY), g_be + blen, blen, L);

        for (;;) {
            big_from_be(ws.ecc.d_scal, 0, blen, L);
            if (algo == 6u) {
#pragma clang loop unroll(disable)
                for (uint32_t i = 0; i < 17u; i++) {
                    ws.ecc.d_scal[i] = (ws.ecc.d_scal[i] >> 7u) |
                                       ((i < 16u) ? (ws.ecc.d_scal[i + 1u] << 25u) : 0u);
                }
            }
            if (!big_is_zero(ws.ecc.d_scal, L) &&
                big_add_sub(ws.ecc.prod, ws.ecc.d_scal, N, L, 1)) {
                break;
            }
        }
    }

#if H_BOOL || H_ARITH
    latch_hw_mask();
#endif
#if H_ARITH
    {
        uint32_t slen = (algo == 3u) ? 31u : (blen - 2u);
        sponge_init_absorb(136u, (const uint8_t *)&ws.bmask, 4u, (uint8_t)(0xA0u | algo), -1);
        big_from_be(ws.ecc.d_share, 0, slen, L);
        ws.ecc.d_share[0] |= 1u;
        uint32_t brw = big_add_sub(ws.ecc.d_s0, ws.ecc.d_scal, ws.ecc.d_share, L, 1);
        if (algo != 3u) {
            big_add_sub(ws.ecc.prod, ws.ecc.d_s0, ECC_R(R_N), L, 0);
            ct_select_words(ws.ecc.d_s0, ws.ecc.prod, brw, L);
        }
    }
#endif
#if H_BOOL
    for (uint32_t w = 0; w < L; w++) {
        uint32_t mw = bmask_word(w);
        ws.ecc.d_scal[w] ^= mw;
#if H_ARITH
        ws.ecc.d_s0[w] ^= mw;
#endif
    }
#endif

    big_from_be(ECC_R(R_GX), g_be, blen, L);

    // Compute R^2 mod p in R_GZ, then initialize G and curve constant in Montgomery domain.
    ECC_R(R_GZ)[0] = 1u;
    ECC_R(R_QZ)[0] = 1u;
    for (uint32_t i = 0; i < (L << 6u); i++) {
        mod_add(ECC_R(R_GZ), ECC_R(R_GZ), ECC_R(R_GZ), L);
    }
    run_fprog((algo == 3u) ? PROG_ED_INIT : PROG_W_INIT, L, p0_inv);

    const uint16_t *p_add = (algo == 3u) ? PROG_ED_ADD : PROG_W_ADD;
    int last_bit = -1;
#if H_ARITH
    const uint32_t n_shares = 2u;
#else
    const uint32_t n_shares = 1u;
#endif

    for (uint32_t sh = 0; sh < n_shares; sh++) {
#if H_ARITH
        const uint32_t *cur_s = sh ? ws.ecc.d_share : ws.ecc.d_s0;
        int bmasked = (sh == 0u);
#else
        const uint32_t *cur_s = ws.ecc.d_scal;
        int bmasked = 1;
#endif
        int bit = top_bit;

#if H_CT
        mem_zero(ECC_R(R_QX), sizeof(uint32_t) * 4u * 17u);
#if H_BLIND
        sponge_init_absorb(136u, seed_ptr(), 32u, (uint8_t)(0x80u | (sh << 4u) | algo), -1);
        big_from_be(ECC_R(R_QY), 0, blen - 2u, L);
        ECC_R(R_QY)[0] |= 1u;
#else
        mem_copy(ECC_R(R_QY), ECC_R(R_GZ), L << 2u);
#endif
        if (algo == 3u) {
            mem_copy(ECC_R(R_QZ), ECC_R(R_QY), 32u);
        }

        uint32_t *q_save = ws.kc;
        for (; bit >= 0; bit--) {
            fprog_point_add(ECC_R(R_QX), p_add, L, p0_inv);
            mem_copy(q_save, ECC_R(R_QX), sizeof(uint32_t) * 59u);
            fprog_point_add(ECC_R(R_GX), p_add, L, p0_inv);
            ct_select_words(ECC_R(R_QX), q_save, !scalar_bit(cur_s, bmasked, bit), 59u);
        }
        last_bit = bit;
#else
        while (bit > 0 && !scalar_bit(cur_s, bmasked, bit)) {
            bit--;
        }
        mem_copy(ECC_R(R_QX), ECC_R(R_GX), sizeof(uint32_t) * 4u * 17u);
#if H_BLIND
        sponge_init_absorb(136u, seed_ptr(), 32u, (uint8_t)(0x80u | (sh << 4u) | algo), -1);
        big_from_be(ECC_R(R_BZ), 0, blen - 2u, L);
        ECC_R(R_BZ)[0] |= 1u;
        run_fprog(PROG_Q_BLIND, L, p0_inv);
#endif
        for (bit--; bit >= 0; bit--) {
            fprog_point_add(ECC_R(R_QX), p_add, L, p0_inv);
            if (scalar_bit(cur_s, bmasked, bit)) {
                fprog_point_add(ECC_R(R_GX), p_add, L, p0_inv);
            }
        }
        last_bit = bit;
#endif
#if H_ARITH
        if (sh == 0u) {
            mem_copy(ECC_QACC(0), ECC_R(R_QX), sizeof(uint32_t) * 4u * 17u);
        } else {
            fprog_point_add(ECC_QACC(0), p_add, L, p0_inv);
        }
#endif
    }

#if H_FAULT
    if (last_bit != -1 || big_is_zero(ECC_R(R_QZ), L)) {
        fault_abort();
    }
#else
    (void)last_bit;
#endif

    run_fprog(PROG_TO_AFF, L, p0_inv);

#if H_FAULT
    if (algo == 3u && big_is_zero(ECC_R(R_QX), L)) {
        fault_abort();
    }
    run_fprog((algo == 3u) ? PROG_ED_CHK : PROG_W_CHK, L, p0_inv);
    if (!big_is_zero(ECC_R(R_T0), L)) {
        fault_abort();
    }
#endif

    mem_zero(ECC_R(R_T1), L << 2u);
    ECC_R(R_T1)[0] = 1u;
    run_fprog(PROG_FROM_MONT, L, p0_inv);

    if (algo == 3u) {
        uint8_t *yp = (uint8_t *)ECC_R(R_QY);
        yp[31] |= (uint8_t)((ECC_R(R_QX)[0] & 1u) << 7u);
        emit_buf(yp, 32u);
        emit_buf(seed_ptr(), 32u);
        emit_buf(yp, 32u);
    } else {
        mmio_emit_byte(0x04u);
        emit_big_be(ECC_R(R_QX), blen);
        emit_big_be(ECC_R(R_QY), blen);
        emit_big_be(ws.ecc.d_scal, blen);
    }
}

#ifndef HOST_TEST
__asm__( // NOLINT(portability-no-assembler)
    ".section .text\n"
    ".globl __riscv_save_8, __riscv_save_7, __riscv_save_6, __riscv_save_5\n"
    ".globl __riscv_save_4, __riscv_save_3, __riscv_save_2, __riscv_save_1, __riscv_save_0\n"
    "__riscv_save_8:\n"
    "__riscv_save_7:\n"
    "  addi sp, sp, -48\n"
    "  sw s7, 12(sp)\n"
    "  sw s6, 16(sp)\n"
    "  j .Lsave_5_from_48\n"
    "__riscv_save_6:\n"
    "__riscv_save_5:\n"
    "__riscv_save_4:\n"
    "  addi sp, sp, -32\n"
    "  j .Lsave_5_from_32\n"
    ".Lsave_5_from_48:\n"
    "  sw s5, 20(sp)\n"
    "  sw s4, 24(sp)\n"
    "  sw s3, 28(sp)\n"
    "  sw s2, 32(sp)\n"
    "  sw s1, 36(sp)\n"
    "  sw s0, 40(sp)\n"
    "  sw ra, 44(sp)\n"
    "  jr t0\n"
    ".Lsave_5_from_32:\n"
    "  sw s5, 4(sp)\n"
    "  sw s4, 8(sp)\n"
    "  sw s3, 12(sp)\n"
    "  sw s2, 16(sp)\n"
    "  sw s1, 20(sp)\n"
    "  sw s0, 24(sp)\n"
    "  sw ra, 28(sp)\n"
    "  jr t0\n"
    "__riscv_save_3:\n"
    "__riscv_save_2:\n"
    "__riscv_save_1:\n"
    "__riscv_save_0:\n"
    "  addi sp, sp, -16\n"
    "  sw s2, 0(sp)\n"
    "  sw s1, 4(sp)\n"
    "  sw s0, 8(sp)\n"
    "  sw ra, 12(sp)\n"
    "  jr t0\n"
    ".globl __riscv_restore_8, __riscv_restore_7, __riscv_restore_6, __riscv_restore_5\n"
    ".globl __riscv_restore_4, __riscv_restore_3, __riscv_restore_2, __riscv_restore_1, "
    "__riscv_restore_0\n"
    "__riscv_restore_8:\n"
    "__riscv_restore_7:\n"
    "  lw s7, 12(sp)\n"
    "  lw s6, 16(sp)\n"
    "  addi sp, sp, 16\n"
    "__riscv_restore_6:\n"
    "__riscv_restore_5:\n"
    "__riscv_restore_4:\n"
    "  lw s5, 4(sp)\n"
    "  lw s4, 8(sp)\n"
    "  lw s3, 12(sp)\n"
    "  addi sp, sp, 16\n"
    "__riscv_restore_3:\n"
    "__riscv_restore_2:\n"
    "__riscv_restore_1:\n"
    "__riscv_restore_0:\n"
    "  lw s2, 0(sp)\n"
    "  lw s1, 4(sp)\n"
    "  lw s0, 8(sp)\n"
    "  lw ra, 12(sp)\n"
    "  addi sp, sp, 16\n"
    "  ret\n"
    ".globl fw_entry\n"
    "fw_entry:\n"
    "  lui s0, 4\n"
    "1:\n"
    "  lw a0, 0(s0)\n"
    "  andi a1, a0, 8\n"
    "  beqz a1, 1b\n"
    "  andi a0, a0, 7\n"
    "  li a1, 2\n"
    "  bgtu a0, a1, 2f\n"
    "  call mldsa_keygen\n"
    "  j 3f\n"
    "2:\n"
    "  call ecc_keygen_fw\n"
    "3:\n"
    "  li a0, 0x200\n"
    "  sw a0, 0(s0)\n"
    "  j 1b\n");

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage)
__attribute__((section(".text.entry"), naked)) void _start(void) {
    __asm__ volatile( // NOLINT(portability-no-assembler)
        "li gp, 0x6b0\n"
        "li sp, %0\n"
        "j fw_entry\n"
        :
        : "i"(STACK_TOP));
}
#else
static void run_one_keygen(uint32_t algo) {
    if (algo <= 2u) {
        mldsa_keygen(algo);
    } else {
        ecc_keygen_fw(algo);
    }
    mmio_signal_done();
}

#ifndef GOLDEN_DIR
#define GOLDEN_DIR "build/golden"
#endif

int main(void) {
    const char *files[7] = {
        GOLDEN_DIR "/algo0_mldsa44.hex", GOLDEN_DIR "/algo1_mldsa65.hex",
        GOLDEN_DIR "/algo2_mldsa87.hex", GOLDEN_DIR "/algo3_ed25519.hex",
        GOLDEN_DIR "/algo4_p256.hex",    GOLDEN_DIR "/algo5_p384.hex",
        GOLDEN_DIR "/algo6_p521.hex",
    };
    for (int i = 0; i < 32; i++) {
        hw_seed[i] = (uint8_t)(0x42 + i * 17);
    }
    printf("HARDEN_MASK=0x%02x sizeof(ws) = %zu bytes\n", HARDEN_MASK, sizeof(ws));
    for (uint32_t a = 0; a < 7u; a++) {
        hw_out_len = 0;
        hw_done = 0;
        hw_fault = 0;
        run_one_keygen(a);
        FILE *f = fopen(files[a], "r");
        if (!f) {
            perror(files[a]);
            return 1;
        }
        uint8_t exp[8192];
        uint32_t exp_len = 0;
        char line[64];
        while (fgets(line, sizeof(line), f) != NULL) {
            const char *p = line;
            while (*p != '\0') {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                    p++;
                }
                if (*p == '\0') {
                    break;
                }
                char *end = NULL;
                unsigned long bv = strtoul(p, &end, 16);
                if (end == p) {
                    break;
                }
                if (exp_len < sizeof(exp)) {
                    exp[exp_len++] = (uint8_t)bv;
                }
                p = end;
            }
        }
        if (fclose(f) != 0) {
            perror(files[a]);
            return 1;
        }
        if (hw_fault || !hw_done || hw_out_len != exp_len ||
            memcmp(hw_out_buf, exp, exp_len) != 0) {
            printf("FAIL algo %u: fault=%d got_len=%u exp_len=%u\n", a, hw_fault, hw_out_len,
                   exp_len);
            return 1;
        }
        printf("PASS algo %u: %u bytes bit-exact\n", a, hw_out_len);
    }
    return 0;
}
#endif
