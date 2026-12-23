/*
 * Copyright 2018 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "x86lint.h"
#include "xed/xed-interface.h"

#define CHECK_BYTES(func, ...) \
do { \
    static const uint8_t bytes[] = { __VA_ARGS__ }; \
    xed_decoded_inst_t xedd; \
    decode_instruction(&xedd, bytes, sizeof(bytes)); \
    bool _result = func(&xedd); \
    if (!_result) { \
        fprintf(stderr, "%s:%d: " #func " failed on:", __FILE__, __LINE__); \
        for (size_t _i = 0; _i < sizeof(bytes); _i++) \
            fprintf(stderr, " %02x", bytes[_i]); \
        fprintf(stderr, "\n"); \
    } \
    assert(_result); \
} while (0)

// Like CHECK_BYTES, but first pins what the fixture actually encodes: the
// bytes must decode to exactly `asm_str` (XED Intel syntax, trailing pad
// spaces trimmed). Plain CHECK_BYTES only asserts that the bytes decode at
// all, so a hand-encoding typo yields a fixture that tests its check against
// some other instruction -- and passes vacuously whenever the check ignores
// that instruction. Prefer this form for new fixtures whose encoding details
// (REX bits, operand forms, prefixes) carry the test's meaning.
#define CHECK_BYTES_ASM(func, asm_str, ...) \
do { \
    static const uint8_t bytes[] = { __VA_ARGS__ }; \
    xed_decoded_inst_t xedd; \
    decode_instruction(&xedd, bytes, sizeof(bytes)); \
    char _disasm[128]; \
    if (!xed_format_context(XED_SYNTAX_INTEL, &xedd, _disasm, \
                            sizeof(_disasm), 0, NULL, NULL)) { \
        _disasm[0] = '\0'; \
    } \
    for (size_t _n = strlen(_disasm); _n > 0 && _disasm[_n - 1] == ' ';) { \
        _disasm[--_n] = '\0'; \
    } \
    if (strcmp(_disasm, asm_str) != 0) { \
        fprintf(stderr, "%s:%d: fixture encodes \"%s\", not \"%s\"\n", \
                __FILE__, __LINE__, _disasm, asm_str); \
    } \
    assert(strcmp(_disasm, asm_str) == 0); \
    bool _result = func(&xedd); \
    if (!_result) { \
        fprintf(stderr, "%s:%d: " #func " failed on: %s\n", \
                __FILE__, __LINE__, asm_str); \
    } \
    assert(_result); \
} while (0)

// The findings of the last count_findings_full scan, with their partners,
// for the window assertions (ASSERT_PARTNERS) to read back. Every finding
// of every fixture passes through partners_check_cb, which also holds each
// partner list to the contract x86lint_finding_fn states: increasing,
// inside the buffer, and never the reported instruction itself.
#define LOGGED_MAX 64
static struct {
    size_t len;             // the scanned buffer's length
    size_t n;
    const char *name[LOGGED_MAX];
    uint64_t vaddr[LOGGED_MAX];
    size_t npartners[LOGGED_MAX];
    uint64_t partners[LOGGED_MAX][X86LINT_MAX_PARTNERS];
} logged;

static void partners_check_cb(void *ctx, const char *name, uint64_t vaddr,
                              const xed_decoded_inst_t *xedd,
                              const uint8_t *bytes, const uint64_t *partners,
                              size_t npartners)
{
    (void) ctx;
    (void) xedd;
    (void) bytes;
    assert(npartners <= X86LINT_MAX_PARTNERS);
    for (size_t k = 0; k < npartners; ++k) {
        assert(partners[k] < logged.len);
        assert(partners[k] != vaddr);
        assert(k == 0 || partners[k - 1] < partners[k]);
    }
    if (logged.n < LOGGED_MAX) {
        logged.name[logged.n] = name;
        logged.vaddr[logged.n] = vaddr;
        logged.npartners[logged.n] = npartners;
        memcpy(logged.partners[logged.n], partners,
               npartners * sizeof(partners[0]));
        ++logged.n;
    }
}

// Runs check_instructions(inst, len) with stdout captured to a memory
// buffer so we can count per-category findings rather than just the total.
// Returns the number of `name at offset:` reports (i.e., findings produced
// by the check whose dispatcher name is `name`) and stores
// check_instructions's return value -- the total finding count -- into
// *total_out.
static int count_findings_full(const uint8_t *inst, size_t len,
                               const char *name, int *total_out,
                               uint32_t extensions,
                               enum x86lint_target target, uint32_t classes)
{
    char *buf = NULL;
    size_t bufsz = 0;
    FILE *mem = open_memstream(&buf, &bufsz);
    assert(mem != NULL);

    FILE *saved = stdout;
    fflush(stdout);
    stdout = mem;
    // verbose=true so each finding prints its "<name> at offset:" line into
    // the captured buffer for the per-category count below.
    logged.len = len;
    logged.n = 0;
    int total = check_instructions(inst, len, 0, true, NULL, extensions,
        target, classes, partners_check_cb, NULL);
    fflush(mem);
    stdout = saved;
    fclose(mem);

    char pat[128];
    int written = snprintf(pat, sizeof(pat), "%s at offset:", name);
    assert(written > 0 && written < (int) sizeof(pat));
    int count = 0;
    if (buf != NULL) {
        for (char *p = buf; (p = strstr(p, pat)) != NULL; p += written) {
            count++;
        }
    }

    free(buf);
    *total_out = total;
    return count;
}

static int count_findings_target(const uint8_t *inst, size_t len,
                                 const char *name, int *total_out,
                                 uint32_t extensions,
                                 enum x86lint_target target)
{
    return count_findings_full(inst, len, name, total_out, extensions, target,
                               X86LINT_CLASS_REWRITE);
}

// Every class enabled, for the advisory, security and correctness rows: those are opt-in
// in the driver, so a fixture asserting one has to opt in too.
static int count_findings_all_classes(const uint8_t *inst, size_t len,
                                      const char *name, int *total_out,
                                      uint32_t extensions)
{
    return count_findings_full(inst, len, name, total_out, extensions,
                               X86LINT_TARGET_GENERIC,
                               X86LINT_CLASS_REWRITE | X86LINT_CLASS_ADVISORY |
                               X86LINT_CLASS_SECURITY |
                               X86LINT_CLASS_CORRECTNESS);
}

static int count_findings(const uint8_t *inst, size_t len, const char *name,
                          int *total_out, uint32_t extensions)
{
    return count_findings_target(inst, len, name, total_out, extensions,
                                 X86LINT_TARGET_GENERIC);
}

// Asserts that `bytes_arr` (an array-typed local with sizeof() yielding its
// byte length) produces exactly `expected` findings of the given category
// AND no other findings. The second clause catches the common regression
// pattern where a new check starts firing on the same bytes and silently
// keeps a total-count assertion happy.
// ASSERT_FINDINGS_AMONG with every class enabled.
#define ASSERT_FINDINGS_AMONG_CLASSES(bytes_arr, category, expected, \
                                      total_expected) do { \
    int _total; \
    int _cat = count_findings_all_classes(bytes_arr, sizeof(bytes_arr), \
                                          category, &_total, 0); \
    if (_cat != (expected) || _total != (total_expected)) { \
        fprintf(stderr, \
                "%s:%d: expected %d \"%s\" finding(s) of %d total with " \
                "every class enabled; got %d for category, %d total\n", \
                __FILE__, __LINE__, (expected), category, (total_expected), \
                _cat, _total); \
    } \
    assert(_cat == (expected)); \
    assert(_total == (total_expected)); \
} while (0)

// ASSERT_FINDINGS with every class enabled, for the advisory and security
// rows the default scan does not report.
#define ASSERT_FINDINGS_CLASSES(bytes_arr, category, expected) do { \
    int _total; \
    int _cat = count_findings_all_classes(bytes_arr, sizeof(bytes_arr), \
                                          category, &_total, 0); \
    if (_cat != (expected) || _total != (expected)) { \
        fprintf(stderr, \
                "%s:%d: expected %d \"%s\" finding(s) and no others with " \
                "every class enabled; got %d for category, %d total\n", \
                __FILE__, __LINE__, (expected), category, _cat, _total); \
    } \
    assert(_cat == (expected)); \
    assert(_total == (expected)); \
} while (0)

// ASSERT_FINDINGS for a rewrite whose worth is per-core: the target decides
// whether the finding exists at all.
#define ASSERT_FINDINGS_TARGET(bytes_arr, category, expected, target) do { \
    int _total; \
    int _cat = count_findings_target(bytes_arr, sizeof(bytes_arr), category, \
                                     &_total, 0, (target)); \
    if (_cat != (expected) || _total != (expected)) { \
        fprintf(stderr, \
                "%s:%d: expected %d \"%s\" finding(s) and no others on %s; " \
                "got %d for category, %d total\n", \
                __FILE__, __LINE__, (expected), category, #target, _cat, \
                _total); \
    } \
    assert(_cat == (expected)); \
    assert(_total == (expected)); \
} while (0)

#define ASSERT_FINDINGS(bytes_arr, category, expected) \
    ASSERT_FINDINGS_EXT(bytes_arr, category, expected, 0)

// ASSERT_FINDINGS with an enabled-extensions mask (enum x86lint_extensions
// bits), for the checks the dispatcher runs only under -m.
#define ASSERT_FINDINGS_EXT(bytes_arr, category, expected, ext) do { \
    int _total; \
    int _cat = count_findings(bytes_arr, sizeof(bytes_arr), category, &_total, \
                              (ext)); \
    if (_cat != (expected) || _total != (expected)) { \
        fprintf(stderr, \
                "%s:%d: expected %d \"%s\" finding(s) and no others; " \
                "got %d for category, %d total\n", \
                __FILE__, __LINE__, (expected), category, _cat, _total); \
    } \
    assert(_cat == (expected)); \
    assert(_total == (expected)); \
} while (0)

// ASSERT_FINDINGS for a fixture where another check legitimately reports the
// same bytes, so the total is pinned explicitly rather than assumed equal to
// the category count. Use it only where the co-firing finding is correct and
// named in a comment; a surprise finding should fail the stricter macro.
#define ASSERT_FINDINGS_AMONG(bytes_arr, category, expected, total_expected) \
    ASSERT_FINDINGS_AMONG_EXT(bytes_arr, category, expected, total_expected, 0)

// ASSERT_FINDINGS_AMONG with an enabled-extensions mask, for the -m fixtures.
#define ASSERT_FINDINGS_AMONG_EXT(bytes_arr, category, expected, \
                                  total_expected, ext) \
do { \
    int _total; \
    int _cat = count_findings(bytes_arr, sizeof(bytes_arr), category, &_total, \
                              (ext)); \
    if (_cat != (expected) || _total != (total_expected)) { \
        fprintf(stderr, \
                "%s:%d: expected %d \"%s\" finding(s) of %d total; " \
                "got %d for category, %d total\n", \
                __FILE__, __LINE__, (expected), category, (total_expected), \
                _cat, _total); \
    } \
    assert(_cat == (expected)); \
    assert(_total == (total_expected)); \
} while (0)

static void decode_instruction(xed_decoded_inst_t *xedd, const uint8_t *inst, size_t len)
{
    xed_machine_mode_enum_t mmode = XED_MACHINE_MODE_LONG_64;
    xed_address_width_enum_t stack_addr_width = XED_ADDRESS_WIDTH_64b;

    xed_decoded_inst_zero(xedd);
    xed_decoded_inst_set_mode(xedd, mmode, stack_addr_width);
    // Match the library's decode_init: fixtures must decode exactly as the
    // sweep decodes them (XED_CHIP_ALL turns F3 0F BD into LZCNT, not BSR
    // under a stray REP prefix).
    xed_decoded_inst_set_input_chip(xedd, XED_CHIP_ALL);
    xed_error_enum_t err = xed_decode(xedd, inst, len);
    assert(err == XED_ERROR_NONE);
}

static void check_suboptimal_nops_test(void)
{
    static const uint8_t nop[] = { 0x90, };  // nop
    assert(check_suboptimal_nops(nop, sizeof(nop)));

    static const uint8_t nop2[] = { 0x90, 0x90, };  // nop ; nop
    assert(!check_suboptimal_nops(nop2, sizeof(nop2)));

    static const uint8_t nop_nop[] = { 0x66, 0x90, };  // data16 nop
    assert(check_suboptimal_nops(nop_nop, sizeof(nop_nop)));

    static const uint8_t nop4[] = { 0x0f, 0x1f, 0x40, 0x00, };  // NOP DWORD ptr [EAX + 00H]
    assert(check_suboptimal_nops(nop4, sizeof(nop4)));

    static const uint8_t nop4_nop4[] = {
        0x0f, 0x1f, 0x40, 0x00,
        0x0f, 0x1f, 0x40, 0x00,
    };
    assert(!check_suboptimal_nops(nop4_nop4, sizeof(nop4_nop4)));

    static const uint8_t nop9[] = { 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, };  // NOP DWORD ptr [AX + AX*1 + 00000000H]
    assert(check_suboptimal_nops(nop9, sizeof(nop9)));

    static const uint8_t nop9_nop9[] = {
        0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    assert(check_suboptimal_nops(nop9_nop9, sizeof(nop9_nop9)));

    // ENDBR64 alone -- CET landing pad, not really a NOP.
    static const uint8_t endbr64[] = { 0xf3, 0x0f, 0x1e, 0xfa };
    assert(check_suboptimal_nops(endbr64, sizeof(endbr64)));

    // PAUSE alone -- spin-loop hint, not really a NOP.
    static const uint8_t pause[] = { 0xf3, 0x90 };
    assert(check_suboptimal_nops(pause, sizeof(pause)));

    // Alignment NOP immediately before ENDBR64 -- the Fedora CET pattern.
    static const uint8_t nop66_endbr[] = { 0x66, 0x90, 0xf3, 0x0f, 0x1e, 0xfa };
    assert(check_suboptimal_nops(nop66_endbr, sizeof(nop66_endbr)));

    // NOP before PAUSE -- still pass, PAUSE doesn't count as a second NOP.
    static const uint8_t nop_pause[] = { 0x90, 0xf3, 0x90 };
    assert(check_suboptimal_nops(nop_pause, sizeof(nop_pause)));

    // Two real NOPs before ENDBR64 -- still flagged, the two NOPs are wasteful.
    static const uint8_t nopnop_endbr[] = { 0x90, 0x90, 0xf3, 0x0f, 0x1e, 0xfa };
    assert(!check_suboptimal_nops(nopnop_endbr, sizeof(nopnop_endbr)));

    // gcc emits NOPs longer than 9 bytes via redundant prefixes for alignment.
    // A small leading NOP plus an extended-prefix NOP is two instructions but
    // would require an even longer extended NOP to merge -- not a real
    // optimization opportunity, so don't flag.
    static const uint8_t nop2_pad11[] = {
        0x66, 0x90,
        0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    assert(check_suboptimal_nops(nop2_pad11, sizeof(nop2_pad11)));

    // Two 3-byte NOPs fit in a single 6-byte NOP -- real finding.
    static const uint8_t nop3_nop3[] = {
        0x0f, 0x1f, 0x00,
        0x0f, 0x1f, 0x00,
    };
    assert(!check_suboptimal_nops(nop3_nop3, sizeof(nop3_nop3)));

    // An undecodable byte ends the NOP run without a finding: a single
    // NOP followed by data is normal padding, not a suboptimal sequence.
    // 0x06 (push es) is illegal in 64-bit mode.
    static const uint8_t nop_bad[] = { 0x90, 0x06 };
    assert(check_suboptimal_nops(nop_bad, sizeof(nop_bad)));

    // Entirely undecodable input -- no NOPs at all, no finding.
    static const uint8_t bad[] = { 0x06 };
    assert(check_suboptimal_nops(bad, sizeof(bad)));

    // Two mergeable NOPs still flag even when data follows them.
    static const uint8_t nopnop_bad[] = { 0x90, 0x90, 0x06 };
    assert(!check_suboptimal_nops(nopnop_bad, sizeof(nopnop_bad)));
}

static void check_oversized_immediate_test(void)
{
    CHECK_BYTES( check_oversized_immediate, 0x81, 0xC0, 0x00, 0x01, 0x00, 0x00);  // add eax, 0x100
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xC0, 0x01, 0x00, 0x00, 0x00);  // add eax, 1
    CHECK_BYTES( check_oversized_immediate, 0x05, 0x00, 0x01, 0x00, 0x00);  // add eax, 0x100
    CHECK_BYTES(!check_oversized_immediate, 0x05, 0x01, 0x00, 0x00, 0x00);  // add eax, 1
    CHECK_BYTES( check_oversized_immediate, 0x83, 0xC0, 0x01);  // add eax, 1
    CHECK_BYTES( check_oversized_immediate, 0xB8, 0x00, 0x00, 0x00, 0x00);  // mov eax, 0
    CHECK_BYTES(!check_oversized_immediate, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);  // mov rax, 0
    CHECK_BYTES(!check_oversized_immediate, 0x48, 0xB8, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00);  // mov rax, 0xffffffff (zero-ext via mov eax)
    CHECK_BYTES(!check_oversized_immediate, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00);  // mov rax, 0x80000000 (zero-ext via mov eax)
    CHECK_BYTES( check_oversized_immediate, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80);  // mov rax, 0x8000000000000000 (needs full 64-bit)
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xD0, 0x01, 0x00, 0x00, 0x00);  // adc eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xE0, 0x01, 0x00, 0x00, 0x00);  // and eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xF8, 0x01, 0x00, 0x00, 0x00);  // cmp eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x69, 0xC0, 0x01, 0x00, 0x00, 0x00);  // imul eax, eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xC8, 0x01, 0x00, 0x00, 0x00);  // or eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xD8, 0x01, 0x00, 0x00, 0x00);  // sbb eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xE8, 0x01, 0x00, 0x00, 0x00);  // sub eax, 1
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xF0, 0x01, 0x00, 0x00, 0x00);  // xor eax, 1
    CHECK_BYTES( check_oversized_immediate, 0xF7, 0xC0, 0x01, 0x00, 0x00, 0x00);  // test eax, 1 (TEST not in switch)
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xC0, 0xff, 0xff, 0xff, 0xff);  // add eax, -1 (imm32=0xffffffff, fits in sign-ext imm8)
    CHECK_BYTES(!check_oversized_immediate, 0x81, 0xC0, 0x80, 0xff, 0xff, 0xff);  // add eax, -0x80 (sign-ext imm8 boundary)
    CHECK_BYTES( check_oversized_immediate, 0x81, 0xC0, 0x7f, 0xff, 0xff, 0xff);  // add eax, -129 (just past sign-ext imm8 range)
    // push imm32 / push imm8 -- both sign-extend to the pushed value in 64-bit mode.
    CHECK_BYTES(!check_oversized_immediate, 0x68, 0x01, 0x00, 0x00, 0x00);        // push 1 (imm32, fits in imm8)
    CHECK_BYTES(!check_oversized_immediate, 0x68, 0xff, 0xff, 0xff, 0xff);        // push -1 (sign-ext imm8=0xff)
    CHECK_BYTES( check_oversized_immediate, 0x68, 0x00, 0x01, 0x00, 0x00);        // push 0x100 (needs imm32)
    CHECK_BYTES( check_oversized_immediate, 0x6a, 0x01);                          // push 1 (imm8, already short)
    // 16-bit operand size: 66 81 /r iw -> 66 83 /r ib saves a byte the same
    // way (push and imul included); MOV has no imm8 form and AX's
    // accumulator encoding already ties it.
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x81, 0xC1, 0x12, 0x00);        // add cx, 0x12
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x81, 0xC1, 0xF0, 0xFF);        // add cx, -16
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x81, 0xC1, 0x80, 0xFF);        // add cx, -128 (boundary)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0x81, 0xC1, 0x7F, 0xFF);        // add cx, -129 (past imm8)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0x81, 0xC1, 0x00, 0x01);        // add cx, 0x100 (needs imm16)
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x81, 0x03, 0x12, 0x00);        // add word ptr [rbx], 0x12
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x68, 0x12, 0x00);              // push 0x12 (imm16 -> 66 6A 12)
    CHECK_BYTES(!check_oversized_immediate, 0x66, 0x69, 0xCA, 0x12, 0x00);        // imul cx, dx, 0x12 (-> 66 6B)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0x83, 0xC1, 0x12);              // add cx, 0x12 (already imm8)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0xB9, 0x12, 0x00);              // mov cx, 0x12 (no imm8 form)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0x05, 0x12, 0x00);              // add ax, 0x12 (accumulator, 4 bytes: ties imm8 form)
    CHECK_BYTES( check_oversized_immediate, 0x66, 0x81, 0xC0, 0x12, 0x00);        // add ax, 0x12 (modrm: check_implicit_register's finding)

    // Dispatcher wiring: unconditional finding, end-to-end. imm 2 (not 1)
    // so the CF-gated inc/dec rewrite does not co-fire after the ret.
    static const uint8_t add2_imm32[] = {
        0x05, 0x02, 0x00, 0x00, 0x00,  // add eax, 2 (imm32; fits imm8)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(add2_imm32, "oversized immediate", 1);
}

static void check_oversized_test_immediate_test(void)
{
    // Mask within the low seven bits: the byte form sets identical flags.
    CHECK_BYTES(!check_oversized_test_immediate, 0xa9, 0x01, 0x00, 0x00, 0x00);              // test eax, 1 (-> test al, 1)
    CHECK_BYTES(!check_oversized_test_immediate, 0xf7, 0xc3, 0x40, 0x00, 0x00, 0x00);        // test ebx, 0x40 (-> test bl, 0x40)
    CHECK_BYTES(!check_oversized_test_immediate, 0x48, 0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00);  // test rax, 1
    CHECK_BYTES(!check_oversized_test_immediate, 0x66, 0xf7, 0xc0, 0x01, 0x00);              // test ax, 1 (imm16)
    CHECK_BYTES(!check_oversized_test_immediate, 0x41, 0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00);  // test r8d, 1 (-> test r8b, 1)
    CHECK_BYTES(!check_oversized_test_immediate, 0xf7, 0xc6, 0x01, 0x00, 0x00, 0x00);        // test esi, 1 (-> test sil, 1)
    // Bit 7 in the mask: the narrow form computes SF from a live bit.
    CHECK_BYTES( check_oversized_test_immediate, 0xa9, 0x80, 0x00, 0x00, 0x00);              // test eax, 0x80
    CHECK_BYTES( check_oversized_test_immediate, 0xa9, 0xff, 0x00, 0x00, 0x00);              // test eax, 0xff
    // Bits 8-15 (the test ah, imm rewrite changes PF) -- skipped.
    CHECK_BYTES( check_oversized_test_immediate, 0xa9, 0x00, 0x01, 0x00, 0x00);              // test eax, 0x100
    // Negative imm32 sign-extends at 64-bit width -- high bits set.
    CHECK_BYTES( check_oversized_test_immediate, 0x48, 0xf7, 0xc0, 0xff, 0xff, 0xff, 0xff);  // test rax, -1
    // Already the byte form.
    CHECK_BYTES( check_oversized_test_immediate, 0xa8, 0x01);                                // test al, 1
    CHECK_BYTES( check_oversized_test_immediate, 0xf6, 0xc3, 0x01);                          // test bl, 1
    // Memory operand: narrowing changes the access width (MMIO-visible).
    CHECK_BYTES( check_oversized_test_immediate, 0xf7, 0x00, 0x01, 0x00, 0x00, 0x00);        // test dword ptr [rax], 1
    // Degenerate mask 0 still narrows (ZF=1, PF=1, SF=0 at either width).
    CHECK_BYTES(!check_oversized_test_immediate, 0xa9, 0x00, 0x00, 0x00, 0x00);              // test eax, 0
    // No immediate / not TEST.
    CHECK_BYTES( check_oversized_test_immediate, 0x85, 0xc0);                                // test eax, eax
    CHECK_BYTES( check_oversized_test_immediate, 0x90);                                      // nop
}

static void check_test_minus_one_test(void)
{
    // All-ones mask at the operand width -> test reg, reg.
    CHECK_BYTES(!check_test_minus_one, 0xa9, 0xff, 0xff, 0xff, 0xff);              // test eax, -1 (accumulator)
    CHECK_BYTES(!check_test_minus_one, 0xf7, 0xc3, 0xff, 0xff, 0xff, 0xff);        // test ebx, -1 (modrm)
    CHECK_BYTES(!check_test_minus_one, 0x48, 0xa9, 0xff, 0xff, 0xff, 0xff);        // test rax, -1 (imm32 sign-extended)
    CHECK_BYTES(!check_test_minus_one, 0x48, 0xf7, 0xc3, 0xff, 0xff, 0xff, 0xff);  // test rbx, -1
    CHECK_BYTES(!check_test_minus_one, 0x66, 0xa9, 0xff, 0xff);                    // test ax, -1
    CHECK_BYTES(!check_test_minus_one, 0xf6, 0xc3, 0xff);                          // test bl, -1 (8-bit non-AL)
    CHECK_BYTES(!check_test_minus_one, 0x41, 0xf7, 0xc0, 0xff, 0xff, 0xff, 0xff);  // test r8d, -1
    CHECK_BYTES(!check_test_minus_one, 0x40, 0xf6, 0xc6, 0xff);                    // test sil, -1 (uniform byte reg)
    // AL: the a8 ib accumulator form already ties test al, al; the modrm form
    // is check_implicit_register's finding.
    CHECK_BYTES( check_test_minus_one, 0xa8, 0xff);                                // test al, -1 (accumulator)
    CHECK_BYTES( check_test_minus_one, 0xf6, 0xc0, 0xff);                          // test al, -1 (modrm)
    // Not an all-ones mask at the operand width.
    CHECK_BYTES( check_test_minus_one, 0xa9, 0x01, 0x00, 0x00, 0x00);              // test eax, 1
    CHECK_BYTES( check_test_minus_one, 0xa9, 0xff, 0xff, 0x00, 0x00);              // test eax, 0xffff (not full width)
    CHECK_BYTES( check_test_minus_one, 0x66, 0xa9, 0xff, 0x7f);                    // test ax, 0x7fff
    // Memory operand: no test [mem], [mem] form.
    CHECK_BYTES( check_test_minus_one, 0xf7, 0x00, 0xff, 0xff, 0xff, 0xff);        // test dword ptr [rax], -1
    // No immediate / not TEST.
    CHECK_BYTES( check_test_minus_one, 0x85, 0xc0);                                // test eax, eax
    CHECK_BYTES( check_test_minus_one, 0x83, 0xf0, 0xff);                          // xor eax, -1 (not TEST)
    CHECK_BYTES( check_test_minus_one, 0x90);                                      // nop

    // Dispatcher wiring: flag-exact, so unconditional. Bit 7 is set in the
    // all-ones mask, keeping check_oversized_test_immediate quiet. The JE
    // keeps the flags live: with a RET here the compare would be dead
    // outright, and "dead compare" supersedes this narrowing.
    static const uint8_t test_allones[] = {
        0xA9, 0xFF, 0xFF, 0xFF, 0xFF,  // test eax, -1
        0x74, 0x01,                    // je +1
        0x90,                          // nop
    };
    ASSERT_FINDINGS(test_allones, "redundant TEST immediate", 1);
}

static void check_oversized_add_sub_128_test(void)
{
    // ADD 128 -> SUB -128.
    CHECK_BYTES( check_oversized_add_sub_128, 0x83, 0xC0, 0x7F);                    // add eax, 0x7f (imm8, fits)
    CHECK_BYTES(!check_oversized_add_sub_128, 0x05, 0x80, 0x00, 0x00, 0x00);        // add eax, 128 (imm32)
    CHECK_BYTES(!check_oversized_add_sub_128, 0x81, 0xC0, 0x80, 0x00, 0x00, 0x00);  // add eax, 128 (modrm imm32)
    CHECK_BYTES( check_oversized_add_sub_128, 0x83, 0xC0, 0x80);                    // add eax, -128 (imm8, already short)
    // SUB 128 -> ADD -128 (symmetric).
    CHECK_BYTES(!check_oversized_add_sub_128, 0x2D, 0x80, 0x00, 0x00, 0x00);        // sub eax, 128 (imm32)
    CHECK_BYTES(!check_oversized_add_sub_128, 0x81, 0xE8, 0x80, 0x00, 0x00, 0x00);  // sub eax, 128 (modrm imm32)
    CHECK_BYTES(!check_oversized_add_sub_128, 0x48, 0x2D, 0x80, 0x00, 0x00, 0x00);  // sub rax, 128
    CHECK_BYTES(!check_oversized_add_sub_128, 0x81, 0x28, 0x80, 0x00, 0x00, 0x00);  // sub dword [rax], 128 (memory)
    CHECK_BYTES( check_oversized_add_sub_128, 0x83, 0xE8, 0x80);                    // sub eax, -128 (imm8, already short)
    CHECK_BYTES( check_oversized_add_sub_128, 0x83, 0xE8, 0x7F);                    // sub eax, 127 (imm8, fits)
    CHECK_BYTES( check_oversized_add_sub_128, 0x2D, 0x81, 0x00, 0x00, 0x00);        // sub eax, 129 (neither it nor -129 fits imm8)
    // Not ADD/SUB.
    CHECK_BYTES( check_oversized_add_sub_128, 0x81, 0xE0, 0x80, 0x00, 0x00, 0x00);  // and eax, 128
}

// AND/OR/XOR whose acting bits -- AND's zeros, OR's and XOR's ones -- lie in
// the low byte (or the low word, with a word imm8) need only the narrower
// register: or rsi, 0xc8 -> or sil, 0xc8.
static void check_oversized_logic_immediate_test(void)
{
    // Byte form, LLVM #134474's three.
    CHECK_BYTES(!check_oversized_logic_immediate, 0x48, 0x81, 0xCE, 0xC8, 0x00, 0x00, 0x00);  // or rsi, 0xc8
    CHECK_BYTES(!check_oversized_logic_immediate, 0x48, 0x81, 0xE6, 0x38, 0xFF, 0xFF, 0xFF);  // and rsi, -200
    CHECK_BYTES(!check_oversized_logic_immediate, 0x48, 0x81, 0xF6, 0xC8, 0x00, 0x00, 0x00);  // xor rsi, 0xc8
    // 32-bit, accumulator and modrm; 16-bit with an imm16; a REX register.
    CHECK_BYTES(!check_oversized_logic_immediate, 0x35, 0x80, 0x00, 0x00, 0x00);              // xor eax, 0x80
    CHECK_BYTES(!check_oversized_logic_immediate, 0x81, 0xE1, 0x00, 0xFF, 0xFF, 0xFF);        // and ecx, 0xffffff00
    CHECK_BYTES(!check_oversized_logic_immediate, 0x66, 0x81, 0xC9, 0xFF, 0x00);              // or cx, 0xff
    CHECK_BYTES(!check_oversized_logic_immediate, 0x41, 0x81, 0xC8, 0x80, 0x00, 0x00, 0x00);  // or r8d, 0x80
    // Word form with a word imm8, LLVM #43814's AND and an OR.
    CHECK_BYTES(!check_oversized_logic_immediate, 0x48, 0x25, 0x00, 0x00, 0xFF, 0xFF);        // and rax, -0x10000
    CHECK_BYTES(!check_oversized_logic_immediate, 0x81, 0xE1, 0x7F, 0x00, 0xFF, 0xFF);        // and ecx, 0xffff007f
    CHECK_BYTES(!check_oversized_logic_immediate, 0x81, 0xC9, 0xF0, 0xFF, 0x00, 0x00);        // or ecx, 0xfff0
    // The word immediate would need an imm16 (an LCP stall): not offered.
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0xC9, 0x00, 0x01, 0x00, 0x00);        // or ecx, 0x100
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0xE1, 0xFF, 0x00, 0xFF, 0xFF);        // and ecx, 0xffff00ff
    // Acting bits above the low word: no narrower form.
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0xC9, 0x00, 0x00, 0x01, 0x00);        // or ecx, 0x10000
    CHECK_BYTES( check_oversized_logic_immediate, 0x25, 0xFF, 0x00, 0x00, 0x00);              // and eax, 0xff (MOVZX's)
    CHECK_BYTES( check_oversized_logic_immediate, 0x48, 0x81, 0xCE, 0x00, 0x00, 0x00, 0x80);  // or rsi, imm32 sign bit
    // A 16-bit operation narrows to the byte form, never to 16 bits again.
    CHECK_BYTES(!check_oversized_logic_immediate, 0x66, 0x81, 0xE1, 0x7F, 0xFF);              // and cx, 0xff7f -> and cl, 0x7f
    CHECK_BYTES( check_oversized_logic_immediate, 0x66, 0x81, 0xC9, 0x00, 0x01);              // or cx, 0x100
    // Already an imm8, or a value that fits one ("oversized immediate"'s).
    CHECK_BYTES( check_oversized_logic_immediate, 0x83, 0xE1, 0xF0);                          // and ecx, -16
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0xE1, 0xF0, 0xFF, 0xFF, 0xFF);        // and ecx, -16 (imm32)
    CHECK_BYTES( check_oversized_logic_immediate, 0x80, 0xC9, 0xC8);                          // or cl, 0xc8
    // Memory: narrowing changes the access width.
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0x09, 0xC8, 0x00, 0x00, 0x00);        // or dword [rcx], 0xc8
    // Not AND/OR/XOR.
    CHECK_BYTES( check_oversized_logic_immediate, 0x81, 0xC1, 0xC8, 0x00, 0x00, 0x00);        // add ecx, 0xc8
    CHECK_BYTES( check_oversized_logic_immediate, 0xF7, 0xC1, 0xC8, 0x00, 0x00, 0x00);        // test ecx, 0xc8

    // Dispatcher: a 64-bit OR whose flags nothing reads fires.
    static const uint8_t or64_ret[] = {
        0x48, 0x81, 0xCE, 0xC8, 0x00, 0x00, 0x00,  // or rsi, 0xc8
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS(or64_ret, "oversized AND/OR/XOR immediate", 1);
    // ZF read by the branch: suppressed.
    static const uint8_t or64_jz[] = {
        0x48, 0x81, 0xF6, 0xC8, 0x00, 0x00, 0x00,  // xor rsi, 0xc8
        0x74, 0x01,                                // jz +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(or64_jz, "oversized AND/OR/XOR immediate", 0);
    // A 32-bit operation whose zeroed upper half is read: suppressed.
    static const uint8_t and32_upper[] = {
        0x81, 0xE6, 0x38, 0xFF, 0xFF, 0xFF,        // and esi, -200
        0x48, 0x89, 0xF0,                          // mov rax, rsi
        0xC3,
    };
    ASSERT_FINDINGS(and32_upper, "oversized AND/OR/XOR immediate", 0);
    // The same with only the low half read before RSI is redefined (a RET
    // counts as reading it): fires.
    static const uint8_t and32_low[] = {
        0x81, 0xE6, 0x38, 0xFF, 0xFF, 0xFF,        // and esi, -200
        0x89, 0xF0,                                // mov eax, esi
        0x31, 0xF6,                                // xor esi, esi
        0xC3,
    };
    ASSERT_FINDINGS(and32_low, "oversized AND/OR/XOR immediate", 1);
}

// Advisory: a 66 prefix that narrows the immediate to 16 bits is a
// length-changing prefix, stalling Intel's pre-decoder. Matched only for the
// whitelisted iclasses whose imm16 exists solely under the prefix.
static void check_lcp_imm16_test(void)
{
    // imm16 under a 66 prefix: the length-changing shape, register and
    // memory destinations alike.
    CHECK_BYTES_ASM(!check_lcp_imm16, "add cx, 0x1234", 0x66, 0x81, 0xC1, 0x34, 0x12);
    // MOV belongs to the per-core half, which is a row of its own gated on
    // the target: the arithmetic check does not claim it.
    CHECK_BYTES_ASM(check_lcp_imm16, "mov cx, 0x1234", 0x66, 0xB9, 0x34, 0x12);
    CHECK_BYTES_ASM(!check_lcp_imm16_mov, "mov cx, 0x1234", 0x66, 0xB9, 0x34, 0x12);
    CHECK_BYTES_ASM(check_lcp_imm16_mov, "add cx, 0x1234", 0x66, 0x81, 0xC1, 0x34, 0x12);
    CHECK_BYTES_ASM(check_lcp_imm16_mov, "mov ecx, 0x12345678", 0xB9, 0x78, 0x56, 0x34, 0x12);
    CHECK_BYTES_ASM(!check_lcp_imm16, "test ax, 0x1234", 0x66, 0xA9, 0x34, 0x12);
    CHECK_BYTES_ASM(!check_lcp_imm16, "imul cx, ax, 0x1234", 0x66, 0x69, 0xC8, 0x34, 0x12);
    CHECK_BYTES_ASM(!check_lcp_imm16, "push 0x1234", 0x66, 0x68, 0x34, 0x12);
    CHECK_BYTES_ASM(!check_lcp_imm16, "or word ptr [rbx], 0x1234", 0x66, 0x81, 0x0B, 0x34, 0x12);

    // The sign-extended imm8 form is imm8 at any operand size: no length
    // change (and the value-fits case is oversized-immediate's finding).
    CHECK_BYTES_ASM(check_lcp_imm16, "add cx, 0x12", 0x66, 0x83, 0xC1, 0x12);
    // 32-bit operands: no prefix, no stall.
    CHECK_BYTES_ASM(check_lcp_imm16, "add ecx, 0x1234", 0x81, 0xC1, 0x34, 0x12, 0x00, 0x00);
    // ret's imm16 is fixed -- no prefix modulates its length.
    CHECK_BYTES_ASM(check_lcp_imm16, "ret 0x1234", 0xC2, 0x34, 0x12);
    // enter's imm16 likewise (pins the whitelist).
    CHECK_BYTES_ASM(check_lcp_imm16, "enter 0x1234, 0x0", 0xC8, 0x34, 0x12, 0x00);
    // A mandatory-66 SSE opcode: XED reports no operand-size prefix, and no
    // SSE immediate is 16 bits anyway.
    CHECK_BYTES_ASM(check_lcp_imm16, "pshufd xmm1, xmm0, 0x1b", 0x66, 0x0F, 0x70, 0xC8, 0x1B);

    // Dispatcher wiring; 0x1234 has no imm8 form, so nothing co-fires.
    static const uint8_t lcp[] = {
        0x66, 0x81, 0xC1, 0x34, 0x12,  // add cx, 0x1234
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_CLASSES(lcp, "length-changing prefix stall", 1);
}

static void check_unneeded_rex_test(void)
{
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x31, 0xC0);  // xor rax, rax (could be 31 C0)
    CHECK_BYTES( check_unneeded_rex, 0x31, 0xC0);  // xor eax, eax
    CHECK_BYTES( check_unneeded_rex, 0x4d, 0x31, 0xC0);  // xor r8, r8 (REX.B truly needed)
    CHECK_BYTES( check_unneeded_rex, 0x48, 0x31, 0xD0);  // xor rax, rdx (full 64-bit XOR, REX.W needed)
    CHECK_BYTES( check_unneeded_rex, 0x04, 0x01);  // add al, 1
    CHECK_BYTES(!check_unneeded_rex, 0x40, 0x04, 0x01);  // add al, 1
    CHECK_BYTES( check_unneeded_rex, 0x41, 0x80, 0xC0, 0x01);  // add r8b, 1
    CHECK_BYTES( check_unneeded_rex, 0xc9);  // leave
    CHECK_BYTES(!check_unneeded_rex, 0x40, 0xc9);  // leave
    CHECK_BYTES( check_unneeded_rex, 0xc3);  // ret
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0xc3);  // ret
    CHECK_BYTES( check_unneeded_rex, 0xe8, 0x00, 0x00, 0x00, 0x00);  // call rel32
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0xe8, 0x00, 0x00, 0x00, 0x00);  // call rel32
    CHECK_BYTES( check_unneeded_rex, 0x9c);  // pushfq
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x9c);  // pushfq
    CHECK_BYTES( check_unneeded_rex, 0x9d);  // popfq
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x9d);  // popfq
    CHECK_BYTES( check_unneeded_rex, 0xe2, 0x00);  // loop
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0xe2, 0x00);  // loop
    CHECK_BYTES( check_unneeded_rex, 0xeb, 0x00);  // jmp short
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0xeb, 0x00);  // jmp short
    CHECK_BYTES( check_unneeded_rex, 0x74, 0x00);  // jz short
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x74, 0x00);  // jz short
    CHECK_BYTES( check_unneeded_rex, 0x41, 0xff, 0xd4);  // call r12 (REX.B needed)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0xff, 0xe4);  // jmp r12 (REX.B needed)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0xff, 0x55, 0x40);  // call [r13+0x40] (REX.B needed)
    CHECK_BYTES( check_unneeded_rex, 0x50);                    // push rax
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x50);              // rex.w push rax (REX.W has no effect)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0x50);              // push r8 (REX.B needed)
    CHECK_BYTES(!check_unneeded_rex, 0x40, 0x6a, 0x01);        // rex push 1 (bare REX, unneeded)
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0xff, 0x30);        // rex.w push [rax] (REX.W has no effect)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0xff, 0x30);        // push [r8] (REX.B needed for r8)
    CHECK_BYTES( check_unneeded_rex, 0x58);                    // pop rax
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x58);              // rex.w pop rax (REX.W has no effect)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0x58);              // pop r8 (REX.B needed)
    CHECK_BYTES(!check_unneeded_rex, 0x40, 0x8b, 0x00);  // mov eax, [rax] with bare REX (unneeded)
    CHECK_BYTES( check_unneeded_rex, 0x48, 0x8b, 0x01);  // mov rax, [rcx] (REX.W needed for 64-bit op)
    CHECK_BYTES( check_unneeded_rex, 0x41, 0x8b, 0x00);  // mov eax, [r8] (REX.B needed for r8 base)
    CHECK_BYTES( check_unneeded_rex, 0x48, 0x0f, 0x1f, 0x00);  // rex.w nop [rax] (REX.W kept, not flagged)
    // MOVZX r64, r/m8|r/m16: REX.W is redundant because the r32 form
    // zero-extends identically through bit 63. Flagged only when dropping
    // REX.W removes the whole REX byte.
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x0f, 0xb6, 0xc3);  // movzx rax, bl
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x0f, 0xb6, 0xc0);  // movzx rax, al
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x0f, 0xb7, 0xc3);  // movzx rax, bx (r/m16 form)
    CHECK_BYTES(!check_unneeded_rex, 0x48, 0x0f, 0xb6, 0x00);  // movzx rax, byte [rax]
    CHECK_BYTES( check_unneeded_rex, 0x0f, 0xb6, 0xc3);        // movzx eax, bl (no REX)
    CHECK_BYTES( check_unneeded_rex, 0x4c, 0x0f, 0xb6, 0xc3);  // movzx r8, bl (REX.R needed for dest)
    CHECK_BYTES( check_unneeded_rex, 0x48, 0x0f, 0xb6, 0xc6);  // movzx rax, sil (bare REX needed)
    CHECK_BYTES( check_unneeded_rex, 0x49, 0x0f, 0xb6, 0xc0);  // movzx rax, r8b (REX.B needed)
    CHECK_BYTES( check_unneeded_rex, 0x49, 0x0f, 0xb6, 0x00);  // movzx rax, byte [r8] (REX.B needed)
    CHECK_BYTES( check_unneeded_rex, 0x48, 0x0f, 0xbe, 0xc3);  // movsx rax, bl (REX.W real; MOVSX sign-extends to 64)

    // Dispatcher wiring: unconditional finding, end-to-end.
    static const uint8_t rex_leave[] = {
        0x40, 0xC9,  // rex leave (the prefix does nothing)
        0xC3,        // ret
    };
    ASSERT_FINDINGS(rex_leave, "unneeded REX prefix", 1);
}

static void check_mov_zero_test(void)
{
    CHECK_BYTES(!check_mov_zero, 0xB8, 0x00, 0x00, 0x00, 0x00);  // mov eax, 0
    CHECK_BYTES(!check_mov_zero, 0xBB, 0x00, 0x00, 0x00, 0x00);  // mov ebx, 0
    CHECK_BYTES( check_mov_zero, 0x31, 0xC0);  // xor eax, eax
    CHECK_BYTES( check_mov_zero, 0xC7, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00);  // mov dword ptr [rbp], 0
}

static void check_cmp_zero_test(void)
{
    CHECK_BYTES(!check_cmp_zero, 0x83, 0xff, 0x00);  // cmp edi, 0
    CHECK_BYTES( check_cmp_zero, 0x83, 0xff, 0x01);  // cmp edi, 1
    CHECK_BYTES( check_cmp_zero, 0x83, 0x3f, 0x00);  // cmp dword ptr [rdi], 0 (memory exempt)
    CHECK_BYTES( check_cmp_zero, 0x83, 0xc7, 0x00);  // add edi, 0 (not cmp)
    // cmp al, 0 ties test al, al (both 2 bytes), so it is not flagged in
    // either encoding; every other byte register and width still is.
    CHECK_BYTES( check_cmp_zero, 0x3c, 0x00);        // cmp al, 0 (2-byte 3C form, ties test al, al)
    CHECK_BYTES( check_cmp_zero, 0x80, 0xf8, 0x00);  // cmp al, 0 (modrm form; test does not beat the 3C form)
    CHECK_BYTES( check_cmp_zero, 0x3c, 0x05);        // cmp al, 5 (nonzero, unchanged)
    CHECK_BYTES(!check_cmp_zero, 0x80, 0xfb, 0x00);  // cmp bl, 0 (no AL short form; test bl, bl is smaller)

    // Dispatcher wiring: test edi, edi is flag-exact for cmp edi, 0 (AF is
    // unobservable in 64-bit mode), so the finding is unconditional. The JE
    // keeps the flags live; ending in a RET instead would make the compare
    // dead outright, and "dead compare" supersedes this narrowing (see
    // check_dead_compare_test).
    static const uint8_t cmp0_je[] = {
        0x83, 0xFF, 0x00,  // cmp edi, 0
        0x74, 0x01,        // je +1
        0x90,              // nop
    };
    ASSERT_FINDINGS(cmp0_je, "suboptimal CMP zero", 1);
}

static void check_dead_compare_test(void)
{
    // The predicate alone: any register-only CMP or TEST is a candidate, and
    // the flag gate in the dispatcher decides. Memory operands are out.
    CHECK_BYTES(!check_dead_compare, 0x39, 0xc8);        // cmp eax, ecx
    CHECK_BYTES(!check_dead_compare, 0x85, 0xc8);        // test eax, ecx
    CHECK_BYTES(!check_dead_compare, 0x83, 0xf8, 0x02);  // cmp eax, 2
    CHECK_BYTES( check_dead_compare, 0x83, 0x3f, 0x02);  // cmp dword ptr [rdi], 2 (memory)
    CHECK_BYTES( check_dead_compare, 0x84, 0x00);        // test byte ptr [rax], al (memory)
    CHECK_BYTES( check_dead_compare, 0x01, 0xc8);        // add eax, ecx (not a compare)

    // A RET ends the walk as flag death, so the compare is dead.
    static const uint8_t cmp_ret[] = {
        0x39, 0xc8,  // cmp eax, ecx
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_ret, "dead compare", 1);

    static const uint8_t test_ret[] = {
        0x85, 0xc8,  // test eax, ecx
        0xC3,        // ret
    };
    ASSERT_FINDINGS(test_ret, "dead compare", 1);

    // An intervening ALU write overwrites every arithmetic flag first, which
    // is the shape the corpus is made of.
    static const uint8_t cmp_add_ret[] = {
        0x39, 0xc8,        // cmp eax, ecx
        0x83, 0xc1, 0x02,  // add ecx, 2
        0xC3,              // ret
    };
    ASSERT_FINDINGS(cmp_add_ret, "dead compare", 1);

    // A conditional branch reads the flags: suppressed. (The trailing NOP
    // keeps the branch off a zero displacement, which is its own finding.)
    static const uint8_t cmp_je[] = {
        0x39, 0xc8,  // cmp eax, ecx
        0x74, 0x01,  // je +1
        0x90,        // nop
    };
    ASSERT_FINDINGS(cmp_je, "dead compare", 0);

    // A flag-transparent gap does not save it: MOV writes no flags, so the
    // JE below still reads what the compare set.
    static const uint8_t cmp_mov_je[] = {
        0x39, 0xc8,  // cmp eax, ecx
        0x89, 0xd8,  // mov eax, ebx
        0x74, 0x01,  // je +1
        0x90,        // nop
    };
    ASSERT_FINDINGS(cmp_mov_je, "dead compare", 0);

    // AF is outside the flag model, and PUSHF/LAHF are the only way 64-bit
    // code observes it. Both read the five modelled flags too, so the walk
    // reports LIVE and AF never gets a chance to matter.
    static const uint8_t cmp_pushf[] = {
        0x39, 0xc8,  // cmp eax, ecx
        0x9C,        // pushfq
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_pushf, "dead compare", 0);

    static const uint8_t cmp_lahf[] = {
        0x39, 0xc8,  // cmp eax, ecx
        0x9F,        // lahf
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_lahf, "dead compare", 0);

    // A compare that reads memory is never reported, however dead its flags:
    // deleting it would remove the load. This is Go's nil check.
    static const uint8_t test_mem_ret[] = {
        0x84, 0x00,  // test byte ptr [rax], al
        0xC3,        // ret
    };
    ASSERT_FINDINGS(test_mem_ret, "dead compare", 0);

    // Deletion supersedes the encoding rows on the same instruction: cmp edi,
    // 0 is both a "suboptimal CMP zero" (use test) and dead here, and only
    // the stronger claim is reported.
    static const uint8_t cmp_zero_ret[] = {
        0x83, 0xFF, 0x00,  // cmp edi, 0
        0xC3,              // ret
    };
    ASSERT_FINDINGS(cmp_zero_ret, "dead compare", 1);
}

static void check_implicit_register_test(void)
{
    CHECK_BYTES( check_implicit_register, 0x05, 0x01, 0x00, 0x00, 0x00);  // add eax, 1
    CHECK_BYTES(!check_implicit_register, 0x81, 0xC0, 0x01, 0x00, 0x00, 0x00);  // add eax, 1
    CHECK_BYTES( check_implicit_register, 0x81, 0xC3, 0x01, 0x00, 0x00, 0x00);  // add ebx, 1
    CHECK_BYTES( check_implicit_register, 0x31, 0xC0);  // xor eax, eax
    CHECK_BYTES( check_implicit_register, 0x48, 0x31, 0xC0);  // xor rax, rax
    CHECK_BYTES( check_implicit_register, 0x04, 0x01);  // add al, 1 (implicit)
    CHECK_BYTES(!check_implicit_register, 0x80, 0xC0, 0x01);  // add al, 1 (explicit)
    CHECK_BYTES( check_implicit_register, 0x66, 0x05, 0x01, 0x00);  // add ax, 1 (implicit)
    CHECK_BYTES(!check_implicit_register, 0x66, 0x81, 0xC0, 0x01, 0x00);  // add ax, 1 (explicit)
    CHECK_BYTES( check_implicit_register, 0x48, 0x05, 0x01, 0x00, 0x00, 0x00);  // add rax, 1 (implicit)
    CHECK_BYTES(!check_implicit_register, 0x48, 0x81, 0xC0, 0x01, 0x00, 0x00, 0x00);  // add rax, 1 (explicit)
    CHECK_BYTES( check_implicit_register, 0xa9, 0x01, 0x00, 0x00, 0x00);  // test eax, 1 (implicit)
    CHECK_BYTES(!check_implicit_register, 0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00);  // test eax, 1 (explicit)
    CHECK_BYTES( check_implicit_register, 0x66, 0x81, 0xc3, 0x01, 0x00);  // add bx, 1 (16-bit, dest != AX)

    // Dispatcher wiring: unconditional finding, end-to-end. imm 0x100 does
    // not fit imm8, keeping check_oversized_immediate quiet.
    static const uint8_t add_modrm_acc[] = {
        0x81, 0xC0, 0x00, 0x01, 0x00, 0x00,  // add eax, 0x100 (modrm form)
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(add_modrm_acc, "unneeded explicit register", 1);
}

static void check_implicit_immediate_test(void)
{
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xd0);  // rcl eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xd0, 0x01);  // rcl eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xc0);  // rol eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xc0, 0x01);  // rol eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xc8);  // ror eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xc8, 0x01);  // ror eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xd8);  // rcr eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xd8, 0x01);  // rcr eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xe8);  // shr eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xe8, 0x01);  // shr eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xd1, 0xf8);  // sar eax, 1
    CHECK_BYTES(!check_implicit_immediate, 0xc1, 0xf8, 0x01);  // sar eax, 1
    CHECK_BYTES( check_implicit_immediate, 0xc1, 0xe0, 0x01);  // shl eax, 1 (excluded from check)
    CHECK_BYTES( check_implicit_immediate, 0xc1, 0xd0, 0x02);  // rcl eax, 2 (imm != 1)

    // Dispatcher wiring: unconditional finding, end-to-end. RCL (not SHL)
    // so check_shl_one does not co-fire on the count of 1.
    static const uint8_t rcl_imm1[] = {
        0xC1, 0xD0, 0x01,  // rcl eax, 1 (C1 /2 ib; D1 /2 is a byte shorter)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(rcl_imm1, "unneeded explicit immediate", 1);
}

static void check_and_strength_reduce_test(void)
{
    // A low-byte/word mask keeps those bits and zero-extends into rax, so it
    // reduces to movzbl / movzwl -- a finding here. The all-ones mask (any
    // width) is a value no-op and is check_and_minus_one's finding instead.
    CHECK_BYTES( check_and_strength_reduce, 0x83, 0xe0, 0xff);                    // and eax, -1 (all-ones -> and_minus_one)
    CHECK_BYTES( check_and_strength_reduce, 0x83, 0xe0, 0xfe);                    // and eax, 0xfffffffe (not a mask)
    CHECK_BYTES(!check_and_strength_reduce, 0x25, 0xff, 0xff, 0x00, 0x00);        // and eax, 0xffff (-> movzwl)
    CHECK_BYTES( check_and_strength_reduce, 0x25, 0xff, 0xff, 0xff, 0xff);        // and eax, -1 (all-ones -> and_minus_one)
    CHECK_BYTES(!check_and_strength_reduce, 0x48, 0x25, 0xff, 0x00, 0x00, 0x00);  // and rax, 0xff (-> movzbl, zero-extends)
    // REX.W all-ones: no zero-extending win (mov rax, rax is not shorter); the
    // flag-exact test rax, rax is check_and_minus_one's finding.
    CHECK_BYTES( check_and_strength_reduce, 0x48, 0x25, 0xff, 0xff, 0xff, 0xff);  // and rax, -1
    CHECK_BYTES( check_and_strength_reduce, 0x48, 0x83, 0xe0, 0xff);              // and rax, sx(0xff) = -1
    // 8-/16-bit AND preserves the upper register bytes; movzx/mov would zero
    // them, so the substitution is not equivalent -- do not flag.
    CHECK_BYTES( check_and_strength_reduce, 0x66, 0x25, 0xff, 0x00);              // and ax, 0xff (preserves bits 16+)
    CHECK_BYTES( check_and_strength_reduce, 0x66, 0x25, 0xff, 0xff);              // and ax, 0xffff (no-op on ax)
    CHECK_BYTES( check_and_strength_reduce, 0x24, 0xff);                          // and al, 0xff (no-op)
    // Memory destination: movzx/mov cannot target memory -- do not flag.
    CHECK_BYTES( check_and_strength_reduce, 0x81, 0x20, 0xff, 0x00, 0x00, 0x00);  // and dword [rax], 0xff
    CHECK_BYTES( check_and_strength_reduce, 0x81, 0x20, 0xff, 0xff, 0xff, 0xff);  // and dword [rax], 0xffffffff
    CHECK_BYTES( check_and_strength_reduce, 0x21, 0xd8);                          // and eax, ebx (no immediate)
    CHECK_BYTES( check_and_strength_reduce, 0x83, 0xc0, 0x01);                    // add eax, 1 (not AND)
}

static void check_and_minus_one_test(void)
{
    // All-ones mask keeps every bit -> test reg, reg (flag-exact, fewer bytes),
    // at any operand width including the 64-bit and 16-bit forms that
    // check_and_strength_reduce leaves alone.
    CHECK_BYTES(!check_and_minus_one, 0x83, 0xe0, 0xff);                    // and eax, -1 (sx imm8)
    CHECK_BYTES(!check_and_minus_one, 0x25, 0xff, 0xff, 0xff, 0xff);        // and eax, -1 (imm32)
    CHECK_BYTES(!check_and_minus_one, 0x48, 0x83, 0xe0, 0xff);              // and rax, -1
    CHECK_BYTES(!check_and_minus_one, 0x48, 0x25, 0xff, 0xff, 0xff, 0xff);  // and rax, -1 (imm32 sx)
    CHECK_BYTES(!check_and_minus_one, 0x66, 0x83, 0xe0, 0xff);              // and ax, -1
    CHECK_BYTES(!check_and_minus_one, 0x80, 0xe3, 0xff);                    // and bl, -1 (8-bit non-AL)
    // AL: the 24 ib accumulator form already ties test al, al; the modrm form
    // is check_implicit_register's finding.
    CHECK_BYTES( check_and_minus_one, 0x24, 0xff);                          // and al, -1 (accumulator)
    CHECK_BYTES( check_and_minus_one, 0x80, 0xe0, 0xff);                    // and al, -1 (modrm)
    // Nonzero non-all-ones masks are check_and_strength_reduce's concern.
    CHECK_BYTES( check_and_minus_one, 0x83, 0xe0, 0xfe);                    // and eax, 0xfffffffe
    CHECK_BYTES( check_and_minus_one, 0x25, 0xff, 0x00, 0x00, 0x00);        // and eax, 0xff (low-byte mask)
    CHECK_BYTES( check_and_minus_one, 0x83, 0xe0, 0x00);                    // and eax, 0 (zero -> check_and_zero)
    // Memory / not AND.
    CHECK_BYTES( check_and_minus_one, 0x83, 0x20, 0xff);                    // and dword ptr [rax], -1 (memory)
    CHECK_BYTES( check_and_minus_one, 0x83, 0xf0, 0xff);                    // xor eax, -1 (not AND)
    CHECK_BYTES( check_and_minus_one, 0x90);                                // nop
}

static void check_xor_to_not_test(void)
{
    // All-ones at the effective operand width, every encoding -> not r/m.
    CHECK_BYTES(!check_xor_to_not, 0x83, 0xf0, 0xff);                          // xor eax, -1 (sx imm8)
    CHECK_BYTES(!check_xor_to_not, 0x81, 0xf0, 0xff, 0xff, 0xff, 0xff);        // xor eax, -1 (imm32)
    CHECK_BYTES(!check_xor_to_not, 0x35, 0xff, 0xff, 0xff, 0xff);              // xor eax, -1 (accumulator)
    CHECK_BYTES(!check_xor_to_not, 0x48, 0x83, 0xf0, 0xff);                    // xor rax, -1
    CHECK_BYTES(!check_xor_to_not, 0x48, 0x81, 0xf0, 0xff, 0xff, 0xff, 0xff);  // xor rax, -1 (sx imm32)
    CHECK_BYTES(!check_xor_to_not, 0x66, 0x83, 0xf0, 0xff);                    // xor ax, -1
    CHECK_BYTES(!check_xor_to_not, 0x80, 0xf3, 0xff);                          // xor bl, -1 (-> not bl, 3 -> 2)
    CHECK_BYTES(!check_xor_to_not, 0x83, 0x30, 0xff);                          // xor dword ptr [rax], -1 (memory)
    // AL accumulator form already ties not al; the modrm form is
    // check_implicit_register's finding.
    CHECK_BYTES( check_xor_to_not, 0x34, 0xff);                                // xor al, -1 (accumulator)
    CHECK_BYTES( check_xor_to_not, 0x80, 0xf0, 0xff);                          // xor al, -1 (modrm)
    // Not all-ones at the operand width.
    CHECK_BYTES( check_xor_to_not, 0x83, 0xf0, 0x7f);                          // xor eax, 0x7f
    CHECK_BYTES( check_xor_to_not, 0x35, 0xfe, 0xff, 0xff, 0xff);              // xor eax, 0xfffffffe
    // LOCK form decodes to the distinct XOR_LOCK iclass.
    CHECK_BYTES( check_xor_to_not, 0xf0, 0x83, 0x30, 0xff);                    // lock xor dword ptr [rax], -1
    // No immediate / not XOR.
    CHECK_BYTES( check_xor_to_not, 0x31, 0xc0);                                // xor eax, eax
    CHECK_BYTES( check_xor_to_not, 0xf7, 0xd0);                                // not eax (already short)
    CHECK_BYTES( check_xor_to_not, 0x83, 0xc8, 0xff);                          // or eax, -1 (not XOR)
    CHECK_BYTES( check_xor_to_not, 0x90);                                      // nop

    // Dispatcher gating: NOT writes no flags where XOR writes them all, so
    // the finding needs the arithmetic flags dead -- ret satisfies that.
    static const uint8_t xornot_ret[] = {
        0x83, 0xF0, 0xFF,  // xor eax, -1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(xornot_ret, "suboptimal XOR immediate", 1);

    // A downstream ZF reader keeps the XOR's flags live: suppress.
    static const uint8_t xornot_jz[] = {
        0x83, 0xF0, 0xFF,  // xor eax, -1
        0x74, 0x01,        // jz +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(xornot_jz, "suboptimal XOR immediate", 0);
}


static void check_superfluous_lock_prefix_test(void)
{
    CHECK_BYTES(!check_superfluous_lock_prefix, 0xf0, 0x87, 0x07);  // lock xchg [rdi], eax
    CHECK_BYTES( check_superfluous_lock_prefix, 0x87, 0x07);  // xchg [rdi], eax

    // Dispatcher wiring: unconditional finding, end-to-end (the memory form
    // has no 90+r alternative, so check_xchg_accumulator stays quiet).
    static const uint8_t lock_xchg[] = {
        0xF0, 0x87, 0x07,  // lock xchg [rdi], eax (XCHG locks implicitly)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(lock_xchg, "unneeded LOCK prefix", 1);
}

// rep ret (F3 C3), the obsolete AMD K8/K10 branch-predictor workaround: the
// prefix is architecturally ignored, so dropping it is unconditional. Only
// F3 matches; F2 C3 was MPX's bnd ret, with real semantics on MPX silicon.
static void check_rep_ret_test(void)
{
    CHECK_BYTES_ASM(!check_rep_ret, "ret", 0xF3, 0xC3);          // rep ret
    CHECK_BYTES_ASM(!check_rep_ret, "ret 0x4", 0xF3, 0xC2, 0x04, 0x00);
    CHECK_BYTES_ASM( check_rep_ret, "ret", 0xC3);
    CHECK_BYTES_ASM( check_rep_ret, "ret 0x4", 0xC2, 0x04, 0x00);
    CHECK_BYTES_ASM( check_rep_ret, "bnd ret", 0xF2, 0xC3);

    // Dispatcher wiring: unconditional finding, end-to-end.
    static const uint8_t rep_ret[] = {
        0xF3, 0xC3,  // rep ret
    };
    ASSERT_FINDINGS(rep_ret, "unneeded REP prefix on RET", 1);
}

// notrack call (3E FF /2): a call site exempted from CET indirect-branch
// tracking. Only CALLs match: notrack jmp is the compilers' read-only
// switch-table idiom, and on direct calls, far calls, and non-branches the
// 3E byte is an ignored segment override with no CET meaning (XED reports
// cet_no_track only for near indirect call/jmp -- the CS-prefixed lookalike
// 2E pins that it is specifically 3E).
static void check_notrack_call_test(void)
{
    CHECK_BYTES_ASM(!check_notrack_call, "notrack call rax",
                    0x3E, 0xFF, 0xD0);
    CHECK_BYTES_ASM(!check_notrack_call, "notrack call qword ptr [rax]",
                    0x3E, 0xFF, 0x10);
    CHECK_BYTES_ASM( check_notrack_call, "call rax", 0xFF, 0xD0);
    CHECK_BYTES_ASM( check_notrack_call, "call rax", 0x2E, 0xFF, 0xD0);
    CHECK_BYTES_ASM( check_notrack_call, "notrack jmp rax",
                    0x3E, 0xFF, 0xE0);
    CHECK_BYTES_ASM( check_notrack_call, "call 0x6",
                    0x3E, 0xE8, 0x00, 0x00, 0x00, 0x00);
    CHECK_BYTES( check_notrack_call, 0x3E, 0xC3);  // ds-prefixed ret

    // Dispatcher wiring: unconditional finding, end-to-end.
    static const uint8_t notrack_call[] = {
        0x3E, 0xFF, 0xD0,  // notrack call rax
    };
    ASSERT_FINDINGS_CLASSES(notrack_call, "IBT-bypassing NOTRACK call", 1);
}

// A flag read after the last instruction to write it left it undefined: the
// correctness class's one finding, reported at the reader. Each fixture ends
// in two RETs so its branches have a target that is not the next instruction.
static void undefined_flag_read_test(void)
{
    const char *name = "undefined flag read";

    // IMUL defines CF and OF and nothing else.
    static const uint8_t imul_jz[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_jz, name, 1);
    // Opt-in: the default scan says nothing.
    ASSERT_FINDINGS(imul_jz, name, 0);
    static const uint8_t imul_jo[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x70, 0x01,        // jo +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_jo, name, 0);

    // The motivating shape: an overflow check that is fine, then a zero
    // check on the same flags. The walk looks through the JO and the MOV.
    static const uint8_t imul_jo_jz[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x70, 0x05,        // jo +5
        0x89, 0xC2,        // mov edx, eax
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_jo_jz, name, 1);

    // A TEST between them defines every flag again.
    static const uint8_t imul_test_jz[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x85, 0xD2,        // test edx, edx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_test_jz, name, 0);

    // SETcc and CMOVcc read as a branch does.
    static const uint8_t imul_setz[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x0F, 0x94, 0xC2,  // setz dl
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_setz, name, 1);
    static const uint8_t imul_cmovs[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x0F, 0x48, 0xD6,  // cmovs edx, esi
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_cmovs, name, 1);

    // DIV leaves every flag undefined; SBB reads CF.
    static const uint8_t div_sbb[] = {
        0xF7, 0xF1,        // div ecx
        0x19, 0xD2,        // sbb edx, edx
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(div_sbb, name, 1);

    // A shift by more than one leaves OF undefined and defines the rest, so
    // JL (SF != OF) reads it and JB (CF) does not. By one, OF is defined.
    static const uint8_t shl5_jl[] = {
        0xC1, 0xE2, 0x05,  // shl edx, 5
        0x7C, 0x01,        // jl +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(shl5_jl, name, 1);
    static const uint8_t shl5_jb[] = {
        0xC1, 0xE2, 0x05,  // shl edx, 5
        0x72, 0x01,        // jb +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(shl5_jb, name, 0);
    static const uint8_t sar1_jl[] = {
        0xD1, 0xFA,        // sar edx, 1
        0x7C, 0x01,        // jl +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(sar1_jl, name, 0);
    // By CL the count may be zero, which leaves the flags as they were: the
    // reader may be reading a defined value from before the shift.
    static const uint8_t shlcl_jo[] = {
        0xD3, 0xE2,        // shl edx, cl
        0x70, 0x01,        // jo +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(shlcl_jo, name, 0);

    // BSF defines ZF, the flag its users test, and no other.
    static const uint8_t bsf_jz[] = {
        0x0F, 0xBC, 0xC1,  // bsf eax, ecx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(bsf_jz, name, 0);
    static const uint8_t bsf_js[] = {
        0x0F, 0xBC, 0xC1,  // bsf eax, ecx
        0x78, 0x01,        // js +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(bsf_js, name, 1);

    // One reader, one finding: IMUL's undefined SF ends at the BSF, which
    // leaves it undefined on its own account.
    static const uint8_t imul_bsf_js[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x0F, 0xBC, 0xC1,  // bsf eax, ecx
        0x78, 0x01,        // js +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_bsf_js, name, 1);

    // PUSHF and LAHF save the flags; they do not act on them.
    static const uint8_t imul_pushf[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x9C,              // pushfq
        0x9F,              // lahf
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_pushf, name, 0);

    // A REP-prefixed compare reads the ZF its own last iteration wrote.
    static const uint8_t imul_repe[] = {
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0xF3, 0xA6,        // repe cmpsb
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_repe, name, 0);

    // A call hands over flags no ABI defines, and ends the walk.
    static const uint8_t imul_call_jz[] = {
        0x0F, 0xAF, 0xC1,              // imul eax, ecx
        0xE8, 0x10, 0x00, 0x00, 0x00,  // call +0x10
        0x74, 0x01,                    // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(imul_call_jz, name, 0);

    // A reader that is itself a branch target was written for the flags its
    // other predecessor set.
    static const uint8_t label_at_reader[] = {
        0x85, 0xD2,        // test edx, edx
        0x74, 0x03,        // jz +3, onto the second jz
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(label_at_reader, name, 0);

    // Bytes no path reaches are not code: the same pair behind a RET, with
    // nothing branching to it, is a jump table or a constant as far as the
    // scan can tell.
    static const uint8_t unreached[] = {
        0xC3,              // ret
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(unreached, name, 0);
    // An ENDBR64 is an entry the bytes announce.
    static const uint8_t endbr_entry[] = {
        0xC3,                    // ret
        0xF3, 0x0F, 0x1E, 0xFA,  // endbr64
        0x0F, 0xAF, 0xC1,        // imul eax, ecx
        0x74, 0x01,              // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(endbr_entry, name, 1);
    // So is the target of a branch in reached code.
    static const uint8_t branched_to[] = {
        0x85, 0xD2,        // test edx, edx
        0x74, 0x01,        // jz +1, onto the imul
        0xC3,              // ret
        0x0F, 0xAF, 0xC1,  // imul eax, ecx
        0x74, 0x01,        // jz +1
        0xC3, 0xC3,
    };
    ASSERT_FINDINGS_CLASSES(branched_to, name, 1);
}

// A function's unwind table held against its code: a finding where a CALL is
// made with the table's CFA offset out of step with RSP.
static int unwind_findings(const uint8_t *code, size_t len,
                           const x86lint_cfa_row *rows, size_t nrows)
{
    return x86lint_unwind_check(code, len, 0x1000, 0, len, rows, nrows,
                                false, NULL, NULL, NULL);
}

#define RBP_SAVED (1 << 6)

static void unwind_check_test(void)
{
    // push rbx ; call ; pop rbx ; ret, the call's target being the RET.
    static const uint8_t push_call[] = {
        0x53,                          // 0x1000 push rbx
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1001 call 0x1007
        0x5B,                          // 0x1006 pop rbx
        0xC3,                          // 0x1007 ret
    };
    // The table follows the push: nothing to say.
    static const x86lint_cfa_row exact[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP},
        {0x1007, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(push_call, sizeof(push_call), exact, 3) == 0);
    // The table missed it: the call is made 8 bytes deeper than it says.
    static const x86lint_cfa_row missed[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(push_call, sizeof(push_call), missed, 1) == 1);
    // A table that adjusts the wrong way is as wrong.
    static const x86lint_cfa_row wrong_way[] = {
        {0x1000, 16, X86LINT_CFA_RSP},
        {0x1001, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(push_call, sizeof(push_call), wrong_way, 2) == 1);
    // A CFA that is neither RSP- nor RBP-based is not followed.
    static const x86lint_cfa_row by_other[] = {
        {0x1000, 16, X86LINT_CFA_OTHER},
    };
    assert(unwind_findings(push_call, sizeof(push_call), by_other, 1) == 0);

    // sub rsp, 0x18 and lea rsp, [rsp+0x18] count as the PUSH does.
    static const uint8_t sub_call[] = {
        0x48, 0x83, 0xEC, 0x18,        // 0x1000 sub rsp, 0x18
        0xE8, 0x05, 0x00, 0x00, 0x00,  // 0x1004 call 0x100e
        0x48, 0x8D, 0x64, 0x24, 0x18,  // 0x1009 lea rsp, [rsp+0x18]
        0xC3,                          // 0x100e ret
    };
    static const x86lint_cfa_row sub_exact[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1004, 32, X86LINT_CFA_RSP},
        {0x100e, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(sub_call, sizeof(sub_call), sub_exact, 3) == 0);
    static const x86lint_cfa_row sub_short[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1004, 24, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(sub_call, sizeof(sub_call), sub_short, 2) == 1);

    // A table that goes stale across the epilogue breaks nothing that
    // unwinds from a call site, and is the way such tables were written.
    static const uint8_t epilogue[] = {
        0x53,                          // 0x1000 push rbx
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x1001 call 0x1008
        0x5B,                          // 0x1006 pop rbx
        0xC3,                          // 0x1007 ret
        0xC3,                          // 0x1008 ret
    };
    static const x86lint_cfa_row stale[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(epilogue, sizeof(epilogue), stale, 2) == 0);

    // After a call the next row is taken at its word: the call may not
    // return, and the row behind it may describe another block.
    static const uint8_t after_call[] = {
        0xE8, 0x07, 0x00, 0x00, 0x00,  // 0x1000 call 0x100c
        0x90,                          // 0x1005 nop
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1006 call 0x100c
        0xC3,                          // 0x100b ret
        0xC3,                          // 0x100c ret
    };
    static const x86lint_cfa_row new_block[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1005, 48, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(after_call, sizeof(after_call), new_block, 2) == 0);

    // LEAVE sets RSP from RBP: no constant, so the row after it is a fresh
    // start too.
    static const uint8_t leave_call[] = {
        0x53,                          // 0x1000 push rbx
        0xC9,                          // 0x1001 leave
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1002 call 0x1008
        0xC3,                          // 0x1007 ret
        0xC3,                          // 0x1008 ret
    };
    assert(unwind_findings(leave_call, sizeof(leave_call), missed, 1) == 0);

    // GCC opens a cold fragment's FDE on the padding byte before it, under
    // the entry rule; the fragment's own row starts one byte in.
    static const uint8_t cold[] = {
        0x90,                          // 0x1000 nop
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1001 call 0x1007
        0xC3,                          // 0x1006 ret
        0xC3,                          // 0x1007 ret
    };
    static const x86lint_cfa_row cold_rows[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 48, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(cold, sizeof(cold), cold_rows, 2) == 0);

    // Bytes no path reaches supply no PUSH: the same pair behind a JMP is
    // a table as far as the walk can tell.
    static const uint8_t skipped[] = {
        0xEB, 0x06,                    // 0x1000 jmp 0x1008
        0x53,                          // 0x1002 push rbx
        0xE8, 0x00, 0x00, 0x00, 0x00,  // 0x1003 call 0x1008
        0xC3,                          // 0x1008 ret
    };
    assert(unwind_findings(skipped, sizeof(skipped), missed, 1) == 0);

    // A frame-pointer function: the CFA goes over to RBP at the distance
    // RSP had when RBP was set from it.
    static const uint8_t fp_call[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x1004 call 0x100b
        0x5D,                          // 0x1009 pop rbp
        0xC3,                          // 0x100a ret
        0xC3,                          // 0x100b ret
    };
    static const x86lint_cfa_row fp_exact[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
        {0x100a, 8, X86LINT_CFA_RSP, RBP_SAVED},
    };
    assert(unwind_findings(fp_call, sizeof(fp_call), fp_exact, 4) == 0);
    static const x86lint_cfa_row fp_deep[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 24, X86LINT_CFA_RBP, RBP_SAVED},
    };
    assert(unwind_findings(fp_call, sizeof(fp_call), fp_deep, 3) == 1);

    // CFI written for an RSP-based frame in an RBP-based one: the PUSH is
    // annotated, and moves a CFA it did not move. Reported once, not at
    // each call behind it.
    static const uint8_t fp_push[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0x53,                          // 0x1004 push rbx
        0xE8, 0x07, 0x00, 0x00, 0x00,  // 0x1005 call 0x1011
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x100a call 0x1011
        0x5B,                          // 0x100f pop rbx
        0x5D,                          // 0x1010 pop rbp
        0xC3,                          // 0x1011 ret
    };
    static const x86lint_cfa_row fp_adjusted[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
        {0x1005, 24, X86LINT_CFA_RBP, RBP_SAVED},
    };
    assert(unwind_findings(fp_push, sizeof(fp_push), fp_adjusted, 4) == 1);
    assert(unwind_findings(fp_push, sizeof(fp_push), fp_adjusted, 3) == 0);

    // The frame pointer holds on every path, so a wrong row behind a jump
    // is as wrong as one on the fall-through path.
    static const uint8_t fp_jump[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0xEB, 0x01,                    // 0x1004 jmp 0x1007
        0xC3,                          // 0x1006 ret
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1007 call 0x100d
        0x5D,                          // 0x100c pop rbp
        0xC3,                          // 0x100d ret
    };
    static const x86lint_cfa_row fp_block[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
        {0x1007, 24, X86LINT_CFA_RBP, RBP_SAVED},
    };
    assert(unwind_findings(fp_jump, sizeof(fp_jump), fp_block, 4) == 1);
    // A fragment that sets no frame pointer up was entered with one: its
    // RBP-based row is taken at its word.
    static const x86lint_cfa_row fp_fragment[] = {
        {0x1000, 24, X86LINT_CFA_RBP, RBP_SAVED},
    };
    assert(unwind_findings(cold, sizeof(cold), fp_fragment, 1) == 0);

    // RBP written some other way is not one frame pointer: the row after
    // the write is taken at its word.
    static const uint8_t fp_reused[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0x48, 0x89, 0xFD,              // 0x1004 mov rbp, rdi
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1007 call 0x100d
        0x5D,                          // 0x100c pop rbp
        0xC3,                          // 0x100d ret
    };
    assert(unwind_findings(fp_reused, sizeof(fp_reused), fp_block, 4) == 0);

    // `and rsp, -32` leaves no constant between RSP and the CFA: a row
    // still RSP-based at the call is wrong, an RBP-based one is the fix,
    // and `and rsp, -16` may have moved nothing.
    static uint8_t realign[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0x48, 0x83, 0xE4, 0xE0,        // 0x1004 and rsp, -32
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x1008 call 0x100f
        0xC9,                          // 0x100d leave
        0xC3,                          // 0x100e ret
        0xC3,                          // 0x100f ret
    };
    static const x86lint_cfa_row realign_rows[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
    };
    assert(unwind_findings(realign, sizeof(realign), realign_rows, 2) == 1);
    assert(unwind_findings(realign, sizeof(realign), realign_rows, 3) == 0);
    realign[7] = 0xF0;                 // and rsp, -16
    assert(unwind_findings(realign, sizeof(realign), realign_rows, 2) == 0);

    // LEAVE with a known frame pointer leaves a known RSP: the CFA is 8
    // above it, whatever the frame held.
    static const uint8_t fp_leave[] = {
        0x55,                          // 0x1000 push rbp
        0x48, 0x89, 0xE5,              // 0x1001 mov rbp, rsp
        0x48, 0x83, 0xEC, 0x20,        // 0x1004 sub rsp, 0x20
        0xC9,                          // 0x1008 leave
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1009 call 0x100f
        0xC3,                          // 0x100e ret
        0xC3,                          // 0x100f ret
    };
    static const x86lint_cfa_row left[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
        {0x1009, 8, X86LINT_CFA_RSP, RBP_SAVED},
    };
    static const x86lint_cfa_row left_deep[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, RBP_SAVED},
        {0x1004, 16, X86LINT_CFA_RBP, RBP_SAVED},
        {0x1009, 16, X86LINT_CFA_RSP, RBP_SAVED},
    };
    assert(unwind_findings(fp_leave, sizeof(fp_leave), left, 4) == 0);
    assert(unwind_findings(fp_leave, sizeof(fp_leave), left_deep, 4) == 1);

    // A callee-saved register overwritten before a call, under a row with
    // no rule for it: the unwinder hands the caller RDI's value for RBX.
    static const uint8_t clobber[] = {
        0x53,                          // 0x1000 push rbx
        0x48, 0x89, 0xFB,              // 0x1001 mov rbx, rdi
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x1004 call 0x100b
        0x5B,                          // 0x1009 pop rbx
        0xC3,                          // 0x100a ret
        0xC3,                          // 0x100b ret
    };
    static const x86lint_cfa_row unsaved[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP},
        {0x100a, 8, X86LINT_CFA_RSP},
    };
    static const x86lint_cfa_row saved[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP, 1 << 3},
        {0x100a, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(clobber, sizeof(clobber), unsaved, 3) == 1);
    assert(unwind_findings(clobber, sizeof(clobber), saved, 3) == 0);
    // A table whose CFA is wrong at the same call is one finding, not two.
    assert(unwind_findings(clobber, sizeof(clobber), missed, 1) == 1);

    // Pushed and not overwritten, or overwritten and popped back before
    // the call: the caller's value is where the table says.
    static const uint8_t restored[] = {
        0x53,                          // 0x1000 push rbx
        0x48, 0x89, 0xFB,              // 0x1001 mov rbx, rdi
        0x5B,                          // 0x1004 pop rbx
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1005 call 0x100b
        0xC3,                          // 0x100a ret
        0xC3,                          // 0x100b ret
    };
    static const x86lint_cfa_row restored_rows[] = {
        {0x1000, 8, X86LINT_CFA_RSP},
        {0x1001, 16, X86LINT_CFA_RSP},
        {0x1005, 8, X86LINT_CFA_RSP},
    };
    assert(unwind_findings(restored, sizeof(restored), restored_rows, 3) == 0);
    assert(unwind_findings(push_call, sizeof(push_call), exact, 3) == 0);

    // `xchg rbx, rbx` writes nothing: it is Valgrind's client-request
    // marker.
    static const uint8_t marker[] = {
        0x48, 0x87, 0xDB,              // 0x1000 xchg rbx, rbx
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1003 call 0x1009
        0xC3,                          // 0x1008 ret
        0xC3,                          // 0x1009 ret
    };
    assert(unwind_findings(marker, sizeof(marker), missed, 1) == 0);

    // A function that reads R12 before writing it takes an argument there:
    // another calling convention, and nothing in it is reported.
    static const uint8_t other_abi[] = {
        0x49, 0x8B, 0x04, 0x24,        // 0x1000 mov rax, [r12]
        0x48, 0x89, 0xFB,              // 0x1004 mov rbx, rdi
        0xE8, 0x01, 0x00, 0x00, 0x00,  // 0x1007 call 0x100d
        0xC3,                          // 0x100c ret
        0xC3,                          // 0x100d ret
    };
    assert(unwind_findings(other_abi, sizeof(other_abi), missed, 1) == 0);
    // The read may come after the write and the call: the finding waits.
    static const uint8_t other_abi_late[] = {
        0x48, 0x89, 0xFB,              // 0x1000 mov rbx, rdi
        0xE8, 0x05, 0x00, 0x00, 0x00,  // 0x1003 call 0x100d
        0x49, 0x8B, 0x04, 0x24,        // 0x1008 mov rax, [r12]
        0xC3,                          // 0x100c ret
        0xC3,                          // 0x100d ret
    };
    assert(unwind_findings(other_abi_late, sizeof(other_abi_late),
                           missed, 1) == 0);

    // What is overwritten behind a call counts from there: the call may
    // not have returned.
    static const uint8_t second_call[] = {
        0xE8, 0x0A, 0x00, 0x00, 0x00,  // 0x1000 call 0x100f
        0x48, 0x89, 0xFB,              // 0x1005 mov rbx, rdi
        0xE8, 0x02, 0x00, 0x00, 0x00,  // 0x1008 call 0x100f
        0xC3,                          // 0x100d ret
        0x90,                          // 0x100e nop
        0xC3,                          // 0x100f ret
    };
    assert(unwind_findings(second_call, sizeof(second_call), missed, 1) == 1);

    // No table, no finding; a range outside the buffer is refused.
    assert(unwind_findings(push_call, sizeof(push_call), NULL, 0) == 0);
    assert(x86lint_unwind_check(push_call, sizeof(push_call), 0x1000, 4, 100,
                                missed, 1, false, NULL, NULL, NULL) == 0);
}

// sub rsp, imm above a page: a frame allocated without the page-at-a-time
// probes of -fstack-clash-protection. Exactly a page is the probe loop's own
// step; a negative immediate frees the stack; other registers, ESP, and the
// imm8 form (at most 127) are not allocations of more than a page.
static void check_unprobed_stack_allocation_test(void)
{
    CHECK_BYTES_ASM(!check_unprobed_stack_allocation, "sub rsp, 0x1018",
                    0x48, 0x81, 0xEC, 0x18, 0x10, 0x00, 0x00);
    CHECK_BYTES_ASM(!check_unprobed_stack_allocation, "sub rsp, 0x1001",
                    0x48, 0x81, 0xEC, 0x01, 0x10, 0x00, 0x00);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "sub rsp, 0x1000",
                    0x48, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "sub rsp, 0xffffffffffffe000",
                    0x48, 0x81, 0xEC, 0x00, 0xE0, 0xFF, 0xFF);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "sub rsp, 0x7f",
                    0x48, 0x83, 0xEC, 0x7F);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "sub rbp, 0x2000",
                    0x48, 0x81, 0xED, 0x00, 0x20, 0x00, 0x00);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "sub esp, 0x2000",
                    0x81, 0xEC, 0x00, 0x20, 0x00, 0x00);
    CHECK_BYTES_ASM( check_unprobed_stack_allocation, "add rsp, 0xffffffffffffe000",
                    0x48, 0x81, 0xC4, 0x00, 0xE0, 0xFF, 0xFF);

    // Dispatcher wiring: a security finding, absent from the default scan.
    // The frame is GCC 16's PR129156 reduction: 4096 bytes of locals and
    // three register saves in one SUB.
    static const uint8_t gcc_frame[] = {
        0x48, 0x81, 0xEC, 0x18, 0x10, 0x00, 0x00,  // sub rsp, 0x1018
    };
    ASSERT_FINDINGS(gcc_frame, "unprobed stack allocation", 0);
    ASSERT_FINDINGS_CLASSES(gcc_frame, "unprobed stack allocation", 1);

    // Go's prologue checks the new stack pointer against g.stackguard0
    // before allocating, so its large frames are not reported.
    static const uint8_t go_frame[] = {
        0x49, 0x89, 0xE4,                          // mov r12, rsp
        0x49, 0x81, 0xEC, 0xA8, 0x1F, 0x00, 0x00,  // sub r12, 0x1fa8
        0x0F, 0x82, 0x00, 0x01, 0x00, 0x00,        // jb more
        0x4D, 0x3B, 0x66, 0x10,                    // cmp r12, [r14+0x10]
        0x0F, 0x86, 0x00, 0x01, 0x00, 0x00,        // jbe more
        0x55,                                      // push rbp
        0x48, 0x89, 0xE5,                          // mov rbp, rsp
        0x48, 0x81, 0xEC, 0x20, 0x20, 0x00, 0x00,  // sub rsp, 0x2020
    };
    ASSERT_FINDINGS_CLASSES(go_frame, "unprobed stack allocation", 0);

    // One instruction more between the compare and the SUB is outside the
    // prologue's shape, and the frame is reported again.
    static const uint8_t go_frame_far[] = {
        0x4D, 0x3B, 0x66, 0x10,                    // cmp r12, [r14+0x10]
        0x0F, 0x86, 0x00, 0x01, 0x00, 0x00,        // jbe more
        0x55,                                      // push rbp
        0x48, 0x89, 0xE5,                          // mov rbp, rsp
        0x53,                                      // push rbx
        0x48, 0x81, 0xEC, 0x20, 0x20, 0x00, 0x00,  // sub rsp, 0x2020
    };
    ASSERT_FINDINGS_CLASSES(go_frame_far, "unprobed stack allocation", 1);
}

static void check_xchg_accumulator_test(void)
{
    // modrm xchg with an accumulator operand -- shrinks to the 1-byte 90+r.
    CHECK_BYTES(!check_xchg_accumulator, 0x87, 0xc8);              // xchg eax, ecx
    CHECK_BYTES(!check_xchg_accumulator, 0x87, 0xc1);              // xchg ecx, eax (acc is REG0)
    CHECK_BYTES(!check_xchg_accumulator, 0x48, 0x87, 0xc8);        // xchg rax, rcx
    CHECK_BYTES(!check_xchg_accumulator, 0x66, 0x87, 0xc8);        // xchg ax, cx
    CHECK_BYTES(!check_xchg_accumulator, 0x44, 0x87, 0xc0);        // xchg eax, r8d
    // Already the 90+r short form -- nothing to flag.
    CHECK_BYTES( check_xchg_accumulator, 0x91);                   // xchg ecx, eax (90+r)
    CHECK_BYTES( check_xchg_accumulator, 0x90);                   // nop (xchg eax, eax short form)
    // xchg eax, eax via modrm: 90 is NOP and does not zero-extend, so the
    // short form is not equivalent.
    CHECK_BYTES( check_xchg_accumulator, 0x87, 0xc0);             // xchg eax, eax
    // No accumulator operand -- no short form exists.
    CHECK_BYTES( check_xchg_accumulator, 0x87, 0xcb);             // xchg ebx, ecx
    // 8-bit xchg has no 90+r form.
    CHECK_BYTES( check_xchg_accumulator, 0x86, 0xc8);             // xchg al, cl
    // Memory operand -- no 90+r form (and an implicit LOCK).
    CHECK_BYTES( check_xchg_accumulator, 0x87, 0x07);            // xchg [rdi], eax
    // Not XCHG.
    CHECK_BYTES( check_xchg_accumulator, 0x89, 0xc8);            // mov eax, ecx

    // Dispatcher wiring: unconditional finding, end-to-end (both encodings
    // zero-extend both registers identically, so no gate applies).
    static const uint8_t xchg_modrm[] = {
        0x87, 0xC8,  // xchg eax, ecx (modrm; 91 is one byte)
        0xC3,        // ret
    };
    ASSERT_FINDINGS(xchg_modrm, "oversized XCHG encoding", 1);
}

static void check_oversized_branch_test(void)
{
    // JMP rel32 with small displacement -- fits in rel8.
    // disp_short = disp_long + 3; +0 -> -3 fits as int8, flag.
    CHECK_BYTES(!check_oversized_branch, 0xe9, 0x00, 0x00, 0x00, 0x00);  // jmp +0
    // JMP rel32 at the boundary: disp_long=124, disp_short=127, just fits.
    CHECK_BYTES(!check_oversized_branch, 0xe9, 0x7c, 0x00, 0x00, 0x00);  // jmp +124
    // JMP rel32 just past the boundary: disp_long=125, disp_short=128, doesn't fit.
    CHECK_BYTES( check_oversized_branch, 0xe9, 0x7d, 0x00, 0x00, 0x00);  // jmp +125
    // JMP rel32 with large displacement -- needs rel32.
    CHECK_BYTES( check_oversized_branch, 0xe9, 0x00, 0x10, 0x00, 0x00);  // jmp +0x1000
    // Top of the rel32 range: disp + size_delta exceeds INT32_MAX, so the
    // sum must be computed in 64 bits (UBSan-visible overflow otherwise).
    CHECK_BYTES( check_oversized_branch, 0xe9, 0xfd, 0xff, 0xff, 0x7f);  // jmp +0x7ffffffd
    CHECK_BYTES( check_oversized_branch, 0x0f, 0x84, 0xfc, 0xff, 0xff, 0x7f);  // jz +0x7ffffffc
    // JMP rel8 -- already short.
    CHECK_BYTES( check_oversized_branch, 0xeb, 0x00);  // jmp +0
    // Jcc rel32 with small displacement -- fits in rel8.
    // disp_short = disp_long + 4; +0 -> -4 fits as int8, flag.
    CHECK_BYTES(!check_oversized_branch, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00);  // jz +0
    // Jcc rel32 boundary: disp_long=123, disp_short=127, just fits.
    CHECK_BYTES(!check_oversized_branch, 0x0f, 0x84, 0x7b, 0x00, 0x00, 0x00);  // jz +123
    // Jcc rel32 just past: disp_long=124, disp_short=128, doesn't fit.
    CHECK_BYTES( check_oversized_branch, 0x0f, 0x84, 0x7c, 0x00, 0x00, 0x00);  // jz +124
    // Jcc rel8 -- already short.
    CHECK_BYTES( check_oversized_branch, 0x74, 0x00);  // jz +0
    // CALL rel32 -- no rel8 alternative exists in x86-64.
    CHECK_BYTES( check_oversized_branch, 0xe8, 0x00, 0x00, 0x00, 0x00);  // call +0
    // JRCXZ has only rel8 form -- no shorter option exists.
    CHECK_BYTES( check_oversized_branch, 0xe3, 0x00);  // jrcxz +0

    // Dispatcher wiring: unconditional finding, end-to-end.
    static const uint8_t jmp_rel32[] = {
        0xE9, 0x00, 0x00, 0x00, 0x00,  // jmp +0 (rel32; rel8 reaches)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(jmp_rel32, "oversized branch displacement", 1);
}

static void check_mov_self_test(void)
{
    CHECK_BYTES(!check_mov_self, 0x48, 0x89, 0xc0);  // mov rax, rax (useless, REX.W)
    CHECK_BYTES(!check_mov_self, 0x48, 0x89, 0xdb);  // mov rbx, rbx
    CHECK_BYTES(!check_mov_self, 0x66, 0x89, 0xc0);  // mov ax, ax (no zero-ext, useless)
    CHECK_BYTES(!check_mov_self, 0x88, 0xc0);        // mov al, al (useless)
    CHECK_BYTES(!check_mov_self, 0x89, 0xc0);        // mov eax, eax (redundant; dispatcher gates on upper-bit liveness)
    CHECK_BYTES( check_mov_self, 0x48, 0x89, 0xc3);  // mov rbx, rax (different regs)
    CHECK_BYTES( check_mov_self, 0x90);              // nop (not MOV)
}

static void check_add_sub_zero_test(void)
{
    CHECK_BYTES(!check_add_sub_zero, 0x83, 0xc0, 0x00);              // add eax, 0
    CHECK_BYTES(!check_add_sub_zero, 0x48, 0x83, 0xc0, 0x00);        // add rax, 0
    CHECK_BYTES(!check_add_sub_zero, 0x83, 0xe8, 0x00);              // sub eax, 0
    CHECK_BYTES(!check_add_sub_zero, 0x05, 0x00, 0x00, 0x00, 0x00);  // add eax, 0 (imm32 form)
    CHECK_BYTES( check_add_sub_zero, 0x83, 0xc0, 0x01);              // add eax, 1 (not zero)
    CHECK_BYTES( check_add_sub_zero, 0x83, 0x00, 0x00);              // add dword ptr [rax], 0 (memory)
    CHECK_BYTES( check_add_sub_zero, 0x83, 0xd0, 0x00);              // adc eax, 0 (not ADD/SUB)
    CHECK_BYTES( check_add_sub_zero, 0x90);                          // nop
    // add al, 0 / sub al, 0 already fit in 2 bytes (04/2c ib), tying
    // test al, al -- no win, so not flagged. Other byte registers still are.
    CHECK_BYTES( check_add_sub_zero, 0x04, 0x00);                    // add al, 0 (accumulator form)
    CHECK_BYTES( check_add_sub_zero, 0x2c, 0x00);                    // sub al, 0 (accumulator form)
    CHECK_BYTES(!check_add_sub_zero, 0x80, 0xc3, 0x00);              // add bl, 0 (no short form; test bl, bl smaller)
    CHECK_BYTES( check_add_sub_zero, 0x01, 0xd8);                    // add eax, ebx (no immediate)
}

static void check_or_xor_zero_test(void)
{
    // or/xor reg, 0 leaves the register unchanged but sets flags -> test/remove.
    CHECK_BYTES(!check_or_xor_zero, 0x83, 0xc8, 0x00);              // or eax, 0
    CHECK_BYTES(!check_or_xor_zero, 0x83, 0xf0, 0x00);              // xor eax, 0
    CHECK_BYTES(!check_or_xor_zero, 0x48, 0x83, 0xc8, 0x00);        // or rax, 0
    CHECK_BYTES(!check_or_xor_zero, 0x66, 0x83, 0xc8, 0x00);        // or ax, 0
    CHECK_BYTES(!check_or_xor_zero, 0x80, 0xcb, 0x00);              // or bl, 0 (8-bit non-AL)
    CHECK_BYTES(!check_or_xor_zero, 0x0d, 0x00, 0x00, 0x00, 0x00);  // or eax, 0 (imm32 accumulator form)
    // AL: the 0c/34 ib accumulator forms already tie test al, al; the modrm
    // form is check_implicit_register's finding.
    CHECK_BYTES( check_or_xor_zero, 0x0c, 0x00);                    // or al, 0 (accumulator)
    CHECK_BYTES( check_or_xor_zero, 0x34, 0x00);                    // xor al, 0 (accumulator)
    CHECK_BYTES( check_or_xor_zero, 0x80, 0xc8, 0x00);             // or al, 0 (modrm)
    // Nonzero immediate / no immediate / memory / not OR-XOR.
    CHECK_BYTES( check_or_xor_zero, 0x83, 0xc8, 0x01);             // or eax, 1
    CHECK_BYTES( check_or_xor_zero, 0x83, 0xf0, 0xff);             // xor eax, -1 (check_xor_to_not's)
    CHECK_BYTES( check_or_xor_zero, 0x09, 0xc0);                   // or eax, eax (no immediate)
    CHECK_BYTES( check_or_xor_zero, 0x83, 0x08, 0x00);            // or dword ptr [rax], 0 (memory)
    CHECK_BYTES( check_or_xor_zero, 0x83, 0xe0, 0x00);            // and eax, 0 (not OR/XOR)
    CHECK_BYTES( check_or_xor_zero, 0x90);                         // nop
}

static void check_and_zero_test(void)
{
    // and reg, 0 zeroes the register -> xor reg, reg (fewer bytes, same flags).
    CHECK_BYTES(!check_and_zero, 0x83, 0xe0, 0x00);                // and eax, 0
    CHECK_BYTES(!check_and_zero, 0x48, 0x83, 0xe0, 0x00);          // and rax, 0
    CHECK_BYTES(!check_and_zero, 0x66, 0x83, 0xe0, 0x00);          // and ax, 0
    CHECK_BYTES(!check_and_zero, 0x80, 0xe3, 0x00);                // and bl, 0 (8-bit non-AL)
    CHECK_BYTES(!check_and_zero, 0x25, 0x00, 0x00, 0x00, 0x00);    // and eax, 0 (imm32 accumulator form)
    // AL: the 24 ib accumulator form already ties xor al, al; the modrm form
    // is check_implicit_register's finding.
    CHECK_BYTES( check_and_zero, 0x24, 0x00);                      // and al, 0 (accumulator)
    CHECK_BYTES( check_and_zero, 0x80, 0xe0, 0x00);               // and al, 0 (modrm)
    // Nonzero masks are check_and_strength_reduce's concern, not this one.
    CHECK_BYTES( check_and_zero, 0x83, 0xe0, 0x01);               // and eax, 1
    CHECK_BYTES( check_and_zero, 0x83, 0xe0, 0xff);               // and eax, -1 (all-ones no-op)
    CHECK_BYTES( check_and_zero, 0x25, 0xff, 0x00, 0x00, 0x00);   // and eax, 0xff (low-byte mask)
    // Memory / not AND.
    CHECK_BYTES( check_and_zero, 0x83, 0x20, 0x00);              // and dword ptr [rax], 0 (memory)
    CHECK_BYTES( check_and_zero, 0x83, 0xc8, 0x00);              // or eax, 0 (not AND)
    CHECK_BYTES( check_and_zero, 0x90);                           // nop

    // Dispatcher wiring: xor eax, eax zeroes, zero-extends, and sets flags
    // exactly as and eax, 0 does, so the finding is unconditional.
    static const uint8_t and0_ret[] = {
        0x83, 0xE0, 0x00,  // and eax, 0
        0xC3,              // ret
    };
    ASSERT_FINDINGS(and0_ret, "suboptimal AND zero", 1);
}

static void check_inc_dec_test(void)
{
    // add/sub reg, +/-1 -> inc/dec reg, one byte shorter.
    CHECK_BYTES(!check_inc_dec, 0x83, 0xc0, 0x01);              // add eax, 1
    CHECK_BYTES(!check_inc_dec, 0x83, 0xc0, 0xff);              // add eax, -1
    CHECK_BYTES(!check_inc_dec, 0x83, 0xe8, 0x01);              // sub eax, 1
    CHECK_BYTES(!check_inc_dec, 0x83, 0xe8, 0xff);              // sub eax, -1
    CHECK_BYTES(!check_inc_dec, 0x48, 0x83, 0xc0, 0x01);        // add rax, 1
    CHECK_BYTES(!check_inc_dec, 0x66, 0x83, 0xc0, 0x01);        // add ax, 1
    CHECK_BYTES(!check_inc_dec, 0x80, 0xc3, 0x01);              // add bl, 1 (8-bit, non-AL)
    CHECK_BYTES(!check_inc_dec, 0x05, 0x01, 0x00, 0x00, 0x00);  // add eax, 1 (imm32 form)
    // AL accumulator form already encodes in 2 bytes (04/2c ib), tying
    // inc/dec al -- no win.
    CHECK_BYTES( check_inc_dec, 0x04, 0x01);                    // add al, 1
    CHECK_BYTES( check_inc_dec, 0x2c, 0x01);                    // sub al, 1
    // Memory destinations: inc/dec r/m drops the imm8 for every addressing
    // mode and width. 83 6b 10 01 is glibc's refcount-decrement shape.
    CHECK_BYTES(!check_inc_dec, 0x83, 0x00, 0x01);              // add dword ptr [rax], 1
    CHECK_BYTES(!check_inc_dec, 0x83, 0x6b, 0x10, 0x01);        // sub dword ptr [rbx+0x10], 1
    CHECK_BYTES(!check_inc_dec, 0x48, 0x83, 0x00, 0x01);        // add qword ptr [rax], 1
    CHECK_BYTES(!check_inc_dec, 0x80, 0x00, 0x01);              // add byte ptr [rax], 1
    // LOCK forms decode to the distinct ADD_LOCK/SUB_LOCK iclasses.
    CHECK_BYTES( check_inc_dec, 0xf0, 0x83, 0x00, 0x01);        // lock add dword ptr [rax], 1
    // |imm| != 1.
    CHECK_BYTES( check_inc_dec, 0x83, 0xc0, 0x02);              // add eax, 2
    CHECK_BYTES( check_inc_dec, 0x83, 0xc0, 0x00);              // add eax, 0
    CHECK_BYTES( check_inc_dec, 0x83, 0x00, 0x02);              // add dword ptr [rax], 2 (memory)
    // No immediate / not ADD-SUB.
    CHECK_BYTES( check_inc_dec, 0x01, 0xd8);                    // add eax, ebx
    CHECK_BYTES( check_inc_dec, 0x83, 0xd0, 0x01);              // adc eax, 1 (not ADD/SUB)
    CHECK_BYTES( check_inc_dec, 0xff, 0xc0);                    // inc eax (already short)
    CHECK_BYTES( check_inc_dec, 0x90);                          // nop
}

static void check_shift_zero_test(void)
{
    // Immediate count of 0 -- pure no-op for every shift/rotate iclass.
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xe0, 0x00);              // shl eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xe8, 0x00);              // shr eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xf8, 0x00);              // sar eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xc0, 0x00);              // rol eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xc8, 0x00);              // ror eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xd0, 0x00);              // rcl eax, 0
    CHECK_BYTES(!check_shift_zero, 0xc1, 0xd8, 0x00);              // rcr eax, 0
    CHECK_BYTES(!check_shift_zero, 0x0f, 0xa4, 0xd8, 0x00);        // shld eax, ebx, 0
    CHECK_BYTES(!check_shift_zero, 0x0f, 0xac, 0xd8, 0x00);        // shrd eax, ebx, 0
    // REX.W and 8-bit forms.
    CHECK_BYTES(!check_shift_zero, 0x48, 0xc1, 0xe0, 0x00);        // shl rax, 0
    CHECK_BYTES(!check_shift_zero, 0xc0, 0xe0, 0x00);              // shl al, 0
    // Nonzero immediate -- not flagged.
    CHECK_BYTES( check_shift_zero, 0xc1, 0xe0, 0x01);              // shl eax, 1
    CHECK_BYTES( check_shift_zero, 0xc1, 0xe0, 0x07);              // shl eax, 7
    // Implicit-1 form (D1 /4) has no immediate, not flagged.
    CHECK_BYTES( check_shift_zero, 0xd1, 0xe0);                    // shl eax, 1
    // CL-register form -- count not statically knowable, not flagged.
    CHECK_BYTES( check_shift_zero, 0xd3, 0xe0);                    // shl eax, cl
    // Memory destinations -- removal would delete an observable memory
    // access (fault, MMIO side effect, racing write-back), not flagged. The
    // byte form is also what a run of C0/00 data bytes decodes to.
    CHECK_BYTES( check_shift_zero, 0xc1, 0x20, 0x00);              // shl dword [rax], 0
    CHECK_BYTES( check_shift_zero, 0xc0, 0x00, 0x00);              // rol byte [rax], 0
    CHECK_BYTES( check_shift_zero, 0x0f, 0xa4, 0x18, 0x00);        // shld [rax], ebx, 0
    // Not a shift.
    CHECK_BYTES( check_shift_zero, 0x90);                          // nop
}

static void check_shl_one_test(void)
{
    // shl reg, 1 -> add reg, reg: value- and flag-exact, more ports, and the
    // imm8 encodings are a byte longer besides. Every width fires, both the
    // implicit-one (D0/D1) and imm8 (C0/C1) encodings.
    CHECK_BYTES(!check_shl_one, 0xd1, 0xe0);              // shl eax, 1 (D1 /4)
    CHECK_BYTES(!check_shl_one, 0xc1, 0xe0, 0x01);        // shl eax, 1 (C1 /4 ib)
    CHECK_BYTES(!check_shl_one, 0x48, 0xd1, 0xe0);        // shl rax, 1
    CHECK_BYTES(!check_shl_one, 0x66, 0xd1, 0xe0);        // shl ax, 1
    CHECK_BYTES(!check_shl_one, 0xd0, 0xe0);              // shl al, 1
    CHECK_BYTES(!check_shl_one, 0xc0, 0xe0, 0x01);        // shl al, 1 (imm8)
    CHECK_BYTES(!check_shl_one, 0x41, 0xd1, 0xe0);        // shl r8d, 1
    // Other counts, the CL form, memory, and the shifts with no ALU twin.
    CHECK_BYTES( check_shl_one, 0xc1, 0xe0, 0x02);        // shl eax, 2
    CHECK_BYTES( check_shl_one, 0xc1, 0xe0, 0x00);        // shl eax, 0 (check_shift_zero's)
    CHECK_BYTES( check_shl_one, 0xd3, 0xe0);              // shl eax, cl
    CHECK_BYTES( check_shl_one, 0xd1, 0x23);              // shl dword ptr [rbx], 1
    CHECK_BYTES( check_shl_one, 0xd1, 0xe8);              // shr eax, 1
    CHECK_BYTES( check_shl_one, 0xd1, 0xf8);              // sar eax, 1
    CHECK_BYTES( check_shl_one, 0xd1, 0xc0);              // rol eax, 1
    CHECK_BYTES( check_shl_one, 0x90);                    // nop

    // Flag-exactness makes the finding unconditional: it fires straight into
    // a CF reader, since add reg, reg produces the identical CF (and OF).
    static const uint8_t shl_jc[] = {
        0xD1, 0xE3,        // shl ebx, 1
        0x72, 0x01,        // jc +1 (reads CF; add ebx, ebx sets the same one)
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(shl_jc, "suboptimal SHL one", 1);
}

static void check_imul_to_lea_test(void)
{
    // imm8 form, all the LEA/SHL-friendly constants.
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x02);                    // imul eax, eax, 2
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x03);                    // imul eax, eax, 3
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x04);                    // imul eax, eax, 4
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x05);                    // imul eax, eax, 5
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x08);                    // imul eax, eax, 8
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x09);                    // imul eax, eax, 9
    // imm32 form also matches.
    CHECK_BYTES(!check_imul_to_lea, 0x69, 0xc0, 0x03, 0x00, 0x00, 0x00);  // imul eax, eax, 3
    // {2,3,5,9} reduce to lea [src + src*s] for any destination register.
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc3, 0x02);                    // imul eax, ebx, 2 (lea [ebx+ebx])
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc3, 0x03);                    // imul eax, ebx, 3 (lea [ebx+ebx*2])
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc3, 0x05);                    // imul eax, ebx, 5 (lea [ebx+ebx*4])
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc3, 0x09);                    // imul eax, ebx, 9 (lea [ebx+ebx*8])
    // {4,8} only reduce (to SHL) when dst == src; lea [src*scale] needs a
    // disp32 and is longer than the IMUL, so different registers are left alone.
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc3, 0x04);                    // imul eax, ebx, 4 (different regs)
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc3, 0x08);                    // imul eax, ebx, 8 (different regs)
    CHECK_BYTES(!check_imul_to_lea, 0x48, 0x6b, 0xc0, 0x04);              // imul rax, rax, 4 (shl rax, 2)
    // Higher powers of two also reduce to SHL when dst == src.
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x10);                    // imul eax, eax, 16 (shl eax, 4)
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x40);                    // imul eax, eax, 64 (shl eax, 6)
    CHECK_BYTES(!check_imul_to_lea, 0x69, 0xc0, 0x80, 0x00, 0x00, 0x00);  // imul eax, eax, 128 (shl eax, 7; imm32 -> size win)
    CHECK_BYTES(!check_imul_to_lea, 0x69, 0xc0, 0x00, 0x00, 0x01, 0x00);  // imul eax, eax, 0x10000 (shl eax, 16)
    CHECK_BYTES(!check_imul_to_lea, 0x69, 0xc0, 0x00, 0x00, 0x00, 0x80);  // imul eax, eax, 0x80000000 (shl eax, 31)
    CHECK_BYTES(!check_imul_to_lea, 0x48, 0x6b, 0xc0, 0x10);              // imul rax, rax, 16 (shl rax, 4)
    CHECK_BYTES(!check_imul_to_lea, 0x48, 0x69, 0xc0, 0x00, 0x00, 0x00, 0x40); // imul rax, rax, 0x40000000 (shl rax, 30)
    // Power of two >= 4 with different registers has no shorter form.
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc3, 0x10);                    // imul eax, ebx, 16 (different regs)
    // 64-bit imm32 sign-extends to -2^31, not a power of two -> not shl.
    CHECK_BYTES( check_imul_to_lea, 0x48, 0x69, 0xc0, 0x00, 0x00, 0x00, 0x80); // imul rax, rax, 0xffffffff80000000
    // Constants without a single-LEA equivalent.
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc0, 0x06);                    // imul eax, eax, 6
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc0, 0x07);                    // imul eax, eax, 7
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc0, 0x0a);                    // imul eax, eax, 10
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc0, 0x11);                    // imul eax, eax, 17 (not a power of two)
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc0, 0xfe);                    // imul eax, eax, -2 (sign-ext, LEA can't negate)
    // Degenerate multipliers: 0 -> xor, 1 -> mov or removal, -1 -> neg.
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc1, 0x00);                    // imul eax, ecx, 0 (xor eax, eax)
    CHECK_BYTES(!check_imul_to_lea, 0x69, 0xc1, 0x00, 0x00, 0x00, 0x00);  // imul eax, ecx, 0 (imm32 form)
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc1, 0x01);                    // imul eax, ecx, 1 (mov eax, ecx)
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0x01);                    // imul eax, eax, 1 (removable identity)
    CHECK_BYTES(!check_imul_to_lea, 0x6b, 0xc0, 0xff);                    // imul eax, eax, -1 (neg eax)
    CHECK_BYTES(!check_imul_to_lea, 0x48, 0x6b, 0xc0, 0xff);              // imul rax, rax, -1 (neg rax)
    // -1 across registers: the 3-byte imul already beats mov + neg (4).
    CHECK_BYTES( check_imul_to_lea, 0x6b, 0xc1, 0xff);                    // imul eax, ecx, -1
    // Two-operand form (no immediate).
    CHECK_BYTES( check_imul_to_lea, 0x0f, 0xaf, 0xc3);                    // imul eax, ebx
    // Memory-source IMUL: LEA replacement needs extra load, would be longer
    // (and the degenerate rewrites would drop the load entirely).
    CHECK_BYTES( check_imul_to_lea, 0x48, 0x6b, 0x43, 0x08, 0x03);        // imul rax, [rbx+8], 3
    // Not IMUL.
    CHECK_BYTES( check_imul_to_lea, 0x90);                                // nop

    // Dispatcher gating. imul ebx, ebx, 1 -> removal drops both the CF=OF=0
    // write and the 32-bit zero-extension, so it needs the flags AND the
    // upper half dead: a following 32-bit write satisfies both here.
    static const uint8_t identity_kill[] = {
        0x6B, 0xDB, 0x01,        // imul ebx, ebx, 1
        0x89, 0xCB,              // mov ebx, ecx (kills the upper bits)
        0xC3,                    // ret (flags dead)
    };
    ASSERT_FINDINGS(identity_kill, "suboptimal IMUL constant", 1);

    // Same with the full register read downstream: the removal would leave
    // rbx's upper half stale, so the register gate suppresses it even though
    // the add killed the flags.
    static const uint8_t identity_upper_read[] = {
        0x6B, 0xDB, 0x01,        // imul ebx, ebx, 1
        0x83, 0xC1, 0x02,        // add ecx, 2 (kills CF/OF)
        0x48, 0x89, 0x1F,        // mov [rdi], rbx (reads the upper half)
        0xC3,
    };
    ASSERT_FINDINGS(identity_upper_read, "suboptimal IMUL constant", 0);

    // The backward escape: the preceding 32-bit write already zeroed the
    // upper half, so the identity imul changes nothing despite the read.
    static const uint8_t identity_prev_zeroed[] = {
        0x89, 0xCB,              // mov ebx, ecx (zero-extends rbx)
        0x6B, 0xDB, 0x01,        // imul ebx, ebx, 1
        0x48, 0x89, 0x1F,        // mov [rdi], rbx
        0xC3,
    };
    ASSERT_FINDINGS(identity_prev_zeroed, "suboptimal IMUL constant", 1);

    // imul by 0 -> xor: fires when CF/OF are dead...
    static const uint8_t zero_ret[] = {
        0x6B, 0xD9, 0x00,        // imul ebx, ecx, 0
        0xC3,
    };
    ASSERT_FINDINGS(zero_ret, "suboptimal IMUL constant", 1);

    // ...and stays suppressed past a CF reader, though the xor rewrite is
    // CF/OF-exact for a zero product (both leave them 0): the shared gate is
    // conservative here.
    static const uint8_t zero_jc[] = {
        0x6B, 0xD9, 0x00,        // imul ebx, ecx, 0
        0x72, 0x01,              // jc +1
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(zero_jc, "suboptimal IMUL constant", 0);

    // imul by 1 across registers -> mov, and by -1 in place -> neg.
    static const uint8_t one_mov_ret[] = {
        0x6B, 0xD9, 0x01,        // imul ebx, ecx, 1
        0xC3,
    };
    ASSERT_FINDINGS(one_mov_ret, "suboptimal IMUL constant", 1);
    static const uint8_t minus_one_neg_ret[] = {
        0x6B, 0xDB, 0xFF,        // imul ebx, ebx, -1
        0xC3,
    };
    ASSERT_FINDINGS(minus_one_neg_ret, "suboptimal IMUL constant", 1);
}

static void check_lea_to_mov_test(void)
{
    // lea dst, [base] with no index and zero displacement == mov dst, base.
    CHECK_BYTES(!check_lea_to_mov, 0x48, 0x8d, 0x03);              // lea rax, [rbx]
    CHECK_BYTES(!check_lea_to_mov, 0x67, 0x8d, 0x03);             // lea eax, [ebx] (32/32)
    CHECK_BYTES(!check_lea_to_mov, 0x48, 0x8d, 0x00);            // lea rax, [rax] (degenerate)
    // RBP/R13 force a disp8=0 and RSP forces a SIB -- still a bare base, and
    // the lea is a byte longer than the mov.
    CHECK_BYTES(!check_lea_to_mov, 0x48, 0x8d, 0x45, 0x00);       // lea rax, [rbp+0]
    CHECK_BYTES(!check_lea_to_mov, 0x49, 0x8d, 0x45, 0x00);       // lea rax, [r13+0]
    CHECK_BYTES(!check_lea_to_mov, 0x48, 0x8d, 0x04, 0x24);       // lea rax, [rsp]
    // Mixed operand/address size -- a single same-width mov does not apply.
    CHECK_BYTES( check_lea_to_mov, 0x8d, 0x03);                  // lea eax, [rbx] (32/64)
    CHECK_BYTES( check_lea_to_mov, 0x67, 0x48, 0x8d, 0x03);       // lea rax, [ebx] (64/32)
    // Index, nonzero displacement, RIP-relative, and pure-index forms: not a
    // bare base register.
    CHECK_BYTES( check_lea_to_mov, 0x48, 0x8d, 0x04, 0x0b);       // lea rax, [rbx+rcx]
    CHECK_BYTES( check_lea_to_mov, 0x48, 0x8d, 0x43, 0x08);       // lea rax, [rbx+8]
    CHECK_BYTES( check_lea_to_mov, 0x48, 0x8d, 0x05, 0,0,0,0);    // lea rax, [rip+0]
    CHECK_BYTES( check_lea_to_mov, 0x48, 0x8d, 0x04, 0x1d, 0,0,0,0); // lea rax, [rbx*1] (no base)
    // Not LEA.
    CHECK_BYTES( check_lea_to_mov, 0x48, 0x89, 0xd8);            // mov rax, rbx
    CHECK_BYTES( check_lea_to_mov, 0x90);                        // nop

    // Dispatcher wiring: the mov rewrite preserves value and flags exactly,
    // so it fires unconditionally -- while the same bytes' oversized-LEA-width
    // candidate stays suppressed (rax's upper half is conservatively live at
    // ret), pinning that the two checks do not double-report.
    static const uint8_t lea_bare_base[] = {
        0x48, 0x8D, 0x03,  // lea rax, [rbx] (mov rax, rbx)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(lea_bare_base, "suboptimal LEA", 1);
}

static void check_lea_to_add_test(void)
{
    // Destination is one of the two address registers (an in-place add).
    CHECK_BYTES(!check_lea_to_add, 0x48, 0x8d, 0x04, 0x08);  // lea rax, [rax+rcx]
    CHECK_BYTES(!check_lea_to_add, 0x8d, 0x04, 0x08);        // lea eax, [rax+rcx] (mixed size)
    CHECK_BYTES(!check_lea_to_add, 0x48, 0x8d, 0x04, 0x00);  // lea rax, [rax+rax]
    CHECK_BYTES(!check_lea_to_add, 0x48, 0x8d, 0x04, 0x01);  // lea rax, [rcx+rax] (dest is index)

    // Destination is neither address register: a genuine three-operand add.
    CHECK_BYTES( check_lea_to_add, 0x8d, 0x04, 0x11);            // lea eax, [rcx+rdx]
    // A scale, a displacement, or no index is not a plain two-register add.
    CHECK_BYTES( check_lea_to_add, 0x48, 0x8d, 0x04, 0x48);      // lea rax, [rax+rcx*2]
    CHECK_BYTES( check_lea_to_add, 0x48, 0x8d, 0x44, 0x08, 0x08); // lea rax, [rax+rcx+8]
    CHECK_BYTES( check_lea_to_add, 0x48, 0x8d, 0x03);            // lea rax, [rbx] (no index)
    CHECK_BYTES( check_lea_to_add, 0x48, 0x8d, 0x05, 0,0,0,0);   // lea rax, [rip+0]
    CHECK_BYTES( check_lea_to_add, 0x48, 0x89, 0xd8);           // mov rax, rbx (not LEA)
    // A 32-bit address under a 64-bit destination zero-extends a 32-bit sum,
    // which add rax, rcx does not compute; at the address's own width it does.
    CHECK_BYTES( check_lea_to_add, 0x67, 0x48, 0x8d, 0x04, 0x08); // lea rax, [eax+ecx]
    CHECK_BYTES(!check_lea_to_add, 0x67, 0x8d, 0x04, 0x08);      // lea eax, [eax+ecx]

    // Flag gating: add writes the arithmetic flags the lea preserves, so the
    // dispatcher fires only when they are dead downstream.
    static const uint8_t flags_dead[] = {
        0x48, 0x8d, 0x04, 0x08,  // lea rax, [rax+rcx]
        0xc3,                    // ret (no ABI preserves flags)
    };
    ASSERT_FINDINGS(flags_dead, "suboptimal LEA", 1);

    static const uint8_t flags_live[] = {
        0x48, 0x8d, 0x04, 0x08,  // lea rax, [rax+rcx]
        0x74, 0x01,              // jz +1 (reads ZF)
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(flags_live, "suboptimal LEA", 0);
}

static void check_oversized_lea_width_test(void)
{
    // Shape: only a 64-bit LEA whose REX carries nothing but W -- so the
    // narrowed form actually drops the byte -- is flagged. The upper-32
    // deadness gate is the dispatcher's, exercised below.
    // CHECK_BYTES_ASM: every REX bit here is load-bearing (W-only REX flags,
    // any of R/X/B suppresses), so pin what each fixture actually encodes.
    CHECK_BYTES_ASM(!check_oversized_lea_width, "lea rax, ptr [rdi+0x8]",
                    0x48, 0x8d, 0x47, 0x08);
    CHECK_BYTES_ASM(!check_oversized_lea_width, "lea rax, ptr [rbx+rcx*1]",
                    0x48, 0x8d, 0x04, 0x0b);
    CHECK_BYTES_ASM(!check_oversized_lea_width, "lea rax, ptr [rip+0x10]",
                    0x48, 0x8d, 0x05, 0x10, 0, 0, 0);
    CHECK_BYTES_ASM(!check_oversized_lea_width, "lea rax, ptr [eax+0x8]",
                    0x67, 0x48, 0x8d, 0x40, 0x08);
    CHECK_BYTES_ASM( check_oversized_lea_width, "lea eax, ptr [rdi+0x8]",   // already 32-bit
                    0x8d, 0x47, 0x08);
    CHECK_BYTES_ASM( check_oversized_lea_width, "lea ax, ptr [rdi+0x8]",    // 16-bit
                    0x66, 0x8d, 0x47, 0x08);
    CHECK_BYTES_ASM( check_oversized_lea_width, "lea r8, ptr [rdi+0x8]",    // REX.R stays
                    0x4c, 0x8d, 0x47, 0x08);
    CHECK_BYTES_ASM( check_oversized_lea_width, "lea rax, ptr [r8+0x8]",    // REX.B stays
                    0x49, 0x8d, 0x40, 0x08);
    CHECK_BYTES_ASM( check_oversized_lea_width, "lea rax, ptr [rdi+r9*2]",  // REX.X stays
                    0x4a, 0x8d, 0x04, 0x4f);
    CHECK_BYTES_ASM( check_oversized_lea_width, "mov rax, rcx",             // not LEA
                    0x48, 0x89, 0xc8);

    // Dispatcher gate: flagged only when the destination's bits 32-63 die
    // before being read.
    static const uint8_t killed[] = {
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8]
        0x89, 0xc8,              // mov eax, ecx (kills bits 32-63)
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(killed, "oversized LEA width", 1);

    // A 32-bit read consumes the address without touching bits 32-63; the
    // later overwrite still kills them.
    static const uint8_t low_read_then_killed[] = {
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8]
        0x89, 0xc2,              // mov edx, eax (reads only the low half)
        0x89, 0xc8,              // mov eax, ecx (kills bits 32-63)
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(low_read_then_killed, "oversized LEA width", 1);

    // A 64-bit read observes the address's upper half: suppress.
    static const uint8_t live[] = {
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8]
        0x48, 0x89, 0x06,        // mov [rsi], rax
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(live, "oversized LEA width", 0);

    // RET leaves the register conservatively live: suppress.
    static const uint8_t ret_after[] = {
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8]
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(ret_after, "oversized LEA width", 0);

    // The backward zero-extension escape must NOT apply here (reg_zx_escape
    // is unset for this check): mov eax, edx zeroes rax's bits 32-63, but the
    // 64-bit lea then stores the address's upper half in them -- the narrowed
    // form would store zeros instead, and the 64-bit read observes the
    // difference. The identity family's escape licenses deleting a re-zeroing
    // write, not narrowing a fresh one.
    static const uint8_t no_escape[] = {
        0x89, 0xd0,              // mov eax, edx (zero-extends rax)
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8]
        0x48, 0x89, 0x06,        // mov [rsi], rax
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(no_escape, "oversized LEA width", 0);
}

static void check_sub_self_test(void)
{
    CHECK_BYTES(!check_sub_self, 0x29, 0xc0);              // sub eax, eax (use xor)
    CHECK_BYTES(!check_sub_self, 0x48, 0x29, 0xc0);        // sub rax, rax
    CHECK_BYTES(!check_sub_self, 0x4d, 0x29, 0xc0);        // sub r8, r8
    CHECK_BYTES(!check_sub_self, 0x28, 0xc0);              // sub al, al
    CHECK_BYTES(!check_sub_self, 0x66, 0x29, 0xc0);        // sub ax, ax
    CHECK_BYTES( check_sub_self, 0x29, 0xc3);              // sub ebx, eax (different regs)
    CHECK_BYTES( check_sub_self, 0x31, 0xc0);              // xor eax, eax (not SUB)
    CHECK_BYTES( check_sub_self, 0x29, 0x00);              // sub [rax], eax (memory)
    CHECK_BYTES( check_sub_self, 0x90);                    // nop

    // Dispatcher wiring: xor reg, reg matches sub reg, reg in value, flags
    // (AF aside, unobservable in 64-bit mode), and zero-extension, so the
    // finding is unconditional.
    static const uint8_t sub_self_ret[] = {
        0x29, 0xC0,  // sub eax, eax
        0xC3,        // ret
    };
    ASSERT_FINDINGS(sub_self_ret, "suboptimal SUB reg, reg", 1);
}

static void check_or_and_self_test(void)
{
    // or/and reg, reg used as a flag test -> test reg, reg (all widths).
    CHECK_BYTES(!check_or_and_self, 0x09, 0xc0);           // or eax, eax
    CHECK_BYTES(!check_or_and_self, 0x21, 0xc0);           // and eax, eax
    CHECK_BYTES(!check_or_and_self, 0x21, 0xdb);           // and ebx, ebx
    CHECK_BYTES(!check_or_and_self, 0x48, 0x09, 0xc0);     // or rax, rax
    CHECK_BYTES(!check_or_and_self, 0x08, 0xc0);           // or al, al
    CHECK_BYTES(!check_or_and_self, 0x66, 0x09, 0xc0);     // or ax, ax
    CHECK_BYTES(!check_or_and_self, 0x4d, 0x09, 0xc0);     // or r8, r8
    // Different registers -- a real computation, not a flag test.
    CHECK_BYTES( check_or_and_self, 0x09, 0xd8);           // or eax, ebx
    CHECK_BYTES( check_or_and_self, 0x21, 0xd8);           // and eax, ebx
    // Immediate and memory forms.
    CHECK_BYTES( check_or_and_self, 0x83, 0xc8, 0x05);     // or eax, 5
    CHECK_BYTES( check_or_and_self, 0x09, 0x00);           // or [rax], eax
    CHECK_BYTES( check_or_and_self, 0x0b, 0x00);           // or eax, [rax]
    // Not OR/AND.
    CHECK_BYTES( check_or_and_self, 0x85, 0xc0);           // test eax, eax (already canonical)
    CHECK_BYTES( check_or_and_self, 0x31, 0xc0);           // xor eax, eax
    CHECK_BYTES( check_or_and_self, 0x90);                 // nop
}

static void check_unneeded_movsxd_test(void)
{
    CHECK_BYTES(!check_unneeded_movsxd, 0x48, 0x63, 0xc0);  // movsxd rax, eax (use cdqe)
    CHECK_BYTES( check_unneeded_movsxd, 0x48, 0x63, 0xc8);  // movsxd rcx, eax (no shorter form)
    CHECK_BYTES( check_unneeded_movsxd, 0x48, 0x63, 0xc1);  // movsxd rax, ecx (no shorter form)
    CHECK_BYTES( check_unneeded_movsxd, 0x48, 0x63, 0x00);  // movsxd rax, [rax] (memory source)
    CHECK_BYTES( check_unneeded_movsxd, 0x48, 0x98);        // cdqe (already short)
    CHECK_BYTES( check_unneeded_movsxd, 0x90);              // nop (not MOVSXD)

    // Dispatcher wiring: cdqe is the identical operation, unconditional.
    static const uint8_t movsxd_rax[] = {
        0x48, 0x63, 0xC0,  // movsxd rax, eax (cdqe is 2 bytes)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(movsxd_rax, "unneeded MOVSXD", 1);
}

static void check_unneeded_movsx_test(void)
{
    CHECK_BYTES(!check_unneeded_movsx, 0x0f, 0xbf, 0xc0);        // movsx eax, ax (use cwde)
    CHECK_BYTES(!check_unneeded_movsx, 0x66, 0x0f, 0xbe, 0xc0);  // movsx ax, al (use cbw)
    CHECK_BYTES( check_unneeded_movsx, 0x48, 0x0f, 0xbf, 0xc0);  // movsx rax, ax (16->64, no form)
    CHECK_BYTES( check_unneeded_movsx, 0x0f, 0xbf, 0xc8);        // movsx ecx, ax (dst not eax)
    CHECK_BYTES( check_unneeded_movsx, 0x0f, 0xbf, 0xc1);        // movsx eax, cx (src not ax)
    CHECK_BYTES( check_unneeded_movsx, 0x0f, 0xbf, 0x00);        // movsx eax, [rax] (memory source)
    CHECK_BYTES( check_unneeded_movsx, 0x48, 0x63, 0xc0);        // movsxd rax, eax (MOVSXD, not MOVSX)
    CHECK_BYTES( check_unneeded_movsx, 0x0f, 0xb7, 0xc0);        // movzx eax, ax (MOVZX, not MOVSX)
    CHECK_BYTES( check_unneeded_movsx, 0x98);                    // cwde (already short)
    CHECK_BYTES( check_unneeded_movsx, 0x90);                    // nop (not MOVSX)

    // Dispatcher wiring: cwde is the identical operation, unconditional.
    static const uint8_t movsx_cwde[] = {
        0x0F, 0xBF, 0xC0,  // movsx eax, ax (cwde is 1 byte)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(movsx_cwde, "unneeded MOVSX", 1);
}

static void check_unneeded_zero_displacement_test(void)
{
    // Issue #4: disp8=0 and disp32=0 when no displacement would suffice.
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x3e);                   // add [rsi], edi (no disp)
    CHECK_BYTES(!check_unneeded_zero_displacement, 0x01, 0x7e, 0x00);             // add [rsi+0], edi (disp8=0)
    CHECK_BYTES(!check_unneeded_zero_displacement, 0x01, 0xbe, 0,0,0,0);          // add [rsi+0], edi (disp32=0)
    // RBP/R13 with disp8=0 is required (mod=00 rm=101 means RIP-rel).
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x7d, 0x00);             // add [rbp+0], edi
    CHECK_BYTES( check_unneeded_zero_displacement, 0x45, 0x01, 0x7d, 0x00);       // add [r13+0], r15d
    // RBP/R13 with disp32=0 is still oversized -- could shrink to disp8=0.
    CHECK_BYTES(!check_unneeded_zero_displacement, 0x01, 0xbd, 0,0,0,0);          // add [rbp+0], edi (disp32=0)
    // RIP-relative always uses disp32.
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x3d, 0,0,0,0);          // add [rip+0], edi
    // Absolute disp32 always needs disp32 (no base register).
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x3c, 0x25, 0,0,0,0);    // add [0], edi
    // RSP with disp8=0 -- can shrink to no-disp form using same SIB.
    CHECK_BYTES(!check_unneeded_zero_displacement, 0x01, 0x7c, 0x24, 0x00);       // add [rsp+0], edi
    // RSP with no displacement -- nothing to flag.
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x3c, 0x24);             // add [rsp], edi
    // Real nonzero displacement -- nothing to flag.
    CHECK_BYTES( check_unneeded_zero_displacement, 0x01, 0x7e, 0x04);             // add [rsi+4], edi
    // Multi-byte NOPs deliberately use zero displacement for padding.
    CHECK_BYTES( check_unneeded_zero_displacement, 0x0f, 0x1f, 0x40, 0x00);       // 4-byte NOP [rax+0]
    CHECK_BYTES( check_unneeded_zero_displacement, 0x0f, 0x1f, 0x80, 0,0,0,0);    // 7-byte NOP [rax+0]

    // Dispatcher wiring: same instruction, shorter encoding, unconditional.
    static const uint8_t disp8_zero[] = {
        0x01, 0x7E, 0x00,  // add [rsi+0], edi (disp8=0; [rsi] needs none)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(disp8_zero, "unneeded zero displacement", 1);
}

static void check_oversized_displacement_test(void)
{
    // disp32 holding a value that fits in a signed disp8 -- narrowable.
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbe, 0x10, 0,0,0);          // add [rsi+0x10], edi (disp32)
    CHECK_BYTES( check_oversized_displacement, 0x01, 0x7e, 0x10);                 // add [rsi+0x10], edi (already disp8)
    // Signed disp8 boundaries: [-128, 127] narrows, just outside needs disp32.
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbe, 0x7f, 0,0,0);          // add [rsi+127], edi
    CHECK_BYTES( check_oversized_displacement, 0x01, 0xbe, 0x80, 0,0,0);          // add [rsi+128], edi (needs disp32)
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbe, 0xff, 0xff, 0xff, 0xff); // add [rsi-1], edi
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbe, 0x80, 0xff, 0xff, 0xff); // add [rsi-128], edi
    CHECK_BYTES( check_oversized_displacement, 0x01, 0xbe, 0x7f, 0xff, 0xff, 0xff); // add [rsi-129], edi (needs disp32)
    // disp32=0 is the zero-displacement check's job, not this one.
    CHECK_BYTES( check_oversized_displacement, 0x01, 0xbe, 0,0,0,0);              // add [rsi+0], edi
    // RBP/R13 narrow fine -- they require *at least* a disp8, not a disp32.
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbd, 0x10, 0,0,0);          // add [rbp+0x10], edi
    CHECK_BYTES(!check_oversized_displacement, 0x45, 0x01, 0xbd, 0x10, 0,0,0);    // add [r13+0x10], r15d
    // RSP keeps its SIB but the disp still narrows.
    CHECK_BYTES(!check_oversized_displacement, 0x01, 0xbc, 0x24, 0x10, 0,0,0);    // add [rsp+0x10], edi (disp32)
    CHECK_BYTES( check_oversized_displacement, 0x01, 0x7c, 0x24, 0x10);           // add [rsp+0x10], edi (already disp8)
    // RIP-relative and absolute disp32 cannot narrow (disp32 is mandatory).
    CHECK_BYTES( check_oversized_displacement, 0x01, 0x3d, 0x10, 0,0,0);          // add [rip+0x10], edi
    CHECK_BYTES( check_oversized_displacement, 0x01, 0x3c, 0x25, 0x10, 0,0,0);    // add [0x10], edi (absolute)
    // Multi-byte NOPs use displacement width as deliberate padding.
    CHECK_BYTES( check_oversized_displacement, 0x0f, 0x1f, 0x80, 0x10, 0,0,0);    // 7-byte NOP [rax+0x10]
    // EVEX compresses disp8 by the tuple factor N (64 for a full zmm
    // operand): 16 is not a multiple of 64, so this disp32 has no disp8
    // form -- it is the only encoding, don't flag.
    CHECK_BYTES( check_oversized_displacement, 0x62, 0xf1, 0x7c, 0x48, 0x58, 0x88, 0x10, 0,0,0); // vaddps zmm1, zmm0, [rax+16] (disp32)
    // Compressed disp8 (stored 1, scaled to 64) -- already short.
    CHECK_BYTES( check_oversized_displacement, 0x62, 0xf1, 0x7c, 0x48, 0x58, 0x48, 0x01);        // vaddps zmm1, zmm0, [rax+64] (disp8*64)
    // VEX disp8 is uncompressed, so a small VEX disp32 still narrows.
    CHECK_BYTES(!check_oversized_displacement, 0xc5, 0xf8, 0x58, 0x88, 0x10, 0,0,0);             // vaddps xmm1, xmm0, [rax+16] (disp32)
    // No memory operand -- nothing to flag.
    CHECK_BYTES( check_oversized_displacement, 0x01, 0xd8);                       // add eax, ebx
    CHECK_BYTES( check_oversized_displacement, 0x90);                            // nop

    // Dispatcher wiring: same instruction, shorter encoding, unconditional.
    static const uint8_t disp32_small[] = {
        0x01, 0xBE, 0x10, 0x00, 0x00, 0x00,  // add [rsi+0x10], edi (disp32)
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(disp32_small, "oversized displacement", 1);
}

static void check_unneeded_sib_test(void)
{
    // Issue #5: redundant SIB for [rbp+disp8] when modrm alone suffices.
    CHECK_BYTES( check_unneeded_sib, 0xc6, 0x45, 0x04, 0x05);              // mov [rbp+4], 5 (no SIB)
    CHECK_BYTES(!check_unneeded_sib, 0xc6, 0x44, 0x65, 0x04, 0x05);        // mov [rbp+4], 5 (SIB redundant)
    CHECK_BYTES(!check_unneeded_sib, 0xc6, 0x44, 0x25, 0x04, 0x05);        // same, scale=0
    CHECK_BYTES(!check_unneeded_sib, 0xc6, 0x44, 0xa5, 0x04, 0x05);        // same, scale=4
    CHECK_BYTES(!check_unneeded_sib, 0xc6, 0x44, 0xe5, 0x04, 0x05);        // same, scale=8
    // RSP and R12 require SIB -- rm=100 in modrm is the SIB marker.
    CHECK_BYTES( check_unneeded_sib, 0xc6, 0x04, 0x24, 0x05);              // mov [rsp], 5
    CHECK_BYTES( check_unneeded_sib, 0x41, 0xc6, 0x04, 0x24, 0x05);        // mov [r12], 5
    // Absolute disp32 in 64-bit mode uses SIB with base=none.
    CHECK_BYTES( check_unneeded_sib, 0xc6, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00, 0x05); // mov [0x1000], 5
    // Real index register present -- SIB needed.
    CHECK_BYTES( check_unneeded_sib, 0xc6, 0x04, 0x05, 0x00, 0x10, 0x00, 0x00, 0x05); // mov [rax+disp32], 5 with index=rax (base=none)
    // No SIB -- nothing to flag.
    CHECK_BYTES( check_unneeded_sib, 0xc6, 0x00, 0x05);                    // mov [rax], 5

    // Dispatcher wiring: same instruction, shorter encoding, unconditional.
    // The nonzero disp8 keeps the displacement checks quiet, and the memory
    // destination keeps check_mov_modrm_imm quiet.
    static const uint8_t sib_rbp[] = {
        0xC6, 0x44, 0x65, 0x04, 0x05,  // mov byte [rbp+4], 5 (SIB redundant)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(sib_rbp, "unneeded SIB byte", 1);
}

static void check_mov_modrm_imm_test(void)
{
    // modrm form -- one byte longer than the b0/b8 +r form, flag.
    CHECK_BYTES(!check_mov_modrm_imm, 0xc6, 0xc0, 0x01);                          // mov al, 1 (modrm)
    CHECK_BYTES(!check_mov_modrm_imm, 0x66, 0xc7, 0xc0, 0x01, 0x00);              // mov ax, 1 (modrm)
    CHECK_BYTES(!check_mov_modrm_imm, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00);        // mov eax, 1 (modrm)
    // b0/b8 +r form -- already short, pass.
    CHECK_BYTES( check_mov_modrm_imm, 0xb0, 0x01);                                // mov al, 1
    CHECK_BYTES( check_mov_modrm_imm, 0x66, 0xb8, 0x01, 0x00);                    // mov ax, 1
    CHECK_BYTES( check_mov_modrm_imm, 0xb8, 0x01, 0x00, 0x00, 0x00);              // mov eax, 1
    // REX.W C7 form with non-negative imm32 -- mov r32, imm32 (5 bytes)
    // zero-extends to the same 64-bit value as the 7-byte sign-extending form.
    CHECK_BYTES(!check_mov_modrm_imm, 0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00);  // mov rax, 1
    CHECK_BYTES(!check_mov_modrm_imm, 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0x7f);  // mov rax, 0x7fffffff (top imm32 positive)
    // REX.W C7 with negative imm32 -- sign-extension differs from zero-extension; C7 is the shortest form.
    CHECK_BYTES( check_mov_modrm_imm, 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff);  // mov rax, -1
    CHECK_BYTES( check_mov_modrm_imm, 0x48, 0xc7, 0xc0, 0x00, 0x00, 0x00, 0x80);  // mov rax, sign_ext(0x80000000)
    // Memory destination -- no +r form alternative, pass.
    CHECK_BYTES( check_mov_modrm_imm, 0xc7, 0x00, 0x01, 0x00, 0x00, 0x00);        // mov [rax], 1
    // Reg-reg mov has no immediate, pass.
    CHECK_BYTES( check_mov_modrm_imm, 0x89, 0xc3);                                // mov ebx, eax
    // Not a MOV, pass.
    CHECK_BYTES( check_mov_modrm_imm, 0x90);                                      // nop

    // Dispatcher wiring: same instruction, shorter encoding, unconditional.
    // imm 1 (not 0) keeps check_mov_zero quiet.
    static const uint8_t mov_modrm[] = {
        0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,  // mov eax, 1 (C7 /0; B8 saves a byte)
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(mov_modrm, "oversized MOV encoding", 1);
}

static void check_sse_mov_opcode_test(void)
{
    // Legacy 66/F3-prefixed copies -- movaps/movups is one byte shorter.
    CHECK_BYTES(!check_sse_mov_opcode, 0x66, 0x0f, 0x6f, 0xca);              // movdqa xmm1, xmm2
    CHECK_BYTES(!check_sse_mov_opcode, 0x66, 0x0f, 0x6f, 0x08);              // movdqa xmm1, [rax]
    CHECK_BYTES(!check_sse_mov_opcode, 0x66, 0x0f, 0x7f, 0x08);              // movdqa [rax], xmm1 (store)
    CHECK_BYTES(!check_sse_mov_opcode, 0xf3, 0x0f, 0x6f, 0x06);              // movdqu xmm0, [rsi]
    CHECK_BYTES(!check_sse_mov_opcode, 0x66, 0x0f, 0x28, 0xca);              // movapd xmm1, xmm2
    CHECK_BYTES(!check_sse_mov_opcode, 0x66, 0x0f, 0x10, 0x08);              // movupd xmm1, [rax]
    // Already the unprefixed PS forms -- nothing to flag.
    CHECK_BYTES( check_sse_mov_opcode, 0x0f, 0x28, 0xca);                    // movaps xmm1, xmm2
    CHECK_BYTES( check_sse_mov_opcode, 0x0f, 0x10, 0x08);                    // movups xmm1, [rax]
    // VEX/EVEX fold the 66/F3 selector into the prefix's pp bits (and
    // decode to distinct V* iclasses) -- no byte to save.
    CHECK_BYTES( check_sse_mov_opcode, 0xc5, 0xf9, 0x6f, 0xca);              // vmovdqa xmm1, xmm2
    CHECK_BYTES( check_sse_mov_opcode, 0xc5, 0xfe, 0x6f, 0xca);              // vmovdqu ymm1, ymm2
    CHECK_BYTES( check_sse_mov_opcode, 0x62, 0xf1, 0xfd, 0x48, 0x6f, 0xca);  // vmovdqa64 zmm1, zmm2
    // Unprefixed 0F 6F is the MMX movq -- a different iclass, not flagged.
    CHECK_BYTES( check_sse_mov_opcode, 0x0f, 0x6f, 0xca);                    // movq mm1, mm2
    // Not an SSE move at all.
    CHECK_BYTES( check_sse_mov_opcode, 0x89, 0xc8);                          // mov eax, ecx

    // Dispatcher wiring: movaps is the identical copy, unconditional.
    static const uint8_t movdqa_reg[] = {
        0x66, 0x0F, 0x6F, 0xCA,  // movdqa xmm1, xmm2
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(movdqa_reg, "suboptimal SSE MOV opcode", 1);
}

static void check_sse_zero_idiom_test(void)
{
    // 66-prefixed self-XOR zeroing idioms -- xorps is one byte shorter.
    CHECK_BYTES(!check_sse_zero_idiom, 0x66, 0x0f, 0xef, 0xc0);        // pxor xmm0, xmm0
    CHECK_BYTES(!check_sse_zero_idiom, 0x66, 0x0f, 0xef, 0xff);        // pxor xmm7, xmm7
    CHECK_BYTES(!check_sse_zero_idiom, 0x66, 0x45, 0x0f, 0xef, 0xc0);  // pxor xmm8, xmm8 (REX)
    CHECK_BYTES(!check_sse_zero_idiom, 0x66, 0x0f, 0x57, 0xc0);        // xorpd xmm0, xmm0
    // Already the unprefixed form.
    CHECK_BYTES( check_sse_zero_idiom, 0x0f, 0x57, 0xc0);              // xorps xmm0, xmm0
    // Not the self form: a data XOR really executes, and the domain choice
    // can matter on older cores.
    CHECK_BYTES( check_sse_zero_idiom, 0x66, 0x0f, 0xef, 0xc1);        // pxor xmm0, xmm1
    CHECK_BYTES( check_sse_zero_idiom, 0x66, 0x0f, 0x57, 0xc1);        // xorpd xmm0, xmm1
    CHECK_BYTES( check_sse_zero_idiom, 0x66, 0x0f, 0xef, 0x00);        // pxor xmm0, [rax]
    // The prefixless MMX pxor shares the iclass but has no xorps twin.
    CHECK_BYTES( check_sse_zero_idiom, 0x0f, 0xef, 0xc0);              // pxor mm0, mm0
    // VEX/EVEX decode as distinct iclasses, and the 66 rides in the VEX pp
    // bits for free -- no byte to save.
    CHECK_BYTES( check_sse_zero_idiom, 0xc5, 0xf9, 0xef, 0xc0);        // vpxor xmm0, xmm0, xmm0
    CHECK_BYTES( check_sse_zero_idiom, 0xc5, 0xf8, 0x57, 0xc0);        // vxorps xmm0, xmm0, xmm0
    CHECK_BYTES( check_sse_zero_idiom, 0x90);                          // nop

    // Dispatcher: unconditional -- no flag or register gate.
    static const uint8_t pxor_self[] = {
        0x66, 0x0f, 0xef, 0xc0,  // pxor xmm0, xmm0
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(pxor_self, "suboptimal SSE zero idiom", 1);

    static const uint8_t xorpd_self[] = {
        0x66, 0x0f, 0x57, 0xc0,  // xorpd xmm0, xmm0
        0xc3,                    // ret
    };
    ASSERT_FINDINGS(xorpd_self, "suboptimal SSE zero idiom", 1);
}

static void check_oversized_evex_test(void)
{
    // No EVEX-only feature in use -- the VEX re-encoding is 1-2 bytes
    // shorter (renamed integer iclasses map back to their VEX ancestors).
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf1, 0xfd, 0x28, 0x6f, 0xca);              // vmovdqa64 ymm1, ymm2 (-> vmovdqa)
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf1, 0x7d, 0x28, 0xef, 0xca);              // vpxord ymm1, ymm0, ymm2 (-> vpxor)
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf1, 0x7c, 0x28, 0x58, 0xca);              // vaddps ymm1, ymm0, ymm2 (shared iclass)
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf1, 0x7c, 0x08, 0x58, 0x48, 0x04);        // vaddps xmm1, xmm0, [rax+0x40] (disp8*16)
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf1, 0xfe, 0x28, 0x6f, 0x48, 0x02);        // vmovdqu64 ymm1, [rax+0x40] (-> vmovdqu)
    // EVEX-only features block the demotion.
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf1, 0x7c, 0x48, 0x58, 0xca);              // vaddps zmm (512-bit)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf1, 0x7c, 0x29, 0x58, 0xca);              // vaddps ymm1{k1}, ymm0, ymm2 (opmask)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf1, 0x7c, 0x38, 0x58, 0x08);              // vaddps ymm1, ymm0, [rax]{1to8} (broadcast)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf1, 0xff, 0x78, 0x58, 0xca);              // vaddsd {rz-sae} (embedded rounding)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xe1, 0x7c, 0x08, 0x58, 0xc2);              // vaddps xmm16, xmm0, xmm2 (high reg)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf3, 0x7d, 0x28, 0x25, 0xca, 0x96);        // vpternlogd (EVEX-only iclass)
    // The compressed disp8 makes the EVEX form shorter than VEX+disp32.
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf1, 0x7c, 0x08, 0x58, 0x48, 0x10);        // vaddps xmm1, xmm0, [rax+0x100]
    // Already VEX or legacy -- nothing to demote.
    CHECK_BYTES( check_oversized_evex, 0xc5, 0xfc, 0x58, 0xca);                          // vaddps ymm1, ymm0, ymm2 (VEX)
    CHECK_BYTES( check_oversized_evex, 0x0f, 0x58, 0xca);                                // addps xmm1, xmm2 (legacy)
    CHECK_BYTES( check_oversized_evex, 0x90);                                            // nop
    // Families whose VEX spelling is a LATER extension with its own CPUID bit,
    // not the older encoding of the same feature: demoting them would fault on
    // the AVX-512 parts the EVEX form targets. Shorter, and still rejected.
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0xf5, 0x08, 0xb4, 0xc2);              // vpmadd52luq (AVX512_IFMA -> AVX_IFMA)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0xf5, 0x08, 0xb5, 0xc2);              // vpmadd52huq (AVX512_IFMA -> AVX_IFMA)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0xf5, 0x28, 0xb4, 0x1e);              // vpmadd52luq ymm3, ymm1, [rsi] (a libcrypto site)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0x75, 0x08, 0x50, 0xc2);              // vpdpbusd (AVX512_VNNI -> AVX_VNNI)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0x75, 0x08, 0x52, 0xc2);              // vpdpwssd (AVX512_VNNI -> AVX_VNNI)
    CHECK_BYTES( check_oversized_evex, 0x62, 0xf2, 0x7e, 0x08, 0x72, 0xc1);              // vcvtneps2bf16 (AVX512_BF16 -> AVX_NE_CONVERT)
    // VAES is the other direction -- its VEX form predates the EVEX one, so
    // any part running the EVEX encoding runs the VEX one too: still flagged.
    CHECK_BYTES(!check_oversized_evex, 0x62, 0xf2, 0x75, 0x08, 0xdc, 0xc2);              // vaesenc xmm0, xmm1, xmm2 (-> VEX vaesenc)

    // Dispatcher wiring: the VEX re-encoding is identical, unconditional.
    static const uint8_t evex_ymm[] = {
        0x62, 0xF1, 0xFD, 0x28, 0x6F, 0xCA,  // vmovdqa64 ymm1, ymm2 (-> vmovdqa)
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(evex_ymm, "oversized EVEX encoding", 1);
}

static void check_oversized_vex_test(void)
{
    // Three-byte C4 prefix where the two-byte C5 form suffices (opcode map 0F,
    // VEX.W clear, no r8-r15 operand) -- flag.
    CHECK_BYTES(!check_oversized_vex, 0xc4, 0xe1, 0x7d, 0x6f, 0xca);        // vmovdqa ymm1, ymm2 (C4 -> C5)
    CHECK_BYTES(!check_oversized_vex, 0xc4, 0xe1, 0x75, 0xfe, 0xc2);        // vpaddd ymm0, ymm1, ymm2 (C4 -> C5)
    CHECK_BYTES(!check_oversized_vex, 0xc4, 0xe1, 0x7e, 0x6f, 0x08);        // vmovdqu ymm1, [rax] (C4 -> C5)
    // A segment override may precede the VEX prefix; the length math still holds.
    CHECK_BYTES(!check_oversized_vex, 0x64, 0xc4, 0xe1, 0x7e, 0x6f, 0x08);  // vmovdqu ymm1, fs:[rax] (C4 -> C5)
    // Destination is an extended reg (VEX.R only) -- the two-byte form carries
    // R, so it is still reducible.
    CHECK_BYTES(!check_oversized_vex, 0xc4, 0x61, 0x7d, 0x6f, 0xc0);        // vmovdqa ymm8, ymm0 (C4 -> C5)
    // Already the minimal two-byte C5 form -- nothing to flag.
    CHECK_BYTES( check_oversized_vex, 0xc5, 0xfd, 0x6f, 0xca);              // vmovdqa ymm1, ymm2 (C5)
    CHECK_BYTES( check_oversized_vex, 0xc5, 0xfe, 0x6f, 0x08);              // vmovdqu ymm1, [rax] (C5)
    CHECK_BYTES( check_oversized_vex, 0xc5, 0x7d, 0x6f, 0xc0);              // vmovdqa ymm8, ymm0 (C5, VEX.R)
    // Genuinely needs C4: opcode map 0F38 / 0F3A.
    CHECK_BYTES( check_oversized_vex, 0xc4, 0xe2, 0x71, 0x00, 0xc2);        // vpshufb xmm0, xmm1, xmm2 (0F38)
    CHECK_BYTES( check_oversized_vex, 0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b);  // vpermq ymm0, ymm1, 0x1b (0F3A)
    // Genuinely needs C4: VEX.W = 1.
    CHECK_BYTES( check_oversized_vex, 0xc4, 0xe1, 0xf9, 0x6e, 0xc0);        // vmovq xmm0, rax (map 0F, W1)
    // Genuinely needs C4: r8-r15 base/index/rm (VEX.B / VEX.X).
    CHECK_BYTES( check_oversized_vex, 0xc4, 0xc1, 0x7d, 0x6f, 0xc0);        // vmovdqa ymm0, ymm8 (VEX.B)
    CHECK_BYTES( check_oversized_vex, 0xc4, 0xa1, 0x7e, 0x6f, 0x04, 0x00);  // vmovdqu ymm0, [rax+r8] (VEX.X)
    // EVEX and legacy encodings are not VEX -- not flagged here.
    CHECK_BYTES( check_oversized_vex, 0x62, 0xf1, 0xfd, 0x28, 0x6f, 0xca);  // vmovdqa64 ymm1, ymm2 (EVEX)
    CHECK_BYTES( check_oversized_vex, 0x0f, 0x28, 0xca);                    // movaps xmm1, xmm2 (legacy)
    CHECK_BYTES( check_oversized_vex, 0x90);                                // nop

    // Dispatcher wiring: the two-byte prefix encodes the same instruction,
    // unconditional.
    static const uint8_t vex_c4[] = {
        0xC4, 0xE1, 0x7D, 0x6F, 0xCA,  // vmovdqa ymm1, ymm2 (C4 -> C5)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(vex_c4, "oversized VEX encoding", 1);
}

// VPERMILPS/PD x, y, imm with y 0-7 is VSHUFPS/PD x, y, y, imm in the
// two-byte VEX prefix.
static void check_vpermil_shufps_test(void)
{
    CHECK_BYTES_ASM(!check_vpermil_shufps, "vpermilps xmm0, xmm1, 0x1b",
        0xc4, 0xe3, 0x79, 0x04, 0xc1, 0x1b);                            // -> c5 f0 c6 c1 1b
    CHECK_BYTES_ASM(!check_vpermil_shufps, "vpermilpd ymm9, ymm2, 0x5",
        0xc4, 0x63, 0x7d, 0x05, 0xca, 0x05);                            // -> c5 6d c6 ca 05
    CHECK_BYTES_ASM(!check_vpermil_shufps, "vpermilpd xmm7, xmm7, 0x1",
        0xc4, 0xe3, 0x79, 0x05, 0xff, 0x01);
    // A source 8-15 sits in ModRM.rm, which needs VEX.B either way.
    CHECK_BYTES_ASM( check_vpermil_shufps, "vpermilps xmm0, xmm9, 0x1b",
        0xc4, 0xc3, 0x79, 0x04, 0xc1, 0x1b);
    // VSHUFPS has no memory-source form of one operand.
    CHECK_BYTES_ASM( check_vpermil_shufps, "vpermilps xmm0, xmmword ptr [rdi], 0x1b",
        0xc4, 0xe3, 0x79, 0x04, 0x07, 0x1b);
    // The variable form takes its control from a register.
    CHECK_BYTES_ASM( check_vpermil_shufps, "vpermilps xmm0, xmm1, xmm2",
        0xc4, 0xe2, 0x71, 0x0c, 0xc2);
    // EVEX carries masks and zmm, which this does not look at.
    CHECK_BYTES_ASM( check_vpermil_shufps, "vpermilps zmm0, zmm1, 0x1b",
        0x62, 0xf3, 0x7d, 0x48, 0x04, 0xc1, 0x1b);
    // Already VSHUFPS.
    CHECK_BYTES_ASM( check_vpermil_shufps, "vshufps xmm0, xmm1, xmm1, 0x1b",
        0xc5, 0xf0, 0xc6, 0xc1, 0x1b);
}

static void check_vex_operand_order_test(void)
{
    // A commutative operation with its high source in rm: swap the sources.
    CHECK_BYTES_ASM(!check_vex_operand_order, "vpaddd ymm0, ymm1, ymm8",
        0xc4, 0xc1, 0x75, 0xfe, 0xc0);                                  // -> c5 bd fe c1
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x79, 0xef, 0xc1);  // vpxor xmm0, xmm0, xmm9
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x78, 0x54, 0xc2);  // vandps xmm0, xmm0, xmm10
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x79, 0x74, 0xc0);  // vpcmpeqb xmm0, xmm0, xmm8
    // A high destination rides in VEX.R, which the two-byte form carries.
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0x41, 0x75, 0xfe, 0xc0);  // vpaddd ymm8, ymm1, ymm8
    // A copy with its high source in rm: the other-direction opcode.
    CHECK_BYTES_ASM(!check_vex_operand_order, "vmovdqa xmm0, xmm8",
        0xc4, 0xc1, 0x79, 0x6f, 0xc0);                                  // -> c5 79 7f c0
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x7a, 0x6f, 0xc1);  // vmovdqu xmm0, xmm9
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x78, 0x28, 0xc0);  // vmovaps xmm0, xmm8
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x79, 0x10, 0xc0);  // vmovupd xmm0, xmm8
    CHECK_BYTES(!check_vex_operand_order, 0xc4, 0xc1, 0x7a, 0x7e, 0xc0);  // vmovq xmm0, xmm8 (F3 7E -> 66 D6)
    // ... or the store form with its high destination in rm (-> load form).
    CHECK_BYTES_ASM(!check_vex_operand_order, "vmovaps ymm8, ymm0",
        0xc4, 0xc1, 0x7c, 0x29, 0xc0);                                  // -> c5 7c 28 c0

    // Both sources high: one stays in rm whichever order.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0x41, 0x35, 0xfe, 0xc0);  // vpaddd ymm8, ymm9, ymm8
    // Not commutative.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x75, 0xfa, 0xc0);  // vpsubd ymm0, ymm1, ymm8
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x71, 0xdf, 0xc0);  // vpandn xmm0, xmm1, xmm8
    // FP add commutes except in which NaN payload it returns.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x74, 0x58, 0xc0);  // vaddps ymm0, ymm1, ymm8
    // A scalar merge takes its upper lanes from the first source.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x72, 0x10, 0xc0);  // vmovss xmm0, xmm1, xmm8
    // A copy between two high registers, or between unlike register files.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0x41, 0x79, 0x6f, 0xc0);  // vmovdqa xmm8, xmm8
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x79, 0x6e, 0xc0);  // vmovd xmm0, r8d
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x79, 0xd7, 0xc0);  // vpmovmskb eax, xmm8
    // VEX.B extends a base register: no reordering frees it.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x79, 0x6f, 0x00);  // vmovdqa xmm0, [r8]
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0x71, 0xfe, 0x00);  // vpaddd xmm0, xmm1, [r8]
    // The three-byte form for other reasons: map 0F38, W1.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc2, 0x75, 0x40, 0xc0);  // vpmulld ymm0, ymm1, ymm8
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xc1, 0xf9, 0x6e, 0xc0);  // vmovq xmm0, r8
    // VEX.B clear is check_oversized_vex's case, and C5 is already short.
    CHECK_BYTES( check_vex_operand_order, 0xc4, 0xe1, 0x75, 0xfe, 0xc2);  // vpaddd ymm0, ymm1, ymm2 (C4)
    CHECK_BYTES( check_vex_operand_order, 0xc5, 0xbd, 0xfe, 0xc1);        // vpaddd ymm0, ymm8, ymm1
    CHECK_BYTES( check_vex_operand_order, 0x62, 0xd1, 0x75, 0x28, 0xfe, 0xc0);  // vpaddd ymm0, ymm1, ymm8 (EVEX)
    CHECK_BYTES( check_vex_operand_order, 0x66, 0x41, 0x0f, 0xfe, 0xc0);  // paddd xmm0, xmm8 (legacy)
    CHECK_BYTES( check_vex_operand_order, 0x90);                          // nop

    // Dispatcher wiring: unconditional, and never alongside the oversized VEX
    // finding.
    static const uint8_t swap[] = {
        0xc4, 0xc1, 0x75, 0xfe, 0xc0,  // vpaddd ymm0, ymm1, ymm8
        0xc4, 0xc1, 0x79, 0x6f, 0xc0,  // vmovdqa xmm0, xmm8
        0xc3,                          // ret
    };
    ASSERT_FINDINGS(swap, "suboptimal VEX operand order", 2);
}

// Flag-liveness gating: check_instructions should suppress findings whose
// suggested replacement would clobber a flag that's read downstream. These
// tests construct two-or-three instruction sequences and assert the
// dispatcher's response.
static void check_flag_liveness_test(void)
{
    // mov eax, 0 ; ret -- ret is a flag-killing terminator, finding fires.
    static const uint8_t mov_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS(mov_ret, "suboptimal MOV zero", 1);

    // mov eax, 0 ; je +0 -- JE reads ZF which xor would clobber, suppress.
    static const uint8_t mov_je[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0x74, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(mov_je, "suboptimal MOV zero", 0);

    // mov eax, 0 ; mov ebx, 1 ; ret -- intermediate MOV doesn't touch
    // flags, RET kills them, finding fires.
    static const uint8_t mov_mov_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xBB, 0x01, 0x00, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS(mov_mov_ret, "suboptimal MOV zero", 1);

    // mov eax, 0 ; add ebx, 2 ; ret -- ADD overwrites all arith flags
    // before any reader, finding fires. (imm 2, not 1, so the ADD is not
    // itself an inc/dec candidate.)
    static const uint8_t mov_add_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0x83, 0xC3, 0x02,
        0xC3,
    };
    ASSERT_FINDINGS(mov_add_ret, "suboptimal MOV zero", 1);

    // imul eax, eax, 4 ; jo +0 -- JO reads OF, LEA/SHL wouldn't produce
    // the same OF, suppress.
    static const uint8_t imul_jo[] = {
        0x6B, 0xC0, 0x04,
        0x70, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(imul_jo, "suboptimal IMUL constant", 0);

    // imul eax, eax, 4 ; add ebx, 2 ; ret -- CF/OF overwritten by ADD
    // before any reader, finding fires. (imm 2 so the ADD is not an
    // inc/dec candidate.)
    static const uint8_t imul_add_ret[] = {
        0x6B, 0xC0, 0x04,
        0x83, 0xC3, 0x02,
        0xC3,
    };
    ASSERT_FINDINGS(imul_add_ret, "suboptimal IMUL constant", 1);

    // and eax, 0xff ; jz +0 -- ZF is live, and the movzbl rewrite would drop
    // it, so suppress. (A genuine low-byte mask, not the all-ones no-op, which
    // check_and_minus_one handles flag-exactly and so does not gate.)
    static const uint8_t and_jz[] = {
        0x25, 0xFF, 0x00, 0x00, 0x00,
        0x74, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(and_jz, "suboptimal AND immediate", 0);

    // and eax, 0xff ; mov ebx, ecx ; ret -- MOV transparent, RET kills,
    // finding fires.
    static const uint8_t and_mov_ret[] = {
        0x25, 0xFF, 0x00, 0x00, 0x00,
        0x89, 0xCB,
        0xC3,
    };
    ASSERT_FINDINGS(and_mov_ret, "suboptimal AND immediate", 1);

    // mov eax, 0 alone at end of buffer -- we don't know what comes next,
    // conservative LIVE, suppress.
    static const uint8_t mov_alone[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
    };
    ASSERT_FINDINGS(mov_alone, "suboptimal MOV zero", 0);

    // mov eax, 0 ; call rel32 -- CALL clobbers caller-save flags via the
    // callee; we don't trace into it, conservative LIVE, suppress.
    static const uint8_t mov_call[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
    };
    ASSERT_FINDINGS(mov_call, "suboptimal MOV zero", 0);

    // mov eax, 0 ; cmove ebx, ecx ; ret -- CMOV reads ZF, suppress.
    // This is the original CMOV false positive from issue #7.
    static const uint8_t mov_cmove[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0x0F, 0x44, 0xD9,
        0xC3,
    };
    ASSERT_FINDINGS(mov_cmove, "suboptimal MOV zero", 0);

    // redundant ADD/SUB zero is NOT flag-gated: test reg, reg reproduces the
    // flags exactly, so flag liveness never suppresses it -- here it fires
    // straight into the flag-reading je. It IS register-gated in its 32-bit
    // form (the add zero-extends, test does not), which the mov ebx, ecx
    // satisfies backward: the upper bits are already zero, so the add changes
    // nothing even though the je blocks the forward walk.
    static const uint8_t addzero_je[] = {
        0x89, 0xCB,        // mov ebx, ecx (already zero-extends rbx)
        0x83, 0xC3, 0x00,  // add ebx, 0
        0x74, 0x01,        // je +1 (reads the flags; upper-32 walk blocked)
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(addzero_je, "redundant ADD/SUB zero", 1);

    // add ebx, 0 ; ret -- flags dead, but rbx's upper bits are conservatively
    // live at RET (the value can escape as a callee-saved register), so the
    // 32-bit form is suppressed.
    static const uint8_t addzero_ret[] = {
        0x83, 0xC3, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS(addzero_ret, "redundant ADD/SUB zero", 0);

    // add rbx, 0 ; ret -- the 64-bit form is a full-width identity write with
    // no upper-bit concern: fires.
    static const uint8_t addzero64_ret[] = {
        0x48, 0x83, 0xC3, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS(addzero64_ret, "redundant ADD/SUB zero", 1);

    // add ebx, 0 ; mov ebx, ecx -- the following 32-bit write redefines the
    // upper bits before any read: fires.
    static const uint8_t addzero_kill[] = {
        0x83, 0xC3, 0x00,
        0x89, 0xCB,
    };
    ASSERT_FINDINGS(addzero_kill, "redundant ADD/SUB zero", 1);

    // add eax, 1 ; ret -- CF dead at ret, inc eax is valid, finding fires.
    static const uint8_t addone_ret[] = {
        0x83, 0xC0, 0x01,
        0xC3,
    };
    ASSERT_FINDINGS(addone_ret, "oversized ADD/SUB one", 1);

    // add eax, 1 ; jc +0 -- JC reads CF, which inc would not set, suppress.
    static const uint8_t addone_jc[] = {
        0x83, 0xC0, 0x01,
        0x72, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(addone_jc, "oversized ADD/SUB one", 0);

    // add eax, 1 ; add ecx, 2 ; ret -- the second ADD overwrites CF before
    // any reader (and imm 2 is not itself a candidate), finding fires once.
    static const uint8_t addone_add_ret[] = {
        0x83, 0xC0, 0x01,
        0x83, 0xC1, 0x02,
        0xC3,
    };
    ASSERT_FINDINGS(addone_add_ret, "oversized ADD/SUB one", 1);

    // sub dword [rbx+0x10], 1 ; ret -- memory destination: CF dead at ret,
    // dec dword [rbx+0x10] is one byte shorter, finding fires.
    static const uint8_t subonemem_ret[] = {
        0x83, 0x6B, 0x10, 0x01,
        0xC3,
    };
    ASSERT_FINDINGS(subonemem_ret, "oversized ADD/SUB one", 1);

    // sub dword [rbx+0x10], 1 ; jc +0 -- CF may be read, suppress.
    static const uint8_t subonemem_jc[] = {
        0x83, 0x6B, 0x10, 0x01,
        0x72, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(subonemem_jc, "oversized ADD/SUB one", 0);

    // test ebx, 1 ; jne +0 ; ret -- the oversized-TEST finding is
    // flag-exact (mask within the low seven bits), so it fires even
    // though a conditional branch immediately consumes the flags.
    static const uint8_t testnarrow_jne[] = {
        0xF7, 0xC3, 0x01, 0x00, 0x00, 0x00,  // test ebx, 1
        0x75, 0x00,                          // jne +0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_AMONG(testnarrow_jne, "oversized TEST immediate", 1, 2);

    // test ebx, 0x80 ; jne +0 ; ret -- bit 7 in the mask would change how
    // SF is computed; not flagged at all.
    static const uint8_t testbit7_jne[] = {
        0xF7, 0xC3, 0x80, 0x00, 0x00, 0x00,  // test ebx, 0x80
        0x75, 0x00,                          // jne +0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_AMONG(testbit7_jne, "oversized TEST immediate", 0, 1);

    // test eax, 0x300 ; jz -- a mask within bits 15:8 fits TEST AH, 3.
    // PF differs between the widths, and both successors of the JZ
    // overwrite it before anything reads it.
    static const uint8_t testhigh_jz[] = {
        0xA9, 0x00, 0x03, 0x00, 0x00,          // test eax, 0x300
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_jz, "oversized TEST immediate", 1);

    // The REX.W form of another legacy register: TEST BH, 0x40.
    static const uint8_t testhigh_rbx_jz[] = {
        0x48, 0xF7, 0xC3, 0x00, 0x40, 0x00, 0x00, // test rbx, 0x4000
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_rbx_jz, "oversized TEST immediate", 1);

    // ESI has no high-byte name.
    static const uint8_t testhigh_esi_jz[] = {
        0xF7, 0xC6, 0x00, 0x03, 0x00, 0x00,    // test esi, 0x300
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_esi_jz, "oversized TEST immediate", 0);

    // A mask reaching bit 16 is not confined to the byte.
    static const uint8_t testhigh_wide_mask[] = {
        0xA9, 0x00, 0x03, 0x01, 0x00,          // test eax, 0x10300
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_wide_mask, "oversized TEST immediate", 0);

    // A JP reads the PF the narrow form computes differently.
    static const uint8_t testhigh_jp[] = {
        0xA9, 0x00, 0x03, 0x00, 0x00,          // test eax, 0x300
        0x7A, 0x03,                            // jp +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_jp, "oversized TEST immediate", 0);

    // Bit 15 in a 32-bit mask: the wide SF is clear, the narrow one is
    // not, and a JS reads it.
    static const uint8_t testhigh_bit15_js[] = {
        0xA9, 0x00, 0x80, 0x00, 0x00,          // test eax, 0x8000
        0x78, 0x03,                            // js +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_bit15_js, "oversized TEST immediate", 0);

    // ...and a JZ does not.
    static const uint8_t testhigh_bit15_jz[] = {
        0xA9, 0x00, 0x80, 0x00, 0x00,          // test eax, 0x8000
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x31, 0xD2,                            // xor edx, edx
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_bit15_jz, "oversized TEST immediate", 1);

    // PF read on the taken path only.
    static const uint8_t testhigh_setp_on_target[] = {
        0xA9, 0x00, 0x03, 0x00, 0x00,          // test eax, 0x300
        0x74, 0x03,                            // jz +3
        0x31, 0xC9,                            // xor ecx, ecx
        0xC3,                                  // ret
        0x0F, 0x9A, 0xC2,                      // setp dl
        0xC3,                                  // ret
    };
    ASSERT_FINDINGS(testhigh_setp_on_target, "oversized TEST immediate", 0);

    // The fall-through runs off the buffer: unknown, so live.
    static const uint8_t testhigh_live_off_end[] = {
        0xA9, 0x00, 0x03, 0x00, 0x00,          // test eax, 0x300
        0x74, 0x01,                            // jz +1
        0x90,                                  // nop
    };
    ASSERT_FINDINGS(testhigh_live_off_end, "oversized TEST immediate", 0);
}

// Instruction-flavor corners for flag liveness: pin the analyzer's handling
// of "undefined" flag writes, partial flag writers, flag-only readers, the
// MAX_LOOKAHEAD bound, and trap-style terminators.
static void check_flag_liveness_corners_test(void)
{
    // IDIV leaves all arith flags "undefined" per Intel SDM. The analyzer
    // treats undefined as written (the original value is destroyed), so
    // mov_zero's concern set empties and the finding fires.
    static const uint8_t mov_idiv_ret[] = {
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0xF7, 0xFB,                    // idiv ebx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(mov_idiv_ret, "suboptimal MOV zero", 1);

    // INC writes OF/SF/ZF/AF/PF but not CF. The CF from add eax, 0x80 stays
    // live through INC and gets consumed by ADC -- suppress.
    static const uint8_t add_inc_adc[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xFF, 0xC3,                    // inc ebx
        0x11, 0xD1,                    // adc ecx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(add_inc_adc, "oversized ADD/SUB 128", 0);

    // Same shape but the second ADD (not ADC) overwrites CF before any
    // reader, so the oversized_add128 finding fires.
    static const uint8_t add_inc_add[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xFF, 0xC3,                    // inc ebx
        0x83, 0xC1, 0x02,              // add ecx, 2 (imm != 1, not an inc candidate)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(add_inc_add, "oversized ADD/SUB 128", 1);

    // SETcc reads a status flag and writes a byte register; treated as a
    // flag reader by the analyzer.
    static const uint8_t mov_sete_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0x0F, 0x94, 0xC3,              // sete bl   (reads ZF)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(mov_sete_ret, "suboptimal MOV zero", 0);

    // 16-instruction lookahead bound: 16 transparent NOPs exhaust the
    // budget before RET, so the analyzer returns LIVE conservatively.
    static const uint8_t mov_16nops_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xC3,                          // ret (beyond the bound)
    };
    ASSERT_FINDINGS(mov_16nops_ret, "suboptimal MOV zero", 0);

    // Same shape with 15 NOPs: RET is the 16th instruction, reached as the
    // last iteration, DEAD -> fire.
    static const uint8_t mov_15nops_ret[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xC3,
    };
    ASSERT_FINDINGS(mov_15nops_ret, "suboptimal MOV zero", 1);

    // INT3 carries XED_CATEGORY_INTERRUPT; analyzer bails LIVE.
    static const uint8_t mov_int3[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0xCC,                          // int3
    };
    ASSERT_FINDINGS(mov_int3, "suboptimal MOV zero", 0);

    // UD2 isn't a recognized control transfer; the analyzer steps through
    // it and runs out of buffer (-> LIVE). If a future change treats UD2
    // as a terminator (it's overwhelmingly used as an unreachable marker
    // by compilers), this assertion flips to 1.
    static const uint8_t mov_ud2[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0x0F, 0x0B,                    // ud2
    };
    ASSERT_FINDINGS(mov_ud2, "suboptimal MOV zero", 0);

    // sysexit (XED_CATEGORY_SYSRET) returns to user mode carrying the flags
    // -- it writes none -- so the analyzer must treat it as a control
    // transfer (LIVE) and not walk past it to the non-successor add. Before
    // the SYSRET case was added this wrongly fired.
    static const uint8_t mov_sysexit[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00,  // mov eax, 0
        0x0F, 0x35,                    // sysexit
        0x83, 0xC3, 0x02,              // add ebx, 2 (imm != 1, not an inc candidate)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(mov_sysexit, "suboptimal MOV zero", 0);

    // A shift by CL writes its flags only when the masked runtime count is
    // nonzero (XED may_write), so it must not retire a concern: with cl == 0
    // the JC reads the ADD's CF, which the negated SUB -128 rewrite inverts
    // -- suppress.
    static const uint8_t add128_shlcl_jc[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xD3, 0xE3,                    // shl ebx, cl (conditional flag write)
        0x72, 0x01,                    // jc +1 (reads CF)
        0x90,                    // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(add128_shlcl_jc, "oversized ADD/SUB 128", 0);

    // Same shape with an immediate count: the flag write is unconditional,
    // CF dies at the shift, finding fires.
    static const uint8_t add128_shlimm_jc[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xC1, 0xE3, 0x02,              // shl ebx, 2 (unconditional flag write)
        0x72, 0x01,                    // jc +1
        0x90,                    // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(add128_shlimm_jc, "oversized ADD/SUB 128", 1);

    // REPE CMPSB compares zero times when RCX == 0, leaving the flags
    // untouched -- another conditional writer, suppress.
    static const uint8_t add128_repecmps_jc[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xF3, 0xA6,                    // repe cmpsb (conditional flag write)
        0x72, 0x01,                    // jc +1
        0x90,                    // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(add128_repecmps_jc, "oversized ADD/SUB 128", 0);

    // A conditional writer keeps the concern live but does not stop the
    // walk: a later unconditional writer still retires it and the finding
    // fires.
    static const uint8_t add128_shlcl_add_ret[] = {
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80
        0xD3, 0xE3,                    // shl ebx, cl (conditional flag write)
        0x83, 0xC1, 0x02,              // add ecx, 2 (kills CF; imm != 1)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(add128_shlcl_add_ret, "oversized ADD/SUB 128", 1);
}

// Register-liveness gating: mov r32, r32 (e.g. mov eax, eax) is a no-op only in
// its low 32 bits -- it also zero-extends into the upper 32 bits of the
// enclosing 64-bit register. check_instructions flags it as redundant only when
// that zero-extension is dead: bits 63-32 are redefined before any reader.
// These sequences pin the dispatcher's reg_upper32_live_after gate. The
// 8/16/64-bit same-register forms have no upper bits to disturb and fire
// regardless of what follows.
static void check_reg_liveness_test(void)
{
    // mov eax, eax ; mov eax, ecx -- the second write zero-extends eax again,
    // killing the first's upper bits before any read: redundant, flag it.
    static const uint8_t moveax_kill[] = {
        0x89, 0xC0,        // mov eax, eax
        0x89, 0xC8,        // mov eax, ecx
    };
    ASSERT_FINDINGS(moveax_kill, "redundant MOV reg, reg", 1);

    // mov eax, eax ; add eax, 5 -- add rewrites eax (zero-extending), so the
    // upper bits are dead; it reads only eax's low half. (imm 5, not an
    // inc/dec candidate.) Flag.
    static const uint8_t moveax_add[] = {
        0x89, 0xC0,        // mov eax, eax
        0x83, 0xC0, 0x05,  // add eax, 5
    };
    ASSERT_FINDINGS(moveax_add, "redundant MOV reg, reg", 1);

    // mov eax, eax ; ret -- RET may expose eax/rax as a return value, so the
    // walk is conservatively LIVE at RET (unlike flags): suppress.
    static const uint8_t moveax_ret[] = {
        0x89, 0xC0,
        0xC3,
    };
    ASSERT_FINDINGS(moveax_ret, "redundant MOV reg, reg", 0);

    // mov eax, eax ; mov [rbx], rax -- the store reads the full rax, observing
    // bits 63-32, so the zero-extension is live: suppress.
    static const uint8_t moveax_store_rax[] = {
        0x89, 0xC0,              // mov eax, eax
        0x48, 0x89, 0x03,        // mov [rbx], rax
    };
    ASSERT_FINDINGS(moveax_store_rax, "redundant MOV reg, reg", 0);

    // mov eax, eax ; add rcx, rax -- add reads the full rax (upper bits live);
    // its destination is a different register, so it does not kill eax first.
    // Suppress.
    static const uint8_t moveax_read_rax[] = {
        0x89, 0xC0,              // mov eax, eax
        0x48, 0x01, 0xC1,        // add rcx, rax
    };
    ASSERT_FINDINGS(moveax_read_rax, "redundant MOV reg, reg", 0);

    // mov eax, eax ; mov ecx, [rax] -- rax used as a memory base is a read of
    // the full 64-bit register: upper bits live, suppress.
    static const uint8_t moveax_base_rax[] = {
        0x89, 0xC0,              // mov eax, eax
        0x8B, 0x08,              // mov ecx, [rax]
    };
    ASSERT_FINDINGS(moveax_base_rax, "redundant MOV reg, reg", 0);

    // mov eax, eax ; je +0 -- a conditional branch we cannot follow keeps the
    // upper bits conservatively live, suppress.
    static const uint8_t moveax_je[] = {
        0x89, 0xC0,
        0x74, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(moveax_je, "redundant MOV reg, reg", 0);

    // mov eax, eax ; cmove eax, ecx -- CMOV is a conditional write, excluded
    // from the kill whitelist: the old upper bits can survive a not-taken move,
    // so it is not a redefinition. No later kill, so suppress.
    static const uint8_t moveax_cmov[] = {
        0x89, 0xC0,              // mov eax, eax
        0x0F, 0x44, 0xC1,        // cmove eax, ecx
    };
    ASSERT_FINDINGS(moveax_cmov, "redundant MOV reg, reg", 0);

    // mov eax, eax ; lzcnt eax, eax -- V8's Math.clz32 of a truncated
    // double. LZCNT reads only eax and always writes a defined 32-bit count
    // (32 for a zero source), zero-extending: the MOV is redundant. POPCNT
    // likewise.
    static const uint8_t moveax_lzcnt[] = {
        0x89, 0xC0,              // mov eax, eax
        0xF3, 0x0F, 0xBD, 0xC0,  // lzcnt eax, eax
    };
    ASSERT_FINDINGS(moveax_lzcnt, "redundant MOV reg, reg", 1);
    static const uint8_t moveax_popcnt[] = {
        0x89, 0xC0,              // mov eax, eax
        0xF3, 0x0F, 0xB8, 0xC1,  // popcnt eax, ecx
    };
    ASSERT_FINDINGS(moveax_popcnt, "redundant MOV reg, reg", 1);

    // mov eax, eax ; tzcnt eax, eax -- not a kill: the encoding is REP BSF,
    // which GCC emits for __builtin_ctz on any target, and a core without
    // BMI1 runs it as BSF, leaving the destination unwritten for a zero
    // source. Suppress.
    static const uint8_t moveax_tzcnt[] = {
        0x89, 0xC0,              // mov eax, eax
        0xF3, 0x0F, 0xBC, 0xC0,  // tzcnt eax, eax
    };
    ASSERT_FINDINGS(moveax_tzcnt, "redundant MOV reg, reg", 0);

    // mov eax, eax alone at end of buffer -- unknown successor, conservative
    // LIVE, suppress.
    static const uint8_t moveax_alone[] = {
        0x89, 0xC0,
    };
    ASSERT_FINDINGS(moveax_alone, "redundant MOV reg, reg", 0);

    // The non-32-bit same-register forms are pure no-ops with no upper-bit
    // concern, flagged regardless of a downstream reader: mov rax, rax ; je +0.
    static const uint8_t movrax_je[] = {
        0x48, 0x89, 0xC0,       // mov rax, rax
        0x74, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(movrax_je, "redundant MOV reg, reg", 1);

    // mov al, al ; je +0 -- 8-bit no-op, likewise unconditional.
    static const uint8_t moval_je[] = {
        0x88, 0xC0,             // mov al, al
        0x74, 0x01,
        0x90,  // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(moval_je, "redundant MOV reg, reg", 1);
}

// The backward half of check_mov_self's gate: mov r32, r32 is redundant not
// only when its zero-extension is dead downstream but also when the immediately
// preceding instruction already zeroed bits 63:32 with an unconditional 32-bit
// write -- then the mov changes nothing regardless of any downstream read.
// These pin writes_zero_extended_32.
static void check_zero_extend_mov_self_test(void)
{
    // add eax, ebx ; mov eax, eax ; mov [rbx], rax -- the store reads rax, so
    // the zero-extension is live downstream, yet add eax, ebx already zeroed
    // bits 63:32: the mov changes nothing and is flagged.
    static const uint8_t add_movself_store[] = {
        0x01, 0xD8,        // add eax, ebx
        0x89, 0xC0,        // mov eax, eax
        0x48, 0x89, 0x03,  // mov [rbx], rax
    };
    ASSERT_FINDINGS(add_movself_store, "redundant MOV reg, reg", 1);

    // add eax, ebx ; mov eax, eax ; ret -- rax may be a return value (upper half
    // conservatively live at RET), but the prior write already zeroed it: flag.
    static const uint8_t add_movself_ret[] = {
        0x01, 0xD8,        // add eax, ebx
        0x89, 0xC0,        // mov eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_movself_ret, "redundant MOV reg, reg", 1);

    // movzx eax, bl ; mov eax, eax -- movzx zero-extended eax, so the following
    // mov is redundant even at end of buffer, where the upper half is otherwise
    // conservatively live.
    static const uint8_t movzx_movself[] = {
        0x0F, 0xB6, 0xC3,  // movzx eax, bl
        0x89, 0xC0,        // mov eax, eax
    };
    ASSERT_FINDINGS(movzx_movself, "redundant MOV reg, reg", 1);

    // add rax, rbx ; mov eax, eax ; mov [rbx], rax -- the prior write is 64-bit,
    // so bits 63:32 are arbitrary, not zero; mov eax, eax clears them and the
    // store observes the difference: not redundant.
    static const uint8_t add64_movself_store[] = {
        0x48, 0x01, 0xD8,  // add rax, rbx
        0x89, 0xC0,        // mov eax, eax
        0x48, 0x89, 0x03,  // mov [rbx], rax
    };
    ASSERT_FINDINGS(add64_movself_store, "redundant MOV reg, reg", 0);

    // cmove eax, ecx ; mov eax, eax ; mov [rbx], rax -- CMOV writes eax only
    // conditionally, so it does not guarantee bits 63:32 are zero; with the
    // store reading rax the mov is not provably redundant: suppress.
    static const uint8_t cmov_movself_store[] = {
        0x0F, 0x44, 0xC1,  // cmove eax, ecx
        0x89, 0xC0,        // mov eax, eax
        0x48, 0x89, 0x03,  // mov [rbx], rax
    };
    ASSERT_FINDINGS(cmov_movself_store, "redundant MOV reg, reg", 0);

    // The escape holds only when every path runs through the zero-extending
    // predecessor: a direct edge onto the mov itself (from the dead je after
    // the ret) arrives with unknown upper bits, so with the store keeping
    // them live the finding is suppressed despite the escape.
    static const uint8_t edge_on_movself[] = {
        0x89, 0xCB,        // 0: mov ebx, ecx (zero-extends rbx)
        0x89, 0xDB,        // 2: mov ebx, ebx  <- branch target
        0x48, 0x89, 0x18,  // 4: mov [rax], rbx (upper half live)
        0xC3,              // 7: ret
        0x74, 0xF8,        // 8: je 2
    };
    ASSERT_FINDINGS(edge_on_movself, "redundant MOV reg, reg", 0);
}

// The other 32-bit identity operations -- and reg, -1 / or reg, reg /
// or-xor reg, 0 / shl reg, 0 (add reg, 0 is pinned alongside the flag tests)
// -- share check_mov_self's register gate: their rewrite is a non-writing test
// or outright removal, dropping the 32-bit form's incidental zero-extension,
// so the dispatcher suppresses that form while bits 63:32 may be live, with
// the same backward escape when the preceding instruction already zeroed
// them. Other widths fire unconditionally. Hardware zero-extends even for the
// count-0 shift, so it is gated alike.
static void check_upper32_identity_gate_test(void)
{
    // movabs rax, 2^32 ; and eax, -1 ; mov rdx, rax ; ret -- GCC's fused
    // zero-extend-and-test shape: the full-register read observes the
    // zero-extension a test rewrite would drop. Suppress.
    static const uint8_t and_m1_upper_read[] = {
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x83, 0xE0, 0xFF,        // and eax, -1
        0x48, 0x89, 0xC2,        // mov rdx, rax
        0xC3,
    };
    ASSERT_FINDINGS(and_m1_upper_read, "redundant AND immediate", 0);

    // and eax, -1 ; mov eax, ecx -- the following 32-bit write redefines the
    // upper bits before any read: fires.
    static const uint8_t and_m1_kill[] = {
        0x83, 0xE0, 0xFF,        // and eax, -1
        0x89, 0xC8,              // mov eax, ecx
    };
    ASSERT_FINDINGS(and_m1_kill, "redundant AND immediate", 1);

    // mov ebx, [rsi] ; or ebx, ebx ; je +0 -- the classic flag-test idiom:
    // the load already zero-extended rbx, so the backward escape fires the
    // finding even though the je blocks the forward walk.
    static const uint8_t or_self_after_load[] = {
        0x8B, 0x1E,              // mov ebx, [rsi]
        0x09, 0xDB,              // or ebx, ebx
        0x74, 0x01,              // je +1
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(or_self_after_load, "suboptimal OR/AND reg, reg", 1);

    // or ebx, ebx ; je +0 -- cold rbx: nothing proves the upper bits dead or
    // already zero, so the 32-bit form is suppressed.
    static const uint8_t or_self_cold[] = {
        0x09, 0xDB,              // or ebx, ebx
        0x74, 0x01,              // je +1
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(or_self_cold, "suboptimal OR/AND reg, reg", 0);

    // or rbx, rbx ; je +0 -- the 64-bit form is a full-width identity write;
    // the rewrite drops nothing: fires.
    static const uint8_t or_self_64[] = {
        0x48, 0x09, 0xDB,        // or rbx, rbx
        0x74, 0x01,              // je +1
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(or_self_64, "suboptimal OR/AND reg, reg", 1);

    // xor ebx, 0 ; mov ebx, ecx -- killed upper bits: fires.
    static const uint8_t xor_zero_kill[] = {
        0x83, 0xF3, 0x00,        // xor ebx, 0
        0x89, 0xCB,              // mov ebx, ecx
    };
    ASSERT_FINDINGS(xor_zero_kill, "redundant OR/XOR zero", 1);

    // xor ebx, 0 ; ret -- conservative at RET: suppress.
    static const uint8_t xor_zero_ret[] = {
        0x83, 0xF3, 0x00,        // xor ebx, 0
        0xC3,
    };
    ASSERT_FINDINGS(xor_zero_ret, "redundant OR/XOR zero", 0);

    // movabs rax, 2^32 ; shl eax, 0 ; mov rdx, rax ; ret -- count-0 shifts
    // zero-extend on real hardware, so removal is gated like the others:
    // suppress while the upper bits are read.
    static const uint8_t shl_zero_upper_read[] = {
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0xC1, 0xE0, 0x00,        // shl eax, 0
        0x48, 0x89, 0xC2,        // mov rdx, rax
        0xC3,
    };
    ASSERT_FINDINGS(shl_zero_upper_read, "redundant shift/rotate by zero", 0);

    // shl eax, 0 ; mov eax, ebx -- killed: fires.
    static const uint8_t shl_zero_kill[] = {
        0xC1, 0xE0, 0x00,        // shl eax, 0
        0x89, 0xD8,              // mov eax, ebx
    };
    ASSERT_FINDINGS(shl_zero_kill, "redundant shift/rotate by zero", 1);

    // The 64- and 8-bit forms have no upper-32 concern: fire even at ret.
    static const uint8_t shl_zero_64[] = {
        0x48, 0xC1, 0xE0, 0x00,  // shl rax, 0
        0xC3,
    };
    ASSERT_FINDINGS(shl_zero_64, "redundant shift/rotate by zero", 1);
    static const uint8_t shl_zero_8[] = {
        0xC0, 0xE0, 0x00,        // shl al, 0
        0xC3,
    };
    ASSERT_FINDINGS(shl_zero_8, "redundant shift/rotate by zero", 1);

    // shl dword [rax], 0 ; ret -- a memory destination is excluded by the
    // check itself: removal would delete a memory access, observable through
    // faults, MMIO side effects, and its racing write-back regardless of the
    // unchanged value. (The hook's GPR test never mattered here beyond not
    // crashing on the suppressed RFLAGS in the REG0 slot.)
    static const uint8_t shl_zero_mem[] = {
        0xC1, 0x20, 0x00,        // shl dword [rax], 0
        0xC3,
    };
    ASSERT_FINDINGS(shl_zero_mem, "redundant shift/rotate by zero", 0);
}

// Backward peephole: an in-place movzx/movsx/movsxd re-establishing bits the
// immediately preceding extension already provided is a pure no-op --
// removable with no liveness gate, since neither instruction touches flags
// and every written bit already holds its value. The one rejection is a
// direct edge onto the re-extension, a path that skips the producer.
static void check_redundant_reextension_test(void)
{
    // movzx eax, byte [rsi] ; movzx eax, al -- bits 8-63 already zero: fires.
    static const uint8_t zx_after_load[] = {
        0x0F, 0xB6, 0x06,        // movzx eax, byte [rsi]
        0x0F, 0xB6, 0xC0,        // movzx eax, al
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(zx_after_load, "redundant re-extension", 1);

    // Register-source producer: movzx eax, bl ; movzx eax, al.
    static const uint8_t zx_after_zx[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x0F, 0xB6, 0xC0,        // movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(zx_after_zx, "redundant re-extension", 1);

    // A wider in-place re-extension is covered too: bits 16-63 are already
    // zero because bits 8-63 are.
    static const uint8_t zx16_after_zx8[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x0F, 0xB7, 0xC0,        // movzx eax, ax
        0xC3,
    };
    ASSERT_FINDINGS(zx16_after_zx8, "redundant re-extension", 1);

    // A 16-bit consumer needs only bits 8-15, which any wider producer set.
    static const uint8_t zx16dest_after_zx[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x66, 0x0F, 0xB6, 0xC0,  // movzx ax, al
        0xC3,
    };
    ASSERT_FINDINGS(zx16dest_after_zx, "redundant re-extension", 1);

    // Sign twins: movsx rax, bl ; movsx rax, al (bits 8-63 already the sign),
    // and movsx rcx, bl ; movsxd rcx, ecx (bits 32-63 already the sign).
    static const uint8_t sx_after_sx64[] = {
        0x48, 0x0F, 0xBE, 0xC3,  // movsx rax, bl
        0x48, 0x0F, 0xBE, 0xC0,  // movsx rax, al
        0xC3,
    };
    ASSERT_FINDINGS(sx_after_sx64, "redundant re-extension", 1);
    static const uint8_t sxd_after_sx64[] = {
        0x48, 0x0F, 0xBE, 0xCB,  // movsx rcx, bl
        0x48, 0x63, 0xC9,        // movsxd rcx, ecx
        0xC3,
    };
    ASSERT_FINDINGS(sxd_after_sx64, "redundant re-extension", 1);

    // Kind mismatch: after a zero-extension, movsx would sign-fill bits the
    // producer cleared whenever the byte is negative.
    static const uint8_t sx_after_zx[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x0F, 0xBE, 0xC0,        // movsx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(sx_after_zx, "redundant re-extension", 0);

    // Producer from a wider source: bits 8-15 hold data, and the consumer
    // would clear them.
    static const uint8_t zx8_after_zx16[] = {
        0x0F, 0xB7, 0xC3,        // movzx eax, bx
        0x0F, 0xB6, 0xC0,        // movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(zx8_after_zx16, "redundant re-extension", 0);

    // Sign-extension destination widths must match: the 64-bit producer
    // sign-filled bits 63:32, which the 32-bit consumer would zero...
    static const uint8_t sx32_after_sx64[] = {
        0x48, 0x0F, 0xBE, 0xC3,  // movsx rax, bl
        0x0F, 0xBE, 0xC0,        // movsx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(sx32_after_sx64, "redundant re-extension", 0);

    // ...and the 32-bit producer zeroed bits the 64-bit consumer would
    // sign-fill.
    static const uint8_t sx64_after_sx32[] = {
        0x0F, 0xBE, 0xC3,        // movsx eax, bl
        0x48, 0x0F, 0xBE, 0xC0,  // movsx rax, al
        0xC3,
    };
    ASSERT_FINDINGS(sx64_after_sx32, "redundant re-extension", 0);

    // A 16-bit producer guarantees nothing above bit 15. (The second
    // extension redefines the register whole, so the first one's own
    // 16-bit destination is the one finding.)
    static const uint8_t zx32_after_zx16dest[] = {
        0x66, 0x0F, 0xB6, 0xC3,  // movzx ax, bl
        0x0F, 0xB6, 0xC0,        // movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(zx32_after_zx16dest, "redundant re-extension", 0, 1);
    ASSERT_FINDINGS(zx32_after_zx16dest, "MOVZX/MOVSX to 16-bit register", 1);

    // Different register families are unrelated.
    static const uint8_t different_family[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x0F, 0xB6, 0xC9,        // movzx ecx, cl
        0xC3,
    };
    ASSERT_FINDINGS(different_family, "redundant re-extension", 0);

    // A high-byte consumer source reads bits the producer cleared, not the
    // value: movzx eax, ah is not a re-extension.
    static const uint8_t high_byte_source[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x0F, 0xB6, 0xC4,        // movzx eax, ah
        0xC3,
    };
    ASSERT_FINDINGS(high_byte_source, "redundant re-extension", 0);

    // An incoming direct edge onto the re-extension skips the producer:
    // suppress. (The trailing je is dead code; the sweep records its target.)
    static const uint8_t edge_on_reextension[] = {
        0x0F, 0xB6, 0xC3,        // 0: movzx eax, bl
        0x0F, 0xB6, 0xC0,        // 3: movzx eax, al  <- branch target
        0xC3,                    // 6: ret
        0x74, 0xFA,              // 7: je 3
    };
    ASSERT_FINDINGS(edge_on_reextension, "redundant re-extension", 0);

    // An edge onto the producer (the pair's head) is fine: fires.
    static const uint8_t edge_on_producer[] = {
        0x0F, 0xB6, 0xC3,        // 0: movzx eax, bl  <- branch target
        0x0F, 0xB6, 0xC0,        // 3: movzx eax, al
        0xC3,                    // 6: ret
        0x74, 0xF7,              // 7: je 0
    };
    ASSERT_FINDINGS(edge_on_producer, "redundant re-extension", 1);
}

// SHR whose result is only compared with constants near the top of the field
// it leaves: SAR would make each an imm8. See shr_compare_sar.
static void check_shr_compare_sar(void)
{
    // shr rbx, 47 ; cmp ebx, 0x1fffc ; jne: rbx is rewritten on both paths.
    static const uint8_t tag_test[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(tag_test, "oversized CMP after SHR", 1);

    // A signed condition reads SF and OF, which do not carry over.
    static const uint8_t tag_test_signed[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x7C, 0x06,                          // jl +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(tag_test_signed, "oversized CMP after SHR", 0);

    // The unsigned conditions hold: sign extension keeps the unsigned order.
    static const uint8_t tag_test_below[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFB, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffb
        0x72, 0x06,                          // jb +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(tag_test_below, "oversized CMP after SHR", 1);

    // The shifted value is read as a value on the fall-through path.
    static const uint8_t tag_value_read[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x75, 0x03,                          // jne +3
        0x89, 0xD8,                          // mov eax, ebx
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(tag_value_read, "oversized CMP after SHR", 0);

    // The constant is in the field's lower half: its encoding does not change.
    static const uint8_t low_constant[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0x00, 0x10, 0x00, 0x00,  // cmp ebx, 0x1000
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(low_constant, "oversized CMP after SHR", 0);

    // The constant is outside the 17-bit field.
    static const uint8_t wide_constant[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x03, 0x00,  // cmp ebx, 0x3fffc
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(wide_constant, "oversized CMP after SHR", 0);

    // A 32-bit shift, and CMP's accumulator short form.
    static const uint8_t shr32[] = {
        0xC1, 0xE8, 0x18,                    // shr eax, 24
        0x3D, 0xF0, 0x00, 0x00, 0x00,        // cmp eax, 0xf0
        0x74, 0x06,                          // je +6
        0xB8, 0x01, 0x00, 0x00, 0x00,        // mov eax, 1
        0xC3,                                // ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // mov eax, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(shr32, "oversized CMP after SHR", 1);

    // A 64-bit shift that leaves 32 bits: the constant would not fit imm32.
    static const uint8_t shr64_by_32[] = {
        0x48, 0xC1, 0xEB, 0x20,              // shr rbx, 32
        0x81, 0xFB, 0x00, 0xFF, 0xFF, 0xFF,  // cmp ebx, 0xffffff00
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(shr64_by_32, "oversized CMP after SHR", 0);

    // RCX is dead at a return; SETE reads only ZF.
    static const uint8_t dead_at_ret[] = {
        0x48, 0xC1, 0xE9, 0x2F,              // shr rcx, 47
        0x81, 0xF9, 0xFC, 0xFF, 0x01, 0x00,  // cmp ecx, 0x1fffc
        0x0F, 0x94, 0xC0,                    // sete al
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(dead_at_ret, "oversized CMP after SHR", 1);

    // RBX is callee-saved, so the return does not end its life.
    static const uint8_t live_at_ret[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x0F, 0x94, 0xC0,                    // sete al
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(live_at_ret, "oversized CMP after SHR", 0);

    // A branch lands on the compare: that path did not run the shift.
    static const uint8_t compare_is_target[] = {
        0xEB, 0x04,                          // jmp +4
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(compare_is_target, "oversized CMP after SHR", 0);

    // Two compares of one shifted tag, as a type dispatch makes them.
    static const uint8_t two_compares[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x74, 0x0E,                          // je +14
        0x81, 0xFB, 0xF2, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fff2
        0x74, 0x06,                          // je +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(two_compares, "oversized CMP after SHR", 1);

    // A byte write leaves the rest of the shifted value for the compare.
    static const uint8_t partial_write[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // shr rbx, 47
        0xB3, 0x05,                          // mov bl, 5
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // cmp ebx, 0x1fffc
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(partial_write, "oversized CMP after SHR", 0);
}

// A CMP or TEST separated from its Jcc by one instruction that could run
// first: the pair cannot fuse where it stands. See compare_branch_split.
static void check_split_compare_branch(void)
{
    // cmp eax, ebx ; mov edx, esi ; jz: the MOV can run first.
    static const uint8_t cmp_mov_jz[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x89, 0xF2,  // mov edx, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_mov_jz, "split compare/branch pair", 1);

    // TEST fuses with every Jcc on Intel, JS included.
    static const uint8_t test_mov_js[] = {
        0x85, 0xC0,  // test eax, eax
        0x89, 0xF2,  // mov edx, esi
        0x78, 0x01,  // js +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(test_mov_js, "split compare/branch pair", 1);

    // Intel's CMP does not fuse with JS, so nothing is gained there.
    static const uint8_t cmp_mov_js[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x89, 0xF2,  // mov edx, esi
        0x78, 0x01,  // js +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_mov_js, "split compare/branch pair", 0);

    // The MOV writes a register the compare reads.
    static const uint8_t cmp_mov_writes_operand[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x89, 0xF0,  // mov eax, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_mov_writes_operand, "split compare/branch pair", 0);

    // ...at any width: AL is part of what CMP EAX reads.
    static const uint8_t cmp_mov_writes_wider[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0xB0, 0x07,  // mov al, 7
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_mov_writes_wider, "split compare/branch pair", 0);

    // A register-with-memory compare fuses on both vendors.
    static const uint8_t cmpmem_mov_jz[] = {
        0x3B, 0x07,  // cmp eax, [rdi]
        0x89, 0xF2,  // mov edx, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmpmem_mov_jz, "split compare/branch pair", 1);

    // A store might alias what the compare loads.
    static const uint8_t cmpmem_store_jz[] = {
        0x3B, 0x07,  // cmp eax, [rdi]
        0x89, 0x16,  // mov [rsi], edx
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmpmem_store_jz, "split compare/branch pair", 0);

    // ...and cannot when the compare reads no memory.
    static const uint8_t cmp_store_jz[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x89, 0x16,  // mov [rsi], edx
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_store_jz, "split compare/branch pair", 1);

    // The MOV writes the compare's address register.
    static const uint8_t cmpmem_mov_writes_base[] = {
        0x3B, 0x07,  // cmp eax, [rdi]
        0x89, 0xF7,  // mov edi, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmpmem_mov_writes_base, "split compare/branch pair", 0);

    // CMP mem, imm fuses on no Intel core.
    static const uint8_t cmpmemimm_mov_jz[] = {
        0x83, 0x3F, 0x05, // cmp dword ptr [rdi], 5
        0x89, 0xF2,  // mov edx, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmpmemimm_mov_jz, "split compare/branch pair", 0);

    // A RIP-relative operand does not fuse on Zen 5.
    static const uint8_t cmprip_mov_jz[] = {
        0x3B, 0x05, 0x00, 0x00, 0x00, 0x00, // cmp eax, [rip+0]
        0x89, 0xF2,  // mov edx, esi
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmprip_mov_jz, "split compare/branch pair", 0);

    // A SETcc reads the compare's flags and has to stay behind it.
    static const uint8_t cmp_setz_jz[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x0F, 0x94, 0xC2, // setz dl
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_setz_jz, "split compare/branch pair", 0);

    // A LEA writes no flag and moves like a MOV.
    static const uint8_t cmp_lea_jz[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x8D, 0x56, 0x04, // lea edx, [rsi+4]
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_lea_jz, "split compare/branch pair", 1);

    // A NOP there is padding someone asked for.
    static const uint8_t cmp_nop_jz[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x90,        // nop
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_nop_jz, "split compare/branch pair", 0);

    // Only a conditional jump fuses.
    static const uint8_t cmp_mov_jmp[] = {
        0x39, 0xD8,  // cmp eax, ebx
        0x89, 0xF2,  // mov edx, esi
        0xEB, 0x01,  // jmp +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_mov_jmp, "split compare/branch pair", 0);

    // A POP moves RSP, which this compare addresses through.
    static const uint8_t cmp_pop_jz_stack[] = {
        0x3B, 0x44, 0x24, 0x08, // cmp eax, [rsp+8]
        0x5A,        // pop rdx
        0x74, 0x01,  // jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_FINDINGS(cmp_pop_jz_stack, "split compare/branch pair", 0);

    // An edge onto the MOV arrives without the compare.
    static const uint8_t edge_on_gap[] = {
        0x74, 0x02,  // 0: jz 4
        0x39, 0xD8,  // 2: cmp eax, ebx
        0x89, 0xF2,  // 4: mov edx, esi
        0x74, 0x01,  // 6: jz 9
        0xC3,        // 8: ret
        0xC3,        // 9: ret
    };
    ASSERT_FINDINGS(edge_on_gap, "split compare/branch pair", 0);

    // An edge onto the Jcc is unaffected: the Jcc does not move.
    static const uint8_t edge_on_jcc[] = {
        0x74, 0x04,  // 0: jz 6
        0x39, 0xD8,  // 2: cmp eax, ebx
        0x89, 0xF2,  // 4: mov edx, esi
        0x74, 0x01,  // 6: jz 9
        0xC3,        // 8: ret
        0xC3,        // 9: ret
    };
    ASSERT_FINDINGS(edge_on_jcc, "split compare/branch pair", 1);
}


// Multi-instruction peephole: a flag-setting ALU (add/sub/and/or/xor/inc/dec/
// neg/...) that writes a register sets SF/ZF/PF from the result, so an
// immediately following test reg, reg on that same register is redundant and
// check_instructions reports it against the test. AND/OR/XOR match test's flags
// exactly (CF/OF cleared) and fire unconditionally; the arithmetic producers
// diverge on CF/OF and fire only when those are dead past the test.
static void check_redundant_flags_test(void)
{
    // and eax, ebx ; test eax, eax -- AND set SF/ZF/PF and cleared CF/OF, the
    // same flags test computes, so the test is a pure duplicate. A logical
    // producer carries no divergence and fires regardless of what follows.
    static const uint8_t and_test[] = {
        0x21, 0xD8,        // and eax, ebx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(and_test, "redundant TEST after flags", 1);

    static const uint8_t or_test[] = {
        0x09, 0xD8,        // or eax, ebx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(or_test, "redundant TEST after flags", 1);

    // An incoming direct edge onto the test reaches it without the producer,
    // so dropping it would break that path: suppress. (The window guard is
    // shared by every multi-instruction peephole.)
    static const uint8_t and_test_edge_on_test[] = {
        0x21, 0xD8,        // 0: and eax, ebx
        0x85, 0xC0,        // 2: test eax, eax  <- branch target
        0xEB, 0xFC,        // 4: jmp 2
    };
    ASSERT_FINDINGS(and_test_edge_on_test, "redundant TEST after flags", 0);

    // An edge onto the producer (the window head) executes the whole pattern:
    // fires.
    static const uint8_t and_test_edge_on_head[] = {
        0x21, 0xD8,        // 0: and eax, ebx   <- branch target
        0x85, 0xC0,        // 2: test eax, eax
        0xEB, 0xFA,        // 4: jmp 0
    };
    ASSERT_FINDINGS(and_test_edge_on_head, "redundant TEST after flags", 1);

    static const uint8_t xor_test[] = {
        0x31, 0xD8,        // xor eax, ebx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(xor_test, "redundant TEST after flags", 1);

    // and eax, ebx ; test eax, eax ; jb -- a logical producer fires even
    // through a following CF reader: AND already set CF=0, exactly what the
    // test would, so dropping the test leaves jb's CF unchanged.
    static const uint8_t and_test_jb[] = {
        0x21, 0xD8,        // and eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x72, 0x01,        // jb +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(and_test_jb, "redundant TEST after flags", 1);

    // add eax, ebx ; test eax, eax ; setz cl ; ret -- an arithmetic producer
    // diverges on CF/OF, and the SETcc reads ZF alone, so CF and OF are dead at
    // the RET while ZF is not. That is the shape this arm needs: a bare RET
    // tail would make the test dead outright and "dead compare" would take the
    // site (asserted below).
    static const uint8_t add_test_setz[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x0F, 0x94, 0xC1,  // setz cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_setz, "redundant TEST after flags", 1);

    // dec ecx ; test ecx, ecx ; setz al ; ret -- dec sets SF/ZF/PF (and OF) and
    // leaves CF; both are dead past the SETcc, so the test is redundant.
    static const uint8_t dec_test_setz[] = {
        0xFF, 0xC9,        // dec ecx
        0x85, 0xC9,        // test ecx, ecx
        0x0F, 0x94, 0xC0,  // setz al
        0xC3,              // ret
    };
    ASSERT_FINDINGS(dec_test_setz, "redundant TEST after flags", 1);

    // The division of labour with "dead compare", pinned on the shape that used
    // to be this arm's: with nothing reading the test's flags at all, one
    // deletion draws one finding, and it is the claim that needs nothing said
    // about the producer.
    static const uint8_t add_test_ret[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_ret, "dead compare", 1);

    // add eax, ebx ; test eax, eax ; jz -- a Jcc reading neither CF nor OF
    // splits the walk, and both successors must kill them. Here the
    // fall-through runs off the end of the buffer, which is LIVE: suppressed.
    static const uint8_t add_test_jz[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x74, 0x01,        // jz +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(add_test_jz, "redundant TEST after flags", 0);

    // sub ecx, edx ; test ecx, ecx ; jnz ; ret ; ret -- both successors reach
    // a RET with CF/OF unread, so the test goes and the JNZ reads the SUB's
    // ZF. The shape issue #2 asks for.
    static const uint8_t sub_test_jnz[] = {
        0x29, 0xD1,        // sub ecx, edx
        0x85, 0xC9,        // test ecx, ecx
        0x75, 0x01,        // jnz +1
        0xC3,              // ret
        0xC3,              // ret
    };
    ASSERT_FINDINGS(sub_test_jnz, "redundant TEST after flags", 1);

    // 1: dec ecx ; test ecx, ecx ; jnz 1b ; ret -- the loop from issue #2.
    // The back edge lands on the DEC, which writes OF but leaves CF, and the
    // walk continues to the TEST, which writes CF: dead on both successors.
    static const uint8_t dec_test_jnz_loop[] = {
        0xFF, 0xC9,        // 0: dec ecx
        0x85, 0xC9,        // 2: test ecx, ecx
        0x75, 0xFA,        // 4: jnz 0
        0xC3,              // 6: ret
    };
    ASSERT_FINDINGS(dec_test_jnz_loop, "redundant TEST after flags", 1);

    // A JL reads OF, which the test clears and the ADD may set: no split,
    // and the straight-line walk is conservative at the branch.
    static const uint8_t add_test_jl[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x7C, 0x01,        // jl +1
        0xC3,              // ret
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_jl, "redundant TEST after flags", 0);

    // The taken successor reads CF (the test's 0, the ADD's carry): suppressed.
    static const uint8_t add_test_jz_target_adc[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x74, 0x01,        // jz +1
        0xC3,              // ret
        0x83, 0xD2, 0x00,  // adc edx, 0
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_jz_target_adc, "redundant TEST after flags", 0);

    // The fall-through reads CF: suppressed.
    static const uint8_t add_test_jnz_fall_adc[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x75, 0x04,        // jnz +4
        0x83, 0xD2, 0x00,  // adc edx, 0
        0xC3,              // ret
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_jnz_fall_adc, "redundant TEST after flags", 0);

    // A target outside the buffer cannot be walked: LIVE, suppressed.
    static const uint8_t add_test_jz_far[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x74, 0x10,        // jz +16
        0xC3,              // ret
    };
    ASSERT_FINDINGS(add_test_jz_far, "redundant TEST after flags", 0);

    // A call on a successor stays conservatively LIVE for this arm (unlike
    // the shift sibling's call-kills reading): suppressed.
    static const uint8_t add_test_jz_call[] = {
        0x01, 0xD8,                    // add eax, ebx
        0x85, 0xC0,                    // test eax, eax
        0x74, 0x01,                    // jz +1
        0xC3,                          // ret
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call +0
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(add_test_jz_call, "redundant TEST after flags", 0);

    // add eax, ebx ; test eax, eax ; adc edx, 0 -- adc reads CF before it is
    // overwritten, so removing the test (which cleared CF) is unsound: suppress.
    static const uint8_t add_test_adc[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xC0,        // test eax, eax
        0x83, 0xD2, 0x00,  // adc edx, 0
    };
    ASSERT_FINDINGS(add_test_adc, "redundant TEST after flags", 0);

    // add eax, ebx ; test edx, edx -- the test is on a different register than
    // the ALU wrote, so its flags are unrelated: no match.
    static const uint8_t add_test_other_reg[] = {
        0x01, 0xD8,        // add eax, ebx
        0x85, 0xD2,        // test edx, edx
    };
    ASSERT_FINDINGS(add_test_other_reg, "redundant TEST after flags", 0);

    // add eax, ebx ; test rax, rax -- same register but wider: test rax reads
    // SF at bit 63, which add eax zeroed by zero-extension rather than setting
    // from the arithmetic. Width must match exactly: no match.
    static const uint8_t add_test_wide[] = {
        0x01, 0xD8,        // add eax, ebx
        0x48, 0x85, 0xC0,  // test rax, rax
    };
    ASSERT_FINDINGS(add_test_wide, "redundant TEST after flags", 0);

    // imul eax, ebx ; test eax, eax -- IMUL leaves SF/ZF/PF undefined, so the
    // test is not recomputing anything the imul produced: not a producer.
    static const uint8_t imul_test[] = {
        0x0F, 0xAF, 0xC3,  // imul eax, ebx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(imul_test, "redundant TEST after flags", 0);

    // mov eax, ebx ; test eax, eax -- MOV writes no flags, so the test is the
    // only thing setting them and is required.
    static const uint8_t mov_test[] = {
        0x89, 0xD8,        // mov eax, ebx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(mov_test, "redundant TEST after flags", 0);

    // shl eax, 3 ; test eax, eax -- shifts are excluded from the producer set
    // (a masked or CL count of zero leaves the flags untouched), so the test is
    // not assumed redundant.
    static const uint8_t shl_test[] = {
        0xC1, 0xE0, 0x03,  // shl eax, 3
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(shl_test, "redundant TEST after flags", 0);

    // ---- The window, shared with the APX NDD fold (APX_NDD_WINDOW): the test
    // may sit past instructions that leave the producer's flags and the tested
    // register alone (flags_gap_transparent). These expectations track the
    // build's window; the negatives hold at every width.
    const int one_gap = APX_NDD_WINDOW >= 3 ? 1 : 0;
    const int two_gap = APX_NDD_WINDOW >= 4 ? 1 : 0;

    // An alignment NOP between the pair -- the shape that hid these findings
    // in Go binaries, where the assembler pads to align the branch target.
    static const uint8_t gap_nop[] = {
        0x21, 0xD8,        // and eax, ebx
        0x90,              // nop
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_nop, "redundant TEST after flags", one_gap);

    static const uint8_t gap_two_nops[] = {
        0x21, 0xD8,        // and eax, ebx
        0x90,              // nop
        0x90,              // nop
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_two_nops, "redundant TEST after flags", two_gap);

    // A gap that reads the tested register still leaves the value the test
    // would see, so the fold looks through it. This is where the rule parts
    // company with apx_ndd_gap_independent, which rejects any mention of its
    // destination.
    static const uint8_t gap_reads_dest[] = {
        0x21, 0xD8,        // and eax, ebx
        0x89, 0x06,        // mov [rsi], eax
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_reads_dest, "redundant TEST after flags", one_gap);

    // A gap that reads the flags reads the producer's either way, before and
    // after the test is dropped: transparent.
    static const uint8_t gap_reads_flags[] = {
        0x21, 0xD8,        // and eax, ebx
        0x0F, 0x94, 0xC1,  // sete cl
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_reads_flags, "redundant TEST after flags", one_gap);

    // A gap that writes the flags replaces what the producer set, so the test
    // is no longer a duplicate of it.
    static const uint8_t gap_writes_flags[] = {
        0x21, 0xD8,        // and eax, ebx
        0x31, 0xC9,        // xor ecx, ecx
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_writes_flags, "redundant TEST after flags", 0);

    // A gap that writes the tested register makes the test read a different
    // value than the producer computed -- at any width, so a byte write to
    // the same enclosing register stops the scan too.
    static const uint8_t gap_writes_dest[] = {
        0x21, 0xD8,        // and eax, ebx
        0xB0, 0x05,        // mov al, 5
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS(gap_writes_dest, "redundant TEST after flags", 0);

    // Control flow ends the straight-line path the fold reasons about.
    static const uint8_t gap_branches[] = {
        0x21, 0xD8,        // and eax, ebx
        0x74, 0x00,        // jz +0
        0x85, 0xC0,        // test eax, eax
    };
    ASSERT_FINDINGS_AMONG(gap_branches, "redundant TEST after flags", 0, 1);

    // An incoming edge onto a looked-through instruction reaches the test
    // without the producer, exactly as an edge onto the test itself does.
    static const uint8_t gap_edge_on_gap[] = {
        0x21, 0xD8,        // 0: and eax, ebx
        0x90,              // 2: nop            <- branch target
        0x85, 0xC0,        // 3: test eax, eax
        0xEB, 0xFB,        // 5: jmp 2
    };
    ASSERT_FINDINGS(gap_edge_on_gap, "redundant TEST after flags", 0);

    // An edge onto the producer executes the whole pattern: fires.
    static const uint8_t gap_edge_on_head[] = {
        0x21, 0xD8,        // 0: and eax, ebx   <- branch target
        0x90,              // 2: nop
        0x85, 0xC0,        // 3: test eax, eax
        0xEB, 0xF9,        // 5: jmp 0
    };
    ASSERT_FINDINGS(gap_edge_on_head, "redundant TEST after flags", one_gap);

    // An ENDBR64 in the gap is an indirect-branch landing pad, the one
    // incoming edge the binary announces, and counts as the direct edge onto
    // the gap above does: suppress.
    static const uint8_t gap_endbr[] = {
        0x21, 0xD8,              // and eax, ebx
        0xF3, 0x0F, 0x1E, 0xFA,  // endbr64        <- landing pad
        0x85, 0xC0,              // test eax, eax
    };
    ASSERT_FINDINGS(gap_endbr, "redundant TEST after flags", 0);

    // The divergence gate evaluates at the test wherever the window found it:
    // an arithmetic producer fires through a gap when CF/OF die past the SETcc
    // that reads ZF, and stays suppressed when a later reader keeps them live.
    static const uint8_t gap_add_ret[] = {
        0x01, 0xD8,        // add eax, ebx
        0x90,              // nop
        0x85, 0xC0,        // test eax, eax
        0x0F, 0x94, 0xC1,  // setz cl (keeps ZF live, so this is not a dead compare)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(gap_add_ret, "redundant TEST after flags", one_gap);
    static const uint8_t gap_add_jb[] = {
        0x01, 0xD8,        // add eax, ebx
        0x90,              // nop
        0x85, 0xC0,        // test eax, eax
        0x72, 0x01,        // jb +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(gap_add_jb, "redundant TEST after flags", 0);
}

// Multi-instruction peephole: a TEST of a register a zeroing idiom just
// cleared. The tested value is provably zero, so every flag the test writes is
// a constant (ZF=1, SF=0, PF=1, CF=OF=0) and the Jcc, CMOVcc or SETcc reading
// them has a decided outcome. Any width of the zeroed register may be tested,
// which is what separates this from the redundant-TEST check next door;
// where both apply, the dispatcher reports this one alone.
static void check_zeroed_condition_test(void)
{
    // xor ecx, ecx ; test rcx, rcx ; je -- the branch is always taken. The
    // test names a wider register than the producer, which is exactly the
    // spelling flags_test_redundant refuses and this check accepts.
    static const uint8_t xor_test_je[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_test_je, "constant condition after zeroing", 1);

    // The same site is not also reported as a redundant TEST: one site, one
    // finding, and the stronger claim. (Asserted directly rather than through
    // ASSERT_FINDINGS, which additionally requires the fixture to produce no
    // other finding at all -- here it produces exactly the one above.)
    int suppressed_total;
    assert(count_findings(xor_test_je, sizeof(xor_test_je),
                          "redundant TEST after flags", &suppressed_total,
                          0) == 0);
    assert(suppressed_total == 1);

    // xor ecx, ecx ; test cl, cl ; cmove rbx, rax -- a narrower test of the
    // same register, and a CMOVcc consumer, which the redundant-compare
    // framing cannot reach at all. The move always happens.
    static const uint8_t xor_test_cmove[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x84, 0xC9,              // test cl, cl
        0x48, 0x0F, 0x44, 0xD8,  // cmove rbx, rax
        0xC3,                    // ret: the test's flags die
    };
    ASSERT_FINDINGS(xor_test_cmove, "constant condition after zeroing", 1);

    // sub rcx, rcx ; test rcx, rcx ; jne -- SUB of a register from itself is
    // the same idiom, and the branch is never taken. Same width here, so the
    // suppression of the weaker finding is what keeps the total at one.
    static const uint8_t sub_test_jne[] = {
        0x48, 0x29, 0xC9,        // sub rcx, rcx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    int sub_total;
    assert(count_findings(sub_test_jne, sizeof(sub_test_jne),
                          "constant condition after zeroing", &sub_total,
                          0) == 1);
    // Two findings, not one: check_sub_self independently reports the SUB
    // itself, since xor reg, reg is the portable zeroing idiom. What matters
    // here is that the redundant-TEST finding is not the second one.
    assert(sub_total == 2);
    assert(count_findings(sub_test_jne, sizeof(sub_test_jne),
                          "redundant TEST after flags", &sub_total, 0) == 0);

    // xor ecx, ebx ; test rcx, rcx ; je -- the operands name different
    // registers, so the result is not a constant: no match.
    static const uint8_t xor_not_zeroing[] = {
        0x31, 0xD9,              // xor ecx, ebx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_not_zeroing, "constant condition after zeroing", 0);

    // xor cl, cl ; test rcx, rcx ; je -- the 8-bit idiom zeroes eight bits,
    // and the test reads 56 more that it never touched: no match.
    static const uint8_t xor_narrow[] = {
        0x30, 0xC9,              // xor cl, cl
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_narrow, "constant condition after zeroing", 0);

    // xor cl, cl ; test cl, cl ; jne -- the same narrow idiom tested at the
    // width it zeroed is proven, and the branch is never taken. Compilers do
    // not write this, but the width rule is about which bits are known, not
    // about how common the spelling is.
    static const uint8_t xor_narrow_same[] = {
        0x30, 0xC9,              // xor cl, cl
        0x84, 0xC9,              // test cl, cl
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_narrow_same, "constant condition after zeroing", 1);

    // xor ah, ah ; test ah, ah ; jne -- the high-byte names cover bits 15:8.
    static const uint8_t xor_high_byte[] = {
        0x30, 0xE4,              // xor ah, ah
        0x84, 0xE4,              // test ah, ah
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_high_byte, "constant condition after zeroing", 1);

    // xor al, al ; test ah, ah ; jne -- same enclosing register, disjoint
    // bits: no match.
    static const uint8_t xor_low_test_high[] = {
        0x30, 0xC0,              // xor al, al
        0x84, 0xE4,              // test ah, ah
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_low_test_high, "constant condition after zeroing", 0);

    // xor ecx, ecx ; test rdx, rdx ; je -- a test of another register reads
    // flags this producer says nothing about.
    static const uint8_t xor_test_other[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xD2,        // test rdx, rdx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_test_other, "constant condition after zeroing", 0);

    // xor ecx, ecx ; test rcx, rcx ; ret -- no consumer, so the flags are
    // unread and the site is a dead test rather than a decided condition. That
    // is exactly what "dead compare" reports, and it is the only finding here.
    static const uint8_t xor_test_ret[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(xor_test_ret, "constant condition after zeroing", 0, 1);
    ASSERT_FINDINGS(xor_test_ret, "dead compare", 1);

    // xor ecx, ecx ; test rcx, rcx ; adc eax, ebx -- ADC reads CF, which is
    // constant here too, but rewriting it is a different fold: left alone.
    static const uint8_t xor_test_adc[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x11, 0xD8,              // adc eax, ebx
    };
    ASSERT_FINDINGS(xor_test_adc, "constant condition after zeroing", 0);

    // xor ecx, ecx ; cmp eax, ebx ; test rcx, rcx ; je -- a gap that writes
    // the flags is fine, since the test redefines every flag the branch
    // reads. flags_gap_transparent rejects exactly this, which is why the
    // check carries its own gap rule.
    static const uint8_t xor_flag_gap[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x39, 0xD8,              // cmp eax, ebx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    // The gap instruction draws a correct second finding of its own: nothing
    // reads what cmp eax, ebx set, since the test redefines every flag.
    ASSERT_FINDINGS_AMONG(xor_flag_gap, "constant condition after zeroing",
                          APX_NDD_WINDOW >= 3 ? 1 : 0,
                          APX_NDD_WINDOW >= 3 ? 2 : 1);
    ASSERT_FINDINGS_AMONG(xor_flag_gap, "dead compare", 1,
                          APX_NDD_WINDOW >= 3 ? 2 : 1);

    // xor ecx, ecx ; mov ecx, ebx ; test rcx, rcx ; je -- a gap that writes
    // the tested register destroys the zero: no match.
    static const uint8_t xor_reg_gap[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x89, 0xD9,              // mov ecx, ebx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(xor_reg_gap, "constant condition after zeroing", 0);

    // An incoming direct edge onto the test arrives without the zeroing.
    static const uint8_t edge_on_test[] = {
        0x31, 0xC9,              // 0: xor ecx, ecx
        0x48, 0x85, 0xC9,        // 2: test rcx, rcx  <- branch target
        0x74, 0x00,              // 5: je +0
        0xEB, 0xF9,              // 7: jmp 2
    };
    ASSERT_FINDINGS_AMONG(edge_on_test, "constant condition after zeroing", 0, 1);

    // An edge onto the consumer likewise: that path's flags are whatever it
    // brings. This gate is stricter than the redundant-TEST check's, whose
    // rewrite does not touch the consumer.
    static const uint8_t edge_on_consumer[] = {
        0x31, 0xC9,              // 0: xor ecx, ecx
        0x48, 0x85, 0xC9,        // 2: test rcx, rcx
        0x74, 0x00,              // 5: je +0        <- branch target
        0xEB, 0xFC,              // 7: jmp 5
    };
    ASSERT_FINDINGS_AMONG(edge_on_consumer, "constant condition after zeroing", 0, 1);

    // An edge onto the zeroing instruction executes it, so the register is
    // zero on that path too: fires.
    static const uint8_t edge_on_head[] = {
        0x31, 0xC9,              // 0: xor ecx, ecx  <- branch target
        0x48, 0x85, 0xC9,        // 2: test rcx, rcx
        0x74, 0x01,              // 5: je 8
        0xC3,                    // 7: ret
        0xC3,                    // 8: ret
        0xEB, 0xF5,              // 9: jmp 0
    };
    ASSERT_FINDINGS(edge_on_head, "constant condition after zeroing", 1);

    // Deleting the test hands every later reader of its flags older ones, so
    // they must die past the consumer: a second CMOVcc reading them, or an
    // ADC at the branch target, keeps the test. tools/rwfuzz ran the deletion
    // past both.
    static const uint8_t second_reader[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x48, 0x0F, 0x44, 0xD8,  // cmove rbx, rax
        0x48, 0x0F, 0x42, 0xD0,  // cmovb rdx, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(second_reader, "constant condition after zeroing",
                          0, 0);
    static const uint8_t reader_at_target[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3,                    // ret
        0x83, 0xD2, 0x00,        // adc edx, 0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(reader_at_target, "constant condition after zeroing",
                          0, 0);
    // Only the decided successor counts: JNE after a zero test is never
    // taken, so the ADC at its target never sees these flags.
    static const uint8_t reader_not_taken[] = {
        0x31, 0xC9,              // xor ecx, ecx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x75, 0x01,              // jne +1 (never taken)
        0xC3,                    // ret
        0x83, 0xD2, 0x00,        // adc edx, 0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(reader_not_taken, "constant condition after zeroing", 1);
}

// Multi-instruction peephole: the second arm of the same family. A register
// loaded with an immediate and then compared against a constant -- test reg,
// reg, or cmp reg, imm -- leaves every flag decided at assembly time, so the
// Jcc, CMOVcc or SETcc below has one outcome. Reported at the compare.
static void check_movimm_condition_test(void)
{
    // mov r10d, 0x3f ; test r10d, r10d ; jg -- the value is nonzero and
    // positive, so the branch is always taken.
    static const uint8_t mov_test_jg[] = {
        0x41, 0xBA, 0x3F, 0x00, 0x00, 0x00,  // mov r10d, 0x3f
        0x45, 0x85, 0xD2,                    // test r10d, r10d
        0x7F, 0x01,                          // jg +1
        0xC3, 0xC3,                          // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_test_jg, "constant condition after immediate", 1);

    // mov ecx, 0x10 ; cmp rcx, 0x28 ; ja -- both operands of the compare are
    // constants, and a 32-bit mov zero-extends, so the 64-bit compare reads no
    // unknown bit. The branch is never taken, which also says the code it
    // guards is unreachable from here.
    static const uint8_t mov_cmp_ja[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x48, 0x83, 0xF9, 0x28,        // cmp rcx, 0x28
        0x77, 0x01,                    // ja +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_cmp_ja, "constant condition after immediate", 1);

    // A CMOVcc consumer, which the redundant-compare framing cannot reach.
    static const uint8_t mov_cmp_cmove[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x83, 0xF9, 0x10,              // cmp ecx, 0x10
        0x48, 0x0F, 0x44, 0xD8,        // cmove rbx, rax
        0xC3,                          // ret: the compare's flags die
    };
    ASSERT_FINDINGS(mov_cmp_cmove, "constant condition after immediate", 1);

    // mov cl, 5 ; test rcx, rcx ; je -- the 8-bit load leaves bits 63:8
    // unknown, which the wider test reads: no match.
    static const uint8_t mov_narrow[] = {
        0xB1, 0x05,              // mov cl, 5
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_narrow, "constant condition after immediate", 0);

    // mov cl, 5 ; test cl, cl ; jne -- the same narrow load, compared at the
    // width it wrote, is proven: the branch is always taken. This shape, not
    // the wide one, is most of the population.
    static const uint8_t mov_narrow_same[] = {
        0xB1, 0x05,              // mov cl, 5
        0x84, 0xC9,              // test cl, cl
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_narrow_same, "constant condition after immediate", 1);

    // mov ah, 5 ; test ah, ah ; jne -- the high-byte names cover bits 15:8,
    // not 7:0, and the range model has to say so rather than assume every
    // 8-bit name starts at zero.
    static const uint8_t mov_high_byte[] = {
        0xB4, 0x05,              // mov ah, 5
        0x84, 0xE4,              // test ah, ah
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_high_byte, "constant condition after immediate", 1);

    // mov al, 5 ; test ah, ah ; jne -- same enclosing register, disjoint bits:
    // no match.
    static const uint8_t mov_low_test_high[] = {
        0xB0, 0x05,              // mov al, 5
        0x84, 0xE4,              // test ah, ah
        0x75, 0x01,              // jne +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_low_test_high, "constant condition after immediate", 0);

    // mov ecx, ebx ; test rcx, rcx ; je -- a register move carries no known
    // value.
    static const uint8_t mov_reg[] = {
        0x89, 0xD9,              // mov ecx, ebx
        0x48, 0x85, 0xC9,        // test rcx, rcx
        0x74, 0x01,              // je +1
        0xC3, 0xC3,              // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(mov_reg, "constant condition after immediate", 0);

    // mov ecx, 0x10 ; cmp rcx, rdx ; je -- the second operand is a register,
    // so the comparison has an unknown in it.
    static const uint8_t cmp_reg[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x48, 0x39, 0xD1,              // cmp rcx, rdx
        0x74, 0x01,                    // je +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(cmp_reg, "constant condition after immediate", 0);

    // The same with a memory operand: also unknown.
    static const uint8_t cmp_mem[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x48, 0x3B, 0x08,              // cmp rcx, [rax]
        0x74, 0x01,                    // je +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(cmp_mem, "constant condition after immediate", 0);

    // A test of another register says nothing about this one.
    static const uint8_t test_other[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x85, 0xD2,                    // test edx, edx
        0x74, 0x01,                    // je +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(test_other, "constant condition after immediate", 0);

    // No consumer: the flags are unread, so the site is a dead compare rather
    // than a decided condition -- and that is now the finding it draws.
    static const uint8_t no_consumer[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x85, 0xC9,                    // test ecx, ecx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_AMONG(no_consumer, "constant condition after immediate", 0, 1);
    ASSERT_FINDINGS(no_consumer, "dead compare", 1);

    // A gap that writes the flags is fine -- the compare redefines every flag
    // the branch reads.
    static const uint8_t flag_gap[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x39, 0xD8,                    // cmp eax, ebx
        0x85, 0xC9,                    // test ecx, ecx
        0x74, 0x01,                    // je +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    // As in the zeroing arm, the gap instruction draws its own correct finding:
    // the test redefines every flag cmp eax, ebx set, so nothing reads it.
    ASSERT_FINDINGS_AMONG(flag_gap, "constant condition after immediate",
                          APX_NDD_WINDOW >= 3 ? 1 : 0,
                          APX_NDD_WINDOW >= 3 ? 2 : 1);
    ASSERT_FINDINGS_AMONG(flag_gap, "dead compare", 1,
                          APX_NDD_WINDOW >= 3 ? 2 : 1);

    // A gap that writes the loaded register destroys the known value.
    static const uint8_t reg_gap[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x89, 0xD9,                    // mov ecx, ebx
        0x85, 0xC9,                    // test ecx, ecx
        0x74, 0x01,                    // je +1
        0xC3, 0xC3,                    // ret ; ret: the flags die on both successors
    };
    ASSERT_FINDINGS(reg_gap, "constant condition after immediate", 0);

    // An incoming direct edge onto the compare arrives without the load.
    static const uint8_t edge_on_cmp[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // 0: mov ecx, 0x10
        0x85, 0xC9,                    // 5: test ecx, ecx  <- branch target
        0x74, 0x00,                    // 7: je +0
        0xEB, 0xFA,                    // 9: jmp 5
    };
    ASSERT_FINDINGS_AMONG(edge_on_cmp, "constant condition after immediate", 0, 1);

    // An edge onto the load executes it, so the value is known on that path
    // too: fires.
    static const uint8_t edge_on_head[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // 0: mov ecx, 0x10  <- branch target
        0x85, 0xC9,                    // 5: test ecx, ecx
        0x74, 0x01,                    // 7: je 10
        0xC3,                          // 9: ret
        0xC3,                          // 10: ret
        0xEB, 0xF3,                    // 11: jmp 0
    };
    ASSERT_FINDINGS(edge_on_head, "constant condition after immediate", 1);

    // The compare's CF is read again past the SETcc: the compare stays.
    static const uint8_t second_reader[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x83, 0xF9, 0x05,              // cmp ecx, 5
        0x0F, 0x92, 0xC0,              // setb al
        0x19, 0xD2,                    // sbb edx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_AMONG(second_reader, "constant condition after immediate",
                          0, 0);
}

// Multi-instruction peephole: a SHL/SHR/SAR of a register by a statically
// nonzero count -- a nonzero masked immediate, or the by-one D0/D1 forms --
// sets SF/ZF/PF exactly as test reg, reg would, so a following test on the
// shifted register is redundant. CF/OF diverge, so their readers suppress; a
// directly following CF/OF-blind Jcc (JZ/JNZ/JS/JNS/JP/JNP) is scanned on
// both successors. check_instructions reports against the test.
static void check_redundant_shift_test(void)
{
    // shr rax, 1 ; test rax, rax ; jne ; ret ; ret -- the by-one D0/D1 forms
    // carry no immediate but their count is statically 1; jne reads only ZF
    // and CF/OF are dead on both successors (ret).
    static const uint8_t shr_one_test_jne[] = {
        0x48, 0xD1, 0xE8,  // 0: shr rax, 1
        0x48, 0x85, 0xC0,  // 3: test rax, rax
        0x75, 0x01,        // 6: jne 9
        0xC3,              // 8: ret
        0xC3,              // 9: ret
    };
    ASSERT_FINDINGS(shr_one_test_jne, "redundant TEST after shift", 1);

    // The flagship: shl rax, 1 ; test rax, rax ; jne -- rustc/LLVM's
    // panic-counter shape ((x & ~(1 << 63)) == 0). check_shl_one flags the
    // same shl (add rax, rax is the better doubling), so the fixture carries
    // both findings; together the rewrites leave add rax, rax ; jne.
    static const uint8_t shl_one_test_jne[] = {
        0x48, 0xD1, 0xE0,  // 0: shl rax, 1
        0x48, 0x85, 0xC0,  // 3: test rax, rax
        0x75, 0x01,        // 6: jne 9
        0xC3,              // 8: ret
        0xC3,              // 9: ret
    };
    int total;
    assert(count_findings(shl_one_test_jne, sizeof(shl_one_test_jne),
                          "redundant TEST after shift", &total, 0) == 1);
    assert(total == 2);
    assert(count_findings(shl_one_test_jne, sizeof(shl_one_test_jne),
                          "suboptimal SHL one", &total, 0) == 1);

    // shr ecx, 2 ; test ecx, ecx ; jz -- any of the three shifts, any
    // nonzero immediate, matched at the shift's width.
    static const uint8_t shr_imm_test_jz[] = {
        0xC1, 0xE9, 0x02,  // 0: shr ecx, 2
        0x85, 0xC9,        // 3: test ecx, ecx
        0x74, 0x01,        // 5: jz 8
        0xC3,              // 7: ret
        0xC3,              // 8: ret
    };
    ASSERT_FINDINGS(shr_imm_test_jz, "redundant TEST after shift", 1);

    // sar rax, 3 ; test rax, rax ; setz cl ; ret -- no branch: the
    // straight-line walk, where RET makes CF/OF dead. The SETcc keeps ZF live;
    // with a bare RET tail nothing would read the test's flags at all and
    // "dead compare" would take the site (asserted below).
    static const uint8_t sar_test_ret[] = {
        0x48, 0xC1, 0xF8, 0x03,  // sar rax, 3
        0x48, 0x85, 0xC0,        // test rax, rax
        0x0F, 0x94, 0xC1,        // setz cl
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(sar_test_ret, "redundant TEST after shift", 1);

    static const uint8_t sar_test_dead[] = {
        0x48, 0xC1, 0xF8, 0x03,  // sar rax, 3
        0x48, 0x85, 0xC0,        // test rax, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(sar_test_dead, "dead compare", 1);

    // The shared window: the test may sit past instructions that write
    // neither the flags nor the tested register (flags_gap_transparent).
    const int one_gap = APX_NDD_WINDOW >= 3 ? 1 : 0;
    static const uint8_t shr_gap_test[] = {
        0x48, 0xC1, 0xE8, 0x05,  // shr rax, 5
        0x48, 0x89, 0xCB,        // mov rbx, rcx
        0x48, 0x85, 0xC0,        // test rax, rax
        0x0F, 0x94, 0xC1,        // setz cl (keeps ZF live, so not a dead compare)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(shr_gap_test, "redundant TEST after shift", one_gap);

    // shl rax, cl -- a CL count may mask to zero and write no flags: not a
    // producer (the hole that keeps shifts out of the general fold).
    static const uint8_t shl_cl_test[] = {
        0x48, 0xD3, 0xE0,  // shl rax, cl
        0x48, 0x85, 0xC0,  // test rax, rax
        0xC3,              // ret
    };
    // The test itself is a correct "dead compare": nothing reads the flags
    // it sets, which is a second finding here and not this check's.
    ASSERT_FINDINGS_AMONG(shl_cl_test, "redundant TEST after shift", 0, 1);

    // shl rax, 64 -- the hardware masks the count to zero: no flags written.
    static const uint8_t shl_masked_zero_test[] = {
        0x48, 0xC1, 0xE0, 0x40,  // shl rax, 64
        0x48, 0x85, 0xC0,        // test rax, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(shl_masked_zero_test, "redundant TEST after shift",
                          0, 1);   // the dead test again

    // rol rax, 1 -- rotates write only CF/OF, never SF/ZF/PF: the test
    // computes flags the rotate did not.
    static const uint8_t rol_test[] = {
        0x48, 0xD1, 0xC0,  // rol rax, 1
        0x48, 0x85, 0xC0,  // test rax, rax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG(rol_test, "redundant TEST after shift", 0, 1);

    // shl rax, 2 ; test ; jb -- the branch reads CF, which the test cleared
    // and the shift left as the last bit shifted out: suppress. (Count 2
    // sidesteps check_shl_one's separate finding on by-one shls.)
    static const uint8_t shl_test_jb[] = {
        0x48, 0xC1, 0xE0, 0x02,  // shl rax, 2
        0x48, 0x85, 0xC0,        // test rax, rax
        0x72, 0x00,              // jb +0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(shl_test_jb, "redundant TEST after shift", 0, 1);

    // shl rax, 2 ; test ; jne ; adc -- the fall-through successor reads CF:
    // suppress despite the ZF-only branch.
    static const uint8_t shl_test_jne_adc[] = {
        0x48, 0xC1, 0xE0, 0x02,  // 0: shl rax, 2
        0x48, 0x85, 0xC0,        // 4: test rax, rax
        0x75, 0x03,              // 7: jne 12
        0x83, 0xD2, 0x00,        // 9: adc edx, 0
        0xC3,                    // 12: ret
    };
    ASSERT_FINDINGS(shl_test_jne_adc, "redundant TEST after shift", 0);

    // shl rax, 2 ; test eax, eax -- width mismatch: the narrow test reads SF
    // at bit 31 where the 64-bit shift set it at bit 63 (and, writing flags,
    // it also ends the window).
    static const uint8_t shl_test_narrow[] = {
        0x48, 0xC1, 0xE0, 0x02,  // shl rax, 2
        0x85, 0xC0,              // test eax, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(shl_test_narrow, "redundant TEST after shift", 0, 1);

    // An incoming direct edge onto the test reaches it without the shift:
    // suppress (shared window guard).
    static const uint8_t shl_test_edge_on_test[] = {
        0x48, 0xC1, 0xE0, 0x02,  // 0: shl rax, 2
        0x48, 0x85, 0xC0,        // 4: test rax, rax  <- branch target
        0xEB, 0xFB,              // 7: jmp 4
    };
    ASSERT_FINDINGS(shl_test_edge_on_test, "redundant TEST after shift", 0);

    // A jne whose target lies outside the scanned bytes cannot be walked:
    // conservatively suppress.
    static const uint8_t shl_test_jne_out[] = {
        0x48, 0xC1, 0xE0, 0x02,  // 0: shl rax, 2
        0x48, 0x85, 0xC0,        // 4: test rax, rax
        0x75, 0x10,              // 7: jne 25 (out of buffer)
        0xC3,                    // 9: ret
    };
    ASSERT_FINDINGS(shl_test_jne_out, "redundant TEST after shift", 0);

    // shl rax, 2 ; test ; jne over a call -- the walks use the call-kills
    // reading: flags do not survive a call in either ABI (the argument the
    // RET case rests on), so a successor that immediately calls leaves CF/OF
    // dead. This is the real panic-counter shape, whose jne targets
    // call is_zero_slow_path.
    static const uint8_t shl_test_jne_call[] = {
        0x48, 0xC1, 0xE0, 0x02,        // 0: shl rax, 2
        0x48, 0x85, 0xC0,              // 4: test rax, rax
        0x75, 0x03,                    // 7: jne 12
        0x31, 0xC9,                    // 9: xor ecx, ecx
        0xC3,                          // 11: ret
        0xE8, 0x00, 0x00, 0x00, 0x00,  // 12: call +0
        0xC3,                          // 17: ret
    };
    ASSERT_FINDINGS(shl_test_jne_call, "redundant TEST after shift", 1);

    // sar rax, 3 ; test ; call -- the straight-line walk with the same
    // call-kills reading.
    static const uint8_t sar_test_call[] = {
        0x48, 0xC1, 0xF8, 0x03,        // sar rax, 3
        0x48, 0x85, 0xC0,              // test rax, rax
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call +0
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(sar_test_call, "redundant TEST after shift", 1);
}

// A frame slot loaded again while another register still holds what the
// first load read: the reload is a register copy. See frame_step.
static void check_frame_reload_test(void)
{
    int total;

    // mov rax, [rsp+8] ; mov rcx, rdx ; mov rbx, [rsp+8] -- MOV RBX, RAX.
    static const uint8_t reload[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x89, 0xD1,              // mov rcx, rdx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(reload, "redundant reload", 1);

    // The 32-bit form: both loads zero-extend, so MOV EBX, EAX is exact.
    static const uint8_t reload32[] = {
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0x8B, 0x5C, 0x24, 0x08,        // mov ebx, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(reload32, "redundant reload", 1);

    // Through the frame pointer, in a function whose prologue made it one.
    // The fall-through of a conditional branch keeps the claim: the reload
    // is reached only by falling through, so the first load ran.
    static const uint8_t via_rbp[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0x48, 0x8B, 0x45, 0xF8,        // mov rax, [rbp-8]
        0x48, 0x85, 0xC9,              // test rcx, rcx
        0x74, 0x04,                    // je +4
        0x48, 0x8B, 0x55, 0xF8,        // mov rdx, [rbp-8]
        0x5D,                          // pop rbp
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(via_rbp, "redundant reload", 1);

    // Without that prologue RBP is a callee-saved register like any other,
    // and [rbp-8] may be a heap word: an atomic, which x86 loads with a
    // plain MOV.
    static const uint8_t rbp_not_frame[] = {
        0x48, 0x8B, 0x45, 0xF8,        // mov rax, [rbp-8]
        0x48, 0x8B, 0x55, 0xF8,        // mov rdx, [rbp-8]
        0xC3,                          // ret
    };
    assert(count_findings(rbp_not_frame, sizeof(rbp_not_frame),
        "redundant reload", &total, 0) == 0);

    // Nor anywhere through a pointer, which is where the shape is atomics
    // and `volatile`.
    static const uint8_t heap[] = {
        0x48, 0x8B, 0x47, 0x08,        // mov rax, [rdi+8]
        0x48, 0x8B, 0x57, 0x08,        // mov rdx, [rdi+8]
        0xC3,                          // ret
    };
    assert(count_findings(heap, sizeof(heap), "redundant reload", &total,
        0) == 0);

    // A store that may land on the slot: one overlapping it through the
    // same base, and one through a pointer, which may be the slot's address.
    static const uint8_t overlapping_store[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x89, 0x4C, 0x24, 0x0C,        // mov [rsp+12], ecx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(overlapping_store, sizeof(overlapping_store),
        "redundant reload", &total, 0) == 0);
    static const uint8_t pointer_store[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x89, 0x0F,              // mov [rdi], rcx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(pointer_store, sizeof(pointer_store),
        "redundant reload", &total, 0) == 0);
    // A disjoint slot through the same base provably misses it.
    static const uint8_t disjoint_store[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x89, 0x4C, 0x24, 0x10,  // mov [rsp+16], rcx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(disjoint_store, "redundant reload", 1);

    // The register holding the value is overwritten, at any width.
    static const uint8_t holder_written[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0xB0, 0x01,                    // mov al, 1
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(holder_written, sizeof(holder_written),
        "redundant reload", &total, 0) == 0);

    // RSP moves, and every slot named through it with it.
    static const uint8_t rsp_moved[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x83, 0xEC, 0x08,        // sub rsp, 8
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(rsp_moved, sizeof(rsp_moved), "redundant reload",
        &total, 0) == 0);

    // A call, and a branch onto the reload: paths the table did not walk.
    static const uint8_t across_call[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call +0
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(across_call, sizeof(across_call),
        "redundant reload", &total, 0) == 0);
    static const uint8_t side_entry[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x74, 0x00,                    // je +0 (onto the reload)
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(side_entry, sizeof(side_entry), "redundant reload",
        &total, 0) == 0);

    // The widths must agree, and the segment must be the stack's.
    static const uint8_t widths_differ[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x8B, 0x5C, 0x24, 0x08,        // mov ebx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(widths_differ, sizeof(widths_differ),
        "redundant reload", &total, 0) == 0);
    static const uint8_t fs_slot[] = {
        0x64, 0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, fs:[rsp+8]
        0x64, 0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, fs:[rsp+8]
        0xC3,                                // ret
    };
    assert(count_findings(fs_slot, sizeof(fs_slot), "redundant reload",
        &total, 0) == 0);

    // A push lands below RSP, not at the [RSP+0] XED reports for it, and
    // moves RSP: nothing survives it.
    static const uint8_t push_between[] = {
        0x48, 0x8B, 0x04, 0x24,        // mov rax, [rsp]
        0x51,                          // push rcx
        0x48, 0x8B, 0x1C, 0x24,        // mov rbx, [rsp]
        0xC3,                          // ret
    };
    assert(count_findings(push_between, sizeof(push_between),
        "redundant reload", &total, 0) == 0);

    // A load that replaces its own base names nothing afterwards.
    static const uint8_t own_base[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0x48, 0x8B, 0x6D, 0xF8,        // mov rbp, [rbp-8]
        0x48, 0x8B, 0x45, 0xF8,        // mov rax, [rbp-8]
        0xC3,                          // ret
    };
    assert(count_findings(own_base, sizeof(own_base), "redundant reload",
        &total, 0) == 0);

    // RBP is the frame pointer again in the blocks laid out after the
    // epilogue, which are reached from the body -- but not across a call
    // target, where it is some other function's.
    static const uint8_t after_epilogue[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0x74, 0x02,                    // je +2
        0x5D,                          // pop rbp
        0xC3,                          // ret
        0x48, 0x8B, 0x45, 0xF8,        // mov rax, [rbp-8]
        0x48, 0x8B, 0x55, 0xF8,        // mov rdx, [rbp-8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(after_epilogue, "redundant reload", 1);
    static const uint8_t next_function[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0xE8, 0x02, 0x00, 0x00, 0x00,  // call +2 (the next function)
        0x5D,                          // pop rbp
        0xC3,                          // ret
        0x48, 0x8B, 0x45, 0xF8,        // mov rax, [rbp-8]
        0x48, 0x8B, 0x55, 0xF8,        // mov rdx, [rbp-8]
        0xC3,                          // ret
    };
    assert(count_findings(next_function, sizeof(next_function),
        "redundant reload", &total, 0) == 0);
}

// A frame slot read straight back after a store: the store's source still
// holds the bytes, so the load is a register copy. See frame_step.
static void check_frame_forward_test(void)
{
    int total;

    // mov [rsp+8], rax ; mov rbx, [rsp+8] -- MOV RBX, RAX; the store stays.
    static const uint8_t forward[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(forward, "load of a just-stored value", 1);

    // A spill sequence writes several slots before reading any back; the
    // disjoint stores between leave the claim standing.
    static const uint8_t spill_run[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0x48, 0x89, 0x45, 0xF8,        // mov [rbp-8], rax
        0x48, 0x89, 0x5D, 0xF0,        // mov [rbp-16], rbx
        0x89, 0x4D, 0xEC,              // mov [rbp-20], ecx
        0x48, 0x8B, 0x55, 0xF8,        // mov rdx, [rbp-8]
        0x5D,                          // pop rbp
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(spill_run, "load of a just-stored value", 1);

    // Read back into the register it came from: at 32 bits the load
    // zero-extends, so it is MOV EAX, EAX ...
    static const uint8_t same32[] = {
        0x89, 0x44, 0x24, 0x08,        // mov [rsp+8], eax
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(same32, "load of a just-stored value", 1);
    // ... and at 64 there is nothing to copy, which is not this row.
    static const uint8_t same64[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(same64, sizeof(same64),
        "load of a just-stored value", &total, 0) == 0);

    // The source rewritten after the store no longer holds the bytes.
    static const uint8_t source_written[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x83, 0xC0, 0x01,        // add rax, 1
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(source_written, sizeof(source_written),
        "load of a just-stored value", &total, 0) == 0);

    // A narrower load reads part of the bytes; the widths must agree.
    static const uint8_t narrower[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x8B, 0x5C, 0x24, 0x08,        // mov ebx, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(narrower, sizeof(narrower),
        "load of a just-stored value", &total, 0) == 0);

    // An immediate store leaves no register holding the value.
    static const uint8_t immediate[] = {
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00,  // mov [rsp+8], 5
        0x48, 0x8B, 0x5C, 0x24, 0x08,                          // mov rbx, [rsp+8]
        0xC3,                                                  // ret
    };
    assert(count_findings(immediate, sizeof(immediate),
        "load of a just-stored value", &total, 0) == 0);

    // A later store over the slot from another register is what the load
    // reads: the claim moves to that register, and the first is forgotten.
    static const uint8_t restored[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x89, 0x4C, 0x24, 0x08,  // mov [rsp+8], rcx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // mov rbx, [rsp+8]
        0x48, 0x89, 0xC2,              // mov rdx, rax
        0xC3,                          // ret
    };
    assert(count_findings(restored, sizeof(restored),
        "load of a just-stored value", &total, 0) == 1);
}

// A frame slot loaded into the register that already holds it: the load
// goes. See frame_step.
static void check_frame_held_test(void)
{
    int total;

    // The same slot loaded twice into the same register, across a
    // conditional fall-through -- the uutils shape in issue #29.
    static const uint8_t twice[] = {
        0x48, 0x8B, 0x84, 0x24, 0xE0, 0x00, 0x00, 0x00,  // mov rax, [rsp+0xe0]
        0x80, 0xB8, 0x8C, 0x00, 0x00, 0x00, 0x01,        // cmp byte [rax+0x8c], 1
        0x75, 0x08,                                      // jne +8
        0x48, 0x8B, 0x84, 0x24, 0xE0, 0x00, 0x00, 0x00,  // mov rax, [rsp+0xe0]
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(twice, "load of a value the register still holds", 1);

    // At 32 bits too: the register is unwritten, so bits 63:32 are still
    // the zeros the first load left.
    static const uint8_t twice32[] = {
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0x89, 0xC1,                    // mov ecx, eax
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(twice32, "load of a value the register still holds", 1);

    // A 64-bit store read back into its own source.
    static const uint8_t store64[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(store64, "load of a value the register still holds", 1);
    // At 32 bits the load zeroes bits 63:32 the store never saw: that is
    // a MOV EAX, EAX, the store-forward row's.
    static const uint8_t store32[] = {
        0x89, 0x44, 0x24, 0x08,        // mov [rsp+8], eax
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(store32, sizeof(store32),
        "load of a value the register still holds", &total, 0) == 0);

    // A pointer walk replaces the base, not the slot: the second load
    // reads the same frame slot, so it is still a finding -- but a load
    // through the loaded pointer is a different address.
    static const uint8_t walk[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x8B, 0x00,              // mov rax, [rax]
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0xC3,                          // ret
    };
    assert(count_findings(walk, sizeof(walk),
        "load of a value the register still holds", &total, 0) == 0);
}

// A frame slot stored twice with nothing able to read it between: the first
// store is dead. See frame_step.
static void check_frame_dead_store_test(void)
{
    int total;

    // mov [rsp+8], rax ; mov rcx, rdx ; mov [rsp+8], rbx -- the first goes.
    static const uint8_t dead[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x89, 0xD1,              // mov rcx, rdx
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(dead, "dead store to a frame slot", 1);

    // Immediates and narrow stores count: the bytes are the store's only
    // effect at any width.
    static const uint8_t immediates[] = {
        0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,  // mov dword [rsp+8], 0
        0x88, 0x4C, 0x24, 0x10,                          // mov [rsp+16], cl
        0x89, 0x54, 0x24, 0x08,                          // mov [rsp+8], edx
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(immediates, "dead store to a frame slot", 1);

    // The finding names the first store, not the second.
    {
        char *buf = NULL;
        size_t bufsz = 0;
        FILE *mem = open_memstream(&buf, &bufsz);
        assert(mem != NULL);
        FILE *saved = stdout;
        fflush(stdout);
        stdout = mem;
        check_instructions(dead, sizeof(dead), 0, true, NULL, 0,
            X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL);
        fflush(mem);
        stdout = saved;
        fclose(mem);
        assert(buf != NULL &&
            strstr(buf, "dead store to a frame slot at offset: 0x0:") !=
                NULL);
        free(buf);
    }

    // A read of the slot between keeps it alive -- an overlapping read
    // through the same base, or a read through the other frame base.
    static const uint8_t read_between[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x8B, 0x4C, 0x24, 0x0C,        // mov ecx, [rsp+12]
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    assert(count_findings(read_between, sizeof(read_between),
        "dead store to a frame slot", &total, 0) == 0);
    static const uint8_t other_base_read[] = {
        0x55,                          // push rbp
        0x48, 0x89, 0xE5,              // mov rbp, rsp
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x8B, 0x4D, 0x08,        // mov rcx, [rbp+8]
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0x5D,                          // pop rbp
        0xC3,                          // ret
    };
    assert(count_findings(other_base_read, sizeof(other_base_read),
        "dead store to a frame slot", &total, 0) == 0);
    // A disjoint read through the same base does not.
    static const uint8_t disjoint_read[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x8B, 0x4C, 0x24, 0x10,  // mov rcx, [rsp+16]
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(disjoint_read, "dead store to a frame slot", 1);

    // Any access through a pointer may read the slot, or fault into a
    // handler that reads the frame -- a load or a store alike.
    static const uint8_t pointer_store[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x89, 0x0F,              // mov [rdi], rcx
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    assert(count_findings(pointer_store, sizeof(pointer_store),
        "dead store to a frame slot", &total, 0) == 0);
    // And so may a divide.
    static const uint8_t divide[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0xF7, 0xF1,              // div rcx
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    assert(count_findings(divide, sizeof(divide),
        "dead store to a frame slot", &total, 0) == 0);

    // On the taken path of a branch the overwrite does not happen.
    static const uint8_t branch[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x85, 0xC0,              // test rax, rax
        0x74, 0x05,                    // je +5
        0x48, 0x89, 0x5C, 0x24, 0x08,  // mov [rsp+8], rbx
        0xC3,                          // ret
    };
    assert(count_findings(branch, sizeof(branch),
        "dead store to a frame slot", &total, 0) == 0);

    // The second store must cover exactly the same bytes.
    static const uint8_t narrower[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x89, 0x5C, 0x24, 0x08,        // mov [rsp+8], ebx
        0xC3,                          // ret
    };
    assert(count_findings(narrower, sizeof(narrower),
        "dead store to a frame slot", &total, 0) == 0);

    // A read-modify-write is not a store whose only effect is its bytes.
    static const uint8_t rmw[] = {
        0x48, 0x83, 0x44, 0x24, 0x08, 0x01,  // add qword [rsp+8], 1
        0x48, 0x89, 0x5C, 0x24, 0x08,        // mov [rsp+8], rbx
        0xC3,                                // ret
    };
    assert(count_findings(rmw, sizeof(rmw), "dead store to a frame slot",
        &total, 0) == 0);
}

// A store of the bytes a frame slot already holds: the store goes. See
// frame_step.
static void check_frame_silent_store_test(void)
{
    int total;

    // A slot loaded, branched on, and written back unchanged.
    static const uint8_t written_back[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x85, 0xC0,              // test rax, rax
        0x74, 0x05,                    // je +5
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(written_back, "store of a value the slot already holds",
        1);

    // Stored twice from one register with a read between, so the first is
    // not dead; the second still writes nothing new.
    static const uint8_t stored_twice[] = {
        0x89, 0x44, 0x24, 0x08,        // mov [rsp+8], eax
        0x8B, 0x4C, 0x24, 0x08,        // mov ecx, [rsp+8]
        0x89, 0x44, 0x24, 0x08,        // mov [rsp+8], eax
        0xC3,                          // ret
    };
    assert(count_findings(stored_twice, sizeof(stored_twice),
        "store of a value the slot already holds", &total, 0) == 1);
    assert(count_findings(stored_twice, sizeof(stored_twice),
        "dead store to a frame slot", &total, 0) == 0);

    // With nothing between, the pair is the dead store's: one rewrite per
    // site.
    static const uint8_t adjacent[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(adjacent, "dead store to a frame slot", 1);

    // The same immediate again, across a branch; and a different one,
    // which is not.
    static const uint8_t same_constant[] = {
        0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,  // mov dword [rsp+8], 1
        0x85, 0xC0,                                      // test eax, eax
        0x74, 0x08,                                      // je +8
        0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,  // mov dword [rsp+8], 1
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(same_constant, "store of a value the slot already holds",
        1);
    static const uint8_t other_constant[] = {
        0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,  // mov dword [rsp+8], 1
        0x85, 0xC0,                                      // test eax, eax
        0x74, 0x08,                                      // je +8
        0xC7, 0x44, 0x24, 0x08, 0x02, 0x00, 0x00, 0x00,  // mov dword [rsp+8], 2
        0xC3,                                            // ret
    };
    assert(count_findings(other_constant, sizeof(other_constant),
        "store of a value the slot already holds", &total, 0) == 0);

    // The register changed since, or the slot was overwritten through a
    // pointer that may name it.
    static const uint8_t register_changed[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0xFF, 0xC0,              // inc rax
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0xC3,                          // ret
    };
    assert(count_findings(register_changed, sizeof(register_changed),
        "store of a value the slot already holds", &total, 0) == 0);
    static const uint8_t slot_changed[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // mov rax, [rsp+8]
        0x48, 0x89, 0x0F,              // mov [rdi], rcx
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0xC3,                          // ret
    };
    assert(count_findings(slot_changed, sizeof(slot_changed),
        "store of a value the slot already holds", &total, 0) == 0);

    // A 64-bit store of a register a 32-bit load filled writes eight bytes
    // where four were read: the widths must agree.
    static const uint8_t wider[] = {
        0x8B, 0x44, 0x24, 0x08,        // mov eax, [rsp+8]
        0x48, 0x89, 0x44, 0x24, 0x08,  // mov [rsp+8], rax
        0xC3,                          // ret
    };
    assert(count_findings(wider, sizeof(wider),
        "store of a value the slot already holds", &total, 0) == 0);
}

// A value moved between the register files by storing it to a frame slot
// and loading it back: MOVD/MOVQ does it without memory. See frame_step.
static void check_frame_bitcast_test(void)
{
    int total;

    // movsd [rsp+8], xmm0 ; mov rax, [rsp+8] -- MOVQ RAX, XMM0, five bytes
    // for five.
    static const uint8_t to_gpr[] = {
        0xF2, 0x0F, 0x11, 0x44, 0x24, 0x08,  // movsd [rsp+8], xmm0
        0x48, 0x8B, 0x44, 0x24, 0x08,        // mov rax, [rsp+8]
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(to_gpr, "bit-cast routed through a frame slot", 1);

    // The other direction: mov [rsp+8], eax ; movss xmm1, [rsp+8] --
    // MOVD XMM1, EAX, four bytes for six. Both zero bits 127:32.
    static const uint8_t to_xmm[] = {
        0x89, 0x44, 0x24, 0x08,              // mov [rsp+8], eax
        0xF3, 0x0F, 0x10, 0x4C, 0x24, 0x08,  // movss xmm1, [rsp+8]
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(to_xmm, "bit-cast routed through a frame slot", 1);

    // A 3-byte load through the frame pointer is shorter than the 4-byte
    // MOVD that would replace it.
    static const uint8_t longer[] = {
        0x55,                                // push rbp
        0x48, 0x89, 0xE5,                    // mov rbp, rsp
        0x66, 0x0F, 0x7E, 0x45, 0xF8,        // movd [rbp-8], xmm0
        0x8B, 0x45, 0xF8,                    // mov eax, [rbp-8]
        0x5D,                                // pop rbp
        0xC3,                                // ret
    };
    assert(count_findings(longer, sizeof(longer),
        "bit-cast routed through a frame slot", &total, 0) == 0);

    // The XMM register rewritten in between, at any width.
    static const uint8_t xmm_written[] = {
        0xF2, 0x0F, 0x11, 0x44, 0x24, 0x08,  // movsd [rsp+8], xmm0
        0xC5, 0xFC, 0x57, 0xC0,              // vxorps ymm0, ymm0, ymm0
        0x48, 0x8B, 0x44, 0x24, 0x08,        // mov rax, [rsp+8]
        0xC3,                                // ret
    };
    assert(count_findings(xmm_written, sizeof(xmm_written),
        "bit-cast routed through a frame slot", &total, 0) == 0);
    static const uint8_t zeroall[] = {
        0xF2, 0x0F, 0x11, 0x44, 0x24, 0x08,  // movsd [rsp+8], xmm0
        0xC5, 0xFC, 0x77,                    // vzeroall
        0x48, 0x8B, 0x44, 0x24, 0x08,        // mov rax, [rsp+8]
        0xC3,                                // ret
    };
    assert(count_findings(zeroall, sizeof(zeroall),
        "bit-cast routed through a frame slot", &total, 0) == 0);

    // The widths must agree: four bytes stored, eight loaded.
    static const uint8_t widths[] = {
        0xF3, 0x0F, 0x11, 0x44, 0x24, 0x08,  // movss [rsp+8], xmm0
        0x48, 0x8B, 0x44, 0x24, 0x08,        // mov rax, [rsp+8]
        0xC3,                                // ret
    };
    assert(count_findings(widths, sizeof(widths),
        "bit-cast routed through a frame slot", &total, 0) == 0);

    // A masked EVEX load merges where the mask is clear; MOVD does not.
    static const uint8_t masked[] = {
        0x89, 0x44, 0x24, 0x08,                    // mov [rsp+8], eax
        0x62, 0xF1, 0x7E, 0x09, 0x10, 0x4C, 0x24, 0x02,  // vmovss xmm1{k1}, [rsp+8]
        0xC3,                                      // ret
    };
    assert(count_findings(masked, sizeof(masked),
        "bit-cast routed through a frame slot", &total, 0) == 0);
}

// A constant another register still holds, and one the destination already
// holds. One of the two state machines carried across the scan. See
// const_remat_step.
static void check_const_remat_test(void)
{
    int total;

    // mov r10d, 2 ; mov edi, 2 -- the second is `mov edi, r10d`, three bytes
    // against five, but only worth it where a register copy is eliminated at
    // rename.
    static const uint8_t remat[] = {
        0x41, 0xBA, 0x02, 0x00, 0x00, 0x00,  // mov r10d, 2
        0xBF, 0x02, 0x00, 0x00, 0x00,        // mov edi, 2
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_TARGET(remat, "rematerialized constant", 1,
                           X86LINT_TARGET_SKYLAKE);
    ASSERT_FINDINGS_TARGET(remat, "rematerialized constant", 1,
                           X86LINT_TARGET_ZEN);
    ASSERT_FINDINGS_TARGET(remat, "rematerialized constant", 1,
                           X86LINT_TARGET_SAPPHIRERAPIDS);
    // Without elimination the copy serializes two independent instructions,
    // trading a cycle for two bytes.
    ASSERT_FINDINGS_TARGET(remat, "rematerialized constant", 0,
                           X86LINT_TARGET_ICELAKE);
    ASSERT_FINDINGS_TARGET(remat, "rematerialized constant", 0,
                           X86LINT_TARGET_GENERIC);

    // The destination itself already holds the value, so the move is dead
    // rather than replaceable: reported at every target.
    static const uint8_t already[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,  // mov eax, 1
        0x89, 0xD1,                    // mov ecx, edx
        0xB8, 0x01, 0x00, 0x00, 0x00,  // mov eax, 1 (dead)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(already, "redundant MOV constant", 1,
                           X86LINT_TARGET_GENERIC);

    // Regression: the three MOV-immediate forms leave three different values
    // behind. A 32-bit write zero-extends, where the 64-bit imm32 form
    // sign-extends, so these two registers do NOT agree and neither finding
    // applies. Reading the raw immediate for both made them compare equal,
    // which reported glibc's __isoc23_strtoul clamp as a redundant move.
    static const uint8_t widths_differ[] = {
        0xBA, 0xFF, 0xFF, 0xFF, 0xFF,              // mov edx, 0xffffffff
        0x48, 0xC7, 0xC2, 0xFF, 0xFF, 0xFF, 0xFF,  // mov rdx, -1
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS_TARGET(widths_differ, "redundant MOV constant", 0,
                           X86LINT_TARGET_SKYLAKE);
    assert(count_findings_target(widths_differ, sizeof(widths_differ),
        "rematerialized constant", &total, 0, X86LINT_TARGET_SKYLAKE) == 0);

    // A call clears the map: the callee may write any caller-saved register,
    // and this scan does not follow it.
    static const uint8_t across_call[] = {
        0x41, 0xBA, 0x02, 0x00, 0x00, 0x00,  // mov r10d, 2
        0xE8, 0x00, 0x00, 0x00, 0x00,        // call +0
        0xBF, 0x02, 0x00, 0x00, 0x00,        // mov edi, 2
        0xC3,                                // ret
    };
    assert(count_findings_target(across_call, sizeof(across_call),
        "rematerialized constant", &total, 0, X86LINT_TARGET_SKYLAKE) == 0);

    // Zero defers to "suboptimal MOV zero", whose XOR is two bytes rather
    // than three and breaks the dependency the copy would create.
    static const uint8_t zeros[] = {
        0x41, 0xBA, 0x00, 0x00, 0x00, 0x00,  // mov r10d, 0
        0xBF, 0x00, 0x00, 0x00, 0x00,        // mov edi, 0
        0xC3,                                // ret
    };
    assert(count_findings_target(zeros, sizeof(zeros),
        "rematerialized constant", &total, 0, X86LINT_TARGET_SKYLAKE) == 0);
    assert(count_findings_target(zeros, sizeof(zeros), "suboptimal MOV zero",
        &total, 0, X86LINT_TARGET_SKYLAKE) == 2);
}

// The four small sound checks promoted from tools/shapescan: a conditional
// move onto itself, a lane-0 extract, a NEG folded into the arithmetic that
// consumes it, and a zero-extension of bits a producer already zeroed.
static void check_small_sound_test(void)
{
    // cmove rax, rax -- a 64-bit conditional move onto itself is a pure
    // no-op whatever the flags say.
    static const uint8_t cmov_self64[] = {
        0x48, 0x0F, 0x44, 0xC0,  // cmove rax, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(cmov_self64, "redundant CMOVcc reg, reg", 1);

    // The 32-bit form writes its destination zero-extended whether or not
    // the condition holds, so it is a no-op only while bits 63:32 are dead;
    // the mov that follows kills them.
    static const uint8_t cmov_self32[] = {
        0x0F, 0x44, 0xC0,  // cmove eax, eax
        0x89, 0xD0,        // mov eax, edx (kills rax)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(cmov_self32, "redundant CMOVcc reg, reg", 1);

    // The same pair with nothing to kill the upper half: a register escapes
    // across a return, so the zero-extension may be observed.
    static const uint8_t cmov_self32_live[] = {
        0x0F, 0x44, 0xC0,  // cmove eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(cmov_self32_live, "redundant CMOVcc reg, reg", 0);

    // pextrd eax, xmm0, 0 is movd eax, xmm0 in four bytes instead of six,
    // and on SSE2 instead of SSE4.1.
    static const uint8_t pextr0[] = {
        0x66, 0x0F, 0x3A, 0x16, 0xC0, 0x00,  // pextrd eax, xmm0, 0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(pextr0, "suboptimal lane-0 extract", 1);
    static const uint8_t vextract0[] = {
        0xC4, 0xE3, 0x79, 0x17, 0xC1, 0x00,  // vextractps ecx, xmm0, 0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(vextract0, "suboptimal lane-0 extract", 1);

    // neg edx ; add r14d, edx -- one sub, with the flags dead at the ret.
    // The negated value has to be killed explicitly: a register is
    // conservatively live across a return, since it can escape as a return
    // value or in a callee-saved slot.
    static const uint8_t neg_add[] = {
        0xF7, 0xDA,        // neg edx
        0x41, 0x01, 0xD6,  // add r14d, edx
        0x89, 0xCA,        // mov edx, ecx (kills the negated value)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(neg_add, "NEG foldable into ADD/SUB", 1);

    // shr edx, 24 leaves at most bits 7:0 standing and zero-extends to 64,
    // so the movzx clears nothing.
    static const uint8_t shr_movzx[] = {
        0xC1, 0xEA, 0x18,  // shr edx, 24
        0x0F, 0xB6, 0xD2,  // movzx edx, dl
        0xC3,              // ret
    };
    ASSERT_FINDINGS(shr_movzx, "redundant zero-extension", 1);

    // setz al writes 0 or 1 into AL alone, so masking AL with 1 is
    // redundant -- and the guarantee reaching only bit 8 is what stops the
    // same producer from excusing a movzx eax, al, which clears bits the
    // SETcc never touched and is the shipped SETcc zero-extension finding.
    static const uint8_t setcc_and1[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x24, 0x01,        // and al, 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(setcc_and1, "redundant zero-extension", 1);

    // An AND mask is its immediate sign-extended to the operand width:
    // `and esi, -17` (imm8 0xEF) clears bit 4 alone and leaves bits 31:8 for
    // the movzx to clear, where `and esi, 0x7f` has already cleared them.
    // tools/rwfuzz ran the deletion after the first.
    static const uint8_t and_negative[] = {
        0x83, 0xE6, 0xEF,        // and esi, -17
        0x40, 0x0F, 0xB6, 0xF6,  // movzx esi, sil
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(and_negative, "redundant zero-extension", 0);
    static const uint8_t and_narrow[] = {
        0x83, 0xE6, 0x7F,        // and esi, 0x7f
        0x40, 0x0F, 0xB6, 0xF6,  // movzx esi, sil
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(and_narrow, "redundant zero-extension", 1);
}

// An AND whose imm32 is wide only for bits the register is known not to
// have: setting them gives a sign-extended imm8 and the same result. See
// and_mask_oversized.
static void check_and_mask_oversized_test(void)
{
    // Bits 31:16 are zero after the load, so 0xfffe may as well be -2.
    static const uint8_t movzx_and[] = {
        0x0F, 0xB7, 0x07,              // movzx eax, word [rdi]
        0x25, 0xFE, 0xFF, 0x00, 0x00,  // and eax, 0xfffe
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(movzx_and, "oversized AND mask", 1);

    // An instruction that leaves the register alone may sit between.
    static const uint8_t byte_gap[] = {
        0x0F, 0xB6, 0x0F,                    // movzx ecx, byte [rdi]
        0x89, 0xF2,                          // mov edx, esi
        0x81, 0xE1, 0xFC, 0x00, 0x00, 0x00,  // and ecx, 0xfc
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(byte_gap, "oversized AND mask", 1);

    // A shift's zeros are at the top: 0xff0 is -16 below bit 12.
    static const uint8_t shr_and[] = {
        0xC1, 0xEB, 0x14,                    // shr ebx, 20
        0x81, 0xE3, 0xF0, 0x0F, 0x00, 0x00,  // and ebx, 0xff0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(shr_and, "oversized AND mask", 1);

    // The 32-bit load zeroes bits 63:32 as well, so a 64-bit AND qualifies.
    static const uint8_t and64[] = {
        0x0F, 0xB7, 0x07,                    // movzx eax, word [rdi]
        0x48, 0x25, 0xF0, 0xFF, 0x00, 0x00,  // and rax, 0xfff0
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(and64, "oversized AND mask", 1);

    // A 16-bit AND's imm8 form saves a byte off the 81 /4 encoding, and
    // nothing off the accumulator's.
    static const uint8_t and16[] = {
        0x0F, 0xB6, 0xCB,              // movzx ecx, bl
        0x66, 0x81, 0xE1, 0xF0, 0x0F,  // and cx, 0x0ff0
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(and16, "oversized AND mask", 1);
    static const uint8_t and16_ax[] = {
        0x0F, 0xB6, 0xC3,        // movzx eax, bl
        0x66, 0x25, 0xF0, 0x0F,  // and ax, 0x0ff0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(and16_ax, "oversized AND mask", 0);

    // The mask clears bit 15, which the load may have set.
    static const uint8_t clears_live_bit[] = {
        0x0F, 0xB7, 0x07,              // movzx eax, word [rdi]
        0x25, 0xFE, 0x7F, 0x00, 0x00,  // and eax, 0x7ffe
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(clears_live_bit, "oversized AND mask", 0);

    // A 16-bit write says nothing of bits 31:16.
    static const uint8_t narrow_producer[] = {
        0x66, 0x0F, 0xB6, 0xC3,        // movzx ax, bl
        0x25, 0xFE, 0xFF, 0x00, 0x00,  // and eax, 0xfffe
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(narrow_producer, "oversized AND mask", 0);

    // The register is rewritten in between.
    static const uint8_t rewritten[] = {
        0x0F, 0xB7, 0x07,              // movzx eax, word [rdi]
        0x89, 0xF0,                    // mov eax, esi
        0x25, 0xFE, 0xFF, 0x00, 0x00,  // and eax, 0xfffe
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(rewritten, "oversized AND mask", 0);

    // A path that skips the load reaches the AND.
    static const uint8_t entered[] = {
        0xEB, 0x03,                    // jmp +3
        0x0F, 0xB7, 0x07,              // movzx eax, word [rdi]
        0x25, 0xFE, 0xFF, 0x00, 0x00,  // and eax, 0xfffe
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(entered, "oversized AND mask", 0);

    // The known zeros make the mask all ones: the AND is redundant, which
    // is "suboptimal AND immediate"'s and "redundant zero-extension"'s.
    static const uint8_t noop[] = {
        0x0F, 0xB6, 0x07,              // movzx eax, byte [rdi]
        0x25, 0xFF, 0x00, 0x00, 0x00,  // and eax, 0xff
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_AMONG(noop, "oversized AND mask", 0, 1);
}

// TEST of memory against a mask within one byte of the operand, which a
// byte TEST of that byte answers. A frame slot is a rewrite, anything else
// advice. See test_mem_byte_narrowable.
static void check_test_mem_byte_test(void)
{
    static const char *name = "oversized TEST memory immediate";

    // Byte 1 of an RSP slot: PF differs, and both successors of the JZ
    // overwrite the flags before anything reads them.
    static const uint8_t slot_jz[] = {
        0xF7, 0x44, 0x24, 0x08, 0x00, 0x01, 0x00, 0x00,  // test dword [rsp+8], 0x100
        0x74, 0x03,                                      // jz +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(slot_jz, name, 1);

    // Byte 0 without bit 7 sets every flag alike: no gate at all.
    static const uint8_t slot_low_jp[] = {
        0xF7, 0x44, 0x24, 0x08, 0x40, 0x00, 0x00, 0x00,  // test dword [rsp+8], 0x40
        0x7A, 0x03,                                      // jp +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(slot_low_jp, name, 1);

    // The operand's top byte keeps SF where it was; PF is still dead.
    static const uint8_t slot_top_js[] = {
        0xF7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x80,  // test dword [rsp+8], 0x80000000
        0x78, 0x03,                                      // js +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS(slot_top_js, name, 1);

    // A 16-bit operand loses its prefix as well.
    static const uint8_t slot16[] = {
        0x66, 0xF7, 0x44, 0x24, 0x08, 0x40, 0x00,  // test word [rsp+8], 0x40
        0x74, 0x03,                                // jz +3
        0x31, 0xC9,                                // xor ecx, ecx
        0xC3,                                      // ret
        0x31, 0xC0,                                // xor eax, eax
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS(slot16, name, 1);

    // RBP is a frame pointer once the prologue has made it one.
    static const uint8_t rbp_slot[] = {
        0x55,                                      // push rbp
        0x48, 0x89, 0xE5,                          // mov rbp, rsp
        0xF7, 0x45, 0xFC, 0x00, 0x01, 0x00, 0x00,  // test dword [rbp-4], 0x100
        0x74, 0x03,                                // jz +3
        0x31, 0xC9,                                // xor ecx, ecx
        0x5D,                                      // pop rbp
        0x31, 0xC0,                                // xor eax, eax
        0x5D,                                      // pop rbp
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS(rbp_slot, name, 1);

    // Outside the frame the width of the read may be meant: advice only.
    static const uint8_t heap_jz[] = {
        0xF7, 0x47, 0x0C, 0x00, 0x00, 0x00, 0x01,  // test dword [rdi+0xc], 0x1000000
        0x74, 0x03,                                // jz +3
        0x31, 0xC9,                                // xor ecx, ecx
        0xC3,                                      // ret
        0x31, 0xC0,                                // xor eax, eax
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS(heap_jz, name, 0);
    ASSERT_FINDINGS_CLASSES(heap_jz, name, 1);

    // PF read on the taken side: byte 1's parity is not a zero byte's.
    static const uint8_t pf_live[] = {
        0xF7, 0x44, 0x24, 0x08, 0x00, 0x01, 0x00, 0x00,  // test dword [rsp+8], 0x100
        0x74, 0x03,                                      // jz +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x0F, 0x9A, 0xC0,                                // setp al
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS_CLASSES(pf_live, name, 0);

    // Bit 7 of byte 0 would become SF, which the JS reads.
    static const uint8_t sf_live[] = {
        0xF7, 0x44, 0x24, 0x08, 0x80, 0x00, 0x00, 0x00,  // test dword [rsp+8], 0x80
        0x78, 0x03,                                      // js +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS_CLASSES(sf_live, name, 0);

    // A mask across two bytes has no byte to move to.
    static const uint8_t two_bytes[] = {
        0xF7, 0x44, 0x24, 0x08, 0x80, 0x01, 0x00, 0x00,  // test dword [rsp+8], 0x180
        0x74, 0x03,                                      // jz +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS_CLASSES(two_bytes, name, 0);

    // A 64-bit operand's imm32 sign-extends: bit 31 fills the upper half.
    static const uint8_t sign_extended[] = {
        0x48, 0xF7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x80,  // test qword [rsp+8], -0x80000000
        0x74, 0x03,                                            // jz +3
        0x31, 0xC9,                                            // xor ecx, ecx
        0xC3,                                                  // ret
        0x31, 0xC0,                                            // xor eax, eax
        0xC3,                                                  // ret
    };
    ASSERT_FINDINGS_CLASSES(sign_extended, name, 0);

    // RIP-relative and 32-bit addresses are left alone.
    static const uint8_t rip_relative[] = {
        0xF7, 0x05, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,  // test dword [rip+0x10], 0x100
        0x74, 0x03,                                                  // jz +3
        0x31, 0xC9,                                                  // xor ecx, ecx
        0xC3,                                                        // ret
        0x31, 0xC0,                                                  // xor eax, eax
        0xC3,                                                        // ret
    };
    ASSERT_FINDINGS_CLASSES(rip_relative, name, 0);
    static const uint8_t addr32[] = {
        0x67, 0xF7, 0x47, 0x0C, 0x00, 0x01, 0x00, 0x00,  // test dword [edi+0xc], 0x100
        0x74, 0x03,                                      // jz +3
        0x31, 0xC9,                                      // xor ecx, ecx
        0xC3,                                            // ret
        0x31, 0xC0,                                      // xor eax, eax
        0xC3,                                            // ret
    };
    ASSERT_FINDINGS_CLASSES(addr32, name, 0);

    // The immediate loses three bytes and the displacement, pushed out of
    // its disp8, gains three.
    static const uint8_t disp_grows[] = {
        0xF7, 0x47, 0x7F, 0x00, 0x01, 0x00, 0x00,  // test dword [rdi+0x7f], 0x100
        0x74, 0x03,                                // jz +3
        0x31, 0xC9,                                // xor ecx, ecx
        0xC3,                                      // ret
        0x31, 0xC0,                                // xor eax, eax
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS_CLASSES(disp_grows, name, 0);
}

// A defensive zero-source constant in front of a TZCNT or LZCNT, which
// define that answer themselves. Target-gated: the same MOV is the
// false-dependency break on the cores that still need one. See
// bitscan_default_dead.
static void check_bitscan_default_test(void)
{
    // mov r8d, 0x40 ; tzcnt r8, rsi -- 0x40 is exactly the width TZCNT
    // returns for a zero source, so the MOV is dead where the destination is
    // no longer a phantom input.
    static const uint8_t tzcnt_default[] = {
        0x41, 0xB8, 0x40, 0x00, 0x00, 0x00,  // mov r8d, 0x40
        0xF3, 0x4C, 0x0F, 0xBC, 0xC6,        // tzcnt r8, rsi
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_TARGET(tzcnt_default, "redundant bit-scan default", 1,
                           X86LINT_TARGET_SKYLAKE);
    ASSERT_FINDINGS_TARGET(tzcnt_default, "redundant bit-scan default", 1,
                           X86LINT_TARGET_ZEN);
    ASSERT_FINDINGS_TARGET(tzcnt_default, "redundant bit-scan default", 1,
                           X86LINT_TARGET_SAPPHIRERAPIDS);
    // Through Broadwell the MOV is the mitigation, not dead code, and the
    // conservative default assumes as much.
    ASSERT_FINDINGS_TARGET(tzcnt_default, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SANDYBRIDGE);
    ASSERT_FINDINGS_TARGET(tzcnt_default, "redundant bit-scan default", 0,
                           X86LINT_TARGET_GENERIC);

    // BSF leaves its destination undefined for a zero source -- real silicon
    // preserves it, which is the whole point of the constant -- so the same
    // shape in front of one is load-bearing at any target.
    static const uint8_t bsf_default[] = {
        0xB9, 0x20, 0x00, 0x00, 0x00,  // mov ecx, 0x20
        0x0F, 0xBC, 0xCA,              // bsf ecx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(bsf_default, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SKYLAKE);

    // 0x3f is a sentinel rather than the answer TZCNT already gives, so the
    // MOV is live: this is the BSR-style idiom, not the dead one.
    static const uint8_t wrong_constant[] = {
        0x41, 0xB8, 0x3F, 0x00, 0x00, 0x00,  // mov r8d, 0x3f
        0xF3, 0x4C, 0x0F, 0xBC, 0xC6,        // tzcnt r8, rsi
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_TARGET(wrong_constant, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SKYLAKE);

    // The scan reads the constant: as its source it counts the 64's zeroes,
    // and as an address it loads through it. tools/rwfuzz ran the deletion.
    static const uint8_t self_source[] = {
        0xB9, 0x40, 0x00, 0x00, 0x00,  // mov ecx, 0x40
        0xF3, 0x48, 0x0F, 0xBC, 0xC9,  // tzcnt rcx, rcx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(self_source, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SKYLAKE);
    static const uint8_t self_address[] = {
        0xB9, 0x40, 0x00, 0x00, 0x00,  // mov ecx, 0x40
        0xF3, 0x48, 0x0F, 0xBC, 0x09,  // tzcnt rcx, [rcx]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(self_address, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SKYLAKE);

    // A 16-bit scan writes bits 15:0 only, so a 32-bit MOV's zeroes above
    // them survive it and the MOV is not dead; a 16-bit MOV is.
    static const uint8_t narrow_scan[] = {
        0xB9, 0x10, 0x00, 0x00, 0x00,  // mov ecx, 0x10
        0x66, 0xF3, 0x0F, 0xBC, 0xCE,  // tzcnt cx, si
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(narrow_scan, "redundant bit-scan default", 0,
                           X86LINT_TARGET_SKYLAKE);
    static const uint8_t narrow_both[] = {
        0x66, 0xB9, 0x10, 0x00,        // mov cx, 0x10
        0x66, 0xF3, 0x0F, 0xBC, 0xCE,  // tzcnt cx, si
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(narrow_both, "redundant bit-scan default", 1,
                           X86LINT_TARGET_SKYLAKE);

    // The complementary gate: POPCNT keeps its phantom destination through
    // Cascade Lake, so the dependency-break advice survives on Skylake where
    // the bit-scan half of the same erratum is already fixed.
    static const uint8_t popcnt_bare[] = {
        0xF3, 0x0F, 0xB8, 0xC1,  // popcnt eax, ecx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_TARGET(popcnt_bare, "missing POPCNT dependency break", 1,
                           X86LINT_TARGET_SKYLAKE);
    ASSERT_FINDINGS_TARGET(popcnt_bare, "missing POPCNT dependency break", 0,
                           X86LINT_TARGET_ICELAKE);
    ASSERT_FINDINGS_TARGET(popcnt_bare, "missing POPCNT dependency break", 0,
                           X86LINT_TARGET_SAPPHIRERAPIDS);
    // The same check covers TZCNT, whose erratum ends earlier: on Skylake it
    // must no longer advise an XOR it would also call dead.
    static const uint8_t tzcnt_bare[] = {
        0xF3, 0x4C, 0x0F, 0xBC, 0xC6,  // tzcnt r8, rsi
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_TARGET(tzcnt_bare, "missing POPCNT dependency break", 1,
                           X86LINT_TARGET_SANDYBRIDGE);
    ASSERT_FINDINGS_TARGET(tzcnt_bare, "missing POPCNT dependency break", 0,
                           X86LINT_TARGET_SKYLAKE);
}

// A direct rel8 branch whose displacement is zero arrives where falling
// through arrives, so it is a pure no-op whatever the condition holds. See
// check_branch_to_next.
static void check_branch_to_next_test(void)
{
    static const uint8_t jmp_next[] = {
        0xEB, 0x00,  // jmp .+0
        0xC3,        // ret
    };
    ASSERT_FINDINGS(jmp_next, "branch to the next instruction", 1);

    static const uint8_t jcc_next[] = {
        0x74, 0x00,  // jz .+0
        0xC3,        // ret
    };
    ASSERT_FINDINGS(jcc_next, "branch to the next instruction", 1);

    // A branch that skips an instruction is not this finding.
    static const uint8_t jmp_over[] = {
        0xEB, 0x01,  // jmp .+1
        0x90,        // nop
        0xC3,        // ret
    };
    ASSERT_FINDINGS(jmp_over, "branch to the next instruction", 0);

    // rel32 is excluded: in a relocatable object a zero displacement is an
    // unresolved R_X86_64_PC32 rather than a self-relative zero. The linked
    // form is reported as an oversized branch displacement, which is the
    // other finding this fixture carries.
    static const uint8_t jmp_rel32[] = {
        0xE9, 0x00, 0x00, 0x00, 0x00,  // jmp .+0 (rel32)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_AMONG(jmp_rel32, "branch to the next instruction", 0, 1);

    // CALL pushes a return address; call .+0 is the get-the-PC idiom.
    static const uint8_t call_next[] = {
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call .+0
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(call_next, "branch to the next instruction", 0);

    // LOOP decrements RCX, so deleting it would change a register.
    static const uint8_t loop_next[] = {
        0xE2, 0x00,  // loop .+0
        0xC3,        // ret
    };
    ASSERT_FINDINGS(loop_next, "branch to the next instruction", 0);
}

// Multi-instruction peephole: a vector load whose sole use is the next vector
// instruction's source operand folds into that operand. check_instructions
// reports it against the load when the loaded register is dead after the
// consumer and the load's spelling licenses the consumer's alignment
// requirement. See load_foldable_into_vecop.
static void check_vecop_fold_test(void)
{
    // movaps xmm2, [rdi] ; mulps xmm0, xmm2 ; movaps xmm2, xmm3 -- the aligned
    // load proves the address 16-byte aligned, which is exactly what the
    // legacy-SSE memory operand needs, and the copy kills xmm2:
    // mulps xmm0, [rdi].
    static const uint8_t aligned_legacy[] = {
        0x0F, 0x28, 0x17,  // movaps xmm2, [rdi]
        0x0F, 0x59, 0xC2,  // mulps xmm0, xmm2
        0x0F, 0x28, 0xD3,  // movaps xmm2, xmm3 (kills xmm2)
        0xC3,              // ret
    };
    ASSERT_FINDINGS(aligned_legacy, "load foldable into vector op", 1);

    // A register-form MOVSD writes only the low 64 bits and merges the rest,
    // so the load's upper half survives it: not a kill. tools/rwfuzz ran the
    // fold past one.
    static const uint8_t merged_after[] = {
        0x0F, 0x28, 0x17,        // movaps xmm2, [rdi]
        0x0F, 0x59, 0xC2,        // mulps xmm0, xmm2
        0xF2, 0x0F, 0x10, 0xD3,  // movsd xmm2, xmm3 (merges into xmm2)
        0x0F, 0x29, 0x16,        // movaps [rsi], xmm2
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(merged_after, "load foldable into vector op", 0);

    // vmovdqu xmm1, [rdi] ; vpxor xmm0, xmm2, xmm1 -- an unaligned load proves
    // nothing about the address, but a VEX consumer requires nothing either:
    // vpxor xmm0, xmm2, [rdi].
    static const uint8_t unaligned_vex[] = {
        0xC5, 0xFA, 0x6F, 0x0F,  // vmovdqu xmm1, [rdi]
        0xC5, 0xE9, 0xEF, 0xC1,  // vpxor xmm0, xmm2, xmm1
        0xC5, 0xF8, 0x28, 0xCB,  // vmovaps xmm1, xmm3 (kills xmm1)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(unaligned_vex, "load foldable into vector op", 1);

    // movups xmm2, [rdi] ; mulps xmm0, xmm2 -- the same pair with the
    // alignment proof removed. mulps with a memory operand #GPs on a
    // misaligned address where the movups form does not, so the fold would
    // introduce a fault the original cannot take.
    static const uint8_t unaligned_legacy[] = {
        0x0F, 0x10, 0x17,  // movups xmm2, [rdi]
        0x0F, 0x59, 0xC2,  // mulps xmm0, xmm2
        0x0F, 0x28, 0xD3,  // movaps xmm2, xmm3
        0xC3,              // ret
    };
    ASSERT_FINDINGS(unaligned_legacy, "load foldable into vector op", 0);

    // movaps xmm2, [rdi] ; mulps xmm0, xmm2 ; addps xmm1, xmm2 -- the loaded
    // register is read a second time, so it is not dead and folding would
    // turn one load into two. This is the dominant refusal on real code.
    static const uint8_t reused[] = {
        0x0F, 0x28, 0x17,  // movaps xmm2, [rdi]
        0x0F, 0x59, 0xC2,  // mulps xmm0, xmm2
        0x0F, 0x58, 0xCA,  // addps xmm1, xmm2
        0xC3,              // ret
    };
    ASSERT_FINDINGS(reused, "load foldable into vector op", 0);

    // movaps xmm2, [rdi] ; mulps xmm2, xmm0 -- the consumer writes the loaded
    // register rather than only reading it, so the register is not the operand
    // memory replaces and the only fold with memory in the other slot would
    // store where the original did not.
    static const uint8_t consumer_writes[] = {
        0x0F, 0x28, 0x17,  // movaps xmm2, [rdi]
        0x0F, 0x59, 0xD0,  // mulps xmm2, xmm0
        0xC3,              // ret
    };
    ASSERT_FINDINGS(consumer_writes, "load foldable into vector op", 0);

    // vmovaps xmm1, [rdi] ; vaddps xmm0, xmm1, xmm2 -- the loaded register is
    // the VEX non-destructive source, not the last operand, and no encoding
    // puts a memory operand in that slot. The encodability test refuses it
    // without the check having to know operand positions.
    static const uint8_t wrong_operand_slot[] = {
        0xC5, 0xF8, 0x28, 0x0F,  // vmovaps xmm1, [rdi]
        0xC5, 0xF0, 0x58, 0xC2,  // vaddps xmm0, xmm1, xmm2
        0xC5, 0xF8, 0x28, 0xCB,  // vmovaps xmm1, xmm3
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(wrong_operand_slot, "load foldable into vector op", 0);
}

// Multi-instruction peephole: a vector load read by the first source of a
// commutative VEX instruction folds into it once the sources trade places.
// check_instructions reports it against the load when the loaded register is
// dead after the consumer, which the consumer overwriting it also proves. See
// load_foldable_into_commuted_vecop.
static void check_commuted_vecop_fold_test(void)
{
    // vmovdqu xmm4, [rcx+rdx] ; vpmaddwd xmm4, xmm4, xmm7 -- the first source has
    // no memory form, but PMADDWD is commutative and the destination overwrites
    // the loaded register: vpmaddwd xmm4, xmm7, [rcx+rdx]. V8 emitted this.
    static const uint8_t overwritten[] = {
        0xC5, 0xFA, 0x6F, 0x24, 0x11,  // vmovdqu xmm4, [rcx+rdx]
        0xC5, 0xD9, 0xF5, 0xE7,        // vpmaddwd xmm4, xmm4, xmm7
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(overwritten, "load foldable into commuted vector op", 1);

    // The destination is another register and a later copy kills the loaded one:
    // vpaddd xmm0, xmm2, [rdi].
    static const uint8_t killed_after[] = {
        0xC5, 0xF8, 0x28, 0x0F,  // vmovaps xmm1, [rdi]
        0xC5, 0xF1, 0xFE, 0xC2,  // vpaddd xmm0, xmm1, xmm2
        0xC5, 0xF8, 0x28, 0xCB,  // vmovaps xmm1, xmm3 (kills xmm1)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(killed_after, "load foldable into commuted vector op", 1);

    // The same pair with the loaded register stored afterward: it is live.
    static const uint8_t live_after[] = {
        0xC5, 0xF8, 0x28, 0x0F,  // vmovaps xmm1, [rdi]
        0xC5, 0xF1, 0xFE, 0xC2,  // vpaddd xmm0, xmm1, xmm2
        0xC5, 0xF8, 0x29, 0x0E,  // vmovaps [rsi], xmm1
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(live_after, "load foldable into commuted vector op", 0);

    // The 256-bit form folds the same way.
    static const uint8_t wide[] = {
        0xC5, 0xFE, 0x6F, 0x0F,  // vmovdqu ymm1, [rdi]
        0xC5, 0xF5, 0xFE, 0xCA,  // vpaddd ymm1, ymm1, ymm2
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(wide, "load foldable into commuted vector op", 1);

    // PSUBD is not commutative.
    static const uint8_t subtraction[] = {
        0xC5, 0xFA, 0x6F, 0x27,  // vmovdqu xmm4, [rdi]
        0xC5, 0xD9, 0xFA, 0xE7,  // vpsubd xmm4, xmm4, xmm7
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(subtraction, "load foldable into commuted vector op", 0);

    // ADDPS returns the first source's payload when both are NaN, so swapping
    // its sources is not bit-exact.
    static const uint8_t float_add[] = {
        0xC5, 0xF8, 0x28, 0x0F,  // vmovaps xmm1, [rdi]
        0xC5, 0xF0, 0x58, 0xCA,  // vaddps xmm1, xmm1, xmm2
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(float_add, "load foldable into commuted vector op", 0);

    // Both sources read the loaded register, so one use would remain.
    static const uint8_t both_sources[] = {
        0xC5, 0xFA, 0x6F, 0x27,  // vmovdqu xmm4, [rdi]
        0xC5, 0xD9, 0xFE, 0xC4,  // vpaddd xmm0, xmm4, xmm4
        0xC5, 0xF8, 0x28, 0xE3,  // vmovaps xmm4, xmm3 (kills xmm4)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(both_sources, "load foldable into commuted vector op", 0);

    // A legacy SSE destination is read as well as written; there is nothing to
    // commute. (The other finding is the MOVDQA spelling.)
    static const uint8_t legacy[] = {
        0x66, 0x0F, 0x6F, 0x17,  // movdqa xmm2, [rdi]
        0x66, 0x0F, 0xFE, 0xD0,  // paddd xmm2, xmm0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(legacy, "load foldable into commuted vector op", 0,
                          1);

    // The consumer reads all 256 bits of a register the load wrote 128 of.
    static const uint8_t wider_consumer[] = {
        0xC5, 0xFA, 0x6F, 0x27,  // vmovdqu xmm4, [rdi]
        0xC5, 0xDD, 0xFE, 0xE7,  // vpaddd ymm4, ymm4, ymm7
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(wider_consumer, "load foldable into commuted vector op", 0);

    // The loaded register is already the last source: the plain check's pair.
    static const uint8_t last_source[] = {
        0xC5, 0xFA, 0x6F, 0x0F,  // vmovdqu xmm1, [rdi]
        0xC5, 0xE9, 0xEF, 0xC1,  // vpxor xmm0, xmm2, xmm1
        0xC5, 0xF8, 0x28, 0xCB,  // vmovaps xmm1, xmm3 (kills xmm1)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(last_source,
                          "load foldable into commuted vector op", 0, 1);
    ASSERT_FINDINGS(last_source, "load foldable into vector op", 1);
}

// Multi-instruction peephole: the scalar sibling of the vector fold -- a
// general-purpose load whose sole use is a transfer into the vector file,
// where the register is a removable waypoint. See
// load_foldable_into_vec_transfer.
static void check_vec_transfer_fold_test(void)
{
    // mov eax, [rdi] ; movd xmm0, eax ; mov eax, edx -- the copy kills eax,
    // so the integer register is pure waypoint: movd xmm0, dword ptr [rdi].
    static const uint8_t movd_load[] = {
        0x8B, 0x07,              // mov eax, [rdi]
        0x66, 0x0F, 0x6E, 0xC0,  // movd xmm0, eax
        0x89, 0xD0,              // mov eax, edx (kills rax)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(movd_load, "load foldable into vector transfer", 1);

    // The 64-bit transfer: movq xmm0, qword ptr [rdi].
    static const uint8_t movq_load[] = {
        0x48, 0x8B, 0x07,              // mov rax, [rdi]
        0x66, 0x48, 0x0F, 0x6E, 0xC0,  // movq xmm0, rax
        0x48, 0x89, 0xD0,              // mov rax, rdx (kills rax)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(movq_load, "load foldable into vector transfer", 1);

    // The conversion form: cvtsi2sd xmm0, dword ptr [rdi]. CVTSI2SD merges
    // into its destination's upper bits whether its source is a register or
    // memory, so "missing SSE dependency break" reports the same site under
    // -a advisory -- the two are independent, one saying fold the load and
    // the other saying zero xmm0 first.
    static const uint8_t cvtsi2sd_load[] = {
        0x8B, 0x07,              // mov eax, [rdi]
        0xF2, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, eax
        0x89, 0xD0,              // mov eax, edx (kills rax)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(cvtsi2sd_load, "load foldable into vector transfer", 1);
    ASSERT_FINDINGS_AMONG_CLASSES(cvtsi2sd_load,
                                  "load foldable into vector transfer", 1, 2);

    // mov eax, [rdi] ; movq xmm0, rax -- the transfer reads eight bytes where
    // the load wrote four. The exact-register match refuses it without a
    // width test, EAX and RAX not being the same register.
    static const uint8_t width_mismatch[] = {
        0x8B, 0x07,                    // mov eax, [rdi]
        0x66, 0x48, 0x0F, 0x6E, 0xC0,  // movq xmm0, rax
        0x48, 0x89, 0xD0,              // mov rax, rdx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(width_mismatch, "load foldable into vector transfer", 0);

    // mov eax, [rdi] ; movd xmm0, eax ; add ecx, eax -- the value is wanted in
    // both register files, so the integer copy is not dead and folding would
    // load the same memory twice. This is 74% of the shape on real code.
    static const uint8_t wanted_in_both_files[] = {
        0x8B, 0x07,              // mov eax, [rdi]
        0x66, 0x0F, 0x6E, 0xC0,  // movd xmm0, eax
        0x01, 0xC1,              // add ecx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(wanted_in_both_files, "load foldable into vector transfer",
                    0);

    // The same pair with nothing after it: a register is conservatively live
    // across a return, since it can escape as a return value.
    static const uint8_t escapes_at_ret[] = {
        0x8B, 0x07,              // mov eax, [rdi]
        0x66, 0x0F, 0x6E, 0xC0,  // movd xmm0, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(escapes_at_ret, "load foldable into vector transfer", 0);
}

// Multi-instruction peephole: a LOCK CMPXCHG retry loop whose body is a single
// bitwise op is an atomic fetch-op, which LOCK OR/AND/XOR performs outright.
// check_instructions reports it against the loop head when the old value, the
// scratch and the flags are all dead past the loop. See cas_fetch_op_loop.
static void check_cas_fetch_op_test(void)
{
    // mov eax, [rdi] ; L: mov ecx, eax ; or ecx, 1 ; lock cmpxchg [rdi], ecx ;
    // jne L -- an atomic OR of 1 into [rdi]: lock or dword ptr [rdi], 1. Both
    // scratch values are overwritten after the loop and the flags die at the
    // ret, so every gate passes.
    static const uint8_t or_imm[] = {
        0x8B, 0x07,                    // mov eax, [rdi]
        0x89, 0xC1,                    // L: mov ecx, eax
        0x83, 0xC9, 0x01,              // or ecx, 1
        0xF0, 0x0F, 0xB1, 0x0F,        // lock cmpxchg [rdi], ecx
        0x75, 0xF5,                    // jne L
        0x89, 0xD0,                    // mov eax, edx (kills rax)
        0x89, 0xD1,                    // mov ecx, edx (kills rcx)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(or_imm, "CAS loop foldable into LOCK op", 1);

    // The 64-bit AND form with a register source: lock and qword ptr [rdi], rsi.
    static const uint8_t and_reg[] = {
        0x48, 0x8B, 0x07,              // mov rax, [rdi]
        0x48, 0x89, 0xC1,              // L: mov rcx, rax
        0x48, 0x21, 0xF1,              // and rcx, rsi
        0xF0, 0x48, 0x0F, 0xB1, 0x0F,  // lock cmpxchg [rdi], rcx
        0x75, 0xF3,                    // jne L
        0x48, 0x89, 0xD0,              // mov rax, rdx (kills rax)
        0x48, 0x89, 0xD1,              // mov rcx, rdx (kills rcx)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(and_reg, "CAS loop foldable into LOCK op", 1);

    // The same loop with nothing after it: rax carries the pre-op value out
    // across the ret, where lock or would have discarded it. Registers are
    // conservatively live at a return, so the fold is refused.
    static const uint8_t old_value_live[] = {
        0x8B, 0x07,                    // mov eax, [rdi]
        0x89, 0xC1,                    // L: mov ecx, eax
        0x83, 0xC9, 0x01,              // or ecx, 1
        0xF0, 0x0F, 0xB1, 0x0F,        // lock cmpxchg [rdi], ecx
        0x75, 0xF5,                    // jne L
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(old_value_live, "CAS loop foldable into LOCK op", 0);

    // A back edge onto the op rather than the head: control can re-enter the
    // window past the copy, so the scratch is not the accumulator's value on
    // every iteration and the window is not this loop.
    static const uint8_t edge_into_body[] = {
        0x8B, 0x07,                    // mov eax, [rdi]
        0x89, 0xC1,                    // L: mov ecx, eax
        0x83, 0xC9, 0x01,              // or ecx, 1
        0xF0, 0x0F, 0xB1, 0x0F,        // lock cmpxchg [rdi], ecx
        0x75, 0xF7,                    // jne (into the or, not L)
        0x89, 0xD0,                    // mov eax, edx
        0x89, 0xD1,                    // mov ecx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(edge_into_body, "CAS loop foldable into LOCK op", 0);

    // or ecx, eax merges the old value into itself rather than a constant, so
    // there is no single-instruction atomic form.
    static const uint8_t src_is_accumulator[] = {
        0x8B, 0x07,                    // mov eax, [rdi]
        0x89, 0xC1,                    // L: mov ecx, eax
        0x09, 0xC1,                    // or ecx, eax
        0xF0, 0x0F, 0xB1, 0x0F,        // lock cmpxchg [rdi], ecx
        0x75, 0xF6,                    // jne L
        0x89, 0xD0,                    // mov eax, edx
        0x89, 0xD1,                    // mov ecx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(src_is_accumulator, "CAS loop foldable into LOCK op", 0);

    // The address is built from the scratch, which the loop rewrites every
    // iteration, so the accesses do not all name one location.
    static const uint8_t address_moves[] = {
        0x8B, 0x01,                    // mov eax, [rcx]
        0x89, 0xC1,                    // L: mov ecx, eax
        0x83, 0xC9, 0x01,              // or ecx, 1
        0xF0, 0x0F, 0xB1, 0x09,        // lock cmpxchg [rcx], ecx
        0x75, 0xF5,                    // jne L
        0x89, 0xD0,                    // mov eax, edx
        0x89, 0xD1,                    // mov ecx, edx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(address_moves, "CAS loop foldable into LOCK op", 0);
}

// Multi-instruction peephole: lea reg, [addr] whose address the next
// instruction consumes as its memory base folds into that operand, so the lea
// disappears. check_instructions reports it against the lea when reg is dead
// after the fold. Positive fixtures use indexed or displaced leas so the simple
// lea reg, [base] case (also check_lea_to_mov's "suboptimal LEA") does not add a
// second finding and skew the total.
static void check_lea_fold_test(void)
{
    // lea rax, [rdi+rsi*4] ; mov rax, [rax] -- the load overwrites rax, so its
    // address value is dead; fold to mov rax, [rdi+rsi*4].
    static const uint8_t self_load[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x48, 0x8B, 0x00,        // mov rax, [rax]
    };
    ASSERT_FINDINGS(self_load, "LEA foldable into memory", 1);

    // lea rax, [rbx+8] ; mov rax, [rax] -- displacement-only lea; disp folds
    // (8 + 0) into the load: mov rax, [rbx+8].
    static const uint8_t disp_lea[] = {
        0x48, 0x8D, 0x43, 0x08,  // lea rax, [rbx+8]
        0x48, 0x8B, 0x00,        // mov rax, [rax]
    };
    ASSERT_FINDINGS(disp_lea, "LEA foldable into memory", 1);

    // lea rax, [rdi+rsi*4] ; mov ecx, [rax+8] ; mov eax, edx -- different
    // destination, so deadness is proven by the walk: mov eax, edx overwrites
    // rax without reading it. Consumer disp 8 folds with the lea's 0.
    static const uint8_t dead_by_scan[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8B, 0x48, 0x08,        // mov ecx, [rax+8]
        0x89, 0xD0,              // mov eax, edx (kills rax)
    };
    ASSERT_FINDINGS(dead_by_scan, "LEA foldable into memory", 1);

    // lea rax, [rbx+8] ; mov rax, [rax+rsi*2] -- the index comes from the
    // consumer (the lea has none), so the single index slot suffices:
    // mov rax, [rbx+rsi*2+8].
    static const uint8_t consumer_index[] = {
        0x48, 0x8D, 0x43, 0x08,  // lea rax, [rbx+8]
        0x48, 0x8B, 0x04, 0x70,  // mov rax, [rax+rsi*2]
    };
    ASSERT_FINDINGS(consumer_index, "LEA foldable into memory", 1);

    // lea rax, [rdi+rsi*4] ; mov [rax], ecx ; mov eax, edx -- a store consumer;
    // rax appears only as the base (ecx is the stored value) and is killed next.
    static const uint8_t store_consumer[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x89, 0x08,              // mov [rax], ecx
        0x89, 0xD0,              // mov eax, edx (kills rax)
    };
    ASSERT_FINDINGS(store_consumer, "LEA foldable into memory", 1);

    // lea rax, [rax+rsi*4] ; mov rax, [rax] -- the lea reads its own dest as the
    // base. Within the load the base is read before rax is written, so folding
    // to mov rax, [rax+rsi*4] preserves the value.
    static const uint8_t self_ref[] = {
        0x48, 0x8D, 0x04, 0xB0,  // lea rax, [rax+rsi*4]
        0x48, 0x8B, 0x00,        // mov rax, [rax]
    };
    ASSERT_FINDINGS(self_ref, "LEA foldable into memory", 1);

    // lea rax, [rdi+rsi*4] ; mov ecx, [rax] ; ret -- different destination and
    // rax is not overwritten before RET, where the walk is conservatively live
    // (rax may be a return value): suppress.
    static const uint8_t live_at_ret[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8B, 0x08,              // mov ecx, [rax]
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(live_at_ret, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; add rax, [rax] -- rax is read as the accumulator,
    // not just the base, so it stays live after the base folds away: suppress.
    static const uint8_t accumulator[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x48, 0x03, 0x00,        // add rax, [rax]
    };
    ASSERT_FINDINGS(accumulator, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; mov ecx, [rax+rdx*2] -- both the lea and the
    // consumer carry an index; the combined address needs two index slots and
    // does not fold: suppress.
    static const uint8_t two_indexes[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8B, 0x0C, 0x50,        // mov ecx, [rax+rdx*2]
    };
    ASSERT_FINDINGS(two_indexes, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; mov ecx, [rax+rax*2] -- rax is the consumer's index
    // (and base); substituting into an index would scale the whole address, so
    // only a base use folds: suppress.
    static const uint8_t dest_is_index[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8B, 0x0C, 0x40,        // mov ecx, [rax+rax*2]
    };
    ASSERT_FINDINGS(dest_is_index, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; mov ecx, [rbx] -- the consumer's base is not the
    // lea's destination, so there is nothing to fold: suppress.
    static const uint8_t unrelated_base[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8B, 0x0B,              // mov ecx, [rbx]
    };
    ASSERT_FINDINGS(unrelated_base, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; mov al, [rax] ; ret -- an 8-bit write to al leaves
    // rax's upper bits (the address) intact, so it is not a kill; rax is then
    // live at RET: suppress.
    static const uint8_t partial_write[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0x8A, 0x00,              // mov al, [rax]
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(partial_write, "LEA foldable into memory", 0);

    // lea rax, [rdi+rsi*4] ; jmp [rax] ; mov eax, edx -- the jmp transfers
    // control, so the mov after it is not its successor; the deadness walk must
    // not read it as one. Without the control-transfer guard the mov would
    // falsely prove rax dead: suppress.
    static const uint8_t jmp_consumer[] = {
        0x48, 0x8D, 0x04, 0xB7,  // lea rax, [rdi+rsi*4]
        0xFF, 0x20,              // jmp [rax]
        0x89, 0xD0,              // mov eax, edx
    };
    ASSERT_FINDINGS(jmp_consumer, "LEA foldable into memory", 0);

    // The folded address is very often consumed by a compare the next
    // instruction branches on, which a straight-line deadness walk gives up at.
    // Both successors overwrite rdx, so it is dead and the fold stands.
    static const uint8_t branch_both_dead[] = {
        0x48, 0x8D, 0x14, 0xD8,  // lea rdx, [rax+rbx*8]
        0x39, 0x0A,              // cmp [rdx], ecx
        0x75, 0x03,              // jne +3 (to the mov rdx, rsi below)
        0x48, 0x89, 0xCA,        // mov rdx, rcx
        0x48, 0x89, 0xF2,        // mov rdx, rsi
    };
    ASSERT_FINDINGS(branch_both_dead, "LEA foldable into memory", 1);

    // The same with the branch target reading rdx: one live successor is enough
    // to suppress.
    static const uint8_t branch_one_live[] = {
        0x48, 0x8D, 0x14, 0xD8,  // lea rdx, [rax+rbx*8]
        0x39, 0x0A,              // cmp [rdx], ecx
        0x75, 0x03,              // jne +3 (to the mov rsi, rdx below)
        0x48, 0x89, 0xCA,        // mov rdx, rcx
        0x48, 0x89, 0xD6,        // mov rsi, rdx (reads rdx)
    };
    ASSERT_FINDINGS(branch_one_live, "LEA foldable into memory", 0);

    // lea rax, [rip+X] ; mov rcx, [rax] -> mov rcx, [rip+X'], the address of a
    // static object loaded directly. The assembler recomputes the displacement
    // from the symbol; the anchor moves by at most the pair's length.
    static const uint8_t rip_relative[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x48, 0x8B, 0x08,                          // mov rcx, [rax]
        0x48, 0x89, 0xD0,                          // mov rax, rdx (kills rax)
    };
    ASSERT_FINDINGS(rip_relative, "LEA foldable into memory", 1);

    // The consumer's own displacement folds into the RIP one.
    static const uint8_t rip_with_disp[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x48, 0x8B, 0x48, 0x08,                    // mov rcx, [rax+0x8]
        0x48, 0x89, 0xD0,                          // mov rax, rdx
    };
    ASSERT_FINDINGS(rip_with_disp, "LEA foldable into memory", 1);

    // The consumer overwriting the address register is deadness enough here too.
    static const uint8_t rip_overwrite[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x48, 0x8B, 0x00,                          // mov rax, [rax]
    };
    ASSERT_FINDINGS(rip_overwrite, "LEA foldable into memory", 1);

    // lea rax, [rip+X] ; mov ecx, [rax+rdx*4] -- RIP-relative addressing admits
    // no index, so the jump-table and global-array shape has no one-instruction
    // spelling. This is 95% of the RIP-relative pairs in the corpus.
    static const uint8_t rip_indexed_consumer[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x8B, 0x0C, 0x90,                          // mov ecx, [rax+rdx*4]
        0x48, 0x89, 0xD0,                          // mov rax, rdx
    };
    ASSERT_FINDINGS(rip_indexed_consumer, "LEA foldable into memory", 0);

    // The address register read after the consumer keeps the lea alive.
    static const uint8_t rip_dest_live[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x48, 0x8B, 0x08,                          // mov rcx, [rax]
        0x48, 0x89, 0xC2,                          // mov rdx, rax (reads rax)
    };
    ASSERT_FINDINGS(rip_dest_live, "LEA foldable into memory", 0);
}

// Multi-instruction peephole: mov reg, imm followed by an instruction that uses
// reg as its source operand folds the constant into that instruction's own
// immediate, so the mov disappears. check_instructions reports it against the
// mov when reg is dead after the fold. Fixtures kill reg with a following
// mov reg, other (a write with no read) so the deadness walk sees it die.
static void check_mov_const_fold_test(void)
{
    // mov ecx, 5 ; add eax, ecx -> add eax, 5 (ecx killed next).
    static const uint8_t add_fold[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x01, 0xC8,                    // add eax, ecx
        0x89, 0xD1,                    // mov ecx, edx (kills ecx)
    };
    ASSERT_FINDINGS(add_fold, "MOV constant foldable", 1);

    // mov ecx, 5 ; cmp eax, ecx -> cmp eax, 5.
    static const uint8_t cmp_fold[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x39, 0xC8,                    // cmp eax, ecx
        0x89, 0xD1,                    // mov ecx, edx
    };
    ASSERT_FINDINGS(cmp_fold, "MOV constant foldable", 1);

    // mov ecx, 7 ; mov eax, ecx -> mov eax, 7.
    static const uint8_t mov_fold[] = {
        0xB9, 0x07, 0x00, 0x00, 0x00,  // mov ecx, 7
        0x89, 0xC8,                    // mov eax, ecx
        0x89, 0xD1,                    // mov ecx, edx
    };
    ASSERT_FINDINGS(mov_fold, "MOV constant foldable", 1);

    // mov rcx, -1 ; and rax, rcx -> and rax, -1. A 64-bit consumer, but -1 is a
    // sign-extended imm32, so it fits.
    static const uint8_t and64_fold[] = {
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF,  // mov rcx, -1
        0x48, 0x21, 0xC8,                          // and rax, rcx
        0x48, 0x89, 0xD1,                          // mov rcx, rdx
    };
    ASSERT_FINDINGS(and64_fold, "MOV constant foldable", 1);

    // mov ecx, 5 ; add eax, ecx ; ret -- ecx is live at RET (conservative), so
    // the mov cannot be dropped: suppress.
    static const uint8_t live_at_ret[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x01, 0xC8,                    // add eax, ecx
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(live_at_ret, "MOV constant foldable", 0);

    // mov ecx, 5 ; add ecx, eax -- ecx is the destination (first operand), not
    // the folded source, and it is written: not an immediate fold.
    static const uint8_t reg_is_dest[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x01, 0xC1,                    // add ecx, eax
        0x89, 0xD1,                    // mov ecx, edx
    };
    ASSERT_FINDINGS(reg_is_dest, "MOV constant foldable", 0);

    // movabs rcx, 0x100000000 ; add rax, rcx -- the 64-bit constant does not fit
    // add's sign-extended imm32: suppress.
    static const uint8_t imm_too_big[] = {
        0x48, 0xB9, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,  // movabs rcx, 0x100000000
        0x48, 0x01, 0xC8,                                            // add rax, rcx
        0x48, 0x89, 0xD1,                                            // mov rcx, rdx
    };
    ASSERT_FINDINGS(imm_too_big, "MOV constant foldable", 0);

    // mov ecx, 5 ; test ecx, ecx -- ecx is both operands, so folding one still
    // leaves it read: suppress.
    static const uint8_t reg_twice[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x85, 0xC9,                    // test ecx, ecx
        0x89, 0xD1,                    // mov ecx, edx
    };
    ASSERT_FINDINGS(reg_twice, "MOV constant foldable", 0);

    // mov ecx, 5 ; mov eax, [rcx] -- the source is a memory operand (ecx used as
    // an address, not a value), so there is no immediate to fold into: suppress.
    static const uint8_t mem_source[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,  // mov ecx, 5
        0x8B, 0x01,                    // mov eax, [rcx]
    };
    ASSERT_FINDINGS(mem_source, "MOV constant foldable", 0);

    // movabs rdx, big ; mov [rbp-0x30], rdx -- a memory-store mov takes only a
    // sign-extended imm32, so a full imm64 constant does not fold into it (there
    // is no mov qword ptr, imm64): suppress.
    static const uint8_t imm64_to_mem[] = {
        0x48, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,  // movabs rdx, 0x1122334455667788
        0x48, 0x89, 0x55, 0xD0,        // mov [rbp-0x30], rdx
        0x48, 0x89, 0xCA,              // mov rdx, rcx (kills rdx)
    };
    ASSERT_FINDINGS(imm64_to_mem, "MOV constant foldable", 0);

    // movabs rdx, big ; mov rbx, rdx -- a register-destination mov spells any
    // imm64 via movabs, so this folds.
    static const uint8_t imm64_to_reg[] = {
        0x48, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,  // movabs rdx, 0x1122334455667788
        0x48, 0x89, 0xD3,              // mov rbx, rdx
        0x48, 0x89, 0xCA,              // mov rdx, rcx (kills rdx)
    };
    ASSERT_FINDINGS(imm64_to_reg, "MOV constant foldable", 1);
}

// Multi-instruction peephole: a narrow load feeding an in-place sign/zero
// extension of the loaded register is a single extending load; check_instructions
// reports it against the load. The extension must widen the loaded register in
// place (same family), so its full write subsumes the load. The movsx/movsxd
// fixtures avoid the eax/ax/rax accumulator forms that check_unneeded_movsx and
// check_unneeded_movsxd flag as cwde/cbw/cdqe.
static void check_load_extend_fold_test(void)
{
    // mov al, [rsi] ; movzx eax, al -> movzx eax, byte [rsi].
    static const uint8_t byte_zx[] = {
        0x8A, 0x06,        // mov al, [rsi]
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    ASSERT_FINDINGS(byte_zx, "load foldable into extend", 1);

    // mov al, [rsi] ; movsx eax, al -> movsx eax, byte [rsi].
    static const uint8_t byte_sx[] = {
        0x8A, 0x06,        // mov al, [rsi]
        0x0F, 0xBE, 0xC0,  // movsx eax, al
    };
    ASSERT_FINDINGS(byte_sx, "load foldable into extend", 1);

    // mov ax, [rsi] ; movzx eax, ax -> movzx eax, word [rsi].
    static const uint8_t word_zx[] = {
        0x66, 0x8B, 0x06,  // mov ax, [rsi]
        0x0F, 0xB7, 0xC0,  // movzx eax, ax
    };
    ASSERT_FINDINGS(word_zx, "load foldable into extend", 1);

    // mov ebx, [rsi] ; movsxd rbx, ebx -> movsxd rbx, [rsi]. (rbx, not rax, so
    // not the cdqe form.)
    static const uint8_t dword_sxd[] = {
        0x8B, 0x1E,              // mov ebx, [rsi]
        0x48, 0x63, 0xDB,        // movsxd rbx, ebx
    };
    ASSERT_FINDINGS(dword_sxd, "load foldable into extend", 1);

    // mov al, [rsi] ; movzx ecx, al -- the extension writes ECX, not RAX, so
    // dropping the load would leave RAX's low byte unset: not in place, skip.
    static const uint8_t other_family[] = {
        0x8A, 0x06,        // mov al, [rsi]
        0x0F, 0xB6, 0xC8,  // movzx ecx, al
    };
    ASSERT_FINDINGS(other_family, "load foldable into extend", 0);

    // mov al, [rsi] ; movzx eax, cl -- the extension reads CL, not the loaded
    // AL: no fold. The load itself, its byte instantly buried by the
    // full-width movzx, is a merging narrow move finding instead.
    static const uint8_t other_source[] = {
        0x8A, 0x06,        // mov al, [rsi]
        0x0F, 0xB6, 0xC1,  // movzx eax, cl
    };
    int total;
    assert(count_findings(other_source, sizeof(other_source),
                          "load foldable into extend", &total, 0) == 0);
    assert(count_findings(other_source, sizeof(other_source),
                          "merging narrow move", &total, 0) == 1);
    assert(total == 1);

    // mov [rsi], al ; movzx eax, al -- the mov is a store, not a load: suppress.
    static const uint8_t store[] = {
        0x88, 0x06,        // mov [rsi], al
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    ASSERT_FINDINGS(store, "load foldable into extend", 0);

    // mov al, cl ; movzx eax, al -- the mov is register-to-register, so there is
    // no memory operand to fold: suppress.
    static const uint8_t reg_move[] = {
        0x88, 0xC8,        // mov al, cl
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    ASSERT_FINDINGS(reg_move, "load foldable into extend", 0);
}

// Multi-instruction peephole under -m bmi2: mul rdx ; mov rax, rdx collapses to
// one mulx rax, rdx, rax. check_instructions reports it against the MUL. Every
// fixture kills RDX (so the discarded low half has a home) and the arithmetic
// flags (which MULX does not write) after the pair.
static void check_mulx_fold_test(void)
{
    // mul rdx ; mov rax, rdx -> mulx rax, rdx, rax.
    static const uint8_t basic[] = {
        0x48, 0xF7, 0xE2,  // mul rdx
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x89, 0xCA,        // mov edx, ecx (kills rdx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS_EXT(basic, "missing MULX", 1, X86LINT_EXT_BMI2);
    ASSERT_FINDINGS(basic, "missing MULX", 0);   // gated off without -m bmi2

    // The 32-bit pair folds the same way.
    static const uint8_t width32[] = {
        0xF7, 0xE2,        // mul edx
        0x89, 0xD0,        // mov eax, edx
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(width32, "missing MULX", 1, X86LINT_EXT_BMI2);

    // imul rdx ; mov rax, rdx -- MULX is unsigned-only and has no signed
    // spelling, so the signed widening multiply never qualifies.
    static const uint8_t signed_mul[] = {
        0x48, 0xF7, 0xEA,  // imul rdx
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(signed_mul, "missing MULX", 0, X86LINT_EXT_BMI2);

    // mul rcx ; mov rax, rdx -- MULX's implicit multiplicand is RDX, and here
    // neither multiplicand is in it, so the fold would need a mov rdx, rcx in
    // front and end up back at two instructions. This is the condition that
    // takes the corpus population from 415 sites to 101.
    static const uint8_t operand_not_rdx[] = {
        0x48, 0xF7, 0xE1,  // mul rcx
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(operand_not_rdx, "missing MULX", 0, X86LINT_EXT_BMI2);

    // mul QWORD PTR [rbx] -- a memory multiplicand cannot be RDX either.
    static const uint8_t memory_operand[] = {
        0x48, 0xF7, 0x23,  // mul QWORD PTR [rbx]
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(memory_operand, "missing MULX", 0, X86LINT_EXT_BMI2);

    // mul rdx ; mov rbx, rdx -- the high half goes somewhere else, so RAX still
    // holds the low half and nothing proves it dead. MULX would need a scratch
    // register for the discard, which is register allocation.
    static const uint8_t high_half_elsewhere[] = {
        0x48, 0xF7, 0xE2,  // mul rdx
        0x48, 0x89, 0xD3,  // mov rbx, rdx
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(high_half_elsewhere, "missing MULX", 0, X86LINT_EXT_BMI2);

    // mul rdx ; mov rax, rdx ; mov rbx, rdx -- RDX is read after the pair, so
    // it is not free to receive the discarded low half.
    static const uint8_t rdx_live[] = {
        0x48, 0xF7, 0xE2,  // mul rdx
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x48, 0x89, 0xD3,  // mov rbx, rdx (reads rdx)
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(rdx_live, "missing MULX", 0, X86LINT_EXT_BMI2);

    // mul rdx ; mov rax, rdx ; setb cl -- the SETcc reads the carry MUL set to
    // report a nonzero high half, and MULX writes no flags at all.
    static const uint8_t flags_live[] = {
        0x48, 0xF7, 0xE2,  // mul rdx
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x0F, 0x92, 0xC1,  // setb cl (reads CF)
        0x89, 0xCA,        // mov edx, ecx
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(flags_live, "missing MULX", 0, X86LINT_EXT_BMI2);
}

// Multi-instruction peephole: a LEA followed by an add whose term the address
// could have carried is one LEA; check_instructions reports it against the LEA,
// where the surviving instruction is written. The arithmetic's flags disappear
// with it, so every fixture ends in test rbx, rbx to kill them, and the fold is
// refused when the result would be the three-component slow LEA.
static void check_add_lea_fold_test(void)
{
    // lea rax, [rdx*8] ; add rax, r13 -> lea rax, [r13+rdx*8]. The addend takes
    // the empty base slot; the result has no displacement, so it stays fast.
    static const uint8_t dest_arm[] = {
        0x48, 0x8D, 0x04, 0xD5, 0x00, 0x00, 0x00, 0x00,  // lea rax, [rdx*8+0x0]
        0x4C, 0x01, 0xE8,  // add rax, r13
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(dest_arm, "ADD foldable into LEA", 1);

    // lea rcx, [rax+6] ; add rcx, 7 -> lea rcx, [rax+0xd]. The displacement
    // absorbs the immediate and the register slots are untouched.
    static const uint8_t imm_arm[] = {
        0x48, 0x8D, 0x48, 0x06,        // lea rcx, [rax+0x6]
        0x48, 0x83, 0xC1, 0x07,        // add rcx, 7
        0x48, 0x85, 0xDB,              // test rbx, rbx
    };
    ASSERT_FINDINGS(imm_arm, "ADD foldable into LEA", 1);

    // lea rcx, [rax+6] ; inc rcx -> lea rcx, [rax+7].
    static const uint8_t inc_arm[] = {
        0x48, 0x8D, 0x48, 0x06,  // lea rcx, [rax+0x6]
        0x48, 0xFF, 0xC1,        // inc rcx
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS(inc_arm, "ADD foldable into LEA", 1);

    // lea rdx, [rcx*8] ; add rax, rdx -> lea rax, [rax+rcx*8]. The src arm:
    // the addend becomes the destination too, so the LEA's own register has to
    // die -- here the mov edx, ebx kills it.
    static const uint8_t src_arm[] = {
        0x48, 0x8D, 0x14, 0xCD, 0x00, 0x00, 0x00, 0x00,  // lea rdx, [rcx*8+0x0]
        0x48, 0x01, 0xD0,  // add rax, rdx
        0x89, 0xDA,        // mov edx, ebx (kills rdx)
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS(src_arm, "ADD foldable into LEA", 1);

    // The same with the LEA's register read afterwards: dropping its definition
    // would lose the value.
    static const uint8_t src_arm_live[] = {
        0x48, 0x8D, 0x14, 0xCD, 0x00, 0x00, 0x00, 0x00,  // lea rdx, [rcx*8+0x0]
        0x48, 0x01, 0xD0,        // add rax, rdx
        0x48, 0x89, 0xD3,        // mov rbx, rdx (reads rdx)
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS(src_arm_live, "ADD foldable into LEA", 0);

    // lea rcx, [rax+rbx] ; add rcx, 8 -- sound, and refused: the result would
    // use base, index and displacement together, the three-component LEA that
    // costs 3 cycles on port 1 alone where the pair costs 2 on two ports.
    static const uint8_t slow_lea_result[] = {
        0x48, 0x8D, 0x0C, 0x18,  // lea rcx, [rax+rbx*1]
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS(slow_lea_result, "ADD foldable into LEA", 0);

    // lea rax, [rdx*8] ; sub rax, r13 -- an addressing mode cannot negate a
    // term, so a register subtrahend has no folded spelling.
    static const uint8_t sub_register[] = {
        0x48, 0x8D, 0x04, 0xD5, 0x00, 0x00, 0x00, 0x00,  // lea rax, [rdx*8+0x0]
        0x4C, 0x29, 0xE8,  // sub rax, r13
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS(sub_register, "ADD foldable into LEA", 0);

    // lea rax, [rdx+rbx] ; add rax, r13 -- both register slots are already
    // taken, so the addend has nowhere to go.
    static const uint8_t two_terms[] = {
        0x48, 0x8D, 0x04, 0x1A,  // lea rax, [rdx+rbx*1]
        0x4C, 0x01, 0xE8,        // add rax, r13
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS(two_terms, "ADD foldable into LEA", 0);

    // lea rax, [rip+0x10] ; add rax, r13 -- a RIP-relative displacement is
    // measured from the following instruction and does not survive a rewrite.
    static const uint8_t rip_relative[] = {
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00,  // lea rax, [rip+0x10]
        0x4C, 0x01, 0xE8,  // add rax, r13
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS(rip_relative, "ADD foldable into LEA", 0);

    // lea rax, [rdx*8] ; add rax, r13 ; adc rbx, rdx -- the ADC reads the carry
    // the add set, which a LEA does not produce.
    static const uint8_t flags_live[] = {
        0x48, 0x8D, 0x04, 0xD5, 0x00, 0x00, 0x00, 0x00,  // lea rax, [rdx*8+0x0]
        0x4C, 0x01, 0xE8,  // add rax, r13
        0x48, 0x13, 0xDA,  // adc rbx, rdx (reads CF)
        0x48, 0x85, 0xDB,  // test rbx, rbx
    };
    ASSERT_FINDINGS(flags_live, "ADD foldable into LEA", 0);

    // lea ecx, [rax+6] ; add rcx, 7 -- the widths disagree, so the pair does
    // not compute one sum at one width.
    static const uint8_t width_mismatch[] = {
        0x8D, 0x48, 0x06,              // lea ecx, [rax+0x6]
        0x48, 0x83, 0xC1, 0x07,        // add rcx, 7
        0x48, 0x85, 0xDB,              // test rbx, rbx
    };
    ASSERT_FINDINGS(width_mismatch, "ADD foldable into LEA", 0);
}

// Multi-instruction peephole: add/sub/inc/dec whose sum the next instruction
// uses as a memory base folds into that operand's own base+index*scale+disp;
// check_instructions reports it against the add. Beyond the LEA fold's
// conditions the arithmetic writes flags the addressing mode does not, so those
// must be dead -- every fixture below therefore ends in an instruction that
// overwrites them: test rbx, rbx, after a mov ecx, edx that kills rcx where the
// consumer does not.
static void check_add_memop_fold_test(void)
{
    // add rcx, 8 ; mov rax, [rcx] -> mov rax, [rcx+8].
    static const uint8_t imm_addend[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x8B, 0x01,        // mov rax, [rcx]
        0x89, 0xD1,              // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,        // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(imm_addend, "ADD foldable into memory", 1);

    // add rcx, rbx ; mov rax, [rcx] -> mov rax, [rcx+rbx].
    static const uint8_t reg_addend[] = {
        0x48, 0x01, 0xD9,  // add rcx, rbx
        0x48, 0x8B, 0x01,  // mov rax, [rcx]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(reg_addend, "ADD foldable into memory", 1);

    // dec rcx ; mov rax, [rcx] -> mov rax, [rcx-1]. INC and DEC leave CF alone,
    // so only the flags they do write have to be dead.
    static const uint8_t dec_addend[] = {
        0x48, 0xFF, 0xC9,  // dec rcx
        0x48, 0x8B, 0x01,  // mov rax, [rcx]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(dec_addend, "ADD foldable into memory", 1);

    // add rcx, 8 ; mov rcx, [rcx] -> mov rcx, [rcx+8]. The consumer overwrites
    // the sum itself, which is deadness enough; the base is read before the
    // destination is written.
    static const uint8_t consumer_overwrites[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x8B, 0x09,        // mov rcx, [rcx]
        0x48, 0x85, 0xDB,        // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(consumer_overwrites, "ADD foldable into memory", 1);

    // add rcx, 8 ; lea rax, [rcx+0x10] -> lea rax, [rcx+0x18]. A LEA consumer
    // folds like any other: XED reports its agen as a memory operand.
    static const uint8_t lea_consumer[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x8D, 0x41, 0x10,  // lea rax, [rcx+0x10]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(lea_consumer, "ADD foldable into memory", 1);

    // add rcx, 8 ; mov rax, [rcx] ; mov rdx, rcx -- the sum is read after the
    // consumer, so deleting the add would lose it. This is the shape that keeps
    // the check near-empty on C code: an increment of a live loop pointer.
    static const uint8_t dest_live[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x8B, 0x01,        // mov rax, [rcx]
        0x48, 0x89, 0xCA,        // mov rdx, rcx (reads rcx)
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS(dest_live, "ADD foldable into memory", 0);

    // add rcx, 8 ; mov rax, [rcx] ; adc rdx, rbx -- the ADC reads the carry the
    // add set, which an addressing mode does not produce.
    static const uint8_t flags_live[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x8B, 0x01,        // mov rax, [rcx]
        0x48, 0x13, 0xD3,        // adc rdx, rbx (reads CF)
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(flags_live, "ADD foldable into memory", 0);

    // sub rcx, rbx ; mov rax, [rcx] -- an addressing mode cannot negate an
    // index, so a register subtrahend has no folded spelling.
    static const uint8_t sub_register[] = {
        0x48, 0x29, 0xD9,  // sub rcx, rbx
        0x48, 0x8B, 0x01,  // mov rax, [rcx]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(sub_register, "ADD foldable into memory", 0);

    // add rcx, 8 ; mov [rcx], rcx -- the sum is the stored value as well as the
    // base, so it stays live once the base folds away.
    static const uint8_t dest_as_data[] = {
        0x48, 0x83, 0xC1, 0x08,  // add rcx, 8
        0x48, 0x89, 0x09,        // mov [rcx], rcx
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(dest_as_data, "ADD foldable into memory", 0);

    // add rcx, rbx ; mov rax, [rcx+rdx*4] -- the consumer already has an index,
    // and one addressing mode holds only one.
    static const uint8_t two_indexes[] = {
        0x48, 0x01, 0xD9,        // add rcx, rbx
        0x48, 0x8B, 0x04, 0x91,  // mov rax, [rcx+rdx*4]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(two_indexes, "ADD foldable into memory", 0);

    // add ecx, 8 ; mov rax, [rcx] -- the 32-bit add truncates the sum and
    // zero-extends it, where the 64-bit addressing mode would not.
    static const uint8_t add32[] = {
        0x83, 0xC1, 0x08,  // add ecx, 8
        0x48, 0x8B, 0x01,  // mov rax, [rcx]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(add32, "ADD foldable into memory", 0);

    // add rcx, rsp ; mov rax, [rcx] -- RSP is not a legal SIB index, and the
    // scale-1 swap that would make it the base is not attempted.
    static const uint8_t rsp_addend[] = {
        0x48, 0x01, 0xE1,  // add rcx, rsp
        0x48, 0x8B, 0x01,  // mov rax, [rcx]
        0x89, 0xD1,        // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,  // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS(rsp_addend, "ADD foldable into memory", 0);
}

// The V8 arm of the memory fold: `mov r32, [..]; or r64, r14; mov .., [r64+d]`
// folds to `[r14+r64*1+d]` because r14 (the 4 GB-aligned cage base) and the
// zero-extended 32-bit value share no set bits, so the OR is an ADD. Only with
// X86LINT_EXT_V8; the same bytes report nothing without it. The fixtures end
// as the ADD fold's do: mov ecx, edx kills rcx, test rbx, rbx kills the flags.
static void check_or_memop_fold_test(void)
{
    // mov ecx, [rsi+0x6b] ; or rcx, r14 ; mov r8d, [rcx+0x4f]
    //                                  -> mov r8d, [r14+rcx*1+0x4f]
    static const uint8_t decompress[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b] (zero-extends rcx)
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx (kills rcx)
        0x48, 0x85, 0xDB,        // test rbx, rbx (kills the flags)
    };
    ASSERT_FINDINGS_EXT(decompress, "OR foldable into memory", 1,
                        X86LINT_EXT_V8);
    ASSERT_FINDINGS(decompress, "OR foldable into memory", 0);
    ASSERT_FINDINGS(decompress, "ADD foldable into memory", 0);

    // The consumer overwrites the destination: no liveness walk needed.
    static const uint8_t consumer_overwrites[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x8B, 0x49, 0x4F,        // mov ecx, [rcx+0x4f]
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(consumer_overwrites, "OR foldable into memory", 1,
                        X86LINT_EXT_V8);

    // A 64-bit load precedes the OR: nothing proves the upper half zero, so
    // disjunction and sum may differ. Silent.
    static const uint8_t load64[] = {
        0x48, 0x8B, 0x0E,        // mov rcx, [rsi]
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(load64, "OR foldable into memory", 0, X86LINT_EXT_V8);

    // The merged register is not the cage base (r13): the invariant says
    // nothing about it. Silent.
    static const uint8_t not_cage[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xE9,        // or rcx, r13
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(not_cage, "OR foldable into memory", 0, X86LINT_EXT_V8);

    // 32-bit OR: the fold is a 64-bit address computation. Silent.
    static const uint8_t or32[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x44, 0x09, 0xF1,        // or ecx, r14d
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(or32, "OR foldable into memory", 0, X86LINT_EXT_V8);

    // The consumer already has an index: r14 has nowhere to go. Silent.
    static const uint8_t two_indexes[] = {
        0x8B, 0x4E, 0x6B,              // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xF1,              // or rcx, r14
        0x44, 0x8B, 0x44, 0x11, 0x4F,  // mov r8d, [rcx+rdx*1+0x4f]
        0x89, 0xD1,                    // mov ecx, edx
        0x48, 0x85, 0xDB,              // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(two_indexes, "OR foldable into memory", 0,
                        X86LINT_EXT_V8);

    // The decompressed pointer stays live past the consumer. Silent.
    static const uint8_t dest_live[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x48, 0x89, 0xC8,        // mov rax, rcx (reads rcx)
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(dest_live, "OR foldable into memory", 0,
                        X86LINT_EXT_V8);

    // The OR's flags are read after the consumer. Silent.
    static const uint8_t flags_live[] = {
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx
        0x74, 0x01,              // jz +1 (reads ZF)
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS_EXT(flags_live, "OR foldable into memory", 0,
                        X86LINT_EXT_V8);

    // A direct edge lands on the OR, bypassing the zero-extending load: the
    // upper half is unknown on that path. Silent.
    static const uint8_t edge_onto_or[] = {
        0xEB, 0x03,              // jmp +3 (over the load, onto the or)
        0x8B, 0x4E, 0x6B,        // mov ecx, [rsi+0x6b]
        0x4C, 0x09, 0xF1,        // or rcx, r14
        0x44, 0x8B, 0x41, 0x4F,  // mov r8d, [rcx+0x4f]
        0x89, 0xD1,              // mov ecx, edx
        0x48, 0x85, 0xDB,        // test rbx, rbx
    };
    ASSERT_FINDINGS_EXT(edge_onto_or, "OR foldable into memory", 0,
                        X86LINT_EXT_V8);
}

// Multi-instruction peephole: a load whose sole use is the CMP or TEST that
// follows it folds into that compare, which takes the memory operand directly;
// check_instructions reports it against the load. The compare must name the
// loaded register exactly (so the widths agree) and the register must be dead
// afterwards, proved down both successors of a following Jcc. Fixtures use ECX
// rather than the accumulator to avoid the implicit-register short-form checks.
static void check_load_compare_fold_test(void)
{
    // mov ecx, [rsi] ; test ecx, ecx -> cmp dword [rsi], 0.
    static const uint8_t zero_test[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x85, 0xC9,        // test ecx, ecx
        0x89, 0xD1,        // mov ecx, edx (kills ecx)
    };
    ASSERT_FINDINGS(zero_test, "load foldable into compare", 1);

    // mov ecx, [rsi] ; cmp ecx, 5 -> cmp dword [rsi], 5.
    static const uint8_t cmp_imm[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x83, 0xF9, 0x05,  // cmp ecx, 5
        0x89, 0xD1,        // mov ecx, edx
    };
    ASSERT_FINDINGS(cmp_imm, "load foldable into compare", 1);

    // mov rcx, [rsi] ; cmp rcx, rbx -> cmp qword [rsi], rbx.
    static const uint8_t cmp_reg[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x39, 0xD9,  // cmp rcx, rbx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(cmp_reg, "load foldable into compare", 1);

    // mov rcx, [rsi] ; cmp rbx, rcx -> cmp rbx, qword [rsi]. The loaded
    // register is the compare's second operand, which folds just as well: the
    // memory operand lands in whichever slot held it.
    static const uint8_t cmp_reg_reversed[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x39, 0xCB,  // cmp rbx, rcx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(cmp_reg_reversed, "load foldable into compare", 1);

    // mov ecx, [rsi] ; cmp rcx, rbx -- the compare reads 64 bits of which the
    // load wrote 32, so cmp qword [rsi], rbx would read four bytes the
    // original never did: suppress.
    static const uint8_t width_mismatch[] = {
        0x8B, 0x0E,              // mov ecx, [rsi]
        0x48, 0x39, 0xD9,        // cmp rcx, rbx
        0x48, 0x89, 0xD1,        // mov rcx, rdx
    };
    ASSERT_FINDINGS(width_mismatch, "load foldable into compare", 0);

    // mov [rsi], ecx ; test ecx, ecx -- the mov is a store: nothing to fold.
    static const uint8_t store[] = {
        0x89, 0x0E,        // mov [rsi], ecx
        0x85, 0xC9,        // test ecx, ecx
        0x89, 0xD1,        // mov ecx, edx
    };
    ASSERT_FINDINGS(store, "load foldable into compare", 0);

    // mov ecx, edx ; test ecx, ecx -- register to register, so there is no
    // memory operand to fold. (The copy itself folds: test edx, edx.)
    static const uint8_t reg_move[] = {
        0x89, 0xD1,        // mov ecx, edx
        0x85, 0xC9,        // test ecx, ecx
        0x89, 0xD1,        // mov ecx, edx
    };
    ASSERT_FINDINGS_AMONG(reg_move, "load foldable into compare", 0, 1);
    ASSERT_FINDINGS_AMONG(reg_move, "MOV copy foldable", 1, 1);

    // mov ecx, [rsi] ; test ecx, ecx ; mov edx, ecx -- the loaded value is read
    // after the compare, so the fold would lose it.
    static const uint8_t still_live[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x85, 0xC9,        // test ecx, ecx
        0x89, 0xCA,        // mov edx, ecx (reads ecx)
    };
    ASSERT_FINDINGS(still_live, "load foldable into compare", 0);

    // mov rcx, [rsi] ; cmp rcx, rcx -- a compare of the loaded value with
    // itself, which no one-operand form spells. (The TEST of that shape is the
    // zero test above and does fold.)
    static const uint8_t cmp_self[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x39, 0xC9,  // cmp rcx, rcx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(cmp_self, "load foldable into compare", 0);

    // mov rcx, [rsi] ; cmp rcx, [rbx] -- the compare already carries a memory
    // operand, and one instruction cannot hold two.
    static const uint8_t cmp_mem[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x3B, 0x0B,  // cmp rcx, [rbx]
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(cmp_mem, "load foldable into compare", 0);

    // The dominant shape: the compare feeds a Jcc, so the loaded value dies on
    // two paths rather than one. Both successors overwrite ecx, so it is dead.
    static const uint8_t branch_both_dead[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x85, 0xC9,        // test ecx, ecx
        0x75, 0x02,        // jne +2 (to the mov ecx, ebx below)
        0x89, 0xD1,        // mov ecx, edx
        0x89, 0xD9,        // mov ecx, ebx
    };
    ASSERT_FINDINGS(branch_both_dead, "load foldable into compare", 1);

    // The same shape with the branch target reading ecx: one live successor is
    // enough to suppress.
    static const uint8_t branch_one_live[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x85, 0xC9,        // test ecx, ecx
        0x75, 0x02,        // jne +2 (to the mov edx, ecx below)
        0x89, 0xD1,        // mov ecx, edx
        0x89, 0xCA,        // mov edx, ecx (reads ecx)
    };
    ASSERT_FINDINGS(branch_one_live, "load foldable into compare", 0);

    // A narrow load feeding the same compare is this finding, not the merging
    // narrow move its width would otherwise raise: deleting the load beats
    // widening it.
    static const uint8_t narrow[] = {
        0x8A, 0x0E,        // mov cl, [rsi]
        0x84, 0xC9,        // test cl, cl
        0x89, 0xD1,        // mov ecx, edx
    };
    int total;
    assert(count_findings(narrow, sizeof(narrow),
                          "load foldable into compare", &total, 0) == 1);
    assert(count_findings(narrow, sizeof(narrow),
                          "merging narrow move", &total, 0) == 0);
    assert(total == 1);
}

// Multi-instruction peephole: a load whose sole use is the arithmetic that
// follows it folds into that instruction, whose two-operand form takes its
// source from memory; check_instructions reports it against the load. The
// loaded register must be the consumer's read-only source, named exactly, and
// dead afterwards.
static void check_load_alu_fold_test(void)
{
    // mov rcx, [rsi] ; add rbx, rcx -> add rbx, [rsi].
    static const uint8_t add_src[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x01, 0xCB,  // add rbx, rcx
        0x48, 0x89, 0xD1,  // mov rcx, rdx (kills rcx)
    };
    ASSERT_FINDINGS(add_src, "load foldable into ALU", 1);

    // mov ecx, [rsi] ; xor edx, ecx -> xor edx, [rsi]. The logic family folds
    // exactly as the arithmetic one does.
    static const uint8_t xor32[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0x31, 0xCA,        // xor edx, ecx
        0x89, 0xD1,        // mov ecx, edx
    };
    ASSERT_FINDINGS(xor32, "load foldable into ALU", 1);

    // mov rcx, [rsi] ; imul rbx, rcx -> imul rbx, [rsi]. The two-operand IMUL
    // has only the r, r/m direction, which is the one the fold needs.
    static const uint8_t imul2[] = {
        0x48, 0x8B, 0x0E,        // mov rcx, [rsi]
        0x48, 0x0F, 0xAF, 0xD9,  // imul rbx, rcx
        0x48, 0x89, 0xD1,        // mov rcx, rdx
    };
    ASSERT_FINDINGS(imul2, "load foldable into ALU", 1);

    // mov rcx, [rsi] ; mul rcx -> mul qword [rsi]. The one-operand form takes
    // r/m too; its implicit RDX:RAX result does not collide with RCX.
    static const uint8_t mul1[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0xF7, 0xE1,  // mul rcx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(mul1, "load foldable into ALU", 1);

    // mov rax, [rsi] ; mul rcx -- MUL writes the loaded register's family
    // (RDX:RAX) and reads RAX as its other factor, so the load is neither dead
    // nor foldable: suppress.
    static const uint8_t mul_rax[] = {
        0x48, 0x8B, 0x06,  // mov rax, [rsi]
        0x48, 0xF7, 0xE1,  // mul rcx
        0x48, 0x89, 0xD0,  // mov rax, rdx
    };
    ASSERT_FINDINGS(mul_rax, "load foldable into ALU", 0);

    // mov rcx, [rsi] ; add rcx, rbx -- the loaded register is the consumer's
    // destination, not its source. It is read and written, so it is not dead,
    // and the fold with the memory in the other slot would be add [rsi], rbx,
    // which stores where the original did not.
    static const uint8_t dst_loaded[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x01, 0xD9,  // add rcx, rbx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(dst_loaded, "load foldable into ALU", 0);

    // mov ecx, [rsi] ; add rbx, rcx -- the consumer reads 64 bits of which the
    // load wrote 32: folding would read four bytes the original never did.
    static const uint8_t width_mismatch[] = {
        0x8B, 0x0E,              // mov ecx, [rsi]
        0x48, 0x01, 0xCB,        // add rbx, rcx
        0x48, 0x89, 0xD1,        // mov rcx, rdx
    };
    ASSERT_FINDINGS(width_mismatch, "load foldable into ALU", 0);

    // mov rcx, [rsi] ; add [rbx], rcx -- the consumer already carries a memory
    // operand, and one instruction cannot hold two.
    static const uint8_t mem_dest[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x01, 0x0B,  // add [rbx], rcx
        0x48, 0x89, 0xD1,  // mov rcx, rdx
    };
    ASSERT_FINDINGS(mem_dest, "load foldable into ALU", 0);

    // mov rcx, [rsi] ; add rbx, rcx ; mov rdx, rcx -- the loaded value is read
    // after the consumer, so the fold would lose it.
    static const uint8_t still_live[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x01, 0xCB,  // add rbx, rcx
        0x48, 0x89, 0xCA,  // mov rdx, rcx (reads rcx)
    };
    ASSERT_FINDINGS(still_live, "load foldable into ALU", 0);

    // mov ecx, [rsi] ; shl ebx, cl -- a shift's memory operand is its
    // destination, so a loaded count has nowhere to fold to. (CL also names a
    // different width of the loaded register than the load wrote.)
    static const uint8_t shift[] = {
        0x8B, 0x0E,        // mov ecx, [rsi]
        0xD3, 0xE3,        // shl ebx, cl
        0x89, 0xD1,        // mov ecx, edx
    };
    ASSERT_FINDINGS(shift, "load foldable into ALU", 0);

    // The consumer's flags feed a Jcc, so the loaded value dies on two paths.
    // Both successors overwrite rcx.
    static const uint8_t branch_both_dead[] = {
        0x48, 0x8B, 0x0E,  // mov rcx, [rsi]
        0x48, 0x01, 0xCB,  // add rbx, rcx
        0x75, 0x03,        // jne +3 (to the mov rcx, rbx below)
        0x48, 0x89, 0xD1,  // mov rcx, rdx
        0x48, 0x89, 0xD9,  // mov rcx, rbx
    };
    ASSERT_FINDINGS(branch_both_dead, "load foldable into ALU", 1);

    // A narrow load feeding the same arithmetic is this finding, not the
    // merging narrow move its width would otherwise raise.
    static const uint8_t narrow[] = {
        0x8A, 0x0E,        // mov cl, [rsi]
        0x00, 0xCB,        // add bl, cl
        0x89, 0xD1,        // mov ecx, edx
    };
    int total;
    assert(count_findings(narrow, sizeof(narrow),
                          "load foldable into ALU", &total, 0) == 1);
    assert(count_findings(narrow, sizeof(narrow),
                          "merging narrow move", &total, 0) == 0);
    assert(total == 1);
}

// Multi-instruction peephole: mov dest, srcA ; add dest, srcB is the
// three-operand lea dest, [srcA + srcB]. check_instructions reports it against
// the mov when the arithmetic flags the add would set are dead.
static void check_mov_add_lea_test(void)
{
    // mov edx, esi ; add edx, edi -> lea edx, [rsi + rdi].
    static const uint8_t basic[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret (flags dead)
    };
    ASSERT_FINDINGS(basic, "MOV+ADD foldable to LEA", 1);

    // 64-bit form.
    static const uint8_t wide[] = {
        0x48, 0x89, 0xF2,  // mov rdx, rsi
        0x48, 0x01, 0xFA,  // add rdx, rdi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(wide, "MOV+ADD foldable to LEA", 1);

    // mov edx, esi ; add edx, esi -> lea edx, [rsi + rsi]. srcA == srcB is fine
    // as long as neither is the destination.
    static const uint8_t doubled[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xF2,        // add edx, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(doubled, "MOV+ADD foldable to LEA", 1);

    // 16-bit form: mov dx, si ; add dx, di -> lea dx, [rsi + rdi]. LEA takes
    // any non-byte destination width.
    static const uint8_t word[] = {
        0x66, 0x89, 0xF2,  // mov dx, si
        0x66, 0x01, 0xFA,  // add dx, di
        0xC3,              // ret
    };
    ASSERT_FINDINGS(word, "MOV+ADD foldable to LEA", 1);

    // Immediate addend: mov edx, esi ; add edx, 5 -> lea edx, [rsi + 5].
    static const uint8_t imm_add[] = {
        0x89, 0xF2,              // mov edx, esi
        0x83, 0xC2, 0x05,        // add edx, 5
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_add, "MOV+ADD foldable to LEA", 1);

    // Subtraction negates the displacement: mov rdx, rsi ; sub rdx, 8 ->
    // lea rdx, [rsi - 8].
    static const uint8_t imm_sub64[] = {
        0x48, 0x89, 0xF2,        // mov rdx, rsi
        0x48, 0x83, 0xEA, 0x08,  // sub rdx, 8
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_sub64, "MOV+ADD foldable to LEA", 1);

    // inc is add by an implied 1: mov edx, esi ; inc edx -> lea edx, [rsi+1].
    static const uint8_t imm_inc[] = {
        0x89, 0xF2,              // mov edx, esi
        0xFF, 0xC2,              // inc edx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_inc, "MOV+ADD foldable to LEA", 1);

    // dec -- like lea -- leaves CF untouched, so a CF reader does not gate
    // it: the adc reads CF, which flows through dec and lea identically, and
    // overwrites the flags dec does write. Fires.
    static const uint8_t imm_dec_adc[] = {
        0x89, 0xF2,              // mov edx, esi
        0xFF, 0xCA,              // dec edx
        0x11, 0xD8,              // adc eax, ebx (reads CF, kills the rest)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_dec_adc, "MOV+ADD foldable to LEA", 1);

    // sub edx, 1 writes CF, which the adc reads: suppress. (check_inc_dec is
    // likewise CF-gated on these bytes, so nothing else fires.)
    static const uint8_t imm_sub_adc[] = {
        0x89, 0xF2,              // mov edx, esi
        0x83, 0xEA, 0x01,        // sub edx, 1
        0x11, 0xD8,              // adc eax, ebx (reads CF)
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_sub_adc, "MOV+ADD foldable to LEA", 0);

    // add edx, 0 is check_add_sub_zero's finding -- the mov alone already
    // computes the result -- so the fold defers. The trailing mov kills edx's
    // upper bits so the gated add-zero finding fires, and the total of one
    // proves the fold stayed quiet.
    static const uint8_t imm_zero[] = {
        0x89, 0xF2,              // mov edx, esi
        0x83, 0xC2, 0x00,        // add edx, 0
        0x89, 0xCA,              // mov edx, ecx
    };
    ASSERT_FINDINGS(imm_zero, "redundant ADD/SUB zero", 1);

    // A 64-bit pair uses the displacement at full value: sub rdx, INT32_MIN
    // would need disp32 = +2^31, which does not exist. Suppress.
    static const uint8_t imm_sub_int32min[] = {
        0x48, 0x89, 0xF2,                          // mov rdx, rsi
        0x48, 0x81, 0xEA, 0x00, 0x00, 0x00, 0x80,  // sub rdx, -2^31
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS(imm_sub_int32min, "MOV+ADD foldable to LEA", 0);

    // The same immediate folds at 32 bits, where the address truncates to the
    // destination width: lea edx, [rsi - 2^31] computes esi + 2^31 mod 2^32.
    static const uint8_t imm_sub_int32min_32[] = {
        0x89, 0xF2,                          // mov edx, esi
        0x81, 0xEA, 0x00, 0x00, 0x00, 0x80,  // sub edx, -2^31
        0xC3,                                // ret
    };
    ASSERT_FINDINGS(imm_sub_int32min_32, "MOV+ADD foldable to LEA", 1);

    // Width mismatch: add dx, 5 writes only the low word of the edx the mov
    // defined, so the pair is not one lea. Suppress.
    static const uint8_t imm_width_mismatch[] = {
        0x89, 0xF2,              // mov edx, esi
        0x66, 0x83, 0xC2, 0x05,  // add dx, 5
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(imm_width_mismatch, "MOV+ADD foldable to LEA", 0);

    // The canonical scan loop (observed in bash and git): the je's back edge
    // enters the window at the add, so folding the pair would turn the loop
    // increment into a per-iteration reset. Suppress.
    static const uint8_t loop_into_add[] = {
        0x48, 0x89, 0xC3,        // 0: mov rbx, rax
        0x48, 0x83, 0xC3, 0x05,  // 3: add rbx, 5    <- branch target
        0x80, 0x3B, 0x2D,        // 7: cmp byte [rbx], 0x2d
        0x74, 0xF7,              // a: je 3
    };
    ASSERT_FINDINGS(loop_into_add, "MOV+ADD foldable to LEA", 0);

    // A back edge to the window HEAD executes the whole pattern, which the
    // lea reproduces: fires.
    static const uint8_t loop_into_mov[] = {
        0x48, 0x89, 0xC3,        // 0: mov rbx, rax  <- branch target
        0x48, 0x83, 0xC3, 0x05,  // 3: add rbx, 5
        0x80, 0x3B, 0x2D,        // 7: cmp byte [rbx], 0x2d
        0x74, 0xF4,              // a: je 0
    };
    ASSERT_FINDINGS(loop_into_mov, "MOV+ADD foldable to LEA", 1);

    // A target just past the window (the cmp) does not poison it: fires.
    static const uint8_t loop_past_window[] = {
        0x48, 0x89, 0xC3,        // 0: mov rbx, rax
        0x48, 0x83, 0xC3, 0x05,  // 3: add rbx, 5
        0x80, 0x3B, 0x2D,        // 7: cmp byte [rbx], 0x2d  <- branch target
        0x74, 0xFB,              // a: je 7
    };
    ASSERT_FINDINGS(loop_past_window, "MOV+ADD foldable to LEA", 1);

    // mov al, bl ; add al, cl -- LEA has no byte-width destination, so an
    // 8-bit pair has no single-LEA rewrite: suppress.
    static const uint8_t byte_low[] = {
        0x88, 0xD8,        // mov al, bl
        0x00, 0xC8,        // add al, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS(byte_low, "MOV+ADD foldable to LEA", 0);

    // Same with a high-byte destination: mov ah, bl ; add ah, cl.
    static const uint8_t byte_high[] = {
        0x88, 0xDC,        // mov ah, bl
        0x00, 0xCC,        // add ah, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS(byte_high, "MOV+ADD foldable to LEA", 0);

    // mov edx, esi ; add edx, edi ; jz -- the add's flags feed the branch, and
    // lea would not set them: suppress.
    static const uint8_t flags_live[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xFA,        // add edx, edi
        0x74, 0x01,        // jz +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(flags_live, "MOV+ADD foldable to LEA", 0);

    // mov edx, esi ; add edx, edx -- the add's source is the destination, set by
    // the mov; lea [rsi + rdx] would read dest's pre-mov value: suppress.
    static const uint8_t src_is_dest[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xD2,        // add edx, edx
        0xC3,              // ret
    };
    ASSERT_FINDINGS(src_is_dest, "MOV+ADD foldable to LEA", 0);

    // mov edx, esi ; add edx, [rdi] -- a memory addend is not a lea index
    // register: suppress.
    static const uint8_t mem_addend[] = {
        0x89, 0xF2,        // mov edx, esi
        0x03, 0x17,        // add edx, [rdi]
    };
    ASSERT_FINDINGS(mem_addend, "MOV+ADD foldable to LEA", 0);

    // mov edx, esi ; sub edx, edi -- lea cannot subtract: suppress.
    static const uint8_t sub_consumer[] = {
        0x89, 0xF2,        // mov edx, esi
        0x29, 0xFA,        // sub edx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(sub_consumer, "MOV+ADD foldable to LEA", 0);

    // ---- The window, shared with the APX NDD fold (APX_NDD_WINDOW, and
    // the same independence proof): the consumer may sit past independent
    // instructions. These expectations track the build's window.
    const int one_gap = APX_NDD_WINDOW >= 3 ? 1 : 0;

    // A flag-writing zero idiom between the pair: flags matter only after
    // the add (lea writes none), and ECX is neither dest nor srcA.
    static const uint8_t gap_fold[] = {
        0x89, 0xF2,        // mov edx, esi
        0x31, 0xC9,        // xor ecx, ecx
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(gap_fold, "MOV+ADD foldable to LEA", one_gap);
    static const uint8_t gap_fold_imm[] = {
        0x89, 0xF2,        // mov edx, esi
        0x31, 0xC9,        // xor ecx, ecx
        0x83, 0xC2, 0x05,  // add edx, 5
        0xC3,              // ret
    };
    ASSERT_FINDINGS(gap_fold_imm, "MOV+ADD foldable to LEA", one_gap);

    // An ENDBR64 in the gap is an indirect-branch landing pad -- the one
    // incoming edge the binary announces -- so control can reach the add
    // without the mov, exactly as a direct edge onto the gap could: suppress.
    // The same gap filled by a NOP fires (subject to the window), and a pad
    // ahead of the pair executes the whole pattern, so that fires too.
    static const uint8_t gap_endbr[] = {
        0x48, 0x89, 0xD8,        // mov rax, rbx
        0xF3, 0x0F, 0x1E, 0xFA,  // endbr64        <- landing pad
        0x48, 0x01, 0xC8,        // add rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(gap_endbr, "MOV+ADD foldable to LEA", 0);
    static const uint8_t gap_nop_control[] = {
        0x48, 0x89, 0xD8,        // mov rax, rbx
        0x90,                    // nop
        0x48, 0x01, 0xC8,        // add rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(gap_nop_control, "MOV+ADD foldable to LEA", one_gap);
    static const uint8_t endbr_ahead[] = {
        0xF3, 0x0F, 0x1E, 0xFA,  // endbr64        <- landing pad
        0x48, 0x89, 0xD8,        // mov rax, rbx
        0x48, 0x01, 0xC8,        // add rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(endbr_ahead, "MOV+ADD foldable to LEA", 1);

    // Reading the copy stops the scan; so does writing srcA, whose value
    // the lea reads later than the mov captured it.
    static const uint8_t gap_reads_dest[] = {
        0x89, 0xF2,        // mov edx, esi
        0x85, 0xD2,        // test edx, edx
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret
    };
    // The test itself is a correct "dead compare": nothing reads the flags
    // it sets, which is a second finding here and not this check's.
    ASSERT_FINDINGS_AMONG(gap_reads_dest, "MOV+ADD foldable to LEA", 0, 1);
    static const uint8_t gap_writes_src[] = {
        0x89, 0xF2,        // mov edx, esi
        0x89, 0xFE,        // mov esi, edi
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(gap_writes_src, "MOV+ADD foldable to LEA", 0);

    // A direct branch onto the looked-through instruction: the widened
    // suppression span covers every slot.
    static const uint8_t edge_on_gap[] = {
        0xEB, 0x02,        // jmp +2 (to the xor)
        0x89, 0xF2,        // mov edx, esi
        0x31, 0xC9,        // xor ecx, ecx
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS(edge_on_gap, "MOV+ADD foldable to LEA", 0);

    // The gapped division of labor: while the add's flags live this pair
    // is missing APX NDD's (under -m apx) and never this finding's.
    static const uint8_t gap_flags_live[] = {
        0x89, 0xF2,        // mov edx, esi
        0x31, 0xC9,        // xor ecx, ecx
        0x01, 0xFA,        // add edx, edi
        0x70, 0x00,        // jo +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG(gap_flags_live, "MOV+ADD foldable to LEA", 0, 1);
    int total;
    assert(count_findings(gap_flags_live, sizeof(gap_flags_live),
                          "missing APX NDD", &total,
                          X86LINT_EXT_APX) == one_gap);
    assert(count_findings(gap_flags_live, sizeof(gap_flags_live),
                          "MOV+ADD foldable to LEA", &total,
                          X86LINT_EXT_APX) == 0);
}

// Multi-instruction peephole: mov B, A whose readers could all read A, B
// dying after them. check_instructions reports it against the copy. RET keeps
// every register live (it may be a return value), so each positive case kills
// B with a mov immediate before returning.
static void check_mov_copy_foldable_test(void)
{
    // One reader, a copy of the copy: mov rbx, rax ; mov rcx, rbx ->
    // mov rcx, rax.
    static const uint8_t basic[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1 (B dead)
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(basic, "MOV copy foldable", 1);

    // A 32-bit copy read at 32 bits: mov ecx, eax.
    static const uint8_t narrow[] = {
        0x89, 0xC3,                    // mov ebx, eax
        0x89, 0xD9,                    // mov ecx, ebx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(narrow, "MOV copy foldable", 1);

    // V8's stub-cache hash in LoadIC_Megamorphic: two readers, then the
    // copy's register is overwritten by the lea.
    static const uint8_t stub_cache[] = {
        0x4D, 0x89, 0xCB,              // mov r11, r9
        0x4D, 0x89, 0xDF,              // mov r15, r11
        0x49, 0xC1, 0xEF, 0x0C,        // shr r15, 12
        0x4D, 0x31, 0xDF,              // xor r15, r11
        0x47, 0x8D, 0x1C, 0x27,        // lea r11d, [r15+r12]
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(stub_cache, "MOV copy foldable", 1);

    // An instruction that neither reads B nor writes A may sit between the
    // readers.
    static const uint8_t gap[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x31, 0xD2,                    // xor edx, edx
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(gap, "MOV copy foldable", 1);

    // Readers of every kind: a source operand, and a 64-bit copy as an
    // address register.
    static const uint8_t readers[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x48, 0x01, 0xDA,              // add rdx, rbx
        0x8B, 0x0B,                    // mov ecx, [rbx]
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(readers, "MOV copy foldable", 1);

    // B dead down both successors of the conditional branch ending the span.
    static const uint8_t branch_dead[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0x74, 0x06,                    // jz +6
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
        0xBB, 0x02, 0x00, 0x00, 0x00,  // mov ebx, 2
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(branch_dead, "MOV copy foldable", 1);

    // B escapes through the RET: deleting the copy would change it.
    static const uint8_t b_live[] = {
        0x48, 0x89, 0xC3,  // mov rbx, rax
        0x48, 0x89, 0xD9,  // mov rcx, rbx
        0xC3,              // ret
    };
    ASSERT_FINDINGS(b_live, "MOV copy foldable", 0);

    // A 32-bit copy zero-extended A; a 64-bit read of B is not A.
    static const uint8_t wide_read[] = {
        0x89, 0xC3,                    // mov ebx, eax
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(wide_read, "MOV copy foldable", 0);

    // Nor is it an address register, which is 64 bits.
    static const uint8_t narrow_address[] = {
        0x89, 0xC3,                    // mov ebx, eax
        0x8B, 0x13,                    // mov edx, [rbx]
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(narrow_address, "MOV copy foldable", 0);

    // An implicit read has a fixed register: shl rdx, cl needs RCX.
    static const uint8_t implicit_read[] = {
        0x48, 0x89, 0xC1,              // mov rcx, rax
        0x48, 0xD3, 0xE2,              // shl rdx, cl
        0xB9, 0x01, 0x00, 0x00, 0x00,  // mov ecx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(implicit_read, "MOV copy foldable", 0);

    // A in the span is written: the reader after it would see the new value.
    static const uint8_t writes_a[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x31, 0xC0,                    // xor eax, eax
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(writes_a, "MOV copy foldable", 0);

    // A round trip writes A.
    static const uint8_t round_trip[] = {
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x48, 0x89, 0xD8,              // mov rax, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(round_trip, "MOV copy foldable", 0);

    // A 16-bit copy merges into its destination. (The narrow move raises a
    // finding of its own.)
    static const uint8_t word[] = {
        0x66, 0x89, 0xC3,              // mov bx, ax
        0x66, 0x89, 0xD9,              // mov cx, bx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_AMONG(word, "MOV copy foldable", 0, 1);

    // A direct branch onto a reader reaches it with B unwritten.
    static const uint8_t edge[] = {
        0xEB, 0x03,                    // jmp +3 (to the reader)
        0x48, 0x89, 0xC3,              // mov rbx, rax
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(edge, "MOV copy foldable", 0);

    // A copy of RSP: a push in the span would move it unseen.
    static const uint8_t from_rsp[] = {
        0x48, 0x89, 0xE3,              // mov rbx, rsp
        0x48, 0x89, 0xD9,              // mov rcx, rbx
        0xBB, 0x01, 0x00, 0x00, 0x00,  // mov ebx, 1
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(from_rsp, "MOV copy foldable", 0);
}

// Multi-instruction peephole: shl reg, k ; sar reg, k sign-extends the low
// width-k bits in place (shr zero-extends), which a single movsx/movzx
// computes. check_instructions reports it against the shl. Gated on the
// arithmetic flags being dead past the pair (movsx/movzx write none) and on
// no direct edge entering at the second shift.
static void check_shift_pair_extend_test(void)
{
    // shl eax, 24 ; sar eax, 24 -> movsx eax, al.
    static const uint8_t byte_sign[] = {
        0xC1, 0xE0, 0x18,        // shl eax, 24
        0xC1, 0xF8, 0x18,        // sar eax, 24
        0xC3,                    // ret (flags dead)
    };
    ASSERT_FINDINGS(byte_sign, "shift pair foldable into extend", 1);

    // shl eax, 24 ; shr eax, 24 -> movzx eax, al (the zero-extending twin).
    static const uint8_t byte_zero[] = {
        0xC1, 0xE0, 0x18,        // shl eax, 24
        0xC1, 0xE8, 0x18,        // shr eax, 24
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(byte_zero, "shift pair foldable into extend", 1);

    // shl rax, 32 ; sar rax, 32 -> movsxd rax, eax.
    static const uint8_t dword_sign64[] = {
        0x48, 0xC1, 0xE0, 0x20,  // shl rax, 32
        0x48, 0xC1, 0xF8, 0x20,  // sar rax, 32
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(dword_sign64, "shift pair foldable into extend", 1);

    // 16-bit form: shl ax, 8 ; sar ax, 8 -> movsx ax, al.
    static const uint8_t word_sign[] = {
        0x66, 0xC1, 0xE0, 0x08,  // shl ax, 8
        0x66, 0xC1, 0xF8, 0x08,  // sar ax, 8
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(word_sign, "shift pair foldable into extend", 1);

    // Mismatched counts compute a shifted extension, not an extension.
    static const uint8_t mismatch[] = {
        0xC1, 0xE0, 0x18,        // shl eax, 24
        0xC1, 0xF8, 0x10,        // sar eax, 16
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(mismatch, "shift pair foldable into extend", 0);

    // A low remainder off the register boundaries (32 - 20 = 12 bits) has no
    // movsx source.
    static const uint8_t off_boundary[] = {
        0xC1, 0xE0, 0x14,        // shl eax, 20
        0xC1, 0xF8, 0x14,        // sar eax, 20
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(off_boundary, "shift pair foldable into extend", 0);

    // Different registers are unrelated shifts.
    static const uint8_t different_reg[] = {
        0xC1, 0xE0, 0x18,        // shl eax, 24
        0xC1, 0xF9, 0x18,        // sar ecx, 24
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(different_reg, "shift pair foldable into extend", 0);

    // A CL count is not statically knowable.
    static const uint8_t cl_count[] = {
        0xD3, 0xE0,              // shl eax, cl
        0xD3, 0xF8,              // sar eax, cl
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(cl_count, "shift pair foldable into extend", 0);

    // Memory destinations would need a load-extend-store rewrite: suppress.
    static const uint8_t memory_pair[] = {
        0xC1, 0x23, 0x18,        // shl dword [rbx], 24
        0xC1, 0x3B, 0x18,        // sar dword [rbx], 24
        0xC3,                    // ret
    };
    ASSERT_FINDINGS(memory_pair, "shift pair foldable into extend", 0);

    // The sar's flags feed the branch; movsx would not set them: suppress.
    static const uint8_t flags_live[] = {
        0xC1, 0xE0, 0x18,        // shl eax, 24
        0xC1, 0xF8, 0x18,        // sar eax, 24
        0x74, 0x01,              // jz +1
        0x90,              // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(flags_live, "shift pair foldable into extend", 0);

    // An incoming direct edge onto the sar (from the dead je after the ret)
    // reaches it without the shl: suppress. The flags are dead at the ret, so
    // only the window guard is at work here.
    static const uint8_t edge_on_sar[] = {
        0xC1, 0xE0, 0x18,        // 0: shl eax, 24
        0xC1, 0xF8, 0x18,        // 3: sar eax, 24  <- branch target
        0xC3,                    // 6: ret
        0x74, 0xFA,              // 7: je 3
    };
    ASSERT_FINDINGS(edge_on_sar, "shift pair foldable into extend", 0);

    // An edge onto the shl (the window head) executes the whole pair: fires.
    static const uint8_t edge_on_shl[] = {
        0xC1, 0xE0, 0x18,        // 0: shl eax, 24  <- branch target
        0xC1, 0xF8, 0x18,        // 3: sar eax, 24
        0xC3,                    // 6: ret
        0x74, 0xF7,              // 7: je 0
    };
    ASSERT_FINDINGS(edge_on_shl, "shift pair foldable into extend", 1);
}

// Multi-instruction peephole: cmp reg, 1 ; jb/jae branches on unsigned
// "< 1", i.e. "== 0", which test reg, reg ; jz/jnz answers a byte shorter.
// Only the branch decision survives -- the residual flags differ in every
// arithmetic flag -- so both successors must have them dead, and an incoming
// edge onto the branch (which expects jb-on-CF semantics) rejects the fold.
static void check_cmp_one_branch_test(void)
{
    // cmp ebx, 1 ; jb +0 ; ret -- both successors are the ret: fires.
    static const uint8_t jb_ret[] = {
        0x83, 0xFB, 0x01,        // cmp ebx, 1
        0x72, 0x00,              // jb +0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(jb_ret, "suboptimal CMP one", 1, 2);

    // The jae twin (-> jnz).
    static const uint8_t jae_ret[] = {
        0x83, 0xFB, 0x01,        // cmp ebx, 1
        0x73, 0x00,              // jae +0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG(jae_ret, "suboptimal CMP one", 1, 2);

    // 64- and 16-bit widths fold alike.
    static const uint8_t jb_ret64[] = {
        0x48, 0x83, 0xFB, 0x01,  // cmp rbx, 1
        0x72, 0x00,              // jb +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(jb_ret64, "suboptimal CMP one", 1, 2);
    static const uint8_t jb_ret16[] = {
        0x66, 0x83, 0xF9, 0x01,  // cmp cx, 1
        0x72, 0x00,              // jb +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(jb_ret16, "suboptimal CMP one", 1, 2);

    // je reads ZF = (reg == 1), a condition test cannot answer: suppress.
    static const uint8_t je_wrong_cc[] = {
        0x83, 0xFB, 0x01,        // cmp ebx, 1
        0x74, 0x00,              // je +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(je_wrong_cc, "suboptimal CMP one", 0, 1);

    // cmp ebx, 2 ; jb is "< 2", not "== 0": suppress.
    static const uint8_t imm_two[] = {
        0x83, 0xFB, 0x02,        // cmp ebx, 2
        0x72, 0x00,              // jb +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(imm_two, "suboptimal CMP one", 0, 1);

    // The adc at the shared successor reads CF, which the rewrite replaces
    // with test's 0: suppress.
    static const uint8_t flags_live_fall[] = {
        0x83, 0xFB, 0x01,        // cmp ebx, 1
        0x72, 0x00,              // jb +0
        0x11, 0xD8,              // adc eax, ebx (reads CF)
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(flags_live_fall, "suboptimal CMP one", 0, 1);

    // Flags dead on the fall-through (ret) but read on the taken target
    // (lahf): the taken-side scan suppresses.
    static const uint8_t flags_live_target[] = {
        0x83, 0xFB, 0x01,        // 0: cmp ebx, 1
        0x72, 0x01,              // 3: jb +1 (target 6)
        0xC3,                    // 5: ret (fall-through: dead)
        0x9F,                    // 6: lahf (reads SF/ZF/AF/PF/CF)
        0xC3,                    // 7: ret
    };
    ASSERT_FINDINGS(flags_live_target, "suboptimal CMP one", 0);

    // An incoming direct edge onto the branch expects jb-on-CF semantics:
    // suppress. (The trailing jmp is dead code, but the linear sweep records
    // its target.)
    static const uint8_t edge_on_branch[] = {
        0x83, 0xFB, 0x01,        // 0: cmp ebx, 1
        0x72, 0x00,              // 3: jb +0  <- branch target
        0xC3,                    // 5: ret
        0xEB, 0xFB,              // 6: jmp 3
    };
    ASSERT_FINDINGS_AMONG(edge_on_branch, "suboptimal CMP one", 0, 1);

    // An edge onto the cmp (the window head) executes the whole rewritten
    // pair: fires.
    static const uint8_t edge_on_cmp[] = {
        0x83, 0xFB, 0x01,        // 0: cmp ebx, 1  <- branch target
        0x72, 0x00,              // 3: jb +0
        0xC3,                    // 5: ret
        0xEB, 0xF8,              // 6: jmp 0
    };
    ASSERT_FINDINGS_AMONG(edge_on_cmp, "suboptimal CMP one", 1, 2);

    // cmp al, 1 via the accumulator opcode is 2 bytes, tying test al, al:
    // suppress.
    static const uint8_t al_tie[] = {
        0x3C, 0x01,              // cmp al, 1
        0x72, 0x00,              // jb +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(al_tie, "suboptimal CMP one", 0, 1);

    // Memory operands have no test [mem], [mem] to shrink to: suppress.
    static const uint8_t mem_cmp[] = {
        0x83, 0x3B, 0x01,        // cmp dword [rbx], 1
        0x72, 0x00,              // jb +0
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(mem_cmp, "suboptimal CMP one", 0, 1);
}

// Multi-instruction peephole: cmp x, 128 ; jb needs an imm32 where
// cmp x, 127 ; jbe fits an imm8, and cmp x, -129 ; jbe is cmp x, -128 ; jb.
// Like "suboptimal CMP one" only the branch decision survives, so both
// successors must have the flags dead and no edge may enter at the branch.
static void check_cmp_128_branch_test(void)
{
    // cmp eax, 128 (accumulator imm32) ; jb ; ret: fires.
    static const uint8_t jb_eax[] = {
        0x3D, 0x80, 0x00, 0x00, 0x00,        // cmp eax, 128
        0x72, 0x01,                          // jb +1
        0xC3,                                // ret
        0xC3,
    };
    ASSERT_FINDINGS(jb_eax, "oversized CMP 128", 1);

    // The other strict conditions against 128, at 32 and 64 bits.
    static const uint8_t jae_ebx[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x73, 0x01,                          // jae +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jae_ebx, "oversized CMP 128", 1);
    static const uint8_t jl_rcx[] = {
        0x48, 0x81, 0xF9, 0x80, 0x00, 0x00, 0x00,  // cmp rcx, 128
        0x7C, 0x01,                                // jl +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jl_rcx, "oversized CMP 128", 1);
    static const uint8_t jge_rel32[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x0F, 0x8D, 0x00, 0x00, 0x00, 0x00,  // jge +0 (rel32)
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(jge_rel32, "oversized CMP 128", 1, 2);

    // -129 with the non-strict conditions, at 32 and 64 bits.
    static const uint8_t jbe_minus[] = {
        0x81, 0xFB, 0x7F, 0xFF, 0xFF, 0xFF,  // cmp ebx, -129
        0x76, 0x01,                          // jbe +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jbe_minus, "oversized CMP 128", 1);
    static const uint8_t jg_minus64[] = {
        0x48, 0x81, 0xFB, 0x7F, 0xFF, 0xFF, 0xFF,  // cmp rbx, -129
        0x7F, 0x01,                                // jg +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jg_minus64, "oversized CMP 128", 1);

    // A 16-bit compare through the modrm form saves a byte (and the LCP).
    static const uint8_t jb_cx[] = {
        0x66, 0x81, 0xF9, 0x80, 0x00,        // cmp cx, 128
        0x72, 0x01,                          // jb +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jb_cx, "oversized CMP 128", 1);
    // cmp ax, 128 through 66 3D is four bytes, as is cmp ax, 127: suppress.
    static const uint8_t jb_ax[] = {
        0x66, 0x3D, 0x80, 0x00,              // cmp ax, 128
        0x72, 0x01,                          // jb +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jb_ax, "oversized CMP 128", 0);

    // A memory operand keeps its access; only the immediate changes: fires.
    static const uint8_t jb_mem[] = {
        0x81, 0x3B, 0x80, 0x00, 0x00, 0x00,  // cmp dword [rbx], 128
        0x72, 0x01,                          // jb +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jb_mem, "oversized CMP 128", 1);

    // The conditions with no neighbour: 128 non-strict, -129 strict, and
    // equality.
    static const uint8_t jbe_plus[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x76, 0x01,                          // jbe +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jbe_plus, "oversized CMP 128", 0);
    static const uint8_t jb_minus[] = {
        0x81, 0xFB, 0x7F, 0xFF, 0xFF, 0xFF,  // cmp ebx, -129
        0x72, 0x01,                          // jb +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jb_minus, "oversized CMP 128", 0);
    static const uint8_t je_plus[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x74, 0x01,                          // je +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(je_plus, "oversized CMP 128", 0);

    // 129 has no imm8 neighbour either way: suppress.
    static const uint8_t jb_129[] = {
        0x81, 0xFB, 0x81, 0x00, 0x00, 0x00,  // cmp ebx, 129
        0x72, 0x01,                          // jb +1
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(jb_129, "oversized CMP 128", 0);

    // A SETcc consumer is outside the window: suppress.
    static const uint8_t setb_plus[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x0F, 0x92, 0xC0,                    // setb al
        0xC3,
    };
    ASSERT_FINDINGS(setb_plus, "oversized CMP 128", 0);

    // The adc at the shared successor reads CF: suppress.
    static const uint8_t flags_live[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // cmp ebx, 128
        0x72, 0x00,                          // jb +0
        0x11, 0xD8,                          // adc eax, ebx
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(flags_live, "oversized CMP 128", 0, 1);

    // Dead on the fall-through, read on the taken side: suppress.
    static const uint8_t flags_live_target[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // 0: cmp ebx, 128
        0x72, 0x01,                          // 6: jb +1 (target 9)
        0xC3,                                // 8: ret
        0x9F,                                // 9: lahf
        0xC3,
    };
    ASSERT_FINDINGS(flags_live_target, "oversized CMP 128", 0);

    // An edge onto the branch reads other flags: suppress.
    static const uint8_t edge_on_branch[] = {
        0x81, 0xFB, 0x80, 0x00, 0x00, 0x00,  // 0: cmp ebx, 128
        0x72, 0x00,                          // 6: jb +0  <- branch target
        0xC3,                                // 8: ret
        0xEB, 0xFB,                          // 9: jmp 6
    };
    ASSERT_FINDINGS_AMONG(edge_on_branch, "oversized CMP 128", 0, 1);
}

// With -m avx512, a VEX disp32 that the EVEX form's disp8*N carries in one
// byte. Decided by building the EVEX encoding and decoding it, so the
// fixtures cover the tuple sizes, both VEX prefixes, a trailing immediate, and
// every way the EVEX twin can be missing or different.
static void check_oversized_vex_displacement_test(void)
{
    const char *name = "oversized VEX displacement";
    const unsigned avx512 = X86LINT_EXT_AVX512;

    // vmovups xmm6, [rax+0x80]: N=16, disp8 8. Fires only with -m avx512.
    static const uint8_t movups[] = {
        0xC5, 0xF8, 0x10, 0xB0, 0x80, 0x00, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(movups, name, 1, avx512);
    ASSERT_FINDINGS(movups, name, 0);
    // The three-byte VEX prefix: vaddps xmm1, xmm2, [r14+0x100].
    static const uint8_t vex3[] = {
        0xC4, 0xC1, 0x68, 0x58, 0x8E, 0x00, 0x01, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(vex3, name, 1, avx512);
    // ymm: vmovups ymm1, [rax+0x400], N=32.
    static const uint8_t ymm[] = {
        0xC5, 0xFC, 0x10, 0x88, 0x00, 0x04, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(ymm, name, 1, avx512);
    // A scalar whose EVEX form fixes W1: vmovsd xmm0, [rax+0x200], N=8.
    static const uint8_t movsd[] = {
        0xC5, 0xFB, 0x10, 0x80, 0x00, 0x02, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(movsd, name, 1, avx512);
    // An immediate after the displacement: vpshufd xmm0, [rax+0x100], 0x1b.
    static const uint8_t pshufd[] = {
        0xC5, 0xF9, 0x70, 0x80, 0x00, 0x01, 0x00, 0x00, 0x1B,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(pshufd, name, 1, avx512);

    // Not a multiple of N, and beyond 127*N: suppress.
    static const uint8_t unaligned[] = {
        0xC5, 0xE8, 0x58, 0x88, 0x04, 0x01, 0x00, 0x00,  // [rax+0x104]
        0xC3,
    };
    ASSERT_FINDINGS_EXT(unaligned, name, 0, avx512);
    static const uint8_t far[] = {
        0xC5, 0xE8, 0x58, 0x88, 0x00, 0x10, 0x00, 0x00,  // [rax+0x1000]
        0xC3,
    };
    ASSERT_FINDINGS_EXT(far, name, 0, avx512);
    // RIP-relative has no disp8 form.
    static const uint8_t rip[] = {
        0xC5, 0xF8, 0x10, 0x05, 0x00, 0x01, 0x00, 0x00,  // [rip+0x100]
        0xC3,
    };
    ASSERT_FINDINGS_EXT(rip, name, 0, avx512);

    // VPAND's EVEX twin is VPANDD/VPANDQ, another iclass: suppress.
    static const uint8_t pand[] = {
        0xC5, 0xF1, 0xDB, 0x80, 0x00, 0x01, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(pand, name, 0, avx512);
    // The four-operand VBLENDVPS has no EVEX form.
    static const uint8_t blendv[] = {
        0xC4, 0xE3, 0x71, 0x4A, 0x80, 0x00, 0x01, 0x00, 0x00, 0x20,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(blendv, name, 0, avx512);
    // AVX-VNNI's EVEX twin is AVX512_VNNI, outside x86-64-v4: suppress.
    static const uint8_t vnni[] = {
        0xC4, 0xE2, 0x71, 0x50, 0x80, 0x00, 0x01, 0x00, 0x00,
        0xC3,
    };
    ASSERT_FINDINGS_EXT(vnni, name, 0, avx512);
    // A gather's EVEX twin is the same iclass with an opmask in place of the
    // vector mask, so only the disassembly tells them apart: suppress.
    static const uint8_t gather[] = {
        0xC4, 0xE2, 0x69, 0x92, 0x8C, 0x98, 0x00, 0x01, 0x00, 0x00,
        // vgatherdps xmm1, [rax+xmm3*4+0x100], xmm2
        0xC3,
    };
    ASSERT_FINDINGS_EXT(gather, name, 0, avx512);
    // The compares keep their iclass under EVEX but write an opmask instead
    // of a vector; only the disassembly shows it: suppress.
    static const uint8_t pcmpeqb[] = {
        0xC5, 0xF9, 0x74, 0x88, 0x00, 0x01, 0x00, 0x00,
        // vpcmpeqb xmm1, xmm0, [rax+0x100]
        0xC3,
    };
    ASSERT_FINDINGS_EXT(pcmpeqb, name, 0, avx512);
    static const uint8_t cmpps[] = {
        0xC5, 0xF8, 0xC2, 0x88, 0x00, 0x01, 0x00, 0x00, 0x01,
        // vcmpltps xmm1, xmm0, [rax+0x100]
        0xC3,
    };
    ASSERT_FINDINGS_EXT(cmpps, name, 0, avx512);
}

// Multi-instruction peephole: a compare read by CMOVBE/CMOVA or SETBE/SETA
// can swap its operands (or take C+1) so its readers ask B/AE. Every reader
// must translate, nothing may mix the flags, and they must be dead afterward.
static void check_cmov_be_compare_test(void)
{
    const char *name = "suboptimal BE/A compare";

    // cmp rbx, r13 ; cmova rbx, r13 (min): swap. Fires.
    static const uint8_t min[] = {
        0x4C, 0x39, 0xEB,                    // cmp rbx, r13
        0x49, 0x0F, 0x47, 0xDD,              // cmova rbx, r13
        0xC3,
    };
    ASSERT_FINDINGS(min, name, 1);
    // A memory operand swaps too.
    static const uint8_t mem[] = {
        0x3B, 0x07,                          // cmp eax, [rdi]
        0x0F, 0x47, 0xC1,                    // cmova eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(mem, name, 1);
    // SETA alone, two uops on Skylake and Alder Lake-P: swap. Fires.
    static const uint8_t seta[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x97, 0xC0,                    // seta al
        0xC3,
    };
    ASSERT_FINDINGS(seta, name, 1);

    // cmp eax, 9 ; cmovbe: compare with 10 and CMOVB. Fires.
    static const uint8_t plus1[] = {
        0x83, 0xF8, 0x09,                    // cmp eax, 9
        0x0F, 0x46, 0xC1,                    // cmovbe eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(plus1, name, 1);
    // C+1 out of reach: 127 needs an imm32; 0x7fffffff at 64 bits has no
    // imm32; the signed and unsigned maxima wrap.
    static const uint8_t imm8_127[] = {
        0x83, 0xF8, 0x7F,                    // cmp eax, 127
        0x0F, 0x46, 0xC1,                    // cmovbe eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(imm8_127, name, 0);
    static const uint8_t imm32_max64[] = {
        0x48, 0x3D, 0xFF, 0xFF, 0xFF, 0x7F,  // cmp rax, 0x7fffffff
        0x48, 0x0F, 0x46, 0xC1,              // cmovbe rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(imm32_max64, name, 0);
    static const uint8_t signed_max[] = {
        0x3D, 0xFF, 0xFF, 0xFF, 0x7F,        // cmp eax, 0x7fffffff
        0x0F, 0x4E, 0xC1,                    // cmovle eax, ecx
        0x0F, 0x46, 0xD1,                    // cmovbe edx, ecx
        0xC3,
    };
    ASSERT_FINDINGS(signed_max, name, 0);
    static const uint8_t unsigned_max[] = {
        0x83, 0xF8, 0xFF,                    // cmp eax, -1
        0x0F, 0x46, 0xC1,                    // cmovbe eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(unsigned_max, name, 0);

    // CMOVE survives the swap but not C+1.
    static const uint8_t swap_e[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0x0F, 0x44, 0xF3,                    // cmove esi, ebx
        0xC3,
    };
    ASSERT_FINDINGS(swap_e, name, 1);
    static const uint8_t plus1_e[] = {
        0x83, 0xF8, 0x09,                    // cmp eax, 9
        0x0F, 0x46, 0xD1,                    // cmovbe edx, ecx
        0x0F, 0x44, 0xF1,                    // cmove esi, ecx
        0xC3,
    };
    ASSERT_FINDINGS(plus1_e, name, 0);

    // No gain: no CMOVBE/CMOVA, or one traded for another.
    static const uint8_t only_b[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x42, 0xD3,                    // cmovb edx, ebx
        0xC3,
    };
    ASSERT_FINDINGS(only_b, name, 0);
    static const uint8_t traded[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0x0F, 0x92, 0xC0,                    // setb al
        0xC3,
    };
    ASSERT_FINDINGS(traded, name, 0);

    // INC rewrites ZF but not CF, so the CMOVA after it mixes: suppress.
    static const uint8_t partial[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0xFF, 0xC6,                          // inc esi
        0x0F, 0x47, 0xFB,                    // cmova edi, ebx
        0xC3,
    };
    ASSERT_FINDINGS(partial, name, 0);
    // A full flag write ends the readers: fires.
    static const uint8_t killed[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0x01, 0xF6,                          // add esi, esi
        0x0F, 0x47, 0xFB,                    // cmova edi, ebx
        0xC3,
    };
    ASSERT_FINDINGS(killed, name, 1);
    // ADC reads CF directly: suppress.
    static const uint8_t adc[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0x11, 0xD8,                          // adc eax, ebx
        0xC3,
    };
    ASSERT_FINDINGS(adc, name, 0);

    // A Jcc reader with the flags dead on both sides: fires.
    static const uint8_t jcc_dead[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // 2: cmovbe edx, ebx
        0x76, 0x01,                          // 5: jbe 8
        0xC3,                                // 7: ret
        0xC3,                                // 8: ret
    };
    ASSERT_FINDINGS(jcc_dead, name, 1);
    // ... and with them read where it goes: suppress.
    static const uint8_t jcc_live[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // 2: cmovbe edx, ebx
        0x76, 0x01,                          // 5: jbe 8
        0xC3,                                // 7: ret
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0xC3,
    };
    ASSERT_FINDINGS(jcc_live, name, 0);
    // A call next ends the walk: no ABI passes flags to a callee or keeps
    // them across one. Fires (mask_user_address before a call).
    static const uint8_t call[] = {
        0x39, 0xC8,                          // cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // cmovbe edx, ebx
        0xE8, 0x00, 0x00, 0x00, 0x00,        // call +0
        0xC3,
    };
    ASSERT_FINDINGS(call, name, 1);
    // An edge just past the last reader joins where this path's flags are
    // dead: fires (the kernel's poll loop re-entering after the CMOVA).
    static const uint8_t edge_after[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // 2: cmovbe edx, ebx
        0x89, 0xF7,                          // 5: L: mov edi, esi
        0x85, 0xFF,                          // 7: test edi, edi
        0x75, 0xFA,                          // 9: jne L
        0xC3,
    };
    ASSERT_FINDINGS(edge_after, name, 1);

    // An edge onto the second reader brings other flags: suppress.
    static const uint8_t edge[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x0F, 0x46, 0xD3,                    // 2: cmovbe edx, ebx
        0x0F, 0x47, 0xFB,                    // 5: cmova edi, ebx  <- edge
        0xC3,                                // 8: ret
        0xEB, 0xFA,                          // 9: jmp 5
    };
    ASSERT_FINDINGS(edge, name, 0);
}

// Multi-instruction peephole: cmovcc b, a ; mov a, b with b dead is
// cmovncc a, b. The fixtures kill b with a MOV; a RET keeps it live.
static void check_cmov_mov_test(void)
{
    // cmove eax, ebx ; mov ebx, eax ; mov eax, 5: fires.
    static const uint8_t r32[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x89, 0xC3,                          // 3: mov ebx, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 5: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(r32, "CMOV+MOV foldable", 1);

    // 64-bit, with a store of a after: fires.
    static const uint8_t r64[] = {
        0x48, 0x0F, 0x4C, 0xCA,              // 0: cmovl rcx, rdx
        0x48, 0x89, 0xCA,                    // 4: mov rdx, rcx
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 7: mov ecx, 5
        0x48, 0x89, 0x17,                    // 12: mov [rdi], rdx
        0xC3,
    };
    ASSERT_FINDINGS(r64, "CMOV+MOV foldable", 1);

    // 16-bit: both merge into a's upper bits alike. Fires.
    static const uint8_t r16[] = {
        0x66, 0x0F, 0x44, 0xC3,              // 0: cmove ax, bx
        0x66, 0x89, 0xC3,                    // 4: mov bx, ax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 7: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(r16, "CMOV+MOV foldable", 1);

    // b escapes at the RET: no finding.
    static const uint8_t ret_live[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x89, 0xC3,                          // 3: mov ebx, eax
        0xC3,
    };
    ASSERT_FINDINGS(ret_live, "CMOV+MOV foldable", 0);

    // b is stored afterward: no finding.
    static const uint8_t read_after[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x89, 0xC3,                          // 3: mov ebx, eax
        0x89, 0x07,                          // 5: mov [rdi], eax
        0xC3,
    };
    ASSERT_FINDINGS(read_after, "CMOV+MOV foldable", 0);

    // The copy is wider than the CMOV: no finding.
    static const uint8_t wider[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x48, 0x89, 0xC3,                    // 3: mov rbx, rax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 6: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(wider, "CMOV+MOV foldable", 0);

    // The copy goes elsewhere: no finding.
    static const uint8_t elsewhere[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x89, 0xC1,                          // 3: mov ecx, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 5: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(elsewhere, "CMOV+MOV foldable", 0);

    // A loop's back edge enters at the MOV: no finding.
    static const uint8_t edge[] = {
        0x0F, 0x44, 0xC3,                    // 0: cmove eax, ebx
        0x89, 0xC3,                          // 3: mov ebx, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 5: mov eax, 5
        0xFF, 0xCE,                          // 10: dec esi
        0x75, 0xF5,                          // 12: jne 3
        0xC3,
    };
    ASSERT_FINDINGS(edge, "CMOV+MOV foldable", 0);

    // A memory source: no finding.
    static const uint8_t mem[] = {
        0x0F, 0x44, 0x07,                    // 0: cmove eax, [rdi]
        0x89, 0x07,                          // 3: mov [rdi], eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 5: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(mem, "CMOV+MOV foldable", 0);
}

// Multi-instruction peephole: mov a, b ; and a, X, a dead and the flags
// read, is test b, X. The fixtures kill a with a MOV; a RET keeps it live.
static void check_mov_and_test_test(void)
{
    // mov edx, ebp ; and edx, 0xf ; setne al: fires.
    static const uint8_t imm[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0x0F,                    // 2: and edx, 0xf
        0x0F, 0x95, 0xC0,                    // 5: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 8: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS(imm, "MOV+AND foldable to TEST", 1);

    // clang's alignment test: the JNE splits, a dead on both sides. Fires.
    static const uint8_t jcc[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0x0F,                    // 2: and edx, 0xf
        0x75, 0x06,                          // 5: jne 13
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 7: mov edx, 5
        0xC3,
        0xBA, 0x06, 0x00, 0x00, 0x00,        // 13: mov edx, 6
        0xC3,
    };
    ASSERT_FINDINGS(jcc, "MOV+AND foldable to TEST", 1);

    // A register source, 64-bit: fires.
    static const uint8_t regs[] = {
        0x48, 0x89, 0xF8,                    // 0: mov rax, rdi
        0x48, 0x21, 0xF0,                    // 3: and rax, rsi
        0x0F, 0x94, 0xC1,                    // 6: sete cl
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 9: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(regs, "MOV+AND foldable to TEST", 1);

    // A memory source, read by a CMOV: fires.
    static const uint8_t mem[] = {
        0x89, 0xF8,                          // 0: mov eax, edi
        0x23, 0x46, 0x08,                    // 2: and eax, [rsi+8]
        0x0F, 0x45, 0xCE,                    // 5: cmovne ecx, esi
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 8: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(mem, "MOV+AND foldable to TEST", 1);

    // An imm32 mask, which TEST also takes as an imm32: fires.
    static const uint8_t imm32[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x81, 0xE2, 0x45, 0x23, 0x01, 0x00,  // 2: and edx, 0x12345
        0x0F, 0x95, 0xC0,                    // 8: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 11: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS(imm32, "MOV+AND foldable to TEST", 1);

    // A negative imm8 sign-extends; TEST would need an imm32 and grow the
    // pair by a byte. No finding.
    static const uint8_t neg[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0xF0,                    // 2: and edx, -16
        0x0F, 0x95, 0xC0,                    // 5: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 8: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS(neg, "MOV+AND foldable to TEST", 0);

    // a escapes at the RET: no finding.
    static const uint8_t ret_live[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0x0F,                    // 2: and edx, 0xf
        0x0F, 0x95, 0xC0,                    // 5: setne al
        0xC3,
    };
    ASSERT_FINDINGS(ret_live, "MOV+AND foldable to TEST", 0);

    // Nothing reads the flags: the pair is dead, not a TEST. No finding.
    static const uint8_t flags_dead[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0x0F,                    // 2: and edx, 0xf
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 5: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(flags_dead, "MOV+AND foldable to TEST", 0, 0);

    // The address reads the copy: no finding.
    static const uint8_t addr_reads[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x23, 0x52, 0x08,                    // 2: and edx, [rdx+8]
        0x0F, 0x95, 0xC0,                    // 5: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 8: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS(addr_reads, "MOV+AND foldable to TEST", 0);

    // A loop's back edge enters at the AND: no finding.
    static const uint8_t edge[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x83, 0xE2, 0x0F,                    // 2: and edx, 0xf
        0x0F, 0x95, 0xC0,                    // 5: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 8: mov edx, 5
        0xFF, 0xCE,                          // 13: dec esi
        0x75, 0xF1,                          // 15: jne 2
        0xC3,
    };
    ASSERT_FINDINGS(edge, "MOV+AND foldable to TEST", 0);

    // The AND writes memory and only reads the copy: no finding. XED's REG0
    // is the copy here, the source. The dead copy is MOV copy foldable.
    static const uint8_t mem_dest[] = {
        0x89, 0xEA,                          // 0: mov edx, ebp
        0x21, 0x54, 0x24, 0x08,              // 2: and [rsp+8], edx
        0x0F, 0x95, 0xC0,                    // 6: setne al
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 9: mov edx, 5
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(mem_dest, "MOV+AND foldable to TEST", 0, 1);
}

// Multi-instruction peephole: add a, X ; ... ; cmp a, X reads the carry the
// ADD already set. The fixtures end the readers with a Jcc whose both
// successors drop the flags, or with a full flag write.
static void check_add_cmp_test(void)
{
    // add rax, 2 ; cmp rax, 2 ; jae: fires.
    static const uint8_t fwd[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x02,              // 4: cmp rax, 2
        0x73, 0x02,                          // 8: jae 12
        0x31, 0xC0,                          // 10: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(fwd, "redundant CMP after ADD", 1);

    // add rax, rdx ; cmp rdx, rax ; ja: fires, the JA becoming JB.
    static const uint8_t rev[] = {
        0x48, 0x01, 0xD0,                    // 0: add rax, rdx
        0x48, 0x39, 0xC2,                    // 3: cmp rdx, rax
        0x77, 0x02,                          // 6: ja 10
        0x31, 0xC0,                          // 8: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(rev, "redundant CMP after ADD", 1);

    // The old value kept: mov rcx, rax ; add rax, rdx ; cmp rax, rcx ; setb.
    static const uint8_t keep[] = {
        0x48, 0x89, 0xC1,                    // 0: mov rcx, rax
        0x48, 0x01, 0xD0,                    // 3: add rax, rdx
        0x48, 0x39, 0xC8,                    // 6: cmp rax, rcx
        0x0F, 0x92, 0xC1,                    // 9: setb cl
        0x01, 0xC8,                          // 12: add eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(keep, "redundant CMP after ADD", 1);

    // ... and reversed, read by CMOVA: fires, and the BE/A swap stays away.
    static const uint8_t keep_rev[] = {
        0x48, 0x89, 0xC1,                    // 0: mov rcx, rax
        0x48, 0x01, 0xD0,                    // 3: add rax, rdx
        0x48, 0x39, 0xC1,                    // 6: cmp rcx, rax
        0x48, 0x0F, 0x47, 0xC2,              // 9: cmova rax, rdx
        0x01, 0xC8,                          // 13: add eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(keep_rev, "redundant CMP after ADD", 1);

    // A SETAE with the flags dead at the RET: fires.
    static const uint8_t setae[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x02,              // 4: cmp rax, 2
        0x0F, 0x93, 0xC1,                    // 8: setae cl
        0xC3,
    };
    ASSERT_FINDINGS(setae, "redundant CMP after ADD", 1);

    // JE reads ZF, which the ADD sets otherwise: no finding.
    static const uint8_t zf[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x02,              // 4: cmp rax, 2
        0x74, 0x02,                          // 8: je 12
        0x31, 0xC0,                          // 10: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(zf, "redundant CMP after ADD", 0);

    // Reversed, JB asks "X below the sum", which is not the carry.
    static const uint8_t rev_jb[] = {
        0x48, 0x01, 0xD0,                    // 0: add rax, rdx
        0x48, 0x39, 0xC2,                    // 3: cmp rdx, rax
        0x72, 0x02,                          // 6: jb 10
        0x31, 0xC0,                          // 8: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(rev_jb, "redundant CMP after ADD", 0);

    // A 32-bit ADD and a 64-bit CMP: no finding.
    static const uint8_t widths[] = {
        0x83, 0xC0, 0x02,                    // 0: add eax, 2
        0x48, 0x83, 0xF8, 0x02,              // 3: cmp rax, 2
        0x73, 0x02,                          // 7: jae 11
        0x31, 0xC0,                          // 9: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(widths, "redundant CMP after ADD", 0);

    // Another addend: no finding.
    static const uint8_t other[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x03,              // 4: cmp rax, 3
        0x73, 0x02,                          // 8: jae 12
        0x31, 0xC0,                          // 10: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(other, "redundant CMP after ADD", 0);

    // The flags are rewritten between: no finding.
    static const uint8_t between[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x31, 0xC9,                          // 4: xor ecx, ecx
        0x48, 0x83, 0xF8, 0x02,              // 6: cmp rax, 2
        0x73, 0x02,                          // 10: jae 14
        0x31, 0xC0,                          // 12: xor eax, eax
        0xC3,
    };
    ASSERT_FINDINGS(between, "redundant CMP after ADD", 0);

    // A loop's back edge enters at the CMP: no finding.
    static const uint8_t edge[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x02,              // 4: cmp rax, 2
        0x73, 0x04,                          // 8: jae 14
        0xFF, 0xCE,                          // 10: dec esi
        0x75, 0xF6,                          // 12: jne 4
        0xC3,
    };
    ASSERT_FINDINGS(edge, "redundant CMP after ADD", 0);
}

// A byte AND zero-extended at once is one AND of the whole register. See
// and_movzx_foldable.
static void check_and_movzx_test(void)
{
    const char *name = "AND+MOVZX foldable";
    // movemask & 1: one finding.
    static const uint8_t al1[] = {
        0x24, 0x01,                          // and al, 1
        0x0F, 0xB6, 0xC0,                    // movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(al1, name, 1);

    // Another register, a 64-bit extension: one finding.
    static const uint8_t r9b[] = {
        0x41, 0x80, 0xE1, 0x3C,              // and r9b, 0x3c
        0x4D, 0x0F, 0xB6, 0xC9,              // movzx r9, r9b
        0x4C, 0x89, 0x0F,                    // mov [rdi], r9
        0xC3,
    };
    ASSERT_FINDINGS(r9b, name, 1);

    // A mask from 0x80 with SF dead: one finding.
    static const uint8_t high_dead[] = {
        0x80, 0xE1, 0x90,                    // and cl, 0x90
        0x0F, 0xB6, 0xC9,                    // movzx ecx, cl
        0x89, 0x0F,                          // mov [rdi], ecx
        0xC3,
    };
    ASSERT_FINDINGS(high_dead, name, 1);

    // ...and with SF read: no finding.
    static const uint8_t high_sf[] = {
        0x80, 0xE1, 0x90,                    // and cl, 0x90
        0x0F, 0xB6, 0xC9,                    // movzx ecx, cl
        0x0F, 0x98, 0xC0,                    // sets al
        0xC3,
    };
    ASSERT_FINDINGS(high_sf, name, 0);

    // Below 0x80 the flags agree, read or not: one finding.
    static const uint8_t low_sf[] = {
        0x80, 0xE1, 0x10,                    // and cl, 0x10
        0x0F, 0xB6, 0xC9,                    // movzx ecx, cl
        0x0F, 0x98, 0xC0,                    // sets al
        0xC3,
    };
    ASSERT_FINDINGS(low_sf, name, 1);

    // Into another register: no finding.
    static const uint8_t other[] = {
        0x24, 0x01,                          // and al, 1
        0x0F, 0xB6, 0xC8,                    // movzx ecx, al
        0xC3,
    };
    ASSERT_FINDINGS(other, name, 0);

    // A 16-bit extension merges: no finding.
    static const uint8_t word[] = {
        0x24, 0x01,                          // and al, 1
        0x66, 0x0F, 0xB6, 0xC0,              // movzx ax, al
        0x66, 0x89, 0x07,                    // mov [rdi], ax
        0xC3,
    };
    ASSERT_FINDINGS(word, name, 0);

    // A high byte: no finding.
    static const uint8_t high_byte[] = {
        0x80, 0xE4, 0x01,                    // and ah, 1
        0x0F, 0xB6, 0xC4,                    // movzx eax, ah
        0xC3,
    };
    ASSERT_FINDINGS(high_byte, name, 0);

    // An edge enters at the MOVZX: no finding.
    static const uint8_t edge[] = {
        0x85, 0xF6,                          // 0: test esi, esi
        0x74, 0x02,                          // 2: je 6
        0x24, 0x01,                          // 4: and al, 1
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(edge, name, 0);

    // 0xff is the extension alone: not this finding.
    static const uint8_t ff[] = {
        0x24, 0xFF,                          // and al, 0xff
        0x0F, 0xB6, 0xC0,                    // movzx eax, al
        0xC3,
    };
    ASSERT_FINDINGS(ff, name, 0);
}

// Multi-instruction peephole: a Jcc directly after one of the same condition
// is never taken. See repeated_jcc.
static void check_repeated_jcc_test(void)
{
    const char *name = "repeated conditional branch";
    // The same target (SwiftShader's division guard): one finding.
    static const uint8_t same[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x77, 0x05,                          // 3: ja 10
        0x77, 0x03,                          // 5: ja 10
        0x31, 0xC0,                          // 7: xor eax, eax
        0xC3,                                // 9: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 10: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(same, name, 1);

    // Another target (Go's nil test): one finding.
    static const uint8_t other[] = {
        0x48, 0x85, 0xC0,                    // 0: test rax, rax
        0x74, 0x05,                          // 3: je 10
        0x74, 0x04,                          // 5: je 11
        0x8B, 0x40, 0x17,                    // 7: mov eax, [rax+0x17]
        0xC3,                                // 10: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 11: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(other, name, 1);

    // The second in its rel32 form: one finding.
    static const uint8_t rel32[] = {
        0x48, 0x85, 0xC0,                    // 0: test rax, rax
        0x74, 0x09,                          // 3: je 14
        0x0F, 0x84, 0x03, 0x00, 0x00, 0x00,  // 5: je 14
        0x8B, 0x40, 0x17,                    // 11: mov eax, [rax+0x17]
        0xC3,                                // 14: ret
    };
    ASSERT_FINDINGS_AMONG(rel32, name, 1, 2);

    // Three in a row: the second and third go.
    static const uint8_t three[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x77, 0x07,                          // 3: ja 12
        0x77, 0x05,                          // 5: ja 12
        0x77, 0x03,                          // 7: ja 12
        0x31, 0xC0,                          // 9: xor eax, eax
        0xC3,                                // 11: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 12: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(three, name, 2);

    // Another condition: no finding.
    static const uint8_t cond[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x77, 0x05,                          // 3: ja 10
        0x73, 0x03,                          // 5: jae 10
        0x31, 0xC0,                          // 7: xor eax, eax
        0xC3,                                // 9: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 10: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(cond, name, 0);

    // An instruction between: no finding (adjacent pairs only).
    static const uint8_t gap[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x77, 0x06,                          // 3: ja 11
        0x90,                                // 5: nop
        0x77, 0x03,                          // 6: ja 11
        0x31, 0xC0,                          // 8: xor eax, eax
        0xC3,                                // 10: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 11: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(gap, name, 0);

    // A branch enters at the second with other flags: no finding.
    static const uint8_t edge[] = {
        0x85, 0xF6,                          // 0: test esi, esi
        0x74, 0x04,                          // 2: je 8
        0x39, 0xF7,                          // 4: cmp edi, esi
        0x77, 0x04,                          // 6: ja 12
        0x77, 0x02,                          // 8: ja 12
        0x31, 0xC0,                          // 10: xor eax, eax
        0xC3,                                // 12: ret
    };
    ASSERT_FINDINGS(edge, name, 0);

    // JRCXZ reads RCX, not the flags: no finding.
    static const uint8_t jrcxz[] = {
        0xE3, 0x05,                          // 0: jrcxz 7
        0xE3, 0x03,                          // 2: jrcxz 7
        0x31, 0xC0,                          // 4: xor eax, eax
        0xC3,                                // 6: ret
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 7: mov eax, 1
        0xC3,
    };
    ASSERT_FINDINGS(jrcxz, name, 0);

    // A REX prefix on the second, which no compiler emits: data decoded as
    // code (shellcheck's GHC info tables). No finding.
    static const uint8_t rex[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x70, 0x04,                          // 3: jo 9
        0x45, 0x70, 0x01,                    // 5: rex.RB jo 9
        0x90,                                // 8: nop
        0xC3,                                // 9: ret
    };
    ASSERT_FINDINGS(rex, name, 0);
}

static void check_setcc_add_carry_test(void)
{
    const char *name = "SETcc+ADD foldable to ADC/SBB";
    // Go's carry: setb ; movzx ; add of the 64-bit register, one finding.
    static const uint8_t movzx64[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0xC1,                    // 9: add rcx, rax
        0x48, 0x89, 0xC8,                    // 12: mov rax, rcx
        0xC3,                                // 15: ret
    };
    ASSERT_FINDINGS(movzx64, name, 1);

    // Botan's form: the register zeroed before the compare, no MOVZX, the
    // SUB reading it whole: one finding.
    static const uint8_t xorsub[] = {
        0x31, 0xD2,                          // 0: xor edx, edx
        0x48, 0x39, 0xF7,                    // 2: cmp rdi, rsi
        0x0F, 0x92, 0xC2,                    // 5: setb dl
        0x49, 0x29, 0xD0,                    // 8: sub r8, rdx
        0xBA, 0x01, 0x00, 0x00, 0x00,        // 11: mov edx, 1
        0x4C, 0x89, 0xC0,                    // 16: mov rax, r8
        0xC3,                                // 19: ret
    };
    ASSERT_FINDINGS(xorsub, name, 1);

    // The same without the zeroing, bits 63:8 unknown: no finding.
    static const uint8_t noxor[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC2,                    // 3: setb dl
        0x49, 0x29, 0xD0,                    // 6: sub r8, rdx
        0xBA, 0x01, 0x00, 0x00, 0x00,        // 9: mov edx, 1
        0x4C, 0x89, 0xC0,                    // 14: mov rax, r8
        0xC3,                                // 17: ret
    };
    ASSERT_FINDINGS(noxor, name, 0);

    // A byte ADD of the SETcc's own byte needs no zeroing: one finding.
    static const uint8_t byte[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x00, 0xC1,                          // 6: add cl, al
        0x48, 0x89, 0xC8,                    // 8: mov rax, rcx
        0xC3,                                // 11: ret
    };
    ASSERT_FINDINGS(byte, name, 1);

    // SETAE, flags dead at the return: one finding (sbb rcx, -1).
    static const uint8_t setae[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x93, 0xC0,                    // 3: setae al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0xC1,                    // 9: add rcx, rax
        0x48, 0x89, 0xC8,                    // 12: mov rax, rcx
        0xC3,                                // 15: ret
    };
    ASSERT_FINDINGS(setae, name, 1);

    // SETAE with the ADD's carry read after, which SBB sets otherwise: no
    // finding.
    static const uint8_t setaelive[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x93, 0xC0,                    // 3: setae al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0xC1,                    // 9: add rcx, rax
        0x48, 0x83, 0xD2, 0x00,              // 12: adc rdx, 0
        0x48, 0x89, 0xC8,                    // 16: mov rax, rcx
        0xC3,                                // 19: ret
    };
    ASSERT_FINDINGS(setaelive, name, 0);

    // SETB with the carry read after, which ADC sets alike: one finding.
    static const uint8_t setblive[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0xC1,                    // 9: add rcx, rax
        0x48, 0x83, 0xD2, 0x00,              // 12: adc rdx, 0
        0x48, 0x89, 0xC8,                    // 16: mov rax, rcx
        0xC3,                                // 19: ret
    };
    ASSERT_FINDINGS(setblive, name, 1);

    // The 0 or 1 read again after the ADD: no finding.
    static const uint8_t regread[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0xC1,                    // 9: add rcx, rax
        0x48, 0x89, 0xC2,                    // 12: mov rdx, rax
        0x48, 0x89, 0xC8,                    // 15: mov rax, rcx
        0xC3,                                // 18: ret
    };
    ASSERT_FINDINGS(regread, name, 0);

    // The SETcc's register is the ADD's destination, its carry read after:
    // no finding.
    static const uint8_t dst[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xD0,                    // 6: movzx edx, al
        0x01, 0xD0,                          // 9: add eax, edx
        0x48, 0x83, 0xD1, 0x00,              // 11: adc rcx, 0
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 15: mov eax, 1
        0xBA, 0x02, 0x00, 0x00, 0x00,        // 20: mov edx, 2
        0x48, 0x89, 0xC8,                    // 25: mov rax, rcx
        0xC3,                                // 28: ret
    };
    ASSERT_FINDINGS(dst, name, 0);

    // A branch enters at the ADD, skipping the SETcc: no finding.
    static const uint8_t edgeadd[] = {
        0x85, 0xF6,                          // 0: test esi, esi
        0x74, 0x09,                          // 2: je 13
        0x48, 0x39, 0xF7,                    // 4: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 7: setb al
        0x0F, 0xB6, 0xC0,                    // 10: movzx eax, al
        0x48, 0x01, 0xC1,                    // 13: add rcx, rax
        0x48, 0x89, 0xC8,                    // 16: mov rax, rcx
        0xC3,                                // 19: ret
    };
    ASSERT_FINDINGS(edgeadd, name, 0);

    // A branch from before the zeroing enters at the SETcc: no finding.
    static const uint8_t edgexor[] = {
        0x85, 0xF6,                          // 0: test esi, esi
        0x74, 0x05,                          // 2: je 9
        0x31, 0xC0,                          // 4: xor eax, eax
        0x48, 0x39, 0xF7,                    // 6: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 9: setb al
        0x48, 0x01, 0xC1,                    // 12: add rcx, rax
        0x48, 0x89, 0xC8,                    // 15: mov rax, rcx
        0xC3,                                // 18: ret
    };
    ASSERT_FINDINGS(edgexor, name, 0);

    // AH written after the zeroing: no finding.
    static const uint8_t highbyte[] = {
        0x31, 0xC0,                          // 0: xor eax, eax
        0x88, 0xD4,                          // 2: mov ah, dl
        0x48, 0x39, 0xF7,                    // 4: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 7: setb al
        0x48, 0x01, 0xC1,                    // 10: add rcx, rax
        0x48, 0x89, 0xC8,                    // 13: mov rax, rcx
        0xC3,                                // 16: ret
    };
    ASSERT_FINDINGS(highbyte, name, 0);

    // AX written after the zeroing: no finding.
    static const uint8_t word[] = {
        0x31, 0xC0,                          // 0: xor eax, eax
        0x66, 0x89, 0xF0,                    // 2: mov ax, si
        0x48, 0x39, 0xF7,                    // 5: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0x48, 0x01, 0xC1,                    // 11: add rcx, rax
        0x48, 0x89, 0xC8,                    // 14: mov rax, rcx
        0xC3,                                // 17: ret
    };
    ASSERT_FINDINGS(word, name, 0);

    // A memory destination: no finding.
    static const uint8_t memdst[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xC0,                    // 6: movzx eax, al
        0x48, 0x01, 0x02,                    // 9: add QWORD PTR [rdx], rax
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 12: mov eax, 1
        0xC3,                                // 17: ret
    };
    ASSERT_FINDINGS(memdst, name, 0);

    // A call after the zeroing: no finding.
    static const uint8_t callclr[] = {
        0x31, 0xC0,                          // 0: xor eax, eax
        0xE8, 0x0D, 0x00, 0x00, 0x00,        // 2: call 20
        0x48, 0x39, 0xF7,                    // 7: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 10: setb al
        0x48, 0x01, 0xC1,                    // 13: add rcx, rax
        0x48, 0x89, 0xC8,                    // 16: mov rax, rcx
        0xC3,                                // 19: ret
        0xC3,                                // 20: ret
    };
    ASSERT_FINDINGS(callclr, name, 0);

    // A constant below 256 zeroes bits 63:8 too: one finding.
    static const uint8_t movimm[] = {
        0xB8, 0x07, 0x00, 0x00, 0x00,        // 0: mov eax, 7
        0x48, 0x39, 0xF7,                    // 5: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0x48, 0x01, 0xC1,                    // 11: add rcx, rax
        0x48, 0x89, 0xC8,                    // 14: mov rax, rcx
        0xC3,                                // 17: ret
    };
    ASSERT_FINDINGS(movimm, name, 1);

    // One of 256 does not: no finding.
    static const uint8_t movbig[] = {
        0xB8, 0x00, 0x01, 0x00, 0x00,        // 0: mov eax, 256
        0x48, 0x39, 0xF7,                    // 5: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0x48, 0x01, 0xC1,                    // 11: add rcx, rax
        0x48, 0x89, 0xC8,                    // 14: mov rax, rcx
        0xC3,                                // 17: ret
    };
    ASSERT_FINDINGS(movbig, name, 0);

    // The MOVZX into another register, both dead after: one finding.
    static const uint8_t movzxother[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xD0,                    // 6: movzx edx, al
        0x29, 0xD1,                          // 9: sub ecx, edx
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 11: mov eax, 1
        0xBA, 0x02, 0x00, 0x00, 0x00,        // 16: mov edx, 2
        0x48, 0x89, 0xC8,                    // 21: mov rax, rcx
        0xC3,                                // 24: ret
    };
    ASSERT_FINDINGS(movzxother, name, 1);

    // The SETcc's own register live at the return: no finding.
    static const uint8_t movzxlive[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xD0,                    // 6: movzx edx, al
        0x29, 0xD1,                          // 9: sub ecx, edx
        0xBA, 0x02, 0x00, 0x00, 0x00,        // 11: mov edx, 2
        0xC3,                                // 16: ret
    };
    ASSERT_FINDINGS(movzxlive, name, 0);

    // The MOVZX's register read after the SUB: no finding.
    static const uint8_t movzxglive[] = {
        0x48, 0x39, 0xF7,                    // 0: cmp rdi, rsi
        0x0F, 0x92, 0xC0,                    // 3: setb al
        0x0F, 0xB6, 0xD0,                    // 6: movzx edx, al
        0x29, 0xD1,                          // 9: sub ecx, edx
        0x89, 0xD0,                          // 11: mov eax, edx
        0xC3,                                // 13: ret
    };
    ASSERT_FINDINGS(movzxglive, name, 0);
}

// BSF/BSR keep their destination on a zero source, a true input; where a
// CMOVZ or a JZ/JNZ visibly replaces the zero case, XOR dst, dst first
// removes it. See bsf_false_dep.
static void check_bsf_dep_test(void)
{
    const char *name = "missing BSF/BSR dependency break";
    // Mesa's ffs: one finding.
    static const uint8_t cmov[] = {
        0x41, 0x0F, 0xBC, 0xCC,              // bsf ecx, r12d
        0x0F, 0x44, 0xCF,                    // cmove ecx, edi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(cmov, name, 1);

    // 64-bit BSR: one finding.
    static const uint8_t bsr64[] = {
        0x48, 0x0F, 0xBD, 0xC7,              // bsr rax, rdi
        0x48, 0x0F, 0x44, 0xC6,              // cmove rax, rsi
        0xC3,
    };
    ASSERT_FINDINGS(bsr64, name, 1);

    // A MOV to another register between: one finding.
    static const uint8_t between[] = {
        0x0F, 0xBC, 0xC7,                    // bsf eax, edi
        0xB9, 0x20, 0x00, 0x00, 0x00,        // mov ecx, 32
        0x0F, 0x44, 0xC1,                    // cmove eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(between, name, 1);

    // JE to a side that redefines the destination: one finding.
    static const uint8_t jz_dead[] = {
        0x0F, 0xBC, 0xCF,                    // 0: bsf ecx, edi
        0x74, 0x03,                          // 3: je 8
        0x89, 0xC8,                          // 5: mov eax, ecx
        0xC3,                                // 7: ret
        0xB9, 0x20, 0x00, 0x00, 0x00,        // 8: mov ecx, 32
        0x89, 0xC8,                          // 13: mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(jz_dead, name, 1);

    // The zero side reads the destination: no finding.
    static const uint8_t jz_live[] = {
        0x0F, 0xBC, 0xCF,                    // 0: bsf ecx, edi
        0x74, 0x03,                          // 3: je 8
        0x89, 0xC8,                          // 5: mov eax, ecx
        0xC3,                                // 7: ret
        0x89, 0xC8,                          // 8: mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(jz_live, name, 0);

    // The predecessor sets the zero-case default: no finding.
    static const uint8_t preset[] = {
        0xB9, 0x20, 0x00, 0x00, 0x00,        // mov ecx, 32
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(preset, name, 0);

    // Nothing replaces the zero case: no finding.
    static const uint8_t bare[] = {
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(bare, name, 0);

    // CMOVNE keeps the zero case: no finding.
    static const uint8_t cmovne[] = {
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x0F, 0x45, 0xCE,                    // cmovne ecx, esi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(cmovne, name, 0);

    // The destination read between: no finding.
    static const uint8_t read_between[] = {
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x89, 0xCA,                          // mov edx, ecx
        0x0F, 0x44, 0xCE,                    // cmove ecx, esi
        0x01, 0xD1,                          // add ecx, edx
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(read_between, name, 0, 0);

    // The flags rewritten between: no finding.
    static const uint8_t flags_between[] = {
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x83, 0xC2, 0x02,                    // add edx, 2
        0x0F, 0x44, 0xCE,                    // cmove ecx, esi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(flags_between, name, 0);

    // The source is the destination: no finding.
    static const uint8_t self[] = {
        0x0F, 0xBC, 0xC9,                    // bsf ecx, ecx
        0x0F, 0x44, 0xCE,                    // cmove ecx, esi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(self, name, 0);

    // A 16-bit CMOVZ leaves bits 16-63 of the zero case: no finding.
    static const uint8_t cmov16[] = {
        0x0F, 0xBC, 0xCF,                    // bsf ecx, edi
        0x66, 0x0F, 0x44, 0xCE,              // cmove cx, si
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(cmov16, name, 0, 0);

    // REP BSF is TZCNT, whose false dependency is the POPCNT family's
    // finding, not this one.
    static const uint8_t tzcnt[] = {
        0xF3, 0x0F, 0xBC, 0xCF,              // tzcnt ecx, edi
        0x0F, 0x44, 0xCE,                    // cmove ecx, esi
        0x89, 0xC8,                          // mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(tzcnt, name, 0, 1);
    ASSERT_FINDINGS(tzcnt, "missing POPCNT dependency break", 1);
}

// MOVZX/MOVSX into a 16-bit register merges bits 16-63; the 32-bit
// destination is a byte shorter, sound when those bits are dead. See
// extend_to_r16.
static void check_extend_to_r16_test(void)
{
    const char *name = "MOVZX/MOVSX to 16-bit register";
    // A byte load extended into AX, then RAX redefined: one finding.
    static const uint8_t load[] = {
        0x66, 0x0F, 0xB6, 0x07,              // movzx ax, byte ptr [rdi]
        0x66, 0x89, 0x06,                    // mov [rsi], ax
        0xB8, 0x02, 0x00, 0x00, 0x00,        // mov eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(load, name, 1);

    // The signed register form, into R9W: one finding.
    static const uint8_t sx[] = {
        0x66, 0x44, 0x0F, 0xBE, 0xC9,        // movsx r9w, cl
        0x66, 0x44, 0x89, 0x0E,              // mov [rsi], r9w
        0x45, 0x31, 0xC9,                    // xor r9d, r9d
        0xC3,
    };
    ASSERT_FINDINGS(sx, name, 1);

    // A word source, movzx ax, bx: one finding.
    static const uint8_t word[] = {
        0x66, 0x0F, 0xB7, 0xC3,              // movzx ax, bx
        0x66, 0x89, 0x06,                    // mov [rsi], ax
        0xB8, 0x02, 0x00, 0x00, 0x00,        // mov eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(word, name, 1);

    // The merge is wanted: RAX is read whole afterwards, no finding.
    static const uint8_t merged[] = {
        0x66, 0x0F, 0xB6, 0x07,              // movzx ax, byte ptr [rdi]
        0x48, 0x89, 0x06,                    // mov [rsi], rax
        0xB8, 0x02, 0x00, 0x00, 0x00,        // mov eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(merged, name, 0);

    // EAX read: bits 16-31 differ, no finding.
    static const uint8_t eax_read[] = {
        0x66, 0x0F, 0xBE, 0x07,              // movsx ax, byte ptr [rdi]
        0x89, 0x06,                          // mov [rsi], eax
        0xB8, 0x02, 0x00, 0x00, 0x00,        // mov eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(eax_read, name, 0);

    // A RET may return RAX whole: no finding.
    static const uint8_t ret[] = {
        0x66, 0x0F, 0xB6, 0x07,              // movzx ax, byte ptr [rdi]
        0xC3,
    };
    ASSERT_FINDINGS(ret, name, 0);

    // A 32-bit destination already: no finding.
    static const uint8_t wide[] = {
        0x0F, 0xB6, 0x07,                    // movzx eax, byte ptr [rdi]
        0x66, 0x89, 0x06,                    // mov [rsi], ax
        0xB8, 0x02, 0x00, 0x00, 0x00,        // mov eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(wide, name, 0);
}

// Advisory: a load that spans the stores made just before it cannot be
// forwarded from them. Reported only with the advisory class.
static void check_store_forwarding_test(void)
{
    const char *name = "store-forwarding stall";
    // Two 8-byte halves read back as 16 bytes: one finding.
    static const uint8_t halves[] = {
        0xF2, 0x0F, 0x11, 0x44, 0x24, 0xE8,  // 0: movsd [rsp-24], xmm0
        0xF2, 0x0F, 0x11, 0x4C, 0x24, 0xF0,  // 6: movsd [rsp-16], xmm1
        0x0F, 0x10, 0x44, 0x24, 0xE8,        // 12: movups xmm0, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(halves, name, 1);
    ASSERT_FINDINGS(halves, name, 0);

    // Two dwords read back as a qword: one finding.
    static const uint8_t dwords[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 8: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(dwords, name, 1);

    // A load reaching past the one store it overlaps: one finding.
    static const uint8_t past[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 4: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(past, name, 1);

    // Eight instructions between the stores and the load: one finding.
    static const uint8_t near[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 16: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(near, name, 1);

    // Ten between: past the window, no finding.
    static const uint8_t far[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 18: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(far, name, 0);

    // A load within the youngest store is forwarded: no finding.
    static const uint8_t inside[] = {
        0x48, 0x89, 0x44, 0x24, 0xE8,        // 0: mov [rsp-24], rax
        0x8B, 0x4C, 0x24, 0xEC,              // 5: mov ecx, [rsp-20]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(inside, name, 0);

    // RSP moves between, so the same displacement is other bytes: no
    // finding.
    static const uint8_t moved[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x48, 0x83, 0xEC, 0x08,              // 8: sub rsp, 8
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 12: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(moved, name, 0);

    // A store through another base may alias the load and forward it: no
    // finding.
    static const uint8_t alias[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x48, 0x89, 0x0F,                    // 8: mov [rdi], rcx
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 11: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(alias, name, 0);

    // An indexed store, which the window cannot place, may alias the load:
    // no finding.
    static const uint8_t indexed[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x48, 0x89, 0x4C, 0x04, 0xE8,        // 8: mov [rsp+rax-24], rcx
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 13: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(indexed, name, 0);

    // MFENCE drains the store buffer: no finding.
    static const uint8_t fence[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x0F, 0xAE, 0xF0,                    // 8: mfence
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 11: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(fence, name, 0);

    // A loop's back edge enters at the load, from a path without the
    // stores: no finding.
    static const uint8_t edge[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 4: mov [rsp-20], edx
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 8: mov rcx, [rsp-24]
        0xFF, 0xCE,                          // 13: dec esi
        0x75, 0xF7,                          // 15: jne 8
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(edge, name, 0);

    // Zero bytes and a small integer, data decoded as ADD [RAX], AL ; ADD
    // [RAX], EAX: a read-modify-write is not recorded as a store, so no
    // finding.
    static const uint8_t data[] = {
        0x00, 0x00,                          // 0: add [rax], al
        0x01, 0x00,                          // 2: add [rax], eax
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(data, name, 0);

    // The same stores and load after a RET, which no walk reaches: no
    // finding.
    static const uint8_t unreached[] = {
        0xC3,                                // 0: ret
        0x89, 0x44, 0x24, 0xE8,              // 1: mov [rsp-24], eax
        0x89, 0x54, 0x24, 0xEC,              // 5: mov [rsp-20], edx
        0x48, 0x8B, 0x4C, 0x24, 0xE8,        // 9: mov rcx, [rsp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(unreached, name, 0);

    // Another base register: no finding.
    static const uint8_t other[] = {
        0x89, 0x44, 0x24, 0xE8,              // 0: mov [rsp-24], eax
        0x48, 0x8B, 0x4D, 0xE8,              // 4: mov rcx, [rbp-24]
        0xC3,
    };
    ASSERT_FINDINGS_CLASSES(other, name, 0);
}

// Multi-instruction peephole: shr r64, k ; movzx r32, r8/r16 (or and r,
// 2^(32-k)-1) is shr r32, k. A flag write after the pair kills the flags.
static void check_shr_extension_test(void)
{
    const char *name = "SHR+zero-extension foldable";
    // shr rdi, 24 ; movzx edi, dil: fires.
    static const uint8_t byte[] = {
        0x48, 0xC1, 0xEF, 0x18,              // 0: shr rdi, 24
        0x40, 0x0F, 0xB6, 0xFF,              // 4: movzx edi, dil
        0x83, 0xC7, 0x02,                    // 8: add edi, 2
        0x89, 0xF8,                          // 11: mov eax, edi
        0xC3,
    };
    ASSERT_FINDINGS(byte, name, 1);

    // shr rax, 16 ; movzx eax, ax: fires.
    static const uint8_t word[] = {
        0x48, 0xC1, 0xE8, 0x10,              // 0: shr rax, 16
        0x0F, 0xB7, 0xC0,                    // 4: movzx eax, ax
        0x83, 0xC0, 0x02,                    // 7: add eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(word, name, 1);

    // shr rsi, 20 ; and esi, 0xfff: fires.
    static const uint8_t and12[] = {
        0x48, 0xC1, 0xEE, 0x14,              // 0: shr rsi, 20
        0x81, 0xE6, 0xFF, 0x0F, 0x00, 0x00,  // 4: and esi, 0xfff
        0x83, 0xC6, 0x02,                    // 10: add esi, 2
        0x89, 0xF0,                          // 13: mov eax, esi
        0xC3,
    };
    ASSERT_FINDINGS(and12, name, 1);

    // shr rcx, 24 ; and ecx, 0xff: fires, and the AND it deletes takes no
    // "suboptimal AND immediate" of its own.
    static const uint8_t and8[] = {
        0x48, 0xC1, 0xE9, 0x18,              // 0: shr rcx, 24
        0x81, 0xE1, 0xFF, 0x00, 0x00, 0x00,  // 4: and ecx, 0xff
        0x83, 0xC1, 0x02,                    // 10: add ecx, 2
        0x89, 0xC8,                          // 13: mov eax, ecx
        0xC3,
    };
    ASSERT_FINDINGS(and8, name, 1);

    // A SETB after the MOVZX reads CF, which both shifts set alike: fires.
    static const uint8_t setb_movzx[] = {
        0x48, 0xC1, 0xE9, 0x18,              // 0: shr rcx, 24
        0x0F, 0xB6, 0xC9,                    // 4: movzx ecx, cl
        0x0F, 0x92, 0xC0,                    // 7: setb al
        0xC3,
    };
    ASSERT_FINDINGS(setb_movzx, name, 1);

    // A SETE after the MOVZX reads the 64-bit shift's ZF: no finding.
    static const uint8_t sete_movzx[] = {
        0x48, 0xC1, 0xE9, 0x18,              // 0: shr rcx, 24
        0x0F, 0xB6, 0xC9,                    // 4: movzx ecx, cl
        0x0F, 0x94, 0xC0,                    // 7: sete al
        0xC3,
    };
    ASSERT_FINDINGS(sete_movzx, name, 0);

    // A JE after the MOVZX reads the 64-bit shift's ZF: no finding.
    static const uint8_t je_movzx[] = {
        0x48, 0xC1, 0xE9, 0x18,              // 0: shr rcx, 24
        0x0F, 0xB6, 0xC9,                    // 4: movzx ecx, cl
        0x74, 0x01,                          // 7: je 10
        0xC3,                                // 9: ret
        0xC3,                                // 10: ret
    };
    ASSERT_FINDINGS(je_movzx, name, 0);

    // A JB after the AND reads the AND's CF of 0 (and any Jcc counts as a
    // reader): no finding.
    static const uint8_t jb_and[] = {
        0x48, 0xC1, 0xE9, 0x14,              // 0: shr rcx, 20
        0x81, 0xE1, 0xFF, 0x0F, 0x00, 0x00,  // 4: and ecx, 0xfff
        0x72, 0x01,                          // 10: jb 13
        0xC3,                                // 12: ret
        0xC3,                                // 13: ret
    };
    ASSERT_FINDINGS(jb_and, name, 0);

    // 20 + 8 is not 32: no finding.
    static const uint8_t short_k[] = {
        0x48, 0xC1, 0xEA, 0x14,              // 0: shr rdx, 20
        0x0F, 0xB6, 0xD2,                    // 4: movzx edx, dl
        0x83, 0xC2, 0x02,                    // 7: add edx, 2
        0xC3,
    };
    ASSERT_FINDINGS(short_k, name, 0);

    // The extension writes another register: no finding.
    static const uint8_t other[] = {
        0x48, 0xC1, 0xEF, 0x18,              // 0: shr rdi, 24
        0x40, 0x0F, 0xB6, 0xC7,              // 4: movzx eax, dil
        0x83, 0xC0, 0x02,                    // 8: add eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(other, name, 0);

    // AH is bits 8-15, not the low byte: no finding.
    static const uint8_t high[] = {
        0x48, 0xC1, 0xE8, 0x18,              // 0: shr rax, 24
        0x0F, 0xB6, 0xC4,                    // 4: movzx eax, ah
        0x83, 0xC0, 0x02,                    // 7: add eax, 2
        0xC3,
    };
    ASSERT_FINDINGS(high, name, 0);

    // A loop's back edge enters at the MOVZX: no finding.
    static const uint8_t edge[] = {
        0x48, 0xC1, 0xE9, 0x18,              // 0: shr rcx, 24
        0x0F, 0xB6, 0xC9,                    // 4: movzx ecx, cl
        0x83, 0xC1, 0x02,                    // 7: add ecx, 2
        0xFF, 0xCE,                          // 10: dec esi
        0x75, 0xF6,                          // 12: jne 4
        0xC3,
    };
    ASSERT_FINDINGS(edge, name, 0);
}

// Multi-instruction peephole: mov m, 1 ; shl m, cl ; or x, m with the mask
// and the flags dead is bts x, rcx. The fixtures kill the mask with a MOV
// and the flags with an XOR.
static void check_bts_test(void)
{
    // mov eax, 1 ; shl eax, cl ; or r15d, eax: BTS. Fires.
    static const uint8_t bts[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x41, 0x09, 0xC7,                    // 7: or r15d, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 10: mov eax, 5
        0x31, 0xD2,                          // 15: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(bts, "missing BTS/BTR/BTC", 1);

    // NOT then AND: BTR, Mesa's shape. Fires.
    static const uint8_t btr[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0xF7, 0xD0,                          // 7: not eax
        0x41, 0x21, 0xC7,                    // 9: and r15d, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 12: mov eax, 5
        0x31, 0xD2,                          // 17: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(btr, "missing BTS/BTR/BTC", 1);

    // A 32-bit MOV, a 64-bit shift and XOR: BTC on 64 bits. Fires.
    static const uint8_t btc64[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0x48, 0xD3, 0xE0,                    // 5: shl rax, cl
        0x48, 0x31, 0xC2,                    // 8: xor rdx, rax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 11: mov eax, 5
        0x31, 0xC9,                          // 16: xor ecx, ecx
        0xC3,
    };
    ASSERT_FINDINGS(btc64, "missing BTS/BTR/BTC", 1);

    // SHLX and ANDN: BTR edx, esi. Fires.
    static const uint8_t andn[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xC4, 0xE2, 0x49, 0xF7, 0xC0,        // 5: shlx eax, eax, esi
        0xC4, 0xE2, 0x78, 0xF2, 0xD2,        // 10: andn edx, eax, edx
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 15: mov eax, 5
        0x31, 0xC9,                          // 20: xor ecx, ecx
        0xC3,
    };
    ASSERT_FINDINGS(andn, "missing BTS/BTR/BTC", 1);

    // The mask escapes at the RET: no finding.
    static const uint8_t ret_live[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x41, 0x09, 0xC7,                    // 7: or r15d, eax
        0xC3,
    };
    ASSERT_FINDINGS(ret_live, "missing BTS/BTR/BTC", 0);

    // SETE reads the OR's ZF, which BTS leaves alone: no finding.
    static const uint8_t zf[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x41, 0x09, 0xC7,                    // 7: or r15d, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 10: mov eax, 5
        0x0F, 0x94, 0xC2,                    // 15: sete dl
        0xC3,
    };
    ASSERT_FINDINGS(zf, "missing BTS/BTR/BTC", 0);

    // A 32-bit shift and a 64-bit OR: the bit is taken modulo another
    // width. No finding.
    static const uint8_t widths[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x49, 0x09, 0xC7,                    // 7: or r15, rax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 10: mov eax, 5
        0x31, 0xD2,                          // 15: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(widths, "missing BTS/BTR/BTC", 0);

    // A memory destination: BTS would address a bit string. No finding.
    static const uint8_t mem[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x09, 0x07,                          // 7: or [rdi], eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 9: mov eax, 5
        0x31, 0xD2,                          // 14: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(mem, "missing BTS/BTR/BTC", 0);

    // AND without the NOT keeps the one bit: no finding.
    static const uint8_t and_only[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // 0: mov eax, 1
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x41, 0x21, 0xC7,                    // 7: and r15d, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 10: mov eax, 5
        0x31, 0xD2,                          // 15: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(and_only, "missing BTS/BTR/BTC", 0);

    // Two shifted is not one bit: no finding.
    static const uint8_t two[] = {
        0xB8, 0x02, 0x00, 0x00, 0x00,        // 0: mov eax, 2
        0xD3, 0xE0,                          // 5: shl eax, cl
        0x41, 0x09, 0xC7,                    // 7: or r15d, eax
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 10: mov eax, 5
        0x31, 0xD2,                          // 15: xor edx, edx
        0xC3,
    };
    ASSERT_FINDINGS(two, "missing BTS/BTR/BTC", 0);
}

// Multi-instruction peephole: mov a, c ; sub a, X ; ... ; cmp c, X compares
// what the SUB already compared, so the CMP goes.
static void check_sub_cmp_test(void)
{
    // GMP's shape: mov rax, rdx ; sub rax, r8 ; cmp rdx, r8 ; cmovg: fires.
    static const uint8_t regs[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x4C, 0x39, 0xC2,                    // 6: cmp rdx, r8
        0x48, 0x0F, 0x4F, 0xC1,              // 9: cmovg rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(regs, "redundant CMP after SUB", 1);

    // An immediate, 32-bit, with a store between, where ECX's flags-free
    // LEA is offered instead: "MOV+ADD foldable to LEA" excludes this one.
    static const uint8_t imm32[] = {
        0x89, 0xC1,                          // 0: mov ecx, eax
        0x83, 0xE9, 0x10,                    // 2: sub ecx, 16
        0x89, 0x0F,                          // 5: mov [rdi], ecx
        0x83, 0xF8, 0x10,                    // 7: cmp eax, 16
        0x72, 0x01,                          // 10: jb 13
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(imm32, "MOV+ADD foldable to LEA", 1);

    // The same with a SETB reading the SUB's flags, which the LEA could not
    // produce: fires.
    static const uint8_t imm32_read[] = {
        0x89, 0xC1,                          // 0: mov ecx, eax
        0x83, 0xE9, 0x10,                    // 2: sub ecx, 16
        0x0F, 0x92, 0xC2,                    // 5: setb dl
        0x83, 0xF8, 0x10,                    // 8: cmp eax, 16
        0x72, 0x01,                          // 11: jb 14
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(imm32_read, "redundant CMP after SUB", 1);

    // The SUB is 64-bit and the CMP 32-bit: other flags. No finding.
    // (Each of these reads the SUB's flags with a SETB, which keeps "MOV+ADD
    // foldable to LEA" away.)
    static const uint8_t widths[] = {
        0x48, 0x89, 0xC1,                    // 0: mov rcx, rax
        0x48, 0x83, 0xE9, 0x10,              // 3: sub rcx, 16
        0x0F, 0x92, 0xC2,                    // 7: setb dl
        0x83, 0xF8, 0x10,                    // 10: cmp eax, 16
        0x72, 0x01,                          // 13: jb 16
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(widths, "redundant CMP after SUB", 0);

    // X is rewritten between: no finding.
    static const uint8_t x_written[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x49, 0x89, 0xF0,                    // 6: mov r8, rsi
        0x4C, 0x39, 0xC2,                    // 9: cmp rdx, r8
        0x48, 0x0F, 0x4F, 0xC1,              // 12: cmovg rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(x_written, "redundant CMP after SUB", 0);

    // c is rewritten between: no finding.
    static const uint8_t c_written[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x48, 0x89, 0xF2,                    // 6: mov rdx, rsi
        0x4C, 0x39, 0xC2,                    // 9: cmp rdx, r8
        0x48, 0x0F, 0x4F, 0xC1,              // 12: cmovg rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(c_written, "redundant CMP after SUB", 0);

    // The flags are rewritten between: no finding.
    static const uint8_t flags_written[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x31, 0xC9,                          // 6: xor ecx, ecx
        0x4C, 0x39, 0xC2,                    // 8: cmp rdx, r8
        0x48, 0x0F, 0x4F, 0xC1,              // 11: cmovg rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(flags_written, "redundant CMP after SUB", 0);

    // A loop's back edge enters at the CMP: no finding.
    static const uint8_t edge[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x4C, 0x39, 0xC2,                    // 6: cmp rdx, r8
        0x48, 0x0F, 0x4F, 0xC1,              // 9: cmovg rax, rcx
        0xFF, 0xCE,                          // 13: dec esi
        0x75, 0xF5,                          // 15: jne 6
        0xC3,
    };
    ASSERT_FINDINGS(edge, "redundant CMP after SUB", 0);

    // Another immediate: no finding.
    static const uint8_t other_imm[] = {
        0x89, 0xC1,                          // 0: mov ecx, eax
        0x83, 0xE9, 0x10,                    // 2: sub ecx, 16
        0x0F, 0x92, 0xC2,                    // 5: setb dl
        0x83, 0xF8, 0x11,                    // 8: cmp eax, 17
        0x72, 0x01,                          // 11: jb 14
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(other_imm, "redundant CMP after SUB", 0);

    // Nothing reads the CMP: "dead compare" has it, and this stays quiet.
    static const uint8_t dead[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x4C, 0x39, 0xC2,                    // 6: cmp rdx, r8
        0xC3,
    };
    ASSERT_FINDINGS_AMONG(dead, "redundant CMP after SUB", 0, 1);
    ASSERT_FINDINGS(dead, "dead compare", 1);

    // A CMP the SUB answers takes no other rewrite: not the BE/A swap,
    static const uint8_t be_a[] = {
        0x48, 0x89, 0xD0,                    // 0: mov rax, rdx
        0x4C, 0x29, 0xC0,                    // 3: sub rax, r8
        0x4C, 0x39, 0xC2,                    // 6: cmp rdx, r8
        0x48, 0x0F, 0x47, 0xC1,              // 9: cmova rax, rcx
        0xC3,
    };
    ASSERT_FINDINGS(be_a, "redundant CMP after SUB", 1);
    // nor TEST for CMP 1,
    static const uint8_t one[] = {
        0x89, 0xC1,                          // 0: mov ecx, eax
        0x83, 0xE9, 0x01,                    // 2: sub ecx, 1
        0x0F, 0x92, 0xC2,                    // 5: setb dl
        0x83, 0xF8, 0x01,                    // 8: cmp eax, 1
        0x72, 0x01,                          // 11: jb 14
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(one, "redundant CMP after SUB", 1);
    // nor CMP 127 for CMP 128.
    static const uint8_t c128[] = {
        0x89, 0xC1,                          // 0: mov ecx, eax
        0x81, 0xE9, 0x80, 0x00, 0x00, 0x00,  // 2: sub ecx, 128
        0x0F, 0x92, 0xC2,                    // 8: setb dl
        0x3D, 0x80, 0x00, 0x00, 0x00,        // 11: cmp eax, 128
        0x72, 0x01,                          // 16: jb 19
        0xC3,
        0xC3,
    };
    ASSERT_FINDINGS(c128, "redundant CMP after SUB", 1);
}

// Multi-instruction peephole: cmp r, X ; jcc ; ... ; sub r, X subtracts twice,
// and the SUB can take the CMP's place. The register must be dead where the
// branch goes, since it now arrives subtracted; fixtures kill it there with a
// MOV and keep it live with a RET.
static void check_cmp_sub_test(void)
{
    // cmp rcx, 8 ; je L ; sub rcx, 8 ; ret ; L: mov ecx, 5 ; ret: fires.
    static const uint8_t imm64[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x05,                          // 4: je 11
        0x48, 0x83, 0xE9, 0x08,              // 6: sub rcx, 8
        0xC3,                                // 10: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 11: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(imm64, "CMP foldable into SUB", 1);

    // Register operands: cmp eax, ecx ; jb L ; sub eax, ecx: fires.
    static const uint8_t regs[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x72, 0x03,                          // 2: jb 7
        0x29, 0xC8,                          // 4: sub eax, ecx
        0xC3,                                // 6: ret
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 7: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(regs, "CMP foldable into SUB", 1);

    // ADD r, -X with the flags dead past it (RET): fires.
    static const uint8_t add_neg[] = {
        0x83, 0xFB, 0x08,                    // 0: cmp ebx, 8
        0x73, 0x04,                          // 3: jae 9
        0x83, 0xC3, 0xF8,                    // 5: add ebx, -8
        0xC3,                                // 8: ret
        0xBB, 0x05, 0x00, 0x00, 0x00,        // 9: mov ebx, 5
        0xC3,
    };
    ASSERT_FINDINGS(add_neg, "CMP foldable into SUB", 1);

    // ADD r, -X sets another CF, and SETB reads it: suppress.
    static const uint8_t add_cf_read[] = {
        0x83, 0xFB, 0x08,                    // 0: cmp ebx, 8
        0x73, 0x07,                          // 3: jae 12
        0x83, 0xC3, 0xF8,                    // 5: add ebx, -8
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0xC3,                                // 11: ret
        0xBB, 0x05, 0x00, 0x00, 0x00,        // 12: mov ebx, 5
        0xC3,
    };
    ASSERT_FINDINGS(add_cf_read, "CMP foldable into SUB", 0);
    // The SUB's own flags are CMP's, so SETB after SUB reads the same: fires.
    static const uint8_t sub_cf_read[] = {
        0x83, 0xFB, 0x08,                    // 0: cmp ebx, 8
        0x73, 0x07,                          // 3: jae 12
        0x83, 0xEB, 0x08,                    // 5: sub ebx, 8
        0x0F, 0x92, 0xC0,                    // 8: setb al
        0xC3,                                // 11: ret
        0xBB, 0x05, 0x00, 0x00, 0x00,        // 12: mov ebx, 5
        0xC3,
    };
    ASSERT_FINDINGS(sub_cf_read, "CMP foldable into SUB", 1);

    // An unrelated instruction between: fires.
    static const uint8_t between[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x0A,                          // 4: je 16
        0xBA, 0x05, 0x00, 0x00, 0x00,        // 6: mov edx, 5
        0x48, 0x83, 0xE9, 0x08,              // 11: sub rcx, 8
        0xC3,                                // 15: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 16: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(between, "CMP foldable into SUB", 1);
    // A flag write between, then a reader past the SUB, which would now see
    // the ADD's flags rather than the SUB's: suppress.
    static const uint8_t between_flags[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x0B,                          // 4: je 17
        0x01, 0xD2,                          // 6: add edx, edx
        0x48, 0x83, 0xE9, 0x08,              // 8: sub rcx, 8
        0x0F, 0x92, 0xC0,                    // 12: setb al
        0xC3,                                // 15: ret
        0xC3,                                // 16: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 17: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(between_flags, "CMP foldable into SUB", 0);
    // The same with nothing reading them: fires.
    static const uint8_t between_flags_dead[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x07,                          // 4: je 13
        0x01, 0xD2,                          // 6: add edx, edx
        0x48, 0x83, 0xE9, 0x08,              // 8: sub rcx, 8
        0xC3,                                // 12: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 13: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(between_flags_dead, "CMP foldable into SUB", 1);

    // The register reaches a RET on the taken side: suppress.
    static const uint8_t taken_live[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x05,                          // 4: je 11
        0x48, 0x83, 0xE9, 0x08,              // 6: sub rcx, 8
        0xC3,                                // 10: ret
        0xC3,                                // 11: ret
    };
    ASSERT_FINDINGS(taken_live, "CMP foldable into SUB", 0);

    // A read of the register between: suppress.
    static const uint8_t between_read[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x07,                          // 4: je 13
        0x89, 0xCA,                          // 6: mov edx, ecx
        0x48, 0x83, 0xE9, 0x08,              // 8: sub rcx, 8
        0xC3,                                // 12: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 13: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(between_read, "CMP foldable into SUB", 0);
    // A write of the source register between: suppress.
    static const uint8_t source_written[] = {
        0x39, 0xC8,                          // 0: cmp eax, ecx
        0x72, 0x08,                          // 2: jb 12
        0xB9, 0x01, 0x00, 0x00, 0x00,        // 4: mov ecx, 1
        0x29, 0xC8,                          // 9: sub eax, ecx
        0xC3,                                // 11: ret
        0xB8, 0x05, 0x00, 0x00, 0x00,        // 12: mov eax, 5
        0xC3,
    };
    ASSERT_FINDINGS(source_written, "CMP foldable into SUB", 0);

    // Another constant, and another width of the register: suppress.
    static const uint8_t other_imm[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x05,                          // 4: je 11
        0x48, 0x83, 0xE9, 0x02,              // 6: sub rcx, 2
        0xC3,                                // 10: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 11: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(other_imm, "CMP foldable into SUB", 0);
    static const uint8_t other_width[] = {
        0x83, 0xF9, 0x08,                    // 0: cmp ecx, 8
        0x74, 0x05,                          // 3: je 10
        0x48, 0x83, 0xE9, 0x08,              // 5: sub rcx, 8
        0xC3,                                // 9: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 10: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(other_width, "CMP foldable into SUB", 0);

    // An edge onto the SUB arrives with the register unsubtracted: suppress.
    static const uint8_t edge_on_sub[] = {
        0x48, 0x83, 0xF9, 0x08,              // 0: cmp rcx, 8
        0x74, 0x05,                          // 4: je 11
        0x48, 0x83, 0xE9, 0x08,              // 6: sub rcx, 8  <- edge
        0xC3,                                // 10: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 11: mov ecx, 5
        0xEB, 0xF4,                          // 16: jmp 6
    };
    ASSERT_FINDINGS(edge_on_sub, "CMP foldable into SUB", 0);

    // A compare with memory is not matched.
    static const uint8_t mem[] = {
        0x48, 0x83, 0x39, 0x08,              // 0: cmp qword [rcx], 8
        0x74, 0x05,                          // 4: je 11
        0x48, 0x83, 0x29, 0x08,              // 6: sub qword [rcx], 8
        0xC3,                                // 10: ret
        0xB9, 0x05, 0x00, 0x00, 0x00,        // 11: mov ecx, 5
        0xC3,
    };
    ASSERT_FINDINGS(mem, "CMP foldable into SUB", 0);
}

// Multi-instruction peephole: setcc X ; test X, X ; je/jne branches on a
// condition the preceding compare's flags already hold (setcc preserves them),
// so the test is redundant. check_instructions reports it against the setcc. The
// gate is flags, not registers: dropping the test swaps its residual flags for
// the compare's, so every arithmetic flag must be dead on BOTH the fall-through
// and the taken target. X's own liveness is irrelevant -- the rewrite keeps
// setcc when X is live -- so the check fires even when X is stored. Fixtures end
// paths in ret (flags dead) or adc al, 0 (reads CF, flags live) to steer the
// flag-liveness walk.
static void check_setcc_branch_test(void)
{
    // sete al ; test al, al ; je +1 -- both successors are ret, so the flags are
    // dead on each: the test is redundant.
    static const uint8_t fold_je[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC0,                    // test al, al
        0x74, 0x01,                    // je +1 (to the second ret)
        0xC3,                          // ret   (fall-through)
        0xC3,                          // ret   (target)
    };
    ASSERT_FINDINGS(fold_je, "redundant TEST after SETcc", 1);

    // setne al ; test al, al ; jne +1 -- the jne form is redundant identically.
    static const uint8_t fold_jne[] = {
        0x0F, 0x95, 0xC0,              // setne al
        0x84, 0xC0,                    // test al, al
        0x75, 0x01,                    // jne +1
        0xC3,                          // ret
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(fold_jne, "redundant TEST after SETcc", 1);

    // sete al ; test al, al ; je +2 ; mov [rbx], al ; ret -- the fall-through
    // stores al, so the boolean is LIVE, yet the flags are dead on both paths.
    // The test is still redundant (keep the setcc, drop the test): fire. This is
    // the case the old register-liveness gate wrongly suppressed.
    static const uint8_t live_x_flags_dead[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC0,                    // test al, al
        0x74, 0x02,                    // je +2 (to ret)
        0x88, 0x03,                    // mov [rbx], al   (fall-through: al live)
        0xC3,                          // ret             (target)
    };
    ASSERT_FINDINGS(live_x_flags_dead, "redundant TEST after SETcc", 1);

    // sete al ; test al, al ; je +2 ; adc al, 0 ; ret -- the fall-through's adc
    // reads CF, so the compare's flags would be observable there: suppress.
    static const uint8_t flags_live_fallthrough[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC0,                    // test al, al
        0x74, 0x02,                    // je +2 (to ret)
        0x14, 0x00,                    // adc al, 0    (fall-through reads CF)
        0xC3,                          // ret          (target)
    };
    ASSERT_FINDINGS(flags_live_fallthrough, "redundant TEST after SETcc", 0);

    // sete al ; test al, al ; je +1 ; ret ; adc al, 0 -- the fall-through is dead
    // (ret) but the taken target's adc reads CF. The two-successor flags check
    // catches the target: suppress.
    static const uint8_t flags_live_target[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC0,                    // test al, al
        0x74, 0x01,                    // je +1 (to adc)
        0xC3,                          // ret          (fall-through dead)
        0x14, 0x00,                    // adc al, 0    (target reads CF)
    };
    ASSERT_FINDINGS(flags_live_target, "redundant TEST after SETcc", 0);

    // sete al ; test al, al ; jg +1 -- jg reads more than ZF after test al, al;
    // only je/jne are exact: suppress.
    static const uint8_t wrong_cc[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC0,                    // test al, al
        0x7F, 0x01,                    // jg +1
        0xC3,                          // ret
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(wrong_cc, "redundant TEST after SETcc", 0);

    // sete al ; test cl, cl ; je +1 -- the test is on a different register than
    // the setcc wrote: suppress.
    static const uint8_t wrong_reg[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x84, 0xC9,                    // test cl, cl
        0x74, 0x01,                    // je +1
        0xC3,                          // ret
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(wrong_reg, "redundant TEST after SETcc", 0);

    // sete al ; test eax, eax ; je +1 -- the test is a wider alias of the setcc
    // register; its ZF folds in the upper 24 bits of eax, which this window
    // cannot show are zero, so only exact-width test al, al matches: suppress.
    static const uint8_t widened_test[] = {
        0x0F, 0x94, 0xC0,              // sete al
        0x85, 0xC0,                    // test eax, eax
        0x74, 0x01,                    // je +1
        0xC3,                          // ret
        0xC3,                          // ret
    };
    ASSERT_FINDINGS(widened_test, "redundant TEST after SETcc", 0);
}

// Advisory window: setcc r8 followed by a movzx of that byte into its own
// 32/64-bit parent -- Intel's preferred form zeroes the register upstream of
// the compare instead, dropping the movzx. Matched only in the tight
// same-register, low-byte, 32/64-bit shape.
static void check_setcc_movzx_test(void)
{
    // setz al ; movzx eax, al -- the canonical widening idiom.
    static const uint8_t widen[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    ASSERT_FINDINGS_CLASSES(widen, "suboptimal SETcc zero-extension", 1);

    // setz cl ; movzx rcx, cl -- the 64-bit destination is the same idiom,
    // but its REX.W is itself droppable (movzx r32 zero-extends), so the
    // unneeded-REX check co-fires: assert both categories directly.
    static const uint8_t widen64[] = {
        0x0F, 0x94, 0xC1,        // setz cl
        0x48, 0x0F, 0xB6, 0xC9,  // movzx rcx, cl
    };
    int total;
    assert(count_findings_all_classes(widen64, sizeof(widen64),
                          "suboptimal SETcc zero-extension", &total, 0) == 1);
    assert(total == 2);
    assert(count_findings(widen64, sizeof(widen64),
                          "unneeded REX prefix", &total, 0) == 1);

    // movzx into a DIFFERENT register is a real move, not the widening
    // idiom: the xor form could not replace it.
    static const uint8_t cross_reg[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x0F, 0xB6, 0xC8,  // movzx ecx, al
    };
    ASSERT_FINDINGS_CLASSES(cross_reg, "suboptimal SETcc zero-extension", 0);

    // A high-byte setcc destination puts the value at bits 8-15; the xor
    // form's setcc writes the low byte: suppress.
    static const uint8_t high_byte[] = {
        0x0F, 0x94, 0xC4,  // setz ah
        0x0F, 0xB6, 0xC4,  // movzx eax, ah
    };
    ASSERT_FINDINGS_CLASSES(high_byte, "suboptimal SETcc zero-extension", 0);

    // A 16-bit movzx leaves bits 16-63 the xor form would zero: suppress.
    static const uint8_t narrow[] = {
        0x0F, 0x94, 0xC0,        // setz al
        0x66, 0x0F, 0xB6, 0xC0,  // movzx ax, al
    };
    ASSERT_FINDINGS_CLASSES(narrow, "suboptimal SETcc zero-extension", 0);

    // setcc to memory has no register to widen.
    static const uint8_t mem_dest[] = {
        0x0F, 0x94, 0x06,  // setz byte [rsi]
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    ASSERT_FINDINGS_CLASSES(mem_dest, "suboptimal SETcc zero-extension", 0);

    // An incoming direct edge onto the movzx reaches it without the setcc:
    // that path's byte was set elsewhere, so zeroing upstream of this setcc
    // proves nothing for it. Suppress.
    static const uint8_t edge_on_movzx[] = {
        0xEB, 0x03,        // 0: jmp 5
        0x0F, 0x94, 0xC0,  // 2: setz al
        0x0F, 0xB6, 0xC0,  // 5: movzx eax, al  <- branch target
    };
    ASSERT_FINDINGS_CLASSES(edge_on_movzx, "suboptimal SETcc zero-extension", 0);

    // An edge onto the setcc (the window head) executes the whole pattern:
    // fires.
    static const uint8_t edge_on_head[] = {
        0xEB, 0x00,        // 0: jmp 2
        0x0F, 0x94, 0xC0,  // 2: setz al  <- branch target
        0x0F, 0xB6, 0xC0,  // 5: movzx eax, al
    };
    ASSERT_FINDINGS_AMONG_CLASSES(edge_on_head,
        "suboptimal SETcc zero-extension", 1, 2);
}

// Multi-instruction peephole: setcc X ; xor X, 1 inverts the boolean the
// complementary condition code produces outright, so the XOR disappears.
// check_instructions reports it against the setcc, gated on the arithmetic
// flags the XOR writes being dead afterward.
static void check_setcc_invert_test(void)
{
    // setz al ; xor al, 1 -- the accumulator short form of the XOR. RET makes
    // the flags dead, so it fires.
    static const uint8_t acc_form[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x34, 0x01,        // xor al, 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(acc_form, "suboptimal SETcc inversion", 1);

    // The same through the modrm encoding, on a register with no short form.
    static const uint8_t modrm_form[] = {
        0x0F, 0x95, 0xC1,  // setnz cl
        0x80, 0xF1, 0x01,  // xor cl, 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(modrm_form, "suboptimal SETcc inversion", 1);

    // A different register is not the same boolean.
    static const uint8_t other_reg[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x80, 0xF1, 0x01,  // xor cl, 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(other_reg, "suboptimal SETcc inversion", 0);

    // Only 1 inverts a 0/1 boolean.
    static const uint8_t other_imm[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x34, 0x02,        // xor al, 2
        0xC3,              // ret
    };
    ASSERT_FINDINGS(other_imm, "suboptimal SETcc inversion", 0);

    // A wider XOR flips the same bit but writes the whole register,
    // zero-extending where setnz al leaves bits 63:8 alone.
    static const uint8_t wide_xor[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x83, 0xF0, 0x01,  // xor eax, 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(wide_xor, "suboptimal SETcc inversion", 0);

    // The XOR writes the arithmetic flags and setcc writes none, so a reader
    // downstream keeps the pair.
    static const uint8_t flags_live[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x34, 0x01,        // xor al, 1
        0x74, 0x01,        // jz +1
        0x90,        // skipped: a zero displacement is its own finding
    };
    ASSERT_FINDINGS(flags_live, "suboptimal SETcc inversion", 0);

    // Memory destinations are out.
    static const uint8_t mem_dest[] = {
        0x0F, 0x94, 0x00,  // setz byte [rax]
        0x80, 0x30, 0x01,  // xor byte [rax], 1
        0xC3,              // ret
    };
    ASSERT_FINDINGS(mem_dest, "suboptimal SETcc inversion", 0);

    // An incoming edge onto the XOR inverts whatever else arrived in the
    // register; one onto the setcc executes the whole pattern.
    static const uint8_t edge_on_xor[] = {
        0x0F, 0x94, 0xC0,  // 0: setz al
        0x34, 0x01,        // 3: xor al, 1   <- branch target
        0xC3,              // 5: ret
        0xEB, 0xFB,        // 6: jmp 3
    };
    ASSERT_FINDINGS(edge_on_xor, "suboptimal SETcc inversion", 0);
    static const uint8_t edge_on_head[] = {
        0x0F, 0x94, 0xC0,  // 0: setz al     <- branch target
        0x34, 0x01,        // 3: xor al, 1
        0xC3,              // 5: ret
        0xEB, 0xF8,        // 6: jmp 0
    };
    ASSERT_FINDINGS(edge_on_head, "suboptimal SETcc inversion", 1);
}


// Advisory: POPCNT/LZCNT/TZCNT's destination is a phantom input on affected
// Intel cores (POPCNT through Cascade Lake, LZCNT/TZCNT through Broadwell),
// so a count into a register the adjacent predecessor did not redefine is
// flagged -- break the dependency with a zero idiom before the count.
static void check_popcnt_false_dep_test(void)
{
    // Stale destination, register and 64-bit forms: flagged.
    static const uint8_t pop32[] = {
        0xF3, 0x0F, 0xB8, 0xC1,  // popcnt eax, ecx
    };
    ASSERT_FINDINGS(pop32, "missing POPCNT dependency break", 1);

    static const uint8_t pop64[] = {
        0xF3, 0x48, 0x0F, 0xB8, 0xC7,  // popcnt rax, rdi
    };
    ASSERT_FINDINGS(pop64, "missing POPCNT dependency break", 1);

    // Same register: the dependency is real, and the xor would destroy the
    // input.
    static const uint8_t same_reg[] = {
        0xF3, 0x0F, 0xB8, 0xC0,  // popcnt eax, eax
    };
    ASSERT_FINDINGS(same_reg, "missing POPCNT dependency break", 0);

    // 16-bit form: no zero idiom writes only the low word.
    static const uint8_t narrow[] = {
        0x66, 0xF3, 0x0F, 0xB8, 0xCA,  // popcnt cx, dx
    };
    ASSERT_FINDINGS(narrow, "missing POPCNT dependency break", 0);

    // A memory source addressed through the destination -- as base or index
    // -- would have its address corrupted by the xor: suppress. Any other
    // address is fair game.
    static const uint8_t mem_base[] = {
        0xF3, 0x0F, 0xB8, 0x00,  // popcnt eax, [rax]
    };
    ASSERT_FINDINGS(mem_base, "missing POPCNT dependency break", 0);

    static const uint8_t mem_index[] = {
        0xF3, 0x0F, 0xB8, 0x0C, 0x48,  // popcnt ecx, [rax+rcx*2]
    };
    ASSERT_FINDINGS(mem_index, "missing POPCNT dependency break", 0);

    static const uint8_t mem_ok[] = {
        0xF3, 0x0F, 0xB8, 0x01,  // popcnt eax, [rcx]
    };
    ASSERT_FINDINGS(mem_ok, "missing POPCNT dependency break", 1);

    // xor eax, eax ; popcnt rax, rdi -- gcc's mitigation: the 32-bit zero
    // idiom redefines the whole register, so the count no longer waits on a
    // stale value. Suppress.
    static const uint8_t mitigated[] = {
        0x31, 0xC0,                    // xor eax, eax
        0xF3, 0x48, 0x0F, 0xB8, 0xC7,  // popcnt rax, rdi
    };
    ASSERT_FINDINGS(mitigated, "missing POPCNT dependency break", 0);

    // The mitigation need not be adjacent: gcc emits the zero idiom and then
    // an unrelated instruction before the count. Suppress at a distance too.
    static const uint8_t mitigated_gap[] = {
        0x31, 0xC0,                    // xor eax, eax
        0x89, 0xD1,                    // mov ecx, edx      (independent)
        0xF3, 0x48, 0x0F, 0xB8, 0xC7,  // popcnt rax, rdi
    };
    ASSERT_FINDINGS(mitigated_gap, "missing POPCNT dependency break",
                    APX_NDD_WINDOW >= 3 ? 0 : 1);

    // Only a deliberate mitigation reaches back. An ordinary producer
    // suppresses when adjacent -- the dependency is then one instruction
    // stale -- but not from further away, where it may still be in flight.
    static const uint8_t producer_adjacent[] = {
        0x89, 0xC8,              // mov eax, ecx
        0xF3, 0x0F, 0xB8, 0xC3,  // popcnt eax, ebx
    };
    ASSERT_FINDINGS(producer_adjacent, "missing POPCNT dependency break", 0);
    static const uint8_t producer_gap[] = {
        0x89, 0xC8,              // mov eax, ecx
        0x89, 0xD1,              // mov ecx, edx
        0xF3, 0x0F, 0xB8, 0xC3,  // popcnt eax, ebx
    };
    ASSERT_FINDINGS(producer_gap, "missing POPCNT dependency break", 1);

    // Zeroing a DIFFERENT register mitigates nothing.
    static const uint8_t wrong_reg[] = {
        0x31, 0xDB,              // xor ebx, ebx
        0xF3, 0x0F, 0xB8, 0xC1,  // popcnt eax, ecx
    };
    ASSERT_FINDINGS(wrong_reg, "missing POPCNT dependency break", 1);

    // A partial (8-bit) write leaves the rest of the register -- and the
    // dependency -- in place. (Not a MOV: popcnt overwrites all of eax without
    // reading it, so mov al, bl would also be a merging narrow move.)
    static const uint8_t partial_write[] = {
        0x00, 0xD8,              // add al, bl
        0xF3, 0x0F, 0xB8, 0xC1,  // popcnt eax, ecx
    };
    ASSERT_FINDINGS(partial_write, "missing POPCNT dependency break", 1);

    // lzcnt/tzcnt share the erratum (through Broadwell) and are flagged the
    // same way -- their encodings decode as themselves now that every
    // decode sets XED_CHIP_ALL.
    static const uint8_t lz[] = {
        0xF3, 0x0F, 0xBD, 0xCA,  // lzcnt ecx, edx
    };
    ASSERT_FINDINGS(lz, "missing POPCNT dependency break", 1);

    static const uint8_t tz[] = {
        0xF3, 0x0F, 0xBC, 0xCA,  // tzcnt ecx, edx
    };
    ASSERT_FINDINGS(tz, "missing POPCNT dependency break", 1);

    // Their legacy aliases BSR/BSF are never flagged: the destination
    // dependency is load-bearing (with a zero source real silicon preserves
    // the destination, which the advised xor would change).
    static const uint8_t bsr[] = {
        0x0F, 0xBD, 0xCA,  // bsr ecx, edx
    };
    ASSERT_FINDINGS(bsr, "missing POPCNT dependency break", 0);

    static const uint8_t bsf[] = {
        0x0F, 0xBC, 0xCA,  // bsf ecx, edx
    };
    ASSERT_FINDINGS(bsf, "missing POPCNT dependency break", 0);
}

// Advisory: the legacy scalar SSE instructions write only their
// destination's low element and leave the upper lanes standing, so a
// destination the adjacent predecessor did not rewrite is a phantom input --
// break it with a vector zero idiom before the instruction.
static void check_sse_merge_false_dep_test(void)
{
    // Stale destination: flagged across the whole family.
    static const uint8_t cvtss2sd[] = {
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(cvtss2sd, "missing SSE dependency break", 1);
    // Advisory class: the default scan does not report it.
    ASSERT_FINDINGS(cvtss2sd, "missing SSE dependency break", 0);

    static const uint8_t cvtsd2ss[] = {
        0xF2, 0x0F, 0x5A, 0xC1,  // cvtsd2ss xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(cvtsd2ss, "missing SSE dependency break", 1);

    // The zero idiom that breaks the merge dependency need not be adjacent:
    // libcrypto emits it and then an unrelated instruction before the
    // conversion, and the check used to re-flag its own mitigation.
    static const uint8_t mitigated_gap[] = {
        0x0F, 0x57, 0xC0,              // xorps xmm0, xmm0
        0xF2, 0x48, 0x0F, 0x2C, 0xC1,  // cvttsd2si rax, xmm1  (independent)
        0xF2, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, rax
    };
    ASSERT_FINDINGS_CLASSES(mitigated_gap, "missing SSE dependency break",
                            APX_NDD_WINDOW >= 3 ? 0 : 1);

    // An ordinary full producer suppresses only from the adjacent slot, where
    // the dependency is one instruction stale; from further back it may still
    // be in flight and the finding stands.
    static const uint8_t producer_adjacent[] = {
        0x0F, 0x28, 0xC1,              // movaps xmm0, xmm1
        0xF2, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, rax
    };
    ASSERT_FINDINGS_CLASSES(producer_adjacent, "missing SSE dependency break", 0);
    static const uint8_t producer_gap[] = {
        0x0F, 0x28, 0xC1,              // movaps xmm0, xmm1
        0x89, 0xD1,                    // mov ecx, edx
        0xF2, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, rax
    };
    ASSERT_FINDINGS_CLASSES(producer_gap, "missing SSE dependency break", 1);

    static const uint8_t sqrtsd[] = {
        0xF2, 0x0F, 0x51, 0xC1,  // sqrtsd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(sqrtsd, "missing SSE dependency break", 1);

    static const uint8_t roundsd[] = {
        0x66, 0x0F, 0x3A, 0x0B, 0xC1, 0x03,  // roundsd xmm0, xmm1, 0x3
    };
    ASSERT_FINDINGS_CLASSES(roundsd, "missing SSE dependency break", 1);

    static const uint8_t rsqrtss[] = {
        0xF3, 0x0F, 0x52, 0xC1,  // rsqrtss xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(rsqrtss, "missing SSE dependency break", 1);

    // An integer source lives in a GPR, so the destination can never be the
    // source: the form is always flagged, memory operand or not. The address
    // is built from general-purpose registers a vector zero idiom cannot
    // disturb, unlike POPCNT's.
    static const uint8_t cvtsi2sd[] = {
        0xF2, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, eax
    };
    ASSERT_FINDINGS_CLASSES(cvtsi2sd, "missing SSE dependency break", 1);

    static const uint8_t mem_src[] = {
        0xF3, 0x0F, 0x5A, 0x00,  // cvtss2sd xmm0, dword ptr [rax]
    };
    ASSERT_FINDINGS_CLASSES(mem_src, "missing SSE dependency break", 1);

    // A zero idiom hoisted above a branch covers both arms, though the odd
    // arm sits after a jmp, beyond the window, and past the other arm's
    // conversion in the linear order. SpiderMonkey's unsigned 64-bit
    // conversion.
    static const uint8_t hoisted[] = {
        0x0F, 0x57, 0xC0,              // xorps xmm0, xmm0
        0x48, 0x85, 0xC0,              // test rax, rax
        0x78, 0x07,                    // js odd
        0xF3, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2ss xmm0, rax
        0xEB, 0x18,                    // jmp done
        0x49, 0x89, 0xC3,              // odd: mov r11, rax
        0x48, 0x89, 0xC1,              // mov rcx, rax
        0x49, 0xD1, 0xEB,              // shr r11, 1
        0x83, 0xE1, 0x01,              // and ecx, 1
        0x49, 0x09, 0xCB,              // or r11, rcx
        0xF3, 0x49, 0x0F, 0x2A, 0xC3,  // cvtsi2ss xmm0, r11
        0xF3, 0x0F, 0x58, 0xC0,        // addss xmm0, xmm0
        0xC3,                          // done: ret
    };
    ASSERT_FINDINGS_CLASSES(hoisted, "missing SSE dependency break", 0);

    // The same split with the idiom on one arm only: the other is flagged.
    static const uint8_t one_arm[] = {
        0x48, 0x85, 0xC0,              // test rax, rax
        0x78, 0x0A,                    // js odd
        0x0F, 0x57, 0xC0,              // xorps xmm0, xmm0
        0xF3, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2ss xmm0, rax
        0xEB, 0x18,                    // jmp done
        0x49, 0x89, 0xC3,              // odd: mov r11, rax
        0x48, 0x89, 0xC1,              // mov rcx, rax
        0x49, 0xD1, 0xEB,              // shr r11, 1
        0x83, 0xE1, 0x01,              // and ecx, 1
        0x49, 0x09, 0xCB,              // or r11, rcx
        0xF3, 0x49, 0x0F, 0x2A, 0xC3,  // cvtsi2ss xmm0, r11
        0xF3, 0x0F, 0x58, 0xC0,        // addss xmm0, xmm0
        0xC3,                          // done: ret
    };
    ASSERT_FINDINGS_CLASSES(one_arm, "missing SSE dependency break", 1);

    // An idiom with no write to the register since holds at any distance.
    static const uint8_t far[] = {
        0x0F, 0x57, 0xC0,              // xorps xmm0, xmm0
        0x89, 0xD1,                    // mov ecx, edx
        0x89, 0xFE,                    // mov esi, edi
        0x44, 0x89, 0xC0,              // mov eax, r8d
        0x44, 0x89, 0xCA,              // mov edx, r9d
        0x89, 0xCF,                    // mov edi, ecx
        0x41, 0x89, 0xF0,              // mov r8d, esi
        0x41, 0x89, 0xC1,              // mov r9d, eax
        0x41, 0x89, 0xD2,              // mov r10d, edx
        0xF2, 0x48, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, rax
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_CLASSES(far, "missing SSE dependency break", 0);

    // But not around a loop: the back edge brings the conversion's own
    // previous result, a real merge dependency.
    static const uint8_t loop[] = {
        0x0F, 0x57, 0xC0,              // xorps xmm0, xmm0
        0x89, 0xD1,                    // mov ecx, edx
        0x89, 0xFE,                    // mov esi, edi
        0x44, 0x89, 0xC0,              // mov eax, r8d
        0x44, 0x89, 0xCA,              // mov edx, r9d
        0x89, 0xCF,                    // mov edi, ecx
        0x41, 0x89, 0xF0,              // mov r8d, esi
        0x41, 0x89, 0xC1,              // mov r9d, eax
        0x41, 0x89, 0xD2,              // mov r10d, edx
        0xF2, 0x48, 0x0F, 0x2A, 0xC0,  // L: cvtsi2sd xmm0, rax
        0xFF, 0xCA,                    // dec edx
        0x75, 0xF7,                    // jnz L
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_CLASSES(loop, "missing SSE dependency break", 1);

    // Same register: the destination is the source, so the dependency is
    // real and the xor would destroy the input.
    static const uint8_t same_reg[] = {
        0xF3, 0x0F, 0x5A, 0xC0,  // cvtss2sd xmm0, xmm0
    };
    ASSERT_FINDINGS_CLASSES(same_reg, "missing SSE dependency break", 0);

    // The scalar arithmetic that merges the same way is never flagged: its
    // destination is a genuine source operand.
    static const uint8_t addsd[] = {
        0xF2, 0x0F, 0x58, 0xC1,  // addsd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(addsd, "missing SSE dependency break", 0);

    // VEX names the merge source outright, so the fix is to choose that
    // operand, not to insert a zero idiom: a different rewrite, left to
    // vex_merge_false_dep (the clean form here fires neither check).
    static const uint8_t vex[] = {
        0xC5, 0xEA, 0x5A, 0xC2,  // vcvtss2sd xmm0, xmm2, xmm2
    };
    ASSERT_FINDINGS_CLASSES(vex, "missing SSE dependency break", 0);

    // xorps xmm0, xmm0 ; cvtss2sd xmm0, xmm1 -- the mitigation gcc, clang
    // and Go all emit. XED models the xor's destination as read-and-written,
    // so recognizing it takes the explicit zero-idiom match. Suppress.
    static const uint8_t mitigated[] = {
        0x0F, 0x57, 0xC0,        // xorps xmm0, xmm0
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(mitigated, "missing SSE dependency break", 0);

    // The integer-domain zero idiom breaks the dependency just as well. Its
    // legacy form is spelled vpxor here only so the fixture stands alone:
    // pxor xmm0, xmm0 is suppressed identically, but carries a suboptimal
    // SSE zero idiom finding of its own that this assertion would count.
    static const uint8_t mitigated_vpxor[] = {
        0xC5, 0xF9, 0xEF, 0xC0,  // vpxor xmm0, xmm0, xmm0
        0xF2, 0x0F, 0x2A, 0xC0,  // cvtsi2sd xmm0, eax
    };
    ASSERT_FINDINGS_CLASSES(mitigated_vpxor, "missing SSE dependency break", 0);

    static const uint8_t mitigated_vex_xor[] = {
        0xC5, 0xF8, 0x57, 0xC0,  // vxorps xmm0, xmm0, xmm0
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(mitigated_vex_xor, "missing SSE dependency break", 0);

    // Zeroing a DIFFERENT register mitigates nothing.
    static const uint8_t wrong_reg[] = {
        0x0F, 0x57, 0xDB,        // xorps xmm3, xmm3
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(wrong_reg, "missing SSE dependency break", 1);

    // Nor does a vector XOR against another register: xorps xmm0, xmm1
    // zeroes nothing and leaves the dependency in place.
    static const uint8_t xor_other[] = {
        0x0F, 0x57, 0xC1,        // xorps xmm0, xmm1
        0xF3, 0x0F, 0x5A, 0xC2,  // cvtss2sd xmm0, xmm2
    };
    ASSERT_FINDINGS_CLASSES(xor_other, "missing SSE dependency break", 1);

    // Any adjacent producer that rewrites the whole register leaves the
    // dependency one instruction stale, which is what the advice would buy.
    static const uint8_t full_write[] = {
        0x0F, 0x28, 0xC3,        // movaps xmm0, xmm3
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(full_write, "missing SSE dependency break", 0);

    static const uint8_t movd[] = {
        0x66, 0x0F, 0x6E, 0xC0,  // movd xmm0, eax
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(movd, "missing SSE dependency break", 0);

    // A partial write leaves the upper lanes -- and the dependency -- in
    // place. XED reports MOVSS's destination written-only in both forms, so
    // telling the merging register form from the zeroing memory form is the
    // suppression's other correction. The register movss escapes the
    // merging-scalar-move finding here only because the cvt behind it reads
    // its destination at 64 bits -- wider than the 32 the movss wrote --
    // which that check's forward gate takes as blend evidence.
    static const uint8_t movss_reg[] = {
        0xF3, 0x0F, 0x10, 0xC3,  // movss xmm0, xmm3
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(movss_reg, "missing SSE dependency break", 1);

    static const uint8_t movss_mem[] = {
        0xF3, 0x0F, 0x10, 0x00,  // movss xmm0, dword ptr [rax]
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(movss_mem, "missing SSE dependency break", 0);

    // A lane insert writes half the register and merges the other half.
    static const uint8_t movhps[] = {
        0x0F, 0x16, 0x00,        // movhps xmm0, qword ptr [rax]
        0xF3, 0x0F, 0x5A, 0xC1,  // cvtss2sd xmm0, xmm1
    };
    ASSERT_FINDINGS_CLASSES(movhps, "missing SSE dependency break", 1);
}

// Advisory: the VEX three-operand scalar forms name their merge source, so
// a merge operand that is neither the data source nor freshly rewritten is
// a false dependency the encoding could avoid for free -- pass the data
// source (or a register known dead) as the merge operand instead.
static void check_vex_merge_false_dep_test(void)
{
    // Destination as merge operand: the legacy false dependency reproduced
    // in an encoding that names the merge outright.
    static const uint8_t stale_dest[] = {
        0xC5, 0xEA, 0x5A, 0xD1,  // vcvtss2sd xmm2, xmm2, xmm1
    };
    ASSERT_FINDINGS(stale_dest, "stale VEX merge operand", 1);

    // Source as merge operand: the canonical dependency-free form.
    static const uint8_t merge_source[] = {
        0xC5, 0xF2, 0x5A, 0xD1,  // vcvtss2sd xmm2, xmm1, xmm1
    };
    ASSERT_FINDINGS(merge_source, "stale VEX merge operand", 0);

    // An "unused" 1111b vvvv on an instruction that reads vvvv names xmm0,
    // serializing every round behind xmm0's last producer -- the encoding
    // SpiderMonkey's JIT emitted for Math.floor.
    static const uint8_t round_xmm0[] = {
        0xC4, 0x63, 0x79, 0x0B, 0xF9, 0x01,  // vroundsd xmm15, xmm0, xmm1, 1
    };
    ASSERT_FINDINGS(round_xmm0, "stale VEX merge operand", 1);

    static const uint8_t round_source[] = {
        0xC4, 0x63, 0x71, 0x0B, 0xF9, 0x01,  // vroundsd xmm15, xmm1, xmm1, 1
    };
    ASSERT_FINDINGS(round_source, "stale VEX merge operand", 0);

    static const uint8_t sqrt_stale[] = {
        0xC5, 0xEB, 0x51, 0xD1,  // vsqrtsd xmm2, xmm2, xmm1
    };
    ASSERT_FINDINGS(sqrt_stale, "stale VEX merge operand", 1);

    // An integer source lives in a GPR, so there is no XMM source to reuse:
    // only a freshly rewritten merge register is clean, exactly as for the
    // legacy forms.
    static const uint8_t int_bare[] = {
        0xC5, 0xEB, 0x2A, 0xD0,  // vcvtsi2sd xmm2, xmm2, eax
    };
    ASSERT_FINDINGS(int_bare, "stale VEX merge operand", 1);

    static const uint8_t int_mitigated[] = {
        0xC5, 0xE8, 0x57, 0xD2,  // vxorps xmm2, xmm2, xmm2
        0xC5, 0xEB, 0x2A, 0xD0,  // vcvtsi2sd xmm2, xmm2, eax
    };
    ASSERT_FINDINGS(int_mitigated, "stale VEX merge operand", 0);

    // A memory source likewise has nothing to reuse, and the stale merge
    // register still costs the dependency.
    static const uint8_t mem_src[] = {
        0xC5, 0xFA, 0x5A, 0x00,  // vcvtss2sd xmm0, xmm0, dword ptr [rax]
    };
    ASSERT_FINDINGS(mem_src, "stale VEX merge operand", 1);
}

// Advisory: a register-to-register MOVSS/MOVSD merges where MOVAPS would
// copy the whole register a byte shorter, dependency-free and eliminable at
// rename; the VEX forms merge from their explicit vvvv operand the same way.
// A downstream read of the destination wider than the moved element proves
// the merge a deliberate blend and suppresses. See scalar_move_false_dep.
static void check_scalar_move_false_dep_test(void)
{
    static const uint8_t movsd_stale[] = {
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
    };
    ASSERT_FINDINGS_CLASSES(movsd_stale, "merging scalar move", 1);
    // Advisory class: the default scan does not report it.
    ASSERT_FINDINGS(movsd_stale, "merging scalar move", 0);

    static const uint8_t movss_stale[] = {
        0xF3, 0x0F, 0x10, 0xCA,  // movss xmm1, xmm2
    };
    ASSERT_FINDINGS_CLASSES(movss_stale, "merging scalar move", 1);

    // The load form zeroes the upper lanes and the store form writes no
    // register: neither merges.
    static const uint8_t movsd_load[] = {
        0xF2, 0x0F, 0x10, 0x08,  // movsd xmm1, qword ptr [rax]
    };
    ASSERT_FINDINGS_CLASSES(movsd_load, "merging scalar move", 0);

    static const uint8_t movsd_store[] = {
        0xF2, 0x0F, 0x11, 0x08,  // movsd qword ptr [rax], xmm1
    };
    ASSERT_FINDINGS_CLASSES(movsd_store, "merging scalar move", 0);

    // Same register: a pure no-op, not a merge hazard.
    static const uint8_t movsd_self[] = {
        0xF2, 0x0F, 0x10, 0xC0,  // movsd xmm0, xmm0
    };
    ASSERT_FINDINGS_CLASSES(movsd_self, "merging scalar move", 0);

    // An adjacent full producer leaves the merge one instruction stale;
    // suppressed as everywhere in the family.
    static const uint8_t fresh_dest[] = {
        0x0F, 0x28, 0xCB,        // movaps xmm1, xmm3
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
    };
    ASSERT_FINDINGS_CLASSES(fresh_dest, "merging scalar move", 0);

    // The zero-idiom mitigation suppresses through the window, not just
    // adjacency.
    static const uint8_t mitigated_window[] = {
        0x0F, 0x57, 0xC9,        // xorps xmm1, xmm1
        0x0F, 0x28, 0xE5,        // movaps xmm4, xmm5
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
    };
    ASSERT_FINDINGS_CLASSES(mitigated_window, "merging scalar move", 0);

    // VEX with a merge operand that is neither the source nor fresh.
    static const uint8_t vmovsd_stale[] = {
        0xC5, 0xEB, 0x10, 0xCB,  // vmovsd xmm1, xmm2, xmm3
    };
    ASSERT_FINDINGS_CLASSES(vmovsd_stale, "merging scalar move", 1);

    static const uint8_t vmovss_stale[] = {
        0xC5, 0xEA, 0x10, 0xCB,  // vmovss xmm1, xmm2, xmm3
    };
    ASSERT_FINDINGS_CLASSES(vmovss_stale, "merging scalar move", 1);

    // Destination as merge operand: the legacy hazard reproduced in an
    // encoding that names the merge outright.
    static const uint8_t vmovsd_dest_merge[] = {
        0xC5, 0xF3, 0x10, 0xCB,  // vmovsd xmm1, xmm1, xmm3
    };
    ASSERT_FINDINGS_CLASSES(vmovsd_dest_merge, "merging scalar move", 1);

    // Merge equal to the source: a full copy of xmm3, however spelled.
    static const uint8_t vmovsd_full_copy[] = {
        0xC5, 0xE3, 0x10, 0xCB,  // vmovsd xmm1, xmm3, xmm3
    };
    ASSERT_FINDINGS_CLASSES(vmovsd_full_copy, "merging scalar move", 0);

    // Destination equal to the source: as a move this would be a no-op, so
    // the shape only ever means the deliberate blend.
    static const uint8_t vmovsd_blend_self[] = {
        0xC5, 0xEB, 0x10, 0xC9,  // vmovsd xmm1, xmm2, xmm1
    };
    ASSERT_FINDINGS_CLASSES(vmovsd_blend_self, "merging scalar move", 0);

    static const uint8_t vmovsd_load[] = {
        0xC5, 0xFB, 0x10, 0x08,  // vmovsd xmm1, qword ptr [rax]
    };
    ASSERT_FINDINGS_CLASSES(vmovsd_load, "merging scalar move", 0);

    // A masked EVEX form surfaces the opmask as the second register
    // operand and is skipped: the mask makes the merge deliberate.
    static const uint8_t evex_masked[] = {
        0x62, 0xF1, 0xF7, 0x09, 0x10, 0xCB,  // vmovsd xmm1{k1}, xmm2, xmm3
    };
    ASSERT_FINDINGS_CLASSES(evex_masked, "merging scalar move", 0);

    // The forward gate: gcc's SSE2 vectorized shape, a movss merging one
    // recomputed lane into a pair whose both lanes are then stored -- the
    // movq reads 64 bits where the movss wrote 32, so the merged lane is
    // live and the "move" is a deliberate blend.
    static const uint8_t blend_store[] = {
        0xF3, 0x0F, 0x10, 0xC2,        // movss xmm0, xmm2
        0x66, 0x0F, 0xD6, 0x40, 0x08,  // movq qword ptr [rax+8], xmm0
    };
    ASSERT_FINDINGS_CLASSES(blend_store, "merging scalar move", 0);

    // Likewise a single-precision move whose result is consumed at double
    // width: bits 32-63 came from the merge.
    static const uint8_t double_read[] = {
        0xF3, 0x0F, 0x10, 0xCA,        // movss xmm1, xmm2
        0xF2, 0x0F, 0x11, 0x48, 0x08,  // movsd qword ptr [rax+8], xmm1
    };
    ASSERT_FINDINGS_CLASSES(double_read, "merging scalar move", 0);

    // A scalar consumer reads only the moved element: no blend evidence,
    // the finding stands.
    static const uint8_t scalar_read[] = {
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
        0xF2, 0x0F, 0x58, 0xCB,  // addsd xmm1, xmm3
    };
    ASSERT_FINDINGS_CLASSES(scalar_read, "merging scalar move", 1);

    // A full redefinition kills the merged lanes before anything reads
    // them: dead, so the finding stands.
    static const uint8_t redefined_after[] = {
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
        0x0F, 0x28, 0xCC,        // movaps xmm1, xmm4
    };
    ASSERT_FINDINGS_CLASSES(redefined_after, "merging scalar move", 1);

    // An escape ends the walk with the finding standing: glibc's fmax
    // moves the chosen argument into the return register and returns, and
    // a double-returning function's caller cannot read the upper lanes.
    static const uint8_t escape_ret[] = {
        0xF2, 0x0F, 0x10, 0xC1,  // movsd xmm0, xmm1
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_CLASSES(escape_ret, "merging scalar move", 1);

    // The walk follows an unconditional direct branch -- gcc enters loops
    // with a jump into the middle, and the blend's vector consumer sits at
    // the target.
    static const uint8_t blend_past_jmp[] = {
        0xF3, 0x0F, 0x10, 0xC2,  // movss xmm0, xmm2
        0xEB, 0x02,              // jmp +2
        0x90, 0x90,              // nop; nop (jumped over)
        0x0F, 0x11, 0x00,        // movups xmmword ptr [rax], xmm0
    };
    ASSERT_FINDINGS_CLASSES(blend_past_jmp, "merging scalar move", 0);

    // An indirect branch cannot be followed: the finding stands.
    static const uint8_t escape_indirect[] = {
        0xF2, 0x0F, 0x10, 0xCA,  // movsd xmm1, xmm2
        0xFF, 0xE0,              // jmp rax
    };
    ASSERT_FINDINGS_CLASSES(escape_indirect, "merging scalar move", 1);
}

// Gated equivalence rewrite: an 8- or 16-bit register-destination MOV
// merges into its parent, and MOVZX performs the same load or copy writing
// the register whole -- flagged only when the bits at and above the written
// width are provably dead. See narrow_move_merge.
static void check_narrow_move_merge_test(void)
{
    // Byte load consumed at byte width, register then rewritten whole: the
    // self-XOR counts as the kill it is, not the read XED records.
    static const uint8_t byte_load_dead[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x88, 0x07,        // mov byte ptr [rdi], al
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(byte_load_dead, "merging narrow move", 1);

    // A wide read downstream: the merge is wanted (a value built by bytes).
    static const uint8_t wide_read[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x89, 0x07,        // mov dword ptr [rdi], eax
    };
    ASSERT_FINDINGS(wide_read, "merging narrow move", 0);

    // A high-byte read observes bits 15:8, inside a byte write's span.
    static const uint8_t high8_read[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x88, 0x27,        // mov byte ptr [rdi], ah
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(high8_read, "merging narrow move", 0);

    // ...but outside a word write's: the word finding survives it.
    static const uint8_t word_high8_read[] = {
        0x66, 0x8B, 0x06,  // mov ax, word ptr [rsi]
        0x88, 0x27,        // mov byte ptr [rdi], ah
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(word_high8_read, "merging narrow move", 1);

    // An escape: the merged register may carry real upper bits out (a
    // struct returned in RAX with one byte freshly stored). Conservative
    // silence, unlike the vector sibling.
    static const uint8_t escape_ret[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0xC3,              // ret
    };
    ASSERT_FINDINGS(escape_ret, "merging narrow move", 0);

    // A data XOR reads the old value: only the self form is a kill.
    static const uint8_t xor_other_reg[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x31, 0xD8,        // xor eax, ebx
        0xC3,              // ret
    };
    ASSERT_FINDINGS(xor_other_reg, "merging narrow move", 0);

    // Word load: the movzx spelling is even size-neutral (66 8B vs 0F B7),
    // and a 16-bit read of the written register observes nothing above it.
    static const uint8_t word_load_dead[] = {
        0x66, 0x8B, 0x06,  // mov ax, word ptr [rsi]
        0x66, 0x89, 0x07,  // mov word ptr [rdi], ax
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(word_load_dead, "merging narrow move", 1);

    // Register copy form, REX registers included.
    static const uint8_t reg_copy_dead[] = {
        0x88, 0xD8,        // mov al, bl
        0x88, 0x07,        // mov byte ptr [rdi], al
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(reg_copy_dead, "merging narrow move", 1);

    static const uint8_t rex_load_dead[] = {
        0x44, 0x8A, 0x06,  // mov r8b, byte ptr [rsi]
        0x44, 0x88, 0x07,  // mov byte ptr [rdi], r8b
        0x45, 0x31, 0xC0,  // xor r8d, r8d
        0xC3,              // ret
    };
    ASSERT_FINDINGS(rex_load_dead, "merging narrow move", 1);

    // An immediate source is a different trade: never flagged.
    static const uint8_t imm_src[] = {
        0xB0, 0x05,        // mov al, 5
        0x88, 0x07,        // mov byte ptr [rdi], al
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(imm_src, "merging narrow move", 0);

    // A high-byte destination has no extending spelling.
    static const uint8_t high8_dest[] = {
        0x8A, 0x26,        // mov ah, byte ptr [rsi]
        0x88, 0x27,        // mov byte ptr [rdi], ah
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(high8_dest, "merging narrow move", 0);

    // MOVZX cannot take a segment source: never flagged.
    static const uint8_t seg_source[] = {
        0x66, 0x8C, 0xD8,  // mov ax, ds
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(seg_source, "merging narrow move", 0);

    // The load may address through its own parent -- the extending load
    // reads memory at the same point with the same base.
    static const uint8_t self_base[] = {
        0x8A, 0x00,        // mov al, byte ptr [rax]
        0x88, 0x03,        // mov byte ptr [rbx], al
        0x31, 0xC0,        // xor eax, eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS(self_base, "merging narrow move", 1);

    // A downstream address built on the parent observes all its bits.
    static const uint8_t base_read[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x8B, 0x18,        // mov ebx, dword ptr [rax]
        0xC3,              // ret
    };
    ASSERT_FINDINGS(base_read, "merging narrow move", 0);

    // The load+extend pair is load foldable into extend's finding alone.
    static const uint8_t folded[] = {
        0x8A, 0x06,        // mov al, byte ptr [rsi]
        0x0F, 0xB6, 0xC0,  // movzx eax, al
    };
    int total;
    assert(count_findings(folded, sizeof(folded),
                          "load foldable into extend", &total, 0) == 1);
    assert(count_findings(folded, sizeof(folded),
                          "merging narrow move", &total, 0) == 0);
    assert(total == 1);

    // A self-copy is redundant MOV reg, reg, not a merge finding.
    static const uint8_t self_copy[] = {
        0x88, 0xC0,        // mov al, al
        0xC3,              // ret
    };
    assert(count_findings(self_copy, sizeof(self_copy),
                          "redundant MOV reg, reg", &total, 0) == 1);
    assert(count_findings(self_copy, sizeof(self_copy),
                          "merging narrow move", &total, 0) == 0);
    assert(total == 1);
}

// A legacy SSE instruction executed while ymm0-15 upper state is provably
// dirty pays the AVX-SSE transition (state save through Broadwell, a false
// dependency per instruction from Skylake). Dirty is claimed only when a
// ymm/zmm write is on the same straight-line run with no vzeroupper, no
// control transfer, and no incoming branch edge. See the AVX-SSE
// transition block in check_instructions.
static void check_avx_sse_transition_test(void)
{
    static const uint8_t dirty_sse[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(dirty_sse, "AVX-SSE transition", 1);

    static const uint8_t cleaned[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0xC5, 0xF8, 0x77,        // vzeroupper
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(cleaned, "AVX-SSE transition", 0);

    static const uint8_t cleaned_all[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0xC5, 0xFC, 0x77,        // vzeroall
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(cleaned_all, "AVX-SSE transition", 0);

    // Cleaning and re-dirtying: the state machine follows.
    static const uint8_t redirtied[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0xC5, 0xF8, 0x77,        // vzeroupper
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(redirtied, "AVX-SSE transition", 1);

    // A VEX.128 write zeroes only its own register's upper bits: it
    // neither dirties nor cleans.
    static const uint8_t vex128_only[] = {
        0xC5, 0xF8, 0x28, 0xCA,  // vmovaps xmm1, xmm2
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(vex128_only, "AVX-SSE transition", 0);

    // The VEX spelling does not merge: not flagged however dirty.
    static const uint8_t vex_consumer[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0xC5, 0xF0, 0x58, 0xC2,  // vaddps xmm0, xmm1, xmm2
    };
    ASSERT_FINDINGS(vex_consumer, "AVX-SSE transition", 0);

    // An incoming direct branch edge may arrive clean: the merge point
    // drops the claim.
    static const uint8_t branch_target[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0x74, 0x00,              // je +0 (next instruction is a target)
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS_AMONG(branch_target, "AVX-SSE transition", 0, 1);

    // A callee may clean the state: a control transfer drops the claim.
    static const uint8_t call_between[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0xE8, 0x03, 0x00, 0x00, 0x00,  // call +3 (past the buffer)
        0x0F, 0x28, 0xDC,        // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(call_between, "AVX-SSE transition", 0);

    // A 256-bit load dirties like any other ymm write.
    static const uint8_t ymm_load[] = {
        0xC5, 0xFC, 0x28, 0x08,  // vmovaps ymm1, ymmword ptr [rax]
        0x0F, 0x58, 0xCA,        // addps xmm1, xmm2
    };
    ASSERT_FINDINGS(ymm_load, "AVX-SSE transition", 1);

    // A legacy SSE store still executes as SSE: flagged (the pre-Skylake
    // state save does not care that no register is written).
    static const uint8_t sse_store[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0x0F, 0x29, 0x00,        // movaps xmmword ptr [rax], xmm0
    };
    ASSERT_FINDINGS(sse_store, "AVX-SSE transition", 1);

    // The SSE ISA sets' non-vector members (fences, prefetch) touch no
    // XMM register and are not flagged.
    static const uint8_t fence[] = {
        0xC5, 0xF4, 0x58, 0xC2,  // vaddps ymm0, ymm1, ymm2
        0x0F, 0xAE, 0xF8,        // sfence
    };
    ASSERT_FINDINGS(fence, "AVX-SSE transition", 0);

    // A 512-bit write dirties the same state.
    static const uint8_t zmm_write[] = {
        0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2,  // vaddps zmm0, zmm1, zmm2
        0x0F, 0x28, 0xDC,                    // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(zmm_write, "AVX-SSE transition", 1);

    // ymm16-31 have no legacy alias: writes there leave every SSE-visible
    // upper half as it was.
    static const uint8_t ymm16_write[] = {
        0x62, 0xA1, 0x74, 0x20, 0x58, 0xC2,  // vaddps ymm16, ymm17, ymm18
        0x0F, 0x28, 0xDC,                    // movaps xmm3, xmm4
    };
    ASSERT_FINDINGS(ymm16_write, "AVX-SSE transition", 0);
}

// not rX ; and rX, rY folds to andn rX, rX, rY -- but only when the caller
// declared BMI1 available (-m bmi1), and only when PF, which AND defines and
// ANDN leaves undefined, is dead. See not_and_foldable_to_andn.
static void check_missing_andn_test(void)
{
    // Canonical fold, 32- and 64-bit. Flags die at the RET.
    static const uint8_t fold32[] = {
        0xF7, 0xD0,        // not eax
        0x21, 0xC8,        // and eax, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing ANDN", 1, X86LINT_EXT_BMI1);
    // Without the opt-in the check must not run; nor under bmi2 alone (the
    // bits are independent, matching their CPUID feature flags).
    ASSERT_FINDINGS(fold32, "missing ANDN", 0);
    ASSERT_FINDINGS_EXT(fold32, "missing ANDN", 0, X86LINT_EXT_BMI2);

    static const uint8_t fold64[] = {
        0x48, 0xF7, 0xD0,  // not rax
        0x48, 0x21, 0xC8,  // and rax, rcx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing ANDN", 1, X86LINT_EXT_BMI1);

    // Same-register source: andn eax, eax, eax computes ~x & x = 0 where the
    // pair computes ~x. The bytes still total one finding under bmi1 --
    // check_or_and_self flags the and eax, eax (its upper-32 suppression is
    // overridden by the zx-escape: prev `not eax` is a 32-bit kill) -- so
    // assert the two categories directly instead of via ASSERT_FINDINGS_EXT.
    static const uint8_t same_src[] = {
        0xF7, 0xD0,        // not eax
        0x21, 0xC0,        // and eax, eax
        0xC3,              // ret
    };
    int total;
    assert(count_findings(same_src, sizeof(same_src), "missing ANDN", &total,
                          X86LINT_EXT_BMI1) == 0);
    assert(total == 1);
    assert(count_findings(same_src, sizeof(same_src),
                          "suboptimal OR/AND reg, reg", &total,
                          X86LINT_EXT_BMI1) == 1);

    // Immediate mask: ANDN has no immediate form. 0x0f is inert for the
    // immediate-family checks (not -1/0/0xff, not a single high bit, imm8
    // already).
    static const uint8_t imm_mask[] = {
        0xF7, 0xD0,        // not eax
        0x83, 0xE0, 0x0F,  // and eax, 0xf
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(imm_mask, "missing ANDN", 0, X86LINT_EXT_BMI1);

    // AND into a different destination: the original leaves ~ecx behind,
    // which the fold would not compute.
    static const uint8_t cross_dest[] = {
        0xF7, 0xD1,        // not ecx
        0x21, 0xCB,        // and ebx, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(cross_dest, "missing ANDN", 0, X86LINT_EXT_BMI1);

    // Width mismatch: the exact-register match rejects EAX vs RAX.
    static const uint8_t width_mix[] = {
        0xF7, 0xD0,        // not eax
        0x48, 0x21, 0xC8,  // and rax, rcx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(width_mix, "missing ANDN", 0, X86LINT_EXT_BMI1);

    // 16-bit pair: ANDN is 32/64-bit only.
    static const uint8_t pair16[] = {
        0x66, 0xF7, 0xD0,  // not ax
        0x66, 0x21, 0xC8,  // and ax, cx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(pair16, "missing ANDN", 0, X86LINT_EXT_BMI1);

    // Memory operands on either side. The tail case keeps the register match
    // (XED reports the reg source of `and [mem], reg` in the REG0 slot) so
    // the memory-operand rejection itself is what stops it.
    static const uint8_t mem_head[] = {
        0xF7, 0x16,        // not dword ptr [rsi]
        0x21, 0xC8,        // and eax, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_head, "missing ANDN", 0, X86LINT_EXT_BMI1);
    static const uint8_t mem_tail[] = {
        0xF7, 0xD1,        // not ecx
        0x21, 0x08,        // and dword ptr [rax], ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_tail, "missing ANDN", 0, X86LINT_EXT_BMI1);

    // PF read downstream: AND defines it, ANDN would not. (The liveness walk
    // stops at any conditional branch, so the jp suppresses as a branch, not
    // by matching its PF read -- either way, conservative.)
    static const uint8_t pf_live[] = {
        0xF7, 0xD0,        // not eax
        0x21, 0xC8,        // and eax, ecx
        0x7A, 0x00,        // jp +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(pf_live, "missing ANDN", 0, 1, X86LINT_EXT_BMI1);

    // A direct branch onto the AND reaches it without the NOT.
    static const uint8_t edge_on_and[] = {
        0xEB, 0x02,        // jmp +2 (to the and)
        0xF7, 0xD0,        // not eax
        0x21, 0xC8,        // and eax, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_and, "missing ANDN", 0, X86LINT_EXT_BMI1);
}

// lea rY, [rX-1] ; and rY, rX folds to blsr rY, rX (clear lowest set bit) --
// but only when the caller declared BMI1 available (-m bmi1), and only when
// CF (AND clears it, BLSR sets it to source==0) and PF (defined vs
// undefined) are dead. See lea_and_foldable_to_blsr.
static void check_missing_blsr_test(void)
{
    // Canonical fold, 32- and 64-bit. Flags die at the RET.
    static const uint8_t fold32[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x21, 0xC2,              // and edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing BLSR", 1, X86LINT_EXT_BMI1);
    ASSERT_FINDINGS(fold32, "missing BLSR", 0);

    // The 64-bit LEA's REX.W is load-bearing here in two ways: the fold is
    // 64-bit, and check_oversized_lea_width's predicate does match this LEA
    // -- the dispatcher suppresses that finding only because the AND reads
    // RDX, keeping the upper-32 bits live.
    static const uint8_t fold64[] = {
        0x48, 0x8D, 0x50, 0xFF,  // lea rdx, [rax-1]
        0x48, 0x21, 0xC2,        // and rdx, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing BLSR", 1, X86LINT_EXT_BMI1);

    // Any other displacement is not a decrement.
    static const uint8_t disp2[] = {
        0x8D, 0x50, 0xFE,        // lea edx, [rax-2]
        0x21, 0xC2,              // and edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(disp2, "missing BLSR", 0, X86LINT_EXT_BMI1);

    // An index register makes the address more than src-1.
    static const uint8_t indexed[] = {
        0x8D, 0x54, 0x08, 0xFF,  // lea edx, [rax+rcx*1-1]
        0x21, 0xC2,              // and edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(indexed, "missing BLSR", 0, X86LINT_EXT_BMI1);

    // The AND must mask with the decremented register.
    static const uint8_t wrong_src[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x21, 0xCA,              // and edx, ecx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(wrong_src, "missing BLSR", 0, X86LINT_EXT_BMI1);

    // Swapped AND: and eax, edx computes the same value into eax, but the
    // original also leaves rax-1 in edx, which blsr eax, eax would not.
    static const uint8_t swapped[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x21, 0xD0,              // and eax, edx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(swapped, "missing BLSR", 0, X86LINT_EXT_BMI1);

    // CF read downstream: AND clears it, BLSR sets it to (source == 0).
    static const uint8_t cf_live[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x21, 0xC2,              // and edx, eax
        0x72, 0x00,              // jb +0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(cf_live, "missing BLSR", 0, 1, X86LINT_EXT_BMI1);

    // RIP-relative is not a register decrement.
    static const uint8_t rip_base[] = {
        0x8D, 0x15, 0xFF, 0xFF, 0xFF, 0xFF,  // lea edx, [rip-1]
        0x21, 0xC2,                          // and edx, eax
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_EXT(rip_base, "missing BLSR", 0, X86LINT_EXT_BMI1);

    // A 67-prefixed 32-bit base is rejected outright: under a 64-bit
    // destination its zero-extended decrement diverges from BLSR's.
    static const uint8_t base32[] = {
        0x67, 0x8D, 0x50, 0xFF,  // lea edx, [eax-1]
        0x21, 0xC2,              // and edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(base32, "missing BLSR", 0, X86LINT_EXT_BMI1);
}

// lea rY, [rX-1] ; xor rY, rX folds to blsmsk rY, rX (mask through the
// lowest set bit) -- BLSR's idiom with the AND swapped for an XOR, under
// the same gates: -m bmi1, and CF (XOR clears it, BLSMSK sets it to
// source==0) and PF (defined vs undefined) dead. ZF needs no gate: XOR
// computes it from the result and BLSMSK hardwires 0, but src ^ (src-1) is
// never zero. See lea_xor_foldable_to_blsmsk.
static void check_missing_blsmsk_test(void)
{
    // Canonical fold, 32- and 64-bit. Flags die at the RET.
    static const uint8_t fold32[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x31, 0xC2,              // xor edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing BLSMSK", 1, X86LINT_EXT_BMI1);
    ASSERT_FINDINGS(fold32, "missing BLSMSK", 0);

    // As in the BLSR fold64: the LEA's REX.W is load-bearing, and
    // check_oversized_lea_width stays silent only because the XOR reads RDX,
    // keeping the upper-32 bits live.
    static const uint8_t fold64[] = {
        0x48, 0x8D, 0x50, 0xFF,  // lea rdx, [rax-1]
        0x48, 0x31, 0xC2,        // xor rdx, rax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing BLSMSK", 1, X86LINT_EXT_BMI1);

    // Any other displacement is not a decrement.
    static const uint8_t disp2[] = {
        0x8D, 0x50, 0xFE,        // lea edx, [rax-2]
        0x31, 0xC2,              // xor edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(disp2, "missing BLSMSK", 0, X86LINT_EXT_BMI1);

    // An index register makes the address more than src-1.
    static const uint8_t indexed[] = {
        0x8D, 0x54, 0x08, 0xFF,  // lea edx, [rax+rcx*1-1]
        0x31, 0xC2,              // xor edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(indexed, "missing BLSMSK", 0, X86LINT_EXT_BMI1);

    // The XOR must difference against the decremented register.
    static const uint8_t wrong_src[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x31, 0xCA,              // xor edx, ecx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(wrong_src, "missing BLSMSK", 0, X86LINT_EXT_BMI1);

    // Swapped XOR: xor eax, edx computes the same value into eax, but the
    // original also leaves rax-1 in edx, which blsmsk eax, eax would not.
    static const uint8_t swapped[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x31, 0xD0,              // xor eax, edx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(swapped, "missing BLSMSK", 0, X86LINT_EXT_BMI1);

    // CF read downstream: XOR clears it, BLSMSK sets it to (source == 0).
    static const uint8_t cf_live[] = {
        0x8D, 0x50, 0xFF,        // lea edx, [rax-1]
        0x31, 0xC2,              // xor edx, eax
        0x72, 0x00,              // jb +0
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(cf_live, "missing BLSMSK", 0, 1, X86LINT_EXT_BMI1);

    // RIP-relative is not a register decrement.
    static const uint8_t rip_base[] = {
        0x8D, 0x15, 0xFF, 0xFF, 0xFF, 0xFF,  // lea edx, [rip-1]
        0x31, 0xC2,                          // xor edx, eax
        0xC3,                                // ret
    };
    ASSERT_FINDINGS_EXT(rip_base, "missing BLSMSK", 0, X86LINT_EXT_BMI1);

    // A 67-prefixed 32-bit base is rejected outright: under a 64-bit
    // destination its zero-extended decrement diverges from BLSMSK's.
    static const uint8_t base32[] = {
        0x67, 0x8D, 0x50, 0xFF,  // lea edx, [eax-1]
        0x31, 0xC2,              // xor edx, eax
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(base32, "missing BLSMSK", 0, X86LINT_EXT_BMI1);
}

// mov rY, rX ; neg rY ; and rY, rX folds to blsi rY, rX (isolate the lowest
// set bit), collapsing the whole triple, copy included -- but only when the
// caller declared BMI1 available (-m bmi1), and only when CF (AND clears
// it, BLSI sets it to source != 0) and PF (defined vs undefined) are dead.
// See mov_neg_and_foldable_to_blsi.
static void check_missing_blsi_test(void)
{
    // Canonical fold, 32- and 64-bit. Flags die at the RET.
    static const uint8_t fold32[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing BLSI", 1, X86LINT_EXT_BMI1);
    // Without the opt-in the check must not run; nor under bmi2 alone (the
    // bits are independent, matching their CPUID feature flags).
    ASSERT_FINDINGS(fold32, "missing BLSI", 0);
    ASSERT_FINDINGS_EXT(fold32, "missing BLSI", 0, X86LINT_EXT_BMI2);

    static const uint8_t fold64[] = {
        0x48, 0x89, 0xF8,  // mov rax, rdi
        0x48, 0xF7, 0xD8,  // neg rax
        0x48, 0x21, 0xF8,  // and rax, rdi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing BLSI", 1, X86LINT_EXT_BMI1);

    // A copy aliasing its source: the NEG destroys the original, so the AND
    // computes -x & -x = -x, not x & -x. The bytes still total two findings
    // under bmi1 -- check_mov_self flags the mov ecx, ecx and
    // check_or_and_self the and ecx, ecx (each upper-32 suppression is
    // overridden by the zx-escape: the neighboring 32-bit write is a kill)
    // -- so assert the categories directly instead of via
    // ASSERT_FINDINGS_EXT.
    static const uint8_t aliased[] = {
        0x89, 0xC9,        // mov ecx, ecx
        0xF7, 0xD9,        // neg ecx
        0x21, 0xC9,        // and ecx, ecx
        0xC3,              // ret
    };
    int total;
    assert(count_findings(aliased, sizeof(aliased), "missing BLSI", &total,
                          X86LINT_EXT_BMI1) == 0);
    assert(total == 2);
    assert(count_findings(aliased, sizeof(aliased),
                          "redundant MOV reg, reg", &total,
                          X86LINT_EXT_BMI1) == 1);
    assert(count_findings(aliased, sizeof(aliased),
                          "suboptimal OR/AND reg, reg", &total,
                          X86LINT_EXT_BMI1) == 1);

    // The NEG must negate the copy.
    static const uint8_t wrong_neg[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xDA,        // neg edx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(wrong_neg, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // Width mismatch: the exact-register match rejects ECX vs RCX.
    static const uint8_t width_mix[] = {
        0x89, 0xF9,        // mov ecx, edi
        0x48, 0xF7, 0xD9,  // neg rcx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(width_mix, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // AND into the source register: the original leaves -x behind in the
    // copy, which the fold would not compute.
    static const uint8_t and_into_src[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xCF,        // and edi, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(and_into_src, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // The AND must mask with the preserved source.
    static const uint8_t wrong_and_src[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xD9,        // and ecx, ebx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(wrong_and_src, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // Immediate mask: not the idiom. 0x0f is inert for the immediate-family
    // checks (not -1/0/0xff, not a single high bit, imm8 already).
    static const uint8_t imm_and[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x83, 0xE1, 0x0F,  // and ecx, 0xf
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(imm_and, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // Memory operands. The tail case keeps the register match (XED reports
    // the reg source of `and [mem], reg` in the REG0 slot) so the
    // memory-operand rejection itself is what stops it.
    static const uint8_t mem_head[] = {
        0x8B, 0x0F,        // mov ecx, [rdi]
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_head, "missing BLSI", 0, X86LINT_EXT_BMI1);
    static const uint8_t mem_tail[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0x08,        // and dword ptr [rax], ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_tail, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // 16-bit triple: BLSI is 32/64-bit only.
    static const uint8_t triple16[] = {
        0x66, 0x89, 0xF9,  // mov cx, di
        0x66, 0xF7, 0xD9,  // neg cx
        0x66, 0x21, 0xF9,  // and cx, di
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(triple16, "missing BLSI", 0, X86LINT_EXT_BMI1);

    // CF read downstream: AND clears it, BLSI sets it to (source != 0).
    static const uint8_t cf_live[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0x72, 0x00,        // jb +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(cf_live, "missing BLSI", 0, 1, X86LINT_EXT_BMI1);

    // A direct branch onto the NEG reaches a partial idiom.
    static const uint8_t edge_on_neg[] = {
        0xEB, 0x02,        // jmp +2 (to the neg)
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_neg, "missing BLSI", 0, X86LINT_EXT_BMI1);
}

// mov rX, -1 ; shl/shlx rX by n ; not rX ; and rX, rY is bzhi rX, rY, n --
// advice, since the forms agree only for n below the width, and only under
// -m bmi2 -a advisory. When reported it replaces the ANDN finding at the
// NOT. See mov_shl_not_and_foldable_to_bzhi.
static void check_missing_bzhi_test(void)
{
    const uint32_t both = X86LINT_EXT_BMI1 | X86LINT_EXT_BMI2;
    int total;

    // The JIT shape: SHLX of the all-ones register by a count register.
    static const uint8_t fold32[] = {
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xC4, 0xE2, 0x69, 0xF7, 0xC9,  // shlx ecx, ecx, edx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(fold32, sizeof(fold32), "missing BZHI",
                                      &total, both) == 1);
    assert(total == 1);
    // The advice is withheld from the default classes, and the exact ANDN
    // fold it would subsume is reported instead.
    assert(count_findings(fold32, sizeof(fold32), "missing BZHI", &total,
                          both) == 0);
    assert(count_findings(fold32, sizeof(fold32), "missing ANDN", &total,
                          both) == 1);
    assert(total == 1);
    // BZHI is BMI2; under bmi1 alone only the ANDN fold exists.
    assert(count_findings_all_classes(fold32, sizeof(fold32), "missing BZHI",
                                      &total, X86LINT_EXT_BMI1) == 0);
    assert(count_findings_all_classes(fold32, sizeof(fold32), "missing ANDN",
                                      &total, X86LINT_EXT_BMI1) == 1);
    assert(total == 1);

    static const uint8_t fold64[] = {
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF,  // mov rcx, -1
        0xC4, 0xE2, 0xE9, 0xF7, 0xC9,              // shlx rcx, rcx, rdx
        0x48, 0xF7, 0xD1,                          // not rcx
        0x48, 0x21, 0xF1,                          // and rcx, rsi
        0xC3,                                      // ret
    };
    assert(count_findings_all_classes(fold64, sizeof(fold64), "missing BZHI",
                                      &total, both) == 1);
    assert(total == 1);

    // The legacy shift by CL, with the mask in another register. Under bmi2
    // the shift is also its own missing SHLX finding, since the AND
    // overwrites every flag it wrote.
    static const uint8_t legacy[] = {
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF,  // mov eax, 0xffffffff
        0xD3, 0xE0,                    // shl eax, cl
        0xF7, 0xD0,                    // not eax
        0x21, 0xF0,                    // and eax, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(legacy, sizeof(legacy), "missing BZHI",
                                      &total, X86LINT_EXT_BMI2) == 1);
    assert(count_findings_all_classes(legacy, sizeof(legacy),
                                      "missing SHLX/SHRX/SARX", &total,
                                      X86LINT_EXT_BMI2) == 1);
    assert(total == 2);

    // The count is the mask register: the shift reads the -1 the MOV wrote.
    static const uint8_t count_is_mask[] = {
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xD3, 0xE1,                    // shl ecx, cl
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(count_is_mask, sizeof(count_is_mask),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);
    static const uint8_t shlx_count_is_mask[] = {
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xC4, 0xE2, 0x71, 0xF7, 0xC9,  // shlx ecx, ecx, ecx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(shlx_count_is_mask,
                                      sizeof(shlx_count_is_mask),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);

    // SHLX from another all-ones register: dropping that register's MOV
    // needs it dead, which the tool cannot show.
    static const uint8_t other_ones[] = {
        0xBB, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ebx, 0xffffffff
        0xC4, 0xE2, 0x69, 0xF7, 0xCB,  // shlx ecx, ebx, edx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(other_ones, sizeof(other_ones),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);

    // Not all ones: the shifted mask is not a low-bits mask.
    static const uint8_t not_ones[] = {
        0xB9, 0xFE, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xfffffffe
        0xC4, 0xE2, 0x69, 0xF7, 0xC9,  // shlx ecx, ecx, edx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(not_ones, sizeof(not_ones),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);

    // An immediate AND has no BZHI form.
    static const uint8_t imm_and[] = {
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xC4, 0xE2, 0x69, 0xF7, 0xC9,  // shlx ecx, ecx, edx
        0xF7, 0xD1,                    // not ecx
        0x83, 0xE1, 0x7F,              // and ecx, 0x7f
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(imm_and, sizeof(imm_and),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);

    // PF read downstream: AND defines it, BZHI does not.
    static const uint8_t pf_live[] = {
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xC4, 0xE2, 0x69, 0xF7, 0xC9,  // shlx ecx, ecx, edx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0x7A, 0x00,                    // jp +0
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(pf_live, sizeof(pf_live),
                                      "missing BZHI", &total,
                                      X86LINT_EXT_BMI2) == 0);

    // A direct branch onto the NOT reaches a partial idiom. The ANDN fold
    // starts at the NOT, so it still stands.
    static const uint8_t edge_on_not[] = {
        0x74, 0x0A,                    // je +10 (to the not)
        0xB9, 0xFF, 0xFF, 0xFF, 0xFF,  // mov ecx, 0xffffffff
        0xC4, 0xE2, 0x69, 0xF7, 0xC9,  // shlx ecx, ecx, edx
        0xF7, 0xD1,                    // not ecx
        0x21, 0xF1,                    // and ecx, esi
        0xC3,                          // ret
    };
    assert(count_findings_all_classes(edge_on_not, sizeof(edge_on_not),
                                      "missing BZHI", &total, both) == 0);
    assert(count_findings_all_classes(edge_on_not, sizeof(edge_on_not),
                                      "missing ANDN", &total, both) == 1);
}

// shl/shr/sar reg, cl could be the flagless BMI2 shlx/shrx/sarx -- but only
// when the caller declared BMI2 available (-m bmi2), only when every
// arithmetic flag is dead, and (32-bit forms) only when the destination's
// upper 32 bits are dead. See check_missing_shlx.
static void check_missing_shlx_test(void)
{
    // The predicate itself is extension-agnostic; the dispatcher applies the
    // -m gate and the liveness gates.
    CHECK_BYTES_ASM(!check_missing_shlx, "shl eax, cl", 0xD3, 0xE0);
    CHECK_BYTES_ASM(!check_missing_shlx, "shr eax, cl", 0xD3, 0xE8);
    CHECK_BYTES_ASM(!check_missing_shlx, "sar rax, cl", 0x48, 0xD3, 0xF8);
    // Immediate and by-1 counts are fixed at encode time; no BMI2 form is
    // needed or clearer. (shl reg, 1 is check_shl_one's finding, so only the
    // predicate is exercised here.)
    CHECK_BYTES_ASM(check_missing_shlx, "shl eax, 0x5", 0xC1, 0xE0, 0x05);
    CHECK_BYTES_ASM(check_missing_shlx, "shl eax, 0x1", 0xD1, 0xE0);
    // No 8/16-bit BMI2 shifts exist, and none takes a memory destination.
    CHECK_BYTES_ASM(check_missing_shlx, "shl al, cl", 0xD2, 0xE0);
    CHECK_BYTES_ASM(check_missing_shlx, "shl ax, cl", 0x66, 0xD3, 0xE0);
    CHECK_BYTES_ASM(check_missing_shlx, "shl dword ptr [rsi], cl", 0xD3, 0x26);

    // Dispatcher wiring. The 32-bit positive needs its upper-32 bits killed
    // downstream (mov eax, ecx) -- at a RET they are conservatively live.
    static const uint8_t shift32[] = {
        0xD3, 0xE0,        // shl eax, cl
        0x89, 0xC8,        // mov eax, ecx (kills EAX: upper-32 dead)
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(shift32, "missing SHLX/SHRX/SARX", 1, X86LINT_EXT_BMI2);
    // Without the opt-in the check must not run; nor under bmi1 alone.
    ASSERT_FINDINGS(shift32, "missing SHLX/SHRX/SARX", 0);
    ASSERT_FINDINGS_EXT(shift32, "missing SHLX/SHRX/SARX", 0, X86LINT_EXT_BMI1);

    // 64-bit forms carry no upper-32 concern: at count 0 the rewrite writes
    // back the same value, which nothing can observe.
    static const uint8_t shift64[] = {
        0x48, 0xD3, 0xF8,  // sar rax, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(shift64, "missing SHLX/SHRX/SARX", 1, X86LINT_EXT_BMI2);

    // The upper-32 gate alone: per the SDM a count-0 shift may leave EAX's
    // upper bits unwritten where shlx zero-extends, and at a RET they are
    // conservatively live.
    static const uint8_t upper_live[] = {
        0xD3, 0xE0,        // shl eax, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(upper_live, "missing SHLX/SHRX/SARX", 0,
                        X86LINT_EXT_BMI2);

    // The flag gate alone (64-bit, so no upper-32 gate): the legacy shift
    // writes CF for a nonzero count, shlx never would.
    static const uint8_t cf_live[] = {
        0x48, 0xD3, 0xE0,  // shl rax, cl
        0x72, 0x00,        // jb +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(cf_live, "missing SHLX/SHRX/SARX", 0, 1, X86LINT_EXT_BMI2);
}

// mov rX, [mem] ; bswap rX folds to movbe rX, [mem] -- but only when the
// caller declared MOVBE available (-m movbe). No liveness gates: none of the
// three instructions writes a flag, and only the destination register is
// written, with the identical byte-reversed value. See
// mov_bswap_foldable_to_movbe.
static void check_missing_movbe_test(void)
{
    // Canonical fold, 32- and 64-bit.
    static const uint8_t fold32[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x0F, 0xC8,        // bswap eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing MOVBE", 1, X86LINT_EXT_MOVBE);
    // Without the opt-in the check must not run; nor under bmi1 alone (the
    // bits are independent, matching their CPUID feature flags).
    ASSERT_FINDINGS(fold32, "missing MOVBE", 0);
    ASSERT_FINDINGS_EXT(fold32, "missing MOVBE", 0, X86LINT_EXT_BMI1);

    static const uint8_t fold64[] = {
        0x48, 0x8B, 0x06,  // mov rax, [rsi]
        0x48, 0x0F, 0xC8,  // bswap rax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing MOVBE", 1, X86LINT_EXT_MOVBE);

    // An address using the destination reads the pre-load value in both
    // forms, so the fold stands.
    static const uint8_t base_is_dest[] = {
        0x48, 0x8B, 0x00,  // mov rax, [rax]
        0x48, 0x0F, 0xC8,  // bswap rax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(base_is_dest, "missing MOVBE", 1, X86LINT_EXT_MOVBE);

    // The swap must hit the loaded register.
    static const uint8_t wrong_reg[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x0F, 0xC9,        // bswap ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(wrong_reg, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // Width mismatch: the exact-register match rejects EAX vs RAX.
    static const uint8_t width_mix[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x48, 0x0F, 0xC8,  // bswap rax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(width_mix, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // The store direction is never flagged: movbe [rsi], eax would leave
    // EAX un-swapped where the original leaves it swapped.
    static const uint8_t store_dir[] = {
        0x89, 0x06,        // mov [rsi], eax
        0x0F, 0xC8,        // bswap eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(store_dir, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // A register-to-register mov has no memory operand to fold.
    static const uint8_t reg_reg[] = {
        0x89, 0xC8,        // mov eax, ecx
        0x0F, 0xC8,        // bswap eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(reg_reg, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // 16-bit pair: MOVBE r16 exists but BSWAP of a 16-bit register is
    // SDM-undefined, so the narrow pair is never matched (width gate).
    static const uint8_t pair16[] = {
        0x66, 0x8B, 0x06,  // mov ax, [rsi]
        0x66, 0x0F, 0xC8,  // bswap ax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(pair16, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // The A1 moffs form loads through a 64-bit absolute address, which
    // MOVBE (modrm-only) cannot encode.
    static const uint8_t moffs[] = {
        0xA1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                           // mov eax, [0x8877665544332211]
        0x0F, 0xC8,        // bswap eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(moffs, "missing MOVBE", 0, X86LINT_EXT_MOVBE);

    // A direct branch onto the BSWAP reaches it without the load.
    static const uint8_t edge_on_bswap[] = {
        0xEB, 0x02,        // jmp +2 (to the bswap)
        0x8B, 0x06,        // mov eax, [rsi]
        0x0F, 0xC8,        // bswap eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_bswap, "missing MOVBE", 0, X86LINT_EXT_MOVBE);
}

// mov rY, rX ; <destructive ALU op> rY, src folds to one EVEX
// new-data-destination op rY, rX, src -- but only when the caller declared
// APX available (-m apx). No liveness gates: each matched op's NDD form
// sets every flag exactly as its legacy twin, and only the destination is
// written, with the identical value. See mov_op_foldable_to_apx_ndd.
static void check_missing_apx_ndd_test(void)
{
    // Canonical fold, 32- and 64-bit, register source.
    static const uint8_t fold32[] = {
        0x89, 0xF8,        // mov eax, edi
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold32, "missing APX NDD", 1, X86LINT_EXT_APX);
    // Without the opt-in the check must not run; nor under the other
    // extension bits (independent, matching their CPUID feature flags).
    ASSERT_FINDINGS(fold32, "missing APX NDD", 0);
    ASSERT_FINDINGS_EXT(fold32, "missing APX NDD", 0,
                        X86LINT_EXT_BMI1 | X86LINT_EXT_BMI2 |
                            X86LINT_EXT_MOVBE);

    static const uint8_t fold64[] = {
        0x4C, 0x89, 0xF8,  // mov rax, r15
        0x4C, 0x29, 0xF0,  // sub rax, r14
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(fold64, "missing APX NDD", 1, X86LINT_EXT_APX);

    // The plain-binary path with a register source (SUB above takes its
    // own case): and ecx, ebx reads neither the copy nor its source.
    static const uint8_t and_reg[] = {
        0x89, 0xF9,        // mov ecx, edi
        0x21, 0xD9,        // and ecx, ebx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(and_reg, "missing APX NDD", 1, X86LINT_EXT_APX);

    // Immediate sources ride the NDD forms unchanged. and rdi, -0x1000 is
    // glibc's page-mask idiom.
    static const uint8_t and_imm[] = {
        0x48, 0x89, 0xC7,                          // mov rdi, rax
        0x48, 0x81, 0xE7, 0x00, 0xF0, 0xFF, 0xFF,  // and rdi, -0x1000
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS_EXT(and_imm, "missing APX NDD", 1, X86LINT_EXT_APX);

    // The accumulator short forms (or eax, imm32: 0D) are the same iclass.
    static const uint8_t or_accum[] = {
        0x89, 0xF0,                    // mov eax, esi
        0x0D, 0x00, 0x00, 0x20, 0x00,  // or eax, 0x200000
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_EXT(or_accum, "missing APX NDD", 1, X86LINT_EXT_APX);

    // ADC reads CF, but the mov between the flag producer and the adc
    // writes no flag, so the NDD form reads the same CF.
    static const uint8_t adc_imm[] = {
        0x4D, 0x89, 0xC8,        // mov r8, r9
        0x49, 0x83, 0xD0, 0x05,  // adc r8, 5
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(adc_imm, "missing APX NDD", 1, X86LINT_EXT_APX);

    // Two-operand IMUL (0F AF) is a plain destructive consumer.
    static const uint8_t imul_two[] = {
        0x48, 0x89, 0xD8,        // mov rax, rbx
        0x48, 0x0F, 0xAF, 0xC1,  // imul rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(imul_two, "missing APX NDD", 1, X86LINT_EXT_APX);
    // The one-operand widening IMUL also parks its operand in the REG0
    // slot, but consumes rax, not the copy: the iform check stops it.
    static const uint8_t imul_one[] = {
        0x48, 0x89, 0xF3,  // mov rbx, rsi
        0x48, 0xF7, 0xEB,  // imul rbx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(imul_one, "missing APX NDD", 0, X86LINT_EXT_APX);

    // Immediate shifts and rotates with a nonzero masked count.
    static const uint8_t shl_imm[] = {
        0x48, 0x89, 0xC1,        // mov rcx, rax
        0x48, 0xC1, 0xE1, 0x04,  // shl rcx, 4
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(shl_imm, "missing APX NDD", 1, X86LINT_EXT_APX);
    static const uint8_t ror_imm[] = {
        0x4D, 0x89, 0xF2,        // mov r10, r14
        0x49, 0xC1, 0xCA, 0x11,  // ror r10, 17
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(ror_imm, "missing APX NDD", 1, X86LINT_EXT_APX);

    // The D1 by-one form decodes as an immediate count of 1 and qualifies.
    // The shift itself is also check_shl_one's finding (add rdx, rdx), so
    // the pair totals two -- assert both categories directly.
    static const uint8_t shl_one[] = {
        0x48, 0x89, 0xCA,  // mov rdx, rcx
        0x48, 0xD1, 0xE2,  // shl rdx (by one)
        0xC3,              // ret
    };
    int total;
    assert(count_findings(shl_one, sizeof(shl_one), "missing APX NDD",
                          &total, X86LINT_EXT_APX) == 1);
    assert(total == 2);
    assert(count_findings(shl_one, sizeof(shl_one), "suboptimal SHL one",
                          &total, X86LINT_EXT_APX) == 1);

    // Zero counts leave the legacy destination -- the copy -- unwritten
    // (the SDM's count-0 carve-out), so the pair is not equal to the NDD
    // form. Raw zero (the shift itself stays check_shift_zero's finding),
    // and 0x20 masked to zero at 32-bit width.
    static const uint8_t shl_zero[] = {
        0x48, 0x89, 0xC8,        // mov rax, rcx
        0x48, 0xC1, 0xE0, 0x00,  // shl rax, 0
        0xC3,                    // ret
    };
    assert(count_findings(shl_zero, sizeof(shl_zero), "missing APX NDD",
                          &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(shl_zero, sizeof(shl_zero),
                          "redundant shift/rotate by zero", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);
    static const uint8_t shl_masked[] = {
        0x89, 0xC8,        // mov eax, ecx
        0xC1, 0xE0, 0x20,  // shl eax, 0x20 (masked count: 0x20 & 31 == 0)
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(shl_masked, "missing APX NDD", 0, X86LINT_EXT_APX);

    // CL counts are missing SHLX territory: under bmi2 the flagless form
    // is the stronger rewrite, and this check never claims the pair.
    static const uint8_t shl_cl[] = {
        0x48, 0x89, 0xD0,  // mov rax, rdx
        0x48, 0xD3, 0xE0,  // shl rax, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(shl_cl, "missing APX NDD", 0, X86LINT_EXT_APX);
    assert(count_findings(shl_cl, sizeof(shl_cl), "missing APX NDD", &total,
                          X86LINT_EXT_APX | X86LINT_EXT_BMI2) == 0);
    ASSERT_FINDINGS_EXT(shl_cl, "missing SHLX/SHRX/SARX", 1,
                        X86LINT_EXT_APX | X86LINT_EXT_BMI2);

    // Unary forms.
    static const uint8_t neg32[] = {
        0x89, 0xDA,        // mov edx, ebx
        0xF7, 0xDA,        // neg edx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(neg32, "missing APX NDD", 1, X86LINT_EXT_APX);
    static const uint8_t not32[] = {
        0x89, 0xD0,        // mov eax, edx
        0xF7, 0xD0,        // not eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(not32, "missing APX NDD", 1, X86LINT_EXT_APX);

    // The BLSI interplay. Under bmi1+apx the full triple is one BLSI
    // finding -- the dispatcher's else arm defers this fold to the 3 -> 1
    // collapse; under apx alone the mov/neg prefix is this finding.
    static const uint8_t blsi_triple[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0xC3,              // ret
    };
    assert(count_findings(blsi_triple, sizeof(blsi_triple), "missing BLSI",
                          &total, X86LINT_EXT_BMI1 | X86LINT_EXT_APX) == 1);
    assert(total == 1);
    assert(count_findings(blsi_triple, sizeof(blsi_triple),
                          "missing APX NDD", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);
    // A merely gate-suppressed BLSI does not claim the site: with CF read
    // downstream the triple is no BLSI, but the mov/neg pair still folds
    // (the NDD neg writes CF exactly as neg does).
    static const uint8_t blsi_gated[] = {
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0x21, 0xF9,        // and ecx, edi
        0x72, 0x00,        // jb +0
        0xC3,              // ret
    };
    assert(count_findings(blsi_gated, sizeof(blsi_gated), "missing BLSI",
                          &total, X86LINT_EXT_BMI1 | X86LINT_EXT_APX) == 0);
    assert(count_findings(blsi_gated, sizeof(blsi_gated), "missing APX NDD",
                          &total, X86LINT_EXT_BMI1 | X86LINT_EXT_APX) == 1);
    assert(total == 2);

    // Memory sources are pure loads the NDD forms take directly.
    static const uint8_t mem_sub[] = {
        0x48, 0x89, 0xC2,  // mov rdx, rax
        0x48, 0x2B, 0x13,  // sub rdx, [rbx]
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_sub, "missing APX NDD", 1, X86LINT_EXT_APX);
    // A memory-source ADD is this fold's, not the LEA fold's: lea cannot
    // load.
    static const uint8_t mem_add[] = {
        0x48, 0x89, 0xC8,  // mov rax, rcx
        0x48, 0x03, 0x07,  // add rax, [rdi]
        0xC3,              // ret
    };
    assert(count_findings(mem_add, sizeof(mem_add), "missing APX NDD",
                          &total, X86LINT_EXT_APX) == 1);
    assert(total == 1);
    // RIP-relative sources pass the address guard.
    static const uint8_t mem_rip[] = {
        0x48, 0x89, 0xD8,                          // mov rax, rbx
        0x48, 0x23, 0x05, 0xF6, 0xFF, 0xFF, 0xFF,  // and rax, [rip-0xa]
        0xC3,                                      // ret
    };
    ASSERT_FINDINGS_EXT(mem_rip, "missing APX NDD", 1, X86LINT_EXT_APX);
    // An address through the mov's source reads the same value in both
    // shapes...
    static const uint8_t addr_src[] = {
        0x48, 0x89, 0xF1,  // mov rcx, rsi
        0x48, 0x2B, 0x0E,  // sub rcx, [rsi]
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(addr_src, "missing APX NDD", 1, X86LINT_EXT_APX);
    // ...but an address through the destination would read the stale
    // pre-copy value in the folded shape.
    static const uint8_t addr_dst[] = {
        0x48, 0x89, 0xF1,  // mov rcx, rsi
        0x48, 0x2B, 0x09,  // sub rcx, [rcx]
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(addr_dst, "missing APX NDD", 0, X86LINT_EXT_APX);
    // Memory destinations: XED reports the register source of
    // and [rax], rcx in the REG0 slot, so the write-back rejection is
    // what stops it.
    static const uint8_t mem_dst[] = {
        0x48, 0x89, 0xF1,  // mov rcx, rsi
        0x48, 0x21, 0x08,  // and [rax], rcx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(mem_dst, "missing APX NDD", 0, X86LINT_EXT_APX);

    // A register source aliasing the destination: the folded op would
    // read the stale pre-copy value. (The sub rax, rax itself stays
    // check_sub_self's finding.)
    static const uint8_t src_alias[] = {
        0x48, 0x89, 0xF0,  // mov rax, rsi
        0x48, 0x29, 0xC0,  // sub rax, rax
        0xC3,              // ret
    };
    assert(count_findings(src_alias, sizeof(src_alias), "missing APX NDD",
                          &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(src_alias, sizeof(src_alias),
                          "suboptimal SUB reg, reg", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);
    // A copy aliasing its own source is no copy (and check_mov_self's
    // finding: the following 32-bit write kills the upper-32 concern).
    static const uint8_t head_alias[] = {
        0x89, 0xC0,        // mov eax, eax
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    assert(count_findings(head_alias, sizeof(head_alias), "missing APX NDD",
                          &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(head_alias, sizeof(head_alias),
                          "redundant MOV reg, reg", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);

    // Width mismatch: the exact-register match rejects EAX vs RAX.
    static const uint8_t width_mix[] = {
        0x48, 0x89, 0xF0,  // mov rax, rsi
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(width_mix, "missing APX NDD", 0, X86LINT_EXT_APX);

    // 16-bit pair: kept out as everywhere in this family.
    static const uint8_t pair16[] = {
        0x66, 0x89, 0xD1,  // mov cx, dx
        0x66, 0x29, 0xD1,  // sub cx, dx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(pair16, "missing APX NDD", 0, X86LINT_EXT_APX);

    // Pairs LEA expresses stay mov_add_foldable_to_lea's finding, which
    // needs no extension: register add, immediate add, immediate sub.
    static const uint8_t lea_add_reg[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xFA,        // add edx, edi
        0xC3,              // ret
    };
    assert(count_findings(lea_add_reg, sizeof(lea_add_reg),
                          "missing APX NDD", &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(lea_add_reg, sizeof(lea_add_reg),
                          "MOV+ADD foldable to LEA", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);
    static const uint8_t lea_add_imm[] = {
        0x89, 0xF2,        // mov edx, esi
        0x83, 0xC2, 0x05,  // add edx, 5
        0xC3,              // ret
    };
    assert(count_findings(lea_add_imm, sizeof(lea_add_imm),
                          "missing APX NDD", &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(lea_add_imm, sizeof(lea_add_imm),
                          "MOV+ADD foldable to LEA", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);
    static const uint8_t lea_sub_imm[] = {
        0x89, 0xC8,        // mov eax, ecx
        0x83, 0xE8, 0x03,  // sub eax, 3
        0xC3,              // ret
    };
    assert(count_findings(lea_sub_imm, sizeof(lea_sub_imm),
                          "missing APX NDD", &total, X86LINT_EXT_APX) == 0);
    assert(count_findings(lea_sub_imm, sizeof(lea_sub_imm),
                          "MOV+ADD foldable to LEA", &total,
                          X86LINT_EXT_APX) == 1);
    assert(total == 1);

    // ...but only while the flags the op writes die (lea writes none).
    // While they live the LEA fold is suppressed and this fold takes the
    // exact complement: the jo reads OF, so these previously unflagged
    // pairs are the NDD fold's -- and stay unflagged at baseline.
    static const uint8_t live_add_reg[] = {
        0x89, 0xF2,        // mov edx, esi
        0x01, 0xFA,        // add edx, edi
        0x70, 0x00,        // jo +0
        0xC3,              // ret
    };
    assert(count_findings(live_add_reg, sizeof(live_add_reg),
                          "missing APX NDD", &total, X86LINT_EXT_APX) == 1);
    assert(count_findings(live_add_reg, sizeof(live_add_reg),
                          "MOV+ADD foldable to LEA", &total,
                          X86LINT_EXT_APX) == 0);
    assert(total == 2);
    ASSERT_FINDINGS_AMONG(live_add_reg, "missing APX NDD", 0, 1);
    static const uint8_t live_add_imm[] = {
        0x89, 0xF2,        // mov edx, esi
        0x83, 0xC2, 0x05,  // add edx, 5
        0x70, 0x00,        // jo +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(live_add_imm, "missing APX NDD", 1, 2,
                          X86LINT_EXT_APX);
    static const uint8_t live_sub_imm[] = {
        0x89, 0xC8,        // mov eax, ecx
        0x83, 0xE8, 0x03,  // sub eax, 3
        0x70, 0x00,        // jo +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(live_sub_imm, "missing APX NDD", 1, 2,
                          X86LINT_EXT_APX);
    // INC divides by the flags it writes -- CF, which it and lea alike
    // leave untouched, plays no part.
    static const uint8_t live_inc[] = {
        0x89, 0xF2,        // mov edx, esi
        0xFF, 0xC2,        // inc edx
        0x70, 0x00,        // jo +0
        0xC3,              // ret
    };
    ASSERT_FINDINGS_AMONG_EXT(live_inc, "missing APX NDD", 1, 2, X86LINT_EXT_APX);

    // A direct branch onto the op reaches it without the copy.
    static const uint8_t edge_on_op[] = {
        0xEB, 0x02,        // jmp +2 (to the neg)
        0x89, 0xF9,        // mov ecx, edi
        0xF7, 0xD9,        // neg ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_op, "missing APX NDD", 0, X86LINT_EXT_APX);

    // ---- The window. Up to APX_NDD_WINDOW - 2 instructions may sit
    // between the copy and its consumer when each proves independence
    // (see apx_ndd_gap_independent); these expectations track the build's
    // window so -DAPX_NDD_WINDOW experiments stay green. The negatives
    // below hold at every window: reads, writes, aliases, and control
    // flow stop the scan regardless of how far it may look.
    const int one_gap = APX_NDD_WINDOW >= 3 ? 1 : 0;
    const int two_gap = APX_NDD_WINDOW >= 4 ? 1 : 0;

    // A flag-writing zero idiom between the pair: flags are free (the
    // mov is flag-transparent), and ECX is neither the copy nor the
    // source.
    static const uint8_t gap_flags[] = {
        0x89, 0xF8,        // mov eax, edi
        0x31, 0xC9,        // xor ecx, ecx
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(gap_flags, "missing APX NDD", one_gap,
                        X86LINT_EXT_APX);

    // A load between: memory is unconstrained, and the loaded ECX could
    // even feed the op -- it holds the same value in both shapes.
    static const uint8_t gap_load[] = {
        0x48, 0x89, 0xC2,  // mov rdx, rax
        0x8B, 0x0B,        // mov ecx, [rbx]
        0x48, 0x29, 0xF2,  // sub rdx, rsi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(gap_load, "missing APX NDD", one_gap,
                        X86LINT_EXT_APX);

    // A store between: both shapes store the same value at the same
    // point.
    static const uint8_t gap_store[] = {
        0x4D, 0x89, 0xF4,        // mov r12, r14
        0x48, 0x89, 0x55, 0xF8,  // mov [rbp-0x8], rdx
        0x49, 0x83, 0xE4, 0x80,  // and r12, -0x80
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(gap_store, "missing APX NDD", one_gap,
                        X86LINT_EXT_APX);

    // Reading the copy stops the scan: it is genuinely used, and the
    // folded shape would hand the TEST a stale value.
    static const uint8_t gap_reads_copy[] = {
        0x89, 0xF9,        // mov ecx, edi
        0x85, 0xC9,        // test ecx, ecx
        0x29, 0xF1,        // sub ecx, esi
        0xC3,              // ret
    };
    // The test itself is a correct "dead compare": nothing reads the flags
    // it sets, which is a second finding here and not this check's.
    ASSERT_FINDINGS_AMONG_EXT(gap_reads_copy, "missing APX NDD", 0, 1,
                              X86LINT_EXT_APX);

    // Writing the copy stops the scan for the first mov, whose copy dies
    // unread -- and the second mov IS the pair: exactly one finding at
    // any window.
    static const uint8_t gap_writes_copy[] = {
        0x89, 0xF9,        // mov ecx, edi
        0x89, 0xD9,        // mov ecx, ebx
        0x29, 0xF1,        // sub ecx, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(gap_writes_copy, "missing APX NDD", 1,
                        X86LINT_EXT_APX);

    // Writing the source stops it: the folded op would read the source
    // after the overwrite, where the original captured it at the mov.
    static const uint8_t gap_writes_src[] = {
        0x89, 0xF9,        // mov ecx, edi
        0x89, 0xD7,        // mov edi, edx
        0x29, 0xF1,        // sub ecx, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(gap_writes_src, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // A partial-register alias is still the copy: SHR CL, 5 writes CL
    // inside ECX. (0x7 is inert for the immediate-family checks.)
    static const uint8_t gap_partial_alias[] = {
        0x89, 0xC1,        // mov ecx, eax
        0xC0, 0xE9, 0x05,  // shr cl, 5
        0x83, 0xE1, 0x07,  // and ecx, 7
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(gap_partial_alias, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // Control flow stops the scan: a call conservatively reads and
    // writes everything.
    static const uint8_t gap_call[] = {
        0x89, 0xF8,                    // mov eax, edi
        0xE8, 0x00, 0x00, 0x00, 0x00,  // call +0
        0x29, 0xF0,                    // sub eax, esi
        0xC3,                          // ret
    };
    ASSERT_FINDINGS_EXT(gap_call, "missing APX NDD", 0, X86LINT_EXT_APX);

    // A direct branch onto the looked-through instruction reaches code
    // that expects the copy done: the widened suppression span covers
    // every slot, not just the op.
    static const uint8_t edge_on_gap[] = {
        0xEB, 0x02,        // jmp +2 (to the xor)
        0x89, 0xF8,        // mov eax, edi
        0x31, 0xC9,        // xor ecx, ecx
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_gap, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // The window is bounded by the constant: two independent
    // instructions between the pair need APX_NDD_WINDOW >= 4.
    static const uint8_t two_gaps[] = {
        0x89, 0xF8,        // mov eax, edi
        0x31, 0xC9,        // xor ecx, ecx
        0x31, 0xD2,        // xor edx, edx
        0x29, 0xF0,        // sub eax, esi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(two_gaps, "missing APX NDD", two_gap,
                        X86LINT_EXT_APX);

    // ---- CMOVcc consumers: the pair is a select, rY = cc ? rZ : rX,
    // and the NDD promotion selects the same way -- exactly, since the
    // 32-bit forms zero-extend on a false condition in both shapes and
    // both read the same flags.
    static const uint8_t cmov_reg32[] = {
        0x89, 0xF8,        // mov eax, edi
        0x0F, 0x44, 0xC2,  // cmovz eax, edx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(cmov_reg32, "missing APX NDD", 1, X86LINT_EXT_APX);
    ASSERT_FINDINGS(cmov_reg32, "missing APX NDD", 0);
    static const uint8_t cmov_reg64[] = {
        0x48, 0x89, 0xF8,        // mov rax, rdi
        0x48, 0x0F, 0x45, 0xC1,  // cmovnz rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(cmov_reg64, "missing APX NDD", 1, X86LINT_EXT_APX);
    // A memory taken-value loads unconditionally in both shapes.
    static const uint8_t cmov_mem_src[] = {
        0x48, 0x89, 0xF8,        // mov rax, rdi
        0x48, 0x0F, 0x44, 0x03,  // cmovz rax, [rbx]
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(cmov_mem_src, "missing APX NDD", 1,
                        X86LINT_EXT_APX);
    // Behind a load head the inverse condition code puts the loaded
    // default in the selectable slot: cc ? rcx : [rdi] is the inverted
    // cmov of ([rdi], rcx).
    static const uint8_t cmov_load_head[] = {
        0x48, 0x8B, 0x07,        // mov rax, [rdi]
        0x48, 0x0F, 0x44, 0xC1,  // cmovz rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(cmov_load_head, "missing APX NDD", 1,
                        X86LINT_EXT_APX);
    // A flag-writing gap changes what the cmov reads in both shapes
    // alike; the fold still stands.
    static const uint8_t cmov_gap[] = {
        0x89, 0xF8,        // mov eax, edi
        0x31, 0xD2,        // xor edx, edx
        0x0F, 0x44, 0xC1,  // cmovz eax, ecx
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(cmov_gap, "missing APX NDD", one_gap,
                        X86LINT_EXT_APX);
    // The usual rejections carry over: a source aliasing the destination,
    // and an address through it.
    static const uint8_t cmov_src_alias[] = {
        0x89, 0xF8,        // mov eax, edi
        0x0F, 0x44, 0xC0,  // cmovz eax, eax
        0xC3,              // ret
    };
    // The aliasing spelling is also a genuine redundant same-register CMOV,
    // which is the other finding this fixture carries.
    ASSERT_FINDINGS_AMONG_EXT(cmov_src_alias, "missing APX NDD", 0, 1,
                              X86LINT_EXT_APX);
    static const uint8_t cmov_addr_dst[] = {
        0x48, 0x89, 0xF1,        // mov rcx, rsi
        0x48, 0x0F, 0x44, 0x09,  // cmovz rcx, [rcx]
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(cmov_addr_dst, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // ---- Load heads: mov rY, [mem] ; op rY, src folds to the NDD form
    // with the load as its memory source, op rY, [mem], src.

    // The dominant shape: a loaded value on the left of a non-commutative
    // op has no legacy single-instruction form. 32- and 64-bit.
    static const uint8_t load_sub32[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x29, 0xF8,        // sub eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_sub32, "missing APX NDD", 1, X86LINT_EXT_APX);
    ASSERT_FINDINGS(load_sub32, "missing APX NDD", 0);
    static const uint8_t load_sub64[] = {
        0x48, 0x8B, 0x03,  // mov rax, [rbx]
        0x48, 0x29, 0xF8,  // sub rax, rdi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_sub64, "missing APX NDD", 1, X86LINT_EXT_APX);

    // Load-then-mask, the other common idiom (and [mem], imm writes
    // memory, so getting the masked value into a register forces the
    // pair).
    static const uint8_t load_and_imm[] = {
        0x48, 0x8B, 0x07,        // mov rax, [rdi]
        0x48, 0x83, 0xE0, 0xF0,  // and rax, -16
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(load_and_imm, "missing APX NDD", 1,
                        X86LINT_EXT_APX);
    // Load-then-shift (bitfield extraction).
    static const uint8_t load_shr[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0xC1, 0xE8, 0x05,  // shr eax, 5
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_shr, "missing APX NDD", 1, X86LINT_EXT_APX);

    // Behind a load head, ADD and INC belong to this fold -- the LEA
    // fold's head is register-to-register, so there is no division of
    // labor to respect.
    static const uint8_t load_add_reg[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x01, 0xF8,        // add eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_add_reg, "missing APX NDD", 1,
                        X86LINT_EXT_APX);
    static const uint8_t load_inc[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0xFF, 0xC0,        // inc eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_inc, "missing APX NDD", 1, X86LINT_EXT_APX);

    // NEG of a loaded value, and the two-operand IMUL (commutative, so
    // the memory source rides in the NDD form's second slot).
    static const uint8_t load_neg[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0xF7, 0xD8,        // neg eax
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_neg, "missing APX NDD", 1, X86LINT_EXT_APX);
    static const uint8_t load_imul[] = {
        0x48, 0x8B, 0x03,        // mov rax, [rbx]
        0x48, 0x0F, 0xAF, 0xC1,  // imul rax, rcx
        0xC3,                    // ret
    };
    ASSERT_FINDINGS_EXT(load_imul, "missing APX NDD", 1, X86LINT_EXT_APX);

    // An address through the destination reads the pre-load value in
    // both shapes (cf. the MOVBE fold's base==dest case).
    static const uint8_t load_base_dst[] = {
        0x48, 0x8B, 0x00,  // mov rax, [rax]
        0x48, 0x29, 0xF8,  // sub rax, rdi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_base_dst, "missing APX NDD", 1,
                        X86LINT_EXT_APX);

    // No NDD form carries two memory operands.
    static const uint8_t load_op_mem[] = {
        0x48, 0x8B, 0x03,  // mov rax, [rbx]
        0x48, 0x2B, 0x07,  // sub rax, [rdi]
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_op_mem, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // Load-headed pairs must be adjacent: across a gap the fold would
    // reorder the access and its fault against the gap's effects.
    static const uint8_t load_gap[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x31, 0xC9,        // xor ecx, ecx
        0x29, 0xF8,        // sub eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_gap, "missing APX NDD", 0, X86LINT_EXT_APX);

    // The A1 moffs form loads through a 64-bit absolute address, which
    // no EVEX form re-encodes (cf. the MOVBE fold).
    static const uint8_t load_moffs[] = {
        0xA1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                           // mov eax, [0x8877665544332211]
        0x29, 0xF8,        // sub eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_moffs, "missing APX NDD", 0, X86LINT_EXT_APX);

    // A store head is not a copy.
    static const uint8_t store_head[] = {
        0x89, 0x06,        // mov [rsi], eax
        0x29, 0xF8,        // sub eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(store_head, "missing APX NDD", 0, X86LINT_EXT_APX);

    // 16-bit pair: kept out as everywhere in this family.
    static const uint8_t load_pair16[] = {
        0x66, 0x8B, 0x06,  // mov ax, [rsi]
        0x66, 0x29, 0xF8,  // sub ax, di
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(load_pair16, "missing APX NDD", 0,
                        X86LINT_EXT_APX);

    // The op's register source must not alias the destination, load
    // heads included (sub eax, eax after the load is not [mem] - [mem]).
    static const uint8_t load_src_alias[] = {
        0x8B, 0x06,        // mov eax, [rsi]
        0x29, 0xC0,        // sub eax, eax
        0xC3,              // ret
    };
    assert(count_findings(load_src_alias, sizeof(load_src_alias),
                          "missing APX NDD", &total, X86LINT_EXT_APX) == 0);

    // A direct branch onto the op reaches it without the load.
    static const uint8_t edge_on_load_op[] = {
        0xEB, 0x02,        // jmp +2 (to the sub)
        0x8B, 0x06,        // mov eax, [rsi]
        0x29, 0xF8,        // sub eax, edi
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_load_op, "missing APX NDD", 0,
                        X86LINT_EXT_APX);
}

// setcc X ; movzx of X into its own 32/64-bit parent: under -m apx the
// pair is one zero-upper setcc (setzu.cc, EVEX ND=1), which writes the 0/1
// result zero-extended to 64 bits itself -- an exact fold where the
// baseline finding is advisory. One matcher serves both: the dispatcher
// reports missing APX SETZU with the extension and the suboptimal SETcc
// zero-extension advisory without it, never both. See
// setcc_movzx_zero_extend.
static void check_missing_apx_setzu_test(void)
{
    // The canonical pair. Under -m apx: the exact fold and only it; the
    // total of 1 pins that the advisory does not co-fire. Without the
    // extension, and under the unrelated extension bits, the advisory.
    static const uint8_t pair32[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x0F, 0xB6, 0xC0,  // movzx eax, al
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(pair32, "missing APX SETZU", 1, X86LINT_EXT_APX);
    ASSERT_FINDINGS_CLASSES(pair32, "suboptimal SETcc zero-extension", 1);
    // Unrelated extension bits leave the advisory in place -- only APX
    // turns the pair into a verified rewrite -- and it is opt-in either way.
    {
        int total;
        assert(count_findings_full(pair32, sizeof(pair32),
            "suboptimal SETcc zero-extension", &total,
            X86LINT_EXT_BMI1 | X86LINT_EXT_BMI2 | X86LINT_EXT_MOVBE,
            X86LINT_TARGET_GENERIC, X86LINT_CLASS_ADVISORY) == 1);
    }

    // The 64-bit widening form folds the same way (SETZU zero-extends to
    // 64 bits regardless); the movzx's REX.W is separately the unneeded-
    // REX finding, which keeps firing -- it concerns the pair's encoding,
    // not its replacement.
    static const uint8_t pair64[] = {
        0x0F, 0x94, 0xC0,        // setz al
        0x48, 0x0F, 0xB6, 0xC0,  // movzx rax, al
        0xC3,                    // ret
    };
    int total;
    assert(count_findings(pair64, sizeof(pair64), "missing APX SETZU",
                          &total, X86LINT_EXT_APX) == 1);
    assert(count_findings(pair64, sizeof(pair64), "unneeded REX prefix",
                          &total, X86LINT_EXT_APX) == 1);
    assert(total == 2);

    // Condition- and register-generic: every cc has a zero-upper form.
    static const uint8_t pair_ne[] = {
        0x0F, 0x95, 0xC1,  // setnz cl
        0x0F, 0xB6, 0xC9,  // movzx ecx, cl
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(pair_ne, "missing APX SETZU", 1, X86LINT_EXT_APX);

    // Widening into a different register is a real move, not the idiom
    // (the byte result stays live): no finding in either mode.
    static const uint8_t wrong_reg[] = {
        0x0F, 0x94, 0xC0,  // setz al
        0x0F, 0xB6, 0xC8,  // movzx ecx, al
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(wrong_reg, "missing APX SETZU", 0, X86LINT_EXT_APX);

    // A direct branch onto the movzx reaches it without the setcc.
    static const uint8_t edge_on_movzx[] = {
        0xEB, 0x03,        // jmp +3 (to the movzx)
        0x0F, 0x94, 0xC0,  // setz al
        0x0F, 0xB6, 0xC0,  // movzx eax, al
        0xC3,              // ret
    };
    ASSERT_FINDINGS_EXT(edge_on_movzx, "missing APX SETZU", 0,
                        X86LINT_EXT_APX);
}

// An undecodable byte (executable sections routinely embed data) must not
// abort the scan: linear sweep skips one byte, resyncs, and still flags the
// instruction that follows. 0x06 (push es) is illegal in 64-bit mode.
static void check_endbr64_target_test(void)
{
    static const uint8_t inst[] = {
        0xf3, 0x0f, 0x1e, 0xfa,        // endbr64
        0x90,                          // nop
        0xf3, 0x0f, 0x1e, 0xfb,        // endbr32 (not a 64-bit landing pad)
        0x66, 0xf3, 0x0f, 0x1e, 0xfa,  // endbr64 under a redundant prefix
    };

    assert(check_endbr64_target(inst, sizeof(inst), 0));    // the landing pad
    assert(!check_endbr64_target(inst, sizeof(inst), 4));   // nop
    assert(!check_endbr64_target(inst, sizeof(inst), 1));   // mid-instruction
    assert(!check_endbr64_target(inst, sizeof(inst), 5));   // endbr32
    // Prefixed variants still decode -- and land -- as ENDBR64; the tracker
    // matches the instruction, not the canonical four bytes.
    assert(check_endbr64_target(inst, sizeof(inst), 9));
    // Out of range, at the end, and truncated: no pad, not a crash.
    assert(!check_endbr64_target(inst, sizeof(inst), sizeof(inst)));
    assert(!check_endbr64_target(inst, sizeof(inst), 1000));
    assert(!check_endbr64_target(inst, 3, 0));              // cut mid-pattern
}

static void check_decode_resync_test(void)
{
    static const uint8_t inst[] = {
        0x90,                          // nop (decodes, no finding)
        0x06,                          // (bad) push es -- undecodable
        0x68, 0x01, 0x00, 0x00, 0x00,  // push 0x1 (oversized immediate)
    };

    x86lint_summary *summary = x86lint_summary_create();
    assert(summary != NULL);
    int findings = check_instructions(inst, sizeof(inst), 0, false, summary,
        0, X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL);
    assert(findings == 1);                              // not -1; scan continued
    assert(x86lint_summary_skipped(summary) == 1);      // the one bad byte
    assert(x86lint_summary_instructions(summary) == 2); // nop + push, not the byte
    x86lint_summary_destroy(summary);
}

static void summary_functions_test(void)
{
    // Two findings at offsets 0 and 7, one instruction between them, so
    // with the scan based at 0x1000 the finding addresses are 0x1000
    // (inside f1), and 0x1007 (past f2's end: outside every range).
    static const uint8_t inst[] = {
        0x68, 0x01, 0x00, 0x00, 0x00,  // push 0x1 (oversized immediate)
        0x87, 0xc8,                    // xchg eax, ecx (oversized XCHG)
        0x87, 0xc8,                    // xchg eax, ecx (oversized XCHG)
    };
    static const x86lint_func_range funcs[] = {
        {0x1000, 0x1005, "f1"},
        {0x1005, 0x1007, "f2"},
    };

    x86lint_summary *summary = x86lint_summary_create();
    assert(summary != NULL);
    x86lint_summary_set_functions(summary, funcs, 2);
    int findings = check_instructions(inst, sizeof(inst), 0x1000, false,
        summary, 0, X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL);
    assert(findings == 3);
    assert(x86lint_summary_function_findings(summary, 0) == 1);
    assert(x86lint_summary_function_findings(summary, 1) == 1);
    assert(x86lint_summary_function_findings(summary, 2) == 0);  // range check
    x86lint_summary_destroy(summary);

    // Without a table the accessor reads zero and scans are unaffected.
    summary = x86lint_summary_create();
    assert(summary != NULL);
    assert(check_instructions(inst, sizeof(inst), 0x1000, false, summary,
        0, X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL) == 3);
    assert(x86lint_summary_function_findings(summary, 0) == 0);
    x86lint_summary_destroy(summary);

    // NULL summary still tolerated with attribution in the code path.
    assert(check_instructions(inst, sizeof(inst), 0x1000, false, NULL,
        0, X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL) == 3);
}

// Records the per-finding callback's arguments so the test can assert on
// the whole stream a scan produced.
struct finding_log {
    size_t count;
    uint64_t vaddr[8];
    const char *name[8];
    uint8_t first_byte[8];
    unsigned length[8];
};

static void finding_log_cb(void *ctx, const char *name, uint64_t vaddr,
                           const xed_decoded_inst_t *xedd,
                           const uint8_t *bytes, const uint64_t *partners,
                           size_t npartners)
{
    (void) partners;
    (void) npartners;
    struct finding_log *log = ctx;
    assert(log->count < sizeof(log->vaddr) / sizeof(log->vaddr[0]));
    log->vaddr[log->count] = vaddr;
    log->name[log->count] = name;
    log->first_byte[log->count] = bytes[0];
    log->length[log->count] = xed_decoded_inst_get_length(xedd);
    log->count++;
}

static void finding_callback_test(void)
{
    // summary_functions_test's pattern: three findings, one each at offsets
    // 0, 5 and 7 of the buffer.
    static const uint8_t inst[] = {
        0x68, 0x01, 0x00, 0x00, 0x00,  // push 0x1 (oversized immediate)
        0x87, 0xc8,                    // xchg eax, ecx (oversized XCHG)
        0x87, 0xc8,                    // xchg eax, ecx (oversized XCHG)
    };

    // The callback needs neither a summary nor verbose; here it is the whole
    // report.
    struct finding_log log = {0};
    int findings = check_instructions(inst, sizeof(inst), 0x1000, false, NULL,
        0, X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, finding_log_cb, &log);
    assert(findings == 3);
    assert(log.count == 3);

    // Addresses are absolute -- the scan's vaddr plus the finding's offset --
    // which is what makes them joinable against a profile keyed by address.
    assert(log.vaddr[0] == 0x1000);
    assert(log.vaddr[1] == 0x1005);
    assert(log.vaddr[2] == 0x1007);

    // bytes and xedd describe the instruction the finding names, not the
    // buffer it was found in.
    assert(log.first_byte[0] == 0x68 && log.length[0] == 5);
    assert(log.first_byte[1] == 0x87 && log.length[1] == 2);
    assert(log.first_byte[2] == 0x87 && log.length[2] == 2);

    // The name is the check table's own literal -- the same pointer the
    // summary tallies under -- so identity compares as well as strcmp.
    assert(strcmp(log.name[0], "oversized immediate") == 0);
    assert(strcmp(log.name[1], "oversized XCHG encoding") == 0);
    assert(log.name[1] == log.name[2]);

    // Callback and summary are independent sinks: both see every finding.
    x86lint_summary *summary = x86lint_summary_create();
    assert(summary != NULL);
    struct finding_log both = {0};
    assert(check_instructions(inst, sizeof(inst), 0x1000, false, summary, 0,
        X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, finding_log_cb, &both) == 3);
    assert(both.count == 3);
    x86lint_summary_destroy(summary);

    // A NULL callback leaves the scan exactly as it was.
    assert(check_instructions(inst, sizeof(inst), 0x1000, false, NULL, 0,
        X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL) == 3);
}

// Scan `fixture` with every class enabled and assert that `name` was
// reported once, at offset `at`, with exactly the partners listed after it
// (offsets, increasing; none for a single-instruction finding).
#define ASSERT_PARTNERS(fixture, name, at, ...) \
    assert_partners(fixture, sizeof(fixture), name, at, \
                    (const long[]){__VA_ARGS__ __VA_OPT__(,) -1}, __LINE__)

static void assert_partners(const uint8_t *inst, size_t len, const char *name,
                            uint64_t at, const long *want, int line)
{
    int total;
    int count = count_findings_all_classes(inst, len, name, &total, 0);
    if (count != 1) {
        fprintf(stderr, "%s:%d: %d \"%s\" findings, not 1\n", __FILE__,
                line, count, name);
    }
    assert(count == 1);
    size_t k = 0;
    while (k < logged.n && strcmp(logged.name[k], name) != 0) {
        ++k;
    }
    assert(k < logged.n);
    bool ok = logged.vaddr[k] == at;
    size_t n = 0;
    while (want[n] >= 0) {
        ok = ok && n < logged.npartners[k] &&
            logged.partners[k][n] == (uint64_t) want[n];
        ++n;
    }
    ok = ok && n == logged.npartners[k];
    if (!ok) {
        fprintf(stderr, "%s:%d: \"%s\" at %lu with partners", __FILE__, line,
                name, (unsigned long) logged.vaddr[k]);
        for (size_t j = 0; j < logged.npartners[k]; ++j) {
            fprintf(stderr, " %lu", (unsigned long) logged.partners[k][j]);
        }
        fprintf(stderr, "\n");
    }
    assert(ok);
}

// Each shape of window reports the rest of itself: the adjacent partner of
// a pair, a fixed run, the readers a compare rewrite re-spells, the
// earlier access a frame or constant claim rests on, the producer of a
// finding reported further down, and the predecessor a backward check
// leans on. A single-instruction finding has none.
static void finding_partners_test(void)
{
    static const uint8_t push_imm[] = {
        0x68, 0x01, 0x00, 0x00, 0x00,  // push 0x1
    };
    ASSERT_PARTNERS(push_imm, "oversized immediate", 0);

    static const uint8_t lea_fold[] = {
        0x48, 0x8D, 0x04, 0xB7,  // 0: lea rax, [rdi+rsi*4]
        0x48, 0x8B, 0x00,        // 4: mov rax, [rax]
    };
    ASSERT_PARTNERS(lea_fold, "LEA foldable into memory", 0, 4);

    // Reported at the extension, the producer before it.
    static const uint8_t shr_movzx[] = {
        0xC1, 0xEA, 0x18,  // 0: shr edx, 24
        0x0F, 0xB6, 0xD2,  // 3: movzx edx, dl
        0xC3,              // ret
    };
    ASSERT_PARTNERS(shr_movzx, "redundant zero-extension", 3, 0);

    // Reported at the AND, the load before it.
    static const uint8_t movzx_and[] = {
        0x0F, 0xB7, 0x07,              // 0: movzx eax, word [rdi]
        0x25, 0xFE, 0xFF, 0x00, 0x00,  // 3: and eax, 0xfffe
        0xC3,                          // ret
    };
    ASSERT_PARTNERS(movzx_and, "oversized AND mask", 3, 0);

    static const uint8_t cas_or[] = {
        0x8B, 0x07,                    // 0: mov eax, [rdi]
        0x89, 0xC1,                    // 2: L: mov ecx, eax
        0x83, 0xC9, 0x01,              // 4: or ecx, 1
        0xF0, 0x0F, 0xB1, 0x0F,        // 7: lock cmpxchg [rdi], ecx
        0x75, 0xF5,                    // 11: jne L
        0x89, 0xD0,                    // mov eax, edx
        0x89, 0xD1,                    // mov ecx, edx
        0xC3,                          // ret
    };
    ASSERT_PARTNERS(cas_or, "CAS loop foldable into LOCK op", 2, 4, 7, 11);

    static const uint8_t split[] = {
        0x39, 0xD8,  // 0: cmp eax, ebx
        0x89, 0xF2,  // 2: mov edx, esi
        0x74, 0x01,  // 4: jz +1
        0xC3,        // ret
        0xC3,        // ret
    };
    ASSERT_PARTNERS(split, "split compare/branch pair", 0, 2, 4);

    // Both readers change their condition.
    static const uint8_t be_two[] = {
        0x4C, 0x39, 0xEB,                    // 0: cmp rbx, r13
        0x49, 0x0F, 0x47, 0xDD,              // 3: cmova rbx, r13
        0x0F, 0x97, 0xC0,                    // 7: seta al
        0xC3,
    };
    ASSERT_PARTNERS(be_two, "suboptimal BE/A compare", 0, 3, 7);

    static const uint8_t add_cmp[] = {
        0x48, 0x83, 0xC0, 0x02,              // 0: add rax, 2
        0x48, 0x83, 0xF8, 0x02,              // 4: cmp rax, 2
        0x73, 0x02,                          // 8: jae 12
        0x31, 0xC0,                          // 10: xor eax, eax
        0xC3,
    };
    ASSERT_PARTNERS(add_cmp, "redundant CMP after ADD", 4, 0, 8);

    static const uint8_t shr_sar[] = {
        0x48, 0xC1, 0xEB, 0x2F,              // 0: shr rbx, 47
        0x81, 0xFB, 0xFC, 0xFF, 0x01, 0x00,  // 4: cmp ebx, 0x1fffc
        0x75, 0x06,                          // jne +6
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
        0xBB, 0x01, 0x00, 0x00, 0x00,        // mov ebx, 1
        0xC3,                                // ret
    };
    ASSERT_PARTNERS(shr_sar, "oversized CMP after SHR", 0, 4);

    // The reader re-spelled; the MOV that kills ecx afterwards is not.
    static const uint8_t copy[] = {
        0x89, 0xD1,        // 0: mov ecx, edx
        0x85, 0xC9,        // 2: test ecx, ecx
        0x89, 0xD1,        // 4: mov ecx, edx
    };
    ASSERT_PARTNERS(copy, "MOV copy foldable", 0, 2);

    // Reported at the TEST: the zeroing before it, the branch it decides.
    static const uint8_t zeroed[] = {
        0x31, 0xC9,              // 0: xor ecx, ecx
        0x48, 0x85, 0xC9,        // 2: test rcx, rcx
        0x74, 0x01,              // 5: je +1
        0xC3, 0xC3,              // ret ; ret
    };
    ASSERT_PARTNERS(zeroed, "constant condition after zeroing", 2, 0, 5);

    static const uint8_t reload[] = {
        0x48, 0x8B, 0x44, 0x24, 0x08,  // 0: mov rax, [rsp+8]
        0x48, 0x89, 0xD1,              // 5: mov rcx, rdx
        0x48, 0x8B, 0x5C, 0x24, 0x08,  // 8: mov rbx, [rsp+8]
        0xC3,                          // ret
    };
    ASSERT_PARTNERS(reload, "redundant reload", 8, 0);

    // Reported at the earlier store, the one that goes; the overwrite is
    // its partner.
    static const uint8_t dead[] = {
        0x48, 0x89, 0x44, 0x24, 0x08,  // 0: mov [rsp+8], rax
        0x48, 0x89, 0xD1,              // 5: mov rcx, rdx
        0x48, 0x89, 0x5C, 0x24, 0x08,  // 8: mov [rsp+8], rbx
        0xC3,                          // ret
    };
    ASSERT_PARTNERS(dead, "dead store to a frame slot", 0, 8);

    static const uint8_t constant[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,  // 0: mov eax, 1
        0x89, 0xD1,                    // 5: mov ecx, edx
        0xB8, 0x01, 0x00, 0x00, 0x00,  // 7: mov eax, 1
        0xC3,                          // ret
    };
    ASSERT_PARTNERS(constant, "redundant MOV constant", 7, 0);

    static const uint8_t reext[] = {
        0x0F, 0xB6, 0x06,        // 0: movzx eax, byte [rsi]
        0x0F, 0xB6, 0xC0,        // 3: movzx eax, al
        0xC3,                    // ret
    };
    ASSERT_PARTNERS(reext, "redundant re-extension", 3, 0);

    // A table row: alone where the upper half is dead, with the
    // predecessor where only its zero-extension admits the deletion (at
    // the end of the buffer, or before a RET, which may return RAX).
    static const uint8_t movself_dead[] = {
        0x89, 0xC0,        // 0: mov eax, eax
        0x89, 0xC8,        // 2: mov eax, ecx
    };
    ASSERT_PARTNERS(movself_dead, "redundant MOV reg, reg", 0);
    static const uint8_t movself_escape[] = {
        0x0F, 0xB6, 0xC3,  // 0: movzx eax, bl
        0x89, 0xC0,        // 3: mov eax, eax
    };
    ASSERT_PARTNERS(movself_escape, "redundant MOV reg, reg", 3, 0);

    // Every store the load spans.
    static const uint8_t stall[] = {
        0xF2, 0x0F, 0x11, 0x44, 0x24, 0xE8,  // 0: movsd [rsp-24], xmm0
        0xF2, 0x0F, 0x11, 0x4C, 0x24, 0xF0,  // 6: movsd [rsp-16], xmm1
        0x0F, 0x10, 0x44, 0x24, 0xE8,        // 12: movups xmm0, [rsp-24]
        0xC3,
    };
    ASSERT_PARTNERS(stall, "store-forwarding stall", 12, 0, 6);
}

static void census_test(void)
{
    x86lint_census *census = x86lint_census_create();
    assert(census != NULL);
    static const uint8_t code[] = {
        0x89, 0xc0,                          // mov eax, eax (baseline)
        0xf3, 0x0f, 0xb8, 0xc0,              // popcnt eax, eax (v2)
        0xc5, 0xf8, 0x58, 0xc0,              // vaddps xmm0, xmm0, xmm0 (v3 AVX)
        0xc5, 0xfd, 0xfc, 0xc0,              // vpaddb ymm0, ymm0, ymm0 (v3 AVX2)
        0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0,  // vaddps zmm0, zmm0, zmm0 (v4 AVX512F)
        0x66, 0x0f, 0x38, 0xdc, 0xc1,        // aesenc xmm0, xmm1 (outside the levels)
    };
    x86lint_census_scan(census, code, sizeof(code), 0x1000);
    assert(x86lint_census_instructions(census) == 6);
    assert(x86lint_census_skipped(census) == 0);
    assert(x86lint_census_level_count(census, 1) == 1);
    assert(x86lint_census_level_count(census, 2) == 1);
    assert(x86lint_census_level_count(census, 3) == 2);
    assert(x86lint_census_level_count(census, 4) == 1);
    assert(x86lint_census_level_count(census, 0) == 1);
    assert(x86lint_census_highest_level(census) == 4);
    assert(x86lint_census_x87_count(census, X86LINT_X87_OTHER) == 0);
    x86lint_census_destroy(census);

    // The x87 annotation splits per instruction: control/env, 80-bit
    // memory operands, bare-stack "other". FISTTP (isa-set SSE3X87)
    // counts at v2 in the ladder AND joins the x87 line.
    census = x86lint_census_create();
    assert(census != NULL);
    static const uint8_t x87[] = {
        0xd9, 0x28,  // fldcw [rax] (control/env)
        0xdb, 0x28,  // fld tbyte ptr [rax] (80-bit)
        0xde, 0xc1,  // faddp st(1), st (other)
        0xdb, 0x08,  // fisttp dword ptr [rax] (v2 + other)
    };
    x86lint_census_scan(census, x87, sizeof(x87), 0x3000);
    assert(x86lint_census_instructions(census) == 4);
    assert(x86lint_census_x87_count(census, X86LINT_X87_CONTROL) == 1);
    assert(x86lint_census_x87_count(census, X86LINT_X87_EIGHTY_BIT) == 1);
    assert(x86lint_census_x87_count(census, X86LINT_X87_OTHER) == 2);
    assert(x86lint_census_level_count(census, 1) == 3);
    assert(x86lint_census_level_count(census, 2) == 1);
    assert(x86lint_census_highest_level(census) == 2);
    // Without evidence installed nothing is labeled.
    assert(x86lint_census_level_unevidenced(census, 1) == 0);
    assert(x86lint_census_level_unevidenced(census, 2) == 0);
    x86lint_census_destroy(census);

    // Evidence labeling: a range covering only the first two
    // instructions leaves faddp (level 1) and fisttp (level 2)
    // unevidenced. Labeling happens at scan time, so the evidence is
    // installed first.
    census = x86lint_census_create();
    assert(census != NULL);
    static const x86lint_evidence_range evidence[] = {{0x3000, 0x3004}};
    x86lint_census_set_evidence(census, evidence, 1);
    x86lint_census_scan(census, x87, sizeof(x87), 0x3000);
    assert(x86lint_census_level_count(census, 1) == 3);
    assert(x86lint_census_level_unevidenced(census, 1) == 1);
    assert(x86lint_census_level_unevidenced(census, 2) == 1);
    assert(x86lint_census_level_unevidenced(census, 0) == 0);
    x86lint_census_destroy(census);

    // Undecodable bytes resync one at a time and tally as skipped, and a
    // census that decoded nothing reports the baseline level.
    census = x86lint_census_create();
    assert(census != NULL);
    static const uint8_t junk[] = {0x62, 0x00};  // truncated EVEX prefix
    x86lint_census_scan(census, junk, sizeof(junk), 0);
    assert(x86lint_census_instructions(census) == 0);
    assert(x86lint_census_skipped(census) == 2);
    assert(x86lint_census_highest_level(census) == 1);

    // Tallies accumulate across scans, as the driver's section loop relies
    // on.
    static const uint8_t lzcnt[] = {0xf3, 0x0f, 0xbd, 0xc0};  // lzcnt eax, eax (v3)
    x86lint_census_scan(census, lzcnt, sizeof(lzcnt), 0x2000);
    assert(x86lint_census_instructions(census) == 1);
    assert(x86lint_census_level_count(census, 3) == 1);
    assert(x86lint_census_highest_level(census) == 3);
    x86lint_census_destroy(census);

    // NULL is accepted everywhere.
    x86lint_census_scan(NULL, code, sizeof(code), 0);
    assert(x86lint_census_instructions(NULL) == 0);
    assert(x86lint_census_skipped(NULL) == 0);
    assert(x86lint_census_level_count(NULL, 3) == 0);
    assert(x86lint_census_x87_count(NULL, X86LINT_X87_CONTROL) == 0);
    assert(x86lint_census_level_unevidenced(NULL, 1) == 0);
    x86lint_census_set_evidence(NULL, NULL, 0);
    assert(x86lint_census_highest_level(NULL) == 1);
    x86lint_census_destroy(NULL);
}

static void offsets_test(void)
{
    // Three blocks, each ending in RET.
    //
    // RDI: fields at 0xc8, 0xd0 and 0xd8 beside 0x10 and 0, 13 bytes of
    // displacement. A bias in 89..127 brings all five within a disp8, five
    // bytes, for a four-byte LEA: 4 saved, three disp32 shortened. RDI is
    // dead at the RET, so the basic-block bound restores nothing.
    //
    // RBX: six fields at 0x100..0x128, 24 bytes. A bias of 0x100 makes
    // them 0 + 5 bytes for a seven-byte LEA: 12 saved. RBX is callee-saved,
    // so the basic-block bound restores it at the RET with a second LEA: 5.
    //
    // RSI: three fields at 0x200..0x210, 12 bytes, 2 after a bias of 0x200
    // and a seven-byte LEA: 3 saved. MOV RDI, RSI reads the pointer, so the
    // basic-block bound refuses it. The RSP, RIP and FS operands between
    // are not counted, and neither is the stack operand RET implies.
    static const uint8_t code[] = {
        0x48, 0x8b, 0x87, 0xc8, 0x00, 0x00, 0x00,   // mov rax, [rdi+0xc8]
        0x48, 0x03, 0x87, 0xd0, 0x00, 0x00, 0x00,   // add rax, [rdi+0xd0]
        0x48, 0x89, 0x87, 0xd8, 0x00, 0x00, 0x00,   // mov [rdi+0xd8], rax
        0x8b, 0x4f, 0x10,                           // mov ecx, [rdi+0x10]
        0x8b, 0x17,                                 // mov edx, [rdi]
        0xc3,                                       // ret
        0x48, 0x8b, 0x83, 0x00, 0x01, 0x00, 0x00,   // mov rax, [rbx+0x100]
        0x48, 0x8b, 0x8b, 0x08, 0x01, 0x00, 0x00,   // mov rcx, [rbx+0x108]
        0x48, 0x8b, 0x93, 0x10, 0x01, 0x00, 0x00,   // mov rdx, [rbx+0x110]
        0x48, 0x8b, 0xb3, 0x18, 0x01, 0x00, 0x00,   // mov rsi, [rbx+0x118]
        0x48, 0x8b, 0xbb, 0x20, 0x01, 0x00, 0x00,   // mov rdi, [rbx+0x120]
        0x48, 0x8b, 0xab, 0x28, 0x01, 0x00, 0x00,   // mov rbp, [rbx+0x128]
        0xc3,                                       // ret
        0x48, 0x8b, 0x86, 0x00, 0x02, 0x00, 0x00,   // mov rax, [rsi+0x200]
        0x48, 0x8b, 0x8e, 0x08, 0x02, 0x00, 0x00,   // mov rcx, [rsi+0x208]
        0x48, 0x8b, 0x96, 0x10, 0x02, 0x00, 0x00,   // mov rdx, [rsi+0x210]
        0x48, 0x8b, 0x84, 0x24, 0x00, 0x02, 0x00, 0x00, // mov rax, [rsp+0x200]
        0x48, 0x8b, 0x05, 0x00, 0x10, 0x00, 0x00,   // mov rax, [rip+0x1000]
        0x64, 0x48, 0x8b, 0x83, 0x00, 0x02, 0x00, 0x00, // mov rax, fs:[rbx+0x200]
        0x48, 0x89, 0xf7,                           // mov rdi, rsi
        0xc3,                                       // ret
    };
    x86lint_offsets *o = x86lint_offsets_create();
    assert(o != NULL);
    x86lint_offsets_scan(o, code, sizeof(code), 0x1000);
    assert(x86lint_offsets_instructions(o) == 21);
    assert(x86lint_offsets_skipped(o) == 0);
    assert(x86lint_offsets_count(o, X86LINT_DISP_NONE) == 1);
    assert(x86lint_offsets_count(o, X86LINT_DISP8) == 1);
    assert(x86lint_offsets_count(o, X86LINT_DISP32) == 12);
    assert(x86lint_offsets_excluded(o, X86LINT_OFFSET_FRAME) == 1);
    assert(x86lint_offsets_excluded(o, X86LINT_OFFSET_RIP) == 1);
    assert(x86lint_offsets_excluded(o, X86LINT_OFFSET_SEGMENT) == 1);
    assert(x86lint_offsets_excluded(o, X86LINT_OFFSET_NO_BASE) == 0);
    size_t values = 0;
    assert(x86lint_offsets_beyond(o, &values) == 12);
    assert(values == 12);
    assert(x86lint_offsets_lookup(o, 0xc8) == 1);
    assert(x86lint_offsets_lookup(o, 0x10) == 0);
    size_t epochs, leas, shortened;
    assert(x86lint_offsets_bias(o, X86LINT_BIAS_EXTENDED, &epochs, &leas,
        &shortened) == 4 + 12 + 3);
    assert(epochs == 3 && leas == 3 && shortened == 3 + 6 + 3);
    assert(x86lint_offsets_bias(o, X86LINT_BIAS_BLOCK, &epochs, &leas,
        &shortened) == 4 + 5);
    assert(epochs == 2 && leas == 1 + 2 && shortened == 3 + 6);
    x86lint_offsets_destroy(o);

    // A conditional branch splits the basic-block bound's epochs but not
    // the extended block's: two fields on each side of a JNZ whose target
    // is the RET. Neither side ends in a write of RDI, so the basic-block
    // bound pays a restoring LEA on each.
    static const uint8_t split[] = {
        0x48, 0x8b, 0x87, 0x00, 0x01, 0x00, 0x00,   // mov rax, [rdi+0x100]
        0x48, 0x03, 0x87, 0x08, 0x01, 0x00, 0x00,   // add rax, [rdi+0x108]
        0x75, 0x0e,                                 // jnz ret
        0x48, 0x03, 0x87, 0x10, 0x01, 0x00, 0x00,   // add rax, [rdi+0x110]
        0x48, 0x03, 0x87, 0x18, 0x01, 0x00, 0x00,   // add rax, [rdi+0x118]
        0xc3,                                       // ret
    };
    o = x86lint_offsets_create();
    assert(o != NULL);
    x86lint_offsets_scan(o, split, sizeof(split), 0x2000);
    // 16 bytes, after a bias of 0x100: 0 + 3 bytes and a seven-byte LEA.
    assert(x86lint_offsets_bias(o, X86LINT_BIAS_EXTENDED, &epochs, &leas,
        &shortened) == 6);
    assert(epochs == 1 && shortened == 4);
    // 8 bytes, after a bias of 0x100 (or 0x110): 1 byte and a seven-byte
    // LEA, nothing saved even before the restoring LEA.
    assert(x86lint_offsets_bias(o, X86LINT_BIAS_BLOCK, &epochs, &leas,
        &shortened) == 0);
    assert(epochs == 0);
    x86lint_offsets_destroy(o);

    // NULL is accepted everywhere.
    x86lint_offsets_scan(NULL, code, sizeof(code), 0);
    x86lint_offsets_print(NULL, false);
    x86lint_offsets_destroy(NULL);
    assert(x86lint_offsets_instructions(NULL) == 0);
    assert(x86lint_offsets_lookup(NULL, 0xc8) == 0);
}

static void inline_test(void)
{
    // Six functions. f calls g twice, h, itself, the middle of h, a stub,
    // an unplaced address, e and w, then calls through memory and through a
    // register; g is ENDBR64 + XOR + RET, a two-byte body; h is twenty bytes
    // of MOV and a RET; t is a bare jump to g, a tail call; e is a
    // frame-pointer frame around nothing, an empty function; w is the same
    // frame around a jump to g, a forwarder. A trailing call to g sits in
    // no function.
    static const uint8_t code[] = {
        // f at 0x1000
        0xf3, 0x0f, 0x1e, 0xfa,                 // endbr64
        0xe8, 0x31, 0x00, 0x00, 0x00,           // call g (0x103a)
        0xe8, 0x2c, 0x00, 0x00, 0x00,           // call g
        0xe8, 0x2e, 0x00, 0x00, 0x00,           // call h (0x1041)
        0xe8, 0xe8, 0xff, 0xff, 0xff,           // call f (0x1000): recursive
        0xe8, 0x25, 0x00, 0x00, 0x00,           // call h+1 (0x1042): inside
        0xe8, 0xde, 0x0f, 0x00, 0x00,           // call 0x2000: a stub
        0xe8, 0xd9, 0x1f, 0x00, 0x00,           // call 0x3000: no function
        0xe8, 0x2c, 0x00, 0x00, 0x00,           // call e (0x1058)
        0xe8, 0x2d, 0x00, 0x00, 0x00,           // call w (0x105e)
        0xff, 0x15, 0x00, 0x00, 0x00, 0x00,     // call [rip+0]: indirect
        0xff, 0xd0,                             // call rax: indirect
        0xc3,                                   // ret
        // g at 0x103a
        0xf3, 0x0f, 0x1e, 0xfa,                 // endbr64
        0x31, 0xc0,                             // xor eax, eax
        0xc3,                                   // ret
        // h at 0x1041
        0xb8, 0x01, 0x00, 0x00, 0x00,           // mov eax, 1, four times
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xc3,                                   // ret
        // t at 0x1056
        0xeb, 0xe2,                             // jmp g: a tail call
        // e at 0x1058
        0x55,                                   // push rbp
        0x48, 0x89, 0xe5,                       // mov rbp, rsp
        0x5d,                                   // pop rbp
        0xc3,                                   // ret
        // w at 0x105e
        0x55,                                   // push rbp
        0x48, 0x89, 0xe5,                       // mov rbp, rsp
        0x5d,                                   // pop rbp
        0xeb, 0xd5,                             // jmp g
        // in no function, at 0x1065
        0xe8, 0xd0, 0xff, 0xff, 0xff,           // call g
    };
    static const x86lint_func_range funcs[] = {
        {0x1000, 0x103a, "f"}, {0x103a, 0x1041, "g"},
        {0x1041, 0x1056, "h"}, {0x1056, 0x1058, "t"},
        {0x1058, 0x105e, "e"}, {0x105e, 0x1065, "w"},
    };
    static const x86lint_evidence_range stub = {0x2000, 0x2010};
    static const uint64_t exported = 0x103a;
    x86lint_inline *c = x86lint_inline_create();
    assert(c != NULL);
    x86lint_inline_set_functions(c, funcs, 6);
    x86lint_inline_set_stubs(c, &stub, 1);
    x86lint_inline_set_exported(c, &exported, 1);
    x86lint_inline_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_inline_instructions(c) == 31);
    assert(x86lint_inline_skipped(c) == 0);
    assert(x86lint_inline_calls(c, X86LINT_CALL_FUNCTION) == 7);
    assert(x86lint_inline_calls(c, X86LINT_CALL_INSIDE) == 1);
    assert(x86lint_inline_calls(c, X86LINT_CALL_STUB) == 1);
    assert(x86lint_inline_calls(c, X86LINT_CALL_UNPLACED) == 1);
    assert(x86lint_inline_indirect_calls(c) == 2);
    assert(x86lint_inline_tail_jumps(c, X86LINT_CALL_FUNCTION) == 2);
    assert(x86lint_inline_tail_jumps(c, X86LINT_CALL_STUB) == 0);
    size_t functions, nexported, recursive;
    assert(x86lint_inline_tiny_calls(c, &functions, &nexported,
        &recursive) == 5);
    assert(functions == 3 && nexported == 1 && recursive == 0);
    size_t calls, tail;
    uint64_t body;
    bool self, fwd;
    assert(x86lint_inline_lookup(c, 0x103a, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 3 && tail == 2 && body == 2 && !self && !fwd);
    assert(x86lint_inline_lookup(c, 0x1000, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 1 && tail == 0 && body == 0x3a - 4 - 1 && self && !fwd);
    assert(x86lint_inline_lookup(c, 0x1041, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 1 && body == 20 && !self && !fwd);
    // t ends in a jump, not a RET, so nothing is trimmed from it.
    assert(x86lint_inline_lookup(c, 0x1056, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 0 && tail == 0 && body == 2 && fwd);
    // The frame is trimmed whole: e is empty, w is its jump.
    assert(x86lint_inline_lookup(c, 0x1058, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 1 && body == 0 && !fwd);
    assert(x86lint_inline_lookup(c, 0x105e, &calls, &tail, &body, &self,
        &fwd));
    assert(calls == 1 && body == 2 && fwd);
    assert(!x86lint_inline_lookup(c, 0x1042, &calls, &tail, &body, &self,
        &fwd));
    x86lint_inline_destroy(c);

    // Without stub ranges the call into the PLT is a call to no function.
    c = x86lint_inline_create();
    assert(c != NULL);
    x86lint_inline_set_functions(c, funcs, 6);
    x86lint_inline_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_inline_calls(c, X86LINT_CALL_STUB) == 0);
    assert(x86lint_inline_calls(c, X86LINT_CALL_UNPLACED) == 2);
    assert(x86lint_inline_tiny_calls(c, &functions, &nexported,
        &recursive) == 5);
    assert(nexported == 0);
    x86lint_inline_destroy(c);

    // Without functions nothing is placed.
    c = x86lint_inline_create();
    assert(c != NULL);
    x86lint_inline_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_inline_calls(c, X86LINT_CALL_FUNCTION) == 0);
    assert(x86lint_inline_calls(c, X86LINT_CALL_UNPLACED) == 10);
    assert(x86lint_inline_indirect_calls(c) == 2);
    assert(x86lint_inline_tiny_calls(c, NULL, NULL, NULL) == 0);
    assert(!x86lint_inline_lookup(c, 0x103a, &calls, &tail, &body, &self,
        &fwd));
    x86lint_inline_destroy(c);

    // A jump to a .cold fragment's start is its function continuing, not a
    // tail call; calls to it still count.
    static const x86lint_func_range split[] = {
        {0x1000, 0x103a, "f"}, {0x103a, 0x1041, "f.cold"},
        {0x1041, 0x1056, "h"}, {0x1056, 0x1058, "t"},
        {0x1058, 0x105e, "e"}, {0x105e, 0x1065, "w"},
    };
    c = x86lint_inline_create();
    assert(c != NULL);
    x86lint_inline_set_functions(c, split, 6);
    x86lint_inline_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_inline_tail_jumps(c, X86LINT_CALL_FUNCTION) == 0);
    assert(x86lint_inline_calls(c, X86LINT_CALL_FUNCTION) == 7);
    x86lint_inline_destroy(c);

    // NULL is accepted everywhere.
    x86lint_inline_scan(NULL, code, sizeof(code), 0);
    x86lint_inline_set_evidence(NULL, NULL, 0);
    x86lint_inline_set_functions(NULL, NULL, 0);
    x86lint_inline_set_stubs(NULL, NULL, 0);
    x86lint_inline_set_exported(NULL, NULL, 0);
    assert(x86lint_inline_instructions(NULL) == 0);
    assert(x86lint_inline_calls(NULL, X86LINT_CALL_FUNCTION) == 0);
    assert(x86lint_inline_tiny_calls(NULL, NULL, NULL, NULL) == 0);
    assert(!x86lint_inline_lookup(NULL, 0, &calls, &tail, &body, &self,
        &fwd));
    x86lint_inline_print(NULL, false);
    x86lint_inline_destroy(NULL);
}

static void consts_test(void)
{
    // Widths, keys and roles. The values are keyed as the operand holds
    // them: `mov rax, -1` (imm32) and `movabs rax, -1` (imm64) are one
    // 64-bit value carried twice, and the three carriers of 0x80004005 --
    // materialized, compared, stored -- one 32-bit value carried three
    // times. Everything sits in one function but the trailing MOVABS,
    // which is in none.
    static const uint8_t code[] = {
        0x48, 0xb8, 0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf,
                                            // movabs rax, 0xbf58476d1ce4e5b9
        0xb8, 0x05, 0x40, 0x00, 0x80,       // mov eax, 0x80004005
        0x3d, 0x05, 0x40, 0x00, 0x80,       // cmp eax, 0x80004005
        0xc7, 0x00, 0x05, 0x40, 0x00, 0x80, // mov dword [rax], 0x80004005
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,   // mov rax, -1
        0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                            // movabs rax, -1
        0x68, 0x78, 0x56, 0x34, 0x12,       // push 0x12345678
        0xa9, 0x01, 0x00, 0x00, 0x00,       // test eax, 1
        0x83, 0xe0, 0x0f,                   // and eax, 0xf
        0xb0, 0x01,                         // mov al, 1
        0x66, 0xb8, 0x34, 0x12,             // mov ax, 0x1234
        0xc3,                               // ret
        0x48, 0xb8, 0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf,
                                            // movabs rax, ... in no function
    };
    static const x86lint_func_range one = {0x1000, 0x103f, "f"};
    x86lint_consts *c = x86lint_consts_create();
    assert(c != NULL);
    x86lint_consts_set_functions(c, &one, 1);
    x86lint_consts_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_consts_instructions(c) == 13);
    assert(x86lint_consts_skipped(c) == 0);
    assert(x86lint_consts_count(c, X86LINT_IMM8) == 2);
    assert(x86lint_consts_bytes(c, X86LINT_IMM8) == 2);
    assert(x86lint_consts_count(c, X86LINT_IMM16) == 1);
    assert(x86lint_consts_count(c, X86LINT_IMM32) == 6);
    assert(x86lint_consts_bytes(c, X86LINT_IMM32) == 24);
    assert(x86lint_consts_count(c, X86LINT_IMM64) == 3);
    assert(x86lint_consts_bytes(c, X86LINT_IMM64) == 24);
    assert(x86lint_consts_values(c) == 5);
    // Two imm32 values fit an imm8: -1 under MOV into a register, 1 under
    // TEST; neither instruction has the byte form.
    size_t mov_reg, mov_mem, test;
    assert(x86lint_consts_fit_imm8(c, &mov_reg, &mov_mem, &test) == 2);
    assert(mov_reg == 1 && mov_mem == 0 && test == 1);
    size_t sites, imm64, repeats;
    assert(x86lint_consts_lookup(c, true, 0xbf58476d1ce4e5b9ull, &sites,
        &imm64, &repeats));
    assert(sites == 2 && imm64 == 2 && repeats == 0);   // one in no function
    assert(x86lint_consts_lookup(c, false, 0x80004005, &sites, &imm64,
        &repeats));
    assert(sites == 3 && imm64 == 0 && repeats == 2);
    assert(x86lint_consts_lookup(c, true, UINT64_MAX, &sites, &imm64,
        &repeats));
    assert(sites == 2 && imm64 == 1 && repeats == 1);
    // The 32-bit all-ones value was never carried: `mov rax, -1` is 64-bit.
    assert(!x86lint_consts_lookup(c, false, 0xffffffff, &sites, &imm64,
        &repeats));
    assert(sites == 0);
    // PUSH's operand is 64 bits wide in 64-bit mode.
    assert(x86lint_consts_lookup(c, true, 0x12345678, &sites, &imm64,
        &repeats));
    assert(sites == 1 && repeats == 0);
    assert(x86lint_consts_repeats(c) == 3);
    assert(x86lint_consts_repeat_bytes(c) == 4 + 4 + 8);
    x86lint_consts_destroy(c);

    // Without function ranges the values tally and nothing repeats.
    c = x86lint_consts_create();
    assert(c != NULL);
    x86lint_consts_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_consts_values(c) == 5);
    assert(x86lint_consts_repeats(c) == 0);
    x86lint_consts_destroy(c);

    // A value carried once each by two functions repeats in neither.
    static const x86lint_func_range two[] = {
        {0x1000, 0x103f, "f"}, {0x103f, 0x1049, "g"},
    };
    c = x86lint_consts_create();
    assert(c != NULL);
    x86lint_consts_set_functions(c, two, 2);
    x86lint_consts_scan(c, code, sizeof(code), 0x1000);
    assert(x86lint_consts_lookup(c, true, 0xbf58476d1ce4e5b9ull, &sites,
        &imm64, &repeats));
    assert(sites == 2 && repeats == 0);
    assert(x86lint_consts_repeats(c) == 3);
    x86lint_consts_destroy(c);

    // MOV then SHL builds a 64-bit value, keyed by what it builds: adjacent,
    // across an instruction that leaves the register alone, from a
    // sign-extended imm32, from a zero-extended one with its top bit set,
    // and by the shift-by-1 form. A read or a write of the register
    // between, a 32-bit SHL, a shift by 0 or by CL, a SHL of memory, a
    // MOVABS (a value already), a SHL past a jump, and a join at the SHL
    // (the fall-through sets ECX to 0x22, the backward jump arrives with
    // anything) build nothing, and their MOVs keep their own values.
    static const uint8_t chains[] = {
        0xb8, 0xfb, 0xff, 0x00, 0x00,       // mov eax, 0xfffb
        0x48, 0xc1, 0xe0, 0x30,             // shl rax, 48
        0xb9, 0xfe, 0xff, 0x00, 0x00,       // mov ecx, 0xfffe
        0x31, 0xd2,                         // xor edx, edx
        0x48, 0xc1, 0xe1, 0x30,             // shl rcx, 48
        0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff,   // mov rdx, -1
        0x48, 0xc1, 0xe2, 0x20,             // shl rdx, 32
        0xb8, 0x01, 0x00, 0x00, 0x80,       // mov eax, 0x80000001
        0x48, 0xc1, 0xe0, 0x04,             // shl rax, 4
        0xb8, 0xfb, 0xff, 0x00, 0x00,       // mov eax, 0xfffb
        0x01, 0xc1,                         // add ecx, eax
        0x48, 0xc1, 0xe0, 0x30,             // shl rax, 48
        0xb8, 0xfb, 0xff, 0x00, 0x00,       // mov eax, 0xfffb
        0x89, 0xc8,                         // mov eax, ecx
        0x48, 0xc1, 0xe0, 0x30,             // shl rax, 48
        0xb8, 0xfb, 0xff, 0x00, 0x00,       // mov eax, 0xfffb
        0xc1, 0xe0, 0x10,                   // shl eax, 16
        0xb8, 0x05, 0x00, 0x00, 0x00,       // mov eax, 5
        0x48, 0xc1, 0xe0, 0x00,             // shl rax, 0
        0xb8, 0x07, 0x00, 0x00, 0x00,       // mov eax, 7
        0x48, 0xd3, 0xe0,                   // shl rax, cl
        0xb8, 0x09, 0x00, 0x00, 0x00,       // mov eax, 9
        0x48, 0xc1, 0x20, 0x04,             // shl qword [rax], 4
        0xb8, 0x03, 0x00, 0x00, 0x00,       // mov eax, 3
        0x48, 0xd1, 0xe0,                   // shl rax, 1
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                            // movabs rax, 0x100000000
        0x48, 0xc1, 0xe0, 0x04,             // shl rax, 4
        0xb9, 0x21, 0x00, 0x00, 0x00,       // mov ecx, 0x21
        0xeb, 0x04,                         // jmp 1f
        0x48, 0xc1, 0xe1, 0x04,             // shl rcx, 4
        0xb9, 0x22, 0x00, 0x00, 0x00,       // 1: mov ecx, 0x22
        0x48, 0xc1, 0xe1, 0x08,             // 2: shl rcx, 8
        0xc3,                               // ret
        0xeb, 0xf9,                         // jmp 2b
    };
    c = x86lint_consts_create();
    assert(c != NULL);
    x86lint_consts_scan(c, chains, sizeof(chains), 0x1000);
    assert(x86lint_consts_instructions(c) == 34);
    assert(x86lint_consts_skipped(c) == 0);
    size_t adjacent;
    uint64_t chain_bytes;
    assert(x86lint_consts_chains(c, &adjacent, &chain_bytes) == 5);
    assert(adjacent == 4 && chain_bytes == 9 + 9 + 11 + 9 + 8);
    assert(x86lint_consts_values(c) == 12);
    // XED gives the one-byte-shorter shift by 1 its implied immediate.
    assert(x86lint_consts_chain_sites(c, 6) == 1);
    assert(x86lint_consts_lookup(c, true, 0xfffb000000000000ull, &sites,
        &imm64, &repeats));
    assert(sites == 1 && imm64 == 0);
    assert(x86lint_consts_chain_sites(c, 0xfffb000000000000ull) == 1);
    assert(x86lint_consts_chain_sites(c, 0xfffe000000000000ull) == 1);
    assert(x86lint_consts_chain_sites(c, 0xffffffff00000000ull) == 1);
    assert(x86lint_consts_chain_sites(c, 0x800000010ull) == 1);
    assert(!x86lint_consts_lookup(c, false, 0xfffe, &sites, &imm64,
        &repeats));
    assert(x86lint_consts_lookup(c, false, 0xfffb, &sites, &imm64,
        &repeats));
    assert(sites == 3);
    assert(x86lint_consts_chain_sites(c, 0xfffb0000) == 0);
    assert(x86lint_consts_lookup(c, false, 5, &sites, &imm64, &repeats));
    assert(x86lint_consts_chain_sites(c, 5) == 0);
    assert(x86lint_consts_lookup(c, false, 7, &sites, &imm64, &repeats));
    assert(x86lint_consts_chain_sites(c, 7) == 0);
    assert(x86lint_consts_lookup(c, false, 9, &sites, &imm64, &repeats));
    assert(x86lint_consts_chain_sites(c, 0x90) == 0);
    assert(x86lint_consts_lookup(c, true, 0x100000000ull, &sites, &imm64,
        &repeats));
    assert(sites == 1 && imm64 == 1);
    assert(x86lint_consts_chain_sites(c, 0x1000000000ull) == 0);
    assert(x86lint_consts_lookup(c, false, 0x21, &sites, &imm64, &repeats));
    assert(x86lint_consts_chain_sites(c, 0x210) == 0);
    assert(x86lint_consts_lookup(c, false, 0x22, &sites, &imm64, &repeats));
    assert(x86lint_consts_chain_sites(c, 0x2200) == 0);
    x86lint_consts_destroy(c);

    // NULL is accepted everywhere.
    x86lint_consts_scan(NULL, code, sizeof(code), 0);
    x86lint_consts_set_evidence(NULL, NULL, 0);
    x86lint_consts_set_functions(NULL, NULL, 0);
    assert(x86lint_consts_instructions(NULL) == 0);
    assert(x86lint_consts_skipped(NULL) == 0);
    assert(x86lint_consts_count(NULL, X86LINT_IMM32) == 0);
    assert(x86lint_consts_bytes(NULL, X86LINT_IMM32) == 0);
    assert(x86lint_consts_values(NULL) == 0);
    assert(x86lint_consts_repeats(NULL) == 0);
    assert(x86lint_consts_repeat_bytes(NULL) == 0);
    assert(x86lint_consts_fit_imm8(NULL, &mov_reg, &mov_mem, &test) == 0);
    assert(!x86lint_consts_lookup(NULL, false, 0, &sites, &imm64, &repeats));
    assert(x86lint_consts_chains(NULL, &adjacent, &chain_bytes) == 0);
    assert(adjacent == 0 && chain_bytes == 0);
    assert(x86lint_consts_chain_sites(NULL, 0) == 0);
    x86lint_consts_destroy(NULL);
}

// Register numbers in XED's encoding order, as x86lint_regs_gpr_count takes.
enum { RAX = 0, RCX = 1, RDX = 2, RSP = 4, RSI = 6, R8 = 8, R9 = 9,
       R12 = 12, R13 = 13, R16 = 16 };

static void regs_test(void)
{
    // Roles. MUL shows its source and hides RDX:RAX; PUSH hides RSP, which
    // XED lists twice (memory base and BASE0) and is counted once; LEA's
    // address registers are base and index, not operands.
    x86lint_regs *regs = x86lint_regs_create();
    assert(regs != NULL);
    static const uint8_t roles[] = {
        0xf7, 0xe1,                     // mul ecx
        0x41, 0x54,                     // push r12
        0x48, 0x8d, 0x04, 0x0a,         // lea rax, [rdx+rcx]
        0xd3, 0xe0,                     // shl eax, cl (CL shown, so an operand)
    };
    x86lint_regs_scan(regs, roles, sizeof(roles), 0x1000);
    assert(x86lint_regs_instructions(regs) == 4);
    assert(x86lint_regs_skipped(regs) == 0);
    assert(x86lint_regs_gpr_count(regs, RCX, X86LINT_REG_OPERAND) == 2);
    assert(x86lint_regs_gpr_count(regs, RCX, X86LINT_REG_INDEX) == 1);
    assert(x86lint_regs_gpr_instructions(regs, RCX) == 3);
    assert(x86lint_regs_gpr_count(regs, RAX, X86LINT_REG_HIDDEN) == 1);
    assert(x86lint_regs_gpr_count(regs, RAX, X86LINT_REG_OPERAND) == 2);
    assert(x86lint_regs_gpr_count(regs, RDX, X86LINT_REG_HIDDEN) == 1);
    assert(x86lint_regs_gpr_count(regs, RDX, X86LINT_REG_BASE) == 1);
    assert(x86lint_regs_gpr_count(regs, RSP, X86LINT_REG_HIDDEN) == 1);
    assert(x86lint_regs_gpr_count(regs, RSP, X86LINT_REG_BASE) == 0);
    assert(x86lint_regs_gpr_count(regs, R12, X86LINT_REG_OPERAND) == 1);
    // push r12's REX.B exists only for the register number; LEA's REX.W is
    // the operand size and costs nothing.
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_REX_FOR_HIGH) == 1);
    assert(x86lint_regs_cost_bytes(regs) == 1);
    x86lint_regs_destroy(regs);

    // One site per cost, and a control beside each that pays nothing.
    regs = x86lint_regs_create();
    assert(regs != NULL);
    static const uint8_t costs[] = {
        0x44, 0x0f, 0x28, 0xc1,         // movaps xmm8, xmm1: REX.R only
        0x4d, 0x89, 0xc8,               // mov r8, r9: REX.W, no cost
        0x40, 0x88, 0xc6,               // mov sil, al: bare REX for SIL
        0x88, 0xc4,                     // mov ah, al: no REX, a high byte
        0xc4, 0xc1, 0x71, 0xfe, 0xc1,   // vpaddd xmm0, xmm1, xmm9: C4 for B
        0xc5, 0xf1, 0xfe, 0xc2,         // vpaddd xmm0, xmm1, xmm2: C5
        0x49, 0x8d, 0x04, 0x24,         // lea rax, [r12]: SIB for R12
        0x48, 0x8b, 0x04, 0x24,         // mov rax, [rsp]: SIB, no choice
        0x4a, 0x8d, 0x04, 0x20,         // lea rax, [rax+r12]: SIB anyway
        0x41, 0x8b, 0x45, 0x00,         // mov eax, [r13+0]: disp8, REX.B
        0x41, 0x8b, 0x45, 0x08,         // mov eax, [r13+8]: disp8 anyway
        0xd5, 0x18, 0x01, 0xc8,         // add r16, rcx: REX2 with W
        0x62, 0xe1, 0x7c, 0x48, 0x58, 0xc8,  // vaddps zmm17, zmm0, zmm0
    };
    x86lint_regs_scan(regs, costs, sizeof(costs), 0x2000);
    assert(x86lint_regs_instructions(regs) == 13);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_REX_FOR_HIGH) == 3);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_REX_FOR_BYTE) == 1);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_VEX3_FOR_HIGH) == 1);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_SIB_FOR_R12) == 1);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_DISP8_FOR_R13) == 1);
    assert(x86lint_regs_cost_count(regs, X86LINT_REG_COST_REX2) == 1);
    // Three REX-for-high, one REX-for-byte, the C4, the SIB, the disp8, and
    // REX2's one byte beyond the REX.W it replaces.
    assert(x86lint_regs_cost_bytes(regs) == 3 + 1 + 1 + 1 + 1 + 1);
    assert(x86lint_regs_gpr_count(regs, R16, X86LINT_REG_OPERAND) == 1);
    assert(x86lint_regs_gpr_count(regs, R13, X86LINT_REG_BASE) == 2);
    assert(x86lint_regs_gpr_count(regs, R12, X86LINT_REG_INDEX) == 1);
    assert(x86lint_regs_gpr_count(regs, RSI, X86LINT_REG_OPERAND) == 1);
    assert(x86lint_regs_gpr_count(regs, R8, X86LINT_REG_OPERAND) == 1);
    assert(x86lint_regs_gpr_count(regs, R9, X86LINT_REG_OPERAND) == 1);
    assert(x86lint_regs_vector_count(regs, 8, 128) == 1);
    assert(x86lint_regs_vector_count(regs, 9, 128) == 1);
    assert(x86lint_regs_vector_count(regs, 17, 512) == 1);
    assert(x86lint_regs_vector_count(regs, 0, 512) == 2);
    assert(x86lint_regs_vector_count(regs, 0, 128) == 2);
    assert(x86lint_regs_vector_count(regs, 0, 64) == 0);
    // vaddps's EVEX write-mask is k0, "no masking": not a use of k0.
    assert(x86lint_regs_mask_count(regs, 0) == 0);
    x86lint_regs_destroy(regs);

    // Real mask operands count, k0 included; a write-mask other than k0
    // counts as a use of that mask.
    regs = x86lint_regs_create();
    assert(regs != NULL);
    static const uint8_t masks[] = {
        0xc5, 0xf8, 0x92, 0xc0,                 // kmovw k0, eax
        0x62, 0xf1, 0x7d, 0x48, 0x76, 0xc1,     // vpcmpeqd k0, zmm0, zmm1
        0x62, 0xf1, 0x7c, 0x49, 0x58, 0xc8,     // vaddps zmm1{k1}, zmm0, zmm0
    };
    x86lint_regs_scan(regs, masks, sizeof(masks), 0x5000);
    assert(x86lint_regs_instructions(regs) == 3);
    assert(x86lint_regs_mask_count(regs, 0) == 2);
    assert(x86lint_regs_mask_count(regs, 1) == 1);
    assert(x86lint_regs_mask_count(regs, 8) == 0);
    x86lint_regs_destroy(regs);

    // Evidence labels at scan time and changes no count; the report prints
    // with it installed. Undecodable bytes resync one at a time.
    regs = x86lint_regs_create();
    assert(regs != NULL);
    static const x86lint_evidence_range evidence[] = {{0x3000, 0x3002}};
    x86lint_regs_set_evidence(regs, evidence, 1);
    x86lint_regs_scan(regs, roles, sizeof(roles), 0x3000);
    static const uint8_t junk[] = {0x62, 0x00};  // truncated EVEX prefix
    x86lint_regs_scan(regs, junk, sizeof(junk), 0x4000);
    assert(x86lint_regs_instructions(regs) == 4);
    assert(x86lint_regs_skipped(regs) == 2);
    assert(x86lint_regs_gpr_instructions(regs, RCX) == 3);
    x86lint_regs_destroy(regs);

    // NULL is accepted everywhere, and out-of-range queries return 0.
    x86lint_regs_scan(NULL, roles, sizeof(roles), 0);
    x86lint_regs_set_evidence(NULL, NULL, 0);
    x86lint_regs_print(NULL, true);
    assert(x86lint_regs_instructions(NULL) == 0);
    assert(x86lint_regs_skipped(NULL) == 0);
    assert(x86lint_regs_gpr_count(NULL, RAX, X86LINT_REG_OPERAND) == 0);
    assert(x86lint_regs_gpr_instructions(NULL, RAX) == 0);
    assert(x86lint_regs_vector_count(NULL, 0, 128) == 0);
    assert(x86lint_regs_mask_count(NULL, 0) == 0);
    assert(x86lint_regs_cost_count(NULL, X86LINT_REG_COST_REX2) == 0);
    assert(x86lint_regs_cost_bytes(NULL) == 0);
    x86lint_regs_destroy(NULL);
}

static void mask_relocated_test(void)
{
    // mov rdi, imm32 (7 bytes) ; jmp rel32 (5) ; xchg eax, ecx (2). The first
    // two carry the zero an assembler leaves for the linker.
    static const uint8_t code[] = {
        0x48, 0xc7, 0xc7, 0x00, 0x00, 0x00, 0x00,
        0xe9, 0x00, 0x00, 0x00, 0x00,
        0x87, 0xc8,
    };
    // Read as values, the placeholders are two findings: the imm32 fits a
    // shorter MOV encoding, and the rel32 fits rel8. Both are wrong once the
    // linker writes the field, and acting on either corrupts the relocation.
    assert(check_instructions(code, sizeof(code), 0, false, NULL, 0,
        X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL) == 3);

    uint8_t buf[sizeof(code)];
    uint8_t starts[sizeof(code)];
    memcpy(buf, code, sizeof(code));
    memset(starts, 0, sizeof(starts));
    starts[3] = 1;      // the MOV's imm32
    starts[8] = 1;      // the JMP's rel32
    size_t bytes = 0;
    assert(x86lint_mask_relocated(buf, sizeof(buf), starts, &bytes) == 2);
    assert(bytes == 12);
    // The whole instruction each time, not the four field bytes: a C7 opcode
    // with its immediate cut out decodes as something else.
    for (size_t i = 0; i < 12; ++i) {
        assert(buf[i] == 0x06);
    }
    assert(buf[12] == 0x87 && buf[13] == 0xc8);
    // What is left is the one finding that was never about a placeholder.
    assert(check_instructions(buf, sizeof(buf), 0, false, NULL, 0,
        X86LINT_TARGET_GENERIC, X86LINT_CLASS_REWRITE, NULL, NULL) == 1);

    // A mark on an instruction's first byte reaches it too -- the field of a
    // branch-relative relocation can begin one byte in, but a R_X86_64_64 on
    // a bare .quad begins at the start.
    memcpy(buf, code, sizeof(code));
    memset(starts, 0, sizeof(starts));
    starts[7] = 1;
    assert(x86lint_mask_relocated(buf, sizeof(buf), starts, &bytes) == 1);
    assert(bytes == 5);
    assert(buf[0] == 0x48 && buf[7] == 0x06 && buf[12] == 0x87);

    // No marks, no masking: the linked case, where the scan must be exactly
    // what it was before this existed.
    memcpy(buf, code, sizeof(code));
    memset(starts, 0, sizeof(starts));
    assert(x86lint_mask_relocated(buf, sizeof(buf), starts, &bytes) == 0);
    assert(bytes == 0);
    assert(memcmp(buf, code, sizeof(code)) == 0);

    bytes = 99;
    assert(x86lint_mask_relocated(NULL, 0, starts, &bytes) == 0);
    assert(bytes == 0);
    assert(x86lint_mask_relocated(buf, sizeof(buf), NULL, NULL) == 0);
    assert(memcmp(buf, code, sizeof(code)) == 0);
}

static void mask_jump_tables_test(void)
{
    // TurboFan's dispatch, with the table after the code:
    //   cmp ecx, 3 ; jae +0x10
    //   lea r10, [rip+0x14] ; jmp qword ptr [r10+rcx*8]
    //   xchg eax, ecx (x2) ; nop dword ptr [rax+rax] (x2, padding)
    //   .quad x3, pointers 0x10 apart somewhere on a heap
    //   xchg eax, ecx
    static const uint8_t code[] = {
        0x83, 0xf9, 0x03,
        0x73, 0x10,
        0x4c, 0x8d, 0x15, 0x14, 0x00, 0x00, 0x00,
        0x41, 0xff, 0x24, 0xca,
        0x87, 0xc8,
        0x87, 0xc8,
        0x0f, 0x1f, 0x44, 0x00, 0x00,
        0x0f, 0x1f, 0x44, 0x00, 0x00, 0x90, 0x90,
        0x10, 0xd6, 0xcd, 0x85, 0x7b, 0x5e, 0x00, 0x00,
        0x20, 0xd6, 0xcd, 0x85, 0x7b, 0x5e, 0x00, 0x00,
        0x30, 0xd6, 0xcd, 0x85, 0x7b, 0x5e, 0x00, 0x00,
        0x87, 0xc8,
    };
    // The pointers' middle bytes read as `test ebp, ecx ; jnp`, which is the
    // phantom this exists to remove.
    uint8_t buf[sizeof(code)];
    memcpy(buf, code, sizeof(code));
    size_t bytes = 0;
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 1);
    assert(bytes == 24);
    assert(memcmp(buf, code, 32) == 0);
    for (size_t i = 32; i < 56; ++i) {
        assert(buf[i] == 0x06);
    }
    assert(buf[56] == 0x87 && buf[57] == 0xc8);

    // The stated count ends the table even where the next word would pass
    // for an entry: with `cmp ecx, 2` the third pointer is left alone.
    memcpy(buf, code, sizeof(code));
    buf[2] = 0x02;
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 1);
    assert(bytes == 16);
    assert(buf[47] == 0x06 && buf[48] == 0x30);

    // With no bound check ahead of it the table runs while its words stay
    // within one code object of each other, and stops at the code behind it.
    memcpy(buf, code, sizeof(code));
    buf[0] = 0x87;      // xchg eax, ecx ; nop
    buf[1] = 0xc8;
    buf[2] = 0x90;
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 1);
    assert(bytes == 24);
    assert(buf[56] == 0x87);
    // A word that points somewhere else ends it.
    memcpy(buf, code, sizeof(code));
    buf[0] = 0x87;
    buf[1] = 0xc8;
    buf[2] = 0x90;
    buf[45] = 0x5f;
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 1);
    assert(bytes == 8);
    assert(buf[39] == 0x06 && buf[40] == 0x20);

    // Not a dispatch: the JMP goes through another register, or the LEA is
    // not the instruction before it.
    memcpy(buf, code, sizeof(code));
    buf[15] = 0xcb;     // jmp qword ptr [r11+rcx*8]
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 0);
    assert(bytes == 0);
    assert(memcmp(buf, code, 15) == 0 && memcmp(buf + 16, code + 16,
        sizeof(code) - 16) == 0);

    // A table the LEA places outside the buffer (a compiler's, in .rodata)
    // or on the dispatch itself (an unlinked object's zero displacement).
    memcpy(buf, code, sizeof(code));
    buf[9] = 0x10;      // lea r10, [rip+0x1014]
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 0);
    memcpy(buf, code, sizeof(code));
    buf[8] = 0x00;      // lea r10, [rip+0]
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), &bytes) == 0);
    assert(memcmp(buf + 12, code + 12, sizeof(code) - 12) == 0);

    // Maglev puts the table directly behind the JMP, and the code goes on
    // after it:
    //   cmp rax, 2 ; jae +0x1b
    //   lea rcx, [rip+7] ; jmp qword ptr [rcx+rax*8] ; nop dword ptr [rax]
    //   .quad x2 ; xchg eax, ecx
    static const uint8_t maglev[] = {
        0x48, 0x83, 0xf8, 0x02,
        0x73, 0x1e,
        0x48, 0x8d, 0x0d, 0x07, 0x00, 0x00, 0x00,
        0xff, 0x24, 0xc1,
        0x0f, 0x1f, 0x40, 0x00,
        0x4f, 0x1f, 0xa9, 0x7b, 0x5e, 0x55, 0x00, 0x00,
        0x60, 0x1f, 0xa9, 0x7b, 0x5e, 0x55, 0x00, 0x00,
        0x87, 0xc8,
    };
    uint8_t mbuf[sizeof(maglev)];
    memcpy(mbuf, maglev, sizeof(maglev));
    assert(x86lint_mask_jump_tables(mbuf, sizeof(mbuf), &bytes) == 1);
    assert(bytes == 16);
    assert(memcmp(mbuf, maglev, 20) == 0);
    assert(mbuf[20] == 0x06 && mbuf[35] == 0x06 && mbuf[36] == 0x87);

    // A builtin's position-independent form, 4-byte `target - table`:
    //   cmp r8d, 3 ; jae +0x11
    //   lea r10, [rip+0xa] ; movsxd r8, dword ptr [r10+r8*4]
    //   add r8, r10 ; jmp r8
    //   .long -23, -8, -1 ; xchg eax, ecx
    static const uint8_t builtin[] = {
        0x41, 0x83, 0xf8, 0x03,
        0x73, 0x11,
        0x4c, 0x8d, 0x15, 0x0a, 0x00, 0x00, 0x00,
        0x4f, 0x63, 0x04, 0x82,
        0x4d, 0x03, 0xc2,
        0x41, 0xff, 0xe0,
        0xe9, 0xff, 0xff, 0xff,
        0xf8, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff,
        0x87, 0xc8,
    };
    uint8_t bbuf[sizeof(builtin)];
    memcpy(bbuf, builtin, sizeof(builtin));
    assert(x86lint_mask_jump_tables(bbuf, sizeof(bbuf), &bytes) == 1);
    assert(bytes == 12);
    assert(memcmp(bbuf, builtin, 23) == 0);
    assert(bbuf[23] == 0x06 && bbuf[34] == 0x06 && bbuf[35] == 0x87);
    // An entry that names nothing in the buffer ends the table early.
    memcpy(bbuf, builtin, sizeof(builtin));
    bbuf[27] = 0x40;    // .long 0xffffff40: before the buffer's start
    assert(x86lint_mask_jump_tables(bbuf, sizeof(bbuf), &bytes) == 1);
    assert(bytes == 4);
    // Small integers are no evidence without the count: not taken.
    memcpy(bbuf, builtin, sizeof(builtin));
    bbuf[4] = 0x90;     // the JAE becomes two NOPs
    bbuf[5] = 0x90;
    assert(x86lint_mask_jump_tables(bbuf, sizeof(bbuf), &bytes) == 0);
    assert(memcmp(bbuf + 6, builtin + 6, sizeof(builtin) - 6) == 0);

    bytes = 99;
    assert(x86lint_mask_jump_tables(NULL, 0, &bytes) == 0);
    assert(bytes == 0);
    memcpy(buf, code, sizeof(code));
    assert(x86lint_mask_jump_tables(buf, sizeof(buf), NULL) == 1);
}

static void build_test(void)
{
    // mov rax, fs:0x28 -- the stack guard -- then a plain return.
    static const uint8_t guarded[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00,
        0x31, 0xc0,                     // xor eax, eax
        0xc3,                           // ret
    };
    static const uint8_t plain[] = {0x31, 0xc0, 0xc3};
    // The same access at another TLS offset is another variable, not the
    // guard: the displacement is half the signal, not decoration.
    static const uint8_t other_tls[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00,
        0xc3,
    };

    x86lint_build *b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, guarded, sizeof(guarded));
    x86lint_build_scan_function(b, plain, sizeof(plain));
    x86lint_build_scan_function(b, other_tls, sizeof(other_tls));
    assert(x86lint_build_functions(b) == 3);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 1);
    // No handler named: reading the guard is not being protected by it, so
    // however many functions touch the slot, none of them is protected.
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_ABSENT);
    x86lint_build_set_evidence(b, true);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_PARTIAL);
    x86lint_build_destroy(b);

    // The kernel's guard: mov rax, gs:[rip+0], whose displacement a
    // relocation against the guard symbol fills in. Only the map says it is
    // the guard -- the same bytes unmarked are any other per-CPU variable --
    // and a marked field in an instruction not addressing through %gs is
    // not a guard read either.
    static const uint8_t percpu[] = {
        0x65, 0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00,
        0xc3,
    };
    static const uint8_t percpu_marks[sizeof(percpu)] = {[4] = 1};
    static const uint8_t ds_load[] = {      // mov rax, [rip+0]
        0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00,
        0xc3,
    };
    static const uint8_t ds_marks[sizeof(ds_load)] = {[3] = 1};
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, percpu, sizeof(percpu));
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 0);
    x86lint_build_scan_function_guard(b, percpu, sizeof(percpu), NULL);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 0);
    x86lint_build_scan_function_guard(b, ds_load, sizeof(ds_load), ds_marks);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 0);
    x86lint_build_scan_function_guard(b, percpu, sizeof(percpu),
        percpu_marks);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 1);
    // A relocated %gs read of the guard is protection without a named
    // handler: the kernel's setup writes the guard and never reads it.
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_PARTIAL);
    // The %fs:0x28 test does not need the map.
    x86lint_build_scan_function_guard(b, guarded, sizeof(guarded), NULL);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 2);
    assert(x86lint_build_functions(b) == 5);
    x86lint_build_destroy(b);

    // The compiler fingerprint. The canary check decides where there is
    // one -- GCC's SUB against the guard, LLVM's second load -- and ADD 1
    // against INC decides where there is not.
    static const uint8_t gcc_check[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00,  // mov rax, fs:0x28
        0xff, 0xc0,                                            // inc eax
        0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00,  // sub rdx, fs:0x28
        0xc3,
    };
    static const uint8_t llvm_check[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00,  // mov rax, fs:0x28
        0x83, 0xc0, 0x01,                                      // add eax, 1
        0x64, 0x48, 0x8b, 0x0c, 0x25, 0x28, 0x00, 0x00, 0x00,  // mov rcx, fs:0x28
        0xc3,
    };
    static const uint8_t add_one[] = {0x48, 0x83, 0xe8, 0x01, 0xc3};  // sub rax, 1
    static const uint8_t lock_inc[] = {0xf0, 0xff, 0x07, 0xc3};       // lock inc [rdi]
    b = x86lint_build_create();
    assert(b != NULL);
    assert(x86lint_build_scan_function_guard(b, gcc_check, sizeof(gcc_check),
        NULL) == 4);
    x86lint_build_scan_function(b, llvm_check, sizeof(llvm_check));
    x86lint_build_scan_function(b, add_one, sizeof(add_one));
    x86lint_build_scan_function(b, lock_inc, sizeof(lock_inc));
    x86lint_build_scan_function(b, plain, sizeof(plain));
    assert(x86lint_build_fingerprint_functions(b, X86LINT_FP_GCC) == 2);
    assert(x86lint_build_fingerprint_functions(b, X86LINT_FP_LLVM) == 1);
    assert(x86lint_build_fingerprint_functions(b, X86LINT_FP_INCDEC) == 1);
    assert(x86lint_build_fingerprint_functions(b, X86LINT_FP_MIXED) == 0);
    assert(x86lint_build_fingerprint_functions(b, X86LINT_FP_NONE) == 1);
    assert(x86lint_build_fingerprint_instructions(b, X86LINT_FP_GCC) == 6);
    assert(x86lint_build_instructions(b) == 14);
    x86lint_build_destroy(b);

    // The setup is a write: mov gs:[rip+0], rax with the field marked is
    // not a protected function, and leaves the userland rule standing.
    static const uint8_t percpu_store[] = {
        0x65, 0x48, 0x89, 0x05, 0x00, 0x00, 0x00, 0x00,
        0xc3,
    };
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function_guard(b, percpu_store, sizeof(percpu_store),
        percpu_marks);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 0);
    x86lint_build_destroy(b);

    // The converse: a handler named and no examined function reading the
    // guard means the protected functions are outside the sample -- a
    // stripped library whose exports are wrappers -- not that there are none.
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, plain, sizeof(plain));
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_ABSENT);
    x86lint_build_set_evidence(b, true);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_ELSEWHERE);
    // The handler says nothing about frame pointers.
    assert(x86lint_build_verdict(b, X86LINT_BUILD_FRAME_PTR) ==
        X86LINT_BUILD_ABSENT);
    x86lint_build_destroy(b);

    // Every function guarded, which is what -fstack-protector-all produces.
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, guarded, sizeof(guarded));
    x86lint_build_scan_function(b, guarded, sizeof(guarded));
    x86lint_build_set_evidence(b, true);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 2);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_ALL);
    x86lint_build_destroy(b);

    // Counted once per function however many times it reads the guard --
    // a protected function reads it at least twice, loading and comparing.
    b = x86lint_build_create();
    assert(b != NULL);
    uint8_t twice[sizeof(guarded) + 9];
    memcpy(twice, guarded, sizeof(guarded));
    memcpy(twice + sizeof(guarded), guarded, 9);
    x86lint_build_scan_function(b, twice, sizeof(twice));
    assert(x86lint_build_functions(b) == 1);
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 1);
    x86lint_build_destroy(b);

    // No functions at all: the denominator IS the measurement, so its
    // absence is not a zero-percent answer.
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_set_evidence(b, true);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_UNKNOWN);
    assert(x86lint_build_functions(b) == 0);
    x86lint_build_destroy(b);

    // An undecodable byte resyncs, and the guard after it is still found.
    b = x86lint_build_create();
    assert(b != NULL);
    uint8_t broken[1 + sizeof(guarded)];
    broken[0] = 0x06;
    memcpy(broken + 1, guarded, sizeof(guarded));
    x86lint_build_scan_function(b, broken, sizeof(broken));
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 1);
    x86lint_build_destroy(b);

    // Frame pointers: the pair, and only the pair. A `push rbp` that no
    // `mov rbp, rsp` follows is rbp used as a callee-saved register, which is
    // 278 of bash's functions.
    static const uint8_t frame[] = {0x55, 0x48, 0x89, 0xe5, 0xc3};
    static const uint8_t push_only[] = {0x55, 0x31, 0xc0, 0x5d, 0xc3};
    // An endbr64 ahead of the pair, as every address-taken function in a CET
    // binary has, and Go's stack-growth check, which is what a window of zero
    // would have missed on 79% of /bin/go.
    static const uint8_t cet_frame[] = {
        0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5, 0xc3,
    };
    static const uint8_t go_frame[] = {
        0x49, 0x3b, 0x66, 0x10,         // cmp rsp, [r14+0x10]
        0x76, 0x04,                     // jbe .+4
        0x55, 0x48, 0x89, 0xe5,         // push rbp ; mov rbp, rsp
        0xc3,
    };
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, frame, sizeof(frame));
    x86lint_build_scan_function(b, cet_frame, sizeof(cet_frame));
    x86lint_build_scan_function(b, go_frame, sizeof(go_frame));
    x86lint_build_scan_function(b, push_only, sizeof(push_only));
    assert(x86lint_build_functions(b) == 4);
    assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) == 3);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_FRAME_PTR) ==
        X86LINT_BUILD_PARTIAL);
    // The frame-pointer verdict does not consult the canary's handler
    // evidence, which is the canary's alone.
    assert(x86lint_build_count(b, X86LINT_BUILD_CANARY) == 0);
    x86lint_build_destroy(b);

    // The window, pinned from both sides: the pair is a prologue three
    // instructions in and no longer is at four.
    for (int pad = 3; pad <= 4; ++pad) {
        uint8_t buf[4 + sizeof(frame)];
        for (int k = 0; k < pad; ++k) {
            buf[k] = 0x90;              // nop
        }
        memcpy(buf + pad, frame, sizeof(frame));
        b = x86lint_build_create();
        assert(b != NULL);
        x86lint_build_scan_function(b, buf, (size_t) pad + sizeof(frame));
        assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) ==
            (pad == 3 ? 1u : 0u));
        x86lint_build_destroy(b);
    }

    // GCC schedules other work between the two halves, as in a third of its
    // frames: still a frame. Another push between them moves rsp off the
    // saved rbp, and a branch leaves the mov on one path only: neither is.
    // The gap is bounded, and pinned from both sides.
    static const uint8_t scheduled[] = {
        0xf3, 0x0f, 0x1e, 0xfa,         // endbr64
        0x55,                           // push rbp
        0xbf, 0x14, 0x00, 0x00, 0x00,   // mov edi, 0x14
        0x48, 0x8b, 0x05, 0, 0, 0, 0,   // mov rax, [rip]
        0x48, 0x89, 0xe5,               // mov rbp, rsp
        0xc3,
    };
    static const uint8_t pushed[] = {
        0x55, 0x53,                     // push rbp ; push rbx
        0x48, 0x89, 0xe5, 0xc3,         // mov rbp, rsp ; ret
    };
    static const uint8_t branched[] = {
        0x55, 0x74, 0x00,               // push rbp ; je .+0
        0x48, 0x89, 0xe5, 0xc3,         // mov rbp, rsp ; ret
    };
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, scheduled, sizeof(scheduled));
    assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) == 1);
    x86lint_build_scan_function(b, pushed, sizeof(pushed));
    x86lint_build_scan_function(b, branched, sizeof(branched));
    assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) == 1);
    x86lint_build_destroy(b);
    for (int gap = 16; gap <= 17; ++gap) {
        uint8_t buf[1 + 17 + 4];
        buf[0] = 0x55;                  // push rbp
        memset(buf + 1, 0x90, (size_t) gap);    // nop
        memcpy(buf + 1 + gap, (const uint8_t[]) {0x48, 0x89, 0xe5, 0xc3}, 4);
        b = x86lint_build_create();
        assert(b != NULL);
        x86lint_build_scan_function(b, buf, (size_t) gap + 5);
        assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) ==
            (gap == 16 ? 1u : 0u));
        x86lint_build_destroy(b);
    }

    // An assignment to rbp before the pair means the pair is not establishing
    // the frame, whatever it looks like. So does one between its halves.
    static const uint8_t clobbered[] = {
        0x48, 0x89, 0xc5,               // mov rbp, rax
        0x55, 0x48, 0x89, 0xe5,         // push rbp ; mov rbp, rsp
        0xc3,
    };
    b = x86lint_build_create();
    assert(b != NULL);
    static const uint8_t clobbered_between[] = {
        0x55,                           // push rbp
        0x48, 0x89, 0xc5,               // mov rbp, rax
        0x48, 0x89, 0xe5,               // mov rbp, rsp
        0xc3,
    };
    x86lint_build_scan_function(b, clobbered, sizeof(clobbered));
    x86lint_build_scan_function(b, clobbered_between,
        sizeof(clobbered_between));
    assert(x86lint_build_count(b, X86LINT_BUILD_FRAME_PTR) == 0);
    assert(x86lint_build_verdict(b, X86LINT_BUILD_FRAME_PTR) ==
        X86LINT_BUILD_ABSENT);
    x86lint_build_destroy(b);

    // Every function, which only a hand-written or tiny image reaches.
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, frame, sizeof(frame));
    assert(x86lint_build_verdict(b, X86LINT_BUILD_FRAME_PTR) ==
        X86LINT_BUILD_ALL);
    x86lint_build_destroy(b);

    // NULL is accepted everywhere, and an out-of-range property reads back
    // as zero rather than off the end of the arrays.
    x86lint_build_scan_function(NULL, guarded, sizeof(guarded));
    x86lint_build_set_evidence(NULL, true);
    x86lint_build_print(NULL, false);
    assert(x86lint_build_functions(NULL) == 0);
    assert(x86lint_build_count(NULL, X86LINT_BUILD_CANARY) == 0);
    assert(x86lint_build_verdict(NULL, X86LINT_BUILD_CANARY) ==
        X86LINT_BUILD_UNKNOWN);
    b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_scan_function(b, guarded, sizeof(guarded));
    assert(x86lint_build_count(b, (enum x86lint_build_prop) -1) == 0);
    assert(x86lint_build_count(b,
        (enum x86lint_build_prop) X86LINT_BUILD_PROPS) == 0);
    assert(x86lint_build_verdict(b,
        (enum x86lint_build_prop) X86LINT_BUILD_PROPS) ==
        X86LINT_BUILD_UNKNOWN);
    x86lint_build_destroy(b);
    x86lint_build_destroy(NULL);
}

static void thunk_test(void)
{
    // ret ; call *%rax ; jmp *%rcx ; call rel32 ; jmp rel32. The first three
    // are what a routed build does not contain; the last two are direct, and
    // whether they reach a thunk is not in the bytes.
    static const uint8_t code[] = {
        0xc3,                            // ret
        0xff, 0xd0,                      // call *%rax
        0xff, 0xe1,                      // jmp *%rcx
        0xe8, 0x00, 0x00, 0x00, 0x00,    // call .+0
        0xe9, 0x00, 0x00, 0x00, 0x00,    // jmp .+0
    };
    x86lint_thunk *t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, code, sizeof(code), NULL);
    assert(x86lint_thunk_instructions(t) == 5);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE) == 1);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE) == 2);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_ROUTED) == 0);
    // Without evidence from the container nothing names a thunk, so a build
    // that never opted in is what this is -- not a hole in one.
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_BARE);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_BARE);
    assert(x86lint_thunk_findings(t) == 0);
    x86lint_thunk_destroy(t);

    // The same bytes with the thunk named: now the bare transfers are a hole
    // in a mitigation the build asked for, on both axes, and a finding.
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, code, sizeof(code), NULL);
    x86lint_thunk_set_evidence(t, 4, 2, false, false);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_ROUTED) == 4);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_PARTIAL);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_PARTIAL);
    assert(x86lint_thunk_findings(t) == 1);
    x86lint_thunk_destroy(t);

    // A routed count of zero with the symbol present is the linked case: the
    // relocations are gone and the name carries the verdict.
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, code, sizeof(code), NULL);
    x86lint_thunk_set_evidence(t, 0, 0, true, false);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_PARTIAL);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_BARE);
    x86lint_thunk_destroy(t);

    // A thunk's own body is excluded, and it has to be: the return
    // trampoline GCC emits ends in the very RET it exists to replace, so
    // counting it would report the mitigation as the hole. Here the whole
    // buffer is thunk body, which leaves nothing bare -- the fully routed
    // verdict an image that defines its own thunks must be able to reach.
    uint8_t bodies[sizeof(code)];
    memset(bodies, 1, sizeof(bodies));
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, code, sizeof(code), bodies);
    assert(x86lint_thunk_instructions(t) == 5);   // still decoded
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE) == 0);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE) == 0);
    x86lint_thunk_set_evidence(t, 3, 1, false, false);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_ROUTED);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_ROUTED);
    assert(x86lint_thunk_findings(t) == 0);
    x86lint_thunk_destroy(t);

    // Marking only the RET leaves the two indirect branches counted, which
    // pins that the exclusion is per byte and not per buffer.
    memset(bodies, 0, sizeof(bodies));
    bodies[0] = 1;
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, code, sizeof(code), bodies);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE) == 0);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE) == 2);
    // Nothing of the kind and nothing named: there is no verdict to give.
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_NONE);
    x86lint_thunk_destroy(t);

    // A paravirt site: `call *pv_ops+N(%rip)` with its displacement marked,
    // next to the same encoding unmarked. Only the marked one leaves the bare
    // count, and the verdict is judged on what remains.
    static const uint8_t pv[] = {
        0xff, 0x15, 0x00, 0x00, 0x00, 0x00,  // call *0x0(%rip): pv_ops
        0xff, 0x15, 0x00, 0x00, 0x00, 0x00,  // call *0x0(%rip): other
    };
    uint8_t pv_marks[sizeof(pv)] = {0};
    pv_marks[2] = X86LINT_THUNK_MARK_PARAVIRT;  // the relocated disp32
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, pv, sizeof(pv), pv_marks);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_PARAVIRT) == 1);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE) == 1);
    x86lint_thunk_set_evidence(t, 0, 1, false, false);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_PARTIAL);
    x86lint_thunk_destroy(t);
    pv_marks[8] = X86LINT_THUNK_MARK_PARAVIRT;
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, pv, sizeof(pv), pv_marks);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_PARAVIRT) == 2);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE) == 0);
    x86lint_thunk_set_evidence(t, 0, 1, false, false);
    assert(x86lint_thunk_verdict(t, X86LINT_THUNK_INDIRECT) ==
        X86LINT_THUNK_ROUTED);
    assert(x86lint_thunk_findings(t) == 0);
    x86lint_thunk_destroy(t);

    // IRETQ, IRETD, far RET and RET imm16: only the near forms are what a
    // return thunk replaces, so the interrupt and far returns are not
    // counted, while `ret $8` is.
    static const uint8_t rets[] = {
        0x48, 0xcf,         // iretq
        0xcf,               // iretd
        0xcb,               // lret
        0xc2, 0x08, 0x00,   // ret $8
    };
    t = x86lint_thunk_create();
    assert(t != NULL);
    x86lint_thunk_scan(t, rets, sizeof(rets), NULL);
    assert(x86lint_thunk_instructions(t) == 4);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE) == 1);
    x86lint_thunk_destroy(t);

    // An undecodable byte resyncs and is tallied, as everywhere else.
    t = x86lint_thunk_create();
    assert(t != NULL);
    static const uint8_t broken[] = {0x06, 0xc3};
    x86lint_thunk_scan(t, broken, sizeof(broken), NULL);
    assert(x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE) == 1);
    assert(x86lint_thunk_instructions(t) == 1);
    x86lint_thunk_destroy(t);

    // NULL is accepted everywhere, and an out-of-range kind or axis reads
    // back as zero rather than off the end of the arrays.
    x86lint_thunk_scan(NULL, code, sizeof(code), NULL);
    x86lint_thunk_set_evidence(NULL, 1, 1, true, true);
    assert(x86lint_thunk_count(NULL, X86LINT_THUNK_RET_BARE) == 0);
    assert(x86lint_thunk_instructions(NULL) == 0);
    assert(x86lint_thunk_findings(NULL) == 0);
    assert(x86lint_thunk_verdict(NULL, X86LINT_THUNK_RETURNS) ==
        X86LINT_THUNK_NONE);
    assert(x86lint_thunk_print(NULL, false) == 0);
    t = x86lint_thunk_create();
    assert(t != NULL);
    assert(x86lint_thunk_count(t, (enum x86lint_thunk_kind) -1) == 0);
    assert(x86lint_thunk_count(t,
        (enum x86lint_thunk_kind) X86LINT_THUNK_KINDS) == 0);
    assert(x86lint_thunk_verdict(t, (enum x86lint_thunk_axis) 7) ==
        X86LINT_THUNK_NONE);
    x86lint_thunk_destroy(t);
    x86lint_thunk_destroy(NULL);
}

// Scan `code` at 0x1000 with a fresh zero-extension audit and return the
// count of `kind`, asserting no other kind was found.
static size_t zext_scan_one(const uint8_t *code, size_t len,
                            enum x86lint_zext_kind kind)
{
    x86lint_zext *z = x86lint_zext_create();
    assert(z != NULL);
    x86lint_zext_scan(z, code, len, 0x1000);
    size_t n = x86lint_zext_count(z, kind);
    size_t all = x86lint_zext_count(z, X86LINT_ZEXT_CHECKED) +
        x86lint_zext_count(z, X86LINT_ZEXT_INDEX) +
        x86lint_zext_count(z, X86LINT_ZEXT_BASE) +
        x86lint_zext_count(z, X86LINT_ZEXT_ARITH);
    assert(all == n);
    x86lint_zext_destroy(z);
    return n;
}

static void zext_test(void)
{
#define CVTTSD2SI_RAX 0xf2, 0x48, 0x0f, 0x2c, 0xc0   // cvttsd2si rax, xmm0
#define CMP_EAX_5 0x83, 0xf8, 0x05                   // cmp eax, 5
#define LOAD_IDX_RAX 0x8b, 0x0c, 0x83                // mov ecx, [rbx+rax*4]
    // The planted-bug shape: an i32 from a 64-bit truncation, compared as
    // 32 bits and then used whole as an index.
    static const uint8_t index[] = {CVTTSD2SI_RAX, CMP_EAX_5, LOAD_IDX_RAX,
                                    0xc3};
    assert(zext_scan_one(index, sizeof(index), X86LINT_ZEXT_CHECKED) == 1);
    x86lint_zext *z = x86lint_zext_create();
    x86lint_zext_scan(z, index, sizeof(index), 0x1000);
    size_t nf = 0;
    const x86lint_zext_finding *f = x86lint_zext_findings(z, &nf);
    assert(nf == 1 && f[0].def_addr == 0x1000 && f[0].read32_addr == 0x1005 &&
           f[0].wide_addr == 0x1008 && f[0].def_iclass == XED_ICLASS_CVTTSD2SI);
    x86lint_zext_destroy(z);

    // A 32-bit read that is not a compare: still mixed widths, but no
    // bounds check is missing its upper half.
    static const uint8_t stored[] = {CVTTSD2SI_RAX, 0x89, 0x07, LOAD_IDX_RAX,
                                     0xc3};     // mov [rdi], eax
    assert(zext_scan_one(stored, sizeof(stored), X86LINT_ZEXT_INDEX) == 1);

    // movl eax, eax in between redefines it, zero-extended.
    static const uint8_t extended[] = {CVTTSD2SI_RAX, 0x89, 0xc0, CMP_EAX_5,
                                       LOAD_IDX_RAX, 0xc3};
    assert(zext_scan_one(extended, sizeof(extended), X86LINT_ZEXT_INDEX) == 0);

    // A sign-extended i32 agrees with itself at both widths.
    static const uint8_t movsxd[] = {0x48, 0x63, 0xc1, CMP_EAX_5, LOAD_IDX_RAX,
                                     0xc3};
    assert(zext_scan_one(movsxd, sizeof(movsxd), X86LINT_ZEXT_INDEX) == 0);

    // Only 64-bit readers: nothing says the value is an i32.
    static const uint8_t wide[] = {0x48, 0x01, 0xc8, LOAD_IDX_RAX, 0xc3};
    assert(zext_scan_one(wide, sizeof(wide), X86LINT_ZEXT_INDEX) == 0);

    // The definition travels through a frame slot and a register copy: the
    // 32-bit read is of the reload, the index use of the copy.
    static const uint8_t travels[] = {
        CVTTSD2SI_RAX,
        0x48, 0x89, 0x45, 0xf8,     // mov [rbp-8], rax
        0x48, 0x8b, 0x55, 0xf8,     // mov rdx, [rbp-8]
        0x83, 0xfa, 0x05,           // cmp edx, 5
        0x48, 0x89, 0xc1,           // mov rcx, rax
        0x8b, 0x14, 0x8b,           // mov edx, [rbx+rcx*4]
        0xc3,
    };
    assert(zext_scan_one(travels, sizeof(travels), X86LINT_ZEXT_CHECKED) == 1);

    // Definitions flow across a branch to its target.
    static const uint8_t joined[] = {CVTTSD2SI_RAX, CMP_EAX_5, 0x74, 0x00,
                                     LOAD_IDX_RAX, 0xc3};
    assert(zext_scan_one(joined, sizeof(joined), X86LINT_ZEXT_CHECKED) == 1);

    // The phi TurboFan builds for ToInt32 of a Smi-or-double: the Smi path
    // writes 32 bits, the deferred double path a 64-bit truncation, and the
    // join is bounds-checked as 32 bits and used whole as an index.
    static const uint8_t phi[] = {
        0x74, 0x07,                         // 0:  je 9
        0xb9, 0x05, 0x00, 0x00, 0x00,       // 2:  mov ecx, 5
        0xeb, 0x05,                         // 7:  jmp 14
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // 9:  cvttsd2si rcx, xmm0
        0x83, 0xf9, 0x05,                   // 14: cmp ecx, 5
        0x8b, 0x14, 0x8b,                   // 17: mov edx, [rbx+rcx*4]
        0xc3,
    };
    assert(zext_scan_one(phi, sizeof(phi), X86LINT_ZEXT_CHECKED) == 1);
    // ... and the same with the deferred path zero-extending its result.
    static const uint8_t phi_zx[] = {
        0x74, 0x07,                         // 0:  je 9
        0xb9, 0x05, 0x00, 0x00, 0x00,       // 2:  mov ecx, 5
        0xeb, 0x07,                         // 7:  jmp 16
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // 9:  cvttsd2si rcx, xmm0
        0x89, 0xc9,                         // 14: mov ecx, ecx
        0x83, 0xf9, 0x05,                   // 16: cmp ecx, 5
        0x8b, 0x14, 0x8b,                   // 19: mov edx, [rbx+rcx*4]
        0xc3,
    };
    assert(zext_scan_one(phi_zx, sizeof(phi_zx), X86LINT_ZEXT_INDEX) == 0);

    // A POP restores what the same register's PUSH saved, past arguments
    // pushed for the call in between (the callee pops those).
#define CMP_ECX_5 0x83, 0xf9, 0x05                   // cmp ecx, 5
#define LOAD_IDX_RCX 0x8b, 0x14, 0x8b                // mov edx, [rbx+rcx*4]
#define CALL0 0xe8, 0x00, 0x00, 0x00, 0x00
    static const uint8_t saved[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x51,                               // push rcx
        0xf2, 0x48, 0x0f, 0x2c, 0xd0,       // cvttsd2si rdx, xmm0
        0x52,                               // push rdx (an argument)
        CALL0,
        0x59,                               // pop rcx
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(saved, sizeof(saved), X86LINT_ZEXT_CHECKED) == 0);
    static const uint8_t saved_def[] = {
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // cvttsd2si rcx, xmm0
        0x51, CALL0, 0x59,                  // push rcx; call; pop rcx
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(saved_def, sizeof(saved_def),
                         X86LINT_ZEXT_CHECKED) == 1);
    // With no call in between, a POP takes the top of the stack whatever
    // register it pops into, as a baseline compiler's value stack does.
    static const uint8_t shuffled[] = {
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // cvttsd2si rcx, xmm0
        0xba, 0x05, 0x00, 0x00, 0x00,       // mov edx, 5
        0x51, 0x52,                         // push rcx; push rdx
        0x59, 0x5e,                         // pop rcx; pop rsi
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(shuffled, sizeof(shuffled),
                         X86LINT_ZEXT_CHECKED) == 0);
    static const uint8_t shuffled_def[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0xf2, 0x48, 0x0f, 0x2c, 0xd0,       // cvttsd2si rdx, xmm0
        0x51, 0x52,                         // push rcx; push rdx
        0x59, 0x5e,                         // pop rcx; pop rsi
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(shuffled_def, sizeof(shuffled_def),
                         X86LINT_ZEXT_CHECKED) == 1);
    // A load of [rsp+8k] reads the k-th push from the top while no call or
    // store has intervened.
    static const uint8_t reload[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x51, 0x50,                         // push rcx; push rax
        0x48, 0x8b, 0x4c, 0x24, 0x08,       // mov rcx, [rsp+8]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(reload, sizeof(reload), X86LINT_ZEXT_CHECKED) == 0);
    static const uint8_t reload_def[] = {
        0xf2, 0x48, 0x0f, 0x2c, 0xd0,       // cvttsd2si rdx, xmm0
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x52, 0x51,                         // push rdx; push rcx
        0x48, 0x8b, 0x4c, 0x24, 0x08,       // mov rcx, [rsp+8]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(reload_def, sizeof(reload_def),
                         X86LINT_ZEXT_CHECKED) == 1);
    static const uint8_t reload_called[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x51, CALL0,                        // push rcx; call
        0x48, 0x8b, 0x0c, 0x24,             // mov rcx, [rsp]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(reload_called, sizeof(reload_called),
                         X86LINT_ZEXT_CHECKED) == 1);
    static const uint8_t reload_stored[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x51,                               // push rcx
        0x89, 0x04, 0x24,                   // mov [rsp], eax
        0x48, 0x8b, 0x0c, 0x24,             // mov rcx, [rsp]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(reload_stored, sizeof(reload_stored),
                         X86LINT_ZEXT_CHECKED) == 1);

    // A 64-bit spill of a zero-extended value reloads zero-extended; a
    // 32-bit spill reloaded as 64 bits brings back stale upper bytes.
    static const uint8_t spill64[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x48, 0x89, 0x4d, 0xf8,             // mov [rbp-8], rcx
        CALL0,
        0x48, 0x8b, 0x4d, 0xf8,             // mov rcx, [rbp-8]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(spill64, sizeof(spill64), X86LINT_ZEXT_CHECKED) == 0);
    static const uint8_t spill32[] = {
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
        0x89, 0x4d, 0xf8,                   // mov [rbp-8], ecx
        CALL0,
        0x48, 0x8b, 0x4d, 0xf8,             // mov rcx, [rbp-8]
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(spill32, sizeof(spill32), X86LINT_ZEXT_CHECKED) == 1);

    // A 64-bit range check saw the upper half; the INT64_MIN test that
    // follows a 64-bit truncation (cmp r, 1; jo) did not.
    static const uint8_t ranged[] = {
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // cvttsd2si rcx, xmm0
        0x48, 0x81, 0xf9, 0xff, 0x3f, 0x00, 0x00,   // cmp rcx, 0x3fff
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(ranged, sizeof(ranged), X86LINT_ZEXT_INDEX) == 1);
    static const uint8_t overflow_test[] = {
        0xf2, 0x48, 0x0f, 0x2c, 0xc8,       // cvttsd2si rcx, xmm0
        0x48, 0x83, 0xf9, 0x01,             // cmp rcx, 1
        0x70, 0x00,                         // jo .+0
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(overflow_test, sizeof(overflow_test),
                         X86LINT_ZEXT_CHECKED) == 1);

    // A counter stepped by a constant from a known extension stays one.
    static const uint8_t counter[] = {
        0x31, 0xc9,                         // xor ecx, ecx
        0x48, 0x83, 0xc1, 0x01,             // add rcx, 1
        CMP_ECX_5, LOAD_IDX_RCX, 0xc3,
    };
    assert(zext_scan_one(counter, sizeof(counter), X86LINT_ZEXT_CHECKED) == 0);
#undef CMP_ECX_5
#undef LOAD_IDX_RCX
#undef CALL0

    // A call leaves every register unknown.
    static const uint8_t called[] = {CVTTSD2SI_RAX, CMP_EAX_5,
                                     0xe8, 0x00, 0x00, 0x00, 0x00,
                                     LOAD_IDX_RAX, 0xc3};
    assert(zext_scan_one(called, sizeof(called), X86LINT_ZEXT_INDEX) == 0);

    // A whole-register base rather than an index.
    static const uint8_t base[] = {CVTTSD2SI_RAX, CMP_EAX_5, 0x8b, 0x08, 0xc3};
    assert(zext_scan_one(base, sizeof(base), X86LINT_ZEXT_BASE) == 1);
#undef CVTTSD2SI_RAX
#undef CMP_EAX_5
#undef LOAD_IDX_RAX
}

static void jcc_test(void)
{
    // The boundary condition, one two-byte Jcc placed three ways. The scan
    // takes the address from the caller, so the fixture needs no padding:
    // 0x1000 is clear of the boundary, 0x101e ends exactly on it (last byte
    // 0x101f), and 0x101f crosses it.
    static const uint8_t je[] = {0x74, 0x00};   // je .+0
    struct {
        uint64_t vaddr;
        size_t touching;
    } places[] = {{0x1000, 0}, {0x101e, 1}, {0x101f, 1}};
    for (size_t p = 0; p < sizeof(places) / sizeof(places[0]); ++p) {
        x86lint_jcc *jcc = x86lint_jcc_create();
        assert(jcc != NULL);
        x86lint_jcc_scan(jcc, je, sizeof(je), places[p].vaddr);
        assert(x86lint_jcc_count(jcc, X86LINT_JCC_COND) == 1);
        assert(x86lint_jcc_touching(jcc, X86LINT_JCC_COND) ==
            places[p].touching);
        // One witness is proof that whatever produced this did not pad it,
        // however little code there is; no witness over two bytes of scope
        // proves nothing at all.
        assert(x86lint_jcc_verdict(jcc) == (places[p].touching != 0
            ? X86LINT_JCC_ABSENT : X86LINT_JCC_UNKNOWN));
        x86lint_jcc_destroy(jcc);
    }

    // Kinds, and that only Jcc and JMP contribute to the verdict's scope: a
    // CALL that touches cannot make a verdict on its own.
    x86lint_jcc *jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    static const uint8_t kinds[] = {
        0x74, 0x00,                          // je .+0
        0xeb, 0x00,                          // jmp .+0
        0xe8, 0x00, 0x00, 0x00, 0x00,        // call .+0
        0xc3,                                // ret
    };
    x86lint_jcc_scan(jcc, kinds, sizeof(kinds), 0x1000);
    assert(x86lint_jcc_instructions(jcc) == 4);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_COND) == 1);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_UNCOND) == 1);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_CALL) == 1);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_RET) == 1);
    // Jcc 2 bytes + JMP 2 bytes = 4 scope bytes, so 4/32 = 0.125 expected.
    assert(x86lint_jcc_expected_centi(jcc) == 12);
    x86lint_jcc_destroy(jcc);

    // A CALL alone, placed across a boundary: counted, and still no verdict.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    static const uint8_t call[] = {0xe8, 0x00, 0x00, 0x00, 0x00};
    x86lint_jcc_scan(jcc, call, sizeof(call), 0x101e);
    assert(x86lint_jcc_touching(jcc, X86LINT_JCC_CALL) == 1);
    assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_UNKNOWN);
    x86lint_jcc_destroy(jcc);

    // The fused pair is why the unit is measured from the compare's first
    // byte: here the compare ends on the boundary and the Jcc begins after
    // it, so neither instruction touches one and the pair straddles it. The
    // Jcc is counted under COND as well, and the pair does not become a
    // witness -- the verdict stays UNKNOWN on two bytes of scope.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    static const uint8_t fused[] = {
        0x39, 0xd8,     // cmp eax, ebx
        0x74, 0x00,     // je .+0
    };
    x86lint_jcc_scan(jcc, fused, sizeof(fused), 0x101e);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_COND) == 1);
    assert(x86lint_jcc_touching(jcc, X86LINT_JCC_COND) == 0);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_FUSED) == 1);
    assert(x86lint_jcc_touching(jcc, X86LINT_JCC_FUSED) == 1);
    assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_UNKNOWN);
    x86lint_jcc_destroy(jcc);

    // An undecodable byte between the compare and the Jcc is not a fusible
    // pair: the sweep resynchronized, so it does not know what precedes.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    static const uint8_t broken[] = {
        0x39, 0xd8,     // cmp eax, ebx
        0x06,           // invalid in 64-bit mode
        0x74, 0x00,     // je .+0
    };
    x86lint_jcc_scan(jcc, broken, sizeof(broken), 0x1000);
    assert(x86lint_jcc_skipped(jcc) == 1);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_COND) == 1);
    assert(x86lint_jcc_count(jcc, X86LINT_JCC_FUSED) == 0);
    x86lint_jcc_destroy(jcc);

    // The sample threshold, pinned from both sides. A Jcc every four bytes
    // from a 32-byte boundary can never touch one (its address is 0, 4, ...
    // 28 mod 32), so each scan adds two scope bytes and no witness. 128 of
    // them is 256 bytes, which is 32 times the eight expected witnesses the
    // MITIGATED verdict requires; 127 is one short of it, and a clean scan
    // that small says nothing.
    static const uint8_t padded_je[] = {0x74, 0x00, 0x90, 0x90};
    for (int n = 127; n <= 128; ++n) {
        jcc = x86lint_jcc_create();
        assert(jcc != NULL);
        for (int i = 0; i < n; ++i) {
            x86lint_jcc_scan(jcc, padded_je, sizeof(padded_je),
                0x1000 + 4 * (uint64_t) i);
        }
        assert(x86lint_jcc_count(jcc, X86LINT_JCC_COND) == (size_t) n);
        assert(x86lint_jcc_touching(jcc, X86LINT_JCC_COND) == 0);
        assert(x86lint_jcc_expected_centi(jcc) == (uint64_t) n * 2 * 100 / 32);
        assert(x86lint_jcc_verdict(jcc) == (n == 128
            ? X86LINT_JCC_MITIGATED : X86LINT_JCC_UNKNOWN));
        if (n == 128) {
            // One witness on top of an otherwise padded scan is the mixed
            // link: far below chance, but proof that something was not
            // padded.
            x86lint_jcc_scan(jcc, je, sizeof(je), 0x101e);
            assert(x86lint_jcc_touching(jcc, X86LINT_JCC_COND) == 1);
            assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_PARTIAL);
        }
        x86lint_jcc_destroy(jcc);
    }

    // Witnesses at the rate chance predicts, which is what unpadded code
    // looks like: a Jcc every 32 bytes, each one ending on the boundary.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    for (int i = 0; i < 128; ++i) {
        x86lint_jcc_scan(jcc, je, sizeof(je), 0x101e + 32 * (uint64_t) i);
    }
    assert(x86lint_jcc_touching(jcc, X86LINT_JCC_COND) == 128);
    assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_ABSENT);
    x86lint_jcc_destroy(jcc);

    // NULL is accepted everywhere.
    x86lint_jcc_scan(NULL, je, sizeof(je), 0x1000);
    assert(x86lint_jcc_count(NULL, X86LINT_JCC_COND) == 0);
    assert(x86lint_jcc_touching(NULL, X86LINT_JCC_COND) == 0);
    assert(x86lint_jcc_instructions(NULL) == 0);
    assert(x86lint_jcc_skipped(NULL) == 0);
    assert(x86lint_jcc_expected_centi(NULL) == 0);
    assert(x86lint_jcc_verdict(NULL) == X86LINT_JCC_UNKNOWN);
    assert(x86lint_jcc_findings(NULL, X86LINT_TARGET_SKYLAKE) == 0);
    assert(x86lint_jcc_print(NULL, X86LINT_TARGET_GENERIC, false) == 0);
    x86lint_jcc_destroy(NULL);

    // An out-of-range kind reads back as zero rather than off the end of the
    // arrays.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    x86lint_jcc_scan(jcc, je, sizeof(je), 0x101e);
    assert(x86lint_jcc_count(jcc, (enum x86lint_jcc_kind) -1) == 0);
    assert(x86lint_jcc_count(jcc,
        (enum x86lint_jcc_kind) X86LINT_JCC_KINDS) == 0);
    assert(x86lint_jcc_touching(jcc, (enum x86lint_jcc_kind) -1) == 0);
    // Only -t skylake makes the absent mitigation a finding; the
    // conservative default must not, or every unpadded binary fails.
    assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_ABSENT);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SKYLAKE) == 1);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_GENERIC) == 0);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SANDYBRIDGE) == 0);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_ICELAKE) == 0);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SAPPHIRERAPIDS) == 0);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_ZEN) == 0);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SILVERMONT) == 0);
    x86lint_jcc_destroy(jcc);

    // A mitigated scan is not a finding even on the affected core, and an
    // undecidable one is not either: only a witness makes one.
    jcc = x86lint_jcc_create();
    assert(jcc != NULL);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SKYLAKE) == 0);
    for (int i = 0; i < 128; ++i) {
        x86lint_jcc_scan(jcc, padded_je, sizeof(padded_je),
            0x1000 + 4 * (uint64_t) i);
    }
    assert(x86lint_jcc_verdict(jcc) == X86LINT_JCC_MITIGATED);
    assert(x86lint_jcc_findings(jcc, X86LINT_TARGET_SKYLAKE) == 0);
    x86lint_jcc_destroy(jcc);
}

static void model_check_test(void)
{
    // The differential proper: every claim this file's tables make about
    // instruction semantics must agree with the XED linked into this binary.
    // A disagreement is a defect in a shipped check's soundness argument, not
    // a test-fixture problem, so it fails the suite.
    size_t iforms = 0;
    size_t flaws = x86lint_model_check(false, &iforms);
    if (flaws != 0) {
        // Re-run verbose so the failure names what disagreed, then abort.
        x86lint_model_check(true, NULL);
    }
    assert(flaws == 0);

    // A walk that examined nothing would report zero disagreements too. XED's
    // table is thousands of nodes; pin the order of magnitude rather than the
    // count, which moves with every XED release.
    assert(iforms > 1000);
}

// The build scan's branch reports (x86lint_build_set_branch_fn), which let
// -p resolve calls without decoding the code twice, must be exactly what
// x86lint_branches_scan reports for the same bytes.
struct branch_log {
    size_t n;
    enum x86lint_branch_kind kind[8];
    uint64_t site[8], target[8];
};

static void branch_log_cb(void *ctx, enum x86lint_branch_kind kind,
                          uint64_t site, uint64_t target)
{
    struct branch_log *log = ctx;
    assert(log->n < 8);
    log->kind[log->n] = kind;
    log->site[log->n] = site;
    log->target[log->n] = target;
    log->n++;
}

static void build_branches_test(void)
{
    static const uint8_t code[] = {
        0xe8, 0x10, 0x00, 0x00, 0x00,               // call 0x1015
        0xff, 0x15, 0x20, 0x00, 0x00, 0x00,         // call [rip+0x20]
        0xeb, 0x02,                                 // jmp 0x100f
        0xff, 0xe0,                                 // jmp rax: no target
        0xff, 0x25, 0x30, 0x00, 0x00, 0x00,         // jmp [rip+0x30]
        0xc3,                                       // ret
    };
    struct branch_log swept = {0}, scanned = {0}, frag = {0}, none = {0};
    assert(x86lint_branches_scan(code, sizeof(code), 0x1000, branch_log_cb,
        &swept) == 6);
    assert(swept.n == 4);
    assert(swept.kind[0] == X86LINT_BRANCH_CALL && swept.site[0] == 0x1000 &&
        swept.target[0] == 0x1015);
    assert(swept.kind[1] == X86LINT_BRANCH_CALL_MEM &&
        swept.site[1] == 0x1005 && swept.target[1] == 0x102b);
    assert(swept.kind[2] == X86LINT_BRANCH_JMP && swept.target[2] == 0x100f);
    assert(swept.kind[3] == X86LINT_BRANCH_JMP_MEM &&
        swept.site[3] == 0x100f && swept.target[3] == 0x1045);

    x86lint_build *b = x86lint_build_create();
    assert(b != NULL);
    x86lint_build_set_branch_fn(b, branch_log_cb, &scanned);
    assert(x86lint_build_scan_function_at(b, code, sizeof(code), 0x1000,
        NULL) == 6);
    assert(memcmp(&scanned, &swept, sizeof(swept)) == 0);
    // A cold fragment's calls are calls too.
    x86lint_build_set_branch_fn(b, branch_log_cb, &frag);
    x86lint_build_scan_cold_fragment_at(b, code, sizeof(code), 0x1000, NULL);
    assert(memcmp(&frag, &swept, sizeof(swept)) == 0);
    // Without an address there is nothing to report against, and a NULL
    // callback stops the reports.
    x86lint_build_set_branch_fn(b, branch_log_cb, &none);
    x86lint_build_scan_function_at(b, code, sizeof(code),
        X86LINT_BUILD_NO_VADDR, NULL);
    x86lint_build_scan_function(b, code, sizeof(code));
    x86lint_build_scan_cold_fragment(b, code, sizeof(code), NULL);
    x86lint_build_set_branch_fn(b, NULL, NULL);
    x86lint_build_scan_function_at(b, code, sizeof(code), 0x1000, NULL);
    assert(none.n == 0);
    // The reports change no count: the six scans are four functions and two
    // fragments either way.
    assert(x86lint_build_functions(b) == 4);
    assert(x86lint_build_fragments(b) == 2);
    x86lint_build_destroy(b);
    x86lint_build_set_branch_fn(NULL, branch_log_cb, &none);
}

int main(int argc, char *argv[])
{
    xed_tables_init();
    xed_set_verbosity(0);

    check_suboptimal_nops_test();
    check_oversized_immediate_test();
    check_oversized_test_immediate_test();
    check_test_minus_one_test();
    check_oversized_add_sub_128_test();
    check_oversized_logic_immediate_test();
    check_lcp_imm16_test();
    check_unneeded_rex_test();
    check_cmp_zero_test();
    check_dead_compare_test();
    check_mov_zero_test();
    check_implicit_register_test();
    check_implicit_immediate_test();
    check_and_strength_reduce_test();
    check_and_minus_one_test();
    check_xor_to_not_test();
    check_superfluous_lock_prefix_test();
    check_rep_ret_test();
    check_notrack_call_test();
    check_unprobed_stack_allocation_test();
    undefined_flag_read_test();
    unwind_check_test();
    check_xchg_accumulator_test();
    check_oversized_branch_test();
    check_mov_self_test();
    check_add_sub_zero_test();
    check_or_xor_zero_test();
    check_and_zero_test();
    check_inc_dec_test();
    check_mov_modrm_imm_test();
    check_unneeded_sib_test();
    check_unneeded_zero_displacement_test();
    check_oversized_displacement_test();
    check_unneeded_movsxd_test();
    check_unneeded_movsx_test();
    check_sub_self_test();
    check_or_and_self_test();
    check_imul_to_lea_test();
    check_lea_to_mov_test();
    check_lea_to_add_test();
    check_oversized_lea_width_test();
    check_shift_zero_test();
    check_shl_one_test();
    check_sse_mov_opcode_test();
    check_sse_zero_idiom_test();
    check_oversized_evex_test();
    check_oversized_vex_test();
    check_vex_operand_order_test();
    check_vpermil_shufps_test();
    check_flag_liveness_test();
    check_flag_liveness_corners_test();
    check_reg_liveness_test();
    check_zero_extend_mov_self_test();
    check_redundant_reextension_test();
    check_upper32_identity_gate_test();
    check_redundant_flags_test();
    check_split_compare_branch();
    check_shr_compare_sar();
    check_zeroed_condition_test();
    check_movimm_condition_test();
    check_redundant_shift_test();
    check_const_remat_test();
    check_frame_reload_test();
    check_frame_forward_test();
    check_frame_held_test();
    check_frame_dead_store_test();
    check_frame_silent_store_test();
    check_frame_bitcast_test();
    check_small_sound_test();
    check_and_mask_oversized_test();
    check_test_mem_byte_test();
    check_bitscan_default_test();
    check_branch_to_next_test();
    check_vecop_fold_test();
    check_commuted_vecop_fold_test();
    check_vec_transfer_fold_test();
    check_cas_fetch_op_test();
    check_lea_fold_test();
    check_mov_const_fold_test();
    check_load_extend_fold_test();
    check_load_compare_fold_test();
    check_load_alu_fold_test();
    check_add_memop_fold_test();
    check_or_memop_fold_test();
    check_add_lea_fold_test();
    check_mulx_fold_test();
    check_mov_add_lea_test();
    check_mov_copy_foldable_test();
    check_shift_pair_extend_test();
    check_cmp_one_branch_test();
    check_cmp_128_branch_test();
    check_cmp_sub_test();
    check_sub_cmp_test();
    check_bts_test();
    check_add_cmp_test();
    check_mov_and_test_test();
    check_shr_extension_test();
    check_store_forwarding_test();
    check_extend_to_r16_test();
    check_bsf_dep_test();
    check_and_movzx_test();
    check_repeated_jcc_test();
    check_setcc_add_carry_test();
    check_cmov_mov_test();
    check_cmov_be_compare_test();
    check_oversized_vex_displacement_test();
    check_setcc_branch_test();
    check_setcc_movzx_test();
    check_setcc_invert_test();
    check_popcnt_false_dep_test();
    check_sse_merge_false_dep_test();
    check_vex_merge_false_dep_test();
    check_scalar_move_false_dep_test();
    check_narrow_move_merge_test();
    check_avx_sse_transition_test();
    check_missing_andn_test();
    check_missing_blsr_test();
    check_missing_blsmsk_test();
    check_missing_blsi_test();
    check_missing_bzhi_test();
    check_missing_shlx_test();
    check_missing_movbe_test();
    check_missing_apx_ndd_test();
    check_missing_apx_setzu_test();
    check_endbr64_target_test();
    check_decode_resync_test();
    summary_functions_test();
    finding_callback_test();
    finding_partners_test();
    census_test();
    regs_test();
    consts_test();
    offsets_test();
    inline_test();
    mask_relocated_test();
    mask_jump_tables_test();
    build_test();
    build_branches_test();
    thunk_test();
    jcc_test();
    zext_test();
    model_check_test();

    // Integration sweep: one buffer through check_instructions, asserted per
    // category rather than as a bare total (a total alone lets one check
    // regress while another starts firing on the same bytes). The two NOPs
    // pin the disabled state of the in-sweep NOP check: re-enabling it shows
    // up as an unexpected extra finding.
    static const uint8_t inst[] = {
        0x90, 0x90,  // nop ; nop (no finding: the NOP check is disabled)
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // mov rax, 0 (imm64 fits imm32; mov_zero flags only the composed imm32 form)
        0x05, 0x80, 0x00, 0x00, 0x00,  // add eax, 0x80 (-> sub eax, -128; CF dies at the cmp below)
        0x40, 0xc9,  // rex leave (the prefix does nothing)
        0x83, 0xff, 0x00,  // cmp edi, 0 (dead: the add below overwrites the flags unread, and deletion supersedes the test edi, edi rewrite)
        0x81, 0xC0, 0x00, 0x01, 0x00, 0x00,  // add eax, 0x100 (modrm -> accumulator form)
        0x05, 0x01, 0x00, 0x00, 0x00,  // add eax, 1 (imm32 -> imm8; the inc rewrite stays gated: rcl reads CF)
        0xc1, 0xd0, 0x01,  // rcl eax, 1 (C1 ib -> D1)
        0x83, 0xe0, 0xff,  // and eax, -1 (-> test eax, eax)
        0x89, 0xc8,  // mov eax, ecx (32-bit kill: keeps the gated and eax, -1 firing)
        0xf0, 0x87, 0x07,  // lock xchg [rdi], eax (LOCK is implicit in XCHG)
        0x48, 0x8d, 0x47, 0x08,  // lea rax, [rdi+8] (-> lea eax, [rdi+8])
        0x89, 0xc8,  // mov eax, ecx (kills rax's bits 32-63 for the lea)
        0x66, 0x0f, 0xef, 0xc0,  // pxor xmm0, xmm0 (-> xorps xmm0, xmm0)
        0x66, 0x0f, 0x6f, 0xca,  // movdqa xmm1, xmm2 (-> movaps xmm1, xmm2)
        0xc4, 0xe1, 0x7d, 0x6f, 0xca,  // vmovdqa ymm1, ymm2 (C4 -> C5)
        0x62, 0xf1, 0xfd, 0x28, 0x6f, 0xca,  // vmovdqa64 ymm1, ymm2 (-> VEX vmovdqa)
    };
    static const struct {
        const char *name;
        int count;
    } expected[] = {
        {"oversized immediate",         2},  // mov rax, 0 and add eax, 1
        {"oversized ADD/SUB 128",       1},
        {"unneeded REX prefix",         1},
        {"dead compare",                1},  // cmp edi, 0, whose flags nobody reads
        {"unneeded explicit register",  1},
        {"unneeded explicit immediate", 1},
        {"redundant AND immediate",     1},
        {"unneeded LOCK prefix",        1},
        {"oversized LEA width",         1},
        {"suboptimal SSE zero idiom",   1},
        {"suboptimal SSE MOV opcode",   1},
        {"oversized VEX encoding",      1},
        {"oversized EVEX encoding",     1},
    };
    int status = 0;
    int expected_total = 0;
    int total = 0;
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        int count = count_findings(inst, sizeof(inst), expected[i].name,
                                   &total, 0);
        if (count != expected[i].count) {
            printf("Expected %d \"%s\" finding(s), actual: %d\n",
                   expected[i].count, expected[i].name, count);
            status = 1;
        }
        expected_total += expected[i].count;
    }
    // The total matching the per-category sum proves no unlisted category
    // fired anywhere in the buffer.
    if (total != expected_total) {
        printf("Expected %d findings in total, actual: %d\n",
               expected_total, total);
        status = 1;
    }

    return status;
}
