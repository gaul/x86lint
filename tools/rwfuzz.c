// rwfuzz: check that the rewrites x86lint's findings describe compute what
// the code they replace computed, by running both.
//
// A check's decision can be right and its advice still wrong -- a proof that
// misses a write, a slot reached through a second base, a fold that drops a
// sign extension -- and the unit tests cover only the cases someone thought
// to write down. rwfuzz generates random x86-64 programs, runs
// check_instructions over each, applies one finding's rewrite to a copy of
// the program at a time, and runs original and rewrite natively from the
// same random registers, flags and memory. Any difference in the body's
// general registers, xmm0..xmm7, the flags or the scratch memory at the end
// -- or a rewrite that faults where the original did not -- is a soundness
// bug in the check, or in the harness.
//
// x86lint's findings name one instruction and carry no rewrite; the advice
// is the finding's name and its row in the README's table. So rwfuzz holds
// one rewriter per finding name, which applies that row's rewrite the way a
// reader of the row would: it deletes, re-spells or folds the instructions
// the row names, finding a window's partner the plain way (the adjacent
// instruction, or for the frame-slot rows the nearest earlier access to the
// slot), and it assumes nothing about memory, flags or liveness. Those are
// the check's proofs, and running the rewrite is what tests them. A
// rewriter that cannot find the shape its row describes reports the finding
// "not applied", which fails the run too: a finding a reader could not act
// on is a bug of its own. So does a rewrite that edits an instruction the
// finding's partners do not name ("outside the window"; see
// outside_window): the rewriter's reading of the row and x86lint's own
// account of the window must agree.
//
// Programs are assembly text. Each is a fixed prologue that saves the
// callee-saved registers, opens a 1032-byte frame under RBP (`mov rbp, rsp`,
// so both RSP and RBP address it), copies random bytes into the frame, and
// loads the twelve body registers (RAX, RBX, RCX, RDX, RSI, RDI, R8-R13),
// xmm0..xmm7 and the arithmetic flags from a state block; a random body; and
// an epilogue that stores them back. After it sits a stub the body can call,
// which reads RDI and RSI, writes the scratch buffer and clobbers every
// caller-saved register and the flags, as a callee may. R14 points at a
// 512-byte scratch buffer and R15 at the state block; the body never writes
// either. The body draws ALU, shift, multiply, LEA, extension, CMOVcc,
// SETcc and vector instructions, loads and stores to frame slots (spelled
// through RSP and RBP both) and to the scratch buffer, stores through a
// pointer to the frame, pushes and pops, forward branches and calls to the
// stub, and plants the shapes the checks look for.
//
// Every program is assembled by the host's compiler driver (RWFUZZ_CC,
// default cc), a batch of programs to one file, and every rewrite is
// assembled again from its own text, so branch targets survive a rewrite of
// any length and what runs is what the advice spells; a rewrite the
// assembler refuses is "not applied". The rewrite of each finding runs on
// its own copy, since two findings' proofs each assume the other's
// instructions are still there.
//
// Flags are compared only where the original program leaves them defined at
// its end: an instruction whose flags the SDM calls undefined (IMUL's
// SF/ZF/PF, a shift's OF) leaves the hardware's value, which a rewrite need
// not reproduce. For the same reason a program in which some instruction
// reads a flag that may be undefined there is drawn again (up to eight
// times, then skipped and counted). AF is never compared -- x86lint treats
// it as unobservable, as compiled code does. The frame is not compared
// either: it is dead once the function returns, which is what lets a dead
// store be deleted. Every run uses one state block at one stack depth, since
// the body can leave a pointer to either in a register.
//
// The encoding-only rows (an unneeded REX prefix, SIB byte, LOCK or REP, a
// displacement or immediate wider than it needs, the XCHG, VEX and EVEX
// encodings, ...) name instructions the assembler never emits from text,
// so the `encode` family plants them as raw `.byte` items, or with the
// assemblers' {disp32}, {vex3} and {evex} pseudo-prefixes, and their
// rewriters make the byte edit the row names -- drop the prefix, fold the
// SIB into ModRM, shrink the displacement, switch to the accumulator
// opcode, rebuild the VEX prefix -- rather than reassembling a
// disassembly, which would pick a correct encoding whatever the check
// claimed. The text-based rewriters read a `.byte` item through XED's
// disassembly, so a row reported on a raw-bytes plant is rewritten like the
// same instruction from text.
//
// Rows not run: the security and advisory classes (the scalar-merge rows
// among them), and the APX rows (no host runs them).
// A finding without a rewriter is counted as "no rewriter".
//
// A control arm applies the same rewrites where x86lint REFUSED to -- an
// unflagged compare deleted, an unflagged reload replaced by the register
// of the slot's last store -- and counts how often that changes the result:
// a harness that never saw a difference there could not see one anywhere.
// To check the harness after changing it, break a proof in x86lint.c (drop
// the overlapping-store invalidation in frame_observe, say), rebuild, and
// expect mismatches within a few thousand programs.
//
// Usage: rwfuzz [-n PROGRAMS] [-s SEED] [-f NAME] [-k KINDS] [-t TARGET]
//               [-j JOBS] MODE
//   -n  programs to generate (default 10000)
//   -s  seed (default 0); programs and register values derive from it
//   -f  run only the findings named NAME, over the same programs
//   -k  fail unless at least KINDS finding names were run
//   -t  x86lint's tuning target (default zen, which enables the rows that
//       need move elimination; skylake adds the POPCNT row, silvermont the
//       SUB reg, reg one)
//   -j  worker processes (default 1). Each program's generator and register
//       values derive from its index and the seed alone, the workers take
//       batches of 128 from a counter in shared memory, and the parent
//       prints the batches' reports in order, so the output is the same
//       bytes for any number of workers. Processes rather than threads:
//       the signal handlers, the alarm and the fixed mappings a run uses
//       are per process.
// Modes: all, flags, frame, fold, encode (listed after `modes:` in the
// usage text).
// Each mode plants its family's shapes, runs every finding with a
// rewriter, and runs its family's control arm; `all` plants every family.
// BMI1, BMI2 and MOVBE rows run when the host has the extension.
// RWFUZZ_DEBUG=1 prints the assembler's errors and each redraw.
//
// Exit status: 0 when every finding run matched and every finding with a
// rewriter was applied; 1 on a mismatch, a finding not applied, a program
// that did not assemble, or fewer kinds than -k; 2 when the run could not
// start.
//
// Needs an x86-64 Linux host: the programs run natively.

#define _GNU_SOURCE
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../x86lint.h"

#if !defined(__x86_64__)
int main(void)
{
    fprintf(stderr, "rwfuzz: the programs run natively, and this host is not "
                    "x86-64\n");
    return 2;
}
#else

// ---------------------------------------------------------------- state ---

#define FRAME_SIZE   1032    // RSP-relative slots at [0, 1024)
#define SCRATCH_SIZE 512

struct rstate {
    uint64_t in_gpr[16];
    uint64_t out_gpr[16];
    uint8_t in_xmm[8][16];
    uint8_t out_xmm[8][16];
    uint64_t in_flags;
    uint64_t out_flags;
    uint64_t saved_rsp;
    uint64_t stub[16];
    uint8_t frame[FRAME_SIZE] __attribute__((aligned(16)));
    uint8_t scratch[SCRATCH_SIZE] __attribute__((aligned(16)));
    // Not in the mapped block: what the run left in the decoy's scratch
    // bytes (see DECOY_ADDR), compared like the scratch buffer.
    uint8_t decoy[SCRATCH_SIZE];
} __attribute__((aligned(64)));

#define OFF(field) ((int) offsetof(struct rstate, field))

// Where a batch's reports go: a file the parent prints from in order.
static FILE *rep;

enum {
    FL_CF = 1u << 0, FL_PF = 1u << 2, FL_AF = 1u << 4, FL_ZF = 1u << 6,
    FL_SF = 1u << 7, FL_OF = 1u << 11,
};
#define FL_COMPARED (FL_CF | FL_PF | FL_ZF | FL_SF | FL_OF)
#define FL_ARITH (FL_COMPARED | FL_AF)

// --------------------------------------------------------------- random ---

static uint64_t rng_next(uint64_t *s)
{
    uint64_t z = (*s += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static unsigned rnd(uint64_t *s, unsigned n)
{
    return (unsigned) (rng_next(s) % n);
}

static bool chance(uint64_t *s, unsigned percent)
{
    return rnd(s, 100) < percent;
}

// A value that leans on the edges compares and masks meet.
static uint64_t edge_value(uint64_t *s)
{
    static const uint64_t edges[] = {
        0, 1, 2, 3, 7, 8, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
        0x10000, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ull,
        0x7fffffffffffffffull, 0x8000000000000000ull, UINT64_MAX,
        UINT64_MAX - 1, 0xffffffff80000000ull, 0xffffff80ull,
    };
    switch (rnd(s, 6)) {
    case 0:
    case 1:
        return edges[rnd(s, sizeof(edges) / sizeof(edges[0]))];
    case 2:
        return (uint64_t) -(int64_t) rnd(s, 16);
    case 3:
        return rnd(s, 16);
    case 4:
        return (uint32_t) rng_next(s);
    default:
        return rng_next(s);
    }
}

// ------------------------------------------------------------ registers ---

static const char *const GPR[16][4] = {
    {"al", "ax", "eax", "rax"},     {"cl", "cx", "ecx", "rcx"},
    {"dl", "dx", "edx", "rdx"},     {"bl", "bx", "ebx", "rbx"},
    {"spl", "sp", "esp", "rsp"},    {"bpl", "bp", "ebp", "rbp"},
    {"sil", "si", "esi", "rsi"},    {"dil", "di", "edi", "rdi"},
    {"r8b", "r8w", "r8d", "r8"},    {"r9b", "r9w", "r9d", "r9"},
    {"r10b", "r10w", "r10d", "r10"}, {"r11b", "r11w", "r11d", "r11"},
    {"r12b", "r12w", "r12d", "r12"}, {"r13b", "r13w", "r13d", "r13"},
    {"r14b", "r14w", "r14d", "r14"}, {"r15b", "r15w", "r15d", "r15"},
};
// The registers the body computes in and the epilogue compares.
static const int BODY[] = {0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13};
#define NBODY ((int) (sizeof(BODY) / sizeof(BODY[0])))
// Caller-saved, which a call to the stub clobbers.
static const int CLOBBERED[] = {0, 1, 2, 6, 7, 8, 9, 10, 11};

static int width_index(int bits)
{
    return bits == 8 ? 0 : bits == 16 ? 1 : bits == 32 ? 2 : 3;
}

static const char *gpr(int num, int bits)
{
    return GPR[num][width_index(bits)];
}

static bool gpr_parse(const char *s, int *num, int *bits)
{
    for (int n = 0; n < 16; ++n) {
        for (int w = 0; w < 4; ++w) {
            if (strcmp(s, GPR[n][w]) == 0) {
                *num = n;
                *bits = 8 << w;
                return true;
            }
        }
    }
    return false;
}

static bool xmm_parse(const char *s, int *num)
{
    if (strncmp(s, "xmm", 3) != 0) {
        return false;
    }
    char *end;
    long n = strtol(s + 3, &end, 10);
    if (*end != '\0' || n < 0 || n > 15) {
        return false;
    }
    *num = (int) n;
    return true;
}

static const char *size_word(int bits)
{
    switch (bits) {
    case 8: return "byte";
    case 16: return "word";
    case 32: return "dword";
    case 64: return "qword";
    default: return "xmmword";
    }
}

static uint64_t width_mask(int bits)
{
    return bits >= 64 ? UINT64_MAX : (1ull << bits) - 1;
}

static int64_t sign_extend(uint64_t v, int bits)
{
    if (bits >= 64) {
        return (int64_t) v;
    }
    uint64_t m = 1ull << (bits - 1);
    v &= width_mask(bits);
    return (int64_t) ((v ^ m) - m);
}

// ---------------------------------------------------------------- items ---

#define MAXITEMS 400
#define TEXTLEN  80

enum region { R_PRO, R_BODY, R_EPI, R_STUB };

struct item {
    char text[TEXTLEN];   // empty: a label with no instruction
    short label;          // label defined ahead of the instruction, or -1
    uint8_t region;
    bool sealed;          // inside a group: no label lands here
};

struct prog {
    int n;
    int nlabels;
    // A rewrite's claim about its own encoding, checked once it is
    // assembled: item expect_item must come out expect_len bytes long
    // (expect_item < 0 for none). The branch row's rel8 form says so.
    int expect_item;
    int expect_len;
    struct item it[MAXITEMS];
};

static void item_set(struct item *it, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void item_set(struct item *it, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(it->text, sizeof(it->text), fmt, ap);
    va_end(ap);
}

static struct item *prog_add(struct prog *p, enum region r, const char *fmt,
                             ...) __attribute__((format(printf, 3, 4)));
static struct item *prog_add(struct prog *p, enum region r, const char *fmt,
                             ...)
{
    assert(p->n < MAXITEMS);
    struct item *it = &p->it[p->n++];
    memset(it, 0, sizeof(*it));
    it->label = -1;
    it->region = (uint8_t) r;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(it->text, sizeof(it->text), fmt, ap);
    va_end(ap);
    return it;
}

// Insert an instruction ahead of item i, taking over its label.
static bool prog_insert(struct prog *p, int i, const char *text)
{
    if (p->n >= MAXITEMS) {
        return false;
    }
    memmove(&p->it[i + 1], &p->it[i], (size_t) (p->n - i) * sizeof(p->it[0]));
    ++p->n;
    struct item *it = &p->it[i];
    snprintf(it->text, sizeof(it->text), "%s", text);
    it->label = p->it[i + 1].label;
    p->it[i + 1].label = -1;
    return true;
}

// ------------------------------------------------------- text structure ---

struct ins {
    char mn[24];
    char op[3][48];
    int nop;
};

static void ins_parse(const char *text, struct ins *in)
{
    memset(in, 0, sizeof(*in));
    const char *p = text;
    while (*p == ' ') {
        ++p;
    }
    // An assembler pseudo-prefix ({disp32}, {vex3}, {evex}) says how to
    // encode, not what: skip it.
    while (*p == '{') {
        while (*p != '\0' && *p != '}') {
            ++p;
        }
        if (*p == '}') {
            ++p;
        }
        while (*p == ' ') {
            ++p;
        }
    }
    size_t k = 0;
    while (*p != '\0' && *p != ' ' && k + 1 < sizeof(in->mn)) {
        in->mn[k++] = *p++;
    }
    while (*p == ' ') {
        ++p;
    }
    // A prefix stays with its mnemonic: "lock xchg".
    if ((strcmp(in->mn, "lock") == 0 || strncmp(in->mn, "rep", 3) == 0) &&
        *p != '\0') {
        in->mn[k++] = ' ';
        while (*p != '\0' && *p != ' ' && k + 1 < sizeof(in->mn)) {
            in->mn[k++] = *p++;
        }
        while (*p == ' ') {
            ++p;
        }
    }
    while (*p != '\0' && in->nop < 3) {
        const char *comma = strstr(p, ", ");
        size_t n = comma != NULL ? (size_t) (comma - p) : strlen(p);
        if (n >= sizeof(in->op[0])) {
            n = sizeof(in->op[0]) - 1;
        }
        memcpy(in->op[in->nop], p, n);
        in->op[in->nop][n] = '\0';
        ++in->nop;
        p = comma != NULL ? comma + 2 : p + strlen(p);
    }
}

static bool imm_parse(const char *s, int64_t *v)
{
    if (!((s[0] >= '0' && s[0] <= '9') || s[0] == '-')) {
        return false;
    }
    char *end;
    errno = 0;
    long long x = strtoll(s, &end, 0);
    if (*end != '\0') {
        return false;
    }
    if (errno == ERANGE) {
        unsigned long long u = strtoull(s, &end, 0);
        x = (long long) u;
    }
    *v = x;
    return true;
}

// A memory operand as the generator spells it:
//   <size> ptr [base+index*scale+disp]
struct mem {
    int bits;
    char base[8];
    char index[8];
    int scale;
    int64_t disp;
};

static bool mem_parse(const char *s, struct mem *m)
{
    memset(m, 0, sizeof(*m));
    m->scale = 1;
    const char *br = strchr(s, '[');
    if (br == NULL) {
        return false;
    }
    if (strncmp(s, "byte", 4) == 0) m->bits = 8;
    else if (strncmp(s, "word", 4) == 0) m->bits = 16;
    else if (strncmp(s, "dword", 5) == 0) m->bits = 32;
    else if (strncmp(s, "qword", 5) == 0) m->bits = 64;
    else if (strncmp(s, "xmmword", 7) == 0) m->bits = 128;
    else m->bits = 0;   // LEA's operand carries no size
    const char *p = br + 1;
    int sign = 1;
    while (*p != '\0' && *p != ']') {
        char tok[24];
        size_t k = 0;
        while (*p != '\0' && *p != ']' && *p != '+' && *p != '-' &&
               k + 1 < sizeof(tok)) {
            tok[k++] = *p++;
        }
        tok[k] = '\0';
        if (k > 0) {
            char *star = strchr(tok, '*');
            int64_t v;
            if (star != NULL) {
                *star = '\0';
                snprintf(m->index, sizeof(m->index), "%.7s", tok);
                m->scale = atoi(star + 1);
            } else if (imm_parse(tok, &v)) {
                m->disp += sign * v;
            } else if (m->base[0] == '\0') {
                snprintf(m->base, sizeof(m->base), "%.7s", tok);
            } else {
                snprintf(m->index, sizeof(m->index), "%.7s", tok);
                m->scale = 1;
            }
        }
        if (*p == '+') {
            sign = 1;
            ++p;
        } else if (*p == '-') {
            sign = -1;
            ++p;
        }
    }
    return *p == ']';
}

static void mem_format(const struct mem *m, int bits, char *out, size_t n)
{
    char addr[64];
    int k = snprintf(addr, sizeof(addr), "[");
    bool any = false;
    if (m->base[0] != '\0') {
        k += snprintf(addr + k, sizeof(addr) - (size_t) k, "%s", m->base);
        any = true;
    }
    if (m->index[0] != '\0') {
        k += snprintf(addr + k, sizeof(addr) - (size_t) k, "%s%s*%d",
                      any ? "+" : "", m->index, m->scale);
        any = true;
    }
    if (m->disp != 0 || !any) {
        k += snprintf(addr + k, sizeof(addr) - (size_t) k, "%s%" PRId64,
                      m->disp >= 0 && any ? "+" : "", m->disp);
    }
    snprintf(addr + k, sizeof(addr) - (size_t) k, "]");
    if (bits == 0) {
        snprintf(out, n, "%s", addr);
    } else {
        snprintf(out, n, "%s ptr %s", size_word(bits), addr);
    }
}

static bool is_mem(const char *op)
{
    return strchr(op, '[') != NULL;
}

// --------------------------------------------------------------- labels ---

#define STUB_LABEL 0

static int new_label(struct prog *p)
{
    return p->nlabels++;
}

// --------------------------------------------------------------- layout ---

static void emit_prologue(struct prog *p)
{
    prog_add(p, R_PRO, "push rbx");
    prog_add(p, R_PRO, "push r12");
    prog_add(p, R_PRO, "push r13");
    prog_add(p, R_PRO, "push r14");
    prog_add(p, R_PRO, "push r15");
    prog_add(p, R_PRO, "push rbp");
    prog_add(p, R_PRO, "mov rbp, rsp");
    prog_add(p, R_PRO, "sub rsp, %d", FRAME_SIZE);
    prog_add(p, R_PRO, "mov r15, rdi");
    prog_add(p, R_PRO, "mov qword ptr [r15+%d], rsp", OFF(saved_rsp));
    prog_add(p, R_PRO, "lea r14, [r15+%d]", OFF(scratch));
    prog_add(p, R_PRO, "mov rdi, rsp");
    prog_add(p, R_PRO, "lea rsi, [r15+%d]", OFF(frame));
    prog_add(p, R_PRO, "mov ecx, %d", FRAME_SIZE);
    prog_add(p, R_PRO, "rep movsb");
    for (int x = 0; x < 16; ++x) {
        // xmm8-15 are loaded too, though never compared: the encoding
        // plants read them, and they must not hold what rwfuzz left.
        prog_add(p, R_PRO, "movdqu xmm%d, xmmword ptr [r15+%d]", x,
                 OFF(in_xmm) + 16 * (x & 7));
    }
    for (int k = 0; k < NBODY; ++k) {
        prog_add(p, R_PRO, "mov %s, qword ptr [r15+%d]", gpr(BODY[k], 64),
                 OFF(in_gpr) + 8 * BODY[k]);
    }
    prog_add(p, R_PRO, "push qword ptr [r15+%d]", OFF(in_flags));
    prog_add(p, R_PRO, "popfq");
}

static void emit_epilogue(struct prog *p)
{
    prog_add(p, R_EPI, "pushfq");
    prog_add(p, R_EPI, "pop qword ptr [r15+%d]", OFF(out_flags));
    for (int k = 0; k < NBODY; ++k) {
        prog_add(p, R_EPI, "mov qword ptr [r15+%d], %s",
                 OFF(out_gpr) + 8 * BODY[k], gpr(BODY[k], 64));
    }
    for (int x = 0; x < 8; ++x) {
        prog_add(p, R_EPI, "movdqu xmmword ptr [r15+%d], xmm%d",
                 OFF(out_xmm) + 16 * x, x);
    }
    prog_add(p, R_EPI, "mov rsp, qword ptr [r15+%d]", OFF(saved_rsp));
    prog_add(p, R_EPI, "add rsp, %d", FRAME_SIZE);
    prog_add(p, R_EPI, "pop rbp");
    prog_add(p, R_EPI, "pop r15");
    prog_add(p, R_EPI, "pop r14");
    prog_add(p, R_EPI, "pop r13");
    prog_add(p, R_EPI, "pop r12");
    prog_add(p, R_EPI, "pop rbx");
    prog_add(p, R_EPI, "ret");

    // The stub: reads its arguments, writes memory and clobbers what a
    // callee may.
    struct item *it = prog_add(p, R_STUB, "mov rax, qword ptr [r15+%d]",
                               OFF(stub));
    it->label = STUB_LABEL;
    prog_add(p, R_STUB, "xor rax, rdi");
    prog_add(p, R_STUB, "add rax, rsi");
    prog_add(p, R_STUB, "mov qword ptr [r14+8], rax");
    for (int k = 1; k < (int) (sizeof(CLOBBERED) / sizeof(CLOBBERED[0]));
         ++k) {
        prog_add(p, R_STUB, "mov %s, qword ptr [r15+%d]",
                 gpr(CLOBBERED[k], 64), OFF(stub) + 8 * k);
    }
    for (int x = 0; x < 8; ++x) {
        prog_add(p, R_STUB, "movdqu xmm%d, xmmword ptr [r15+%d]", x,
                 OFF(in_xmm) + 16 * (7 - x));
    }
    prog_add(p, R_STUB, "add rcx, rax");
    prog_add(p, R_STUB, "ret");
}

// ------------------------------------------------------------ generator ---

enum mode { MODE_ALL, MODE_FLAGS, MODE_FRAME, MODE_FOLD, MODE_ENCODE,
            NMODES };
static const char *const MODE_NAMES[NMODES] = {"all", "flags", "frame",
                                               "fold", "encode"};

// Whether the host runs AVX-512VL, which the EVEX plants need.
static bool host_avx512vl;
// And the rest of x86-64-v4's AVX-512 (F, CD, BW, DQ), which -m avx512
// asserts.
static bool host_avx512;

struct gen {
    uint64_t rng;
    struct prog *p;
    enum mode mode;
    int pending[64];   // labels awaiting a place
    int npending;
};

static int body_reg(struct gen *g)
{
    return BODY[rnd(&g->rng, NBODY)];
}

static int body_reg_other(struct gen *g, int not)
{
    int r;
    do {
        r = body_reg(g);
    } while (r == not);
    return r;
}

static int rand_width(struct gen *g)
{
    unsigned x = rnd(&g->rng, 20);
    return x < 8 ? 64 : x < 16 ? 32 : x < 18 ? 16 : 8;
}

// An immediate for an operation at `bits`, as text; 64-bit operations take
// a sign-extended imm32.
static void imm_text(struct gen *g, int bits, char *out, size_t n)
{
    int64_t v;
    switch (rnd(&g->rng, 5)) {
    case 0:
        v = (int64_t) rnd(&g->rng, 4);
        break;
    case 1:
        v = -(int64_t) rnd(&g->rng, 3);
        break;
    case 2:
        v = (int64_t) (edge_value(&g->rng));
        break;
    default:
        v = (int64_t) rnd(&g->rng, 300) - 150;
        break;
    }
    if (bits == 64) {
        v = sign_extend((uint64_t) v, 32);
    } else {
        v = sign_extend((uint64_t) v, bits);
    }
    snprintf(out, n, "%" PRId64, v);
}

static const char *const CC[] = {"o", "no", "b", "ae", "e", "ne", "be", "a",
                                 "s", "ns", "p", "np", "l", "ge", "le", "g"};
#define NCC 16

static const char *rand_cc(struct gen *g)
{
    return CC[rnd(&g->rng, NCC)];
}

// A condition that does not read OF, for a consumer of a shift's flags,
// whose OF the SDM leaves undefined at a count other than one.
static const char *rand_cc_no_of(struct gen *g)
{
    static const char *const NOF[] = {"b", "ae", "e", "ne", "be", "a", "s",
                                      "ns", "p", "np"};
    return NOF[rnd(&g->rng, 10)];
}

// A frame slot at `bits`, through RSP or RBP; hot slots repeat.
static void frame_slot(struct gen *g, int bits, char *out, size_t n,
                       int *offset_out)
{
    int bytes = bits / 8;
    int slot = chance(&g->rng, 80) ? (int) rnd(&g->rng, 6)
                                   : (int) rnd(&g->rng, 120);
    int off = slot * 8;
    if (bytes < 8 && chance(&g->rng, 25)) {
        off += bytes * (int) rnd(&g->rng, (unsigned) (8 / bytes));
    }
    if (bytes == 16) {
        off &= ~15;
    }
    if (off + bytes > 1024) {
        off = 0;
    }
    if (offset_out != NULL) {
        *offset_out = off;
    }
    if (chance(&g->rng, 50)) {
        snprintf(out, n, "%s ptr [rsp+%d]", size_word(bits), off);
    } else {
        snprintf(out, n, "%s ptr [rbp-%d]", size_word(bits), FRAME_SIZE - off);
    }
}

static void scratch_slot(struct gen *g, int bits, char *out, size_t n)
{
    int bytes = bits / 8;
    int off = (int) rnd(&g->rng, 24) * 8;
    if (bytes == 16) {
        off &= ~15;
    } else if (bytes < 8 && chance(&g->rng, 25)) {
        off += bytes * (int) rnd(&g->rng, (unsigned) (8 / bytes));
    }
    if (chance(&g->rng, 10)) {
        off += 1;   // misaligned on purpose
        if (bytes == 16) {
            off -= 1;
        }
    }
    snprintf(out, n, "%s ptr [r14+%d]", size_word(bits), off);
}

static void any_mem(struct gen *g, int bits, char *out, size_t n)
{
    if (chance(&g->rng, 65)) {
        frame_slot(g, bits, out, n, NULL);
    } else {
        scratch_slot(g, bits, out, n);
    }
}

#define ADD(...) prog_add(g->p, R_BODY, __VA_ARGS__)

// Mark the last `count` items as one group: no label may land inside.
static void seal_last(struct gen *g, int count)
{
    for (int k = g->p->n - count + 1; k < g->p->n; ++k) {
        g->p->it[k].sealed = true;
    }
}

// A forward branch on cc (NULL: an unconditional one) to a label placed
// later; nothing once the body has its fill of them.
static void gen_branch_cc(struct gen *g, const char *cc)
{
    if (g->npending >= (int) (sizeof(g->pending) / sizeof(g->pending[0]))) {
        return;
    }
    int l = new_label(g->p);
    g->pending[g->npending++] = l;
    if (cc == NULL) {
        ADD("jmp @%d", l);
    } else {
        ADD("j%s @%d", cc, l);
    }
}

static void gen_branch(struct gen *g)
{
    gen_branch_cc(g, chance(&g->rng, 20) ? NULL : rand_cc(g));
}

// An instruction that defines every arithmetic flag, which usually follows
// one that leaves some undefined: a program reading those depends on the
// core (see flags_undefined_at_end), and the flag-gated rows want the flags
// dead.
static void gen_flag_definer(struct gen *g)
{
    static const char *const OPS[] = {"add", "sub", "cmp", "and", "or",
                                      "xor", "test"};
    int w = chance(&g->rng, 50) ? 64 : 32;
    ADD("%s %s, %s", OPS[rnd(&g->rng, 7)], gpr(body_reg(g), w),
        gpr(body_reg(g), w));
}

static void gen_filler_inner(struct gen *g);

static void gen_filler(struct gen *g)
{
    int before = g->p->n;
    gen_filler_inner(g);
    for (int k = before; k < g->p->n; ++k) {
        const char *t = g->p->it[k].text;
        if ((strncmp(t, "imul", 4) == 0 || strncmp(t, "sh", 2) == 0 ||
             strncmp(t, "sa", 2) == 0 || strncmp(t, "ro", 2) == 0 ||
             strncmp(t, "tzcnt", 5) == 0 || strncmp(t, "div", 3) == 0) &&
            chance(&g->rng, 80)) {
            gen_flag_definer(g);
            break;
        }
    }
}

static void gen_filler_inner(struct gen *g)
{
    char a[48], b[48];
    int r = body_reg(g), s = body_reg(g);
    int w = rand_width(g);
    static const char *const ALU[] = {"add", "sub", "and", "or", "xor", "cmp",
                                      "test", "adc", "sbb"};
    unsigned pick = rnd(&g->rng, 100);
    if (pick < 10) {
        ADD("mov %s, %s", gpr(r, w), gpr(s, w));
    } else if (pick < 18) {
        if (w == 64 && chance(&g->rng, 30)) {
            ADD("mov %s, %" PRId64, gpr(r, 64), (int64_t) edge_value(&g->rng));
        } else {
            imm_text(g, w == 64 ? 32 : w, a, sizeof(a));
            ADD("mov %s, %s", gpr(r, w), a);
        }
    } else if (pick < 32) {
        const char *op = ALU[rnd(&g->rng, 9)];
        if (chance(&g->rng, 50)) {
            ADD("%s %s, %s", op, gpr(r, w), gpr(s, w));
        } else {
            imm_text(g, w, a, sizeof(a));
            ADD("%s %s, %s", op, gpr(r, w), a);
        }
    } else if (pick < 36) {
        static const char *const UN[] = {"inc", "dec", "neg", "not"};
        ADD("%s %s", UN[rnd(&g->rng, 4)], gpr(r, w));
    } else if (pick < 42) {
        static const char *const SH[] = {"shl", "shr", "sar", "rol", "ror"};
        const char *op = SH[rnd(&g->rng, 5)];
        if (chance(&g->rng, 25)) {
            ADD("%s %s, cl", op, gpr(r, w));
        } else {
            ADD("%s %s, %u", op, gpr(r, w), rnd(&g->rng, (unsigned) w));
        }
    } else if (pick < 45) {
        if (w == 8) {
            w = 32;
        }
        static const int64_t MUL[] = {0, 1, -1, 2, 3, 4, 5, 8, 9, 16, 7, 100};
        if (chance(&g->rng, 30)) {
            ADD("imul %s, %s", gpr(r, w), gpr(s, w));
        } else {
            ADD("imul %s, %s, %" PRId64, gpr(r, w),
                gpr(chance(&g->rng, 40) ? r : s, w),
                MUL[rnd(&g->rng, sizeof(MUL) / sizeof(MUL[0]))]);
        }
    } else if (pick < 51) {
        int t = body_reg(g);
        int dw = chance(&g->rng, 50) ? 64 : 32;
        static const int SC[] = {1, 2, 4, 8};
        switch (rnd(&g->rng, 5)) {
        case 0:
            ADD("lea %s, [%s]", gpr(r, dw), gpr(s, 64));
            break;
        case 1:
            ADD("lea %s, [%s+%s]", gpr(r, dw), gpr(chance(&g->rng, 50) ? r : s,
                64), gpr(t, 64));
            break;
        case 2:
            ADD("lea %s, [%s+%d]", gpr(r, dw), gpr(s, 64),
                (int) rnd(&g->rng, 200) - 100);
            break;
        case 3:
            ADD("lea %s, [%s+%s*%d+%d]", gpr(r, dw), gpr(s, 64), gpr(t, 64),
                SC[rnd(&g->rng, 4)], (int) rnd(&g->rng, 64));
            break;
        default:
            // A 32-bit address.
            ADD("lea %s, [%s+%s]", gpr(r, dw), gpr(chance(&g->rng, 50) ? r : s,
                32), gpr(t, 32));
            break;
        }
    } else if (pick < 56) {
        switch (rnd(&g->rng, 6)) {
        case 0:
            ADD("movzx %s, %s", gpr(r, 32), gpr(s, 8));
            break;
        case 1:
            ADD("movzx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(s, 16));
            break;
        case 2:
            ADD("movsx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(s, 8));
            break;
        case 3:
            ADD("movsx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(s, 16));
            break;
        case 4:
            ADD("movsxd %s, %s", gpr(r, 64), gpr(s, 32));
            break;
        default: {
            static const char *const CV[] = {"cdqe", "cwde", "cbw", "cqo",
                                             "cdq"};
            ADD("%s", CV[rnd(&g->rng, 5)]);
            break;
        }
        }
    } else if (pick < 60) {
        if (w == 8) {
            w = 32;
        }
        ADD("cmov%s %s, %s", rand_cc(g), gpr(r, w), gpr(s, w));
    } else if (pick < 63) {
        ADD("set%s %s", rand_cc(g), gpr(r, 8));
    } else if (pick < 73) {
        // Loads and stores.
        any_mem(g, w, a, sizeof(a));
        switch (rnd(&g->rng, 6)) {
        case 0:
        case 1:
            ADD("mov %s, %s", gpr(r, w), a);
            break;
        case 2:
        case 3:
            ADD("mov %s, %s", a, gpr(r, w));
            break;
        case 4:
            imm_text(g, w == 64 ? 32 : w, b, sizeof(b));
            ADD("mov %s, %s", a, b);
            break;
        default: {
            const char *op = ALU[rnd(&g->rng, 9)];
            if (chance(&g->rng, 50)) {
                ADD("%s %s, %s", op, gpr(r, w), a);
            } else {
                ADD("%s %s, %s", op, a, gpr(r, w));
            }
            break;
        }
        }
    } else if (pick < 82) {
        // Vector.
        int x = (int) rnd(&g->rng, 8), y = (int) rnd(&g->rng, 8);
        switch (rnd(&g->rng, 14)) {
        case 0:
            ADD("movd xmm%d, %s", x, gpr(r, 32));
            break;
        case 1:
            ADD("movq xmm%d, %s", x, gpr(r, 64));
            break;
        case 2:
            ADD("movd %s, xmm%d", gpr(r, 32), x);
            break;
        case 3:
            ADD("movq %s, xmm%d", gpr(r, 64), x);
            break;
        case 4:
            any_mem(g, 64, a, sizeof(a));
            ADD(chance(&g->rng, 50) ? "movq xmm%d, %s" : "movsd xmm%d, %s",
                x, a);
            break;
        case 5:
            any_mem(g, 32, a, sizeof(a));
            ADD(chance(&g->rng, 50) ? "movd xmm%d, %s" : "movss xmm%d, %s",
                x, a);
            break;
        case 6:
            any_mem(g, 64, a, sizeof(a));
            ADD("movq %s, xmm%d", a, x);
            break;
        case 7: {
            static const char *const MV[] = {"movaps", "movups", "movapd",
                                             "movdqa", "movdqu", "movss",
                                             "movsd"};
            ADD("%s xmm%d, xmm%d", MV[rnd(&g->rng, 7)], x, y);
            break;
        }
        case 8: {
            static const char *const OPS[] = {"addps", "paddd", "pxor",
                                              "xorps", "xorpd", "pand",
                                              "mulps", "por", "psubq"};
            ADD("%s xmm%d, xmm%d", OPS[rnd(&g->rng, 9)], x,
                chance(&g->rng, 20) ? x : y);
            break;
        }
        case 9:
            any_mem(g, 128, a, sizeof(a));
            ADD("movups xmm%d, %s", x, a);
            break;
        case 10:
            any_mem(g, 128, a, sizeof(a));
            ADD("movups %s, xmm%d", a, x);
            break;
        case 11:
            switch (rnd(&g->rng, 3)) {
            case 0:
                ADD("pextrd %s, xmm%d, %u", gpr(r, 32), x, rnd(&g->rng, 2));
                break;
            case 1:
                ADD("pextrq %s, xmm%d, %u", gpr(r, 64), x, rnd(&g->rng, 2));
                break;
            default:
                ADD("extractps %s, xmm%d, %u", gpr(r, 32), x,
                    rnd(&g->rng, 2));
                break;
            }
            break;
        case 12:
            ADD("cvtsi2sd xmm%d, %s", x,
                gpr(r, chance(&g->rng, 50) ? 32 : 64));
            break;
        default:
            ADD("sqrtsd xmm%d, xmm%d", x, y);
            break;
        }
    } else if (pick < 89) {
        gen_branch(g);
    } else if (pick < 91) {
        ADD("call @%d", STUB_LABEL);
    } else if (pick < 93) {
        // A push and pop around a few instructions.
        int start = g->p->n;
        ADD("push %s", gpr(r, 64));
        if (chance(&g->rng, 50)) {
            frame_slot(g, 64, a, sizeof(a), NULL);
            ADD("mov %s, %s", gpr(s, 64), a);
        }
        ADD("pop %s", gpr(body_reg(g), 64));
        seal_last(g, g->p->n - start);
    } else if (pick < 95) {
        // A store or load through a pointer to the frame.
        int off = (int) rnd(&g->rng, 6) * 8;
        int start = g->p->n;
        ADD("lea %s, [rsp+%d]", gpr(r, 64), off);
        if (chance(&g->rng, 60)) {
            ADD("mov qword ptr [%s], %s", gpr(r, 64), gpr(body_reg_other(g, r),
                64));
        } else {
            ADD("mov %s, qword ptr [%s]", gpr(s, 64), gpr(r, 64));
        }
        seal_last(g, g->p->n - start);
    } else if (pick < 96) {
        // A division that cannot fault.
        int start = g->p->n;
        ADD("xor edx, edx");
        ADD("or %s, 1", gpr(3, 64));
        ADD("div %s", gpr(3, chance(&g->rng, 50) ? 64 : 32));
        seal_last(g, g->p->n - start);
    } else if (pick < 97) {
        // RBP rewritten to its own value: no longer provably the frame.
        ADD("lea rbp, [rsp+%d]", FRAME_SIZE);
    } else {
        ADD("popcnt %s, %s", gpr(r, w == 8 ? 32 : w), gpr(s, w == 8 ? 32 : w));
    }
}

// ----------------------------------------------------------------- plants ---

static void plant_frame(struct gen *g)
{
    char a[48];
    int r = body_reg(g), s = body_reg(g);
    int w = chance(&g->rng, 60) ? 64 : 32;
    frame_slot(g, w, a, sizeof(a), NULL);
    switch (rnd(&g->rng, 7)) {
    case 0:   // store, gap, load
        ADD("mov %s, %s", a, gpr(r, w));
        for (unsigned k = rnd(&g->rng, 3); k > 0; --k) {
            gen_filler(g);
        }
        ADD("mov %s, %s", gpr(s, w), a);
        break;
    case 1:   // load, gap, load
        ADD("mov %s, %s", gpr(r, w), a);
        for (unsigned k = rnd(&g->rng, 3); k > 0; --k) {
            gen_filler(g);
        }
        ADD("mov %s, %s", gpr(chance(&g->rng, 50) ? r : s, w), a);
        break;
    case 2:   // store, gap, store
        ADD("mov %s, %s", a, gpr(r, w));
        for (unsigned k = rnd(&g->rng, 3); k > 0; --k) {
            gen_filler(g);
        }
        ADD("mov %s, %s", a, gpr(chance(&g->rng, 50) ? r : s, w));
        break;
    case 3:   // load, store back
        ADD("mov %s, %s", gpr(r, w), a);
        if (chance(&g->rng, 50)) {
            gen_filler(g);
        }
        ADD("mov %s, %s", a, gpr(r, w));
        break;
    case 4: { // bit-cast
        int x = (int) rnd(&g->rng, 8);
        frame_slot(g, w, a, sizeof(a), NULL);
        const char *mv = w == 64 ? "movq" : "movd";
        if (chance(&g->rng, 50)) {
            ADD("mov %s, %s", a, gpr(r, w));
            if (chance(&g->rng, 30)) {
                gen_filler(g);
            }
            ADD("%s xmm%d, %s", chance(&g->rng, 50) ? mv :
                w == 64 ? "movsd" : "movss", x, a);
        } else {
            ADD("%s %s, xmm%d", chance(&g->rng, 50) ? mv :
                w == 64 ? "movsd" : "movss", a, x);
            if (chance(&g->rng, 30)) {
                gen_filler(g);
            }
            ADD("mov %s, %s", gpr(r, w), a);
        }
        break;
    }
    case 5: { // constant store, store again
        char b[48];
        imm_text(g, 32, b, sizeof(b));
        ADD("mov %s, %s", a, b);
        if (chance(&g->rng, 50)) {
            gen_filler(g);
        }
        ADD("mov %s, %s", a, chance(&g->rng, 50) ? b : gpr(r, w));
        break;
    }
    default: { // the same slot spelled through the other base
        int off;
        frame_slot(g, w, a, sizeof(a), &off);
        char other[48];
        if (strstr(a, "rsp") != NULL) {
            snprintf(other, sizeof(other), "%s ptr [rbp-%d]", size_word(w),
                     FRAME_SIZE - off);
        } else {
            snprintf(other, sizeof(other), "%s ptr [rsp+%d]", size_word(w),
                     off);
        }
        ADD("mov %s, %s", a, gpr(r, w));
        ADD("mov %s, %s", other, gpr(s, w));
        ADD("mov %s, %s", gpr(body_reg(g), w), a);
        break;
    }
    }
}

static void plant_flags(struct gen *g)
{
    char a[48];
    int r = body_reg(g), s = body_reg(g);
    int w = rand_width(g);
    switch (rnd(&g->rng, 33)) {
    case 32: { // TEST m, imm with the mask in one byte, mostly of a slot
        // Now and then a mask that spans two bytes, the scratch buffer
        // (advisory there, so not run) and a consumer that reads PF or SF,
        // each of which must be refused where the byte TEST would differ.
        int tw = chance(&g->rng, 60) ? 32 : chance(&g->rng, 60) ? 64 : 16;
        int k = (int) rnd(&g->rng, tw == 16 ? 2 : 4);
        uint64_t b = chance(&g->rng, 50) ? 1ull << rnd(&g->rng, 8)
                                         : 1 + rnd(&g->rng, 255);
        if (chance(&g->rng, 10)) {
            b |= 0x100;
        }
        uint64_t mask = (b << (8 * k)) & width_mask(tw == 64 ? 32 : tw);
        if (mask == 0) {
            mask = 0x100;
        }
        if (chance(&g->rng, 90)) {
            frame_slot(g, tw, a, sizeof(a), NULL);
        } else {
            scratch_slot(g, tw, a, sizeof(a));
        }
        // A 64-bit TEST sign-extends its imm32, so bit 31 reaches the
        // bytes above: spelled signed, and refused.
        ADD("test %s, %" PRId64, a, sign_extend(mask, tw == 64 ? 32 : tw));
        if (chance(&g->rng, 60)) {
            // JE/JNE (now and then another condition) over one
            // instruction, both arms meeting at one that writes every
            // flag: PF and SF are dead past the branch.
            int l = new_label(g->p), t = body_reg(g);
            ADD("j%s @%d", chance(&g->rng, 85)
                    ? (chance(&g->rng, 50) ? "e" : "ne") : rand_cc(g), l);
            ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 300));
            ADD("add %s, %s", gpr(t, 64), gpr(r, 64))->label = (short) l;
            seal_last(g, 3);
            return;
        }
        break;
    }
    case 31: { // a producer of known zeros ; ... ; AND r, imm32
        // The mask is the AND's own bits below the producer's zeros and
        // junk above, so an imm8 serves when the kept bits sit below 0x80
        // or reach all the way up. Now and then a 16-bit MOVZX, whose
        // zeros stop at bit 15, a write of the register between, or a
        // mask with a hole, each of which must be refused.
        int n;              // the producer leaves bits n and up zero
        switch (rnd(&g->rng, 5)) {
        case 0:
            // Into r32 alone: clang's assembler has no MOVZX r16, m16.
            any_mem(g, 16, a, sizeof(a));
            ADD("movzx %s, %s", gpr(r, 32), a);
            n = 16;
            break;
        case 1:
            ADD("movzx %s, %s", gpr(r, chance(&g->rng, 10) ? 16 : 32),
                gpr(s, 8));
            n = 8;
            break;
        case 2:
            n = 4 + (int) rnd(&g->rng, 20);
            ADD("and %s, %" PRIu64, gpr(r, 32), (uint64_t) ((1ull << n) - 1));
            break;
        case 3:
            n = 4 + (int) rnd(&g->rng, 24);
            ADD("shr %s, %d", gpr(r, 32), 32 - n);
            break;
        default:
            ADD("set%s %s", rand_cc(g), gpr(r, 8));
            ADD("movzx %s, %s", gpr(r, 32), gpr(r, 8));
            n = 8;
            break;
        }
        for (int gap = (int) rnd(&g->rng, 3); gap > 0; --gap) {
            int t = chance(&g->rng, 90) ? body_reg_other(g, r) : r;
            if (chance(&g->rng, 50)) {
                ADD("mov %s, %d", gpr(t, chance(&g->rng, 80) ? 32 : 8),
                    (int) rnd(&g->rng, 200));
            } else {
                ADD("lea %s, [%s+%s]", gpr(t, 64), gpr(t, 64),
                    gpr(body_reg(g), 64));
            }
        }
        // The kept bits: everything from some bit below n up to n, less
        // a hole now and then; then junk above n.
        uint64_t field = (1ull << n) - 1;
        uint64_t imm = field & ~((1ull << rnd(&g->rng, (unsigned) n)) - 1);
        if (chance(&g->rng, 15)) {
            imm &= ~(1ull << rnd(&g->rng, (unsigned) n));
        }
        if (chance(&g->rng, 30)) {
            imm |= rng_next(&g->rng) & 0x7fffffffull & ~field;
        }
        int aw = chance(&g->rng, 75) ? 32 : chance(&g->rng, 60) ? 64 : 16;
        ADD("and %s, %" PRId64, gpr(r, aw),
            sign_extend(imm, aw == 64 ? 32 : aw));
        break;
    }
    case 30: { // SETB/SETAE ; [MOVZX] ; ADD/SUB of the 0 or 1
        // Three ways to make the register read 0 or 1: a MOVZX between, a
        // zeroing before the compare, a byte ADD. Now and then another
        // condition, a 16-bit MOVZX, no zeroing, the register read after
        // or the flags left live, each of which must be refused.
        const char *cc = chance(&g->rng, 85) ? (chance(&g->rng, 60) ? "b"
                                                                    : "ae")
                                             : rand_cc(g);
        int x = body_reg_other(g, r);
        int t = body_reg_other(g, r);
        int form = (int) rnd(&g->rng, 10);
        int aw = chance(&g->rng, 50) ? 64 : 32;
        const char *op = chance(&g->rng, 50) ? "add" : "sub";
        int gr = r;
        if (form < 3) {
            // The zeroing before a compare of other registers.
            if (chance(&g->rng, 85)) {
                ADD("xor %s, %s", gpr(r, 32), gpr(r, 32));
            }
            // Now and then a write between that keeps bits 63:8 zero or
            // not: a byte, a word, a high byte, a constant, a call.
            static const char *const HI[] = {"ah", "ch", "dh", "bh"};
            switch (chance(&g->rng, 25) ? rnd(&g->rng, 5) : 5) {
            case 0:
                ADD("mov %s, %s", gpr(r, 8), gpr(t, 8));
                break;
            case 1:
                ADD("mov %s, %s", gpr(r, 16), gpr(t, 16));
                break;
            case 2:
                if (r < 4) {
                    ADD("mov %s, %d", HI[r], 1 + (int) rnd(&g->rng, 255));
                }
                break;
            case 3:
                ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 512));
                break;
            case 4:
                ADD("call @%d", STUB_LABEL);
                break;
            default:
                break;
            }
            ADD("cmp %s, %s", gpr(x, aw), gpr(t, aw));
            ADD("set%s %s", cc, gpr(r, 8));
            ADD("%s %s, %s", op, gpr(x, aw), gpr(r, aw));
        } else if (form < 5) {
            ADD("cmp %s, %s", gpr(x, w), gpr(t, w));
            ADD("set%s %s", cc, gpr(r, 8));
            ADD("%s %s, %s", op, gpr(x, 8), gpr(r, 8));
        } else {
            if (chance(&g->rng, 30)) {
                gr = body_reg_other(g, x);
            }
            ADD("cmp %s, %s", gpr(x, aw), gpr(t, aw));
            ADD("set%s %s", cc, gpr(r, 8));
            ADD("movzx %s, %s", gpr(gr, chance(&g->rng, 10) ? 16 :
                                       chance(&g->rng, 50) ? 64 : 32),
                gpr(r, 8));
            // Now and then into the SETcc's own register.
            ADD("%s %s, %s", op, gpr(gr != r && chance(&g->rng, 15) ? r : x,
                                     aw), gpr(gr, aw));
        }
        // Kill what the rewrite leaves different, most of the time.
        if (chance(&g->rng, 85)) {
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 300));
        }
        if (gr != r && chance(&g->rng, 85)) {
            ADD("mov %s, %d", gpr(gr, 32), (int) rnd(&g->rng, 300));
        }
        if (chance(&g->rng, 70)) {
            gen_flag_definer(g);
        }
        break;
    }
    case 29: { // Jcc ; Jcc on one condition, the second never taken
        // Now and then another condition, which can be taken, or a branch
        // from before the compare entering at the second with its own
        // flags; both must be refused.
        if (g->npending + 2 >
            (int) (sizeof(g->pending) / sizeof(g->pending[0]))) {
            break;
        }
        int entry = -1;
        if (chance(&g->rng, 20)) {
            entry = new_label(g->p);
            ADD("test %s, %s", gpr(s, 32), gpr(s, 32));
            ADD("j%s @%d", rand_cc(g), entry);
        }
        if (chance(&g->rng, 50)) {
            ADD("cmp %s, %s", gpr(r, w), gpr(s, w));
        } else {
            ADD("test %s, %s", gpr(r, w), gpr(r, w));
        }
        const char *cc = rand_cc(g);
        const char *cc2 = chance(&g->rng, 15) ? rand_cc(g) : cc;
        if (chance(&g->rng, 40)) {
            // One target, placed here: a pending label shared by two
            // branches would be re-spelled in the first alone.
            int l = new_label(g->p), t = body_reg(g);
            ADD("j%s @%d", cc, l);
            struct item *second = ADD("j%s @%d", cc2, l);
            if (entry >= 0) {
                second->label = (short) entry;
            }
            ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 300));
            ADD("add %s, %s", gpr(t, 64), gpr(r, 64))->label = (short) l;
        } else {
            gen_branch_cc(g, cc);
            gen_branch_cc(g, cc2);
            if (entry >= 0) {
                g->p->it[g->p->n - 1].label = (short) entry;
            }
        }
        break;
    }
    case 28: { // AND r8, imm ; MOVZX r32/r64, r8, now and then SF read
        // Masks below and above 0x80, and now and then the extension into
        // another register or at 16 bits, which keeps the merge.
        int m = chance(&g->rng, 70) ? 1 + (int) rnd(&g->rng, 0x7e)
                                    : 0x80 + (int) rnd(&g->rng, 0x7f);
        ADD("and %s, %d", gpr(r, 8), m);
        int d = chance(&g->rng, 10) ? s : r;
        int dw = chance(&g->rng, 10) ? 16 : chance(&g->rng, 30) ? 64 : 32;
        ADD("movzx %s, %s", gpr(d, dw), gpr(r, 8));
        if (chance(&g->rng, 40)) {
            ADD("sets %s", gpr(body_reg(g), 8));
        }
        break;
    }
    case 27: { // SHR r64, k ; MOVZX r32, r8/r16 or AND r, 2^(32-k)-1
        int k;
        switch (rnd(&g->rng, 3)) {
        case 0:   // the low byte: k = 24, now and then a count that misses
            k = chance(&g->rng, 15) ? 16 + rnd(&g->rng, 15) : 24;
            ADD("shr %s, %d", gpr(r, 64), k);
            // Now and then a 16-bit destination, which keeps bits 16-63.
            ADD("movzx %s, %s", gpr(r, chance(&g->rng, 20) ? 64 :
                                       chance(&g->rng, 10) ? 16 : 32),
                gpr(r, 8));
            break;
        case 1:   // the low word: k = 16
            k = chance(&g->rng, 15) ? 8 + rnd(&g->rng, 15) : 16;
            ADD("shr %s, %d", gpr(r, 64), k);
            ADD("movzx %s, %s", gpr(r, 32), gpr(r, 16));
            break;
        default: { // AND with the remainder's mask, now and then one bit off
            k = 1 + rnd(&g->rng, 31);
            unsigned long mask = (1ul << (32 - k)) - 1;
            if (chance(&g->rng, 15)) {
                mask >>= 1;
            }
            ADD("shr %s, %d", gpr(r, 64), k);
            ADD("and %s, %lu", gpr(r, chance(&g->rng, 25) ? 64 : 32), mask);
            break;
        }
        }
        break;
    }
    case 26: { // MOV m, 1 ; SHL m, CL (or SHLX) ; OR/XOR/NOT+AND/ANDN x
        int w2 = w < 32 ? 32 : w;
        bool shlx = chance(&g->rng, 30) && __builtin_cpu_supports("bmi2");
        int m = r == 1 ? body_reg_other(g, 1) : r;
        int x = body_reg_other(g, m);
        int k = shlx && chance(&g->rng, 40) ? body_reg_other(g, m) : m;
        while (k != m && k == x) {
            k = body_reg_other(g, m);
        }
        int n = shlx ? body_reg_other(g, k) : 1;
        int t = body_reg_other(g, m);
        while (t == x || t == k || t == n) {
            t = body_reg_other(g, m);
        }
        int start = g->p->n;
        ADD("mov %s, %d", gpr(m, 32), chance(&g->rng, 5) ? 2 : 1);
        if (shlx) {
            ADD("shlx %s, %s, %s", gpr(k, w2), gpr(m, w2), gpr(n, w2));
        } else {
            ADD("shl %s, cl", gpr(m, w2));
        }
        // Now and then the consumer at another width, which must not match.
        int xw = chance(&g->rng, 8) ? (w2 == 64 ? 32 : 64) : w2;
        switch (rnd(&g->rng, 6)) {
        case 0:
            ADD("or %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        case 1:
            ADD("xor %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        case 2:
            ADD("not %s", gpr(k, w2));
            ADD("and %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        case 3:
            if (__builtin_cpu_supports("bmi")) {
                // Now and then from another source: not BTR.
                ADD("andn %s, %s, %s", gpr(x, xw), gpr(k, xw),
                    gpr(chance(&g->rng, 20) ? t : x, xw));
                break;
            }
            ADD("or %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        case 4: // AND without the NOT keeps one bit: refused
            ADD("and %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        default:
            ADD("or %s, %s", gpr(x, xw), gpr(k, xw));
            break;
        }
        // The mask, and the 1, mostly dead; the flags mostly dead.
        if (chance(&g->rng, 85)) {
            ADD("mov %s, %d", gpr(k, 32), (int) rnd(&g->rng, 300));
        }
        if (k != m && chance(&g->rng, 85)) {
            ADD("mov %s, %d", gpr(m, 32), (int) rnd(&g->rng, 300));
        }
        if (chance(&g->rng, 20)) {
            ADD("set%s %s", rand_cc(g), gpr(t, 8));
        }
        ADD("add %s, %s", gpr(t, 64), gpr(x, 64));
        if (chance(&g->rng, 70)) {  // else a label may land inside
            seal_last(g, g->p->n - start);
        }
        return;
    }
    case 25: { // [MOV c, a ;] ADD a, X ; ... ; CMP a, X (or X, a) ; readers
        static const char *const RD[] = {"b", "ae", "a", "be", "b", "ae", "a",
                                         "be", "e", "ne", "l", "s"};
        if (s == r) {
            s = body_reg_other(g, r);
        }
        int c = body_reg_other(g, r);
        while (c == s) {
            c = body_reg_other(g, r);
        }
        int t = body_reg_other(g, r);
        while (t == s || t == c) {
            t = body_reg_other(g, r);
        }
        bool keep = chance(&g->rng, 30);
        bool reg = keep || chance(&g->rng, 50);
        char xs[24];
        if (reg) {
            snprintf(xs, sizeof(xs), "%s", gpr(s, w));
        } else {
            imm_text(g, w, xs, sizeof(xs));
        }
        int start = g->p->n;
        if (keep) {
            ADD("mov %s, %s", gpr(c, w), gpr(r, w));
        }
        ADD("add %s, %s", gpr(r, w), xs);
        for (int k = (int) rnd(&g->rng, 3); k > 0; --k) {
            switch (rnd(&g->rng, 12)) {
            case 0: // writes a: refused
                ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 300));
                break;
            case 1: // writes the addend or the copy: refused
                ADD("mov %s, %d", gpr(keep && chance(&g->rng, 50) ? c : s, 32),
                    (int) rnd(&g->rng, 300));
                break;
            case 2: // writes flags: refused
                ADD("add %s, %s", gpr(t, 64), gpr(s, 64));
                break;
            case 3: // reads the ADD's flags
                ADD("set%s %s", rand_cc(g), gpr(t, 8));
                break;
            default:
                ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 300));
                break;
            }
        }
        // Forward or reversed, against X or the copy; now and then another
        // width or another addend, which must not match.
        int cw = chance(&g->rng, 8) && w != 8 ? (w == 64 ? 32 : 64) : w;
        const char *y = keep ? gpr(c, cw) : reg ? gpr(s, cw) : xs;
        if (!reg && chance(&g->rng, 8)) {
            ADD("cmp %s, %d", gpr(r, cw), (int) rnd(&g->rng, 100));
        } else if (reg && chance(&g->rng, 50)) {
            ADD("cmp %s, %s", y, gpr(r, cw));
        } else {
            ADD("cmp %s, %s", gpr(r, cw), y);
        }
        for (int k = 1 + (int) rnd(&g->rng, 2); k > 0; --k) {
            if (chance(&g->rng, 50)) {
                ADD("set%s %s", RD[rnd(&g->rng, 12)], gpr(t, 8));
            } else {
                ADD("cmov%s %s, %s", RD[rnd(&g->rng, 12)], gpr(t, 64),
                    gpr(s, 64));
            }
        }
        if (chance(&g->rng, 15)) {  // INC keeps CF for a later reader
            ADD("inc %s", gpr(t, 64));
            ADD("set%s %s", rand_cc(g), gpr(t, 8));
        } else if (chance(&g->rng, 60)) {  // or the flags run on
            ADD("add %s, %s", gpr(t, 64), gpr(c, 64));
        }
        if (chance(&g->rng, 70)) {  // else a label may land inside
            seal_last(g, g->p->n - start);
        }
        return;
    }
    case 24: { // MOV a, b ; AND a, X ; a flags reader ; a mostly dead
        if (s == r) {
            s = body_reg_other(g, r);
        }
        int t = body_reg_other(g, r);
        while (t == s) {
            t = body_reg_other(g, r);
        }
        // The AND now and then at another width, which must not match.
        int aw = chance(&g->rng, 8) && w != 8 ? (w == 64 ? 32 : 64) : w;
        char xs[48];
        switch (rnd(&g->rng, 4)) {
        case 0:
            snprintf(xs, sizeof(xs), "%s", gpr(chance(&g->rng, 15) ? s : t, aw));
            break;
        case 1:
            any_mem(g, aw, xs, sizeof(xs));
            break;
        default:
            imm_text(g, aw, xs, sizeof(xs));
            break;
        }
        int start = g->p->n;
        ADD("mov %s, %s", gpr(r, w), gpr(s, w));
        ADD("and %s, %s", gpr(r, aw), xs);
        if (chance(&g->rng, 85)) {
            if (chance(&g->rng, 50)) {
                ADD("set%s %s", rand_cc(g), gpr(t, 8));
            } else {
                ADD("cmov%s %s, %s", rand_cc(g), gpr(t, 64), gpr(s, 64));
            }
        }
        switch (rnd(&g->rng, 5)) {
        case 0: // reads a: refused
            ADD("lea %s, [%s+1]", gpr(t, 64), gpr(r, 64));
            break;
        case 1: // a partial write leaves a live
            ADD("mov %s, %d", gpr(r, 16), (int) rnd(&g->rng, 300));
            break;
        default:
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 300));
            break;
        }
        if (chance(&g->rng, 70)) {  // else a label may land inside
            seal_last(g, g->p->n - start);
        }
        return;
    }
    case 23: { // CMOVcc b, a ; MOV a, b, b then mostly dead
        int cw = w == 8 ? 32 : w;
        if (s == r) {
            s = body_reg_other(g, r);
        }
        int t = body_reg_other(g, r);
        while (t == s) {
            t = body_reg_other(g, r);
        }
        int start = g->p->n;
        ADD("cmp %s, %s", gpr(t, 32), gpr(s, 32));
        ADD("cmov%s %s, %s", rand_cc(g), gpr(r, cw), gpr(s, cw));
        // The copy back, now and then at another width or elsewhere.
        int mw = chance(&g->rng, 8) ? (cw == 64 ? 32 : 64) : cw;
        ADD("mov %s, %s", gpr(chance(&g->rng, 6) ? t : s, mw), gpr(r, mw));
        switch (rnd(&g->rng, 5)) {
        case 0: // reads b: refused
            ADD("lea %s, [%s+1]", gpr(t, 64), gpr(r, 64));
            break;
        case 1: // a partial write leaves b live
            ADD("mov %s, %d", gpr(r, 16), (int) rnd(&g->rng, 300));
            break;
        default:
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 300));
            break;
        }
        if (chance(&g->rng, 70)) {  // else a label may land inside
            seal_last(g, g->p->n - start);
        }
        return;
    }
    case 22: { // MOV a, c ; SUB a, X ; ... ; CMP c, X ; reader
        int c = body_reg_other(g, r);
        if (s == r || s == c) {
            s = body_reg_other(g, r);
            while (s == c) {
                s = body_reg_other(g, r);
            }
        }
        int t = body_reg_other(g, r);
        while (t == c || t == s) {
            t = body_reg_other(g, r);
        }
        bool reg = chance(&g->rng, 50);
        char xs[24];
        if (reg) {
            snprintf(xs, sizeof(xs), "%s", gpr(s, w));
        } else {
            imm_text(g, w, xs, sizeof(xs));
        }
        int start = g->p->n;
        ADD("mov %s, %s", gpr(r, w), gpr(c, w));
        ADD("sub %s, %s", gpr(r, w), xs);
        for (int k = (int) rnd(&g->rng, 3); k > 0; --k) {
            switch (rnd(&g->rng, 12)) {
            case 0: // writes c: refused
                ADD("mov %s, %d", gpr(c, 32), (int) rnd(&g->rng, 300));
                break;
            case 1: // writes the source: refused when it is one
                ADD("mov %s, %d", gpr(s, 32), (int) rnd(&g->rng, 300));
                break;
            case 2: // writes flags: refused
                ADD("add %s, %s", gpr(t, 64), gpr(s, 64));
                break;
            case 3: // reads the SUB's flags
                ADD("set%s %s", rand_cc(g), gpr(t, 8));
                break;
            case 4: // writes a, which no longer matters
                ADD("lea %s, [%s+3]", gpr(r, 64), gpr(t, 64));
                break;
            default:
                ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 300));
                break;
            }
        }
        // A wrong width or immediate now and then, which must not match.
        int cw = chance(&g->rng, 8) && w != 8 ? (w == 64 ? 32 : 64) : w;
        if (!reg && chance(&g->rng, 8)) {
            ADD("cmp %s, %d", gpr(c, cw), (int) rnd(&g->rng, 100));
        } else {
            ADD("cmp %s, %s", gpr(c, cw), reg ? gpr(s, cw) : xs);
        }
        if (chance(&g->rng, 50)) {
            ADD("set%s %s", rand_cc(g), gpr(t, 8));
        } else {
            ADD("cmov%s %s, %s", rand_cc(g), gpr(t, 64), gpr(c, 64));
        }
        if (chance(&g->rng, 70)) {  // else a label may land inside
            seal_last(g, g->p->n - start);
        }
        return;
    }
    case 21: { // a compare read by CMOVBE/CMOVA and other condition readers
        static const char *const CCS[] = {"be", "a", "be", "a", "b", "ae",
                                          "e", "ne", "le", "g", "l", "ge",
                                          "s"};
        static const int64_t IMMS[] = {9, 127, -1, -2, 100, 0, 0x7fffffff,
                                       0x7ffffffe, -129, 4096};
        int cw = rand_width(g);
        unsigned form = rnd(&g->rng, 10);
        if (form < 4) {
            ADD("cmp %s, %s", gpr(r, cw), gpr(s, cw));
        } else if (form < 6) {
            any_mem(g, cw, a, sizeof(a));
            if (chance(&g->rng, 50)) {
                ADD("cmp %s, %s", gpr(r, cw), a);
            } else {
                ADD("cmp %s, %s", a, gpr(r, cw));
            }
        } else {
            int64_t x = IMMS[rnd(&g->rng, cw == 8 ? 6 : cw == 16 ? 6 : 10)];
            ADD("cmp %s, %" PRId64, gpr(r, cw), x);
        }
        int mw = chance(&g->rng, 50) ? 64 : 32;
        for (int k = 1 + (int) rnd(&g->rng, 3); k > 0; --k) {
            const char *cc = CCS[rnd(&g->rng, 13)];
            switch (rnd(&g->rng, 10)) {
            case 0: case 1:
                ADD("set%s %s", cc, gpr(body_reg(g), 8));
                break;
            case 2:
                ADD("mov %s, %d", gpr(body_reg(g), 32),
                    (int) rnd(&g->rng, 300));
                break;
            case 3:
                if (chance(&g->rng, 30)) { // a partial flag write
                    ADD("inc %s", gpr(body_reg(g), 32));
                    break;
                }
                /* fall through */
            default:
                ADD("cmov%s %s, %s", cc, gpr(body_reg(g), mw),
                    gpr(body_reg(g), mw));
                break;
            }
        }
        switch (rnd(&g->rng, 4)) {
        case 0: case 1:
            gen_flag_definer(g);
            break;
        case 2:
            gen_branch_cc(g, CCS[rnd(&g->rng, 13)]);
            break;
        default:
            break;
        }
        return;
    }
    case 20: { // CMP r, X ; Jcc ; ... ; SUB r, X (or ADD r, -X)
        static const int64_t XS[] = {1, 8, 16, 100, 127, -128, -1, 128,
                                     4096};
        if (s == r) {
            s = body_reg_other(g, r);
        }
        int t = body_reg_other(g, r);
        while (t == s) {
            t = body_reg_other(g, r);
        }
        bool reg = chance(&g->rng, 35);
        int nx = w == 8 ? 7 : 9;
        int64_t x = XS[rnd(&g->rng, (unsigned) nx)];
        char xs[24];
        if (reg) {
            snprintf(xs, sizeof(xs), "%s", gpr(s, w));
        } else {
            snprintf(xs, sizeof(xs), "%" PRId64, x);
        }
        int taken = new_label(g->p), join = new_label(g->p);
        int start = g->p->n;
        ADD("cmp %s, %s", gpr(r, w), xs);
        ADD("j%s @%d", rand_cc(g), taken);
        for (int k = (int) rnd(&g->rng, 3); k > 0; --k) {
            switch (rnd(&g->rng, 10)) {
            case 0: // reads r: refused
                ADD("lea %s, [%s+8]", gpr(t, 64), gpr(r, 64));
                break;
            case 1: // writes the source: refused when it is one
                ADD("mov %s, %d", gpr(s, 32), (int) rnd(&g->rng, 300));
                break;
            case 2: case 3: // writes flags
                ADD("add %s, %s", gpr(t, 64), gpr(s, 64));
                break;
            default:
                ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 300));
                break;
            }
        }
        // A wrong immediate or width now and then, which must not match.
        int sw = chance(&g->rng, 8) && w != 8 ? (w == 64 ? 32 : 64) : w;
        if (!reg && x > 0 && chance(&g->rng, 30)) {
            ADD("add %s, %" PRId64, gpr(r, sw), -x);
        } else if (!reg && chance(&g->rng, 5)) {
            ADD("sub %s, %" PRId64, gpr(r, sw), x + 1);
        } else {
            ADD("sub %s, %s", gpr(r, sw), reg ? gpr(s, sw) : xs);
        }
        if (chance(&g->rng, 30)) { // reads the flags the SUB/ADD left
            ADD("set%s %s", rand_cc(g), gpr(t, 8));
        } else if (chance(&g->rng, 60)) { // or overwrites them all
            ADD("add %s, %s", gpr(t, 64), gpr(r, 64));
        }
        ADD("jmp @%d", join);
        // Where the branch goes, r is mostly redefined.
        if (chance(&g->rng, 80)) {
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 300))->label =
                (short) taken;
        } else {
            ADD("lea %s, [%s+1]", gpr(t, 64), gpr(r, 64))->label =
                (short) taken;
        }
        ADD("add %s, %s", gpr(t, 64), gpr(r, 64))->label = (short) join;
        seal_last(g, g->p->n - start);
        return;
    }
    case 19: { // AND/OR/XOR whose immediate acts on the low byte or word
        static const char *const OPS[] = {"and", "or", "xor"};
        const char *op = OPS[rnd(&g->rng, 3)];
        int lw = w == 8 ? 32 : w;
        bool and = strcmp(op, "and") == 0;
        int64_t k = (int64_t) rnd(&g->rng, 128);
        int64_t imm;
        switch (rnd(&g->rng, lw > 16 ? 3 : 2)) {
        case 0:  // the low byte
            imm = and ? -129 - k : 0x80 + k;
            break;
        case 1:  // beyond the low word, or a word imm16
            imm = and ? -131072 + k : 0x100 + (int64_t) rnd(&g->rng, 0x10000);
            if (lw == 16) {
                imm = and ? -32768 + k : 0x100 + k;
            }
            break;
        default: // the low word, with a word imm8
            imm = and ? -65536 + k : 0xff80 + k;
            break;
        }
        ADD("%s %s, %" PRId64, op, gpr(r, lw), imm);
        break;
    }
    case 18: { // compare against 128 or -129, Jcc
        static const char *const NEAR[] = {"b", "ae", "l", "ge", "be", "a",
                                           "le", "g"};
        int cw = w == 8 ? 32 : w;
        const char *c = chance(&g->rng, 50) ? "128" : "-129";
        if (chance(&g->rng, 30)) {
            any_mem(g, cw, a, sizeof(a));
            ADD("cmp %s, %s", a, c);
        } else {
            ADD("cmp %s, %s", gpr(r, cw), c);
        }
        gen_branch_cc(g, chance(&g->rng, 85) ? NEAR[rnd(&g->rng, 8)]
                                             : rand_cc(g));
        return;
    }
    case 17: { // SHR, compares with constants at the top of the field
        static const int COUNTS64[] = {47, 49, 40, 56, 33};
        static const int COUNTS32[] = {24, 16, 20, 8, 31};
        static const char *const SAME[] = {"e", "ne", "b", "ae", "be", "a"};
        int sw = chance(&g->rng, 70) ? 64 : 32;
        int count = sw == 64 ? COUNTS64[rnd(&g->rng, 5)]
                             : COUNTS32[rnd(&g->rng, 5)];
        int field = sw - count;
        int64_t top = (int64_t) 1 << field;
        int first = g->p->n;
        ADD("shr %s, %d", gpr(r, sw), count);
        int ncmp = 1 + (int) rnd(&g->rng, 2);
        for (int k = 0; k < ncmp; ++k) {
            int64_t c;
            switch (rnd(&g->rng, 8)) {
            case 0:
                c = (int64_t) rnd(&g->rng, 200);
                break;
            case 1:
                c = top + (int64_t) rnd(&g->rng, 4);
                break;
            default:
                c = top - 1 - (int64_t) rnd(&g->rng, 200);
                break;
            }
            if (c < 0) {
                c = 0;
            }
            int cw = sw == 64 && c <= INT32_MAX && chance(&g->rng, 30)
                         ? 64 : 32;
            ADD("cmp %s, %" PRId64, gpr(r, cw), c);
            const char *cc = chance(&g->rng, 85) ? SAME[rnd(&g->rng, 6)]
                                                 : rand_cc(g);
            if (chance(&g->rng, 60)) {
                ADD("set%s %s", cc, gpr(s, 8));
            } else {
                gen_branch_cc(g, cc);
            }
        }
        // Mostly the register is redefined, as the finding needs.
        if (chance(&g->rng, 85)) {
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 100));
        }
        seal_last(g, g->p->n - first);
        return;
    }
    case 16: { // compare, one instruction, Jcc
        const char *op = chance(&g->rng, 50) ? "cmp" : "test";
        switch (rnd(&g->rng, 4)) {
        case 0:
            ADD("%s %s, %s", op, gpr(r, w), gpr(s, w));
            break;
        case 1:
            imm_text(g, w == 64 ? 32 : w, a, sizeof(a));
            ADD("%s %s, %s", op, gpr(r, w), a);
            break;
        case 2:
            any_mem(g, w, a, sizeof(a));
            ADD("%s %s, %s", op, a, gpr(r, w));
            break;
        default:
            any_mem(g, w, a, sizeof(a));
            if (chance(&g->rng, 80)) {
                ADD("cmp %s, %s", gpr(r, w), a);
            } else {
                ADD("%s %s, 5", op, a);
            }
            break;
        }
        // Mostly something that can move: a copy, a load or a store.
        switch (rnd(&g->rng, 5)) {
        case 0:
            ADD("mov %s, %s", gpr(body_reg(g), w), gpr(body_reg(g), w));
            break;
        case 1:
            any_mem(g, w, a, sizeof(a));
            ADD("mov %s, %s", gpr(body_reg(g), w), a);
            break;
        case 2:
            any_mem(g, w, a, sizeof(a));
            ADD("mov %s, %s", a, gpr(body_reg(g), w));
            break;
        default:
            gen_filler_inner(g);
            break;
        }
        gen_branch_cc(g, rand_cc(g));
        return;
    }
    case 14:  // SETcc, TEST, JE/JNE
        ADD("set%s %s", rand_cc(g), gpr(r, 8));
        ADD("test %s, %s", gpr(r, 8), gpr(r, 8));
        gen_branch_cc(g, chance(&g->rng, 50) ? "e" : "ne");
        return;
    case 15:  // SETcc, XOR 1
        ADD("set%s %s", rand_cc(g), gpr(r, 8));
        ADD("xor %s, 1", gpr(r, 8));
        break;
    case 0:   // zeroing, test, consumer
        ADD("%s %s, %s", chance(&g->rng, 70) ? "xor" : "sub", gpr(r, 32),
            gpr(r, 32));
        if (chance(&g->rng, 40)) {
            gen_filler(g);
        }
        ADD("test %s, %s", gpr(r, w), gpr(r, w));
        break;
    case 1:   // immediate, compare, consumer
        imm_text(g, w == 64 ? 32 : w, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, w), a);
        imm_text(g, w == 64 ? 32 : w, a, sizeof(a));
        if (chance(&g->rng, 50)) {
            ADD("cmp %s, %s", gpr(r, w), a);
        } else {
            ADD("test %s, %s", gpr(r, w), gpr(r, w));
        }
        break;
    case 2: { // ALU, test
        static const char *const OPS[] = {"add", "sub", "and", "or", "xor",
                                          "inc", "dec", "neg"};
        const char *op = OPS[rnd(&g->rng, 8)];
        if (strcmp(op, "inc") == 0 || strcmp(op, "dec") == 0 ||
            strcmp(op, "neg") == 0) {
            ADD("%s %s", op, gpr(r, w));
        } else {
            ADD("%s %s, %s", op, gpr(r, w), gpr(s, w));
        }
        ADD("test %s, %s", gpr(r, w), gpr(r, w));
        break;
    }
    case 3:   // shift, test
        ADD("%s %s, %u", chance(&g->rng, 50) ? "shl" : "shr", gpr(r, w),
            1 + rnd(&g->rng, (unsigned) w - 1));
        ADD("test %s, %s", gpr(r, w), gpr(r, w));
        break;
    case 4:   // compare against one
        ADD("cmp %s, 1", gpr(r, w));
        gen_branch_cc(g, chance(&g->rng, 50) ? "b" : "ae");
        return;
    case 5:
        ADD("mov %s, 0", gpr(r, chance(&g->rng, 50) ? 32 : 64));
        break;
    case 6:
        ADD("and %s, %s", gpr(r, w == 8 ? 32 : w),
            chance(&g->rng, 50) ? "0xff" : "0xffff");
        break;
    case 7: {
        static const char *const OPS[] = {"and", "xor", "test", "add", "sub",
                                          "or", "cmp"};
        static const char *const IMM[] = {"-1", "0", "1", "128", "-128"};
        if (w >= 16 && chance(&g->rng, 25)) {
            // A mask within bits 15:8, for the high-byte TEST; bit 15 and
            // every consumer below included, so the gate is what is tested.
            static const char *const HIGH[] = {"0x100", "0x300", "0x7f00",
                                               "0x8000", "0xff00", "0x4200"};
            ADD("test %s, %s", gpr(r, w), HIGH[rnd(&g->rng, 6)]);
            break;
        }
        ADD("%s %s, %s", OPS[rnd(&g->rng, 7)], gpr(r, w),
            IMM[rnd(&g->rng, 5)]);
        break;
    }
    case 8:
        ADD("%s %s, %s", chance(&g->rng, 50) ? "or" : "and", gpr(r, w),
            gpr(r, w));
        break;
    case 9:
        ADD("shl %s, 1", gpr(r, w));
        break;
    case 10:
        ADD("shl %s, %u", gpr(r, w), w == 64 ? 32u : w == 32 ? 24u : 8u);
        ADD("%s %s, %u", chance(&g->rng, 50) ? "sar" : "shr", gpr(r, w),
            w == 64 ? 32u : w == 32 ? 24u : 8u);
        break;
    case 11:
        ADD("neg %s", gpr(r, w));
        ADD("%s %s, %s", chance(&g->rng, 50) ? "add" : "sub", gpr(s, w),
            gpr(r, w));
        break;
    case 12:
        switch (rnd(&g->rng, 4)) {
        case 0:
            ADD("shr %s, %u", gpr(r, 32), 24 + rnd(&g->rng, 8));
            ADD("movzx %s, %s", gpr(r, 32), gpr(r, 8));
            break;
        case 1:
            any_mem(g, 8, a, sizeof(a));
            ADD("movzx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 16), a);
            ADD("movzx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(r, 8));
            break;
        case 2:
            ADD("movsx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(s, 8));
            ADD("movsx %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64),
                gpr(r, chance(&g->rng, 50) ? 8 : 16));
            break;
        default:
            ADD("movsx %s, %s", gpr(r, 64), gpr(s, chance(&g->rng, 50) ? 8
                : 16));
            ADD("movsxd %s, %s", gpr(r, 64), gpr(r, 32));
            break;
        }
        break;
    default:
        ADD("set%s %s", rand_cc(g), gpr(r, 8));
        if (chance(&g->rng, 50)) {
            ADD("and %s, 1", gpr(r, 8));
        } else {
            ADD("movzx %s, %s", gpr(r, 32), gpr(r, 8));
        }
        break;
    }
    // A consumer for the flags, often; one that does not read OF after a
    // shift.
    const char *last = g->p->it[g->p->n - 1].text;
    bool shifted = strncmp(last, "sh", 2) == 0 || strncmp(last, "sa", 2) == 0;
    const char *cc = shifted ? rand_cc_no_of(g) : rand_cc(g);
    unsigned c = rnd(&g->rng, 4);
    if (c == 0) {
        gen_branch_cc(g, cc);
    } else if (c == 1) {
        ADD("cmov%s %s, %s", cc, gpr(s, 32), gpr(body_reg(g), 32));
    } else if (c == 2) {
        ADD("set%s %s", cc, gpr(s, 8));
    }
}

static void plant_fold(struct gen *g)
{
    char a[48], b[48];
    int r = body_reg(g), s = body_reg_other(g, r), t = body_reg(g);
    int w = chance(&g->rng, 60) ? 64 : 32;
    static const char *const ALU[] = {"add", "sub", "and", "or", "xor", "cmp",
                                      "test", "mov"};
    switch (rnd(&g->rng, 19)) {
    case 18: { // BSF/BSR, the zero case replaced or passed through
        // A zero source half the time, so the case the XOR changes runs.
        switch (rnd(&g->rng, 3)) {
        case 0:
            ADD("xor %s, %s", gpr(s, 32), gpr(s, 32));
            break;
        case 1:
            ADD("and %s, 1", gpr(s, 32));
            break;
        default:
            break;
        }
        gen_filler(g);
        const char *scan = chance(&g->rng, 50) ? "bsf" : "bsr";
        if (chance(&g->rng, 15)) {
            any_mem(g, w, a, sizeof(a));
            ADD("%s %s, %s", scan, gpr(r, w), a);
        } else {
            ADD("%s %s, %s", scan, gpr(r, w),
                gpr(chance(&g->rng, 10) ? r : s, w));
        }
        for (unsigned k = rnd(&g->rng, 3); k > 0; --k) {
            switch (rnd(&g->rng, 5)) {
            case 0: // reads the destination: refused
                ADD("mov %s, %s", gpr(t, 32), gpr(r, 32));
                break;
            case 1: // writes the flags: refused
                ADD("add %s, 3", gpr(t, 32));
                break;
            default: // t may be the destination, which refuses too
                ADD("mov %s, %d", gpr(t, 32), (int) rnd(&g->rng, 100));
                break;
            }
        }
        int c = body_reg(g);
        switch (rnd(&g->rng, 6)) {
        case 0: case 1:
            ADD("cmove %s, %s", gpr(r, w), gpr(c, w));
            break;
        case 2: // a narrow or inverted CMOV keeps the zero case
            if (chance(&g->rng, 50)) {
                ADD("cmove %s, %s", gpr(r, 16), gpr(c, 16));
            } else {
                ADD("cmovne %s, %s", gpr(r, w), gpr(c, w));
            }
            break;
        case 3: { // JZ: the zero side at the target
            int z = new_label(g->p), j = new_label(g->p);
            ADD("jz @%d", z);
            ADD("lea %s, [%s+3]", gpr(t, 64), gpr(r, 64));
            ADD("jmp @%d", j);
            if (chance(&g->rng, 75)) {
                ADD("mov %s, 77", gpr(r, 32))->label = (short) z;
            } else {
                ADD("lea %s, [%s+1]", gpr(t, 64), gpr(r, 64))->label =
                    (short) z;
            }
            ADD("add %s, %s", gpr(t, 64), gpr(r, 64))->label = (short) j;
            break;
        }
        case 4: { // JNZ: the zero side falls through
            int n = new_label(g->p);
            ADD("jnz @%d", n);
            if (chance(&g->rng, 75)) {
                ADD("mov %s, 77", gpr(r, 32));
            } else {
                ADD("lea %s, [%s+1]", gpr(t, 64), gpr(r, 64));
            }
            ADD("lea %s, [%s+3]", gpr(t, 64), gpr(r, 64))->label = (short) n;
            break;
        }
        default: // nothing replaces it
            ADD("mov %s, %s", gpr(t, 64), gpr(r, 64));
            break;
        }
        break;
    }
    case 17: { // MOVZX/MOVSX into a 16-bit register, then a reader
        // Byte sources only: clang's assembler rejects the word-source
        // forms (movzx ax, bx), which the unit tests cover instead.
        const char *ext = chance(&g->rng, 50) ? "movzx" : "movsx";
        if (chance(&g->rng, 30)) {
            any_mem(g, 8, a, sizeof(a));
        } else {
            snprintf(a, sizeof(a), "%s", gpr(chance(&g->rng, 20) ? r : s, 8));
        }
        ADD("%s %s, %s", ext, gpr(r, 16), a);
        // A reader of the low word, or of more, which keeps the merge.
        switch (rnd(&g->rng, 4)) {
        case 0:
            ADD("add %s, %s", gpr(t, 16), gpr(r, 16));
            break;
        case 1:
            ADD("movzx %s, %s", gpr(t, 32), gpr(r, 8));
            break;
        case 2:
            ADD("mov %s, %s", gpr(t, 32), gpr(r, 32));
            break;
        default:
            ADD("add %s, %s", gpr(t, 64), gpr(r, 64));
            break;
        }
        if (chance(&g->rng, 70)) {
            ADD("mov %s, %d", gpr(r, 32), (int) rnd(&g->rng, 100));
        }
        break;
    }
    case 16: { // a copy read in place, the copy often dead afterwards
        // B is r and A is s. The readers are drawn from several kinds; one
        // that writes A, or a filler instruction, tests the refusals.
        int c = body_reg_other(g, r);
        ADD("mov %s, %s", gpr(r, w), gpr(s, w));
        int nreaders = 1 + (int) rnd(&g->rng, 3);
        for (int k = 0; k < nreaders; ++k) {
            switch (rnd(&g->rng, 6)) {
            case 0:
                ADD("mov %s, %s", gpr(c, w), gpr(r, w));
                break;
            case 1:
                ADD("add %s, %s", gpr(c, w), gpr(r, w));
                break;
            case 2:
                ADD("cmp %s, %d", gpr(r, w), (int) rnd(&g->rng, 64));
                break;
            case 3:
                ADD("lea %s, [%s+%d]", gpr(c, 64), gpr(r, 64),
                    (int) rnd(&g->rng, 64));
                break;
            case 4:
                ADD("xor %s, %s", gpr(chance(&g->rng, 20) ? s : c, w),
                    gpr(r, w));
                break;
            default:
                gen_filler(g);
                break;
            }
        }
        if (chance(&g->rng, 70)) {
            ADD("mov %s, 7", gpr(r, 32));
        }
        break;
    }
    case 14: { // a LOCK CMPXCHG retry loop around one bitwise op
        static const int CW[] = {64, 64, 32, 32, 16, 8};
        int cw = CW[rnd(&g->rng, 6)];
        int scratch = body_reg_other(g, 0);
        int src = body_reg_other(g, 0);
        static const char *const OPS[] = {"or", "and", "xor"};
        any_mem(g, cw, a, sizeof(a));
        if (chance(&g->rng, 60)) {
            ADD("mov %s, %s", gpr(0, cw), a);   // the seed load
        }
        int start = g->p->n;
        int head = new_label(g->p);
        ADD("mov %s, %s", gpr(scratch, cw), gpr(0, cw))->label =
            (short) head;
        if (chance(&g->rng, 50) && src != scratch) {
            ADD("%s %s, %s", OPS[rnd(&g->rng, 3)], gpr(scratch, cw),
                gpr(src, cw));
        } else {
            imm_text(g, cw, b, sizeof(b));
            ADD("%s %s, %s", OPS[rnd(&g->rng, 3)], gpr(scratch, cw), b);
        }
        ADD("lock cmpxchg %s, %s", a, gpr(scratch, cw));
        ADD("jne @%d", head);
        seal_last(g, g->p->n - start);
        // Often kill what the loop leaves behind: RAX, the scratch and
        // the flags, which the fold must prove dead.
        if (chance(&g->rng, 70)) {
            ADD("mov %s, 7", gpr(0, 32));
            ADD("mov %s, 7", gpr(scratch, 32));
            gen_flag_definer(g);
        }
        break;
    }
    case 15: { // a widening MUL whose high half is moved out of RDX
        int mw = chance(&g->rng, 60) ? 64 : 32;
        if (chance(&g->rng, 50)) {
            ADD("mov %s, %s", gpr(0, mw), gpr(body_reg_other(g, 2), mw));
        }
        ADD("mul %s", gpr(chance(&g->rng, 85) ? 2 : body_reg(g), mw));
        ADD("mov %s, %s", gpr(0, mw), gpr(2, mw));
        if (chance(&g->rng, 70)) {
            ADD("mov %s, 7", gpr(2, 32));
        }
        gen_flag_definer(g);
        break;
    }
    case 13: { // BMI and MOVBE shapes
        int bw = chance(&g->rng, 50) ? 64 : 32;
        switch (rnd(&g->rng, 4)) {
        case 0:
            ADD("not %s", gpr(r, bw));
            ADD("and %s, %s", gpr(r, bw), gpr(chance(&g->rng, 80) ? s : r,
                bw));
            break;
        case 1:
            ADD("lea %s, [%s-1]", gpr(r, bw), gpr(s, 64));
            ADD("%s %s, %s", chance(&g->rng, 50) ? "and" : "xor", gpr(r, bw),
                gpr(s, bw));
            break;
        case 2:
            ADD("mov %s, %s", gpr(r, bw), gpr(s, bw));
            ADD("neg %s", gpr(r, bw));
            ADD("and %s, %s", gpr(r, bw), gpr(s, bw));
            break;
        default:
            any_mem(g, bw, a, sizeof(a));
            ADD("mov %s, %s", gpr(r, bw), a);
            ADD("bswap %s", gpr(r, bw));
            break;
        }
        if (chance(&g->rng, 50)) {
            gen_flag_definer(g);
        }
        break;
    }
    case 0: { // LEA into memory
        int start = g->p->n;
        ADD("lea %s, [r14+%d]", gpr(r, chance(&g->rng, 85) ? 64 : 32),
            (int) rnd(&g->rng, 32) * 8);
        ADD("mov %s, %s ptr [%s+%d]", gpr(s, w), size_word(w), gpr(r, 64),
            (int) rnd(&g->rng, 8) * 8);
        seal_last(g, g->p->n - start);
        break;
    }
    case 1: { // ADD into memory
        int start = g->p->n;
        ADD("lea %s, [r14+%d]", gpr(r, 64), (int) rnd(&g->rng, 32) * 8);
        if (chance(&g->rng, 70)) {
            ADD("%s %s, %d", chance(&g->rng, 70) ? "add" : "sub", gpr(r,
                chance(&g->rng, 85) ? 64 : 32), (int) rnd(&g->rng, 8) * 8);
        } else {
            ADD("%s %s", chance(&g->rng, 50) ? "inc" : "dec", gpr(r, 64));
        }
        ADD("mov %s, %s ptr [%s+%d]", gpr(s, w), size_word(w), gpr(r, 64),
            (int) rnd(&g->rng, 8) * 8);
        seal_last(g, g->p->n - start);
        break;
    }
    case 2:   // ADD into LEA
        ADD("lea %s, [%s+%d]", gpr(r, w), gpr(s, 64), (int) rnd(&g->rng, 64));
        switch (rnd(&g->rng, 3)) {
        case 0:
            ADD("add %s, %d", gpr(r, w), (int) rnd(&g->rng, 64) - 32);
            break;
        case 1:
            ADD("add %s, %s", gpr(r, w), gpr(t, w));
            break;
        default:
            ADD("add %s, %s", gpr(t, w), gpr(r, w));
            break;
        }
        break;
    case 3:   // MOV + ADD
        ADD("mov %s, %s", gpr(r, w), gpr(s, w));
        if (chance(&g->rng, 50)) {
            ADD("%s %s, %d", chance(&g->rng, 50) ? "add" : "sub", gpr(r, w),
                (int) rnd(&g->rng, 100));
        } else {
            ADD("add %s, %s", gpr(r, w), gpr(t, w));
        }
        break;
    case 4:   // MOV constant into its consumer
        if (w == 64 && chance(&g->rng, 30)) {
            ADD("mov %s, %" PRId64, gpr(r, 64), (int64_t) edge_value(&g->rng));
        } else {
            imm_text(g, 32, a, sizeof(a));
            ADD("mov %s, %s", gpr(r, chance(&g->rng, 50) ? 32 : 64), a);
        }
        ADD("%s %s, %s", ALU[rnd(&g->rng, 8)], gpr(s, w), gpr(r, w));
        if (chance(&g->rng, 60)) {
            ADD("mov %s, 7", gpr(r, 32));
        }
        break;
    case 5:   // load into ALU
        any_mem(g, w, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, w), a);
        ADD("%s %s, %s", ALU[rnd(&g->rng, 7)], gpr(s, w), gpr(r, w));
        if (chance(&g->rng, 60)) {
            ADD("mov %s, 7", gpr(r, 32));
        }
        break;
    case 6:   // load into compare
        any_mem(g, w, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, w), a);
        if (chance(&g->rng, 50)) {
            imm_text(g, w, b, sizeof(b));
            ADD("cmp %s, %s", gpr(r, w), b);
        } else {
            ADD("test %s, %s", gpr(r, w), gpr(r, w));
        }
        if (chance(&g->rng, 60)) {
            ADD("mov %s, 7", gpr(r, 32));
        }
        gen_branch(g);
        break;
    case 7: { // load into extend
        int nw = chance(&g->rng, 40) ? 8 : chance(&g->rng, 50) ? 16 : 32;
        any_mem(g, nw, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, nw), a);
        if (nw == 32) {
            ADD("movsxd %s, %s", gpr(r, 64), gpr(r, 32));
        } else {
            ADD("%s %s, %s", chance(&g->rng, 50) ? "movzx" : "movsx",
                gpr(r, chance(&g->rng, 50) ? 32 : 64), gpr(r, nw));
        }
        break;
    }
    case 8: { // vector load into op
        int x = (int) rnd(&g->rng, 8), y = (int) rnd(&g->rng, 8);
        any_mem(g, 128, a, sizeof(a));
        static const char *const LOADS[] = {"movups", "movdqu", "movaps",
                                            "movdqa", "movapd"};
        ADD("%s xmm%d, %s", LOADS[rnd(&g->rng, 5)], x, a);
        static const char *const OPS[] = {"addps", "paddd", "pxor", "xorps",
                                          "pand", "mulps"};
        unsigned shape = (unsigned) rnd(&g->rng, 10);
        if (shape < 3) {
            // VEX takes memory in its second source only; a load read as
            // the first stays in its register.
            int z = (int) rnd(&g->rng, 8);
            if (shape < 2) {
                ADD("v%s xmm%d, xmm%d, xmm%d", OPS[rnd(&g->rng, 6)], y, z, x);
            } else {
                ADD("v%s xmm%d, xmm%d, xmm%d", OPS[rnd(&g->rng, 6)], y, x, z);
            }
        } else if (shape < 4) {
            ADD("pshufd xmm%d, xmm%d, %d", y, x, (int) rnd(&g->rng, 256));
        } else {
            ADD("%s xmm%d, xmm%d", OPS[rnd(&g->rng, 6)], y, x);
        }
        if (chance(&g->rng, 60)) {
            ADD("xorps xmm%d, xmm%d", x, x);
        }
        break;
    }
    case 9: { // load into vector transfer
        int x = (int) rnd(&g->rng, 8);
        any_mem(g, w, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, w), a);
        ADD("%s xmm%d, %s", chance(&g->rng, 30) ? "cvtsi2sd" :
            w == 64 ? "movq" : "movd", x, gpr(r, w));
        if (chance(&g->rng, 60)) {
            ADD("mov %s, 7", gpr(r, 32));
        }
        break;
    }
    case 10: { // constants again
        imm_text(g, 32, a, sizeof(a));
        ADD("mov %s, %s", gpr(r, w), a);
        for (unsigned k = rnd(&g->rng, 3); k > 0; --k) {
            gen_filler(g);
        }
        ADD("mov %s, %s", gpr(chance(&g->rng, 50) ? r : s, w), a);
        break;
    }
    case 11: { // narrow moves and merges
        int x = (int) rnd(&g->rng, 8), y = (int) rnd(&g->rng, 8);
        if (chance(&g->rng, 50)) {
            int nw = chance(&g->rng, 50) ? 8 : 16;
            ADD("mov %s, %s", gpr(r, nw), gpr(s, nw));
            ADD("mov %s, %s", gpr(t, 64), gpr(r, 64));
        } else {
            ADD("%s xmm%d, xmm%d", chance(&g->rng, 50) ? "movss" : "movsd",
                x, y);
            ADD("movq %s, xmm%d", gpr(t, 64), x);
        }
        break;
    }
    default: { // shift by CL; bit scans
        static const char *const SH[] = {"shl", "shr", "sar"};
        ADD("%s %s, cl", SH[rnd(&g->rng, 3)], gpr(r, w));
        if (chance(&g->rng, 50)) {
            // A bit scan's zero-source default, set by hand: at each width,
            // from a source that may be the destination itself or memory,
            // and from a MOV wider than the scan.
            int bw = chance(&g->rng, 20) ? 16 : w;
            int mw = bw == 16 && chance(&g->rng, 50) ? 32 : bw;
            const char *scan = chance(&g->rng, 70) ? "tzcnt" : "lzcnt";
            if (chance(&g->rng, 20)) {
                ADD("mov %s, %d", gpr(s, mw), bw);
                any_mem(g, bw, a, sizeof(a));
                ADD("%s %s, %s", scan, gpr(s, bw), a);
            } else {
                ADD("mov %s, %d", gpr(s, mw), bw);
                ADD("%s %s, %s", scan, gpr(s, bw),
                    gpr(chance(&g->rng, 25) ? s : t, bw));
            }
            gen_flag_definer(g);
        }
        break;
    }
    }
}

// ---------------------------------------------------------- encode plants ---

// An instruction as raw bytes, for the encodings the assembler never
// chooses from text.
static void add_bytes(struct gen *g, const uint8_t *b, int n)
{
    char t[TEXTLEN];
    int k = snprintf(t, sizeof(t), ".byte ");
    for (int i = 0; i < n; ++i) {
        k += snprintf(t + k, sizeof(t) - (size_t) k, "%s0x%02x", i ? "," : "",
                      b[i]);
    }
    prog_add(g->p, R_BODY, "%s", t);
}

// A low body register (no REX needed): RAX, RCX, RDX, RBX, RSI, RDI.
static int low_reg(struct gen *g)
{
    static const int LOW[] = {0, 1, 2, 3, 6, 7};
    return LOW[rnd(&g->rng, 6)];
}

static void put32(uint8_t *b, int32_t v)
{
    memcpy(b, &v, 4);
}

// The encoding-only rows: each plant spells an instruction the long way,
// as the row describes, and sometimes the way the row must refuse.
static void plant_encode(struct gen *g)
{
    uint8_t b[16];
    int n = 0;
    int r = low_reg(g), s = low_reg(g);
    int x = (int) rnd(&g->rng, 8), y = (int) rnd(&g->rng, 8),
        z = (int) rnd(&g->rng, 8);
    switch (rnd(&g->rng, 17)) {
    case 16: { // VPERMILPS/PD imm: VSHUFPS with a low register source
        const char *op = chance(&g->rng, 50) ? "vpermilps" : "vpermilpd";
        const char *v = chance(&g->rng, 50) ? "xmm" : "ymm";
        int dst = (int) rnd(&g->rng, 16);
        int src = chance(&g->rng, 70) ? x : x + 8;
        int imm = (int) rnd(&g->rng, 256);
        if (chance(&g->rng, 10)) {   // a memory source: no VSHUFPS form
            ADD("%s %s%d, %sword ptr [r14+%d], %d", op, v, dst,
                v[0] == 'x' ? "xmm" : "ymm", (int) rnd(&g->rng, 8) * 32, imm);
        } else {
            ADD("%s %s%d, %s%d, %d", op, v, dst, v, src, imm);
        }
        break;
    }
    case 15: { // VEX with a disp32 that EVEX's disp8*N would carry
        if (!host_avx512) {
            break;
        }
        // Each with the access size its displacements step by; the
        // compares and VPAND have no same-meaning EVEX form.
        static const struct {
            const char *fmt;
            int step;
        } OPS[] = {
            {"vaddps xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vmulpd xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vpaddd xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vpshufb xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vaddss xmm%d, xmm%d, dword ptr [r14+%d]", 4},
            {"vmaxsd xmm%d, xmm%d, qword ptr [r14+%d]", 8},
            {"vpand xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vpcmpeqb xmm%d, xmm%d, xmmword ptr [r14+%d]", 16},
            {"vpcmpgtd ymm%d, ymm%d, ymmword ptr [r14+%d]", 32},
            {"vpsubw ymm%d, ymm%d, ymmword ptr [r14+%d]", 32},
        };
        int k = (int) rnd(&g->rng, 13);
        int hi = chance(&g->rng, 30) ? 8 : 0;
        if (k < 10) {
            int step = OPS[k].step;
            int d = 128 + (int) rnd(&g->rng, (unsigned) ((480 - 128) / step))
                    * step;
            if (chance(&g->rng, 15)) {
                d += step == 4 ? 2 : 4;   // not a multiple of N
            }
            ADD(OPS[k].fmt, x + hi, y, d);
        } else if (k == 10) {
            ADD("vmovups xmm%d, xmmword ptr [r14+%d]", x + hi,
                128 + (int) rnd(&g->rng, 22) * 16);
        } else if (k == 11) {
            ADD("vpshufd xmm%d, xmmword ptr [r14+%d], %d", x, 
                128 + (int) rnd(&g->rng, 22) * 16, (int) rnd(&g->rng, 256));
        } else {
            ADD("vbroadcastss ymm%d, dword ptr [r14+%d]", x,
                128 + (int) rnd(&g->rng, 90) * 4);
        }
        break;
    }
    case 0: { // a REX the operation does not need, and some it does
        static const uint8_t OPS[] = {0x89, 0x01, 0x31, 0x21, 0x09, 0x29,
                                      0x39, 0x85};
        switch (rnd(&g->rng, 4)) {
        case 0:
            b[n++] = 0x40;
            b[n++] = OPS[rnd(&g->rng, 8)];
            b[n++] = (uint8_t) (0xC0 | s << 3 | r);
            break;
        case 1:   // xor r64, r64: the 32-bit form zero-extends the same
            b[n++] = 0x48;
            b[n++] = 0x31;
            b[n++] = (uint8_t) (0xC0 | r << 3 | r);
            break;
        case 2:   // movzx r64, r8: the 32-bit form zero-extends the same
            b[n++] = 0x48;
            b[n++] = 0x0F;
            b[n++] = 0xB6;
            b[n++] = (uint8_t) (0xC0 | r << 3 | (int) rnd(&g->rng, 8));
            break;
        default:  // a byte move, where REX turns AH..BH into SPL..DIL
            b[n++] = 0x40;
            b[n++] = 0x88;
            b[n++] = (uint8_t) (0xC0 | (int) rnd(&g->rng, 8) << 3 | r);
            break;
        }
        add_bytes(g, b, n);
        break;
    }
    case 1:   // a SIB byte with no index
    case 2:   // a zero displacement
    case 3: { // a displacement that fits eight bits, spelled in 32
        int which = (int) rnd(&g->rng, 3);   // r14, rsp, rbp
        bool store = chance(&g->rng, 30) && which != 2;
        int mod = 0, disp = 0;
        if (which == 0) {
            disp = (int) rnd(&g->rng, 16) * 8;   // within a disp8
        } else if (which == 1) {
            disp = (int) rnd(&g->rng, 15) * 8;
        } else {
            disp = -8 * (1 + (int) rnd(&g->rng, 15));
        }
        bool sib = which == 1 || chance(&g->rng, 50);
        int kind = 0;
        switch (rnd(&g->rng, 3)) {
        case 0: kind = 0; break;   // as it is
        case 1: kind = 1; break;   // zero displacement
        default: kind = 2; break;  // disp32
        }
        if (kind == 1) {
            disp = 0;
            mod = which == 2 ? 2 : (chance(&g->rng, 50) ? 1 : 2);
        } else if (kind == 2) {
            mod = 2;
        } else {
            mod = disp == 0 && which != 2 ? 0 : 1;
        }
        if (which == 0) {
            b[n++] = 0x41;   // REX.B: r14
        }
        b[n++] = store ? 0x89 : 0x8B;
        int rm = which == 0 ? 6 : which == 1 ? 4 : 5;
        b[n++] = (uint8_t) (mod << 6 | r << 3 | (sib ? 4 : rm));
        if (sib) {
            b[n++] = (uint8_t) (0x20 | rm);   // no index, the base
        }
        if (mod == 1) {
            b[n++] = (uint8_t) (int8_t) disp;
        } else if (mod == 2) {
            put32(b + n, disp);
            n += 4;
        }
        add_bytes(g, b, n);
        break;
    }
    case 4: { // a branch spelled with rel32
        if (g->npending < (int) (sizeof(g->pending) / sizeof(g->pending[0]))) {
            int l = new_label(g->p);
            g->pending[g->npending++] = l;
            if (chance(&g->rng, 30)) {
                ADD("{disp32} jmp @%d", l);
            } else {
                ADD("{disp32} j%s @%d", rand_cc(g), l);
            }
        }
        break;
    }
    case 5: { // XCHG through ModRM
        int w = (int) rnd(&g->rng, 3);   // 16, 32, 64
        int a = chance(&g->rng, 80) ? 0 : low_reg(g);
        if (w == 0) {
            b[n++] = 0x66;
        } else if (w == 2) {
            b[n++] = 0x48;
        }
        b[n++] = 0x87;
        b[n++] = chance(&g->rng, 50) ? (uint8_t) (0xC0 | a << 3 | s)
                                     : (uint8_t) (0xC0 | s << 3 | a);
        add_bytes(g, b, n);
        break;
    }
    case 6: { // an ALU immediate on the accumulator through ModRM
        int op = (int) rnd(&g->rng, 8);
        int reg = chance(&g->rng, 80) ? 0 : low_reg(g);
        switch (rnd(&g->rng, 4)) {
        case 0:   // 8 bits: AL..BL, since without REX 4-7 name AH..BH
            reg &= 3;
            b[n++] = 0x80;
            b[n++] = (uint8_t) (0xC0 | op << 3 | reg);
            b[n++] = (uint8_t) rnd(&g->rng, 256);
            break;
        case 1:   // 16 bits
            b[n++] = 0x66;
            b[n++] = 0x81;
            b[n++] = (uint8_t) (0xC0 | op << 3 | reg);
            b[n++] = (uint8_t) rnd(&g->rng, 256);
            b[n++] = (uint8_t) rnd(&g->rng, 256);
            break;
        case 2:   // TEST
            b[n++] = 0xF7;
            b[n++] = (uint8_t) (0xC0 | reg);
            put32(b + n, (int32_t) (uint32_t) edge_value(&g->rng));
            n += 4;
            break;
        default:  // 32 or 64 bits
            if (chance(&g->rng, 50)) {
                b[n++] = 0x48;
            }
            b[n++] = 0x81;
            b[n++] = (uint8_t) (0xC0 | op << 3 | reg);
            put32(b + n, (int32_t) (uint32_t) edge_value(&g->rng));
            n += 4;
            break;
        }
        add_bytes(g, b, n);
        if (op == 2 || op == 3) {
            gen_flag_definer(g);   // ADC and SBB read CF; keep it defined
        }
        break;
    }
    case 7: { // a shift or rotate by an explicit 1
        static const int OPS[] = {0, 1, 2, 3, 5, 7};
        if (chance(&g->rng, 50)) {
            b[n++] = 0x48;
        }
        b[n++] = 0xC1;
        b[n++] = (uint8_t) (0xC0 | OPS[rnd(&g->rng, 6)] << 3 | r);
        b[n++] = chance(&g->rng, 85) ? 1 : 2;
        add_bytes(g, b, n);
        gen_flag_definer(g);
        break;
    }
    case 8: { // an immediate that fits eight bits, spelled in 32
        int op = (int) rnd(&g->rng, 8);
        if (chance(&g->rng, 50)) {
            b[n++] = 0x48;
        }
        if (chance(&g->rng, 25)) {
            b[n++] = 0x69;   // IMUL r, r, imm32
            b[n++] = (uint8_t) (0xC0 | r << 3 | s);
        } else {
            b[n++] = 0x81;
            b[n++] = (uint8_t) (0xC0 | op << 3 | (r == 0 ? 1 : r));
        }
        put32(b + n, (int32_t) rnd(&g->rng, 256) - 128);
        n += 4;
        add_bytes(g, b, n);
        gen_flag_definer(g);
        break;
    }
    case 9: { // LOCK on an XCHG with memory
        char a[48];
        int w = chance(&g->rng, 50) ? 64 : 32;
        any_mem(g, w, a, sizeof(a));
        ADD("lock xchg %s, %s", a, gpr(r, w));
        break;
    }
    case 10: { // REP RET, in a function of the body's own
        int fn = new_label(g->p), after = new_label(g->p);
        int start = g->p->n;
        ADD("jmp @%d", after);
        ADD("add %s, %s", gpr(r, 64), gpr(s, 64))->label = (short) fn;
        b[n++] = 0xF3;
        b[n++] = 0xC3;
        add_bytes(g, b, n);
        ADD("call @%d", fn)->label = (short) after;
        seal_last(g, g->p->n - start);
        break;
    }
    case 11: { // a three-byte VEX prefix the two-byte one could carry
        static const char *const OPS[] = {"vaddps", "vpaddd", "vpxor",
                                          "vmulps", "vpsubd"};
        if (chance(&g->rng, 70)) {
            ADD("{vex3} %s xmm%d, xmm%d, xmm%d", OPS[rnd(&g->rng, 5)], x, y,
                z);
        } else {
            ADD("{vex3} vmovaps xmm%d, xmm%d", x, y);
        }
        break;
    }
    case 12: { // EVEX where VEX would do
        if (!host_avx512vl) {
            break;
        }
        static const char *const OPS[] = {"vaddps", "vpaddd", "vpxord",
                                          "vmulps", "vpandq"};
        switch (rnd(&g->rng, 3)) {
        case 0:
            ADD("{evex} %s xmm%d, xmm%d, xmm%d", OPS[rnd(&g->rng, 5)], x, y,
                z);
            break;
        case 1: {
            // A memory source whose displacement the EVEX form compresses.
            int d = (int) rnd(&g->rng, 16) * 16;
            ADD("{evex} %s xmm%d, xmm%d, xmmword ptr [r14+%d]",
                OPS[rnd(&g->rng, 5)], x, y, d);
            break;
        }
        default:
            ADD("{evex} vmovdqu32 xmm%d, xmm%d", x, y);
            break;
        }
        break;
    }
    case 13: { // a high source in ModRM.rm, forcing the three-byte VEX
        int hi = 8 + (int) rnd(&g->rng, 8);
        int start = g->p->n;
        ADD("vmovaps xmm%d, xmm%d", hi, y);
        static const char *const OPS[] = {"vpaddd", "vpand", "vpxor",
                                          "vpcmpeqd", "vaddps", "vpsubd",
                                          "vpminud"};
        // {vex3} keeps the spelling: clang's assembler would otherwise
        // swap a commutative op's sources, or pick the store-form move,
        // for the two-byte prefix itself.
        if (chance(&g->rng, 70)) {
            ADD("{vex3} %s xmm%d, xmm%d, xmm%d", OPS[rnd(&g->rng, 7)], x, z,
                hi);
        } else {
            static const char *const MV[] = {"vmovaps", "vmovups",
                                             "vmovdqa", "vmovdqu",
                                             "vmovapd"};
            ADD("{vex3} %s xmm%d, xmm%d", MV[rnd(&g->rng, 5)], x, hi);
        }
        seal_last(g, g->p->n - start);
        break;
    }
    default: { // a MOV of a small immediate through ModRM
        int w = (int) rnd(&g->rng, 3);
        if (w == 0) {
            b[n++] = 0x66;
            b[n++] = 0xC7;
            b[n++] = (uint8_t) (0xC0 | r);
            b[n++] = (uint8_t) rnd(&g->rng, 256);
            b[n++] = 0;
        } else {
            if (w == 2) {
                b[n++] = 0x48;
            }
            b[n++] = 0xC7;
            b[n++] = (uint8_t) (0xC0 | r);
            put32(b + n, (int32_t) edge_value(&g->rng));
            n += 4;
        }
        add_bytes(g, b, n);
        break;
    }
    }
}

// Place the pending labels at random later points of the body.
static void place_labels(struct gen *g, int body_start, int body_end)
{
    for (int k = 0; k < g->npending; ++k) {
        int l = g->pending[k];
        // The branch defining it.
        int src = -1;
        char needle[16];
        snprintf(needle, sizeof(needle), "@%d", l);
        for (int i = body_start; i < body_end; ++i) {
            const char *at = strstr(g->p->it[i].text, needle);
            if (at != NULL && at[strlen(needle)] == '\0') {
                src = i;
                break;
            }
        }
        assert(src >= 0);
        // Somewhere after the branch, not inside a group, and not on an
        // item already labelled; the epilogue's first item takes the rest.
        int dst = body_end;
        for (int tries = 0; tries < 8; ++tries) {
            int span = body_end - src;
            int cand = src + 1 + (int) rnd(&g->rng, (unsigned) span);
            if (cand >= body_end) {
                break;
            }
            if (!g->p->it[cand].sealed && g->p->it[cand].label < 0) {
                dst = cand;
                break;
            }
        }
        if (g->p->it[dst].label >= 0) {
            // Share the existing label: re-spell the branch.
            int existing = g->p->it[dst].label;
            char *at = strstr(g->p->it[src].text, needle);
            snprintf(at, (size_t) (TEXTLEN - (at - g->p->it[src].text)), "@%d",
                     existing);
        } else {
            g->p->it[dst].label = (short) l;
        }
    }
}

static void generate(struct prog *p, uint64_t seed, enum mode mode)
{
    struct gen g = {.rng = seed, .p = p, .mode = mode};
    memset(p, 0, sizeof(*p));
    p->nlabels = 1;   // label 0 is the stub
    p->expect_item = -1;
    emit_prologue(p);
    int body_start = p->n;
    int count = 30 + (int) rnd(&g.rng, 40);
    while (p->n - body_start < count && p->n < MAXITEMS - 120) {
        unsigned pick = rnd(&g.rng, 100);
        bool frame = mode == MODE_ALL || mode == MODE_FRAME;
        bool flags = mode == MODE_ALL || mode == MODE_FLAGS;
        bool fold = mode == MODE_ALL || mode == MODE_FOLD;
        bool encode = mode == MODE_ALL || mode == MODE_ENCODE;
        unsigned planted = mode == MODE_ALL ? 45 : 40;
        if (pick < planted) {
            unsigned which = rnd(&g.rng, mode == MODE_ALL ? 4 : 3);
            if (mode == MODE_ENCODE || (which == 3 && encode)) {
                plant_encode(&g);
                continue;
            }
            if (which == 0 && frame) {
                plant_frame(&g);
            } else if (which == 1 && flags) {
                plant_flags(&g);
            } else if (which == 2 && fold) {
                plant_fold(&g);
            } else if (frame && mode == MODE_FRAME) {
                plant_frame(&g);
            } else if (flags && mode == MODE_FLAGS) {
                plant_flags(&g);
            } else if (fold && mode == MODE_FOLD) {
                plant_fold(&g);
            } else {
                gen_filler(&g);
            }
        } else {
            gen_filler(&g);
        }
    }
    int body_end = p->n;
    emit_epilogue(p);
    place_labels(&g, body_start, body_end);
}

// ------------------------------------------------------------- assemble ---

static const char *cc_driver = "cc";
static char workdir[320];

struct code {
    uint8_t *bytes;
    size_t size;
    size_t *off;      // per item: offset of its instruction (or of the next)
    uint8_t *len;     // per item: instruction length, 0 for a bare label
    int n;
};

static void code_free(struct code *c)
{
    free(c->bytes);
    free(c->off);
    free(c->len);
    memset(c, 0, sizeof(*c));
}

static void emit_prog_text(FILE *f, const struct prog *p, int tag, int *line)
{
    fprintf(f, "rwfuzz_p%d:\n", tag);
    ++*line;
    for (int i = 0; i < p->n; ++i) {
        const struct item *it = &p->it[i];
        if (it->label >= 0) {
            fprintf(f, ".L%d_%d:\n", tag, it->label);
            ++*line;
        }
        if (it->text[0] == '\0') {
            continue;
        }
        const char *at = strchr(it->text, '@');
        if (at != NULL) {
            fprintf(f, "\t%.*s.L%d_%s\n", (int) (at - it->text), it->text, tag,
                    at + 1);
        } else {
            fprintf(f, "\t%s\n", it->text);
        }
        ++*line;
    }
}

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t) n);
    if (buf == NULL || fread(buf, 1, (size_t) n, f) != (size_t) n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *size = (size_t) n;
    return buf;
}

// The .text of an ELF relocatable, which must carry no relocations.
static uint8_t *elf_text(const uint8_t *elf, size_t size, size_t *text_size)
{
    if (size < sizeof(Elf64_Ehdr) || memcmp(elf, ELFMAG, SELFMAG) != 0) {
        return NULL;
    }
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *) elf;
    const Elf64_Shdr *sh = (const Elf64_Shdr *) (elf + eh->e_shoff);
    const char *names = (const char *) (elf + sh[eh->e_shstrndx].sh_offset);
    const uint8_t *text = NULL;
    for (int k = 0; k < eh->e_shnum; ++k) {
        const char *name = names + sh[k].sh_name;
        if (strcmp(name, ".text") == 0) {
            text = elf + sh[k].sh_offset;
            *text_size = sh[k].sh_size;
        } else if (strcmp(name, ".rela.text") == 0 && sh[k].sh_size != 0) {
            fprintf(stderr, "rwfuzz: the assembler left relocations\n");
            exit(2);
        }
    }
    if (text == NULL) {
        return NULL;
    }
    uint8_t *out = malloc(*text_size + 1);
    memcpy(out, text, *text_size);
    return out;
}

static void decode_init(xed_decoded_inst_t *x)
{
    xed_decoded_inst_zero(x);
    xed_decoded_inst_set_mode(x, XED_MACHINE_MODE_LONG_64,
                              XED_ADDRESS_WIDTH_64b);
}

// Assemble n programs as one batch. A program whose text the assembler
// refuses has ok[k] cleared and no code; the batch is retried without it.
static void assemble(struct prog *const *progs, int n, struct code *out,
                     bool *ok)
{
    for (int k = 0; k < n; ++k) {
        ok[k] = true;
    }
    for (;;) {
        char spath[400], opath[400], epath[400];
        snprintf(spath, sizeof(spath), "%s/b.s", workdir);
        snprintf(opath, sizeof(opath), "%s/b.o", workdir);
        snprintf(epath, sizeof(epath), "%s/b.err", workdir);
        FILE *f = fopen(spath, "w");
        if (f == NULL) {
            perror(spath);
            exit(2);
        }
        int line = 1;
        fprintf(f, "\t.intel_syntax noprefix\n");
        ++line;
        fprintf(f, "\t.text\n");
        ++line;
        int *first = calloc((size_t) n + 1, sizeof(int));
        for (int k = 0; k < n; ++k) {
            first[k] = line;
            if (ok[k]) {
                emit_prog_text(f, progs[k], k, &line);
            }
        }
        first[n] = line;
        fclose(f);

        char cmd[1400];
        snprintf(cmd, sizeof(cmd),
                 "%s -c -x assembler -o '%s' '%s' 2> '%s'", cc_driver, opath,
                 spath, epath);
        int rc = system(cmd);
        if (rc != 0) {
            // Find the programs the errors name and drop them.
            size_t esize;
            char *err = (char *) read_file(epath, &esize);
            bool dropped = false;
            if (err != NULL) {
                err = realloc(err, esize + 1);
                err[esize] = '\0';
                for (char *p = err; (p = strstr(p, "b.s:")) != NULL; ++p) {
                    int l = atoi(p + 4);
                    for (int k = 0; k < n; ++k) {
                        if (ok[k] && l >= first[k] && l < first[k + 1]) {
                            ok[k] = false;
                            dropped = true;
                        }
                    }
                }
            }
            if (getenv("RWFUZZ_DEBUG") != NULL && err != NULL) {
                fprintf(stderr, "%s", err);
            }
            if (!dropped) {
                fprintf(stderr, "rwfuzz: the assembler failed:\n%s\n",
                        err != NULL ? err : "(no output)");
                exit(2);
            }
            free(err);
            free(first);
            continue;
        }
        free(first);

        size_t osize, tsize;
        uint8_t *obj = read_file(opath, &osize);
        uint8_t *text = obj != NULL ? elf_text(obj, osize, &tsize) : NULL;
        free(obj);
        if (text == NULL) {
            fprintf(stderr, "rwfuzz: no .text in %s\n", opath);
            exit(2);
        }
        size_t at = 0;
        for (int k = 0; k < n; ++k) {
            memset(&out[k], 0, sizeof(out[k]));
            if (!ok[k]) {
                continue;
            }
            bool bad = false;
            const struct prog *p = progs[k];
            out[k].n = p->n;
            out[k].off = calloc((size_t) p->n + 1, sizeof(size_t));
            out[k].len = calloc((size_t) p->n + 1, 1);
            size_t start = at;
            for (int i = 0; i < p->n; ++i) {
                out[k].off[i] = at - start;
                if (p->it[i].text[0] == '\0') {
                    continue;
                }
                // A .byte item's length is its byte count, whatever it
                // decodes as, so a rewrite whose bytes are not one
                // instruction cannot throw the rest out of step; the
                // program is marked as not assembled instead.
                const char *t = p->it[i].text;
                int nbytes = 0;
                if (strncmp(t, ".byte ", 6) == 0) {
                    nbytes = 1;
                    for (const char *c = t; *c != '\0'; ++c) {
                        nbytes += *c == ',';
                    }
                }
                xed_decoded_inst_t x;
                decode_init(&x);
                unsigned dlen = 0;
                if (at < tsize && xed_decode(&x, text + at,
                        (unsigned) (tsize - at)) == XED_ERROR_NONE) {
                    dlen = xed_decoded_inst_get_length(&x);
                }
                if (dlen == 0 || (nbytes > 0 && dlen != (unsigned) nbytes)) {
                    if (getenv("RWFUZZ_DEBUG") != NULL) {
                        fprintf(stderr, "rwfuzz: `%s` is not one "
                                "instruction\n", t);
                    }
                    bad = true;
                    dlen = nbytes > 0 ? (unsigned) nbytes : 1;
                }
                out[k].len[i] = (uint8_t) dlen;
                at += out[k].len[i];
            }
            out[k].off[p->n] = at - start;
            out[k].size = at - start;
            if (bad) {
                ok[k] = false;
            }
            out[k].bytes = malloc(out[k].size);
            memcpy(out[k].bytes, text + start, out[k].size);
        }
        free(text);
        return;
    }
}

// -------------------------------------------------------------- analysis ---

// A decoded view of one assembled program.
struct view {
    const struct prog *p;
    const struct code *c;
    xed_decoded_inst_t *dec;   // per item; zeroed for a bare label
    // Per item, the text the rewriters read: the item's own, or for a
    // `.byte` item XED's disassembly of it, so that a row reported on a
    // raw-bytes plant is rewritten like the same instruction from text.
    char (*text)[TEXTLEN];
};

static const char *itext(const struct view *v, int i)
{
    return v->text[i];
}

static void view_build(struct view *v, const struct prog *p,
                       const struct code *c)
{
    v->p = p;
    v->c = c;
    v->dec = calloc((size_t) p->n, sizeof(xed_decoded_inst_t));
    v->text = calloc((size_t) p->n, TEXTLEN);
    for (int i = 0; i < p->n; ++i) {
        snprintf(v->text[i], TEXTLEN, "%s", p->it[i].text);
        if (c->len[i] == 0) {
            continue;
        }
        decode_init(&v->dec[i]);
        xed_decode(&v->dec[i], c->bytes + c->off[i], c->len[i]);
        if (strncmp(p->it[i].text, ".byte ", 6) == 0 &&
            !xed_format_context(XED_SYNTAX_INTEL, &v->dec[i], v->text[i],
                                TEXTLEN, 0, NULL, NULL)) {
            snprintf(v->text[i], TEXTLEN, "%s", p->it[i].text);
        } else if (strncmp(p->it[i].text, ".byte ", 6) == 0) {
            // XED prints an immediate as its unsigned bits; the
            // generator's text, and the rewriters, spell it signed, as
            // the operation sign-extends it.
            const xed_decoded_inst_t *x = &v->dec[i];
            char *last = strrchr(v->text[i], ' ');
            if (xed_operand_values_has_immediate(
                    xed_decoded_inst_operands_const(x)) &&
                xed_decoded_inst_get_immediate_width_bits(x) < 64 &&
                xed_decoded_inst_get_immediate_is_signed(x) &&
                last != NULL && strncmp(last + 1, "0x", 2) == 0) {
                snprintf(last + 1, (size_t) (TEXTLEN - (last + 1 -
                         v->text[i])), "%d",
                         (int) xed_decoded_inst_get_signed_immediate(x));
            }
        }
    }
}

static void view_free(struct view *v)
{
    free(v->text);
    free(v->dec);
}

static int item_at_offset(const struct code *c, size_t off)
{
    for (int i = 0; i < c->n; ++i) {
        if (c->len[i] != 0 && c->off[i] == off) {
            return i;
        }
    }
    return -1;
}

// Does item i write GPR `num` (at any width)? A call clobbers the
// caller-saved registers.
static bool writes_gpr(const struct view *v, int i, int num)
{
    if (v->c->len[i] == 0) {
        return false;
    }
    const xed_decoded_inst_t *x = &v->dec[i];
    if (xed_decoded_inst_get_category(x) == XED_CATEGORY_CALL) {
        for (size_t k = 0; k < sizeof(CLOBBERED) / sizeof(CLOBBERED[0]); ++k) {
            if (CLOBBERED[k] == num) {
                return true;
            }
        }
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    for (unsigned k = 0; k < xed_inst_noperands(xi); ++k) {
        const xed_operand_t *op = xed_inst_operand(xi, k);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        if (!xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(x, name);
        if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
            continue;
        }
        xed_reg_enum_t big = xed_get_largest_enclosing_register(r);
        if ((int) (big - XED_REG_RAX) == num) {
            return true;
        }
    }
    return false;
}

// Does item i read or write GPR `num` at any width, through any operand?
static bool touches_gpr(const struct view *v, int i, int num)
{
    if (v->c->len[i] == 0) {
        return false;
    }
    if (writes_gpr(v, i, num)) {
        return true;
    }
    const xed_decoded_inst_t *x = &v->dec[i];
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    for (unsigned k = 0; k < xed_inst_noperands(xi); ++k) {
        xed_operand_enum_t name = xed_operand_name(xed_inst_operand(xi, k));
        xed_reg_enum_t r = XED_REG_INVALID;
        if (xed_operand_is_register(name)) {
            r = xed_decoded_inst_get_reg(x, name);
        } else if (name == XED_OPERAND_MEM0 || name == XED_OPERAND_AGEN) {
            if ((int) (xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_base_reg(x, 0)) - XED_REG_RAX) ==
                    num ||
                (int) (xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_index_reg(x, 0)) - XED_REG_RAX) ==
                    num) {
                return true;
            }
            continue;
        }
        if (xed_reg_class(r) == XED_REG_CLASS_GPR &&
            (int) (xed_get_largest_enclosing_register(r) - XED_REG_RAX) ==
                num) {
            return true;
        }
    }
    return false;
}

static bool writes_xmm(const struct view *v, int i, int num)
{
    if (v->c->len[i] == 0) {
        return false;
    }
    const xed_decoded_inst_t *x = &v->dec[i];
    if (xed_decoded_inst_get_category(x) == XED_CATEGORY_CALL) {
        return num < 8;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    for (unsigned k = 0; k < xed_inst_noperands(xi); ++k) {
        const xed_operand_t *op = xed_inst_operand(xi, k);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(x, name);
        if (r >= XED_REG_XMM0 && r <= XED_REG_XMM15 &&
            (int) (r - XED_REG_XMM0) == num) {
            return true;
        }
    }
    return false;
}

// The arithmetic flags that may be undefined when the epilogue reads them,
// over every path of the original program. *reads_undefined is set when a
// body instruction reads a flag that may be undefined there: such a program
// depends on what the hardware leaves, which a rewrite need not keep.
static uint32_t flags_undefined_at_end(const struct view *v,
                                       bool *reads_undefined)
{
    *reads_undefined = false;
    const struct prog *p = v->p;
    uint32_t *incoming = calloc((size_t) p->n + 1, sizeof(uint32_t));
    bool *reached = calloc((size_t) p->n + 1, sizeof(bool));
    uint32_t cur = 0;
    bool live = true;
    uint32_t result = FL_ARITH;
    for (int i = 0; i < p->n; ++i) {
        if (reached[i]) {
            cur = (live ? cur : 0) | incoming[i];
            live = true;
        }
        if (p->it[i].region == R_EPI) {
            result = cur;
            break;
        }
        if (v->c->len[i] == 0 || !live) {
            continue;
        }
        const xed_decoded_inst_t *x = &v->dec[i];
        xed_category_enum_t cat = xed_decoded_inst_get_category(x);
        if (cat == XED_CATEGORY_CALL) {
            cur = 0;   // the stub's ADD defines them all
            continue;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(x);
        if (fi != NULL) {
            uint32_t rd = xed_simple_flag_get_read_flag_set(fi)->flat;
            if ((rd & cur & FL_COMPARED) != 0) {
                *reads_undefined = true;
                if (getenv("RWFUZZ_DEBUG") != NULL) {
                    fprintf(stderr, "undefined read by `%s` (%#x)\n",
                            p->it[i].text, rd & cur);
                }
            }
            uint32_t w = xed_simple_flag_get_written_flag_set(fi)->flat;
            uint32_t u = xed_simple_flag_get_undefined_flag_set(fi)->flat;
            if (xed_simple_flag_get_may_write(fi)) {
                cur |= u;   // a shift by CL may leave the old flags
            } else {
                cur = (cur & ~(w | u)) | u;
            }
        }
        if (xed_decoded_inst_get_branch_displacement_width_bits(x) != 0) {
            int64_t t = (int64_t) v->c->off[i] + v->c->len[i] +
                        xed_decoded_inst_get_branch_displacement(x);
            int ti = -1;
            for (int j = i + 1; j <= p->n; ++j) {
                if ((int64_t) v->c->off[j] == t) {
                    ti = j;
                    break;
                }
            }
            if (ti > i) {
                incoming[ti] |= cur;
                reached[ti] = true;
            }
            if (cat == XED_CATEGORY_UNCOND_BR) {
                live = false;
            }
        }
    }
    free(incoming);
    free(reached);
    return result & FL_ARITH;
}

// --------------------------------------------------------------- flags ---

struct fl {
    bool cf, zf, sf, of, pf;
};

static bool parity(uint64_t v)
{
    return (__builtin_popcountll(v & 0xff) & 1) == 0;
}

static struct fl flags_logic(uint64_t r, int bits)
{
    r &= width_mask(bits);
    struct fl f = {false, r == 0, (r >> (bits - 1)) & 1, false, parity(r)};
    return f;
}

static struct fl flags_sub(uint64_t a, uint64_t b, int bits)
{
    uint64_t m = width_mask(bits);
    a &= m;
    b &= m;
    uint64_t r = (a - b) & m;
    struct fl f;
    f.cf = a < b;
    f.zf = r == 0;
    f.sf = (r >> (bits - 1)) & 1;
    f.of = (((a ^ b) & (a ^ r)) >> (bits - 1)) & 1;
    f.pf = parity(r);
    return f;
}

// A condition code's number (the low nibble of its Jcc opcode), or -1.
static int cc_code(const char *cc)
{
    static const struct {
        const char *name;
        int code;
    } names[] = {
        {"o", 0}, {"no", 1}, {"b", 2}, {"c", 2}, {"nae", 2}, {"ae", 3},
        {"nb", 3}, {"nc", 3}, {"e", 4}, {"z", 4}, {"ne", 5}, {"nz", 5},
        {"be", 6}, {"na", 6}, {"a", 7}, {"nbe", 7}, {"s", 8}, {"ns", 9},
        {"p", 10}, {"pe", 10}, {"np", 11}, {"po", 11}, {"l", 12},
        {"nge", 12}, {"ge", 13}, {"nl", 13}, {"le", 14}, {"ng", 14},
        {"g", 15}, {"nle", 15},
    };
    for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); ++k) {
        if (strcmp(cc, names[k].name) == 0) {
            return names[k].code;
        }
    }
    return -1;
}

// Condition codes by suffix; -1 for an unknown one.
static int cc_eval(const char *cc, struct fl f)
{
    static const struct {
        const char *name;
        int code;
    } names[] = {
        {"o", 0}, {"no", 1}, {"b", 2}, {"c", 2}, {"nae", 2}, {"ae", 3},
        {"nb", 3}, {"nc", 3}, {"e", 4}, {"z", 4}, {"ne", 5}, {"nz", 5},
        {"be", 6}, {"na", 6}, {"a", 7}, {"nbe", 7}, {"s", 8}, {"ns", 9},
        {"p", 10}, {"pe", 10}, {"np", 11}, {"po", 11}, {"l", 12},
        {"nge", 12}, {"ge", 13}, {"nl", 13}, {"le", 14}, {"ng", 14},
        {"g", 15}, {"nle", 15},
    };
    for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); ++k) {
        if (strcmp(cc, names[k].name) != 0) {
            continue;
        }
        bool r;
        switch (names[k].code >> 1) {
        case 0: r = f.of; break;
        case 1: r = f.cf; break;
        case 2: r = f.zf; break;
        case 3: r = f.cf || f.zf; break;
        case 4: r = f.sf; break;
        case 5: r = f.pf; break;
        case 6: r = f.sf != f.of; break;
        default: r = f.zf || f.sf != f.of; break;
        }
        return (names[k].code & 1) ? !r : r;
    }
    return -1;
}

// ------------------------------------------------------------ rewriters ---

// A rewriter applies its row's rewrite to `out`, a copy of the program, for
// a finding at item i. It returns false, with a reason, when the shape its
// row names is not there.
typedef bool (*rewrite_fn)(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen);

#define FAIL(...) do { snprintf(why, whylen, __VA_ARGS__); return false; } \
    while (0)

static int next_insn(const struct view *v, int i)
{
    for (int j = i + 1; j < v->p->n; ++j) {
        if (v->c->len[j] != 0) {
            return j;
        }
    }
    return -1;
}

static int prev_insn(const struct view *v, int i)
{
    for (int j = i - 1; j >= 0; --j) {
        if (v->c->len[j] != 0) {
            return j;
        }
    }
    return -1;
}

static void delete_item(struct prog *out, int i)
{
    out->it[i].text[0] = '\0';
}

static bool reg_op(const char *op, int *num, int *bits)
{
    return gpr_parse(op, num, bits);
}

static bool rw_delete_compare(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if ((strcmp(in.mn, "cmp") != 0 && strcmp(in.mn, "test") != 0) ||
        is_mem(in.op[0]) || is_mem(in.op[1])) {
        FAIL("not a register CMP/TEST");
    }
    delete_item(out, i);
    return true;
}

// The rows whose advice is "delete it", each with the mnemonics it names.
static bool rw_delete_if(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen, const char *const *mns)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    for (const char *const *m = mns; *m != NULL; ++m) {
        if (strcmp(in.mn, *m) == 0) {
            delete_item(out, i);
            return true;
        }
    }
    FAIL("`%s` is not what the row deletes", itext(v, i));
}

#define DELETER(fn, ...)                                                     \
    static bool fn(const struct view *v, int i, struct prog *out, char *why, \
                   size_t whylen)                                            \
    {                                                                        \
        static const char *const mns[] = {__VA_ARGS__, NULL};                \
        return rw_delete_if(v, i, out, why, whylen, mns);                    \
    }

static bool rw_mov_self(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if ((strcmp(in.mn, "mov") != 0 && strncmp(in.mn, "cmov", 4) != 0) ||
        strcmp(in.op[0], in.op[1]) != 0) {
        FAIL("not a MOV/CMOVcc onto itself");
    }
    delete_item(out, i);
    return true;
}

static bool rw_shift_zero(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t imm;
    if (in.nop < 2 || !imm_parse(in.op[in.nop - 1], &imm) || imm != 0) {
        FAIL("not a shift by an immediate zero");
    }
    delete_item(out, i);
    return true;
}

static bool rw_branch_next(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    if (itext(v, i)[0] != 'j') {
        FAIL("not a branch");
    }
    delete_item(out, i);
    return true;
}

// SHR becomes SAR, and each compare of the shifted register on the straight
// path, up to the first label or other use, takes its constant sign-extended
// from the top of the field the shift leaves.
static bool rw_shr_sar(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int num, bits;
    int64_t count;
    if (strcmp(in.mn, "shr") != 0 || in.nop != 2 ||
        !gpr_parse(in.op[0], &num, &bits) || !imm_parse(in.op[1], &count)) {
        FAIL("not SHR reg, imm");
    }
    count &= bits - 1;
    int field = bits - (int) count;
    if ((bits != 32 && bits != 64) || count == 0 || field >= 32) {
        FAIL("the field is not narrower than 32 bits");
    }
    item_set(&out->it[i], "sar %s, %s", in.op[0], in.op[1]);
    for (int j = next_insn(v, i); j >= 0; j = next_insn(v, j)) {
        bool labelled = false;
        for (int k = i + 1; k <= j; ++k) {
            if (v->p->it[k].label >= 0) {
                labelled = true;
            }
        }
        if (labelled) {
            break;
        }
        struct ins c;
        ins_parse(itext(v, j), &c);
        int cnum, cbits;
        int64_t imm;
        if (strcmp(c.mn, "cmp") == 0 && c.nop == 2 &&
            gpr_parse(c.op[0], &cnum, &cbits) && cnum == num &&
            (cbits == 32 || (cbits == 64 && bits == 64)) &&
            imm_parse(c.op[1], &imm)) {
            if (cbits == 32) {
                imm = (int64_t) (uint32_t) imm;
            }
            if (imm < 0 || imm >= ((int64_t) 1 << field)) {
                FAIL("a compare constant outside the field");
            }
            item_set(&out->it[j], "cmp %s, %" PRId64, c.op[0],
                     sign_extend((uint64_t) imm, field));
            continue;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&v->dec[j]);
        if (touches_gpr(v, j, num) || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_RET) {
            break;
        }
    }
    return true;
}

// The compare and the instruction after it trade places; the Jcc stays.
static bool rw_split_pair(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if (strcmp(in.mn, "cmp") != 0 && strcmp(in.mn, "test") != 0) {
        FAIL("not a CMP/TEST");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("nothing after the compare");
    }
    int k = next_insn(v, j);
    if (k < 0 ||
        xed_decoded_inst_get_category(&v->dec[k]) != XED_CATEGORY_COND_BR) {
        FAIL("no Jcc after the gap");
    }
    item_set(&out->it[i], "%s", itext(v, j));
    item_set(&out->it[j], "%s", itext(v, i));
    return true;
}

static bool rw_delete_test(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if (strcmp(in.mn, "test") != 0 || strcmp(in.op[0], in.op[1]) != 0) {
        FAIL("not TEST reg, reg");
    }
    delete_item(out, i);
    return true;
}

DELETER(rw_delete_ext, "movzx", "movsx", "movsxd", "and", "mov")

static bool rw_delete_mov_imm(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int r, bits;
    int64_t x;
    if (strcmp(in.mn, "mov") != 0 || in.nop != 2 ||
        !reg_op(in.op[0], &r, &bits) || !imm_parse(in.op[1], &x)) {
        FAIL("not MOV reg, imm");
    }
    delete_item(out, i);
    return true;
}

static bool frame_operand(const char *op, struct mem *m)
{
    return mem_parse(op, m) && m->index[0] == '\0' &&
           (strcmp(m->base, "rsp") == 0 || strcmp(m->base, "rbp") == 0);
}

static bool rw_delete_frame_load(const struct view *v, int i, struct prog *out,
                                 char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    struct mem m;
    int num, bits;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &num, &bits) ||
        !frame_operand(in.op[1], &m)) {
        FAIL("not a frame-slot load");
    }
    delete_item(out, i);
    return true;
}

static bool rw_delete_frame_store(const struct view *v, int i,
                                  struct prog *out, char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    struct mem m;
    if (in.nop != 2 || !frame_operand(in.op[0], &m)) {
        FAIL("not a frame-slot store");
    }
    delete_item(out, i);
    return true;
}

static bool rw_mov_zero(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int num, bits;
    int64_t imm;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &num, &bits) ||
        bits < 32 || !imm_parse(in.op[1], &imm) || imm != 0) {
        FAIL("not MOV r32/r64, 0");
    }
    item_set(&out->it[i], "xor %s, %s", gpr(num, 32), gpr(num, 32));
    return true;
}

// op reg, imm with reg a plain register, its immediate truncated to width.
static bool reg_imm(const struct view *v, int i, const char *mn, int *num,
                    int *bits, uint64_t *imm)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t x;
    if (strcmp(in.mn, mn) != 0 || in.nop != 2 ||
        !reg_op(in.op[0], num, bits) || !imm_parse(in.op[1], &x)) {
        return false;
    }
    *imm = (uint64_t) x & width_mask(*bits);
    return true;
}

static bool rw_and_imm_movzx(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    int num, bits;
    uint64_t imm;
    if (!reg_imm(v, i, "and", &num, &bits, &imm) || bits < 32 ||
        (imm != 0xff && imm != 0xffff)) {
        FAIL("not AND r32/r64, 0xff/0xffff");
    }
    item_set(&out->it[i], "movzx %s, %s", gpr(num, 32),
             gpr(num, imm == 0xff ? 8 : 16));
    return true;
}

// and/or/xor reg, imm at the byte register when the bits the operation can
// change (AND's zeros, OR's and XOR's ones) are in the low byte, else at the
// word register when they are in the low word.
static bool rw_logic_narrow(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int num, bits;
    uint64_t imm;
    const char *mn = in.mn;
    bool and = strcmp(mn, "and") == 0;
    if ((!and && strcmp(mn, "or") != 0 && strcmp(mn, "xor") != 0) ||
        !reg_imm(v, i, mn, &num, &bits, &imm)) {
        FAIL("not AND/OR/XOR reg, imm");
    }
    uint64_t acting = and ? ~imm & width_mask(bits) : imm;
    if (acting != 0 && (acting & ~0xffull) == 0) {
        item_set(&out->it[i], "%s %s, %" PRIu64, mn, gpr(num, 8),
                 imm & 0xff);
        return true;
    }
    if (bits > 16 && (acting & ~0xffffull) == 0) {
        item_set(&out->it[i], "%s %s, %" PRId64, mn, gpr(num, 16),
                 sign_extend(imm, 16));
        return true;
    }
    FAIL("the operation reaches above the low word");
}

static bool rw_to_test_self(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen, const char *const *mns,
                            bool need_imm, uint64_t want, bool want_mask)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int num, bits;
    bool mn_ok = false;
    for (const char *const *m = mns; *m != NULL; ++m) {
        mn_ok |= strcmp(in.mn, *m) == 0;
    }
    if (!mn_ok || in.nop != 2 || !reg_op(in.op[0], &num, &bits)) {
        FAIL("`%s` is not the row's shape", itext(v, i));
    }
    if (need_imm) {
        int64_t x;
        if (!imm_parse(in.op[1], &x)) {
            FAIL("no immediate");
        }
        uint64_t e = (uint64_t) x & width_mask(bits);
        if (e != (want_mask ? width_mask(bits) : want)) {
            FAIL("immediate %#" PRIx64 " is not the row's", e);
        }
    } else if (strcmp(in.op[0], in.op[1]) != 0) {
        FAIL("operands differ");
    }
    item_set(&out->it[i], "test %s, %s", in.op[0], in.op[0]);
    return true;
}

#define TO_TEST(fn, imm, want, mask, ...)                                     \
    static bool fn(const struct view *v, int i, struct prog *out, char *why,  \
                   size_t whylen)                                             \
    {                                                                         \
        static const char *const mns[] = {__VA_ARGS__, NULL};                 \
        return rw_to_test_self(v, i, out, why, whylen, mns, imm, want, mask); \
    }

TO_TEST(rw_and_minus_one, true, 0, true, "and")
TO_TEST(rw_test_minus_one, true, 0, true, "test")
TO_TEST(rw_add_sub_zero, true, 0, false, "add", "sub")
TO_TEST(rw_or_xor_zero, true, 0, false, "or", "xor")
TO_TEST(rw_cmp_zero, true, 0, false, "cmp")
TO_TEST(rw_or_and_self, false, 0, false, "or", "and")

static bool rw_and_zero(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    int num, bits;
    uint64_t imm;
    if (!reg_imm(v, i, "and", &num, &bits, &imm) || imm != 0) {
        FAIL("not AND reg, 0");
    }
    item_set(&out->it[i], "xor %s, %s", gpr(num, bits), gpr(num, bits));
    return true;
}

static bool rw_sub_self(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if (strcmp(in.mn, "sub") != 0 || strcmp(in.op[0], in.op[1]) != 0) {
        FAIL("not SUB reg, reg");
    }
    item_set(&out->it[i], "xor %s, %s", in.op[0], in.op[0]);
    return true;
}

static bool rw_xor_not(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t x;
    if (strcmp(in.mn, "xor") != 0 || in.nop != 2 ||
        !imm_parse(in.op[1], &x)) {
        FAIL("not XOR x, imm");
    }
    item_set(&out->it[i], "not %s", in.op[0]);
    return true;
}

static bool rw_inc_dec(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t x;
    bool add = strcmp(in.mn, "add") == 0, sub = strcmp(in.mn, "sub") == 0;
    // Disassembly prints a sign-extended -1 as its unsigned bits, so the
    // immediate is read at the operand's width.
    int r, bits = 64;
    struct mem mm;
    if (!reg_op(in.op[0], &r, &bits) && mem_parse(in.op[0], &mm) &&
        mm.bits != 0) {
        bits = mm.bits;
    }
    if ((!add && !sub) || in.nop != 2 || !imm_parse(in.op[1], &x) ||
        ((x = sign_extend((uint64_t) x, bits)) != 1 && x != -1)) {
        FAIL("not ADD/SUB x, +-1");
    }
    bool inc = (add && x == 1) || (sub && x == -1);
    item_set(&out->it[i], "%s %s", inc ? "inc" : "dec", in.op[0]);
    return true;
}

static bool rw_add_sub_128(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t x;
    bool add = strcmp(in.mn, "add") == 0, sub = strcmp(in.mn, "sub") == 0;
    if ((!add && !sub) || in.nop != 2 || !imm_parse(in.op[1], &x) ||
        x != 128) {
        FAIL("not ADD/SUB x, 128");
    }
    item_set(&out->it[i], "%s %s, -128", add ? "sub" : "add", in.op[0]);
    return true;
}

static bool rw_shl_one(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int num, bits;
    int64_t x;
    if (strcmp(in.mn, "shl") != 0 || !reg_op(in.op[0], &num, &bits) ||
        (in.nop == 2 && (!imm_parse(in.op[1], &x) || x != 1))) {
        FAIL("not SHL reg, 1");
    }
    item_set(&out->it[i], "add %s, %s", in.op[0], in.op[0]);
    return true;
}

static bool rw_imul(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits, s, sbits;
    int64_t x;
    if (strcmp(in.mn, "imul") != 0 || in.nop != 3 ||
        !reg_op(in.op[0], &d, &dbits) || !reg_op(in.op[1], &s, &sbits) ||
        !imm_parse(in.op[2], &x)) {
        FAIL("not IMUL reg, reg, imm");
    }
    uint64_t e = (uint64_t) x & width_mask(dbits);
    const char *D = in.op[0];
    const char *S64 = gpr(s, 64);
    if (e == 0) {
        item_set(&out->it[i], "xor %s, %s", D, D);
    } else if (e == 1) {
        item_set(&out->it[i], "mov %s, %s", D, in.op[1]);
    } else if (e == width_mask(dbits) && d == s) {
        item_set(&out->it[i], "neg %s", D);
    } else if (e == 2 || e == 3 || e == 5 || e == 9) {
        item_set(&out->it[i], "lea %s, [%s+%s*%d]", D, S64, S64,
                 (int) e - 1);
    } else if ((e & (e - 1)) == 0 && d == s) {
        item_set(&out->it[i], "shl %s, %d", D, __builtin_ctzll(e));
    } else if ((e == 4 || e == 8) && d != s) {
        item_set(&out->it[i], "lea %s, [%s*%d]", D, S64, (int) e);
    } else {
        FAIL("multiplier %" PRIu64 " has no single-instruction spelling", e);
    }
    return true;
}

static bool rw_lea(const struct view *v, int i, struct prog *out, char *why,
                   size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    struct mem m;
    if (strcmp(in.mn, "lea") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        !mem_parse(in.op[1], &m)) {
        FAIL("not LEA");
    }
    int b, bbits, x, xbits;
    if (m.index[0] == '\0' && m.disp == 0 && gpr_parse(m.base, &b, &bbits)) {
        item_set(&out->it[i], "mov %s, %s", in.op[0], gpr(b, dbits));
        return true;
    }
    if (m.index[0] != '\0' && m.scale == 1 && m.disp == 0 &&
        gpr_parse(m.base, &b, &bbits) && gpr_parse(m.index, &x, &xbits)) {
        int other = b == d ? x : b;
        item_set(&out->it[i], "add %s, %s", in.op[0], gpr(other, dbits));
        return true;
    }
    FAIL("LEA is neither [base] nor [base+index]");
}

static bool rw_lea_width(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    if (strcmp(in.mn, "lea") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        dbits != 64) {
        FAIL("not a 64-bit LEA");
    }
    item_set(&out->it[i], "lea %s, %s", gpr(d, 32), in.op[1]);
    return true;
}

static bool rw_movsx_implicit(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    const char *t = itext(v, i);
    if (strcmp(t, "movsxd rax, eax") == 0) {
        item_set(&out->it[i], "cdqe");
    } else if (strcmp(t, "movsx eax, ax") == 0) {
        item_set(&out->it[i], "cwde");
    } else if (strcmp(t, "movsx ax, al") == 0) {
        item_set(&out->it[i], "cbw");
    } else {
        FAIL("not an accumulator sign extension");
    }
    return true;
}

static bool rw_lane0(const struct view *v, int i, struct prog *out, char *why,
                     size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int64_t x;
    if (in.nop != 3 || !imm_parse(in.op[2], &x) || x != 0) {
        FAIL("not a lane-0 extract");
    }
    if (strcmp(in.mn, "pextrd") == 0) {
        item_set(&out->it[i], "movd %s, %s", in.op[0], in.op[1]);
    } else if (strcmp(in.mn, "pextrq") == 0) {
        item_set(&out->it[i], "movq %s, %s", in.op[0], in.op[1]);
    } else if (strcmp(in.mn, "extractps") == 0) {
        item_set(&out->it[i], "%s %s, %s", is_mem(in.op[0]) ? "movss" : "movd",
                 in.op[0], in.op[1]);
    } else {
        FAIL("not PEXTRD/PEXTRQ/EXTRACTPS");
    }
    return true;
}

static bool rw_sse_mov(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    const char *to;
    if (strcmp(in.mn, "movapd") == 0 || strcmp(in.mn, "movdqa") == 0) {
        to = "movaps";
    } else if (strcmp(in.mn, "movupd") == 0 || strcmp(in.mn, "movdqu") == 0) {
        to = "movups";
    } else {
        FAIL("not MOVAPD/MOVDQA/MOVUPD/MOVDQU");
    }
    item_set(&out->it[i], "%s %s, %s", to, in.op[0], in.op[1]);
    return true;
}

static bool rw_sse_zero(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    if ((strcmp(in.mn, "pxor") != 0 && strcmp(in.mn, "xorpd") != 0) ||
        strcmp(in.op[0], in.op[1]) != 0) {
        FAIL("not a PXOR/XORPD zeroing idiom");
    }
    item_set(&out->it[i], "xorps %s, %s", in.op[0], in.op[0]);
    return true;
}

static bool rw_narrow_move(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        dbits > 16) {
        FAIL("not an 8/16-bit register MOV");
    }
    int s, sbits;
    int64_t x;
    if (imm_parse(in.op[1], &x)) {
        item_set(&out->it[i], "mov %s, %" PRIu64, gpr(d, 32),
                 (uint64_t) x & width_mask(dbits));
    } else if (reg_op(in.op[1], &s, &sbits) || is_mem(in.op[1])) {
        item_set(&out->it[i], "movzx %s, %s", gpr(d, 32), in.op[1]);
    } else {
        FAIL("unknown source");
    }
    return true;
}

static bool rw_extend_r16(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    if ((strcmp(in.mn, "movzx") != 0 && strcmp(in.mn, "movsx") != 0) ||
        !reg_op(in.op[0], &d, &dbits) || dbits != 16) {
        FAIL("not MOVZX/MOVSX r16");
    }
    item_set(&out->it[i], "%s %s, %s", in.mn, gpr(d, 32), in.op[1]);
    return true;
}

static bool rw_shlx(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    const char *to = strcmp(in.mn, "shl") == 0 ? "shlx" :
                     strcmp(in.mn, "shr") == 0 ? "shrx" :
                     strcmp(in.mn, "sar") == 0 ? "sarx" : NULL;
    if (to == NULL || !reg_op(in.op[0], &d, &dbits) || dbits < 32 ||
        strcmp(in.op[1], "cl") != 0) {
        FAIL("not SHL/SHR/SAR r32/r64, cl");
    }
    item_set(&out->it[i], "%s %s, %s, %s", to, in.op[0], in.op[0],
             gpr(1, dbits));
    return true;
}

static bool rw_insert_xor(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    if (!reg_op(in.op[0], &d, &dbits)) {
        FAIL("no register destination");
    }
    char t[TEXTLEN];
    snprintf(t, sizeof(t), "xor %s, %s", gpr(d, 32), gpr(d, 32));
    if (!prog_insert(out, i, t)) {
        FAIL("program full");
    }
    return true;
}

// The encoding rows the generator's text can reach: a 64-bit MOV of a small
// immediate, which the assembler spells with a modrm byte (C7) or a full
// imm64, and a TEST whose mask fits the low byte.
static bool rw_mov_imm_short(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int r, bits;
    int64_t x;
    if (strcmp(in.mn, "mov") != 0 || in.nop != 2 ||
        !reg_op(in.op[0], &r, &bits) || !imm_parse(in.op[1], &x)) {
        FAIL("not MOV reg, imm");
    }
    if (bits == 64 && x >= 0 && (uint64_t) x <= UINT32_MAX) {
        // The B8+r form at 32 bits zero-extends.
        item_set(&out->it[i], "mov %s, %" PRId64, gpr(r, 32), x);
    } else if (bits == 64 && x >= INT32_MIN && x <= INT32_MAX) {
        // The sign-extended imm32 (C7) form.
        item_set(&out->it[i], "mov %s, %" PRId64, gpr(r, 64), x);
    } else if (bits < 64) {
        item_set(&out->it[i], "mov %s, %" PRId64, gpr(r, bits), x);
    } else {
        FAIL("the immediate needs 64 bits");
    }
    return true;
}

static bool rw_test_imm8(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    int r, bits;
    uint64_t imm;
    if (!reg_imm(v, i, "test", &r, &bits, &imm)) {
        FAIL("not TEST reg, imm");
    }
    if (imm != 0 && (imm & ~0xff00ull) == 0) {
        // The high-byte arm: AH, BH, CH or DH, spelled from the low name.
        char high[8];
        snprintf(high, sizeof(high), "%s", gpr(r, 8));
        if (strlen(high) != 2 || high[1] != 'l' ||
            strchr("abcd", high[0]) == NULL) {
            FAIL("`%s` has no high-byte register", gpr(r, 8));
        }
        high[1] = 'h';
        item_set(&out->it[i], "test %s, %" PRIu64, high, imm >> 8);
        return true;
    }
    if ((imm & ~0x7full) != 0) {
        FAIL("not TEST reg, imm with a low-byte mask");
    }
    item_set(&out->it[i], "test %s, %" PRIu64, gpr(r, 8), imm);
    return true;
}

// test [m], imm with the mask inside byte k -> test byte [m+k], imm >> 8k.
// Any memory, not only a frame slot: which memory is the check's to say.
static bool rw_test_mem_byte(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    struct mem m;
    int64_t x;
    if (strcmp(in.mn, "test") != 0 || in.nop != 2 ||
        !mem_parse(in.op[0], &m) || m.bits < 16 || m.bits > 64 ||
        !imm_parse(in.op[1], &x)) {
        FAIL("not TEST m16/m32/m64, imm");
    }
    // The immediate as the operation sees it: sign-extended to the width.
    uint64_t eff = (uint64_t) x & width_mask(m.bits);
    if (eff == 0) {
        FAIL("the mask is zero");
    }
    int k = 0;
    while (((eff >> (8 * k)) & 0xff) == 0) {
        ++k;
    }
    if ((eff >> (8 * k)) > 0xff) {
        FAIL("mask %#" PRIx64 " spans more than one byte", eff);
    }
    m.disp += k;
    char t[64];
    mem_format(&m, 8, t, sizeof(t));
    item_set(&out->it[i], "test %s, %" PRIu64, t, eff >> (8 * k));
    return true;
}

// The bits of GPR `num` item j leaves zero, read off its text: MOVZX from 8
// or 16 bits, AND and SHR by an immediate, SETcc. A write below 32 bits
// says nothing of the bits above it; a 32-bit one zeroes 63:32.
static bool zeros_after(const struct view *v, int j, int num, uint64_t *zero)
{
    struct ins p;
    ins_parse(itext(v, j), &p);
    int d, dbits;
    int64_t x;
    if (p.nop < 1 || !reg_op(p.op[0], &d, &dbits) || d != num) {
        return false;
    }
    uint64_t wm = width_mask(dbits), maybe;
    if (strcmp(p.mn, "movzx") == 0 && p.nop == 2) {
        int s, sbits;
        struct mem m;
        if (!reg_op(p.op[1], &s, &sbits)) {
            if (!mem_parse(p.op[1], &m)) {
                return false;
            }
            sbits = m.bits;
        }
        if (sbits != 8 && sbits != 16) {
            return false;
        }
        maybe = width_mask(sbits);
    } else if (strcmp(p.mn, "and") == 0 && p.nop == 2 &&
               imm_parse(p.op[1], &x)) {
        maybe = (uint64_t) x & wm;
    } else if (strcmp(p.mn, "shr") == 0 && p.nop == 2 &&
               imm_parse(p.op[1], &x)) {
        int n = (int) (x & (dbits == 64 ? 63 : 31));
        if (n == 0) {
            return false;
        }
        maybe = n >= dbits ? 0 : wm >> n;
    } else if (strncmp(p.mn, "set", 3) == 0 && p.nop == 1 && dbits == 8) {
        maybe = 1;
    } else {
        return false;
    }
    *zero = wm & ~maybe;
    if (dbits == 32) {
        *zero |= ~0xffffffffull;
    }
    return true;
}

// and reg, imm32 below the nearest earlier write of reg, which left bits
// zero: those bits of the mask are don't-cares, cleared when what is left
// is below 0x80 and set when that makes a sign-extended imm8. The result
// must come out in the imm8 form's length.
static bool rw_and_mask(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    int num, bits;
    uint64_t imm;
    if (!reg_imm(v, i, "and", &num, &bits, &imm) || bits < 16) {
        FAIL("not AND r16/r32/r64, imm");
    }
    int j = prev_insn(v, i);
    while (j >= 0 && !writes_gpr(v, j, num)) {
        j = prev_insn(v, j);
    }
    uint64_t zero;
    if (j < 0 || !zeros_after(v, j, num, &zero)) {
        FAIL("`%s` leaves no known zeros in %s", j < 0 ? "" : itext(v, j),
             gpr(num, 64));
    }
    uint64_t kept = imm & ~zero;
    int64_t all = sign_extend((imm | zero) & width_mask(bits), bits);
    if (kept < 0x80) {
        item_set(&out->it[i], "and %s, %" PRIu64, gpr(num, bits), kept);
    } else if (all >= -128 && all <= 127) {
        item_set(&out->it[i], "and %s, %" PRId64, gpr(num, bits), all);
    } else {
        FAIL("no choice of the don't-care bits fits an imm8");
    }
    // 83 /4 ib, behind 66 at 16 bits and REX at 64 or for R8-R15.
    out->expect_item = i;
    out->expect_len = 3 + (bits == 16) + (bits == 64 || num >= 8);
    return true;
}

// --- SETcc pairs ---

static bool rw_setcc_test(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins a, t, b;
    ins_parse(itext(v, i), &a);
    int code = strncmp(a.mn, "set", 3) == 0 ? cc_code(a.mn + 3) : -1;
    int j = next_insn(v, i);
    int k = j >= 0 ? next_insn(v, j) : -1;
    if (code < 0 || k < 0) {
        FAIL("not SETcc, TEST, Jcc");
    }
    ins_parse(itext(v, j), &t);
    ins_parse(itext(v, k), &b);
    if (strcmp(t.mn, "test") != 0 || strcmp(t.op[0], a.op[0]) != 0 ||
        strcmp(t.op[1], a.op[0]) != 0) {
        FAIL("`%s` does not test the SETcc's register", itext(v, j));
    }
    bool je = strcmp(b.mn, "je") == 0 || strcmp(b.mn, "jz") == 0;
    bool jne = strcmp(b.mn, "jne") == 0 || strcmp(b.mn, "jnz") == 0;
    if (!je && !jne) {
        FAIL("`%s` is not JE/JNE", itext(v, k));
    }
    delete_item(out, j);
    item_set(&out->it[k], "j%s %s", CC[je ? code ^ 1 : code], b.op[0]);
    return true;
}

static bool rw_setcc_xor(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    struct ins a, x;
    ins_parse(itext(v, i), &a);
    int code = strncmp(a.mn, "set", 3) == 0 ? cc_code(a.mn + 3) : -1;
    int j = next_insn(v, i);
    if (code < 0 || j < 0) {
        FAIL("not SETcc then XOR");
    }
    ins_parse(itext(v, j), &x);
    int64_t imm;
    if (strcmp(x.mn, "xor") != 0 || strcmp(x.op[0], a.op[0]) != 0 ||
        !imm_parse(x.op[1], &imm) || imm != 1) {
        FAIL("`%s` is not XOR of the SETcc's register with 1",
             itext(v, j));
    }
    item_set(&out->it[i], "set%s %s", CC[code ^ 1], a.op[0]);
    delete_item(out, j);
    return true;
}

// --- BMI and MOVBE folds ---

static bool rw_andn(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int j = next_insn(v, i);
    if (strcmp(a.mn, "not") != 0 || j < 0) {
        FAIL("not NOT then AND");
    }
    ins_parse(itext(v, j), &b);
    if (strcmp(b.mn, "and") != 0 || strcmp(b.op[0], a.op[0]) != 0) {
        FAIL("`%s` is not an AND of the NOT's register", itext(v, j));
    }
    item_set(&out->it[j], "andn %s, %s, %s", a.op[0], a.op[0], b.op[1]);
    delete_item(out, i);
    return true;
}

// lea D, [S-1] ; and/xor D, S  ->  blsr/blsmsk D, S
static bool rw_lea_bmi(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen, const char *op,
                       const char *to)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int d, dbits, s, sbits;
    struct mem m;
    int j = next_insn(v, i);
    if (strcmp(a.mn, "lea") != 0 || !reg_op(a.op[0], &d, &dbits) ||
        !mem_parse(a.op[1], &m) || m.index[0] != '\0' || m.disp != -1 ||
        !gpr_parse(m.base, &s, &sbits) || j < 0) {
        FAIL("not LEA D, [S-1]");
    }
    ins_parse(itext(v, j), &b);
    int bs, bbits;
    if (strcmp(b.mn, op) != 0 || strcmp(b.op[0], a.op[0]) != 0 ||
        !reg_op(b.op[1], &bs, &bbits) || bs != s) {
        FAIL("`%s` is not %s D, S", itext(v, j), op);
    }
    item_set(&out->it[j], "%s %s, %s", to, a.op[0], gpr(s, dbits));
    delete_item(out, i);
    return true;
}

static bool rw_blsr(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    return rw_lea_bmi(v, i, out, why, whylen, "and", "blsr");
}

static bool rw_blsmsk(const struct view *v, int i, struct prog *out,
                      char *why, size_t whylen)
{
    return rw_lea_bmi(v, i, out, why, whylen, "xor", "blsmsk");
}

// mov D, S ; neg D ; and D, S  ->  blsi D, S
static bool rw_blsi(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct ins a, b, c;
    ins_parse(itext(v, i), &a);
    int j = next_insn(v, i);
    int k = j >= 0 ? next_insn(v, j) : -1;
    if (strcmp(a.mn, "mov") != 0 || k < 0) {
        FAIL("not MOV, NEG, AND");
    }
    ins_parse(itext(v, j), &b);
    ins_parse(itext(v, k), &c);
    if (strcmp(b.mn, "neg") != 0 || strcmp(b.op[0], a.op[0]) != 0 ||
        strcmp(c.mn, "and") != 0 || strcmp(c.op[0], a.op[0]) != 0 ||
        strcmp(c.op[1], a.op[1]) != 0) {
        FAIL("not MOV D, S ; NEG D ; AND D, S");
    }
    item_set(&out->it[k], "blsi %s, %s", a.op[0], a.op[1]);
    delete_item(out, i);
    delete_item(out, j);
    return true;
}

static bool rw_movbe(const struct view *v, int i, struct prog *out, char *why,
                     size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int j = next_insn(v, i);
    if (strcmp(a.mn, "mov") != 0 || !is_mem(a.op[1]) || j < 0) {
        FAIL("not a load");
    }
    ins_parse(itext(v, j), &b);
    if (strcmp(b.mn, "bswap") != 0 || strcmp(b.op[0], a.op[0]) != 0) {
        FAIL("`%s` does not swap the loaded register", itext(v, j));
    }
    item_set(&out->it[j], "movbe %s, %s", a.op[0], a.op[1]);
    delete_item(out, i);
    return true;
}

// --- the encoding rows, as byte edits ---

// One instruction's bytes and where XED found its parts.
struct enc {
    uint8_t b[16];
    int len;
    int rex;        // position of the REX byte, or -1
    int opc;        // position of the (last) opcode byte
    int modrm;      // position of ModRM, or -1
    int sib;        // position of SIB, or -1
    int disp;       // position of the displacement, or -1
    int disp_len;   // its bytes
    int imm;        // position of the immediate, or -1
    int imm_len;
};

static bool enc_of(const struct view *v, int i, struct enc *e)
{
    if (v->c->len[i] == 0) {
        return false;
    }
    const xed_decoded_inst_t *x = &v->dec[i];
    memset(e, 0, sizeof(*e));
    e->len = v->c->len[i];
    memcpy(e->b, v->c->bytes + v->c->off[i], (size_t) e->len);
    e->rex = -1;
    for (int k = 0; k < e->len; ++k) {
        uint8_t c = e->b[k];
        if (c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 ||
            c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 ||
            c == 0x65) {
            continue;
        }
        if ((c & 0xF0) == 0x40) {
            e->rex = k;
        }
        break;
    }
    e->opc = xed3_operand_get_pos_nominal_opcode(x);
    e->modrm = xed_operand_values_has_modrm_byte(x) ?
        (int) xed3_operand_get_pos_modrm(x) : -1;
    e->sib = xed_operand_values_has_sib_byte(
        xed_decoded_inst_operands_const(x)) ?
        (int) xed3_operand_get_pos_sib(x) : -1;
    e->disp_len = (int) xed3_operand_get_disp_width(x) / 8;
    e->disp = e->disp_len > 0 ? (int) xed3_operand_get_pos_disp(x) : -1;
    e->imm_len = (int) xed_decoded_inst_get_immediate_width(x);
    e->imm = e->imm_len > 0 ? (int) xed3_operand_get_pos_imm(x) : -1;
    return true;
}

// Delete n bytes at position at.
static void enc_cut(struct enc *e, int at, int n)
{
    memmove(e->b + at, e->b + at + n, (size_t) (e->len - at - n));
    e->len -= n;
}

static void enc_emit(struct prog *out, int i, const struct enc *e)
{
    char t[TEXTLEN];
    int k = snprintf(t, sizeof(t), ".byte ");
    for (int j = 0; j < e->len; ++j) {
        k += snprintf(t + k, sizeof(t) - (size_t) k, "%s0x%02x", j ? "," : "",
                      e->b[j]);
    }
    item_set(&out->it[i], "%s", t);
}

// Delete the first byte equal to `prefix` among the legacy prefixes.
static bool rw_drop_prefix(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen, uint8_t prefix)
{
    struct enc e;
    if (!enc_of(v, i, &e)) {
        FAIL("no instruction");
    }
    for (int k = 0; k < e.len && k < e.opc; ++k) {
        if (e.b[k] == prefix) {
            enc_cut(&e, k, 1);
            enc_emit(out, i, &e);
            return true;
        }
    }
    FAIL("no %#x prefix", prefix);
}

static bool rw_drop_lock(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    if (xed_decoded_inst_get_iclass(&v->dec[i]) != XED_ICLASS_XCHG) {
        FAIL("not XCHG");
    }
    return rw_drop_prefix(v, i, out, why, whylen, 0xF0);
}

static bool rw_drop_rep(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    if (xed_decoded_inst_get_iclass(&v->dec[i]) != XED_ICLASS_RET_NEAR) {
        FAIL("not RET");
    }
    return rw_drop_prefix(v, i, out, why, whylen, 0xF3);
}

static bool rw_drop_rex(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.rex < 0) {
        FAIL("no REX prefix");
    }
    enc_cut(&e, e.rex, 1);
    enc_emit(out, i, &e);
    return true;
}

// The SIB's base moves into ModRM.rm and the SIB goes.
static bool rw_drop_sib(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.sib < 0 || e.modrm < 0 ||
        (e.b[e.sib] >> 3 & 7) != 4 || (e.b[e.sib] & 7) == 4 ||
        ((e.b[e.sib] & 7) == 5 && (e.b[e.modrm] >> 6) == 0)) {
        FAIL("no SIB byte without an index, over a base ModRM can name");
    }
    e.b[e.modrm] = (uint8_t) ((e.b[e.modrm] & 0xF8) | (e.b[e.sib] & 7));
    enc_cut(&e, e.sib, 1);
    enc_emit(out, i, &e);
    return true;
}

// The low three bits of the memory operand's base register.
static int enc_base_low(const struct enc *e)
{
    return e->sib >= 0 ? e->b[e->sib] & 7 : e->b[e->modrm] & 7;
}

// A zero displacement goes, ModRM's mod becoming 00 -- except under an
// RBP or R13 base, where mod 00 means no base (or RIP), and the zero
// shrinks to a disp8 instead.
static bool rw_drop_zero_disp(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.disp < 0 || e.modrm < 0) {
        FAIL("no displacement");
    }
    for (int k = 0; k < e.disp_len; ++k) {
        if (e.b[e.disp + k] != 0) {
            FAIL("the displacement is not zero");
        }
    }
    if (enc_base_low(&e) == 5) {
        if (e.disp_len != 4) {
            FAIL("a disp8 under RBP/R13 is already the shortest");
        }
        e.b[e.modrm] = (uint8_t) ((e.b[e.modrm] & 0x3F) | 0x40);
        enc_cut(&e, e.disp + 1, 3);
    } else {
        e.b[e.modrm] &= 0x3F;
        enc_cut(&e, e.disp, e.disp_len);
    }
    enc_emit(out, i, &e);
    return true;
}

static bool rw_disp8(const struct view *v, int i, struct prog *out, char *why,
                     size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.disp < 0 || e.disp_len != 4 ||
        e.modrm < 0 || (e.b[e.modrm] >> 6) != 2) {
        FAIL("no disp32");
    }
    int32_t d;
    memcpy(&d, e.b + e.disp, 4);
    if (d < -128 || d > 127) {
        FAIL("the displacement %d needs 32 bits", d);
    }
    e.b[e.modrm] = (uint8_t) ((e.b[e.modrm] & 0x3F) | 0x40);
    enc_cut(&e, e.disp + 1, 3);
    enc_emit(out, i, &e);
    return true;
}

// The EVEX form of a VEX instruction with a disp32: the assembler's {evex}
// compresses the displacement to disp8*N itself, so the claim -- the EVEX
// form exists, means the same and is shorter by one byte (C5) or two (C4)
// -- is checked on the result (expect_len).
static bool rw_vex_to_evex(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct enc e;
    const char *t = itext(v, i);
    if (!enc_of(v, i, &e) || xed3_operand_get_vexvalid(&v->dec[i]) != 1 ||
        t[0] == '.' || t[0] == '{') {
        FAIL("not a VEX instruction spelled as text");
    }
    unsigned at = xed3_operand_get_nprefixes(&v->dec[i]);
    if (e.b[at] != 0xC4 && e.b[at] != 0xC5) {
        FAIL("no VEX prefix");
    }
    item_set(&out->it[i], "{evex} %s", t);
    out->expect_item = i;
    out->expect_len = e.len - (e.b[at] == 0xC5 ? 1 : 2);
    return true;
}

// VPERMILPS/PD x, y, imm -> VSHUFPS/PD x, y, y, imm: the claim -- the same
// shuffle, a byte shorter in the two-byte VEX -- is checked on the result
// (expect_len).
static bool rw_vpermil_shufps(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    struct ins a;
    struct enc e;
    ins_parse(itext(v, i), &a);
    bool ps = strcmp(a.mn, "vpermilps") == 0;
    if ((!ps && strcmp(a.mn, "vpermilpd") != 0) || a.nop != 3 ||
        !enc_of(v, i, &e)) {
        FAIL("not VPERMILPS/PD x, y, imm");
    }
    item_set(&out->it[i], "%s %s, %s, %s, %s", ps ? "vshufps" : "vshufpd",
             a.op[0], a.op[1], a.op[1], a.op[2]);
    out->expect_item = i;
    out->expect_len = e.len - 1;
    return true;
}

// The rel8 form: the assembler picks it when it reaches, so the claim is
// checked on the result (expect_len).
static bool rw_branch_rel8(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    const char *t = itext(v, i);
    if (strncmp(t, "{disp32} j", 10) != 0) {
        FAIL("not a branch spelled with rel32");
    }
    item_set(&out->it[i], "%s", t + 9);
    out->expect_item = i;
    out->expect_len = 2;
    return true;
}

// 87 /r with the accumulator -> 90+r.
static bool rw_xchg_acc(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.modrm < 0 || e.b[e.opc] != 0x87 ||
        (e.b[e.modrm] >> 6) != 3) {
        FAIL("not XCHG reg, reg through ModRM");
    }
    uint8_t m = e.b[e.modrm];
    uint8_t rex = e.rex >= 0 ? e.b[e.rex] : 0;
    int reg = (m >> 3 & 7) | ((rex & 4) ? 8 : 0);
    int rm = (m & 7) | ((rex & 1) ? 8 : 0);
    int other = reg == 0 ? rm : rm == 0 ? reg : -1;
    if (other < 0) {
        FAIL("neither operand is the accumulator");
    }
    struct enc o = e;
    o.len = 0;
    for (int k = 0; k < e.len && k < (e.rex >= 0 ? e.rex : e.opc); ++k) {
        o.b[o.len++] = e.b[k];   // legacy prefixes (66)
    }
    uint8_t nrex = (uint8_t) (0x40 | (rex & 8) | (other >= 8 ? 1 : 0));
    if (nrex != 0x40) {
        o.b[o.len++] = nrex;
    }
    o.b[o.len++] = (uint8_t) (0x90 | (other & 7));
    enc_emit(out, i, &o);
    return true;
}

// 80/81 /op AL/eAX, imm -> the accumulator opcode; F6/F7 /0 -> A8/A9.
static bool rw_implicit_reg(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.modrm < 0 || e.imm < 0 ||
        (e.b[e.modrm] & 0xC7) != 0xC0) {
        FAIL("not an immediate operation on the accumulator through ModRM");
    }
    uint8_t opc = e.b[e.opc], op = e.b[e.modrm] >> 3 & 7;
    uint8_t to;
    if (opc == 0x80 || opc == 0x81) {
        to = (uint8_t) (op << 3 | (opc == 0x80 ? 4 : 5));
    } else if ((opc == 0xF6 || opc == 0xF7) && op == 0) {
        to = opc == 0xF6 ? 0xA8 : 0xA9;
    } else {
        FAIL("opcode %#x has no accumulator form", opc);
    }
    e.b[e.opc] = to;
    enc_cut(&e, e.modrm, 1);
    enc_emit(out, i, &e);
    return true;
}

// C1 /op r, 1 -> D1 /op r.
static bool rw_implicit_imm(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.b[e.opc] != 0xC1 || e.imm < 0 ||
        e.b[e.imm] != 1) {
        FAIL("not C1 /op r, 1");
    }
    e.b[e.opc] = 0xD1;
    enc_cut(&e, e.imm, 1);
    enc_emit(out, i, &e);
    return true;
}

// 81 /op and 69 /r with an imm32 (or imm16) that fits eight bits ->
// 83 /op and 6B /r with an imm8.
static bool rw_imm8_bytes(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || e.imm < 0 || e.imm_len < 2) {
        FAIL("no wide immediate");
    }
    uint8_t opc = e.b[e.opc];
    if (opc != 0x81 && opc != 0x69) {
        FAIL("opcode %#x has no imm8 form here", opc);
    }
    int32_t imm = e.imm_len == 2 ? (int16_t) (e.b[e.imm] | e.b[e.imm + 1] << 8)
                                 : (int32_t) (e.b[e.imm] | e.b[e.imm + 1] << 8 |
                                              e.b[e.imm + 2] << 16 |
                                              (uint32_t) e.b[e.imm + 3] << 24);
    if (imm < -128 || imm > 127) {
        FAIL("the immediate %d needs more than eight bits", imm);
    }
    e.b[e.opc] = opc == 0x81 ? 0x83 : 0x6B;
    e.b[e.imm] = (uint8_t) (int8_t) imm;
    enc_cut(&e, e.imm + 1, e.imm_len - 1);
    enc_emit(out, i, &e);
    return true;
}

static bool rw_mov_imm_short(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen);

// The MOV rows from text, everything else from its bytes.
static bool rw_imm_short(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    if (strncmp(v->p->it[i].text, ".byte ", 6) != 0) {
        return rw_mov_imm_short(v, i, out, why, whylen);
    }
    struct enc e;
    if (enc_of(v, i, &e) && (e.b[e.opc] == 0xC7) && e.modrm >= 0) {
        // C7 /0 r, imm -> B8+r: imm32 for 32 bits; for 64 bits the 32-bit
        // B8+r, which zero-extends a non-negative imm32.
        uint8_t rex = e.rex >= 0 ? e.b[e.rex] : 0;
        int reg = (e.b[e.modrm] & 7) | ((rex & 1) ? 8 : 0);
        struct enc o;
        o.len = 0;
        for (int k = 0; k < (e.rex >= 0 ? e.rex : e.opc); ++k) {
            o.b[o.len++] = e.b[k];
        }
        if (reg >= 8) {
            o.b[o.len++] = 0x41;
        }
        o.b[o.len++] = (uint8_t) (0xB8 | (reg & 7));
        memcpy(o.b + o.len, e.b + e.imm, (size_t) e.imm_len);
        o.len += e.imm_len;
        enc_emit(out, i, &o);
        return true;
    }
    return rw_imm8_bytes(v, i, out, why, whylen);
}

// C4 three-byte VEX -> C5 two-byte: R from the first payload byte, vvvv,
// L and pp from the second.
static bool rw_vex2(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || xed3_operand_get_vexvalid(&v->dec[i]) != 1) {
        FAIL("not VEX");
    }
    int at = e.opc - 3;
    if (at < 0 || e.b[at] != 0xC4 || (e.b[at + 1] & 0x1F) != 1) {
        FAIL("no three-byte VEX prefix in map 0F");
    }
    uint8_t p0 = e.b[at + 1], p1 = e.b[at + 2];
    e.b[at] = 0xC5;
    e.b[at + 1] = (uint8_t) ((p0 & 0x80) | (p1 & 0x7F));
    enc_cut(&e, at + 2, 1);
    enc_emit(out, i, &e);
    return true;
}

// 62 EVEX -> C4 VEX: R, X, B and the map from P0; W, vvvv and pp from P1;
// L from P2. A compressed disp8 is scaled back: XED reports the effective
// displacement, which VEX spells as a disp8 when it fits and a disp32
// otherwise.
static bool rw_evex_to_vex(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct enc e;
    if (!enc_of(v, i, &e) || xed3_operand_get_vexvalid(&v->dec[i]) != 2 ||
        e.b[0] != 0x62 || e.opc != 4) {
        FAIL("no EVEX prefix");
    }
    uint8_t p0 = e.b[1], p1 = e.b[2], p2 = e.b[3];
    int64_t disp = e.disp >= 0 ?
        xed_decoded_inst_get_memory_displacement(&v->dec[i], 0) : 0;
    struct enc o;
    o.len = 0;
    o.b[o.len++] = 0xC4;
    o.b[o.len++] = (uint8_t) ((p0 & 0xE0) | (p0 & 0x07));
    o.b[o.len++] = (uint8_t) ((p1 & 0xF8) | ((p2 >> 5) & 1) << 2 | (p1 & 3));
    // The opcode onward, the disp8 rescaled.
    bool widen = e.disp_len == 1 && (disp < -128 || disp > 127);
    for (int k = 4; k < e.len; ++k) {
        if (k == e.modrm && widen) {
            o.b[o.len++] = (uint8_t) ((e.b[k] & 0x3F) | 0x80);
        } else if (k == e.disp && e.disp_len == 1 && widen) {
            put32(o.b + o.len, (int32_t) disp);
            o.len += 4;
        } else if (k == e.disp && e.disp_len == 1) {
            o.b[o.len++] = (uint8_t) (int8_t) disp;
        } else {
            o.b[o.len++] = e.b[k];
        }
    }
    enc_emit(out, i, &o);
    return true;
}

// A three-operand commutative op with its high source in rm: swap the
// sources. A register move: the other direction's opcode, two-byte VEX.
static bool rw_vex_order(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int a3, b3, c3;
    if (in.nop == 3 && in.mn[0] == 'v' && xmm_parse(in.op[0], &a3) &&
        xmm_parse(in.op[1], &b3) && xmm_parse(in.op[2], &c3)) {
        item_set(&out->it[i], "%s %s, %s, %s", in.mn, in.op[0], in.op[2],
                 in.op[1]);
        return true;
    }
    int d, src;
    if (in.nop != 2 || !xmm_parse(in.op[0], &d) || !xmm_parse(in.op[1], &src)) {
        FAIL("not a register move");
    }
    static const struct {
        const char *mn;
        uint8_t pp, store;
    } MV[] = {
        {"vmovaps", 0, 0x29}, {"vmovapd", 1, 0x29}, {"vmovups", 0, 0x11},
        {"vmovupd", 1, 0x11}, {"vmovdqa", 1, 0x7F}, {"vmovdqu", 2, 0x7F},
    };
    for (size_t k = 0; k < sizeof(MV) / sizeof(MV[0]); ++k) {
        if (strcmp(in.mn, MV[k].mn) != 0) {
            continue;
        }
        if (d >= 8) {
            FAIL("the destination is a high register");
        }
        struct enc o;
        o.len = 0;
        o.b[o.len++] = 0xC5;
        o.b[o.len++] = (uint8_t) ((src >= 8 ? 0 : 0x80) | 0x78 | MV[k].pp);
        o.b[o.len++] = MV[k].store;
        o.b[o.len++] = (uint8_t) (0xC0 | (src & 7) << 3 | d);
        enc_emit(out, i, &o);
        return true;
    }
    FAIL("`%s` has no other-direction move here", in.mn);
}

// --- CAS loops and MULX ---

// mov S, A ; op S, src ; lock cmpxchg [m], S ; jne head
//   ->  lock op [m], src
static bool rw_cas_loop(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins m, o, c;
    ins_parse(itext(v, i), &m);
    int j = next_insn(v, i);
    int k = j >= 0 ? next_insn(v, j) : -1;
    int l = k >= 0 ? next_insn(v, k) : -1;
    if (strcmp(m.mn, "mov") != 0 || l < 0 ||
        strncmp(itext(v, k), "lock cmpxchg ", 13) != 0) {
        FAIL("not MOV, op, LOCK CMPXCHG, JNE");
    }
    ins_parse(itext(v, j), &o);
    ins_parse(itext(v, k) + 5, &c);
    if ((strcmp(o.mn, "or") != 0 && strcmp(o.mn, "and") != 0 &&
         strcmp(o.mn, "xor") != 0) || strcmp(o.op[0], m.op[0]) != 0 ||
        strcmp(c.op[1], m.op[0]) != 0) {
        FAIL("the loop's body is not one bitwise op on the CMPXCHG source");
    }
    char jne[TEXTLEN];
    snprintf(jne, sizeof(jne), "jne @%d", v->p->it[i].label);
    if (v->p->it[i].label < 0 || strcmp(itext(v, l), jne) != 0) {
        FAIL("`%s` does not branch back to the head", itext(v, l));
    }
    item_set(&out->it[i], "lock %s %s, %s", o.mn, c.op[0], o.op[1]);
    delete_item(out, j);
    delete_item(out, k);
    delete_item(out, l);
    return true;
}

// mul rdx ; mov rax, rdx  ->  mulx rax, rdx, rax
static bool rw_mulx(const struct view *v, int i, struct prog *out, char *why,
                    size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int j = next_insn(v, i);
    int r, bits, d, dbits, s2, sbits;
    if (strcmp(a.mn, "mul") != 0 || !reg_op(a.op[0], &r, &bits) || r != 2 ||
        j < 0) {
        FAIL("not MUL RDX/EDX");
    }
    ins_parse(itext(v, j), &b);
    if (strcmp(b.mn, "mov") != 0 || !reg_op(b.op[0], &d, &dbits) || d != 0 ||
        !reg_op(b.op[1], &s2, &sbits) || s2 != 2 || dbits != bits) {
        FAIL("`%s` is not MOV RAX, RDX at the MUL's width", itext(v, j));
    }
    item_set(&out->it[i], "mulx %s, %s, %s", gpr(0, bits), gpr(2, bits),
             gpr(0, bits));
    delete_item(out, j);
    return true;
}

// --- the constant conditions ---

// The value a straight-line producer leaves in register `num`, known in
// bits [0, *known). Walks back from item i; stops at a label.
static bool known_value(const struct view *v, int i, int num, uint64_t *val,
                        int *known)
{
    for (int j = i - 1; j >= 0; --j) {
        if (v->p->it[j + 1].label >= 0) {
            return false;   // a merge between the producer and the reader
        }
        if (v->c->len[j] == 0 || !writes_gpr(v, j, num)) {
            continue;
        }
        struct ins in;
        ins_parse(itext(v, j), &in);
        int r, bits;
        int64_t x;
        if ((strcmp(in.mn, "xor") == 0 || strcmp(in.mn, "sub") == 0) &&
            in.nop == 2 && strcmp(in.op[0], in.op[1]) == 0 &&
            reg_op(in.op[0], &r, &bits) && r == num) {
            *val = 0;
            *known = bits == 32 ? 64 : bits;
            return true;
        }
        if (strcmp(in.mn, "mov") == 0 && in.nop == 2 &&
            reg_op(in.op[0], &r, &bits) && r == num &&
            imm_parse(in.op[1], &x)) {
            *val = (uint64_t) x & width_mask(bits);
            if (bits == 64) {
                *val = (uint64_t) x;
            }
            *known = bits == 32 ? 64 : bits;
            return true;
        }
        return false;
    }
    return false;
}

static bool rw_const_condition(const struct view *v, int i, struct prog *out,
                               char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int r, bits;
    if ((strcmp(in.mn, "test") != 0 && strcmp(in.mn, "cmp") != 0) ||
        in.nop != 2 || !reg_op(in.op[0], &r, &bits)) {
        FAIL("not TEST/CMP reg, x");
    }
    uint64_t val;
    int known;
    if (!known_value(v, i, r, &val, &known) || known < bits) {
        FAIL("no producer of a known value for %s", in.op[0]);
    }
    struct fl f;
    int64_t imm;
    if (strcmp(in.mn, "test") == 0) {
        int r2, b2;
        if (!reg_op(in.op[1], &r2, &b2) || r2 != r) {
            FAIL("TEST of two registers");
        }
        f = flags_logic(val, bits);
    } else if (imm_parse(in.op[1], &imm)) {
        f = flags_sub(val, (uint64_t) imm, bits);
    } else {
        FAIL("CMP against a non-constant");
    }
    // The consumer: the first instruction reading flags.
    for (int j = i + 1; j < v->p->n; ++j) {
        if (v->c->len[j] == 0) {
            continue;
        }
        struct ins c;
        ins_parse(itext(v, j), &c);
        const char *cc = NULL;
        if (c.mn[0] == 'j' && strcmp(c.mn, "jmp") != 0) {
            cc = c.mn + 1;
        } else if (strncmp(c.mn, "cmov", 4) == 0) {
            cc = c.mn + 4;
        } else if (strncmp(c.mn, "set", 3) == 0) {
            cc = c.mn + 3;
        }
        if (cc == NULL) {
            const xed_simple_flag_t *fi =
                xed_decoded_inst_get_rflags_info(&v->dec[j]);
            if (fi != NULL && xed_simple_flag_get_read_flag_set(fi)->flat) {
                FAIL("the flags reader `%s` is no consumer", c.mn);
            }
            continue;
        }
        int taken = cc_eval(cc, f);
        if (taken < 0) {
            FAIL("unknown condition %s", cc);
        }
        delete_item(out, i);
        if (c.mn[0] == 'j') {
            if (taken) {
                item_set(&out->it[j], "jmp %s", c.op[0]);
            } else {
                delete_item(out, j);
            }
        } else if (c.mn[0] == 'c') {
            int dr, db;
            reg_op(c.op[0], &dr, &db);
            if (taken) {
                item_set(&out->it[j], "mov %s, %s", c.op[0], c.op[1]);
            } else if (db == 32) {
                item_set(&out->it[j], "mov %s, %s", c.op[0], c.op[0]);
            } else {
                delete_item(out, j);
            }
        } else {
            item_set(&out->it[j], "mov %s, %d", c.op[0], taken);
        }
        return true;
    }
    FAIL("no consumer");
}

// --- the frame-slot rows ---

struct slot_access {
    bool store;
    bool xmm;       // the data register is an xmm
    int reg;        // GPR or xmm number; -1 for an immediate store
    int bits;       // access width
};

// Classify item j as a MOV-family access to a frame slot.
static bool frame_access_of(const struct view *v, int j, struct mem *m,
                            struct slot_access *a)
{
    struct ins in;
    ins_parse(itext(v, j), &in);
    if (in.nop != 2) {
        return false;
    }
    static const char *const MOVS[] = {"mov", "movd", "movq", "movss",
                                       "movsd", "movups", "movaps", "movdqu",
                                       "movdqa", NULL};
    bool ok = false;
    for (const char *const *k = MOVS; *k != NULL; ++k) {
        ok |= strcmp(in.mn, *k) == 0;
    }
    if (!ok) {
        return false;
    }
    int idx = is_mem(in.op[0]) ? 0 : is_mem(in.op[1]) ? 1 : -1;
    if (idx < 0 || !frame_operand(in.op[idx], m)) {
        return false;
    }
    const char *data = in.op[1 - idx];
    a->store = idx == 0;
    a->bits = m->bits;
    int bits;
    if (reg_op(data, &a->reg, &bits)) {
        a->xmm = false;
    } else if (xmm_parse(data, &a->reg)) {
        a->xmm = true;
    } else {
        a->reg = -1;
        a->xmm = false;
    }
    return true;
}

static bool same_slot(const struct mem *a, const struct mem *b)
{
    return strcmp(a->base, b->base) == 0 && a->disp == b->disp &&
           a->bits == b->bits;
}

static bool slot_overlaps(const struct mem *a, const struct mem *b)
{
    if (strcmp(a->base, b->base) != 0) {
        return false;
    }
    int64_t a0 = a->disp, a1 = a->disp + a->bits / 8;
    int64_t b0 = b->disp, b1 = b->disp + b->bits / 8;
    return a0 < b1 && b0 < a1;
}

static bool reg_written_between(const struct view *v, int from, int to,
                                int reg, bool xmm)
{
    for (int j = from + 1; j < to; ++j) {
        if (xmm ? writes_xmm(v, j, reg) : writes_gpr(v, j, reg)) {
            return true;
        }
    }
    return false;
}

static bool label_between(const struct view *v, int from, int to)
{
    for (int j = from + 1; j <= to; ++j) {
        if (v->p->it[j].label >= 0) {
            return true;
        }
    }
    return false;
}

// The partner of a frame-slot load at item i: the nearest earlier access
// to the slot whose data register still holds what it moved. The walk
// stops at the slot's last store, at a label and at the body's start.
static int frame_partner(const struct view *v, int i, const struct mem *slot,
                         bool want_xmm)
{
    for (int j = i - 1; j >= 0 && v->p->it[j].region == R_BODY; --j) {
        if (label_between(v, j, i)) {
            return -1;
        }
        struct mem m;
        struct slot_access a;
        if (v->c->len[j] == 0) {
            continue;
        }
        struct ins in;
        ins_parse(itext(v, j), &in);
        bool is_access = frame_access_of(v, j, &m, &a);
        if (is_access && same_slot(&m, slot) && a.reg >= 0 &&
            a.xmm == want_xmm &&
            !reg_written_between(v, j, i, a.reg, a.xmm)) {
            return j;
        }
        if (is_access && a.store && slot_overlaps(&m, slot)) {
            return -1;   // the slot's last store, and it is no partner
        }
        if (in.nop >= 1 && is_mem(in.op[0]) && mem_parse(in.op[0], &m) &&
            slot_overlaps(&m, slot) && strcmp(in.mn, "cmp") != 0 &&
            strcmp(in.mn, "test") != 0) {
            return -1;   // some other write of the slot
        }
    }
    return -1;
}

static bool rw_frame_forward(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    struct mem slot;
    struct slot_access a;
    if (!frame_access_of(v, i, &slot, &a) || a.store || a.xmm || a.reg < 0) {
        FAIL("not a GPR frame-slot load");
    }
    int j = frame_partner(v, i, &slot, false);
    if (j < 0) {
        FAIL("no register holds the slot");
    }
    struct mem m;
    struct slot_access b;
    frame_access_of(v, j, &m, &b);
    item_set(&out->it[i], "mov %s, %s", gpr(a.reg, a.bits),
             gpr(b.reg, a.bits));
    return true;
}

static bool rw_frame_bitcast(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    struct mem slot;
    struct slot_access a;
    if (!frame_access_of(v, i, &slot, &a) || a.store || a.reg < 0 ||
        (a.bits != 32 && a.bits != 64)) {
        FAIL("not a 32/64-bit frame-slot load");
    }
    int j = frame_partner(v, i, &slot, !a.xmm);
    if (j < 0) {
        FAIL("no register of the other file holds the slot");
    }
    struct mem m;
    struct slot_access b;
    frame_access_of(v, j, &m, &b);
    const char *mv = a.bits == 64 ? "movq" : "movd";
    if (a.xmm) {
        item_set(&out->it[i], "%s xmm%d, %s", mv, a.reg, gpr(b.reg, a.bits));
    } else {
        item_set(&out->it[i], "%s %s, xmm%d", mv, gpr(a.reg, a.bits), b.reg);
    }
    return true;
}

// --- constants ---

// The full value a register holds after item j, if j is a constant
// producer for it: known in bits [0, *known).
static bool const_producer(const struct view *v, int j, int *reg,
                           uint64_t *val, int *known)
{
    struct ins in;
    ins_parse(itext(v, j), &in);
    int bits;
    int64_t x;
    if (strcmp(in.mn, "mov") == 0 && in.nop == 2 &&
        reg_op(in.op[0], reg, &bits) && imm_parse(in.op[1], &x)) {
        *val = bits == 64 ? (uint64_t) x : (uint64_t) x & width_mask(bits);
        *known = bits == 32 ? 64 : bits;
        return true;
    }
    if ((strcmp(in.mn, "xor") == 0 || strcmp(in.mn, "sub") == 0) &&
        in.nop == 2 && strcmp(in.op[0], in.op[1]) == 0 &&
        reg_op(in.op[0], reg, &bits)) {
        *val = 0;
        *known = bits == 32 ? 64 : bits;
        return true;
    }
    return false;
}

static bool rw_remat(const struct view *v, int i, struct prog *out, char *why,
                     size_t whylen)
{
    int d, known;
    uint64_t want;
    struct ins in;
    ins_parse(itext(v, i), &in);
    int dbits;
    if (!const_producer(v, i, &d, &want, &known) ||
        !reg_op(in.op[0], &d, &dbits)) {
        FAIL("not a constant MOV");
    }
    // The bits the MOV decides: the zero-extension for 32.
    int need = dbits == 32 ? 64 : dbits;
    for (int j = i - 1; j >= 0 && v->p->it[j].region == R_BODY; --j) {
        if (label_between(v, j, i)) {
            break;
        }
        int s, sknown;
        uint64_t sval;
        if (v->c->len[j] == 0 ||
            !const_producer(v, j, &s, &sval, &sknown) || s == d) {
            continue;
        }
        // A 32-bit copy zero-extends, so it needs only the low 32.
        int cmp_bits = dbits == 32 ? 32 : need;
        if (sknown < cmp_bits ||
            ((sval ^ want) & width_mask(cmp_bits)) != 0) {
            continue;
        }
        if (reg_written_between(v, j, i, s, false)) {
            continue;
        }
        item_set(&out->it[i], "mov %s, %s", in.op[0], gpr(s, dbits));
        return true;
    }
    FAIL("no register holds the constant");
}

// --- folds of adjacent pairs ---

static bool rw_mov_const_fold(const struct view *v, int i, struct prog *out,
                              char *why, size_t whylen)
{
    int r, known;
    uint64_t val;
    if (!const_producer(v, i, &r, &val, &known)) {
        FAIL("not a constant MOV");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    struct ins c;
    ins_parse(itext(v, j), &c);
    int s, sbits;
    // The source operand, or either operand of the commutative TEST.
    int other = 0;
    if (c.nop == 2 && strcmp(c.mn, "test") == 0 &&
        reg_op(c.op[0], &s, &sbits) && s == r &&
        !(reg_op(c.op[1], &s, &sbits) && s == r)) {
        reg_op(c.op[0], &s, &sbits);
        other = 1;
    } else if (c.nop != 2 || !reg_op(c.op[1], &s, &sbits) || s != r) {
        FAIL("`%s` does not read the constant as its source",
             itext(v, j));
    }
    if (sbits > known) {
        FAIL("`%s` reads bits the MOV did not set", itext(v, j));
    }
    int64_t imm = sign_extend(val, sbits);
    item_set(&out->it[j], "%s %s, %" PRId64, c.mn, c.op[other], imm);
    delete_item(out, i);
    return true;
}

// Fold an address into the consumer's memory operand, replacing base `reg`.
static bool fold_address(const char *consumer, const char *reg64,
                         const struct mem *addr, char *out, size_t n,
                         char *why, size_t whylen)
{
    struct ins c;
    ins_parse(consumer, &c);
    int idx = -1;
    for (int k = 0; k < c.nop; ++k) {
        if (is_mem(c.op[k])) {
            idx = k;
        }
    }
    struct mem m;
    if (idx < 0 || !mem_parse(c.op[idx], &m) || strcmp(m.base, reg64) != 0) {
        FAIL("the consumer `%s` does not address through %s", consumer, reg64);
    }
    struct mem f = *addr;
    f.bits = m.bits;
    f.disp += m.disp;
    if (m.index[0] != '\0') {
        if (f.index[0] != '\0') {
            FAIL("two indexes");
        }
        snprintf(f.index, sizeof(f.index), "%s", m.index);
        f.scale = m.scale;
    }
    if (f.base[0] == '\0' && f.index[0] != '\0' && f.scale == 1) {
        snprintf(f.base, sizeof(f.base), "%s", f.index);
        f.index[0] = '\0';
    }
    char memtext[64];
    mem_format(&f, f.bits, memtext, sizeof(memtext));
    int k = snprintf(out, n, "%s ", c.mn);
    for (int o = 0; o < c.nop; ++o) {
        k += snprintf(out + k, n - (size_t) k, "%s%s", o ? ", " : "",
                      o == idx ? memtext : c.op[o]);
    }
    return true;
}

static bool rw_lea_into_mem(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    struct mem a;
    if (strcmp(in.mn, "lea") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        !mem_parse(in.op[1], &a)) {
        FAIL("not LEA");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    char t[TEXTLEN];
    if (!fold_address(itext(v, j), gpr(d, 64), &a, t, sizeof(t), why,
                      whylen)) {
        return false;
    }
    item_set(&out->it[j], "%s", t);
    delete_item(out, i);
    return true;
}

static bool rw_add_into_mem(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    if (!reg_op(in.op[0], &d, &dbits)) {
        FAIL("no register destination");
    }
    struct mem a;
    memset(&a, 0, sizeof(a));
    snprintf(a.base, sizeof(a.base), "%s", gpr(d, 64));
    a.scale = 1;
    int64_t x;
    int t, tbits;
    if (strcmp(in.mn, "inc") == 0) {
        a.disp = 1;
    } else if (strcmp(in.mn, "dec") == 0) {
        a.disp = -1;
    } else if (strcmp(in.mn, "add") == 0 && imm_parse(in.op[1], &x)) {
        a.disp = x;
    } else if (strcmp(in.mn, "sub") == 0 && imm_parse(in.op[1], &x)) {
        a.disp = -x;
    } else if (strcmp(in.mn, "add") == 0 && reg_op(in.op[1], &t, &tbits)) {
        snprintf(a.index, sizeof(a.index), "%s", gpr(t, 64));
    } else {
        FAIL("not ADD/SUB/INC/DEC");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    char text[TEXTLEN];
    if (!fold_address(itext(v, j), gpr(d, 64), &a, text, sizeof(text),
                      why, whylen)) {
        return false;
    }
    item_set(&out->it[j], "%s", text);
    delete_item(out, i);
    return true;
}

// An ADD/SUB/INC/DEC's term, as a displacement or a register.
static bool add_term(const struct ins *in, int64_t *disp, int *reg)
{
    int64_t x;
    int b;
    *reg = -1;
    *disp = 0;
    if (strcmp(in->mn, "inc") == 0) {
        *disp = 1;
    } else if (strcmp(in->mn, "dec") == 0) {
        *disp = -1;
    } else if (strcmp(in->mn, "add") == 0 && imm_parse(in->op[1], &x)) {
        *disp = x;
    } else if (strcmp(in->mn, "sub") == 0 && imm_parse(in->op[1], &x)) {
        *disp = -x;
    } else if (strcmp(in->mn, "add") == 0 && reg_op(in->op[1], reg, &b)) {
        ;
    } else {
        return false;
    }
    return true;
}

static bool rw_add_into_lea(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits;
    struct mem a;
    if (strcmp(in.mn, "lea") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        !mem_parse(in.op[1], &a)) {
        FAIL("not LEA");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no ADD");
    }
    struct ins c;
    ins_parse(itext(v, j), &c);
    int cd, cbits, term;
    int64_t disp;
    if (!reg_op(c.op[0], &cd, &cbits) || !add_term(&c, &disp, &term)) {
        FAIL("`%s` is not an ADD", itext(v, j));
    }
    int dest = d;
    if (cd == d) {
        if (term < 0) {
            a.disp += disp;
            // As in rw_mov_add_lea: below 64 bits the LEA truncates, so
            // the sum counts mod 2^32 (sub r32, INT32_MIN gives 2^31).
            if (cbits < 64) {
                a.disp = (int32_t) (uint32_t) a.disp;
            }
        }
    } else if (term == d) {
        term = cd;
        dest = cd;
    } else {
        FAIL("the ADD neither writes nor reads the LEA's register");
    }
    if (term >= 0) {
        if (a.index[0] != '\0' && a.base[0] != '\0') {
            FAIL("no free address slot");
        }
        if (a.base[0] == '\0') {
            snprintf(a.base, sizeof(a.base), "%s", gpr(term, 64));
        } else {
            snprintf(a.index, sizeof(a.index), "%s", gpr(term, 64));
            a.scale = 1;
        }
    }
    char mt[64];
    mem_format(&a, 0, mt, sizeof(mt));
    item_set(&out->it[j], "lea %s, %s", gpr(dest, cbits), mt);
    delete_item(out, i);
    return true;
}

static bool rw_mov_add_lea(const struct view *v, int i, struct prog *out,
                           char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int d, dbits, s, sbits;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &d, &dbits) ||
        !reg_op(in.op[1], &s, &sbits)) {
        FAIL("not MOV reg, reg");
    }
    // The ADD: the next instruction touching the copy, past a gap that
    // does not.
    int j = next_insn(v, i);
    while (j >= 0 && !touches_gpr(v, j, d)) {
        j = next_insn(v, j);
    }
    if (j < 0) {
        FAIL("no ADD");
    }
    struct ins c;
    ins_parse(itext(v, j), &c);
    int cd, cbits, term;
    int64_t disp;
    if (!reg_op(c.op[0], &cd, &cbits) || cd != d ||
        !add_term(&c, &disp, &term)) {
        FAIL("`%s` is not an ADD to the copy", itext(v, j));
    }
    // A 16- or 32-bit LEA truncates the address to its width, so the
    // addend counts mod 2^32: sub r32, INT32_MIN negates to 2^31, which
    // disp32 cannot hold, but -2^31 is the same addend.
    if (cbits < 64) {
        disp = (int32_t) (uint32_t) disp;
    }
    struct mem a;
    memset(&a, 0, sizeof(a));
    snprintf(a.base, sizeof(a.base), "%s", gpr(s, 64));
    a.scale = 1;
    a.disp = disp;
    if (term >= 0) {
        snprintf(a.index, sizeof(a.index), "%s", gpr(term == d ? s : term,
                 64));
    }
    char mt[64];
    mem_format(&a, 0, mt, sizeof(mt));
    item_set(&out->it[j], "lea %s, %s", gpr(d, cbits), mt);
    delete_item(out, i);
    return true;
}

// Respell every name of GPR `from` in `text` as the same width of `to`.
static void rename_gpr(const char *text, int from, int to, char *out,
                       size_t outlen)
{
    size_t o = 0;
    for (const char *p = text; *p != '\0' && o + 1 < outlen;) {
        if (isalnum((unsigned char) *p)) {
            char tok[16];
            size_t n = 0;
            while (isalnum((unsigned char) p[n]) && n + 1 < sizeof(tok)) {
                tok[n] = p[n];
                ++n;
            }
            tok[n] = '\0';
            int num, bits;
            const char *w = tok;
            if (gpr_parse(tok, &num, &bits) && num == from) {
                w = gpr(to, bits);
            }
            o += (size_t) snprintf(out + o, outlen - o, "%s", w);
            p += n;
        } else {
            out[o++] = *p++;
        }
    }
    out[o < outlen ? o : outlen - 1] = '\0';
}

// mov B, A ; readers of B ; B overwritten  ->  the readers reading A
static bool rw_mov_copy_fold(const struct view *v, int i, struct prog *out,
                             char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int b, bbits, a, abits;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &b, &bbits) ||
        !reg_op(in.op[1], &a, &abits)) {
        FAIL("not MOV reg, reg");
    }
    // The readers: every instruction touching B up to the one that writes
    // it, or to a branch.
    int renamed = 0;
    for (int j = next_insn(v, i); j >= 0; j = next_insn(v, j)) {
        if (itext(v, j)[0] == 'j' || writes_gpr(v, j, b)) {
            break;
        }
        if (touches_gpr(v, j, b)) {
            char t[sizeof(out->it[j].text)];
            rename_gpr(itext(v, j), b, a, t, sizeof(t));
            item_set(&out->it[j], "%s", t);
            ++renamed;
        }
    }
    if (renamed == 0) {
        FAIL("no reader of the copy");
    }
    delete_item(out, i);
    return true;
}

// mov R, [m] ; consumer reading R  ->  consumer reading [m]
static bool load_fold(const struct view *v, int i, struct prog *out,
                      char *why, size_t whylen, int src_operand,
                      bool compare)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int r, rbits;
    struct mem m;
    if (strcmp(in.mn, "mov") != 0 || !reg_op(in.op[0], &r, &rbits) ||
        !mem_parse(in.op[1], &m)) {
        FAIL("not a load");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    struct ins c;
    ins_parse(itext(v, j), &c);
    int s, sbits;
    char mt[64];
    if (compare) {
        int s1, s1bits;
        if (reg_op(c.op[0], &s, &sbits) && s == r) {
            mem_format(&m, sbits, mt, sizeof(mt));
            if (strcmp(c.mn, "test") == 0 && strcmp(c.op[0], c.op[1]) == 0) {
                item_set(&out->it[j], "cmp %s, 0", mt);
            } else {
                item_set(&out->it[j], "%s %s, %s", c.mn, mt, c.op[1]);
            }
        } else if (c.nop == 2 && reg_op(c.op[1], &s1, &s1bits) && s1 == r) {
            mem_format(&m, s1bits, mt, sizeof(mt));
            item_set(&out->it[j], "%s %s, %s", c.mn, c.op[0], mt);
        } else {
            FAIL("`%s` does not compare the loaded register",
                 itext(v, j));
        }
    } else {
        if (c.nop <= src_operand ||
            !reg_op(c.op[src_operand], &s, &sbits) || s != r) {
            FAIL("`%s` does not read the loaded register",
                 itext(v, j));
        }
        mem_format(&m, strncmp(c.mn, "movsxd", 6) == 0 ? 32 : sbits, mt,
                   sizeof(mt));
        char t[TEXTLEN];
        int k = snprintf(t, sizeof(t), "%s ", c.mn);
        for (int o = 0; o < c.nop; ++o) {
            k += snprintf(t + k, sizeof(t) - (size_t) k, "%s%s", o ? ", " : "",
                          o == src_operand ? mt : c.op[o]);
        }
        item_set(&out->it[j], "%s", t);
    }
    delete_item(out, i);
    return true;
}

static bool rw_load_alu(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    // A one-operand consumer (MUL, IMUL, DIV) takes the load in its only
    // operand.
    int j = next_insn(v, i);
    struct ins c;
    if (j >= 0) {
        ins_parse(itext(v, j), &c);
        if (c.nop == 1) {
            return load_fold(v, i, out, why, whylen, 0, false);
        }
    }
    return load_fold(v, i, out, why, whylen, 1, false);
}

static bool rw_load_cmp(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    return load_fold(v, i, out, why, whylen, 0, true);
}

static bool rw_load_ext(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    return load_fold(v, i, out, why, whylen, 1, false);
}

static bool rw_load_vec_transfer(const struct view *v, int i,
                                 struct prog *out, char *why, size_t whylen)
{
    return load_fold(v, i, out, why, whylen, 1, false);
}

static bool rw_load_vecop(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int x;
    struct mem m;
    if (!xmm_parse(in.op[0], &x) || !mem_parse(in.op[1], &m)) {
        FAIL("not a vector load");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    // Memory takes the ModRM r/m slot: the last operand that is not an
    // immediate, in the two-operand SSE forms (`paddd xmm0, xmm3`) and the
    // three-operand ones, SSE with an immediate (`pshufd xmm0, xmm3, 27`)
    // and VEX (`vpsubd xmm0, xmm1, xmm3`) alike. A VEX consumer reading the
    // load in its first source has no memory form there.
    struct ins c;
    ins_parse(itext(v, j), &c);
    int64_t imm;
    int rm = c.nop - 1;
    if (rm >= 0 && imm_parse(c.op[rm], &imm)) {
        --rm;
    }
    if (c.nop < 2 || c.nop > 3 || rm < 1 ||
        strcmp(c.op[rm], in.op[0]) != 0) {
        FAIL("`%s` does not read the loaded register in its r/m slot",
             itext(v, j));
    }
    for (int o = 0; o < c.nop; ++o) {
        if (o != rm && strcmp(c.op[o], in.op[0]) == 0) {
            FAIL("`%s` reads the loaded register twice", itext(v, j));
        }
    }
    char t[160];
    int k = snprintf(t, sizeof(t), "%s ", c.mn);
    for (int o = 0; o < c.nop; ++o) {
        k += snprintf(t + k, sizeof(t) - (size_t) k, "%s%s", o ? ", " : "",
                      o == rm ? in.op[1] : c.op[o]);
    }
    item_set(&out->it[j], "%s", t);
    delete_item(out, i);
    return true;
}

// The commuted sibling: a VEX consumer reading the load in its first source,
// whose sources trade places so that memory lands in the second.
static bool rw_load_vecop_commuted(const struct view *v, int i,
                                   struct prog *out, char *why, size_t whylen)
{
    struct ins in;
    ins_parse(itext(v, i), &in);
    int x, y;
    struct mem m;
    if (!xmm_parse(in.op[0], &x) || !mem_parse(in.op[1], &m)) {
        FAIL("not a vector load");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no consumer");
    }
    struct ins c;
    ins_parse(itext(v, j), &c);
    if (c.nop != 3 || c.mn[0] != 'v' || strcmp(c.op[1], in.op[0]) != 0 ||
        strcmp(c.op[2], in.op[0]) == 0 || !xmm_parse(c.op[2], &y)) {
        FAIL("`%s` does not read the loaded register in its first source "
             "alone", itext(v, j));
    }
    item_set(&out->it[j], "%s %s, %s, %s", c.mn, c.op[0], c.op[2], in.op[1]);
    delete_item(out, i);
    return true;
}

static bool rw_shift_pair(const struct view *v, int i, struct prog *out,
                          char *why, size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no second shift");
    }
    ins_parse(itext(v, j), &b);
    int r, bits;
    int64_t k1, k2;
    if (strcmp(a.mn, "shl") != 0 || !reg_op(a.op[0], &r, &bits) ||
        !imm_parse(a.op[1], &k1) || strcmp(b.op[0], a.op[0]) != 0 ||
        !imm_parse(b.op[1], &k2) || k1 != k2) {
        FAIL("not SHL then a shift back by the same count");
    }
    int m = bits - (int) k1;
    bool sar = strcmp(b.mn, "sar") == 0;
    if (!sar && strcmp(b.mn, "shr") != 0) {
        FAIL("not SAR/SHR");
    }
    if (m == 32 && bits == 64) {
        if (sar) {
            item_set(&out->it[j], "movsxd %s, %s", gpr(r, 64), gpr(r, 32));
        } else {
            item_set(&out->it[j], "mov %s, %s", gpr(r, 32), gpr(r, 32));
        }
    } else if (m == 8 || m == 16) {
        item_set(&out->it[j], "%s %s, %s", sar ? "movsx" : "movzx",
                 a.op[0], gpr(r, m));
    } else {
        FAIL("kept width %d is no register", m);
    }
    delete_item(out, i);
    return true;
}

static bool rw_cmp_one(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int r, bits;
    int64_t x;
    if (strcmp(a.mn, "cmp") != 0 || !reg_op(a.op[0], &r, &bits) ||
        !imm_parse(a.op[1], &x) || x != 1) {
        FAIL("not CMP reg, 1");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no branch");
    }
    ins_parse(itext(v, j), &b);
    const char *to;
    if (strcmp(b.mn, "jb") == 0 || strcmp(b.mn, "jc") == 0 ||
        strcmp(b.mn, "jnae") == 0) {
        to = "jz";
    } else if (strcmp(b.mn, "jae") == 0 || strcmp(b.mn, "jnc") == 0 ||
               strcmp(b.mn, "jnb") == 0) {
        to = "jnz";
    } else {
        FAIL("the branch is not JB/JAE");
    }
    item_set(&out->it[i], "test %s, %s", a.op[0], a.op[0]);
    item_set(&out->it[j], "%s %s", to, b.op[0]);
    return true;
}

// cmp x, 128 ; jb/jae/jl/jge becomes cmp x, 127 with the non-strict branch,
// and cmp x, -129 ; jbe/ja/jle/jg becomes cmp x, -128 with the strict one.
static bool rw_cmp_128(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int r, bits;
    struct mem m;
    int64_t x;
    if (strcmp(a.mn, "cmp") != 0 || a.nop != 2 ||
        !imm_parse(a.op[1], &x)) {
        FAIL("not CMP x, imm");
    }
    if (!reg_op(a.op[0], &r, &bits)) {
        if (!mem_parse(a.op[0], &m)) {
            FAIL("not CMP reg/mem, imm");
        }
        bits = m.bits;
    }
    uint64_t e = (uint64_t) x & width_mask(bits);
    bool plus = e == 128;
    bool minus = e == ((uint64_t) -129 & width_mask(bits));
    if (!plus && !minus) {
        FAIL("the constant is neither 128 nor -129");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no branch");
    }
    ins_parse(itext(v, j), &b);
    int code = b.mn[0] == 'j' ? cc_code(b.mn + 1) : -1;
    // b/ae/l/ge (2, 3, 12, 13) against 128; be/a/le/g (6, 7, 14, 15)
    // against -129. Each pair is the other with ZF folded in.
    int to;
    if (plus && (code == 2 || code == 3)) {
        to = code + 4;
    } else if (plus && (code == 12 || code == 13)) {
        to = code + 2;
    } else if (minus && (code == 6 || code == 7)) {
        to = code - 4;
    } else if (minus && (code == 14 || code == 15)) {
        to = code - 2;
    } else {
        FAIL("`%s` has no neighbour against the next constant", b.mn);
    }
    item_set(&out->it[i], "cmp %s, %d", a.op[0], plus ? 127 : -128);
    item_set(&out->it[j], "j%s %s", CC[to], b.op[0]);
    return true;
}

// A compare read by CMOVBE/CMOVA: swap its operands, or compare an immediate
// against C+1, and re-spell the condition readers that follow, up to the
// first flag write or Jcc.
static bool rw_cmov_be(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    static const int SWAP[16] = {-1, -1, 7, 6, 4, 5, 3, 2,
                                 -1, -1, -1, -1, 15, 14, 13, 12};
    static const int PLUS1[16] = {-1, -1, -1, -1, -1, -1, 2, 3,
                                  -1, -1, -1, -1, -1, -1, 12, 13};
    struct ins a;
    ins_parse(itext(v, i), &a);
    if (strcmp(a.mn, "cmp") != 0 || a.nop != 2) {
        FAIL("not CMP x, y");
    }
    int64_t x;
    bool imm = imm_parse(a.op[1], &x);
    const int *map = imm ? PLUS1 : SWAP;
    for (int j = next_insn(v, i); j >= 0; j = next_insn(v, j)) {
        const xed_decoded_inst_t *d = &v->dec[j];
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(d);
        xed_category_enum_t cat = xed_decoded_inst_get_category(d);
        if (fi != NULL && xed_simple_flag_get_read_flag_set(fi)->flat != 0) {
            struct ins c;
            ins_parse(itext(v, j), &c);
            const char *pre = strncmp(c.mn, "cmov", 4) == 0 ? "cmov"
                            : strncmp(c.mn, "set", 3) == 0  ? "set"
                            : c.mn[0] == 'j'                ? "j"
                                                            : NULL;
            int code = pre != NULL ? cc_code(c.mn + strlen(pre)) : -1;
            if (code < 0 || map[code] < 0) {
                FAIL("`%s` reads flags the new compare cannot answer", c.mn);
            }
            // In place, keeping any pseudo-prefix ({disp32}) before it.
            const char *t = itext(v, j), *at = strstr(t, c.mn);
            if (at == NULL) {
                FAIL("`%s` not found in its own text", c.mn);
            }
            item_set(&out->it[j], "%.*s%s%s%s", (int) (at - t), t, pre,
                     CC[map[code]], at + strlen(c.mn));
            if (cat == XED_CATEGORY_COND_BR) {
                break;
            }
            continue;
        }
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
            (fi != NULL &&
             xed_simple_flag_get_written_flag_set(fi)->flat != 0)) {
            break;
        }
    }
    if (imm) {
        item_set(&out->it[i], "cmp %s, %" PRId64, a.op[0], x + 1);
    } else {
        item_set(&out->it[i], "cmp %s, %s", a.op[1], a.op[0]);
    }
    return true;
}

// cmp r, X ; jcc ; ... ; sub r, X (or add r, -X): the CMP becomes the SUB
// and the later SUB/ADD goes.
static bool rw_cmp_sub(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int r, bits;
    if (strcmp(a.mn, "cmp") != 0 || a.nop != 2 ||
        !reg_op(a.op[0], &r, &bits)) {
        FAIL("not CMP reg, x");
    }
    int64_t x;
    bool imm = imm_parse(a.op[1], &x);
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no branch");
    }
    ins_parse(itext(v, j), &b);
    if (b.mn[0] != 'j' || strcmp(b.mn, "jmp") == 0) {
        FAIL("`%s` is not a Jcc", b.mn);
    }
    int k = j;
    for (int step = 0; step < 9; ++step) {
        k = next_insn(v, k);
        if (k < 0) {
            break;
        }
        struct ins c;
        ins_parse(itext(v, k), &c);
        bool sub = strcmp(c.mn, "sub") == 0, add = strcmp(c.mn, "add") == 0;
        if ((!sub && !add) || c.nop != 2 || strcmp(c.op[0], a.op[0]) != 0) {
            continue;
        }
        int64_t y;
        if (imm ? imm_parse(c.op[1], &y) &&
                  ((uint64_t) y & width_mask(bits)) ==
                  ((sub ? (uint64_t) x : 0 - (uint64_t) x) & width_mask(bits))
                : sub && strcmp(c.op[1], a.op[1]) == 0) {
            item_set(&out->it[i], "sub %s, %s", a.op[0], a.op[1]);
            delete_item(out, k);
            return true;
        }
    }
    FAIL("no SUB of the compared operands");
}

// cmovcc b, a ; mov a, b -> cmovncc a, b.
static bool rw_cmov_mov(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins a, m;
    ins_parse(itext(v, i), &a);
    int code = strncmp(a.mn, "cmov", 4) == 0 ? cc_code(a.mn + 4) : -1;
    int j = next_insn(v, i);
    if (code < 0 || a.nop != 2 || j < 0) {
        FAIL("not CMOVcc then an instruction");
    }
    ins_parse(itext(v, j), &m);
    if (strcmp(m.mn, "mov") != 0 || strcmp(m.op[0], a.op[1]) != 0 ||
        strcmp(m.op[1], a.op[0]) != 0) {
        FAIL("`%s` is not the copy back", itext(v, j));
    }
    item_set(&out->it[i], "cmov%s %s, %s", CC[code ^ 1], a.op[1], a.op[0]);
    delete_item(out, j);
    return true;
}

// shr r64, k ; movzx r, r8/r16 (or and r, mask) -> shr r32, k.
static bool rw_shr_ext(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a, e;
    ins_parse(itext(v, i), &a);
    int r, bits, j = next_insn(v, i);
    if (strcmp(a.mn, "shr") != 0 || a.nop != 2 || !reg_op(a.op[0], &r, &bits) ||
        bits != 64 || j < 0) {
        FAIL("not SHR r64, k then an instruction");
    }
    ins_parse(itext(v, j), &e);
    int er, ebits;
    if ((strcmp(e.mn, "movzx") != 0 && strcmp(e.mn, "and") != 0) ||
        !reg_op(e.op[0], &er, &ebits) || er != r) {
        FAIL("`%s` is not an extension of the shifted register", itext(v, j));
    }
    item_set(&out->it[i], "shr %s, %s", gpr(r, 32), a.op[1]);
    delete_item(out, j);
    return true;
}

// and r8, imm ; movzx r32, r8 -> and r32, imm.
static bool rw_and_movzx(const struct view *v, int i, struct prog *out,
                         char *why, size_t whylen)
{
    struct ins a, e;
    ins_parse(itext(v, i), &a);
    int r, bits, j = next_insn(v, i);
    int64_t x;
    if (strcmp(a.mn, "and") != 0 || a.nop != 2 || !reg_op(a.op[0], &r, &bits) ||
        bits != 8 || !imm_parse(a.op[1], &x) || j < 0) {
        FAIL("not AND r8, imm then an instruction");
    }
    ins_parse(itext(v, j), &e);
    int er, ebits;
    if (strcmp(e.mn, "movzx") != 0 || !reg_op(e.op[0], &er, &ebits) ||
        er != r) {
        FAIL("`%s` is not an extension of the masked register", itext(v, j));
    }
    item_set(&out->it[i], "and %s, %" PRIu64, gpr(r, 32),
             (uint64_t) x & 0xff);
    delete_item(out, j);
    return true;
}

// jcc L1 ; jcc L2 on one condition -> jcc L1: the second goes.
static bool rw_repeated_jcc(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins a, b;
    int h = prev_insn(v, i);
    ins_parse(itext(v, i), &b);
    if (b.mn[0] != 'j' || strcmp(b.mn, "jmp") == 0 || h < 0) {
        FAIL("not a conditional branch after an instruction");
    }
    ins_parse(itext(v, h), &a);
    if (a.mn[0] != 'j' || strcmp(a.mn, "jmp") == 0) {
        FAIL("`%s` is not a conditional branch", itext(v, h));
    }
    delete_item(out, i);
    return true;
}

// set{b,ae} r8 ; [movzx g, r8] ; add/sub x, g -> adc/sbb x, 0 or -1.
static bool rw_setcc_add_carry(const struct view *v, int i, struct prog *out,
                               char *why, size_t whylen)
{
    struct ins sc, a;
    ins_parse(itext(v, i), &sc);
    bool ae;
    if (strcmp(sc.mn, "setb") == 0 || strcmp(sc.mn, "setc") == 0 ||
        strcmp(sc.mn, "setnae") == 0) {
        ae = false;
    } else if (strcmp(sc.mn, "setae") == 0 || strcmp(sc.mn, "setnc") == 0 ||
               strcmp(sc.mn, "setnb") == 0) {
        ae = true;
    } else {
        FAIL("not SETB or SETAE");
    }
    int j = next_insn(v, i), k = j;
    if (j < 0) {
        FAIL("nothing after the SETcc");
    }
    ins_parse(itext(v, j), &a);
    if (strcmp(a.mn, "movzx") == 0) {
        k = next_insn(v, j);
        if (k < 0) {
            FAIL("nothing after the MOVZX");
        }
        ins_parse(itext(v, k), &a);
    }
    bool add = strcmp(a.mn, "add") == 0;
    if ((!add && strcmp(a.mn, "sub") != 0) || a.nop != 2) {
        FAIL("`%s` is not an ADD or SUB", itext(v, k));
    }
    // ADD of CF is ADC 0, SUB of it SBB 0; ADD of 1 - CF is SBB -1, SUB of
    // it ADC -1.
    item_set(&out->it[k], "%s %s, %d", add != ae ? "adc" : "sbb", a.op[0],
             ae ? -1 : 0);
    delete_item(out, i);
    if (j != k) {
        delete_item(out, j);
    }
    return true;
}

// mov a, b ; and a, X -> test b, X (test X, b for a memory X).
static bool rw_mov_and_test(const struct view *v, int i, struct prog *out,
                            char *why, size_t whylen)
{
    struct ins m, a;
    ins_parse(itext(v, i), &m);
    int j = next_insn(v, i);
    if (strcmp(m.mn, "mov") != 0 || m.nop != 2 || j < 0) {
        FAIL("not MOV then an instruction");
    }
    ins_parse(itext(v, j), &a);
    if (strcmp(a.mn, "and") != 0 || a.nop != 2 ||
        strcmp(a.op[0], m.op[0]) != 0) {
        FAIL("`%s` is not an AND of the copy", itext(v, j));
    }
    if (strstr(a.op[1], "ptr") != NULL) {
        item_set(&out->it[j], "test %s, %s", a.op[1], m.op[1]);
    } else {
        item_set(&out->it[j], "test %s, %s", m.op[1], a.op[1]);
    }
    delete_item(out, i);
    return true;
}

// [mov c, a ;] add a, X ; ... ; cmp a, X (or cmp X, a): the CMP goes, and
// for the reversed compare its A/BE readers become B/AE.
static bool rw_add_cmp(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a;
    ins_parse(itext(v, i), &a);
    if (strcmp(a.mn, "cmp") != 0 || a.nop != 2) {
        FAIL("not CMP x, y");
    }
    // The ADD the compare follows says which side the sum is on.
    int reverse = -1;
    int k = i;
    for (int step = 0; step < 10 && reverse < 0; ++step) {
        k = prev_insn(v, k);
        if (k < 0) {
            break;
        }
        struct ins d;
        ins_parse(itext(v, k), &d);
        if (strcmp(d.mn, "add") == 0 && d.nop == 2) {
            reverse = strcmp(d.op[0], a.op[1]) == 0 ? 1
                    : strcmp(d.op[0], a.op[0]) == 0 ? 0 : -1;
        }
    }
    if (reverse < 0) {
        FAIL("no ADD to either operand before the CMP");
    }
    static const int REVERSE[16] = {-1, -1, -1, -1, -1, -1, 3, 2,
                                    -1, -1, -1, -1, -1, -1, -1, -1};
    for (int j = next_insn(v, i); reverse && j >= 0; j = next_insn(v, j)) {
        const xed_decoded_inst_t *d = &v->dec[j];
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(d);
        xed_category_enum_t cat = xed_decoded_inst_get_category(d);
        if (fi != NULL && xed_simple_flag_get_read_flag_set(fi)->flat != 0) {
            struct ins c;
            ins_parse(itext(v, j), &c);
            const char *pre = strncmp(c.mn, "cmov", 4) == 0 ? "cmov"
                            : strncmp(c.mn, "set", 3) == 0  ? "set"
                            : c.mn[0] == 'j'                ? "j"
                                                            : NULL;
            int code = pre != NULL ? cc_code(c.mn + strlen(pre)) : -1;
            if (code < 0 || REVERSE[code] < 0) {
                FAIL("`%s` reads flags the ADD cannot answer", c.mn);
            }
            const char *t = itext(v, j), *at = strstr(t, c.mn);
            if (at == NULL) {
                FAIL("`%s` not found in its own text", c.mn);
            }
            item_set(&out->it[j], "%.*s%s%s%s", (int) (at - t), t, pre,
                     CC[REVERSE[code]], at + strlen(c.mn));
            if (cat == XED_CATEGORY_COND_BR) {
                break;
            }
            continue;
        }
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
            (fi != NULL &&
             xed_simple_flag_get_written_flag_set(fi)->flat != 0)) {
            break;
        }
    }
    delete_item(out, i);
    return true;
}

// mov m, 1 ; shl m, cl (or shlx k, m, n) ; [not k ;] or/xor/and/andn x, k
// -> bts/btc/btr x, rcx (or n).
static bool rw_bts(const struct view *v, int i, struct prog *out,
                   char *why, size_t whylen)
{
    struct ins m, s, o;
    ins_parse(itext(v, i), &m);
    int j = next_insn(v, i);
    if (strcmp(m.mn, "mov") != 0 || j < 0) {
        FAIL("not MOV then an instruction");
    }
    ins_parse(itext(v, j), &s);
    int c = next_insn(v, j);
    if (c < 0) {
        FAIL("no consumer");
    }
    ins_parse(itext(v, c), &o);
    int not_at = -1;
    if (strcmp(o.mn, "not") == 0) {
        not_at = c;
        c = next_insn(v, c);
        if (c < 0) {
            FAIL("no consumer after the NOT");
        }
        ins_parse(itext(v, c), &o);
    }
    int xn, bits;
    if (o.nop < 2 || !reg_op(o.op[0], &xn, &bits)) {
        FAIL("`%s` is not a register consumer", itext(v, c));
    }
    const char *bt = strcmp(o.mn, "or") == 0 ? "bts"
                   : strcmp(o.mn, "xor") == 0 ? "btc"
                   : strcmp(o.mn, "and") == 0 && not_at >= 0 ? "btr"
                   : strcmp(o.mn, "andn") == 0 ? "btr"
                                               : NULL;
    if (bt == NULL) {
        FAIL("`%s` is not OR, XOR, NOT+AND or ANDN", itext(v, c));
    }
    int nn, nbits;
    if (strcmp(s.mn, "shl") == 0) {
        nn = 1;
    } else if (strcmp(s.mn, "shlx") != 0 || !reg_op(s.op[2], &nn, &nbits)) {
        FAIL("`%s` is not SHL by CL or SHLX", itext(v, j));
    }
    item_set(&out->it[c], "%s %s, %s", bt, o.op[0], gpr(nn, bits));
    delete_item(out, i);
    delete_item(out, j);
    if (not_at >= 0) {
        delete_item(out, not_at);
    }
    return true;
}

// mov a, c ; sub a, X ; ... ; cmp c, X: the CMP goes.
static bool rw_sub_cmp(const struct view *v, int i, struct prog *out,
                       char *why, size_t whylen)
{
    struct ins a;
    ins_parse(itext(v, i), &a);
    if (strcmp(a.mn, "cmp") != 0 || a.nop != 2) {
        FAIL("not CMP");
    }
    delete_item(out, i);
    return true;
}

static bool rw_neg_fold(const struct view *v, int i, struct prog *out,
                        char *why, size_t whylen)
{
    struct ins a, b;
    ins_parse(itext(v, i), &a);
    int r, bits;
    if (strcmp(a.mn, "neg") != 0 || !reg_op(a.op[0], &r, &bits)) {
        FAIL("not NEG reg");
    }
    int j = next_insn(v, i);
    if (j < 0) {
        FAIL("no ADD/SUB");
    }
    ins_parse(itext(v, j), &b);
    if (b.nop != 2 || strcmp(b.op[1], a.op[0]) != 0) {
        FAIL("`%s` does not take the negated register as its source",
             itext(v, j));
    }
    if (strcmp(b.mn, "add") == 0) {
        item_set(&out->it[j], "sub %s, %s", b.op[0], b.op[1]);
    } else if (strcmp(b.mn, "sub") == 0) {
        item_set(&out->it[j], "add %s, %s", b.op[0], b.op[1]);
    } else {
        FAIL("not ADD/SUB");
    }
    delete_item(out, i);
    return true;
}

// ---------------------------------------------------------------- table ---

struct kind {
    const char *name;
    rewrite_fn fn;
    enum mode family;
};

static const struct kind KINDS[] = {
    {"dead compare", rw_delete_compare, MODE_FLAGS},
    {"suboptimal MOV zero", rw_mov_zero, MODE_FLAGS},
    {"oversized MOV encoding", rw_imm_short, MODE_ENCODE},
    {"oversized immediate", rw_imm_short, MODE_ENCODE},
    {"oversized TEST immediate", rw_test_imm8, MODE_FLAGS},
    {"oversized TEST memory immediate", rw_test_mem_byte, MODE_FLAGS},
    {"oversized AND mask", rw_and_mask, MODE_FLAGS},
    {"suboptimal AND immediate", rw_and_imm_movzx, MODE_FLAGS},
    {"redundant AND immediate", rw_and_minus_one, MODE_FLAGS},
    {"suboptimal AND zero", rw_and_zero, MODE_FLAGS},
    {"suboptimal XOR immediate", rw_xor_not, MODE_FLAGS},
    {"redundant ADD/SUB zero", rw_add_sub_zero, MODE_FLAGS},
    {"redundant OR/XOR zero", rw_or_xor_zero, MODE_FLAGS},
    {"oversized ADD/SUB one", rw_inc_dec, MODE_FLAGS},
    {"oversized ADD/SUB 128", rw_add_sub_128, MODE_FLAGS},
    {"oversized AND/OR/XOR immediate", rw_logic_narrow, MODE_FLAGS},
    {"suboptimal CMP zero", rw_cmp_zero, MODE_FLAGS},
    {"redundant TEST immediate", rw_test_minus_one, MODE_FLAGS},
    {"suboptimal OR/AND reg, reg", rw_or_and_self, MODE_FLAGS},
    {"suboptimal SUB reg, reg", rw_sub_self, MODE_FLAGS},
    {"redundant MOV reg, reg", rw_mov_self, MODE_FLAGS},
    {"redundant CMOVcc reg, reg", rw_mov_self, MODE_FLAGS},
    {"redundant shift/rotate by zero", rw_shift_zero, MODE_FLAGS},
    {"branch to the next instruction", rw_branch_next, MODE_FLAGS},
    {"suboptimal SHL one", rw_shl_one, MODE_FLAGS},
    {"suboptimal IMUL constant", rw_imul, MODE_FLAGS},
    {"suboptimal LEA", rw_lea, MODE_FOLD},
    {"oversized LEA width", rw_lea_width, MODE_FOLD},
    {"unneeded MOVSXD", rw_movsx_implicit, MODE_FLAGS},
    {"unneeded MOVSX", rw_movsx_implicit, MODE_FLAGS},
    {"suboptimal lane-0 extract", rw_lane0, MODE_FOLD},
    {"suboptimal SSE MOV opcode", rw_sse_mov, MODE_FOLD},
    {"suboptimal SSE zero idiom", rw_sse_zero, MODE_FOLD},
    {"redundant TEST after flags", rw_delete_test, MODE_FLAGS},
    {"redundant TEST after shift", rw_delete_test, MODE_FLAGS},
    {"split compare/branch pair", rw_split_pair, MODE_FLAGS},
    {"oversized CMP after SHR", rw_shr_sar, MODE_FLAGS},
    {"constant condition after zeroing", rw_const_condition, MODE_FLAGS},
    {"constant condition after immediate", rw_const_condition, MODE_FLAGS},
    {"suboptimal CMP one", rw_cmp_one, MODE_FLAGS},
    {"oversized CMP 128", rw_cmp_128, MODE_FLAGS},
    {"CMP foldable into SUB", rw_cmp_sub, MODE_FLAGS},
    {"redundant CMP after SUB", rw_sub_cmp, MODE_FLAGS},
    {"missing BTS/BTR/BTC", rw_bts, MODE_FLAGS},
    {"redundant CMP after ADD", rw_add_cmp, MODE_FLAGS},
    {"MOV+AND foldable to TEST", rw_mov_and_test, MODE_FLAGS},
    {"CMOV+MOV foldable", rw_cmov_mov, MODE_FLAGS},
    {"SHR+zero-extension foldable", rw_shr_ext, MODE_FLAGS},
    {"AND+MOVZX foldable", rw_and_movzx, MODE_FLAGS},
    {"repeated conditional branch", rw_repeated_jcc, MODE_FLAGS},
    {"SETcc+ADD foldable to ADC/SBB", rw_setcc_add_carry, MODE_FLAGS},
    {"suboptimal BE/A compare", rw_cmov_be, MODE_FLAGS},
    {"redundant TEST after SETcc", rw_setcc_test, MODE_FLAGS},
    {"suboptimal SETcc inversion", rw_setcc_xor, MODE_FLAGS},
    {"missing ANDN", rw_andn, MODE_FOLD},
    {"missing BLSR", rw_blsr, MODE_FOLD},
    {"missing BLSMSK", rw_blsmsk, MODE_FOLD},
    {"missing BLSI", rw_blsi, MODE_FOLD},
    {"missing MOVBE", rw_movbe, MODE_FOLD},
    {"missing MULX", rw_mulx, MODE_FOLD},
    {"unneeded REX prefix", rw_drop_rex, MODE_ENCODE},
    {"unneeded SIB byte", rw_drop_sib, MODE_ENCODE},
    {"unneeded zero displacement", rw_drop_zero_disp, MODE_ENCODE},
    {"oversized displacement", rw_disp8, MODE_ENCODE},
    {"oversized branch displacement", rw_branch_rel8, MODE_ENCODE},
    {"oversized XCHG encoding", rw_xchg_acc, MODE_ENCODE},
    {"unneeded explicit register", rw_implicit_reg, MODE_ENCODE},
    {"unneeded explicit immediate", rw_implicit_imm, MODE_ENCODE},
    {"unneeded LOCK prefix", rw_drop_lock, MODE_ENCODE},
    {"unneeded REP prefix on RET", rw_drop_rep, MODE_ENCODE},
    {"oversized VEX encoding", rw_vex2, MODE_ENCODE},
    {"oversized EVEX encoding", rw_evex_to_vex, MODE_ENCODE},
    {"oversized VEX displacement", rw_vex_to_evex, MODE_ENCODE},
    {"suboptimal VEX operand order", rw_vex_order, MODE_ENCODE},
    {"suboptimal VPERMILPS", rw_vpermil_shufps, MODE_ENCODE},
    {"CAS loop foldable into LOCK op", rw_cas_loop, MODE_FOLD},
    {"shift pair foldable into extend", rw_shift_pair, MODE_FLAGS},
    {"NEG foldable into ADD/SUB", rw_neg_fold, MODE_FLAGS},
    {"redundant zero-extension", rw_delete_ext, MODE_FLAGS},
    {"redundant re-extension", rw_delete_ext, MODE_FLAGS},
    {"redundant MOV constant", rw_delete_mov_imm, MODE_FOLD},
    {"rematerialized constant", rw_remat, MODE_FOLD},
    {"redundant bit-scan default", rw_delete_mov_imm, MODE_FOLD},
    {"MOV constant foldable", rw_mov_const_fold, MODE_FOLD},
    {"LEA foldable into memory", rw_lea_into_mem, MODE_FOLD},
    {"ADD foldable into memory", rw_add_into_mem, MODE_FOLD},
    {"ADD foldable into LEA", rw_add_into_lea, MODE_FOLD},
    {"MOV+ADD foldable to LEA", rw_mov_add_lea, MODE_FOLD},
    {"MOV copy foldable", rw_mov_copy_fold, MODE_FOLD},
    {"load foldable into ALU", rw_load_alu, MODE_FOLD},
    {"load foldable into compare", rw_load_cmp, MODE_FOLD},
    {"load foldable into extend", rw_load_ext, MODE_FOLD},
    {"load foldable into vector op", rw_load_vecop, MODE_FOLD},
    {"load foldable into commuted vector op", rw_load_vecop_commuted,
     MODE_FOLD},
    {"load foldable into vector transfer", rw_load_vec_transfer, MODE_FOLD},
    {"merging narrow move", rw_narrow_move, MODE_FOLD},
    {"MOVZX/MOVSX to 16-bit register", rw_extend_r16, MODE_FOLD},
    {"missing SHLX/SHRX/SARX", rw_shlx, MODE_FOLD},
    {"missing POPCNT dependency break", rw_insert_xor, MODE_FOLD},
    {"missing BSF/BSR dependency break", rw_insert_xor, MODE_FOLD},
    {"redundant reload", rw_frame_forward, MODE_FRAME},
    {"load of a just-stored value", rw_frame_forward, MODE_FRAME},
    {"load of a value the register still holds", rw_delete_frame_load,
     MODE_FRAME},
    {"store of a value the slot already holds", rw_delete_frame_store,
     MODE_FRAME},
    {"dead store to a frame slot", rw_delete_frame_store, MODE_FRAME},
    {"bit-cast routed through a frame slot", rw_frame_bitcast, MODE_FRAME},
};
#define NKINDS ((int) (sizeof(KINDS) / sizeof(KINDS[0])))

static int kind_of(const char *name)
{
    for (int k = 0; k < NKINDS; ++k) {
        if (strcmp(KINDS[k].name, name) == 0) {
            return k;
        }
    }
    return -1;
}

// ---------------------------------------------------------------- stats ---

struct stat_row {
    const char *name;
    long findings, run, mismatches, not_applied, harness, unmapped;
    long control_tried, control_changed;
    long outside;       // rewrites that edit outside the reported window
};

#define MAXNAMES 160
static struct stat_row stats[MAXNAMES];
static int nstats;

static struct stat_row *stat_for(const char *name)
{
    for (int k = 0; k < nstats; ++k) {
        if (strcmp(stats[k].name, name) == 0) {
            return &stats[k];
        }
    }
    assert(nstats < MAXNAMES);
    stats[nstats].name = name;
    return &stats[nstats++];
}

// ------------------------------------------------------------ execution ---

// Where the programs run. The body can leave a pointer into the state
// block (R14, R15) or its stack (RSP, RBP) in a register, so both sit at
// fixed addresses: an outcome then cannot turn on where ASLR put them, and
// a failure replays anywhere. Each sits in its own mapping between
// PROT_NONE guard pages, and the code runs from a view of a memfd that is
// not writable, so a stray store -- which the control arm makes on purpose,
// applying rewrites x86lint refused -- faults and is counted, rather than
// landing in rwfuzz's own globals, its C stack or the code it is running.
// The three are 3 GB and 1.25 GB apart, off the 2 GB and 4 GB multiples
// the edge values move a register by.
#ifndef STATE_ADDR   // overridable for a sanitizer build, whose shadow
                     // memory claims this range
#define STATE_ADDR 0x10040000000ull
#endif
// The state block's address truncated to 32 bits. The fold plants form some
// pointers with a 32-bit LEA or ADD, which truncates them; a decoy page
// there, filled with other bytes, lets the original run and makes a rewrite
// that drops the truncation read different data. In low memory the
// truncation would change nothing, and such a rewrite would pass.
#define DECOY_ADDR (STATE_ADDR & 0xffffffffull)
#define STACK_ADDR (STATE_ADDR + 0x50000000ull)
#define CODE_ADDR (STATE_ADDR - 0xC0000000ull)
#define PAGE 4096
#define STACK_SIZE (16 * PAGE)
#define EXEC_SIZE (1 << 16)

static sigjmp_buf run_jmp;
static volatile sig_atomic_t in_run;
// The program being analysed or run, for a fault outside a run.
static volatile long current_program = -1;

static void on_signal(int sig)
{
    if (in_run) {
        in_run = 0;
        siglongjmp(run_jmp, sig);
    }
    char msg[96];
    int n = snprintf(msg, sizeof(msg),
                     "rwfuzz: signal %d outside a run, at program %ld\n", sig,
                     (long) current_program);
    if (write(2, msg, (size_t) n) < 0) {
        // nothing more to do
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static uint8_t *exec_code;     // the executable view, at CODE_ADDR
static uint8_t *exec_code_w;   // the writable view of the same pages
static struct rstate *exec_state;
static uint8_t *exec_decoy;
static uint8_t *exec_stack_top;

// rwfuzz_enter(fn, state, stack_top): run fn(state) on the given stack.
// The C side's callee-saved registers and stack pointer are kept here
// rather than on the program's stack, where a stray store could reach them,
// and they are cleared first: the prologue pushes them just above its frame,
// and a body that read one back could hand a control rewrite a base into
// rwfuzz's own memory.
static uint64_t enter_saved[7] __attribute__((used));
void rwfuzz_enter(void *fn, struct rstate *st, void *stack_top);
__asm__(
    "\t.text\n"
    "\t.globl rwfuzz_enter\n"
    "\t.type rwfuzz_enter, @function\n"
    "rwfuzz_enter:\n"
    "\tmovq %rbx, enter_saved+0(%rip)\n"
    "\tmovq %rbp, enter_saved+8(%rip)\n"
    "\tmovq %r12, enter_saved+16(%rip)\n"
    "\tmovq %r13, enter_saved+24(%rip)\n"
    "\tmovq %r14, enter_saved+32(%rip)\n"
    "\tmovq %r15, enter_saved+40(%rip)\n"
    "\tmovq %rsp, enter_saved+48(%rip)\n"
    "\tmovq %rdx, %rsp\n"
    // The prologue pushes the callee-saved registers just above its frame;
    // let them hold nothing of the C side's.
    "\txorl %ebx, %ebx\n"
    "\txorl %ebp, %ebp\n"
    "\txorl %r12d, %r12d\n"
    "\txorl %r13d, %r13d\n"
    "\txorl %r14d, %r14d\n"
    "\txorl %r15d, %r15d\n"
    "\tmovq %rdi, %rax\n"
    "\tmovq %rsi, %rdi\n"
    "\tcall *%rax\n"
    "\tmovq enter_saved+0(%rip), %rbx\n"
    "\tmovq enter_saved+8(%rip), %rbp\n"
    "\tmovq enter_saved+16(%rip), %r12\n"
    "\tmovq enter_saved+24(%rip), %r13\n"
    "\tmovq enter_saved+32(%rip), %r14\n"
    "\tmovq enter_saved+40(%rip), %r15\n"
    "\tmovq enter_saved+48(%rip), %rsp\n"
    "\tret\n"
    "\t.size rwfuzz_enter, .-rwfuzz_enter\n");

// Map `size` bytes at `addr` between two PROT_NONE guard pages.
static void *map_guarded(uint64_t addr, size_t size)
{
    size_t total = size + 2 * PAGE;
    uint8_t *base = mmap((void *) (uintptr_t) (addr - PAGE), total, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
                         0);
    if (base == MAP_FAILED || base != (uint8_t *) (uintptr_t) (addr - PAGE) ||
        mprotect(base + PAGE, size, PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "rwfuzz: cannot map %#" PRIx64 ": %s\n", addr,
                strerror(errno));
        exit(2);
    }
    return base + PAGE;
}

static void init_exec(void)
{
    size_t state_pages = (offsetof(struct rstate, decoy) + PAGE - 1) &
                         ~(size_t) (PAGE - 1);
    exec_state = map_guarded(STATE_ADDR, state_pages);
    exec_decoy = map_guarded(DECOY_ADDR, state_pages);
    exec_stack_top = (uint8_t *) map_guarded(STACK_ADDR, STACK_SIZE) +
                     STACK_SIZE;
    int fd = memfd_create("rwfuzz-code", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, EXEC_SIZE) != 0) {
        perror("rwfuzz: memfd_create");
        exit(2);
    }
    exec_code_w = mmap(NULL, EXEC_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
                       fd, 0);
    uint8_t *guard = mmap((void *) (uintptr_t) (CODE_ADDR - PAGE),
                          EXEC_SIZE + 2 * PAGE, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                          -1, 0);
    exec_code = guard == MAP_FAILED ? MAP_FAILED :
        mmap(guard + PAGE, EXEC_SIZE, PROT_READ | PROT_EXEC,
             MAP_SHARED | MAP_FIXED, fd, 0);
    if (exec_code_w == MAP_FAILED || exec_code == MAP_FAILED ||
        exec_code != (uint8_t *) (uintptr_t) CODE_ADDR) {
        perror("rwfuzz: mapping the code");
        exit(2);
    }
    close(fd);
}

static int run_code(const struct code *c, struct rstate *st)
{
    if (c->size > EXEC_SIZE) {
        return -1;
    }
    memcpy(exec_code_w, c->bytes, c->size);
    size_t mapped = offsetof(struct rstate, decoy);
    memcpy(exec_state, st, mapped);
    for (size_t k = 0; k < mapped; ++k) {
        exec_decoy[k] = ((const uint8_t *) st)[k] ^ 0xa5;
    }
    int sig = sigsetjmp(run_jmp, 1);
    if (sig == 0) {
        in_run = 1;
        alarm(2);
        rwfuzz_enter(exec_code, exec_state, exec_stack_top);
        alarm(0);
        in_run = 0;
    }
    alarm(0);
    memcpy(st, exec_state, mapped);
    memcpy(st->decoy, exec_decoy + offsetof(struct rstate, scratch),
           SCRATCH_SIZE);
    return sig;
}

static void init_signals(void)
{
    static uint8_t altstack[1 << 16];
    stack_t ss = {.ss_sp = altstack, .ss_size = sizeof(altstack)};
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGALRM,
                  SIGABRT};
    for (size_t k = 0; k < sizeof(sigs) / sizeof(sigs[0]); ++k) {
        sigaction(sigs[k], &sa, NULL);
    }
}

static void random_state(struct rstate *st, uint64_t *s)
{
    memset(st, 0, sizeof(*st));
    for (int k = 0; k < 16; ++k) {
        st->in_gpr[k] = edge_value(s);
        st->stub[k] = edge_value(s);
    }
    for (int x = 0; x < 8; ++x) {
        for (int b = 0; b < 16; b += 8) {
            uint64_t q = edge_value(s);
            memcpy(&st->in_xmm[x][b], &q, 8);
        }
    }
    st->in_flags = 0x2 | (rng_next(s) & FL_ARITH);
    for (int k = 0; k < FRAME_SIZE; k += 8) {
        uint64_t q = edge_value(s);
        memcpy(&st->frame[k], &q, 8);
    }
    for (int k = 0; k < SCRATCH_SIZE; k += 8) {
        uint64_t q = edge_value(s);
        memcpy(&st->scratch[k], &q, 8);
    }
}

// What differs between two final states, or NULL.
static const char *state_diff(const struct rstate *a, const struct rstate *b,
                              uint32_t flag_mask, char *buf, size_t n)
{
    for (int k = 0; k < NBODY; ++k) {
        int r = BODY[k];
        if (a->out_gpr[r] != b->out_gpr[r]) {
            snprintf(buf, n, "%s: %#" PRIx64 " vs %#" PRIx64, gpr(r, 64),
                     a->out_gpr[r], b->out_gpr[r]);
            return buf;
        }
    }
    for (int x = 0; x < 8; ++x) {
        if (memcmp(a->out_xmm[x], b->out_xmm[x], 16) != 0) {
            uint64_t a0, a1, b0, b1;
            memcpy(&a0, a->out_xmm[x], 8);
            memcpy(&a1, a->out_xmm[x] + 8, 8);
            memcpy(&b0, b->out_xmm[x], 8);
            memcpy(&b1, b->out_xmm[x] + 8, 8);
            snprintf(buf, n, "xmm%d: %016" PRIx64 "%016" PRIx64 " vs %016"
                     PRIx64 "%016" PRIx64, x, a1, a0, b1, b0);
            return buf;
        }
    }
    if (((a->out_flags ^ b->out_flags) & flag_mask) != 0) {
        snprintf(buf, n, "flags: %#" PRIx64 " vs %#" PRIx64 " (compared %#x)",
                 a->out_flags & FL_ARITH, b->out_flags & FL_ARITH, flag_mask);
        return buf;
    }
    for (int k = 0; k < SCRATCH_SIZE; ++k) {
        if (a->scratch[k] != b->scratch[k]) {
            snprintf(buf, n, "scratch byte %d: %#x vs %#x", k, a->scratch[k],
                     b->scratch[k]);
            return buf;
        }
        if (a->decoy[k] != b->decoy[k]) {
            snprintf(buf, n, "decoy scratch byte %d: %#x vs %#x", k,
                     a->decoy[k], b->decoy[k]);
            return buf;
        }
    }
    return NULL;
}

// ------------------------------------------------------------------ main ---

struct finding_rec {
    const char *name;
    uint64_t off;
    int npartners;
    uint64_t partners[X86LINT_MAX_PARTNERS];
};

struct finding_list {
    struct finding_rec f[512];
    int n;
};

static void on_finding(void *ctx, const char *name, uint64_t vaddr,
                       const xed_decoded_inst_t *xedd, const uint8_t *bytes,
                       const uint64_t *partners, size_t npartners)
{
    (void) xedd;
    (void) bytes;
    struct finding_list *l = ctx;
    if (l->n < (int) (sizeof(l->f) / sizeof(l->f[0]))) {
        l->f[l->n].name = name;
        l->f[l->n].off = vaddr;
        l->f[l->n].npartners = (int) npartners;
        memcpy(l->f[l->n].partners, partners,
               npartners * sizeof(partners[0]));
        ++l->n;
    }
}

// The window check: every instruction of p that the rewrite q deletes or
// re-spells must be the finding's own (at `at`) or one of its partners --
// x86lint's claim about which instructions its row names, held against the
// rewriter's reading of the same row. A longest common subsequence of the
// two item lists, by text, says which of p's items survive unchanged; an
// item the rewrite merely moves (the split compare/branch pair's) shows as
// deleted and inserted, and so is held to the window too. Where identical
// lines make the alignment ambiguous -- `mov rax, 0` twice, one re-spelled
// -- an item counts as edited only if no longest alignment keeps it.
// Returns the first offending item, or -1.
static int outside_window(const struct prog *p, const struct code *c,
                          const struct prog *q, const struct finding_rec *f)
{
    // fw[i][j]: the LCS of p's first i items and q's first j; bw[i][j]: of
    // p from i and q from j.
    static short fw[MAXITEMS + 1][MAXITEMS + 1];
    static short bw[MAXITEMS + 1][MAXITEMS + 1];
    for (int i = 0; i <= p->n; ++i) {
        for (int j = 0; j <= q->n; ++j) {
            if (i == 0 || j == 0) {
                fw[i][j] = 0;
            } else if (strcmp(p->it[i - 1].text, q->it[j - 1].text) == 0) {
                fw[i][j] = (short) (fw[i - 1][j - 1] + 1);
            } else {
                fw[i][j] = fw[i - 1][j] > fw[i][j - 1] ? fw[i - 1][j]
                                                       : fw[i][j - 1];
            }
        }
    }
    for (int i = p->n; i >= 0; --i) {
        for (int j = q->n; j >= 0; --j) {
            if (i == p->n || j == q->n) {
                bw[i][j] = 0;
            } else if (strcmp(p->it[i].text, q->it[j].text) == 0) {
                bw[i][j] = (short) (bw[i + 1][j + 1] + 1);
            } else {
                bw[i][j] = bw[i + 1][j] > bw[i][j + 1] ? bw[i + 1][j]
                                                       : bw[i][j + 1];
            }
        }
    }
    int total = bw[0][0];
    for (int i = 0; i < p->n; ++i) {
        if (c->len[i] == 0) {
            continue;
        }
        bool kept = false;
        for (int j = 0; j < q->n && !kept; ++j) {
            kept = strcmp(p->it[i].text, q->it[j].text) == 0 &&
                fw[i][j] + 1 + bw[i + 1][j + 1] == total;
        }
        if (kept) {
            continue;
        }
        bool named = c->off[i] == f->off;
        for (int k = 0; k < f->npartners && !named; ++k) {
            named = c->off[i] == f->partners[k];
        }
        if (!named) {
            return i;
        }
    }
    return -1;
}

struct variant {
    int prog;          // index in the batch
    int item;
    int kind;          // KINDS index
    const char *name;  // finding name
    bool control;
    struct prog *p;
};

// Does q change the prologue, epilogue or stub of p? Compares them in
// order, so an insertion into the body shifts nothing.
static bool touches_harness(const struct prog *p, const struct prog *q)
{
    int i = 0, j = 0;
    for (;;) {
        while (i < p->n && p->it[i].region == R_BODY) {
            ++i;
        }
        while (j < q->n && q->it[j].region == R_BODY) {
            ++j;
        }
        if (i >= p->n || j >= q->n) {
            return (i >= p->n) != (j >= q->n);
        }
        if (strcmp(p->it[i].text, q->it[j].text) != 0) {
            return true;
        }
        ++i;
        ++j;
    }
}

static void print_prog(const struct prog *p, int mark, const struct prog *q)
{
    for (int i = 0; i < p->n; ++i) {
        if (p->it[i].region != R_BODY) {
            continue;
        }
        if (p->it[i].label >= 0) {
            fprintf(rep, "    @%d:\n", p->it[i].label);
        }
        bool changed = q != NULL && strcmp(p->it[i].text, q->it[i].text) != 0;
        fprintf(rep, "  %s %-40s%s%s\n", i == mark ? ">>" : "  ",
                p->it[i].text[0] ? p->it[i].text : "(label)",
                changed ? "  =>  " : "",
                changed ? (q->it[i].text[0] ? q->it[i].text : "(deleted)")
                        : "");
    }
}

// The generator's seed for a program, and for each redraw of it.
static uint64_t prog_seed(uint64_t seed, long number, int round)
{
    return seed * 0x100000001b3ull + (uint64_t) number * 2 + 1 +
           (uint64_t) round * 0x9e3779b97f4a7c15ull;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: rwfuzz [-n PROGRAMS] [-s SEED] [-f NAME] [-k KINDS] "
            "[-t TARGET] [-j JOBS] MODE\n");
    fprintf(stderr, "modes:");
    for (int m = 0; m < NMODES; ++m) {
        fprintf(stderr, " %s", MODE_NAMES[m]);
    }
    fprintf(stderr, "\n");
}

#define BATCH 128
#define RUNS 4
#define CONTROLS_PER_PROG 3

// ---------------------------------------------------------------- batches ---

// A batch's counts beyond the per-kind rows.
struct totals {
    long programs, orig_faults, skipped_progs, undefined_progs, total_runs;
};
static struct totals tot;

static void batch_path(char *out, size_t n, const char *topdir, char kind,
                       long b)
{
    snprintf(out, n, "%s/%c%06ld.txt", topdir, kind, b);
}

static void begin_batch(const char *topdir, long b)
{
    char path[400];
    batch_path(path, sizeof(path), topdir, 'r', b);
    rep = fopen(path, "w");
    if (rep == NULL) {
        perror(path);
        exit(2);
    }
    memset(stats, 0, sizeof(stats));
    nstats = 0;
    memset(&tot, 0, sizeof(tot));
}

static void end_batch(const char *topdir, long b)
{
    fclose(rep);
    rep = stderr;
    char path[400];
    batch_path(path, sizeof(path), topdir, 's', b);
    FILE *f = fopen(path, "w");
    if (f == NULL) {
        perror(path);
        exit(2);
    }
    fprintf(f, "T %ld %ld %ld %ld %ld\n", tot.programs, tot.orig_faults,
            tot.skipped_progs, tot.undefined_progs, tot.total_runs);
    for (int k = 0; k < nstats; ++k) {
        const struct stat_row *r = &stats[k];
        fprintf(f, "S %ld %ld %ld %ld %ld %ld %ld %ld %ld %s\n", r->findings,
                r->run, r->mismatches, r->not_applied, r->harness,
                r->unmapped, r->control_tried, r->control_changed,
                r->outside, r->name);
    }
    fclose(f);
}

// Add batch b's tallies to the parent's, and print its reports while the
// run has printed fewer than REPORT_CAP of them.
#define REPORT_CAP 40
static void merge_batch(const char *topdir, long b, struct totals *all,
                        long *printed)
{
    char path[400], line[512];
    batch_path(path, sizeof(path), topdir, 'r', b);
    FILE *f = fopen(path, "r");
    bool printing = false;
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "MISMATCH ", 9) == 0 ||
            strncmp(line, "NOT APPLIED ", 12) == 0 ||
            strncmp(line, "OUTSIDE WINDOW ", 15) == 0 ||
            strncmp(line, "rwfuzz: ", 8) == 0) {
            printing = *printed < REPORT_CAP;
            if (printing) {
                ++*printed;
            }
        }
        if (printing) {
            fputs(line, stderr);
        }
    }
    if (f != NULL) {
        fclose(f);
    }
    batch_path(path, sizeof(path), topdir, 's', b);
    f = fopen(path, "r");
    if (f == NULL) {
        fprintf(stderr, "rwfuzz: batch %ld left no tallies\n", b);
        exit(2);
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        struct totals t;
        struct stat_row r;
        int name_at = 0;
        if (sscanf(line, "T %ld %ld %ld %ld %ld", &t.programs,
                   &t.orig_faults, &t.skipped_progs, &t.undefined_progs,
                   &t.total_runs) == 5) {
            all->programs += t.programs;
            all->orig_faults += t.orig_faults;
            all->skipped_progs += t.skipped_progs;
            all->undefined_progs += t.undefined_progs;
            all->total_runs += t.total_runs;
        } else if (sscanf(line, "S %ld %ld %ld %ld %ld %ld %ld %ld %ld %n",
                          &r.findings, &r.run, &r.mismatches,
                          &r.not_applied, &r.harness, &r.unmapped,
                          &r.control_tried, &r.control_changed, &r.outside,
                          &name_at) == 9 && name_at > 0) {
            line[strcspn(line, "\n")] = '\0';
            struct stat_row *row = stat_for(strdup(line + name_at));
            row->findings += r.findings;
            row->run += r.run;
            row->mismatches += r.mismatches;
            row->not_applied += r.not_applied;
            row->harness += r.harness;
            row->unmapped += r.unmapped;
            row->control_tried += r.control_tried;
            row->control_changed += r.control_changed;
            row->outside += r.outside;
        }
    }
    fclose(f);
}

// Process the batches this worker draws from the shared counter.
static void run_batches(long *next_batch, long nbatches, long nprogs,
                        uint64_t seed, enum mode mode, const char *only,
                        uint32_t extensions, enum x86lint_target target,
                        const char *topdir)
{
    struct prog *progs = malloc(sizeof(struct prog) * BATCH);
    struct prog **pp = malloc(sizeof(struct prog *) * BATCH);
    struct code *codes = calloc(BATCH, sizeof(struct code));
    bool *ok = malloc(BATCH);
    int *retry = malloc(sizeof(int) * BATCH);
    struct prog **rp = malloc(sizeof(struct prog *) * BATCH);
    struct code *rcodes = calloc(BATCH, sizeof(struct code));
    bool *rok = malloc(BATCH);

    long bi;
    while ((bi = __atomic_fetch_add(next_batch, 1, __ATOMIC_SEQ_CST)) <
           nbatches) {
        long base = bi * BATCH;
        int nb = (int) (nprogs - base < BATCH ? nprogs - base : BATCH);
        long printed = 0;
        begin_batch(topdir, bi);
        for (int k = 0; k < nb; ++k) {
            generate(&progs[k], prog_seed(seed, base + k, 0), mode);
            pp[k] = &progs[k];
        }
        assemble(pp, nb, codes, ok);
        // A program that reads a flag the SDM leaves undefined depends on
        // what this core computes there; draw another in its place.
        for (int round = 1; round <= 8; ++round) {
            int nt = 0;
            for (int k = 0; k < nb; ++k) {
                if (!ok[k]) {
                    continue;
                }
                struct view tv;
                view_build(&tv, &progs[k], &codes[k]);
                bool reads_undefined;
                flags_undefined_at_end(&tv, &reads_undefined);
                view_free(&tv);
                if (reads_undefined) {
                    code_free(&codes[k]);
                    generate(&progs[k], prog_seed(seed, base + k, round),
                             mode);
                    retry[nt++] = k;
                }
            }
            if (getenv("RWFUZZ_DEBUG") != NULL) {
                fprintf(stderr, "round %d: %d redrawn\n", round, nt);
            }
            if (nt == 0) {
                break;
            }
            for (int j = 0; j < nt; ++j) {
                rp[j] = &progs[retry[j]];
            }
            assemble(rp, nt, rcodes, rok);
            for (int j = 0; j < nt; ++j) {
                codes[retry[j]] = rcodes[j];
                ok[retry[j]] = rok[j];
            }
        }

        // Findings and their rewrites.
        int cap = nb * 64;
        struct variant *vars = calloc((size_t) cap, sizeof(*vars));
        int nv = 0;
        struct view *views = calloc((size_t) nb, sizeof(*views));
        uint32_t *flag_mask = calloc((size_t) nb, sizeof(uint32_t));
        for (int k = 0; k < nb; ++k) {
            current_program = base + k;
            if (!ok[k]) {
                fprintf(rep, "rwfuzz: program %ld did not assemble\n",
                        base + k);
                ++tot.skipped_progs;
                continue;
            }
            ++tot.programs;
            view_build(&views[k], &progs[k], &codes[k]);
            bool reads_undefined;
            flag_mask[k] = FL_COMPARED & ~flags_undefined_at_end(&views[k],
                &reads_undefined);
            if (reads_undefined) {
                ++tot.undefined_progs;
                ok[k] = false;
                --tot.programs;
                view_free(&views[k]);
                continue;
            }
            struct finding_list fl = {.n = 0};
            check_instructions(codes[k].bytes, codes[k].size, 0, false, NULL,
                               extensions, target, X86LINT_CLASS_REWRITE,
                               on_finding, &fl);
            bool *flagged = calloc((size_t) progs[k].n * NKINDS, 1);
            for (int f = 0; f < fl.n; ++f) {
                const char *name = fl.f[f].name;
                int kind = kind_of(name);
                if (only != NULL && strcmp(only, name) != 0) {
                    continue;
                }
                struct stat_row *st = stat_for(name);
                ++st->findings;
                int item = item_at_offset(&codes[k], fl.f[f].off);
                if (item < 0) {
                    ++st->unmapped;
                    continue;
                }
                if (kind >= 0) {
                    flagged[item * NKINDS + kind] = true;
                }
                if (progs[k].it[item].region != R_BODY) {
                    ++st->harness;
                    continue;
                }
                if (kind < 0) {
                    continue;   // no rewriter: counted, not run
                }
                struct prog *q = malloc(sizeof(*q));
                *q = progs[k];
                char why[160] = "";
                if (!KINDS[kind].fn(&views[k], item, q, why, sizeof(why))) {
                    ++st->not_applied;
                    if (printed < 20) {
                        fprintf(rep, "NOT APPLIED %s (program %ld, item "
                                "%d): %s\n", name, base + k, item, why);
                        print_prog(&progs[k], item, NULL);
                        ++printed;
                    }
                    free(q);
                    continue;
                }
                // A rewrite that touches the harness is left alone.
                if (touches_harness(&progs[k], q)) {
                    ++st->harness;
                    free(q);
                    continue;
                }
                int stray = outside_window(&progs[k], &codes[k], q,
                                           &fl.f[f]);
                if (stray >= 0) {
                    ++st->outside;
                    if (printed < 20) {
                        fprintf(rep, "OUTSIDE WINDOW %s (program %ld, item "
                                "%d): the rewrite edits item %d, which the "
                                "finding does not name\n", name, base + k,
                                item, stray);
                        print_prog(&progs[k], item, q);
                        ++printed;
                    }
                }
                if (nv < cap) {
                    vars[nv++] = (struct variant){k, item, kind, name, false,
                                                  q};
                } else {
                    free(q);
                }
            }
            // Controls: the mode's rewriters where x86lint was silent.
            uint64_t cs = seed ^
                          ((uint64_t) (base + k) * 0x9e3779b97f4a7c15ull);
            int made = 0;
            for (int tries = 0; tries < 40 && made < CONTROLS_PER_PROG;
                 ++tries) {
                int kind = (int) rnd(&cs, NKINDS);
                if (only != NULL && strcmp(only, KINDS[kind].name) != 0) {
                    continue;
                }
                if (mode != MODE_ALL && KINDS[kind].family != mode) {
                    continue;
                }
                int item = (int) rnd(&cs, (unsigned) progs[k].n);
                if (progs[k].it[item].region != R_BODY ||
                    codes[k].len[item] == 0 ||
                    flagged[item * NKINDS + kind]) {
                    continue;
                }
                struct prog *q = malloc(sizeof(*q));
                *q = progs[k];
                char why[160];
                if (!KINDS[kind].fn(&views[k], item, q, why, sizeof(why)) ||
                    nv >= cap) {
                    free(q);
                    continue;
                }
                if (touches_harness(&progs[k], q)) {
                    free(q);
                    continue;
                }
                vars[nv++] = (struct variant){k, item, kind, KINDS[kind].name,
                                              true, q};
                ++made;
            }
            free(flagged);
        }

        // Assemble the rewrites.
        struct prog **vp = malloc(sizeof(struct prog *) * (size_t) (nv + 1));
        struct code *vcodes = calloc((size_t) nv + 1, sizeof(struct code));
        bool *vok = malloc((size_t) nv + 1);
        for (int k = 0; k < nv; ++k) {
            vp[k] = vars[k].p;
        }
        if (nv > 0) {
            assemble(vp, nv, vcodes, vok);
        }
        for (int k = 0; k < nv; ++k) {
            const struct prog *q = vars[k].p;
            if (vok[k] && q->expect_item >= 0 &&
                vcodes[k].len[q->expect_item] != q->expect_len) {
                // The rewrite's own encoding is not what its row claims
                // (a rel8 branch that does not reach).
                vok[k] = false;
                if (!vars[k].control) {
                    struct stat_row *st = stat_for(vars[k].name);
                    ++st->not_applied;
                    if (printed < 20) {
                        fprintf(rep, "NOT APPLIED %s (program %ld, item %d): "
                                "the rewrite encodes in %d bytes, not %d\n",
                                vars[k].name, base + vars[k].prog,
                                vars[k].item, vcodes[k].len[q->expect_item],
                                q->expect_len);
                        print_prog(&progs[vars[k].prog], vars[k].item, q);
                        ++printed;
                    }
                }
                continue;
            }
            if (!vok[k] && !vars[k].control) {
                struct stat_row *st = stat_for(vars[k].name);
                ++st->not_applied;
                if (printed < 20) {
                    fprintf(rep, "NOT APPLIED %s (program %ld, item %d): "
                            "the assembler refused the rewrite\n",
                            vars[k].name, base + vars[k].prog, vars[k].item);
                    print_prog(&progs[vars[k].prog], vars[k].item, vars[k].p);
                    ++printed;
                }
            }
        }

        // Run.
        bool *changed = calloc((size_t) nv + 1, 1);
        bool *mismatched = calloc((size_t) nv + 1, 1);
        for (int k = 0; k < nb; ++k) {
            current_program = base + k;
            if (!ok[k]) {
                continue;
            }
            for (int r = 0; r < RUNS; ++r) {
                uint64_t ss = (seed + 0x5bd1e995ull) * 0x2545f4914f6cdd1dull ^
                              ((uint64_t) (base + k) << 8 | (uint64_t) r);
                struct rstate in, want, got;
                random_state(&in, &ss);
                want = in;
                int osig = run_code(&codes[k], &want);
                if (osig != 0) {
                    if (getenv("RWFUZZ_DEBUG") != NULL) {
                        fprintf(stderr, "original %ld run %d: signal %d\n",
                                base + k, r, osig);
                    }
                    ++tot.orig_faults;
                    continue;
                }
                ++tot.total_runs;
                for (int x = 0; x < nv; ++x) {
                    if (vars[x].prog != k || !vok[x] || mismatched[x]) {
                        continue;
                    }
                    got = in;
                    int sig = run_code(&vcodes[x], &got);
                    char buf[200];
                    const char *d = sig != 0 ? (snprintf(buf, sizeof(buf),
                        "the rewrite died of signal %d", sig), buf) :
                        state_diff(&want, &got, flag_mask[k], buf,
                                   sizeof(buf));
                    if (vars[x].control) {
                        if (d != NULL) {
                            changed[x] = true;
                        }
                        continue;
                    }
                    if (r == 0) {
                        ++stat_for(vars[x].name)->run;
                    }
                    if (d != NULL) {
                        mismatched[x] = true;
                        ++stat_for(vars[x].name)->mismatches;
                        if (printed < 40) {
                            fprintf(rep, "MISMATCH %s (program %ld, item "
                                    "%d, run %d): %s\n", vars[x].name,
                                    base + k, vars[x].item, r, d);
                            print_prog(&progs[k], vars[x].item, vars[x].p);
                            ++printed;
                        }
                    }
                }
            }
        }
        for (int x = 0; x < nv; ++x) {
            if (vars[x].control && vok[x]) {
                struct stat_row *st = stat_for(vars[x].name);
                ++st->control_tried;
                st->control_changed += changed[x];
            }
            free(vars[x].p);
            code_free(&vcodes[x]);
        }
        for (int k = 0; k < nb; ++k) {
            if (ok[k]) {
                view_free(&views[k]);
            }
            code_free(&codes[k]);
        }
        free(changed);
        free(mismatched);
        free(vp);
        free(vcodes);
        free(vok);
        free(vars);
        free(views);
        free(flag_mask);
        end_batch(topdir, bi);
    }
}

int main(int argc, char **argv)
{
    long nprogs = 10000;
    uint64_t seed = 0;
    const char *only = NULL;
    long min_kinds = 0;
    enum x86lint_target target = X86LINT_TARGET_ZEN;
    int opt;
    int jobs = 1;
    while ((opt = getopt(argc, argv, "n:s:f:k:t:j:")) != -1) {
        switch (opt) {
        case 'j':
            jobs = atoi(optarg);
            if (jobs < 1) {
                jobs = 1;
            }
            break;
        case 'n':
            nprogs = atol(optarg);
            break;
        case 's':
            seed = strtoull(optarg, NULL, 0);
            break;
        case 'f':
            only = optarg;
            break;
        case 'k':
            min_kinds = atol(optarg);
            break;
        case 't':
            if (!x86lint_target_parse(optarg, &target)) {
                fprintf(stderr, "rwfuzz: unknown target %s\n", optarg);
                return 2;
            }
            break;
        default:
            usage();
            return 2;
        }
    }
    if (optind + 1 != argc) {
        usage();
        return 2;
    }
    enum mode mode = NMODES;
    for (int m = 0; m < NMODES; ++m) {
        if (strcmp(argv[optind], MODE_NAMES[m]) == 0) {
            mode = (enum mode) m;
        }
    }
    if (mode == NMODES) {
        usage();
        return 2;
    }
    if (only != NULL && kind_of(only) < 0) {
        fprintf(stderr, "rwfuzz: no rewriter for \"%s\"\n", only);
        return 2;
    }
    if (getenv("RWFUZZ_CC") != NULL) {
        cc_driver = getenv("RWFUZZ_CC");
    }

    uint32_t extensions = 0;
    __builtin_cpu_init();
    if (__builtin_cpu_supports("bmi")) {
        extensions |= X86LINT_EXT_BMI1;
    }
    if (__builtin_cpu_supports("bmi2")) {
        extensions |= X86LINT_EXT_BMI2;
    }
    host_avx512vl = __builtin_cpu_supports("avx512vl");
    host_avx512 = host_avx512vl && __builtin_cpu_supports("avx512f") &&
                  __builtin_cpu_supports("avx512cd") &&
                  __builtin_cpu_supports("avx512bw") &&
                  __builtin_cpu_supports("avx512dq");
    if (host_avx512) {
        extensions |= X86LINT_EXT_AVX512;
    }
    {
        // MOVBE: CPUID.1:ECX bit 22.
        unsigned eax = 1, ebx, ecx = 0, edx;
        __asm__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
        if (ecx & (1u << 22)) {
            extensions |= X86LINT_EXT_MOVBE;
        }
    }

    const char *tmp = getenv("TMPDIR") != NULL ? getenv("TMPDIR") : "/tmp";
    snprintf(workdir, sizeof(workdir), "%s/rwfuzz.XXXXXX", tmp);
    if (mkdtemp(workdir) == NULL) {
        perror("mkdtemp");
        return 2;
    }
    xed_tables_init();
    // A stray store forms its address from a register, and the generator's
    // register values cluster below 4 GB (small numbers, 32-bit values,
    // truncated pointers); so must nothing of rwfuzz's. Linked without
    // PIE, its .data, .bss and heap sit there, and a control rewrite
    // storing through such a value corrupted them.
    if ((uintptr_t) &enter_saved < ((uintptr_t) 1 << 32)) {
        fprintf(stderr, "rwfuzz: linked without -pie, its own memory sits "
                "below 4 GB where a program's stray stores reach it\n");
        return 2;
    }

    // Workers take batches from a shared counter; each writes a batch's
    // reports and tallies to files the parent reads back in batch order,
    // so what is printed does not depend on how many workers ran.
    long nbatches = (nprogs + BATCH - 1) / BATCH;
    long *next_batch = mmap(NULL, sizeof(long), PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (next_batch == MAP_FAILED) {
        perror("rwfuzz: mmap");
        return 2;
    }
    *next_batch = 0;
    char topdir[256];
    if (strlen(workdir) >= sizeof(topdir)) {
        fprintf(stderr, "rwfuzz: %s is too long\n", workdir);
        return 2;
    }
    strcpy(topdir, workdir);
    fflush(NULL);
    pid_t *pids = calloc((size_t) jobs, sizeof(pid_t));
    for (int w = 0; w < jobs; ++w) {
        pids[w] = fork();
        if (pids[w] < 0) {
            perror("rwfuzz: fork");
            return 2;
        }
        if (pids[w] == 0) {
            snprintf(workdir, sizeof(workdir), "%s/w%d", topdir, w);
            if (mkdir(workdir, 0700) != 0) {
                perror(workdir);
                _exit(2);
            }
            init_exec();
            init_signals();
            run_batches(next_batch, nbatches, nprogs, seed, mode, only,
                        extensions, target, topdir);
            fflush(NULL);
            _exit(0);
        }
    }
    int worker_failed = 0;
    for (int w = 0; w < jobs; ++w) {
        int status;
        if (waitpid(pids[w], &status, 0) < 0) {
            perror("rwfuzz: waitpid");
            return 2;
        }
        if (WIFSIGNALED(status)) {
            fprintf(stderr, "rwfuzz: worker %d died of signal %d\n", w,
                    WTERMSIG(status));
            worker_failed = 2;
        } else if (WEXITSTATUS(status) != 0) {
            fprintf(stderr, "rwfuzz: worker %d exited %d\n", w,
                    WEXITSTATUS(status));
            worker_failed = 2;
        }
    }
    free(pids);
    if (worker_failed) {
        return worker_failed;
    }
    struct totals all = {0};
    long printed = 0;
    for (long b = 0; b < nbatches; ++b) {
        merge_batch(topdir, b, &all, &printed);
    }
    tot = all;
    long programs = tot.programs, orig_faults = tot.orig_faults;
    long skipped_progs = tot.skipped_progs;
    long undefined_progs = tot.undefined_progs, total_runs = tot.total_runs;
    snprintf(workdir, sizeof(workdir), "%s", topdir);
    // Report.
    long mism = 0, notap = 0, outside = 0, kinds_run = 0, run_total = 0;
    printf("rwfuzz %s: %ld programs, seed %" PRIu64 ", %ld runs\n",
           MODE_NAMES[mode], programs, seed, total_runs);
    for (int k = 0; k < nstats; ++k) {
        for (int j = k + 1; j < nstats; ++j) {
            if (strcmp(stats[j].name, stats[k].name) < 0) {
                struct stat_row t = stats[k];
                stats[k] = stats[j];
                stats[j] = t;
            }
        }
    }
    long tried = 0, chg = 0;
    for (int k = 0; k < nstats; ++k) {
        struct stat_row *s = &stats[k];
        bool has = kind_of(s->name) >= 0;
        if (s->findings == 0 && s->control_tried == 0) {
            continue;
        }
        printf("  %-44s %7ld found", s->name, s->findings);
        if (has) {
            printf(", %7ld run, %ld mismatched", s->run, s->mismatches);
        } else {
            printf(", no rewriter");
        }
        if (s->not_applied) {
            printf(", %ld NOT APPLIED", s->not_applied);
        }
        if (s->harness) {
            printf(", %ld in the harness", s->harness);
        }
        if (s->unmapped) {
            printf(", %ld unmapped", s->unmapped);
        }
        if (s->outside) {
            printf(", %ld OUTSIDE THE WINDOW", s->outside);
        }
        if (s->control_tried) {
            printf("; control %ld/%ld changed", s->control_changed,
                   s->control_tried);
        }
        printf("\n");
        mism += s->mismatches;
        notap += s->not_applied;
        outside += s->outside;
        run_total += s->run;
        tried += s->control_tried;
        chg += s->control_changed;
        if (s->run > 0) {
            ++kinds_run;
        }
    }
    printf("  %ld findings run, %ld kinds; %ld mismatched, %ld not applied, "
           "%ld outside the window\n", run_total, kinds_run, mism, notap,
           outside);
    printf("  control: %ld refused rewrites run, %ld changed the result\n",
           tried, chg);
    printf("  %ld programs read a flag left undefined and were skipped",
           undefined_progs);
    if (orig_faults || skipped_progs) {
        printf("; %ld original runs faulted; %ld programs did not assemble",
               orig_faults, skipped_progs);
    }
    printf("\n");

    char cmd[400];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", workdir);
    if (system(cmd) != 0) {
        fprintf(stderr, "rwfuzz: could not remove %s\n", workdir);
    }

    if (programs == 0 || run_total == 0) {
        fprintf(stderr, "rwfuzz: nothing was tested\n");
        return 1;
    }
    if (mism || notap || outside || skipped_progs) {
        return 1;
    }
    if (min_kinds > 0 && kinds_run < min_kinds) {
        fprintf(stderr, "rwfuzz: %ld kinds run, fewer than %ld\n", kinds_run,
                min_kinds);
        return 1;
    }
    return 0;
}

#endif
