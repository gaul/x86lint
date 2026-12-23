/*
 * Copyright 2026 Andrew Gaul <andrew@gaul.org>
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

// shapescan: size a named candidate with the rewrite's own conditions
// applied, and say what refused the rest.
//
// pairscan ranks every adjacent pair by a normalized shape to discover what
// is frequent; defuse profiles how far a value's use sits from its
// definition. Neither asks whether a specific rewrite is actually available
// at a site, and that is the question a TODO row turns on. Measuring it ad
// hoc is what this tool exists to stop. The 2026-09 armlint port was sized
// four times with throwaway scripts and was wrong four times:
//
//     LOCK CMPXCHG fetch-op loop      614 shape  ->      19 findings
//     vector memory-operand fold    9,279 shape  ->     583 findings
//     GPR load into a vector move     470 shape  ->      12 findings
//     adjacent zero stores         ~6,000 pairs  ->  20,870 runs
//
// Three overstated the rewrite because a condition went unapplied; the
// fourth counted the wrong unit. A fifth estimate ran the other way, high,
// because its liveness model was a regular expression over disassembly where
// the check uses inst_reads_reg64.
//
// Two decisions follow from that, and they are the whole design.
//
// **A candidate is a draft check, not a description of one.** Every
// candidate above needed operand-role matching, register-family comparison
// across widths, branch-displacement arithmetic, memory-operand
// decomposition, encodability decided by re-encoding through XED, or a
// forward liveness walk. None of that is expressible as a pattern language
// short of a real one, so candidates are C predicates with the same shape as
// x86lint's window checks -- which is why this file includes x86lint.c and
// calls the shipped ones directly. A candidate that earns its place is then
// moved into x86lint.c rather than reimplemented, and a shipped one keeps
// being measured by the code that realizes it.
//
// This is also why the counts here are the driver's and not an
// approximation of them: the same masking of non-function bytes, the same
// branch-target prepass, the same decode loop and resync. A shipped
// candidate must report exactly what x86lint reports, which is this tool's
// own regression test.
//
// **A count without a reason is what went wrong before.** Each candidate
// reports three things: how often the pattern matched at all, how often the
// rewrite was available, and which gate refused the difference. The middle
// number is the finding count; the third is what makes it mean something.
// "9,298 sites become 583" is a fact to be puzzled over; "6,670 of them read
// the loaded register again, because a vector constant lives in a register
// precisely when it is reused" is the answer, and only the breakdown says it.
//
// Usage: shapescan [-a] [-c PREFIX] [-e NAME] [-n MAX] <binary>...
//   -a  scan every byte, not just the symbol table's function ranges
//   -c  run only the candidates whose names start with PREFIX
//   -e  print example sites for the candidate whose name contains NAME
//       (an empty NAME matches every candidate)
//   -n  cap the examples printed, per candidate and file (default 8)

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// For the shipped window checks and the gates they call, all of which are
// static: reimplementing them here is exactly the error the tool exists to
// prevent, and widening the public header for internal helpers would be a
// worse trade than one include in one tool.
#include "../x86lint.c"

#include "corpus.h"

#define MAX_REASONS 8

struct tally {
    unsigned long shape;        // the pattern matched
    unsigned long realized;     // and every gate passed
    struct {
        const char *why;        // interned: the gate's own literal
        unsigned long n;
    } refused[MAX_REASONS];
    size_t nrefused;
};

static void tally_refusal(struct tally *t, const char *why)
{
    for (size_t i = 0; i < t->nrefused; ++i) {
        if (t->refused[i].why == why) {
            ++t->refused[i].n;
            return;
        }
    }
    if (t->nrefused < MAX_REASONS) {
        t->refused[t->nrefused].why = why;
        t->refused[t->nrefused].n = 1;
        ++t->nrefused;
    }
}

// A window candidate, called once per decoded instruction with that
// instruction as the window's head. Returns true when the rewrite is
// available; leaves *why untouched when the pattern did not match and sets
// it to the refusing gate's name when it did.
typedef bool (*window_fn)(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *xedd, const char **why);

// A run candidate owns its own iteration, for a pattern whose length is not
// fixed. See zero_store_runs.
typedef void (*run_fn)(const uint8_t *inst, size_t len,
                       const uint8_t *targets, struct tally *t,
                       const char *path, uint64_t vaddr,
                       const char *example, long *left);

struct candidate {
    const char *name;
    const char *rewrite;
    window_fn window;
    run_fn run;
};

// === window candidates: the shipped checks, measured as themselves ===

static bool w_vecop(const uint8_t *inst, size_t len, const uint8_t *targets,
                    size_t offset, size_t next, const xed_decoded_inst_t *d,
                    const char **why)
{
    (void) offset;
    return load_foldable_into_vecop(inst, len, targets, next, d, why);
}

static bool w_vecop_commuted(const uint8_t *inst, size_t len,
                             const uint8_t *targets, size_t offset,
                             size_t next, const xed_decoded_inst_t *d,
                             const char **why)
{
    (void) offset;
    return load_foldable_into_commuted_vecop(inst, len, targets, next, d, why);
}

static bool w_vec_transfer(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    return load_foldable_into_vec_transfer(inst, len, targets, next, d, why);
}

static bool w_cas(const uint8_t *inst, size_t len, const uint8_t *targets,
                  size_t offset, size_t next, const xed_decoded_inst_t *d,
                  const char **why)
{
    return cas_fetch_op_loop(inst, len, targets, offset, next, d, why);
}

// === window candidates: TODO rows not yet shipped ===
//
// Each is written as the check it would become -- match the pattern, then
// call x86lint's own gates -- so that promoting one is a move. Where a row
// carries a figure from an earlier throwaway script, that figure is named
// here, and a divergence is a disagreement to explain rather than a silent
// correction.

// The explicit register operand at `name`, or XED_REG_INVALID.
static xed_reg_enum_t explicit_reg(const xed_decoded_inst_t *d,
                                   xed_operand_enum_t name)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        if (xed_operand_name(op) == name &&
            xed_operand_operand_visibility(op) == XED_OPVIS_EXPLICIT &&
            xed_operand_is_register(name)) {
            return xed_decoded_inst_get_reg(d, name);
        }
    }
    return XED_REG_INVALID;
}

// Decode the instruction at `off`, or report failure.
static bool decode_at(const uint8_t *inst, size_t len, size_t off,
                      xed_decoded_inst_t *out)
{
    if (off >= len) {
        return false;
    }
    decode_init(out);
    return xed_decode(out, inst + off, len - off) == XED_ERROR_NONE;
}

// A register-only CMP or TEST whose flags die unread writes nothing at all,
// so it is deletable outright (armlint's check_dead_compare, 315 findings on
// /bin/ls). A memory operand is excluded rather than gated: deleting the
// access removes a fault that may be the point, which is what go's
// `test BYTE PTR [rax], al` nil check is. Measured at 291 in libxul.
// Now shipped; measured through the check itself and the gate the dispatcher
// applies to it, so this row is a regression test on the realized count rather
// than an estimate of it. The table checks return true when there is nothing
// to report, so the sense inverts.
static bool c_dead_compare(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) offset;
    if (check_dead_compare(d)) {
        return false;
    }
    if (flags_live_after(inst, len, next, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// Now shipped; measured through the check itself. The table checks return
// true when there is nothing to report, so the sense inverts.
static bool c_cmov_self(const uint8_t *inst, size_t len,
                        const uint8_t *targets, size_t offset, size_t next,
                        const xed_decoded_inst_t *d, const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    return !check_cmov_self(d);
}

// A vector logical or arithmetic instruction naming one register as both
// sources: AND/OR give the operand back, SUB and the signed-compare give
// zero. PXOR and XORPS are excluded, being the canonical zero idioms this
// would otherwise report as findings against themselves.
static bool c_vec_self_op(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    switch (xed_decoded_inst_get_iclass(d)) {
    case XED_ICLASS_PAND:  case XED_ICLASS_POR:
    case XED_ICLASS_ANDPS: case XED_ICLASS_ANDPD:
    case XED_ICLASS_ORPS:  case XED_ICLASS_ORPD:
    case XED_ICLASS_PSUBB: case XED_ICLASS_PSUBW:
    case XED_ICLASS_PSUBD: case XED_ICLASS_PSUBQ:
    case XED_ICLASS_PCMPGTB: case XED_ICLASS_PCMPGTW:
    case XED_ICLASS_PCMPGTD:
    // SUBPS and SUBPD are deliberately absent: x - x is +0.0 only for a
    // finite x, and NaN for an infinity or a NaN, so the floating-point
    // self-subtract is not a zeroing idiom and rewriting it to XORPS would
    // change the result. All three of libxul's sites were that spelling.
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(d) != 0) {
        return false;
    }
    // Legacy two-operand: destination and source are one register. VEX
    // three-operand: the two sources are, and the destination is free.
    xed_reg_enum_t a = explicit_reg(d, XED_OPERAND_REG1);
    xed_reg_enum_t b = explicit_reg(d, XED_OPERAND_REG2);
    if (b != XED_REG_INVALID) {
        return a != XED_REG_INVALID && a == b;
    }
    return a != XED_REG_INVALID && a == explicit_reg(d, XED_OPERAND_REG0);
}

// Now shipped; measured through the check itself.
static bool c_lane0_extract(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset, size_t next,
                            const xed_decoded_inst_t *d, const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    return !check_lane0_extract(d);
}

// AND of a 64-bit register with 0xffffffff keeps exactly the low half, which
// a 32-bit register copy does in two bytes. AND writes the flags and MOV
// does not, so they must be dead.
static bool c_and_lo32(const uint8_t *inst, size_t len,
                       const uint8_t *targets, size_t offset, size_t next,
                       const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        xed_decoded_inst_get_operand_width(d) != 64 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d)) ||
        (uint64_t) xed_decoded_inst_get_unsigned_immediate(d) != 0xffffffffu ||
        explicit_reg(d, XED_OPERAND_REG0) == XED_REG_INVALID) {
        return false;
    }
    if (flags_live_after(inst, len, next, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// Now shipped; measured through the check itself like the three above.
static bool c_branch_to_next(const uint8_t *inst, size_t len,
                             const uint8_t *targets, size_t offset,
                             size_t next, const xed_decoded_inst_t *d,
                             const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    return !check_branch_to_next(d);
}

// Now shipped; measured through the check itself.
static bool c_neg_add(const uint8_t *inst, size_t len, const uint8_t *targets,
                      size_t offset, size_t next, const xed_decoded_inst_t *d,
                      const char **why)
{
    (void) offset;
    return neg_foldable_into_add_sub(inst, len, targets, next, d, why);
}

// A shift count materialized into CL and used once is an immediate count.
// The two forms mask the count identically and write the same flags, so the
// only condition is that RCX dies with the MOV.
static bool c_mov_cl_shift(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d))) {
        return false;
    }
    xed_reg_enum_t dest = explicit_reg(d, XED_OPERAND_REG0);
    if (dest == XED_REG_INVALID ||
        xed_get_largest_enclosing_register(dest) != XED_REG_RCX) {
        return false;
    }
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, next, &use)) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&use)) {
    case XED_ICLASS_SHL: case XED_ICLASS_SHR: case XED_ICLASS_SAR:
    case XED_ICLASS_ROL: case XED_ICLASS_ROR:
        break;
    default:
        return false;
    }
    bool by_cl = false;
    const xed_inst_t *xi = xed_decoded_inst_inst(&use);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        by_cl |= xed_operand_is_register(nm) &&
            xed_decoded_inst_get_reg(&use, nm) == XED_REG_CL;
    }
    if (!by_cl) {
        return false;
    }
    size_t after = next + xed_decoded_inst_get_length(&use);
    if (branch_target_in(targets, next, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (reg_live_after(inst, len, after, XED_REG_RCX)) {
        REFUSE("RCX is live afterward");
    }
    return true;
}

// SHL by one to three then an ADD of the result is an address computation:
// `lea rD, [rD + rX*2^k]`. The scale field only reaches eight, so a larger
// count has no LEA form at all and is not matched.
static bool c_shl_add_lea(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_SHL ||
        xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d))) {
        return false;
    }
    uint64_t k = xed_decoded_inst_get_unsigned_immediate(d);
    xed_reg_enum_t shifted = explicit_reg(d, XED_OPERAND_REG0);
    if (k < 1 || k > 3 || shifted == XED_REG_INVALID) {
        return false;
    }
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, next, &use)) {
        return false;
    }
    if (xed_decoded_inst_get_iclass(&use) != XED_ICLASS_ADD ||
        xed_decoded_inst_number_of_memory_operands(&use) != 0 ||
        explicit_reg(&use, XED_OPERAND_REG1) != shifted) {
        return false;
    }
    xed_reg_enum_t dest = explicit_reg(&use, XED_OPERAND_REG0);
    if (dest == XED_REG_INVALID || dest == shifted ||
        xed_decoded_inst_get_operand_width(&use) !=
            xed_decoded_inst_get_operand_width(d)) {
        return false;
    }
    size_t after = next + xed_decoded_inst_get_length(&use);
    if (branch_target_in(targets, next, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (flags_live_after(inst, len, after, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    if (reg_live_after(inst, len, after,
            xed_get_largest_enclosing_register(shifted))) {
        REFUSE("the shifted value is live afterward");
    }
    return true;
}

// A widening sign-extension feeding an integer-to-float conversion is the
// 32-bit conversion, which sign-extends its own source.
static bool c_movsxd_cvt(const uint8_t *inst, size_t len,
                         const uint8_t *targets, size_t offset, size_t next,
                         const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOVSXD ||
        xed_decoded_inst_number_of_memory_operands(d) != 0) {
        return false;
    }
    xed_reg_enum_t widened = explicit_reg(d, XED_OPERAND_REG0);
    if (widened == XED_REG_INVALID) {
        return false;
    }
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, next, &use)) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&use)) {
    case XED_ICLASS_CVTSI2SD: case XED_ICLASS_CVTSI2SS:
    case XED_ICLASS_VCVTSI2SD: case XED_ICLASS_VCVTSI2SS:
        break;
    default:
        return false;
    }
    bool reads = false;
    const xed_inst_t *xi = xed_decoded_inst_inst(&use);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        reads |= xed_operand_is_register(nm) && xed_operand_read(op) &&
            xed_decoded_inst_get_reg(&use, nm) == widened;
    }
    if (!reads) {
        return false;
    }
    size_t after = next + xed_decoded_inst_get_length(&use);
    if (branch_target_in(targets, next, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (reg_live_after(inst, len, after,
            xed_get_largest_enclosing_register(widened))) {
        REFUSE("the widened value is live afterward");
    }
    return true;
}

// Now shipped; measured through the check itself.
static bool c_redundant_zext(const uint8_t *inst, size_t len,
                             const uint8_t *targets, size_t offset,
                             size_t next, const xed_decoded_inst_t *d,
                             const char **why)
{
    (void) offset;
    return redundant_zero_extension(inst, len, targets, next, d, why);
}

// Now shipped, gated on the target axis (#28); measured through the check
// itself. The tool passes the properties of the core where the rewrite is
// available, since under the conservative default it correctly reports none.
static bool c_bitscan_default(const uint8_t *inst, size_t len,
                              const uint8_t *targets, size_t offset,
                              size_t next, const xed_decoded_inst_t *d,
                              const char **why)
{
    (void) targets; (void) offset; (void) why;
    return bitscan_default_dead(inst, len, next, d);
}

// A second plain load of an address the block already loaded, with nothing
// between that could have changed it. The heap, global and TLS halves of
// this shape select for the unsound case -- a load surviving -O2 CSE is one
// the source forbade merging, an atomic or a volatile the bytes cannot show
// -- so only a frame slot is a candidate, which is what #29 records.
static bool c_stack_reload(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(d) != 1 ||
        xed_decoded_inst_mem_written(d, 0) ||
        xed_decoded_inst_get_seg_reg(d, 0) != XED_REG_INVALID) {
        return false;
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(d, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(d, 0);
    int64_t disp = xed_decoded_inst_get_memory_displacement(d, 0);
    unsigned width = xed_decoded_inst_get_memory_operand_length(d, 0);
    xed_reg_enum_t first_dest = explicit_reg(d, XED_OPERAND_REG0);
    if (index != XED_REG_INVALID || width == 0 ||
        first_dest == XED_REG_INVALID) {
        return false;
    }
    bool value_gone = false;

    // Walk forward for the twin, stopping at anything that could change
    // either the address or the value.
    const int WINDOW = 8;
    size_t off = next;
    for (int step = 0; step < WINDOW; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t x_next = off + xed_decoded_inst_get_length(&x);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_MOV &&
            xed_decoded_inst_number_of_memory_operands(&x) == 1 &&
            !xed_decoded_inst_mem_written(&x, 0) &&
            xed_decoded_inst_get_base_reg(&x, 0) == base &&
            xed_decoded_inst_get_index_reg(&x, 0) == XED_REG_INVALID &&
            xed_decoded_inst_get_memory_displacement(&x, 0) == disp &&
            xed_decoded_inst_get_memory_operand_length(&x, 0) == width) {
            if (base != XED_REG_RBP && base != XED_REG_RSP) {
                REFUSE("not a thread-private frame slot");
            }
            // Same destination: the reload is a duplicate and is simply
            // deleted. A different one needs a copy, so the first value has
            // to still be there -- where it is not, #29 calls the site
            // register allocation rather than a peephole.
            if (explicit_reg(&x, XED_OPERAND_REG0) != first_dest &&
                value_gone) {
                REFUSE("the first value was overwritten");
            }
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
            cat == XED_CATEGORY_INTERRUPT) {
            return false;
        }
        if (xed_decoded_inst_number_of_memory_operands(&x) > 0 &&
            xed_decoded_inst_mem_written(&x, 0)) {
            return false;               // a store may alias
        }
        // A write to the base moves the address out from under the twin; a
        // write to the first destination takes the value the copy would use.
        const xed_inst_t *xi = xed_decoded_inst_inst(&x);
        for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
            const xed_operand_t *op = xed_inst_operand(xi, i);
            xed_operand_enum_t nm = xed_operand_name(op);
            if (!xed_operand_is_register(nm) || !xed_operand_written(op)) {
                continue;
            }
            xed_reg_enum_t w = xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(&x, nm));
            if (w == xed_get_largest_enclosing_register(base)) {
                return false;
            }
            if (w == xed_get_largest_enclosing_register(first_dest)) {
                value_gone = true;
            }
        }
        off = x_next;
    }
    return false;
}

// === run candidate: a constant already live in another register ===
//
// Now shipped as two findings, and driven here through the very same state
// machine: const_remat_step judges one instruction and folds it into the
// map, so the tool and the linter cannot disagree about what a register
// holds. A duplicate of this walk is exactly what produced a false positive
// on glibc -- `mov edx, 0xffffffff` leaves 0x00000000ffffffff where
// `mov rdx, -1` leaves all ones, and reading the raw immediate for both made
// them compare equal.
static void remat_constant_any(const uint8_t *inst, size_t len,
                               const uint8_t *targets, struct tally *t,
                               const char *path, uint64_t vaddr,
                               const char *example, long *left)
{
    struct const_map map;
    memset(&map, 0, sizeof(map));

    for (size_t offset = 0; offset < len;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            memset(&map, 0, sizeof(map));
            offset += 1;
            continue;
        }
        size_t next = offset + xed_decoded_inst_get_length(&xedd);
        size_t source;
        switch (const_remat_step(&map, targets, offset, next, &xedd,
                                 &source)) {
        case CONST_DEAD:
            ++t->shape;
            tally_refusal(t, "the destination already holds it");
            break;
        case CONST_COPYABLE:
            ++t->shape;
            ++t->realized;
            if (example != NULL && *left > 0) {
                char text[128];
                xed_format_context(XED_SYNTAX_INTEL, &xedd, text,
                    sizeof(text), vaddr + offset, NULL, NULL);
                printf("  [constant already in a register] %s+0x%" PRIx64
                    ": %s\n", path, vaddr + offset, text);
                --*left;
            }
            break;
        case CONST_NONE:
            break;
        }
        offset = next;
    }
}

// === run candidate: adjacent immediate-zero stores (issue #30) ===

// Decode one `mov <width> PTR [base+index*scale+disp], 0` and report the
// address it writes. Anything else ends the run.
static bool zero_store(const xed_decoded_inst_t *x, xed_reg_enum_t *base,
                       xed_reg_enum_t *index, unsigned *scale,
                       int64_t *disp, unsigned *width)
{
    if (xed_decoded_inst_get_iclass(x) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(x) != 1 ||
        !xed_decoded_inst_mem_written(x, 0) ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(x)) ||
        xed_decoded_inst_get_unsigned_immediate(x) != 0) {
        return false;
    }
    *base = xed_decoded_inst_get_base_reg(x, 0);
    *index = xed_decoded_inst_get_index_reg(x, 0);
    *scale = xed_decoded_inst_get_scale(x, 0);
    *disp = xed_decoded_inst_get_memory_displacement(x, 0);
    *width = xed_decoded_inst_get_memory_operand_length(x, 0);
    return *width != 0;
}

// Maximal runs of immediate-zero stores covering a contiguous byte range off
// one base, in either direction and at mixed widths. Counting runs rather
// than pairs is the correction issue #30 records: an eight-store run is one
// opportunity and not seven, and pairing by matching width misses every
// mixed-width run.
//
// "Realized" is the conservative arm alone -- merge up to eight bytes with
// `MOV QWORD PTR, 0` and never allocate a register -- since the wider merge
// wants a zeroed vector register the surrounding code may not have.
// The fewest immediate stores that cover `span` contiguous bytes, which is
// what a run has to beat to be worth reporting. A store covers 1, 2, 4 or 8
// bytes and nothing between, so a span is covered by writing one store per set
// bit of its length: popcount(span), since x86 permits the unaligned pieces.
// That is the whole arithmetic, and getting it wrong is what made this
// candidate look fifteen times larger than it is -- an eight-byte store over a
// five-byte span would clobber three bytes the original never wrote, so five
// bytes costs two stores however they are spelled, and a run of two is already
// optimal. Beyond eight bytes the remainder rule would be
// span / 8 + popcount(span % 8), but those runs are refused for wanting a zero
// vector register.
static int min_stores_for_span(int64_t span)
{
    int n = 0;
    for (int64_t b = span; b != 0; b >>= 1) {
        n += (int) (b & 1);
    }
    return n;
}

static void zero_store_runs(const uint8_t *inst, size_t len,
                            const uint8_t *targets, struct tally *t,
                            const char *path, uint64_t vaddr,
                            const char *example, long *left)
{
    size_t n = 0, run_start = 0;
    xed_reg_enum_t rbase = XED_REG_INVALID, rindex = XED_REG_INVALID;
    unsigned rscale = 0;
    int64_t lo = 0, hi = 0;
    bool side_entry = false;

    for (size_t offset = 0; offset <= len;) {
        xed_decoded_inst_t xedd;
        bool ok = false;
        xed_reg_enum_t base = XED_REG_INVALID, index = XED_REG_INVALID;
        unsigned scale = 0, width = 0;
        int64_t disp = 0;
        size_t next = offset;

        if (offset < len) {
            decode_init(&xedd);
            if (xed_decode(&xedd, inst + offset, len - offset) ==
                    XED_ERROR_NONE) {
                next = offset + xed_decoded_inst_get_length(&xedd);
                ok = zero_store(&xedd, &base, &index, &scale, &disp, &width);
            } else {
                next = offset + 1;
            }
        }

        bool extends = ok && n > 0 && base == rbase && index == rindex &&
            scale == rscale && (disp == hi || disp + (int64_t) width == lo);
        if (extends) {
            if (disp == hi) {
                hi = disp + (int64_t) width;
            } else {
                lo = disp;
            }
            ++n;
            side_entry |= branch_target_in(targets, offset, next);
        } else {
            if (n >= 2) {          // close the run
                ++t->shape;
                int64_t span = hi - lo;
                if (side_entry) {
                    tally_refusal(t, "a branch enters the run");
                } else if (span <= 2) {
                    tally_refusal(t,
                        "a 2-byte span would need an LCP imm16");
                } else if (span > 8) {
                    tally_refusal(t,
                        "over 8 bytes: needs a zero vector register");
                } else if (n <= min_stores_for_span(span)) {
                    tally_refusal(t,
                        "the run is already the shortest cover of its span");
                } else {
                    ++t->realized;
                    if (example != NULL && *left > 0) {
                        printf("  [adjacent zero-store run] %s+0x%" PRIx64
                            ": %zu zero stores, %" PRId64 " bytes\n", path,
                            vaddr + run_start, n, span);
                        --*left;
                    }
                }
            }
            if (ok) {
                n = 1; run_start = offset; rbase = base; rindex = index;
                rscale = scale; lo = disp; hi = disp + (int64_t) width;
                side_entry = branch_target_in(targets, offset, next);
            } else {
                n = 0;
            }
        }
        if (offset >= len) {
            break;
        }
        offset = next;
    }
}

// === window candidates: the 2026-09-27 four-toolchain sweep ===
//
// Surfaced by pairscan over libxul (GCC C++ + rustc), the Fedora
// libLLVM/libclang-cpp (clang 22, LLD), librustc_driver and uutils coreutils
// (rustc 1.97 / LLVM 22). Each is written against the gates a shipped check would
// use, so the realized count is the finding count and the refusals say where
// the shape went.

// Direct relative branch target of `d` (whose bytes end at `next`), or -1 when
// the branch is indirect or the target leaves the section.
static int64_t direct_target(const xed_decoded_inst_t *d, size_t next,
                             size_t len)
{
    if (xed_decoded_inst_get_branch_displacement_width(d) == 0) {
        return -1;
    }
    int64_t t = (int64_t) next + xed_decoded_inst_get_branch_displacement(d);
    if (t < 0 || (uint64_t) t >= (uint64_t) len) {
        return -1;
    }
    return t;
}

// A Jcc proper: the condition-code family, not the RCX-reading JRCXZ/LOOP.
static bool is_jcc(const xed_decoded_inst_t *d)
{
    if (xed_decoded_inst_get_category(d) != XED_CATEGORY_COND_BR) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(d)) {
    case XED_ICLASS_JRCXZ: case XED_ICLASS_JECXZ: case XED_ICLASS_JCXZ:
    case XED_ICLASS_LOOP: case XED_ICLASS_LOOPE: case XED_ICLASS_LOOPNE:
        return false;
    default:
        return true;
    }
}

static bool is_direct_jmp(const xed_decoded_inst_t *d)
{
    return xed_decoded_inst_get_iclass(d) == XED_ICLASS_JMP &&
        xed_decoded_inst_get_branch_displacement_width(d) != 0;
}

static bool is_ret(const xed_decoded_inst_t *d)
{
    return xed_decoded_inst_get_category(d) == XED_CATEGORY_RET &&
        !xed_operand_values_has_immediate(xed_decoded_inst_operands_const(d));
}

static bool fits_rel8(int64_t disp)
{
    return disp >= -128 && disp <= 127;
}

// A flag walk that, like reg_live_after_branch, follows both successors of a
// conditional branch at `offset`; anything else is the plain walk.
static bool flags_live_after_branch(const uint8_t *inst, size_t len,
                                    size_t offset, uint32_t concerns)
{
    xed_decoded_inst_t j;
    if (decode_at(inst, len, offset, &j) && is_jcc(&j)) {
        size_t fall = offset + xed_decoded_inst_get_length(&j);
        int64_t t = direct_target(&j, fall, len);
        if (t < 0) {
            return true;
        }
        return flags_live_after(inst, len, fall, concerns) ||
            flags_live_after(inst, len, (size_t) t, concerns);
    }
    return flags_live_after(inst, len, offset, concerns);
}

// 1. A direct branch whose target is itself an unconditional direct jump:
// retarget the first to where the second goes. One taken branch fewer on
// every traversal and no register or flag is involved; the only gate is that
// the new displacement still fits the branch's current width.
static bool c_branch_chain(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) targets;
    if (!is_direct_jmp(d) && !is_jcc(d)) {
        return false;
    }
    int64_t t = direct_target(d, next, len);
    xed_decoded_inst_t hop;
    if (t < 0 || !decode_at(inst, len, (size_t) t, &hop) ||
        !is_direct_jmp(&hop)) {
        return false;
    }
    int64_t t2 = direct_target(&hop, (size_t) t +
        xed_decoded_inst_get_length(&hop), len);
    if (t2 < 0) {
        REFUSE("the second hop leaves the section");
    }
    if ((size_t) t2 == offset) {
        REFUSE("a two-jump loop");
    }
    if (xed_decoded_inst_get_branch_displacement_width(d) == 1 &&
        !fits_rel8(t2 - (int64_t) next)) {
        REFUSE("the retargeted rel8 branch would need rel32");
    }
    return true;
}

// 2. `Jcc L1 ; JMP L2 ; L1:` -- the conditional branch hops over the jump.
// Inverting the condition to `JNcc L2` deletes the jump. Gated on nothing
// entering the jump from elsewhere and on the inverted branch still reaching.
static bool c_jcc_over_jmp(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (!is_jcc(d)) {
        return false;
    }
    xed_decoded_inst_t jmp;
    if (!decode_at(inst, len, next, &jmp) || !is_direct_jmp(&jmp)) {
        return false;
    }
    size_t after_jmp = next + xed_decoded_inst_get_length(&jmp);
    int64_t t = direct_target(d, next, len);
    if (t < 0 || (size_t) t != after_jmp) {
        return false;
    }
    int64_t t2 = direct_target(&jmp, after_jmp, len);
    if (t2 < 0) {
        REFUSE("the jump leaves the section");
    }
    if (branch_target_in(targets, next, after_jmp)) {
        REFUSE("a branch targets the jump");
    }
    // The inverted branch replaces both instructions: rel8 if it reaches,
    // else the 6-byte rel32 form, which still wins unless both originals
    // were rel8 (2 + 2 bytes).
    if (!fits_rel8(t2 - (int64_t) next) &&
        xed_decoded_inst_get_length(d) + xed_decoded_inst_get_length(&jmp) < 6) {
        REFUSE("a rel32 inversion would outgrow the rel8 pair");
    }
    return true;
}

// 3. `JMP L` where L is a bare RET: a RET in place is one byte for two or
// five, and the return predictor sees the return where it happens. No gate:
// the jump is replaced in place, so a branch onto it still works.
static bool c_jmp_to_ret(const uint8_t *inst, size_t len,
                         const uint8_t *targets, size_t offset, size_t next,
                         const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) offset; (void) why;
    if (!is_direct_jmp(d)) {
        return false;
    }
    int64_t t = direct_target(d, next, len);
    xed_decoded_inst_t x;
    return t >= 0 && decode_at(inst, len, (size_t) t, &x) && is_ret(&x);
}

// 4. `JMP L` where L is a short epilogue -- POPs and an ADD RSP, then RET.
// Duplicating it in place of the jump removes a taken branch; it is a size
// win or neutral only while the epilogue is no longer than the jump.
static bool c_jmp_to_epilogue(const uint8_t *inst, size_t len,
                              const uint8_t *targets, size_t offset,
                              size_t next, const xed_decoded_inst_t *d,
                              const char **why)
{
    (void) targets; (void) offset;
    if (!is_direct_jmp(d)) {
        return false;
    }
    int64_t t = direct_target(d, next, len);
    if (t < 0) {
        return false;
    }
    size_t off = (size_t) t, bytes = 0;
    for (int n = 0; n < 6; ++n) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        bytes += xed_decoded_inst_get_length(&x);
        if (is_ret(&x)) {
            if (n == 0) {
                return false;           // the bare-RET candidate's
            }
            if (bytes > xed_decoded_inst_get_length(d)) {
                REFUSE("the epilogue is longer than the jump");
            }
            return true;
        }
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&x);
        if (ic == XED_ICLASS_POP && explicit_reg(&x, XED_OPERAND_REG0) !=
                XED_REG_INVALID) {
            // fine
        } else if ((ic == XED_ICLASS_ADD || ic == XED_ICLASS_LEAVE) &&
                   (ic == XED_ICLASS_LEAVE ||
                    explicit_reg(&x, XED_OPERAND_REG0) == XED_REG_RSP)) {
            // fine
        } else {
            return false;
        }
        off += xed_decoded_inst_get_length(&x);
    }
    return false;
}

// 5. `MOV RSP, RBP ; POP RBP` is LEAVE by definition: one byte for four. The
// `ADD RSP, imm ; POP RBP` spelling is LEAVE only when RBP was set from RSP
// before exactly that allocation, which needs the prologue; counted, refused.
static bool c_leave(const uint8_t *inst, size_t len, const uint8_t *targets,
                    size_t offset, size_t next, const xed_decoded_inst_t *d,
                    const char **why)
{
    (void) targets; (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        explicit_reg(d, XED_OPERAND_REG0) != XED_REG_RSP) {
        return false;
    }
    bool exact;
    if (ic == XED_ICLASS_MOV && explicit_reg(d, XED_OPERAND_REG1) == XED_REG_RBP) {
        exact = true;
    } else if (ic == XED_ICLASS_ADD && xed_operand_values_has_immediate(
                   xed_decoded_inst_operands_const(d))) {
        exact = false;
    } else {
        return false;
    }
    xed_decoded_inst_t pop;
    if (!decode_at(inst, len, next, &pop) ||
        xed_decoded_inst_get_iclass(&pop) != XED_ICLASS_POP ||
        explicit_reg(&pop, XED_OPERAND_REG0) != XED_REG_RBP) {
        return false;
    }
    if (!exact) {
        REFUSE("ADD form: the frame relation needs the prologue");
    }
    return true;
}

// 6. A slot-sized stack adjustment. `SUB RSP, 8` is `PUSH RAX` (one byte for
// four) while the flags are dead; `ADD RSP, 8` before an epilogue's POPs and
// RET is `POP RCX`, RCX being no return register. LLVM emits the push/pop
// forms (X86FrameLowering::emitSPUpdate); GCC does not.
static bool slot_adjust(const uint8_t *inst, size_t len, size_t next,
                        const xed_decoded_inst_t *d, const char **why,
                        xed_iclass_enum_t want)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (ic != want ||
        xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        explicit_reg(d, XED_OPERAND_REG0) != XED_REG_RSP ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d)) ||
        xed_decoded_inst_get_signed_immediate(d) != 8) {
        return false;
    }
    if (ic == XED_ICLASS_SUB) {
        if (flags_live_after(inst, len, next, FLAG_ARITH)) {
            REFUSE("the flags are live afterward");
        }
        return true;
    }
    size_t off = next;
    for (int n = 0; n < 8; ++n) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            REFUSE("undecodable epilogue");
        }
        if (is_ret(&x)) {
            return true;
        }
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_POP) {
            off += xed_decoded_inst_get_length(&x);
            continue;
        }
        if (xed_decoded_inst_get_category(&x) == XED_CATEGORY_UNCOND_BR) {
            REFUSE("a tail call follows: RCX may carry an argument");
        }
        REFUSE("not followed by POPs and RET");
    }
    REFUSE("not followed by POPs and RET");
}

static bool c_slot_sub(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) targets; (void) offset;
    return slot_adjust(inst, len, next, d, why, XED_ICLASS_SUB);
}

static bool c_slot_add(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) targets; (void) offset;
    return slot_adjust(inst, len, next, d, why, XED_ICLASS_ADD);
}

static bool cc_is_zero_test(xed_iclass_enum_t ic)
{
    switch (ic) {
    case XED_ICLASS_JZ: case XED_ICLASS_JNZ:
    case XED_ICLASS_SETZ: case XED_ICLASS_SETNZ:
    case XED_ICLASS_CMOVZ: case XED_ICLASS_CMOVNZ:
        return true;
    default:
        return false;
    }
}

static bool cc_is_unsigned(xed_iclass_enum_t ic)
{
    switch (ic) {
    case XED_ICLASS_JB: case XED_ICLASS_JNB: case XED_ICLASS_JBE:
    case XED_ICLASS_JNBE:
    case XED_ICLASS_SETB: case XED_ICLASS_SETNB: case XED_ICLASS_SETBE:
    case XED_ICLASS_SETNBE:
    case XED_ICLASS_CMOVB: case XED_ICLASS_CMOVNB: case XED_ICLASS_CMOVBE:
    case XED_ICLASS_CMOVNBE:
        return true;
    default:
        return cc_is_zero_test(ic);
    }
}

// 7. `PMOVMSKB r32, xmm ; TEST r32, r32 ; JZ/JNZ` is `PTEST xmm, xmm ; JZ/JNZ`
// (SSE4.1): ZF is set exactly when the vector is all zero, so the mask never
// needs to exist. PTEST clears SF/PF/OF and sets CF where TEST does the
// reverse, so those must be dead on both paths, and the mask register too.
static bool c_ptest(const uint8_t *inst, size_t len, const uint8_t *targets,
                    size_t offset, size_t next, const xed_decoded_inst_t *d,
                    const char **why)
{
    (void) targets; (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (ic != XED_ICLASS_PMOVMSKB && ic != XED_ICLASS_VPMOVMSKB) {
        return false;
    }
    xed_reg_enum_t mask = explicit_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t vec = explicit_reg(d, XED_OPERAND_REG1);
    if (mask == XED_REG_INVALID || vec == XED_REG_INVALID ||
        xed_reg_class(vec) == XED_REG_CLASS_MMX) {
        return false;
    }
    xed_decoded_inst_t test;
    if (!decode_at(inst, len, next, &test) ||
        xed_decoded_inst_get_iclass(&test) != XED_ICLASS_TEST ||
        xed_decoded_inst_number_of_memory_operands(&test) != 0 ||
        explicit_reg(&test, XED_OPERAND_REG0) != mask ||
        explicit_reg(&test, XED_OPERAND_REG1) != mask) {
        return false;
    }
    size_t after_test = next + xed_decoded_inst_get_length(&test);
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, after_test, &use)) {
        return false;
    }
    if (branch_target_in(targets, next, after_test)) {
        REFUSE("a branch targets the test");
    }
    if (!cc_is_zero_test(xed_decoded_inst_get_iclass(&use))) {
        REFUSE("the consumer reads a flag PTEST sets differently");
    }
    if (reg_live_after_branch(inst, len, after_test,
            xed_get_largest_enclosing_register(mask))) {
        REFUSE("the mask is live afterward");
    }
    size_t after_use = after_test + xed_decoded_inst_get_length(&use);
    bool live = is_jcc(&use)
        ? flags_live_after_branch(inst, len, after_test,
              FLAG_CF | FLAG_SF | FLAG_PF | FLAG_OF)
        : flags_live_after(inst, len, after_use,
              FLAG_CF | FLAG_SF | FLAG_PF | FLAG_OF);
    if (live) {
        REFUSE("CF/SF/PF/OF are live afterward");
    }
    return true;
}

// 8. `MOV rD, rS ; SHR/SHL rD, n` followed by a consumer that discards the
// bits a rotate would bring in is `RORX rD, rS, n'` (BMI2): non-destructive,
// so the copy goes, and flag-silent, which the masking AND makes moot.
static bool c_rorx(const uint8_t *inst, size_t len, const uint8_t *targets,
                   size_t offset, size_t next, const xed_decoded_inst_t *d,
                   const char **why)
{
    (void) targets; (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(d) != 0) {
        return false;
    }
    xed_reg_enum_t dst = explicit_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t src = explicit_reg(d, XED_OPERAND_REG1);
    unsigned w = xed_decoded_inst_get_operand_width(d);
    if (dst == XED_REG_INVALID || src == XED_REG_INVALID ||
        xed_reg_class(dst) != XED_REG_CLASS_GPR || (w != 32 && w != 64)) {
        return false;
    }
    xed_decoded_inst_t sh;
    if (!decode_at(inst, len, next, &sh)) {
        return false;
    }
    xed_iclass_enum_t sic = xed_decoded_inst_get_iclass(&sh);
    if ((sic != XED_ICLASS_SHR && sic != XED_ICLASS_SHL) ||
        xed_decoded_inst_number_of_memory_operands(&sh) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&sh)) ||
        explicit_reg(&sh, XED_OPERAND_REG0) != dst ||
        xed_decoded_inst_get_operand_width(&sh) != w) {
        return false;
    }
    uint64_t n = xed_decoded_inst_get_unsigned_immediate(&sh) & (w - 1);
    if (n == 0) {
        return false;
    }
    size_t after_sh = next + xed_decoded_inst_get_length(&sh);
    if (branch_target_in(targets, next, after_sh)) {
        REFUSE("a branch targets the shift");
    }
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, after_sh, &use)) {
        return false;
    }
    xed_iclass_enum_t uic = xed_decoded_inst_get_iclass(&use);
    if (uic == XED_ICLASS_AND &&
        xed_decoded_inst_number_of_memory_operands(&use) == 0 &&
        explicit_reg(&use, XED_OPERAND_REG0) == dst &&
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&use))) {
        int64_t m = xed_decoded_inst_get_signed_immediate(&use);
        if (m < 0) {
            REFUSE("the mask keeps rotated-in bits");
        }
        uint64_t um = (uint64_t) m;
        bool ok = sic == XED_ICLASS_SHR
            ? (w - n >= 63 || um < ((uint64_t) 1 << (w - n)))
            : ((um & (((uint64_t) 1 << n) - 1)) == 0);
        if (!ok) {
            REFUSE("the mask keeps rotated-in bits");
        }
        return true;                    // AND rewrites every flag anyway
    }
    if (uic == XED_ICLASS_MOVZX && sic == XED_ICLASS_SHR &&
        xed_decoded_inst_number_of_memory_operands(&use) == 0) {
        xed_reg_enum_t s = explicit_reg(&use, XED_OPERAND_REG1);
        unsigned sw = s == XED_REG_INVALID ? 0 :
            xed_get_register_width_bits64(s);
        if (s == XED_REG_INVALID || xed_get_largest_enclosing_register(s) !=
                xed_get_largest_enclosing_register(dst) || sw == 0 ||
            n > w - sw) {
            REFUSE("the mask keeps rotated-in bits");
        }
        if (flags_live_after(inst, len, after_sh, FLAG_ARITH)) {
            REFUSE("the shift's flags are live");
        }
        return true;
    }
    REFUSE("no masking consumer follows");
}

// 9. `MOVZX r32, r8 ; CMP r32, imm8u` (or TEST r32, r32) feeding an equality
// or unsigned condition is `CMP r8, imm8` (TEST r8, r8): the extension exists
// only to widen an operand the byte form compares identically. The extended
// register must die with the consumer. With a memory source it is
// `CMP BYTE PTR [mem], imm8`, the arm "load foldable into compare" does not
// reach because its producer is a plain MOV.
static bool movzx_cmp(const uint8_t *inst, size_t len, const uint8_t *targets,
                      size_t next, const xed_decoded_inst_t *d,
                      const char **why, bool want_mem)
{
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOVZX ||
        (xed_decoded_inst_number_of_memory_operands(d) != 0) != want_mem) {
        return false;
    }
    xed_reg_enum_t dst = explicit_reg(d, XED_OPERAND_REG0);
    if (dst == XED_REG_INVALID) {
        return false;
    }
    unsigned srcw = want_mem ? xed_decoded_inst_get_memory_operand_length(d, 0) * 8
        : (explicit_reg(d, XED_OPERAND_REG1) == XED_REG_INVALID ? 0 :
           xed_get_register_width_bits64(explicit_reg(d, XED_OPERAND_REG1)));
    if (srcw != 8) {
        return false;
    }
    xed_decoded_inst_t cmp;
    if (!decode_at(inst, len, next, &cmp)) {
        return false;
    }
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&cmp);
    bool is_test;
    if (cic == XED_ICLASS_CMP &&
        xed_decoded_inst_number_of_memory_operands(&cmp) == 0 &&
        explicit_reg(&cmp, XED_OPERAND_REG0) == dst &&
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&cmp))) {
        int64_t v = xed_decoded_inst_get_signed_immediate(&cmp);
        if (v < 0 || v > 255) {
            return false;
        }
        is_test = false;
    } else if (cic == XED_ICLASS_TEST &&
               xed_decoded_inst_number_of_memory_operands(&cmp) == 0 &&
               explicit_reg(&cmp, XED_OPERAND_REG0) == dst &&
               explicit_reg(&cmp, XED_OPERAND_REG1) == dst) {
        is_test = true;
    } else {
        return false;
    }
    size_t after_cmp = next + xed_decoded_inst_get_length(&cmp);
    if (branch_target_in(targets, next, after_cmp)) {
        REFUSE("a branch targets the compare");
    }
    xed_decoded_inst_t use;
    if (!decode_at(inst, len, after_cmp, &use)) {
        return false;
    }
    xed_iclass_enum_t uic = xed_decoded_inst_get_iclass(&use);
    if (!(is_test ? cc_is_zero_test(uic) : cc_is_unsigned(uic))) {
        REFUSE("a signed condition (or no condition) reads the compare");
    }
    xed_reg_enum_t dst64 = xed_get_largest_enclosing_register(dst);
    bool live = is_jcc(&use)
        ? reg_live_after_branch(inst, len, after_cmp, dst64)
        : reg_live_after(inst, len, after_cmp +
              xed_decoded_inst_get_length(&use), dst64);
    if (live) {
        REFUSE("the extended value is live afterward");
    }
    return true;
}

static bool c_movzx_cmp_reg(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset,
                            size_t next, const xed_decoded_inst_t *d,
                            const char **why)
{
    (void) offset;
    return movzx_cmp(inst, len, targets, next, d, why, false);
}

static bool c_movzx_cmp_mem(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset,
                            size_t next, const xed_decoded_inst_t *d,
                            const char **why)
{
    (void) offset;
    return movzx_cmp(inst, len, targets, next, d, why, true);
}

// 10. `CALL f ; RET` -- a call in tail position that was not made a jump.
// Counted as a shape; the bytes cannot show what refused the sibcall (a
// landing pad in the LSDA, stack-argument mismatch).
static bool c_call_ret(const uint8_t *inst, size_t len,
                       const uint8_t *targets, size_t offset, size_t next,
                       const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) offset;
    if (xed_decoded_inst_get_category(d) != XED_CATEGORY_CALL ||
        xed_decoded_inst_get_branch_displacement_width(d) == 0) {
        return false;
    }
    xed_decoded_inst_t x;
    if (!decode_at(inst, len, next, &x)) {
        return false;
    }
    if (is_ret(&x)) {
        return true;
    }
    if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_POP) {
        xed_decoded_inst_t y;
        if (decode_at(inst, len, next + xed_decoded_inst_get_length(&x), &y) &&
            is_ret(&y)) {
            REFUSE("one POP intervenes (POP ; JMP f)");
        }
    }
    return false;
}

// A frame-slot MOV: base RSP or RBP, no index. Returns the GPR moved and
// fills the slot's address; `store` says which direction.
static xed_reg_enum_t frame_slot_mov(const xed_decoded_inst_t *x, bool store,
                                     xed_reg_enum_t *base, int64_t *disp,
                                     unsigned *width)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(x);
    bool vec = ic == XED_ICLASS_MOVUPS || ic == XED_ICLASS_MOVAPS ||
        ic == XED_ICLASS_MOVDQU || ic == XED_ICLASS_MOVDQA;
    if ((ic != XED_ICLASS_MOV && !vec) ||
        xed_decoded_inst_number_of_memory_operands(x) != 1 ||
        xed_decoded_inst_mem_written(x, 0) != store ||
        xed_decoded_inst_get_index_reg(x, 0) != XED_REG_INVALID ||
        xed_decoded_inst_get_seg_reg(x, 0) != XED_REG_INVALID) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_base_reg(x, 0);
    if (b != XED_REG_RSP && b != XED_REG_RBP) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t r = explicit_reg(x, XED_OPERAND_REG0);
    if (r == XED_REG_INVALID || (ic == XED_ICLASS_MOV &&
            xed_reg_class(r) != XED_REG_CLASS_GPR)) {
        return XED_REG_INVALID;
    }
    *base = b;
    *disp = xed_decoded_inst_get_memory_displacement(x, 0);
    *width = xed_decoded_inst_get_memory_operand_length(x, 0);
    return r;
}

// 11. A store to a frame slot followed at once by a load of the identical
// slot: the value is still in the store's source register, so the load is a
// register copy, or nothing when it targets that register (#29's sibling
// shape; the "Forward a spill slot to the reload of it" LLVM change).
static bool c_store_reload(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_reg_enum_t b1, b2; int64_t d1, d2; unsigned w1, w2;
    xed_reg_enum_t src = frame_slot_mov(d, true, &b1, &d1, &w1);
    if (src == XED_REG_INVALID) {
        return false;
    }
    xed_decoded_inst_t ld;
    if (!decode_at(inst, len, next, &ld)) {
        return false;
    }
    xed_reg_enum_t dst = frame_slot_mov(&ld, false, &b2, &d2, &w2);
    if (dst == XED_REG_INVALID || b1 != b2 || d1 != d2 || w1 != w2) {
        return false;
    }
    if (branch_target_in(targets, next, next + xed_decoded_inst_get_length(&ld))) {
        REFUSE("a branch targets the reload");
    }
    if (dst != src) {
        REFUSE("into another register (a copy, not a deletion)");
    }
    return true;
}

// 12. A frame slot loaded into a register that is immediately stored to
// another frame slot and then dies: an aggregate copied stack-to-stack
// through a register. No instruction-level rewrite exists; this is the
// advisory class "copy the compiler failed to elide", sized so the LLVM
// question (memcpy/move elision, Rust in particular) has a number.
static bool c_stack_copy(const uint8_t *inst, size_t len,
                         const uint8_t *targets, size_t offset, size_t next,
                         const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_reg_enum_t b1, b2; int64_t d1, d2; unsigned w1, w2;
    xed_reg_enum_t r = frame_slot_mov(d, false, &b1, &d1, &w1);
    if (r == XED_REG_INVALID) {
        return false;
    }
    xed_decoded_inst_t st;
    if (!decode_at(inst, len, next, &st)) {
        return false;
    }
    if (frame_slot_mov(&st, true, &b2, &d2, &w2) != r || w1 != w2) {
        return false;
    }
    size_t after = next + xed_decoded_inst_get_length(&st);
    if (branch_target_in(targets, next, after)) {
        REFUSE("a branch targets the store");
    }
    if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
        REFUSE("vector copy (liveness not modeled)");
    }
    if (reg_live_after_branch(inst, len, after,
            xed_get_largest_enclosing_register(r))) {
        REFUSE("the register is live afterward (load and spill)");
    }
    return true;
}

// === 2026-12-07: LLVM's open backend:X86 missed-optimization issues ===
//
// The issues on that list whose shape a binary can show and x86lint does not
// yet report. Each predicate names its issue; TODO.md "LLVM missed-optimization
// census" has the corpus figures.

// The section scan_section is on, for a candidate that needs the function
// ranges rather than the window.
static const corpus_section *g_sec;

// The condition-code number (the low nibble of the Jcc opcode) a CMOVcc,
// SETcc or Jcc tests, or -1.
static int cc_of(xed_iclass_enum_t ic)
{
    switch (ic) {
    case XED_ICLASS_CMOVO: case XED_ICLASS_SETO: case XED_ICLASS_JO: return 0;
    case XED_ICLASS_CMOVNO: case XED_ICLASS_SETNO: case XED_ICLASS_JNO: return 1;
    case XED_ICLASS_CMOVB: case XED_ICLASS_SETB: case XED_ICLASS_JB: return 2;
    case XED_ICLASS_CMOVNB: case XED_ICLASS_SETNB: case XED_ICLASS_JNB: return 3;
    case XED_ICLASS_CMOVZ: case XED_ICLASS_SETZ: case XED_ICLASS_JZ: return 4;
    case XED_ICLASS_CMOVNZ: case XED_ICLASS_SETNZ: case XED_ICLASS_JNZ: return 5;
    case XED_ICLASS_CMOVBE: case XED_ICLASS_SETBE: case XED_ICLASS_JBE: return 6;
    case XED_ICLASS_CMOVNBE: case XED_ICLASS_SETNBE: case XED_ICLASS_JNBE: return 7;
    case XED_ICLASS_CMOVS: case XED_ICLASS_SETS: case XED_ICLASS_JS: return 8;
    case XED_ICLASS_CMOVNS: case XED_ICLASS_SETNS: case XED_ICLASS_JNS: return 9;
    case XED_ICLASS_CMOVP: case XED_ICLASS_SETP: case XED_ICLASS_JP: return 10;
    case XED_ICLASS_CMOVNP: case XED_ICLASS_SETNP: case XED_ICLASS_JNP: return 11;
    case XED_ICLASS_CMOVL: case XED_ICLASS_SETL: case XED_ICLASS_JL: return 12;
    case XED_ICLASS_CMOVNL: case XED_ICLASS_SETNL: case XED_ICLASS_JNL: return 13;
    case XED_ICLASS_CMOVLE: case XED_ICLASS_SETLE: case XED_ICLASS_JLE: return 14;
    case XED_ICLASS_CMOVNLE: case XED_ICLASS_SETNLE: case XED_ICLASS_JNLE: return 15;
    default: return -1;
    }
}

static bool is_cmov_be_a(const xed_decoded_inst_t *d)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    return ic == XED_ICLASS_CMOVBE || ic == XED_ICLASS_CMOVNBE;
}

static uint64_t eff_imm(const xed_decoded_inst_t *d)
{
    unsigned w = xed_decoded_inst_get_operand_width(d);
    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
    return (uint64_t) xed_decoded_inst_get_signed_immediate(d) & m;
}

// reg_live_after with the SysV ABI applied at a RET, where the scratch
// registers that carry no return value (RCX, RSI, RDI, R8-R11) are dead, and
// with the zeroing idioms counted as writes rather than reads. A Jcc splits
// the walk once, as reg_live_after_branch does. LIVE on anything unknown.
static bool abi_reg_live(const uint8_t *inst, size_t len, size_t offset,
                         xed_reg_enum_t r64, int depth)
{
    for (int step = 0; step < 16 && offset < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, offset, &x)) {
            return true;
        }
        size_t after = offset + xed_decoded_inst_get_length(&x);
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&x);
        xed_reg_enum_t a = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0);
        xed_reg_enum_t b = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG1);
        if ((ic == XED_ICLASS_XOR || ic == XED_ICLASS_SUB) && a == b &&
            xed_reg_class(a) == XED_REG_CLASS_GPR &&
            xed_get_register_width_bits64(a) >= 32 &&
            xed_get_largest_enclosing_register(a) == r64) {
            return false;
        }
        if (inst_reads_reg64(&x, r64)) {
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_RET) {
            switch (r64) {
            case XED_REG_RCX: case XED_REG_RSI: case XED_REG_RDI:
            case XED_REG_R8: case XED_REG_R9: case XED_REG_R10:
            case XED_REG_R11:
                return false;
            default:
                return true;
            }
        }
        if (cat == XED_CATEGORY_COND_BR && depth == 0 &&
            xed_decoded_inst_get_branch_displacement_width(&x) != 0) {
            int64_t t = (int64_t) after +
                xed_decoded_inst_get_branch_displacement(&x);
            if (t < 0 || (uint64_t) t >= (uint64_t) len) {
                return true;
            }
            return abi_reg_live(inst, len, after, r64, 1) ||
                   abi_reg_live(inst, len, (size_t) t, r64, 1);
        }
        if (cat == XED_CATEGORY_UNCOND_BR && depth == 0 &&
            xed_decoded_inst_get_branch_displacement_width(&x) != 0) {
            int64_t t = (int64_t) after +
                xed_decoded_inst_get_branch_displacement(&x);
            if (t < 0 || (uint64_t) t >= (uint64_t) len) {
                return true;
            }
            return abi_reg_live(inst, len, (size_t) t, r64, 1);
        }
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
            cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
            cat == XED_CATEGORY_INTERRUPT) {
            return true;
        }
        if (redefines_reg_ge32(&x, r64)) {
            return false;
        }
        offset = after;
    }
    return true;
}

// Flags: dead at a CALL too, which neither ABI preserves them across.
static bool abi_flags_live(const uint8_t *inst, size_t len, size_t offset)
{
    return flags_live_after_ext(inst, len, offset, FLAG_ARITH, true);
}

// Whether the function holding `offset` contains an EVEX instruction, cached
// for the last function asked about.
static bool function_has_evex(const uint8_t *inst, size_t len, size_t offset)
{
    static const corpus_section *sec;
    static size_t lo = 1, hi = 0;
    static bool has;
    if (sec == g_sec && offset >= lo && offset < hi) {
        return has;
    }
    sec = g_sec;
    lo = 1; hi = 0; has = false;
    for (size_t i = 0; g_sec != NULL && i < g_sec->nranges; ++i) {
        if (offset >= g_sec->ranges[i].start && offset < g_sec->ranges[i].end) {
            lo = g_sec->ranges[i].start;
            hi = g_sec->ranges[i].end;
            break;
        }
    }
    if (lo > hi) {
        return false;
    }
    for (size_t off = lo; off < hi && off < len;) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            off += 1;
            continue;
        }
        if (xed3_operand_get_vexvalid(&x) == 2) {
            has = true;
            break;
        }
        off += xed_decoded_inst_get_length(&x);
    }
    return has;
}

// #206963. A VEX instruction whose memory operand needs a disp32, where the
// EVEX form's compressed disp8*N reaches the same address: the EVEX prefix
// is 1-2 bytes longer, the displacement 3 shorter. Decided by building the
// EVEX encoding from the VEX fields and decoding it: the scale N is what XED
// reports for a disp8 of 1, and the rewrite must disassemble exactly as the
// original. Needs AVX512VL on the target (AVX512F for the scalar forms).
static bool c_evex_disp8(const uint8_t *inst, size_t len,
                         const uint8_t *targets, size_t offset, size_t next,
                         const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) len;
    if (xed3_operand_get_vexvalid(d) != 1 ||
        xed_decoded_inst_number_of_memory_operands(d) == 0 ||
        xed_decoded_inst_get_memory_displacement_width_bits(d, 0) != 32) {
        return false;
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(d, 0);
    if (base == XED_REG_INVALID || base == XED_REG_RIP ||
        base == XED_REG_EIP) {
        return false;                   // no disp8 form at all
    }
    const uint8_t *p = inst + offset;
    size_t n = next - offset, v = 0;
    while (v < n && (p[v] == 0x2E || p[v] == 0x36 || p[v] == 0x3E ||
                     p[v] == 0x26 || p[v] == 0x64 || p[v] == 0x65 ||
                     p[v] == 0x67)) {
        ++v;
    }
    if (v + 3 >= n || (p[v] != 0xC4 && p[v] != 0xC5)) {
        REFUSE("prefix layout not understood");
    }
    unsigned R, X, B, W, map, vvvv, L, pp;
    size_t op;
    if (p[v] == 0xC5) {
        R = (p[v + 1] >> 7) & 1; X = 1; B = 1; map = 1; W = 0;
        vvvv = (p[v + 1] >> 3) & 15; L = (p[v + 1] >> 2) & 1;
        pp = p[v + 1] & 3; op = v + 2;
    } else {
        R = (p[v + 1] >> 7) & 1; X = (p[v + 1] >> 6) & 1;
        B = (p[v + 1] >> 5) & 1; map = p[v + 1] & 31;
        W = (p[v + 2] >> 7) & 1; vvvv = (p[v + 2] >> 3) & 15;
        L = (p[v + 2] >> 2) & 1; pp = p[v + 2] & 3; op = v + 3;
    }
    if (map < 1 || map > 3) {
        REFUSE("no EVEX form (opcode map)");
    }
    if (op + 1 >= n) {
        REFUSE("prefix layout not understood");
    }
    uint8_t modrm = p[op + 1];
    if ((modrm >> 6) != 2) {
        REFUSE("prefix layout not understood");
    }
    size_t dpos = op + 2 + ((modrm & 7) == 4 ? 1 : 0);
    if (dpos + 4 > n) {
        REFUSE("prefix layout not understood");
    }

    uint8_t e[XED_MAX_INSTRUCTION_BYTES + 4];
    size_t k = 0;
    memcpy(e, p, v);
    k = v;
    e[k++] = 0x62;
    e[k++] = (uint8_t) ((R << 7) | (X << 6) | (B << 5) | (1u << 4) | map);
    e[k++] = (uint8_t) ((W << 7) | (vvvv << 3) | (1u << 2) | pp);
    e[k++] = (uint8_t) ((L << 5) | (1u << 3));
    e[k++] = p[op];
    e[k++] = (uint8_t) ((modrm & 0x3F) | 0x40);
    if ((modrm & 7) == 4) {
        e[k++] = p[op + 2];
    }
    size_t d8 = k++;
    memcpy(e + k, p + dpos + 4, n - (dpos + 4));
    k += n - (dpos + 4);

    // VEX ignores W for many forms whose EVEX twin fixes it by element
    // size: try the VEX value, then the other. The disassembly check below
    // is what makes either choice safe.
    xed_decoded_inst_t x;
    e[d8] = 1;
    bool found = false;
    for (int t = 0; t < 2 && !found; ++t) {
        e[v + 2] = (uint8_t) (((W ^ (unsigned) t) << 7) | (vvvv << 3) |
                              (1u << 2) | pp);
        decode_init(&x);
        found = xed_decode(&x, e, (unsigned) k) == XED_ERROR_NONE &&
            xed_decoded_inst_get_iclass(&x) == xed_decoded_inst_get_iclass(d) &&
            xed_decoded_inst_get_length(&x) == k;
    }
    if (!found) {
        REFUSE("no EVEX form");
    }
    int64_t N = xed_decoded_inst_get_memory_displacement(&x, 0);
    int64_t disp = xed_decoded_inst_get_memory_displacement(d, 0);
    if (N <= 0 || disp % N != 0) {
        REFUSE("displacement not a multiple of N");
    }
    if (disp / N < -128 || disp / N > 127) {
        REFUSE("beyond disp8*N");
    }
    e[d8] = (uint8_t) (int8_t) (disp / N);
    decode_init(&x);
    char a[160], b[160];
    if (xed_decode(&x, e, (unsigned) k) != XED_ERROR_NONE ||
        !xed_format_context(XED_SYNTAX_INTEL, d, a, sizeof(a), 0, NULL, NULL) ||
        !xed_format_context(XED_SYNTAX_INTEL, &x, b, sizeof(b), 0, NULL, NULL) ||
        strcmp(a, b) != 0) {
        REFUSE("the EVEX form disassembles differently");
    }
    if (k >= n) {
        return false;
    }
    // The rewrite needs AVX-512, which most VEX code (AVX2 dispatch paths)
    // cannot assume. Count only a function that already runs EVEX code.
    if (!function_has_evex(inst, len, offset)) {
        REFUSE("the function has no EVEX code (not an AVX-512 path)");
    }
    return true;
}

// #113965, census only: every CMOVBE/CMOVNBE, which Intel's P-cores run as
// two uops where every other CMOVcc is one.
static bool c_cmov_be_all(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    return is_cmov_be_a(d);
}

// #113965. A CMP whose flags reach a CMOVBE or CMOVNBE, where swapping the
// operands (CMP a, b -> CMP b, a; BE <-> AE, A <-> B, LE <-> GE, L <-> G) or,
// for an immediate, comparing against C + 1 (BE -> B, A -> AE, LE -> L,
// G -> GE) leaves fewer two-uop readers. Every reader up to the next flag
// write or the first Jcc must translate, no edge may enter among them, and
// the flags must be dead after, since the new CMP sets different ones.
static bool c_cmov_be_swap(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_CMP) {
        return false;
    }
    int cc[8];
    bool two_uop[8], cmovset[8];
    int nr = 0;
    bool other_reader = false, any = false, killed = false;
    size_t off = next, jcc_at = SIZE_MAX;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            break;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&x);
        bool reads = fi != NULL &&
            flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) != 0;
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (reads) {
            int c = cc_of(xed_decoded_inst_get_iclass(&x));
            if (c < 0 || nr == 8) {
                other_reader = true;
            } else {
                cmovset[nr] = cat != XED_CATEGORY_COND_BR;
                two_uop[nr] = cmovset[nr] && (c == 6 || c == 7);
                any |= is_cmov_be_a(&x);
                cc[nr++] = c;
            }
            if (cat == XED_CATEGORY_COND_BR) {
                jcc_at = off;
                off += xed_decoded_inst_get_length(&x);
                break;
            }
        }
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_RET || cat == XED_CATEGORY_COND_BR) {
            break;
        }
        off += xed_decoded_inst_get_length(&x);
        if (fi != NULL && !xed_simple_flag_get_may_write(fi) &&
            (flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) &
             FLAG_ARITH) == FLAG_ARITH) {
            killed = true;
            break;
        }
    }
    if (!any) {
        return false;
    }
    if (other_reader) {
        REFUSE("a reader that is not CMOVcc/SETcc/Jcc");
    }
    if (branch_target_in(targets, next, off)) {
        REFUSE("an edge enters among the readers");
    }
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(d));
    int before = 0, after = 0;
    for (int i = 0; i < nr; ++i) {
        int c = cc[i], t;
        if (!imm) {
            static const int SWAP[16] = {-1, -1, 7, 6, 4, 5, 3, 2,
                                         -1, -1, -1, -1, 15, 14, 13, 12};
            t = SWAP[c];
        } else {
            static const int PLUS1[16] = {-1, -1, -1, -1, -1, -1, 2, 3,
                                          -1, -1, -1, -1, -1, -1, 12, 13};
            t = PLUS1[c];
        }
        if (t < 0) {
            REFUSE(imm ? "a reader C+1 cannot express"
                       : "a reader the swap cannot express");
        }
        before += two_uop[i];
        after += cmovset[i] && (t == 6 || t == 7);
    }
    if (imm) {
        unsigned w = xed_decoded_inst_get_operand_width(d);
        uint64_t c = eff_imm(d);
        uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
        if (c == m || c == (m >> 1)) {
            REFUSE("C+1 wraps");
        }
        int64_t s = xed_decoded_inst_get_signed_immediate(d);
        if (xed_decoded_inst_get_immediate_width_bits(d) == 8 && s == 127) {
            REFUSE("C+1 needs a wider immediate");
        }
    }
    if (after >= before) {
        REFUSE("no fewer two-uop readers");
    }
    if (jcc_at != SIZE_MAX) {
        xed_decoded_inst_t j;
        decode_at(inst, len, jcc_at, &j);
        int64_t t = direct_target(&j, off, len);
        if (abi_flags_live(inst, len, off) || t < 0 ||
            abi_flags_live(inst, len, (size_t) t)) {
            REFUSE("the flags are live afterward");
        }
    } else if (!killed && abi_flags_live(inst, len, off)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

static bool names_wide_vector(const xed_decoded_inst_t *x, bool writes_only)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) ||
            (writes_only && !xed_operand_written(op))) {
            continue;
        }
        xed_reg_class_enum_t rc =
            xed_reg_class(xed_decoded_inst_get_reg(x, name));
        if (rc == XED_REG_CLASS_YMM || rc == XED_REG_CLASS_ZMM) {
            return true;
        }
    }
    return false;
}

// #215488, the provable half. A VZEROUPPER reached on the straight line from
// another with no YMM/ZMM write, call or incoming edge between: the upper
// halves are already zero.
static bool c_vzu_repeat(const uint8_t *inst, size_t len,
                         const uint8_t *targets, size_t offset, size_t next,
                         const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_VZEROUPPER &&
        xed_decoded_inst_get_iclass(d) != XED_ICLASS_VZEROALL) {
        return false;
    }
    const char *bar = NULL;
    size_t off = next;
    for (int step = 0; step < 64 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_VZEROUPPER) {
            if (bar != NULL) {
                REFUSE(bar);
            }
            if (branch_target_in(targets, next, off + 1)) {
                REFUSE("an edge enters before the second");
            }
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_RET || cat == XED_CATEGORY_UNCOND_BR) {
            return false;
        }
        if (cat == XED_CATEGORY_CALL && bar == NULL) {
            bar = "a call between";
        }
        if (bar == NULL && names_wide_vector(&x, true)) {
            bar = "a YMM/ZMM write between";
        }
        off += xed_decoded_inst_get_length(&x);
    }
    return false;
}

// #215488, the issue's own shape. A VZEROUPPER in a function that names no
// YMM or ZMM register at all. It is dead only if no caller hands the function
// dirty upper halves, which compilers avoid except when passing __m256
// arguments, so this is a heuristic count, not a proof.
static bool c_vzu_no_wide(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) targets; (void) next;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_VZEROUPPER) {
        return false;
    }
    const corpus_range *r = NULL;
    for (size_t i = 0; g_sec != NULL && i < g_sec->nranges; ++i) {
        if (offset >= g_sec->ranges[i].start && offset < g_sec->ranges[i].end) {
            r = &g_sec->ranges[i];
            break;
        }
    }
    if (r == NULL || !g_sec->by_symbol) {
        REFUSE("no function symbol");
    }
    for (size_t off = r->start; off < r->end && off < len;) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            off += 1;
            continue;
        }
        if (names_wide_vector(&x, false)) {
            REFUSE("the function names a YMM/ZMM register");
        }
        off += xed_decoded_inst_get_length(&x);
    }
    return true;
}

// #195589 and #58636. CMP r, X ; Jcc T ; ... ; SUB r, X (or ADD r, -X) on
// the fall-through: SUB sets exactly CMP's flags, so it can move up and
// replace the compare, provided r is dead on the taken path, nothing between
// reads r or the flags, no edge enters at the Jcc or after it, and the flags
// the original SUB/ADD left are not read (ADD -X sets a different CF; an
// intervening flag write would be exposed).
static bool c_cmp_then_sub(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_CMP ||
        xed_decoded_inst_number_of_memory_operands(d) != 0) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t s = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(d));
    if (xed_reg_class(r) != XED_REG_CLASS_GPR || (!imm &&
        xed_reg_class(s) != XED_REG_CLASS_GPR)) {
        return false;
    }
    xed_reg_enum_t r64 = xed_get_largest_enclosing_register(r);
    xed_reg_enum_t s64 = imm ? XED_REG_INVALID :
        xed_get_largest_enclosing_register(s);
    unsigned w = xed_decoded_inst_get_operand_width(d);
    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
    xed_decoded_inst_t j;
    if (!decode_at(inst, len, next, &j) ||
        xed_decoded_inst_get_category(&j) != XED_CATEGORY_COND_BR ||
        cc_of(xed_decoded_inst_get_iclass(&j)) < 0) {
        return false;
    }
    size_t fall = next + xed_decoded_inst_get_length(&j);
    int64_t tgt = direct_target(&j, fall, len);
    bool between_flags = false;
    size_t off = fall;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&x);
        if ((ic == XED_ICLASS_SUB || ic == XED_ICLASS_ADD) &&
            xed_decoded_inst_number_of_memory_operands(&x) == 0 &&
            xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) == r) {
            bool same;
            if (imm) {
                same = xed_operand_values_has_immediate(
                           xed_decoded_inst_operands_const(&x)) &&
                    xed_decoded_inst_get_operand_width(&x) == w &&
                    eff_imm(&x) == (ic == XED_ICLASS_SUB ? eff_imm(d)
                                                         : (-eff_imm(d)) & m);
            } else {
                same = ic == XED_ICLASS_SUB &&
                    xed_decoded_inst_get_reg(&x, XED_OPERAND_REG1) == s;
            }
            if (!same) {
                return false;
            }
            if (branch_target_in(targets, next, after)) {
                REFUSE("an edge enters at the Jcc or after it");
            }
            if (tgt < 0 || abi_reg_live(inst, len, (size_t) tgt, r64, 0)) {
                REFUSE("the register is read on the taken path");
            }
            if ((ic == XED_ICLASS_ADD || between_flags) &&
                abi_flags_live(inst, len, after)) {
                REFUSE("the ADD/SUB's flags are read afterward");
            }
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
            inst_reads_reg64(&x, r64) || inst_writes_reg64(&x, r64) ||
            (s64 != XED_REG_INVALID && inst_writes_reg64(&x, s64))) {
            return false;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&x);
        if (fi != NULL) {
            if (flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) != 0) {
                return false;
            }
            between_flags |= flag_set_to_mask(
                xed_simple_flag_get_written_flag_set(fi)) != 0;
        }
        off = after;
    }
    return false;
}

// #43757. ADD r, -1 (or SUB r, 1) ; CMP r, -1 ; JE/JNE: the result is -1
// exactly when the old value was 0, which is the decrement's carry (borrow
// for SUB), so JNB/JB (JB/JNB for SUB) on the decrement's own CF replaces
// the compare. DEC sets no CF, so it is counted and refused. The flags left
// past the branch differ, so they must be dead on both successors.
static bool c_dec_cmp_minus_one(const uint8_t *inst, size_t len,
                                const uint8_t *targets, size_t offset,
                                size_t next, const xed_decoded_inst_t *d,
                                const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if ((ic != XED_ICLASS_ADD && ic != XED_ICLASS_SUB &&
         ic != XED_ICLASS_DEC) ||
        xed_decoded_inst_number_of_memory_operands(d) != 0) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned w = xed_decoded_inst_get_operand_width(d);
    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
    if (ic != XED_ICLASS_DEC) {
        if (!xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(d)) ||
            eff_imm(d) != (ic == XED_ICLASS_ADD ? m : 1)) {
            return false;
        }
    }
    xed_decoded_inst_t c, j;
    if (!decode_at(inst, len, next, &c) ||
        xed_decoded_inst_get_iclass(&c) != XED_ICLASS_CMP ||
        xed_decoded_inst_number_of_memory_operands(&c) != 0 ||
        xed_decoded_inst_get_reg(&c, XED_OPERAND_REG0) != r ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&c)) ||
        eff_imm(&c) != m) {
        return false;
    }
    size_t jat = next + xed_decoded_inst_get_length(&c);
    if (!decode_at(inst, len, jat, &j)) {
        return false;
    }
    xed_iclass_enum_t jc = xed_decoded_inst_get_iclass(&j);
    if (jc != XED_ICLASS_JZ && jc != XED_ICLASS_JNZ) {
        return false;
    }
    if (ic == XED_ICLASS_DEC) {
        REFUSE("DEC sets no CF");
    }
    size_t fall = jat + xed_decoded_inst_get_length(&j);
    if (branch_target_in(targets, next, fall)) {
        REFUSE("an edge enters at the CMP or the Jcc");
    }
    int64_t t = direct_target(&j, fall, len);
    if (abi_flags_live(inst, len, fall) || t < 0 ||
        abi_flags_live(inst, len, (size_t) t)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// === 2026-12-08: GCC's open x86 missed-optimization bugs ===
//
// The bugs on gcc.gnu.org with the missed-optimization keyword and an x86
// target whose shape a binary can show and that x86lint, this file and the
// LLVM block above do not already cover. Each predicate names its PRs;
// TODO.md "GCC missed-optimization census" has the corpus figures.

static bool gpr_3264(xed_reg_enum_t r)
{
    return xed_reg_class(r) == XED_REG_CLASS_GPR &&
        xed_get_register_width_bits64(r) >= 32;
}

static bool has_imm(const xed_decoded_inst_t *d)
{
    return xed_operand_values_has_immediate(xed_decoded_inst_operands_const(d));
}

static bool reg_only(const xed_decoded_inst_t *d)
{
    return xed_decoded_inst_number_of_memory_operands(d) == 0;
}

static xed_reg_enum_t fam(xed_reg_enum_t r)
{
    return xed_get_largest_enclosing_register(r);
}

static bool is_cf_flags_writer(const xed_decoded_inst_t *x)
{
    const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(x);
    return fi != NULL && !xed_simple_flag_get_may_write(fi) &&
        (flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
         flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi))) ==
        FLAG_ARITH;
}

// The flags reader at `off`: 0 if `off` reads no flags (no match), -1 if it
// reads a flag outside `ok` or the flags stay live past it (down both
// successors of a Jcc; *why set), else 1. *end is the reader's end, *rd the
// flags it reads.
static int lone_flag_reader(const uint8_t *inst, size_t len, size_t off,
                            uint32_t ok, size_t *end, uint32_t *rd,
                            const char **why)
{
    xed_decoded_inst_t c;
    if (!decode_at(inst, len, off, &c)) {
        return 0;
    }
    const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&c);
    uint32_t r = fi == NULL ? 0 :
        flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
    if (r == 0) {
        return 0;
    }
    *end = off + xed_decoded_inst_get_length(&c);
    *rd = r;
    if ((r & ~ok) != 0) {
        *why = "a reader needs a flag the rewrite changes";
        return -1;
    }
    if (xed_decoded_inst_get_category(&c) == XED_CATEGORY_COND_BR) {
        int64_t t = direct_target(&c, *end, len);
        if (!is_jcc(&c) || t < 0) {
            return 0;
        }
        if (abi_flags_live(inst, len, *end) ||
            abi_flags_live(inst, len, (size_t) t)) {
            *why = "the flags are live afterward";
            return -1;
        }
        return 1;
    }
    // An ADC/SBB rewrites every flag from the CF it read.
    if (!is_cf_flags_writer(&c) && abi_flags_live(inst, len, *end)) {
        *why = "the flags are live afterward";
        return -1;
    }
    return 1;
}

// MOV rM, 1 followed by SHL rM, CL or SHLX rD, rM, rN: the mask 1 << n.
static bool one_shl_mask(const uint8_t *inst, size_t len, size_t next,
                         const xed_decoded_inst_t *d, xed_reg_enum_t *mask,
                         xed_reg_enum_t *count, unsigned *w, size_t *end)
{
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV || !reg_only(d) ||
        !has_imm(d) || xed_decoded_inst_get_unsigned_immediate(d) != 1) {
        return false;
    }
    xed_reg_enum_t m = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_decoded_inst_t s;
    if (!gpr_3264(m) || !decode_at(inst, len, next, &s) || !reg_only(&s)) {
        return false;
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&s);
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(&s, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(&s, XED_OPERAND_REG1);
    if (ic == XED_ICLASS_SHL && fam(r0) == fam(m) && r1 == XED_REG_CL) {
        *mask = r0;
        *count = XED_REG_RCX;
    } else if (ic == XED_ICLASS_SHLX && fam(r1) == fam(m)) {
        *mask = r0;
        *count = fam(xed_decoded_inst_get_reg(&s, XED_OPERAND_REG2));
    } else {
        return false;
    }
    *w = xed_decoded_inst_get_operand_width(&s);
    *end = next + xed_decoded_inst_get_length(&s);
    return (*w == 32 || *w == 64) && fam(*mask) != *count;
}

// PR25671, PR47769, PR80813, PR107671, PR122018, PR125907. MOV rM, 1 ;
// SHL rM, CL ; TEST rX, rM (or AND) ; JZ/JNZ with the mask dead: BT rX, rCX ;
// JNB/JB tests the same bit, BT's register index being taken modulo the
// operand width exactly as SHL's count is. BT leaves ZF alone and the rest
// undefined, so the reader may want only ZF and the flags must die past it.
static bool c_bt_mask(const uint8_t *inst, size_t len, const uint8_t *targets,
                      size_t offset, size_t next, const xed_decoded_inst_t *d,
                      const char **why)
{
    (void) offset;
    xed_reg_enum_t mask, cnt;
    unsigned w;
    size_t at;
    if (!one_shl_mask(inst, len, next, d, &mask, &cnt, &w, &at)) {
        return false;
    }
    xed_decoded_inst_t t;
    if (!decode_at(inst, len, at, &t) || !reg_only(&t) ||
        xed_decoded_inst_get_operand_width(&t) != w) {
        return false;
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&t);
    if (ic != XED_ICLASS_TEST && ic != XED_ICLASS_AND) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0);
    xed_reg_enum_t b = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG1);
    xed_reg_enum_t x;
    if (a == mask && xed_reg_class(b) == XED_REG_CLASS_GPR) {
        x = b;
    } else if (b == mask && xed_reg_class(a) == XED_REG_CLASS_GPR) {
        x = a;
    } else {
        return false;
    }
    if (fam(x) == fam(mask)) {
        return false;
    }
    size_t c = at + xed_decoded_inst_get_length(&t), end;
    uint32_t rd;
    int r = lone_flag_reader(inst, len, c, FLAG_ZF, &end, &rd, why);
    if (r <= 0) {
        return false;
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, c, fam(mask), 0)) {
        REFUSE("the mask is read afterward");
    }
    if (ic == XED_ICLASS_AND && a == x && abi_reg_live(inst, len, c, fam(x), 0)) {
        REFUSE("the AND's result is read afterward");
    }
    return true;
}

// The same mask OR'd, XOR'd or AND-NOT'd into rX with the flags dead: BTS,
// BTC, BTR rX, rCX. PR47769, PR118888, PR122018.
static bool c_bts_mask(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next,
                       const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_reg_enum_t mask, cnt;
    unsigned w;
    size_t at;
    if (!one_shl_mask(inst, len, next, d, &mask, &cnt, &w, &at)) {
        return false;
    }
    xed_decoded_inst_t t;
    if (!decode_at(inst, len, at, &t) || !reg_only(&t)) {
        return false;
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&t);
    size_t end = at + xed_decoded_inst_get_length(&t);
    if (ic == XED_ICLASS_NOT &&
        xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0) == mask) {
        at = end;                       // NOT rM ; AND rX, rM is BTR
        if (!decode_at(inst, len, at, &t) || !reg_only(&t) ||
            xed_decoded_inst_get_iclass(&t) != XED_ICLASS_AND) {
            return false;
        }
        ic = XED_ICLASS_AND;
        end = at + xed_decoded_inst_get_length(&t);
    } else if (ic == XED_ICLASS_AND) {
        return false;
    }
    xed_reg_enum_t x = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0);
    xed_reg_enum_t s = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG1);
    if (ic == XED_ICLASS_ANDN) {
        if (s != mask || xed_decoded_inst_get_reg(&t, XED_OPERAND_REG2) != x) {
            return false;
        }
    } else if ((ic != XED_ICLASS_OR && ic != XED_ICLASS_XOR &&
                ic != XED_ICLASS_AND) || s != mask) {
        return false;
    }
    if (xed_decoded_inst_get_operand_width(&t) != w || fam(x) == fam(mask) ||
        xed_reg_class(x) != XED_REG_CLASS_GPR) {
        return false;
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, end, fam(mask), 0)) {
        REFUSE("the mask is read afterward");
    }
    if (abi_flags_live(inst, len, end)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// PR25671, PR107671, PR125907. SHR/SAR rX, CL (or SHRX/SARX rD, rX, rN) ;
// TEST rX, 1 (or AND rX, 1) ; JZ/JNZ, the shifted value dead: BT rX, rCX
// tests the bit the shift brought to bit 0.
static bool c_bt_shift(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (!reg_only(d)) {
        return false;
    }
    xed_reg_enum_t v;
    if ((ic == XED_ICLASS_SHR || ic == XED_ICLASS_SAR) &&
        xed_decoded_inst_get_reg(d, XED_OPERAND_REG1) == XED_REG_CL) {
        v = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    } else if (ic == XED_ICLASS_SHRX || ic == XED_ICLASS_SARX) {
        v = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    } else {
        return false;
    }
    if (!gpr_3264(v)) {
        return false;
    }
    xed_decoded_inst_t t;
    if (!decode_at(inst, len, next, &t) || !reg_only(&t) || !has_imm(&t) ||
        (xed_decoded_inst_get_iclass(&t) != XED_ICLASS_TEST &&
         xed_decoded_inst_get_iclass(&t) != XED_ICLASS_AND) ||
        fam(xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0)) != fam(v) ||
        eff_imm(&t) != 1) {
        return false;
    }
    size_t c = next + xed_decoded_inst_get_length(&t), end;
    uint32_t rd;
    int r = lone_flag_reader(inst, len, c, FLAG_ZF, &end, &rd, why);
    if (r <= 0) {
        return false;
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, c, fam(v), 0)) {
        REFUSE("the shifted value is read afterward");
    }
    return true;
}

// PR98737, PR103090, PR110184. MOV rA, v ; LOCK XADD [m], rA, then either
// ADD rA, v (the PR's `neg ; mov ; lock xadd ; add ; sete`), whose flags are
// exactly LOCK ADD [m], v's, or CMP rA, -v ; JZ/JNZ, the old value being -v
// exactly when the new one is zero, which is LOCK ADD's ZF. shared_ptr's
// release is the second: `mov eax, -1 ; lock xadd [rdi+8], eax ; cmp eax, 1`.
// The old value must be dead.
static bool c_xadd_cmp(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV || !reg_only(d)) {
        return false;
    }
    bool imm = has_imm(d);
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t src = imm ? XED_REG_INVALID :
        xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    xed_decoded_inst_t x, c;
    if (!gpr_3264(r) || (!imm && (!gpr_3264(src) || fam(src) == fam(r))) ||
        !decode_at(inst, len, next, &x) ||
        xed_decoded_inst_get_iclass(&x) != XED_ICLASS_XADD_LOCK) {
        return false;
    }
    xed_reg_enum_t xr = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0);
    if (fam(xr) != fam(r)) {
        return false;
    }
    unsigned w = xed_decoded_inst_get_operand_width(&x);
    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
    uint64_t v = imm ? eff_imm(d) & m : 0;
    size_t at = next + xed_decoded_inst_get_length(&x);
    if (!decode_at(inst, len, at, &c) || !reg_only(&c) ||
        xed_decoded_inst_get_reg(&c, XED_OPERAND_REG0) != xr) {
        return false;
    }
    xed_iclass_enum_t ci = xed_decoded_inst_get_iclass(&c);
    bool add_form;
    if (ci == XED_ICLASS_ADD &&
        (imm ? has_imm(&c) && (eff_imm(&c) & m) == v
             : !has_imm(&c) &&
               xed_decoded_inst_get_reg(&c, XED_OPERAND_REG1) ==
                   xed_decoded_inst_get_reg(d, XED_OPERAND_REG1) &&
               xed_decoded_inst_get_operand_width(d) == w)) {
        add_form = true;
    } else if (ci == XED_ICLASS_CMP && imm && has_imm(&c)) {
        add_form = false;
    } else {
        return false;
    }
    size_t cend = at + xed_decoded_inst_get_length(&c), end;
    uint32_t rd;
    int k = lone_flag_reader(inst, len, cend, add_form ? FLAG_ARITH : FLAG_ZF,
                             &end, &rd, why);
    if (k <= 0) {
        return false;
    }
    if (!add_form && eff_imm(&c) != ((-v) & m)) {
        REFUSE("the compare is not against the negated addend");
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, cend, fam(r), 0)) {
        REFUSE("the old value is read afterward");
    }
    return true;
}

static int vec_index(xed_reg_enum_t r)
{
    switch (xed_reg_class(r)) {
    case XED_REG_CLASS_XMM: return (int) (r - XED_REG_XMM0);
    case XED_REG_CLASS_YMM: return (int) (r - XED_REG_YMM0);
    default: return 99;
    }
}

// PR124769. VEX VPERMILPS/VPERMILPD x, y, imm with a register source is
// VSHUFPS/VSHUFPD x, y, y, imm: same lanes, and map 0F takes the two-byte VEX
// that map 0F3A never can, one byte shorter when y is below 8.
static bool c_vpermil_imm(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if ((ic != XED_ICLASS_VPERMILPS && ic != XED_ICLASS_VPERMILPD) ||
        xed3_operand_get_vexvalid(d) != 1 || !has_imm(d)) {
        return false;
    }
    if (!reg_only(d)) {
        REFUSE("a memory source has no VSHUFPS form");
    }
    if (vec_index(xed_decoded_inst_get_reg(d, XED_OPERAND_REG1)) >= 8) {
        REFUSE("the source needs VEX.B, a three-byte VEX either way");
    }
    return true;
}

// PR40072. CMOVcc rB, rA ; MOV rA, rB with rB dead: CMOVNcc rA, rB.
static bool c_cmov_mov(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_category(d) != XED_CATEGORY_CMOV || !reg_only(d)) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t a = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    xed_decoded_inst_t m;
    if (!decode_at(inst, len, next, &m) ||
        xed_decoded_inst_get_iclass(&m) != XED_ICLASS_MOV || !reg_only(&m) ||
        xed_decoded_inst_get_reg(&m, XED_OPERAND_REG0) != a ||
        xed_decoded_inst_get_reg(&m, XED_OPERAND_REG1) != b) {
        return false;
    }
    size_t end = next + xed_decoded_inst_get_length(&m);
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters at the MOV");
    }
    if (abi_reg_live(inst, len, end, fam(b), 0)) {
        REFUSE("the CMOV's destination is read afterward");
    }
    return true;
}

// Does `x` end the forward walks below: control flow, or a flags write.
static bool walk_stops(const xed_decoded_inst_t *x)
{
    xed_category_enum_t cat = xed_decoded_inst_get_category(x);
    if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
        cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
        cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_INTERRUPT) {
        return true;
    }
    const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(x);
    return fi != NULL &&
        (flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
         flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi))) != 0;
}

// PR3507, PR92592, PR128290. MOV rA, rC ; SUB rA, X ; ... ; CMP rC, X with no
// flags write and rC, X intact between: the SUB already set exactly the
// flags the CMP would, so the CMP goes.
static bool c_sub_then_cmp(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV || !reg_only(d) ||
        has_imm(d)) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t c = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    xed_decoded_inst_t s;
    if (!gpr_3264(a) || !gpr_3264(c) || fam(a) == fam(c) ||
        !decode_at(inst, len, next, &s) ||
        xed_decoded_inst_get_iclass(&s) != XED_ICLASS_SUB || !reg_only(&s) ||
        xed_decoded_inst_get_reg(&s, XED_OPERAND_REG0) != a) {
        return false;
    }
    bool imm = has_imm(&s);
    xed_reg_enum_t xr = imm ? XED_REG_INVALID :
        xed_decoded_inst_get_reg(&s, XED_OPERAND_REG1);
    if (!imm && (fam(xr) == fam(a) || fam(xr) == fam(c))) {
        return false;
    }
    size_t off = next + xed_decoded_inst_get_length(&s), start = off;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_CMP && reg_only(&x) &&
            xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) == c &&
            (imm ? has_imm(&x) && eff_imm(&x) == eff_imm(&s)
                 : xed_decoded_inst_get_reg(&x, XED_OPERAND_REG1) == xr)) {
            if (branch_target_in(targets, start, after)) {
                REFUSE("an edge enters between the SUB and the CMP");
            }
            return true;
        }
        if (walk_stops(&x) || inst_writes_reg64(&x, fam(c)) ||
            (!imm && inst_writes_reg64(&x, fam(xr)))) {
            return false;
        }
        off = after;
    }
    return false;
}

// PR30315, PR93141, PR103565. ADD rA, X ; ... ; CMP rA, X ; JB (or CMP X,
// rA ; JA) with no flags write between: the sum is below an addend exactly
// when the ADD carried, so the CMP goes and the reader tests the ADD's CF.
// Also MOV rC, rA ; ADD rA, X ; ... ; CMP rA, rC, the old value kept.
static bool c_add_then_cmp(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_reg_enum_t keep = XED_REG_INVALID;      // holds the pre-ADD value
    const xed_decoded_inst_t *add = d;
    xed_decoded_inst_t s;
    size_t after_add = next;
    if (xed_decoded_inst_get_iclass(d) == XED_ICLASS_MOV && reg_only(d) &&
        !has_imm(d)) {
        keep = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
        if (!decode_at(inst, len, next, &s) ||
            xed_decoded_inst_get_reg(&s, XED_OPERAND_REG0) !=
                xed_decoded_inst_get_reg(d, XED_OPERAND_REG1) ||
            xed_decoded_inst_get_operand_width(&s) !=
                xed_decoded_inst_get_operand_width(d)) {
            return false;
        }
        add = &s;
        after_add = next + xed_decoded_inst_get_length(&s);
    }
    if (xed_decoded_inst_get_iclass(add) != XED_ICLASS_ADD || !reg_only(add)) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(add, XED_OPERAND_REG0);
    bool imm = has_imm(add);
    xed_reg_enum_t xr = imm ? XED_REG_INVALID :
        xed_decoded_inst_get_reg(add, XED_OPERAND_REG1);
    if (!gpr_3264(a) || (!imm && fam(xr) == fam(a)) ||
        (keep != XED_REG_INVALID && (fam(keep) == fam(a) ||
                                     (!imm && fam(keep) == fam(xr))))) {
        return false;
    }
    unsigned w = xed_decoded_inst_get_operand_width(add);
    size_t off = after_add;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_CMP && reg_only(&x) &&
            xed_decoded_inst_get_operand_width(&x) == w) {
            xed_reg_enum_t p = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0);
            xed_reg_enum_t q = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG1);
            bool ximm = has_imm(&x);
            // Y is an addend: X when no copy was kept, the copy when one was.
            bool y_is = keep == XED_REG_INVALID ?
                (imm ? ximm && eff_imm(&x) == eff_imm(add) : !ximm && q == xr)
                : !ximm && q == keep;
            bool forward = p == a && y_is;
            bool reverse = !ximm && q == a && (keep == XED_REG_INVALID ?
                !imm && p == xr : p == keep);
            if (!forward && !reverse) {
                return false;
            }
            size_t end;
            uint32_t rd;
            int k = lone_flag_reader(inst, len, after,
                forward ? FLAG_CF : FLAG_CF | FLAG_ZF, &end, &rd, why);
            if (k <= 0) {
                return false;
            }
            if (rd != (forward ? FLAG_CF : (uint32_t) (FLAG_CF | FLAG_ZF))) {
                REFUSE("a reader needs a flag the rewrite changes");
            }
            if (branch_target_in(targets, after_add, end)) {
                REFUSE("an edge enters between the ADD and the reader");
            }
            return true;
        }
        if (walk_stops(&x) || inst_writes_reg64(&x, fam(a)) ||
            (!imm && inst_writes_reg64(&x, fam(xr))) ||
            (keep != XED_REG_INVALID && inst_writes_reg64(&x, fam(keep)))) {
            return false;
        }
        off = after;
    }
    return false;
}

// The register a shift-like instruction takes its count (or BT its index)
// from, with the modulus it applies and the operand slot it sits in;
// XED_REG_INVALID when it has none.
static xed_reg_enum_t count_reg(const xed_decoded_inst_t *x, unsigned *cmask,
                                xed_operand_enum_t *slot)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(x);
    unsigned w = xed_decoded_inst_get_operand_width(x);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(x, XED_OPERAND_REG1);
    xed_reg_enum_t r2 = xed_decoded_inst_get_reg(x, XED_OPERAND_REG2);
    switch (ic) {
    case XED_ICLASS_SHL: case XED_ICLASS_SHR: case XED_ICLASS_SAR:
    case XED_ICLASS_ROL: case XED_ICLASS_ROR:
        *cmask = w == 64 ? 63 : 31;
        *slot = XED_OPERAND_REG1;
        return r1 == XED_REG_CL ? XED_REG_RCX : XED_REG_INVALID;
    case XED_ICLASS_SHLD: case XED_ICLASS_SHRD:
        *cmask = w == 64 ? 63 : 31;
        *slot = XED_OPERAND_REG2;
        return r2 == XED_REG_CL ? XED_REG_RCX : XED_REG_INVALID;
    case XED_ICLASS_SHLX: case XED_ICLASS_SHRX: case XED_ICLASS_SARX:
        *cmask = w == 64 ? 63 : 31;
        *slot = XED_OPERAND_REG2;
        return fam(r2);
    case XED_ICLASS_BT: case XED_ICLASS_BTS: case XED_ICLASS_BTR:
    case XED_ICLASS_BTC:
        if (!reg_only(x) || has_imm(x)) {
            return XED_REG_INVALID;
        }
        *cmask = w - 1;
        *slot = XED_OPERAND_REG1;
        return fam(r1);
    default:
        return XED_REG_INVALID;
    }
}

// No PR names this; it is the local half of PR129053's complaint. AND rC, k
// ; SHL r, CL (or SHLX/BT taking rC) where k keeps every bit the shift's own
// count masking keeps: the AND does nothing the shift does not, once rC dies
// there.
static bool c_and_count(const uint8_t *inst, size_t len,
                        const uint8_t *targets, size_t offset, size_t next,
                        const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_AND || !reg_only(d) ||
        !has_imm(d)) {
        return false;
    }
    xed_reg_enum_t c = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(c) != XED_REG_CLASS_GPR) {
        return false;
    }
    uint64_t k = eff_imm(d);
    size_t off = next;
    for (int step = 0; step < 4 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        unsigned cm = 0;
        xed_operand_enum_t slot = XED_OPERAND_INVALID;
        if (count_reg(&x, &cm, &slot) == fam(c)) {
            if ((k & cm) != cm) {
                return false;
            }
            // The count register read as anything but the count.
            static const xed_operand_enum_t slots[] = {
                XED_OPERAND_REG0, XED_OPERAND_REG1, XED_OPERAND_REG2,
            };
            for (size_t i = 0; i < 3; ++i) {
                xed_reg_enum_t o = xed_decoded_inst_get_reg(&x, slots[i]);
                if (slots[i] != slot && o != XED_REG_INVALID &&
                    xed_reg_class(o) == XED_REG_CLASS_GPR && fam(o) == fam(c)) {
                    return false;
                }
            }
            if (xed_decoded_inst_number_of_memory_operands(&x) != 0) {
                return false;
            }
            if (branch_target_in(targets, next, after)) {
                REFUSE("an edge enters between the AND and the shift");
            }
            if (abi_reg_live(inst, len, after, fam(c), 0)) {
                REFUSE("the masked count is read afterward");
            }
            if (abi_flags_live(inst, len, next)) {
                REFUSE("the AND's flags may be read");
            }
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
            inst_reads_reg64(&x, fam(c)) || inst_writes_reg64(&x, fam(c))) {
            return false;
        }
        off = after;
    }
    return false;
}

static int shift_imm_count(const xed_decoded_inst_t *x)
{
    if (!reg_only(x) ||
        xed_decoded_inst_get_reg(x, XED_OPERAND_REG1) == XED_REG_CL) {
        return -1;
    }
    return has_imm(x) ? (int) xed_decoded_inst_get_unsigned_immediate(x) : 1;
}

// No PR names this; a control for the folding GCC already does. SHR r, a ;
// SHR r, b (SHL, SAR alike) is SHR r, a+b while a+b stays below the width:
// the result and CF are the second shift's, and only OF differs, when b is 1.
static bool c_shift_shift(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (ic != XED_ICLASS_SHL && ic != XED_ICLASS_SHR && ic != XED_ICLASS_SAR) {
        return false;
    }
    int a = shift_imm_count(d);
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_decoded_inst_t s;
    if (a <= 0 || !gpr_3264(r) || !decode_at(inst, len, next, &s) ||
        xed_decoded_inst_get_iclass(&s) != ic ||
        xed_decoded_inst_get_reg(&s, XED_OPERAND_REG0) != r) {
        return false;
    }
    int b = shift_imm_count(&s);
    unsigned w = xed_decoded_inst_get_operand_width(d);
    if (b <= 0 || (unsigned) a >= w || (unsigned) b >= w) {
        return false;
    }
    size_t end = next + xed_decoded_inst_get_length(&s);
    if ((unsigned) (a + b) >= w) {
        REFUSE("the counts sum past the width");
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters at the second shift");
    }
    if (b == 1 && flags_live_after_ext(inst, len, end, FLAG_OF, true)) {
        REFUSE("a one-bit shift's OF is read");
    }
    return true;
}

// PR122533, PR87650. MOV rA, rB ; AND rA, k (or rC, or [m] as in the PR) ;
// flags reader, rA dead: TEST rB, k sets the same flags. Realized only where
// the TEST is no longer than the pair: a register or memory operand, or k
// below 0x80 (TEST r8, imm8).
static bool c_mov_and_test(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV || !reg_only(d) ||
        has_imm(d)) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t b = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    xed_decoded_inst_t t;
    if (!gpr_3264(a) || !gpr_3264(b) || fam(a) == fam(b) ||
        !decode_at(inst, len, next, &t) ||
        xed_decoded_inst_get_iclass(&t) != XED_ICLASS_AND ||
        xed_reg_class(xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0)) !=
            XED_REG_CLASS_GPR ||
        fam(xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0)) != fam(a) ||
        xed_decoded_inst_get_operand_width(&t) >
            xed_decoded_inst_get_operand_width(d)) {
        return false;
    }
    bool imm = has_imm(&t);
    if (!reg_only(&t)) {
        // The address must not read the copy the rewrite stops making.
        xed_reg_enum_t bs = xed_decoded_inst_get_base_reg(&t, 0);
        xed_reg_enum_t ix = xed_decoded_inst_get_index_reg(&t, 0);
        if ((bs != XED_REG_INVALID && fam(bs) == fam(a)) ||
            (ix != XED_REG_INVALID && fam(ix) == fam(a))) {
            return false;
        }
    } else if (!imm) {
        xed_reg_enum_t c = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG1);
        if (xed_reg_class(c) != XED_REG_CLASS_GPR || fam(c) == fam(a)) {
            return false;
        }
    }
    size_t c = next + xed_decoded_inst_get_length(&t);
    xed_decoded_inst_t u;
    const xed_simple_flag_t *fi;
    if (!decode_at(inst, len, c, &u) ||
        (fi = xed_decoded_inst_get_rflags_info(&u)) == NULL ||
        flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) == 0) {
        return false;
    }
    if (branch_target_in(targets, next, c)) {
        REFUSE("an edge enters at the AND");
    }
    if (abi_reg_live(inst, len, c, fam(a), 0)) {
        REFUSE("the AND's result is read afterward");
    }
    if (imm && eff_imm(&t) >= 0x80) {
        REFUSE("the TEST needs an imm32, longer than the pair");
    }
    return true;
}

// PR117126. MOVQ x, x zeroes bits 64-127, which a just-executed MOVQ/MOVD
// into x, a scalar load into x, or a zero idiom already did. The window head
// is the instruction before the MOVQ, so every MOVQ x, x is counted once.
static bool c_movq_self(const uint8_t *inst, size_t len,
                        const uint8_t *targets, size_t offset, size_t next,
                        const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_decoded_inst_t q;
    if (!decode_at(inst, len, next, &q) || !reg_only(&q)) {
        return false;
    }
    xed_iclass_enum_t qi = xed_decoded_inst_get_iclass(&q);
    xed_reg_enum_t x = xed_decoded_inst_get_reg(&q, XED_OPERAND_REG0);
    if ((qi != XED_ICLASS_MOVQ && qi != XED_ICLASS_VMOVQ) ||
        xed_reg_class(x) != XED_REG_CLASS_XMM ||
        xed_decoded_inst_get_reg(&q, XED_OPERAND_REG1) != x) {
        return false;
    }
    if (branch_target_in(targets, next, next + 1)) {
        REFUSE("an edge enters at the MOVQ");
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    bool load = xed_decoded_inst_number_of_memory_operands(d) == 1 &&
        xed_decoded_inst_mem_read(d, 0);
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    xed_reg_enum_t r2 = xed_decoded_inst_get_reg(d, XED_OPERAND_REG2);
    bool idiom = reg_only(d) &&
        (((ic == XED_ICLASS_PXOR || ic == XED_ICLASS_XORPS) && r1 == x) ||
         ((ic == XED_ICLASS_VPXOR || ic == XED_ICLASS_VXORPS) && r1 == r2));
    bool zero = r0 == x &&
        (ic == XED_ICLASS_MOVQ || ic == XED_ICLASS_VMOVQ ||
         ic == XED_ICLASS_MOVD || ic == XED_ICLASS_VMOVD || idiom ||
         (load && (ic == XED_ICLASS_MOVSD_XMM || ic == XED_ICLASS_VMOVSD ||
                   ic == XED_ICLASS_MOVSS || ic == XED_ICLASS_VMOVSS)));
    if (!zero) {
        REFUSE("the instruction before does not zero bits 64-127");
    }
    return true;
}

// PR129053. AND r, k ; ... ; TEST r, j where k clears every bit j tests:
// the TEST's result is zero, so its flags and every reader are constant (the
// PR's `and ecx, 63 ; ... ; test cl, 64 ; cmovne`). The AND is usually
// hoisted out of the loop there, which a window cannot see; this counts the
// straight-line remainder.
static bool c_test_known_zero(const uint8_t *inst, size_t len,
                              const uint8_t *targets, size_t offset,
                              size_t next, const xed_decoded_inst_t *d,
                              const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_AND || !reg_only(d) ||
        !has_imm(d)) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned aw = xed_decoded_inst_get_operand_width(d);
    // The bits the AND leaves possibly set; a 32-bit AND zeroes 63:32, a
    // narrower one leaves the bits above it unknown.
    uint64_t maybe = eff_imm(d);
    if (aw < 32) {
        maybe |= ~(((uint64_t) 1 << aw) - 1);
    }
    size_t off = next;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_TEST &&
            reg_only(&x) && has_imm(&x) &&
            fam(xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0)) == fam(r) &&
            xed_get_register_width_bits64(
                xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0)) ==
                xed_decoded_inst_get_operand_width(&x) &&
            !(xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) >= XED_REG_AH &&
              xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) <= XED_REG_BH)) {
            if ((eff_imm(&x) & maybe) != 0) {
                return false;
            }
            if (branch_target_in(targets, next, after)) {
                REFUSE("an edge enters between the AND and the TEST");
            }
            return true;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
            inst_writes_reg64(&x, fam(r))) {
            return false;
        }
        off = after;
    }
    return false;
}

// PR60778. SHR/SAR r, k ; an access indexing [... + r*2^k] with r dead:
// AND r, -2^k and index r unscaled, the same address. Without a base the
// SIB byte goes, one byte; with one it stays and nothing is saved. A 32-bit
// SAR is refused: its result is zero-extended before the scale, so the high
// bits differ from AND's.
static bool c_shift_scaled(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if ((ic != XED_ICLASS_SHR && ic != XED_ICLASS_SAR) || !has_imm(d)) {
        return false;
    }
    int k = shift_imm_count(d);
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    unsigned w = xed_decoded_inst_get_operand_width(d);
    xed_decoded_inst_t x;
    if (k < 1 || k > 3 || !gpr_3264(r) || !decode_at(inst, len, next, &x) ||
        xed_decoded_inst_number_of_memory_operands(&x) == 0 ||
        xed_decoded_inst_get_category(&x) == XED_CATEGORY_NOP ||
        xed_decoded_inst_get_iclass(&x) == XED_ICLASS_LEA) {
        return false;
    }
    xed_reg_enum_t ix = xed_decoded_inst_get_index_reg(&x, 0);
    if (ix == XED_REG_INVALID || fam(ix) != fam(r) ||
        xed_get_register_width_bits64(ix) != 64 ||
        xed_decoded_inst_get_scale(&x, 0) != (1u << k) ||
        fam(xed_decoded_inst_get_base_reg(&x, 0)) == fam(r)) {
        return false;
    }
    size_t end = next + xed_decoded_inst_get_length(&x);
    if (ic == XED_ICLASS_SAR && w == 32) {
        REFUSE("a 32-bit SAR is zero-extended before the scale");
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters at the access");
    }
    // Any other register operand of r's family: only a destination that
    // overwrites r (a load into it) is harmless, and it also ends r's life.
    bool redefined = false;
    static const xed_operand_enum_t slots[] = {
        XED_OPERAND_REG0, XED_OPERAND_REG1, XED_OPERAND_REG2,
    };
    for (size_t i = 0; i < 3; ++i) {
        xed_reg_enum_t o = xed_decoded_inst_get_reg(&x, slots[i]);
        if (o == XED_REG_INVALID || xed_reg_class(o) != XED_REG_CLASS_GPR ||
            fam(o) != fam(r)) {
            continue;
        }
        if (i != 0 || !redefines_reg_ge32(&x, fam(r))) {
            return false;
        }
        redefined = true;
    }
    if (!redefined && abi_reg_live(inst, len, end, fam(r), 0)) {
        REFUSE("the shifted value is read afterward");
    }
    if (abi_flags_live(inst, len, next)) {
        REFUSE("the shift's flags are read");
    }
    if (xed_decoded_inst_get_base_reg(&x, 0) != XED_REG_INVALID) {
        REFUSE("a base register keeps the SIB byte");
    }
    return true;
}

// PR78579. CMP r, r of one register: the flags are constant.
static bool c_cmp_self(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) inst; (void) len; (void) targets; (void) offset; (void) next;
    (void) why;
    return xed_decoded_inst_get_iclass(d) == XED_ICLASS_CMP && reg_only(d) &&
        !has_imm(d) &&
        xed_reg_class(xed_decoded_inst_get_reg(d, XED_OPERAND_REG0)) ==
            XED_REG_CLASS_GPR &&
        xed_decoded_inst_get_reg(d, XED_OPERAND_REG0) ==
            xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
}

// PR90094, PR89081. MOVABS rA, 0x8000000000000000 ; CMP rB, rA ; JZ/JNZ with
// rA dead: CMP rB, 1 ; JO/JNO, since rB - 1 overflows only at the minimum.
// The 32-bit CMP r32, 0x80000000 is counted and refused: it saves 3 bytes
// but Intel does not fuse CMP with JO.
static bool c_cmp_int_min(const uint8_t *inst, size_t len,
                          const uint8_t *targets, size_t offset, size_t next,
                          const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    size_t end;
    uint32_t rd;
    if (ic == XED_ICLASS_CMP && reg_only(d) && has_imm(d) &&
        xed_decoded_inst_get_operand_width(d) == 32 &&
        eff_imm(d) == 0x80000000u) {
        if (lone_flag_reader(inst, len, next, FLAG_ZF, &end, &rd, why) <= 0) {
            return false;
        }
        REFUSE("32-bit: Intel does not fuse CMP with JO");
    }
    if (ic != XED_ICLASS_MOV || !reg_only(d) || !has_imm(d) ||
        xed_decoded_inst_get_operand_width(d) != 64 ||
        xed_decoded_inst_get_unsigned_immediate(d) != 0x8000000000000000ull) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_decoded_inst_t c;
    if (!decode_at(inst, len, next, &c) ||
        xed_decoded_inst_get_iclass(&c) != XED_ICLASS_CMP || !reg_only(&c) ||
        has_imm(&c) || xed_decoded_inst_get_operand_width(&c) != 64) {
        return false;
    }
    xed_reg_enum_t p = xed_decoded_inst_get_reg(&c, XED_OPERAND_REG0);
    xed_reg_enum_t q = xed_decoded_inst_get_reg(&c, XED_OPERAND_REG1);
    if ((p == a) == (q == a)) {
        return false;
    }
    size_t cend = next + xed_decoded_inst_get_length(&c);
    if (lone_flag_reader(inst, len, cend, FLAG_ZF, &end, &rd, why) <= 0) {
        return false;
    }
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, cend, a, 0)) {
        REFUSE("the constant is read afterward");
    }
    return true;
}

// PR93990, PR97387. SETB r8 ; ... ; ADD r8, -1 (or NEG r8) to rebuild CF for
// an ADC/SBB, with no flags write between: CF still holds the value, so the
// rebuild goes once no flag but CF is read after it.
static bool c_setc_rebuild(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_SETB || !reg_only(d)) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    size_t off = next;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&x);
        if (reg_only(&x) && xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) == r &&
            ((ic == XED_ICLASS_ADD && has_imm(&x) && eff_imm(&x) == 0xff) ||
             ic == XED_ICLASS_NEG)) {
            if (branch_target_in(targets, next, after)) {
                REFUSE("an edge enters before the rebuild");
            }
            if (flags_live_after_ext(inst, len, after, FLAG_ARITH & ~FLAG_CF,
                                     true)) {
                REFUSE("a flag other than CF is read afterward");
            }
            return true;
        }
        if (walk_stops(&x) || inst_writes_reg64(&x, fam(r))) {
            return false;
        }
        off = after;
    }
    return false;
}

// === 2026-12-08: GCC's x86 missed-optimization bugs fixed for GCC 17 ===
//
// Bugs fixed on GCC's trunk after GCC 16 branched, so the shape is still in
// code built by GCC 16, which is the Fedora 45 corpus. Each fix's commit
// states the rewrite; TODO.md "GCC 17 fixes" has the corpus figures.

static bool is_ctl(const xed_decoded_inst_t *x)
{
    xed_category_enum_t cat = xed_decoded_inst_get_category(x);
    return cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
        cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
        cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
        cat == XED_CATEGORY_INTERRUPT;
}

static bool legacy_gpr(xed_reg_enum_t r)
{
    switch (fam(r)) {
    case XED_REG_RAX: case XED_REG_RCX: case XED_REG_RDX: case XED_REG_RBX:
    case XED_REG_RSP: case XED_REG_RBP: case XED_REG_RSI: case XED_REG_RDI:
        return true;
    default:
        return false;
    }
}

// An instruction whose first operand is a GPR it writes, leaving bits 63:32
// of that register zero: any 32-bit write, MOVZX to 64 bits, SHR by 32 or
// more, AND or MOV with a non-negative 32-bit immediate.
static bool zero_upper_writer(const xed_decoded_inst_t *d, xed_reg_enum_t *r64)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    if (xed_inst_noperands(xi) == 0) {
        return false;
    }
    const xed_operand_t *op = xed_inst_operand(xi, 0);
    if (xed_operand_name(op) != XED_OPERAND_REG0 || !xed_operand_written(op)) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR || ic == XED_ICLASS_BSF ||
        ic == XED_ICLASS_BSR || ic == XED_ICLASS_CMPXCHG) {
        return false;
    }
    unsigned w = xed_get_register_width_bits64(r);
    bool ok = w == 32;
    if (w == 64) {
        int64_t s = has_imm(d) ? xed_decoded_inst_get_signed_immediate(d) : -1;
        ok = ic == XED_ICLASS_MOVZX ||
            (ic == XED_ICLASS_SHR && has_imm(d) &&
             (xed_decoded_inst_get_unsigned_immediate(d) & 63) >= 32) ||
            ((ic == XED_ICLASS_AND || ic == XED_ICLASS_MOV) && s >= 0 &&
             s <= 0xffffffffLL);
    }
    *r64 = fam(r);
    return ok;
}

// PR125221. A write that leaves bits 63:32 of rX zero, then within eight
// instructions of straight-line code POPCNT r64, rX: POPCNT r32, eX counts
// the same bits and sets the same ZF, one byte shorter (no REX.W).
static bool c_popcnt_narrow(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset, size_t next,
                            const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    xed_reg_enum_t r;
    if (!zero_upper_writer(d, &r)) {
        return false;
    }
    size_t off = next;
    for (int step = 0; step < 8 && off < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x) || is_ctl(&x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_POPCNT &&
            reg_only(&x) && xed_decoded_inst_get_operand_width(&x) == 64 &&
            xed_decoded_inst_get_reg(&x, XED_OPERAND_REG1) == r) {
            if (branch_target_in(targets, next, after)) {
                REFUSE("an edge enters before the POPCNT");
            }
            if (!legacy_gpr(r) ||
                !legacy_gpr(xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0))) {
                REFUSE("R8-R15 keep the REX prefix");
            }
            return true;
        }
        if (inst_writes_reg64(&x, r)) {
            return false;
        }
        off = after;
    }
    return false;
}

// PR127883. SHR r64, k ; MOVZX r32, r8/r16 (or AND r, 2^(32-k)-1) on the
// same register, with k + 8 or k + 16 = 32: SHR r32, k alone leaves the same
// value, the 32-bit shift zero-extending. The pair's flags differ from the
// lone shift's except CF, so the rest must be dead.
static bool c_shr_zext(const uint8_t *inst, size_t len, const uint8_t *targets,
                       size_t offset, size_t next, const xed_decoded_inst_t *d,
                       const char **why)
{
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_SHR || !reg_only(d) ||
        !has_imm(d) || xed_decoded_inst_get_operand_width(d) != 64) {
        return false;
    }
    xed_reg_enum_t r = fam(xed_decoded_inst_get_reg(d, XED_OPERAND_REG0));
    unsigned k = xed_decoded_inst_get_unsigned_immediate(d) & 63;
    if (k == 0 || k >= 32) {
        return false;
    }
    unsigned keep = 32 - k;
    xed_decoded_inst_t t;
    if (!decode_at(inst, len, next, &t) || !reg_only(&t)) {
        return false;
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&t);
    xed_reg_enum_t a = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0);
    if (fam(a) != r) {
        return false;
    }
    uint32_t keep_flags = FLAG_CF;
    if (ic == XED_ICLASS_MOVZX) {
        xed_reg_enum_t b = xed_decoded_inst_get_reg(&t, XED_OPERAND_REG1);
        if (fam(b) != r || xed_get_register_width_bits64(a) < 32 ||
            xed_get_register_width_bits64(b) != keep) {
            return false;
        }
        if (b == XED_REG_AH || b == XED_REG_BH || b == XED_REG_CH ||
            b == XED_REG_DH) {
            return false;
        }
    } else if (ic == XED_ICLASS_AND && has_imm(&t)) {
        if (eff_imm(&t) != (((uint64_t) 1 << keep) - 1) ||
            xed_get_register_width_bits64(a) < 32) {
            return false;
        }
        keep_flags = 0;              // AND clears CF, the shift sets it
    } else {
        return false;
    }
    size_t end = next + xed_decoded_inst_get_length(&t);
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters at the extension");
    }
    if (flags_live_after_ext(inst, len, end, FLAG_ARITH & ~keep_flags, true)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// The widest read of r64's family by x: 64 for an address use, 0 for none.
static unsigned read_width(const xed_decoded_inst_t *x, xed_reg_enum_t r64)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    unsigned w = 0;
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_read(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(x, name);
        if (fam(r) == r64 && xed_get_register_width_bits64(r) > w) {
            w = xed_get_register_width_bits64(r);
        }
    }
    for (unsigned i = 0; i < xed_decoded_inst_number_of_memory_operands(x);
         ++i) {
        if (fam(xed_decoded_inst_get_base_reg(x, i)) == r64 ||
            fam(xed_decoded_inst_get_index_reg(x, i)) == r64) {
            w = 64;
        }
    }
    return w;
}

// Whether bits 16-63 of r64 are read before a write of 32 bits or more
// replaces them: 0 dead, 1 read, 2 reaching a RET in RAX or RDX, which
// carry a return value of a width the binary does not say. A Jcc splits the
// walk once; anything unknown is a read.
static int upper16_live(const uint8_t *inst, size_t len, size_t offset,
                        xed_reg_enum_t r64, int depth)
{
    for (int step = 0; step < 16 && offset < len; ++step) {
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, offset, &x)) {
            return 1;
        }
        size_t after = offset + xed_decoded_inst_get_length(&x);
        if (read_width(&x, r64) > 16) {
            return 1;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_RET) {
            if (r64 == XED_REG_RAX || r64 == XED_REG_RDX) {
                return 2;
            }
            return r64 == XED_REG_RCX || r64 == XED_REG_RSI ||
                r64 == XED_REG_RDI || r64 == XED_REG_R8 ||
                r64 == XED_REG_R9 || r64 == XED_REG_R10 ||
                r64 == XED_REG_R11 ? 0 : 1;
        }
        if (cat == XED_CATEGORY_COND_BR && depth == 0) {
            int64_t t = direct_target(&x, after, len);
            if (t < 0) {
                return 1;
            }
            int a = upper16_live(inst, len, after, r64, 1);
            int b = upper16_live(inst, len, (size_t) t, r64, 1);
            return a == 1 || b == 1 ? 1 : a > b ? a : b;
        }
        if (cat == XED_CATEGORY_UNCOND_BR && depth == 0) {
            int64_t t = direct_target(&x, after, len);
            if (t < 0) {
                return 1;
            }
            return upper16_live(inst, len, (size_t) t, r64, 1);
        }
        if (is_ctl(&x)) {
            return 1;
        }
        if (redefines_reg_ge32(&x, r64)) {
            return 0;
        }
        offset = after;
    }
    return 1;
}

// PR125636. MOVZX/MOVSX r16, r/m8 writes a 16-bit register, a merge with
// bits 16-63 and a 0x66 prefix; the r32 form does neither, and clobbers
// those bits, so they must be dead.
static bool c_movx16(const uint8_t *inst, size_t len, const uint8_t *targets,
                     size_t offset, size_t next, const xed_decoded_inst_t *d,
                     const char **why)
{
    (void) targets; (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if ((ic != XED_ICLASS_MOVZX && ic != XED_ICLASS_MOVSX) ||
        xed_decoded_inst_get_operand_width(d) != 16) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return false;
    }
    int live = upper16_live(inst, len, next, fam(r), 0);
    if (live == 2) {
        REFUSE("bits 16-63 reach a RET in RAX/RDX");
    }
    if (live == 1) {
        REFUSE("bits 16-63 are read afterward");
    }
    return true;
}

// A plain memory operand: one, no index, no segment override, not
// RIP-relative, not masked.
struct memref {
    xed_reg_enum_t base;
    int64_t lo, hi;
    bool rd, wr;
};

static bool simple_mem(const xed_decoded_inst_t *x, struct memref *m)
{
    if (xed_decoded_inst_number_of_memory_operands(x) != 1 ||
        xed_decoded_inst_get_index_reg(x, 0) != XED_REG_INVALID ||
        xed_decoded_inst_get_seg_reg(x, 0) != XED_REG_INVALID ||
        xed3_operand_get_mask(x) != 0) {
        return false;
    }
    m->base = xed_decoded_inst_get_base_reg(x, 0);
    if (m->base == XED_REG_INVALID || m->base == XED_REG_RIP ||
        xed_reg_class(m->base) != XED_REG_CLASS_GPR) {
        return false;
    }
    m->base = fam(m->base);
    m->lo = xed_decoded_inst_get_memory_displacement(x, 0);
    m->hi = m->lo + xed_decoded_inst_get_memory_operand_length(x, 0);
    m->rd = xed_decoded_inst_mem_read(x, 0);
    m->wr = xed_decoded_inst_mem_written(x, 0);
    return m->hi > m->lo && (m->rd || m->wr);
}

// Whether a pure store's data comes from a register rather than an immediate.
static bool stores_reg(const xed_decoded_inst_t *x)
{
    return !has_imm(x);
}

// PR99668. A load that overlaps a store made a few instructions earlier
// through the same base register but is not contained in the youngest store
// it overlaps: store forwarding fails and the load waits for the stores to
// retire, a dozen cycles or more. Heads come in address order, so the load
// is counted at the oldest store whose window reaches it, which sees every
// store in that window, and remembered so the younger ones skip it.
// Realized where every byte of the load was stored in the window from
// registers, so the load can be rebuilt from them (two 8-byte halves:
// UNPCKLPD, MOVLHPS, PUNPCKLQDQ or PINSRQ); the rest are stalls the
// rewrite cannot remove locally.
static bool c_stlf(const uint8_t *inst, size_t len, const uint8_t *targets,
                   size_t offset, size_t next, const xed_decoded_inst_t *d,
                   const char **why)
{
    static const uint8_t *seen_inst;
    static size_t seen_load = SIZE_MAX;
    (void) offset;
    struct memref s;
    if (!simple_mem(d, &s) || s.rd || !s.wr || is_ctl(d) ||
        inst_writes_reg64(d, s.base)) {
        return false;
    }
    struct { int64_t lo, hi; bool reg; } st[12];
    int n = 0;
    st[n].lo = s.lo; st[n].hi = s.hi; st[n].reg = stores_reg(d); ++n;
    size_t off = next;
    for (int step = 0; step < 10 && off < len; ++step) {
        if (branch_target_in(targets, off, off + 1)) {
            return false;
        }
        xed_decoded_inst_t x;
        if (!decode_at(inst, len, off, &x) || is_ctl(&x)) {
            return false;
        }
        size_t after = off + xed_decoded_inst_get_length(&x);
        struct memref m;
        bool mem = simple_mem(&x, &m) && m.base == s.base;
        if (mem && m.rd && m.lo < s.hi && s.lo < m.hi) {
            if (inst == seen_inst && off == seen_load) {
                return false;           // counted at an older store
            }
            seen_inst = inst;
            seen_load = off;
            // The youngest store overlapping the load forwards it, or not.
            int y = n - 1;
            while (!(st[y].lo < m.hi && m.lo < st[y].hi)) {
                --y;
            }
            if (m.lo >= st[y].lo && m.hi <= st[y].hi) {
                return false;           // forwarded
            }
            for (int64_t b = m.lo; b < m.hi; ++b) {
                bool got = false;
                for (int i = n - 1; i >= 0 && !got; --i) {
                    if (b >= st[i].lo && b < st[i].hi) {
                        if (!st[i].reg) {
                            REFUSE("an immediate store feeds the load");
                        }
                        got = true;
                    }
                }
                if (!got) {
                    REFUSE("part of the load was stored before the window");
                }
            }
            return true;
        }
        if (inst_writes_reg64(&x, s.base)) {
            return false;
        }
        if (mem && m.wr && !m.rd && n < 12) {
            st[n].lo = m.lo; st[n].hi = m.hi; st[n].reg = stores_reg(&x); ++n;
        }
        off = after;
    }
    return false;
}

// PR98962. MOVD/MOVQ r, xmm ; a bitwise op on r with an immediate (AND, OR,
// XOR, BTC/BTR/BTS, or ADD/SUB of the sign bit) ; MOVD/MOVQ xmm, r: ANDPS,
// ORPS or XORPS with a constant does it without the two domain crossings.
// The rewrite needs the constant in memory, so this is a census.
static bool c_float_gpr_bitop(const uint8_t *inst, size_t len,
                              const uint8_t *targets, size_t offset,
                              size_t next, const xed_decoded_inst_t *d,
                              const char **why)
{
    (void) offset;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    if ((ic != XED_ICLASS_MOVD && ic != XED_ICLASS_MOVQ &&
         ic != XED_ICLASS_VMOVD && ic != XED_ICLASS_VMOVQ) || !reg_only(d)) {
        return false;
    }
    xed_reg_enum_t g = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    xed_reg_enum_t v = xed_decoded_inst_get_reg(d, XED_OPERAND_REG1);
    if (!gpr_3264(g) || xed_reg_class(v) != XED_REG_CLASS_XMM) {
        return false;
    }
    unsigned w = xed_get_register_width_bits64(g);
    xed_decoded_inst_t t;
    if (!decode_at(inst, len, next, &t) || !reg_only(&t) || !has_imm(&t) ||
        xed_decoded_inst_get_reg(&t, XED_OPERAND_REG0) != g) {
        return false;
    }
    xed_iclass_enum_t op = xed_decoded_inst_get_iclass(&t);
    uint64_t sign = (uint64_t) 1 << (w - 1);
    if (op != XED_ICLASS_AND && op != XED_ICLASS_OR && op != XED_ICLASS_XOR &&
        op != XED_ICLASS_BTC && op != XED_ICLASS_BTR && op != XED_ICLASS_BTS &&
        !((op == XED_ICLASS_ADD || op == XED_ICLASS_SUB) &&
          eff_imm(&t) == sign)) {
        return false;
    }
    size_t at = next + xed_decoded_inst_get_length(&t);
    xed_decoded_inst_t b;
    if (!decode_at(inst, len, at, &b) || !reg_only(&b) ||
        xed_decoded_inst_get_iclass(&b) != ic ||
        xed_decoded_inst_get_reg(&b, XED_OPERAND_REG1) != g ||
        xed_reg_class(xed_decoded_inst_get_reg(&b, XED_OPERAND_REG0)) !=
        XED_REG_CLASS_XMM) {
        return false;
    }
    size_t end = at + xed_decoded_inst_get_length(&b);
    if (branch_target_in(targets, next, end)) {
        REFUSE("an edge enters inside the sequence");
    }
    if (abi_reg_live(inst, len, end, fam(g), 0)) {
        REFUSE("the GPR is read afterward");
    }
    if (abi_flags_live(inst, len, end)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// PR128662. BSR/BSF leaves its destination unchanged for a zero source, so
// the destination's last writer is an input: in a loop, a chain from one
// iteration's scan to the next. XOR dst, dst first breaks it, and changes
// the result only for a zero source. The head is the instruction before the
// scan, which must not already write the destination (that is either the
// break or a deliberate default). Realized where the zero case is visibly
// replaced -- CMOVZ into the destination right after, or a JZ/JNZ whose zero
// side has the destination dead; GCC 17 inserts the XOR everywhere the C
// semantics leave a zero source undefined, which a binary cannot show.
static bool c_bsr_dep(const uint8_t *inst, size_t len, const uint8_t *targets,
                      size_t offset, size_t next, const xed_decoded_inst_t *d,
                      const char **why)
{
    (void) offset;
    xed_decoded_inst_t s;
    if (is_ctl(d) || !decode_at(inst, len, next, &s)) {
        return false;
    }
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&s);
    if (ic != XED_ICLASS_BSR && ic != XED_ICLASS_BSF) {
        return false;
    }
    xed_reg_enum_t r = fam(xed_decoded_inst_get_reg(&s, XED_OPERAND_REG0));
    if (read_width(&s, r) != 0 || inst_writes_reg64(d, r)) {
        return false;                   // a real dependency, or broken already
    }
    if (branch_target_in(targets, next, next + 1)) {
        REFUSE("an edge enters at the scan");
    }
    size_t after = next + xed_decoded_inst_get_length(&s);
    xed_decoded_inst_t c;
    if (!decode_at(inst, len, after, &c)) {
        REFUSE("nothing shows the zero case replaced");
    }
    xed_iclass_enum_t cc = xed_decoded_inst_get_iclass(&c);
    size_t cend = after + xed_decoded_inst_get_length(&c);
    if (cc == XED_ICLASS_CMOVZ &&
        fam(xed_decoded_inst_get_reg(&c, XED_OPERAND_REG0)) == r) {
        return true;
    }
    if (cc == XED_ICLASS_JZ || cc == XED_ICLASS_JNZ) {
        int64_t t = direct_target(&c, cend, len);
        if (t >= 0) {
            size_t zero_side = cc == XED_ICLASS_JZ ? (size_t) t : cend;
            if (!abi_reg_live(inst, len, zero_side, r, 0)) {
                return true;
            }
            REFUSE("the zero side reads the destination");
        }
    }
    REFUSE("nothing shows the zero case replaced");
}

// === 2026-12-23: immediates a narrower form would carry ===
//
// Sizing for whether a known-bits analysis earns its place. A TEST's
// narrowing turns on its mask alone, so the first two candidates need no
// analysis at all, only gates the shipped "oversized TEST immediate" does
// not take: SF dead for a mask with bit 7, and a memory operand addressed a
// byte at a time. The last is what known-zero bits would add to TEST: a bit
// the operand cannot have set tests nothing and can leave the mask. The AND
// half of that shipped as "oversized AND mask".

static bool high_byte_reg(xed_reg_enum_t r)
{
    return r >= XED_REG_AH && r <= XED_REG_BH;
}

// TEST r, imm16/32 whose mask lies in the low byte and has bit 7: TEST r8,
// imm8. ZF and PF are the same; SF is the result's bit 7 at byte width and
// zero at the wide one, so it must be dead. Masks without bit 7 are the
// shipped check's.
static bool c_test_bit7(const uint8_t *inst, size_t len,
                        const uint8_t *targets, size_t offset, size_t next,
                        const xed_decoded_inst_t *d, const char **why)
{
    (void) targets;
    (void) offset;
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_TEST || !reg_only(d) ||
        !has_imm(d) || xed_decoded_inst_get_immediate_width_bits(d) < 16) {
        return false;
    }
    uint64_t eff = eff_imm(d);
    if ((eff & ~(uint64_t) 0xff) != 0 || (eff & 0x80) == 0) {
        return false;
    }
    if (!flags_dead_past_jcc(inst, len, next, FLAG_SF, false)) {
        REFUSE("SF is live afterward");
    }
    return true;
}

// TEST m, imm16/32 whose mask lies within byte k of the operand: TEST byte
// [m+k], imm8. The byte read is inside the wide one, so no new fault, and a
// byte load forwards from any store that covers it. PF differs for k > 0
// (the wide result's low byte is zero) and SF when the mask has its byte's
// top bit and that is not the operand's. The access width changes, which a
// device register or a volatile would notice and a binary cannot show;
// frame_only keeps to the slots where the shipped rule says it cannot
// matter. The displacement moves by k and may leave its disp8.
static bool test_mem_byte(const uint8_t *inst, size_t len, size_t next,
                          const xed_decoded_inst_t *d, const char **why,
                          bool frame_only)
{
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_TEST || !has_imm(d) ||
        xed_decoded_inst_number_of_memory_operands(d) != 1 ||
        xed_decoded_inst_get_immediate_width_bits(d) < 16) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(d);
    uint64_t eff = eff_imm(d);
    if (eff == 0) {
        return false;
    }
    unsigned k = 0;
    while (((eff >> (8 * k)) & 0xff) == 0) {
        ++k;
    }
    if ((eff >> (8 * k)) > 0xff) {
        REFUSE("the mask spans more than one byte");
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(d, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(d, 0);
    int saved = (int) xed_decoded_inst_get_immediate_width_bits(d) / 8 - 1;
    if (width == 16) {
        ++saved;                        // the operand-size prefix
    }
    if (width == 64 &&
        (base == XED_REG_INVALID || base == XED_REG_RIP ||
         legacy_gpr(base)) &&
        (index == XED_REG_INVALID || legacy_gpr(index))) {
        ++saved;                        // REX.W was the REX prefix's only bit
    }
    if (base != XED_REG_INVALID && base != XED_REG_RIP) {
        int64_t disp = xed_decoded_inst_get_memory_displacement(d, 0) + k;
        int had = (int) xed_decoded_inst_get_memory_displacement_width_bits(
            d, 0) / 8;
        int needs = disp >= -128 && disp <= 127 ? 1 : 4;
        if (disp == 0 && fam(base) != XED_REG_RBP &&
            fam(base) != XED_REG_R13) {
            needs = 0;
        }
        if (needs > had) {
            saved -= needs - had;
        }
    }
    if (saved <= 0) {
        REFUSE("the displacement grows by as much as the immediate shrinks");
    }
    uint32_t concerns = k > 0 ? FLAG_PF : 0;
    if (((eff >> (8 * k)) & 0x80) != 0 && 8 * (k + 1) != width) {
        concerns |= FLAG_SF;
    }
    if (concerns != 0 &&
        !flags_dead_past_jcc(inst, len, next, concerns, false)) {
        REFUSE("PF or SF is live afterward");
    }
    if (frame_only &&
        ((base != XED_REG_RSP && base != XED_REG_RBP) ||
         index != XED_REG_INVALID ||
         xed_decoded_inst_get_seg_reg(d, 0) != XED_REG_INVALID)) {
        REFUSE("not a frame slot");
    }
    return true;
}

static bool c_test_mem_byte(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset,
                            size_t next, const xed_decoded_inst_t *d,
                            const char **why)
{
    (void) targets;
    (void) offset;
    return test_mem_byte(inst, len, next, d, why, false);
}

static bool c_test_mem_byte_frame(const uint8_t *inst, size_t len,
                                  const uint8_t *targets, size_t offset,
                                  size_t next, const xed_decoded_inst_t *d,
                                  const char **why)
{
    (void) targets;
    (void) offset;
    return test_mem_byte(inst, len, next, d, why, true);
}

// The first `want` (AND or TEST) with an immediate on the register d left
// known-zero bits in (known_zero_after, the shipped check's), within eight
// instructions that neither write it nor
// leave the straight line. *after is the consumer's end.
static bool known_zero_consumer(const uint8_t *inst, size_t len, size_t next,
                                const xed_decoded_inst_t *d,
                                xed_iclass_enum_t want,
                                xed_decoded_inst_t *x, size_t *after,
                                uint64_t *zero)
{
    xed_reg_enum_t r = XED_REG_INVALID;
    *zero = known_zero_after(d, &r);
    if (*zero == 0) {
        return false;
    }
    size_t off = next;
    for (int step = 0; step < 8 && off < len; ++step) {
        if (!decode_at(inst, len, off, x)) {
            return false;
        }
        *after = off + xed_decoded_inst_get_length(x);
        xed_reg_enum_t c = xed_decoded_inst_get_reg(x, XED_OPERAND_REG0);
        if (xed_decoded_inst_get_iclass(x) == want && reg_only(x) &&
            has_imm(x) && xed_reg_class(c) == XED_REG_CLASS_GPR &&
            fam(c) == r) {
            return !high_byte_reg(c);
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_INTERRUPT ||
            inst_writes_reg64(x, r)) {
            return false;
        }
        off = *after;
    }
    return false;
}

// Now shipped as "oversized AND mask"; measured through the check itself.
static bool c_and_dontcare(const uint8_t *inst, size_t len,
                           const uint8_t *targets, size_t offset, size_t next,
                           const xed_decoded_inst_t *d, const char **why)
{
    (void) offset;
    size_t consumer;
    return and_mask_oversized(inst, len, targets, next, d, &consumer, why);
}

// Producer ; ... ; TEST r, imm16/32 with a mask beyond the low seven bits.
// The mask bits known zero test nothing and can go; what is left may fit
// TEST r8, imm8 (with SF dead when it has bit 7), or be nothing, a constant
// condition.
static bool c_test_dontcare(const uint8_t *inst, size_t len,
                            const uint8_t *targets, size_t offset,
                            size_t next, const xed_decoded_inst_t *d,
                            const char **why)
{
    (void) offset;
    xed_decoded_inst_t x;
    size_t after = 0;
    uint64_t zero;
    if (!known_zero_consumer(inst, len, next, d, XED_ICLASS_TEST, &x, &after,
                             &zero) ||
        xed_decoded_inst_get_immediate_width_bits(&x) < 16) {
        return false;
    }
    uint64_t imm = eff_imm(&x);
    if (imm < 0x80) {
        return false;                   // the shipped check's
    }
    uint64_t left = imm & ~zero;
    if (left == imm) {
        REFUSE("no mask bit is known zero");
    }
    if (branch_target_in(targets, next, after)) {
        REFUSE("an edge enters between the producer and the TEST");
    }
    if (left > 0xff) {
        REFUSE("the mask left still spans more than a byte");
    }
    if ((left & 0x80) != 0 &&
        !flags_dead_past_jcc(inst, len, after, FLAG_SF, false)) {
        REFUSE("SF is live afterward");
    }
    return true;
}

static const struct candidate candidates[] = {
    { "CAS loop foldable into LOCK op", "LOCK OR/AND/XOR",
      w_cas, NULL },
    { "load foldable into vector op", "fold the load into the SIMD operand",
      w_vecop, NULL },
    { "load foldable into commuted vector op",
      "swap the sources and fold the load",
      w_vecop_commuted, NULL },
    { "load foldable into vector transfer", "MOVD/CVTSI2SD xmm, [mem]",
      w_vec_transfer, NULL },
    { "adjacent zero-store run (#30)", "one wider store",
      NULL, zero_store_runs },
    { "constant already in a register", "MOV rD, rS",
      NULL, remat_constant_any },
    { "dead compare", "delete the CMP/TEST", c_dead_compare, NULL },

    // TODO rows, not yet shipped. The figure in the comment on each
    // predicate is what an earlier throwaway script reported, where there
    // was one.
    { "same-register CMOVcc", "remove", c_cmov_self, NULL },
    { "vector self-op identity", "MOVAPS, or the zero idiom",
      c_vec_self_op, NULL },
    { "lane-0 extract", "MOVD/MOVQ/MOVSS", c_lane0_extract, NULL },
    { "AND r64, 0xffffffff", "MOV r32, r32", c_and_lo32, NULL },
    { "branch to the next instruction", "delete", c_branch_to_next, NULL },
    { "NEG folded into ADD/SUB", "SUB/ADD of the original", c_neg_add, NULL },
    { "MOV into CL before a shift", "an immediate count",
      c_mov_cl_shift, NULL },
    { "SHL + ADD foldable to LEA", "LEA rD, [rD + rX*2^k]",
      c_shl_add_lea, NULL },
    { "MOVSXD before CVTSI2SD/SS", "the 32-bit conversion",
      c_movsxd_cvt, NULL },
    { "redundant zero-extension by threshold", "drop the extension",
      c_redundant_zext, NULL },
    { "bit-scan defensive default (#28)", "delete the MOV, Skylake+ only",
      c_bitscan_default, NULL },
    { "reloaded frame slot (#29)", "reuse the first value",
      c_stack_reload, NULL },

    // 2026-09-27 four-toolchain sweep (libxul, libLLVM, libclang-cpp,
    // librustc_driver, uutils coreutils). See "Four-toolchain corpus" in
    // TODO.md for the figures and the reading of each.
    { "branch to a jump (chain)", "retarget to the final destination",
      c_branch_chain, NULL },
    { "Jcc over a JMP", "invert the condition, delete the jump",
      c_jcc_over_jmp, NULL },
    { "jump to a RET", "RET in place", c_jmp_to_ret, NULL },
    { "jump to a short epilogue", "duplicate the epilogue in place",
      c_jmp_to_epilogue, NULL },
    { "epilogue foldable into LEAVE", "LEAVE", c_leave, NULL },
    { "slot-sized SUB RSP", "PUSH RAX", c_slot_sub, NULL },
    { "slot-sized ADD RSP before POPs and RET", "POP RCX", c_slot_add, NULL },
    { "missing PTEST (-m sse4.1)", "PTEST xmm, xmm", c_ptest, NULL },
    { "missing RORX (-m bmi2)", "RORX rD, rS, n", c_rorx, NULL },
    { "MOVZX feeding a narrow-safe compare", "CMP r8, imm8",
      c_movzx_cmp_reg, NULL },
    { "MOVZX load feeding a compare", "CMP BYTE PTR [mem], imm8",
      c_movzx_cmp_mem, NULL },
    { "CALL then RET (sibcall miss)", "JMP f", c_call_ret, NULL },
    { "frame slot stored then reloaded (#29)", "delete the reload",
      c_store_reload, NULL },
    { "stack-to-stack copy through a register", "advisory: elide the copy",
      c_stack_copy, NULL },

    // 2026-12-07: LLVM's open backend:X86 missed-optimization issues.
    { "VEX with disp32 that EVEX disp8*N shortens (#206963)",
      "the EVEX encoding (AVX512VL)", c_evex_disp8, NULL },
    { "CMOVBE/CMOVNBE, all (#113965)", "census", c_cmov_be_all, NULL },
    { "CMP feeding CMOVBE/CMOVNBE (#113965)",
      "swap the operands, or compare with C+1", c_cmov_be_swap, NULL },
    { "VZEROUPPER after VZEROUPPER (#215488)", "delete the second",
      c_vzu_repeat, NULL },
    { "VZEROUPPER in a function naming no YMM/ZMM (#215488)",
      "delete (heuristic: a caller may pass dirty uppers)",
      c_vzu_no_wide, NULL },
    { "CMP r, X; Jcc; SUB r, X (#195589, #58636)",
      "SUB r, X; Jcc, the CMP deleted", c_cmp_then_sub, NULL },
    { "ADD r, -1; CMP r, -1; JE/JNE (#43757)",
      "branch on the decrement's CF", c_dec_cmp_minus_one, NULL },

    // 2026-12-08: GCC's open x86 missed-optimization bugs.
    { "GCC: MOV 1; SHL CL; TEST; JZ (PR25671)", "BT r, rcx ; JNB",
      c_bt_mask, NULL },
    { "GCC: MOV 1; SHL CL; OR/XOR/ANDN (PR47769)", "BTS/BTC/BTR r, rcx",
      c_bts_mask, NULL },
    { "GCC: SHR CL; TEST 1; JZ (PR107671)", "BT r, rcx ; JNB",
      c_bt_shift, NULL },
    { "GCC: MOV v; LOCK XADD; ADD v or CMP -v (PR98737)",
      "LOCK ADD [m], v", c_xadd_cmp, NULL },
    { "GCC: VPERMILPS/PD imm, register source (PR124769)",
      "VSHUFPS/PD x, y, y, imm", c_vpermil_imm, NULL },
    { "GCC: CMOVcc b, a; MOV a, b (PR40072)", "CMOVNcc a, b",
      c_cmov_mov, NULL },
    { "GCC: MOV a, c; SUB a, X; ...; CMP c, X (PR92592)", "delete the CMP",
      c_sub_then_cmp, NULL },
    { "GCC: ADD a, X; ...; CMP a, X; JB (PR30315)",
      "delete the CMP, read the ADD's CF", c_add_then_cmp, NULL },
    { "GCC: AND r, k; ...; TEST r, j, k&j==0 (PR129053)",
      "constant flags", c_test_known_zero, NULL },
    { "GCC: SHR/SAR r, k; [... + r*2^k] (PR60778)",
      "AND r, -2^k; [... + r]", c_shift_scaled, NULL },
    { "GCC: AND count, mask; shift by count (no PR)", "delete the AND",
      c_and_count, NULL },
    { "GCC: shift r, a; shift r, b (no PR)", "one shift by a+b",
      c_shift_shift, NULL },
    { "GCC: MOV a, b; AND a, k; flags reader (PR122533)", "TEST b, k",
      c_mov_and_test, NULL },
    { "GCC: MOVQ x, x after a zero-upper write (PR117126)", "delete",
      c_movq_self, NULL },
    { "GCC: CMP r, r (PR78579)", "census", c_cmp_self, NULL },
    { "GCC: MOVABS INT64_MIN; CMP; JZ (PR90094)", "CMP r, 1 ; JO",
      c_cmp_int_min, NULL },
    { "GCC: SETB r8; ...; ADD r8, -1 (PR93990)", "delete the rebuild",
      c_setc_rebuild, NULL },
    // 2026-12-08: GCC's x86 missed-optimization bugs fixed for GCC 17.
    { "GCC17: zero-upper write; POPCNT r64 (PR125221)", "POPCNT r32",
      c_popcnt_narrow, NULL },
    { "GCC17: SHR r64, k; MOVZX/AND to 32-k bits (PR127883)", "SHR r32, k",
      c_shr_zext, NULL },
    { "GCC17: MOVZX/MOVSX r16, r/m8 (PR125636)", "the r32 form",
      c_movx16, NULL },
    { "GCC17: load spanning younger stores (PR99668)",
      "rebuild the value in registers", c_stlf, NULL },
    { "GCC17: MOVD r, xmm; bitop imm; MOVD xmm, r (PR98962)",
      "ANDPS/ORPS/XORPS with a constant", c_float_gpr_bitop, NULL },
    { "GCC17: BSR/BSF with a stale destination (PR128662)",
      "XOR dst, dst first", c_bsr_dep, NULL },

    // 2026-12-23: what a known-bits analysis would add to the immediate
    // narrowings, and the two TEST forms that need none.
    { "imm: TEST r, imm with bit 7 in a low-byte mask", "TEST r8, imm8",
      c_test_bit7, NULL },
    { "imm: TEST m, imm with a one-byte mask", "TEST byte [m+k], imm8",
      c_test_mem_byte, NULL },
    { "imm: TEST m, imm with a one-byte mask, frame slots",
      "TEST byte [m+k], imm8", c_test_mem_byte_frame, NULL },
    { "oversized AND mask", "the imm8 the don't-care bits allow",
      c_and_dontcare, NULL },
    { "imm: known-zero producer; TEST r, imm16/32",
      "TEST r8, imm8 of the bits left, or a constant", c_test_dontcare,
      NULL },
};

#define NCAND (sizeof(candidates) / sizeof(candidates[0]))

// With -c, only the candidates whose names start with this prefix run.
static const char *g_only;

static bool selected(size_t i)
{
    return g_only == NULL ||
        strncmp(candidates[i].name, g_only, strlen(g_only)) == 0;
}

struct file_result {
    const char *path;
    unsigned long instructions;
    struct tally t[NCAND];
};

struct scan_ctx {
    struct file_result *fr;
    const char *example;        // candidate name substring, or NULL
    long left[NCAND];           // examples still to print, per candidate
};

// Mirror the driver's own scan over one section: mask the bytes outside the
// function ranges the way main.c does, collect branch targets over exactly
// those bytes, then walk instructions with the same decode and resync. A
// shipped candidate must come out equal to what x86lint reports, and it only
// does if the corpus is identical byte for byte.
static void scan_section(const corpus_section *sec, void *vctx)
{
    struct scan_ctx *ctx = vctx;
    g_sec = sec;
    uint8_t *buf = malloc(sec->size);
    if (buf == NULL) {
        return;
    }
    memset(buf, 0xCC, sec->size);       // INT3, as the driver's mask uses
    for (size_t r = 0; r < sec->nranges; ++r) {
        memcpy(buf + sec->ranges[r].start, sec->code + sec->ranges[r].start,
            sec->ranges[r].end - sec->ranges[r].start);
    }
    uint8_t *backward = NULL;
    uint8_t *targets = collect_branch_targets(buf, sec->size, &backward,
        NULL);

    for (size_t i = 0; i < NCAND; ++i) {
        if (candidates[i].run == NULL || !selected(i)) {
            continue;
        }
        bool want = ctx->example != NULL &&
            strstr(candidates[i].name, ctx->example) != NULL;
        candidates[i].run(buf, sec->size, targets, &ctx->fr->t[i], sec->path,
            sec->vaddr, want ? ctx->example : NULL, &ctx->left[i]);
    }

    for (size_t offset = 0; offset < sec->size;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, buf + offset, sec->size - offset) !=
                XED_ERROR_NONE) {
            offset += 1;
            continue;
        }
        ++ctx->fr->instructions;
        size_t next = offset + xed_decoded_inst_get_length(&xedd);

        for (size_t i = 0; i < NCAND; ++i) {
            if (candidates[i].window == NULL || !selected(i)) {
                continue;
            }
            const char *why = NULL;
            bool hit = candidates[i].window(buf, sec->size, targets, offset,
                next, &xedd, &why);
            if (!hit && why == NULL) {
                continue;               // the pattern did not match
            }
            ++ctx->fr->t[i].shape;
            if (hit) {
                ++ctx->fr->t[i].realized;
                if (ctx->example != NULL && ctx->left[i] > 0 &&
                    strstr(candidates[i].name, ctx->example) != NULL) {
                    char text[128];
                    xed_format_context(XED_SYNTAX_INTEL, &xedd, text,
                        sizeof(text), sec->vaddr + offset, NULL, NULL);
                    printf("  [%s] %s+0x%" PRIx64 ": %s\n",
                        candidates[i].name, sec->path, sec->vaddr + offset,
                        text);
                    --ctx->left[i];
                }
            } else {
                tally_refusal(&ctx->fr->t[i], why);
            }
        }
        offset = next;
    }
    free(targets);
    free(backward);
    free(buf);
}

static void report(const struct file_result *fr, size_t nfr)
{
    const int w = 56;
    printf("%-*s", w, "instructions scanned");
    for (size_t f = 0; f < nfr; ++f) {
        printf("%12lu", fr[f].instructions);
    }
    printf("%12s\n", "TOTAL");

    for (size_t i = 0; i < NCAND; ++i) {
        if (!selected(i)) {
            continue;
        }
        unsigned long shape = 0, real = 0;
        for (size_t f = 0; f < nfr; ++f) {
            shape += fr[f].t[i].shape;
            real += fr[f].t[i].realized;
        }
        printf("\n%s\n  -> %s\n", candidates[i].name, candidates[i].rewrite);
        printf("  %-*s", w - 2, "shape");
        for (size_t f = 0; f < nfr; ++f) {
            printf("%12lu", fr[f].t[i].shape);
        }
        printf("%12lu\n", shape);
        printf("  %-*s", w - 2, "realized");
        for (size_t f = 0; f < nfr; ++f) {
            printf("%12lu", fr[f].t[i].realized);
        }
        printf("%12lu\n", real);

        // Refusal reasons, unioned across files so every column lines up.
        const char *seen[MAX_REASONS * 4];
        size_t nseen = 0;
        for (size_t f = 0; f < nfr; ++f) {
            for (size_t r = 0; r < fr[f].t[i].nrefused; ++r) {
                const char *why = fr[f].t[i].refused[r].why;
                bool dup = false;
                for (size_t s = 0; s < nseen; ++s) {
                    dup |= seen[s] == why;
                }
                if (!dup && nseen < sizeof(seen) / sizeof(seen[0])) {
                    seen[nseen++] = why;
                }
            }
        }
        for (size_t s = 0; s < nseen; ++s) {
            char label[64];
            snprintf(label, sizeof(label), "refused: %s", seen[s]);
            printf("  %-*s", w - 2, label);
            unsigned long tot = 0;
            for (size_t f = 0; f < nfr; ++f) {
                unsigned long n = 0;
                for (size_t r = 0; r < fr[f].t[i].nrefused; ++r) {
                    if (fr[f].t[i].refused[r].why == seen[s]) {
                        n = fr[f].t[i].refused[r].n;
                    }
                }
                printf("%12lu", n);
                tot += n;
            }
            printf("%12lu\n", tot);
        }
    }
}

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s [-a] [-c PREFIX] [-e NAME] [-n MAX] <binary>...\n",
            argv0);
}

int main(int argc, char **argv)
{
    bool scan_all = false;
    const char *example = NULL;
    long nexamples = 8;
    int argi = 1;
    for (; argi < argc && argv[argi][0] == '-' && argv[argi][1] != '\0';
         ++argi) {
        if (strcmp(argv[argi], "-a") == 0) {
            scan_all = true;
        } else if (strcmp(argv[argi], "-c") == 0 && argi + 1 < argc) {
            g_only = argv[++argi];
        } else if (strcmp(argv[argi], "-e") == 0 && argi + 1 < argc) {
            example = argv[++argi];
        } else if (strcmp(argv[argi], "-n") == 0 && argi + 1 < argc) {
            nexamples = atol(argv[++argi]);
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (argi >= argc) {
        usage(argv[0]);
        return 2;
    }

    xed_tables_init();
    xed_set_verbosity(0);

    size_t nfr = (size_t) (argc - argi);
    struct file_result *fr = calloc(nfr, sizeof(*fr));
    if (fr == NULL) {
        fprintf(stderr, "failed to allocate results\n");
        return 2;
    }

    int rc = 0;
    for (size_t f = 0; f < nfr; ++f) {
        fr[f].path = argv[argi + (int) f];
        struct scan_ctx ctx = { &fr[f], example, { 0 } };
        for (size_t i = 0; i < NCAND; ++i) {
            ctx.left[i] = nexamples;
        }
        if (corpus_scan_file(fr[f].path, scan_all, scan_section, &ctx) != 0) {
            rc = 2;
        }
    }

    if (example == NULL) {
        report(fr, nfr);
    }
    free(fr);
    return rc;
}
