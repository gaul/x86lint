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
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xed/xed-interface.h"
#include "x86lint.h"

// Every decode in this file must agree on machine mode AND input chip: the
// branch-target prepass and the scan proper rely on seeing identical
// instruction boundaries, and the liveness walks must read the same stream
// the sweep decoded. XED_CHIP_ALL decodes every instruction XED knows; the
// chip-less default instead maps chip-gated encodings onto their legacy
// aliases -- F3 0F BD read as BSR under a stray REP prefix rather than
// LZCNT -- misattributing iclass, category, and flag behavior.
static void decode_init(xed_decoded_inst_t *xedd)
{
    xed_decoded_inst_zero(xedd);
    xed_decoded_inst_set_mode(xedd, XED_MACHINE_MODE_LONG_64,
                              XED_ADDRESS_WIDTH_64b);
    xed_decoded_inst_set_input_chip(xedd, XED_CHIP_ALL);
}

// TODO: handle 10-15 byte NOPs
bool check_suboptimal_nops(const uint8_t *inst, size_t len)
{
    int prev_nop = 0;

    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        xed_error_enum_t err = xed_decode(&xedd, inst + i, len - i);
        if (err != XED_ERROR_NONE) {
            // An undecodable byte ends the NOP run; it is not itself a
            // finding (executable sections routinely embed data, so a
            // NOP followed by data is normal padding, not a suboptimal
            // sequence). A real finding requires two successfully
            // decoded adjacent NOPs, reported inside the loop.
            break;
        }

        // TODO: call xed_operand_values_is_nop?
        int iclass = xed_decoded_inst_get_iclass(&xedd);
        bool cur_nop = iclass >= XED_ICLASS_NOP && iclass <= XED_ICLASS_NOP9;
        // XED classifies PAUSE (F3 90) and ENDBR32/ENDBR64 (F3 0F 1E FB/FA)
        // as NOP because they have no architectural effect, but they exist
        // as spin-loop hints and CET indirect-branch markers respectively
        // and are not interchangeable with padding NOPs.
        if (cur_nop && xed_operand_values_has_rep_prefix(xed_decoded_inst_operands_const(&xedd))) {
            cur_nop = false;
        }
        if (!cur_nop) {
            break;
        }
        // Flag only when the combined run could fit in a single multi-byte
        // NOP from the standard greedy set (NOP/NOP2..NOP9, capped at 9
        // bytes). Compilers also emit NOPs longer than 9 bytes via redundant
        // prefixes for alignment padding; combining around those would not
        // reduce byte count or instruction count.
        int cur_len = xed_decoded_inst_get_length(&xedd);
        if (prev_nop > 0 && prev_nop + cur_len <= 9) {
            return false;
        }

        prev_nop = cur_len;
        i += cur_len;
    }

    return true;
}

// TODO: consider valid uses of oversized immediate to avoid explicit no-op padding
bool check_oversized_immediate(const xed_decoded_inst_t *xedd)
{
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    int iclass = xed_decoded_inst_get_iclass(xedd);

    switch (iclass) {
    case XED_ICLASS_ADC:
    case XED_ICLASS_ADD:
    case XED_ICLASS_AND:
    case XED_ICLASS_CMP:
    case XED_ICLASS_IMUL:
    case XED_ICLASS_MOV:
    case XED_ICLASS_OR:
    case XED_ICLASS_PUSH:
    case XED_ICLASS_SBB:
    case XED_ICLASS_SUB:
    case XED_ICLASS_XOR:
        break;
    default:
        return true;
    }

    int64_t imm = (int64_t) xed_decoded_inst_get_unsigned_immediate(xedd);

    switch (xed_decoded_inst_get_immediate_width_bits(xedd)) {
    case 8:
        return true;
    case 16:
        // The same shrink at 16-bit operand size: 66 81 /r iw -> 66 83 /r ib
        // saves a byte when the value fits a sign-extended imm8 (push imm16
        // -> 66 6A ib and imul -> 66 6B /r ib likewise; MOV has no such
        // form). AX is excluded: its 66 05 iw accumulator form is already 4
        // bytes, exactly tying the imm8 form -- the imm16 twin of
        // check_cmp_zero's AL rule -- and the 5-byte modrm encoding of an
        // AX-immediate op is check_implicit_register's finding.
        if (iclass != XED_ICLASS_MOV &&
            xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) != XED_REG_AX) {
            int16_t i16 = (int16_t) imm;
            if (i16 >= INT8_MIN && i16 <= INT8_MAX) {
                return false;
            }
        }
        return true;
    case 32:
        if (iclass != XED_ICLASS_MOV) {
            // Treat the raw imm32 as signed: 0xffffffff is -1, equivalent
            // to sign-extending imm8=0xff. Otherwise XED's uint64 cast
            // would put negative-as-imm32 values out of INT8 range and
            // we would miss the shorter encoding.
            int32_t i32 = (int32_t) imm;
            if (i32 >= INT8_MIN && i32 <= INT8_MAX) {
                return false;
            }
        }
        break;
    case 64:
        // mov r/m64, imm32 (7 bytes) sign-extends, so it covers signed
        // [INT32_MIN, INT32_MAX]. mov r32, imm32 (5 bytes) zero-extends
        // to r64 via the EAX-write rule, so it covers unsigned
        // [0, UINT32_MAX]. Either shorter form replaces the 10-byte
        // movabs encoding.
        if ((imm >= INT32_MIN && imm <= INT32_MAX) ||
            (uint64_t) imm <= UINT32_MAX) {
            return false;
        }
        break;
    default:
        assert(0 && "unexpected immediate width");
        return true;
    }
    return true;
}

// TEST has no sign-extended imm8 form (F7 /0 takes a full imm16/32), so
// testing a low bit of a wide register drags a 2-4 byte immediate along:
//   test eax, 1   a9 01000000      (5 bytes)
//   test ebx, 1   f7 c3 01000000   (6 bytes)
// The byte-register form performs the identical AND on the bits that
// matter and is at least two bytes shorter for every register:
//   test al, 1    a8 01            (2 bytes)
//   test bl, 1    f6 c3 01         (3 bytes)
//   test sil, 1   40 f6 c6 01      (4 bytes, REX for the uniform byte reg)
//
// Restricted to effective masks within the low *seven* bits so the
// substitution is flag-exact and needs no liveness gate (essential: TEST
// is nearly always followed by a Jcc, where the conservative liveness
// walk would suppress a gated finding):
//   * ZF: the mask confines the result to the low byte, so zero-ness is
//     the same at either width.
//   * PF: defined from the least-significant result byte, identical.
//   * SF: 0 in both forms -- the wide result's top bit is clear because
//     the mask's is, and bit 7 of the narrow result is clear because the
//     mask's bit 7 is.
//   * CF/OF: cleared by TEST at any width; AF undefined at any width.
// A mask touching bit 7 (0x80-0xff) would make the narrow form compute SF
// from a live bit; rather than gate on FLAG_SF -- which the following
// branch would almost always suppress -- such masks are left unflagged.
// Masks confined to bits 8-15 (the test ah, imm rewrite) additionally
// change PF and only encode for the legacy A/B/C/D registers; those are
// reported from the dispatcher under a flag gate, see
// test_high_byte_concerns.
//
// Memory operands are skipped: narrowing changes the access width, which
// is observable on MMIO (cf. check_add_sub_zero). They are
// test_mem_byte_narrowable's, a rewrite on a frame slot and advice
// elsewhere. The 64-bit form's imm32
// sign-extends, so a negative mask has high bits set and fails the
// low-seven-bits test naturally.
bool check_oversized_test_immediate(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_TEST) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    if (xed_decoded_inst_get_immediate_width_bits(xedd) < 16) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    return (eff & ~(uint64_t) 0x7f) != 0;
}

// test reg, -1 ANDs the register with an all-ones mask, which changes nothing:
// test reg, reg computes reg & reg = reg and sets identical flags in fewer
// bytes.
//   test eax, -1   a9 ffffffff        (5 bytes)   ->   test eax, eax   85 c0     (2 bytes)
//   test rbx, -1   48 f7 c3 ffffffff  (7 bytes)   ->   test rbx, rbx   48 85 db  (3 bytes)
// The all-ones immediate is matched at the effective operand width, so the
// 64-bit form's sign-extended imm32 counts too (cf. check_xor_to_not). This is
// the full-width complement of check_oversized_test_immediate, which narrows
// masks confined to the low seven bits to the byte-register form instead.
//
// Flag-exact, so no liveness gate (cf. check_cmp_zero, check_add_sub_zero):
// test reg, -1 and test reg, reg both leave the register untouched, clear
// CF/OF, and set ZF/SF/PF from reg (AF undefined in both).
//
// AL is excluded: test al, -1 via the a8 ib accumulator opcode is already 2
// bytes, tying test al, al; its modrm form is check_implicit_register's finding
// (cf. check_xor_to_not, check_cmp_zero). Memory operands are excluded: there
// is no test [mem], [mem] form to shrink to.
bool check_test_minus_one(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_TEST) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    return eff != opmask;
}

// Check for ADD REG, 128 and SUB REG, 128, which need an imm32 (128 is one
// past the +127 ceiling of a sign-extended imm8) and so encode in 5-6 bytes,
// when the negated-operation form fits in 3:
//   add reg, 128   05 80000000   ->   sub reg, -128   83 e8 80
//   sub reg, 128   2d 80000000   ->   add reg, -128   83 c0 80
// 128 is the only such value: any other immediate either already fits a
// sign-extended imm8 or its negation does not either.
//
// False positive if surrounding code reads CF: ADD sets CF on unsigned
// overflow, SUB sets CF on borrow, so a subsequent JC/JNC/ADC/SBB diverges.
// The dispatcher gates this on FLAG_CF.
bool check_oversized_add_sub_128(const xed_decoded_inst_t *xedd)
{
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        break;
    default:
        return true;
    }

    int64_t imm = (int64_t) xed_decoded_inst_get_unsigned_immediate(xedd);

    switch (xed_decoded_inst_get_immediate_width_bits(xedd)) {
    case 8:
    case 16:
        return true;
    case 32:
    case 64:
        if (imm == 128) {
            return false;
        }
        break;
    default:
        assert(0 && "unexpected immediate width");
        return true;
    }
    return true;
}

// The narrower register an AND, OR or XOR with an imm16/imm32 could be spelled
// at: 8 or 16, or 0 for none. Only the bits the operation can change matter
// -- the immediate's zero bits for AND, its one bits for OR and XOR -- so when
// those all lie in the low byte, the byte-register form carries the same
// operation in an imm8 (LLVM #134474):
//
//   or  rsi, 0xc8      48 81 ce c8000000   ->  or  sil, 0xc8   40 80 ce c8
//   and rsi, -200      48 81 e6 38ffffff   ->  and sil, 0x38   40 80 e6 38
//   xor eax, 0x80      35 80000000         ->  xor al, 0x80    34 80
//
// and when they lie in the low word and the word's immediate fits a
// sign-extended imm8, the 16-bit form does (LLVM #43814):
//
//   and rax, -0x10000  48 25 0000ffff      ->  and ax, 0       66 83 e0 00
//   or  ecx, 0xfff0    81 c9 f0ff0000      ->  or  cx, -16     66 83 c9 f0
//
// A 16-bit form with an imm16 is not offered: it saves a byte but pays the
// length-changing prefix stall. An immediate that already fits a
// sign-extended imm8 at the full width is "oversized immediate"'s finding
// and an all-ones AND or zero OR/XOR is the redundant rows', so neither is
// matched here.
//
// Soundness. Every bit above the narrow width is left as it was by the wide
// operation (AND with ones, OR or XOR with zeros) and by the narrow one, which
// does not write it; the bits below are computed identically. Two things
// differ. A 32-bit operation zeroes bits 63:32 where the narrow one preserves
// them, so the row carries reg0_upper32_concern. And the flags: CF and OF are
// cleared and PF is taken from the low byte at every width, but ZF and SF are
// taken from the narrow result, so the row gates on FLAG_ZF | FLAG_SF. Memory
// operands are not matched: narrowing changes the access width (cf.
// check_oversized_test_immediate).
//
// The narrow write merges into the full register. Haswell onward and AMD
// rename the register whole and pay nothing; Sandy Bridge and Ivy Bridge add
// a merging uop when the full register is next read, and the P6 line
// stalled. The operation reads the register either way, so no dependency is
// added.
static unsigned logic_immediate_narrow_width(const xed_decoded_inst_t *xedd)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    if (iclass != XED_ICLASS_AND && iclass != XED_ICLASS_OR &&
        iclass != XED_ICLASS_XOR) {
        return 0;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd)) ||
        xed_decoded_inst_get_immediate_width_bits(xedd) < 16 ||
        xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return 0;
    }
    if (xed_reg_class(xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0)) !=
            XED_REG_CLASS_GPR) {
        return 0;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;
    // Sign-extended from the operand width: fits an imm8 already?
    int64_t sext = width >= 64 ? (int64_t) eff
                               : (int64_t) (eff << (64 - width)) >> (64 - width);
    if (sext >= -128 && sext <= 127) {
        return 0;
    }
    uint64_t acting = iclass == XED_ICLASS_AND ? ~eff & opmask : eff;
    if ((acting & ~(uint64_t) 0xff) == 0) {
        return 8;
    }
    int16_t low16 = (int16_t) (uint16_t) eff;
    if (width > 16 && (acting & ~(uint64_t) 0xffff) == 0 &&
        low16 >= -128 && low16 <= 127) {
        return 16;
    }
    return 0;
}

bool check_oversized_logic_immediate(const xed_decoded_inst_t *xedd)
{
    return logic_immediate_narrow_width(xedd) == 0;
}

// A 66 operand-size prefix on an instruction whose immediate it narrows to
// 16 bits changes the instruction's length relative to the same opcode
// without the prefix -- a "length-changing prefix". Intel's pre-decoder
// speculates instruction lengths without consulting prefixes and re-walks
// the bytes when the guess proves wrong, costing ~3 cycles per visit on big
// cores through the Skylake era (Intel optimization manual, "Length-Changing
// Prefixes"; mov dx, 0x1234 is the manual's own example):
//
//   add cx, 0x1234   66 81 c1 34 12
//
// Advisory, like missing LOCK: the clean fix -- a 32-bit operation -- writes
// bits 16-31 of the destination, and nothing here tracks upper-16 liveness,
// so no rewrite is claimed. Register and memory forms alike stall (the cost
// is in pre-decode, before operands matter).
//
// The match is an iclass whitelist of exactly the ALU/MOV/PUSH/TEST forms
// whose imm16 exists only under the prefix, so an instruction with a FIXED
// 16-bit immediate that no prefix modulates -- ret 0x1234, enter -- cannot
// match. Mandatory-66 SSE never carries an imm16 (every SSE immediate is a
// byte), closing that side twice over. The sign-extended imm8 forms are imm8
// at any operand size -- no length change, not matched -- and a 66-prefixed
// imm16 whose value would fit that imm8 form is already the oversized-
// immediate finding, whose narrowing removes the LCP by itself; assemblers
// emit the imm8 form to begin with, so the overlap is hand-encoded-only and
// either finding's fix resolves both.
bool check_lcp_imm16(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADC:
    case XED_ICLASS_ADD:
    case XED_ICLASS_AND:
    case XED_ICLASS_CMP:
    case XED_ICLASS_IMUL:
    case XED_ICLASS_OR:
    case XED_ICLASS_PUSH:
    case XED_ICLASS_SBB:
    case XED_ICLASS_SUB:
    case XED_ICLASS_TEST:
    case XED_ICLASS_XOR:
        break;
    default:
        return true;
    }
    if (xed_decoded_inst_get_immediate_width_bits(xedd) != 16) {
        return true;
    }
    // The whitelisted iclasses reach an imm16 only through the prefix, but
    // keep the direct test so a decode surprise fails toward no finding.
    return !xed_operand_values_has_operand_size_prefix(
        xed_decoded_inst_operands_const(xedd));
}

// The MOV half of the same stall, split out because it is the half that is
// not universal. MOV pays on the Pentium 4 through Nehalem, then does not on
// Sandy Bridge through Skylake -- where "mov ax,1234 has no penalty", Haswell
// and Skylake both inheriting Sandy Bridge's behaviour -- and pays again from
// Ice Lake onward (Agner Fog, microarchitecture.pdf). The Atom line has never
// paid it. It is also most of what this check fires on: 92% of the findings
// on librustc_driver, so against a Sandy-Bridge-through-Skylake target the
// bulk of the check's output was costing nothing.
//
// Reported under the same name as the arithmetic half, so the two rows tally
// as one finding type and only the target decides how many there are.
bool check_lcp_imm16_mov(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOV ||
        xed_decoded_inst_get_immediate_width_bits(xedd) != 16) {
        return true;
    }
    return !xed_operand_values_has_operand_size_prefix(
        xed_decoded_inst_operands_const(xedd));
}

// True if this register requires a REX prefix when used as a memory base
// or index. In 64-bit mode all 64-bit GPRs are valid base/index registers
// without any REX prefix; only R8-R15 require REX.B/X to encode.
static bool check_rex_addressing_register(xed_reg_enum_t reg)
{
    switch (reg) {
    case XED_REG_R8:
    case XED_REG_R9:
    case XED_REG_R10:
    case XED_REG_R11:
    case XED_REG_R12:
    case XED_REG_R13:
    case XED_REG_R14:
    case XED_REG_R15:

    case XED_REG_R8D:
    case XED_REG_R9D:
    case XED_REG_R10D:
    case XED_REG_R11D:
    case XED_REG_R12D:
    case XED_REG_R13D:
    case XED_REG_R14D:
    case XED_REG_R15D:
        return true;

    default:
        return false;
    }
}

static bool check_rex_register(xed_reg_enum_t reg)
{
    switch (reg) {
    case XED_REG_R8B:
    case XED_REG_R9B:
    case XED_REG_R10B:
    case XED_REG_R11B:
    case XED_REG_R12B:
    case XED_REG_R13B:
    case XED_REG_R14B:
    case XED_REG_R15B:

    case XED_REG_R8W:
    case XED_REG_R9W:
    case XED_REG_R10W:
    case XED_REG_R11W:
    case XED_REG_R12W:
    case XED_REG_R13W:
    case XED_REG_R14W:
    case XED_REG_R15W:

    case XED_REG_R8D:
    case XED_REG_R9D:
    case XED_REG_R10D:
    case XED_REG_R11D:
    case XED_REG_R12D:
    case XED_REG_R13D:
    case XED_REG_R14D:
    case XED_REG_R15D:

    case XED_REG_R8:
    case XED_REG_R9:
    case XED_REG_R10:
    case XED_REG_R11:
    case XED_REG_R12:
    case XED_REG_R13:
    case XED_REG_R14:
    case XED_REG_R15:

    case XED_REG_SPL:
    case XED_REG_BPL:
    case XED_REG_SIL:
    case XED_REG_DIL:

    case XED_REG_RAX:
    case XED_REG_RCX:
    case XED_REG_RDX:
    case XED_REG_RBX:
    case XED_REG_RSP:
    case XED_REG_RBP:
    case XED_REG_RSI:
    case XED_REG_RDI:
        return true;

    default:
        return false;
    }
}

/**
 * A REX prefix must be encoded when:
 *
 * * using 64-bit operand size and the instruction does not default to 64-bit operand size; or
 * * using one of the extended registers (R8 to R15, XMM8 to XMM15, YMM8 to YMM15, CR8 to CR15 and DR8 to DR15); or
 * * using one of the uniform byte registers SPL, BPL, SIL or DIL.
 */
bool check_unneeded_rex(const xed_decoded_inst_t *xedd)
{
    // Nothing to flag without a REX prefix. xed3_operand_get_rex is used
    // here (and xed3_operand_get_rex{r,x,b} below) because XED's public
    // xed_operand_values_* surface only exposes has_rexw_prefix; bare-REX
    // presence and the individual R/X/B bits have no public accessor.
    if (!xed3_operand_get_rex(xedd)) {
        return true;
    }

    // Instructions where REX.W has no effect (default 64-bit operand size).
    // REX is still needed if R/X/B are required to address an extended
    // register operand (e.g. call r12, jmp [r13]).
    // These iclasses must be checked before the register-operand scan
    // below, which would otherwise trip on implicit RSP or RCX.
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_CALL_NEAR:
    case XED_ICLASS_ENTER:
    case XED_ICLASS_JB:
    case XED_ICLASS_JBE:
    case XED_ICLASS_JL:
    case XED_ICLASS_JLE:
    case XED_ICLASS_JNB:
    case XED_ICLASS_JNBE:
    case XED_ICLASS_JNL:
    case XED_ICLASS_JNLE:
    case XED_ICLASS_JNO:
    case XED_ICLASS_JNP:
    case XED_ICLASS_JNS:
    case XED_ICLASS_JNZ:
    case XED_ICLASS_JO:
    case XED_ICLASS_JP:
    case XED_ICLASS_JS:
    case XED_ICLASS_JZ:
    case XED_ICLASS_JCXZ:
    case XED_ICLASS_JECXZ:
    case XED_ICLASS_JRCXZ:
    case XED_ICLASS_JMP:
    case XED_ICLASS_LEAVE:
    case XED_ICLASS_LGDT:
    case XED_ICLASS_LIDT:
    case XED_ICLASS_LLDT:
    case XED_ICLASS_LOOP:
    case XED_ICLASS_LOOPE:
    case XED_ICLASS_LOOPNE:
    case XED_ICLASS_LTR:
    case XED_ICLASS_MOV_CR:
    case XED_ICLASS_MOV_DR:
    case XED_ICLASS_POP:
    case XED_ICLASS_POPFQ:
    case XED_ICLASS_PUSH:
    case XED_ICLASS_PUSHFQ:
    case XED_ICLASS_RET_NEAR:
        if (xed3_operand_get_rexr(xedd) == 0 &&
            xed3_operand_get_rexx(xedd) == 0 &&
            xed3_operand_get_rexb(xedd) == 0) {
            return false;
        }
        return true;
    case XED_ICLASS_XOR: {
        // The same-register zero-idiom xor reg, reg with REX.W can shrink
        // to the 32-bit form (which zero-extends). Different registers
        // operate on full 64 bits; substituting the 32-bit form would
        // change semantics by clearing the upper half. Also requires no
        // other REX bits, since REX.R/X/B encode R8-R15.
        xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
        xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (xed_operand_values_has_rexw_prefix(xed_decoded_inst_operands_const(xedd)) &&
            xed3_operand_get_rexr(xedd) == 0 &&
            xed3_operand_get_rexx(xedd) == 0 &&
            xed3_operand_get_rexb(xedd) == 0 &&
            r0 != XED_REG_INVALID && r0 == r1) {
            return false;
        }
        break;
    }
    case XED_ICLASS_MOVZX: {
        // movzx r64, r/m8 and movzx r64, r/m16 zero-extend the source through
        // bit 63; the movzx r32 form produces the identical 64-bit value via
        // the 32-bit-write zero-extension rule, so REX.W is redundant. (movsx
        // is *not* equivalent: its r32 form sign-extends to 32 then
        // zero-extends, leaving bits 32-63 clear rather than sign-filled --
        // so MOVSX/MOVSXD keep REX.W and fall through to the scan below.)
        //
        // As with the xor idiom, only flag when dropping REX.W removes the
        // whole REX byte: REX.R/X/B == 0 rules out an extended destination
        // (REX.R), extended byte/word source (REX.B), or extended memory
        // base/index (REX.X/B), and a SPL/BPL/SIL/DIL source still needs a
        // bare REX to select the uniform byte register.
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (xed_operand_values_has_rexw_prefix(xed_decoded_inst_operands_const(xedd)) &&
            xed3_operand_get_rexr(xedd) == 0 &&
            xed3_operand_get_rexx(xedd) == 0 &&
            xed3_operand_get_rexb(xedd) == 0 &&
            src != XED_REG_SPL && src != XED_REG_BPL &&
            src != XED_REG_SIL && src != XED_REG_DIL) {
            return false;
        }
        break;
    }
    default:
        break;
    }

    for (int i = 0; i < xed_decoded_inst_number_of_memory_operands(xedd); ++i) {
        if (check_rex_addressing_register(xed_decoded_inst_get_base_reg(xedd, i)) ||
            check_rex_addressing_register(xed_decoded_inst_get_index_reg(xedd, i))) {
            return true;
        }
    }
    if (check_rex_register(xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0)) ||
        check_rex_register(xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1))) {
        return true;
    }

    // Bare 0x40 prefix with no W/R/X/B bits set carries no information.
    if (!xed_operand_values_has_rexw_prefix(xed_decoded_inst_operands_const(xedd)) &&
        xed3_operand_get_rexr(xedd) == 0 &&
        xed3_operand_get_rexx(xedd) == 0 &&
        xed3_operand_get_rexb(xedd) == 0) {
        return false;
    }
    return true;
}

bool check_cmp_zero(const xed_decoded_inst_t *xedd)
{
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    // do not consider comparisons of zero to memory
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_CMP) {
        return true;
    }

    // Skip cmp al, 0: its 1-byte-opcode accumulator form (3C 00) is already
    // 2 bytes, exactly tying test al, al, so substituting test never yields
    // smaller code. AL is the only register with both a 1-byte CMP opcode
    // and a 1-byte immediate; every other register and width has a
    // cmp reg, 0 encoding at least one byte larger than test reg, reg.
    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    return xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// A CMP or TEST computes nothing: it exists only for the flags it sets, so one
// whose flags are every one overwritten before anything reads them is dead
// outright and wants deleting rather than shortening. Unusually for this table
// the predicate is nearly trivial and the whole claim lives in the gate: the
// row declares FLAG_ARITH, and the dispatcher reports the finding only where
// flags_live_after proves all five dead down every path it can follow. That is
// the same composition suboptimal MOV zero uses, read in the other direction --
// there the flags are what the rewrite would newly clobber, here they are what
// it would stop producing.
//
// AF is outside the flag model (see "Soundness over recall" in design.md) and
// deleting the compare destroys it too, which costs nothing here: the only way
// 64-bit code observes AF is LAHF or PUSHF, and both read the five modelled
// flags as well, so the walk reports LIVE and the finding is suppressed before
// AF can matter.
//
// A compare that reads memory is excluded, and not for encoding reasons.
// Deleting it would remove the load, which may be the entire point: Go spells
// a nil check as `TESTB AL, (AX)`, whose flags nothing reads and whose fault is
// the check. The same rule keeps the tool off MMIO reads and stack-probe
// compares, and it is the standing line that no finding changes an access
// outside a frame slot (cf. check_shift_zero and frame_step, issues #29 and
// #30). A compare against a frame slot is excluded too: nothing here would
// gain by the narrower rule, and the fault is the same argument.
bool check_dead_compare(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_CMP:
    case XED_ICLASS_TEST:
        break;
    default:
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    return false;
}

// TODO: could have false positives for sequences preserving flags
bool check_mov_zero(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_MOV:
        break;
    default:
        return true;
    }

    // do not consider stores of zero to memory
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    switch (xed_decoded_inst_get_immediate_width_bits(xedd)) {
    case 0:
    case 8:
    case 16:
        break;
    case 32: {
        int64_t imm = (int64_t) xed_decoded_inst_get_unsigned_immediate(xedd);
        if (imm == 0) {
            return false;
        }
        break;
    }
    case 64:
        break;
    default:
        assert(0 && "unexpected immediate width");
        return true;
    }

    return true;
}

// Some instructions implicitly specify EAX register without needing ModRM byte.
bool check_implicit_register(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADC:
    case XED_ICLASS_ADD:
    case XED_ICLASS_AND:
    case XED_ICLASS_CMP:
    case XED_ICLASS_OR:
    case XED_ICLASS_SBB:
    case XED_ICLASS_SUB:
    case XED_ICLASS_TEST:
    case XED_ICLASS_XOR:
        break;
    default:
        return true;
    }

    if (!xed_operand_values_has_modrm_byte(xedd)) {
        return true;
    }

    xed_reg_enum_t reg = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    switch (xed_decoded_inst_get_immediate_width_bits(xedd)) {
    case 8:
        if (reg == XED_REG_AL) {
            return false;
        }
        break;
    case 16:
        if (reg == XED_REG_AX) {
            return false;
        }
        break;
    case 32:
        if (reg == XED_REG_EAX || reg == XED_REG_RAX) {
            return false;
        }
        break;
    case 0:
    default:
        break;
    }

    return true;
}

bool check_implicit_immediate(const xed_decoded_inst_t *xedd)
{
    xed_uint64_t imm = xed_decoded_inst_get_unsigned_immediate(xedd);
    if (imm != 1) {
        return true;
    }
    switch (xed_decoded_inst_get_iform_enum(xedd)) {
    case XED_IFORM_RCL_GPRv_IMMb:
    case XED_IFORM_RCR_GPRv_IMMb:
    case XED_IFORM_ROL_GPRv_IMMb:
    case XED_IFORM_ROR_GPRv_IMMb:
    //case XED_IFORM_SAL_GPRv_IMMb:
    case XED_IFORM_SAR_GPRv_IMMb:
    //case XED_IFORM_SHL_GPRv_IMMb:
    case XED_IFORM_SHR_GPRv_IMMb:
        return false;
    default:
        break;
    }
    return true;
}

// AND DST, IMM can be replaced by MOVZBL / MOVZWL when the mask keeps a low
// byte or word and zeros everything above it -- e.g. and eax, 0xff -> movzx
// eax, al. Both replacements produce a register zero-extended through bit 63,
// so the substitution is valid only when:
//
//   * the destination is a register (movzx cannot target memory); and
//   * the AND writes a 32- or 64-bit register, so the write itself clears
//     bits up to 63 (an 8-/16-bit AND preserves the upper register bytes,
//     which movzx would instead zero); and
//   * the *effective* mask -- the immediate sign-extended and truncated to
//     the operand width -- is exactly 0xff or 0xffff.
//
// Matching the effective mask rather than the raw immediate byte separates a
// genuine low-byte mask (and eax, 0xff, encoded with an imm32) from a
// sign-extended all-ones no-op (and eax, sx(0xff) = 0xffffffff, encoded
// 83 e0 ff): only the former reduces to movzbl. The all-ones mask is a value
// no-op with no zero-extending win, so it is check_and_minus_one's finding
// (-> test reg, reg) instead.
//
// False positive if surrounding code reads ZF/SF/PF: AND sets them based on
// the masked result and clears CF/OF; MOVZX does not touch flags. A
// subsequent JZ/JS/JP would diverge, so the dispatcher gates this on
// FLAG_ARITH.
bool check_and_strength_reduce(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_AND) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    if (width != 32 && width != 64) {
        return true;
    }

    uint64_t opmask = (width == 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    if (eff == 0xff || eff == 0xffff) {
        return false;
    }
    return true;
}

// and reg, -1 keeps every bit (the mask is all ones), so it changes only the
// flags -- and test reg, reg reproduces those exactly (CF=OF=0, ZF/SF/PF from
// reg, AF undefined in both) in fewer bytes:
//   and eax, -1   83 e0 ff      (3 bytes)   ->   test eax, eax   85 c0     (2 bytes)
//   and rax, -1   48 83 e0 ff   (4 bytes)   ->   test rax, rax   48 85 c0  (3 bytes)
// The all-ones immediate is matched at the effective operand width (cf.
// check_xor_to_not, check_test_minus_one). Flag-exact, so no flag-liveness
// gate: this is the flag-preserving counterpart to check_and_strength_reduce's
// former all-ones -> mov reg, reg (FLAG_ARITH-gated, so it vanished exactly
// when a downstream reader made the finding worth acting on). What test does
// drop is the 32-bit form's write: and eax, -1 zero-extends bits 63:32 where
// test writes nothing -- GCC emits exactly this shape as a fused
// zero-extend-and-test, branching and then reading the full register -- so the
// dispatcher gates that form on upper-32 liveness (reg0_upper32_concern, cf.
// check_mov_self). The other widths are value-identical and fire
// unconditionally. The wider all-ones masks and reg is full width already
// leave nothing for movzx/mov to shorten, so this is their only finding.
//
// AL is excluded: and al, -1 via the 24 ib accumulator opcode is already 2
// bytes, tying test al, al; its modrm form is check_implicit_register's
// finding. Memory is excluded: there is no test [mem], [mem], and a masked
// store may be intentional.
bool check_and_minus_one(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_AND) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    return eff != opmask;
}

// xor r/m, -1 flips every bit, which is not r/m, one byte shorter in every
// encoding:
//   xor eax, -1   83 f0 ff      (3 bytes)   ->   not eax   f7 d0      (2 bytes)
//   xor rax, -1   48 83 f0 ff   (4 bytes)   ->   not rax   48 f7 d0   (3 bytes)
// The all-ones immediate is matched at the effective operand width, so the
// sign-extended imm8/imm32 encodings count too (cf. check_and_strength_reduce).
//
// False positive if surrounding code reads any arithmetic flag: XOR sets
// CF/OF/SF/ZF/PF (AF undefined); NOT writes none. The dispatcher gates this
// on FLAG_ARITH.
//
// AL is excluded: xor al, -1 via the 34 ib accumulator opcode is already 2
// bytes, tying not al; its modrm form is check_implicit_register's finding
// (cf. check_cmp_zero). Memory destinations are included: not [mem] performs
// the same-width read-modify-write at the same address, and the locked forms
// decode to the distinct XOR_LOCK iclass (cf. check_inc_dec).
bool check_xor_to_not(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_XOR) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    return eff != opmask;
}


bool check_superfluous_lock_prefix(const xed_decoded_inst_t *xedd)
{
    bool has_lock = xed_operand_values_has_lock_prefix(xed_decoded_inst_operands_const(xedd));

    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_XCHG:
        return !has_lock;
    default:
        return true;
    }
}

// gcc through version 7 emitted rep ret (F3 C3) for generic tuning: AMD
// K8/K10 branch predictors mispredicted a one-byte RET that was a branch
// target or followed a Jcc, and the ignored F3 prefix was AMD's recommended
// two-byte spelling (Agner Fog's microarchitecture guide). Every core
// ignores the prefix -- the workaround depended on exactly that -- and the
// predictor quirk is gone since Bulldozer and Zen, so the byte is pure
// waste: dropping it is value- and flag-identical, unconditional. Only F3 is
// matched; F2 C3 was MPX's bnd ret, which carried real bounds semantics on
// MPX silicon. (A future re-definition of F3 C3, cf. F3 90 becoming PAUSE,
// is the same accepted residual as the other prefix-dropping checks.)
bool check_rep_ret(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_RET_NEAR) {
        return true;
    }
    return !xed_operand_values_has_rep_prefix(
        xed_decoded_inst_operands_const(xedd));
}

// The NOTRACK prefix (3E) on an indirect near CALL or JMP exempts that one
// transfer from CET indirect-branch tracking: the CPU will not require an
// ENDBR64 landing pad at the target (Intel SDM vol. 1, Control-flow
// Enforcement Technology chapter). Compilers emit it for exactly one shape
// -- register-form JMPs through read-only switch tables, whose basic-block
// targets legitimately lack pads (all 447 NOTRACK branches across bash,
// libc, ld.so, and libcrypto on Fedora 44 are that shape) -- so indirect
// JMPs are not matched. A NOTRACK call reaches compiler output only through
// an explicit __attribute__((nocf_check)) function-pointer type, otherwise
// hand-written assembly: a deliberately untracked forward edge in an
// otherwise enforced binary, exactly where a CFI bypass hides. Unlike the
// optimization checks this finding is a security review flag, not a rewrite
// -- deleting the prefix makes the call tracked, which #CP-faults if the
// target really lacks a pad. Direct and far calls need no gate here: XED's
// cet_no_track is already false for them (their 3E is an ignored legacy
// segment override with no CET meaning).
bool check_notrack_call(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_CALL_NEAR) {
        return true;
    }
    return !xed_operand_values_cet_no_track(
        xed_decoded_inst_operands_const(xedd));
}

// `sub rsp, imm` with an immediate above 4096 moves the stack pointer more
// than a page in one step. -fstack-clash-protection exists so that no frame
// does that unprobed: GCC and LLVM both allocate a large frame a page at a
// time, touching each page as it goes (`sub rsp, 4096 ; or qword [rsp], 0`,
// unrolled or in a loop), and leave a residual of at most a page, so under
// a working implementation no single SUB exceeds 4096. One that does steps
// over whatever lies below without touching it: when that is a thread's
// guard page, the next push or call lands in the mapping beyond. A function built without the flag does this for every large
// frame; one built with it does so only where the compiler failed, as GCC
// 16's separate shrink-wrapping does (GCC PR129156) when the locals fit in
// a page but the register saves tip the frame over.
//
// A review item, not a rewrite: the fix is the flag or the compiler, and
// whether the frame is reachable on a thread with a one-page guard is the
// reader's call. Go is excluded by the dispatcher, not here: its prologue
// compares the new stack pointer with the goroutine's stack limit and calls
// morestack rather than overrun it (see is_go_stack_bound_check), so its
// large frames never reach a guard page. LEA or ADD of a negative immediate
// into RSP is not matched; no compiler in the corpus allocates that way.
bool check_unprobed_stack_allocation(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_SUB ||
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) != XED_REG_RSP ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    return xed_decoded_inst_get_signed_immediate(xedd) <= 4096;
}

// Go's stack-bound check: CMP of a register with g.stackguard0, the word at
// [r14+0x10] (R14 holds the current goroutine under ABIInternal). A frame of
// more than a page follows it in the same prologue,
//
//   mov r12, rsp ; sub r12, N-StackSmall ; jb more
//   cmp r12, [r14+0x10] ; jbe more
//   push rbp ; mov rbp, rsp ; sub rsp, N
//
// with three instructions between the compare and the SUB.
#define GO_STACK_BOUND_GAP 3

static bool is_go_stack_bound_check(const xed_decoded_inst_t *xedd)
{
    return xed_decoded_inst_get_iclass(xedd) == XED_ICLASS_CMP &&
        xed_decoded_inst_number_of_memory_operands(xedd) == 1 &&
        xed_decoded_inst_get_base_reg(xedd, 0) == XED_REG_R14 &&
        xed_decoded_inst_get_index_reg(xedd, 0) == XED_REG_INVALID &&
        xed_decoded_inst_get_memory_displacement(xedd, 0) == 0x10;
}

// xchg between a word/dword/qword accumulator (AX/EAX/RAX) and another
// register has a one-byte 90+r form; the modrm form (87 /r) is one byte
// longer:
//   xchg eax, ecx   87 c8   (2 bytes)
//   xchg ecx, eax   91      (1 byte)
//
// Excluded:
//   - memory operands: there is no 90+r form for xchg r/m, r (and a
//     memory xchg carries an implicit LOCK, so it is never a bare move).
//   - 8-bit xchg (AL): 90+r is word-size and up, so xchg al, r8 has no
//     short form.
//   - xchg acc, acc (same register): the 90+r encoding would be 0x90,
//     which is NOP and -- unlike xchg eax, eax via 87 c0 -- does not
//     zero-extend the accumulator into its 64-bit register.
bool check_xchg_accumulator(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_XCHG) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    // The 90+r short form carries no modrm byte; only the 87 /r form does.
    if (!xed_operand_values_has_modrm_byte(xedd)) {
        return true;
    }

    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (r0 == r1) {
        return true;
    }

    bool accumulator =
        r0 == XED_REG_AX || r0 == XED_REG_EAX || r0 == XED_REG_RAX ||
        r1 == XED_REG_AX || r1 == XED_REG_EAX || r1 == XED_REG_RAX;
    return !accumulator;
}

// IMUL r, r, imm by a small constant can be strength-reduced to a LEA or SHL,
// which on most uarches have shorter latency and avoid the multiplier --
// and the degenerate multipliers, JIT constant-folding residue, need no
// multiply at all.
//
//   * imm in {2,3,5,9}: dst = src*{2,3,5,9} is lea [src + src*{1,2,4,8}],
//     valid for any destination register.
//   * imm a power of two >= 4: dst = src << log2(imm), i.e. shl by the shift
//     amount. The single-LEA form would be [src*scale], which needs an
//     absolute disp32 (SIB base=101) and whose scale maxes at 8, so it is
//     never shorter; SHL requires the destination and source to coincide, and
//     a different-register imul r, r2, 2^k is left alone. (imm 2 stays a LEA:
//     lea [src+src] serves any destination, unlike shl.)
//   * imm 0: the product is always zero -- xor dst, dst, shorter and
//     dependency-free. A zero product cannot overflow, so imul leaves
//     CF=OF=0 exactly as xor does; the shared CF/OF gate below is merely
//     conservative here.
//   * imm 1: the product is the source -- mov dst, src, or nothing at all
//     when they coincide. The bare removal is the one rewrite here that
//     drops a register write, so its 32-bit form loses the zero-extension
//     into bits 63:32; imul_identity_upper_concern gates exactly that form
//     on upper-32 liveness (cf. check_mov_self).
//   * imm -1 with dst == src: negation in place -- neg dst, one byte
//     shorter. neg's OF (set only for the minimum value) matches imul's
//     overflow condition exactly; its CF = (src != 0) does diverge, covered
//     by the CF/OF gate. A different-register imul r, r2, -1 (3 bytes) beats
//     mov + neg (4) and stays.
//
// The multiplier is matched at the effective operand width, so the 32-bit
// imul eax, eax, 0x80000000 (2^31 mod 2^32 = shl eax, 31) is caught while the
// 64-bit imul rax, rax, 0x80000000 -- whose imm32 sign-extends to -2^31, not a
// power of two -- is not. A power of two 2^k confined to the width has
// k < width, so the shl count is never masked.
//
// Memory-source IMUL (IMUL r, [m], imm) is not flagged: for the strength
// reductions the replacement would need a separate load first, and for the
// degenerate multipliers it would drop the load -- a memory read that may be
// intentional (cf. check_add_sub_zero's MMIO note).
//
// False positive if surrounding code reads CF or OF: IMUL sets both on
// signed overflow, which none of the replacements reproduces in general (see
// the per-constant notes above). SF/ZF/PF go from SDM-undefined to defined,
// destroyed either way. The dispatcher gates on FLAG_CF | FLAG_OF.
bool check_imul_to_lea(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_IMUL) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(xedd) & opmask;

    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    bool in_place = dst != XED_REG_INVALID && dst == src;

    // Degenerate multipliers: 0 -> xor, 1 -> mov or removal, -1 -> neg
    // (in place only; the different-register form is already minimal).
    if (eff == 0 || eff == 1 || (eff == opmask && in_place)) {
        return false;
    }

    switch (eff) {
    case 2: case 3: case 5: case 9:
        return false;
    default:
        break;
    }

    // A power of two >= 4 reduces to SHL, but only when the destination and
    // source coincide (there is no shorter LEA form).
    if (eff >= 4 && (eff & (eff - 1)) == 0) {
        return !in_place;
    }

    return true;
}

// lea dst, [base] with no index and a zero displacement computes exactly the
// base register, so it is mov dst, base. MOV issues on more execution ports
// and skips the address-generation unit, and for an RBP/R13 or RSP/R12 base
// the lea is even a byte longer (a disp8=0 or SIB byte is forced). Both
// instructions leave the flags untouched, so the rewrite is always valid.
//
// Restricted to a base whose width matches the destination: a mixed
// operand/address size (lea rax, [ebx] or lea eax, [rbx]) would need a mov
// of a different width and is left alone. A RIP-relative lea computes a
// PC-relative address rather than a register copy and is excluded; so is a
// pure index form (lea rax, [rcx*2]), which is not a bare base.
bool check_lea_to_mov(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_LEA) {
        return true;
    }
    if (xed_decoded_inst_get_index_reg(xedd, 0) != XED_REG_INVALID) {
        return true;
    }
    if (xed_decoded_inst_get_memory_displacement(xedd, 0) != 0) {
        return true;
    }

    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    if (base == XED_REG_INVALID ||
        base == XED_REG_RIP || base == XED_REG_EIP) {
        return true;
    }

    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_get_register_width_bits64(dst) !=
        xed_get_register_width_bits64(base)) {
        return true;
    }

    return false;
}

// lea dst, [reg + reg2] with unit scale and no displacement adds two registers;
// when dst is one of those two registers the add is in place, so add dst, other
// computes the same value a byte shorter (no SIB byte) and on more execution
// ports. lea leaves the flags untouched while add writes them, so the dispatcher
// gates this on FLAG_ARITH (cf. check_lea_to_mov, the no-index [base] case, and
// check_mov_zero's mov reg, 0 -> xor). When dst matches neither address register
// (lea eax, [rcx + rdx]) the lea is a genuine three-operand add that add cannot
// express, and is kept.
//
// The registers are compared by enclosing register, so a mixed operand/address
// size folds too: lea eax, [rax + rcx] is add eax, ecx because low-width
// arithmetic is closed (the low W bits of base + index equal the sum of their
// low W bits). That argument runs one way only. An address narrower than the
// destination -- lea rax, [eax + ecx], under the 67 prefix -- sums in 32 bits
// and zero-extends, where add rax, rcx carries into bits 32-63 and keeps the
// registers' upper halves; tools/rwfuzz ran that rewrite and found the
// difference. So the address must be at least as wide as the destination. A
// scale (lea rax, [rax + rcx*2]) or a displacement is not a plain
// two-register add and is excluded, as is the pure base or RIP-relative form
// (no index), which check_lea_to_mov owns.
bool check_lea_to_add(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_LEA) {
        return true;
    }

    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(xedd, 0);
    if (base == XED_REG_INVALID || index == XED_REG_INVALID ||
        xed_decoded_inst_get_scale(xedd, 0) != 1 ||
        xed_decoded_inst_get_memory_displacement(xedd, 0) != 0) {
        return true;
    }

    xed_reg_enum_t dst_reg = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_decoded_inst_get_memop_address_width(xedd, 0) <
        xed_get_register_width_bits64(dst_reg)) {
        return true;    // a narrow sum zero-extended: no ADD computes it
    }

    // The destination must be one of the two address registers, so the add is
    // in place rather than a three-operand sum.
    xed_reg_enum_t dst = xed_get_largest_enclosing_register(dst_reg);
    if (dst != xed_get_largest_enclosing_register(base) &&
        dst != xed_get_largest_enclosing_register(index)) {
        return true;
    }

    return false;
}

// lea r64 and lea r32 compute the same effective address and store the same
// low 32 bits of it -- the destination width only selects how much of the
// address survives: the 64-bit form stores its upper half into bits 32-63,
// the 32-bit form zeroes them. (Under a 32-bit address override the two agree
// in all 64 bits -- the 32-bit address zero-extends either way -- so the gate
// below is merely sufficient there.) When bits 32-63 of the destination are
// dead the forms are interchangeable and the narrow one is shorter by exactly
// the REX.W byte, so flag only when W is the sole REX payload: an extended
// register in any slot (destination, base, or index) keeps the prefix and the
// narrowed form would be the same length. LEA has no byte-register operand,
// so no other REX dependence exists. The dispatcher gates the finding on the
// upper half being dead (lea_width_upper_concern) WITHOUT the backward
// zero-extension escape (reg_zx_escape stays false in the checks table): this
// rewrite still writes the register, so a predecessor's zeroing of the
// destination is overwritten either way and proves nothing about the
// address's upper half.
bool check_oversized_lea_width(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_LEA) {
        return true;
    }
    if (xed_decoded_inst_get_operand_width(xedd) != 64) {
        return true;
    }
    if (xed3_operand_get_rexr(xedd) != 0 ||
        xed3_operand_get_rexx(xedd) != 0 ||
        xed3_operand_get_rexb(xedd) != 0) {
        return true;
    }
    return false;
}

// shl reg, 1 doubles the register exactly as add reg, reg does, with
// IDENTICAL flags: CF receives the shifted-out MSB either way (add's carry
// out is that same bit); OF -- defined for a 1-bit shift -- is
// MSB(result) XOR CF for the shift and in-sign XOR out-sign for the add, the
// same two bits of the same values; SF/ZF/PF derive from the same result.
// (AF: undefined for the shift, defined for the add -- unobservable in 64-bit
// mode either way.) The add matches the D0/D1 encodings byte for byte
//   shl eax, 1   d1 e0   ->   add eax, eax   01 c0
// while issuing on roughly twice the execution ports (p0156 vs p06 on recent
// Intel, similarly on AMD), and beats the C0/C1 imm8 encodings of a 1-count
// shift by a byte besides. Value- and flag-exact at every width, 8-bit
// included, so the rewrite is unconditional -- it fires even into a
// following CF reader.
//
// Only SHL qualifies: shr/sar and the rotates by 1 have no two-operand ALU
// twin. Memory destinations are excluded -- there is no add [mem], [mem] --
// and so is the CL form, whose runtime count is not statically 1; its count
// register CL rides in REG1, which the ONE and IMMb register forms never
// populate with CL. (check_implicit_immediate deliberately leaves SHL's
// C1 -> D1 narrowing disabled; this finding subsumes it with the stronger
// rewrite.)
bool check_shl_one(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_SHL) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    if (xed_reg_class(xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0)) !=
            XED_REG_CLASS_GPR) {
        return true;
    }
    // shl reg, cl carries the count register as REG1.
    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1) == XED_REG_CL) {
        return true;
    }
    // The D0/D1 forms encode the 1 implicitly; the C0/C1 forms carry an imm8
    // that must be exactly 1.
    if (xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd)) &&
        xed_decoded_inst_get_unsigned_immediate(xedd) != 1) {
        return true;
    }
    return false;
}

// SHL/SHR/SAR with a CL count on a 32/64-bit register have flagless BMI2
// equivalents: shlx/shrx/sarx take the count in any register and write no
// flags at all, where the legacy CL forms update CF/OF/SF/ZF/PF (for a
// nonzero count) and cost flag-merge uops on Intel cores. The dispatcher
// runs this check only when the caller enabled BMI2 (-m bmi2) and applies
// two gates:
//   * every arithmetic flag must be dead -- the legacy form writes them all
//     for a nonzero count and preserves them at count 0, the BMI2 form never
//     writes them, so equal flag state needs them unread either way;
//   * for 32-bit forms, the destination's upper 32 bits must be dead
//     (reg0_upper32_concern): the SDM's count-0 pseudocode skips the
//     destination write, so the legacy shift may preserve those bits where
//     shlx always zero-extends -- the same weaker-guarantee reading as
//     check_shift_zero, whose comment records that measured hardware
//     zero-extends anyway.
// Memory destinations are excluded (the BMI2 forms have none), as are 8- and
// 16-bit widths (no BMI2 form exists).
bool check_missing_shlx(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_SHL:
    case XED_ICLASS_SHR:
    case XED_ICLASS_SAR:
        break;
    default:
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    if (width != 32 && width != 64) {
        return true;
    }
    if (xed_reg_class(xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0)) !=
            XED_REG_CLASS_GPR) {
        return true;
    }
    // The CL-count forms carry the count register as REG1 (cf.
    // check_shl_one); the by-1 and imm8 forms do not.
    return xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1) != XED_REG_CL;
}

// Shift and rotate instructions with an immediate count of 0 are value- and
// flag-preserving: the destination keeps its value and per the Intel SDM the
// flags are explicitly "not affected" when the count is 0. Removal is still
// not unconditional for the 32-bit register forms: the SDM's count-0
// pseudocode skips the destination write, but measured hardware (AMD Zen 5)
// performs it anyway, zero-extending bits 63:32 -- so the dispatcher gates
// those on upper-32 liveness (reg0_upper32_concern, cf. check_mov_self).
// The other register widths change no state under either reading and fire
// unconditionally. The CL-register form cannot be checked statically.
//
// Memory destinations are excluded: removing shl dword [rdi], 0 deletes a
// memory ACCESS, which is architecturally observable in itself -- the RMW
// form loads its operand even at count 0 (the pseudocode's tempDEST <- DEST
// precedes the count loop), requires a writable mapping and can fault, has
// read and write side effects on MMIO regardless of the value, and its
// non-atomic write-back can overwrite a racing store. Whether the store
// cycle fires at count 0 is not architecturally settled (cf. CMPXCHG, whose
// destination is documented to receive a write cycle regardless of the
// comparison), and no forward walk can prove any of this dead. This is the
// same standard the rest of the tool holds: no finding changes an access
// outside a frame slot, and the frame-slot rows (frame_step) have a table
// proving what the slot holds, which a lone shift does not. In practice the
// excluded form is data, not code: every memory-destination count-0 shift in
// a 2,583-binary /bin sweep was a GHC info table decoding as instructions
// (c0 00 00 = rol byte [rax], 0), while every genuine finding was a register
// form.
bool check_shift_zero(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_RCL:
    case XED_ICLASS_RCR:
    case XED_ICLASS_ROL:
    case XED_ICLASS_ROR:
    case XED_ICLASS_SAR:
    case XED_ICLASS_SHL:
    case XED_ICLASS_SHLD:
    case XED_ICLASS_SHR:
    case XED_ICLASS_SHRD:
        break;
    default:
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    return xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// movapd, movdqa, movupd, and movdqu are pure 128-bit copies that differ
// from movaps/movups only in their mandatory 66/F3 prefix, which costs a
// byte:
//   movdqa xmm1, xmm2   66 0f 6f ca   ->   movaps xmm1, xmm2   0f 28 ca
//   movdqu xmm0, [rsi]  f3 0f 6f 06   ->   movups xmm0, [rsi]  0f 10 06
// The aligned forms (movapd/movdqa) map to movaps, keeping the
// #GP-on-misalignment behavior; the unaligned forms (movupd/movdqu) map to
// movups. Register, load, and store directions all carry the same saving,
// and none of these touch flags, so the rewrite is unconditional.
//
// Only the legacy SSE encodings qualify: the VEX and EVEX forms decode to
// distinct V* iclasses (VMOVDQA, VMOVDQA64, ...) and fold the 66/F3
// selector into the prefix's pp field, so vmovaps saves nothing over
// vmovdqa (and the EVEX forms add masking semantics besides).
//
// Bypass-delay caveat (cf. check_sub_self's uarch note): the int/FP domain
// penalty is a property of the computation units that forward to one
// another -- Nehalem-era cores charged it when *compute* ops crossed the
// domains. A load, a store, or a rename-eliminated register copy never
// routes its data through an execution-domain unit, so the domain tag
// ExecutionDomainFix hangs on these moves is cosmetic and the encoding need
// not honor it -- the rewrite is free on every relevant core. It is also
// real work rather than something the compiler already does: LLVM keeps the
// byte-larger movdqa/movdqu for integer-domain data (a load feeding paddd,
// say) and does not shorten it even at -Osize, which is why they show up.
bool check_sse_mov_opcode(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_MOVAPD:
    case XED_ICLASS_MOVDQA:
    case XED_ICLASS_MOVDQU:
    case XED_ICLASS_MOVUPD:
        return false;
    default:
        return true;
    }
}

// The self-XOR zeroing idiom spelled pxor xmm, xmm (66 0F EF, 4 bytes) or
// xorpd xmm, xmm (66 0F 57, 4 bytes) is xorps xmm, xmm (0F 57, 3 bytes) with
// a wasted 66 prefix: XOR is typeless -- the mnemonic suffix only picks the
// execution domain, not the result -- and the self forms all write 128 zero
// bits, leave the upper YMM/ZMM bits and the flags alone, and raise no
// exceptions. Every recent core (Intel since Sandy Bridge, AMD since
// Bulldozer) recognizes all three as rename-time zeroing idioms: no uop
// executes, so the integer-versus-float domain folklore that made compilers
// prefer pxor cannot apply. Only the self form is flagged: a data XOR really
// executes, and routing it through the float domain between integer
// consumers can cost bypass latency on older cores -- bytes for arguable
// cycles is not this tool's trade. Legacy SSE only, which the iclass test
// gives for free (VEX/EVEX decode as VPXOR/VPXORD/VXORPD, and under VEX the
// 66 moves into the pp field, making vpxor and vxorps the same length). The
// prefixless MMX form of pxor shares the iclass and has no xorps twin, so
// the destination must be an XMM register.
bool check_sse_zero_idiom(const xed_decoded_inst_t *xedd)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    if (iclass != XED_ICLASS_PXOR && iclass != XED_ICLASS_XORPD) {
        return true;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (dst != xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1)) {
        return true;
    }
    return xed_reg_class(dst) != XED_REG_CLASS_XMM;
}

// AVX-512 renamed the integer copy and bitwise iclasses with element-size
// suffixes (the suffix only matters under an opmask, which the caller has
// already ruled out); map them back to their VEX ancestors. Every other
// iclass is shared between VEX and EVEX (VADDPS, VPADDD, ...) or is
// EVEX-only (VPTERNLOGD, ...), for which the VEX re-encode below simply
// fails.
static xed_iclass_enum_t evex_vex_equivalent_iclass(xed_iclass_enum_t ic)
{
    switch (ic) {
    case XED_ICLASS_VMOVDQA32:
    case XED_ICLASS_VMOVDQA64: return XED_ICLASS_VMOVDQA;
    case XED_ICLASS_VMOVDQU8:
    case XED_ICLASS_VMOVDQU16:
    case XED_ICLASS_VMOVDQU32:
    case XED_ICLASS_VMOVDQU64: return XED_ICLASS_VMOVDQU;
    case XED_ICLASS_VPANDD:
    case XED_ICLASS_VPANDQ:    return XED_ICLASS_VPAND;
    case XED_ICLASS_VPANDND:
    case XED_ICLASS_VPANDNQ:   return XED_ICLASS_VPANDN;
    case XED_ICLASS_VPORD:
    case XED_ICLASS_VPORQ:     return XED_ICLASS_VPOR;
    case XED_ICLASS_VPXORD:
    case XED_ICLASS_VPXORQ:    return XED_ICLASS_VPXOR;
    default:                   return ic;
    }
}

// An EVEX prefix is four bytes where VEX needs two or three, so an EVEX
// instruction that uses no EVEX-only feature usually has a shorter VEX
// encoding (GNU as performs this exact demotion at -O1):
//   vmovdqa64 ymm1, ymm2   62 f1 fd 28 6f ca   ->   vmovdqa ymm1, ymm2   c5 fd 6f ca
//
// EVEX-only features that block demotion: an opmask, embedded broadcast,
// embedded rounding / SAE (XED reports these via the roundc/sae operands;
// the rebuild below would silently drop the override), 512-bit vector
// length, and xmm16-31/ymm16-31 operands.
//
// Rather than hand-maintain a which-iclass-has-a-VEX-form table, rebuild
// the instruction as a fresh encoder request (high-level xed_inst API,
// EVEX-renamed iclasses mapped back to their VEX ancestors) and let
// xed_encode answer: given a plain request, this XED's encoder prefers
// VEX patterns, fails on EVEX-only iclasses, and fails on registers VEX
// cannot address -- each failure is a conservative pass. The k0 operand
// that EVEX templates list explicitly is skipped during the rebuild, or
// it would steer pattern matching back to EVEX.
//
// Flag only a strictly shorter re-encode: EVEX compresses disp8 by the
// tuple factor, so a one-byte scaled displacement can need disp32 under
// VEX, making the EVEX form the shorter one -- the length comparison
// settles that per instruction. Length is also why the displacement is
// re-narrowed here (0 / disp8 / disp32, disp32 for RIP-relative) instead
// of copied: the decoded width of a scaled disp8 does not round-trip.
bool check_oversized_evex(const xed_decoded_inst_t *xedd)
{
    if (xed3_operand_get_vexvalid(xedd) != 2) {
        return true;
    }
    if (xed3_operand_get_mask(xedd) != 0 ||
        xed3_operand_get_bcast(xedd) != 0 ||
        xed3_operand_get_roundc(xedd) != 0 ||
        xed3_operand_get_sae(xedd) != 0 ||
        xed3_operand_get_vl(xedd) >= 2) {
        return true;
    }

    xed_state_t dstate;
    dstate.mmode = XED_MACHINE_MODE_LONG_64;
    dstate.stack_addr_width = XED_ADDRESS_WIDTH_64b;

    xed_encoder_operand_t ops[4];
    unsigned nops = 0;

    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        if (xed_operand_operand_visibility(op) != XED_OPVIS_EXPLICIT) {
            continue;
        }
        xed_operand_enum_t name = xed_operand_name(op);
        if (nops >= sizeof(ops) / sizeof(ops[0])) {
            return true;
        }
        switch (name) {
        case XED_OPERAND_REG0:
        case XED_OPERAND_REG1:
        case XED_OPERAND_REG2:
        case XED_OPERAND_REG3: {
            xed_reg_enum_t reg = xed_decoded_inst_get_reg(xedd, name);
            if (reg >= XED_REG_K0 && reg <= XED_REG_K7) {
                continue;  // unmasked k0, not a VEX operand
            }
            ops[nops++] = xed_reg(reg);
            break;
        }
        case XED_OPERAND_MEM0: {
            xed_int64_t disp = xed_decoded_inst_get_memory_displacement(xedd, 0);
            xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
            unsigned disp_bits;
            if (base == XED_REG_RIP || base == XED_REG_EIP) {
                disp_bits = 32;
            } else if (disp == 0 &&
                       base != XED_REG_RBP && base != XED_REG_R13 &&
                       base != XED_REG_EBP && base != XED_REG_R13D) {
                disp_bits = 0;
            } else if (disp >= INT8_MIN && disp <= INT8_MAX) {
                disp_bits = 8;
            } else {
                disp_bits = 32;
            }
            ops[nops++] = xed_mem_bisd(base,
                xed_decoded_inst_get_index_reg(xedd, 0),
                xed_decoded_inst_get_scale(xedd, 0),
                xed_disp(disp, disp_bits),
                xed_decoded_inst_get_memory_operand_length(xedd, 0) * 8);
            break;
        }
        case XED_OPERAND_IMM0:
            ops[nops++] = xed_imm0(xed_decoded_inst_get_unsigned_immediate(xedd),
                xed_decoded_inst_get_immediate_width_bits(xedd));
            break;
        default:
            return true;
        }
    }

    xed_encoder_instruction_t enc;
    xed_inst(&enc, dstate,
        evex_vex_equivalent_iclass(xed_decoded_inst_get_iclass(xedd)),
        0, nops, ops);

    xed_encoder_request_t req;
    xed_encoder_request_zero_set_mode(&req, &dstate);
    if (!xed_convert_to_encoder_request(&req, &enc)) {
        return true;
    }
    uint8_t out[XED_MAX_INSTRUCTION_BYTES];
    unsigned int olen = 0;
    if (xed_encode(&req, out, sizeof(out), &olen) != XED_ERROR_NONE) {
        return true;
    }
    if (olen >= xed_decoded_inst_get_length(xedd)) {
        return true;
    }

    // A shorter encoding is only an opportunity if the target can run it, and
    // for a few families the VEX form is not the older encoding of the same
    // feature but a *later* extension carrying its own CPUID bit. EVEX
    // VPMADD52LUQ is AVX512_IFMA, shipped from Cannon Lake; the VEX spelling
    // XED encodes for it is AVX_IFMA, which arrived years later on parts that
    // dropped AVX-512 -- so the rewrite would fault on precisely the CPUs the
    // original code targets. AVX512_VNNI against AVX_VNNI and AVX512_BF16
    // against AVX_NE_CONVERT divide the same way. Decode what was just
    // encoded and let XED name the feature rather than inferring it from the
    // iclass: an unrecognized encoding, like any other uncertainty here,
    // suppresses the finding.
    xed_decoded_inst_t reenc;
    decode_init(&reenc);
    if (xed_decode(&reenc, out, olen) != XED_ERROR_NONE) {
        return true;
    }
    switch (xed_decoded_inst_get_isa_set(&reenc)) {
    case XED_ISA_SET_AVX_IFMA:
    case XED_ISA_SET_AVX_NE_CONVERT:
    case XED_ISA_SET_AVX_VNNI:
    case XED_ISA_SET_AVX_VNNI_INT8:
    case XED_ISA_SET_AVX_VNNI_INT16:
        return true;
    default:
        return false;
    }
}

// A VEX instruction has a compact two-byte prefix (C5) and a long three-byte
// prefix (C4). The two-byte form can encode only opcode map 1 (0F) with
// VEX.W == 0 and no REX.B/REX.X operand extension; opcode maps 0F38/0F3A,
// VEX.W == 1, or an r8-r15 base/index/rm operand each force the three-byte
// form. An instruction that satisfies the two-byte constraints yet is encoded
// with C4 wastes one byte:
//   vmovdqa ymm1, ymm2   c4 e1 7d 6f ca   ->   c5 fd 6f ca
// GNU as emits the two-byte form; naive hand-rolled encoders and some JITs do
// not. This is the VEX analogue of check_oversized_evex.
//
// Unlike the EVEX demotion, the rule here is exact and needs no re-encode:
// VEX.R (the one extension the two-byte form still carries) and the vvvv/pp/L
// fields encode identically either way, so {map 1, W 0, no B/X} is precisely
// the set of two-byte-encodable VEX instructions. The prefix selects operands
// only -- no semantics ride on its length -- so the shrink is value- and
// flag-identical and unconditional.
//
// The current prefix length is the nominal opcode's offset minus the legacy
// prefixes ahead of it (a segment or address-size override may precede VEX):
// 3 is the three-byte C4 form, 2 the already-minimal C5.
bool check_oversized_vex(const xed_decoded_inst_t *xedd)
{
    // vexvalid: 0=legacy, 1=VEX, 2=EVEX (cf. check_oversized_displacement).
    if (xed3_operand_get_vexvalid(xedd) != 1) {
        return true;
    }
    if (xed3_operand_get_map(xedd) != 1 ||
        xed_operand_values_has_rexw_prefix(xed_decoded_inst_operands_const(xedd)) ||
        xed3_operand_get_rexb(xedd) != 0 ||
        xed3_operand_get_rexx(xedd) != 0) {
        return true;
    }
    return (xed3_operand_get_pos_nominal_opcode(xedd) -
            xed3_operand_get_nprefixes(xedd)) != 3;
}

// A VEX instruction whose memory operand needs a disp32 can be shorter as
// EVEX: the prefix grows by one or two bytes (four against VEX's two or
// three), but EVEX scales a disp8 by the operand's tuple size N, so a
// displacement that is a multiple of N within 127*N drops from four bytes
// to one -- one byte saved under the two-byte VEX, two under the three-byte:
//   vmovups xmm6, [rax+0x80]   c5 f8 10 b0 80 00 00 00   (8 bytes)
//                              62 f1 7c 08 10 70 08      (7 bytes)
// LLVM #206963: its EVEX-to-VEX compression runs without weighing this.
//
// Only with -m avx512, the x86-64-v4 subsets (AVX512F, CD, BW, DQ, VL): the
// EVEX form of a 128- or 256-bit operation needs AVX512VL and faults on a
// core without it, and most VEX code is an AVX2 path that cannot assume it.
//
// Rather than tabulate which instructions have a twin and each one's tuple,
// build the EVEX encoding from the VEX fields and let the decoder answer.
// R, X, B, the map, vvvv, L and pp carry over (both prefixes hold R, X, B
// and vvvv inverted); R' and V' say "below 16"; no opmask, broadcast or
// zeroing. VEX ignores W where EVEX fixes it by element size, so both W
// values are tried. The candidate must decode as the same iclass, at a
// length that leaves room for it, under XED's Skylake-SP chip, which holds
// the rewrite to exactly the -m avx512 subsets (an AVX-VNNI instruction's
// EVEX twin is AVX512_VNNI, which it refuses). N is the displacement XED
// reports for a disp8 of 1. Last, the rewrite must disassemble exactly as
// the original -- the same mnemonic, operands, widths and effective
// displacement -- which is what makes the choice of W and every other
// field safe: an unmasked, unbroadcast EVEX operation of the same length
// and operands is the VEX one, upper bits zeroed to the maximum length
// alike. Iclasses AVX-512 renamed (VPAND as VPANDD) fail the iclass test;
// the compares (VPCMPEQ*, VPCMPGT*, VCMPPS and kin) keep theirs but write
// an opmask under EVEX, and fail the comparison.
//
// RIP-relative and base-less addressing has no disp8 form and is skipped.
bool check_oversized_vex_displacement(const xed_decoded_inst_t *xedd,
                                      const uint8_t *bytes)
{
    if (xed3_operand_get_vexvalid(xedd) != 1 ||
        xed_decoded_inst_number_of_memory_operands(xedd) == 0 ||
        xed_decoded_inst_get_memory_displacement_width_bits(xedd, 0) != 32) {
        return true;
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    if (base == XED_REG_INVALID || base == XED_REG_RIP ||
        base == XED_REG_EIP) {
        return true;
    }
    unsigned n = xed_decoded_inst_get_length(xedd);
    const uint8_t *p = bytes;
    unsigned v = xed3_operand_get_nprefixes(xedd);
    if (v + 3 >= n || (p[v] != 0xC4 && p[v] != 0xC5)) {
        return true;
    }
    unsigned R, X, B, W, map, vvvv, L, pp, op;
    if (p[v] == 0xC5) {
        R = (p[v + 1] >> 7) & 1;
        X = 1;
        B = 1;
        map = 1;
        W = 0;
        vvvv = (p[v + 1] >> 3) & 15;
        L = (p[v + 1] >> 2) & 1;
        pp = p[v + 1] & 3;
        op = v + 2;
    } else {
        R = (p[v + 1] >> 7) & 1;
        X = (p[v + 1] >> 6) & 1;
        B = (p[v + 1] >> 5) & 1;
        map = p[v + 1] & 31;
        W = (p[v + 2] >> 7) & 1;
        vvvv = (p[v + 2] >> 3) & 15;
        L = (p[v + 2] >> 2) & 1;
        pp = p[v + 2] & 3;
        op = v + 3;
    }
    if (map < 1 || map > 3 || op + 1 >= n ||
        op != xed3_operand_get_pos_nominal_opcode(xedd)) {
        return true;
    }
    uint8_t modrm = p[op + 1];
    if ((modrm >> 6) != 2) {
        return true;
    }
    unsigned dpos = op + 2 + ((modrm & 7) == 4 ? 1 : 0);
    if (dpos + 4 > n) {
        return true;
    }

    // Legacy prefixes (a segment override), 62 P0 P1 P2, the opcode, ModRM
    // with mod 01, any SIB, the disp8, and whatever followed the disp32.
    uint8_t e[XED_MAX_INSTRUCTION_BYTES + 4];
    unsigned k = 0;
    memcpy(e, p, v);
    k = v;
    e[k++] = 0x62;
    e[k++] = (uint8_t) ((R << 7) | (X << 6) | (B << 5) | (1u << 4) | map);
    unsigned p1 = k++;
    e[k++] = (uint8_t) ((L << 5) | (1u << 3));
    e[k++] = p[op];
    e[k++] = (uint8_t) ((modrm & 0x3F) | 0x40);
    if ((modrm & 7) == 4) {
        e[k++] = p[op + 2];
    }
    unsigned d8 = k++;
    memcpy(e + k, p + dpos + 4, n - (dpos + 4));
    k += n - (dpos + 4);
    if (k >= n) {
        return true;
    }

    xed_decoded_inst_t x;
    bool found = false;
    e[d8] = 1;
    for (unsigned t = 0; t < 2 && !found; ++t) {
        e[p1] = (uint8_t) (((W ^ t) << 7) | (vvvv << 3) | (1u << 2) | pp);
        xed_decoded_inst_zero(&x);
        xed_decoded_inst_set_mode(&x, XED_MACHINE_MODE_LONG_64,
                                  XED_ADDRESS_WIDTH_64b);
        xed_decoded_inst_set_input_chip(&x, XED_CHIP_SKYLAKE_SERVER);
        found = xed_decode(&x, e, k) == XED_ERROR_NONE &&
            xed_decoded_inst_get_length(&x) == k &&
            xed_decoded_inst_get_iclass(&x) ==
                xed_decoded_inst_get_iclass(xedd);
    }
    if (!found) {
        return true;
    }
    int64_t N = xed_decoded_inst_get_memory_displacement(&x, 0);
    int64_t disp = xed_decoded_inst_get_memory_displacement(xedd, 0);
    if (N <= 0 || disp % N != 0 || disp / N < INT8_MIN ||
        disp / N > INT8_MAX) {
        return true;
    }
    e[d8] = (uint8_t) (int8_t) (disp / N);
    xed_decoded_inst_zero(&x);
    xed_decoded_inst_set_mode(&x, XED_MACHINE_MODE_LONG_64,
                              XED_ADDRESS_WIDTH_64b);
    xed_decoded_inst_set_input_chip(&x, XED_CHIP_SKYLAKE_SERVER);
    char a[256], b[256];
    return !(xed_decode(&x, e, k) == XED_ERROR_NONE &&
             xed_decoded_inst_get_length(&x) == k &&
             xed_format_context(XED_SYNTAX_INTEL, xedd, a, sizeof(a), 0,
                                NULL, NULL) &&
             xed_format_context(XED_SYNTAX_INTEL, &x, b, sizeof(b), 0,
                                NULL, NULL) &&
             strcmp(a, b) == 0);
}

// The register-to-register VEX operations of map 0F whose two sources commute
// exactly: integer arithmetic, compares for equality, min/max, averages and
// the bitwise logic of both domains. FP addition and multiplication are left
// out although compilers treat them as commutative: with two NaN sources the
// first one's payload is the result, so the swap is not bit-identical.
static bool vex_sources_commute(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_VPADDB: case XED_ICLASS_VPADDW: case XED_ICLASS_VPADDD:
    case XED_ICLASS_VPADDQ: case XED_ICLASS_VPADDSB: case XED_ICLASS_VPADDSW:
    case XED_ICLASS_VPADDUSB: case XED_ICLASS_VPADDUSW:
    case XED_ICLASS_VPMULLW: case XED_ICLASS_VPMULHW: case XED_ICLASS_VPMULHUW:
    case XED_ICLASS_VPMULUDQ: case XED_ICLASS_VPMADDWD:
    case XED_ICLASS_VPAVGB: case XED_ICLASS_VPAVGW: case XED_ICLASS_VPSADBW:
    case XED_ICLASS_VPCMPEQB: case XED_ICLASS_VPCMPEQW: case XED_ICLASS_VPCMPEQD:
    case XED_ICLASS_VPMAXSW: case XED_ICLASS_VPMAXUB:
    case XED_ICLASS_VPMINSW: case XED_ICLASS_VPMINUB:
    case XED_ICLASS_VPAND: case XED_ICLASS_VPOR: case XED_ICLASS_VPXOR:
    case XED_ICLASS_VANDPS: case XED_ICLASS_VANDPD:
    case XED_ICLASS_VORPS: case XED_ICLASS_VORPD:
    case XED_ICLASS_VXORPS: case XED_ICLASS_VXORPD:
        return true;
    default:
        return false;
    }
}

// The opcode and pp of a map-0F register copy's other direction: the load form
// names the destination in ModRM.reg and the source in ModRM.rm, the store
// form the reverse, and between two registers either spelling performs the
// same copy. Returns false for anything without a second spelling. VMOVSS and
// VMOVSD have one too, but their register form merges a third operand and is
// left to the merge-operand analyses.
static bool vex_move_other_direction(uint8_t opcode, unsigned pp,
                                     uint8_t *alt_opcode, unsigned *alt_pp)
{
    *alt_pp = pp;
    switch (opcode) {
    case 0x10: case 0x11:  // vmovups, vmovupd
    case 0x28: case 0x29:  // vmovaps, vmovapd
        if (pp > 1) {
            return false;
        }
        *alt_opcode = opcode ^ 1;
        return true;
    case 0x6f: case 0x7f:  // vmovdqa, vmovdqu
        if (pp != 1 && pp != 2) {
            return false;
        }
        *alt_opcode = opcode ^ 0x10;
        return true;
    case 0x7e:             // vmovq xmm, xmm/m64 (F3)
        if (pp != 2) {
            return false;  // 66 7E is vmovd/vmovq to a GPR
        }
        *alt_opcode = 0xd6;
        *alt_pp = 1;
        return true;
    case 0xd6:             // vmovq xmm/m64, xmm (66)
        if (pp != 1) {
            return false;
        }
        *alt_opcode = 0x7e;
        *alt_pp = 2;
        return true;
    default:
        return false;
    }
}

// The explicit register operands of an instruction, in XED's order; returns
// how many, or -1 if there are more than `max` or any operand is not a
// register.
static int vex_explicit_regs(const xed_decoded_inst_t *xedd,
                             xed_reg_enum_t *regs, int max)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    int n = 0;
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        if (xed_operand_operand_visibility(op) != XED_OPVIS_EXPLICIT) {
            continue;
        }
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || n == max) {
            return -1;
        }
        regs[n++] = xed_decoded_inst_get_reg(xedd, name);
    }
    return n;
}

// The two-byte VEX prefix cannot carry VEX.B, so a register 8-15 in ModRM.rm
// forces the three-byte form even with map 0F and W0. ModRM.reg (VEX.R) and
// vvvv number all sixteen in either form, so where an operation lets the high
// register move out of rm, the byte is avoidable:
//   vpaddd ymm0, ymm1, ymm8   c4 c1 75 fe c0   ->   vpaddd ymm0, ymm8, ymm1   c5 bd fe c1
//   vmovdqa xmm0, xmm8        c4 c1 79 6f c0   ->   vmovdqa xmm0, xmm8        c5 79 7f c0
// A commutative operation swaps its sources, putting the high one in vvvv
// and the other, which must then be 0-7, in rm. A register copy uses its
// other-direction opcode (the store form of a load, or the reverse), which
// trades the reg and rm fields, so the destination must be 0-7. This is the
// register-choice half of the three-byte prefix; check_oversized_vex is the
// encoder half, and the two never meet on one instruction (it requires VEX.B
// clear, this VEX.B set).
//
// Soundness. Both rewrites compute the same bits: the operation is the same
// iclass, the sources are commutative exactly (vex_sources_commute), or the
// copy is one copy spelled two ways, and none of these touches flags or raises
// an exception. Neither has a memory operand -- with one, VEX.B extends the
// base, which no reordering frees. Rather than trust the bit arithmetic, the
// rewrite is assembled and decoded, and the finding stands only if XED reads
// back the same iclass, one byte shorter, with the operands in the expected
// places.
bool check_vex_operand_order(const xed_decoded_inst_t *xedd)
{
    if (xed3_operand_get_vexvalid(xedd) != 1 ||
        xed3_operand_get_map(xedd) != 1 ||
        xed_operand_values_has_rexw_prefix(xed_decoded_inst_operands_const(xedd)) ||
        xed3_operand_get_rexx(xedd) != 0 ||
        xed3_operand_get_rexb(xedd) == 0 ||
        xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return true;
    }
    unsigned p = xed3_operand_get_nprefixes(xedd);
    if (xed3_operand_get_pos_nominal_opcode(xedd) - p != 3 ||
        xed3_operand_get_mod(xedd) != 3 ||
        xed_decoded_inst_get_length(xedd) != p + 5 ||
        xed3_operand_get_vl(xedd) > 1) {
        return true;  // the C4 prefix, opcode and a register ModRM, nothing else
    }
    // The fields as the instruction spells them: ModRM.reg with VEX.R, ModRM.rm
    // with VEX.B, vvvv (which XED keeps inverted, as encoded), L and pp.
    unsigned reg = (xed3_operand_get_rexr(xedd) << 3) | xed3_operand_get_reg(xedd);
    unsigned rm = 8 | xed3_operand_get_rm(xedd);
    unsigned vvvv = ~((xed3_operand_get_vexdest3(xedd) << 3) |
                      xed3_operand_get_vexdest210(xedd)) & 0xf;
    unsigned lpp = (xed3_operand_get_vl(xedd) << 2) |
        xed_operand_values_get_pp_vex_prefix(xed_decoded_inst_operands_const(xedd));
    uint8_t opcode = (uint8_t) xed3_operand_get_nominal_opcode(xedd);
    unsigned not_r = xed3_operand_get_rexr(xedd) ? 0 : 0x80;

    xed_reg_enum_t before[3];
    int n = vex_explicit_regs(xedd, before, 3);
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    uint8_t out[4];
    xed_reg_enum_t want[3];
    if (n == 3 && vex_sources_commute(iclass)) {
        if (vvvv >= 8) {
            return true;  // both sources high: one of them stays in rm
        }
        out[0] = 0xc5;
        out[1] = (uint8_t) (not_r | ((~rm & 0xf) << 3) | lpp);
        out[2] = opcode;
        out[3] = (uint8_t) (0xc0 | ((reg & 7) << 3) | vvvv);
        want[0] = before[0];
        want[1] = before[2];
        want[2] = before[1];
    } else if (n == 2 && vvvv == 0) {
        uint8_t alt_opcode;
        unsigned alt_pp;
        if (reg >= 8 ||
            !vex_move_other_direction(opcode, lpp & 3, &alt_opcode, &alt_pp)) {
            return true;  // a high destination stays in rm either way
        }
        out[0] = 0xc5;
        out[1] = (uint8_t) (0x78 | (lpp & 4) | alt_pp);  // R set, vvvv 1111
        out[2] = alt_opcode;
        out[3] = (uint8_t) (0xc0 | ((rm & 7) << 3) | reg);
        want[0] = before[0];
        want[1] = before[1];
    } else {
        return true;
    }

    xed_decoded_inst_t reenc;
    decode_init(&reenc);
    if (xed_decode(&reenc, out, sizeof(out)) != XED_ERROR_NONE ||
        xed_decoded_inst_get_length(&reenc) != sizeof(out) ||
        xed_decoded_inst_get_iclass(&reenc) != iclass) {
        return true;
    }
    xed_reg_enum_t after[3];
    if (vex_explicit_regs(&reenc, after, 3) != n) {
        return true;
    }
    for (int i = 0; i < n; ++i) {
        if (after[i] != want[i]) {
            return true;
        }
    }
    return false;
}

// VPERMILPS/VPERMILPD with an immediate and a register source shuffle one
// register within its 128-bit lanes, and so does VSHUFPS/VSHUFPD given that
// register as both sources:
//   vpermilpd ymm0, ymm0, 5   c4 e3 7d 05 c0 05   ->   vshufpd ymm0, ymm0, ymm0, 5   c5 fd c6 c0 05
// VPERMILPS lives in map 0F3A, which only the three-byte VEX prefix reaches;
// VSHUFPS is in map 0F and takes the two-byte one, a byte shorter. GCC #124769
// (LLVM's X86FixupInstTuning makes this rewrite). Per uops.info both are one
// uop on every measured core, and VSHUFPS issues on two ports where
// VPERMILPS has one on Ice Lake and later P-cores, so it is never slower.
//
// Soundness. The immediate means the same in both: VPERMILPS imm selects
// element imm[2i+1:2i] of the source for element i of each lane, and VSHUFPS
// takes elements 0-1 from its first source and 2-3 from its second by the same
// fields, so with one register as both sources the results agree; VPERMILPD
// and VSHUFPD likewise read one bit per element, and both ignore the bits a
// 128-bit form does not use. Neither touches flags or memory, nor faults.
// The source must be 0-7: the two-byte prefix has no VEX.B, and the source
// sits in ModRM.rm (it also rides in vvvv, which numbers all sixteen). A
// memory source has no VSHUFPS form at all. Rather than trust the arithmetic,
// the rewrite is assembled and decoded, and stands only if XED reads back
// VSHUFPS/PD with the destination, the source twice and the immediate.
bool check_vpermil_shufps(const xed_decoded_inst_t *xedd)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    if ((iclass != XED_ICLASS_VPERMILPS && iclass != XED_ICLASS_VPERMILPD) ||
        xed3_operand_get_vexvalid(xedd) != 1 ||
        !xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd)) ||
        xed_decoded_inst_number_of_memory_operands(xedd) != 0 ||
        xed3_operand_get_mod(xedd) != 3 ||
        xed3_operand_get_rexb(xedd) != 0 ||
        xed3_operand_get_vl(xedd) > 1) {
        return true;
    }
    unsigned reg = (xed3_operand_get_rexr(xedd) << 3) | xed3_operand_get_reg(xedd);
    unsigned src = xed3_operand_get_rm(xedd);
    unsigned not_r = xed3_operand_get_rexr(xedd) ? 0 : 0x80;
    unsigned l = xed3_operand_get_vl(xedd);
    unsigned pp = iclass == XED_ICLASS_VPERMILPD ? 1 : 0;
    uint8_t imm = (uint8_t) xed_decoded_inst_get_unsigned_immediate(xedd);
    uint8_t out[5] = {
        0xc5,
        (uint8_t) (not_r | ((~src & 0xf) << 3) | (l << 2) | pp),
        0xc6,
        (uint8_t) (0xc0 | ((reg & 7) << 3) | src),
        imm,
    };
    unsigned p = xed3_operand_get_nprefixes(xedd);
    if (xed_decoded_inst_get_length(xedd) != p + 6) {
        return true;
    }

    xed_decoded_inst_t reenc;
    decode_init(&reenc);
    if (xed_decode(&reenc, out, sizeof(out)) != XED_ERROR_NONE ||
        xed_decoded_inst_get_length(&reenc) != sizeof(out) ||
        xed_decoded_inst_get_iclass(&reenc) !=
            (iclass == XED_ICLASS_VPERMILPD ? XED_ICLASS_VSHUFPD
                                            : XED_ICLASS_VSHUFPS) ||
        xed_decoded_inst_get_unsigned_immediate(&reenc) != imm) {
        return true;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t from = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    return !(xed_decoded_inst_get_reg(&reenc, XED_OPERAND_REG0) == dst &&
             xed_decoded_inst_get_reg(&reenc, XED_OPERAND_REG1) == from &&
             xed_decoded_inst_get_reg(&reenc, XED_OPERAND_REG2) == from);
}

// sub reg, reg zeros the register at the same size as xor reg, reg, but
// xor is the portable dependency-breaking idiom. Mainstream cores (Intel
// Sandy Bridge onward, AMD) recognize both xor reg, reg and sub reg, reg
// at register rename as zeroing idioms that break the dependency on the
// prior value, but some low-power cores -- e.g. Intel Silvermont/Atom --
// special-case only xor, leaving sub reg, reg with a false dependency on
// its old value. xor is never worse, so prefer it.
//
// Flag-safe, so no liveness gating: sub reg, reg and xor reg, reg both
// produce 0 with CF=OF=0, ZF=1, SF=0, PF=1 identically (only AF differs,
// and AF is unobservable in x86-64).
bool check_sub_self(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_SUB) {
        return true;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    return !(r0 != XED_REG_INVALID && r0 == r1);
}

// or reg, reg and and reg, reg with both operands the same register leave the
// value unchanged (x|x == x and x&x == x); they exist only to set flags, the
// role test reg, reg fills. All three are two bytes and set CF=OF=0 with
// ZF/SF/PF per the value (AF is undefined in every case), so test is
// flag-equivalent -- but, unlike or/and, it does not write the destination,
// avoiding a redundant register write and matching the canonical idiom. (The
// memory forms cannot have both operands the same register, so the r0 == r1
// test excludes them, as in check_sub_self.)
//
// Not flag-gated (cf. check_add_sub_zero): test reproduces the flags, so the
// rewrite holds whether or not they are live, and when they are dead the
// instruction can be removed outright. It is register-gated: the 32-bit form
// zero-extends into the upper 64 bits where test writes nothing, so the
// dispatcher suppresses it while those bits may be live (reg0_upper32_concern,
// cf. check_mov_self). The common shape -- a 32-bit load or ALU result tested
// right where it is produced -- still fires via the already-zero-extended
// escape (writes_zero_extended_32).
bool check_or_and_self(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
        break;
    default:
        return true;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    return !(r0 != XED_REG_INVALID && r0 == r1);
}

// movsxd rax, eax (48 63 c0, 3 bytes) sign-extends EAX into RAX. The
// CDQE / cltq instruction (48 98, 2 bytes) does the same. The analogous
// narrower steps -- movsx eax, ax -> cwde and movsx ax, al -> cbw -- are a
// distinct iclass (MOVSX, not MOVSXD) and are handled by check_unneeded_movsx.
bool check_unneeded_movsxd(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOVSXD) {
        return true;
    }

    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    return !(r0 == XED_REG_RAX && r1 == XED_REG_EAX);
}

// movsx eax, ax (0f bf c0, 3 bytes) sign-extends AX into EAX; cwde (98, 1
// byte) does the same. movsx ax, al (66 0f be c0, 4 bytes) sign-extends AL
// into AX; cbw (66 98, 2 bytes) does the same. Both are accumulator-only --
// the operands must be exactly the AX<-AL or EAX<-AX step. The AX<-... and
// RAX<-... widenings have no one-instruction form (cdqe covers only RAX<-EAX,
// which is the MOVSXD case above), and a memory or non-accumulator source
// fails the exact-register match. Sign-extension sets no flags, so the
// rewrite is unconditional.
bool check_unneeded_movsx(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOVSX) {
        return true;
    }

    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (r0 == XED_REG_EAX && r1 == XED_REG_AX) {    // -> cwde
        return false;
    }
    if (r0 == XED_REG_AX && r1 == XED_REG_AL) {     // -> cbw
        return false;
    }
    return true;
}

// A zero displacement encoded as disp8 or disp32 wastes bytes that could
// be elided. disp32=0 can always shrink to disp8=0 (saves 3 bytes); a
// disp8=0 can often be omitted entirely (saves 1 byte). Exceptions:
//   - RBP/R13 (or EBP/R13D) base with no SIB: mod=00 rm=101 means
//     RIP-relative in 64-bit (or absolute disp32 in 32-bit), so a
//     disp8=0 is required to encode [rbp].
//   - RIP-relative addressing always uses disp32.
//   - Absolute disp32 addressing (no base register, 64-bit mode) always
//     uses disp32.
bool check_unneeded_zero_displacement(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        return true;
    }

    // Multi-byte NOPs (NOP_MEMv_0F1F and friends) use [rax+disp=0] forms
    // deliberately as length padding; the displacement is part of how
    // they reach 4, 5, 7, 8, 9 bytes. The suboptimal-NOPs check handles
    // their actual concern.
    int iclass = xed_decoded_inst_get_iclass(xedd);
    if (iclass >= XED_ICLASS_NOP && iclass <= XED_ICLASS_NOP9) {
        return true;
    }

    unsigned width = xed_decoded_inst_get_memory_displacement_width_bits(xedd, 0);
    if (width == 0) {
        return true;
    }

    if (xed_decoded_inst_get_memory_displacement(xedd, 0) != 0) {
        return true;
    }

    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);

    if (base == XED_REG_RIP || base == XED_REG_EIP) {
        return true;
    }
    if (base == XED_REG_INVALID) {
        return true;
    }

    if (width == 32) {
        return false;
    }

    // width == 8: a disp8=0 is required for RBP/R13 (or EBP/R13D in
    // 32-bit address mode) to disambiguate from the no-base encoding.
    switch (base) {
    case XED_REG_RBP:
    case XED_REG_R13:
    case XED_REG_EBP:
    case XED_REG_R13D:
        return true;
    default:
        return false;
    }
}

// A nonzero displacement encoded as disp32 wastes three bytes when its value
// fits in a signed disp8:
//   mov eax, [rbx+0x10]   8b 83 10000000   (disp32, 6 bytes)
//   mov eax, [rbx+0x10]   8b 43 10         (disp8,  3 bytes)
// XED returns the displacement sign-extended, so a disp32 of 0xfffffff0 reads
// back as -16 and still fits. The zero case is left to
// check_unneeded_zero_displacement (which can elide it entirely, not merely
// narrow it); this check handles only nonzero displacements.
//
// Cannot narrow:
//   - RIP-relative addressing: disp32 is the only form.
//   - Absolute / no-base addressing (SIB base=101 with no base register):
//     disp32 is mandatory in 64-bit mode.
//   - EVEX-encoded instructions: disp8 is compressed (disp8*N, where N
//     comes from the tuple type and vector length -- 64 for a full
//     512-bit operand), so a disp32 narrows only when its value is an
//     exact multiple of N. [rax+16] on a zmm access has no disp8 form at
//     all. Rather than reproduce XED's tuple-type tables to compute N,
//     skip EVEX entirely; compilers already emit compressed disp8
//     whenever the offset divides evenly, so a small EVEX disp32 in real
//     code is almost always there because it cannot compress.
// Any real base register supports a disp8 -- including RBP/R13, which merely
// require *at least* a disp8 -- so no base-specific exclusion is needed in the
// narrowing direction. Multi-byte NOPs are skipped: their displacement width
// is deliberate length padding (cf. check_unneeded_zero_displacement).
bool check_oversized_displacement(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        return true;
    }

    int iclass = xed_decoded_inst_get_iclass(xedd);
    if (iclass >= XED_ICLASS_NOP && iclass <= XED_ICLASS_NOP9) {
        return true;
    }

    if (xed_decoded_inst_get_memory_displacement_width_bits(xedd, 0) != 32) {
        return true;
    }

    // vexvalid: 0=legacy, 1=VEX, 2=EVEX (no public named constants). The
    // compressed-disp8 form itself never reaches this check: XED reports
    // its decompressed displacement with a widened width, failing the
    // ==32 test above.
    if (xed3_operand_get_vexvalid(xedd) == 2) {
        return true;
    }

    xed_int64_t disp = xed_decoded_inst_get_memory_displacement(xedd, 0);
    if (disp == 0 || disp < INT8_MIN || disp > INT8_MAX) {
        return true;
    }

    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    if (base == XED_REG_RIP || base == XED_REG_EIP) {
        return true;
    }
    if (base == XED_REG_INVALID) {
        return true;
    }

    return false;
}

// modrm with rm=100 in 32-/64-bit addressing means "a SIB byte follows."
// This is required when the base register's three-bit encoding overlaps
// the SIB marker (RSP/R12, or ESP/R12D in 32-bit address mode), when
// there is an index register, or for absolute disp32 addressing in
// 64-bit mode (the special SIB.base=101 + no-index form). For other
// single-register bases the SIB is redundant -- the same effective
// address can be encoded with just modrm, saving one byte.
bool check_unneeded_sib(const xed_decoded_inst_t *xedd)
{
    if (!xed_operand_values_has_sib_byte(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        return true;
    }

    if (xed_decoded_inst_get_index_reg(xedd, 0) != XED_REG_INVALID) {
        return true;
    }

    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    if (base == XED_REG_INVALID) {
        return true;
    }

    switch (base) {
    case XED_REG_RSP:
    case XED_REG_R12:
    case XED_REG_ESP:
    case XED_REG_R12D:
        return true;
    default:
        return false;
    }
}

// MOV r/m, imm with a register destination has two encodings: the c6/c7
// opcode with a modrm byte, and the b0/b8 +r form where the destination
// register is encoded in the low 3 bits of the opcode (no modrm). The +r
// form is one byte shorter for 8/16/32-bit operands. For 64-bit operand
// size the C7 modrm form (48 c7 c0 imm32, 7 bytes) sign-extends imm32;
// when the value is non-negative the result matches what the 5-byte b8+r
// form produces via the EAX-write zero-extension rule, so the 32-bit form
// replaces it. A negative imm32 needs the C7 form (the only alternative
// is the 10-byte movabs encoding).
bool check_mov_modrm_imm(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOV) {
        return true;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }
    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }
    if (!xed_operand_values_has_modrm_byte(xedd)) {
        return true;
    }
    unsigned op_width = xed_decoded_inst_get_operand_width(xedd);
    if (op_width == 8 || op_width == 16 || op_width == 32) {
        return false;
    }
    if (op_width == 64) {
        int32_t imm = (int32_t) xed_decoded_inst_get_unsigned_immediate(xedd);
        if (imm >= 0) {
            return false;
        }
    }
    return true;
}

// add reg, 0 and sub reg, 0 leave the register unchanged but set flags as
// a side effect (CF/OF cleared, ZF/SF/PF reflect the register's value).
// They can be removed when the flags are unused, or otherwise replaced by
// test reg, reg, which is 1-3 bytes shorter. test reg, reg reproduces the
// flags exactly (CF=OF=0, ZF/SF/PF per the value; only the unobservable AF
// differs), so the substitution is valid even when the flags are live --
// hence the dispatcher entry carries no flag concern and the finding fires
// regardless of downstream flag liveness. It does carry a register concern:
// the 32-bit forms zero-extend bits 63:32 where test (or removal) leaves
// them, so those are gated on upper-32 liveness (reg0_upper32_concern, cf.
// check_mov_self).
//
// AL is excluded: add al, 0 already fits in 2 bytes via the 04 ib
// accumulator opcode, exactly tying test al, al, so substituting test
// saves nothing (cf. check_cmp_zero). Memory operands are excluded too:
// those touches may be intentional (cache-line warm, MMIO trigger).
bool check_add_sub_zero(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        break;
    default:
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    return xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// or reg, 0 and xor reg, 0 leave the register unchanged (reg | 0 == reg,
// reg ^ 0 == reg) but set flags as a side effect, exactly like add reg, 0:
// CF/OF cleared, ZF/SF/PF from the register's value. They can be removed when
// the flags are unused, or replaced by test reg, reg, which is 1-3 bytes
// shorter and reproduces the flags exactly (only the unobservable AF differs),
// so the finding fires regardless of downstream flag liveness (cf.
// check_add_sub_zero, whose incidental 32-bit zero-extension caveat applies
// here identically).
//
// AL is excluded: or al, 0 / xor al, 0 already fit in 2 bytes via the 0c/34 ib
// accumulator opcodes, exactly tying test al, al (cf. check_add_sub_zero,
// check_cmp_zero). Memory operands are excluded too: the access may be
// intentional (cache-line warm, MMIO trigger), and there is no
// test [mem], [mem] form besides.
bool check_or_xor_zero(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
        break;
    default:
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    return xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// and reg, 0 forces the register to zero, which xor reg, reg does in fewer
// bytes and -- unlike mov reg, 0 -- with identical flags: both clear CF/OF and
// set ZF=1, SF=0, PF=1 (AF undefined in both), and both zero the full register
// (the 32-bit forms zero-extend alike). The rewrite is thus value- and
// flag-identical and unconditional, so it carries no flag concern (cf.
// check_mov_zero, gated only because MOV writes no flags). A zero immediate is
// zero at every width, so no effective-mask computation is needed.
//
// AL is excluded: and al, 0 via the 24 ib accumulator opcode is already 2
// bytes, tying xor al, al; its modrm form is check_implicit_register's finding
// (cf. check_add_sub_zero). Memory operands are excluded: a store of zero may
// be intentional, and xor cannot target memory. A nonzero mask (including the
// all-ones no-op and the low-byte masks) is check_and_strength_reduce's
// concern, not this one.
bool check_and_zero(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_AND) {
        return true;
    }

    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    return xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// add r/m, 1 and sub r/m, 1 (and their -1 counterparts) encode as inc /
// dec, which drops the imm8 byte for every destination, addressing mode,
// and operand width:
//   add eax, 1                83 c0 01      ->   inc eax                ff c0
//   sub eax, 1                83 e8 01      ->   dec eax                ff c8
//   sub dword [rbx+0x10], 1   83 6b 10 01   ->   dec dword [rbx+0x10]   ff 4b 10
// (There is no shorter form in 64-bit mode: the 1-byte 40+r inc/dec opcodes
// were reclaimed as the REX prefixes, so inc/dec take the 2-byte ff /r form.)
//
// inc/dec produce the identical result, so SF/ZF/AF/PF/OF match add/sub by
// one exactly; the only difference is that inc/dec leave CF unchanged whereas
// add/sub write it. The rewrite is therefore valid only when CF is dead
// downstream, so the dispatcher gates this check on FLAG_CF (cf.
// check_oversized_add_sub_128, whose ADD<->SUB flip likewise perturbs only CF).
//
// Caveat (not a correctness issue, so not encoded here): because inc/dec
// write only part of the flags, a later reader of the full flags register can
// hit a partial-flags merge stall on pre-Sandy-Bridge Intel, which is why
// some compilers still emit add/sub by one. On current cores the merge is
// cheap and the byte saving is a clean win.
//
// AL is excluded: add al, 1 already fits in 2 bytes via the 04 ib
// accumulator opcode, exactly tying inc al, so the rewrite saves nothing (cf.
// check_add_sub_zero, check_cmp_zero). Memory destinations are included --
// neither form is atomic without LOCK, and inc/dec perform the same-width
// read-modify-write at the same address, so even MMIO behavior is identical.
// The locked forms never reach here: they decode to the distinct
// ADD_LOCK/SUB_LOCK iclasses (and inc/dec accept a LOCK prefix anyway).
bool check_inc_dec(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        break;
    default:
        return true;
    }

    if (!xed_operand_values_has_immediate(xed_decoded_inst_operands_const(xedd))) {
        return true;
    }

    int32_t imm = (int32_t) xed_decoded_inst_get_signed_immediate(xedd);
    if (imm != 1 && imm != -1) {
        return true;
    }

    if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_AL) {
        return true;
    }

    return false;
}

// mov reg, reg with both operands the same register is a no-op in the 8-, 16-,
// and 64-bit forms -- pure waste, flagged outright.
//
// The 32-bit form mov r32, r32 is not pure waste: it zero-extends into the
// upper 32 bits of the enclosing 64-bit register (any write of a 32-bit
// register clears bits 63-32). Removing it is sound only when that
// zero-extension is dead -- those upper bits are redefined before any reader --
// which the dispatcher decides with reg_upper32_live_after via the entry's
// reg_concern hook (reg0_upper32_concern). So this returns a finding for
// every same-register mov; the 32-bit case is then gated on upper-bit liveness,
// while the 8/16/64-bit cases -- with no upper bits to disturb -- fire
// unconditionally.
//
// The r0 == r1 test also excludes the memory forms (mov [mem], reg has a single
// register operand, so r1 is INVALID) and different-register copies.
bool check_mov_self(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOV) {
        return true;
    }

    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (r0 == XED_REG_INVALID || r0 != r1) {
        return true;
    }

    return false;
}

// Both JMP rel32 and Jcc rel32 have a 2-byte rel8 alternative when the
// target is within reach. JMP rel32 is 5 bytes vs 2; Jcc rel32 is 6 vs 2.
// Shortening shrinks the encoding, which shifts the displacement by the
// size delta -- so the rel8 fits iff (current_disp + size_delta) fits in
// int8.
bool check_oversized_branch(const xed_decoded_inst_t *xedd)
{
    int size_delta;
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_JMP:
        size_delta = 3;
        break;
    case XED_ICLASS_JB:
    case XED_ICLASS_JBE:
    case XED_ICLASS_JL:
    case XED_ICLASS_JLE:
    case XED_ICLASS_JNB:
    case XED_ICLASS_JNBE:
    case XED_ICLASS_JNL:
    case XED_ICLASS_JNLE:
    case XED_ICLASS_JNO:
    case XED_ICLASS_JNP:
    case XED_ICLASS_JNS:
    case XED_ICLASS_JNZ:
    case XED_ICLASS_JO:
    case XED_ICLASS_JP:
    case XED_ICLASS_JS:
    case XED_ICLASS_JZ:
        size_delta = 4;
        break;
    default:
        return true;
    }

    // Only the rel32 form has a shorter alternative.
    if (xed_decoded_inst_get_branch_displacement_width_bits(xedd) != 32) {
        return true;
    }

    // Computed in 64 bits: a rel32 displacement near INT32_MAX (a branch
    // spanning a ~2 GB section) would overflow the int32 sum.
    int32_t disp = (int32_t) xed_decoded_inst_get_branch_displacement(xedd);
    int64_t new_disp = (int64_t) disp + size_delta;
    return new_disp < INT8_MIN || new_disp > INT8_MAX;
}

// CMOVcc naming one register twice moves a value onto itself, reading the
// flags and changing nothing. The 16- and 64-bit forms are pure no-ops. The
// 32-bit form is not, quite: CMOVcc writes its destination whether or not
// the condition holds, and a 32-bit write zero-extends, so deleting it is
// sound only while bits 63:32 are dead -- reg0_upper32_concern and the
// dispatcher's gate, with the backward escape licensed because the rewrite
// deletes the write rather than replacing it (cf. check_mov_self). The
// memory form never matches: it has no second register, and it loads
// unconditionally, so it is not a no-op at all.
bool check_cmov_self(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_category(xedd) != XED_CATEGORY_CMOV ||
        xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return true;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (xed_reg_class(r0) != XED_REG_CLASS_GPR || r0 != r1) {
        return true;
    }
    return false;
}

// Extracting lane 0 of a vector register is a plain cross-file move, which
// the MOV forms spell in fewer bytes and on an older feature level:
//   pextrd eax, xmm0, 0      66 0F 3A 16 C0 00   ->  movd eax, xmm0     4 bytes
//   pextrq rax, xmm0, 0      +REX.W, 7 bytes     ->  movq rax, xmm0     5 bytes
//   vextractps [m], xmm0, 0  C4 E3 79 17 ... 00  ->  vmovss [m], xmm0   4 bytes
// The index is the whole condition: only lane 0 is what MOVD/MOVQ/MOVSS
// address, and the instructions are otherwise identical in what they read
// and write. PEXTR is SSE4.1 and MOVD is SSE2, so the rewrite also lowers
// the feature level the code needs, which no target can turn into a loss.
bool check_lane0_extract(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_PEXTRD:
    case XED_ICLASS_PEXTRQ:
    case XED_ICLASS_VPEXTRD:
    case XED_ICLASS_VPEXTRQ:
    case XED_ICLASS_EXTRACTPS:
    case XED_ICLASS_VEXTRACTPS:
        break;
    default:
        return true;
    }
    return !xed_operand_values_has_immediate(
               xed_decoded_inst_operands_const(xedd)) ||
           xed_decoded_inst_get_unsigned_immediate(xedd) != 0;
}

// A compiler writing `mov r8d, 0x40 ; tzcnt r8, rsi` is supplying the
// zero-source answer by hand. That idiom exists because BSF and BSR leave
// their destination *undefined* when the source is zero -- real silicon
// preserves it, which is exactly what the sequence relies on -- and TZCNT
// and LZCNT have no such hole: they are defined to return the operand size
// and they write the destination unconditionally. For those two spellings
// the MOV is dead outright, and the constant carries its own proof, being
// equal to the width the instruction already returns.
//
// BSF and BSR are never matched, for the reason that makes this sound at
// all: their preserved destination is the whole mechanism, so the same MOV
// in front of one is load-bearing.
//
// **The same MOV is also the false-dependency break**, which is why this
// needs a target rather than a liveness proof. TZCNT and LZCNT treat their
// destination as a phantom input through Broadwell, the same erratum class
// as POPCNT's, and a `mov r32, imm32` is a full write with no input, so it
// cuts the chain. The shipped POPCNT check says as much and declines to flag
// a site "when the preceding instruction already redefined the register --
// the mitigation gcc and clang emit". Two checks fighting over one
// instruction is worse than either finding, so this one reports only where
// the erratum is gone: TARGET_BITSCAN_DEP_FIXED, which is Skylake and later
// and Zen. Under the conservative default it stays silent.
//
// Measured: 305 sites in libxul and none in the rest of the corpus. Every
// one dumped has the constant exactly equal to the operand size -- 108 of
// 108 sampled, 81 at 64 and 27 at 32 -- with no exceptions, which is what
// makes the width test a proof rather than a heuristic. The BSR sites in the
// same shape (1,067 of them) carry a sentinel instead, `mov ecx, 0x7f`
// before `bsr rcx, rdx ; xor ecx, 0x3f`, and are correctly not matched.
//
// "Dead" needs two more things the width test does not say, both found by
// tools/rwfuzz. The scan must not read the MOV's register: `mov rcx, 64 ;
// tzcnt rcx, rcx` counts the 64 (giving 6), and an address formed from RCX
// would read through it. And the scan's write must cover the MOV's: a
// 16-bit TZCNT writes only bits 15:0, so `mov ecx, 16 ; tzcnt cx, si`
// leaves the MOV's zeroes standing in bits 63:16, which deleting it would
// replace with whatever RCX held before.
static bool bitscan_default_dead(const uint8_t *inst, size_t len, size_t next,
                                 const xed_decoded_inst_t *mov)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(mov))) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        return false;
    }
    uint64_t imm = xed_decoded_inst_get_unsigned_immediate(mov);

    xed_decoded_inst_t use;
    decode_init(&use);
    if (next >= len ||
        xed_decode(&use, inst + next, len - next) != XED_ERROR_NONE) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&use)) {
    case XED_ICLASS_TZCNT:
    case XED_ICLASS_LZCNT:
        break;
    default:
        return false;
    }
    // The constant must be the width the instruction returns for a zero
    // source, and must land in the register it overwrites.
    unsigned use_width = xed_decoded_inst_get_operand_width(&use);
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(dest);
    if (imm != use_width ||
        xed_get_largest_enclosing_register(
            xed_decoded_inst_get_reg(&use, XED_OPERAND_REG0)) != parent) {
        return false;
    }
    // The scan must not read the MOV's register, as its source or in its
    // address.
    if (xed_get_largest_enclosing_register(
            xed_decoded_inst_get_reg(&use, XED_OPERAND_REG1)) == parent ||
        (xed_decoded_inst_number_of_memory_operands(&use) > 0 &&
         (xed_get_largest_enclosing_register(
              xed_decoded_inst_get_base_reg(&use, 0)) == parent ||
          xed_get_largest_enclosing_register(
              xed_decoded_inst_get_index_reg(&use, 0)) == parent))) {
        return false;
    }
    // And its write must cover the MOV's: a 32- or 64-bit write reaches bit
    // 63, a 16-bit one only bit 15.
    unsigned mov_width = xed_get_register_width_bits64(dest);
    unsigned mov_top = mov_width == 32 ? 64 : mov_width;
    unsigned use_top = use_width >= 32 ? 64 : use_width;
    return use_top >= mov_top;
}

// A direct branch whose displacement is zero transfers control to the
// instruction after it, which is exactly where falling through arrives:
// taken or not taken, execution continues at the same place. JMP and Jcc
// write no register and no flag, so the instruction is a pure no-op whatever
// the condition evaluates to -- deletable with no liveness argument at all,
// and with no condition to reason about -- while it still costs fetch
// bandwidth, a branch-predictor entry, and for the conditional forms a
// possible misprediction.
//
// Only the rel8 forms are matched, and the reason is relocations rather than
// size. In a relocatable object an unresolved `jmp foo` stores a zero rel32
// and keeps the real target in an R_X86_64_PC32 entry the instruction stream
// cannot see, so matching rel32 would call every unlinked branch a no-op.
// No toolchain emits an 8-bit branch relocation, so a zero rel8 is always a
// genuine self-relative zero. Nothing is lost by the restriction: a linked
// rel32 branch to the next instruction is already an oversized branch
// displacement, and narrowing it to rel8 lands it here.
//
// CALL is excluded even at zero displacement, since it pushes a return
// address and `call .+0` is the classic get-the-PC idiom of older
// position-independent code. LOOP, LOOPE and LOOPNE are excluded for the
// same class of reason: they decrement RCX, so deleting one changes a
// register. JRCXZ writes nothing and is matched.
//
// Deleting a branch that is itself a branch target is sound, so no
// incoming-edge gate is needed: the entering path falls through to the same
// successor the deleted branch would have reached.
//
// The population is hand-written assembly and JIT output rather than
// compiler codegen, exactly as for armlint's version of this check: 909 in
// libxul, 47 in libcrypto's perlasm, 8 in go, and none at all in glibc,
// libstdc++ or bash. Most of libxul's are libjpeg-turbo's AVX2 colour
// conversion, whose NASM macro chain jumps to a label that lands on the very
// next instruction (`jsimd_ycc_rgb_convert_avx2.column_st31` and its
// siblings). A further 40 libxul sites and 5 in glibc are the rel32 spelling
// and are deliberately not counted here; where they are genuine the
// oversized-branch-displacement finding reaches them first.
bool check_branch_to_next(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_JMP:
    case XED_ICLASS_JRCXZ:
    case XED_ICLASS_JB:
    case XED_ICLASS_JBE:
    case XED_ICLASS_JL:
    case XED_ICLASS_JLE:
    case XED_ICLASS_JNB:
    case XED_ICLASS_JNBE:
    case XED_ICLASS_JNL:
    case XED_ICLASS_JNLE:
    case XED_ICLASS_JNO:
    case XED_ICLASS_JNP:
    case XED_ICLASS_JNS:
    case XED_ICLASS_JNZ:
    case XED_ICLASS_JO:
    case XED_ICLASS_JP:
    case XED_ICLASS_JS:
    case XED_ICLASS_JZ:
        break;
    default:
        return true;
    }
    return xed_decoded_inst_get_branch_displacement_width_bits(xedd) != 8 ||
           xed_decoded_inst_get_branch_displacement(xedd) != 0;
}

// Bitmask of x86 arithmetic status flags. Aliased to the bit names in
// xed_flag_set_t.s; the higher-order EFLAGS bits (DF, IF, etc.) aren't
// tracked here because none of the optimizations below change them.
//
// AF is intentionally absent: the only encodable readers of AF in any
// mode are DAA/DAS/AAA/AAS, all of which were removed from 64-bit mode.
// (ADC/SBB read CF only, not AF.) So an AF-only divergence between an
// original and replacement instruction is never observable in x86-64 code.
enum {
    FLAG_CF = 1u << 0,
    FLAG_PF = 1u << 1,
    FLAG_ZF = 1u << 2,
    FLAG_SF = 1u << 3,
    FLAG_OF = 1u << 4,
    FLAG_ARITH = FLAG_CF | FLAG_PF | FLAG_ZF | FLAG_SF | FLAG_OF,
};

static uint32_t flag_set_to_mask(const xed_flag_set_t *fs)
{
    if (fs == NULL) {
        return 0;
    }
    uint32_t m = 0;
    if (fs->s.cf) m |= FLAG_CF;
    if (fs->s.pf) m |= FLAG_PF;
    if (fs->s.zf) m |= FLAG_ZF;
    if (fs->s.sf) m |= FLAG_SF;
    if (fs->s.of) m |= FLAG_OF;
    return m;
}

// Walk forward from byte `offset` in `inst` to decide whether any flag in
// `concerns` might be read by a downstream instruction before being
// overwritten. Returns true (LIVE) on yes or unknown; the caller (dispatcher
// for a flag-disturbing optimization) should suppress its finding when this
// returns true.
//
// Returns false (DEAD) only after seeing every flag in `concerns`
// unconditionally written by straight-line code, or after hitting a
// function-exit terminator (RET / IRET; neither the SysV nor Win64 ABI
// preserves flags across calls).
//
// Conservative LIVE on: decode error; any control transfer that isn't such
// a terminator -- CALL, conditional or unconditional branch, SYSCALL,
// SYSRET (sysret/sysexit return to user mode; sysexit carries the flags
// there rather than overwriting them, so they may be read), INTERRUPT;
// running out of input; reaching the lookahead bound.
//
// "Undefined" flag writes per Intel SDM count as writes -- the original
// value is destroyed either way, so the candidate optimization doesn't
// worsen things relative to the unmodified code.
//
// Conditional flag writes do NOT count: a shift/rotate by CL updates its
// flags only when the masked runtime count is nonzero, and a REP-prefixed
// string compare touches none when RCX is 0, so the prior flag value can
// flow through such an instruction to a later reader. XED folds these
// conditionally-written flags into the same written/undefined sets as
// unconditional ones and distinguishes them only by the instruction-level
// may_write marker, so the walk keeps a concern live across any may_write
// instruction.
// The walk proper, with one opt-in refinement: when `call_kills` is set, a
// CALL concludes DEAD rather than LIVE, by the same ABI argument the RET case
// rests on -- neither the SysV nor the Win64 ABI preserves flags across
// calls, so the callee (and the code resuming after it) receives them
// undefined and cannot legitimately read the caller's values. The general
// walk (the flags_live_after wrapper below, and every established caller)
// keeps the conservative reading of a call as unknown control flow;
// shift_test_redundant opts in because its motivating consumer branches
// straight to a cold-path call (rustc's panic_count::is_zero_slow_path),
// which the conservative reading would suppress wholesale.
static bool flags_live_after_ext(const uint8_t *inst, size_t len,
                                 size_t offset, uint32_t concerns,
                                 bool call_kills)
{
    const int MAX_LOOKAHEAD = 16;
    uint32_t live = concerns;

    for (int step = 0; step < MAX_LOOKAHEAD && offset < len && live != 0; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return true;
        }

        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_RET) {
            return false;
        }
        if (call_kills && category == XED_CATEGORY_CALL) {
            return false;
        }
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return true;
        }

        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        if (fi != NULL) {
            uint32_t r = flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
            if (r & live) {
                return true;
            }
            if (!xed_simple_flag_get_may_write(fi)) {
                uint32_t w = flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
                             flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi));
                live &= ~w;
            }
        }

        offset += xed_decoded_inst_get_length(&xedd);
    }

    return live != 0;
}

static bool flags_live_after(const uint8_t *inst, size_t len, size_t offset,
                             uint32_t concerns)
{
    return flags_live_after_ext(inst, len, offset, concerns, false);
}

// True when the "dead compare" row will report `cmp` at `offset` on its own
// pass over that instruction. A window check that also advises deleting the
// same compare consults this and stands down: both findings ask for one
// deletion, and the dead-compare claim needs nothing said about what the
// producer set. This mirrors the dead-compare row's own condition exactly, so
// deferring to it can never lose a site -- in particular a compare that reads
// memory is refused there and stays the window check's to report.
static bool dead_compare_reported(const uint8_t *inst, size_t len,
                                  const xed_decoded_inst_t *cmp, size_t offset)
{
    if (check_dead_compare(cmp)) {
        return false;
    }
    return !flags_live_after(inst, len,
                             offset + xed_decoded_inst_get_length(cmp),
                             FLAG_ARITH);
}

// Instruction classes that unconditionally overwrite bits 32-63 of a GPR when
// they write its 32- or 64-bit form: a 64-bit write sets those bits directly, a
// 32-bit write zero-extends into them. reg_upper32_live_after uses this to
// recognize a redefinition (kill) of the upper half. The list is a deliberately
// conservative whitelist -- omitting an instruction only forgoes a DEAD
// conclusion (and thus a finding), never soundness. Excluded on purpose: CMOVcc
// and REP-string writes (conditional -- the prior value can survive a not-taken
// move or a zero REP count), shifts and rotates (the SDM's count-0 pseudocode
// performs no destination write, so the zero-extension cannot be assumed here
// -- observed hardware zero-extends even at count 0, but a kill must rest on
// the weaker guarantee), and BSF/BSR (the destination is undefined when the
// source is 0).
//
// POPCNT and LZCNT always write a defined count (LZCNT of 0 is the operand
// width), which is what lets `mov eax, eax ; lzcnt eax, eax` -- V8's
// Math.clz32 of a truncated double -- drop the MOV. POPCNT has no legacy
// alias and faults without the feature. LZCNT runs as BSR on a CPU without
// it, but the two compute different answers, so code that holds LZCNT was
// built for a CPU that has it. TZCNT stays out: it runs as BSF there and
// agrees with BSF whenever the source is non-zero, which is why GCC emits
// it (as REP BSF) for __builtin_ctz on every target, and so on an old core
// a zero source would leave the destination's upper half unwritten.
static bool reg_kill_iclass(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_MOV:
    case XED_ICLASS_MOVZX:
    case XED_ICLASS_MOVSX:
    case XED_ICLASS_MOVSXD:
    case XED_ICLASS_LEA:
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_ADC:
    case XED_ICLASS_SBB:
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
    case XED_ICLASS_NEG:
    case XED_ICLASS_NOT:
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
    case XED_ICLASS_IMUL:
    case XED_ICLASS_MUL:
    case XED_ICLASS_POP:
    case XED_ICLASS_BSWAP:
    case XED_ICLASS_XCHG:
    case XED_ICLASS_POPCNT:
    case XED_ICLASS_LZCNT:
        return true;
    default:
        return false;
    }
}

// True when `xedd` unconditionally redefines the 64-bit GPR reg64: it writes
// the register's 32-bit form (zero-extending into bits 32-63) or its 64-bit
// form, with a defined result. Restricted to the reg_kill_iclass whitelist
// for that whitelist's reasons; omitting an instruction only forgoes the
// conclusion. The kill step of reg_upper32_live_after, shared with the
// POPCNT false-dependency suppression.
static bool redefines_reg_ge32(const xed_decoded_inst_t *xedd,
                               xed_reg_enum_t reg64)
{
    if (!reg_kill_iclass(xed_decoded_inst_get_iclass(xedd))) {
        return false;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t wr = xed_decoded_inst_get_reg(xedd, name);
        if (xed_get_largest_enclosing_register(wr) == reg64 &&
            xed_get_register_width_bits64(wr) >= 32) {
            return true;
        }
    }
    return false;
}

static bool gpr_dep_mitigation(const xed_decoded_inst_t *xedd,
                               xed_reg_enum_t parent);

// Walk forward from byte `offset` to decide whether the bits of `parent` at
// or above bit `width_bits` might be read by a downstream instruction before
// being redefined. Returns true (LIVE) on yes or unknown; the dispatcher
// suppresses a finding whose rewrite would disturb those bits when this
// returns true. This is the register analogue of flags_live_after, built for
// the register questions the optimizations here raise, each naming its own
// boundary: mov r32, r32's only effect beyond identity is zero-extending
// bits 32-63, so removing it is sound exactly when those are dead
// (width_bits 32, via the reg_upper32_live_after wrapper below), and an 8-
// or 16-bit MOV rewritten to MOVZX zero-extends from its own width, sound
// exactly when everything above it is dead (the merging narrow move check).
//
// A read observes the bits when it names a form wider than the boundary --
// for the classic 32 case that is only the 64-bit name -- or serves as a
// memory base or index wider than the boundary; and below 16 a high-byte
// register read (AH/BH/CH/DH) observes bits 15:8 however narrow its own
// width. Two write shapes end the walk DEAD: the whitelisted unconditional
// 32- or 64-bit writers (redefines_reg_ge32; a 32-bit write zero-extends,
// so both redefine every bit down to bit 8), and -- below 32 only -- a
// same-register 32/64-bit XOR or SUB first, because XED records the zero
// idiom as reading its destination while the renamer-recognized result
// depends on nothing, and compilers end a value's life with exactly that
// idiom. At 32 the idiom question does not arise for the wrapper's callers
// the same way: a 64-bit self-XOR has always counted as a read there, and
// loosening tested behavior is a separate decision from parameterizing the
// walk. Ordinary reads are matched before kills, since an instruction can
// read the register and then redefine it (add rax, rbx).
//
// Conservative LIVE on: decode error; ANY control transfer, RET included (a
// register may escape as a return value or a callee-saved register, neither
// of which a linear forward walk can rule out -- unlike flags, which no ABI
// preserves across RET, so flags_live_after treats RET as DEAD); running out
// of input; reaching the lookahead bound. Reads are matched inclusively
// (conditional reads count) and kills exclusively (only the whitelisted
// unconditional writers), so every uncertainty resolves toward LIVE.
static bool reg_bits_above_live_after(const uint8_t *inst, size_t len,
                                      size_t offset, xed_reg_enum_t parent,
                                      unsigned width_bits)
{
    const int MAX_LOOKAHEAD = 16;

    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return true;
        }

        if (width_bits < 32 && gpr_dep_mitigation(&xedd, parent)) {
            return false;
        }

        const xed_inst_t *xi = xed_decoded_inst_inst(&xedd);
        unsigned nops = xed_inst_noperands(xi);
        for (unsigned i = 0; i < nops; ++i) {
            const xed_operand_t *op = xed_inst_operand(xi, i);
            xed_operand_enum_t name = xed_operand_name(op);
            if (!xed_operand_is_register(name) || !xed_operand_read(op)) {
                continue;
            }
            xed_reg_enum_t r = xed_decoded_inst_get_reg(&xedd, name);
            if (xed_get_largest_enclosing_register(r) != parent) {
                continue;
            }
            bool high8 = r == XED_REG_AH || r == XED_REG_BH ||
                         r == XED_REG_CH || r == XED_REG_DH;
            if (high8 ? width_bits < 16
                      : xed_get_register_width_bits64(r) > width_bits) {
                return true;
            }
        }
        int nmem = xed_decoded_inst_number_of_memory_operands(&xedd);
        for (int m = 0; m < nmem; ++m) {
            xed_reg_enum_t base = xed_decoded_inst_get_base_reg(&xedd, m);
            xed_reg_enum_t index = xed_decoded_inst_get_index_reg(&xedd, m);
            if ((xed_get_largest_enclosing_register(base) == parent &&
                 xed_get_register_width_bits64(base) > width_bits) ||
                (xed_get_largest_enclosing_register(index) == parent &&
                 xed_get_register_width_bits64(index) > width_bits)) {
                return true;
            }
        }

        // A transfer we cannot follow leaves the bits conservatively live.
        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return true;
        }

        if (redefines_reg_ge32(&xedd, parent)) {
            return false;
        }

        offset += xed_decoded_inst_get_length(&xedd);
    }

    return true;
}

// The classic boundary: bits 32-63 of the 64-bit GPR reg64, where only the
// 64-bit register name reads them. See reg_bits_above_live_after.
static bool reg_upper32_live_after(const uint8_t *inst, size_t len,
                                   size_t offset, xed_reg_enum_t reg64)
{
    return reg_bits_above_live_after(inst, len, offset, reg64, 32);
}

// reg_concern hook (see struct check_entry) shared by the checks whose rewrite
// drops an incidental 32-bit identity write: removing mov eax, eax or
// shl eax, 0, or replacing add eax, 0 / or eax, eax / and eax, -1 with a
// non-writing test. Only the 32-bit register forms disturb any bits when
// rewritten -- the zero-extension into the upper 32 bits of the enclosing
// 64-bit register (measured on hardware even for the count-0 shift, whose SDM
// pseudocode suggests no write) -- so return that register for those and
// XED_REG_INVALID (ungated) otherwise: an 8-/16-bit write leaves the
// surrounding bytes untouched just as its rewrite does, and a 64-bit identity
// write changes nothing. The GPR class test is defensive: every sharing check
// now rejects memory destinations itself (check_shift_zero was the last to
// pass them through), but a shape that slipped by with no register write
// would put a suppressed non-GPR like RFLAGS in the REG0 slot, and gating on
// garbage must fail toward INVALID.
static xed_reg_enum_t reg0_upper32_concern(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_operand_width(xedd) != 32) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(r0) != XED_REG_CLASS_GPR) {
        return XED_REG_INVALID;
    }
    return xed_get_largest_enclosing_register(r0);
}

// reg_concern hook for check_imul_to_lea (see struct check_entry). Of its
// rewrites, only imul reg, reg, 1 -> nothing drops a register write -- the
// lea/shl/xor/mov/neg replacements all write the destination at the original
// width -- so only that form's 32-bit zero-extension is at stake (cf.
// reg0_upper32_concern). Return the enclosing register for it and
// XED_REG_INVALID (ungated) for every other multiplier, width, or shape.
static xed_reg_enum_t imul_identity_upper_concern(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_operand_width(xedd) != 32) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (dst == XED_REG_INVALID ||
        dst != xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1)) {
        return XED_REG_INVALID;
    }
    uint64_t eff = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(xedd) & UINT32_MAX;
    if (eff != 1) {
        return XED_REG_INVALID;
    }
    return xed_get_largest_enclosing_register(dst);
}

// reg_concern hook for check_oversized_lea_width (see struct check_entry).
// Every shape that check flags is a 64-bit LEA, and narrowing it to a 32-bit
// destination replaces bits 32-63 of the result -- the address's upper half
// -- with zeros, so the destination register is always at stake. Unlike the
// identity family's rewrites this one still writes the register, so its table
// entry leaves reg_zx_escape false: the backward escape would be unsound.
static xed_reg_enum_t lea_width_upper_concern(const xed_decoded_inst_t *xedd)
{
    return xed_get_largest_enclosing_register(
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0));
}

// True when `producer` unconditionally writes the 32-bit form of the GPR reg64,
// zero-extending bits 63:32 to zero. Any 32-bit GPR write zero-extends
// architecturally; this is restricted to the unconditional, defined-result
// writers of reg_kill_iclass (excluding e.g. CMOVcc and BSF/BSR, which may
// leave the register unwritten or undefined) and to a write of exactly the
// 32-bit form -- a 64-bit write sets bits 63:32 to arbitrary values instead.
//
// The 32-bit identity ops sharing reg0_upper32_concern (mov eax, eax;
// add eax, 0; or eax, eax; and eax, -1; shl eax, 0; ...) clear exactly those
// bits, so when the immediately preceding instruction already zeroed them the
// instruction is a pure no-op -- removable whether or not the upper half is
// read downstream. That is what lets the dispatcher report the finding even
// when reg_upper32_live_after finds the bits live, the complement of the
// forward gate.
static bool writes_zero_extended_32(const xed_decoded_inst_t *producer,
                                    xed_reg_enum_t reg64)
{
    if (!reg_kill_iclass(xed_decoded_inst_get_iclass(producer))) {
        return false;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(producer);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t wr = xed_decoded_inst_get_reg(producer, name);
        if (xed_get_largest_enclosing_register(wr) == reg64 &&
            xed_get_register_width_bits64(wr) == 32) {
            return true;
        }
    }
    return false;
}

// Backward peephole (the sub-32 sibling of writes_zero_extended_32's
// mov r32, r32 escape). An in-place movzx/movsx/movsxd re-establishing bits
// the immediately preceding extension already provided is a pure no-op:
//
//   movzx eax, byte [rsi] ; movzx eax, al   -- bits 8-63 are already zero
//   movsx rax, bl         ; movsx rax, al   -- bits 8-63 already the sign
//   movsx rcx, bl         ; movsxd rcx, ecx -- bits 32-63 already the sign
//
// The consumer must extend IN PLACE -- its register source is the low part of
// the same register the producer wrote (a high-byte source like movzx eax, ah
// reads bits the producer just cleared, not the value) -- with the SAME kind
// as the producer: a zero-extension after a sign-extension, or vice versa,
// changes bits whenever the value is negative. The producer must extend from
// the same or a narrower source, so its guarantee covers the bit the consumer
// extends from, and its established range must cover every bit the consumer
// writes:
//
//   * zero-extensions: a 32- or 64-bit destination zeroes through bit 63
//     alike (the 32-bit write zero-extends), so either serves any consumer; a
//     16-bit destination (movzx cx, al) guarantees nothing above bit 15 and
//     serves only a 16-bit consumer.
//   * sign-extensions: the 32- and 64-bit destinations DIFFER through bit 63
//     -- movsx eax, bl zeroes bits 63:32 where movsx rax, bl sign-fills them
//     -- so a 32- or 64-bit consumer needs the producer destination width to
//     match exactly; a 16-bit consumer writes only bits 8-15, which any wider
//     sign-extension already filled.
//
// A producer's own source may be memory or a high byte: only its resulting
// state matters, an extension-from-w-bits pattern either way. Neither
// instruction touches flags and every bit the consumer writes already holds
// that value, so removal needs no liveness gate -- only the dispatcher's
// direct-edge rejection, since the justification is solely the predecessor.
static bool redundant_reextension(const xed_decoded_inst_t *prev,
                                  const xed_decoded_inst_t *xedd)
{
    // Consumer: an in-place register extension of the low bits.
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(xedd);
    bool c_sign;
    switch (cic) {
    case XED_ICLASS_MOVZX:
        c_sign = false;
        break;
    case XED_ICLASS_MOVSX:
    case XED_ICLASS_MOVSXD:
        c_sign = true;
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return false;
    }
    xed_reg_enum_t c_dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t c_src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (c_src == XED_REG_AH || c_src == XED_REG_CH ||
        c_src == XED_REG_DH || c_src == XED_REG_BH) {
        return false;
    }
    xed_reg_enum_t family = xed_get_largest_enclosing_register(c_dst);
    if (xed_get_largest_enclosing_register(c_src) != family) {
        return false;
    }

    // Producer: an extension of the same register with the same kind.
    bool p_sign;
    switch (xed_decoded_inst_get_iclass(prev)) {
    case XED_ICLASS_MOVZX:
        p_sign = false;
        break;
    case XED_ICLASS_MOVSX:
    case XED_ICLASS_MOVSXD:
        p_sign = true;
        break;
    default:
        return false;
    }
    if (p_sign != c_sign) {
        return false;
    }
    xed_reg_enum_t p_dst = xed_decoded_inst_get_reg(prev, XED_OPERAND_REG0);
    if (xed_get_largest_enclosing_register(p_dst) != family) {
        return false;
    }

    // The producer's guarantee starts at its source width, register or
    // memory.
    unsigned p_ws = xed_decoded_inst_number_of_memory_operands(prev) != 0
        ? xed_decoded_inst_get_memory_operand_length(prev, 0) * 8
        : xed_get_register_width_bits64(
              xed_decoded_inst_get_reg(prev, XED_OPERAND_REG1));
    unsigned c_ws = xed_get_register_width_bits64(c_src);
    if (p_ws == 0 || p_ws > c_ws) {
        return false;
    }

    unsigned p_wd = xed_get_register_width_bits64(p_dst);
    unsigned c_wd = xed_get_register_width_bits64(c_dst);
    if (!c_sign) {
        // Zeroes reach bit 63 from either a 32- or 64-bit destination.
        unsigned p_end = p_wd >= 32 ? 64 : p_wd;
        unsigned c_end = c_wd >= 32 ? 64 : c_wd;
        return p_end >= c_end;
    }
    // Sign fills: 16-bit consumers are covered by any wider producer; wider
    // consumers need the exact destination width.
    return c_wd == 16 ? p_wd >= 16 : p_wd == c_wd;
}

bool check_endbr64_target(const uint8_t *inst, size_t len, size_t offset)
{
    // The tracker matches the decoded instruction, not raw bytes, so decode
    // rather than memcmp the canonical F3 0F 1E FA: a redundant-prefixed
    // ENDBR64 still decodes (and lands) as ENDBR64. ENDBR32 does not
    // terminate 64-bit tracking and correctly fails the iclass test, as does
    // an offset where no instruction decodes at all -- a landing there
    // faults either way.
    if (offset >= len) {
        return false;
    }
    xed_decoded_inst_t xedd;
    decode_init(&xedd);
    if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
        return false;
    }
    return xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_ENDBR64;
}

size_t x86lint_mask_relocated(uint8_t *inst, size_t len,
                              const uint8_t *field_starts,
                              size_t *bytes_masked)
{
    if (bytes_masked != NULL) {
        *bytes_masked = 0;
    }
    if (inst == NULL || field_starts == NULL) {
        return 0;
    }
    // The sweep has to agree with check_instructions' about where each
    // instruction begins, or the mask lands across a boundary and turns one
    // placeholder into a stretch of garbage. That is why this lives here
    // rather than in the driver: both sweeps are linear from inst[0] through
    // the same decode_init, so they identify the same instructions by
    // construction, and they re-converge after a mask -- every byte of a
    // masked run is an invalid first byte, so the resync steps through the
    // run and lands exactly where this sweep went next.
    size_t masked = 0;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            continue;
        }
        unsigned ilen = xed_decoded_inst_get_length(&xedd);
        bool relocated = false;
        for (unsigned k = 0; k < ilen && i + k < len; ++k) {
            if (field_starts[i + k] != 0) {
                relocated = true;
                break;
            }
        }
        if (relocated) {
            // The whole instruction, not the field: an opcode with its
            // immediate cut out decodes as something else entirely, which
            // would replace a wrong finding with an invented one.
            memset(inst + i, 0x06, ilen);
            ++masked;
            if (bytes_masked != NULL) {
                *bytes_masked += ilen;
            }
        }
        i += ilen;
    }
    return masked;
}

// The entry count a dispatch sequence states for its own table: the bound
// check `cmp idx, N ; jae default` (or `ja`, which admits N itself) that both
// instructions before the table load form. 0 when they are anything else.
static uint64_t jump_table_bound(const xed_decoded_inst_t *cmp,
                                 const xed_decoded_inst_t *jcc)
{
    if (xed_decoded_inst_get_iclass(cmp) != XED_ICLASS_CMP ||
        xed_decoded_inst_get_immediate_width(cmp) == 0 ||
        xed_decoded_inst_number_of_memory_operands(cmp) != 0) {
        return 0;
    }
    int64_t n = xed_decoded_inst_get_signed_immediate(cmp);
    if (n <= 0) {
        return 0;
    }
    switch (xed_decoded_inst_get_iclass(jcc)) {
    case XED_ICLASS_JNB:
        return (uint64_t) n;
    case XED_ICLASS_JNBE:
        return (uint64_t) n + 1;
    default:
        return 0;
    }
}

size_t x86lint_mask_jump_tables(uint8_t *inst, size_t len,
                                size_t *bytes_masked)
{
    if (bytes_masked != NULL) {
        *bytes_masked = 0;
    }
    if (inst == NULL) {
        return 0;
    }
    // Linear from inst[0] through decode_init, like check_instructions and
    // x86lint_mask_relocated, so all three agree on the boundaries. A table
    // is masked as soon as its dispatch is seen and usually lies ahead of
    // it, so this sweep steps through the mask instead of desynchronizing in
    // the table -- which matters when the table sits in the middle of the
    // code, with the next dispatch behind it.
    size_t tables = 0;
    xed_decoded_inst_t prev[2];     // the two instructions before this one
    unsigned nprev = 0;
    xed_reg_enum_t lea_reg = XED_REG_INVALID;   // of a LEA just before
    size_t lea_start = 0;
    uint64_t lea_table = 0;
    uint64_t lea_bound = 0;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            nprev = 0;
            lea_reg = XED_REG_INVALID;
            continue;
        }
        unsigned ilen = xed_decoded_inst_get_length(&xedd);
        xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&xedd);

        // The entry width the instruction after the LEA reads the table at:
        // 8 for `jmp [table + idx*8]`, 4 for `movsxd r, [table + idx*4]`.
        unsigned width = 0;
        if (lea_reg != XED_REG_INVALID &&
            xed_decoded_inst_number_of_memory_operands(&xedd) == 1 &&
            xed_decoded_inst_get_base_reg(&xedd, 0) == lea_reg &&
            xed_decoded_inst_get_index_reg(&xedd, 0) != XED_REG_INVALID &&
            xed_decoded_inst_get_index_reg(&xedd, 0) != lea_reg &&
            xed_decoded_inst_get_memory_displacement(&xedd, 0) == 0) {
            unsigned scale = xed_decoded_inst_get_scale(&xedd, 0);
            if (iclass == XED_ICLASS_JMP && scale == 8) {
                width = 8;
            } else if (iclass == XED_ICLASS_MOVSXD && scale == 4 &&
                       lea_bound != 0) {
                // The relative form's entries bound nothing by themselves
                // (see below), so it is taken only with a stated count.
                width = 4;
            }
        }
        // The table has to lie in this buffer and clear of the pair that
        // names it: an unlinked object's LEA has a zero displacement, which
        // names the dispatch itself.
        uint64_t table = lea_table;
        if (width != 0 && table < len && len - table >= width &&
            (table >= i + ilen || table + width <= lea_start)) {
            uint64_t end = table;
            uint64_t lo = UINT64_MAX;
            uint64_t hi = 0;
            for (uint64_t n = 0; len - end >= width &&
                    (lea_bound == 0 || n < lea_bound); ++n) {
                if (end < i + ilen && end + width > lea_start) {
                    break;      // ran into its own dispatch
                }
                if (width == 8) {
                    // Absolute targets, all inside one code object no larger
                    // than this buffer -- wherever the JIT placed it, which
                    // the bytes do not say. Eight bytes of code are not a
                    // pointer that close to the entries before them.
                    uint64_t w;
                    memcpy(&w, inst + end, sizeof(w));
                    uint64_t nlo = w < lo ? w : lo;
                    uint64_t nhi = w > hi ? w : hi;
                    if (nhi - nlo >= len) {
                        break;
                    }
                    lo = nlo;
                    hi = nhi;
                } else {
                    // target - table, for a target in this buffer.
                    int32_t w;
                    memcpy(&w, inst + end, sizeof(w));
                    int64_t target = (int64_t) table + w;
                    if (target < 0 || (uint64_t) target >= len) {
                        break;
                    }
                }
                end += width;
            }
            if (end != table) {
                memset(inst + table, 0x06, end - table);
                ++tables;
                if (bytes_masked != NULL) {
                    *bytes_masked += end - table;
                }
            }
        }

        // lea r64, [rip + table]: the first half of a dispatch if the next
        // instruction indexes through r64.
        lea_reg = XED_REG_INVALID;
        if (iclass == XED_ICLASS_LEA &&
            xed_reg_class(xed_decoded_inst_get_base_reg(&xedd, 0)) ==
                XED_REG_CLASS_IP &&
            xed_decoded_inst_get_index_reg(&xedd, 0) == XED_REG_INVALID) {
            xed_reg_enum_t dest =
                xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0);
            int64_t target = (int64_t) (i + ilen) +
                xed_decoded_inst_get_memory_displacement(&xedd, 0);
            if (xed_reg_class(dest) == XED_REG_CLASS_GPR &&
                xed_get_register_width_bits64(dest) == 64 && target >= 0) {
                lea_reg = dest;
                lea_start = i;
                lea_table = (uint64_t) target;
                lea_bound = nprev == 2
                    ? jump_table_bound(&prev[0], &prev[1]) : 0;
            }
        }

        if (nprev == 2) {
            prev[0] = prev[1];
            prev[1] = xedd;
        } else {
            prev[nprev++] = xedd;
        }
        i += ilen;
    }
    return tables;
}

// Distinct finding names one summary can tally; a name past the cap still
// counts toward the total but is missing from the by-type table. The README
// lists over 90 rows, so 64 could be reached by a binary large enough.
#define X86LINT_SUMMARY_MAX 128

struct x86lint_summary {
    struct {
        const char *name;
        unsigned count;
    } entries[X86LINT_SUMMARY_MAX];
    size_t count;
    size_t instructions;   // total decoded instructions across all runs
    size_t skipped;        // undecodable bytes skipped during resync
    // Function attribution (x86lint_summary_set_functions): caller-owned
    // sorted ranges, a parallel per-function tally, findings landing in
    // no range, and the vaddr of the buffer currently being scanned
    // (set by check_instructions from its vaddr argument).
    const x86lint_func_range *funcs;
    size_t nfuncs;
    size_t *func_hits;
    size_t nofunc_hits;
    uint64_t base;

    // Function entries in the buffer about to be scanned
    // (x86lint_summary_set_entries): caller-owned buffer offsets.
    const uint64_t *entry_offsets;
    size_t nentry_offsets;
};

x86lint_summary *x86lint_summary_create(void)
{
    return calloc(1, sizeof(struct x86lint_summary));
}

void x86lint_summary_destroy(x86lint_summary *summary)
{
    if (summary != NULL) {
        free(summary->func_hits);
    }
    free(summary);
}

void x86lint_summary_set_entries(x86lint_summary *summary,
                                 const uint64_t *offsets, size_t count)
{
    if (summary != NULL) {
        summary->entry_offsets = offsets;
        summary->nentry_offsets = offsets != NULL ? count : 0;
    }
}

void x86lint_summary_set_functions(x86lint_summary *summary,
                                   const x86lint_func_range *funcs,
                                   size_t count)
{
    if (summary == NULL) {
        return;
    }
    free(summary->func_hits);
    summary->func_hits = count != 0 ? calloc(count, sizeof(size_t)) : NULL;
    if (summary->func_hits == NULL) {   // includes allocation failure:
        summary->funcs = NULL;          // attribution quietly stays off
        summary->nfuncs = 0;
        return;
    }
    summary->funcs = funcs;
    summary->nfuncs = count;
}

size_t x86lint_summary_function_findings(const x86lint_summary *summary,
                                         size_t idx)
{
    if (summary == NULL || summary->func_hits == NULL ||
        idx >= summary->nfuncs) {
        return 0;
    }
    return summary->func_hits[idx];
}

// The range containing vaddr, or n for none. Binary search over sorted,
// non-overlapping ranges.
static size_t func_range_at(const x86lint_func_range *funcs, size_t n,
                            uint64_t vaddr)
{
    size_t lo = 0;
    size_t hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vaddr < funcs[mid].start) {
            hi = mid;
        } else if (vaddr >= funcs[mid].end) {
            lo = mid + 1;
        } else {
            return mid;
        }
    }
    return n;
}

// The installed function containing vaddr, or nfuncs for none.
static size_t summary_func_at(const x86lint_summary *summary, uint64_t vaddr)
{
    return func_range_at(summary->funcs, summary->nfuncs, vaddr);
}

size_t x86lint_summary_instructions(const x86lint_summary *summary)
{
    return summary == NULL ? 0 : summary->instructions;
}

size_t x86lint_summary_skipped(const x86lint_summary *summary)
{
    return summary == NULL ? 0 : summary->skipped;
}

// Tally one finding by its name (a stable string literal owned by the check
// table) and, when a function table is installed, by the function holding
// the finding's address. Linear scan for the by-type entry -- the table is
// tiny. Silently ignores a NULL summary and the (cannot-happen with the
// current check set) overflow.
static void summary_add(x86lint_summary *summary, const char *name,
                        size_t offset)
{
    if (summary == NULL || name == NULL) {
        return;
    }
    if (summary->func_hits != NULL) {
        size_t k = summary_func_at(summary, summary->base + offset);
        if (k < summary->nfuncs) {
            summary->func_hits[k]++;
        } else {
            summary->nofunc_hits++;
        }
    }
    for (size_t i = 0; i < summary->count; ++i) {
        if (strcmp(summary->entries[i].name, name) == 0) {
            summary->entries[i].count++;
            return;
        }
    }
    if (summary->count < X86LINT_SUMMARY_MAX) {
        summary->entries[summary->count].name = name;
        summary->entries[summary->count].count = 1;
        summary->count++;
    }
}

void x86lint_summary_merge(x86lint_summary *dst, const x86lint_summary *src)
{
    if (dst == NULL || src == NULL) {
        return;
    }
    for (size_t k = 0; k < src->count; ++k) {
        size_t i = 0;
        while (i < dst->count &&
               strcmp(dst->entries[i].name, src->entries[k].name) != 0) {
            ++i;
        }
        if (i == dst->count) {
            if (dst->count == X86LINT_SUMMARY_MAX) {
                continue;
            }
            dst->entries[i].name = src->entries[k].name;
            dst->entries[i].count = 0;
            dst->count++;
        }
        dst->entries[i].count += src->entries[k].count;
    }
    dst->instructions += src->instructions;
    dst->skipped += src->skipped;
}

void x86lint_summary_print(const x86lint_summary *summary)
{
    if (summary == NULL) {
        return;
    }

    if (summary->count > 0) {
        // Order by descending count, ties broken by name for determinism.
        size_t order[X86LINT_SUMMARY_MAX];
        for (size_t i = 0; i < summary->count; ++i) {
            order[i] = i;
        }
        for (size_t i = 0; i < summary->count; ++i) {
            size_t best = i;
            for (size_t j = i + 1; j < summary->count; ++j) {
                unsigned cj = summary->entries[order[j]].count;
                unsigned cb = summary->entries[order[best]].count;
                if (cj > cb ||
                    (cj == cb && strcmp(summary->entries[order[j]].name,
                                        summary->entries[order[best]].name) < 0)) {
                    best = j;
                }
            }
            size_t tmp = order[i];
            order[i] = order[best];
            order[best] = tmp;
        }

        printf("Optimization opportunities by type:\n");
        for (size_t i = 0; i < summary->count; ++i) {
            printf("  %6u  %s\n", summary->entries[order[i]].count,
                summary->entries[order[i]].name);
        }
        printf("\n");
    }

    // The by-function companion table: the top offenders, so a whole-binary
    // count reads as "and here is where to start". Capped -- a large binary
    // spreads findings over thousands of functions -- with the tail summed
    // into a residue line, and findings outside every installed range (the
    // -A scan reaches such bytes) reported as their own honest row.
    if (summary->func_hits != NULL) {
        size_t attributed = 0;
        size_t nhit = 0;
        for (size_t i = 0; i < summary->nfuncs; ++i) {
            attributed += summary->func_hits[i];
            nhit += summary->func_hits[i] != 0;
        }
        if (attributed + summary->nofunc_hits > 0) {
            enum { TOP = 10 };
            size_t top[TOP];
            size_t ntop = 0;
            for (size_t i = 0; i < summary->nfuncs; ++i) {
                if (summary->func_hits[i] == 0) {
                    continue;
                }
                size_t j = ntop;
                while (j > 0 &&
                       summary->func_hits[top[j - 1]] <
                           summary->func_hits[i]) {
                    if (j < TOP) {
                        top[j] = top[j - 1];
                    }
                    --j;
                }
                if (j < TOP) {
                    top[j] = i;
                    if (ntop < TOP) {
                        ++ntop;
                    }
                }
            }
            printf("Optimization opportunities by function:\n");
            size_t shown = 0;
            for (size_t i = 0; i < ntop; ++i) {
                printf("  %6zu  %s\n", summary->func_hits[top[i]],
                    summary->funcs[top[i]].name);
                shown += summary->func_hits[top[i]];
            }
            if (nhit > ntop) {
                printf("  %6zu  in %zu more functions\n",
                    attributed - shown, nhit - ntop);
            }
            if (summary->nofunc_hits > 0) {
                printf("  %6zu  outside every function range\n",
                    summary->nofunc_hits);
            }
            printf("\n");
        }
    }

    // Undecodable bytes mean the section interleaves data with code (common in
    // Go binaries and jump tables); report them so incomplete coverage is not
    // mistaken for a clean scan.
    if (summary->skipped > 0) {
        printf("%zu undecodable byte%s skipped (data in code section?)\n\n",
            summary->skipped, summary->skipped == 1 ? "" : "s");
    }
}

#define CENSUS_SAMPLES 4

struct x86lint_census {
    size_t counts[XED_ISA_SET_LAST];
    // First few sites per isa-set, so a handful of hits can be checked in a
    // disassembler: a real AVX2 loop and a jump table misdecoded as VEX
    // bytes both count, and only the address tells them apart.
    uint64_t samples[XED_ISA_SET_LAST][CENSUS_SAMPLES];
    uint8_t nsamples[XED_ISA_SET_LAST];
    size_t instructions;
    size_t skipped;
    // The x87 annotation (see enum x86lint_x87_kind in the header). Only
    // the "other" bucket keeps samples: control/env and 80-bit sites are
    // expected in ordinary binaries, but bare-stack arithmetic is what a
    // reader chases to judge whether x87 was intended.
    size_t x87[3];
    uint64_t x87_other_samples[CENSUS_SAMPLES];
    uint8_t x87_other_nsamples;
    // Code evidence (see x86lint_census_set_evidence): borrowed sorted
    // ranges, and per-set / x87-family tallies of the hits outside all
    // of them.
    const x86lint_evidence_range *evidence;
    size_t nevidence;
    size_t unevidenced[XED_ISA_SET_LAST];
    size_t x87_unevidenced;
};

void x86lint_census_set_evidence(x86lint_census *census,
                                 const x86lint_evidence_range *ranges,
                                 size_t count)
{
    if (census == NULL) {
        return;
    }
    census->evidence = ranges;
    census->nevidence = count;
}

// Whether `vaddr` lies in one of `n` sorted, non-overlapping ranges.
static bool ranges_contain(const x86lint_evidence_range *ranges, size_t n,
                           uint64_t vaddr)
{
    size_t lo = 0;
    size_t hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vaddr < ranges[mid].start) {
            hi = mid;
        } else if (vaddr >= ranges[mid].end) {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    return false;
}

static bool evidence_contains(const x86lint_census *census, uint64_t vaddr)
{
    return ranges_contain(census->evidence, census->nevidence, vaddr);
}

x86lint_census *x86lint_census_create(void)
{
    return calloc(1, sizeof(struct x86lint_census));
}

void x86lint_census_destroy(x86lint_census *census)
{
    free(census);
}

size_t x86lint_census_instructions(const x86lint_census *census)
{
    return census == NULL ? 0 : census->instructions;
}

size_t x86lint_census_skipped(const x86lint_census *census)
{
    return census == NULL ? 0 : census->skipped;
}

// Which psABI micro-architecture level an isa-set belongs to: 2..4 for
// x86-64-v2..v4, 1 for baseline x86-64, 0 for a real extension outside the
// levels (AES-NI, SHA, ADX, CET, RTM, the post-v4 AVX-512 families, APX,
// ...). The level definitions are the psABI's, as implemented by GCC's
// -march=x86-64-v2/v3/v4.
static int isa_set_level(xed_isa_set_enum_t s)
{
    // x86-64-v4 adds AVX-512 F/BW/CD/DQ/VL. XED splits each of those CPUID
    // features into per-width isa-sets (AVX512F_128/_256/_512/_SCALAR, the
    // mask-register ops as AVX512F_KOPW, ...), so match the family by name
    // prefix. The 128/256-bit forms are the AVX512VL-gated encodings, still
    // v4 because the level includes VL. The underscore keeps non-level
    // families out: AVX512_VNNI_128, AVX512_FP16_512 do not match.
    const char *name = xed_isa_set_enum_t2str(s);
    if (strncmp(name, "AVX512F_", 8) == 0 ||
        strncmp(name, "AVX512BW_", 9) == 0 ||
        strncmp(name, "AVX512CD_", 9) == 0 ||
        strncmp(name, "AVX512DQ_", 9) == 0) {
        return 4;
    }

    switch ((int) s) {
    // x86-64-v2: CMPXCHG16B, LAHF-SAHF, POPCNT, SSE3, SSSE3, SSE4.1
    // (XED's SSE4), SSE4.2. SSE3X87 is FISTTP, gated on the SSE3 CPUID bit.
    case XED_ISA_SET_SSE3:
    case XED_ISA_SET_SSE3X87:
    case XED_ISA_SET_SSSE3:
    case XED_ISA_SET_SSSE3MMX:
    case XED_ISA_SET_SSE4:
    case XED_ISA_SET_SSE42:
    case XED_ISA_SET_POPCNT:
    case XED_ISA_SET_CMPXCHG16B:
    case XED_ISA_SET_LAHF:
        return 2;
    // x86-64-v3: AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE.
    // XSAVEC/XSAVEOPT/XSAVES are separate CPUID bits outside the level, and
    // AVXAES/AVX_GFNI are VEX forms gated on the AES/GFNI bits, not on AVX
    // alone: all fall through to 0.
    case XED_ISA_SET_AVX:
    case XED_ISA_SET_AVX2:
    case XED_ISA_SET_AVX2GATHER:
    case XED_ISA_SET_BMI1:
    case XED_ISA_SET_BMI2:
    case XED_ISA_SET_F16C:
    case XED_ISA_SET_FMA:
    case XED_ISA_SET_LZCNT:
    case XED_ISA_SET_MOVBE:
    case XED_ISA_SET_XSAVE:
        return 3;
    // Baseline x86-64: the legacy integer sets through P6, x87/MMX/SSE/SSE2
    // and their support instructions, and long mode itself.
    case XED_ISA_SET_I86:
    case XED_ISA_SET_I186:
    case XED_ISA_SET_I286REAL:
    case XED_ISA_SET_I286PROTECTED:
    case XED_ISA_SET_I386:
    case XED_ISA_SET_I486:
    case XED_ISA_SET_I486REAL:
    case XED_ISA_SET_PENTIUMREAL:
    case XED_ISA_SET_PENTIUMMMX:
    case XED_ISA_SET_PPRO:
    case XED_ISA_SET_PPRO_UD0_LONG:
    case XED_ISA_SET_PPRO_UD0_SHORT:
    case XED_ISA_SET_CMOV:
    case XED_ISA_SET_FCMOV:
    case XED_ISA_SET_FCOMI:
    case XED_ISA_SET_X87:
    case XED_ISA_SET_SSE:
    case XED_ISA_SET_SSE2:
    case XED_ISA_SET_SSE2MMX:
    case XED_ISA_SET_SSEMXCSR:
    case XED_ISA_SET_SSE_PREFETCH:
    case XED_ISA_SET_FXSAVE:
    case XED_ISA_SET_FXSAVE64:
    case XED_ISA_SET_PAUSE:
    case XED_ISA_SET_FAT_NOP:
    case XED_ISA_SET_PREFETCH_NOP:
    case XED_ISA_SET_CLFSH:
    case XED_ISA_SET_LONGMODE:
    case XED_ISA_SET_SEP:
        return 1;
    default:
        return 0;
    }
}

// Display name for an isa-set: XED calls SSE4.1 "SSE4" and SSE4.2 "SSE42";
// spell those out. With `fold` set, collapse the per-width v4 sets into
// their CPUID feature (AVX512F_512 -> AVX512F) so a level line reads as
// features rather than encoding widths.
static void census_display_name(xed_isa_set_enum_t s, bool fold, char *out,
                                size_t outlen)
{
    const char *name = xed_isa_set_enum_t2str(s);
    if (s == XED_ISA_SET_SSE4) {
        name = "SSE4.1";
    } else if (s == XED_ISA_SET_SSE42) {
        name = "SSE4.2";
    }
    snprintf(out, outlen, "%s", name);
    if (fold && isa_set_level(s) == 4) {
        char *underscore = strchr(out + strlen("AVX512"), '_');
        if (underscore != NULL) {
            *underscore = '\0';
        }
    }
}

// The x87 family for the census annotation: the legacy stack FPU proper,
// its P6-era conditional forms, and SSE3's FISTTP (an x87 instruction
// gated on the SSE3 CPUID bit -- it converts from st(0), so its presence
// is x87-usage evidence even though the ladder counts it at v2).
static bool isa_set_is_x87(xed_isa_set_enum_t s)
{
    return s == XED_ISA_SET_X87 || s == XED_ISA_SET_FCMOV ||
        s == XED_ISA_SET_FCOMI || s == XED_ISA_SET_SSE3X87;
}

// Split one x87-family instruction for the annotation. Per-instruction
// facts only -- intent is judged per binary (see the header comment on
// enum x86lint_x87_kind).
static enum x86lint_x87_kind x87_kind(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_FLDCW:
    case XED_ICLASS_FNSTCW:
    case XED_ICLASS_FNSTSW:
    case XED_ICLASS_FNCLEX:
    case XED_ICLASS_FNINIT:
    case XED_ICLASS_FWAIT:
    case XED_ICLASS_FLDENV:
    case XED_ICLASS_FNSTENV:
    case XED_ICLASS_FNSAVE:
    case XED_ICLASS_FRSTOR:
        return X86LINT_X87_CONTROL;
    default:
        break;
    }
    unsigned n = xed_decoded_inst_number_of_memory_operands(xedd);
    for (unsigned i = 0; i < n; ++i) {
        if (xed_decoded_inst_get_memory_operand_length(xedd, i) == 10) {
            return X86LINT_X87_EIGHTY_BIT;
        }
    }
    return X86LINT_X87_OTHER;
}

void x86lint_census_scan(x86lint_census *census, const uint8_t *inst,
                         size_t len, uint64_t vaddr)
{
    if (census == NULL) {
        return;
    }
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++census->skipped;
            continue;
        }
        xed_isa_set_enum_t s = xed_decoded_inst_get_isa_set(&xedd);
        if ((int) s >= 0 && s < XED_ISA_SET_LAST) {
            census->counts[s]++;
            if (census->nsamples[s] < CENSUS_SAMPLES) {
                census->samples[s][census->nsamples[s]++] = vaddr + i;
            }
            bool unevidenced = census->nevidence != 0 &&
                !evidence_contains(census, vaddr + i);
            if (unevidenced) {
                census->unevidenced[s]++;
            }
            if (isa_set_is_x87(s)) {
                enum x86lint_x87_kind kind = x87_kind(&xedd);
                census->x87[kind]++;
                if (unevidenced) {
                    census->x87_unevidenced++;
                }
                if (kind == X86LINT_X87_OTHER &&
                    census->x87_other_nsamples < CENSUS_SAMPLES) {
                    census->x87_other_samples[census->x87_other_nsamples++] =
                        vaddr + i;
                }
            }
        }
        census->instructions++;
        i += xed_decoded_inst_get_length(&xedd);
    }
}

size_t x86lint_census_level_unevidenced(const x86lint_census *census,
                                        int level)
{
    if (census == NULL) {
        return 0;
    }
    size_t total = 0;
    for (int s = 0; s < XED_ISA_SET_LAST; ++s) {
        if (census->unevidenced[s] != 0 &&
            isa_set_level((xed_isa_set_enum_t) s) == level) {
            total += census->unevidenced[s];
        }
    }
    return total;
}

size_t x86lint_census_x87_count(const x86lint_census *census,
                                enum x86lint_x87_kind kind)
{
    if (census == NULL || (int) kind < 0 || (int) kind > X86LINT_X87_OTHER) {
        return 0;
    }
    return census->x87[kind];
}

size_t x86lint_census_level_count(const x86lint_census *census, int level)
{
    if (census == NULL) {
        return 0;
    }
    size_t total = 0;
    for (int s = 0; s < XED_ISA_SET_LAST; ++s) {
        if (census->counts[s] != 0 &&
            isa_set_level((xed_isa_set_enum_t) s) == level) {
            total += census->counts[s];
        }
    }
    return total;
}

int x86lint_census_highest_level(const x86lint_census *census)
{
    int highest = 1;
    if (census == NULL) {
        return highest;
    }
    for (int s = 0; s < XED_ISA_SET_LAST; ++s) {
        int level = isa_set_level((xed_isa_set_enum_t) s);
        if (census->counts[s] != 0 && level > highest) {
            highest = level;
        }
    }
    return highest;
}

// One "  <label>: FAM (n), FAM (n), ..." line for a level, families by
// descending count with ties broken by name, "none" when the level is
// unused. Zero counts are printed as "none" rather than omitted so two
// census runs diff line-for-line. With evidence installed, a family
// with hits outside all of it prints as "FAM (n, u unevidenced)".
static void census_print_level(const x86lint_census *census, int level,
                               const char *label)
{
    struct {
        char name[32];
        size_t count;
        size_t unev;
    } fams[XED_ISA_SET_LAST];
    size_t nfams = 0;

    for (int s = 0; s < XED_ISA_SET_LAST; ++s) {
        if (census->counts[s] == 0 ||
            isa_set_level((xed_isa_set_enum_t) s) != level) {
            continue;
        }
        char name[32];
        census_display_name((xed_isa_set_enum_t) s, true, name, sizeof(name));
        size_t k = 0;
        while (k < nfams && strcmp(fams[k].name, name) != 0) {
            ++k;
        }
        if (k == nfams) {
            snprintf(fams[k].name, sizeof(fams[k].name), "%s", name);
            fams[k].count = 0;
            fams[k].unev = 0;
            ++nfams;
        }
        fams[k].count += census->counts[s];
        fams[k].unev += census->unevidenced[s];
    }

    printf("  %s: ", label);
    if (nfams == 0) {
        printf("none\n");
        return;
    }
    for (size_t i = 0; i < nfams; ++i) {
        size_t best = i;
        for (size_t j = i + 1; j < nfams; ++j) {
            if (fams[j].count > fams[best].count ||
                (fams[j].count == fams[best].count &&
                 strcmp(fams[j].name, fams[best].name) < 0)) {
                best = j;
            }
        }
        if (best != i) {
            char tname[32];
            memcpy(tname, fams[i].name, sizeof(tname));
            memcpy(fams[i].name, fams[best].name, sizeof(fams[i].name));
            memcpy(fams[best].name, tname, sizeof(tname));
            size_t tcount = fams[i].count;
            fams[i].count = fams[best].count;
            fams[best].count = tcount;
            size_t tunev = fams[i].unev;
            fams[i].unev = fams[best].unev;
            fams[best].unev = tunev;
        }
        printf("%s%s (%zu", i == 0 ? "" : ", ", fams[i].name,
            fams[i].count);
        if (fams[i].unev != 0) {
            printf(", %zu unevidenced", fams[i].unev);
        }
        printf(")");
    }
    printf("\n");
}

void x86lint_census_print(const x86lint_census *census, bool verbose)
{
    if (census == NULL) {
        return;
    }

    printf("ISA census: %zu instructions, %zu undecodable bytes skipped\n",
        census->instructions, census->skipped);
    printf("  baseline x86-64 (v1): %zu",
        x86lint_census_level_count(census, 1));
    size_t base_unev = x86lint_census_level_unevidenced(census, 1);
    if (base_unev != 0) {
        printf(" (%zu unevidenced)", base_unev);
    }
    printf("\n");
    census_print_level(census, 2, "x86-64-v2");
    census_print_level(census, 3, "x86-64-v3");
    census_print_level(census, 4, "x86-64-v4");
    census_print_level(census, 0, "outside the psABI levels");

    // Cross-cutting annotation, not a level: these instructions are also
    // counted above (x87 is baseline; FISTTP is v2). "other" beside 80-bit
    // traffic reads as long-double implementation; "other" with zero
    // 80-bit operands cannot be long double and points at -mfpmath=387
    // leakage or ported 32-bit assembly.
    size_t x87_total = census->x87[X86LINT_X87_CONTROL] +
        census->x87[X86LINT_X87_EIGHTY_BIT] + census->x87[X86LINT_X87_OTHER];
    if (x87_total == 0) {
        printf("  x87 legacy FP: none\n");
    } else {
        printf("  x87 legacy FP: %zu (control/env %zu, 80-bit operands %zu, "
            "other %zu", x87_total, census->x87[X86LINT_X87_CONTROL],
            census->x87[X86LINT_X87_EIGHTY_BIT],
            census->x87[X86LINT_X87_OTHER]);
        if (census->x87_unevidenced != 0) {
            printf("; %zu unevidenced", census->x87_unevidenced);
        }
        printf(")\n");
    }

    int highest = x86lint_census_highest_level(census);
    if (highest > 1) {
        printf("  highest psABI level: x86-64-v%d\n", highest);
    } else {
        printf("  highest psABI level: baseline x86-64 (v1)\n");
    }

    if (!verbose) {
        return;
    }
    // Sample addresses per non-baseline set, unfolded (the exact XED
    // isa-set names the width of each hit), so a suspicious tally can be
    // checked at a disassembler prompt.
    for (int s = 0; s < XED_ISA_SET_LAST; ++s) {
        if (census->counts[s] == 0 ||
            isa_set_level((xed_isa_set_enum_t) s) == 1) {
            continue;
        }
        char name[32];
        census_display_name((xed_isa_set_enum_t) s, false, name,
            sizeof(name));
        printf("    %s at", name);
        for (uint8_t k = 0; k < census->nsamples[s]; ++k) {
            printf("%s 0x%" PRIx64, k == 0 ? "" : ",",
                census->samples[s][k]);
        }
        if (census->counts[s] > census->nsamples[s]) {
            printf(" (+%zu more)",
                census->counts[s] - census->nsamples[s]);
        }
        printf("\n");
    }
    // The x87 "other" sites are the ones a reader chases to judge intent;
    // the level-1 sample suppression above would otherwise hide them.
    if (census->x87_other_nsamples > 0) {
        printf("    x87 other at");
        for (uint8_t k = 0; k < census->x87_other_nsamples; ++k) {
            printf("%s 0x%" PRIx64, k == 0 ? "" : ",",
                census->x87_other_samples[k]);
        }
        if (census->x87[X86LINT_X87_OTHER] > census->x87_other_nsamples) {
            printf(" (+%zu more)",
                census->x87[X86LINT_X87_OTHER] - census->x87_other_nsamples);
        }
        printf("\n");
    }
}

// ==== the register census ============================================
//
// See the block comment on x86lint_regs in the header for what is counted
// and why the encoding costs are the point.

#define REGS_GPRS 32
#define REGS_VECTORS 32
#define REGS_SAMPLES 4

// Register-operand widths, per general-purpose register: the low byte and
// the legacy high byte (AH..BH) are separate columns because only the
// second is unusual.
enum regs_width { RW_64, RW_32, RW_16, RW_8, RW_8H, RW_WIDTHS };

// Registers rare enough that a reader wants to know where they are -- the
// same reason the ISA census keeps sample sites per extension. Each also
// counts instructions and their unevidenced share, since a phantom decode
// is likelier to name an odd register than a real compiler is.
enum regs_rare {
    RARE_HIGH_BYTE,     // AH, CH, DH, BH
    RARE_EGPR,          // APX R16-R31
    RARE_VECTOR_HIGH,   // XMM/YMM/ZMM 16-31
    RARE_MASK,          // AVX-512 k0-k7
    RARE_MMX,
    RARE_X87,           // the x87 register stack
    RARE_SYSTEM,        // control and debug registers
    RARE_SEGMENT,       // a segment register as an operand, not an override
    RARE_KINDS,
};

static const char *const regs_rare_names[RARE_KINDS] = {
    "high-byte register", "APX R16-R31", "vector register 16-31",
    "mask register", "MMX register", "x87 stack register",
    "control/debug register", "segment register operand",
};

static const char *const regs_cost_names[X86LINT_REG_COSTS] = {
    "REX only for a register numbered 8-15",
    "REX only for SPL/BPL/SIL/DIL",
    "APX REX2 prefix",
    "three-byte VEX only for a high r/m or index register",
    "R12 base without an index (SIB byte)",
    "R13 base with zero displacement (disp8)",
};

static const char *const regs_gpr_names[REGS_GPRS] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
    "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
};

struct regs_samples {
    uint64_t at[REGS_SAMPLES];
    uint8_t n;
};

struct x86lint_regs {
    size_t instructions;
    size_t skipped;

    size_t gpr[REGS_GPRS][X86LINT_REG_ROLES];
    size_t gpr_width[REGS_GPRS][RW_WIDTHS];  // operand and hidden roles
    size_t gpr_insns[REGS_GPRS];
    // Instructions whose REX byte exists only to number registers 8-15 and
    // that name this register among them (an instruction naming two high
    // registers counts under both).
    size_t gpr_rex[REGS_GPRS];
    size_t gpr_unevidenced[REGS_GPRS];
    size_t high_byte[4];                     // AH, CH, DH, BH

    size_t vec[REGS_VECTORS][3];             // XMM, YMM, ZMM references
    size_t vec_insns[REGS_VECTORS];
    size_t vec_rex[REGS_VECTORS];
    size_t vec_unevidenced[REGS_VECTORS];

    size_t mask[8];
    size_t rare[RARE_KINDS];                 // instructions
    size_t rare_unevidenced[RARE_KINDS];
    struct regs_samples rare_samples[RARE_KINDS];

    size_t rip_relative;
    size_t seg_fs;
    size_t seg_gs;

    // Prefix and addressing encodings. rex counts every legacy REX; rex_w
    // the ones that set W (and so cost nothing for register choice);
    // rex_idle a bare REX that selects nothing (check_unneeded_rex's
    // territory, reported here only to close the sum).
    size_t rex;
    size_t rex_w;
    size_t rex_idle;
    size_t rex2_w;
    size_t vex2;
    size_t vex3;
    size_t evex;
    size_t evex_upper;
    // The addressing costs' counterparts on RSP and RBP, which share the
    // encodings but are fixed by the stack and frame and so not a choice.
    size_t sib_rsp;
    size_t disp8_rbp;
    size_t cost[X86LINT_REG_COSTS];
    size_t cost_unevidenced[X86LINT_REG_COSTS];
    struct regs_samples cost_samples[X86LINT_REG_COSTS];

    const x86lint_evidence_range *evidence;
    size_t nevidence;
};

// Which registers one instruction named, so that per-instruction counts and
// the REX attribution count each register once however many roles it fills.
struct regs_seen {
    uint32_t gpr;
    uint32_t vec;
    uint32_t rare;
    bool uniform_byte;  // SPL, BPL, SIL or DIL
};

x86lint_regs *x86lint_regs_create(void)
{
    return calloc(1, sizeof(struct x86lint_regs));
}

void x86lint_regs_destroy(x86lint_regs *regs)
{
    free(regs);
}

void x86lint_regs_set_evidence(x86lint_regs *regs,
                               const x86lint_evidence_range *ranges,
                               size_t count)
{
    if (regs == NULL) {
        return;
    }
    regs->evidence = ranges;
    regs->nevidence = count;
}

size_t x86lint_regs_instructions(const x86lint_regs *regs)
{
    return regs == NULL ? 0 : regs->instructions;
}

size_t x86lint_regs_skipped(const x86lint_regs *regs)
{
    return regs == NULL ? 0 : regs->skipped;
}

size_t x86lint_regs_gpr_count(const x86lint_regs *regs, unsigned num,
                              enum x86lint_reg_role role)
{
    if (regs == NULL || num >= REGS_GPRS || role >= X86LINT_REG_ROLES) {
        return 0;
    }
    return regs->gpr[num][role];
}

size_t x86lint_regs_gpr_instructions(const x86lint_regs *regs, unsigned num)
{
    if (regs == NULL || num >= REGS_GPRS) {
        return 0;
    }
    return regs->gpr_insns[num];
}

size_t x86lint_regs_vector_count(const x86lint_regs *regs, unsigned num,
                                 unsigned width)
{
    if (regs == NULL || num >= REGS_VECTORS) {
        return 0;
    }
    switch (width) {
    case 128: return regs->vec[num][0];
    case 256: return regs->vec[num][1];
    case 512: return regs->vec[num][2];
    default: return 0;
    }
}

size_t x86lint_regs_mask_count(const x86lint_regs *regs, unsigned num)
{
    if (regs == NULL || num >= 8) {
        return 0;
    }
    return regs->mask[num];
}

size_t x86lint_regs_cost_count(const x86lint_regs *regs,
                               enum x86lint_reg_cost cost)
{
    if (regs == NULL || cost >= X86LINT_REG_COSTS) {
        return 0;
    }
    return regs->cost[cost];
}

size_t x86lint_regs_cost_bytes(const x86lint_regs *regs)
{
    if (regs == NULL) {
        return 0;
    }
    size_t bytes = 0;
    for (int c = 0; c < X86LINT_REG_COSTS; ++c) {
        bytes += regs->cost[c];
    }
    // REX2 is two bytes, of which one is owed to REX.W when W is set.
    return bytes + regs->cost[X86LINT_REG_COST_REX2] - regs->rex2_w;
}

static void regs_sample(struct regs_samples *s, uint64_t at)
{
    if (s->n < REGS_SAMPLES) {
        s->at[s->n++] = at;
    }
}

// Tally one register reference. INVALID and the registers the census does
// not count (flags, RIP, XED's pseudo-registers) fall through untallied.
static void regs_note(x86lint_regs *regs, xed_reg_enum_t r,
                      enum x86lint_reg_role role, struct regs_seen *seen)
{
    if (r == XED_REG_INVALID) {
        return;
    }
    switch (xed_reg_class(r)) {
    case XED_REG_CLASS_GPR: {
        xed_reg_enum_t big = xed_get_largest_enclosing_register(r);
        if (big < XED_REG_RAX || big > XED_REG_R31) {
            return;
        }
        unsigned num = (unsigned) (big - XED_REG_RAX);
        regs->gpr[num][role]++;
        seen->gpr |= 1u << num;
        if (num >= 16) {
            seen->rare |= 1u << RARE_EGPR;
        }
        if (role == X86LINT_REG_BASE || role == X86LINT_REG_INDEX) {
            return;  // an address register's width is the address size
        }
        enum regs_width w;
        switch (xed_gpr_reg_class(r)) {
        case XED_REG_CLASS_GPR64: w = RW_64; break;
        case XED_REG_CLASS_GPR32: w = RW_32; break;
        case XED_REG_CLASS_GPR16: w = RW_16; break;
        default:
            if (r >= XED_REG_AH && r <= XED_REG_BH) {
                w = RW_8H;
                regs->high_byte[r - XED_REG_AH]++;
                seen->rare |= 1u << RARE_HIGH_BYTE;
            } else {
                w = RW_8;
                if (r == XED_REG_SPL || r == XED_REG_BPL ||
                    r == XED_REG_SIL || r == XED_REG_DIL) {
                    seen->uniform_byte = true;
                }
            }
            break;
        }
        regs->gpr_width[num][w]++;
        return;
    }
    case XED_REG_CLASS_XMM:
    case XED_REG_CLASS_YMM:
    case XED_REG_CLASS_ZMM: {
        unsigned num;
        unsigned w;
        if (r >= XED_REG_XMM0 && r <= XED_REG_XMM31) {
            num = (unsigned) (r - XED_REG_XMM0);
            w = 0;
        } else if (r >= XED_REG_YMM0 && r <= XED_REG_YMM31) {
            num = (unsigned) (r - XED_REG_YMM0);
            w = 1;
        } else if (r >= XED_REG_ZMM0 && r <= XED_REG_ZMM31) {
            num = (unsigned) (r - XED_REG_ZMM0);
            w = 2;
        } else {
            return;
        }
        regs->vec[num][w]++;
        seen->vec |= 1u << num;
        if (num >= 16) {
            seen->rare |= 1u << RARE_VECTOR_HIGH;
        }
        return;
    }
    case XED_REG_CLASS_MASK:
        if (r >= XED_REG_K0 && r <= XED_REG_K7) {
            regs->mask[r - XED_REG_K0]++;
            seen->rare |= 1u << RARE_MASK;
        }
        return;
    case XED_REG_CLASS_MMX:
        seen->rare |= 1u << RARE_MMX;
        return;
    case XED_REG_CLASS_X87:
        seen->rare |= 1u << RARE_X87;
        return;
    case XED_REG_CLASS_CR:
    case XED_REG_CLASS_DR:
        seen->rare |= 1u << RARE_SYSTEM;
        return;
    case XED_REG_CLASS_SR:
        seen->rare |= 1u << RARE_SEGMENT;
        return;
    default:
        return;
    }
}

static void regs_cost(x86lint_regs *regs, enum x86lint_reg_cost cost,
                      bool unevidenced, uint64_t at)
{
    regs->cost[cost]++;
    if (unevidenced) {
        regs->cost_unevidenced[cost]++;
    }
    regs_sample(&regs->cost_samples[cost], at);
}

static void regs_tally(x86lint_regs *regs, const xed_decoded_inst_t *xedd,
                       uint64_t at)
{
    bool unevidenced = regs->nevidence != 0 &&
        !ranges_contain(regs->evidence, regs->nevidence, at);
    struct regs_seen seen = {0, 0, 0, false};

    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned k = 0; k < nops; ++k) {
        const xed_operand_t *op = xed_inst_operand(xi, k);
        xed_operand_enum_t name = xed_operand_name(op);
        bool hidden =
            xed_operand_operand_visibility(op) == XED_OPVIS_SUPPRESSED;
        if (xed_operand_is_register(name)) {
            xed_reg_enum_t r = xed_decoded_inst_get_reg(xedd, name);
            // An EVEX write-mask field of zero means "no masking", which
            // XED spells as a K0 operand; it is not a use of k0. Real k0
            // operands (a compare's destination, KMOV) come through other
            // nonterminals.
            if (r == XED_REG_K0 &&
                xed_operand_nonterminal_name(op) == XED_NONTERMINAL_MASK1) {
                continue;
            }
            regs_note(regs, r,
                hidden ? X86LINT_REG_HIDDEN : X86LINT_REG_OPERAND, &seen);
            continue;
        }
        // BASE0/BASE1 restate the base of MEM0/MEM1 (PUSH lists RSP both
        // ways), so only the memory operand is read.
        if (name != XED_OPERAND_MEM0 && name != XED_OPERAND_MEM1 &&
            name != XED_OPERAND_AGEN) {
            continue;
        }
        unsigned m = name == XED_OPERAND_MEM1 ? 1 : 0;
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, m);
        xed_reg_enum_t index = xed_decoded_inst_get_index_reg(xedd, m);
        if (base == XED_REG_RIP || base == XED_REG_EIP) {
            regs->rip_relative++;
        } else {
            regs_note(regs, base,
                hidden ? X86LINT_REG_HIDDEN : X86LINT_REG_BASE, &seen);
        }
        regs_note(regs, index,
            hidden ? X86LINT_REG_HIDDEN : X86LINT_REG_INDEX, &seen);
        if (name != XED_OPERAND_AGEN) {
            xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(xedd, m);
            if (seg == XED_REG_FS) {
                regs->seg_fs++;
            } else if (seg == XED_REG_GS) {
                regs->seg_gs++;
            }
        }
        if (hidden || base == XED_REG_INVALID || base == XED_REG_RIP ||
            base == XED_REG_EIP) {
            continue;
        }
        // The two addressing forms whose cost is a register number. Under a
        // 67 prefix R12D and R13D share the encodings, so the 64-bit name
        // decides.
        xed_reg_enum_t big = xed_get_largest_enclosing_register(base);
        if (index == XED_REG_INVALID) {
            if (big == XED_REG_R12) {
                regs_cost(regs, X86LINT_REG_COST_SIB_FOR_R12, unevidenced,
                    at);
            } else if (big == XED_REG_RSP) {
                regs->sib_rsp++;
            }
        }
        if (xed_decoded_inst_get_memory_displacement(xedd, m) == 0) {
            if (big == XED_REG_R13) {
                regs_cost(regs, X86LINT_REG_COST_DISP8_FOR_R13, unevidenced,
                    at);
            } else if (big == XED_REG_RBP) {
                regs->disp8_rbp++;
            }
        }
    }

    // Prefix costs. vexvalid: 0 = legacy, 1 = VEX, 2 = EVEX.
    bool w = xed3_operand_get_rexw(xedd) != 0;
    switch (xed3_operand_get_vexvalid(xedd)) {
    case 0:
        if (xed3_operand_get_rex2(xedd)) {
            regs_cost(regs, X86LINT_REG_COST_REX2, unevidenced, at);
            if (w) {
                regs->rex2_w++;
            }
        } else if (xed3_operand_get_rex(xedd)) {
            regs->rex++;
            if (w) {
                regs->rex_w++;
            } else if (xed3_operand_get_rexr(xedd) ||
                       xed3_operand_get_rexx(xedd) ||
                       xed3_operand_get_rexb(xedd)) {
                regs_cost(regs, X86LINT_REG_COST_REX_FOR_HIGH, unevidenced,
                    at);
                for (unsigned n = 8; n < 16; ++n) {
                    if (seen.gpr & (1u << n)) {
                        regs->gpr_rex[n]++;
                    }
                    if (seen.vec & (1u << n)) {
                        regs->vec_rex[n]++;
                    }
                }
            } else if (seen.uniform_byte) {
                regs_cost(regs, X86LINT_REG_COST_REX_FOR_BYTE, unevidenced,
                    at);
            } else {
                regs->rex_idle++;
            }
        }
        break;
    case 1:
        // The prefix length is the nominal opcode's offset less any legacy
        // prefixes ahead of it, as in check_oversized_vex: 2 is C5, 3 is
        // C4. Map 0F with W clear is exactly what C5 can carry except B
        // and X, so a C4 there was paid for by a register number.
        if (xed3_operand_get_pos_nominal_opcode(xedd) -
            xed3_operand_get_nprefixes(xedd) == 2) {
            regs->vex2++;
        } else {
            regs->vex3++;
            if (xed3_operand_get_map(xedd) == 1 && !w &&
                (xed3_operand_get_rexb(xedd) ||
                 xed3_operand_get_rexx(xedd))) {
                regs_cost(regs, X86LINT_REG_COST_VEX3_FOR_HIGH, unevidenced,
                    at);
            }
        }
        break;
    case 2:
        regs->evex++;
        if (seen.vec & 0xffff0000u) {
            regs->evex_upper++;
        }
        break;
    default:
        break;
    }

    for (unsigned n = 0; n < REGS_GPRS; ++n) {
        if (seen.gpr & (1u << n)) {
            regs->gpr_insns[n]++;
            if (unevidenced) {
                regs->gpr_unevidenced[n]++;
            }
        }
    }
    for (unsigned n = 0; n < REGS_VECTORS; ++n) {
        if (seen.vec & (1u << n)) {
            regs->vec_insns[n]++;
            if (unevidenced) {
                regs->vec_unevidenced[n]++;
            }
        }
    }
    for (int k = 0; k < RARE_KINDS; ++k) {
        if (seen.rare & (1u << k)) {
            regs->rare[k]++;
            if (unevidenced) {
                regs->rare_unevidenced[k]++;
            }
            regs_sample(&regs->rare_samples[k], at);
        }
    }
}

void x86lint_regs_scan(x86lint_regs *regs, const uint8_t *inst, size_t len,
                       uint64_t vaddr)
{
    if (regs == NULL) {
        return;
    }
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++regs->skipped;
            continue;
        }
        regs_tally(regs, &xedd, vaddr + i);
        regs->instructions++;
        i += xed_decoded_inst_get_length(&xedd);
    }
}

// Share of the instruction count, in tenths of a percent, rounded.
static void regs_print_share(size_t n, size_t total)
{
    if (total == 0) {
        printf("%6s", "-");
        return;
    }
    unsigned long permille =
        (unsigned long) ((n * 1000 + total / 2) / total);
    printf("%4lu.%lu%%", permille / 10, permille % 10);
}

static void regs_print_samples(const char *label,
                               const struct regs_samples *s, size_t count)
{
    if (s->n == 0) {
        return;
    }
    printf("    %s at", label);
    for (uint8_t k = 0; k < s->n; ++k) {
        printf("%s 0x%" PRIx64, k == 0 ? "" : ",", s->at[k]);
    }
    if (count > s->n) {
        printf(" (+%zu more)", count - s->n);
    }
    printf("\n");
}

void x86lint_regs_print(const x86lint_regs *regs, bool verbose)
{
    if (regs == NULL) {
        return;
    }
    const bool ev = regs->nevidence != 0;
    const size_t total = regs->instructions;

    printf("register census: %zu instructions, %zu undecodable bytes "
        "skipped\n", total, regs->skipped);

    // General-purpose registers. R16-R31 print only when used, so a
    // pre-APX binary's table stays sixteen rows.
    printf("  general-purpose registers: references by role, register "
        "operands by width\n");
    printf("    %-4s %9s %7s %9s %9s %9s %9s  %9s %9s %9s %9s "
        "%9s  %9s%s\n", "reg", "insns", "share", "operand", "base",
        "index", "hidden", "64-bit", "32-bit", "16-bit", "8-bit",
        "high 8", "sole REX", ev ? "    unevid." : "");
    for (unsigned n = 0; n < REGS_GPRS; ++n) {
        if (n >= 16 && regs->gpr_insns[n] == 0) {
            continue;
        }
        printf("    %-4s %9zu ", regs_gpr_names[n], regs->gpr_insns[n]);
        regs_print_share(regs->gpr_insns[n], total);
        for (int role = 0; role < X86LINT_REG_ROLES; ++role) {
            printf(" %9zu", regs->gpr[n][role]);
        }
        printf(" ");
        for (int w = 0; w < RW_WIDTHS; ++w) {
            if (w == RW_8H && n >= 4) {
                printf(" %9s", "");
            } else {
                printf(" %9zu", regs->gpr_width[n][w]);
            }
        }
        printf("  ");
        if (n >= 8 && n < 16) {
            printf("%9zu", regs->gpr_rex[n]);
        } else {
            printf("%9s", "");
        }
        if (ev) {
            printf("  %9zu", regs->gpr_unevidenced[n]);
        }
        printf("\n");
    }

    // Vector registers: one row per number, used rows only.
    size_t vec_rows = 0;
    for (unsigned n = 0; n < REGS_VECTORS; ++n) {
        vec_rows += regs->vec_insns[n] != 0;
    }
    if (vec_rows == 0) {
        printf("  vector registers: none\n");
    } else {
        printf("  vector registers: references by width\n");
        printf("    %-4s %9s %7s %9s %9s %9s  %9s%s\n", "reg", "insns",
            "share", "xmm", "ymm", "zmm", "sole REX",
            ev ? "    unevid." : "");
        for (unsigned n = 0; n < REGS_VECTORS; ++n) {
            if (regs->vec_insns[n] == 0) {
                continue;
            }
            char name[8];
            snprintf(name, sizeof(name), "%u", n);
            printf("    %-4s %9zu ", name, regs->vec_insns[n]);
            regs_print_share(regs->vec_insns[n], total);
            printf(" %9zu %9zu %9zu  ", regs->vec[n][0], regs->vec[n][1],
                regs->vec[n][2]);
            if (n >= 8 && n < 16) {
                printf("%9zu", regs->vec_rex[n]);
            } else {
                printf("%9s", "");
            }
            if (ev) {
                printf("  %9zu", regs->vec_unevidenced[n]);
            }
            printf("\n");
        }
    }

    // The rare registers, as instruction counts, then the detail the two
    // with internal structure carry.
    printf("  rarely used registers:");
    bool any = false;
    for (int k = 0; k < RARE_KINDS; ++k) {
        if (regs->rare[k] == 0) {
            continue;
        }
        printf("%s %s %zu", any ? "," : "", regs_rare_names[k],
            regs->rare[k]);
        if (regs->rare_unevidenced[k] != 0) {
            printf(" (%zu unevidenced)", regs->rare_unevidenced[k]);
        }
        any = true;
    }
    printf("%s\n", any ? "" : " none");
    if (regs->rare[RARE_HIGH_BYTE] != 0) {
        printf("    high bytes: ah %zu, ch %zu, dh %zu, bh %zu\n",
            regs->high_byte[0], regs->high_byte[1], regs->high_byte[2],
            regs->high_byte[3]);
    }
    if (regs->rare[RARE_MASK] != 0) {
        printf("    masks:");
        for (int k = 0; k < 8; ++k) {
            printf("%s k%d %zu", k == 0 ? "" : ",", k, regs->mask[k]);
        }
        printf("\n");
    }
    printf("  addressing: %zu RIP-relative, %zu FS-relative, %zu "
        "GS-relative\n", regs->rip_relative, regs->seg_fs, regs->seg_gs);

    // The cost of register numbering. Each line says what the instruction
    // would have saved naming a register from the lower half instead; the
    // RSP and RBP counterparts are shown beside the R12 and R13 rows
    // because they pay the same byte and have no alternative.
    printf("  encoding cost of register numbering: %zu bytes\n",
        x86lint_regs_cost_bytes(regs));
    printf("    legacy REX: %zu (%zu with REX.W, so no cost; %zu selecting "
        "nothing)\n", regs->rex, regs->rex_w, regs->rex_idle);
    for (int c = 0; c < X86LINT_REG_COSTS; ++c) {
        printf("    %s: %zu", regs_cost_names[c], regs->cost[c]);
        if (c == X86LINT_REG_COST_REX2 && regs->rex2_w != 0) {
            printf(" (%zu with REX2.W, one byte each)", regs->rex2_w);
        } else if (c == X86LINT_REG_COST_SIB_FOR_R12) {
            printf(" (rsp, no alternative: %zu)", regs->sib_rsp);
        } else if (c == X86LINT_REG_COST_DISP8_FOR_R13) {
            printf(" (rbp, no alternative: %zu)", regs->disp8_rbp);
        }
        if (regs->cost_unevidenced[c] != 0) {
            printf(" (%zu unevidenced)", regs->cost_unevidenced[c]);
        }
        printf("\n");
    }
    printf("    VEX: %zu two-byte, %zu three-byte; EVEX: %zu, %zu of them "
        "naming a vector register 16-31\n", regs->vex2, regs->vex3,
        regs->evex, regs->evex_upper);

    if (!verbose) {
        return;
    }
    for (int k = 0; k < RARE_KINDS; ++k) {
        regs_print_samples(regs_rare_names[k], &regs->rare_samples[k],
            regs->rare[k]);
    }
    for (int c = 0; c < X86LINT_REG_COSTS; ++c) {
        regs_print_samples(regs_cost_names[c], &regs->cost_samples[c],
            regs->cost[c]);
    }
}

// ==== the constant census ============================================
//
// See the block comment on x86lint_consts in the header for what is keyed,
// what a repeat is, and what the counts bound. Two open-addressed tables:
// every wide value seen, and the values of the function being swept, which
// close into the first when the sweep leaves the function.

static uint8_t *collect_branch_targets(const uint8_t *inst, size_t len,
                                       uint8_t **backward, uint8_t **calls);
static bool branch_target_in(const uint8_t *targets, size_t lo, size_t hi);
static bool inst_reads_reg64(const xed_decoded_inst_t *xedd,
                             xed_reg_enum_t reg64);
static bool inst_writes_reg64(const xed_decoded_inst_t *xedd,
                              xed_reg_enum_t reg64);

#define CONSTS_TOP 20
#define CONSTS_SAMPLES 3

// What the instruction does with its immediate.
enum consts_role {
    CROLE_MOV,      // MOV reg, imm: materialized into a register
    CROLE_STORE,    // MOV mem, imm or PUSH imm: written to memory
    CROLE_OP,       // consumed in place: ALU, CMP, TEST, IMUL, ...
    CROLE_ROLES,
};

static const char *const consts_role_names[CROLE_ROLES] = {
    "materialized into a register by MOV",
    "stored by MOV or PUSH",
    "consumed in place by an operation",
};

// Carriers of an imm32 that would fit an imm8; see x86lint_consts.fit.
enum { FIT_MOV_REG, FIT_MOV_MEM, FIT_TEST, FIT_OTHER };

struct consts_value {
    uint64_t value;
    bool is_64bit;
    size_t sites;               // 0 marks a free slot
    uint64_t bytes;             // immediate bytes spent on it
    size_t role[CROLE_ROLES];
    size_t imm64;               // sites carrying it in eight bytes
    size_t chain;               // sites building it by MOV and SHL
    size_t unevidenced;
    uint64_t at[CONSTS_SAMPLES];    // its first sites
    // Repeats within a function, and the function that carries it most
    // often (the first of those tied) with its first sites there.
    size_t repeats;
    uint64_t repeat_bytes;
    size_t functions;           // functions that repeat it
    size_t fn_sites;
    uint64_t fn_vaddr;
    char *fn_name;              // NULL when nameless
    uint64_t fn_at[CONSTS_SAMPLES];
};

// One value's sites in the function being swept.
struct consts_local {
    uint64_t value;
    bool is_64bit;
    size_t count;               // 0 marks a free slot
    uint64_t repeat_bytes;      // immediate bytes from the second site on
    uint64_t at[CONSTS_SAMPLES];
};

struct x86lint_consts {
    size_t instructions;
    size_t skipped;
    uint64_t swept;             // bytes handed to the scan

    size_t count[X86LINT_IMM_WIDTHS];
    uint64_t bytes[X86LINT_IMM_WIDTHS];
    size_t wide_unevidenced;    // imm32 and imm64 sites outside evidence
    size_t imm64_unevidenced;
    size_t role[CROLE_ROLES];   // wide sites
    uint64_t role_bytes[CROLE_ROLES];
    size_t outside;             // wide sites in no installed function
    uint64_t outside_bytes;
    // MOV r, imm32 then SHL r64, imm8 building one 64-bit value (see
    // consts_chain), with the bytes the pairs took and how many were
    // adjacent.
    size_t chains;
    uint64_t chain_bytes;
    size_t chain_adjacent;
    // imm32 sites whose value would fit a sign-extended imm8, by what
    // carries them: MOV into a register and MOV to memory, neither of
    // which has an imm8 form; TEST, which has none either above a byte
    // operand; and the instructions that do have one.
    size_t fit[4];

    size_t repeats;
    uint64_t repeat_bytes;
    size_t repeating_functions;
    size_t carried[4];          // (function, value) pairs carried twice,
                                // 3 times, 4 times, 5 or more

    struct consts_value *values;    // kept under half full
    size_t nvalues;
    size_t values_cap;          // a power of two, or 0

    // The function being swept: its index, its values so far, and the
    // slots they occupy, so that closing it clears what it used rather
    // than the whole table.
    size_t fn;                  // SIZE_MAX outside every function
    struct consts_local *local;
    size_t *local_used;
    size_t nlocal;
    size_t local_cap;

    bool oom;                   // a table failed to grow: values incomplete

    const x86lint_evidence_range *evidence;
    size_t nevidence;
    const x86lint_func_range *funcs;
    size_t nfuncs;
};

x86lint_consts *x86lint_consts_create(void)
{
    x86lint_consts *c = calloc(1, sizeof(*c));
    if (c != NULL) {
        c->fn = SIZE_MAX;
    }
    return c;
}

void x86lint_consts_destroy(x86lint_consts *c)
{
    if (c == NULL) {
        return;
    }
    for (size_t i = 0; i < c->values_cap; ++i) {
        free(c->values[i].fn_name);
    }
    free(c->values);
    free(c->local);
    free(c->local_used);
    free(c);
}

void x86lint_consts_set_evidence(x86lint_consts *c,
                                 const x86lint_evidence_range *ranges,
                                 size_t count)
{
    if (c == NULL) {
        return;
    }
    c->evidence = ranges;
    c->nevidence = count;
}

void x86lint_consts_set_functions(x86lint_consts *c,
                                  const x86lint_func_range *funcs,
                                  size_t count)
{
    if (c == NULL) {
        return;
    }
    c->funcs = funcs;
    c->nfuncs = funcs == NULL ? 0 : count;
}

size_t x86lint_consts_instructions(const x86lint_consts *c)
{
    return c == NULL ? 0 : c->instructions;
}

size_t x86lint_consts_skipped(const x86lint_consts *c)
{
    return c == NULL ? 0 : c->skipped;
}

size_t x86lint_consts_count(const x86lint_consts *c,
                            enum x86lint_imm_width width)
{
    if (c == NULL || width >= X86LINT_IMM_WIDTHS) {
        return 0;
    }
    return c->count[width];
}

uint64_t x86lint_consts_bytes(const x86lint_consts *c,
                              enum x86lint_imm_width width)
{
    if (c == NULL || width >= X86LINT_IMM_WIDTHS) {
        return 0;
    }
    return c->bytes[width];
}

size_t x86lint_consts_values(const x86lint_consts *c)
{
    return c == NULL ? 0 : c->nvalues;
}

size_t x86lint_consts_repeats(const x86lint_consts *c)
{
    return c == NULL ? 0 : c->repeats;
}

uint64_t x86lint_consts_repeat_bytes(const x86lint_consts *c)
{
    return c == NULL ? 0 : c->repeat_bytes;
}

size_t x86lint_consts_fit_imm8(const x86lint_consts *c, size_t *mov_reg,
                               size_t *mov_mem, size_t *test)
{
    *mov_reg = 0;
    *mov_mem = 0;
    *test = 0;
    if (c == NULL) {
        return 0;
    }
    *mov_reg = c->fit[FIT_MOV_REG];
    *mov_mem = c->fit[FIT_MOV_MEM];
    *test = c->fit[FIT_TEST];
    return c->fit[FIT_MOV_REG] + c->fit[FIT_MOV_MEM] + c->fit[FIT_TEST] +
        c->fit[FIT_OTHER];
}

// MurmurHash3's 64-bit finalizer over the value, with the operand width in
// the top bit so the two widths of one number do not share a probe run.
static size_t consts_hash(uint64_t value, bool is_64bit)
{
    uint64_t h = value ^ (is_64bit ? 0x8000000000000000ull : 0);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ull;
    h ^= h >> 33;
    return (size_t) h;
}

// The slot for (is_64bit, value) in a table of cap slots: the one holding
// it, or the first free one along its probe sequence. The caller keeps the
// table under half full.
static struct consts_value *consts_value_slot(struct consts_value *table,
                                              size_t cap, bool is_64bit,
                                              uint64_t value)
{
    size_t j = consts_hash(value, is_64bit) & (cap - 1);
    for (;;) {
        struct consts_value *e = &table[j];
        if (e->sites == 0 || (e->value == value && e->is_64bit == is_64bit)) {
            return e;
        }
        j = (j + 1) & (cap - 1);
    }
}

static struct consts_local *consts_local_slot(struct consts_local *table,
                                              size_t cap, bool is_64bit,
                                              uint64_t value)
{
    size_t j = consts_hash(value, is_64bit) & (cap - 1);
    for (;;) {
        struct consts_local *e = &table[j];
        if (e->count == 0 || (e->value == value && e->is_64bit == is_64bit)) {
            return e;
        }
        j = (j + 1) & (cap - 1);
    }
}

static bool consts_values_grow(x86lint_consts *c)
{
    size_t cap = c->values_cap == 0 ? 1024 : c->values_cap * 2;
    struct consts_value *table = calloc(cap, sizeof(*table));
    if (table == NULL) {
        return false;
    }
    for (size_t i = 0; i < c->values_cap; ++i) {
        const struct consts_value *e = &c->values[i];
        if (e->sites != 0) {
            *consts_value_slot(table, cap, e->is_64bit, e->value) = *e;
        }
    }
    free(c->values);
    c->values = table;
    c->values_cap = cap;
    return true;
}

static bool consts_local_grow(x86lint_consts *c)
{
    size_t cap = c->local_cap == 0 ? 64 : c->local_cap * 2;
    struct consts_local *table = calloc(cap, sizeof(*table));
    size_t *used = malloc(cap * sizeof(*used));
    if (table == NULL || used == NULL) {
        free(table);
        free(used);
        return false;
    }
    for (size_t i = 0; i < c->nlocal; ++i) {
        const struct consts_local *e = &c->local[c->local_used[i]];
        struct consts_local *slot =
            consts_local_slot(table, cap, e->is_64bit, e->value);
        *slot = *e;
        used[i] = (size_t) (slot - table);
    }
    free(c->local);
    free(c->local_used);
    c->local = table;
    c->local_used = used;
    c->local_cap = cap;
    return true;
}

static char *consts_copy_name(const char *name)
{
    if (name == NULL) {
        return NULL;
    }
    size_t n = strlen(name) + 1;
    char *copy = malloc(n);
    if (copy != NULL) {
        memcpy(copy, name, n);
    }
    return copy;
}

// Close the function being swept: every value it carried more than once is
// a run of repeats, credited to the value and to the totals, and its table
// is cleared for the next one.
static void consts_flush(x86lint_consts *c)
{
    bool repeated = false;
    for (size_t i = 0; i < c->nlocal; ++i) {
        struct consts_local *l = &c->local[c->local_used[i]];
        size_t k = l->count;
        if (k >= 2 && c->fn != SIZE_MAX && c->values_cap != 0) {
            struct consts_value *e = consts_value_slot(c->values,
                c->values_cap, l->is_64bit, l->value);
            if (e->sites != 0) {
                repeated = true;
                c->repeats += k - 1;
                c->repeat_bytes += l->repeat_bytes;
                c->carried[k < 5 ? k - 2 : 3]++;
                e->repeats += k - 1;
                e->repeat_bytes += l->repeat_bytes;
                e->functions++;
                if (k > e->fn_sites) {
                    e->fn_sites = k;
                    e->fn_vaddr = c->funcs[c->fn].start;
                    free(e->fn_name);
                    e->fn_name = consts_copy_name(c->funcs[c->fn].name);
                    memcpy(e->fn_at, l->at, sizeof(e->fn_at));
                }
            }
        }
        memset(l, 0, sizeof(*l));
    }
    if (repeated) {
        c->repeating_functions++;
    }
    c->nlocal = 0;
}

static void consts_tally(x86lint_consts *c, const xed_decoded_inst_t *xedd,
                         uint64_t at, bool chained, uint64_t built)
{
    unsigned bits = xed_decoded_inst_get_immediate_width_bits(xedd);
    enum x86lint_imm_width w;
    switch (bits) {
    case 8: w = X86LINT_IMM8; break;
    case 16: w = X86LINT_IMM16; break;
    case 32: w = X86LINT_IMM32; break;
    case 64: w = X86LINT_IMM64; break;
    default: return;
    }
    c->count[w]++;
    c->bytes[w] += bits / 8;
    if (w < X86LINT_IMM32) {
        return;
    }

    bool unevidenced = c->nevidence != 0 &&
        !ranges_contain(c->evidence, c->nevidence, at);
    c->wide_unevidenced += unevidenced;
    if (w == X86LINT_IMM64) {
        c->imm64_unevidenced += unevidenced;
    }

    // The value as the operand holds it: an imm32 sign-extends into a
    // 64-bit operand, and a 32-bit operand keeps 32 bits. The signed
    // accessor is 32 bits wide, so an imm64 is read unsigned.
    unsigned opw = xed_decoded_inst_get_operand_width(xedd);
    bool is_64bit = opw >= 64;
    uint64_t value;
    if (bits == 64) {
        value = xed_decoded_inst_get_unsigned_immediate(xedd);
    } else {
        value = (uint64_t) (int64_t)
            xed_decoded_inst_get_signed_immediate(xedd);
        if (opw > 0 && opw < 64) {
            value &= ((uint64_t) 1 << opw) - 1;
        }
    }

    enum consts_role role = CROLE_OP;
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    if (iclass == XED_ICLASS_MOV) {
        const xed_operand_t *dst =
            xed_inst_operand(xed_decoded_inst_inst(xedd), 0);
        role = xed_operand_name(dst) == XED_OPERAND_MEM0
            ? CROLE_STORE : CROLE_MOV;
    } else if (iclass == XED_ICLASS_PUSH) {
        role = CROLE_STORE;
    }
    c->role[role]++;
    c->role_bytes[role] += bits / 8;
    if (bits == 32) {
        int64_t s = is_64bit ? (int64_t) value
                             : (int64_t) (int32_t) (uint32_t) value;
        if (s >= -128 && s <= 127) {
            int kind = role == CROLE_MOV ? FIT_MOV_REG
                : iclass == XED_ICLASS_MOV ? FIT_MOV_MEM
                : iclass == XED_ICLASS_TEST ? FIT_TEST : FIT_OTHER;
            c->fit[kind]++;
        }
    }
    // A chain's MOV is keyed by the 64-bit value it and its SHL build,
    // which is what the register holds; the encoding counts above stay
    // the MOV's own.
    if (chained) {
        value = built;
        is_64bit = true;
    }

    if (c->oom) {
        return;
    }
    if (c->nvalues * 2 >= c->values_cap && !consts_values_grow(c)) {
        c->oom = true;
        return;
    }
    struct consts_value *e = consts_value_slot(c->values, c->values_cap,
        is_64bit, value);
    if (e->sites == 0) {
        e->value = value;
        e->is_64bit = is_64bit;
        c->nvalues++;
    }
    if (e->sites < CONSTS_SAMPLES) {
        e->at[e->sites] = at;
    }
    e->sites++;
    e->bytes += bits / 8;
    e->role[role]++;
    e->imm64 += bits == 64;
    e->chain += chained;
    e->unevidenced += unevidenced;

    // Within a function. The sweep is in address order, so leaving the
    // current function's range closes it.
    if (c->nfuncs == 0) {
        return;
    }
    size_t fn = func_range_at(c->funcs, c->nfuncs, at);
    if (fn == c->nfuncs) {
        fn = SIZE_MAX;
    }
    if (fn != c->fn) {
        consts_flush(c);
        c->fn = fn;
    }
    if (fn == SIZE_MAX) {
        c->outside++;
        c->outside_bytes += bits / 8;
        return;
    }
    if (c->nlocal * 2 >= c->local_cap && !consts_local_grow(c)) {
        c->oom = true;
        return;
    }
    struct consts_local *l = consts_local_slot(c->local, c->local_cap,
        is_64bit, value);
    if (l->count == 0) {
        l->value = value;
        l->is_64bit = is_64bit;
        c->local_used[c->nlocal++] = (size_t) (l - c->local);
    } else {
        l->repeat_bytes += bits / 8;
    }
    if (l->count < CONSTS_SAMPLES) {
        l->at[l->count] = at;
    }
    l->count++;
}

// A 64-bit constant built in two instructions: `mov eax, 0xfffb ; shl rax,
// 48` is 0xfffb000000000000, nine bytes against MOVABS's ten, which GCC
// prefers at -Os, in cold functions, and for some values at -O2
// (SpiderMonkey's NaN-box tags, masks).
// The MOV writes a register at 32 bits (zero-extended) or 64 (an imm32,
// sign-extended); within CONSTS_CHAIN_SPAN instructions, with no control
// transfer, branch target, or other read or write of the register between,
// SHL of the 64-bit register by an immediate makes the value. A branch
// target at the SHL or before it is a join -- clang's switch arms each set
// ECX and meet at one `shl rcx, 4` -- and not a constant. Sets the value,
// the pair's bytes, and whether it was adjacent.
#define CONSTS_CHAIN_SPAN 8

static bool consts_chain(const uint8_t *inst, size_t len, size_t at,
                         const xed_decoded_inst_t *mov,
                         const uint8_t *targets, uint64_t *built,
                         uint64_t *bytes, bool *adjacent)
{
    // A MOV to memory has no REG0, so the register class refuses it.
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_get_immediate_width_bits(mov) != 32) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    unsigned w = xed_get_register_width_bits64(r);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR || (w != 32 && w != 64)) {
        return false;
    }
    xed_reg_enum_t r64 = xed_get_largest_enclosing_register(r);
    uint64_t value = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(mov);
    if (w == 32) {
        value &= 0xffffffffu;
    }
    size_t j = at + xed_decoded_inst_get_length(mov);
    for (int step = 0; step < CONSTS_CHAIN_SPAN && j < len; ++step) {
        if (branch_target_in(targets, j, j + 1)) {
            return false;
        }
        xed_decoded_inst_t x;
        decode_init(&x);
        if (xed_decode(&x, inst + j, len - j) != XED_ERROR_NONE) {
            return false;
        }
        switch (xed_decoded_inst_get_category(&x)) {
        case XED_CATEGORY_CALL:
        case XED_CATEGORY_RET:
        case XED_CATEGORY_UNCOND_BR:
        case XED_CATEGORY_COND_BR:
        case XED_CATEGORY_INTERRUPT:
        case XED_CATEGORY_SYSCALL:
        case XED_CATEGORY_SYSRET:
            return false;
        default:
            break;
        }
        // A SHL of memory has no REG0, and a SHL by CL no immediate, which
        // reads as a shift by 0.
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_SHL &&
            xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0) == r64) {
            unsigned n = (unsigned)
                xed_decoded_inst_get_unsigned_immediate(&x) & 63;
            if (n == 0) {
                return false;
            }
            *built = value << n;
            *bytes = xed_decoded_inst_get_length(mov) +
                xed_decoded_inst_get_length(&x);
            *adjacent = step == 0;
            return true;
        }
        if (inst_reads_reg64(&x, r64) || inst_writes_reg64(&x, r64)) {
            return false;
        }
        j += xed_decoded_inst_get_length(&x);
    }
    return false;
}

void x86lint_consts_scan(x86lint_consts *c, const uint8_t *inst, size_t len,
                         uint64_t vaddr)
{
    if (c == NULL) {
        return;
    }
    c->swept += len;
    // NULL on allocation failure, which branch_target_in reads as every
    // offset targeted: no chains, the rest of the census unchanged.
    uint8_t *backward = NULL;
    uint8_t *targets = collect_branch_targets(inst, len, &backward, NULL);
    free(backward);
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++c->skipped;
            continue;
        }
        uint64_t built = 0, bytes = 0;
        bool adjacent = false;
        bool chained = consts_chain(inst, len, i, &xedd, targets, &built,
                                    &bytes, &adjacent);
        if (chained) {
            c->chains++;
            c->chain_bytes += bytes;
            c->chain_adjacent += adjacent;
        }
        consts_tally(c, &xedd, vaddr + i, chained, built);
        c->instructions++;
        i += xed_decoded_inst_get_length(&xedd);
    }
    free(targets);
    // A function does not span two calls, so whatever is open closes here.
    consts_flush(c);
    c->fn = SIZE_MAX;
}

bool x86lint_consts_lookup(const x86lint_consts *c, bool is_64bit,
                           uint64_t value, size_t *sites, size_t *imm64,
                           size_t *repeats)
{
    *sites = 0;
    *imm64 = 0;
    *repeats = 0;
    if (c == NULL || c->values_cap == 0) {
        return false;
    }
    const struct consts_value *e = consts_value_slot(c->values,
        c->values_cap, is_64bit, value);
    if (e->sites == 0) {
        return false;
    }
    *sites = e->sites;
    *imm64 = e->imm64;
    *repeats = e->repeats;
    return true;
}

size_t x86lint_consts_chains(const x86lint_consts *c, size_t *adjacent,
                             uint64_t *bytes)
{
    *adjacent = 0;
    *bytes = 0;
    if (c == NULL) {
        return 0;
    }
    *adjacent = c->chain_adjacent;
    *bytes = c->chain_bytes;
    return c->chains;
}

size_t x86lint_consts_chain_sites(const x86lint_consts *c, uint64_t value)
{
    if (c == NULL || c->values_cap == 0) {
        return 0;
    }
    return consts_value_slot(c->values, c->values_cap, true, value)->chain;
}

static double consts_pct(uint64_t n, uint64_t d)
{
    return d == 0 ? 0.0 : 100.0 * (double) n / (double) d;
}

// Whether a ranks above b: by bytes -- spent repeating it, or on it at all
// -- then by value, the 32-bit width first.
static bool consts_ranks_above(const struct consts_value *a,
                               const struct consts_value *b, bool repeats)
{
    uint64_t ka = repeats ? a->repeat_bytes : a->bytes;
    uint64_t kb = repeats ? b->repeat_bytes : b->bytes;
    if (ka != kb) {
        return ka > kb;
    }
    if (a->value != b->value) {
        return a->value < b->value;
    }
    return !a->is_64bit && b->is_64bit;
}

static void consts_print_sites(const uint64_t *at, size_t shown, size_t count)
{
    for (size_t k = 0; k < shown; ++k) {
        printf("%s 0x%" PRIx64, k == 0 ? "" : ",", at[k]);
    }
    if (count > shown) {
        printf(" (+%zu more)", count - shown);
    }
}

// Print one ranking: its top CONSTS_TOP values and a count of the rest.
// Silent when no value qualifies (the repeat ranking of code that repeats
// nothing).
static void consts_print_ranking(const x86lint_consts *c, bool repeats,
                                 bool verbose)
{
    size_t top[CONSTS_TOP];
    size_t ntop = 0;
    size_t n = 0;
    for (size_t i = 0; i < c->values_cap; ++i) {
        const struct consts_value *e = &c->values[i];
        if (e->sites == 0 || (repeats && e->repeats == 0)) {
            continue;
        }
        n++;
        size_t at = ntop;
        while (at > 0 &&
               consts_ranks_above(e, &c->values[top[at - 1]], repeats)) {
            at--;
        }
        if (at == CONSTS_TOP) {
            continue;
        }
        if (ntop < CONSTS_TOP) {
            ntop++;
        }
        memmove(&top[at + 1], &top[at], (ntop - 1 - at) * sizeof(top[0]));
        top[at] = i;
    }
    if (n == 0) {
        return;
    }
    if (repeats) {
        printf("  most bytes spent repeating one value within a function:\n");
        printf("    %9s %8s %9s  %s\n", "bytes", "repeats", "functions",
            "value");
    } else {
        printf("  most bytes spent on one value:\n");
        printf("    %9s %8s %8s %8s %8s %8s  %s\n", "bytes", "sites", "mov",
            "store", "imm64", "chain", "value");
    }
    for (size_t i = 0; i < ntop; ++i) {
        const struct consts_value *e = &c->values[top[i]];
        if (repeats) {
            printf("    %9" PRIu64 " %8zu %9zu  ", e->repeat_bytes,
                e->repeats, e->functions);
        } else {
            printf("    %9" PRIu64 " %8zu %8zu %8zu %8zu %8zu  ", e->bytes,
                e->sites, e->role[CROLE_MOV], e->role[CROLE_STORE],
                e->imm64, e->chain);
        }
        const char *width = e->is_64bit ? "64-bit" : "32-bit";
        if (!verbose) {
            printf("%s 0x%" PRIx64 "\n", width, e->value);
            continue;
        }
        // The samples: where to look in a disassembler.
        printf("%s 0x%-16" PRIx64 "  ", width, e->value);
        if (repeats) {
            printf("carried %zu times in ", e->fn_sites);
            if (e->fn_name != NULL) {
                printf("<%s>:", e->fn_name);
            } else {
                printf("<0x%" PRIx64 ">:", e->fn_vaddr);
            }
            consts_print_sites(e->fn_at, e->fn_sites < CONSTS_SAMPLES
                ? e->fn_sites : CONSTS_SAMPLES, e->fn_sites);
        } else {
            printf("at");
            consts_print_sites(e->at, e->sites < CONSTS_SAMPLES
                ? e->sites : CONSTS_SAMPLES, e->sites);
        }
        printf("\n");
    }
    if (n > ntop) {
        printf("    (%zu more distinct values)\n", n - ntop);
    }
}

void x86lint_consts_print(const x86lint_consts *c, bool verbose)
{
    if (c == NULL) {
        return;
    }
    printf("constant census: %zu instructions, %zu undecodable bytes "
        "skipped\n", c->instructions, c->skipped);

    uint64_t all_bytes = 0;
    for (int w = 0; w < X86LINT_IMM_WIDTHS; ++w) {
        all_bytes += c->bytes[w];
    }
    printf("  immediates by encoded width: imm8 %zu, imm16 %zu, imm32 %zu, "
        "imm64 %zu; %" PRIu64 " bytes, %.2f%% of the %" PRIu64 " bytes "
        "swept\n", c->count[X86LINT_IMM8], c->count[X86LINT_IMM16],
        c->count[X86LINT_IMM32], c->count[X86LINT_IMM64], all_bytes,
        consts_pct(all_bytes, c->swept), c->swept);

    size_t wide = c->count[X86LINT_IMM32] + c->count[X86LINT_IMM64];
    uint64_t wide_bytes = c->bytes[X86LINT_IMM32] + c->bytes[X86LINT_IMM64];
    printf("  wide immediates (imm32 and imm64): %zu carrying %zu distinct "
        "values, %" PRIu64 " bytes (%.2f%%)", wide, c->nvalues, wide_bytes,
        consts_pct(wide_bytes, c->swept));
    if (c->wide_unevidenced != 0) {
        printf(", %zu unevidenced", c->wide_unevidenced);
    }
    printf("\n");
    for (int r = 0; r < CROLE_ROLES; ++r) {
        printf("    %s: %zu (%" PRIu64 " bytes)\n", consts_role_names[r],
            c->role[r], c->role_bytes[r]);
    }
    // The structural cost in the table above: x86 narrows an ALU
    // immediate to a byte but has no such form for MOV, so `mov eax, 1`
    // and `mov qword [rsp+8], 0` pay four bytes for a value that fits one,
    // and TEST is the same above a byte operand.
    size_t no_form = c->fit[FIT_MOV_REG] + c->fit[FIT_MOV_MEM] +
        c->fit[FIT_TEST];
    printf("    imm32 fitting a sign-extended imm8: %zu; MOV carries %zu "
        "(%zu into a register, %zu to memory) and TEST %zu, and neither has "
        "an imm8 form\n", no_form + c->fit[FIT_OTHER],
        c->fit[FIT_MOV_REG] + c->fit[FIT_MOV_MEM], c->fit[FIT_MOV_REG],
        c->fit[FIT_MOV_MEM], c->fit[FIT_TEST]);
    printf("    a one-byte form for them would save %" PRIu64 " bytes "
        "(%.2f%% of the bytes swept); the other %zu are ALU, PUSH and IMUL, "
        "which have one\n", (uint64_t) no_form * 3,
        consts_pct((uint64_t) no_form * 3, c->swept), c->fit[FIT_OTHER]);
    size_t imm64_values = 0;
    for (size_t i = 0; i < c->values_cap; ++i) {
        imm64_values += c->values[i].sites != 0 && c->values[i].imm64 != 0;
    }
    printf("    imm64, which MOVABS alone carries: %zu building %zu distinct "
        "values, %" PRIu64 " bytes (%.2f%%)", c->count[X86LINT_IMM64],
        imm64_values, c->bytes[X86LINT_IMM64],
        consts_pct(c->bytes[X86LINT_IMM64], c->swept));
    if (c->imm64_unevidenced != 0) {
        printf(", %zu unevidenced", c->imm64_unevidenced);
    }
    printf("\n");
    size_t chain_values = 0, chain_both = 0;
    for (size_t i = 0; i < c->values_cap; ++i) {
        const struct consts_value *e = &c->values[i];
        if (e->sites != 0 && e->chain != 0) {
            chain_values++;
            chain_both += e->imm64 != 0;
        }
    }
    printf("    MOV then SHL building a 64-bit value: %zu building %zu "
        "distinct values (%zu also carried as an imm64), %zu adjacent; %"
        PRIu64 " bytes, against %" PRIu64 " as MOVABS\n", c->chains,
        chain_values, chain_both, c->chain_adjacent, c->chain_bytes,
        (uint64_t) c->chains * 10);

    if (c->nfuncs == 0) {
        printf("  repeats within a function: not counted (no function "
            "ranges)\n");
    } else {
        printf("  repeats within a function: %zu in %zu of %zu functions, %"
            PRIu64 " bytes (%.2f%% of the wide-immediate bytes); %zu wide "
            "immediate%s in no function\n", c->repeats,
            c->repeating_functions, c->nfuncs, c->repeat_bytes,
            consts_pct(c->repeat_bytes, wide_bytes), c->outside,
            c->outside == 1 ? "" : "s");
        printf("  how often a function carries a value it repeats: twice "
            "%zu, 3 times %zu, 4 times %zu, 5 or more times %zu\n",
            c->carried[0], c->carried[1], c->carried[2], c->carried[3]);
    }
    if (c->oom) {
        printf("  (a table failed to grow, so the values and repeats are "
            "incomplete)\n");
    }
    consts_print_ranking(c, false, verbose);
    if (c->nfuncs != 0) {
        consts_print_ranking(c, true, verbose);
    }
}

// ==== the offset census ==============================================
//
// See the block comment on x86lint_offsets in the header for what is
// counted, what an epoch is, and what the two bias bounds assume.

#define OFFS_GPRS 32
#define OFFS_TOP 20
#define OFFS_SAMPLES 3

// Where a displacement beyond a disp8 falls.
enum offs_range {
    ORANGE_NEGATIVE,    // -129 and below
    ORANGE_128,         // 128-255
    ORANGE_256,         // 256-511
    ORANGE_512,         // 512-4095
    ORANGE_4096,        // 4096 and above
    ORANGE_RANGES,
};

struct offs_value {
    int64_t value;
    size_t sites;               // 0 marks a free slot
    uint64_t at[OFFS_SAMPLES];  // its first sites
};

// The displacements one register's current value has been addressed with.
struct offs_epoch {
    int64_t *disp;
    size_t n;
    size_t cap;
    bool dirty;     // read other than as a base: the basic-block bound refuses
};

struct offs_bound {
    uint64_t bytes;
    size_t epochs;
    size_t leas;
    size_t shortened;
};

struct x86lint_offsets {
    size_t instructions;
    size_t skipped;
    uint64_t swept;

    size_t count[X86LINT_DISP_WIDTHS];
    size_t excluded[X86LINT_OFFSET_EXCLUDED];
    size_t beyond;
    size_t beyond_unevidenced;
    size_t range[ORANGE_RANGES];
    size_t by_base[OFFS_GPRS];

    struct offs_value *values;  // kept under half full
    size_t nvalues;
    size_t values_cap;          // a power of two, or 0
    bool oom;                   // the table or an epoch failed to grow

    struct offs_epoch epoch[X86LINT_BIASES][OFFS_GPRS];
    struct offs_bound bound[X86LINT_BIASES];

    const x86lint_evidence_range *evidence;
    size_t nevidence;
};

x86lint_offsets *x86lint_offsets_create(void)
{
    return calloc(1, sizeof(x86lint_offsets));
}

void x86lint_offsets_destroy(x86lint_offsets *o)
{
    if (o == NULL) {
        return;
    }
    for (int t = 0; t < X86LINT_BIASES; ++t) {
        for (int r = 0; r < OFFS_GPRS; ++r) {
            free(o->epoch[t][r].disp);
        }
    }
    free(o->values);
    free(o);
}

void x86lint_offsets_set_evidence(x86lint_offsets *o,
                                  const x86lint_evidence_range *ranges,
                                  size_t count)
{
    if (o == NULL) {
        return;
    }
    o->evidence = ranges;
    o->nevidence = count;
}

size_t x86lint_offsets_instructions(const x86lint_offsets *o)
{
    return o == NULL ? 0 : o->instructions;
}

size_t x86lint_offsets_skipped(const x86lint_offsets *o)
{
    return o == NULL ? 0 : o->skipped;
}

size_t x86lint_offsets_count(const x86lint_offsets *o,
                             enum x86lint_disp_width width)
{
    if (o == NULL || width >= X86LINT_DISP_WIDTHS) {
        return 0;
    }
    return o->count[width];
}

size_t x86lint_offsets_excluded(const x86lint_offsets *o,
                                enum x86lint_offset_excluded kind)
{
    if (o == NULL || kind >= X86LINT_OFFSET_EXCLUDED) {
        return 0;
    }
    return o->excluded[kind];
}

size_t x86lint_offsets_beyond(const x86lint_offsets *o, size_t *values)
{
    *values = 0;
    if (o == NULL) {
        return 0;
    }
    *values = o->nvalues;
    return o->beyond;
}

uint64_t x86lint_offsets_bias(const x86lint_offsets *o,
                              enum x86lint_offset_bias bias, size_t *epochs,
                              size_t *leas, size_t *shortened)
{
    *epochs = 0;
    *leas = 0;
    *shortened = 0;
    if (o == NULL || bias >= X86LINT_BIASES) {
        return 0;
    }
    *epochs = o->bound[bias].epochs;
    *leas = o->bound[bias].leas;
    *shortened = o->bound[bias].shortened;
    return o->bound[bias].bytes;
}

static struct offs_value *offs_value_slot(struct offs_value *table, size_t cap,
                                          int64_t value)
{
    size_t j = consts_hash((uint64_t) value, false) & (cap - 1);
    for (;;) {
        struct offs_value *e = &table[j];
        if (e->sites == 0 || e->value == value) {
            return e;
        }
        j = (j + 1) & (cap - 1);
    }
}

static bool offs_values_grow(x86lint_offsets *o)
{
    size_t cap = o->values_cap == 0 ? 1024 : o->values_cap * 2;
    struct offs_value *table = calloc(cap, sizeof(*table));
    if (table == NULL) {
        return false;
    }
    for (size_t i = 0; i < o->values_cap; ++i) {
        if (o->values[i].sites != 0) {
            *offs_value_slot(table, cap, o->values[i].value) = o->values[i];
        }
    }
    free(o->values);
    o->values = table;
    o->values_cap = cap;
    return true;
}

size_t x86lint_offsets_lookup(const x86lint_offsets *o, int64_t value)
{
    if (o == NULL || o->values_cap == 0) {
        return 0;
    }
    return offs_value_slot(o->values, o->values_cap, value)->sites;
}

// The general register numbered as encoded (RAX 0 ... R31 31), or -1.
static int offs_gpr(xed_reg_enum_t r)
{
    if (r == XED_REG_INVALID || xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return -1;
    }
    xed_reg_enum_t big = xed_get_largest_enclosing_register(r);
    if (big < XED_REG_RAX || big > XED_REG_R31) {
        return -1;
    }
    return (int) (big - XED_REG_RAX);
}

// Displacement bytes for `d` off base register `base`: R13 (like RBP) has
// no form without one.
static unsigned offs_disp_bytes(int64_t d, int base)
{
    if (d == 0 && base != 13) {
        return 0;
    }
    return d >= INT8_MIN && d <= INT8_MAX ? 1 : 4;
}

// `lea r64, [r64 + b]`: REX.W, opcode, ModRM and the displacement.
static unsigned offs_lea_bytes(int64_t b)
{
    return b >= INT8_MIN && b <= INT8_MAX ? 4 : 7;
}

static int offs_cmp(const void *a, const void *b)
{
    int64_t x = *(const int64_t *) a, y = *(const int64_t *) b;
    return (x > y) - (x < y);
}

// The first index of sorted `d` holding a value >= v.
static size_t offs_lower(const int64_t *d, size_t n, int64_t v)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (d[mid] < v) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

// Displacements of sorted `d` in [lo, hi].
static size_t offs_between(const int64_t *d, size_t n, int64_t lo, int64_t hi)
{
    return lo > hi ? 0 : offs_lower(d, n, hi + 1) - offs_lower(d, n, lo);
}

static void offs_access(x86lint_offsets *o, int reg, int64_t d)
{
    for (int t = 0; t < X86LINT_BIASES; ++t) {
        struct offs_epoch *e = &o->epoch[t][reg];
        if (e->n == e->cap) {
            size_t cap = e->cap == 0 ? 16 : e->cap * 2;
            int64_t *grown = realloc(e->disp, cap * sizeof(*grown));
            if (grown == NULL) {
                // Too long an epoch to keep: it is forgotten, which only
                // costs the bounds a gain.
                o->oom = true;
                e->n = 0;
                e->dirty = true;
                continue;
            }
            e->disp = grown;
            e->cap = cap;
        }
        e->disp[e->n++] = d;
    }
}

static void offs_dirty(x86lint_offsets *o, int reg)
{
    if (reg >= 0) {
        for (int t = 0; t < X86LINT_BIASES; ++t) {
            o->epoch[t][reg].dirty = true;
        }
    }
}

// Close register `reg`'s epoch under bound `t`, crediting the best bias. A
// `killed` epoch ends in a write that reads nothing of the old value, so the
// basic-block bound need not restore it.
static void offs_end(x86lint_offsets *o, int t, int reg, bool killed)
{
    struct offs_epoch *e = &o->epoch[t][reg];
    size_t n = e->n;
    bool dirty = e->dirty;
    e->n = 0;
    e->dirty = false;
    // One access never pays for a LEA: three bytes saved at most, or four
    // when B lands on it exactly, against a LEA of four or seven.
    if (n < 2 || (t == X86LINT_BIAS_BLOCK && dirty)) {
        return;
    }
    int64_t *d = e->disp;
    qsort(d, n, sizeof(*d), offs_cmp);
    if (d[0] >= INT8_MIN && d[n - 1] <= INT8_MAX) {
        return;
    }
    bool restore = t == X86LINT_BIAS_BLOCK && !killed;
    uint64_t cur = 0;
    for (size_t i = 0; i < n; ++i) {
        cur += offs_disp_bytes(d[i], reg);
    }
    // The bytes after a bias of b are 4n - 3W - Z, with W the displacements
    // in b-128..b+127 and Z those equal to b. W is greatest with the window
    // flush against a displacement at one end, Z needs b on one, and the
    // LEA is cheapest at the ends of the disp8 range; those are all the
    // candidates there are.
    int64_t best = 0, best_b = 0;
    size_t best_w = 0;
    for (size_t i = 0; i < 3 * n + 2; ++i) {
        int64_t b = i == 3 * n ? INT8_MAX
            : i == 3 * n + 1 ? INT8_MIN
            : i % 3 == 0 ? d[i / 3] + 128
            : i % 3 == 1 ? d[i / 3] - 127 : d[i / 3];
        if (b == 0 || b > INT32_MAX || b < INT32_MIN) {
            continue;
        }
        size_t w = offs_between(d, n, b - 128, b + 127);
        size_t z = reg == 13 ? 0 : offs_between(d, n, b, b);
        uint64_t after = 4 * (uint64_t) n - 3 * (uint64_t) w - z;
        int64_t gain = (int64_t) cur - (int64_t) after -
            offs_lea_bytes(b) - (restore ? offs_lea_bytes(-b) : 0);
        if (gain > best) {
            best = gain;
            best_b = b;
            best_w = w;
        }
    }
    if (best <= 0) {
        return;
    }
    struct offs_bound *bd = &o->bound[t];
    bd->bytes += (uint64_t) best;
    bd->epochs++;
    bd->leas += restore ? 2 : 1;
    // The window's sites less those that were short already.
    int64_t lo = best_b - 128 > INT8_MIN ? best_b - 128 : INT8_MIN;
    int64_t hi = best_b + 127 < INT8_MAX ? best_b + 127 : INT8_MAX;
    bd->shortened += best_w - offs_between(d, n, lo, hi);
}

static void offs_end_all(x86lint_offsets *o, int t, bool killed)
{
    for (int r = 0; r < OFFS_GPRS; ++r) {
        offs_end(o, t, r, killed);
    }
}

static void offs_end_everything(x86lint_offsets *o)
{
    for (int t = 0; t < X86LINT_BIASES; ++t) {
        offs_end_all(o, t, false);
    }
}

static void offs_tally(x86lint_offsets *o, int reg, int64_t d,
                       unsigned width_bits, uint64_t at)
{
    o->count[width_bits == 0 ? X86LINT_DISP_NONE
             : width_bits == 8 ? X86LINT_DISP8 : X86LINT_DISP32]++;
    offs_access(o, reg, d);
    if (width_bits != 32 || (d >= INT8_MIN && d <= INT8_MAX)) {
        return;
    }
    o->beyond++;
    o->by_base[reg]++;
    o->beyond_unevidenced += o->nevidence != 0 &&
        !ranges_contain(o->evidence, o->nevidence, at);
    o->range[d < 0 ? ORANGE_NEGATIVE : d < 256 ? ORANGE_128
             : d < 512 ? ORANGE_256 : d < 4096 ? ORANGE_512 : ORANGE_4096]++;
    if (o->oom) {
        return;
    }
    if (o->nvalues * 2 >= o->values_cap && !offs_values_grow(o)) {
        o->oom = true;
        return;
    }
    struct offs_value *e = offs_value_slot(o->values, o->values_cap, d);
    if (e->sites == 0) {
        e->value = d;
        o->nvalues++;
    }
    if (e->sites < OFFS_SAMPLES) {
        e->at[e->sites] = at;
    }
    e->sites++;
}

// The SysV registers: arguments, and those a call does not preserve.
static bool offs_arg(int r)
{
    return r == 7 || r == 6 || r == 2 || r == 1 || r == 8 || r == 9;
}

static bool offs_caller_saved(int r)
{
    return r == 0 || r == 1 || r == 2 || r == 6 || r == 7 ||
        (r >= 8 && r <= 11) || r >= 16;
}

// Whether memory operand `m` is encoded rather than implied: PUSH, POP,
// CALL and RET address the stack and the string instructions RSI and RDI
// with no displacement to choose.
static bool offs_mem_encoded(const xed_decoded_inst_t *xedd, int m)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if ((m == 0 && (name == XED_OPERAND_MEM0 ||
                        name == XED_OPERAND_AGEN)) ||
            (m == 1 && name == XED_OPERAND_MEM1)) {
            return xed_operand_operand_visibility(op) != XED_OPVIS_SUPPRESSED;
        }
    }
    return false;
}

static void offs_step(x86lint_offsets *o, const xed_decoded_inst_t *xedd,
                      uint64_t at)
{
    int nmem = xed_decoded_inst_number_of_memory_operands(xedd);
    bool evex = xed3_operand_get_vexvalid(xedd) == 2;
    for (int m = 0; m < nmem; ++m) {
        if (!offs_mem_encoded(xedd, m)) {
            // Its registers are read all the same (MOVS reads RSI).
            offs_dirty(o, offs_gpr(xed_decoded_inst_get_base_reg(xedd,
                (unsigned) m)));
            continue;
        }
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, (unsigned) m);
        xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(xedd, (unsigned) m);
        int b = offs_gpr(base);
        int x = offs_gpr(xed_decoded_inst_get_index_reg(xedd, (unsigned) m));
        offs_dirty(o, x);
        enum x86lint_offset_excluded why = X86LINT_OFFSET_EXCLUDED;
        if (base == XED_REG_RIP || base == XED_REG_EIP) {
            why = X86LINT_OFFSET_RIP;
        } else if (b < 0) {
            why = X86LINT_OFFSET_NO_BASE;
        } else if (xed_get_register_width_bits64(base) != 64) {
            why = X86LINT_OFFSET_ADDR32;
        } else if (seg == XED_REG_FS || seg == XED_REG_GS) {
            why = X86LINT_OFFSET_SEGMENT;
        } else if (b == 4 || b == 5) {
            why = X86LINT_OFFSET_FRAME;
        } else if (evex) {
            why = X86LINT_OFFSET_EVEX;
        }
        if (why != X86LINT_OFFSET_EXCLUDED) {
            o->excluded[why]++;
            offs_dirty(o, b);
            continue;
        }
        if (x == b) {
            offs_dirty(o, b);
        }
        offs_tally(o, b, xed_decoded_inst_get_memory_displacement(xedd,
                (unsigned) m),
            xed_decoded_inst_get_memory_displacement_width_bits(xedd,
                (unsigned) m), at);
    }

    // Register operands, shown or not: a read is a use other than as a
    // base, and a write ends the value. A write of 32 or 64 bits that reads
    // nothing of the register replaces it whole; anything else modifies it.
    bool read[OFFS_GPRS] = {false}, full[OFFS_GPRS] = {false},
        part[OFFS_GPRS] = {false};
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        xed_reg_enum_t reg = xed_decoded_inst_get_reg(xedd, name);
        int r = offs_gpr(reg);
        if (r < 0) {
            continue;
        }
        if (xed_operand_read(op)) {
            read[r] = true;
        }
        if (xed_operand_written(op)) {
            if (xed_get_register_width_bits64(reg) >= 32 &&
                !xed_operand_conditional_write(op)) {
                full[r] = true;
            } else {
                part[r] = true;
            }
        }
    }
    for (int r = 0; r < OFFS_GPRS; ++r) {
        if (read[r]) {
            offs_dirty(o, r);
        }
        if (full[r] || part[r]) {
            bool killed = full[r] && !part[r] && !read[r];
            for (int t = 0; t < X86LINT_BIASES; ++t) {
                offs_end(o, t, r, killed);
            }
        }
    }

    switch (xed_decoded_inst_get_category(xedd)) {
    case XED_CATEGORY_CALL:
        // The callee reads the arguments; the call ends what it clobbers.
        for (int r = 0; r < OFFS_GPRS; ++r) {
            if (offs_arg(r)) {
                offs_dirty(o, r);
            }
            if (offs_caller_saved(r)) {
                for (int t = 0; t < X86LINT_BIASES; ++t) {
                    offs_end(o, t, r, true);
                }
            }
        }
        break;
    case XED_CATEGORY_RET:
        // RAX and RDX may be returned and the callee-saved registers are
        // the caller's, so those are restored; the rest are dead.
        for (int r = 0; r < OFFS_GPRS; ++r) {
            bool dead = offs_caller_saved(r) && r != 0 && r != 2;
            for (int t = 0; t < X86LINT_BIASES; ++t) {
                offs_end(o, t, r, dead);
            }
        }
        break;
    case XED_CATEGORY_UNCOND_BR:
        offs_end_everything(o);
        break;
    case XED_CATEGORY_COND_BR:
        offs_end_all(o, X86LINT_BIAS_BLOCK, false);
        break;
    case XED_CATEGORY_INTERRUPT:
    case XED_CATEGORY_SYSCALL:
    case XED_CATEGORY_SYSRET:
        // The kernel reads registers XED does not list.
        for (int r = 0; r < OFFS_GPRS; ++r) {
            offs_dirty(o, r);
        }
        offs_end_everything(o);
        break;
    default:
        break;
    }
}

void x86lint_offsets_scan(x86lint_offsets *o, const uint8_t *inst,
                          size_t len, uint64_t vaddr)
{
    if (o == NULL) {
        return;
    }
    o->swept += len;
    // NULL on allocation failure, which branch_target_in reads as every
    // offset targeted: every epoch one instruction long, so no bias.
    uint8_t *backward = NULL;
    uint8_t *targets = collect_branch_targets(inst, len, &backward, NULL);
    free(backward);
    for (size_t i = 0; i < len; ) {
        if (branch_target_in(targets, i, i + 1)) {
            offs_end_everything(o);
        }
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            for (int r = 0; r < OFFS_GPRS; ++r) {
                offs_dirty(o, r);
            }
            offs_end_everything(o);
            ++i;
            ++o->skipped;
            continue;
        }
        o->instructions++;
        xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&xedd);
        if (iclass < XED_ICLASS_NOP || iclass > XED_ICLASS_NOP9) {
            offs_step(o, &xedd, vaddr + i);
        }
        i += xed_decoded_inst_get_length(&xedd);
    }
    free(targets);
    offs_end_everything(o);
}

static void offs_print_value(int64_t v)
{
    if (v < 0) {
        printf("-0x%" PRIx64, (uint64_t) 0 - (uint64_t) v);
    } else {
        printf("0x%" PRIx64, (uint64_t) v);
    }
}

static int offs_cmp_sites_desc(const void *a, const void *b)
{
    size_t x = *(const size_t *) a, y = *(const size_t *) b;
    return (x < y) - (x > y);
}

static const char *const offs_gpr_names[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
};

void x86lint_offsets_print(const x86lint_offsets *o, bool verbose)
{
    if (o == NULL) {
        return;
    }
    printf("offset census: %zu instructions, %zu undecodable bytes "
        "skipped\n", o->instructions, o->skipped);
    size_t counted = o->count[X86LINT_DISP_NONE] + o->count[X86LINT_DISP8] +
        o->count[X86LINT_DISP32];
    printf("  memory operands based on a general register: %zu; "
        "displacement none %zu, disp8 %zu, disp32 %zu\n", counted,
        o->count[X86LINT_DISP_NONE], o->count[X86LINT_DISP8],
        o->count[X86LINT_DISP32]);
    printf("  not counted: RSP or RBP base %zu, RIP-relative %zu, no base "
        "%zu, FS or GS %zu, 32-bit addressing %zu, EVEX %zu\n",
        o->excluded[X86LINT_OFFSET_FRAME], o->excluded[X86LINT_OFFSET_RIP],
        o->excluded[X86LINT_OFFSET_NO_BASE],
        o->excluded[X86LINT_OFFSET_SEGMENT],
        o->excluded[X86LINT_OFFSET_ADDR32], o->excluded[X86LINT_OFFSET_EVEX]);
    uint64_t over = 3 * (uint64_t) o->beyond;
    printf("  disp32 beyond a disp8: %zu sites carrying %zu distinct values, "
        "%" PRIu64 " bytes over a disp8 (%.2f%% of the %" PRIu64 " bytes "
        "swept)", o->beyond, o->nvalues, over, consts_pct(over, o->swept),
        o->swept);
    if (o->beyond_unevidenced != 0) {
        printf(", %zu unevidenced", o->beyond_unevidenced);
    }
    printf("\n");
    printf("    by value: -129 and below %zu, 128-255 %zu, 256-511 %zu, "
        "512-4095 %zu, 4096 and above %zu\n", o->range[ORANGE_NEGATIVE],
        o->range[ORANGE_128], o->range[ORANGE_256], o->range[ORANGE_512],
        o->range[ORANGE_4096]);
    if (o->beyond != 0) {
        printf("    by base register:");
        const char *sep = " ";
        for (int r = 0; r < OFFS_GPRS; ++r) {
            if (o->by_base[r] == 0) {
                continue;
            }
            if (r < 16) {
                printf("%s%s %zu", sep, offs_gpr_names[r], o->by_base[r]);
            } else {
                printf("%sr%d %zu", sep, r, o->by_base[r]);
            }
            sep = ", ";
        }
        printf("\n");
    }

    // How concentrated the values are: a few hot offsets is a layout to
    // change, thousands of cold ones is the instruction set's cost.
    size_t *sites = o->nvalues == 0 ? NULL
        : malloc(o->nvalues * sizeof(*sites));
    if (sites != NULL) {
        size_t k = 0;
        for (size_t i = 0; i < o->values_cap; ++i) {
            if (o->values[i].sites != 0) {
                sites[k++] = o->values[i].sites;
            }
        }
        qsort(sites, k, sizeof(*sites), offs_cmp_sites_desc);
        size_t top20 = 0, top100 = 0;
        for (size_t i = 0; i < k && i < 100; ++i) {
            top100 += sites[i];
            if (i < 20) {
                top20 += sites[i];
            }
        }
        printf("    the 20 most frequent values carry %.2f%% of the sites, "
            "the 100 most frequent %.2f%%\n", consts_pct(top20, o->beyond),
            consts_pct(top100, o->beyond));
        free(sites);
    }

    printf("  pointer bias, the base register pointed B bytes in so that "
        "offsets B-128..B+127 take a disp8:\n");
    static const char *const bound_names[X86LINT_BIASES] = {
        "within an extended block, other uses ignored",
        "within a basic block, base use only, restored at its end",
    };
    for (int t = 0; t < X86LINT_BIASES; ++t) {
        const struct offs_bound *bd = &o->bound[t];
        printf("    %s: %" PRIu64 " bytes (%.2f%%), %zu sites shortened in "
            "%zu epochs, %zu LEAs\n", bound_names[t], bd->bytes,
            consts_pct(bd->bytes, o->swept), bd->shortened, bd->epochs,
            bd->leas);
    }
    if (o->oom) {
        printf("  (a table failed to grow, so the values and bounds are "
            "incomplete)\n");
    }

    if (o->nvalues == 0) {
        return;
    }
    size_t top[OFFS_TOP];
    size_t ntop = 0;
    for (size_t i = 0; i < o->values_cap; ++i) {
        const struct offs_value *e = &o->values[i];
        if (e->sites == 0) {
            continue;
        }
        size_t at = ntop;
        while (at > 0) {
            const struct offs_value *p = &o->values[top[at - 1]];
            if (e->sites > p->sites ||
                (e->sites == p->sites && e->value < p->value)) {
                at--;
            } else {
                break;
            }
        }
        if (at == OFFS_TOP) {
            continue;
        }
        if (ntop < OFFS_TOP) {
            ntop++;
        }
        memmove(&top[at + 1], &top[at], (ntop - 1 - at) * sizeof(top[0]));
        top[at] = i;
    }
    printf("  most sites at one displacement:\n");
    printf("    %9s %9s  %s\n", "sites", "bytes", "value");
    for (size_t i = 0; i < ntop; ++i) {
        const struct offs_value *e = &o->values[top[i]];
        printf("    %9zu %9" PRIu64 "  ", e->sites, 3 * (uint64_t) e->sites);
        offs_print_value(e->value);
        if (verbose) {
            printf("  at");
            consts_print_sites(e->at, e->sites < OFFS_SAMPLES
                ? e->sites : OFFS_SAMPLES, e->sites);
        }
        printf("\n");
    }
    if (o->nvalues > ntop) {
        printf("    (%zu more distinct values)\n", o->nvalues - ntop);
    }
}

// ==== the inlining census ============================================
//
// See the block comment on x86lint_inline in the header for what is placed
// and what a body is. One table, indexed like the installed function ranges:
// what each function received (calls to its start, tail jumps to it, calls
// from inside itself) and what its own bytes showed (a leading ENDBR64, a
// trailing RET), from which its body size follows.

#define INLINE_TOP 20
#define INLINE_SAMPLES 3

struct inline_callee {
    size_t calls;               // direct calls to its start
    size_t tail_jumps;          // jumps to its start from another function
    size_t self_calls;          // of the calls, those from inside itself
    uint64_t at[INLINE_SAMPLES];    // the first call sites
    bool endbr;                 // begins with ENDBR64
    bool frame_push;            // PUSH RBP first (after any ENDBR64) ...
    bool frame_mov;             // ... then MOV RBP, RSP
    bool frame_pop;             // POP RBP right before the final RET or JMP
    bool ret;                   // its last instruction is RET
    bool tail;                  // its last instruction is JMP: a forwarder
};

struct x86lint_inline {
    size_t instructions;
    size_t skipped;
    uint64_t swept;             // bytes handed to the scan

    size_t direct[X86LINT_CALL_KINDS];
    size_t direct_unevidenced;
    size_t indirect;
    size_t tail[X86LINT_CALL_KINDS];
    size_t fragment_jumps;      // jumps to a .cold fragment's start

    struct inline_callee *callee;   // one per installed function, or NULL
    bool oom;                   // the table could not be allocated

    // The previous instruction swept, for the frame-pointer frame: its
    // function, where it ended, and whether it was PUSH RBP or POP RBP.
    size_t prev_fn;
    uint64_t prev_end;
    bool prev_push_rbp;
    bool prev_pop_rbp;

    const x86lint_evidence_range *evidence;
    size_t nevidence;
    const x86lint_func_range *funcs;
    size_t nfuncs;
    const x86lint_evidence_range *stubs;
    size_t nstubs;
    const uint64_t *exported;
    size_t nexported;
};

x86lint_inline *x86lint_inline_create(void)
{
    x86lint_inline *c = calloc(1, sizeof(*c));
    if (c != NULL) {
        c->prev_fn = SIZE_MAX;
    }
    return c;
}

void x86lint_inline_destroy(x86lint_inline *c)
{
    if (c == NULL) {
        return;
    }
    free(c->callee);
    free(c);
}

void x86lint_inline_set_evidence(x86lint_inline *c,
                                 const x86lint_evidence_range *ranges,
                                 size_t count)
{
    if (c == NULL) {
        return;
    }
    c->evidence = ranges;
    c->nevidence = count;
}

void x86lint_inline_set_functions(x86lint_inline *c,
                                  const x86lint_func_range *funcs,
                                  size_t count)
{
    if (c == NULL) {
        return;
    }
    free(c->callee);
    c->callee = NULL;
    c->funcs = funcs;
    c->nfuncs = funcs == NULL ? 0 : count;
    c->oom = false;
    if (c->nfuncs != 0) {
        c->callee = calloc(c->nfuncs, sizeof(*c->callee));
        if (c->callee == NULL) {
            c->oom = true;
            c->nfuncs = 0;
        }
    }
}

void x86lint_inline_set_stubs(x86lint_inline *c,
                              const x86lint_evidence_range *ranges,
                              size_t count)
{
    if (c == NULL) {
        return;
    }
    c->stubs = ranges;
    c->nstubs = count;
}

void x86lint_inline_set_exported(x86lint_inline *c, const uint64_t *starts,
                                 size_t count)
{
    if (c == NULL) {
        return;
    }
    c->exported = starts;
    c->nexported = starts == NULL ? 0 : count;
}

size_t x86lint_inline_instructions(const x86lint_inline *c)
{
    return c == NULL ? 0 : c->instructions;
}

size_t x86lint_inline_skipped(const x86lint_inline *c)
{
    return c == NULL ? 0 : c->skipped;
}

size_t x86lint_inline_calls(const x86lint_inline *c,
                            enum x86lint_call_kind kind)
{
    return c == NULL || kind >= X86LINT_CALL_KINDS ? 0 : c->direct[kind];
}

size_t x86lint_inline_indirect_calls(const x86lint_inline *c)
{
    return c == NULL ? 0 : c->indirect;
}

size_t x86lint_inline_tail_jumps(const x86lint_inline *c,
                                 enum x86lint_call_kind kind)
{
    return c == NULL || kind >= X86LINT_CALL_KINDS ? 0 : c->tail[kind];
}

// A hot/cold-split fragment: part of its function, not a function.
static bool inline_is_fragment(const char *name)
{
    return name != NULL && strstr(name, ".cold") != NULL;
}

static bool inline_is_exported(const x86lint_inline *c, uint64_t start)
{
    size_t lo = 0;
    size_t hi = c->nexported;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (c->exported[mid] < start) {
            lo = mid + 1;
        } else if (c->exported[mid] > start) {
            hi = mid;
        } else {
            return true;
        }
    }
    return false;
}

// The function's size less the ENDBR64, frame-pointer frame and RET its
// sweep noticed. The frame counts only whole: PUSH and MOV together, and
// the POP only under them.
static uint64_t inline_body(const x86lint_inline *c, size_t i)
{
    const struct inline_callee *e = &c->callee[i];
    uint64_t size = c->funcs[i].end - c->funcs[i].start;
    bool frame = e->frame_push && e->frame_mov;
    uint64_t trim = (e->endbr ? 4 : 0) + (frame ? 4 : 0) +
        (frame && e->frame_pop ? 1 : 0) + (e->ret ? 1 : 0);
    return size > trim ? size - trim : 0;
}

static void inline_tally(x86lint_inline *c, const xed_decoded_inst_t *xedd,
                         uint64_t at)
{
    unsigned len = xed_decoded_inst_get_length(xedd);
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    xed_reg_enum_t reg0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t reg1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    size_t fn = func_range_at(c->funcs, c->nfuncs, at);
    if (fn != c->nfuncs) {
        struct inline_callee *e = &c->callee[fn];
        uint64_t start = c->funcs[fn].start;
        // Follows the previous instruction swept, in the same function.
        bool contiguous = fn == c->prev_fn && at == c->prev_end;
        if (at == start && iclass == XED_ICLASS_ENDBR64) {
            e->endbr = true;
        }
        if ((at == start || (e->endbr && at == start + 4)) &&
            iclass == XED_ICLASS_PUSH && reg0 == XED_REG_RBP) {
            e->frame_push = true;
        }
        if (contiguous && c->prev_push_rbp && iclass == XED_ICLASS_MOV &&
            reg0 == XED_REG_RBP && reg1 == XED_REG_RSP) {
            e->frame_mov = true;
        }
        if (at + len == c->funcs[fn].end) {
            if (iclass == XED_ICLASS_RET_NEAR) {
                e->ret = true;
            } else if (iclass == XED_ICLASS_JMP) {
                e->tail = true;
            }
            if ((e->ret || e->tail) && contiguous && c->prev_pop_rbp) {
                e->frame_pop = true;
            }
        }
    }
    c->prev_fn = fn;
    c->prev_end = at + len;
    c->prev_push_rbp = iclass == XED_ICLASS_PUSH && reg0 == XED_REG_RBP;
    c->prev_pop_rbp = iclass == XED_ICLASS_POP && reg0 == XED_REG_RBP;
    if (iclass != XED_ICLASS_CALL_NEAR && iclass != XED_ICLASS_JMP) {
        return;
    }
    bool call = iclass == XED_ICLASS_CALL_NEAR;
    if (xed_decoded_inst_get_branch_displacement_width_bits(xedd) == 0) {
        // Through a register or memory: a PLT stub's own jump, a vtable
        // call, a jump table. Nothing to place.
        if (call) {
            c->indirect++;
        }
        return;
    }
    uint64_t target = at + len +
        (uint64_t) xed_decoded_inst_get_branch_displacement(xedd);
    enum x86lint_call_kind kind;
    size_t t = c->nfuncs;
    if (ranges_contain(c->stubs, c->nstubs, target)) {
        kind = X86LINT_CALL_STUB;
    } else {
        t = func_range_at(c->funcs, c->nfuncs, target);
        if (t == c->nfuncs) {
            kind = X86LINT_CALL_UNPLACED;
        } else if (c->funcs[t].start != target) {
            kind = X86LINT_CALL_INSIDE;
        } else {
            kind = X86LINT_CALL_FUNCTION;
        }
    }
    if (call) {
        c->direct[kind]++;
        if (c->nevidence != 0 &&
            !ranges_contain(c->evidence, c->nevidence, at)) {
            c->direct_unevidenced++;
        }
        if (kind == X86LINT_CALL_FUNCTION) {
            struct inline_callee *e = &c->callee[t];
            if (e->calls < INLINE_SAMPLES) {
                e->at[e->calls] = at;
            }
            e->calls++;
            if (t == fn) {
                e->self_calls++;
            }
        }
        return;
    }
    // A jump is a tail call when it leaves its function for another's
    // start or for a stub. A jump within its function, into the middle of
    // another, or to its own start (a loop) is ordinary control flow; a
    // jump to a .cold fragment's start is its function continuing.
    if (kind == X86LINT_CALL_STUB) {
        c->tail[kind]++;
    } else if (kind == X86LINT_CALL_FUNCTION && t != fn) {
        if (inline_is_fragment(c->funcs[t].name)) {
            c->fragment_jumps++;
        } else {
            c->tail[kind]++;
            c->callee[t].tail_jumps++;
        }
    }
}

void x86lint_inline_scan(x86lint_inline *c, const uint8_t *inst, size_t len,
                         uint64_t vaddr)
{
    if (c == NULL) {
        return;
    }
    c->swept += len;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++c->skipped;
            continue;
        }
        inline_tally(c, &xedd, vaddr + i);
        c->instructions++;
        i += xed_decoded_inst_get_length(&xedd);
    }
}

size_t x86lint_inline_tiny_calls(const x86lint_inline *c, size_t *functions,
                                 size_t *exported, size_t *recursive)
{
    size_t calls = 0;
    size_t nfunctions = 0;
    size_t nexported = 0;
    size_t nrecursive = 0;
    for (size_t i = 0; c != NULL && i < c->nfuncs; ++i) {
        const struct inline_callee *e = &c->callee[i];
        if (e->calls == 0 || inline_body(c, i) > X86LINT_INLINE_TINY) {
            continue;
        }
        calls += e->calls;
        nfunctions++;
        nexported += inline_is_exported(c, c->funcs[i].start);
        nrecursive += e->self_calls != 0;
    }
    if (functions != NULL) {
        *functions = nfunctions;
    }
    if (exported != NULL) {
        *exported = nexported;
    }
    if (recursive != NULL) {
        *recursive = nrecursive;
    }
    return calls;
}

bool x86lint_inline_lookup(const x86lint_inline *c, uint64_t start,
                           size_t *calls, size_t *tail_jumps, uint64_t *body,
                           bool *recursive, bool *forwarder)
{
    *calls = 0;
    *tail_jumps = 0;
    *body = 0;
    *recursive = false;
    *forwarder = false;
    if (c == NULL) {
        return false;
    }
    size_t i = func_range_at(c->funcs, c->nfuncs, start);
    if (i == c->nfuncs || c->funcs[i].start != start) {
        return false;
    }
    *calls = c->callee[i].calls;
    *tail_jumps = c->callee[i].tail_jumps;
    *body = inline_body(c, i);
    *recursive = c->callee[i].self_calls != 0;
    *forwarder = c->callee[i].tail;
    return true;
}

static double inline_pct(uint64_t n, uint64_t d)
{
    return d == 0 ? 0.0 : 100.0 * (double) n / (double) d;
}

// Callee size bins, by body bytes: 0, 1-8, 9-16, 17-32, ..., 257 and up.
#define INLINE_BINS 8

static size_t inline_bin(uint64_t body)
{
    if (body == 0) {
        return 0;
    }
    size_t bin = 1;
    for (uint64_t top = 8; body > top && bin < INLINE_BINS - 1; top *= 2) {
        bin++;
    }
    return bin;
}

// A tiny callee in the ranking: most called first, then by address.
struct inline_rank {
    size_t calls;
    uint64_t start;
    size_t index;
};

static int inline_rank_cmp(const void *a, const void *b)
{
    const struct inline_rank *ra = a, *rb = b;
    if (ra->calls != rb->calls) {
        return ra->calls > rb->calls ? -1 : 1;
    }
    return ra->start < rb->start ? -1 : ra->start > rb->start;
}

void x86lint_inline_print(const x86lint_inline *c, bool verbose)
{
    if (c == NULL) {
        return;
    }
    printf("inlining census: %zu instructions, %zu undecodable bytes "
        "skipped\n", c->instructions, c->skipped);
    size_t direct = 0;
    for (int k = 0; k < X86LINT_CALL_KINDS; ++k) {
        direct += c->direct[k];
    }
    printf("  calls: %zu direct (call rel32), %zu indirect (through a "
        "register or memory)", direct, c->indirect);
    if (c->direct_unevidenced != 0) {
        printf(", %zu of the direct unevidenced", c->direct_unevidenced);
    }
    printf("\n");
    printf("    direct calls to a function start: %zu; into a function "
        "elsewhere than its start: %zu; to a linker stub (PLT): %zu; to no "
        "sized function: %zu\n", c->direct[X86LINT_CALL_FUNCTION],
        c->direct[X86LINT_CALL_INSIDE], c->direct[X86LINT_CALL_STUB],
        c->direct[X86LINT_CALL_UNPLACED]);
    printf("  tail jumps: %zu to another function's start, %zu to a linker "
        "stub", c->tail[X86LINT_CALL_FUNCTION], c->tail[X86LINT_CALL_STUB]);
    if (c->fragment_jumps != 0) {
        printf("; %zu jumps to a .cold fragment stay with their function",
            c->fragment_jumps);
    }
    printf("\n");
    if (c->oom) {
        printf("  callees: the table could not be allocated, so no call was "
            "placed\n");
        return;
    }
    if (c->nfuncs == 0) {
        printf("  callees: none (no function ranges), so no call was "
            "placed\n");
        return;
    }

    // The callees by body size, the headline, and the ranking, in one
    // pass each over the table.
    size_t bin_functions[INLINE_BINS] = {0};
    size_t bin_calls[INLINE_BINS] = {0};
    size_t bin_tail[INLINE_BINS] = {0};
    size_t tiny_functions = 0;
    size_t tiny_calls = 0;
    size_t tiny_exported = 0;
    size_t tiny_exported_calls = 0;
    size_t tiny_recursive = 0;
    size_t tiny_forwarders = 0;     // ending in a jump, and their calls
    size_t tiny_forwarder_calls = 0;
    size_t tiny_empty = 0;          // a body of 0 bytes, and their calls
    size_t tiny_empty_calls = 0;
    size_t tiny_shrinking = 0;      // calls whose callee's body is under the call
    int64_t delta = 0;              // net bytes of inlining each in place
    struct inline_rank *rank = NULL;
    size_t nrank = 0;
    for (size_t i = 0; i < c->nfuncs; ++i) {
        const struct inline_callee *e = &c->callee[i];
        if (e->calls == 0 && e->tail_jumps == 0) {
            continue;
        }
        uint64_t body = inline_body(c, i);
        size_t bin = inline_bin(body);
        bin_functions[bin]++;
        bin_calls[bin] += e->calls;
        bin_tail[bin] += e->tail_jumps;
        if (e->calls == 0 || body > X86LINT_INLINE_TINY) {
            continue;
        }
        tiny_functions++;
        tiny_calls += e->calls;
        if (inline_is_exported(c, c->funcs[i].start)) {
            tiny_exported++;
            tiny_exported_calls += e->calls;
        }
        tiny_recursive += e->self_calls != 0;
        if (e->tail) {
            tiny_forwarders++;
            tiny_forwarder_calls += e->calls;
        }
        if (body == 0) {
            tiny_empty++;
            tiny_empty_calls += e->calls;
        }
        if (body < 5) {
            tiny_shrinking += e->calls;
        }
        delta += (int64_t) e->calls * ((int64_t) body - 5);
        if (rank != NULL || nrank == 0) {
            struct inline_rank *grown = realloc(rank,
                (nrank + 1) * sizeof(*rank));
            if (grown == NULL) {
                free(rank);
                rank = NULL;
            } else {
                rank = grown;
                rank[nrank].calls = e->calls;
                rank[nrank].start = c->funcs[i].start;
                rank[nrank].index = i;
            }
        }
        nrank++;
    }

    printf("  callees by body bytes (the function's size less a leading "
        "ENDBR64, a frame-pointer frame and a trailing RET):\n");
    printf("    %8s %10s %10s %11s  %s\n", "body", "functions", "calls",
        "tail jumps", "share of direct calls");
    static const char *const bin_names[INLINE_BINS] = {
        "0", "1-8", "9-16", "17-32", "33-64", "65-128", "129-256", "257+",
    };
    for (size_t b = 0; b < INLINE_BINS; ++b) {
        printf("    %8s %10zu %10zu %11zu  %.2f%%\n", bin_names[b],
            bin_functions[b], bin_calls[b], bin_tail[b],
            inline_pct(bin_calls[b], direct));
    }
    printf("  calls to functions of at most %d body bytes: %zu (%.2f%% of "
        "direct calls) to %zu functions\n", X86LINT_INLINE_TINY, tiny_calls,
        inline_pct(tiny_calls, direct), tiny_functions);
    printf("    of the functions: %zu exported in .dynsym (%zu calls), %zu "
        "forwarding with a final jump (%zu calls), %zu empty (%zu calls), "
        "%zu recursive\n", tiny_exported, tiny_exported_calls,
        tiny_forwarders, tiny_forwarder_calls, tiny_empty, tiny_empty_calls,
        tiny_recursive);
    printf("    replacing each call with its callee's body would %s %" PRId64
        " bytes before anything the inliner then simplifies; %zu of the "
        "calls have a body under the call's five bytes\n",
        delta < 0 ? "remove" : "add", delta < 0 ? -delta : delta,
        tiny_shrinking);
    if (nrank == 0) {
        return;
    }
    if (rank == NULL) {
        printf("  (the ranking could not be allocated)\n");
        return;
    }
    qsort(rank, nrank, sizeof(*rank), inline_rank_cmp);
    printf("  the functions of at most %d body bytes most called:\n",
        X86LINT_INLINE_TINY);
    printf("    %8s %6s %5s %5s  %s\n", "calls", "tail", "body", "size",
        "function");
    size_t ntop = nrank < INLINE_TOP ? nrank : INLINE_TOP;
    for (size_t r = 0; r < ntop; ++r) {
        size_t i = rank[r].index;
        const struct inline_callee *e = &c->callee[i];
        printf("    %8zu %6zu %5" PRIu64 " %5" PRIu64 "  ", e->calls,
            e->tail_jumps, inline_body(c, i),
            c->funcs[i].end - c->funcs[i].start);
        if (c->funcs[i].name != NULL) {
            printf("<%s>", c->funcs[i].name);
        } else {
            printf("<0x%" PRIx64 ">", c->funcs[i].start);
        }
        const char *flags[3];
        size_t nflags = 0;
        if (inline_is_exported(c, c->funcs[i].start)) {
            flags[nflags++] = "exported";
        }
        if (e->tail) {
            flags[nflags++] = "forwarder";
        }
        if (e->self_calls != 0) {
            flags[nflags++] = "recursive";
        }
        for (size_t k = 0; k < nflags; ++k) {
            printf("%s%s%s", k == 0 ? " (" : ", ", flags[k],
                k + 1 == nflags ? ")" : "");
        }
        if (verbose) {
            printf("  called at");
            size_t n = e->calls < INLINE_SAMPLES ? e->calls : INLINE_SAMPLES;
            for (size_t s = 0; s < n; ++s) {
                printf("%s 0x%" PRIx64, s == 0 ? "" : ",", e->at[s]);
            }
        }
        printf("\n");
    }
    if (nrank > ntop) {
        printf("    (%zu more functions)\n", nrank - ntop);
    }
    free(rank);
}

// ==== the JCC erratum audit ==========================================
//
// See the block comment on x86lint_jcc in the header for the erratum, why
// this is a verdict rather than a check, and where the expectation comes
// from.

#define JCC_SAMPLES 4

// Witnesses the scan must expect before their absence is evidence of
// anything. Under uniform placement the witness count is Poisson, so eight
// expected puts the chance of seeing none near 3e-4; below that a clean scan
// is a small scan, not a mitigated one. The measured gap either side is
// enormous -- unmitigated binaries land at 1.0 times the expectation and
// gas-mitigated code at 0.0 -- so nothing here is sensitive to the value.
#define JCC_MIN_EXPECTED 8

struct x86lint_jcc {
    size_t count[X86LINT_JCC_KINDS];
    size_t touching[X86LINT_JCC_KINDS];
    // Bytes of Jcc and JMP seen, which is 32 times the expectation for the
    // verdict's scope. Kept as a sum rather than a rate so the expectation
    // stays exact across sections of any size.
    uint64_t scope_bytes;
    size_t instructions;
    size_t skipped;
    // The first few witnesses, so a verdict can be spot-checked in a
    // disassembler: the erratum is about an address, and the address is the
    // whole of what a reader needs to confirm one.
    uint64_t samples[JCC_SAMPLES];
    uint8_t nsamples;
};

x86lint_jcc *x86lint_jcc_create(void)
{
    return calloc(1, sizeof(struct x86lint_jcc));
}

void x86lint_jcc_destroy(x86lint_jcc *jcc)
{
    free(jcc);
}

// Whether an instruction at `addr` of `len` bytes is one the erratum affects:
// its bytes cross a 32-byte boundary, or its last byte IS a boundary's last
// byte. Both assemblers spell the condition that way (gas's manual, and the
// comment on Go's isJump), and for a length under 32 the two cases are
// disjoint -- an instruction that ends at a boundary has not crossed one.
static bool jcc_touches_boundary(uint64_t addr, unsigned len)
{
    uint64_t last = addr + len - 1;
    return (addr >> 5) != (last >> 5) || (last & 31) == 31;
}

// The compare half of a macro-fusible compare+Jcc pair. Intel's optimization
// manual lists CMP, TEST, ADD, SUB, AND, INC and DEC, with further conditions
// on operand shape (an immediate together with a memory operand does not
// fuse) and differences between cores. This approximates it, which is why the
// pair count is reported but never decides the verdict.
static bool jcc_fusible_compare(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_CMP:
    case XED_ICLASS_TEST:
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_AND:
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
        return true;
    default:
        return false;
    }
}

void x86lint_jcc_scan(x86lint_jcc *jcc, const uint8_t *inst, size_t len,
                      uint64_t vaddr)
{
    if (jcc == NULL) {
        return;
    }
    // The previous instruction, for the fused pair: its start address, and
    // whether it was a compare at all. An undecodable byte clears it, since
    // nothing that needs resynchronizing is a fusible pair.
    bool prev_fusible = false;
    uint64_t prev_addr = 0;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++jcc->skipped;
            prev_fusible = false;
            continue;
        }
        unsigned ilen = xed_decoded_inst_get_length(&xedd);
        uint64_t addr = vaddr + i;
        xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&xedd);
        int kind = -1;
        switch (xed_decoded_inst_get_category(&xedd)) {
        case XED_CATEGORY_COND_BR:
            kind = X86LINT_JCC_COND;
            break;
        case XED_CATEGORY_UNCOND_BR:
            kind = X86LINT_JCC_UNCOND;
            break;
        case XED_CATEGORY_CALL:
            kind = X86LINT_JCC_CALL;
            break;
        case XED_CATEGORY_RET:
            kind = X86LINT_JCC_RET;
            break;
        default:
            break;
        }
        if (kind >= 0) {
            jcc->count[kind]++;
            bool touches = jcc_touches_boundary(addr, ilen);
            if (touches) {
                jcc->touching[kind]++;
            }
            if (kind == X86LINT_JCC_COND || kind == X86LINT_JCC_UNCOND) {
                jcc->scope_bytes += ilen;
                if (touches && jcc->nsamples < JCC_SAMPLES) {
                    jcc->samples[jcc->nsamples++] = addr;
                }
            }
            // The pair is measured from the compare's first byte to the Jcc's
            // last, which is what the assemblers keep off a boundary: a
            // fused pair decodes as one macro-op and so must fit one window
            // whole, even where neither half crosses alone.
            if (kind == X86LINT_JCC_COND && prev_fusible) {
                jcc->count[X86LINT_JCC_FUSED]++;
                if (jcc_touches_boundary(prev_addr,
                        (unsigned) (addr + ilen - prev_addr))) {
                    jcc->touching[X86LINT_JCC_FUSED]++;
                }
            }
        }
        prev_fusible = jcc_fusible_compare(iclass);
        prev_addr = addr;
        jcc->instructions++;
        i += ilen;
    }
}

size_t x86lint_jcc_count(const x86lint_jcc *jcc, enum x86lint_jcc_kind kind)
{
    if (jcc == NULL || (int) kind < 0 || (int) kind >= X86LINT_JCC_KINDS) {
        return 0;
    }
    return jcc->count[kind];
}

size_t x86lint_jcc_touching(const x86lint_jcc *jcc, enum x86lint_jcc_kind kind)
{
    if (jcc == NULL || (int) kind < 0 || (int) kind >= X86LINT_JCC_KINDS) {
        return 0;
    }
    return jcc->touching[kind];
}

size_t x86lint_jcc_instructions(const x86lint_jcc *jcc)
{
    return jcc == NULL ? 0 : jcc->instructions;
}

size_t x86lint_jcc_skipped(const x86lint_jcc *jcc)
{
    return jcc == NULL ? 0 : jcc->skipped;
}

uint64_t x86lint_jcc_expected_centi(const x86lint_jcc *jcc)
{
    return jcc == NULL ? 0 : jcc->scope_bytes * 100 / 32;
}

enum x86lint_jcc_verdict x86lint_jcc_verdict(const x86lint_jcc *jcc)
{
    if (jcc == NULL) {
        return X86LINT_JCC_UNKNOWN;
    }
    uint64_t witnesses = jcc->touching[X86LINT_JCC_COND] +
        jcc->touching[X86LINT_JCC_UNCOND];
    if (jcc->count[X86LINT_JCC_COND] + jcc->count[X86LINT_JCC_UNCOND] == 0) {
        return X86LINT_JCC_UNKNOWN;
    }
    // Asymmetric, because the two errors are not alike. One witness is proof
    // that whatever produced that code did not pad it, so a small scan can
    // still reach ABSENT; no witness is only ever evidence in proportion to
    // how many were expected, so MITIGATED needs the sample below.
    if (witnesses == 0) {
        return jcc->scope_bytes >= 32 * JCC_MIN_EXPECTED
            ? X86LINT_JCC_MITIGATED : X86LINT_JCC_UNKNOWN;
    }
    // witnesses >= expected / 2, with the expectation left as scope_bytes/32
    // so the comparison is exact: 64 * witnesses >= scope_bytes.
    if (witnesses * 64 >= jcc->scope_bytes) {
        return X86LINT_JCC_ABSENT;
    }
    return X86LINT_JCC_PARTIAL;
}

int x86lint_jcc_findings(const x86lint_jcc *jcc, enum x86lint_target target)
{
    enum x86lint_jcc_verdict verdict = x86lint_jcc_verdict(jcc);
    if (verdict != X86LINT_JCC_ABSENT && verdict != X86LINT_JCC_PARTIAL) {
        return 0;
    }
    return target == X86LINT_TARGET_SKYLAKE ? 1 : 0;
}

int x86lint_jcc_print(const x86lint_jcc *jcc, enum x86lint_target target,
                      bool verbose)
{
    if (jcc == NULL) {
        return 0;
    }

    size_t scope = jcc->count[X86LINT_JCC_COND] +
        jcc->count[X86LINT_JCC_UNCOND];
    size_t witnesses = jcc->touching[X86LINT_JCC_COND] +
        jcc->touching[X86LINT_JCC_UNCOND];
    uint64_t centi = x86lint_jcc_expected_centi(jcc);

    printf("JCC erratum audit: %zu instructions, %zu undecodable bytes "
        "skipped\n", jcc->instructions, jcc->skipped);
    printf("  Jcc %zu + JMP %zu: %zu touch a 32-byte boundary",
        jcc->count[X86LINT_JCC_COND], jcc->count[X86LINT_JCC_UNCOND],
        witnesses);
    if (scope != 0) {
        printf(" (%.1f%%)", 100.0 * (double) witnesses / (double) scope);
    }
    printf(", %" PRIu64 ".%02" PRIu64 " expected unpadded\n",
        centi / 100, centi % 100);

    enum x86lint_jcc_verdict verdict = x86lint_jcc_verdict(jcc);
    switch (verdict) {
    case X86LINT_JCC_MITIGATED:
        printf("  verdict: mitigation present (no jump touches a boundary)\n");
        break;
    case X86LINT_JCC_PARTIAL:
        printf("  verdict: partially mitigated (witnesses far below chance -- "
            "mixed objects, or a toolchain that pads compiler output and not "
            "hand-written assembly)\n");
        break;
    case X86LINT_JCC_ABSENT:
        printf("  verdict: mitigation absent (witnesses at the rate chance "
            "predicts)\n");
        break;
    case X86LINT_JCC_UNKNOWN:
        printf("  verdict: not enough code to judge (%" PRIu64 ".%02" PRIu64
            " witnesses expected; %d needed)\n", centi / 100, centi % 100,
            JCC_MIN_EXPECTED);
        break;
    }

    // Beside the verdict, never deciding it: the classes whose padding is a
    // toolchain's choice rather than every toolchain's. gas pads fused pairs
    // and leaves CALL and RET alone; Go's assembler pads all four. Reading
    // them together is what identifies which toolchain was at work.
    printf("  not in the verdict's scope: %zu fused compare+Jcc pairs (%zu "
        "touching), %zu CALL (%zu), %zu RET (%zu)\n",
        jcc->count[X86LINT_JCC_FUSED], jcc->touching[X86LINT_JCC_FUSED],
        jcc->count[X86LINT_JCC_CALL], jcc->touching[X86LINT_JCC_CALL],
        jcc->count[X86LINT_JCC_RET], jcc->touching[X86LINT_JCC_RET]);

    int findings = x86lint_jcc_findings(jcc, target);
    if (verdict == X86LINT_JCC_ABSENT || verdict == X86LINT_JCC_PARTIAL) {
        if (findings != 0) {
            printf("  counted as a finding: -t skylake has the erratum "
                "(Skylake and Cascade Lake)\n");
        } else {
            printf("  informational: the erratum is Skylake through Comet "
                "Lake, Cascade Lake included; pass -t skylake to count it\n");
        }
    }

    if (verbose && jcc->nsamples > 0) {
        printf("    touching at");
        for (uint8_t k = 0; k < jcc->nsamples; ++k) {
            printf("%s 0x%" PRIx64, k == 0 ? "" : ",", jcc->samples[k]);
        }
        if (witnesses > jcc->nsamples) {
            printf(" (+%zu more)", witnesses - jcc->nsamples);
        }
        printf("\n");
    }
    return findings;
}

// ==== per-function build properties ==================================
//
// See the block comment on x86lint_build in the header for why the function
// symbols are part of this measurement and why it never sets the exit status.

// The stack guard's home in the glibc x86-64 TLS block: tcbhead_t.stack_guard,
// which every -fstack-protector prologue reads and every epilogue compares
// against. Named rather than spelled inline because it is the one
// ABI-dependent number here.
#define STACK_GUARD_SEGMENT XED_REG_FS
#define STACK_GUARD_DISPLACEMENT 0x28

struct x86lint_build {
    size_t functions;
    size_t count[X86LINT_BUILD_PROPS];
    bool chk_fail_named;
    bool percpu_guard;      // a relocated %gs read of the kernel's guard
    size_t instructions;
    size_t fp_functions[X86LINT_FP_CLASSES];
    size_t fp_instructions[X86LINT_FP_CLASSES];
    size_t stack_probed;
    size_t stack_unprobed;
    bool go_abi;            // the zeroed-registers row is not measured
    x86lint_branch_fn branch_fn;    // x86lint_build_set_branch_fn
    void *branch_ctx;
    size_t aligned_functions;
    size_t function_align[3];   // at 16, 32, 64
    size_t loop_heads;
    size_t loop_heads_aligned;
    // Cold fragments, tallied apart (x86lint_build_scan_cold_fragment).
    size_t fragments;
    size_t fragment_instructions;
    size_t fp_frag_functions[X86LINT_FP_CLASSES];
    size_t fp_frag_instructions[X86LINT_FP_CLASSES];
};

// A register zeroed by the idiom -- XOR or SUB of itself, at 32 or 64 bits
// -- or XED_REG_INVALID.
static xed_reg_enum_t zeroed_register(const xed_decoded_inst_t *xedd)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    if (ic != XED_ICLASS_XOR && ic != XED_ICLASS_SUB) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (r0 == XED_REG_INVALID || r0 != r1) {
        return XED_REG_INVALID;
    }
    return xed_get_largest_enclosing_register(r0);
}

// The call-clobbered registers no return value lives in: zeroing one just
// before returning is dead to the caller, so only a zeroing policy does it.
static bool is_dead_on_return(xed_reg_enum_t r)
{
    switch (r) {
    case XED_REG_RCX:
    case XED_REG_RSI:
    case XED_REG_RDI:
    case XED_REG_R8:
    case XED_REG_R9:
    case XED_REG_R10:
    case XED_REG_R11:
        return true;
    default:
        return false;
    }
}

// `sub rsp, imm`: the immediate, or 0 for anything else.
static int64_t rsp_sub_immediate(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_SUB ||
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) != XED_REG_RSP ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(xedd))) {
        return 0;
    }
    return xed_decoded_inst_get_signed_immediate(xedd);
}

// A stack probe: OR or MOV of the immediate 0 into memory addressed by RSP.
static bool is_stack_probe(const xed_decoded_inst_t *xedd)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    return (ic == XED_ICLASS_OR || ic == XED_ICLASS_MOV) &&
        xed_decoded_inst_number_of_memory_operands(xedd) >= 1 &&
        xed_decoded_inst_get_base_reg(xedd, 0) == XED_REG_RSP &&
        xed_decoded_inst_mem_written(xedd, 0) &&
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(xedd)) &&
        xed_decoded_inst_get_signed_immediate(xedd) == 0;
}

// ADD or SUB of the immediate 1, GCC's spelling of what LLVM writes as INC
// or DEC (locked forms included: GCC's atomic increment is `lock add`).
static bool is_add_sub_one(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_ADD_LOCK:
    case XED_ICLASS_SUB_LOCK:
        break;
    default:
        return false;
    }
    return xed_operand_values_has_immediate(
               xed_decoded_inst_operands_const(xedd)) &&
        xed_decoded_inst_get_signed_immediate(xedd) == 1;
}

static bool is_inc_dec(const xed_decoded_inst_t *xedd)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
    case XED_ICLASS_INC_LOCK:
    case XED_ICLASS_DEC_LOCK:
        return true;
    default:
        return false;
    }
}

x86lint_build *x86lint_build_create(void)
{
    return calloc(1, sizeof(struct x86lint_build));
}

void x86lint_build_destroy(x86lint_build *build)
{
    free(build);
}

// Whether an instruction reads or writes the stack-guard slot. Asked of the
// decoded operand rather than of the bytes, so the several encodings of the
// same access -- with and without a SIB byte, at either operand size, through
// any destination register -- all answer alike.
static bool touches_stack_guard(const xed_decoded_inst_t *xedd)
{
    unsigned n = xed_decoded_inst_number_of_memory_operands(xedd);
    for (unsigned i = 0; i < n; ++i) {
        if (xed_decoded_inst_get_seg_reg(xedd, i) == STACK_GUARD_SEGMENT &&
            xed_decoded_inst_get_memory_displacement(xedd, i) ==
                STACK_GUARD_DISPLACEMENT) {
            return true;
        }
    }
    return false;
}

// Whether an instruction reads the kernel's per-CPU stack guard. The kernel
// compiles with -mstack-protector-guard-reg=gs and
// -mstack-protector-guard-symbol, so the guard is `%gs:__stack_chk_guard(%rip)`
// (modules reference it as __ref_stack_chk_guard): a %gs access whose
// displacement the linker fills in, and which the bytes alone cannot tell from
// any other per-CPU variable -- kvm.ko reads ten through %gs, the guard in
// 1,107 of its 1,957 such accesses. The caller
// marks where relocations against the guard symbol begin, and an instruction
// is the guard read when one of its own bytes is marked and it reads memory
// through %gs without writing it. A write is the boot code setting the guard
// up (this_cpu_write in boot_init_stack_canary), not a frame protected by it.
static bool reads_percpu_guard(const xed_decoded_inst_t *xedd,
                               const uint8_t *guard, size_t len)
{
    bool marked = false;
    for (size_t b = 1; b < len && !marked; ++b) {
        marked = (guard[b] & X86LINT_BUILD_MARK_GUARD) != 0;
    }
    if (!marked) {
        return false;
    }
    unsigned n = xed_decoded_inst_number_of_memory_operands(xedd);
    for (unsigned i = 0; i < n; ++i) {
        if (xed_decoded_inst_get_seg_reg(xedd, i) == XED_REG_GS &&
            xed_decoded_inst_mem_read(xedd, i) &&
            !xed_decoded_inst_mem_written(xedd, i)) {
            return true;
        }
    }
    return false;
}

// How many instructions into a function the frame-pointer prologue may begin.
// Zero would be the naive reading and is wrong twice over: a CET binary opens
// every address-taken function with `endbr64`, and Go opens most functions with
// a two- or three-instruction stack-growth check. Measured across bash, glibc,
// libcrypto and go, the share found saturates by the fourth instruction and
// moves by at most a point after it; an -O2 object with no frame pointers
// reports none at any window.
#define FRAME_PROLOGUE_WINDOW 4

// How many instructions may come between the `push rbp` and the `mov rbp,
// rsp` that completes the frame. GCC schedules independent work into the
// gap -- `push rbp ; mov edi, 0x14 ; mov rbp, rsp ; call malloc` -- and does
// so for a third of its frames: 1,189 of bash's 1,652 have the pair adjacent,
// and 463 have one to nine instructions between, as do 32-49% of the frames
// in glibc, gdb, git, qemu and libnode. The longest gap measured across them
// is eleven. Whatever comes between must write neither RSP (another push
// would leave rbp pointing past the saved rbp) nor RBP, and must not branch.
#define FRAME_PUSH_GAP 16

static bool is_push_rbp(const xed_decoded_inst_t *xedd)
{
    return xed_decoded_inst_get_iclass(xedd) == XED_ICLASS_PUSH &&
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_RBP;
}

static bool is_mov_rbp_rsp(const xed_decoded_inst_t *xedd)
{
    return xed_decoded_inst_get_iclass(xedd) == XED_ICLASS_MOV &&
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_RBP &&
        xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1) == XED_REG_RSP;
}

// Whether an instruction writes `reg` (a 64-bit GPR) at any width. For RBP,
// that disqualifies anything after it from being the frame establishment: a
// `push rbp ; mov rbp, rsp` that follows some other assignment to rbp is not
// a prologue. PUSH reads rbp and does not write it, so the push is never
// caught by this; it does write RSP, as every stack operation (PUSH, POP,
// CALL) does.
static bool writes_gpr(const xed_decoded_inst_t *xedd, xed_reg_enum_t reg)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned n = xed_inst_noperands(xi);
    for (unsigned i = 0; i < n; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(xedd, name);
        // XED names a stack operation's update of RSP with a pseudo-register.
        if (xed_get_largest_enclosing_register(r) == reg ||
            (reg == XED_REG_RSP &&
             (r == XED_REG_STACKPUSH || r == XED_REG_STACKPOP))) {
            return true;
        }
    }
    return false;
}

void x86lint_build_scan_function(x86lint_build *build, const uint8_t *inst,
                                 size_t len)
{
    x86lint_build_scan_function_guard(build, inst, len, NULL);
}

static size_t build_scan(x86lint_build *build, const uint8_t *inst,
                         size_t len, uint64_t vaddr, const uint8_t *guard,
                         bool fragment);

size_t x86lint_build_scan_function_guard(x86lint_build *build,
                                         const uint8_t *inst, size_t len,
                                         const uint8_t *guard)
{
    return build_scan(build, inst, len, X86LINT_BUILD_NO_VADDR, guard, false);
}

size_t x86lint_build_scan_function_at(x86lint_build *build,
                                      const uint8_t *inst, size_t len,
                                      uint64_t vaddr, const uint8_t *guard)
{
    return build_scan(build, inst, len, vaddr, guard, false);
}

size_t x86lint_build_scan_cold_fragment(x86lint_build *build,
                                        const uint8_t *inst, size_t len,
                                        const uint8_t *guard)
{
    return build_scan(build, inst, len, X86LINT_BUILD_NO_VADDR, guard, true);
}

size_t x86lint_build_scan_cold_fragment_at(x86lint_build *build,
                                           const uint8_t *inst, size_t len,
                                           uint64_t vaddr,
                                           const uint8_t *guard)
{
    return build_scan(build, inst, len, vaddr, guard, true);
}

static int u64_order(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return x < y ? -1 : x > y ? 1 : 0;
}

// Report one decoded instruction at `site` to `fn` if it is a call or jmp to
// a known place: x86lint_branches_scan's per-instruction step, shared with
// the build-property scan so -p decodes the code once.
static void report_branch(const xed_decoded_inst_t *xedd, uint64_t site,
                          x86lint_branch_fn fn, void *ctx)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    bool call = ic == XED_ICLASS_CALL_NEAR;
    if (!call && ic != XED_ICLASS_JMP) {
        return;
    }
    uint64_t next = site + xed_decoded_inst_get_length(xedd);
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    bool rel = false;
    for (unsigned k = 0; k < xed_inst_noperands(xi); ++k) {
        if (xed_operand_name(xed_inst_operand(xi, k)) == XED_OPERAND_RELBR) {
            rel = true;
        }
    }
    if (rel) {
        fn(ctx, call ? X86LINT_BRANCH_CALL : X86LINT_BRANCH_JMP, site,
           next + (uint64_t) (int64_t)
               xed_decoded_inst_get_branch_displacement(xedd));
    } else if (xed_decoded_inst_number_of_memory_operands(xedd) >= 1 &&
               // operand 0 is the slot; a CALL's push is a second
               xed_decoded_inst_get_base_reg(xedd, 0) == XED_REG_RIP &&
               xed_decoded_inst_get_index_reg(xedd, 0) == XED_REG_INVALID) {
        fn(ctx, call ? X86LINT_BRANCH_CALL_MEM : X86LINT_BRANCH_JMP_MEM, site,
           next + (uint64_t) (int64_t)
               xed_decoded_inst_get_memory_displacement(xedd, 0));
    }
}

// One function, or with `fragment` one cold fragment: the fragment's
// fingerprint is tallied apart and none of its properties are, since it has
// no entry, prologue or frame of its own to have them.
static size_t build_scan(x86lint_build *build, const uint8_t *inst,
                         size_t len, uint64_t vaddr, const uint8_t *guard,
                         bool fragment)
{
    if (build == NULL) {
        return 0;
    }
    // Loop heads: the distinct targets of backward branches that stay in
    // the function, collected as offsets and deduplicated at the end.
    uint64_t heads_small[64];
    uint64_t *heads = heads_small;
    size_t nheads = 0, capheads = 64;
    bool measure_alignment = vaddr != X86LINT_BUILD_NO_VADDR && !fragment;
    // The fingerprint's evidence: how the guard is checked, and how 1 is
    // added. See enum x86lint_build_fingerprint.
    size_t insns = 0;
    size_t guard_loads = 0;
    bool guard_arith = false;
    bool add_one = false;
    bool inc_dec = false;
    // The three properties of a function's edges and frame.
    bool endbr = false;
    bool zero_regs = false;
    bool zeroed_pending = false;    // a dead register zeroed since the last
                                    // other instruction
    bool probed = false;
    bool big_frame = false;
    bool after_page_sub = false;
    bool canary = false;
    // Frame-pointer prologue state: how many instructions in we are, how
    // many have passed since a `push rbp` still waiting for its `mov` (or
    // none waiting), and whether anything has already written rbp -- after
    // which no later pair is the frame establishment.
    size_t index = 0;
    size_t push_gap = SIZE_MAX;
    bool rbp_clobbered = false;
    bool frame = false;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            continue;
        }
        if (!frame && !rbp_clobbered) {
            if (push_gap != SIZE_MAX) {
                xed_category_enum_t cat = xed_decoded_inst_get_category(&xedd);
                if (is_mov_rbp_rsp(&xedd)) {
                    frame = true;
                } else if (writes_gpr(&xedd, XED_REG_RBP)) {
                    rbp_clobbered = true;
                } else if (writes_gpr(&xedd, XED_REG_RSP) ||
                           cat == XED_CATEGORY_COND_BR ||
                           cat == XED_CATEGORY_UNCOND_BR ||
                           cat == XED_CATEGORY_RET ||
                           ++push_gap > FRAME_PUSH_GAP) {
                    push_gap = SIZE_MAX;
                }
            } else if (index < FRAME_PROLOGUE_WINDOW && is_push_rbp(&xedd)) {
                push_gap = 0;
            } else if (writes_gpr(&xedd, XED_REG_RBP)) {
                rbp_clobbered = true;
            }
        }
        ++index;
        // Anywhere in the function, not in a window at its head. The guard
        // load is scheduled wherever the register pressure allows, and
        // measuring it against the first dozen instructions -- which looked
        // reasonable enough to get written first -- undercounted bash by 35%.
        size_t n = xed_decoded_inst_get_length(&xedd);
        if (build->branch_fn != NULL && vaddr != X86LINT_BUILD_NO_VADDR) {
            report_branch(&xedd, vaddr + i, build->branch_fn,
                          build->branch_ctx);
        }
        bool percpu = guard != NULL &&
            reads_percpu_guard(&xedd, guard + i, n);
        bool reads_guard = percpu || touches_stack_guard(&xedd);
        if (!canary && reads_guard) {
            canary = true;
        }
        build->percpu_guard |= percpu;
        if (reads_guard) {
            xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
            if (ic == XED_ICLASS_SUB || ic == XED_ICLASS_XOR) {
                guard_arith = true;
            } else if (ic == XED_ICLASS_MOV) {
                ++guard_loads;
            }
        }
        add_one |= is_add_sub_one(&xedd);
        inc_dec |= is_inc_dec(&xedd);

        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
        if (insns == 0 && ic == XED_ICLASS_ENDBR64) {
            endbr = true;
        }
        // A return: RET, or a jump relocated against a return thunk.
        bool marked_return = false;
        for (size_t b = 1; guard != NULL && b < n; ++b) {
            marked_return |= (guard[i + b] & X86LINT_BUILD_MARK_RETURN) != 0;
        }
        bool is_return = ic == XED_ICLASS_RET_NEAR ||
            (ic == XED_ICLASS_JMP && marked_return);
        xed_reg_enum_t z = zeroed_register(&xedd);
        if (is_return) {
            zero_regs |= zeroed_pending;
            zeroed_pending = false;
        } else if (z != XED_REG_INVALID) {
            // The run of zeroings before the exit may zero RAX and RDX too;
            // it needs one register nothing returns in.
            zeroed_pending |= is_dead_on_return(z);
        } else {
            zeroed_pending = false;
        }
        // A backward branch to inside the function: its target is a loop
        // head (a jump table's or a retry's target is too, and is rare).
        if (measure_alignment &&
            (xed_decoded_inst_get_category(&xedd) == XED_CATEGORY_COND_BR ||
             ic == XED_ICLASS_JMP) &&
            xed_decoded_inst_get_branch_displacement_width(&xedd) != 0) {
            int64_t to = (int64_t) (i + n) +
                xed_decoded_inst_get_branch_displacement(&xedd);
            if (to >= 0 && (uint64_t) to <= i) {
                if (nheads == capheads) {
                    size_t cap = capheads * 2;
                    uint64_t *g = heads == heads_small
                        ? malloc(cap * sizeof(*g))
                        : realloc(heads, cap * sizeof(*g));
                    if (g != NULL && heads == heads_small) {
                        memcpy(g, heads_small, sizeof(heads_small));
                    }
                    if (g != NULL) {
                        heads = g;
                        capheads = cap;
                    }
                }
                if (nheads < capheads) {
                    heads[nheads++] = (uint64_t) to;
                }
            }
        }
        // Stack-clash probes: a page-sized SUB followed by its probe.
        int64_t sub = rsp_sub_immediate(&xedd);
        if (after_page_sub && is_stack_probe(&xedd)) {
            probed = true;
        }
        after_page_sub = sub == 4096;
        if (sub > 4096) {
            big_frame = true;
        }
        ++insns;
        i += n;
    }
    if (measure_alignment) {
        build->aligned_functions++;
        for (int l = 4; l <= 6; ++l) {
            build->function_align[l - 4] += (vaddr & ((1u << l) - 1)) == 0;
        }
        qsort(heads, nheads, sizeof(*heads), u64_order);
        for (size_t h = 0; h < nheads; ++h) {
            if (h != 0 && heads[h] == heads[h - 1]) {
                continue;
            }
            build->loop_heads++;
            build->loop_heads_aligned += ((vaddr + heads[h]) & 15) == 0;
        }
    }
    if (heads != heads_small) {
        free(heads);
    }
    if (fragment) {
        // Its fingerprint still says who compiled it; that is all.
        build->fragments++;
    } else {
        build->functions++;
        build->count[X86LINT_BUILD_CANARY] += canary;
        build->count[X86LINT_BUILD_FRAME_PTR] += frame;
        build->count[X86LINT_BUILD_ENDBR] += endbr;
        build->count[X86LINT_BUILD_ZERO_REGS] += zero_regs && !build->go_abi;
        if (probed) {
            build->stack_probed++;
        } else if (big_frame) {
            build->stack_unprobed++;
        }
    }
    enum x86lint_build_fingerprint fp;
    if (guard_arith) {
        fp = X86LINT_FP_GCC;
    } else if (guard_loads >= 2) {
        fp = X86LINT_FP_LLVM;
    } else if (add_one && inc_dec) {
        fp = X86LINT_FP_MIXED;
    } else if (add_one) {
        fp = X86LINT_FP_GCC;
    } else if (inc_dec) {
        fp = X86LINT_FP_INCDEC;
    } else {
        fp = X86LINT_FP_NONE;
    }
    if (fragment) {
        build->fp_frag_functions[fp]++;
        build->fp_frag_instructions[fp] += insns;
        build->fragment_instructions += insns;
    } else {
        build->fp_functions[fp]++;
        build->fp_instructions[fp] += insns;
        build->instructions += insns;
    }
    return insns;
}

size_t x86lint_build_fingerprint_functions(const x86lint_build *build,
                                           enum x86lint_build_fingerprint fp)
{
    if (build == NULL || (int) fp < 0 || (int) fp >= X86LINT_FP_CLASSES) {
        return 0;
    }
    return build->fp_functions[fp];
}

size_t x86lint_build_fingerprint_instructions(
    const x86lint_build *build, enum x86lint_build_fingerprint fp)
{
    if (build == NULL || (int) fp < 0 || (int) fp >= X86LINT_FP_CLASSES) {
        return 0;
    }
    return build->fp_instructions[fp];
}

size_t x86lint_build_instructions(const x86lint_build *build)
{
    return build == NULL ? 0 : build->instructions;
}

void x86lint_build_set_go_abi(x86lint_build *build, bool go_abi)
{
    if (build != NULL) {
        build->go_abi = go_abi;
    }
}

void x86lint_build_set_branch_fn(x86lint_build *build, x86lint_branch_fn fn,
                                 void *ctx)
{
    if (build != NULL) {
        build->branch_fn = fn;
        build->branch_ctx = ctx;
    }
}

size_t x86lint_build_aligned_functions(const x86lint_build *build)
{
    return build == NULL ? 0 : build->aligned_functions;
}

size_t x86lint_build_function_alignment(const x86lint_build *build,
                                        int log2)
{
    if (build == NULL || log2 < 4 || log2 > 6) {
        return 0;
    }
    return build->function_align[log2 - 4];
}

size_t x86lint_build_loop_heads(const x86lint_build *build)
{
    return build == NULL ? 0 : build->loop_heads;
}

size_t x86lint_build_loop_heads_aligned(const x86lint_build *build)
{
    return build == NULL ? 0 : build->loop_heads_aligned;
}

size_t x86lint_build_fragments(const x86lint_build *build)
{
    return build == NULL ? 0 : build->fragments;
}

size_t x86lint_build_fragment_instructions(const x86lint_build *build)
{
    return build == NULL ? 0 : build->fragment_instructions;
}

size_t x86lint_build_fingerprint_fragments(const x86lint_build *build,
                                           enum x86lint_build_fingerprint fp)
{
    if (build == NULL || (int) fp < 0 || (int) fp >= X86LINT_FP_CLASSES) {
        return 0;
    }
    return build->fp_frag_functions[fp];
}

size_t x86lint_build_stack_probed(const x86lint_build *build)
{
    return build == NULL ? 0 : build->stack_probed;
}

size_t x86lint_build_stack_unprobed(const x86lint_build *build)
{
    return build == NULL ? 0 : build->stack_unprobed;
}

void x86lint_build_set_evidence(x86lint_build *build, bool chk_fail_named)
{
    if (build != NULL) {
        build->chk_fail_named = chk_fail_named;
    }
}

size_t x86lint_build_functions(const x86lint_build *build)
{
    return build == NULL ? 0 : build->functions;
}

size_t x86lint_build_count(const x86lint_build *build,
                           enum x86lint_build_prop prop)
{
    if (build == NULL || (int) prop < 0 ||
        (int) prop >= X86LINT_BUILD_PROPS) {
        return 0;
    }
    return build->count[prop];
}

enum x86lint_build_verdict x86lint_build_verdict(const x86lint_build *build,
                                                 enum x86lint_build_prop prop)
{
    if (build == NULL || build->functions == 0 || (int) prop < 0 ||
        (int) prop >= X86LINT_BUILD_PROPS ||
        (prop == X86LINT_BUILD_ZERO_REGS && build->go_abi)) {
        return X86LINT_BUILD_UNKNOWN;
    }
    size_t n = build->count[prop];
    if (n == 0) {
        // The converse of the ld.so case below. A handler is named, so some
        // function calls it when its guard fails; no examined function reads
        // the guard, so that function is not among them. Firefox 160's
        // libfreeblpriv3.so is the shape: two exported functions, neither
        // protected, and 536 guard loads in the code .dynsym does not list.
        // Calling that `no stack protector` on a sample of two was a false
        // claim, which is the one failure this tool is not allowed.
        if (prop == X86LINT_BUILD_CANARY && build->chk_fail_named) {
            return X86LINT_BUILD_ELSEWHERE;
        }
        return X86LINT_BUILD_ABSENT;
    }
    // Reading the guard is not being protected by it. A protected function
    // must be able to fail, so with no __stack_chk_fail named anywhere in the
    // image nothing here is protected however many functions touch the slot --
    // and some do: ld.so reads it in exactly one function, being where the
    // guard is set up for everyone else, and names no handler at all. Without
    // this the audit called that binary -fstack-protector on the strength of
    // one initializer. The kernel's guard is the exception: a relocated %gs
    // read of it is a frame being protected, since the setup is a write, and
    // a module can protect a function without naming the handler --
    // ae4dma.ko's one protected function is a worker loop that never returns,
    // so the guard it stores is never checked.
    if (prop == X86LINT_BUILD_CANARY && !build->chk_fail_named &&
        !build->percpu_guard) {
        return X86LINT_BUILD_ABSENT;
    }
    return n == build->functions ? X86LINT_BUILD_ALL : X86LINT_BUILD_PARTIAL;
}

static void build_print_prop(const x86lint_build *build,
                             enum x86lint_build_prop prop, const char *name,
                             const char *absent, const char *partial,
                             const char *all, const char *elsewhere)
{
    size_t n = build->count[prop];
    printf("  %s: %zu of %zu function%s", name, n, build->functions,
        build->functions == 1 ? "" : "s");
    if (build->functions != 0) {
        printf(" (%.1f%%)", 100.0 * (double) n / (double) build->functions);
    }
    switch (x86lint_build_verdict(build, prop)) {
    case X86LINT_BUILD_ABSENT:
        printf(" -- %s\n", absent);
        break;
    case X86LINT_BUILD_PARTIAL:
        printf(" -- %s\n", partial);
        break;
    case X86LINT_BUILD_ALL:
        printf(" -- %s\n", all);
        break;
    case X86LINT_BUILD_ELSEWHERE:
        // Only the canary has a second signal to reach this verdict on; a
        // property without one passes NULL and can never arrive here.
        printf(" -- %s\n", elsewhere != NULL ? elsewhere : absent);
        break;
    case X86LINT_BUILD_UNKNOWN:
        printf("\n");
        break;
    }
}

void x86lint_build_print(const x86lint_build *build, bool verbose)
{
    if (build == NULL) {
        return;
    }
    printf("build properties: %zu function%s examined\n", build->functions,
        build->functions == 1 ? "" : "s");
    if (build->functions == 0) {
        // The denominator is the measurement here, so its absence is the
        // whole report rather than a footnote on a zero.
        printf("  no sized function symbols: a fraction of the functions is "
            "not measurable from a stripped image\n");
        return;
    }
    build_print_prop(build, X86LINT_BUILD_CANARY, "stack protector",
        build->count[X86LINT_BUILD_CANARY] == 0
            ? "no stack protector"
            : "no stack protector (the guard is read but no handler is named, "
              "so this is where it gets set up)",
        "-fstack-protector or -strong", "-fstack-protector-all",
        "-fstack-protector or -strong, in code this sample does not cover "
        "(no examined function reads the guard, but __stack_chk_fail is "
        "named, so an unlisted function calls it)");
    // A frame-pointer build cannot reach every function -- a leaf needing no
    // frame does not get one even under -fno-omit-frame-pointer -- so the
    // reading is a nonzero share against a zero one, and "all" is a shape
    // only a hand-written or tiny image takes.
    build_print_prop(build, X86LINT_BUILD_FRAME_PTR, "frame pointers",
        "omitted (-fomit-frame-pointer, the default at -O2)",
        "kept (-fno-omit-frame-pointer; leaves that need no frame have none)",
        "kept in every function", NULL);
    build_print_prop(build, X86LINT_BUILD_ENDBR, "ENDBR64 at entry",
        "none (not built with -fcf-protection=branch or kernel IBT)",
        "padded (-fcf-protection=branch or kernel IBT; a function never "
        "reached indirectly may go bare)",
        "every function padded", NULL);
    if (build->go_abi) {
        printf("  zeroed call-used registers: not measured (Go's register "
            "ABI returns values in them)\n");
    } else build_print_prop(build, X86LINT_BUILD_ZERO_REGS,
        "zeroed call-used registers",
        "none (no -fzero-call-used-regs)",
        "zeroed before returning (-fzero-call-used-regs, or assembly "
        "clearing secrets)",
        "every function zeroes", NULL);
    size_t probes = build->stack_probed + build->stack_unprobed;
    printf("  stack-clash probes: %zu of %zu function%s allocating more than "
        "a page", build->stack_probed, probes, probes == 1 ? "" : "s");
    if (probes != 0) {
        printf(" (%.1f%%)", 100.0 * (double) build->stack_probed /
            (double) probes);
    }
    printf(" -- %s\n", probes == 0 ? "no frame of more than a page"
        : build->stack_probed == 0 ? "unprobed (no -fstack-clash-protection)"
        : build->stack_unprobed == 0 ? "probed (-fstack-clash-protection)"
        : "partly probed (the rest are assembly, code built without "
          "-fstack-clash-protection, or frames the compiler left unprobed)");
    if (verbose) {
        // The corroborating signal, which the verdict above already rests on.
        // Which functions -strong protects is not decidable from the bytes --
        // it turns on having a local array or an address-taken local -- so the
        // partial verdict names both flags and does not choose.
        printf("    __stack_chk_fail %s in the symbol table\n",
            build->chk_fail_named ? "named" : "absent");
    }
    // The compiler fingerprint: a share of functions and of instructions per
    // class, never a verdict (see enum x86lint_build_fingerprint).
    static const struct {
        enum x86lint_build_fingerprint fp;
        const char *label;
    } fps[] = {
        {X86LINT_FP_GCC, "GCC (SUB-checked canary, or ADD/SUB 1)"},
        {X86LINT_FP_LLVM, "LLVM (canary reloaded for the check)"},
        {X86LINT_FP_INCDEC, "INC/DEC only (LLVM, Go, GCC optimizing for "
                            "size, or assembly)"},
        {X86LINT_FP_MIXED, "ADD/SUB 1 and INC/DEC"},
        {X86LINT_FP_NONE, "no fingerprint"},
    };
    if (build->aligned_functions != 0) {
        size_t m = build->aligned_functions;
        printf("  function alignment: %zu of %zu function%s at 16 bytes or "
            "more (%.1f%%), %.1f%% at 32, %.1f%% at 64 -- chance is 6.3%%, "
            "3.1%%, 1.6%%\n", build->function_align[0], m, m == 1 ? "" : "s",
            100.0 * (double) build->function_align[0] / (double) m,
            100.0 * (double) build->function_align[1] / (double) m,
            100.0 * (double) build->function_align[2] / (double) m);
        printf("  loop alignment: %zu of %zu loop heads at 16 bytes",
            build->loop_heads_aligned, build->loop_heads);
        if (build->loop_heads != 0) {
            printf(" (%.1f%%)", 100.0 * (double) build->loop_heads_aligned /
                (double) build->loop_heads);
        }
        printf(" -- chance is 6.3%%\n");
    }
    if (build->fragments != 0) {
        // Set apart from the functions above: a fragment has no entry.
        printf("  cold fragments: %zu (%zu instructions) set apart from the "
            "functions -- the far half of a hot/cold split, with no entry of "
            "its own\n", build->fragments, build->fragment_instructions);
    }
    printf("  compiler fingerprints:\n");
    for (size_t k = 0; k < sizeof fps / sizeof fps[0]; ++k) {
        size_t nf = build->fp_functions[fps[k].fp];
        size_t ni = build->fp_instructions[fps[k].fp];
        printf("    %s: %zu function%s (%.1f%%), %zu instructions (%.1f%%)\n",
            fps[k].label, nf, nf == 1 ? "" : "s",
            100.0 * (double) nf / (double) build->functions, ni,
            build->instructions != 0
                ? 100.0 * (double) ni / (double) build->instructions : 0.0);
    }
    if (build->fragments != 0) {
        printf("    in the cold fragments: GCC %zu, LLVM %zu, INC/DEC only %zu, "
            "both %zu, none %zu\n", build->fp_frag_functions[X86LINT_FP_GCC],
            build->fp_frag_functions[X86LINT_FP_LLVM],
            build->fp_frag_functions[X86LINT_FP_INCDEC],
            build->fp_frag_functions[X86LINT_FP_MIXED],
            build->fp_frag_functions[X86LINT_FP_NONE]);
    }
}

// ==== branch targets, for the driver's call resolution ================

size_t x86lint_branches_scan(const uint8_t *inst, size_t len, uint64_t vaddr,
                             x86lint_branch_fn fn, void *ctx)
{
    size_t insns = 0;
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            continue;
        }
        size_t n = xed_decoded_inst_get_length(&xedd);
        ++insns;
        if (fn != NULL) {
            report_branch(&xedd, vaddr + i, fn, ctx);
        }
        i += n;
    }
    return insns;
}

// ==== the speculation-thunk audit ====================================
//
// See the block comment on x86lint_thunk in the header for what the thunks
// are, why this is a verdict, and why a build that never opted in is not a
// finding.

struct x86lint_thunk {
    size_t count[X86LINT_THUNK_KINDS];
    bool named[2];              // indexed by enum x86lint_thunk_axis
    size_t instructions;
    size_t skipped;
};

x86lint_thunk *x86lint_thunk_create(void)
{
    return calloc(1, sizeof(struct x86lint_thunk));
}

void x86lint_thunk_destroy(x86lint_thunk *thunk)
{
    free(thunk);
}

void x86lint_thunk_scan(x86lint_thunk *thunk, const uint8_t *inst, size_t len,
                        const uint8_t *marks)
{
    if (thunk == NULL) {
        return;
    }
    for (size_t i = 0; i < len; ) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + i, len - i) != XED_ERROR_NONE) {
            ++i;
            ++thunk->skipped;
            continue;
        }
        // A thunk's own body holds the instruction it replaces, so counting
        // one there would report the mitigation as the hole in itself. Still
        // decoded, so the instruction total describes the whole image.
        size_t n = xed_decoded_inst_get_length(&xedd);
        if (marks == NULL || (marks[i] & X86LINT_THUNK_MARK_BODY) == 0) {
            switch (xed_decoded_inst_get_category(&xedd)) {
            case XED_CATEGORY_RET:
                // Only a near RET is what a return thunk replaces. XED files
                // IRET and far RET in the same category, and the kernel's
                // sync_core() serializes with an IRET to itself, which no
                // -mfunction-return build converts or could: counting it
                // called sgi-gru's gru.ko a hole over five `48 cf`.
                if (xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_RET_NEAR) {
                    thunk->count[X86LINT_THUNK_RET_BARE]++;
                }
                break;
            case XED_CATEGORY_CALL:
            case XED_CATEGORY_UNCOND_BR:
                // A nonzero branch-displacement width is what marks a direct
                // relative transfer, so its absence is the indirect form --
                // the same test collect_branch_targets uses rather than a
                // second spelling of it. A direct branch to a thunk is not
                // counted here at all: the bytes cannot say where it goes,
                // and the container names it (x86lint_thunk_set_evidence).
                if (xed_decoded_inst_get_branch_displacement_width_bits(&xedd)
                        != 0) {
                    break;
                }
                // A paravirt site carries its mark on the displacement the
                // relocation fills, not on the opcode, so any byte of the
                // instruction counts.
                bool paravirt = false;
                for (size_t k = 0; marks != NULL && k < n; ++k) {
                    if (marks[i + k] & X86LINT_THUNK_MARK_PARAVIRT) {
                        paravirt = true;
                        break;
                    }
                }
                thunk->count[paravirt ? X86LINT_THUNK_INDIRECT_PARAVIRT
                                      : X86LINT_THUNK_INDIRECT_BARE]++;
                break;
            default:
                break;
            }
        }
        thunk->instructions++;
        i += n;
    }
}

void x86lint_thunk_set_evidence(x86lint_thunk *thunk, size_t routed_returns,
                                size_t routed_indirects, bool returns_named,
                                bool indirects_named)
{
    if (thunk == NULL) {
        return;
    }
    thunk->count[X86LINT_THUNK_RET_ROUTED] = routed_returns;
    thunk->count[X86LINT_THUNK_INDIRECT_ROUTED] = routed_indirects;
    // A routed branch is itself proof the thunk is named, so the flags only
    // ever widen what the counts already established -- which is what carries
    // a linked image, where the relocations are gone and the symbol remains.
    thunk->named[X86LINT_THUNK_RETURNS] =
        returns_named || routed_returns != 0;
    thunk->named[X86LINT_THUNK_INDIRECT] =
        indirects_named || routed_indirects != 0;
}

size_t x86lint_thunk_count(const x86lint_thunk *thunk,
                           enum x86lint_thunk_kind kind)
{
    if (thunk == NULL || (int) kind < 0 ||
        (int) kind >= X86LINT_THUNK_KINDS) {
        return 0;
    }
    return thunk->count[kind];
}

size_t x86lint_thunk_instructions(const x86lint_thunk *thunk)
{
    return thunk == NULL ? 0 : thunk->instructions;
}

enum x86lint_thunk_verdict x86lint_thunk_verdict(const x86lint_thunk *thunk,
                                                 enum x86lint_thunk_axis axis)
{
    if (thunk == NULL ||
        (axis != X86LINT_THUNK_RETURNS && axis != X86LINT_THUNK_INDIRECT)) {
        return X86LINT_THUNK_NONE;
    }
    bool returns = axis == X86LINT_THUNK_RETURNS;
    size_t bare = thunk->count[returns
        ? X86LINT_THUNK_RET_BARE : X86LINT_THUNK_INDIRECT_BARE];
    size_t routed = thunk->count[returns
        ? X86LINT_THUNK_RET_ROUTED : X86LINT_THUNK_INDIRECT_ROUTED];
    if (bare == 0 && routed == 0 && !thunk->named[axis]) {
        return X86LINT_THUNK_NONE;
    }
    if (!thunk->named[axis]) {
        return X86LINT_THUNK_BARE;
    }
    return bare == 0 ? X86LINT_THUNK_ROUTED : X86LINT_THUNK_PARTIAL;
}

int x86lint_thunk_findings(const x86lint_thunk *thunk)
{
    return x86lint_thunk_verdict(thunk, X86LINT_THUNK_RETURNS)
            == X86LINT_THUNK_PARTIAL ||
        x86lint_thunk_verdict(thunk, X86LINT_THUNK_INDIRECT)
            == X86LINT_THUNK_PARTIAL ? 1 : 0;
}

static void thunk_print_axis(const x86lint_thunk *thunk,
                             enum x86lint_thunk_axis axis)
{
    bool returns = axis == X86LINT_THUNK_RETURNS;
    size_t bare = thunk->count[returns
        ? X86LINT_THUNK_RET_BARE : X86LINT_THUNK_INDIRECT_BARE];
    size_t routed = thunk->count[returns
        ? X86LINT_THUNK_RET_ROUTED : X86LINT_THUNK_INDIRECT_ROUTED];

    size_t paravirt = returns
        ? 0 : thunk->count[X86LINT_THUNK_INDIRECT_PARAVIRT];

    printf("  %s: %zu bare", returns ? "returns" : "indirect branches", bare);
    if (routed != 0) {
        printf(", %zu routed through a thunk", routed);
    }
    if (paravirt != 0) {
        printf(", %zu through pv_ops (patched to direct calls at boot)",
            paravirt);
    }
    printf(" -- ");
    switch (x86lint_thunk_verdict(thunk, axis)) {
    case X86LINT_THUNK_ROUTED:
        printf("routed (the image names %s and holds no %s)\n",
            returns ? "a return thunk" : "an indirect thunk",
            returns ? "RET" : paravirt != 0 ? "other indirect CALL or JMP"
                                            : "indirect CALL or JMP");
        break;
    case X86LINT_THUNK_PARTIAL:
        printf("INCOMPLETE: the image names %s, so the build asked for this "
            "and %zu %s escaped it\n",
            returns ? "a return thunk" : "an indirect thunk", bare,
            returns ? "RET" : "indirect branches");
        break;
    case X86LINT_THUNK_BARE:
        printf("not routed (the image names no %s)\n",
            returns ? "return thunk" : "indirect thunk");
        break;
    case X86LINT_THUNK_NONE:
        printf("none in this image\n");
        break;
    }
}

int x86lint_thunk_print(const x86lint_thunk *thunk, bool verbose)
{
    if (thunk == NULL) {
        return 0;
    }
    printf("speculation thunk audit: %zu instructions, %zu undecodable bytes "
        "skipped\n", thunk->instructions, thunk->skipped);
    thunk_print_axis(thunk, X86LINT_THUNK_RETURNS);
    thunk_print_axis(thunk, X86LINT_THUNK_INDIRECT);

    int findings = x86lint_thunk_findings(thunk);
    if (findings != 0) {
        printf("  counted as a finding: a hole in a mitigation this build "
            "asked for\n");
    } else if (verbose &&
               (x86lint_thunk_verdict(thunk, X86LINT_THUNK_RETURNS)
                    == X86LINT_THUNK_BARE ||
                x86lint_thunk_verdict(thunk, X86LINT_THUNK_INDIRECT)
                    == X86LINT_THUNK_BARE)) {
        // Said only under -v, and only when nothing was routed: on the
        // ordinary userspace binary this describes, it is the expected
        // configuration rather than an observation worth a line every run.
        printf("    these are kernel and hypervisor mitigations "
            "(-mindirect-branch, -mfunction-return, -mretpoline); userspace "
            "is built without them\n");
    }
    return findings;
}

// In verbose mode print a finding as a one-line summary -- the offending
// instruction disassembled at its address, suffixed with the containing
// function when the summary carries a table -- followed by the raw
// encoding indented beneath it. Non-verbose runs print nothing per
// finding; the caller's summary is the whole report.
static void report_finding(const x86lint_summary *summary, const char *name,
                           size_t offset, bool verbose,
                           const xed_decoded_inst_t *xedd, const uint8_t *bytes)
{
    if (!verbose) {
        return;
    }

    char disasm[96];
    if (!xed_format_context(XED_SYNTAX_INTEL, xedd, disasm, sizeof(disasm),
                            offset, NULL, NULL)) {
        disasm[0] = '\0';
    }
    printf("%s at offset: 0x%zx", name, offset);
    if (summary != NULL && summary->func_hits != NULL) {
        uint64_t vaddr = summary->base + offset;
        size_t k = summary_func_at(summary, vaddr);
        if (k < summary->nfuncs) {
            printf(" (%s+0x%lx)", summary->funcs[k].name,
                (unsigned long) (vaddr - summary->funcs[k].start));
        }
    }
    printf(": %s\n", disasm);

    printf("  ");
    int insn_len = xed_decoded_inst_get_length(xedd);
    for (int i = 0; i < insn_len; ++i) {
        printf("%s%02x", i == 0 ? "" : " ", bytes[i]);
    }
    printf("\n\n");
}

// The sinks a finding is reported to, bundled so that a check site hands a
// finding to all of them in one call and they cannot drift apart in what
// they report. vaddr is check_instructions' own argument, kept here to turn
// a finding's buffer offset into the absolute address the callback reports;
// the summary tracks the same base separately, for its function attribution.
struct finding_sink {
    x86lint_summary *summary;
    bool verbose;
    x86lint_finding_fn on_finding;
    void *ctx;
    uint64_t vaddr;
};

// The rest of a multi-instruction finding's window, as buffer offsets: the
// instructions its row names besides the reported one (see
// x86lint_finding_fn). A matcher that finds its partners at a distance
// adds them to one of these as it goes; what it holds means something only
// when the matcher returns true, so each report site passes a fresh one. A
// window of fixed shape is spelled at its report site instead. Adding past the capacity sets `overflow`,
// and the finding is then reported with no partners rather than a partial
// list a consumer would take for the whole window.
struct partners {
    size_t n;
    bool overflow;
    size_t off[X86LINT_MAX_PARTNERS];
};

static void partners_add(struct partners *p, size_t off)
{
    if (p == NULL) {
        return;
    }
    if (p->n < X86LINT_MAX_PARTNERS) {
        p->off[p->n++] = off;
    } else {
        p->overflow = true;
    }
}

// Add the `count` instructions laid end to end from `at`: a window whose
// shape is a fixed run of adjacent instructions. Stops at a decode error,
// which the matcher that accepted the window has already ruled out.
static void partners_run(struct partners *p, const uint8_t *inst, size_t len,
                         size_t at, int count)
{
    for (int k = 0; k < count && at < len; ++k) {
        xed_decoded_inst_t d;
        decode_init(&d);
        if (xed_decode(&d, inst + at, len - at) != XED_ERROR_NONE) {
            return;
        }
        partners_add(p, at);
        at += xed_decoded_inst_get_length(&d);
    }
}

// A one-partner list, for the report sites whose window is a pair.
static struct partners partners_one(size_t off)
{
    struct partners p = {.n = 1, .overflow = false, .off = {off}};
    return p;
}

// Report one finding: tally it, print it under verbose, and hand it to the
// caller's callback. name and offset identify the offending instruction --
// for a multi-instruction peephole, the one of the matched window that the
// rewrite removes -- and xedd and bytes are that instruction's decoded form
// and raw encoding. `with` is the rest of the window, NULL for a
// single-instruction finding; it is handed on sorted, without duplicates
// or the reported offset, as absolute addresses.
static void emit_finding_with(const struct finding_sink *sink,
                              const char *name, size_t offset,
                              const xed_decoded_inst_t *xedd,
                              const uint8_t *bytes,
                              const struct partners *with)
{
    summary_add(sink->summary, name, offset);
    report_finding(sink->summary, name, offset, sink->verbose, xedd, bytes);
    if (sink->on_finding == NULL) {
        return;
    }
    uint64_t addr[X86LINT_MAX_PARTNERS];
    size_t n = 0;
    if (with != NULL && !with->overflow) {
        for (size_t k = 0; k < with->n; ++k) {
            size_t off = with->off[k];
            if (off == offset) {
                continue;
            }
            size_t at = n;
            while (at > 0 && addr[at - 1] > sink->vaddr + off) {
                --at;
            }
            if (at > 0 && addr[at - 1] == sink->vaddr + off) {
                continue;
            }
            memmove(&addr[at + 1], &addr[at], (n - at) * sizeof(addr[0]));
            addr[at] = sink->vaddr + off;
            ++n;
        }
    }
    sink->on_finding(sink->ctx, name, sink->vaddr + offset, xedd, bytes,
                     addr, n);
}

static void emit_finding(const struct finding_sink *sink, const char *name,
                         size_t offset, const xed_decoded_inst_t *xedd,
                         const uint8_t *bytes)
{
    emit_finding_with(sink, name, offset, xedd, bytes, NULL);
}

// What a target costs, one bit per rewrite whose worth is per-core. A check
// declares the bits its rewrite needs in `target_requires`, and the
// dispatcher skips the row unless the selected target has them all -- the
// same shape as ext_required, and for a parallel reason: an ISA bit says the
// replacement can be encoded, these say it is worth encoding.
enum {
    // A three-component LEA is materially slower than a two-component one,
    // so folding an ADD into a fast LEA to make a slow one trades a cycle
    // for bytes. Sandy Bridge through Cascade Lake: 3 cycles on port 1
    // alone against 1 cycle on two ports. Agner Fog's tables give Ice Lake
    // and Tiger Lake no separate row for the three-component form, and Zen 3
    // through Zen 5 two cycles as two ops, which is what the pair it
    // replaces already costs.
    //
    // Measured 2026-12-14 with tools/ubench (lea3 groups) on EC2, the fold's
    // latency over the pair's: 1.50 on Haswell, Broadwell and Cascade Lake
    // (3 cycles against 2), 0.50 on Ice Lake (one cycle), 1.00 on Sapphire,
    // Emerald and Granite Rapids (two against two), 0.67 on Zen 1 and Zen 2
    // (whose scaled two-component LEA is itself 2 cycles) and 1.00 on Zen 3
    // through Zen 5.
    TARGET_SLOW_LEA3 = 1u << 0,
    // POPCNT's destination is a phantom input, so an unrelated writer
    // serializes the count behind it. Sandy Bridge through Cascade Lake,
    // measured by uops.info at 3 cycles of latency from the destination.
    TARGET_POPCNT_FALSE_DEP = 1u << 1,
    // A 66-prefixed imm16 MOV pays the length-changing prefix stall. The
    // Pentium 4 through Nehalem do, Sandy Bridge through Skylake do not
    // ("mov ax,1234 has no penalty"), and Ice Lake onward do again. The
    // arithmetic and logic forms pay on every Intel big core and carry no
    // bit here. The Atom line has never paid it at all.
    TARGET_LCP_ON_MOV = 1u << 2,
    // SUB r, r is NOT recognized as independent of its input, so it carries
    // a false dependency the XOR idiom breaks. True only on the low-power
    // line: "SUB, SBB and CMP instructions are not recognized in this way"
    // (Agner Fog, microarchitecture.pdf, Silvermont). Intel's big cores and
    // AMD list XOR and SUB together, where the rewrite buys nothing.
    TARGET_SUB_FALSE_DEP = 1u << 3,
    // TZCNT and LZCNT no longer treat their destination as a phantom input.
    // They did through Broadwell, the same erratum class as POPCNT's, which
    // is why this bit is stated as the fix rather than the fault: the
    // defensive `mov r, <operand size>` in front of one is dead code where
    // the dependency is gone and the mitigation itself where it is not, so
    // the check that deletes it needs the *absence* of the erratum, and
    // target_requires can only ask for bits that are set. An unmeasured core
    // leaves it clear, which withholds the finding.
    TARGET_BITSCAN_DEP_FIXED = 1u << 4,
    // `MOV r32, r32` and `MOV r64, r64` are handled at rename, so a register
    // copy costs no latency and no port. Agner Fog's tables (read 2026-09)
    // give latency 0 by renaming on Zen 1 through Zen 5 and 0-1 with "may be
    // eliminated" on Ivy Bridge through Coffee Lake, against a full cycle on
    // p0156 with no elimination on Sandy Bridge, Ice Lake and Tiger Lake.
    // The rewrite that needs this replaces an independent immediate with a
    // dependent copy, so without elimination it trades a cycle for bytes --
    // the slow-LEA situation again, one instruction over.
    //
    // SANDYBRIDGE spans cores that disagree here, Sandy Bridge lacking the
    // elimination that Ivy Bridge onward has, and takes the conservative
    // member.
    //
    // Measured 2026-12-14 with tools/ubench (moveelim group) on EC2: an ADD
    // chain with a copy spliced between each pair of ADDs, over the bare
    // chain, is 1.00 on Sapphire, Emerald and Granite Rapids and on Zen 1
    // through Zen 5 (every copy free) and 1.16 on Haswell, Broadwell and
    // Cascade Lake (most of them). Ice Lake-SP measured 1.20, like Skylake,
    // against Agner's "no elimination"; ICELAKE keeps the tables' answer,
    // which may describe the client parts EC2 does not have, and the
    // measured server cores from Sapphire Rapids on have their own target.
    TARGET_MOVE_ELIM = 1u << 5,
};

static uint32_t target_properties(enum x86lint_target target)
{
    switch (target) {
    case X86LINT_TARGET_SANDYBRIDGE:
        return TARGET_SLOW_LEA3 | TARGET_POPCNT_FALSE_DEP;
    case X86LINT_TARGET_SKYLAKE:
        // Where the two differ: the bit-scan false dependency ends at
        // Broadwell, while POPCNT's runs on to Cascade Lake.
        return TARGET_SLOW_LEA3 | TARGET_POPCNT_FALSE_DEP |
               TARGET_BITSCAN_DEP_FIXED | TARGET_MOVE_ELIM;
    case X86LINT_TARGET_ICELAKE:
        return TARGET_LCP_ON_MOV | TARGET_BITSCAN_DEP_FIXED;
    case X86LINT_TARGET_ZEN:
        return TARGET_BITSCAN_DEP_FIXED | TARGET_MOVE_ELIM;
    case X86LINT_TARGET_SAPPHIRERAPIDS:
        // Ice Lake's row with move elimination, which these cores were
        // measured to have. The three-component LEA is two cycles here,
        // what the pair it replaces costs, so the fold is not withheld. The
        // MOV LCP stall is unmeasured and kept as Ice Lake has it.
        return TARGET_LCP_ON_MOV | TARGET_BITSCAN_DEP_FIXED |
               TARGET_MOVE_ELIM;
    case X86LINT_TARGET_SILVERMONT:
        // No LCP stall at all, and the one core where the SUB zeroing idiom
        // is worth rewriting. The LEA row is left set: Agner's tables give
        // the low-power line no three-component figure, and an unmeasured
        // core keeps the conservative answer.
        return TARGET_SLOW_LEA3 | TARGET_SUB_FALSE_DEP;
    case X86LINT_TARGET_GENERIC:
    default:
        // Every penalty at once: report only what is worth doing everywhere.
        return TARGET_SLOW_LEA3 | TARGET_POPCNT_FALSE_DEP |
               TARGET_LCP_ON_MOV | TARGET_SUB_FALSE_DEP;
    }
}

static const struct {
    const char *name;
    enum x86lint_target target;
} target_names[] = {
    {"generic",     X86LINT_TARGET_GENERIC},
    {"sandybridge", X86LINT_TARGET_SANDYBRIDGE},
    {"skylake",     X86LINT_TARGET_SKYLAKE},
    {"icelake",     X86LINT_TARGET_ICELAKE},
    {"zen",         X86LINT_TARGET_ZEN},
    {"silvermont",  X86LINT_TARGET_SILVERMONT},
    {"sapphirerapids", X86LINT_TARGET_SAPPHIRERAPIDS},
};

static const struct {
    const char *name;
    uint32_t klass;
} class_names[] = {
    {"rewrite",  X86LINT_CLASS_REWRITE},
    {"advisory", X86LINT_CLASS_ADVISORY},
    {"security", X86LINT_CLASS_SECURITY},
    {"correctness", X86LINT_CLASS_CORRECTNESS},
    {"all",      X86LINT_CLASS_REWRITE | X86LINT_CLASS_ADVISORY |
                 X86LINT_CLASS_SECURITY | X86LINT_CLASS_CORRECTNESS},
};

const char *x86lint_class_name(uint32_t klass)
{
    for (size_t i = 0; i < sizeof(class_names) / sizeof(class_names[0]); ++i) {
        if (class_names[i].klass == klass) {
            return class_names[i].name;
        }
    }
    return NULL;
}

bool x86lint_class_parse(const char *name, uint32_t *out)
{
    for (size_t i = 0; i < sizeof(class_names) / sizeof(class_names[0]); ++i) {
        if (strcmp(name, class_names[i].name) == 0) {
            *out = class_names[i].klass;
            return true;
        }
    }
    return false;
}

const char *x86lint_target_name(enum x86lint_target target)
{
    for (size_t i = 0; i < sizeof(target_names) / sizeof(target_names[0]); ++i) {
        if (target_names[i].target == target) {
            return target_names[i].name;
        }
    }
    return NULL;
}

bool x86lint_target_parse(const char *name, enum x86lint_target *out)
{
    for (size_t i = 0; i < sizeof(target_names) / sizeof(target_names[0]); ++i) {
        if (strcmp(name, target_names[i].name) == 0) {
            *out = target_names[i].target;
            return true;
        }
    }
    return false;
}

struct check_entry {
    bool (*fn)(const xed_decoded_inst_t *);
    const char *name;
    // Status flags that the suggested replacement would either no longer
    // produce or compute differently from the original instruction. The
    // dispatcher suppresses the finding when any of these flags might be
    // read downstream before being overwritten. 0 for checks with no flag
    // soundness concern.
    uint32_t flag_concerns;
    // Optional hook for a rewrite that changes only the upper 32 bits of a
    // register (the 32-bit zero-extension). Given the decoded instruction it
    // returns the 64-bit GPR whose bits 32-63 are at stake, or XED_REG_INVALID
    // for none; the dispatcher then suppresses the finding when
    // reg_upper32_live_after reports those bits live. NULL for checks with no
    // such concern.
    xed_reg_enum_t (*reg_concern)(const xed_decoded_inst_t *);
    // Whether writes_zero_extended_32's backward escape may override a live
    // reg_concern verdict: when the immediately preceding instruction already
    // zeroed the register's bits 32-63, the identity family's rewrite --
    // DELETING the instruction -- makes the deletion state-preserving, so the
    // finding stands even with those bits live downstream. True for exactly
    // those checks. It must stay false for a rewrite that still writes the
    // register (lea r64 -> lea r32 swaps the address's upper half for zeros):
    // there the predecessor's zeros are overwritten either way and prove
    // nothing.
    bool reg_zx_escape;
    // Instruction-set extensions (enum x86lint_extensions bits) the suggested
    // replacement requires. The dispatcher skips the row unless the caller
    // enabled every one of them: on a target not known to support the
    // extension the finding would not be actionable. 0 (the default) for the
    // baseline checks, whose replacements any x86-64 CPU executes.
    uint32_t ext_required;
    // Target properties (TARGET_* bits) the suggested replacement needs to be
    // worth making. The dispatcher skips the row unless the selected target
    // has them all; 0 (the default) for a rewrite that pays on every core.
    // Declared last so the table's positional initializers keep their
    // meaning.
    uint32_t target_requires;
    // Which kind of finding this is (enum x86lint_classes, a single bit).
    // 0 reads as X86LINT_CLASS_REWRITE, so every row that does not say
    // otherwise is a verified rewrite.
    uint32_t klass;
    // True for a row whose advice is to delete the instruction outright rather
    // than spell it differently. Every later row is then reporting how to
    // encode an instruction that should not be there at all, so the dispatcher
    // stops after emitting this one: one site, one finding, and the stronger
    // claim, the rule the constant-condition rows already follow against
    // "redundant TEST after flags". A row that sets this must come before the
    // encoding rows it supersedes.
    bool deletes_instruction;
};

// check_suboptimal_nops is not in the table: it takes the raw byte stream
// (not a decoded instruction) and reports a 2-instruction window.
static const struct check_entry checks[] = {
    // First, and deliberately: a compare nothing reads wants deleting, which
    // makes every encoding finding below moot on the same instruction.
    {check_dead_compare,               "dead compare",                    FLAG_ARITH,
                                       NULL, false, 0, 0, 0, true},
    {check_oversized_immediate,        "oversized immediate",             0},
    {check_oversized_test_immediate,   "oversized TEST immediate",        0},
    {check_test_minus_one,             "redundant TEST immediate",        0},
    {check_oversized_add_sub_128,      "oversized ADD/SUB 128",           FLAG_CF},
    {check_oversized_logic_immediate,  "oversized AND/OR/XOR immediate",  FLAG_ZF | FLAG_SF,
                                       reg0_upper32_concern},
    {check_lcp_imm16,                  "length-changing prefix stall",    0,
                                       NULL, false, 0, 0,
                                       X86LINT_CLASS_ADVISORY},
    {check_lcp_imm16_mov,              "length-changing prefix stall",    0,
                                       NULL, false, 0, TARGET_LCP_ON_MOV,
                                       X86LINT_CLASS_ADVISORY},
    {check_unneeded_rex,               "unneeded REX prefix",             0},
    {check_cmp_zero,                   "suboptimal CMP zero",             0},
    {check_mov_zero,                   "suboptimal MOV zero",             FLAG_ARITH},
    {check_implicit_register,          "unneeded explicit register",      0},
    {check_implicit_immediate,         "unneeded explicit immediate",     0},
    {check_and_strength_reduce,        "suboptimal AND immediate",        FLAG_ARITH},
    {check_and_minus_one,              "redundant AND immediate",         0, reg0_upper32_concern, true},
    {check_and_zero,                   "suboptimal AND zero",             0},
    {check_xor_to_not,                 "suboptimal XOR immediate",        FLAG_ARITH},
    {check_superfluous_lock_prefix,    "unneeded LOCK prefix",            0},
    {check_rep_ret,                    "unneeded REP prefix on RET",      0},
    {check_notrack_call,               "IBT-bypassing NOTRACK call",      0,
                                       NULL, false, 0, 0,
                                       X86LINT_CLASS_SECURITY},
    {check_xchg_accumulator,           "oversized XCHG encoding",         0},
    {check_oversized_branch,           "oversized branch displacement",   0},
    {check_branch_to_next,             "branch to the next instruction",  0},
    {check_mov_self,                   "redundant MOV reg, reg",          0, reg0_upper32_concern, true},
    {check_cmov_self,                  "redundant CMOVcc reg, reg",       0, reg0_upper32_concern, true},
    {check_lane0_extract,              "suboptimal lane-0 extract",       0},
    {check_add_sub_zero,               "redundant ADD/SUB zero",          0, reg0_upper32_concern, true},
    {check_or_xor_zero,                "redundant OR/XOR zero",           0, reg0_upper32_concern, true},
    {check_inc_dec,                    "oversized ADD/SUB one",           FLAG_CF},
    {check_mov_modrm_imm,              "oversized MOV encoding",          0},
    {check_unneeded_sib,               "unneeded SIB byte",               0},
    {check_unneeded_zero_displacement, "unneeded zero displacement",      0},
    {check_oversized_displacement,     "oversized displacement",          0},
    {check_unneeded_movsxd,            "unneeded MOVSXD",                 0},
    {check_unneeded_movsx,             "unneeded MOVSX",                  0},
    {check_sub_self,                   "suboptimal SUB reg, reg",         0,
                                       NULL, false, 0, TARGET_SUB_FALSE_DEP},
    {check_or_and_self,                "suboptimal OR/AND reg, reg",      0, reg0_upper32_concern, true},
    {check_imul_to_lea,                "suboptimal IMUL constant",        FLAG_CF | FLAG_OF, imul_identity_upper_concern, true},
    {check_lea_to_mov,                 "suboptimal LEA",                  0},
    {check_lea_to_add,                 "suboptimal LEA",                  FLAG_ARITH},
    {check_oversized_lea_width,        "oversized LEA width",             0, lea_width_upper_concern},
    {check_shift_zero,                 "redundant shift/rotate by zero",  0, reg0_upper32_concern, true},
    {check_shl_one,                    "suboptimal SHL one",              0},
    {check_missing_shlx,               "missing SHLX/SHRX/SARX",          FLAG_ARITH, reg0_upper32_concern, false, X86LINT_EXT_BMI2},
    {check_sse_mov_opcode,             "suboptimal SSE MOV opcode",       0},
    {check_sse_zero_idiom,             "suboptimal SSE zero idiom",       0},
    {check_oversized_evex,             "oversized EVEX encoding",         0},
    {check_oversized_vex,              "oversized VEX encoding",          0},
    {check_vex_operand_order,          "suboptimal VEX operand order",    0},
    {check_vpermil_shufps,             "suboptimal VPERMILPS",            0},
};

// Multi-instruction peephole (the first analysis to span two instructions,
// hence the raw-stream signature rather than a check_entry). A flag-setting ALU
// that writes a register -- ADD/SUB/ADC/SBB/AND/OR/XOR/INC/DEC/NEG -- sets
// SF/ZF/PF from the value it stores, so an immediately following test reg, reg
// on that same register recomputes flags the ALU already produced. The test is
// dead: a downstream Jcc/SETcc/CMOVcc can read the ALU's flags directly.
//
//   dec ecx ; test ecx, ecx ; ...     ->   dec ecx ; ...
//   and eax, ebx ; test eax, eax ; je ->   and eax, ebx ; je
//
// `producer` is the already-decoded instruction ending at `test_offset`; on a
// match the redundant test is decoded into *test_out and the function returns
// true, leaving the caller to report at test_offset (the removable
// instruction).
//
// Soundness. test reg, reg sets SF/ZF/PF from reg and clears CF and OF (AF is
// undefined and unobservable in 64-bit mode). Because the ALU wrote reg, its
// SF/ZF/PF equal the test's exactly -- so the test's register must match the
// ALU's destination at the same width; add eax, ..; test rax, rax would read SF
// at bit 63 rather than bit 31 and is rejected. The only possible divergence is
// CF/OF:
//   * AND/OR/XOR clear CF and OF just as test does, so the test is a pure
//     duplicate: removing it changes nothing and the finding is unconditional
//     (it fires even through a following flag-reading branch).
//   * ADD/SUB/ADC/SBB/NEG write CF/OF from the arithmetic, and INC/DEC write OF
//     while leaving CF untouched; either way CF/OF may differ from the test's
//     zeroes. Dropping the test then exposes the ALU's CF/OF downstream, so the
//     finding is gated on flags_live_after showing CF and OF dead past the test
//     (a following jb, seto, or adc keeps it). That walk is conservative at any
//     branch, so an arithmetic producer whose test feeds a Jcc is left
//     unflagged -- only its straight-line and RET cases fire.
//
// Only test reg, reg is matched. cmp reg, 0 sets the same flags but is already
// check_cmp_zero's finding (rewritten to test reg, reg), after which this check
// catches the residue -- the two compose rather than double-report. Shifts and
// rotates are excluded from the producer set (a masked or CL count of zero
// leaves the flags untouched, so the test would not be redundant), as are IMUL,
// MUL, and the bit-scan ops, which leave SF/ZF/PF undefined.
// Bitmap of incoming edges, one bit per byte offset of the scanned buffer:
// the target of every decoded jmp/jcc/call/loop with a relative displacement
// that lands inside the buffer, and every ENDBR64 (see below). Built by a
// first pass walking the
// same decode-and-resync sweep as the scan proper (so it sees the identical
// instruction boundaries) and consulted by the multi-instruction peepholes:
// their rewrite replaces a WINDOW of instructions, which is sound only if
// control cannot enter the window's interior -- an incoming edge executes just
// the tail. The canonical trap is the scan loop
//
//   mov rbx, rax ; L: add rbx, 1 ; cmp byte [rbx], '-' ; je L
//
// where folding mov+add into lea rbx, [rax + 1] turns the loop increment into
// a per-iteration reset (observed in /usr/bin/bash and /usr/bin/git; four of
// the first five real-binary mov+add-imm findings were this shape). An edge to
// the window HEAD is harmless -- it executes the whole pattern, which the
// rewrite reproduces -- so only interior offsets suppress.
//
// One indirect edge is announced: under IBT an indirect branch may land only
// on an ENDBR64, so every ENDBR64 is the binary's own declaration of an entry
// and is marked as one. Before it was, a synthetic mov rax, rbx ; endbr64 ;
// add rax, rcx folded to LEA -- XED files ENDBR64 under category CET, which no
// gap predicate refuses. The corpus never paid: marking the pads changed none
// of the 35,333 findings on bash, libc, libcrypto, libstdc++ and ld.so
// (2026-09), since their mid-function pads follow a call (a setjmp return) or
// a jmp (glibc printf's jump-table labels), where the gap rules already stop.
// ENDBR32 is not a landing pad in 64-bit mode (cf. check_endbr64_target) and
// is left alone. Edges the sweep cannot see -- indirect branches onto unpadded
// code, notrack jump tables, entries from another section -- remain a
// documented residual risk of operating on raw bytes (design.md, "Linear
// sweep with resync").
//
// `calls` receives the subset that are the targets of a direct CALL, plus
// every ENDBR64: the offsets the scan can name as a function's entry rather
// than a label inside one (an ENDBR64 is usually the former and sometimes a
// jump-table label, which costs only recall). The frame-slot table needs that
// distinction for RBP, which is a frame pointer for a whole function or not
// at all (see frame_step). NULL leaves it uncollected.
static uint8_t *collect_branch_targets(const uint8_t *inst, size_t len,
                                       uint8_t **backward, uint8_t **calls)
{
    *backward = calloc((len + 7) / 8, 1);
    if (calls != NULL) {
        *calls = calloc((len + 7) / 8, 1);
    }
    uint8_t *targets = calloc((len + 7) / 8, 1);
    if (targets == NULL) {
        return NULL;    // branch_target_in treats this as every-offset-hit
    }

    for (size_t offset = 0; offset < len;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            offset += 1;    // resync exactly as the scan proper does
            continue;
        }
        size_t next = offset + xed_decoded_inst_get_length(&xedd);
        // An ENDBR64 is an indirect-branch landing pad: the one incoming edge
        // the binary announces. Mark it as an entry of its own.
        if (xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_ENDBR64) {
            targets[offset >> 3] |= (uint8_t) (1u << (offset & 7));
            if (calls != NULL && *calls != NULL) {
                (*calls)[offset >> 3] |= (uint8_t) (1u << (offset & 7));
            }
        }
        // A nonzero branch-displacement width marks every direct relative
        // transfer (jmp/jcc rel8/rel32, call rel32, loop/jrcxz); indirect
        // forms carry none.
        if (xed_decoded_inst_get_branch_displacement_width_bits(&xedd) != 0) {
            int64_t target = (int64_t) next +
                xed_decoded_inst_get_branch_displacement(&xedd);
            if (target >= 0 && (uint64_t) target < (uint64_t) len) {
                targets[target >> 3] |= (uint8_t) (1u << (target & 7));
                if (calls != NULL && *calls != NULL &&
                    xed_decoded_inst_get_category(&xedd) ==
                        XED_CATEGORY_CALL) {
                    (*calls)[target >> 3] |= (uint8_t) (1u << (target & 7));
                }
                if ((uint64_t) target <= offset && *backward != NULL) {
                    (*backward)[target >> 3] |=
                        (uint8_t) (1u << (target & 7));
                }
            }
        }
        offset = next;
    }
    return targets;
}

// True when any collected direct branch target lands in [lo, hi) -- for a
// multi-instruction window, the offsets after its head. Conservatively true
// when the map failed to allocate.
static bool branch_target_in(const uint8_t *targets, size_t lo, size_t hi)
{
    if (targets == NULL) {
        return true;
    }
    for (size_t t = lo; t < hi; ++t) {
        if (targets[t >> 3] & (1u << (t & 7))) {
            return true;
        }
    }
    return false;
}

// An instruction the redundant-TEST fold may look through on its way to the
// test. Both halves of the pattern have to survive it: the flags the producer
// left, and the value the test would read.
//
// So it must write no flag -- a write, "undefined" per the SDM, or a
// conditional one (a shift by CL writes none for a masked count of zero, but
// may), all replace what the producer set, leaving the test no longer a
// duplicate of it -- and must not write the tested register at any width. It
// must not transfer control either, since the fold reasons about one
// straight-line path.
//
// Reading either is fine, and is where this parts company with
// apx_ndd_gap_independent, which rejects any mention of its destination: an
// instruction that reads the flags reads the producer's both before and after
// the test is dropped, and one that reads the register (a store spilling it,
// say) leaves the value the test would have seen. Neither can tell the
// difference, and both are common enough between a compare and its branch to
// be worth looking through -- a store sits in one of the go sites this
// window was measured on.
static bool flags_gap_transparent(const xed_decoded_inst_t *gap,
                                  xed_reg_enum_t dest_enc)
{
    xed_category_enum_t category = xed_decoded_inst_get_category(gap);
    if (category == XED_CATEGORY_CALL ||
        category == XED_CATEGORY_RET ||
        category == XED_CATEGORY_UNCOND_BR ||
        category == XED_CATEGORY_COND_BR ||
        category == XED_CATEGORY_SYSCALL ||
        category == XED_CATEGORY_SYSRET ||
        category == XED_CATEGORY_INTERRUPT) {
        return false;
    }

    const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(gap);
    if (fi != NULL &&
        (flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
         flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi))) != 0) {
        return false;
    }

    const xed_inst_t *xi = xed_decoded_inst_inst(gap);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        // The memory-addressing names carry the stack-pointer updates, which
        // XED reports nowhere else: push writes RSP through BASE0.
        if ((!xed_operand_is_register(name) &&
             !xed_operand_is_memory_addressing_register(name)) ||
            !xed_operand_written(operand)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(gap, name)) == dest_enc) {
            return false;
        }
    }
    return true;
}

// True when every flag in `concerns` is dead past an instruction ending at
// `after`, looking through one directly following Jcc that reads none of
// them. Such a Jcc passes the flags through untouched, so the walk splits
// there and requires both successors dead: the fall-through, and the direct
// target, which may lie behind (a loop's back edge onto its own producer is
// the common case, and the producer's write ends the walk there). A target
// outside the buffer is conservatively live. Any other follower takes the
// straight-line walk, which is conservative at every branch -- and so, before
// the split existed, at the Jcc that is these checks' commonest consumer.
// No guard is needed against an edge onto the Jcc itself: the Jcc is not
// rewritten, and a path that jumps straight to it never ran the instruction
// in question, so its flags arrive unchanged either way. `call_kills` is
// flags_live_after_ext's.
static bool flags_dead_past_jcc(const uint8_t *inst, size_t len, size_t after,
                                uint32_t concerns, bool call_kills)
{
    if (after < len) {
        xed_decoded_inst_t jcc;
        decode_init(&jcc);
        if (xed_decode(&jcc, inst + after, len - after) == XED_ERROR_NONE) {
            uint32_t reads;
            switch (xed_decoded_inst_get_iclass(&jcc)) {
            case XED_ICLASS_JZ:
            case XED_ICLASS_JNZ:
                reads = FLAG_ZF;
                break;
            case XED_ICLASS_JS:
            case XED_ICLASS_JNS:
                reads = FLAG_SF;
                break;
            case XED_ICLASS_JP:
            case XED_ICLASS_JNP:
                reads = FLAG_PF;
                break;
            case XED_ICLASS_JB:
            case XED_ICLASS_JNB:
                reads = FLAG_CF;
                break;
            case XED_ICLASS_JO:
            case XED_ICLASS_JNO:
                reads = FLAG_OF;
                break;
            case XED_ICLASS_JBE:
            case XED_ICLASS_JNBE:
                reads = FLAG_CF | FLAG_ZF;
                break;
            case XED_ICLASS_JL:
            case XED_ICLASS_JNL:
                reads = FLAG_SF | FLAG_OF;
                break;
            case XED_ICLASS_JLE:
            case XED_ICLASS_JNLE:
                reads = FLAG_ZF | FLAG_SF | FLAG_OF;
                break;
            default:
                reads = concerns;   // not a Jcc: no split
                break;
            }
            if ((reads & concerns) == 0) {
                size_t fall = after + xed_decoded_inst_get_length(&jcc);
                if (flags_live_after_ext(inst, len, fall, concerns,
                                         call_kills)) {
                    return false;
                }
                int64_t target = (int64_t) fall +
                    xed_decoded_inst_get_branch_displacement(&jcc);
                return target >= 0 && (uint64_t) target < (uint64_t) len &&
                    !flags_live_after_ext(inst, len, (size_t) target,
                                          concerns, call_kills);
            }
        }
    }
    return !flags_live_after_ext(inst, len, after, concerns, call_kills);
}

// The instruction starts a recursive-descent walk of the buffer reaches, as a
// bitmap; NULL on allocation failure, which reached_at reads as nothing
// reached. The walk starts at offset 0, at every function entry the caller
// installed (x86lint_summary_set_entries, the driver's symbols) and at every
// ENDBR64,
// follows fall-through and direct branches and calls, and stops at an
// unconditional jump, a return, a trap or an undecodable byte. Every seed is
// one the binary announces; none is taken from the sweep's own decoding, so
// a CALL or Jcc decoded out of data seeds nothing.
//
// This is the opposite approximation to the linear sweep the scan runs on.
// The sweep decodes every byte, so a jump table, a constant pool or padding
// that follows a JMP is decoded too, and yields instructions no path runs. A
// rewrite finding there is harmless noise; a finding that says the code is
// wrong is not, so undefined_flag_read reports only inside this map. What the
// map misses is code entered only by an indirect branch without a landing
// pad -- a switch case behind a notrack jump table, an exception landing pad,
// a function in a symbol-less blob called only through a table -- and that
// costs recall, never soundness. The map holds 84% of what the sweep decodes
// across 7,397 Fedora binaries, 80% of SpiderMonkey's Ion output and 97% of
// its Baseline output. It holds almost none of SpiderMonkey's
// baseline-compiled WebAssembly, where every function opens with an indirect
// tiering jump to its own next instruction and the module is one symbol, and
// a fifth of an unlinked kernel module.
static uint8_t *collect_reached(const uint8_t *inst, size_t len,
                                const x86lint_summary *summary)
{
    uint8_t *reached = calloc((len + 7) / 8, 1);
    size_t cap = 64, depth = 0;
    size_t *work = malloc(cap * sizeof(*work));
    if (reached == NULL || work == NULL) {
        free(reached);
        free(work);
        return NULL;
    }
    work[depth++] = 0;
    static const uint8_t endbr64[] = {0xF3, 0x0F, 0x1E, 0xFA};
    size_t nentries = summary != NULL ? summary->nentry_offsets : 0;
    for (size_t i = 1, e = 0; depth < cap; ++i) {
        // The installed entries first, then the landing pads.
        size_t seed;
        if (e < nentries) {
            if (summary->entry_offsets[e++] >= len) {
                --i;
                continue;
            }
            seed = (size_t) summary->entry_offsets[e - 1];
            --i;
        } else if (i + sizeof(endbr64) > len) {
            break;
        } else if (memcmp(inst + i, endbr64, sizeof(endbr64)) != 0) {
            continue;
        } else {
            seed = i;
        }
        work[depth++] = seed;
        if (depth == cap) {
            size_t *grown = realloc(work, 2 * cap * sizeof(*work));
            if (grown == NULL) {
                break;
            }
            work = grown;
            cap *= 2;
        }
    }

    while (depth > 0) {
        size_t offset = work[--depth];
        while (offset < len &&
               (reached[offset >> 3] & (1u << (offset & 7))) == 0) {
            xed_decoded_inst_t xedd;
            decode_init(&xedd);
            if (xed_decode(&xedd, inst + offset, len - offset) !=
                    XED_ERROR_NONE) {
                break;
            }
            reached[offset >> 3] |= (uint8_t) (1u << (offset & 7));
            size_t next = offset + xed_decoded_inst_get_length(&xedd);
            if (xed_decoded_inst_get_branch_displacement_width_bits(&xedd) !=
                    0) {
                int64_t target = (int64_t) next +
                    xed_decoded_inst_get_branch_displacement(&xedd);
                if (target >= 0 && (uint64_t) target < (uint64_t) len) {
                    if (depth == cap) {
                        size_t *grown =
                            realloc(work, 2 * cap * sizeof(*work));
                        if (grown == NULL) {
                            free(work);
                            free(reached);
                            return NULL;
                        }
                        work = grown;
                        cap *= 2;
                    }
                    work[depth++] = (size_t) target;
                }
            }
            xed_category_enum_t category =
                xed_decoded_inst_get_category(&xedd);
            xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
            if (category == XED_CATEGORY_UNCOND_BR ||
                category == XED_CATEGORY_RET ||
                category == XED_CATEGORY_SYSRET ||
                category == XED_CATEGORY_INTERRUPT ||
                ic == XED_ICLASS_UD0 || ic == XED_ICLASS_UD1 ||
                ic == XED_ICLASS_UD2 || ic == XED_ICLASS_HLT) {
                break;
            }
            offset = next;
        }
    }
    free(work);
    return reached;
}

static bool reached_at(const uint8_t *reached, size_t offset)
{
    return reached != NULL &&
        (reached[offset >> 3] & (1u << (offset & 7))) != 0;
}

// Correctness review item: an instruction that reads an arithmetic flag the
// last instruction to write it left undefined. The SDM (and AMD's manual)
// define no value for ZF/SF/PF after MUL and IMUL, for any flag after DIV and
// IDIV, for CF/OF/SF/PF after BSF and BSR, for OF after a shift or rotate by
// more than one, for PF after ANDN/BLSR/BZHI, and so on; a Jcc, SETcc, CMOVcc,
// ADC or SBB consuming one acts on whatever the core happened to leave there,
// which differs between vendors and generations. No compiler means to emit
// that, so the pair is a code-generator bug, or hand-written assembly leaning
// on what the cores of its day did (OpenBLAS's `sar reg, N ; jle`, the only
// hits in a sweep of Fedora 45). Nothing here is a rewrite: the fix is a TEST or CMP
// the generator forgot, and only its author knows of what.
//
// `producer` is the instruction ending at `next`. The walk runs forward from
// there and reports the first instruction that reads a flag still undefined,
// at that instruction. It claims only what straight-line code proves:
//
//   * The producer's flag write must be unconditional. A shift or rotate by
//     CL, or by an immediate the mask reduces to zero, leaves every flag as
//     it was when the count is zero, so the old -- defined -- value can reach
//     the reader; XED marks those may_write and they produce nothing here.
//   * A flag any later instruction writes, defines or leaves undefined is
//     dropped. Defined, it is no longer the producer's; undefined again, it
//     belongs to that instruction's own walk, which is what keeps one reader
//     from being reported twice. A may_write instruction is treated the same
//     way, conservatively.
//   * A conditional branch that reads none of the tracked flags is looked
//     through along its fall-through, which is a real path: `imul ; jo slow ;
//     jz zero` reads an undefined ZF whenever the multiply does not overflow.
//   * Any other control transfer ends the walk: a call or return hands over
//     flags no ABI defines, and an unconditional jump leaves the buffer's
//     straight line.
//   * A direct branch target after the producer ends it too. The fall-through
//     into such a label is still a path, but the reader there was written for
//     the flags its other predecessors set, and when the "producer" is really
//     padding or data ahead of the label there is no such path at all.
//   * The producer must be code some path reaches (collect_reached, which
//     the dispatcher consults). A linear sweep also decodes the jump tables
//     and constants a JIT lays down between its functions, and a pointer or
//     a double decodes into an IMUL or a DIV with a Jcc behind it often
//     enough: 120 times in 162M instructions of SpiderMonkey's JetStream 3
//     output, every one of them data.
//   * PUSHF and LAHF read every flag in order to save it, not to act on it,
//     so they are not readers; neither is a REP-prefixed string compare,
//     whose ZF read is of the flag its own previous iteration wrote.
//
// AF is not tracked, as nowhere in this file: nothing in 64-bit mode but
// LAHF and PUSHF reads it.
static bool undefined_flag_read(const uint8_t *inst, size_t len,
                                const uint8_t *branch_targets, size_t next,
                                const xed_decoded_inst_t *producer,
                                xed_decoded_inst_t *reader,
                                size_t *reader_offset)
{
    const int MAX_LOOKAHEAD = 16;
    const xed_simple_flag_t *pfi = xed_decoded_inst_get_rflags_info(producer);
    if (pfi == NULL || xed_simple_flag_get_may_write(pfi)) {
        return false;
    }
    uint32_t undefined =
        flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(pfi));

    size_t offset = next;
    for (int step = 0; step < MAX_LOOKAHEAD && offset < len && undefined != 0;
         ++step) {
        if (branch_target_in(branch_targets, offset, offset + 1)) {
            return false;
        }
        decode_init(reader);
        if (xed_decode(reader, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        xed_category_enum_t category = xed_decoded_inst_get_category(reader);
        if (category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return false;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(reader);
        if (fi != NULL) {
            xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(reader);
            bool saves = ic == XED_ICLASS_PUSHF || ic == XED_ICLASS_PUSHFD ||
                         ic == XED_ICLASS_PUSHFQ || ic == XED_ICLASS_LAHF;
            bool rep = xed_operand_values_has_real_rep(
                xed_decoded_inst_operands_const(reader));
            if (rep) {
                return false;
            }
            if (!saves &&
                (flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) &
                 undefined) != 0) {
                *reader_offset = offset;
                return true;
            }
            undefined &=
                ~(flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
                  flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi)));
        }
        offset += xed_decoded_inst_get_length(reader);
    }
    return false;
}

// The window checks whose producer sets SF/ZF/PF exactly as the TEST would
// and differs from it only on CF and OF: those two dead past the TEST, through
// a JZ/JNZ, JS/JNS or JP/JNP. See flags_dead_past_jcc.
static bool cfof_dead_past_test(const uint8_t *inst, size_t len, size_t after,
                                bool call_kills)
{
    return flags_dead_past_jcc(inst, len, after, FLAG_CF | FLAG_OF,
                               call_kills);
}

// TEST of a legacy register against a mask confined to bits 15:8, which the
// high-byte register tests in an imm8:
//   test eax, 0x300    a9 00030000        (5 bytes)  ->  test ah, 3   f6 c4 03
//   test ebx, 0x300    f7 c3 00030000     (6 bytes)  ->  test bh, 3   f6 c7 03
//   test rcx, 0x4000   48 f7 c1 00400000  (7 bytes)  ->  test ch, 0x40
//   test dx, 0x100     66 f7 c2 0001      (5 bytes)  ->  test dh, 1
// GCC emits the narrow form itself; clang and Go do not. It only reads the
// register, so the partial-register cost of *writing* AH does not arise.
//
// ZF is the same, since the mask confines the result to that byte, and CF and
// OF are cleared at any width. PF is not: it is the parity of the result's
// low byte, which the wide form leaves zero and the narrow form does not. SF
// differs when the mask has bit 15 and the operand is wider than 16 bits:
// the wide result's top bit is clear, the narrow one's is bit 15. Returns
// the flags that must be dead for the rewrite, or 0 when it does not apply.
//
// Only RAX, RBX, RCX and RDX have a high-byte name, and a memory operand is
// refused for the reason check_oversized_test_immediate gives.
static uint32_t test_high_byte_concerns(const xed_decoded_inst_t *xedd)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_TEST ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(xedd)) ||
        xed_decoded_inst_number_of_memory_operands(xedd) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(xedd) < 16) {
        return 0;
    }
    switch (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0))) {
    case XED_REG_RAX:
    case XED_REG_RBX:
    case XED_REG_RCX:
    case XED_REG_RDX:
        break;
    default:
        return 0;
    }
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX
                                    : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(xedd) & opmask;
    if (eff == 0 || (eff & ~(uint64_t) 0xff00) != 0) {
        return 0;
    }
    return FLAG_PF | ((width > 16 && (eff & 0x8000) != 0) ? FLAG_SF : 0);
}

// A CMP or TEST and its Jcc with one instruction between them, where putting
// that instruction ahead of the compare changes nothing but the order: the
// pair then decodes as one macro-op, and the three instructions keep their
// lengths, so the Jcc does not move.
//
// The pair has to be one that fuses once adjacent, and the claim is made only
// where both vendors agree, which keeps it off the target axis. uops.info
// lists CMP with JZ/JNZ, the four signed and the four unsigned jumps, and TEST
// with all sixteen, from Nehalem to Arrow Lake, for register, immediate and
// register-with-memory operands; `CMP/TEST mem, imm` fuses on no Intel core.
// Zen 5's retired-fused-instruction counter (TODO.md, "Macro-fusion,
// measured") shows a superset of that, less any RIP-relative operand. So: no
// memory operand beside an immediate, and none through RIP.
//
// The hoisted instruction must not see a difference. The compare writes only
// the flags, so it suffices that the instruction neither reads nor writes a
// flag (DF included, hence the unmasked sets), writes no register the compare
// reads, its address registers among them, and writes no memory when the
// compare reads memory, since the two might alias. It must fall through, and
// nothing may branch to it: an edge onto it arrives without the compare, and
// after the swap that offset holds something else. An edge onto the Jcc is
// harmless, since the Jcc stays where it was.
//
// A NOP between the halves is alignment someone asked for (Go pads its
// jcc-erratum pairs exactly there) and is left alone.
static bool compare_branch_split(const uint8_t *inst, size_t len,
                                 const uint8_t *branch_targets,
                                 size_t after_compare,
                                 const xed_decoded_inst_t *compare)
{
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(compare);
    if (cic != XED_ICLASS_CMP && cic != XED_ICLASS_TEST) {
        return false;
    }
    unsigned cmp_mems = xed_decoded_inst_number_of_memory_operands(compare);
    if (cmp_mems > 0) {
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(compare, 0);
        if (xed_decoded_inst_get_immediate_width_bits(compare) != 0 ||
            base == XED_REG_RIP || base == XED_REG_EIP) {
            return false;
        }
    }

    // The registers the compare reads, widened: its operands and whatever
    // addresses its memory operand.
    xed_reg_enum_t reads[8];
    unsigned nreads = 0;
    const xed_inst_t *ci = xed_decoded_inst_inst(compare);
    unsigned cnops = xed_inst_noperands(ci);
    for (unsigned i = 0; i < cnops; ++i) {
        xed_operand_enum_t name = xed_operand_name(xed_inst_operand(ci, i));
        if (!xed_operand_is_register(name) &&
            !xed_operand_is_memory_addressing_register(name)) {
            continue;
        }
        xed_reg_enum_t reg = xed_decoded_inst_get_reg(compare, name);
        if (reg == XED_REG_INVALID) {
            continue;
        }
        if (nreads == sizeof(reads) / sizeof(reads[0])) {
            return false;
        }
        reads[nreads++] = xed_get_largest_enclosing_register(reg);
    }
    // An explicit memory operand is the name MEM0, which is no register:
    // its base, index and segment come from the decoded instruction.
    for (unsigned m = 0; m < cmp_mems; ++m) {
        const xed_reg_enum_t addressing[] = {
            xed_decoded_inst_get_base_reg(compare, m),
            xed_decoded_inst_get_index_reg(compare, m),
            xed_decoded_inst_get_seg_reg(compare, m),
        };
        for (unsigned a = 0; a < 3; ++a) {
            if (addressing[a] == XED_REG_INVALID) {
                continue;
            }
            if (nreads == sizeof(reads) / sizeof(reads[0])) {
                return false;
            }
            reads[nreads++] =
                xed_get_largest_enclosing_register(addressing[a]);
        }
    }

    if (after_compare >= len) {
        return false;
    }
    xed_decoded_inst_t gap;
    decode_init(&gap);
    if (xed_decode(&gap, inst + after_compare, len - after_compare) !=
        XED_ERROR_NONE) {
        return false;
    }
    size_t jcc_offset = after_compare + xed_decoded_inst_get_length(&gap);

    switch (xed_decoded_inst_get_category(&gap)) {
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_COND_BR:
    case XED_CATEGORY_SYSCALL:
    case XED_CATEGORY_SYSRET:
    case XED_CATEGORY_SYSTEM:
    case XED_CATEGORY_INTERRUPT:
    case XED_CATEGORY_NOP:
    case XED_CATEGORY_WIDENOP:
        return false;
    default:
        break;
    }
    const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&gap);
    if (fi != NULL &&
        (xed_simple_flag_get_read_flag_set(fi)->flat |
         xed_simple_flag_get_written_flag_set(fi)->flat |
         xed_simple_flag_get_undefined_flag_set(fi)->flat) != 0) {
        return false;
    }
    unsigned gap_mems = xed_decoded_inst_number_of_memory_operands(&gap);
    if (cmp_mems > 0) {
        for (unsigned m = 0; m < gap_mems; ++m) {
            if (xed_decoded_inst_mem_written(&gap, m)) {
                return false;
            }
        }
    }
    const xed_inst_t *gi = xed_decoded_inst_inst(&gap);
    unsigned gnops = xed_inst_noperands(gi);
    for (unsigned i = 0; i < gnops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(gi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        // The memory-addressing names carry the stack-pointer updates, as in
        // flags_gap_transparent.
        if ((!xed_operand_is_register(name) &&
             !xed_operand_is_memory_addressing_register(name)) ||
            !xed_operand_written(operand)) {
            continue;
        }
        xed_reg_enum_t written = xed_get_largest_enclosing_register(
            xed_decoded_inst_get_reg(&gap, name));
        for (unsigned r = 0; r < nreads; ++r) {
            if (written == reads[r]) {
                return false;
            }
        }
    }

    if (jcc_offset >= len) {
        return false;
    }
    xed_decoded_inst_t jcc;
    decode_init(&jcc);
    if (xed_decode(&jcc, inst + jcc_offset, len - jcc_offset) !=
        XED_ERROR_NONE) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&jcc)) {
    case XED_ICLASS_JZ:
    case XED_ICLASS_JNZ:
    case XED_ICLASS_JL:
    case XED_ICLASS_JLE:
    case XED_ICLASS_JNL:
    case XED_ICLASS_JNLE:
    case XED_ICLASS_JB:
    case XED_ICLASS_JBE:
    case XED_ICLASS_JNB:
    case XED_ICLASS_JNBE:
        break;
    case XED_ICLASS_JS:
    case XED_ICLASS_JNS:
    case XED_ICLASS_JP:
    case XED_ICLASS_JNP:
    case XED_ICLASS_JO:
    case XED_ICLASS_JNO:
        if (cic != XED_ICLASS_TEST) {
            return false;   // Intel's CMP fuses with none of these
        }
        break;
    default:
        return false;
    }

    return !branch_target_in(branch_targets, after_compare, jcc_offset);
}

static bool flags_test_redundant(const uint8_t *inst, size_t len,
                                 const uint8_t *branch_targets,
                                 size_t after_producer,
                                 const xed_decoded_inst_t *producer,
                                 xed_decoded_inst_t *test_out,
                                 size_t *test_offset_out)
{
    uint32_t divergent;
    switch (xed_decoded_inst_get_iclass(producer)) {
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
        divergent = 0;
        break;
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_ADC:
    case XED_ICLASS_SBB:
    case XED_ICLASS_NEG:
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
        divergent = FLAG_CF | FLAG_OF;
        break;
    default:
        return false;
    }

    // The ALU's destination must be a register (skip add [mem], reg and the
    // like): the written register operand, which for these iclasses is the
    // first operand when it is not memory. A memory-destination form has no
    // written GPR at all and would otherwise leave the suppressed RFLAGS
    // operand in `dest`, so the class test is what rejects it.
    xed_reg_enum_t dest = XED_REG_INVALID;
    const xed_inst_t *xi = xed_decoded_inst_inst(producer);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (xed_operand_is_register(name) && xed_operand_written(op)) {
            dest = xed_decoded_inst_get_reg(producer, name);
            break;
        }
    }
    if (dest == XED_REG_INVALID || xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(dest);

    // test dest, dest, found within the shared window. The register must match
    // the producer's exactly, not merely enclose it: and eax, ebx clears bits
    // 63:32, so test rax, rax reads a sign bit the narrower test never sees.
    size_t cur = after_producer;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        decode_init(test_out);
        if (xed_decode(test_out, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(test_out);

        if (xed_decoded_inst_get_iclass(test_out) != XED_ICLASS_TEST ||
            xed_decoded_inst_number_of_memory_operands(test_out) > 0 ||
            xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG0) != dest ||
            xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG1) != dest) {
            // Not the test: an instruction the fold may look through if it
            // leaves the flags and the tested value alone.
            if (!flags_gap_transparent(test_out, dest_enc)) {
                return false;
            }
            cur = after;
            continue;
        }

        // An incoming direct edge onto any looked-through instruction or onto
        // the test reaches it without the producer, whose flags the rewrite
        // relies on; dropping the test would break that path.
        if (branch_target_in(branch_targets, after_producer, after)) {
            return false;
        }

        // Arithmetic producers diverge from the test on CF/OF; suppress while
        // either might still be read past the test, splitting at a Jcc that
        // reads neither (see cfof_dead_past_test). A call stays the general
        // walk's conservative LIVE here; only shift_test_redundant, whose
        // consumer branches straight to a cold-path call, opts out of that.
        if (divergent != 0 &&
            !cfof_dead_past_test(inst, len, after, false)) {
            return false;
        }
        *test_offset_out = cur;
        return true;
    }
    return false;
}

// Multi-instruction peephole, the shift sibling of flags_test_redundant. A
// SHL/SHR/SAR of a register whose count is statically nonzero -- an immediate
// whose masked value (& 63 for 64-bit operands, & 31 otherwise) is not zero,
// or the by-one D0/D1 forms -- sets SF/ZF/PF from its result exactly as
// test reg, reg on that register would, so the test recomputes flags the
// shift already produced:
//
//   shl rax, 1 ; test rax, rax ; jne L   ->   shl rax, 1 ; jne L
//
// The general fold excludes shifts because a CL or masked-to-zero count
// writes no flags (see flags_test_redundant); a statically nonzero count
// closes exactly that hole. The SDM defines SF/ZF/PF "according to the
// result" for every nonzero masked count (oversized counts included), so
// those three duplicate the test's unconditionally. The divergence is CF/OF:
// the test clears both where the shift leaves CF = the last bit shifted out
// (undefined for oversized counts) and OF defined only for count 1 -- so, as
// with the arithmetic producers, CF and OF must be dead past the test.
//
// Unlike the arithmetic producers, the dominant real-world consumer is a
// branch: rustc/LLVM emit shl rax, 1 ; test rax, rax ; jne for libstd's
// panic-counter check (x & ~(1 << 63)) == 0 -- X86ISelDAGToDAG's
// immediate-TEST shrink builds the SHL behind the shl-to-add pattern's back,
// and LLVM's compare peephole refuses shift counts 1-3 to keep the SHL
// convertible to LEA, leaving hundreds of dead tests in ordinary Rust
// binaries. The straight-line CF/OF walk is conservative at any branch, so
// that consumer gets the cmp_one_branch_foldable treatment instead: when the
// instruction after the test is a Jcc reading neither CF nor OF (JZ/JNZ,
// JS/JNS, JP/JNP), both successors are walked (an out-of-buffer target is
// conservatively rejected). Any other follower takes the straight-line walk.
// Every walk here uses the call-kills reading (flags_live_after_ext): flags
// do not survive a call in either ABI -- the argument the walk's RET case
// already rests on -- and the panic-counter branch targets the cold-path
// call directly, so the conservative reading would suppress the very shape
// this fold exists for.
// No guard is needed against an edge onto the Jcc itself: the Jcc is not
// rewritten, and a path that jumps straight to it never executed the test,
// so its flags arrive unchanged either way.
//
// Register destinations only (the CL form carries CL in REG1 and is not
// statically nonzero, cf. check_shl_one; a memory destination produces no
// register for the test to read). Rotates are no producers -- ROL/ROR write
// only CF/OF, never SF/ZF/PF -- and SHLD/SHRD are left out: an oversized
// count leaves their result undefined, not merely their CF. The test must
// match the shift's register at its exact width, may sit past
// flags_gap_transparent instructions within the shared window, and no direct
// edge may enter between producer and test. Reported at the test, the
// removable instruction. Composes with check_shl_one: shl reg, 1 ->
// add reg, reg preserves every flag this fold reasons about, so both
// rewrites apply together (add rax, rax ; jne).
static bool shift_test_redundant(const uint8_t *inst, size_t len,
                                 const uint8_t *branch_targets,
                                 size_t after_producer,
                                 const xed_decoded_inst_t *producer,
                                 xed_decoded_inst_t *test_out,
                                 size_t *test_offset_out)
{
    switch (xed_decoded_inst_get_iclass(producer)) {
    case XED_ICLASS_SHL:
    case XED_ICLASS_SHR:
    case XED_ICLASS_SAR:
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(producer) > 0) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(producer, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        return false;
    }
    // The CL-count form carries the count register as REG1 (cf.
    // check_shl_one); its runtime count may mask to zero, writing no flags.
    if (xed_decoded_inst_get_reg(producer, XED_OPERAND_REG1) == XED_REG_CL) {
        return false;
    }
    // The D0/D1 forms encode a count of 1 implicitly; the C0/C1 forms carry
    // an imm8 the hardware masks to 6 bits for 64-bit operands and 5
    // otherwise. Only a nonzero masked count writes SF/ZF/PF.
    uint64_t count = 1;
    if (xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(producer))) {
        count = xed_decoded_inst_get_unsigned_immediate(producer);
    }
    unsigned width = xed_decoded_inst_get_operand_width(producer);
    if ((count & (width == 64 ? 63 : 31)) == 0) {
        return false;
    }
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(dest);

    // test dest, dest within the shared window, past transparent gaps --
    // exactly as in flags_test_redundant.
    size_t cur = after_producer;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        decode_init(test_out);
        if (xed_decode(test_out, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(test_out);

        if (xed_decoded_inst_get_iclass(test_out) != XED_ICLASS_TEST ||
            xed_decoded_inst_number_of_memory_operands(test_out) > 0 ||
            xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG0) != dest ||
            xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG1) != dest) {
            if (!flags_gap_transparent(test_out, dest_enc)) {
                return false;
            }
            cur = after;
            continue;
        }

        // An incoming direct edge past the producer reaches the test without
        // the shift's flags.
        if (branch_target_in(branch_targets, after_producer, after)) {
            return false;
        }

        // CF/OF diverge and must be dead past the test, split at a following
        // Jcc that reads neither (see cfof_dead_past_test). Every walk uses
        // the call-kills reading: flags do not survive a call in either ABI,
        // and the motivating consumer branches straight to a cold-path call.
        if (!cfof_dead_past_test(inst, len, after, true)) {
            return false;
        }
        *test_offset_out = cur;
        return true;
    }
    return false;
}

// The arithmetic flags (FLAG_* bits) a TEST of a register with itself, or a
// CMP of it against an immediate, sets when the compared register holds
// `value`. AF is left out, as everywhere here.
static uint32_t known_compare_flags(const xed_decoded_inst_t *cmp,
                                    uint64_t value)
{
    unsigned int w = xed_decoded_inst_get_operand_width(cmp);
    uint64_t mask = w >= 64 ? UINT64_MAX : (((uint64_t) 1 << w) - 1);
    uint64_t a = value & mask;
    uint64_t r = a;
    uint32_t f = 0;
    if (xed_decoded_inst_get_iclass(cmp) == XED_ICLASS_CMP) {
        uint64_t b = (uint64_t) (int64_t)
            xed_decoded_inst_get_signed_immediate(cmp) & mask;
        r = (a - b) & mask;
        if (a < b) {
            f |= FLAG_CF;
        }
        if ((((a ^ b) & (a ^ r)) >> (w - 1)) & 1) {
            f |= FLAG_OF;
        }
    }
    if (r == 0) {
        f |= FLAG_ZF;
    }
    if ((r >> (w - 1)) & 1) {
        f |= FLAG_SF;
    }
    if ((__builtin_popcountll(r & 0xff) & 1) == 0) {
        f |= FLAG_PF;
    }
    return f;
}

// Whether a Jcc is taken under `flags` (FLAG_* bits); false for anything
// that is not one of the sixteen conditions.
static bool jcc_decided(xed_iclass_enum_t ic, uint32_t flags, bool *taken)
{
    bool cf = (flags & FLAG_CF) != 0, zf = (flags & FLAG_ZF) != 0;
    bool sf = (flags & FLAG_SF) != 0, of = (flags & FLAG_OF) != 0;
    bool pf = (flags & FLAG_PF) != 0;
    switch (ic) {
    case XED_ICLASS_JO:   *taken = of; break;
    case XED_ICLASS_JNO:  *taken = !of; break;
    case XED_ICLASS_JB:   *taken = cf; break;
    case XED_ICLASS_JNB:  *taken = !cf; break;
    case XED_ICLASS_JZ:   *taken = zf; break;
    case XED_ICLASS_JNZ:  *taken = !zf; break;
    case XED_ICLASS_JBE:  *taken = cf || zf; break;
    case XED_ICLASS_JNBE: *taken = !cf && !zf; break;
    case XED_ICLASS_JS:   *taken = sf; break;
    case XED_ICLASS_JNS:  *taken = !sf; break;
    case XED_ICLASS_JP:   *taken = pf; break;
    case XED_ICLASS_JNP:  *taken = !pf; break;
    case XED_ICLASS_JL:   *taken = sf != of; break;
    case XED_ICLASS_JNL:  *taken = sf == of; break;
    case XED_ICLASS_JLE:  *taken = zf || sf != of; break;
    case XED_ICLASS_JNLE: *taken = !zf && sf == of; break;
    default:
        return false;
    }
    return true;
}

// The shared tail of the two constant-condition checks below: from
// `after_compare`, find the first instruction that reads a flag and decide
// whether it is a consumer this rewrite reaches. The compare above it has set
// every flag from operands known at assembly time, so any Jcc, CMOVcc or SETcc
// found here has an outcome decided at assembly time. Anything that writes a
// flag first leaves the consumer reading something other than those constants,
// and anything that transfers control ends the straight-line path.
//
// The side-entry gate spans the whole site, from `after_producer` through the
// consumer: a direct edge onto the compare, onto anything between, or onto the
// consumer itself arrives without having executed the producer, so the value
// the compare reads on that path is not the known one. This is stricter than
// the redundant-TEST checks', which gate only the producer-to-compare span on
// the argument that a path jumping to the consumer sees the flags unchanged --
// true when the rewrite merely deletes a compare, false when the whole claim
// is about the consumer.
//
// The rewrite deletes the compare, so the consumer is not the only reader it
// must answer for: every flag the compare set is gone, and whatever reads one
// past the consumer -- a second CMOVcc on the same compare, an ADC, the
// caller of a function that returns in the flags -- would see the older
// value. So the compare's flags must be dead past the consumer
// (flags_live_after_ext, with a call ending the walk as the ABI allows). For
// a Jcc that means past the successor it decides on: `flags` is what the
// compare sets (known_compare_flags), which says whether the branch is taken,
// and the side never executed need not be dead. tools/rwfuzz ran the deletion
// past such readers: 345 of 1,948 findings of the immediate arm and 31 of
// 1,722 of the zeroing arm mismatched at 10,000 programs. Requiring both
// successors instead lost 65 of the 94 immediate-arm findings in Mozilla's
// libxul, nearly all to a never-executed side whose walk ended at a JMP.
static bool constant_condition_consumed(const uint8_t *inst, size_t len,
                                        const uint8_t *branch_targets,
                                        size_t after_producer,
                                        size_t after_compare, uint32_t flags,
                                        struct partners *with)
{
    size_t consumer = after_compare;
    for (int step = 0; step < APX_NDD_WINDOW - 1; ++step) {
        if (consumer >= len) {
            return false;
        }
        xed_decoded_inst_t user;
        decode_init(&user);
        if (xed_decode(&user, inst + consumer, len - consumer) !=
            XED_ERROR_NONE) {
            return false;
        }
        size_t after_consumer = consumer + xed_decoded_inst_get_length(&user);

        if (branch_target_in(branch_targets, after_producer, after_consumer)) {
            return false;
        }

        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&user);
        uint32_t read = fi == NULL ? 0 :
            flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
        uint32_t written = fi == NULL ? 0 :
            (flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
             flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi)));
        xed_category_enum_t category = xed_decoded_inst_get_category(&user);

        if (read != 0) {
            partners_add(with, consumer);
            // Only the three condition-consuming families are rewritten by a
            // decided condition. Others that read a flag (ADC and SBB read CF,
            // which is likewise constant here) would need their own rewrite
            // and are left alone.
            if (category == XED_CATEGORY_CMOV ||
                category == XED_CATEGORY_SETCC) {
                return !flags_live_after_ext(inst, len, after_consumer,
                                             FLAG_ARITH, true);
            }
            bool taken;
            if (category != XED_CATEGORY_COND_BR ||
                !jcc_decided(xed_decoded_inst_get_iclass(&user), flags,
                             &taken)) {
                return false;
            }
            if (!taken) {
                return !flags_live_after_ext(inst, len, after_consumer,
                                             FLAG_ARITH, true);
            }
            int64_t target = (int64_t) after_consumer +
                xed_decoded_inst_get_branch_displacement(&user);
            return target >= 0 && (uint64_t) target < (uint64_t) len &&
                !flags_live_after_ext(inst, len, (size_t) target, FLAG_ARITH,
                                      true);
        }
        if (written != 0) {
            return false;
        }
        switch (category) {
        case XED_CATEGORY_CALL:
        case XED_CATEGORY_RET:
        case XED_CATEGORY_UNCOND_BR:
        case XED_CATEGORY_COND_BR:      // JRCXZ and LOOP read no flag
        case XED_CATEGORY_SYSCALL:
        case XED_CATEGORY_SYSRET:
        case XED_CATEGORY_INTERRUPT:
            return false;
        default:
            break;
        }
        consumer = after_consumer;
    }
    return false;
}

// The bits of the enclosing 64-bit register a GPR name covers, as the
// half-open range [lo, hi). AL is [0, 8), AH is [8, 16), AX [0, 16), EAX
// [0, 32) and RAX [0, 64). Callers writing a 32-bit name widen the result to
// [0, 64) themselves, since such a write zero-extends. False for anything that
// is not a GPR.
static bool gpr_bit_range(xed_reg_enum_t reg, unsigned *lo, unsigned *hi)
{
    if (xed_reg_class(reg) != XED_REG_CLASS_GPR) {
        return false;
    }
    switch (reg) {
    case XED_REG_AH:
    case XED_REG_CH:
    case XED_REG_DH:
    case XED_REG_BH:
        *lo = 8;
        *hi = 16;
        return true;
    default:
        break;
    }
    unsigned int width = xed_get_register_width_bits64(reg);
    if (width != 8 && width != 16 && width != 32 && width != 64) {
        return false;
    }
    *lo = 0;
    *hi = width;
    return true;
}

// The other half shared by the two checks below: whether an instruction
// between the producer and the compare leaves the producer's claim standing.
// Only a write of `dest_enc` (in any width) breaks it, plus any control
// transfer, which ends the straight-line path. Unlike flags_gap_transparent
// this permits flag writes: the compare below redefines every flag the
// consumer reads, so what the gap did to them does not matter.
static bool known_reg_gap_transparent(const xed_decoded_inst_t *gap,
                                      xed_reg_enum_t dest_enc)
{
    xed_category_enum_t category = xed_decoded_inst_get_category(gap);
    if (category == XED_CATEGORY_CALL ||
        category == XED_CATEGORY_RET ||
        category == XED_CATEGORY_UNCOND_BR ||
        category == XED_CATEGORY_COND_BR ||
        category == XED_CATEGORY_SYSCALL ||
        category == XED_CATEGORY_SYSRET ||
        category == XED_CATEGORY_INTERRUPT) {
        return false;
    }

    const xed_inst_t *xi = xed_decoded_inst_inst(gap);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        // As in flags_gap_transparent, the memory-addressing names carry the
        // stack-pointer updates XED reports nowhere else.
        if ((!xed_operand_is_register(name) &&
             !xed_operand_is_memory_addressing_register(name)) ||
            !xed_operand_written(operand)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(gap, name)) == dest_enc) {
            return false;
        }
    }
    return true;
}

// Multi-instruction peephole: a TEST of a register a zeroing idiom just
// cleared. The register is provably zero, so the TEST does not compute a
// condition -- it restates one, setting ZF=1, SF=0, PF=1 and clearing CF and
// OF. Every Jcc, CMOVcc and SETcc condition is a function of exactly those
// flags, so the consumer's outcome is decided at assembly time:
//
//   xor ecx, ecx ; test rcx, rcx ; cmove rbx, rax  ->  mov rbx, rax
//   xor edx, edx ; test dl, dl   ; jne L           ->  (both deleted; L is
//                                                       unreachable from here)
//
// This is the stronger sibling of flags_test_redundant, and the reason it
// exists as its own check rather than as a widening of that one. That check
// requires the TEST to name the producer's register at its exact width,
// because for an arbitrary producer the widths disagree: and eax, ebx clears
// bits 63:32, so test rax, rax reads a sign bit the narrow form never sees.
// A zeroed register has no such disagreement -- it is zero in every width, so
// every TEST of any sub-register of it yields the same constant flags -- and
// the exact-width refusal is what hid this shape. The claim is also stronger
// than "the TEST is redundant": a decided condition rewrites the consumer as
// well, which is what reaches the CMOVcc and SETcc consumers a
// redundant-compare framing cannot. Where both apply (a zeroing producer and
// a same-width TEST), the dispatcher reports this one and suppresses the
// weaker.
//
// Note what the proof does NOT rest on: the producer's own flags. The TEST
// redefines every flag the consumer reads, from a value proven zero, so a gap
// instruction between the two may write flags freely (where
// flags_gap_transparent must reject that) and only a write of the tested
// register breaks the chain.
//
// Zeroing idioms accepted are the register-register XOR and SUB forms with
// both operands naming one register, at any width. What the width decides is
// not whether the site counts but which TESTs it proves: the idiom zeroes its
// own bit range, widened to [0, 64) for a 32-bit name (which zero-extends), and
// the TEST must read inside it. So xor ecx, ecx proves test rcx, rcx and
// test cl, cl alike, xor cl, cl proves only the narrow one, and xor al, al
// proves nothing about test ah, ah, since the high-byte names cover bits 15:8.
// gpr_bit_range spells all of that, and is shared with the immediate arm below.
// Narrow idioms are admitted for symmetry rather than for yield: a census finds
// no narrow site at all in libxul or uutils, since compilers zero with
// xor r32, r32. The immediate arm, where the same model is worth 323 of 455
// libxul sites, is what made the case for having it.
//
// The consumer search and the side-entry gate are constant_condition_consumed
// above. Getting that gate wrong is expensive in both directions: a sweep of
// uutils coreutils counts this shape 1,096 times raw, 521 with the gate, and
// 189 if the gate wrongly also rejects an edge onto the zeroing instruction
// (an entry there still executes it, so those sites are sound).
//
// Reported at the TEST, the first removable instruction, as the siblings are.
// The consumer is required: without one the flags are unread and the site is
// a dead TEST rather than a decided condition, which is a different claim
// than this check's name makes.
static bool zeroed_test_condition_constant(const uint8_t *inst, size_t len,
                                           const uint8_t *branch_targets,
                                           size_t after_producer,
                                           const xed_decoded_inst_t *producer,
                                           xed_decoded_inst_t *test_out,
                                           size_t *test_offset_out,
                                           struct partners *with)
{
    switch (xed_decoded_inst_get_iclass(producer)) {
    case XED_ICLASS_XOR:
    case XED_ICLASS_SUB:
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(producer) > 0) {
        return false;
    }

    // Both operands must name one GPR: xor eax, eax rather than xor eax, ebx,
    // whose result is not a constant. The zeroed bits are that register's
    // range, widened to [0, 64) for a 32-bit name, which zero-extends.
    xed_reg_enum_t zeroed = xed_decoded_inst_get_reg(producer, XED_OPERAND_REG0);
    unsigned int zeroed_lo;
    unsigned int zeroed_hi;
    if (zeroed == XED_REG_INVALID ||
        zeroed != xed_decoded_inst_get_reg(producer, XED_OPERAND_REG1) ||
        !gpr_bit_range(zeroed, &zeroed_lo, &zeroed_hi)) {
        return false;
    }
    if (zeroed_hi == 32) {
        zeroed_hi = 64;
    }
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(zeroed);

    // test reg, reg reading only bits the idiom zeroed, within the shared
    // window, past instructions that leave that register alone.
    size_t cur = after_producer;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        decode_init(test_out);
        if (xed_decode(test_out, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(test_out);

        xed_reg_enum_t tested =
            xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG0);
        unsigned int tested_lo = 0;
        unsigned int tested_hi = 0;
        if (xed_decoded_inst_get_iclass(test_out) != XED_ICLASS_TEST ||
            xed_decoded_inst_number_of_memory_operands(test_out) > 0 ||
            tested == XED_REG_INVALID ||
            tested != xed_decoded_inst_get_reg(test_out, XED_OPERAND_REG1) ||
            !gpr_bit_range(tested, &tested_lo, &tested_hi) ||
            xed_get_largest_enclosing_register(tested) != dest_enc ||
            tested_lo < zeroed_lo || tested_hi > zeroed_hi) {
            if (!known_reg_gap_transparent(test_out, dest_enc)) {
                return false;
            }
            cur = after;
            continue;
        }

        if (!constant_condition_consumed(inst, len, branch_targets,
                                         after_producer, after,
                                         known_compare_flags(test_out, 0),
                                         with)) {
            return false;
        }
        *test_offset_out = cur;
        return true;
    }
    return false;
}


// Multi-instruction peephole: the second arm of the same family. A register
// loaded with an immediate is compared against a second constant, so the
// compare's flags -- and the condition its consumer reads -- are decided at
// assembly time:
//
//   mov r10d, 0x3f ; test r10d, r10d ; jg  L  ->  jmp L   (always taken)
//   mov ecx, 0x10  ; cmp rcx, 0x28   ; ja  L  ->  (dead; L is unreachable
//                                                  from here)
//
// Where the zeroing arm recognizes its constant from the shape of the
// producer's operands, this one reads it from the encoding, which is the only
// difference in the proof: both leave every flag the consumer reads a function
// of values fixed at assembly time, so neither needs to evaluate the condition
// to know it has one outcome. Both do evaluate it, to know which successor of
// a Jcc consumer runs and so must find the compare's flags dead. The consumer
// search, the side-entry gate and the gap rule are shared with the zeroing
// arm; see constant_condition_consumed and known_reg_gap_transparent.
//
// Where the zeroing arm accepts a compare at any width, because a zeroed
// register is zero in all of them, this one has to say which bits it knows.
// The producer is a register MOV of an immediate at any width, and the compare
// must read only bits that MOV wrote: gpr_bit_range spells both as ranges of
// the enclosing register, widened to [0, 64) for a 32-bit destination, which
// zero-extends. So mov cl, 5 ; test cl, cl is admitted and mov cl, 5 ;
// test rcx, rcx is not, the latter reading 56 bits this check knows nothing
// about. That distinction is most of the population rather than an edge case:
// of 455 candidate sites in libxul, 323 load 8 or 16 bits and compare exactly
// those.
//
// The compare is TEST reg, reg on the loaded register, or CMP of it against an
// immediate -- in both cases every bit either operand contributes is known. A
// memory operand on either instruction, or a CMP against a second register,
// leaves an unknown in the comparison and is refused. (XED spells the second
// operand of the immediate forms as RFLAGS rather than as no register, so that
// refusal is written as a register-class test.)
//
// Reported at the compare, the first instruction the rewrite removes, as the
// zeroing arm is. This shape is common in generated code that specializes a
// bound or a mode flag and then re-checks it: 457 findings in libxul, of which
// wasm2c's generated dispatcher supplies 93, against 0 in every C binary in
// the corpus.
static bool movimm_condition_constant(const uint8_t *inst, size_t len,
                                      const uint8_t *branch_targets,
                                      size_t after_producer,
                                      const xed_decoded_inst_t *producer,
                                      xed_decoded_inst_t *cmp_out,
                                      size_t *cmp_offset_out,
                                      struct partners *with)
{
    if (xed_decoded_inst_get_iclass(producer) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(producer) > 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(producer))) {
        return false;
    }
    xed_reg_enum_t loaded = xed_decoded_inst_get_reg(producer, XED_OPERAND_REG0);
    if (loaded == XED_REG_INVALID ||
        xed_reg_class(loaded) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned int known_lo;
    unsigned int known_hi;
    if (!gpr_bit_range(loaded, &known_lo, &known_hi)) {
        return false;
    }
    if (known_hi == 32) {
        known_hi = 64;          // a 32-bit write zero-extends
    }
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(loaded);
    // The bits the MOV wrote, from known_lo up: a 64-bit destination takes
    // the imm32 sign-extended (or a full imm64), a 32-bit one zero-extends.
    unsigned int loaded_width = xed_get_register_width_bits64(loaded);
    uint64_t imm = xed_decoded_inst_get_unsigned_immediate(producer);
    uint64_t loaded_value = imm;
    if (loaded_width == 64 &&
        xed_decoded_inst_get_immediate_width_bits(producer) == 32) {
        loaded_value = (uint64_t) (int64_t) (int32_t) imm;
    } else if (loaded_width < 64) {
        loaded_value = imm & (((uint64_t) 1 << loaded_width) - 1);
    }

    size_t cur = after_producer;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        decode_init(cmp_out);
        if (xed_decode(cmp_out, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(cmp_out);

        xed_reg_enum_t reg0 =
            xed_decoded_inst_get_reg(cmp_out, XED_OPERAND_REG0);
        xed_reg_enum_t reg1 =
            xed_decoded_inst_get_reg(cmp_out, XED_OPERAND_REG1);
        // TEST reg, reg on the loaded register, or CMP of it against an
        // immediate, reading no bit outside the range the MOV wrote. XED
        // spells the second operand of the immediate forms as RFLAGS rather
        // than as no register, so the GPR check is by class.
        unsigned int read_lo = 0;
        unsigned int read_hi = 0;
        bool compares_constant =
            xed_decoded_inst_number_of_memory_operands(cmp_out) == 0 &&
            reg0 != XED_REG_INVALID &&
            gpr_bit_range(reg0, &read_lo, &read_hi) &&
            xed_get_largest_enclosing_register(reg0) == dest_enc &&
            read_lo >= known_lo && read_hi <= known_hi &&
            ((xed_decoded_inst_get_iclass(cmp_out) == XED_ICLASS_TEST &&
              reg1 == reg0) ||
             (xed_decoded_inst_get_iclass(cmp_out) == XED_ICLASS_CMP &&
              xed_reg_class(reg1) != XED_REG_CLASS_GPR &&
              xed_operand_values_has_immediate(
                  xed_decoded_inst_operands_const(cmp_out))));
        if (!compares_constant) {
            if (!known_reg_gap_transparent(cmp_out, dest_enc)) {
                return false;
            }
            cur = after;
            continue;
        }

        if (!constant_condition_consumed(inst, len, branch_targets,
                after_producer, after,
                known_compare_flags(cmp_out,
                                    loaded_value >> (read_lo - known_lo)),
                with)) {
            return false;
        }
        *cmp_offset_out = cur;
        return true;
    }
    return false;
}

// The full-register analogue of reg_upper32_live_after: walk forward from
// `offset` to decide whether the 64-bit GPR `reg64` is live -- read in whole or
// in part before being fully overwritten. Returns true (LIVE) on yes or
// unknown; a caller proving a value dead before dropping the instruction that
// produced it suppresses its finding when this returns true. Where
// reg_upper32_live_after counts only reads of the 64-bit name (which alone
// observe bits 63:32), this counts a read of any sub-register (al/ax/eax/rax),
// since the whole value is at stake.
//
// Returns false (DEAD) only on an unconditional 32- or 64-bit write
// (reg_kill_iclass) with no intervening read: such a write replaces the entire
// value (a 32-bit write zero-extends). 8- and 16-bit writes leave the upper bits
// intact and are not kills. Conservative LIVE on decode error, any control
// transfer (RET included -- the value may escape as a return or callee-saved
// register), running out of input, or the lookahead bound.
static bool reg_live_after(const uint8_t *inst, size_t len, size_t offset,
                           xed_reg_enum_t reg64)
{
    const int MAX_LOOKAHEAD = 16;

    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return true;
        }

        // A read of any sub-register of reg64 -- an explicit or implicit
        // operand, or a memory base or index -- observes part of the value.
        const xed_inst_t *xi = xed_decoded_inst_inst(&xedd);
        unsigned nops = xed_inst_noperands(xi);
        for (unsigned i = 0; i < nops; ++i) {
            const xed_operand_t *op = xed_inst_operand(xi, i);
            xed_operand_enum_t name = xed_operand_name(op);
            if (xed_operand_is_register(name) && xed_operand_read(op) &&
                xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_reg(&xedd, name)) == reg64) {
                return true;
            }
        }
        int nmem = xed_decoded_inst_number_of_memory_operands(&xedd);
        for (int m = 0; m < nmem; ++m) {
            xed_reg_enum_t b = xed_decoded_inst_get_base_reg(&xedd, m);
            xed_reg_enum_t x = xed_decoded_inst_get_index_reg(&xedd, m);
            if ((b != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(b) == reg64) ||
                (x != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(x) == reg64)) {
                return true;
            }
        }

        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return true;
        }

        // An unconditional 32- or 64-bit write replaces the whole value: DEAD.
        if (reg_kill_iclass(xed_decoded_inst_get_iclass(&xedd))) {
            for (unsigned i = 0; i < nops; ++i) {
                const xed_operand_t *op = xed_inst_operand(xi, i);
                xed_operand_enum_t name = xed_operand_name(op);
                if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
                    continue;
                }
                xed_reg_enum_t wr = xed_decoded_inst_get_reg(&xedd, name);
                if (xed_get_largest_enclosing_register(wr) == reg64 &&
                    xed_get_register_width_bits64(wr) >= 32) {
                    return false;
                }
            }
        }

        offset += xed_decoded_inst_get_length(&xedd);
    }

    return true;
}

// True when `xedd` reads any sub-register of `reg64` -- an explicit or implicit
// register operand, or a memory base or index. The read scan reg_live_after
// runs at each step, factored out for the branch split below.
static bool inst_reads_reg64(const xed_decoded_inst_t *xedd,
                             xed_reg_enum_t reg64)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (xed_operand_is_register(name) && xed_operand_read(op) &&
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) == reg64) {
            return true;
        }
    }
    int nmem = xed_decoded_inst_number_of_memory_operands(xedd);
    for (int m = 0; m < nmem; ++m) {
        xed_reg_enum_t b = xed_decoded_inst_get_base_reg(xedd, m);
        xed_reg_enum_t x = xed_decoded_inst_get_index_reg(xedd, m);
        if ((b != XED_REG_INVALID &&
             xed_get_largest_enclosing_register(b) == reg64) ||
            (x != XED_REG_INVALID &&
             xed_get_largest_enclosing_register(x) == reg64)) {
            return true;
        }
    }
    return false;
}

// reg_live_after ends its walk conservatively at any control transfer, and for
// the compare fold below that transfer is almost always the very next
// instruction: the point of a compare is the branch that reads its flags.
// Calling the loaded value live there suppresses nearly the whole population --
// measured at one finding across glibc against the 370 adjacent sites the
// corpus sweep counts, a 370x undercount that looked like a working check.
//
// A conditional branch reads flags, not GPRs, so it observes nothing of the
// value; it only splits the paths on which the value could still be read. So
// split: at a direct Jcc that reads no part of the register, run reg_live_after
// down both successors and call the value dead only when both agree. This is
// the register-side twin of the CF/OF both-successors walk in
// shift_test_redundant, and like it goes exactly one level deep -- a second
// branch inside either successor ends that walk LIVE on its own.
//
// Everything else defers to reg_live_after unchanged and stays LIVE: an
// indirect or out-of-buffer target, a decode failure, and a conditional branch
// that does read the register (JRCXZ, the LOOP family).
static bool reg_live_after_branch(const uint8_t *inst, size_t len,
                                  size_t offset, xed_reg_enum_t reg64)
{
    if (offset < len) {
        xed_decoded_inst_t jcc;
        decode_init(&jcc);
        if (xed_decode(&jcc, inst + offset, len - offset) == XED_ERROR_NONE &&
            xed_decoded_inst_get_category(&jcc) == XED_CATEGORY_COND_BR &&
            xed_decoded_inst_get_branch_displacement_width(&jcc) != 0 &&
            !inst_reads_reg64(&jcc, reg64)) {
            size_t fall = offset + xed_decoded_inst_get_length(&jcc);
            int64_t target = (int64_t) fall +
                xed_decoded_inst_get_branch_displacement(&jcc);
            if (target < 0 || (uint64_t) target >= (uint64_t) len) {
                return true;
            }
            return reg_live_after(inst, len, fall, reg64) ||
                   reg_live_after(inst, len, (size_t) target, reg64);
        }
    }
    return reg_live_after(inst, len, offset, reg64);
}

// True when `xedd` writes any part of the 64-bit GPR `reg64`, conditionally
// or not.
static bool inst_writes_reg64(const xed_decoded_inst_t *xedd,
                              xed_reg_enum_t reg64)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (xed_operand_is_register(name) && xed_operand_written(op) &&
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) == reg64) {
            return true;
        }
    }
    return false;
}

// The walk behind shr_compare_sar: follow the code from `offset` and decide
// whether SHR could have been SAR. `field_bits` is the width of what the
// shift leaves, the register's width less the count.
//
// On the straight path from the shift (`rewriting`), `CMP reg, imm` with the
// immediate inside the field is a compare the rewrite re-encodes; `*gains`
// counts those whose new immediate fits a byte where the old one did not.
// Every other read of the register sees a different value under SAR and ends
// the walk, as does a write that leaves part of it. `strict` holds the flags
// still as the shift left them, which SAR sets differently and nothing may
// read; `relaxed` holds those a re-encoded compare left, of which CF and ZF
// are the same either way and the rest may not be read.
//
// The walk succeeds once the register is redefined in full with no such flag
// outstanding. It splits at a direct Jcc, requiring the target to succeed on
// its own with nothing left to re-encode, and follows a direct JMP likewise.
// A RET succeeds for a register no ABI returns or preserves. Anything else it
// cannot follow fails.
static bool shr_sar_walk(const uint8_t *inst, size_t len,
                         const uint8_t *branch_targets, size_t offset,
                         xed_reg_enum_t reg64, unsigned shift_width,
                         unsigned field_bits, uint32_t strict,
                         uint32_t relaxed, bool rewriting, int depth,
                         int *steps, int *gains, struct partners *with)
{
    const uint32_t same = FLAG_CF | FLAG_ZF;
    const uint32_t all =
        FLAG_CF | FLAG_PF | FLAG_ZF | FLAG_SF | FLAG_OF;

    while (*steps > 0 && offset < len) {
        --*steps;
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        size_t next = offset + xed_decoded_inst_get_length(&xedd);

        // A path that joins here never ran the shift, so a compare from
        // here on is not the rewrite's to re-encode.
        if (rewriting && branch_target_in(branch_targets, offset, offset + 1)) {
            rewriting = false;
        }

        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        uint32_t reads = 0, writes = 0;
        if (fi != NULL) {
            reads = flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
            if (!xed_simple_flag_get_may_write(fi)) {
                writes =
                    flag_set_to_mask(
                        xed_simple_flag_get_written_flag_set(fi)) |
                    flag_set_to_mask(
                        xed_simple_flag_get_undefined_flag_set(fi));
            }
        }
        if ((reads & strict) != 0 || (reads & relaxed & ~same) != 0) {
            return false;
        }

        bool recoded = false;
        if (rewriting &&
            xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_CMP &&
            xed_decoded_inst_number_of_memory_operands(&xedd) == 0 &&
            xed_decoded_inst_get_immediate_width_bits(&xedd) != 0) {
            xed_reg_enum_t r0 =
                xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0);
            unsigned width = xed_get_register_width_bits64(r0);
            if (r0 != XED_REG_INVALID &&
                xed_get_largest_enclosing_register(r0) == reg64 &&
                (width == 32 || (width == 64 && shift_width == 64))) {
                int64_t imm = xed_decoded_inst_get_signed_immediate(&xedd);
                if (imm < 0 || imm >= ((int64_t) 1 << field_bits)) {
                    return false;
                }
                if (imm > 127 &&
                    imm >= ((int64_t) 1 << field_bits) - 128) {
                    ++*gains;
                }
                recoded = true;
                partners_add(with, offset);
            }
        }
        if (recoded) {
            strict = 0;
            relaxed = all;
        } else {
            if (inst_reads_reg64(&xedd, reg64)) {
                return false;
            }
            strict &= ~writes;
            relaxed &= ~writes;
            bool killed = redefines_reg_ge32(&xedd, reg64);
            if (!killed && inst_writes_reg64(&xedd, reg64)) {
                return false;
            }
            if (killed) {
                if (strict == 0 && (relaxed & ~same) == 0) {
                    return true;
                }
                // The register is settled; only the flags remain.
                return !flags_live_after(inst, len, next,
                                         strict | (relaxed & ~same));
            }
        }

        switch (xed_decoded_inst_get_category(&xedd)) {
        case XED_CATEGORY_RET:
            return is_dead_on_return(reg64);
        case XED_CATEGORY_COND_BR:
        case XED_CATEGORY_UNCOND_BR: {
            if (xed_decoded_inst_get_branch_displacement_width(&xedd) == 0) {
                return false;
            }
            int64_t target = (int64_t) next +
                xed_decoded_inst_get_branch_displacement(&xedd);
            if (target < 0 || (uint64_t) target >= (uint64_t) len) {
                return false;
            }
            if (xed_decoded_inst_get_category(&xedd) ==
                XED_CATEGORY_UNCOND_BR) {
                offset = (size_t) target;
                rewriting = false;
                continue;
            }
            if (depth == 0 ||
                !shr_sar_walk(inst, len, branch_targets, (size_t) target,
                              reg64, shift_width, field_bits, strict,
                              relaxed, false, depth - 1, steps, gains,
                              with)) {
                return false;
            }
            break;
        }
        case XED_CATEGORY_CALL:
        case XED_CATEGORY_SYSCALL:
        case XED_CATEGORY_SYSRET:
        case XED_CATEGORY_SYSTEM:
        case XED_CATEGORY_INTERRUPT:
            return false;
        default:
            break;
        }
        offset = next;
    }
    return false;
}

// Multi-instruction peephole. `SHR reg, n` whose result is only ever compared
// with constants near the top of the field it leaves:
//
//   shr rbx, 47 ; cmp ebx, 0x1fffc ; jne     (81 FB FC FF 01 00)
//   sar rbx, 47 ; cmp ebx, -4      ; jne     (83 FB FC)
//
// SHR leaves a field of width-less-n bits under zeros. SAR leaves the same
// field sign-extended, which maps a constant with the field's top bit set to
// a small negative number, and CMP has a sign-extended imm8 form. The shift
// keeps its length (the two are /5 and /7 of one opcode) and each such compare
// loses three bytes, or two from the accumulator's short form.
//
// Sign extension from the field's top bit is one-to-one, and it keeps the
// unsigned order: values with that bit clear stay put, and those with it set
// all move up by the same amount, above the rest. So ZF and CF come out of
// the new compare as they did from the old, and JE/JNE and the unsigned
// conditions still hold. SF, OF and PF do not carry over, and the shift's own
// flags differ, so none of those may be read. See shr_sar_walk for what the
// walk demands; it is why the register must be provably dead afterwards, and
// why a tag split into a scratch register that some far path might still
// read goes unreported.
//
// A 64-bit shift must leave fewer than 32 bits, or the sign-extended constant
// would not fit CMP's imm32. `shr` is the decoded instruction ending at
// `after_shr`.
static bool shr_compare_sar(const uint8_t *inst, size_t len,
                            const uint8_t *branch_targets, size_t after_shr,
                            const xed_decoded_inst_t *shr,
                            struct partners *with)
{
    if (xed_decoded_inst_get_iform_enum(shr) != XED_IFORM_SHR_GPRv_IMMb) {
        return false;
    }
    xed_reg_enum_t reg = xed_decoded_inst_get_reg(shr, XED_OPERAND_REG0);
    unsigned width = xed_get_register_width_bits64(reg);
    if (width != 32 && width != 64) {
        return false;
    }
    unsigned count =
        (unsigned) xed_decoded_inst_get_unsigned_immediate(shr) & (width - 1);
    if (count == 0 || width - count >= 32) {
        return false;
    }
    int steps = 48;
    int gains = 0;
    const uint32_t all =
        FLAG_CF | FLAG_PF | FLAG_ZF | FLAG_SF | FLAG_OF;
    return shr_sar_walk(inst, len, branch_targets, after_shr,
                        xed_get_largest_enclosing_register(reg), width,
                        width - count, all, 0, true, 3, &steps, &gains,
                        with) &&
           gains > 0;
}

// Multi-instruction peephole. lea reg, [addr] materializes an address in reg; if
// the next instruction uses reg as the base of its one memory operand and reg is
// dead afterward, the address arithmetic folds into that operand's own
// base + index*scale + disp form and the lea disappears -- x86's rich addressing
// does, for free in the consumer's AGU, the math the lea did:
//
//   lea rax, [rdi + rsi*4] ; mov ecx, [rax]      -> mov ecx, [rdi + rsi*4]
//   lea rax, [rdi + rsi*4] ; mov ecx, [rax + 8]  -> mov ecx, [rdi + rsi*4 + 8]
//   lea rax, [rbx + 8]     ; mov rax, [rax]       -> mov rax, [rbx + 8]
//
// `lea` is the already-decoded instruction ending at `consumer_offset`; the
// function returns true when the pair folds, and the caller reports against the
// lea (the removable instruction). A simple lea reg, [base] also draws
// check_lea_to_mov's separate "suboptimal LEA" finding.
//
// Encodability. The fold substitutes the lea's base_L + index_L*scale_L + disp_L
// for reg in the consumer's base + index*scale + disp, so the result must still
// fit one base, one index*scale, and one disp32: at most one of the lea and the
// consumer may carry an index (two would need two index slots), and
// disp_L + disp_M must stay within signed 32 bits. RIP-relative and 32-bit-
// address forms don't compose into a downstream 64-bit base and are rejected.
//
// Soundness. Removing the lea drops reg's definition, so reg must be dead once
// the consumer stops referencing it. reg must therefore appear in the consumer
// ONLY as the memory base -- never as the index, and never read as a data
// operand (the add rax, [rax] accumulator case, where reg stays live after the
// base folds away). Its value is then dead if the consumer fully overwrites reg
// (mov rax, [rax]) or, failing that, if reg_live_after shows it dead past the
// consumer (mov ecx, [rax] with rax unused after). Within one instruction the
// base is read before the destination is written, so aliasing such as
// lea rax, [rbx] ; mov rbx, [rax] -> mov rbx, [rbx] stays correct. A non-default
// segment on the consumer is skipped as a needless complication.
static bool lea_foldable_into_memop(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t consumer_offset,
                                    const xed_decoded_inst_t *lea)
{
    if (xed_decoded_inst_get_iclass(lea) != XED_ICLASS_LEA) {
        return false;
    }

    // The address register we hope to eliminate must be a 64-bit GPR so it can
    // serve as a memory base downstream.
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(lea, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(dest) != 64) {
        return false;
    }

    // Two kinds of producer. A RIP-relative lea materializes the address of a
    // static object, and folds into a consumer that is itself RIP-relative --
    // which admits neither a base nor an index, so the consumer must carry
    // neither (checked below). Otherwise the lea's address components must be
    // 64-bit GPRs or absent, which also excludes the 32-bit-address (GPR32)
    // forms.
    xed_reg_enum_t base_l = xed_decoded_inst_get_base_reg(lea, 0);
    xed_reg_enum_t index_l = xed_decoded_inst_get_index_reg(lea, 0);
    bool rip_producer = xed_reg_class(base_l) == XED_REG_CLASS_IP;
    if (rip_producer) {
        if (index_l != XED_REG_INVALID) {
            return false;
        }
    } else if (base_l != XED_REG_INVALID &&
        (xed_reg_class(base_l) != XED_REG_CLASS_GPR ||
         xed_get_register_width_bits64(base_l) != 64)) {
        return false;
    }
    if (index_l != XED_REG_INVALID &&
        (xed_reg_class(index_l) != XED_REG_CLASS_GPR ||
         xed_get_register_width_bits64(index_l) != 64)) {
        return false;
    }

    // Decode the consumer; it must have exactly one memory operand based on
    // dest, with dest not also its index and no fs/gs override.
    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t consumer;
    decode_init(&consumer);
    if (xed_decode(&consumer, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&consumer) != 1 ||
        xed_decoded_inst_get_base_reg(&consumer, 0) != dest ||
        xed_decoded_inst_get_index_reg(&consumer, 0) == dest) {
        return false;
    }
    xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(&consumer, 0);
    if (seg == XED_REG_FS || seg == XED_REG_GS) {
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the lea;
    // folding the address into it would break that path.
    if (branch_target_in(branch_targets, consumer_offset,
            consumer_offset + xed_decoded_inst_get_length(&consumer))) {
        return false;
    }

    // A control-transfer consumer (jmp/call through [dest]) does not fall
    // through to the linear next instruction, so the deadness walk below would
    // read the wrong bytes; leave those alone.
    xed_category_enum_t cat = xed_decoded_inst_get_category(&consumer);
    if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
        cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
        cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
        cat == XED_CATEGORY_INTERRUPT) {
        return false;
    }

    // At most one index between the two, and the displacements sum within 32
    // signed bits. A RIP-relative result admits no index at all, which is what
    // keeps this arm small: the dominant RIP shape is the jump table and the
    // global array, lea rax, [rip+X] ; mov ecx, [rax+rdx*4], and no single
    // instruction spells it.
    if ((index_l != XED_REG_INVALID || rip_producer) &&
        xed_decoded_inst_get_index_reg(&consumer, 0) != XED_REG_INVALID) {
        return false;
    }
    int64_t disp = xed_decoded_inst_get_memory_displacement(lea, 0) +
                   xed_decoded_inst_get_memory_displacement(&consumer, 0);
    if (rip_producer) {
        // The surviving instruction stands where the pair did, so its RIP
        // anchor -- the end of the instruction, which the displacement is
        // measured from -- moves by at most the pair's length. The assembler
        // computes the exact value from the symbol; the check only has to know
        // one exists, so the range test carries headroom for the shift rather
        // than modelling the encoder's choice.
        if (disp < (int64_t) INT32_MIN + 64 || disp > (int64_t) INT32_MAX - 64) {
            return false;
        }
    } else if (disp < INT32_MIN || disp > INT32_MAX) {
        return false;
    }

    // dest must appear only as the base: never read as a data operand (else it
    // stays live after the base folds away). Note whether the consumer fully
    // overwrites it.
    const xed_inst_t *xi = xed_decoded_inst_inst(&consumer);
    unsigned nops = xed_inst_noperands(xi);
    bool writes_dest = false;
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(&consumer, name)) != dest) {
            continue;
        }
        if (xed_operand_read(op)) {
            return false;
        }
        if (xed_operand_written(op) &&
            xed_get_register_width_bits64(
                xed_decoded_inst_get_reg(&consumer, name)) >= 32) {
            writes_dest = true;
        }
    }

    // dest's address value must be dead after the fold: overwritten by the
    // consumer, or unread downstream -- through a branch that reads it not at
    // all, since reg_live_after ends its walk at every control transfer and a
    // folded address is very often consumed by a load whose result the next
    // instruction branches on. See reg_live_after_branch.
    if (writes_dest) {
        return true;
    }
    size_t after = consumer_offset + xed_decoded_inst_get_length(&consumer);
    return !reg_live_after_branch(inst, len, after, dest);
}

// Multi-instruction peephole, the arithmetic sibling of the LEA fold above. An
// ADD advancing a pointer is an address computation spelled as arithmetic, and
// the consumer's own base + index*scale + disp does it for free in the AGU:
//
//   add rcx, 1   ; movzx eax, byte [rcx]  -> movzx eax, byte [rcx+1]
//   add rax, rcx ; mov r14, [rax]         -> mov r14, [rax+rcx]
//   add r14, rbx ; movsx eax, byte [r14+0x18] -> movsx eax, byte [r14+rbx+0x18]
//   sub rcx, 8   ; mov rax, [rcx]         -> mov rax, [rcx-8]
//
// `add` is the already-decoded producer ending at `consumer_offset`; on a match
// the caller reports against it, the removable instruction. This is the x86
// twin of armlint's check_add_ldr_imm_offset, the highest-yield check in that
// analyzer.
//
// The producer contributes a virtual address that replaces its destination in
// the consumer's memory operand, exactly as the LEA fold substitutes the LEA's:
//
//   add rD, imm  ->  base rD, disp +imm      inc rD  ->  base rD, disp +1
//   sub rD, imm  ->  base rD, disp -imm      dec rD  ->  base rD, disp -1
//   add rD, rS   ->  base rD, index rS, scale 1
//
// SUB by a register has no spelling: an addressing mode cannot negate an index.
// So does an addend of RSP, which is not a legal SIB index -- the scale-1 pair
// could be swapped to make RSP the base, but the shape is rare enough not to
// earn the case. Encodability is otherwise the LEA fold's: at most one index
// between producer and consumer, and the displacements must sum within signed
// 32 bits.
//
// Soundness adds one gate to the LEA fold's argument, and it is the whole
// difference between the two: LEA writes no flags and ADD/SUB/INC/DEC write
// theirs, so every flag the producer sets must be dead past the consumer or the
// deletion loses a value something reads. INC and DEC leave CF alone and are
// gated on the rest.
//
// The rest is the LEA fold's reasoning unchanged. The destination must appear in
// the consumer ONLY as the memory base -- never as the index, never read as a
// data operand -- and its post-ADD value must be dead, either because the
// consumer overwrites it or because the walk proves it unread. Its PRE-ADD value
// is what the folded address reads, and that is the point: with the ADD gone the
// register still holds it. Nothing between the two can disturb either value,
// since the pair is adjacent, and within one instruction the base is read before
// any destination is written, so add rcx, rbx ; mov rbx, [rcx] folds to
// mov rbx, [rcx+rbx] correctly.
//
// A 32-bit ADD is excluded: it truncates the sum to 32 bits and zero-extends,
// where the folded 64-bit addressing mode would not, so the two disagree
// whenever the sum exceeds 32 bits.
//
// V8 arm (X86LINT_EXT_V8 / -m v8 only). V8 decompresses a tagged field as
//
//   mov ecx, [rsi+0x6b] ; or rcx, r14 ; mov r8d, [rcx+0x4f]
//                                     -> mov r8d, [r14+rcx*1+0x4f]
//
// where R14 is the pointer-compression cage base. The OR is an ADD in
// disguise: the cage base is 4 GB aligned (low 32 bits zero) and the loaded
// value is a zero-extended 32-bit compressed pointer, so the operands share no
// set bits and disjunction equals sum. Nothing in the encoding proves either
// half. The alignment is the invariant the feature bit asserts; the
// zero-extension is proved here, by requiring the immediately preceding
// instruction (`prev`) to write the destination as a 32-bit register (which
// zero-extends) with no incoming direct edge landing on the OR to bypass it.
// OR writes every arithmetic flag, so the flag gate is ADD's. Reported under
// its own name, "OR foldable into memory", returned through `name_out`.
static bool add_foldable_into_memop(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t consumer_offset,
                                    const xed_decoded_inst_t *add,
                                    size_t producer_offset,
                                    const xed_decoded_inst_t *prev,
                                    uint32_t extensions,
                                    const char **name_out)
{
    // Producer: a register-destination add/sub/inc/dec at 64 bits. A memory
    // destination (including every locked form) computes no register address.
    xed_iclass_enum_t pic = xed_decoded_inst_get_iclass(add);
    uint32_t flags_written;
    *name_out = "ADD foldable into memory";
    switch (pic) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        flags_written = FLAG_ARITH;
        break;
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
        // inc/dec leave CF untouched, so only the flags they write can be lost.
        flags_written = FLAG_ARITH & ~FLAG_CF;
        break;
    case XED_ICLASS_OR:
        if ((extensions & X86LINT_EXT_V8) == 0) {
            return false;
        }
        flags_written = FLAG_ARITH;
        *name_out = "OR foldable into memory";
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(add) != 0) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(add, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(dest) != 64) {
        return false;
    }

    // The address the producer computes, in the consumer's own terms.
    xed_reg_enum_t index_p = XED_REG_INVALID;
    int64_t disp_p;
    if (pic == XED_ICLASS_INC) {
        disp_p = 1;
    } else if (pic == XED_ICLASS_DEC) {
        disp_p = -1;
    } else if (xed_operand_values_has_immediate(
                   xed_decoded_inst_operands_const(add))) {
        if (pic == XED_ICLASS_OR) {
            return false;   // the V8 arm merges the cage register only
        }
        int64_t imm = xed_decoded_inst_get_signed_immediate(add);
        if (imm == 0) {
            return false;   // the add/sub is check_add_sub_zero's
        }
        disp_p = (pic == XED_ICLASS_SUB) ? -imm : imm;
        if (disp_p < INT32_MIN || disp_p > INT32_MAX) {
            return false;   // sub rdx, INT32_MIN alone
        }
    } else {
        if (pic == XED_ICLASS_SUB) {
            return false;   // an addressing mode cannot negate an index
        }
        index_p = xed_decoded_inst_get_reg(add, XED_OPERAND_REG1);
        if (xed_reg_class(index_p) != XED_REG_CLASS_GPR ||
            xed_get_register_width_bits64(index_p) != 64 ||
            index_p == XED_REG_RSP) {
            return false;
        }
        disp_p = 0;
        if (pic == XED_ICLASS_OR) {
            // The V8 arm: the merged register must be the cage base, and the
            // destination must provably hold a zero-extended 32-bit value --
            // written by the immediately preceding instruction as a 32-bit
            // register, on a path no direct edge can enter after that write.
            if (index_p != XED_REG_R14 || dest == XED_REG_R14) {
                return false;
            }
            if (prev == NULL || !writes_zero_extended_32(prev, dest) ||
                branch_target_in(branch_targets, producer_offset,
                                 producer_offset + 1)) {
                return false;
            }
        }
    }

    // Consumer: one memory operand based on dest, dest not also its index, no
    // fs/gs override. (A LEA consumer qualifies: XED reports its agen as a
    // memory operand, and the addresses compose the same way.)
    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t consumer;
    decode_init(&consumer);
    if (xed_decode(&consumer, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&consumer) != 1 ||
        xed_decoded_inst_get_base_reg(&consumer, 0) != dest ||
        xed_decoded_inst_get_index_reg(&consumer, 0) == dest) {
        return false;
    }
    xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(&consumer, 0);
    if (seg == XED_REG_FS || seg == XED_REG_GS) {
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the add.
    if (branch_target_in(branch_targets, consumer_offset,
            consumer_offset + xed_decoded_inst_get_length(&consumer))) {
        return false;
    }

    // A control-transfer consumer does not fall through to the linear next
    // instruction, so the walks below would read the wrong bytes.
    xed_category_enum_t cat = xed_decoded_inst_get_category(&consumer);
    if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
        cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
        cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
        cat == XED_CATEGORY_INTERRUPT) {
        return false;
    }

    // At most one index between the two, and the displacements sum within 32
    // signed bits.
    if (index_p != XED_REG_INVALID &&
        xed_decoded_inst_get_index_reg(&consumer, 0) != XED_REG_INVALID) {
        return false;
    }
    int64_t disp = disp_p +
        xed_decoded_inst_get_memory_displacement(&consumer, 0);
    if (disp < INT32_MIN || disp > INT32_MAX) {
        return false;
    }

    // dest must appear only as the base: never read as a data operand, else it
    // stays live after the base folds away. Note a full overwrite.
    const xed_inst_t *xi = xed_decoded_inst_inst(&consumer);
    unsigned nops = xed_inst_noperands(xi);
    bool writes_dest = false;
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(&consumer, name)) != dest) {
            continue;
        }
        if (xed_operand_read(op)) {
            return false;
        }
        if (xed_operand_written(op) &&
            xed_get_register_width_bits64(
                xed_decoded_inst_get_reg(&consumer, name)) >= 32) {
            writes_dest = true;
        }
    }

    // The producer's flags must be dead: the fold stops setting them.
    size_t after = consumer_offset + xed_decoded_inst_get_length(&consumer);
    if (flags_live_after(inst, len, consumer_offset, flags_written)) {
        return false;
    }

    // dest's summed value must be dead too: overwritten by the consumer, or
    // unread downstream.
    return writes_dest || !reg_live_after_branch(inst, len, after, dest);
}

// Multi-instruction peephole. A LEA already computes base + index*scale + disp,
// so an ADD immediately after it is a term the same instruction could have
// carried: the pair collapses into one LEA. The finding is anchored at the LEA,
// the head of the pair, where the surviving instruction is written.
//
//   lea rsi, [rax+6]  ; add rsi, 7    -> lea rsi, [rax+0xd]
//   lea rax, [rdi-1]  ; add rax, rdx  -> lea rax, [rdi+rdx-1]
//   lea rdx, [r8+4]   ; add rax, rdx  -> lea rax, [rax+r8+4]
//
// `lea` is the already-decoded producer ending at `add_offset`. Three arms,
// which differ only in where the added term comes from and which register the
// surviving LEA writes:
//
//   imm    add/sub/inc/dec rD, imm  -> the LEA's displacement absorbs it, and
//                                     rD stays the destination
//   dest   add rD, rT               -> rT joins the address, rD stays the
//                                     destination, and nothing has to die
//   src    add rT, rD               -> rT joins the address AND becomes the
//                                     destination, so rD must be dead
//
// Encodability. The immediate arm needs the displacements to sum within signed
// 32 bits only for a 64-bit LEA. A 16- or 32-bit LEA truncates its sum to its
// width, so any sum folds mod 2^32: lea ebx, [r8+rax] ; sub ebx, INT32_MIN is
// lea ebx, [r8+rax-0x80000000]. The register arms need a free slot for rT, so
// the LEA may carry a base or an index but not both, and not neither -- an
// address with no register at all is a constant, whose fold is an immediate ADD
// rather than a LEA. RIP-relative producers are refused: their displacement is
// measured from the following instruction and does not survive being
// rewritten. When the LEA has a base, rT becomes the scale-1 index, which RSP
// cannot be; the operands are swapped to rescue that, and only rT = base = RSP
// has no spelling.
//
// Soundness. The two instructions compute one sum, and the rewrite keeps every
// term of it, so the value is identical. What changes is flags: LEA writes none
// where ADD/SUB write all of them (INC/DEC all but CF), so every flag the
// consumer sets must be dead past it -- the same gate the ADD-into-memory fold
// carries, and for the same reason. The src arm additionally drops rD's
// definition, so rD must be dead after the pair; the other two arms keep
// writing the register they wrote, and need no liveness proof at all.
//
// Desirability, which here is a narrower condition than soundness and is what
// bounds the check. An LEA using base, index AND displacement together is the
// "slow LEA": 3 cycles on port 1 alone from Sandy Bridge onward, where every
// two-component form is 1 cycle on two ports. Folding a two-component LEA plus
// an ADD (1 + 1 cycles, two ports) into a three-component one therefore trades
// a uop and three or four bytes for a cycle of latency and a port -- a real
// trade rather than an improvement, and not one to make on a dependency chain.
// So the fold is reported only when the RESULT stays within two components.
// That is a small minority of the sites: 171 of 39,715 in libxul, the other
// 99.6% being exactly the base+index LEA that an ADD of a field offset would
// turn slow. Those are recorded in TODO.md with the measurement rather than
// reported here, since a finding whose rewrite may cost a cycle is not what
// this tool emits.
//
// Widths must agree between the two instructions, and both arms with a register
// term are 64-bit only: a 32-bit LEA truncates its sum, and reading the
// consumer's 32-bit operand as a 64-bit index would need the truncation to
// commute with the addend in a way only the immediate arm makes obvious.
//
// SUB by a register never folds, in either direction: an addressing mode cannot
// negate a term. That is most of the population -- the corpus is full of
// lea rdx, [rsp+0xa0] ; sub rdx, rsp -- and none of it is reachable.
static bool add_foldable_into_lea(const uint8_t *inst, size_t len,
                                  uint32_t tprops,
                                  const uint8_t *branch_targets,
                                  size_t add_offset,
                                  const xed_decoded_inst_t *lea)
{
    if (xed_decoded_inst_get_iclass(lea) != XED_ICLASS_LEA) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(lea, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned lea_width = xed_get_register_width_bits64(dest);
    if (lea_width != 32 && lea_width != 64) {
        return false;
    }
    xed_reg_enum_t base_l = xed_decoded_inst_get_base_reg(lea, 0);
    xed_reg_enum_t index_l = xed_decoded_inst_get_index_reg(lea, 0);
    // RIP-relative and 32-bit-address forms do not survive being rewritten.
    if ((base_l != XED_REG_INVALID &&
         (xed_reg_class(base_l) != XED_REG_CLASS_GPR ||
          xed_get_register_width_bits64(base_l) != 64)) ||
        (index_l != XED_REG_INVALID &&
         (xed_reg_class(index_l) != XED_REG_CLASS_GPR ||
          xed_get_register_width_bits64(index_l) != 64))) {
        return false;
    }

    // Consumer: an add/sub/inc/dec on a register, same width as the LEA.
    if (add_offset >= len) {
        return false;
    }
    xed_decoded_inst_t add;
    decode_init(&add);
    if (xed_decode(&add, inst + add_offset, len - add_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&add);
    uint32_t flags_written;
    switch (cic) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        flags_written = FLAG_ARITH;
        break;
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
        flags_written = FLAG_ARITH & ~FLAG_CF;
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&add) != 0) {
        return false;
    }
    xed_reg_enum_t add_dest = xed_decoded_inst_get_reg(&add, XED_OPERAND_REG0);
    if (xed_reg_class(add_dest) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(add_dest) != lea_width) {
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the LEA.
    if (branch_target_in(branch_targets, add_offset,
            add_offset + xed_decoded_inst_get_length(&add))) {
        return false;
    }

    int64_t disp = xed_decoded_inst_get_memory_displacement(lea, 0);
    bool src_arm = false;
    bool has_imm = cic == XED_ICLASS_INC || cic == XED_ICLASS_DEC ||
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&add));
    if (has_imm) {
        // Immediate arm: the displacement absorbs it and dest stays dest.
        if (add_dest != dest) {
            return false;
        }
        int64_t imm;
        if (cic == XED_ICLASS_INC) {
            imm = 1;
        } else if (cic == XED_ICLASS_DEC) {
            imm = -1;
        } else {
            imm = xed_decoded_inst_get_signed_immediate(&add);
            if (imm == 0) {
                return false;   // the add/sub is check_add_sub_zero's
            }
            if (cic == XED_ICLASS_SUB) {
                imm = -imm;
            }
        }
        disp += imm;
    } else {
        // Register arms. SUB cannot be spelled by an addressing mode, and the
        // LEA needs exactly one free register slot for the addend.
        if (cic != XED_ICLASS_ADD || lea_width != 64) {
            return false;
        }
        if ((base_l != XED_REG_INVALID) == (index_l != XED_REG_INVALID)) {
            return false;   // both slots taken, or an address with no register
        }
        xed_reg_enum_t other =
            xed_decoded_inst_get_reg(&add, XED_OPERAND_REG1);
        if (xed_reg_class(other) != XED_REG_CLASS_GPR ||
            xed_get_register_width_bits64(other) != 64) {
            return false;
        }
        xed_reg_enum_t addend;
        if (add_dest == dest) {
            addend = other;         // dest arm: lea rD, [addr] ; add rD, rT
        } else if (other == dest) {
            addend = add_dest;      // src arm:  lea rD, [addr] ; add rT, rD
            src_arm = true;
        } else {
            return false;
        }
        if (addend == dest) {
            return false;           // add rD, rD leaves nothing to fold
        }
        // The addend takes the free slot. Where that is the index and the
        // addend is RSP, swap it with the base; only base = addend = RSP has
        // no spelling.
        if (base_l != XED_REG_INVALID && addend == XED_REG_RSP &&
            base_l == XED_REG_RSP) {
            return false;
        }
    }
    if (lea_width == 64 && (disp < INT32_MIN || disp > INT32_MAX)) {
        return false;
    }

    // Refuse a fold whose result is the three-component slow LEA. The register
    // arms fill the free slot, so the result has both a base and an index and
    // is slow unless the displacement is zero; the immediate arm leaves the
    // register slots alone and is slow only if both were already occupied.
    bool has_base = base_l != XED_REG_INVALID;
    bool has_index = index_l != XED_REG_INVALID;
    if (!has_imm) {
        has_base = true;
        has_index = true;
    }
    if (has_base && has_index && disp != 0 && (tprops & TARGET_SLOW_LEA3)) {
        return false;
    }

    // The consumer's flags disappear with it. The walk starts PAST the
    // consumer, not at it: the consumer is itself the flag writer, so starting
    // at it would see its own write clear the mask and call every flag dead --
    // which would fold away the add an adc behind it reads the carry from.
    size_t after = add_offset + xed_decoded_inst_get_length(&add);
    if (flags_live_after(inst, len, after, flags_written)) {
        return false;
    }

    // Only the src arm drops a definition: the LEA's destination stops being
    // written, so it must be dead past the pair.
    if (!src_arm) {
        return true;
    }
    return !reg_live_after_branch(inst, len, after,
                                  xed_get_largest_enclosing_register(dest));
}

// Multi-instruction peephole. mov reg, imm loads a constant; when the next
// instruction uses reg as the source operand of an add/sub/adc/sbb/and/or/xor/
// cmp/test/mov and reg is dead afterward, the constant folds into that
// instruction's own immediate field and the mov disappears:
//
//   mov ecx, 5  ; add eax, ecx  -> add eax, 5
//   mov ecx, 5  ; cmp eax, ecx  -> cmp eax, 5
//   mov rcx, -1 ; and rax, rcx  -> and rax, -1
//
// `mov_const` is the already-decoded producer ending at `consumer_offset`; on a
// match the function returns true and the caller reports against the mov, the
// removable instruction.
//
// Soundness. The immediate form of each of these ops computes the identical
// result and flags as the register form -- only the source encoding differs --
// so there is no value or flag concern beyond reg's own liveness. reg must
// appear in the consumer only as the folded source (XED presents operands in
// Intel order, so that is operand 1, read-only) and nowhere else -- not the
// destination or first source, not a memory base or index -- so removing the mov
// erases its every use. The constant must encode as the consumer's immediate:
// below 64 bits the same-width field holds any value, while a 64-bit non-mov op
// sign-extends an imm32, so a movabs source (a full imm64) folds only when its
// value fits signed 32 bits -- a sign-extended-imm32 source always does, and mov
// itself can spell any width via movabs. imm == 0 is skipped: folding it yields
// an add reg, 0 / and reg, 0 that other checks own. reg is finally required dead
// past the consumer (reg_live_after), since the fold drops its definition.
static bool mov_const_foldable(const uint8_t *inst, size_t len,
                               const uint8_t *branch_targets,
                               size_t consumer_offset,
                               const xed_decoded_inst_t *mov_const)
{
    if (xed_decoded_inst_get_iclass(mov_const) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov_const) > 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(mov_const))) {
        return false;
    }
    xed_reg_enum_t reg = xed_decoded_inst_get_reg(mov_const, XED_OPERAND_REG0);
    if (xed_reg_class(reg) != XED_REG_CLASS_GPR ||
        xed_decoded_inst_get_unsigned_immediate(mov_const) == 0) {
        return false;
    }

    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t consumer;
    decode_init(&consumer);
    if (xed_decode(&consumer, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&consumer);
    switch (cic) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_ADC:
    case XED_ICLASS_SBB:
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
    case XED_ICLASS_CMP:
    case XED_ICLASS_TEST:
    case XED_ICLASS_MOV:
        break;
    default:
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the mov;
    // folding the constant into it would break that path.
    if (branch_target_in(branch_targets, consumer_offset,
            consumer_offset + xed_decoded_inst_get_length(&consumer))) {
        return false;
    }

    // The folded source is operand 1 (Intel order: op0 is the destination or
    // first source, op1 the second source), which must be the read-only
    // register reg.
    const xed_inst_t *xi = xed_decoded_inst_inst(&consumer);
    unsigned nops = xed_inst_noperands(xi);
    if (nops < 2) {
        return false;
    }
    const xed_operand_t *src = xed_inst_operand(xi, 1);
    xed_operand_enum_t src_name = xed_operand_name(src);
    if (!xed_operand_is_register(src_name) || xed_operand_written(src) ||
        xed_decoded_inst_get_reg(&consumer, src_name) != reg) {
        return false;
    }

    // reg must appear nowhere else -- not the kept operand, not a memory base or
    // index -- so the fold erases its only use.
    xed_reg_enum_t reg_enc = xed_get_largest_enclosing_register(reg);
    for (unsigned i = 0; i < nops; ++i) {
        if (i == 1) {
            continue;
        }
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (xed_operand_is_register(name) &&
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(&consumer, name)) == reg_enc) {
            return false;
        }
    }
    int nmem = xed_decoded_inst_number_of_memory_operands(&consumer);
    for (int m = 0; m < nmem; ++m) {
        xed_reg_enum_t b = xed_decoded_inst_get_base_reg(&consumer, m);
        xed_reg_enum_t x = xed_decoded_inst_get_index_reg(&consumer, m);
        if ((b != XED_REG_INVALID &&
             xed_get_largest_enclosing_register(b) == reg_enc) ||
            (x != XED_REG_INVALID &&
             xed_get_largest_enclosing_register(x) == reg_enc)) {
            return false;
        }
    }

    // A 64-bit consumer sign-extends an imm32; a full imm64 constant (movabs,
    // immediate width 64) folds only when it fits that -- EXCEPT a mov to a
    // register, whose imm64 movabs form holds any value. A mov to memory takes
    // only imm32 like every other memory form, so an imm64 constant does not
    // fold into it. (get_signed_immediate truncates a 64-bit immediate, so read
    // it unsigned and range-check.)
    bool reg_dest_mov = cic == XED_ICLASS_MOV &&
        xed_decoded_inst_number_of_memory_operands(&consumer) == 0;
    if (xed_decoded_inst_get_operand_width(&consumer) == 64 && !reg_dest_mov &&
        xed_decoded_inst_get_immediate_width_bits(mov_const) == 64) {
        int64_t v = (int64_t) xed_decoded_inst_get_unsigned_immediate(mov_const);
        if (v < INT32_MIN || v > INT32_MAX) {
            return false;
        }
    }

    // reg's constant value must be dead after the fold.
    size_t after = consumer_offset + xed_decoded_inst_get_length(&consumer);
    return !reg_live_after(inst, len, after, reg_enc);
}

// Multi-instruction peephole. A narrow load followed by a sign- or zero-
// extension of the loaded register is a single extending load; the separate mov
// disappears, and with it a partial-register write that can stall a later
// full-register read:
//
//   mov al, [rsi]  ; movzx eax, al   -> movzx eax, byte [rsi]
//   mov ax, [rsi]  ; movsx eax, ax   -> movsx eax, word [rsi]
//   mov ebx, [rsi] ; movsxd rbx, ebx -> movsxd rbx, [rsi]
//
// `load` is the already-decoded producer ending at `ext_offset`; on a match the
// function returns true and the caller reports against the load, the removable
// instruction.
//
// Soundness needs no liveness scan. The extension must widen the loaded register
// IN PLACE -- its register source is exactly the load's destination and its own
// destination is the same register family -- so the extension's full-width write
// overwrites the load's narrow write (and any prior upper bits). The register
// therefore ends identical whether or not the load runs, and the memory is read
// once at the same width and address either way (MMIO-safe). The in-place
// requirement is essential: mov al, [rsi] ; movzx ecx, al writes ECX, leaving
// RAX's low byte unset once the load is dropped, so it does not fold. The exact
// source match also keeps the fold correct when the loaded register addresses
// the load (mov al, [rax] ; movzx eax, al): with the mov gone the extension
// reads [rax] at rax's pre-mov value, the very address the mov used.
static bool load_foldable_into_extend(const uint8_t *inst, size_t len,
                                      const uint8_t *branch_targets,
                                      size_t ext_offset,
                                      const xed_decoded_inst_t *load)
{
    // Producer: mov reg, [mem] -- a GPR loaded from a single memory source at
    // 8/16/32 bits (64 has nothing to extend into).
    if (xed_decoded_inst_get_iclass(load) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(load) != 1 ||
        !xed_decoded_inst_mem_read(load, 0) ||
        xed_decoded_inst_mem_written(load, 0)) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(load, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned w = xed_get_register_width_bits64(dest);
    if (w != 8 && w != 16 && w != 32) {
        return false;
    }

    // Consumer: movzx/movsx/movsxd whose register source is exactly dest and
    // whose destination is the same register family (an in-place widening).
    if (ext_offset >= len) {
        return false;
    }
    xed_decoded_inst_t ext;
    decode_init(&ext);
    if (xed_decode(&ext, inst + ext_offset, len - ext_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&ext)) {
    case XED_ICLASS_MOVZX:
    case XED_ICLASS_MOVSX:
    case XED_ICLASS_MOVSXD:
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&ext) != 0 ||
        xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG1) != dest) {
        return false;
    }
    // An incoming direct edge onto the extension reaches it without the load;
    // folding the load into it would break that path.
    if (branch_target_in(branch_targets, ext_offset,
            ext_offset + xed_decoded_inst_get_length(&ext))) {
        return false;
    }
    return xed_get_largest_enclosing_register(
               xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG0)) ==
           xed_get_largest_enclosing_register(dest);
}

// The producer the memory-operand folds share: a plain MOV of a GPR from a
// single memory read. Returns the loaded register, or XED_REG_INVALID for
// anything else -- a store, a register-to-register copy, an immediate, or a
// non-GPR destination.
static xed_reg_enum_t plain_load_dest(const xed_decoded_inst_t *load)
{
    if (xed_decoded_inst_get_iclass(load) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(load) != 1 ||
        !xed_decoded_inst_mem_read(load, 0) ||
        xed_decoded_inst_mem_written(load, 0)) {
        return XED_REG_INVALID;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(load, XED_OPERAND_REG0);
    return xed_reg_class(dest) == XED_REG_CLASS_GPR ? dest : XED_REG_INVALID;
}

// Multi-instruction peephole. A load whose only use is the CMP or TEST that
// immediately follows it is one instruction: x86's compare forms take a memory
// operand directly, so the load folds into the compare and the register write
// disappears with it.
//
//   mov eax, [rdx+4] ; test eax, eax   -> cmp dword [rdx+4], 0
//   mov eax, [rdx+4] ; cmp eax, 5      -> cmp dword [rdx+4], 5
//   mov rax, [rsi]   ; cmp rax, rbx    -> cmp qword [rsi], rbx
//   mov rax, [rsi]   ; cmp rbx, rax    -> cmp rbx, qword [rsi]
//
// `load` is the already-decoded producer ending at `cmp_offset`; on a match the
// function returns true and the caller reports against the load, the removable
// instruction. Adjacency only: the corpus distance histograms put this family
// overwhelmingly at distance one, and a gap would need the register-independence
// proof the copy folds carry, which nothing here yet needs.
//
// Soundness. The compare's own semantics are untouched -- the same operation
// reads the same value at the same width -- so the only question is where that
// value comes from, and both spellings read it from the same address at the
// same width exactly once (MMIO-safe). Two conditions carry it:
//
//   * the compare must name the load's destination EXACTLY, not a sub- or
//     super-register of it. mov eax, [m] ; cmp rax, rbx compares 64 bits of
//     which the load wrote 32, and cmp qword [m], rbx would read eight bytes
//     where the original read four;
//   * the destination must be dead after the compare (reg_live_after), since
//     the fold stops writing it.
//
// The zero-test arm is the one that needs no flag argument at all: TEST r, r and
// CMP r/m, 0 agree on every flag -- both set SF/ZF/PF from the value and clear
// CF/OF, since subtracting zero neither borrows nor overflows -- so the rewrite
// is flag-exact, not flag-gated. The other arms keep their own opcode and thus
// their own flag semantics unchanged.
//
// A loaded register that also addresses the load needs no special case:
// mov rax, [rax] ; test rax, rax folds to cmp qword [rax], 0, which reads [rax]
// at rax's pre-load value -- the very address the load used.
//
// Not folded:
//   * a compare that already has a memory operand: one x86 instruction cannot
//     hold two;
//   * CMP whose two operands are both the loaded register (cmp rax, rax): the
//     comparison is with itself, not with a value the memory holds, so there is
//     no one-operand spelling of it. The TEST form of the same shape is the
//     zero test above and does fold;
//   * a store (mov [mem], reg) or a register-to-register mov: no load to fold;
//   * a non-GPR destination.
//
// Composes with "suboptimal CMP zero", which rewrites cmp reg, 0 to
// test reg, reg: applied to a loaded register both fire, at different offsets,
// and taking this one subsumes the other.
static bool load_foldable_into_compare(const uint8_t *inst, size_t len,
                                       const uint8_t *branch_targets,
                                       size_t cmp_offset,
                                       const xed_decoded_inst_t *load)
{
    // Producer: mov reg, [mem] -- a GPR loaded from a single memory source.
    xed_reg_enum_t dest = plain_load_dest(load);
    if (dest == XED_REG_INVALID) {
        return false;
    }

    // Consumer: an adjacent register-only CMP or TEST naming dest exactly.
    if (cmp_offset >= len) {
        return false;
    }
    xed_decoded_inst_t cmp;
    decode_init(&cmp);
    if (xed_decode(&cmp, inst + cmp_offset, len - cmp_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&cmp);
    if ((cic != XED_ICLASS_CMP && cic != XED_ICLASS_TEST) ||
        xed_decoded_inst_number_of_memory_operands(&cmp) != 0) {
        return false;
    }

    // Exactly one of the compare's two register operands must be dest, which
    // the fold replaces with the load's memory operand. Both being dest is the
    // zero test, which folds for TEST alone.
    const xed_inst_t *xi = xed_decoded_inst_inst(&cmp);
    unsigned nops = xed_inst_noperands(xi);
    unsigned matches = 0;
    for (unsigned i = 0; i < nops; ++i) {
        xed_operand_enum_t name = xed_operand_name(xed_inst_operand(xi, i));
        if ((name == XED_OPERAND_REG0 || name == XED_OPERAND_REG1) &&
            xed_decoded_inst_get_reg(&cmp, name) == dest) {
            ++matches;
        }
    }
    if (matches == 0 || (matches == 2 && cic != XED_ICLASS_TEST)) {
        return false;
    }

    // An incoming direct edge onto the compare reaches it without the load;
    // folding the load into it would break that path.
    if (branch_target_in(branch_targets, cmp_offset,
            cmp_offset + xed_decoded_inst_get_length(&cmp))) {
        return false;
    }

    // The loaded value must be dead after the compare, which stops writing it.
    // Through the branch that reads the compare, since that branch is where
    // this family's values almost always end. See reg_live_after_branch.
    size_t after = cmp_offset + xed_decoded_inst_get_length(&cmp);
    return !reg_live_after_branch(inst, len, after,
                                  xed_get_largest_enclosing_register(dest));
}

// Multi-instruction peephole, the arithmetic sibling of the compare fold above.
// x86's two-operand ALU forms take their source from memory, so a load whose
// only use is the arithmetic immediately after it is one instruction:
//
//   mov rax, [rsi] ; add rbx, rax   -> add rbx, [rsi]
//   mov ecx, [rsi] ; xor edx, ecx   -> xor edx, [rsi]
//   mov rax, [rsi] ; imul rbx, rax  -> imul rbx, [rsi]
//   mov rcx, [rsi] ; mul rcx        -> mul qword [rsi]
//
// `load` is the already-decoded producer ending at `alu_offset`; on a match the
// function returns true and the caller reports against the load, the removable
// instruction. Adjacency only, for the reason the compare fold gives.
//
// Soundness is the compare fold's argument with one operand condition added.
// The rewrite keeps the consumer's opcode, so its result and every flag it
// writes are unchanged -- ADD is ADD whether its source is a register or
// memory -- and the memory is read once at the same address and width either
// way, in the same position relative to the consumer's own write, so a fault
// lands exactly where it did. What is new is WHICH operand may become the
// memory one:
//
//   * the loaded register must appear exactly once and READ-ONLY. That makes it
//     the source, the operand the r, r/m form spells from memory. When the
//     consumer instead writes it -- add rax, rbx under mov rax, [m] -- the
//     register is not dead, and the only fold with the memory in the other slot
//     is add [m], rbx, which stores where the original did not;
//   * no operand of the consumer, explicit or implicit, may write the loaded
//     register's family, which drops the one-operand MUL/IMUL forms whose
//     RDX:RAX result would collide with the load;
//   * the register must be named exactly, not aliased at another width, so
//     mov eax, [m] ; add rbx, rax does not become an eight-byte read;
//   * and it must be dead after the consumer (reg_live_after_branch), since
//     the fold stops writing it.
//
// A loaded register that also addresses its own load needs no special case, as
// in the compare fold: mov rax, [rax] ; add rbx, rax folds to add rbx, [rax],
// which reads the address the load used.
//
// Not folded:
//   * a consumer that already has a memory operand, including every locked and
//     memory-destination form: one instruction cannot hold two;
//   * DIV/IDIV, whose one-operand shape folds identically but whose population
//     the corpus sweep did not separate from the ALU rows;
//   * shifts, whose memory operand is the destination rather than the source,
//     so a loaded shift amount or shifted value has nowhere to fold to.
//
// The folded form is one fused-domain uop where the pair was two, and shorter
// by the length of the load, so the trade is size and frontend width against
// nothing -- unlike the compare fold, no macro-fusion is at stake.
static bool load_foldable_into_alu(const uint8_t *inst, size_t len,
                                   const uint8_t *branch_targets,
                                   size_t alu_offset,
                                   const xed_decoded_inst_t *load)
{
    xed_reg_enum_t dest = plain_load_dest(load);
    if (dest == XED_REG_INVALID) {
        return false;
    }

    if (alu_offset >= len) {
        return false;
    }
    xed_decoded_inst_t alu;
    decode_init(&alu);
    if (xed_decode(&alu, inst + alu_offset, len - alu_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&alu)) {
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
    case XED_ICLASS_ADC:
    case XED_ICLASS_SBB:
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
    case XED_ICLASS_IMUL:
    case XED_ICLASS_MUL:
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&alu) != 0) {
        return false;
    }

    // The loaded register must be the consumer's source: named exactly, read
    // and not written, and its family untouched by every other operand.
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(dest);
    const xed_inst_t *xi = xed_decoded_inst_inst(&alu);
    unsigned nops = xed_inst_noperands(xi);
    unsigned foldable = 0;
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        xed_reg_enum_t reg = xed_decoded_inst_get_reg(&alu, name);
        if (xed_get_largest_enclosing_register(reg) != dest_enc) {
            continue;
        }
        // Any write to the family -- the destination it would keep, or MUL's
        // implicit RDX:RAX -- and any read of a different width or in a slot
        // the memory operand cannot reach, both stop the fold.
        if (xed_operand_written(op) || reg != dest || !xed_operand_read(op) ||
            (name != XED_OPERAND_REG0 && name != XED_OPERAND_REG1)) {
            return false;
        }
        ++foldable;
    }
    if (foldable != 1) {
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the load.
    if (branch_target_in(branch_targets, alu_offset,
            alu_offset + xed_decoded_inst_get_length(&alu))) {
        return false;
    }

    size_t after = alu_offset + xed_decoded_inst_get_length(&alu);
    return !reg_live_after_branch(inst, len, after, dest_enc);
}

// Window support for the copy folds below -- mov_add_foldable_to_lea and
// the APX NDD fold share this proof and the APX_NDD_WINDOW bound: may the
// scan look through `gap` -- is it provably independent of deleting the
// copy? Deleting the
// mov changes exactly two things: the copy's register no longer holds the
// source's value while `gap` runs, and the op reads the source at its own
// position rather than the mov's. So `gap` must not touch the copy's
// register in any width or role (a read would see the stale value; a
// write means the op consumes gap's result, not the copy -- and a partial
// write like shr cl, 5 under mov ecx, eax is a write), must not write the
// source, and must not transfer control (a call conservatively does all
// of the above, and any branch changes which code runs between the two).
// Everything else is independent: flag reads and writes (the mov is
// flag-transparent, so deleting it moves nothing relative to any flag
// producer or consumer), loads, and stores -- even to memory the op then
// loads, which both shapes read at the op's own position. Register
// operands are walked through XED's full template, implicit and
// suppressed ones included (cdqe writes rax without naming it), plus the
// memory base and index registers, which are reads; every comparison is
// by largest enclosing register, so aliases at any width count.
// Pseudo-registers (RFLAGS, RIP, STACKPUSH) never equal a GPR family and
// pass through.
static bool apx_ndd_gap_independent(const xed_decoded_inst_t *gap,
                                    xed_reg_enum_t dst_enc,
                                    xed_reg_enum_t src_enc)
{
    xed_category_enum_t category = xed_decoded_inst_get_category(gap);
    if (category == XED_CATEGORY_CALL ||
        category == XED_CATEGORY_RET ||
        category == XED_CATEGORY_UNCOND_BR ||
        category == XED_CATEGORY_COND_BR ||
        category == XED_CATEGORY_SYSCALL ||
        category == XED_CATEGORY_SYSRET ||
        category == XED_CATEGORY_INTERRUPT) {
        return false;
    }

    const xed_inst_t *xi = xed_decoded_inst_inst(gap);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        xed_reg_enum_t enc = xed_get_largest_enclosing_register(
            xed_decoded_inst_get_reg(gap, name));
        if (enc == dst_enc ||
            (enc == src_enc && xed_operand_written(operand))) {
            return false;
        }
    }
    int nmem = xed_decoded_inst_number_of_memory_operands(gap);
    for (int m = 0; m < nmem; ++m) {
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_base_reg(gap, m)) == dst_enc ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_index_reg(gap, m)) == dst_enc) {
            return false;
        }
    }
    return true;
}

// Multi-instruction peephole. mov dest, srcA followed by an add into dest
// computes srcA + addend into dest; lea does the same in one instruction --
// the non-destructive three-operand add -- saving the mov. The addend may be a
// register or an immediate (inc/dec are add/sub by an implied 1):
//
//   mov edx, esi ; add edx, edi  ->  lea edx, [rsi + rdi]
//   mov edx, esi ; add edx, 5    ->  lea edx, [rsi + 5]
//   mov rdx, rsi ; sub rdx, 8    ->  lea rdx, [rsi - 8]
//   mov edx, esi ; inc edx       ->  lea edx, [rsi + 1]
//
// `mov_rr` is the already-decoded producer ending at `add_offset`; on a match
// the function returns true and the caller reports against the mov, the start of
// the pair.
//
// The consumer need not be adjacent: the search shares the APX NDD fold's
// window (APX_NDD_WINDOW, x86lint.h) and its independence proof -- each
// instruction looked through must neither touch dest in any width or role,
// nor write srcA, whose value the lea reads later than the mov captured
// it, nor transfer control (see apx_ndd_gap_independent above). A direct
// branch onto any looked-through instruction or onto the consumer reaches
// code that expects the copy done, so the widened span suppresses it.
// Sharing the window keeps the division of labor with the APX NDD fold
// exact at every distance: that check claims these pairs while the flags
// live, this one while they die.
//
// Soundness. lea reproduces the sum but writes no flags, so the finding is
// suppressed while any flag the consumer writes may be read: every arithmetic
// flag for add/sub, and every one but CF for inc/dec, which -- exactly like
// lea -- leave CF untouched (so a following adc gates the sub 1 form but not
// the dec form). srcA must differ from dest (srcA == dest makes the mov a
// self-move, check_mov_self's finding), and a register addend must too:
// add dest, dest would double the value the mov just wrote, which the fold,
// reading dest's pre-mov value, would get wrong. dest, srcA, and the addend
// share a width from the mov and its consumer; the lea addresses through the
// enclosing 64-bit registers, exact because low-width arithmetic is closed (a
// 32- or 16-bit pair folds too). An immediate addend becomes the lea
// displacement, negated for sub/dec: a 16/32-bit lea truncates the address to
// the destination width, so any immediate folds mod 2^w, while a 64-bit pair
// uses the displacement at full value and must fit signed 32 bits --
// everything but sub rdx, INT32_MIN, whose negation disp32 cannot hold.
// add/sub dest, 0 is left to check_add_sub_zero: the mov alone already
// computes the result (cf. mov_const_foldable's imm == 0 skip). The
// unencodable forms are excluded: an 8-bit pair, since LEA has no byte-width
// destination (8D encodes r16/r32/r64 only), and [rsp + rsp], since RSP is
// not a legal SIB index (a lone RSP base with a displacement encodes fine).
static bool mov_add_foldable_to_lea(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t add_offset,
                                    const xed_decoded_inst_t *mov_rr,
                                    struct partners *with)
{
    // Producer: mov dest, srcA -- register to register.
    if (xed_decoded_inst_get_iclass(mov_rr) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov_rr) != 0 ||
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(mov_rr))) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(mov_rr, XED_OPERAND_REG0);
    xed_reg_enum_t src_a = xed_decoded_inst_get_reg(mov_rr, XED_OPERAND_REG1);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR ||
        xed_reg_class(src_a) != XED_REG_CLASS_GPR) {
        return false;
    }
    // LEA has no byte-width destination, so an 8-bit pair (mov al, bl ;
    // add al, cl) has no single-LEA rewrite. dest's width is the pair's:
    // the add's destination must match it exactly below.
    if (xed_get_register_width_bits64(dest) == 8) {
        return false;
    }
    xed_reg_enum_t dest_enc = xed_get_largest_enclosing_register(dest);
    if (xed_get_largest_enclosing_register(src_a) == dest_enc) {
        return false;
    }

    // Consumer: an add into the same dest -- add dest, srcB, add/sub dest,
    // imm, or inc/dec dest (add/sub by an implied 1) -- found within the
    // shared window.
    xed_reg_enum_t src_a_enc = xed_get_largest_enclosing_register(src_a);
    size_t cur = add_offset;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        xed_decoded_inst_t add;
        decode_init(&add);
        if (xed_decode(&add, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(&add);

        xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&add);
        uint32_t divergent;
        switch (cic) {
        case XED_ICLASS_ADD:
        case XED_ICLASS_SUB:
            divergent = FLAG_ARITH;
            break;
        case XED_ICLASS_INC:
        case XED_ICLASS_DEC:
            // inc/dec leave CF untouched exactly as lea does, so only the
            // flags they do write can diverge.
            divergent = FLAG_ARITH & ~FLAG_CF;
            break;
        default:
            divergent = 0;
            break;
        }
        if (divergent == 0 ||
            xed_decoded_inst_number_of_memory_operands(&add) != 0 ||
            xed_decoded_inst_get_reg(&add, XED_OPERAND_REG0) != dest) {
            // Not the consumer: an instruction the fold may look through if
            // it proves independence; otherwise -- it touches dest, writes
            // srcA, or transfers control -- there is no fold.
            if (!apx_ndd_gap_independent(&add, dest_enc, src_a_enc)) {
                return false;
            }
            cur = after;
            continue;
        }

        // An incoming direct edge onto any looked-through instruction or
        // onto the consumer reaches it without the mov -- the canonical
        // scan loop enters at its increment (mov rbx, rax ; L: add rbx, 1 ;
        // ... ; je L), where the fold would turn the increment into a
        // per-iteration reset. Suppress.
        if (branch_target_in(branch_targets, add_offset, after)) {
            return false;
        }

        if (cic == XED_ICLASS_ADD &&
            !xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&add))) {
            // Register addend: add dest, srcB -> lea dest, [srcA + srcB].
            xed_reg_enum_t src_b = xed_decoded_inst_get_reg(&add,
                XED_OPERAND_REG1);
            if (xed_reg_class(src_b) != XED_REG_CLASS_GPR ||
                xed_get_largest_enclosing_register(src_b) == dest_enc) {
                return false;
            }
            // [rsp + rsp] cannot be encoded: RSP is not a legal SIB index.
            if (src_a_enc == XED_REG_RSP &&
                xed_get_largest_enclosing_register(src_b) == XED_REG_RSP) {
                return false;
            }
        } else {
            // Immediate addend: add/sub dest, imm or inc/dec dest ->
            // lea dest, [srcA + disp], the displacement negated for
            // sub/dec.
            int64_t disp;
            if (cic == XED_ICLASS_INC) {
                disp = 1;
            } else if (cic == XED_ICLASS_DEC) {
                disp = -1;
            } else {
                if (!xed_operand_values_has_immediate(
                        xed_decoded_inst_operands_const(&add))) {
                    // sub dest, srcB: lea cannot subtract a register.
                    return false;
                }
                int64_t imm = xed_decoded_inst_get_signed_immediate(&add);
                if (imm == 0) {
                    return false;   // the add/sub is check_add_sub_zero's
                }
                disp = (cic == XED_ICLASS_SUB) ? -imm : imm;
            }
            // A 16/32-bit lea truncates the address to the destination
            // width, so any immediate folds mod 2^w; a 64-bit pair uses the
            // displacement at full value, which must fit disp32 --
            // everything but the negation of sub rdx, INT32_MIN.
            if (xed_get_register_width_bits64(dest) == 64 &&
                (disp < INT32_MIN || disp > INT32_MAX)) {
                return false;
            }
        }

        // lea writes no flags; suppress while any flag the consumer sets
        // diverges -- i.e. may be read before being overwritten.
        partners_add(with, cur);
        return !flags_live_after(inst, len, after, divergent);
    }
    return false;
}

// Multi-instruction peephole. mov B, A copies a register that is still
// intact wherever the copy is read; when B dies after its last read, every
// reader can read A instead and the copy goes away:
//
//   mov r11, r9 ; mov r15, r11 ; shr r15, 12 ; xor r15, r11 ; lea r11d, ..
//     ->  mov r15, r9 ; shr r15, 12 ; xor r15, r9 ; lea r11d, ..
//   mov r9d, r8d ; mov ecx, r9d ; mov r9d, 1   ->   mov ecx, r8d ; mov r9d, 1
//
// Register allocators leave this behind when a value is copied to meet one
// constraint and then read in place; the first line is V8's stub-cache hash in
// LoadIC_Megamorphic (a TurboFan-compiled builtin) on JetStream 3. A copy of a
// copy is the one-reader case. Move elimination makes the copy cheap to
// execute, but not free: it still takes a slot at decode and rename.
//
// `mov_rr` is the already-decoded copy ending at `next_offset`; on a match
// the function returns true and the caller reports against it, the
// instruction that disappears.
//
// The walk past the copy is bounded by the APX NDD fold's window
// (APX_NDD_WINDOW, x86lint.h) and ends at the first instruction that writes
// B. Every instruction before it that reads B must read it only through
// explicit operands -- a register operand or a memory base or index -- since
// only those can be respelled as A; an implicit read (the CL of a shift, the
// RCX of REP) has a fixed register. No instruction in the span may write A,
// which the respelled readers read later than the copy did, and none may
// transfer control, except a conditional branch that ends the span early.
// A direct branch onto anything in the span reaches the readers without the
// copy done, so it suppresses the finding.
//
// Soundness. The copy must be a 32- or 64-bit GPR move, B != A, and A not
// RSP (XED reports a push's or pop's update of RSP through a
// pseudo-register, which the write test below would not see; a copy of the
// stack pointer is rarely a temporary's anyway). After a 64-bit copy B
// equals A; after a 32-bit one B holds A's low half zero-extended, so a
// reader may then read B at most 32 bits wide, and not as an address
// register, which is 64 bits. A read of an 8-bit B in an instruction that
// also names AH, BH, CH or DH is refused, since A's low byte may need the
// REX prefix those registers cannot share. B must be dead after the readers:
// either the instruction ending the span overwrites all of it (a 32- or
// 64-bit write, reg_kill_iclass) without reading it, or the span ends at a
// conditional branch past which reg_live_after_branch shows B dead on both
// successors. A partial write, or a write that also reads B, refuses the
// fold. At least one reader is required -- a copy nothing reads is a dead
// write, not this finding. Copies leave the flags alone, so nothing about
// them moves.
static bool mov_copy_foldable(const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets,
                              size_t next_offset,
                              const xed_decoded_inst_t *mov_rr,
                              struct partners *with)
{
    // The copy: mov B, A -- register to register, 32 or 64 bits.
    if (xed_decoded_inst_get_iclass(mov_rr) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov_rr) != 0 ||
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(mov_rr))) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_reg(mov_rr, XED_OPERAND_REG0);
    xed_reg_enum_t a = xed_decoded_inst_get_reg(mov_rr, XED_OPERAND_REG1);
    if (xed_reg_class(b) != XED_REG_CLASS_GPR ||
        xed_reg_class(a) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned copy_bits = xed_get_register_width_bits64(b);
    xed_reg_enum_t b_enc = xed_get_largest_enclosing_register(b);
    xed_reg_enum_t a_enc = xed_get_largest_enclosing_register(a);
    if (copy_bits < 32 || a_enc == b_enc || a_enc == XED_REG_RSP) {
        return false;
    }

    int readers = 0;
    size_t cur = next_offset;
    for (int slot = 0; slot < APX_NDD_WINDOW - 1; ++slot) {
        if (cur >= len) {
            return false;
        }
        xed_decoded_inst_t use;
        decode_init(&use);
        if (xed_decode(&use, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(&use);

        xed_category_enum_t category = xed_decoded_inst_get_category(&use);
        if (category == XED_CATEGORY_COND_BR) {
            // The span ends here; B must die down both successors.
            return readers > 0 &&
                   !branch_target_in(branch_targets, next_offset, cur) &&
                   !reg_live_after_branch(inst, len, cur, b_enc);
        }
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return false;
        }

        bool reads_b = false, writes_b = false, kills_b = false;
        bool high_byte = false, narrow_b_read = false;
        const xed_inst_t *xi = xed_decoded_inst_inst(&use);
        unsigned nops = xed_inst_noperands(xi);
        for (unsigned i = 0; i < nops; ++i) {
            const xed_operand_t *operand = xed_inst_operand(xi, i);
            xed_operand_enum_t name = xed_operand_name(operand);
            if (!xed_operand_is_register(name)) {
                continue;
            }
            xed_reg_enum_t r = xed_decoded_inst_get_reg(&use, name);
            if (r == XED_REG_AH || r == XED_REG_BH || r == XED_REG_CH ||
                r == XED_REG_DH) {
                high_byte = true;
            }
            xed_reg_enum_t enc = xed_get_largest_enclosing_register(r);
            if (enc == a_enc && xed_operand_written(operand)) {
                return false;
            }
            if (enc != b_enc) {
                continue;
            }
            unsigned bits = xed_get_register_width_bits64(r);
            if (xed_operand_written(operand)) {
                writes_b = true;
                kills_b = bits >= 32 &&
                    reg_kill_iclass(xed_decoded_inst_get_iclass(&use));
            }
            if (xed_operand_read(operand)) {
                if (xed_operand_operand_visibility(operand) !=
                        XED_OPVIS_EXPLICIT || bits > copy_bits) {
                    return false;
                }
                reads_b = true;
                narrow_b_read |= bits == 8;
            }
        }
        int nmem = xed_decoded_inst_number_of_memory_operands(&use);
        for (int m = 0; m < nmem; ++m) {
            if (xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_base_reg(&use, m)) == b_enc ||
                xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_index_reg(&use, m)) == b_enc) {
                if (copy_bits != 64) {
                    return false;
                }
                reads_b = true;
            }
        }
        if (narrow_b_read && high_byte) {
            return false;
        }

        if (writes_b) {
            // The end of B's value: it must be overwritten whole, and not
            // read on the way.
            return kills_b && !reads_b && readers > 0 &&
                   !branch_target_in(branch_targets, next_offset, after);
        }
        if (reads_b) {
            ++readers;
            partners_add(with, cur);
        }
        cur = after;
    }
    return false;
}

// Multi-instruction peephole. shl reg, k followed by sar reg, k on the same
// register shifts the low m = width - k bits to the top and arithmetic-shifts
// them back: it sign-extends the low m bits in place. When m is a register
// boundary -- 8, 16, or 32 -- a single movsx (movsxd for the 32 -> 64 case)
// computes the same value at half the bytes, replacing a two-shift dependency
// chain with one uop; shr instead of sar is the zero-extending twin, a movzx
// (for 32 -> 64: mov reg32, reg32, whose write zero-extends):
//
//   shl eax, 24 ; sar eax, 24   ->   movsx eax, al
//   shl rax, 32 ; sar rax, 32   ->   movsxd rax, eax
//   shl eax, 24 ; shr eax, 24   ->   movzx eax, al
//
// `shl` is the already-decoded producer ending at `sar_offset`; on a match the
// function returns true and the caller reports against the shl, the head of
// the pair.
//
// Soundness. The replacement writes the same register at the same width (the
// 32-bit forms zero-extend the enclosing register alike), so no register gate
// is needed, and it reads the same low m bits the pair read. But movsx/movzx
// write no flags where the second shift set CF and SF/ZF/PF from the result
// (OF is undefined at these counts, AF always), so the finding is gated on
// the arithmetic flags being dead past the pair -- and, like every
// multi-instruction window, on no direct edge entering at the second shift.
// Both counts must be exactly width - m with m in {8, 16, 32}: every count in
// that set is below the hardware's 5/6-bit count mask, so the raw immediate
// is the effective count (an over-encoded count that masks into range is left
// unmatched, a false negative only). A mismatched or off-boundary count
// computes something movsx cannot. Only the immediate forms match (a CL count
// is not statically knowable, cf. check_shift_zero) and only register
// destinations: a memory pair would need a load-extend-store rewrite with a
// different access pattern.
static bool shift_pair_foldable_to_extend(const uint8_t *inst, size_t len,
                                          const uint8_t *branch_targets,
                                          size_t sar_offset,
                                          const xed_decoded_inst_t *shl)
{
    if (xed_decoded_inst_get_iclass(shl) != XED_ICLASS_SHL ||
        xed_decoded_inst_number_of_memory_operands(shl) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(shl))) {
        return false;
    }
    xed_reg_enum_t reg = xed_decoded_inst_get_reg(shl, XED_OPERAND_REG0);
    if (xed_reg_class(reg) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned width = xed_get_register_width_bits64(reg);
    uint64_t count = xed_decoded_inst_get_unsigned_immediate(shl);
    if (count == 0 || count >= width) {
        return false;
    }
    unsigned m = width - (unsigned) count;
    if (m != 8 && m != 16 && m != 32) {
        return false;
    }

    // Consumer: sar (sign) or shr (zero) of the same register by the same
    // count.
    if (sar_offset >= len) {
        return false;
    }
    xed_decoded_inst_t sar;
    decode_init(&sar);
    if (xed_decode(&sar, inst + sar_offset, len - sar_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t cic = xed_decoded_inst_get_iclass(&sar);
    if (cic != XED_ICLASS_SAR && cic != XED_ICLASS_SHR) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&sar) != 0 ||
        xed_decoded_inst_get_reg(&sar, XED_OPERAND_REG0) != reg ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&sar)) ||
        xed_decoded_inst_get_unsigned_immediate(&sar) != count) {
        return false;
    }

    // An incoming direct edge onto the second shift reaches it without the
    // first; the fold would break that path.
    size_t after = sar_offset + xed_decoded_inst_get_length(&sar);
    if (branch_target_in(branch_targets, sar_offset, after)) {
        return false;
    }

    // movsx/movzx write no flags; the second shift's must be dead.
    return !flags_live_after(inst, len, after, FLAG_ARITH);
}

// Multi-instruction peephole. cmp reg, 1 followed by jb or jae branches on the
// unsigned comparison against 1 -- but unsigned "< 1" is exactly "== 0" and
// ">= 1" is "!= 0", conditions test reg, reg answers one byte shorter (two for
// an imm32-encoded cmp; the re-spelled branch is the same length):
//
//   cmp eax, 1 ; jb L    ->   test eax, eax ; jz L
//   cmp rcx, 1 ; jae L   ->   test rcx, rcx ; jnz L
//
// `cmp` is the already-decoded instruction ending at `jcc_offset`; on a match
// the function returns true and the caller reports against the cmp, the head
// of the pair. This is check_cmp_zero's conditional sibling: cmp reg, 0 is
// flag-exact under test and needs no gate, while cmp reg, 1 preserves only the
// branch DECISION, not the flags.
//
// Soundness. jb reads CF = (reg < 1 unsigned) = (reg == 0); after
// test reg, reg, jz reads ZF = (reg == 0): the taken/fall-through decision is
// identical for every value of reg, with no assumption about how reg was
// produced (jae/jnz likewise, negated). What changes is the residual flags
// past the branch: cmp leaves ZF = (reg == 1), CF from the borrow, and
// SF/OF/PF/AF from reg - 1, where test leaves CF = OF = 0 and ZF/SF/PF from
// reg. So every arithmetic flag must be dead on BOTH successors, each scanned
// with flags_live_after exactly as in redundant_test_after_setcc (an
// out-of-buffer target is conservatively rejected). An incoming direct edge
// onto the branch arrives expecting jb-on-CF semantics the rewritten jz does
// not reproduce, so the window guard rejects it; an edge onto the cmp executes
// the whole rewritten pair and is fine. Only jb/jae qualify: ja and jbe fold
// ZF into the condition (a comparison against 2), and the signed conditions
// answer a different question.
//
// AL is excluded: cmp al, 1 via the 3c ib accumulator opcode is already 2
// bytes, tying test al, al (cf. check_cmp_zero; its modrm form is
// check_implicit_register's finding). Memory operands are excluded: there is
// no test [mem], [mem] to shrink to (also as in check_cmp_zero). The
// immediate is matched at the effective operand width.
static bool cmp_one_branch_foldable(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t jcc_offset,
                                    const xed_decoded_inst_t *cmp)
{
    if (xed_decoded_inst_get_iclass(cmp) != XED_ICLASS_CMP ||
        xed_decoded_inst_number_of_memory_operands(cmp) > 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(cmp))) {
        return false;
    }
    if (xed_decoded_inst_get_reg(cmp, XED_OPERAND_REG0) == XED_REG_AL) {
        return false;
    }

    unsigned width = xed_decoded_inst_get_operand_width(cmp);
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(cmp) & opmask;
    if (eff != 1) {
        return false;
    }

    // The consumer: jb (taken iff reg == 0 -> jz) or jae (-> jnz).
    if (jcc_offset >= len) {
        return false;
    }
    xed_decoded_inst_t jcc;
    decode_init(&jcc);
    if (xed_decode(&jcc, inst + jcc_offset, len - jcc_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t jc = xed_decoded_inst_get_iclass(&jcc);
    if (jc != XED_ICLASS_JB && jc != XED_ICLASS_JNB) {
        return false;
    }

    // An incoming direct edge onto the branch expects the jb/jae reading of
    // the cmp's flags, which the rewritten jz/jnz does not reproduce.
    size_t fall = jcc_offset + xed_decoded_inst_get_length(&jcc);
    if (branch_target_in(branch_targets, jcc_offset, fall)) {
        return false;
    }

    // The residual flags differ in every arithmetic flag; both successors
    // must have them dead (cf. redundant_test_after_setcc).
    if (flags_live_after(inst, len, fall, FLAG_ARITH)) {
        return false;
    }
    int64_t target = (int64_t) fall +
        xed_decoded_inst_get_branch_displacement(&jcc);
    if (target < 0 || (uint64_t) target >= (uint64_t) len) {
        return false;
    }
    return !flags_live_after(inst, len, (size_t) target, FLAG_ARITH);
}

// Multi-instruction peephole. A compare against 128 needs an imm32 (or imm16):
// 128 is one past the +127 ceiling of the sign-extended imm8. A strict
// comparison against it is the non-strict one against 127, which fits:
//
//   cmp eax, 128 ; jb L    ->   cmp eax, 127 ; jbe L     (5 -> 3 bytes)
//   cmp rcx, 128 ; jge L   ->   cmp rcx, 127 ; jg L      (7 -> 4 bytes)
//
// and -129, one below the floor, mirrors it: a non-strict comparison against
// -129 is the strict one against -128.
//
//   cmp eax, -129 ; jbe L  ->   cmp eax, -128 ; jb L
//   cmp eax, -129 ; jle L  ->   cmp eax, -128 ; jl L
//
// LLVM files the pair under #10156 and #122383. `cmp` is the already-decoded
// instruction ending at `jcc_offset`; on a match the function returns true
// and the caller reports against the cmp, the instruction that shrinks.
//
// Soundness. With c the effective constant at the operand width w: unsigned
// x < 128 iff x <= 127, and signed likewise, since 127 and 128 are both
// representable at every width that carries an imm16/imm32 (16, 32, 64).
// For -129 masked to w, M = 2^w - 129, and x <= M iff x < M + 1 = 2^w - 128,
// which is -128 masked to w; signed x <= -129 iff x < -128. So the branch
// decision is identical for every x. The residual flags past the branch are
// not: CMP against a different constant leaves a different ZF, CF, SF, OF,
// PF and AF. So, exactly as in cmp_one_branch_foldable, every arithmetic
// flag must be dead on BOTH successors, and an incoming direct edge onto the
// branch -- which would execute the re-spelled condition against flags from
// somewhere else -- rejects the fold. JE/JNE and the conditions that do not
// fold an equality in or out (JS, JO, JP and their negations) have no
// equivalent against the neighbouring constant and are not matched; nor are
// SETcc and CMOVcc consumers, which the branch-only window keeps out.
//
// A memory operand is allowed: the rewrite changes the immediate and the
// condition, not the access. The 16-bit accumulator form is excluded: cmp ax,
// 128 (66 3D 80 00) is four bytes, tying cmp ax, 127 (66 83 F8 7F). 8-bit
// compares carry an imm8 already and cannot match.
static bool cmp_128_branch_foldable(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t jcc_offset,
                                    const xed_decoded_inst_t *cmp)
{
    if (xed_decoded_inst_get_iclass(cmp) != XED_ICLASS_CMP ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(cmp)) ||
        xed_decoded_inst_get_immediate_width_bits(cmp) < 16) {
        return false;
    }

    unsigned width = xed_decoded_inst_get_operand_width(cmp);
    if (width == 16 &&
        xed_decoded_inst_get_iform_enum(cmp) == XED_IFORM_CMP_OrAX_IMMz) {
        return false;
    }
    uint64_t opmask = (width >= 64) ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(cmp) & opmask;
    bool plus = eff == 128;
    bool minus = eff == ((uint64_t) -129 & opmask);
    if (!plus && !minus) {
        return false;
    }

    if (jcc_offset >= len) {
        return false;
    }
    xed_decoded_inst_t jcc;
    decode_init(&jcc);
    if (xed_decode(&jcc, inst + jcc_offset, len - jcc_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    // Strict against 128 or non-strict against -129; the rewrite moves the
    // equality across.
    switch (xed_decoded_inst_get_iclass(&jcc)) {
    case XED_ICLASS_JB:
    case XED_ICLASS_JNB:
    case XED_ICLASS_JL:
    case XED_ICLASS_JNL:
        if (!plus) {
            return false;
        }
        break;
    case XED_ICLASS_JBE:
    case XED_ICLASS_JNBE:
    case XED_ICLASS_JLE:
    case XED_ICLASS_JNLE:
        if (!minus) {
            return false;
        }
        break;
    default:
        return false;
    }

    size_t fall = jcc_offset + xed_decoded_inst_get_length(&jcc);
    if (branch_target_in(branch_targets, jcc_offset, fall)) {
        return false;
    }
    if (flags_live_after(inst, len, fall, FLAG_ARITH)) {
        return false;
    }
    int64_t target = (int64_t) fall +
        xed_decoded_inst_get_branch_displacement(&jcc);
    if (target < 0 || (uint64_t) target >= (uint64_t) len) {
        return false;
    }
    return !flags_live_after(inst, len, (size_t) target, FLAG_ARITH);
}

// Multi-instruction peephole. A compare whose branch falls through to a
// subtraction of the same operands computes the subtraction twice:
//
//   cmp r13, 1 ; je L ; ... ; sub r13, 1   ->   sub r13, 1 ; je L ; ...
//   cmp eax, ecx ; jb L ; sub eax, ecx     ->   sub eax, ecx ; jb L
//   cmp ebx, 8 ; jae L ; add ebx, -8       ->   sub ebx, 8 ; jae L
//
// The CMP becomes the SUB (the same length: CMP and SUB are the /7 and /5
// of one opcode group, and 38-3D and 28-2D of the same forms) and the later
// SUB or ADD is deleted. LLVM #195589 and #58636. `cmp` is the decoded
// instruction ending at `jcc_offset`; the caller reports against it.
//
// Soundness. SUB r, X sets OF, SF, ZF, AF, PF and CF exactly as CMP r, X
// does, so the branch, and every reader of the flags on the taken side,
// sees what it saw. What changes is r, which now holds r - X from the
// branch on, and so:
//
// * r is dead at the taken target: reg_live_after_branch on the 64-bit
//   register, LIVE at any RET or call, so a value that escapes is kept;
// * on the fall-through, the instructions up to the SUB neither read nor
//   write any part of r, read no flags, and are not control transfers, and
//   none writes the register X names, so the SUB at the top computes what
//   it computed at the bottom;
// * the SUB matched has the CMP's destination register exactly (not a
//   wider or narrower alias, which would set other flags) and the same
//   source: the same register, or an immediate equal at the operand width,
//   negated for ADD;
// * no direct edge enters at the branch or anywhere through the SUB, which
//   would arrive with r not yet subtracted;
// * the flags the SUB/ADD left past itself are what they were, unless the
//   instruction was ADD r, -X (whose CF, and OF at X = the minimum, differ
//   from SUB r, X) or something between wrote flags (which the moved SUB
//   no longer overwrites). Either way every arithmetic flag must be dead
//   past it.
//
// A memory operand on either side is not matched, nor is a branch that
// reads r (JRCXZ, LOOP). A fault between the two would observe r already
// subtracted; like every reordering here, the rewrite is for code whose
// faults are not resumed.
static bool cmp_sub_foldable(const uint8_t *inst, size_t len,
                             const uint8_t *branch_targets, size_t jcc_offset,
                             const xed_decoded_inst_t *cmp,
                             struct partners *with)
{
    if (xed_decoded_inst_get_iclass(cmp) != XED_ICLASS_CMP ||
        xed_decoded_inst_number_of_memory_operands(cmp) != 0) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(cmp, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return false;
    }
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(cmp));
    xed_reg_enum_t s = XED_REG_INVALID;
    if (!imm) {
        s = xed_decoded_inst_get_reg(cmp, XED_OPERAND_REG1);
        if (xed_reg_class(s) != XED_REG_CLASS_GPR) {
            return false;
        }
    }
    xed_reg_enum_t r64 = xed_get_largest_enclosing_register(r);
    xed_reg_enum_t s64 = imm ? XED_REG_INVALID :
        xed_get_largest_enclosing_register(s);
    unsigned width = xed_decoded_inst_get_operand_width(cmp);
    uint64_t opmask = width >= 64 ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t x = imm ? (uint64_t) xed_decoded_inst_get_signed_immediate(cmp) &
                       opmask : 0;

    if (jcc_offset >= len) {
        return false;
    }
    xed_decoded_inst_t jcc;
    decode_init(&jcc);
    if (xed_decode(&jcc, inst + jcc_offset, len - jcc_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_category(&jcc) != XED_CATEGORY_COND_BR ||
        xed_decoded_inst_get_branch_displacement_width(&jcc) == 0 ||
        inst_reads_reg64(&jcc, r64)) {
        return false;
    }
    size_t fall = jcc_offset + xed_decoded_inst_get_length(&jcc);
    int64_t target = (int64_t) fall +
        xed_decoded_inst_get_branch_displacement(&jcc);
    if (target < 0 || (uint64_t) target >= (uint64_t) len) {
        return false;
    }

    const int MAX_BETWEEN = 8;
    bool flags_between = false;
    size_t offset = fall;
    for (int step = 0; step <= MAX_BETWEEN && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = offset + xed_decoded_inst_get_length(&xedd);
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
        if ((ic == XED_ICLASS_SUB || ic == XED_ICLASS_ADD) &&
            xed_decoded_inst_number_of_memory_operands(&xedd) == 0 &&
            xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0) == r) {
            bool same;
            if (imm) {
                same = xed_operand_values_has_immediate(
                           xed_decoded_inst_operands_const(&xedd)) &&
                    xed_decoded_inst_get_operand_width(&xedd) == width &&
                    ((uint64_t) xed_decoded_inst_get_signed_immediate(&xedd) &
                     opmask) == (ic == XED_ICLASS_SUB ? x : (0 - x) & opmask);
            } else {
                same = ic == XED_ICLASS_SUB &&
                    !xed_operand_values_has_immediate(
                        xed_decoded_inst_operands_const(&xedd)) &&
                    xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG1) == s;
            }
            if (!same || branch_target_in(branch_targets, jcc_offset, after) ||
                reg_live_after_branch(inst, len, (size_t) target, r64)) {
                return false;
            }
            partners_add(with, jcc_offset);
            partners_add(with, offset);
            return !((ic == XED_ICLASS_ADD || flags_between) &&
                     flags_live_after(inst, len, after, FLAG_ARITH));
        }
        if (step == MAX_BETWEEN) {
            return false;
        }
        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT ||
            inst_reads_reg64(&xedd, r64) || inst_writes_reg64(&xedd, r64) ||
            (s64 != XED_REG_INVALID && inst_writes_reg64(&xedd, s64))) {
            return false;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        if (fi != NULL) {
            if (flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) != 0) {
                return false;
            }
            flags_between |=
                flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) != 0 ||
                flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi)) != 0;
        }
        offset = after;
    }
    return false;
}

// Multi-instruction peephole, the mirror of cmp_sub_foldable: a copy that
// is then reduced by X has already compared the original against X,
//
//   mov rax, rdx ; sub rax, r8 ; cmp rdx, r8 ; cmovg ...   ->   delete the CMP
//   mov ecx, eax ; sub ecx, 16 ; ... ; cmp eax, 16 ; jb L  ->   delete the CMP
//
// GCC #92592. `mov` is the decoded instruction ending at `sub_offset`; on a
// match the CMP is decoded into *cmp_out at *cmp_offset, which the caller
// reports, since the CMP is the instruction that goes.
//
// Soundness. CMP c, X sets OF, SF, ZF, AF, PF and CF from c - X exactly as
// SUB does, so the flags the CMP leaves are the flags the SUB left provided:
//
// * the MOV copies c into a at the SUB's width, a and c distinct registers,
//   and the SUB writes a and nothing else of c (a and c in different
//   64-bit registers): at the SUB, a holds c's value at that width;
// * the SUB and the CMP subtract the same X: the same register, which is
//   neither a nor c, or immediates equal at the operand width. The SUB names
//   a and the CMP names c exactly, so all three share the MOV's width (a
//   wider or narrower alias would set other flags);
// * between the SUB and the CMP nothing writes a flag, c or X, and nothing
//   transfers control (flags_gap_transparent, once for c and once for X);
// * no direct edge enters at the SUB or anywhere through the CMP, which
//   would arrive without the SUB's flags.
//
// The CMP's readers then see what they saw, and nothing else changes.
// Memory operands are not matched.
static bool sub_cmp_redundant(const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets, size_t sub_offset,
                              const xed_decoded_inst_t *mov,
                              xed_decoded_inst_t *cmp_out, size_t *cmp_offset)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) != 0 ||
        xed_operand_values_has_immediate(xed_decoded_inst_operands_const(mov)) ||
        sub_offset >= len) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    xed_reg_enum_t c = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG1);
    if (xed_reg_class(a) != XED_REG_CLASS_GPR ||
        xed_reg_class(c) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t a64 = xed_get_largest_enclosing_register(a);
    xed_reg_enum_t c64 = xed_get_largest_enclosing_register(c);
    if (a64 == c64) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);

    xed_decoded_inst_t sub;
    decode_init(&sub);
    if (xed_decode(&sub, inst + sub_offset, len - sub_offset) != XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&sub) != XED_ICLASS_SUB ||
        xed_decoded_inst_number_of_memory_operands(&sub) != 0 ||
        xed_decoded_inst_get_reg(&sub, XED_OPERAND_REG0) != a) {
        return false;
    }
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(&sub));
    xed_reg_enum_t x = XED_REG_INVALID, x64 = XED_REG_INVALID;
    uint64_t opmask = width >= 64 ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    uint64_t k = 0;
    if (imm) {
        k = (uint64_t) xed_decoded_inst_get_signed_immediate(&sub) & opmask;
    } else {
        x = xed_decoded_inst_get_reg(&sub, XED_OPERAND_REG1);
        if (xed_reg_class(x) != XED_REG_CLASS_GPR) {
            return false;
        }
        x64 = xed_get_largest_enclosing_register(x);
        if (x64 == a64 || x64 == c64) {
            return false;
        }
    }

    const int MAX_BETWEEN = 8;
    size_t offset = sub_offset + xed_decoded_inst_get_length(&sub);
    for (int step = 0; step <= MAX_BETWEEN && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = offset + xed_decoded_inst_get_length(&xedd);
        if (xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_CMP &&
            xed_decoded_inst_number_of_memory_operands(&xedd) == 0 &&
            xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0) == c) {
            bool has_imm = xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&xedd));
            bool same = imm
                ? has_imm &&
                  ((uint64_t) xed_decoded_inst_get_signed_immediate(&xedd) &
                   opmask) == k
                : !has_imm &&
                  xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG1) == x;
            if (!same || branch_target_in(branch_targets, sub_offset, after)) {
                return false;
            }
            *cmp_out = xedd;
            *cmp_offset = offset;
            return true;
        }
        if (step == MAX_BETWEEN || !flags_gap_transparent(&xedd, c64) ||
            (!imm && !flags_gap_transparent(&xedd, x64))) {
            return false;
        }
        offset = after;
    }
    return false;
}

// Multi-instruction peephole: a copy that is ANDed only for the flags is a
// TEST of the original:
//
//   mov edx, ebp ; and edx, 0xf ; jne L   ->   test ebp, 0xf ; jne L
//   mov rax, rdi ; and rax, rsi ; je L    ->   test rdi, rsi ; je L
//
// GCC #122533. `mov` is the decoded instruction ending at `and_offset`; the
// caller reports against it, the instruction that goes, and the AND becomes
// the TEST.
//
// Soundness. TEST b, X sets OF, CF (both cleared), SF, ZF and PF from
// b & X exactly as AND does, AF undefined in both, so the flags agree
// provided:
//
// * the MOV copies b into a, distinct 64-bit registers, and the AND names a
//   exactly, so all three share one width;
// * X is the same: an immediate, a register other than a (b itself is fine),
//   or a memory operand whose address does not use a, which the rewrite no
//   longer sets;
// * a is dead after the AND (reg_live_after_branch on the 64-bit register:
//   down both sides of a Jcc that follows, LIVE at any other control
//   transfer), since the rewrite leaves it as it was;
// * no direct edge enters at the AND, which the rewrite turns into a read
//   of b.
//
// The flags must be live after the AND: if nothing reads them either, the
// pair is dead code, which is a different finding. An AND whose imm8 is
// sign-extended into high bits (`and eax, -16`) is not reported: TEST has
// no sign-extended imm8 form, and its imm32 makes the result a byte longer
// than the pair.
static bool mov_and_test_foldable(const uint8_t *inst, size_t len,
                                  const uint8_t *branch_targets,
                                  size_t and_offset,
                                  const xed_decoded_inst_t *mov)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) != 0 ||
        xed_operand_values_has_immediate(xed_decoded_inst_operands_const(mov)) ||
        and_offset >= len) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    xed_reg_enum_t b = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG1);
    if (xed_reg_class(a) != XED_REG_CLASS_GPR ||
        xed_reg_class(b) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t a64 = xed_get_largest_enclosing_register(a);
    if (xed_get_largest_enclosing_register(b) == a64) {
        return false;
    }
    xed_decoded_inst_t and;
    decode_init(&and);
    if (xed_decode(&and, inst + and_offset, len - and_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&and) != XED_ICLASS_AND ||
        xed_operand_name(xed_inst_operand(xed_decoded_inst_inst(&and), 0)) !=
            XED_OPERAND_REG0 ||
        xed_decoded_inst_get_reg(&and, XED_OPERAND_REG0) != a) {
        // REG0 is the first register operand, which for `and [m], a` is the
        // source: the destination must be operand 0 and a register.
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(&and);
    if (xed_decoded_inst_number_of_memory_operands(&and) != 0) {
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_base_reg(&and, 0)) == a64 ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_index_reg(&and, 0)) == a64) {
            return false;
        }
    } else if (xed_operand_values_has_immediate(
                   xed_decoded_inst_operands_const(&and))) {
        if (width > 8 &&
            xed_decoded_inst_get_immediate_width_bits(&and) == 8 &&
            xed_decoded_inst_get_signed_immediate(&and) < 0) {
            return false;
        }
    } else {
        xed_reg_enum_t x = xed_decoded_inst_get_reg(&and, XED_OPERAND_REG1);
        if (xed_reg_class(x) != XED_REG_CLASS_GPR ||
            xed_get_largest_enclosing_register(x) == a64) {
            return false;
        }
    }
    size_t after = and_offset + xed_decoded_inst_get_length(&and);
    return !branch_target_in(branch_targets, and_offset, and_offset + 1) &&
           !reg_live_after_branch(inst, len, after, a64) &&
           flags_live_after(inst, len, after, FLAG_ARITH);
}

// The condition (the low nibble of the Jcc opcode) a CMOVcc, SETcc or Jcc
// tests, or -1 for anything else. *kind is 'c', 's' or 'j'.
static int condition_reader(xed_iclass_enum_t ic, char *kind)
{
    static const xed_iclass_enum_t CMOV[16] = {
        XED_ICLASS_CMOVO, XED_ICLASS_CMOVNO, XED_ICLASS_CMOVB,
        XED_ICLASS_CMOVNB, XED_ICLASS_CMOVZ, XED_ICLASS_CMOVNZ,
        XED_ICLASS_CMOVBE, XED_ICLASS_CMOVNBE, XED_ICLASS_CMOVS,
        XED_ICLASS_CMOVNS, XED_ICLASS_CMOVP, XED_ICLASS_CMOVNP,
        XED_ICLASS_CMOVL, XED_ICLASS_CMOVNL, XED_ICLASS_CMOVLE,
        XED_ICLASS_CMOVNLE,
    };
    static const xed_iclass_enum_t SET[16] = {
        XED_ICLASS_SETO, XED_ICLASS_SETNO, XED_ICLASS_SETB, XED_ICLASS_SETNB,
        XED_ICLASS_SETZ, XED_ICLASS_SETNZ, XED_ICLASS_SETBE,
        XED_ICLASS_SETNBE, XED_ICLASS_SETS, XED_ICLASS_SETNS, XED_ICLASS_SETP,
        XED_ICLASS_SETNP, XED_ICLASS_SETL, XED_ICLASS_SETNL, XED_ICLASS_SETLE,
        XED_ICLASS_SETNLE,
    };
    static const xed_iclass_enum_t JCC[16] = {
        XED_ICLASS_JO, XED_ICLASS_JNO, XED_ICLASS_JB, XED_ICLASS_JNB,
        XED_ICLASS_JZ, XED_ICLASS_JNZ, XED_ICLASS_JBE, XED_ICLASS_JNBE,
        XED_ICLASS_JS, XED_ICLASS_JNS, XED_ICLASS_JP, XED_ICLASS_JNP,
        XED_ICLASS_JL, XED_ICLASS_JNL, XED_ICLASS_JLE, XED_ICLASS_JNLE,
    };
    for (int c = 0; c < 16; ++c) {
        if (ic == CMOV[c] || ic == SET[c] || ic == JCC[c]) {
            *kind = ic == CMOV[c] ? 'c' : ic == SET[c] ? 's' : 'j';
            return c;
        }
    }
    return -1;
}

// Multi-instruction peephole: a Jcc directly after a Jcc of the same
// condition is never taken, whatever its target:
//
//   cmp r13, r15 ; ja L ; ja L ; div r13d     ->   cmp r13, r15 ; ja L ; div r13d
//   test rax, rax ; je L1 ; je L2             ->   test rax, rax ; je L1
//
// A Jcc writes nothing, so the second reads the flags the first did, and is
// reached by falling through only when the first found its condition false.
// It goes, two bytes or six. `prev` is the decoded instruction ending at
// `offset`; the caller reports against the second Jcc, at `offset`.
//
// Soundness: no edge may enter at the second Jcc, which the entering path
// could reach with other flags (Chromium's V8 has `jbe` onto one). The
// direct-branch map sees direct branches and ENDBR64 pads; an indirect
// branch onto unpadded code is the residual risk every deleting check
// carries (design.md, "Linear sweep with resync"). JRCXZ and LOOP are not
// condition readers and do not match. A Jcc with a REX prefix, which no
// compiler emits, is data decoded as code: the sweep through GHC's info
// tables, data in .text, lands misaligned on `jo ; rex jo` in shellcheck.
// Gating on collect_reached instead would cost every site in Chromium, which
// has no ENDBR64 and few symbols to seed the walk.
//
// LLVM emitted these until b11881e5daa2 ("[BranchFolding] Fold away
// subsequent identical branches"), after LLVM 23 branched; Go's compiler,
// GCC (a switch's range check, twice) and GHC emit them too.
static bool repeated_jcc(const xed_decoded_inst_t *prev,
                         const xed_decoded_inst_t *jcc,
                         const uint8_t *branch_targets, size_t offset)
{
    char pk, jk;
    int pc = condition_reader(xed_decoded_inst_get_iclass(prev), &pk);
    int jc = condition_reader(xed_decoded_inst_get_iclass(jcc), &jk);
    return pc >= 0 && pk == 'j' && jk == 'j' && pc == jc &&
           !xed3_operand_get_rex(prev) && !xed3_operand_get_rex(jcc) &&
           !branch_target_in(branch_targets, offset, offset + 1);
}

// Multi-instruction peephole. The BE and A conditions read CF and ZF
// together, and cost an extra uop where the other conditions do not
// (uops.info, register forms):
//
//                     SNB-HSW  BDW-SKL  ICL-TGL  ADL-P  Zen+/2  Zen3/4  Zen5
//   CMOVBE/CMOVA         3        2        2       2      2       1      2
//   CMOVB/CMOVAE         2        1        1       1      1       1      1
//   SETBE/SETA           2        2        1       2      1       1      1
//   SETB/SETAE           1        1        1       1      1       1      1
//
// Measured here on Zen 5: CMOVBE retires 2 ops and runs at 0.43 cycles a
// copy across independent chains, CMOVB 1 and 0.19. No core runs B/AE slower
// than BE/A, so the rewrite needs no target. A compare can be rearranged so
// its readers ask the other question:
//
//   cmp rbx, r13 ; cmova rbx, r13   ->   cmp r13, rbx ; cmovb rbx, r13
//   cmp eax, 9 ; cmovbe eax, ecx    ->   cmp eax, 10 ; cmovb eax, ecx
//
// Swapping the operands of a register or memory compare turns B, AE, BE, A,
// L, GE, LE, G into A, BE, AE, B, G, LE, GE, L (E and NE stay); comparing an
// immediate against C + 1 turns BE, A, LE, G into B, AE, L, GE. LLVM #113965.
// `cmp` is the decoded instruction ending at `next`; the caller reports
// against it.
//
// Soundness. Each translated condition is true for exactly the operand
// values the original was: a < b iff b > a, signed or not, and x <= C iff
// x < C + 1 when C + 1 does not wrap at the operand width (C is neither the
// unsigned nor the signed maximum; both are refused, whichever the readers
// are). Every other flag the new compare sets differs, so:
//
// * the readers are the instructions after the compare up to the first
//   that writes every arithmetic flag unconditionally, or up to and
//   including the first Jcc. Every reader must be a CMOVcc, SETcc or Jcc
//   whose condition translates; any other reader (ADC, PUSHF, LAHF), and
//   any instruction that writes some flags but not all or only
//   conditionally (INC, a shift by CL), refuses the rewrite, since a later
//   reader would then mix the two;
// * no direct edge enters among the readers, which would bring flags
//   that the translated conditions misread. One past the last reader is
//   harmless: the paths joining there never ran the compare, and on this
//   one the changed flags are dead -- the kernel's poll loop re-enters
//   just past mask_user_address's CMOVA;
// * where the walk ends without that full write -- at the Jcc, a call, a
//   return or the lookahead bound -- the flags are dead on every
//   successor (flags_live_after_ext). A call ends that walk as dead, by
//   the ABI argument constant_condition_consumed rests on: neither the
//   SysV nor the Win64 ABI passes flags to a callee or preserves them
//   across one. In the kernel, mask_user_address is followed by a call
//   at 12 of its 65 expansions.
//
// Desirability: the rewrite must leave fewer CMOVBE/CMOVA/SETBE/SETA among
// the readers, so it never trades one for another (a Jcc costs the same
// either way and is not counted). The swap keeps every compare form's length
// (38-3B swap direction, CMP r, [m] for CMP [m], r). C + 1 is refused where
// it needs a wider immediate: an imm8 of 127, or an imm32 of 0x7fffffff
// sign-extended to 64 bits.
static bool cmov_be_compare_rewritable(const uint8_t *inst, size_t len,
                                       const uint8_t *branch_targets,
                                       size_t next,
                                       const xed_decoded_inst_t *cmp,
                                       struct partners *with)
{
    if (xed_decoded_inst_get_iclass(cmp) != XED_ICLASS_CMP) {
        return false;
    }
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(cmp));
    unsigned width = xed_decoded_inst_get_operand_width(cmp);
    if (imm) {
        uint64_t opmask = width >= 64 ? UINT64_MAX
                                      : (((uint64_t) 1 << width) - 1);
        int64_t s = xed_decoded_inst_get_signed_immediate(cmp);
        uint64_t c = (uint64_t) s & opmask;
        unsigned iw = xed_decoded_inst_get_immediate_width_bits(cmp);
        if (c == opmask || c == (opmask >> 1) ||
            (iw == 8 && s == INT8_MAX) || (iw == 32 && s == INT32_MAX)) {
            return false;
        }
    } else if (xed_decoded_inst_get_reg(cmp, XED_OPERAND_REG1) ==
                   XED_REG_INVALID &&
               xed_decoded_inst_number_of_memory_operands(cmp) == 0) {
        return false;
    }
    static const int SWAP[16] = {-1, -1, 7, 6, 4, 5, 3, 2,
                                 -1, -1, -1, -1, 15, 14, 13, 12};
    static const int PLUS1[16] = {-1, -1, -1, -1, -1, -1, 2, 3,
                                  -1, -1, -1, -1, -1, -1, 12, 13};
    const int *map = imm ? PLUS1 : SWAP;

    const int MAX_LOOKAHEAD = 16;
    int before = 0, after = 0;
    bool killed = false;
    int64_t jcc_target = -1;
    size_t offset = next;
    size_t readers_end = next;
    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        size_t following = offset + xed_decoded_inst_get_length(&xedd);
        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        uint32_t reads = fi == NULL ? 0 :
            flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
        uint32_t writes = fi == NULL ? 0 :
            flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
            flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi));
        if (reads != 0) {
            char kind;
            int c = condition_reader(xed_decoded_inst_get_iclass(&xedd), &kind);
            if (c < 0 || map[c] < 0) {
                return false;
            }
            partners_add(with, offset);
            readers_end = following;
            before += kind != 'j' && (c == 6 || c == 7);
            after += kind != 'j' && (map[c] == 6 || map[c] == 7);
            if (kind == 'j') {
                if (xed_decoded_inst_get_branch_displacement_width(&xedd) ==
                        0) {
                    return false;
                }
                jcc_target = (int64_t) following +
                    xed_decoded_inst_get_branch_displacement(&xedd);
                if (jcc_target < 0 || (uint64_t) jcc_target >= len) {
                    return false;
                }
                offset = following;
                break;
            }
        }
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            break;
        }
        if (writes != 0) {
            if (xed_simple_flag_get_may_write(fi) ||
                (writes & FLAG_ARITH) != FLAG_ARITH) {
                return false;
            }
            killed = true;
            break;
        }
        offset = following;
    }
    // An edge past the last reader arrives where only this path's flags
    // differ, and they are dead along it.
    if (after >= before ||
        branch_target_in(branch_targets, next, readers_end)) {
        return false;
    }
    if (killed) {
        return true;
    }
    if (flags_live_after_ext(inst, len, offset, FLAG_ARITH, true)) {
        return false;
    }
    return jcc_target < 0 ||
           !flags_live_after_ext(inst, len, (size_t) jcc_target, FLAG_ARITH,
                                 true);
}

// Multi-instruction peephole: a conditional move whose result is copied
// back into its own source, the destination then dead, is one conditional
// move the other way round:
//
//   cmove eax, ebx ; mov ebx, eax   ->   cmovne ebx, eax   (eax dead)
//
// GCC #40072. `cmov` is the decoded instruction ending at `mov_offset`; the
// caller reports against it, the instruction that changes, and the MOV is
// the one that goes.
//
// Soundness. With b the CMOV's destination and a its source, the pair
// leaves a = b = (cc ? a : b), and CMOVNcc a, b leaves a = (cc ? a : b) and
// b untouched. So:
//
// * the MOV copies b into a exactly -- the same two registers at the same
//   width, distinct 64-bit registers -- so a's result agrees: at 32 bits
//   both zero-extend (CMOV does even on a false condition), and at 16 bits
//   both merge into a's upper bits;
// * b is dead after the MOV (reg_live_after on the 64-bit register, LIVE at
//   any control transfer), since it now keeps its old value;
// * no direct edge enters at the MOV, which the rewrite deletes.
//
// CMOV and MOV write no flags, and CMOVNcc reads the flags CMOVcc reads.
// A memory source is not matched: CMOVNcc would have to load into b's place.
static bool cmov_mov_foldable(const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets, size_t mov_offset,
                              const xed_decoded_inst_t *cmov)
{
    char kind;
    if (condition_reader(xed_decoded_inst_get_iclass(cmov), &kind) < 0 ||
        kind != 'c' ||
        xed_decoded_inst_number_of_memory_operands(cmov) != 0 ||
        mov_offset >= len) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_reg(cmov, XED_OPERAND_REG0);
    xed_reg_enum_t a = xed_decoded_inst_get_reg(cmov, XED_OPERAND_REG1);
    if (xed_reg_class(a) != XED_REG_CLASS_GPR ||
        xed_reg_class(b) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t b64 = xed_get_largest_enclosing_register(b);
    if (xed_get_largest_enclosing_register(a) == b64) {
        return false;
    }
    xed_decoded_inst_t mov;
    decode_init(&mov);
    if (xed_decode(&mov, inst + mov_offset, len - mov_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(&mov) != 0 ||
        xed_operand_values_has_immediate(xed_decoded_inst_operands_const(&mov)) ||
        xed_decoded_inst_get_reg(&mov, XED_OPERAND_REG0) != a ||
        xed_decoded_inst_get_reg(&mov, XED_OPERAND_REG1) != b) {
        return false;
    }
    size_t after = mov_offset + xed_decoded_inst_get_length(&mov);
    return !branch_target_in(branch_targets, mov_offset, mov_offset + 1) &&
           !reg_live_after(inst, len, after, b64);
}

// Multi-instruction peephole: an addition's carry already says whether the
// sum wrapped, which is what a compare of the sum against an addend asks:
//
//   add rax, 2 ; cmp rax, 2 ; jae L              ->   add rax, 2 ; jae L
//   add rax, rdx ; cmp rdx, rax ; ja L           ->   add rax, rdx ; jb L
//   mov rcx, rax ; add rax, rdx ; cmp rax, rcx ; jb L  ->  ... ; jb L
//
// GCC #30315. `first` is the decoded instruction ending at `next`: the ADD
// itself, or a MOV keeping a copy of the ADD's destination ahead of it. On a
// match the CMP is decoded into *cmp_out at *cmp_offset, which the caller
// reports, since the CMP is the instruction that goes.
//
// Soundness. With a' = a + X at width w, the ADD carries exactly when
// a + X >= 2^w, which is exactly when a' < X unsigned, and exactly when
// a' < a. So CMP a', X (or CMP a', old a) sets CF to the ADD's CF, and
// CMP X, a' (or CMP old a, a') sets "above" to it, "below or equal" to its
// negation. Every other flag differs. So:
//
// * the ADD names a and the CMP names a, X or the copy exactly, so all
//   share a width; X is an immediate equal at that width (forward only:
//   CMP has no immediate first operand) or a register other than a; the
//   copy is a MOV into a register other than a and X, of a, at that width;
// * between the ADD and the CMP nothing writes a flag, a, X or the copy, or
//   transfers control (flags_gap_transparent);
// * the readers are the instructions after the CMP up to the first that
//   writes every arithmetic flag unconditionally, or up to and including
//   the first Jcc. Each must be a CMOVcc, SETcc or Jcc testing B or AE
//   (forward) or A or BE (reverse, which become B and AE); any other
//   reader, or an instruction that writes some flags but not all or only
//   conditionally, refuses. Where the walk ends without that full write,
//   the flags are dead on every successor (flags_live_after_ext, where a
//   call ends the walk dead, as for cmov_be_compare_rewritable);
// * no direct edge enters after the ADD (after the MOV for the copy) and
//   through the last reader, which would arrive without the ADD's flags.
static bool add_cmp_redundant(const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets, size_t next,
                              const xed_decoded_inst_t *first,
                              xed_decoded_inst_t *cmp_out, size_t *cmp_offset,
                              struct partners *with)
{
    xed_decoded_inst_t addbuf;
    const xed_decoded_inst_t *add = first;
    xed_reg_enum_t keep = XED_REG_INVALID, keep64 = XED_REG_INVALID;
    size_t offset = next;
    if (xed_decoded_inst_get_iclass(first) == XED_ICLASS_MOV) {
        if (xed_decoded_inst_number_of_memory_operands(first) != 0 ||
            xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(first)) ||
            next >= len) {
            return false;
        }
        keep = xed_decoded_inst_get_reg(first, XED_OPERAND_REG0);
        decode_init(&addbuf);
        if (xed_decode(&addbuf, inst + next, len - next) != XED_ERROR_NONE ||
            xed_decoded_inst_get_iclass(&addbuf) != XED_ICLASS_ADD ||
            xed_decoded_inst_get_reg(&addbuf, XED_OPERAND_REG0) !=
                xed_decoded_inst_get_reg(first, XED_OPERAND_REG1)) {
            return false;
        }
        add = &addbuf;
        partners_add(with, next);
        offset = next + xed_decoded_inst_get_length(&addbuf);
    } else if (xed_decoded_inst_get_iclass(first) != XED_ICLASS_ADD) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(add) != 0) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(add, XED_OPERAND_REG0);
    if (xed_reg_class(a) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t a64 = xed_get_largest_enclosing_register(a);
    unsigned width = xed_decoded_inst_get_operand_width(add);
    uint64_t opmask = width >= 64 ? UINT64_MAX : (((uint64_t) 1 << width) - 1);
    bool imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(add));
    uint64_t k = 0;
    xed_reg_enum_t x = XED_REG_INVALID, x64 = XED_REG_INVALID;
    if (imm) {
        k = (uint64_t) xed_decoded_inst_get_signed_immediate(add) & opmask;
    } else {
        x = xed_decoded_inst_get_reg(add, XED_OPERAND_REG1);
        if (xed_reg_class(x) != XED_REG_CLASS_GPR) {
            return false;
        }
        x64 = xed_get_largest_enclosing_register(x);
        if (x64 == a64) {
            return false;
        }
    }
    if (keep != XED_REG_INVALID) {
        if (xed_reg_class(keep) != XED_REG_CLASS_GPR) {
            return false;
        }
        keep64 = xed_get_largest_enclosing_register(keep);
        if (keep64 == a64 || keep64 == x64) {
            return false;
        }
    }

    // The CMP, through a gap that leaves the ADD's flags and operands alone.
    const int MAX_BETWEEN = 8;
    xed_decoded_inst_t cmp;
    bool found = false, reverse = false;
    for (int step = 0; step <= MAX_BETWEEN && offset < len; ++step) {
        decode_init(&cmp);
        if (xed_decode(&cmp, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        if (xed_decoded_inst_get_iclass(&cmp) == XED_ICLASS_CMP) {
            if (xed_decoded_inst_number_of_memory_operands(&cmp) != 0) {
                return false;
            }
            xed_reg_enum_t p = xed_decoded_inst_get_reg(&cmp, XED_OPERAND_REG0);
            bool cimm = xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&cmp));
            xed_reg_enum_t q = cimm ? XED_REG_INVALID :
                xed_decoded_inst_get_reg(&cmp, XED_OPERAND_REG1);
            // The addend the sum is compared against: X, or the old a.
            xed_reg_enum_t y = keep != XED_REG_INVALID ? keep : x;
            if (p == a && (keep == XED_REG_INVALID && imm
                           ? cimm && ((uint64_t)
                                 xed_decoded_inst_get_signed_immediate(&cmp) &
                                 opmask) == k
                           : !cimm && q == y)) {
                found = true;
            } else if (!cimm && q == a && y != XED_REG_INVALID && p == y) {
                found = reverse = true;
            }
            break;
        }
        if (step == MAX_BETWEEN || !flags_gap_transparent(&cmp, a64) ||
            (x64 != XED_REG_INVALID && !flags_gap_transparent(&cmp, x64)) ||
            (keep64 != XED_REG_INVALID &&
             !flags_gap_transparent(&cmp, keep64))) {
            return false;
        }
        offset += xed_decoded_inst_get_length(&cmp);
    }
    if (!found) {
        return false;
    }
    size_t at = offset;

    // The readers: B/AE forward, A/BE reverse.
    static const int FORWARD[16] = {-1, -1, 2, 3, -1, -1, -1, -1,
                                    -1, -1, -1, -1, -1, -1, -1, -1};
    static const int REVERSE[16] = {-1, -1, -1, -1, -1, -1, 3, 2,
                                    -1, -1, -1, -1, -1, -1, -1, -1};
    const int *map = reverse ? REVERSE : FORWARD;
    const int MAX_LOOKAHEAD = 16;
    int readers = 0;
    bool killed = false;
    int64_t jcc_target = -1;
    offset = at + xed_decoded_inst_get_length(&cmp);
    size_t readers_end = offset;
    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return false;
        }
        size_t following = offset + xed_decoded_inst_get_length(&xedd);
        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        uint32_t reads = fi == NULL ? 0 :
            flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
        uint32_t writes = fi == NULL ? 0 :
            flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
            flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi));
        if (reads != 0) {
            char kind;
            int c = condition_reader(xed_decoded_inst_get_iclass(&xedd), &kind);
            if (c < 0 || map[c] < 0) {
                return false;
            }
            ++readers;
            partners_add(with, offset);
            readers_end = following;
            if (kind == 'j') {
                if (xed_decoded_inst_get_branch_displacement_width(&xedd) ==
                        0) {
                    return false;
                }
                jcc_target = (int64_t) following +
                    xed_decoded_inst_get_branch_displacement(&xedd);
                if (jcc_target < 0 || (uint64_t) jcc_target >= len) {
                    return false;
                }
                offset = following;
                break;
            }
        }
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            break;
        }
        if (writes != 0) {
            if (xed_simple_flag_get_may_write(fi) ||
                (writes & FLAG_ARITH) != FLAG_ARITH) {
                return false;
            }
            killed = true;
            break;
        }
        offset = following;
    }
    if (readers == 0 || branch_target_in(branch_targets, next, readers_end)) {
        return false;
    }
    if (!killed &&
        (flags_live_after_ext(inst, len, offset, FLAG_ARITH, true) ||
         (jcc_target >= 0 &&
          flags_live_after_ext(inst, len, (size_t) jcc_target, FLAG_ARITH,
                               true)))) {
        return false;
    }
    *cmp_out = cmp;
    *cmp_offset = at;
    return true;
}

// Multi-instruction peephole: a one-bit mask built by shifting 1 and then
// ORed, XORed or ANDed-out of a register is one bit-test instruction:
//
//   mov eax, 1 ; shl eax, cl ; or r15d, eax           ->   bts r15d, ecx
//   mov eax, 1 ; shl eax, cl ; not eax ; and edx, eax ->   btr edx, ecx
//   mov eax, 1 ; shlx eax, eax, esi ; xor edx, eax    ->   btc edx, esi
//
// GCC #47769. `mov` is the decoded instruction ending at `shift_offset`;
// the caller reports against it, the first of the instructions that go.
//
// Cost: uops.info has BTS/BTR/BTC r, r at one uop on every Intel core and
// two on every AMD one, against at least three for the sequence (MOV, the
// shift, the OR; a SHL by CL is itself two or three uops on Intel P-cores).
//
// Soundness. With a register operand, BTS/BTR/BTC take the bit offset
// modulo the operand width, which is how SHL r, CL and SHLX mask their count
// at 32 and 64 bits, so the bit agrees provided:
//
// * the MOV puts 1 in m (any width: a 32-bit MOV zero-extends, and the
//   shift then reads m at its own width) and the shift shifts m in place
//   (SHL m, CL) or into a mask register (SHLX k, m, n), at 32 or 64 bits;
// * the consumer is OR x, k (BTS), XOR x, k (BTC), AND x, k after NOT k
//   (BTR) or ANDN x, k, x (BTR), all registers, x not the mask; it names k
//   exactly, so it runs at the shift's width;
// * the mask, and m, are dead after the consumer (reg_live_after on the
//   64-bit registers, LIVE at any control transfer), since BTS writes
//   neither; the count register is not the mask, which is overwritten
//   before the consumer would read it;
// * every arithmetic flag is dead after the consumer: BTS sets CF to the
//   old bit and leaves OF, SF, AF and PF undefined and ZF alone;
// * no direct edge enters after the MOV and through the consumer.
//
// Memory consumers are not matched: BTS with a memory operand and a register
// offset addresses a bit string beyond the operand.
static bool shifted_bit_foldable(const uint8_t *inst, size_t len,
                                 const uint8_t *branch_targets,
                                 size_t shift_offset,
                                 const xed_decoded_inst_t *mov,
                                 struct partners *with)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) != 0 ||
        !xed_operand_values_has_immediate(xed_decoded_inst_operands_const(mov)) ||
        xed_decoded_inst_get_unsigned_immediate(mov) != 1 ||
        shift_offset >= len) {
        return false;
    }
    xed_reg_enum_t m = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    if (xed_reg_class(m) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t m64 = xed_get_largest_enclosing_register(m);

    xed_decoded_inst_t sh;
    decode_init(&sh);
    if (xed_decode(&sh, inst + shift_offset, len - shift_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_number_of_memory_operands(&sh) != 0) {
        return false;
    }
    unsigned w = xed_decoded_inst_get_operand_width(&sh);
    xed_iclass_enum_t sic = xed_decoded_inst_get_iclass(&sh);
    xed_reg_enum_t k = xed_decoded_inst_get_reg(&sh, XED_OPERAND_REG0);
    xed_reg_enum_t n;
    if (sic == XED_ICLASS_SHL &&
        xed_get_largest_enclosing_register(k) == m64 &&
        xed_decoded_inst_get_reg(&sh, XED_OPERAND_REG1) == XED_REG_CL) {
        n = XED_REG_RCX;
    } else if (sic == XED_ICLASS_SHLX &&
               xed_get_largest_enclosing_register(
                   xed_decoded_inst_get_reg(&sh, XED_OPERAND_REG1)) == m64) {
        n = xed_get_largest_enclosing_register(
            xed_decoded_inst_get_reg(&sh, XED_OPERAND_REG2));
    } else {
        return false;
    }
    xed_reg_enum_t k64 = xed_get_largest_enclosing_register(k);
    if ((w != 32 && w != 64) || xed_reg_class(k) != XED_REG_CLASS_GPR ||
        n == k64 || n == m64) {
        return false;
    }

    size_t at = shift_offset + xed_decoded_inst_get_length(&sh);
    xed_decoded_inst_t op;
    decode_init(&op);
    if (at >= len ||
        xed_decode(&op, inst + at, len - at) != XED_ERROR_NONE ||
        xed_decoded_inst_number_of_memory_operands(&op) != 0) {
        return false;
    }
    bool inverted = false;
    if (xed_decoded_inst_get_iclass(&op) == XED_ICLASS_NOT &&
        xed_decoded_inst_get_reg(&op, XED_OPERAND_REG0) == k) {
        inverted = true;
        at += xed_decoded_inst_get_length(&op);
        decode_init(&op);
        if (at >= len ||
            xed_decode(&op, inst + at, len - at) != XED_ERROR_NONE ||
            xed_decoded_inst_number_of_memory_operands(&op) != 0) {
            return false;
        }
    }
    xed_iclass_enum_t oic = xed_decoded_inst_get_iclass(&op);
    xed_reg_enum_t x = xed_decoded_inst_get_reg(&op, XED_OPERAND_REG0);
    bool ok;
    switch (oic) {
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
        ok = !inverted &&
            xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1) == k;
        break;
    case XED_ICLASS_AND:
        ok = inverted && xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1) == k;
        break;
    case XED_ICLASS_ANDN:
        ok = !inverted &&
            xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1) == k &&
            xed_decoded_inst_get_reg(&op, XED_OPERAND_REG2) == x;
        break;
    default:
        ok = false;
        break;
    }
    if (!ok || xed_reg_class(x) != XED_REG_CLASS_GPR ||
        xed_get_largest_enclosing_register(x) == k64) {
        return false;
    }
    size_t end = at + xed_decoded_inst_get_length(&op);
    partners_run(with, inst, len, shift_offset, inverted ? 3 : 2);
    return !branch_target_in(branch_targets, shift_offset, end) &&
           !reg_live_after(inst, len, end, k64) &&
           (m64 == k64 || !reg_live_after(inst, len, end, m64)) &&
           !flags_live_after(inst, len, end, FLAG_ARITH);
}

// Multi-instruction peephole: a 64-bit right shift whose result is then cut
// to the bits a 32-bit shift would have left is that 32-bit shift alone:
//
//   shr rdi, 24 ; movzx edi, dil        ->   shr edi, 24
//   shr rax, 21 ; and eax, 0x7ff        ->   shr eax, 21
//
// GCC #127883. `shr` is the decoded instruction ending at `ext_offset`; the
// caller reports against it, the instruction that changes, and the
// extension is the one that goes.
//
// Soundness. With k the count and keep = 32 - k, SHR r64, k leaves bits
// k..63 of r in bits 0..63-k, and keeping its low `keep` bits leaves bits
// k..31 zero-extended. SHR r32, k leaves bits k..31 of r's low half,
// zero-extended to 64 bits. So:
//
// * the shift is a register SHR at 64 bits by an immediate k in 1..31
//   (taken modulo 64, as the CPU does);
// * the extension names r alone: MOVZX into r at 32 or 64 bits from r's
//   low byte (k = 24) or word (k = 16), never AH-style high bytes, or AND
//   of r at 32 or 64 bits with exactly 2^keep - 1;
// * the flags differ where the values do: after the MOVZX they are the
//   64-bit shift's, whose ZF (and OF for k = 1) is not the 32-bit shift's,
//   while CF, SF (0) and PF (bits k..k+7 either way) agree; after the AND,
//   CF and OF are 0 where the 32-bit shift sets CF to bit k-1 and OF, for
//   k = 1, to bit 31. Those flags must be dead (flags_live_after);
// * no direct edge enters at the extension, which the rewrite deletes.
static bool shr_extension_foldable(const uint8_t *inst, size_t len,
                                   const uint8_t *branch_targets,
                                   size_t ext_offset,
                                   const xed_decoded_inst_t *shr)
{
    if (xed_decoded_inst_get_iclass(shr) != XED_ICLASS_SHR ||
        xed_decoded_inst_number_of_memory_operands(shr) != 0 ||
        xed_decoded_inst_get_operand_width(shr) != 64 ||
        !xed_operand_values_has_immediate(xed_decoded_inst_operands_const(shr)) ||
        ext_offset >= len) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(shr, XED_OPERAND_REG0);
    unsigned k = xed_decoded_inst_get_unsigned_immediate(shr) & 63;
    if (xed_reg_class(r) != XED_REG_CLASS_GPR || k == 0 || k >= 32) {
        return false;
    }
    unsigned keep = 32 - k;
    xed_decoded_inst_t ext;
    decode_init(&ext);
    if (xed_decode(&ext, inst + ext_offset, len - ext_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_number_of_memory_operands(&ext) != 0) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG0);
    if (xed_get_largest_enclosing_register(a) != r ||
        xed_get_register_width_bits64(a) < 32) {
        return false;
    }
    uint32_t differ;
    switch (xed_decoded_inst_get_iclass(&ext)) {
    case XED_ICLASS_MOVZX: {
        xed_reg_enum_t b = xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG1);
        if (xed_get_largest_enclosing_register(b) != r ||
            xed_get_register_width_bits64(b) != keep ||
            b == XED_REG_AH || b == XED_REG_BH || b == XED_REG_CH ||
            b == XED_REG_DH) {
            return false;
        }
        differ = FLAG_ZF | FLAG_OF;
        break;
    }
    case XED_ICLASS_AND: {
        if (!xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&ext))) {
            return false;
        }
        uint64_t imm =
            (uint64_t) xed_decoded_inst_get_signed_immediate(&ext);
        if (xed_get_register_width_bits64(a) == 32) {
            imm &= 0xffffffffu;
        }
        if (imm != ((uint64_t) 1 << keep) - 1) {
            return false;
        }
        differ = FLAG_CF | FLAG_OF;
        break;
    }
    default:
        return false;
    }
    size_t after = ext_offset + xed_decoded_inst_get_length(&ext);
    return !branch_target_in(branch_targets, ext_offset, ext_offset + 1) &&
           !flags_live_after(inst, len, after, differ);
}

// A byte AND zero-extended at once:
//
//   and al, 1 ; movzx eax, al      ->  and eax, 1
//   and cl, 0x3c ; movzx ecx, cl   ->  and ecx, 0x3c
//
// LLVM #120389. The mask has no bits above 7, so ANDing the whole register
// with it leaves the masked byte zero-extended, which is what the pair
// computes, in one instruction and two bytes fewer (the imm8 form
// sign-extends, so a mask from 0x80 takes the imm32 form, one instruction
// either way). The flags agree but for SF, which the byte AND takes from
// bit 7 and the wide AND from a bit that is zero: identical below 0x80, and
// from 0x80 SF must be dead. CF and OF are zero after both, ZF and PF come
// from the same byte, AF is undefined after both.
//
// One register throughout, the extension to 32 or 64 bits (a 16-bit one
// merges) and never from AH-style high bytes, which the wide AND cannot
// name. A mask of 0xff is left to the extension alone and a mask of 0 to
// the zero idiom, the rewrites the other checks would then ask for. No edge
// may enter at the MOVZX, which goes.
static bool and_movzx_foldable(const uint8_t *inst, size_t len,
                               const uint8_t *branch_targets,
                               size_t ext_offset,
                               const xed_decoded_inst_t *and8)
{
    if (xed_decoded_inst_get_iclass(and8) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(and8) != 0 ||
        xed_decoded_inst_get_operand_width(and8) != 8 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(and8)) ||
        ext_offset >= len) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_reg(and8, XED_OPERAND_REG0);
    if (xed_reg_class(b) != XED_REG_CLASS_GPR ||
        b == XED_REG_AH || b == XED_REG_BH || b == XED_REG_CH ||
        b == XED_REG_DH) {
        return false;
    }
    unsigned imm = (unsigned) xed_decoded_inst_get_unsigned_immediate(and8) &
        0xffu;
    if (imm == 0 || imm == 0xff) {
        return false;
    }
    xed_reg_enum_t r = xed_get_largest_enclosing_register(b);
    xed_decoded_inst_t ext;
    decode_init(&ext);
    if (xed_decode(&ext, inst + ext_offset, len - ext_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&ext) != XED_ICLASS_MOVZX ||
        xed_decoded_inst_number_of_memory_operands(&ext) != 0 ||
        xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG1) != b) {
        return false;
    }
    xed_reg_enum_t a = xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG0);
    if (xed_get_largest_enclosing_register(a) != r ||
        xed_get_register_width_bits64(a) < 32) {
        return false;
    }
    if (branch_target_in(branch_targets, ext_offset, ext_offset + 1)) {
        return false;
    }
    size_t after = ext_offset + xed_decoded_inst_get_length(&ext);
    return imm < 0x80 || !flags_live_after(inst, len, after, FLAG_SF);
}

static int const_slot(xed_reg_enum_t r);

// The carry flag materialized only to be added, which ADC or SBB does:
//
//   setb al ; movzx eax, al ; add rcx, rax  ->  adc rcx, 0
//   setb dl ; sub r13, rdx                  ->  sbb r13, 0
//   setae al ; add ecx, eax                 ->  sbb ecx, -1
//   setae al ; sub ecx, eax                 ->  adc ecx, -1
//
// the last three with the register's bits 63:8 already zero, as in Botan's
// bignum code, `xor eax, eax ; add r9, [rsi+8] ; setb al ; add rcx, rax ;
// adc r10, 0`. LLVM's ADC/SBB combine has long done this (#228710 extended
// it to SETA); Go's bits.Add64 and bits.Sub64 carries and GCC's leave the
// SETcc, MOVZX and ADD, two or three instructions where one does.
//
// SETB reads CF itself, so ADD x, CF is ADC x, 0 and SUB x, CF is SBB x, 0:
// the same sum, and the same flags, every one of which is a function of the
// mathematical sum or difference and the operands' signs, which agree. SETAE
// is 1 - CF: ADD x, 1 - CF is x - (-1) - CF, SBB x, -1, and SUB x, 1 - CF is
// x + (-1) + CF, ADC x, -1, the same results with other flags, so the flags
// must be dead after. Other conditions need the compare reworked and are
// left alone; after an FP compare that is not even sound.
//
// The ADD must read nothing but the 0 or 1: its source is the SETcc's byte
// itself, or a wider form of the register whose bits 63:8 are zero on every
// path here (`upper_zero`, which the dispatcher keeps; see upper_zero_step),
// or the MOVZX in between that makes them so. Both registers go unwritten by
// the rewrite, so the SETcc's and the MOVZX's must be dead after the ADD,
// and neither may be the ADD's destination. Nothing between the SETcc and
// the ADD writes the flags, MOVZX being the only instruction allowed there,
// and no edge may enter at the MOVZX or the ADD, which a path skipping the
// SETcc would then run with other contents. Register operands only; a high
// byte (SETB AH) is refused. `*movzx_out` is the MOVZX's offset or SIZE_MAX.
static bool setcc_add_carry_foldable(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t next,
                                     const xed_decoded_inst_t *setcc,
                                     uint16_t upper_zero, size_t *movzx_out)
{
    *movzx_out = SIZE_MAX;
    xed_iclass_enum_t sc = xed_decoded_inst_get_iclass(setcc);
    if ((sc != XED_ICLASS_SETB && sc != XED_ICLASS_SETNB) ||
        xed_decoded_inst_number_of_memory_operands(setcc) != 0 ||
        next >= len) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_reg(setcc, XED_OPERAND_REG0);
    if (xed_reg_class(b) != XED_REG_CLASS_GPR ||
        b == XED_REG_AH || b == XED_REG_BH || b == XED_REG_CH ||
        b == XED_REG_DH) {
        return false;
    }
    xed_reg_enum_t r = xed_get_largest_enclosing_register(b);
    xed_reg_enum_t g = r;           // the register the ADD reads
    bool zero_above = false;        // its bits 63:8 are zero at the ADD
    size_t add_offset = next;

    xed_decoded_inst_t op;
    decode_init(&op);
    if (xed_decode(&op, inst + next, len - next) != XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_get_iclass(&op) == XED_ICLASS_MOVZX) {
        xed_reg_enum_t d = xed_decoded_inst_get_reg(&op, XED_OPERAND_REG0);
        if (xed_decoded_inst_number_of_memory_operands(&op) != 0 ||
            xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1) != b ||
            xed_get_register_width_bits64(d) < 32) {
            return false;
        }
        g = xed_get_largest_enclosing_register(d);
        zero_above = true;
        *movzx_out = next;
        add_offset = next + xed_decoded_inst_get_length(&op);
        decode_init(&op);
        if (add_offset >= len ||
            xed_decode(&op, inst + add_offset, len - add_offset) !=
                XED_ERROR_NONE) {
            return false;
        }
    } else {
        int slot = const_slot(r);
        zero_above = slot >= 0 && (upper_zero & (1u << slot)) != 0;
    }

    xed_iclass_enum_t ac = xed_decoded_inst_get_iclass(&op);
    const xed_inst_t *ai = xed_decoded_inst_inst(&op);
    if ((ac != XED_ICLASS_ADD && ac != XED_ICLASS_SUB) ||
        xed_operand_name(xed_inst_operand(ai, 0)) != XED_OPERAND_REG0 ||
        xed_operand_name(xed_inst_operand(ai, 1)) != XED_OPERAND_REG1) {
        return false;
    }
    xed_reg_enum_t x = xed_decoded_inst_get_reg(&op, XED_OPERAND_REG0);
    xed_reg_enum_t s = xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1);
    xed_reg_enum_t xp = xed_get_largest_enclosing_register(x);
    if (xed_reg_class(x) != XED_REG_CLASS_GPR ||
        xed_get_largest_enclosing_register(s) != g || xp == g || xp == r ||
        s == XED_REG_AH || s == XED_REG_BH || s == XED_REG_CH ||
        s == XED_REG_DH ||
        (s != b && !zero_above)) {
        return false;
    }

    size_t after = add_offset + xed_decoded_inst_get_length(&op);
    if (branch_target_in(branch_targets, next, after)) {
        return false;
    }
    if (reg_live_after_branch(inst, len, after, r) ||
        (g != r && reg_live_after_branch(inst, len, after, g))) {
        return false;
    }
    return sc == XED_ICLASS_SETB ||
           !flags_live_after(inst, len, after, FLAG_ARITH);
}

// Advisory: a load that store-to-load forwarding cannot serve.
//
//   mov [rsp+0x10], rdx ; mov [rsp+0x8], rax ; movups xmm0, [rsp+0x8]
//   mov [rsp+8], eax ; mov [rsp+12], edx ; mov rcx, [rsp+8]
//
// GCC #99668. A load reads bytes a store still in the store buffer is
// writing. Every Intel and AMD core forwards them only when the load lies
// within the youngest store it overlaps; a load that spans two stores, or
// reaches past one, waits instead until the stores have written the cache,
// a dozen cycles or more. The usual cause is a value built in pieces on the
// stack and read back whole: a struct passed or copied, two halves of a
// vector or a __float128. The fix -- assembling the value in registers, or
// storing it whole -- depends on the widths and on who else reads the slot,
// so the tool states the hazard and does not verify a rewrite.
//
// The window holds the plain stores ([base + disp], no index or segment, not
// RIP-relative, not masked) of the last STLF_WINDOW instructions, and a load
// is compared with the stores through its own base register. So that "the
// youngest store it overlaps" is the one the window names:
//
// * the window empties at a branch target (another path arrives with other
//   stores), at a control transfer, and at anything that drains the store
//   buffer -- MFENCE, SFENCE, a LOCK prefix, XCHG with memory, a
//   serializing instruction;
// * any other memory write, through another base or an address the window
//   cannot place, empties it too, since it may alias the bytes the load
//   reads and forward them itself;
// * a write of a store's base register drops that store, whose address no
//   longer means what the load's does; PUSH and POP move RSP and write or
//   read through it, so they count as both;
// * only a pure store is recorded, not a read-modify-write, which is where
//   data decoded as code (ADD [RAX], AL is two zero bytes) fakes the
//   pattern, and a stall is reported only at a load a walk from a known
//   entry reaches (collect_reached): GHC's info tables in ShellCheck gave
//   12,186 findings without either gate, SLDT [RAX] being 0F 00 00.
#define STLF_WINDOW 10
#define STLF_STORES 8

struct stlf_store {
    xed_reg_enum_t base;        // largest enclosing register
    int64_t lo, hi;             // [disp, disp + size)
    size_t when;                // the window's instruction count at the store
    size_t offset;              // where the store is
};

struct stlf_window {
    struct stlf_store st[STLF_STORES];
    int n;
    size_t count;
};

static void stlf_reset(struct stlf_window *w)
{
    w->n = 0;
}

// The single plain memory operand of `x`, or false.
static bool stlf_mem(const xed_decoded_inst_t *x, xed_reg_enum_t *base,
                     int64_t *lo, int64_t *hi)
{
    if (xed_decoded_inst_number_of_memory_operands(x) != 1 ||
        xed_decoded_inst_get_index_reg(x, 0) != XED_REG_INVALID ||
        xed_decoded_inst_get_seg_reg(x, 0) != XED_REG_INVALID ||
        xed3_operand_get_mask(x) != 0) {
        return false;
    }
    xed_reg_enum_t b = xed_decoded_inst_get_base_reg(x, 0);
    if (b == XED_REG_INVALID || xed_reg_class(b) != XED_REG_CLASS_GPR) {
        return false;
    }
    *base = xed_get_largest_enclosing_register(b);
    *lo = xed_decoded_inst_get_memory_displacement(x, 0);
    *hi = *lo + (int64_t) xed_decoded_inst_get_memory_operand_length(x, 0);
    return *hi > *lo;
}

// Whether `x` drains the store buffer.
static bool stlf_drains(const xed_decoded_inst_t *x)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(x);
    return ic == XED_ICLASS_MFENCE || ic == XED_ICLASS_SFENCE ||
        xed_decoded_inst_get_attribute(x, XED_ATTRIBUTE_LOCKED) ||
        ic == XED_ICLASS_CPUID ||
        xed_decoded_inst_get_category(x) == XED_CATEGORY_SERIALIZE ||
        (ic == XED_ICLASS_XCHG &&
         xed_decoded_inst_number_of_memory_operands(x) != 0);
}

// Step the window over `x`, at `offset` and a branch target when `target`.
// True when `x` is a load the window says cannot be forwarded, with the
// store it spans added to `with`.
static bool stlf_step(struct stlf_window *w, const xed_decoded_inst_t *x,
                      size_t offset, bool target, struct partners *with)
{
    ++w->count;
    if (target) {
        stlf_reset(w);
    }
    int keep = 0;
    for (int i = 0; i < w->n; ++i) {
        if (w->count - w->st[i].when <= STLF_WINDOW) {
            w->st[keep++] = w->st[i];
        }
    }
    w->n = keep;

    xed_reg_enum_t base = XED_REG_INVALID;
    int64_t lo = 0, hi = 0;
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(x);
    bool stack = ic == XED_ICLASS_PUSH || ic == XED_ICLASS_POP;
    bool plain = !stack && stlf_mem(x, &base, &lo, &hi);
    bool rd = plain && xed_decoded_inst_mem_read(x, 0);
    bool wr = false;
    for (unsigned i = 0; i < xed_decoded_inst_number_of_memory_operands(x);
         ++i) {
        wr = wr || xed_decoded_inst_mem_written(x, i);
    }

    bool stall = false;
    if (rd) {
        for (int i = w->n - 1; i >= 0; --i) {
            const struct stlf_store *s = &w->st[i];
            if (s->base == base && s->lo < hi && lo < s->hi) {
                stall = lo < s->lo || hi > s->hi;
                break;
            }
        }
    }

    // Every store the load overlaps is part of what it waits on.
    for (int i = 0; stall && i < w->n; ++i) {
        const struct stlf_store *s = &w->st[i];
        if (s->base == base && s->lo < hi && lo < s->hi) {
            partners_add(with, s->offset);
        }
    }

    xed_category_enum_t cat = xed_decoded_inst_get_category(x);
    if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
        cat == XED_CATEGORY_UNCOND_BR || cat == XED_CATEGORY_COND_BR ||
        cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
        cat == XED_CATEGORY_INTERRUPT || stlf_drains(x) ||
        (wr && !plain)) {
        stlf_reset(w);
        return stall;
    }
    keep = 0;
    for (int i = 0; i < w->n; ++i) {
        if (!inst_writes_reg64(x, w->st[i].base)) {
            w->st[keep++] = w->st[i];
        }
    }
    w->n = keep;
    if (wr) {
        // A write through another base may alias anything recorded.
        for (int i = 0; i < w->n; ++i) {
            if (w->st[i].base != base) {
                stlf_reset(w);
                break;
            }
        }
        // Only a pure store is recorded. A read-modify-write is rare as the
        // store a wider load spans, and common where data decodes as code:
        // zero bytes are ADD [RAX], AL, and a small integer after them
        // ADD [RAX], EAX, a "load" across the "store".
        if (!rd && !inst_writes_reg64(x, base)) {
            if (w->n == STLF_STORES) {
                memmove(&w->st[0], &w->st[1],
                        (STLF_STORES - 1) * sizeof(w->st[0]));
                --w->n;
            }
            w->st[w->n].base = base;
            w->st[w->n].lo = lo;
            w->st[w->n].hi = hi;
            w->st[w->n].when = w->count;
            w->st[w->n].offset = offset;
            ++w->n;
        }
    }
    return stall;
}

// Multi-instruction peephole (three instructions). setcc X ; test X, X ; je/jne
// materializes a condition into a byte register and then branches on that
// register -- but SETcc writes no flags, so the flags the branch needs are the
// ones the preceding compare already left in place. The intervening test merely
// recomputes ZF = (X == 0), the negated condition those flags still hold, so the
// test is redundant: branch on the flags directly.
//
//   setb r11b ; test r11b, r11b ; je L   ->   setb r11b ; jae L
//   setz al   ; test al, al     ; jne L  ->   setz al   ; jnz L
//
// (The setcc stays when X is live and is dropped when X is dead; either way the
// test goes.) `setcc` is the already-decoded instruction ending at
// `test_offset`; on a match the function returns true and the caller reports
// against the setcc, the head of the sequence.
//
// Soundness. je/jne read ZF alone. After test X, X, ZF = (X == 0) = (cc false),
// so je L is j(not cc) and jne L is j(cc) -- exactly the branch the compare
// flags support. setcc preserves those flags and nothing sits between the two,
// so branching on them reproduces the control flow for ANY prior flags value; no
// assumption about the compare is needed. The one state the rewrite changes is
// the flags left live PAST the branch: test leaves ZF set with CF/OF cleared and
// SF/PF from X, whereas the compare's flags now flow through instead. These can
// differ in any arithmetic flag, so every one must be dead on BOTH successors --
// the fall-through and the taken target. A direct je/jne's target is a known
// offset (read from the displacement, not assumed), so both are scanned with
// flags_live_after; a target outside the section is unscannable and
// conservatively rejected. Register liveness does not gate the finding: X is
// untouched by the rewrite, so the sequence is suboptimal whether or not X is
// live. Only exact-width test X, X matches (REG0 == REG1 == the setcc's byte
// register); a wider test eax, eax after setcc al would depend on the upper bits
// of X, which this three-instruction window cannot show are zero. Only je (JZ)
// and jne (JNZ) match: after test X, X they read ZF alone, where the negation is
// exact; the other conditions fold in the always-clear SF/OF/CF and are skipped.
static bool redundant_test_after_setcc(const uint8_t *inst, size_t len,
                                       const uint8_t *branch_targets,
                                       size_t test_offset,
                                       const xed_decoded_inst_t *setcc)
{
    if (xed_decoded_inst_get_category(setcc) != XED_CATEGORY_SETCC) {
        return false;
    }
    xed_reg_enum_t x = xed_decoded_inst_get_reg(setcc, XED_OPERAND_REG0);
    if (xed_reg_class(x) != XED_REG_CLASS_GPR) {
        return false;   // setcc to memory has no register destination
    }

    // test X, X.
    if (test_offset >= len) {
        return false;
    }
    xed_decoded_inst_t test;
    decode_init(&test);
    if (xed_decode(&test, inst + test_offset, len - test_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&test) != XED_ICLASS_TEST ||
        xed_decoded_inst_number_of_memory_operands(&test) > 0 ||
        xed_decoded_inst_get_reg(&test, XED_OPERAND_REG0) != x ||
        xed_decoded_inst_get_reg(&test, XED_OPERAND_REG1) != x) {
        return false;
    }

    // je (JZ) or jne (JNZ).
    size_t jcc_offset = test_offset + xed_decoded_inst_get_length(&test);
    if (jcc_offset >= len) {
        return false;
    }
    xed_decoded_inst_t jcc;
    decode_init(&jcc);
    if (xed_decode(&jcc, inst + jcc_offset, len - jcc_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t jc = xed_decoded_inst_get_iclass(&jcc);
    if (jc != XED_ICLASS_JZ && jc != XED_ICLASS_JNZ) {
        return false;
    }

    // An incoming direct edge onto the test or the branch reaches them without
    // the setcc; dropping the test and flipping the branch's condition would
    // break such a path (it arrives expecting the original je/jne on X).
    size_t fall = jcc_offset + xed_decoded_inst_get_length(&jcc);
    if (branch_target_in(branch_targets, test_offset, fall)) {
        return false;
    }

    // Dropping the test replaces its residual flags with the compare's on both
    // successors, so every arithmetic flag must be dead on each: the
    // fall-through and the taken target.
    if (flags_live_after(inst, len, fall, FLAG_ARITH)) {
        return false;
    }
    int64_t target = (int64_t) fall +
        xed_decoded_inst_get_branch_displacement(&jcc);
    if (target < 0 || (uint64_t) target >= (uint64_t) len) {
        return false;
    }
    return !flags_live_after(inst, len, (size_t) target, FLAG_ARITH);
}

// Multi-instruction peephole (advisory). setcc into a byte register
// immediately widened into its own 32/64-bit parent builds a boolean the
// long way around:
//
//   setz al ; movzx eax, al
//
// Intel's preferred form zeroes the register ahead of the flag-setting
// instruction -- xor eax, eax ; cmp ... ; setz al -- dropping the movzx and
// the partial-register merge it exists to paper over: the setcc's byte write
// merges into the stale parent, and the movzx spends a uop re-reading that
// merge (Intel optimization manual, the SETcc dependency-breaking
// recommendation).
//
// Advisory, unlike the window rewrites above: the xor belongs upstream of
// the flag-setting instruction, outside this window, where a peephole can
// prove neither the register free nor the xor's flag clobber dead. The
// sequence is reported as suboptimal with no verified replacement --
// missing LOCK's precedent -- so no liveness gate applies. Under -m apx
// the same match stops being advisory: the zero-upper setcc (EVEX ND=1)
// writes the 0/1 result zero-extended to 64 bits itself, reading the same
// condition flags, so the dispatcher reports the pair as the exact
// missing-SETZU fold instead. Matched tightly so each finding is the real
// idiom:
//
//   * low-byte setcc destination only: under the xor form the result lives
//     in the low byte, so a high-byte destination (setz ah) is a different
//     value position;
//   * movzx destination of 32 or 64 bits, which zero to bit 63 alike (the
//     32-bit write zero-extends) -- exactly the state the xor form
//     establishes; a 16-bit movzx (movzx ax, al) leaves bits 16-63 the xor
//     form would zero;
//   * the same register only (movzx eax, al): extending into a different
//     register is a real move, not a widening idiom;
//   * no incoming direct edge onto the movzx: that path's byte was set by
//     something other than this setcc, and zeroing upstream of the setcc
//     proves nothing for it.
//
// `setcc` is the already-decoded instruction ending at `movzx_offset`; on a
// match the movzx is decoded into *movzx_out and the caller reports at
// movzx_offset, the instruction the preferred form removes.
static bool setcc_movzx_zero_extend(const uint8_t *inst, size_t len,
                                    const uint8_t *branch_targets,
                                    size_t movzx_offset,
                                    const xed_decoded_inst_t *setcc,
                                    xed_decoded_inst_t *movzx_out)
{
    if (xed_decoded_inst_get_category(setcc) != XED_CATEGORY_SETCC) {
        return false;
    }
    xed_reg_enum_t byte_reg = xed_decoded_inst_get_reg(setcc, XED_OPERAND_REG0);
    if (xed_reg_class(byte_reg) != XED_REG_CLASS_GPR) {
        return false;   // setcc to memory has no register destination
    }
    switch (byte_reg) {
    case XED_REG_AH:
    case XED_REG_CH:
    case XED_REG_DH:
    case XED_REG_BH:
        return false;
    default:
        break;
    }

    // movzx (r32|r64), byte_reg into the same enclosing register.
    if (movzx_offset >= len) {
        return false;
    }
    decode_init(movzx_out);
    if (xed_decode(movzx_out, inst + movzx_offset, len - movzx_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(movzx_out) != XED_ICLASS_MOVZX ||
        xed_decoded_inst_number_of_memory_operands(movzx_out) > 0 ||
        xed_decoded_inst_get_reg(movzx_out, XED_OPERAND_REG1) != byte_reg) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(movzx_out);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(movzx_out, XED_OPERAND_REG0);
    if (xed_get_largest_enclosing_register(dst) !=
            xed_get_largest_enclosing_register(byte_reg)) {
        return false;
    }

    return !branch_target_in(branch_targets, movzx_offset,
        movzx_offset + xed_decoded_inst_get_length(movzx_out));
}

// Multi-instruction peephole (BMI1): NOT feeding a register AND of the same
// destination,
//
//   not eax ; and eax, ecx   ->   andn eax, eax, ecx
//
// ANDN computes ~src1 & src2 in one instruction, reading src1's original
// value, so the pair collapses exactly: both forms write only the
// destination, and a 32-bit write zero-extends either way. The flag delta is
// Multi-instruction peephole. SETcc writes 0 or 1, so exclusive-oring it with
// 1 inverts a boolean the complementary condition code produces outright:
//
//   setz al ; xor al, 1  ->  setnz al
//
// The XOR disappears. Every condition code has a complement, so the rewrite
// always exists and the check need not enumerate them; the finding is
// reported at the SETcc, where the replacement lands.
//
// Soundness. SETcc writes no flags and the XOR writes all the arithmetic ones,
// so dropping it leaves whatever the compare feeding the SETcc set, and the
// finding is gated on those being dead past the pair. The destination must be
// the same byte register in both, matched exactly: `setz al ; xor eax, 1`
// inverts the same bit but writes eax, zero-extending into bits 63:8 where
// setnz al leaves them alone, and proving those dead is a separate question
// from the one this check answers. Memory destinations are excluded for the
// same reason the pair is required to be adjacent -- see below.
//
// Adjacency. Unlike the other window peepholes here this one does not scan:
// the pair is a single emitted idiom, and a gap could neither read the
// destination (it would observe the value before inversion, which the rewrite
// inverts earlier) nor write it, which leaves almost nothing a gap could be.
// The measured population is adjacent.
static bool setcc_xor_one_invertible(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t xor_offset,
                                     const xed_decoded_inst_t *setcc,
                                     xed_decoded_inst_t *xor_out)
{
    if (xed_decoded_inst_get_category(setcc) != XED_CATEGORY_SETCC ||
        xed_decoded_inst_number_of_memory_operands(setcc) != 0) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(setcc, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(dest) != 8) {
        return false;
    }

    if (xor_offset >= len) {
        return false;
    }
    decode_init(xor_out);
    if (xed_decode(xor_out, inst + xor_offset, len - xor_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_get_iclass(xor_out) != XED_ICLASS_XOR ||
        xed_decoded_inst_number_of_memory_operands(xor_out) != 0 ||
        xed_decoded_inst_get_operand_width(xor_out) != 8 ||
        xed_decoded_inst_get_reg(xor_out, XED_OPERAND_REG0) != dest) {
        return false;
    }
    if (xed_decoded_inst_get_immediate_width_bits(xor_out) == 0 ||
        xed_decoded_inst_get_unsigned_immediate(xor_out) != 1) {
        return false;
    }

    // An incoming direct edge onto the XOR reaches it without the SETcc, so it
    // would invert whatever else arrived in the register.
    size_t after = xor_offset + xed_decoded_inst_get_length(xor_out);
    if (branch_target_in(branch_targets, xor_offset, after)) {
        return false;
    }
    return !flags_live_after(inst, len, after, FLAG_ARITH);
}

// PF alone -- both clear CF/OF and set SF/ZF from the same result, but AND
// defines PF where ANDN leaves it undefined -- so the fold is suppressed
// while PF may be read downstream (AF is untracked, and both leave it
// undefined anyway).
//
// Not matched:
//   * immediate masks (and eax, 0xf): ANDN has no immediate form, so the
//     mask would need its own register and instruction -- no fold;
//   * a different AND destination (not ecx ; and ebx, ecx): the original
//     leaves ~ecx behind, which the fold would not compute, and proving that
//     value dead needs register liveness this tool does not track;
//   * a same-register source (not eax ; and eax, eax): andn eax, eax, eax
//     computes ~x & x = 0 where the pair computes ~x;
//   * memory operands on either side, and 8/16-bit widths (ANDN is 32/64
//     only). The exact REG0 match also forces equal operand widths.
//
// `not_insn` is the already-decoded instruction ending at `and_offset`; the
// caller reports at the NOT, where the pair collapses to the single ANDN. A
// direct branch onto the AND reaches it without the NOT, so the fold is
// suppressed then, as in every window peephole here.
static bool not_and_foldable_to_andn(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t and_offset,
                                     const xed_decoded_inst_t *not_insn)
{
    if (xed_decoded_inst_get_iclass(not_insn) != XED_ICLASS_NOT ||
        xed_decoded_inst_number_of_memory_operands(not_insn) > 0) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(not_insn);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(not_insn, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }

    if (and_offset >= len) {
        return false;
    }
    xed_decoded_inst_t and_insn;
    decode_init(&and_insn);
    if (xed_decode(&and_insn, inst + and_offset, len - and_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&and_insn) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(&and_insn) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(&and_insn) != 0 ||
        xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG0) != dst) {
        return false;
    }
    xed_reg_enum_t src = xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG1);
    if (xed_reg_class(src) != XED_REG_CLASS_GPR || src == dst) {
        return false;
    }

    size_t after_and = and_offset + xed_decoded_inst_get_length(&and_insn);
    if (flags_live_after(inst, len, after_and, FLAG_PF)) {
        return false;
    }
    return !branch_target_in(branch_targets, and_offset, after_and);
}

// Multi-instruction peephole (BMI1): the clear-lowest-set-bit idiom spelled
// out as a decrement-and-mask,
//
//   lea edx, [rax-1] ; and edx, eax   ->   blsr edx, eax
//
// BLSR computes src & (src-1) in one instruction. The fold is exact for
// value: both forms write only the destination, and the 32-bit-destination /
// 64-bit-base mix is safe because the truncated decrement equals the 32-bit
// decrement (trunc32(rax-1) == (eax-1) mod 2^32). The flag deltas are CF --
// AND clears it, BLSR sets it to (source == 0) -- and PF, which AND defines
// and BLSR leaves undefined; SF/ZF come from the same result value in both,
// and OF is cleared by both. So the fold is suppressed while CF or PF may be
// read downstream.
//
// Not matched:
//   * any other displacement, or an index register: the address is not
//     src-1;
//   * a non-64-bit base: RIP-relative is not a register decrement, and a
//     67-prefixed 32-bit base under a 64-bit destination would zero-extend
//     where BLSR's 64-bit decrement does not;
//   * an AND whose destination is the LEA's base (lea rax's decrement
//     already destroyed the source) or whose destination is not the LEA's
//     (the original leaves rX-1 behind, which the fold would not compute);
//   * memory or immediate AND forms, and 8/16-bit widths (BLSR is 32/64
//     only; the exact REG0 match pins the AND to the LEA's width).
//
// `lea` is the already-decoded instruction ending at `and_offset`; the
// caller reports at the LEA, where the pair collapses to the single BLSR. A
// direct branch onto the AND suppresses, as in every window peephole here.
static bool lea_and_foldable_to_blsr(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t and_offset,
                                     const xed_decoded_inst_t *lea)
{
    if (xed_decoded_inst_get_iclass(lea) != XED_ICLASS_LEA) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(lea);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(lea, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    // The decremented register: a 64-bit GPR base (rejects RIP-relative and
    // 67-prefixed 32-bit bases), no index, displacement exactly -1.
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(lea, 0);
    if (xed_reg_class(base) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(base) != 64 ||
        xed_decoded_inst_get_index_reg(lea, 0) != XED_REG_INVALID ||
        xed_decoded_inst_get_memory_displacement(lea, 0) != -1) {
        return false;
    }
    if (xed_get_largest_enclosing_register(dst) == base) {
        return false;   // the LEA already destroyed the AND's source
    }

    if (and_offset >= len) {
        return false;
    }
    xed_decoded_inst_t and_insn;
    decode_init(&and_insn);
    if (xed_decode(&and_insn, inst + and_offset, len - and_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&and_insn) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(&and_insn) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(&and_insn) != 0 ||
        xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG0) != dst) {
        return false;
    }
    xed_reg_enum_t src = xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG1);
    if (xed_reg_class(src) != XED_REG_CLASS_GPR ||
        xed_get_largest_enclosing_register(src) != base) {
        return false;
    }

    size_t after_and = and_offset + xed_decoded_inst_get_length(&and_insn);
    if (flags_live_after(inst, len, after_and, FLAG_CF | FLAG_PF)) {
        return false;
    }
    return !branch_target_in(branch_targets, and_offset, after_and);
}

// Multi-instruction peephole (BMI1): the mask-through-lowest-set-bit idiom
// spelled out as a decrement-and-difference,
//
//   lea edx, [rax-1] ; xor edx, eax   ->   blsmsk edx, eax
//
// BLSMSK computes src ^ (src-1) in one instruction: BLSR's idiom with the
// AND swapped for an XOR, so the head-side rules are lea_and_foldable_to_
// blsr's verbatim (displacement exactly -1, no index, 64-bit non-RIP base,
// destination distinct from the base -- the truncated-decrement argument
// for the 32-bit-destination / 64-bit-base mix carries over unchanged). The
// flag deltas are also BLSR's: CF -- XOR clears it, BLSMSK sets it to
// (source == 0) -- and PF, which XOR defines and BLSMSK leaves undefined.
// SF comes from the same result in both, OF is cleared by both, and ZF
// agrees for free: XOR computes it from the result and BLSMSK hardwires it
// to 0, but src ^ (src-1) is never zero (a zero source yields all-ones, any
// other contains its lowest set bit). So the fold is suppressed while CF or
// PF may be read downstream.
//
// `lea` is the already-decoded instruction ending at `xor_offset`; the
// caller reports at the LEA, where the pair collapses to the single BLSMSK.
// A direct branch onto the XOR suppresses, as in every window peephole
// here.
static bool lea_xor_foldable_to_blsmsk(const uint8_t *inst, size_t len,
                                       const uint8_t *branch_targets,
                                       size_t xor_offset,
                                       const xed_decoded_inst_t *lea)
{
    if (xed_decoded_inst_get_iclass(lea) != XED_ICLASS_LEA) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(lea);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(lea, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    // The decremented register: a 64-bit GPR base (rejects RIP-relative and
    // 67-prefixed 32-bit bases), no index, displacement exactly -1.
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(lea, 0);
    if (xed_reg_class(base) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(base) != 64 ||
        xed_decoded_inst_get_index_reg(lea, 0) != XED_REG_INVALID ||
        xed_decoded_inst_get_memory_displacement(lea, 0) != -1) {
        return false;
    }
    if (xed_get_largest_enclosing_register(dst) == base) {
        return false;   // the LEA already destroyed the XOR's source
    }

    if (xor_offset >= len) {
        return false;
    }
    xed_decoded_inst_t xor_insn;
    decode_init(&xor_insn);
    if (xed_decode(&xor_insn, inst + xor_offset, len - xor_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&xor_insn) != XED_ICLASS_XOR ||
        xed_decoded_inst_number_of_memory_operands(&xor_insn) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(&xor_insn) != 0 ||
        xed_decoded_inst_get_reg(&xor_insn, XED_OPERAND_REG0) != dst) {
        return false;
    }
    xed_reg_enum_t src = xed_decoded_inst_get_reg(&xor_insn, XED_OPERAND_REG1);
    if (xed_reg_class(src) != XED_REG_CLASS_GPR ||
        xed_get_largest_enclosing_register(src) != base) {
        return false;
    }

    size_t after_xor = xor_offset + xed_decoded_inst_get_length(&xor_insn);
    if (flags_live_after(inst, len, after_xor, FLAG_CF | FLAG_PF)) {
        return false;
    }
    return !branch_target_in(branch_targets, xor_offset, after_xor);
}

// Multi-instruction peephole (BMI1, three instructions): the
// isolate-lowest-set-bit idiom, which needs a copy in baseline code because
// x and -x must coexist,
//
//   mov ecx, edi ; neg ecx ; and ecx, edi   ->   blsi ecx, edi
//
// BLSI computes src & -src in one instruction, so the whole triple -- copy
// included -- collapses. The fold is exact for value: both forms write only
// the destination, with the identical result, the source register is
// preserved by both, and a 32-bit write zero-extends in all four
// instructions. The NEG's intermediate flags are unobservable: nothing sits
// between it and the AND, which rewrites every tracked flag (AF is
// untracked; NEG defines it where AND leaves it undefined). The final flag
// deltas are the family's usual pair: CF -- AND clears it, BLSI sets it to
// (source != 0) -- and PF, which AND defines and BLSI leaves undefined;
// SF/ZF come from the same result in both, and OF is cleared by both. So
// the fold is suppressed while CF or PF may be read downstream.
//
// Not matched:
//   * a copy aliasing its source (mov ecx, ecx): the NEG then destroys the
//     original, and the AND computes -x & -x = -x, not x & -x;
//   * an AND whose destination is the source register (and edi, ecx): the
//     original leaves -x behind in the copy, which the fold would not
//     compute, and proving that value dead needs register liveness this
//     tool does not track;
//   * memory or immediate forms in any slot, and 8/16-bit widths (BLSI is
//     32/64 only). The exact REG0/REG1 matches pin all three instructions
//     to one width and one register pair.
//
// `mov` is the already-decoded instruction ending at `neg_offset`; the
// caller reports at the MOV, where the triple collapses to the single
// BLSI. A direct branch onto the NEG or the AND reaches a partial idiom,
// so the fold is suppressed then, as in every window peephole here.
static bool mov_neg_and_foldable_to_blsi(const uint8_t *inst, size_t len,
                                         const uint8_t *branch_targets,
                                         size_t neg_offset,
                                         const xed_decoded_inst_t *mov)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(mov) != 0) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    xed_reg_enum_t src = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG1);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR ||
        xed_reg_class(src) != XED_REG_CLASS_GPR || src == dst) {
        return false;
    }

    // neg of the copy.
    if (neg_offset >= len) {
        return false;
    }
    xed_decoded_inst_t neg;
    decode_init(&neg);
    if (xed_decode(&neg, inst + neg_offset, len - neg_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&neg) != XED_ICLASS_NEG ||
        xed_decoded_inst_number_of_memory_operands(&neg) > 0 ||
        xed_decoded_inst_get_reg(&neg, XED_OPERAND_REG0) != dst) {
        return false;
    }

    // and of the negated copy with the preserved source.
    size_t and_offset = neg_offset + xed_decoded_inst_get_length(&neg);
    if (and_offset >= len) {
        return false;
    }
    xed_decoded_inst_t and_insn;
    decode_init(&and_insn);
    if (xed_decode(&and_insn, inst + and_offset, len - and_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&and_insn) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(&and_insn) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(&and_insn) != 0 ||
        xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG0) != dst ||
        xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG1) != src) {
        return false;
    }

    size_t after_and = and_offset + xed_decoded_inst_get_length(&and_insn);
    if (flags_live_after(inst, len, after_and, FLAG_CF | FLAG_PF)) {
        return false;
    }
    return !branch_target_in(branch_targets, neg_offset, after_and);
}

// Advisory multi-instruction peephole (BMI2, four instructions): the
// keep-the-low-n-bits idiom spelled out through a shifted all-ones mask,
//
//   mov ecx, -1 ; shlx ecx, ecx, edx ; not ecx ; and ecx, esi
//                                            ->   bzhi ecx, esi, edx
//   mov eax, -1 ; shl eax, cl ; not eax ; and eax, esi
//                                            ->   bzhi eax, esi, ecx
//
// BZHI clears every bit of the source from the index upward, which is
// x & ((1 << n) - 1) in one instruction where the spelled-out form takes
// four. It is advice rather than a rewrite because the two count
// differently: SHL and SHLX reduce the count mod the operand width, while
// BZHI reads bits 7:0 of the index and keeps the whole source once that is
// the width or more. The forms agree exactly when the count is below the
// width, and nothing in a peephole window can show that -- it is a range
// fact about the program. A compiler that knows it (C, where the shift
// would be undefined otherwise) emits BZHI already; a JIT for a language
// whose shifts are defined mod the width (wasm, JavaScript) needs a
// range-checked or explicitly masked count, so this is where it shows.
// Under the assumption the final flags differ only in PF -- both clear OF
// and set SF/ZF from the result, BZHI's CF is clear for an in-range index
// as AND's is, and BZHI leaves PF undefined -- so the advice is withheld
// while PF may be read downstream.
//
// Matched: the all-ones MOV at the operand width (B8+r imm32, C7 /0 with
// a sign-extended -1, or MOVABS), a 32/64-bit register SHL by CL or SHLX
// shifting that same register, NOT of it, and AND of it with a register.
// Not matched:
//   * SHLX from a different all-ones register (mov ebx, -1 ; shlx ecx,
//     ebx, edx): the fold would drop the MOV, and proving EBX dead needs
//     register liveness this tool does not track;
//   * a count in the mask register itself (shlx ecx, ecx, ecx): the count
//     is then the -1 the MOV wrote, not a value BZHI could read;
//   * an AND with the mask register (and ecx, ecx) or an immediate, and
//     memory operands anywhere: no single BZHI computes them;
//   * 8/16-bit widths (BZHI is 32/64 only). The exact REG0 matches pin all
//     four instructions to one register and width.
//
// `mov` is the already-decoded instruction ending at `shift_offset`; the
// caller reports at the MOV, where the BZHI lands, and receives the NOT's
// offset in `not_offset_out` so the ANDN fold that the same window contains
// is not reported beside the advice that subsumes it. A direct branch onto
// any of the last three instructions reaches a partial idiom and suppresses
// the advice.
static bool mov_shl_not_and_foldable_to_bzhi(const uint8_t *inst, size_t len,
                                             const uint8_t *branch_targets,
                                             size_t shift_offset,
                                             const xed_decoded_inst_t *mov,
                                             size_t *not_offset_out)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(mov) == 0) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);
    if (width != 32 && width != 64) {
        return false;
    }
    uint64_t opmask = (width == 64) ? UINT64_MAX : UINT32_MAX;
    if (((uint64_t) xed_decoded_inst_get_signed_immediate(mov) & opmask) !=
            opmask) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t dst_full = xed_get_largest_enclosing_register(dst);

    if (shift_offset >= len) {
        return false;
    }
    xed_decoded_inst_t shift;
    decode_init(&shift);
    if (xed_decode(&shift, inst + shift_offset, len - shift_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_number_of_memory_operands(&shift) > 0 ||
        xed_decoded_inst_get_reg(&shift, XED_OPERAND_REG0) != dst) {
        return false;
    }
    xed_reg_enum_t count;
    switch (xed_decoded_inst_get_iclass(&shift)) {
    case XED_ICLASS_SHL:
        count = xed_decoded_inst_get_reg(&shift, XED_OPERAND_REG1);
        if (count != XED_REG_CL) {
            return false;
        }
        break;
    case XED_ICLASS_SHLX:
        if (xed_decoded_inst_get_reg(&shift, XED_OPERAND_REG1) != dst) {
            return false;
        }
        count = xed_decoded_inst_get_reg(&shift, XED_OPERAND_REG2);
        break;
    default:
        return false;
    }
    if (xed_reg_class(count) != XED_REG_CLASS_GPR ||
        xed_get_largest_enclosing_register(count) == dst_full) {
        return false;
    }

    size_t not_offset = shift_offset + xed_decoded_inst_get_length(&shift);
    if (not_offset >= len) {
        return false;
    }
    xed_decoded_inst_t not_insn;
    decode_init(&not_insn);
    if (xed_decode(&not_insn, inst + not_offset, len - not_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&not_insn) != XED_ICLASS_NOT ||
        xed_decoded_inst_number_of_memory_operands(&not_insn) > 0 ||
        xed_decoded_inst_get_reg(&not_insn, XED_OPERAND_REG0) != dst) {
        return false;
    }

    size_t and_offset = not_offset + xed_decoded_inst_get_length(&not_insn);
    if (and_offset >= len) {
        return false;
    }
    xed_decoded_inst_t and_insn;
    decode_init(&and_insn);
    if (xed_decode(&and_insn, inst + and_offset, len - and_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&and_insn) != XED_ICLASS_AND ||
        xed_decoded_inst_number_of_memory_operands(&and_insn) > 0 ||
        xed_decoded_inst_get_immediate_width_bits(&and_insn) != 0 ||
        xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG0) != dst) {
        return false;
    }
    xed_reg_enum_t src = xed_decoded_inst_get_reg(&and_insn, XED_OPERAND_REG1);
    if (xed_reg_class(src) != XED_REG_CLASS_GPR || src == dst) {
        return false;
    }

    size_t after_and = and_offset + xed_decoded_inst_get_length(&and_insn);
    if (flags_live_after(inst, len, after_and, FLAG_PF) ||
        branch_target_in(branch_targets, shift_offset, after_and)) {
        return false;
    }
    *not_offset_out = not_offset;
    return true;
}

// The ADD/SUB/INC/DEC division of labor with mov_add_foldable_to_lea,
// seen from that fold's side: it claims a register-headed pair only
// while every flag the op writes is dead after it (lea writes none), so
// this fold takes the exact complement -- the same walk saying LIVE,
// where the NDD form, flag-identical to the legacy op, is the only
// rewrite -- and exactly one of the two claims any pair. A zero
// immediate degenerates the pair (redundant ADD/SUB zero's finding);
// neither fold claims it, matching the LEA fold's own rejection.
static bool apx_ndd_lea_complement(const uint8_t *inst, size_t len,
                                   size_t after,
                                   const xed_decoded_inst_t *op,
                                   uint32_t divergent)
{
    if (xed_decoded_inst_get_immediate_width_bits(op) != 0 &&
        xed_decoded_inst_get_signed_immediate(op) == 0) {
        return false;
    }
    return flags_live_after(inst, len, after, divergent);
}

// The consumer side of the APX NDD fold: does the op at [`after` -
// its length, `after`) destructively consume the copy sitting in `dst`
// (family `dst_enc`; the mov's width `width`) in a shape whose EVEX NDD
// promotion is exact? `load_head` selects the mov rY, [mem] variant,
// whose division of labor differs: ADD, SUB, INC, and DEC belong here
// unconditionally (the LEA fold's head is register-to-register), and the
// op itself may not touch memory -- the head's load is the one memory
// operand an NDD form encodes. The matched-op inventory and every
// rejection are mov_op_foldable_to_apx_ndd's story below; factored out
// so the window scan can try each slot in turn.
static bool apx_ndd_op_consumes_copy(const uint8_t *inst, size_t len,
                                     size_t after,
                                     const xed_decoded_inst_t *op,
                                     xed_reg_enum_t dst,
                                     xed_reg_enum_t dst_enc,
                                     unsigned width, bool load_head)
{
    if (xed_decoded_inst_get_reg(op, XED_OPERAND_REG0) != dst) {
        return false;
    }
    if (load_head && xed_decoded_inst_number_of_memory_operands(op) > 0) {
        return false;
    }

    bool unary = false;
    bool shift = false;
    switch (xed_decoded_inst_get_iclass(op)) {
    case XED_ICLASS_ADD:
        // Register and immediate adds are lea dest, [srcA + addend]:
        // mov_add_foldable_to_lea's finding, needing no extension --
        // while the arithmetic flags die. While they live that fold is
        // suppressed and this one takes the complement. Memory sources,
        // which lea cannot load, and load heads, which its head cannot
        // see, are this fold's at any liveness.
        if (!load_head &&
            xed_decoded_inst_number_of_memory_operands(op) == 0 &&
            !apx_ndd_lea_complement(inst, len, after, op, FLAG_ARITH)) {
            return false;
        }
        break;
    case XED_ICLASS_SUB:
        // sub dest, imm is likewise lea dest, [srcA - imm], under the
        // same complement.
        if (!load_head &&
            xed_decoded_inst_get_immediate_width_bits(op) != 0 &&
            xed_decoded_inst_number_of_memory_operands(op) == 0 &&
            !apx_ndd_lea_complement(inst, len, after, op, FLAG_ARITH)) {
            return false;
        }
        break;
    case XED_ICLASS_INC:
    case XED_ICLASS_DEC:
        // The LEA fold's implied +/-1 forms, which -- like lea -- leave
        // CF untouched, so only the flags they do write divide the labor.
        if (!load_head &&
            !apx_ndd_lea_complement(inst, len, after, op,
                                    FLAG_ARITH & ~FLAG_CF)) {
            return false;
        }
        unary = true;
        break;
    case XED_ICLASS_AND:
    case XED_ICLASS_OR:
    case XED_ICLASS_XOR:
    case XED_ICLASS_ADC:
    case XED_ICLASS_SBB:
        break;
    // CMOVcc after the copy is a select -- rY = cc ? rZ : rX -- and the
    // NDD promotion is exactly a select: the reg-field operand carries
    // the untaken value, the rm or memory operand the taken one, and the
    // destination is written either way (the 32-bit forms zero-extend on
    // a false condition in both shapes, per the SDM). The condition
    // flags are read, never written, and the mov is flag-transparent, so
    // both shapes read the same flags -- even across a flag-writing
    // window gap, which both shapes read identically. Behind a load head
    // the loaded value is the untaken default, which the memory operand's
    // rm slot cannot carry -- but the inverse condition code swaps the
    // roles, and every cc has one, so the fold stands there too. A
    // memory-source cmov loads unconditionally in the legacy and the
    // promoted form alike (conditional faulting is CFCMOV, a different
    // instruction), so the access moves exactly as any other memory
    // source here.
    case XED_ICLASS_CMOVB:
    case XED_ICLASS_CMOVBE:
    case XED_ICLASS_CMOVL:
    case XED_ICLASS_CMOVLE:
    case XED_ICLASS_CMOVNB:
    case XED_ICLASS_CMOVNBE:
    case XED_ICLASS_CMOVNL:
    case XED_ICLASS_CMOVNLE:
    case XED_ICLASS_CMOVNO:
    case XED_ICLASS_CMOVNP:
    case XED_ICLASS_CMOVNS:
    case XED_ICLASS_CMOVNZ:
    case XED_ICLASS_CMOVO:
    case XED_ICLASS_CMOVP:
    case XED_ICLASS_CMOVS:
    case XED_ICLASS_CMOVZ:
        break;
    case XED_ICLASS_IMUL:
        if (xed_decoded_inst_get_iform_enum(op) != XED_IFORM_IMUL_GPRv_GPRv &&
            xed_decoded_inst_get_iform_enum(op) != XED_IFORM_IMUL_GPRv_MEMv) {
            return false;
        }
        break;
    case XED_ICLASS_NEG:
    case XED_ICLASS_NOT:
        unary = true;
        break;
    case XED_ICLASS_SHL:
    case XED_ICLASS_SHR:
    case XED_ICLASS_SAR:
    case XED_ICLASS_ROL:
    case XED_ICLASS_ROR:
        shift = true;
        break;
    default:
        return false;
    }

    if (shift) {
        if (xed_decoded_inst_get_reg(op, XED_OPERAND_REG1) == XED_REG_CL ||
            xed_decoded_inst_get_immediate_width_bits(op) == 0) {
            return false;
        }
        uint64_t count = xed_decoded_inst_get_unsigned_immediate(op);
        if ((count & (width == 64 ? 63 : 31)) == 0) {
            return false;
        }
    } else if (!unary) {
        // A register source must not alias the destination: the folded op
        // would read its stale pre-copy value. (The immediate and memory
        // forms carry RFLAGS in REG1.) The mov's own source may recur --
        // it holds the same value in both shapes.
        xed_reg_enum_t op_src = xed_decoded_inst_get_reg(op,
            XED_OPERAND_REG1);
        if (xed_reg_class(op_src) == XED_REG_CLASS_GPR &&
            xed_get_largest_enclosing_register(op_src) == dst_enc) {
            return false;
        }
    }

    if (xed_decoded_inst_number_of_memory_operands(op) > 0) {
        // A pure load: the write-back forms put their register source in
        // the REG0 slot, so this is what rejects them.
        if (!xed_decoded_inst_mem_read(op, 0) ||
            xed_decoded_inst_mem_written(op, 0)) {
            return false;
        }
        // The address is computed after the mov in the original but with
        // no copy in the folded form, so it must not read the destination.
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(op, 0);
        if (base != XED_REG_INVALID && base != XED_REG_RIP &&
            (xed_reg_class(base) != XED_REG_CLASS_GPR ||
             xed_get_register_width_bits64(base) != 64 ||
             xed_get_largest_enclosing_register(base) == dst_enc)) {
            return false;
        }
        xed_reg_enum_t index = xed_decoded_inst_get_index_reg(op, 0);
        if (index != XED_REG_INVALID &&
            (xed_reg_class(index) != XED_REG_CLASS_GPR ||
             xed_get_register_width_bits64(index) != 64 ||
             xed_get_largest_enclosing_register(index) == dst_enc)) {
            return false;
        }
    }

    return true;
}

// Multi-instruction peephole (APX): a destructive ALU op consuming a fresh
// copy,
//
//   mov ecx, edi ; sub ecx, esi     ->   sub ecx, edi, esi (EVEX NDD)
//   mov rax, [rbx] ; sub rax, rdi   ->   sub rax, [rbx], rdi
//
// APX promotes the legacy ALU group to EVEX forms with a new data
// destination: the op reads its sources and writes the copy's register
// directly, so the mov -- which exists only because the legacy form
// destroys its first source -- disappears. The copy may equally be a
// plain load: the promoted forms take one memory source in either
// operand order, so the load folds into the op the same way. That shape
// is where the population lives -- a loaded value on the left of a
// non-commutative op (rY = [mem] - rZ) has no legacy single-instruction
// form, which is why compilers emit the pair. The fold is exact with no
// liveness gate at all: each matched op's NDD form sets every flag exactly
// as its legacy twin does on the same source values (XED's APX tables
// carry identical flag records, form for form), and only the destination
// is written, with the identical result -- a 32-bit write zero-extends in
// both shapes. The one flag delta in the family is SBB's AF, which the
// legacy form defines and the NDD record leaves undefined: this tool does
// not track AF (64-bit user code cannot branch on it), and the LEA fold
// above already accepts the same drop.
//
// Matched: SUB, AND, OR, XOR, ADC, SBB, and two-operand IMUL with a
// register, immediate, or memory-load source; CMOVcc, whose promotion is
// a true select of the copy against the moved value (see the switch
// below); NEG and NOT; and
// SHL/SHR/SAR/ROL/ROR by an immediate whose masked count is nonzero --
// the SDM leaves a count-0 shift writing nothing, where the copy's value
// would survive in the original, so only a provably nonzero count keeps
// the two shapes equal (the D1 by-one forms decode as an immediate 1 and
// qualify; a zero immediate is check_shift_rotate_zero's finding anyway).
//
// Not matched:
//   * pairs LEA claims -- register and immediate ADD, immediate SUB, and
//     INC/DEC behind a register head, while every flag the op writes is
//     dead after it: mov_add_foldable_to_lea's finding, which needs no
//     extension. While those flags live, lea (which writes none) cannot
//     fold and the NDD form -- flag-identical to the legacy op -- is the
//     only rewrite, so this fold takes the exact complement of that
//     check's gate: exactly one of the two claims any pair (see
//     apx_ndd_lea_complement). Memory-source ADD, which lea cannot load,
//     and every op behind a load head (the LEA fold's head is
//     register-to-register) are this fold's at any liveness;
//   * a load head that is not a pure modrm load: the moffs absolute
//     forms have no EVEX re-encoding, and a store or read-modify-write
//     mov is not a copy. Its address may use the destination itself --
//     mov rax, [rax] reads the pre-load value in both shapes -- and an
//     op behind a load head may not carry a second memory operand,
//     which no NDD form encodes;
//   * CL-count shifts: under -m bmi2 they are the missing SHLX finding,
//     whose flagless forms are the stronger rewrite, and a runtime count
//     of 0 reaches the SDM carve-out above, where the NDD form's write
//     behavior is not something this tool has verified;
//   * an op source aliasing the destination (sub ecx, ecx after the
//     copy), or a memory source addressed through it (sub rcx, [rcx]):
//     the folded op would read the stale pre-copy value;
//   * memory destinations (and [rax], rcx -- whose register source XED
//     reports in the REG0 slot, so the write-back rejection is what stops
//     it), the one-operand widening IMUL (imul rbx fills rdx:rax and also
//     parks its operand in REG0, but consumes rax, not the copy -- the
//     iform check is what stops it), non-64-bit address registers
//     (67-prefixed, kept out conservatively as in the BLSR family), and
//     8/16-bit widths, as everywhere in this family.
//
// A register-headed consumer need not be adjacent: the search looks
// through up to APX_NDD_WINDOW - 2 intervening instructions (six at the
// default), each of which must prove itself independent of the fold --
// see apx_ndd_gap_independent. The first instruction that fails
// independence must be the consumer or there is no fold, which preserves
// every rejection above at a distance: a consumer shape that fails its
// own guards (shl rY, 0, a CL-count shift, sub rY, rY) reads or writes
// the copy and so stops the scan. Load-headed pairs are the exception:
// they must be adjacent. The fold moves the load -- and any fault it
// takes -- to the op's position, which with nothing between changes no
// value and no ordering, but across a gap would reorder the access and
// its fault against the gap's effects, where deleting a register copy
// moves nothing observable.
//
// `mov` is the already-decoded instruction ending at `op_offset`; the
// caller reports at the MOV, whose removal the finding suggests. A direct
// branch onto any looked-through instruction or onto the op reaches code
// that expects the copy done, so the fold is suppressed then, as in every
// window peephole here.
static bool mov_op_foldable_to_apx_ndd(const uint8_t *inst, size_t len,
                                       const uint8_t *branch_targets,
                                       size_t op_offset,
                                       const xed_decoded_inst_t *mov,
                                       struct partners *with)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_get_immediate_width_bits(mov) != 0) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t dst_enc = xed_get_largest_enclosing_register(dst);
    xed_reg_enum_t src_enc = XED_REG_INVALID;
    bool load_head = xed_decoded_inst_number_of_memory_operands(mov) > 0;
    if (load_head) {
        // A pure modrm load (cf. mov_bswap_foldable_to_movbe): the moffs
        // absolute forms have no EVEX re-encoding, and a store or
        // read-modify-write head is not a copy. The address may use the
        // destination itself -- both shapes compute it before any write
        // -- but 32-bit (67-prefixed) address registers are kept out
        // conservatively, as on the consumer side.
        if (xed_decoded_inst_number_of_memory_operands(mov) != 1 ||
            !xed_decoded_inst_mem_read(mov, 0) ||
            xed_decoded_inst_mem_written(mov, 0) ||
            !xed_operand_values_has_modrm_byte(
                xed_decoded_inst_operands_const(mov))) {
            return false;
        }
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(mov, 0);
        if (base != XED_REG_INVALID && base != XED_REG_RIP &&
            (xed_reg_class(base) != XED_REG_CLASS_GPR ||
             xed_get_register_width_bits64(base) != 64)) {
            return false;
        }
        xed_reg_enum_t index = xed_decoded_inst_get_index_reg(mov, 0);
        if (index != XED_REG_INVALID &&
            (xed_reg_class(index) != XED_REG_CLASS_GPR ||
             xed_get_register_width_bits64(index) != 64)) {
            return false;
        }
    } else {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG1);
        if (xed_reg_class(src) != XED_REG_CLASS_GPR || src == dst) {
            return false;
        }
        src_enc = xed_get_largest_enclosing_register(src);
    }

    // Scan forward: each slot is either the consumer or a provably
    // independent instruction to look through, up to the window bound --
    // one slot only for a load head, whose access must not move across a
    // gap. The consumer test's exact REG0 match pins the op's width to
    // the mov's and rejects the memory-destination and shift/unary
    // memory forms, whose REG0 is not the destination register.
    int slots = load_head ? 1 : APX_NDD_WINDOW - 1;
    size_t cur = op_offset;
    for (int slot = 0; slot < slots; ++slot) {
        if (cur >= len) {
            return false;
        }
        xed_decoded_inst_t op;
        decode_init(&op);
        if (xed_decode(&op, inst + cur, len - cur) != XED_ERROR_NONE) {
            return false;
        }
        size_t after = cur + xed_decoded_inst_get_length(&op);
        if (apx_ndd_op_consumes_copy(inst, len, after, &op, dst, dst_enc,
                                     width, load_head)) {
            partners_add(with, cur);
            return !branch_target_in(branch_targets, op_offset, after);
        }
        if (!apx_ndd_gap_independent(&op, dst_enc, src_enc)) {
            return false;
        }
        cur = after;
    }
    return false;
}

// Multi-instruction peephole (MOVBE): a load immediately byte-swapped in
// place,
//
//   mov eax, [rsi] ; bswap eax   ->   movbe eax, [rsi]
//
// MOVBE performs the byte-swapping load in one instruction. The fold needs
// no gate at all: none of the three instructions writes any flag, only the
// destination register is written -- with the identical byte-reversed value
// -- and the memory operand is untouched. An address that uses the
// destination (mov rax, [rax]) reads the pre-load value in both forms, and
// a 32-bit write zero-extends in both.
//
// Not matched:
//   * the store direction (bswap rX ; mov [mem], rX): movbe [mem], rX would
//     leave rX un-swapped where the original leaves it swapped, and proving
//     the swapped value dead needs register liveness this tool does not
//     track;
//   * the moffs absolute forms (A1: mov eax, [abs64]), rejected by the
//     modrm requirement -- MOVBE is modrm-only (0F 38 F0), so a 64-bit
//     absolute address has no MOVBE encoding (and the 67-prefixed moffs
//     variant, though encodable via SIB, is the one shape where the fold
//     would grow the code);
//   * 8- and 16-bit widths: MOVBE has no 8-bit form and BSWAP of a 16-bit
//     register is SDM-undefined, so neither side of a narrow pair arises.
// Every modrm addressing mode the load can carry -- RIP-relative, SIB,
// disp32-absolute, segment overrides, r8-r15 -- MOVBE encodes identically.
//
// Multi-instruction peephole, only under -m bmi2. One-operand MUL is pinned to
// fixed registers -- it multiplies RAX by its operand and writes the product to
// RDX:RAX -- so a widening multiply that wants only the high half spends a
// second instruction moving it out. MULX has no such pinning: it takes one
// multiplicand implicitly from RDX, the other from any r/m, names both halves
// of the product itself, and writes no flags at all. The pair collapses:
//
//   mul rdx ; mov rax, rdx   ->   mulx rax, rdx, rax
//
// Reading the rewrite: RDX and RAX are the multiplicands either way, the high
// half goes to RAX (where the MOV was putting it), and the low half -- which
// the MOV proved dead by overwriting it unread -- is dumped into RDX, whose own
// value the fold must therefore prove dead too. Six bytes and two instructions
// become five bytes and one, with the flag write gone.
//
// The operand condition is what bounds this check, and it is not the shape's.
// MULX's implicit multiplicand is RDX where MUL's is RAX, so the fold needs RDX
// to hold a multiplicand ALREADY -- that is, the instruction must literally be
// `mul rdx`. A `mul rcx` would need a `mov rdx, rcx` in front and end up back at
// two instructions. Across the corpus that condition cuts the one-operand MUL
// population from 415 to 101 sites, the same distance between a shape and a
// rewrite the rest of TODO.md documents.
//
// Three more conditions:
//
//   * the consumer must be exactly `mov rax, rdx` at the MUL's width. That both
//     proves the low half dead (RAX overwritten unread) and names where the
//     high half wants to be;
//   * RDX must be dead after the pair. MULX has no discard encoding for the low
//     half -- it must name a register -- and RDX is the only one available
//     without register allocation, since the original left the high half there
//     and the MOV has just copied it away;
//   * every arithmetic flag must be dead. MUL defines CF and OF (set when the
//     high half is nonzero) and leaves SF/ZF/PF undefined; MULX writes none. The
//     corpus's `mul r64 ; setcc` sites are exactly the population that reads
//     them.
//
// IMUL never qualifies: MULX is unsigned-only, and there is no signed spelling,
// which excludes the 517 one-operand IMUL sites in the same shape -- including
// the signed magic-number divisions sitting beside these in libxul.
//
// A note for whoever applies a finding: the MUL is often preceded by a
// `mov rax, src` that exists only because MUL demands its multiplicand in RAX.
// MULX takes that operand from any r/m, so `mov rax, rcx ; mul rdx ;
// mov rax, rdx` is a single `mulx rax, rdx, rcx` -- three instructions to one.
// The check anchors on the MUL and does not look back for that MOV, so it
// reports the two-instruction collapse; the third instruction comes free.
//
// `mul` is the already-decoded instruction ending at `consumer_offset`; the
// caller reports at the MUL, where the pair collapses to the single MULX.
static bool mul_foldable_to_mulx(const uint8_t *inst, size_t len,
                                 const uint8_t *branch_targets,
                                 size_t consumer_offset,
                                 const xed_decoded_inst_t *mul)
{
    // Producer: mul rdx (or mul edx) -- unsigned, register operand, and that
    // operand RDX, so MULX's implicit multiplicand is already in place.
    if (xed_decoded_inst_get_iclass(mul) != XED_ICLASS_MUL ||
        xed_decoded_inst_number_of_memory_operands(mul) != 0) {
        return false;
    }
    xed_reg_enum_t operand = xed_decoded_inst_get_reg(mul, XED_OPERAND_REG0);
    if (operand != XED_REG_RDX && operand != XED_REG_EDX) {
        return false;
    }
    unsigned width = xed_get_register_width_bits64(operand);
    xed_reg_enum_t acc = width == 64 ? XED_REG_RAX : XED_REG_EAX;

    // Consumer: mov rax, rdx at the same width. Overwriting RAX unread is the
    // proof that the low half is dead.
    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t mov;
    decode_init(&mov);
    if (xed_decode(&mov, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_get_iclass(&mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(&mov) != 0 ||
        xed_decoded_inst_get_reg(&mov, XED_OPERAND_REG0) != acc ||
        xed_decoded_inst_get_reg(&mov, XED_OPERAND_REG1) != operand) {
        return false;
    }

    // An incoming direct edge onto the consumer reaches it without the MUL.
    if (branch_target_in(branch_targets, consumer_offset,
            consumer_offset + xed_decoded_inst_get_length(&mov))) {
        return false;
    }

    // The MUL's flags disappear with it. The walk starts at the consumer, past
    // the flag writer, and the MOV writes none so it does not end there.
    if (flags_live_after(inst, len, consumer_offset, FLAG_ARITH)) {
        return false;
    }

    // RDX must be free to receive the discarded low half.
    size_t after = consumer_offset + xed_decoded_inst_get_length(&mov);
    return !reg_live_after_branch(inst, len, after, XED_REG_RDX);
}

// `mov` is the already-decoded instruction ending at `bswap_offset`; the
// caller reports at the MOV, where the pair collapses to the single MOVBE.
// A direct branch onto the BSWAP reaches it without the load, so the fold
// is suppressed then, as in every window peephole here.
static bool mov_bswap_foldable_to_movbe(const uint8_t *inst, size_t len,
                                        const uint8_t *branch_targets,
                                        size_t bswap_offset,
                                        const xed_decoded_inst_t *mov)
{
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) != 1 ||
        !xed_decoded_inst_mem_read(mov, 0) ||
        xed_decoded_inst_mem_written(mov, 0) ||
        !xed_operand_values_has_modrm_byte(
            xed_decoded_inst_operands_const(mov))) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }

    if (bswap_offset >= len) {
        return false;
    }
    xed_decoded_inst_t bswap;
    decode_init(&bswap);
    if (xed_decode(&bswap, inst + bswap_offset, len - bswap_offset) !=
            XED_ERROR_NONE ||
        xed_decoded_inst_get_iclass(&bswap) != XED_ICLASS_BSWAP ||
        xed_decoded_inst_get_reg(&bswap, XED_OPERAND_REG0) != dst) {
        return false;
    }

    return !branch_target_in(branch_targets, bswap_offset,
        bswap_offset + xed_decoded_inst_get_length(&bswap));
}

// Single-instruction advisory with a backward suppression. POPCNT, LZCNT,
// and TZCNT treat their destination as an input on affected Intel cores --
// uops.info measures 3 cycles of latency from the destination operand,
// though no core needs the value: POPCNT on Sandy Bridge through Cascade
// Lake, LZCNT/TZCNT through Broadwell -- so a count into a stale register
// serializes behind whatever wrote it last, however unrelated:
//
//   popcnt rax, rdi   -- waits for rax's previous producer
//
// The mitigation gcc and clang emit is a zero idiom just before:
// xor eax, eax ; popcnt rax, rdi. That insertion is invisible in the
// architectural state: the count fully overwrites the destination (dst !=
// src in every flagged form, and a 32-bit write zero-extends), and all
// three unconditionally write or undefine every tracked flag -- POPCNT
// zeroes them all but ZF; LZCNT/TZCNT write CF/ZF and undefine the rest,
// which counts as destroyed here (cf. flags_live_after) -- so nothing
// downstream can see the xor's flag clobber and nothing sits between the
// two to see it either. Advisory nonetheless: adding an instruction is a
// size-for-latency trade on the affected cores, not an equivalence rewrite.
//
// BSF and BSR -- the legacy encodings whose F3 forms LZCNT/TZCNT occupy,
// and what those bytes decode to without decode_init's chip -- are NOT
// flagged, and must never be: their destination dependency is load-bearing.
// With a zero source the SDM leaves the destination undefined and real
// silicon preserves it, which an inserted xor would change to zero.
//
// Not flagged:
//   * same-register forms (popcnt eax, eax): the dependency is real, and
//     the xor would destroy the input;
//   * memory sources addressed through the destination (popcnt rax, [rax]):
//     the xor would corrupt the address;
//   * 16-bit forms: no zero idiom writes only the low word;
//   * an RSP destination: between the inserted xor and the count the stack
//     pointer would be null, exactly where an asynchronous signal delivers;
//   * a previous instruction that already redefined the register at 32 bits
//     or wider (`prev`, NULL at the buffer start and after a resync): the
//     compilers' xor shape, or any adjacent producer -- the dependency is
//     then at most one instruction stale, and re-flagging mitigated code
//     would bury the real findings. A direct edge onto the count reaches it
//     without that predecessor; the suppression forgoes that path's
//     finding, erring toward false negatives as everywhere else.
// The recently decoded instructions, for the two backward-looking
// dependency-break gates. Both ask whether something upstream already wrote
// the register whole, which is what severs a false dependency; consulting
// only the immediate predecessor answers that question too narrowly, because
// a compiler that emits the break does not always place it adjacent to the
// consumer. In libcrypto,
//
//     pxor  xmm0, xmm0
//     cvttsd2si rax, xmm1
//     cvtsi2sd xmm0, rax
//
// has the break two instructions up and was reported as missing one.
//
// Depth is the window bound the other multi-instruction checks share. The
// ring resets at a resync, so it never spans undecodable bytes. It carries no
// branch-target reasoning, matching the single-predecessor behavior it
// replaces: the walk only ever suppresses a finding, so a direct edge landing
// inside the window costs recall and nothing else.
#define DEP_HISTORY (APX_NDD_WINDOW - 1)

struct dep_history {
    xed_decoded_inst_t insn[DEP_HISTORY];
    int pos;                    // next slot to overwrite
    int depth;                  // valid entries, at most DEP_HISTORY
};

static void dep_history_reset(struct dep_history *h)
{
    h->pos = 0;
    h->depth = 0;
}

static void dep_history_push(struct dep_history *h,
                             const xed_decoded_inst_t *xedd)
{
    h->insn[h->pos] = *xedd;
    h->pos = (h->pos + 1) % DEP_HISTORY;
    if (h->depth < DEP_HISTORY) {
        ++h->depth;
    }
}

// A self-XOR or self-SUB on `parent` at 32 bits or wider: the shape a
// compiler emits deliberately to break a false dependency, as opposed to an
// ordinary producer that happens to write the register.
static bool gpr_dep_mitigation(const xed_decoded_inst_t *xedd,
                               xed_reg_enum_t parent)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    if ((iclass != XED_ICLASS_XOR && iclass != XED_ICLASS_SUB) ||
        xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return false;
    }
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    return r0 == r1 && xed_reg_class(r0) == XED_REG_CLASS_GPR &&
           xed_get_register_width_bits64(r0) >= 32 &&
           xed_get_largest_enclosing_register(r0) == parent;
}

// The vector counterpart: a same-register XORPS/XORPD/PXOR on `parent`.
static bool xmm_dep_mitigation(const xed_decoded_inst_t *xedd,
                               xed_reg_enum_t parent)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_XORPS:
    case XED_ICLASS_XORPD:
    case XED_ICLASS_PXOR:
    case XED_ICLASS_VXORPS:
    case XED_ICLASS_VXORPD:
    case XED_ICLASS_VPXOR:
        break;
    default:
        return false;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    bool any = false;
    for (unsigned i = 0; i < nops; ++i) {
        xed_operand_enum_t name = xed_operand_name(xed_inst_operand(xi, i));
        if (!xed_operand_is_register(name)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) != parent) {
            return false;
        }
        any = true;
    }
    return any;
}

// True when something upstream already severed the dependency. The two
// distances answer different questions and so use different rules. The
// immediate predecessor is judged by the caller's full-redefinition rule,
// preserving the original gate: any producer there leaves the dependency at
// most one instruction stale, which is too cheap to be worth flagging.
// Further back only a deliberate mitigation counts -- the self-XOR a compiler
// emits for exactly this purpose -- because an ordinary producer several
// instructions up may still be in flight, and that is a real cost the finding
// should report.
static bool dep_broken_in_history(const struct dep_history *h,
                                  xed_reg_enum_t parent,
                                  bool (*redefines)(const xed_decoded_inst_t *,
                                                    xed_reg_enum_t),
                                  bool (*mitigation)(const xed_decoded_inst_t *,
                                                     xed_reg_enum_t))
{
    for (int i = 0; i < h->depth; ++i) {
        int idx = (h->pos - 1 - i + DEP_HISTORY) % DEP_HISTORY;
        const xed_decoded_inst_t *p = &h->insn[idx];
        if (i == 0 ? redefines(p, parent) : mitigation(p, parent)) {
            return true;
        }
    }
    return false;
}

// The vector registers a zero idiom has broken on EVERY path reaching the
// current instruction, with no write to them since: the path-aware, unbounded
// counterpart of the dep_history window for the vector gate. The window is
// linear and short, which misses a mitigation the compiler hoisted above a
// branch. SpiderMonkey's unsigned 64-bit conversion zeroes once and splits:
//
//     xorps    xmm0, xmm0
//     test     rax, rax
//     js       odd
//     cvtsi2ss xmm0, rax          ; window sees the xorps
//     jmp      done
//   odd:
//     mov r11, rax ; mov rcx, rax ; shr r11, 1 ; and ecx, 1 ; or r11, rcx
//     cvtsi2ss xmm0, r11          ; window sees the other arm, not the xorps
//
// which was all 335 findings of the class on a JetStream 3 JIT dump.
//
// A zero idiom on a register sets its bit and any other write clears it,
// whatever the distance between: a register no instruction has written since
// its zeroing carries no dependency, however long ago that was. Each direct
// forward transfer leaves the bits it saw with its target, and an instruction
// starts from the AND over every edge into it -- the fallthrough when the
// previous instruction has one, plus the recorded edges. An edge this forward
// sweep cannot have recorded yet or at all -- a backward branch, an ENDBR64
// landing pad, an instruction following a jmp or ret that no recorded branch
// targets -- empties the set, as do calls (the callee may write any vector
// register) and decode resyncs. Only ever a suppression, and sound: a bit is
// set only when every path the sweep can see carries the idiom.
struct pending_edge {
    size_t target;
    uint32_t mask;
};

struct xmm_zero_state {
    uint32_t mask;              // bit n: xmm/ymm/zmm n is idiom-zeroed
    bool falls_through;         // the previous instruction can fall through
    bool broken;                // allocation failed: never suppress
    struct pending_edge *heap;  // min-heap on target
    size_t n, cap;
};

// The 0-31 index of the vector register `reg` names, or -1.
static int vec_reg_index(xed_reg_enum_t reg)
{
    if (reg >= XED_REG_XMM_FIRST && reg <= XED_REG_XMM_LAST) {
        return (int) (reg - XED_REG_XMM_FIRST);
    }
    if (reg >= XED_REG_YMM_FIRST && reg <= XED_REG_YMM_LAST) {
        return (int) (reg - XED_REG_YMM_FIRST);
    }
    if (reg >= XED_REG_ZMM_FIRST && reg <= XED_REG_ZMM_LAST) {
        return (int) (reg - XED_REG_ZMM_FIRST);
    }
    return -1;
}

static void pending_push(struct xmm_zero_state *z, size_t target,
                         uint32_t mask)
{
    if (z->broken) {
        return;
    }
    if (z->n == z->cap) {
        size_t cap = z->cap != 0 ? z->cap * 2 : 64;
        struct pending_edge *heap = realloc(z->heap, cap * sizeof(*heap));
        if (heap == NULL) {
            z->broken = true;
            return;
        }
        z->heap = heap;
        z->cap = cap;
    }
    size_t i = z->n++;
    while (i > 0 && z->heap[(i - 1) / 2].target > target) {
        z->heap[i] = z->heap[(i - 1) / 2];
        i = (i - 1) / 2;
    }
    z->heap[i] = (struct pending_edge) {target, mask};
}

static struct pending_edge pending_pop(struct xmm_zero_state *z)
{
    struct pending_edge top = z->heap[0];
    struct pending_edge last = z->heap[--z->n];
    size_t i = 0;
    for (;;) {
        size_t c = 2 * i + 1;
        if (c >= z->n) {
            break;
        }
        if (c + 1 < z->n && z->heap[c + 1].target < z->heap[c].target) {
            ++c;
        }
        if (z->heap[c].target >= last.target) {
            break;
        }
        z->heap[i] = z->heap[c];
        i = c;
    }
    if (z->n > 0) {
        z->heap[i] = last;
    }
    return top;
}

// Merge the edges into the instruction at `offset` and return the bits that
// hold on entry to it.
static uint32_t xmm_zero_enter(struct xmm_zero_state *z, size_t offset,
                               const xed_decoded_inst_t *xedd,
                               const uint8_t *targets,
                               const uint8_t *backward)
{
    uint32_t incoming = UINT32_MAX;
    bool any_edge = false;
    // A target inside an instruction never starts one in this sweep.
    while (z->n > 0 && z->heap[0].target < offset) {
        pending_pop(z);
    }
    while (z->n > 0 && z->heap[0].target == offset) {
        incoming &= pending_pop(z).mask;
        any_edge = true;
    }
    if (z->falls_through) {
        if (any_edge) {
            z->mask &= incoming;
        }
    } else {
        z->mask = any_edge ? incoming : 0;
    }
    bool targeted = targets == NULL ||
        (targets[offset >> 3] & (1u << (offset & 7))) != 0;
    if (z->broken ||
        (targeted && (backward == NULL ||
                      (backward[offset >> 3] & (1u << (offset & 7))) != 0 ||
                      xed_decoded_inst_get_iclass(xedd) ==
                          XED_ICLASS_ENDBR64))) {
        z->mask = 0;
    }
    return z->mask;
}

// Apply the instruction at [offset, next) to the bits and record its edge.
static void xmm_zero_leave(struct xmm_zero_state *z,
                           const xed_decoded_inst_t *xedd, size_t offset,
                           size_t next, size_t len)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        int idx = vec_reg_index(xed_decoded_inst_get_reg(xedd, name));
        if (idx >= 0) {
            z->mask &= ~(1u << idx);
        }
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    int idx = vec_reg_index(dst);
    if (idx >= 0 &&
        xmm_dep_mitigation(xedd, xed_get_largest_enclosing_register(dst))) {
        z->mask |= 1u << idx;
    }

    if (xed_decoded_inst_get_branch_displacement_width_bits(xedd) != 0) {
        int64_t target = (int64_t) next +
            xed_decoded_inst_get_branch_displacement(xedd);
        if (target > (int64_t) offset && (uint64_t) target < (uint64_t) len) {
            pending_push(z, (size_t) target, z->mask);
        }
    }

    xed_category_enum_t cat = xed_decoded_inst_get_category(xedd);
    switch (cat) {
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_SYSCALL:
    case XED_CATEGORY_INTERRUPT:
    case XED_CATEGORY_XSAVE:
        z->mask = 0;
        break;
    default:
        break;
    }
    z->falls_through = cat != XED_CATEGORY_UNCOND_BR &&
                       cat != XED_CATEGORY_RET;
}

static bool popcnt_false_dep(const xed_decoded_inst_t *xedd,
                             const struct dep_history *history,
                             uint32_t tprops)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_POPCNT:
        break;
    case XED_ICLASS_LZCNT:
    case XED_ICLASS_TZCNT:
        // The three share an erratum but not its extent: the bit-scan
        // destination stops being a phantom input at Skylake where POPCNT's
        // runs on to Cascade Lake. Without this split, a target that fixed
        // the bit scans would still be told to insert an XOR in front of one
        // -- and told by the same tool that the MOV already there is dead,
        // which is the pair of contradictory findings the target axis exists
        // to stop.
        if ((tprops & TARGET_BITSCAN_DEP_FIXED) != 0) {
            return false;
        }
        break;
    default:
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(dst);
    if (parent == XED_REG_RSP) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_base_reg(xedd, 0)) == parent ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_index_reg(xedd, 0)) == parent) {
            return false;
        }
    } else {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (xed_get_largest_enclosing_register(src) == parent) {
            return false;
        }
    }
    return !dep_broken_in_history(history, parent, redefines_reg_ge32,
                                  gpr_dep_mitigation);
}

// The bit scans' own dependency, which no core removes:
//
//   bsf ecx, r12d ; cmove ecx, edi      ->  xor ecx, ecx ; bsf ecx, r12d ;
//                                           cmove ecx, edi
//
// GCC #128662. On a zero source BSF and BSR leave their destination as it
// was -- AMD documents it, Intel calls it undefined and does the same -- so
// the destination is a true input on every core, and the scan waits on
// whatever last wrote it. The zero idiom first removes the input and
// changes the result only when the source is zero, which is the case code
// that wants a defined answer handles itself. Where that handling is in
// view the rewrite is sound:
//
// * a CMOVZ into the destination, at 32 or 64 bits so it rewrites the
//   whole register, replaces the zero case outright; or
// * a JZ or JNZ splits it off, and on the zero side the register is dead
//   (reg_live_after, which a RET, a call or a second branch keeps live).
//
// Up to BSF_WINDOW instructions may sit between the scan and that
// instruction if none transfers control, writes the flags, or reads or
// writes the destination, whose zero-case value they would see. Everywhere
// else the code may rely on the destination passing through -- LLVM's
// `mov eax, 32 ; bsf eax, edi` is that idiom, and its MOV is the
// predecessor that already breaks the dependency -- so nothing is
// reported. As for POPCNT, not flagged when the source or an address
// register is the destination (the XOR would destroy an input), when the
// preceding instruction already redefined it, or for the REP forms, which
// are TZCNT and LZCNT. The XOR's flags are dead: the scan writes every
// arithmetic flag, ZF defined and the rest undefined.
#define BSF_WINDOW 3

static bool bsf_false_dep(const xed_decoded_inst_t *xedd,
                          const struct dep_history *history,
                          const uint8_t *inst, size_t len, size_t next,
                          struct partners *with)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    if ((ic != XED_ICLASS_BSF && ic != XED_ICLASS_BSR) ||
        xed_operand_values_has_rep_prefix(
            xed_decoded_inst_operands_const(xedd))) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    if (width != 32 && width != 64) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(dst);
    if (parent == XED_REG_RSP) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) > 0) {
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_base_reg(xedd, 0)) == parent ||
            xed_get_largest_enclosing_register(
                xed_decoded_inst_get_index_reg(xedd, 0)) == parent) {
            return false;
        }
    } else {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (xed_get_largest_enclosing_register(src) == parent) {
            return false;
        }
    }
    if (dep_broken_in_history(history, parent, redefines_reg_ge32,
                              gpr_dep_mitigation)) {
        return false;
    }

    size_t off = next;
    for (int step = 0; step <= BSF_WINDOW && off < len; ++step) {
        xed_decoded_inst_t x;
        decode_init(&x);
        if (xed_decode(&x, inst + off, len - off) != XED_ERROR_NONE) {
            return false;
        }
        size_t end = off + xed_decoded_inst_get_length(&x);
        xed_iclass_enum_t xc = xed_decoded_inst_get_iclass(&x);
        if (xc == XED_ICLASS_CMOVZ || xc == XED_ICLASS_JZ ||
            xc == XED_ICLASS_JNZ) {
            partners_add(with, off);    // what handles the zero case
        }
        if (xc == XED_ICLASS_CMOVZ) {
            xed_reg_enum_t cd = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0);
            if (xed_get_largest_enclosing_register(cd) != parent ||
                xed_get_register_width_bits64(cd) < 32) {
                return false;
            }
            // Nothing but the merge input may read the destination.
            if (xed_decoded_inst_number_of_memory_operands(&x) > 0) {
                return xed_get_largest_enclosing_register(
                           xed_decoded_inst_get_base_reg(&x, 0)) != parent &&
                    xed_get_largest_enclosing_register(
                        xed_decoded_inst_get_index_reg(&x, 0)) != parent;
            }
            return xed_get_largest_enclosing_register(xed_decoded_inst_get_reg(
                       &x, XED_OPERAND_REG1)) != parent;
        }
        if (xc == XED_ICLASS_JZ || xc == XED_ICLASS_JNZ) {
            if (xed_decoded_inst_get_branch_displacement_width_bits(&x) == 0) {
                return false;
            }
            int64_t target = (int64_t) end +
                xed_decoded_inst_get_branch_displacement(&x);
            if (target < 0 || (uint64_t) target >= len) {
                return false;
            }
            size_t zero_side = xc == XED_ICLASS_JZ ? (size_t) target : end;
            return !reg_live_after(inst, len, zero_side, parent);
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        const xed_simple_flag_t *fl = xed_decoded_inst_get_rflags_info(&x);
        if (cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_INTERRUPT ||
            (fl != NULL &&
             xed_simple_flag_get_written_flag_set(fl)->flat != 0) ||
            inst_reads_reg64(&x, parent) || inst_writes_reg64(&x, parent)) {
            return false;
        }
        off = end;
    }
    return false;
}

// True when `xedd` unconditionally rewrites every bit of the vector register
// enclosed by `vec_parent`, leaving nothing of its previous value for a
// later merge to depend on. The suppression step of sse_merge_false_dep, and
// the vector analogue of redefines_reg_ge32.
//
// XED marks a destination it models as fully overwritten written-only, and a
// destination whose old bits survive read-and-written, which decides almost
// every case on its own: movaps, movd/movq from a GPR, cvtps2pd and movddup
// come back written-only, while the lane inserts (movlps, movhps, movlhps,
// pinsr, insertps) and every scalar op come back read-and-written. Two
// corrections are needed at the edges:
//
//   * a same-register vector XOR -- the mitigation this check asks for --
//     reads its destination as an ALU operand, so XED reports it
//     read-and-written even though the result is a constant zero. Matched
//     ahead of the scan, and only when every register operand is the same
//     register: xorps xmm0, xmm1 zeroes nothing. SUBPS and friends are
//     deliberately not matched -- self-subtraction is not a zero idiom the
//     renamer recognizes, so the dependency it carries is real.
//   * MOVSS and MOVSD come back written-only in both forms, but only the
//     memory form zeroes the upper lanes; the register form merges into them
//     exactly like the instructions this file flags. Excluded by form.
//
// Omitting a full writer costs a suppression, so the correction list errs
// toward reporting; a wrong entry would instead hide a real finding.
static bool redefines_xmm_full(const xed_decoded_inst_t *xedd,
                               xed_reg_enum_t vec_parent)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);

    switch (iclass) {
    case XED_ICLASS_XORPS:
    case XED_ICLASS_XORPD:
    case XED_ICLASS_PXOR:
    case XED_ICLASS_VXORPS:
    case XED_ICLASS_VXORPD:
    case XED_ICLASS_VPXOR: {
        bool all_same = false;
        for (unsigned i = 0; i < nops; ++i) {
            xed_operand_enum_t name =
                xed_operand_name(xed_inst_operand(xi, i));
            if (!xed_operand_is_register(name)) {
                continue;
            }
            if (xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_reg(xedd, name)) != vec_parent) {
                return false;
            }
            all_same = true;
        }
        if (all_same) {
            return true;
        }
        break;
    }
    case XED_ICLASS_MOVSS:
    case XED_ICLASS_MOVSD_XMM:
    case XED_ICLASS_VMOVSS:
    case XED_ICLASS_VMOVSD:
        if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
            return false;
        }
        break;
    default:
        break;
    }

    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written_only(op)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) == vec_parent) {
            return true;
        }
    }
    return false;
}

// Single-instruction advisory with a backward suppression, the vector
// counterpart of popcnt_false_dep. The legacy scalar SSE instructions below
// write only the low element of their destination and leave the rest of the
// register untouched -- the SDM spells every one of them "DEST[127:64]
// (unmodified)" -- so the destination is an input to the merge whatever the
// program means by it:
//
//   cvtss2sd xmm0, xmm1   -- waits for xmm0's previous producer
//
// A compiler that keeps scalars in vector registers never wants those upper
// bits, so the dependency is pure latency: the conversion serializes behind
// whatever last wrote the register, however unrelated. The mitigation gcc and
// clang emit -- llvm carries a whole pass for it, X86's BreakFalseDeps -- is a
// zero idiom just before: xorps xmm0, xmm0 ; cvtss2sd xmm0, xmm1. That
// insertion is invisible in the architectural state, since the low element is
// overwritten and the upper bits were dead, and vector XOR writes no flags, so
// nothing downstream can see it and nothing sits between the two either.
// Advisory nonetheless: adding an instruction is a size-for-latency trade, not
// an equivalence rewrite.
//
// The addend and multiplicand scalars -- ADDSD, MULSS, MINSD and the rest --
// merge the same way and are never flagged: their destination is a genuine
// source operand, so the dependency is architectural and a zero idiom would
// destroy the input. That distinction, real input versus phantom input, is the
// same one that keeps BSF and BSR out of popcnt_false_dep.
//
// Not flagged:
//   * same-register forms (cvtss2sd xmm0, xmm0): the destination is the
//     source, so the dependency is real and the xor would destroy it;
//   * the VEX and EVEX forms (vcvtss2sd xmm0, xmm1, xmm2): the merge source
//     is a third operand the encoding names outright, so the fix is to give
//     that operand a register already known dead rather than to insert
//     anything -- a different rewrite this check would misreport, covered
//     separately by vex_merge_false_dep;
//   * a previous instruction that already rewrote the whole register
//     (`prev`, NULL at the buffer start and after a resync): the compilers'
//     xor shape, or any adjacent full producer -- re-flagging mitigated code
//     would bury the real findings. A direct edge onto the instruction
//     reaches it without that predecessor; the suppression forgoes that
//     path's finding, erring toward false negatives as everywhere else;
//   * a zero idiom on every path reaching it with no write since, however far
//     back or across however many branches (`zeroed`, see struct
//     xmm_zero_state).
//
// A memory source needs no special handling, unlike POPCNT's: the address is
// built from general-purpose registers, which a vector zero idiom cannot
// disturb, so cvtss2sd xmm0, [rax] is flagged like any other form.
static bool sse_merge_false_dep(const xed_decoded_inst_t *xedd,
                                const struct dep_history *history,
                                uint32_t zeroed)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_CVTSI2SD:
    case XED_ICLASS_CVTSI2SS:
    case XED_ICLASS_CVTSS2SD:
    case XED_ICLASS_CVTSD2SS:
    case XED_ICLASS_SQRTSD:
    case XED_ICLASS_SQRTSS:
    case XED_ICLASS_ROUNDSD:
    case XED_ICLASS_ROUNDSS:
    case XED_ICLASS_RCPSS:
    case XED_ICLASS_RSQRTSS:
        break;
    default:
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_XMM) {
        return false;
    }
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(dst);
    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        // CVTSI2SD's source is a GPR, whose enclosing register can never be
        // the vector destination's -- the comparison simply never fires
        // there, which is the right answer.
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (xed_get_largest_enclosing_register(src) == parent) {
            return false;
        }
    }
    if ((zeroed & (1u << vec_reg_index(parent))) != 0) {
        return false;
    }
    return !dep_broken_in_history(history, parent, redefines_xmm_full,
                                  xmm_dep_mitigation);
}

// The VEX and EVEX sibling of sse_merge_false_dep. The three-operand forms
// of the same scalar instructions name the merge source outright -- VEX.vvvv
// supplies the destination's untouched upper bits -- so no insertion is
// needed: passing the data source (or any register known dead) as the merge
// operand makes the destination a pure output at no cost, the same length as
// any other register choice. The hazard is a merge register that is neither
// the source nor fresh, and two shapes of it reach real code:
//
//   vcvtsd2ss xmm2, xmm2, xmm1  -- the destination as merge operand
//     reproduces the legacy form's false dependency in an encoding that
//     could have avoided it for free;
//   vroundsd xmm15, xmm0, xmm1, 1  -- an assembler that fills vvvv with the
//     "unused" 1111b pattern on an instruction that reads vvvv names xmm0,
//     silently serializing every round behind xmm0's last producer
//     (SpiderMonkey's JIT emitted exactly this for Math.floor).
//
// Not flagged:
//   * a merge operand equal to the data source (vcvtsd2ss xmm2, xmm1, xmm1):
//     the canonical dependency-free form, since the merge reads a register
//     the instruction already waits for;
//   * an integer or memory data source (VCVTSI2SD and friends, memory forms)
//     when the merge register was freshly rewritten: with no XMM source to
//     reuse, a zero idiom on the merge register is the only fix, exactly as
//     for the legacy forms, and the same suppression window recognizes it;
//   * a masked EVEX form: XED surfaces the opmask as the second register
//     operand, which fails the XMM class test below, erring toward silence.
//
// Unlike sse_merge_false_dep this advisory's rewrite is operand
// substitution, not insertion, so it is size-neutral and unconditionally
// profitable when an XMM source exists.
static bool vex_merge_false_dep(const xed_decoded_inst_t *xedd,
                                const struct dep_history *history)
{
    switch (xed_decoded_inst_get_iclass(xedd)) {
    case XED_ICLASS_VCVTSI2SD:
    case XED_ICLASS_VCVTSI2SS:
    case XED_ICLASS_VCVTSS2SD:
    case XED_ICLASS_VCVTSD2SS:
    case XED_ICLASS_VSQRTSD:
    case XED_ICLASS_VSQRTSS:
    case XED_ICLASS_VROUNDSD:
    case XED_ICLASS_VROUNDSS:
    case XED_ICLASS_VRCPSS:
    case XED_ICLASS_VRSQRTSS:
        break;
    default:
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t merge = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (xed_reg_class(dst) != XED_REG_CLASS_XMM ||
        xed_reg_class(merge) != XED_REG_CLASS_XMM) {
        return false;
    }
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(merge);
    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        // For the integer conversions the third operand is a GPR, whose
        // enclosing register can never match the merge's -- the comparison
        // simply never fires there, which is the right answer: there is no
        // XMM source to reuse.
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG2);
        if (xed_get_largest_enclosing_register(src) == parent) {
            return false;
        }
    }
    return !dep_broken_in_history(history, parent, redefines_xmm_full,
                                  xmm_dep_mitigation);
}

// Forward gate for scalar_move_false_dep: the intent test the backward
// window cannot provide. Walks forward from `offset` and returns true when
// some straight-line instruction reads a register of `parent` wider than
// `moved_bits` before the register is fully redefined -- proof that the
// lanes a scalar move merged are live data, i.e. that the move is a
// deliberate blend. XED's decoded operand lengths carry exactly this
// distinction: a scalar consumer reads its element (ADDSD's destination and
// UCOMISD's operands read 64 bits, a MOVQ store reads 64), while a vector
// consumer reads the register (MOVUPS stores 128, VADDSD's merge operand
// reads 128), so "wider than the element the move wrote" is one comparison.
//
// The endings run against reg_upper32_live_after's every-uncertainty-
// suppresses bias, deliberately. An unconditional direct branch is followed
// -- one successor keeps the walk straight-line -- but any other control
// transfer, the lookahead bound, or running out of bytes ends the walk
// with the finding standing: this
// gate serves an advisory, and the family's founding assumption -- code
// that keeps scalars in vector registers never wants the upper lanes --
// is applied where the walk cannot see, because treating an escape as
// blend evidence would erase the population the check exists for (glibc's
// fmax moves the chosen argument into the return register and returns; the
// caller of a double-returning function cannot read the upper lanes). A
// decode failure still suppresses: garbage downstream argues the site is
// not code this reasoning is about.
static bool xmm_read_above_width_ahead(const uint8_t *inst, size_t len,
                                       size_t offset, xed_reg_enum_t parent,
                                       unsigned moved_bits)
{
    const int MAX_LOOKAHEAD = 16;

    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return true;
        }

        // Reads before the kill below: an instruction can read the merged
        // lanes and then redefine the register.
        const xed_inst_t *xi = xed_decoded_inst_inst(&xedd);
        unsigned nops = xed_inst_noperands(xi);
        for (unsigned i = 0; i < nops; ++i) {
            const xed_operand_t *op = xed_inst_operand(xi, i);
            xed_operand_enum_t name = xed_operand_name(op);
            if (!xed_operand_is_register(name) || !xed_operand_read(op)) {
                continue;
            }
            if (xed_get_largest_enclosing_register(
                    xed_decoded_inst_get_reg(&xedd, name)) != parent) {
                continue;
            }
            if (xed_decoded_inst_operand_length_bits(&xedd, i) > moved_bits) {
                return true;
            }
        }

        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_UNCOND_BR) {
            // An unconditional direct branch has exactly one successor, so
            // following it keeps the walk straight-line (cf. redundant TEST
            // after SETcc, which scans a direct branch's known target). The
            // shape that needs this is gcc's loop entry, a jump into the
            // loop's middle: the blend's vector consumer sits at the
            // target, one hop away. The step bound already caps a backward
            // jump's revisits. An indirect or out-of-buffer target is an
            // escape like any other transfer: the finding stands.
            if (xed_decoded_inst_get_branch_displacement_width(&xedd) == 0) {
                return false;
            }
            int64_t target = (int64_t) offset +
                xed_decoded_inst_get_length(&xedd) +
                xed_decoded_inst_get_branch_displacement(&xedd);
            if (target < 0 || (uint64_t) target >= (uint64_t) len) {
                return false;
            }
            offset = (size_t) target;
            continue;
        }
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return false;
        }

        if (redefines_xmm_full(&xedd, parent)) {
            return false;
        }

        offset += xed_decoded_inst_get_length(&xedd);
    }

    return false;
}

// The moves of the same scalar family. Between registers MOVSS and MOVSD
// copy one element and merge the rest -- the legacy forms from the
// destination's old value, VMOVSS/VMOVSD from their explicit vvvv operand --
// so a move that meant "copy the scalar" pays the family's false dependency.
// Unlike the conversions the instruction itself is avoidable: MOVAPS copies
// the whole register a byte shorter (VMOVAPS at the same length), reads
// nothing but its source, and is eliminated at rename on current cores,
// which a merging move -- a real two-input uop -- never is. So the fix is
// neither an insertion nor an operand choice but a different instruction,
// strictly better whenever the upper lanes are dead, which is why these
// iclasses get their own finding rather than joining the two checks above
// (each names a fix that would be wrong here).
//
// The register form is also SSE2's idiom for a genuine two-source blend --
// the one consumer of these merge semantics that means them -- and there
// MOVAPS would corrupt the result, so unlike the rest of the family this
// check must read intent, with the forward gate above: a blend's
// destination is consumed as a vector (git's gcc-vectorized delta loops
// merge a paddd lane into a psubd pair and immediately store both lanes
// with movq -- 64 bits, wider than the 32 the movss wrote), while a moved
// scalar is consumed at its own width or escapes. Compilers with SSE4.1
// available spell live blends BLENDPS/BLENDPD instead, so the merging
// spelling on newer code selects for the move intent to begin with. A blend
// whose vector consumer sits past a branch or beyond the lookahead is still
// misflagged -- the accepted, now-narrower residue of an advisory.
//
// Not flagged:
//   * the memory forms: the load direction zeroes the upper lanes outright
//     and the store direction writes no register at all;
//   * a same-register legacy move (movsd xmm0, xmm0), a pure no-op;
//   * a VEX merge operand equal to the data source (vmovsd xmm1, xmm2,
//     xmm2): every bit then comes from the source -- a full copy, however
//     spelled;
//   * a VEX destination equal to the data source (vmovsd xmm1, xmm2, xmm1):
//     as a move it would be a no-op, so the shape only ever means the blend;
//   * a masked EVEX form: the opmask surfaces as the second register
//     operand and fails the XMM class test, erring toward silence;
//   * a merge input freshly rewritten (the family's suppression window):
//     one instruction of staleness is not worth flagging;
//   * a destination read wider than the moved element downstream (the
//     forward gate): the merged lanes are live, so the merge is the point.
static bool scalar_move_false_dep(const xed_decoded_inst_t *xedd,
                                  const struct dep_history *history,
                                  const uint8_t *inst, size_t len,
                                  size_t next_offset)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(xedd);
    bool vex;
    switch (iclass) {
    case XED_ICLASS_MOVSS:
    case XED_ICLASS_MOVSD_XMM:
        vex = false;
        break;
    case XED_ICLASS_VMOVSS:
    case XED_ICLASS_VMOVSD:
        vex = true;
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) != 0) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t merge = xed_decoded_inst_get_reg(
        xedd, vex ? XED_OPERAND_REG1 : XED_OPERAND_REG0);
    xed_reg_enum_t src = xed_decoded_inst_get_reg(
        xedd, vex ? XED_OPERAND_REG2 : XED_OPERAND_REG1);
    if (xed_reg_class(dst) != XED_REG_CLASS_XMM ||
        xed_reg_class(merge) != XED_REG_CLASS_XMM) {
        return false;
    }
    xed_reg_enum_t src_parent = xed_get_largest_enclosing_register(src);
    xed_reg_enum_t merge_parent = xed_get_largest_enclosing_register(merge);
    if (src_parent == merge_parent ||
        src_parent == xed_get_largest_enclosing_register(dst)) {
        return false;
    }
    if (dep_broken_in_history(history, merge_parent, redefines_xmm_full,
                              xmm_dep_mitigation)) {
        return false;
    }
    unsigned moved_bits =
        (iclass == XED_ICLASS_MOVSS || iclass == XED_ICLASS_VMOVSS) ? 32 : 64;
    return !xmm_read_above_width_ahead(
        inst, len, next_offset, xed_get_largest_enclosing_register(dst),
        moved_bits);
}

// The general-purpose sibling of the merging scalar move: an 8- or 16-bit
// register-destination MOV writes only the low bits of its parent and
// merges the rest, and on every current core that merge is a real input --
// Sandy Bridge's separate low-byte renaming was dropped in Haswell, and AMD
// never renamed partials, so the narrow write itself reads the register's
// old value and serializes behind its last producer, however unrelated.
// MOVZX (or MOVSX, where the sign is wanted) performs the same load or
// copy writing the register whole: same one uop, the byte forms one byte
// longer (8A 06 -> 0F B6 06), the word forms the same length (the 66
// prefix trades for the 0F escape: 66 8B 06 -> 0F B7 06), and the false
// dependency gone. gcc and clang emit the extending forms for narrow
// values pervasively, which is why a surviving bare narrow MOV is worth a
// look.
//
// Unlike the vector family this rewrite's soundness condition is exactly
// computable here: MOVZX differs from MOV only in the bits at and above
// the written width, so the finding is gated by reg_bits_above_live_after
// -- the deliberate merge (packing bytes into a wider value) reads the
// parent wide downstream and suppresses itself, and an escape suppresses
// too, because a narrow value crossing a RET or branch may be the low end
// of a register whose upper bits carry real data (a struct returned in
// RAX with one byte freshly stored). That makes this a gated equivalence
// rewrite in the mov-eax-eax family, not an advisory: every reported site
// is provably safe to rewrite within the walk's stated conservatism.
//
// Not flagged:
//   * store forms (mov [mem], al): no register write at all;
//   * immediate sources: mov al, 5 widens to the 5-byte mov eax, 5 --
//     three bytes for the dependency is a different trade, and the
//     16-bit-immediate shape is already the length-changing prefix stall
//     finding;
//   * a high-byte destination (mov ah, [mem]): no extending spelling
//     writes bits 15:8, so the fix is restructuring, not substitution
//     (reading AH as a source is fine -- movzx eax, ah remains the
//     efficient byte extraction);
//   * a segment or other non-GPR source: MOVZX cannot encode it;
//   * a same-register copy (mov al, al): redundant MOV reg, reg already
//     flags the pure no-op;
//   * a narrow load whose next instruction extends the loaded register
//     in place: that pair is the load-foldable-into-extend finding, whose
//     one-instruction fix subsumes this one;
//   * a narrow load whose next instruction compares or arithmetically consumes
//     the loaded register and lets it die: that pair is the
//     load-foldable-into-compare or load-foldable-into-ALU finding, which
//     deletes the narrow write outright rather than widening it;
//   * 8/16-bit arithmetic (add al, bl): it merges identically, but no
//     same-cost full-width spelling preserves its flags and width
//     semantics, so there is nothing sound to suggest.
static bool narrow_move_merge(const xed_decoded_inst_t *xedd,
                              const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets,
                              size_t next_offset)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_MOV ||
        xed_decoded_inst_get_immediate_width_bits(xedd) != 0) {
        return false;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    const xed_operand_t *op0 = xed_inst_operand(xi, 0);
    if (xed_operand_name(op0) != XED_OPERAND_REG0 ||
        !xed_operand_written(op0)) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned width = xed_get_register_width_bits64(dst);
    if (width != 8 && width != 16) {
        return false;
    }
    if (dst == XED_REG_AH || dst == XED_REG_BH || dst == XED_REG_CH ||
        dst == XED_REG_DH) {
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (src == dst || xed_reg_class(src) != XED_REG_CLASS_GPR) {
            return false;
        }
    }
    if (next_offset < len) {
        xed_decoded_inst_t ext;
        decode_init(&ext);
        if (xed_decode(&ext, inst + next_offset, len - next_offset) ==
                XED_ERROR_NONE) {
            switch (xed_decoded_inst_get_iclass(&ext)) {
            case XED_ICLASS_MOVZX:
            case XED_ICLASS_MOVSX:
            case XED_ICLASS_MOVSXD:
                if (xed_decoded_inst_number_of_memory_operands(&ext) == 0 &&
                    xed_decoded_inst_get_reg(&ext, XED_OPERAND_REG1) == dst) {
                    return false;
                }
                break;
            default:
                break;
            }
        }
    }
    if (load_foldable_into_compare(inst, len, branch_targets, next_offset,
                                   xedd) ||
        load_foldable_into_alu(inst, len, branch_targets, next_offset, xedd)) {
        return false;
    }
    return !reg_bits_above_live_after(
        inst, len, next_offset, xed_get_largest_enclosing_register(dst),
        width);
}

// The extending sibling of the merging narrow move:
//
//   movzx ax, byte ptr [rdi]   ->  movzx eax, byte ptr [rdi]
//   movsx dx, cl               ->  movsx edx, cl
//
// GCC #125636. MOVZX and MOVSX into a 16-bit register write bits 0-15 and
// merge bits 16-63 from the register's old value, which every current core
// treats as an input, so the extension waits on whatever last wrote the
// register. The 32-bit destination performs the same extension, zeroes
// bits 32-63 (and fills bits 16-31 with zeros or the sign), and is a byte
// shorter: the 66 prefix goes and nothing else changes, the REX prefix
// included. The two disagree only in bits 16-63, so the rewrite is sound
// exactly when reg_bits_above_live_after proves those dead, which a RET, a
// branch or a call does not. No flags are involved.
static bool extend_to_r16(const xed_decoded_inst_t *xedd, const uint8_t *inst,
                          size_t len, size_t next_offset)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    if (ic != XED_ICLASS_MOVZX && ic != XED_ICLASS_MOVSX) {
        return false;
    }
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    if (xed_reg_class(dst) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(dst) != 16) {
        return false;
    }
    return !reg_bits_above_live_after(inst, len, next_offset,
                                      xed_get_largest_enclosing_register(dst),
                                      16);
}

// True for a legacy-encoded SSE instruction that touches an XMM register.
// xed_classify_sse is encoding-exclusive -- the VEX and EVEX spellings
// classify as AVX and AVX512 -- and the XMM-operand requirement drops the
// non-vector members of the SSE ISA sets (SFENCE, LDMXCSR, PREFETCH) and
// the MMX-register forms, none of which the transition machinery below is
// about.
static bool legacy_sse_with_xmm(const xed_decoded_inst_t *xedd)
{
    if (!xed_classify_sse(xedd)) {
        return false;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        xed_operand_enum_t name = xed_operand_name(xed_inst_operand(xi, i));
        if (!xed_operand_is_register(name)) {
            continue;
        }
        if (xed_reg_class(xed_decoded_inst_get_reg(xedd, name)) ==
                XED_REG_CLASS_XMM) {
            return true;
        }
    }
    return false;
}

// True when the instruction writes any of ymm0-15 or zmm0-15, dirtying
// upper state legacy SSE can see. Registers 16-31 have no legacy alias, so
// writes there leave every SSE-visible upper half as it was; VEX.128
// writes zero their own register's upper bits but say nothing about the
// other fifteen, so they neither set nor clear the state.
static bool writes_wide_vector(const xed_decoded_inst_t *xedd)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(xedd, name);
        if ((xed_reg_class(r) == XED_REG_CLASS_YMM &&
             r - XED_REG_YMM0 < 16) ||
            (xed_reg_class(r) == XED_REG_CLASS_ZMM &&
             r - XED_REG_ZMM0 < 16)) {
            return true;
        }
    }
    return false;
}

// A full-register vector load. Split by whether the spelling itself proves
// its address 16- or 32-byte aligned, which is the whole soundness argument
// of the fold below: these forms #GP on a misaligned address, so a program
// that executes one has already established the alignment that a legacy-SSE
// memory operand needs.
static bool vec_load_proves_alignment(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_MOVAPS:
    case XED_ICLASS_MOVAPD:
    case XED_ICLASS_MOVDQA:
    case XED_ICLASS_VMOVAPS:
    case XED_ICLASS_VMOVAPD:
    case XED_ICLASS_VMOVDQA:
        return true;
    default:
        return false;
    }
}

// The unaligned spellings, which prove nothing about the address and so may
// only fold into a VEX consumer.
static bool vec_load_iclass(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_MOVUPS:
    case XED_ICLASS_MOVUPD:
    case XED_ICLASS_MOVDQU:
    case XED_ICLASS_VMOVUPS:
    case XED_ICLASS_VMOVUPD:
    case XED_ICLASS_VMOVDQU:
    case XED_ICLASS_LDDQU:
    case XED_ICLASS_VLDDQU:
        return true;
    default:
        return vec_load_proves_alignment(iclass);
    }
}

// A vector register-to-register copy. Excluded as a consumer: folding a load
// into a move produces another move, which is a redundant-copy finding rather
// than an operation absorbing its operand, and no compiler emits the pair.
static bool vec_move_iclass(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_MOVSS:
    case XED_ICLASS_MOVSD_XMM:
    case XED_ICLASS_MOVD:
    case XED_ICLASS_MOVQ:
    case XED_ICLASS_VMOVSS:
    case XED_ICLASS_VMOVSD:
    case XED_ICLASS_VMOVD:
    case XED_ICLASS_VMOVQ:
        return true;
    default:
        return vec_load_iclass(iclass);
    }
}

// Vector-register liveness, the counterpart of reg_live_after for the SIMD
// file. The read scan is shared -- inst_reads_reg64 compares largest-enclosing
// registers and is register-class agnostic -- but the kill rule cannot be:
// reg_kill_iclass enumerates GPR writers, and a vector write is instead
// recognized structurally, as an operand that is written, not read, and at
// least as wide as the value in question. That width test is what keeps a
// legacy 128-bit write from being read as a kill of a 256-bit value, since
// SSE leaves bits 255:128 standing where a VEX write zeroes them.
//
// Same bias as every other walk here: reads count inclusively and kills
// exclusively, so a decode error, a control transfer, or the end of the
// window all resolve toward LIVE and suppress the finding.
//
// One writer XED marks written-only is no kill: the legacy register-form
// MOVSS and MOVSD merge into the destination's upper lanes, which keep the
// value in question (the exception redefines_xmm_full makes for the same
// reason). tools/rwfuzz found the load fold deleting `movdqa xmm3, [m]`
// ahead of `movsd xmm3, xmm7`, whose result still carried the load's upper
// half.
static bool vec_live_after(const uint8_t *inst, size_t len, size_t offset,
                           xed_reg_enum_t parent, unsigned value_bits)
{
    const int MAX_LOOKAHEAD = 16;

    for (int step = 0; step < MAX_LOOKAHEAD && offset < len; ++step) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, inst + offset, len - offset) != XED_ERROR_NONE) {
            return true;
        }
        if (inst_reads_reg64(&xedd, parent)) {
            return true;
        }

        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (category == XED_CATEGORY_CALL ||
            category == XED_CATEGORY_RET ||
            category == XED_CATEGORY_UNCOND_BR ||
            category == XED_CATEGORY_COND_BR ||
            category == XED_CATEGORY_SYSCALL ||
            category == XED_CATEGORY_SYSRET ||
            category == XED_CATEGORY_INTERRUPT) {
            return true;
        }

        xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&xedd);
        bool merges = (iclass == XED_ICLASS_MOVSS ||
                       iclass == XED_ICLASS_MOVSD_XMM) &&
                      xed_decoded_inst_number_of_memory_operands(&xedd) == 0;
        const xed_inst_t *xi = xed_decoded_inst_inst(&xedd);
        unsigned nops = xed_inst_noperands(xi);
        for (unsigned i = 0; i < nops && !merges; ++i) {
            const xed_operand_t *op = xed_inst_operand(xi, i);
            xed_operand_enum_t name = xed_operand_name(op);
            if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
                continue;
            }
            xed_reg_enum_t wr = xed_decoded_inst_get_reg(&xedd, name);
            if (xed_get_largest_enclosing_register(wr) == parent &&
                xed_get_register_width_bits64(wr) >= value_bits) {
                return false;
            }
        }

        offset += xed_decoded_inst_get_length(&xedd);
    }

    return true;
}

// True when the consumer still encodes with `src_name` replaced by the load's
// memory operand -- that is, when the memory form of this instruction exists
// and takes its operand in that slot. Asking XED to build it is what keeps the
// check from carrying a hand-written table of which SIMD iclasses have an
// xmm/m128 form, and it answers the operand-position question for free: a
// VEX source that is not the last one produces no encoding, so the wrong slot
// refuses itself. The result is decoded back and required to be the same
// operation reading exactly one memory operand, so an encoder that reached a
// different iform cannot be mistaken for success.
//
// With `mem_name` different from `src_name` the two sources are commuted
// first: memory goes to `mem_name` and the register that was there moves to
// `src_name`. See load_foldable_into_commuted_vecop.
static bool vecop_takes_memory_source(const xed_decoded_inst_t *consumer,
                                      const xed_decoded_inst_t *load,
                                      xed_operand_enum_t src_name,
                                      xed_operand_enum_t mem_name)
{
    xed_state_t dstate;
    dstate.mmode = XED_MACHINE_MODE_LONG_64;
    dstate.stack_addr_width = XED_ADDRESS_WIDTH_64b;

    xed_encoder_operand_t ops[4];
    unsigned nops = 0;

    const xed_inst_t *xi = xed_decoded_inst_inst(consumer);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        if (xed_operand_operand_visibility(op) != XED_OPVIS_EXPLICIT) {
            continue;
        }
        if (nops >= sizeof(ops) / sizeof(ops[0])) {
            return false;
        }
        xed_operand_enum_t name = xed_operand_name(op);
        if (name == src_name && name != mem_name) {
            ops[nops++] = xed_reg(xed_decoded_inst_get_reg(consumer, mem_name));
            continue;
        }
        if (name == mem_name) {
            xed_int64_t disp =
                xed_decoded_inst_get_memory_displacement(load, 0);
            xed_reg_enum_t base = xed_decoded_inst_get_base_reg(load, 0);
            unsigned disp_bits;
            if (base == XED_REG_RIP || base == XED_REG_EIP) {
                disp_bits = 32;
            } else if (disp == 0 &&
                       base != XED_REG_RBP && base != XED_REG_R13 &&
                       base != XED_REG_EBP && base != XED_REG_R13D) {
                disp_bits = 0;
            } else if (disp >= INT8_MIN && disp <= INT8_MAX) {
                disp_bits = 8;
            } else {
                disp_bits = 32;
            }
            ops[nops++] = xed_mem_bisd(base,
                xed_decoded_inst_get_index_reg(load, 0),
                xed_decoded_inst_get_scale(load, 0),
                xed_disp(disp, disp_bits),
                xed_decoded_inst_get_memory_operand_length(load, 0) * 8);
            continue;
        }
        switch (name) {
        case XED_OPERAND_REG0:
        case XED_OPERAND_REG1:
        case XED_OPERAND_REG2:
        case XED_OPERAND_REG3:
            ops[nops++] = xed_reg(xed_decoded_inst_get_reg(consumer, name));
            break;
        case XED_OPERAND_IMM0:
            ops[nops++] = xed_imm0(
                xed_decoded_inst_get_unsigned_immediate(consumer),
                xed_decoded_inst_get_immediate_width_bits(consumer));
            break;
        default:
            return false;
        }
    }

    xed_encoder_instruction_t enc;
    xed_inst(&enc, dstate, xed_decoded_inst_get_iclass(consumer), 0, nops, ops);

    xed_encoder_request_t req;
    xed_encoder_request_zero_set_mode(&req, &dstate);
    if (!xed_convert_to_encoder_request(&req, &enc)) {
        return false;
    }
    uint8_t out[XED_MAX_INSTRUCTION_BYTES];
    unsigned int olen = 0;
    if (xed_encode(&req, out, sizeof(out), &olen) != XED_ERROR_NONE) {
        return false;
    }
    xed_decoded_inst_t reenc;
    decode_init(&reenc);
    if (xed_decode(&reenc, out, olen) != XED_ERROR_NONE) {
        return false;
    }
    return xed_decoded_inst_get_iclass(&reenc) ==
               xed_decoded_inst_get_iclass(consumer) &&
           xed_decoded_inst_number_of_memory_operands(&reenc) == 1;
}

// A vector load whose only use is the next vector instruction's source operand
// is one instruction, since the SIMD two- and three-operand forms take that
// operand from memory directly:
//
//   movaps xmm2, [rip+A] ; mulps xmm8, xmm2   ->   mulps xmm8, [rip+A]
//
// This is "load foldable into ALU" with the consumer set widened past the
// general-purpose ALU, and it inherits that check's dataflow argument intact:
// the memory is read once at the same address and width, in the same position
// relative to the consumer's write, so a fault lands where it did; the loaded
// register must appear in the consumer exactly once and READ-ONLY, making it
// the operand that becomes memory; and it must be dead afterward.
//
// What is new is alignment, and it resolves unusually cleanly. A legacy SSE
// instruction with a memory operand requires 16-byte alignment and #GPs
// otherwise, which looks like a blocker until one notices which instruction
// the fold deletes: MOVAPS/MOVAPD/MOVDQA carry the same requirement, so the
// original already faults on a misaligned address and folding introduces no
// new fault. The instruction being removed is the one that proved the
// precondition of the instruction that survives. MOVUPS/MOVDQU/LDDQU prove
// nothing, so those may fold only into a VEX consumer, whose memory operands
// carry no alignment requirement at all -- that asymmetry is the one gate
// here without a counterpart in the scalar check.
//
// EVEX is skipped on both sides, as elsewhere, rather than reasoning about
// masking and broadcast. A vector move consumer is excluded: folding a load
// into a move yields another move. The consumer may not write a
// general-purpose register the load's address is built from, which drops the
// extraction instructions that would otherwise reach the encodability test.
//
// The deadness gate is what sizes this check, and it removes 94% of the
// shape: 9,298 adjacent libxul sites yield 541, because 6,670 of them read
// the loaded register again. That is the register allocator being right
// rather than the proof being timid -- a vector constant is held in a
// register precisely because it is used more than once, and folding would
// turn one load into N. What survives is the single-use constant: 539 of the
// 541 are RIP-relative constant-pool loads, and the modal site is a
// vectorized polynomial kernel cycling coefficients through one scratch,
// where the next coefficient's load is itself what proves the previous one
// dead.
// The window checks that tools/shapescan sizes take an optional `why`. It is
// left untouched when the pattern does not match at all, and set to the name
// of the gate that refused when the pattern matched but the rewrite is not
// available. The dispatcher passes NULL and behaves exactly as before; the
// tool passes a pointer and gets the refusal breakdown that turns a bare
// shape count into an explanation. See tools/shapescan.c.
#define REFUSE(why_) \
    do { if (why != NULL) { *why = (why_); } return false; } while (0)

// A constant materialized into a register that another register provably
// still holds: `mov r10d, 0x2 ; mov edi, 0x2` is `mov edi, r10d`, three
// bytes against five, and against ten where the immediate needed a movabs.
// The copy is shorter at every width, there being no imm8 form of MOV.
//
// This is the one check here that carries state across the scan, because
// the rewrite's precondition is about a value rather than a pattern. The map
// is deliberately small and loses toward not-a-finding:
//
//   * only the 32- and 64-bit `mov r, imm` forms are recorded, as the full
//     64-bit contents the write leaves behind -- a 32-bit write zero-extends,
//     so `mov eax, 5` really does establish RAX = 5, where `mov al, 5` says
//     nothing about the other 56 bits and is not tracked at all;
//   * every register an instruction writes is cleared;
//   * the whole map is cleared at a call, at any control transfer, at a
//     branch target and at a decode error, since a register's contents
//     cannot be carried across an edge this scan cannot see.
//
// What survives is therefore a value provably present on every path that
// reaches the site, which is also why the copy needs no liveness argument:
// nothing has written the source since it was set.
//
// Two findings come out of one walk. When the register still holding the
// value is the *destination*, the MOV writes what is already there and is
// dead outright -- reported unconditionally, since deleting it raises no
// question about anything. Otherwise the rewrite is a copy, and that one is
// target-gated: it replaces an independent immediate with a dependent move,
// so it wants a core that eliminates register copies at rename. Without
// that, `mov r10d, 2 ; mov edi, 2` is two one-cycle instructions free to
// issue together and the rewrite serializes them, trading a cycle for two
// bytes.
//
// Measured: 33,248 copy sites and 246 dead ones across the corpus, libxul
// supplying 32,177 and 189. Unusually for this tool the conditions cost
// almost nothing -- 97% of the shape survives -- because the population was
// defined by the precondition rather than by a pattern.
#define CONST_SLOTS 16

struct const_map {
    bool known[CONST_SLOTS];
    uint64_t value[CONST_SLOTS];
    size_t at[CONST_SLOTS];             // the MOV that loaded it
};

// The 16 architectural GPRs, or -1 for anything else.
static int const_slot(xed_reg_enum_t r)
{
    xed_reg_enum_t p = xed_get_largest_enclosing_register(r);
    if (p < XED_REG_RAX || p > XED_REG_R15) {
        return -1;
    }
    return (int) (p - XED_REG_RAX);
}

// The 64-bit contents a `mov r, imm` leaves in its destination, or false if
// this is not one of the forms worth tracking.
static bool const_mov_value(const xed_decoded_inst_t *d, int *slot,
                            uint64_t *value)
{
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(d) != 0 ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d))) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    unsigned w = xed_decoded_inst_get_operand_width(d);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR || (w != 32 && w != 64)) {
        return false;
    }
    *slot = const_slot(dest);
    if (*slot < 0) {
        return false;
    }
    // The three forms leave three different values behind, and conflating
    // them is a false positive rather than a missed finding: `mov edx,
    // 0xffffffff` leaves 0x00000000ffffffff because a 32-bit write
    // zero-extends, while `mov rdx, -1` is an imm32 the instruction
    // sign-extends to 0xffffffffffffffff. Reading the raw immediate for both
    // makes them compare equal, which is glibc's `mov edx, 0xffffffff ; ...
    // ; mov rdx, -1` reported as a redundant move of a value the register
    // does not hold.
    uint64_t raw = xed_decoded_inst_get_unsigned_immediate(d);
    if (w == 32) {
        *value = raw & 0xffffffffu;
    } else if (xed_decoded_inst_get_immediate_width_bits(d) == 64) {
        *value = raw;                               // movabs
    } else {
        *value = (uint64_t) (int64_t) (int32_t) raw;    // imm32, sign-extended
    }
    return true;
}

enum const_verdict {
    CONST_NONE,
    CONST_DEAD,         // the destination already holds it: delete the MOV
    CONST_COPYABLE,     // another register holds it: MOV rD, rS
};

// One step of the walk: judge the instruction at `offset`, then fold it into
// the map. Called once per decoded instruction, in order, by the dispatcher
// and by tools/shapescan alike.
static enum const_verdict const_remat_step(struct const_map *map,
                                           const uint8_t *branch_targets,
                                           size_t offset, size_t next,
                                           const xed_decoded_inst_t *d,
                                           size_t *source)
{
    if (branch_target_in(branch_targets, offset, next)) {
        memset(map, 0, sizeof(*map));   // another path reaches here
    }

    enum const_verdict verdict = CONST_NONE;
    int slot = -1;
    uint64_t value = 0;
    if (const_mov_value(d, &slot, &value)) {
        for (int i = 0; i < CONST_SLOTS; ++i) {
            if (!map->known[i] || map->value[i] != value) {
                continue;
            }
            if (i == slot) {
                verdict = CONST_DEAD;   // the stronger claim wins outright
                *source = map->at[i];
                break;
            }
            // Zero is the shipped "suboptimal MOV zero" finding, whose XOR
            // is strictly better than a copy: two bytes rather than three,
            // and it breaks the dependency chain where the copy creates one.
            // A zero the destination already holds is still dead, so only
            // the copy arm defers.
            if (value != 0) {
                verdict = CONST_COPYABLE;
                *source = map->at[i];
            }
        }
    }

    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        if (!xed_operand_is_register(nm) || !xed_operand_written(op)) {
            continue;
        }
        int w = const_slot(xed_decoded_inst_get_reg(d, nm));
        if (w >= 0) {
            map->known[w] = false;
        }
    }
    if (slot >= 0) {
        map->known[slot] = true;
        map->value[slot] = value;
        map->at[slot] = offset;
    }

    switch (xed_decoded_inst_get_category(d)) {
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_COND_BR:
    case XED_CATEGORY_INTERRUPT:
    case XED_CATEGORY_SYSCALL:
        memset(map, 0, sizeof(*map));
        break;
    default:
        break;
    }
    return verdict;
}

// The GPRs whose bits 63:8 are zero on every path reaching an instruction,
// for setcc_add_carry_foldable: bit n is RAX + n. The dispatcher clears the
// mask at a branch target and a decode resync, judges the instruction
// against it, then steps it over the instruction here. A zero idiom at 32
// or 64 bits, a MOVZX from a byte into 32 or 64 bits and a MOV of a constant
// below 256 set a register's bit; a write of its low byte (SETcc AL) keeps
// it; any other write clears it, conditional ones included, and so does
// every call, return, unconditional jump, interrupt and syscall. A
// conditional branch keeps the mask: the instruction after it is reached by
// falling through, and if also by the branch it is a branch target.
static uint16_t upper_zero_step(uint16_t mask, const xed_decoded_inst_t *d)
{
    switch (xed_decoded_inst_get_category(d)) {
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_INTERRUPT:
    case XED_CATEGORY_SYSCALL:
    case XED_CATEGORY_SYSRET:
        return 0;
    default:
        break;
    }

    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        if (!xed_operand_is_register(nm) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(d, nm);
        int w = const_slot(r);
        if (w < 0) {
            continue;
        }
        bool low8 = xed_get_register_width_bits64(r) == 8 &&
                    r != XED_REG_AH && r != XED_REG_BH && r != XED_REG_CH &&
                    r != XED_REG_DH;
        if (!low8) {
            mask &= (uint16_t) ~(1u << w);
        }
    }

    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    int slot = -1;
    uint64_t value = 0;
    if (xed_decoded_inst_number_of_memory_operands(d) == 0 &&
        (ic == XED_ICLASS_XOR || ic == XED_ICLASS_SUB) &&
        dest == xed_decoded_inst_get_reg(d, XED_OPERAND_REG1) &&
        xed_reg_class(dest) == XED_REG_CLASS_GPR &&
        xed_get_register_width_bits64(dest) >= 32) {
        slot = const_slot(dest);
    } else if (ic == XED_ICLASS_MOVZX &&
               xed_reg_class(dest) == XED_REG_CLASS_GPR &&
               xed_get_register_width_bits64(dest) >= 32 &&
               xed_decoded_inst_operand_length_bits(d, 1) == 8) {
        slot = const_slot(dest);
    } else if (const_mov_value(d, &slot, &value) && value >= 256) {
        slot = -1;
    }
    if (slot >= 0) {
        mask |= (uint16_t) (1u << slot);
    }
    return mask;
}


// The frame-slot table: what each recently accessed stack slot is known to
// hold, carried forward one instruction at a time like the constant map
// above, so that a load or store can be judged against it. This is where
// x86lint stops holding the line that no finding changes the set of memory
// accesses -- the line riscvlint never drew -- and the restriction to frame
// slots is the whole of the argument for crossing it.
//
// A slot is [RSP + disp], or [RBP + disp] where RBP is provably this
// function's frame pointer, with no index and no segment override. Such a
// slot is private to its thread and is never device memory, so a load of it
// that is dropped cannot be an MMIO read, cannot race another thread, and
// cannot be the relaxed or seq_cst atomic load that x86 spells as a plain
// MOV. None of that holds for a global or a pointer target, and there the
// shape is worse than unprovable: a plain load surviving -O2 next to its
// twin is one the source told the compiler not to merge, which is what
// issue #29 found when it sampled libxul's heap reloads -- 14 of 14 atomic.
// riscvlint's window takes any base for its reloads and ends at the fences
// and AMOs RISC-V spells its acquire loads with; x86 has no such marker on a
// load, so here the frame is the only place a claim is made at all. The
// residual risk is a `volatile` local, the setjmp pattern, which no
// encoding tells apart from a spill the allocator reloaded without noticing
// the value was still in a register.
//
// RBP is a frame pointer only where `mov rbp, rsp` made it one, and only in
// that function: an -O2 build without frame pointers allocates RBP like
// any callee-saved register, and a reload through it there is a reload
// through a heap pointer. So the table tracks RBP's role (enum frame_rbp)
// and takes RBP-based slots only while it is FRAME. Any other write to RBP
// ends that, and so does a function entry -- a direct-call target, an
// ENDBR64, the start of an installed function, or INT3 padding -- since
// RBP there is the caller's. The epilogue's own `pop rbp` or `leave` ends it
// only until the RET or JMP that follows: code laid out after the epilogue
// is reached from the body, where RBP was still the frame pointer. What the
// scan cannot see is an entry with none of those marks, reached only
// indirectly in a binary without IBT or symbols, whose first RBP-based
// access precedes its own write to RBP in layout order. That is the
// "edges the sweep cannot see" risk of design.md, in one more form.
//
// A record's claims are dropped, toward not-a-finding, by:
//   * a write to the register holding the value (`held`), at any width;
//   * a write to the base register, which moves every slot based on it;
//   * a store that may overlap the slot: through the same base, a
//     non-disjoint byte range; through anything else -- another base, an
//     index, a segment, RIP -- anywhere at all, since the slot's address may
//     have escaped;
//   * any instruction whose memory access XED cannot place: a stack push or
//     pop (XED reports PUSH's slot as [RSP+0], which is not where it lands),
//     two memory operands, an XSAVE-sized operand;
//   * a LOCK prefix or a fence, which riscvlint treats as ending its window
//     too;
//   * a call, any unconditional transfer, an interrupt or a syscall, a
//     branch target (another path arrives with other contents) and a decode
//     error.
// A conditional branch drops nothing: the instruction the claim is used at
// is reached by falling through, so everything recorded here ran, and if it
// is also reached by a branch it is a branch target and the table is
// already empty there.
//
// The second claim a record makes, that a MOV store is `unread`, has a
// shorter life, because it is about every path rather than the one walked:
// a conditional branch ends it (on the taken path the overwrite never
// happens), and so does any read that may overlap the slot, any access
// through another address (which may read the slot, or fault into a handler
// that does -- Go's nil checks are such accesses, and a deferred call reads
// the panicking frame), and a divide, which can fault the same way.
#define FRAME_RECORDS 16

struct frame_record {
    bool used;
    bool held;          // `data` holds what this access left in the slot
    bool unread;        // a MOV store nothing can have read, no branch since
    bool constant;      // the slot holds `value`, stored as an immediate
    bool store;         // armed by a store, not a load
    xed_reg_enum_t base;        // XED_REG_RSP or XED_REG_RBP
    int64_t disp;
    unsigned width;             // bytes
    xed_reg_enum_t data;        // largest enclosing register
    uint64_t value;             // the bytes an immediate store wrote
    unsigned family;            // an XMM store's vexvalid: 0, 1 or 2
    size_t offset;              // the access that armed the record
};

enum frame_rbp {
    FRAME_RBP_UNKNOWN,  // RBP may be anything
    FRAME_RBP_FRAME,    // RBP is this function's frame pointer
    FRAME_RBP_EPILOGUE, // restored for the return; FRAME again past it
};

struct frame_table {
    struct frame_record rec[FRAME_RECORDS];
    enum frame_rbp rbp;
};

// Drop every claim, keeping what is known about RBP's role.
static void frame_table_clear(struct frame_table *t)
{
    memset(t->rec, 0, sizeof(t->rec));
}

// Drop every claim and RBP's role with them: a function entry, or a point
// the scan cannot connect to what it saw before.
static void frame_table_reset(struct frame_table *t)
{
    frame_table_clear(t);
    t->rbp = FRAME_RBP_UNKNOWN;
}

enum frame_place {
    FRAME_NONE,         // no memory access
    FRAME_SLOT,         // a frame slot, at a known base, offset and width
    FRAME_ELSEWHERE,    // somewhere that may be any slot
    FRAME_ANYWHERE,     // an access XED's operand does not describe
};

static bool frame_byte_ranges_overlap(int64_t a, unsigned aw, int64_t b,
                                      unsigned bw)
{
    return a < b + (int64_t) bw && b < a + (int64_t) aw;
}

// Where the instruction's memory access lands, and whether it reads or
// writes there.
static enum frame_place frame_access(const struct frame_table *t,
                                     const xed_decoded_inst_t *d,
                                     xed_reg_enum_t *base, int64_t *disp,
                                     unsigned *width, bool *read, bool *write)
{
    unsigned nmem = xed_decoded_inst_number_of_memory_operands(d);
    if (nmem == 0) {
        return FRAME_NONE;
    }
    // A multi-byte NOP's ModRM names an address it never touches.
    switch (xed_decoded_inst_get_category(d)) {
    case XED_CATEGORY_NOP:
    case XED_CATEGORY_WIDENOP:
        return FRAME_NONE;
    case XED_CATEGORY_PUSH:
    case XED_CATEGORY_POP:
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_RET:
        return FRAME_ANYWHERE;
    default:
        break;
    }
    if (nmem > 1) {
        return FRAME_ANYWHERE;
    }
    *read = xed_decoded_inst_mem_read(d, 0);
    *write = xed_decoded_inst_mem_written(d, 0);
    if (!*read && !*write) {
        return FRAME_NONE;              // LEA's address generation
    }
    // ENTER and LEAVE move RSP as part of the access; the categories above
    // catch the rest of the stack instructions.
    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        if (!xed_operand_is_register(nm) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(d, nm);
        if (r == XED_REG_STACKPUSH || r == XED_REG_STACKPOP ||
            xed_get_largest_enclosing_register(r) == XED_REG_RSP) {
            return FRAME_ANYWHERE;
        }
    }
    *width = xed_decoded_inst_get_memory_operand_length(d, 0);
    if (*width == 0 || *width > 64) {
        return FRAME_ANYWHERE;          // XSAVE and kin
    }
    xed_reg_enum_t seg = xed_decoded_inst_get_seg_reg(d, 0);
    xed_reg_enum_t b = xed_decoded_inst_get_base_reg(d, 0);
    if (seg == XED_REG_FS || seg == XED_REG_GS ||
        xed_decoded_inst_get_index_reg(d, 0) != XED_REG_INVALID ||
        !(b == XED_REG_RSP ||
          (b == XED_REG_RBP && t->rbp == FRAME_RBP_FRAME))) {
        return FRAME_ELSEWHERE;
    }
    *base = b;
    *disp = xed_decoded_inst_get_memory_displacement(d, 0);
    return FRAME_SLOT;
}

// A plain MOV between a 32- or 64-bit GPR and a frame slot: the accesses
// whose register afterwards holds exactly the slot's bytes (zero-extended,
// for the 32-bit load). *data is that register's largest enclosing form.
static bool frame_gpr_move(const struct frame_table *t,
                           const xed_decoded_inst_t *d, bool *store,
                           xed_reg_enum_t *base, int64_t *disp,
                           unsigned *width, xed_reg_enum_t *data)
{
    if (xed_decoded_inst_get_iclass(d) != XED_ICLASS_MOV) {
        return false;
    }
    bool read, write;
    if (frame_access(t, d, base, disp, width, &read, &write) != FRAME_SLOT ||
        (*width != 4 && *width != 8)) {
        return false;
    }
    // XED names the register REG0 in both directions; an immediate store
    // has none.
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (r == XED_REG_INVALID || xed_reg_class(r) != XED_REG_CLASS_GPR ||
        xed_get_register_width_bits64(r) != *width * 8) {
        return false;
    }
    *store = write;
    *data = xed_get_largest_enclosing_register(r);
    return true;
}

// The record for this exact slot that a store armed, or a load, if any. A
// slot keeps one of each, as riscvlint's window does, because the two make
// different claims: after `mov [rsp+8], eax ; mov ecx, [rsp+8]` both EAX and
// ECX hold the slot's bytes, and only the store's record can say the slot
// is unread.
static struct frame_record *frame_find(struct frame_table *t,
                                       xed_reg_enum_t base, int64_t disp,
                                       unsigned width, bool store)
{
    for (int i = 0; i < FRAME_RECORDS; ++i) {
        struct frame_record *r = &t->rec[i];
        if (r->used && r->base == base && r->disp == disp &&
            r->width == width && r->store == store) {
            return r;
        }
    }
    return NULL;
}

enum frame_verdict {
    FRAME_VERDICT_NONE,
    FRAME_VERDICT_RELOAD,       // another register holds what a load reloads
    FRAME_VERDICT_FORWARD,      // a load reads back what a store just wrote
    FRAME_VERDICT_HELD,         // a load into the register already holding it
    FRAME_VERDICT_DEAD_STORE,   // a store overwriting an unread one
    FRAME_VERDICT_SILENT_STORE, // a store of the bytes the slot already holds
    FRAME_VERDICT_BITCAST,      // a value crossing register files via a slot
};

// A scalar move between an XMM register and a frame slot at 4 or 8 bytes,
// unmasked: MOVD/MOVQ/MOVSS/MOVSD and their VEX and EVEX forms. Every one
// moves exactly the low 32 or 64 bits of the register, and a load zeroes
// the rest of the low lane as MOVD/MOVQ from a GPR does -- legacy forms
// leaving the upper lanes alone, VEX and EVEX zeroing them, in both cases
// alike. *data is the register's largest enclosing form.
static bool frame_xmm_move(const struct frame_table *t,
                           const xed_decoded_inst_t *d, bool *store,
                           xed_reg_enum_t *base, int64_t *disp,
                           unsigned *width, xed_reg_enum_t *data)
{
    switch (xed_decoded_inst_get_iclass(d)) {
    case XED_ICLASS_MOVD:
    case XED_ICLASS_MOVQ:
    case XED_ICLASS_MOVSS:
    case XED_ICLASS_MOVSD_XMM:
    case XED_ICLASS_VMOVD:
    case XED_ICLASS_VMOVQ:
    case XED_ICLASS_VMOVSS:
    case XED_ICLASS_VMOVSD:
        break;
    default:
        return false;
    }
    bool read, write;
    if (xed_decoded_inst_masking(d) ||
        frame_access(t, d, base, disp, width, &read, &write) != FRAME_SLOT ||
        (*width != 4 && *width != 8)) {
        return false;
    }
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_XMM) {
        return false;
    }
    *store = write;
    *data = xed_get_largest_enclosing_register(r);
    return true;
}

// The length of MOVD/MOVQ between `gpr` and `xmm` (both largest enclosing)
// in encoding family `family` (vexvalid 0, 1 or 2) -- the family of the
// vector half of the pair, so the rewrite introduces no SSE/AVX mix: legacy
// 66 [REX] 0F 6E/7E /r, VEX in two bytes unless W or the GPR's B bit asks
// for three, EVEX always four.
static unsigned frame_xmm_transfer_length(unsigned family, xed_reg_enum_t gpr,
                                          xed_reg_enum_t xmm, unsigned width)
{
    bool high_gpr = gpr >= XED_REG_R8 && gpr <= XED_REG_R15;
    unsigned x = (unsigned) (xmm - XED_REG_ZMM0);
    switch (family) {
    case 0:
        return 4 + (width == 8 || high_gpr || x >= 8 ? 1 : 0);
    case 1:
        return width == 8 || high_gpr ? 5 : 4;
    default:
        return 6;
    }
}

// The bytes a MOV store of an immediate writes, truncated to its width: the
// 64-bit form sign-extends its imm32. False for any other store.
static bool frame_store_constant(const xed_decoded_inst_t *d, unsigned width,
                                 uint64_t *value)
{
    if (!xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(d))) {
        return false;
    }
    uint64_t v = (uint64_t) xed_decoded_inst_get_signed_immediate(d);
    *value = width >= 8 ? v : v & ((UINT64_C(1) << (width * 8)) - 1);
    return true;
}

// A plain MOV store to a frame slot, of a register at any width or of an
// immediate: the stores whose only effect is the bytes they write.
static bool frame_mov_store(const struct frame_table *t,
                            const xed_decoded_inst_t *d, xed_reg_enum_t *base,
                            int64_t *disp, unsigned *width)
{
    bool read, write;
    return xed_decoded_inst_get_iclass(d) == XED_ICLASS_MOV &&
        frame_access(t, d, base, disp, width, &read, &write) == FRAME_SLOT &&
        write && !read;
}

// Fold one instruction into the table, after it has been judged.
static void frame_observe(struct frame_table *t, size_t offset,
                          const xed_decoded_inst_t *d)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(d);

    // Read the access before RBP's role can change under it: `mov rbp,
    // [rbp-8]` loads through the frame pointer it is about to replace.
    xed_reg_enum_t mbase = XED_REG_INVALID;
    int64_t mdisp = 0;
    unsigned mwidth = 0;
    bool mread = false, mwrite = false;
    enum frame_place place = frame_access(t, d, &mbase, &mdisp, &mwidth,
                                          &mread, &mwrite);
    bool gstore = false;
    xed_reg_enum_t gbase, gdata;
    int64_t gdisp;
    unsigned gwidth;
    bool gmove = frame_gpr_move(t, d, &gstore, &gbase, &gdisp, &gwidth,
                                &gdata);

    // 1. Register writes, so that a load's own destination is cleared
    //    before the load records itself into it.
    bool base_written = false;
    const xed_inst_t *xi = xed_decoded_inst_inst(d);
    for (unsigned i = 0; i < xed_inst_noperands(xi); ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t nm = xed_operand_name(op);
        if (!xed_operand_is_register(nm) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t w = xed_decoded_inst_get_reg(d, nm);
        if (w == XED_REG_STACKPUSH || w == XED_REG_STACKPOP) {
            w = XED_REG_RSP;
        }
        w = xed_get_largest_enclosing_register(w);
        if (w == XED_REG_INVALID) {
            continue;
        }
        for (int j = 0; j < FRAME_RECORDS; ++j) {
            struct frame_record *r = &t->rec[j];
            if (r->data == w) {
                r->held = false;
            }
            // Moving the base moves every slot named through it.
            if (r->base == w) {
                r->used = false;
            }
        }
        if (w == mbase) {
            base_written = true;
        }
        if (w == XED_REG_RBP) {
            bool fp = ic == XED_ICLASS_MOV &&
                xed_decoded_inst_get_reg(d, XED_OPERAND_REG0) ==
                    XED_REG_RBP &&
                xed_decoded_inst_get_reg(d, XED_OPERAND_REG1) == XED_REG_RSP;
            bool restore = ic == XED_ICLASS_LEAVE ||
                (ic == XED_ICLASS_POP &&
                 xed_decoded_inst_get_reg(d, XED_OPERAND_REG0) ==
                     XED_REG_RBP);
            if (fp) {
                t->rbp = FRAME_RBP_FRAME;
            } else if (restore && t->rbp == FRAME_RBP_FRAME) {
                t->rbp = FRAME_RBP_EPILOGUE;
            } else {
                t->rbp = FRAME_RBP_UNKNOWN;
            }
        }
    }

    // VZEROALL zeroes every vector register and XED's operand list does not
    // say so; VZEROUPPER leaves the low lanes a claim is about.
    if (ic == XED_ICLASS_VZEROALL) {
        for (int j = 0; j < FRAME_RECORDS; ++j) {
            if (xed_reg_class(t->rec[j].data) == XED_REG_CLASS_ZMM) {
                t->rec[j].held = false;
            }
        }
    }

    // 2. The memory access.
    switch (place) {
    case FRAME_NONE:
        break;
    case FRAME_ANYWHERE:
        frame_table_clear(t);
        break;
    case FRAME_ELSEWHERE:
        // An access anywhere else may read the slot through an escaped
        // address, and may fault into a handler that does: Go's nil checks
        // are exactly such loads and stores, and a deferred call reads the
        // panicking frame. Either way the earlier store is not dead.
        for (int j = 0; j < FRAME_RECORDS; ++j) {
            t->rec[j].unread = false;
            if (mwrite) {
                t->rec[j].held = false;
                t->rec[j].constant = false;
            }
        }
        break;
    case FRAME_SLOT:
        if (mread) {
            // A read through the same base misses the slot only where the
            // ranges are disjoint; through the other frame base nothing is
            // provable, RSP and RBP naming one frame.
            for (int j = 0; j < FRAME_RECORDS; ++j) {
                struct frame_record *r = &t->rec[j];
                if (r->used && (r->base != mbase ||
                    frame_byte_ranges_overlap(r->disp, r->width, mdisp,
                                              mwidth))) {
                    r->unread = false;
                }
            }
        }
        if (mwrite) {
            for (int j = 0; j < FRAME_RECORDS; ++j) {
                struct frame_record *r = &t->rec[j];
                if (r->used && (r->base != mbase ||
                    frame_byte_ranges_overlap(r->disp, r->width, mdisp,
                                              mwidth))) {
                    r->held = false;
                    r->constant = false;
                }
            }
        }
        break;
    }

    // 3. Arm a record for a plain GPR move or MOV store, unless the move
    //    replaced the register the address was formed from: `mov rbp,
    //    [rbp-8]` leaves nothing that can name the slot it read. A store of
    //    an immediate or a narrow register holds nothing in a register, but
    //    is still a store a later one can make dead.
    xed_reg_enum_t sbase;
    int64_t sdisp;
    unsigned swidth;
    bool mstore = frame_mov_store(t, d, &sbase, &sdisp, &swidth);
    // A scalar XMM store holds its register's low bits in the slot just as
    // a GPR store does; only the bit-cast row reads that claim.
    bool xstore = false;
    xed_reg_enum_t xbase, xdata;
    int64_t xdisp;
    unsigned xwidth;
    if (!gmove && !mstore &&
        frame_xmm_move(t, d, &xstore, &xbase, &xdisp, &xwidth, &xdata) &&
        xstore) {
        gmove = true;
        gstore = true;
        gbase = xbase;
        gdisp = xdisp;
        gwidth = xwidth;
        gdata = xdata;
    }
    if ((gmove || mstore) && !base_written) {
        xed_reg_enum_t kbase = gmove ? gbase : sbase;
        int64_t kdisp = gmove ? gdisp : sdisp;
        unsigned kwidth = gmove ? gwidth : swidth;
        bool kstore = gmove ? gstore : true;
        struct frame_record *r = frame_find(t, kbase, kdisp, kwidth, kstore);
        for (int j = 0; r == NULL && j < FRAME_RECORDS; ++j) {
            if (!t->rec[j].used || (!t->rec[j].held && !t->rec[j].unread &&
                                    !t->rec[j].constant)) {
                r = &t->rec[j];
            }
        }
        uint64_t value = 0;
        bool constant = mstore && frame_store_constant(d, kwidth, &value);
        if (r != NULL) {       // full: stop recording, which stays sound
            *r = (struct frame_record) {
                .used = true,
                .held = gmove,
                .unread = mstore,
                .constant = constant,
                .value = value,
                .family = xstore ? xed3_operand_get_vexvalid(d) : 0,
                .store = kstore,
                .base = kbase,
                .disp = kdisp,
                .width = kwidth,
                .data = gmove ? gdata : XED_REG_INVALID,
                .offset = offset,
            };
        }
    }

    // 4. Whatever can change memory or the path behind the table's back.
    if (xed_decoded_inst_get_attribute(d, XED_ATTRIBUTE_LOCKED) ||
        ic == XED_ICLASS_MFENCE || ic == XED_ICLASS_LFENCE ||
        ic == XED_ICLASS_SFENCE) {
        frame_table_clear(t);
    }
    // A divide can fault, and a handler can read the frame (a JIT's
    // implicit division check deoptimizes from exactly that signal).
    if (ic == XED_ICLASS_DIV || ic == XED_ICLASS_IDIV) {
        for (int j = 0; j < FRAME_RECORDS; ++j) {
            t->rec[j].unread = false;
        }
    }
    switch (xed_decoded_inst_get_category(d)) {
    case XED_CATEGORY_COND_BR:
        // "Dead" means the overwrite is certain, and on the taken path it
        // does not happen. A held value is not affected: the instruction
        // that would use it is reached by falling through.
        for (int j = 0; j < FRAME_RECORDS; ++j) {
            t->rec[j].unread = false;
        }
        break;
    case XED_CATEGORY_RET:
    case XED_CATEGORY_UNCOND_BR:
        frame_table_clear(t);
        // Past the epilogue's own transfer, layout is back in the body.
        if (t->rbp == FRAME_RBP_EPILOGUE) {
            t->rbp = FRAME_RBP_FRAME;
        }
        break;
    case XED_CATEGORY_INTERRUPT:
        // INT3 is the padding between functions as well as a trap.
        frame_table_reset(t);
        break;
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_SYSCALL:
    case XED_CATEGORY_SYSRET:
    case XED_CATEGORY_SYSTEM:
        frame_table_clear(t);
        break;
    default:
        break;
    }
}

// One step of the table: judge the instruction at `offset` against what the
// table held before it, then fold the instruction in. `entry` says the
// instruction is a function's first, where RBP is the caller's.
static enum frame_verdict frame_step(struct frame_table *t,
                                     const uint8_t *branch_targets,
                                     bool entry, size_t offset, size_t next,
                                     const xed_decoded_inst_t *d,
                                     size_t *source)
{
    if (entry) {
        frame_table_reset(t);
    } else if (branch_target_in(branch_targets, offset, next)) {
        frame_table_clear(t);           // another path reaches here
    }

    enum frame_verdict verdict = FRAME_VERDICT_NONE;
    bool store;
    xed_reg_enum_t base, data;
    int64_t disp;
    unsigned width;
    if (frame_gpr_move(t, d, &store, &base, &disp, &width, &data) &&
        !store) {
        struct frame_record *held[2] = {
            frame_find(t, base, disp, width, false),
            frame_find(t, base, disp, width, true),
        };
        struct frame_record *nearest = NULL;
        for (int k = 0; k < 2; ++k) {
            struct frame_record *r = held[k];
            if (r == NULL || !r->held ||
                xed_reg_class(r->data) != XED_REG_CLASS_GPR) {
                continue;
            }
            if (r->data == data && (!r->store || width == 8)) {
                // The destination already holds what the load would put
                // there: the same bytes loaded again at the same width, or
                // stored from it at the full width. A 32-bit store says
                // nothing of bits 63:32, which the load would zero.
                verdict = FRAME_VERDICT_HELD;
                *source = r->offset;
                break;
            }
            if (nearest == NULL || r->offset > nearest->offset) {
                nearest = r;
            }
        }
        // Otherwise the copy comes from the nearer source, one rewrite per
        // site: a load's register for a reload, or the store's source,
        // which still holds the bytes it wrote -- MOV rD, rS at the load's
        // width, which zero-extends at 32 bits exactly as the load does.
        // Read back into the register it came from, that is MOV eD, eD at
        // 32 bits; at 64 the load is a no-op, the HELD verdict above.
        if (verdict == FRAME_VERDICT_NONE && nearest != NULL) {
            verdict = nearest->store ? FRAME_VERDICT_FORWARD
                                     : FRAME_VERDICT_RELOAD;
            *source = nearest->offset;
        }
        // Stored from an XMM register: MOVD/MOVQ rD, xmm moves the same
        // bits and touches no memory. Its worth is the store-to-load round
        // trip rather than bytes, but it is refused where it would be longer
        // than the load -- a 3-byte `mov eax, [rbp-8]` against a 4-byte
        // MOVD -- which is where riscvlint draws the same line.
        struct frame_record *x = held[1];
        if (verdict == FRAME_VERDICT_NONE && x != NULL && x->held &&
            xed_reg_class(x->data) == XED_REG_CLASS_ZMM) {
            if (frame_xmm_transfer_length(x->family, data, x->data, width) <=
                xed_decoded_inst_get_length(d)) {
                verdict = FRAME_VERDICT_BITCAST;
                *source = x->offset;
            }
        }
    }

    // Loaded into an XMM register from a slot a GPR store wrote: MOVD/MOVQ
    // xmm, rS, in the load's own encoding family.
    bool xload;
    xed_reg_enum_t xdata;
    if (verdict == FRAME_VERDICT_NONE &&
        frame_xmm_move(t, d, &xload, &base, &disp, &width, &xdata) &&
        !xload) {
        struct frame_record *r = frame_find(t, base, disp, width, true);
        if (r != NULL && r->held &&
            xed_reg_class(r->data) == XED_REG_CLASS_GPR &&
            frame_xmm_transfer_length(xed3_operand_get_vexvalid(d), r->data,
                                      xdata, width) <=
                xed_decoded_inst_get_length(d)) {
            verdict = FRAME_VERDICT_BITCAST;
            *source = r->offset;
        }
    }

    // A MOV store over a slot whose last store nothing can have read, with
    // no branch between: the earlier store is dead, and is what the finding
    // names. The ranges must match exactly; a wider store would cover the
    // slot too, but the narrower record is the only one checked here.
    xed_reg_enum_t sbase;
    int64_t sdisp;
    unsigned swidth;
    if (verdict == FRAME_VERDICT_NONE &&
        frame_mov_store(t, d, &sbase, &sdisp, &swidth)) {
        struct frame_record *r = frame_find(t, sbase, sdisp, swidth, true);
        struct frame_record *l = frame_find(t, sbase, sdisp, swidth, false);
        bool gpr = frame_gpr_move(t, d, &store, &base, &disp, &width, &data);
        uint64_t value;
        if (r != NULL && r->unread) {
            *source = r->offset;
            verdict = FRAME_VERDICT_DEAD_STORE;
        } else if ((r != NULL && r->held && gpr && r->data == data) ||
                   (l != NULL && l->held && gpr && l->data == data) ||
                   (r != NULL && r->constant &&
                    frame_store_constant(d, swidth, &value) &&
                    r->value == value)) {
            bool by_load = l != NULL && l->held && gpr && l->data == data &&
                !(r != NULL && r->held && gpr && r->data == data);
            *source = by_load ? l->offset : r->offset;
            // Putting back what is already there is a no-op on every path
            // that reaches it, so unlike the dead store this needs no
            // overwrite and survives a branch. The bytes are what is
            // compared, not how they were read: a slot armed by a 32-bit
            // load is written back unchanged by a 32-bit store of the same
            // register. Where the earlier store is still unread the pair is
            // the dead store's instead, one rewrite per site.
            verdict = FRAME_VERDICT_SILENT_STORE;
        }
    }

    frame_observe(t, offset, d);
    return verdict;
}

// NEG then an ADD of the negated value is a SUB of the original, and the
// mirror: `neg edx ; add r14d, edx` is `sub r14d, edx`, one instruction and
// one scratch register fewer.
//
// The flags are what make this conditional rather than free. SUB's CF is a
// borrow where ADD's, on the negated operand, is an unsigned carry, and the
// two disagree on exactly that bit for every operand but zero, so they must
// be dead past the pair. The negated value dies with the instruction that
// produced it, so it must be dead too.
static bool neg_foldable_into_add_sub(const uint8_t *inst, size_t len,
                                      const uint8_t *branch_targets,
                                      size_t next,
                                      const xed_decoded_inst_t *neg,
                                      const char **why)
{
    if (xed_decoded_inst_get_iclass(neg) != XED_ICLASS_NEG ||
        xed_decoded_inst_number_of_memory_operands(neg) != 0) {
        return false;
    }
    xed_reg_enum_t negated = xed_decoded_inst_get_reg(neg, XED_OPERAND_REG0);
    if (xed_reg_class(negated) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_decoded_inst_t use;
    decode_init(&use);
    if (next >= len ||
        xed_decode(&use, inst + next, len - next) != XED_ERROR_NONE) {
        return false;
    }
    xed_iclass_enum_t uic = xed_decoded_inst_get_iclass(&use);
    if ((uic != XED_ICLASS_ADD && uic != XED_ICLASS_SUB) ||
        xed_decoded_inst_number_of_memory_operands(&use) != 0 ||
        xed_decoded_inst_get_reg(&use, XED_OPERAND_REG1) != negated) {
        return false;
    }
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(&use, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR || dest == negated) {
        return false;
    }

    size_t after = next + xed_decoded_inst_get_length(&use);
    if (branch_target_in(branch_targets, next, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (flags_live_after(inst, len, after, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    if (reg_live_after(inst, len, after,
            xed_get_largest_enclosing_register(negated))) {
        REFUSE("the negated value is live afterward");
    }
    return true;
}

// The bits a producer guarantees are zero, as the half-open range
// [*from, *upto) of its destination. armlint tracks only the lower bound,
// because an AArch64 W-form write zeroes the upper half and the guarantee
// always reaches the top of the register. x86 has no such rule -- an 8- or
// 16-bit write merges -- so the upper bound has to be carried too. Leaving
// it out is not hypothetical: `setz al` guarantees bits 7:1 are zero and
// says nothing whatever about 63:8, so it cannot make the `movzx eax, al`
// after it redundant, and that pair is the shipped "suboptimal SETcc
// zero-extension" rather than this finding.
static void zero_guarantee(const xed_decoded_inst_t *d, unsigned *from,
                           unsigned *upto)
{
    *from = 64;
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_GPR) {
        *upto = 0;
        return;
    }
    unsigned w = xed_get_register_width_bits64(dest);
    *upto = w == 32 ? 64 : w;       // a 32-bit write zero-extends

    bool has_imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(d));
    uint64_t imm = xed_decoded_inst_get_unsigned_immediate(d);
    switch (xed_decoded_inst_get_iclass(d)) {
    case XED_ICLASS_SHR:
        if (has_imm) {
            unsigned n = (unsigned) (imm & (w == 64 ? 63u : 31u));
            *from = n < w ? w - n : 0;
        }
        break;
    case XED_ICLASS_AND:
        if (has_imm) {
            // The mask the AND applies: its immediate sign-extended to the
            // operand width. `and esi, -17` encodes imm8 0xEF, read raw, but
            // clears only bit 4 (tools/rwfuzz found it read as 0xEF).
            uint64_t mask = (uint64_t) (int64_t)
                xed_decoded_inst_get_signed_immediate(d);
            unsigned ow = xed_decoded_inst_get_operand_width(d);
            if (ow < 64) {
                mask &= ((uint64_t) 1 << ow) - 1;
            }
            unsigned bits = 0;
            while (mask != 0) { mask >>= 1; ++bits; }
            *from = bits;
        }
        break;
    default:
        if (xed_decoded_inst_get_category(d) == XED_CATEGORY_SETCC) {
            *from = 1;              // 0 or 1, within the byte register alone
        }
        break;
    }
}

// A zero-extension that re-establishes bits a producer already zeroed:
//   shr eax, 24 ; movzx eax, al        the shift left only 8 bits standing
//   setz al ; and al, 1                SETcc writes 0 or 1 already
// The shipped "redundant re-extension" owns extension-after-extension, and
// MOVZX and MOVSX producers are deliberately absent here so the two do not
// report the same site. That exclusion is most of the shape: counting them
// put this at 285 on libxul against that check's own 254.
//
// Redundant when the producer's guarantee starts at or below the bit the
// consumer clears from AND reaches at least as high as the consumer writes.
// Both halves are needed, and the second is the one x86 adds.
static bool redundant_zero_extension(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t next,
                                     const xed_decoded_inst_t *producer,
                                     const char **why)
{
    unsigned from = 0, upto = 0;
    zero_guarantee(producer, &from, &upto);
    xed_reg_enum_t produced =
        xed_decoded_inst_get_reg(producer, XED_OPERAND_REG0);
    if (from >= 64 || xed_reg_class(produced) != XED_REG_CLASS_GPR ||
        xed_decoded_inst_number_of_memory_operands(producer) > 0) {
        return false;
    }
    xed_decoded_inst_t use;
    decode_init(&use);
    if (next >= len ||
        xed_decode(&use, inst + next, len - next) != XED_ERROR_NONE ||
        xed_decoded_inst_number_of_memory_operands(&use) != 0) {
        return false;
    }

    xed_reg_enum_t cdest = xed_decoded_inst_get_reg(&use, XED_OPERAND_REG0);
    xed_reg_enum_t csrc = xed_decoded_inst_get_reg(&use, XED_OPERAND_REG1);
    if (xed_reg_class(cdest) != XED_REG_CLASS_GPR) {
        return false;
    }
    unsigned cw = xed_get_register_width_bits64(cdest);
    unsigned c_upto = cw == 32 ? 64 : cw;
    unsigned c;
    xed_iclass_enum_t uic = xed_decoded_inst_get_iclass(&use);
    if (uic == XED_ICLASS_MOVZX) {
        if (xed_reg_class(csrc) != XED_REG_CLASS_GPR) {
            return false;
        }
        c = xed_get_register_width_bits64(csrc);
    } else if (uic == XED_ICLASS_AND &&
               xed_operand_values_has_immediate(
                   xed_decoded_inst_operands_const(&use))) {
        uint64_t m = xed_decoded_inst_get_unsigned_immediate(&use);
        if (m == 0 || (m & (m + 1)) != 0) {
            return false;           // not a run of low bits
        }
        c = 0;
        while (m != 0) { m >>= 1; ++c; }
        csrc = cdest;
    } else {
        return false;
    }
    xed_reg_enum_t parent = xed_get_largest_enclosing_register(produced);
    if (c >= 64 || c < from || upto < c_upto ||
        xed_get_largest_enclosing_register(cdest) != parent ||
        xed_get_largest_enclosing_register(csrc) != parent) {
        return false;
    }

    size_t after = next + xed_decoded_inst_get_length(&use);
    if (branch_target_in(branch_targets, next, after)) {
        REFUSE("a branch targets the consumer");
    }
    // AND writes the flags where dropping it writes none; MOVZX writes none
    // either way and needs no gate.
    if (uic == XED_ICLASS_AND &&
        flags_live_after(inst, len, after, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    return true;
}

// The bits of its destination's 64-bit register an instruction leaves zero,
// as a mask, and that register in *reg64; 0 when it is not a recognized
// producer. zero_guarantee's producers and MOVZX, as a mask rather than a
// range because an AND's zeros need not be contiguous. An 8- or 16-bit write
// says nothing of the bits above it; a 32-bit one zeroes 63:32.
static uint64_t known_zero_after(const xed_decoded_inst_t *d,
                                 xed_reg_enum_t *reg64)
{
    xed_reg_enum_t r = xed_decoded_inst_get_reg(d, XED_OPERAND_REG0);
    if (xed_reg_class(r) != XED_REG_CLASS_GPR ||
        (r >= XED_REG_AH && r <= XED_REG_BH)) {
        return 0;
    }
    unsigned rw = xed_get_register_width_bits64(r);
    uint64_t wm = rw >= 64 ? UINT64_MAX : (((uint64_t) 1 << rw) - 1);
    bool reg_only = xed_decoded_inst_number_of_memory_operands(d) == 0;
    bool has_imm = xed_operand_values_has_immediate(
        xed_decoded_inst_operands_const(d));
    uint64_t maybe;                     // the written bits that may be set
    switch (xed_decoded_inst_get_iclass(d)) {
    case XED_ICLASS_MOVZX: {
        unsigned sw = reg_only
            ? xed_get_register_width_bits64(
                  xed_decoded_inst_get_reg(d, XED_OPERAND_REG1))
            : 8 * xed_decoded_inst_get_memory_operand_length(d, 0);
        if (sw != 8 && sw != 16) {
            return 0;
        }
        maybe = ((uint64_t) 1 << sw) - 1;
        break;
    }
    case XED_ICLASS_AND:
        if (!reg_only || !has_imm ||
            xed_decoded_inst_get_operand_width(d) != rw) {
            return 0;
        }
        // The immediate sign-extended to the operand width, as for
        // zero_guarantee.
        maybe = (uint64_t) (int64_t)
            xed_decoded_inst_get_signed_immediate(d) & wm;
        break;
    case XED_ICLASS_SHR: {
        if (!reg_only || !has_imm) {
            return 0;
        }
        unsigned n = (unsigned) xed_decoded_inst_get_unsigned_immediate(d) &
            (rw == 64 ? 63u : 31u);
        if (n == 0) {
            return 0;
        }
        maybe = n >= rw ? 0 : wm >> n;
        break;
    }
    default:
        if (xed_decoded_inst_get_category(d) != XED_CATEGORY_SETCC ||
            !reg_only) {
            return 0;
        }
        maybe = 1;                      // 0 or 1, within the byte register
        break;
    }
    uint64_t zero = wm & ~maybe;
    if (rw == 32) {
        zero |= ~(uint64_t) 0xffffffff;
    }
    *reg64 = xed_get_largest_enclosing_register(r);
    return zero;
}

// An AND whose immediate needs four bytes only for bits the register cannot
// have set:
//   movzx eax, word [rdi] ; and eax, 0xfffe     25 fe ff 00 00
//   movzx eax, word [rdi] ; and eax, -2         83 e0 fe
// Bits 31:16 are zero after the MOVZX, so the mask's bits there are
// don't-cares, and setting them makes the mask a sign-extended imm8. (Or
// clearing them, where what is left is below 0x80.) The result is the same
// value, so every flag is too and nothing has to be dead, which is what
// this has over the byte-register narrowing of "oversized AND/OR/XOR
// immediate". The head is the producer; up to eight instructions that
// neither write the register nor leave the straight line may sit between.
// On a hit *consumer is the AND's offset.
//
// A mask the known zeros make all ones is not reported: that AND is
// redundant, the finding of "redundant zero-extension" and "suboptimal AND
// immediate". Neither is a mask the byte register would carry, nor one
// that fits an imm8 as it stands ("oversized immediates").
static bool and_mask_oversized(const uint8_t *inst, size_t len,
                               const uint8_t *branch_targets, size_t next,
                               const xed_decoded_inst_t *producer,
                               size_t *consumer, const char **why)
{
    xed_reg_enum_t r = XED_REG_INVALID;
    uint64_t zero = known_zero_after(producer, &r);
    if (zero == 0) {
        return false;
    }
    xed_decoded_inst_t x;
    size_t off = next, after = next;
    bool found = false;
    for (int step = 0; step < 8 && off < len; ++step) {
        decode_init(&x);
        if (xed_decode(&x, inst + off, len - off) != XED_ERROR_NONE) {
            return false;
        }
        after = off + xed_decoded_inst_get_length(&x);
        xed_reg_enum_t c = xed_decoded_inst_get_reg(&x, XED_OPERAND_REG0);
        if (xed_decoded_inst_get_iclass(&x) == XED_ICLASS_AND &&
            xed_decoded_inst_number_of_memory_operands(&x) == 0 &&
            xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&x)) &&
            xed_reg_class(c) == XED_REG_CLASS_GPR &&
            xed_get_largest_enclosing_register(c) == r) {
            found = !(c >= XED_REG_AH && c <= XED_REG_BH) &&
                xed_decoded_inst_get_operand_width(&x) ==
                    xed_get_register_width_bits64(c);
            break;
        }
        xed_category_enum_t cat = xed_decoded_inst_get_category(&x);
        if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_UNCOND_BR ||
            cat == XED_CATEGORY_COND_BR || cat == XED_CATEGORY_RET ||
            cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
            cat == XED_CATEGORY_INTERRUPT || inst_writes_reg64(&x, r)) {
            return false;
        }
        off = after;
    }
    if (!found || xed_decoded_inst_get_immediate_width_bits(&x) < 16) {
        return false;
    }
    unsigned cw = xed_decoded_inst_get_operand_width(&x);
    uint64_t cm = cw >= 64 ? UINT64_MAX : (((uint64_t) 1 << cw) - 1);
    uint64_t imm = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(&x) & cm;
    uint64_t ones = (imm | zero) & cm;
    int64_t sones = (int64_t) (ones << (64 - cw)) >> (64 - cw);
    if (ones == cm || !check_oversized_immediate(&x) ||
        !check_oversized_logic_immediate(&x)) {
        return false;                   // another check's finding
    }
    if ((imm & ~zero) >= 0x80 && (sones < -128 || sones > 127)) {
        REFUSE("no choice of the don't-care bits fits an imm8");
    }
    // AND AX, imm16 has a one-byte-shorter accumulator form, which the
    // imm8 form only ties.
    if (cw == 16 &&
        xed_decoded_inst_get_iform_enum(&x) == XED_IFORM_AND_OrAX_IMMz) {
        REFUSE("the accumulator form is as short");
    }
    if (branch_target_in(branch_targets, next, after)) {
        REFUSE("an edge enters between the producer and the AND");
    }
    *consumer = off;
    return true;
}

// TEST of memory against an imm16/32 whose mask lies within one byte of the
// operand, which a byte TEST of that byte answers:
//   test dword [rsp+8], 0x100         f7 44 24 08 00010000  (8 bytes)
//     -> test byte [rsp+9], 1         f6 44 24 09 01        (5 bytes)
//   test dword [rdi+0xc], 0x1000000   f7 47 0c 00000001     (7 bytes)
//     -> test byte [rdi+0xf], 1       f6 47 0f 01           (4 bytes)
//   test word [rbp-4], 0x40           66 f7 45 fc 4000      (6 bytes)
//     -> test byte [rbp-4], 0x40      f6 45 fc 40           (4 bytes)
// TEST has no sign-extended imm8 form, so the wide one carries its whole
// immediate. The register half is "oversized TEST immediate", which has
// only the low byte, and AH's, to narrow to; memory has every byte.
//
// With k the mask's byte:
//
// * ZF is the same: the mask confines the result to byte k, which is what
//   the byte form reads. CF and OF are cleared at any width.
// * PF is the parity of the result's low byte: byte k's in the byte form,
//   and a zero byte's in the wide one unless k is 0. SF is the result's top
//   bit: bit 7 of byte k in the byte form, and zero in the wide one unless
//   byte k is the operand's top byte. *concerns is those of the two that
//   differ, which the caller must find dead.
// * The byte read lies inside the wide one, so it faults nowhere the wide
//   one would not, and a byte load forwards from any store covering it.
// * The address is the same sum plus k, in an address size of 64 bits, so
//   that nothing wraps differently, and a displacement that still fits its
//   32 bits. RIP-relative operands are left alone: the displacement there
//   also moves with the instruction's length, and the encoding is as short.
// * The form must come out shorter: the immediate loses one to three bytes,
//   a 16-bit operand its prefix and a 64-bit one its REX where W was the
//   only bit, and the displacement may grow from none or disp8.
//
// What a binary cannot show is whether the width of the access matters: a
// device register, or a field another thread writes, is read four bytes at
// a time on purpose. A frame slot is neither, so the caller reports those
// and offers the rest as advice (cf. check_oversized_test_immediate, which
// refuses every memory operand for this reason).
static bool test_mem_byte_narrowable(const xed_decoded_inst_t *xedd,
                                     uint32_t *concerns, const char **why)
{
    if (xed_decoded_inst_get_iclass(xedd) != XED_ICLASS_TEST ||
        !xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(xedd)) ||
        xed_decoded_inst_number_of_memory_operands(xedd) != 1 ||
        xed_decoded_inst_get_immediate_width_bits(xedd) < 16) {
        return false;
    }
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    uint64_t opmask = (width >= 64) ? UINT64_MAX
                                    : (((uint64_t) 1 << width) - 1);
    uint64_t eff = (uint64_t) (int64_t)
        xed_decoded_inst_get_signed_immediate(xedd) & opmask;
    if (eff == 0) {
        return false;                   // a constant condition, not a mask
    }
    unsigned k = 0;
    while (((eff >> (8 * k)) & 0xff) == 0) {
        ++k;
    }
    if ((eff >> (8 * k)) > 0xff) {
        REFUSE("the mask spans more than one byte");
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(xedd, 0);
    if (base == XED_REG_RIP) {
        REFUSE("the operand is RIP-relative");
    }
    if (xed_decoded_inst_get_memop_address_width(xedd, 0) != 64) {
        REFUSE("the address is not 64 bits wide");
    }
    int64_t disp = xed_decoded_inst_get_memory_displacement(xedd, 0) + k;
    if (disp > INT32_MAX) {
        REFUSE("the displacement leaves its 32 bits");
    }
    int saved = (int) xed_decoded_inst_get_immediate_width_bits(xedd) / 8 - 1;
    if (width == 16) {
        ++saved;                        // the operand-size prefix
    }
    if (width == 64 &&
        (base == XED_REG_INVALID ||
         (base >= XED_REG_RAX && base <= XED_REG_RDI)) &&
        (index == XED_REG_INVALID ||
         (index >= XED_REG_RAX && index <= XED_REG_RDI))) {
        ++saved;                        // REX.W was the REX prefix's only bit
    }
    if (base != XED_REG_INVALID) {
        int had = (int) xed_decoded_inst_get_memory_displacement_width_bits(
            xedd, 0) / 8;
        int needs = disp >= -128 && disp <= 127 ? 1 : 4;
        if (disp == 0 && base != XED_REG_RBP && base != XED_REG_R13) {
            needs = 0;
        }
        if (needs > had) {
            saved -= needs - had;
        }
    }
    if (saved <= 0) {
        REFUSE("the displacement grows by as much as the immediate shrinks");
    }
    *concerns = k > 0 ? FLAG_PF : 0;
    if (((eff >> (8 * k)) & 0x80) != 0 && 8 * (k + 1) != width) {
        *concerns |= FLAG_SF;
    }
    return true;
}


// A VEX operation whose two sources may trade places without changing a bit
// of the result. Deliberately a list rather than a property XED could answer,
// and deliberately without the floating-point adds and multiplies: ADDPS and
// MULPS are commutative as arithmetic, but given two NaNs they return the
// first source's payload, so the swapped instruction is not the same function.
static bool vec_commutative_iclass(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_VPADDB:
    case XED_ICLASS_VPADDW:
    case XED_ICLASS_VPADDD:
    case XED_ICLASS_VPADDQ:
    case XED_ICLASS_VPADDSB:
    case XED_ICLASS_VPADDSW:
    case XED_ICLASS_VPADDUSB:
    case XED_ICLASS_VPADDUSW:
    case XED_ICLASS_VPMULLW:
    case XED_ICLASS_VPMULLD:
    case XED_ICLASS_VPMULHW:
    case XED_ICLASS_VPMULHUW:
    case XED_ICLASS_VPMULHRSW:
    case XED_ICLASS_VPMULDQ:
    case XED_ICLASS_VPMULUDQ:
    case XED_ICLASS_VPMADDWD:
    case XED_ICLASS_VPSADBW:
    case XED_ICLASS_VPAVGB:
    case XED_ICLASS_VPAVGW:
    case XED_ICLASS_VPAND:
    case XED_ICLASS_VPOR:
    case XED_ICLASS_VPXOR:
    case XED_ICLASS_VANDPS:
    case XED_ICLASS_VANDPD:
    case XED_ICLASS_VORPS:
    case XED_ICLASS_VORPD:
    case XED_ICLASS_VXORPS:
    case XED_ICLASS_VXORPD:
    case XED_ICLASS_VPCMPEQB:
    case XED_ICLASS_VPCMPEQW:
    case XED_ICLASS_VPCMPEQD:
    case XED_ICLASS_VPCMPEQQ:
    case XED_ICLASS_VPMINSB:
    case XED_ICLASS_VPMINSW:
    case XED_ICLASS_VPMINSD:
    case XED_ICLASS_VPMINUB:
    case XED_ICLASS_VPMINUW:
    case XED_ICLASS_VPMINUD:
    case XED_ICLASS_VPMAXSB:
    case XED_ICLASS_VPMAXSW:
    case XED_ICLASS_VPMAXSD:
    case XED_ICLASS_VPMAXUB:
    case XED_ICLASS_VPMAXUW:
    case XED_ICLASS_VPMAXUD:
        return true;
    default:
        return false;
    }
}

// The body of load_foldable_into_vecop and of its commuted sibling.
//
// `commuted` selects the pair the plain check refuses for having the loaded
// register in the wrong slot:
//
//   vmovdqu xmm4, [rcx+rdx] ; vpmaddwd xmm4, xmm4, xmm7
//     ->  vpmaddwd xmm4, xmm7, [rcx+rdx]
//
// The loaded register is the VEX non-destructive source, which has no memory
// form, but the operation is commutative, so the other source takes that slot
// and memory takes the last one. It differs from the plain form in two ways.
// The consumer must be VEX and in vec_commutative_iclass. And the consumer
// may write the loaded register, as the pair above does: a VEX destination
// is written whole and not read, so the result is the same with the load
// gone and the write is itself what leaves the loaded value dead.
static bool vecop_fold(const uint8_t *inst, size_t len,
                       const uint8_t *branch_targets, size_t consumer_offset,
                       const xed_decoded_inst_t *load, bool commuted,
                       const char **why)
{
    if (!vec_load_iclass(xed_decoded_inst_get_iclass(load)) ||
        xed3_operand_get_vexvalid(load) == 2 ||
        xed_decoded_inst_number_of_memory_operands(load) != 1 ||
        xed_decoded_inst_mem_written(load, 0)) {
        return false;   // a store, or a masked EVEX form
    }
    xed_reg_enum_t loaded = xed_decoded_inst_get_reg(load, XED_OPERAND_REG0);
    xed_reg_class_enum_t loaded_class = xed_reg_class(loaded);
    if (loaded_class != XED_REG_CLASS_XMM &&
        loaded_class != XED_REG_CLASS_YMM) {
        return false;
    }

    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t consumer;
    decode_init(&consumer);
    if (xed_decode(&consumer, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed3_operand_get_vexvalid(&consumer) == 2 ||
        xed_decoded_inst_number_of_memory_operands(&consumer) != 0 ||
        vec_move_iclass(xed_decoded_inst_get_iclass(&consumer))) {
        return false;
    }
    if (commuted &&
        (xed3_operand_get_vexvalid(&consumer) != 1 ||
         !vec_commutative_iclass(xed_decoded_inst_get_iclass(&consumer)))) {
        return false;
    }

    // The loaded register must appear exactly once in the consumer and be
    // read-only there, which is what makes it the operand memory replaces and
    // what leaves it dead; and the consumer must not write a register the
    // load's address is built from.
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(load, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(load, 0);
    xed_operand_enum_t src_name = XED_OPERAND_INVALID;
    unsigned uses = 0;
    bool overwritten = false;
    const xed_inst_t *xi = xed_decoded_inst_inst(&consumer);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(&consumer, name);
        if (r == loaded) {
            if (commuted && name == XED_OPERAND_REG0 &&
                xed_operand_rw(op) == XED_OPERAND_ACTION_W &&
                xed_operand_operand_visibility(op) == XED_OPVIS_EXPLICIT) {
                overwritten = true;
                continue;
            }
            if (xed_operand_written(op) ||
                xed_operand_operand_visibility(op) != XED_OPVIS_EXPLICIT) {
                return false;
            }
            ++uses;
            src_name = name;
        } else if (xed_operand_written(op) &&
                   xed_reg_class(r) == XED_REG_CLASS_GPR) {
            xed_reg_enum_t w = xed_get_largest_enclosing_register(r);
            if ((base != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(base) == w) ||
                (index != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(index) == w)) {
                return false;
            }
        }
    }
    if (uses != 1) {
        return false;
    }
    // Commuted: exactly dst, src1, src2 as registers, the load in src1.
    xed_operand_enum_t mem_name = src_name;
    if (commuted) {
        if (src_name != XED_OPERAND_REG1 ||
            xed_decoded_inst_get_reg(&consumer, XED_OPERAND_REG2) ==
                XED_REG_INVALID ||
            xed_decoded_inst_get_reg(&consumer, XED_OPERAND_REG3) !=
                XED_REG_INVALID ||
            xed_operand_values_has_immediate(
                xed_decoded_inst_operands_const(&consumer))) {
            return false;
        }
        mem_name = XED_OPERAND_REG2;
    }

    // Past this point the pattern has matched and every remaining test is a
    // gate on whether the rewrite is available, which is the split
    // tools/shapescan reports against.

    // An unaligned load proves nothing, so its consumer must be an encoding
    // that asks nothing: VEX. An aligned load's proof carries to either.
    if (!vec_load_proves_alignment(xed_decoded_inst_get_iclass(load)) &&
        xed3_operand_get_vexvalid(&consumer) != 1) {
        REFUSE("alignment unproven for legacy SSE");
    }
    if (!vecop_takes_memory_source(&consumer, load, src_name, mem_name)) {
        REFUSE("no memory form in that operand slot");
    }

    // An incoming direct edge onto the consumer reaches it without the load.
    size_t after = consumer_offset + xed_decoded_inst_get_length(&consumer);
    if (branch_target_in(branch_targets, consumer_offset, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (!overwritten &&
        vec_live_after(inst, len, after,
                       xed_get_largest_enclosing_register(loaded),
                       xed_get_register_width_bits64(loaded))) {
        REFUSE("the loaded register is live afterward");
    }
    return true;
}

static bool load_foldable_into_vecop(const uint8_t *inst, size_t len,
                                     const uint8_t *branch_targets,
                                     size_t consumer_offset,
                                     const xed_decoded_inst_t *load,
                                     const char **why)
{
    return vecop_fold(inst, len, branch_targets, consumer_offset, load, false,
                      why);
}

// The same fold through a commutative VEX consumer that reads the loaded
// register in its first source. See vecop_fold.
static bool load_foldable_into_commuted_vecop(const uint8_t *inst, size_t len,
                                              const uint8_t *branch_targets,
                                              size_t consumer_offset,
                                              const xed_decoded_inst_t *load,
                                              const char **why)
{
    return vecop_fold(inst, len, branch_targets, consumer_offset, load, true,
                      why);
}

// An instruction that moves a general-purpose value into the vector file:
// the MOVD/MOVQ transfers and the integer-to-float conversions. All of them
// take their source from memory directly, which is what makes the register a
// removable waypoint.
static bool vec_transfer_from_gpr(xed_iclass_enum_t iclass)
{
    switch (iclass) {
    case XED_ICLASS_MOVD:
    case XED_ICLASS_MOVQ:
    case XED_ICLASS_VMOVD:
    case XED_ICLASS_VMOVQ:
    case XED_ICLASS_CVTSI2SD:
    case XED_ICLASS_CVTSI2SS:
    case XED_ICLASS_VCVTSI2SD:
    case XED_ICLASS_VCVTSI2SS:
        return true;
    default:
        return false;
    }
}

// The scalar sibling of load_foldable_into_vecop: the same fold with a
// general-purpose register as the waypoint rather than a vector one.
//
//   mov eax, [rip+X] ; cvtsi2ss xmm0, eax  ->  cvtsi2ss xmm0, dword [rip+X]
//   mov r12, [rax+4] ; movq     xmm0, r12  ->  movq     xmm0, qword [rax+4]
//
// MOVD/MOVQ and CVTSI2SD/SS all take a memory source, so the integer register
// exists only to carry the value across the file boundary and disappears with
// the load. Beyond the instruction and the register this deletes a
// cross-domain transfer, which costs bypass latency on every core; the folded
// form never touches the integer file at all.
//
// Alignment, the one gate the vector fold needed, does not arise: these
// operands are eight bytes or fewer and x86 requires no alignment for them.
// What replaces it is a width argument, and the exact-register match carries
// it for free -- `mov eax, [m] ; movq xmm0, rax` names EAX and RAX, which are
// not the same register, so the pair that would read four bytes the load
// never wrote is refused without a width test (cf. load foldable into
// compare, whose CMP must likewise name the loaded register exactly).
//
// The moffs absolute loads are excluded: their address is a full 64-bit
// displacement that the modrm memory operand the fold builds cannot spell,
// and no transfer has a moffs form to fold into anyway. Rejecting every
// base-less, index-less address covers them and costs almost nothing, since
// compiled code addresses globals RIP-relatively.
//
// This check takes the both-successors split at a following Jcc where the
// vector fold declines it, and the corpus is why: 115 of the 470 adjacent
// sites end at a control transfer against 2% for the vector one.
//
// Small and measured: 16 findings in libxul and 13 in go, against a 470-site
// shape. MOVD/MOVQ is the half that collapses, and specifically because 275
// of its 370 sites read the integer register again -- the value is wanted in
// *both* files, which is exactly why it was loaded into a GPR rather than
// straight into the xmm, so folding would load the same memory twice. What
// survives is the global read once and converted, Firefox's integer
// preference mirrors being the modal shape.
//
// CVTSI2SD merges into its destination's upper bits, which is the separate
// "missing SSE dependency break" finding. The fold does not change that, and
// both checks report the same site independently and correctly: one says fold
// the load, the other says insert the XORPS.
static bool load_foldable_into_vec_transfer(const uint8_t *inst, size_t len,
                                            const uint8_t *branch_targets,
                                            size_t consumer_offset,
                                            const xed_decoded_inst_t *load,
                                            const char **why)
{
    if (xed_decoded_inst_get_iclass(load) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(load) != 1 ||
        xed_decoded_inst_mem_written(load, 0) ||
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(load))) {
        return false;
    }
    xed_reg_enum_t loaded = xed_decoded_inst_get_reg(load, XED_OPERAND_REG0);
    if (xed_reg_class(loaded) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(load, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(load, 0);
    if (base == XED_REG_INVALID && index == XED_REG_INVALID) {
        return false;   // absolute or moffs; see the note above
    }

    if (consumer_offset >= len) {
        return false;
    }
    xed_decoded_inst_t consumer;
    decode_init(&consumer);
    if (xed_decode(&consumer, inst + consumer_offset, len - consumer_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (!vec_transfer_from_gpr(xed_decoded_inst_get_iclass(&consumer)) ||
        xed3_operand_get_vexvalid(&consumer) == 2 ||
        xed_decoded_inst_number_of_memory_operands(&consumer) != 0) {
        return false;
    }
    // MOVD and MOVQ run both ways; this fold is the one writing the vector
    // file, so the destination must be a vector register.
    xed_reg_enum_t dest = xed_decoded_inst_get_reg(&consumer, XED_OPERAND_REG0);
    if (xed_reg_class(dest) != XED_REG_CLASS_XMM &&
        xed_reg_class(dest) != XED_REG_CLASS_YMM) {
        return false;
    }

    // The loaded register must appear exactly once and read-only, and the
    // consumer must not write a register the address is built from.
    xed_operand_enum_t src_name = XED_OPERAND_INVALID;
    unsigned uses = 0;
    const xed_inst_t *xi = xed_decoded_inst_inst(&consumer);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(&consumer, name);
        if (r == loaded) {
            if (xed_operand_written(op) ||
                xed_operand_operand_visibility(op) != XED_OPVIS_EXPLICIT) {
                return false;
            }
            ++uses;
            src_name = name;
        } else if (xed_operand_written(op) &&
                   xed_reg_class(r) == XED_REG_CLASS_GPR) {
            xed_reg_enum_t w = xed_get_largest_enclosing_register(r);
            if ((base != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(base) == w) ||
                (index != XED_REG_INVALID &&
                 xed_get_largest_enclosing_register(index) == w)) {
                return false;
            }
        }
    }
    if (uses != 1) {
        return false;
    }

    // Shape matched; the rest are gates (cf. load_foldable_into_vecop).
    if (!vecop_takes_memory_source(&consumer, load, src_name, src_name)) {
        REFUSE("no memory form in that operand slot");
    }
    size_t after = consumer_offset + xed_decoded_inst_get_length(&consumer);
    if (branch_target_in(branch_targets, consumer_offset, after)) {
        REFUSE("a branch targets the consumer");
    }
    if (reg_live_after_branch(inst, len, after,
                              xed_get_largest_enclosing_register(loaded))) {
        REFUSE("the loaded register is live afterward");
    }
    return true;
}

// A LOCK CMPXCHG retry loop whose body recomputes the new value with one
// bitwise op is an atomic fetch-op spelled the long way:
//
//         mov  eax, [m]              seed, outside the window
//   L:    mov  ecx, eax              copy the old value
//         or   ecx, 0x1              new = old | src
//         lock cmpxchg [m], ecx
//         jne  L
//
// The loop's net effect is one atomic read-modify-write of [m] at the
// successful iteration, which is exactly what LOCK OR DWORD PTR [m], 0x1
// performs -- four instructions and two scratch registers become one
// instruction, and the contended path stops issuing a locked write per
// failed attempt (LOCK CMPXCHG writes its destination whether or not the
// comparison succeeds, so the loop costs N locked writes where the fold
// costs one; the direction is strictly toward less bus traffic, and N is
// contention-dependent, so no correct program can observe the difference).
//
// This is armlint's -m lse fetch-op arm with the feature gate removed:
// LOCK OR/AND/XOR to a memory destination is 386 baseline, so unlike
// ldset/ldclr/ldeor the rewrite asserts nothing about the target.
//
// Nothing has to be proved about the seed load, which is why it is not
// matched: the loop converges from any starting RAX, since a mismatch
// reloads it and retries. What must be proved is that the two values the
// loop leaves behind and the fold does not are dead, plus the flags:
//
//   * RAX, the pre-op value. CMPXCHG leaves it there; LOCK OR discards
//     it, and x86 has no value-returning locked OR/AND/XOR. (XADD is the
//     one value-returning form, and covers only addition -- which is why
//     no ADD or SUB loop appears in the corpus at all: LLVM already
//     lowers fetch_add straight to LOCK XADD. The 614 sites measured in
//     libxul are 466 OR, 132 AND and 16 XOR, every one a fetch-op whose
//     result the source discarded.)
//   * the scratch holding the new value.
//   * every arithmetic flag: the loop falls out of its JNE with ZF set,
//     where LOCK OR writes SF/ZF/PF from the result and clears CF and OF.
//
// The op's source may be an immediate or a register, but neither RAX nor
// the scratch: either would make the merged value depend on the iteration
// rather than be a constant folded into memory. The address may not be
// built from RAX or the scratch for the same reason -- both change inside
// the loop, so the accesses would not all name one location.
//
// Only the interior of the window is side-entry gated. A direct edge onto
// the head is exactly what the loop's own back edge is, and any other
// entry there runs the whole pattern, which is the same thing the fold
// does.
static bool cas_fetch_op_loop(const uint8_t *inst, size_t len,
                              const uint8_t *branch_targets, size_t head,
                              size_t next, const xed_decoded_inst_t *mov,
                              const char **why)
{
    // Head: a register-to-register copy of the accumulator into a scratch.
    if (xed_decoded_inst_get_iclass(mov) != XED_ICLASS_MOV ||
        xed_decoded_inst_number_of_memory_operands(mov) > 0 ||
        xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(mov))) {
        return false;
    }
    xed_reg_enum_t scratch = xed_decoded_inst_get_reg(mov, XED_OPERAND_REG0);
    switch (xed_decoded_inst_get_reg(mov, XED_OPERAND_REG1)) {
    case XED_REG_AL:
    case XED_REG_AX:
    case XED_REG_EAX:
    case XED_REG_RAX:
        break;
    default:
        // AH names bits 15:8, where CMPXCHG's implicit operand at byte
        // width is AL; no other register is the accumulator at all.
        return false;
    }
    if (xed_reg_class(scratch) != XED_REG_CLASS_GPR) {
        return false;
    }
    xed_reg_enum_t scratch64 = xed_get_largest_enclosing_register(scratch);
    if (scratch64 == XED_REG_RAX) {
        return false;   // mov rax, rax leaves no scratch and no loop
    }
    unsigned width = xed_decoded_inst_get_operand_width(mov);

    // Body: or/and/xor scratch, (imm | reg), at the copy's width.
    xed_decoded_inst_t op;
    decode_init(&op);
    if (next >= len ||
        xed_decode(&op, inst + next, len - next) != XED_ERROR_NONE) {
        return false;
    }
    switch (xed_decoded_inst_get_iclass(&op)) {
    case XED_ICLASS_OR:
    case XED_ICLASS_AND:
    case XED_ICLASS_XOR:
        break;
    default:
        return false;
    }
    if (xed_decoded_inst_number_of_memory_operands(&op) > 0 ||
        xed_decoded_inst_get_operand_width(&op) != width ||
        xed_decoded_inst_get_reg(&op, XED_OPERAND_REG0) != scratch) {
        return false;
    }
    if (!xed_operand_values_has_immediate(
            xed_decoded_inst_operands_const(&op))) {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(&op, XED_OPERAND_REG1);
        if (xed_reg_class(src) != XED_REG_CLASS_GPR) {
            return false;
        }
        xed_reg_enum_t src64 = xed_get_largest_enclosing_register(src);
        if (src64 == XED_REG_RAX || src64 == scratch64) {
            return false;
        }
    }

    // The locked compare-exchange itself, storing the scratch.
    size_t cas_offset = next + xed_decoded_inst_get_length(&op);
    xed_decoded_inst_t cas;
    decode_init(&cas);
    if (cas_offset >= len ||
        xed_decode(&cas, inst + cas_offset, len - cas_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    // XED gives the locked form its own iclass; the prefix is also asserted
    // directly, since only a locked exchange makes the loop atomic and only
    // an atomic loop is what LOCK OR replaces.
    switch (xed_decoded_inst_get_iclass(&cas)) {
    case XED_ICLASS_CMPXCHG:
    case XED_ICLASS_CMPXCHG_LOCK:
        break;
    default:
        return false;
    }
    if (!xed_operand_values_has_lock_prefix(
            xed_decoded_inst_operands_const(&cas)) ||
        xed_decoded_inst_number_of_memory_operands(&cas) != 1 ||
        xed_decoded_inst_get_operand_width(&cas) != width) {
        return false;
    }
    // CMPXCHG's explicit register source, RAX being suppressed. Found by
    // visibility rather than by operand position, which differs between the
    // memory- and register-destination forms.
    xed_reg_enum_t cas_src = XED_REG_INVALID;
    const xed_inst_t *cxi = xed_decoded_inst_inst(&cas);
    unsigned cnops = xed_inst_noperands(cxi);
    for (unsigned i = 0; i < cnops; ++i) {
        const xed_operand_t *o = xed_inst_operand(cxi, i);
        xed_operand_enum_t nm = xed_operand_name(o);
        if (xed_operand_operand_visibility(o) == XED_OPVIS_EXPLICIT &&
            xed_operand_is_register(nm)) {
            cas_src = xed_decoded_inst_get_reg(&cas, nm);
            break;
        }
    }
    if (cas_src != scratch) {
        return false;
    }
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(&cas, 0);
    xed_reg_enum_t index = xed_decoded_inst_get_index_reg(&cas, 0);
    for (int i = 0; i < 2; ++i) {
        xed_reg_enum_t r = (i == 0) ? base : index;
        if (r == XED_REG_INVALID) {
            continue;
        }
        xed_reg_enum_t r64 = xed_get_largest_enclosing_register(r);
        if (r64 == XED_REG_RAX || r64 == scratch64) {
            return false;   // the address would move between iterations
        }
    }

    // The back edge, which must land on the head for this to be the loop.
    size_t jne_offset = cas_offset + xed_decoded_inst_get_length(&cas);
    xed_decoded_inst_t jne;
    decode_init(&jne);
    if (jne_offset >= len ||
        xed_decode(&jne, inst + jne_offset, len - jne_offset) !=
            XED_ERROR_NONE) {
        return false;
    }
    if (xed_decoded_inst_get_iclass(&jne) != XED_ICLASS_JNZ ||
        xed_decoded_inst_get_branch_displacement_width_bits(&jne) == 0) {
        return false;
    }
    size_t after = jne_offset + xed_decoded_inst_get_length(&jne);
    int64_t target = (int64_t) after +
        xed_decoded_inst_get_branch_displacement(&jne);
    if (target < 0 || (uint64_t) target != (uint64_t) head) {
        return false;
    }

    // Shape matched; the rest are gates (cf. load_foldable_into_vecop).
    if (branch_target_in(branch_targets, next, after)) {
        REFUSE("a branch targets the loop body");
    }
    if (flags_live_after(inst, len, after, FLAG_ARITH)) {
        REFUSE("the flags are live afterward");
    }
    if (reg_live_after(inst, len, after, XED_REG_RAX)) {
        REFUSE("the old value is live afterward");
    }
    if (reg_live_after(inst, len, after, scratch64)) {
        REFUSE("the scratch is live afterward");
    }
    return true;
}

int check_instructions(const uint8_t *inst, size_t len, uint64_t vaddr,
                       bool verbose, x86lint_summary *summary,
                       uint32_t extensions, enum x86lint_target target,
                       uint32_t classes, x86lint_finding_fn on_finding,
                       void *ctx)
{
    int errors = 0;

    // A row with no class stated is a verified rewrite; see
    // enum x86lint_classes.
    if (classes == 0) {
        classes = X86LINT_CLASS_REWRITE;
    }

    // What the selected microarchitecture actually costs; see
    // target_properties. GENERIC sets every bit, so the default scan is the
    // one that was here before the axis existed.
    const uint32_t tprops = target_properties(target);

    // Where every finding raised below is reported; see emit_finding.
    const struct finding_sink sink = {
        .summary = summary,
        .verbose = verbose,
        .on_finding = on_finding,
        .ctx = ctx,
        .vaddr = vaddr,
    };

    // Findings attribute against the installed function table at
    // vaddr + offset; keep the base current for this buffer.
    if (summary != NULL) {
        summary->base = vaddr;
    }

    // The immediately preceding decoded instruction, for the one backward-
    // looking gate (check_mov_self's already-zero-extended case). have_prev is
    // false at the start and after any resync skip, so `prev` is consulted only
    // when it is adjacent to the current instruction.
    xed_decoded_inst_t prev;
    bool have_prev = false;
    size_t prev_offset = 0;

    // Instructions decoded between the last Go stack-bound compare and this
    // one, saturating above the window (see is_go_stack_bound_check).
    unsigned since_stack_bound = GO_STACK_BOUND_GAP + 1;

    // Backward window for the dependency-break gates (see struct
    // dep_history); wider than `prev`, which the adjacency-only gates keep.
    struct dep_history dep_history;
    dep_history_reset(&dep_history);
    // The recent stores a load may fail to forward from; see stlf_step.
    struct stlf_window stlf = { .n = 0, .count = 0 };

    // True while the upper halves of ymm0-15 are provably dirty on every
    // path reaching the current instruction: a 256- or 512-bit write to
    // them was seen on this straight-line run, with no VZEROUPPER/VZEROALL,
    // no control transfer, and no incoming branch edge since. See the
    // AVX-SSE transition block below.
    bool ymm_upper_dirty = false;

    // Per-register constant contents, for the rematerialization check. Reset
    // by const_remat_step itself at every edge it cannot see through, and
    // here on a decode resync. See const_remat_step.
    struct const_map const_map;
    memset(&const_map, 0, sizeof(const_map));

    // Direct branch targets for the multi-instruction windows (see
    // collect_branch_targets). NULL on allocation failure, which
    // branch_target_in treats as every-offset-targeted: the multi-instruction
    // findings are then conservatively suppressed while the single-instruction
    // checks proceed.
    uint8_t *backward_targets;
    uint8_t *call_targets;
    uint8_t *branch_targets =
        collect_branch_targets(inst, len, &backward_targets, &call_targets);

    // The instructions a path provably reaches, for the one finding that
    // calls the code wrong rather than long, and for the store-forwarding
    // stall, whose shape data decoded as code fakes (see collect_reached).
    // Built only when one of those classes is asked for.
    uint8_t *reached =
        (classes & (X86LINT_CLASS_CORRECTNESS | X86LINT_CLASS_ADVISORY)) != 0
        ? collect_reached(inst, len, summary) : NULL;

    // What each recently accessed frame slot holds (see frame_step), and the
    // next installed function whose start is a function entry for it.
    struct frame_table frame_table;
    frame_table_reset(&frame_table);
    size_t frame_func = 0;

    // Idiom-zeroed vector registers on every path here (see struct
    // xmm_zero_state).
    struct xmm_zero_state xmm_zero = {0};

    // The GPRs whose bits 63:8 are zero on every path here (see
    // upper_zero_step).
    uint16_t upper_zero = 0;

    // The NOT inside the last BZHI advice's window, whose ANDN fold that
    // advice already accounts for.
    size_t bzhi_not_offset = SIZE_MAX;

    // The offset of an instruction that an earlier window already reported
    // deleting -- the CMP of "redundant CMP after SUB" or "after ADD", the
    // extension of "SHR+zero-extension foldable" -- whose own rewrites (a
    // shorter encoding, swapped operands, a TEST) are then moot. The window
    // is dispatched at its first instruction, so it always runs before the
    // loop reaches the deleted one.
    size_t deleted_at = SIZE_MAX;
    // The offset of the ADD that "MOV+ADD foldable to LEA" just folded,
    // which then sets no flags for "redundant CMP after ADD" to read.
    size_t lea_add_at = SIZE_MAX;
    for (size_t offset = 0; offset < len;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);

        xed_error_enum_t err = xed_decode(&xedd, inst + offset, len - offset);
        if (err != XED_ERROR_NONE) {
            // Not a tool failure: executable sections routinely embed data
            // (jump tables, alignment islands, GHC info tables, Go's
            // BoringCrypto signature) that linear-sweep decoding walks into.
            // Skip one byte and resync rather than abandoning the rest of the
            // section. Only the aggregate is reported (via the summary); a
            // stripped GHC binary skips hundreds of thousands of bytes, so
            // enumerating each one would bury the actual findings.
            if (summary != NULL) {
                summary->skipped++;
            }
            have_prev = false;
            since_stack_bound = GO_STACK_BOUND_GAP + 1;
            dep_history_reset(&dep_history);
            stlf_reset(&stlf);
            ymm_upper_dirty = false;
            memset(&const_map, 0, sizeof(const_map));
            frame_table_reset(&frame_table);
            xmm_zero.mask = 0;
            xmm_zero.falls_through = false;
            upper_zero = 0;
            offset += 1;
            continue;
        }

        if (summary != NULL) {
            summary->instructions++;
        }

        uint32_t xmm_zeroed = xmm_zero_enter(&xmm_zero, offset, &xedd,
                                             branch_targets, backward_targets);

        // The registers known byte-valued before this instruction, and after
        // it for the next one.
        uint16_t upper_zero_here =
            branch_target_in(branch_targets, offset, offset + 1) ? 0
                                                                 : upper_zero;
        upper_zero = upper_zero_step(upper_zero_here, &xedd);

        // Advisory: a load that store forwarding cannot serve, because it
        // spans the stores made just before it. The window steps over every
        // instruction, here ahead of any `continue`, whether or not the
        // class is enabled. See stlf_step.
        struct partners stlf_store = {0};
        if (stlf_step(&stlf, &xedd, offset,
                      branch_target_in(branch_targets, offset, offset + 1),
                      &stlf_store) &&
            (classes & X86LINT_CLASS_ADVISORY) != 0 &&
            reached_at(reached, offset)) {
            emit_finding_with(&sink, "store-forwarding stall", offset, &xedd,
                inst + offset, &stlf_store);
            ++errors;
        }

        // Disabled: the savings are at most one decoded uop (same byte count)
        // and benign alignment-padding patterns generate noise even after the
        // PAUSE/ENDBR and combine-only-if-fits-in-9-bytes filters. The
        // function remains in the public header for library consumers.
        /*
        if (!check_suboptimal_nops(inst + offset, len - offset)) {
            printf("suboptimal NOP sequence at offset: %zu\n", offset);
            dump_instruction(&xedd);
            dump_machine_code(&xedd, inst + offset);

            xed_decoded_inst_t xedd2;
            decode_init(&xedd2);
            size_t cur_len = xed_decoded_inst_get_length(&xedd);
            xed_decode(&xedd2, inst + offset + cur_len, len - offset - cur_len);
            dump_instruction(&xedd2);
            dump_machine_code(&xedd2, inst + offset + cur_len);
            printf("\n");
            ++errors;
        }
        */

        size_t next = offset + xed_decoded_inst_get_length(&xedd);
        for (size_t i = 0;
             offset != deleted_at && i < sizeof(checks) / sizeof(checks[0]);
             ++i) {
            uint32_t klass = checks[i].klass != 0 ? checks[i].klass
                                                  : X86LINT_CLASS_REWRITE;
            if ((klass & classes) == 0) {
                continue;   // a kind of finding the caller did not ask for
            }
            if ((checks[i].target_requires & ~tprops) != 0) {
                continue;   // the rewrite is not worth making on this core
            }
            if ((checks[i].ext_required & ~extensions) != 0) {
                continue;
            }
            if (checks[i].fn(&xedd)) {
                continue;
            }
            if (checks[i].flag_concerns != 0 &&
                flags_live_after(inst, len, next, checks[i].flag_concerns)) {
                continue;
            }
            // The predecessor, when only its zero-extension admits the
            // row: then the rewrite relies on it.
            struct partners *table_with = NULL;
            struct partners escape_prev = partners_one(prev_offset);
            if (checks[i].reg_concern != NULL) {
                xed_reg_enum_t reg64 = checks[i].reg_concern(&xedd);
                // Suppress only when the disturbed upper half is read
                // downstream AND the backward escape does not apply: for a
                // check whose rewrite deletes the instruction (reg_zx_escape),
                // a preceding instruction that already zeroed those bits makes
                // the deletion (e.g. of mov eax, eax) state-preserving
                // regardless of any downstream read. The escape holds only if
                // every path here runs through that predecessor, so a direct
                // branch targeting this instruction -- arriving with unknown
                // upper bits -- cancels it.
                if (reg64 != XED_REG_INVALID &&
                    reg_upper32_live_after(inst, len, next, reg64)) {
                    if (!(checks[i].reg_zx_escape && have_prev &&
                          writes_zero_extended_32(&prev, reg64) &&
                          !branch_target_in(branch_targets, offset,
                                            offset + 1))) {
                        continue;
                    }
                    table_with = &escape_prev;
                }
            }
            emit_finding_with(&sink, checks[i].name, offset, &xedd,
                inst + offset, table_with);
            ++errors;
            if (checks[i].deletes_instruction) {
                break;   // nothing below can improve on deleting it
            }
        }

        // Security review item: a frame of more than a page allocated in one
        // step (see check_unprobed_stack_allocation), unless Go's stack-bound
        // compare guards it. Decided here rather than in the table because
        // the gate looks back past the previous instruction.
        if ((classes & X86LINT_CLASS_SECURITY) != 0 &&
            !check_unprobed_stack_allocation(&xedd) &&
            since_stack_bound > GO_STACK_BOUND_GAP) {
            emit_finding(&sink, "unprobed stack allocation", offset, &xedd,
                inst + offset);
            ++errors;
        }
        // Correctness review item: a flag this instruction leaves undefined
        // is read before anything rewrites it. Reported at the reader. See
        // undefined_flag_read.
        xed_decoded_inst_t flag_reader;
        size_t flag_reader_offset;
        if ((classes & X86LINT_CLASS_CORRECTNESS) != 0 &&
            reached_at(reached, offset) &&
            undefined_flag_read(inst, len, branch_targets, next, &xedd,
                                &flag_reader, &flag_reader_offset)) {
            struct partners with = partners_one(offset);
            emit_finding_with(&sink, "undefined flag read",
                flag_reader_offset, &flag_reader, inst + flag_reader_offset,
                &with);
            ++errors;
        }
        if (is_go_stack_bound_check(&xedd)) {
            since_stack_bound = 0;
        } else if (since_stack_bound <= GO_STACK_BOUND_GAP) {
            ++since_stack_bound;
        }

        // Multi-instruction peephole: a flag-setting ALU write followed by
        // test reg, reg on the same register makes the test redundant. The
        // test need not be adjacent -- it is searched for through the shared
        // APX_NDD_WINDOW, past instructions that write neither the flags nor
        // the tested register (see flags_gap_transparent) -- so the finding is
        // reported at the test's own offset, the removable instruction. See
        // flags_test_redundant.
        xed_decoded_inst_t redundant_test;
        size_t redundant_test_offset;

        // Multi-instruction peephole, the stronger sibling of the above: a
        // zeroing idiom followed by a test of that register at any width
        // leaves every flag a constant, so the Jcc, CMOVcc or SETcc reading
        // them has a decided outcome. Reported at the test, and computed
        // first because it supersedes the redundant-TEST finding on the sites
        // where both apply -- one site, one finding, and the stronger claim.
        // See zeroed_test_condition_constant.
        xed_decoded_inst_t zeroed_test;
        size_t zeroed_test_offset = 0;
        struct partners zeroed_with = partners_one(offset);
        bool zeroed_condition = zeroed_test_condition_constant(inst, len,
            branch_targets, next, &xedd, &zeroed_test, &zeroed_test_offset,
            &zeroed_with);
        if (zeroed_condition) {
            emit_finding_with(&sink, "constant condition after zeroing",
                zeroed_test_offset, &zeroed_test, inst + zeroed_test_offset,
                &zeroed_with);
            ++errors;
        }

        // Multi-instruction peephole, the second arm of the same family: a
        // register loaded with an immediate and then compared against another
        // constant, leaving the Jcc, CMOVcc or SETcc below it decided.
        // Reported at the compare. See movimm_condition_constant.
        xed_decoded_inst_t const_cmp;
        size_t const_cmp_offset;
        struct partners const_with = partners_one(offset);
        if (movimm_condition_constant(inst, len, branch_targets, next, &xedd,
                                      &const_cmp, &const_cmp_offset,
                                      &const_with)) {
            emit_finding_with(&sink, "constant condition after immediate",
                const_cmp_offset, &const_cmp, inst + const_cmp_offset,
                &const_with);
            ++errors;
        }

        if (flags_test_redundant(inst, len, branch_targets, next, &xedd,
                                 &redundant_test, &redundant_test_offset) &&
            !(zeroed_condition &&
              zeroed_test_offset == redundant_test_offset) &&
            !dead_compare_reported(inst, len, &redundant_test,
                                   redundant_test_offset)) {
            struct partners with = partners_one(offset);
            emit_finding_with(&sink, "redundant TEST after flags",
                redundant_test_offset, &redundant_test,
                inst + redundant_test_offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: a SHL/SHR/SAR by a statically nonzero
        // count already set SF/ZF/PF, so test reg, reg on the shifted
        // register recomputes them; a following CF/OF-blind Jcc is handled
        // by scanning both successors. Reported at the test's offset, the
        // removable instruction. See shift_test_redundant.
        if (shift_test_redundant(inst, len, branch_targets, next, &xedd,
                                 &redundant_test, &redundant_test_offset) &&
            !dead_compare_reported(inst, len, &redundant_test,
                                   redundant_test_offset)) {
            struct partners with = partners_one(offset);
            emit_finding_with(&sink, "redundant TEST after shift",
                redundant_test_offset, &redundant_test,
                inst + redundant_test_offset, &with);
            ++errors;
        }

        // The high-byte arm of "oversized TEST immediate": not a table row,
        // because its gate has to see through the Jcc that reads the TEST,
        // where the table's straight-line walk stops. A compare nothing
        // reads is the dead-compare row's.
        uint32_t high_byte = test_high_byte_concerns(&xedd);
        if (high_byte != 0 &&
            flags_dead_past_jcc(inst, len, next, high_byte, false) &&
            !dead_compare_reported(inst, len, &xedd, offset)) {
            emit_finding(&sink, "oversized TEST immediate", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // Multi-instruction peephole: a CMP or TEST kept from fusing with its
        // Jcc by one instruction that could as well run first. Reported at
        // the compare, the instruction that moves. See compare_branch_split.
        if (offset != deleted_at &&
            compare_branch_split(inst, len, branch_targets, next, &xedd)) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, 2);
            emit_finding_with(&sink, "split compare/branch pair", offset,
                &xedd, inst + offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: SHR whose result is only compared with
        // constants that SAR would turn into imm8s. Reported at the shift.
        // See shr_compare_sar.
        struct partners sar_with = {0};
        if (shr_compare_sar(inst, len, branch_targets, next, &xedd,
                            &sar_with)) {
            emit_finding_with(&sink, "oversized CMP after SHR", offset, &xedd,
                inst + offset, &sar_with);
            ++errors;
        }

        // Multi-instruction peephole: lea reg, [addr] whose address folds into
        // the next instruction's memory operand, leaving reg dead. Reported
        // against the lea (at `offset`), the removable instruction. See
        // lea_foldable_into_memop.
        // The partner of every window below that is a fixed pair: the next
        // instruction.
        const struct partners pair = partners_one(next);
        if (lea_foldable_into_memop(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "LEA foldable into memory", offset,
                &xedd, inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: add/sub/inc/dec reg, addend whose sum
        // the next instruction uses as a memory base, leaving reg dead and the
        // flags it set unread. Reported against the add (at `offset`), the
        // removable instruction. See add_foldable_into_memop.
        const char *memop_fold_name;
        if (add_foldable_into_memop(inst, len, branch_targets, next, &xedd,
                                    offset, have_prev ? &prev : NULL,
                                    extensions, &memop_fold_name)) {
            // The OR arm rests on its predecessor's zero-extension.
            struct partners with = pair;
            if (strcmp(memop_fold_name, "OR foldable into memory") == 0) {
                partners_add(&with, prev_offset);
            }
            emit_finding_with(&sink, memop_fold_name, offset, &xedd,
                inst + offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: lea reg, [addr] followed by an add whose
        // term the address could have carried -- the pair is one lea. Reported
        // against the lea (at `offset`), where the surviving instruction is
        // written. See add_foldable_into_lea.
        if (add_foldable_into_lea(inst, len, tprops, branch_targets, next,
                                  &xedd)) {
            emit_finding_with(&sink, "ADD foldable into LEA", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: mov reg, imm whose constant folds into the
        // next instruction's immediate, leaving reg dead. Reported against the
        // mov (at `offset`), the removable instruction. See mov_const_foldable.
        if (mov_const_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "MOV constant foldable", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a vector load whose sole use is the next
        // vector instruction's source operand folds into that operand, since
        // the SIMD forms take it from memory directly. Reported against the
        // load (at `offset`), the removable instruction. See
        // load_foldable_into_vecop.
        if (load_foldable_into_vecop(inst, len, branch_targets, next, &xedd,
                                     NULL)) {
            emit_finding_with(&sink, "load foldable into vector op", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: the same vector load read by the first
        // source of a commutative VEX instruction, which takes it from memory
        // once its sources trade places. Reported against the load. See
        // load_foldable_into_commuted_vecop.
        if (load_foldable_into_commuted_vecop(inst, len, branch_targets, next,
                                              &xedd, NULL)) {
            emit_finding_with(&sink, "load foldable into commuted vector op", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Stateful check: a constant this register, or another, already
        // holds. Reported against the mov, which the rewrite either deletes
        // or turns into a copy. See const_remat_step.
        size_t const_source = 0;
        switch (const_remat_step(&const_map, branch_targets, offset, next,
                                 &xedd, &const_source)) {
        case CONST_DEAD: {
            struct partners with = partners_one(const_source);
            emit_finding_with(&sink, "redundant MOV constant", offset, &xedd,
                inst + offset, &with);
            ++errors;
            break;
        }
        case CONST_COPYABLE:
            if ((tprops & TARGET_MOVE_ELIM) != 0) {
                struct partners with = partners_one(const_source);
                emit_finding_with(&sink, "rematerialized constant", offset,
                    &xedd, inst + offset, &with);
                ++errors;
            }
            break;
        case CONST_NONE:
            break;
        }

        // Stateful checks: a frame slot read back while a register still
        // holds what it held, from a load or from the store that wrote it.
        // Reported against the load the rewrite replaces or deletes.
        // A function's entry is a direct-call target, an ENDBR64 or an
        // installed function's start: RBP is the caller's there. See
        // frame_step.
        bool frame_entry = branch_target_in(call_targets, offset, next);
        if (summary != NULL && summary->funcs != NULL) {
            while (frame_func < summary->nfuncs &&
                   summary->funcs[frame_func].start < vaddr + offset) {
                ++frame_func;
            }
            if (frame_func < summary->nfuncs &&
                summary->funcs[frame_func].start < vaddr + next) {
                frame_entry = true;
            }
        }
        // The earlier access each verdict rests on: the load or store whose
        // value is still held, or for the dead store, the store itself.
        size_t frame_source = 0;
        enum frame_verdict frame_verdict = frame_step(&frame_table,
            branch_targets, frame_entry, offset, next, &xedd, &frame_source);
        struct partners frame_with = partners_one(frame_source);
        switch (frame_verdict) {
        case FRAME_VERDICT_RELOAD:
            emit_finding_with(&sink, "redundant reload", offset, &xedd,
                inst + offset, &frame_with);
            ++errors;
            break;
        case FRAME_VERDICT_FORWARD:
            emit_finding_with(&sink, "load of a just-stored value", offset,
                &xedd, inst + offset, &frame_with);
            ++errors;
            break;
        case FRAME_VERDICT_HELD:
            emit_finding_with(&sink,
                "load of a value the register still holds", offset, &xedd,
                inst + offset, &frame_with);
            ++errors;
            break;
        case FRAME_VERDICT_BITCAST:
            emit_finding_with(&sink, "bit-cast routed through a frame slot",
                offset, &xedd, inst + offset, &frame_with);
            ++errors;
            break;
        case FRAME_VERDICT_SILENT_STORE:
            emit_finding_with(&sink,
                "store of a value the slot already holds", offset, &xedd,
                inst + offset, &frame_with);
            ++errors;
            break;
        case FRAME_VERDICT_DEAD_STORE: {
            // Named at the earlier store, the one the rewrite deletes; the
            // table recorded where it was, and it decoded then.
            xed_decoded_inst_t dead;
            decode_init(&dead);
            if (xed_decode(&dead, inst + frame_source, len - frame_source) ==
                    XED_ERROR_NONE) {
                struct partners with = partners_one(offset);
                emit_finding_with(&sink, "dead store to a frame slot",
                    frame_source, &dead, inst + frame_source, &with);
                ++errors;
            }
            break;
        }
        case FRAME_VERDICT_NONE:
            break;
        }

        // TEST of memory against a mask within one byte, which a byte TEST
        // of that byte answers. Not a table row: its gate has to see
        // through the Jcc that reads the TEST, and what it claims depends
        // on where the operand is. A frame slot is this function's own
        // memory, so the narrower read is a rewrite; anywhere else the
        // width may be meant, and the finding is advice. The frame table
        // is the one frame_step just brought up to this instruction. See
        // test_mem_byte_narrowable.
        uint32_t byte_test;
        if (test_mem_byte_narrowable(&xedd, &byte_test, NULL) &&
            (byte_test == 0 ||
             flags_dead_past_jcc(inst, len, next, byte_test, false))) {
            xed_reg_enum_t slot_base;
            int64_t slot_disp;
            unsigned slot_width;
            bool slot_read, slot_write;
            if (frame_access(&frame_table, &xedd, &slot_base, &slot_disp,
                             &slot_width, &slot_read, &slot_write) ==
                    FRAME_SLOT ||
                (classes & X86LINT_CLASS_ADVISORY) != 0) {
                emit_finding(&sink, "oversized TEST memory immediate",
                    offset, &xedd, inst + offset);
                ++errors;
            }
        }

        // Multi-instruction peephole: neg then an add of the negated value
        // is a sub of the original. Reported against the neg (at `offset`),
        // the removable instruction. See neg_foldable_into_add_sub.
        if (neg_foldable_into_add_sub(inst, len, branch_targets, next, &xedd,
                                      NULL)) {
            emit_finding_with(&sink, "NEG foldable into ADD/SUB", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a zero-extension re-establishing bits
        // the producer already zeroed. Reported against the consumer, the
        // removable instruction, so at `next` rather than `offset`. See
        // redundant_zero_extension.
        if (redundant_zero_extension(inst, len, branch_targets, next, &xedd,
                                     NULL)) {
            xed_decoded_inst_t ext;
            decode_init(&ext);
            if (xed_decode(&ext, inst + next, len - next) == XED_ERROR_NONE) {
                struct partners with = partners_one(offset);
                emit_finding_with(&sink, "redundant zero-extension", next,
                    &ext, inst + next, &with);
                ++errors;
            }
        }

        // Multi-instruction peephole: an AND whose imm32 an imm8 would
        // replace, the bits between them being zero already. Reported
        // against the AND, the instruction that shrinks. See
        // and_mask_oversized.
        size_t masked;
        if (and_mask_oversized(inst, len, branch_targets, next, &xedd,
                               &masked, NULL)) {
            xed_decoded_inst_t and_inst;
            decode_init(&and_inst);
            if (xed_decode(&and_inst, inst + masked, len - masked) ==
                    XED_ERROR_NONE) {
                struct partners with = partners_one(offset);
                emit_finding_with(&sink, "oversized AND mask", masked,
                    &and_inst, inst + masked, &with);
                ++errors;
            }
        }

        // Multi-instruction peephole: a defensive zero-source constant in
        // front of a TZCNT or LZCNT, which define that answer themselves.
        // Target-gated: the same MOV is the false-dependency break on the
        // cores that still need one. Reported against the mov (at `offset`),
        // the removable instruction. See bitscan_default_dead.
        if ((tprops & TARGET_BITSCAN_DEP_FIXED) != 0 &&
            bitscan_default_dead(inst, len, next, &xedd)) {
            emit_finding_with(&sink, "redundant bit-scan default", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: the scalar sibling of the above, where
        // the waypoint is a general-purpose register and the consumer moves
        // the value into the vector file. Reported against the load (at
        // `offset`). See load_foldable_into_vec_transfer.
        if (load_foldable_into_vec_transfer(inst, len, branch_targets, next,
                                            &xedd, NULL)) {
            emit_finding_with(&sink, "load foldable into vector transfer", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a LOCK CMPXCHG retry loop whose body is
        // one bitwise op is an atomic fetch-op, which LOCK OR/AND/XOR performs
        // in a single instruction. Reported against the loop head (at
        // `offset`), the first of the three instructions the fold removes.
        // See cas_fetch_op_loop.
        if (cas_fetch_op_loop(inst, len, branch_targets, offset, next,
                              &xedd, NULL)) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, 3);
            emit_finding_with(&sink, "CAS loop foldable into LOCK op", offset, &xedd,
                inst + offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: a narrow load feeding an in-place sign/
        // zero-extension is a single extending load. Reported against the load
        // (at `offset`), the removable instruction. See
        // load_foldable_into_extend.
        if (load_foldable_into_extend(inst, len, branch_targets, next,
                                      &xedd)) {
            emit_finding_with(&sink, "load foldable into extend", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a load whose sole use is the CMP or TEST
        // that follows it is one instruction, since the compare takes the
        // memory operand directly. Reported against the load (at `offset`),
        // the removable instruction. See load_foldable_into_compare.
        if (load_foldable_into_compare(inst, len, branch_targets, next,
                                       &xedd)) {
            emit_finding_with(&sink, "load foldable into compare", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a load whose sole use is the arithmetic
        // that follows it is one instruction, since the two-operand ALU forms
        // take their source from memory. Reported against the load (at
        // `offset`), the removable instruction. See load_foldable_into_alu.
        if (load_foldable_into_alu(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "load foldable into ALU", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: mov dest, srcA followed by an add into
        // dest -- add dest, srcB, add/sub dest, imm, or inc/dec dest -- is
        // the three-operand lea dest, [srcA + addend], saving the mov.
        // Reported against the mov (at `offset`). See mov_add_foldable_to_lea.
        struct partners mov_add_with = {0};
        bool mov_add_lea = mov_add_foldable_to_lea(inst, len, branch_targets,
                                                   next, &xedd, &mov_add_with);
        if (mov_add_lea) {
            emit_finding_with(&sink, "MOV+ADD foldable to LEA", offset, &xedd,
                inst + offset, &mov_add_with);
            ++errors;
            lea_add_at = next;
        }

        // Multi-instruction peephole: mov B, A whose readers could all read
        // A, B dying after them, is a copy the readers do not need. Reported
        // against the mov (at `offset`), the one that disappears. See
        // mov_copy_foldable.
        struct partners copy_with = {0};
        if (mov_copy_foldable(inst, len, branch_targets, next, &xedd,
                              &copy_with)) {
            emit_finding_with(&sink, "MOV copy foldable", offset, &xedd,
                inst + offset, &copy_with);
            ++errors;
        }

        // Multi-instruction peephole: shl reg, k ; sar/shr reg, k sign- or
        // zero-extends the low width-k bits in place, which a single movsx/
        // movzx computes. Reported against the shl (at `offset`). See
        // shift_pair_foldable_to_extend.
        if (shift_pair_foldable_to_extend(inst, len, branch_targets, next,
                                          &xedd)) {
            emit_finding_with(&sink, "shift pair foldable into extend", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: cmp reg, 1 ; jb/jae branches on
        // "unsigned < 1", which is "== 0" -- test reg, reg ; jz/jnz answers it
        // a byte shorter. Reported against the cmp (at `offset`). See
        // cmp_one_branch_foldable.
        if (offset != deleted_at &&
            cmp_one_branch_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "suboptimal CMP one", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: cmp x, 128 ; jb needs an imm32 where
        // cmp x, 127 ; jbe fits an imm8 (and -129 ; jbe -> -128 ; jb).
        // Reported against the cmp (at `offset`). See cmp_128_branch_foldable.
        if (offset != deleted_at &&
            cmp_128_branch_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "oversized CMP 128", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: cmp r, X ; jcc ; ... ; sub r, X
        // subtracts twice; the SUB can take the CMP's place. Reported against
        // the cmp (at `offset`). See cmp_sub_foldable.
        struct partners cmp_sub_with = {0};
        if (offset != deleted_at &&
            cmp_sub_foldable(inst, len, branch_targets, next, &xedd,
                             &cmp_sub_with)) {
            emit_finding_with(&sink, "CMP foldable into SUB", offset, &xedd,
                inst + offset, &cmp_sub_with);
            ++errors;
        }

        // Multi-instruction peephole: mov a, c ; sub a, X ; ... ; cmp c, X
        // compares what the SUB already compared. Reported against the cmp,
        // the instruction that goes. See sub_cmp_redundant. It yields to
        // "MOV+ADD foldable to LEA" on the same MOV: the LEA sets no flags,
        // so the two rewrites exclude each other, and that one came first.
        xed_decoded_inst_t sub_cmp;
        size_t sub_cmp_offset;
        if (!mov_add_lea &&
            sub_cmp_redundant(inst, len, branch_targets, next, &xedd,
                              &sub_cmp, &sub_cmp_offset) &&
            !dead_compare_reported(inst, len, &sub_cmp, sub_cmp_offset)) {
            struct partners with = partners_one(offset);
            partners_add(&with, next);
            emit_finding_with(&sink, "redundant CMP after SUB",
                sub_cmp_offset, &sub_cmp, inst + sub_cmp_offset, &with);
            ++errors;
            deleted_at = sub_cmp_offset;
        }

        // Multi-instruction peephole: add a, X ; ... ; cmp a, X ; jb (or
        // cmp X, a ; ja) asks for the carry the ADD already set. Reported
        // against the cmp, the instruction that goes. See add_cmp_redundant.
        // Like the SUB window it yields to "MOV+ADD foldable to LEA", whose
        // LEA would set no carry.
        xed_decoded_inst_t add_cmp;
        size_t add_cmp_offset;
        struct partners add_cmp_with = partners_one(offset);
        if (offset != lea_add_at &&
            add_cmp_redundant(inst, len, branch_targets, next, &xedd,
                              &add_cmp, &add_cmp_offset, &add_cmp_with)) {
            emit_finding_with(&sink, "redundant CMP after ADD",
                add_cmp_offset, &add_cmp, inst + add_cmp_offset,
                &add_cmp_with);
            ++errors;
            deleted_at = add_cmp_offset;
        }

        // Multi-instruction peephole: mov m, 1 ; shl m, cl ; or x, m (or
        // xor, not+and, andn) is bts/btc/btr x, rcx. Reported against the
        // mov (at `offset`), the first instruction that goes. See
        // shifted_bit_foldable.
        struct partners bit_with = {0};
        if (shifted_bit_foldable(inst, len, branch_targets, next, &xedd,
                                 &bit_with)) {
            emit_finding_with(&sink, "missing BTS/BTR/BTC", offset, &xedd,
                inst + offset, &bit_with);
            ++errors;
        }

        // Multi-instruction peephole: shr r64, k ; movzx r32, r8/r16 (or
        // and r, 2^(32-k)-1) is shr r32, k. Reported against the shr (at
        // `offset`), which changes; the extension goes. See
        // shr_extension_foldable.
        if (offset != deleted_at &&
            shr_extension_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "SHR+zero-extension foldable", offset, &xedd,
                inst + offset, &pair);
            ++errors;
            deleted_at = next;
        }

        // Multi-instruction peephole: and r8, imm ; movzx r32, r8 is and
        // r32, imm. Reported against the AND; the MOVZX goes. See
        // and_movzx_foldable.
        if (offset != deleted_at &&
            and_movzx_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "AND+MOVZX foldable", offset, &xedd,
                inst + offset, &pair);
            ++errors;
            deleted_at = next;
        }

        // Multi-instruction peephole: jcc L1 ; jcc L2 on one condition, the
        // second never taken. Reported against the second (at `offset`),
        // which goes. See repeated_jcc.
        if (offset != deleted_at && have_prev &&
            repeated_jcc(&prev, &xedd, branch_targets, offset)) {
            struct partners with = partners_one(prev_offset);
            emit_finding_with(&sink, "repeated conditional branch", offset, &xedd,
                inst + offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: mov a, b ; and a, X with a dead and
        // the flags read is test b, X. Reported against the mov (at
        // `offset`), which goes. See mov_and_test_foldable.
        if (mov_and_test_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "MOV+AND foldable to TEST", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: a compare read by CMOVBE/CMOVA or
        // SETBE/SETA, two uops on many cores, can be swapped (or take C+1)
        // so its readers ask B/AE instead. Reported against the cmp (at `offset`). See
        // cmov_be_compare_rewritable.
        struct partners be_with = {0};
        if (offset != deleted_at &&
            cmov_be_compare_rewritable(inst, len, branch_targets, next,
                                       &xedd, &be_with)) {
            emit_finding_with(&sink, "suboptimal BE/A compare", offset,
                &xedd, inst + offset, &be_with);
            ++errors;
        }

        // Multi-instruction peephole: cmovcc b, a ; mov a, b with b dead is
        // cmovncc a, b. Reported against the cmov (at `offset`), which
        // changes; the mov goes. See cmov_mov_foldable.
        if (cmov_mov_foldable(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "CMOV+MOV foldable", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: setcc X ; test X, X ; je/jne branches on a
        // condition the compare flags still hold, so the test is redundant.
        // Reported against the setcc (at `offset`). See redundant_test_after_setcc.
        if (redundant_test_after_setcc(inst, len, branch_targets, next,
                                       &xedd)) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, 2);
            emit_finding_with(&sink, "redundant TEST after SETcc", offset, &xedd,
                inst + offset, &with);
            ++errors;
        }

        // Multi-instruction peephole: setcc X ; xor X, 1 inverts the boolean
        // the complementary condition code produces outright. Reported against
        // the SETcc (at `offset`), where the replacement lands and from which
        // the XOR disappears. See setcc_xor_one_invertible.
        xed_decoded_inst_t inverting_xor;
        if (setcc_xor_one_invertible(inst, len, branch_targets, next, &xedd,
                                     &inverting_xor)) {
            emit_finding_with(&sink, "suboptimal SETcc inversion", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole: setb/setae X ; [movzx Y, X] ; add/sub
        // Z, Y is adc/sbb Z, 0 or -1. Reported against the SETcc (at
        // `offset`), which goes with the MOVZX; the ADD/SUB changes. The
        // SETZU and zero-extension advice below would keep the MOVZX's
        // work, so a fold here stands them down. See
        // setcc_add_carry_foldable.
        size_t carry_movzx;
        bool carry_fold = offset != deleted_at &&
            setcc_add_carry_foldable(inst, len, branch_targets, next, &xedd,
                                     upper_zero_here, &carry_movzx);
        if (carry_fold) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, carry_movzx != SIZE_MAX ? 2 : 1);
            emit_finding_with(&sink, "SETcc+ADD foldable to ADC/SBB", offset, &xedd,
                inst + offset, &with);
            ++errors;
            if (carry_movzx != SIZE_MAX) {
                deleted_at = carry_movzx;
            }
        }

        // Multi-instruction peephole: setcc X ; movzx of X into its own
        // 32/64-bit parent. Under -m apx the pair is one zero-upper setcc
        // -- setzu.cc r32 writes the 0/1 result zero-extended to 64 bits
        // (the EVEX ND=1 form; XED's record models the byte register, the
        // APX spec defines the upper bits zeroed), reads the same
        // condition flags, and nothing sits between the pair to see the
        // dropped intermediate state -- an exact fold, reported against
        // the SETcc (at `offset`), where the replacement lands. Without
        // the extension the finding stays the advisory: Intel's preferred
        // form zeroes the parent ahead of the compare instead, dropping
        // the movzx and its partial-register merge, reported against the
        // movzx (at `next`), the instruction the preferred form removes.
        // One matcher, one site, one finding either way. See
        // setcc_movzx_zero_extend.
        xed_decoded_inst_t widen_movzx;
        if (!carry_fold &&
            setcc_movzx_zero_extend(inst, len, branch_targets, next, &xedd,
                                    &widen_movzx)) {
            if ((extensions & X86LINT_EXT_APX) != 0) {
                // The zero-upper form replaces the pair in place, so under
                // APX this is a verified rewrite rather than advice.
                emit_finding_with(&sink, "missing APX SETZU", offset, &xedd,
                    inst + offset, &pair);
                ++errors;
            } else if ((classes & X86LINT_CLASS_ADVISORY) != 0) {
                struct partners with = partners_one(offset);
                emit_finding_with(&sink, "suboptimal SETcc zero-extension",
                    next, &widen_movzx, inst + next, &with);
                ++errors;
            }
        }

        // Advisory multi-instruction peephole, only when the caller enabled
        // BMI2: mov rX, -1 ; shl/shlx rX ; not rX ; and rX, rY is one
        // bzhi rX, rY, count when the count is below the width, which the
        // tool cannot verify. Reported against the MOV (at `offset`), where
        // the replacement lands; the window's NOT is remembered so the ANDN
        // fold inside it is not reported beside the advice that subsumes
        // it. See mov_shl_not_and_foldable_to_bzhi.
        size_t not_offset;
        if ((extensions & X86LINT_EXT_BMI2) != 0 &&
            (classes & X86LINT_CLASS_ADVISORY) != 0 &&
            mov_shl_not_and_foldable_to_bzhi(inst, len, branch_targets, next,
                                             &xedd, &not_offset)) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, 3);
            emit_finding_with(&sink, "missing BZHI", offset, &xedd,
                inst + offset, &with);
            ++errors;
            bzhi_not_offset = not_offset;
        }

        // Multi-instruction peephole, only when the caller enabled BMI1:
        // not rX ; and rX, rY collapses to one andn rX, rX, rY. Reported
        // against the NOT (at `offset`), where the replacement lands. See
        // not_and_foldable_to_andn.
        if ((extensions & X86LINT_EXT_BMI1) != 0 &&
            offset != bzhi_not_offset &&
            not_and_foldable_to_andn(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "missing ANDN", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole, only when the caller enabled BMI1:
        // lea rY, [rX-1] ; and rY, rX collapses to one blsr rY, rX. Reported
        // against the LEA (at `offset`), where the replacement lands. See
        // lea_and_foldable_to_blsr.
        if ((extensions & X86LINT_EXT_BMI1) != 0 &&
            lea_and_foldable_to_blsr(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "missing BLSR", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole, only when the caller enabled BMI1:
        // lea rY, [rX-1] ; xor rY, rX collapses to one blsmsk rY, rX.
        // Reported against the LEA (at `offset`), where the replacement
        // lands. See lea_xor_foldable_to_blsmsk.
        if ((extensions & X86LINT_EXT_BMI1) != 0 &&
            lea_xor_foldable_to_blsmsk(inst, len, branch_targets, next,
                                       &xedd)) {
            emit_finding_with(&sink, "missing BLSMSK", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole, only when the caller enabled BMI1:
        // mov rY, rX ; neg rY ; and rY, rX collapses to one blsi rY, rX.
        // Reported against the MOV (at `offset`), where the replacement
        // lands. See mov_neg_and_foldable_to_blsi.
        struct partners ndd_with = {0};
        if ((extensions & X86LINT_EXT_BMI1) != 0 &&
            mov_neg_and_foldable_to_blsi(inst, len, branch_targets, next,
                                         &xedd)) {
            struct partners with = {0};
            partners_run(&with, inst, len, next, 2);
            emit_finding_with(&sink, "missing BLSI", offset, &xedd,
                inst + offset, &with);
            ++errors;
        }
        // Multi-instruction peephole, only when the caller enabled APX:
        // mov rY, rX ; op rY, src -- a destructive op consuming the fresh
        // copy (or a fresh load: mov rY, [mem]) -- collapses to one EVEX
        // new-data-destination op rY, rX, src (op rY, [mem], src). The
        // `else` keeps it off a site the BLSI collapse above
        // claimed: that triple begins with the same mov/neg pair, and the
        // 3 -> 1 advice supersedes this 2 -> 1 fold (a merely gate-
        // suppressed BLSI still falls through to here). Reported against
        // the MOV (at `offset`), where the replacement lands. See
        // mov_op_foldable_to_apx_ndd.
        else if ((extensions & X86LINT_EXT_APX) != 0 &&
            mov_op_foldable_to_apx_ndd(inst, len, branch_targets, next,
                                       &xedd, &ndd_with)) {
            emit_finding_with(&sink, "missing APX NDD", offset, &xedd,
                inst + offset, &ndd_with);
            ++errors;
        }

        // Multi-instruction peephole, only when the caller enabled BMI2:
        // mul rdx ; mov rax, rdx collapses to one mulx rax, rdx, rax.
        // Reported against the MUL (at `offset`), where the replacement
        // lands. See mul_foldable_to_mulx.
        if ((extensions & X86LINT_EXT_BMI2) != 0 &&
            mul_foldable_to_mulx(inst, len, branch_targets, next, &xedd)) {
            emit_finding_with(&sink, "missing MULX", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Multi-instruction peephole, only when the caller enabled MOVBE:
        // mov rX, [mem] ; bswap rX collapses to one movbe rX, [mem].
        // Reported against the MOV (at `offset`), where the replacement
        // lands. See mov_bswap_foldable_to_movbe.
        if ((extensions & X86LINT_EXT_MOVBE) != 0 &&
            mov_bswap_foldable_to_movbe(inst, len, branch_targets, next,
                                        &xedd)) {
            emit_finding_with(&sink, "missing MOVBE", offset, &xedd,
                inst + offset, &pair);
            ++errors;
        }

        // Single instruction, only when the caller enabled AVX-512: a VEX
        // disp32 the EVEX form's disp8*N carries in one byte. See
        // check_oversized_vex_displacement.
        if ((extensions & X86LINT_EXT_AVX512) != 0 &&
            !check_oversized_vex_displacement(&xedd, inst + offset)) {
            emit_finding(&sink, "oversized VEX displacement", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // Backward peephole: an in-place movzx/movsx/movsxd re-establishing
        // bits the immediately preceding extension already provided is a pure
        // no-op. Justified solely by `prev`, so a direct edge onto this
        // instruction -- a path that skips the producer -- rejects it (the
        // same condition guarding the writes_zero_extended_32 escape above).
        // Reported against the re-extension (at `offset`), the removable
        // instruction. See redundant_reextension.
        if (have_prev && redundant_reextension(&prev, &xedd) &&
            !branch_target_in(branch_targets, offset, offset + 1)) {
            struct partners with = partners_one(prev_offset);
            emit_finding_with(&sink, "redundant re-extension", offset, &xedd,
                inst + offset, &with);
            ++errors;
        }

        // Single-instruction advisory with a backward suppression: a POPCNT/
        // LZCNT/TZCNT whose destination the adjacent predecessor did not
        // redefine carries a false output dependency on affected Intel
        // cores; a zero idiom just before the count breaks it. See
        // popcnt_false_dep.
        // The phantom destination is Sandy Bridge through Cascade Lake;
        // Ice Lake and Zen have no such input, so the inserted XOR would
        // be pure cost there.
        if ((tprops & TARGET_POPCNT_FALSE_DEP) != 0 &&
            popcnt_false_dep(&xedd, &dep_history, tprops)) {
            emit_finding(&sink, "missing POPCNT dependency break", offset,
                &xedd, inst + offset);
            ++errors;
        }

        // The bit scans keep their destination on a zero source, a true
        // input on every core; where the code visibly replaces the zero
        // case, a zero idiom first removes it. See bsf_false_dep.
        struct partners bsf_with = {0};
        if (bsf_false_dep(&xedd, &dep_history, inst, len, next, &bsf_with)) {
            emit_finding_with(&sink, "missing BSF/BSR dependency break",
                offset, &xedd, inst + offset, &bsf_with);
            ++errors;
        }

        // Single-instruction advisory with a backward suppression: a legacy
        // scalar SSE instruction writes only its destination's low element
        // and merges into the rest, so a destination the adjacent
        // predecessor did not rewrite carries a false dependency; a vector
        // zero idiom just before breaks it. See sse_merge_false_dep.
        //
        // Advisory class, with the merging scalar move below: the inserted
        // XORPS zeroes the destination's upper lanes, which is right only
        // where nothing reads them, and the check assumes that rather than
        // proving it -- code that keeps scalars in vector registers never
        // wants those bits, but no walk here can see every reader.
        // tools/rwfuzz, whose epilogue reads every lane, shows the residue.
        if ((classes & X86LINT_CLASS_ADVISORY) != 0 &&
            sse_merge_false_dep(&xedd, &dep_history, xmm_zeroed)) {
            emit_finding(&sink, "missing SSE dependency break", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // The VEX/EVEX counterpart: the three-operand scalar forms name the
        // merge source outright, so a merge operand that is neither the data
        // source nor freshly rewritten is a false dependency the encoding
        // could have avoided for free. See vex_merge_false_dep.
        if (vex_merge_false_dep(&xedd, &dep_history)) {
            emit_finding(&sink, "stale VEX merge operand", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // The family's moves: a register-to-register MOVSS/MOVSD (or a
        // VMOVSS/VMOVSD whose merge operand is neither the source nor
        // fresh) merges where MOVAPS would copy -- a false dependency and
        // a lost move elimination in one, unless a downstream vector read
        // proves the merge a deliberate blend. See scalar_move_false_dep.
        // Advisory class: the forward gate finds blends within its
        // lookahead, and past it MOVAPS would overwrite lanes a blend wants.
        if ((classes & X86LINT_CLASS_ADVISORY) != 0 &&
            scalar_move_false_dep(&xedd, &dep_history, inst, len, next)) {
            emit_finding(&sink, "merging scalar move", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // Its general-purpose sibling: an 8- or 16-bit register-destination
        // MOV merges into its parent, and MOVZX performs the same load or
        // copy writing the register whole -- a gated equivalence rewrite,
        // reported only when the bits above the written width are provably
        // dead. See narrow_move_merge.
        if (narrow_move_merge(&xedd, inst, len, branch_targets, next)) {
            emit_finding(&sink, "merging narrow move", offset, &xedd,
                inst + offset);
            ++errors;
        }

        // MOVZX or MOVSX into a 16-bit register merges the same way, and
        // the 32-bit destination is a byte shorter. See extend_to_r16.
        if (extend_to_r16(&xedd, inst, len, next)) {
            emit_finding(&sink, "MOVZX/MOVSX to 16-bit register", offset,
                &xedd, inst + offset);
            ++errors;
        }

        // AVX-SSE transition. A legacy SSE instruction preserves bits
        // 255:128 of its destination's ymm register, so executing one
        // while any of ymm0-15 carries dirty upper state costs: Sandy
        // Bridge through Broadwell take an ~70-cycle state save on the
        // first such instruction (and another restore returning to 256-bit
        // code), and from Skylake every legacy SSE instruction in dirty
        // state carries a false dependency on its destination's stale
        // upper half instead -- a merge input, exactly the scalar-merge
        // hazard at 128-bit scale. AMD cores take no penalty; the finding
        // targets Intel. The fix is VZEROUPPER after the last 256-bit use
        // (what compilers emit before every return and call when ymm was
        // touched -- which is why compiled code is clean and the
        // population is hand-written assembly and JIT output), or the VEX
        // spelling of the SSE code, which does not merge.
        //
        // The state machine claims DIRTY only when it is provable on
        // every path here: a ymm0-15/zmm0-15 write seen on this
        // straight-line run, killed by VZEROUPPER/VZEROALL or an
        // XRSTOR-family state load, by any control transfer (a callee may
        // clean the state; past a RET or JMP the next bytes are another
        // context), and -- the merge point -- by an incoming direct
        // branch edge, whose path may arrive clean. A conditional
        // branch's fallthrough keeps the state. Edges the sweep cannot
        // see (indirect branches, jump tables) are the linear sweep's
        // documented residual and err here toward silence only if they
        // LAND mid-run unobserved -- collect_branch_targets marks every
        // direct target, and an unseen indirect edge could only make a
        // flagged site reachable with clean uppers, where the rewrite
        // (vzeroupper, or the VEX spelling) stays harmless.
        if (branch_target_in(branch_targets, offset, offset + 1)) {
            ymm_upper_dirty = false;
        }
        if (ymm_upper_dirty && legacy_sse_with_xmm(&xedd)) {
            emit_finding(&sink, "AVX-SSE transition", offset, &xedd,
                inst + offset);
            ++errors;
        }
        switch (xed_decoded_inst_get_iclass(&xedd)) {
        case XED_ICLASS_VZEROUPPER:
        case XED_ICLASS_VZEROALL:
        case XED_ICLASS_XRSTOR:
        case XED_ICLASS_XRSTOR64:
        case XED_ICLASS_XRSTORS:
        case XED_ICLASS_XRSTORS64:
        case XED_ICLASS_FXRSTOR:
        case XED_ICLASS_FXRSTOR64:
            ymm_upper_dirty = false;
            break;
        default: {
            xed_category_enum_t cat = xed_decoded_inst_get_category(&xedd);
            if (cat == XED_CATEGORY_CALL || cat == XED_CATEGORY_RET ||
                cat == XED_CATEGORY_UNCOND_BR ||
                cat == XED_CATEGORY_SYSCALL || cat == XED_CATEGORY_SYSRET ||
                cat == XED_CATEGORY_INTERRUPT) {
                ymm_upper_dirty = false;
            } else if (writes_wide_vector(&xedd)) {
                ymm_upper_dirty = true;
            }
            break;
        }
        }

        prev = xedd;
        have_prev = true;
        prev_offset = offset;
        dep_history_push(&dep_history, &xedd);
        xmm_zero_leave(&xmm_zero, &xedd, offset, next, len);
        offset = next;
    }

    free(xmm_zero.heap);
    free(backward_targets);
    free(call_targets);
    free(branch_targets);
    free(reached);
    return errors;
}

// What an instruction does to RSP, when that is a constant: false when it
// writes RSP in a way this does not follow (LEAVE, `mov rsp, rbp`, `and rsp,
// -32`, a 16-bit push), true with *delta 0 when it does not write RSP at all.
// CALL and RET are the caller's business.
static bool rsp_delta(const xed_decoded_inst_t *xedd, int64_t *delta)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    unsigned width = xed_decoded_inst_get_operand_width(xedd);
    *delta = 0;
    switch (ic) {
    case XED_ICLASS_PUSH:
    case XED_ICLASS_PUSHFQ:
        *delta = -8;
        return width == 64;
    case XED_ICLASS_POPFQ:
        *delta = 8;
        return width == 64;
    case XED_ICLASS_POP:
        *delta = 8;
        return width == 64 &&
            xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) != XED_REG_RSP;
    case XED_ICLASS_ADD:
    case XED_ICLASS_SUB:
        if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_RSP &&
            xed_decoded_inst_get_immediate_width(xedd) != 0 &&
            xed_decoded_inst_number_of_memory_operands(xedd) == 0) {
            int64_t imm = xed_decoded_inst_get_signed_immediate(xedd);
            *delta = ic == XED_ICLASS_ADD ? imm : -imm;
            return true;
        }
        break;
    case XED_ICLASS_LEA:
        if (xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0) == XED_REG_RSP) {
            if (xed_decoded_inst_get_base_reg(xedd, 0) != XED_REG_RSP ||
                xed_decoded_inst_get_index_reg(xedd, 0) != XED_REG_INVALID) {
                return false;
            }
            *delta = xed_decoded_inst_get_memory_displacement_width(xedd, 0)
                ? xed_decoded_inst_get_memory_displacement(xedd, 0) : 0;
            return true;
        }
        break;
    default:
        break;
    }
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        if ((!xed_operand_is_register(name) &&
             !xed_operand_is_memory_addressing_register(name)) ||
            !xed_operand_written(operand)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) == XED_REG_RSP) {
            return false;
        }
    }
    return true;
}

// The row of a function's unwind table that covers `pc`, or NULL before the
// first.
static const x86lint_cfa_row *cfa_row_at(const x86lint_cfa_row *rows,
                                         size_t nrows, uint64_t pc)
{
    size_t lo = 0, hi = nrows;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rows[mid].pc <= pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo == 0 ? NULL : &rows[lo - 1];
}

// What the unwind check knows of a frame from the code alone, each distance
// counted from the canonical frame address: `sp_depth` to RSP and `fp_off` to
// RBP, each with a flag saying it is known on the fall-through path to this
// instruction. `realigned` says RSP was rounded down to more than the ABI's
// 16 bytes and not set from a register since, so no constant offset from it
// can name the CFA.
struct unwind_state {
    bool sp_known;
    bool fp_known;
    bool realigned;
    int64_t sp_depth;
    int64_t fp_off;
};

// True when the instruction writes any part of `reg`, a 64-bit register.
static bool writes_gpr64(const xed_decoded_inst_t *xedd, xed_reg_enum_t reg)
{
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        if ((!xed_operand_is_register(name) &&
             !xed_operand_is_memory_addressing_register(name)) ||
            !xed_operand_written(operand)) {
            continue;
        }
        if (xed_get_largest_enclosing_register(
                xed_decoded_inst_get_reg(xedd, name)) == reg) {
            return true;
        }
    }
    return false;
}

// Carry `st` across one instruction that is not a control transfer. RSP and
// RBP are each followed through the constant adjustments and through the
// copies between them that a frame-pointer prologue and epilogue are made
// of: `mov rbp, rsp`, `lea rbp, [rsp+d]`, `mov rsp, rbp`, `lea rsp, [rbp+d]`
// and LEAVE. Any other write to either register ends what is known of it.
static void unwind_step(const xed_decoded_inst_t *xedd, struct unwind_state *st)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    xed_reg_enum_t dst = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    bool reg_form = xed_decoded_inst_number_of_memory_operands(xedd) == 0;
    struct unwind_state in = *st;

    if (ic == XED_ICLASS_LEAVE) {
        // mov rsp, rbp ; pop rbp
        st->sp_known = in.fp_known;
        st->sp_depth = in.fp_off - 8;
        st->fp_known = false;
        st->realigned = false;
        return;
    }
    if (ic == XED_ICLASS_MOV && reg_form) {
        xed_reg_enum_t src = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
        if (dst == XED_REG_RBP && src == XED_REG_RSP) {
            st->fp_known = in.sp_known;
            st->fp_off = in.sp_depth;
            return;
        }
        if (dst == XED_REG_RSP && src == XED_REG_RBP) {
            st->sp_known = in.fp_known;
            st->sp_depth = in.fp_off;
            st->realigned = false;
            return;
        }
    }
    if (ic == XED_ICLASS_LEA && (dst == XED_REG_RBP || dst == XED_REG_RSP) &&
        xed_decoded_inst_get_index_reg(xedd, 0) == XED_REG_INVALID) {
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(xedd, 0);
        int64_t disp = xed_decoded_inst_get_memory_displacement_width(xedd, 0)
            ? xed_decoded_inst_get_memory_displacement(xedd, 0) : 0;
        if (dst == XED_REG_RBP && base == XED_REG_RSP) {
            st->fp_known = in.sp_known;
            st->fp_off = in.sp_depth - disp;
            return;
        }
        if (dst == XED_REG_RSP && base == XED_REG_RBP) {
            st->sp_known = in.fp_known;
            st->sp_depth = in.fp_off - disp;
            st->realigned = false;
            return;
        }
    }
    if (ic == XED_ICLASS_AND && dst == XED_REG_RSP && reg_form &&
        xed_decoded_inst_get_immediate_width(xedd) != 0) {
        // Rounding RSP down. To 16 bytes or fewer it may well do nothing,
        // the ABI having aligned the stack already, and says nothing either
        // way; to more it moves RSP by an amount no table can state.
        int64_t mask = xed_decoded_inst_get_signed_immediate(xedd);
        st->sp_known = false;
        st->realigned = mask <= -32 && (-mask & (-mask - 1)) == 0;
        return;
    }
    int64_t delta;
    if (!rsp_delta(xedd, &delta)) {
        st->sp_known = false;
        st->realigned = false;
    } else if (st->sp_known) {
        st->sp_depth -= delta;
    }
    if (writes_gpr64(xedd, XED_REG_RBP)) {
        st->fp_known = false;
    }
}

// True for the transfers behind which nothing is known on the fall-through
// path: the next instruction, if it runs at all, was reached from elsewhere.
static bool unwind_path_ends(const xed_decoded_inst_t *xedd)
{
    xed_category_enum_t category = xed_decoded_inst_get_category(xedd);
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    return category == XED_CATEGORY_UNCOND_BR ||
        category == XED_CATEGORY_RET ||
        category == XED_CATEGORY_SYSRET ||
        category == XED_CATEGORY_INTERRUPT ||
        ic == XED_ICLASS_UD0 || ic == XED_ICLASS_UD1 ||
        ic == XED_ICLASS_UD2 || ic == XED_ICLASS_HLT;
}

// One pass over a function for x86lint_unwind_check, which makes two.
//
// With `sink` NULL it only asks whether the function has one frame pointer:
// whether every write to RBP that the walk reaches is either a copy from an
// RSP whose distance from the CFA is known, all such copies agreeing on the
// distance, or the `pop rbp` or LEAVE that hands the caller's RBP back. If
// so it returns true and the distance in *frame_fp.
//
// With `sink` set it compares and reports, and `frame_fp`, when not NULL, is
// that distance from the first pass.
static bool unwind_walk(const uint8_t *code, size_t flen, uint64_t pc0,
                        size_t start, const uint8_t *reached,
                        const x86lint_cfa_row *rows, size_t nrows,
                        int64_t *frame_fp, struct finding_sink *sink,
                        int *errors, uint8_t *flagged)
{
    struct unwind_state st = {0};
    static const struct unwind_state nothing = {0};
    bool one_frame = true, have_copy = false, fp_reported = false;
    int64_t copy_fp = 0;
    for (size_t off = 0; off < flen;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, code + off, flen - off) != XED_ERROR_NONE) {
            st = nothing;
            off += 1;
            continue;
        }
        size_t next = off + xed_decoded_inst_get_length(&xedd);
        if (!reached_at(reached, off)) {
            st = nothing;
            off = next;
            continue;
        }
        const x86lint_cfa_row *row = cfa_row_at(rows, nrows, pc0 + off);
        xed_category_enum_t category = xed_decoded_inst_get_category(&xedd);
        if (row == NULL) {
            st = nothing;
            off = next;
            continue;
        }
        if (row->base != X86LINT_CFA_RSP) {
            // Where the table has left RSP the code may be doing what a
            // straight-line walk cannot count: a stack-clash probe loop
            // runs under an R11-based CFA and moves RSP once per page.
            st.sp_known = false;
        }
        if (category != XED_CATEGORY_NOP &&
            category != XED_CATEGORY_WIDENOP) {
            if (row->base == X86LINT_CFA_RSP && !st.sp_known &&
                !st.realigned) {
                st.sp_known = true;
                st.sp_depth = row->offset;
            } else if (row->base == X86LINT_CFA_RBP && !st.fp_known) {
                st.fp_known = true;
                st.fp_off = sink != NULL && frame_fp != NULL
                    ? *frame_fp : row->offset;
            }
        }
        if (category == XED_CATEGORY_CALL) {
            if (sink != NULL) {
                bool wrong = false;
                if (row->base == X86LINT_CFA_RSP) {
                    wrong = st.sp_known ? row->offset != st.sp_depth
                                        : st.realigned;
                } else if (row->base == X86LINT_CFA_RBP && st.fp_known &&
                           row->offset != st.fp_off) {
                    wrong = !fp_reported;
                    fp_reported = true;
                    st.fp_off = row->offset;
                }
                if (wrong) {
                    emit_finding(sink, "unwind info mismatch", start + off,
                        &xedd, code + off);
                    ++*errors;
                    if (flagged != NULL) {
                        flagged[off >> 3] |= (uint8_t) (1u << (off & 7));
                    }
                }
            }
            st.sp_known = false;
            st.realigned = false;
        } else if (unwind_path_ends(&xedd)) {
            st = nothing;
        } else {
            unwind_step(&xedd, &st);
            if (sink == NULL && writes_gpr64(&xedd, XED_REG_RBP)) {
                xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
                if (ic == XED_ICLASS_LEAVE ||
                    (ic == XED_ICLASS_POP &&
                     xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0) ==
                         XED_REG_RBP)) {
                    // the caller's RBP back
                } else if (st.fp_known &&
                           (!have_copy || copy_fp == st.fp_off)) {
                    have_copy = true;
                    copy_fp = st.fp_off;
                } else {
                    one_frame = false;
                }
            }
        }
        off = next;
    }
    if (sink == NULL && one_frame && have_copy) {
        *frame_fp = copy_fp;
        return true;
    }
    return false;
}

// The DWARF number of the callee-saved general register `reg` is part of,
// or -1: RBX, RBP and R12 to R15.
static int callee_saved_dwarf(xed_reg_enum_t reg)
{
    switch (xed_get_largest_enclosing_register(reg)) {
    case XED_REG_RBX: return 3;
    case XED_REG_RBP: return 6;
    case XED_REG_R12: return 12;
    case XED_REG_R13: return 13;
    case XED_REG_R14: return 14;
    case XED_REG_R15: return 15;
    default: return -1;
    }
}

// True when the instruction depends on the value of a callee-saved register
// that nothing on the path has written: `written` is those that have been.
// Saving one -- a PUSH, a MOV to memory -- is not depending on it, and
// neither is `xor r, r`.
static bool reads_unwritten_callee_saved(const xed_decoded_inst_t *xedd,
                                         unsigned written)
{
    xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(xedd);
    const xed_inst_t *xi = xed_decoded_inst_inst(xedd);
    unsigned nops = xed_inst_noperands(xi);
    unsigned nmem = xed_decoded_inst_number_of_memory_operands(xedd);
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(xedd, XED_OPERAND_REG1);
    if (nmem == 0 && r0 != XED_REG_INVALID && r0 == r1 &&
        (ic == XED_ICLASS_XOR || ic == XED_ICLASS_SUB)) {
        return false;
    }
    bool save = ic == XED_ICLASS_PUSH ||
        (ic == XED_ICLASS_MOV && nmem != 0 &&
         xed_operand_name(xed_inst_operand(xi, 0)) == XED_OPERAND_MEM0);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *operand = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(operand);
        if (!xed_operand_is_register(name) || !xed_operand_read(operand)) {
            continue;
        }
        int r = callee_saved_dwarf(xed_decoded_inst_get_reg(xedd, name));
        if (r < 0 || (written & (1u << r)) != 0 || save ||
            (r == 6 && ic == XED_ICLASS_LEAVE)) {
            continue;
        }
        return true;
    }
    // Address registers, LEA's included, which is no memory operand.
    for (unsigned m = 0; m < nmem + (ic == XED_ICLASS_LEA ? 1u : 0u); ++m) {
        xed_reg_enum_t regs[2] = {
            xed_decoded_inst_get_base_reg(xedd, m),
            xed_decoded_inst_get_index_reg(xedd, m),
        };
        for (unsigned k = 0; k < 2; ++k) {
            int r = callee_saved_dwarf(regs[k]);
            if (r >= 0 && (written & (1u << r)) == 0) {
                return true;
            }
        }
    }
    return false;
}

// The third pass of x86lint_unwind_check: a CALL made after the function
// overwrote a callee-saved register, under a row that does not account for
// that register. The table then says the caller's value is still in it,
// and whatever unwinds through the call hands the caller's frame the
// callee's value: a debugger shows the wrong variable, and an exception
// lands in a handler whose registers are not its own.
//
//   * The walk is the fall-through path from the function's start, and the
//     function must be one whose table starts there.
//   * A register counts as overwritten from a write to the next CALL. The
//     call may not return, so what is behind it starts clean.
//   * `xchg r, r` and `mov r, r` write nothing: the first is Valgrind's
//     client-request marker.
//   * A POP, LEAVE or load into the register is taken for the restore.
//   * A function that depends on a callee-saved register before writing it
//     is not using this ABI -- an argument arrives in it, as in clang's
//     preserve_none functions and OpenSSL's internal helpers -- and nothing
//     is reported in it at all. That is why findings are held to the end.
//   * A row accounts for a register with any rule: where it was saved, that
//     it is undefined, or, for DW_CFA_register, that it now holds another
//     register's value (glibc's ____longjmp_chk, which never returns).
static void unwind_saved_walk(const uint8_t *code, size_t flen, uint64_t pc0,
                              size_t start, const uint8_t *reached,
                              const x86lint_cfa_row *rows, size_t nrows,
                              struct finding_sink *sink, int *errors,
                              const uint8_t *flagged)
{
    if (rows[0].pc != pc0) {
        return;
    }
    // Findings wait for the walk to end: see the ABI gate above.
    size_t pending[8];
    size_t npending = 0;
    unsigned modified = 0, written = 0, reported = 0;
    for (size_t off = 0; off < flen;) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, code + off, flen - off) != XED_ERROR_NONE ||
            !reached_at(reached, off)) {
            break;
        }
        size_t next = off + xed_decoded_inst_get_length(&xedd);
        const x86lint_cfa_row *row = cfa_row_at(rows, nrows, pc0 + off);
        if (row == NULL) {
            break;
        }
        if (reads_unwritten_callee_saved(&xedd, written)) {
            return;
        }
        xed_iclass_enum_t ic = xed_decoded_inst_get_iclass(&xedd);
        if (xed_decoded_inst_get_category(&xedd) == XED_CATEGORY_CALL) {
            unsigned unsaved = modified & ~(unsigned) row->saved & ~reported;
            if (unsaved != 0 && npending < sizeof(pending) / sizeof(pending[0]) &&
                (flagged == NULL ||
                 (flagged[off >> 3] & (1u << (off & 7))) == 0)) {
                pending[npending++] = off;
            }
            reported |= unsaved;
            modified = 0;
        } else if (unwind_path_ends(&xedd)) {
            break;
        } else {
            unsigned nmem = xed_decoded_inst_number_of_memory_operands(&xedd);
            xed_reg_enum_t r0 =
                xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG0);
            bool identity = nmem == 0 && r0 != XED_REG_INVALID &&
                r0 == xed_decoded_inst_get_reg(&xedd, XED_OPERAND_REG1) &&
                (ic == XED_ICLASS_XCHG || ic == XED_ICLASS_MOV) &&
                xed_decoded_inst_get_operand_width(&xedd) == 64;
            bool restore = ic == XED_ICLASS_POP || ic == XED_ICLASS_LEAVE ||
                (ic == XED_ICLASS_MOV && nmem != 0);
            const xed_inst_t *xi = xed_decoded_inst_inst(&xedd);
            unsigned nops = identity ? 0 : xed_inst_noperands(xi);
            for (unsigned i = 0; i < nops; ++i) {
                const xed_operand_t *operand = xed_inst_operand(xi, i);
                xed_operand_enum_t name = xed_operand_name(operand);
                if (!xed_operand_is_register(name) ||
                    !xed_operand_written(operand)) {
                    continue;
                }
                int r = callee_saved_dwarf(
                    xed_decoded_inst_get_reg(&xedd, name));
                if (r < 0) {
                    continue;
                }
                written |= 1u << r;
                if (restore) {
                    modified &= ~(1u << r);
                } else {
                    modified |= 1u << r;
                }
            }
        }
        off = next;
    }
    for (size_t i = 0; i < npending; ++i) {
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, code + pending[i], flen - pending[i]) ==
            XED_ERROR_NONE) {
            emit_finding(sink, "unwind info mismatch", start + pending[i],
                &xedd, code + pending[i]);
            ++*errors;
        }
    }
}

// Correctness review item: a CALL made while the function's unwind table
// places the canonical frame address somewhere the code does not. The table
// says "CFA = RSP + N" or "CFA = RBP + N" for each pc. The code moves RSP by
// amounts that can be read off it -- PUSH, POP, `add/sub rsp, imm`, `lea rsp,
// [rsp+d]` -- and sets RBP from RSP, and RSP from RBP, in ways that can be
// read off it too, so the table and the code must change together. Where
// they have not, and a call is made, anything that unwinds through that call
// (an exception, a backtrace, a profiler's stack walk) reads the return
// address and the saved registers from the wrong slots. The usual cause is
// a stack adjustment or a frame pointer set up with no CFI beside it, or CFI
// written for an RSP-based frame in a function that has an RBP-based one:
// inline or hand-written assembly, or a compiler pass that moved one
// without the other.
//
// The claim is deliberately the narrow one. A table may lag the code for an
// instruction or two, or go stale across an epilogue, without breaking
// anything that unwinds only from call sites, and tables are written that
// way on purpose; those are not reported. What is:
//
//   * RSP is compared along a fall-through path. The comparison starts from
//     a row the table is taken at its word for: the first instruction
//     reached with a "RSP + N" row and nothing known of RSP. A NOP is never
//     that instruction -- GCC starts a cold fragment's FDE one byte early,
//     on the padding, under the CIE's entry rule. What is known ends, and
//     the next row is taken at its word again, after anything whose effect
//     on RSP is not a constant and not a copy from a known RBP, after a
//     jump, return or trap, after a CALL -- which may not return, so the
//     row behind it can belong to another block -- and wherever the row is
//     not RSP-based.
//   * RBP is compared across the whole function where the function has one
//     frame pointer: every write to RBP is a copy from an RSP at a known
//     distance from the CFA, the copies agreeing, or the `pop rbp` or LEAVE
//     that undoes it. Then RBP at any call is that frame pointer or the
//     caller's, whatever path led there, and a row that says "RBP + N" with
//     another N is wrong on every one of them. This is where CFI written
//     for an RSP-based frame shows: `.cfi_adjust_cfa_offset` beside a PUSH
//     moves a CFA that the PUSH did not.
//   * In any other function RBP is compared as RSP is, from a row taken at
//     its word, except that what is known survives a CALL: the callee
//     preserves RBP.
//   * A row that is "RSP + N" after `and rsp, -32` or wider is wrong at any
//     call made before RSP is next set from a register: the AND moved RSP
//     by an amount that differs from one activation to the next. This is
//     the frame that needed an RBP-based CFA and was not given one.
//   * An RBP mismatch is reported once in a function, at the first call it
//     is seen at, so one wrong annotation is not repeated at every call
//     behind it.
//   * Only code a walk from the function's start reaches is compared (see
//     collect_reached), so a jump table inside a function cannot supply a
//     PUSH.
//
// The callee-saved registers are held against the table as well: see
// unwind_saved_walk.
//
// The driver leaves out a table that marks the return address undefined:
// _start, a thread's entry, the child side of clone. Nothing unwinds past
// those, and their CFA means nothing.
int x86lint_unwind_check(const uint8_t *inst, size_t len, uint64_t vaddr,
                         size_t start, size_t flen,
                         const x86lint_cfa_row *rows, size_t nrows,
                         bool verbose, x86lint_summary *summary,
                         x86lint_finding_fn on_finding, void *ctx)
{
    if (rows == NULL || nrows == 0 || start > len || flen > len - start) {
        return 0;
    }
    struct finding_sink sink = {
        .summary = summary,
        .verbose = verbose,
        .on_finding = on_finding,
        .ctx = ctx,
        .vaddr = vaddr,
    };
    if (summary != NULL) {
        summary->base = vaddr;
    }
    const uint8_t *code = inst + start;
    uint8_t *reached = collect_reached(code, flen, NULL);
    int errors = 0;

    // The first pass is for the RBP-based rows, and skipped without any.
    bool by_rbp = false;
    for (size_t i = 0; i < nrows && !by_rbp; ++i) {
        by_rbp = rows[i].base == X86LINT_CFA_RBP;
    }
    int64_t frame_fp = 0;
    bool one_frame = by_rbp &&
        unwind_walk(code, flen, vaddr + start, start, reached, rows, nrows,
                    &frame_fp, NULL, NULL, NULL);
    // A call the CFA comparison reports is not reported again for the
    // registers: one wrong table, one finding.
    uint8_t *flagged = calloc(flen / 8 + 1, 1);
    unwind_walk(code, flen, vaddr + start, start, reached, rows, nrows,
                one_frame ? &frame_fp : NULL, &sink, &errors, flagged);
    unwind_saved_walk(code, flen, vaddr + start, start, reached, rows, nrows,
                      &sink, &errors, flagged);
    free(flagged);
    free(reached);
    return errors;
}

// ---------------------------------------------------------------------------
// The model differential: this file's hand-written instruction semantics
// against XED's own records. See x86lint_model_check in x86lint.h for why it
// exists and what shape of defect it is looking for.

// True when any register operand of this iform is one XED marks as
// conditionally written. A conditional write leaves the prior value in place
// whenever the condition does not hold, so it cannot kill the register --
// which is exactly the claim reg_kill_iclass's whitelist makes about every
// iclass it admits.
static bool iform_conditional_reg_write(const xed_inst_t *xi)
{
    unsigned nops = xed_inst_noperands(xi);
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        if (!xed_operand_is_register(xed_operand_name(op))) {
            continue;
        }
        if (xed_operand_written(op) && xed_operand_conditional_write(op)) {
            return true;
        }
    }
    return false;
}

// Instruction classes whose flag silence a soundness argument in this file
// rests on: a rewrite substitutes or inserts one of them and must not disturb
// the flags something later reads, or a gate reasons that the flags visible
// after the instruction are the ones set before it. The property asserted is
// that XED holds no flag record for them at all, which is stronger than
// "writes none" and is what the arguments use -- a flag *read* would make the
// instruction part of the dependence the gate is reasoning about, and none of
// these may be.
//
// SETcc and CMOVcc belong to the same family of claims and are absent here on
// purpose: both read flags, so their record is non-empty and the property has
// to be stated as "writes none" instead. They are checked separately below.
static const xed_iclass_enum_t model_flag_silent[] = {
    // "lea writes no flags", the gate that separates LEA foldable into memory,
    // ADD foldable into LEA, MOV+ADD foldable to LEA and suboptimal LEA from
    // their ADD-shaped siblings.
    XED_ICLASS_LEA,
    // suboptimal MOV zero is gated only because MOV writes no flags where the
    // XOR it suggests writes all five.
    XED_ICLASS_MOV,
    // "movsx/movzx write no flags" -- shift pair foldable into extend,
    // suboptimal AND immediate.
    XED_ICLASS_MOVZX, XED_ICLASS_MOVSX, XED_ICLASS_MOVSXD,
    // the replacements unneeded MOVSX and unneeded MOVSXD name.
    XED_ICLASS_CBW, XED_ICLASS_CWDE, XED_ICLASS_CDQE,
    // MULX "writes no flags at all" where the MUL it replaces defines CF and
    // OF, so missing MULX must prove those dead.
    XED_ICLASS_MULX,
    // the BMI2 shifts, whose whole advantage over SHL/SHR/SAR is writing no
    // flags -- missing SHLX/SHRX/SARX.
    XED_ICLASS_SHLX, XED_ICLASS_SHRX, XED_ICLASS_SARX,
    // "vector XOR writes no flags", which is what makes inserting one
    // architecturally invisible -- missing SSE dependency break, stale VEX
    // merge operand, suboptimal SSE zero idiom.
    XED_ICLASS_PXOR, XED_ICLASS_XORPS, XED_ICLASS_XORPD,
    // replacements that must not introduce a flag write the original lacked:
    // suboptimal lane-0 extract, load foldable into vector transfer, merging
    // scalar move, merging narrow move, suboptimal SSE MOV opcode, missing
    // MOVBE.
    XED_ICLASS_MOVD, XED_ICLASS_MOVQ, XED_ICLASS_VMOVD, XED_ICLASS_VMOVQ,
    XED_ICLASS_MOVSS, XED_ICLASS_MOVSD_XMM, XED_ICLASS_MOVAPS,
    XED_ICLASS_MOVUPS, XED_ICLASS_MOVDQA, XED_ICLASS_MOVDQU,
    XED_ICLASS_MOVBE,
    // the VZEROUPPER the AVX-SSE transition finding asks for.
    XED_ICLASS_VZEROUPPER,
    // reg_kill_iclass members that carry no arithmetic identity of their own:
    // a kill is worth nothing if the instruction granting it also perturbed
    // flags some gate had proven dead.
    XED_ICLASS_PUSH, XED_ICLASS_POP, XED_ICLASS_BSWAP, XED_ICLASS_XCHG,
    // the NOP a merged padding run leaves behind.
    XED_ICLASS_NOP,
};

// The positive control for the conditional-write property. reg_kill_iclass
// excludes each of these deliberately, and its comment gives a reason per
// family; XED must record every one as a conditional register write. Without
// this list the property above could hold because XED marks nothing
// conditional, and would go on holding if CMOVcc were added to the whitelist
// tomorrow.
//
// Two of the three exclusions were argued from the SDM by hand and are
// confirmed here rather than assumed: the shifts, because the count-0
// pseudocode performs no destination write, and BSF/BSR, because the
// destination is undefined when the source is zero -- XED spells both as
// conditional writes. The third, REP-prefixed string writes, is NOT covered:
// the conditionality lives in the prefix rather than in the iform, so XED's
// operand records call MOVSB and STOSB unconditional writers and this property
// cannot speak to that exclusion at all.
static const xed_iclass_enum_t model_conditional_writers[] = {
    XED_ICLASS_CMOVB, XED_ICLASS_CMOVBE, XED_ICLASS_CMOVL, XED_ICLASS_CMOVLE,
    XED_ICLASS_CMOVNB, XED_ICLASS_CMOVNBE, XED_ICLASS_CMOVNL,
    XED_ICLASS_CMOVNLE, XED_ICLASS_CMOVNO, XED_ICLASS_CMOVNP,
    XED_ICLASS_CMOVNS, XED_ICLASS_CMOVNZ, XED_ICLASS_CMOVO, XED_ICLASS_CMOVP,
    XED_ICLASS_CMOVS, XED_ICLASS_CMOVZ,
    XED_ICLASS_SHL, XED_ICLASS_SHR, XED_ICLASS_SAR, XED_ICLASS_ROL,
    XED_ICLASS_ROR, XED_ICLASS_RCL, XED_ICLASS_RCR, XED_ICLASS_SHLD,
    XED_ICLASS_SHRD,
    XED_ICLASS_BSF, XED_ICLASS_BSR,
};

// A flag claim a soundness argument in this file makes about one instruction,
// stated as the sets XED must agree on. `claim` quotes the argument so a
// failure names the reasoning rather than an opcode. must_write is checked
// against XED's written set unioned with its undefined set -- the walks treat
// an undefined write as a write, since the old value is destroyed either way --
// and must_not_write against that same union, which is what "leaves CF alone"
// has to mean for a gate to rely on it.
// `iclass` pins what the bytes encode, for the reason CHECK_BYTES_ASM exists
// in the test suite: a hand-encoding typo otherwise yields a fixture that
// tests a claim against some other instruction and agrees with XED about it.
struct model_flag_claim {
    const char *claim;
    uint8_t bytes[4];
    size_t len;
    xed_iclass_enum_t iclass;
    uint32_t must_write;
    uint32_t must_not_write;
    uint32_t must_read;
    bool may_write;
};

static const struct model_flag_claim model_flag_claims[] = {
    // "the XOR writes all the arithmetic ones" (suboptimal SETcc inversion),
    // and the same for the rest of the two-operand ALU: every one of these is
    // the flag producer a redundant-compare or constant-condition finding
    // claims recomputes what is already there.
    { "XOR writes every arithmetic flag",
      {0x31, 0xc8}, 2, XED_ICLASS_XOR, FLAG_ARITH, 0, 0, false },
    { "AND writes the flags where dropping it writes none",
      {0x21, 0xc8}, 2, XED_ICLASS_AND, FLAG_ARITH, 0, 0, false },
    { "OR writes every arithmetic flag",
      {0x09, 0xc8}, 2, XED_ICLASS_OR, FLAG_ARITH, 0, 0, false },
    { "ADD writes every arithmetic flag",
      {0x01, 0xc8}, 2, XED_ICLASS_ADD, FLAG_ARITH, 0, 0, false },
    { "SUB writes every arithmetic flag",
      {0x29, 0xc8}, 2, XED_ICLASS_SUB, FLAG_ARITH, 0, 0, false },
    { "TEST sets SF/ZF/PF from the value and clears CF/OF",
      {0x85, 0xc8}, 2, XED_ICLASS_TEST, FLAG_ARITH, 0, 0, false },
    { "CMP writes every arithmetic flag",
      {0x39, 0xc8}, 2, XED_ICLASS_CMP, FLAG_ARITH, 0, 0, false },
    { "NEG writes every arithmetic flag",
      {0xf7, 0xd8}, 2, XED_ICLASS_NEG, FLAG_ARITH, 0, 0, false },
    // "INC and DEC leave CF alone and are gated on the rest" -- oversized
    // ADD/SUB one, ADD foldable into LEA and ADD foldable into memory all
    // compute their flag gate from exactly this. A CF write here would make
    // all three unsound.
    { "INC leaves CF alone and writes the other four",
      {0xff, 0xc0}, 2, XED_ICLASS_INC, FLAG_ARITH & ~(uint32_t) FLAG_CF, FLAG_CF, 0, false },
    { "DEC leaves CF alone and writes the other four",
      {0xff, 0xc8}, 2, XED_ICLASS_DEC, FLAG_ARITH & ~(uint32_t) FLAG_CF, FLAG_CF, 0, false },
    // "MUL defines CF and OF" where MULX writes nothing -- missing MULX proves
    // every arithmetic flag dead, so it only needs these two to be in the set.
    { "MUL defines CF and OF", {0xf7, 0xe1}, 2, XED_ICLASS_MUL, FLAG_CF | FLAG_OF, 0, 0,
      false },
    { "IMUL defines CF and OF", {0xf7, 0xe9}, 2, XED_ICLASS_IMUL, FLAG_CF | FLAG_OF, 0, 0,
      false },
    // ADC and SBB read CF, which is what makes them the consumers that gate
    // the INC/DEC rewrites above ("a following adc gates the sub 1 form").
    { "ADC reads CF", {0x11, 0xc8}, 2, XED_ICLASS_ADC, FLAG_ARITH, 0, FLAG_CF, false },
    { "SBB reads CF", {0x19, 0xc8}, 2, XED_ICLASS_SBB, FLAG_ARITH, 0, FLAG_CF, false },
    // "The SDM defines SF/ZF/PF according to the result for every nonzero
    // masked count" -- redundant TEST after shift, whose whole existence is
    // that a statically nonzero count closes the hole the CL form leaves.
    { "a shift by an immediate writes SF/ZF/PF and CF",
      {0xd1, 0xe0}, 2, XED_ICLASS_SHL, FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF, 0, 0, false },
    // The may_write rows. A shift by CL updates its flags only when the masked
    // runtime count is nonzero, and a REP-prefixed compare touches none when
    // RCX is zero; both are why the general fold excludes shifts and why the
    // walk cannot treat either as a kill.
    { "a shift by CL writes its flags only conditionally",
      {0xd3, 0xe0}, 2, XED_ICLASS_SHL, FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF, 0, 0, true },
    { "a REP-prefixed compare writes no flag at a zero count",
      // XED gives the prefixed form its own iclass rather than decoding CMPSB
      // with a prefix attached, which is what the pin is here to notice.
      {0xf3, 0xa6}, 2, XED_ICLASS_REPE_CMPSB, FLAG_ARITH, 0, 0, true },
};

static bool model_iclass_listed(const xed_iclass_enum_t *list, size_t n,
                                xed_iclass_enum_t iclass)
{
    for (size_t i = 0; i < n; ++i) {
        if (list[i] == iclass) {
            return true;
        }
    }
    return false;
}

// Decode one member of a condition-code family -- 0f 9x c0 for SETcc, 0f 4x c0
// for CMOVcc -- so the flag record can be read. XED exposes a flag set only
// through a decoded instruction, and these two families are the ones whose
// claim ("reads the flags, never writes them") needs the written set rather
// than the presence of a record.
static bool model_decode_cc(xed_decoded_inst_t *xedd, uint8_t opcode,
                            unsigned cc)
{
    const uint8_t bytes[] = { 0x0f, (uint8_t) (opcode + cc), 0xc0 };
    decode_init(xedd);
    return xed_decode(xedd, bytes, sizeof(bytes)) == XED_ERROR_NONE;
}

size_t x86lint_model_check(bool verbose, size_t *iforms)
{
    size_t flaws = 0;
    size_t examined = 0;

#define MODEL_FLAW(...) \
    do { \
        ++flaws; \
        if (verbose) { \
            fprintf(stderr, "x86lint model: " __VA_ARGS__); \
        } \
    } while (0)

    // Property 1: every iclass reg_kill_iclass admits writes its registers
    // unconditionally. The walk asks the predicate rather than a copy of its
    // list, so an iclass added to the switch later is covered without
    // touching this file's tables.
    //
    // Property 3 rides the same walk: every iclass whose flag silence an
    // argument rests on carries no flag record.
    const xed_inst_t *base = xed_inst_table_base();
    size_t flag_silent_iforms = 0;
    for (unsigned i = 0; i < XED_MAX_INST_TABLE_NODES; ++i) {
        const xed_inst_t *xi = base + i;
        xed_iclass_enum_t iclass = xed_inst_iclass(xi);
        if (iclass == XED_ICLASS_INVALID) {
            continue;
        }
        ++examined;
        if (reg_kill_iclass(iclass) && iform_conditional_reg_write(xi)) {
            MODEL_FLAW("reg_kill_iclass admits %s, but XED marks %s as a "
                       "conditional register write\n",
                       xed_iclass_enum_t2str(iclass),
                       xed_iform_enum_t2str(xed_inst_iform_enum(xi)));
        }
        if (model_iclass_listed(model_flag_silent,
                                sizeof(model_flag_silent) /
                                sizeof(model_flag_silent[0]), iclass)) {
            ++flag_silent_iforms;
            if (xed_inst_flag_info_index(xi) != 0) {
                MODEL_FLAW("%s is relied on to touch no flag, but XED holds a "
                           "flag record for %s\n",
                           xed_iclass_enum_t2str(iclass),
                           xed_iform_enum_t2str(xed_inst_iform_enum(xi)));
            }
        }
    }

    // Every entry of the flag-silent list must name an iclass XED has iforms
    // for: a misspelled or retired one would otherwise pass by matching
    // nothing, the silent-failure mode this differential exists to close.
    for (size_t k = 0; k < sizeof(model_flag_silent) /
                           sizeof(model_flag_silent[0]); ++k) {
        bool found = false;
        for (unsigned i = 0; i < XED_MAX_INST_TABLE_NODES && !found; ++i) {
            found = xed_inst_iclass(base + i) == model_flag_silent[k];
        }
        if (!found) {
            MODEL_FLAW("the flag-silent list names %s, which XED has no iform "
                       "for\n", xed_iclass_enum_t2str(model_flag_silent[k]));
        }
    }

    // Property 2: the conditional-write property has teeth. Each deliberately
    // excluded iclass must be absent from the whitelist AND recorded by XED as
    // a conditional register write on at least one iform.
    for (size_t k = 0; k < sizeof(model_conditional_writers) /
                           sizeof(model_conditional_writers[0]); ++k) {
        xed_iclass_enum_t iclass = model_conditional_writers[k];
        if (reg_kill_iclass(iclass)) {
            MODEL_FLAW("reg_kill_iclass admits %s, which is excluded on "
                       "purpose\n", xed_iclass_enum_t2str(iclass));
        }
        bool conditional = false;
        for (unsigned i = 0; i < XED_MAX_INST_TABLE_NODES && !conditional;
             ++i) {
            const xed_inst_t *xi = base + i;
            conditional = xed_inst_iclass(xi) == iclass &&
                iform_conditional_reg_write(xi);
        }
        if (!conditional) {
            MODEL_FLAW("XED records no conditional register write for %s, so "
                       "the reg_kill_iclass property holds vacuously there\n",
                       xed_iclass_enum_t2str(iclass));
        }
    }

    // Property 4: SETcc and CMOVcc read the flags and never write them, which
    // is what "SETcc writes no flags" (redundant TEST after SETcc, suboptimal
    // SETcc inversion) and "the condition flags are read, never written"
    // (missing APX NDD's CMOVcc arm) assert. Checked across all sixteen
    // condition codes rather than one representative, since the read set is
    // what varies and a family-wide claim should be tested family-wide.
    static const struct {
        const char *name;
        uint8_t opcode;
    } cc_families[] = { { "SETcc", 0x90 }, { "CMOVcc", 0x40 } };
    for (size_t f = 0; f < sizeof(cc_families) / sizeof(cc_families[0]); ++f) {
        for (unsigned cc = 0; cc < 16; ++cc) {
            xed_decoded_inst_t xedd;
            if (!model_decode_cc(&xedd, cc_families[f].opcode, cc)) {
                MODEL_FLAW("%s cc=%x does not decode\n", cc_families[f].name,
                           cc);
                continue;
            }
            xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&xedd);
            const xed_simple_flag_t *fi =
                xed_decoded_inst_get_rflags_info(&xedd);
            if (fi == NULL) {
                MODEL_FLAW("%s reads the flags a preceding compare set, but "
                           "XED holds no flag record for it\n",
                           xed_iclass_enum_t2str(iclass));
                continue;
            }
            if (flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi)) == 0) {
                MODEL_FLAW("%s is relied on to read the condition flags, and "
                           "XED records it reading none\n",
                           xed_iclass_enum_t2str(iclass));
            }
            uint32_t written =
                flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
                flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi));
            if (written != 0) {
                MODEL_FLAW("%s is relied on to write no flag, and XED records "
                           "it writing 0x%x\n", xed_iclass_enum_t2str(iclass),
                           written);
            }
        }
    }

    // Property 5: the flag sets the gates name by hand. Where a soundness
    // argument says which flags an instruction produces -- rather than that it
    // produces none -- getting that set too small is unsound rather than
    // merely timid, since the gate then proves the wrong flags dead. Each row
    // carries the claim its comment makes, and the INC/DEC rows are the
    // load-bearing ones: three checks rest on those two leaving CF alone.
    for (size_t k = 0; k < sizeof(model_flag_claims) /
                           sizeof(model_flag_claims[0]); ++k) {
        const struct model_flag_claim *c = &model_flag_claims[k];
        xed_decoded_inst_t xedd;
        decode_init(&xedd);
        if (xed_decode(&xedd, c->bytes, c->len) != XED_ERROR_NONE) {
            MODEL_FLAW("the fixture for \"%s\" does not decode\n", c->claim);
            continue;
        }
        if (xed_decoded_inst_get_iclass(&xedd) != c->iclass ||
            xed_decoded_inst_get_length(&xedd) != c->len) {
            MODEL_FLAW("the fixture for \"%s\" encodes %s at %u bytes, not %s "
                       "at %zu\n", c->claim,
                       xed_iclass_enum_t2str(xed_decoded_inst_get_iclass(&xedd)),
                       xed_decoded_inst_get_length(&xedd),
                       xed_iclass_enum_t2str(c->iclass), c->len);
            continue;
        }
        const xed_simple_flag_t *fi = xed_decoded_inst_get_rflags_info(&xedd);
        uint32_t written = 0, read = 0;
        if (fi != NULL) {
            written =
                flag_set_to_mask(xed_simple_flag_get_written_flag_set(fi)) |
                flag_set_to_mask(xed_simple_flag_get_undefined_flag_set(fi));
            read = flag_set_to_mask(xed_simple_flag_get_read_flag_set(fi));
        }
        const char *name =
            xed_iclass_enum_t2str(xed_decoded_inst_get_iclass(&xedd));
        if ((c->must_write & ~written) != 0) {
            MODEL_FLAW("\"%s\" (%s) needs XED to record 0x%x written; it "
                       "records 0x%x\n", c->claim, name, c->must_write,
                       written);
        }
        if ((c->must_not_write & written) != 0) {
            MODEL_FLAW("\"%s\" (%s) needs XED to leave 0x%x alone; it records "
                       "0x%x written\n", c->claim, name, c->must_not_write,
                       written);
        }
        if ((c->must_read & ~read) != 0) {
            MODEL_FLAW("\"%s\" (%s) needs XED to record 0x%x read; it records "
                       "0x%x\n", c->claim, name, c->must_read, read);
        }
        // Property 6: the may_write marker, which is the whole reason
        // flags_live_after can treat a written flag set as a kill. XED folds a
        // conditionally written flag into the same written and undefined sets
        // as an unconditional one and distinguishes the two only here, so the
        // walk keeps a concern live across any may_write instruction. If that
        // marker stopped discriminating, every conditional flag writer would
        // start reading as a kill and the walk would conclude DEAD on flags a
        // shift by a zero CL count leaves untouched.
        bool may_write = fi != NULL && xed_simple_flag_get_may_write(fi);
        if (may_write != c->may_write) {
            MODEL_FLAW("\"%s\" (%s) needs may_write %s; XED says %s\n",
                       c->claim, name, c->may_write ? "set" : "clear",
                       may_write ? "set" : "clear");
        }
    }

#undef MODEL_FLAW

    if (verbose) {
        printf("model differential: %zu iforms examined, %zu of them in the "
               "flag-silent families, %zu disagreement%s\n", examined,
               flag_silent_iforms, flaws, flaws == 1 ? "" : "s");
    }
    if (iforms != NULL) {
        *iforms = examined;
    }
    return flaws;
}

// ---------------------------------------------------------------------------
// Zero-extension audit (-z). See x86lint.h for what it looks for and why it is
// a heuristic. The analysis is a forward dataflow over each function's
// control-flow graph, as far as a linear sweep recovers one: blocks begin at
// the function's start, at direct branch targets, after every branch and
// after undecodable bytes, and are joined by fall-through and direct-branch
// edges. A block nothing reaches by a direct edge -- an indirect-jump target
// -- starts with every register unknown. States meet at a join by "may":
// a register that holds a tracked definition on any incoming path holds it
// at the join, since that is exactly the phi of a zero-extended i32 and a
// 64-bit truncation that an instruction selector gets wrong. The iteration
// reaches a fixpoint without recording anything, then one more pass records
// the reads.
//
// Each register holds one of four states. UNKNOWN: nothing seen yet, or a
// call's result. ZERO: a zero idiom, so a later 8- or 16-bit write leaves
// defined bits (any other narrow write merges into the old value and ends
// tracking). DEFINED: bits 63:32 are a known function of the low half -- a
// 32-bit write (zero), a MOVZX/MOVSX/MOVSXD/CDQE extension, a 64-bit AND with
// a non-negative immediate, a SHR by 32 or more -- so a 32-bit reader and a
// 64-bit reader agree on the value. DEF: a tracked definition whose upper bits
// are whatever its producer left, which is where a 32-bit reader and a 64-bit
// reader can disagree. A 64-bit register copy and a 64-bit spill to and reload
// from an RBP- or RSP-based slot carry the same definition, since that is how
// a value travels between its producer and its readers in register-allocated
// code; an XCHG swaps two.

#define ZEXT_GPRS 16
#define ZEXT_SLOTS 96
#define ZEXT_KINDS (X86LINT_ZEXT_ARITH + 1)
#define ZEXT_REGION_MAX (256u << 10)    // bytes analyzed as one graph at most
#define ZEXT_PASSES 32

enum zext_state { ZS_UNKNOWN, ZS_ZERO, ZS_DEFINED, ZS_DEF };

// Which 64-bit reads a definition had, for the verdict.
enum zext_wide { ZW_INDEX, ZW_BASE, ZW_ARITH, ZW_COUNT };

struct zext_def {
    size_t inst;        // its producer's index within the region
    int gpr;
    uint64_t addr;
    xed_iclass_enum_t iclass;
    bool r32;
    uint64_t r32_addr;
    xed_iclass_enum_t r32_iclass;
    bool cmp32;         // one of the 32-bit reads was a CMP
    uint64_t cmp32_addr;
    bool cmp64;         // and a 64-bit CMP saw the whole value
    bool wide[ZW_COUNT];
    uint64_t wide_addr[ZW_COUNT];
    xed_iclass_enum_t wide_iclass[ZW_COUNT];
};

struct zext_reg {
    uint8_t state;
    uint32_t def;       // index into defs when state == ZS_DEF
};

// A frame slot a 64-bit store filled from a register in a known state.
struct zext_slot {
    xed_reg_enum_t base;    // XED_REG_INVALID when free
    int64_t disp;
    struct zext_reg r;
};

#define ZEXT_PUSHES 16

struct zext_regs {
    struct zext_reg regs[ZEXT_GPRS];
    struct zext_slot slots[ZEXT_SLOTS];
    // What PUSH saved, innermost last, and from which register (-1 for an
    // immediate or memory), so that the matching POP restores it: a JIT
    // saves registers around a call in deferred code that way, and a POP
    // read as a fresh definition would flood the join that follows. A POP
    // takes the top of the stack, whatever register it pops into: a baseline
    // compiler's value stack pushes from one register and pops into another.
    // Only the entries below ncalled -- those pushed before the last call, or
    // whose depth paths disagree on -- may have been popped by someone else,
    // since arguments pushed for a call are the callee's to pop; there a POP
    // matches the innermost push of its own register instead. Above ncalled
    // the stack is exact, so a 64-bit load of [RSP + 8k] reads the k-th
    // entry from the top, as an IC stub reloading a pushed operand does,
    // unless a store has overwritten it since (a bit in `stored`).
    struct zext_reg pushed[ZEXT_PUSHES];
    int8_t pushed_gpr[ZEXT_PUSHES];
    uint8_t npushed;
    uint8_t ncalled;
    uint16_t stored;
};

struct x86lint_zext {
    const x86lint_func_range *funcs;
    size_t nfuncs;
    size_t instructions;
    size_t skipped;
    size_t defs64;
    size_t count[ZEXT_KINDS];
    size_t *producers[ZEXT_KINDS];      // per iclass, XED_ICLASS_LAST long
    x86lint_zext_finding *findings;
    size_t nfindings;
    size_t capfindings;
    // Per-region scratch.
    struct zext_def *defs;
    size_t ndefs;
    size_t capdefs;
    int32_t *def_at;        // each instruction's first definition, or -1
    bool collect;           // the final pass: record reads
    bool cur_bound;         // the instruction being read is a CMP that can
                            // bound a value: not CMP r, 1 (with JO, the
                            // INT64_MIN test after a 64-bit truncation)
    struct zext_regs cur;
};

x86lint_zext *x86lint_zext_create(void)
{
    x86lint_zext *z = calloc(1, sizeof(*z));
    if (z == NULL) {
        return NULL;
    }
    for (int k = 0; k < ZEXT_KINDS; ++k) {
        z->producers[k] = calloc(XED_ICLASS_LAST, sizeof(size_t));
        if (z->producers[k] == NULL) {
            x86lint_zext_destroy(z);
            return NULL;
        }
    }
    return z;
}

void x86lint_zext_destroy(x86lint_zext *z)
{
    if (z == NULL) {
        return;
    }
    for (int k = 0; k < ZEXT_KINDS; ++k) {
        free(z->producers[k]);
    }
    free(z->findings);
    free(z->defs);
    free(z);
}

void x86lint_zext_set_functions(x86lint_zext *z, const x86lint_func_range *funcs,
                                size_t count)
{
    z->funcs = funcs;
    z->nfuncs = count;
}

static int zext_gpr(xed_reg_enum_t r)
{
    if (r == XED_REG_INVALID || xed_reg_class(r) != XED_REG_CLASS_GPR) {
        return -1;
    }
    xed_reg_enum_t p = xed_get_largest_enclosing_register(r);
    if (p < XED_REG_RAX || p > XED_REG_R15) {
        return -1;
    }
    return (int) (p - XED_REG_RAX);
}

static bool zext_high8(xed_reg_enum_t r)
{
    return r == XED_REG_AH || r == XED_REG_BH || r == XED_REG_CH ||
           r == XED_REG_DH;
}

static const char *zext_func_at(const x86lint_zext *z, uint64_t addr,
                                uint64_t *off)
{
    size_t lo = 0, hi = z->nfuncs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (z->funcs[mid].start <= addr) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0 || addr >= z->funcs[lo - 1].end) {
        return NULL;
    }
    *off = addr - z->funcs[lo - 1].start;
    return z->funcs[lo - 1].name;
}

static void zext_record(x86lint_zext *z, enum x86lint_zext_kind kind,
                        const struct zext_def *d, enum zext_wide w)
{
    ++z->count[kind];
    ++z->producers[kind][d->iclass];
    if (z->nfindings == z->capfindings) {
        size_t cap = z->capfindings ? 2 * z->capfindings : 64;
        x86lint_zext_finding *f = realloc(z->findings, cap * sizeof(*f));
        if (f == NULL) {
            return;
        }
        z->findings = f;
        z->capfindings = cap;
    }
    x86lint_zext_finding *f = &z->findings[z->nfindings++];
    f->kind = kind;
    f->def_addr = d->addr;
    f->def_iclass = d->iclass;
    f->read32_addr = d->r32_addr;
    f->read32_iclass = d->r32_iclass;
    f->wide_addr = d->wide_addr[w];
    f->wide_iclass = d->wide_iclass[w];
    f->func_off = 0;
    f->func = zext_func_at(z, d->addr, &f->func_off);
}

// Judge every definition the region made, then forget them.
static void zext_judge(x86lint_zext *z)
{
    for (size_t i = 0; i < z->ndefs; ++i) {
        const struct zext_def *d = &z->defs[i];
        ++z->defs64;
        if (!d->r32) {
            continue;
        }
        // A 64-bit compare of the same value is a range check that did see
        // the upper half (the int64 index a double converts to, checked
        // against a bound before its low half is compared to a length).
        if (d->cmp32 && !d->cmp64 && d->wide[ZW_INDEX]) {
            struct zext_def checked = *d;
            checked.r32_addr = d->cmp32_addr;
            checked.r32_iclass = XED_ICLASS_CMP;
            zext_record(z, X86LINT_ZEXT_CHECKED, &checked, ZW_INDEX);
        } else if (d->wide[ZW_INDEX]) {
            zext_record(z, X86LINT_ZEXT_INDEX, d, ZW_INDEX);
        } else if (d->wide[ZW_BASE]) {
            zext_record(z, X86LINT_ZEXT_BASE, d, ZW_BASE);
        } else if (d->wide[ZW_ARITH]) {
            zext_record(z, X86LINT_ZEXT_ARITH, d, ZW_ARITH);
        }
    }
    z->ndefs = 0;
}

static void zext_reset(struct zext_regs *s)
{
    memset(s->regs, 0, sizeof(s->regs));
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        s->slots[i].base = XED_REG_INVALID;
    }
    s->npushed = 0;
    s->ncalled = 0;
    s->stored = 0;
}

// The register g of instruction `inst` now holds that instruction's
// definition: the same one on every pass, so that the fixpoint converges and
// the final pass's reads land where the earlier passes' states pointed.
static void zext_new_def(x86lint_zext *z, int g, size_t inst, uint64_t addr,
                         xed_iclass_enum_t iclass)
{
    int32_t k = z->def_at[inst];
    if (k >= 0) {
        for (size_t j = (size_t) k; j < z->ndefs && z->defs[j].inst == inst;
             ++j) {
            if (z->defs[j].gpr == g) {
                z->cur.regs[g].state = ZS_DEF;
                z->cur.regs[g].def = (uint32_t) j;
                return;
            }
        }
    }
    if (z->ndefs == z->capdefs) {
        size_t cap = z->capdefs ? 2 * z->capdefs : 256;
        struct zext_def *d = realloc(z->defs, cap * sizeof(*d));
        if (d == NULL) {
            z->cur.regs[g].state = ZS_UNKNOWN;
            return;
        }
        z->defs = d;
        z->capdefs = cap;
    }
    struct zext_def *d = &z->defs[z->ndefs];
    memset(d, 0, sizeof(*d));
    d->inst = inst;
    d->gpr = g;
    d->addr = addr;
    d->iclass = iclass;
    if (k < 0) {
        z->def_at[inst] = (int32_t) z->ndefs;
    }
    z->cur.regs[g].state = ZS_DEF;
    z->cur.regs[g].def = (uint32_t) z->ndefs++;
}

// A read of `width` bits of register g. `neutral` marks a 64-bit read that
// only moves the value somewhere this scan does not follow (a store, a push):
// neither evidence of 64-bit use nor of 32-bit use.
static void zext_read(x86lint_zext *z, int g, unsigned width,
                      enum zext_wide wide_kind, bool neutral, uint64_t addr,
                      xed_iclass_enum_t iclass)
{
    if (!z->collect || g < 0 || z->cur.regs[g].state != ZS_DEF) {
        return;
    }
    struct zext_def *d = &z->defs[z->cur.regs[g].def];
    if (width == 32) {
        if (!d->r32) {
            d->r32 = true;
            d->r32_addr = addr;
            d->r32_iclass = iclass;
        }
        if (iclass == XED_ICLASS_CMP && !d->cmp32) {
            d->cmp32 = true;
            d->cmp32_addr = addr;
        }
        return;
    }
    if (width != 64 || neutral) {
        return;
    }
    if (iclass == XED_ICLASS_CMP && z->cur_bound) {
        d->cmp64 = true;
    }
    if (!d->wide[wide_kind]) {
        d->wide[wide_kind] = true;
        d->wide_addr[wide_kind] = addr;
        d->wide_iclass[wide_kind] = iclass;
    }
}

static struct zext_slot *zext_slot_find(struct zext_regs *s,
                                        xed_reg_enum_t base, int64_t disp)
{
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        if (s->slots[i].base == base && s->slots[i].disp == disp) {
            return &s->slots[i];
        }
    }
    return NULL;
}

static void zext_slot_put(struct zext_regs *s, xed_reg_enum_t base,
                          int64_t disp, struct zext_reg r)
{
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        if (s->slots[i].base == XED_REG_INVALID) {
            s->slots[i].base = base;
            s->slots[i].disp = disp;
            s->slots[i].r = r;
            return;
        }
    }
}

// A store of `len` bytes at [base + disp] ends any slot it overlaps.
static void zext_slot_clobber(struct zext_regs *s, xed_reg_enum_t base,
                              int64_t disp, unsigned len)
{
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        struct zext_slot *sl = &s->slots[i];
        if (sl->base == base && sl->disp < disp + (int64_t) len &&
            disp < sl->disp + 8) {
            sl->base = XED_REG_INVALID;
        }
    }
}

static void zext_slot_drop_base(struct zext_regs *s, xed_reg_enum_t base)
{
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        if (s->slots[i].base == base) {
            s->slots[i].base = XED_REG_INVALID;
        }
    }
}

static bool zext_frame_base(xed_reg_enum_t base)
{
    return base == XED_REG_RBP || base == XED_REG_RSP;
}

static uint16_t zext_below(unsigned n)
{
    return (uint16_t) ((1u << n) - 1);
}

// The push entry [RSP + disp] is, or -1 where that is not an exact entry.
static int zext_push_at(const struct zext_regs *s, xed_reg_enum_t base,
                        int64_t disp)
{
    if (base != XED_REG_RSP || disp < 0 || disp % 8 != 0 ||
        disp / 8 >= s->npushed - s->ncalled) {
        return -1;
    }
    return s->npushed - 1 - (int) (disp / 8);
}

// A store of `len` bytes at [RSP + disp] overwrites the exact entries it
// overlaps.
static void zext_push_clobber(struct zext_regs *s, int64_t disp, unsigned len)
{
    for (int i = s->ncalled; i < s->npushed; ++i) {
        int64_t at = 8 * (int64_t) (s->npushed - 1 - i);
        if (at < disp + (int64_t) len && disp < at + 8) {
            s->pushed[i] = (struct zext_reg) {ZS_UNKNOWN, 0};
            s->stored |= (uint16_t) (1u << i);
        }
    }
}

// The meet at a join: a definition on any path wins (the lower index when two
// do, so the result does not depend on visiting order), then UNKNOWN, then
// DEFINED. Returns whether `into` changed.
static bool zext_meet_reg(struct zext_reg *into, struct zext_reg from)
{
    struct zext_reg m = *into;
    if (m.state == ZS_DEF && from.state == ZS_DEF) {
        if (from.def < m.def) {
            m.def = from.def;
        }
    } else if (from.state == ZS_DEF) {
        m = from;
    } else if (m.state == ZS_DEF) {
        // keep
    } else if (m.state == ZS_UNKNOWN || from.state == ZS_UNKNOWN) {
        m.state = ZS_UNKNOWN;
    } else if (m.state != from.state) {
        m.state = ZS_DEFINED;
    }
    bool changed = m.state != into->state ||
                   (m.state == ZS_DEF && m.def != into->def);
    *into = m;
    return changed;
}

static bool zext_meet(struct zext_regs *into, const struct zext_regs *from)
{
    bool changed = false;
    for (int g = 0; g < ZEXT_GPRS; ++g) {
        changed |= zext_meet_reg(&into->regs[g], from->regs[g]);
    }
    // Paths that disagree on the stack's depth keep only what they share.
    // Where the depths differ, neither path's top is the top, so a POP falls
    // back to matching by register.
    bool agree = from->npushed == into->npushed;
    if (from->npushed < into->npushed) {
        into->npushed = from->npushed;
        changed = true;
    }
    for (int i = 0; i < into->npushed; ++i) {
        if (into->pushed_gpr[i] != from->pushed_gpr[i]) {
            into->npushed = (uint8_t) i;
            agree = false;
            changed = true;
            break;
        }
        changed |= zext_meet_reg(&into->pushed[i], from->pushed[i]);
    }
    uint8_t ncalled = into->npushed;
    if (agree) {
        ncalled = into->ncalled > from->ncalled ? into->ncalled : from->ncalled;
    }
    if (ncalled > into->npushed) {
        ncalled = into->npushed;
    }
    if (ncalled != into->ncalled) {
        into->ncalled = ncalled;
        changed = true;
    }
    uint16_t stored = (into->stored | from->stored) & zext_below(into->npushed);
    if (stored != into->stored) {
        into->stored = stored;
        changed = true;
    }
    // Slots meet like registers, a slot one path does not know counting as
    // UNKNOWN: a definition on either path survives the join, a known
    // extension only if both paths stored one.
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        struct zext_slot *is = &into->slots[i];
        if (is->base == XED_REG_INVALID) {
            continue;
        }
        const struct zext_slot *fs = zext_slot_find(
            (struct zext_regs *) from, is->base, is->disp);
        if (fs != NULL) {
            changed |= zext_meet_reg(&is->r, fs->r);
        } else if (is->r.state != ZS_DEF) {
            is->base = XED_REG_INVALID;
            changed = true;
        }
    }
    for (int i = 0; i < ZEXT_SLOTS; ++i) {
        const struct zext_slot *fs = &from->slots[i];
        if (fs->base == XED_REG_INVALID || fs->r.state != ZS_DEF ||
            zext_slot_find(into, fs->base, fs->disp) != NULL) {
            continue;
        }
        zext_slot_put(into, fs->base, fs->disp, fs->r);
        changed |= zext_slot_find(into, fs->base, fs->disp) != NULL;
    }
    return changed;
}

// What a 64-bit write leaves in bits 63:32 when the producer itself bounds
// them, so that the result is not a fresh definition.
static bool zext_write64_defined(const xed_decoded_inst_t *x)
{
    switch (xed_decoded_inst_get_iclass(x)) {
    case XED_ICLASS_MOVZX:
    case XED_ICLASS_MOVSX:
    case XED_ICLASS_MOVSXD:
    case XED_ICLASS_CDQE:
    case XED_ICLASS_CQO:
    case XED_ICLASS_POPCNT:
    case XED_ICLASS_LZCNT:
    case XED_ICLASS_TZCNT:
        return true;
    case XED_ICLASS_AND:
        return xed_decoded_inst_get_immediate_width(x) != 0 &&
               xed_decoded_inst_get_signed_immediate(x) >= 0;
    case XED_ICLASS_SHR:
        return xed_decoded_inst_get_immediate_width(x) != 0 &&
               xed_decoded_inst_get_unsigned_immediate(x) >= 32;
    default:
        return false;
    }
}

// A 64-bit ADD/SUB of a small immediate, or INC/DEC, to register g: applied
// to a value whose upper half is extended from its lower, the result stays
// extended unless it crosses the 32-bit boundary, which a compiler that
// widened a counter or a JIT that keeps a position this way has ruled out.
static bool zext_small_step(const xed_decoded_inst_t *x, int g)
{
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(x);
    if (zext_gpr(xed_decoded_inst_get_reg(x, XED_OPERAND_REG0)) != g ||
        xed_decoded_inst_number_of_memory_operands(x) != 0) {
        return false;
    }
    if (iclass == XED_ICLASS_INC || iclass == XED_ICLASS_DEC) {
        return true;
    }
    if (iclass != XED_ICLASS_ADD && iclass != XED_ICLASS_SUB) {
        return false;
    }
    if (xed_decoded_inst_get_immediate_width(x) == 0) {
        return false;
    }
    int64_t imm = xed_decoded_inst_get_signed_immediate(x);
    return imm >= -0x10000 && imm <= 0x10000;
}

// The transfer function of one instruction over z->cur.
static void zext_step(x86lint_zext *z, const xed_decoded_inst_t *x,
                      uint64_t addr, size_t inst)
{
    struct zext_regs *s = &z->cur;
    xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(x);
    const xed_inst_t *xi = xed_decoded_inst_inst(x);
    unsigned nops = xed_inst_noperands(xi);
    int nmem = xed_decoded_inst_number_of_memory_operands(x);
    xed_reg_enum_t r0 = xed_decoded_inst_get_reg(x, XED_OPERAND_REG0);
    xed_reg_enum_t r1 = xed_decoded_inst_get_reg(x, XED_OPERAND_REG1);
    int g0 = zext_gpr(r0);
    int g1 = zext_gpr(r1);
    unsigned w0 = g0 >= 0 ? xed_get_register_width_bits64(r0) : 0;

    // A multi-byte NOP names registers in its memory operand and reads none.
    xed_category_enum_t category = xed_decoded_inst_get_category(x);
    if (category == XED_CATEGORY_NOP || category == XED_CATEGORY_WIDENOP) {
        return;
    }

    // Zero idioms: XOR/SUB of a register with itself, MOV of immediate 0.
    if ((iclass == XED_ICLASS_XOR || iclass == XED_ICLASS_SUB) && g0 >= 0 &&
        r0 == r1 && w0 >= 32) {
        s->regs[g0].state = ZS_ZERO;
        return;
    }
    if (iclass == XED_ICLASS_MOV && g0 >= 0 && nmem == 0 && w0 >= 32 &&
        xed_decoded_inst_get_immediate_width(x) != 0 &&
        xed_decoded_inst_get_unsigned_immediate(x) == 0) {
        s->regs[g0].state = ZS_ZERO;
        return;
    }
    // PUSH saves a state and POP restores it.
    if (iclass == XED_ICLASS_PUSH || iclass == XED_ICLASS_POP) {
        zext_slot_drop_base(s, XED_REG_RSP);
        if (iclass == XED_ICLASS_POP) {
            int i = -1;
            if (s->npushed > s->ncalled) {
                i = s->npushed - 1;
            } else if (g0 >= 0) {
                i = s->npushed - 1;
                while (i >= 0 && s->pushed_gpr[i] != g0) {
                    --i;
                }
            }
            if (g0 >= 0 && w0 == 64) {
                s->regs[g0] = i >= 0 ? s->pushed[i]
                                     : (struct zext_reg) {ZS_UNKNOWN, 0};
            }
            if (i >= 0) {
                s->npushed = (uint8_t) i;
                if (s->ncalled > s->npushed) {
                    s->ncalled = s->npushed;
                }
                s->stored &= zext_below(s->npushed);
            }
            return;
        }
        if (s->npushed == ZEXT_PUSHES) {
            memmove(s->pushed, s->pushed + 1,
                    (ZEXT_PUSHES - 1) * sizeof(s->pushed[0]));
            memmove(s->pushed_gpr, s->pushed_gpr + 1,
                    (ZEXT_PUSHES - 1) * sizeof(s->pushed_gpr[0]));
            --s->npushed;
            if (s->ncalled > 0) {
                --s->ncalled;
            }
            s->stored >>= 1;
        }
        s->stored &= zext_below(s->npushed);
        struct zext_reg saved = {ZS_UNKNOWN, 0};
        int8_t from = -1;
        if (g0 >= 0 && w0 == 64) {
            saved = s->regs[g0];
            from = (int8_t) g0;
        }
        s->pushed_gpr[s->npushed] = from;
        s->pushed[s->npushed++] = saved;
        return;
    }

    // A 64-bit register copy carries the definition; so does XCHG.
    if (iclass == XED_ICLASS_MOV && nmem == 0 && g0 >= 0 && g1 >= 0 &&
        w0 == 64) {
        s->regs[g0] = s->regs[g1];
        return;
    }
    if (iclass == XED_ICLASS_XCHG && nmem == 0 && g0 >= 0 && g1 >= 0 &&
        w0 == 64) {
        struct zext_reg t = s->regs[g0];
        s->regs[g0] = s->regs[g1];
        s->regs[g1] = t;
        return;
    }
    // A 64-bit spill to, or reload from, a frame slot carries it too.
    if (iclass == XED_ICLASS_MOV && nmem == 1 && g0 >= 0 && w0 == 64 &&
        xed_decoded_inst_get_index_reg(x, 0) == XED_REG_INVALID &&
        zext_frame_base(xed_decoded_inst_get_base_reg(x, 0))) {
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(x, 0);
        int64_t disp = xed_decoded_inst_get_memory_displacement(x, 0);
        int p = zext_push_at(s, base, disp);
        if (xed_decoded_inst_mem_written(x, 0)) {
            zext_slot_clobber(s, base, disp, 8);
            if (base == XED_REG_RSP) {
                zext_push_clobber(s, disp, 8);
            }
            if (p >= 0) {
                s->pushed[p] = s->regs[g0];
            }
            if (s->regs[g0].state != ZS_UNKNOWN) {
                zext_slot_put(s, base, disp, s->regs[g0]);
            }
            return;
        }
        struct zext_slot *sl = zext_slot_find(s, base, disp);
        if (sl != NULL) {
            s->regs[g0] = sl->r;
            return;
        }
        if (p >= 0 && !(s->stored & (1u << p))) {
            s->regs[g0] = s->pushed[p];
            return;
        }
        // An unknown slot: an ordinary 64-bit load, handled below.
    }

    z->cur_bound = iclass == XED_ICLASS_CMP &&
        (xed_decoded_inst_get_immediate_width(x) == 0 ||
         xed_decoded_inst_get_signed_immediate(x) >= 2);

    // Reads, before this instruction's own writes.
    bool store = iclass == XED_ICLASS_MOV && nmem == 1 &&
                 xed_decoded_inst_mem_written(x, 0);
    bool neutral = store || iclass == XED_ICLASS_PUSH;
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_read(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(x, name);
        int g = zext_gpr(r);
        if (g < 0) {
            continue;
        }
        unsigned width = zext_high8(r) ? 16 : xed_get_register_width_bits64(r);
        zext_read(z, g, width, ZW_ARITH, neutral, addr, iclass);
    }
    // A LEA into a 32-bit register keeps only the address's low half, which
    // depends only on the low halves of its registers.
    unsigned agen_max = iclass == XED_ICLASS_LEA && w0 == 32 ? 32 : 64;
    for (int m = 0; m < nmem; ++m) {
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(x, m);
        xed_reg_enum_t index = xed_decoded_inst_get_index_reg(x, m);
        int gb = zext_gpr(base);
        int gi = zext_gpr(index);
        if (gb >= 0) {
            unsigned w = xed_get_register_width_bits64(base);
            zext_read(z, gb, w < agen_max ? w : agen_max, ZW_BASE, false, addr,
                      iclass);
        }
        if (gi >= 0) {
            unsigned w = xed_get_register_width_bits64(index);
            zext_read(z, gi, w < agen_max ? w : agen_max, ZW_INDEX, false,
                      addr, iclass);
        }
        if (xed_decoded_inst_mem_written(x, (unsigned) m) &&
            zext_frame_base(base)) {
            int64_t disp =
                xed_decoded_inst_get_memory_displacement(x, (unsigned) m);
            unsigned len =
                xed_decoded_inst_get_memory_operand_length(x, (unsigned) m);
            zext_slot_clobber(s, base, disp, len);
            if (base == XED_REG_RSP && category != XED_CATEGORY_CALL) {
                zext_push_clobber(s, disp, len);
            }
        }
    }

    // Writes.
    for (unsigned i = 0; i < nops; ++i) {
        const xed_operand_t *op = xed_inst_operand(xi, i);
        xed_operand_enum_t name = xed_operand_name(op);
        if (!xed_operand_is_register(name) || !xed_operand_written(op)) {
            continue;
        }
        xed_reg_enum_t r = xed_decoded_inst_get_reg(x, name);
        int g = zext_gpr(r);
        if (g < 0) {
            continue;
        }
        xed_reg_enum_t parent = xed_get_largest_enclosing_register(r);
        if (zext_frame_base(parent)) {
            zext_slot_drop_base(s, parent);
        }
        // Moving RSP other than by a call loses track of what was pushed.
        if (parent == XED_REG_RSP && category != XED_CATEGORY_CALL) {
            s->npushed = 0;
            s->ncalled = 0;
            s->stored = 0;
        }
        unsigned width = xed_get_register_width_bits64(r);
        if (width == 32) {
            s->regs[g].state = ZS_DEFINED;
        } else if (xed_operand_conditional_write(op) || zext_high8(r)) {
            s->regs[g].state = ZS_UNKNOWN;
        } else if (width == 64) {
            if (zext_write64_defined(x) ||
                ((s->regs[g].state == ZS_DEFINED ||
                  s->regs[g].state == ZS_ZERO) && zext_small_step(x, g))) {
                s->regs[g].state = ZS_DEFINED;
            } else {
                zext_new_def(z, g, inst, addr, iclass);
            }
        } else if (s->regs[g].state == ZS_ZERO) {
            // An 8- or 16-bit write over zero leaves every bit defined.
            s->regs[g].state = ZS_DEFINED;
        } else {
            // A merge into whatever was there: not a value this follows.
            s->regs[g].state = ZS_UNKNOWN;
        }
    }

    // A callee may leave anything in any register; the frame slots of this
    // function are its own.
    if (xed_decoded_inst_get_category(x) == XED_CATEGORY_CALL) {
        for (int g = 0; g < ZEXT_GPRS; ++g) {
            s->regs[g].state = ZS_UNKNOWN;
        }
        s->ncalled = s->npushed;
    }
}

// Whether control can fall through past instruction `x`.
static bool zext_falls_through(const xed_decoded_inst_t *x)
{
    switch (xed_decoded_inst_get_category(x)) {
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_INTERRUPT:
        return false;
    default:
        return xed_decoded_inst_get_iclass(x) != XED_ICLASS_UD2 &&
               xed_decoded_inst_get_iclass(x) != XED_ICLASS_HLT;
    }
}

static bool zext_is_branch(const xed_decoded_inst_t *x)
{
    switch (xed_decoded_inst_get_category(x)) {
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_COND_BR:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_INTERRUPT:
        return true;
    default:
        return false;
    }
}

// Analyze the code at [code, code + len) as one control-flow graph: decode
// it, split it into blocks, iterate to a fixpoint, record, judge. Returns the
// bytes consumed, which is len unless the region was capped at
// ZEXT_REGION_MAX (at an instruction boundary).
static size_t zext_region(x86lint_zext *z, const uint8_t *code, size_t len,
                          uint64_t vaddr)
{
    size_t cap = 64, n = 0;
    size_t pos = 0;                     // read at out, so set ahead of any goto
    uint32_t *off = malloc(cap * sizeof(*off));
    xed_decoded_inst_t *dec = malloc(cap * sizeof(*dec));
    uint8_t *lead = calloc(cap, 1);     // 1 leader, 2 leader entered unknown
    if (off == NULL || dec == NULL || lead == NULL) {
        goto out;
    }
    bool after_bad = true;              // the region's entry is unknown
    bool after_branch = false;
    while (pos < len && pos < ZEXT_REGION_MAX) {
        if (n == cap) {
            size_t ncap = 2 * cap;
            uint32_t *o = realloc(off, ncap * sizeof(*o));
            if (o != NULL) {
                off = o;
            }
            xed_decoded_inst_t *d = realloc(dec, ncap * sizeof(*d));
            if (d != NULL) {
                dec = d;
            }
            uint8_t *l = realloc(lead, ncap);
            if (l != NULL) {
                lead = l;
            }
            if (o == NULL || d == NULL || l == NULL) {
                break;
            }
            memset(lead + cap, 0, ncap - cap);
            cap = ncap;
        }
        decode_init(&dec[n]);
        if (xed_decode(&dec[n], code + pos, len - pos) != XED_ERROR_NONE) {
            ++z->skipped;
            ++pos;
            after_bad = true;
            continue;
        }
        off[n] = (uint32_t) pos;
        if (after_bad ||
            xed_decoded_inst_get_iclass(&dec[n]) == XED_ICLASS_ENDBR64) {
            lead[n] = 2;
        } else if (after_branch) {
            lead[n] = 1;
        }
        after_bad = false;
        after_branch = zext_is_branch(&dec[n]);
        pos += xed_decoded_inst_get_length(&dec[n]);
        ++n;
    }
    z->instructions += n;
    if (n == 0) {
        goto out;
    }
    lead[0] = 2;

    // Direct branch targets inside the region begin blocks.
    int32_t *target = malloc(n * sizeof(*target));
    size_t *blk_of = malloc(n * sizeof(*blk_of));
    z->def_at = malloc(n * sizeof(*z->def_at));
    if (target == NULL || blk_of == NULL || z->def_at == NULL) {
        free(target);
        free(blk_of);
        free(z->def_at);
        z->def_at = NULL;
        goto out;
    }
    for (size_t i = 0; i < n; ++i) {
        z->def_at[i] = -1;
        target[i] = -1;
        if (xed_decoded_inst_get_branch_displacement_width_bits(&dec[i]) == 0) {
            continue;
        }
        int64_t t = (int64_t) off[i] +
            (int64_t) xed_decoded_inst_get_length(&dec[i]) +
            xed_decoded_inst_get_branch_displacement(&dec[i]);
        if (t < 0 || (uint64_t) t >= pos) {
            continue;
        }
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (off[mid] < (uint64_t) t) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo < n && off[lo] == (uint64_t) t) {
            target[i] = (int32_t) lo;
            lead[lo] |= 1;
        }
    }

    // Blocks, and each block's successors and direct predecessor count.
    size_t nb = 0;
    for (size_t i = 0; i < n; ++i) {
        if (lead[i] != 0) {
            ++nb;
        }
        blk_of[i] = nb - 1;
    }
    size_t *start = malloc((nb + 1) * sizeof(*start));
    size_t *succ = malloc(2 * nb * sizeof(*succ));
    uint32_t *npred = calloc(nb, sizeof(*npred));
    struct zext_regs *in = malloc(nb * sizeof(*in));
    bool *valid = calloc(nb, sizeof(*valid));
    if (start == NULL || succ == NULL || npred == NULL || in == NULL ||
        valid == NULL) {
        goto out_blocks;
    }
    for (size_t i = 0, b = 0; i < n; ++i) {
        if (lead[i] != 0) {
            start[b++] = i;
        }
    }
    start[nb] = n;
    for (size_t b = 0; b < nb; ++b) {
        const xed_decoded_inst_t *last = &dec[start[b + 1] - 1];
        size_t li = start[b + 1] - 1;
        succ[2 * b] = succ[2 * b + 1] = SIZE_MAX;
        if (b + 1 < nb && zext_falls_through(last)) {
            succ[2 * b] = b + 1;
            ++npred[b + 1];
        }
        if (target[li] >= 0 &&
            xed_decoded_inst_get_category(last) != XED_CATEGORY_CALL) {
            succ[2 * b + 1] = blk_of[target[li]];
            ++npred[succ[2 * b + 1]];
        }
    }
    // Entries nothing direct reaches, and those an indirect branch may
    // (ENDBR64, after undecodable bytes), start unknown.
    for (size_t b = 0; b < nb; ++b) {
        if (npred[b] == 0 || lead[start[b]] == 2) {
            zext_reset(&in[b]);
            valid[b] = true;
        }
    }

    for (int pass = 0; pass <= ZEXT_PASSES; ++pass) {
        bool changed = false;
        z->collect = pass == ZEXT_PASSES;
        for (size_t b = 0; b < nb; ++b) {
            if (!valid[b]) {
                continue;
            }
            z->cur = in[b];
            for (size_t i = start[b]; i < start[b + 1]; ++i) {
                zext_step(z, &dec[i], vaddr + off[i], i);
            }
            for (int k = 0; k < 2; ++k) {
                size_t sb = succ[2 * b + k];
                if (sb == SIZE_MAX) {
                    continue;
                }
                if (!valid[sb]) {
                    in[sb] = z->cur;
                    valid[sb] = true;
                    changed = true;
                } else {
                    changed |= zext_meet(&in[sb], &z->cur);
                }
            }
        }
        // Converged: jump to the recording pass.
        if (!changed && pass < ZEXT_PASSES) {
            pass = ZEXT_PASSES - 1;
        }
    }
    z->collect = false;
    zext_judge(z);

out_blocks:
    free(start);
    free(succ);
    free(npred);
    free(in);
    free(valid);
    free(target);
    free(blk_of);
    free(z->def_at);
    z->def_at = NULL;
    z->ndefs = 0;
out:
    free(off);
    free(dec);
    free(lead);
    return pos != 0 ? pos : len;
}

void x86lint_zext_scan(x86lint_zext *z, const uint8_t *inst, size_t len,
                       uint64_t vaddr)
{
    // Each function is its own graph; so is each gap between functions.
    size_t pos = 0;
    size_t fi = 0;
    while (fi < z->nfuncs && z->funcs[fi].end <= vaddr) {
        ++fi;
    }
    while (pos < len) {
        uint64_t at = vaddr + pos;
        while (fi < z->nfuncs && z->funcs[fi].end <= at) {
            ++fi;
        }
        size_t end = len;
        if (fi < z->nfuncs) {
            uint64_t bound = z->funcs[fi].start > at ? z->funcs[fi].start
                                                     : z->funcs[fi].end;
            if (bound - vaddr < end) {
                end = (size_t) (bound - vaddr);
            }
        }
        pos += zext_region(z, inst + pos, end - pos, at);
    }
}

size_t x86lint_zext_count(const x86lint_zext *z, enum x86lint_zext_kind kind)
{
    return z->count[kind];
}

size_t x86lint_zext_instructions(const x86lint_zext *z)
{
    return z->instructions;
}

const x86lint_zext_finding *x86lint_zext_findings(const x86lint_zext *z,
                                                  size_t *count)
{
    *count = z->nfindings;
    return z->findings;
}


static const char *const zext_kind_names[ZEXT_KINDS] = {
    "checked", "index", "base", "arith",
};

int x86lint_zext_print(const x86lint_zext *z, bool verbose)
{
    if (z == NULL) {
        return 0;
    }
    static const char *const what[ZEXT_KINDS] = {
        "64-bit write compared as 32 bits and used as a 64-bit address index",
        "64-bit write read as 32 bits and as a 64-bit address index",
        "64-bit write read as 32 bits and as a 64-bit address base",
        "64-bit write read as 32 bits and as a 64-bit operand",
    };
    printf("Zero-extension audit: %zu instructions, %zu undecodable bytes "
        "skipped\n", z->instructions, z->skipped);
    printf("  64-bit definitions tracked: %zu\n", z->defs64);
    for (int k = 0; k < ZEXT_KINDS; ++k) {
        printf("  %-8s %7zu  %s\n", zext_kind_names[k], z->count[k], what[k]);
        // The producers that account for most of the kind, by descending
        // count then iclass.
        size_t shown_count = 0;
        size_t last = SIZE_MAX;
        int last_ic = -1;
        while (shown_count < 6) {
            size_t best = 0;
            int bi = -1;
            for (int ic = 0; ic < XED_ICLASS_LAST; ++ic) {
                size_t c = z->producers[k][ic];
                if (c == 0) {
                    continue;
                }
                bool below = c < last || (c == last && ic > last_ic);
                if (below && (c > best || bi < 0)) {
                    best = c;
                    bi = ic;
                }
            }
            if (bi < 0) {
                break;
            }
            printf("             %7zu  from %s\n", best,
                xed_iclass_enum_t2str((xed_iclass_enum_t) bi));
            last = best;
            last_ic = bi;
            ++shown_count;
        }
    }
    if (verbose) {
        for (size_t i = 0; i < z->nfindings; ++i) {
            const x86lint_zext_finding *f = &z->findings[i];
            uint64_t off = f->func_off;
            const char *fn = f->func;
            printf("  %-8s def %#" PRIx64 " %-12s", zext_kind_names[f->kind],
                f->def_addr, xed_iclass_enum_t2str(f->def_iclass));
            printf(" r32 %#" PRIx64 " %-10s", f->read32_addr,
                xed_iclass_enum_t2str(f->read32_iclass));
            printf(" r64 %#" PRIx64 " %-10s", f->wide_addr,
                xed_iclass_enum_t2str(f->wide_iclass));
            if (fn != NULL) {
                printf(" %s+%#" PRIx64, fn, off);
            }
            printf("\n");
        }
    }
    return (int) z->count[X86LINT_ZEXT_CHECKED];
}
