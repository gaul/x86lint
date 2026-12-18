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

#ifndef X86LINT_H
#define X86LINT_H

#include <stdbool.h>
#include "xed/xed-interface.h"

// return false if instruction sequence contains multiple adjacent no ops
// (an undecodable byte ends the NOP run without a finding)
bool check_suboptimal_nops(const uint8_t *inst, size_t len);

// return false if instruction has an oversized immediate
bool check_oversized_immediate(const xed_decoded_inst_t *xedd);

// return false if test reg, imm carries an imm16/imm32 whose mask fits the
// low seven bits -- the byte-register form (test al, 1 etc.) sets identical
// flags in 2-4 fewer bytes
bool check_oversized_test_immediate(const xed_decoded_inst_t *xedd);

// return false if test reg, -1 (an all-ones mask at the operand width) could
// be test reg, reg, which sets identical flags in fewer bytes
bool check_test_minus_one(const xed_decoded_inst_t *xedd);

// return false if instruction encodes ADD REG, 128 / SUB REG, 128 (5-6 bytes)
// instead of the negated SUB REG, -128 / ADD REG, -128 (3 bytes)
bool check_oversized_add_sub_128(const xed_decoded_inst_t *xedd);

// return false if and/or/xor reg, imm16/imm32 changes only bits the byte
// register (or ones the word register, with an imm8) could carry: or rsi,
// 0xc8 -> or sil, 0xc8. The dispatcher gates it on ZF, SF and, for a 32-bit
// operation, the upper half the narrow form no longer zeroes
bool check_oversized_logic_immediate(const xed_decoded_inst_t *xedd);

// return false if a 66 operand-size prefix narrows the instruction's
// immediate to 16 bits (add cx, 0x1234) -- a length-changing prefix, which
// stalls Intel's pre-decoder ~3 cycles per visit through the Skylake era.
// Advisory: the clean fix (32-bit operands) writes bits 16-31, which no
// liveness here tracks
bool check_lcp_imm16(const xed_decoded_inst_t *xedd);

// The MOV half of the same stall, whose cost is per-core. See x86lint.c.
bool check_lcp_imm16_mov(const xed_decoded_inst_t *xedd);

// return false if instruction has an unneeded rex prefix
bool check_unneeded_rex(const xed_decoded_inst_t *xedd);

// return false if instruction uses CMP 0 instead of TEST
bool check_cmp_zero(const xed_decoded_inst_t *xedd);

// return false for a register-only CMP or TEST, which exists only for the
// flags it sets. The dispatcher's FLAG_ARITH gate does the rest of the work:
// the finding stands only where those flags are overwritten unread, which
// makes the compare dead outright. See x86lint.c.
bool check_dead_compare(const xed_decoded_inst_t *xedd);

// return false if instruction zeros a register with mov instead of xor
bool check_mov_zero(const xed_decoded_inst_t *xedd);

// return false if instruction could use an implicit register encoding
bool check_implicit_register(const xed_decoded_inst_t *xedd);

// return false if instruction could use an implicit immediate encoding
bool check_implicit_immediate(const xed_decoded_inst_t *xedd);

// return false if instruction could use movzbl or movzwl instead of AND REG, IMM
bool check_and_strength_reduce(const xed_decoded_inst_t *xedd);

// return false if and reg, -1 (an all-ones mask at the operand width) could be
// test reg, reg, which sets identical flags in fewer bytes. The 32-bit form
// also zero-extends (GCC's fused zero-extend-and-test idiom), so the
// dispatcher gates it on upper-32 register liveness (cf. check_mov_self)
bool check_and_minus_one(const xed_decoded_inst_t *xedd);

// return false if xor r/m, -1 could be not r/m, one byte shorter (valid
// when the arithmetic flags are dead, since NOT writes none)
bool check_xor_to_not(const xed_decoded_inst_t *xedd);

// return false if instruction should not have a LOCK prefix
bool check_superfluous_lock_prefix(const xed_decoded_inst_t *xedd);

// return false if a near RET carries the ignored F3 (REP) prefix -- the
// obsolete AMD K8/K10 branch-predictor workaround gcc emitted until GCC 8;
// dropping it saves the byte unconditionally. F2 (MPX's bnd ret) is not
// matched
bool check_rep_ret(const xed_decoded_inst_t *xedd);

// return false for an indirect near CALL carrying the CET NOTRACK prefix
// (3E): the call site is exempt from indirect-branch tracking, a deliberate
// hole in IBT coverage. Indirect JMPs are not matched -- NOTRACK there is
// the compilers' read-only switch-table idiom. A security review flag
// rather than a rewrite suggestion
bool check_notrack_call(const xed_decoded_inst_t *xedd);

// return false for `sub rsp, imm` with an immediate above 4096: a frame
// allocated more than a page at a time with no probe, which steps over a
// one-page stack guard. -fstack-clash-protection never emits one; code
// built without it, or GCC 16 under separate shrink-wrapping (PR129156),
// does. A security review flag rather than a rewrite suggestion
bool check_unprobed_stack_allocation(const xed_decoded_inst_t *xedd);

// return false if xchg with an accumulator uses the modrm form (87 /r)
// when the one-byte 90+r form would do
bool check_xchg_accumulator(const xed_decoded_inst_t *xedd);

// return false if a JMP or Jcc uses rel32 when rel8 would reach the target
bool check_oversized_branch(const xed_decoded_inst_t *xedd);

// A direct rel8 branch whose displacement is zero: control arrives at the
// same instruction taken or not, so it is a pure no-op. See x86lint.c.
bool check_branch_to_next(const xed_decoded_inst_t *xedd);

// return false if instruction is a no-op mov reg, reg. The 8/16/64-bit forms
// are pure no-ops; the mov r32, r32 form is a no-op only when its incidental
// zero-extension into the upper 32 bits is dead, which the dispatcher gates on
// register liveness (reg_upper32_live_after)
bool check_mov_self(const xed_decoded_inst_t *xedd);

// CMOVcc naming one register twice: a conditional move onto itself. See
// x86lint.c.
bool check_cmov_self(const xed_decoded_inst_t *xedd);

// PEXTR/EXTRACTPS of lane 0, which MOVD/MOVQ/MOVSS spell more cheaply.
bool check_lane0_extract(const xed_decoded_inst_t *xedd);

// return false if instruction is add reg, 0 or sub reg, 0 (use TEST
// reg, reg instead for the flag side-effect, or remove the instruction
// if flags are unused). The 32-bit form also zero-extends, so the
// dispatcher gates it on upper-32 register liveness (cf. check_mov_self)
bool check_add_sub_zero(const xed_decoded_inst_t *xedd);

// return false if instruction is or reg, 0 or xor reg, 0 (no-ops that only
// set flags; use TEST reg, reg instead, or remove when flags are unused).
// The 32-bit form also zero-extends, so the dispatcher gates it on upper-32
// register liveness (cf. check_mov_self)
bool check_or_xor_zero(const xed_decoded_inst_t *xedd);

// return false if instruction is and reg, 0, which zeroes the register --
// xor reg, reg does the same with identical flags in fewer bytes
bool check_and_zero(const xed_decoded_inst_t *xedd);

// return false if add r/m, 1 / sub r/m, 1 (or the -1 forms, register or
// memory destination) could be inc / dec, which is one byte shorter (valid
// when CF is dead, since inc/dec leave CF unchanged)
bool check_inc_dec(const xed_decoded_inst_t *xedd);

// return false if a mov reg, imm uses the c6/c7 modrm form with a
// register destination when the b0/b8 +r form would be one byte shorter
bool check_mov_modrm_imm(const xed_decoded_inst_t *xedd);

// return false if instruction has a SIB byte that could be elided by
// encoding the addressing mode directly in modrm
bool check_unneeded_sib(const xed_decoded_inst_t *xedd);

// return false if instruction encodes a zero displacement that could be
// shortened (disp32=0 -> disp8=0, or disp8=0 -> no displacement)
bool check_unneeded_zero_displacement(const xed_decoded_inst_t *xedd);

// return false if instruction encodes a nonzero displacement as disp32
// when its value fits in a signed disp8 (EVEX instructions are skipped:
// their disp8 is compressed by a scale factor, so most small disp32
// values have no disp8 form)
bool check_oversized_displacement(const xed_decoded_inst_t *xedd);

// return false if movsxd rax, eax could be cdqe (cltq in AT&T)
bool check_unneeded_movsxd(const xed_decoded_inst_t *xedd);

// return false if movsx eax, ax could be cwde or movsx ax, al could be cbw
bool check_unneeded_movsx(const xed_decoded_inst_t *xedd);

// return false if sub reg, reg is used as a zero idiom -- xor reg, reg is
// the canonical form that CPUs recognize as dependency-breaking
bool check_sub_self(const xed_decoded_inst_t *xedd);

// return false if or reg, reg or and reg, reg is used as a flag test --
// test reg, reg is the canonical form and does not write the register.
// The 32-bit form's write also zero-extends, so the dispatcher gates it on
// upper-32 register liveness (cf. check_mov_self)
bool check_or_and_self(const xed_decoded_inst_t *xedd);

// return false if IMUL by a constant in {2,3,5,9} or a power of two could be
// replaced by a single LEA or SHL, or if the multiplier is degenerate:
// 0 -> XOR, 1 -> MOV (or removal when destination and source coincide,
// gated on upper-32 register liveness by the dispatcher), -1 in place -> NEG
bool check_imul_to_lea(const xed_decoded_inst_t *xedd);

// return false if lea dst, [base] (no index, zero displacement, base width
// matching the destination) could be mov dst, base
bool check_lea_to_mov(const xed_decoded_inst_t *xedd);

// return false if lea dst, [reg + reg2] (unit scale, no displacement,
// destination one of the two address registers) could be add dst, reg2, which
// is a byte shorter and issues on more ports (flag-gated: add writes flags)
bool check_lea_to_add(const xed_decoded_inst_t *xedd);

// return false if lea r64, [...] could be lea r32: the address's low 32 bits
// come out identical and dropping REX.W saves its byte (flagged only when W
// is the sole REX payload, so the prefix disappears). The narrowed form
// zeroes bits 32-63 of the destination where the original stores the
// address's upper half, so the dispatcher gates the finding on those bits
// being dead -- with no backward zero-extension escape: a predecessor's
// zeroing of the destination says nothing about the new address's upper half
bool check_oversized_lea_width(const xed_decoded_inst_t *xedd);

// return false if a shift or rotate instruction has an immediate count of 0
// (value- and flag-preserving per the Intel SDM; hardware still zero-extends
// a 32-bit destination even at count 0, so the dispatcher gates that form on
// upper-32 register liveness, cf. check_mov_self). Memory destinations are
// excluded: deleting the instruction deletes a memory access, whose faults,
// MMIO side effects, and write-back are observable regardless of the value
bool check_shift_zero(const xed_decoded_inst_t *xedd);

// return false if shl reg, 1 could be add reg, reg -- the same value with
// identical flags (CF and OF included) in the same or fewer bytes, on more
// execution ports; unconditional
bool check_shl_one(const xed_decoded_inst_t *xedd);

// return false if a variable shift (shl/shr/sar reg, cl) could be the
// flagless BMI2 form (shlx/shrx/sarx), which takes its count in any register
// and drops the flag-merge cost of CL shifts on Intel cores. The dispatcher
// runs this only when the caller enabled BMI2 and gates it on the arithmetic
// flags being dead (the CL form writes them all for a nonzero count; the
// BMI2 forms write none) and, for 32-bit forms, on upper-32 register
// liveness (per the SDM a count-0 shift may leave the destination unwritten,
// where shlx always zero-extends; cf. check_shift_zero)
bool check_missing_shlx(const xed_decoded_inst_t *xedd);

// return false if a legacy-encoded movapd/movdqa/movupd/movdqu could be
// movaps/movups, the identical copy without the one-byte 66/F3 prefix
bool check_sse_mov_opcode(const xed_decoded_inst_t *xedd);

// return false if a legacy-encoded self-XOR zeroing idiom -- pxor xmm, xmm or
// xorpd xmm, xmm -- could be xorps xmm, xmm, the identical zeroing without the
// one-byte 66 prefix.
//
// What makes the swap free is that the three are interchangeable to the
// hardware, not that they cost nothing: every microarchitecture that
// recognizes a self-XOR as independent of the register's prior value lists
// PXOR, XORPS and XORPD together, so the dependency break survives the
// rewrite. Whether the idiom also skips an execution unit varies and is the
// same for all three either way -- resolved at the register allocation stage
// through Broadwell, executing on a vector port from Skylake (Agner Fog,
// microarchitecture.pdf) -- so it does not distinguish them. The
// integer-versus-FP domain question that qualifies the sibling SSE MOV check
// is weaker here because the value produced is a constant zero rather than
// forwarded data
bool check_sse_zero_idiom(const xed_decoded_inst_t *xedd);

// return false if an EVEX-encoded instruction uses no EVEX-only feature
// (opmask, broadcast, rounding/SAE, 512-bit length, xmm16-31) and a VEX
// re-encoding is strictly shorter
bool check_oversized_evex(const xed_decoded_inst_t *xedd);

// return false if a VEX-encoded instruction uses the three-byte (C4) prefix
// where the two-byte (C5) form would do -- opcode map 0F, VEX.W clear, and no
// r8-r15 base/index/rm operand -- which wastes one byte
bool check_oversized_vex(const xed_decoded_inst_t *xedd);

// return false if, with -m avx512, a VEX instruction's disp32 fits the EVEX
// form's disp8*N and the EVEX encoding is shorter
bool check_oversized_vex_displacement(const xed_decoded_inst_t *xedd,
                                      const uint8_t *bytes);

// return false if a register-to-register VEX instruction needs the three-byte
// prefix only because a register 8-15 sits in ModRM.rm, and the operation lets
// it move: a commutative integer or bitwise operation whose other source is
// 0-7 (swap the sources), or a register copy whose destination is 0-7 (use the
// other-direction opcode). Either rewrite takes the two-byte prefix and saves a
// byte; the rewrite is re-decoded to confirm it
bool check_vex_operand_order(const xed_decoded_inst_t *xedd);

// return false if `xedd` is a VEX VPERMILPS/VPERMILPD with an immediate and a
// register source 0-7: VSHUFPS/VSHUFPD with that register as both sources
// shuffles the same way, in map 0F, which takes the two-byte VEX prefix a
// byte shorter; the rewrite is re-decoded to confirm it
bool check_vpermil_shufps(const xed_decoded_inst_t *xedd);

// return false if the bytes at `offset` do not begin with an ENDBR64
// instruction. For a caller with outside evidence that an indirect branch can
// land at `offset` -- an ELF relocation, an init_array slot, an exported
// function, the entry point -- a false return in a CET IBT-marked binary is a
// runtime fault: with indirect branch tracking enforced, an indirect JMP or
// CALL landing anywhere but an ENDBR64 raises #CP. The evidence is the
// caller's job precisely because the instruction stream cannot supply it:
// nothing in the bytes distinguishes an indirect target from fallthrough
// code, so a streamwise "missing ENDBR64" check would be guessing (and its
// inverse -- flagging a superfluous ENDBR64 -- would be unsound, since a
// target materialized by LEA leaves no relocation behind)
bool check_endbr64_target(const uint8_t *inst, size_t len, size_t offset);

// Overwrite every instruction whose encoding a relocation will rewrite, so
// that the scan neither reads a placeholder as a value nor suggests a rewrite
// the link would undo. `field_starts` is one byte per byte of `inst`, nonzero
// where a relocation field begins; the caller supplies it because only the
// container knows, exactly as with check_endbr64_target above. Returns the
// number of instructions masked.
//
// An unlinked object's immediates and displacements are not values. They are
// zero, or a bare addend, waiting for the linker, and a peephole that reads
// one is reasoning about a number that will not be there at run time. On a
// Fedora kernel module (amt.ko, 8,441 instructions) 275 of 314 findings were
// this: 143 relocated `e9 00000000` -- every return in a
// -mfunction-return=thunk-extern build -- whose rel32 placeholder reads as a
// branch to the next instruction and as a displacement that would fit rel8,
// and 132 `mov r64, imm32` carrying R_X86_64_32S, where the narrower encoding
// the finding asks for cannot express the sign-extended kernel address the
// linker is about to write. Both are worse than noise: applying either
// corrupts the relocation.
//
// The masked bytes become 0x06, an opcode invalid in 64-bit mode, which is
// what the ELF driver already writes over bytes outside the function symbols.
// That spelling is load-bearing rather than decorative: the scan's
// decode-and-resync loop skips the instruction, tallies its bytes as
// undecodable so the excluded volume stays visible in the report, and -- the
// part a value-level suppression could not give -- treats it as a barrier, so
// no multi-instruction window reasons across a placeholder either.
//
// Returns the number of instructions masked, and through `bytes_masked` (when
// non-NULL) how many bytes they held, so a caller can say how much of the
// report's undecodable-byte count is this exclusion rather than data in the
// code section -- on that kernel module it is 5,061 of 5,061.
size_t x86lint_mask_relocated(uint8_t *inst, size_t len,
                              const uint8_t *field_starts,
                              size_t *bytes_masked);

// Masks the jump tables a JIT wrote into its code stream, so that a scan
// does not read their entries as instructions.
//
// V8 dispatches a dense switch through a table that sits in the code object
// itself. Optimized JavaScript and WebAssembly use absolute 8-byte targets:
//
//     cmp idx, N ; jae default
//     lea r10, [rip + table] ; jmp qword ptr [r10 + idx*8]
//
// with the table after the function's code (TurboFan) or directly behind the
// JMP, in the middle of it (Maglev). Builtins and bytecode handlers, which
// must stay position independent, use 4-byte `target - table` entries read
// by `movsxd idx, dword ptr [r10 + idx*4]`. Decoded as code, a table yields
// findings that depend on nothing but the heap address: on a JetStream 3 run
// half of the "split compare/branch pair" findings in JIT output were table
// entries, such as the middle bytes of a code pointer read as `test ebp, ecx`
// with a JNP after it.
// tools/jitdump2elf.py removes such words when it builds an image, because
// it knows where the engine put each blob; the objects `perf inject --jit`
// writes carry the code at a made-up address and x86lint reads them
// directly, so the table has to be found from the dispatch that reads it.
//
// The LEA names where the table starts, and the instruction after it -- the
// only kind taken -- how wide an entry is. The table then runs for the count
// the bound check before the LEA states, and no further than its entries
// stay plausible: 8-byte entries all within `len` of one another, since they
// point into one code object no larger than this buffer, and 4-byte entries
// each naming a target inside the buffer. Without a bound check the 8-byte
// form still ends where the pointers do; the 4-byte form is not taken, since
// a small integer is no evidence on its own. A table outside the buffer (a
// compiler's, in .rodata) is not touched, nor is one the LEA places on the
// dispatch itself, which is how an unlinked object's zero displacement reads.
//
// The bytes become 0x06 as in x86lint_mask_relocated, and for the same
// reasons. Returns the number of tables masked and, through `bytes_masked`
// (when non-NULL), how many bytes they held.
size_t x86lint_mask_jump_tables(uint8_t *inst, size_t len,
                                size_t *bytes_masked);

// A by-type tally of findings accumulated across one or more
// check_instructions runs, so a driver can print a by-prevalence summary.
// Opaque; created and destroyed by the caller. A NULL summary is accepted
// everywhere (tallying is simply skipped).
typedef struct x86lint_summary x86lint_summary;

x86lint_summary *x86lint_summary_create(void);
void x86lint_summary_destroy(x86lint_summary *summary);

// Print the findings grouped by type, most prevalent first.
void x86lint_summary_print(const x86lint_summary *summary);

// Add src's by-type counts, instructions and skipped bytes into dst, for a
// total across files. Function attribution is per file and is not merged.
void x86lint_summary_merge(x86lint_summary *dst, const x86lint_summary *src);

// Total instructions decoded across the runs tallied into this summary.
// Returns 0 for a NULL summary.
size_t x86lint_summary_instructions(const x86lint_summary *summary);

// Total undecodable bytes skipped across the runs tallied into this summary.
// Nonzero means the input interleaves data with code (common in Go binaries
// and jump tables), so coverage was incomplete. Returns 0 for a NULL summary.
size_t x86lint_summary_skipped(const x86lint_summary *summary);

// A named function's address range, for attributing findings to the
// function that contains them.
typedef struct {
    uint64_t start;     // vaddr, inclusive
    uint64_t end;       // vaddr, exclusive
    const char *name;
} x86lint_func_range;

// Name the function entries in the buffer the next check_instructions call
// scans, as offsets into that buffer, in any order. Only the correctness
// class uses them: its findings are confined to code a walk from a known
// entry reaches, and offset 0 and the ENDBR64 landing pads are the only
// entries the bytes announce on their own. `offsets` is borrowed and must
// outlive the scan; NULL/0 (the default) installs none.
void x86lint_summary_set_entries(x86lint_summary *summary,
                                 const uint64_t *offsets, size_t count);

// Install the function ranges consulted when a finding is tallied: each
// finding's address (the scan's vaddr plus the finding's offset) is
// looked up here, verbose finding lines gain a "(name+0xoff)" suffix,
// and the summary prints a by-function table beside the by-type one.
// `funcs` must be sorted by start, non-overlapping, and outlive the
// summary along with the names it points to; the summary does not copy
// or free them. NULL/0 (the default) disables attribution.
void x86lint_summary_set_functions(x86lint_summary *summary,
                                   const x86lint_func_range *funcs,
                                   size_t count);

// Findings attributed to funcs[idx] of the installed table. Always 0
// when no table is installed.
size_t x86lint_summary_function_findings(const x86lint_summary *summary,
                                         size_t idx);

// A by-extension tally of every instruction decoded, mapped onto the x86-64
// psABI micro-architecture levels, for auditing what a binary was compiled
// for: x86-64-v2 (CMPXCHG16B, LAHF-SAHF, POPCNT, SSE3, SSSE3, SSE4.1,
// SSE4.2), x86-64-v3 (adds AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE,
// XSAVE), x86-64-v4 (adds AVX-512 F/BW/CD/DQ/VL). Extensions outside the
// levels (AES-NI, SHA, ADX, CET, the post-v4 AVX-512 families, ...) are
// tallied separately and never raise the level verdict.
//
// The census reports presence, not requirement: code behind IFUNC or branch
// dispatch (glibc's memcpy variants, Go's runtime feature checks) counts
// even though the binary still runs on CPUs without the extension.
// Reachability is not decidable from the instruction stream, so the census
// answers "was the compiler allowed to use this anywhere"; the driver
// prints the binary's IFUNC resolver count alongside so dispatch-heavy
// binaries are recognizable as such. Opaque; NULL is accepted everywhere.
typedef struct x86lint_census x86lint_census;

x86lint_census *x86lint_census_create(void);
void x86lint_census_destroy(x86lint_census *census);

// Linear-sweep decode of `len` bytes, tallying each instruction by XED
// isa-set. An undecodable byte is skipped and the sweep resyncs, tallied
// like the lint scan's skipped count. `vaddr` is the virtual address of
// inst[0], used for the sample addresses verbose mode prints.
void x86lint_census_scan(x86lint_census *census, const uint8_t *inst,
                         size_t len, uint64_t vaddr);

// Print the census: totals, per-level breakdowns by descending count, the
// highest level used, and in verbose mode up to four sample addresses per
// extension (to tell real use from data decoded as code).
void x86lint_census_print(const x86lint_census *census, bool verbose);

size_t x86lint_census_instructions(const x86lint_census *census);
size_t x86lint_census_skipped(const x86lint_census *census);

// Instructions tallied at one psABI level: 1 = baseline x86-64, 2..4 =
// x86-64-v2..v4, 0 = extensions outside the levels.
size_t x86lint_census_level_count(const x86lint_census *census, int level);

// The x87 line is a cross-cutting annotation: x87-family instructions
// (isa-sets X87, FCMOV, FCOMI, and SSE3X87's FISTTP) keep their psABI
// level in the counts above -- x87 IS baseline -- and are additionally
// split three ways here. Control/env covers the FPU-state instructions
// (FLDCW, FNSTSW, FNSAVE, ...) that ordinary fenv manipulation emits;
// 80-bit covers any instruction touching a ten-byte memory operand,
// the long-double traffic the SysV ABI legitimately routes through x87.
// The split exists because intent is only judgeable per binary, not per
// instruction: legitimate long-double code is dominated by bare
// register-stack arithmetic between its FLDT/FSTPT edges, so "other"
// beside 80-bit traffic reads as long-double implementation, while
// "other" in a binary with ZERO 80-bit operands cannot be long double
// and reads as -mfpmath=387 leakage or ported 32-bit assembly.
enum x86lint_x87_kind {
    X86LINT_X87_CONTROL,     // FPU environment/state management
    X86LINT_X87_EIGHTY_BIT,  // touches an 80-bit (tbyte) memory operand
    X86LINT_X87_OTHER,       // register-stack arithmetic, narrow loads, ...
};

size_t x86lint_census_x87_count(const x86lint_census *census,
                                enum x86lint_x87_kind kind);

// Code-evidence labeling. The census cannot tell a real instruction from
// a phantom decode of data-in-text (tools/cohere measured every cheap
// coherence heuristic failing at exactly that), but the toolchain often
// recorded which bytes it meant as code: sized STT_FUNC symbols,
// .eh_frame FDE pc-ranges, and Go pclntab function boundaries (which
// survive `strip`). With evidence installed, every tally is also
// counted as evidenced or not, and the report annotates families whose
// hits fall outside all evidence. The semantics are asymmetric by
// design: inside evidence lends trust; outside means only "no toolchain
// claim" -- GHC emits no FDEs for Haskell code, some builds strip unwind
// tables -- never "phantom".
typedef struct {
    uint64_t start;     // vaddr, inclusive
    uint64_t end;       // vaddr, exclusive
} x86lint_evidence_range;

// Install the evidence ranges consulted by subsequent scans. `ranges`
// must be sorted by start, non-overlapping, and outlive the census; the
// census does not copy or free them. NULL/0 (the default) disables
// labeling: nothing is counted unevidenced and no annotations print.
void x86lint_census_set_evidence(x86lint_census *census,
                                 const x86lint_evidence_range *ranges,
                                 size_t count);

// Instructions tallied at one psABI level (same buckets as
// x86lint_census_level_count) whose site lay outside every evidence
// range. Always 0 when no evidence is installed.
size_t x86lint_census_level_unevidenced(const x86lint_census *census,
                                        int level);

// Highest of levels 2..4 with a nonzero tally, else 1 (baseline).
int x86lint_census_highest_level(const x86lint_census *census);

// A register census: which architectural registers the code names, in what
// role and at what width, and what the choice of register costs in encoding
// bytes. The ISA census above answers "which extensions"; this answers
// "which registers", for auditing register allocation the way that one
// audits -march.
//
// The cost side is the point of it. x86-64 numbers its registers with a
// three-bit ModRM field and borrows the fourth bit from a prefix, so the
// upper half of each file is dearer than the lower: an instruction naming
// R8-R15 or XMM8-XMM15 needs a REX byte it would otherwise not carry (when
// REX.W is not already there for the operand size), a VEX instruction with
// a high register in its r/m or index field needs the three-byte C4 form,
// R16-R31 need APX's REX2 or EVEX, and XMM16-XMM31 need EVEX. Two
// addressing forms cost a byte by register number alone: a base of R12 (like
// RSP) takes a SIB byte even with no index, and a base of R13 (like RBP)
// cannot omit a zero displacement. Each of those is counted where it was
// spent, so the report can say how many bytes register numbering cost,
// beside the tables of which registers were used.
//
// Counting is by operand reference: `add rax, rax` names RAX twice as an
// operand. The per-register instruction count counts each instruction once.
// Roles: an operand is a register the disassembly shows (explicit or fixed
// by the opcode, such as CL in `shl eax, cl`); base and index are the
// address registers of a memory or LEA operand; hidden is a register the
// instruction reads or writes without showing it -- RSP of PUSH and CALL,
// RDX:RAX of MUL, RSI/RDI of the string instructions. Flags, RIP and XED's
// pseudo-registers are not counted.
//
// Same linear sweep and resync as the ISA census, so the same caution
// applies: data decoded as code names registers too, and evidence labeling
// (x86lint_census_set_evidence's ranges) is what tells a reader whether a
// rare register's few uses are real. Opaque; NULL is accepted everywhere.
typedef struct x86lint_regs x86lint_regs;

x86lint_regs *x86lint_regs_create(void);
void x86lint_regs_destroy(x86lint_regs *regs);

// Install borrowed, sorted, non-overlapping code-evidence ranges, as for
// the ISA census. Labeling happens at scan time.
void x86lint_regs_set_evidence(x86lint_regs *regs,
                               const x86lint_evidence_range *ranges,
                               size_t count);

// Linear-sweep decode of `len` bytes at virtual address `vaddr`.
void x86lint_regs_scan(x86lint_regs *regs, const uint8_t *inst, size_t len,
                       uint64_t vaddr);

// Print the register tables and the encoding-cost section; verbose adds up
// to four sample addresses for each rarely used register and each cost.
void x86lint_regs_print(const x86lint_regs *regs, bool verbose);

size_t x86lint_regs_instructions(const x86lint_regs *regs);
size_t x86lint_regs_skipped(const x86lint_regs *regs);

enum x86lint_reg_role {
    X86LINT_REG_OPERAND,   // a register operand the disassembly shows
    X86LINT_REG_BASE,      // base of a memory or LEA operand
    X86LINT_REG_INDEX,     // index of a memory or LEA operand
    X86LINT_REG_HIDDEN,    // read or written without being shown
    X86LINT_REG_ROLES,
};

// References to general-purpose register `num` (0 = RAX ... 15 = R15,
// 16..31 = APX R16..R31, in encoding order) in one role, at any width.
size_t x86lint_regs_gpr_count(const x86lint_regs *regs, unsigned num,
                              enum x86lint_reg_role role);

// Instructions naming general-purpose register `num` in any role.
size_t x86lint_regs_gpr_instructions(const x86lint_regs *regs, unsigned num);

// References to vector register `num` (0..31) at one width: 128 = XMM,
// 256 = YMM, 512 = ZMM. Any other width returns 0.
size_t x86lint_regs_vector_count(const x86lint_regs *regs, unsigned num,
                                 unsigned width);

// References to mask register k`num` (0..7). An EVEX write-mask of k0 is
// "no masking" and is not counted.
size_t x86lint_regs_mask_count(const x86lint_regs *regs, unsigned num);

// The encoding costs of register choice; see the comment above.
enum x86lint_reg_cost {
    // A legacy instruction whose REX prefix carries R, X or B but not W: the
    // byte exists only because a register numbered 8-15 was named.
    X86LINT_REG_COST_REX_FOR_HIGH,
    // A bare REX (no W, R, X or B) selecting SPL, BPL, SIL or DIL, the byte
    // registers that without it would mean AH, CH, DH and BH.
    X86LINT_REG_COST_REX_FOR_BYTE,
    // An APX REX2 prefix, needed only for R16-R31: two bytes over the
    // low-register form, or one when REX2.W is set and a REX.W would have
    // been there anyway.
    X86LINT_REG_COST_REX2,
    // A three-byte VEX that would be two bytes but for a high register in
    // the r/m or index field: opcode map 0F and VEX.W clear, so B or X is
    // the only field the two-byte form lacks. For a commutative operation
    // swapping the sources is the fix (LLVM does it at emission).
    X86LINT_REG_COST_VEX3_FOR_HIGH,
    // A memory operand based on R12 with no index: R12 shares RSP's r/m
    // encoding, which means "a SIB byte follows".
    X86LINT_REG_COST_SIB_FOR_R12,
    // A memory operand based on R13 with a zero displacement: R13 shares
    // RBP's mod=00 encoding, which means RIP-relative, so a disp8 of 0 is
    // spent.
    X86LINT_REG_COST_DISP8_FOR_R13,
    X86LINT_REG_COSTS,
};

// Instructions incurring one cost.
size_t x86lint_regs_cost_count(const x86lint_regs *regs,
                               enum x86lint_reg_cost cost);

// Encoding bytes the costs above add up to.
size_t x86lint_regs_cost_bytes(const x86lint_regs *regs);

// A constant census: which immediates the code carries, what they cost in
// encoding bytes, and which a function carries more than once. The ISA
// census answers "which extensions" and the register census "which
// registers"; this answers "which constants", the x86 counterpart of
// armlint's -c report on MOVZ/MOVK chains.
//
// x86 needs no chains: a constant is one immediate field, and the field's
// width is what it costs. A value in -128..127 rides in one byte on almost
// any instruction; a wider one costs four; and a 64-bit value that does not
// sign-extend from 32 bits costs eight and is carried by MOV alone
// (MOVABS), so a comparison against it or a mask by it has to materialize
// it into a register first. The census tallies every immediate by encoded
// width, and keys the wide ones -- imm32 and imm64 -- by value, so that a
// reader can see what the bytes were spent on: the top of the table is a
// binary's signature constants (hash multipliers, error codes, tag masks,
// field offsets).
//
// GCC builds some 64-bit values in two instructions instead of MOVABS --
// `mov eax, 0xfffb ; shl rax, 48`, nine bytes against ten -- at -Os, in
// cold functions, and for some values at -O2; the census keys such a MOV by
// the 64-bit value the pair builds, not by its immediate. The pair is a MOV of an imm32 into a 32- or
// 64-bit register and, within eight instructions, a SHL of the 64-bit
// register by an immediate, with no control transfer, branch target, or
// other read or write of the register between. A branch target there is a
// join, where the register can arrive holding another value: clang's switch
// arms each set ECX and meet at one `shl rcx, 4`.
//
// Values are keyed at the effective operand width, as the register would
// hold them: `mov eax, 0xffffffff` and `mov rax, -1` are two values, while
// `mov rax, -1` (imm32, sign-extended) and `movabs rax, -1` (imm64) are one.
// A repeat is a wide immediate whose value an earlier instruction of the
// same function already carried, in address order; neither dominance nor
// liveness is checked. It bounds what keeping the value in a register could
// save -- the second MOVABS of a value is ten bytes a register copy would
// make three -- and does not measure it: an imm32 consumed in place is the
// idiom x86 offers for free, and a rebuild after a call can be cheaper than
// a spill. Functions come from x86lint_consts_set_functions; without them
// repeats are not counted. Same linear sweep, resync and evidence labeling
// as the other censuses, with the same caution: data decoded as code
// carries immediates too, and each phantom imm64 is a distinct value.
// Opaque; NULL is accepted everywhere.
typedef struct x86lint_consts x86lint_consts;

x86lint_consts *x86lint_consts_create(void);
void x86lint_consts_destroy(x86lint_consts *consts);

// Install borrowed, sorted, non-overlapping code-evidence ranges, as for
// the ISA census.
void x86lint_consts_set_evidence(x86lint_consts *consts,
                                 const x86lint_evidence_range *ranges,
                                 size_t count);

// Install the function ranges that bound "within a function": sorted by
// start, non-overlapping, and outliving the census along with their names,
// which the census does not copy or free (the contract of
// x86lint_summary_set_functions). NULL/0 (the default) disables the repeat
// count.
void x86lint_consts_set_functions(x86lint_consts *consts,
                                  const x86lint_func_range *funcs,
                                  size_t count);

// Linear-sweep decode of `len` bytes at virtual address `vaddr`. A
// function's bytes must arrive in one call for its repeats to be found.
void x86lint_consts_scan(x86lint_consts *consts, const uint8_t *inst,
                         size_t len, uint64_t vaddr);

// Print the census: immediates by width, the wide ones by role, the
// MOV-then-SHL pairs, the repeat counts, and the twenty values most bytes
// were spent on, overall and in repeats; verbose adds up to three sites
// for each value and the function that repeats it most.
void x86lint_consts_print(const x86lint_consts *consts, bool verbose);

size_t x86lint_consts_instructions(const x86lint_consts *consts);
size_t x86lint_consts_skipped(const x86lint_consts *consts);

// Encoded immediate widths. An instruction with no immediate is in none.
enum x86lint_imm_width {
    X86LINT_IMM8,
    X86LINT_IMM16,
    X86LINT_IMM32,
    X86LINT_IMM64,
    X86LINT_IMM_WIDTHS,
};

// Instructions carrying an immediate of one encoded width, and the
// immediate bytes they spent.
size_t x86lint_consts_count(const x86lint_consts *consts,
                            enum x86lint_imm_width width);
uint64_t x86lint_consts_bytes(const x86lint_consts *consts,
                              enum x86lint_imm_width width);

// Distinct wide values (imm32 and imm64, keyed as described above).
size_t x86lint_consts_values(const x86lint_consts *consts);

// Wide immediates repeating a value within their function, and the
// immediate bytes those repeats spent.
size_t x86lint_consts_repeats(const x86lint_consts *consts);
uint64_t x86lint_consts_repeat_bytes(const x86lint_consts *consts);

// imm32 sites whose value would fit a sign-extended imm8, and how many of
// them MOV carries into a register, MOV carries to memory, and TEST
// carries: the three that have no imm8 form, so those sites are the
// instruction set's cost rather than the compiler's. The remainder (ALU,
// PUSH, IMUL) had a byte form available.
size_t x86lint_consts_fit_imm8(const x86lint_consts *consts, size_t *mov_reg,
                               size_t *mov_mem, size_t *test);

// One wide value's tally: the sites carrying it, how many of them as an
// imm64, and its repeats. `is_64bit` selects the 64-bit operand width.
// False when the value was never seen.
bool x86lint_consts_lookup(const x86lint_consts *consts, bool is_64bit,
                           uint64_t value, size_t *sites, size_t *imm64,
                           size_t *repeats);

// MOV-then-SHL pairs building a 64-bit value, how many of them were
// adjacent, and the bytes the pairs took (MOVABS would take ten each).
size_t x86lint_consts_chains(const x86lint_consts *consts, size_t *adjacent,
                             uint64_t *bytes);

// The pairs building one 64-bit value: its sites x86lint_consts_lookup
// counts that a MOV and SHL carry.
size_t x86lint_consts_chain_sites(const x86lint_consts *consts,
                                  uint64_t value);

// An offset census: the displacements the code's memory operands carry, what
// they cost in encoding bytes, and how much of that a compiler could get back
// by pointing the base register into the object. The register census asks
// what register numbers cost and the constant census what immediates cost;
// this asks what field offsets cost.
//
// x86 encodes a displacement in one byte when it is in -128..127 and in four
// otherwise, so a structure field more than 127 bytes from where its pointer
// points costs three bytes at every access. That is a property of the layout,
// not of the code: SpiderMonkey's ICScript kept its warm-up counter behind a
// LifoAlloc, and moving the LifoAlloc to the end saved 1.3% of Baseline JIT
// code (bug 2106219). The census keys every four-byte displacement beyond
// that range by its value, so a binary that repeats a few hot offsets shows
// them at the top of the table, the way the constant census shows hash
// multipliers.
//
// Counted: memory and LEA operands whose base is a 64-bit general register
// other than RSP and RBP. Frame slots are tools/framescan's business, and
// the rest have no choice of displacement or carry a different one: RIP-
// relative and base-less operands always take four bytes, an FS or GS
// override addresses thread-local storage, 32-bit addressing is rare, and an
// EVEX instruction's disp8 is scaled by its operand size (see
// check_oversized_displacement). Those are tallied, by kind, as excluded.
// Multi-byte NOPs are not memory accesses and are not counted at all.
//
// The bias bounds. A compiler holding `p` could hold `p + B` instead, after
// one `lea r, [r + B]`, and address every field at `d - B`: the fields at
// B-128..B+127 then take a disp8, and the one at B none. Nothing in GCC or
// LLVM does this. Each value of one register -- from where it is written to
// where it is next written, or the sweep loses track of it -- is an epoch,
// and each epoch is given the B that saves the most bytes after paying for
// the LEA (four bytes for a B that fits a disp8, seven otherwise). Two
// bounds are computed:
//
//   extended block: the epoch ends at a branch target, a JMP or RET, a
//     CALL for a caller-saved register, or a write; a Jcc does not end it.
//     Other uses of the register are ignored, as a compiler that tracked
//     the bias (or held it in a spare register) could. An estimate, not a
//     ceiling: a compiler could share one LEA across blocks.
//   basic block: a Jcc ends it too, the register is used only as a base
//     inside it, and unless it is overwritten before the block ends a
//     second LEA restores it. A rewrite of the block in place, sound but for
//     the branch targets a linear sweep cannot see (jump tables).
//
// Same linear sweep and evidence labeling as the other censuses. Opaque;
// NULL is accepted everywhere.
typedef struct x86lint_offsets x86lint_offsets;

x86lint_offsets *x86lint_offsets_create(void);
void x86lint_offsets_destroy(x86lint_offsets *offsets);

// Install borrowed, sorted, non-overlapping code-evidence ranges, as for
// the ISA census.
void x86lint_offsets_set_evidence(x86lint_offsets *offsets,
                                  const x86lint_evidence_range *ranges,
                                  size_t count);

// Linear-sweep decode of `len` bytes at virtual address `vaddr`. No epoch
// spans two calls.
void x86lint_offsets_scan(x86lint_offsets *offsets, const uint8_t *inst,
                          size_t len, uint64_t vaddr);

// Print the census: the operands by displacement width, the excluded kinds,
// the cost of the displacements beyond a disp8 by value range and by base
// register, the two bias bounds, and the twenty values with the most sites;
// verbose adds each value's first three sites.
void x86lint_offsets_print(const x86lint_offsets *offsets, bool verbose);

size_t x86lint_offsets_instructions(const x86lint_offsets *offsets);
size_t x86lint_offsets_skipped(const x86lint_offsets *offsets);

// Encoded displacement widths of the counted operands.
enum x86lint_disp_width {
    X86LINT_DISP_NONE,
    X86LINT_DISP8,
    X86LINT_DISP32,
    X86LINT_DISP_WIDTHS,
};

size_t x86lint_offsets_count(const x86lint_offsets *offsets,
                             enum x86lint_disp_width width);

// Memory operands the census does not count, by why.
enum x86lint_offset_excluded {
    X86LINT_OFFSET_FRAME,   // based on RSP or RBP
    X86LINT_OFFSET_RIP,     // RIP-relative
    X86LINT_OFFSET_NO_BASE, // an absolute address or an index alone
    X86LINT_OFFSET_SEGMENT, // an FS or GS override
    X86LINT_OFFSET_ADDR32,  // 32-bit addressing
    X86LINT_OFFSET_EVEX,    // an EVEX instruction's scaled disp8
    X86LINT_OFFSET_EXCLUDED,
};

size_t x86lint_offsets_excluded(const x86lint_offsets *offsets,
                                enum x86lint_offset_excluded kind);

// Counted operands carrying a disp32 whose value is outside -128..127: the
// sites a one-byte displacement would save three bytes at. (A disp32 whose
// value fits is the oversized-displacement check's.) Also the number of
// distinct values among them.
size_t x86lint_offsets_beyond(const x86lint_offsets *offsets,
                              size_t *values);

// The sites carrying one displacement beyond a disp8; 0 when never seen.
size_t x86lint_offsets_lookup(const x86lint_offsets *offsets, int64_t value);

enum x86lint_offset_bias {
    X86LINT_BIAS_EXTENDED,  // extended block, other uses ignored
    X86LINT_BIAS_BLOCK,     // basic block, base use only
    X86LINT_BIASES,
};

// One bias bound: the bytes it saves net of its LEAs, the epochs it biases
// (one LEA each, or two for a basic-block epoch restored at its end), and
// the disp32 sites it shortens.
uint64_t x86lint_offsets_bias(const x86lint_offsets *offsets,
                              enum x86lint_offset_bias bias, size_t *epochs,
                              size_t *leas, size_t *shortened);

// An inlining census: where the binary's direct calls go, and how many of
// them go to functions so small that a call is most of what the caller pays
// for. The other censuses ask what the code is made of; this asks what the
// compiler left as a call. A `call rel32` to a two-instruction function is
// five bytes of caller, a call/return pair, and the whole calling convention
// -- arguments marshalled into registers, caller-saved registers given up --
// for work an inliner would have folded into the caller for nothing. The
// reasons such a call survives are mostly visible in the binary: the callee
// is in another translation unit and the build has no LTO; the callee is
// exported from a shared object and GCC under -fPIC keeps it interposable;
// the callee is recursive; the callee is reached through the PLT. The census
// counts each.
//
// Every direct near call is placed against the installed function ranges:
// to a function's start, into a function elsewhere than its start, to a
// linker stub (the PLT ranges installed with x86lint_inline_set_stubs), or
// to no sized function. Unconditional jumps that leave their function for
// another's start are tail calls and are counted beside the calls. A callee
// is measured by its body: the symbol's size less a leading ENDBR64 (a
// CET build spends four bytes on it in every function), a frame-pointer
// frame (`push rbp ; mov rbp, rsp` at the start and `pop rbp` before the
// return, five bytes a frame-pointer build spends in every function) and a
// trailing RET, so a function that merely returns a constant measures as
// the bytes that compute it and an empty one measures 0. A callee whose
// last instruction is a jump is a forwarder: its body is a jump to the
// function that does the work, and a call to it is a call that could have
// gone there directly. The headline is the calls to functions of at most
// X86LINT_INLINE_TINY body bytes.
//
// Same linear sweep, resync and evidence labeling as the other censuses.
// Function ranges come from x86lint_inline_set_functions; without them no
// call can be placed and the census reports only the call shapes. The
// exported starts (x86lint_inline_set_exported) mark callees that a dynamic
// linker could interpose. A `.cold` fragment (GCC's and LLVM's hot/cold
// splitting names it `f.cold` or `f.cold.N`) is part of its function: a jump
// to one is not a tail call and is counted apart. Opaque; NULL is accepted
// everywhere.
typedef struct x86lint_inline x86lint_inline;

x86lint_inline *x86lint_inline_create(void);
void x86lint_inline_destroy(x86lint_inline *census);

// Install borrowed, sorted, non-overlapping code-evidence ranges, as for
// the ISA census.
void x86lint_inline_set_evidence(x86lint_inline *census,
                                 const x86lint_evidence_range *ranges,
                                 size_t count);

// Install the function ranges calls are placed against: sorted by start,
// non-overlapping, outliving the census along with their names (the
// contract of x86lint_summary_set_functions). Installing allocates a table
// of the same length; on failure the census behaves as if none were given.
void x86lint_inline_set_functions(x86lint_inline *census,
                                  const x86lint_func_range *funcs,
                                  size_t count);

// Install borrowed, sorted, non-overlapping ranges of linker stubs (.plt
// and its variants), so a call into one is reported as an import rather
// than as a call to no function.
void x86lint_inline_set_stubs(x86lint_inline *census,
                              const x86lint_evidence_range *ranges,
                              size_t count);

// Install the borrowed, sorted start addresses of the functions .dynsym
// exports; a callee among them is marked exported.
void x86lint_inline_set_exported(x86lint_inline *census,
                                 const uint64_t *starts, size_t count);

// Linear-sweep decode of `len` bytes at virtual address `vaddr`. A callee's
// ENDBR64, frame and RET are noticed when its own bytes are swept; a callee
// the sweep never reaches measures as its whole size.
void x86lint_inline_scan(x86lint_inline *census, const uint8_t *inst,
                         size_t len, uint64_t vaddr);

// Print the census: the call shapes, the callees by body size, the calls to
// tiny functions and what inlining them in place would do to the code
// size, and the twenty tiny functions most called; verbose adds up to
// three call sites for each.
void x86lint_inline_print(const x86lint_inline *census, bool verbose);

size_t x86lint_inline_instructions(const x86lint_inline *census);
size_t x86lint_inline_skipped(const x86lint_inline *census);

// Where a direct call or tail jump landed.
enum x86lint_call_kind {
    X86LINT_CALL_FUNCTION,  // the start of an installed function
    X86LINT_CALL_INSIDE,    // inside an installed function, not at its start
    X86LINT_CALL_STUB,      // a linker stub: an import through the PLT
    X86LINT_CALL_UNPLACED,  // no installed function or stub
    X86LINT_CALL_KINDS,
};

// Direct near calls (`call rel32`) by where they landed, and the indirect
// ones (through a register or memory), which the census cannot place.
size_t x86lint_inline_calls(const x86lint_inline *census,
                            enum x86lint_call_kind kind);
size_t x86lint_inline_indirect_calls(const x86lint_inline *census);

// Unconditional jumps leaving their function for another function's start
// (X86LINT_CALL_FUNCTION) or for a linker stub (X86LINT_CALL_STUB); the
// other kinds are always 0.
size_t x86lint_inline_tail_jumps(const x86lint_inline *census,
                                 enum x86lint_call_kind kind);

// A tiny function: at most this many body bytes.
#define X86LINT_INLINE_TINY 16

// Direct calls to the start of a tiny function; the distinct functions they
// reach, how many of those are exported and how many call themselves.
size_t x86lint_inline_tiny_calls(const x86lint_inline *census,
                                 size_t *functions, size_t *exported,
                                 size_t *recursive);

// One installed function's tally: direct calls to its start, tail jumps to
// it, its body bytes, whether it calls itself, and whether it is a
// forwarder (ends in a jump). False when `start` is not an installed
// function's start.
bool x86lint_inline_lookup(const x86lint_inline *census, uint64_t start,
                           size_t *calls, size_t *tail_jumps, uint64_t *body,
                           bool *recursive, bool *forwarder);

// Called once per finding, in the order findings are reported, when passed
// to check_instructions. The summary answers "how many of each kind"; this
// answers "which instruction, at what address" -- the form a consumer needs
// to join findings against something else keyed by address, such as an
// execution profile that weights each finding by how often the instruction
// it names actually runs.
//
// name is the finding's stable string literal, the same pointer the summary
// tallies under and verbose mode prints, so it may be compared by identity
// as well as by strcmp. vaddr is the offending instruction's absolute
// address: check_instructions' vaddr argument plus the finding's offset.
// xedd and bytes are that instruction's decoded form and its raw encoding,
// both valid only for the duration of the call -- a consumer that keeps
// either must copy it.
//
// A multi-instruction peephole matches a window but reports one instruction
// of it, the one its rewrite removes, and that is the instruction named
// here. Two checks can therefore fire at the same vaddr, and a finding can
// name an instruction the scan has not reached yet, so findings do not
// arrive in strictly increasing address order.
//
// The rest of the window is `partners`: the absolute addresses of the other
// instructions the finding's row names -- the ones its rewrite deletes,
// moves, re-spells or folds into the reported one, and the ones whose
// result the rewrite relies on, such as the store a redundant reload
// repeats or the SUB whose flags make a CMP redundant -- in increasing
// order, without vaddr itself. npartners is 0 for a single-instruction
// finding. The instructions a liveness proof merely walks past are not
// partners: the claim is about the window's shape, so a consumer can ask
// whether a window lies wholly inside some region of the code (one inline
// asm statement's expansion, say) and so whether that region alone could
// make the rewrite. The array is valid only for the duration of the call.
#define X86LINT_MAX_PARTNERS 20
typedef void (*x86lint_finding_fn)(void *ctx, const char *name, uint64_t vaddr,
                                   const xed_decoded_inst_t *xedd,
                                   const uint8_t *bytes,
                                   const uint64_t *partners,
                                   size_t npartners);

// Instruction-set extensions the scanned code's target is known to support.
// Checks whose suggested replacement is an instruction from one of these sets
// run only when the caller enables that set: on a target without it the
// "missed opportunity" is not actionable (the compiler was not allowed to use
// the instruction), and code built for mixed dispatch -- glibc keeps baseline
// and BMI-rich ifunc variants in one .text -- makes inferring availability
// from the surrounding bytes unsound. The bits are independent, matching
// their CPUID feature flags: bmi2 does not imply bmi1.
enum x86lint_extensions {
    X86LINT_EXT_BMI1 = 1u << 0,  // ANDN, BLSI, BLSMSK, BLSR, TZCNT, ...
    X86LINT_EXT_BMI2 = 1u << 1,  // BZHI, MULX, PDEP, PEXT, RORX, SHLX, ...
    X86LINT_EXT_MOVBE = 1u << 2, // MOVBE (byte-swapping load/store)
    X86LINT_EXT_APX = 1u << 3,   // EVEX-promoted NDD three-operand forms, ...
    // V8 differs in kind from the ISA bits above: it asserts a runtime
    // invariant of the scanned code rather than a hardware capability -- that
    // R14 holds V8's pointer-compression cage base (kPtrComprCageBaseRegister),
    // which is 4 GB aligned so its low 32 bits are zero. V8 decompresses a
    // tagged field with `mov r32, [obj+off]; or r64, r14`, and the OR equals an
    // ADD only because the two operands share no set bits. The checks it gates
    // (OR foldable into memory) are unsound for arbitrary code and stay silent
    // without it. The armlint twin is -m v8 (ARMLINT_FEATURE_V8, whose cage
    // half is ARMLINT_FEATURE_V8CAGE).
    X86LINT_EXT_V8 = 1u << 4,
    // The AVX-512 subsets of x86-64-v4 (F, CD, BW, DQ, VL): an EVEX encoding
    // of a 128- or 256-bit VEX operation.
    X86LINT_EXT_AVX512 = 1u << 5,
};

// The microarchitecture the scanned code is tuned for. This is a different
// axis from the extensions above: those say whether an encoding *exists* on
// the target, where this says whether a rewrite is *worth making* there, and
// several of x86lint's are not worth it everywhere.
//
// A three-component LEA costs 3 cycles on port 1 alone from Sandy Bridge
// through Cascade Lake, where each two-component form is 1 cycle on two
// ports, so folding a fast LEA and an ADD into a slow one trades a cycle for
// three or four bytes. Ice Lake drops the penalty to a single cycle,
// Sapphire Rapids and later run it in the two cycles the pair took, and Zen
// never had it, so on those the fold never loses latency and saves a uop
// and the bytes.
// POPCNT treats its destination as a phantom input from Sandy Bridge through
// Cascade Lake and not after. The length-changing prefix stall applies to MOV
// on the Pentium 4 through Nehalem, not on Sandy Bridge through Skylake, and
// again from Ice Lake -- non-monotonic, which is why this is a set of named
// cores rather than a version number. A register copy is eliminated at
// rename on Zen and from Ivy Bridge on, Ice Lake aside by Agner Fog's tables,
// which is what makes replacing an immediate with a copy free. And SUB r, r
// is recognized as a
// zeroing idiom independent of its input everywhere except the low-power
// line, so the rewrite to XOR buys nothing on a big core.
//
// GENERIC is the default and assumes every penalty applies at once, which is
// the conservative reading: it reports the rewrites that are safe everywhere
// and withholds the ones that are only sometimes worth it.
enum x86lint_target {
    X86LINT_TARGET_GENERIC = 0,
    X86LINT_TARGET_SANDYBRIDGE,   // Sandy Bridge, Ivy Bridge, Haswell, Broadwell
    X86LINT_TARGET_SKYLAKE,       // Skylake, Cascade Lake
    X86LINT_TARGET_ICELAKE,       // Ice Lake, Tiger Lake
    X86LINT_TARGET_ZEN,           // Zen 1 through Zen 5
    X86LINT_TARGET_SILVERMONT,    // the low-power line
    // Sapphire, Emerald and Granite Rapids (Golden, Raptor and Redwood
    // Cove). Last so the values above keep their numbers.
    X86LINT_TARGET_SAPPHIRERAPIDS,
};

// What kind of thing a finding is, which decides whether it is reported at
// all. Most of x86lint's checks state a verified byte-level rewrite: the
// replacement is equivalent, the tool proved the conditions, and applying it
// is mechanical. Those are the default, and they are what makes the exit
// status meaningful for gating a compiler test suite.
//
// Two other kinds do not fit that description and, until now, were reported
// beside it as though they did.
//
// ADVISORY is a real improvement whose fix the tool cannot verify or cannot
// even see. The SETcc zero-extension's rewrite belongs upstream of the
// flag-setter, whose surroundings a peephole cannot prove safe; the
// length-changing prefix stall's clean fix is 32-bit operands, which needs
// upper-16 liveness this tool does not track. Both say as much in their own
// documentation. A build should not fail on advice the tool cannot check.
//
// SECURITY is not a rewrite at all. The IBT-bypassing NOTRACK call is a
// review item -- dropping the prefix without padding the target trades the
// bypass for a #CP fault -- so the reader is being asked to look, not to
// patch. So is the unprobed stack allocation, whose fix is a flag or a
// compiler. armlint keeps the same kind behind its own opt-in flag (-a pac).
//
// A correctness finding says the code is suspected wrong rather than long: a
// read of a flag the last writer left undefined, or (x86lint_unwind_check) a
// call made with the unwind table out of step. It is reported only in code
// a walk from a known entry reaches (x86lint_summary_set_entries), since the
// linear sweep also decodes data, and data decodes into that pattern.
//
// The bits are independent, so a caller can ask for any class without the
// others. Enabling a class makes its
// findings count like any other, exit status included: you asked for them.
enum x86lint_classes {
    X86LINT_CLASS_REWRITE = 1u << 0,   // the default; a verified rewrite
    X86LINT_CLASS_ADVISORY = 1u << 1,  // a fix the tool cannot verify
    X86LINT_CLASS_SECURITY = 1u << 2,  // a review item, not a rewrite
    X86LINT_CLASS_CORRECTNESS = 1u << 3,  // a suspected bug in the code
};

// The name accepted by the driver's -a, or NULL for an unknown class.
const char *x86lint_class_name(uint32_t klass);

// Parse a -a name into its bit; returns false for an unknown one. "all"
// yields every class.
bool x86lint_class_parse(const char *name, uint32_t *out);

// The name accepted by the driver's -t, or NULL for an unknown target.
const char *x86lint_target_name(enum x86lint_target target);

// Parse a -t name; returns false and leaves *out alone if it is not one.
bool x86lint_target_parse(const char *name, enum x86lint_target *out);

// A tally of how a binary's jumps fall against 32-byte boundaries, for
// auditing whether it was built with the JCC-erratum mitigation (the driver's
// -j). Opaque; NULL is accepted everywhere.
//
// Skylake-derived cores cannot cache a jump in the decoded-icache when the
// jump's bytes cross a 32-byte boundary or its last byte is the last byte of
// one. Fetch falls back to legacy decode, and the cost is per execution, so a
// hot loop pays it every iteration. The affected population is a list of
// models and steppings rather than a range -- V8 enumerates it in
// src/base/cpu/cpu-x86.cc, and it comes to Skylake through Comet Lake with
// Cascade Lake among them. Ice Lake and later do not have the erratum and no
// AMD core ever did.
//
// This is a verdict rather than a check because the fix is padding. Every
// other analysis here reads an instruction and says its bytes could have been
// better; here the bytes are fine and what is wrong is where they landed.
// Moving a jump off a boundary means inserting NOPs or prefixes *earlier*,
// which shifts everything after it, so the actionable advice is one build
// flag and not a rewrite: gas's -mbranches-within-32B-boundaries (that is,
// -malign-branch-boundary=32 -malign-branch=jcc+fused+jmp), LLVM's flag of
// the same name, Go's assembler (padJump in
// src/cmd/internal/obj/x86/asm6.go, on for compiler output and off for
// hand-written assembly), V8's Assembler::AlignForJCCErratum. So the report
// is one verdict for the whole binary, not a finding per site -- which is
// also the only honest shape, since 10-13% of the jumps in an unmitigated
// binary touch a boundary and no one of them is individually at fault.
//
// What makes the verdict sound without a calibrated threshold is that
// unmitigated code is exactly uniform with respect to the boundary. A jump of
// length L occupies [s, s+L-1] and touches a boundary precisely when
// s mod 32 >= 32 - L, which is L of the 32 residues: it contributes L/32
// expected witnesses, and the expectation for a whole scan is therefore its
// jump bytes over 32 -- an arithmetic null hypothesis, not a fitted one.
// Measured against it on 2026-09-26: bash, glibc, libcrypto, ld.so and libxul
// all land within 5% of the expectation (10.7-12.9% of their Jcc and JMP), a
// gas-mitigated object reports 0 of 2,366, and /bin/go reports 92 of 165,353
// against an expected 16,582, because Go pads what its compiler emits and not
// what its runtime hand-writes.
//
// The evidence is asymmetric, and the verdicts below are shaped accordingly:
// a single witness proves the mitigation did not cover the code that holds
// it, while the absence of witnesses means nothing until enough jumps have
// been examined for chance to have produced one.
typedef struct x86lint_jcc x86lint_jcc;

// What kind of transfer a tally counts. The verdict rests on COND and UNCOND
// alone: those are what every mitigation pads and their count is unambiguous.
// CALL and RET are padded by Go's assembler and not by gas, and which
// compare+Jcc pairs actually macro-fuse depends on the core and on operand
// shape -- an approximate predicate must not be allowed to manufacture a
// witness. Both are reported beside the verdict and neither decides it.
enum x86lint_jcc_kind {
    X86LINT_JCC_COND,     // Jcc -- XED's COND_BR, which also holds the LOOPs
                          // and JRCXZ that compilers do not emit
    X86LINT_JCC_UNCOND,   // JMP, direct or indirect
    X86LINT_JCC_CALL,     // CALL, direct or indirect
    X86LINT_JCC_RET,      // RET
    // A macro-fusible compare immediately followed by a Jcc, measured as one
    // unit because the pair can straddle a boundary when neither instruction
    // does. Its Jcc is also counted under X86LINT_JCC_COND.
    X86LINT_JCC_FUSED,
};

#define X86LINT_JCC_KINDS (X86LINT_JCC_FUSED + 1)

enum x86lint_jcc_verdict {
    // No jumps, or too few for the absence of witnesses to mean anything.
    X86LINT_JCC_UNKNOWN,
    X86LINT_JCC_MITIGATED,  // no witness, over a scan large enough to expect one
    X86LINT_JCC_PARTIAL,    // witnesses, but far below what chance predicts:
                            // some of the code was padded and some was not,
                            // which is what a mixed link looks like -- and
                            // what Go's own binaries look like
    X86LINT_JCC_ABSENT,     // witnesses at the rate chance predicts
};

x86lint_jcc *x86lint_jcc_create(void);
void x86lint_jcc_destroy(x86lint_jcc *jcc);

// Linear-sweep decode of `len` bytes, tallying every transfer by kind and by
// whether it touches a 32-byte boundary. An undecodable byte is skipped and
// the sweep resyncs, tallied like the lint scan's skipped count.
//
// `vaddr` must be the address inst[0] will hold when it runs, since the
// boundaries are absolute: a linked executable's sh_addr (a PIE's load bias
// is page-aligned, so it cannot change any address mod 32), or the real
// address a JIT reported for its code. An ordinary relocatable object's
// section satisfies this only if the section is at least 32-byte aligned,
// which gas raises .text to precisely so that the padding it just inserted
// survives the link; below that the linker may place the section at 16 mod 32
// and half the analysis is wrong. Deciding that is the caller's job.
void x86lint_jcc_scan(x86lint_jcc *jcc, const uint8_t *inst, size_t len,
                      uint64_t vaddr);

// Print the audit: the scope, the witnesses against the expectation, the
// verdict, and the classes that do not decide it. Returns what
// x86lint_jcc_findings would.
int x86lint_jcc_print(const x86lint_jcc *jcc, enum x86lint_target target,
                      bool verbose);

// The findings this audit contributes: 1 when the mitigation is missing and
// `target` is a core that has the erratum, 0 otherwise. The erratum is one
// named group of cores, which makes this the only place a -t value decides
// whether something is a finding at all rather than which rewrite is worth
// making -- -t skylake is what turns the audit into something a build can fail
// on. Every other target leaves it informational, the conservative GENERIC
// default included: GENERIC assumes every penalty applies, and applied here
// that would fail every binary on a system that may never run on an affected
// core.
int x86lint_jcc_findings(const x86lint_jcc *jcc, enum x86lint_target target);

enum x86lint_jcc_verdict x86lint_jcc_verdict(const x86lint_jcc *jcc);

size_t x86lint_jcc_count(const x86lint_jcc *jcc, enum x86lint_jcc_kind kind);
size_t x86lint_jcc_touching(const x86lint_jcc *jcc,
                            enum x86lint_jcc_kind kind);
size_t x86lint_jcc_instructions(const x86lint_jcc *jcc);
size_t x86lint_jcc_skipped(const x86lint_jcc *jcc);

// Witnesses expected in the verdict's scope if the code were laid out with no
// regard to the boundary: the scope's jump bytes over 32 (see above), scaled
// by 100 so the caller needs no floating point.
uint64_t x86lint_jcc_expected_centi(const x86lint_jcc *jcc);

// A tally of how a binary's returns and indirect branches leave, for auditing
// whether it was built to route them through the Spectre-v2 and Retbleed
// thunks (the driver's -s). Opaque; NULL is accepted everywhere.
//
// A retpoline replaces an indirect branch with a call to a thunk that returns
// to the intended target, so the branch predictor never sees an indirect
// transfer to mistrain. A return thunk does the same for RET, which is what
// Retbleed and SRSO attack. Both are whole-build decisions --
// -mindirect-branch=thunk[-extern] and -mfunction-return=thunk[-extern] in
// GCC, -mretpoline in clang -- and both are verdicts here for the same
// reasons the JCC audit is: the transformation is not an encoding a peephole
// could suggest, no single unrouted return is at fault, and reported per site
// it would be one finding per return in the binary.
//
// The signal is as close to binary as this tool gets, and it is positive on
// both sides rather than inferred from absence. A routed build names the thunk
// -- in its relocations while it is still an object, in its symbol table once
// linked -- and contains none of the instruction the thunk replaces. Measured
// on Fedora's own kernel: amt.ko has **zero** RET in 150 functions, every exit
// a relocated `jmp __x86_return_thunk`, where /bin/bash has 3,032 RET and
// names no thunk at all.
//
// So the two errors are not alike here either, and the verdicts say so. A
// bare RET in an image that names a return thunk is a hole in a mitigation
// the build asked for -- hand-written assembly the conversion missed is
// exactly how that happens -- and is the only thing this audit reports as a
// finding. A binary that names no thunk never opted in, and saying so is
// describing a build rather than judging one: userspace does not use these,
// and there is no -t value that would change that, because what decides is
// what the binary *is* and not which CPU runs it.
typedef struct x86lint_thunk x86lint_thunk;

// Which transfer a tally counts, and whether it goes through a thunk.
enum x86lint_thunk_kind {
    X86LINT_THUNK_RET_BARE,         // a RET instruction
    X86LINT_THUNK_RET_ROUTED,       // a branch relocated against a return thunk
    X86LINT_THUNK_INDIRECT_BARE,    // an indirect CALL or JMP
    X86LINT_THUNK_INDIRECT_ROUTED,  // a branch relocated against an indirect thunk
    X86LINT_THUNK_INDIRECT_PARAVIRT, // an indirect CALL or JMP through pv_ops
};

#define X86LINT_THUNK_KINDS (X86LINT_THUNK_INDIRECT_PARAVIRT + 1)

// Values of the per-byte map x86lint_thunk_scan takes, as bit flags.
enum x86lint_thunk_mark {
    // Inside a thunk's own code.
    X86LINT_THUNK_MARK_BODY = 1u << 0,
    // A field a relocation fills from the kernel's paravirt call table,
    // pv_ops. An indirect branch through it -- `call *pv_ops+N(%rip)` -- is
    // not left for the predictor: the kernel's boot-time patching (paravirt
    // alternatives, apply_paravirt before 6.8) rewrites every such site into
    // a direct call to the entry, and the source annotates each one
    // ANNOTATE_RETPOLINE_SAFE for objtool. Counted apart, and never a hole.
    X86LINT_THUNK_MARK_PARAVIRT = 1u << 1,
};

// The two independent halves: a build can route its indirect branches and not
// its returns, which is what -mindirect-branch=thunk alone produces.
enum x86lint_thunk_axis {
    X86LINT_THUNK_RETURNS,
    X86LINT_THUNK_INDIRECT,
};

enum x86lint_thunk_verdict {
    X86LINT_THUNK_NONE,     // no transfer of the kind: nothing to judge
    X86LINT_THUNK_ROUTED,   // the image names a thunk and no bare transfer is left
    X86LINT_THUNK_PARTIAL,  // it names one and bare transfers remain: a hole
    X86LINT_THUNK_BARE,     // it names none; this build did not opt in
};

x86lint_thunk *x86lint_thunk_create(void);
void x86lint_thunk_destroy(x86lint_thunk *thunk);

// Linear-sweep decode of `len` bytes, counting the RETs and the indirect
// CALLs and JMPs -- the instructions a routed build does not contain. An
// undecodable byte is skipped and the sweep resyncs.
//
// `marks`, when non-NULL, is one byte per byte of `inst` holding
// enum x86lint_thunk_mark flags. Instructions starting on a BODY byte are
// decoded but not counted. That exclusion is not a refinement, it is required
// for the audit to mean anything: a thunk necessarily contains the
// instruction it exists to replace -- a retpoline ends in `jmp *%rax`, and a
// return trampoline in a RET -- so an image that defines its thunks rather
// than importing them would otherwise always report a hole, and the one it
// reported would be the mitigation itself. An indirect branch with a
// PARAVIRT byte anywhere in its encoding counts as INDIRECT_PARAVIRT rather
// than INDIRECT_BARE. Only the container can say where either is.
void x86lint_thunk_scan(x86lint_thunk *thunk, const uint8_t *inst, size_t len,
                        const uint8_t *marks);

// The evidence the bytes cannot carry, since a thunk is named rather than
// spelled: how many branches a relocation routes to each family, and whether
// the image names a thunk of each at all. The counts are exact only while the
// object is relocatable; a linked image has resolved them into ordinary
// direct branches, and the presence flags carry the verdict there.
void x86lint_thunk_set_evidence(x86lint_thunk *thunk, size_t routed_returns,
                                size_t routed_indirects, bool returns_named,
                                bool indirects_named);

// Print the audit: each axis's counts, its verdict, and what the verdict
// rests on. Returns what x86lint_thunk_findings would.
int x86lint_thunk_print(const x86lint_thunk *thunk, bool verbose);

// 1 when either axis is PARTIAL -- a mitigation the build asked for with a
// hole left in it -- and 0 otherwise. A BARE verdict is never a finding: see
// the block comment above.
int x86lint_thunk_findings(const x86lint_thunk *thunk);

enum x86lint_thunk_verdict x86lint_thunk_verdict(const x86lint_thunk *thunk,
                                                 enum x86lint_thunk_axis axis);

size_t x86lint_thunk_count(const x86lint_thunk *thunk,
                           enum x86lint_thunk_kind kind);
size_t x86lint_thunk_instructions(const x86lint_thunk *thunk);

// Every direct CALL and JMP, and every CALL or JMP through a RIP-relative
// memory slot, reported with the address it reaches: the branch target, or
// the slot's address for the memory forms. For a driver resolving calls to
// the functions they land on -- through a PLT entry, a GOT slot under
// -fno-plt, or directly -- which is a question about the container the
// library cannot answer itself. `vaddr` is inst[0]'s address. Conditional
// jumps are not reported: no compiler reaches a call target with one.
// Returns the instructions decoded; an undecodable byte is skipped.
enum x86lint_branch_kind {
    X86LINT_BRANCH_CALL,        // call rel32
    X86LINT_BRANCH_JMP,         // jmp rel8/rel32: a tail call, or local
    X86LINT_BRANCH_CALL_MEM,    // call [rip+disp]: target is the slot
    X86LINT_BRANCH_JMP_MEM,     // jmp [rip+disp]: a PLT entry's own jump
};

typedef void (*x86lint_branch_fn)(void *ctx, enum x86lint_branch_kind kind,
                                  uint64_t site, uint64_t target);

size_t x86lint_branches_scan(const uint8_t *inst, size_t len, uint64_t vaddr,
                             x86lint_branch_fn fn, void *ctx);

// A per-function tally of the build properties a function's own code reveals
// (the driver's -p). Opaque; NULL is accepted everywhere.
//
// The other audits here describe a whole image from a sweep of its bytes.
// These properties are per function and only meaningful as a *fraction* of
// them, which makes the function table part of the measurement rather than
// an optimization: a binary with no table at all has no denominator and gets
// no verdict. That is the one contract this shares with nothing else in the
// tool. The driver takes the table from .symtab (or the MiniDebugInfo one
// with .dynsym), else from the FDEs of .eh_frame, else from the exports of
// .dynsym.
//
// It is informational and never sets the exit status. Coverage here is a
// policy choice rather than a defect at any level -- partial stack-protector
// coverage is precisely what -fstack-protector-strong means -- so unlike the
// thunk audit there is no incomplete-opt-in to report. The value is that
// nothing else answers the question: checksec and hardening-check read the
// symbol table and say whether __stack_chk_fail is *present*, where counting
// the functions that actually load the guard separates none from some from
// every one, which is what distinguishes the three flag settings.
typedef struct x86lint_build x86lint_build;

enum x86lint_build_prop {
    // The function reads the stack-guard slot, %fs:0x28 -- the glibc x86-64
    // TLS layout's tcbhead_t.stack_guard, which is what -fstack-protector
    // and its variants compile to. Another libc placing the guard elsewhere
    // would not be recognized; that is measured against glibc, musl and the
    // rest being unverified here. Or it reads the kernel's per-CPU guard
    // through %gs, which only a relocation identifies: see
    // x86lint_build_scan_function_guard.
    X86LINT_BUILD_CANARY,
    // The function establishes a frame pointer: a `push rbp` followed by
    // `mov rbp, rsp`, near enough its entry to be the prologue. Both halves
    // are required -- 1,031 of bash's functions start with `push rbp` and
    // only 753 follow it with the `mov`, the rest using rbp as an ordinary
    // callee-saved register -- and "near enough" is four instructions rather
    // than zero, because a prologue can be preceded by things that do not
    // touch rbp: a CET `endbr64`, or Go's stack-growth check, which is two or
    // three instructions and moved /bin/go's measured share from 4.8% to
    // 84.0% once allowed for. The two need not be adjacent: GCC schedules
    // other work between them in a third of its frames, and requiring the
    // pair read bash's share as 48.8% where it is 67.8%. What comes between
    // may not write RSP or RBP, or branch.
    //
    // A frame-pointer build never reaches every function, since a leaf that
    // needs no frame does not get one even under -fno-omit-frame-pointer, so
    // this property's useful reading is a nonzero share against a zero one:
    // Fedora's GCC builds report 50-72% and /bin/go 83% where an ordinary -O2
    // object reports none at all.
    X86LINT_BUILD_FRAME_PTR,
    // The function opens with ENDBR64, the landing pad indirect branch
    // tracking needs: -fcf-protection=branch, or the kernel's X86_KERNEL_IBT.
    // A build with it pads every function that can be reached indirectly,
    // which is not every function -- GCC leaves a static one whose address
    // is never taken bare -- so, like frame pointers, the reading is some
    // against none. Fedora's kvm.ko pads its functions; Ubuntu's, built
    // without kernel IBT, pads none. -e checks the indirect-branch targets
    // themselves; this is the share of the functions.
    X86LINT_BUILD_ENDBR,
    // The function zeroes a call-clobbered register no return value uses --
    // RCX, RSI, RDI, R8-R11 -- immediately before returning, which is what
    // -fzero-call-used-regs=used-gpr (the kernel's ZERO_CALL_USED_REGS) does
    // and no other code generation has reason to: the register is dead. A
    // return is RET, or in a relocatable object a jump relocated against a
    // return thunk, which is how a kernel built with them returns (the
    // driver marks those relocations: X86LINT_BUILD_MARK_RETURN). Ubuntu
    // 26.10's modules zero in 309,272 of their 735,633 functions, Fedora
    // 45's in none of 617,235; in turn no Ubuntu module function opens with
    // ENDBR64. Hand-written crypto clearing secrets is the other code that
    // zeroes.
    X86LINT_BUILD_ZERO_REGS,
};

#define X86LINT_BUILD_PROPS (X86LINT_BUILD_ZERO_REGS + 1)

// The flags of the per-byte map x86lint_build_scan_function_guard takes:
// what a relocation starting at that byte is against.
enum x86lint_build_mark {
    X86LINT_BUILD_MARK_GUARD = 1u << 0,     // the kernel's stack guard
    X86LINT_BUILD_MARK_RETURN = 1u << 1,    // a return thunk
};

enum x86lint_build_verdict {
    X86LINT_BUILD_UNKNOWN,   // no function symbols: no denominator
    X86LINT_BUILD_ABSENT,    // no function has it
    X86LINT_BUILD_PARTIAL,   // some do
    X86LINT_BUILD_ALL,       // every one does
    // None of the examined functions has it, but the image proves it is in
    // use -- __stack_chk_fail is named, and only protected code calls it --
    // so the property lives in code the symbol table does not list. The
    // .dynsym sample of a stripped library is where this happens: exports
    // that are thin wrappers, protection in the internals behind them.
    X86LINT_BUILD_ELSEWHERE,
};

x86lint_build *x86lint_build_create(void);
void x86lint_build_destroy(x86lint_build *build);

// Examine one function's bytes -- inst[0] being its entry -- and tally the
// properties its code shows. Called once per function symbol, so the counts
// and the function total move together and the fraction means what it says.
// An undecodable byte is skipped and the sweep resyncs.
void x86lint_build_scan_function(x86lint_build *build, const uint8_t *inst,
                                 size_t len);

// The same, with a map of what is relocated in: guard[i] holds enum
// x86lint_build_mark flags for a relocation beginning at inst[i] --
// X86LINT_BUILD_MARK_GUARD where it is against __stack_chk_guard (or the
// kernel modules' __ref_stack_chk_guard), X86LINT_BUILD_MARK_RETURN where
// it is against a return thunk -- and NULL means none.
// The kernel reads its guard as `%gs:sym(%rip)`, a per-CPU access whose
// displacement the linker fills in, so in a module the relocation is the only
// thing telling the guard from any other per-CPU variable. An instruction
// that reads memory through %gs, without writing it, and holds a marked field
// reads the guard. Such a read is evidence of protection on its own, with or
// without __stack_chk_fail named: only the boot code sets the guard, and it
// writes it. Fedora's kvm.ko read 0 protected functions without the map.
// Returns the instructions decoded, so a caller can weigh its own per-function
// classes (the driver's languages) by them.
size_t x86lint_build_scan_function_guard(x86lint_build *build,
                                         const uint8_t *inst, size_t len,
                                         const uint8_t *guard);

// Which compiler family a function's code looks like, from two habits that
// differ between GCC and LLVM (clang, rustc) and survive stripping, which
// .comment does not on Fedora. The stack-protector check is decisive: GCC
// compares with `sub reg, fs:[0x28]` (`xor` before GCC 4.8), LLVM reloads the
// guard and compares registers, at -O2 and -Os alike. Without a canary, GCC
// adds or subtracts 1 where LLVM emits INC or DEC -- libLLVM has 106,862
// INC r32 to 152 ADD 1, a GCC-built bash the converse -- but GCC emits INC
// too in code it optimizes for size (-Os, __attribute__((cold)), the .cold
// half of a PGO split), so INC/DEC alone is a class of its own and not an
// LLVM verdict. A statistic over the functions, never a claim about the
// binary: a mixed-language library is meant to come out mixed.
enum x86lint_build_fingerprint {
    X86LINT_FP_GCC,         // SUB-checked canary, or ADD/SUB 1 and no INC/DEC
    X86LINT_FP_LLVM,        // canary reloaded for the check
    X86LINT_FP_INCDEC,      // INC/DEC and no ADD/SUB 1: LLVM, Go, GCC for
                            // size, or hand-written assembly
    X86LINT_FP_MIXED,       // ADD/SUB 1 and INC/DEC, no canary to decide
    X86LINT_FP_NONE,        // none of the habits
};

#define X86LINT_FP_CLASSES (X86LINT_FP_NONE + 1)

size_t x86lint_build_fingerprint_functions(const x86lint_build *build,
                                           enum x86lint_build_fingerprint fp);
size_t x86lint_build_fingerprint_instructions(
    const x86lint_build *build, enum x86lint_build_fingerprint fp);
size_t x86lint_build_instructions(const x86lint_build *build);

// Stack-clash protection (-fstack-clash-protection), measured over the
// functions it concerns: those allocating more than a page of stack at once.
// A protected build allocates a page at a time and touches each page as it
// goes -- `sub rsp, 4096` and then `or qword [rsp], 0` (GCC) or `mov qword
// [rsp], 0` (LLVM) -- so a function holding that pair probes, and one that
// moves RSP down by more than a page in one SUB with no probe does not.
// Functions with smaller frames are in neither count: no guard page can be
// jumped by them.
size_t x86lint_build_stack_probed(const x86lint_build *build);

// The same, with the function's address, which the alignment rows need:
// how its entry and its loop heads -- the targets of its backward branches --
// sit against 16-, 32- and 64-byte boundaries, set against the 1-in-16,
// 1-in-32 and 1-in-64 chance of a layout that ignores them. Measured: GCC's
// bash and glibc put 22.3% and 26.8% of their loop heads on 16 bytes
// (-falign-loops, with a skip limit), Fedora's libLLVM 6.5% -- chance --
// a local clang 20 libxul 31.7%, and Go 52.2%, aligning every function to
// 32.
// X86LINT_BUILD_NO_VADDR leaves both rows unmeasured for the function.
#define X86LINT_BUILD_NO_VADDR UINT64_MAX
size_t x86lint_build_scan_function_at(x86lint_build *build,
                                      const uint8_t *inst, size_t len,
                                      uint64_t vaddr, const uint8_t *guard);

// Functions whose entry the alignment rows measured, and of them how many
// sit on a 2^log2 boundary (log2 = 4, 5, 6); loop heads likewise, at 16.
size_t x86lint_build_aligned_functions(const x86lint_build *build);
size_t x86lint_build_function_alignment(const x86lint_build *build,
                                        int log2);
size_t x86lint_build_loop_heads(const x86lint_build *build);
size_t x86lint_build_loop_heads_aligned(const x86lint_build *build);

// The far half of a hot/cold split -- GCC's `foo.cold`, a PGO build's
// unlikely code moved out of line -- is not a function: it is entered by a
// jump from inside its parent's frame, so it has no entry to carry ENDBR64,
// no prologue to keep a frame pointer and no frame to protect. Counted as one
// it lowers every share above (Fedora's libxul has 34,247). The driver finds
// them by name (`.cold`) or, stripped, by an FDE whose CFA does not start at
// rsp+8, and scans them here: their fingerprint is tallied apart -- GCC
// compiles cold code for size, with INC -- and nothing else is.
size_t x86lint_build_scan_cold_fragment(x86lint_build *build,
                                        const uint8_t *inst, size_t len,
                                        const uint8_t *guard);
// The same, with the fragment's address, for the branch callback below; a
// fragment's address is never measured for alignment.
size_t x86lint_build_scan_cold_fragment_at(x86lint_build *build,
                                           const uint8_t *inst, size_t len,
                                           uint64_t vaddr,
                                           const uint8_t *guard);
size_t x86lint_build_fragments(const x86lint_build *build);
size_t x86lint_build_fragment_instructions(const x86lint_build *build);
size_t x86lint_build_fingerprint_fragments(const x86lint_build *build,
                                           enum x86lint_build_fingerprint fp);

// Declare that the image follows Go's register ABI, which returns values in
// RCX, RDI, RSI and R8-R11 as well as RAX and RBX: there a register zeroed
// before RET is a result of 0, not a dead register, so the zeroed-registers
// row is not measured (its verdict reads unknown). /usr/lib/golang/bin/go
// otherwise reads 44 functions zeroing. The driver recognizes Go by its
// .note.go.buildid or .gopclntab section.
void x86lint_build_set_go_abi(x86lint_build *build, bool go_abi);

// Report each call and jmp the scans decode to `fn`, exactly as
// x86lint_branches_scan would, so a driver resolving call targets need not
// decode the code a second time: that pass took -p on Fedora's libxul from
// 16.6 s to 29.3 s.
// Only the scans given an address report -- x86lint_build_scan_function_at
// and x86lint_build_scan_cold_fragment_at with a vaddr other than
// X86LINT_BUILD_NO_VADDR -- and sites and targets are relative to that
// address. The scans cover only the ranges they are given, so bytes outside
// every function are the caller's to sweep. NULL stops the reports.
void x86lint_build_set_branch_fn(x86lint_build *build, x86lint_branch_fn fn,
                                 void *ctx);
size_t x86lint_build_stack_unprobed(const x86lint_build *build);

// Corroboration from the container: whether the image names
// __stack_chk_fail, which a protected function calls when the guard does not
// match. Printed beside the coverage, and consulted where the coverage alone
// would mislead, at both ends of the scale: functions reading the guard with
// no handler named are a libc setting the guard up, not code protected by it
// (ABSENT), and a handler named with no examined function reading the guard
// means the protected functions are outside the sample (ELSEWHERE), not that
// there are none. In between, the two signals differ by a handful per binary
// and the report shows both instead of picking one.
void x86lint_build_set_evidence(x86lint_build *build, bool chk_fail_named);

// Print the audit. No return value: this mode never sets the exit status.
void x86lint_build_print(const x86lint_build *build, bool verbose);

enum x86lint_build_verdict x86lint_build_verdict(const x86lint_build *build,
                                                 enum x86lint_build_prop prop);

size_t x86lint_build_functions(const x86lint_build *build);
size_t x86lint_build_count(const x86lint_build *build,
                           enum x86lint_build_prop prop);

// How many instructions the copy folds -- missing APX NDD and MOV+ADD
// foldable to LEA, which divide the same pairs by flag liveness -- may
// examine, counting the copy and its consumer: 2 matches only adjacent
// pairs, 3 sees through one independent instruction between them, and so
// on. Overridable at build time (-DAPX_NDD_WINDOW=16) to measure other
// widths; soundness never depends on the value -- every instruction looked
// through must prove independence (see apx_ndd_gap_independent in
// x86lint.c) -- and neither, measurably, does scan time. The default of 8
// is the measured knee: one gap captures about half of the non-adjacent
// population, window 8 nearly all of it (96-99% of the window-16 ceiling
// on bash/git/glibc/libcrypto), and consumers further out essentially do
// not occur. Lives here rather than in x86lint.c so the tests can size
// their window fixtures' expectations to the build's value.
#ifndef APX_NDD_WINDOW
#define APX_NDD_WINDOW 8
#endif

// return number of failed checks. An undecodable byte is not fatal: linear
// sweep skips it and resyncs (executable sections routinely embed data).
// Skipped bytes are only tallied into the summary, never printed -- a stripped
// binary with data in its code section can skip hundreds of thousands of
// bytes. In verbose mode each finding is printed as a one-line summary
// followed by its offending encoding; otherwise nothing is printed per finding
// (the caller's summary is the whole report). vaddr is the address of
// inst[0], added to finding offsets when attributing them against the
// summary's installed function table (pass 0 when addresses do not
// matter). If summary is non-NULL, every finding is tallied into it by
// type and function and the decoded-instruction and skipped-byte counts
// are accumulated. extensions is a bitwise OR of
// enum x86lint_extensions values; 0 restricts the scan to baseline x86-64
// checks. target names the microarchitecture being tuned for, which decides
// the rewrites whose worth is per-core rather than universal;
// X86LINT_TARGET_GENERIC assumes every documented penalty applies. classes
// is a bitwise OR of enum x86lint_classes values saying which kinds of
// finding to report; X86LINT_CLASS_REWRITE alone is the verified-rewrite
// scan. If on_finding is non-NULL it is invoked once per finding with ctx
// as its first argument; it is independent of both summary and verbose, so a
// consumer wanting only the per-finding stream passes NULL for the summary
// and false for verbose.
int check_instructions(const uint8_t *inst, size_t len, uint64_t vaddr,
                       bool verbose, x86lint_summary *summary,
                       uint32_t extensions, enum x86lint_target target,
                       uint32_t classes, x86lint_finding_fn on_finding,
                       void *ctx);

// One row of a function's unwind table: from `pc` until the next row's, the
// canonical frame address is RSP plus `offset` (X86LINT_CFA_RSP), RBP plus
// `offset` (X86LINT_CFA_RBP), or something this tool does not follow --
// another register, a DWARF expression -- for X86LINT_CFA_OTHER. `saved` has
// bit r set where the table accounts for DWARF register r (0 to 15): a rule
// says where the caller's value is, or that it has none, or that the
// register now holds another's.
enum x86lint_cfa_base {
    X86LINT_CFA_RSP = 0,
    X86LINT_CFA_OTHER = 1,
    X86LINT_CFA_RBP = 2,
};

typedef struct {
    uint64_t pc;
    int64_t offset;
    uint8_t base;       // enum x86lint_cfa_base
    uint16_t saved;
} x86lint_cfa_row;

// Compare one function's unwind table with its code: the correctness class's
// "unwind info mismatch". `inst`, `len` and `vaddr` are the section, as for
// check_instructions; the function is the `flen` bytes at offset `start`, and
// `rows` its table, sorted by pc with the first row at the function's start.
// Reported are a CALL made with the CFA out of step with RSP or RBP, and a
// CALL made after a callee-saved register was overwritten under a row whose
// `saved` does not account for it.
// Findings are tallied into `summary`, printed under `verbose` and handed to
// `on_finding` exactly as check_instructions does. Returns their number.
int x86lint_unwind_check(const uint8_t *inst, size_t len, uint64_t vaddr,
                         size_t start, size_t flen,
                         const x86lint_cfa_row *rows, size_t nrows,
                         bool verbose, x86lint_summary *summary,
                         x86lint_finding_fn on_finding, void *ctx);

// Audit this file's own instruction model against XED's records, by walking
// every node of XED's static instruction table. Returns the number of
// disagreements; zero means the model agrees with the decoder everywhere it
// makes a claim. *iforms, when non-NULL, receives the number of iforms the
// walk examined, so a caller can tell "nothing disagreed" from "nothing was
// looked at". Prints one line per disagreement when verbose, and nothing
// otherwise.
//
// Every check here proves a register or a flag dead, and the proofs rest on
// claims about what instructions do -- reg_kill_iclass's list of
// unconditional full-register writers, and the flag silence that half the
// multi-instruction rewrites are gated on. Those claims were read out of the
// SDM by hand and written into a switch, and XED holds the same facts in its
// own operand and flag records, so the two can be compared. This is
// armlint's `ARMLINT_LIVENESS_SWEEP=1` differential in the form x86 admits:
// there is no enumerable encoding space to sweep, but there is a table of
// every iform XED knows, and it is the decoder the findings are built on
// rather than a second opinion -- a disagreement means a check is reasoning
// about an instruction the decoder in the same process describes differently.
//
// Fast enough to run unconditionally (XED's table is ten thousand nodes, not
// 2^32), so it is a `make check` layer rather than an opt-in sweep, and it
// runs against whatever XED the caller linked rather than the one it was
// written against.
size_t x86lint_model_check(bool verbose, size_t *iforms);

// A zero-extension audit: values whose readers disagree about their width.
//
// A 32-bit write zero-extends into bits 63:32, so a 32-bit reader and a
// 64-bit reader of its result see the same number. A 64-bit write does not
// promise that: if the producer meant an i32 and left garbage above it -- a
// CVTTSD2SI with a 64-bit destination truncating a double, a 64-bit ADD or
// LEA of two i32s, a 64-bit reload of a slot holding an i32 -- then a reader
// using the low half gets the i32 and a reader using the whole register as an
// address index gets something else. JIT instruction selectors elide
// zero-extensions on exactly that promise, and getting it wrong is a classic
// sandbox escape. The machine code does not say which width a value "is", so
// this audit infers it from the readers: a 64-bit definition read both as 32
// bits and as 64 bits is reported, ranked by what the 64-bit read does with
// it. "checked" is the bounds-check bypass: compared as 32 bits, so the check
// never saw the upper half, and then used whole as an address index. An
// index with some other 32-bit read comes next; a base is usually a pointer
// whose low half something compared, and other 64-bit arithmetic is usually
// deliberate.
//
// It is a heuristic with false positives, unlike the lint scan. Definitions
// flow through each function's control-flow graph as a linear sweep recovers
// it (direct branches and fall-through; an indirect-branch target starts
// unknown), through 64-bit register copies and RBP/RSP frame-slot spills and
// reloads, and meet at joins by "may": the phi of a zero-extended i32 and a
// 64-bit truncation is the shape selectors get wrong. A call forgets every
// register. Compiled C and C++ report widened induction variables (a 64-bit
// counter compared as the int it was declared), which the compiler proved
// safe; JIT code, which does not widen them, is where the audit is quiet
// enough to read, and a before/after diff of a code generator change is
// where it is most useful.
typedef struct x86lint_zext x86lint_zext;

enum x86lint_zext_kind {
    X86LINT_ZEXT_CHECKED,   // compared as 32 bits (a bounds check that misses
                            // the upper half) and used as a 64-bit index
    X86LINT_ZEXT_INDEX,     // read as 32 bits and as a 64-bit address index
    X86LINT_ZEXT_BASE,      // read as 32 bits and as a 64-bit address base
    X86LINT_ZEXT_ARITH,     // read as 32 bits and as another 64-bit operand
};

typedef struct {
    enum x86lint_zext_kind kind;
    uint64_t def_addr;
    uint64_t read32_addr;   // the first 32-bit read
    uint64_t wide_addr;     // the first 64-bit read of the kind
    xed_iclass_enum_t def_iclass;
    xed_iclass_enum_t read32_iclass;
    xed_iclass_enum_t wide_iclass;
    const char *func;       // the function holding the definition, or NULL
    uint64_t func_off;
} x86lint_zext_finding;

x86lint_zext *x86lint_zext_create(void);
void x86lint_zext_destroy(x86lint_zext *z);

// Install borrowed function ranges for the next scan: each function is
// analyzed as its own graph, and findings are named by the function they are
// in (the name is kept, so it must outlive the audit; the table need not).
// Give each section its own table: a JIT image reuses addresses.
void x86lint_zext_set_functions(x86lint_zext *z, const x86lint_func_range *funcs,
                                size_t count);

// Linear-sweep decode of `len` bytes at virtual address `vaddr`.
void x86lint_zext_scan(x86lint_zext *z, const uint8_t *inst, size_t len,
                       uint64_t vaddr);

size_t x86lint_zext_count(const x86lint_zext *z, enum x86lint_zext_kind kind);
size_t x86lint_zext_instructions(const x86lint_zext *z);
const x86lint_zext_finding *x86lint_zext_findings(const x86lint_zext *z,
                                                  size_t *count);

// Print the counts and the producers behind each kind; verbose lists every
// finding. Returns the checked findings, the ones that bear on the exit code.
int x86lint_zext_print(const x86lint_zext *z, bool verbose);

#endif
