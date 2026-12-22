/*
 * Microbenchmark kernels for tools/ubench.
 *
 * A kernel is one loop: KERNEL emits the function, its prologue, the loop
 * and a table entry in the ubench_kernels section, which ubench walks at
 * start-up. To add a benchmark, write a body macro and invoke KERNEL once
 * per variant; the variants of one group are timed interleaved in a random
 * order and reported as ratios to the group's first kernel, so put the
 * baseline (the code a compiler emits today) first.
 *
 *   KERNEL group, name, ops, flags, body[, args...]
 *
 * group, name  identifiers; the function is ub_<group>_<name>
 * ops          operations under test per loop iteration, the divisor for
 *              the reported cycles per operation
 * flags        UB_* bits from ubench.h: the ISA the body needs
 * body, args   the macro that expands to the loop body, and its arguments
 *
 * On entry to the body:
 *   rcx       a 64-byte-aligned buffer of at least 4 KB, readable
 *   rdx       64, for [rcx+rdx] forms
 *   rax       1
 *   rsi, r8-r12, rbx, rbp
 *             0, free for scalar chains (rbx, rbp and r12 are saved)
 *   xmm0-15   initialized from the buffer, as packed words or as small
 *             normal doubles, never denormals or NaNs
 *   rdi       the loop counter: the body must not touch it
 * Everything else is scratch. ubench runs a copy of every kernel with its
 * loop at each offset in a 64-byte line (-a), since where a loop's branch
 * falls decides how some cores fetch it, so the body must be
 * position-independent: no RIP-relative data and no calls out. Keep the
 * body free of loop-carried
 * dependencies the benchmark does not mean to measure, and long enough
 * (at least 32 operations) that the DEC/JNZ pair is noise.
 */
#include "ubench.h"

	.intel_syntax noprefix

.macro KERNEL group, name, ops, flags, body, args:vararg
	.pushsection .rodata.str1.1,"aMS",@progbits,1
.Lg_\group\()_\name:
	.asciz "\group"
.Ln_\group\()_\name:
	.asciz "\name"
	.popsection
	.pushsection ubench_kernels,"aw",@progbits
	.balign 8
	.quad .Lg_\group\()_\name, .Ln_\group\()_\name, ub_\group\()_\name
	.quad \ops, \flags, .Lend_\group\()_\name - ub_\group\()_\name
	.popsection

	.text
	.p2align 6
	.globl ub_\group\()_\name
	.type ub_\group\()_\name, @function
ub_\group\()_\name:
	push rbx
	push rbp
	push r12
	mov rcx, rsi
	/* Legacy SSE, which every x86-64 core has: the upper halves are clean
	 * on entry (every AVX kernel ends in VZEROUPPER), so this costs a
	 * VEX body nothing. */
	movdqu xmm0, [rsi+512]
	movdqu xmm1, [rsi+528]
	movdqu xmm2, [rsi+544]
	movdqu xmm3, [rsi+560]
	movdqu xmm4, [rsi+576]
	movdqu xmm5, [rsi+592]
	movdqu xmm6, [rsi+608]
	movdqu xmm7, [rsi+624]
	movdqu xmm8, [rsi+640]
	movdqu xmm9, [rsi+656]
	movdqu xmm10, [rsi+672]
	movdqu xmm11, [rsi+688]
	movdqu xmm12, [rsi+704]
	movdqu xmm13, [rsi+720]
	movdqu xmm14, [rsi+736]
	movdqu xmm15, [rsi+752]
	mov edx, 64
	mov eax, 1
	xor esi, esi
	xor r8d, r8d
	xor r9d, r9d
	xor r10d, r10d
	xor r11d, r11d
	xor r12d, r12d
	xor ebx, ebx
	xor ebp, ebp
	/* The loop starts a 64-byte line in every kernel, so variants differ
	 * only in their bodies' own layout. */
	.p2align 6
.Lloop_\group\()_\name:
	\body \args
	dec rdi
	jnz .Lloop_\group\()_\name
.if (\flags) & (UB_AVX | UB_AVX2 | UB_AVX512)
	vzeroupper
.endif
	pop r12
	pop rbp
	pop rbx
	ret
.Lend_\group\()_\name:
	.size ub_\group\()_\name, .-ub_\group\()_\name
.endm

/*
 * Calibration: 64 dependent register ADDs, one cycle each on every core
 * since the P6 (Pentium 4 aside). Register-register, so no renamer that
 * folds small immediates can shorten the chain.
 */
.macro cal_body
.rept 64
	add rax, rdx
.endr
.endm
KERNEL calibrate, add_chain, 64, UB_CAL, cal_body

/*
 * "load foldable into commuted vector op" (8b26a02):
 *
 *   split   vmovdqu xmm4, [rcx+rdx] ; vpmaddwd xmm4, xmm4, xmm7
 *   folded  vpmaddwd xmm4, xmm7, [rcx+rdx]
 *
 * The folded form is one instruction and four bytes shorter. Whether it is
 * one fused-domain uop depends on the core: Sandy Bridge through Skylake
 * (Coffee Lake included) un-laminate a micro-fused three-operand VEX op
 * with an indexed address at issue, so there it is two uops either way.
 * The groups separate that axis (_base against _index) from the bottleneck:
 *
 *   tp    the pair alone, every result independent: load ports against
 *         the multiplier ports, both of which the fold leaves unchanged
 *   alu   each pair with two independent scalar ADDs, so the loop is
 *         issue-bound and a uop saved at issue shows as time saved
 *   lat   a chain through the register source, whose latency the fold
 *         should not change
 */
.macro vf_split r, off, idx
	vmovdqu xmm\r, [rcx\idx+16*\off]
	vpmaddwd xmm\r, xmm\r, xmm7
.endm
.macro vf_folded r, off, idx
	vpmaddwd xmm\r, xmm7, [rcx\idx+16*\off]
.endm

/* The other source is xmm7, as in the V8 site: a register from xmm8 up in
 * the split form's r/m slot would cost it a three-byte VEX prefix (and a
 * "suboptimal VEX operand order" finding) the folded form does not pay.
 * Seven destinations, reused round-robin: each is written whole, so reuse
 * adds no dependency. */
.macro vf_tp form, idx=
.rept 4
	vf_\form 0, 0, \idx
	vf_\form 1, 1, \idx
	vf_\form 2, 2, \idx
	vf_\form 3, 3, \idx
	vf_\form 4, 4, \idx
	vf_\form 5, 5, \idx
	vf_\form 6, 6, \idx
	vf_\form 0, 7, \idx
.endr
.endm

/* Eight scalar chains, each advanced once per four pairs: eight cycles of
 * ADD latency per 32 pairs, well under any core's issue time for them. */
.macro vf_alu form, idx=
.rept 4
	vf_\form 0, 0, \idx
	add r8, rax
	add r9, rax
	vf_\form 1, 1, \idx
	add r10, rax
	add r11, rax
	vf_\form 2, 2, \idx
	add rsi, rax
	add rbx, rax
	vf_\form 3, 3, \idx
	add rbp, rax
	add r12, rax
	vf_\form 4, 4, \idx
	add r8, rax
	add r9, rax
	vf_\form 5, 5, \idx
	add r10, rax
	add r11, rax
	vf_\form 6, 6, \idx
	add rsi, rax
	add rbx, rax
	vf_\form 0, 7, \idx
	add rbp, rax
	add r12, rax
.endr
.endm

.macro vf_lat_split d
	vmovdqu xmm1, [rcx+16*\d]
	vpmaddwd xmm0, xmm1, xmm0
.endm
.macro vf_lat_folded d
	vpmaddwd xmm0, xmm0, [rcx+16*\d]
.endm
.macro vf_lat form
.rept 4
.irp d, 0, 1, 2, 3, 4, 5, 6, 7
	vf_lat_\form \d
.endr
.endr
.endm

KERNEL vexfold_tp_base, split, 32, UB_AVX, vf_tp, split
KERNEL vexfold_tp_base, folded, 32, UB_AVX, vf_tp, folded
KERNEL vexfold_tp_index, split, 32, UB_AVX, vf_tp, split, +rdx
KERNEL vexfold_tp_index, folded, 32, UB_AVX, vf_tp, folded, +rdx
KERNEL vexfold_alu_base, split, 32, UB_AVX, vf_alu, split
KERNEL vexfold_alu_base, folded, 32, UB_AVX, vf_alu, folded
KERNEL vexfold_alu_index, split, 32, UB_AVX, vf_alu, split, +rdx
KERNEL vexfold_alu_index, folded, 32, UB_AVX, vf_alu, folded, +rdx
KERNEL vexfold_lat, split, 32, UB_AVX, vf_lat, split
KERNEL vexfold_lat, folded, 32, UB_AVX, vf_lat, folded

/*
 * The same fold in the loop it came from: the hot loop of JetStream 3's
 * transformersjs-bert-wasm (wasm-function[7460]) as V8 emits it, eight
 * load-VPMADDWD pairs per iteration accumulated by VPADDD into two chains,
 * with V8's own loop control. One ubench iteration runs the inner loop 128
 * times over 16 KB of the buffer; ops counts inner iterations, so cycles
 * per op is cycles per inner iteration.
 *
 *   unfolded  as V8 emitted it before the fold
 *   folded    after it, every load folded into its VPMADDWD
 *   lea       folded, with the base+index sum hoisted into one LEA so the
 *             folded operands are not indexed (_idx group only)
 *
 * _idx addresses [r8+r9+d] as V8 does; _ptr bumps a pointer instead.
 */
.macro bert_unfolded idx
  .if \idx
    vmovdqu xmm4, [r8+r9+0x10]
    vmovdqu xmm5, [r8+r11]
  .else
    vmovdqu xmm4, [r9+0x10]
    vmovdqu xmm5, [r11]
  .endif
  vpshufd xmm6, xmm5, 0x00
  vpmaddwd xmm4, xmm4, xmm6
  vpaddd xmm2, xmm4, xmm2
  .if \idx
    vmovdqu xmm4, [r8+r9+0x30]
  .else
    vmovdqu xmm4, [r9+0x30]
  .endif
  vpshufd xmm7, xmm5, 0x55
  vpmaddwd xmm4, xmm4, xmm7
  vpaddd xmm2, xmm2, xmm4
  .if \idx
    vmovdqu xmm4, [r8+r9+0x50]
  .else
    vmovdqu xmm4, [r9+0x50]
  .endif
  vpshufd xmm8, xmm5, 0xaa
  vpmaddwd xmm4, xmm4, xmm8
  vpaddd xmm2, xmm2, xmm4
  .if \idx
    vmovdqu xmm4, [r8+r9+0x70]
  .else
    vmovdqu xmm4, [r9+0x70]
  .endif
  vpshufd xmm5, xmm5, 0xff
  vpmaddwd xmm4, xmm4, xmm5
  vpaddd xmm2, xmm2, xmm4
  .if \idx
    vmovdqu xmm4, [r8+r9]
    vpmaddwd xmm4, xmm4, xmm6
    vpaddd xmm3, xmm4, xmm3
    vmovdqu xmm4, [r8+r9+0x20]
    vpmaddwd xmm4, xmm4, xmm7
    vpaddd xmm3, xmm3, xmm4
    vmovdqu xmm4, [r8+r9+0x40]
    vpmaddwd xmm4, xmm4, xmm8
    vpaddd xmm3, xmm3, xmm4
    vmovdqu xmm4, [r8+r9+0x60]
    vpmaddwd xmm4, xmm4, xmm5
    vpaddd xmm3, xmm3, xmm4
  .else
    vmovdqu xmm4, [r9]
    vpmaddwd xmm4, xmm4, xmm6
    vpaddd xmm3, xmm4, xmm3
    vmovdqu xmm4, [r9+0x20]
    vpmaddwd xmm4, xmm4, xmm7
    vpaddd xmm3, xmm3, xmm4
    vmovdqu xmm4, [r9+0x40]
    vpmaddwd xmm4, xmm4, xmm8
    vpaddd xmm3, xmm3, xmm4
    vmovdqu xmm4, [r9+0x60]
    vpmaddwd xmm4, xmm4, xmm5
    vpaddd xmm3, xmm3, xmm4
  .endif
.endm

/* idx 2 is the LEA variant. */
.macro bert_folded idx
  .if \idx == 2
    lea r10, [r8+r9]
    vmovdqu xmm4, [r10+0x10]
    vmovdqu xmm5, [r8+r11]
  .elseif \idx
    vmovdqu xmm4, [r8+r9+0x10]
    vmovdqu xmm5, [r8+r11]
  .else
    vmovdqu xmm4, [r9+0x10]
    vmovdqu xmm5, [r11]
  .endif
  vpshufd xmm6, xmm5, 0x00
  vpmaddwd xmm4, xmm4, xmm6
  vpaddd xmm3, xmm4, xmm3
  vpshufd xmm4, xmm5, 0x55
  .if \idx == 2
    vpmaddwd xmm7, xmm4, [r10+0x30]
  .elseif \idx
    vpmaddwd xmm7, xmm4, [r8+r9+0x30]
  .else
    vpmaddwd xmm7, xmm4, [r9+0x30]
  .endif
  vpaddd xmm3, xmm3, xmm7
  vpshufd xmm7, xmm5, 0xaa
  .if \idx == 2
    vpmaddwd xmm8, xmm7, [r10+0x50]
  .elseif \idx
    vpmaddwd xmm8, xmm7, [r8+r9+0x50]
  .else
    vpmaddwd xmm8, xmm7, [r9+0x50]
  .endif
  vpaddd xmm3, xmm3, xmm8
  vpshufd xmm5, xmm5, 0xff
  .if \idx == 2
    vpmaddwd xmm8, xmm5, [r10+0x70]
  .elseif \idx
    vpmaddwd xmm8, xmm5, [r8+r9+0x70]
  .else
    vpmaddwd xmm8, xmm5, [r9+0x70]
  .endif
  vpaddd xmm3, xmm3, xmm8
  .if \idx == 2
    vpmaddwd xmm6, xmm6, [r10]
    vpaddd xmm2, xmm6, xmm2
    vpmaddwd xmm4, xmm4, [r10+0x20]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm7, [r10+0x40]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm5, [r10+0x60]
    vpaddd xmm2, xmm2, xmm4
  .elseif \idx
    vpmaddwd xmm6, xmm6, [r8+r9]
    vpaddd xmm2, xmm6, xmm2
    vpmaddwd xmm4, xmm4, [r8+r9+0x20]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm7, [r8+r9+0x40]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm5, [r8+r9+0x60]
    vpaddd xmm2, xmm2, xmm4
  .else
    vpmaddwd xmm6, xmm6, [r9]
    vpaddd xmm2, xmm6, xmm2
    vpmaddwd xmm4, xmm4, [r9+0x20]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm7, [r9+0x40]
    vpaddd xmm2, xmm2, xmm4
    vpmaddwd xmm4, xmm5, [r9+0x60]
    vpaddd xmm2, xmm2, xmm4
  .endif
.endm

/* One pass of the inner loop. Its top is 64-byte aligned relative to the
 * kernel, so ubench's offset sweep moves it with the rest. */
.macro bert form, idx
	mov r8, rcx
  .if \idx
	xor r9d, r9d
	mov r11d, 0x4000
  .else
	mov r9, r8
	lea r11, [r8+0x4000]
  .endif
	mov esi, 4*128+3
	jmp 2f
	.p2align 6
2:
	bert_\form \idx
  .if \idx
	add r9d, 0x80
	add r11d, 0x10
  .else
	add r9, 0x80
	add r11, 0x10
  .endif
	sub esi, 4
	cmp esi, 3
	jg 2b
.endm

KERNEL vexfold_bert_idx, unfolded, 128, UB_AVX, bert, unfolded, 1
KERNEL vexfold_bert_idx, folded, 128, UB_AVX, bert, folded, 1
KERNEL vexfold_bert_idx, lea, 128, UB_AVX, bert, folded, 2
KERNEL vexfold_bert_ptr, unfolded, 128, UB_AVX, bert, unfolded, 0
KERNEL vexfold_bert_ptr, folded, 128, UB_AVX, bert, folded, 0

/*
 * Per-core gates on -t (x86lint.c target_properties). Each group times the
 * premise of one property rather than a whole check, so the answer carries
 * to every check gated on it.
 *
 * lea3: "ADD foldable into LEA" under TARGET_SLOW_LEA3. A two-component
 * LEA and an ADD, against the three-component LEA the fold makes, as a
 * dependency chain through the base (_lat: the pair is two cycles, the slow
 * LEA three) and as independent copies (_tp: the slow LEA has one port).
 */
.macro lea3_lat form
.rept 32
  .ifc \form, pair
	lea rax, [rax+rdx*4]
	add rax, 8
  .else
	lea rax, [rax+rdx*4+8]
  .endif
.endr
.endm

.macro lea3_one form, d
  .ifc \form, pair
	lea \d, [rsi+rdx*4]
	add \d, 8
  .else
	lea \d, [rsi+rdx*4+8]
  .endif
.endm
.macro lea3_tp form
.rept 4
.irp d, r8, r9, r10, r11, rbx, rbp, r12, rax
	lea3_one \form, \d
.endr
.endr
.endm

KERNEL lea3_lat, pair, 32, 0, lea3_lat, pair
KERNEL lea3_lat, folded, 32, 0, lea3_lat, folded
KERNEL lea3_tp, pair, 32, 0, lea3_tp, pair
KERNEL lea3_tp, folded, 32, 0, lea3_tp, folded

/*
 * moveelim: "rematerialized constant" under TARGET_MOVE_ELIM, whose rewrite
 * puts a register copy where an immediate was. Whether MOV r, r costs a
 * cycle: an ADD chain with a copy spliced between each pair of ADDs, against
 * the same ADDs without it. A ratio of 1 is full elimination, 2 none.
 */
.macro moveelim form
.rept 16
  .ifc \form, none
	add rax, rdx
	add rax, rdx
  .else
    .ifc \form, mov64
	add rax, rdx
	mov rcx, rax
	add rcx, rdx
	mov rax, rcx
    .else
	add eax, edx
	mov ecx, eax
	add ecx, edx
	mov eax, ecx
    .endif
  .endif
.endr
.endm

KERNEL moveelim, none, 32, 0, moveelim, none
KERNEL moveelim, mov64, 32, 0, moveelim, mov64
KERNEL moveelim, mov32, 32, 0, moveelim, mov32

/*
 * ssemov: the register-to-register forms of "suboptimal SSE MOV opcode",
 * which shorten MOVDQA and MOVAPD to MOVAPS. Legacy SSE, as the findings
 * are. The integer case crosses from the integer to the FP domain where a
 * core separates them:
 *
 *   ssemov_int_lat  a PADDD chain through a copy, as in moveelim; "none"
 *                   drops the copies, to show what a copy costs at all
 *   ssemov_int_tp   each PADDD of four chains copied out, the copies off
 *                   the chains, so only their ports and issue slots count
 *   ssemov_fp_lat   the ADDPD chain through MOVAPD against MOVAPS, the
 *                   same domain either way
 */
.macro ssemov_int_lat form
.rept 16
	paddd xmm0, xmm1
  .ifnc \form, none
	\form xmm2, xmm0
	paddd xmm2, xmm1
	\form xmm0, xmm2
  .else
	paddd xmm0, xmm1
  .endif
.endr
.endm

.macro ssemov_int_tp form
.rept 8
	paddd xmm0, xmm15
	\form xmm4, xmm0
	paddd xmm1, xmm15
	\form xmm5, xmm1
	paddd xmm2, xmm15
	\form xmm6, xmm2
	paddd xmm3, xmm15
	\form xmm7, xmm3
.endr
.endm

.macro ssemov_fp_lat form
.rept 16
	addpd xmm0, xmm1
  .ifnc \form, none
	\form xmm2, xmm0
	addpd xmm2, xmm1
	\form xmm0, xmm2
  .else
	addpd xmm0, xmm1
  .endif
.endr
.endm

KERNEL ssemov_int_lat, movdqa, 32, 0, ssemov_int_lat, movdqa
KERNEL ssemov_int_lat, movaps, 32, 0, ssemov_int_lat, movaps
KERNEL ssemov_int_lat, none, 32, 0, ssemov_int_lat, none
KERNEL ssemov_int_tp, movdqa, 32, 0, ssemov_int_tp, movdqa
KERNEL ssemov_int_tp, movaps, 32, 0, ssemov_int_tp, movaps
KERNEL ssemov_fp_lat, movapd, 32, 0, ssemov_fp_lat, movapd
KERNEL ssemov_fp_lat, movaps, 32, 0, ssemov_fp_lat, movaps
KERNEL ssemov_fp_lat, none, 32, 0, ssemov_fp_lat, none

/*
 * cmovclamp: the Linux get_user() and mask_user_address() range clamp,
 * which pins a user pointer above the limit to the limit before the load:
 *
 *   cmova   cmp rax, rdx ; cmova rax, rdx    (what the kernel has)
 *   cmovb   cmp rdx, rax ; cmovb rax, rdx    (the same clamp, swapped)
 *
 * CMOVA and CMOVBE read CF and ZF, which Intel cores keep in separate
 * flag groups, and are two uops there by Agner Fog's tables; CMOVB reads
 * CF alone.
 *
 *   cmovclamp_lat  one chain through rax, as the address feeds the load
 *   cmovclamp_tp   eight independent clamps, so the uop count shows
 */
.macro cmovclamp_pair form, r
.ifc \form,cmova
	cmp \r, rdx
	cmova \r, rdx
.else
	cmp rdx, \r
	cmovb \r, rdx
.endif
.endm

.macro cmovclamp_lat form
.rept 32
	cmovclamp_pair \form, rax
.endr
.endm

.macro cmovclamp_tp form
.rept 4
.irp r, rsi, r8, r9, r10, r11, r12, rbx, rbp
	cmovclamp_pair \form, \r
.endr
.endr
.endm

KERNEL cmovclamp_lat, cmova, 32, 0, cmovclamp_lat, cmova
KERNEL cmovclamp_lat, cmovb, 32, 0, cmovclamp_lat, cmovb
KERNEL cmovclamp_tp, cmova, 32, 0, cmovclamp_tp, cmova
KERNEL cmovclamp_tp, cmovb, 32, 0, cmovclamp_tp, cmovb

/*
 * narrow: whether a write to AL or AX waits for the rest of RAX, the
 * premise of widening such writes to MOVZX (Linux copy_to_nontemporal()
 * and __memset()). Each body is 32 copies of one instruction with no true
 * dependency between them: where the narrow write merges into RAX, each
 * waits for the one before and the stream runs at its latency; the
 * zero-extending form starts fresh and runs at throughput.
 *
 *   narrow_load8   mov al, [rcx]    against  movzx eax, byte [rcx]
 *   narrow_load16  mov ax, [rcx]    against  movzx eax, word [rcx]
 *   narrow_reg8    mov al, sil      against  movzx eax, sil
 */
.macro narrow_body form
.rept 32
.ifc \form,load8
	mov al, byte ptr [rcx]
.endif
.ifc \form,load8z
	movzx eax, byte ptr [rcx]
.endif
.ifc \form,load16
	mov ax, word ptr [rcx]
.endif
.ifc \form,load16z
	movzx eax, word ptr [rcx]
.endif
.ifc \form,reg8
	mov al, sil
.endif
.ifc \form,reg8z
	movzx eax, sil
.endif
.endr
.endm

KERNEL narrow_load8, movb, 32, 0, narrow_body, load8
KERNEL narrow_load8, movzbl, 32, 0, narrow_body, load8z
KERNEL narrow_load16, movw, 32, 0, narrow_body, load16
KERNEL narrow_load16, movzwl, 32, 0, narrow_body, load16z
KERNEL narrow_reg8, movb, 32, 0, narrow_body, reg8
KERNEL narrow_reg8, movzbl, 32, 0, narrow_body, reg8z

	.section .note.GNU-stack,"",@progbits
