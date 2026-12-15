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
 *   xmm0-15   initialized from the buffer when flags has UB_AVX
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
.if (\flags) & (UB_AVX | UB_AVX2 | UB_AVX512)
	vmovdqu xmm0, [rsi+512]
	vmovdqu xmm1, [rsi+528]
	vmovdqu xmm2, [rsi+544]
	vmovdqu xmm3, [rsi+560]
	vmovdqu xmm4, [rsi+576]
	vmovdqu xmm5, [rsi+592]
	vmovdqu xmm6, [rsi+608]
	vmovdqu xmm7, [rsi+624]
	vmovdqu xmm8, [rsi+640]
	vmovdqu xmm9, [rsi+656]
	vmovdqu xmm10, [rsi+672]
	vmovdqu xmm11, [rsi+688]
	vmovdqu xmm12, [rsi+704]
	vmovdqu xmm13, [rsi+720]
	vmovdqu xmm14, [rsi+736]
	vmovdqu xmm15, [rsi+752]
.endif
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

	.section .note.GNU-stack,"",@progbits
