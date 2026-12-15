/*
 * Shared between tools/ubench.c and the kernel files it links
 * (tools/ubench_kernels.S): the kernel-flag bits, and in C the table entry
 * each KERNEL macro emits into the ubench_kernels section.
 */
#ifndef UBENCH_H
#define UBENCH_H

/* ISA the kernel needs; ubench skips the kernel's group when the CPU or the
 * OS lacks it. */
#define UB_AVX		0x1
#define UB_AVX2		0x2
#define UB_AVX512	0x4
/* The calibration kernel: a dependent chain of one-cycle ADDs, run beside
 * every group to convert TSC ticks to core cycles. Not a group of its own. */
#define UB_CAL		0x80000000

#ifndef __ASSEMBLER__
#include <stdint.h>

/* Must match the .quad sequence in KERNEL. */
struct ub_kernel {
	const char *group;
	const char *name;
	void (*fn)(uint64_t iters, void *buf);
	uint64_t ops;	/* operations under test per loop iteration */
	uint64_t flags;
	uint64_t size;	/* bytes, for the copies at each loop offset */
};
#endif

#endif
