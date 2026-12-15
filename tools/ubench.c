/*
 * ubench: time microbenchmark kernels in core cycles, comparing the
 * variants of each group interleaved, so that a clock that drifts between
 * runs -- a neighbour on a cloud host taking the turbo budget -- moves every
 * variant of a repetition together and cancels out of their ratio.
 *
 * Kernels live in tools/ubench_kernels.S, which documents how to add one.
 *
 * Cycles come from two sources:
 *   calibrated  TSC ticks converted with a dependent ADD chain timed
 *               beside every group in every repetition, which needs no
 *               performance counters (most cloud instances expose none)
 *   pmu         user-mode cycles and instructions from perf_event_open,
 *               where the kernel and the hypervisor allow it, as a check
 *               on the calibration
 *
 * Builds static, so one binary runs on any x86-64 Linux:
 *   make tools/ubench
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <linux/perf_event.h>
#include <math.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "ubench.h"

#define UBENCH_VERSION 2
#define BUF_SIZE (64 * 1024)
#define MAX_GROUP 64	/* kernels in one group */

extern const struct ub_kernel __start_ubench_kernels[];
extern const struct ub_kernel __stop_ubench_kernels[];

static int nkernels;
static const struct ub_kernel *kernels;

/* --- timing ------------------------------------------------------------ */

static inline uint64_t tsc_begin(void)
{
	uint32_t lo, hi;
	__asm__ volatile("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
	return (uint64_t)hi << 32 | lo;
}

static inline uint64_t tsc_end(void)
{
	uint32_t lo, hi, aux;
	__asm__ volatile("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
	return (uint64_t)hi << 32 | lo;
}

static double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static double measure_tsc_hz(void)
{
	double t0 = now_sec();
	uint64_t c0 = tsc_begin();
	while (now_sec() - t0 < 0.2)
		;
	uint64_t c1 = tsc_end();
	double t1 = now_sec();
	return (c1 - c0) / (t1 - t0);
}

/* --- performance counters ---------------------------------------------- */

static int pmu_fd = -1;
static int pmu_nr;		/* counters in the group: 1 (cycles) or 2 */
static char pmu_status[160] = "not tried";

struct pmu_read {
	uint64_t nr, enabled, running, v[2];
};

static int perf_open(uint64_t config, int group)
{
	struct perf_event_attr a;
	memset(&a, 0, sizeof(a));
	a.type = PERF_TYPE_HARDWARE;
	a.size = sizeof(a);
	a.config = config;
	a.disabled = group == -1;
	a.exclude_kernel = 1;
	a.exclude_hv = 1;
	a.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED |
	    PERF_FORMAT_TOTAL_TIME_RUNNING;
	return syscall(SYS_perf_event_open, &a, 0, -1, group, 0);
}

static int pmu_read(struct pmu_read *r)
{
	memset(r, 0, sizeof(*r));
	return read(pmu_fd, r, sizeof(*r)) > 0 ? 0 : -1;
}

static void pmu_init(void)
{
	pmu_fd = perf_open(PERF_COUNT_HW_CPU_CYCLES, -1);
	if (pmu_fd < 0) {
		snprintf(pmu_status, sizeof(pmu_status),
		    "unavailable: cycles: %s", strerror(errno));
		return;
	}
	pmu_nr = 1;
	if (perf_open(PERF_COUNT_HW_INSTRUCTIONS, pmu_fd) >= 0)
		pmu_nr = 2;
	ioctl(pmu_fd, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);

	/* An open that succeeds can still count nothing under a hypervisor
	 * that hides the counters; check one counts. */
	struct pmu_read a, b;
	volatile uint64_t x = 0;
	pmu_read(&a);
	for (int i = 0; i < 1000000; i++)
		x = x + i;
	pmu_read(&b);
	if (b.v[0] == a.v[0]) {
		snprintf(pmu_status, sizeof(pmu_status),
		    "unavailable: cycles counter opened but did not count");
		close(pmu_fd);
		pmu_fd = -1;
		return;
	}
	snprintf(pmu_status, sizeof(pmu_status), "user-mode cycles%s",
	    pmu_nr == 2 ? " and instructions" : " (instructions unavailable)");
}

/* --- CPU identification ------------------------------------------------- */

static unsigned cpu_isa;	/* UB_* bits this CPU and OS support */

static void cpu_describe(FILE *out)
{
	unsigned a = 0, b = 0, c = 0, d = 0;
	char vendor[13] = "", brand[49] = "", hv[13] = "";

	__get_cpuid(0, &a, &b, &c, &d);
	memcpy(vendor, &b, 4);
	memcpy(vendor + 4, &d, 4);
	memcpy(vendor + 8, &c, 4);
	unsigned maxleaf = a;

	__get_cpuid(1, &a, &b, &c, &d);
	unsigned family = (a >> 8) & 0xf, model = (a >> 4) & 0xf;
	unsigned stepping = a & 0xf;
	if (family == 0xf)
		family += (a >> 20) & 0xff;
	if (family == 6 || family >= 0xf)
		model += ((a >> 16) & 0xf) << 4;
	int hypervisor = (c >> 31) & 1;
	int osxsave = (c >> 27) & 1, avx = (c >> 28) & 1;
	uint64_t xcr0 = 0;
	if (osxsave) {
		uint32_t lo, hi;
		__asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
		xcr0 = (uint64_t)hi << 32 | lo;
	}
	if (avx && (xcr0 & 6) == 6)
		cpu_isa |= UB_AVX;
	if (maxleaf >= 7) {
		__cpuid_count(7, 0, a, b, c, d);
		if ((cpu_isa & UB_AVX) && (b >> 5) & 1)
			cpu_isa |= UB_AVX2;
		if ((b >> 16) & 1 && (xcr0 & 0xe6) == 0xe6)
			cpu_isa |= UB_AVX512;
	}

	if (__get_cpuid(0x80000000, &a, &b, &c, &d) && a >= 0x80000004) {
		unsigned *p = (unsigned *)brand;
		for (unsigned leaf = 0x80000002; leaf <= 0x80000004; leaf++, p += 4)
			__get_cpuid(leaf, &p[0], &p[1], &p[2], &p[3]);
	}
	char *s = brand;
	while (*s == ' ')
		s++;
	for (char *e = s + strlen(s); e > s && e[-1] == ' '; )
		*--e = '\0';
	if (hypervisor) {
		__cpuid(0x40000000, a, b, c, d);
		memcpy(hv, &b, 4);
		memcpy(hv + 4, &c, 4);
		memcpy(hv + 8, &d, 4);
	}

	struct utsname u;
	uname(&u);
	fprintf(out, "# cpu: %s family 0x%x model 0x%x stepping %u: %s\n",
	    vendor, family, model, stepping, s);
	fprintf(out, "# isa:%s%s%s\n", cpu_isa & UB_AVX ? " avx" : "",
	    cpu_isa & UB_AVX2 ? " avx2" : "",
	    cpu_isa & UB_AVX512 ? " avx512" : "");
	fprintf(out, "# hypervisor: %s%s%s\n", hypervisor ? "yes" : "no",
	    hypervisor ? " " : "", hv);
	fprintf(out, "# kernel: %s %s\n", u.sysname, u.release);
}

/* --- statistics --------------------------------------------------------- */

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;
	return x < y ? -1 : x > y;
}

/* Quantile by linear interpolation; sorts v in place. NaNs (a sample the
 * PMU did not count in full) are dropped first. */
static double quantile(double *v, int n, double q)
{
	int m = 0;
	for (int i = 0; i < n; i++)
		if (v[i] == v[i])
			v[m++] = v[i];
	if (m == 0)
		return 0.0 / 0.0;
	qsort(v, m, sizeof(*v), cmp_double);
	double pos = q * (m - 1);
	int i = (int)pos;
	if (i + 1 >= m)
		return v[m - 1];
	return v[i] + (pos - i) * (v[i + 1] - v[i]);
}

/* --- running ------------------------------------------------------------ */

typedef void (*kernel_fn)(uint64_t iters, void *buf);

struct sample {
	uint64_t ticks;
	double pmu_cycles, pmu_insns;	/* NaN when not counted */
};

static void *buf;

static struct sample run(kernel_fn fn, uint64_t iters)
{
	struct sample s = { 0, 0.0 / 0.0, 0.0 / 0.0 };
	struct pmu_read a, b;
	if (pmu_fd >= 0)
		pmu_read(&a);
	uint64_t t0 = tsc_begin();
	fn(iters, buf);
	uint64_t t1 = tsc_end();
	if (pmu_fd >= 0) {
		pmu_read(&b);
		/* Discard a sample the counters were multiplexed through. */
		if (b.enabled - a.enabled == b.running - a.running) {
			s.pmu_cycles = (double)(b.v[0] - a.v[0]);
			if (pmu_nr == 2)
				s.pmu_insns = (double)(b.v[1] - a.v[1]);
		}
	}
	s.ticks = t1 - t0;
	return s;
}

/* Iterations for one run of about target ticks. */
static uint64_t size_iters(kernel_fn fn, uint64_t target)
{
	uint64_t iters = 1;
	for (;;) {
		uint64_t t = run(fn, iters).ticks;
		if (t >= target)
			return iters;
		if (t < target / 64)
			iters *= 8;
		else
			iters = iters * target / t + 1;
	}
}

static uint64_t rng = 0x9e3779b97f4a7c15ULL;

static uint64_t next_rand(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static void shuffle(int *v, int n)
{
	for (int j = n - 1; j > 0; j--) {
		int x = next_rand() % (j + 1), t = v[j];
		v[j] = v[x];
		v[x] = t;
	}
}

static int selected(const char *group, char **pats, int npats)
{
	if (npats == 0)
		return 1;
	for (int i = 0; i < npats; i++)
		if (strncmp(group, pats[i], strlen(pats[i])) == 0)
			return 1;
	return 0;
}

/* -a: "N", "N,M,...", or "START:END:STEP" (END exclusive); each 0-63. */
static int parse_offsets(const char *spec, int *offs)
{
	int n = 0, a, b, s;
	if (sscanf(spec, "%d:%d:%d", &a, &b, &s) == 3) {
		if (s <= 0)
			return -1;
		for (int o = a; o < b && n < 64; o += s)
			offs[n++] = o;
	} else {
		const char *p = spec;
		while (*p && n < 64) {
			char *end;
			offs[n++] = (int)strtol(p, &end, 0);
			if (end == p)
				return -1;
			p = *end == ',' ? end + 1 : end;
		}
	}
	for (int i = 0; i < n; i++)
		if (offs[i] < 0 || offs[i] > 63)
			return -1;
	return n;
}

static void usage(FILE *out)
{
	fprintf(out,
	    "usage: ubench [options] [group-prefix...]\n"
	    "  -l        list groups and kernels, then exit\n"
	    "  -a OFFS   loop offsets within a 64-byte line to run every kernel\n"
	    "            at: N, N,M,..., or START:END:STEP (default 0:64:4)\n"
	    "  -r REPS   repetitions (default 21)\n"
	    "  -m MS     target milliseconds per run (default 2)\n"
	    "  -c CPU    pin to this CPU (default 0; -1 to leave unpinned)\n"
	    "  -s SEED   seed for the per-repetition kernel order\n"
	    "  -t        tab-separated output, one line per kernel and offset\n"
	    "  -P        do not use performance counters\n"
	    "Each group's first kernel is its baseline. A ratio is the median\n"
	    "over repetitions of a kernel's cycles over the baseline's in the\n"
	    "same repetition at the same offset.\n");
}

/* Copies of every selected kernel with its loop at each offset: a kernel
 * starts on a 64-byte line and its loop at a fixed distance into it that
 * is a multiple of 64, so a copy placed at a page plus o has its loop at
 * o mod 64. Kernels must be position-independent (ubench_kernels.S). */
static kernel_fn *place_copies(const int *sel, int nsel, const int *offs,
    int noffs)
{
	uint64_t maxsize = 0;
	for (int s = 0; s < nsel; s++)
		if (kernels[sel[s]].size > maxsize)
			maxsize = kernels[sel[s]].size;
	size_t slot = (maxsize + 64 + 4095) & ~(size_t)4095;
	size_t len = slot * nsel * noffs;
	char *code = mmap(NULL, len, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (code == MAP_FAILED) {
		perror("ubench: mmap");
		exit(1);
	}
	kernel_fn *fn = calloc((size_t)nkernels * noffs, sizeof(kernel_fn));
	for (int s = 0; s < nsel; s++)
		for (int o = 0; o < noffs; o++) {
			const struct ub_kernel *k = &kernels[sel[s]];
			char *at = code + slot * (s * noffs + o) + offs[o];
			memcpy(at, (const void *)k->fn, k->size);
			fn[sel[s] * noffs + o] = (kernel_fn)(void *)at;
		}
	if (mprotect(code, len, PROT_READ | PROT_EXEC) != 0) {
		perror("ubench: mprotect");
		exit(1);
	}
	return fn;
}

int main(int argc, char **argv)
{
	int reps = 21, cpu = 0, tsv = 0, list = 0, use_pmu = 1;
	double ms = 2.0;
	int offs[64], noffs = parse_offsets("0:64:4", offs);
	int opt;

	while ((opt = getopt(argc, argv, "la:r:m:c:s:tPh")) != -1) {
		switch (opt) {
		case 'l': list = 1; break;
		case 'a':
			if ((noffs = parse_offsets(optarg, offs)) < 1) {
				fprintf(stderr, "ubench: bad -a %s\n", optarg);
				return 2;
			}
			break;
		case 'r': reps = atoi(optarg); break;
		case 'm': ms = atof(optarg); break;
		case 'c': cpu = atoi(optarg); break;
		case 's': rng = strtoull(optarg, NULL, 0) | 1; break;
		case 't': tsv = 1; break;
		case 'P': use_pmu = 0; break;
		case 'h': usage(stdout); return 0;
		default: usage(stderr); return 2;
		}
	}
	if (reps < 1 || ms <= 0) {
		usage(stderr);
		return 2;
	}
	char **pats = argv + optind;
	int npats = argc - optind;

	kernels = __start_ubench_kernels;
	nkernels = __stop_ubench_kernels - __start_ubench_kernels;
	const struct ub_kernel *cal = NULL;
	for (int i = 0; i < nkernels; i++)
		if (kernels[i].flags & UB_CAL)
			cal = &kernels[i];
	if (!cal) {
		fprintf(stderr, "ubench: no calibration kernel\n");
		return 1;
	}

	if (list) {
		for (int i = 0; i < nkernels; i++)
			if (!(kernels[i].flags & UB_CAL))
				printf("%s\t%s\t%llu ops/iter\t%llu bytes\n",
				    kernels[i].group, kernels[i].name,
				    (unsigned long long)kernels[i].ops,
				    (unsigned long long)kernels[i].size);
		return 0;
	}

	if (cpu >= 0) {
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		if (sched_setaffinity(0, sizeof(set), &set) != 0) {
			perror("ubench: sched_setaffinity");
			return 1;
		}
	}

	printf("# ubench %d\n", UBENCH_VERSION);
	cpu_describe(stdout);
	if (use_pmu)
		pmu_init();
	else
		snprintf(pmu_status, sizeof(pmu_status), "disabled (-P)");

	buf = aligned_alloc(64, BUF_SIZE);
	for (int i = 0; i < BUF_SIZE / 4; i++)
		((uint32_t *)buf)[i] = 0x01000100u * (i % 7 + 1) + i;

	double tsc_hz = measure_tsc_hz();
	uint64_t target = (uint64_t)(tsc_hz * ms / 1000);

	/* The groups to run, in table order, and each group's kernels. */
	int *gstart = calloc(nkernels, sizeof(int));
	int *glen = calloc(nkernels, sizeof(int));
	int *sel = calloc(nkernels, sizeof(int));
	int ngroups = 0, nsel = 0;
	for (int i = 0; i < nkernels; i++) {
		const struct ub_kernel *k = &kernels[i];
		if (k->flags & UB_CAL || !selected(k->group, pats, npats))
			continue;
		if ((k->flags & ~UB_CAL & ~cpu_isa) != 0) {
			printf("# skipped %s %s: needs ISA the CPU lacks\n",
			    k->group, k->name);
			continue;
		}
		sel[nsel++] = i;
		if (ngroups > 0 &&
		    strcmp(kernels[gstart[ngroups - 1]].group, k->group) == 0) {
			if (gstart[ngroups - 1] + glen[ngroups - 1] != i) {
				fprintf(stderr, "ubench: group %s is not "
				    "contiguous in the table\n", k->group);
				return 1;
			}
			if (++glen[ngroups - 1] > MAX_GROUP) {
				fprintf(stderr, "ubench: group %s has more "
				    "than %d kernels\n", k->group, MAX_GROUP);
				return 1;
			}
		} else {
			gstart[ngroups] = i;
			glen[ngroups++] = 1;
		}
	}
	if (ngroups == 0) {
		fprintf(stderr, "ubench: no group selected\n");
		return 1;
	}
	kernel_fn *fn = place_copies(sel, nsel, offs, noffs);

	/* Warm every copy; size each kernel's run at its first offset. */
	uint64_t *iters = calloc(nkernels, sizeof(uint64_t));
	uint64_t cal_iters = size_iters(cal->fn, target);
	for (int s = 0; s < nsel; s++) {
		int i = sel[s];
		iters[i] = size_iters(fn[i * noffs], target);
		for (int o = 1; o < noffs; o++)
			run(fn[i * noffs + o], 1);
	}

	/* Per sample, indexed ((kernel * noffs) + offset) * reps + rep:
	 * calibrated cycles per op, and the PMU's cycles and instructions. */
	size_t nsamp = (size_t)nkernels * noffs * reps;
	double *cyc = calloc(nsamp, sizeof(double));
	double *pcyc = calloc(nsamp, sizeof(double));
	double *pins = calloc(nsamp, sizeof(double));
	size_t nblocks = (size_t)ngroups * noffs * reps;
	double *ghz = calloc(nblocks, sizeof(double));
	double *calpmu = calloc(nblocks * 2, sizeof(double));
	double *agree = calloc(nsamp, sizeof(double));
	size_t nagree = 0, nblock = 0;
	int *order = calloc(nkernels, sizeof(int));
	int *oorder = calloc(noffs, sizeof(int));
	double cal_ops = (double)cal_iters * cal->ops;

	for (int r = 0; r < reps; r++) {
		for (int g = 0; g < ngroups; g++) {
			for (int o = 0; o < noffs; o++)
				oorder[o] = o;
			shuffle(oorder, noffs);
			for (int oi = 0; oi < noffs; oi++) {
				int o = oorder[oi];
				struct sample c0 = run(cal->fn, cal_iters);
				for (int j = 0; j < glen[g]; j++)
					order[j] = gstart[g] + j;
				shuffle(order, glen[g]);
				struct sample s[MAX_GROUP];
				for (int j = 0; j < glen[g]; j++)
					s[j] = run(fn[order[j] * noffs + o],
					    iters[order[j]]);
				struct sample c1 = run(cal->fn, cal_iters);

				/* Core cycles per TSC tick over these runs:
				 * the calibration chain is one cycle per op. */
				double per_tick =
				    2 * cal_ops / (c0.ticks + c1.ticks);
				ghz[nblock] = per_tick * tsc_hz / 1e9;
				calpmu[nblock * 2] = c0.pmu_cycles / cal_ops;
				calpmu[nblock * 2 + 1] = c1.pmu_cycles / cal_ops;
				nblock++;
				for (int j = 0; j < glen[g]; j++) {
					int i = order[j];
					size_t at = ((size_t)i * noffs + o) * reps + r;
					double ops = (double)iters[i] * kernels[i].ops;
					cyc[at] = s[j].ticks * per_tick / ops;
					pcyc[at] = s[j].pmu_cycles / ops;
					pins[at] = s[j].pmu_insns / ops;
					if (pcyc[at] == pcyc[at])
						agree[nagree++] =
						    fabs(cyc[at] / pcyc[at] - 1);
				}
			}
		}
	}

	/* quantile() sorts, so the summaries work on the arrays in place:
	 * nothing reads ghz, calpmu or agree after this. */
	printf("# tsc: %.3f GHz\n", tsc_hz / 1e9);
	printf("# core clock from calibration: median %.3f GHz, min %.3f, "
	    "max %.3f\n", quantile(ghz, nblocks, 0.5),
	    quantile(ghz, nblocks, 0.0), quantile(ghz, nblocks, 1.0));
	printf("# pmu: %s\n", pmu_status);
	if (pmu_fd >= 0 && nagree > 0)
		printf("# pmu check: calibration chain counts %.3f cycles per "
		    "add (1 expected); calibrated cycles differ from counted "
		    "by median %.2f%%, max %.2f%%\n",
		    quantile(calpmu, nblocks * 2, 0.5),
		    100 * quantile(agree, nagree, 0.5),
		    100 * quantile(agree, nagree, 1.0));
	printf("# reps %d, %.1f ms per run, cpu %d, %d loop offsets:", reps,
	    ms, cpu, noffs);
	for (int o = 0; o < noffs; o++)
		printf(" %d", offs[o]);
	printf("\n");

	if (tsv)
		printf("group\tkernel\toffset\tops\tbytes\tcyc_median\tcyc_min\t"
		    "cyc_p25\tcyc_p75\tratio\tratio_p25\tratio_p75\t"
		    "pmu_cyc_median\tpmu_insn_median\n");

	double *tmp = calloc(reps, sizeof(double));
	double *byoff = calloc(noffs, sizeof(double));
	for (int g = 0; g < ngroups; g++) {
		int base = gstart[g], n = glen[g];
		if (!tsv) {
			printf("\n%s: cycles per op by loop offset; ratios to "
			    "%s\n  %6s", kernels[base].group,
			    kernels[base].name, "offset");
			for (int j = 0; j < n; j++)
				printf(" %9.9s", kernels[base + j].name);
			for (int j = 1; j < n; j++)
				printf(" %9.9s %17s", "ratio", "[p25, p75]");
			printf("\n");
		}
		for (int o = 0; o < noffs; o++) {
			double med[MAX_GROUP], r50[MAX_GROUP], r25[MAX_GROUP],
			    r75[MAX_GROUP];
			if (!tsv)
				printf("  %6d", offs[o]);
			for (int j = 0; j < n; j++) {
				int i = base + j;
				size_t at = ((size_t)i * noffs + o) * reps;
				size_t bat = ((size_t)base * noffs + o) * reps;
				memcpy(tmp, cyc + at, reps * sizeof(double));
				med[j] = quantile(tmp, reps, 0.5);
				double q0 = quantile(tmp, reps, 0.0);
				double q25 = quantile(tmp, reps, 0.25);
				double q75 = quantile(tmp, reps, 0.75);
				for (int r = 0; r < reps; r++)
					tmp[r] = cyc[at + r] / cyc[bat + r];
				r50[j] = quantile(tmp, reps, 0.5);
				r25[j] = quantile(tmp, reps, 0.25);
				r75[j] = quantile(tmp, reps, 0.75);
				memcpy(tmp, pcyc + at, reps * sizeof(double));
				double pc = quantile(tmp, reps, 0.5);
				memcpy(tmp, pins + at, reps * sizeof(double));
				double pi = quantile(tmp, reps, 0.5);
				if (tsv)
					printf("%s\t%s\t%d\t%llu\t%llu\t%.4f\t"
					    "%.4f\t%.4f\t%.4f\t%.4f\t%.4f\t"
					    "%.4f\t%.4f\t%.4f\n",
					    kernels[i].group, kernels[i].name,
					    offs[o],
					    (unsigned long long)kernels[i].ops,
					    (unsigned long long)kernels[i].size,
					    med[j], q0, q25, q75, r50[j],
					    r25[j], r75[j], pc, pi);
				else
					printf(" %9.3f", med[j]);
			}
			if (!tsv) {
				for (int j = 1; j < n; j++)
					printf(" %9.3f [%6.3f, %6.3f]", r50[j],
					    r25[j], r75[j]);
				printf("\n");
			}
		}
		if (tsv || noffs < 2)
			continue;
		/* Each variant's ratio across offsets. */
		for (int j = 1; j < n; j++) {
			int i = base + j, lo = 0, hi = 0;
			for (int o = 0; o < noffs; o++) {
				size_t at = ((size_t)i * noffs + o) * reps;
				size_t bat = ((size_t)base * noffs + o) * reps;
				for (int r = 0; r < reps; r++)
					tmp[r] = cyc[at + r] / cyc[bat + r];
				byoff[o] = quantile(tmp, reps, 0.5);
				if (byoff[o] < byoff[lo])
					lo = o;
				if (byoff[o] > byoff[hi])
					hi = o;
			}
			double blo = byoff[lo], bhi = byoff[hi];
			printf("  %s/%s over %d offsets: median %.3f, min %.3f "
			    "at %d, max %.3f at %d\n", kernels[i].name,
			    kernels[base].name, noffs,
			    quantile(byoff, noffs, 0.5), blo, offs[lo], bhi,
			    offs[hi]);
		}
	}
	return 0;
}
