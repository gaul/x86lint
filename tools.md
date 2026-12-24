# Tools

`tools/` holds the research utilities behind x86lint's check backlog and
its distribution surveys, and the converters that turn JIT output into
something the driver can scan. The [README](README.md) lists them.

## Mining tools

`tools/` holds the research utilities that feed x86lint's check backlog,
built separately with `XED_PATH=/path/to/xed make tools` (which also builds
`tools/rwfuzz`, the execution test described under
[Tests](design.md#tests)):

* `tools/shapescan` sizes a *named* candidate with the rewrite's own
  conditions applied, and says what refused the rest. Where pairscan ranks
  shapes to find what is frequent, a TODO row turns on whether a specific
  rewrite is available at a site, and measuring that ad hoc is what this
  exists to stop: the 2026-09 armlint port was sized four times with
  throwaway scripts and was wrong four times, three of them overstating the
  rewrite by 20x or more because a condition went unapplied. Candidates are
  therefore C predicates rather than patterns -- each needed operand-role
  matching, branch arithmetic, encodability through XED or a liveness walk --
  and the file includes `x86lint.c` to call the shipped checks themselves, so
  a shipped candidate is measured by the code that realizes it and an
  unshipped one is a draft check that moves rather than being rewritten. Each
  reports three things: how often the pattern matched, how often the rewrite
  was available, and which gate refused the difference. The third is the
  point -- "18,236 sites become 583" is a puzzle, while "9,126 read the
  loaded register again and 5,743 have no memory form in that operand slot"
  is an answer. `-e NAME` prints example sites
* `tools/pairscan` counts adjacent-instruction pairs by normalized shape
  across the executable sections of an ELF binary, surfacing frequent
  patterns worth a new check. Registers collapse to a class and width
  (with RAX, RCX, RDX, RSP, and RBP kept distinct), immediates to
  `#0`/`#1`/`#-1`/`#i`, memory to `[base+index*scale+disp]:width`, and the
  Jcc, SETcc, and CMOVcc families to one token each. Every pair is tagged
  with how the two instructions couple: `dep` and `waw` on registers,
  `fdep` and `fdead` on the flags -- the last being the gate that decides
  whether a flag-disturbing rewrite is legal. `-e SUBSTR` prints example
  sites for matching shapes.
* `tools/defuse` profiles block-local def-to-use distances -- how far a
  value's sole consumer sits from its producer, bucketed so a window can
  be sized against it -- and the multi-instruction redundancies no pair
  statistic can see: dead definitions, redundant reloads of one address,
  re-materialized constants, and zero compares of a value whose producer
  already set the flags.
* `tools/cohere` measured whether cheap per-instruction "coherence"
  signals -- run length between undecodable gaps, gap adjacency, and
  three-walk self-synchronization consensus -- can separate real
  instructions from phantom decodes of data-in-text, toward gating the
  census. All three fail on ground truth (a GHC binary's phantom x87
  reaches 92% consensus: self-sync is a decoder property, and junk
  converges onto its own stable chain); what separates every tested
  case instead is toolchain evidence, `.symtab` ranges and `.eh_frame`
  FDEs. The tool's header records the measurements; the census's
  evidence labeling (the `unevidenced` annotations and `code evidence`
  line) is what they argued into existence.
* `tools/cetblame.py` names the compilation units that cost a linked binary
  its IBT or SHSTK marker, from the debug info: see
  [ENDBR64 verification](modes.md#endbr64-cet-ibt-verification--e---endbr). It needs
  only Python and readelf, and fetches debug info with `debuginfod-find`.
* `tools/flagcensus.py BINARY [DEBUGINFO]` counts a binary's compilation
  units by the hardening flags GCC recorded for each: stack protector, frame
  pointers, stack-clash probes, `-O`, `-fcf-protection` and
  `_FORTIFY_SOURCE`. Use it when a `-p` share falls short of the
  distribution's flags. A low frame-pointer share can mean a package dropped
  the flag, or only that GCC gave frameless functions no frame; the census
  tells them apart. A flag the recorded command line does not mention reads
  as upstream GCC's default, with every protection off: a distribution GCC
  that turns one on through its specs records the option it injects, as
  Ubuntu's does for all of them, and Fedora's injects none. GCC records the
  `-D` and `-U` options that name `_FORTIFY_SOURCE` and no others. An LTO
  unit records none at all, so its FORTIFY setting reads `?`; the C units
  it was built from carry theirs.
* `tools/asmcc` and `tools/asmscan.py` tell a C program's inline assembly
  apart from the compiler's code. `asmcc` is a compiler wrapper
  (`make CC=tools/asmcc`, or `CC="tools/asmcc clang"`). It compiles each `.c`
  with `-S` and puts a pair of local labels around each asm statement. GCC
  writes `#APP` only once for a run of adjacent statements, so asmcc splits
  on GCC's per-statement `# LINE "FILE" 1` markers instead; clang only has
  `#APP`. It then assembles the result and writes `OUT.o.asmmap`, which names
  each statement's own FILE:LINE, even inside an inlined helper or a header
  macro. Labels emit no bytes: on an x86_64 defconfig kernel, 300 sampled
  objects matched plain `gcc -c` in every section and relocation.
  `asmscan.py DIR` runs `x86lint --json` over the marked objects and prints
  each check's findings inside asm, on a boundary and outside. A finding
  is in asm when its whole window -- its instruction and its `partners` --
  lies in one statement's expansion, so the template alone could make the
  rewrite; a boundary finding folds across the statement's edge, which the
  template cannot. It also prints each asm statement with a finding, and in
  how many of its expansions the check fired. A template fix must be sound
  in every expansion, so read each statement before drafting a patch. The kernel run (2026-12-17) found
  the `mask_user_address` CMOVA as its one actionable finding.
* `tools/split.py` splits a mixed C++/Rust binary's findings by language.
  It takes `x86lint -v` or `tools/shapescan` output and attributes each
  finding to the function containing it, and the function to C++ or Rust by
  its mangling. Unmangled C and `#[no_mangle]` functions take their
  neighbors' language in address order. A stripped binary's functions come
  from its `.gnu_debugdata` MiniDebugInfo. It prints per-million rates for
  each side, plus two compiler fingerprints that check the split.
  `--cold-below` reports how much of each C++ count sits in GCC's
  size-optimized cold partition. The libxul split in
  [TODO.md](TODO.md) is its output.
* `tools/framescan` sizes the frame-layout counterfactual: of the bytes a
  binary pays for 32-bit displacements on its stack-slot accesses -- three
  per access past 127 bytes from the base register, a cost no instruction
  check can see because every access is correctly encoded for the offset
  the compiler gave it -- how many a frequency-aware slot order would
  recover. It is the register census's question asked of the frame: a
  whole-function cost, split into what a different allocation saves and
  what is structural. Each `.symtab` function's explicit RSP-based accesses
  (and RBP-based ones under a frame pointer, by `-p`'s prologue rule) are
  keyed to slots relative to the return address, with RSP's depth tracked
  through pushes, frame allocation and stack-clash probe loops; the slots
  divide into incoming arguments (the ABI's), pushed registers (the
  prologue's) and locals (the layout's), and a 0/1 knapsack per base asks
  which locals fitting in the 128-byte disp8 window -- less the pushes,
  below RBP -- cover the most accesses. Three bytes times the accesses that
  gains over today is the bound. It weighs accesses statically and treats
  slots as independent, so it is an upper bound, and `-f NAME` dumps a
  function's slot table to check against objdump; `-m` dumps the functions
  behind its own contradiction counter. Code the build has marked
  profile-cold weighs nothing in the bound: `.cold` fragments by name, and
  under `-c ADDR` every function below that address, which is how GCC's
  hot/cold split lays a PGO binary out (the end of its highest `.cold`
  fragment is the boundary; `tools/split.py --cold-below` is the same knob).
  Measured in [TODO.md](TODO.md), "Frame layout": 4.1-4.9% of code bytes in
  GCC output and 7.7% in Go, of which 18-76% is recoverable by the bound,
  the low end being Fedora's PGO libxul once its cold partition is weighed
  as the profile says.

All of them restrict the scan to the symbol table's function ranges and skip
the dynamic linker's import glue exactly as the driver does, so no pair or
distance spans two functions, none is mined from the non-code that executable
sections interleave, and none counts the PLT's one fixed template as though a
compiler had emitted it; `-A` scans every byte (`framescan` has no `-A`:
without function boundaries there is no frame). A binary whose `.symtab`
was stripped but that kept MiniDebugInfo -- the xz-compressed symbol tables
Fedora leaves in `.gnu_debugdata` for gdb -- gets its ranges and names from
there and from `.dynsym`, since MiniDebugInfo leaves out the exported
functions `.dynsym` already holds (until 2026-12-23 the tools read it alone
and scanned no exported function of a stripped library), which is what
makes a distro library a per-function corpus; the tools
link liblzma (`xz-devel`) for it, as the linter does. Two functions that abut with
no padding between them are two ranges: until 2026-11 the loader merged them,
which the pair and distance tools barely noticed and a per-function tool
could not survive. The workflow behind several
current checks: run `pairscan` over a
representative corpus, classify the top shapes as by-design or foldable,
then use `defuse` to decide whether a candidate needs adjacency only or a
liveness window -- the measurement `APX_NDD_WINDOW`'s default rests on.

Both lean on XED's operand model, which is exact about the compare
aliases where Capstone is not, but reports `CMOVcc` as a plain write to
its destination. That is right about the encoding and wrong about the
dataflow -- the prior value survives a not-taken move -- so the tools
add a conditional writer's destination to its read set, the same
correction `reg_kill_iclass` embodies in `x86lint.c`.

## Microbenchmarks

A finding is a rewrite the linter can prove equivalent, not one it can prove
faster; whether it pays depends on the core. `tools/ubench` times a
rewrite's before and after, and `tools/ec2bench.sh` runs it on cores no
local machine has.

`tools/ubench` (`make tools/ubench`; static, so it needs glibc-static, or
`UBENCH_LDFLAGS=` for a dynamic build) runs the kernels in
`tools/ubench_kernels.S`. A kernel is a loop whose body is the code under
test, unrolled to 32 or so operations; the kernels of one *group* are the
variants of one rewrite, and the first is the baseline -- the code a
compiler emits today. The file's header says how to add a group: a body
macro and one `KERNEL` line per variant, which also registers it, so
nothing else changes. Each repetition times every variant of a group once,
in a fresh random order, and the report gives each variant's cycles per
operation and the median over repetitions of its ratio to the baseline *in
the same repetition*. Pairing is what makes a cloud instance usable: its
clock moves with what the neighbours on the socket do, but within one
repetition every variant sees the same clock.

Every kernel also runs at 16 loop offsets within a 64-byte line (`-a`),
from copies placed in an executable buffer, and the report gives the ratio
at each offset and its median and range across them. One alignment is not
an answer: on the Zen 5 here the same loop of 32 split pairs runs at
anywhere from 0.505 to 0.686 cycles per pair depending on where it sits, and
the first version of the harness, which ran everything at one alignment,
had put every loop's `DEC`/`JNZ` across a 32-byte boundary -- the case the
JCC-erratum microcode penalizes on Skylake-derived cores.

Cycles come from the TSC, converted to core cycles by a calibration kernel,
a chain of dependent register `ADD`s at one cycle each, timed before and
after every group in every repetition. That needs no performance counters,
which is the point: `c5.large` and `c6i.large` expose none
(`perf_event_open` fails with ENOENT), and AWS's own runbook says only the
newest families' small sizes get even a basic set. Where the PMU is
available ubench reads user-mode cycles and instructions too, as a check:
on the Zen 5 here the calibrated cycles match the counted ones to three
digits, and the calibration chain counts 1.000 cycles per `ADD`. The
latency kernel is a second check that needs no counters: `VPMADDWD` reads
3.0 cycles on Zen 5 and 5.0 on Skylake-SP and Ice Lake, its documented
latencies.

`tools/ec2bench.sh BINARY TYPE... [-- ARGS]` launches one instance per
type, copies the binary over SSH, runs it under `nice -n -20`, and saves
`<n>-<type>.txt` (the output) and `<n>-<type>.info` (instance, zone, AMI,
`/proc/cpuinfo`, `lscpu`). It creates its own key pair and a security group
that admits SSH from the caller's address only, and deletes both on exit.
Nothing outlives it: each instance schedules its own power-off (`-m`
minutes, default 30) and is launched to terminate on power-off, the script
terminates each instance when its run ends, and `-k` terminates anything
tagged `ec2bench` that an interrupted run left. It needs a default VPC;
`-r` picks the region. A run of two `.large` instances takes about a
minute end to end and costs well under a cent, since EC2 bills per second
with a one-minute minimum.

An instance type names a family, not a CPU: two `c5.large` runs landed on a
Skylake-SP 8124M and a Cascade Lake 8275CL. Read the `# cpu:` line, not the
type. The `# core clock` line is the calibrated clock's median and range
over the run; on those hosts it held within 1%.

The first groups measure "load foldable into commuted vector op"
(8b26a02) two ways. The `vexfold_bert` groups are the loop the check came
from: the hot loop of JetStream 3's transformersjs-bert-wasm as V8 emits
it, eight load-`VPMADDWD` pairs accumulated by `VPADDD`, with V8's
`[r8+r9+d]` addresses (`_idx`), with the address sum hoisted into one `LEA`
so the folded operands are not indexed (`lea`), and with a bumped pointer
(`_ptr`). The synthetic groups take the pair alone, `vmovdqu xmm, [m] ;
vpmaddwd xmm, xmm, xmm7` against `vpmaddwd xmm, xmm7, [m]`, with base and
indexed addresses, in three loops: the pair alone (`tp`), the pair beside
two independent scalar `ADD`s so the loop is issue-bound (`alu`), and a
chain through the register source (`lat`). Folded over unfolded, the median
across 16 offsets of the median over paired repetitions:

| Group | Zen 5 | Skylake-SP | Ice Lake |
| --- | --- | --- | --- |
| `bert_idx` folded | 1.004 | **1.025** | 1.004 |
| `bert_idx` lea | 1.004 | 0.907 | 1.006 |
| `bert_ptr` folded | 1.005 | 0.841 | 1.007 |
| `tp_base` | 1.000 | 0.965 | 1.002 |
| `tp_index` | 1.000 | 0.982 | 1.003 |
| `alu_base` | 0.800 | 0.752 | 0.955 |
| `alu_index` | 0.889 | 1.001 | **1.241** |
| `lat` | 1.000 | 0.999 | 1.001 |

In the loop that matters, the indexed fold costs Skylake 2.5% at every
offset (1.012-1.029) and is neutral on Ice Lake and Zen 5, while the same
fold with a non-indexed address saves Skylake 16%. That agrees with
separate measurements on local machines made with perf counters and a copy
of the same loop -- Coffee Lake +8.0% indexed and -13.3% non-indexed,
Alder Lake's P-core and Zen 5 within 1% -- whose counters show the
mechanism: on Skylake-derived cores an indexed three-operand VEX load-op is
un-laminated, so the fold issues as many µops as before and leaves about
three issue slots per iteration empty besides. The synthetic `alu_index`
loop shows a different, Ice Lake-only cost of 24% that the real loop does
not, at every offset and on two hosts; what makes that shape pathological
there is not yet known. Ratios repeated within 0.004 across hosts, and
Skylake-SP 8124M and Cascade Lake 8275CL hosts agreed.

The `lea3`, `moveelim` and `ssemov` groups time the premises of the `-t`
gates ([design.md](design.md#tuning-targets--t)), each a property rather
than a whole check, on twelve EC2 types (2026-12-14). Median across 16
offsets; every range across offsets was within ±0.01 except the Broadwell
host's, which was noisy:

| Core (instance) | LEA3 fold, latency | LEA3 fold, throughput | copy in ADD chain | MOVAPS / MOVDQA |
| --- | --- | --- | --- | --- |
| Haswell (c4), Broadwell (r4), Cascade Lake (c5) | 1.50 | 1.80 | 1.16 | 1.000 |
| Ice Lake 8375C (c6i) | 0.50 | 0.88 | 1.20 | 1.001 |
| Sapphire Rapids (c7i), Emerald Rapids (i7i), Granite Rapids (c8i) | 1.00 | 1.00 | 1.00 | 1.000 |
| Zen 1 (m5a), Zen 2 (c5a) | 0.67 | 0.79-0.83 | 1.00 | 1.000 |
| Zen 3 (c6a), Zen 4 (c7a), Zen 5 (c8a) | 1.00 | 0.94-0.96 | 1.00 | 1.000 |

The LEA3 columns are the three-component LEA over the LEA-and-ADD pair it
replaces, so `TARGET_SLOW_LEA3` is right on every core measured. The copy
column is an ADD chain with a `MOV r, r` spliced between each pair of
ADDs over the bare chain: 1 when every copy is eliminated, 2 when none is.
It is why `sapphirerapids` is a target of its own: those cores eliminate
every copy, where Agner Fog's tables give Ice Lake none and `icelake` keeps
that answer (the Ice Lake-SP here measured like Skylake). The last column
is the register-to-register case of "suboptimal SSE MOV opcode", which
needs no gate.

## JIT output

A JIT has no object file: its code lives in an anonymous mapping that
disappears with the process, which is why every measurement in this project's
backlog that mentions a JavaScript engine was made by reading disassembly text
rather than by running the tool. `tools/` converts what an engine can be made
to hand over into an ELF object x86lint scans like any other, so the whole
check table applies to JIT output:

* `tools/v8dump2elf.py` reads a V8 `--print-opt-code` listing, which already
  carries the encoding bytes, so nothing has to be patched. `d8
  --print-opt-code bench.js | python3 tools/v8dump2elf.py - -o v8.elf` and
  then `./x86lint -m v8 v8.elf`; the `-m v8` flag is what tells the linter
  that R13 holds a 4 GB-aligned pointer-compression cage base, which is the
  invariant the `OR`-into-address fold rests on.
* `tools/jitdump2elf.py` reads a container of raw code blobs --
  `"X86J" | u64 address | u32 code size | u32 name size | name | code`,
  concatenated with no file header, so a dump from a process that was killed
  still parses up to its truncation. `tools/spidermonkey-jitdump.patch` adds
  the writer to `jit::Linker::newCode`, which every JS blob passes through --
  Ion, Baseline, RegExp and the trampolines -- and a second call in
  `wasm::CodeBlock::initialize`, which every wasm block reaches once it is
  linked, so both wasm tiers and their stubs are recorded too. Each process
  writes `<path>.<pid>`, which is what lets a whole Firefox be dumped rather
  than only a shell: the parent and every content process link JIT code, and
  one shared file would be truncated by each of them. JavaScriptCore's
  `LinkBuffer` takes the same few lines, and the record is the whole
  interface. `--raw` reads a bare blob, which is what SpiderMonkey's
  `disnative(f, "file")` writes for one function with nothing patched at all.
  Both converters leave a blob's inline pointers -- its switch tables and
  the targets of its extended jump table -- outside the symbol ranges
  x86lint scans, because eight bytes of code pointer decode into whatever
  the heap address spells and none of it shows in the undecodable-byte
  count; in a browser that was 17.5% of the raw figure.
  `tools/jitdump2elf.py` also reads perf's own `jit-PID.dump`, which V8
  writes under `--perf-prof` with no patch and no disassembler build: every
  `JIT_CODE_LOAD` record, builtins and bytecode handlers included.
* `tools/jetstream3/run-browser.sh` runs JetStream 3 in a headless Firefox
  built with the patch, serving the checkout on loopback and taking the
  driver's own `POST /report` as the end, and leaves one dump per process;
  `run-shell.sh` does the same in the `js` shell. `tools/jitdumpstats.py`
  turns the dumps into the per-process, per-tier and per-check tables the
  write-up below is made of, streaming `-v` text because a browser tab's
  findings do not fit in `--json`.
* `tools/jitperf.py` weights the findings by how often their code runs. It
  reads a `perf inject --jit` directory -- the profile and the
  `jitted-PID-N.so` objects perf writes for each code object an engine
  reported through its jitdump (`d8 --perf-prof`) -- gives every instruction
  of a sampled object its basic block's mean samples per instruction, scans
  the same objects with `--json`, and ranks each tier's checks by the share
  of the tier's executed instructions their findings name, next to their
  static counts and with the hottest sites. On AMD, `perf record -e
  ibs_op/swfilt=1,cnt_ctl=1/u -k mono` samples precise instructions by
  dispatched op, unprivileged; the tool's docstring has the whole recipe.
  perf's objects keep a code object's inline jump tables, which x86lint
  masks from the dispatch that reads them
  ([design.md](design.md#what-the-driver-scans)).
  Static counts rank checks poorly. On JetStream 3 in V8, oversized ADD/SUB
  one is the most common finding in the builtins (662) while oversized
  branch displacement names the most of their executed instructions; in
  TurboFan's code the stale VEX merge operand has 1,863 findings against
  the branches' 25,884 but names a third as many executed instructions;
  and in the bytecode handlers the 11 MOV copy foldable findings name 1.5%
  of the executed instructions, more than any other check.
  It joins ahead-of-time code too, which is what
  [issue #18](https://github.com/gaul/x86lint/issues/18) asked for: any
  other ELF file the profile names is a tier of its own. Those samples are
  placed by the file offset perf reports (`perf script -F dsoff`),
  translated through the program headers, because perf and objdump read
  different symbol tables from a stripped distribution library and disagree
  about where its functions start. A profile with no JIT in it needs only
  `perf record -o perf.data -- prog` and `jitperf.py . --data perf.data`.
  On a Python workload of JSON, regex and sorting, libpython3.15 takes 81%
  of the samples and 135 of its 10,111 findings are in code that ran; they
  name 1.5% of its executed instructions, three quarters of that from
  oversized ADD/SUB one, hottest in the regex matcher.

Both write one section per code object at the address the engine compiled it
to, so a finding cross-references straight back into the dump, and separate
sections stop a window peephole from walking off one code object into the
next. Each section gets an `STT_FUNC` symbol naming the tier and, where the
engine reveals it, the JS function -- so the by-function table is a per-tier
breakdown and `-v` names the holder.

What they found, over Octane 9 and ARES-6 on both engines -- 10.4M
instructions of JIT output, against the same engines' own compiled code --
is written up as "JIT corpora" in [TODO.md](TODO.md). The headline is that
JIT code carries six to nine times the findings per instruction that AOT
code does, and that **one check is nearly all of the difference**: oversized
branch displacement runs 33-59 per thousand instructions against 0.12-0.42
in compiled binaries. Every one of those 464,860 findings is a *forward*
branch and none is backward, because both assemblers shorten a jump to an
already-bound label and neither can know the distance to one that is not yet
bound. Take that class out and JIT and AOT code are within a factor of two
of each other, which is the reassuring half: the check table needs no JIT
dialect. A whole headless Firefox on JetStream 3 -- 383 MB of code in the
benchmark tab, both wasm tiers included -- gave the same picture at 35
times the size ("JetStream 3 in Firefox" in [TODO.md](TODO.md)), and two
things a shell cannot show: a tab is 2,082 copies of the runtime's
trampolines, one per Worker, and the three classes the engine writes on
purpose and a linter reads as waste -- `movabs` patch placeholders,
`or r14, 0` slow-call markers and `jmp -1` far-jump slots -- are 6-7% of
the findings and account for every "backward" branch.
