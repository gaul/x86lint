# x86lint

x86lint examines x86-64 machine code to find suboptimal encodings and sequences.
For example, `add eax, 1` can encode with either an 8- or 32-bit immediate:

```
83C0 01
81C0 01000000
```

Using the former can result in smaller and faster code.  x86lint can help
compiler writers generate better code and documents the complexity of x86.

## Implemented analyses

Each row links to its full description -- the encoding or sequence it
matches, what the rewrite saves, and the soundness argument that licenses
it -- in [analyses.md](analyses.md). Candidate checks not yet implemented,
with the corpus populations that argue for or against each, live in
[TODO.md](TODO.md).

<details>
<summary>All 100+ analyses (click to expand)</summary>

| Analysis | Rewrite |
| --- | --- |
| [ADD foldable into LEA](analyses.md#add-foldable-into-lea) | one `LEA` carrying the ADD's term, where the result stays within two components |
| [ADD foldable into memory](analyses.md#add-foldable-into-memory) | fold the pointer arithmetic into the consumer's `base+index*scale+disp` |
| [AND+MOVZX foldable](analyses.md#andmovzx-foldable) | one `AND` of the whole register |
| [AVX-SSE transition](analyses.md#avx-sse-transition) | `VZEROUPPER` after the last 256-bit use, or the VEX spelling of the SSE code |
| [bit-cast routed through a frame slot](analyses.md#bit-cast-routed-through-a-frame-slot) | `MOVD`/`MOVQ` between the register files, without the slot |
| [branch to the next instruction](analyses.md#branch-to-the-next-instruction) | delete; control arrives there either way |
| [CAS loop foldable into LOCK op](analyses.md#cas-loop-foldable-into-lock-op) | `LOCK OR`/`AND`/`XOR` |
| [CMOV+MOV foldable](analyses.md#cmovmov-foldable) | `CMOVNcc a, b` in place of `CMOVcc b, a ; MOV a, b` while b is dead |
| [CMP foldable into SUB](analyses.md#cmp-foldable-into-sub) | the later `SUB` in the `CMP`'s place, ahead of the branch |
| [constant condition after immediate](analyses.md#constant-condition-after-immediate) | delete the compare; the `Jcc`/`CMOVcc`/`SETcc` reading it has one outcome |
| [constant condition after zeroing](analyses.md#constant-condition-after-zeroing) | same, the tested register being provably zero at any width |
| [dead compare](analyses.md#dead-compare) | delete it; nothing reads the flags it sets |
| [dead store to a frame slot](analyses.md#dead-store-to-a-frame-slot) | delete the first of two stores to the slot |
| [IBT-bypassing NOTRACK call](analyses.md#ibt-bypassing-notrack-call) | review item: a deliberately untracked forward edge, not a rewrite |
| [LEA foldable into memory](analyses.md#lea-foldable-into-memory) | fold the address into the consumer's memory operand |
| [length-changing prefix stall](analyses.md#length-changing-prefix-stall) | 32-bit operands; advisory, and the imm8 narrowing removes it by itself |
| [load foldable into ALU](analyses.md#load-foldable-into-alu) | `ADD reg, [mem]` and the rest of the two-operand forms |
| [load foldable into commuted vector op](analyses.md#load-foldable-into-commuted-vector-op) | swap the commutative VEX instruction's sources and fold the load into the second |
| [load foldable into compare](analyses.md#load-foldable-into-compare) | `CMP [mem], imm` / `TEST` |
| [load foldable into extend](analyses.md#load-foldable-into-extend) | `MOVZX`/`MOVSX reg, byte [mem]` |
| [load foldable into vector op](analyses.md#load-foldable-into-vector-op) | fold the load into the SIMD instruction's source operand |
| [load foldable into vector transfer](analyses.md#load-foldable-into-vector-transfer) | `MOVD`/`MOVQ`/`CVTSI2SD xmm, [mem]` |
| [load of a just-stored value](analyses.md#load-of-a-just-stored-value) | `MOV rD, rS` from the register the frame slot was stored from |
| [load of a value the register still holds](analyses.md#load-of-a-value-the-register-still-holds) | delete the frame-slot load; its destination already holds the bytes |
| [NEG foldable into ADD/SUB](analyses.md#neg-foldable-into-addsub) | `SUB`/`ADD` of the original |
| [missing ANDN (only with `-m bmi1`)](analyses.md#missing-andn-only-with--m-bmi1) | `ANDN` |
| [missing APX NDD (only with `-m apx`)](analyses.md#missing-apx-ndd-only-with--m-apx) | the EVEX new-data-destination form, dropping the copy |
| [missing APX SETZU (only with `-m apx`)](analyses.md#missing-apx-setzu-only-with--m-apx) | the zero-upper `SETcc`, dropping the `MOVZX` |
| [missing BLSI (only with `-m bmi1`)](analyses.md#missing-blsi-only-with--m-bmi1) | `BLSI` |
| [missing BLSMSK (only with `-m bmi1`)](analyses.md#missing-blsmsk-only-with--m-bmi1) | `BLSMSK` |
| [missing BLSR (only with `-m bmi1`)](analyses.md#missing-blsr-only-with--m-bmi1) | `BLSR` |
| [missing BTS/BTR/BTC](analyses.md#missing-btsbtrbtc) | one bit-test instruction for a shifted 1 ORed, XORed or ANDed out |
| [missing BZHI (only with `-m bmi2`)](analyses.md#missing-bzhi-only-with--m-bmi2) | `BZHI`, when the count is below the width; advisory |
| [missing MOVBE (only with `-m movbe`)](analyses.md#missing-movbe-only-with--m-movbe) | `MOVBE` |
| [missing MULX (only with `-m bmi2`)](analyses.md#missing-mulx-only-with--m-bmi2) | `MULX`, dropping the move out of the fixed register |
| [missing BSF/BSR dependency break](analyses.md#missing-bsfbsr-dependency-break) | insert `XOR dst, dst` ahead of it, where a `CMOVZ` or `JZ` replaces the zero case |
| [missing POPCNT dependency break](analyses.md#missing-popcnt-dependency-break) | insert `XOR dst, dst` ahead of it |
| [missing SSE dependency break](analyses.md#missing-sse-dependency-break) | insert `XORPS dst, dst` ahead of it; advisory |
| [stale VEX merge operand](analyses.md#stale-vex-merge-operand) | name the data source, or a dead register, as the merge operand |
| [merging scalar move](analyses.md#merging-scalar-move) | `MOVAPS`; advisory |
| [merging narrow move](analyses.md#merging-narrow-move) | `MOVZX`, or `MOVSX` where the sign is wanted |
| [missing SHLX/SHRX/SARX (only with `-m bmi2`)](analyses.md#missing-shlxshrxsarx-only-with--m-bmi2) | `SHLX`/`SHRX`/`SARX`, which write no flags |
| [MOV constant foldable](analyses.md#mov-constant-foldable) | fold the constant into the consumer's immediate |
| [MOV+ADD foldable to LEA](analyses.md#movadd-foldable-to-lea) | one non-destructive `LEA` |
| [MOV+AND foldable to TEST](analyses.md#movand-foldable-to-test) | `TEST` of the original, when the copy is ANDed only for the flags |
| [MOV copy foldable](analyses.md#mov-copy-foldable) | the copy's readers read its source; delete the copy |
| [MOVZX/MOVSX to 16-bit register](analyses.md#movzxmovsx-to-16-bit-register) | the 32-bit destination, a byte shorter, when bits 16-63 are dead |
| [OR foldable into memory (only with `-m v8`)](analyses.md#or-foldable-into-memory-only-with--m-v8) | fold V8's decompressed pointer into the consumer's addressing mode |
| [oversized ADD/SUB 128](analyses.md#oversized-addsub-128) | the imm8 form of the opposite operation |
| [oversized ADD/SUB one](analyses.md#oversized-addsub-one) | `INC`/`DEC`, while CF is dead |
| [oversized AND/OR/XOR immediate](analyses.md#oversized-andorxor-immediate) | the byte register, or the word register with an imm8 |
| [oversized branch displacement](analyses.md#oversized-branch-displacement) | the rel8 form |
| [oversized CMP 128](analyses.md#oversized-cmp-128) | `CMP x, 127` with the non-strict branch (or -128 with the strict one) |
| [oversized CMP after SHR](analyses.md#oversized-cmp-after-shr) | `SAR`, so the constants the shifted value is compared with fit an imm8 |
| [oversized displacement](analyses.md#oversized-displacement) | the disp8 form |
| [oversized EVEX encoding](analyses.md#oversized-evex-encoding) | the VEX encoding of the same operation |
| [oversized immediates](analyses.md#oversized-immediates) | the sign-extended imm8 form |
| [oversized LEA width](analyses.md#oversized-lea-width) | drop the REX.W, while bits 63:32 are dead |
| [oversized MOV encoding](analyses.md#oversized-mov-encoding) | the `B8+r` immediate-to-register form |
| [oversized TEST immediate](analyses.md#oversized-test-immediate) | `TEST AL, imm8`, or `TEST AH, imm8` for a mask within bits 15:8 |
| [oversized VEX displacement (only with `-m avx512`)](analyses.md#oversized-vex-displacement-only-with--m-avx512) | the EVEX encoding, whose disp8\*N carries the displacement in one byte |
| [oversized VEX encoding](analyses.md#oversized-vex-encoding) | the two-byte VEX prefix |
| [oversized XCHG encoding](analyses.md#oversized-xchg-encoding) | the one-byte `90+r` accumulator form |
| [redundant ADD/SUB zero](analyses.md#redundant-addsub-zero) | `TEST`, or remove |
| [redundant CMOVcc reg, reg](analyses.md#redundant-cmovcc-reg-reg) | remove; a conditional move onto itself |
| [redundant AND immediate](analyses.md#redundant-and-immediate) | `TEST reg, reg` |
| [redundant bit-scan default](analyses.md#redundant-bit-scan-default) | delete the MOV; needs `-t skylake` or later |
| [redundant CMP after ADD](analyses.md#redundant-cmp-after-add) | delete the `CMP`; the `ADD`'s carry already says whether the sum wrapped |
| [redundant CMP after SUB](analyses.md#redundant-cmp-after-sub) | delete the `CMP`; the `SUB` of a copy already compared the same operands |
| [redundant MOV constant](analyses.md#redundant-mov-constant) | delete; the destination already holds it |
| [redundant MOV reg, reg](analyses.md#redundant-mov-reg-reg) | remove |
| [redundant OR/XOR zero](analyses.md#redundant-orxor-zero) | `TEST`, or remove |
| [redundant zero-extension](analyses.md#redundant-zero-extension) | drop it; the producer already zeroed those bits |
| [redundant re-extension](analyses.md#redundant-re-extension) | remove the second extension |
| [redundant reload](analyses.md#redundant-reload) | `MOV rD, rS` from the register still holding the frame slot's value |
| [redundant shift/rotate by zero](analyses.md#redundant-shiftrotate-by-zero) | remove |
| [redundant TEST after flags](analyses.md#redundant-test-after-flags) | delete the `TEST`; the ALU before it already set the flags |
| [redundant TEST after SETcc](analyses.md#redundant-test-after-setcc) | branch on the compare's flags directly |
| [redundant TEST after shift](analyses.md#redundant-test-after-shift) | branch on the shift's flags directly |
| [redundant TEST immediate](analyses.md#redundant-test-immediate) | `TEST reg, reg` |
| [SETcc+ADD foldable to ADC/SBB](analyses.md#setccadd-foldable-to-adcsbb) | `ADC reg, 0` or `SBB reg, 0` (-1 after `SETAE`), with no `SETcc` or `MOVZX` |
| [shift pair foldable into extend](analyses.md#shift-pair-foldable-into-extend) | `MOVSX`/`MOVZX` |
| [SHR+zero-extension foldable](analyses.md#shrzero-extension-foldable) | `SHR r32, k` alone, when the extension keeps just the bits a 32-bit shift leaves |
| [split compare/branch pair](analyses.md#split-comparebranch-pair) | move the instruction between a `CMP`/`TEST` and its `Jcc` above the compare, so the pair fuses |
| [store of a value the slot already holds](analyses.md#store-of-a-value-the-slot-already-holds) | delete the frame-slot store; the slot already holds those bytes |
| [store-forwarding stall](analyses.md#store-forwarding-stall) | keep the value in registers, or store it whole; advisory |
| [repeated conditional branch](analyses.md#repeated-conditional-branch) | delete the second; it reads the flags the first found false |
| [rematerialized constant](analyses.md#rematerialized-constant) | `MOV rD, rS`; needs `-t skylake` or `-t zen` |
| [suboptimal AND immediate](analyses.md#suboptimal-and-immediate) | `MOVZX` |
| [suboptimal AND zero](analyses.md#suboptimal-and-zero) | `XOR reg, reg` |
| [suboptimal BE/A compare](analyses.md#suboptimal-bea-compare) | swap the `CMP`'s operands, or compare against C+1, so `CMOVBE`/`CMOVA` and `SETBE`/`SETA` become their one-uop B/AE forms |
| [suboptimal CMP zero](analyses.md#suboptimal-cmp-zero) | `TEST reg, reg` |
| [suboptimal CMP one](analyses.md#suboptimal-cmp-one) | `TEST reg, reg` with the equality branch |
| [suboptimal IMUL constant](analyses.md#suboptimal-imul-constant) | `LEA`, `SHL`, `MOV`, `NEG` or `XOR`, by the multiplier |
| [suboptimal lane-0 extract](analyses.md#suboptimal-lane-0-extract) | `MOVD`/`MOVQ`/`MOVSS` |
| [suboptimal LEA](analyses.md#suboptimal-lea) | `MOV`, or `ADD` while the flags are dead |
| [suboptimal MOV zero](analyses.md#suboptimal-mov-zero) | `XOR reg, reg`, while the flags are dead |
| [suboptimal OR/AND reg, reg](analyses.md#suboptimal-orand-reg-reg) | `TEST reg, reg` |
| [suboptimal SETcc inversion](analyses.md#suboptimal-setcc-inversion) | the complementary `SETcc` |
| [suboptimal SETcc zero-extension](analyses.md#suboptimal-setcc-zero-extension) | zero the register ahead of the flag-setter; advisory |
| [suboptimal SHL one](analyses.md#suboptimal-shl-one) | `ADD reg, reg` |
| [suboptimal SSE MOV opcode](analyses.md#suboptimal-sse-mov-opcode) | `MOVAPS`/`MOVUPS` |
| [suboptimal SSE zero idiom](analyses.md#suboptimal-sse-zero-idiom) | `XORPS` |
| [suboptimal SUB reg, reg](analyses.md#suboptimal-sub-reg-reg) | `XOR reg, reg`, which every core recognizes as independent |
| [suboptimal VEX operand order](analyses.md#suboptimal-vex-operand-order) | swap the sources, or the other-direction move, for the two-byte VEX prefix |
| [suboptimal VPERMILPS](analyses.md#suboptimal-vpermilps) | `VSHUFPS`/`VSHUFPD` with the source twice, for the two-byte VEX prefix |
| [suboptimal XOR immediate](analyses.md#suboptimal-xor-immediate) | `NOT`, while the flags are dead |
| [undefined flag read](analyses.md#undefined-flag-read) | review item: a branch, `SETcc`, `CMOVcc`, `ADC` or `SBB` reads a flag its last writer left undefined |
| [unneeded explicit immediate](analyses.md#unneeded-explicit-immediate) | the implied-operand form |
| [unneeded explicit register](analyses.md#unneeded-explicit-register) | the accumulator form |
| [unneeded LOCK prefix on XCHG](analyses.md#unneeded-lock-prefix-on-xchg) | drop the prefix; `XCHG` with memory is already atomic |
| [unneeded MOVSX](analyses.md#unneeded-movsx) | `CWDE`/`CBW` |
| [unneeded MOVSXD](analyses.md#unneeded-movsxd) | `CDQE` |
| [unneeded REP prefix on RET](analyses.md#unneeded-rep-prefix-on-ret) | drop the prefix |
| [unneeded REX prefix](analyses.md#unneeded-rex-prefix) | drop the prefix |
| [unneeded SIB byte](analyses.md#unneeded-sib-byte) | the plain modrm form |
| [unneeded zero displacement](analyses.md#unneeded-zero-displacement) | drop the displacement |
| [unprobed stack allocation](analyses.md#unprobed-stack-allocation) | review item: a frame of more than a page allocated in one `SUB`, unprobed |
| [unwind info mismatch](analyses.md#unwind-info-mismatch) | review item: a call made with `.eh_frame`'s frame address out of step with the stack pointer or the frame pointer, or with a callee-saved register overwritten and unrecorded |

</details>

Besides the lint scan, x86lint has modes that measure a whole binary rather
than report rewrites. Each replaces the lint scan, except `-e`, which runs
beside it; [modes.md](modes.md) describes them.

| Mode | Reports |
| --- | --- |
| [`-e`, `--endbr`](modes.md#endbr64-cet-ibt-verification--e---endbr) | whether every indirect-branch target the binary evidences has the `ENDBR64` landing pad its IBT note promises |
| [`-i`, `--isa`](modes.md#isa-census--i---isa) | instructions by ISA extension and x86-64 psABI level, against the binary's GNU property ISA note |
| [`-r`, `--registers`](modes.md#register-census--r---registers) | which registers the code names, in what role and at what width, and what the register numbers cost in encoding bytes |
| [`-c`, `--constants`](modes.md#constant-census--c---constants) | the immediates the code carries, their encoding cost, and which a function carries more than once |
| [`-o`, `--offsets`](modes.md#offset-census--o---offsets) | the field offsets memory operands carry, their encoding cost, and what pointing the base register into the object would recover |
| [`-n`, `--inlining`](modes.md#inlining-census--n---inlining) | where direct calls go, and how many reach functions so small that the call is most of the cost |
| [`-j`, `--jcc`](modes.md#jcc-erratum-audit--j---jcc) | whether the binary was built with the assembler padding that avoids Skylake's JCC erratum |
| [`-z`, `--zext`](modes.md#zero-extension-audit--z---zext) | 64-bit values read both as 32 and as 64 bits: a heuristic for zero-extensions a JIT elided wrongly |
| [`-s`, `--thunks`](modes.md#speculation-thunk-audit--s---thunks) | whether indirect branches and returns go through retpoline and return thunks |
| [`-p`, `--properties`](modes.md#build-property-audit--p---properties) | what each function's code shows of the build: stack protector, frame pointers, `ENDBR64`, stack-clash probes, FORTIFY, alignment, compiler fingerprints |

## Compilation

First install the Intel x86 encoder decoder:

```
git clone https://github.com/intelxed/xed.git xed
git clone https://github.com/intelxed/mbuild.git mbuild
cd xed
./mfile.py install --install-dir=kits/xed-install
```

Next build x86lint:

```
git clone https://github.com/gaul/x86lint.git x86lint
cd x86lint
XED_PATH=/path/to/xed make all
```

The driver links liblzma (`xz-devel` on Fedora, `liblzma-dev` on Debian) to
read MiniDebugInfo. `XED_PATH=/path/to/xed make check` runs the unit suite, the driver tests and
the report snapshots; on an x86-64 host `make rwfuzz-test` also runs each
finding's rewrite natively against the original. [Tests](design.md#tests)
describes both.

## Usage

x86lint is intended to be part of compiler test suites, which should
`#include "x86lint.h"` and link `libx86lint.a`. Pass the just-emitted machine
code to `check_instructions`; its return value is the number of opportunities
found, which a test can assert is zero:

```c
#include "x86lint.h"

// inst/len: the x86-64 bytes to check (e.g. a function the compiler just
// emitted). Returns the opportunity count (0 == clean). An undecodable byte
// is skipped and the scan resyncs rather than failing, since executable input
// can interleave data with code.
int lint(const uint8_t *inst, size_t len)
{
    xed_tables_init();
    return check_instructions(inst, len, /*vaddr=*/0, /*verbose=*/false,
                              /*summary=*/NULL, /*extensions=*/0,
                              /*on_finding=*/NULL, /*ctx=*/NULL);
}
```

The optional `summary` accumulates a by-type tally across one or more runs
(`x86lint_summary_create` / `_print` / `_destroy`; pass `NULL` to skip it),
and `verbose` controls whether each opportunity is printed as it is found.
`x86lint_summary_skipped` reports how many undecodable bytes were skipped, so
incomplete coverage of a data-laden section is not mistaken for a clean scan.
`extensions` is a bitwise OR of `enum x86lint_extensions` values
(`X86LINT_EXT_BMI1`, `X86LINT_EXT_BMI2`) declaring which instruction-set
extensions the code's target supports; checks that suggest an instruction
from one of those sets run only when its bit is enabled, and 0 keeps the scan
to baseline x86-64.

The optional `on_finding` callback is called once per opportunity, with `ctx`
as its first argument, the finding's name, the absolute address of the
offending instruction (the `vaddr` argument plus the finding's offset), and
that instruction's decoded form and raw encoding, and the absolute
addresses of the rest of a multi-instruction finding's window (none for a
single instruction). Where the summary answers
"how many of each kind", the callback answers "which instruction, at what
address" -- the form needed to join findings against anything else keyed by
address, such as an execution profile that weights each opportunity by how
often the instruction it names actually runs. It is independent of both
`summary` and `verbose`, so a consumer wanting only the per-finding stream
passes `NULL` for the summary and `false` for verbose. The driver's `--json`
mode is built on it.

x86lint can also read arbitrary 64-bit ELF executables directly:

```console
$ ./x86lint /bin/ls                            # the lint scan
$ ./x86lint --verbose --function main /bin/ls  # each finding, in one function
$ ./x86lint --constants /usr/lib64/libc.so.6   # the constant census
```

Every option has a long name and a one-letter alias, and `x86lint --help`
prints the table. The letters shared with armlint (`-v`, `-A`, `-f`, `-i`,
`-c`, `-m`, `-a` and `--json`) mean the same thing in both tools, and so do
their long names. A value follows its option as the next argument or joined
with `=` (`--function=main`).

| option | effect |
| --- | --- |
| `-v`, `--verbose` | print each finding with its disassembly |
| `-A`, `--all-bytes` | scan every byte, not only the sized functions |
| `-f FUNC`, `--function FUNC` | scan only the function named FUNC |
| `-e`, `--endbr` | also verify the CET IBT landing pads |
| `-i`, `--isa` | an ISA census in place of the lint scan |
| `-r`, `--registers` | a register census |
| `-c`, `--constants` | a constant census |
| `-o`, `--offsets` | an offset census |
| `-n`, `--inlining` | an inlining census |
| `-j`, `--jcc` | a JCC-erratum audit |
| `-z`, `--zext` | a zero-extension audit (heuristic) |
| `-s`, `--thunks` | a speculation-thunk audit |
| `-p`, `--properties` | a build-property audit |
| `--json` | the findings and verdicts as JSON on stdout |
| `-m EXT`, `--assume EXT` | the target has EXT: `bmi1`, `bmi2`, `movbe`, `apx` or `avx512`; `v8` asserts V8's register conventions |
| `-t TARGET`, `--tune TARGET` | `generic`, `sandybridge`, `skylake`, `icelake`, `sapphirerapids`, `zen` or `silvermont` |
| `-a KIND`, `--enable KIND` | also report the `advisory`, `security` or `all` finding classes |
| `-h`, `--help` | print this table |

By default the scan covers the binary's sized function symbols, from
`.symtab` or from the MiniDebugInfo Fedora leaves in `.gnu_debugdata`; a
binary with neither is scanned whole. Instructions a relocation will rewrite,
jump tables a JIT wrote into its code, and the linker's `.plt` sections are
always left out. `-A` scans every byte.
[What the driver scans](design.md#what-the-driver-scans) gives the reasons.

By default x86lint prints only a summary -- the opportunities grouped by type
and sorted by prevalence -- followed by a total and the number of
instructions scanned:

```console
$ ./x86lint /bin/ls
Optimization opportunities by type:
     169  oversized ADD/SUB one
     105  oversized immediate
       8  oversized branch displacement

282 optimization opportunities in 22705 instructions
```

Pass `-v` to also print each opportunity -- its one-line disassembly plus the
offending encoding -- ahead of the summary:

```console
$ ./x86lint -v /bin/ls
== section 5 .text: vaddr 0x2100, 1077514 bytes ==
oversized immediate at offset: 0x14: push 0x0
  68 00 00 00 00
...
```

Offsets are relative to the section being scanned, so the banner names each
one and gives the address to add to place a finding in a disassembly. A
binary can hold several executable sections -- a BOLT-processed library keeps
the functions it did not move in `.bolt.org.text` beside those it moved into
`.text` -- and without the banner their offsets are indistinguishable.

When the binary kept its symbols, findings are also attributed to the
function that holds them: each `-v` line gains a `(name+0xoff)` suffix
that jumps straight to the site in a disassembler, and the summary adds
a by-function companion table -- the top ten offenders, the tail summed
into a residue line -- so a whole-binary count reads as "and here is
where to start":

```console
Optimization opportunities by function:
     356  __strcasecmp_l_sse2
     356  __strncasecmp_l_sse2
     252  __strcmp_sse2
     ...
   49334  in 32480 more functions
```

Attribution uses sized function symbols only; a finding in code reached
through an unsized assembly label lands in an honest
`outside every function range` row rather than the wrong neighbor.

Pass `-f NAME` (`--function NAME`) to restrict the scan to the one function
named NAME -- "lint just this function". Unlike the default restriction, `-f`
also draws on the dynamic symbol table, so naming an exported function of a
stripped library works; every sized symbol spelled NAME is scanned (a
versioned export like glibc's two `memcpy`s has several sites), and the
count line reflects only their instructions. `-f` combines with `-i`
for a per-function census; see [ISA census](modes.md#isa-census--i---isa).

Pass `-m bmi1`, `-m bmi2`, `-m movbe`, `-m apx` and/or `-m avx512`
(`--assume`) to declare that the binary's target supports those
instruction-set extensions, enabling the checks that suggest replacing a
baseline sequence with an instruction from that set (missing ANDN, missing
BLSI, missing BLSMSK, missing BLSR, missing BZHI, missing SHLX/SHRX/SARX,
missing MOVBE, missing APX NDD, missing APX SETZU, oversized VEX
displacement). `-m avx512` means the AVX-512 subsets of x86-64-v4 (F, CD,
BW, DQ and VL). These are
opt-in because the finding is only actionable when the target guarantees the
extension: a distro binary built for x86-64-v2 could not have used ANDN however
clear the opportunity, and inferring availability from the surrounding bytes is
unsound for binaries like glibc that keep baseline code and CPU-dispatched
BMI-rich variants in the same section. The flags are independent, matching
their CPUID feature bits: `-m bmi2` does not imply `-m bmi1`.

`-m v8` is a knowledge bit rather than an ISA bit, and is armlint's flag
of the same name: it asserts a runtime invariant of the scanned code,
that R14 holds V8's pointer-compression cage base, which is 4 GB aligned
so its low 32 bits are zero. It enables OR foldable into memory, which is
unsound for arbitrary code and stays silent without it. Pass it when
scanning V8's JIT output or its embedded builtins; never for an ordinary
binary.

Pass `-t generic|sandybridge|skylake|icelake|sapphirerapids|zen|silvermont` (`--tune`) to name
the microarchitecture the code is tuned for. This is a different axis from
`-m`: that says whether an encoding *exists* on the target, where `-t` says
whether a rewrite is *worth making* there, and several of x86lint's are not
worth it everywhere. The default, `generic`, assumes every documented penalty
applies at once, so it reports the rewrites that pay on every core and
withholds the ones that only sometimes do.
[Tuning targets](design.md#tuning-targets--t) lists the rewrites it decides.

Pass `-a advisory`, `-a security`, `-a correctness` or `-a all` (`--enable`)
to report the finding classes the default scan withholds. The default reports
only verified rewrites. An **advisory** finding is a real improvement whose
fix the tool cannot verify; a **security** finding is a review item, such as a
NOTRACK call or an unprobed stack allocation, rather than a rewrite; a
**correctness** finding says the code looks wrong rather than long: a read
of a flag the previous writer left undefined, or an unwind table that
disagrees with the code at a call.
[Finding classes](design.md#finding-classes--a) says which checks are in
each and why.

Pass `--json` to replace the human report with the findings as a JSON
document, one object per line inside a `findings` array:

```console
$ ./x86lint --json /bin/ls
{"file": "/bin/ls",
  "findings": [
    {"vaddr": 8468, "check": "oversized immediate", "section": ".text", "length": 5, "bytes": "6800000000", "text": "push 0x0"},
    ...
  ],
  "instructions": 22705,
  "skipped": 0,
  "opportunities": 282
}
```

`vaddr` is the instruction's absolute address, so findings join against an
execution profile; the verdict modes add objects of their own.
[JSON output](design.md#json-output---json) describes the document.

Several files may be named. Each gets the report it would get alone, headed
`==> FILE <==`, and a lint run closes with the findings of all of them by
type -- the corpus question a distribution survey asks. Under `--json` the
documents are the elements of one array, a file that could not be read
leaving no element. The exit status is the worst any file earned.

The exit status follows the grep convention -- 0 for a clean scan, 1 when any
opportunity is found, 2 on a tool failure (unreadable or malformed input) --
so x86lint can gate a compiler test suite and CI can tell a dirty scan from a
broken run. `-e` findings set the exit status like any other; the `-i`, `-r`,
`-c` and `-n` censuses never set it, the `-j` audit sets it only under `-t skylake`
(the one target that has the erratum), the `-s` audit only for a mitigation
left incomplete, and the `-p` audit never.

## Design

x86lint is a peephole analyzer: a linear sweep that decodes each instruction
with Intel XED and matches it, or a short window of instructions, against a
table of checks. Soundness comes before recall, since a wrong rewrite is
worse than a missed one, so every check errs toward false negatives.

* An undecodable byte is skipped and the sweep resynchronizes. A
  multi-instruction finding is withdrawn when a branch target, or an
  `ENDBR64`, lands inside its window.
* A rewrite that changes the flags written, or the upper half of a register,
  is reported only when a bounded forward walk proves those dead; every
  uncertainty resolves toward live.
* A finding may delete or replace a memory access only to a frame slot,
  which no other thread or device can observe.
* `make check` compares the instruction facts these gates rely on with XED's
  own records for every iform it knows.

[design.md](design.md) gives the full argument, the driver's exclusions and
the test layers.

## Tools

`tools/` holds the research utilities behind the check backlog and the
distribution surveys, built with `XED_PATH=/path/to/xed make tools`.
[tools.md](tools.md) describes each.

| Tool | Does |
| --- | --- |
| `shapescan` | sizes a named candidate check with the rewrite's own gates |
| `pairscan` | counts adjacent-instruction pairs by normalized shape |
| `defuse` | profiles block-local def-to-use distances |
| `cohere` | measured whether per-instruction signals tell real instructions from decoded data; they do not |
| `framescan` | bounds what a frequency-aware stack-slot order would save in displacement bytes |
| `rwfuzz` | runs each finding's rewrite natively against the original (`make rwfuzz-test`) |
| `ubench`, `ec2bench.sh` | time a rewrite's before and after in core cycles, locally or on EC2 instance types |
| `cetblame.py` | names the compilation units that cost a binary its IBT or SHSTK marker |
| `flagcensus.py` | counts compilation units by the hardening flags GCC recorded for them |
| `split.py` | splits a mixed C++/Rust binary's findings by language |
| `asmcc`, `asmscan.py` | mark where a C build's inline asm lands, and split x86lint's findings into asm and compiler code |
| `v8dump2elf.py`, `jitdump2elf.py` | turn a JIT's code dumps into an ELF object the driver scans |
| `jitdumpstats.py`, `jitperf.py` | tabulate JIT findings, and weight findings, JIT or ahead-of-time, by a `perf` profile |

## Found with x86lint

Commits that credit x86lint, by project:

* [Firefox (SpiderMonkey)](https://github.com/mozilla-firefox/firefox/search?q=x86lint&type=commits)
* [Go](https://github.com/golang/go/search?q=x86lint&type=commits)
* [LLVM](https://github.com/llvm/llvm-project/search?q=x86lint&type=commits)
* [V8](https://github.com/v8/v8/search?q=x86lint&type=commits)
* [WebKit (JavaScriptCore)](https://github.com/WebKit/WebKit/search?q=x86lint&type=commits)

## References

* [Analyzing AArch64 and x86-64 machine code with armlint and x86lint](https://gaul.org/talks/analyzing-aarch64-and-x86-64-machine-code.pdf) - LLVM Developers' Meeting talk
* [armlint](https://github.com/gaul/armlint) - AArch64 equivalent of x86lint
* [riscvlint](https://github.com/gaul/armlint) - RISC-V equivalent of x86lint
* [Agner Fog optimization guide](https://www.agner.org/optimize/)
* [Intel instruction set reference](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-instruction-set-reference-manual-325383.pdf)
* [Intel optimization manual](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-optimization-manual.pdf)
* [uops.info](https://uops.info/) — machine-measured latency/throughput/port data per instruction and microarchitecture
* [Intel x86 encoder decoder](https://github.com/intelxed/xed) - library to parse instructions

## License

Copyright (C) 2018 Andrew Gaul

Licensed under the Apache License, Version 2.0
