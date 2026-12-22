# x86lint design

How x86lint decides that a finding is sound, what the driver scans and
leaves out, and how the test suite holds it to that. The
[README](README.md) covers building and running it;
[analyses.md](analyses.md) states each check's own argument.

## Soundness model

x86lint is a peephole analyzer. It walks the machine code in a single linear
sweep -- decoding one instruction at a time in 64-bit long mode with Intel
XED, with every instruction set XED knows enabled (XED_CHIP_ALL), so a
chip-gated encoding like LZCNT decodes as itself rather than as its legacy
alias (BSR under a stray REP prefix) -- and matches each decoded instruction
against a table of checks, every
one recognizing a single suboptimal encoding by its opcode, operands, and
immediate. Matching works on XED's decoded form, so aliases and alternate
encodings of the same operation are all caught. Most checks inspect a single
instruction; a few peepholes match a short window of adjacent instructions --
like its AArch64 sibling [armlint](https://github.com/gaul/armlint) -- such as
a redundant test folded into the flag-setting ALU before it or a LEA folded
into the memory operand after it. The soundness gates below then look a bounded
distance forward (and, for the 32-bit identity rewrites, one instruction back)
to prove a flag or register value dead.

**Linear sweep with resync.** Executable sections routinely interleave data
with code -- jump tables, alignment islands, GHC info tables, Go's
BoringCrypto signature. When XED cannot decode the bytes at the cursor,
x86lint skips a single byte and resynchronizes instead of abandoning the rest
of the section. Skipped bytes are counted (`x86lint_summary_skipped`) so that
partial coverage of a data-laden region is not mistaken for a clean scan.

A first pass over the same sweep also collects every direct branch and call
target. A multi-instruction peephole rewrites a *window* of instructions,
which is sound only if control cannot enter the window's interior -- an
incoming edge executes just the tail. The canonical trap is the scan loop
`mov rbx, rax ; L: add rbx, 1 ; cmp byte [rbx], '-' ; je L` (this exact shape
appears in bash and git), where folding the pair into `lea rbx, [rax + 1]`
would turn the loop increment into a per-iteration reset. Each
multi-instruction finding is therefore suppressed when a collected target
lands inside its window; a target on the window's head is fine, since that
edge executes the whole pattern. An `ENDBR64` is marked as a target too:
under IBT it is the only place an indirect branch may land, so it is the
binary's own declaration of an incoming edge -- the one indirect edge the
sweep can see -- and a window it sits inside is suppressed like any other.
Edges the sweep cannot see -- indirect branches in code without landing pads,
`notrack` jump tables, entries from another section -- remain a residual risk
of judging raw bytes, accepted and documented here.

**Soundness over recall.** For a tool that suggests code changes, a false
positive -- flagging an instruction whose replacement would change behavior --
is the worst failure, so every check errs toward false negatives: a missed
opportunity is cheaper than a wrong one. Most rewrites are unconditionally
equivalent (a shorter immediate, a dropped REX prefix, `movaps` for `movdqa`)
and need no further proof. But two side effects are invisible in the lone
instruction and would make an otherwise-redundant rewrite unsound if a later
instruction observed them; each is guarded by a bounded forward scan (up to 16
instructions) starting at the successor.

* **Flag liveness.** Some rewrites change which flags an instruction writes:
  `mov eax, 0` -> `xor eax, eax` saves bytes but clobbers the arithmetic flags
  `mov` left untouched, and `add [rbx], 1` -> `inc [rbx]` reproduces every flag
  except CF, which `add` writes and `inc` leaves alone. The rewrite is sound
  only when the affected flags are dead, so a check declares the flags it
  perturbs (`flag_concerns`) and `flags_live_after` suppresses the finding if
  any is read before being overwritten. A `RET` ends the scan as dead --
  neither the SysV nor Win64 ABI preserves flags across a call -- while a
  branch, call, or interrupt whose path the scan cannot follow ends it
  conservatively live.

  The model covers CF, PF, ZF, SF and OF. AF is deliberately outside it, and
  three rewrites do diverge there, each replacing an instruction that defines
  AF with one that leaves it undefined: `CMP reg, 0` and `ADD reg, 0` to
  `TEST reg, reg`, and `SUB reg, reg` to `XOR reg, reg`. Nothing gates them,
  because `flag_concerns` has no bit for AF and adding one would suppress
  findings on a flag that 64-bit code cannot read without `LAHF` or `PUSHF`
  and that no compiler emits a dependence on. Recorded rather than assumed:
  the divergence is real, it runs toward *undefined*, and it is accepted.
  The reverse direction is harmless and appears once, in `SHL reg, 1` to
  `ADD reg, reg`, which gives AF a definition the shift did not have.

* **Register (upper-32) liveness.** Writing a 32-bit register zero-extends
  into the upper half of its 64-bit parent, so a 32-bit identity operation
  whose rewrite writes nothing -- `mov eax, eax` removed; `add eax, 0`,
  `or eax, eax`, or `and eax, -1` turned into `test`; `shl eax, 0` removed
  (hardware zero-extends even at count 0, whatever the SDM's count-0
  pseudocode suggests) -- is redundant only when that zero-extension is dead.
  This is not hypothetical: GCC emits `and ebx, -1` as a fused
  zero-extend-and-test whose full 64-bit register is read right after the
  branch, so the ungated rewrite would corrupt it. A check names the 64-bit
  register at stake (`reg_concern`) and `reg_upper32_live_after` suppresses
  the finding if bits 63:32 are read -- as an explicit operand or a memory
  base/index -- before an unconditional 32- or 64-bit write redefines them.
  Here `RET` is conservatively live: the value can escape as a return value
  or in a callee-saved register, which a linear walk cannot rule out. One
  backward escape reinstates the finding: when the immediately preceding
  instruction already zero-extended the register, the identity op changes
  nothing regardless of downstream reads. The escape holds only if every
  path to the instruction runs through that predecessor, so a direct branch
  targeting the instruction itself -- arriving with unknown upper bits --
  cancels it. The escape is licensed per check, because it is sound only for
  rewrites that *delete* the write: narrowing `lea rax, [...]` to
  `lea eax, [...]` (oversized LEA width) still writes the register, swapping
  the address's upper half for zeros, so a predecessor's zeroing of the
  destination -- overwritten either way -- proves nothing, and that check
  runs the forward gate alone. The boundary also parameterizes: the merging
  narrow move check runs the same walk at bit 8 or 16
  (`reg_bits_above_live_after`), where a high-byte register read observes
  bits 15:8 and a same-register 32/64-bit XOR or SUB counts as the kill it
  is rather than the read XED records -- compilers end a value's life with
  exactly that idiom.

Both scans share one bias: reads count inclusively and redefinitions
exclusively, so every uncertainty -- a decode error, an unfollowable branch,
running past the 16-instruction window, or the end of the buffer -- resolves
toward *live*, and thus toward suppressing the finding. A branch ends the walk
at that conservative answer, so the analysis stays within a basic block: it
never suggests a rewrite whose soundness would hinge on a fact about a branch
target it cannot see. The one boundary it reads through is a function return,
and only for flags -- the ABI guarantees they do not survive it.

**Memory accesses: frame slots only.** Until November 2026 no finding changed
the set of memory accesses a program makes, and the rewrites that would have
deleted a load or a store were recorded and left alone (issue
[#29](https://github.com/gaul/x86lint/issues/29)). riscvlint never drew that
line, and x86lint now matches it, with the one restriction that makes it
sound: a finding may delete or replace an access only to a *frame slot*,
`[RSP + disp]` or `[RBP + disp]` with no index and no segment override. A
frame slot is private to its thread and is never device memory, so the access
being dropped cannot be an MMIO side effect, cannot race another thread, and
cannot be an atomic -- which matters more on x86 than on RISC-V, since x86
spells even a sequentially consistent load as a plain `MOV`, with no fence for
a window to stop at. Everywhere else the old line holds. A plain load that
survives -O2 beside its twin is one the source told the compiler not to merge
(issue #29 sampled libxul's heap reloads: 14 of 14 were atomics), Go spells a
nil check as a compare whose only purpose is the load's fault, and a store
through a pointer may be the one a signal handler or another thread reads.

RBP qualifies only where `mov rbp, rsp` made it the frame pointer, and only in
that function, because a build without frame pointers allocates it like any
callee-saved register. The scan tracks its role from the prologue, ends it at
any other write to RBP and at every function entry it can name (a direct-call
target, an `ENDBR64`, an installed function's start, `INT3` padding), and
restores it past the epilogue's own transfer, since the blocks laid out after
an epilogue are reached from the body. The table those checks share drops a
claim at any store that may overlap the slot -- through the same base an
overlapping byte range, through any other address anything at all -- and at
calls, unconditional transfers, branch targets, `LOCK` and fences; it keeps
its claims across the fall-through of a conditional branch, which is where the
compiler leaves most of them. Two residual risks are accepted and named. A
`volatile` local -- the setjmp pattern -- is reloaded on purpose, and nothing
in the encoding tells it from a spill reload. And a function reached only
indirectly, in a binary with neither symbols nor IBT, whose layout puts an
RBP-based access ahead of its own write to RBP, inherits the previous
function's frame-pointer state: the same class of edge the sweep cannot see as
the one under "Linear sweep with resync".

**The model differential.** Both scans above rest on claims about what
instructions do, and those claims were read out of the SDM by hand and written
into a switch: `reg_kill_iclass`'s list of instructions that overwrite a
register's upper half unconditionally, and the flag behaviour half the
multi-instruction rewrites are gated on -- "LEA writes no flags", "INC and DEC
leave CF alone", "a shift by CL writes its flags only conditionally". XED holds
the same facts in its own operand and flag records, so the two can be compared,
and `x86lint_model_check` does it over every node of XED's static instruction
table. A disagreement means a shipped check is reasoning about an instruction
the decoder in the same process describes differently.

This is [armlint](https://github.com/gaul/armlint)'s
`ARMLINT_LIVENESS_SWEEP=1` differential in the form x86 admits. There is no
enumerable encoding space to sweep -- armlint walks all 2^32 A64 encodings
against Capstone -- but there is a table of every iform XED knows, and the
oracle is better than a second opinion: it is the decoder the findings are
built on. It is also cheap enough (ten thousand nodes, not 2^32) to run on
every `make check` rather than behind an environment variable, and it runs
against whatever XED the caller linked rather than the one it was written
against. Five properties, over 10,879 iforms and 17 instruction fixtures:

| property | what it pins |
| --- | --- |
| no conditional register write in any iform of a `reg_kill_iclass` member | a conditional write leaves the prior value in place, so it cannot kill the register |
| every deliberate exclusion *is* a conditional writer | the positive control: without it the property above could hold because XED marks nothing conditional |
| no flag record at all for the iclasses whose silence a gate relies on | a substituted or inserted instruction must not disturb flags something later reads |
| SETcc and CMOVcc read the condition flags and write none, across all 16 condition codes | two checks branch on flags a `SETcc` is claimed to leave in place |
| the flag sets a gate names by hand are the sets XED records | naming one too small is unsound rather than timid: the gate then proves the wrong flags dead |

The exclusions are the interesting half. `reg_kill_iclass` omits the shifts
because the SDM's count-0 pseudocode performs no destination write, and
`BSF`/`BSR` because the destination is undefined when the source is zero; both
arguments were made by hand, and XED independently spells both as conditional
writes. The third exclusion, REP-prefixed string writes, is **not** covered:
that conditionality lives in the prefix rather than in the iform, so XED's
operand records call `MOVSB` an unconditional writer and the property cannot
speak to it.

What the differential cannot check is the per-check `flag_concerns`
declaration, and the reason is worth stating rather than leaving as a gap.
`flag_concerns` is the symmetric difference between the original instruction's
flag effects and the *replacement's*, and XED knows only the original's:
`suboptimal MOV zero` declares every arithmetic flag while `MOV` writes none of
them, because the concern is what the suggested `XOR` would clobber. So the
differential pins the instruction-level claims the gates are built from, and
each check's own declaration stays a matter for its unit fixture.

## What the driver scans

When the binary kept its symbol table (`.symtab`), the scan is restricted to
the byte ranges of its function symbols: executable sections routinely
interleave non-code that *decodes* cleanly -- GHC info tables, LLVM's
constexpr tables, jump tables -- which linear sweep would otherwise report
pseudo-instruction findings from, and which the undecodable-bytes counter
cannot flag. Excluded bytes are tallied into that skipped count, and a
summary line reports the restriction; pass `-A` (`--all-bytes`) to scan
every byte anyway. The dynamic symbol table is never used for this -- it
survives stripping but lists only exports, and scanning just those would
silently miss almost all code -- so stripped binaries scan whole sections
exactly as before. The exception is a binary that kept MiniDebugInfo, the
xz-compressed symbol table Fedora leaves in `.gnu_debugdata` for gdb: its
`.symtab` holds every function `.dynsym` does not, and the two together are
the binary's `.symtab` for the restriction, `-f`, attribution, `-p`, `-c` and
`-n`, whose reports say the table came from there. `-s` reads it too, for
the thunks a stripped image defines itself, whose names survive only
there. On Fedora's libxul that
is 313,772 functions where the exports are 2, and `-n` places 1,342,707 of its
1,621,343 direct calls at a function's start where it placed none. An unsized assembly label extends to the next function's
start, keeping coverage conservative.

An instruction whose bytes a relocation will rewrite is excluded whatever the
symbols say, because its immediate or displacement is not a value. It is zero,
or a bare addend, waiting for the linker, and a peephole that reads one is
reasoning about a number that will not be there at run time. Two findings on
a Fedora kernel module show the stakes: 143 relocated `e9 00000000` -- every
return in a `-mfunction-return=thunk-extern` build -- whose rel32 placeholder
reads as a displacement that would fit `rel8`, and 132 `mov r64, imm32`
carrying `R_X86_64_32S`, where the shorter encoding the finding asks for
cannot express the sign-extended kernel address the linker is about to write.
Acting on either corrupts the relocation, which makes these worse than noise;
they were 275 of that module's 314 findings, and excluding them leaves 31.
The whole instruction goes, not the field, since an opcode with its immediate
cut out decodes as something else entirely -- so the exclusion also stops any
multi-instruction window from reasoning across a placeholder. A linked binary
has no relocations into `.text` (only `.rela.dyn` and `.rela.plt`, neither of
which names a target section), so this costs nothing there and the summary
line appears only when something was actually excluded.

A jump table a JIT wrote into its code is excluded the same way. V8
dispatches a dense switch through a table in the code object itself: absolute
8-byte targets after `lea r10, [rip+table] ; jmp [r10+idx*8]` in optimized
JavaScript and WebAssembly (Maglev puts the table directly behind the jump,
with code on both sides), and 4-byte `target - table` entries read by
`movsxd` in builtins, which must stay position independent. The entries
decode cleanly and what they decode as depends on the heap address alone. On
a JetStream 3 profile of V8, 89,347 code objects as `perf inject --jit` wrote
them, 2,495 tables held 198,548 bytes; masking them removed 8 of the 16
"split compare/branch pair" findings -- one, for instance, the middle bytes
of a pointer read as a TEST and a JNP. `tools/jitdump2elf.py` already drops such
words when it builds an image, since it knows each blob's address; perf's
objects carry the code at a made-up address, so the table is found from the
dispatch that reads it: the LEA names its start, the instruction after the
LEA its entry width, the `cmp idx, N ; jae` before it its length, and the
entries have to stay plausible -- pointers within one code object of each
other, or offsets to a target in the section. Not everything a JIT appends
is found this way: 7 of the 8 findings left are in WebAssembly objects, and
the three inspected lie in the metadata V8 reports behind the function's
code, which no instruction names.

The dynamic linker's import glue is skipped whatever the symbols say: the
ELF `.plt`, `.iplt` and `.plt.*` sections are emitted from a fixed template
by `ld`, so their shape is the dynamic-linking ABI's business and no source
change reaches it. The noise this removes is a constant: a lazy-binding PLT
entry pushes its relocation index with the 5-byte `push imm32`, so every
entry whose index fits a signed imm8 draws an oversized-immediate finding and
the count saturates at exactly 128 -- libstdc++ (1,105 PLT entries),
`/bin/bash` (236) and libcrypto (161) each reported those 128 plus 7
oversized branch displacements from the resolver jumps, 135 apiece regardless
of size, none of them fixable and all of them enough to fail the non-zero
exit a compiler test suite gates on. The exclusion is by section rather than
by symbol because the symbol restriction already hid it wherever `.symtab`
survived (glibc reported none) and could not where it did not, so the noise
appeared only on stripped binaries -- which is how a distro library is
usually scanned. `-A` keeps its contract and scans the glue too, for anyone
auditing a linker rather than a compiler. The `-e` verification is a separate
pass and deliberately unaffected: PLT entries really are indirect-branch
targets under IBT, so whether they carry landing pads is the one thing about
them worth checking. armlint excludes the same family, adding Mach-O's
`__stubs`, `__stub_helper` and `__objc_stubs`.

## The report (`-v`, `--verbose`)

`-v` prints each opportunity ahead of the summary: its name, its offset,
the function and offset that hold it, its disassembly, and its encoding.
Offsets are relative to the section being scanned, so a banner names each
section and gives the address to add to place a finding in a disassembly.
A binary can hold several executable sections -- a BOLT-processed library
keeps the functions it did not move in `.bolt.org.text` beside those it
moved into `.text` -- and without the banner their offsets are
indistinguishable.

When the binary kept its symbols, findings are also attributed to the
function that holds them: each `-v` line gains a `(name+0xoff)` suffix
that jumps straight to the site in a disassembler, and the summary adds a
by-function companion table -- the top ten offenders, the tail summed into
a residue line -- so a whole-binary count reads as "and here is where to
start":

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

`-f NAME` (`--function NAME`) restricts the scan to the one function named
NAME -- "lint just this function". Unlike the default restriction, `-f`
also draws on the dynamic symbol table, so naming an exported function of
a stripped library works; every sized symbol spelled NAME is scanned (a
versioned export like glibc's two `memcpy`s has several sites), and the
count line reflects only their instructions. `-f` combines with `-i` for a
per-function census; see [ISA census](modes.md#isa-census--i---isa).

## Selecting the target (`-m`)

`-m bmi1`, `-m bmi2`, `-m movbe`, `-m apx` and `-m avx512` (`--assume`)
declare that the binary's target supports those instruction-set
extensions, enabling the checks that suggest replacing a baseline sequence
with an instruction from that set: missing ANDN, missing BLSI, missing
BLSMSK, missing BLSR, missing BZHI, missing SHLX/SHRX/SARX, missing MOVBE,
missing APX NDD, missing APX SETZU and oversized VEX displacement.
`-m avx512` means the AVX-512 subsets of x86-64-v4 (F, CD, BW, DQ and VL).
These are opt-in because the finding is only actionable when the target
guarantees the extension: a distro binary built for x86-64-v2 could not
have used ANDN however clear the opportunity, and inferring availability
from the surrounding bytes is unsound for binaries like glibc that keep
baseline code and CPU-dispatched BMI-rich variants in the same section.
The flags are independent, matching their CPUID feature bits: `-m bmi2`
does not imply `-m bmi1`. The library takes the same choices as the
`enum x86lint_extensions` bits of `check_instructions`.

`-m v8` is a knowledge bit rather than an ISA bit, and is armlint's flag
of the same name: it asserts a runtime invariant of the scanned code, that
R14 holds V8's pointer-compression cage base, which is 4 GB aligned so its
low 32 bits are zero. It enables OR foldable into memory, which is unsound
for arbitrary code and stays silent without it. Pass it when scanning V8's
JIT output or its embedded builtins; never for an ordinary binary.

`-m` says whether an encoding *exists* on the target; `-t`, below, says
whether a rewrite is *worth making* there.

## Tuning targets (`-t`)

`-t generic|sandybridge|skylake|icelake|sapphirerapids|zen|silvermont`
(`--tune`) names the microarchitecture the code is tuned for. Several of
x86lint's rewrites are not worth making everywhere. The default,
`generic`, assumes every documented penalty applies at once, so it reports
the rewrites that pay on every core and withholds the ones that only
sometimes do.

These behaviours move with it, and they move in both directions:

* A **three-component LEA** costs 3 cycles on port 1 alone from Sandy Bridge
  through Cascade Lake, where each two-component form is 1 cycle on two
  ports, so folding a fast LEA and an ADD into a slow one trades a cycle for
  three or four bytes. Agner Fog's tables give Ice Lake and Tiger Lake no
  separate row for the three-component form, and Zen 3 through Zen 5 two
  cycles as two ops, which is what the pair already costs. On libxul,
  `-t icelake` takes "ADD foldable into LEA" from **2,678 findings to
  28,064**: 25,386 sound folds that the default is right to withhold and a
  modern target is right to want.
* **POPCNT's destination is a phantom input** from Sandy Bridge through
  Cascade Lake and not after, so on `icelake` and `zen` the dependency-break
  check goes silent rather than advising an XOR that is pure cost. That is
  6,431 findings on libxul the default reports and Ice Lake does not.
* The **length-changing prefix stall** applies to MOV on the Pentium 4
  through Nehalem, not on Sandy Bridge through Skylake, and again from Ice
  Lake. MOV is most of what that check fires on -- 92% of the findings on
  librustc_driver -- so on a Sandy-Bridge-through-Skylake target the bulk of
  its output was reporting a cost that is not paid. The arithmetic and logic
  forms pay on every Intel big core and are never gated.
* **SUB r, r is recognized as a zeroing idiom** independent of its input
  everywhere except the low-power line, where "SUB, SBB and CMP instructions
  are not recognized in this way" (Agner Fog). The rewrite to XOR therefore
  fires under `generic` and `silvermont` and nowhere else.
* **A register copy is eliminated at rename** on Zen and from Ivy Bridge
  on, which is what lets "rematerialized constant" replace an immediate with
  a copy at no cost; it fires under `skylake`, `sapphirerapids` and `zen`.
  Agner Fog's tables give Ice Lake no elimination, and `icelake` keeps that
  answer although an Ice Lake-SP measured like Skylake (below).

Two more gates arrived later: the bit-scan false dependency ends at
Broadwell where POPCNT's runs to Cascade Lake, which is what separates
`sandybridge` from `skylake` ("redundant bit-scan default"), and the move
elimination above.

`sapphirerapids` (Sapphire, Emerald and Granite Rapids) was added on
2026-12-14 from measurements rather than tables: tools/ubench on EC2 found
the three-component LEA at two cycles there, what the LEA-and-ADD pair it
replaces costs, so the fold is reported; and every register copy
eliminated, against most of them on Haswell through Cascade Lake and on
Ice Lake-SP. On libxul it reports what `icelake` does plus 14,961
"rematerialized constant" findings. [tools.md](tools.md#microbenchmarks)
has the numbers. An
unknown name is a usage error rather than a silent fallback to the
default, since a typo that quietly changed which findings appear would be
worse than a refusal.

## Finding classes (`-a`)

Pass `-a advisory`, `-a security`, `-a correctness` or `-a all` (`--enable`) to report kinds of
finding the default scan withholds. Most checks state a verified byte-level
rewrite: the replacement is equivalent, the tool proved the conditions, and
applying it is mechanical. Those are the default, and they are what makes a
non-zero exit mean "there is something here to fix". Three other kinds do not
fit that description, and are reported only when asked for.

* **advisory** is a real improvement whose fix the tool cannot verify or
  cannot even see. The SETcc zero-extension's rewrite belongs upstream of the
  flag-setter, whose surroundings a peephole cannot prove safe; the
  length-changing prefix stall's clean fix is 32-bit operands, which needs
  upper-16 liveness this tool does not track. Both said so in their own
  documentation before they had a class to sit in. A build should not fail on
  advice the tool cannot check. The two scalar-merge rows, "missing SSE
  dependency break" and "merging scalar move", joined them on 2026-11-10:
  their rewrites change a vector register's upper lanes, and they assume
  rather than prove that nothing reads those lanes past what their walk can
  see, which `tools/rwfuzz` showed is not always so.
* **security** is not a rewrite at all. The IBT-bypassing NOTRACK call is a
  review item, since dropping the prefix without padding the target trades
  the bypass for a `#CP` fault, so the reader is being asked to look rather
  than to patch. So is the unprobed stack allocation, a frame of more
  than a page allocated without the probes of `-fstack-clash-protection`:
  the fix is a flag or a compiler, not these bytes. armlint keeps the same
  kind of finding behind its own `-a pac`.
* **correctness** says the code is suspected wrong, where every other finding
  says it is longer or slower than it need be. It holds two checks, the
  [undefined flag read](analyses.md#undefined-flag-read) and the
  [unwind info mismatch](analyses.md#unwind-info-mismatch), which holds each
  function's `.eh_frame` table against the stack depth and frame pointer its
  code produces and runs as a pass of its own after the scan. A wrong
  accusation
  costs more than a wrong size hint, so the class reports only in code that a
  walk from a known entry reaches: offset 0, a function symbol or an
  `ENDBR64`, then fall-through and direct branches. The linear sweep every
  other check runs on also decodes the jump tables and constants a JIT lays
  between its functions, and those bytes decode into exactly this pattern.
  Code entered only through an indirect branch is therefore not checked.

The bits are independent, so any class can be asked for without the others, and an unknown name is a usage error rather than a
silent default. Enabling a class makes its findings count like any other,
exit status included: you asked for them. On glibc the default scan reports
7,130 findings and `-a advisory` reports 7,464, the difference being 194
SETcc zero-extensions and 140 prefix stalls.

One finding changes class rather than appearing: under `-m apx` the SETcc
pair is reported as "missing APX SETZU" instead, and that *is* a verified
rewrite -- the zero-upper form replaces the pair in place -- so it stays in
the default scan.

## JSON output (`--json`)

The [README](README.md#usage) shows the document's shape.
`vaddr` is the offending instruction's **absolute** address -- not the
section-relative offset `-v` prints -- and is a number rather than a hex
string so that it composes with arithmetic. That is the point of the mode:
findings become joinable against anything else keyed by address, and the
join worth making is an execution profile, which turns a static count of
opportunities into a dynamic one. How often a compiler *emits* a suboptimal
encoding is a poor proxy for what it costs; one inside an interpreter
dispatch loop outweighs thousands in cold initialization code, and only a
profile can tell the two apart. `function` and `function_offset` appear when
the binary kept symbols to attribute against, and `restriction` carries what
narrowed the scan -- `{"symbols": N}` by default, `{"function": ..., "sites":
N, "bytes": N}` under `-f`, and absent under `-A` -- so that a partial scan
is not read as a clean sweep of the whole file.

A multi-instruction finding names one instruction of its window, the one
its rewrite removes, and lists the rest as `partners`: the absolute
addresses of the other instructions its row names -- the ones the rewrite
deletes, moves or re-spells, and the ones whose result it rests on, such as
the store a redundant reload repeats or the ADD whose carry makes a CMP
redundant. The key is absent for a single-instruction finding. The
instructions a liveness proof only walks past are not partners, so the list
answers a question about the window's shape: does it lie inside one region
of the code? `tools/asmscan.py` asks it of each inline asm statement's
expansion, to tell a fix the template can make alone from a fold across the
statement's edge. `tools/rwfuzz` holds the list to its rewriters, which find
a window's partners their own way: an instruction a rewrite edits that the
finding does not name fails the run.

Findings are written as they are found rather than collected first, so a
large binary streams instead of accumulating tens of thousands of objects in
memory; the totals close the document because the scan only knows them then.
Section and symbol names are copied from the file verbatim, so a binary whose
string tables are not UTF-8 yields strings that are not either. The exit
status is unchanged, and a file the driver rejects leaves stdout empty rather
than half a document.

The verdict reports join the document as objects of their own -- `isa`
(`-i`), `endbr` (`-e`), `jcc` (`-j`), `thunks` (`-s`) and `properties`
(`-p`) -- carrying the counts their human reports print and each verdict as
a key (`"partial"`, `"annotation-lost"`, `"routed"`, ...) rather than as the
report's sentence, so a survey script matches a key that stays put while the
prose is reworded. A run whose census or audit replaces the peephole scan
has no `findings` array. `-v` and the `-r`, `-c` and `-n` tables are not
described by the schema, and the driver refuses those combinations rather
than choosing for the caller.

```console
$ ./x86lint --json -p /usr/lib64/libzstd.so.1
{"file": "/usr/lib64/libzstd.so.1",
  "properties": {"functions": 611, "table": "minidebuginfo", "stack_chk_fail_named": true, "stack_protector": {"count": 205, "verdict": "partial"}, "frame_pointers": {"count": 213, "verdict": "partial"}}
}
```

## Tests

The suite has three layers. `x86lint_test.c` assembles byte sequences and
asserts the exact category and total each one produces, which is where a
check's soundness gates are pinned. `driver_test.sh` builds small ELF fixtures
with the system toolchain and asserts one stated fact per line about the
report: what each flag turns on, which exit code a path returns, what `--json`
must not contain. The same script then snapshots each fixture's whole report
into `snapshots/`, which catches everything the assertions do not name --
column widths, ordering, a stray extra finding, a count on a line nobody wrote
a grep for. Values the linker chooses (section index, load address, sample and
target addresses) are normalized away so the files are portable. Rewrite them
with `XED_PATH=/path/to/xed make snapshots` and read the diff: a change you can
explain is a new check or a deliberate edit, and one you cannot is the
regression the layer exists to catch. The script never skips itself; an
environment that cannot build the fixtures exits 2, because a skip that exits 0
is indistinguishable from a pass.

On an x86-64 host, `XED_PATH=/path/to/xed make rwfuzz-test` runs x86lint's
advice. `tools/rwfuzz` generates random programs as assembly text -- ALU,
shift, multiply, LEA, extension, CMOVcc, SETcc and SSE instructions, loads
and stores to frame slots named through both RSP and RBP and to a scratch
buffer, pushes, pointers to the frame, forward branches and calls, and
planted shapes for the checks -- assembles them with the host's compiler
driver (`RWFUZZ_CC`, default `cc`), and runs `check_instructions` over the
bytes. A finding names one instruction and carries no rewrite, so rwfuzz
holds a rewriter per finding name that applies the row's rewrite as the
[check table](README.md#implemented-analyses) states it, finding a window's partner the plain way and assuming
nothing the check had to prove. Each rewrite is assembled from its own text
and run natively against the original from the same random registers, flags
and memory; a difference in the general registers, `xmm0`-`xmm7`, the
defined flags or the scratch memory is a soundness bug, and so is a rewrite
the rewriter or the assembler cannot apply, or one that edits an instruction
the finding's `partners` do not name (an item counts as edited when no
longest alignment of the two programs' text keeps it). A control arm applies
the same rewrites where x86lint refused to and must see some of them change
a result.
81 of the rewriting rows run; [TODO.md](TODO.md), "rwfuzz coverage", lists
the rest and why. `RWFUZZ_PROGRAMS` (10000) and `RWFUZZ_SEED` size and vary
the run, `RWFUZZ_JOBS` splits it across worker processes without changing
what it prints, and `tools/rwfuzz -f NAME MODE` narrows one to a single
finding over the same programs. CI runs it on every pull request under gcc's
assembler and clang's with the default seed, and on pushes to master, weekly
and on demand with the run's id as the seed and ten times the programs.
