# TODO: candidate analyses

The research-backed backlog of checks considered but not yet
implemented. Implemented checks are documented in
[analyses.md](analyses.md), which [README.md](README.md) indexes; the
soundness model every candidate here has to satisfy is in "Design and
soundness model" there.
Sources: the Intel optimization manual, Agner Fog's guides, uops.info,
gaps noted while building the existing checks, and the shipped-check
backlog of [armlint](https://github.com/gaul/armlint), whose
`TODO.md` and `analyses.md` this file mirrors.

Population figures marked **2026-08 sweep** come from `tools/pairscan`
and `tools/defuse` over six ELF binaries totalling 33.5M instructions:
Firefox `libxul.so` opt (C++/Rust, 30.08M), `go` 1.26 (1.65M),
OpenSSL 3.5.7 `libcrypto` (C + perlasm, 828k), `libstdc++` 6.0.36
(357k), glibc `libc.so.6` (351k) and `/bin/bash` (254k). libxul is 90%
of that total, so read the per-binary rate per million instructions,
not the sum -- three of the rows below look large only because libxul
is large, and one of them (the dead `mov rbp, rsp` row) is a property
of libxul's build flags rather than of any compiler.

Figures marked **2026-09 Rust sweep** add three binaries totalling
3.2M instructions, mined for what a Rust-heavy corpus shows that a C
and C++ one does not: `geckodriver` (rustc, 715k) and `http3server`
(rustc, 549k) from the Firefox tree, and uutils `coreutils` 0.11.0
(1.98M), the only one of the three built outside this tree. uutils
ships stripped, so it was swept with `-A`; treat its absolute numbers
as upper bounds, though `geckodriver`'s symbol-restricted run
reproduces the same ranking.

Both tools restrict the scan to the symbol table's function ranges, so
no pair or def-use distance spans two functions or is mined from the
non-code that executable sections interleave. Only libxul, go and libc
kept a `.symtab`; bash, libstdc++ and libcrypto were swept with `-A`,
which scans every byte and therefore admits data-in-text. Treat their
numbers as upper bounds.

Distances are `defuse`'s: **d1** is an adjacent pair, and every
population below is quoted at d1 unless it says otherwise, because the
distance histograms show d1 dominating every sole-use producer family
in this corpus -- strict adjacency is the right default here, as it is
in armlint.

A population is not a prediction. armlint learned this twice over: a
prediction is exact only when it is made by the machinery that will
realize it, and a shape counted without the rewrite's own conditions
applied is an upper bound, sometimes by two orders of magnitude. Every
non-zero row below was spot-checked against real disassembly, and
every candidate was also measured against what x86lint *already
reports* on the same binary -- which is what closed the MOV-immediate
row and opened the LEA row in "Coverage gaps" below.

## Memory-operand folds

x86's two-operand forms take a memory operand directly, so a
sole-use load feeding an ALU or compare is one instruction the
encoding already offers to delete. By shape this is the largest and
most uniform family in the corpus: 229,302 adjacent sites, present at
3,834-7,214 per Minsn in *every* binary, independent of language.

Both halves have now shipped, and the shape count held for one and not
the other -- 6,245 realized of 81,510 for the compare fold, 1,631 of
147,792 for the ALU fold. The two notes below say why, and the second
is the more useful lesson: the uniformity above is a property of the
*shape*, and the ALU half loses it entirely once the rewrite's own
operand condition is applied.

| Pattern | Rewrite | 2026-08 sweep (d1, rate/Minsn) |
| --- | --- | --- |
| ~~sole-use load + `CMP`/`TEST` of the loaded register~~ | ~~fold the load into the compare~~ | **Done: "load foldable into compare".** Swept population 81,510; realized **6,245** (libc 73, libstdc++ 69, bash 105, libcrypto 58, libxul 5,854, go 286). See the realized-vs-predicted note below |
| ~~sole-use load + `ADD`/`SUB`/`ADC`/`SBB` reading it~~ | ~~fold into the ALU~~ | **Done: "load foldable into ALU"**, with the logic and multiply rows below. Swept population 147,792 across the three rows; realized **1,631** (go 1,150, libxul 470, libcrypto 5, libc 4, bash 2, libstdc++ 0, ld.so 0). The sweep overcounted by 90x, for a reason worth reading: see the operand-role note below |
| ~~sole-use load + `AND`/`OR`/`XOR` reading it~~ | ~~same~~ | **Done**, same check. 22,326 swept |
| ~~sole-use load + `IMUL`/`MUL` reading it~~ | ~~same~~ | **Done**, same check, including the one-operand MUL/IMUL forms. 2,752 swept |

The zero-test arm shipped first, and not because it is the largest: it
is the only one that needs no flag argument at all.
`TEST r, r` and `CMP m, 0` agree exactly -- both set SF/ZF/PF from the
value and clear CF/OF, since subtracting zero neither borrows nor
overflows -- so the sole-use gate is the whole proof. The other three
arms inherit the consumer's own flag semantics unchanged, which is
also exact, but they must additionally match the load's width to the
ALU operand's width: `MOV EAX, [M]` ; `ADD RBX, RAX` is not
`ADD RBX, [M]`.

Real sites, both from one glibc function:

```
mov eax, dword ptr [rdx+0x4] ; test eax, eax      ->  cmp dword ptr [rdx+0x4], 0
mov rdi, qword ptr [r12]     ; cmp dword ptr [rdi+0xc0], 0x0   (already folded)
```

The second line is the rewrite the first line wants, emitted by the
same compiler in the same function a few instructions earlier. That is
the strongest evidence a candidate can carry: the toolchain already
considers the folded form idiomatic and merely fails to reach it
consistently.

**Microarchitectural caveat, to be documented rather than gated on.**
`CMP mem, imm` cannot macro-fuse with a following `Jcc` on Intel,
where `TEST r, r` + `Jcc` does. The trade is uop-neutral -- three
instructions fusing to two, against two instructions that do not fuse
-- and strictly positive on code size (7 bytes to 5 in the shape
above). It belongs in the check's documentation, not in its gate.

These are the generalization of the shipped "load foldable into extend",
which fires **49** times on libxul and **0** on libc.

**The operand-role overcount.** `defuse`'s `load->addsub` row counts a
load whose sole use is an arithmetic instruction. It does not ask WHICH
operand of that instruction the loaded register is, and only one of the
two roles folds. When the loaded register is the source
(`mov rcx, [m] ; add rbx, rcx`) it folds to `add rbx, [m]`. When it is
the destination (`mov rcx, [m] ; add rcx, rbx`) it is read and written,
so it is not dead, and the only fold with the memory in the other slot
is `add [m], rbx`, which stores where the original did not.

An independent objdump pass over libc splits the adjacent pairs
**634 destination-is-loaded, 122 source-is-loaded** -- the unfoldable
role is 5x the foldable one, and the C and C++ compilers prefer it
because accumulating into the loaded register is what their register
allocators produce. Applying deadness to those 122 leaves **4**, which
is exactly what the check reports. Two independent counts agreeing on 4
is the strongest confirmation available that neither is wrong.

So the ALU family's 147,792 swept sites are a 90x overcount of a 1,631
finding population, where the compare family's 81,510 was a 13x
overcount of 6,245. Same tools, same corpus, same discipline, and an
order of magnitude difference in how much the shape overstated the
rewrite -- because the compare fold's consumer reads its operand and
the ALU fold's consumer usually writes it. A shape count is an upper
bound whose tightness is a property of the specific rewrite, and cannot
be guessed from another rewrite's experience.

The realized population also inverts by language. go supplies 1,150 of
the 1,631 (697/Minsn against libxul's 15.6), nearly all of it in
`crypto/internal/fips140`'s field arithmetic, where the gc backend
spills a bignum limb to the stack and reloads it into an ADC chain
without ever folding the reload. That is one backend's habit, not a
cross-language family like the compare fold.

**Realized against predicted, and what the gap is made of.** The shipped
compare check reports 6,245 findings where the sweep counted 81,510
adjacent sites -- 13x on libxul, 5x on libc. armlint's rule explains the shape
of that: a prediction is exact only when it is made by the machinery
that will realize it, and this one was not. `defuse`'s "sole use" is
its own region-local dataflow; the check has to *prove* the value dead
through `reg_live_after`'s 16-instruction walk, which ends LIVE at the
second control transfer, plus the side-entry gate. The residue is that
proof's conservatism, not a defect, and it is the same residue the LEA
fold shows in "Coverage gaps" below.

One part of the gap was a defect, and it is the reason this row is
worth reading twice. The first working build reported **1** finding
across all of glibc. `reg_live_after` stops at any control transfer,
and for this family that transfer is the very next instruction --
the whole point of a compare is the branch that reads its flags -- so
the gate suppressed essentially the entire population while looking
like a check that worked. A conditional branch reads flags, not GPRs,
so `reg_live_after_branch` splits at a direct Jcc and requires the
value dead on both successors. That took libc from 1 to 73. A check
whose population is three orders of magnitude below its shape is
reporting on an accident of its gate, and the only way to see it is to
measure the check against the sweep that motivated it.

## Address folds

The x86 twin of armlint's highest-yield shipped checks
(`check_add_ldr_imm_offset`, 8,428 findings; `check_add_ldr_str_multi_fold`,
3,804). x86lint folded `LEA` into a memory operand but not `ADD`; it
now does both, and the ADD half turned out to be two orders of
magnitude smaller than its AArch64 model, for a reason worth the
paragraphs below.

| Pattern | Rewrite | 2026-08 sweep (d1, rate/Minsn) |
| --- | --- | --- |
| ~~`ADD`/`SUB`/`INC`/`DEC` whose sole use is as the base of a following access~~ | ~~fold into the addressing mode~~ | **Done: "ADD foldable into memory".** Swept population 219,285; realized **710** (libxul 706, go 2, bash 1, libstdc++ 1, libc 0, libcrypto 0, ld.so 0) -- a 309x overcount, and the reason is the sharpest of the three. See the LEA-displacement note below |
| ~~`LEA` + `ADD` reading its result~~ | ~~one `LEA`~~ | **Done: "ADD foldable into LEA".** Swept population 45,779; **39,715 sound folds** in libxul alone, of which **2,678** are reported (go 1, everything else 0). The 37,037 excluded are not unsound -- they are not improvements. See the slow-LEA note below. `SUB` reading the result never folds at all |

Both reuse the register-liveness machinery behind "LEA foldable into
memory", plus the same encodability condition (the combined address
must still fit one index and a 32-bit displacement). Both need one
gate that check does not: `LEA` writes no flags and `ADD`/`SUB` do, so
the fold is legal only where the flags are dead past it. `SUB` by an
immediate folds as a negated displacement; `SUB` by a register does
not fold at all, since an addressing mode cannot negate its index.

**Why the ADD fold is nearly empty on x86, and why armlint's twin is
not.** 710 findings against 219,285 swept sites is the largest
overcount in this file, and unlike the ALU fold's it is not an operand
role that explains it. It is that **x86 has LEA and AArch64 does
not**. An AArch64 compiler with no three-operand address instruction
must materialize a scratch address with `add x8, x0, #16`, and x8 then
dies into the single access that uses it -- which is exactly the shape
`check_add_ldr_imm_offset` folds 8,428 times. An x86 compiler reaches
for `LEA` in that role, where x86lint already folds it, and emits
`ADD` almost only to advance a pointer in place, where the destination
stays live by construction because the next iteration needs it.

An independent objdump pass over libc makes this concrete. Of **716**
adjacent ADD-then-memory-base pairs: **378** have the destination
provably live, **311** end at a control transfer within sixteen
instructions, and the **27** that are dead are every one of them
`sub rD, rS`, which no addressing mode can spell. libc's true
population is **0**, which is what the check reports. The most
instructive site is the one the compiler had already solved:

```
add r12, 0x1 ; mov BYTE PTR [r12-0x1], al
```

The `-1` is already folded into the store's displacement, and the
increment survives because r12 is the live loop pointer. That is the
opposite of a fold opportunity, and it is the modal shape of the
219,285.

What is left is a C++ and Rust check: **706 of the 710 are libxul**,
across 523 functions, in naga, webrender, neqo, `core::slice::sort`
and SpiderMonkey -- rustc and clang at -O2 emitting `add reg, imm`
into a value that dies in one access. It is the third family in a row
whose realized population inverts by language, and the third whose
shape count said nothing useful about its size. A borrowed check needs
its host architecture's own measurement, not the donor's finding
count: armlint's 8,428 predicted nothing here, because the fact that
made it large on AArch64 -- no LEA -- is false on x86.

Real sites, from glibc:

```
add rcx, 0x1  ; movzx eax, byte ptr [rcx]        ->  movzx eax, byte ptr [rcx+1]
add rax, rcx  ; mov r14, qword ptr [rax]         ->  mov r14, qword ptr [rax+rcx]
add r14, rbx  ; movsx eax, byte ptr [r14+0x18]   ->  movsx eax, byte ptr [r14+rbx+0x18]
```

go's rate (311) is an order of magnitude below the C and C++ binaries;
this is a clang/gcc shape, and the gc backend largely does not emit it.

**The slow-LEA exclusion.** This is the first row in this file whose
binding constraint is neither soundness nor shape but *desirability*,
and it is the one that changed what shipped. All 39,715 libxul folds
compute the identical value and pass the flag gate. But an LEA using
base, index and displacement together is the "slow LEA": 3 cycles on
port 1 alone from Sandy Bridge onward, where every two-component form
is 1 cycle on two ports. Folding a fast LEA plus an ADD -- 2 cycles
across two ports -- into a slow one buys a uop and three or four bytes
for a cycle of latency and a port. That is a trade, not an
improvement, and **99.6% of the sound folds land on it**: the modal
site is `lea rcx, [rax+r13] ; add rcx, 8`, a two-component LEA that an
ADD of a field offset would turn slow.

So the check reports only folds whose result stays within two
components, which is 2,678 of the 39,715. What survives is a single
clean shape -- `lea rax, [rdx*8] ; add rax, r13` -> `lea rax, [r13+rdx*8]`
-- that wins on all three axes at once: one instruction instead of
two, one uop instead of two, and **one cycle instead of two**, since
the result has no displacement and stays fast. LLVM emits it
constantly for `x * 3`, `x * 5` and `x * 9` strength reduction and for
struct-array indexing, and never rejoins the halves.

Recording the 37,037 here rather than reporting them is the point of
the row. A sound rewrite that may cost a cycle on a dependency chain
is not what this tool emits, and the only way to know which side of
that line a family falls on is to measure the result's encoding rather
than the input's shape.

The line is drawn per core, which turns the exclusion into a
target-axis question rather than a closed one. Agner Fog's instruction
tables (read 2026-09) give the three-component form 3 cycles on port 1
on Skylake, no separate row at all on Ice Lake and Tiger Lake -- their
"with index" form is 1 cycle on p15, the same as two components -- and
2 cycles as 2 ops on Zen 3 through Zen 5. On Ice Lake and later the
37,037 win on every axis the check measures. Filed as [#28](https://github.com/gaul/x86lint/issues/28),
together with the other per-core caveats a `-t` knob would gate.


## Constants

| Pattern | Rewrite | 2026-08 sweep (d1, rate/Minsn) |
| --- | --- | --- |
| ~~`MOV r, imm` of a constant still live in another register~~ | ~~`MOV rD, rS`~~ | **Done, 2026-09-15: "rematerialized constant", gated on move elimination (`-t skylake`, `-t zen`).** 33,218 findings of a 33,456 shape, libxul 32,168. A second, ungated finding came out of the same walk: "redundant MOV constant", 238 sites where the register already holding the value is the destination, so the move is dead rather than replaceable |

**This is the one row in this file whose population survived contact with
the rewrite**, and it was predicted to, for the right reason. Every count that
collapsed was defined by *shape*: `lea->addr` never asked whether the
combined address was encodable, `load->addsub` never asked which
operand the loaded register was. `defuse`'s `remat|movimm` row is
defined by the rewrite's own precondition -- the constant still being
live in another register is exactly what makes the copy legal -- so the
erosion here should be the check's proof being stricter than defuse's
block-local model, not a condition the count ignored.

**Measured, and it held.** Every other candidate this session collapsed
under its own conditions -- the CAS loop 614 to 19, the vector fold 18,236 to
583, the scalar siblings 470 to 12. This one goes 34,155 to **33,248**, which
is 97%, and its adjacent half comes in 11% *above* defuse's d1 estimate rather
than below it. The reason is the one the paragraph above gives: the row's
population was defined by the rewrite's own precondition -- the constant still
being live in another register -- and not by a shape that the conditions would
later cut down. A count defined that way is the count.

The shipped-check machinery is what makes the figure trustworthy rather than
another estimate: the candidate tracks a value per register, records only the
32- and 64-bit `mov r, imm` forms (a 32-bit write zero-extends, so `mov eax,
5` really does establish RAX = 5, where `mov al, 5` establishes nothing about
the other 56 bits), clears every register an instruction writes, and clears
the whole map at a call, at any control transfer, at a branch target and at a
decode error. libc's 116 adjacent sites against defuse's 113 is the
independent corroboration.

Two things the measurement found that the row did not say:

* **238 sites are a stronger finding than this row describes.** The register
  that already holds the value is the destination itself, so the `mov` is not
  a copy opportunity but dead outright -- libxul 188, libstdc++ 31, go 18.
  Those want deleting, not rewriting, and no target question arises, so they
  ship ungated.
* **The zero fraction is about 2%, not the 16% recorded below**, and those
  sites now defer to the shipped "suboptimal MOV zero" rather than being
  counted here at all: its XOR is two bytes against the copy's three and
  breaks the dependency the copy would create. The 16% came from counting a
  population that included the XOR zeroing idiom, where this rewrite needs a
  `mov r, imm` to replace and compilers do not spell zero that way.
* **The first measurement of this row was 2% high, from a false positive the
  check itself then reproduced.** The three MOV-immediate forms leave three
  different values behind: a 32-bit write zero-extends, so `mov edx,
  0xffffffff` leaves `0x00000000ffffffff`, where the 64-bit imm32 form
  sign-extends and `mov rdx, -1` leaves all ones. Reading the raw immediate
  for both made them compare equal, and glibc's `__isoc23_strtoul` clamp --
  which uses exactly that pair -- was reported as a redundant move of a value
  the register does not hold. Every one of libc's 7 "already holds it" sites
  was that bug. It was caught by disassembling a finding rather than by any
  count looking wrong, which is the second time this file has needed that.

Two corrections to an earlier draft of this row, both from measuring
the sites rather than the shape:

* **The size claim was wrong.** It read "3 bytes against up to 10 for a
  `MOVABS`". Every constant in the population fits imm32 -- **zero
  `movabs` sites in libc or libxul** -- so the saving is a uniform 2-3
  bytes (`mov edi, 0x2` at 5 bytes becomes `mov edi, r10d` at 3), never
  the 7 a 64-bit immediate would give.
* **16% of the population is the constant zero** (6,239 of libxul's
  39,777), and those must be excluded rather than reported. The shipped
  "suboptimal MOV zero" check already covers them, and its advice --
  `XOR r, r` -- is strictly better than a copy, since XOR is eliminated
  at rename *and* breaks the dependency where a copy creates one.

Three costs, in decreasing order of how much they should worry a
future implementer:

* **It serializes two independent instructions.** The dominant shape is
  glibc's `mov r10d, 0x2 ; mov edi, 0x2`, two constant materializations
  with no dependency between them, each 1 cycle, free to issue in
  parallel. The rewrite makes the second depend on the first. Whether
  that costs anything turns entirely on **move elimination**, and this
  is the piece to settle first: a `MOV r64, r64` handled at rename is 0
  latency and 0 ports, which would make the copy better than the
  immediate on every axis, but GPR move elimination is reportedly
  *disabled* from Ice Lake onward. Agner Fog's tables (read 2026-09)
  settle it per core: `MOV r32/64, r32/64` is latency 0 by renaming on
  Zen 1 through Zen 5, 0-1 and "may be eliminated" on Ivy Bridge
  through Coffee Lake, and a full cycle on p0156 with no elimination on
  Ice Lake and Tiger Lake, as on Sandy Bridge. The tables have no Alder
  Lake section, so Golden Cove and later stay unverified. On Ice Lake,
  then, this is the slow-LEA situation: sound, tens of thousands of
  sites, and trading a cycle for two bytes -- which makes the row a
  client of the target axis in [#28](https://github.com/gaul/x86lint/issues/28),
  reportable where the copy is free and refused where it is not.
* **Compilers do this deliberately, in reverse.** Rematerialization is
  a standard register-allocator technique, and LLVM marks `MOV32ri` and
  `MOV64ri` trivially rematerializable precisely so the allocator can
  duplicate a constant rather than keep it live; a fresh constant is
  also the canonical way to break a dependency. So a finding here is
  often the compiler's choice rather than its oversight, which is not
  true of anything that shipped this session.
* **Live-range extension, but only at distance.** The copy needs its
  source live at the use, which can add register pressure. At d1 the
  objection is vacuous -- the definition is one instruction away -- and
  d1 is 68% of the population. It grows with distance, so an
  adjacency-only v1 mostly escapes it. (An earlier draft of this row
  claimed the rewrite "frees a register rather than pinning one". It
  does neither.)

The proof burden is also new in kind. Every shipped check proves a
register **dead**; this one must prove a register holds a **specific
value**, which needs a small constant-tracking state that resets at
branch targets, calls and any write to the source, with width traps
(`mov ecx, 5` establishes RCX = 5; `mov cl, 5` does not). More
machinery than any existing check, and more places to be wrong.

armlint has the same candidate open from its own pairscan sweep.

## Constant conditions (both arms shipped, 2026-09)

A flag producer whose result is known at assembly time makes its
consumer's condition a constant, so the `Jcc`, `CMOVcc` or `SETcc`
reading it has one outcome and the compare feeding it is pure waste.
Two arms, both found by the 2026-09 Rust sweep, both counted with the
side-entry gate described below. Site counts come from an independent
whole-binary disassembly pass, quoted against the symbol-restricted
instruction counts the rest of this file uses.

**This family is done.** Both arms ship as checks -- "constant condition
after zeroing" and "constant condition after immediate" -- for **1,543
findings** across the corpus against the sweep's predicted 1,330, sharing
a consumer search (`constant_condition_consumed`), a gap rule
(`known_reg_gap_transparent`) and a bit-range model (`gpr_bit_range`).
Nothing here is left open. What follows is kept for the measurements,
and for the ways the counting went wrong on the way to them -- the
transferable part:

| Pattern | Rewrite | 2026-09 sweep (d1, rate/Minsn) |
| --- | --- | --- |
| ~~zeroing idiom (`XOR r, r` / `SUB r, r`) + `TEST r, r` of any width of that register~~ | ~~delete the `TEST`; `CMOVE` -> `MOV`, `JE` -> `JMP`, `JNE`/`CMOVNE` deleted~~ | **Done: "constant condition after zeroing".** Swept population 809 (uutils 521, libxul 276, geckodriver 7, http3server 5, and 0 in go, libc, bash, ld.so, libcrypto and libstdc++); realized **914** (uutils 562, libxul 338, geckodriver 9, http3server 5, 0 everywhere else). The first row in this file to realize *more* than its sweep predicted -- see the note below |
| ~~`MOV r, imm` + `TEST r, r` or `CMP r, imm2`~~ | ~~same, with the outcome decided by the two immediates~~ | **Done: "constant condition after immediate".** Swept population 521 (libxul 457, uutils 52, geckodriver 6, and 0 in every C binary); realized **629** (libxul 520, uutils 79, geckodriver 20, http3server 9, libcrypto 1, 0 everywhere else) -- see the note below on what the sweep got wrong in both directions |

**What the immediate arm's sweep got wrong, in both directions.** Its raw
count was 457 libxul sites, its realized count 520, and the two numbers
agree by accident: three separate errors, two of them large and pulling
opposite ways. The census took *any* third instruction as the consumer,
which cost nothing here (455 of the 457 do read the condition) but was
luck, not method. Against that, it counted only an adjacent compare,
where the check searches `APX_NDD_WINDOW`: 65 of libxul's 520 have a gap
instruction between the load and the compare, and the site sets agree
exactly otherwise (census-only 0). The third error was the interesting
one, and it was mine rather than the census's. The first draft of the
check copied the zeroing arm's rule and refused 8- and 16-bit producers,
on the argument that `mov cl, 5` leaves bits 63:8 unknown -- true of a
wider compare, and irrelevant to `test cl, cl`, which reads exactly the
bits the load wrote. That draft found 172. Splitting the census showed
the refusal was throwing away **323 of 455** libxul sites, so the check
carries a bit-range model (`gpr_bit_range`) instead of a width test, and
gets the high-byte names right while it is there: AH covers bits 15:8,
so `mov al, 5 ; test ah, ah` proves nothing. A gate that looks like a
detail is worth measuring before it is believed.

The zeroing arm now carries the same model, for symmetry rather than for
yield. It costs nothing and gains nothing on real code: a census of
narrow zeroing idioms (`xor cl, cl` and the like) followed by a
same-width `TEST` and a consumer finds **0 sites in both libxul and
uutils**, since compilers zero with `xor r32, r32`, and the corpus
output is byte-identical across all ten binaries before and after. What
it buys is that one rule now decides both arms, stated as bits rather
than as widths, and that the high-byte names are right in both:
`xor al, al` proves nothing about `test ah, ah`.

**Realized above predicted, for once, and why.** Every other row in this
file overstated its rewrite by between 5x and 300x. The zeroing arm
understated it, by 13%: 914 findings against 809 swept sites, with no
site the sweep found and the check misses. The sweep was an objdump pass that matched
the `TEST` **immediately** after the zeroing instruction, because that is
what a quick census can express; the check searches `APX_NDD_WINDOW` past
instructions that leave the tested register alone. Classifying libxul's
338: 287 adjacent, 44 with one intervening instruction, 7 with more. The
gaps are exactly what the shape suggests -- a second zeroing
(`xor r8d, r8d ; xor eax, eax ; test r8d, r8d`), a spill of the zero, an
alignment NOP. So the discipline that every other row demonstrates in one
direction holds in the other too: a shape count is not the rewrite's
count, and the sign of the error is not predictable either.

The 16 libxul sites where a zeroing producer met a same-width `TEST` were
already reported as "redundant TEST after flags" (556 there before, 540
after); they now carry the stronger claim instead. All six C and Go
binaries are byte-identical to the previous build's output.

The first arm is `defuse`'s `cmp0|test-width` row, which the
"Coverage gaps" table below had recorded as an open question about
whether the narrowing direction is admissible. Dumping the sites
answers it by dissolving it: **559 of 559 uutils sites at d1 are a
zeroing idiom**, and the width mismatch is not a width problem at all.

```
xor   ecx, ecx
test  rcx, rcx        <- tests a register just proven zero
cmove rbx, rax        <- ZF is 1, so this always moves
```

A zeroed register is zero in every width, so every flag is a constant
-- ZF=1, SF=0, CF=OF=0, PF=1 -- independent of the `TEST`'s operand
size. That is why the width mismatch that makes "redundant TEST after
flags" refuse the site is exactly what hides it, and why the claim
available here is stronger than that check's: the condition is decided,
not merely recomputed, which also covers the `CMOVcc` and `SETcc`
consumers that a redundant-compare framing cannot reach. uutils'
consumers are 328 `CMOVE`, 135 `JE`, 44 `JNE` and 11 `CMOVNE`;
libxul's are 168 `JNE`, 95 `JE`, 5 `CMOVNE` and 4 `SETcc`.

Real sites, from libxul and from uutils:

```
xor edx, edx  ; test dl, dl   ; jne  +0xf     (never taken; cdef_filter_block_c)
mov r10d, 0x3f; test r10d,r10d; jg   -0x70    (always taken; VP8EnterCritical)
mov ecx, 0x10 ; cmp  rcx,0x28 ; ja   +0x79    (never taken; wasm2c bounds check)
```

**The side-entry gate is the whole check.** Raw adjacency counts the
first arm at 1,096 on uutils, 1,381 on libxul and 704 on go. Most of
those are unsound: the `TEST` is a branch target reached from paths
where the register is not zero, the shape being a block that falls into
a shared join. **All 704 of go's are side entries**, so go's true
population is zero, and the arm is absent from every C binary in the
corpus. The gate has a second edge that is easy to get backwards: a
site where the *zeroing instruction* is the branch target is still
sound, since every entry there executes it, and rejecting those drops
uutils from 521 to 189. Between the two errors this family can be
counted as anything from 189 to 1,096.

Neither arm is concentrated in one file: 250 libxul functions for the
zeroing arm, 242 for the immediate arm -- though wasm2c's generated
dispatcher supplies 93 of that arm's 457, so the row carries a smaller
version of the `mov rbp, rsp` caveat.

Distance is not needed: uutils' histogram is 559 at d1 against 32 at
d2 and 13 beyond, so adjacency plus the existing flag-producer walk
covers the population.

The proof burden was the lightest of any row in this file. The first arm needs
no constant model at all -- a zeroing idiom is recognized by its two
operands naming one register -- and the second needs a single
immediate, where the `remat|movimm` row above needs a tracked constant
per register. What both needed beyond the shipped machinery was a flag
*consumer* search: `flags_live_after` already walks forward sixteen
instructions, but it answers whether the flags are read, not by which
condition, and these checks have to name the consumer and see that it
reads one.

The shipped "redundant TEST after flags" reported 28 on uutils and 9 on
geckodriver, so this was a gap rather than a re-count of covered ground.
It stayed one: on libxul the zeroing arm took over 16 sites that check
had been reporting (556 to 540) and added 322 it could not see.

Two cautions were written here for an implementer, and both survived
into the shipped checks. The rewrite deletes instructions, so as a byte
patch it would be a `NOP` fill plus a `Jcc`-to-`JMP` opcode swap (same
length for both rel8 and rel32); as a codegen report it is one finding
per site, which is what both checks emit. And a never-taken branch means
the code it guards is unreachable, a stronger statement about the
compiler's output than any other row in this file makes -- said outright
in both README entries rather than implied.

## Ported from armlint (2026-09 cross-project audit)

armlint's shipped check table was walked against x86lint's and every
member with an x86 spelling was counted, in the other direction from
the rest of this file: the candidates here are things armlint already
*ships*, so the question is not whether the rewrite is sound but
whether the shape exists on x86 and survives its own conditions.

Figures marked **2026-09 port sweep** are whole-binary `objdump`
adjacency counts over libxul (32.1M decoded instructions, against the
30.08M x86lint's symbol-restricted scan reports), go 1.92M, libcrypto
828k, libstdc++ 358k, libc 356k and bash 254k. The sweep applies no
liveness proof and no side-entry gate and is not symbol-restricted, so
every figure is an upper bound admitting data-in-text -- the same
standing this file gives its `-A`-swept binaries.

| Pattern | Rewrite | 2026-09 port sweep |
| --- | --- | --- |
| ~~`LOCK CMPXCHG` retry loop whose body is one bitwise op~~ | ~~`LOCK OR`/`AND`/`XOR`~~ | **Done: "CAS loop foldable into LOCK op".** Shape 614 in libxul (466 OR, 132 AND, 16 XOR), 3 libc, 0 elsewhere; realized **19**, all libxul. See the note below -- a 32x collapse with a single cause |
| ~~vector load whose sole use is the next vector op's source~~ | ~~fold into that operand~~ | **Done: "load foldable into vector op".** Shape 9,298 in libxul, of which 541 were predicted to survive a deadness proof; realized **583** (libcrypto 176, and 0 in libc, libstdc++, go and bash). See the note below -- the 17x gap between shape and finding is the register allocator being right, not the proof being timid. Two scalar siblings are measured in their own row below |
| ~~GPR load whose sole use is a transfer into the vector file~~ | ~~fold into that transfer~~ | **Done: "load foldable into vector transfer".** `mov r, [m] ; movd/movq xmm, r` and `mov r, [m] ; cvtsi2sd/ss xmm, r`. Shape 470 in libxul and 34 in go; an estimate put the survivors at 16 and 13, and the check reports **10 and 2**, with 0 in libc, libstdc++, libcrypto and bash. The originally published figures were the bare shape (370 and 100). See the note below |
| adjacent immediate-zero stores at consecutive addresses | one wider store | **Filed as [#30](https://github.com/gaul/x86lint/issues/30); sized at 528 after a 15x correction.** Re-counted by maximal run rather than by pair: libxul **20,870** runs covering 45,626 stores; libstdc++ 396 runs, libcrypto 339, go 331, libc 91, bash 78. `tools/shapescan` carries the candidate and realizes **488** in libxul plus 40 elsewhere (bash 23, libcrypto 8, go 6, libc 3, libstdc++ 0). It reported 7,225 until 2026-09-26, when the span arithmetic was applied: a store covers 1, 2, 4 or 8 bytes and nothing between, so most spans were never mergeable at all -- see the two notes below. Blocked on a policy question, not on proof |

**The CAS fold, and why its shape overstated it 32x.** The check
ships, and the collapse from 5,192 `LOCK CMPXCHG` + `JNE` pairs to 614
fetch-op-shaped loops to **19 findings** has one cause worth recording:
LLVM already lowers an `atomic_fetch_or` whose result is *discarded*
straight to `LOCK OR`, so a CAS loop that survives to the binary is
usually the value-returning form, which no single x86 instruction
spells. dav1d's two dominant tails say it outright -- `jne L ; test
eax, eax` and `jne L ; or eax, ecx` both read the old value the fold
would discard. That also explains the **zero ADD and SUB loops
anywhere in the corpus**: `LOCK XADD` is the one value-returning locked
form, so the compiler reaches for it directly and the CAS spelling
never appears. The 19 that remain are real and concentrated:
`HttpBaseChannel`'s constructor sets eight bitfield flags in a row,
each its own five-instruction CAS loop, each old value killed by the
next loop's reload. This is the fourth row in this file whose
population is a property of what the compiler *already* optimizes, and
the first where measuring the tail of the loop rather than its head was
what showed it.

**The vector fold, and the 17x its shape overstated.** It now ships. It is the
"load foldable into ALU" family with the consumer set widened past the
GPR ALU. The alignment condition is unusually clean for x86: a
`movaps`/`movdqa` producer *proves* its address 16-byte aligned,
because the instruction faults otherwise, so folding into a legacy-SSE
memory operand inherits that proof -- the instruction the fold deletes
is the one carrying the evidence for the instruction that survives. A
`movups`/`movdqu` producer proves nothing and may fold only into a VEX
consumer, which carries no alignment requirement, which is why the two
arms are counted separately above.

The first draft of this row read "9,279 libxul sites, several times the
1,631 the scalar arm realized", and that was a shape count with the
rewrite's own deadness condition not applied -- the mistake this file
exists to stop. Applying it:

```
reuse    6,670  (72%)  the loaded register is read again
window   1,889  (20%)  the 12-instruction scan reached no verdict
xfer       198  ( 2%)  a control transfer ended the scan
dead       541  ( 6%)  foldable
```

**The 72% is the register allocator being right, not the proof being
timid.** A vector constant is loaded into a register precisely because
it is used more than once, and folding would turn one load into N; the
unrolled-accumulator shape, one mask applied to four or eight
accumulators, is most of that mass. Only the window and transfer rows
are recoverable by a sharper proof, so the ceiling is under 800. What
survives is concentrated -- `mulps` is 350 of the 541, and **539 of the
541 are RIP-relative constant-pool loads**, so this is "a constant used
once", not pointer traffic. The modal site is a vectorized polynomial
kernel reloading its coefficients one at a time through one scratch,
where the next constant's load is itself what proves the previous one
dead:

```
movaps xmm2, [rip+A] ; mulps xmm8, xmm2 ; divps xmm8, xmm10
movaps xmm2, [rip+B] ; addps xmm8, xmm2
```

libcrypto's 176 are a different population with the same cause: OpenSSL's
hand-written AES-NI perlasm loads a round key per round and uses it once,
which is what a fold the compiler already performs leaves behind.

Everything else is the existing family's machinery: sole use, register
deadness, adjacency. **Realized 583 against the 541 predicted**, the
closest estimate in this file and the second to land high rather than
low. The overshoot is understood and has the same shape as the zeroing
arm's: the estimate counted a fixed list of consumers and only the
alignment-proving producers, where the check asks XED whether the
consumer has a memory form at all and carries the unaligned-into-VEX arm
besides. Against that it scans only symbol ranges where the estimate read
whole sections. Two conditions the estimate never applied, both pushing
the same way. The both-successors split is deliberately not used: 198 of
the 9,298 end at a control transfer, so it would buy under 2% for the
machinery it costs.

**The two scalar siblings are the same fold with a general-purpose
register as the waypoint**, and their published figures were the bare
shape:

```
mov eax, [rip+X] ; cvtsi2ss xmm0, eax  ->  cvtsi2ss xmm0, dword ptr [rip+X]
mov r12, [rax+4] ; movq     xmm0, r12  ->  movq     xmm0, qword ptr [rax+4]
```

MOVD/MOVQ and CVTSI2SD/SS all take a memory source, so the integer
register is a pure waypoint. Beyond the instruction and the register
this deletes a cross-domain transfer, which costs bypass latency on
every core; the folded form never touches the integer file. The
deadness gate takes libxul's 470 to **16** and go's 34 to **13**, with
4 sites and 0 findings elsewhere -- 6% of the shape, a 20x overstatement
by the same mistake the vector row made.

`movd`/`movq` collapses hardest, and the reason is specific: **275 of
its 370, or 74%, read the integer register again**, which is the value
being wanted in *both* files. That is exactly why it was loaded into a
GPR rather than straight into the xmm, so folding would load the same
memory twice. The `cvtsi2s` half fails differently, mostly at a control
transfer inside the window, which is why this check does take the
both-successors split the vector one declines: 115 of the 470 end that
way against 2% for the vector fold. What survives is the RIP-relative
global read once and converted -- Firefox reading integer preference
mirrors into floats, where the next load of the same register is what
proves the previous one dead.

One thing that looks like a conflict and is not: CVTSI2SD merges into
its destination's upper bits, which is the shipped "missing SSE
dependency break" finding, and the fold does not change that. Both fire
on the same site, independently and correctly -- one says fold the load,
the other says insert the XORPS. The unit fixture pins the pair at two
findings rather than hiding it.

**Realized 10 and 2 against the 16 and 13 estimated**, and this is the
one row here whose estimate ran *high*. The cause is the same rule that
explains every other miss, applied in the other direction: the estimate
was made by weaker machinery than the one that realized it. Its
read-detection was a regular expression over disassembly text, where
`inst_reads_reg64` also sees implicit operands and memory base and index
registers, so the estimate under-counted reads and therefore
over-counted deaths. go's 34-site shape falling to 2 rather than 13 is
almost entirely that. A shape count is an upper bound, but so is a
liveness estimate built on a cruder reader than the check's own.

**The zero-store merge needs a policy decision before it needs code**, and
is filed as [#30](https://github.com/gaul/x86lint/issues/30) with the
measurement and the argument. The rewrite is armlint's
(`check_ldp_stp_coalesce`'s zero arm and `check_stp_wzr_to_str_xzr`), and
the dword run is the clean case -- `C7 /0 imm32` twice is 14 bytes against
one `48 C7 /0 imm32` at 8, a store uop saved as well, and `MOV r/m64,
imm32` sign-extends so zero costs the same immediate at either width. But
it changes the *granularity* of a memory access, which the standing rule
behind `check_shift_zero` and
[#29](https://github.com/gaul/x86lint/issues/29) -- no finding changes
the set of memory accesses -- was written to forbid. Merging is not
deleting, nothing stops being written, and every compiler's store-merging
pass does exactly this, so the rule may simply be about deletion; that is
the call to make. The 2026-09-26 finding below strengthens the case: the
residue is stores to distinct objects, which is a gap no source-level pass can
close, and the merged store writes byte-for-byte the same values to the same
addresses -- so it cannot fault where the originals did not, the span being
contiguous by construction.

**Counting by run rather than by pair is what made the row honest.** An
eight-store run is one opportunity, not seven, and the pair count also
missed every mixed-width run: libxul's ~6,000 same-width pairs are really
20,870 maximal runs covering 45,626 stores. Bucketing those by the bytes
they span says what each would merge into -- 284 at 2 bytes, 1,057 at 4,
6,927 at 8, and 12,602 above 8 -- so about 8,000 collapse to a single
store outright and the rest collapse partially. The small binaries look
empty (21 in libstdc++, 28 in libcrypto) for a reason worth keeping:
their runs are overwhelmingly *pairs of qword stores* spanning 16 bytes,
which the no-new-register model cannot improve at all. That is not the
shape being absent, it is the cheap half of the rewrite not applying.

**Then counting by run turned out not to be enough either, and the fix is one
line of arithmetic (found 2026-09-26).** The gate accepted any span from 3 to 8
bytes on the reasoning that it becomes one `MOV QWORD PTR, 0`, and that is
false for five of those six lengths: a store covers 1, 2, 4 or 8 bytes and
nothing between, so an eight-byte store over a five-byte span would clobber
three bytes the original never wrote. The fewest stores covering B contiguous
bytes is **popcount(B)** -- one per set bit, since x86 permits the unaligned
pieces -- and a run is worth reporting only when it exceeds that. The realized
libxul runs, bucketed:

| stores | span | count | popcount(span) | gain |
| --- | --- | --- | --- | --- |
| 2 | 5 bytes | **5,297** | 2 (`4+1`) | **none** |
| 2 | 3 bytes | 946 | 2 (`2+1`) | **none** |
| 2 | 6 bytes | 435 | 2 (`4+2`) | **none** |
| 3 | 7 bytes | 59 | 3 (`4+2+1`) | **none** |
| 2 | 8 bytes | **465** | 1 | 1 store |
| 3 | 3 bytes | 12 | 2 | 1 store |
| 2-4 | 4 bytes | 9 | 1 | 1-3 stores |
| 3 | 6 bytes | 2 | 2 | 1 store |

So **73% of the population was two stores spanning five bytes, which is already
the shortest cover of its span**, and 7,225 becomes 488 -- the refusal is now a
line of its own in `shapescan`, and 6,737 + 488 is exactly the old figure.
Corpus-wide the candidate is **528**, of which 502 are one shape: two dword
zero stores spanning eight bytes. This is the third row in this file whose
count was defined by a condition the rewrite imposes and the gate did not
apply, after the ALU fold's operand role and the LEA fold's encodability, and
the first where the missing condition was pure arithmetic on the *output*
rather than a property of the input.

**Why the residue exists at all: the stores are to different objects, which no
compiler will merge across.** Both toolchains merge within one object and
neither merges between two, at `-O2`, in the same file:

```c
struct s2 { int x, y; };
void struct_members(struct s2 *p) { p->x = 0; p->y = 0; }
    // clang AND gcc:  movq $0x0,(%rdi)

void two_locals(void) { int a = 0, b = 0; sink(&a, &b); }
    // clang AND gcc:  movl $0x0,0x4(%rsp) ; movl $0x0,(%rsp)
```

The store-merging pass is not weak -- it is the object boundary it will not
cross, and cannot: those are two `alloca`s, and one store spanning both is out
of bounds for each in the IR's model. Their adjacency exists only after
stack-slot assignment, by which point the pass has run. **338 of the 465
improvable libxul sites are rbp/rsp frame slots**, which is exactly that shape:

```
32004e6: movl $0x0,-0x154(%rbp) ; movl $0x0,-0x158(%rbp)
3482988: movl $0x0,-0x44(%rbp)  ; movl $0x0,-0x48(%rbp)
```

The dominant *unmergeable* shape has the same explanation running the other
way: `struct { int x; char c; }` with both members zeroed gives `movl` +
`movb`, which is correct output and is what libxul's SIPCC SDP parser is full
of.

That reframes the policy question in the rewrite's favour, and it is the best
justification any candidate in this file has: **this is a gap a source-level
pass structurally cannot close and a binary-level tool can.** Two things still
open. 47 of the improvable sites go through a pointer rather than the frame,
and those *should* have merged per the control above -- either an alignment
refusal or two distinct objects reached through one register, worth one dump
before the row is called settled. And a caveat for the documentation rather
than a gate: an eight-byte store over a four-aligned span can straddle a
64-byte line where two four-byte stores would not, which the tool cannot see
for a frame slot, `rsp` being unknown at scan time.

Two x86-only wrinkles if it proceeds: a 2-byte span must not be merged,
since a `66`-prefixed `imm16` store is this tool's own
length-changing-prefix finding and its fix would create another, so byte
stores merge four at a time rather than two; and above 8 bytes the merge
wants a zeroed XMM the surrounding code may not have, spelled `MOVUPS`
rather than `MOVAPS` since byte and dword stores prove nothing about
alignment. That register is the whole difference from armlint, where
`xzr` exists and the wider store needs nothing allocated.

**Measured and near-dead, with one exception that was neither.** Every
remaining armlint check with an x86 spelling, now carried by
`tools/shapescan` so the figures are the gates' own and re-runnable. Shape
and realized are corpus-wide over libxul, go, libcrypto, libstdc++, libc and
bash:

| armlint check | x86 spelling | shape | realized |
| --- | --- | --- | --- |
| ~~compare whose flags are overwritten unread~~ | ~~delete the `CMP`/`TEST`~~ | 2,327,914 | **Done: "dead compare", 386** (libxul 352, go 34, and 0 in glibc, ld.so, bash, libstdc++ and libcrypto). The 396 this row carried was a stale shapescan figure; the shipped check and shapescan now agree at 386, which is the number two independent counts give. See the note below |
| ~~`neg` + `add`/`sub`~~ | ~~`neg r ; add r2, r` -> `sub r2, r`~~ | **Done: "NEG foldable into ADD/SUB", 16** |
| ~~redundant zero-extension by producer threshold~~ | ~~generalized past extension-after-extension~~ | **Done: "redundant zero-extension", 54** (libxul 48, go 6) |
| `shift` foldable into shifted-register form | `shl r, k<=3 ; add r2, r` -> `lea` | 17 | 0 |
| ~~`umov` of lane 0~~ | ~~`pextrd/q ..., 0` -> `movd/movq`~~ | **Done: "suboptimal lane-0 extract", 10** |
| `mov #C` + variable shift | `mov ecx, imm ; shl r, cl` | 6 | 0 |
| ~~`csel Rd, Rn, Rn`~~ | ~~same-register `CMOVcc`~~ | **Done: "redundant CMOVcc reg, reg", 3** |
| vector self-op identity | `pand`/`por`/`psub` with one source | 0 | 0 |
| `and xd, xn, #0xffffffff` | `and r64, 0xffffffff` -> `mov r32, r32` | 0 | 0 |
| widening extend + `scvtf` | `movsxd` + `cvtsi2sd` -> 32-bit convert | 0 | 0 |

**The dead compare shipped on the smallest predicate in the table and the
largest shape in this file.** 2.3M register-only `CMP`/`TEST` instructions
across the corpus, 386 of them dead -- a 6,000x collapse that is the gate being
right rather than a defect, and the refusal breakdown says so in one line
(`the flags are live afterward`, all of it). The check function is nine lines;
the claim lives entirely in the dispatcher's existing `flag_concerns` gate,
declared `FLAG_ARITH` because deleting a compare stops it producing all five.
That is "suboptimal MOV zero"'s composition read backwards -- there the flags
are what the rewrite would newly clobber -- and it is the first row here to
need no new machinery at all.

*Two things the build turned up that the sizing had not.*

**Deletion supersedes narrowing, and the interaction is real even though the
corpus has none of it.** A dead `CMP reg, 0` is also a "suboptimal CMP zero"
(use `TEST`), and reporting both is the "two shipped checks fighting over one
instruction" this file warns about. Measured first: **zero of the 386 sites
share an address with any other finding**, so the conflict is structurally
possible and empirically absent. It still got a rule -- a `deletes_instruction`
row stops the table, and the three redundant-compare checks consult
`dead_compare_reported` -- because the alternative is shipping a known
contradiction that nothing would catch until a user hit it. Confirmed free:
"redundant TEST after flags" stays at 540 on libxul and 7 on glibc.

**The unit suite found the interaction before the corpus could**, and that is
the argument for fixtures that assert a total rather than a category. Seven
existing assertions moved, every one because a fixture ended in
`test reg, reg ; ret` -- which is a dead compare, exactly as three of those
fixtures' own comments had already said in prose ("no consumer, so the flags
are unread and the site is a dead test rather than a decided condition"). The
sharper consequence is for `flags_test_redundant`'s arithmetic-producer arm:
its CF/OF divergence needs those flags provably dead, and a bare `RET` tail was
the only fixture shape that gave it that -- so its own tests were all sites the
new check now owns. Rewritten to end `test ; setz cl ; ret`, which keeps ZF
live for the arm under test while CF and OF still die at the RET, and is a
better fixture for having a reason to exist.

**The vector self-op row is zero, and was 3 for an unsound reason.** All
three of libxul's sites were `subps xmm1, xmm1`, and the floating-point
self-subtract is not a zeroing idiom: `x - x` is `+0.0` only for a finite
`x` and NaN for an infinity or a NaN, so rewriting it to `XORPS` would change
the result. Excluding `SUBPS` and `SUBPD` -- the integer `PSUB` and the
signed `PCMPGT` really are always zero -- empties the row. It was the only
candidate here whose shape count came from a rewrite that does not hold, and
it was caught by writing the exclusion down rather than by any measurement.

**The branch-to-next row was recorded here as zero, and it shipped
instead.** It is **964** findings -- libxul 909, libcrypto 47, go 8 -- every
one realized, since neither form writes a register and both outcomes fall
through so there is nothing to gate. The earlier census parsed each
instruction's address out of `objdump` with its trailing colon still
attached, so `strtonum` returned 0 and every "is the target the next
instruction" test compared against zero. It reported a plausible number --
none -- and nothing looked wrong, which is the silent-failure mode armlint's
`--selftest` was built for and the reason a candidate belongs in a tool
rather than in a shell pipeline.

What the sites are is worth keeping too: hand-written SIMD, not compiler
output. libjpeg-turbo's `jsimd_ycc_rgb_convert_avx2` emits `jmp` to a NASM
macro label that lands on the very next instruction, most of libxul's 909,
with 47 more in libcrypto's perlasm. That is exactly the population armlint
documents for its own version -- compilers emit none, and the catch is
assembly and JIT emitters. See
[analyses.md](analyses.md#branch-to-the-next-instruction) for why only the
rel8 spelling is matched, which is a relocation argument rather than a size
one and costs 40 libxul sites and 5 in glibc.

Two rows shifted on better gates rather than on a bug. The dead compare rose
from 291 to 396 because `flags_live_after` reads a `RET` as flag death where
the census did not, and the zero-extension row is quoted here as the
*generalization alone*: counting extension-after-extension too put it at 285
against the shipped "redundant re-extension" check's own 254, which is
re-reporting covered ground rather than sizing a candidate.

## Parity gaps with armlint (2026-09 cross-check)

Driver, tooling and reporting rather than analyses. armlint's check table is
roughly half the size of this one's and its ELF driver has grown past it in
these seven ways; the eighth row is the one the audit found already broken
rather than merely missing.

| Item | Notes |
| --- | --- |
| ~~Linker import glue scanned as if it were compiler output~~ | **Done, 2026-09-15 (833a433).** The `.plt`, `.iplt` and `.plt.*` sections were linted, contributing a constant 135 unfixable findings per stripped binary: a lazy-binding entry pushes its relocation index with the 5-byte `push imm32`, so every entry whose index fits a signed imm8 draws an oversized-immediate finding and the count saturates at exactly 128, plus 7 from the resolver jumps. Identical in libstdc++ (1,105 PLT entries), bash (236) and libcrypto (161), and enough on their own to fail the non-zero exit a compiler test suite gates on. Excluded by section rather than by symbol, because the symbol restriction already hid it wherever `.symtab` survived and could not where it did not, so the noise appeared only on stripped binaries. `-A` still scans the glue; `-e` is untouched, PLT entries being real IBT targets. The fix also had to read the section-name table for every run rather than only under `-v`, `-e`, `-i` and `--json` -- a first version left that alone and silently did nothing in exactly the plain invocation it exists for |
| Mach-O and universal-binary support | The driver reads ELF only: `main.c` contains no Mach-O or PE constant at all. armlint reads ELF, thin Mach-O and fat binaries, walking every ARM64-family slice. The direct gain is macOS Intel binaries, but the larger one is that **every cross-project figure in this file compares a Linux ELF corpus against armlint's macOS Mach-O one** and has to caveat it; a shared format would let the two tools measure the same binaries for the first time. What it needs: the `LC_SEGMENT_64`/`LC_SYMTAB` parse, `LC_FUNCTION_STARTS` for the scan restriction on stripped binaries (ELF has no equivalent and simply gives up there), the fat-header walk, and the `__stubs`/`__stub_helper`/`__objc_stubs` exclusion that pairs with the PLT row above. Most of this is architecture-independent and already written in armlint's `main.c`, the cputype filter aside |
| ~~Durable candidate sizing~~ | **Done, 2026-09-15: `tools/shapescan`.** Sizes a named candidate with the rewrite's own conditions applied and reports which gate refused the rest. Candidates are C predicates rather than a data description, because every one measured this session needed operand-role matching, branch arithmetic, encodability through XED or a liveness walk; the file includes `x86lint.c` so a shipped candidate is measured by the code that realizes it, and an unshipped one is a draft check that moves into the linter rather than being rewritten. It mirrors the driver's corpus byte for byte -- same masking, same branch-target prepass, same decode and resync -- so the four shipped candidates reproduce x86lint's own counts exactly (19, 583, 10 and 352 on libxul), which is the tool's regression test. **The refusal breakdown is the point**, and it already said something no ad-hoc census had: of the vector fold's 18,236 libxul sites, 5,743 fail *encodability* rather than liveness, a third of the shape that every throwaway script had pre-filtered away and so never counted. What does not port from armlint's `shapescan.py` is `--selftest`'s mask verification, which exists because armlint hand-writes encoding masks; XED removes that failure mode |
| ~~A target-core axis (`-t`)~~ | **Done, 2026-09-15: [#28](https://github.com/gaul/x86lint/issues/28).** Four behaviours whose worth is per-core became gates rather than prose: the slow-LEA exclusion, POPCNT's phantom destination, the length-changing prefix stall's MOV half and the SUB zeroing idiom. A check declares `target_requires` the way it declares `ext_required`, and `generic` sets every bit so the default scan is what it was. On libxul `-t icelake` takes "ADD foldable into LEA" from **2,678 to 28,064** and silences 6,431 POPCNT findings; the residue this file recorded as 37,037 was measured without every gate applied and the real figure is 25,386. The LCP split is the one that improves existing output rather than adding to it: MOV is 92% of that check's findings on rustc and pays nothing from Sandy Bridge through Skylake |
| ~~An audit or advisory finding class~~ | **Done, 2026-09-15: `-c`.** Three kinds, and the hard half was deciding what the class means rather than adding the flag. A check states a verified rewrite (the default, and what makes a non-zero exit meaningful), advice whose fix the tool cannot check, or a review item that is not a rewrite at all. Membership is the checks that already described themselves that way: the SETcc zero-extension and the length-changing prefix stall are advisory, the IBT-bypassing NOTRACK call is security. The naming collision was real -- `-a` already means scan every byte -- so the flag was `-c` until 2026-11-05, when the flags were aligned with armlint's: the classes are `-a` as in armlint, scan-all is `-A`, and `-c` is the constant census. Enabling a class makes its findings count like any other, matching how `-e` findings already behave |
| ~~Snapshot/integration suite~~ | **Done, 2026-09-15: `snapshots/`, 19 files.** Added as a layer over `driver_test.sh` rather than as a migration, because armlint's shape does not transfer: its `.expected` files replace assertions, and x86lint's 115 `expect`/`reject` lines each state *why* a fixture exists, which a snapshot cannot. So the assertions stay and the snapshots pin everything they do not name -- column widths, ordering, a count on a line nobody wrote a grep for -- across all 19 report surfaces (default, `-A`, `-v`, `--json`, `-f`, `-i`, `-i -v`, `-e`, `-m`, `-a`, `-t`, the PLT skip and the usage text). The work that made them portable was deciding what belongs to the linker rather than the tool: section index, section load address, `--json`'s absolute vaddr, the census's sample addresses, an unpadded target's address, and whether the host's `ld` synthesizes an empty `ISA_1_USED` word or emits no note at all -- the last is why the existing assertion had accepted two spellings. Section-relative offsets, symbol names, byte spellings and every count stay. `make snapshots` regenerates; a missing snapshot is a failure, not a silent create; mismatches print a labelled diff and the run continues, so one invocation shows every changed report. The same commit deleted the suite's own skip: no C compiler now exits 2, because a skip that exits 0 is indistinguishable from a pass to `make` and to CI |
| ~~JIT-dump → ELF converters~~ | **Done, 2026-09-15: `tools/v8dump2elf.py`, `tools/jitdump2elf.py`, `tools/spidermonkey-jitdump.patch`.** Two converters where armlint has three, because the x86 half of the problem is shaped differently: V8's `--print-opt-code` prints encoding bytes and needs no patch, while **neither SpiderMonkey nor JSC prints a byte on x86-64** -- `IONFLAGS=codegen` is AT&T assembly with offsets, which is exactly why the 2026-09 sweeps in this file were awk over text. Both therefore need a hook, and a hook hands over the same four things whatever the engine (address, length, name, bytes), so one binary container serves both: `"X86J" | u64 addr | u32 size | u32 namelen | name | code`, concatenated with no file header so a killed process's dump still parses up to its truncation. The SpiderMonkey half is shipped as a patch to `jit::Linker::newCode`, the one place every blob passes through, and was **verified against SpiderMonkey's own `IONFLAGS=codegen` listing**: same instructions at the same offsets, with the `movabsq $0x0` patch placeholders carrying their linked values, which is what a linter should see. `--raw` reads a bare blob from the shell's own `disnative(f, file)` for a spot check with nothing patched. The driver needed one fix to make the naming worth anything: attribution skipped ET_REL outright, since an ordinary object leaves every section at address 0 and the names would pile up -- a JIT image is the ET_REL case that *does* carry real addresses, and now gets a per-tier by-function table. First contact: TurboFan 79 findings in 1,328 instructions, SpiderMonkey 560 in 16,992, both dominated by the same class (49 and 360 oversized branch displacements) because neither engine runs the relaxation pass an assembler does. `jit_test.sh` covers the parsers on synthetic dumps, so `make check` needs no engine |
| ~~Differential against the decoder's own model~~ | **Done, 2026-09-26: `x86lint_model_check`, a `make check` layer.** `ARMLINT_LIVENESS_SWEEP=1` sweeps all 2^32 A64 encodings asserting that anything Capstone reports as read is never classified dead, and found four real defects on its first run. x86 has no enumerable encoding space, but XED's static instruction table is an enumeration of every iform it knows, and the oracle is better than a second opinion -- it is the decoder the findings are built on. **Five properties over 10,879 iforms and 17 fixtures; zero disagreements**, which is a weaker result than armlint's and needed its own evidence to be worth anything. See the write-up below |
| ~~Doc split~~ | **Done, 2026-09-15.** armlint keeps a 554-line README plus a 3,795-line `analyses.md`; x86lint carried everything in one file that had reached 1,542 lines. The 77 implemented analyses moved to [analyses.md](analyses.md) verbatim, and the README's section became a linked two-column table: 729 lines and 1,057. The move was mechanical and checked as such -- every heading has exactly one link and every link a heading, and a token-level diff confirms the only prose that did not cross is the struck-through NOP row, which is not an implemented analysis and stayed in the table. **Second split, 2026-11-30:** the README had regrown to 2,060 lines, so the design argument, the driver's exclusions and the test layers moved to [design.md](design.md), the nine modes to [modes.md](modes.md) and the tools to [tools.md](tools.md), leaving a 433-line README of tables and usage. Checked the same way: every original line is in one of the four files except 28 deliberately edited ones (re-pointed links, a stale MiniDebugInfo claim, the NOP row, which "Suboptimal NOP runs" below already covers) |
| ~~Long option names~~ | **Done, 2026-11-05, in both tools at once.** Every option has a long name (`--verbose`, `--all-bytes`, `--function`, `--endbr`, `--isa`, `--registers`, `--constants`, `--inlining`, `--jcc`, `--thunks`, `--properties`, `--assume`, `--tune`, `--enable`) and its letter stays as an alias; `--help` prints the table the parser reads from, so no option can be parsed undocumented. The letters had stopped being mnemonics once they collided -- `-n` for inlining because `-i` is the ISA census, `-s` for thunks where armlint's `-s` is a Mach-O slice -- and neither tool had a `--help` to look them up in. The names shared with armlint are the same there: `--assume` rather than `--extension` because `v8` (and armlint's `spidermonkey`) asserts a convention, not an extension, and `--enable` because what it enables differs, finding classes here and audits there |

## Coverage gaps in shipped checks

A population counted independently says nothing about which spellings
a *shipped check's* decoder chain accepts. armlint found two real
holes this way, both of which had been reporting plausible numbers off
a fraction of their own population. Measuring each x86lint check
against the shape it claims found one gap worth investigating and one
that closed itself.

| Check | Reports | Population at d1 | Notes |
| --- | --- | --- | --- |
| ~~LEA foldable into memory~~ | libxul **1,359**; go **184**; libc **2** | libxul 14,923; go 658; libc 254 | **Investigated and mostly closed.** The 12x figure was the wrong measurement: `defuse`'s `lea->addr` counts a LEA whose sole use is an address and asks nothing about whether the combined address is *encodable* or the register provably dead. See the breakdown below; the check gained 111 findings from a liveness fix and 87 more from the RIP-relative arm, and the rest of the residue is refusals it should be making |
| redundant TEST after flags | libxul 556; libc 7; go 4 | `cmp0` d1: logic 329, arith 1,637, **test-width 405** | The logic and arith rows are covered (the check searches a window, not just d1, and arith is an upper bound gated on CF/OF deadness, exactly as documented). The test-width row -- 405 sites, 357 of them libxul -- is the check's exact-register match refusing a TEST that names a different width of the producer's register. That refusal is deliberate and sound (`AND EAX, EBX` clears bits 63:32 where `TEST RAX, RAX` reads a sign bit the narrow form never sees); the question this row left open -- whether the narrowing direction, with the producer the *wider* one, is admissible -- is now answered, and not in the terms it was asked: **the test-width row is almost entirely the zeroing idiom**, where every width agrees because the register is zero. See "Constant conditions" above, which supersedes this row -- the sites it names are not a widening puzzle but a decided condition, and are now reported as one by "constant condition after zeroing" (338 findings on libxul) |

**Breaking down the LEA fold's residue.** Classifying every adjacent
LEA-then-memory-base pair in libc with an independent objdump pass,
against the 542 the shape count admits:

```
235  the LEA is RIP-relative        (218 of them feed an indexed consumer)
111  two indexes between the pair   unfoldable: one addressing mode, one index
  1  a segment override on the consumer
195  candidates needing only liveness -- of which 9 are actually dead
```

So libc's true population is about **10**, not 254, and the check
reporting 0 was nearly right rather than 254x wrong. One real fix came
out of the investigation and shipped: the deadness walk used
`reg_live_after`, which ends at every control transfer, and a folded
address is very often consumed by a compare or a load the next
instruction branches on. Switching to `reg_live_after_branch` -- the
both-successors split written for the compare fold -- took libxul from
1,215 to **1,326**, 111 gained and none lost, all of them the shape
`lea rdi, [rsi+rdi*4] ; cmp [rdi], r14d ; je`. It did nothing for libc,
whose residue is encodability rather than liveness.

The **RIP-relative arm** has since shipped, and it is the one
prediction in this file that landed. `lea rax, [rip+X] ; mov r14, [rax]`
is `mov r14, [rip+X']`, which the assembler resolves; but RIP-relative
addressing admits no index, and **95% of the RIP pairs feed an indexed
consumer** -- the jump-table and global-array shape `lea rax, [rip+X] ;
mov ecx, [rax+rdx*4]`, which has no one-instruction spelling. Sizing it
that way, through the condition the *rewrite* imposes rather than the
shape, predicted **89 sites**; the check reports **87** (libxul 33, go
31, libstdc++ 13, libcrypto 8, libc 2). Every earlier row in this file
overstated its rewrite by between 5x and 300x, and the difference is
not the tools -- it is that this estimate applied the encodability
condition before counting, and the others did not.

It carries the actionability caveat armlint records for `adrp`+`add`:
where the LEA holds a relocation this is a codegen suggestion rather
than a byte patch.

## rwfuzz coverage (2026-11-10)

`tools/rwfuzz` (design.md, "Tests") runs each finding's rewrite
against the original on random programs. Its first full run, `all` at
10,000 programs (seed 0, `-t zen`, BMI1/BMI2/MOVBE on), ran 107,940
findings of 68 kinds; the control arm changed the result in 1,824 of 5,296
refused rewrites. Four rows mismatched, each a soundness bug in the check:

| Row | Run | Mismatched | Shape |
| --- | --- | --- | --- |
| ~~constant condition after immediate~~ | 1,948 | 345 | the compare's flags are read past the consumer -- a second Jcc/CMOVcc/SETcc, an ADC, or the function's end -- and deleting the compare hands that reader older flags. **Fixed:** the flags must be dead past the consumer, for a Jcc past the successor the decided condition takes. Mozilla 160 libxul 94 -> 85 |
| ~~constant condition after zeroing~~ | 1,722 | 31 | the same, through the zeroing arm. **Fixed** with it; libxul 24 -> 22 |
| ~~suboptimal LEA~~ | 3,409 | 124 | `lea rax, [eax+ecx]`: a 32-bit address under a 64-bit destination zero-extends a 32-bit sum, which `add rax, rcx` does not. **Fixed:** the address must be at least as wide as the destination |
| ~~redundant bit-scan default~~ | 1,509 | 72 | `mov rcx, 64 ; tzcnt rcx, rcx`: the bit scan reads the default it is said to overwrite. **Fixed**, with a second hole the widened plant then found (246 of 1,511): `mov ecx, 16 ; tzcnt cx, si`, whose 16-bit write leaves the MOV's upper zeroes standing. The scan may not read the MOV's register, and its write must cover the MOV's |

A fifth came out of a second seed (777) after the four were fixed:
"load foldable into vector op" took a register-form `MOVSD` into the
loaded register as a kill, though it merges into the upper lanes the load
filled. **Fixed**; one of the two libxul findings it removed was a real
instance (`movsd xmm3, xmm2 ; divpd xmm1, xmm3` after the load). A sixth
came out of seed 2: "redundant zero-extension" read an AND producer's
imm8 raw, so `and esi, -17` (0xEF) seemed to clear bits 31:8. **Fixed**;
both libxul findings it removed were real (`and edi, 0xfffffffc ; movzx
edi, di`).

Rows not run, and why:

| Rows | Why |
| --- | --- |
| missing APX NDD, missing APX SETZU | no host here runs APX |
| OR foldable into memory | needs `-m v8` and V8's pointer-compression register conventions |
| missing BZHI, length-changing prefix stall, AVX-SSE transition, IBT-bypassing NOTRACK call, suboptimal SETcc zero-extension, missing SSE dependency break, merging scalar move, stale VEX merge operand | advisory or security classes, or advice with no single rewrite; rwfuzz asks only for `X86LINT_CLASS_REWRITE` |

The encoding-only rows (REX, SIB, LOCK and REP prefixes, displacement and
immediate widths, the XCHG, VEX and EVEX encodings, the branch
displacement, the accumulator and one-bit forms) were planted on
2026-11-10 by the `encode` family, as raw bytes the assembler would never
choose, with rewriters that make the byte edit each row names. All 13 run
clean (343,171 findings at 20,000 `encode` programs); a check that ignored
REX's effect on SPL..DIL was caught 1,404 times in 5,000.

Two rows rest on an assumption rather than a proof: "merging scalar move"
and "missing SSE dependency break" assume a scalar's upper lanes are dead
where their lookahead cannot see. Run with those lanes ignored, a difference
still showed where the lanes had been copied elsewhere first (10 and 14 at
10,000 programs), the residue their analyses describe. **Reclassified as
advisory** (2026-11-10), so the default scan, and rwfuzz, no longer report
them; libxul's 6,217 and 213, go's 49 and libstdc++'s 2 now appear only
under `-a advisory`.

## JIT corpora (2026-09-15)

The first measurement made by *running the tool* over JIT output rather
than by reading disassembly text, using the converters added the same
day. Two workloads on two engines, so no figure below rests on one
benchmark or one engine:

| corpus | blobs | code | instructions |
| --- | --- | --- | --- |
| V8 Octane 9, TurboFan + Maglev | 2,713 | 6.9 MB | 1,619,714 |
| V8 ARES-6, TurboFan + Maglev | 5,618 | 8.0 MB | 1,876,052 |
| SpiderMonkey Octane 9, all tiers | 6,984 | 12.4 MB | 2,729,950 |
| SpiderMonkey ARES-6, all tiers | 8,365 | 17.8 MB | 4,155,785 |

V8 through `d8 --print-opt-code --print-maglev-code` and
`tools/v8dump2elf.py`; SpiderMonkey through
`tools/spidermonkey-jitdump.patch` and `tools/jitdump2elf.py`, which
catches Ion, Baseline, RegExp and the trampolines. **The corpora are
almost pure code**: 225 undecodable bytes in V8's 6.9 MB and 4,072 in
SpiderMonkey's 12.4 MB, 0.003% and 0.03%, so none of what follows is a
phantom decode of data-in-text -- the risk that dominates `-A` sweeps of
compiled binaries.

Against the same engines' own ahead-of-time code, and libxul for the
project's usual reference:

| corpus | findings | per 1k insns | branch displacement | per 1k | everything else, per 1k |
| --- | --- | --- | --- | --- | --- |
| V8 Octane (JIT) | 75,821 | 46.8 | 54,067 | 33.4 | 13.4 |
| V8 ARES-6 (JIT) | 97,841 | 52.2 | 72,061 | 38.4 | 13.7 |
| SpiderMonkey Octane (JIT) | 193,700 | 71.0 | 161,551 | 59.2 | 11.8 |
| SpiderMonkey ARES-6 (JIT) | 221,834 | 53.4 | 177,181 | 42.6 | 10.7 |
| `d8` (AOT) | 55,561 | 7.9 | 2,962 | 0.42 | 7.5 |
| `libmozjs` (AOT) | 23,225 | 5.1 | 642 | 0.14 | 5.0 |
| `libxul` (AOT) | 259,836 | 8.6 | 3,574 | 0.12 | 8.5 |

**JIT code carries six to nine times the findings per instruction of AOT
code, and one check is nearly all of the difference.** Oversized branch
displacement runs 33-59 per thousand instructions in JIT output against
0.12-0.42 in compiled binaries, a factor of 80 to 490. Take that class
out and the two worlds are within a factor of two of each other: 10.7 to
13.7 against 5.0 to 8.5. Every other class ports across unchanged, which
is the reassuring half of the result -- the check table does not need a
JIT dialect.

**The branch class decomposes completely, and the decomposition is the
finding.** Of all 464,860 branch findings across the four corpora,
**464,860 are forward branches and zero are backward.** Not approximately
zero: none. Both assemblers explain it in the same three lines of source.
V8's `Assembler::jmp(Label*, Distance)` takes `jmp_rel` when the label
`is_bound()`, which picks the 2-byte form whenever the displacement fits;
an unbound (forward) label gets the short form only when the caller
passed `Label::kNear`. SpiderMonkey's `BaseAssembler::jmp_i(JmpDst)` --
the bound-label path -- tests `CAN_SIGN_EXTEND_8_32` and emits
`OP_JMP_rel8`, while `jmp()` and `jCC()`, the unbound ones, emit
`OP_JMP_rel32` and `jccRel32` unconditionally with no near-label concept
at all.

So this is not an engine that forgot the short encoding. Both use it:
V8's Octane output holds 17,672 short branches against 254,291 long
ones, SpiderMonkey's 14,433 against 375,392. It is the one-pass
assembler's forward reservation, and the measurement is of how often the
reservation turned out to be unnecessary -- **21% of V8's long branches
and 43% of SpiderMonkey's**. SpiderMonkey's share is the higher one for
the reason its source gives: V8 at least lets a call site declare a label
near, and 17,672 of them do.

Its price is 3 to 5% of code size: 200,610 wasted bytes in V8's 6.9 MB
Octane output, 603,300 in SpiderMonkey's 12.4 MB, 272,073 and 663,447 on
ARES-6. Actionability differs by engine. In V8 it is per-site and needs
no new machinery -- a `Label::kNear` at the emitting call site, which is
what the other 17,672 already do. In SpiderMonkey it needs either a
near-label form in the base assembler or a relaxation pass, and a
relaxation pass moves every offset already recorded in a safepoint,
snapshot or IC table, which is why neither engine runs one.

**A false-positive class worth naming, because the corpus makes it
measurable.** Of SpiderMonkey Octane's 11,178 "oversized immediate"
findings, **7,230 are 10-byte `movabs` of 0 or -1** -- exactly the
patchable-placeholder class this file recorded in 2026-09 from reading
Ion's assembler, now counted and confirmed in context:

```
nop ; nop
movabs $0xffffffffffffffff, %r11      <- the placeholder
push   %r11
jmp    <bailout tail>
```

`pushArgWithPatch` reserves the full width because the snapshot offset
that replaces it is not known when the code is emitted. The remaining
3,948 are all `and eax, imm32` and are real. Nothing in the encoding
distinguishes the two, so the honest reading of that row is 3,948 with a
named 7,230-site exclusion, and a JIT-aware suppression -- a 10-byte
`movabs` of 0 or -1 whose destination is immediately pushed or called --
is a candidate the AOT corpus could never have motivated.

**The census reads JIT code too.** V8 uses AVX for 66,386 of its 1.62M
instructions (4.1%) and no AVX2 or AVX-512; SpiderMonkey 17,767 (0.65%),
plus the only BMI in either corpus (BMI2 321, BMI1 73). V8's 109 x87
instructions are real rather than phantom: `fld`/`fprem` is how it
implements JavaScript `%` on doubles, which is the one place x87 still
earns its keep on x86-64.

**Per tier, normalized by code size** (findings per KB, Octane):
Maglev 11.1 and TurboFan 11.7; Ion 17.0, Baseline 15.3, RegExp 14.4.
The tiers differ far less than the engines do, and almost all of the
spread is again the branch class.

**The measurement found a bug in its own converter**, which is the
argument for making these figures reproducible rather than one-off: V8
announces Maglev code with a `--- Disassembly: ---` banner where
TurboFan says `--- Optimized code ---`, and the first header gate tested
for the word "code", so 1,883 Maglev objects arrived unnamed and the
tier split read 51,676 "unknown" against 24,145 TurboFan. Fixed, and
pinned in `jit_test.sh`.

## JetStream 3 in Firefox (2026-09-27)

The first JIT corpus taken from a **browser** rather than a shell: a
headless Firefox built from this tree's HEAD (`28b2b22405d9`) with
`tools/spidermonkey-jitdump.patch`, running JetStream 3 at `3967678`, the
revision Mozilla's own raptor harness pins, served on loopback with
`?startAutomatically=true&report=true` so the driver's `POST /report`
marks the end. All 77 workloads ran (geometric mean 192.8). The same
build's `js` shell ran the suite's CLI driver as the control: 75 workloads
(the two Worker ones are browser-only), 188.9. Reproduce with
`tools/jetstream3/run-browser.sh`, `run-shell.sh` and
`tools/jitdumpstats.py`. Two extensions to the hook were needed and are
now shipped: a second call in `wasm::CodeBlock::initialize`, since a
third of JetStream 3 is wasm and `Linker::newCode` never sees it, and one
dump file per process, since the browser links JIT code in its parent and
every content process and a fork server is in use.

| corpus | blobs | code | instructions | findings | per 1k | branch displacement per 1k | everything else per 1k |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Firefox tab, JetStream 3 | 185,940 | 383.1 MB | 96,296,677 | 6,914,917 | 71.8 | 55.6 | 16.2 |
| same, without the 2,082 Worker trampoline copies | 175,985 | 272.8 MB | 65,450,621 | 6,209,471 | 94.9 | 72.5 | 22.3 |
| `js` shell, JetStream 3 CLI | 74,731 | 279.0 MB | 65,465,384 | 5,330,153 | 81.4 | 63.1 | 18.3 |
| Firefox parent (chrome JS) | 2,449 | 1.8 MB | 438,658 | 37,034 | 84.4 | 68.6 | 15.9 |
| SpiderMonkey Octane, 2026-09-15 | 6,984 | 12.4 MB | 2,729,950 | 193,700 | 71.0 | 59.2 | 11.8 |

**The 2026-09-15 picture holds at 35 times the size**: one check is
most of it and the rest is within a factor of two of AOT code. Per tier
in the tab, findings per thousand instructions and the branch class's
share of the tier's rel32 branches: Ion 87.1 (36%), Baseline 88.4 (83%),
RegExp 122.3 (43%), wasm Ion 99.0 (54%), wasm baseline 102.1 (64%), wasm
stubs 102.3 (73%). Baseline's 83% is the one-pass assembler's forward
reservation at its purest; Ion's 36% is what a compiler that knows its
block layout still cannot shorten. The two wasm tiers are new: rabaldr's
code outweighs wasm Ion's 12.3 to 1 (108.6 MB against 8.8 MB) because
lazy tiering compiles every function with the baseline compiler and only
the hot ones again.

**A browser's raw figure was 17.5% phantom.** The tab reported 8,383,262
findings before this was understood and 6,914,917 after; the shell went
from 5,332,109 to 5,330,153, a difference of 0.04%. The cause is two
kinds of pointer a SpiderMonkey blob keeps in its code stream. Every far
jump to other code goes through a 16-byte entry of the blob's *extended
jump table* -- `jmp qword ptr [rip+2] ; ud2 ; <8-byte absolute target>`
-- and switch dispatch is a table of absolute code pointers written
inline by `writeCodePointer` (Ion's and Baseline's `tableswitch`, wasm's
`br_table`, and the Baseline Interpreter's 239-entry opcode table). Read
as instructions, eight bytes of pointer decode into whatever the heap
address spells: in the browser the top bytes of a `0x7f00...` libxul
address are `add byte ptr [r15], r15b` (an "unneeded zero
displacement"), `jg $+2` (a "branch to the next instruction") and `cmp
eax, 0x7f004f` (an "oversized immediate"), so 598,139 zero-displacement
and 131,087 branch-to-next findings appeared from nowhere; in the shell
the same tables sit at `0x39a4...` and decode into shapes no check fires
on. **The undecodable-byte count, which the 2026-09-15 write-up used as
its data-in-text control, is blind to this**: a pointer is valid
instruction bytes. The tab held 1,288,278 such words (774,299 extended
jump targets, 513,979 table entries, 9.8 MB); the shell 79,970.
`jitelf.py` now leaves both outside the symbol ranges x86lint scans: a
pointer-aligned word whose value lies inside its own blob is a table
entry unless the two bytes before it spell `MOV r64, imm64`, which is how
a table's address reaches a register, and the extended jump entry is
found by its own signature. `--keep-code-pointers` reproduces the raw
figures; `jit_test.sh` pins both rules. After masking, "unneeded zero
displacement" and "branch to the next instruction" leave the tab's top
25 entirely, and its `Other` tier's everything-else rate drops from 41.5
to 3.2 per thousand.

**The aligned rule missed the wasm baseline tier (2026-11-07).** Rabaldr's
`BaseCompiler::jumpTable` binds its `br_table` table without
`haltingAlign`, so in a JetStream 3 shell dump 58,894 of the tier's 67,397
table words sat off the 8-byte grid and were scanned as code: 202,392
phantom instructions and 4,558 phantom findings, among them 2,002 of the
tier's 2,236 "dead compare", 775 of 789 "unneeded SIB byte", and every
"missing SHLX/SHRX/SARX" under `-m bmi2`. Unaligned tables are now found
from the `MOV r64, imm64` that loads every table's address: its
immediate is the table's start, and the table is the run of in-blob words
from there, which also catches a one-entry table. Ion, Baseline, RegExp
and wasm Ion mask exactly the words they did before. Wasm baseline figures
above predate this.

**A tab is 2,082 copies of the runtime's trampolines.** The tab's largest
tier by bytes was `Other` at 110.3 MB, 28.8% of its code, and it is
2,082 copies of the same four blobs: the 34,304-byte JitRuntime
trampoline blob, the 18,272-byte Baseline Interpreter, and two small
ones. The shell has one of each. Every Worker gets a JSRuntime, and
`bomb-workers` and `segmentation` create 2,082 of them over a run. The
copies are the same code with the same findings -- 14,816 instructions
and 339 findings each -- so a browser figure that counts them weights one
code object 2,082 times; the second row of the table above leaves them
out, and that is the row comparable with the shell. The same multiplicity
explains the tab's 122,847 Baseline blobs against the shell's 34,112:
each runtime compiles its own IC stubs, which is why the tab's Baseline
blobs average 655 bytes to the shell's 3,197 and carry 87.8 rel32
branches per thousand instructions to the shell's 50.7 -- the tier is
CacheIR guards in the browser and code-load bodies in the shell.

**Three engine-intent classes, now counted instead of named.** Each is a
site the check reads correctly and the engine needs as written:

* **`movabs` patch placeholders** (2026-09-15's class): 100,845 of the
  shell's 177,607 oversized immediates, 136,308 of the tab's 215,202.
* **Slow-call markers.** `or r14, 0x0` after an indirect call is
  `MacroAssembler::wasmMarkCallAsSlow` -- `SlowCallMarker = 0x00ce8349`
  -- which the frame iterator reads back to classify the call site.
  87,485 of the shell's 90,015 "redundant OR/XOR zero" (wasm baseline
  82,945, wasm Ion 3,463, stubs 1,077); the 2,530 left are `or rsi, 0`
  and `or rbx, 0` in JS Baseline and unexplained.
* **Far-jump island slots.** Every one of the 177,797 "backward" branch
  findings is `e9 ff ff ff ff`, a `jmp` whose target is its own last
  byte, sitting between `ud2`s in rabaldr's out-of-line far-jump islands
  (`farJumpWithPatch` in `WasmGenerator.cpp`, patched when a callee
  tiers up). No direct call or jump in the dump reaches one: 43 and 551
  address coincidences among 177,797. So the 2026-09-15 result that
  every real branch finding is forward still stands, with the slots
  named.

Together 6.9% of the shell's findings and 5.8% of the tab's. With them
out, the everything-else rate is 15.5 per thousand in the shell and 13.9
in the tab, and the branch class 60.4 in the shell -- 3,951,479 forward
branches, 15.5 MB of rel32 that rel8 would have covered, 5.3% of the
code, the same 3-5% as the 2026-09-15 corpora.

**rabaldr's profile is real and specific.** With the markers out, the
wasm baseline tier's everything-else is 26.7 per thousand, the highest
of any tier, and it is a handful of shapes. `mov eax, eax` -- 115,399
"redundant MOV reg, reg" -- is the zero-extension rabaldr emits for the
i32 result of every call and every 32-bit load, and in every sampled
context the value is then spilled as 32 bits or overwritten
(`call ; lea rsp, [rbp-0x40] ; mov eax, eax ; mov [rsp+0x3c], eax`), so
the finding is sound and the extension dead. `mov rax, rsp ; add rax,
imm` (85,299 "MOV+ADD foldable to LEA") is how it takes a stack slot's
address. `mov eax, [rsp+0x3c] ; cmp eax, ...` (119,355 "load foldable
into compare" and 39,499 "into ALU") is its stack-machine register
discipline. `add rax, 0xffffffffffffffa0` as `48 05 a0 ff ff ff` (76,663
"oversized immediate") is the imm32 form where imm8 fits. The rest is
`add reg, 1` (86,400), `test` after a flag-setting instruction (53,040)
and the SSE zero idiom (29,081). Wasm Ion shares none of these at scale.

**The census reads a browser too.** In the tab's 96.3M instructions AVX
is 1.6% (1,513,891), with BMI2 32,021, BMI1 4,780, AVX2 3,906 and LZCNT
1,239, plus SSE4.1 17,437 and POPCNT 573; the shell's AVX share is 1.0%.
The five AVX-512F and single FMA4 and CLDEMOTE instructions the shell
census lists are what residual phantoms look like: SpiderMonkey emits
none of them.

**Tool notes.** x86lint's cost per image was quadratic in its section
count -- on the tab's Baseline tier 2,500 sections scanned at 1.28 MB/s,
20,000 at 0.63 and 60,000 at 0.19 -- and the cause was not where this
write-up first put it. The per-section symbol walk was real but second
order; 97% of the time was `lseek`: the relocation lookup re-read every
section header from the file for every section it was asked about, 25
million seeks on a 5,000-section image that holds no relocations at
all. Fixed the same day: `main.c` reads the header table once and
indexes which RELA sections target each section, and the symbol table is
sorted once so each section's run is a binary search (the thunk audit's
own symbol walk included). 1.73 MB/s at 2,500 sections and 1.87 at
60,000, 5,009 seeks where there were 25 million, and every output byte
identical over an executable, a JIT image and two kernel modules in
every mode. `jitdumpstats.py` still splits a tier into 4,000-section
images; nothing depends on it now. And `--json` cannot carry a corpus
this size: the tab's findings would be gigabytes, so the analysis
streams `-v` text and checks its own count against the tool's trailer
for every image. The candidate this leaves is a JIT-aware suppression
for the three engine-intent classes above, each recognisable from bytes
alone: a 10-byte `movabs` of 0 or -1 whose destination is immediately
pushed or called, `or r14, 0` after a call, and a `jmp` whose rel32 is
-1.

## JCC erratum audit (2026-09-26)

**Shipped as `-j`, a verdict mode rather than a check**, and the shape was
the whole question. Skylake-derived cores cannot cache a jump in the
decoded-icache when the jump crosses a 32-byte boundary or ends on one;
10.7-12.9% of the jumps in an unmitigated binary do. Reported per site
that is 12-13 findings per thousand instructions -- the largest class the
table would have, on every binary on the system, and not one of them
individually at fault, because the fix is padding something *earlier* and
the advice is one build flag. So the tool says once, for the whole file,
whether the binary was built with the padding.

**The null hypothesis is arithmetic, which is why the verdict needs no
calibrated threshold.** A jump of length L touches a boundary exactly when
its start is `>= 32 - L` mod 32, which is L of the 32 residues, so the
expectation for a scan is its jump bytes over 32. Every unmitigated binary
measured lands within 5% of its own expectation:

| binary | Jcc+JMP | on a boundary | expected | ratio |
| --- | --- | --- | --- | --- |
| bash | 43,241 | 5,458 (12.6%) | 5,688.50 | 0.96 |
| glibc | 54,572 | 7,037 (12.9%) | 6,975.65 | 1.01 |
| libcrypto | 77,151 | 9,194 (11.9%) | 9,674.06 | 0.95 |
| ld.so | 5,887 | 731 (12.4%) | 744.15 | 0.98 |
| libxul | 3,833,480 | 411,083 (10.7%) | 417,568.90 | 0.98 |
| x86lint.o, stock | 2,366 | 289 (12.2%) | 288.37 | 1.00 |
| x86lint.o, `-Wa,-mbranches-within-32B-boundaries` | 2,366 | **0** | 290.40 | 0.00 |
| /bin/go | 165,353 | 92 (0.1%) | 16,581.65 | 0.01 |

The mitigated object cost 2.6% more text (69,173 → 70,983 bytes). It also
gained four "oversized branch displacement" findings, 19 → 23: padding
moves every downstream byte, so the two analyses genuinely interact, and
the report keeps them apart rather than pretending otherwise.

**The evidence is asymmetric and the four verdicts say so.** One witness is
proof that whatever produced the code holding it did not pad, so `absent`
needs no minimum sample; no witness means nothing until chance would have
produced one, so `present` requires a scan expecting at least eight
(Poisson, so ~3e-4 of seeing none). `partially mitigated` between them is a
real configuration, not a hedge: **Go's own binaries are it**, because
`padJump`/`isJump` in `src/cmd/internal/obj/x86/asm6.go` run for compiler
output and `makePjcCtx` turns them off for `ctxt.IsAsm`, and those 92
witnesses are the hand-written half.

**Go's scope also validated the counter.** Go pads `CALL` and `RET`
(55 of 104,059 and 8 of 28,022) where gas's `-malign-branch=jcc+fused+jmp`
leaves both alone (gas-mitigated: 344 of 1,377 and 9 of 194 -- *worse* than
unpadded, since the padding moved them). Two toolchains, two documented
scopes, and each produced the per-class pattern its own source predicts,
which is stronger evidence that the tally is real than any single number.

**What is deliberately outside the verdict.** Fused compare+Jcc pairs are
padded by both toolchains and counted here, but which pairs really
macro-fuse depends on the core and on operand shape; the approximation in
`jcc_fusible_compare` reports 40 surviving touches on the gas-mitigated
object, so a verdict resting on it would have called a fully padded object
`partially mitigated`. The measurement chose the rule. `CALL` and `RET` are
out for the toolchain-dependence above. Both print beside the verdict,
because reading them together is what identifies which toolchain was at
work.

**Only `-t skylake` makes it a finding.** The erratum is one named group of
models and steppings (V8 enumerates them in `src/base/cpu/cpu-x86.cc`), so
this is the one place where the `-t` axis decides whether something is a
finding at all rather than which rewrite is worth making -- and the one
place the pessimistic `generic` reading is wrong, since applied by default
it would fail every binary on a machine that may never run on an affected
core.

**The JIT case is the one nothing else can measure**, and the reason the
audit was worth building rather than left as a note. V8 implements the
mitigation (`Assembler::AlignForJCCErratum`, `kJCCErratumAlignment = 32`)
and SpiderMonkey implements nothing -- the grep over `js/src/jit/` is
empty. But V8's is gated on `cpu.has_intel_jcc_erratum()`, so a dump's
verdict describes the host that produced it: a V8 corpus captured here (an
AMD Ryzen) reports 50 witnesses against 49.00 expected, correctly
`absent`, because nothing on this machine needed padding. **Still open: a
dump captured on an affected Intel host**, which is the only way to see
V8's padding in the output and the only way to confirm the engine
asymmetry end to end rather than from source.

**Relocatable objects are judged only at 32-byte alignment or better**,
which is not a formality: gas raises `.text` from 1 to 32 when it pads
(verified on a minimal object), precisely so a linker cannot place the
section at 16 mod 32 and undo the padding it just paid for. Sections below
that are counted and reported as skipped. A JIT ELF passes on its real
`sh_addr` instead, which is what `tools/jitdump2elf.py` records.

**One thing to watch.** The gas-mitigated object carries 347 instructions
with a redundant segment prefix where the stock object has none -- that is
how gas shifts a jump without a NOP (`-malign-branch-prefix-size=5`).
Nothing in the table flags them today, and the finding count barely moved
(432 → 435), but a future "useless prefix" check would light up on every
mitigated binary. It needs to know about this.

## Build-property audit (2026-09-26)

**Shipped as `-p`**, the third verdict mode and the first whose answers are
*fractions of the functions* rather than facts about the image. That makes the
symbol table part of the measurement rather than an optimization, which nothing
else here does: a stripped binary has no denominator and gets no verdict.

**Stack-protector coverage is the first property, and the fraction is the
whole point.** `checksec` and `hardening-check` read the symbol table and
report whether `__stack_chk_fail` is present -- a yes or no. Counting the
functions that load the guard separates none from some from every one, which
is what distinguishes the three flag settings, verified against all three:

| build | functions carrying the guard |
| --- | --- |
| no flag | 0 of 4 (0.0%) |
| `-fstack-protector-strong` | 1 of 4 (25.0%) -- the one with an escaping array |
| `-fstack-protector-all` | 4 of 4 (100.0%) |
| glibc | 1,513 of 6,943 (21.8%) |
| /bin/bash | 274 of 1,763 exported (15.5%) |
| libcrypto | 637 of 5,867 exported (10.9%) |
| /bin/go | 0 of 14,862 (0.0%) |
| ld.so | 1 of 474 (0.2%) -- **not** protected; see below |

**The loader is why the verdict rests on two signals.** Reading the guard is
not being protected by it: ld.so touches `%fs:0x28` in exactly one function,
being where the guard is established for everyone else, and names no
`__stack_chk_fail` at all. The first working version called it
`-fstack-protector` on the strength of that one initializer. A protected
function must be able to fail, so with no handler named the verdict is
`no stack protector` however many functions touch the slot -- and the report
says which of the two signals it is looking at.

**The converse case was a false claim until 2026-11-06.** A named handler
with no examined function reading the guard was reported as `no stack
protector`. Firefox 160's libfreeblpriv3.so (2 exports, 536 guard loads in
the code `.dynsym` omits) and libsoftokn3.so (10 exports, 261) showed what
that does on a biased sample. It is now its own verdict, `X86LINT_BUILD_ELSEWHERE`,
printed as "in code this sample does not cover" and gated on the handler the
audit already reads; `canaryhidden.so` is the fixture, a stripped shared
object whose only export is a plain wrapper around a protected local function.

**Two measurement corrections worth keeping.** The guard load is not a
prologue-only phenomenon: GCC schedules it wherever register pressure allows,
and the first probe searched the first dozen instructions of each function,
which undercounted bash by **35%** (231 against 357). And `.symtab` is absent
from most distro binaries, so where it is stripped the audit measures over
`.dynsym` and labels the denominator: exported functions are a biased sample
of a library's, but a biased fraction answers the question where no sample
answers nothing. Never both tables at once, or every exported function would
be counted twice.

**Informational by design, unlike `-s`.** Coverage is a policy choice rather
than a defect at any level -- partial coverage is precisely what `-strong`
means -- so there is no incomplete-opt-in to report and the mode never sets
the exit status. Which functions `-strong` protects is not decidable from the
bytes (it turns on having a local array or an address-taken local), so the
partial verdict names both flags and does not choose.

**Not covered: another libc's guard slot.** `%fs:0x28` is the glibc x86-64
TLS layout's `tcbhead_t.stack_guard`; musl and the rest are unverified here,
and a libc placing the guard elsewhere would read as unprotected.

**Frame pointers are the second property**, and both halves of the detection
earned their place by being wrong first:

| image | functions keeping a frame pointer |
| --- | --- |
| /bin/bash | 811 of 1,763 exported (46.0%) |
| libcrypto | 2,490 of 5,867 exported (42.4%) |
| glibc | 2,220 of 6,943 (32.0%) |
| ld.so | 123 of 474 (25.9%) |
| **/bin/go** | 12,490 of 14,862 (**84.0%**) |
| `-O2`, no flag | 0 of 4 (0.0%) |
| `-fno-omit-frame-pointer` | 1 of 4 (25.0%) |

**Requiring the pair is most of the accuracy.** Counted together over one
disassembly of bash, 1,031 functions open with `push rbp` and only 753 follow
it with `mov rbp, rsp`; the other 278 use rbp as an ordinary callee-saved
register, so counting the push alone would overstate by 37%. (That pair of
numbers shares a denominator with itself and not with the table above, which
the tool measures over the symbols it can see.)

**Allowing a prologue prefix is the other half, and Go is why.** The first
probe required the pair at the function's first instruction and reported
**0%** frame pointers on every Fedora binary, because CET puts `endbr64`
first; fixed to allow one instruction, it then reported /bin/go at 4.8%, which
is wrong in the opposite direction -- Go's runtime maintains frame pointers
throughout, but opens most functions with a two- or three-instruction
stack-growth check (`cmp rsp, [r14+0x10] ; jbe <morestack>`) before the
identical pair. A window of four instructions takes Go to 84.0% and moves the
saturated C binaries by at most a point, and an `-O2` object stays at 0.0% at
every window. An assignment to rbp before the pair disqualifies it, so the
window cannot promote an unrelated pair into a prologue.

**The internal payoff.** This file records libxul's 34,930 `mov rbp, rsp`
writes killed by a later `pop rbp` as a frame-pointer build artifact rather
than a dead-write population. That was prose; now the tool states the build
property that explains its own finding counts.

**Not covered: other frame idioms.** A prologue that establishes the frame
some other way -- `lea rbp, [rsp+N]` after pushes, which some hand-written
assembly and other ABIs use -- is not recognized. Go was the case that
mattered and it turned out to use the SysV pair, so nothing measured here
needs a second shape.

## Speculation thunk audit (2026-09-26)

**Shipped as `-s`**, the second verdict mode, and the one with proven demand:
Fedora's own kernel ships the mitigation, so unlike the JCC audit this had a
positive control before a line was written. A retpoline replaces an indirect
branch with a thunk call and a return thunk does the same for `RET`, which is
what Retbleed and SRSO attack; both are whole-build decisions and neither is
an encoding a peephole could suggest.

**The signal is positive on both sides**, which is what makes it sharper than
the JCC audit's statistical one. A routed build names the thunk -- in its
relocations while it is still an object, in its symbol table once linked -- and
holds none of the instruction the thunk replaces:

| image | bare returns | routed | bare indirect | verdict |
| --- | --- | --- | --- | --- |
| amt.ko (Fedora module) | **0** | 75 | 0 | routed |
| /bin/bash | 3,032 | 0 | 239 | not routed (names no thunk) |
| 60 Fedora modules | -- | -- | -- | 59 routed, 1 with no returns |

Zero holes across 60 real modules is the calibration that matters: a verdict
firing spuriously on shipped input would be useless for the audit it exists
for. The 75 routed returns were cross-checked against `objdump -dr` and
`readelf -r`, which agree exactly.

**A hole is the finding; an absence is not.** A bare `RET` in an image that
names a return thunk means the build asked for the mitigation and something
escaped it -- hand-written assembly the conversion missed, which is how this
actually goes wrong -- and that exits 1. A binary naming no thunk never opted
in, and unlike the JCC erratum there is **no `-t` value that would make it a
finding**, because what decides is what the binary *is* rather than which CPU
runs it. That asymmetry is the whole reason the audit is worth having: it
reports incomplete opt-ins, which nothing checks on a shipped module from
outside its build.

**The bug the linked case exposed, which the module case could never have.**
A thunk's own body holds the instruction it replaces -- GCC's return
trampoline ends in a `RET`, and its retpoline ends in a `RET` that jumps to
the target it pushed -- so the first working version reported a fully routed
program as `INCOMPLETE` on both axes, and the holes it named were the
mitigation itself. Kernel modules hid this completely, being `thunk-extern`
builds that import the thunks and define none. Fixed by excluding the thunks'
bodies, which then needed a second fix: GCC emits both symbols with
`st_size` 0, so the extent comes from the next symbol in the section, the same
rule `mask_non_function_bytes` applies to an unsized assembly label.

**Limits, both stated in the report rather than papered over.** The routed
*count* is exact only while the object is relocatable, since a linked image
resolved those branches into ordinary direct ones; there the symbol's presence
carries the verdict alone, which the `thunklocal` fixture exercises inside an
ET_REL object by defining the thunk in the scanned section. And a linked image
is judged whole: a retpoline-built program linked against an ordinary libc
reports `INCOMPLETE` because libc's returns really are unrouted -- accurate,
but saying more about the link than the code. Left as a finding rather than
suppressed, since suppressing it would hide real holes; a kernel module has no
passengers, which is why it is the case with clean semantics.

**Not attempted: the indirect half on its own.** "Zero bare indirect branches"
is unremarkable in ordinary code, so that axis rests entirely on the thunk
being named, and a build using `-mindirect-branch=thunk` without
`-mfunction-return` is reported per axis rather than as one verdict. Also not
attempted: matching the kernel's runtime-patched return thunks by
enumeration -- `thunk_family` matches the shared `return_thunk` ending, so
`srso_return_thunk` and its siblings count, and any future spelling will too.

## Model differential (2026-09-26)

**Shipped as `x86lint_model_check`**, called from the unit suite, and the first
thing in this file whose subject is the tool's own reasoning rather than a
binary's. Every check proves a register or a flag dead, and those proofs rest on
claims about what instructions do that were read out of the SDM by hand and
written into a switch. XED holds the same facts in its operand and flag
records, so the two can be compared over every node of XED's static instruction
table.

**It found nothing, and that is the result that needed the most work to make
trustworthy.** armlint's equivalent found four real defects on its first run;
this one reports zero disagreements across 10,879 iforms, 311 of them in the
flag-silent families, plus 17 instruction fixtures. A differential that passes
immediately is indistinguishable from one that checks nothing, so two things
stand behind the zero:

* **A positive control inside the property.** `reg_kill_iclass` excludes
  `CMOVcc`, the shifts and rotates, and `BSF`/`BSR` deliberately; the
  differential asserts XED records each of those 27 iclasses as a conditional
  register write, so the conditional-write property cannot hold by XED marking
  nothing conditional. It would also start failing the day one of them was
  added to the whitelist.
* **Fault injection, one per property.** Adding `CMOVZ` to `reg_kill_iclass`
  produces three disagreements (its two conditional iforms plus the control);
  adding `ADD` to the flag-silent list produces 62, one per ADD iform carrying
  a flag record; claiming `INC` writes CF reports `needs XED to record 0x1f
  written; it records 0x1e`; claiming a shift by CL is unconditional reports the
  `may_write` marker disagreeing; and giving the INC row DEC's bytes reports the
  fixture encoding the wrong instruction. Putting an iclass XED does *not* mark
  conditional into the control list -- `MOVSB` -- reports `the
  reg_kill_iclass property holds vacuously there`, which is the shape that would
  catch XED's operand records going flat under an upgrade. Each message names
  the reasoning rather than an opcode, which is the difference between a failing
  assert and a usable one.

**The one thing it did catch was in itself**, and it is the reason the 17
fixtures pin the iclass they encode the way `CHECK_BYTES_ASM` does: `f3 a6`
decodes as `REPE_CMPSB`, not as `CMPSB` with a prefix attached, so the row
naming the REP claim was written against an iclass XED does not produce there.
The claim was being tested against the right bytes either way, but a
hand-encoding typo would have been invisible without the pin -- a fixture that
tests a claim against some other instruction, and agrees with XED about it.

**Two hand-made SDM arguments came back confirmed by a second source**, which
is the closest thing to a finding here. `reg_kill_iclass` omits the shifts
because the SDM's count-0 pseudocode performs no destination write, and
`BSF`/`BSR` because the destination is undefined when the source is zero. Both
exclusions were argued in prose, and XED independently spells both as
conditional register writes -- 32 of SHL's 168 iforms, 4 of 4 for each bit
scan. XED also records INC's written set as exactly `PF|ZF|SF|OF`, which is the
"INC and DEC leave CF alone" that three checks compute their flag gate from.

**What it cannot cover, both stated rather than left as gaps.** The third
`reg_kill_iclass` exclusion, REP-prefixed string writes, is invisible here:
that conditionality lives in the prefix, not the iform, so XED's operand
records call `MOVSB` an unconditional writer. And the per-check `flag_concerns`
field cannot be checked at all, which this row originally asked for -- it is
the symmetric difference between the original instruction's flag effects and
the *replacement's*, and XED knows only the original's. `suboptimal MOV zero`
declares every arithmetic flag while `MOV` writes none, because the concern is
what the suggested `XOR` would clobber, so any invariant of the form
"`flag_concerns` is a subset of what the instruction writes" is false by
construction. The differential therefore pins the instruction-level claims the
gates are *built from*, and each check's own declaration stays a matter for its
unit fixture.

**The `may_write` rows are the ones most likely to earn their keep later.** The
whole flag walk can treat a written flag set as a kill only because XED folds a
conditionally written flag into the same written and undefined sets as an
unconditional one and distinguishes the two solely by the instruction-level
`may_write` marker. That is an assumption about a dependency's API, not about
the ISA, and it is the kind that breaks quietly on an upgrade: if the marker
stopped discriminating, `flags_live_after` would conclude DEAD on flags that a
shift by a zero CL count leaves untouched. Two fixtures pin it -- `shl eax, cl`
must carry the marker and `add eax, ecx` must not -- so the next XED bump
either passes or says why not.

Not done as part of this: the recall direction. Asking XED which iclasses it
calls unconditional full-width GPR writers that `reg_kill_iclass` omits returns
about 1,500 names, because the static table records operand templates rather
than concrete registers and the width test admits every vector write. Omitting
an iclass costs findings and never soundness, so a list that size is not worth
filtering into something reviewable.

## Suboptimal NOP runs (2026-09-26)

**Measured and reduced 23x, not built.** [#9](https://github.com/gaul/x86lint/issues/9)
asks for the padding rule every assembler already knows: a run of NOPs covering
B bytes wants `ceil(B/9)` instructions, nine bytes being the longest form
needing no prefix beyond the `66` already in it. Counting maximal runs by
address arithmetic -- objdump's raw-byte column wraps at eight bytes and
undercounts, which cost one wrong measurement -- the shape is **2,527 sites**,
with a negative control clean enough to look decisive:

| binary | NOP runs | suboptimal | instructions deleted |
| --- | --- | --- | --- |
| bash | 10,466 | 1 | 1 |
| libc | 14,096 | 2 | 2 |
| libstdc++ | 15,663 | 1 | 1 |
| ld.so | 1,437 | 1 | 1 |
| libcrypto | 28,605 | 185 | 185 |
| libxul | 100,511 | 204 | 1,189 |
| **/bin/go** | 54,798 | **2,133** | **2,411** |

Five sites across four gas-built binaries against 2,133 in one Go binary reads
as a toolchain that forgot the table. It is not, and the shape collapses for two
*independent* reasons, one per population -- which is what makes this row worth
reading rather than just recording.

**Go's are not padding at all.** `fillnop`
(`src/cmd/internal/obj/x86/asm6.go`) walks a table up to the 9-byte form and
takes the longest fit greedily, and all three padding call sites -- `padJump` ->
`noppad`, the loop-align path, and `PCALIGN` -- go through it. The `0x90`s come
from `ginsnop` (`src/cmd/compile/internal/amd64/ggen.go`), which is a **fixed
one-byte NOP on purpose**, spelled `XCHGL AX, AX` with a comment explaining
why it is not gas's `xchg %eax,%eax` (that form zeroes the high 32 bits). Its
four callers all need the NOP to *have a PC*: inline marks, an empty infinite
loop ("so that debuggers are less confused"), a nop after a non-returning call
("we need the return address of a panic call to still be inside the function in
question"), and a frameless leaf whose first instruction came from an inlined
callee, for `FuncForPC` (Go issue 58300). The constraint is stated outright in
`ssagen/ssa.go`: *"Don't use 0-sized instructions as inline marks, because we
need to identify inline mark instructions by pc offset."* Unmatched marks each
emit their own `ginsnop`, so adjacent marks are `90 90` -- 1,618 of the 2,133.

**Settled by a control build rather than by reading the source.** Same program,
same toolchain, inlining the only variable:

| build | instructions | suboptimal runs |
| --- | --- | --- |
| default | 177,349 | **884** |
| `-gcflags=all=-l` | 202,544 | **0** |

Not fewer -- none, in a binary with *more* instructions, so it is not a size
effect. `go tool objdump` then shows the marks carrying distinct positions,
which no byte-level view could:

```
ftoadbox.go:269   0x406d0c   90   NOPL      <- two adjacent 1-byte nops,
ftoadbox.go:241   0x406d0d   90   NOPL         two different source lines
ftoadbox.go:242   0x406d0e   4c01ca  ADDQ R9, DX
```

One site carries four in a row at lines 141, 259, 203 and 204. Merging `90 90`
into `66 90` would put the second mark's PC inside an instruction and destroy
the attribution it exists to provide, so **Go's whole population is the shape
selecting for the intentional case** -- the fourth instance in this file, after
the stack-clash probe, the JIT patch sentinels and the atomics behind the
reload row.

**The second collapse takes almost everything else**, and it is a question the
shape count cannot ask: a NOP run nothing decodes costs nothing however it is
spelled. Classifying each run by whether its predecessor is a terminator:

| binary | suboptimal | on a fall-through path | dead bytes | sound to merge |
| --- | --- | --- | --- | --- |
| /bin/go | 2,171 | 2,030 | 141 | **no**, every `ginsnop` is PC-load-bearing |
| libcrypto | 185 | **0** | 185 | yes, and worth nothing |
| libxul | 204 | 104 | 100 | yes |
| libc | 6 | 4 | 2 | yes |
| bash / libstdc++ / ld.so | 3 | 2 | 1 | yes |

All 185 libcrypto sites sit after a terminator -- perlasm's
`repz ret ; nop ; nopl (%rax)` inter-block fill -- and by the symbol table 199
of libxul's 204 are function-entry alignment, reached only by falling out of the
previous function. (Counts here are without the branch-target gate the check
would apply, which removes another 38 in go and 4 in libc; the predecessor test
is an approximation, since an indirect jump or a call to a `noreturn` function
reads as fall-through.)

**What is actually left is about 110**, executed and sound, and it lands in
exactly the population the shipped "branch to the next instruction" check
reports -- hand-written NASM, not compiler output:

```
325619a: 6 bytes in 6 nops; prev je ...; next movdqa %xmm9,(%r14)       libjpeg-turbo
33544f7: 9 bytes in 2 nops; prev lea ...; next call dav1d_idct_4x4_...  dav1d
```

So the honest sizing is **110 with a named 2,171-site Go exclusion**, which is
below the dead-compare row's 396 and not obviously worth a check. Two things to
keep if it is ever built: the run must be on a fall-through path, since merging
dead bytes buys nothing; and a branch into the run's interior refuses it, which
already costs 38 sites in go and 4 in libc, so the gate is not theoretical.

**The transferable part is that this row was ranked first on its shape.** A
survey of the backlog put it at the top on the strength of 2,527 sites and a
clean negative control, and the negative control was the misleading part: gas
being optimal did not mean the other emitters were wrong, it meant they were
emitting something other than padding. Two measurements an hour apart took the
population to 4% of the shape. Neither was a liveness proof or an encodability
test -- the two conditions every earlier row in this file collapsed on -- but
"is this instruction there for a reason the bytes do not show" and "is this code
ever decoded", which nothing here had needed before.

## Relocation placeholders (2026-09-26)

**A false positive in the default scan on relocatable input, now fixed**
(`x86lint_mask_relocated`). An unlinked object's immediates and
displacements are not values -- they are zero, or a bare addend, waiting for
the linker -- and every check that reads one was reasoning about a number
that will not be there at run time. Found by accident while probing
candidate verdict modes on a Fedora kernel module, which is the input that
makes it loud: `amt.ko`, 8,441 instructions, **275 of 314 findings were
placeholders**.

| class | count | what the finding asked for |
| --- | --- | --- |
| oversized branch displacement | 143 | shorten a relocated `e9 00000000` to rel8 -- and in a `-mfunction-return=thunk-extern` build that is *every return in the module* |
| oversized MOV encoding | 132 | narrow a `mov r64, imm32` whose `R_X86_64_32S` will hold a sign-extended kernel address the shorter form cannot express |

Both are worse than noise: applying either corrupts the field the linker
writes. After the fix the module reports 31, and the three classes that
remain (`oversized ADD/SUB one` 29, two constant conditions) are on
unrelocated instructions.

**The whole instruction is masked, not the field**, with the same `0x06`
the function-range masking uses. An opcode with its immediate cut out
decodes as something else entirely, so a field-level suppression would
replace a wrong finding with an invented one; and the byte-level spelling
buys the part a value-level suppression could not, since the scan's
decode-and-resync treats the masked run as a **barrier** and no
multi-instruction window reasons across a placeholder either. The excluded
volume lands in the report's undecodable-byte count, and a summary line says
how much of that count it is (5,061 of 5,061 on the module).

**Deliberately not applied to `-i` or `-j`.** The census tallies isa-sets and
the JCC audit measures lengths and addresses; neither claim depends on an
immediate's value, and masking would drop real instructions from both
tallies. The census still sees all 8,441 instructions of that module.

**Costs nothing on linked input, by construction.** A linked binary's only
RELA sections are `.rela.dyn` and `.rela.plt`, and neither names a target
section, so no map is even allocated and the summary line never appears --
confirmed by every existing snapshot being byte-identical across the change.

**Still open: the same class where nothing marks it.** SpiderMonkey's
`pushArgWithPatch` sentinels are placeholders in *final* code (see the JIT
corpora section), and no relocation covers them because there is no link
coming. 7,230 of Octane's 11,178 oversized-immediate findings are that, and
this fix cannot reach them -- a JIT-aware suppression would have to
recognize the shape (`movabs` of 0 or -1 whose destination is immediately
pushed or called) rather than read a table.

## Four-toolchain corpus (2026-09-27)

Five binaries, three compilers, one machine. The sweep was meant to set GCC's
output beside LLVM's, so that a check can be read as a *compiler habit*
rather than an x86 fact. Instruction counts are the driver's symbol- or
FDE-restricted scans.

**Corrected 2026-11-01: this section first had the C++ compilers backwards.**
It read Fedora's LLVM libraries as GCC-built and libxul's C++ as clang's.
Compiled controls show the opposite, as the next paragraph explains. The
compiler column, the readings and the mechanism notes below have been
re-derived. libxul's findings have since been split between its GCC C++
and its LLVM-compiled Rust, by function symbol; see "libxul split by
language" below. The readings cite the split where it settles them.

| binary | compiler | instructions | findings | per 1k | per 1k without the SSE spellings |
| --- | --- | --- | --- | --- | --- |
| Fedora Firefox `libxul.so` | **GCC** C++ + rustc/LLVM Rust (PGO, hot/cold split) | 25,467,313 | 250,155 | 9.82 | 3.22 |
| `librustc_driver.so` (`.bolt.org.text`) | rustc 1.97.1 / LLVM 22.1.6, PGO + BOLT | 14,585,090 | 253,876 | 17.41 | 3.94 |
| uutils `coreutils` | rustc 1.97.1 / LLVM 22.1.6 | 1,670,580 | 24,265 | 14.52 | 2.75 |
| Fedora `libLLVM.so.22.1` | **clang 22**, LLD | 18,191,008 | 72,756 | 4.00 | 2.22 |
| Fedora `libclang-cpp.so.22.1` | **clang 22**, LLD | 10,920,736 | 29,148 | 2.67 | 1.93 |

**Fedora's LLVM is clang-built and Firefox's C++ is GCC-built.** Every
Fedora binary has `.comment` stripped, so only the bytes can say which
compiler built it. Each fingerprint below was checked against a two-line
control built here with gcc 16.2.1 and clang 22.1.8:

* **INC and DEC.** The first version had this one inverted. GCC's generic
  tuning avoids INC/DEC and LLVM's does not: `++*p` compiles to
  `addl $1, (%rdi)` under gcc and to `incl (%rdi)` under clang.
  - libLLVM has 135k `inc r32` against 357 `add r32, 1`, which is clang's
    pattern.
  - libxul has 95k against 22k. That is GCC C++ mixed with Rust, plus GCC
    preferring INC wherever it optimizes for size: an
    `__attribute__((cold))` function gets `incl`. In a PGO build that means
    all profile-cold code, so INC is a reliable GCC-vs-LLVM fingerprint only
    in hot code.
  - The 29,033 "oversized ADD/SUB one" findings on libxul, against **0**
    on libLLVM, are GCC's.
* **The stack-protector epilogue.** GCC checks the canary with
  `sub %fs:0x28, reg`, while clang reloads it with `mov %fs:0x28, reg` and
  compares. libxul has 90,993 of the `sub` form; libLLVM and libclang-cpp
  have none.
* **Callee-saved allocation order.** GCC takes RBX, RBP, R12, R13, then
  R14, R15. Clang takes RBX, R14, R15, R12, with R13 last. A histogram of
  callee-saved sets per function puts libLLVM and libclang-cpp with clang.

The LLVM libraries are also LLD-linked. `.relro_padding` is a section only
LLD creates, and their `.rodata` precedes `.text`, with `.plt` after it.
The evidence first cited here proves nothing about the compiler: `.plt.sec`
comes from LLD as well as GNU ld, and both compilers emit stack-protector
guards. Byte fingerprints beat finding counts for this, because the counts
are what is being attributed. And a fingerprint is itself a premise until
a compiled control confirms it, which is the lesson of this correction.

### Which checks are compiler habits

Per million instructions, libxul / rustc / coreutils / libLLVM / libclang-cpp:

libxul is the only GCC column, and Rust is mixed into it. The readings use
the split in "libxul split by language" below to say which side a libxul
count comes from.

| check | libxul (GCC + Rust) | rustc | coreutils | libLLVM (clang) | libclang-cpp (clang) | reading |
| --- | --- | --- | --- | --- | --- | --- |
| suboptimal SSE MOV opcode | 5,315 | 13,187 | 11,020 | 1,467 | 650 | universal; clang's C++ 4-10x lower but not zero |
| suboptimal SSE zero idiom | 1,286 | 280 | 758 | 314 | 92 | universal |
| missing SSE dependency break | 408 | 3 | 53 | 7 | 2 | **GCC's size-optimized code**: libxul's are 96% C++, and 93% of those are in its profile-cold partition. gcc 16 puts `pxor` ahead of `cvtsi2sd` in normal code but not in an `__attribute__((cold))` function; clang 22 omits it everywhere, but the clang libraries rarely convert |
| oversized ADD/SUB one | 1,140 | 58 | 160 | 0 | 0 | **GCC** (generic tuning avoids INC/DEC); none in clang's C++, a small Rust residue |
| suboptimal SHL one | 125 | 12 | 149 | 0 | 1 | LLVM, fixed on main (#217508). Absent from clang's C++; libxul's are Rust (3,306, and one outside any symbol) |
| redundant TEST after shift | 127 | 24 | 165 | 3 | 20 | LLVM, fixed on main (#220744); libxul's are Rust (3,360 of 3,362) |
| oversized TEST immediate | 87 | 0 | 0 | 1 | 0 | **GCC's size-optimized code** (libxul's all C++, 99% in the profile-cold partition) |
| load foldable into compare | 144 | 61 | 214 | 8 | 5 | LLVM (atomics; PR #221290); Rust-heavy |
| constant condition (both arms) | 25 | 21 | 174 | 0 | 1 | LLVM; Rust-heavy |
| branch to the next instruction | 9 | 246 | 23 | 1 | 6 | **rustc**: empty landing pads, see below |
| redundant TEST after flags | 4 | 3 | 10 | 170 | 58 | **clang's C++ only** |
| oversized LEA width | 8 | 0 | 1 | 129 | 2 | libLLVM, so clang (REX.W on 32-bit address arithmetic) |
| MOV constant foldable | 14 | 39 | 75 | 205 | 149 | LLVM-leaning, highest in clang's C++ |
| suboptimal MOV zero | 71 | 89 | 170 | 365 | 222 | LLVM-leaning, highest in clang's C++ (`mov r, 0` while flags live) |
| MOV+ADD foldable to LEA | 48 | 256 | 306 | 362 | 179 | LLVM-leaning: 179-362 in every LLVM binary, 48 in libxul |
| load foldable into ALU | 9 | 4 | 16 | 3 | 170 | libclang-cpp only (`mov al, [rsp+x]` then ALU) |
| redundant ADD/SUB zero, unneeded zero displacement | 0 | 0 | 0 | 0 | 16 / 14 | libclang-cpp's TLS access sequences (`add r, 0`, `cmp [fs:rax+0], 0`) |
| oversized EVEX encoding | 0 | 0 | 0 | 28 | 0 | not compiler output: all 504 are `vpxord xmm/ymm` in BLAKE3's hand-written AVX-512 assembly in libLLVM |
| merging narrow move | 270 | 645 | 10 | 257 | 430 | universal (both compilers keep byte loads at -O2); libxul's are GCC's size-optimized code (99% C++, 99% of that in the cold partition) |
| length-changing prefix stall (`-a all`) | 2,452 | 1,002 | 1,558 | 2,856 | 2,853 | universal, clang's C++ slightly higher |

What the table settles, with libxul read as GCC C++ plus Rust:

* **Clang's C++ has fewer findings than libxul.** Set the SSE spellings
  aside and the clang libraries carry 1.9-2.2 findings per 1k instructions,
  against libxul's 3.2.
* **The rows that set libxul apart are GCC's, and mostly its cold code.**
  INC/DEC avoidance is GCC's normal-code tuning. `test r32, small-imm`, the
  missing `cvtsi2sd` break and the merging byte loads come from the
  profile-cold partition that GCC optimizes for size. That partition holds
  69% of libxul's C++ instructions. The SHL/TEST pair fixed on LLVM main is
  libxul's Rust.
* **The clang-only rows** are a TEST after a flag-setting ALU op and REX.W
  on LEAs. The MOV-constant, MOV-zero and MOV+ADD folds run higher in every
  LLVM binary than in libxul, and inside libxul they are Rust's.

A GCC-built C++ binary with no Rust in it would still make a cleaner GCC
column, and one built without PGO would separate GCC's speed and size
habits.

### libxul split by language (2026-11-01)

**Method.** libxul's `.symtab` is stripped, but Fedora's MiniDebugInfo
(`.gnu_debugdata`, an xz-compressed ELF) still names 371,990 functions.
Mangling identifies most of them:

| class | functions | bytes |
| --- | --- | --- |
| C++ (`_Z`) | 312,202 | 74.9 MB |
| Rust (`_R`, v0 mangling) | 40,653 | 34.2 MB |
| unmangled | 19,135 | 6.8 MB |

The language follows address order. Across all 352,855 mangled functions it
changes only 6 times: two large Rust regions, a few small ones, and C++
around them. So each unmangled function takes its neighbors' language. On
the Rust side these are the `#[no_mangle]` exports, such as the
`aa_stroke_*` C API of the Rust stroke rasterizer; on the C++ side they are
C and assembly. Each finding goes to the function containing its address.
Where aliases share an address, the mangled name decides. The counts below
are today's x86lint and shapescan, with instructions counted by objdump
inside function symbols. 424k instructions (1.6%) sit outside any symbol and
are left out. To reproduce:

    tools/split.py --cold-below 2f789a1 libxul.so x86lint-v.txt shapescan.txt

Here `x86lint-v.txt` is `x86lint -v -a all` output and `shapescan.txt` is
`tools/shapescan -e "" -n 10000000` output.

**Validation.** The fingerprints hold on each side:

| side | instructions | canary `sub` / `mov` | `inc`/`dec` vs `add`/`sub 1` |
| --- | --- | --- | --- |
| C++ | 16,666,951 | 89,397 / 75,560 | 45,480 / 46,164 |
| C, asm (unmangled, C++ side) | 780,743 | 1,596 / 1,315 | 8,378 / 1,240 |
| Rust | 7,672,813 | 0 / 0 | 69,793 / 1,899 |
| `#[no_mangle]` (unmangled, Rust side) | 487,719 | 0 / 0 | 4,058 / 21 |

- **The Rust side** has no canary checks (Rust uses no stack protector)
  and LLVM's INC preference.
- **Every canary check on the C++ side** is GCC's `sub` form.
- **The C++ side's INC split** separates by region. Below 0x2f789a1 sit
  all 33,539 `.cold` functions and 12.0M instructions, with 53,616
  `inc`/`dec` against 11,385 `add 1`. Above it are 5.5M instructions with
  1,202 against 35,375.

  The low region is GCC's profile-cold partition, optimized for size:
  - Its canary checks are all `sub` (67,068), so it is not a second
    compiler.
  - GCC picks INC and drops the `cvtsi2sd` break in cold code, as the
    controls show.

**x86lint findings**, per million instructions of each side. "Cold share"
is the fraction of the C++ count in the size-optimized partition.

| check | C++ | Rust | C++ /M | Rust /M | cold share |
| --- | --- | --- | --- | --- | --- |
| suboptimal SSE MOV opcode | 42,684 | 77,672 | 2,446 | 9,518 | 18% |
| length-changing prefix stall (`-a all`) | 41,358 | 22,176 | 2,370 | 2,717 | 67% |
| suboptimal SSE zero idiom | 28,928 | 3,803 | 1,658 | 466 | 22% |
| oversized ADD/SUB one | 28,133 | 0 | 1,612 | 0 | 18% |
| missing SSE dependency break | 10,766 | 429 | 617 | 53 | 93% |
| merging narrow move | 7,393 | 18 | 424 | 2 | 99% |
| missing POPCNT dependency break | 7 | 6,023 | 0 | 738 | |
| oversized branch displacement | 5,234 | 514 | 300 | 63 | 40% |
| redundant TEST after shift | 2 | 3,360 | 0 | 412 | |
| suboptimal SHL one | 0 | 3,306 | 0 | 405 | |
| load foldable into compare | 878 | 2,560 | 50 | 314 | 50% |
| oversized TEST immediate | 2,281 | 0 | 131 | 0 | 99% |
| MOV+ADD foldable to LEA | 82 | 1,161 | 5 | 142 | |
| ADD foldable into LEA | 0 | 1,147 | 0 | 141 | |
| suboptimal MOV zero | 736 | 996 | 42 | 122 | 62% |
| constant condition (both arms) | 12 | 734 | 1 | 90 | |
| suboptimal VEX operand order | 523 | 0 | 30 | 0 | 87% |
| MOV constant foldable | 20 | 347 | 1 | 43 | |
| branch to the next instruction | 14 | 220 | 1 | 27 | |
| oversized LEA width | 186 | 15 | 11 | 2 | 67% |
| redundant TEST after flags | 42 | 55 | 2 | 7 | |

**shapescan candidates**, realized counts:

| candidate | C++ | Rust | C++ /M | Rust /M |
| --- | --- | --- | --- | --- |
| stack-to-stack copy through a register | 5,417 | 25,754 | 310 | 3,156 |
| constant already in a register | 5,013 | 27,348 | 287 | 3,351 |
| branch to a jump (chain) | 15,089 | 713 | 865 | 87 |
| slot-sized ADD RSP before POPs and RET | 1,048 | 6,891 | 60 | 844 |
| jump to a short epilogue | 4,408 | 99 | 253 | 12 |
| Jcc over a JMP | 2,739 | 29 | 157 | 4 |
| slot-sized SUB RSP | 1,109 | 119 | 64 | 15 |
| missing RORX (`-m bmi2`) | 487 | 787 | 28 | 96 |
| frame slot stored then reloaded (#29) | 360 | 201 | 21 | 25 |
| CALL then RET | 413 | 0 | 24 | 0 |
| MOVZX feeding a narrow-safe compare | 0 | 282 | 0 | 35 |
| jump to a RET | 34 | 7 | 2 | 1 |

What the split changes:

* **GCC's normal code has few rows of its own.** They are INC/DEC
  avoidance, the SSE spellings, oversized branch displacements and the
  hot-to-cold branch islands. Its distinctive findings concentrate in the
  size-optimized partition instead: the missing `cvtsi2sd` break,
  `test r32, small-imm`, merging byte loads, and two thirds of the LCP
  stalls. That code runs rarely by the profile's own account, so those
  rows matter for size, not speed.
* **libxul's Rust looks like rustc and coreutils.** That covers the
  SHL/TEST pair, the LEA folds, the constant conditions, the stack copies
  (3,156 per million, against 2,321 and 3,105) and the POPCNT break. It
  also carries **most of libxul's `add rsp, 8` before the pops**: 6,891 of
  7,941, which the LLVM gap below covers.
* **The branch-shaped candidates are GCC's.** That means the chains, Jcc
  over a JMP, jumps to short epilogues and CALL then RET. The hot/cold
  islands are its partitioning.

### Build properties

`-p`/`-e`/`-s`/`-j`/`-i` over the same five:

| | libxul | rustc | coreutils | libLLVM | libclang-cpp |
| --- | --- | --- | --- | --- | --- |
| stack protector | (2 exported functions; 89,037 `sub %fs:0x28` compares in the bytes) | none (guard setup only) | none | 43.0% of 32,079 exported | 40.5% of 31,586 |
| frame pointers | 42,346 `push rbp; mov rbp, rsp` in the bytes | 1.7% | 8.8% | 0% | 0% |
| IBT | no note; 5 of 10 targets ENDBR (asm) | no | no note; 6 of 2,091 | note + all 30,987 targets | note + all 30,072 |
| speculation thunks | none | none | none | none | none |
| JCC erratum padding | absent | absent | absent | absent | absent |

**`-p` cannot see libxul**: `.symtab` is stripped and `.dynsym` exports
two functions, so the coverage fractions are meaningless there while
`.eh_frame` describes 307,434 functions. Done 2026-11-28: where `.symtab`
is gone `-p` now measures over the FDEs, and keeps `.dynsym` only for an
image without a usable `.eh_frame`.

### Whole-image audits the instruction checks cannot make

Three measurements made outside the decode loop, each a candidate for a
`-p`-style row. Scripts: an ELF pass over `.rela.dyn`/`.rela.plt`, the
PLT's `jmp *GOT` bodies and the code's `e8`/`ff 15`/rip-relative `8b`
references, and an `.eh_frame` FDE walk for function bounds.

**Interposable references to the object's own symbols.** A shared library
built without `-fno-semantic-interposition`, `-Bsymbolic` or hidden
visibility reaches its own default-visibility globals through the GOT and
its own functions through the PLT, because the dynamic linker may
interpose them.

| binary | PLT slots -> own function | calls into them | GOT slots -> own symbol | rip-relative references to those |
| --- | --- | --- | --- | --- |
| libxul | 0 of 2,674 | 0 | 0 of 581 | 0 (hidden visibility throughout) |
| coreutils | 0 of 13 | 0 | 0 of 196 | 0 |
| libLLVM (clang) | 0 of 374 | 0 | **1,746 of 1,809** (all data) | **20,455** loads (3,492 to imports) |
| libclang-cpp (clang) | 0 of 2,027 | 0 | **749 of 845** | **4,684** loads (`clang::Stmt::StatisticsEnabled` 715, vtables, function-local statics) |
| librustc_driver | 1 of 382 | 2 | **568 of 1,140, 542 of them functions** | **179,198 `call *GOT`** and 10,421 loads in `.bolt.org.text` alone (260,991 calls counting BOLT's copies) |

LLVM's own build adds `-fno-semantic-interposition` (HandleLLVMOptions.cmake,
D117183), which is why no libLLVM *function* goes through the PLT; the flag
does nothing for data, and vtables and `Statistic` globals still take a
GOT load and a dependent load each. **The rustc figure is the finding of
the sweep.** rustc is built with `-Zplt=no`, so every call is
`call *sym@GOTPCREL(%rip)`; LLD relaxes that to a direct call only when
the symbol is non-preemptible, and librustc_driver exports `core` and
`alloc` with default visibility. The top targets are the panic entry
points -- `core::panicking::panic_in_cleanup` 55,675, `panic` 27,476,
`panic_bounds_check` 25,056, `Option::unwrap_failed` 20,385,
`panic_fmt` 19,327, `handle_alloc_error` 18,124 -- each site a 6-byte
memory-indirect call where a 5-byte direct one was available. A library
loaded by exactly one driver has nothing to interpose; `-Bsymbolic-functions`
(or hidden visibility for the std re-exports) would let the linker
relax all 179,198. Not an x86lint check as such -- a build-property row,
with the check being "a `call *GOT` whose slot's symbol this object defines".

**Byte-identical function bodies**, a lower bound on what `--icf=all`
folds (bodies that differ only in relocated `rel32` targets are not
caught), and the padding between functions:

| binary | functions (FDEs) | identical copies | bytes | of section | copies >= 32 B | inter-function padding |
| --- | --- | --- | --- | --- | --- | --- |
| libclang-cpp | 96,178 | 8,252 | 362,537 | 0.86% | 3,014 (320 KB) | 751,025 (1.79%) |
| libLLVM | 121,606 | 12,460 | 432,188 | 0.60% | 2,560 (331 KB) | 902,928 (1.25%) |
| libxul | 307,434 | 16,338 | 225,783 | 0.20% | 1,688 (106 KB) | 919,012 (0.83%) |
| librustc_driver (`.bolt.org.text`) | 77,460 | 344 | 9,935 | 0.02% | 49 | 567,987 (0.87%) |
| coreutils | 7,400 | 139 | 8,726 | 0.11% | 33 | 56,882 (0.74%) |

The LLVM libraries are LLD-linked but without `--icf`; the largest libLLVM
group is 222 copies of a 141-byte body. rustc and coreutils link with LLD
and fold. This paragraph first blamed GNU ld for having no ICF, but GNU ld
did not link these libraries. **The first run reported 99% of `.bolt.org.text` as duplicates**:
BOLT keeps both the original `.bolt.org.eh_frame` and its new `.eh_frame`,
and both describe the original text, so every function was counted
twice and matched itself. Deduplicating FDEs by `(start, length)` fixed
it. A whole-image number that looks impossible usually is; this one was
caught because 99% cannot be true of anything.

### Candidates surfaced by pairscan, sized in `tools/shapescan`

Thirteen new candidates written against the shipped gates (`tools/shapescan.c`,
the "2026-09-27 four-toolchain sweep" block), so each realized count is
what a check would report. Per binary, libxul / libLLVM / libclang-cpp /
rustc / coreutils:

| candidate | rewrite | shape | realized | refusals |
| --- | --- | --- | --- | --- |
| branch to a jump (chain) | retarget to the final destination | 22,189 / 826 / 1,804 / 3,565 / 172 | **15,650 / 738 / 1,752 / 2,438 / 129** | rel8 head cannot reach 6,436; second hop leaves the section 1,393 |
| Jcc over a JMP | invert, delete the jump | 3,200 / 54 / 20 / 83 / 18 | **2,830 / 39 / 20 / 48 / 11** | a branch targets the jump 177; jump leaves the section 250 |
| jump to a RET | RET in place | -- | **38 / 4,325 / 1,661 / 2,421 / 18** | none: no gate |
| jump to a short epilogue | duplicate in place | 13,413 / 8,705 / 10,126 / 8,160 / 467 | **4,525 / 2,546 / 1,696 / 1,514 / 23** | epilogue longer than the jump 30,567 |
| epilogue foldable into LEAVE | LEAVE | 4,129 / 5 / 0 / 321 / 51 | **34 / 5 / 0 / 8 / 4** | `add rsp, imm; pop rbp` needs the prologue 4,455 |
| slot-sized SUB RSP | PUSH RAX | 3,506 / 1,695 / 2,219 / 8,279 / 152 | **1,206 / 775 / 1,237 / 574 / 35** | flags live 12,024 |
| slot-sized ADD RSP before POPs and RET | POP RCX | 11,596 / 20,517 / 22,648 / 15,033 / 968 | **8,270 / 13,956 / 12,458 / 8,487 / 720** | a tail call follows 25,747; no epilogue 1,124 |
| missing PTEST (`-m sse4.1`) | PTEST xmm, xmm | 7,255 / 2 / 4 / 30,898 / 567 | **11 / 0 / 0 / 52 / 3** | the mask is live afterward 37,458 |
| missing RORX (`-m bmi2`) | RORX rD, rS, n | 38,588 / 142,571 / 33,801 / 75,340 / 8,028 | **1,267 / 7,974 / 4,031 / 452 / 226** | no masking consumer 281,288 |
| MOVZX feeding a narrow-safe compare | CMP r8, imm8 | 1,397 / 1,791 / 475 / 3,330 / 294 | **294 / 103 / 25 / 220 / 24** | extended value live 6,115; signed condition 464 |
| MOVZX load feeding a compare | CMP BYTE PTR [mem], imm8 | 2,350 / 10,353 / 2,305 / 6,483 / 889 | **0 / 101 / 12 / 17 / 0** | extended value live 20,212 |
| CALL then RET | JMP f | 790 / 151 / 54 / 173 / 71 | **404 / 0 / 0 / 0 / 1** | one POP intervenes 834 |
| frame slot stored then reloaded (#29) | delete the reload | 3,500 / 759 / 487 / 3,376 / 171 | **550 / 302 / 213 / 1,416 / 91** | a branch targets the reload 3,971; into another register (a copy) 1,750 |
| stack-to-stack copy through a register | advisory | 86,968 / 77,190 / 27,816 / 107,862 / 15,693 | **30,452 / 19,170 / 6,053 / 33,849 / 5,188** | register live afterward 101,780; vector copy 115,874 |

Each row was spot-checked in the disassembly and, for the branch-shaped
ones, classified against the binary's own FDEs, LSDA landing pads and
direct-call targets (`classify.py` in the session scratchpad; the
counts below come from it). What each one is:

* **Branch chains are hot/cold-split residue.** Of libxul's 15,650,
  13,520 have the intermediate jump in the head's own FDE and 14,942
  have the second hop land in *another* FDE -- the function's cold split
  part -- and the islands come in runs (`jmp 0x27fd28` seven times in a
  row at 0x3a43c6a). The head is a `Jcc` 13,553 times. Today's 15,802
  divide 15,089 C++ to 713 Rust. The split is GCC's: `-freorder-blocks-and-partition`, on by default with profile
  feedback. An earlier version explained the islands by LLVM's
  MachineFunctionSplitter pass order (the splitter runs after block
  placement, and `updateBranches` adds a `jmp` that nothing forwards).
  That was the wrong compiler, and GCC's mechanism is not yet located.
  A further 1,687 second hops are direct-call targets: `jcc I; I: jmp F`
  with F a function. That is the shape LLVM's `canMakeTailCallConditional`
  folds, left unfolded here. Clang's 738/1,752 and rustc's 1,494 are
  ordinary same-FDE islands (rustc's 577 with a rel8 intermediate). The
  rewrite saves one taken branch and 2-5 bytes, nearly all of it on cold
  paths.
* **Jcc over a JMP is the missed conditional tail call.** libxul 2,830
  realized; 2,793 have the jump land in another FDE and **2,218 of
  those targets are also `call` targets** -- functions. The shape is
  `jne .Lret ; jmp F ; .Lret: ...` where F is a sibling call. LLVM
  declines this arrangement on purpose, in a comment at
  BranchFolding.cpp:1668: "If the predecessor is falling through to this
  block, we could reverse the branch condition and fold the tail call
  into that. However ... there is a high risk of regressing code size".
  Its own output shows only 39/20/48/11, though, and libxul's are GCC's:
  2,739 of today's 2,770 are in C++, 2,505 of those in the profile-cold
  partition. At these 2,830 sites the
  other block already follows the tail call, so the inversion
  (`je F`, fall into `.Lret`) is a pure win: the first version of this
  candidate refused 2,576 of them for wanting a rel32 inversion, which
  was the wrong arithmetic -- `Jcc rel32` is 6 bytes and replaces a
  2 + 5 byte pair. The one refusal left is a branch onto the jump (147).
  The fix proposed here was an LLVM patch to extend the conditional tail
  call fold to the fall-through case. That was based on the inverted
  attribution: such a patch reaches the LLVM binaries' ~120 sites, not
  libxul's.
* **Jump to a RET is LLVM's residue, in C++ and Rust alike.** The
  clang-built libraries have 4,325 and 1,661, every one in the head's
  own FDE, e.g. `xor eax, eax ; jmp .L2` with `.L2: ret` three bytes
  back. librustc_driver has **2,421**: 2,360 of them in `.bolt.org.text`
  across 624 functions, 91% in functions BOLT did not touch, so they are
  LLVM's output under rustc's PGO build. libxul shows 38 (34 C++, 7 Rust
  today) and coreutils 18. This row first read the C++ libraries as GCC and called
  their count "GCC never duplicates a lone `ret`". LLVM can duplicate:
  `llc` on `jret4.ll` copies a shared `ret` into three predecessors,
  cold ones included. The site shape is a `ret` that is the fall-through
  of a `Jcc` and is also the target of `xor eax, eax ; jmp` from a block
  placed later. The rewrite has no gate and saves 1 or 4 bytes and a
  taken branch.
  - **The cause is PGO, located 2026-12-21.** All three binaries are
    built with profile data, and with it `MachineBlockPlacement`'s
    `maybeTailDuplicateBlock` hands the choice of predecessors to
    `findDuplicateCandidates`. That copies a block into a predecessor only
    when the taken branches it saves, in profile counts, exceed
    `-tail-dup-profile-percent-threshold` percent of the hot count times
    the block's instruction count. A predecessor that ran rarely or never
    in training scores 0, so even a lone `RET` stays behind a `JMP`.
    Without profile data, `canTailDuplicateUnplacedPreds` accepts any exit
    block and the `RET` is copied. Fedora libLLVM 23.1 has 3,951 sites,
    e.g. `TargetLoweringBase::setJumpIsExpensive`: `je 1f ; ret ; 1: mov
    %sil, 0x30(%rdi) ; jmp` back to the `ret`. clang 23 reproduces it from
    C with a real `-fprofile-instr-generate`/`-use` round trip, both in a
    hot function whose store never ran in training and in a function never
    called; the same source without PGO copies the `RET` in both. Setting
    the threshold to 0 recovers counts of 10 and up but not 0 or 1. The
    non-PGO clang 20 libxul (local obj-opt) has 55 sites, cause not
    examined. An earlier version of this row blamed the late TailDuplicate
    pass for skipping a fall-through predecessor; the MIR entering
    placement is identical with and without a profile, so it was not
    that. The code is unchanged on LLVM main and no issue was found.
  - **A two-line fix is drafted, not filed.** In
    `findDuplicateCandidates`, an exit block of one instruction is a
    candidate for every predecessor, and the step that holds one candidate
    back for a fall-through is skipped for it; that step also blocked
    never-run functions, whose zero counts never name a fall-through. On
    LLVM main (`4bdb86cfa`) the new `X86/tail-dup-profile-ret.ll` fails
    without it and passes with it, all 6,006 X86 CodeGen tests pass, and
    so do the 15 other-target tests with `function_entry_count`, which are
    the only ones it can reach. A PGO build of x86lint loses all 13 of its
    sites and 0.23% of `x86lint.o` text, with identical output.
* **Jump to a short epilogue** -- 10,304 sites where the epilogue is no
  longer than the jump. libxul's 4,525 (today 4,408 C++, 99 Rust) include
  2,504 that jump from the
  hot part into a cold-part epilogue (`xor eax, eax ; jmp 0x2f4b0ad` to
  `pop rbx ; ret`). The partition is GCC's. That tail duplication ran
  before partitioning decided the epilogue was cold is the likely
  reading, but it has not been checked against GCC's pass order. Nothing
  reconsiders a cross-section jump to two bytes of code.
* **Slot-sized ADD RSP is an LLVM gap with the cause in hand.**
  `X86FrameLowering::emitSPUpdate` uses `pop` for an 8-byte epilogue
  adjustment, but `X86RegisterInfo::findDeadCallerSavedReg(MBB, MBBI)`
  returns 0 unless `MBBI` is itself the `RET`/`TCRETURN`, and
  `emitEpilogue` inserts the update at `FirstCSPop`, before the
  callee-saved pops -- so any function that also restores a callee-saved
  register gets `add rsp, 8` (clang 22: `addq $8, %rsp ; popq %rbx ;
  popq %r14 ; retq`). Looking through the FrameDestroy pops to the
  terminator would recover 3 bytes at each of these sites:

  | binary | sites | bytes |
  | --- | --- | --- |
  | libLLVM (clang) | 13,956 | about 42 KB |
  | libclang-cpp (clang) | 12,458 | about 37 KB |
  | rustc | 8,487 | about 25 KB |
  | libxul's Rust | 6,891 | about 21 KB | The 25,747 refusals are tail
  calls, where RCX may carry an argument and LLVM is right. A second,
  separate gap: with shrink-wrapping on, even a pop-free epilogue emits
  `add` (`jret2.ll`: default gives `addq $8, %rsp ; retq`,
  `-enable-shrink-wrap=0` gives `popq %rcx ; retq`), cause not yet
  located.
  - **libxul's are mostly Rust, so the LLVM fix reaches them.** Of
    today's 7,941, 6,891 are in Rust functions. An earlier version of this
    note called all 8,270 GCC policy. The 1,048 in C++ are GCC policy: in
    a two-call control, gcc 16 adjusts with `sub`/`add rsp, 8` where clang
    uses `push rax`/`pop rax`.
  - **The "prologue" `sub rsp, 8` sites are mostly not prologues.** This
    was re-checked on 2026-11-01. Every realized site was classified by the
    instructions around it and by whether an FDE starts there. The
    candidate matches any `sub rsp, 8` whose flags are dead, and is now
    named "slot-sized SUB RSP" rather than "... in a prologue".
    - **Clang's 775/1,237 include none at a function entry.** 1,960 of
      the 2,012 pad a call's argument area. The sequence is `sub rsp, 8`,
      an odd number of pushed stack arguments, the call, then
      `add rsp, 8*(pushes+1)`; 1,820 restore exactly that way. LLVM builds
      this padding with `sub`, not with the push rule.
    - **libxul: 288 of its 1,232 are at a function entry.** That is 1,232
      with today's shapescan, against 1,206 when the table was made, and
      1,109 of the 1,232 are in C++. The entry sites are GCC's: no clang site is at an entry, and gcc's
      control prologue adjusts with `sub`. 556 more are the same
      argument-area padding, which libxul mostly undoes with POPs after
      the call rather than an ADD. The rest sit in function bodies ahead
      of a call or a branch.
    - **The realignment example is libxul's, and rare.**
      `and rsp, -32 ; sub rsp, 8` occurs 4 times, all in libxul, all in
      frame-pointer prologues. One interleaves vector instructions between
      `push rbp` and `mov rbp, rsp`, which LLVM's fixed prologue does not
      do, so it is probably GCC's, but that is not proven. Either way it
      never explained the 1,206.

  The tool's own standard is the
  obstacle here: `push`/`pop` add a memory access the `add` did not have
  (see the reload row), so this would ship as advisory or with the
  frame-slot carve-out #29 decides.
* **PTEST is a dead end**: 38,726 `pmovmskb ; test` pairs, 66 with the
  mask dead -- memchr and hashbrown feed the mask to `tzcnt` next, so the
  shape selects for the case where the mask is the point.
* **RORX** realizes 13,950 under `-m bmi2` (clang's C++ 7,974/4,031,
  libxul 1,267, which today is 487 C++ and 787 Rust), all `mov ; shr/shl imm ; and mask`; current `llc -mattr=+bmi2`
  does not use RORX for a shift-and-mask with a live source (`rorx.ll`),
  so it is real for both compilers. It saves a uop and the copy but is
  size-neutral (6 bytes against 5-7), which puts it on the target axis
  (#28) rather than the size ledger.
* **MOVZX before a compare**: 666 + 130. The extension is nearly always
  reused (6,115 + 20,212 live afterward); what remains is `movzx eax, al ;
  cmp eax, 2 ; je` with EAX dead, a four-byte saving 294 times in libxul.
  They are its Rust: all 282 of today's count, none in C++.
* **CALL then RET** is not a sibcall population: libxul's 404 are
  `call abort@plt ; ret` and kin, a return after a noreturn call, and
  0-1 everywhere else. All of them are GCC's C++ (413 today, none in Rust).
* **Frame slot stored then reloaded** is #29's store-to-load sibling
  measured through the gates: 2,572 same-register pairs (delete the
  reload) and 1,750 into another register (a copy), against the 3,328
  the objdump count gave; 3,971 refused because a branch enters at the
  reload. This is the population of the LLVM change "Forward a spill
  slot to the reload of it" (branch `codegen-stack-slot-load-forwarding`):
  rustc 1,416 + 298, and clang's C++ 302 / 213 same-register reloads.
  libxul had 550 + 1,239. Its same-register reloads, 561 today, divide 360
  C++ to 201 Rust, at 21 and 25 per million. So GCC has the gap too, at
  about the rate LLVM does. The copies into another register ship as
  "load of a just-stored value" (2026-11-10), and the same-register
  reloads, 64-bit, as "load of a value the register still holds".
* **Stack-to-stack copies through a register** -- 94,712 pure copies
  (the register dies at the store), plus 115,874 vector-register copies
  and 101,780 load-and-spill pairs. Per million instructions: rustc
  2,321, coreutils 3,105, libxul 1,196, libLLVM 1,054, libclang-cpp 554
  -- Rust moves aggregates between frame slots at two to three times the
  C++ rate. Inside libxul the gap is tenfold: its Rust runs at 3,156 per
  million and its GCC C++ at 310. The copies come in runs (`movups [rsp+0x70] -> [rsp+0xd0]`, `mov [rsp+0x80]
  -> [rsp+0xe0]`, `movdqu [rsp+0x140] -> [rsp+0xe8]`). No instruction
  rewrite exists; this is the advisory class "a copy the compiler did
  not elide", sized so the memcpy-elision question has a number.

**The rustc `jmp .+0` is an empty landing pad.** The shipped "branch to
the next instruction" reports 3,589 on librustc_driver against 9 per
million on libxul. Parsing the LSDA call-site tables: **2,971 of the
3,589 are themselves landing pads and jump onto a landing pad at the
next byte** (coreutils: 19 of 39). The shape is `.Ltmp_a: jmp L ;
.Ltmp_b: ; L: ...` -- a landing pad whose only instruction is a jump to
the shared cleanup, followed by a second landing pad that emits no bytes
at all. BranchFolding excludes EH pads from empty-block forwarding
(BranchFolding.cpp:1455, "the landing-pad table points to this block")
and block placement sees the empty pad as the layout successor, so the
jump over zero bytes is never removed. Sound fix in LLVM: treat a
label-only EH pad as transparent when deciding whether an unconditional
branch reaches its layout successor. The finding itself is real but the
deletion must keep the pad's label, which is worth a sentence in that
check's row.

What this sweep changed in the tools: `tools/shapescan` gained the
thirteen candidates above and per-candidate example caps, so `-e ""`
prints examples for every candidate in one scan.

## Frame layout (2026-11-05)

A frame slot more than 127 bytes from its base register costs a disp32
where a nearer one costs a disp8: three bytes on every access, paid for
a choice the compiler made once per function. No instruction check can
report it, since every access is correctly encoded for the offset it was
given, and the register census (`-r`) is the precedent for asking the
question anyway: sum a cost over the binary, then split it into what a
different allocation would save and what is structural.
`tools/framescan` does that for the frame. A quick objdump pass had put
the raw cost at 7.4% of `/bin/go`'s `.text` and 4.0% of libLLVM's, more
than the 2.2-2.9% that register numbering costs; the tool's job was to
say how much of it a layout could recover.

**Method.** Every explicit RSP-based memory operand, and every RBP-based
one in a function that establishes a frame pointer by `-p`'s prologue
rule, is a slot access costed by the displacement width XED decoded.
Slots are keyed by position relative to the return address, with RSP's
depth tracked through the walk, and classified as incoming arguments
(above the return address, the ABI's), pushed registers (the
prologue's) or locals (the layout's). Per function and per base
register, a 0/1 knapsack picks the locals that fit in the disp8 window
and cover the most accesses; the window is 128 bytes above RSP, and 128
bytes below RBP *less the pushed registers*, which sit in front of the
locals. Three bytes times the gain over today's in-window accesses is
the recoverable bound. Accesses are weighed by static count, slots are
independent, and an LEA's slot is sized at 8 bytes, so it is an upper
bound; `.cold` fragments are tallied but weigh nothing, since a layout
driven by frequency would already have placed them last.

**Controls.** Four builds of one file, a 512-byte buffer plus ten
values live across calls. gcc and clang at `-O2` both put the spills at
the bottom of the frame and the buffer above: every access disp8,
nothing to recover. With `-fno-omit-frame-pointer` both address locals
from RBP, and gcc puts the buffer nearest RBP and the five spills behind
it, every one a disp32 (36 bytes recoverable, exactly the slot table
objdump shows); clang keeps the spills near RBP and only the buffer's
two accesses pay (6 bytes). Fedora builds glibc with GCC and frame
pointers, so the gcc shape is libc's. The local libxul is clang's (its
`.comment` carries clang 20.1.8 from Mozilla's taskcluster toolchain and
rustc 1.91.1, and a 4 MB window of it has 1,169 `inc` and no `add $1`
where the Fedora build's has 2,208 `add $1` and no `inc`); an earlier
draft of this section called it GCC's, and read its layout through the
gcc control. Corrected 2026-11-05 while building the constant census.

| binary | functions | slot accesses, disp32 | bytes over disp8 | of code bytes | recoverable by the bound | structural: locals that do not fit | incoming arguments |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Firefox `libxul.so` (local opt build, clang 20 C++ + Rust, frame pointers, no PGO) | 279,405 | 1,994,365 of 4,268,662 (46.7%) | 5,983,095 | **4.80%** | **2,675,214 (44.7%)**, 99.6% of it RBP-based, in 39,043 functions | 3,289,557 | 18,156 |
| `/bin/go` 1.26 | 16,170 | 195,601 of 420,226 (46.5%) | 586,794 | **7.71%** | 228,945 (39.0%) | 175,500 | **182,301** |
| glibc `libc.so.6` | 3,898 | 20,660 of 38,027 (54.3%) | 61,980 | 4.14% | 47,127 (76.0%) | 14,802 | 51 |
| `ld.so` | 385 | 1,202 of 2,593 (46.4%) | 3,606 | 2.03% | 2,298 (63.7%) | 1,068 | 240 |
| Fedora Firefox 159 `libxul.so` (GCC, PGO hot/cold split, frame pointers in 41,773 functions only; ranges from MiniDebugInfo), **34,080 `.cold` fragments weighed as cold** | 315,610 | 1,808,487 of 4,687,047 (38.6%) | 5,425,461 | **4.85%** | 1,857,435 (34.2%), 75% RSP-based | 3,017,943, plus 514,200 in the fragments | 35,778 |
| same, **`-c 0x62b4971`: the whole cold partition weighed as cold** (149,857 more functions) | 315,610 | same | same | 4.85% | **969,369 (17.9%)** | 2,383,155, plus 2,052,804 in cold code | 15,438 |

**What it says.** The frame-slot disp32 cost is larger than the
register-numbering cost in every binary but `ld.so`, and 39-76% of it
is recoverable by the bound: 2.68 MB of libxul, 2.1% of its code bytes.
libxul's recoverable share is almost entirely RBP-based, as it must be:
under a frame pointer both compilers address locals from RBP, and the
pushed registers take the first bytes of the window. What the control
does not say is why clang's layout leaves 2.68 MB in reach: with five
spills and one buffer the clang control kept the spills near RBP and
recovered 6 bytes, so the control is too small to show what clang does
with many locals, and the 44.7% is a question for clang's frame-pointer
path that the gcc control's shape (aggregates nearest RBP, spills
behind) does not answer. The structural
remainder is frames too large for any order (3.29 MB in libxul: 29,586
functions have 129-1024 bytes of locals and 2,057 more than that) and,
in Go, the ABI: 182 KB of Go's cost is **incoming arguments**, because
Go's register ABI spills arguments into a caller-reserved area that the
callee addresses as `[rsp + frame + 8 + k]`, a disp32 in any function
whose frame passes 120 bytes. That is 2.4% of Go's code bytes fixed by
the calling convention, which no layout touches.

The functions at the top of libxul's list are worth reading as a
compiler writer: `PContentParent::OnMessageReceived` (4,552 bytes of
locals, 2,856 disp32 accesses, 6,207 recoverable), `js::Interpret`
(776 bytes of locals, **2,492 of its 2,562 slot accesses disp32**,
5,886 recoverable -- the interpreter loop, where the static count is
also a dynamic one), and the three `WebGLImageConverter::run`
instantiations at 11,000-12,000 slot accesses each.

**The Fedora build, and what the profile does to the bound.** Fedora's
libxul is the same source under PGO with GCC's hot/cold split, stripped
to MiniDebugInfo (which the tools now read), and with frame pointers in
only 41,773 of its 315,610 functions -- the "Build properties" table
above had counted 42,346 `push rbp ; mov rbp, rsp` in its bytes and this
agrees. Its raw cost is the local build's, 4.85% of code bytes, but the
layout differs with the compiler and the frame pointer: GCC's RSP-based
layout keeps the spills at the bottom (the control's `-O2` shape), so the
recoverable share is 34.2% rather than clang's 44.7%, three quarters of
it RSP-based, and
what remains is frames too large for the window. Then the profile.
The 34,080 `.cold` fragments span `0x335c780..0x62b47c7`, the very
bottom of `.text`, because GCC emits the whole cold partition --
fragments and wholly cold functions together -- ahead of everything
else; 149,857 further functions start below the last fragment's end,
so **58% of the binary's functions are profile-cold**, and they hold
**2.05 MB of the 5.42 MB** disp32 cost. Weighing them as the profile
does (`-c 0x62b4971`) takes the bound from 1.86 MB to **969 KB, 17.9%
of the cost and 0.87% of code bytes**. That is the honest figure for a
PGO build, and the gap between it and the local build's 44.7% is the
measure of how much a static count overweights code that does not run.
The fragments' own 171,400 disp32 accesses -- a fragment addresses its
parent's frame from RSP at the parent's depth -- are cold by
construction, and the earlier claim that "the layout is right about the
cold code" is now a number: 38% of the cost sits where the profile put
it. The top of the list changes with the weighting: `blend_pixels`
(swgl, 7,680 bytes of SIMD temporaries in 563 slots, 4,020 of 4,038
slot accesses disp32) and `BaselineCacheIRCompiler::compile` survive,
`PContentChild::OnMessageReceived` is cold and falls off.

**What building it corrected.** Four model errors, each found by
dumping a slot table (`-f`) or the tool's own contradiction counter
(`-m`: a disp32 local inside a frame small enough to reach), and each
worth recording because the first number was wrong by it:

* **`tools/corpus.c` merged abutting functions.** The range merge used
  `<=`, so a function ending exactly where the next begins -- every
  function whose size is a multiple of its alignment -- became one range
  with its neighbour. A 64-byte function reporting slots 312 bytes below
  RBP exposed it. Fixed to strict overlap: libxul has 279,405 functions,
  not 261,817, and `ld.so` and libc's cold fragments (51 and 107) become
  visible instead of being swallowed. The pair and distance tools never
  noticed because they reset at branch targets; a per-function tool
  cannot survive it.
* **The pushed registers eat RBP's window.** The first libc figure was
  83% recoverable; subtracting the push area from the knapsack's
  capacity made it 76%, and 44.7% rather than 58% for libxul.
* **Not every RSP-relative operand is a slot.** Go opens functions with
  `lea r12, [rsp - N]` for its stack-growth check; GCC's stack-clash
  probe loop is `lea r11, [rsp - N] ; sub rsp, 0x1000 ; or [rsp], 0 ;
  cmp rsp, r11 ; jne`, and its unrolled form repeats the `sub`/`or` pair.
  Taken as accesses, the first made 178,000 of Go's disp32 slots read
  as incoming arguments, and the probes sized every large frame at
  exactly 4,096 bytes. A LEA before the frame exists, and a zero store
  to `[rsp]` right after a page-sized `sub`, are now neither.
* **Leaves use the red zone.** A leaf with a frame pointer allocates
  nothing and keeps its locals up to 128 bytes below RSP, so a frame's
  extent is not its allocation. The residue of the contradiction counter
  on libxul is under 0.5% of its disp32 accesses, in dav1d's hand-written
  AVX-512 (which reads its arguments before allocating scratch) and
  shrink-wrapped leaves.

**Next.** The bound weighs hot code uniformly; the cold partition is the
one weight a binary carries, and the Fedora rows show it is worth a
factor of two. The profile join the `--json` mode was built for would
turn the rest into a dynamic count, and `js::Interpret` is the function
to try it on. The control's gcc shape
-- aggregates nearest RBP, spills behind -- is a layout question for
GCC's frame-pointer path specifically, and a two-line reproduction
exists in `framescan`'s calibration. Whether the bound survives a
real reordering is the usual question: a slot table is not a layout,
and the 2.68 MB is what a layout could reach, not what one would.

## Constant census (2026-11-05)

The armlint `-c` port, as `x86lint -c` (it shipped as `-k` because `-c`
was the finding classes, and took armlint's letter the same day when the
flags were aligned: classes moved to armlint's `-a`, scan-all from `-a`
to armlint's `-A`). armlint counts what every constant too wide for one
instruction costs in MOVZ/MOVK chains; x86 has no chains, so the census
counts immediates by encoded width, keys the wide ones (imm32 and imm64)
by value at the operand width, splits them by what carries them (MOV
into a register, MOV or PUSH to memory, an operation consuming the value
in place), and counts the repeats within a function on armlint's terms
for rebuilds. Two measurements the port did not plan for lead the
results.

**Method.** The sweep and evidence labels of `-i` and `-r`. Function
ranges come from `.symtab`, else the exports, and the report says which:
a stripped Fedora library gets exports alone, so its repeat count covers
the exported bodies and the line says how many wide immediates fell in
no function. An immediate a relocation will rewrite is masked out as the
lint scan masks it; without that, a kernel module's `mov r64, imm32`
addresses all read as the value 0 (amt.ko: 875 instructions excluded,
and `LIST_POISON2`, `0xdead000000000122`, is its top imm64). Values are
keyed as the operand holds them -- `mov eax, 0xffffffff` and `mov rax,
-1` are two, `mov rax, -1` and `movabs rax, -1` one -- and PUSH's
operand is 64 bits wide, so `push imm32` keys with the 64-bit values. A
thirteen-instruction fixture pins every count in `driver_test.sh` and
the unit test.

| binary | compiler | immediates, of code bytes | wide (imm32 + imm64) | imm64 (MOVABS) | imm32 that fit an imm8 | a one-byte MOV/TEST form would save | repeats within a function |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Firefox `libxul.so` (local, no PGO) | clang 20 + Rust | 11.11 MB, 8.78% | 1,912,851 sites, 42,667 values, 8.48 MB (6.69%) | 206,123 sites, 9,733 values, 1.65 MB (1.30%) | 1,132,011 of 1,706,728 (66%), all but 576 under MOV | **3.40 MB, 2.68%** | 857,235 in 110,850 of 277,401 functions, 3.71 MB (43.8% of wide bytes) |
| Fedora Firefox 159 `libxul.so` (PGO) | GCC | 8.74 MB, 7.75% | 1,536,567 sites, 37,862 values, 6.53 MB (5.79%) | 96,452 sites, 9,998 values, 772 KB (0.68%) | 917,914 of 1,440,115 (64%) | 2.75 MB, 2.44% | not counted: 2 exported functions |
| Fedora `libLLVM.so.23.1` | clang | 6.51 MB, 8.63% | 1,028,632 sites, 37,364 values, 4.56 MB (6.05%) | 111,492 sites, 9,115 values, 892 KB (1.18%) | 572,645 of 917,140 (62%) | 1.72 MB, 2.28% | 129,134 in 10,479 of 31,317 exported functions, 585 KB; 782,899 sites in no function |
| `/bin/go` 1.26 | Go | 409 KB, 5.30% | 75,369 sites, 3,240 values, 316 KB (4.09%) | 3,613 sites, 1,096 values, 29 KB (0.37%) | 59,866 of 71,756 (83%) | 180 KB, 2.33% | 32,127 in 4,835 of 16,165 functions, 133 KB (42.1%) |
| glibc `libc.so.6` | GCC | 118 KB, 7.75% | 20,522 sites, 1,447 values, 84 KB (5.51%) | 532 sites, 148 values, 4.3 KB (0.28%) | 13,004 of 19,990 (65%) | 39 KB, 2.55% | 8,811 in 1,060 of 3,897 functions, 36 KB (42.6%) |
| `ld.so` | GCC | 14.8 KB, 8.19% | 2,527 sites, 609 values, 10.5 KB (5.83%) | 109 sites, 76 values, 872 B (0.48%) | 1,228 of 2,418 (51%) | 3.7 KB, 2.04% | 1,018 in 109 of 384 functions, 4.2 KB (39.6%) |
| `/bin/bash` (stripped) | GCC | 79 KB, 7.34% | 14,574 sites, 703 values, 59 KB (5.49%) | 177 sites, 73 values, 1.4 KB (0.13%) | 12,040 of 14,397 (84%) | 36 KB, 3.36% | 4,455 in 698 of 1,763 exported functions, 18 KB; 5,863 sites in no function |

**The missing `mov r/m, imm8`.** Every ALU instruction has a byte form
for a small immediate, which is why compilers never emit `add eax,
0x00000001` and the oversized-immediate check finds so little. MOV has
none, for a register or for memory, and neither does TEST above a byte
operand: `mov eax, 1` is five bytes and `mov qword [rsp+0x28], 0`
eight, four of them an immediate whose value fits one. Those sites are
51-84% of every binary's imm32s -- two thirds in the compiled C++ -- and
in every binary all but a few hundred of them are MOV and TEST; the
instructions that had a byte form and did not take it number 0 in five
binaries, 29 in libLLVM and 6 in Go, so the cost is the instruction
set's, not the compiler's. Three bytes each comes to **2.0-3.4% of code
bytes, 3.40 MB of libxul**, the size of the register-numbering cost
(2.2-2.9%) and more uniform across compilers than anything else in this
file. It is also what the top of every value table is made of: libxul's
commonest wide constant is `64-bit 0x0`, 224,602 sites and every one a
`mov qword [mem], 0` (898 KB), then `32-bit 0x1` (197,581, 182,529 into
a register), `32-bit 0x0`, `64-bit 0x1`, `0x4`, `0x8`, `0x2`. The
compiler's one legitimate answer is `xor reg, reg` for zero into a
register, which the "suboptimal MOV zero" check asks for and which is
why `32-bit 0x0` has 12,187 materializations against 101,466 stores;
the store of zero has no spelling that does not cost a register or a
read-modify-write (`and qword [mem], 0` is five bytes and a load-op-
store), and the materialization of 1 has none at all.

**What the small immediates are** (local libxul, an objdump pass whose
memory side matches the census exactly and whose register side is within
1.5% of it):

| value | into a 32-bit register | into a 64-bit register (`mov r64, simm32`) | 32-bit store | 64-bit store |
| --- | --- | --- | --- | --- |
| 0 | 12,187 | 0 | 101,466 | 224,601 |
| 1 | 182,529 | 0 | 15,034 | 49,574 |
| 2 to 127 | 383,894 | 24 | 35,126 | 88,813 |
| -1 | 13,144 | 2,700 | 4,130 | 3,246 |
| -128 to -2 | 3,341 | 465 | 2,040 | 37 |

The commonest register values between 2 and 127 are 4, 8, 2, 16, 3, 5, 24,
6, 50 and 7: sizes, enumerators and counts. The compilers take every
cheaper spelling that exists -- `xor` for the zero into a register (the
12,187 left are sites where the flags must survive), and the byte
register for TEST: libxul tests bit 0 of a byte register about 52,000
times (25,686 `test al, 1`) against three `test r32, 1`, so the 576 wide
TEST sites are masks with the sign bit set, `test eax, 0xfffffff0` and
the like, which no byte operand expresses. `or eax, -1` (three bytes) and
`push 1 ; pop rax` (three) exist but read the old register or touch the
stack, so only `-Os` and `-Oz` take them.

**The imm64 census is the chain census,** and it finds what armlint's
finds on AArch64. libLLVM materializes splitmix64's multiplier
`0xbf58476d1ce4e5b9` -- `DenseMap`'s pointer hash,
`densemap::detail::mix` -- 19,151 times, 153 KB, 1,218 of them in one
function (`SLPVectorizerPass::vectorizeStores`, 12 KB of one constant),
and 6,807 of its sites are repeats within the 655 exported functions
that carry it more than once. libxul's clang build carries SpiderMonkey's
`UndefinedValue` tag `0xfff9800000000000` 15,046 times (120 KB;
`js::Interpret` 55 of them), the shifted tag mask `0xfffe000000000000`
9,532, and two values no table of magic numbers lists: `0x2000100000000`
(13,761) and `0x3001100000000` (10,629) are the header word of an empty
`nsString` and `nsAutoString` -- `mLength = 0`, then `mDataFlags` and
`mClassFlags` -- so 24,390 ten-byte MOVABS, 244 KB, construct empty
strings. `0x8000000000000000` (18,142) is INT64_MIN: dav1d's default
timestamp is one of its C sites, and one Rust function in the `suggest`
crate carries it 207 times ahead of a jump table. `0x7fffffffffffffff`
(10,255) is `isize::MAX`, the bound Rust's allocation paths compare
sizes against. Go's imm64s are 0.37% of its bytes and Go's largest
repeated 64-bit value is ML-DSA's `0x7fe001`, 63 times in `ntt`.

**GCC spells the tag as a chain, where the profile says cold.** Fedora's
GCC build of the same source has no `0xfff9800000000000` in its top
twenty and `32-bit 0x1fff3` 15,209 times instead, all MOV into a
register. 15,178 of those are followed within seven instructions by `shl
r64, 47` into the same register (7,729 adjacent; GCC's scheduler
interleaves the rest with stores and argument setup), building
`UndefinedValue()` in nine bytes against MOVABS's ten; the other 31 pass
the bare tag as a call argument. So x86 does have a chain, and this
census keys it by its parts, under a value nothing in Firefox means.
That is the one piece of armlint's chain tracking an x86 port turns out
to want. A two-line control (gcc 16.2 and clang 23.1, 2026-11-05) gives
the rule: GCC emits the chain only when optimizing for size -- `-Os`, or
a `cold` function at `-O2` -- and MOVABS otherwise; clang emits MOVABS at
both levels. `-Os` also normalizes the split: `NullValue`'s `0x1fff4 <<
47` comes out `mov eax, 0x7ffd ; shl rax, 49`, every trailing zero
shifted out, so a fold has to accept any shift. With PGO the rule is
visible by address, split at the cold partition's end (0x62b4971, the
framescan boundary):

| spelling of `0xfff9800000000000` | hot partition | cold partition |
| --- | --- | --- |
| `movabs r64, imm64` | 2,059 | 554 |
| `mov r32, 0x1fff3` with its `shl 47` within 7 instructions | 1,715 | 13,463 |
| `mov r32, 0x1fff3` with no shift (the tag as an argument) | 17 | 14 |

The leakage across the boundary is GCC deciding per basic block where
the boundary is per partition. The byte rule is exact: `mov r8d, imm32`
carries a REX prefix and is six bytes, so the chain into r8-r15 is ten
bytes and saves nothing, and none of the 7,729 adjacent chains targets
one; of the 554 cold-partition MOVABS, 379 target r8-r15:

| MOVABS of the tag, by destination | rax-rdi, rbp | r8-r15 |
| --- | --- | --- |
| hot partition | 1,851 | 208 |
| cold partition | 175 | 379 |

Which form is cheaper depends on the partition, and GCC's answer is the
right one in each. MOVABS is one uop with no inputs, ready in a cycle on
any ALU port; the chain is two dependent uops, two cycles, one of them on
a shift port. The latency rarely matters -- a constant has no inputs and
the out-of-order engine hoists it -- so the hot price is one uop of issue
and retire bandwidth. The byte does not buy uop-cache room either: by
Agner Fog's measurements a 64-bit immediate costs two entries in Intel's
decoded-uop cache, so both spellings occupy two. The saving is in L1i
and on disk, roughly 15 KB across this libxul against a MOVABS-everywhere
build, small beside the 2.75 MB the missing `mov r/m, imm8` form costs
the same binary. The GCC build's 96,452 imm64s against the clang build's
206,123 are partly this spelling and partly PGO's size-optimized cold
code; the tag's share is apportioned above, the rest is not.

**Repeats are mostly the imm8 cost in another guise.** 40-44% of the
wide-immediate bytes repeat a value within their function in every
binary with full symbols (libxul 43.8%, Go 42.1%, libc 42.6%, `ld.so`
39.6%), against the 28-34% of chain instructions armlint sees rebuilt in
rustc and clang. The count is led by small values with no cheaper
spelling: `32-bit 0x1` 133,465 repeats in libxul, 3,970 of them `mov
eax, 1` in `StaticPrefs::InitAll`; `64-bit 0x0` 137,212, 679 of them
`mov qword [mem], 0` in glean's `fog_labeled_alloc_size`. Keeping zero
in a register turns an eight-byte store into a four-byte one at the cost
of the register, the trade armlint describes, and with sixteen registers
one a compiler is entitled to decline. The imm64 rows are the ones to
read as rebuilds proper: libxul's INT64_MIN 13,558 repeats in 1,946
functions (108 KB), libLLVM's splitmix 6,807 in 655, each a ten-byte
instruction a register copy would make three.

**The Fedora caveat.** `.symtab` stripped leaves the driver two
functions in libxul, so its repeat line is empty; libLLVM's 31,317
exports hold 24% of its wide immediates and bash's 1,763 hold 60%. The
MiniDebugInfo the mining tools read since 2026-11-05 would make every
function available, and the driver does not read it because that is a
dependency (liblzma) rather than a line of code. Left as a decision.

**The chain fold (2026-12-14).** The census now keys `mov r, imm32`
followed by `shl r64, n` by the value the pair builds (modes.md,
"Constant census", has the rule). Fedora has moved to Firefox 162, and
its libxul has no chained `0xfff9800000000000` at all: every chained tag
is a multiple of `1 << 48` (String `0xfffb…`, Object `0xfffe…`, Null
`0xfffa…`, Boolean `0xfff9…`, PrivateGCThing `0xfffc…`), so the
Undefined comparison above has no successor here. That libxul has 68,117
pairs building 1,577 values (31,785 adjacent, 613,053 bytes against
681,170 as MOVABS), against 100,015 MOVABS. Those five tags are 49% of
the pairs, and the empty-`nsString` and `nsAutoString` words
`0x2000100000000` and `0x3001100000000` another 31%. The String tag is
17,674 sites (15,093 pairs), the Object tag 14,898 (11,974), and
`0x2000100000000` 14,563 (11,357). Before the fold the table showed the
pairs' MOVs instead (`32-bit 0xfffb`, 15,215 sites), and the three
values' MOVABS spellings fell below its twentieth row. The rule above
was incomplete: GCC 16.2 also emits the pair at plain `-O2` for some
values (`0xfffb << 48` and `0x22020000000000` in a two-line control,
against MOVABS for `0xffffffff00000000` and `1 << 63`). An objdump scan
of the corpus without the branch-target gate found 98,700 pairs in 877
files, 69% of them in libxul and about 4,300 in each of cc1, cc1plus and
lto1. The gate matters only for clang, whose switch arms each set a
register and meet at one SHL: it takes libLLVM from 212 to 3 and cc1
from 4,308 to 4,289. Clang builds have almost no pairs (13 in the local
libxul and 39 in Chromium, by the same scan). The gate's branch-target
pass makes the census about half again as slow, 27.5 s to 42.4 s on
libxul.

**Next.** The literal-pool counterfactual: libxul's 206,123 MOVABS are
1.65 MB of immediates where a `mov r64, [rip+disp32]` is seven bytes
against ten, 618 KB back for a 78 KB pool of 9,733 values, at a load
each -- the AArch64 shape, and the question is which of those constants
are hot. The profile join again: `js::Interpret` carries the Undefined
tag 55 times and is the one function where a pinned register's cost and
gain are both measurable.

## Inlining census (2026-11-05)

`x86lint -n`: where a binary's direct calls go, and how many go to
functions so small that the call is most of what the caller pays for. The
brainstorm sized it at "direct calls to functions of at most 16 bytes: go
22.6%, libc 2.4%" by symbol size; the census measures bodies, and the
control it was told to have first is below.

**Method.** Every direct near call (`call rel32`) is placed against the
function ranges -- `.symtab`, else the exports -- as landing on a function
start, inside a function, in a linker stub (`.plt` and variants, so an
import reads as an import) or on no sized function; indirect calls are
counted and not placed. An unconditional jump leaving its function for
another's start is a tail call; a jump to a `.cold` fragment is its
function continuing (libc 63, `ld.so` 12). A callee's body is its size
less a leading ENDBR64, a frame-pointer frame (`push rbp ; mov rbp, rsp`
... `pop rbp`, counted whole) and a trailing RET, so a Fedora function's
20-byte symbol is 10 bytes of body and an empty function is 0. A callee
whose last instruction is a jump is a forwarder. Exported callees are the
sized functions of `.dynsym`. A six-function fixture pins every line.

**Control** (gcc 16.2, clang 23.1; four two-instruction callees in `b.c`,
their callers in `a.c`; `one.c` has both in one translation unit with
default visibility):

| build | direct calls | to tiny functions | where the rest went |
| --- | --- | --- | --- |
| two TUs, gcc -O2 | 13 | 12 (92%) | |
| two TUs, gcc -O2 -flto | 1 | 0 | inlined |
| two TUs, gcc -Os | 9 | 6 (67%) | |
| two TUs, clang -O2 | 27 | 26 (96%) | the loop unrolled into more calls |
| two TUs, clang -O2 -flto | 1 | 0 | inlined |
| one TU, gcc -O2 -fPIC -shared | 8 | 0 | 7 through the PLT to its own functions: semantic interposition |
| same, -fno-semantic-interposition | 2 | 0 | inlined |
| same, clang | 2 | 0 | inlined |
| same, gcc, linked -Bsymbolic | 8 | 6 (75%) | direct calls to exported tiny functions |

So the measure reads an LTO switch cleanly, and GCC's interposition cost
lands in the stub count rather than the headline: under `-fPIC` the
library's calls to its own exported functions go through the PLT, where
this census cannot tell them from imports (the follow-up is in "Candidate
lenses").

| binary | compiler | direct calls (indirect) | to a start / to the PLT / to no function | calls to functions of at most 16 body bytes | of the callees | most called |
| --- | --- | --- | --- | --- | --- | --- |
| Firefox `libxul.so` (local, frame pointers, no LTO) | clang 20 + Rust | 1,699,980 (348,297) | 1,255,187 / 441,250 / 3,543 | **103,785 (6.11%)** to 5,106 functions; 10,322 of the calls shrink | 2,325 forwarders (32,551 calls), 5 empty (3,851 calls), 0 exported | `alloc::alloc::handle_alloc_error` 29,633; `MozillaRegisterDebugFD` 3,837 (empty); `OCSPRequest::AddRef` 3,340 |
| Fedora Firefox 159 `libxul.so` | GCC | 1,614,713 (342,153) | 0 / 274,671 / 1,340,042 | not placed: 2 exported functions | | |
| Fedora `libLLVM.so.23.1` | clang | 873,241 (85,324) | 314,000 / 263,367 / 295,874 | 17,438 (2.00%) to 1,230 functions; 3,646 shrink | all exported; 469 forwarders (4,512), 92 empty (1,105) | `reportFatalInternalError` 2,532; `deallocate_buffer` 1,096 + 377 tail; `Instruction::getStableDebugLoc` 999 (4 bytes) |
| `/bin/go` 1.26 | Go | 110,658 (6,488) | 110,658 / 0 / 0 | 24,994 (22.59%) to 84 functions | 17 forwarders carry 24,672 of the calls | `runtime.morestack_noctxt` 11,046; `gcWriteBarrier2` 8,306 |
| glibc `libc.so.6` | GCC | 12,887 (550) | 9,676 / 3,210 / 0 | 1,445 (11.21%) to 81 functions | 60 exported (1,406 calls), 49 forwarders (322) | `__stack_chk_fail` 896; `__dcgettext` 117 |
| `ld.so` | GCC | 1,451 (209) | 1,451 / 0 / 0 | 76 (5.24%) to 9 functions | 4 forwarders (20) | `_dl_write` 47 (a syscall wrapper) |
| `/bin/bash` (stripped, `-rdynamic`) | GCC | 19,445 (167) | 5,974 / 9,956 / 3,515 | 1 | | |

**The tiny callees are mostly there on purpose.** The disassembly sorts
them into three kinds. Forwarders: Go's stack-growth and write-barrier
stubs (`mov r11d, 16 ; jmp gcWriteBarrier`) are 24,672 of Go's 24,994, so
its 22.6% is the runtime's calling convention, not an inliner's miss;
libxul's JSAPI entry points (`JS_DefinePropertyById` jumps to
`DefineDataPropertyById`, `js::ToStringSlow` to `ToStringSlow<CanGC>`) and
`nsArrayBase::Count`, which loads a vtable slot and jumps to it, are 32,551
of its 103,785; LLVM's `deallocate_buffer` is `jmp operator delete@plt`.
Cold shims kept out of line by attribute: Rust's `handle_alloc_error`
(29,633 calls, the most called tiny function in libxul) and
`panic_already_borrowed` (2,000), LLVM's `reportFatalInternalError`
(2,532), glibc's `__stack_chk_fail`, 896 of its 1,445. And the misses
proper, where the whole body fits in the call: `MozillaRegisterDebugFD` is
`push rbp ; mov rbp, rsp ; pop rbp ; ret` -- a debug hook compiled to
nothing -- called 3,837 times and tail-jumped to 156, 19 KB of calls to an
empty function; libLLVM has 92 empty exported functions with 1,105 calls
(`IRBuilderDefaultInserter::~IRBuilderDefaultInserter` 601) and
`Instruction::getStableDebugLoc` is `lea rax, [rdi+0x30] ; ret` called 999
times; `OCSPRequest::AddRef` is the survivor name identical-code folding
gave every out-of-line `AddRef` in libxul, 13 bytes called 3,340 times.
The calls whose callee's body is under the call itself -- the ones
inlining shrinks -- are 10,322 in libxul and 3,646 in libLLVM.

**It is the build, not the compiler.** The control leaves 92-96% of
cross-unit calls to tiny functions in place at `-O2` under both compilers
and none under `-flto`. The local libxul is built without LTO, which its
10,322 shrinking calls and its empty debug hook show; Fedora's libLLVM
exports a four-byte accessor and calls it 999 times. On the size side the
counterfactual says the obvious: replacing every tiny call with its body
adds 467 KB to libxul and 138 KB to Go, because a 9-16 byte body is bigger
than a 5-byte call. The cost of a tiny call is dynamic -- the call/return
pair, the return-predictor entry, arguments marshalled for a function that
reads one field -- and the profile join is what would price it.

**The PLT is a quarter of the calls.** libxul's 441,250 calls into the
PLT are 26% of its direct calls (its allocator lives in `libmozglue`, so
every `malloc` and `free` is one), libLLVM's 263,367 are 30%, bash's 9,956
are 51%. The one-TU `-fPIC` control shows GCC's semantic interposition
putting a library's calls to its own exported functions in the same
bucket; separating self-calls from imports means walking `.rela.plt` to
`.dynsym` as the ENDBR audit does, and is the follow-up most worth having.

**The Fedora caveat, again.** Two exported functions place none of the
Fedora libxul's 1.6 M direct calls; the MiniDebugInfo decision in
"Candidate lenses" is what would change that, and it matters more here
than for `-c`, which lost only the repeat count.

**Calibration.** Go's 22.6% by symbol size was 22.59% by body: the
runtime stubs have no frame and no ENDBR64. libc's 2.4% by symbol size
became 11.2% by body, because Fedora's build spends ENDBR64, a frame and a
RET -- ten bytes -- in every function, and a 16-byte threshold on symbol
size was a 6-byte threshold on work. The measure to trust is the body.

## LLVM missed-optimization census (2026-12-07)

The 431 open llvm-project issues labelled `missed-optimization` and
`backend:X86` on 2026-12-07, read for rewrites a binary can show. Most
are IR-level (a missed fold of a computation) or need the source; the
handful below name a machine-code shape and a condition that can be
checked in it. Each is a candidate in `tools/shapescan.c` (the
"2026-12-07" block), run over the 7,403 Fedora 45 ELF files of the
soundness sweep, 1.14 billion instructions. Liveness at a CALL or RET
there follows the SysV ABI (`abi_reg_live`, `abi_flags_live`: flags dead
at a call, RCX/RSI/RDI/R8-R11 dead at a return), which is looser than the
shipped checks' gates, so a realized count is an upper bound on what a
check would report. Every candidate passed an assembled control with
firing and refused cases, and each was spot-checked in the corpus.

| issue | shape | rewrite | shape | realized (files) | main refusals | status |
| --- | --- | --- | --- | --- | --- | --- |
| [#113965](https://github.com/llvm/llvm-project/issues/113965) | `CMP` feeding `CMOVBE`/`CMOVNBE` | swap the operands (B<->A, AE<->BE, L<->G, GE<->LE) or compare C+1 (BE->B, A->AE), so no reader is a 2-uop CMOVBE/CMOVNBE | 267,127 | **226,526** (3,107) | flags live afterward 17,455; an edge among the readers 16,668; no fewer 2-uop readers 5,001; C+1 needs a wider immediate 832 | **Shipped** as "suboptimal BE/A compare" (2026-12-07), with no target gate: uops.info shows CMOVBE/CMOVA at 2 uops on Intel P-cores and on Zen+, Zen 2 and Zen 5 (1 only on Zen 3/4 and the E-cores), and no core slower on B/AE. The check also counts SETBE/SETA (2 uops on Sandy Bridge through Skylake and Alder Lake-P): 382,003 in 3,343 files. Of all 290,640 CMOVBE/CMOVNBE in the corpus, 78% are realized here |
| [#195589](https://github.com/llvm/llvm-project/issues/195589), [#58636](https://github.com/llvm/llvm-project/issues/58636) | `CMP r, X ; Jcc ; ... ; SUB r, X` (or `ADD r, -X`) on the fall-through | the SUB replaces the CMP, delete the later SUB/ADD | 56,138 | **10,918** (1,350) | r read on the taken path 38,416; an edge at the Jcc or after it 5,821; an ADD's flags read afterward 983 | **Shipped** as "CMP foldable into SUB" (2026-12-07): 6,671 in 1,121 files, the RET counted as a read |
| [#206963](https://github.com/llvm/llvm-project/issues/206963) | VEX instruction with a disp32 that EVEX's disp8*N reaches | the EVEX encoding, 1-2 bytes shorter | 412,192 | **19,919** (36) | no EVEX form 173,645; the function has no EVEX code 140,197; not a multiple of N 47,664; beyond disp8*N 30,485 | **Shipped** as "oversized VEX displacement", only with `-m avx512` (2026-12-07): the flag asserts the target, so the function gate is the caller's. Without the gate it read 160,116, nearly all AVX2 dispatch paths that cannot assume AVX-512; x86lint `-m avx512` reports 182,688 in 144 files (223,989 bytes), all 57,557 distinct encodings confirmed shorter and equal by GNU as |
| [#215488](https://github.com/llvm/llvm-project/issues/215488) | `VZEROUPPER` after `VZEROUPPER`, no call or YMM/ZMM write between | delete the second | 10,376 | 771 (1) | a call between 8,892; a YMM/ZMM write between 546 | **Rejected: one file.** Every site is OpenBLAS's hand-written kernels (`vmovups [rdx+rax*4-0x20], ymm15 ; vzeroupper ; vzeroupper ; ret`) |
| #215488, looser | `VZEROUPPER` in a function that names no YMM/ZMM register | delete it | 67,557 | 7,030 (74) | the function names YMM/ZMM 54,444; no function symbol 6,083 | **Rejected: not provable.** Mapped through MiniDebugInfo, the sites are GCC's `.cold` fragments (rapidfuzz 1,200 of 2,467 and 2,719 of 2,937; libmozinference 65 of 65), whose parent function does use YMM, often a landing pad ahead of `__cxa_free_exception`. OpenBLAS's 726 are in `caxpy_kernel_8` and the like, which use YMM throughout: the file keeps its symbols only in MiniDebugInfo, so shapescan's `.dynsym` function ranges are wrong there. Whether the upper halves are dirty is a property of the caller |
| [#43757](https://github.com/llvm/llvm-project/issues/43757) | `ADD r, -1 ; CMP r, -1 ; JE/JNE` | branch on the ADD's CF, delete the CMP | 439 | 113 (68) | DEC sets no CF 217; an edge at the CMP or Jcc 67 | **Rejected: 113 sites** |

Rates per million instructions in binaries whose compiler is known
(Fedora strips `.comment`, so the census cannot attribute the rest; the
libxul and LLVM attributions are those of "Four-toolchain corpus" above,
the others are the projects' own builds):

| binary | Minsn | CMOVBE/A rewrite | CMP+SUB | EVEX disp8 |
| --- | --- | --- | --- | --- |
| libstdc++ (GCC) | 0.4 | 798 | 60 | 0 |
| libc (GCC) | 0.4 | 289 | 31 | 0 |
| bash (GCC) | 0.4 | 10 | 13 | 0 |
| Fedora libxul (GCC C++, Rust) | 27.1 | 415 | 15 | 17 |
| Mozilla libxul 160 (clang, Rust) | 31.9 | 207 | 9 | **212** |
| Chromium (clang) | 74.5 | 234 | 5 | 6 |
| libLLVM 23 (clang) | 18.8 | 129 | 2 | 8 |
| libclang-cpp 23 (clang) | 10.9 | 53 | 1 | 0 |
| uv (Rust) | 7.7 | 489 | 3 | 0 |
| rg (Rust) | 0.7 | 625 | 16 | 0 |
| go compile (Go) | 3.1 | 89 | 4 | 0 |

* **CMOVBE/CMOVNBE is GCC's habit more than LLVM's.** The sites are
  mostly `min`/`max` (`cmp rbx, r13 ; cmova rbx, r13`), and GCC emits
  them at three to six times clang's rate. The issue is filed against
  LLVM, but a check would mostly report GCC code.
* **CMP then SUB appears under every compiler**, GCC most:
  glibc's `msort` (`cmp r13, 1 ; je ; sub r13, 1`) and
  `__pthread_mutex_cond_lock` are typical. Most shapes are refused
  because the register is still read where the branch goes.
* **EVEX disp8 is LLVM's**, as the issue says: 6,761 of the 19,919 are in
  Mozilla's clang-built libxul, in functions that already run EVEX code
  and where the EVEX-to-VEX compression pass chose the longer VEX form.
  1-2 bytes a site, and a target-gated check (AVX512VL) at best.

## GCC missed-optimization census (2026-12-08)

The companion to the LLVM census above. GCC's Bugzilla had 4,589 open
bugs with the `missed-optimization` keyword on 2026-12-08; 1,154 name an
x86 target or x86 terms (576 `target`, 306 `tree-optimization`, 123
`middle-end`, 118 `rtl-optimization`, the rest elsewhere), and every
summary was read. As with LLVM, most are IR-level, vectorizer cost or
SPEC regressions that a binary cannot show. Many of the rest are shapes
x86lint already reports:

- PR114490 is "redundant TEST after shift".
- PR88271 and PR105328 are "redundant TEST after flags".
- PR82328 and PR96289 are "redundant TEST after SETcc".
- PR96062 and PR96846 are "suboptimal SETcc zero-extension".
- PR110457 is "unneeded MOVSX"; PR120434 is "unneeded MOVSXD".
- PR54174 is "suboptimal lane-0 extract"; PR120728 is "oversized EVEX
  encoding"; PR126000 is "oversized VEX displacement" (LLVM #206963).
- PR85610 is "load foldable into compare"; PR104773 is "CMP foldable into
  SUB"; PR86693 and PR102566 are the CAS fold.
- PR34452 is "suboptimal IMUL constant"; PR80571 is "missing SSE
  dependency break"; PR94860, PR107328 and PR120034 are "missing BZHI".
- PR47253 and PR124383 are "Jcc over a JMP", and the tail-call PRs are
  "CALL then RET", both measured in "Four-toolchain corpus".
- PR101456 is the VZEROUPPER row rejected above.

The remainder name a machine-code shape. Each became a candidate in
`tools/shapescan.c` (the "2026-12-08" block), was checked against an
assembled control with firing and refused cases, and ran over the same
7,403 Fedora 45 files (1.14 billion instructions) with the same SysV
liveness. Two rows carry no PR: they are controls for folds GCC
already does. Each PR's first comment was read to confirm that the
candidate is its shape. PR60778 and PR129053 turned out not to be what
their titles suggested, and those rows were rewritten to match.

| PR | shape | rewrite | shape | realized (files) | clang-built | main refusals |
| --- | --- | --- | --- | --- | --- | --- |
| [124769](https://gcc.gnu.org/PR124769) | VEX `VPERMILPS/PD x, y, imm` | `VSHUFPS/PD x, y, y, imm`, 1 byte shorter | 30,407 | **21,780** (28) | 0 | source xmm8-15 (no two-byte VEX either way) 6,675; memory source 1,952 |
| [40072](https://gcc.gnu.org/PR40072) | `CMOVcc b, a ; MOV a, b`, b dead | `CMOVNcc a, b` | 48,616 | **12,091** (532) | 10,159 | b read afterward 32,108; an edge at the MOV 4,417 |
| [30315](https://gcc.gnu.org/PR30315) | `ADD a, X ; ... ; CMP a, X ; JB` (or `CMP X, a ; JA`) | delete the CMP, branch on the ADD's CF | 61,442 | **9,801** (122) | 9,048 | the reader wants ZF too 42,397; flags live 9,218 |
| [122533](https://gcc.gnu.org/PR122533) | `MOV a, b ; AND a, k/r/[m]`, then a flags reader, a dead | `TEST b, k/r/[m]` | 93,868 | **4,158** (98) | 3,803 | a read afterward 88,896; the TEST would need an imm32 681 |
| [92592](https://gcc.gnu.org/PR92592) | `MOV a, c ; SUB a, X ; ... ; CMP c, X` | delete the CMP | 2,236 | **2,014** (527) | 147 | an edge between 222 |
| [47769](https://gcc.gnu.org/PR47769) | `MOV m, 1 ; SHL m, CL ; OR/XOR/NOT+AND/ANDN x, m` | `BTS/BTC/BTR x, rcx` | 1,433 | **615** (92) | 0 | mask read afterward 523; flags live 151 |
| [78579](https://gcc.gnu.org/PR78579) | `CMP r, r` | constant flags | 456 | 456 (38) | 10 | none |
| [90094](https://gcc.gnu.org/PR90094) | `MOVABS a, INT64_MIN ; CMP b, a ; JZ` | `CMP b, 1 ; JO` | 12,460 | 379 (62) | 138 | reader wants more than ZF 3,924; constant read afterward 3,233; 32-bit (CMP+JO does not fuse on Intel) 2,567 |
| [93990](https://gcc.gnu.org/PR93990) | `SETB r8 ; ... ; ADD r8, -1` rebuilding CF for ADC/SBB | delete the rebuild | 360 | 356 (10) | 178 | an edge between 4 |
| [98737](https://gcc.gnu.org/PR98737) | `MOV a, v ; LOCK XADD [m], a ; ADD a, v` (or `CMP a, -v ; JZ`) | `LOCK ADD [m], v` | 70,525 | 190 (20) | 158 | flags live 49,620; reader wants more than ZF 11,659; old value read 7,301 |
| [117126](https://gcc.gnu.org/PR117126) | `MOVQ x, x` right after a write that zeroed bits 64-127 | delete | 29,654 | 151 (35) | 16 | the previous instruction leaves bits 64-127 29,246 |
| (none) | `shift r, a ; shift r, b`, same kind | one shift by a+b | 84 | 54 (14) | 3 | an edge at the second 29 |
| (none) | `AND count, k ; SHL r, CL` with k covering the count mask | delete the AND | 7,267 | 47 (17) | 1 | the masked count read afterward 6,687 |
| [25671](https://gcc.gnu.org/PR25671) | `MOV m, 1 ; SHL m, CL ; TEST x, m ; JZ` | `BT x, rcx ; JNB` | 2,470 | 35 (19) | 4 | mask read afterward 2,027; flags live 392 |
| [129053](https://gcc.gnu.org/PR129053) | `AND r, k ; ... ; TEST r, j` with k & j = 0 | constant flags | 455 | 30 (18) | 23 | an edge between 425 |
| [107671](https://gcc.gnu.org/PR107671) | `SHR/SAR x, CL ; TEST x, 1 ; JZ`, x dead | `BT x, rcx ; JNB` | 2,001 | 22 (17) | 0 | flags live 1,261; x read afterward 665 |
| [60778](https://gcc.gnu.org/PR60778) | `SHR/SAR r, k ; [... + r*2^k]` | `AND r, -2^k ; [... + r]`, without a base the SIB goes | 537 | 6 (2) | 0 | a base keeps the SIB 232; r read afterward 218 |

"Clang-built" counts the files known to be: Fedora's LLVM and clang
packages, Chromium, and the local Mozilla obj-opt build. Fedora strips
`.comment`, so the rest are presumed GCC's, except Go's and the Rust
binaries. Mozilla's release libxul and freebl are also clang's and sit
in the remainder.

* **VPERMILPS is the one GCC gap that is large, local and free.**
  - *Where:* 21,780 sites, all GCC-built. libfftw3 has 9,071 and
    libfftw3f 8,973, from FFTW's `_mm256_permute_pd` swap of the real and
    imaginary halves (`vpermilpd ymm0, ymm0, 5`). zimg has 1,693 and
    OpenBLAS 1,428. LLVM already makes this rewrite.
  - *Cost:* uops.info shows VSHUFPS/PD costing the same uops as VPERMILPS/PD
    on every core it measures, from Sandy Bridge to Arrow Lake and Zen+ to
    Zen 5, E-cores included. On Ice Lake and later P-cores it has twice the
    throughput (p15 against p5).
  - *Gates:* the rewrite needs no liveness and no target gate. The only
    condition is the register index, which decides whether the two-byte
    VEX applies.
  - **Shipped** as "suboptimal VPERMILPS" (2026-12-08): 25,026 sites in
    29 files. That is more than the 21,780 above, because shapescan's
    walk reached only 1,428 of OpenBLAS's 4,672 sites; an objdump count of
    the C4 E3 encodings confirms the 4,672.
* **SUB then CMP of the same operands is PR92592 exactly, and mostly
  GCC's.** For example libgmp's `mov rax, rdx ; sub rax, r8 ; cmp rdx, r8
  ; cmovg`. The SUB sets exactly the CMP's flags, so there is no flag gate;
  91% of the shapes realize, in 527 files. **Worth a check**: the mirror
  of "CMP foldable into SUB". **Shipped** as "redundant CMP after SUB"
  (2026-12-08): 2,096 in 565 files, 81 of them clang-built. Where "MOV+ADD
  foldable to LEA" takes the same MOV it yields, since the LEA would need
  the CMP back.
* **The three large clang rows are LLVM gaps filed against GCC.**
  - *CMOV then MOV:* 10,159 of 12,091 are in the clang packages, such as
    `cmove eax, ebx ; mov ebx, eax` in libclang-cpp, with eax dead.
    **Shipped** as "CMOV+MOV foldable" (2026-12-08): 8,673 in 393 files,
    7,515 of them clang-built, with a RET keeping the registers live.
  - *ADD then CMP:* 9,048 of 9,801 are Chromium's checked arithmetic
    (`add rax, 2 ; cmp rax, 2 ; jae`).
    **Shipped** as "redundant CMP after ADD" (2026-12-08): 6,436 in 104
    files, Chromium 5,532. Its readers must all test B/AE (A/BE reversed)
    with the flags dead after them.
  - *MOV and AND:* 3,803 of 4,158 are clang's alignment tests (`mov edx,
    ebp ; and edx, 0xf ; jne`).
    **Shipped** as "MOV+AND foldable to TEST" (2026-12-08): 4,522 in 57
    files, 4,235 clang-built. Plain reg_live_after found 45, calling the
    copy live at the Jcc after the AND; the check splits there.
  - All three are sound, local, and save 2-3 bytes and a uop a site.
    **Worth checks**, and GCC's 1,888, 626 and 351 come along.
* **BTS/BTR is Mesa's bit-scan loop.** 615 sites: `mov eax, 1 ; shl eax,
  cl ; not eax ; and r15d, eax` in every Vulkan driver. Small but clean.
  The BT forms the PRs mostly ask about are dead (35 and 22): the mask or
  the shifted value is nearly always reused, or the flags outlive the
  branch. **Shipped** as "missing BTS/BTR/BTC" (2026-12-08): 208 in 51
  files, Mesa 72, with a RET keeping the mask live.
* **The rest are small.**
  - *CMP r, r:* 456 sites, Go's (256) and GHC's (shellcheck, 143), not
    GCC's. Go's `init` functions test `cmp rax, rax ; jne`.
  - *INT64_MIN:* 379 sites, FFmpeg's `AV_NOPTS_VALUE` tests among them.
  - *SETB rebuild:* 356, nearly all NSS freebl's carry chains (160 in each
    build), and those are clang's.
  - *LOCK XADD:* 190 sites, `shared_ptr`'s release, which LLVM does not
    fold either (158 of the 190 are clang-built).
  - *MOVQ self:* 151 sites, such as `movd xmm0, [rdi] ; movq xmm0, xmm0`
    in libvvdec.
  - *Effectively absent:* PR129053 and PR60778 (30 and 6). PR129053's AND
    is hoisted out of the loop in the PR, which a window cannot see.
    PR60778's shift is nearly always followed by an access with a base.

## GCC 17 fixes census (2026-12-08)

Fixed bugs rather than open ones. A fix that landed on GCC's trunk after
GCC 16 branched states a reviewed rewrite whose unrewritten shape should
still be in code built by GCC 16, which is the Fedora 45 corpus. On
2026-12-08 GCC's Bugzilla had 4,803 `missed-optimization` bugs resolved
FIXED, 1,137 of them naming x86, and 46 of those with a GCC 17 milestone.

- 23 are "[17 Regression]": introduced and fixed during GCC 17
  development, so never in GCC 16's output.
- 14 more have no machine-code shape a window can show: vectorizer and
  cost-model changes and SPEC slowdowns (PR58497, PR100173, PR123603,
  PR125660, PR126328), wrong code (PR91861), internals
  (PR125100), interrupt-handler spills (PR124798), atomics routed through
  libatomic (PR94649, PR104688), memset and memmove expansion (PR125865,
  PR125968), `<=>` on `__int128` (PR128327) and a select canonicalization
  (PR112900).
- PR31889 merges duplicate return paths, which GCC duplicates on purpose at
  -O2; it is a size question only. PR93006 (`dec ; cmp -1 ; je`) is LLVM
  #43757's shape, rejected above at 113 sites. PR126231 adds zero-extend
  patterns for AVX-512 conversions, which "redundant zero-extension"
  already reports.

The other six became candidates in `tools/shapescan.c` (the
"2026-12-08: ... fixed for GCC 17" block, run with `-c GCC17`), each
checked against an assembled control with firing and refused cases, and
swept over the same 7,403 files (1.14 billion instructions, six minutes).

| PR | shape | rewrite | shape | realized (files) | clang-built | main refusals |
| --- | --- | --- | --- | --- | --- | --- |
| [99668](https://gcc.gnu.org/PR99668) | a load that overlaps a store made through the same base in the last ten instructions but is not inside the youngest store it overlaps | rebuild the value in registers | 269,512 | **72,627** (1,026) | 41,389 | part of the load stored before the window 103,973; an immediate store feeds it 92,912 |
| [128662](https://gcc.gnu.org/PR128662) | `BSR`/`BSF` whose destination its predecessor did not write | `XOR dst, dst` first | 33,894 | 1,371 (65) | 130 | nothing shows the zero case replaced 28,293; an edge at the scan 3,967 |
| [127883](https://gcc.gnu.org/PR127883) | `SHR r64, k ; MOVZX r32, r8/r16` (or `AND r, 2^(32-k)-1`) with k + 8 or 16 = 32 | `SHR r32, k` | 1,247 | **1,171** (159) | 11 | flags live 76 |
| [125636](https://gcc.gnu.org/PR125636) | `MOVZX`/`MOVSX r16, r/m8` | the r32 form | 6,791 | 945 (216) | 0 | bits 16-63 read afterward 5,803; reach a RET in RAX/RDX 43 |
| [98962](https://gcc.gnu.org/PR98962) | `MOVD r, xmm ; AND/OR/XOR/BTC imm ; MOVD xmm, r` | `ANDPS`/`XORPS` with a constant | 424 | 45 (16) | 0 | the GPR read afterward 368 |
| [125221](https://gcc.gnu.org/PR125221) | a write zeroing bits 63:32, then `POPCNT r64` of it | `POPCNT r32` | 22 | 16 (2) | 0 | R8-R15 keep the REX 6 |

* **Store-forwarding stalls are the find, and mostly LLVM's.** The
  realized sites are loads every byte of which a register store in the
  window supplied, so they can be rebuilt in registers; 57% are in the
  clang packages (libLLVM and libclang-cpp about 3,500 each per version,
  Chromium 3,975). Typical: libLLVM passes a 16-byte struct by value with
  `mov [rsp+0x3d0], r12 ; movq [rsp+0x3d8], xmm0 ; movdqu xmm0,
  [rsp+0x3d0]`, and hashes a packed struct with an 8-byte load across a
  4-byte and an 8-byte store. GCC has it too: glibc builds a `__float128`
  from two GPRs (`mov [rbp-0x20], rdx ; mov [rbp-0x18], r11 ; movdqa xmm5,
  [rbp-0x20]`) and Fedora's libxul copies a pair through the stack. GCC
  17's fix covers only the complex-to-vector case. The whole shape is a
  hazard a check can state soundly (the load waits for the stores to
  retire on every core), so it fits the advisory class; the register
  rewrite differs by width and is the hard part. **Worth a check.**
  **Shipped** as "store-forwarding stall" in the advisory class
  (2026-12-08): 143,186 in 1,477 files, 55% clang-built, once data decoded
  as code was kept out (pure stores only, reached code only). Measured on
  this Zen 5: 8-9 TSC ticks a stall against under 1 for a forwarded load.
* **SHR then extend is GCC 16 code exactly as the PR describes.** PyPy's
  JIT support has 209 (`shr rax, 21 ; and eax, 0x7ff`), Mesa 90 in
  libgallium, capstone 65, Go 42. Local, flag-gated, 3-4 bytes and a uop
  a site. **Worth a check.** **Shipped** as "SHR+zero-extension foldable"
  (2026-12-08): 931 in 142 files, PyPy 209; any Jcc keeps the flags live.
* **MOVZX/MOVSX r16** realizes 945 in 216 files (libxul 68, FFmpeg 55,
  Qt 44), a byte and a partial-register merge each. It needs bits 16-63
  dead rather than the register, the walk "merging narrow move" already
  makes for an 8- or 16-bit MOV, so it would extend that check. **Shipped**
  as "MOVZX/MOVSX to 16-bit register" (2026-12-08), a separate check
  with that walk: 1,395 in 215 files, all `MOVSX` (GCC emits no 16-bit
  `MOVZX`), LibreOffice's `char16_t` widening the largest.
* **BSR/BSF** is provable only where the zero case is visibly replaced:
  Mesa's `ffs` (`bsf ecx, r12d ; cmove ecx, edi`), 1,371 sites. The other
  28,293 rely on C leaving a zero source undefined, which GCC knows and a
  binary does not. It would extend "missing POPCNT dependency break",
  which leaves BSF/BSR alone for exactly this reason. **Shipped** as
  "missing BSF/BSR dependency break" (2026-12-08), a separate check since
  the dependency is real on every core: 4,060 in 108 files with up to
  three instructions before the CMOVZ or branch, Go's `TrailingZeros64`
  2,040 and Mesa 1,599.
* **POPCNT narrowing and float bit operations are absent** (16 and 45).

## LLVM fixes census (2026-12-09)

The GCC 17 census's twin for the clang-built quarter of the corpus. Fedora
45 builds LLVM, Chromium and the rest with its clang 23.1.6, and LLVM 23
branched on 2026-07-14. Since then 56 GitHub issues labelled
`backend:X86` and `missed-optimization` were closed as completed (190 in
all). Most are vector, AVX-512, APX, f16/bf16 or vectorizer work no scalar
window sees; NEG into ADD/SUB (#37287) already ships, and the XMM/GPR
round trip (#6509) is GCC PR98962's shape, measured absent above. Four
shapes were sized with a streaming objdump scan of the 68 clang-built
files against libxul, libgallium and glibc:

| issue | shape | clang-built | GCC (3 files) |
| --- | --- | --- | --- |
| [#120389](https://github.com/llvm/llvm-project/issues/120389) | `AND r8, imm ; MOVZX r32, r8` | 2,621 | 151 |
| [#228060](https://github.com/llvm/llvm-project/issues/228060) | `XOR z, z ; CMP x, q ; CMOVAE z, q ; SUB x, z` | 240 | 230 |
| [#244943](https://github.com/llvm/llvm-project/issues/244943) | `PCMPEQD a, a ; PXOR a, x ; PAND a, y` | 2 | 0 |
| [#245559](https://github.com/llvm/llvm-project/issues/245559) | `ADD r, s ; ADD r, imm` (a split LEA) | 94,529 | 4,995 |

* **AND+MOVZX** shipped as "AND+MOVZX foldable" (2026-12-09): 6,749 in
  107 files through the gates, nearly all LLVM-compiled.
* **The conditional subtract** is as common in GCC's code and saves an
  instruction at best.
* **The split LEA** costs only when the register operand arrives late,
  which no window can establish; at most an advisory, and 94,529 is the
  shape, not the cost.

The issues were followed by LLVM's own test diffs (2026-12-13): the
FileCheck lines of `llvm/test/CodeGen/X86/` changed by the 1,086 commits
since the branch, 14,110 changed blocks, of which 68 commits made 64-bit
scalar code shorter. Most of those are register allocation, scheduling or
constant folding, which leave no local shape. 07118f5e45dd is #120389
again, and the redundant TEST after a shift, the load into a compare and
the copy eliminations already ship. Shapes sized on the 68 clang-built
files against libxul, libgallium and glibc:

| shape | clang-built | GCC (3 files) | verdict |
| --- | --- | --- | --- |
| `Jcc ; Jcc`, one condition (b11881e5daa2) | 694 | 4 | shipped as "repeated conditional branch" |
| `CMP/TEST ; Jcc` repeated | 4,032 | 220 | not dead: every one of libclang's 201 second copies is a branch target |
| `SETB/SETAE` into ADD/SUB, an ADC/SBB | 130 | 8 | shipped as "SETcc+ADD foldable to ADC/SBB" |
| `MOV ; SHL ; SUB` as `NEG ; LEA` (54702ff00a04) | 0 | 51 | absent from clang's code |
| shift pairs, `SETO ; NEG` as SBB | at most 3 | at most 2 | absent |

The corpus sweep of "repeated conditional branch" found GCC's own form in
libselinux and openconnect: switch lowering guards a jump table with range
tests that reassoc merges into the table's bounds check, so GCC 16 emits
`cmp ; ja ; ja`. Filed as [PR129529](https://gcc.gnu.org/PR129529)
(2026-12-14). Trunk lost the adjacent pair when c9609467230 (PR128102)
moved switch lowering after reassoc, but still tests the range twice in
four compares, which no x86lint window can see.

The rest of the 68 commits were sized over the whole corpus (2026-12-14).
LZCNT/TZCNT followed by `cmp src, 1` before a CF reader (b1a6a90dff53) is
absent: 20 pairs, none read only CF. SETcc added into a register
(abef48f7c85b) shipped in its CF-direct form as "SETcc+ADD foldable to
ADC/SBB": 421 in 26 files through the gates, of 1,008 adjacent SETB/SETAE
shapes, mostly Go's fips140 field arithmetic, Botan 3 and Chromium's
llvm-libc math. The SETA/SETBE forms (about 2,900, plus 2,262 where the
SETcc's register is the destination) need the compare swapped, unsound
after an FP compare, for one instruction at best. Not built. The rest of
the 68 leave no local shape, so the test diffs since the branch are spent.

## Immediate narrowing and known bits (2026-12-23)

The question was whether a known-bits analysis would find immediates that
fit a narrower form. For `TEST` it would not: narrowing a `TEST` turns on
its mask alone, and the one thing known zeros add -- dropping mask bits the
operand cannot have set -- found nothing. For `AND` it would, and that half
shipped as "oversized AND mask". The memory `TEST`, which needs no known
bits, shipped as "oversized TEST memory immediate".

Sized twice in `tools/shapescan`. First with `-c imm` on what one arm64
Mac held: clang builds of V8's d8 and SpiderMonkey's shell (Mach-O text,
scanned whole), Go 1.27's `compile` and `go`, an Ubuntu image's GCC libjvm,
libcrypto, libstdc++, libc, bash and perl with its Rust coreutils and Go
pebble, and V8's JIT output over JetStream 3 (30,612 code objects, 15.3M
instructions). Those are the clang, GCC, Rust, Go and V8 JIT columns, and
the eight Ubuntu binaries behind the GCC one turned out to understate both
shipped checks by a wide margin.

Then the two shipped checks on a Fedora 45 x86-64 sample, the Fedora
column: `dnf download --resolve` in a `fedora:45` container of firefox,
thunderbird, chromium, libreoffice, qt6-qtwebengine, webkitgtk6.0, gcc,
clang, llvm-libs, golang, rust, cargo, java-25-openjdk-headless, nodejs,
python3, perl, ruby, glibc, openssl, systemd, kernel-core, gtk4, mesa,
ffmpeg-free, gimp, inkscape, blender, krita, emacs, vim, git, coreutils,
uutils-coreutils, bash, binutils, gdb, valgrind, qemu, sqlite,
postgresql-server, mariadb-server, gnome-shell, mutter, kf6-kio and
plasma-workspace, 1,470 packages with what they pull in, 7,778 x86-64 ELF
files. It is not the 7,403-file corpus other sections quote, whose package
list is not recorded, but it is the same release and about the same size.
The Fedora counts are the driver's default scan, 708M instructions in
sized functions; the Verdict column's sites and refusals are shapescan's
(`-c oversized`) over the same files and the same instructions. They were
first taken from a shapescan that read MiniDebugInfo without `.dynsym`,
and so skipped every exported function of a stripped library, while
counting each masked byte as an instruction, which hid it behind a total
of 991M; with both fixed its `AND` count is the driver's in all 148
files, and the figures here are from that run.
Most of these files carry no compiler string, so the column is not split
by compiler. The two open or closed rows were not rerun there.

| Shape | Rewrite | clang | GCC | Rust | Go | V8 JIT | Fedora | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ~~known-zero producer; `AND r, imm16/32`~~ | ~~the imm8 the don't-care bits allow~~ | 789 | 21 | 0 | 22 | 136 | 1,773 | **Done: "oversized AND mask".** All of clang's are d8's, 745 of them `MOVZX r32, word [m]; AND r32, 0xFFFE` or `0xFFC0`. Fedora: 148 files, Chromium 751, libgallium 113, libnettle 64; 153,993 producer-and-`AND` pairs, 151,634 with no imm8 the don't-care bits allow |
| known-zero producer; `TEST r, imm16/32` | `TEST r8, imm8` of the mask bits left | 0 | 0 | 0 | 0 | 0 | -- | **Closed.** 671 producer-and-`TEST` pairs outside the JIT, and in 663 no mask bit is known zero; compilers shrink a `TEST`'s mask themselves. The JIT's 6,054 leave a mask wider than a byte |
| ~~`TEST m, imm16/32`, mask within one byte~~ | ~~`TEST byte [m+k], imm8`~~ | 173 | 6 | 1 | 0 | 89 | 1,242 | **Done: "oversized TEST memory immediate".** Not one compiler's habit, as the first sample suggested: perl's `re.so` has 195 on frame slots and libX11 87 advisory. In the first sample, 628 sites in d8 and the shell, 375 with a mask spanning bytes and 80 with PF or SF live; a rewrite on the 58 frame slots where RBP's role is known (85 by address alone), advisory on the rest, the JIT's among them: 83 of those are `TEST dword [m], 0x1000000`. Fedora: 51 files, Chromium 278, `re.so` 195, the two libxul 243; with the advisory sites 26,387 in 117 files, 16,501 of them QtWebEngine's, out of 51,756 sites, 22,521 with a mask spanning bytes and 2,294 with PF or SF live |
| `TEST r, imm16/32`, low-byte mask with bit 7 | `TEST r8, imm8`, SF dead | 0 | 1 | 0 | 37 | 0 | -- | Open, a Go habit, and small: `TEST DX, 0x80` also carries a length-changing prefix. 12 more have SF live |

## Candidate lenses (2026-11-05)

The whole-binary analyses proposed on 2026-11-05 in the spirit of `-r`,
with the sizing each got from an objdump pass. The sizings are upper
bounds from one binary each; recalibrate on the corpus before quoting one
in a section above. Built so far: `tools/framescan` ("Frame layout"),
`-c` ("Constant census") and `-n` ("Inlining census"), each in its own
section, and `-o` (described in modes.md); the rest are recorded here so they are not re-proposed and so
the next one can be picked by size.

| analysis | what it measures | sizing so far | status |
| --- | --- | --- | --- |
| Hot/cold partition as an axis | Every count split by the PGO partition, read from each FDE's initial CFA in `.eh_frame` (a fragment whose first CFA row is not `rsp+8` starts inside its parent's frame). Also the natural weighting for `framescan`. | Fedora libxul: the frame-layout bound fell from 34.2% to 17.9% when weighted by hand; the GCC chain tables in "Constant census" show a per-partition compiler policy the census could only see by address | **Done for `-p` 2026-11-28**: fragments by `.cold` name or entry CFA (`parse_eh_frame_fragments`; 29,021 of libxul's 34,247 stripped) are set apart from the functions and their fingerprint tallied alone. Still open: the split in the `-i`/`-r`/`-c`/`-n` censuses and `framescan` |
| `mov`+`shl` chain fold in `-c` | Key `mov r32, imm32 ; shl r64, n` (same register, within the basic block, up to seven instructions apart, any `n`: 47 for the Undefined tag, 49 for Null) by the value it builds, a nine-byte imm64 site | Fedora libxul: 15,178 pairs; the Undefined count would read 17,791 beside the clang build's 15,046 instead of nothing | Done 2026-12-14: `consts_chain` keys the pair by the value it builds, refusing a branch target between (clang's switch joins); Firefox 162's libxul has 68,117 pairs building 1,577 values, the String tag `0xfffb000000000000` now 17,674 sites. See "Constant census" |
| Literal-pool counterfactual | What a 7-byte RIP-relative load would save against the 10-byte MOVABS, per value, at a load each | libxul: 618 KB back for a 78 KB pool of 9,733 values | Needs the profile to say which constants are hot; `tools/` work, since it wants MiniDebugInfo |
| MiniDebugInfo in the driver | Function tables for stripped Fedora binaries, so `-c` repeats, `-n` placement and `-f` work there | Fedora libxul: 2 exported functions; `-n` placed none of its 1.6 M calls | Done 2026-11-28: the driver links liblzma, and the MiniDebugInfo `.symtab` with `.dynsym` stands in for `.symtab`; `-n` now places 1,342,707 |
| ~~Profile join~~ | Weight `--json` findings by `perf script` samples | `js::Interpret` is the test function: 2,492 of 2,562 slot accesses disp32, 55 Undefined tags, and the one place a pinned register's cost and gain are both measurable | **Done.** `tools/jitperf.py` did this for JIT objects and, since 2026-12, for any ELF file the profile names, joined by file offset ([#18](https://github.com/gaul/x86lint/issues/18)). The `js::Interpret` measurement itself has not been run |
| `-p` rows | Function alignment, loop alignment against the 1-in-16 chance baseline, interposable GOT/PLT self-references, ICF duplicates, hardening flags | Loop alignment: GCC 24-28% vs clang 7.3%; function alignment 16 everywhere, Go 32; the self-references and ICF duplicates are measured in "Four-toolchain corpus" | **Done 2026-11-28**: alignment, self-calls (calls only, not GOT data loads), FORTIFY, ENDBR64, zeroed registers and stack-clash rows. ICF duplicates are still open. Trap: `ret; int3` is Go's and LLD's padding fill (go 2,444, libLLVM 36,908), not `-mharden-sls`; gate any SLS row on sized symbols |
| Inlining census | Direct calls to functions of at most 16 body bytes, and why they survived | Go 22.6%, libc 2.4% by symbol size before the census; see "Inlining census" for the measured version | **Done** as `x86lint -n` |
| `jmp` to a `ret` | A tail jump that lands on a bare `ret`, where a `ret` would do | libLLVM 3,950, Go 342, GCC 0 | Small and clang-only; probably not worth a check |
| GCC frame-pointer layout | Whether aggregates nearest RBP (spills behind) is GCC's frame-pointer path specifically | Two-line reproduction in `framescan`'s calibration | Open question from "Frame layout" |
| PLT self-calls | Of the calls into the PLT, those whose entry resolves to a function this object defines: GCC's semantic-interposition cost, which the inlining controls show hides in that bucket rather than as direct calls | one-TU `-fPIC` control: 7 of 8 calls; libzstd 651 of 651, libstdc++ 14,651 of 14,667, libLLVM 0 of 325,713 | **Done 2026-11-28** as a `-p` row over the call resolver, PLT and GOT alike; data references through the GOT are not counted |
| Offset census | Memory operands' field displacements: bytes spent on disp32 beyond -128..127, keyed by value, and what a compiler could recover by holding `p + B` in the base register (one LEA) so that offsets B-128..B+127 take a disp8 | Fedora libxul (Firefox 162): 704,764 sites, 2.11 MB (1.83%); 11,301 values, the top 100 carry 66%; bias bounds 521 KB (extended block, 79,674 LEAs) and 159 KB (basic block, sound but for jump tables, 32,426 LEAs) | **Done 2026-12-18** as `x86lint -o`. Prompted by bug 2106219 (ICScript warm-up fields moved below offset 128, Baseline code -1.3%): the value ranking is the row that finds such layouts, and in AOT code it is mostly offsets just past 127 shared by unrelated types. Lead: `0x5f0`, 9,057 sites at the end of libxul's `.text`, likely an RLBox wasm2c instance's stack-pointer global, unconfirmed. Not yet run on the JIT corpora |

## Investigated and closed (2026-08 sweep)

Candidates measured and set aside, recorded so they are not
re-investigated. Most are rejected outright; one is sound and
merely blocked on a knob the tool does not have. The first two are the
sharper warnings: one looked like a 20x coverage gap until the sites
were dumped, and the other looked like the largest dead-code population
in the corpus until it was traced to a build flag.

| Pattern | Rewrite | Measured |
| --- | --- | --- |
| `MOV r, imm` + `CMP`/ALU reading it, beyond what "MOV constant foldable" reports | fold the constant into the consumer's immediate | **Closed.** pairscan shows ~7,000 `mov rcx, imm ; cmp rax, rcx` pairs in libxul against 365 findings, which reads as a 20x hole. Dumping the sites closes it: the constants are genuinely 64-bit (`0x7fffffffe`, `0x1fffffffffffe`, `0xfff9800000000000`) and not imm32-encodable, which is *why* the compiler materialized them. The check is right and the gap is not a gap -- the shape count was measuring the population of an encoding condition it had not applied |
| dead `MOV RBP, RSP` | delete | **Rejected. 34,930 sites in libxul, ~0 in the other five** (libc 1, libcrypto 17, go 10). Provable by register liveness -- `PUSH RBP` ; `MOV RBP, RSP` ; ... ; `POP RBP` in empty and leaf functions, 2,901 of them with the kill literally adjacent -- and unsound anyway: the write is what an asynchronous unwinder's RBP frame chain reads, and deleting it contradicts the CFI. It is also an artifact of one binary's `-fno-omit-frame-pointer`, not a compiler behaviour. The largest-looking dead-code row in the corpus is not a finding |
| `ADD r, imm` + `ADD r, imm` chain (armlint ships this as `check_add_sub_imm_chain`) | one `ADD` | **0 real.** 16,002 pairscan hits, every dumped one on *different* registers (`add r10, 0x4 ; add r9, 0x3`) -- interleaved JIT-style sequences, which the shape key cannot separate from a chain because it collapses register identity. The coupled spelling (`dep,fdead`) is empty |
| `LEA` + `CMOVcc` reading its result | fold the address into the CMOV's memory operand | **Unsound**, 10,679 sites. `CMOVcc r, m` loads unconditionally regardless of the condition; the LEA does not load at all. Any site where the address is only conditionally valid would fault |
| sole-use load + shift reading it | fold into the shift | **Not encodable**, 19,729 sites. A shift takes a memory operand only as its destination, and these consume the loaded value as the shifted operand with a register destination |
| redundant reload of one address (`reload\|same`, `reload\|copy`) | reuse the first value | **7,237** across the 2026-08 corpus (libc 196/Minsn, bash 205, libxul 228, go 108), about 7,700 with the Rust sweep. **Dissected 2026-09 and filed as [#29](https://github.com/gaul/x86lint/issues/29).** The heap, global and TLS sites are atomics, `volatile` signal flags and wasm2c sandbox memory: a plain load that survives -O2 CSE with no store between is one the source forbade merging, so for those addresses the shape selects for the unsound case. The stack sites are spill reloads -- **2,666** in libxul, 365 in uutils, 65 in libc, 2 in go -- and sound as thread-private memory, about 2,900 of them within the check window. `tools/shapescan` now carries the candidate with the gates a check would apply -- an 8-instruction window, no store, call or branch between, the base unwritten, and the first value still in its register for the copy rewrite -- and reports **538** realized of a 15,358 shape corpus-wide (libxul 418 of 14,669). That is well under defuse's 2,666 for libxul alone, and the gap is the window and the branch rule rather than a disagreement: defuse resets at branch targets where this refuses any control transfer outright. Blocked on the tool's standard that no finding changes the set of memory accesses; see the note below. **Unblocked 2026-11-10** by matching riscvlint: findings may now delete or replace an access to a frame slot, and no other (design.md, "Memory accesses: frame slots only"). The copy half ships as "redundant reload", through the conditional-branch fall-throughs the shapescan gate refused: libc 57, libcrypto 34, bash 16, go 5, ld.so 3 |
| ~~`MOV r, imm` + `TZCNT`/`LZCNT` (the defensive default)~~ | ~~delete the `MOV`~~ | **Done, 2026-09-15: "redundant bit-scan default".** The knob it was blocked on is the `-t` axis, and the check reports its 305 libxul sites under `-t skylake` and later and under `-t zen`, none under the conservative default. Building it surfaced the other half of the same fact: the shipped dependency-break check covers `POPCNT`, `LZCNT` and `TZCNT` in one predicate, but the bit-scan erratum ends at Broadwell where POPCNT's runs to Cascade Lake, so on Skylake that check would have advised inserting an XOR in front of a TZCNT this one calls dead. Its bit-scan arm is now gated on the same bit, and the two are complementary halves rather than rival findings |
| ~~one-operand `MUL` whose low half is dead~~ | ~~`MULX`~~ | **Done: "missing MULX" (`-m bmi2`).** The row said 415 sites; the operand condition takes it to **101**, and the check reports **94**, all in libxul. See the note below -- this is the second estimate in this file to land, and for the same reason as the first |
| `XOR r32, r32` + `XOR r32, r32` | -- | **28,516 sites and nothing to fix.** The most frequent flag-coupled pair in the corpus after the compare/branch families, and it is two independent zeroing idioms; the `fdead` tag says only that the first's flag write is dead, which is true of every zeroing idiom |
| `PUSH r` + `POP r` of one register (an [#24](https://github.com/gaul/x86lint/issues/24) candidate) | delete the pair | **Rejected: the shape is a stack-clash probe.** 0 sites in compiled code across eight binaries (libxul, geckodriver, uutils, go, bash, libc, libcrypto) except **89** in libstdc++, every one GCC's `-fstack-clash-protection` probe in a function whose only frame activity is a call to a `noreturn` function -- `endbr64 ; push rax ; pop rax ; mov edi, 8 ; sub rsp, 8 ; call g`, reproduced with gcc 16 at `-O2 -fstack-clash-protection` and gone under `-fno-stack-clash-protection`. The push touches the page below the return address so a guard page faults before the callee runs; deleting the pair removes the protection. The shape selects for the intentional case, as the reload row's heap half does |
| adjacent `ADD`/`SUB rsp, imm` pairs (an [#24](https://github.com/gaul/x86lint/issues/24) candidate) | one adjustment | **Rejected: 3 real sites.** 38 adjacent pairs across the same eight binaries: **29** have a direct branch onto the second, a join point the incoming-edge gate refuses anyway; **6** are crti/crtn's empty `.fini` (`sub rsp, 8 ; add rsp, 8` with nothing between); and 3 are LLVM's post-call argument-area pop ahead of the epilogue's own adjustment, in Rust `Debug::fmt` (geckodriver 2, libxul 1) |
| armlint's immediate-misfit audit (`-a imm`), the implied-zero / flag-reorder idea from Mozilla [D325572](https://phabricator.services.mozilla.com/D325572) | renumber a constant or a flag bit so it materializes in a cheaper/shorter form | **Rejected: no x86 analog, measured across four corpora.** The audit's premise is AArch64's restrictive immediate encoding; x86's imm32 on every ALU/CMP/TEST/logical op absorbs it. See the note below |
| a call-clobbered register (RCX, RSI, RDI, R8-R11) read after a call out of the section, before anything writes it (a correctness-class candidate, 2026-12-07) | none: a review item | **Rejected: 0 real sites in 20.6M calls.** 7,403 Fedora ELF files, 12.6M calls with a walkable fall-through, 1,384 hits in 224 files, every one explained. **721** sit behind a call that does not return (`__stack_chk_fail` 438, `abort` 103, `__glibcxx_assert_fail` 90, throws, `V8_Fatal`, `Perl_croak`): the next instruction is a switch case or a landing pad entered some other way, and nothing in the binary says a callee is `noreturn`, so no gate short of a name list removes them. **256** are `BSR`/`BSF`, whose destination XED marks as conditionally written. **285** are GCC copying an indeterminate value -- `mov [rbp-0x130], rsi` after `QtPrivate::equalStrings` in an inlined `QHash` lookup, 233 of them from that one header -- which reads garbage and means nothing. **108** are `CPUID` with no subleaf set, and Valgrind's `rol rdi, 3` preamble. The last 14 are more `noreturn` callees (`std::__throw_bad_function_call`, `error`) and the `xchg rsi, rbx` that saves RBX around `CPUID`. A compiler does not make this mistake and the hand-written code in the corpus does not either |

**MULX: the operand condition the shape count missed.** One-operand
`MUL` is pinned to fixed registers -- RAX times its operand, product to
RDX:RAX -- so a widening multiply wanting only the high half spends a
second instruction moving it out. MULX is not pinned: one multiplicand
implicitly from RDX, the other from any r/m, both halves named, no flags
written. `mul rdx ; mov rax, rdx` is `mulx rax, rdx, rax`.

The row originally read "415 `dep,waw` sites", and that number was the
shape's, not the rewrite's. **MULX's implicit multiplicand is RDX where
MUL's is RAX**, so the fold needs RDX to hold a multiplicand already --
the instruction must literally be `mul rdx`. Splitting the corpus by
that one condition:

```
mul rdx        182   MULX-eligible; 101 with the `mov rax, rdx` consumer
mul r64        246   needs a `mov rdx, ...` in front: back to two instructions
mul rcx        110   same
memory operand  33   same
32-bit forms    47   same
```

The check reports **94 of that 101**, across 80 libxul functions and
zero everywhere else -- a 93% survival rate against the 1-10% every
population in this file's earlier rows managed. The difference is not
the tools. It is that this estimate applied the encodability condition
before counting, exactly as the RIP-relative arm's did, and those two
are the only estimates here that landed.

Almost every site is the magic-number division idiom, `movabs rdx,
0x20c49ba5e353f7cf ; mul rdx ; mov rax, rdx ; shr rax, 4` -- Firefox
dividing by 1000 and 1000000 for time conversion, 94 times.

Two conditions beyond the operand one: RDX must be dead after the pair,
since MULX has no discard encoding for the low half and RDX is the only
home available without register allocation; and every arithmetic flag
must be dead, since MUL defines CF and OF and MULX writes nothing. IMUL
never qualifies -- MULX is unsigned-only, which is what excludes the 517
one-operand `IMUL` sites in the same shape, including the signed magic
divisions sitting beside these in libxul.

What the check leaves on the table: the MUL is often preceded by a
`mov rax, src` that exists only because MUL demands its multiplicand in
RAX, and MULX would take that operand from any r/m -- three instructions
to one. Only **2 of the 94** have that shape adjacent (the rest reach
RAX through a shift), so anchoring on the MUL and noting the bonus in
the check's documentation was the right trade rather than a backward
window.

**The bit-scan defensive default: right answer, wrong core.** A compiler
writing `mov r8d, 0x40 ; tzcnt r8, rsi` is providing the zero-source
answer, an idiom that exists because `BSF`/`BSR` leave their destination
*undefined* when the source is zero (real silicon preserves it, which is
what the sequence relies on). `TZCNT`/`LZCNT` have no such hole: they
are defined to return the operand size and they write the destination
unconditionally, so for those spellings the `MOV` is dead outright.

The family splits **BSR 1,067, TZCNT 305, BSF 3** across 1,375 pairscan
sites, so counting the shape unsplit overstates the candidate by 4.5x.
The discriminator is mechanical, and the constant itself carries it:

```
mov  r8d, 0x40      0x40 == 64 == the operand size TZCNT already returns.  Dead.
tzcnt r8, rsi

mov  ecx, 0x7f      0x7f is a sentinel, not an answer.
bsr  rcx, rdx
xor  ecx, 0x3f      127^63 = 64 for the zero case; index^63 = 63-index otherwise.
```

Every dumped TZCNT site in libxul -- **108 of 108**, 81 at 64 and 27 at
32 -- has the constant exactly equal to the operand size, with no
exceptions. So the check would be easy to write and easy to gate.

**What blocks it is that the same `MOV` is the false-dependency break.**
`TZCNT` and `LZCNT` treat their destination as a phantom input through
Broadwell, the same erratum class as `POPCNT`, and a `mov r32, imm32` is
a full write with no input, so it cuts the chain. The shipped
"missing POPCNT dependency break" check says exactly this: it declines
to flag a site "when the preceding instruction already redefined the
register -- the mitigation gcc and clang emit", and it names LZCNT and
TZCNT as affected through Broadwell. The motivating site makes the
conflict concrete:

```
mov   r8d, DWORD PTR [rdi+0x20]     <- R8 written
add   r8d, 0xfffffff0               <- and again
mov   QWORD PTR gs:[r8+0x8], rsi
mov   r8d, 0x40                     <- dead value, live mitigation
tzcnt r8, rsi
```

Without the `MOV` the TZCNT inherits a false dependency on that
load-and-add chain, and x86lint would flag the same address with the
opposite advice. Two shipped checks fighting over one instruction is
worse than either finding.

So the fold is correct **only on Skylake and later**, where the phantom
input is gone and the `MOV` is 5-6 bytes and a uop of pure waste. That
makes it a target-microarchitecture-gated check, and `-m` is not that
axis: it selects ISA features -- whether an encoding exists -- not which
core is being tuned for. Adding a target axis for one 305-site check is
a poor trade. Adding it for the family may not be: this row, the
POPCNT/LZCNT/TZCNT dependency break, the length-changing prefix stall,
and the **37,037 slow-LEA folds excluded from "ADD foldable into LEA"**
all carry per-core caveats that currently live in prose. A `-t` knob
would turn several of them into gates at once, and would make this row
and the slow-LEA folds reportable on the same day. That is the argument
for building the axis rather than the check. Filed as [#28](https://github.com/gaul/x86lint/issues/28),
with Agner's per-core LEA and `MOV r,r` rows attached: the slow-LEA
exclusion is Skylake-class only, and the constants row's
move-elimination question is the same axis.

**The reload row, dissected.** `defuse` records a reload when a `MOV`
loads an address the same block already loaded -- same base, index,
scale, displacement, width and segment -- with no store, call or `LOCK`
between and no write to the base or index, and it resets at every
branch target, so its counts already carry the side-entry gate. It
splits sites by what the first load left behind: *same* (the value is
still in the register this load targets, so the load is a duplicate),
*copy* (still in another register, so the load becomes a register
copy) and *clobbered* (gone, which is register allocation rather than a
peephole). libxul's 6,867 same-and-copy sites, by where the address
lives:

```
3,111  heap, dword, same register    atomic loads, 14 of 14 sampled: Glean's EventMetric
                                     re-reading a flags word in hundreds of monomorphized
                                     copies, HarfBuzz refcounts read twice before lock decl,
                                     an nsHttpChannel load before lock cmpxchg
2,666  stack slots                   spill reloads: jpeg_idct_11x11 reloading its loop
                                     index before each of eleven indexed accesses, dav1d's
                                     sgr_5x5_c, libwebp's NearLossless; 2,661 through rbp
  408  gs: segment                   wasm2c RLBox sandbox memory
  211  RIP-relative globals          unsampled in libxul; bash's are terminating_signal
                                     and _rl_caught_signal, volatile signal flags
  471  heap, other widths and copy   unsampled
```

The heap and global halves are unsound by construction: a plain load
that survives -O2 CSE with no store between it and its twin is one the
source told the compiler not to merge, and the binary cannot show the
atomic, the `volatile` or the compiler fence that did it. armlint
reached the same conclusion for its twin row. The stack half is spill
code, created after IR-level optimization and never merged afterwards,
and its rate is ordinary compiled code's: 89/Minsn in libxul, 184 in
uutils, 185 in glibc, 147 in geckodriver, 1 in go. That rules out a
frame-pointer artifact -- libxul, built with frame pointers, has the
lowest rate of the LLVM binaries -- and one backend's habit, though gc
does not produce it. 2,346 of libxul's 2,666 and 315 of uutils' 365 sit
within eight instructions. Two things the check would need beyond the
shipped machinery: a gap rule that permits conditional branches, since
the rewrite lives on the fall-through path and most uutils sites have a
`Jcc` between the loads, where `known_reg_gap_transparent` refuses
every control transfer and permits the memory writes this check must
refuse; and a decision on `rbp`, which is a frame slot only in
functions whose prologue makes it one. What blocks it is not proof but
the standard `check_shift_zero` records -- no finding changes the set
of memory accesses -- and [#29](https://github.com/gaul/x86lint/issues/29)
left the choice between a carve-out for thread-private frame slots
and an informational class open. **Decided 2026-11-10: the carve-out**, as
riscvlint has it, with RBP a frame base only where the prologue made it the
frame pointer. The frame-slot table in `frame_step` is the gap rule this
paragraph asked for: a sibling of `known_reg_gap_transparent` that lets
conditional branches through and refuses the memory writes. It needs no target axis: deleting a
reload wins bytes, a load-port uop and the cache latency on every core.

The store-to-load form of the same row -- a `MOV` store followed at once
by a `MOV` load of the identical operand, another #24 candidate -- is
outside `defuse`'s census, whose reload category is load-after-load. An
adjacent, exact-operand count over the objdump dumps (a lower bound)
gives **3,328** sites: libxul 2,732 (1,842 frame slots; 813 `gs:` wasm2c
sandbox words; 77 heap; no RIP-relative), libstdc++ 261, uutils 94,
geckodriver 60, libcrypto 60, go 58, libc 33, bash 30, with nine in ten
of the non-libxul, non-go sites on frame slots. The value is still in the
store's source register, so the rewrite is a register copy, or a deletion
when the load targets that register, and the adjacency leaves no gap to
rule on. It is the same spill phenomenon behind the same policy line,
and is recorded on [#29](https://github.com/gaul/x86lint/issues/29) as a
sibling shape. **Shipped 2026-11-10** as "load of a just-stored value", the
copy half, and not only adjacent: the frame-slot table carries the claim
across disjoint stores and conditional fall-throughs, which is why go
reports 392 against the 19 frame-slot sites the adjacent count found.

**The immediate-misfit and flag-reorder audits: no x86 analog (measured
2026-09-14 over four corpora).** armlint's `-a imm` finds constants that miss
AArch64's immediate encoding and so must be materialized in a register, tallied
by value to surface near-misses a source change fixes wholesale (its V8 win was
a 16 MiB bound one step past `0xfff000`, fixed at 92,109 sites). Mozilla's
[D325572](https://phabricator.services.mozilla.com/D325572) is the sibling idea:
make a NaN-boxed magic value's payload 0 so the ARM64 `movz/movk` chain shortens
and the compare folds. Neither ports to x86, and the reason is the ISA, not the
corpus: x86 takes a full imm32 on every ALU/CMP/TEST/logical op, so an ordinary
constant is never materialized to satisfy an immediate field, and `movabs` is
bit-pattern-flat -- 10 bytes for any true-64-bit value regardless of which bits
are set.

Corpora and method: libxul (objdump), V8 TurboFan (`--print-opt-code`),
SpiderMonkey Ion (`IONFLAGS=codegen` on the `obj-js-x86lint-opt` shell), and
`librustc_driver.so`; ARES-6 was the JIT workload since no shell-runnable
JetStream 3 harness is in-tree.

* **movabs misfit: zero, everywhere.** imm32-fitting 10-byte movabs was libxul
  0/206,123, V8 0/21,977, rustc 0/134,607, SpiderMonkey 0 (excluding patch
  placeholders). Every wide movabs is a genuine 64-bit value -- NaN-box tags,
  heap pointers, division magics (`0xaaaa...ab`, `0xcccc...cd`), hash constants.
  D325572's `0xfff9800000000000` is materialized 15,046x in libxul and 19,091x
  in SpiderMonkey as a flat movabs whatever the payload; the compare is
  `movabs tmp,..;cmp` either way (x86 has no `movn` fold). D325572 saves 0 bytes
  on x86.
* **A SpiderMonkey false positive worth remembering.** Ion's 10-byte
  `movabsq $-1` (13,575x) and `$0` (864x) look like same-value waste but are
  patchable placeholders (`movWithPatch`/`pushArgWithPatch` for IC offsets,
  jump-table bases, wasm `SymbolicAddress`) that require the full width; the
  integrated disassembler prints every imm->reg move as `movabsq`, masking the
  encoding. The genuine paths (`mov(ImmWord)`) already use xor for 0 and the
  compact form otherwise.
* **Flag-reorder into the low-7-bit `test al, imm8` form** (the sound subset,
  already shipped as `check_oversized_test_immediate`): single-bit TEST masks at
  bit>=8 that a source reorder could demote number libxul ~14,021 and rustc
  12,366, but ~0 in the hand-tuned JITs (V8 0, SpiderMonkey 51). They cluster in
  **upstream** code -- Rust std `core::fmt`, LLVM CC/feature tablegen tables,
  `regex_automata` -- and where the flag is project-owned and hot it is stranded
  high **on purpose**: `JSString::LATIN1_CHARS_BIT` is bit 10 because bits 0-2
  are GC-reserved and 3-6 are the four type bits (7-9 already double-booked);
  `core::fmt`'s flags sit in the high byte of a `u32` because the low 21 bits
  hold the fill `char`. Moving the hot flag down means evicting an equally hot
  one -- zero-sum. The only residue is a `test32`->`test8` memory-operand
  lowering worth ~2 bytes, which the checker deliberately skips (narrowing a
  memory access is unsound on MMIO). Nothing here is a sound binary rewrite the
  tool can emit.

The encoding-waste subset that IS sound already ships:
`check_oversized_test_immediate` (low-7-bit TEST masks -> byte form) and
`check_oversized_immediate` (same-value shorter encodings, including a `movabs`
whose value fits imm32).

## Not yet measured

Ideas carried over from armlint's backlog or noted while reading the
corpus, with no population attached. Each needs a sweep before it
earns a row above.

| Item | Notes |
| --- | --- |
| `MOV r, r` + shift/ALU (the APX NDD shape) | 270,543 adjacent sites, the second-largest family in the corpus. Already covered by "missing APX NDD" under `-m apx`; recorded here only so the size of the population is not mistaken for an uncovered one |
| ~~split macro-fusion pairs~~ | **Done 2026-12** as "split compare/branch pair", for the shapes that fuse on both vendors: libc 340, bash 319, libcrypto 650, libpython 1,333, against the 340 / 336 / 649 / 1,330 the objdump scan predicted, and 44,341 on clang's libxul. See "Macro-fusion, measured" below. Still open, and on the target axis of [#28](https://github.com/gaul/x86lint/issues/28): RIP-relative compares (Intel only), `CMP mem, imm` and the `JS`/`JO`/`JP` conditions after `CMP` (AMD only), and an `ADD`/`SUB`/`AND` split from its `Jcc` |
| ~~constant-condition `Jcc` after a zero test~~ | **Done.** Measured, moved to "Constant conditions" above, and shipped there as both arms: 1,543 findings against the 1,330 the sweep predicted. The CF/OF half this row described (`JB`/`JO` after a zero test) is a subset of the general case |

### Macro-fusion, measured

[#2](https://github.com/gaul/x86lint/issues/2) asked which pairs fuse.
Two sources answer it, and neither is the optimization manual.

**Intel: uops.info.** Each instruction page carries a "Macro-fusible
with" list per core. `CMP`/`TEST` with a register or a register and a
memory operand fuse from Nehalem on; `ADD`/`SUB`/`INC`/`DEC` fuse
from Sandy Bridge on, `INC`/`DEC` with the six jumps that do not read CF
and `ADD`/`SUB` with those plus `JB`/`JBE`/`JNB`/`JNBE`. Nothing fuses
with a memory destination, and `CMP mem, imm` fuses nowhere. The
corsix.org table that says Ice Lake dropped `INC`/`DEC` and
memory-operand fusion is contradicted on both points.

**AMD: this machine.** uops.info records no fusion for any AMD core.
Zen 5 (Ryzen AI Max+ 395) counts it directly: `perf stat -e
ex_ret_instr:u,ex_ret_ops:u,ex_ret_fused_instr:u` over a 20M-iteration
loop, with the pair under test ahead of a `DEC`/`JNZ` loop branch and
the empty loop subtracted. A fused pair is two instructions, one
macro-op and one fused instruction.

| Pair | Zen 5 |
| --- | --- |
| `CMP`/`TEST` r,r; r,imm; r,[m]; [m],r; [m],imm8; [m],imm32; 8, 16, 32 and 64 bits, `AH` included | fuses |
| `ADD` `SUB` `INC` `DEC` `AND` `OR` `XOR`, register or memory source, memory destination included | fuses |
| any of the above with `JZ` `JL` `JB` `JS` `JO` `JP` | fuses: the condition does not matter |
| a RIP-relative operand (`CMP [rip], r`; `CMP r, [rip]`; `CMP`/`TEST [rip], imm`; `ADD r, [rip]`) | does not |
| `CMP [base+index*8+disp32], imm32` | does not (disp8 or disp32 with imm8 does) |
| `NEG`, `SHL`, `ADC` | does not |
| `CMP`; `MOV` or `NOP`; `Jcc` | does not: three macro-ops, where `MOV`; `CMP`; `Jcc` is two |
| `CMP`/`TEST` + `CMOVcc` or `SETcc`; `LEA` between | does not |
| pair across a 64-byte line; rel32 `Jcc`; taken or not | fuses |
| `MOV rdx, rax; ADD rdx, rbx` (same destination) | one macro-op, not counted as a fused instruction; a different destination is two |

That confirms the corsix claim that Zen 3 on fuses the arithmetic and
logic group, for Zen 5 only: no older AMD core was measured.

**What it means for the checks.**

- "oversized ADD/SUB one" and "redundant TEST after flags" never cost a
  fusion on either vendor. The `ADD`-to-`INC` rewrite requires CF dead,
  so the jump after it is one `INC` fuses with on Intel, and Zen 5 does
  not care.
- "load foldable into compare" turns `MOV r, [rip+x]; CMP r, s; Jcc`
  into `CMP [rip+x], s; Jcc`. On Zen 5 that trades the load macro-op
  for the fusion: two macro-ops before and after, so the finding saves
  bytes there and nothing else.
- Go pads for the jcc erratum by putting a `NOP` between `CMP mem, imm`
  and its `Jcc`, 2,449 times in `/usr/lib/golang/bin/go`. Intel never
  fuses that shape, so it is free there. Zen 5 fuses the 1,314 of them
  that are not RIP-relative, has no such erratum, and loses the fusion.
- The split-pair row above is the one new check this supports, and it
  shipped as "split compare/branch pair". The scan that sized it: counts
  of one flag-neutral, independent instruction between the halves, from
  an objdump scan with no CFG:

| binary | adjacent | split, fuses on both | split, Zen 5 only (`CMP mem, imm`) | split, Intel only (RIP-relative) |
| --- | ---: | ---: | ---: | ---: |
| libc | 28,587 | 340 | 19 | 2 |
| bash | 22,317 | 336 | 19 | 42 |
| libcrypto | 40,125 | 649 | 48 | 3 |
| libpython3.15 | 79,147 | 1,330 | 78 | 101 |

  The first column needs no `-t`. It still wants a per-`Jcc` gate from
  the uops.info lists, since Intel's `CMP` does not fuse with
  `JS`/`JO`/`JP`, and the usual proof that the hoisted instruction
  writes no flags and no operand of the compare.
