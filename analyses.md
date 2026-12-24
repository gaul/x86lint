# x86lint analyses

Full reference for every analysis x86lint implements -- the encoding or
sequence it matches, what the rewrite saves, and the soundness argument
that licenses it. See the [README](README.md) for an at-a-glance table
and for the design and soundness model every entry here assumes.

Candidate checks not yet implemented, with the corpus populations that
argue for or against each, live in [TODO.md](TODO.md).

## ADD foldable into LEA

* `488D04D500000000 4C01E8` (LEA RAX, [RDX*8]; ADD RAX, R13) -- a LEA already
  computes base+index*scale+disp, so an ADD after it is a term the same
  instruction could have carried: LEA RAX, [R13+RDX*8]. Three arms. An
  immediate addend (or INC/DEC) is absorbed by the displacement and the
  destination is unchanged; a register addend takes the LEA's free register
  slot, either keeping the LEA's destination (ADD rD, rT) or moving to the
  ADD's (ADD rT, rD), the latter needing rD dead since its definition goes
  away. The register arms need exactly one free slot, so the LEA may carry a
  base or an index but not both and not neither, and are 64-bit only. SUB by
  a register never folds: an addressing mode cannot negate a term. RIP-relative
  producers are refused, their displacement being measured from the following
  instruction. LEA writes no flags where the ADD writes all of them (INC/DEC
  all but CF), so those must be dead past the pair.
* Reported only when the RESULT stays within two components, **unless the
  target says otherwise**. Base, index and displacement together is the "slow
  LEA": 3 cycles on port 1 alone from Sandy Bridge through Cascade Lake, where
  each two-component form is 1 cycle on two ports. Folding a fast LEA plus an
  ADD (2 cycles, two ports) into a slow one trades a uop and three or four
  bytes for a cycle of latency and a port -- a trade, not an improvement. The
  gate costs most of the population and keeps every finding a win on all three
  of size, uops and latency: the reported shape is `LEA rD, [rX*s]` plus
  `ADD rD, rT`, which becomes a one-cycle two-component LEA where the pair
  took two.
* The gate is `TARGET_SLOW_LEA3`, so `-t icelake`, `-t sapphirerapids` and
  `-t zen` lift it:
  Agner Fog's tables give Ice Lake and Tiger Lake no separate row for the
  three-component form -- their "with index" form is 1 cycle on p15, the same
  as two components -- and Zen 3 through Zen 5 two cycles as two ops, which
  is what the pair being folded already costs. On libxul the difference is
  **2,678 findings against 28,064**, so 25,386 sound folds are withheld from
  the conservative default and reported for a core that does not pay. TODO.md
  had recorded that residue as 37,037 from a measurement that did not apply
  every gate; the figure here is the check's own
* Measured since (tools/ubench, `lea3` groups, on EC2, 2026-12-14): the
  folded LEA's latency over the pair's is 1.50 on Haswell, Broadwell and
  Cascade Lake, 0.50 on Ice Lake, 1.00 on Sapphire, Emerald and Granite
  Rapids, 0.67 on Zen 1 and Zen 2 and 1.00 on Zen 3 through Zen 5. The gate
  is right on every core measured: where the fold is reported it never
  costs latency, and it always saves a uop and three or four bytes

## ADD foldable into memory

* `4883C108 488B01` (ADD RCX, 8; MOV RAX, [RCX]) -- an ADD advancing a
  pointer is an address computation spelled as arithmetic, and the consumer's
  own base+index*scale+disp does it for free in the AGU: MOV RAX, [RCX+8].
  The producer contributes ADD reg, imm as a displacement, SUB reg, imm and
  INC/DEC as a negated or unit one, and ADD reg, reg as a scale-1 index; a
  LEA consumer folds like any other. SUB by a register has no spelling, since
  an addressing mode cannot negate an index, and neither does an addend of
  RSP, which is not a legal SIB index. Encodability is the LEA fold's -- at
  most one index between producer and consumer, displacements summing within
  signed 32 bits -- and so is the register argument: the destination must
  appear in the consumer only as the memory base, and its summed value must
  be dead. Its PRE-ADD value is what the folded address reads, which is the
  point: with the ADD gone the register still holds it. The one gate the LEA
  fold does not need is flags: LEA writes none and this arithmetic writes
  all of them (INC/DEC all but CF), so they must be provably dead past the
  consumer. A 32-bit ADD is excluded, since it truncates the sum and
  zero-extends where the 64-bit addressing mode would not

## AND+MOVZX foldable

* `2401 0FB6C0` (AND AL, 1; MOVZX EAX, AL) instead of `83E001` (AND EAX,
  1). The mask has no bits above 7, so ANDing the whole register leaves
  the masked byte zero-extended, one instruction and two bytes fewer (a
  mask from 0x80 takes the imm32 form: one instruction either way, the
  same length). LLVM [#120389](https://github.com/llvm/llvm-project/issues/120389),
  fixed after LLVM 23 branched
* The flags agree but for SF, which the byte AND takes from bit 7 and the
  wide one from a zero bit: identical for a mask below 0x80, and from 0x80
  SF must be dead. One register throughout, the extension to 32 or 64
  bits, never a high byte, and no edge entering at the MOVZX. Masks of 0
  and 0xff are left to the zero idiom and the extension alone
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 6,749 in
  107 files, 6,594 of them with a mask below 0x80, and almost all
  LLVM-compiled: 3,579 in 29 clang-built files (Chromium 295, about 250 in
  each libclang-cpp), Mozilla's clang and Rust build of Firefox 684 in
  crashhelper and 505 in libxul, WebKitGTK 226 each. Fedora's GCC-built
  libxul has 151, from its Rust

## AVX-SSE transition

* `C5F458C2 0F28DC` (VADDPS YMM0, YMM1, YMM2; MOVAPS XMM3, XMM4) -- a
  legacy SSE instruction preserves bits 255:128 of its destination's ymm
  register, so executing one while any of ymm0-15 carries dirty upper
  state costs: Sandy Bridge through Broadwell take an ~70-cycle state
  save on the first such instruction (and another restore on returning
  to 256-bit code), and from Skylake every legacy SSE instruction in
  dirty state instead carries a false dependency on its destination's
  stale upper half -- the scalar-merge hazard at 128-bit scale. AMD
  cores take no penalty. The fix is VZEROUPPER after the last 256-bit
  use, or the VEX spelling of the SSE code, which does not merge.
  Compilers emit the VZEROUPPER before every return and call when ymm
  was touched, so compiled code is clean and the population is
  hand-written assembly and JIT output. Flagged only while dirtiness is
  provable on every path to the instruction: a ymm0-15/zmm0-15 write on
  the same straight-line run, with no VZEROUPPER/VZEROALL or
  XRSTOR-family state load, no intervening control transfer (a callee
  may clean the state), and no incoming direct branch edge (whose path
  may arrive clean) -- writes to ymm16-31 have no legacy alias and do
  not count, and a VEX.128 write zeroes only its own register's upper
  bits, so it neither sets nor clears the state. An unseen indirect
  edge could only reach a flagged site with clean uppers, where both
  fixes stay harmless

## bit-cast routed through a frame slot

* `F20F11442408 488B442408` (MOVSD [RSP+8], XMM0; MOV RAX, [RSP+8]) -- a
  value moved between the register files by storing it to a frame slot and
  loading it back, where MOVQ RAX, XMM0 moves the same bits and touches no
  memory. Both directions, both widths: an XMM store by MOVD, MOVQ, MOVSS or
  MOVSD (or their VEX and EVEX forms) read back by a GPR `MOV`, and a GPR
  store read back by one of those into an XMM register. Every one of them
  moves exactly the low 32 or 64 bits, and a load into XMM zeroes the rest
  of the low lane as MOVD/MOVQ from a GPR does, legacy forms leaving the
  upper lanes alone and VEX/EVEX zeroing them, so the replacement is priced
  in the vector half's own encoding family and introduces no SSE/AVX mix.
  A masked EVEX load merges and is refused. The store stays; the load is
  replaced. The claim is the frame-slot table's (see
  [redundant reload](#redundant-reload)), and the bit-cast rides on the
  store's record, which an XMM store now arms
* This is the one frame-slot row whose worth is not bytes: MOVD/MOVQ is four
  to six bytes against a load of three to nine, and the rewrite is refused
  where it would be longer -- a three-byte `mov eax, [rbp-8]` against a
  four-byte MOVD -- which is the line riscvlint draws for its own `fmv`
  forms. What it removes is the store-to-load round trip
* Five-binary sweep: libcrypto 1 and none in libc, ld.so, bash or go -- plus
  libm 1 -- because GCC moves between the files directly. Both sites are
  break-even, five bytes for five: libm's `mov [rbp-0x38], rdi ; movsd
  xmm0, [rbp-0x38]` is MOVQ XMM0, RDI. Mozilla's clang-built libxul (Firefox
  160) has 31, among them a red-zone pair after a `__stack_chk_fail` call,
  `mov [rsp-0x4], ecx ; vmovd xmm2, [rsp-0x4]`

## branch to the next instruction

* `EB00` (JMP .+0) -- a direct branch whose displacement is zero transfers
  control to the instruction after it, which is exactly where falling
  through arrives: taken or not taken, execution continues at the same
  place. JMP and Jcc write no register and no flag, so the instruction is a
  pure no-op whatever the condition evaluates to. It is deletable with no
  liveness argument and no condition to reason about, while it still costs
  fetch bandwidth, a branch-predictor entry, and for the conditional forms a
  possible misprediction.
* **Only the rel8 forms are matched, and the reason is relocations rather
  than size.** In a relocatable object an unresolved `jmp foo` stores a zero
  rel32 and keeps the real target in an `R_X86_64_PC32` entry the
  instruction stream cannot see, so matching rel32 would call every unlinked
  branch a no-op. No toolchain emits an 8-bit branch relocation, so a zero
  rel8 is always a genuine self-relative zero. Nothing is lost by the
  restriction: a linked rel32 branch to the next instruction is already an
  oversized branch displacement, and narrowing it to rel8 lands it here.
* `CALL` is excluded even at zero displacement, since it pushes a return
  address and `call .+0` is the classic get-the-PC idiom of older
  position-independent code. `LOOP`, `LOOPE` and `LOOPNE` are excluded for
  the same class of reason: they decrement RCX, so deleting one changes a
  register. `JRCXZ` writes nothing and is matched.
* Deleting a branch that is itself a branch target is sound, so unlike the
  multi-instruction folds this needs no incoming-edge gate: the entering
  path falls through to the same successor the deleted branch would have
  reached.
* The population is hand-written assembly and JIT output rather than
  compiler codegen, exactly as for armlint's version of this check: **909**
  in libxul, 47 in libcrypto's perlasm, 8 in go, and none at all in glibc,
  libstdc++ or bash. Most of libxul's are libjpeg-turbo's AVX2 colour
  conversion, whose NASM macro chain jumps to a label that lands on the very
  next instruction (`jsimd_ycc_rgb_convert_avx2.column_st31` and its
  siblings). A further 40 libxul sites and 5 in glibc carry the rel32
  spelling and are deliberately not counted; where those are genuine rather
  than unresolved relocations, the oversized-branch-displacement finding
  reaches them first.

## CAS loop foldable into LOCK op

* `8B07 89C1 83C901 F00FB10F 75F5` (MOV EAX, [RDI]; L: MOV ECX, EAX; OR ECX,
  1; LOCK CMPXCHG [RDI], ECX; JNE L) -- a locked compare-exchange retry loop
  whose body recomputes the new value with one bitwise op is an atomic
  fetch-op spelled the long way, and its net effect is what a single
  instruction performs: LOCK OR DWORD PTR [RDI], 1. Four instructions and two
  scratch registers become one, and the contended path stops issuing a locked
  write per failed attempt -- LOCK CMPXCHG writes its destination whether or
  not the comparison succeeds, so the loop costs one locked write per
  iteration where the fold costs one in total. The iteration count is
  contention-dependent, so no correct program observes the difference.
  This is armlint's `-m lse` fetch-op arm with the feature gate removed:
  LOCK OR/AND/XOR to memory is 386 baseline, so unlike `ldset`/`ldclr` the
  rewrite asserts nothing about the target.
* Nothing is proved about the seed load, which is why it is not matched: the
  loop converges from any starting RAX, a mismatch reloading it and retrying.
  What must be proved dead past the loop is everything the fold does not
  produce -- RAX, which CMPXCHG leaves holding the pre-op value and LOCK OR
  discards; the scratch holding the new value; and every arithmetic flag,
  since the loop falls out of its JNE with ZF set where LOCK OR writes SF/ZF/PF
  from the result and clears CF/OF. The op's source may be an immediate or a
  register but neither RAX nor the scratch, and the address may be built from
  neither, since both change inside the loop. Only the window's interior is
  side-entry gated: an edge onto the head is what the loop's own back edge is,
  and any other entry there runs the whole pattern
* **The deadness gate is the whole check, and it removes 97% of the shape.**
  5,192 `LOCK CMPXCHG` + `JNE` pairs in libxul reduce to 614 that are
  structurally fetch-op loops (466 OR, 132 AND, 16 XOR), and those to **19
  findings**; glibc has 3 of the shape and 0 findings. The reason is that
  LLVM already lowers an `atomic_fetch_or` whose result is *discarded*
  straight to `LOCK OR`, so a surviving CAS loop is usually the
  value-returning form -- `jne L ; test eax, eax` and `jne L ; or eax, ecx`
  are the two dominant tails in dav1d -- which no single instruction spells.
  What is left is real: `HttpBaseChannel`'s constructor sets eight bitfield
  flags in a row, each a separate five-instruction CAS loop whose old value
  the next loop's own reload immediately kills. **Zero ADD or SUB loops occur
  anywhere in the corpus**, since `LOCK XADD` is the one value-returning
  locked form and LLVM reaches for it directly

## CMOV+MOV foldable

* `0F44C3 89C3` (CMOVE EAX, EBX; MOV EBX, EAX) instead of `0F45D8`
  (CMOVNE EBX, EAX), while EAX is dead. The pair leaves both registers
  holding the selected value; the inverse condition moves into the other
  register and leaves the first alone, which nothing reads. GCC
  [PR40072](https://gcc.gnu.org/PR40072)
* The MOV copies the CMOV's destination into its source, the same two
  registers at the same width, so the result agrees at every width: at 32
  bits both zero-extend (CMOV does even when the condition is false), and
  at 16 both merge. The destination must be dead after the MOV, which a
  RET or call keeps live, and no edge may enter at the MOV. Register
  sources only: a memory CMOV has no form that loads into the other side.
  CMOV and MOV write no flags, and CMOVNcc reads the same ones
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 8,673 in
  393 files. 7,515 are in 31 clang-built files: about 700 in each copy of
  libclang-cpp and libclang (`cmovne eax, r13d ; mov r13d, eax` 461 times
  in libclang-cpp 23) and about 200 in each libLLVM. Of the rest,
  Mozilla's libxul has 127, Fedora's 94, and each WebKitGTK about 90. The
  census in `tools/shapescan` counts 12,091 by treating the scratch
  registers as dead at a RET; the check keeps them live

## CMP foldable into SUB

* `4883F901 7405 4883E901` (CMP RCX, 1; JE L; SUB RCX, 1) -- the compare and
  the subtraction on the fall-through compute the same difference. SUB r, X
  sets every arithmetic flag exactly as CMP r, X does, so the SUB can take
  the CMP's place ahead of the branch, which then reads the same flags, and
  the later SUB is deleted. CMP and SUB of one form encode at one length, so
  the rewrite drops a whole instruction. `ADD r, -X` matches as the SUB it
  is, and up to eight instructions may sit between the branch and the SUB
* What changes is the register: from the branch on it holds r - X. So it
  must be dead where the branch goes (a RET or call there keeps it live),
  and nothing on the fall-through before the SUB may read it, write it,
  write the register X names, read the flags or transfer control. No edge
  may enter at the branch or through the SUB, and an `ADD r, -X`, whose CF
  differs from the SUB's, or a flag write between, which the moved SUB no
  longer overwrites, needs every arithmetic flag dead past it. Register
  operands only; a branch that reads the register (`JRCXZ`, `LOOP`) is
  not matched
* LLVM #195589 and #58636. Across the 7,403-file Fedora corpus, 6,671 in
  1,121 files: libpypy 252, Chromium 227, Fedora's libxul 224, OpenBLAS
  209, libnode 140, Mozilla's libxul 98. Every compiler leaves it: glibc's
  `__pthread_mutex_cond_lock` (`cmp eax, -1 ; ... ; add eax, 1`), libstdc++
  17, libLLVM 15, rg 6, Go's compiler 4. The typical site is a bounds or
  length check whose taken side is the epilogue, which reloads the
  register: `cmp rbx, rdx ; jb L ; sub rbx, rdx`, `L: mov rbx, [rbp-0x28]`.
  The census in `tools/shapescan` counts 10,918 by treating the scratch
  registers as dead at a RET; the check keeps them live

## constant condition after immediate

* `B910000000 4883F928 77xx` (MOV ECX, 0x10; CMP RCX, 0x28; JA) -- the
  register holds a constant and the compare's other operand is a second
  constant, so every flag is decided at assembly time and the Jcc, CMOVcc or
  SETcc reading them has one outcome: 0x10 is not above 0x28, so the JA above
  is never taken. The immediate sibling of "constant condition after
  zeroing", sharing its consumer search and its side-entry gate; the
  difference is only where the constant comes from, read here from the
  encoding rather than from a producer whose two operands name one register.
  Knowing that both operands are fixed is enough to know the outcome is
  decided; both arms do evaluate it, for one purpose: the flags past the
  consumer (see the zeroing arm).
  The compare must read only bits the MOV wrote, which is a real constraint
  rather than a formality: `MOV CL, 5; TEST CL, CL` is admitted and
  `MOV CL, 5; TEST RCX, RCX` is not, the latter reading 56 bits the MOV left
  alone, and the high-byte names (AH, CH, DH, BH) cover bits 15:8 rather than
  7:0. Narrow loads compared at their own width are most of the population,
  not an edge case: 323 of libxul's 455 adjacent sites. Accepts `TEST reg,
  reg` on the loaded register and `CMP reg, imm`; a memory operand on either
  instruction, or a CMP against a second register, leaves an unknown in the
  comparison. The compare is searched for through `APX_NDD_WINDOW` past
  instructions that leave the register alone, and a consumer is required.
  As with the zeroing arm, a never-taken branch says the code it guards is
  unreachable from here. Again a Rust and C++ shape: 520 findings in libxul,
  79 in uutils coreutils, 20 in geckodriver and 9 in http3server, against a
  single site in libcrypto (an inlined constant-size copy in
  `WHIRLPOOL_Final`) and 0 in glibc, ld.so, bash, libstdc++ and go

## constant condition after zeroing

* `31C9 4885C9 74xx` (XOR ECX, ECX; TEST RCX, RCX; JE) -- the register is
  provably zero, so the TEST computes no condition: it sets ZF=1, SF=0, PF=1
  and clears CF and OF, whatever its width. Every Jcc, CMOVcc and SETcc
  condition is a function of exactly those flags, so the consumer's outcome
  is decided at assembly time -- the JE above is always taken, `CMOVE` is a
  `MOV`, `CMOVNE` and `JNE` are dead -- and the TEST goes with it. The
  stronger sibling of "redundant TEST after flags", which refuses these
  sites because it requires the TEST to name the producer's register at its
  exact width; a zeroed register is zero in every width, so any
  sub-register may be tested, and where both checks apply this one is
  reported alone. Note what the proof does not use: the producer's own
  flags. The TEST redefines every flag the consumer reads, from a value
  proven zero, so an intervening instruction may write flags freely and only
  a write of the tested register breaks the chain. Accepts the
  register-register XOR and SUB idioms at any width, and shares the immediate
  arm's bit-range model to say which TESTs each one proves: the idiom zeroes
  its own range of the enclosing register, widened to the full 64 bits for a
  32-bit name, and the TEST must read inside it. `XOR ECX, ECX` proves
  `TEST RCX, RCX` and `TEST CL, CL` alike; `XOR CL, CL` proves only the
  narrow one, since a wider TEST reads 56 bits it never touched; and
  `XOR AL, AL` proves nothing about `TEST AH, AH`, the high-byte names
  covering bits 15:8. **The rewrite deletes the TEST**, so every later reader
  of its flags, not only the consumer, would see older ones: a second CMOVcc
  on the same compare, an ADC, a caller reading flags across a return. Both
  arms therefore require the compare's flags dead past the consumer -- for a
  Jcc, past the successor the decided condition takes, so a never-taken
  branch's target may read flags freely. `tools/rwfuzz` found the deletion
  run past such readers (31 of 1,722 findings of this arm and 345 of 1,948 of
  the immediate one mismatched at 10,000 programs). On Mozilla's 160 libxul
  the gate costs 9 of 94 immediate-arm findings and 2 of 24 zeroing-arm ones,
  every one a decided side that falls into a JMP or runs past the flag walk's
  16-instruction lookahead, where the walk stops conservatively The TEST is searched for through `APX_NDD_WINDOW`, and
  a consumer is required, since without one the site is a dead TEST rather
  than a decided condition. The side-entry
  gate is stricter than the redundant-TEST checks': a direct edge onto the
  TEST, onto anything between it and the consumer, or onto the consumer
  itself suppresses the finding, because that path's register need not be
  zero. Reported at the TEST. A never-taken branch also says the code it
  guards is unreachable from here, which is worth reading as a codegen
  report rather than a byte patch. Almost entirely a Rust and C++ shape:
  562 findings in uutils coreutils and 338 in libxul, 9 in geckodriver and
  5 in http3server, against 0 in glibc, ld.so, bash, libstdc++, libcrypto
  and go

## dead compare

* `39C8 83C102` (CMP EAX, ECX; ADD ECX, 2) -- a compare computes nothing and
  exists only for the flags it sets, so one whose flags are every one
  overwritten before anything reads them is dead outright, and wants deleting
  rather than shortening. The predicate matches any register-only `CMP` or
  `TEST`; the whole claim is the flag-liveness gate, which is the same
  composition "suboptimal MOV zero" uses, read in the other direction -- there
  the flags are what the rewrite would newly clobber, here what it would stop
  producing. A `RET` counts as flag death, since neither the SysV nor the
  Win64 ABI preserves flags across a call, and roughly a quarter of the
  population is that tail.

  A compare that reads memory is excluded, and not for encoding reasons:
  deleting it would remove the load, which may be the entire point. Go spells
  a nil check as `TESTB AL, (AX)`, whose flags nothing reads and whose fault
  *is* the check, and the same rule keeps the tool off MMIO reads and
  stack-probe compares. AF is outside the flag model and deleting the compare
  destroys it too, which costs nothing here: the only way 64-bit code observes
  AF is `LAHF` or `PUSHF`, and both read the five modelled flags as well, so
  the walk reports live and the finding is suppressed before AF can matter.

  Deletion supersedes every encoding finding on the same instruction, so a
  dead `CMP reg, 0` is reported once rather than also as a "suboptimal CMP
  zero" -- one site, one finding, and the stronger claim. The three
  redundant-compare checks defer for the same reason where their flags are
  dead as well: their claim is that the producer already set what the compare
  sets, which is beside the point when nothing reads the result. Measured to
  cost them nothing on real code (libxul stays at 540 and glibc at 7).

  Real sites, one per binary, both with the flags overwritten a few
  instructions later:

  ```
  test r15, rdx ; cmp r12, r11 ; jne     (go, internal/strconv.genericFtoa)
  cmp r12d, 0x7e ; je L ; cmp r12d, 0x1b ; L: lea rax, ... (libxul)
  ```

  The second is the shape: `if (c == 0x7e || c == 0x1b)` where both arms reach
  the same block, so the second comparison's *result* became dead code while
  the compare itself survived. 386 findings, and a language split as sharp as
  any in this table: libxul 352 and go 34, against 0 in glibc, ld.so, bash,
  libstdc++ and libcrypto

## dead store to a frame slot

* `4889442408 4889D1 48895C2408` (MOV [RSP+8], RAX; MOV RCX, RDX; MOV
  [RSP+8], RBX) -- a frame slot stored twice with nothing able to read it in
  between: delete the first store. The store analogue of a dead register
  definition, and limited to frame slots for the reason every row on the
  frame-slot table is (see [redundant reload](#redundant-reload)). Both are
  plain `MOV` stores of exactly the same bytes, of a register at any width or
  of an immediate; a read-modify-write first store reads the slot and is
  never dead
* "Dead" is a claim about every path, so it is ended by more than a held
  value is: a conditional branch (on the taken path the overwrite never
  happens), a read that may overlap the slot -- through the same base an
  overlapping range, through the other frame base anything -- any access
  through another address, and a divide. The last two can fault into a
  handler that reads the frame: Go's nil checks are loads and stores through
  a pointer, and a deferred call reads the panicking frame
* Five-binary sweep: go 94, and none in GCC's libc, ld.so, libcrypto or
  bash. Go's are its open-coded defer bits, 54 `mov byte [rsp+N], 0` at
  entry overwritten by the `mov byte [rsp+N], 1` that arms the defer with
  only frame stores and LEAs between; 32 more are zero-initializations of a
  variable assigned again before any read, 6 other constants, and 2 register
  stores. riscvlint's Go corpus has the same skew (4,172 of its 4,568)

## IBT-bypassing NOTRACK call

*Security class: reported only under `-a security` or `-a all`.*

* `3E FFD0` (NOTRACK CALL RAX) -- the 3E prefix exempts this one indirect
  call from CET indirect-branch tracking: the CPU will not require an
  ENDBR64 landing pad at its target. Compilers emit NOTRACK only for
  register-form JMPs through read-only switch tables, whose basic-block
  targets legitimately lack pads (all 447 NOTRACK branches across bash,
  libc, ld.so, and libcrypto on Fedora 44 are that shape; indirect JMPs
  are therefore not matched). A NOTRACK *call* reaches compiler output
  only through an explicit `__attribute__((nocf_check))` function-pointer
  type, otherwise hand-written assembly: a deliberately untracked forward
  edge in an otherwise enforced binary, exactly where a CFI bypass hides.
  Unlike the optimization checks this finding is a security review flag,
  not a rewrite -- dropping the prefix without padding the target trades
  the bypass for a #CP fault

## LEA foldable into memory

* `488D04B7 488B00` (LEA RAX, [RDI+RSI*4]; MOV RAX, [RAX]) -- the address
  computation folds into the load's own base+index*scale+disp, so the LEA
  disappears: MOV RAX, [RDI+RSI*4]. Fires when the LEA's register is dead
  after the fold (overwritten or unused) and the combined address still fits
  one index and a 32-bit displacement (gated by register liveness). The
  consumer need not access memory: a second LEA folds the same way
  (`LEA RAX, [RBX+RAX]; LEA RAX, [RAX+2]` -> `LEA RAX, [RBX+RAX+2]`), which
  is the shape Go emits, where LLVM output is overwhelmingly the load above.
  Deadness is proved down BOTH successors of a directly following Jcc, since
  a folded address is very often consumed by a compare the next instruction
  branches on (`LEA RDI, [RSI+RDI*4]; CMP [RDI], R14D; JE`) and a
  straight-line walk gives up there.
* A RIP-relative producer folds the same way, into a consumer that is itself
  RIP-relative: `LEA RAX, [RIP+X]; MOV RCX, [RAX]` -> `MOV RCX, [RIP+X']`,
  the address of a static object loaded directly, seven bytes and an
  instruction shorter. The surviving instruction stands where the pair did,
  so its RIP anchor moves by at most the pair's length and the assembler
  recomputes the displacement from the symbol -- the check range-tests with
  headroom for that shift rather than modelling the encoder's choice. Since
  RIP-relative addressing admits neither a base nor an index, the consumer
  must carry neither, which is what keeps the arm small: 95% of the
  RIP-relative pairs in the corpus are the jump-table and global-array shape
  `LEA RAX, [RIP+X]; MOV ECX, [RAX+RDX*4]`, which no single instruction
  spells. Where the producer's LEA carries a relocation this is a codegen
  suggestion rather than a byte patch

## length-changing prefix stall

*Advisory class: reported only under `-a advisory` or `-a all`.*

* `66 81C1 3412` (ADD CX, 0x1234) -- a 66 prefix that changes the
  immediate's length (imm32 -> imm16) defeats the pre-decoder's length
  speculation, costing 2-3 cycles per visit (Intel optimization manual,
  "Length-Changing Prefixes"). Which instructions pay it has moved twice,
  so how much a finding is worth depends on the target (Agner Fog,
  *microarchitecture.pdf*). Arithmetic and logic forms pay on every Intel
  big core from the Pentium 4 to the present. MOV pays on the Pentium 4
  through Nehalem, then not on Sandy Bridge through Skylake -- where
  "mov ax,1234 has no penalty", Haswell and Skylake both inheriting Sandy
  Bridge's behavior -- and then again from Ice Lake onward. The Atom line
  has never paid it at all. MOV is most of what this check fires on -- 92%
  of the findings on librustc_driver -- so against a Sandy-Bridge-through-
  Skylake target the bulk of them cost nothing, while the arithmetic and
  logic subset is valid everywhere. Advisory either way: the clean fix,
  32-bit operands, needs upper-16 liveness this tool does not track. A
  66-prefixed imm16 whose value fits imm8 is already the
  oversized-immediate finding, whose narrowing removes the LCP by itself

## load foldable into ALU

* `488B0E 4801CB` (MOV RCX, [RSI]; ADD RBX, RCX) -- a load whose only use is
  the arithmetic right after it is one instruction, since the two-operand ALU
  forms take their source from memory: ADD RBX, [RSI]. Covers ADD/SUB/ADC/
  SBB/AND/OR/XOR, the two-operand IMUL (whose only direction is the r, r/m
  one the fold needs), and the one-operand MUL/IMUL. The rewrite keeps the
  consumer's opcode, so its result and every flag it writes are unchanged --
  ADC still reads the same CF -- and the memory is read once at the same
  address and width, in the same position relative to the consumer's write,
  so a fault lands where it did. What the fold turns on is which operand may
  become the memory one: the loaded register must appear exactly once and
  READ-ONLY, making it the source. When the consumer writes it instead
  (ADD RCX, RCX-destination under MOV RCX, [M]) the register is not dead and
  the only other fold is ADD [M], RBX, which stores where the original did
  not; that shape is the majority of the load-then-arithmetic pairs in C and
  C++ code. No operand, explicit or implicit, may write the loaded
  register's family, which drops the MUL whose RDX:RAX result would collide
  with it; the register must be named exactly, not aliased at another width;
  and it must be dead after the consumer, proved down both successors of a
  following Jcc as in load foldable into compare. Not folded: a consumer that
  already has a memory operand (including every locked and memory-destination
  form); shifts, whose memory operand is the destination rather than the
  source; DIV/IDIV. One fused-domain uop where the pair was two, and shorter
  by the length of the load, with no macro-fusion at stake

## load foldable into commuted vector op

* `C5FA6F2411 C5D9F5E7` (VMOVDQU XMM4, [RCX+RDX]; VPMADDWD XMM4, XMM4,
  XMM7) -- the pair [load foldable into vector
  op](#load-foldable-into-vector-op) refuses for having the loaded register
  in the wrong slot. A VEX instruction takes memory in its last source only,
  and here the load is read by the first; but the operation is commutative,
  so the other source takes the first slot and memory the last: VPMADDWD
  XMM4, XMM7, [RCX+RDX]. Everything else is that check's argument unchanged
  -- one read of the same bytes, in the same place relative to the consumer's
  write, encodability answered by re-encoding through XED
* **The consumer may overwrite the loaded register**, as it does above, where
  the plain check requires it read-only. A VEX destination is written whole
  and never read, so the result is the same with the load gone, and the write
  is itself the proof that the loaded value is dead. Otherwise the same
  vector liveness walk decides
* **Commutative means bit-exact, so the list is short.** The integer adds,
  saturating adds, multiplies, PMADDWD, PSADBW, averages, min/max, equality
  compares and the bitwise AND/OR/XOR in both the integer and floating-point
  spellings. ADDPS/ADDPD/MULPS/MULPD are left out on purpose: given two NaNs
  they return the first source's payload, so the swapped instruction is a
  different function on those inputs. A compiler whose language leaves NaN
  payloads unspecified may still commute them; this check does not say so
* Found from V8: TurboFan's instruction selector kept WebAssembly SIMD loads
  in a register ahead of every binary operation, and wasm evaluates the
  loaded operand first often enough that the commuted form was 0.81% of the
  instructions JetStream 3 executed in optimized wasm code (23 sites, one
  PMADDWD loop carrying nearly all of it), against 0.18% for the plain form

## load foldable into compare

* `8B0E 85C9` (MOV ECX, [RSI]; TEST ECX, ECX) -- a load whose only use is the
  CMP or TEST that follows it folds into that compare, which takes a memory
  operand directly: CMP DWORD [RSI], 0. One instruction and one register
  write disappear. Also `CMP reg, imm` (-> CMP mem, imm), `CMP reg, reg2` and
  `CMP reg2, reg` (-> the memory operand in whichever slot held the loaded
  register). The zero-test arm needs no flag argument: TEST r, r and
  CMP r/m, 0 agree on every flag, both setting SF/ZF/PF from the value and
  clearing CF/OF, since subtracting zero neither borrows nor overflows. The
  other arms keep their own opcode and so their own flag semantics. The
  compare must name the loaded register exactly, since MOV ECX, [M];
  CMP RCX, RBX compares 64 bits of which the load wrote 32, and the register
  must be dead after the compare -- proved down BOTH successors of a directly
  following Jcc, because a compare's whole purpose is the branch that reads
  it, and stopping the liveness walk there would suppress the population
  (measured: 1 finding across glibc with the straight-line walk, 73 with the
  branch split). Suppresses the merging-narrow-move finding on a narrow load
  of the same shape, whose fix this one subsumes. Composes with "suboptimal
  CMP zero": on a loaded register both fire, and taking this one subsumes it.
  Not folded: a compare that already has a memory operand, and CMP whose two
  operands are both the loaded register (CMP RAX, RAX compares a value with
  itself, which no one-operand form spells)

## load foldable into extend

* `8A06 0FB6C0` (MOV AL, [RSI]; MOVZX EAX, AL) -- a narrow load then an
  in-place sign/zero-extension is a single extending load: MOVZX EAX, byte
  [RSI]. Removes the load and its partial-register write; also MOVSX and the
  MOVSXD (32->64) form

## load foldable into vector op

* `0F2817 0F59C2` (MOVAPS XMM2, [RDI]; MULPS XMM0, XMM2) -- a vector load
  whose only use is the next SIMD instruction's source operand is one
  instruction, since the two- and three-operand forms take that operand from
  memory directly: MULPS XMM0, [RDI]. The general-purpose family's argument
  carries over intact -- the memory is read once at the same address and
  width, in the same position relative to the consumer's write, so a fault
  lands where it did; the loaded register must appear in the consumer exactly
  once and READ-ONLY, which is what makes it the operand memory replaces; and
  it must be dead afterward, proved by a vector-register liveness walk whose
  kill rule is structural (an operand written, not read, and at least as wide
  as the value) rather than an iclass list, since a legacy 128-bit write
  leaves bits 255:128 standing where a VEX write zeroes them. One exception
  to the structural rule: XED marks the legacy register-form `MOVSS` and
  `MOVSD` destination written-only, yet they merge into its upper lanes, so
  they are no kill. `tools/rwfuzz` found the fold run past one, and so did
  Mozilla's libxul: `movapd xmm3, [rsp+0x30] ; unpcklpd xmm1, xmm3 ; mulpd
  xmm1, xmm0 ; movsd xmm3, xmm2 ; divpd xmm1, xmm3` divides by the loaded
  upper half the MOVSD kept. The correction took libxul from 379 findings
  to 377
* **Alignment is the one gate with no scalar counterpart, and it resolves
  through the instruction being deleted.** A legacy SSE instruction with a
  memory operand requires 16-byte alignment and #GPs otherwise, which looks
  like a blocker until one notices that MOVAPS/MOVAPD/MOVDQA carry the same
  requirement: a program that executed the load has already established the
  alignment, so folding introduces no fault the original could not take. The
  producer proves the precondition of the instruction that outlives it.
  MOVUPS/MOVDQU/LDDQU prove nothing and may fold only into a VEX consumer,
  whose memory operands require no alignment at all. Whether the consumer has
  a memory form, and in that operand slot, is answered by re-encoding it
  through XED rather than by a table of SIMD iclasses -- a VEX
  non-destructive source that is not the last operand produces no encoding
  and so refuses itself. EVEX is skipped on both sides, as elsewhere, rather
  than reasoning about masking and broadcast, and a vector move consumer is
  excluded since folding a load into a move yields another move
* The deadness gate removes 94% of the shape: 9,298 adjacent libxul sites
  yield **583 findings** (libcrypto 176, and 0 in libc, libstdc++, go and
  bash), because 6,670 read the loaded register again. That is the register
  allocator being right rather than the proof being timid -- a vector
  constant is held in a register precisely because it is used more than once,
  and folding would turn one load into N. What survives is the single-use
  constant: 539 of libxul's are RIP-relative constant-pool loads, the modal
  site being a vectorized polynomial kernel cycling coefficients through one
  scratch, where the next coefficient's load is what proves the previous one
  dead. libcrypto's are OpenSSL's hand-written AES-NI perlasm loading a round
  key per round (`vmovups xmm14, [r15+0x60]; vaesenc xmm12, xmm12, xmm14`),
  the population a fold the compiler already performs leaves behind

## load foldable into vector transfer

* `8B07 660F6EC0` (MOV EAX, [RDI]; MOVD XMM0, EAX) -- the scalar sibling of
  the fold above, with a general-purpose register as the waypoint rather
  than a vector one. MOVD/MOVQ and CVTSI2SD/SS all take their source from
  memory, so the integer register exists only to carry the value across the
  register-file boundary and disappears with the load: MOVD XMM0, dword
  [RDI]. Beyond the instruction and the register this deletes a cross-domain
  transfer, which costs bypass latency on every core; the folded form never
  touches the integer file at all
* Alignment, the gate the vector fold needs, does not arise: these operands
  are eight bytes or fewer and x86 requires no alignment for them. A width
  argument replaces it, and the exact-register match carries it for free --
  `MOV EAX, [M]; MOVQ XMM0, RAX` names EAX and RAX, which are not the same
  register, so the pair that would read four bytes the load never wrote is
  refused without a width test (cf. load foldable into compare, whose CMP
  must likewise name the loaded register exactly). The moffs absolute loads
  are excluded, their full 64-bit address having no modrm spelling to fold
  into. Unlike the vector fold this one takes the both-successors split at a
  following Jcc, because the corpus asks for it: 115 of the 470 adjacent
  sites end at a control transfer, against 2% for the vector one
* Small, and the deadness gate is again why: **10 findings in libxul and 2
  in go** against a 470-site shape. MOVD/MOVQ is the half that collapses,
  and for a reason specific to it -- 275 of its 370 sites read the integer
  register again, the value being wanted in *both* files, which is exactly
  why it was loaded into a GPR rather than straight into the xmm; folding
  would load the same memory twice. What survives is the global read once
  and converted, Firefox's integer preference mirrors being the modal shape
  (`mov eax, [rip+sMirror_apz_fixed_margin_override_top]; cvtsi2ss xmm0,
  eax`, where the next mirror's load is what proves the previous one dead).
  CVTSI2SD merges into its destination's upper bits whatever its source, so
  "missing SSE dependency break" reports the same site; the two findings are
  independent and both correct, one saying fold the load and the other
  saying zero the destination first

## load of a just-stored value

* `4889442408 488B5C2408` (MOV [RSP+8], RAX; MOV RBX, [RSP+8]) -- the bytes
  a store just wrote to a frame slot, read straight back: the store's source
  still holds them, so the load is MOV RBX, RAX and the store stays. At 32
  bits the copy zero-extends exactly as the load does, which also makes a
  32-bit read-back into the source register itself MOV EAX, EAX; at 64 bits
  that load has nothing left to do and is the row below. Nothing is deleted,
  so no liveness question arises. The claim is the frame-slot table's (see
  [redundant reload](#redundant-reload)), and a spill sequence that writes
  several slots before reading any back keeps it, since the stores between
  are to disjoint ranges through the same base
* Five-binary sweep: go 392, libcrypto 95, libc 38, bash 27, ld.so 1. Go's
  are the goroutine pointer spilled and read back across a write-barrier
  test, `mov [rsp+0x48], r14 ; mov rdx, [rsp+0x48]`, and the C sites GCC's
  spill of a call result tested and reloaded as the next argument, `mov
  [rbp-0x108], rax ; test rax, rax ; je ; mov rdi, [rbp-0x108]`

## load of a value the register still holds

* `488B442408 ... 488B442408` (MOV RAX, [RSP+8]; ...; MOV RAX, [RSP+8]) --
  the frame slot loaded into the register that already holds it: delete the
  load. Two shapes, each exact only as stated. The same slot loaded again at
  the same width into an unwritten register recomputes the same value from
  the same bytes, 32-bit zero-extension included. A store read back into its
  own source is exact only at 64 bits: after `mov [rsp+8], eax`, bits 63:32
  of RAX are whatever they were, and `mov eax, [rsp+8]` would zero them, so
  that one is a MOV EAX, EAX under
  [load of a just-stored value](#load-of-a-just-stored-value). The first
  shape is issue #29's "same" half; the claim is the frame-slot table's (see
  [redundant reload](#redundant-reload))
* Five-binary sweep: go 203, libcrypto 31, libc 25, bash 16, ld.so 5. Go's
  are its register-ABI arguments spilled to their home slots at entry and
  read straight back, `mov [rsp+0x8], rax ; mov [rsp+0x10], rbx ; mov rax,
  [rsp+0x8]` in `internal/abi.TypeOf` -- the stores are for tracebacks and
  stay, the load has nothing to do. The C sites are GCC reloading a spilled
  value it never overwrote, past a compare and a conditional branch

## NEG foldable into ADD/SUB

* `F7DA 4101D6` (NEG EDX; ADD R14D, EDX) -- negating a value and adding it
  is subtracting it: SUB R14D, EDX, one instruction and one scratch
  register fewer. The mirror holds too, a NEG feeding a SUB being an ADD.
* The flags are what make this conditional rather than free. SUB's CF is a
  borrow where ADD's, on the negated operand, is an unsigned carry, and the
  two disagree on exactly that bit for every operand but zero, so every
  arithmetic flag must be dead past the pair. The negated value dies with
  the instruction that produced it, so it must be dead as well -- which a
  return does not establish, a register being able to escape there.
* 16 findings of 61 adjacent sites in libxul, none elsewhere; the gap is
  almost entirely the negated value still being live

## missing ANDN (only with `-m bmi1`)

* `F7D0 21C8` (NOT EAX; AND EAX, ECX) -- one ANDN EAX, EAX, ECX (BMI1)
  computes ~x & y directly. An exact fold: both forms write only the
  destination, SF/ZF come from the same result, and CF/OF are cleared by
  both; flagged only while PF -- which AND defines and ANDN leaves
  undefined -- is dead. Immediate masks are not flagged (ANDN has no
  immediate form), nor is an AND into a different register (the NOT's
  result would stay live)

## missing APX NDD (only with `-m apx`)

* `89F8 29F0` (MOV EAX, EDI; SUB EAX, ESI) -- one EVEX new-data-destination
  SUB EAX, EDI, ESI (APX) computes the difference straight into the copy's
  register: the mov exists only because the legacy op destroys its first
  source. An exact fold with no liveness gate at all: each promoted form
  sets every flag exactly as its legacy twin (the one delta in the family
  is SBB's AF, defined -> undefined, which 64-bit user code cannot read
  and this tool does not track -- the LEA fold accepts the same drop), and
  only the destination is written, with the identical value. Matches SUB,
  AND, OR, XOR, ADC, SBB, and two-operand IMUL with a register, immediate,
  or memory-load source; NEG and NOT; and immediate shifts and rotates
  with a nonzero masked count (the SDM leaves a count-0 shift writing
  nothing, so the copy's value would survive in the original where the
  NDD form's write behavior is unverified); CMOVcc folds as a true
  select -- the copy is the untaken value, the moved one the taken, the
  32-bit forms zero-extend on a false condition in both shapes, and
  behind a load head the inverse condition code puts the loaded default
  in the selectable slot. The copy may equally be a
  plain modrm load -- `8B06 29F8` (MOV EAX, [RSI]; SUB EAX, EDI) is SUB
  EAX, [RSI], EDI, the promoted forms taking one memory source -- which
  is where the population lives: a loaded value on the left of a
  non-commutative op has no legacy single-instruction form. Behind a
  load head ADD, SUB, INC, and DEC belong here too (the LEA fold's head
  is register-to-register), the op itself must not touch memory (no NDD
  form carries two memory operands), the moffs absolute loads are never
  matched (no EVEX re-encoding), and the pair must be adjacent -- across
  a gap the fold would reorder the access and its fault against the
  gap's effects. A register-headed consumer need not be adjacent: the
  fold looks through up to `APX_NDD_WINDOW - 2` intervening
  instructions (six at the default of 8, the measured knee of the yield
  curve; a build-time constant sized for experimentation) that prove
  themselves independent -- straight-line
  code that never touches the copy's register at any width and never
  writes the mov's source -- so a scheduling gap like a flag-zeroing
  XOR, a load, or a store does not hide the pair. Division of labor:
  register and immediate ADD, immediate SUB, and INC/DEC belong to the
  MOV+ADD-foldable-to-LEA finding, which needs no extension, while the
  flags they write die -- lea writes none. While those flags live that
  fold is suppressed and this one takes the exact complement of its
  gate, so exactly one of the two claims any pair (behind a load head
  there is no split: lea cannot see those at all). CL-count
  shifts stay with missing SHLX; and under both extensions the BLSI
  triple's mov/neg prefix defers to the 3 -> 1 BLSI collapse. One
  instruction and one uop fewer and a shorter dependency chain, though
  the 4-byte EVEX prefix can cost two bytes of size on a 32-bit pair

## missing APX SETZU (only with `-m apx`)

* `0F94C0 0FB6C0` (SETZ AL; MOVZX EAX, AL) -- one zero-upper SETZ (APX,
  EVEX ND=1: XED's record models the byte register, the spec zeroes bits
  63:8) writes the 0/1 result zero-extended to 64 bits itself, reading
  the same condition flags, so the widening pair collapses exactly.
  This is the suboptimal-SETcc-zero-extension idiom made foldable: the
  baseline finding is advisory because its fix lives upstream of the
  flag-setter, where a peephole proves nothing, but the zero-upper form
  replaces the pair in place. One matcher serves both, and the
  dispatcher reports exactly one of the two -- this finding with the
  extension, the advisory without it

## missing BLSI (only with `-m bmi1`)

* `89F9 F7D9 21F9` (MOV ECX, EDI; NEG ECX; AND ECX, EDI) -- one BLSI ECX,
  EDI (BMI1) isolates the lowest set bit, collapsing the whole triple: the
  copy exists only because x and -x must coexist, and BLSI reads its
  source directly. Flagged only while CF -- which AND clears but BLSI sets
  to (source != 0) -- and PF -- defined vs undefined -- are dead. Not
  flagged when the copy aliases its source (the AND then computes -x, not
  x & -x) or when the AND lands in the source register (the original
  keeps -x live in the copy)

## missing BLSMSK (only with `-m bmi1`)

* `8D50FF 31C2` (LEA EDX, [RAX-1]; XOR EDX, EAX) -- one BLSMSK EDX, EAX
  (BMI1) builds the mask through the lowest set bit: the BLSR idiom with
  the AND swapped for an XOR, gated the same way (CF and PF dead). ZF
  needs no gate -- BLSMSK hardwires it to 0 where XOR computes it, but
  x ^ (x-1) is never zero. Not flagged when the XOR's destination is the
  decremented register itself (the original keeps source-1 live there)

## missing BLSR (only with `-m bmi1`)

* `8D50FF 21C2` (LEA EDX, [RAX-1]; AND EDX, EAX) -- one BLSR EDX, EAX
  (BMI1) clears the lowest set bit. Flagged only while CF -- which AND
  clears but BLSR sets to (source == 0) -- and PF -- defined vs undefined
  -- are dead; SF/ZF come from the same result either way. Not flagged when
  the AND's destination is the decremented register itself (the original
  keeps source-1 live there)

## missing BTS/BTR/BTC

* `B801000000 D3E0 F7D0 4121C7` (MOV EAX, 1; SHL EAX, CL; NOT EAX; AND
  R15D, EAX) instead of `410FB3CF` (BTR R15D, ECX). A one-bit mask built by
  shifting 1, then ORed (BTS), XORed (BTC), or inverted and ANDed or ANDNed
  (BTR) into a register, is one bit-test instruction. SHLX builds the
  mask the same way. GCC [PR47769](https://gcc.gnu.org/PR47769)
* Never slower: uops.info has BTS/BTR/BTC r, r at one uop on every Intel
  core and two on every AMD one, against at least three for the sequence
  (a SHL by CL alone is two or three on Intel P-cores)
* With a register operand, the bit-test instructions take the offset
  modulo the operand width, which is how SHL and SHLX mask their count at
  32 and 64 bits; the consumer names the mask exactly, so it runs at the
  shift's width. The mask (and, for SHLX, the register holding the 1) must
  be dead afterward, which a RET or call keeps live, and every arithmetic
  flag must be dead, since BTS sets CF to the old bit, leaves ZF alone and
  the rest undefined. No edge may enter inside the sequence. A memory
  consumer is not matched: BTS on memory with a register offset addresses
  a bit string beyond the operand
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 208 in 51
  files, none clang-built. Mesa has 72, its bit-scan loops (radv 21,
  libgallium 18: `... ; and r15d, eax ; bsf edx, r15d`); each libpython
  about 15, `bytes_contains` among them; Intel's media SDK 6

## missing BZHI (only with `-m bmi2`)

* `B9FFFFFFFF C4E269F7C9 F7D1 21F1` (MOV ECX, -1; SHLX ECX, ECX, EDX; NOT
  ECX; AND ECX, ESI) -- one BZHI ECX, ESI, EDX (BMI2) keeps the low n bits,
  four instructions for one. Advisory (`-a advisory`): SHL and SHLX reduce
  the count mod the operand width, while BZHI reads bits 7:0 of the index
  and keeps the whole source at the width or above, so the forms agree only
  for a count below the width -- a range fact no window can show. A C
  compiler knows it and emits BZHI; a JIT for wasm or JavaScript, whose
  shifts are defined mod the width, does not, which is where the idiom
  survives (zlib's bit reader in a JetStream 3 wasm build, 9 sites).
  Withheld while PF -- defined by AND, undefined by BZHI -- may be read.
  The legacy `SHL reg, CL` form matches too. Not flagged when the SHLX
  shifts a different all-ones register (dropping its MOV needs that
  register dead) or the count is the mask register itself. When reported
  it replaces the ANDN finding at the window's NOT, which it subsumes

## missing MOVBE (only with `-m movbe`)

* `8B06 0FC8` (MOV EAX, [RSI]; BSWAP EAX) -- one MOVBE EAX, [RSI] performs
  the byte-swapping load: one instruction instead of two, never larger.
  None of the three instructions touches a flag and only the destination
  register is written, so the fold is exact with no liveness gate at all
  (uops.info: fused-uop-neutral on Intel big cores, half the ops on Zen).
  The store direction is never flagged -- MOVBE [RSI], EAX would leave the
  register un-swapped where the original leaves it swapped -- and neither
  is the moffs absolute form, whose 64-bit address the modrm-only MOVBE
  cannot encode

## missing MULX (only with `-m bmi2`)

* `48F7E2 4889D0` (MUL RDX; MOV RAX, RDX) -- one-operand MUL is pinned to
  fixed registers, multiplying RAX by its operand into RDX:RAX, so a widening
  multiply that wants only the high half spends a second instruction moving
  it out. MULX has no such pinning: one multiplicand implicitly from RDX, the
  other from any r/m, both halves of the product named, and no flags written.
  The pair is MULX RAX, RDX, RAX -- high half to RAX where the MOV was putting
  it, the low half (which the MOV proved dead by overwriting it unread) dumped
  into RDX. Six bytes and two instructions become five and one, with the flag
  write gone. Fires only for `MUL RDX`/`MUL EDX`: MULX's implicit multiplicand
  is RDX where MUL's is RAX, so `MUL RCX` would need a MOV into RDX in front
  and end up back at two instructions -- the condition that takes the corpus
  population from 415 sites to 101. Also requires RDX dead after the pair
  (MULX has no discard encoding for the low half, and RDX is the only home
  available without register allocation) and every arithmetic flag dead (MUL
  defines CF and OF and leaves SF/ZF/PF undefined; MULX writes none). IMUL
  never qualifies -- MULX is unsigned-only, which excludes the 517
  one-operand IMUL sites in the same shape. The MUL is often preceded by a
  `MOV RAX, src` that exists only because MUL demands its multiplicand in RAX;
  MULX takes that operand from any r/m, so applying such a finding frequently
  removes that instruction too, three to one

## missing BSF/BSR dependency break

* `410FBCCC 0F44CF` (BSF ECX, R12D; CMOVE ECX, EDI) -- Mesa's `ffs`. On a
  zero source BSF and BSR leave their destination as it was (AMD documents
  it; Intel calls it undefined and does the same, and this Zen 5 does), so
  the destination is a true input on every core and the scan waits on its
  last writer. `XOR ECX, ECX` first removes the input and changes the
  result only for a zero source, which the CMOVE then replaces. GCC
  [PR128662](https://gcc.gnu.org/PR128662), fixed for GCC 17
* Reported only where the zero case is replaced in view: a CMOVZ into the
  destination at 32 or 64 bits, or a JZ or JNZ whose zero side leaves the
  register dead, with up to three instructions between that neither
  branch, write the flags, nor read or write the destination. Elsewhere
  the code may rely on the destination passing through, LLVM's `mov eax,
  32 ; bsf eax, edi` among them, whose MOV already breaks the dependency.
  Not flagged when the source or an address register is the destination,
  when the preceding instruction redefined it, or for the REP forms, which
  are TZCNT and LZCNT and belong to the POPCNT finding. The XOR's flags are
  dead, since the scan writes every arithmetic flag
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 4,060 in
  108 files. Go has 2,040 in 18 (`math/bits.TrailingZeros64` and `Len64`
  compile to `bsf rdx, rsi ; mov edi, 64 ; cmove rdx, rdi`; rclone 332,
  podman 214), Mesa 1,599 in 13 (libgallium 732, the Radeon Vulkan driver
  207), clang-built code 148 in 5. The census in `tools/shapescan` counts
  1,371 by accepting only an adjacent CMOVZ or branch

## missing POPCNT dependency break

* `F30FB8C1` (POPCNT EAX, ECX) -- on Sandy Bridge through Cascade Lake the
  destination is a phantom input (uops.info measures 3 cycles of latency
  from it), serializing independent counts behind the register's last
  writer. Insert XOR dst, dst just before: the count overwrites the zero
  and rewrites every arithmetic flag, so the insertion is value- and
  flag-invisible. Not flagged when the source is the destination (a real
  dependency the xor would destroy), when memory is addressed through the
  destination, or when the preceding instruction already redefined the
  register -- the mitigation gcc and clang emit. LZCNT and TZCNT (affected
  through Broadwell) are flagged the same way; their legacy aliases
  BSF/BSR are not -- real silicon preserves their destination on a zero
  source, which the xor would change, so they are the
  [missing BSF/BSR dependency break](#missing-bsfbsr-dependency-break),
  reported only where the code replaces the zero case itself

## missing SSE dependency break

*Advisory class: reported only under `-a advisory` or `-a all`. The
rewrite changes the destination's upper lanes and the check assumes, rather
than proves, that nothing reads them; `tools/rwfuzz` found the residue.*

* `F30F5AC1` (CVTSS2SD XMM0, XMM1) -- the legacy scalar SSE instructions
  write only their destination's low element and leave the rest of the
  register standing ("DEST[127:64] (unmodified)" in the SDM), so the
  destination is an input to that merge on every core. Code that keeps
  scalars in vector registers never wants those bits, so the dependency is
  pure latency: the instruction serializes behind whatever wrote the
  register last, however unrelated. Insert XORPS dst, dst just before --
  the low element is overwritten, the upper bits were dead, and vector XOR
  writes no flags, so the insertion is invisible. gcc and clang both emit
  it; llvm carries a pass for it (X86's BreakFalseDeps). Flagged for
  CVTSI2SD/SS, CVTSS2SD, CVTSD2SS, SQRTSD/SS, ROUNDSD/SS, RCPSS and
  RSQRTSS. Not flagged when the source is the destination (a real
  dependency the xor would destroy), for the VEX and EVEX forms (whose
  third operand names the merge source outright -- the fix there is to
  choose that operand, a different rewrite reported separately as a stale
  VEX merge operand), when the preceding
  instruction already rewrote the whole register, whether by a
  same-register vector XOR or by any full producer, or when a same-register
  vector XOR reaches it on every path with no write to the register since,
  at any distance and across forward branches (a backward branch, a call,
  an ENDBR64, or an instruction after a jmp or ret that no seen branch
  targets clears that knowledge). ADDSD and the other
  scalar arithmetic merge identically and are never flagged: their
  destination is a genuine source operand, the same real-versus-phantom
  input distinction that keeps BSF/BSR out of the POPCNT check. A memory
  source needs no exception, unlike POPCNT's -- the address is built from
  general-purpose registers a vector zero idiom cannot disturb

## stale VEX merge operand

* `C5EA5AD1` (VCVTSS2SD XMM2, XMM2, XMM1) -- the VEX and EVEX three-operand
  forms of the same scalar family name the merge source outright, so
  passing the data source (or a register known dead) as that operand makes
  the destination a pure output at no cost: the fix is operand
  substitution, not insertion, and the fixed encoding is the same length.
  Flagged when the merge operand is neither the data source nor freshly
  rewritten (the same suppression window as the SSE check). This includes
  the destination-as-merge shape above and assemblers that fill vvvv with
  the "unused" 1111b pattern on an instruction that reads vvvv, which
  names xmm0 and silently serializes behind its last producer --
  SpiderMonkey's JIT emitted exactly that for every Math.floor
  (VROUNDSD XMM15, XMM0, XMM1, 1). For the integer conversions there is
  no XMM source to reuse, so as with the legacy forms only a fresh merge
  register is clean. Masked EVEX forms are skipped

## merging scalar move

*Advisory class: reported only under `-a advisory` or `-a all`. The
rewrite changes the destination's upper lanes and the check assumes, rather
than proves, that nothing reads them; `tools/rwfuzz` found the residue.*

* `F20F10CA` (MOVSD XMM1, XMM2) -- between registers MOVSS and MOVSD copy
  one element and merge the rest, the legacy forms from the destination's
  old value and VMOVSS/VMOVSD from their explicit vvvv operand, so a move
  that meant "copy the scalar" pays the same false dependency as the
  family above. Unlike the conversions the instruction itself is
  avoidable: MOVAPS copies the whole register a byte shorter (VMOVAPS at
  the same length), reads nothing but its source, and is eliminated at
  rename on current cores, which a merging move -- a real two-input uop
  -- never is. Flagged when the merge input is neither the data source
  nor freshly rewritten (the family's suppression window). The register
  form is also SSE2's idiom for a genuine two-source blend, the one
  consumer of these merge semantics that means them and the one place
  MOVAPS would corrupt the result, so this check alone adds a forward
  gate: a downstream read of the destination wider than the moved element
  -- git's gcc-vectorized loops movss-merge a recomputed lane and
  immediately movq-store both lanes -- proves the merged lanes live and
  suppresses, while a scalar-width consumer or an escape (glibc's fmax
  moves the chosen argument to the return register and returns) leaves
  the finding standing. A blend whose vector consumer sits past a branch
  or beyond the lookahead is still misflagged -- the accepted, narrowed
  residue of an advisory. The memory forms zero the upper lanes and are
  never flagged; masked EVEX forms are skipped

## merging narrow move

* `8A06` (MOV AL, [RSI]) -- the general-purpose sibling: an 8- or 16-bit
  register-destination MOV (a load or a register copy) writes only the
  low bits of its parent and merges the rest, and on every current core
  that merge is a real input -- Sandy Bridge's separate low-byte renaming
  was dropped in Haswell, and AMD never renamed partials, so the narrow
  write itself serializes behind the register's last producer, however
  unrelated. MOVZX (or MOVSX where the sign is wanted) performs the same
  load or copy writing the register whole: one uop either way, the byte
  forms one byte longer, the word forms the same length (the 66 prefix
  trades for the 0F escape), the dependency gone. Unlike the vector
  family the soundness condition is exactly computable, so this is a
  gated equivalence rewrite, not an advisory: flagged only when the bits
  at and above the written width are provably dead (register liveness at
  the matching boundary), which silences the deliberate byte-packing
  merge -- it reads the parent wide downstream -- and every escape,
  since a narrow value crossing a RET or branch may be the low end of a
  register whose upper bits carry real data. Store forms write no
  register; immediate sources are a different trade (three extra bytes,
  and the 16-bit-immediate shape is already the LCP finding); a
  high-byte destination has no extending spelling (reading AH as a
  source stays the efficient extraction and is never flagged); the
  same-register copy is redundant MOV reg, reg; a load whose next
  instruction extends it in place is load foldable into extend, and one
  whose next instruction compares it and lets it die is load foldable into
  compare; and
  8/16-bit arithmetic merges identically but has no same-cost full-width
  spelling with its flags and width semantics, so nothing sound can be
  suggested there

## missing SHLX/SHRX/SARX (only with `-m bmi2`)

* `D3E0` (SHL EAX, CL) -- SHLX EAX, EAX, ECX (BMI2) shifts without touching
  any flag, dropping the flag-merge uops CL-count shifts cost on Intel
  cores, and takes its count from any register. Flagged only while every
  arithmetic flag is dead (the CL form writes them all for a nonzero count;
  the BMI2 forms write none) and, for 32-bit forms, while the destination's
  upper half is dead -- the SDM leaves a count-0 shift writing nothing,
  where SHLX always zero-extends

## MOV constant foldable

* `B905000000 01C8` (MOV ECX, 5; ADD EAX, ECX) -- the constant folds into the
  next instruction's immediate: ADD EAX, 5. Applies to ADD/SUB/ADC/SBB/AND/OR/
  XOR/CMP/TEST/MOV that use the register as a source, when it is dead after the
  fold and the constant fits the immediate (gated by register liveness)

## MOV+ADD foldable to LEA

* `89F2 01FA` (MOV EDX, ESI; ADD EDX, EDI) -- the two are the non-destructive
  three-operand LEA EDX, [RSI+RDI], saving the MOV, when the arithmetic flags
  ADD would set are dead (gated by flag liveness)
* `89F2 83C205` (MOV EDX, ESI; ADD EDX, 5) -- an immediate addend folds the
  same way, as LEA EDX, [RSI+5]; SUB negates the displacement and INC/DEC
  are the implied +/-1 forms, which -- like LEA -- leave CF untouched, so
  only the flags they do write gate them. The pair need not be adjacent:
  the fold shares the missing-APX-NDD check's window and independence
  proof (`APX_NDD_WINDOW`), looking through instructions that neither
  touch the destination nor write the source, which keeps the division
  of labor with that check -- these pairs fold to LEA while the flags
  die, to an NDD op while they live -- exact at every distance. The
  finding is reported at the MOV, the instruction that disappears, but
  the LEA takes the ADD's place, and for a gapped pair that placement is
  what makes it correct: only the source's read moves later, which the
  window's independence proof covers, while the addend is still read
  where the ADD read it. Writing the LEA at the MOV instead would hoist
  the addend's read above anything between them -- in `MOV RCX, R12;
  MOV RBX, [RSP+0x70]; ADD RCX, RBX` (a Go site) it would read RBX
  before the load

## MOV+AND foldable to TEST

* `89EA 83E20F 75xx` (MOV EDX, EBP; AND EDX, 0xF; JNE) instead of
  `F7C50F000000 75xx` (TEST EBP, 0xF; JNE), or `40F6C50F` once
  [oversized TEST immediate](#oversized-test-immediate) has its say. TEST
  sets the flags from the AND of its operands exactly as AND does, so a
  copy that is ANDed only to be branched on is a TEST of the original. GCC
  [PR122533](https://gcc.gnu.org/PR122533)
* The MOV copies b into a, the AND names a exactly, and X is an
  immediate, a register other than a, or a memory operand whose address
  does not use a. The AND's result must be dead, down both sides of a Jcc
  that follows (a RET or call keeps it live), and no edge may enter at the
  AND. The flags must be read: an unread pair is dead code, not a TEST. A
  negative imm8 (`and eax, -16`) is left alone, since TEST has no
  sign-extended imm8 and its imm32 would make the result a byte longer
  than the pair
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 4,522 in
  57 files. 4,235 are in 23 clang-built files, about 400 in each copy of
  libclang-cpp and libclang (`mov eax, edx` begins 2,739 of all the
  sites), and Mozilla's libxul has 126. Of the GCC-built rest, each
  WebKitGTK has 49

## MOV copy foldable

* `4D89CB 4D89DF 49C1EF0C 4D31DF 478D1C27` (MOV R11, R9; MOV R15, R11; SHR
  R15, 12; XOR R15, R11; LEA R11D, [R15+R12]) -- V8's stub-cache hash in
  `LoadIC_Megamorphic`: R11 is a copy of R9 that is read twice and then
  overwritten, and R9 is intact throughout, so both readers can read R9 and
  the copy disappears (MOV R15, R9; SHR R15, 12; XOR R15, R9; LEA ...). A
  copy of a copy (MOV RBX, RAX; MOV RCX, RBX, RBX then dead) is the
  one-reader case. The walk past the copy is bounded by the
  missing-APX-NDD window (`APX_NDD_WINDOW`) and ends at the first write of
  the copy, which must overwrite all of it without reading it, or at a
  conditional branch past which the copy is dead down both successors. On
  the way, every read of the copy must be an explicit operand -- an
  implicit one, such as a shift's CL, has a fixed register -- no
  instruction may write the source, and none may transfer control; a
  direct branch onto the span reaches the readers without the copy and
  refuses it. A 32-bit copy zero-extends, so its readers may read it at
  most 32 bits wide and not as an address register; an 8-bit reader in an
  instruction that also names AH-DH is refused, since the source's low
  byte may need a REX prefix those registers exclude; a 16- or 8-bit copy
  merges into its destination and is never this finding; and a copy of RSP
  is refused, because XED spells a push's update of RSP with a
  pseudo-register. Weighted by a JetStream 3 profile (`tools/jitperf.py`),
  the finding names 1.5% of the instructions V8's bytecode handlers execute
  (`MOV RDX, RBP` in `Ldar` and `Star`) and 0.5% of its builtins', but
  almost none of TurboFan's JavaScript code; clang's bash and glibc have 4
  sites each

## MOVZX/MOVSX to 16-bit register

* `66 0FBE 16` (MOVSX DX, BYTE PTR [RSI]) instead of `0FBE16` (MOVSX EDX,
  BYTE PTR [RSI]). Into a 16-bit register the extension writes bits 0-15
  and merges bits 16-63 from the old value, a dependency on whatever last
  wrote the register, as for the [merging narrow move](#merging-narrow-move).
  The 32-bit destination performs the same extension and writes the whole
  register, and drops the 66 prefix. GCC
  [PR125636](https://gcc.gnu.org/PR125636), fixed for GCC 17
* The two agree in bits 0-15 and nowhere above, so the finding needs bits
  16-63 dead: the same walk the merging narrow move makes, at boundary 16,
  which a RET, branch or call keeps live. No flags are written
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 1,395 in
  215 files, none clang-built and every one a `MOVSX`; GCC never emits a
  16-bit `MOVZX`, since the 32-bit one is free. 1,303 are byte loads,
  and 680 sit in functions whose mangled names take `char16_t`: `char`
  widened in a copy loop, such as LibreOffice's `OUString` from an ASCII
  literal. LibreOffice has 814 in 124 files (158 in libunoidllo, about 90
  in each VCL plugin), Node 78, Mozilla's libxul 62, FFmpeg's libavcodec
  54. The
  census in `tools/shapescan` counts 945 with a coarser liveness model

## OR foldable into memory (only with `-m v8`)

* `8B4E6B 4C09F1 448B414F` (MOV ECX, [RSI+0x6B]; OR RCX, R14; MOV R8D,
  [RCX+0x4F]) -- V8's pointer decompression: a 32-bit compressed field is
  loaded (zero-extending) and merged with the cage base in R14, then used as
  a base. The OR is an ADD in disguise, because the cage base is 4 GB aligned
  and the loaded value fits in 32 bits, so the two share no set bits; the
  consumer's addressing mode carries the sum for free: MOV R8D,
  [R14+RCX*1+0x4F]. This is the ADD-foldable-into-memory check with a
  different producer, and it inherits every gate of that check (adjacency,
  a single index, dead flags, a dead destination, no incoming edge onto the
  consumer). What it adds is the disjointness proof: the merged register
  must be R14, the immediately preceding instruction must write the
  destination as a 32-bit register (which zero-extends), and no direct edge
  may land on the OR to bypass that write. The alignment of R14 is the one
  thing the bytes cannot prove, which is why the check is off without `-m
  v8`. V8 switched this sequence from ADD to OR in 2026-08 (commit
  2cdd6c55d1a); against JetStream 3 the ADD form had been the second most
  frequent finding of all. Measured on V8 15.5's JIT output for JetStream
  3's Kotlin compose benchmark, 6,851 of the 15,457 cage ORs in Liftoff code
  fold; of the rest, all but 61 fail the adjacency gate (the pointer is
  consumed later than the next instruction, or compared or stored rather
  than dereferenced), not the zero-extension proof.

## oversized ADD/SUB 128

* `05 80000000` instead of `83E8 80` (ADD EAX, 128 -> SUB EAX, -128)
* `2D 80000000` instead of `83C0 80` (SUB EAX, 128 -> ADD EAX, -128)

## oversized ADD/SUB one

* `83C0 01` instead of `FFC0` (ADD EAX, 1 -> INC EAX, when CF is unused)
* `836B10 01` instead of `FF4B10` (SUB DWORD [RBX+0x10], 1 -> DEC DWORD [RBX+0x10])
* The long-standing advice runs the other way -- "always use ADD and SUB
  instead of INC and DEC" (Agner Fog, *microarchitecture.pdf*) -- because
  INC and DEC write every arithmetic flag but CF, so a later read of CF
  together with them has to join two sources: a multi-cycle partial-flags
  stall through Core 2, and from Sandy Bridge an extra µop, still present on
  Haswell, whose example is exactly `inc eax ; jbe L1`. That cost lands only
  when something downstream reads CF, which is the very condition the CF
  gate above rules out: every finding emitted here has CF provably dead
  before its next write, so no reader spans the two halves and no merge is
  inserted. The gate that makes the rewrite correct is what makes it free

## oversized AND mask

* `0FB707 25FEFF0000` (MOVZX EAX, word [RDI]; AND EAX, 0xFFFE) instead of
  `0FB707 83E0FE` (AND EAX, -2) -- the load left bits 31:16 zero, so the
  mask's bits there are don't-cares, and setting them makes it a
  sign-extended imm8. Clearing them serves where what is left is below
  0x80. Three bytes, two from the accumulator's short form, one from a
  16-bit `AND`, which also loses its length-changing prefix; `AND AX,
  imm16` ties and is not reported
* The result is the same value, so every flag is too, and nothing has to be
  dead: that is what this has over "oversized AND/OR/XOR immediate", whose
  byte-register form changes ZF, SF and the upper bits
* The zeros come from the producer's destination, as a mask: `MOVZX` from 8
  or 16 bits, an immediate `AND`, an immediate `SHR`, and `SETcc`. An 8- or
  16-bit write says nothing of the bits above it (`MOVZX AX, BL` leaves
  bits 31:16 alone), and a 32-bit one zeroes 63:32, so a 64-bit `AND`
  qualifies after a 32-bit producer. Up to eight instructions may sit
  between the two, none writing the register at any width or leaving the
  straight line, and no edge may enter after the producer
* A mask the known zeros make all ones is left alone: that `AND` is
  redundant, which is "redundant zero-extension" and "suboptimal AND
  immediate". So is one the byte register would carry, and one that
  already fits an imm8
* Measured on 2026-12-23 over a Fedora 45 sample (TODO.md, "Immediate
  narrowing and known bits", says what is in it): 1,773 in 148 of 7,778
  files and 708M instructions. Chromium has 751, Mesa's libgallium 113,
  libnettle 64, QtWebEngine 56, OpenJDK's libmlib_image 47, SVT-AV1 45,
  and postgres, libnode and Qt6Pdf 35 each; libjvm has 15, Go's compiler
  16, and Rust's coreutils and cargo none. Of 153,993 producer-and-`AND`
  pairs, 151,634 have no choice of the don't-care bits that fits an imm8
  and 553 have an edge entering between the two
* Outside Fedora: a clang build of V8's d8, 789 in 8.2M instructions, 745
  of them `MOVZX r32, word [m]` then `AND r32, 0xFFFE` or `0xFFC0`, the
  instance-type range checks; a clang build of SpiderMonkey's shell,
  none. V8's own JIT on JetStream 3, 136 in 15.3M, mostly `MOVZX r32,
  byte [m]; AND r32, 0xFC`
* rwfuzz plants each producer in front of an `AND`, finds the zeros from
  the nearest earlier write of the register, and checks that the rewrite
  assembles to the imm8 form's length

## oversized AND/OR/XOR immediate

* `48 81CE C8000000` (OR RSI, 0xC8) instead of `40 80CE C8` (OR SIL, 0xC8)
  -- the bits an operation can change are the immediate's ones for `OR` and
  `XOR` and its zeros for `AND`, and when they all lie in the low byte the
  byte register carries the same operation in an imm8. `AND RSI, -200`
  becomes `AND SIL, 0x38`; `XOR EAX, 0x80` becomes `XOR AL, 0x80`, five
  bytes to two
* When they lie in the low word and the word's immediate fits a
  sign-extended imm8, the 16-bit form does: `48 25 0000FFFF` (AND RAX,
  -0x10000) becomes `66 83E0 00` (AND AX, 0). A 16-bit form that would need
  an imm16 is not offered, as it pays the length-changing prefix stall. An
  immediate that already fits an imm8 at full width is "oversized
  immediate"'s finding
* ZF and SF come from the narrow result, so both must be dead. CF and OF are
  cleared and PF is taken from the low byte at every width. A 32-bit
  operation zeroes bits 63:32 where the narrow one keeps them, so they must
  be dead too. Memory operands are not matched, as narrowing changes the
  access width
* The narrow write merges into the full register. The operation reads it
  anyway, so no dependency is added, and Haswell onward and AMD pay nothing.
  Sandy Bridge and Ivy Bridge add a merging uop at the next full-width read
* LLVM #134474 (the byte form) and #43814 (the word form). Across the Fedora
  corpus, 25,356 in 284 files: libclang-cpp 20 1,785, Chromium 1,464,
  Mozilla's libxul 1,456, Fedora's libxul 775, libLLVM 23 425. The common
  shapes are `OR r64, 0x80`, `XOR r32, 0xC0` after `BSR` (clang's
  count-leading-zeros), and `AND r64, -256` or `-65536`. GCC emits the
  narrow form itself: bash and libstdc++ none, libc 11, all in hand-written
  string functions

## oversized branch displacement

* `E9 00000000` instead of `EB 03` (JMP rel32 that fits in rel8)

## oversized CMP 128

* `3D 80000000 72xx` (CMP EAX, 128; JB) instead of `83F8 7F 76xx` (CMP EAX,
  127; JBE) -- 128 is one past the sign-extended imm8's ceiling, and "below
  128" is "at most 127". `JAE` becomes `JA`, and the signed `JL`/`JGE` become
  `JLE`/`JG`. -129 is the mirror: `CMP x, -129; JBE` is `CMP x, -128; JB`,
  and `JA`, `JLE`, `JG` likewise. Two or three bytes; one for a 16-bit compare,
  which also loses its length-changing prefix, and none for `CMP AX, 128`,
  whose accumulator form ties
* The branch decides the same for every value, but the flags it leaves do
  not, so every arithmetic flag must be dead on both successors, and no edge
  may enter at the branch (as for "suboptimal CMP one"). Only a `Jcc`
  directly after the compare is matched, not `SETcc` or `CMOVcc`. A memory
  operand keeps its access and is matched
* LLVM #10156 and #122383. Across the 7,403-file Fedora corpus, 17,538 in
  917 files, nearly all `CMP r, 0x80`: Chromium 3,411, uv 833, Mozilla's
  libxul 623, libLLVM 20 364, Fedora's libxul 343, OpenSSL's FIPS module 324.
  It is an LLVM and Go habit: Rust's `char::len_utf8` (`CMP ESI, 0x80; JB`,
  then 0x800 and 0x10000) is in every Rust binary, and Go's compiler emits
  the same for `x < 128`. GCC folds it itself: libc 3 (`__spawni_child`'s
  loop exit), bash and libstdc++ none. OpenSSL's hand-written assembly
  carries its own (libcrypto 29, `poly1305_blocks_avx`'s `CMP RDX, 128`)

## oversized CMP after SHR

* `48C1EB2F 81FBFCFF0100` (SHR RBX, 47; CMP EBX, 0x1FFFC) -- a logical shift
  leaves a field under zeros, and a constant at the top of that field needs
  an imm32. `SAR` leaves the same field sign-extended, where that constant is
  a small negative number: `48C1FB2F 83FBFC` (SAR RBX, 47; CMP EBX, -4).
  Reported at the shift, which keeps its length; each such compare loses three
  bytes, or two from the accumulator's short form
* Sign extension from the field's top bit is one-to-one and keeps the
  unsigned order, so ZF and CF come out of the new compare as they did from
  the old: `JE`/`JNE` and the unsigned conditions, `SETcc` and `CMOVcc`
  alike, are unchanged. SF, OF and PF do not carry over, so a signed
  condition after the compare suppresses the finding, as does any read of the
  shift's own flags
* Every use of the shifted register must be such a compare, with its constant
  inside the field, until the register is redefined in full: the walk follows
  both sides of a direct `Jcc` and through a direct `JMP`, and gives up at a
  call, an indirect branch or a branch out of the function. A `RET` ends it
  for a register no ABI returns or preserves. A 64-bit shift must leave fewer
  than 32 bits, or the constant would not fit CMP's imm32
* It is the type-tag test of a NaN-boxed value. Mozilla's clang-built libxul
  has 972, nearly all a shift by 47 (the tag) or 49 (null-or-undefined);
  libLLVM 10; none in the GCC builds of libc, bash, libcrypto, libpython3.15
  and libstdc++. SpiderMonkey's JIT under JetStream 3: Ion 25,417, Baseline
  6,971. The JIT emits about 183,000 such pairs there, and the rest split the
  tag into a scratch register that a bailout path leaves unproven

## oversized displacement

* `8B 83 10000000` instead of `8B 43 10` (MOV EAX, [RBX+0x10]; disp32 that fits in disp8)

## oversized EVEX encoding

* `62F1FD286FCA` instead of `C5FD6FCA` (VMOVDQA64 YMM1, YMM2 -> VMOVDQA;
  without an opmask, broadcast, rounding, 512-bit length, or xmm16-31,
  the 4-byte EVEX prefix wastes 1-2 bytes over VEX). The demotion is proved
  by re-encoding through XED and comparing lengths, so a form VEX cannot
  express suppresses itself. A shorter encoding is not enough on its own,
  though: for a few families the VEX spelling is a *later* extension with
  its own CPUID bit rather than the older encoding of one feature --
  AVX512\_IFMA against AVX\_IFMA (VPMADD52LUQ/HUQ), AVX512\_VNNI against
  AVX\_VNNI (VPDP\*), AVX512\_BF16 against AVX\_NE\_CONVERT -- where the
  rewrite would fault on the very parts the EVEX form targets. The
  re-encoded instruction is decoded back and rejected on those ISA sets,
  which lets XED name the feature instead of the check inferring it

## oversized immediates

* `81C0 01000000` instead of `83C0 01` (ADD EAX, 1)
* `68 01000000` instead of `6A 01` (PUSH 1)
* `66 81C1 1200` instead of `66 83C1 12` (ADD CX, 0x12; imm16 narrows to the
  sign-extended imm8 the same way, except for AX, whose accumulator form
  already ties it)

## oversized LEA width

* `48 8D0411` instead of `8D0411` (LEA RAX, [RCX+RDX] -> LEA EAX, [RCX+RDX]) --
  both forms store the same low 32 address bits; they differ only in bits
  63:32, which the 64-bit form fills with the address's upper half and the
  32-bit form zeroes. When those bits are dead (gated by register liveness,
  with no backward zero-extension escape -- the rewrite still writes the
  register, so a predecessor's zeroing proves nothing about the new
  address's upper half) the REX.W byte is pure waste. Flagged only when W is
  the sole REX payload; an extended register in any slot keeps the prefix.
  Compilers emit this constantly for arithmetic that is immediately
  truncated: `lea rdx, [rax+5]; and edx, 0x3f`

## oversized MOV encoding

* `C7C0 01000000` instead of `B8 01000000` (MOV EAX, 1)
* `48 C7C0 01000000` instead of `B8 01000000` (MOV RAX, 1; the 32-bit form zero-extends)

## oversized TEST immediate

* `A9 01000000` instead of `A8 01` (TEST EAX, 1 -> TEST AL, 1; TEST has no
  sign-extended imm8 form, and a mask within the low seven bits sets
  identical flags at byte width)
* `A9 00030000` instead of `F6 C4 03` (TEST EAX, 0x300 -> TEST AH, 3) -- a
  mask within bits 15:8 fits the high-byte register, for RAX, RBX, RCX and
  RDX, the only four with one. Two to four bytes. ZF is the same; PF is not
  (the wide result's low byte is zero), and SF is not when the mask has bit
  15 and the operand is wider than 16 bits, so the finding is gated on those
  being dead, looking through the JZ/JNZ that almost always follows. It is
  a read, so the partial-register cost of writing AH does not arise: Zen 5
  runs both forms in the same cycles and macro-ops. GCC emits the narrow
  form itself (199 in libc); clang and Go do not. libxul 668, go 19, libc 10,
  ld.so 2. See
  [issue #20](https://github.com/gaul/x86lint/issues/20), whose write half
  -- `AND`/`OR`/`XOR` on AH -- is not reported: it needs the flags dead, the
  upper half proven zero for the 32-bit forms, and a per-core answer on the
  merge cost

## oversized TEST memory immediate

*A rewrite on a frame slot. On any other memory it is advisory class:
reported only under `-a advisory` or `-a all`.*

* `F7442408 00010000` (TEST dword [RSP+8], 0x100) instead of `F6442409 01`
  (TEST byte [RSP+9], 1) -- `TEST` has no sign-extended imm8 form, so a
  mask that lies within one byte of a memory operand is shorter as a byte
  `TEST` of that byte. Three bytes at 32 bits, three or four at 64, two at
  16 bits, which also loses the length-changing prefix; less where moving
  the displacement by k pushes it out of a disp8, and not reported where
  that leaves nothing. The register half is
  [oversized TEST immediate](#oversized-test-immediate)
* ZF is the same, and CF and OF are zero at any width. PF is not when the
  byte is not the lowest (the wide result's low byte is zero), and SF is
  not when the mask has its byte's top bit and that is not the operand's,
  so the finding is gated on those being dead, looking through the JZ/JNZ
  that almost always follows. A low-byte mask below 0x80 needs no gate
* The byte read lies inside the wide one, so it cannot fault where the
  wide one does not, and it forwards from any store that covers it.
  RIP-relative operands and 32-bit addresses are left alone
* What the bytes cannot show is whether the width of the read is meant: a
  device register, or a field another thread updates. A frame slot (RSP,
  or RBP once the prologue has made it the frame pointer, no index) is
  neither, and is reported as a rewrite; everything else is advice, the
  same line "oversized TEST immediate" holds by refusing memory outright
* Measured on 2026-12-23 over a Fedora 45 sample (TODO.md, "Immediate
  narrowing and known bits", says what is in it): the default scan reports
  1,242 frame slots in 51 of 7,778 files and 708M instructions. Chromium
  has 278, perl's `re.so` 195, the libxul of Thunderbird and of Firefox
  128 and 115, QtWebEngine 75, dav1d and each of the two libmozavcodec 68,
  each WebKitGTK 37, and Rust's coreutils and cargo 11 and 8
* With the advisory sites, sized in `tools/shapescan` over the same
  files: 26,387 in 117 files, 16,501 of them in QtWebEngine, 4,346 in the
  two libxul, 1,657 in libnode and 727 in Qt6Pdf. It is not one compiler's
  habit: perl's `re.so` has 470 and libX11 87, `TEST qword [rdi+0xf8],
  0x10` among them. Go has none, since it emits `TESTB` itself. Of 51,756
  sites, 22,521 have a mask spanning bytes, 2,294 have PF or SF live and
  554 are RIP-relative
* Outside Fedora: 173 in clang builds of V8's d8 (149) and SpiderMonkey's
  shell (24), 58 of them frame slots. V8's JIT has 89 over JetStream 3,
  all advisory, 83 of them `TEST dword [m], 0x1000000`
* rwfuzz plants the shape on frame slots, with masks that span bytes and
  consumers that read PF or SF among them, and runs the byte `TEST` against
  the original

## oversized VEX displacement (only with `-m avx512`)

* `C5F810B080000000` (VMOVUPS XMM6, [RAX+0x80]) instead of `62F17C08107008`
  -- EVEX's prefix is one or two bytes longer than VEX's, but EVEX scales a
  disp8 by the memory operand's tuple size N, so a displacement that is a
  multiple of N within -128\*N..127\*N takes one byte where VEX needs four:
  one byte saved under the two-byte VEX prefix, two under the three-byte.
  LLVM's EVEX-to-VEX compression does not weigh this (LLVM #206963). Opt-in
  because the EVEX form of a 128- or 256-bit operation needs AVX512VL, and
  most VEX code is an AVX2 path that cannot assume it
* Rather than tabulate twins and tuple types, the check builds the EVEX
  encoding from the VEX fields (no opmask, broadcast or zeroing; both W
  values, since VEX often ignores W where EVEX fixes it) and lets XED
  decide: the candidate must decode under its Skylake-SP chip, which holds
  it to the `-m avx512` subsets (AVX-VNNI's EVEX twin, AVX512\_VNNI, is
  refused), as the same iclass at a shorter length, and must disassemble
  exactly as the original. That last comparison is what refuses the
  compares (VPCMPEQ\*, VPCMPGT\*, VCMPPS and kin), whose EVEX forms keep
  the iclass but write an opmask; VPAND and its kin fail earlier, being
  VPANDD/VPANDQ under EVEX. RIP-relative and base-less addressing have no
  disp8 form and are skipped
* Across the 7,403-file Fedora corpus, 182,688 sites in 144 files would save
  223,989 bytes: OpenBLAS 29,560, Chromium 16,306, libjxl 11,214, FFTW
  10,384 (and 9,887 single-precision), libxul 8,235. Nothing there is built
  for x86-64-v4, so these count what the assertion would allow, mostly in
  AVX2 dispatch paths; restricted to functions that already contain EVEX
  code, shapescan counts 19,919 in 36 files (see TODO.md). Every one of the
  57,557 distinct encodings reported was reassembled by GNU as with
  `{evex}` and came out 1 or 2 bytes shorter with the same disassembly

## oversized VEX encoding

* `C4E17D6FCA` instead of `C5FD6FCA` (VMOVDQA YMM1, YMM2; the three-byte VEX
  prefix wastes a byte when the two-byte form's map/W/register constraints
  are met)

## oversized XCHG encoding

* `87C8` instead of `91` (XCHG EAX, ECX; the 90+r accumulator form is one byte)

## redundant ADD/SUB zero

* `83C0 00` (ADD EAX, 0) -- use TEST or remove (flag-exact; the 32-bit
  form's zero-extension is gated by register liveness)

## redundant AND immediate

* `83E0 FF` instead of `85C0` (AND EAX, -1 -> TEST EAX, EAX; an all-ones mask
  sets identical flags; the 32-bit form's zero-extension -- GCC's fused
  zero-extend-and-test -- is gated by register liveness)

## redundant bit-scan default

* `41B840000000 F34C0FBCC6` (MOV R8D, 0x40; TZCNT R8, RSI) -- a compiler
  writing the operand size into a register before a bit scan is supplying
  the zero-source answer by hand. That idiom exists because `BSF` and `BSR`
  leave their destination *undefined* when the source is zero, and real
  silicon preserves it, which is exactly what the sequence relies on.
  `TZCNT` and `LZCNT` have no such hole: they are defined to return the
  operand size and they write the destination unconditionally, so for those
  two spellings the MOV is dead outright. The constant carries its own
  proof, being equal to the width the instruction already returns.
* "Dead" needs two conditions the constant does not carry, both found by
  `tools/rwfuzz` (246 of 1,511 findings mismatched at 10,000 programs). The
  scan must not read the MOV's register: `MOV RCX, 64; TZCNT RCX, RCX`
  counts the 64, and an address formed from RCX loads through it. And the
  scan's write must cover the MOV's: a 16-bit `TZCNT CX, SI` writes bits
  15:0 only, so after `MOV ECX, 16` the zeroes in bits 63:16 are the MOV's,
  and deleting it would leave whatever RCX held before. `MOV CX, 16` in
  front of the same scan is still dead
* `BSF` and `BSR` are never matched, for the reason that makes this sound at
  all: their preserved destination is the mechanism, so the same MOV in
  front of one is load-bearing. The two are easy to tell apart by the
  constant, which is the answer in one case and a sentinel in the other --
  `mov ecx, 0x7f ; bsr rcx, rdx ; xor ecx, 0x3f` computes `63 - index`, and
  127 exclusive-ored with 63 gives 64 for the zero case.
* **The same MOV is also the false-dependency break**, which is why this
  needs a target rather than a liveness proof. `TZCNT` and `LZCNT` treat
  their destination as a phantom input through Broadwell, the same erratum
  class as `POPCNT`'s, and a `mov r32, imm32` is a full write with no input,
  so it cuts the chain. The shipped dependency-break check says as much and
  declines to flag a site "when the preceding instruction already redefined
  the register -- the mitigation gcc and clang emit". Two checks fighting
  over one instruction is worse than either finding, so this one reports only
  where the erratum is gone (`-t skylake` and later, and `-t zen`) and the
  dependency-break check drops its bit-scan arm on exactly those targets.
  The two gates are complementary halves of one fact.
* Measured: **305 sites in libxul** and none in the rest of the corpus, all
  of them under a target that has the fix. Every site dumped has the constant
  exactly equal to the operand size -- 108 of 108 sampled, 81 at 64 and 27 at
  32, with no exceptions -- which is what makes the width test a proof rather
  than a heuristic. The 1,067 `BSR` sites in the same shape carry a sentinel
  and are correctly not matched

## redundant CMOVcc reg, reg

* `480F44C0` (CMOVE RAX, RAX) -- a conditional move naming one register
  twice moves a value onto itself: it reads the flags and changes nothing.
  The 16- and 64-bit forms are pure no-ops.
* The 32-bit form is not, quite. CMOVcc writes its destination whether or
  not the condition holds, and a 32-bit write zero-extends, so deleting it
  is sound only while bits 63:32 are dead (register liveness, with the
  backward escape licensed because the rewrite deletes the write rather
  than replacing it -- cf. redundant MOV reg, reg).
* The memory form never matches and could not: it carries no second
  register, and it loads unconditionally, so it is not a no-op at all.
* 3 sites in libxul and none elsewhere in the corpus

## redundant CMP after ADD

* `4883C002 4883F802 73xx` (ADD RAX, 2; CMP RAX, 2; JAE) -- the sum is
  below an addend exactly when the ADD carried, so the CMP is deleted and
  the JAE reads the ADD's CF. Also `CMP X, a ; JA`, which becomes JB, and
  the old value kept in a copy (`MOV RCX, RAX; ADD RAX, RDX; CMP RAX, RCX`).
  GCC [PR30315](https://gcc.gnu.org/PR30315). Up to eight instructions may
  sit between the ADD and the CMP
* Only CF carries over; every other flag differs. So the readers, up to
  the first full flag write or through the first Jcc, must all be CMOVcc,
  SETcc or Jcc testing B or AE (A or BE for the reversed compare), the
  flags dead past them on every successor, and an instruction that writes
  only some flags refuses. The ADD and CMP name the same registers at one
  width, X is the same register or an equal immediate, nothing between
  writes a flag, the sum, X or the copy, and no edge enters after the ADD
  through the readers. It yields to
  [MOV+ADD foldable to LEA](#movadd-foldable-to-lea), whose LEA sets no
  carry
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 6,436 in
  104 files. Chromium has 5,532, its checked arithmetic (`add rax, 2 ; cmp
  rax, 2 ; jae`); Rust's overflow checks give uv 110 and libchewing 78;
  Mozilla's libxul has 68 and each WebKitGTK 64

## redundant CMP after SUB

* `4889D0 4C29C0 4C39C2` (MOV RAX, RDX; SUB RAX, R8; CMP RDX, R8) -- the
  copy minus R8 already compared RDX with R8: SUB sets every arithmetic
  flag exactly as CMP does, so the CMP is deleted and its readers read
  the SUB's flags. The mirror of
  [CMP foldable into SUB](#cmp-foldable-into-sub), and GCC
  [PR92592](https://gcc.gnu.org/PR92592). Up to eight instructions may sit
  between the SUB and the CMP
* The MOV copies c into a, and the SUB names a and the CMP names c
  exactly, so all three share a width. Both subtract the same X: the same
  register, which is neither a nor c, or immediates equal at that width.
  Between the SUB and the CMP nothing may write a flag, c or X, or
  transfer control, and no edge may enter at the SUB or anywhere through
  the CMP. A compare nothing reads is left to
  [dead compare](#dead-compare). Where
  [MOV+ADD foldable to LEA](#movadd-foldable-to-lea) also takes the MOV and
  SUB, the LEA would set no flags and the CMP would be needed again, so
  this check yields to it
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 2,096 in
  565 files, 81 of them in the clang-built files. GCC leaves most of them:
  rapidfuzz 59 and 53, Fedora's libxul 55, Intel's media driver 45, GMP 44
  (`__gmpf_add`, `__gmpf_mul_2exp`), LibreOffice's Calc 40, libavcodec 39

## redundant MOV constant

* `B801000000 ... B801000000` (MOV EAX, 1; ...; MOV EAX, 1) -- the second
  move writes a value the register already holds, so it is dead. MOV writes
  no flags, so deleting it is unconditional, and no target question arises:
  this is the strong half of the constant tracking described under
  [rematerialized constant](#rematerialized-constant), where the register
  still holding the value is the destination itself
* 238 sites: libxul 188, libstdc++ 31, go 18, and none in libcrypto, glibc
  or bash

## rematerialized constant

* `41BA02000000 BF02000000` (MOV R10D, 2; MOV EDI, 2) -- a constant
  materialized into a register that another register provably still holds is
  a copy: MOV EDI, R10D, three bytes against five, and against ten where the
  immediate needed a MOVABS. There is no imm8 form of MOV, so the copy is
  shorter at every width
* **This check carries state across the scan**, as the frame-slot rows do,
  because the rewrite's precondition is about a value rather than a pattern. The map
  is deliberately small and loses toward not-a-finding: only the 32- and
  64-bit `MOV r, imm` forms are recorded, as the full 64-bit contents the
  write leaves behind; every register an instruction writes is cleared; and
  the whole map is cleared at a call, at any control transfer, at a branch
  target and at a decode error, since a register's contents cannot be carried
  across an edge the scan cannot see. What survives is a value provably
  present on every path reaching the site, which is also why the copy needs
  no liveness argument -- nothing has written the source since it was set.
* **The three MOV-immediate forms leave three different values behind**, and
  conflating them is a false positive rather than a missed finding. A 32-bit
  write zero-extends, so `MOV EDX, 0xffffffff` leaves `0x00000000ffffffff`,
  where the 64-bit imm32 form sign-extends and `MOV RDX, -1` leaves all ones.
  Reading the raw immediate for both makes them compare equal, which reported
  glibc's `__isoc23_strtoul` clamp as a redundant move of a value the
  register does not hold. A fixture pins it
* Target-gated on move elimination, so `-t skylake`, `-t sapphirerapids` and
  `-t zen` only. The
  rewrite replaces an independent immediate with a dependent copy:
  `mov r10d, 2 ; mov edi, 2` is two one-cycle instructions free to issue
  together, and the copy serializes them. Agner Fog's tables give `MOV r,r`
  latency 0 by renaming on Zen 1 through Zen 5 and 0-1 on Ivy Bridge through
  Coffee Lake, against a full cycle with no elimination on Sandy Bridge, Ice
  Lake and Tiger Lake. Measured with tools/ubench (`moveelim`, an ADD chain
  with a copy spliced in, over the bare chain): 1.00 on Sapphire, Emerald and
  Granite Rapids and on Zen 1 through Zen 5, 1.16 on Haswell, Broadwell and
  Cascade Lake, and 1.20 on an Ice Lake-SP, where `-t icelake` keeps the
  tables' answer. Zero defers to "suboptimal MOV zero", whose XOR is two
  bytes rather than three and breaks the dependency the copy would create
* **Unusually for this tool the conditions cost almost nothing**: 33,218
  findings of a 33,456 shape, 99%, where the CAS loop went 614 to 19 and the
  vector fold 18,236 to 583. TODO.md predicted that and gave the reason --
  the population was defined by the rewrite's own precondition rather than by
  a pattern the conditions would later cut down. libxul supplies 32,168,
  then go 403, libcrypto 195, libstdc++ 152, glibc 165 and bash 135
* What it does not settle is whether a compiler wants the advice.
  Rematerialization is a deliberate register-allocator technique, and LLVM
  marks `MOV32ri` trivially rematerializable precisely so the allocator can
  duplicate a constant rather than keep it live. A finding here is often the
  compiler's choice rather than its oversight, which is not true of anything
  else in this file

## redundant MOV reg, reg

* `4889C0` (MOV RAX, RAX)
* `89C0` (MOV EAX, EAX) -- the 8/16/64-bit forms are pure no-ops; the 32-bit
  form clears the upper 32 bits, so it is flagged when those bits are dead
  downstream or already zero from the preceding 32-bit write (both gated by
  register liveness)

## redundant OR/XOR zero

* `83C8 00` (OR EAX, 0) -- no-op that sets flags; use TEST or remove (the
  32-bit form's zero-extension is gated by register liveness)

## redundant zero-extension

* `C1EA18 0FB6D2` (SHR EDX, 24; MOVZX EDX, DL) -- the shift leaves at most
  the low eight bits standing and, being a 32-bit write, zeroes bits 63:32
  as well, so the extension after it clears nothing. Also `SETZ AL; AND AL,
  1`, where SETcc has already written 0 or 1.
* The producer's guarantee is a *range*, bits `[from, upto)` of the
  destination, and both ends matter. armlint tracks only the lower bound,
  because an AArch64 W-form write zeroes the upper half and the guarantee
  always reaches the top of the register; x86's 8- and 16-bit writes merge,
  so the upper bound has to be carried too. Dropping it is not hypothetical:
  `SETZ AL` guarantees bits 7:1 are zero and says nothing whatever about
  63:8, so it cannot excuse a following `MOVZX EAX, AL` -- that pair is the
  shipped "suboptimal SETcc zero-extension" and not this finding.
* Redundant when the guarantee starts at or below the bit the consumer
  clears from and reaches at least as high as the consumer writes. Producers
  recognized: an immediate `SHR`, an immediate `AND`, and any `SETcc`.
  Consumers: an in-place `MOVZX`, and an `AND` with a run of low bits, which
  writes the flags and so needs them dead where `MOVZX` does not.
* An `AND` producer's mask is its immediate sign-extended to the operand
  width, not the raw encoded byte: `AND EDI, 0xFFFFFFFC` encodes imm8 0xFC
  and clears only bits 1:0, so the `MOVZX EDI, DI` after it still clears
  bits 31:16. Reading the raw byte reported that pair; `tools/rwfuzz` found
  the deletion (`and esi, -17 ; movzx esi, sil`, seed 2), and Mozilla's
  libxul had two real ones, which took it from 59 findings to 57
* **MOVZX and MOVSX producers are deliberately absent**, being the shipped
  "redundant re-extension" check's own. That exclusion is most of the shape:
  counting them put this at 285 on libxul against that check's 254, which is
  re-reporting covered ground rather than sizing a candidate.
* 48 findings of 55 sites in libxul and 6 in go, the residue being consumers
  a branch targets

## redundant re-extension

* `0FB606 0FB6C0` (MOVZX EAX, byte [RSI]; MOVZX EAX, AL) -- the second
  extension re-establishes bits the first already made zero (or, for
  MOVSX/MOVSXD, already made the sign): a pure no-op when the kinds match,
  the producer extends from the same or a narrower source, and its
  established range covers every bit the consumer writes (sign-extensions
  must agree on destination width, since the 32-bit form zeroes bits 63:32
  where the 64-bit form sign-fills them). Rejected when a direct branch
  targets the re-extension -- a path that skips the producer

## redundant reload

* `488B442408 4889D1 488B5C2408` (MOV RAX, [RSP+8]; MOV RCX, RDX; MOV RBX,
  [RSP+8]) -- the frame slot is loaded again while the first load's value is
  still in a register, so the reload is MOV RBX, RAX: a load-port uop and the
  cache latency gone, and one to five bytes, since every load form of a
  frame slot is longer than the register copy at the same width. The 32-bit
  form is exact too, both the load and MOV r32, r32 zero-extending. Frame
  slots only, and RBP only as the frame pointer; see "Memory accesses: frame
  slots only" in [design.md](design.md#soundness-model) for why, and for the table this check shares with
  the other frame-slot rows
* The claim survives anything that leaves the slot, the holding register and
  the base alone, including the fall-through of a conditional branch: the
  reload is reached by falling through, so the first load ran. A disjoint
  store through the same base provably misses the slot; any store through
  another address may not. The widths must agree. A load that replaces its
  own base (`mov rbp, [rbp-8]`) arms nothing
* Five-binary sweep: libc 57, libcrypto 34, bash 16, go 5, ld.so 3. Every
  C site is GCC's spill reload through the frame pointer -- `mov edi,
  [rbp-0x224] ; test edi, edi ; je ; ... ; mov eax, [rbp-0x224]` in bash's
  `check_signals` -- and go's are RSP-based, the population issue #29
  predicted from `tools/defuse` (libc 65, bash 27, libcrypto 33, counting the
  same-register reloads, which are their own row)

## redundant shift/rotate by zero

* `C1E0 00` (SHL EAX, 0) -- value and flags unchanged; hardware still
  zero-extends the 32-bit form even at count 0, so it is gated by register
  liveness. Register destinations only: removing `SHL dword [RDI], 0` would
  delete a memory access, which is observable in itself (it can fault, has
  MMIO side effects regardless of the value, and its non-atomic write-back
  can overwrite a racing store) -- and in practice the memory form is what
  data bytes (`C0 00 00`) decode to, not what compilers emit

## redundant TEST after flags

* `21D8 85C0` (AND EAX, EBX; TEST EAX, EAX) -- the AND already set SF/ZF/PF,
  so the TEST is dead. AND/OR/XOR match TEST's flags exactly (CF/OF cleared)
  and fire unconditionally; ADD/SUB/INC/DEC and friends diverge only on CF/OF
  and are flagged only when those are dead downstream (gated by flag liveness).
  The TEST need not be adjacent: it is searched for through `APX_NDD_WINDOW`,
  past instructions writing neither the flags nor the tested register. Reads
  of either are looked through -- both see the same value with the TEST gone
  -- which an alignment NOP or a spill store between the pair depends on;
  Go's assembler pads before an aligned branch target, hiding these behind a
  NOP. The register must match the producer's exactly, since `AND EAX, EBX`
  clears bits 63:32 and `TEST RAX, RAX` would read a sign bit the narrow
  form never sees
* The arithmetic arm's commonest consumer is a branch -- `DEC ECX; TEST ECX,
  ECX; JNZ 1b`, the loop in [issue #2](https://github.com/gaul/x86lint/issues/2)
  -- and the straight-line flag walk is conservative at every branch, so
  until 2026-12 that arm never fired before a Jcc at all. A directly
  following JZ/JNZ/JS/JNS/JP/JNP, the conditions blind to CF and OF, now
  splits the walk as in "redundant TEST after shift": both the fall-through
  and the direct target must overwrite CF and OF before reading them (a
  loop's back edge onto its own producer does at once), and a target outside
  the buffer is live. Unlike that sibling, a CALL stays the general walk's
  conservative live. The split took libxul from 280 findings to 423, go
  64 -> 85, ld.so 2 -> 5, libc 7 -> 9 and bash 3 -> 4; libcrypto, libstdc++
  and libpython were unchanged, GCC already branching on the producer's own
  flags. Reading a CALL as flag death would have added 38 more in libxul
  and 16 in go. The DEC needs no SUB to keep the pair fused: uops.info shows
  INC/DEC fusing with JZ/JNZ/JL/JLE/JG/JGE on every Intel core from Sandy
  Bridge on

## redundant TEST after SETcc

* `0F94C0 84C0 74xx` (SETZ AL; TEST AL, AL; JE) -- SETcc preserves the
  compare's flags, so the TEST only recomputes a condition they still hold;
  branch on them directly (JE -> negated Jcc, JNE -> same). Drop the TEST
  always, and the SETcc too when AL is dead. Only JE/JNE and an exact-width
  TEST AL, AL match, gated on every arithmetic flag being dead on both
  successors (a direct branch's target is a known offset, so both are scanned)

## redundant TEST after shift

* `48D1E0 4885C0 75xx` (SHL RAX, 1; TEST RAX, RAX; JNE) -- a SHL/SHR/SAR of
  a register by a statically nonzero count (a nonzero masked immediate, or
  the by-one D0/D1 forms) already set SF/ZF/PF from its result, so the TEST
  recomputes flags the shift produced; branch on them directly. This closes,
  for the counts that are provably nonzero, the hole that keeps shifts out
  of "redundant TEST after flags" (a CL or masked-to-zero count writes no
  flags). CF/OF still diverge -- the shift's CF is the last bit shifted out
  where TEST clears it -- so both must be dead past the TEST; because the
  dominant consumer is a branch, a directly following JZ/JNZ/JS/JNS/JP/JNP
  (the CF/OF-blind conditions) is scanned on both successors instead of
  straight-line only (cf. redundant TEST after SETcc), and the walks treat
  a CALL as flag death -- neither ABI preserves flags across calls, and the
  motivating branch targets the cold-path call directly. Rotates never
  qualify: they write only CF/OF. The motivating shape is rustc/LLVM's
  panic-counter check `(x & ~(1 << 63)) == 0`, compiled to SHL RAX, 1;
  TEST RAX, RAX; JNE -- LLVM's TEST-immediate shrink creates the SHL behind
  its shl-to-add pattern's back and its compare peephole refuses shift
  counts 1-3 (kept convertible to LEA), so the dead TEST ships in every
  Rust binary. Composes with "suboptimal SHL one": both rewrites together
  leave ADD RAX, RAX; JNE

## redundant TEST immediate

* `A9 FFFFFFFF` instead of `85C0` (TEST EAX, -1 -> TEST EAX, EAX; an all-ones
  mask sets identical flags)

## repeated conditional branch

* `4D39FD 771A 7718` (CMP R13, R15; JA L; JA L) -- a Jcc writes nothing,
  so a Jcc directly after one of the same condition reads the flags the
  first found false, and falling through never takes it, whatever its
  target. It goes, two bytes or six. LLVM stopped emitting these in
  b11881e5daa2 ("[BranchFolding] Fold away subsequent identical branches"),
  after LLVM 23 branched
* No edge may enter at the second Jcc, which the entering path could reach
  with other flags; 22 of the corpus pairs are entered, 13 in Chromium (a
  `jbe` onto a `ja` in V8). A Jcc with a REX prefix, which no compiler
  emits, is refused: it is data decoded as code, as the sweep through GHC's
  info tables in shellcheck's `.text` shows. Gating on the reached map
  instead would lose every Chromium site, since Chromium has no ENDBR64
  and few symbols to seed the walk. JRCXZ and LOOP do not match
* Measured on 2026-12-14 over the 7,403-file Fedora 45 corpus: 1,124 in 47
  files from four code generators. LLVM: Chromium 597 (half to the same
  target), SwiftShader 25 (the guard before a 32-bit `DIV`),
  libLLVM 20 to 23 48, Mozilla's clang builds of libxul 17 and 18. Go: 374
  in 18 binaries, rclone 154, gh 43 and Go's own toolchain, mostly
  `test rax, rax ; je ; je` before a type's kind byte. GHC: shellcheck 12.
  GCC: 14 in 9 files, among them a switch's range check emitted
  twice (`cmp dl, 0x11 ; ja ; ja`, libselinux and openconnect)

## SETcc+ADD foldable to ADC/SBB

* `0F92C0 0FB6C0 4829C2` (SETB AL; MOVZX EAX, AL; SUB RDX, RAX) instead of
  `4883DA00` (SBB RDX, 0). Adding the carry flag is ADC with 0 and
  subtracting it SBB with 0, giving the same result and the same flags, so
  a carry chain read after it still sees the right CF. SETAE is 1 - CF:
  adding it is SBB with -1 and subtracting it ADC with -1, the same result
  with other flags, which must then be dead. LLVM's ADC/SBB combine has long
  done this, and #228710 (abef48f7c85b) extended it to SETA after LLVM 23
  branched. Go and GCC leave the SETcc in place
* The ADD must read only the 0 or 1: the SETcc's own byte, a MOVZX of it in
  between, or a wider form of a register whose bits 63:8 are zero on every
  path. A dispatcher mask tracks those bits, set by a 32- or 64-bit zero
  idiom, a MOVZX from a byte or a MOV of a constant below 256, kept by a
  low-byte write, and cleared by any other write, a call, an unconditional
  transfer or a branch target. The rewrite leaves the SETcc's register,
  and the MOVZX's, holding something else, so both must be dead after the
  ADD, and neither may be its destination. No edge may enter at the MOVZX
  or the ADD. Register operands only, and never a high byte. The SETA and
  SETBE forms need the compare's operands swapped, which is unsound after
  an FP compare (NaN), and are not reported
* Measured on 2026-12-14 over the 7,403-file Fedora 45 corpus: 421 in 26
  files, 408 of them SETB, of the 1,008 adjacent SETB/SETAE shapes before
  the gates. Go: 256 in 9 binaries, around 42 in each large one (rclone,
  podman, skopeo, gh, toolbox, ipp-usb), 240 of those 253 in the
  `bits.Add64`/`Sub64` carries of `crypto/internal/fips140`'s fiat-crypto
  NIST curves and edwards25519, the rest in `math/big` and compress
  (`setb al ; movzx eax, al ; sub rdx, rax` in `nat.divBasic`). GCC:
  Botan 3 96, its Montgomery reductions
  (`xor eax, eax ; add r9, [rsi+8] ; setb al ; add rcx, rax ; adc r10, 0`),
  and libmpfr 3. LLVM: Chromium 45, every one in llvm-libc's
  correctly rounded math (`log1p`, `expm1`, `exp10`, the 128-bit
  DyadicFloat). The other 21 are scattered across 14 files

## shift pair foldable into extend

* `C1E018 C1F818` (SHL EAX, 24; SAR EAX, 24) -- shifting the low byte to the
  top and arithmetic-shifting it back sign-extends it in place; MOVSX EAX, AL
  computes that in one instruction at half the bytes (MOVSXD RAX, EAX for the
  64-bit shift by 32). SHR instead of SAR is the zero-extending twin -> MOVZX
  (MOV EAX, EAX for 32 -> 64). Fires when the low remainder is 8/16/32 bits
  and the second shift's flags are dead (gated by flag liveness)

## SHR+zero-extension foldable

* `48C1EF18 400FB6FF` (SHR RDI, 24; MOVZX EDI, DIL) instead of `C1EF18`
  (SHR EDI, 24). Keeping the low 32-k bits of a 64-bit shift by k keeps
  bits k..31 of the original, which is what the 32-bit shift leaves, and
  it zero-extends. The extension may be MOVZX of the low byte (k = 24) or
  word (k = 16), or AND with 2^(32-k)-1 at any k from 1 to 31 (`shr rax,
  21 ; and eax, 0x7ff`). GCC [PR127883](https://gcc.gnu.org/PR127883),
  fixed for GCC 17
* Everything names one register, the extension at 32 or 64 bits and never
  from AH-style high bytes. The flags differ where the values do: after
  MOVZX they are the 64-bit shift's, whose ZF (and OF for k = 1) the 32-bit
  shift does not share, and after AND, CF and OF are 0 where the shift sets
  them. Those flags must be dead, which any Jcc keeps live. No edge may
  enter at the extension, which goes
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 931 in 142
  files, 7 of them in clang-built ones. PyPy's two builds have about 105
  each (`shr rax, 21 ; and eax, 0x7ff`, a hash-table index), Mesa 53 in
  libgallium and 29 in the Intel Vulkan driver, Fedora's libxul 27, and
  QEMU, Ghostscript and GRUB about 22 each. The census in
  `tools/shapescan` counts 1,171 by treating the flags as dead at a call

## split compare/branch pair

* `39D8 89F2 7405` (CMP EAX, EBX; MOV EDX, ESI; JZ) -- a compare and its
  conditional jump decode as one macro-op only when adjacent, and here one
  instruction sits between them that could as well run first. Reported at
  the compare; the rewrite swaps it with the instruction after it. All three
  keep their lengths, so the Jcc does not move and no byte is saved: the
  finding is one macro-op per execution
* The pair must be one both vendors fuse, which keeps the finding off the
  `-t` axis. Intel's lists are uops.info's: `CMP` with JZ/JNZ and the signed
  and unsigned jumps but not JS/JO/JP, `TEST` with all sixteen, for register,
  immediate and register-with-memory operands, and `CMP`/`TEST mem, imm`
  never. AMD's are measured on Zen 5 with its retired-fused-instruction
  counter (TODO.md, "Macro-fusion, measured"): a superset of Intel's, less
  any RIP-relative operand. So a compare with a memory operand beside an
  immediate, or one addressed through RIP, is not reported
* The moved instruction must not notice. It may not read or write any flag,
  write a register the compare reads (its address registers included), or
  write memory when the compare reads memory. It must fall through, and no
  branch may target it. A `NOP` is left where it is: that is alignment, and
  Go pads its jcc-erratum pairs in exactly that position
* It is a `MOV` or `LEA` nearly every time. GCC builds: libc 340, bash 319,
  libcrypto 650, libpython3.15 1,333, libstdc++ 140, ld.so 18; go 56.
  Mozilla's clang-built libxul has 44,341

## store of a value the slot already holds

* `488B442408 4885C0 7405 4889442408` (MOV RAX, [RSP+8]; TEST RAX, RAX; JE;
  MOV [RSP+8], RAX) -- a store of the bytes the frame slot already holds:
  delete it. The dead store read from the other end. That row deletes the
  first of two stores and needs the overwrite to be certain; this deletes
  the second and needs nothing of the kind, since putting back what is there
  is a no-op on every path that reaches it -- so it survives a conditional
  branch and a load through a pointer, neither of which changes the slot or
  the register. Where the earlier store is still unread, the pair is the
  dead store's, one rewrite per site
* What is compared is the bytes, not how they were read: the register a
  load filled at the store's width, the register an earlier store wrote
  from, or the same immediate an earlier `MOV` store wrote -- x86's form of
  riscvlint's store of `x0`. A slot keeps a store's claim and a load's side
  by side, as riscvlint's window does, so `mov [rsp+8], eax ; mov ecx,
  [rsp+8] ; mov [rsp+8], eax` is still found
* Five-binary sweep: go 870, libcrypto 147, bash 39, libc 36, ld.so 5.
  Go's are register-ABI arguments spilled to their home slots on one path
  and spilled again on the next, `mov [rsp+0xc0], rcx ; test rbx, rbx ; je ;
  ... ; mov [rsp+0xc0], rcx` in `runtime.mapassign_faststr`. GCC's are slots
  loaded, tested and written back unchanged -- `mov rcx, [rbp-0x28]` after
  a call and `mov [rbp-0x28], rcx` three instructions on in
  `ASYNC_start_job` -- often through `r8`-`r11`

## store-forwarding stall

*Advisory class: reported only under `-a advisory` or `-a all`. The finding
is the hazard; the fix depends on the widths and on who else reads the
slot, so no rewrite is verified.*

* `48895424 10 48894424 08 0F10442408` (MOV [RSP+0x10], RDX; MOV [RSP+8],
  RAX; MOVUPS XMM0, [RSP+8]) -- a load that overlaps a store still in the
  store buffer is served from it only when the load lies within the
  youngest store it overlaps. A load spanning two stores, or reaching past
  one, waits for them to write the cache instead. The usual cause is a
  value built in pieces and read back whole: a struct passed or copied by
  value, the halves of a vector or a `__float128`, packed bitfields. GCC
  [PR99668](https://gcc.gnu.org/PR99668), fixed for GCC 17 in the
  complex-to-vector case only
* Measured on this Zen 5 (Ryzen AI Max+ 395) with each load feeding the
  next iteration's stores: two 4-byte stores read back as 8 bytes cost 8.9
  TSC ticks an iteration where the same chain reading 4 bytes costs 0.6;
  two 8-byte stores read back as 16 cost 12.0 against 7.7 reading 8; an
  8-byte load over a 4-byte store, 9.0
* The window holds the plain stores (`[base + disp]`, no index, segment or
  mask, not RIP-relative) of the last ten instructions, and a load is
  held against the stores through its own base register. So that the
  youngest store it overlaps is the one the window names, the window
  empties at a branch target, a control transfer, a fence, a LOCK or
  XCHG with memory, a serializing instruction and any memory write through
  another base or an address it cannot place, which may alias the load; a
  write of a store's base register drops that store. Only pure stores are
  recorded, and a stall is reported only in code a walk from a known entry
  reaches: data decoded as code fakes the pattern (two zero bytes are `ADD
  [RAX], AL`, `0F 00 00` is `SLDT [RAX]`), and GHC's info tables in
  ShellCheck gave 12,186 findings without the two gates and 4 with them.
  The walk misses stripped code reached only indirectly, so Chromium
  reports none
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 143,186 in
  1,477 files, 79,020 of them in 52 clang-built ones -- libLLVM and
  libclang-cpp about 7,000 in each version, libclang about 4,200. GCC's
  code has them too: Mesa 6,194 in libgallium and 4,805 in the Intel
  Vulkan driver, WebKitGTK 2,302, Mozilla's libxul 1,495, glibc 22.
  `MOVUPS`, `MOVDQA` and `MOVDQU` are 90,115 of the loads, a 16-byte value
  read across 8-byte stores. The census in `tools/shapescan` counts
  269,512 with neither gate and every memory write left in place

## suboptimal AND immediate

* `25 FF000000` (AND EAX, 0xFF) -- use MOVZBL

## suboptimal AND zero

* `83E0 00` (AND EAX, 0) -- use XOR EAX, EAX (same flags, fewer bytes)

## suboptimal BE/A compare

* `4C39EB 490F47DD` (CMP RBX, R13; CMOVA RBX, R13) instead of `4939DD
  490F42DD` (CMP R13, RBX; CMOVB RBX, R13) -- the BE and A conditions read
  CF and ZF together and cost an extra uop. CMOVBE/CMOVA are two uops (three
  before Broadwell) on Intel's P-cores and on Zen+, Zen 2 and Zen 5, where
  CMOVB/CMOVAE are one; SETBE/SETA are two on Sandy Bridge through Skylake
  and on Alder Lake-P (uops.info). On this Zen 5, a run of independent CMOVBEs
  measures 0.43 cycles each against CMOVB's 0.19. No core runs the B/AE forms
  slower, so the check needs no `-t` target. Swapping a register or memory
  compare turns B, AE, BE, A, L, GE, LE, G into A, BE, AE, B, G, LE, GE, L;
  an immediate compare against C+1 turns BE, A, LE, G into B, AE, L, GE. The
  compare keeps its length
* Every reader up to the next full flag write, or up to and including the
  first `Jcc`, must be a `CMOVcc`, `SETcc` or `Jcc` whose condition
  translates (`E`/`NE` survive the swap but not C+1); any other reader, or an
  instruction that writes only some flags (`INC`), refuses, since a later
  reader would mix the two compares. No edge may enter among the readers,
  the flags must be dead wherever the walk ends without a full write (on
  both sides of a `Jcc`), and C+1 is refused where it wraps (the signed or
  unsigned maximum) or needs a wider immediate (127 in an imm8, 0x7FFFFFFF
  sign-extended to 64 bits). It fires only when the readers end up with fewer
  BE/A forms
* LLVM #113965. Across the 7,403-file Fedora corpus, 382,003 in 3,343 files:
  Chromium 89,292, Intel's libmfx-gen enctools 16,498, Fedora's libxul
  14,324, Mozilla's libxul 10,928, libgallium 7,139, uv 4,406. The CMOV
  sites are mostly `min`/`max` (`cmp r14, rbx ; cmova rcx, r15`); the
  others are `SETBE`/`SETA` feeding a boolean, about a third of the sites
  sampled in libc and libxul and three quarters of Chromium's (`cmp rax,
  rcx ; setbe al ; or al, dl`). Every compiler leaves it: libc 106, libstdc++ 315,
  libLLVM 3,131, rg 588, Go's compiler 300

## suboptimal CMP zero

* `83F8 00` instead of `85C0` (CMP EAX, 0 -> TEST EAX, EAX)

## suboptimal CMP one

* `83F8 01 72xx` (CMP EAX, 1; JB) -- unsigned "< 1" is "== 0": TEST EAX,
  EAX; JZ answers it a byte shorter (JAE -> JNZ). Only the branch decision
  survives the rewrite, not the flags, so every arithmetic flag must be
  dead on both successors (gated by flag liveness, cf. redundant TEST
  after SETcc)

## suboptimal IMUL constant

* `6BC0 03` (IMUL EAX, EAX, 3) -- use LEA
* `6BC0 10` (IMUL EAX, EAX, 16) -- use SHL (any power of two, same register)
* `6BC1 00` (IMUL EAX, ECX, 0) -- the product is always zero: use XOR
* `6BC1 01` (IMUL EAX, ECX, 1) -- the product is the source: use MOV, or
  remove the same-register form outright (its dropped zero-extension is
  gated by register liveness)
* `6BC0 FF` (IMUL EAX, EAX, -1) -- in-place negation: use NEG

## suboptimal lane-0 extract

* `660F3A16C000` (PEXTRD EAX, XMM0, 0) -- extracting lane 0 of a vector
  register is a plain cross-file move, which the MOV forms spell in fewer
  bytes and on an older feature level:

  ```
  pextrd eax, xmm0, 0      66 0F 3A 16 C0 00   ->  movd eax, xmm0      4 bytes
  pextrq rax, xmm0, 0      +REX.W, 7 bytes     ->  movq rax, xmm0      5 bytes
  vextractps [m], xmm0, 0  C4 E3 79 17 ... 00  ->  vmovss [m], xmm0    4 bytes
  ```

* The index is the whole condition: lane 0 is exactly what MOVD, MOVQ and
  MOVSS address, and the instructions are otherwise identical in what they
  read and write. PEXTR is SSE4.1 where MOVD is SSE2, so the rewrite also
  lowers the feature level the code requires, which no target turns into a
  loss.
* 10 sites in libxul, every one the `vextractps` spelling, and none
  elsewhere in the corpus

## suboptimal LEA

* `488D03` (LEA RAX, [RBX]) -- use MOV RAX, RBX (more ports, no AGU)
* `488D0408` (LEA RAX, [RAX+RCX]) -- an in-place two-register LEA is ADD RAX,
  RCX, a byte shorter (no SIB) and on more ports, when the arithmetic flags
  are dead (gated by flag liveness). Not when the address is narrower than
  the destination: `67488D0408` (LEA RAX, [EAX+ECX]) sums in 32 bits and
  zero-extends, which no ADD computes. `tools/rwfuzz` ran that rewrite and
  found the difference (124 of 3,409 findings at 10,000 programs)

## suboptimal MOV zero

* `B8 00000000` (MOV EAX, 0) -- use XOR EAX, EAX (fewer bytes, breaks the
  dependency chain); flagged only when the arithmetic flags XOR would clobber
  are dead, so the deliberate flag-preserving MOV before a CMOV
  ([#7](https://github.com/gaul/x86lint/issues/7)) is not flagged

## suboptimal OR/AND reg, reg

* `09C0` (OR EAX, EAX) -- use TEST EAX, EAX (same flags, no register write;
  the 32-bit form's zero-extension is gated by register liveness)

## suboptimal SETcc inversion

* `0F94C0 3401` (SETZ AL; XOR AL, 1) -- SETcc writes 0 or 1, so inverting it
  with XOR reproduces what the complementary condition code sets directly:
  SETNZ AL, and the XOR disappears. Every condition has a complement, so the
  rewrite always exists. SETcc writes no flags where XOR writes all the
  arithmetic ones, so the finding is gated on those being dead past the pair
  (flag liveness). The register must match exactly and the XOR be 8-bit:
  XOR EAX, 1 flips the same bit but writes the whole register, zero-extending
  into bits 63:8 where SETNZ AL leaves them alone. Adjacent-only -- the pair
  is one emitted idiom, and a gap could neither read the destination (it
  would see the value before an inversion the rewrite moves earlier) nor
  write it

## suboptimal SETcc zero-extension

*Advisory class: reported only under `-a advisory` or `-a all`. Under `-m apx`
the same pair is "missing APX SETZU" instead, which is a verified rewrite and
stays in the default scan.*

* `0F94C0 0FB6C0` (SETZ AL; MOVZX EAX, AL) -- Intel's preferred form zeroes
  the register ahead of the flag-setting compare (XOR EAX, EAX; CMP ...;
  SETZ AL), dropping the MOVZX and the partial-register merge it exists to
  hide. Advisory: the XOR belongs upstream of the flag-setter, whose
  surroundings a peephole cannot prove safe, so the rewrite is suggested,
  not verified. Same-register, low-byte, 32/64-bit forms only; rejected
  when a direct branch targets the MOVZX -- that path's byte was set by
  something else. Under `-m apx` the same pair reports as missing APX
  SETZU instead: the zero-upper form is the exact in-place fold the
  baseline lacks

## suboptimal SHL one

* `D1E0` (SHL EAX, 1) -- ADD EAX, EAX computes the same value with the same
  flags in the same two bytes but on roughly twice the execution ports; the
  C1 imm8 form of a 1-count shift is a byte longer besides. CF takes the
  shifted-out bit either way, and OF agrees because a 1-bit shift defines it
  as MSB(result) XOR CF, which is exactly the signed overflow of adding a
  value to itself. The one divergence is AF, which SHL leaves undefined and
  ADD defines; that runs in the safe direction -- no correct program reads
  an undefined flag -- so the finding stays unconditional

## suboptimal SSE MOV opcode

* `660F6FCA` instead of `0F28CA` (MOVDQA XMM1, XMM2 -> MOVAPS; the legacy
  66/F3-prefixed copies movapd/movdqa/movupd/movdqu waste a byte over
  movaps/movups). All four are bit copies, so the rewrite never changes a
  value. The byte is free on the load and store forms -- no bypass delay
  attaches to moving the "wrong" type to or from memory (Agner Fog,
  *microarchitecture.pdf*) -- and those are the bulk of the findings here,
  88-92% on the larger binaries in the measurement corpus. The
  register-to-register forms -- 54,791 of libxul's 192,472 -- carried a
  caveat on cores that separate the integer and FP domains: from Nehalem,
  MOVAPS/MOVAPD issue on port 5 alone where MOVDQA reaches the integer
  units, so the shorter encoding could cost bypass latency in a dependency
  chain, and throughput besides. Measured with tools/ubench (`ssemov`
  groups, 2026-12-14), it costs nothing on any core EC2 has: MOVAPS against
  MOVDQA in a PADDD chain, and against MOVAPD in an ADDPD chain, is 1.000 in
  latency and throughput on Haswell, Broadwell, Cascade Lake, Ice Lake,
  Sapphire, Emerald and Granite Rapids and Zen 1 through Zen 5. A copy
  costs something on Intel (dropping it is 14-17% faster in the chain) but
  the same whichever opcode spells it. So no target withholds these;
  Nehalem and Sandy Bridge, which EC2 no longer offers, are unmeasured

## suboptimal SSE zero idiom

* `660FEFC0` instead of `0F57C0` (PXOR XMM0, XMM0 -> XORPS XMM0, XMM0; XOR
  is typeless, and the self forms write identical bits -- 128 zeros, upper
  YMM and flags untouched, no exceptions -- while every recent core zeroes
  them at rename, so the integer/float domain choice cannot matter. XORPD's
  self form wastes the same 66 prefix. Legacy SSE only: under VEX the
  prefix rides in the pp field and vpxor/vxorps are the same length. Only
  the self form is flagged -- a data XOR really executes, where the domain
  can matter on older cores)

## suboptimal SUB reg, reg

* `29C0` (SUB EAX, EAX) -- XOR EAX, EAX zeroes the register in the same two
  bytes, so this is not about size but about which self-operations a core
  recognizes as independent of the register's prior value. Intel's big cores
  and AMD list XOR and SUB together and the rewrite buys nothing there; the
  low-power line does not, and on Silvermont "SUB, SBB and CMP instructions
  are not recognized in this way" (Agner Fog, *microarchitecture.pdf*), so
  the SUB carries a false dependency the XOR breaks. Measured on a desktop
  part this check looks like noise, which is why the reason is written down.
  One flag diverges, and unusually it runs the wrong way: SUB defines AF
  where XOR leaves it undefined. Nothing here can gate on that -- FLAG_ARITH
  omits AF -- and no 64-bit code observes it without LAHF or PUSHF

## suboptimal VEX operand order

* `C4C175FEC0` instead of `C5BDFEC1` (VPADDD YMM0, YMM1, YMM8 -> VPADDD
  YMM0, YMM8, YMM1). The two-byte VEX prefix carries VEX.R and all four
  vvvv bits but not VEX.B, so a register 8-15 in ModRM.rm forces the
  three-byte form even where map 0F and W0 would otherwise fit the short
  one. A commutative operation can move its high source into vvvv,
  provided the other source is 0-7 and can take rm.
* `C4C1796FC0` instead of `C5797FC0` (VMOVDQA XMM0, XMM8, load form ->
  store form). A register copy has two spellings, with the source in rm or
  in reg, so a high source goes in reg when the destination is 0-7. The
  pairs are MOVAPS/MOVAPD 28/29, MOVUPS/MOVUPD 10/11, MOVDQA/MOVDQU 6F/7F
  and MOVQ xmm, xmm F3 7E/66 D6.
* Sound by construction. The set of commutative operations is exact:
  integer add, saturating add, multiply, multiply-add, average, SAD,
  equality compares, min/max, and the bitwise logic of both domains. None
  of these writes flags or raises an exception. FP add and multiply are
  excluded although GCC and LLVM both treat them as commutative: when both
  sources are NaN, the result is the first source's payload. Scalar forms
  are excluded because they take their upper lanes from the first source.
  VMOVSS/VMOVSD are excluded because their register forms merge a third
  operand. A memory operand is never flagged, since there VEX.B extends the
  base. The rewrite is assembled and decoded, and the finding stands only
  if XED reads back the same iclass with the operands where they should be,
  one byte shorter. The check fires only with VEX.B set and
  [oversized VEX encoding](#oversized-vex-encoding) only with it clear, so
  the two never report the same instruction.
* Measured on 2026-11-01:

  | binary | sites | mix |
  | --- | --- | --- |
  | libcrypto | 1,224 | perlasm, mostly `vpxor`, `vpaddd`, `vpaddq` |
  | libxul | 606 | 523 sources to swap, 83 `vmovdqa` |
  | glibc | 380 | 376 in the AVX2 `strcasecmp`/`strncasecmp` family, 368 of them `vpaddb` |
  | Go toolchain | 296 | hand-written assembly |
  | SpiderMonkey WasmBaseline | 186 | |
  | SpiderMonkey WasmIon | 29 | |

  libLLVM, libclang-cpp, bash and ld.so have none, nor do SpiderMonkey's JS
  tiers. Clang's output has none because LLVM already commutes for the
  short encoding. GCC 16 does not. GNU as `-O2` swaps some sources and no
  copies, and Go's assembler encodes what it is given.
* Most three-byte copies in the corpus cannot be fixed this way. In libxul
  and WasmIon they are `vmovd` to or from a GPR, which has no second
  spelling, or copies with both registers high.

## suboptimal VPERMILPS

* `C4E37D05C005` instead of `C5FDC6C005` (VPERMILPD YMM0, YMM0, 5 ->
  VSHUFPD YMM0, YMM0, YMM0, 5). The immediate form of VPERMILPS/PD
  shuffles one register within its 128-bit lanes. VSHUFPS/PD does the same
  given that register as both sources, reading the same immediate fields.
  VPERMILPS is in map 0F3A, which needs the three-byte VEX prefix. VSHUFPS
  is in map 0F, so the two-byte prefix fits and saves a byte. GCC
  [PR124769](https://gcc.gnu.org/PR124769); LLVM's X86FixupInstTuning
  already makes this rewrite.
* No slower anywhere. uops.info shows VSHUFPS/PD with the same uops as
  VPERMILPS/PD on every core it measures, from Sandy Bridge to Arrow Lake
  and Zen+ to Zen 5, E-cores included. On Ice Lake and later P-cores it
  issues on two ports (p15) where VPERMILPS has one (p5).
* Sound by construction. VPERMILPS fills element i of each lane from
  element imm[2i+1:2i] of the source. VSHUFPS takes elements 0-1 from its
  first source and 2-3 from its second by the same fields, so one register
  as both sources gives the same result. The PD forms read one bit per
  element in both, and the 128-bit forms ignore the same high bits.
  Neither writes flags or raises an exception. The source must be 0-7,
  because it sits in ModRM.rm and the two-byte prefix has no VEX.B. A
  memory source has no one-operand VSHUFPS form, and EVEX forms are not
  examined. The rewrite is assembled and decoded, and the finding stands
  only if XED reads back VSHUFPS/PD with the destination, the source twice
  and the immediate, in five bytes.
* Measured on 2026-12-08 over the 7,403-file Fedora 45 corpus: 25,026
  sites in 29 files, none clang-built.

  | binary | sites | source |
  | --- | --- | --- |
  | libfftw3 | 9,071 | `_mm256_permute_pd` swapping real and imaginary halves |
  | libfftw3f | 8,973 | the same, single precision |
  | OpenBLAS | 4,672 | its per-core kernels, Sandy Bridge to Sapphire Rapids and Zen |
  | zimg | 1,693 | |
  | libgfortran | 187 | |
  | OpenEXRCore | 181 | |

## suboptimal XOR immediate

* `83F0 FF` instead of `F7D0` (XOR EAX, -1 -> NOT EAX, when flags are unused)

## undefined flag read

*Correctness class: reported only under `-a correctness` or `-a all`.*

* `0FAFC1 7405` (IMUL EAX, ECX ; JZ) -- a branch on a flag the instruction
  before it left undefined. `IMUL` and `MUL` define CF and OF and nothing
  else; `DIV` and `IDIV` define no flag; `BSF` and `BSR` define only ZF; a
  shift or rotate by more than one leaves OF undefined; `BT` leaves SF, PF and
  OF undefined; `ANDN`, `BLSR` and `BZHI` leave PF undefined. A `Jcc`,
  `SETcc`, `CMOVcc`, `ADC` or `SBB` that consumes one of those acts on
  whatever the core left there, which the manuals do not promise and which
  has differed between vendors. The finding is reported at the reader. It is
  not a rewrite: the fix is a `TEST` or `CMP` the code generator left out,
  and only its author knows of what.

  The walk from the producer is straight-line and claims only what that
  proves. A shift by `CL` produces nothing, because a zero count leaves the
  flags as they were and the reader may be reading that older, defined
  value. A flag any later instruction writes is dropped. A conditional
  branch that reads none of the tracked flags is looked through along its
  fall-through, so `imul ; jo slow ; jz zero` is found. A call, a return, an
  unconditional jump or a direct branch target ends the walk. `PUSHF` and
  `LAHF` save flags rather than act on them and are not readers.

  The producer must also be code that a walk from a known entry reaches:
  offset 0 of the section, a function symbol or an `ENDBR64`, then
  fall-through and direct branches. Every other check runs on a linear
  sweep, which also decodes the jump tables and constants a JIT lays down
  between its functions, and a pointer or a double decodes into an `IMUL` or
  a `DIV` with a `Jcc` behind it often enough. Without the gate
  SpiderMonkey's JetStream 3 output gave 120 findings in 162M instructions,
  all of them in the WebAssembly tiers and every one of them data. The cost
  is that code entered only through an indirect branch is not checked.

  Measured on 2026-12-05:

  | Corpus | Instructions | Reached | Findings |
  |---|---|---|---|
  | 7,397 ELF files under `/usr/lib64`, `/usr/bin`, `/usr/libexec`, Go's tools and two Firefox builds | 878.5M | 84.1% | 10,626, all in one library |
  | SpiderMonkey, JetStream 3: Baseline | 41.4M | 97.1% | 0 |
  | SpiderMonkey, JetStream 3: Ion | 28.1M | 80.3% | 0 |
  | SpiderMonkey, JetStream 3: WasmIon | 4.8M | 79.7% | 0 |
  | SpiderMonkey, JetStream 3: RegExp | 2.0M | 84.0% | 0 |
  | SpiderMonkey, JetStream 3: WasmBaseline | 54.6M | 0.0% | 0 |
  | SpiderMonkey, JetStream 3: trampolines and stubs | 31.5M | 7.7% | 0 |
  | V8, Octane: TurboFan and Maglev | 1.6M | 82.8% | 0 |
  | 4,886 Fedora kernel modules | 22.9M | 21.3% | 0 |

  Three rows are close to unchecked. A baseline-compiled WebAssembly
  function opens with an indirect tiering jump to its own next instruction,
  and a module is one symbol. The trampolines are one symbol per blob. A
  kernel module is unlinked, so every call in it is a relocation the scan
  masks, and the walk stops at each.

  A clean result is evidence only if the walk does run: in the local libxul
  it follows 16,890 producers that leave some flag undefined to a reader of
  the flags they do define (`bt ; jnb`, `shr ; jz`, `mul ; jo`), and none of
  them to a reader of the others.

  The 10,626 findings are all in `libopenblaso-r0.3.34.so` (Fedora's
  openblas-openmp 0.3.34), in 2,730 of its hand-written kernels for every
  CPU from Prescott to Sapphire Rapids, and all one shape: `sar reg, N` with
  N above one, then `jle`, as the loop-count test `if (n >> 5) <= 0`. `JLE`
  reads ZF, SF and OF, and the manuals leave OF undefined after a shift by
  more than one. It works because the cores clear it: on a Zen 5, 36M trials
  with OF set or clear beforehand and counts of 2, 5, 9, 16 and 30 never left it set. The code
  is correct on every CPU it has met and outside what either vendor
  documents.

## unneeded explicit immediate

* `C1D0 01` instead of `D1D0` (RCL EAX, 1)

## unneeded explicit register

* `81C0 00010000` instead of `05 00010000` (ADD EAX, 0x100)

## unneeded LOCK prefix on XCHG


## unneeded MOVSX

* `0FBFC0` instead of `98` (MOVSX EAX, AX -> CWDE)
* `66 0FBEC0` instead of `66 98` (MOVSX AX, AL -> CBW)

## unneeded MOVSXD

* `48 63 C0` instead of `48 98` (MOVSXD RAX, EAX -> CDQE)

## unneeded REP prefix on RET

* `F3C3` instead of `C3` (REP RET, the AMD K8/K10 branch-predictor
  workaround gcc emitted until GCC 8; every core ignores the prefix and the
  predictor quirk is gone since Bulldozer and Zen, so dropping the byte is
  unconditional)

## unneeded REX prefix

* XOR RAX, RAX `4831C0` instead of XOR EAX, EAX `31C0`
* `40C9` instead of `C9` (LEAVE)
* `48 0FB6C3` instead of `0FB6C3` (MOVZX RAX, BL -> MOVZX EAX, BL; the r32 form zero-extends to 64)

## unneeded SIB byte

* `C64465 04 05` instead of `C645 04 05` (MOV byte [RBP+4], 5)

## unneeded zero displacement

* `017E 00` instead of `013E` (ADD [RSI], EDI)

## unprobed stack allocation

*Security class: reported only under `-a security` or `-a all`.*

* `4881EC 18100000` (SUB RSP, 0x1018) -- a frame of more than a page
  allocated in one step. `-fstack-clash-protection` exists so that no frame
  does that: GCC and LLVM allocate a large frame a page at a time and touch
  each page as they go (`sub rsp, 4096` then `or qword [rsp], 0`, unrolled
  or in a loop), leaving a residual of at most a page, so under a working
  implementation no single SUB exceeds 4096. One that does steps over
  whatever lies below without touching it. When that is a thread's guard
  page -- glibc's default for a pthread is one page -- the next push or call
  lands in the mapping beyond. `-p`'s stack-clash row counts these frames
  over the sized functions; this finding names each one, assembly and
  stripped code included.

  Built without the flag, every large frame is one. Built with it, they are
  the compiler's failures: GCC 16's separate shrink-wrapping allocates the
  locals and the register save area in one unprobed SUB when the locals fit
  in a page but the saves tip the frame over (GCC PR129156). Fedora 45's
  tar (3), libsodium (2), libicuuc (1) and libaom (1) report exactly those
  seven frames. The other populations: perf's 15 are libbpf functions that
  carry no debug info and spill their arguments as unoptimized code does,
  and libxul's 35 are hand-written assembly with x86inc-style prologues.
  bash, libc, ld.so, libcrypto, cc1, libLLVM and 1,500 kernel modules
  report none.

  A review item, not a rewrite: the fix is the flag or the compiler, and
  whether the frame can be reached on a thread with a one-page guard is the
  reader's call. Go is exempt. Its prologue compares the new stack pointer
  with g.stackguard0 (`cmp r12, [r14+0x10] ; jbe morestack ; push rbp ; mov
  rbp, rsp ; sub rsp, N`) and grows the goroutine's stack rather than
  overrun it, so a SUB three instructions after that compare is not
  reported; that gate took the go and compile binaries from 42 and 39
  findings to none. `LEA` or `ADD` of a negative immediate into RSP is not
  matched; no compiler in the corpus allocates that way.

## unwind info mismatch

*Correctness class: reported only under `-a correctness` or `-a all`.*

* `53 E8 ...` (PUSH RBX ; CALL) under a table that still says `CFA = RSP+8`
  -- a call made while the function's `.eh_frame` table places the canonical
  frame address somewhere the code does not. The table gives "CFA = RSP + N"
  or "CFA = RBP + N" for each pc. The code moves RSP by amounts that can be
  read off it: `PUSH`, `POP`, `add`/`sub rsp, imm`, `lea rsp, [rsp+d]`. It
  sets RBP from RSP (`mov rbp, rsp`, `lea rbp, [rsp+d]`) and RSP from RBP
  (`mov rsp, rbp`, `lea rsp, [rbp+d]`, `LEAVE`) in ways that can be read off
  it too. The table and the code have to change together. Where they have
  not and a call is made, whatever unwinds through that call -- an
  exception, a backtrace, a profiler's stack walk -- reads the return
  address and the saved registers from the wrong slots. The finding is
  reported at the call. The usual cause is a stack adjustment or a frame
  pointer with no CFI directive beside it, or CFI written for an RSP-based
  frame in a function that has an RBP-based one, in inline or hand-written
  assembly.

  The claim is the narrow one on purpose. A table may lag the code by an
  instruction, or go stale across an epilogue, without breaking anything
  that unwinds only from call sites, and tables have long been written that
  way; those are not reported. Four comparisons are made:

  * **RSP, along a fall-through path.** It starts from a row the table is
    taken at its word for, and starts again after anything whose effect on
    RSP is not a constant and not a copy from a known RBP, after a jump,
    return or trap, after every call, which may not return, and wherever
    the row is not RSP-based. That last one is not caution for its own
    sake: GCC's stack-clash probe loop runs under an R11-based row and
    moves RSP once per page, which a straight-line walk counts once.
    Following RSP through it gave 492 false findings in the corpus below.
  * **RBP, across the whole function**, where the function has one frame
    pointer: every write to RBP is a copy from an RSP at a known distance
    from the CFA, the copies agreeing, or the `pop rbp` or `LEAVE` that
    undoes it. RBP at any call is then that frame pointer or the caller's,
    whatever path led there, so a row that says "RBP + N" with another N is
    wrong on all of them. `.cfi_adjust_cfa_offset` beside a `PUSH` in such a
    function is the mistake this is for. It is reported once per function.
    In a function that writes RBP any other way, RBP is followed along the
    fall-through path as RSP is, except that it survives a call.
  * **A realigned frame.** After `and rsp, -32` or wider, RSP is below the
    CFA by an amount that differs between activations, so a row still
    "RSP + N" at a call made before RSP is next set from a register is
    wrong. `and rsp, -16` is left alone: the ABI has usually aligned the
    stack already, and it moves nothing.

  * **The callee-saved registers.** A call made after the function
    overwrote RBX, RBP or R12 to R15, under a row with no rule for that
    register, is reported: the table says the caller's value is still in
    it, so a debugger shows the caller the wrong variable and an exception
    lands in a handler whose registers are not its own, though the
    backtrace itself is right. The walk is the fall-through path from the
    function's start, and a register counts as overwritten only from the
    write to the next call, which may not return. Three things keep it
    quiet. `xchg r, r` and `mov r, r` write nothing; the first is
    Valgrind's client-request marker. A function that depends on a
    callee-saved register before writing it takes an argument there and is
    not using this ABI -- clang's `preserve_none` functions, OpenSSL's
    internal helpers -- and nothing in it is reported. And any rule
    accounts for a register, including `DW_CFA_register`'s "this register
    now holds that one's value", which is how glibc's `____longjmp_chk`
    describes the RBX it overwrites before a call that never returns.
    Without those gates the corpus below gave 2,397 findings in 325 files.
    A call the CFA comparisons already report is not reported twice.

  A `NOP` never starts a comparison: GCC opens a cold fragment's FDE one
  byte early, on the padding, under the entry rule. Only code a walk from
  the function's start reaches is compared. A table that marks the return
  address undefined (`_start`, the child side of glibc's `clone`) is left
  out, since nothing unwinds past it.

  Limits. A CFA that is neither RSP- nor RBP-based -- a DWARF expression,
  GCC's R10 for a dynamically realigned frame -- is not compared. A
  register rule is checked for being there, not for naming the right slot.
  And a relocatable object's `.eh_frame` is unrelocated, so `.o` files are
  skipped.

  Measured on 2026-12-07 over 7,403 ELF files under `/usr/lib64`, `/usr/bin`,
  `/usr/libexec`, Go's tools and two Firefox builds, holding 47.3M calls in
  7.5M functions:

  | Calls compared | | |
  |---|---|---|
  | under an RSP-based row | 14.0M | 29.6% |
  | under an RBP-based row, against the function's one frame pointer | 30.8M | 65.2% |
  | under an RBP-based row, along the fall-through path | 2.4M | 5.1% |

  Of the 4.23M functions with an RBP-based row, 3.78M (89%) have one frame
  pointer; most of the rest are cold fragments, which set none up. Before
  RBP-based rows were followed only the first line was compared, and none
  of bash's 18,110 calls was in it; 18,070 of them are in the second now.

  The RBP comparison found nothing: no table in 33.2M calls disagrees with
  its frame pointer. The CFA findings are the 14 in 6 files that the RSP
  comparison gave, each checked against
  `readelf --debug-dump=frames-interp`; six of them are now reported by
  the realigned-frame rule and no longer depend on the `SUB` behind the
  `AND`. The callee-saved registers, held against 6.7M calls made with one
  of them overwritten, add two findings, both in libmvec, for 16 in all.

  | File | Findings | What it is |
  |---|---|---|
  | `libmvec.so.1` (glibc 2.44) | 11 | wrong annotations in the vector-math wrappers |
  | `libxul.so`, Fedora's and Mozilla's | 1 each | Breakpad's inline `clone`: the child pops its entry point and calls it on the new stack |
  | `libmozjs-140.so` | 1 | `js::wasm::CallOnMainStack` loads RSP from memory, pushes twice and calls |
  | `libpypy3.10-c.so`, `libpypy3.11-c.so` | 1 each | the stacklet switch, six pushes under a table with no rows at all |

  The five outside glibc are stack switches written in inline assembly. The
  tables are wrong there, as reported, and a backtrace taken inside the
  callee stops or goes astray at that frame; whether to annotate them is the
  project's call.

  The nine in libmvec are plain mistakes of three kinds, reported as
  [sourceware bug 35128](https://sourceware.org/bugzilla/show_bug.cgi?id=35128)
  with a patch that was built and tested. `_ZGVbN4vv_atan2f_sse2`, `hypotf`
  and `powf` do `push rbx ; sub rsp, 0x20` and annotate the SUB as 40 bytes,
  so the table reads `RSP+56` where the code is at `RSP+48`, and stays 8 out
  until the return. Four AVX `sincos` wrappers (`_ZGVcN4vl8l8_sincos` and its
  kin) do `push rbp ; mov rbp, rsp ; and rsp, -32` and keep `CFA = RSP+16`
  throughout, never switching the CFA to RBP. The two exported ones,
  `_ZGVcN4vvv_sincos` and `_ZGVcN8vvv_sincosf`, do the same with no CFI at
  all. Before the patch gdb loses the stack below these wrappers; after it,
  the backtrace reaches `main`.

  The other two are `_ZGVeN8vl8l8_sincos` and `_ZGVeN16vl4l4_sincosf`, whose
  CFA is right and whose `push rbx ; push r14` has no rows. The four AVX
  wrappers above do the same and are counted once, for their CFA. With the
  first patch alone gdb reaches `main` and shows it the wrapper's RBX and
  R14; a second patch in the same bug gives the two registers
  `DW_CFA_expression` rules, their slots being below a realigned stack
  pointer, and gdb then shows the caller's. glibc master gives 11 findings,
  6 with the first patch and none with both.
