# Census and audit modes

Besides the lint scan, whose checks [analyses.md](analyses.md) describes,
x86lint has modes that measure a whole binary rather than report
rewrites. Each either replaces the lint scan or, for `-e`, runs beside it.
The [README](README.md) lists them in a table.

## ENDBR64 (CET IBT) verification (`-e`, `--endbr`)

With Intel CET's indirect branch tracking enforced, an indirect `JMP` or
`CALL` must land on an `ENDBR64` instruction or the CPU raises a
control-protection fault (#CP). The loader turns enforcement on when the
binary's GNU property note (`.note.gnu.property`) carries the IBT bit, so a
binary makes two claims that can drift apart: the note says "every indirect
target is padded," and the code either honors that or does not. `x86lint -e`
cross-checks them.

Which addresses an indirect branch can reach is not a property of the
instruction stream -- nothing in the bytes distinguishes a landing site from
fallthrough code, which is why this is a driver (`-e`) pass over the ELF
metadata rather than an entry in the [check table](README.md#implemented-analyses). A linked binary
evidences a checkable subset of its indirect targets:

* the entry point (`e_entry`) of a program with a `PT_INTERP` interpreter --
  ld.so transfers to it with an indirect jump (`_dl_start_user`'s
  `jmp *%r12`). A kernel-entered binary -- static, static-PIE, ld.so itself
  -- starts with the tracker idle and owes no pad there, and ld.so's own
  `_start` indeed has none, deliberately;
* `.init` and `.fini` (`DT_INIT`/`DT_FINI`) -- called through pointers;
* every `.preinit_array`/`.init_array`/`.fini_array` slot;
* `R_X86_64_JUMP_SLOT` and `R_X86_64_GLOB_DAT` relocations resolving to a
  definition in the same binary -- the slot's runtime value is that entry;
* `R_X86_64_IRELATIVE` -- the loader calls the ifunc resolver indirectly;
* every defined dynamic function symbol -- a cross-object call always
  arrives through the caller's PLT or GOT, an indirect branch landing here;
* absolute-address relocations (`R_X86_64_RELATIVE`, `R_X86_64_64`, and the
  packed `SHT_RELR` form) whose baked pointer lands in an executable
  section -- vtables and callback tables.

The last class proves only that the address is *taken*, not that it is
branched to: glibc bakes pointers to bracket labels
(`__syscall_cancel_arch_start`) that are only ever compared against
interrupted PCs, and hand-written assembly omits their pads deliberately.
Address-relocation evidence therefore counts only when the pointer addresses
a function entry known to `.symtab` or `.dynsym` -- a compare-only label is
`NOTYPE` and drops out, and a stripped binary loses this one evidence class
(the tool's usual trade: a false negative over a false claim). The converse
check -- flagging a *superfluous* `ENDBR64` -- is not attempted at all,
since a target materialized by a RIP-relative `LEA` leaves no relocation
behind and absence of evidence proves nothing.

Five verdicts, reconciling the pads against the note:

* IBT declared, all targets padded -- clean;
* IBT declared, some target bare -- each miss is printed with its address,
  symbol, and evidence (`#CP` fault the moment tracking is enforced);
* IBT not declared, but the binary's own targets carry pads -- the compiler
  emitted CET and the link lost it: the linker ANDs the property across all
  inputs, so a single object built without `-fcf-protection` silently
  disarms enforcement for the whole binary. One finding; `-v` lists any
  targets without pads (in a poisoned link, usually the culprit object's);
* IBT not declared, only startup entries carry pads while some other
  target is bare, and fewer than 5% of the function entries `.eh_frame`
  records begin with `ENDBR64` -- not built with IBT. The entry point,
  `_init`/`_fini` and crtbegin.o's array slots (`frame_dummy`,
  `__do_global_dtors_aux`) come from the C runtime's prebuilt objects,
  which carry `ENDBR64` on a distribution that builds its toolchain with
  CET, whatever compiled the rest. The function entries are needed as
  well as the targets: a stripped executable evidences little beyond its
  startup entries, and GRUB's tools (61-76% of entries padded, the marker
  lost to one bare object) and busybox (59%) show the same targets as a
  Rust program. Over 9,021 Fedora 45 and Ubuntu 26.10 ELF files the share
  is bimodal: at most 1.9% for the 91 binaries that land here (Rust and
  Go programs, Chromium, both distributions' Firefox, the VirtualBox guest
  tools), 11.5% and up for code built with `-fcf-protection`. Without
  `.eh_frame` the verdict stays annotation-lost. No finding;
* no declaration, no pads -- not an IBT binary; nothing to hold it to, no
  findings.

The same `FEATURE_1_AND` word carries the shadow-stack bit, so `-e` reports
it in the same pass: `-fcf-protection=full` emits both, and an asymmetric
declaration earns a line. The asymmetries are real and directional: of
3,203 `/usr/lib64` library files, 3,120 declare both bits, none declare IBT
alone, and 18 declare SHSTK alone -- all media/JIT libraries (the ffmpeg
family, dav1d, x264, libass, LuaJIT) whose hand-written assembly emits an
SHSTK-only property note, since its returns stay call-paired but its entry
points carry no pads. Under the linker's AND an SHSTK-only *output* proves
every input object declared SHSTK while at least one withheld IBT, so each
of the 18 pairs this line with the annotation-lost verdict: the two
together read "the C was compiled with full CET, the assembly could claim
only the return half, and the AND kept exactly what everything agreed on."
The SHSTK line is informational and never sets the exit status, because
SHSTK, unlike IBT, leaves nothing in the instruction stream to hold the
binary to; even a shadow-stack-*incompatible* idiom is not statically
recognizable -- glibc's own `setcontext`/`swapcontext` end in the classic
`push`-and-`ret`, legitimately, because a runtime branch takes an
`RSTORSSP`-based path first whenever a shadow stack is live, a feature gate
no instruction matcher can see. So the declared bit is reported and the
instructions are not judged. In the annotation-lost verdict the pads
evidence branch protection only -- a lost `FEATURE_1_AND` takes IBT and
SHSTK down together, but whether return protection was ever compiled in is
unknowable, so there the line states the bit's absence without claiming a
loss.

Verified against a Fedora system where CET is on by default: `bash` (1,767
evidenced targets), `libc.so.6` (2,500), `libcrypto.so.3` (5,867, including
OpenSSL's perlasm), `ld-linux-x86-64.so.2`, and `git` all reconcile
cleanly, and a Go binary -- Go does not emit IBT -- produces no noise. The
sweep also caught a real specimen of the third verdict: Fedora's
`libzstd.so.1` ships all 598 evidenced targets padded but its property note
carries no `FEATURE_1_AND` at all -- the hand-written Huffman assembly ate
the declaration at link, so the fully padded library runs unenforced.
Relocatable objects are rejected: their address-taken evidence dissolves
into the final link, so the question is only answerable for executables and
shared objects. The library exports the single-site predicate
(`check_endbr64_target`); the evidence collection lives in the driver.

The annotation-lost verdict says that an input object withheld the marker,
not which one: the per-object notes are merged away at link.
`tools/cetblame.py BINARY [DEBUGINFO]` names it from the debug info, which
debuginfod serves for a distribution binary. It splits the binary's
functions by compilation unit, reads each GCC unit's `-fcf-protection` from
its producer string (GCC records its command line by default), and counts
the functions that open with `ENDBR64`. It names assembly units with no pads,
Go units, compiler units built without the flag, and units with no recorded
flags and no pads (clang, rustc). It then lists the functions no unit covers,
which come from objects assembled without `-g`. On 2026-11-29 it attributed
every Fedora 45 binary that loses IBT at link and has a debuginfod entry (14
of 16; ffmpeg and x264 come from RPM Fusion). It also attributed 12 of Ubuntu
26.10's 15, using Ubuntu's debuginfod and dbgsym packages. Not one GCC unit
in either distribution lacked `-fcf-protection`, so the distributions' flags
reach every C file. The losses are all code those flags do not govern:

* assembly with no pads: btrfs's `crc32c-pcl-intel-asm_64.S` and
  libfreeblpriv3's `intel-aes.S`, `intel-gcm.S` and two more (both
  distributions); libjvm's `linux_x86_64.S` and `safefetch_linux_x86_64.S`
  (both); libvpx's NASM (both); 105 NASM files in Ubuntu's libavcodec; the
  BLAKE3 `.S` files in Ubuntu's libLLVM;
* assembly with no debug info: libaom (245 unpadded functions), and libdav1d
  and x264 (about 1,550-1,900 each, the SHSTK-only assembly described
  above); the AES-NI, VPAES, GCM and Padlock perlasm in Fedora's libgnutls;
  V8's embedded builtins in Fedora's libnode (2,304 `Builtins_*`, plus its
  stack-scanning trampoline); and libpython's JIT shim `_PyJIT_Entry`;
* Rust built without `-Zcf-protection`: two functions of `gitcore` in
  Fedora's git, YJIT and ZJIT in Fedora's libruby (163 units, 2,478
  functions), SpiderMonkey's Rust crates in libmozjs (38 units, 2,680), and
  the Rust in perf;
* Go: podman's 1,000-odd packages, plus cgo's `gcc_amd64.S`;
* C without the distribution's flags: the libbpf that perf builds with its
  own makefile, with no `-g` and no pads (Fedora 627 functions).

Ubuntu's libgmp is the one binary left unattributed: all 64 of its assembly
units carry pads and every C unit has `-fcf-protection=full`, so the input
that withheld the marker is a padded assembly file with no property note.
The debug info cannot show which; the tool lists those units as what is
left. What it cannot see at all is an input with neither code nor debug
info, such as an `objcopy`'d data blob. The linker's `-z cet-report=warning`
names every such input, given the build.

## ISA census (`-i`, `--isa`)

`x86lint -i` replaces the lint scan with a census: every instruction in the
binary's executable sections, tallied by the XED isa-set it belongs to and
mapped onto the x86-64 psABI micro-architecture levels -- x86-64-v2
(CMPXCHG16B, LAHF-SAHF, POPCNT, SSE3, SSSE3, SSE4.1, SSE4.2), x86-64-v3
(adds AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE), x86-64-v4
(adds AVX-512 F/BW/CD/DQ/VL). This answers "what was this binary compiled
for": a distro package built with `-march=x86-64-v3` shows AVX and BMI woven
through ordinary functions, while a baseline build shows none.

```console
$ ./x86lint -i /usr/lib64/libc.so.6
ISA census: 356358 instructions, 0 undecodable bytes skipped
  baseline x86-64 (v1): 341217
  x86-64-v2: SSSE3 (315), SSE4.2 (206), SSE4.1 (11)
  x86-64-v3: AVX2 (3368), AVX (3015), BMI1 (532), BMI2 (146), LZCNT (27), MOVBE (16)
  x86-64-v4: AVX512F (2038), AVX512BW (1709), AVX512DQ (3)
  outside the psABI levels: CET (3706), RTM (46), PKU (3)
  x87 legacy FP: 428 (control/env 34, 80-bit operands 124, other 270)
  highest psABI level: x86-64-v4
  code evidence: 9899 function symbols + 3791 .eh_frame FDEs + 0 Go pclntab functions covering 1481413 of 1514109 executable bytes
  GNU property ISA note: needed = x86-64-baseline, used = x86-64-baseline+x86-64-v2+x86-64-v3+x86-64-v4
  IFUNC resolvers defined: 55 (runtime CPU dispatch present)
```

The census reports presence, not requirement. glibc above runs on any
x86-64 CPU: its AVX-512 lives in IFUNC-dispatched `memcpy` variants selected
at load time, which is why the IFUNC resolver count is printed alongside.
It counts resolvers, not names -- glibc spells these 55 with 141 IFUNC
symbols -- and it is the same on a stripped copy, where `.dynsym` lists 54 and
the `R_X86_64_IRELATIVE` relocations name the rest. Read together,
a high level plus many resolvers reads as "baseline binary with dispatched
fast paths," a high level with none as "compiled wholesale for that level"
(or, as in OpenSSL and Go binaries, dispatch by plain branches on a
runtime-probed feature word, which no static count can see). Deciding what
the binary *requires* would mean proving which instructions execute
unconditionally on the path from entry, which the instruction stream cannot
evidence; the census states what the compiler was allowed to emit anywhere,
and reports the note that can state requirement when the toolchain recorded
one: the `GNU property ISA note` line prints the
`GNU_PROPERTY_X86_ISA_1_NEEDED` word (authoritative -- the loader refuses to
run the binary below that level) and the `_USED` word (the linker's union of
what its inputs were allowed to emit -- the same quantity the census
measures from the bytes, and a cross-check on it). glibc above declares
`needed = baseline`: it requires only v1, everything higher being reached
through dispatch, exactly as the resolver count suggests.

`-f NAME` narrows the census to the one named function, which turns
"dispatch is present" into "and here is what each target actually uses"
-- the per-target level question a whole-binary census cannot answer,
one command per IFUNC variant:

```console
$ for fn in __memmove_avx512_unaligned_erms __memmove_avx_unaligned_erms \
            __memmove_sse2_unaligned_erms; do
>   ./x86lint -i -f $fn /usr/lib64/libc.so.6 | grep highest
> done
  highest psABI level: x86-64-v4
  highest psABI level: x86-64-v3
  highest psABI level: baseline x86-64 (v1)
```

The coverage figure on the `code evidence` line is clipped to the
scanned slices, and the file-level lines (the property note, the
resolver count) keep reporting the whole binary they describe.

Extensions outside the levels -- AES-NI, PCLMULQDQ, SHA, ADX, CET, RTM, the
post-v4 AVX-512 families (VNNI, VBMI, VAES, ...), APX -- are tallied on
their own line and never raise the level verdict, since no `-march=x86-64-vN`
implies them.

The `x87 legacy FP` line is a cross-cutting annotation, not a level: the
x87-family instructions (isa-sets X87, FCMOV, FCOMI, plus SSE3's FISTTP)
keep their place in the level counts -- x87 *is* baseline -- and are
additionally split into FPU control/environment instructions (`FLDCW`,
`FNSTSW`, ..., what ordinary `fesetround` compiles to), instructions
touching an 80-bit `tbyte` memory operand, and everything else. The split
exists because intent is only judgeable per binary, never per instruction:
the SysV ABI deliberately keeps `long double` on x87, and a legitimate
long-double function is dominated by bare register-stack arithmetic
between its `FLDT`/`FSTPT` edges (glibc's own line above reads exactly so:
`strtold` and `printf %%Lf` machinery). "Other" *beside* 80-bit traffic is
long-double implementation; "other" in a binary with **zero** 80-bit
operands cannot be long double, and reads as `-mfpmath=387` leakage or
assembly ported from 32-bit habits -- Fedora's `libavutil` is a live
specimen (`x87 legacy FP: 19 (control/env 4, 80-bit operands 0, other
15)`), and `-v`'s `x87 other at ...` samples lead straight to the sites. The v4 line folds XED's per-width isa-sets into their CPUID
feature (`AVX512F_512`, `AVX512F_128` and the mask ops all count as
`AVX512F`); levels with no hits print `none` so two censuses diff
line-for-line. The census always scans every executable byte (the
`.symtab` restriction does not apply): a handful of hits can be data
misdecoded as code, so `-v` prints up to four sample addresses per
extension to check at a disassembler prompt before trusting a small count,
and the zero-`none` shape plus the skipped-bytes counter bound how much
could have been misread.

The census also labels every tally against the bytes the toolchain
recorded as code -- sized function symbols from `.symtab` and `.dynsym`
(stripped distro libraries keep the latter), `.eh_frame` FDE
pc-ranges, and Go `pclntab` function boundaries, the runtime's own
table, kept through `strip` because traceback needs it: a stripped
pure-Go binary loses both symbol tables and has no unwind data worth
the name, yet keeps every function boundary this way (all four header
eras back to Go 1.2 parse; the table is found by section name or by
scanning the data sections, and believed only after the whole functab
validates against the executable sections and the entry point --
modern linkers store a dead `textStart` word, so the base is recovered
from the section layout, and when external linking makes every
candidate wrong the table is honestly dropped) -- because no property
of the instruction stream itself can
tell a real instruction from a phantom: `tools/cohere` measured run
length, gap adjacency, and self-synchronization consensus all failing
at exactly that (a GHC binary's phantom x87 reaches 92% consensus;
junk converges onto its own stable decode chain). A family with hits
outside all evidence prints as `FAM (n, u unevidenced)`, and the
`code evidence` line reports what backed the labels. The semantics are
deliberately asymmetric: *inside* evidence lends trust -- OpenSSL's
`XOP (88)` carries no annotation because every hit sits in a real
function, and they are indeed its Bulldozer SHA-1 paths -- while
*unevidenced* means only "no toolchain claim", never "phantom": GHC
emits no FDEs for Haskell code, so a shellcheck census flags all 30864
x87 hits (correctly: they are info tables), but real Haskell code is
equally unlabeled there. Evidence quality varies by build; when a
binary has none at all, nothing is labeled and the line says so.

## Register census (`-r`, `--registers`)

`x86lint -r` replaces the lint scan with a census of registers: which
architectural registers the code names, in what role and at what width, and
how many encoding bytes the choice of register number cost. It sweeps the
same bytes as `-i`, carries the same evidence labels, and combines with it
(`-i -r` prints both from one sweep) and with `-f`.

```console
$ ./x86lint -r /usr/lib64/libc.so.6
register census: 355921 instructions, 0 undecodable bytes skipped
  general-purpose registers: references by role, register operands by width
    reg      insns   share   operand      base     index    hidden     64-bit    32-bit    16-bit     8-bit    high 8   sole REX    unevid.
    rax      94641   26.6%     78262     25147     12443      1252      37308     37466       483      4111       146                  4075
    ...
    rsp      38425   10.8%      5456      1774         0     31201      36657         0         0         0                               0
    ...
    r12      14797    4.2%     12659      2803       235         0       9614      2869         7       169                 5135          0
    r13      12086    3.4%     10529      2104       227         0       7883      2444         7       195                 3984          0
    ...
  vector registers: references by width
    ...
  rarely used registers: high-byte register 500, vector register 16-31 2697, mask register 1907, x87 stack register 394
    high bytes: ah 146, ch 202, dh 176, bh 17
    masks: k0 893, k1 576, k2 344, k3 79, k4 83, k5 98, k6 92, k7 0
  addressing: 11688 RIP-relative, 4500 FS-relative, 0 GS-relative
  encoding cost of register numbering: 34424 bytes
    legacy REX: 160354 (129988 with REX.W, so no cost; 0 selecting nothing)
    REX only for a register numbered 8-15: 29492
    REX only for SPL/BPL/SIL/DIL: 874
    APX REX2 prefix: 0
    three-byte VEX only for a high r/m or index register: 886
    R12 base without an index (SIB byte): 2447 (rsp, no alternative: 1704)
    R13 base with zero displacement (disp8): 725 (rbp, no alternative: 32)
    VEX: 5987 two-byte, 1382 three-byte; EVEX: 2970, 2697 of them naming a vector register 16-31
  code evidence: 9899 function symbols + 3791 .eh_frame FDEs + 0 Go pclntab functions covering 1481418 of 1512109 executable bytes
```

References are counted per operand, so `add rax, rax` names RAX twice; the
`insns` column counts each instruction once. An *operand* is a register the
disassembly shows, including one the opcode fixes (CL in `shl eax, cl`, EAX
in `add eax, imm32`); *base* and *index* are a memory or LEA operand's
address registers; *hidden* is a register the instruction uses without
showing it -- RSP under PUSH, CALL and RET, RDX:RAX under MUL, RSI and RDI
under the string instructions. Widths count register operands (not
addresses), and `high 8` is AH, CH, DH and BH. Flags, RIP and XED's
pseudo-registers are not counted, and neither is an EVEX write-mask of k0,
which is the encoding of "no masking" rather than a use of k0. Vector rows
and APX's R16-R31 print only when used.

The cost section is the reason the census exists. x86-64 numbers registers
with a three-bit ModRM field and takes the fourth bit from a prefix, so the
upper half of each file costs more than the lower, and each line counts one
way that cost was paid:

* **REX only for a register numbered 8-15**: a legacy instruction whose REX
  sets R, X or B but not W, so the byte exists for the register number
  alone. With REX.W already present for a 64-bit operand, a high register
  is free, and those REX bytes are counted apart. The `sole REX` column
  attributes each such instruction to the high registers it names.
* **REX only for SPL/BPL/SIL/DIL**: a bare REX, needed because without it
  those byte-register encodings mean AH, CH, DH and BH.
* **APX REX2**: two bytes, or one when W is set and a REX.W was due anyway.
* **three-byte VEX only for a high r/m or index register**: opcode map 0F
  with VEX.W clear fits the two-byte C5 form except for VEX.B and VEX.X, so
  the third byte was spent on the number of the register in the r/m or
  index field. For a commutative operation, swapping the two sources removes
  it, as does the other-direction opcode for a register copy; the
  [suboptimal VEX operand order](analyses.md#suboptimal-vex-operand-order)
  check reports those sites.
* **R12 base without an index** takes a SIB byte, because R12 shares RSP's
  r/m encoding, and **R13 base with zero displacement** takes a disp8 of 0,
  because R13 shares RBP's. The RSP and RBP counts sit beside them because
  they pay the same byte and have no alternative.

The total is what register numbering cost, not what a better allocation
would save: most high registers are in use because the low ones were
occupied. Across the corpora measured on 2026-11-01 it is 2.2-2.9% of code
bytes in compiled code (libxul 2.2%, librustc_driver 2.3%, the clang-built
libLLVM and libclang-cpp 2.8-2.9%), about 85% of it REX bytes for R8-R15.

The rarely used registers -- high bytes, R16-R31, vector registers 16-31,
mask, MMX, x87, control and debug registers, segment registers as operands
-- are listed with their unevidenced share, and `-v` prints up to four
sample sites for each and for each cost. Phantom decodes of data are
likelier than a compiler to name an odd register: libxul's 37451
instructions naming vector registers 16-31 are 84% unevidenced. The
asymmetry from the ISA census holds as well. libLLVM's 740 such
instructions are all unevidenced and all real -- LLVM's bundled BLAKE3
AVX-512 assembly, which has no symbols or CFI -- while glibc's 2697 are all
evidenced and all inside its `*_evex` and `*_avx512` string and memory
functions, which use YMM16-YMM31 because those registers need no
VZEROUPPER.

## Constant census (`-c`, `--constants`)

`x86lint -c` replaces the lint scan with a census of constants: which
immediates the code carries, what they cost in encoding bytes, and which a
function carries more than once. It is the x86 counterpart of armlint's `-c`
report on MOVZ/MOVK chains, under the same letter. It sweeps the same bytes
as `-i` and `-r`, carries the same evidence labels, and combines with them
and with `-f`.

```console
$ ./x86lint -c /usr/lib64/libc.so.6
constant census: 359838 instructions, 0 undecodable bytes skipped
  immediates by encoded width: imm8 33983, imm16 139, imm32 19990, imm64 532; 118477 bytes, 7.75% of the 1528109 bytes swept
  wide immediates (imm32 and imm64): 20522 carrying 1447 distinct values, 84216 bytes (5.51%)
    materialized into a register by MOV: 10533 (44260 bytes)
    stored by MOV or PUSH: 4980 (19920 bytes)
    consumed in place by an operation: 5009 (20036 bytes)
    imm32 fitting a sign-extended imm8: 13004; MOV carries 12935 (8130 into a register, 4805 to memory) and TEST 69, and neither has an imm8 form
    a one-byte form for them would save 39012 bytes (2.55% of the bytes swept); the other 0 are ALU, PUSH and IMUL, which have one
    imm64, which MOVABS alone carries: 532 building 148 distinct values, 4256 bytes (0.28%)
    MOV then SHL building a 64-bit value: 2 building 1 distinct values (1 also carried as an imm64), 0 adjacent; 18 bytes, against 20 as MOVABS
  repeats within a function: 8810 in 1060 of 3897 functions, 35896 bytes (42.62% of the wide-immediate bytes); 1 wide immediate in no function
  how often a function carries a value it repeats: twice 1721, 3 times 559, 4 times 236, 5 or more times 545
  most bytes spent on one value:
        bytes    sites      mov    store    imm64    chain  value
        10620     2655     2161      494        0        0  32-bit 0x1
         6436     1609        1     1608        0        0  64-bit 0x0
         4844     1211      976      235        0        0  32-bit 0xffffffff
         4324     1081      144      937        0        0  32-bit 0x0
    ...
    (1427 more distinct values)
  most bytes spent repeating one value within a function:
        bytes  repeats functions  value
         6396     1599       410  32-bit 0x1
         3920      980       324  64-bit 0x0
    ...
    (422 more distinct values)
  functions: 3897 sized from .symtab
  code evidence: 9896 function symbols + 3905 .eh_frame FDEs + 0 Go pclntab functions covering 1497314 of 1528109 executable bytes
```

x86 needs no constant chains: a constant is one immediate field, and the
field's width is what it costs. A value in -128..127 rides in one byte on
almost any instruction, a wider one costs four, and a 64-bit value that does
not sign-extend from 32 bits costs eight and is carried by `MOV` alone
(`MOVABS`), so a comparison against it or a mask by it has to materialize it
into a register first. The census tallies every immediate by encoded width
and keys the wide ones -- imm32 and imm64 -- by value, so the top of the table
is the binary's signature constants: hash multipliers, error codes, tag masks,
field offsets. Values are keyed at the effective operand width, as the
register would hold them: `mov eax, 0xffffffff` and `mov rax, -1` are two
values, while `mov rax, -1` (imm32, sign-extended) and `movabs rax, -1`
(imm64) are one, and the `imm64` column says how many of a value's sites took
the eight-byte encoding. The `mov` and `store` columns split a value's sites
into materializations into a register and stores to memory (`MOV mem, imm`
and `PUSH imm`); the remainder are operations consuming the value in place.
The `chain` column counts the sites that are GCC's two-instruction spelling
of a 64-bit value, described below.

Two lines are the reason the census exists:

* **imm32 fitting a sign-extended imm8.** Every ALU instruction has a byte
  form for a small immediate, which is why compilers never emit `add eax,
  0x00000001` and the oversized-immediate check finds so little. `MOV` has
  none, for a register or for memory, and neither does `TEST` above a byte
  operand: `mov eax, 1` is five bytes and `mov qword [rsp+0x28], 0` eight,
  four of them an immediate whose value fits one. Those sites are two thirds
  of a C++ binary's imm32s, and a one-byte form would save 2.0-3.4% of code
  bytes across the corpora measured on 2026-11-05 -- the size of the
  register-numbering cost, and more uniform across compilers, because it is
  the instruction set's cost rather than the compiler's. The line also says
  what the top of every value table is made of: libxul's commonest wide
  constant is `64-bit 0x0`, 224,602 sites of `mov qword [mem], 0`.
* **Repeats within a function.** A repeat is a wide immediate whose value an
  earlier instruction of the same function already carried, in address
  order; neither dominance nor liveness is checked. It bounds what keeping
  the value in a register could save -- the second `MOVABS` of a value is ten
  bytes a register copy would make three -- and does not measure it: an imm32
  consumed in place is the idiom x86 offers for free, and a rebuild after a
  call can be cheaper than a spill. The functions are the sized symbols of
  `.symtab`, of a MiniDebugInfo `.symtab` with `.dynsym`, or of `.dynsym`
  alone, and the `functions:` line says which. A library stripped of both
  bounds little of its code with its exports, so the count then covers
  almost nothing and the report says how many wide immediates fell in no
  function.

The imm64 line is the chain census proper, and it finds what armlint's finds
on AArch64: libLLVM materializes splitmix64's multiplier
`0xbf58476d1ce4e5b9` -- `DenseMap`'s pointer hash -- 19,151 times (153 KB),
1,218 of them in one function, and libxul's clang build carries
SpiderMonkey's `UndefinedValue` tag `0xfff9800000000000` 15,046 times and
the header words of an empty `nsString` and `nsAutoString` 24,390 times
between them.

The line after it is x86's one chain. GCC sometimes builds a 64-bit value
as `mov eax, 0xfffb ; shl rax, 48`, nine bytes against MOVABS's ten, and
the census keys the MOV by the value the pair builds rather than by its
32-bit immediate, which nothing in the source means. The pair is a MOV of
an imm32 into a 32- or 64-bit register and a SHL of the 64-bit register by
an immediate within eight instructions, with no control transfer, branch
target, or other read or write of the register between. The branch target
matters: clang's switch arms each set ECX and meet at one `shl rcx, 4`, a
join where the register holds a different value on each path, and refusing
it takes libLLVM's apparent pairs from 212 to 3. The line counts the pairs,
the distinct values they build and how many of those MOVABS also carries
elsewhere, the pairs with nothing between, and their bytes against ten
apiece for MOVABS. Finding joins takes a second decode pass, which makes
`-c` about half again as slow (27.5 s to 42.4 s on Fedora's libxul).

Fedora's GCC build of Firefox 162 has 68,117 pairs building 1,577 values,
beside its 100,015 MOVABS. About half build SpiderMonkey's NaN-box tags, all
multiples of `1 << 48`: the String tag `0xfffb000000000000` is 17,674 sites,
15,093 of them pairs, and the Object tag `0xfffe000000000000` 14,898, 11,974
of them pairs. Nearly a third build the header words of an empty `nsString`
and `nsAutoString`. Without the fold the table listed the String tag as
`32-bit 0xfffb`. GCC 16.2 emits the pair at `-Os` and in `cold` functions,
and at plain `-O2` for some values: the String tag comes out as a pair,
while `0xffffffff00000000` and `1 << 63` come out as MOVABS. The pair is
shorter only into rax-rdi, where `mov r32, imm32` needs no REX prefix, and
31,798 of libxul's 31,799 adjacent pairs target one of those. Clang emits
MOVABS, so its builds have almost no pairs.

`-v` adds each value's first three sites and, for a repeated value, the
function that carries it most often with its first sites there. Immediates a
relocation will rewrite are masked out as the lint scan masks them, so a
kernel module's `mov r64, imm32` placeholders do not count as the value 0.
imm8 and imm16 are counted and costed but not keyed by value. The
measurements and their reading are in TODO.md ("Constant census").

## Offset census (`-o`, `--offsets`)

`x86lint -o` replaces the lint scan with a census of displacements: the
field offsets the code's memory operands carry, what they cost in encoding
bytes, and how much of that a compiler could recover by pointing the base
register into the object. It sweeps the same bytes as `-i`, `-r` and `-c`,
carries the same evidence labels, and combines with them and with `-f`.

```console
$ ./x86lint -o /usr/lib64/firefox/libxul.so
offset census: 26630219 instructions, 0 undecodable bytes skipped
  memory operands based on a general register: 4478381; displacement none 1297322, disp8 2476274, disp32 704785
  not counted: RSP or RBP base 5096883, RIP-relative 1202287, no base 190218, FS or GS 11899, 32-bit addressing 22, EVEX 13481
  disp32 beyond a disp8: 704764 sites carrying 11301 distinct values, 2114292 bytes over a disp8 (1.83% of the 115594050 bytes swept), 7544 unevidenced
    by value: -129 and below 18365, 128-255 285646, 256-511 141847, 512-4095 204873, 4096 and above 54033
    by base register: rax 125248, rcx 22451, rdx 27348, rbx 228214, rsi 19464, rdi 73907, r8 11202, r9 6996, r10 9810, r11 2855, r12 38617, r13 41183, r14 46070, r15 51399
    the 20 most frequent values carry 40.19% of the sites, the 100 most frequent 66.26%
  pointer bias, the base register pointed B bytes in so that offsets B-128..B+127 take a disp8:
    within an extended block, other uses ignored: 520741 bytes (0.45%), 295486 sites shortened in 79674 epochs, 79674 LEAs
    within a basic block, base use only, restored at its end: 158758 bytes (0.14%), 103231 sites shortened in 18539 epochs, 32426 LEAs
  most sites at one displacement:
        sites     bytes  value
        32419     97257  0x98
        26294     78882  0x80
        24882     74646  0x88
    ...
         9057     27171  0x5f0
    ...
    (11281 more distinct values)
  code evidence: 2 function symbols + 315184 .eh_frame FDEs + 0 Go pclntab functions covering 113605684 of 115594050 executable bytes
```

A displacement takes one byte in -128..127 and four otherwise, so a field
more than 127 bytes from where its pointer points costs three bytes at every
access. That is a property of the structure's layout, and a layout change
recovers it: SpiderMonkey's `ICScript` kept the warm-up counter that Baseline
code increments at every function entry and loop head behind a `LifoAlloc`,
and moving the `LifoAlloc` to the end of the header saved 1.3% of Baseline
code over JetStream 3 (bug 2106219). The census counts memory and LEA
operands based on a 64-bit general register other than RSP and RBP, and keys
each disp32 outside -128..127 by its value, so a binary that repeats a few
hot offsets -- a JIT's runtime structures above all -- shows them at the top
of the table. The second line says what was left out and why: frame slots are
`tools/framescan`'s, RIP-relative and base-less operands have no one-byte
form, an FS or GS override addresses thread-local storage, and an EVEX
instruction's one-byte displacement is scaled by its operand size. Under a
frame pointer RBP is the frame's, which is why it is excluded; code that uses
RBP as a general register has those accesses undercounted. Operands an
instruction implies (PUSH's stack slot, MOVS's RSI) and multi-byte NOPs are
not memory accesses the compiler chose and are not counted at all.

The pointer-bias lines measure a compiler fix that needs no source change:
holding `p + B` in place of `p`, after one `lea r, [r + B]`, puts every field
in B-128..B+127 within a disp8 and the one at B within no displacement.
Neither GCC nor LLVM does it. Each value of a register is an epoch, given the
B that saves the most net of its LEA (four bytes when B fits a disp8, seven
otherwise):

* **extended block**: the epoch runs until a branch target, a JMP or RET, a
  CALL that clobbers the register, or a write; a Jcc does not end it, and
  other uses of the pointer are ignored, as a compiler that tracked the bias
  could. An estimate rather than a ceiling, since a compiler could share one
  LEA across blocks.
* **basic block**: a Jcc ends the epoch too, the register must be used only
  as a base inside it, and unless a write replaces it before the block ends,
  a second LEA restores it. That is a rewrite of the block in place, sound
  but for the branch targets a linear sweep cannot see.

On Fedora's libxul (Firefox 162, GCC) the two bounds recover about a quarter
and under a tenth of the 1.83% the four-byte displacements cost, and each
LEA is an instruction added: 6.5 bytes saved per LEA under the first bound
and 4.9 under the second. The values are spread thin: the most frequent
are offsets just past 127 that thousands of unrelated types share, which no
one layout change moves. The exception is `0x5f0`, 9,057 sites clustered
in the last few megabytes of `.text` in a load, subtract and store-back
shape -- likely the stack-pointer global of an RLBox wasm2c sandbox's
instance, and the kind of layout the census is for.

`-v` adds each value's first three sites. Displacements a relocation will
rewrite are masked out as the lint scan masks them, so a kernel module's
`mov rax, [rbx + sym]` is not counted as the value 0.

## Inlining census (`-n`, `--inlining`)

`x86lint -n` replaces the lint scan with a census of what the compiler left
as a call: where every direct call goes, and how many go to functions so
small that the call is most of what the caller pays for.

```
$ ./x86lint -n /usr/lib64/libc.so.6
inlining census: 359838 instructions, 0 undecodable bytes skipped
  calls: 12887 direct (call rel32), 550 indirect (through a register or memory)
    direct calls to a function start: 9676; into a function elsewhere than its start: 1; to a linker stub (PLT): 3210; to no sized function: 0
  tail jumps: 629 to another function's start, 96 to a linker stub; 63 jumps to a .cold fragment stay with their function
  callees by body bytes (the function's size less a leading ENDBR64, a frame-pointer frame and a trailing RET):
        body  functions      calls  tail jumps  share of direct calls
           0          2          2           0  0.02%
         1-8         31        177           3  1.37%
        9-16         52       1266          29  9.82%
       17-32        118        936          68  7.26%
       33-64        170        936          51  7.26%
      65-128        254       2059          69  15.98%
     129-256        377       2084         129  16.17%
        257+        633       2216         280  17.20%
  calls to functions of at most 16 body bytes: 1445 (11.21% of direct calls) to 81 functions
    of the functions: 60 exported in .dynsym (1406 calls), 49 forwarding with a final jump (322 calls), 2 empty (2 calls), 0 recursive
    replacing each call with its callee's body would add 13247 bytes before anything the inliner then simplifies; 12 of the calls have a body under the call's five bytes
  the functions of at most 16 body bytes most called:
       calls   tail  body  size  function
         896      0    16    20  <__stack_chk_fail> (exported)
         117     15    15    19  <__GI___dcgettext> (exported, forwarder)
          66      0    16    20  <__GI___chk_fail> (exported)
          51      0     7    12  <__GI___close_nocancel_nostatus> (exported)
          32      2    10    14  <__GI___pthread_mutex_unlock> (exported, forwarder)
    ...
    (61 more functions)
  functions: 3897 sized from .symtab
  code evidence: 9896 function symbols + 3799 .eh_frame FDEs + 0 Go pclntab functions covering 1497314 of 1528109 executable bytes
```

Every direct near call is placed against the binary's function ranges: on a
function's start, inside a function elsewhere than its start, in a linker
stub (the PLT and its variants, so an import reads as one rather than as a
call to nothing), or on no sized function. Unconditional jumps that leave
their function for another's start are tail calls and are counted beside the
calls; a jump to a `.cold` fragment is its function continuing and is counted
apart. Function ranges come from `.symtab`, or from the exports of `.dynsym`
when `.symtab` is stripped, and the `functions:` line says which: a stripped
distro library's exports place only the calls to exported functions, and the
line counts the rest as calls to no sized function. A relocatable object's
calls are resolved by relocations and are not placed. Under `-f` the call
sites come from the named function and every function stays a callee.

A callee is measured by its body: the symbol's size less a leading `ENDBR64`
(four bytes a CET build spends in every function), a frame-pointer frame
(`push rbp ; mov rbp, rsp` at the start and `pop rbp` before the return, five
bytes a frame-pointer build spends in every function) and a trailing `RET`, so
a function that returns a constant measures as the bytes that compute it, an
empty one measures 0, and a Fedora build's 20-byte symbol measures as the 10
bytes it does work in. The headline is the calls to functions of at most 16
body bytes, with three kinds told apart: a *forwarder* ends in a jump to the
function that does the work, so a call to it is a call that could have gone
there directly; an *empty* function has a body of 0 bytes; and an *exported*
one is interposable from outside the object, which is why GCC under `-fPIC`
leaves its calls alone. The size counterfactual is the plain one -- each call
replaced by its callee's body, nothing simplified -- so it mostly says that
tiny functions cost dynamically (a call/return pair, a return-predictor
entry, the calling convention) rather than in bytes, except for the calls
whose callee's body is under the call's own five bytes, which it counts.

Measured on 2026-11-05 (see TODO.md, "Inlining census"), the tiny callees are
mostly there on purpose -- Go's stack-growth and write-barrier stubs are
98.7% of its 22.6%, glibc's `__stack_chk_fail` is 62% of its 11.2%, and Rust's
`handle_alloc_error` leads libxul's -- and the real misses are the empty and
near-empty functions a cross-translation-unit call reaches in a build without
LTO: an empty debug hook called 3,837 times in libxul, 92 empty exported
functions with 1,105 calls in libLLVM. The controls behind that reading: two
translation units at `-O2` leave 92% (GCC) and 96% (clang) of their calls to
tiny functions in place and `-flto` removes every one; a shared object under
GCC's `-fPIC` sends its calls to its own exported functions through the PLT
rather than leaving them as direct calls, so GCC's semantic-interposition
cost hides in the `to a linker stub` count, not in this census's headline.

`-v` adds each ranked function's first three call sites. `-i`, `-r`, `-c` and
`-n` share one sweep and may be combined.

## JCC erratum audit (`-j`, `--jcc`)

Skylake-derived cores cannot cache a jump in the decoded-icache when the
jump's bytes cross a 32-byte boundary or its last byte is the last byte of
one; fetch falls back to legacy decode, and the cost is paid per execution,
so a hot loop pays it every iteration. `x86lint -j` reports whether a binary
was built with the assembler padding that avoids it.

This is the one report here that is a verdict rather than a finding. Every
check in the [check table](README.md#implemented-analyses) reads an instruction and says its bytes could have
been better; here the bytes are fine and what is wrong is where they landed,
so the fix is padding something *earlier* -- one build flag, not a rewrite --
and no single one of the 10-13% of jumps that touch a boundary is
individually at fault.

```console
$ ./x86lint -j /bin/bash
JCC erratum audit: 254073 instructions, 0 undecodable bytes skipped
  Jcc 30799 + JMP 12442: 5458 touch a 32-byte boundary (12.6%), 5688.50 expected unpadded
  verdict: mitigation absent (witnesses at the rate chance predicts)
  not in the verdict's scope: 29266 fused compare+Jcc pairs (6428 touching), 19612 CALL (3018), 3032 RET (92)
  informational: the erratum is Skylake through Comet Lake, Cascade Lake included; pass -t skylake to count it
```

What makes the verdict sound without a calibrated threshold is that
unmitigated code is *exactly* uniform with respect to the boundary. A jump of
length L occupies `[s, s+L-1]` and touches a boundary precisely when
`s mod 32 >= 32 - L`, which is L of the 32 residues, so each jump contributes
L/32 expected witnesses and the expectation for a whole scan is its jump
bytes over 32. That is arithmetic, not a fit, and the corpus lands on it:
bash, glibc, libcrypto, ld.so and libxul report 10.7-12.9% of their `Jcc` and
`JMP` on a boundary, every one of them within 5% of its own expectation. An
object assembled with `cc -Wa,-mbranches-within-32B-boundaries` reports 0 of
2,366, for 2.6% more text.

The evidence is asymmetric, and the four verdicts say so. One witness is
proof that whatever produced the code holding it did not pad, so `mitigation
absent` needs no minimum sample; the absence of witnesses means nothing until
enough jumps have been seen for chance to have produced one, so `mitigation
present` requires a scan expecting at least eight. Between them,
`partially mitigated` is a real configuration rather than a hedge -- a
mixed link, or a toolchain that pads compiler output and not hand-written
assembly, which is exactly what Go's own binaries are:

```console
$ ./x86lint -j /bin/go | sed -n '2,3p'
  Jcc 113255 + JMP 52098: 92 touch a 32-byte boundary (0.1%), 16581.65 expected unpadded
  verdict: partially mitigated (witnesses far below chance -- mixed objects, or a toolchain that pads compiler output and not hand-written assembly)
```

Go pads what its compiler emits and not what its runtime hand-writes
(`padJump` and `isJump` in `src/cmd/internal/obj/x86/asm6.go`, which
`makePjcCtx` turns off for `ctxt.IsAsm`), and those 92 are the hand-written
half. Its scope is also wider than gas's: `CALL` and `RET` come out at 55 of
104,059 and 8 of 28,022, where gas's `-malign-branch=jcc+fused+jmp` leaves
both alone. Reading the out-of-scope line beside the verdict is what
identifies which toolchain was at work, which is why those classes are
printed and why they never decide the verdict -- that and the fact that
whether a given compare and `Jcc` really macro-fuse depends on the core and
on operand shape, so an approximate predicate must not be allowed to
manufacture a witness.

Only `-t skylake` makes a missing mitigation a finding (exit 1); every other
target, the conservative `-t generic` default included, leaves the report
informational. The erratum is one named group of cores -- V8 enumerates the
affected models and steppings in `src/base/cpu/cpu-x86.cc` -- so unlike every
other per-core question here, the pessimistic reading is not the safe one:
applied by default it would fail every binary on a system that may never run
on an affected core.

The audit needs the address each jump will run at, which is why a
*relocatable* object is judged only when the section holding it is at least
32-byte aligned. That is not a formality: gas raises `.text` to 32-byte
alignment precisely when it pads, so that the padding it just inserted is not
undone by a linker placing the section at 16 mod 32. Sections below that are
counted and reported as skipped rather than guessed at. Sections with a real
address -- a linked executable's, or the JIT addresses
`tools/jitdump2elf.py` records -- are judged exactly.

The JIT case is the one this cannot be measured any other way. V8 implements
the mitigation (`Assembler::AlignForJCCErratum`) and SpiderMonkey implements
nothing, but V8's is gated on the host CPU actually having the erratum, so a
dump's verdict describes the machine that produced it and not the engine: on
an AMD host a V8 corpus reports `mitigation absent`, correctly, because
nothing there needed padding.

## Zero-extension audit (`-z`, `--zext`)

A 32-bit write zero-extends into bits 63:32; a 64-bit write promises nothing
about them. A JIT instruction selector that elides a zero-extension because
it believes an i32 producer left the upper half clear -- and is wrong, as
with a 64-bit `CVTTSD2SI` truncating a double -- leaves an index whose bounds
check, made at 32 bits, never saw the bits a 64-bit address uses. That is a
recurring sandbox-escape shape, and nothing in the machine code says which
width a value "is". The audit infers it from the readers: a 64-bit
definition read both as 32 and as 64 bits is reported, worst first --
`checked` (compared as 32 bits and used as a 64-bit address index, with no
64-bit range check of it anywhere), `index`, `base`, `arith`.

Unlike the lint scan this is a heuristic with false positives. Definitions
flow through each function's control-flow graph (direct branches and
fall-through; an ENDBR64 or anything else no direct edge reaches starts
unknown), through 64-bit register copies, RBP/RSP frame-slot spills and
reloads, and PUSH/POP pairs (a POP takes the top of the stack, or, past a
call whose callee may have popped its arguments, the innermost push of its
own register; a 64-bit load of `[rsp+8k]` with no call since reads the k-th
push from the top), and meet at joins by "may",
because the bug is a phi of a zero-extended Smi path and a 64-bit truncation
on the deferred double path. Values whose upper half is a function of the
lower (32-bit writes, MOVZX/MOVSX/MOVSXD, AND with a non-negative
immediate, a small constant step of one of those) are not definitions. A
call forgets every register.

What it is good for is a before/after diff of a code generator change. On
V8 (2026-11-30, d8 `--perf-prof` dumps through `tools/jitdump2elf.py`),
dropping the `movl` after `kArchTruncateDoubleToI` (CL 8879690) changed
nothing -- the same 3 `checked` findings on a truncation microbenchmark,
the same 71 in d8's builtins, no truncation-sourced finding in JetStream 3
-- while also planting the bug the reviewers worried about (claiming the
truncation zero-extends, so the selector drops the extension before an
index) added 14, 2 and 6 respectively, every one at a planted site. The
absolute counts are noisier: irregexp keeps its position register as a
sign-extended int32 in 64 bits by design (about 2,700 findings across
JetStream), spill reloads whose store the analysis lost account for most of
the ~130 left in JS code, and compiled C and C++ report counters the
compiler widened to 64 bits and compares as the `int` they were declared
(62 in bash, 175 in git, 162 in all of libLLVM).

## Speculation thunk audit (`-s`, `--thunks`)

A retpoline replaces an indirect branch with a call to a thunk that returns to
the intended target, so the branch predictor never sees an indirect transfer to
mistrain; a return thunk does the same for `RET`, which is what Retbleed and
SRSO attack. `x86lint -s` reports whether a binary was built that way --
`-mindirect-branch=thunk[-extern]` and `-mfunction-return=thunk[-extern]` in
GCC, `-mretpoline` in clang.

Like the JCC audit this is a verdict: the transformation is not an encoding a
peephole could suggest, no one unrouted return is at fault, and per site it
would be one finding per return in the binary. The signal is about as close to
binary as this tool gets, and it is positive on both sides rather than inferred
from absence -- a routed build *names* the thunk, in its relocations while it
is still an object and in its symbol table once linked, and contains none of
the instruction the thunk replaces.

```console
$ xzcat /lib/modules/$(uname -r)/kernel/drivers/net/amt.ko.xz > amt.ko
$ ./x86lint -s amt.ko
speculation thunk audit: 8441 instructions, 0 undecodable bytes skipped
  returns: 0 bare, 75 routed through a thunk -- routed (the image names a return thunk and holds no RET)
  indirect branches: 0 bare -- none in this image

$ ./x86lint -s /bin/bash | sed -n '2,3p'
  returns: 3032 bare -- not routed (the image names no return thunk)
  indirect branches: 239 bare -- not routed (the image names no indirect thunk)
```

Fedora's own kernel is the proof that this is worth checking: across 60 shipped
modules, 59 report `routed` and one has no returns at all to judge. Not one
reports a hole, which is the calibration -- a verdict that fired spuriously on
real input would be useless for the audit it exists for.

That sample happened to contain no paravirt calls, and a wider one did. A
module that reads an MSR or touches a page table calls through the kernel's
paravirt table, `call *pv_ops+N(%rip)`, which is an indirect branch in the
bytes and is not routed through any thunk. It is not a hole either: the kernel
patches every such site into a direct call at boot, and its source marks each
one `ANNOTATE_RETPOLINE_SAFE` for objtool. Across all 4,850 modules of Fedora's
7.2 kernel there are 2,187 of them in 168 modules, and before they were
recognized they called kvm.ko, i915.ko, xfs.ko, mac80211.ko and amdgpu.ko
`INCOMPLETE`. The audit now recognizes one by the relocation that fills its
displacement from `pv_ops` (or the pre-5.0 per-area tables, `pv_cpu_ops` and
the rest), counts it apart, and leaves it out of the verdict:

```console
$ xzcat /lib/modules/$(uname -r)/kernel/arch/x86/kvm/kvm.ko.xz > kvm.ko
$ ./x86lint -s kvm.ko | sed -n 3p
  indirect branches: 0 bare, 479 routed through a thunk, 125 through pv_ops (patched to direct calls at boot) -- routed (the image names an indirect thunk and holds no other indirect CALL or JMP)
```

The symbol decides and not the encoding: an indirect call through any other
table, in the same instruction form, is still bare. That evidence exists only
while the object is relocatable; in a linked kernel image the operand is a
resolved address and a paravirt site reads as bare.

The same sweep found one more module, sgi-gru's gru.ko, reported as a hole
over five returns that were `iretq` (`48 cf`): the kernel's `sync_core()`
serializes the pipeline with an IRET to itself. XED files IRET and far RET in
the RET category, but a return thunk replaces only a near `RET`, so only those
are counted. With both fixes every one of the 4,850 modules reports `routed`,
or `none` where it has no transfer of the kind.

**The one thing reported as a finding is a hole, not an absence.** A bare `RET`
in an image that names a return thunk means the build asked for the mitigation
and something escaped it -- hand-written assembly the conversion missed is
exactly how that happens -- so that exits 1. A binary that names no thunk never
opted in, and saying so is describing a build rather than judging one: these
are kernel and hypervisor mitigations, userspace does not use them, and unlike
the JCC erratum there is no `-t` value that would change the answer, because
what decides is what the binary *is* and not which CPU runs it.

**A thunk's own body is excluded, and it has to be.** The trampoline GCC emits
ends in the very `RET` it exists to replace, and a retpoline's ends in a `RET`
that jumps to the target it pushed. Without excluding those bodies, an image
that defines its thunks rather than importing them would always report a hole,
and the hole it reported would be the mitigation itself. GCC also emits both
symbols with `st_size` 0, so the extent comes from the next symbol in the
section -- the same rule the scan applies to an unsized assembly label.

Two limits worth stating. The routed *count* is exact only while the object is
relocatable, since a linked image has resolved those branches into ordinary
direct ones; there the symbol's presence carries the verdict and the count
reads zero. And a linked image is judged whole, passengers included: a
retpoline-built program linked against an ordinary libc reports `INCOMPLETE`
because libc's returns really are unrouted, which is accurate but says more
about the link than about the code. A kernel module has no such passengers,
which is why it is the case with clean semantics.

## Build-property audit (`-p`, `--properties`)

`x86lint -p` reports build properties that a function's own code reveals, as
fractions of the functions rather than facts about the image. That makes the
function table part of the measurement rather than an optimization: a binary
with no table at all has no denominator, which is the one contract this shares
with nothing else here.

It answers two questions so far: what fraction of functions carry a stack
canary, and what fraction keep a frame pointer.

```console
$ ./x86lint -p /bin/go | sed -n '2,4p'
  stack protector: 0 of 14862 functions (0.0%) -- no stack protector
  frame pointers: 12490 of 14862 functions (84.0%) -- kept (-fno-omit-frame-pointer; leaves that need no frame have none)
  measured over the function symbols in .symtab
```

### Stack protector

The fraction is the point. `checksec` and `hardening-check` read
the symbol table and report whether `__stack_chk_fail` is *present*, which is
a yes or no; counting the functions that actually load the guard separates
*none* from *some* from *every one*, which is what distinguishes the three
flag settings. Verified against all three: 0% with no flag, 25% under
`-fstack-protector-strong` for the one function of four with an escaping
array, 100% under `-fstack-protector-all`.

```console
$ ./x86lint -p /usr/lib64/libc.so.6 | sed -n '2,3p'
  stack protector: 1513 of 6943 functions (21.8%) -- -fstack-protector or -strong
  measured over the function symbols in .symtab

$ ./x86lint -p /usr/lib64/ld-linux-x86-64.so.2 | sed -n '2p'
  stack protector: 1 of 474 functions (0.2%) -- no stack protector (the guard is read but no handler is named, so this is where it gets set up)
```

The loader is why the verdict rests on two signals and not one. Reading the
guard is not being protected by it: `ld.so` touches `%fs:0x28` in exactly one
function, that being where the guard is established for everyone else, and it
names no `__stack_chk_fail` at all. An earlier version called that binary
`-fstack-protector` on the strength of one initializer. A protected function
must be able to fail, so with no handler named anywhere the verdict is
`no stack protector` however many functions touch the slot.

The converse is a verdict of its own. A handler named with no examined
function reading the guard means the protected functions are outside the
sample, not that there are none: Firefox 160's libfreeblpriv3.so exports two
functions, neither reads the guard, and the code `.dynsym` does not list holds
536 guard loads. An earlier version called that `no stack protector` too, on a
sample of two. The report now says the protection is in code the sample does
not cover, and names the handler as the reason it knows.

The kernel keeps its guard elsewhere. A kernel object reads the per-CPU
guard as `%gs:__stack_chk_guard(%rip)` (`__ref_stack_chk_guard` in a module),
a displacement the linker fills in and the bytes cannot tell from any other
per-CPU variable: kvm.ko reads ten of them through `%gs`. So in a relocatable
object the audit also counts a `%gs` read whose field is relocated against
the guard symbol. That moved Fedora's kvm.ko from 0 to 534 of its 4,573
functions, matching objdump's count of functions referencing the guard, and
across the 4,886 modules of a Fedora 7.3 kernel 3,614 modules now read
`-fstack-protector or -strong` where none did. Such a read is protection
evidence by itself, without `__stack_chk_fail` named, because the kernel's
setup writes the guard rather than reading it: ae4dma.ko protects one
function, a worker loop that never returns, so it checks no guard and names
no handler.

Which functions `-strong` protects is not decidable from the bytes -- it turns
on having a local array or an address-taken local -- so the partial verdict
names both flags and does not choose between them. The audit is informational
and never sets the exit status: coverage is a policy choice rather than a
defect at any level, and partial coverage is precisely what `-strong` means.

Two things to know about the denominator. `.symtab` is preferred, or the
MiniDebugInfo `.symtab` with `.dynsym` (see [What the driver scans](design.md#what-the-driver-scans)); where neither is there --
every Ubuntu binary -- the audit measures over the function entries in
`.eh_frame` instead and says so. An FDE is emitted for every
compiled function, internal or exported, and `strip` keeps it because the
unwinder needs it. Against the `.symtab` that Fedora's MiniDebugInfo restores,
the two tables give the same stack-protector share for libcrypto (13.2%),
libLLVM (44,363 of 129,134 both ways) and libxul (79,064 functions, 25.2%).
A function is counted once per entry, not per name: identical code folding
leaves one body under many names, and libxul's 371,786 sized function symbols
sit at 313,772 addresses. Only an image with no usable `.eh_frame` -- assembly without CFI --
still falls back to `.dynsym`, whose exports are a biased sample: Fedora's
libxul exports two functions, and an earlier version measured it over those.
And the guard load is not a prologue-only phenomenon: GCC
schedules it wherever the register pressure allows, and the first version of
this measured only the first dozen instructions of each function, which
undercounted `/bin/bash` by 35%.

### Alignment

Where functions and loop heads -- the targets of a function's backward
branches -- sit against 16-, 32- and 64-byte boundaries, against the 1 in 16,
32 and 64 a layout that ignored them would give:

```console
$ ./x86lint -p /usr/lib64/libc.so.6 | grep alignment
  function alignment: 3778 of 3790 functions at 16 bytes or more (99.7%), 54.9% at 32, 29.9% at 64 -- chance is 6.3%, 3.1%, 1.6%
  loop alignment: 3812 of 14247 loop heads at 16 bytes (26.8%) -- chance is 6.3%
```

GCC pads loop heads with a skip limit (`-falign-loops`), so its share sits
well above chance without reaching all of them: bash 22.3%, glibc 26.8%.
Fedora's clang-built libLLVM is at chance, 6.5%. A local clang 20 libxul
reads 31.7%, so this is a reading of a build, not of a compiler. Go aligns
every function to 32 and half its loop heads to 16. GCC's cc1 has 41.2% of
its functions on 16, because the code GCC optimizes for size is not
aligned. In a relocatable object the rows are measured only in sections
aligned to 64 or more, where an offset keeps its residue.

### Cold fragments

A PGO build splits each function's unlikely code out of line: GCC's
`foo.cold`, entered by a jump from inside `foo`'s frame. A fragment has no
entry to carry ENDBR64, no prologue to keep a frame pointer and no frame to
protect, so counted as a function it lowers every share above. `-p` sets
fragments apart and tallies only their fingerprint. It finds them by name,
or, stripped, by an FDE whose CFA does not start at the entry's `rsp+8`
(`DW_CFA_def_cfa_offset 16` before any advance, say):

```console
$ ./x86lint -p /usr/lib64/firefox/libxul.so | sed -n '1,2p;/cold fragments/p'
build properties: 279525 functions examined
  stack protector: 76899 of 279525 functions (27.5%) -- -fstack-protector or -strong
  cold fragments: 34247 (2136774 instructions) set apart from the functions -- the far half of a hot/cold split, with no entry of its own
    in the cold fragments: GCC 6443, LLVM 0, INC/DEC only 0, both 0, none 27804
```

The 34,247 are exactly libxul's `.cold` symbols, and setting them apart
moves its stack-protector share from 25.2% to 27.5%. The FDE test alone, on
a copy without MiniDebugInfo, finds 29,021 of them, and cc1's 9,733 of
11,521. It never fires falsely, since with names present the union is the
names. A fragment entered before its parent pushed anything starts at
`rsp+8` too, and is the part no stripped reading can see.

### Function edges: ENDBR64, zeroed registers, stack-clash probes

Three more properties read off a function's entry, exits and frame:

- **ENDBR64 at entry** -- the landing pad `-fcf-protection=branch` and the
  kernel's `X86_KERNEL_IBT` put on every function that can be reached
  indirectly. GCC leaves a static function whose address is never taken
  bare, so the reading is some against none. `-e` checks the
  indirect-branch targets themselves; this is the share of the functions.
- **Zeroed call-used registers** -- a call-clobbered register that holds no
  return value (RCX, RSI, RDI, R8-R11) zeroed immediately before a return,
  which is what `-fzero-call-used-regs=used-gpr`, the kernel's
  `ZERO_CALL_USED_REGS`, does and nothing else has reason to. In a module a
  return is a `jmp` relocated against a return thunk, which the relocation
  identifies. Not measured on a Go binary, whose register ABI returns
  values in those registers.
- **Stack-clash probes** -- of the functions moving RSP down by more than a
  page, how many do it a page at a time and touch each page (`sub rsp,
  4096` then `or qword [rsp], 0`, or LLVM's `mov`), as
  `-fstack-clash-protection` compiles it. A partial reading does not say
  why the rest go unprobed. They can be assembly, which the flag does not
  reach (openblas's kernels), code built without the flag, or frames the
  compiler itself left unprobed. Fedora 45's GCC 16 builds of tar,
  libsodium, libicuuc and libaom allocate seven frames of 0x1010-0x1020
  bytes in one unprobed `sub`, in units whose recorded flags include
  `-fstack-clash-protection` (GCC PR129156); Ubuntu 26.10's GCC 15 builds
  have none. `-a security` names each such frame, as the [unprobed stack
  allocation](analyses.md#unprobed-stack-allocation) finding.

The first two tell the two distributions' kernels apart. Across all 4,886
modules of Fedora 45's 7.3.6 kernel, 210,350 of 617,235 functions open with
ENDBR64 and none zeroes before returning. Across Ubuntu 26.10's 6,953, none
of 735,633 functions opens with ENDBR64 and 309,272 zero before returning.
Fedora's bash, libLLVM and cc1 probe every frame larger than a page.

### FORTIFY

`-D_FORTIFY_SOURCE` redirects a call to `memcpy`, `sprintf`, `read` and the
other 80-odd functions glibc guards to a checked form, `__memcpy_chk` and so
on, wherever the compiler cannot prove the bounds safe. checksec reports
whether any `__*_chk` is imported; `-p` counts the calls. Each call is
resolved to its callee: through the PLT entry it lands on and the GOT slot
that entry reads, through the slot directly for `-fno-plt` code, or to the
function the image defines. Then it is counted as checked or plain
against the 86 checked functions glibc 2.44 exports:

```console
$ ./x86lint -p /usr/libexec/gcc/x86_64-redhat-linux/16/cc1 | grep FORTIFY
  FORTIFY: 0 of 7105 calls to fortifiable functions checked (0.0%), 0 of 21 functions -- no _FORTIFY_SOURCE
$ ./x86lint -p /usr/bin/bash | grep FORTIFY
  FORTIFY: 985 of 1193 calls to fortifiable functions checked (82.6%), 21 of 29 functions -- _FORTIFY_SOURCE (a call whose bounds the compiler proved stays plain)
```

GCC's own compiler and runtime libraries are the Fedora binaries built
without it. A fortified build never reaches 100%, since a call whose bounds
are proved stays plain -- libxul checks 229 of its 20,099 `memcpy` calls --
so the reading is some checked calls against none. `-v` lists each function's
two counts. bash's 29 functions match objdump's `@plt` call targets
exactly. A relocatable object's calls are still relocations, and the row is
not measured there.

### Interposable self-calls

A shared library compiled `-fPIC` keeps every exported function preemptible
unless told otherwise, so a call from inside the library to one of its own
exports goes through its PLT entry or GOT slot, where the loader could
redirect it. `-fno-semantic-interposition`, `-Bsymbolic` and hidden aliases
make those calls direct. `-p` counts, of the calls the same call-site pass
resolves to the object's own exports, how many still take the indirect path:

```console
$ ./x86lint -p /usr/lib64/libzstd.so.1 | grep self-calls
  self-calls through the PLT or GOT: 651 of 651 calls to the object's own exported functions (100.0%; 651 PLT, 0 GOT) -- interposable (-fsemantic-interposition, GCC's -fPIC default)
$ ./x86lint -p /usr/lib64/libLLVM.so.23.1 | grep self-calls
  self-calls through the PLT or GOT: 0 of 325713 calls to the object's own exported functions (0.0%; 0 PLT, 0 GOT) -- bound directly (-fno-semantic-interposition, -Bsymbolic, or hidden aliases)
```

libzstd's 651 match objdump's count of calls to its own exports at `@plt`.
glibc's 1,640 of 7,649 are deliberate: `malloc` and its siblings are called
through the PLT so that a replacement allocator interposes them. An
executable, ET_EXEC or a PIE without a `DT_SONAME`, binds its own functions
whatever the flags, and the row is not measured there.

### Compiler fingerprints and languages

Fedora strips `.comment`, so which compiler built a binary has to come from
its bytes. Two habits survive stripping and differ between GCC and LLVM
(clang, rustc). The stack-protector check decides wherever there is one:
GCC compares with `sub reg, %fs:0x28`, LLVM reloads the guard and compares
registers, at `-O2` and `-Os` alike. Without a canary, GCC adds 1 where LLVM
emits `inc` -- libLLVM has 106,862 `inc r32` to 152 `add $1`. But GCC and Go
emit `inc` too, GCC in code it optimizes for size (`-Os`,
`__attribute__((cold))`, the `.cold` half of a PGO split), so INC/DEC alone
is its own class and not an LLVM verdict. Each function falls in one class,
weighed by functions and by instructions:

```console
$ ./x86lint -p /usr/lib64/firefox/libxul.so | sed -n '/fingerprints/,/unmangled/p'
  compiler fingerprints:
    GCC (SUB-checked canary, or ADD/SUB 1): 91339 functions (29.1%), 13221382 instructions (50.9%)
    LLVM (canary reloaded for the check): 0 functions (0.0%), 0 instructions (0.0%)
    INC/DEC only (LLVM, Go, GCC optimizing for size, or assembly): 29575 functions (9.4%), 6879366 instructions (26.5%)
    ADD/SUB 1 and INC/DEC: 371 functions (0.1%), 378053 instructions (1.5%)
    no fingerprint: 192487 functions (61.3%), 5485886 instructions (21.1%)
  languages by symbol mangling:
    C++ (_Z): 263439 functions, 16753969 instructions (64.5%)
    Rust (_R, or _ZN with a 17h hash): 41280 functions, 7958736 instructions (30.7%)
    unmangled (C, Go, assembly): 9053 functions, 1251982 instructions (4.8%)
```

Fedora's libxul is GCC-built C++ and LLVM-built Rust, and no function has
an LLVM-style canary because Rust emits none. The local clang-built libxul
reads the converse: 90,331 functions LLVM, 102 (0.1% of the instructions)
GCC. The languages line needs names, so it appears only over `.symtab` or
MiniDebugInfo; its Rust count matches `tools/split.py`'s exactly.

### Frame pointers

A `push rbp` immediately followed by `mov rbp, rsp`, near enough the entry to
be the prologue. Both halves are required and the pairing is most of the work:
1,031 of bash's functions open with `push rbp` and only 753 follow it with the
`mov` (counted together over one disassembly), the other 278 using `rbp` as an
ordinary callee-saved register.

"Near enough" is four instructions rather than zero, which is the other half of
the work. A CET binary opens every address-taken function with `endbr64`, and
Go opens most functions with a two- or three-instruction stack-growth check
before the identical pair -- allowing for that moved `/bin/go` from 4.8% to
84.0%, so a window of zero would have reported a language whose runtime
maintains frame pointers throughout as having none. An assignment to `rbp`
before the pair disqualifies it, since a pair following one is not establishing
a frame.

The two halves need not be adjacent. GCC schedules independent work between
them -- `push rbp ; mov edi, 0x14 ; mov rbp, rsp ; call malloc` -- in a third of
its frames, and requiring the pair read bash at 48.8% and qemu at 36.6% where
they are 67.8% and 72.0%. Up to 16 instructions may come between (the longest
gap measured across glibc, bash, gdb, git, qemu and libnode is 11), provided
none writes `rsp` or `rbp` or branches: another push would leave `rbp` pointing
past the saved `rbp`. Clang and rustc emit the pair adjacent, and Fedora's
libLLVM still reads 2 of 129,134.

The reading is a nonzero share against a zero one, not a high one: a leaf that
needs no frame does not get one even under `-fno-omit-frame-pointer`, so no
real build reaches 100%. Fedora's GCC builds report 50-72% (glibc, bash, gdb,
qemu), `/bin/go` 83%, and an ordinary `-O2` object none at all. This is why
the finding population x86lint reports on libxul includes 34,930 `mov rbp, rsp`
writes killed by a later `pop rbp`: that is a build-flag artifact rather than
dead code, and this line is what says so.
