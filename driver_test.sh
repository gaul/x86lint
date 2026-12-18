#!/bin/sh
# Smoke test for the ELF driver (main.c): section walk, symbol-table scan
# restriction and its -A override, -v per-finding lines with section-relative
# offsets, the --json document, the summary tail, and the grep-convention
# exit codes (0 clean scan, 1 opportunities found, 2 tool failure).
# Fixtures are tiny static ELFs assembled with the system toolchain at run
# time; instructions are spelled as .byte so the assembler cannot pick
# different encodings.
set -u

X86LINT=${X86LINT:-./x86lint}

# The suite never skips itself on toolchain grounds. A skip that exits 0 is
# indistinguishable from a pass to make and to CI, so an environment that
# cannot build the fixtures is a failure to run the suite (exit 2), not a
# silent success. armlint's runner refuses the same way.
if ! command -v cc >/dev/null 2>&1; then
    echo "driver_test.sh: no C compiler to build the fixtures" >&2
    exit 2
fi

dir=$(mktemp -d) || exit 2
trap 'rm -rf "$dir"' EXIT
status=0
snapdir="$(dirname "$0")/snapshots"

fail() {
    echo "FAIL: $*" >&2
    status=1
}

# run <expected_rc> <args...>: invoke the driver, capture combined output in
# $dir/out, and assert the exit code.
run() {
    expected=$1
    shift
    "$X86LINT" "$@" >"$dir/out" 2>&1
    rc=$?
    if [ "$rc" -ne "$expected" ]; then
        fail "x86lint $* exited $rc, expected $expected"
    fi
}

# snapshot <name> <x86lint args...>: pin the tool's whole report for a
# fixture rather than asserting facts about it, which is what catches
# formatting drift, a stray extra finding, and a count on a line nobody
# thought to grep. Every mismatch is reported and the suite continues, so one
# run shows every changed output instead of one assertion failure per rebuild.
#
# What the link chooses is normalized away, because it moves with binutils
# version and default linker script and would otherwise churn the snapshots
# across machines: the section index, the section's load address, the absolute
# vaddr --json prints, the census's sample addresses, the address of an
# unpadded branch target, and whether the linker synthesized an empty ISA_1_USED
# word where it could have emitted no property note at all (the tool reports
# both spellings faithfully; only one can be in a file). The fixture directory
# and argv[0] are masked for the same reason; a one-digit address is left alone,
# since no linker chooses one and 0x0 is what an unlinked object says of itself.
# Section-relative offsets, symbol
# names, counts, byte spellings and the summary tables all stay, which is the
# part that is the tool's own. The exit status is recorded too, so a snapshot
# pins the grep-convention code as well as the report.
#
# REGEN=1 rewrites the snapshots from current output; review that diff rather
# than editing a snapshot by hand.
snapshot() {  # snapshot <name> <args...>
    snapname=$1
    shift
    "$X86LINT" "$@" >"$dir/raw" 2>&1
    snaprc=$?
    {
        sed -e 's/vaddr 0x[0-9a-f]\{2,\}/vaddr 0xADDR/' \
            -e 's/^== section [0-9][0-9]* /== section N /' \
            -e 's/"vaddr": [0-9][0-9]*/"vaddr": N/' \
            -e 's/ at 0x[0-9a-f]*\(, 0x[0-9a-f]*\)*$/ at 0xADDR/' \
            -e 's/>: 0x[0-9a-f]*\(, 0x[0-9a-f]*\)*$/>: 0xADDR/' \
            -e 's/ENDBR64: 0x[0-9a-f]*/ENDBR64: 0xADDR/' \
            -e 's/^  GNU property ISA note: used = 0$/  GNU property ISA note: none/' \
            -e "s|$dir/|<fixtures>/|g" \
            -e "s|$X86LINT|x86lint|g" "$dir/raw"
        echo "exit status: $snaprc"
    } >"$dir/snap"
    if [ "${REGEN:-0}" = 1 ]; then
        mkdir -p "$snapdir"
        cp "$dir/snap" "$snapdir/$snapname.txt"
        echo "regenerated snapshots/$snapname.txt"
    elif [ ! -f "$snapdir/$snapname.txt" ]; then
        fail "no snapshot for '$snapname' (run REGEN=1 $0 to create it)"
    elif ! diff -u -L "snapshots/$snapname.txt" -L "current output" \
            "$snapdir/$snapname.txt" "$dir/snap" >"$dir/snapdiff"; then
        fail "snapshot '$snapname' differs from snapshots/$snapname.txt:"
        sed 's/^/    /' "$dir/snapdiff" >&2
    fi
}

expect() {  # expect <pattern> [description]
    grep -qE "$1" "$dir/out" || fail "missing '${2:-$1}' in output of last run"
}

reject() {  # reject <pattern> [description]
    grep -qE "$1" "$dir/out" && fail "unexpected '${2:-$1}' in output of last run"
}

# _start is a sized function symbol holding exactly one finding (the modrm
# xchg, whose rewrite to 91 is unconditional -- no liveness dependence). Two
# more xchg bytes sit OUTSIDE its range: the default symbol-restricted scan
# must mask them (they count as skipped, not instructions) and -A must not.
cat >"$dir/finding.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # 0x0: mov eax, 60 (clean)
    .byte 0x87, 0xc8                    # 0x5: xchg eax, ecx (oversized XCHG)
    .byte 0x31, 0xff                    # 0x7: xor edi, edi (clean)
    .byte 0x0f, 0x05                    # 0x9: syscall (clean)
    .size _start, . - _start
    .byte 0x87, 0xc8                    # 0xb: outside _start, masked by default
    .section .note.GNU-stack, "", @progbits
EOF

# A two-instruction finding and a one-instruction one, for --json's
# "partners": the LEA folds into the load after it, and the XCHG stands
# alone.
cat >"$dir/window.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x48, 0x8d, 0x04, 0xb7        # 0x0: lea rax, [rdi+rsi*4]
    .byte 0x48, 0x8b, 0x00              # 0x4: mov rax, [rax]
    .byte 0x87, 0xc8                    # 0x7: xchg eax, ecx
    .byte 0x0f, 0x05                    # 0x9: syscall
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/clean.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # mov eax, 60
    .byte 0x31, 0xff                    # xor edi, edi
    .byte 0x0f, 0x05                    # syscall
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# Three extension-gated patterns in one fixture: a NOT/AND pair that folds
# to ANDN (a finding only under -m bmi1; the trailing sub kills the flags
# the fold's PF gate watches), a load/BSWAP pair that folds to MOVBE (only
# under -m movbe), and a MOV/SUB pair that folds to an NDD sub (only under
# -m apx). Each -m run must see exactly its own finding.
cat >"$dir/bmi.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xf7, 0xd0                    # not eax
    .byte 0x21, 0xc8                    # and eax, ecx
    .byte 0x8b, 0x06                    # mov eax, [rsi]
    .byte 0x0f, 0xc8                    # bswap eax
    .byte 0x89, 0xf8                    # mov eax, edi
    .byte 0x29, 0xf0                    # sub eax, esi
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# The target axis: a fold whose worth is per-core. lea rax, [rbx+rcx] ; add
# rax, 8 makes a three-component LEA, which is 3 cycles on port 1 from Sandy
# Bridge through Cascade Lake and 1 cycle on Ice Lake, so the same fold is a
# trade there and a win here. A zeroing SUB moves the other way: rewriting it
# to XOR buys nothing outside the low-power line.
cat >"$dir/target.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x48, 0x8D, 0x04, 0x0B        # lea rax, [rbx+rcx]
    .byte 0x48, 0x83, 0xC0, 0x08        # add rax, 8
    .byte 0x48, 0x8B, 0x00              # mov rax, [rax]
    .byte 0x29, 0xC9                    # sub ecx, ecx
    .byte 0xC3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# An advisory: the SETcc zero-extension's fix belongs upstream of the
# flag-setter, which a peephole cannot prove safe, so it is suggested rather
# than verified and the default scan withholds it.
cat >"$dir/advisory.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x0f, 0x94, 0xc0              # setz al
    .byte 0x0f, 0xb6, 0xc0              # movzx eax, al
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# The dynamic linker's import glue is not compiler output, so the scan skips
# it by section name. Linked stripped so no symbol restriction is in play:
# that is the configuration the exclusion exists for, and it is also the one
# where the section-name table is not otherwise read, which is where an
# earlier version of this exclusion silently did nothing.
cat >"$dir/pltskip.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x87, 0xc8                    # xchg eax, ecx (oversized XCHG)
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .plt,"ax",@progbits
    .byte 0x87, 0xc8                    # same finding, in the glue
    .section .plt.sec,"ax",@progbits
    .byte 0x87, 0xc8                    # and in a .plt.* variant
    .section .note.GNU-stack, "", @progbits
EOF

# A 3E-prefixed indirect call is exempt from CET indirect-branch tracking
# and is flagged; the same prefix on an indirect JMP is the compilers'
# switch-table idiom and must stay clean.
cat >"$dir/notrack.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x3e, 0xff, 0xd0              # notrack call rax (IBT bypass)
    .byte 0x3e, 0xff, 0xe0              # notrack jmp rax (switch idiom)
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# Attribution fixture: two sized functions holding two and one findings,
# plus an unsized label (no .size) holding a fourth -- the masked scan
# still reaches it (unsized coverage extends to the section end) but
# attribution, sized-only, books it against no function.
cat >"$dir/perfunc.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x87, 0xc8                    # 0x0: xchg eax, ecx (finding)
    .byte 0x87, 0xc8                    # 0x2: xchg eax, ecx (finding)
    .byte 0xc3                          # ret
    .size _start, . - _start
    .globl f2
    .type f2, @function
f2:
    .byte 0x87, 0xc8                    # 0x5: xchg eax, ecx (finding)
    .byte 0xc3                          # ret
    .size f2, . - f2
    .globl f3
    .type f3, @function
f3:
    .byte 0x87, 0xc8                    # 0x8: xchg eax, ecx (finding)
    .byte 0xc3                          # ret
    .section .note.GNU-stack, "", @progbits
EOF

# Census fixture for -i: one v2 instruction, one v3, one x87 control
# instruction, the rest baseline.
cat >"$dir/census.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xf3, 0x0f, 0xb8, 0xc0        # popcnt eax, eax (v2)
    .byte 0xc5, 0xfd, 0xfc, 0xc0        # vpaddb ymm0, ymm0, ymm0 (v3 AVX2)
    .byte 0xd9, 0x28                    # fldcw [rax] (x87 control/env)
    .byte 0xc3                          # ret (baseline)
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# Register-census fixture for -r: one site of each register-numbering cost,
# a control beside each that pays nothing, and a trailing xchg outside the
# sized _start for the evidence column.
cat >"$dir/regs.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x41, 0x54                    # push r12: REX.B for the number
    .byte 0x48, 0x89, 0xd8              # mov rax, rbx: REX.W, no cost
    .byte 0x40, 0x88, 0xc6              # mov sil, al: bare REX for SIL
    .byte 0x88, 0xe0                    # mov al, ah: a high byte
    .byte 0xc4, 0xc1, 0x71, 0xfe, 0xc1  # vpaddd xmm0, xmm1, xmm9: C4 for B
    .byte 0xc5, 0xf1, 0xfe, 0xc2        # vpaddd xmm0, xmm1, xmm2: C5
    .byte 0x49, 0x8b, 0x04, 0x24        # mov rax, [r12]: SIB for R12
    .byte 0x48, 0x8b, 0x04, 0x24        # mov rax, [rsp]: SIB, no choice
    .byte 0x41, 0x8b, 0x45, 0x00        # mov eax, [r13+0]: disp8 for R13
    .byte 0x8b, 0x05, 0, 0, 0, 0        # mov eax, [rip+0]
    .byte 0x41, 0x5c                    # pop r12: REX.B again
    .byte 0xc3                          # ret
    .size _start, . - _start
    .byte 0x87, 0xc8                    # xchg eax, ecx (outside _start)
    .section .note.GNU-stack, "", @progbits
EOF

# Constant-census fixture for -c: the widths, the two keyings of a value
# (operand width, and imm32 against imm64 for one 64-bit value), the three
# roles, a MOV and SHL building a 64-bit value, repeats within _start, the
# same value again in a second function (no repeat), and a trailing MOVABS
# outside both for the unevidenced and in-no-function counts.
cat >"$dir/consts.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x48, 0xb8, 0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf   # movabs rax, 0xbf58476d1ce4e5b9
    .byte 0xb8, 0x05, 0x40, 0x00, 0x80                                 # mov eax, 0x80004005
    .byte 0x3d, 0x05, 0x40, 0x00, 0x80                                 # cmp eax, 0x80004005: carried again
    .byte 0xc7, 0x00, 0x05, 0x40, 0x00, 0x80                           # mov dword [rax], 0x80004005: and stored
    .byte 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff                     # mov rax, -1: imm32, a 64-bit value
    .byte 0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff   # movabs rax, -1: the same value in eight bytes
    .byte 0x68, 0x78, 0x56, 0x34, 0x12                                 # push 0x12345678
    .byte 0xa9, 0x01, 0x00, 0x00, 0x00                                 # test eax, 1: four bytes for a value that fits one; TEST has no imm8 form
    .byte 0x83, 0xe0, 0x0f                                             # and eax, 0xf: imm8, not wide
    .byte 0xb8, 0xfb, 0xff, 0x00, 0x00                                 # mov eax, 0xfffb
    .byte 0x48, 0xc1, 0xe0, 0x30                                       # shl rax, 48: together 0xfffb000000000000
    .byte 0xc3                                                         # ret
    .size _start, . - _start
    .globl second
    .type second, @function
second:
    .byte 0x48, 0xb8, 0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf   # movabs rax, 0xbf58476d1ce4e5b9: another function, no repeat
    .byte 0xc3                                                         # ret
    .size second, . - second
    .byte 0x48, 0xb8, 0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf   # the same, outside every function
    .section .note.GNU-stack, "", @progbits
EOF

# Offset-census fixture for -o: three blocks, each ending in RET. RDI's
# fields at 0xc8..0xd8 beside 0x10 and 0 save 4 bytes under a bias in
# 89..127, RBX's six at 0x100..0x128 save 12 under a bias of 0x100 (5 once
# the basic-block bound restores callee-saved RBX), and RSI's three at
# 0x200..0x210 save 3, which the basic-block bound refuses because MOV RDI,
# RSI reads the pointer. The RSP, RIP and FS operands are not counted.
cat >"$dir/offsets.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x48, 0x8b, 0x87, 0xc8, 0x00, 0x00, 0x00         # mov rax, [rdi+0xc8]
    .byte 0x48, 0x03, 0x87, 0xd0, 0x00, 0x00, 0x00         # add rax, [rdi+0xd0]
    .byte 0x48, 0x89, 0x87, 0xd8, 0x00, 0x00, 0x00         # mov [rdi+0xd8], rax
    .byte 0x8b, 0x4f, 0x10                                 # mov ecx, [rdi+0x10]
    .byte 0x8b, 0x17                                       # mov edx, [rdi]
    .byte 0xc3                                             # ret
    .byte 0x48, 0x8b, 0x83, 0x00, 0x01, 0x00, 0x00         # mov rax, [rbx+0x100]
    .byte 0x48, 0x8b, 0x8b, 0x08, 0x01, 0x00, 0x00         # mov rcx, [rbx+0x108]
    .byte 0x48, 0x8b, 0x93, 0x10, 0x01, 0x00, 0x00         # mov rdx, [rbx+0x110]
    .byte 0x48, 0x8b, 0xb3, 0x18, 0x01, 0x00, 0x00         # mov rsi, [rbx+0x118]
    .byte 0x48, 0x8b, 0xbb, 0x20, 0x01, 0x00, 0x00         # mov rdi, [rbx+0x120]
    .byte 0x48, 0x8b, 0xab, 0x28, 0x01, 0x00, 0x00         # mov rbp, [rbx+0x128]
    .byte 0xc3                                             # ret
    .byte 0x48, 0x8b, 0x86, 0x00, 0x02, 0x00, 0x00         # mov rax, [rsi+0x200]
    .byte 0x48, 0x8b, 0x8e, 0x08, 0x02, 0x00, 0x00         # mov rcx, [rsi+0x208]
    .byte 0x48, 0x8b, 0x96, 0x10, 0x02, 0x00, 0x00         # mov rdx, [rsi+0x210]
    .byte 0x48, 0x8b, 0x84, 0x24, 0x00, 0x02, 0x00, 0x00   # mov rax, [rsp+0x200]
    .byte 0x48, 0x8b, 0x05, 0x00, 0x10, 0x00, 0x00         # mov rax, [rip+0x1000]
    .byte 0x64, 0x48, 0x8b, 0x83, 0x00, 0x02, 0x00, 0x00   # mov rax, fs:[rbx+0x200]
    .byte 0x48, 0x89, 0xf7                                 # mov rdi, rsi
    .byte 0xc3                                             # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# Inlining-census fixture for -n: _start calls g twice (a two-byte body:
# ENDBR64 + XOR + RET), h once (twenty bytes of MOV), itself once, into the
# middle of h once, into a PLT-shaped stub section once, an unsized label
# once, e once (a frame-pointer frame around nothing) and w once (the same
# frame around a jump to g, a forwarder), then through memory and through a
# register; t tail-jumps to g; the unsized label's own call to g is in no
# function.
cat >"$dir/inline.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    endbr64
    call g
    call g
    call h
    call _start
    call h+1
    call stub
    call nowhere
    call e
    call w
    call *0(%rip)
    call *%rax
    ret
    .size _start, . - _start
    .globl g
    .type g, @function
g:
    endbr64
    xorl %eax, %eax
    ret
    .size g, . - g
    .type h, @function
h:
    .rept 4
    movl $1, %eax
    .endr
    ret
    .size h, . - h
    .type t, @function
t:
    jmp g
    .size t, . - t
    .type e, @function
e:
    pushq %rbp
    movq %rsp, %rbp
    popq %rbp
    ret
    .size e, . - e
    .type w, @function
w:
    pushq %rbp
    movq %rsp, %rbp
    popq %rbp
    jmp g
    .size w, . - w
nowhere:
    call g
    .section .plt, "ax", @progbits
stub:
    .byte 0xff, 0x25, 0x00, 0x00, 0x00, 0x00    # jmp *0(%rip): a PLT entry's shape
    .section .note.GNU-stack, "", @progbits
EOF

# A census fixture carrying the toolchain ISA accounting (-mneeded style):
# ISA_1_NEEDED says baseline+v2, ISA_1_USED all four levels. Properties in
# one note must be sorted by ascending pr_type: NEEDED (0xc0008002) before
# USED (0xc0010002).
cat >"$dir/isanote.s" <<'EOF'
    .section .note.gnu.property,"a",@note
    .p2align 3
    .long 1f - 0f                       # n_namesz
    .long 3f - 2f                       # n_descsz
    .long 5                             # NT_GNU_PROPERTY_TYPE_0
0:  .asciz "GNU"
1:  .p2align 3
2:  .long 0xc0008002                    # GNU_PROPERTY_X86_ISA_1_NEEDED
    .long 4
    .long 0x3                           # baseline | v2
    .long 0
    .long 0xc0010002                    # GNU_PROPERTY_X86_ISA_1_USED
    .long 4
    .long 0xf                           # baseline | v2 | v3 | v4
    .long 0
3:
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xf3, 0x0f, 0xb8, 0xc0        # popcnt eax, eax (v2)
    .byte 0xc3                          # ret (baseline)
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# A hand-written Go 1.20+ pclntab over two functions, linked stripped: the
# table is the only code evidence left, exactly the stripped-Go-binary case
# the source exists for. textStart is stored as 0 the way modern linkers
# write it ("unused"), so the parse must recover the base from the section
# start, anchored by the entry point. A trailing xchg sits outside the
# table's coverage to prove the labeling discriminates.
cat >"$dir/gopcln.s" <<'EOF'
    .text
    .globl _start
_start:
    .byte 0xf3, 0x0f, 0xb8, 0xc0        # popcnt eax, eax (v2)
    .byte 0xc3                          # ret
f2:
    .byte 0x31, 0xff                    # xor edi, edi
    .byte 0x0f, 0x05                    # syscall
    .byte 0xc3                          # ret
tend:
    .byte 0x87, 0xc8                    # xchg outside the functab
    .section .gopclntab,"a"
    .p2align 3
pcln:
    .long 0xfffffff1                    # Go 1.20+ magic
    .byte 0, 0                          # pad
    .byte 1                             # pc quantum
    .byte 8                             # pointer size
    .quad 2                             # nfunc
    .quad 0                             # nfiles
    .quad 0                             # textStart: 0 since Go dropped it
    .quad 0, 0, 0, 0                    # funcname/cutab/filetab/pctab
    .quad ftab - pcln                   # functab offset
ftab:
    .long _start - _start, 0            # func 0: entry offset, funcoff
    .long f2 - _start, 0                # func 1
    .long tend - _start                 # sentinel: end of the last function
    .section .note.GNU-stack, "", @progbits
EOF

# The same functions under the Go 1.16-1.17 header: the functab offset
# sits in header word 6 and the entries are absolute vaddrs (link-time
# relocations), the layout every pre-1.18 toolchain era shares.
cat >"$dir/gopcln116.s" <<'EOF'
    .text
    .globl _start
_start:
    .byte 0xf3, 0x0f, 0xb8, 0xc0        # popcnt eax, eax (v2)
    .byte 0xc3                          # ret
f2:
    .byte 0x31, 0xff                    # xor edi, edi
    .byte 0x0f, 0x05                    # syscall
    .byte 0xc3                          # ret
tend:
    .byte 0x87, 0xc8                    # xchg outside the functab
    .section .gopclntab,"a"
    .p2align 3
pcln:
    .long 0xfffffffa                    # Go 1.16-1.17 magic
    .byte 0, 0                          # pad
    .byte 1                             # pc quantum
    .byte 8                             # pointer size
    .quad 2                             # nfunc
    .quad 0                             # nfiles
    .quad 0, 0, 0, 0                    # funcname/cutab/filetab/pctab
    .quad ftab - pcln                   # functab offset
ftab:
    .quad _start, 0                     # func 0: absolute entry, funcoff
    .quad f2, 0                         # func 1
    .quad tend                          # sentinel: end of the last function
    .section .note.GNU-stack, "", @progbits
EOF

# The same table buried at +8 in an anonymous data section: external
# linking can leave the pclntab without a section of its own, found only
# by the byte scan.
cat >"$dir/gopclnscan.s" <<'EOF'
    .text
    .globl _start
_start:
    .byte 0xf3, 0x0f, 0xb8, 0xc0        # popcnt eax, eax (v2)
    .byte 0xc3                          # ret
f2:
    .byte 0x31, 0xff                    # xor edi, edi
    .byte 0x0f, 0x05                    # syscall
    .byte 0xc3                          # ret
tend:
    .byte 0x87, 0xc8                    # xchg outside the functab
    .section .data.rel.ro,"aw"
    .p2align 3
    .quad 0                             # not the table start: the scan digs
pcln:
    .long 0xfffffff1                    # Go 1.20+ magic
    .byte 0, 0                          # pad
    .byte 1                             # pc quantum
    .byte 8                             # pointer size
    .quad 2                             # nfunc
    .quad 0                             # nfiles
    .quad 0                             # textStart: 0 since Go dropped it
    .quad 0, 0, 0, 0                    # funcname/cutab/filetab/pctab
    .quad ftab - pcln                   # functab offset
ftab:
    .long _start - _start, 0            # func 0: entry offset, funcoff
    .long f2 - _start, 0                # func 1
    .long tend - _start                 # sentinel: end of the last function
    .section .note.GNU-stack, "", @progbits
EOF

# CET fixtures for -e. The .note.gnu.property section is the same note gcc
# emits under -fcf-protection (the linker merges it through to the output):
# cetgood declares IBT+SHSTK and pads its entry point, cetbad declares IBT
# only and does not pad, cetlost pads without declaring (the linker ANDs
# the note across inputs, so this is what a link poisoned by one non-CET
# object leaves), cetret declares only SHSTK (-fcf-protection=return), and
# cetso is a shared object whose exported fn_bad lacks its pad.
# cetcrt.so, cetcrtpads.so and cetcrtlost.so declare nothing and pad their
# constructor, an init_array slot standing in for crtbegin.o's frame_dummy.
# cetcrt.so's exported fn and its 20 other .eh_frame functions are bare
# (the Rust shape: only the C runtime's startup objects have pads).
# cetcrtpads.so pads the 20 but not fn (the GRUB shape: code built with
# IBT, one bare object eating the marker, and no target evidence beyond
# it). cetcrtlost.so pads fn (a poisoned link, a pad on the binary's own
# target).
cat >"$dir/cetgood.s" <<'EOF'
    .section .note.gnu.property,"a",@note
    .p2align 3
    .long 1f - 0f                       # n_namesz
    .long 3f - 2f                       # n_descsz
    .long 5                             # NT_GNU_PROPERTY_TYPE_0
0:  .asciz "GNU"
1:  .p2align 3
2:  .long 0xc0000002                    # GNU_PROPERTY_X86_FEATURE_1_AND
    .long 4
    .long 3                             # FEATURE_1_IBT | FEATURE_1_SHSTK
    .long 0
3:
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # mov eax, 60 (clean)
    .byte 0x31, 0xff                    # xor edi, edi (clean)
    .byte 0x0f, 0x05                    # syscall (clean)
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetbad.s" <<'EOF'
    .section .note.gnu.property,"a",@note
    .p2align 3
    .long 1f - 0f                       # n_namesz
    .long 3f - 2f                       # n_descsz
    .long 5                             # NT_GNU_PROPERTY_TYPE_0
0:  .asciz "GNU"
1:  .p2align 3
2:  .long 0xc0000002                    # GNU_PROPERTY_X86_FEATURE_1_AND
    .long 4
    .long 1                             # GNU_PROPERTY_X86_FEATURE_1_IBT
    .long 0
3:
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # mov eax, 60 (clean)
    .byte 0x31, 0xff                    # xor edi, edi (clean)
    .byte 0x0f, 0x05                    # syscall (clean)
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetlost.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # mov eax, 60 (clean)
    .byte 0x31, 0xff                    # xor edi, edi (clean)
    .byte 0x0f, 0x05                    # syscall (clean)
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# cetret: only the shadow-stack bit (-fcf-protection=return). No IBT claim
# to hold the code to, but the asymmetric declaration is reported.
cat >"$dir/cetret.s" <<'EOF'
    .section .note.gnu.property,"a",@note
    .p2align 3
    .long 1f - 0f                       # n_namesz
    .long 3f - 2f                       # n_descsz
    .long 5                             # NT_GNU_PROPERTY_TYPE_0
0:  .asciz "GNU"
1:  .p2align 3
2:  .long 0xc0000002                    # GNU_PROPERTY_X86_FEATURE_1_AND
    .long 4
    .long 2                             # GNU_PROPERTY_X86_FEATURE_1_SHSTK
    .long 0
3:
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0xb8, 0x3c, 0x00, 0x00, 0x00  # mov eax, 60
    .byte 0x31, 0xff                    # xor edi, edi
    .byte 0x0f, 0x05                    # syscall
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetso.s" <<'EOF'
    .section .note.gnu.property,"a",@note
    .p2align 3
    .long 1f - 0f                       # n_namesz
    .long 3f - 2f                       # n_descsz
    .long 5                             # NT_GNU_PROPERTY_TYPE_0
0:  .asciz "GNU"
1:  .p2align 3
2:  .long 0xc0000002                    # GNU_PROPERTY_X86_FEATURE_1_AND
    .long 4
    .long 1                             # GNU_PROPERTY_X86_FEATURE_1_IBT
    .long 0
3:
    .text
    .globl fn_good
    .type fn_good, @function
fn_good:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .size fn_good, . - fn_good
    .globl fn_bad
    .type fn_bad, @function
fn_bad:
    .byte 0xc3                          # ret
    .size fn_bad, . - fn_bad
    .section .init_array,"aw",@init_array
    .p2align 3
    .quad fn_good
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetcrt.s" <<'EOF'
    .text
    .type ctor, @function
ctor:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .size ctor, . - ctor
    .globl fn
    .type fn, @function
fn:
    .cfi_startproc
    .byte 0xc3                          # ret
    .cfi_endproc
    .size fn, . - fn
    .rept 20
    .cfi_startproc
    .byte 0xc3                          # ret
    .cfi_endproc
    .endr
    .section .init_array,"aw",@init_array
    .p2align 3
    .quad ctor
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetcrtpads.s" <<'EOF'
    .text
    .type ctor, @function
ctor:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .size ctor, . - ctor
    .globl fn
    .type fn, @function
fn:
    .cfi_startproc
    .byte 0xc3                          # ret
    .cfi_endproc
    .size fn, . - fn
    .rept 20
    .cfi_startproc
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .cfi_endproc
    .endr
    .section .init_array,"aw",@init_array
    .p2align 3
    .quad ctor
    .section .note.GNU-stack, "", @progbits
EOF

cat >"$dir/cetcrtlost.s" <<'EOF'
    .text
    .type ctor, @function
ctor:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .size ctor, . - ctor
    .globl fn
    .type fn, @function
fn:
    .byte 0xf3, 0x0f, 0x1e, 0xfa        # endbr64
    .byte 0xc3                          # ret
    .size fn, . - fn
    .section .init_array,"aw",@init_array
    .p2align 3
    .quad ctor
    .section .note.GNU-stack, "", @progbits
EOF

# Fixtures for the build-property audit (-p), which measures fractions of the
# functions and so needs the symbol table as its denominator.
#
# canary: three sized functions, two of which read the stack guard at %fs:0x28,
# plus a reference to __stack_chk_fail so the image names a handler -- without
# which reading the guard is setting it up rather than being protected by it.
# fn3 reads another TLS slot, which must not count: the displacement is half
# the signal. fn2_alias names fn2's body a second time, as identical code
# folding does, and must not count as a fifth function.
cat >"$dir/canary.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    .byte 0xc3                          # ret
    .size _start, . - _start
    .globl fn2
    .type fn2, @function
fn2:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    .byte 0xc3                          # ret
    .size fn2, . - fn2
    .globl fn2_alias
    .type fn2_alias, @function
    .set fn2_alias, fn2
    .size fn2_alias, 10
    .globl fn3
    .type fn3, @function
fn3:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00  # mov rax, fs:0x10
    .byte 0xc3                          # ret
    .size fn3, . - fn3
    .globl __stack_chk_fail
    .type __stack_chk_fail, @function
__stack_chk_fail:
    .byte 0xc3
    .size __stack_chk_fail, . - __stack_chk_fail
    .section .note.GNU-stack, "", @progbits
EOF

# canarysetup: the same guard read with no handler anywhere, which is what
# ld.so looks like -- it is where the guard is established for everyone else,
# and reporting it as -fstack-protector would be wrong.
cat >"$dir/canarysetup.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x64, 0x48, 0x89, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov fs:0x28, rax
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# canaryhidden: a stripped shared object whose one export is a plain wrapper
# and whose protected function is local, so .dynsym lists no function that
# reads the guard while the image imports the handler that function calls.
# This is what Firefox's libfreeblpriv3.so looks like from the outside -- two
# exports, 536 guard loads behind them -- and the verdict must say the
# protection is in code the sample does not cover, not that there is none.
cat >"$dir/canaryhidden.s" <<'EOF'
    .text
    .globl api
    .type api, @function
api:
    .byte 0x31, 0xc0                    # xor eax, eax
    .byte 0xc3                          # ret
    .size api, . - api
    .type hidden, @function
hidden:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    call __stack_chk_fail@PLT
    .byte 0xc3                          # ret
    .size hidden, . - hidden
    .section .note.GNU-stack, "", @progbits
EOF

# canaryfde: the same two functions with CFI, so the stripped object keeps
# an .eh_frame that lists the local one .dynsym omits. Where .symtab is gone
# -p measures over the FDEs, and the protected function is in the sample.
cat >"$dir/canaryfde.s" <<'EOF'
    .text
    .globl api
    .type api, @function
api:
    .cfi_startproc
    .byte 0x31, 0xc0                    # xor eax, eax
    .byte 0xc3                          # ret
    .cfi_endproc
    .size api, . - api
    .type hidden, @function
hidden:
    .cfi_startproc
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    call __stack_chk_fail@PLT
    .byte 0xc3                          # ret
    .cfi_endproc
    .size hidden, . - hidden
    .section .note.GNU-stack, "", @progbits
EOF

# canarycxx: canaryfde with the protected function's CFI shaped as C++
# emits it -- a personality routine reached through an indirect DW.ref slot
# (encoding 0x9b) and an LSDA. That CIE is the one every function with a
# landing pad uses, so a parser that cannot skip the indirect pointer loses
# all of them: half of Ubuntu's stripped cmake, and most of its canaries.
cat >"$dir/canarycxx.s" <<'EOF'
    .text
    .globl api
    .type api, @function
api:
    .cfi_startproc
    .byte 0x31, 0xc0                    # xor eax, eax
    .byte 0xc3                          # ret
    .cfi_endproc
    .size api, . - api
    .type hidden, @function
hidden:
    .cfi_startproc
    .cfi_personality 0x9b, pers_ref
    .cfi_lsda 0x1b, lsda
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    call __stack_chk_fail@PLT
    .byte 0xc3                          # ret
    .cfi_endproc
    .size hidden, . - hidden
    .type pers, @function
pers:
    .byte 0xc3                          # ret
    .size pers, . - pers
    .section .data.rel.local, "aw"
    .p2align 3
pers_ref:
    .quad pers
    .section .gcc_except_table, "a"
lsda:
    .byte 0xff, 0xff, 0x01, 0x00
    .section .note.GNU-stack, "", @progbits
EOF

# ifunc: two resolvers spelled with three IFUNC symbols -- pick and its local
# alias pick_alias share one, as glibc's memcpy and __memcpy do -- of which
# only the exported pick survives stripping in .dynsym. The local resolver is
# reached by a call, so the link gives it an R_X86_64_IRELATIVE relocation,
# and that keeps the count at 2 with .symtab or without it. (Counting names
# gave 3 and 1.)
cat >"$dir/ifunc.s" <<'EOF'
    .text
    .globl pick
    .type pick, @gnu_indirect_function
pick:
    lea impl(%rip), %rax
    ret
    .size pick, . - pick
    .type pick_alias, @gnu_indirect_function
    .set pick_alias, pick
    .type local_pick, @gnu_indirect_function
local_pick:
    lea impl(%rip), %rax
    ret
    .size local_pick, . - local_pick
impl:
    ret
    .globl api
    .type api, @function
api:
    call local_pick
    ret
    .size api, . - api
    .section .note.GNU-stack, "", @progbits
EOF

# canarygs: a kernel object's guard. The kernel reads the per-CPU guard as
# %gs:__ref_stack_chk_guard(%rip) in a module, which only the relocation tells
# apart from any other per-CPU read -- percpu_read loads another %gs variable
# the same way and must not count.
cat >"$dir/canarygs.s" <<'EOF'
    .text
    .globl guarded
    .type guarded, @function
guarded:
    movq %gs:__ref_stack_chk_guard(%rip), %rax
    call __stack_chk_fail
    ret
    .size guarded, . - guarded
    .globl percpu_read
    .type percpu_read, @function
percpu_read:
    movq %gs:this_cpu_off(%rip), %rax
    ret
    .size percpu_read, . - percpu_read
    .section .note.GNU-stack, "", @progbits
EOF

# fingerprint: one function per compiler-fingerprint class, named so that the
# manglings cover the three languages -p tallies. gcc_check compares the guard
# by SUB, as GCC does at every level; _ZN...17h...E reloads it for a CMP, as
# LLVM does; _Z5add_1v adds 1 the GCC way and _R...inc increments the LLVM
# way; both_ways does both, and plain does neither. The handler is defined so
# the image names one.
cat >"$dir/fingerprint.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    .byte 0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00  # sub rdx, fs:0x28
    .byte 0xc3
    .size _start, . - _start
    .globl _ZN4core3fmt5write17h0123456789abcdefE
    .type _ZN4core3fmt5write17h0123456789abcdefE, @function
_ZN4core3fmt5write17h0123456789abcdefE:
    .byte 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rax, fs:0x28
    .byte 0x64, 0x48, 0x8b, 0x0c, 0x25, 0x28, 0x00, 0x00, 0x00  # mov rcx, fs:0x28
    .byte 0x48, 0x39, 0xc8                                      # cmp rax, rcx
    .byte 0xc3
    .size _ZN4core3fmt5write17h0123456789abcdefE, . - _ZN4core3fmt5write17h0123456789abcdefE
    .globl _Z5add_1v
    .type _Z5add_1v, @function
_Z5add_1v:
    .byte 0x83, 0xc0, 0x01                                      # add eax, 1
    .byte 0xc3
    .size _Z5add_1v, . - _Z5add_1v
    .globl _RNvCs1234_5crate3inc
    .type _RNvCs1234_5crate3inc, @function
_RNvCs1234_5crate3inc:
    .byte 0xff, 0xc0                                            # inc eax
    .byte 0xc3
    .size _RNvCs1234_5crate3inc, . - _RNvCs1234_5crate3inc
    .globl both_ways
    .type both_ways, @function
both_ways:
    .byte 0x83, 0xc0, 0x01                                      # add eax, 1
    .byte 0xff, 0xc9                                            # dec ecx
    .byte 0xc3
    .size both_ways, . - both_ways
    .globl plain
    .type plain, @function
plain:
    .byte 0x31, 0xc0                                            # xor eax, eax
    .byte 0xc3
    .size plain, . - plain
    .globl __stack_chk_fail
    .type __stack_chk_fail, @function
__stack_chk_fail:
    .byte 0xc3
    .size __stack_chk_fail, . - __stack_chk_fail
    .section .note.GNU-stack, "", @progbits
EOF

# fortify: a shared object calling fortifiable functions every way a linked
# image can -- through the PLT, through the GOT as -fno-plt does, and as a
# tail jump into the PLT. Two calls reach a checked function (__memcpy_chk,
# __printf_chk) and three a plain one (memcpy twice, strcpy); puts is not
# fortifiable and must not count.
cat >"$dir/fortify.s" <<'EOF'
    .text
    .globl api
    .type api, @function
api:
    call memcpy@PLT
    call memcpy@PLT
    call __memcpy_chk@PLT
    call *__printf_chk@GOTPCREL(%rip)
    call puts@PLT
    jmp strcpy@PLT
    .size api, . - api
    .section .note.GNU-stack, "", @progbits
EOF

# fortifygap: calls where the function scans that report them (-p decodes
# each function once and takes its calls from that pass) do not reach on
# their own. inner starts inside outer and ends past it, so the call they
# share must count once and the one past outer's end still counts; glue has
# no symbol at all, so its call is in no function. memcpy and strcpy plain,
# __memcpy_chk and __printf_chk checked: 2 of 4, 2 of 3 functions.
cat >"$dir/fortifygap.s" <<'EOF'
    .text
    .globl outer
    .type outer, @function
outer:
    call memcpy@PLT
    .globl inner
    .type inner, @function
inner:
    call __memcpy_chk@PLT
    ret
    .size outer, . - outer
    call strcpy@PLT
    ret
    .size inner, . - inner
    call __printf_chk@PLT
    ret
    .section .note.GNU-stack, "", @progbits
EOF

# kernelrows: a relocatable object shaped like a kernel module's code. zeroed
# opens with ENDBR64 and zeroes two dead registers before returning through
# the return thunk, as Ubuntu's ZERO_CALL_USED_REGS build does; tailcall
# zeroes RCX to pass 0 to the function it jumps to, which is no return;
# retval zeroes RAX, the return value; r8 zeroes R8 before a plain RET.
cat >"$dir/kernelrows.s" <<'EOF'
    .text
    .globl zeroed
    .type zeroed, @function
zeroed:
    endbr64
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %edi, %edi
    jmp __x86_return_thunk
    .size zeroed, . - zeroed
    .globl tailcall
    .type tailcall, @function
tailcall:
    xorl %ecx, %ecx
    jmp other_function
    .size tailcall, . - tailcall
    .globl retval
    .type retval, @function
retval:
    xorl %eax, %eax
    ret
    .size retval, . - retval
    .globl r8
    .type r8, @function
r8:
    xorl %r8d, %r8d
    ret
    .size r8, . - r8
    .section .note.GNU-stack, "", @progbits
EOF

# stackclash: frames past a page. probed allocates a page at a time and
# touches each, as -fstack-clash-protection compiles it; unprobed drops RSP
# by two pages at once; small allocates less than a page and is in neither
# count.
cat >"$dir/stackclash.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    subq $4096, %rsp
    orq $0, (%rsp)
    subq $4096, %rsp
    orq $0, (%rsp)
    addq $8192, %rsp
    ret
    .size _start, . - _start
    .globl unprobed
    .type unprobed, @function
unprobed:
    subq $8192, %rsp
    addq $8192, %rsp
    ret
    .size unprobed, . - unprobed
    .globl small
    .type small, @function
small:
    subq $256, %rsp
    addq $256, %rsp
    ret
    .size small, . - small
    .section .note.GNU-stack, "", @progbits
EOF

# undefflag: a zero check on the flags of an IMUL, which defines only CF and
# OF. mulzero is entered only through its symbol -- it follows a RET -- so it
# is reported only if the driver hands the scan its function entries. In
# skipped the same bytes sit behind a JMP that nothing lands after, as a jump
# table would, and are not code as far as a walk from the entry can tell.
cat >"$dir/undefflag.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    ret
    .size _start, . - _start
    .globl mulzero
    .type mulzero, @function
mulzero:
    imull %esi, %edi
    jo 1f
    movl %edi, %eax
    jz 1f
    ret
1:  ret
    .size mulzero, . - mulzero
    .globl skipped
    .type skipped, @function
skipped:
    jmp 2f
    imull %esi, %edi
    jz 2f
    nop
2:  ret
    .size skipped, . - skipped
    .section .note.GNU-stack, "", @progbits
EOF

# unwind: unwind tables held against the code. exact annotates its push;
# missed makes the same call with the push unannotated, so its table is 8
# bytes out at the call; stale only lets its table lapse across the epilogue,
# which nothing unwinding from a call site notices; outermost marks its
# return address undefined, as _start does, and has no caller to unwind to.
# framed has a frame pointer and says so; adjusted has one too, and annotates
# a push as if it had not, behind a jump; realigned rounds RSP down to 32
# bytes and leaves its CFA on RSP. clobbered pushes RBX and overwrites it
# with no rule to say where the caller's went; recorded has the rule; and
# repurposed says RBX now holds RSI's value, which is accounting enough.
cat >"$dir/unwind.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .cfi_startproc
    ret
    .cfi_endproc
    .size _start, . - _start
    .globl exact
    .type exact, @function
exact:
    .cfi_startproc
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    call _start
    popq %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size exact, . - exact
    .globl missed
    .type missed, @function
missed:
    .cfi_startproc
    pushq %rbx
    call _start
    popq %rbx
    ret
    .cfi_endproc
    .size missed, . - missed
    .globl stale
    .type stale, @function
stale:
    .cfi_startproc
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    call _start
    popq %rbx
    ret
    .cfi_endproc
    .size stale, . - stale
    .globl outermost
    .type outermost, @function
outermost:
    .cfi_startproc
    .cfi_undefined rip
    pushq %rbx
    call _start
    popq %rbx
    ret
    .cfi_endproc
    .size outermost, . - outermost
    .globl framed
    .type framed, @function
framed:
    .cfi_startproc
    pushq %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbp, 0
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    pushq %rbx
    call _start
    popq %rbx
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size framed, . - framed
    .globl adjusted
    .type adjusted, @function
adjusted:
    .cfi_startproc
    pushq %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbp, 0
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    jmp 1f
    ret
1:
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    call _start
    call _start
    popq %rbx
    .cfi_adjust_cfa_offset -8
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size adjusted, . - adjusted
    .globl realigned
    .type realigned, @function
realigned:
    .cfi_startproc
    pushq %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbp, 0
    movq %rsp, %rbp
    andq $-32, %rsp
    call _start
    leave
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size realigned, . - realigned
    .globl clobbered
    .type clobbered, @function
clobbered:
    .cfi_startproc
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    movq %rdi, %rbx
    call _start
    popq %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size clobbered, . - clobbered
    .globl recorded
    .type recorded, @function
recorded:
    .cfi_startproc
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbx, 0
    movq %rdi, %rbx
    call _start
    popq %rbx
    .cfi_adjust_cfa_offset -8
    .cfi_restore %rbx
    ret
    .cfi_endproc
    .size recorded, . - recorded
    .globl repurposed
    .type repurposed, @function
repurposed:
    .cfi_startproc
    movq %rsi, %rbx
    .cfi_register %rsi, %rbx
    call _start
    ret
    .cfi_endproc
    .size repurposed, . - repurposed
    .section .note.GNU-stack, "", @progbits
EOF

# goframe: Go's prologue for a frame of more than a page. It compares the
# new stack pointer with g.stackguard0 at [r14+0x10] and calls morestack
# rather than overrun the goroutine's stack, so the SUB that follows is not
# an unprobed allocation.
cat >"$dir/goframe.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    movq %rsp, %r12
    subq $8104, %r12
    jb 1f
    cmpq 16(%r14), %r12
    jbe 1f
    pushq %rbp
    movq %rsp, %rbp
    subq $8224, %rsp
    addq $8224, %rsp
    popq %rbp
1:  ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# coldsplit: a function and the cold half GCC splits out of it under PGO.
# hot.cold is entered by a jump from inside hot's frame, so its FDE opens
# with the CFA at rsp+16, and it has no entry of its own: -p sets it apart
# from the functions by its name, and stripped (coldsplit-s.so) by its FDE.
cat >"$dir/coldsplit.s" <<'EOF'
    .text
    .globl hot
    .type hot, @function
hot:
    .cfi_startproc
    pushq %rbx
    .cfi_def_cfa_offset 16
    .cfi_offset %rbx, -16
    testl %edi, %edi
    jne hot.cold
    popq %rbx
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
    .size hot, . - hot
    .type hot.cold, @function
hot.cold:
    .cfi_startproc
    .cfi_def_cfa_offset 16
    .cfi_offset %rbx, -16
    incl %eax
    popq %rbx
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
    .size hot.cold, . - hot.cold
    .section .note.GNU-stack, "", @progbits
EOF

# selfcall: a library calling its own exported function three ways -- through
# its PLT entry and its GOT slot, as semantic interposition requires, and
# directly through a hidden alias, as -fno-semantic-interposition compiles
# it. Linked -Bsymbolic (selfcallsym.so) the linker binds the first two
# directly as well.
cat >"$dir/selfcall.s" <<'EOF'
    .text
    .globl exported
    .type exported, @function
exported:
    ret
    .size exported, . - exported
    .set exported_local, exported
    .hidden exported_local
    .globl caller
    .type caller, @function
caller:
    call exported@PLT
    call *exported@GOTPCREL(%rip)
    call exported_local
    ret
    .size caller, . - caller
    .section .note.GNU-stack, "", @progbits
EOF

# align: three functions at known boundaries in a static executable, whose
# .text starts page-aligned: _start at 64, f16 at 16 but not 32, fodd at
# neither. _start holds two loops, the first head padded to 16 and the
# second not.
cat >"$dir/align.s" <<'EOF'
    .text
    .p2align 6
    .globl _start
    .type _start, @function
_start:
    xorl %eax, %eax
    .p2align 4
1:  decl %ecx
    jnz 1b
2:  decl %edx
    jnz 2b
    ret
    .size _start, . - _start
    .p2align 5
    .skip 16, 0xcc
    .globl f16
    .type f16, @function
f16:
    ret
    .size f16, . - f16
    .globl fodd
    .type fodd, @function
fodd:
    ret
    .size fodd, . - fodd
    .section .note.GNU-stack, "", @progbits
EOF

# framePtr: three functions, of which one establishes a frame pointer the way a
# compiler does, one opens with Go's stack-growth check before the same pair
# (which a window of zero instructions would miss, as it missed 79% of
# /bin/go), and one pushes rbp without the mov -- rbp as an ordinary
# callee-saved register, which 278 of bash's functions do and which must not
# count.
cat >"$dir/frameptr.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x55                          # push rbp
    .byte 0x48, 0x89, 0xe5              # mov rbp, rsp
    .byte 0xc3                          # ret
    .size _start, . - _start
    .globl fn2
    .type fn2, @function
fn2:
    .byte 0x49, 0x3b, 0x66, 0x10        # cmp rsp, [r14+0x10] (Go's check)
    .byte 0x76, 0x04                    # jbe .+4
    .byte 0x55                          # push rbp
    .byte 0x48, 0x89, 0xe5              # mov rbp, rsp
    .byte 0xc3                          # ret
    .size fn2, . - fn2
    .globl fn3
    .type fn3, @function
fn3:
    .byte 0x55                          # push rbp: callee-saved, not a frame
    .byte 0x31, 0xc0                    # xor eax, eax
    .byte 0x5d                          # pop rbp
    .byte 0xc3                          # ret
    .size fn3, . - fn3
    .section .note.GNU-stack, "", @progbits
EOF

# deadcmp: a compare exists only for the flags it sets, so one whose flags are
# overwritten unread is dead. Four shapes in one function: reported, kept alive
# by a Jcc, excluded for reading memory, and superseded -- the last is a
# cmp reg, 0 that "suboptimal CMP zero" would narrow to a test, where deleting
# it outright is the stronger claim and the only finding.
cat >"$dir/deadcmp.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x39, 0xc8                    # 0x00 cmp eax, ecx   (dead: the add overwrites)
    .byte 0x83, 0xc1, 0x02              # 0x02 add ecx, 2
    .byte 0x85, 0xd2                    # 0x05 test edx, edx  (live: the je reads ZF)
    .byte 0x74, 0x02                    # 0x07 je 0x0b
    .byte 0x31, 0xc0                    # 0x09 xor eax, eax
    .byte 0x83, 0x3f, 0x02              # 0x0b cmp dword ptr [rdi], 2 (memory: excluded)
    .byte 0x83, 0xff, 0x00              # 0x0e cmp edi, 0     (dead; supersedes the CMP-zero rewrite)
    .byte 0xc3                          # 0x11 ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# Fixtures for the speculation-thunk audit (-s), which asks whether returns
# and indirect branches were routed through the Spectre-v2 and Retbleed
# thunks. Hand-written, because the shape is a symbol name plus a relocation
# against it, which is what a compiler's -mfunction-return=thunk-extern
# produces and what no .byte sequence can imitate.
#
# thunkfull: routed. Two functions whose returns are relocated branches to an
# undefined __x86_return_thunk, and one indirect call routed to an
# __x86_indirect_thunk_rax; no RET and no indirect branch remains.
cat >"$dir/thunkfull.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x31, 0xff                    # xor edi, edi
    jmp __x86_return_thunk              # the return, routed
    .size _start, . - _start
    .globl fn2
    .type fn2, @function
fn2:
    .byte 0x48, 0x8b, 0x07              # mov rax, [rdi]
    jmp __x86_indirect_thunk_rax        # the indirect call, routed
    .size fn2, . - fn2
    .section .note.GNU-stack, "", @progbits
EOF

# thunkhole: the same build with one bare RET left in it, which is how this
# really goes wrong -- hand-written assembly that the conversion missed. The
# image still names the thunk, so the build asked for the mitigation, and the
# escaped RET is the finding.
cat >"$dir/thunkhole.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x31, 0xff                    # xor edi, edi
    jmp __x86_return_thunk              # routed
    .size _start, . - _start
    .globl fn2
    .type fn2, @function
fn2:
    .byte 0x31, 0xc0                    # xor eax, eax
    .byte 0xc3                          # ret: never converted
    .size fn2, . - fn2
    .section .note.GNU-stack, "", @progbits
EOF

# thunklocal: the thunk defined here rather than imported, which is the case
# the body exclusion exists for. The trampoline ends in the very RET it
# replaces, so without excluding its body the verdict would report the
# mitigation as the hole in itself. Its symbol is deliberately unsized, the
# way GCC emits it.
cat >"$dir/thunklocal.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x31, 0xff                    # xor edi, edi
    jmp __x86_return_thunk              # routed
    .size _start, . - _start
    .globl __x86_return_thunk
    .type __x86_return_thunk, @function
__x86_return_thunk:                     # no .size, as GCC leaves it
    .byte 0x48, 0x8d, 0x64, 0x24, 0x08  # lea rsp, [rsp+8]
    .byte 0xc3                          # the trampoline's own ret
    .section .note.GNU-stack, "", @progbits
EOF

# thunkpv: a routed kernel object with paravirt calls in it, the shape every
# Fedora module that touches an MSR or a page table has. `call *pv_ops+N(%rip)`
# is an indirect branch in the bytes, but the kernel rewrites each one into a
# direct call at boot, so it is counted apart and is not a hole. The second
# indirect call reads an ordinary function-pointer table through the same
# instruction form and stays bare: the relocation's symbol decides, not the
# encoding, and the audit must still report it.
cat >"$dir/thunkpv.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    call *pv_ops+0x9c(%rip)             # paravirt: patched at boot
    jmp *pv_cpu_ops+0x10(%rip)          # the pre-5.0 table, same treatment
    .size _start, . - _start
    .globl fn2
    .type fn2, @function
fn2:
    call *other_ops+0x9c(%rip)          # not paravirt: a hole
    jmp __x86_indirect_thunk_rax        # routed
    jmp __x86_return_thunk              # routed
    .size fn2, . - fn2
    .section .note.GNU-stack, "", @progbits
EOF

# Relocation fixtures, a matched pair. Both assemble to byte-identical .text;
# the only difference is whether a relocation covers the two placeholder
# fields, so the scan's disagreement between them is entirely the exclusion
# under test and not the bytes.
#
# The placeholders are what the stakes are: read as values, `mov rdi, 0` looks
# like an oversized MOV encoding and `jmp +0` like a rel32 that would fit
# rel8, and both suggestions would corrupt the field the linker is about to
# write. The trailing xchg carries no relocation and must survive, or the
# exclusion is just a mute button.
cat >"$dir/reloc.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
_start:
    .byte 0x48, 0xc7, 0xc7          # mov rdi, imm32 (REX.W C7 /0) ...
    .long extdata                   # ... whose imm32 a relocation writes
    .byte 0xe9                      # jmp rel32 ...
    .long extfunc - . - 4           # ... whose rel32 a relocation writes
    .byte 0x87, 0xc8                # xchg eax, ecx: unrelocated, a finding
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF
sed -e 's/^    \.long extdata.*$/    .long 0/' \
    -e 's/^    \.long extfunc - \. - 4.*$/    .long 0/' \
    "$dir/reloc.s" >"$dir/noreloc.s"

# A JIT's switch dispatch, with its table of absolute code pointers in the
# code stream as V8 writes it. The entries are what a heap address looks like;
# their middle bytes decode as `test ebp, ecx` and a JNP.
cat >"$dir/jumptab.s" <<'EOF'
    .text
    .globl dispatch
    .type dispatch, @function
dispatch:
    cmpl $2, %ecx
    jae 1f
    leaq 2f(%rip), %r10
    jmp *(%r10,%rcx,8)
2:  .quad 0x5e7bcd85d610
    .quad 0x5e7bcd85d620
1:  ret
    .size dispatch, . - dispatch
    .section .note.GNU-stack, "", @progbits
EOF

# Fixtures for the JCC-erratum audit (-j), which is a verdict about where
# jumps landed rather than about what they encode, so each one is built by
# placing the same two-byte Jcc at chosen offsets from a 32-byte boundary.
# _start is .balign 32, which also raises the section's alignment to 32 --
# the condition the audit requires of an object it is asked to judge.
#
# jccpad is what a mitigated build looks like: a Jcc every four bytes, so its
# address is 0, 4, ... 28 mod 32 and it can never touch a boundary. 128 of
# them is 256 bytes of jump, exactly the 8 expected witnesses the verdict
# needs before their absence means anything.
cat >"$dir/jccpad.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
    .balign 32
_start:
    .rept 128
    .byte 0x74, 0x02                    # je .+2 (never within 2 of a boundary)
    .byte 0x90, 0x90                    # padding, as an assembler would insert
    .endr
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# jccraw is what an unmitigated build looks like, and it is the null
# hypothesis made literal: back-to-back two-byte Jcc tile the 32-byte window
# at 0, 2, ... 30, so exactly one of every sixteen ends on the boundary. The
# 8 witnesses that produces ARE the 8 the expectation predicts, which is the
# relation every unpadded binary in the corpus turns out to satisfy.
cat >"$dir/jccraw.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
    .balign 32
_start:
    .rept 128
    .byte 0x74, 0x02                    # je .+2
    .endr
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

# jccmixed is the mixed link, and the reason the verdict has a third value:
# jccpad's padded body followed by sixteen tiled Jcc, of which one lands on a
# boundary. One witness against nine expected is proof that something here
# was not padded and proof that most of it was.
cat >"$dir/jccmixed.s" <<'EOF'
    .text
    .globl _start
    .type _start, @function
    .balign 32
_start:
    .rept 128
    .byte 0x74, 0x02                    # je .+2
    .byte 0x90, 0x90
    .endr
    .rept 16
    .byte 0x74, 0x02                    # je .+2, tiled: the last one touches
    .endr
    .byte 0xc3                          # ret
    .size _start, . - _start
    .section .note.GNU-stack, "", @progbits
EOF

for f in finding clean bmi notrack census isanote perfunc target advisory \
         jccpad jccraw jccmixed canary canarysetup frameptr deadcmp regs \
         consts offsets inline fingerprint stackclash goframe undefflag \
         unwind align window; do
    if ! cc -nostdlib -static -Wl,--build-id=none \
            -o "$dir/$f" "$dir/$f.s"; then
        echo "driver_test.sh: fixture build failed" >&2
        exit 2
    fi
done
# The Go fixtures link stripped: the pclntab must carry the evidence alone.
# pltskip links stripped for its own reason -- see its fixture comment.
for f in gopcln gopcln116 gopclnscan pltskip; do
    if ! cc -nostdlib -static -Wl,--build-id=none,-s \
            -o "$dir/$f" "$dir/$f.s"; then
        echo "driver_test.sh: fixture build failed" >&2
        exit 2
    fi
done
# The CET executables link as PIE: only a program with an interpreter has an
# indirectly entered entry point (a kernel-entered static binary starts with
# the tracker idle), so a static fixture would evidence no targets at all --
# and plain `cc -nostdlib` with no shared dependencies emits no PT_INTERP
# either. cleandyn is the clean fixture linked the same way, for the
# not-an-IBT verdict.
for f in cetgood cetbad cetlost cetret; do
    if ! cc -nostdlib -pie -Wl,--build-id=none -o "$dir/$f" "$dir/$f.s"; then
        echo "driver_test.sh: fixture build failed" >&2
        exit 2
    fi
done
if ! cc -nostdlib -pie -Wl,--build-id=none \
        -o "$dir/cleandyn" "$dir/clean.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/cetso.so" "$dir/cetso.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/jumptab.so" "$dir/jumptab.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/cetcrt.so" "$dir/cetcrt.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/cetcrtpads.so" "$dir/cetcrtpads.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/cetcrtlost.so" "$dir/cetcrtlost.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-s \
        -o "$dir/canaryhidden.so" "$dir/canaryhidden.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-s \
        -o "$dir/canaryfde.so" "$dir/canaryfde.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-s \
        -o "$dir/canarycxx.so" "$dir/canarycxx.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/ifunc.so" "$dir/ifunc.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/fortify.so" "$dir/fortify.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/fortifygap.so" "$dir/fortifygap.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/coldsplit.so" "$dir/coldsplit.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none \
        -o "$dir/selfcall.so" "$dir/selfcall.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-Bsymbolic \
        -o "$dir/selfcallsym.so" "$dir/selfcall.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-s \
        -o "$dir/coldsplit-s.so" "$dir/coldsplit.s" ||
   ! cc -shared -nostdlib -Wl,--build-id=none,-s \
        -o "$dir/ifuncstrip.so" "$dir/ifunc.s" ||
   ! cc -c -o "$dir/clean.o" "$dir/clean.s" ||
   ! cc -c -o "$dir/canarygs.o" "$dir/canarygs.s" ||
   ! cc -c -o "$dir/kernelrows.o" "$dir/kernelrows.s" ||
   ! cc -c -o "$dir/jccpad.o" "$dir/jccpad.s" ||
   ! cc -c -o "$dir/reloc.o" "$dir/reloc.s" ||
   ! cc -c -o "$dir/thunkfull.o" "$dir/thunkfull.s" ||
   ! cc -c -o "$dir/thunkhole.o" "$dir/thunkhole.s" ||
   ! cc -c -o "$dir/thunklocal.o" "$dir/thunklocal.s" ||
   ! cc -c -o "$dir/thunkpv.o" "$dir/thunkpv.s" ||
   ! cc -c -o "$dir/noreloc.o" "$dir/noreloc.s" ||
   ! cc -c -o "$dir/finding.o" "$dir/finding.s"; then
    echo "driver_test.sh: fixture build failed" >&2
    exit 2
fi

# MiniDebugInfo, made the way Fedora's find-debuginfo makes it: the symbols of
# a debug-only copy, xz-compressed into .gnu_debugdata of the stripped binary.
# canaryjunk carries a .gnu_debugdata that is not xz at all.
if ! objcopy --only-keep-debug "$dir/canary" "$dir/canary.debug" ||
   ! xz -c "$dir/canary.debug" >"$dir/canary.debug.xz" ||
   ! strip --strip-all -o "$dir/canarystrip" "$dir/canary" ||
   ! objcopy --add-section .gnu_debugdata="$dir/canary.debug.xz" \
        "$dir/canarystrip" "$dir/canarymini" ||
   ! printf 'not xz' >"$dir/junk" ||
   ! objcopy --add-section .gnu_debugdata="$dir/junk" \
        "$dir/canarystrip" "$dir/canaryjunk" ||
   ! cc -nostdlib -static -Wl,--build-id=none -o "$dir/thunklocal" \
        "$dir/thunklocal.s" ||
   ! objcopy --only-keep-debug "$dir/thunklocal" "$dir/thunklocal.debug" ||
   ! xz -c "$dir/thunklocal.debug" >"$dir/thunklocal.debug.xz" ||
   ! strip --strip-all -o "$dir/thunkstrip" "$dir/thunklocal" ||
   ! objcopy --add-section .gnu_debugdata="$dir/thunklocal.debug.xz" \
        "$dir/thunkstrip" "$dir/thunkmini"; then
    echo "driver_test.sh: MiniDebugInfo fixture build failed" >&2
    exit 2
fi

# Findings fixture, default scan: the trailing out-of-function xchg is
# masked, so one finding over the four in-function instructions.
run 1 "$dir/finding"
expect '^Optimization opportunities by type:$'
expect '^ +1 +oversized XCHG encoding$' "count of 1 for oversized XCHG"
expect '^scan restricted to 1 function symbols'
expect '^1 optimization opportunities in 4 instructions$'

# -A scans every byte of the section: the masked xchg surfaces.
run 1 -A "$dir/finding"
expect '^ +2 +oversized XCHG encoding$' "count of 2 for oversized XCHG"
expect '^2 optimization opportunities in 5 instructions$'
reject 'scan restricted' "restricted-scan line under -a"

# -v adds a per-finding line with the section-relative offset.
run 1 -v "$dir/finding"
expect '^oversized XCHG encoding at offset: 0x5' "-v finding line at 0x5"

# Clean fixture: no per-type table, zero count, exit 0.
run 0 "$dir/clean"
expect '^0 optimization opportunities in 3 instructions$'
reject '^Optimization opportunities by type:$' "by-type table on a clean scan"

# Attribution: findings tally per containing function beside the by-type
# table, top offenders first, with the unsized f3's finding in the honest
# outside-every-range row.
run 1 "$dir/perfunc"
expect '^Optimization opportunities by function:$'
expect '^ +2 +_start$'
expect '^ +1 +f2$'
expect '^ +1 +outside every function range$'
expect '^4 optimization opportunities in 7 instructions$'
# -v names the holder inline with its function-relative offset; the
# unsized f3's line stays bare.
run 1 -v "$dir/perfunc"
expect '^oversized XCHG encoding at offset: 0x2 \(_start\+0x2\): '
expect '^oversized XCHG encoding at offset: 0x5 \(f2\+0x0\): '
expect '^oversized XCHG encoding at offset: 0x8: ' "bare -v line for unsized f3"

# -f restricts the scan to one named function, in lint and census mode
# both; an unsized or unknown name is a tool failure, as is combining -f
# with -A.
run 1 -f f2 "$dir/perfunc"
expect "^scan restricted to function 'f2': 1 site, 3 bytes$"
expect '^1 optimization opportunities in 2 instructions$'
reject '_start' "findings from outside the -f target"
run 0 -i -f f2 "$dir/perfunc"
expect '^ISA census: 2 instructions, 0 undecodable bytes skipped$'
expect 'covering 3 of 3 executable bytes$'
expect "^scan restricted to function 'f2': 1 site, 3 bytes$"
run 2 -f f3 "$dir/perfunc"
expect "no sized function symbol named 'f3'"
run 2 -f nosuch "$dir/perfunc"
run 2 -A -f f2 "$dir/perfunc"
expect 'mutually exclusive'

# --json: the same findings the -v scan reports, as one streamable document
# keyed by absolute address. The human report's furniture -- the by-type
# table and the restriction line -- must not leak into it.
run 1 --json "$dir/finding"
expect '^\{"file": ' "JSON document opening"
expect '"check": "oversized XCHG encoding"'
expect '"function": "_start"'
expect '"restriction": \{"symbols": 1\}'
expect '"instructions": 4'
expect '"opportunities": 1'
reject '^Optimization opportunities by type:$' "by-type table under --json"
reject '^scan restricted to' "restriction prose under --json"
reject 'optimization opportunities in' "summary tail under --json"

# A clean scan is an empty findings array, not an absent one, and still 0.
run 0 --json "$dir/clean"
expect '"findings": \[$'
expect '"opportunities": 0'

# -A drops the restriction entirely; -f reports which function it kept.
run 1 --json -A "$dir/finding"
expect '"opportunities": 2'
reject '"restriction"' "restriction key under -a"
run 1 --json -f f2 "$dir/perfunc"
expect '"restriction": \{"function": "f2", "sites": 1, "bytes": 3\}'
expect '"opportunities": 1'

# --json owns stdout, so the reports whose shapes it does not describe are
# refused rather than silently dropped: -v's prose and the -r, -c and -n
# tables. The verdict reports are objects of the document instead.
run 2 --json -v "$dir/finding"
expect 'cannot be combined'
run 2 --json -r "$dir/finding"
expect 'cannot be combined'
run 2 --json -c "$dir/finding"
expect 'cannot be combined'
run 2 --json -n "$dir/finding"
expect 'cannot be combined'
run 0 --json -i "$dir/finding"
expect '^  "isa": \{"instructions": 5, '
reject '"findings"' "a findings array when the census replaced the scan"
reject '^ISA census' "census prose under --json"
run 1 --json -e "$dir/finding"
expect '^  "findings": \[$'
expect '^  "endbr": \{"verdict": "no-targets", '
reject '^ENDBR64' "ENDBR64 prose under --json"

# A file the driver rejects leaves no half-written document behind.
"$X86LINT" --json "$dir/finding.s" >"$dir/out" 2>/dev/null
if [ -s "$dir/out" ]; then
    fail "--json wrote a partial document for a non-ELF input"
fi

# Structural check where a JSON parser is at hand: the document parses, its
# array length agrees with the total it reports, and the findings carry the
# absolute addresses of the fixture's four xchg sites.
if command -v python3 >/dev/null 2>&1; then
    "$X86LINT" --json -A "$dir/perfunc" >"$dir/out.json" 2>/dev/null
    python3 - "$dir/out.json" <<'PYEOF' || fail "--json validation failed"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["opportunities"] == 4, d["opportunities"]
assert len(d["findings"]) == d["opportunities"], "array length disagrees"
addrs = [f["vaddr"] for f in d["findings"]]
assert [a - addrs[0] for a in addrs] == [0, 2, 5, 8], addrs
for f in d["findings"]:
    assert f["check"] == "oversized XCHG encoding", f
    assert f["length"] == 2 and f["bytes"] == "87c8", f
    assert f["section"] == ".text", f
PYEOF
    # A multi-instruction finding names the rest of its window, as
    # absolute addresses; a single-instruction one has no partners key.
    "$X86LINT" --json "$dir/window" >"$dir/window.json" 2>/dev/null
    python3 - "$dir/window.json" <<'PYEOF' || fail "--json partners"
import json, sys
d = json.load(open(sys.argv[1]))
by = {f["check"]: f for f in d["findings"]}
lea = by["LEA foldable into memory"]
assert lea["partners"] == [lea["vaddr"] + 4], lea
assert "partners" not in by["oversized XCHG encoding"], by
PYEOF
else
    echo "driver_test.sh: no python3, skipping --json structural check" >&2
fi

# Several files: the human report heads each with its name and ends with the
# findings of all of them, and the exit status is the worst any file earned.
run 1 "$dir/finding" "$dir/clean"
expect "^==> $dir/finding <==$"
expect "^==> $dir/clean <==$"
expect '^==> 2 files <==$'
expect '^1 optimization opportunities in 7 instructions$'
run 2 "$dir/clean" "$dir/finding.s"
expect '^0 optimization opportunities in 3 instructions \(1 file could not be scanned\)$'

# Every verdict report in one document, and several documents in one array,
# both parse; the array skips a file that could not be read.
if command -v python3 >/dev/null 2>&1; then
    "$X86LINT" --json -i -e -j -s -p "$dir/cetso.so" >"$dir/all.json" 2>/dev/null
    "$X86LINT" --json "$dir/finding" "$dir/finding.s" "$dir/clean" \
        >"$dir/many.json" 2>/dev/null
    python3 - "$dir/all.json" "$dir/many.json" <<'PYEOF' || fail "--json audit validation failed"
import json, sys
doc = json.load(open(sys.argv[1]))
for key in ('isa', 'endbr', 'jcc', 'thunks', 'properties'):
    assert key in doc, key
assert 'findings' not in doc
assert doc['endbr']['verdict'] in ('ibt-complete', 'ibt-missing', 'crt-pads-only',
                                   'annotation-lost', 'not-ibt', 'no-targets')
many = json.load(open(sys.argv[2]))
assert [d['opportunities'] for d in many] == [1, 0], many
PYEOF
fi

# Extension-gated checks: the fixture is clean at baseline; each -m enables
# exactly its own finding (the bits are independent).
run 0 "$dir/bmi"
reject 'missing' "extension-gated finding without -m"
run 1 -m bmi1 "$dir/bmi"
expect '^ +1 +missing ANDN$' "count of 1 for missing ANDN under -m bmi1"
reject 'missing MOVBE' "MOVBE finding under -m bmi1"
run 1 -m movbe "$dir/bmi"
expect '^ +1 +missing MOVBE$' "count of 1 for missing MOVBE under -m movbe"
reject 'missing ANDN' "ANDN finding under -m movbe"
run 1 -m apx "$dir/bmi"
expect '^ +1 +missing APX NDD$' "count of 1 for missing APX NDD under -m apx"
reject 'missing MOVBE' "MOVBE finding under -m apx"

# The NOTRACK call is flagged; the switch-table jmp idiom beside it is not
# (the instruction count pins that the jmp decoded and produced nothing).
# The NOTRACK call is a security review item rather than a rewrite, so the
# default scan is clean and -a security opts in. The instruction count pins
# that the jmp still decoded either way.
run 0 "$dir/notrack"
reject 'NOTRACK' "security finding in the default scan"
run 1 -a security "$dir/notrack"
expect '^ +1 +IBT-bypassing NOTRACK call$' "count of 1 for NOTRACK call"
expect '^1 optimization opportunities in 3 instructions$'
run 1 -a all "$dir/notrack"
expect '^ +1 +IBT-bypassing NOTRACK call$' "NOTRACK call under -a all"
# An unknown class is a usage error, not a silent default.
run 2 -a bogus "$dir/notrack"

# A frame of more than a page allocated in one SUB is a security review
# item: of stackclash's three functions only unprobed's two-page SUB is
# reported, not the page-at-a-time probes or the small frame, and not in the
# default scan. Go's stack-bound compare guards goframe's frame.
run 0 "$dir/stackclash"
reject 'unprobed stack allocation' "security finding in the default scan"
run 1 -a security "$dir/stackclash"
expect '^ +1 +unprobed stack allocation$' "count of 1 for the unprobed frame"
run 1 -v -a security "$dir/stackclash"
expect '^unprobed stack allocation at offset: .*: sub rsp, 0x2000$' \
    "the two-page SUB named"
run 0 -a security "$dir/goframe"
reject 'unprobed stack allocation' "a Go frame behind its stack-bound check"

# A branch on a flag IMUL leaves undefined is a correctness review item:
# reported at the JZ, only under -a correctness or -a all, only in the
# function a path reaches.
run 0 "$dir/undefflag"
reject 'undefined flag read' "correctness finding in the default scan"
run 0 -a security "$dir/undefflag"
reject 'undefined flag read' "correctness finding under -a security"
run 1 -v -a correctness "$dir/undefflag"
expect '^ +1 +undefined flag read$' "count of 1 for the undefined flag read"
expect '^undefined flag read at offset: .*\(mulzero\+0x7\): jz ' \
    "the JZ in mulzero named"
run 1 -a all "$dir/undefflag"
expect '^ +1 +undefined flag read$' "undefined flag read under -a all"

# A call made with the unwind table's CFA out of step with RSP or RBP, or
# with a callee-saved register overwritten and no rule for it, is a
# correctness review item, reported at the call: four of unwind's eleven
# calls, adjusted's two counting once.
run 0 "$dir/unwind"
reject 'unwind info mismatch' "correctness finding in the default scan"
run 1 -v -a correctness "$dir/unwind"
expect '^ +4 +unwind info mismatch$' "count of 4 unwind mismatches"
expect '^unwind info mismatch at offset: .*\(missed\+0x1\): call ' \
    "the call in missed named"
expect '^unwind info mismatch at offset: .*\(adjusted\+0x8\): call ' \
    "the first call in adjusted named"
expect '^unwind info mismatch at offset: .*\(realigned\+0x8\): call ' \
    "the call in realigned named"
reject 'unwind info mismatch at offset: .*\(framed\+' \
    "finding in a function whose frame pointer is annotated"
expect '^unwind info mismatch at offset: .*\(clobbered\+0x4\): call ' \
    "the call in clobbered named"
reject 'unwind info mismatch at offset: .*\((recorded|repurposed)\+' \
    "finding where the table accounts for RBX"
if command -v python3 >/dev/null 2>&1; then
    "$X86LINT" --json -a correctness "$dir/unwind" >"$dir/unwind.json" 2>/dev/null
    python3 - "$dir/unwind.json" <<'PYEOF' || fail "--json unwind finding"
import json, sys
doc = json.load(open(sys.argv[1]))
hits = [f for f in doc['findings'] if f['check'] == 'unwind info mismatch']
assert sorted(h['function'] for h in hits) == \
    ['adjusted', 'clobbered', 'missed', 'realigned'], hits
PYEOF
fi

# .plt and its variants are the dynamic linker's template, not compiler
# output: one finding from .text by default, all three under -A. The
# instruction counts pin that the glue was not merely unreported but
# unscanned.
# -t decides the rewrites whose worth is per-core, and nothing else: the
# slow-LEA fold appears only where a three-component LEA is not slower, and
# the SUB zeroing idiom only where SUB is not recognized as independent.
run 0 "$dir/advisory"
reject 'SETcc zero-extension' "advisory in the default scan"
run 1 -a advisory "$dir/advisory"
expect '^ +1 +suboptimal SETcc zero-extension$' "advisory under -a advisory"
reject 'NOTRACK' "security finding under -a advisory alone"

run 1 -t generic "$dir/target"
reject 'ADD foldable into LEA' "slow-LEA fold under the conservative default"
expect '^ +1 +suboptimal SUB reg, reg$' "SUB rewrite under the default"
run 1 -t icelake "$dir/target"
expect '^ +1 +ADD foldable into LEA$' "slow-LEA fold on a core without the penalty"
reject 'suboptimal SUB reg, reg' "SUB rewrite on a big core"
run 1 -t skylake "$dir/target"
reject 'ADD foldable into LEA' "slow-LEA fold on a core with the penalty"
run 1 -t sapphirerapids "$dir/target"
expect '^ +1 +ADD foldable into LEA$' "slow-LEA fold where it costs what the pair did"
reject 'suboptimal SUB reg, reg' "SUB rewrite on a big core"
run 1 -t silvermont "$dir/target"
expect '^ +1 +suboptimal SUB reg, reg$' "SUB rewrite on the low-power line"
# An unknown target is a usage error, not a silent default.
run 2 -t nehalem "$dir/target"

run 1 "$dir/pltskip"
expect '^ +1 +oversized XCHG encoding$' "count of 1 with the glue skipped"
expect '^1 optimization opportunities in 2 instructions$'
run 1 -A "$dir/pltskip"
expect '^ +3 +oversized XCHG encoding$' "count of 3 with -A"
expect '^3 optimization opportunities in 4 instructions$'

# -i replaces the lint scan with the ISA census: levels attributed, the
# verdict line present, and none of the lint report's furniture.
run 0 -i "$dir/census"
expect '^ISA census: 4 instructions, 0 undecodable bytes skipped$'
expect '^  x86-64-v2: POPCNT \(1\)$'
expect '^  x86-64-v3: AVX2 \(1\)$'
expect '^  x86-64-v4: none$'
expect '^  x87 legacy FP: 1 \(control/env 1, 80-bit operands 0, other 0\)$'
expect '^  highest psABI level: x86-64-v3$'
# The fixture's sized _start is the code evidence; every byte is inside
# it, so no family carries an unevidenced annotation.
expect '^  code evidence: 1 function symbols \+ 0 .eh_frame FDEs \+ 0 Go pclntab functions covering 11 of 11 executable bytes$'
reject 'unevidenced' "unevidenced annotation with full coverage"
# Depending on the host binutils, the fixture link either carries no ISA
# property at all or a synthesized empty ISA_1_USED word; both spellings
# are correct census output for "the toolchain recorded nothing usable".
expect '^  GNU property ISA note: (none|used = 0)$'
expect '^  IFUNC resolvers defined: 0$'
reject 'optimization opportunities' "lint tail in census mode"

# IFUNC resolvers are counted by address, so an alias is not a second one, and
# stripping does not lose the local one: its IRELATIVE relocation names it.
run 0 -i "$dir/ifunc.so"
expect '^  IFUNC resolvers defined: 2 \(runtime CPU dispatch present\)$'
run 0 -i "$dir/ifuncstrip.so"
expect '^  IFUNC resolvers defined: 2 \(runtime CPU dispatch present\)$'

# A binary whose toolchain recorded its ISA levels reports both words.
run 0 -i "$dir/isanote"
expect '^  GNU property ISA note: needed = x86-64-baseline\+x86-64-v2, used = x86-64-baseline\+x86-64-v2\+x86-64-v3\+x86-64-v4$'

# Stripped Go-shaped fixtures: the pclntab is the only evidence left. The
# named section parses with its base recovered from the section start
# (textStart stores 0, as modern linkers write it); the sectionless
# variant is found by the data-section byte scan at a nonzero offset.
# The trailing xchg decodes but lies past the sentinel: one unevidenced.
for f in gopcln gopcln116 gopclnscan; do
    run 0 -i "$dir/$f"
    expect '^ISA census: 6 instructions, 0 undecodable bytes skipped$'
    expect '^  x86-64-v2: POPCNT \(1\)$'
    expect '^  baseline x86-64 \(v1\): 5 \(1 unevidenced\)$'
    expect '^  code evidence: 0 function symbols \+ 0 .eh_frame FDEs \+ 2 Go pclntab functions covering 10 of 12 executable bytes$'
done

# The census ignores the symbol-table scan restriction (the out-of-function
# xchg byte pair decodes and counts) and a baseline-only binary says so.
run 0 -i "$dir/finding"
expect '^ISA census: 5 instructions, 0 undecodable bytes skipped$'
expect '^  x87 legacy FP: none$'
expect '^  highest psABI level: baseline x86-64 \(v1\)$'
# The out-of-function xchg decodes and counts, but lies outside the
# sized _start -- the census scans it and labels it.
expect '^  baseline x86-64 \(v1\): 5 \(1 unevidenced\)$'
expect '^  code evidence: 1 function symbols \+ 0 .eh_frame FDEs \+ 0 Go pclntab functions covering 11 of 13 executable bytes$'
reject 'scan restricted' "restricted-scan line in census mode"

# -i -v adds per-extension sample addresses.
run 0 -i -v "$dir/census"
expect '^    AVX2 at 0x[0-9a-f]+$' "-v census sample line"

# -r replaces the lint scan with the register census. Each cost is counted
# at its one site and its control is not; RSP's and RBP's shares of the same
# encodings are shown as having no alternative. The xchg outside _start
# decodes, counts, and is the one unevidenced instruction (RAX and RCX).
run 0 -r "$dir/regs"
expect '^register census: 13 instructions, 0 undecodable bytes skipped$'
expect '^    rcx +1 +7\.7% +1 +0 +0 +0 +0 +1 +0 +0 +0 +1$'
expect '^    r12 +3 +23\.1% +2 +1 +0 +0 +2 +0 +0 +0 +2 +0$'
expect '^  rarely used registers: high-byte register 1$'
expect '^    high bytes: ah 1, ch 0, dh 0, bh 0$'
expect '^  addressing: 1 RIP-relative, 0 FS-relative, 0 GS-relative$'
expect '^  encoding cost of register numbering: 7 bytes$'
expect '^    legacy REX: 7 \(3 with REX\.W, so no cost; 0 selecting nothing\)$'
expect '^    REX only for a register numbered 8-15: 3$'
expect '^    REX only for SPL/BPL/SIL/DIL: 1$'
expect '^    three-byte VEX only for a high r/m or index register: 1$'
expect '^    R12 base without an index \(SIB byte\): 1 \(rsp, no alternative: 1\)$'
expect '^    R13 base with zero displacement \(disp8\): 1 \(rbp, no alternative: 0\)$'
expect '^    VEX: 1 two-byte, 1 three-byte; EVEX: 0, 0 of them naming a vector register 16-31$'
expect '^  code evidence: 1 function symbols \+ 0 \.eh_frame FDEs \+ 0 Go pclntab functions covering 40 of 42 executable bytes$'
reject 'optimization opportunities' "lint tail in register-census mode"
reject 'ISA census' "ISA census without -i"
# -v adds sample sites for each cost and each rarely used register.
run 0 -r -v "$dir/regs"
expect '^    high-byte register at 0x[0-9a-f]+$' "-v rare-register sample line"
expect '^    R12 base without an index \(SIB byte\) at 0x[0-9a-f]+$' \
    "-v cost sample line"
# -i and -r together print both reports from one sweep.
run 0 -i -r "$dir/regs"
expect '^register census: 13 instructions'
expect '^ISA census: 13 instructions'
# -f narrows the register census like the ISA census.
run 0 -r -f _start "$dir/regs"
expect '^register census: 12 instructions, 0 undecodable bytes skipped$'

# -c replaces the lint scan with the constant census. Values are keyed at
# the operand width (the imm32 and imm64 spellings of -1 are one value, in
# two encodings), roles are split, and repeats are counted within _start
# alone: second's copy of the hash multiplier is no repeat, and the one
# outside both functions is unevidenced and in no function. The MOV and SHL
# at the end of _start are keyed by the 64-bit value they build together.
run 0 -c "$dir/consts"
expect '^constant census: 15 instructions, 0 undecodable bytes skipped$'
expect '^  immediates by encoded width: imm8 2, imm16 0, imm32 7, imm64 4; 62 bytes, [0-9.]+% of the [0-9]+ bytes swept$'
expect '^  wide immediates \(imm32 and imm64\): 11 carrying 6 distinct values, 60 bytes \([0-9.]+%\), 1 unevidenced$'
expect '^    materialized into a register by MOV: 7 \(44 bytes\)$'
expect '^    stored by MOV or PUSH: 2 \(8 bytes\)$'
expect '^    consumed in place by an operation: 2 \(8 bytes\)$'
expect '^    imm32 fitting a sign-extended imm8: 2; MOV carries 1 \(1 into a register, 0 to memory\) and TEST 1, and neither has an imm8 form$'
expect '^    a one-byte form for them would save 6 bytes \([0-9.]+% of the bytes swept\); the other 0 are ALU, PUSH and IMUL, which have one$'
expect '^    imm64, which MOVABS alone carries: 4 building 2 distinct values, 32 bytes \([0-9.]+%\), 1 unevidenced$'
expect '^    MOV then SHL building a 64-bit value: 1 building 1 distinct values \(0 also carried as an imm64\), 1 adjacent; 9 bytes, against 10 as MOVABS$'
expect '^  repeats within a function: 3 in 1 of 2 functions, 16 bytes \(26\.67% of the wide-immediate bytes\); 1 wide immediate in no function$'
expect '^  how often a function carries a value it repeats: twice 1, 3 times 1, 4 times 0, 5 or more times 0$'
expect '^ +24 +3 +3 +0 +3 +0  64-bit 0xbf58476d1ce4e5b9$'
expect '^ +12 +3 +1 +1 +0 +0  32-bit 0x80004005$'
expect '^ +12 +2 +2 +0 +1 +0  64-bit 0xffffffffffffffff$'
expect '^ +4 +1 +0 +0 +0 +0  32-bit 0x1$'
expect '^ +4 +1 +0 +1 +0 +0  64-bit 0x12345678$'
expect '^ +4 +1 +1 +0 +0 +1  64-bit 0xfffb000000000000$'
expect '^ +8 +2 +1  32-bit 0x80004005$'
expect '^ +8 +1 +1  64-bit 0xffffffffffffffff$'
expect '^  functions: 2 sized from \.symtab$'
expect '^  code evidence: 2 function symbols '
reject 'optimization opportunities' "lint tail in constant-census mode"
reject 'scan restricted' "restricted-scan line in constant-census mode"
reject 'register census' "register census without -r"
# -v adds each value's first sites and the function that repeats it most.
run 0 -c -v "$dir/consts"
expect '64-bit 0xbf58476d1ce4e5b9 +at 0x[0-9a-f]+, 0x[0-9a-f]+, 0x[0-9a-f]+$' \
    "-v value sample line"
expect '32-bit 0x80004005 +carried 3 times in <_start>: 0x[0-9a-f]+, 0x[0-9a-f]+, 0x[0-9a-f]+$' \
    "-v repeat sample line"
# -f narrows it to one function, which then repeats nothing.
run 0 -c -f second "$dir/consts"
expect '^constant census: 2 instructions, 0 undecodable bytes skipped$'
expect '^  repeats within a function: 0 in 0 of 1 functions, 0 bytes'
expect '^  functions: the 1 named by -f$'
# The three censuses print from one sweep.
run 0 -i -r -c "$dir/consts"
expect '^ISA census: 15 instructions'
expect '^register census: 15 instructions'
expect '^constant census: 15 instructions'

# -o replaces the lint scan with the offset census.
run 0 -o "$dir/offsets"
expect '^offset census: 21 instructions, 0 undecodable bytes skipped$'
expect '^  memory operands based on a general register: 14; displacement none 1, disp8 1, disp32 12$'
expect '^  not counted: RSP or RBP base 1, RIP-relative 1, no base 0, FS or GS 1, 32-bit addressing 0, EVEX 0$'
expect '^  disp32 beyond a disp8: 12 sites carrying 12 distinct values, 36 bytes over a disp8 '
expect '^    by value: -129 and below 0, 128-255 3, 256-511 6, 512-4095 3, 4096 and above 0$'
expect '^    by base register: rbx 6, rsi 3, rdi 3$'
expect '^    within an extended block, other uses ignored: 19 bytes \([0-9.]+%\), 12 sites shortened in 3 epochs, 3 LEAs$'
expect '^    within a basic block, base use only, restored at its end: 9 bytes \([0-9.]+%\), 9 sites shortened in 2 epochs, 3 LEAs$'
expect '^ +1 +3  0xc8$'
expect '^  code evidence: 1 function symbols '
reject 'optimization opportunities' "lint tail in offset-census mode"
reject 'constant census' "constant census without -c"
# -v adds each value's first sites.
run 0 -o -v "$dir/offsets"
expect '^ +1 +3  0xc8  at 0x[0-9a-f]+$' "-v offset sample line"
# The censuses print from one sweep.
run 0 -c -o "$dir/offsets"
expect '^constant census: 21 instructions'
expect '^offset census: 21 instructions'
# --json describes none of the census tables.
run 2 --json -o "$dir/offsets"
expect 'cannot be combined'

# -n places every direct call: seven land on a function start (g three
# times, h, _start, e, w), one inside h, one in the .plt stub and one on
# the unsized label; two are indirect. t's and w's jumps to g are tail
# calls. g's body is two bytes, h's twenty, _start's 53 (58 less ENDBR64
# and RET), e's 0 and w's 2 (the frame trimmed), so g, e and w are the tiny
# callees, w a forwarder and e empty, and inlining their five calls shrinks
# the code.
run 0 -n "$dir/inline"
expect '^inlining census: 31 instructions, 0 undecodable bytes skipped$'
expect '^  calls: 10 direct \(call rel32\), 2 indirect \(through a register or memory\), 1 of the direct unevidenced$'
expect '^    direct calls to a function start: 7; into a function elsewhere than its start: 1; to a linker stub \(PLT\): 1; to no sized function: 1$'
expect '^  tail jumps: 2 to another function'"'"'s start, 0 to a linker stub$'
expect '^ +0 +1 +1 +0  10\.00%$'
expect '^ +1-8 +2 +4 +2  40\.00%$'
expect '^ +17-32 +1 +1 +0  10\.00%$'
expect '^ +33-64 +1 +1 +0  10\.00%$'
expect '^ +257\+ +0 +0 +0  0\.00%$'
expect '^  calls to functions of at most 16 body bytes: 5 \(50\.00% of direct calls\) to 3 functions$'
expect '^    of the functions: 0 exported in \.dynsym \(0 calls\), 1 forwarding with a final jump \(1 calls\), 1 empty \(1 calls\), 0 recursive$'
expect '^    replacing each call with its callee'"'"'s body would remove 17 bytes before anything the inliner then simplifies; 5 of the calls have a body under the call'"'"'s five bytes$'
expect '^ +3 +2 +2 +7  <g>$'
expect '^ +1 +0 +0 +6  <e>$'
expect '^ +1 +0 +2 +7  <w> \(forwarder\)$'
expect '^  functions: 6 sized from \.symtab$'
expect '^  code evidence: 6 function symbols '
reject 'optimization opportunities' "lint tail in inlining-census mode"
reject 'constant census' "constant census without -c"
# -v adds the call sites.
run 0 -n -v "$dir/inline"
expect '^ +3 +2 +2 +7  <g>  called at 0x[0-9a-f]+, 0x[0-9a-f]+, 0x[0-9a-f]+$' \
    "-v call-site line"
# -f narrows the call sites to one function while every function stays a
# callee: g's two calls from _start, and nothing from t, w or the label.
# The callees' own bytes are not swept, so their ENDBR64, frames and RETs
# go unnoticed and their bodies read as their whole sizes.
run 0 -n -f _start "$dir/inline"
expect '^inlining census: 13 instructions, 0 undecodable bytes skipped$'
expect '^    direct calls to a function start: 6; into a function elsewhere than its start: 1; to a linker stub \(PLT\): 1; to no sized function: 1$'
expect '^  tail jumps: 0 to another function'"'"'s start, 0 to a linker stub$'
expect '^ +2 +0 +7 +7  <g>$'
expect '^ +1 +0 +6 +6  <e>$'
expect '^  functions: 6 sized from \.symtab as callees; call sites scanned in the 1 named by -f$'
# All four censuses print from one sweep.
run 0 -i -r -c -n "$dir/inline"
expect '^ISA census: 31 instructions'
expect '^register census: 31 instructions'
expect '^constant census: 31 instructions'
expect '^inlining census: 31 instructions'

# -e is opt-in: without it no ENDBR64 pass runs, even on a CET-broken binary.
run 0 "$dir/cetbad"
reject 'ENDBR64' "ENDBR64 output without -e"
reject 'SHSTK' "SHSTK output without -e"

# Note present, entry point padded: clean, exit 0. cetgood declares both
# CET bits, the -fcf-protection=full shape.
run 0 -e "$dir/cetgood"
expect '^ENDBR64: IBT property note present; all 1 indirect branch targets land on ENDBR64$'
expect '^SHSTK: shadow stack declared alongside IBT$'

# Note present, entry point bare: a would-be #CP fault, printed without -v.
# cetbad declares IBT alone, so the SHSTK asymmetry is reported.
run 1 -e "$dir/cetbad"
expect '^indirect branch target missing ENDBR64: 0x[0-9a-f]+ \(entry point\)$'
expect '1 of 1 indirect branch targets missing ENDBR64'
expect '^SHSTK: no shadow stack in the property note despite IBT \(branch-only -fcf-protection\?\)$'

# Pads without the note: the poisoned-link verdict, one finding, exit 1.
# The SHSTK line states the bit's absence without claiming a loss (the
# pads evidence branch protection only).
run 1 -e "$dir/cetlost"
expect 'IBT annotation lost at link\?'
reject 'missing ENDBR64' "per-target miss on a fully padded binary"
expect '^SHSTK: no shadow stack in the property note$'

# Pads only on startup entries, the binary's own target and functions
# bare: the C runtime's objects brought the pads, so no finding and no
# SHSTK line; -v names the bare target.
run 0 -e "$dir/cetcrt.so"
expect '^ENDBR64: no IBT in the property note; only startup entries carry ENDBR64 \(1 of 2 indirect branch targets, 0 of 21 \.eh_frame function entries\): the C runtime'"'"'s pads in a binary not built with IBT$'
reject 'lost at link' "annotation-lost verdict on startup-only pads"
reject 'SHSTK' "SHSTK line on a binary never built with IBT"
run 0 -e -v "$dir/cetcrt.so"
expect 'missing ENDBR64: 0x[0-9a-f]+ <fn> \(exported function\)'
# The same targets over padded functions: built with IBT, the marker
# lost to the bare fn, which -v names as the culprit.
run 1 -e -v "$dir/cetcrtpads.so"
expect '^ENDBR64: no IBT in the property note, but 1 of 2 indirect branch targets begin with ENDBR64 \(IBT annotation lost at link\?\)$'
expect 'missing ENDBR64: 0x[0-9a-f]+ <fn> \(exported function\)'
# One pad on the binary's own target keeps the annotation-lost verdict.
run 1 -e "$dir/cetcrtlost.so"
expect '^ENDBR64: no IBT in the property note, but 2 of 2 indirect branch targets begin with ENDBR64 \(IBT annotation lost at link\?\)$'
expect '^SHSTK: no shadow stack in the property note$'

# No IBT declaration, no pads: not an IBT binary, no findings, and no
# SHSTK line either -- a binary with no CET story gets no CET output.
run 0 -e "$dir/cleandyn"
expect '^ENDBR64: no IBT in the property note and no ENDBR64 landing pads; not an IBT binary$'
reject 'SHSTK' "SHSTK line on a note-less non-CET binary"

# Return-only CET: shadow stack declared without IBT. Nothing to hold the
# instruction stream to (exit 0), but the asymmetry is reported.
run 0 -e "$dir/cetret"
expect '^ENDBR64: no IBT in the property note and no ENDBR64 landing pads; not an IBT binary$'
expect '^SHSTK: shadow stack declared without IBT \(SHSTK-only asm in the link, or return-only -fcf-protection\?\)$'

# Shared object: fn_bad is reachable through any caller's PLT and unpadded;
# the miss is named via the dynamic symbol table.
run 1 -e "$dir/cetso.so"
expect 'missing ENDBR64: 0x[0-9a-f]+ <fn_bad> \(exported function\)'
expect '1 of 2 indirect branch targets missing ENDBR64'

# A relocatable object still gets the symbol restriction -- its symbols are
# located by section index and offset rather than by address, so the
# out-of-function xchg is masked exactly as in the linked fixture -- but a
# section at address 0 gets no attribution, because every section of an
# ordinary object starts there and the names would pile up at one address.
# The ET_REL images that do carry real addresses are the JIT dumps, where
# attribution is the tier breakdown; see jit_test.sh.
run 1 -v "$dir/finding.o"
expect '^1 optimization opportunities in 4 instructions$' \
    "symbols located by section index"
expect '^oversized XCHG encoding at offset: 0x5: ' "bare line at address 0"
reject '^Optimization opportunities by function:$' \
    "attribution for an unaddressed object"

# Relocatable objects have no link-time target evidence: tool failure.
run 2 -e "$dir/clean.o"
expect 'requires a linked executable or shared object'
# Refused before the scan, so --json prints no truncated document.
run 2 --json -e "$dir/finding.o"
expect 'requires a linked executable or shared object'
reject '"findings"' "a --json document cut off by the -e refusal"

# An unlinked object's immediates and displacements are not values, and a
# peephole that reads one is reasoning about a number that will not be there at
# run time. The pair of fixtures has byte-identical .text: with the
# relocations, both placeholder instructions are excluded and only the
# unrelocated xchg is reported; without them, the same bytes draw the two
# findings whose rewrites would corrupt the field the linker writes.
run 1 "$dir/reloc.o"
expect '^ +1 +oversized XCHG encoding$' "the unrelocated finding survives"
reject 'oversized MOV encoding' "a finding on a relocated immediate"
reject 'oversized branch displacement' "a finding on a relocated displacement"
expect '^2 instructions were excluded \(12 of the undecodable bytes above\): a relocation rewrites'
expect '^1 optimization opportunities in 1 instructions$'

run 1 "$dir/noreloc.o"
expect '^ +1 +oversized MOV encoding$' "the placeholder read as a value"
expect '^ +1 +oversized branch displacement$' "the placeholder read as a value"
expect '^ +1 +oversized XCHG encoding$'
reject 'instructions were excluded' "an exclusion with nothing to exclude"
expect '^3 optimization opportunities in 3 instructions$'

# The exclusion is per instruction, not per section: a relocated object whose
# other instructions are clean still gets scanned.
run 0 "$dir/clean.o"
reject 'instructions were excluded' "an exclusion on a relocation-free object"

# A jump table in the code stream is data: its entries are masked out, found
# from the dispatch that reads them, and the count says so.
run 0 "$dir/jumptab.so"
expect '^1 inline jump table was excluded \(16 of the undecodable bytes above\)$'
expect '^0 optimization opportunities in 5 instructions$'
run 0 "$dir/clean.o"
reject 'jump table' "a jump table exclusion with no table"

# The build-property audit (-p). Two of three functions read the stack guard
# and the image names the handler, so this is a partial-coverage build; the
# third reads a different TLS slot and must not count.
run 0 -p "$dir/canary"
expect '^build properties: 4 functions examined$'
expect '^  stack protector: 2 of 4 functions \(50\.0%\) -- -fstack-protector or -strong$'
expect '^  measured over the function symbols in \.symtab$'

# Frame pointers: the pair and only the pair, and a prologue the Go check
# precedes still counts. The third function pushes rbp without the mov.
run 0 -p "$dir/frameptr"
expect '^  frame pointers: 2 of 3 functions \(66\.7%\) -- kept \(-fno-omit-frame-pointer'
# Nothing here reads the stack guard, so the two properties are independent.
expect '^  stack protector: 0 of 3 functions \(0\.0%\) -- no stack protector$'

# A binary built the ordinary way at -O2 keeps no frame pointer at all.
run 0 -p "$dir/clean"
expect '^  frame pointers: 0 of 1 function \(0\.0%\) -- omitted \(-fomit-frame-pointer'

# -v names the corroborating symbol the verdict rests on.
run 0 -p -v "$dir/canary"
expect '^    __stack_chk_fail named in the symbol table$'

# Reading the guard with no handler named is where the guard gets set up, not
# code protected by it -- ld.so does exactly this in one function.
run 0 -p "$dir/canarysetup"
expect 'no stack protector \(the guard is read but no handler is named'
run 0 -p -v "$dir/canarysetup"
expect '^    __stack_chk_fail absent in the symbol table$'

# The converse: the handler is named but no examined function reads the guard,
# so the protected functions are outside the sample. A stripped library's
# .dynsym is where this happens, and "no stack protector" would be a false
# claim about the 536 guard loads behind libfreeblpriv3.so's two exports.
run 0 -p "$dir/canaryhidden.so"
expect '^build properties: 1 function examined$'
expect '^  stack protector: 0 of 1 function \(0\.0%\) -- -fstack-protector or -strong, in code this sample does not cover \(no examined function reads the guard, but __stack_chk_fail is named, so an unlisted function calls it\)$'
reject ' -- no stack protector$' "a false claim on a biased sample"
expect 'measured over the exported functions in \.dynsym \(\.symtab is stripped and there is no \.eh_frame'
run 0 -p -v "$dir/canaryhidden.so"
expect '^    __stack_chk_fail named in the symbol table$'

# With CFI the stripped object still describes both functions, and -p counts
# the FDEs rather than the one export: the protected function is measured.
run 0 -p "$dir/canaryfde.so"
expect '^build properties: 2 functions examined$'
expect '^  stack protector: 1 of 2 functions \(50\.0%\) -- -fstack-protector or -strong$'
expect '^  measured over the function entries in \.eh_frame \(\.symtab is stripped\)$'
# The same with the protected function's CIE carrying an indirect C++
# personality: its FDE is still read.
run 0 -p "$dir/canarycxx.so"
expect '^build properties: 2 functions examined$'
expect '^  stack protector: 1 of 2 functions \(50\.0%\) -- -fstack-protector or -strong$'

# A kernel object reads its guard through %gs at a relocated displacement,
# so the relocation against the guard symbol is the signal: one of the two
# functions reads it, and the other %gs read is an ordinary per-CPU variable.
run 0 -p "$dir/canarygs.o"
expect '^  stack protector: 1 of 2 functions \(50\.0%\) -- -fstack-protector or -strong$'

# Stripped, the canary binary has no function table left: no .symtab, no
# .eh_frame, no exports. Its MiniDebugInfo restores the four functions, and
# the handler the binary defines itself, which strip took with .symtab.
run 0 -p "$dir/canarystrip"
expect '^build properties: 0 functions examined$'
run 0 -p "$dir/canarymini"
expect '^build properties: 4 functions examined$'
expect '^  stack protector: 2 of 4 functions \(50\.0%\) -- -fstack-protector or -strong$'
expect '^  measured over the function symbols in \.gnu_debugdata \(MiniDebugInfo\) and \.dynsym$'
# The MiniDebugInfo table is the binary's .symtab for -f too, which names a
# function no export does.
run 2 -f fn3 "$dir/canarystrip"
expect "no sized function symbol named 'fn3'"
run 0 -f fn3 "$dir/canarymini"
expect "^scan restricted to function 'fn3': 1 site, 10 bytes$"
# A .gnu_debugdata that does not decode is said to be ignored, not mistaken
# for a binary without one.
run 0 -p "$dir/canaryjunk"
expect 'warning: \.gnu_debugdata does not decode as MiniDebugInfo; its symbols are not used$'
expect '^build properties: 0 functions examined$'

# The compiler fingerprint, one function per class: the SUB-checked canary
# and the ADD 1 are GCC's (with the handler, 3 of 7), the reloaded canary
# LLVM's, INC alone and ADD-with-DEC their own classes, and two functions
# show none. The manglings sort the same seven by language.
run 0 -p "$dir/fingerprint"
expect '^  compiler fingerprints:$'
expect '^    GCC \(SUB-checked canary, or ADD/SUB 1\): 2 functions \(28\.6%\), '
expect '^    LLVM \(canary reloaded for the check\): 1 function \(14\.3%\), '
expect '^    INC/DEC only \(LLVM, Go, GCC optimizing for size, or assembly\): 1 function \(14\.3%\), '
expect '^    ADD/SUB 1 and INC/DEC: 1 function \(14\.3%\), '
expect '^    no fingerprint: 2 functions \(28\.6%\), '
expect '^    C\+\+ \(_Z\): 1 function, 2 instructions '
expect '^    Rust \(_R, or _ZN with a 17h hash\): 2 functions, 6 instructions '
expect '^    unmangled \(C, Go, assembly\): 4 functions, 9 instructions '
run 0 --json -p "$dir/fingerprint"
expect '"fingerprints": \{"gcc": \{"functions": 2, "instructions": 5\}, "llvm": \{"functions": 1, "instructions": 4\}, '
expect '"languages": \{"cxx": \{"functions": 1, "instructions": 2\}, "rust": \{"functions": 2, "instructions": 6\}, '
# FDEs and the exports carry no names worth a language tally.
run 0 --json -p "$dir/canaryfde.so"
expect '"languages": null'

# FORTIFY coverage: calls resolved through the PLT, the GOT and a tail jump,
# so 2 of the 5 calls to fortifiable functions are checked, to 2 of the 3
# functions; -v lists them. A relocatable object's calls are relocations
# still, and there the row is not measured.
run 0 -p "$dir/fortify.so"
expect '^  FORTIFY: 2 of 5 calls to fortifiable functions checked \(40\.0%\), 2 of 3 functions -- _FORTIFY_SOURCE '
run 0 -p -v "$dir/fortify.so"
expect '^    __memcpy_chk: 1 checked, 2 plain$'
expect '^    __printf_chk: 1 checked, 0 plain$'
expect '^    __strcpy_chk: 0 checked, 1 plain$'
run 0 --json -p "$dir/fortify.so"
expect '"fortify": \{"checked_calls": 2, "plain_calls": 3, "verdict": "partial", '
# Overlapping functions and code in none: each call counted once, none lost.
run 0 -p -v "$dir/fortifygap.so"
expect '^  FORTIFY: 2 of 4 calls to fortifiable functions checked \(50\.0%\), 2 of 3 functions -- _FORTIFY_SOURCE '
expect '^    __memcpy_chk: 1 checked, 1 plain$'
expect '^    __printf_chk: 1 checked, 0 plain$'
expect '^    __strcpy_chk: 0 checked, 1 plain$'
run 0 -p "$dir/canaryfde.so"
expect '^  FORTIFY: 0 of 0 calls to fortifiable functions checked -- no call to a fortifiable function$'
run 0 -p "$dir/canarygs.o"
reject 'FORTIFY' "a FORTIFY row for a relocatable object"

# The function-edge rows. ENDBR64 opens one of the four; a dead register is
# zeroed before two returns -- through the return thunk, which only the
# relocation identifies, and a plain RET -- while zeroing an argument for a
# tail call or the return value is not the policy.
run 0 -p "$dir/kernelrows.o"
expect '^  ENDBR64 at entry: 1 of 4 functions \(25\.0%\) -- padded '
expect '^  zeroed call-used registers: 2 of 4 functions \(50\.0%\) -- zeroed before returning '
run 0 -p "$dir/canary"
expect '^  ENDBR64 at entry: 0 of 4 functions \(0\.0%\) -- none '
expect '^  zeroed call-used registers: 0 of 4 functions \(0\.0%\) -- none '
# Stack-clash probes over the frames past a page: one probed, one not.
run 0 -p "$dir/stackclash"
expect '^  stack-clash probes: 1 of 2 functions allocating more than a page \(50\.0%\) -- partly probed \(the rest are assembly, code built without -fstack-clash-protection, or frames the compiler left unprobed\)$'
run 0 --json -p "$dir/stackclash"
expect '"stack_clash": \{"probed": 1, "unprobed": 1\}'
run 0 -p "$dir/clean"
expect '^  stack-clash probes: 0 of 0 functions allocating more than a page -- no frame of more than a page$'

# A cold fragment is set apart from the functions, by its name or, stripped,
# by its FDE, and its fingerprint is tallied with the fragments'.
run 0 -p "$dir/coldsplit.so"
expect '^build properties: 1 function examined$'
expect '^  cold fragments: 1 \(3 instructions\) set apart from the functions '
expect '^    in the cold fragments: GCC 0, LLVM 0, INC/DEC only 1, both 0, none 0$'
run 0 -p "$dir/coldsplit-s.so"
expect '^build properties: 1 function examined$'
expect '^  cold fragments: 1 \(3 instructions\) set apart from the functions '
expect 'measured over the function entries in \.eh_frame'
run 0 --json -p "$dir/coldsplit-s.so"
expect '"cold_fragments": \{"count": 1, "instructions": 3, "fingerprints": \{"gcc": 0, "llvm": 0, "inc_dec_only": 1, '

# Interposable self-calls: two of the three calls to the library's own export
# go through its PLT and GOT. -Bsymbolic binds them, and an executable's own
# functions are never interposed, so there the row is not measured.
run 0 -p "$dir/selfcall.so"
expect '^  self-calls through the PLT or GOT: 2 of 3 calls to the object.s own exported functions \(66\.7%; 1 PLT, 1 GOT\) -- partly interposable '
run 0 -p "$dir/selfcallsym.so"
expect '^  self-calls through the PLT or GOT: 0 of 3 calls to the object.s own exported functions \(0\.0%; 0 PLT, 0 GOT\) -- bound directly '
run 0 --json -p "$dir/selfcall.so"
expect '"self_calls": \{"direct": 1, "plt": 1, "got": 1\}'
run 0 -p "$dir/cetgood"
expect '^  self-calls through the PLT or GOT: not measured \(an executable.s own functions cannot be interposed\)$'

# Alignment against chance: two of the three functions start on 16 bytes,
# one on 32 and 64; one of the two loop heads is padded to 16.
run 0 -p "$dir/align"
expect '^  function alignment: 2 of 3 functions at 16 bytes or more \(66\.7%\), 33\.3% at 32, 33\.3% at 64 -- chance is 6\.3%, 3\.1%, 1\.6%$'
expect '^  loop alignment: 1 of 2 loop heads at 16 bytes \(50\.0%\) -- chance is 6\.3%$'
run 0 --json -p "$dir/align"
expect '"alignment": \{"functions": 3, "at16": 2, "at32": 1, "at64": 1, "loop_heads": 2, "loop_heads_at16": 1\}'

# Nothing reads the guard at all.
run 0 -p "$dir/clean"
expect '^  stack protector: 0 of 1 function \(0\.0%\) -- no stack protector$'

# The audit is informational: it never sets the exit status, whatever it finds.
run 0 -p -t skylake "$dir/canarysetup"

# Under --json the audit is the document's "properties" object, with the
# verdict as a key rather than the report's sentence.
run 0 --json -p "$dir/canary"
expect '^  "properties": \{"functions": 4, "table": "symtab", "stack_chk_fail_named": true, "stack_protector": \{"count": 2, "verdict": "partial"\}, "frame_pointers": \{"count": 0, "verdict": "absent"\}, '
reject '^build properties' "property prose under --json"
run 0 --json -p "$dir/canaryfde.so"
expect '"table": "eh_frame"'
run 0 --json -p "$dir/canarymini"
expect '"table": "minidebuginfo"'

# Dead compares. Two of the four are reported: the one the following ADD
# overwrites unread, and the cmp reg, 0 before the RET.
run 1 "$dir/deadcmp"
expect '^ +2 +dead compare$'
reject 'suboptimal CMP zero' \
    "a narrowing finding on an instruction that should be deleted"
run 1 -v "$dir/deadcmp"
expect '^dead compare at offset: 0x0 \(_start\+0x0\): cmp eax, ecx$'
expect '^dead compare at offset: 0xe \(_start\+0xe\): cmp edi, 0x0$'
reject 'offset: 0x5' "the test a Jcc below still reads"
reject 'offset: 0xb' "a compare that reads memory, whose load may be the point"

# The speculation-thunk audit (-s). Routed: the image names both thunks and
# holds neither the RET nor the indirect branch they replace.
run 0 -s "$dir/thunkfull.o"
expect '^speculation thunk audit: 4 instructions, 0 undecodable bytes skipped$'
expect '^  returns: 0 bare, 1 routed through a thunk -- routed '
expect '^  indirect branches: 0 bare, 1 routed through a thunk -- routed '
reject 'counted as a finding' "a finding on a fully routed image"

# A hole is the one thing this reports as a finding: the image names the thunk,
# so the build asked for the mitigation, and a RET escaped it anyway.
run 1 -s "$dir/thunkhole.o"
expect '^  returns: 1 bare, 1 routed through a thunk -- INCOMPLETE'
expect '^  counted as a finding: a hole in a mitigation this build asked for$'

# A locally defined thunk must not be reported as the hole in itself: the
# trampoline ends in the RET it replaces, and its body is excluded. The symbol
# is unsized, so its extent comes from the next symbol or the section end.
# The branch to it needs no relocation, the definition being in the same
# section, so this is also the shape a linked image has: no routed count, and
# the symbol carrying the verdict alone.
run 0 -s "$dir/thunklocal.o"
expect '^  returns: 0 bare -- routed \(the image names a return thunk'
reject 'routed through a thunk' "a routed count where no relocation exists"
reject 'INCOMPLETE' "the trampoline's own RET counted against it"

# Linked and stripped, the locally defined thunk is named only in the
# MiniDebugInfo, which the audit reads: the trampoline's RET is its own and
# the image names the thunk, so the returns are routed as they are unstripped.
# Without it nothing names the thunk and the RET is bare, which is all a
# fully stripped image can say.
run 0 -s "$dir/thunklocal"
expect '^  returns: 0 bare -- routed '
run 0 -s "$dir/thunkmini"
expect '^  returns: 0 bare -- routed '
run 0 -s "$dir/thunkstrip"
expect '^  returns: 1 bare -- not routed '

# Paravirt calls are counted apart and never a hole; an indirect call through
# any other table, in the same image and the same encoding, still is one.
run 1 -s "$dir/thunkpv.o"
expect '^  indirect branches: 1 bare, 1 routed through a thunk, 2 through pv_ops \(patched to direct calls at boot\) -- INCOMPLETE'
expect '^  returns: 0 bare, 1 routed through a thunk -- routed '

# A build that never opted in is described, not judged: there is no -t value
# that would change it, because what decides is what the binary is.
run 0 -s "$dir/census"
expect '^  returns: 1 bare -- not routed \(the image names no return thunk\)$'
reject 'counted as a finding' "a finding for never opting in"
run 0 -s -v "$dir/census"
expect 'kernel and hypervisor mitigations'

# Under --json the audit is the document's "thunks" object.
run 0 --json -s "$dir/census"
expect '^  "thunks": \{"instructions": '
reject '^speculation' "thunk prose under --json"

# The JCC-erratum audit (-j). A verdict about the whole binary, so the three
# fixtures differ only in where their jumps sit relative to a 32-byte
# boundary; see their comments for the arithmetic each one realizes.
#
# Padded: no witness over a scan big enough to expect eight, which is the only
# configuration that can support "present". Exit 0 -- the audit is
# informational unless asked about an affected core, and there is nothing to
# report here in any case.
run 0 -j "$dir/jccpad"
expect '^JCC erratum audit: [0-9]+ instructions, 0 undecodable bytes skipped$'
expect '^  Jcc 128 \+ JMP 0: 0 touch a 32-byte boundary \(0\.0%\), 8\.00 expected'
expect '^  verdict: mitigation present'
reject 'informational:' "target note on a mitigated binary"

# Unpadded: the witnesses are there and there are as many as chance predicts.
run 0 -j "$dir/jccraw"
expect '^  Jcc 128 \+ JMP 0: 8 touch a 32-byte boundary \(6\.2%\), 8\.00 expected'
expect '^  verdict: mitigation absent'
expect '^  informational: the erratum is Skylake through Comet Lake'

# ... and -t skylake is what turns that into a finding, because the erratum
# belongs to one named group of cores. Every other target, the conservative
# default included, leaves the exit status clean.
run 1 -j -t skylake "$dir/jccraw"
expect '^  counted as a finding: -t skylake has the erratum'
run 0 -j -t icelake "$dir/jccraw"
expect '^  informational:'
run 0 -j -t zen "$dir/jccraw"
run 0 -j -t generic "$dir/jccraw"

# One witness against nine expected: most of this was padded and something
# was not, which is what a mixed link and a Go binary both look like.
run 0 -j "$dir/jccmixed"
expect '^  Jcc 144 \+ JMP 0: 1 touch a 32-byte boundary \(0\.7%\), 9\.00 expected'
expect '^  verdict: partially mitigated'
run 1 -j -t skylake "$dir/jccmixed"
expect '^  counted as a finding'

# Too little code to judge: the clean fixture's three instructions hold no
# jump at all, so there is nothing for the absence of witnesses to mean.
run 0 -j "$dir/clean"
expect '^  verdict: not enough code to judge \(0\.00 witnesses expected; 8 needed\)$'

# -v names the first few witnesses, since the erratum is a fact about an
# address and the address is all a reader needs to confirm one.
run 0 -j -v "$dir/jccraw"
expect '^    touching at 0x[0-9a-f]+, 0x[0-9a-f]+, 0x[0-9a-f]+, 0x[0-9a-f]+ \(\+4 more\)$'

# A relocatable object is judged only when its placement mod 32 survives the
# link, which means a section alignment of 32 or more -- what gas raises .text
# to when it pads, and the whole reason the padding it inserts is not undone
# by the linker. jccpad.o has it (.balign 32) and is judged at address 0;
# clean.o is 1-aligned, so where its jumps would land is not yet decided and
# the section is skipped rather than guessed at.
run 0 -j "$dir/jccpad.o"
expect '^  verdict: mitigation present'
reject 'executable section.* skipped' "alignment gate on a 32-aligned object"
run 0 -j "$dir/clean.o"
expect '^  verdict: not enough code to judge'
expect '^  1 executable section skipped: relocatable and aligned under 32, so the boundaries are the linker.s to choose$'

# Under --json the audit is the document's "jcc" object.
run 0 --json -j "$dir/jccraw"
expect '^  "jcc": \{"verdict": "absent", "findings": 0, '

# A real binary must never be a tool failure (0 or 1 both fine).
"$X86LINT" "$X86LINT" >/dev/null 2>&1
rc=$?
if [ "$rc" -gt 1 ]; then
    fail "self-lint of $X86LINT exited $rc"
fi

# Every option has a long name, which spells the same run as its letter, with
# the value as the next argument or joined by '='. One fixture every mode has
# something to say about, and identical output and exit status either way.
for pair in -v:--verbose -A:--all-bytes -e:--endbr -i:--isa -r:--registers \
        -c:--constants -n:--inlining -j:--jcc -s:--thunks -p:--properties \
        '-f _start:--function _start' '-f _start:--function=_start' \
        '-m bmi2:--assume bmi2' '-m bmi2:--assume=bmi2' \
        '-t icelake:--tune icelake' '-t icelake:--tune=icelake' \
        '-a all:--enable all' '-a all:--enable=all'; do
    short=${pair%%:*}
    long=${pair#*:}
    "$X86LINT" $short "$dir/inline" >"$dir/short.out" 2>&1
    rc_short=$?
    "$X86LINT" $long "$dir/inline" >"$dir/long.out" 2>&1
    rc_long=$?
    if [ "$rc_short" -ne "$rc_long" ] || \
            ! cmp -s "$dir/short.out" "$dir/long.out"; then
        fail "'$long' does not spell the same run as '$short'"
    fi
done

# Whole-report snapshots. The assertions above state what each fixture is
# for, one fact at a time; these pin everything else the report says --
# column widths, ordering, the lines nobody wrote a grep for -- across the
# surfaces the tool has: the default report, -A, -v, --json, the census,
# the ENDBR64 pass, the per-function table, the three opt-in axes (-m, -a,
# -t), the usage text and --help. Regenerate with REGEN=1 ./driver_test.sh and read
# the resulting diff; a change nobody can explain is the point of the layer.
snapshot finding "$dir/finding"
snapshot finding-all -A "$dir/finding"
snapshot finding-verbose -v "$dir/finding"
snapshot finding-json --json "$dir/finding"
snapshot clean "$dir/clean"
snapshot perfunc "$dir/perfunc"
snapshot perfunc-verbose -v "$dir/perfunc"
snapshot perfunc-function -f f2 "$dir/perfunc"
snapshot bmi1 -m bmi1 "$dir/bmi"
snapshot notrack-security -a security "$dir/notrack"
snapshot advisory -a advisory "$dir/advisory"
snapshot target-generic -t generic "$dir/target"
snapshot target-icelake -t icelake "$dir/target"
snapshot pltskip "$dir/pltskip"
snapshot pltskip-all -A "$dir/pltskip"
snapshot census -i "$dir/census"
snapshot census-verbose -i -v "$dir/census"
snapshot regs -r "$dir/regs"
snapshot regs-verbose -r -v "$dir/regs"
snapshot consts -c "$dir/consts"
snapshot consts-verbose -c -v "$dir/consts"
snapshot offsets -o "$dir/offsets"
snapshot offsets-verbose -o -v "$dir/offsets"
snapshot inline -n "$dir/inline"
snapshot inline-verbose -n -v "$dir/inline"
snapshot endbr-missing -e "$dir/cetbad"
snapshot jcc-absent -j -t skylake "$dir/jccraw"
snapshot jcc-present -j "$dir/jccpad"
snapshot jcc-partial -j -v "$dir/jccmixed"
snapshot jcc-unplaced -j "$dir/clean.o"
snapshot canary-partial -p -v "$dir/canary"
snapshot frameptr -p "$dir/frameptr"
snapshot canary-setup -p -v "$dir/canarysetup"
snapshot canary-hidden -p -v "$dir/canaryhidden.so"
snapshot canary-fde -p "$dir/canaryfde.so"
snapshot fingerprint -p "$dir/fingerprint"
snapshot canary-none -p "$dir/clean"
snapshot thunk-routed -s "$dir/thunkfull.o"
snapshot thunk-hole -s "$dir/thunkhole.o"
snapshot thunk-local -s "$dir/thunklocal.o"
snapshot thunk-paravirt -s "$dir/thunkpv.o"
snapshot thunk-none -s -v "$dir/census"
snapshot dead-compare -v "$dir/deadcmp"
snapshot relocatable -v "$dir/finding.o"
snapshot reloc-excluded -v "$dir/reloc.o"
snapshot reloc-unmarked -v "$dir/noreloc.o"
snapshot usage
snapshot help --help

# Tool-failure paths: usage, unknown flag, dangling or unknown -m value, a
# value on a switch, unreadable file, non-ELF input; and --help, which is not
# one.
run 2
expect 'usage:'
run 2 -x "$dir/finding"
expect 'usage:'
run 2 -m
expect 'usage:'
run 2 -m sse9 "$dir/finding"
expect 'unknown --assume extension'
run 2 --tune nehalem "$dir/finding"
expect 'unknown --tune target'
run 2 --enable bogus "$dir/finding"
expect 'unknown --enable class'
run 2 --verbose=1 "$dir/finding"
expect 'takes no value'
run 2 --bogus "$dir/finding"
expect "unexpected argument '--bogus'"
run 0 --help
expect '^  -c, --constants'
run 0 -h
expect 'usage:'
run 2 "$dir/does-not-exist"
run 2 "$dir/finding.s"
expect 'not an ELF file'

if [ "$status" -eq 0 ]; then
    echo "driver_test.sh: all driver checks passed"
fi
exit "$status"
