#!/bin/sh
# Tests for tools/cetblame.py, which names the compilation units that cost a
# linked binary its CET markers. The fixture links one unit of each kind the
# tool distinguishes into a shared object and checks that each is named for
# its own reason, that the units which cannot explain the loss are not named,
# and that a link of only marked inputs keeps both markers and names nothing.
set -u

TOOLS=$(dirname "$0")/tools

# The suite never skips itself on toolchain grounds; see driver_test.sh.
for t in python3 cc readelf objcopy; do
    if ! command -v "$t" >/dev/null 2>&1; then
        echo "cetblame_test.sh: no $t" >&2
        exit 2
    fi
done

dir=$(mktemp -d) || exit 2
trap 'rm -rf "$dir"' EXIT
status=0

fail() {
    echo "FAIL: $*" >&2
    status=1
}

expect() {  # expect <file> <pattern> [description]
    grep -qE "$2" "$1" || fail "missing '${3:-$2}' in $1"
}

reject() {  # reject <file> <pattern> [description]
    grep -qE "$2" "$1" && fail "unexpected '${3:-$2}' in $1"
}

# good.c: compiled with -fcf-protection, so never named, whatever its
# ENDBR64 count.
cat >"$dir/good.c" <<'EOF'
int good(int x) { return x + 1; }
EOF
# nocet.c: the same compiler with -fcf-protection=none on its command line.
cat >"$dir/nocet.c" <<'EOF'
int nocet(int x) { return x * 3; }
EOF
# quiet.c: no -fcf-protection either, and no recorded command line, as clang
# and rustc write their units: named only because no function has ENDBR64.
cat >"$dir/quiet.c" <<'EOF'
int quiet(int x) { return x - 7; }
EOF
# plain.S: assembly with no ENDBR64 and no property note, its function
# labelled NOTYPE as NASM and bare GNU as label them.
cat >"$dir/plain.S" <<'EOF'
    .text
    .globl plain
plain:
    ret
EOF
# marked.S: assembly that does it properly -- ENDBR64 and a property note
# declaring IBT and SHSTK. Never named.
cat >"$dir/marked.S" <<'EOF'
    .text
    .globl marked
    .type marked, @function
marked:
    endbr64
    ret
    .size marked, . - marked
    .section .note.gnu.property, "a"
    .p2align 3
    .long 4, 16, 5
    .asciz "GNU"
    .long 0xc0000002, 4, 3
    .p2align 3
    .section .note.GNU-stack, "", @progbits
EOF
# bare.S: assembled without -g, so no unit covers it.
cat >"$dir/bare.S" <<'EOF'
    .text
    .globl bare
bare:
    ret
EOF
# padded.S: assembly with ENDBR64 but no property note, linked with only
# good.o. Nothing is named for its own reason, so the padded assembly is what
# the report falls back to.
cat >"$dir/padded.S" <<'EOF'
    .text
    .globl padded
padded:
    endbr64
    ret
EOF
# long.S: a unit longer than its start address, linked alone and with
# .debug_aranges removed, so the unit's own low_pc/high_pc place its
# functions. high_pc is then a length in a constant form, and read as an
# address it ends the unit before longtail.
cat >"$dir/long.S" <<'EOF'
    .text
    .globl longfn
longfn:
    ret
    .skip 0x4000, 0xcc
    .globl longtail
longtail:
    ret
EOF

if ! cc -c -O2 -g -fPIC -fcf-protection=full -o "$dir/good.o" "$dir/good.c" ||
   ! cc -c -O2 -g -fPIC -fcf-protection=none -o "$dir/nocet.o" "$dir/nocet.c" ||
   ! cc -c -O2 -g -gno-record-gcc-switches -fPIC -fcf-protection=none \
        -o "$dir/quiet.o" "$dir/quiet.c" ||
   ! cc -c -g -o "$dir/plain.o" "$dir/plain.S" ||
   ! cc -c -g -o "$dir/marked.o" "$dir/marked.S" ||
   ! cc -c -o "$dir/bare.o" "$dir/bare.S" ||
   ! cc -shared -nostdlib -Wl,--build-id=none -o "$dir/lost.so" \
        "$dir/good.o" "$dir/nocet.o" "$dir/quiet.o" "$dir/plain.o" \
        "$dir/marked.o" "$dir/bare.o" ||
   ! cc -shared -nostdlib -Wl,--build-id=none -o "$dir/kept.so" \
        "$dir/good.o" "$dir/marked.o" ||
   ! cc -c -g -o "$dir/padded.o" "$dir/padded.S" ||
   ! cc -shared -nostdlib -Wl,--build-id=none -o "$dir/padded.so" \
        "$dir/good.o" "$dir/padded.o" ||
   ! cc -c -g -o "$dir/long.o" "$dir/long.S" ||
   ! cc -shared -nostdlib -Wl,--build-id=none -o "$dir/long.so" \
        "$dir/long.o" ||
   ! objcopy --remove-section=.debug_aranges "$dir/long.so"; then
    echo "cetblame_test.sh: could not build the fixtures" >&2
    exit 2
fi

if ! python3 "$TOOLS/cetblame.py" "$dir/lost.so" >"$dir/lost.txt" 2>&1; then
    fail "cetblame.py lost.so failed: $(cat "$dir/lost.txt")"
fi
expect "$dir/lost.txt" 'declares no x86 feature'
expect "$dir/lost.txt" '^Units that can explain the missing IBT marker:$'
expect "$dir/lost.txt" '^  no -fcf-protection: 1 unit, GNU C'
expect "$dir/lost.txt" '^    .*nocet\.c \(1 functions, 0 ENDBR64\)$'
expect "$dir/lost.txt" '^  no ENDBR64: 1 unit, GNU C[0-9]+ [0-9.]+'
expect "$dir/lost.txt" '^    .*quiet\.c \(1 functions, 0 ENDBR64\)$'
expect "$dir/lost.txt" '^  assembly, no ENDBR64: 1 unit, GNU AS'
expect "$dir/lost.txt" '^    .*plain\.S \(1 functions, 0 ENDBR64\)$' \
    "plain.S's NOTYPE label counted as its function"
expect "$dir/lost.txt" '^No compile unit: 1 functions, 0 with ENDBR64$'
expect "$dir/lost.txt" '^    bare$'
reject "$dir/lost.txt" 'good\.c' "a -fcf-protection unit named"
reject "$dir/lost.txt" 'marked\.S' "assembly with ENDBR64 named for IBT"
reject "$dir/lost.txt" '^    : ' \
    "a unit name with readelf's form prefix left on"

if ! python3 "$TOOLS/cetblame.py" "$dir/kept.so" >"$dir/kept.txt" 2>&1; then
    fail "cetblame.py kept.so failed: $(cat "$dir/kept.txt")"
fi
expect "$dir/kept.txt" 'declares IBT, SHSTK'
expect "$dir/kept.txt" '^no marker is missing'
reject "$dir/kept.txt" 'good\.c|marked\.S' \
    "a unit named in a binary that lost nothing"

if ! python3 "$TOOLS/cetblame.py" "$dir/padded.so" >"$dir/padded.txt" 2>&1
then
    fail "cetblame.py padded.so failed: $(cat "$dir/padded.txt")"
fi
expect "$dir/padded.txt" '^  none; the functions no unit covers are what is left$'
expect "$dir/padded.txt" \
    '^  assembly with ENDBR64, whose property note the link merged away: 1 unit$'
expect "$dir/padded.txt" '^    .*padded\.S$'
reject "$dir/padded.txt" 'good\.c' "a -fcf-protection unit named"

if ! python3 "$TOOLS/cetblame.py" "$dir/long.so" >"$dir/long.txt" 2>&1; then
    fail "cetblame.py long.so failed: $(cat "$dir/long.txt")"
fi
expect "$dir/long.txt" '^    .*long\.S \(2 functions, 0 ENDBR64\)$' \
    "both of long.S's functions inside its unit"
expect "$dir/long.txt" '^No compile unit: 0 functions'

if [ "$status" -eq 0 ]; then
    echo "cetblame_test.sh: all cetblame checks passed"
fi
exit "$status"
