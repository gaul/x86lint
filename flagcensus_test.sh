#!/bin/sh
# Tests for tools/flagcensus.py, which counts a binary's compilation units by
# the hardening flags their producer strings record. The fixture links units
# built with different flags into one shared object and checks that each
# lands in its own group, that the last of two conflicting flags is the one
# reported, that an unmentioned flag reads as the default, and that units
# with no recorded command line are grouped by producer alone.
set -u

TOOLS=$(dirname "$0")/tools

# The suite never skips itself on toolchain grounds; see driver_test.sh.
for t in python3 cc readelf; do
    if ! command -v "$t" >/dev/null 2>&1; then
        echo "flagcensus_test.sh: no $t" >&2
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

for u in hard1 hard2 bare overridden quiet; do
    printf 'int %s(int x) { return x + 1; }\n' "$u" >"$dir/$u.c"
done
printf '    .text\n    .globl plain\nplain:\n    ret\n' >"$dir/plain.S"

H='-fstack-protector-strong -fno-omit-frame-pointer
   -mno-omit-leaf-frame-pointer -fstack-clash-protection -fcf-protection'
# hard1 and hard2: the full set, so one group of two.
# bare: no hardening flag at all, so every flag but -O reads as the default.
# overridden: the full set, then the opt-outs a package's own flags append.
# quiet: no recorded command line, as clang and rustc write their units.
# shellcheck disable=SC2086
if ! cc -c -O2 -g -fPIC $H -o "$dir/hard1.o" "$dir/hard1.c" ||
   ! cc -c -O2 -g -fPIC $H -o "$dir/hard2.o" "$dir/hard2.c" ||
   ! cc -c -O2 -g -fPIC -o "$dir/bare.o" "$dir/bare.c" ||
   ! cc -c -O2 -g -fPIC $H -fno-stack-protector -fomit-frame-pointer -O3 \
        -fcf-protection=none -o "$dir/overridden.o" "$dir/overridden.c" ||
   ! cc -c -O2 -g -gno-record-gcc-switches -fPIC $H \
        -o "$dir/quiet.o" "$dir/quiet.c" ||
   ! cc -c -g -o "$dir/plain.o" "$dir/plain.S" ||
   ! cc -shared -nostdlib -Wl,--build-id=none -o "$dir/mixed.so" \
        "$dir/hard1.o" "$dir/hard2.o" "$dir/bare.o" "$dir/overridden.o" \
        "$dir/quiet.o" "$dir/plain.o"; then
    echo "flagcensus_test.sh: could not build the fixtures" >&2
    exit 2
fi

out=$dir/mixed.txt
if ! python3 "$TOOLS/flagcensus.py" "$dir/mixed.so" >"$out" 2>&1; then
    fail "flagcensus.py mixed.so failed: $(cat "$out")"
fi
expect "$out" ': 6 compile units$'
expect "$out" '^ +2  GNU C[^:]*: ssp=-fstack-protector-strong fp=-fno-omit-frame-pointer leaf=-mno-omit-leaf-frame-pointer clash=-fstack-clash-protection O=-O2 cf=-fcf-protection=full$' \
    "the two fully hardened units in one group"
expect "$out" '^        hard1\.c, hard2\.c$|^        hard2\.c, hard1\.c$'
expect "$out" '^ +1  GNU C[^:]*: ssp=- fp=- leaf=- clash=- O=-O2 cf=-$' \
    "unmentioned flags reported as the default"
expect "$out" '^ +1  GNU C[^:]*: ssp=-fno-stack-protector fp=-fomit-frame-pointer leaf=-mno-omit-leaf-frame-pointer clash=-fstack-clash-protection O=-O3 cf=-fcf-protection=none$' \
    "the last of two conflicting flags reported"
expect "$out" '^ +1  GNU C[^:]*: no command line recorded$'
expect "$out" '^ +1  GNU AS[^:]*: no command line recorded$'
expect "$out" '^        plain\.S$'
reject "$out" '\(indirect|\(strp|offset:' "a readelf form prefix left on"

if ! python3 "$TOOLS/flagcensus.py" -n 1 "$dir/mixed.so" >"$dir/n1.txt" 2>&1
then
    fail "flagcensus.py -n 1 failed: $(cat "$dir/n1.txt")"
fi
expect "$dir/n1.txt" '^        hard[12]\.c, \+1 more$' "-n limiting the names shown"

if [ "$status" -eq 0 ]; then
    echo "flagcensus_test.sh: all flagcensus checks passed"
fi
exit "$status"
