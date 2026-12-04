#!/bin/sh
# Tests for tools/jitperf.py, which ranks x86lint's findings by the samples a
# perf profile puts on the code they name. The fixture is synthetic: one
# jitted-*.so built with tools/jitelf.py holding three code objects named for
# V8's tiers, and `perf script` text that samples two of them, so what is
# checked is the join -- samples to instructions, instructions to basic
# blocks, findings to weights, symbols to tiers -- and not perf itself. A
# second object, not named for a JIT, checks the join by file offset that
# ahead-of-time code takes.
set -u

TOOLS=$(dirname "$0")/tools
X86LINT=${X86LINT:-./x86lint}

# The suite never skips itself on toolchain grounds; see driver_test.sh.
for t in python3 objdump; do
    if ! command -v "$t" >/dev/null 2>&1; then
        echo "jitperf_test.sh: no $t" >&2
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

# Three code objects, each with one "MOV copy foldable" finding at its copy:
#   JS:*hot     -- sampled on its second instruction, one basic block.
#   JS:+split   -- a branch splits it; only the block before the branch is
#                  sampled, so the finding behind it weighs nothing.
#   Builtin:cold -- never sampled.
python3 - "$TOOLS" "$dir/jitted-1-1.so" <<'EOF' || fail "building the fixture"
import sys
sys.path.insert(0, sys.argv[1])
import jitelf
copy = bytes([0x48, 0x89, 0xC3,              # mov rbx, rax
              0x48, 0x89, 0xD9,              # mov rcx, rbx
              0xBB, 0x01, 0x00, 0x00, 0x00,  # mov ebx, 1
              0xC3])                         # ret
split = bytes([0x85, 0xC0,                   # test eax, eax
               0x74, 0x0C]) + copy + bytes([0xC3])  # jz past the copy
jitelf.write_elf([jitelf.Chunk('JS:*hot', 0x1000, copy),
                  jitelf.Chunk('JS:+split', 0x3000, split),
                  jitelf.Chunk('Builtin:cold', 0x2000, copy)], sys.argv[2])
EOF

# Two functions in an object with an ordinary name: `first` is sampled and
# `second`, the same bytes, is not.
python3 - "$TOOLS" "$dir/libaot.so" "$dir/libold.so" <<'EOF' || fail "building the AOT fixture"
import sys
sys.path.insert(0, sys.argv[1])
import jitelf
copy = bytes([0x48, 0x89, 0xC3,              # mov rbx, rax
              0x48, 0x89, 0xD9,              # mov rcx, rbx
              0xBB, 0x01, 0x00, 0x00, 0x00,  # mov ebx, 1
              0xC3])                         # ret
for path in sys.argv[2:]:
    jitelf.write_elf([jitelf.Chunk('first', 0x5000, copy),
                      jitelf.Chunk('second', 0x5010, copy)], path)
EOF

so="$dir/jitted-1-1.so"
aot="$dir/libaot.so"
{
    i=0
    while [ $i -lt 30 ]; do
        echo "    1003 JS:*hot+0x3 ($so)"
        i=$((i + 1))
    done
    i=0
    while [ $i -lt 20 ]; do
        echo "    3000 JS:+split+0x0 ($so)"
        i=$((i + 1))
    done
    i=0
    while [ $i -lt 10 ]; do
        echo "    7f0010 main+0x10 (/usr/bin/d8)"
        i=$((i + 1))
    done
    # An ahead-of-time object, sampled by file offset. Its code is at
    # address 0x5000 and file offset 0x40, so 0x43 is the second MOV of
    # `first`. The symbol perf names is wrong on purpose: it is not used.
    i=0
    while [ $i -lt 40 ]; do
        echo "    9003 wrong_symbol+0x999 ($aot+0x43)"
        i=$((i + 1))
    done
    # An offset outside the object's code joins nothing.
    echo "    9003 elsewhere+0x0 ($aot+0x4000)"
    # No dsoff field: an old recording, so the object cannot be placed.
    echo "    9003 first+0x3 ($dir/libold.so)"
} >"$dir/script.txt"

if ! python3 "$TOOLS/jitperf.py" "$dir" --script "$dir/script.txt" \
        --x86lint "$X86LINT" --json "$dir/report.json" >"$dir/out" 2>&1; then
    fail "jitperf.py failed: $(cat "$dir/out")"
fi

expect "$dir/out" '^102 samples$'
# Tiers come from V8's symbol prefixes, with their share of all samples.
expect "$dir/out" '^TurboFan JS: 29\.4% of samples \(30\)$'
expect "$dir/out" '^Maglev: 19\.6% of samples \(20\)$'
# /usr/bin/d8 has no dsoff field, and neither does libold.so.
expect "$dir/out" '^\(not scanned\): 10\.8% of samples \(11\)$'
# An object not named for a JIT is a tier named for its file.
expect "$dir/out" '^libaot\.so: 40\.2% of samples \(41\)$'
# A tier with findings but no samples is still listed.
expect "$dir/out" '^Builtins: 0\.0% of samples \(0\)$'
# 30 samples over JS:*hot's four instructions give each 7.5, so the copy
# names 7.5 of the tier's 30: 25%.
python3 - "$dir/report.json" <<'EOF' || fail "report.json weights"
import json, sys
r = json.load(open(sys.argv[1]))
def check(tier):
    return r['tiers'][tier]['checks']['MOV copy foldable']
hot = check('TurboFan JS')
assert hot['static'] == 1, hot
assert abs(hot['executed_share'] - 0.25) < 1e-9, hot
assert hot['sites'][0]['weight'] == 7.5, hot
assert hot['sites'][0]['function'] == 'JS:*hot', hot
# The sampled block is the test and the branch; the copy behind the branch
# is in another block and weighs nothing.
split = check('Maglev')
assert split['static'] == 1 and split['executed_share'] == 0, split
assert split['sites'] == [], split
cold = check('Builtins')
assert cold['static'] == 1 and cold['executed_share'] == 0, cold
# The ahead-of-time object: 40 samples placed by file offset over `first`'s
# four instructions give each 10, the stray offset joins nothing, and
# `second` was never sampled, so one of the two findings carries weight.
aot = check('libaot.so')
assert aot['static'] == 2, aot
assert abs(aot['executed_share'] - 0.25) < 1e-9, aot
assert len(aot['sites']) == 1 and aot['sites'][0]['weight'] == 10.0, aot
assert aot['sites'][0]['function'] == 'first', aot
EOF

# --min-samples drops the object, and with it every finding.
if ! python3 "$TOOLS/jitperf.py" "$dir" --script "$dir/script.txt" \
        --x86lint "$X86LINT" --min-samples 100 >"$dir/out2" 2>&1; then
    fail "jitperf.py --min-samples failed: $(cat "$dir/out2")"
fi
grep -q 'MOV copy foldable' "$dir/out2" &&
    fail "a code object under --min-samples was still scanned"

if [ $status -eq 0 ]; then
    echo "jitperf_test.sh: all jitperf checks passed"
fi
exit $status
