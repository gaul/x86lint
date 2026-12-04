#!/usr/bin/env python3
"""Rank x86lint findings by how often the code they name runs.

    jitperf.py DIR [--data FILE | --script FILE] [--x86lint PATH]
               [--x86lint-args ARGS] [--min-samples N] [--top N]
               [--json FILE]

How often a compiler emits a suboptimal sequence is a poor proxy for what
the sequence costs: one inside a JIT's hottest loop outweighs thousands in
code that runs once. This joins x86lint's findings against a perf profile
of the same process, so each check is ranked by the share of executed
instructions it names rather than by its static count.

DIR is the output of `perf inject --jit`: the injected profile (inj.data
by default) beside the jitted-PID-N.so objects perf writes for each code
object the JIT reported through its jitdump. For V8 the recording is

    perf record -e ibs_op/swfilt=1,cnt_ctl=1/u -c 2000000 -k mono -- \\
        d8 --perf-prof --perf-prof-path=DIR script.js
    cd DIR && perf inject --jit -i perf.data -o inj.data

On AMD, IBS op sampling (`ibs_op`) puts each sample on the precise
instruction; `swfilt=1` with the `u` modifier is what lets an unprivileged
user restrict it to user space (plain `ibs_op//u` fails), and `cnt_ctl=1`
counts dispatched ops instead of cycles, so the weights estimate executed
instructions -- the unit a rewrite saves. Drop `cnt_ctl=1` to weight by
time instead. Where no precise sampling exists, `cycles:u` works too; its
skid is mostly absorbed by the block averaging below. `-k mono` is what
lets `perf inject` match samples to the jitdump.

Each sample is attributed to (object, symbol, offset). Objects holding at
least --min-samples samples are disassembled with objdump, split into
basic blocks at branches and at the targets of direct jumps, and each
instruction is given its block's mean samples per instruction: inside a
block every instruction runs equally often, so the mean estimates the
execution count better than the per-instruction tally, which no sampling
mechanism makes exact. x86lint then scans the same objects (`--json`), and
each finding is weighted by the weight of the instruction it is reported
at.

Code that was compiled ahead of time is joined as well: the engine's own
binary, libc, or a profile with no JIT in it at all. Any other object the
profile names that is an ELF file on disk is a tier of its own, named for
the file. Those samples are placed by the file offset perf reports
(`dsoff`), translated to an address through the program headers, and not by
symbol: perf and objdump read different symbol tables from a stripped
distribution library and disagree about where functions start. Only the
functions that were sampled are kept, so a profile of a browser does not
hold all of libxul in memory. An ordinary profile needs no DIR contents but
the data file:

    perf record -e ibs_op/swfilt=1,cnt_ctl=1/u -c 100000 -o perf.data -- prog
    jitperf.py . --data perf.data --x86lint-args ''

The report gives, per tier (the code kind the JIT named the object for;
V8's JS:*, JS:+, JS:^, Builtin:, BytecodeHandler:, RegExp and wasm
suffixes are recognised, and any other name is grouped by the text before
its first colon), the tier's share of all samples and, per check, its
static count in the hot objects next to the share of the tier's executed
instructions its findings name, with the hottest sites. --script reads the
output of `perf script -F ip,sym,symoff,dso,dsoff` from a file instead of
running perf, which is how the tests drive it; without `dsoff` only the JIT
objects are joined.
"""

import argparse
import collections
import json
import os
import re
import shlex
import struct
import subprocess
import sys

DEFAULT_X86LINT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               os.pardir, 'x86lint')

# perf script -F ip,sym,symoff,dso,dsoff:
#   "  7f00a1b2 JS:*foo (x.js):3:1+0x1c (/d/jitted-1-2.so+0x5c)"
# The "+0x5c" is the dsoff field and is absent from older recordings.
SAMPLE_RE = re.compile(r'^\s*[0-9a-f]+\s+(.*)\s+\((.*)\)\s*$')
SYMOFF_RE = re.compile(r'^(.*)\+0x([0-9a-f]+)$')

NOT_SCANNED = '(not scanned)'


def tier_of(sym):
    """The code kind a JIT symbol names, by V8's conventions where they apply."""
    if re.search(r'-\d+-turbofan$', sym):
        return 'Wasm TurboFan'
    if re.search(r'-\d+-liftoff$', sym):
        return 'Wasm Liftoff'
    if sym.startswith('JS:'):
        marker = sym[3:5]
        if marker.startswith('o'):     # on-stack replacement
            marker = marker[1:]
        return {'*': 'TurboFan JS', '+': 'Maglev', '^': 'Sparkplug',
                '~': 'Interpreted'}.get(marker[:1], 'JS')
    if sym.startswith('Builtin:'):
        return 'Builtins'
    if sym.startswith('BytecodeHandler:'):
        return 'Bytecode handlers'
    if sym.startswith('RegExp'):
        return 'RegExp'
    return sym.split(':', 1)[0] if ':' in sym else 'other'


def read_samples(lines):
    """Counter of (dso, symbol, offset, dsoff) -> samples; dsoff may be None."""
    counts = collections.Counter()
    for line in lines:
        m = SAMPLE_RE.match(line.rstrip('\n'))
        if not m:
            continue
        rest, dso = m.group(1), m.group(2)
        sym, off = rest, 0
        mm = SYMOFF_RE.match(rest)
        if mm:
            sym, off = mm.group(1), int(mm.group(2), 16)
        dsoff = None
        mm = SYMOFF_RE.match(dso)
        if mm:
            dso, dsoff = mm.group(1), int(mm.group(2), 16)
        counts[(dso, sym, off, dsoff)] += 1
    return counts


def elf_code_ranges(path):
    """[(file offset, size, address)] of an x86-64 ELF file's code, or None.

    From the executable PT_LOAD segments, or for an object with no program
    headers from its executable sections. perf reports a sample as an offset
    into the file; the disassembly and x86lint's findings are addresses.
    """
    try:
        with open(path, 'rb') as fh:
            ehdr = fh.read(64)
            if (len(ehdr) < 64 or ehdr[:4] != b'\x7fELF' or ehdr[4] != 2 or
                    ehdr[5] != 1):
                return None
            (machine,) = struct.unpack_from('<H', ehdr, 18)
            if machine != 62:       # EM_X86_64
                return None
            phoff, shoff = struct.unpack_from('<QQ', ehdr, 32)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(
                '<HHHH', ehdr, 54)
            ranges = []
            for k in range(phnum):
                fh.seek(phoff + k * phentsize)
                ph = fh.read(56)
                if len(ph) < 56:
                    break
                p_type, p_flags, p_offset, p_vaddr, _, p_filesz = \
                    struct.unpack_from('<IIQQQQ', ph)
                if p_type == 1 and p_flags & 1:     # PT_LOAD, PF_X
                    ranges.append((p_offset, p_filesz, p_vaddr))
            if ranges:
                return ranges
            for k in range(shnum):
                fh.seek(shoff + k * shentsize)
                sh = fh.read(64)
                if len(sh) < 64:
                    break
                _, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
                    struct.unpack_from('<IIQQQQ', sh)
                # SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
                if sh_type == 1 and sh_flags & 6 == 6:
                    ranges.append((sh_offset, sh_size, sh_addr))
            return ranges or None
    except OSError:
        return None


def offset_to_address(ranges, off):
    for start, size, addr in ranges:
        if start <= off < start + size:
            return off - start + addr
    return None


class Insn:
    __slots__ = ('addr', 'mnemonic', 'target', 'weight', 'samples')

    def __init__(self, addr, text):
        self.addr = addr
        self.mnemonic = text.split(None, 1)[0] if text else '?'
        self.target = None
        m = re.match(r'^\S+\s+([0-9a-f]+)\s+<', text)
        if m and self.mnemonic.startswith('j'):
            self.target = int(m.group(1), 16)
        self.weight = 0.0
        self.samples = 0


ENDS_BLOCK = {'jmp', 'ret', 'ud2', 'int3', 'hlt'}


def disassemble_sampled(path, addrs):
    """[[Insn]] for each function of `path` holding one of `addrs`.

    A function here is what objdump prints under one symbol; the list is
    kept only when a sampled address falls on one of its instructions, which
    is what bounds the memory a large library costs.
    """
    proc = subprocess.Popen(['objdump', '-d', '-w', '-M', 'intel',
                             '--no-show-raw-insn', path],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, errors='replace')
    kept, cur, hit = [], [], False
    for line in proc.stdout:
        if line.startswith(' '):
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 2 or not parts[0].strip().endswith(':'):
                continue
            try:
                addr = int(parts[0].strip()[:-1], 16)
            except ValueError:
                continue
            cur.append(Insn(addr, parts[-1].split('#')[0].strip()))
            hit = hit or addr in addrs
        elif cur:       # a symbol line, a section line or a blank one
            if hit:
                kept.append(cur)
            cur, hit = [], False
    if cur and hit:
        kept.append(cur)
    proc.wait()
    return kept


def disassemble(paths):
    """{path: {symbol: (start, [Insn])}} from objdump."""
    out = {}
    for k in range(0, len(paths), 200):
        chunk = paths[k:k + 200]
        text = subprocess.run(['objdump', '-d', '-w', '-M', 'intel',
                               '--no-show-raw-insn'] + chunk,
                              capture_output=True, text=True,
                              errors='replace').stdout
        cur_file = cur_sym = None
        for line in text.split('\n'):
            if line.endswith('file format elf64-x86-64'):
                cur_file = line.split(':')[0].strip()
                out[cur_file] = {}
                continue
            m = re.match(r'^([0-9a-f]+) <(.*)>:$', line)
            if m and cur_file is not None:
                cur_sym = m.group(2)
                out[cur_file][cur_sym] = (int(m.group(1), 16), [])
                continue
            parts = line.split('\t')
            if (cur_sym is not None and len(parts) >= 2 and
                    parts[0].strip().endswith(':')):
                try:
                    addr = int(parts[0].strip()[:-1], 16)
                except ValueError:
                    continue
                out[cur_file][cur_sym][1].append(
                    Insn(addr, parts[-1].split('#')[0].strip()))
    return out


def weigh(insns, start, offsets):
    """Give each instruction its basic block's mean samples per instruction."""
    index = {i.addr: k for k, i in enumerate(insns)}
    for off, n in offsets.items():
        k = index.get(start + off)
        if k is not None:
            insns[k].samples += n
    leaders = {0}
    for k, i in enumerate(insns):
        if i.target is not None and i.target in index:
            leaders.add(index[i.target])
        if (i.mnemonic.startswith('j') or i.mnemonic in ENDS_BLOCK) and \
                k + 1 < len(insns):
            leaders.add(k + 1)
    leaders = sorted(leaders)
    for b, s in enumerate(leaders):
        e = leaders[b + 1] if b + 1 < len(leaders) else len(insns)
        mean = sum(i.samples for i in insns[s:e]) / (e - s)
        for i in insns[s:e]:
            i.weight = mean


def json_documents(text):
    """x86lint --json prints one document per file, or a list of them."""
    dec = json.JSONDecoder()
    pos, docs = 0, []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return docs
        obj, pos = dec.raw_decode(text, pos)
        docs.extend(obj if isinstance(obj, list) else [obj])


def run(args):
    if args.script:
        with open(args.script, errors='replace') as fh:
            counts = read_samples(fh)
    else:
        data = os.path.join(args.dir, args.data)
        p = subprocess.Popen(['perf', 'script', '-i', data, '-F',
                              'ip,sym,symoff,dso,dsoff'],
                             stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True,
                             errors='replace')
        counts = read_samples(p.stdout)
        p.wait()

    total = sum(counts.values())
    tier_samples = collections.Counter()
    per_object = collections.defaultdict(
        lambda: collections.defaultdict(collections.Counter))
    # Ahead-of-time objects: path -> {file offset: samples}, and for each
    # path its code ranges (None: not an x86-64 ELF file on disk).
    aot_offsets = collections.defaultdict(collections.Counter)
    aot_ranges = {}
    for (dso, sym, off, dsoff), n in counts.items():
        if os.path.basename(dso).startswith('jitted-'):
            tier_samples[tier_of(sym)] += n
            path = dso if os.path.isabs(dso) else os.path.join(args.dir, dso)
            per_object[path][sym][off] += n
            continue
        if dsoff is not None and os.path.isabs(dso):
            if dso not in aot_ranges:
                aot_ranges[dso] = elf_code_ranges(dso)
            if aot_ranges[dso] is not None:
                aot_offsets[dso][dsoff] += n
                continue
        tier_samples[NOT_SCANNED] += n
    hot = sorted(p for p, syms in per_object.items()
                 if sum(sum(c.values()) for c in syms.values()) >=
                 args.min_samples and os.path.exists(p))
    # An object under --min-samples is not scanned, JIT or not.
    aot_tier = {}           # path -> tier name
    for path in sorted(aot_offsets):
        n = sum(aot_offsets[path].values())
        if n < args.min_samples:
            tier_samples[NOT_SCANNED] += n
            continue
        name = os.path.basename(path)
        if name in tier_samples or name in aot_tier.values():
            name = path     # two objects with one basename
        aot_tier[path] = name
        tier_samples[name] += n

    dis = disassemble(hot)
    weights = {}            # (path, addr) -> weight
    insn_symbol = {}        # (path, addr) -> symbol
    tier_weight = collections.Counter()
    for path in hot:
        for sym, (start, insns) in dis.get(path, {}).items():
            weigh(insns, start, per_object[path].get(sym, {}))
            tier = tier_of(sym)
            for i in insns:
                weights[(path, i.addr)] = i.weight
                insn_symbol[(path, i.addr)] = sym
                tier_weight[tier] += i.weight

    # The same weighting for the ahead-of-time objects, by address. A sample
    # perf placed outside the file's code, or between instructions, joins
    # nothing and is left out of the tier's weight.
    for path, tier in aot_tier.items():
        by_addr = collections.Counter()
        for off, n in aot_offsets[path].items():
            addr = offset_to_address(aot_ranges[path], off)
            if addr is not None:
                by_addr[addr] += n
        for insns in disassemble_sampled(path, by_addr):
            weigh(insns, 0, {i.addr: by_addr[i.addr] for i in insns
                             if i.addr in by_addr})
            for i in insns:
                weights[(path, i.addr)] = i.weight
                tier_weight[tier] += i.weight

    static = collections.defaultdict(collections.Counter)
    executed = collections.defaultdict(collections.Counter)
    sites = collections.defaultdict(list)
    lint_args = shlex.split(args.x86lint_args)
    scan = hot + sorted(aot_tier)
    for k in range(0, len(scan), 300):
        r = subprocess.run([args.x86lint] + lint_args + ['--json'] +
                           scan[k:k + 300], capture_output=True, text=True,
                           errors='replace')
        for doc in json_documents(r.stdout):
            path = doc.get('file')
            for f in doc.get('findings', []):
                sym = insn_symbol.get((path, f['vaddr']), f.get('function', ''))
                tier = aot_tier.get(path) or tier_of(sym)
                w = weights.get((path, f['vaddr']), 0.0)
                static[tier][f['check']] += 1
                executed[tier][f['check']] += w
                if w > 0:
                    sites[(tier, f['check'])].append(
                        (w, sym, f.get('function_offset', 0), f.get('text', '')))

    report = {'samples': total, 'tiers': {}}
    tiers = sorted(set(tier_samples) | set(static),
                   key=lambda t: (-tier_samples[t], t))
    for tier in tiers:
        n = tier_samples[tier]
        entry = {'samples': n, 'share': n / total if total else 0.0,
                 'checks': {}}
        tw = tier_weight.get(tier, 0.0)
        for check in sorted(set(static[tier]) | set(executed[tier]),
                            key=lambda c: (-executed[tier][c], c)):
            top = sorted(sites[(tier, check)], reverse=True)[:args.top]
            entry['checks'][check] = {
                'static': static[tier][check],
                'executed_share': executed[tier][check] / tw if tw else 0.0,
                'sites': [{'weight': w, 'function': s, 'offset': o,
                           'text': t} for w, s, o, t in top]}
        report['tiers'][tier] = entry
    return report


def print_report(report, out=sys.stdout):
    print('%d samples' % report['samples'], file=out)
    for tier, entry in report['tiers'].items():
        print('\n%s: %.1f%% of samples (%d)' % (tier, 100 * entry['share'],
                                               entry['samples']), file=out)
        if not entry['checks']:
            continue
        print('  %9s %7s  %s' % ('executed', 'static', 'check'), file=out)
        for check, c in entry['checks'].items():
            print('  %8.3f%% %7d  %s' % (100 * c['executed_share'],
                                         c['static'], check), file=out)
            for s in c['sites']:
                print('  %18s %.1f  %s+0x%x: %s' % ('', s['weight'],
                      s['function'][:70], s['offset'], s['text']), file=out)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__.split('\n\n')[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dir', help='perf inject --jit output directory, or '
                    'the directory holding an ordinary profile')
    src = ap.add_mutually_exclusive_group()
    src.add_argument('--data', default='inj.data',
                     help='profile inside DIR (default inj.data)')
    src.add_argument('--script', help='perf script -F '
                     'ip,sym,symoff,dso,dsoff output to read instead of '
                     'running perf')
    ap.add_argument('--x86lint', default=DEFAULT_X86LINT)
    ap.add_argument('--x86lint-args', default='-a all',
                    help="x86lint options (default '-a all'; add -m v8 for "
                    "V8's register conventions)")
    ap.add_argument('--min-samples', type=int, default=20,
                    help='skip objects with fewer samples (default 20)')
    ap.add_argument('--top', type=int, default=3,
                    help='hottest sites to list per check (default 3)')
    ap.add_argument('--json', metavar='FILE',
                    help='also write the report as JSON')
    args = ap.parse_args()
    report = run(args)
    print_report(report)
    if args.json:
        with open(args.json, 'w') as fh:
            json.dump(report, fh, indent=1)


if __name__ == '__main__':
    main()
