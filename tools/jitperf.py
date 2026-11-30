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

The report gives, per tier (the code kind the JIT named the object for;
V8's JS:*, JS:+, JS:^, Builtin:, BytecodeHandler:, RegExp and wasm
suffixes are recognised, and any other name is grouped by the text before
its first colon), the tier's share of all samples and, per check, its
static count in the hot objects next to the share of the tier's executed
instructions its findings name, with the hottest sites. --script reads the
output of `perf script -F ip,sym,symoff,dso` from a file instead of running
perf, which is how the tests drive it.
"""

import argparse
import collections
import json
import os
import re
import shlex
import subprocess
import sys

DEFAULT_X86LINT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               os.pardir, 'x86lint')

# perf script -F ip,sym,symoff,dso: "  7f00a1b2 JS:*foo (x.js):3:1+0x1c (/d/jitted-1-2.so)"
SAMPLE_RE = re.compile(r'^\s*[0-9a-f]+\s+(.*)\s+\((.*)\)\s*$')
SYMOFF_RE = re.compile(r'^(.*)\+0x([0-9a-f]+)$')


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
    """Counter of (dso, symbol, offset) -> samples."""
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
        counts[(dso, sym, off)] += 1
    return counts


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
                              'ip,sym,symoff,dso'],
                             stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True,
                             errors='replace')
        counts = read_samples(p.stdout)
        p.wait()

    total = sum(counts.values())
    tier_samples = collections.Counter()
    per_object = collections.defaultdict(
        lambda: collections.defaultdict(collections.Counter))
    for (dso, sym, off), n in counts.items():
        if os.path.basename(dso).startswith('jitted-'):
            tier_samples[tier_of(sym)] += n
            path = dso if os.path.isabs(dso) else os.path.join(args.dir, dso)
            per_object[path][sym][off] += n
        else:
            tier_samples['(not JIT code)'] += n
    hot = sorted(p for p, syms in per_object.items()
                 if sum(sum(c.values()) for c in syms.values()) >=
                 args.min_samples and os.path.exists(p))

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

    static = collections.defaultdict(collections.Counter)
    executed = collections.defaultdict(collections.Counter)
    sites = collections.defaultdict(list)
    lint_args = shlex.split(args.x86lint_args)
    for k in range(0, len(hot), 300):
        r = subprocess.run([args.x86lint] + lint_args + ['--json'] +
                           hot[k:k + 300], capture_output=True, text=True,
                           errors='replace')
        for doc in json_documents(r.stdout):
            path = doc.get('file')
            for f in doc.get('findings', []):
                sym = insn_symbol.get((path, f['vaddr']), f.get('function', ''))
                tier = tier_of(sym)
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
    ap.add_argument('dir', help='perf inject --jit output directory')
    src = ap.add_mutually_exclusive_group()
    src.add_argument('--data', default='inj.data',
                     help='injected profile inside DIR (default inj.data)')
    src.add_argument('--script', help='perf script -F ip,sym,symoff,dso '
                     'output to read instead of running perf')
    ap.add_argument('--x86lint', default=DEFAULT_X86LINT)
    ap.add_argument('--x86lint-args', default='-a all',
                    help="x86lint options (default '-a all'; add -m v8 for "
                    "V8's register conventions)")
    ap.add_argument('--min-samples', type=int, default=20,
                    help='skip code objects with fewer samples (default 20)')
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
