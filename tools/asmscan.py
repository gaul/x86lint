#!/usr/bin/env python3
"""Attribute x86lint findings to inline assembly, using tools/asmcc's marks.

    tools/asmscan.py [--x86lint PATH] [--prefix SRCDIR/] [-X ARG]... DIR_OR_OBJ...

Every OBJ.o with an OBJ.o.asmmap beside it is scanned with x86lint --json.
A finding whose instruction starts inside a __x86lint_asm_N_J ..
__x86lint_asmend_N_J range of the same section is an inline-asm finding,
attributed to the asm statement's FILE:LINE from the map.

Prints, per check, the findings in asm and outside it, then each asm
statement with a finding: how many expansions of that statement the corpus
holds (regions with at least one instruction in a scanned function), and in
how many each check fired. A template fix is only sound for the statement
when it is sound in every expansion, so a statement whose check fired in
fewer than all of its expansions needs reading before a patch.

--json-out FILE writes every inline-asm finding with its attribution.
"""

import argparse
import collections
import json
import os
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


def elf_marks(path):
    """The marks, {(shndx, section, N, J): [start, end]}, and the sized
    functions, {shndx: [(start, end)]}, from the object's .symtab."""
    with open(path, 'rb') as f:
        d = f.read()
    if d[:4] != b'\x7fELF' or d[4] != 2:
        return {}, {}
    shoff, = struct.unpack_from('<Q', d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
    sh = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize)
          for i in range(shnum)]

    def cstr(off):
        return d[off:d.index(b'\0', off)].decode('utf-8', 'replace')
    shstr = sh[shstrndx][4]
    names = [cstr(shstr + s[0]) for s in sh]
    marks = {}
    funcs = collections.defaultdict(list)
    for s in sh:
        if s[1] != 2:   # SHT_SYMTAB
            continue
        strtab = sh[s[6]][4]
        for k in range(s[5] // 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from('<IBBHQQ', d, s[4] + k * 24)
            if st_name == 0 or st_shndx == 0 or st_shndx >= 0xff00:
                continue
            if st_info & 0xf == 2 and st_size:     # sized STT_FUNC
                funcs[st_shndx].append((st_value, st_value + st_size))
            nm = cstr(strtab + st_name)
            if nm.startswith('__x86lint_asm_'):
                side = 0
                rest = nm[len('__x86lint_asm_'):]
            elif nm.startswith('__x86lint_asmend_'):
                side = 1
                rest = nm[len('__x86lint_asmend_'):]
            else:
                continue
            n, j = rest.split('_')
            key = (st_shndx, names[st_shndx], int(n), int(j))
            marks.setdefault(key, [None, None])[side] = st_value
    return marks, funcs


def scan(obj, x86lint, extra):
    with open(obj + '.asmmap') as f:
        where = {}
        for line in f:
            n, rest = line.rstrip('\n').split(' ', 1)
            file, lno = rest.rsplit(' ', 1)
            where[int(n)] = (file, int(lno))
    if not where:
        return obj, where, ({}, {}), None
    marks = elf_marks(obj)
    p = subprocess.run([x86lint, '--json'] + extra + [obj],
                       capture_output=True,
                       text=True)
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        return obj, where, marks, {'error': p.stderr.strip()[:200]}
    return obj, where, marks, doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('paths', nargs='+')
    ap.add_argument('--x86lint', default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', 'x86lint'))
    ap.add_argument('--prefix', default='',
                    help='strip this from source paths')
    ap.add_argument('--json-out')
    ap.add_argument('-X', dest='extra', action='append', default=[],
                    help='pass this argument to x86lint (repeatable)')
    ap.add_argument('-j', type=int, default=os.cpu_count())
    args = ap.parse_args()

    objs = []
    for p in args.paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in files:
                    if fn.endswith('.o.asmmap'):
                        objs.append(os.path.join(root, fn[:-len('.asmmap')]))
        else:
            objs.append(p)
    objs.sort()

    in_asm = collections.Counter()      # check -> findings in asm
    outside = collections.Counter()     # check -> findings elsewhere
    expansions = collections.Counter()  # (file, line) -> scanned regions
    fired = collections.defaultdict(collections.Counter)  # site -> check -> n
    samples = {}                        # (site, check) -> (obj, finding)
    out = []
    nregions = nranges = nempty = nerr = 0
    noscan = 0

    with ThreadPoolExecutor(args.j) as ex:
        for obj, where, (marks, funcs), doc in ex.map(
                lambda o: scan(o, args.x86lint, args.extra), objs):
            if doc is None:
                continue
            if 'error' in doc:
                nerr += 1
                print(f'{obj}: {doc["error"]}', file=sys.stderr)
                continue
            nregions += len(where)
            # Ranges per section name. Names repeat across sections only in
            # COMDAT groups, which the kernel doesn't use; key by name since
            # the JSON reports the name.
            ranges = collections.defaultdict(list)
            seen = set()
            for (shndx, sec, n, j), (a, b) in marks.items():
                if a is None or b is None:
                    continue
                nranges += 1
                if a == b:
                    nempty += 1
                    continue
                ranges[sec].append((a, b, n))
                # x86lint scans the sized functions; an expansion counts
                # when one of its non-empty ranges lies inside one.
                if any(fa <= a and b <= fb for fa, fb in funcs.get(shndx, ())):
                    if n not in seen and n in where:
                        seen.add(n)
                        expansions[where[n]] += 1
                else:
                    noscan += 1
            for v in ranges.values():
                v.sort()
            findings = doc.get('findings', [])
            hit = set()
            for f in findings:
                sec = f.get('section', '')
                va = f['vaddr']
                site = None
                for a, b, n in ranges.get(sec, ()):
                    if a <= va < b:
                        site = where.get(n, ('?', 0))
                        break
                    if a > va:
                        break
                if site is None:
                    outside[f['check']] += 1
                    continue
                in_asm[f['check']] += 1
                key = (site, f['check'], n)
                if key not in hit:
                    hit.add(key)
                    fired[site][f['check']] += 1
                samples.setdefault((site, f['check']), (obj, f))
                if args.json_out:
                    out.append(dict(f, object=obj, file=site[0],
                                    line=site[1]))

    pre = args.prefix

    def name(site):
        f = site[0]
        return (f[len(pre):] if pre and f.startswith(pre) else f) + \
            f':{site[1]}'

    print(f'{len(objs)} objects, {nregions} asm regions, {nranges} ranges '
          f'({nempty} empty, {noscan} outside sized functions), '
          f'{nerr} scan errors')
    print(f'{len(expansions)} distinct asm statements with code\n')
    print(f'{"in asm":>8} {"outside":>8}  check')
    for c in sorted(set(in_asm) | set(outside),
                    key=lambda c: (-in_asm[c], -outside[c])):
        print(f'{in_asm[c]:8} {outside[c]:8}  {c}')
    print('\nasm statements with findings (regions fired / expansions):')
    rows = []
    for site, checks in fired.items():
        for c, n in checks.items():
            rows.append((n, site, c))
    rows.sort(key=lambda r: (-r[0], name(r[1]), r[2]))
    for n, site, c in rows:
        obj, f = samples[(site, c)]
        print(f'{n:6}/{expansions[site]:<6} {name(site)}  {c}  '
              f'[{f["text"]}]  e.g. {obj}')
    if args.json_out:
        with open(args.json_out, 'w') as fo:
            json.dump(out, fo, indent=1)


if __name__ == '__main__':
    main()
