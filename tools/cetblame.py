#!/usr/bin/env python3
"""Name the inputs that cost a linked binary its CET markers.

The linker sets GNU_PROPERTY_X86_FEATURE_1_IBT (or _SHSTK) on its output
only when every input object carries it, so a binary whose code is mostly
ENDBR64-padded can still lose the marker to one object. `x86lint -e` says
when that has happened ("annotation-lost"); the binary alone cannot say
which object did it, because the per-object notes are merged away at link.

The debug info still has the compilation units, and three things about each:
the address ranges it contributed, the producer string -- for GCC, the
command line, since -grecord-gcc-switches is the default -- and its
language. This tool splits the binary's functions by unit, reads each GCC
unit's -fcf-protection setting from its producer, counts the functions that
open with ENDBR64, and reports the units that can explain a missing marker:

  no -fcf-protection   a compiler unit whose recorded flags do not enable it
  assembly             a GNU as, NASM or clang -c foo.S unit; its marker is
                       whatever the source declares with .note.gnu.property,
                       so the unit is named when its functions carry no
                       ENDBR64 (or it has none)
  Go                   cmd/compile emits neither ENDBR64 nor the marker
  no ENDBR64           a unit with no recorded flags (clang without
                       -grecord-command-line, rustc) none of whose functions
                       open with ENDBR64

and the functions no unit covers, which come from objects built without -g:
an assembly file or a prebuilt archive. A unit compiled with -fcf-protection
is not named whatever its ENDBR64 count, since GCC leaves static functions
whose address is never taken unpadded. When nothing is named, the padded
assembly units are listed instead: one of them lacking the property note is
what is left, and the note itself does not survive the link to be read.

Debug info is read with readelf, which follows a dwz .gnu_debugaltlink and
decompresses sections. With no DEBUGINFO argument the binary's own debug
info is used when it has any, and otherwise debuginfod-find fetches it by
build ID (DEBUGINFOD_URLS must name a server). Fedora's server had every
Fedora package tried; Ubuntu's lacked 9 of 15 26.10 binaries, whose
-dbgsym packages from ddebs.ubuntu.com have the same files under
/usr/lib/debug/.build-id.

What it cannot see: an input with no code and no debug info (an objcopy'd
data blob, a .S file of tables assembled without -g) clears the marker just
as well, and leaves nothing to find here. The linker's own
-z cet-report=warning names every such input, given the build.

Usage: cetblame.py [-v] BINARY [DEBUGINFO]
"""
import argparse
import bisect
import collections
import re
import struct
import subprocess
import sys

ENDBR64 = b'\xf3\x0f\x1e\xfa'
DW_LANG_GO = 0x16
DW_LANG_MIPS_ASSEMBLER = 0x8001
PT_LOAD = 1
PF_X = 1


def readelf(*args):
    r = subprocess.run(['readelf', '-W'] + list(args), capture_output=True,
                       text=True, errors='replace')
    if r.returncode != 0 and not r.stdout:
        sys.exit('readelf %s: %s' % (' '.join(args), r.stderr.strip()))
    return r.stdout


def markers(path):
    """The x86 feature bits the binary declares, as a set of names."""
    m = re.search(r'x86 feature: (.*)', readelf('-n', path))
    return set(x.strip() for x in m.group(1).split(',')) if m else set()


def has_debug_info(path):
    return re.search(r'\s\.debug_info\s', readelf('-S', path)) is not None


def fetch_debuginfo(path):
    r = subprocess.run(['debuginfod-find', 'debuginfo', path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit('%s: no debug info, and debuginfod-find found none: %s'
                 % (path, r.stderr.strip() or 'no server configured'))
    return r.stdout.strip()


def load_segments(path):
    """Executable PT_LOAD segments of the binary as (vaddr, bytes)."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] != b'\x7fELF' or data[4] != 2:
        sys.exit('%s: not a 64-bit ELF file' % path)
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    segs = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
            '<IIQQQQ', data, phoff + i * phentsize)
        if p_type == PT_LOAD and p_flags & PF_X:
            segs.append((p_vaddr, data[p_offset:p_offset + p_filesz]))
    return segs


def starts_with_endbr(segs, addr):
    for vaddr, b in segs:
        if vaddr <= addr < vaddr + len(b):
            o = addr - vaddr
            return b[o:o + 4] == ENDBR64
    return None


def functions(debug, binary):
    """Code symbols by address: the debug file's .symtab, which the stripped
    binary lost, or the binary's own tables. FUNC first, then NOTYPE: NASM
    and plain GNU as label a function NOTYPE unless told otherwise (libvpx's
    are all NOTYPE), and only the symbol's entry is read, so a label in a
    data section drops out when its address is not executable."""
    funcs = {}
    for path in (debug, binary):
        for kind in ('FUNC', 'NOTYPE'):
            for line in readelf('-s', path).splitlines():
                f = line.split()
                # Num: Value Size Type Bind Vis Ndx Name
                if len(f) < 8 or f[3] != kind or f[6] in ('UND', 'ABS'):
                    continue
                name = f[7].split('@')[0]
                if name.startswith('.L') or name.startswith('$'):
                    continue
                # A dotted NOTYPE name is a label, not a function: NASM's
                # local labels (dav1d's `..` and `func.scalar`) and the
                # per-file markers annobin leaves (`crc32c.c.a81ac46c`).
                if kind == 'NOTYPE' and '.' in name[1:]:
                    continue
                addr = int(f[1], 16)
                if addr and addr not in funcs:
                    funcs[addr] = name
        if funcs:
            break
    return funcs


# crtbegin.o's static helpers: no ENDBR64 (nothing takes their address),
# and in every binary, so they are left out of the uncovered list.
CRTSTUFF = {'deregister_tm_clones', 'register_tm_clones',
            '__do_global_dtors_aux', 'frame_dummy'}

# GCC's clones of a function -- the split-off cold part, partial inlining,
# IPA-SRA -- are entered only by direct branches and never padded, so they
# say nothing about how their object was built (perf's 1,132 `.cold` parts).
CLONE = re.compile(r'\.(cold|part|isra|constprop|lto_priv|localalias)(\.|$)')


def mangled_language(name):
    if name.startswith('_R') or re.search(r'17h[0-9a-f]{16}E$', name):
        return 'Rust'
    return None


def strip_forms(v):
    """readelf prefixes a value with its form and string-section offset."""
    return re.sub(r'^(\([^()]*\)\s*(\(offset: [^)]*\)\s*)?:?\s*)+', '',
                  v).strip()


def compile_units(debug):
    """Top-level DW_TAG_compile_unit DIEs, keyed by unit header offset."""
    units = {}
    cur = None
    seen_section = False
    for line in readelf('--debug-dump=info', '--dwarf-depth=1',
                        debug).splitlines():
        if line.startswith('Contents of the .debug_info section'):
            if seen_section:
                break           # the dwz alt file readelf goes on to dump
            seen_section = True
            continue
        m = re.match(r'\s+Compilation Unit @ offset (0x[0-9a-f]+|\d+):', line)
        if m:
            cur = {'off': int(m.group(1), 0), 'tag': None}
            continue
        if cur is None:
            continue
        m = re.match(r'\s+Version:\s+(\d+)', line)
        if m:
            cur['version'] = int(m.group(1))
            continue
        m = re.match(r'\s*<0><[0-9a-f]+>: Abbrev Number: \d+ \((\w+)\)', line)
        if m:
            cur['tag'] = m.group(1)
            if cur['tag'] == 'DW_TAG_compile_unit':
                units[cur['off']] = cur
            continue
        m = re.match(r'\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s?(.*)', line)
        if m and cur['tag'] == 'DW_TAG_compile_unit':
            cur.setdefault(m.group(1), m.group(2))
            continue
        if re.match(r'\s*<1>', line):
            cur = None
    return units


def aranges(debug):
    """.debug_aranges: unit header offset -> [(lo, hi)]."""
    out = collections.defaultdict(list)
    cu = None
    for line in readelf('--debug-dump=aranges', debug).splitlines():
        m = re.match(r'\s+Offset into \.debug_info:\s+(0x[0-9a-f]+)', line)
        if m:
            cu = int(m.group(1), 16)
            continue
        m = re.match(r'\s+([0-9a-f]{8,16})\s+([0-9a-f]{8,16})\s*$', line)
        if m and cu is not None:
            lo, n = int(m.group(1), 16), int(m.group(2), 16)
            if n:
                out[cu].append((lo, lo + n))
    return out


def range_lists(debug):
    """.debug_rnglists or .debug_ranges: list offset -> [(lo, hi)], with
    readelf's base-address resolution already applied."""
    out = {}
    cur = None
    for line in readelf('--debug-dump=Ranges', debug).splitlines():
        m = re.match(r'\s+([0-9a-f]{8})\s+(.*)', line)
        if not m:
            continue
        off, rest = int(m.group(1), 16), m.group(2)
        if cur is None:
            cur = out.setdefault(off, [])
        if '<End of list>' in rest:
            cur = None
            continue
        r = re.match(r'([0-9a-f]+)\s+([0-9a-f]+)', rest)
        if r and '(base address)' not in rest:
            lo, hi = int(r.group(1), 16), int(r.group(2), 16)
            if hi > lo:
                cur.append((lo, hi))
    return out


def unit_ranges(u, ar, rl):
    if u['off'] in ar:
        return ar[u['off']]
    if 'DW_AT_ranges' in u:
        v = strip_forms(u['DW_AT_ranges'])
        m = re.match(r'(0x[0-9a-f]+|\d+)', v)
        if m and int(m.group(1), 0) in rl:
            return rl[int(m.group(1), 0)]
        return None
    if 'DW_AT_low_pc' in u and 'DW_AT_high_pc' in u:
        lo = int(strip_forms(u['DW_AT_low_pc']).split()[0], 0)
        raw = u['DW_AT_high_pc']
        hi = int(strip_forms(raw).split()[0], 0)
        # DWARF 4 made high_pc a length in any constant form. Decide by the
        # form readelf names, not the value: GCC's LTO partitions give a
        # (data8) length larger than their low_pc, which read as an address
        # ends the unit early and drops its functions into "no compile unit".
        if re.match(r'\((data\d+|udata|sdata|implicit_const)\)', raw):
            hi += lo
        elif not raw.startswith('(') and u.get('version', 2) >= 4 \
                and hi < lo:
            hi += lo            # a readelf that names no forms
        return [(lo, hi)] if hi > lo else []
    return []


def cf_protection(producer):
    """The -fcf-protection setting a GCC producer string records, or None
    when the producer records no command line at all."""
    if not re.search(r'\s-[A-Za-z]', producer):
        return None
    v = 'none'
    for m in re.finditer(r'\s-fcf-protection(?:=(\w+))?', producer):
        v = m.group(1) or 'full'
    return v


def language(u):
    v = strip_forms(u.get('DW_AT_language', ''))
    m = re.match(r'(0x[0-9a-f]+|\d+)', v)
    return int(m.group(1), 0) if m else None


def compiler(producer):
    """The producer without its flags, for display."""
    p = re.split(r'\s-[A-Za-z]', producer, maxsplit=1)[0]
    return p.split(';')[0].strip()   # Go appends '; regabi' and the like


def is_assembly(u):
    return (strip_forms(u.get('DW_AT_producer', '')).startswith('GNU AS')
            or language(u) == DW_LANG_MIPS_ASSEMBLER)


def classify(u, want, n_funcs, n_endbr):
    """Why a unit can explain a missing marker, or None if it cannot.
    `want` is the feature lost: 'IBT' or 'SHSTK'."""
    prod = strip_forms(u.get('DW_AT_producer', ''))
    lang = language(u)
    if is_assembly(u):
        if n_funcs == 0:
            return 'assembly, no functions'
        if want == 'IBT' and n_endbr == 0:
            return 'assembly, no ENDBR64'
        if want == 'SHSTK':
            return 'assembly'
        return None
    if lang == DW_LANG_GO or prod.startswith('Go cmd/compile'):
        return 'Go'
    cf = cf_protection(prod)
    if cf is not None:
        ok = ('full', 'branch') if want == 'IBT' else ('full', 'return')
        if cf not in ok:
            return 'no -fcf-protection' if cf == 'none' \
                else '-fcf-protection=%s' % cf
        return None
    if n_funcs and n_endbr == 0:
        return 'no ENDBR64'
    return None


def main():
    ap = argparse.ArgumentParser(
        description='Name the compilation units that cost a binary its '
                    'IBT or SHSTK marker.')
    ap.add_argument('-v', action='store_true',
                    help='list every unit, not only the suspects')
    ap.add_argument('binary')
    ap.add_argument('debuginfo', nargs='?')
    a = ap.parse_args()

    debug = a.debuginfo
    if debug is None:
        debug = a.binary if has_debug_info(a.binary) \
            else fetch_debuginfo(a.binary)

    have = markers(a.binary)
    lost = [x for x in ('IBT', 'SHSTK') if x not in have]
    print('%s: declares %s' % (a.binary, ', '.join(sorted(have)) or 'no x86 '
                               'feature'))
    print('debug info: %s' % debug)
    if not lost:
        print('no marker is missing; units listed under -v only')

    segs = load_segments(a.binary)
    funcs = functions(debug, a.binary)
    units = compile_units(debug)
    ar, rl = aranges(debug), range_lists(debug)

    # Each function goes to the unit whose range holds its entry.
    spans = []
    unranged = []
    for u in units.values():
        r = unit_ranges(u, ar, rl)
        if r is None:
            unranged.append(u)
            continue
        for lo, hi in r:
            spans.append((lo, hi, u['off']))
    spans.sort()
    starts = [s[0] for s in spans]
    per = collections.defaultdict(lambda: [0, 0, []])
    loose = [0, 0, []]
    for addr in sorted(funcs):
        e = starts_with_endbr(segs, addr)
        if e is None:
            continue                    # not in executable code
        i = bisect.bisect_right(starts, addr) - 1
        slot = loose
        if i >= 0 and spans[i][0] <= addr < spans[i][1]:
            slot = per[spans[i][2]]
        slot[0] += 1
        slot[1] += e
        if not e:
            slot[2].append(funcs[addr])

    want = lost[0] if lost else 'IBT'
    rows = []
    padded_asm = []
    for off, u in sorted(units.items()):
        n, e, _ = per.get(off, (0, 0, []))
        why = classify(u, want, n, e)
        if why is None and is_assembly(u):
            padded_asm.append(strip_forms(u.get('DW_AT_name', '?')))
        if why is None and not a.v:
            continue
        prod = strip_forms(u.get('DW_AT_producer', ''))
        name = strip_forms(u.get('DW_AT_name', '?'))
        cf = None if why == 'Go' else cf_protection(prod)
        rows.append((why or '', name, n, e, compiler(prod), cf))

    print('%d compile units, %d functions in executable code'
          % (len(units), sum(v[0] for v in per.values()) + loose[0]))
    if not units:
        print('the debug info has no compile units (built without -g, or '
              'only .symtab kept): only symbol names are left')
    if unranged:
        print('%d units whose ranges readelf did not resolve: their '
              'functions count as uncovered' % len(unranged))
    print()
    if lost:
        print('Units that can explain the missing %s marker:' % want)
    else:
        print('Units:')
    if not rows:
        print('  none' + ('; the functions no unit covers are what is left'
                          if lost else ''))
        # Assembly that pads its entries usually declares the marker too,
        # but the declaration is a .note.gnu.property the link merged away:
        # with nothing else named, one of these lacking it is what is left.
        if lost and padded_asm:
            print('  assembly with ENDBR64, whose property note the link '
                  'merged away: %d unit%s' % (len(padded_asm),
                                             '' if len(padded_asm) == 1
                                             else 's'))
            for x in padded_asm[:None if a.v else 12]:
                print('    %s' % x)
            if not a.v and len(padded_asm) > 12:
                print('    ... %d more' % (len(padded_asm) - 12))
    groups = collections.defaultdict(list)
    for r in rows:
        groups[(r[0], r[4], r[5])].append(r)
    for (why, comp, cf), rs in sorted(groups.items(),
                                      key=lambda kv: (-len(kv[1]), kv[0])):
        n = sum(r[2] for r in rs)
        e = sum(r[3] for r in rs)
        flag = '' if cf is None else ', -fcf-protection=%s' % cf
        print('  %s: %d unit%s, %s%s, %d functions (%d ENDBR64)'
              % (why or 'ok', len(rs), '' if len(rs) == 1 else 's',
                 comp or 'no producer', flag, n, e))
        for r in sorted(rs, key=lambda r: r[1])[:None if a.v else 12]:
            print('    %s (%d functions, %d ENDBR64)' % (r[1], r[2], r[3]))
        if not a.v and len(rs) > 12:
            print('    ... %d more' % (len(rs) - 12))
    print()
    bare = [x for x in loose[2] if x not in CRTSTUFF and not CLONE.search(x)]
    print('No compile unit: %d functions, %d with ENDBR64'
          % (loose[0], loose[1]))
    if bare:
        print('  without ENDBR64, from objects built without -g or by a '
              'toolchain that wrote no unit:')
        by_lang = collections.defaultdict(list)
        for x in bare:
            by_lang[mangled_language(x)].append(x)
        for lang, names in sorted(by_lang.items(),
                                  key=lambda kv: (-len(kv[1]), str(kv[0]))):
            print('  %s: %d' % (lang or 'C or assembly (unmangled)',
                                len(names)))
            for x in names[:None if a.v else 8]:
                print('    %s' % x)
            if not a.v and len(names) > 8:
                print('    ... %d more' % (len(names) - 8))
    return 0


if __name__ == '__main__':
    sys.exit(main())
