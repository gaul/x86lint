#!/usr/bin/env python3
"""Count a binary's compilation units by the hardening flags they were built
with.

x86lint -p measures what a binary's code does: the share of functions with a
frame pointer or a stack canary, the share of fortifiable calls that reach
the checked variant. When a share falls short of what the distribution's
flags promise, the code alone cannot say whether a flag was missing or the
compiler had no use for it; GCC gives a function that needs no frame none,
even with -fno-omit-frame-pointer. The debug info can: GCC records each
unit's command line in DW_AT_producer (-grecord-gcc-switches is the
default). This tool groups the units by compiler and by the last setting of
each flag below, which is the one that took effect:

  ssp      -fstack-protector[-strong|-all|-explicit], -fno-stack-protector
  fp       -f[no-]omit-frame-pointer
  leaf     -m[no-]omit-leaf-frame-pointer
  clash    -f[no-]stack-clash-protection
  O        the optimization level
  cf       -fcf-protection[=...]
  fortify  -D_FORTIFY_SOURCE[=N], -U_FORTIFY_SOURCE

A dash means the recorded command line does not mention the flag, so
upstream GCC's default applies, under which none of these protections is
on. A distribution's GCC that enables one through its specs records the
injected option like any other: Ubuntu's shows -fstack-protector-strong,
-fstack-clash-protection, -fcf-protection and, from -O1 up,
-D_FORTIFY_SOURCE=3 on units whose command line said nothing. Fedora's GCC
injects none; its hardening is redhat-rpm-config's flags, recorded as the
build passed them.

Of the -D and -U options GCC records only those naming _FORTIFY_SOURCE,
which is enough. An LTO unit (GNU GIMPLE) records the code-generation flags
but no preprocessor options at all, since its source was preprocessed when
the C units it came from were compiled, so its fortify reads ? rather than
a dash; annobin's notes say no more (FL:-2 for "lto"). Units whose producer
records no command line at all -- assembly, clang without
-grecord-command-line, rustc, Go -- are grouped by producer alone.

Debug info is found as tools/cetblame.py finds it: the binary's own, the
DEBUGINFO argument, or debuginfod-find by build ID.
"""
import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cetblame  # noqa: E402

FLAGS = (
    ('ssp', r'-fno-stack-protector|-fstack-protector(?:-strong|-all|-explicit)?'),
    ('fp', r'-fno-omit-frame-pointer|-fomit-frame-pointer'),
    ('leaf', r'-mno-omit-leaf-frame-pointer|-momit-leaf-frame-pointer'),
    ('clash', r'-f(?:no-)?stack-clash-protection'),
    ('O', r'-O[0-3sgz]?|-Ofast'),
    ('cf', r'-fcf-protection(?:=\w+)?'),
    # GCC records a command-line -D with a space before the macro name and
    # a -Wp,-D without one; the last -D or -U is the one the preprocessor
    # was left with.
    ('fortify', r'-[DU] ?_FORTIFY_SOURCE(?:=\w*)?'),
)


def last(producer, pattern):
    """The last option in the producer matching pattern, or None."""
    v = None
    for m in re.finditer(r'\s(%s)(?=\s|$)' % pattern, producer):
        v = m.group(1)
    return v


def switches(producer):
    """The flag settings a producer records, or None when it records no
    command line. An LTO unit's fortify is '?': it records no preprocessor
    options."""
    if not re.search(r'\s-[A-Za-z]', producer):
        return None
    lto = producer.startswith('GNU GIMPLE')
    sw = []
    for k, p in FLAGS:
        v = last(producer, p)
        if k == 'fortify':
            v = '?' if lto else v and v.replace(' ', '')
        sw.append((k, v))
    return tuple(sw)


def main():
    ap = argparse.ArgumentParser(
        description='Count compilation units by the hardening flags their '
                    'producer strings record.')
    ap.add_argument('-n', type=int, default=4, metavar='N',
                    help='unit names shown per group (default 4; 0 for all)')
    ap.add_argument('binary')
    ap.add_argument('debuginfo', nargs='?')
    a = ap.parse_args()

    debug = a.debuginfo
    if debug is None:
        debug = a.binary if cetblame.has_debug_info(a.binary) \
            else cetblame.fetch_debuginfo(a.binary)
    units = cetblame.compile_units(debug)

    groups = collections.defaultdict(list)
    for u in units.values():
        prod = cetblame.strip_forms(u.get('DW_AT_producer', ''))
        name = cetblame.strip_forms(u.get('DW_AT_name', '?'))
        comp = cetblame.compiler(prod) or 'no producer'
        groups[(comp, switches(prod))].append(name)

    print('%s: %d compile units' % (a.binary, len(units)))
    print('debug info: %s' % debug)
    if not units:
        print('the debug info has no compile units')
    for (comp, sw), names in sorted(groups.items(),
                                    key=lambda kv: (-len(kv[1]), kv[0][0])):
        if sw is None:
            s = 'no command line recorded'
        else:
            s = ' '.join('%s=%s' % (k, v or '-') for k, v in sw)
        print('%6d  %s: %s' % (len(names), comp, s))
        shown = names if a.n == 0 else names[:a.n]
        more = len(names) - len(shown)
        print('        %s%s' % (', '.join(n.rsplit('/', 1)[-1] for n in shown),
                                ', +%d more' % more if more else ''))


if __name__ == '__main__':
    main()
