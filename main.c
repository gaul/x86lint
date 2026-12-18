/*
 * Copyright 2018 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <elf.h>
#include <lzma.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "x86lint.h"

static bool read_at(FILE *f, long off, void *buf, size_t n)
{
    if (fseek(f, off, SEEK_SET) != 0) {
        return false;
    }
    return fread(buf, 1, n, f) == n;
}

// A defined function symbol's coverage, from the ELF symbol table.
struct func_sym {
    uint64_t value;     // st_value: a vaddr, or a section offset in ET_REL
    uint64_t size;      // st_size: 0 for an unsized assembly label
    uint16_t shndx;     // st_shndx: the holding section, for ET_REL matching
    const char *name;   // into the table's strtab; NULL when unnamed
};

struct func_range {
    uint64_t start;
    uint64_t end;
};

static int func_range_cmp(const void *a, const void *b)
{
    const struct func_range *ra = a, *rb = b;
    if (ra->start != rb->start) {
        return ra->start < rb->start ? -1 : 1;
    }
    return 0;
}

// Order for the attribution table: start ascending, then end descending
// so the widest of co-located aliases sorts first (the later, contained
// ones drop), then name so alias choice is deterministic.
static int attr_range_cmp(const void *a, const void *b)
{
    const x86lint_func_range *ra = a, *rb = b;
    if (ra->start != rb->start) {
        return ra->start < rb->start ? -1 : 1;
    }
    if (ra->end != rb->end) {
        return ra->end > rb->end ? -1 : 1;
    }
    return strcmp(ra->name, rb->name);
}

// The sized, named, placed function symbols as sorted, disjoint ranges for
// attribution. Aliases collapse to one name (start ascending, end
// descending, then name, so the widest range wins and ties break
// deterministically); overlaps are clipped. An ET_REL symbol is placed by
// adding its section's address, and only where that address is non-zero:
// an ordinary object file leaves every section at 0, so its symbols would
// all pile up at the same addresses and attribute findings to whichever
// name sorted first, while a JIT-dump image (tools/*2elf.py) is relocatable
// yet carries the address the engine really compiled at in every section.
// NULL, with *count 0, when the table cannot be allocated.
static x86lint_func_range *place_functions(const struct func_sym *funcs,
                                           size_t nfuncs, bool rel,
                                           const uint64_t *sec_addr,
                                           uint64_t shnum, size_t *count)
{
    *count = 0;
    x86lint_func_range *attr = malloc(nfuncs * sizeof(*attr));
    if (attr == NULL) {
        return NULL;
    }
    size_t n = 0;
    for (size_t s = 0; s < nfuncs; ++s) {
        if (funcs[s].name == NULL || funcs[s].name[0] == '\0' ||
            funcs[s].size == 0) {
            continue;
        }
        uint64_t base = 0;
        if (rel) {
            if (sec_addr == NULL || funcs[s].shndx >= shnum ||
                sec_addr[funcs[s].shndx] == 0) {
                continue;
            }
            base = sec_addr[funcs[s].shndx];
        }
        if (funcs[s].value > UINT64_MAX - base ||
            funcs[s].size > UINT64_MAX - base - funcs[s].value) {
            continue;
        }
        attr[n].start = base + funcs[s].value;
        attr[n].end = attr[n].start + funcs[s].size;
        attr[n].name = funcs[s].name;
        ++n;
    }
    qsort(attr, n, sizeof(*attr), attr_range_cmp);
    size_t m = 0;
    for (size_t s = 0; s < n; ++s) {
        if (m > 0 && attr[s].start < attr[m - 1].end) {
            if (attr[s].end <= attr[m - 1].end) {
                continue;       // contained alias: drop
            }
            attr[s].start = attr[m - 1].end;    // clip the overlap
        }
        attr[m++] = attr[s];
    }
    *count = m;
    return attr;
}

static int stub_range_cmp(const void *a, const void *b)
{
    const x86lint_evidence_range *ra = a, *rb = b;
    return ra->start < rb->start ? -1 : ra->start > rb->start;
}

// Order for the section walk: an ET_REL symbol by holding section then
// offset, a linked image's by address. Sorted once, the symbols a section
// holds are one contiguous run that funcs_in_section finds by binary search,
// where each consumer used to pass over the whole table for every section --
// quadratic in the section count, which a JIT image (tools/*2elf.py, one
// section per code blob) takes into the tens of thousands.
static int func_sym_cmp_rel(const void *a, const void *b)
{
    const struct func_sym *fa = a, *fb = b;
    if (fa->shndx != fb->shndx) {
        return fa->shndx < fb->shndx ? -1 : 1;
    }
    if (fa->value != fb->value) {
        return fa->value < fb->value ? -1 : 1;
    }
    return 0;
}

static int func_sym_cmp_addr(const void *a, const void *b)
{
    const struct func_sym *fa = a, *fb = b;
    if (fa->value != fb->value) {
        return fa->value < fb->value ? -1 : 1;
    }
    return 0;
}

static void sort_func_syms(struct func_sym *syms, size_t n, bool by_shndx)
{
    qsort(syms, n, sizeof(*syms),
          by_shndx ? func_sym_cmp_rel : func_sym_cmp_addr);
}

// The run of a sorted table that section `shndx` holds: every symbol with
// that section index in an ET_REL object, every symbol whose address lies
// inside the section otherwise. Returns where the run starts and stores its
// length; an ET_REL symbol whose offset overruns its section is in the run
// and is the caller's to skip, as before.
static size_t funcs_in_section(const struct func_sym *syms, size_t n,
                               const Elf64_Shdr *shdr, uint64_t shndx,
                               bool by_shndx, size_t *count)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        bool below = by_shndx ? syms[mid].shndx < shndx
                              : syms[mid].value < shdr->sh_addr;
        if (below) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    size_t first = lo;
    hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        // Past `first` every address is at or above the section's, so the
        // subtraction cannot wrap.
        bool inside = by_shndx ? syms[mid].shndx == shndx
                               : syms[mid].value - shdr->sh_addr < shdr->sh_size;
        if (inside) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    *count = lo - first;
    return first;
}

// Which RELA sections target each section, from the header table read once.
// relocated_field_starts used to find them by walking every header from the
// file for every section it was asked about: on a 5,000-section JIT image
// that was 25 million seeks and 97% of the run (2026-09-27), quadratic in
// the section count, for a file that holds no relocations at all.
struct rela_index {
    uint32_t *head;     // per section: the first RELA section targeting it
    uint32_t *next;     // per RELA section: the next one targeting the same
};

#define RELA_NONE UINT32_MAX

static bool rela_index_build(struct rela_index *ix, const Elf64_Shdr *shdrs,
                             uint64_t shnum)
{
    ix->head = malloc(shnum * sizeof(*ix->head));
    ix->next = malloc(shnum * sizeof(*ix->next));
    if (ix->head == NULL || ix->next == NULL) {
        free(ix->head);
        free(ix->next);
        ix->head = ix->next = NULL;
        return false;
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        ix->head[i] = ix->next[i] = RELA_NONE;
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        if (shdrs[i].sh_type != SHT_RELA || shdrs[i].sh_info >= shnum) {
            continue;
        }
        ix->next[i] = ix->head[shdrs[i].sh_info];
        ix->head[shdrs[i].sh_info] = (uint32_t) i;
    }
    return true;
}

// Overwrite every byte of a section's copy that lies outside the symbol
// table's function ranges with 0x06, an opcode invalid in 64-bit mode: the
// scan's decode-and-resync loop then skips those bytes and tallies them as
// undecodable, surfacing the excluded volume in the summary's skipped count.
// Executable sections routinely interleave non-code that DECODES cleanly --
// GHC info tables, LLVM's constexpr tables, jump tables -- which that counter
// alone cannot flag; when the binary says where its functions are, scanning
// only there removes the pseudo-instruction findings at the source (a /bin
// audit found every degenerate-IMUL "finding" inside shellcheck's GHC info
// tables). A function symbol with size 0 -- an unsized assembly label --
// extends to the next function's start, or the section end: coverage errs
// toward keeping bytes, so code is excluded only where a sized symbol table
// positively places the functions. ET_REL objects locate symbols by section
// index and offset; executables and shared objects by virtual address.
// `funcs` is this section's run of the table, as funcs_in_section returns
// it; a section that holds no function symbol at all is masked whole, since
// the table positively placed every function elsewhere.
static void mask_non_function_bytes(uint8_t *buf, const Elf64_Shdr *shdr,
                                    uint64_t shndx, bool by_shndx,
                                    const struct func_sym *funcs, size_t nfuncs)
{
    if (nfuncs == 0) {
        memset(buf, 0x06, shdr->sh_size);
        return;
    }
    struct func_range *r = malloc(nfuncs * sizeof(*r));
    if (r == NULL) {
        return;     // keep the unmasked full sweep on allocation failure
    }
    size_t n = 0;
    for (size_t i = 0; i < nfuncs; ++i) {
        uint64_t start;
        if (by_shndx) {
            if (funcs[i].shndx != shndx || funcs[i].value >= shdr->sh_size) {
                continue;
            }
            start = funcs[i].value;
        } else {
            if (funcs[i].value < shdr->sh_addr ||
                funcs[i].value - shdr->sh_addr >= shdr->sh_size) {
                continue;
            }
            start = funcs[i].value - shdr->sh_addr;
        }
        r[n].start = start;
        r[n].end = funcs[i].size > shdr->sh_size - start
            ? shdr->sh_size : start + funcs[i].size;
        ++n;
    }
    qsort(r, n, sizeof(*r), func_range_cmp);
    for (size_t i = 0; i < n; ++i) {
        if (r[i].end == r[i].start) {
            // To the next function's start -- the next GREATER one, so that
            // a sized alias at the same address neither cuts the label to
            // nothing nor, depending on which of the two sorted first,
            // extends it to the section's end. The table's order no longer
            // reaches here, so the rule has to be order-independent.
            size_t k = i + 1;
            while (k < n && r[k].start == r[i].start) {
                ++k;
            }
            r[i].end = k < n ? r[k].start : shdr->sh_size;
        }
    }
    uint64_t pos = 0;
    for (size_t i = 0; i < n; ++i) {
        if (r[i].start > pos) {
            memset(buf + pos, 0x06, r[i].start - pos);
        }
        if (r[i].end > pos) {
            pos = r[i].end;
        }
    }
    if (pos < shdr->sh_size) {
        memset(buf + pos, 0x06, shdr->sh_size - pos);
    }
    free(r);
}

// ---- ENDBR64 (CET IBT) verification, -e ---------------------------------
//
// With indirect branch tracking enforced, an indirect JMP or CALL must land
// on an ENDBR64 or the CPU raises #CP. Which addresses an indirect branch
// can reach is not a property of the instruction stream -- nothing in the
// bytes distinguishes a landing site from fallthrough code -- but the ELF
// metadata of a linked binary evidences a checkable subset, collected below.
// The subset under-approximates (a function pointer materialized by a
// RIP-relative LEA leaves no relocation behind), so a target the metadata
// does evidence really is reachable indirectly and a missing landing pad
// there really faults; the converse check -- flagging a superfluous ENDBR64
// -- would be guessing, and is not attempted.

// Evidence sources, strongest first: when several name the same address (an
// exported function also referenced by a GOT relocation), dedup keeps the
// smallest kind. Every kind but the last proves the address is *branched*
// to -- the loader or startup code calls it, or a PLT/GOT slot resolves to
// it. An address relocation proves only that the address is *taken*: glibc
// bakes pointers to bracket labels (__syscall_cancel_arch_start) that are
// compared against interrupted PCs and never branched to, with landing pads
// deliberately omitted. The verify loop therefore counts ENDBR_ADDR
// evidence only when the target is a known function entry, and its
// last-place rank keeps it from shadowing a stronger claim to the same
// address.
enum endbr_kind {
    ENDBR_ENTRY,    // e_entry: the loader enters by indirect jump
    ENDBR_INIT,     // .init/.fini: DT_INIT/DT_FINI, called through a pointer
    ENDBR_ARRAY,    // .preinit_array/.init_array/.fini_array slot
    ENDBR_PLT,      // R_X86_64_JUMP_SLOT resolving to a local definition
    ENDBR_GOT,      // R_X86_64_GLOB_DAT resolving to a local definition
    ENDBR_IFUNC,    // R_X86_64_IRELATIVE: the loader calls the resolver
    ENDBR_EXPORT,   // defined dynsym function: reachable via any caller's PLT
    ENDBR_ADDR,     // absolute-address relocation into an executable section
};

static const char *const endbr_kind_name[] = {
    "entry point",
    ".init/.fini entry",
    "init/fini array entry",
    "PLT relocation",
    "GOT relocation",
    "ifunc resolver",
    "exported function",
    "address relocation",
};

struct endbr_target {
    uint64_t va;
    uint32_t sym;       // index into .dynsym, or 0 (STN_UNDEF) for none
    uint8_t kind;       // enum endbr_kind
};

struct endbr_targets {
    struct endbr_target *v;
    size_t n;
    size_t cap;
};

static bool endbr_push(struct endbr_targets *t, uint64_t va, uint32_t sym,
                       uint8_t kind)
{
    if (t->n == t->cap) {
        size_t cap = t->cap == 0 ? 64 : t->cap * 2;
        struct endbr_target *v = realloc(t->v, cap * sizeof(*v));
        if (v == NULL) {
            return false;
        }
        t->v = v;
        t->cap = cap;
    }
    t->v[t->n].va = va;
    t->v[t->n].sym = sym;
    t->v[t->n].kind = kind;
    ++t->n;
    return true;
}

// Code ranges being collected: the census's code evidence (see "code
// evidence for the census" below), and the function entries the ENDBR64
// pass counts.
struct evidence_build {
    x86lint_evidence_range *r;
    size_t n;
    size_t cap;
};

static size_t parse_eh_frame(const uint8_t *buf, uint64_t size,
                             uint64_t sec_vaddr, struct evidence_build *b);

// The startup entries: the entry point, DT_INIT/DT_FINI and the array
// slots. On a distribution these come mostly from the C runtime's own
// prebuilt objects (_start from crt1.o, _init and _fini from crti.o,
// frame_dummy and __do_global_dtors_aux in crtbegin.o's array slots), which
// carry ENDBR64 whenever the distribution builds its toolchain with CET --
// however the program linked against them was compiled.
static bool endbr_kind_is_startup(uint8_t kind)
{
    return kind == ENDBR_ENTRY || kind == ENDBR_INIT || kind == ENDBR_ARRAY;
}

static int endbr_target_cmp(const void *a, const void *b)
{
    const struct endbr_target *ta = a, *tb = b;
    if (ta->va != tb->va) {
        return ta->va < tb->va ? -1 : 1;
    }
    if (ta->kind != tb->kind) {
        return ta->kind < tb->kind ? -1 : 1;
    }
    return 0;
}

static bool u64_push(uint64_t **v, size_t *n, size_t *cap, uint64_t x)
{
    if (*n == *cap) {
        size_t ncap = *cap == 0 ? 64 : *cap * 2;
        uint64_t *nv = realloc(*v, ncap * sizeof(*nv));
        if (nv == NULL) {
            return false;
        }
        *v = nv;
        *cap = ncap;
    }
    (*v)[(*n)++] = x;
    return true;
}

static int u64_cmp(const void *a, const void *b)
{
    uint64_t ua = *(const uint64_t *) a, ub = *(const uint64_t *) b;
    return ua < ub ? -1 : ua > ub ? 1 : 0;
}

static bool u64_contains(const uint64_t *v, size_t n, uint64_t x)
{
    size_t lo = 0;
    size_t hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (v[mid] < x) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < n && v[lo] == x;
}

// Read a whole section's contents, bounds-checked against the file. NULL for
// a section with no bytes in the file or on I/O or allocation failure; the
// metadata callers treat all of these as absent evidence and move on (the
// summary line still states how many targets were actually checked).
static uint8_t *load_section(FILE *f, const Elf64_Shdr *shdr,
                             uint64_t file_size)
{
    if (shdr->sh_type == SHT_NOBITS || shdr->sh_size == 0 ||
        shdr->sh_offset > file_size ||
        shdr->sh_size > file_size - shdr->sh_offset) {
        return NULL;
    }
    uint8_t *buf = malloc(shdr->sh_size);
    if (buf != NULL &&
        !read_at(f, (long) shdr->sh_offset, buf, shdr->sh_size)) {
        free(buf);
        buf = NULL;
    }
    return buf;
}

// Decompress an xz stream into a fresh buffer, or return NULL.
static uint8_t *xz_decompress(const uint8_t *in, size_t in_size,
                              size_t *out_size)
{
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&strm, UINT64_MAX, LZMA_CONCATENATED) != LZMA_OK) {
        return NULL;
    }
    size_t cap = in_size * 8 + 4096, len = 0;
    uint8_t *out = malloc(cap);
    if (out == NULL) {
        lzma_end(&strm);
        return NULL;
    }
    strm.next_in = in;
    strm.avail_in = in_size;
    lzma_ret ret;
    for (;;) {
        if (len == cap) {
            uint8_t *grown = realloc(out, cap * 2);
            if (grown == NULL) {
                free(out);
                lzma_end(&strm);
                return NULL;
            }
            out = grown;
            cap *= 2;
        }
        strm.next_out = out + len;
        strm.avail_out = cap - len;
        ret = lzma_code(&strm, LZMA_FINISH);
        len = cap - strm.avail_out;
        if (ret != LZMA_OK) {
            break;
        }
    }
    lzma_end(&strm);
    if (ret != LZMA_STREAM_END) {
        free(out);
        return NULL;
    }
    *out_size = len;
    return out;
}

// MiniDebugInfo. Fedora strips .symtab from every binary it ships and keeps
// an xz-compressed ELF holding the function symbols in .gnu_debugdata, which
// gdb reads for backtraces and the tools in tools/ already read. Its symbols
// carry the vaddrs the file's own .symtab would have, so where the file has
// none they stand in for it: Fedora's libxul exports 2 functions and its
// MiniDebugInfo names 313,772. Appends the inner .symtab's sized-or-not
// defined function symbols to *funcs, with their string table copied into
// *strtabs so the names outlive the decompressed image, and returns how many
// were added: 0 where there is no .gnu_debugdata, -1 on allocation failure,
// and -2 when the section is there but will not decode or parse, which the
// caller reports rather than mistake for its absence.
static long load_minidebug_funcs(FILE *f, const Elf64_Shdr *shdrs,
                                 uint64_t shnum, const char *shstrtab,
                                 uint64_t shstrtab_size, uint64_t file_size,
                                 struct func_sym **funcs, size_t *nfuncs,
                                 char ***strtabs, size_t *nstrtabs)
{
    const Elf64_Shdr *dd = NULL;
    for (uint64_t i = 0; shstrtab != NULL && i < shnum; ++i) {
        if (shdrs[i].sh_type == SHT_PROGBITS &&
            shdrs[i].sh_name < shstrtab_size &&
            strcmp(shstrtab + shdrs[i].sh_name, ".gnu_debugdata") == 0) {
            dd = &shdrs[i];
            break;
        }
    }
    if (dd == NULL || dd->sh_size == 0) {
        return 0;
    }
    uint8_t *packed = load_section(f, dd, file_size);
    if (packed == NULL) {
        return -2;
    }
    size_t len = 0;
    uint8_t *img = xz_decompress(packed, dd->sh_size, &len);
    free(packed);
    if (img == NULL) {
        return -2;
    }
    long added = -2;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *) img;
    if (len < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_shentsize != sizeof(Elf64_Shdr) || eh->e_shoff > len ||
        eh->e_shnum > (len - eh->e_shoff) / sizeof(Elf64_Shdr)) {
        goto done;
    }
    const Elf64_Shdr *ish = (const Elf64_Shdr *) (img + eh->e_shoff);
    uint64_t ishnum = eh->e_shnum;
    added = 0;
    for (uint64_t i = 0; i < ishnum; ++i) {
        const Elf64_Shdr *sym = &ish[i];
        if (sym->sh_type != SHT_SYMTAB) {
            continue;
        }
        if (sym->sh_entsize != sizeof(Elf64_Sym) || sym->sh_offset > len ||
            sym->sh_size > len - sym->sh_offset || sym->sh_link >= ishnum ||
            ish[sym->sh_link].sh_offset > len ||
            ish[sym->sh_link].sh_size > len - ish[sym->sh_link].sh_offset ||
            ish[sym->sh_link].sh_size == 0) {
            added = -2;
            goto done;
        }
        const Elf64_Shdr *str = &ish[sym->sh_link];
        char *strs = malloc(str->sh_size);
        if (strs == NULL) {
            added = -1;
            goto done;
        }
        memcpy(strs, img + str->sh_offset, str->sh_size);
        strs[str->sh_size - 1] = '\0';     // bound every name
        char **g = realloc(*strtabs, (*nstrtabs + 1) * sizeof(**strtabs));
        if (g == NULL) {
            free(strs);
            added = -1;
            goto done;
        }
        *strtabs = g;
        (*strtabs)[(*nstrtabs)++] = strs;
        size_t nsyms = sym->sh_size / sizeof(Elf64_Sym);
        if (nsyms == 0) {
            break;
        }
        struct func_sym *grown = realloc(*funcs,
            (*nfuncs + nsyms) * sizeof(**funcs));
        if (grown == NULL) {
            added = -1;
            goto done;
        }
        *funcs = grown;
        for (size_t k = 0; k < nsyms; ++k) {
            Elf64_Sym y;
            memcpy(&y, img + sym->sh_offset + k * sizeof(y), sizeof(y));
            unsigned type = ELF64_ST_TYPE(y.st_info);
            if ((type != STT_FUNC && type != STT_GNU_IFUNC) ||
                y.st_shndx == SHN_UNDEF) {
                continue;
            }
            struct func_sym *fs = &(*funcs)[(*nfuncs)++];
            fs->value = y.st_value;
            fs->size = y.st_size;
            fs->shndx = y.st_shndx;
            fs->name = y.st_name < str->sh_size ? strs + y.st_name : NULL;
            ++added;
        }
        break;      // one .symtab, as in the file's own
    }
done:
    free(img);
    return added;
}

// One byte per byte of section `shndx`, nonzero where a relocation field
// begins, for x86lint_mask_relocated. NULL means nothing relocates into the
// section -- the case for every linked binary's .text, where the only RELA
// sections are .rela.dyn and .rela.plt and neither names a target section --
// so this costs an allocation only where it has work to do. *nrelocs counts
// the fields found, and *oom distinguishes "no relocations" from "could not
// tell", which the caller must not treat alike: unmasked relocated bytes are
// findings that would corrupt a relocation if applied.
static uint8_t *relocated_field_starts(FILE *f, const Elf64_Shdr *shdrs,
                                       const struct rela_index *ix,
                                       uint64_t shndx, uint64_t sec_size,
                                       uint64_t file_size, size_t *nrelocs,
                                       bool *oom)
{
    uint8_t *map = NULL;
    *nrelocs = 0;
    *oom = false;
    for (uint32_t i = ix->head[shndx]; i != RELA_NONE; i = ix->next[i]) {
        const Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_entsize != sizeof(Elf64_Rela) || sh->sh_size == 0) {
            continue;
        }
        uint8_t *buf = load_section(f, sh, file_size);
        if (buf == NULL) {
            *oom = true;
            break;
        }
        if (map == NULL && (map = calloc(sec_size, 1)) == NULL) {
            free(buf);
            *oom = true;
            break;
        }
        size_t n = sh->sh_size / sizeof(Elf64_Rela);
        for (size_t r = 0; r < n; ++r) {
            Elf64_Rela rela;
            memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
            // A field starts inside the instruction that encodes it, so the
            // offset alone locates the instruction; the field's width, which
            // varies by relocation type, adds nothing.
            if (rela.r_offset < sec_size) {
                map[rela.r_offset] = 1;
                ++*nrelocs;
            }
        }
        free(buf);
    }
    return map;
}

static int thunk_family(const char *name);

// The symbols -p marks relocations against in a relocatable object: the
// kernel's stack guard, which a kernel object reads as `%gs:sym(%rip)` so
// that the relocation is what identifies the read (the kernel proper
// defines __stack_chk_guard; modules reach it through
// __ref_stack_chk_guard), and the return thunks, a jump to which is how a
// kernel built with them returns -- `jmp __x86_return_thunk` in place of
// RET, which the zeroed-registers row needs to see as an exit. One flag
// byte per symbol of the object's .symtab, enum x86lint_build_mark values.
struct mark_syms {
    uint64_t symtab;            // the SHT_SYMTAB the flags index
    uint8_t *flags;             // NULL when no symbol is marked
    size_t nsyms;
};

static void find_mark_syms(FILE *f, const Elf64_Shdr *shdrs, uint64_t shnum,
                           uint64_t file_size, struct mark_syms *m)
{
    memset(m, 0, sizeof(*m));
    for (uint64_t i = 0; i < shnum; ++i) {
        const Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_type != SHT_SYMTAB || sh->sh_entsize != sizeof(Elf64_Sym) ||
            sh->sh_link >= shnum) {
            continue;
        }
        Elf64_Sym *syms = (Elf64_Sym *) load_section(f, sh, file_size);
        char *strs = (char *) load_section(f, &shdrs[sh->sh_link], file_size);
        size_t nsyms = sh->sh_size / sizeof(Elf64_Sym);
        if (syms != NULL && strs != NULL && nsyms != 0 &&
            (m->flags = calloc(nsyms, 1)) != NULL) {
            uint64_t strs_size = shdrs[sh->sh_link].sh_size;
            strs[strs_size - 1] = '\0';
            bool any = false;
            for (size_t s = 1; s < nsyms; ++s) {
                const char *nm = syms[s].st_name < strs_size
                    ? strs + syms[s].st_name : "";
                if (strcmp(nm, "__stack_chk_guard") == 0 ||
                    strcmp(nm, "__ref_stack_chk_guard") == 0) {
                    m->flags[s] |= X86LINT_BUILD_MARK_GUARD;
                    any = true;
                } else if (thunk_family(nm) == 1) {
                    m->flags[s] |= X86LINT_BUILD_MARK_RETURN;
                    any = true;
                }
            }
            m->symtab = i;
            m->nsyms = nsyms;
            if (!any) {
                free(m->flags);
                m->flags = NULL;
            }
        }
        free(syms);
        free(strs);
        return;     // an ET_REL object has one .symtab
    }
}

// One byte per byte of section `shndx`, holding the marks of the symbols
// relocations starting there are against; NULL where there is none (or on
// failure, which only loses the relocation-identified readings: the
// %fs:0x28 guard and RET need no map). ET_REL only, where r_offset is
// section-relative.
static uint8_t *mark_reloc_starts(FILE *f, const Elf64_Shdr *shdrs,
                                  const struct rela_index *ix,
                                  uint64_t shndx, uint64_t sec_size,
                                  uint64_t file_size,
                                  const struct mark_syms *m)
{
    uint8_t *map = NULL;
    if (m->flags == NULL) {
        return NULL;
    }
    for (uint32_t i = ix->head[shndx]; i != RELA_NONE; i = ix->next[i]) {
        const Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_entsize != sizeof(Elf64_Rela) || sh->sh_size == 0 ||
            sh->sh_link != m->symtab) {
            continue;
        }
        uint8_t *buf = load_section(f, sh, file_size);
        if (buf == NULL) {
            break;
        }
        size_t n = sh->sh_size / sizeof(Elf64_Rela);
        for (size_t r = 0; r < n; ++r) {
            Elf64_Rela rela;
            memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
            uint64_t sym = ELF64_R_SYM(rela.r_info);
            if (sym >= m->nsyms || m->flags[sym] == 0 ||
                rela.r_offset >= sec_size) {
                continue;
            }
            if (map == NULL && (map = calloc(sec_size, 1)) == NULL) {
                break;
            }
            map[rela.r_offset] |= m->flags[sym];
        }
        free(buf);
    }
    return map;
}

// Which speculation-thunk family a symbol name belongs to: 1 a return thunk,
// 2 an indirect-branch thunk, 0 neither. The names are the compilers' own --
// GCC's -mindirect-branch=thunk[-extern] emits __x86_indirect_thunk_<reg> and
// -mfunction-return=thunk[-extern] emits __x86_return_thunk, clang's
// -mretpoline emits __llvm_retpoline_<reg>. The return side matches on the
// shared "return_thunk" ending rather than that one spelling, because the
// kernel defines several it patches in at run time (srso_return_thunk,
// srso_alias_return_thunk) and a build using one is still a build that
// routed its returns.
static int thunk_family(const char *name)
{
    if (strncmp(name, "__x86_indirect_thunk", 20) == 0 ||
        strncmp(name, "__llvm_retpoline", 16) == 0) {
        return 2;
    }
    size_t n = strlen(name);
    const size_t tail = sizeof("return_thunk") - 1;
    if (n >= tail && strcmp(name + n - tail, "return_thunk") == 0) {
        return 1;
    }
    return 0;
}

// Which of the names the audits ask about the image carries anywhere in its
// symbol tables. This is the evidence that survives linking: a relocatable
// object names an undefined symbol it will be linked against, and a linked one
// has the definition. Both tables are read -- .symtab where it survived,
// .dynsym otherwise -- since either can hold the name, and all of them are
// answered in one walk because the walk is what costs.
struct named_symbols {
    bool return_thunk;      // __x86_return_thunk and the kernel's variants
    bool indirect_thunk;    // __x86_indirect_thunk_<reg>, __llvm_retpoline_<reg>
    bool stack_chk_fail;    // the stack protector's failure handler
};

static void find_named_symbols(FILE *f, const Elf64_Ehdr *ehdr, uint64_t shnum,
                               uint64_t file_size, struct named_symbols *out)
{
    memset(out, 0, sizeof(*out));
    for (uint64_t i = 0; i < shnum; ++i) {
        Elf64_Shdr sh;
        if (!read_at(f, (long) (ehdr->e_shoff + i * sizeof(sh)), &sh,
                     sizeof(sh))) {
            return;
        }
        if ((sh.sh_type != SHT_SYMTAB && sh.sh_type != SHT_DYNSYM) ||
            sh.sh_entsize != sizeof(Elf64_Sym) || sh.sh_link >= shnum) {
            continue;
        }
        Elf64_Shdr strh;
        if (!read_at(f, (long) (ehdr->e_shoff + sh.sh_link * sizeof(strh)),
                     &strh, sizeof(strh))) {
            continue;
        }
        uint8_t *syms = load_section(f, &sh, file_size);
        char *str = (char *) load_section(f, &strh, file_size);
        if (syms != NULL && str != NULL && strh.sh_size > 0) {
            str[strh.sh_size - 1] = '\0';
            size_t n = sh.sh_size / sizeof(Elf64_Sym);
            for (size_t s = 0; s < n; ++s) {
                Elf64_Sym sym;
                memcpy(&sym, syms + s * sizeof(sym), sizeof(sym));
                if (sym.st_name == 0 || sym.st_name >= strh.sh_size) {
                    continue;
                }
                const char *name = str + sym.st_name;
                switch (thunk_family(name)) {
                case 1:
                    out->return_thunk = true;
                    break;
                case 2:
                    out->indirect_thunk = true;
                    break;
                default:
                    break;
                }
                if (strcmp(name, "__stack_chk_fail") == 0) {
                    out->stack_chk_fail = true;
                }
            }
        }
        free(syms);
        free(str);
    }
}

// One byte per byte of section `shndx`, X86LINT_THUNK_MARK_BODY inside the
// body of a thunk the image defines there, for x86lint_thunk_scan. Required rather than
// optional: a thunk contains the instruction it replaces, so without this an
// image that defines its own thunks reports them as the hole (see the header).
// NULL when the section defines none, which is the common case -- a
// thunk-extern build imports them, and a thunk build gives each its own
// section.
//
// GCC emits both thunks as size-0 function symbols, so an unsized body extends
// to the next symbol defined in the section, or to the section's end: the same
// rule mask_non_function_bytes applies to an unsized assembly label. That is
// why every symbol start is collected and not only the thunks' -- `syms` is
// this section's run of every named symbol in the image (load_named_symbols,
// sorted like the function table), not of the functions alone.
struct thunk_span {
    uint64_t start;
    uint64_t size;      // 0 for the unsized symbols GCC actually emits
};

static uint8_t *thunk_body_map(const struct func_sym *syms, size_t nsyms,
                               const Elf64_Shdr *shdr, bool by_shndx)
{
    uint64_t sec_size = shdr->sh_size;
    if (nsyms == 0) {
        return NULL;
    }
    uint64_t *starts = malloc(nsyms * sizeof(*starts));    // every start
    struct thunk_span *spans = malloc(nsyms * sizeof(*spans)); // the thunks
    size_t nstarts = 0;
    size_t nspans = 0;
    bool oom = starts == NULL || spans == NULL;

    for (size_t s = 0; !oom && s < nsyms; ++s) {
        // A relocatable object's symbol is an offset into its own section;
        // a linked one's is an address to subtract the section's from. The
        // run holds only definitions placed in THIS section.
        uint64_t start = by_shndx ? syms[s].value
                                  : syms[s].value - shdr->sh_addr;
        if (start >= sec_size) {
            continue;
        }
        starts[nstarts++] = start;
        if (syms[s].name == NULL || thunk_family(syms[s].name) == 0) {
            continue;
        }
        spans[nspans].start = start;
        spans[nspans].size = syms[s].size;
        ++nspans;
    }

    uint8_t *map = NULL;
    if (nspans != 0 && !oom) {
        map = calloc(sec_size, 1);
    }
    for (size_t t = 0; map != NULL && t < nspans; ++t) {
        uint64_t start = spans[t].start;
        uint64_t end;
        if (spans[t].size != 0) {
            end = spans[t].size > sec_size - start
                ? sec_size : start + spans[t].size;
        } else {
            // The nearest start above this one, which is where the body must
            // stop; no ordering is needed to find a minimum.
            end = sec_size;
            for (size_t k = 0; k < nstarts; ++k) {
                if (starts[k] > start && starts[k] < end) {
                    end = starts[k];
                }
            }
        }
        memset(map + start, X86LINT_THUNK_MARK_BODY, end - start);
    }
    free(starts);
    free(spans);
    return map;
}

// Whether a symbol is the kernel's paravirt call table: pv_ops since 5.0,
// and before it the per-area tables (pv_cpu_ops, pv_irq_ops, pv_mmu_ops,
// pv_lock_ops, pv_time_ops, pv_init_ops) it replaced. An indirect branch
// through one is rewritten into a direct call at boot; see
// X86LINT_THUNK_MARK_PARAVIRT.
static bool is_paravirt_table(const char *name)
{
    size_t n = strlen(name);
    return strncmp(name, "pv_", 3) == 0 && n >= 6 &&
        strcmp(name + n - 3, "ops") == 0 &&
        (n == 6 || name[n - 4] == '_');
}

// Count the branches that a relocation routes to a thunk, over every RELA
// section targeting section `shndx`. Exact while the object is relocatable;
// a linked image resolved these into ordinary direct branches and reports
// zero here, which is why the presence of the symbol carries its verdict.
//
// The same walk marks, in `*marks` (allocated on first use, one byte per byte
// of the section's `sec_size`), every field a relocation fills from the
// paravirt call table, so the scan can tell `call *pv_ops+N(%rip)` from a
// bare indirect branch. Only a relocatable object carries that evidence: in a
// linked kernel image the operand is a resolved address and those sites read
// as bare.
static void count_thunk_relocations(FILE *f, const Elf64_Shdr *shdrs,
                                    uint64_t shnum, const struct rela_index *ix,
                                    uint64_t shndx, uint64_t file_size,
                                    uint64_t sec_size, uint8_t **marks,
                                    size_t *returns, size_t *indirects)
{
    for (uint32_t i = ix->head[shndx]; i != RELA_NONE; i = ix->next[i]) {
        const Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_entsize != sizeof(Elf64_Rela) || sh->sh_link >= shnum) {
            continue;
        }
        const Elf64_Shdr *symh = &shdrs[sh->sh_link];
        if (symh->sh_entsize != sizeof(Elf64_Sym) || symh->sh_link >= shnum) {
            continue;
        }
        const Elf64_Shdr *strh = &shdrs[symh->sh_link];
        uint8_t *rels = load_section(f, sh, file_size);
        uint8_t *syms = load_section(f, symh, file_size);
        char *str = (char *) load_section(f, strh, file_size);
        if (rels != NULL && syms != NULL && str != NULL && strh->sh_size > 0) {
            str[strh->sh_size - 1] = '\0';
            size_t nsym = symh->sh_size / sizeof(Elf64_Sym);
            size_t n = sh->sh_size / sizeof(Elf64_Rela);
            for (size_t r = 0; r < n; ++r) {
                Elf64_Rela rela;
                memcpy(&rela, rels + r * sizeof(rela), sizeof(rela));
                uint32_t si = ELF64_R_SYM(rela.r_info);
                if (si == 0 || si >= nsym) {
                    continue;
                }
                Elf64_Sym sym;
                memcpy(&sym, syms + si * sizeof(sym), sizeof(sym));
                if (sym.st_name == 0 || sym.st_name >= strh->sh_size) {
                    continue;
                }
                const char *name = str + sym.st_name;
                switch (thunk_family(name)) {
                case 1:
                    ++*returns;
                    break;
                case 2:
                    ++*indirects;
                    break;
                default:
                    break;
                }
                if (rela.r_offset < sec_size && is_paravirt_table(name)) {
                    if (*marks == NULL) {
                        *marks = calloc(sec_size, 1);
                    }
                    if (*marks != NULL) {
                        (*marks)[rela.r_offset] |=
                            X86LINT_THUNK_MARK_PARAVIRT;
                    }
                }
            }
        }
        free(rels);
        free(syms);
        free(str);
    }
}

// Every named symbol of every symbol table -- functions, objects, labels --
// for the thunk audit's body map, which needs the thunks' names to know
// which spans are thunks and every other start to know where an unsized one
// ends. The names point into string tables appended to `strtabs`, which the
// caller owns. A table that cannot be loaded contributes nothing, as before.
static bool load_named_symbols(FILE *f, const Elf64_Shdr *shdrs,
                               uint64_t shnum, uint64_t file_size,
                               struct func_sym **out, size_t *nout,
                               char ***strtabs, size_t *nstrtabs)
{
    for (uint64_t i = 0; i < shnum; ++i) {
        const Elf64_Shdr *sh = &shdrs[i];
        if ((sh->sh_type != SHT_SYMTAB && sh->sh_type != SHT_DYNSYM) ||
            sh->sh_entsize != sizeof(Elf64_Sym) || sh->sh_link >= shnum) {
            continue;
        }
        const Elf64_Shdr *strh = &shdrs[sh->sh_link];
        if (strh->sh_size == 0) {
            continue;
        }
        uint8_t *syms = load_section(f, sh, file_size);
        char *str = (char *) load_section(f, strh, file_size);
        if (syms == NULL || str == NULL) {
            free(syms);
            free(str);
            continue;
        }
        str[strh->sh_size - 1] = '\0';
        char **g = realloc(*strtabs, (*nstrtabs + 1) * sizeof(**strtabs));
        if (g == NULL) {
            free(syms);
            free(str);
            return false;
        }
        *strtabs = g;
        (*strtabs)[(*nstrtabs)++] = str;
        size_t n = sh->sh_size / sizeof(Elf64_Sym);
        struct func_sym *grown = realloc(*out, (*nout + n) * sizeof(**out));
        if (grown == NULL) {
            free(syms);
            return false;
        }
        *out = grown;
        for (size_t s = 0; s < n; ++s) {
            Elf64_Sym sym;
            memcpy(&sym, syms + s * sizeof(sym), sizeof(sym));
            if (sym.st_name == 0 || sym.st_name >= strh->sh_size) {
                continue;
            }
            (*out)[*nout].value = sym.st_value;
            (*out)[*nout].size = sym.st_size;
            (*out)[*nout].shndx = sym.st_shndx;
            (*out)[*nout].name = str + sym.st_name;
            ++*nout;
        }
        free(syms);
    }
    return true;
}

// One word from the GNU property note (an NT_GNU_PROPERTY_TYPE_0 note named
// "GNU"): pr_type selects which -- GNU_PROPERTY_X86_FEATURE_1_AND holds the
// CET bits the loader enables enforcement from, GNU_PROPERTY_X86_ISA_1_NEEDED
// and _USED hold the psABI level masks the toolchain recorded (what the
// binary requires to run at all vs. what it was allowed to emit anywhere).
// *out is written only when the word is present; the return value says so.
// Property notes are 8-aligned in ELF64; other note sections (build-id) use
// 4, hence the per-section alignment. Each property is {u32 pr_type,
// u32 pr_datasz, data padded to 8}.
static bool elf_property_word(FILE *f, const Elf64_Shdr *sh, uint64_t shnum,
                              uint64_t file_size, uint32_t want_pr_type,
                              uint32_t *out)
{
    bool found = false;
    for (uint64_t i = 0; i < shnum && !found; ++i) {
        if (sh[i].sh_type != SHT_NOTE) {
            continue;
        }
        uint8_t *buf = load_section(f, &sh[i], file_size);
        if (buf == NULL) {
            continue;
        }
        uint64_t size = sh[i].sh_size;
        uint64_t align = sh[i].sh_addralign == 8 ? 8 : 4;
        uint64_t off = 0;
        while (off + sizeof(Elf64_Nhdr) <= size) {
            Elf64_Nhdr nh;
            memcpy(&nh, buf + off, sizeof(nh));
            uint64_t name_off = off + sizeof(nh);
            // The padding rounds the cumulative offset to the alignment,
            // not the field size alone: header (12) + "GNU\0" (4) is
            // already 8-aligned, so the descriptor starts at +16.
            uint64_t desc_off = (name_off + nh.n_namesz + align - 1) &
                ~(align - 1);
            if (desc_off > size || nh.n_descsz > size - desc_off ||
                nh.n_namesz > size - name_off) {
                break;      // malformed: stop parsing this section
            }
            if (nh.n_type == NT_GNU_PROPERTY_TYPE_0 && nh.n_namesz == 4 &&
                memcmp(buf + name_off, "GNU", 4) == 0) {
                uint64_t p = desc_off;
                uint64_t dend = desc_off + nh.n_descsz;
                while (p + 8 <= dend) {
                    uint32_t pr_type;
                    uint32_t pr_datasz;
                    memcpy(&pr_type, buf + p, 4);
                    memcpy(&pr_datasz, buf + p + 4, 4);
                    if (pr_datasz > dend - (p + 8)) {
                        break;
                    }
                    if (!found && pr_type == want_pr_type && pr_datasz >= 4) {
                        memcpy(out, buf + p + 8, 4);
                        found = true;
                    }
                    p += 8 + (((uint64_t) pr_datasz + 7) & ~(uint64_t) 7);
                }
            }
            off = (desc_off + nh.n_descsz + align - 1) & ~(align - 1);
        }
        free(buf);
    }
    return found;
}

// The CET feature word, for the -e pass; returns 0 when no note carries it.
static uint32_t elf_feature_1_and(FILE *f, const Elf64_Shdr *sh,
                                  uint64_t shnum, uint64_t file_size)
{
    uint32_t feat = 0;
    elf_property_word(f, sh, shnum, file_size, GNU_PROPERTY_X86_FEATURE_1_AND,
        &feat);
    return feat;
}

// Resolve one RELR-relocated slot: the packed format encodes only WHERE a
// relative relocation applies; its target is the slot's raw link-time value,
// read here from whichever section holds the slot. Slots arrive sorted, so
// the single-section cache almost always hits. Returns false only on
// allocation failure; a slot outside any loadable section, an unreadable
// section, and a 0/-1 sentinel value are skipped.
static bool endbr_relr_slot(FILE *f, const Elf64_Shdr *sh, uint64_t shnum,
                            uint64_t file_size, uint64_t where,
                            uint64_t *cache_i, uint8_t **cache,
                            struct endbr_targets *targets)
{
    if (*cache_i >= shnum || where < sh[*cache_i].sh_addr ||
        where - sh[*cache_i].sh_addr > sh[*cache_i].sh_size - 8) {
        free(*cache);
        *cache = NULL;
        *cache_i = shnum;
        for (uint64_t i = 0; i < shnum; ++i) {
            if ((sh[i].sh_flags & SHF_ALLOC) && sh[i].sh_type != SHT_NOBITS &&
                sh[i].sh_size >= 8 && where >= sh[i].sh_addr &&
                where - sh[i].sh_addr <= sh[i].sh_size - 8) {
                *cache = load_section(f, &sh[i], file_size);
                if (*cache == NULL) {
                    return true;
                }
                *cache_i = i;
                break;
            }
        }
        if (*cache_i >= shnum) {
            return true;
        }
    }
    uint64_t value;
    memcpy(&value, *cache + (where - sh[*cache_i].sh_addr), 8);
    if (value == 0 || value == UINT64_MAX) {
        return true;
    }
    return endbr_push(targets, value, 0, ENDBR_ADDR);
}

// Name a target: by its recorded dynsym index, or by reverse value lookup
// for targets evidenced without a symbol. NULL when nothing matches.
static const char *endbr_sym_name(const Elf64_Sym *dynsym, size_t ndynsym,
                                  const char *dynstr, uint64_t dynstr_size,
                                  uint32_t symi, uint64_t va)
{
    if (dynstr == NULL) {
        return NULL;
    }
    if (symi == 0) {
        for (size_t s = 1; s < ndynsym; ++s) {
            unsigned st = ELF64_ST_TYPE(dynsym[s].st_info);
            if ((st == STT_FUNC || st == STT_GNU_IFUNC) &&
                dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value == va) {
                symi = (uint32_t) s;
                break;
            }
        }
        if (symi == 0) {
            return NULL;
        }
    }
    if (symi >= ndynsym || dynsym[symi].st_name == 0 ||
        dynsym[symi].st_name >= dynstr_size) {
        return NULL;
    }
    return dynstr + dynsym[symi].st_name;
}

// The -e verdict for --json: which of the verdicts below, what it rests on,
// and the targets found without a pad.
struct endbr_miss {
    uint64_t va;
    char *name;         // a copy of the symbol's name, or NULL
    const char *kind;
};

struct endbr_report {
    const char *verdict;        // a key: see check_elf_endbr64
    const char *shstk_line;     // the SHSTK line's key, or NULL for none
    bool ibt, shstk;            // the property note's two bits
    size_t checked, misses, fde_entries, fde_pads;
    struct endbr_miss *miss;
    size_t nmiss, cap;
};

static bool endbr_report_miss(struct endbr_report *rep, uint64_t va,
                              const char *name, const char *kind)
{
    if (rep->nmiss == rep->cap) {
        size_t cap = rep->cap == 0 ? 16 : rep->cap * 2;
        struct endbr_miss *g = realloc(rep->miss, cap * sizeof(*g));
        if (g == NULL) {
            return false;
        }
        rep->miss = g;
        rep->cap = cap;
    }
    char *copy = NULL;
    if (name != NULL && (copy = strdup(name)) == NULL) {
        return false;
    }
    rep->miss[rep->nmiss].va = va;
    rep->miss[rep->nmiss].name = copy;
    rep->miss[rep->nmiss].kind = kind;
    rep->nmiss++;
    return true;
}

static void endbr_report_free(struct endbr_report *rep)
{
    for (size_t k = 0; k < rep->nmiss; ++k) {
        free(rep->miss[k].name);
    }
    free(rep->miss);
}

// Verify that every indirect branch target the ELF metadata evidences begins
// with ENDBR64 (see check_endbr64_target), and reconcile the result with the
// binary's IBT property note. Five verdicts: IBT declared and all targets
// pad -- clean; IBT declared with misses -- each is a #CP fault once IBT is
// enforced, so every miss is printed regardless of verbosity; IBT not
// declared but landing pads present -- the compiler emitted CET which the
// link then lost (the property is ANDed across inputs, so one non-CET
// object silently disarms the whole binary; Fedora's libzstd ships this
// way, fully padded with the declaration eaten by its hand-written
// assembly), one finding, with the per-target detail behind -v; IBT not
// declared and the only pads the C runtime's startup entries -- not built
// with IBT, no findings; no declaration and no pads -- not an IBT binary,
// no findings. Returns the finding count, or -1 on tool failure.
static int check_elf_endbr64(FILE *f, const char *path,
                             const Elf64_Ehdr *ehdr, uint64_t shnum,
                             uint64_t file_size, const char *shstrtab,
                             uint64_t shstrtab_size, bool verbose,
                             struct endbr_report *rep)
{
    // A relocatable object's indirect targets are a compile-time question
    // (its address-taken evidence dissolves into the final link), and half
    // its metadata does not exist yet.
    if (ehdr->e_type == ET_REL) {
        fprintf(stderr,
            "%s: -e requires a linked executable or shared object\n", path);
        return -1;
    }
    if (shnum == 0) {
        if (rep != NULL) {
            rep->verdict = "no-targets";
        } else {
            printf("ENDBR64: no section headers; nothing to check\n");
        }
        return 0;
    }

    int rc = -1;
    struct endbr_targets targets = {NULL, 0, 0};
    Elf64_Sym *dynsym = NULL;
    size_t ndynsym = 0;
    char *dynstr = NULL;
    uint64_t dynstr_size = 0;
    uint8_t **exec_bufs = NULL;
    uint64_t *fentry = NULL;
    size_t nfentry = 0;
    size_t fentry_cap = 0;

    Elf64_Shdr *sh = malloc(shnum * sizeof(*sh));
    if (sh == NULL ||
        !read_at(f, (long) ehdr->e_shoff, sh, shnum * sizeof(*sh))) {
        fprintf(stderr, "%s: failed to read section headers\n", path);
        goto out;
    }

    uint32_t feat = elf_feature_1_and(f, sh, shnum, file_size);
    bool ibt = (feat & GNU_PROPERTY_X86_FEATURE_1_IBT) != 0;
    bool shstk = (feat & GNU_PROPERTY_X86_FEATURE_1_SHSTK) != 0;

    // The dynamic symbol table names relocation targets and lists the
    // exported functions, each an indirect target in its own right.
    for (uint64_t i = 0; i < shnum; ++i) {
        if (sh[i].sh_type != SHT_DYNSYM ||
            sh[i].sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        dynsym = (Elf64_Sym *) load_section(f, &sh[i], file_size);
        if (dynsym == NULL) {
            break;
        }
        ndynsym = sh[i].sh_size / sizeof(Elf64_Sym);
        if (sh[i].sh_link < shnum) {
            dynstr = (char *) load_section(f, &sh[sh[i].sh_link], file_size);
            if (dynstr != NULL) {
                dynstr_size = sh[sh[i].sh_link].sh_size;
                dynstr[dynstr_size - 1] = '\0';     // bound every lookup
            }
        }
        break;
    }

    // Function entries known to the symbol tables (.symtab when the binary
    // kept one, .dynsym always), for grading the address-relocation
    // evidence in the verify loop: a baked code pointer is proven a branch
    // target only when it addresses a function entry. A compare-only label
    // is NOTYPE and drops out here; a stripped binary loses this evidence
    // class and nothing else -- erring, as everywhere, toward the false
    // negative.
    bool oom = false;
    for (uint64_t i = 0; i < shnum && !oom; ++i) {
        if (sh[i].sh_type != SHT_SYMTAB ||
            sh[i].sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        Elf64_Sym *syms = (Elf64_Sym *) load_section(f, &sh[i], file_size);
        if (syms == NULL) {
            continue;
        }
        size_t nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
        for (size_t s = 1; s < nsyms && !oom; ++s) {
            unsigned st = ELF64_ST_TYPE(syms[s].st_info);
            if ((st == STT_FUNC || st == STT_GNU_IFUNC) &&
                syms[s].st_shndx != SHN_UNDEF && syms[s].st_value != 0) {
                oom |= !u64_push(&fentry, &nfentry, &fentry_cap,
                    syms[s].st_value);
            }
        }
        free(syms);
    }
    for (size_t s = 1; s < ndynsym && !oom; ++s) {
        unsigned st = ELF64_ST_TYPE(dynsym[s].st_info);
        if ((st == STT_FUNC || st == STT_GNU_IFUNC) &&
            dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value != 0) {
            oom |= !u64_push(&fentry, &nfentry, &fentry_cap,
                dynsym[s].st_value);
        }
    }
    if (nfentry != 0) {
        qsort(fentry, nfentry, sizeof(*fentry), u64_cmp);
    }

    // The entry point is an indirect branch target only for a program with
    // an interpreter: ld.so transfers to e_entry with an indirect jump
    // (glibc: _dl_start_user's `jmp *%r12`). A kernel-entered binary --
    // static, static-PIE, ld.so itself -- starts with the tracker idle and
    // owes no landing pad there; ld.so's own _start has none, deliberately.
    bool has_interp = false;
    if (ehdr->e_phoff != 0 && ehdr->e_phentsize == sizeof(Elf64_Phdr) &&
        ehdr->e_phoff <= file_size &&
        ehdr->e_phnum <= (file_size - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
        for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
            Elf64_Phdr ph;
            if (!read_at(f, (long) (ehdr->e_phoff + i * sizeof(ph)), &ph,
                         sizeof(ph))) {
                break;
            }
            if (ph.p_type == PT_INTERP) {
                has_interp = true;
                break;
            }
        }
    }
    if (has_interp && ehdr->e_entry != 0) {
        oom |= !endbr_push(&targets, ehdr->e_entry, 0, ENDBR_ENTRY);
    }

    for (uint64_t i = 0; i < shnum && !oom; ++i) {
        const Elf64_Shdr *s = &sh[i];
        switch (s->sh_type) {
        case SHT_PROGBITS:
            // .init and .fini hold DT_INIT/DT_FINI, which the loader calls
            // through a function pointer. Identified by name; without a
            // section string table they are simply not evidenced.
            if (shstrtab != NULL && s->sh_name < shstrtab_size &&
                (s->sh_flags & SHF_EXECINSTR) && s->sh_addr != 0) {
                const char *name = shstrtab + s->sh_name;
                if (strcmp(name, ".init") == 0 ||
                    strcmp(name, ".fini") == 0) {
                    oom |= !endbr_push(&targets, s->sh_addr, 0, ENDBR_INIT);
                }
            }
            break;
        case SHT_PREINIT_ARRAY:
        case SHT_INIT_ARRAY:
        case SHT_FINI_ARRAY: {
            // Each slot is a function pointer the startup code calls
            // indirectly. The linker stores the link-time address in the
            // slot even when a RELATIVE (or packed RELR) relocation also
            // covers it, so the raw values serve PIE and non-PIE alike.
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            for (uint64_t off = 0; off + 8 <= s->sh_size && !oom; off += 8) {
                uint64_t va;
                memcpy(&va, buf + off, 8);
                if (va != 0 && va != UINT64_MAX) {
                    oom |= !endbr_push(&targets, va, 0, ENDBR_ARRAY);
                }
            }
            free(buf);
            break;
        }
        case SHT_RELA: {
            if (s->sh_entsize != sizeof(Elf64_Rela)) {
                break;
            }
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            size_t n = s->sh_size / sizeof(Elf64_Rela);
            for (size_t r = 0; r < n && !oom; ++r) {
                Elf64_Rela rela;
                memcpy(&rela, buf + r * sizeof(rela), sizeof(rela));
                uint32_t type = ELF64_R_TYPE(rela.r_info);
                uint32_t symi = ELF64_R_SYM(rela.r_info);
                switch (type) {
                case R_X86_64_JUMP_SLOT:
                case R_X86_64_GLOB_DAT:
                case R_X86_64_64:
                    // Meaningful when the symbol is defined here: the
                    // runtime slot value is then this object's own function
                    // entry. Imports resolve elsewhere. A symbolless
                    // absolute relocation is a baked address, handled like
                    // RELATIVE.
                    if (symi != 0 && symi < ndynsym) {
                        const Elf64_Sym *y = &dynsym[symi];
                        unsigned st = ELF64_ST_TYPE(y->st_info);
                        if ((st != STT_FUNC && st != STT_GNU_IFUNC) ||
                            y->st_shndx == SHN_UNDEF || y->st_value == 0) {
                            break;
                        }
                        uint64_t va = y->st_value;
                        uint8_t kind =
                            type == R_X86_64_JUMP_SLOT ? ENDBR_PLT :
                            type == R_X86_64_GLOB_DAT ? ENDBR_GOT :
                            ENDBR_ADDR;
                        if (type == R_X86_64_64) {
                            va += (uint64_t) rela.r_addend;
                        }
                        oom |= !endbr_push(&targets, va, symi, kind);
                    } else if (type == R_X86_64_64 && rela.r_addend != 0) {
                        oom |= !endbr_push(&targets,
                            (uint64_t) rela.r_addend, 0, ENDBR_ADDR);
                    }
                    break;
                case R_X86_64_IRELATIVE:
                    // The addend is the ifunc resolver, which the loader
                    // calls indirectly at startup.
                    if (rela.r_addend != 0) {
                        oom |= !endbr_push(&targets,
                            (uint64_t) rela.r_addend, 0, ENDBR_IFUNC);
                    }
                    break;
                case R_X86_64_RELATIVE:
                    // A baked pointer; one landing in an executable section
                    // is an address-taken function or label.
                    if (rela.r_addend != 0) {
                        oom |= !endbr_push(&targets,
                            (uint64_t) rela.r_addend, 0, ENDBR_ADDR);
                    }
                    break;
                }
            }
            free(buf);
            break;
        }
        case SHT_RELR: {
            if (s->sh_entsize != 8) {
                break;
            }
            uint8_t *buf = load_section(f, s, file_size);
            if (buf == NULL) {
                break;
            }
            uint64_t cache_i = shnum;
            uint8_t *cache = NULL;
            uint64_t where = 0;
            size_t n = s->sh_size / 8;
            for (size_t r = 0; r < n && !oom; ++r) {
                uint64_t e;
                memcpy(&e, buf + r * 8, 8);
                if ((e & 1) == 0) {
                    oom |= !endbr_relr_slot(f, sh, shnum, file_size, e,
                        &cache_i, &cache, &targets);
                    where = e + 8;
                } else {
                    for (unsigned b = 1; b < 64 && !oom; ++b) {
                        if (e & (1ULL << b)) {
                            oom |= !endbr_relr_slot(f, sh, shnum, file_size,
                                where + (b - 1) * 8, &cache_i, &cache,
                                &targets);
                        }
                    }
                    where += 63 * 8;
                }
            }
            free(cache);
            free(buf);
            break;
        }
        }
    }

    // Every defined dynamic function symbol is indirectly reachable: a
    // cross-object call always arrives through the caller's PLT or GOT,
    // an indirect branch landing here.
    for (size_t s = 1; s < ndynsym && !oom; ++s) {
        unsigned st = ELF64_ST_TYPE(dynsym[s].st_info);
        if ((st == STT_FUNC || st == STT_GNU_IFUNC) &&
            dynsym[s].st_shndx != SHN_UNDEF && dynsym[s].st_value != 0) {
            oom |= !endbr_push(&targets, dynsym[s].st_value, (uint32_t) s,
                ENDBR_EXPORT);
        }
    }

    if (oom) {
        fprintf(stderr, "%s: failed to allocate target list\n", path);
        goto out;
    }

    if (targets.n != 0) {
        qsort(targets.v, targets.n, sizeof(*targets.v), endbr_target_cmp);
    }

    // The landing pads must be read raw, so these buffers are never masked
    // by the symbol-table scan restriction. Only targets inside an
    // executable section are checked: the address-relocation sweep pushes
    // every baked pointer it sees, and the ones aimed at data drop out here.
    exec_bufs = calloc(shnum, sizeof(*exec_bufs));
    if (exec_bufs == NULL) {
        fprintf(stderr, "%s: failed to allocate section list\n", path);
        goto out;
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        if (sh[i].sh_type == SHT_PROGBITS &&
            (sh[i].sh_flags & SHF_EXECINSTR) &&
            (sh[i].sh_flags & SHF_ALLOC) && sh[i].sh_addr != 0) {
            exec_bufs[i] = load_section(f, &sh[i], file_size);
        }
    }

    // Function entries as .eh_frame records them, and how many begin with
    // ENDBR64: code-level evidence of how the binary's own code was
    // compiled, which the target evidence alone cannot give -- a stripped
    // executable evidences little beyond its startup entries. Consulted
    // only to grant the not-built-with-IBT verdict below.
    size_t nfde = 0;
    size_t fde_pads = 0;
    for (uint64_t i = 0; i < shnum; ++i) {
        const char *nm = shstrtab != NULL && sh[i].sh_name < shstrtab_size
            ? shstrtab + sh[i].sh_name : "";
        if (sh[i].sh_type != SHT_PROGBITS || strcmp(nm, ".eh_frame") != 0) {
            continue;
        }
        uint8_t *frame = load_section(f, &sh[i], file_size);
        if (frame == NULL) {
            continue;
        }
        struct evidence_build fdes = {NULL, 0, 0};
        parse_eh_frame(frame, sh[i].sh_size, sh[i].sh_addr, &fdes);
        free(frame);
        for (size_t r = 0; r < fdes.n; ++r) {
            uint64_t va = fdes.r[r].start;
            for (uint64_t j = 0; j < shnum; ++j) {
                if (exec_bufs[j] != NULL && va >= sh[j].sh_addr &&
                    va - sh[j].sh_addr < sh[j].sh_size) {
                    ++nfde;
                    fde_pads += check_endbr64_target(exec_bufs[j],
                        sh[j].sh_size, va - sh[j].sh_addr);
                    break;
                }
            }
        }
        free(fdes.r);
    }

    size_t checked = 0;
    size_t misses = 0;
    size_t own_pads = 0;    // padded targets that are not startup entries
    uint64_t prev_va = 0;
    bool have_prev = false;
    for (size_t t = 0; t < targets.n; ++t) {
        uint64_t va = targets.v[t].va;
        if (have_prev && va == prev_va) {
            continue;       // sorted dedup; the most specific kind is first
        }
        prev_va = va;
        have_prev = true;
        // Address-taken-only evidence: counts just when the pointer
        // addresses a known function entry (see enum endbr_kind).
        if (targets.v[t].kind == ENDBR_ADDR &&
            !u64_contains(fentry, nfentry, va)) {
            continue;
        }
        uint64_t sec = shnum;
        for (uint64_t i = 0; i < shnum; ++i) {
            if (exec_bufs[i] != NULL && va >= sh[i].sh_addr &&
                va - sh[i].sh_addr < sh[i].sh_size) {
                sec = i;
                break;
            }
        }
        if (sec == shnum) {
            continue;
        }
        ++checked;
        if (check_endbr64_target(exec_bufs[sec], sh[sec].sh_size,
                                 va - sh[sec].sh_addr)) {
            own_pads += !endbr_kind_is_startup(targets.v[t].kind);
            continue;
        }
        ++misses;
        if (rep != NULL) {
            const char *nm = endbr_sym_name(dynsym, ndynsym, dynstr,
                dynstr_size, targets.v[t].sym, va);
            if (!endbr_report_miss(rep, va, nm,
                                   endbr_kind_name[targets.v[t].kind])) {
                fprintf(stderr, "%s: failed to allocate the ENDBR64 report\n",
                    path);
                goto out;
            }
        } else if (ibt || verbose) {
            const char *nm = endbr_sym_name(dynsym, ndynsym, dynstr,
                dynstr_size, targets.v[t].sym, va);
            printf("indirect branch target missing ENDBR64: 0x%lx%s%s%s (%s)\n",
                (unsigned long) va, nm != NULL ? " <" : "",
                nm != NULL ? nm : "", nm != NULL ? ">" : "",
                endbr_kind_name[targets.v[t].kind]);
        }
    }

    // Every pad sits on a startup entry, some target is bare, and fewer
    // than 5% of the function entries begin with ENDBR64 (see the verdict).
    bool crt_pads_only = misses > 0 && misses < checked && own_pads == 0 &&
        nfde != 0 && fde_pads * 20 < nfde;

    // With a report to fill, the verdict goes there instead of to stdout.
#define EPRINT(...) do { if (rep == NULL) printf(__VA_ARGS__); } while (0)
#define ENDBR_VERDICT(v) do { if (rep != NULL) rep->verdict = (v); } while (0)
#define SHSTK_LINE(v) do { if (rep != NULL) rep->shstk_line = (v); } while (0)
    if (rep != NULL) {
        rep->ibt = ibt;
        rep->shstk = shstk;
        rep->checked = checked;
        rep->misses = misses;
        rep->fde_entries = nfde;
        rep->fde_pads = fde_pads;
    }
    if (checked == 0) {
        ENDBR_VERDICT("no-targets");
        EPRINT("ENDBR64: no indirect branch targets evidenced; "
            "nothing to check\n");
        rc = 0;
    } else if (ibt) {
        if (misses == 0) {
            ENDBR_VERDICT("ibt-complete");
            EPRINT("ENDBR64: IBT property note present; all %zu indirect "
                "branch targets land on ENDBR64\n", checked);
        } else {
            ENDBR_VERDICT("ibt-missing");
            EPRINT("ENDBR64: IBT property note present; %zu of %zu indirect "
                "branch targets missing ENDBR64 (#CP fault when IBT is "
                "enforced)\n", misses, checked);
        }
        rc = (int) misses;
    } else if (crt_pads_only) {
        ENDBR_VERDICT("crt-pads-only");
        // Every pad sits on a startup entry, some target is bare, and
        // fewer than 5% of the function entries begin with ENDBR64: the C
        // runtime's prebuilt objects brought their pads to a binary whose
        // own code has none. Both tests are needed. A stripped executable
        // can evidence little beyond its startup entries, so the targets
        // alone cannot tell this from a lost marker -- GRUB's tools pad
        // 61-76% of their entries and lose the marker to one bare
        // object, busybox pads 59% -- and the entries alone ignore the
        // targets. Calibrated on 9,021 Fedora 45 and Ubuntu 26.10 ELF
        // files, the share is bimodal: 0-1.9% for Rust, Go and the
        // browser builds that land here, 11.5% and up for every binary
        // built with -fcf-protection. Without .eh_frame the verdict stays
        // annotation-lost. No finding: the binary never claimed IBT and
        // its code is consistent with that.
        EPRINT("ENDBR64: no IBT in the property note; only startup "
            "entries carry ENDBR64 (%zu of %zu indirect branch targets, "
            "%zu of %zu .eh_frame function entries): the C runtime's pads "
            "in a binary not built with IBT\n", checked - misses,
            checked, fde_pads, nfde);
        rc = 0;
    } else if (misses < checked) {
        ENDBR_VERDICT("annotation-lost");
        EPRINT("ENDBR64: no IBT in the property note, but %zu of %zu "
            "indirect branch targets begin with ENDBR64 (IBT annotation "
            "lost at link?)\n", checked - misses, checked);
        if (misses > 0 && !verbose) {
            EPRINT("  (pass -v to list the %zu targets without one)\n",
                misses);
        }
        rc = (int) misses + 1;
    } else {
        ENDBR_VERDICT("not-ibt");
        EPRINT("ENDBR64: no IBT in the property note and no ENDBR64 "
            "landing pads; not an IBT binary\n");
        rc = 0;
    }

    // The same FEATURE_1_AND word carries the shadow-stack bit, and
    // -fcf-protection=full emits both, so an asymmetric declaration earns a
    // line. Calibration across 3,203 /usr/lib64 library files: 3,120
    // declare both, none declare IBT alone, 18 declare SHSTK alone -- all
    // media/JIT libraries (the ffmpeg family, dav1d, x264, libass, LuaJIT)
    // whose hand-written assembly emits an SHSTK-only note: its returns
    // stay paired but its entries lack pads, and under the linker's AND an
    // SHSTK-only output proves every object declared SHSTK while at least
    // one withheld IBT. Each such library pairs this line with the
    // annotation-lost verdict above. Informational only, never the exit
    // status: SHSTK -- unlike IBT -- leaves nothing in the instruction
    // stream to verify, and even a shadow-stack-incompatible idiom is not
    // statically recognizable (glibc's setcontext ends in the classic
    // push-and-ret yet takes an RSTORSSP path first when a shadow stack is
    // live -- a runtime feature gate no instruction matcher can see). In
    // the annotation-lost verdict the pads evidence branch protection only,
    // so the SHSTK line states the bit's absence without claiming a loss.
    if (ibt && shstk) {
        SHSTK_LINE("with-ibt");
        EPRINT("SHSTK: shadow stack declared alongside IBT\n");
    } else if (ibt) {
        SHSTK_LINE("missing-despite-ibt");
        EPRINT("SHSTK: no shadow stack in the property note despite IBT "
            "(branch-only -fcf-protection?)\n");
    } else if (shstk) {
        SHSTK_LINE("without-ibt");
        EPRINT("SHSTK: shadow stack declared without IBT (SHSTK-only asm "
            "in the link, or return-only -fcf-protection?)\n");
    } else if (checked != 0 && misses < checked && !crt_pads_only) {
        SHSTK_LINE("absent");
        EPRINT("SHSTK: no shadow stack in the property note\n");
    }
#undef EPRINT
#undef ENDBR_VERDICT
#undef SHSTK_LINE

out:
    if (exec_bufs != NULL) {
        for (uint64_t i = 0; i < shnum; ++i) {
            free(exec_bufs[i]);
        }
    }
    free(exec_bufs);
    free(fentry);
    free(dynstr);
    free(dynsym);
    free(targets.v);
    free(sh);
    return rc;
}

// Count the IFUNC resolvers the binary defines -- its runtime CPU-dispatch
// surface, printed beside the ISA census so a baseline-built binary with
// dispatched fast paths (glibc) reads differently from one compiled wholesale
// for a level. A resolver is an address, not a name: glibc's .symtab spells
// its 55 resolvers with 141 STT_GNU_IFUNC symbols (memcpy, __memcpy, ...),
// so the count is of distinct addresses. And stripping must not change it:
// .dynsym holds only the exported ones (54 of glibc's 55), but every
// internal resolver a call reaches is the addend of an R_X86_64_IRELATIVE
// relocation, which the loader needs and strip keeps. The union of the
// symbol tables and those addends gives the same 55 with or without .symtab.
// In a relocatable object a symbol's value is section-relative, so there the
// section index is part of the key. Returns -1 after printing on a malformed
// table.
struct ifunc_key {
    uint64_t shndx;     // 0 in a linked image, whose values are addresses
    uint64_t addr;
};

static int ifunc_key_cmp(const void *a, const void *b)
{
    const struct ifunc_key *ka = a, *kb = b;
    if (ka->shndx != kb->shndx) {
        return ka->shndx < kb->shndx ? -1 : 1;
    }
    return ka->addr < kb->addr ? -1 : ka->addr > kb->addr ? 1 : 0;
}

static long count_ifuncs(FILE *f, const char *path, const Elf64_Ehdr *ehdr,
                         uint64_t shnum, uint64_t file_size)
{
    struct ifunc_key *keys = NULL;
    size_t nkeys = 0, cap = 0;
    long rc = -1;
    for (uint64_t i = 0; i < shnum; ++i) {
        Elf64_Shdr shdr;
        if (!read_at(f, (long) (ehdr->e_shoff + i * sizeof(shdr)), &shdr,
                     sizeof(shdr))) {
            fprintf(stderr, "%s: failed to read section header %lu\n", path,
                (unsigned long) i);
            goto out;
        }
        bool symtab = shdr.sh_type == SHT_DYNSYM || shdr.sh_type == SHT_SYMTAB;
        if (!symtab && shdr.sh_type != SHT_RELA) {
            continue;
        }
        size_t entsize = symtab ? sizeof(Elf64_Sym) : sizeof(Elf64_Rela);
        if (shdr.sh_entsize != entsize) {
            fprintf(stderr, "%s: unexpected %s entry size %lu\n", path,
                symtab ? "symbol table" : "relocation",
                (unsigned long) shdr.sh_entsize);
            goto out;
        }
        if (shdr.sh_offset > file_size ||
            shdr.sh_size > file_size - shdr.sh_offset) {
            fprintf(stderr, "%s: %s out of bounds\n", path,
                symtab ? "symbol table" : "relocation section");
            goto out;
        }
        size_t n = shdr.sh_size / entsize;
        if (n == 0) {
            continue;
        }
        void *tab = malloc(shdr.sh_size);
        if (tab == NULL) {
            fprintf(stderr, "%s: failed to allocate %lu bytes\n", path,
                (unsigned long) shdr.sh_size);
            goto out;
        }
        if (!read_at(f, (long) shdr.sh_offset, tab, shdr.sh_size)) {
            fprintf(stderr, "%s: failed to read the %s\n", path,
                symtab ? "symbol table" : "relocations");
            free(tab);
            goto out;
        }
        for (size_t s = 0; s < n; ++s) {
            struct ifunc_key k;
            if (symtab) {
                const Elf64_Sym *y = (const Elf64_Sym *) tab + s;
                if (ELF64_ST_TYPE(y->st_info) != STT_GNU_IFUNC ||
                    y->st_shndx == SHN_UNDEF) {
                    continue;
                }
                k.shndx = ehdr->e_type == ET_REL ? y->st_shndx : 0;
                k.addr = y->st_value;
            } else {
                const Elf64_Rela *r = (const Elf64_Rela *) tab + s;
                if (ehdr->e_type == ET_REL ||
                    ELF64_R_TYPE(r->r_info) != R_X86_64_IRELATIVE) {
                    continue;
                }
                k.shndx = 0;
                k.addr = (uint64_t) r->r_addend;
            }
            if (nkeys == cap) {
                size_t c = cap == 0 ? 64 : cap * 2;
                struct ifunc_key *g = realloc(keys, c * sizeof(*keys));
                if (g == NULL) {
                    fprintf(stderr, "%s: failed to allocate the IFUNC "
                        "table\n", path);
                    free(tab);
                    goto out;
                }
                keys = g;
                cap = c;
            }
            keys[nkeys++] = k;
        }
        free(tab);
    }
    if (nkeys != 0) {
        qsort(keys, nkeys, sizeof(*keys), ifunc_key_cmp);
    }
    rc = 0;
    for (size_t k = 0; k < nkeys; ++k) {
        if (k == 0 || ifunc_key_cmp(&keys[k - 1], &keys[k]) != 0) {
            ++rc;
        }
    }
out:
    free(keys);
    return rc;
}

// ==== code evidence for the census ===================================
//
// Ranges of bytes the toolchain recorded as code: sized STT_FUNC symbols
// from .symtab and .dynsym, .eh_frame FDE pc-ranges, and Go pclntab
// function boundaries (see the section below). The census
// labels tallies against these (see x86lint_census_set_evidence);
// tools/cohere is the measurement that put this here after every cheap
// coherence heuristic failed. Collection is best-effort by design --
// evidence is optional metadata, so a malformed table or an exotic
// pointer encoding ends or skips parsing rather than failing the run,
// and whatever was gathered before still labels (missing evidence only
// widens the honest "no toolchain claim" bucket).

static bool evidence_push(struct evidence_build *b, uint64_t start,
                          uint64_t end)
{
    if (end <= start) {
        return true;
    }
    if (b->n == b->cap) {
        size_t cap = b->cap == 0 ? 64 : b->cap * 2;
        x86lint_evidence_range *r = realloc(b->r, cap * sizeof(*r));
        if (r == NULL) {
            return false;
        }
        b->r = r;
        b->cap = cap;
    }
    b->r[b->n].start = start;
    b->r[b->n].end = end;
    b->n++;
    return true;
}

static bool read_uleb(const uint8_t *buf, uint64_t limit, uint64_t *off,
                      uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    while (*off < limit && shift < 64) {
        uint8_t byte = buf[(*off)++];
        v |= (uint64_t) (byte & 0x7f) << shift;
        if ((byte & 0x80) == 0) {
            *out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool read_sleb(const uint8_t *buf, uint64_t limit, uint64_t *off,
                      int64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    while (*off < limit && shift < 64) {
        uint8_t byte = buf[(*off)++];
        v |= (uint64_t) (byte & 0x7f) << shift;
        shift += 7;
        if ((byte & 0x80) == 0) {
            if (shift < 64 && (byte & 0x40) != 0) {
                v |= ~UINT64_C(0) << shift;
            }
            *out = (int64_t) v;
            return true;
        }
    }
    return false;
}

// One DW_EH_PE-encoded pointer at buf[*off], advancing past it. `pc` is
// the vaddr of the field, the base pcrel values are relative to. Only
// the encodings compilers emit into .eh_frame are supported: the fixed
// and LEB formats with absolute or pcrel application. Anything else
// (datarel, aligned, indirect) returns false and the caller skips the
// entry -- conservative, never wrong.
static bool read_eh_pointer(const uint8_t *buf, uint64_t limit,
                            uint64_t *off, uint8_t enc, uint64_t pc,
                            uint64_t *out)
{
    if (enc == 0xff) {          // DW_EH_PE_omit
        return false;
    }
    uint64_t v;
    switch (enc & 0x0f) {
    case 0x00:                  // absptr
    case 0x04:                  // udata8
    case 0x0c: {                // sdata8
        if (limit - *off < 8 || *off > limit) {
            return false;
        }
        memcpy(&v, buf + *off, 8);
        *off += 8;
        break;
    }
    case 0x01: {                // uleb128
        if (!read_uleb(buf, limit, off, &v)) {
            return false;
        }
        break;
    }
    case 0x09: {                // sleb128
        int64_t sv;
        if (!read_sleb(buf, limit, off, &sv)) {
            return false;
        }
        v = (uint64_t) sv;
        break;
    }
    case 0x02: {                // udata2
        uint16_t u;
        if (limit - *off < 2 || *off > limit) {
            return false;
        }
        memcpy(&u, buf + *off, 2);
        *off += 2;
        v = u;
        break;
    }
    case 0x0a: {                // sdata2
        int16_t s;
        if (limit - *off < 2 || *off > limit) {
            return false;
        }
        memcpy(&s, buf + *off, 2);
        *off += 2;
        v = (uint64_t) (int64_t) s;
        break;
    }
    case 0x03: {                // udata4
        uint32_t u;
        if (limit - *off < 4 || *off > limit) {
            return false;
        }
        memcpy(&u, buf + *off, 4);
        *off += 4;
        v = u;
        break;
    }
    case 0x0b: {                // sdata4
        int32_t s;
        if (limit - *off < 4 || *off > limit) {
            return false;
        }
        memcpy(&s, buf + *off, 4);
        *off += 4;
        v = (uint64_t) (int64_t) s;
        break;
    }
    default:
        return false;
    }
    switch (enc & 0x70) {
    case 0x00:                  // absolute
        break;
    case 0x10:                  // pcrel
        v += pc;
        break;
    default:
        return false;
    }
    if ((enc & 0x80) != 0) {    // indirect
        return false;
    }
    *out = v;
    return true;
}

// Walk .eh_frame collecting FDE pc-ranges. Each entry is {u32 length,
// u32 id, ...}: id 0 is a CIE, whose augmentation string dictates how
// its FDEs encode their pointers; any other id is an FDE whose id field
// points back that many bytes to its CIE. Returns the FDE count parsed.
// Whether an FDE's code starts inside a frame: its CFA rules, before the
// first advance, set the CFA to anything but the entry's rsp+8. That is a
// fragment of a hot/cold split -- GCC's `foo.cold` FDE opens with
// DW_CFA_def_cfa_offset 16 and the like, being the far half of a function
// already in its frame -- and the stripped binary's only witness of one.
// `off` is just past the FDE's address range. Anything unrecognized ends the
// scan with "no", the reading every ordinary function gets.
static bool fde_starts_in_frame(const uint8_t *buf, uint64_t next,
                                uint64_t off, bool z)
{
    uint64_t v, w;
    int64_t sv;
    if (z && (!read_uleb(buf, next, &off, &v) || v > next - off)) {
        return false;
    }
    if (z) {
        off += v;                   // the augmentation data (LSDA pointer)
    }
    while (off < next) {
        uint8_t op = buf[off++];
        if ((op & 0xc0) == 0x40 || op == 0x02 || op == 0x03 || op == 0x04) {
            return false;           // an advance: the entry rules are done
        }
        if ((op & 0xc0) == 0x80) {  // DW_CFA_offset reg, uleb
            if (!read_uleb(buf, next, &off, &v)) {
                return false;
            }
            continue;
        }
        if ((op & 0xc0) == 0xc0) {  // DW_CFA_restore reg
            continue;
        }
        switch (op) {
        case 0x00:                  // nop
        case 0x0a:                  // remember_state
        case 0x0b:                  // restore_state
            break;
        case 0x0e:                  // def_cfa_offset
            if (!read_uleb(buf, next, &off, &v)) {
                return false;
            }
            if (v != 8) {
                return true;
            }
            break;
        case 0x13:                  // def_cfa_offset_sf
            if (!read_sleb(buf, next, &off, &sv)) {
                return false;
            }
            return true;            // never the entry's plain rsp+8
        case 0x0c:                  // def_cfa reg, offset
            if (!read_uleb(buf, next, &off, &v) ||
                !read_uleb(buf, next, &off, &w)) {
                return false;
            }
            if (v != 7 || w != 8) {
                return true;
            }
            break;
        case 0x0d:                  // def_cfa_register
            if (!read_uleb(buf, next, &off, &v)) {
                return false;
            }
            if (v != 7) {
                return true;
            }
            break;
        case 0x05:                  // offset_extended reg, uleb
        case 0x09:                  // register reg, reg
            if (!read_uleb(buf, next, &off, &v) ||
                !read_uleb(buf, next, &off, &w)) {
                return false;
            }
            break;
        case 0x11:                  // offset_extended_sf reg, sleb
            if (!read_uleb(buf, next, &off, &v) ||
                !read_sleb(buf, next, &off, &sv)) {
                return false;
            }
            break;
        case 0x06:                  // restore_extended
        case 0x07:                  // undefined
        case 0x08:                  // same_value
        case 0x2e:                  // GNU_args_size
            if (!read_uleb(buf, next, &off, &v)) {
                return false;
            }
            break;
        default:
            return false;
        }
    }
    return false;
}

static size_t parse_eh_frame_fragments(const uint8_t *buf, uint64_t size,
                                       uint64_t sec_vaddr,
                                       struct evidence_build *b,
                                       struct evidence_build *fragments)
{
    struct {
        uint64_t off;
        uint8_t enc;
        bool usable;
        bool z;         // FDEs carry an augmentation length
    } cies[64];
    size_t ncies = 0;
    size_t nfdes = 0;

    uint64_t off = 0;
    while (off + 8 <= size) {
        uint32_t len32;
        memcpy(&len32, buf + off, 4);
        off += 4;
        if (len32 == 0) {           // terminator
            break;
        }
        if (len32 == 0xffffffffu) { // 64-bit DWARF: unseen in .eh_frame
            break;
        }
        if (len32 > size - off) {
            break;
        }
        uint64_t next = off + len32;
        uint64_t id_off = off;
        uint32_t id;
        if (next - off < 4) {
            break;
        }
        memcpy(&id, buf + off, 4);
        off += 4;

        if (id == 0) {
            // CIE: dig the 'R' (FDE pointer encoding) out of the
            // augmentation, defaulting to absptr when there is none.
            uint8_t enc = 0x00;
            bool usable = true;
            if (off >= next) {
                break;
            }
            uint8_t version = buf[off++];
            if (version != 1 && version != 3 && version != 4) {
                usable = false;
            }
            const uint8_t *nul = memchr(buf + off, 0, next - off);
            if (nul == NULL) {
                break;
            }
            const char *aug = (const char *) buf + off;
            off = (uint64_t) (nul - buf) + 1;
            if (usable && version == 4) {
                if (next - off < 2 || buf[off + 1] != 0) {
                    usable = false;     // segmented: not supported
                } else {
                    off += 2;           // address_size, segment_size
                }
            }
            uint64_t uleb;
            int64_t sleb;
            if (usable &&
                (!read_uleb(buf, next, &off, &uleb) ||      // code align
                 !read_sleb(buf, next, &off, &sleb))) {     // data align
                usable = false;
            }
            if (usable) {               // return-address register
                if (version == 1) {
                    if (off >= next) {
                        usable = false;
                    } else {
                        off++;
                    }
                } else if (!read_uleb(buf, next, &off, &uleb)) {
                    usable = false;
                }
            }
            if (usable && aug[0] == 'z') {
                uint64_t aug_len;
                if (!read_uleb(buf, next, &off, &aug_len) ||
                    aug_len > next - off) {
                    usable = false;
                }
                for (const char *a = aug + 1; usable && *a != '\0'; ++a) {
                    switch (*a) {
                    case 'R':
                        if (off >= next) {
                            usable = false;
                        } else {
                            enc = buf[off++];
                        }
                        break;
                    case 'L':
                        if (off >= next) {
                            usable = false;
                        } else {
                            off++;      // LSDA encoding byte
                        }
                        break;
                    case 'P': {
                        // Personality: an encoding byte then a pointer
                        // in that encoding, skipped by reading it. C++
                        // encodes it indirect (0x9b: through a DW.ref
                        // slot), which read_eh_pointer refuses because it
                        // cannot follow the slot; nothing here needs the
                        // value, so read it without the indirection.
                        // Refusing it dropped every FDE of the CIE -- every
                        // function with a landing pad, half of Ubuntu's
                        // stripped cmake.
                        if (off >= next) {
                            usable = false;
                            break;
                        }
                        uint8_t penc = buf[off++];
                        uint64_t ignored;
                        if (!read_eh_pointer(buf, next, &off, penc & 0x7f,
                                             sec_vaddr + off, &ignored)) {
                            usable = false;
                        }
                        break;
                    }
                    case 'S':           // signal frame
                    case 'B':           // BTI/PAuth markers
                        break;
                    default:
                        usable = false;
                    }
                }
            } else if (usable && aug[0] != '\0') {
                usable = false;         // legacy "eh" augmentation
            }
            if (ncies < sizeof(cies) / sizeof(cies[0])) {
                cies[ncies].off = id_off - 4;   // CIE starts at its length
                cies[ncies].enc = enc;
                cies[ncies].usable = usable;
                cies[ncies].z = aug[0] == 'z';
                ncies++;
            }
        } else {
            // FDE: its id field holds the distance back to its CIE.
            uint64_t cie_off;
            if ((uint64_t) id > id_off) {
                off = next;
                continue;
            }
            cie_off = id_off - id;
            uint8_t enc = 0x00;
            bool usable = false;
            bool z = false;
            for (size_t c = 0; c < ncies; ++c) {
                if (cies[c].off == cie_off) {
                    enc = cies[c].enc;
                    usable = cies[c].usable;
                    z = cies[c].z;
                    break;
                }
            }
            uint64_t loc;
            uint64_t range;
            if (usable &&
                read_eh_pointer(buf, next, &off, enc, sec_vaddr + off,
                                &loc) &&
                // address_range shares the format but is an absolute
                // count: mask the application bits off.
                read_eh_pointer(buf, next, &off, enc & 0x0f,
                                sec_vaddr + off, &range) &&
                range < UINT64_MAX - loc) {
                if (!evidence_push(b, loc, loc + range)) {
                    return nfdes;
                }
                nfdes++;
                if (fragments != NULL &&
                    fde_starts_in_frame(buf, next, off, z) &&
                    !evidence_push(fragments, loc, loc + range)) {
                    return nfdes;
                }
            }
        }
        off = next;
    }
    return nfdes;
}

// ==== unwind tables for the correctness class ==========================
//
// Each FDE's call-frame program run to a table of rows, pc -> where the
// canonical frame address is, for x86lint_unwind_check to hold against the
// code. Of the register rules only their presence is kept: which of the
// sixteen general registers the table accounts for.

struct unwind_fde {
    uint64_t start;
    uint64_t end;
    size_t first_row;
    size_t nrows;
};

struct unwind_tables {
    struct unwind_fde *fdes;
    size_t nfdes, fde_cap;
    x86lint_cfa_row *rows;
    size_t nrows, row_cap;
};

struct cfa_state {
    uint64_t reg;
    int64_t offset;
    bool expr;          // a DW_CFA_def_cfa_expression is in force
    uint16_t saved;     // registers with a rule, by DWARF number
    uint16_t initial;   // the same as the CIE leaves it, for DW_CFA_restore
};

// DWARF register `reg` gains a rule, or loses it for the CIE's.
static void cfa_rule(struct cfa_state *st, uint64_t reg, bool restore)
{
    if (reg >= 16) {
        return;
    }
    uint16_t bit = (uint16_t) (1u << reg);
    if (restore) {
        st->saved = (uint16_t) ((st->saved & ~bit) | (st->initial & bit));
    } else {
        st->saved |= bit;
    }
}

static bool unwind_push_row(struct unwind_tables *t, uint64_t pc,
                            const struct cfa_state *st)
{
    if (t->nrows == t->row_cap) {
        size_t cap = t->row_cap != 0 ? 2 * t->row_cap : 1024;
        x86lint_cfa_row *grown = realloc(t->rows, cap * sizeof(*grown));
        if (grown == NULL) {
            return false;
        }
        t->rows = grown;
        t->row_cap = cap;
    }
    t->rows[t->nrows].pc = pc;
    t->rows[t->nrows].offset = st->offset;
    t->rows[t->nrows].base = st->expr ? X86LINT_CFA_OTHER
        : st->reg == 7 ? X86LINT_CFA_RSP                    // DWARF 7: rsp
        : st->reg == 6 ? X86LINT_CFA_RBP                    // DWARF 6: rbp
        : X86LINT_CFA_OTHER;
    t->rows[t->nrows].saved = st->saved;
    t->nrows++;
    return true;
}

// Run the call-frame instructions in buf[off, end). With `t` set, a row is
// recorded for *loc each time the location advances, and the caller records
// the last. False on anything unrecognized, and the FDE is then dropped:
// a table half understood is worse than none.
static bool run_cfa_program(const uint8_t *buf, uint64_t off, uint64_t end,
                            uint64_t code_align, int64_t data_align,
                            struct cfa_state *st, struct unwind_tables *t,
                            uint64_t *loc)
{
    struct cfa_state stack[16];
    size_t depth = 0;
    while (off < end) {
        uint8_t op = buf[off++];
        uint64_t u, v;
        int64_t sv;
        uint64_t advance = 0;
        bool advanced = false;
        if ((op & 0xc0) == 0x40) {              // DW_CFA_advance_loc
            advance = op & 0x3f;
            advanced = true;
        } else if ((op & 0xc0) == 0x80) {       // DW_CFA_offset
            if (!read_uleb(buf, end, &off, &u)) {
                return false;
            }
            cfa_rule(st, op & 0x3f, false);
        } else if ((op & 0xc0) == 0xc0) {       // DW_CFA_restore
            cfa_rule(st, op & 0x3f, true);
        } else {
            switch (op) {
            case 0x00:                          // nop
            case 0x2d:                          // GNU_window_save
                break;
            case 0x02:                          // advance_loc1
                if (end - off < 1) {
                    return false;
                }
                advance = buf[off];
                off += 1;
                advanced = true;
                break;
            case 0x03: {                        // advance_loc2
                uint16_t a;
                if (end - off < 2) {
                    return false;
                }
                memcpy(&a, buf + off, 2);
                off += 2;
                advance = a;
                advanced = true;
                break;
            }
            case 0x04: {                        // advance_loc4
                uint32_t a;
                if (end - off < 4) {
                    return false;
                }
                memcpy(&a, buf + off, 4);
                off += 4;
                advance = a;
                advanced = true;
                break;
            }
            case 0x07:                          // undefined
                if (!read_uleb(buf, end, &off, &u)) {
                    return false;
                }
                if (u == 16) {
                    // The return address has no value: the outermost frame
                    // (_start, a thread's entry, the child side of clone),
                    // where unwinding stops and the CFA means nothing.
                    return false;
                }
                cfa_rule(st, u, false);
                break;
            case 0x06:                          // restore_extended
            case 0x08:                          // same_value
            case 0x2e:                          // GNU_args_size
                if (!read_uleb(buf, end, &off, &u)) {
                    return false;
                }
                if (op == 0x06) {
                    cfa_rule(st, u, true);
                } else if (op == 0x08 && u < 16) {
                    st->saved &= (uint16_t) ~(1u << u);
                }
                break;
            case 0x05:                          // offset_extended
            case 0x09:                          // register
            case 0x14:                          // val_offset
            case 0x2f:                          // GNU_negative_offset_extended
                if (!read_uleb(buf, end, &off, &u) ||
                    !read_uleb(buf, end, &off, &v)) {
                    return false;
                }
                cfa_rule(st, u, false);
                if (op == 0x09) {
                    // "u's value is in v": the table knows v was taken
                    // over, which is all the check asks of it.
                    cfa_rule(st, v, false);
                }
                break;
            case 0x11:                          // offset_extended_sf
            case 0x15:                          // val_offset_sf
                if (!read_uleb(buf, end, &off, &u) ||
                    !read_sleb(buf, end, &off, &sv)) {
                    return false;
                }
                cfa_rule(st, u, false);
                break;
            case 0x0a:                          // remember_state
                if (depth == sizeof(stack) / sizeof(stack[0])) {
                    return false;
                }
                stack[depth++] = *st;
                break;
            case 0x0b:                          // restore_state
                if (depth == 0) {
                    return false;
                }
                *st = stack[--depth];
                break;
            case 0x0c:                          // def_cfa
                if (!read_uleb(buf, end, &off, &u) ||
                    !read_uleb(buf, end, &off, &v) || v > INT64_MAX) {
                    return false;
                }
                st->reg = u;
                st->offset = (int64_t) v;
                st->expr = false;
                break;
            case 0x12:                          // def_cfa_sf
                if (!read_uleb(buf, end, &off, &u) ||
                    !read_sleb(buf, end, &off, &sv)) {
                    return false;
                }
                st->reg = u;
                st->offset = sv * data_align;
                st->expr = false;
                break;
            case 0x0d:                          // def_cfa_register
                if (!read_uleb(buf, end, &off, &u) || st->expr) {
                    return false;
                }
                st->reg = u;
                break;
            case 0x0e:                          // def_cfa_offset
                if (!read_uleb(buf, end, &off, &u) || u > INT64_MAX ||
                    st->expr) {
                    return false;
                }
                st->offset = (int64_t) u;
                break;
            case 0x13:                          // def_cfa_offset_sf
                if (!read_sleb(buf, end, &off, &sv) || st->expr) {
                    return false;
                }
                st->offset = sv * data_align;
                break;
            case 0x0f:                          // def_cfa_expression
                if (!read_uleb(buf, end, &off, &u) || u > end - off) {
                    return false;
                }
                off += u;
                st->expr = true;
                break;
            case 0x10:                          // expression
            case 0x16:                          // val_expression
                if (!read_uleb(buf, end, &off, &u) ||
                    !read_uleb(buf, end, &off, &v) || v > end - off) {
                    return false;
                }
                off += v;
                cfa_rule(st, u, false);
                break;
            default:                            // set_loc and the unknown
                return false;
            }
        }
        if (advanced && t != NULL) {
            if (!unwind_push_row(t, *loc, st)) {
                return false;
            }
            *loc += advance * code_align;
        }
    }
    return true;
}

static int unwind_fde_cmp(const void *a, const void *b)
{
    const struct unwind_fde *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start;
}

// Walk .eh_frame as parse_eh_frame_fragments does, keeping what that one
// reads past: each CIE's alignment factors and initial instructions, and
// each FDE's program.
static void parse_eh_frame_cfa(const uint8_t *buf, uint64_t size,
                               uint64_t sec_vaddr, struct unwind_tables *t)
{
    struct cie {
        uint64_t off;
        uint64_t init_off, init_end;
        uint64_t code_align;
        int64_t data_align;
        uint8_t enc;
        bool z;
    } *cies = NULL;
    size_t ncies = 0, cie_cap = 0, last = 0;

    uint64_t off = 0;
    while (off + 8 <= size) {
        uint32_t len32;
        memcpy(&len32, buf + off, 4);
        off += 4;
        if (len32 == 0 || len32 == 0xffffffffu || len32 > size - off ||
            len32 < 4) {
            break;
        }
        uint64_t next = off + len32;
        uint64_t id_off = off;
        uint32_t id;
        memcpy(&id, buf + off, 4);
        off += 4;

        if (id == 0) {
            struct cie c = {id_off - 4, 0, 0, 1, 1, 0x00, false};
            bool usable = off < next;
            uint8_t version = usable ? buf[off++] : 0;
            usable = usable && (version == 1 || version == 3 || version == 4);
            const uint8_t *nul = usable ? memchr(buf + off, 0, next - off)
                                        : NULL;
            if (nul == NULL) {
                off = next;
                continue;
            }
            const char *aug = (const char *) buf + off;
            off = (uint64_t) (nul - buf) + 1;
            if (version == 4) {
                if (next - off < 2 || buf[off + 1] != 0) {
                    usable = false;
                } else {
                    off += 2;
                }
            }
            uint64_t ra;
            usable = usable && read_uleb(buf, next, &off, &c.code_align) &&
                read_sleb(buf, next, &off, &c.data_align);
            if (usable && version == 1) {
                usable = off < next;
                off++;
            } else if (usable) {
                usable = read_uleb(buf, next, &off, &ra);
            }
            if (usable && aug[0] == 'z') {
                uint64_t aug_len;
                c.z = true;
                if (!read_uleb(buf, next, &off, &aug_len) ||
                    aug_len > next - off) {
                    usable = false;
                }
                uint64_t aug_end = off + (usable ? aug_len : 0);
                for (const char *a = aug + 1; usable && *a != '\0'; ++a) {
                    uint64_t ignored;
                    switch (*a) {
                    case 'R':
                        usable = off < aug_end;
                        if (usable) {
                            c.enc = buf[off++];
                        }
                        break;
                    case 'L':
                        usable = off < aug_end;
                        off++;
                        break;
                    case 'P':
                        usable = off < aug_end;
                        if (usable) {
                            uint8_t penc = buf[off++];
                            usable = read_eh_pointer(buf, aug_end, &off,
                                penc & 0x7f, sec_vaddr + off, &ignored);
                        }
                        break;
                    case 'S':
                    case 'B':
                        break;
                    default:
                        usable = false;
                    }
                }
                off = aug_end;
            } else if (usable && aug[0] != '\0') {
                usable = false;
            }
            if (usable) {
                c.init_off = off;
                c.init_end = next;
                if (ncies == cie_cap) {
                    size_t cap = cie_cap != 0 ? 2 * cie_cap : 16;
                    struct cie *grown = realloc(cies, cap * sizeof(*grown));
                    if (grown == NULL) {
                        break;
                    }
                    cies = grown;
                    cie_cap = cap;
                }
                cies[ncies++] = c;
            }
        } else if ((uint64_t) id <= id_off) {
            uint64_t cie_off = id_off - id;
            const struct cie *c = NULL;
            if (last < ncies && cies[last].off == cie_off) {
                c = &cies[last];
            } else {
                for (size_t k = 0; k < ncies; ++k) {
                    if (cies[k].off == cie_off) {
                        c = &cies[k];
                        last = k;
                        break;
                    }
                }
            }
            uint64_t loc, range, aug_len;
            if (c != NULL &&
                read_eh_pointer(buf, next, &off, c->enc, sec_vaddr + off,
                                &loc) &&
                read_eh_pointer(buf, next, &off, c->enc & 0x0f,
                                sec_vaddr + off, &range) &&
                range != 0 && range < UINT64_MAX - loc &&
                (!c->z || (read_uleb(buf, next, &off, &aug_len) &&
                           aug_len <= next - off))) {
                if (c->z) {
                    off += aug_len;
                }
                struct cfa_state st = {0, 0, true};
                size_t first = t->nrows;
                uint64_t cur = loc;
                if (run_cfa_program(buf, c->init_off, c->init_end,
                        c->code_align, c->data_align, &st, NULL, &cur) &&
                    ((st.initial = st.saved), true) &&
                    run_cfa_program(buf, off, next, c->code_align,
                        c->data_align, &st, t, &cur) &&
                    unwind_push_row(t, cur, &st)) {
                    if (t->nfdes == t->fde_cap) {
                        size_t cap = t->fde_cap != 0 ? 2 * t->fde_cap : 256;
                        struct unwind_fde *grown =
                            realloc(t->fdes, cap * sizeof(*grown));
                        if (grown == NULL) {
                            t->nrows = first;
                            break;
                        }
                        t->fdes = grown;
                        t->fde_cap = cap;
                    }
                    t->fdes[t->nfdes].start = loc;
                    t->fdes[t->nfdes].end = loc + range;
                    t->fdes[t->nfdes].first_row = first;
                    t->fdes[t->nfdes].nrows = t->nrows - first;
                    t->nfdes++;
                } else {
                    t->nrows = first;
                }
            }
        }
        off = next;
    }
    free(cies);
}

static size_t parse_eh_frame(const uint8_t *buf, uint64_t size,
                             uint64_t sec_vaddr, struct evidence_build *b)
{
    return parse_eh_frame_fragments(buf, size, sec_vaddr, b, NULL);
}

// Sized function symbols from one symbol table section.
static size_t evidence_from_symtab(FILE *f, const Elf64_Shdr *shdr,
                                   uint64_t file_size,
                                   struct evidence_build *b)
{
    if (shdr->sh_entsize != sizeof(Elf64_Sym)) {
        return 0;
    }
    uint8_t *raw = load_section(f, shdr, file_size);
    if (raw == NULL) {
        return 0;
    }
    const Elf64_Sym *syms = (const Elf64_Sym *) raw;
    size_t nsyms = shdr->sh_size / sizeof(Elf64_Sym);
    size_t pushed = 0;
    for (size_t s = 0; s < nsyms; ++s) {
        unsigned type = ELF64_ST_TYPE(syms[s].st_info);
        if ((type != STT_FUNC && type != STT_GNU_IFUNC) ||
            syms[s].st_shndx == SHN_UNDEF || syms[s].st_value == 0 ||
            syms[s].st_size == 0 ||
            syms[s].st_size > UINT64_MAX - syms[s].st_value) {
            continue;
        }
        if (!evidence_push(b, syms[s].st_value,
                           syms[s].st_value + syms[s].st_size)) {
            break;
        }
        pushed++;
    }
    free(raw);
    return pushed;
}

// ==== Go pclntab evidence ============================================
//
// Go binaries carry runtime.pclntab, the runtime's own function table.
// It survives `strip` because traceback needs it at run time, so a
// stripped Go binary -- which loses both its symbol tables and (having
// no DWARF unwinder) carries no .eh_frame worth trusting -- still
// evidences every function boundary. Layout follows the magic in the
// first word (src/debug/gosym/pclntab.go is the reference): Go
// 1.2-1.15 (0xfffffffb) and 1.16-1.17 (0xfffffffa) store absolute
// entry vaddrs as uintptr pairs; 1.18+ (0xfffffff0; 0xfffffff1 from
// 1.20) stores u32 offsets from the textStart header field. The
// functab is nfunc (entry, funcoff) pairs plus one lone sentinel entry
// marking the end of the last function, so function i spans entry[i]
// to entry[i+1] -- inter-function padding included, which is fine for
// evidence: the toolchain emitted those bytes deliberately.
//
// The table is found by section name (.gopclntab, the internal
// linker's spelling) or, failing that, by scanning allocated data
// sections for the header byte pattern -- external linking buries the
// table in .data.rel.ro with no section of its own. A hit is believed
// only after full validation: amd64 header fields, in-bounds functab,
// non-decreasing entries, and the whole span inside the executable
// sections. gosym distrusts the stored textStart because a loader may
// rebase the text at run time; here everything is compared against
// vaddrs from the same unloaded file, so it is consistent by
// construction.

static uint32_t read_u32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t read_u64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

// Functab field i (2 per function: entry, funcoff): a vaddr in the
// uintptr eras, an offset from the text base in the u32 era.
static uint64_t pclntab_entry(const uint8_t *ftab, uint64_t entsize,
                              uint64_t i)
{
    return entsize == 8 ? read_u64(ftab + 2 * i * 8)
        : read_u32(ftab + 2 * i * 4);
}

// Does base+entry[k] == pc hold for some function k? Binary search --
// the functab is address-sorted (validated by the caller).
static bool pclntab_has_entry(const uint8_t *ftab, uint64_t entsize,
                              uint64_t nfunc, uint64_t base, uint64_t pc)
{
    uint64_t lo = 0;
    uint64_t hi = nfunc;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t v = base + pclntab_entry(ftab, entsize, mid);
        if (v == pc) {
            return true;
        }
        if (v < pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return false;
}

// Parse one pclntab candidate at tab[0..size), pushing a range per
// function. Returns the count pushed, 0 if any check fails -- nothing
// is pushed until the whole table validates, so a rejected candidate
// leaves no trace. `exec` holds one range per executable section and
// `entry` is e_entry; both serve validation, which is what makes
// believing a data-section scan hit safe.
static size_t pclntab_parse(const uint8_t *tab, uint64_t size,
                            const struct evidence_build *exec,
                            uint64_t entry, struct evidence_build *b)
{
    if (size < 16 || exec->n == 0) {
        return 0;
    }
    uint32_t magic = read_u32(tab);
    if (magic != 0xfffffffb && magic != 0xfffffffa &&
        magic != 0xfffffff0 && magic != 0xfffffff1) {
        return 0;
    }
    // The header tail an amd64 Go toolchain emits: two zero bytes, pc
    // quantum 1, pointer size 8.
    if (tab[4] != 0 || tab[5] != 0 || tab[6] != 1 || tab[7] != 8) {
        return 0;
    }
    // 8-byte header words follow; how many, and where the functab
    // lives, depends on the era. Offsets in the header are relative to
    // the table start.
    uint64_t nwords = magic == 0xfffffffb ? 1 : magic == 0xfffffffa ? 7 : 8;
    if (size - 8 < nwords * 8) {
        return 0;
    }
    uint64_t nfunc = read_u64(tab + 8);
    uint64_t entsize = magic == 0xfffffff0 || magic == 0xfffffff1 ? 4 : 8;
    uint64_t ftab_off;
    uint64_t text_start = 0;
    switch (magic) {
    case 0xfffffffb:            // functab abuts the count word
        ftab_off = 16;
        break;
    case 0xfffffffa:            // header word 6
        ftab_off = read_u64(tab + 8 + 6 * 8);
        break;
    default:                    // header words 2 and 7
        text_start = read_u64(tab + 8 + 2 * 8);
        ftab_off = read_u64(tab + 8 + 7 * 8);
        break;
    }
    // Bound nfunc by what could possibly fit before multiplying, so a
    // forged count cannot wrap the size math.
    if (nfunc == 0 || nfunc > size / (2 * entsize)) {
        return 0;
    }
    uint64_t ftab_size = (2 * nfunc + 1) * entsize;
    if (ftab_off > size || ftab_size > size - ftab_off) {
        return 0;
    }
    const uint8_t *ftab = tab + ftab_off;
    uint64_t prev = 0;
    for (uint64_t i = 0; i <= nfunc; ++i) {
        uint64_t pc = pclntab_entry(ftab, entsize, i);
        if (i != 0 && pc < prev) {
            return 0;
        }
        prev = pc;
    }
    uint64_t first = pclntab_entry(ftab, entsize, 0);
    uint64_t last = prev;

    // Resolve the text base the entries are relative to. The uintptr
    // eras store vaddrs (base 0). The u32 era names its base in the
    // textStart header word -- but only toolchains around Go 1.18
    // stored it; later linkers write 0 there ("unused": the runtime
    // reads moduledata instead), so the base must be recovered. With
    // internal linking runtime.text is exactly a section start, so
    // each executable section's start is a candidate. A candidate is
    // believed when the claimed span fits (the stored word against the
    // hull of executable sections, a recovered section start against
    // that one section -- Go text never straddles sections) and the
    // entry point, when it falls inside the span, is an exact function
    // start: the functab is the complete function list for its text,
    // and this is what rejects a csu-shifted base from external
    // linking, where runtime.text sits behind the host linker's csu
    // code mid-section and no candidate is right (an honest miss).
    uint64_t hull_lo = UINT64_MAX;
    uint64_t hull_hi = 0;
    for (size_t i = 0; i < exec->n; ++i) {
        if (exec->r[i].start < hull_lo) {
            hull_lo = exec->r[i].start;
        }
        if (exec->r[i].end > hull_hi) {
            hull_hi = exec->r[i].end;
        }
    }
    bool have_base = false;
    uint64_t base = 0;
    for (size_t c = 0; !have_base && c < 1 + exec->n; ++c) {
        uint64_t cand;
        uint64_t span_lo;
        uint64_t span_hi;
        if (entsize == 8) {     // vaddrs: base 0 is the only candidate
            if (c == 1) {
                break;
            }
            cand = 0;
            span_lo = hull_lo;
            span_hi = hull_hi;
        } else if (c == 0) {
            cand = text_start;
            span_lo = hull_lo;
            span_hi = hull_hi;
        } else {
            cand = exec->r[c - 1].start;
            span_lo = exec->r[c - 1].start;
            span_hi = exec->r[c - 1].end;
        }
        if (cand > UINT64_MAX - last ||     // a forged base must not wrap
            cand + first < span_lo || cand + last > span_hi) {
            continue;
        }
        if (entry >= cand + first && entry < cand + last &&
            !pclntab_has_entry(ftab, entsize, nfunc, cand, entry)) {
            continue;
        }
        base = cand;
        have_base = true;
    }
    if (!have_base) {
        return 0;
    }

    size_t pushed = 0;
    for (uint64_t i = 0; i < nfunc; ++i) {
        uint64_t start = base + pclntab_entry(ftab, entsize, i);
        uint64_t end = base + pclntab_entry(ftab, entsize, i + 1);
        if (start == end) {     // an aliased entry spans nothing
            continue;
        }
        if (!evidence_push(b, start, end)) {
            break;
        }
        pushed++;
    }
    return pushed;
}

// Hunt a loaded data section for a pclntab header and parse the first
// candidate that survives validation.
static size_t pclntab_scan(const uint8_t *sec, uint64_t size,
                           const struct evidence_build *exec,
                           uint64_t entry, struct evidence_build *b)
{
    if (size < 16) {
        return 0;
    }
    for (uint64_t off = 0; off <= size - 16; ++off) {
        if (sec[off + 1] != 0xff || sec[off + 2] != 0xff ||
            sec[off + 3] != 0xff || sec[off + 4] != 0 ||
            sec[off + 5] != 0 || sec[off + 6] != 1 ||
            sec[off + 7] != 8) {
            continue;
        }
        size_t n = pclntab_parse(sec + off, size - off, exec, entry, b);
        if (n != 0) {
            return n;
        }
    }
    return 0;
}

static int evidence_cmp(const void *a, const void *b)
{
    const x86lint_evidence_range *ra = a;
    const x86lint_evidence_range *rb = b;
    return ra->start < rb->start ? -1 : ra->start > rb->start ? 1 : 0;
}

// Sort, merge overlaps in place (FDEs duplicate symbol ranges all the
// time), and return the merged count; *covered gets the byte total.
static size_t evidence_merge(x86lint_evidence_range *r, size_t n,
                             uint64_t *covered)
{
    *covered = 0;
    if (n == 0) {
        return 0;
    }
    qsort(r, n, sizeof(*r), evidence_cmp);
    size_t out = 0;
    for (size_t i = 1; i < n; ++i) {
        if (r[i].start <= r[out].end) {
            if (r[i].end > r[out].end) {
                r[out].end = r[i].end;
            }
        } else {
            *covered += r[out].end - r[out].start;
            r[++out] = r[i];
        }
    }
    *covered += r[out].end - r[out].start;
    return out + 1;
}

// Spell a GNU_PROPERTY_X86_ISA_1_* mask as its psABI level names, plus any
// residue bits a future psABI level would add, so the output never silently
// drops a bit it does not know.
static void print_isa_mask(uint32_t mask)
{
    static const char *const names[] = {
        "x86-64-baseline", "x86-64-v2", "x86-64-v3", "x86-64-v4",
    };
    if (mask == 0) {
        printf("0");
        return;
    }
    bool first = true;
    for (int b = 0; b < 4; ++b) {
        if (mask & (1u << b)) {
            printf("%s%s", first ? "" : "+", names[b]);
            first = false;
        }
    }
    if ((mask & ~0xfu) != 0) {
        printf("%s0x%x", first ? "" : "+", (unsigned) (mask & ~0xfu));
    }
}

// --json: the findings as a machine-readable stream, for a consumer that
// joins them against something else keyed by address -- most usefully an
// execution profile, so each opportunity can be weighted by how often the
// instruction it names actually runs. Findings print as they are found
// rather than accumulating in an array: a large binary yields tens of
// thousands of them, and the per-finding callback exists precisely so that
// nothing has to be buffered to report them. The totals therefore land after
// the findings, being unknown until the scan ends.
//
// The verdict reports (-i, -e, -j, -s, -p) close the document as objects of
// their own, after the totals; see json_isa and its neighbours. -v and the
// -r, -c and -n tables have no shape here, and the driver rejects those
// combinations rather than choosing for the caller.
struct json_ctx {
    const char *section;                // section being scanned; "" if unnamed
    const x86lint_func_range *funcs;    // sorted and disjoint; NULL when the
    size_t nfuncs;                      // scan has no attribution table
    bool any;                           // a finding has already been written
};

// Write s as a JSON string. Escapes what the grammar requires -- the quote,
// the backslash, and every control character -- and passes bytes >= 0x80
// through unchanged: section and symbol names are copied out of the file
// verbatim, so a binary whose string tables are not UTF-8 yields strings that
// are not either, the same bytes nm and objdump reproduce.
static void json_string(const char *s)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; ++p) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20) {
                printf("\\u%04x", (unsigned) *p);
            } else {
                putchar((char) *p);
            }
        }
    }
    putchar('"');
}

// The installed function containing vaddr, or NULL. The ranges are the ones
// handed to the summary: sorted by start and non-overlapping, so a binary
// search decides it.
static const x86lint_func_range *json_func_at(const struct json_ctx *j,
                                              uint64_t vaddr)
{
    size_t lo = 0;
    size_t hi = j->nfuncs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vaddr < j->funcs[mid].start) {
            hi = mid;
        } else if (vaddr >= j->funcs[mid].end) {
            lo = mid + 1;
        } else {
            return &j->funcs[mid];
        }
    }
    return NULL;
}

// One finding, one line: compact enough to grep and to stream through jq,
// and small enough that a scan yielding tens of thousands of them stays
// readable. vaddr is a number rather than a hex string so that it composes
// with arithmetic -- range tests against a code object, sums of profile
// weights -- which is the whole point of reporting the absolute address.
// The disassembly is formatted at that address, so branch targets read as
// addresses the same profile can name.
static void json_finding(void *ctx, const char *name, uint64_t vaddr,
                         const xed_decoded_inst_t *xedd, const uint8_t *bytes,
                         const uint64_t *partners, size_t npartners)
{
    struct json_ctx *j = ctx;

    printf("%s\n    {\"vaddr\": %lu, \"check\": ", j->any ? "," : "",
        (unsigned long) vaddr);
    json_string(name);
    j->any = true;

    printf(", \"section\": ");
    json_string(j->section);

    const x86lint_func_range *fn = j->funcs != NULL
        ? json_func_at(j, vaddr) : NULL;
    if (fn != NULL) {
        printf(", \"function\": ");
        json_string(fn->name);
        printf(", \"function_offset\": %lu",
            (unsigned long) (vaddr - fn->start));
    }

    unsigned length = xed_decoded_inst_get_length(xedd);
    printf(", \"length\": %u, \"bytes\": \"", length);
    for (unsigned i = 0; i < length; ++i) {
        printf("%02x", bytes[i]);
    }
    putchar('"');

    char disasm[96];
    if (!xed_format_context(XED_SYNTAX_INTEL, xedd, disasm, sizeof(disasm),
                            vaddr, NULL, NULL)) {
        disasm[0] = '\0';
    }
    printf(", \"text\": ");
    json_string(disasm);
    // The rest of a multi-instruction finding's window; absent for a
    // single instruction, so the common line stays as it was.
    if (npartners != 0) {
        printf(", \"partners\": [");
        for (size_t k = 0; k < npartners; ++k) {
            printf("%s%lu", k == 0 ? "" : ", ", (unsigned long) partners[k]);
        }
        putchar(']');
    }
    putchar('}');
}

// Linker-synthesized import glue: the PLT and its variants. The dynamic
// linker owns the shape of these entries -- they are emitted from a fixed
// template by ld, not by any compiler, and no source change reaches them --
// so findings there are noise in a report about code generation. armlint
// excludes the same family (ELF .plt, .iplt and the .plt.* variants; Mach-O
// __stubs, __stub_helper and __objc_stubs) from both its scan and its census.
//
// Measured, the noise is a fixed block. A lazy-binding PLT entry pushes its
// relocation index with the 5-byte `push imm32`, so every entry whose index
// fits a signed imm8 draws an oversized-immediate finding and the count
// saturates at exactly 128: libstdc++ (1,105 PLT entries), /bin/bash (236)
// and libcrypto (161) each report 128 of those plus 7 oversized branch
// displacements from the resolver jumps, 135 apiece regardless of size.
// Every one is unfixable, and the tool's own purpose -- gating a compiler
// test suite on a zero exit -- is what they break.
//
// The symbol-table restriction already hid this wherever .symtab survived
// (glibc reports none) and could not where it did not, so the noise appeared
// only on stripped binaries, which is exactly where a distro library is
// usually scanned. That is why the exclusion is by section rather than by
// symbol.
static bool is_linker_stub_section(const char *name)
{
    return strcmp(name, ".plt") == 0 ||
           strcmp(name, ".iplt") == 0 ||
           strncmp(name, ".plt.", 5) == 0;    // .plt.sec, .plt.got
}

// The census reports' closing line: what the evidence labels rest on, or that
// nothing backed them, in which case no instruction was labeled.
static void print_code_evidence(size_t nranges, size_t funcs, size_t fdes,
                                size_t gofuncs, uint64_t covered,
                                uint64_t exec_bytes)
{
    if (nranges != 0) {
        printf("  code evidence: %zu function symbols + %zu .eh_frame "
            "FDEs + %zu Go pclntab functions covering %lu of %lu "
            "executable bytes\n", funcs, fdes, gofuncs,
            (unsigned long) covered, (unsigned long) exec_bytes);
    } else {
        printf("  code evidence: none (no sized function symbols, no "
            "parsable .eh_frame, no Go pclntab)\n");
    }
}

// The command line. Every option has a long name, which is the documented
// spelling, and a one-letter alias, kept because the letters predate the
// names and scripts use them. The letters shared with armlint (-v, -A, -f,
// -i, -c, -m, -a and --json) mean the same thing in both tools, so a reader
// of one report can read the other, and so do the long names. This table is
// also what --help and a usage error print, so no option can be parsed
// without being documented.
enum option_id {
    OPT_VERBOSE,
    OPT_ALL_BYTES,
    OPT_FUNCTION,
    OPT_ENDBR,
    OPT_ISA,
    OPT_REGISTERS,
    OPT_CONSTANTS,
    OPT_OFFSETS,
    OPT_INLINING,
    OPT_JCC,
    OPT_ZEXT,
    OPT_THUNKS,
    OPT_PROPERTIES,
    OPT_JSON,
    OPT_ASSUME,
    OPT_TUNE,
    OPT_ENABLE,
    OPT_HELP,
};

struct option_spec {
    enum option_id id;
    const char *shrt;   // the one-letter alias, or NULL
    const char *lng;    // the long name
    const char *arg;    // what the help calls the value, or NULL for a switch
    const char *help;   // wrapped at its newlines
};

static const struct option_spec options[] = {
    {OPT_VERBOSE, "-v", "--verbose", NULL,
     "print each finding with its disassembly"},
    {OPT_ALL_BYTES, "-A", "--all-bytes", NULL,
     "scan every byte, not only the sized functions"},
    {OPT_FUNCTION, "-f", "--function", "FUNC",
     "scan only the function named FUNC"},
    {OPT_ENDBR, "-e", "--endbr", NULL,
     "also verify the CET IBT landing pads"},
    // The censuses and audits replace the lint scan. The ISA census has
    // -i, which is why the inlining census is -n.
    {OPT_ISA, "-i", "--isa", NULL,
     "an ISA census in place of the lint scan"},
    {OPT_REGISTERS, "-r", "--registers", NULL,
     "a register census"},
    {OPT_CONSTANTS, "-c", "--constants", NULL,
     "a constant census"},
    {OPT_OFFSETS, "-o", "--offsets", NULL,
     "an offset census"},
    {OPT_INLINING, "-n", "--inlining", NULL,
     "an inlining census"},
    {OPT_JCC, "-j", "--jcc", NULL,
     "a JCC-erratum audit"},
    {OPT_ZEXT, "-z", "--zext", NULL,
     "a zero-extension audit (heuristic)"},
    {OPT_THUNKS, "-s", "--thunks", NULL,
     "a speculation-thunk audit"},
    {OPT_PROPERTIES, "-p", "--properties", NULL,
     "a build-property audit"},
    {OPT_JSON, NULL, "--json", NULL,
     "the findings and verdicts as JSON on stdout"},
    // "assume" rather than "extension" because not every value is one: v8
    // asserts V8's register conventions (see X86LINT_EXT_V8).
    {OPT_ASSUME, "-m", "--assume", "EXT",
     "the target has EXT: bmi1, bmi2, movbe, apx, avx512 or v8"},
    {OPT_TUNE, "-t", "--tune", "TARGET",
     "generic, sandybridge, skylake, icelake, sapphirerapids, zen or "
     "silvermont"},
    {OPT_ENABLE, "-a", "--enable", "KIND",
     "also report advisory, security, correctness or all findings"},
    {OPT_HELP, "-h", "--help", NULL,
     "print this help"},
};

static void usage(FILE *to, const char *argv0)
{
    fprintf(to, "usage: %s [OPTION]... <ELF_FILE>...\n", argv0);
    for (size_t k = 0; k < sizeof options / sizeof options[0]; ++k) {
        const struct option_spec *o = &options[k];
        char name[32];
        snprintf(name, sizeof name, "%s%s%s", o->lng,
            o->arg != NULL ? " " : "", o->arg != NULL ? o->arg : "");
        fprintf(to, "  %s%s %-18s ", o->shrt != NULL ? o->shrt : "  ",
            o->shrt != NULL ? "," : " ", name);
        // A help text wraps at its newlines, continued under itself.
        for (const char *h = o->help; *h != '\0'; ++h) {
            fputc(*h, to);
            if (*h == '\n') {
                fprintf(to, "%25s", "");
            }
        }
        fputc('\n', to);
    }
}

// The option argv[i] spells, or NULL for a non-option. A long name may carry
// its value as --name=VALUE, which *value then points at; otherwise *value
// is NULL and a valued option takes the next argument.
static const struct option_spec *option_match(const char *arg,
    const char **value)
{
    *value = NULL;
    for (size_t k = 0; k < sizeof options / sizeof options[0]; ++k) {
        const struct option_spec *o = &options[k];
        if (o->shrt != NULL && strcmp(arg, o->shrt) == 0) {
            return o;
        }
        size_t n = strlen(o->lng);
        if (strncmp(arg, o->lng, n) == 0) {
            if (arg[n] == '\0') {
                return o;
            }
            if (arg[n] == '=') {
                *value = arg + n + 1;
                return o;
            }
        }
    }
    return NULL;
}

// ==== call resolution: which function a call reaches ==================
//
// A call names its callee three ways in a linked image: `call rel32` to a
// PLT entry, whose `jmp [rip+X]` reads a GOT slot the loader fills for an
// import; `call [rip+X]` straight through the slot under -fno-plt; or
// `call rel32` to a function the image defines. The slots are named by
// .rela.plt's JUMP_SLOT and .rela.dyn's GLOB_DAT relocations, the defined
// functions by the symbol table. Built once per file for the -p rows that
// count calls by callee.

struct got_name {
    uint64_t slot;
    const char *name;   // into the dynamic string table
    bool defined;       // the symbol is this object's own
};

struct plt_jump {
    uint64_t site;      // the entry's jmp [rip+X]
    uint64_t slot;
};

struct call_resolver {
    struct got_name *got;
    size_t ngot;
    struct plt_jump *plt;
    size_t nplt, capplt;
    struct evidence_build stubs;        // the PLT sections' ranges
    const struct func_sym *funcs;       // sorted by address, with names
    size_t nfuncs;
    uint64_t *exports;                  // the defined .dynsym functions'
    size_t nexports;                    // addresses, sorted
    char *dynstr;
    Elf64_Sym *dynsym;
    size_t ndynsym;
};

static int got_name_cmp(const void *a, const void *b)
{
    const struct got_name *x = a, *y = b;
    return x->slot < y->slot ? -1 : x->slot > y->slot ? 1 : 0;
}

static int plt_jump_cmp(const void *a, const void *b)
{
    const struct plt_jump *x = a, *y = b;
    return x->site < y->site ? -1 : x->site > y->site ? 1 : 0;
}

static void plt_jump_cb(void *ctx, enum x86lint_branch_kind kind,
                        uint64_t site, uint64_t target)
{
    struct call_resolver *r = ctx;
    if (kind != X86LINT_BRANCH_JMP_MEM) {
        return;
    }
    if (r->nplt == r->capplt) {
        size_t cap = r->capplt == 0 ? 64 : r->capplt * 2;
        struct plt_jump *g = realloc(r->plt, cap * sizeof(*g));
        if (g == NULL) {
            return;     // best effort: an unresolved entry is "unknown"
        }
        r->plt = g;
        r->capplt = cap;
    }
    r->plt[r->nplt].site = site;
    r->plt[r->nplt].slot = target;
    r->nplt++;
}

// Best effort throughout: what cannot be read resolves to no name, which
// every caller counts as a call to something else.
static void call_resolver_build(struct call_resolver *r, FILE *f,
                                const Elf64_Shdr *sh, uint64_t shnum,
                                const char *shstrtab, uint64_t shstrtab_size,
                                uint64_t file_size,
                                const struct func_sym *funcs, size_t nfuncs)
{
    memset(r, 0, sizeof(*r));
    r->funcs = funcs;
    r->nfuncs = nfuncs;
    uint64_t dynsym_idx = shnum;
    for (uint64_t i = 0; i < shnum; ++i) {
        if (sh[i].sh_type == SHT_DYNSYM &&
            sh[i].sh_entsize == sizeof(Elf64_Sym) && sh[i].sh_link < shnum) {
            r->dynsym = (Elf64_Sym *) load_section(f, &sh[i], file_size);
            r->dynstr = (char *) load_section(f, &sh[sh[i].sh_link],
                file_size);
            if (r->dynsym != NULL && r->dynstr != NULL &&
                sh[sh[i].sh_link].sh_size != 0) {
                r->dynstr[sh[sh[i].sh_link].sh_size - 1] = '\0';
                r->ndynsym = sh[i].sh_size / sizeof(Elf64_Sym);
                dynsym_idx = i;
            }
            break;
        }
    }
    uint64_t dynstr_size = dynsym_idx < shnum
        ? sh[sh[dynsym_idx].sh_link].sh_size : 0;
    if (r->ndynsym != 0 &&
        (r->exports = malloc(r->ndynsym * sizeof(*r->exports))) != NULL) {
        for (size_t k = 1; k < r->ndynsym; ++k) {
            unsigned t = ELF64_ST_TYPE(r->dynsym[k].st_info);
            if ((t == STT_FUNC || t == STT_GNU_IFUNC) &&
                r->dynsym[k].st_shndx != SHN_UNDEF &&
                r->dynsym[k].st_value != 0) {
                r->exports[r->nexports++] = r->dynsym[k].st_value;
            }
        }
        qsort(r->exports, r->nexports, sizeof(*r->exports), u64_cmp);
    }
    size_t cap = 0;
    for (uint64_t i = 0; dynsym_idx < shnum && i < shnum; ++i) {
        if (sh[i].sh_type != SHT_RELA || sh[i].sh_link != dynsym_idx ||
            sh[i].sh_entsize != sizeof(Elf64_Rela)) {
            continue;
        }
        uint8_t *buf = load_section(f, &sh[i], file_size);
        if (buf == NULL) {
            continue;
        }
        size_t n = sh[i].sh_size / sizeof(Elf64_Rela);
        for (size_t k = 0; k < n; ++k) {
            Elf64_Rela rela;
            memcpy(&rela, buf + k * sizeof(rela), sizeof(rela));
            uint32_t type = (uint32_t) ELF64_R_TYPE(rela.r_info);
            uint32_t sym = (uint32_t) ELF64_R_SYM(rela.r_info);
            if ((type != R_X86_64_JUMP_SLOT && type != R_X86_64_GLOB_DAT) ||
                sym == 0 || sym >= r->ndynsym ||
                r->dynsym[sym].st_name >= dynstr_size) {
                continue;
            }
            if (r->ngot == cap) {
                cap = cap == 0 ? 64 : cap * 2;
                struct got_name *g = realloc(r->got, cap * sizeof(*g));
                if (g == NULL) {
                    break;
                }
                r->got = g;
            }
            r->got[r->ngot].slot = rela.r_offset;
            r->got[r->ngot].name = r->dynstr + r->dynsym[sym].st_name;
            r->got[r->ngot].defined = r->dynsym[sym].st_shndx != SHN_UNDEF;
            r->ngot++;
        }
        free(buf);
    }
    if (r->ngot != 0) {
        qsort(r->got, r->ngot, sizeof(*r->got), got_name_cmp);
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        const char *nm = shstrtab != NULL && sh[i].sh_name < shstrtab_size
            ? shstrtab + sh[i].sh_name : "";
        if (sh[i].sh_type != SHT_PROGBITS ||
            !(sh[i].sh_flags & SHF_EXECINSTR) || !is_linker_stub_section(nm)) {
            continue;
        }
        uint8_t *buf = load_section(f, &sh[i], file_size);
        if (buf == NULL) {
            continue;
        }
        evidence_push(&r->stubs, sh[i].sh_addr, sh[i].sh_addr + sh[i].sh_size);
        x86lint_branches_scan(buf, sh[i].sh_size, sh[i].sh_addr, plt_jump_cb,
            r);
        free(buf);
    }
    if (r->nplt != 0) {
        qsort(r->plt, r->nplt, sizeof(*r->plt), plt_jump_cmp);
    }
}

static void call_resolver_free(struct call_resolver *r)
{
    free(r->exports);
    free(r->got);
    free(r->plt);
    free(r->stubs.r);
    free(r->dynstr);
    free(r->dynsym);
}

static const struct got_name *got_lookup(const struct call_resolver *r,
                                         uint64_t slot)
{
    size_t lo = 0, hi = r->ngot;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r->got[mid].slot < slot) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < r->ngot && r->got[lo].slot == slot ? &r->got[lo] : NULL;
}

static bool in_stub(const struct call_resolver *r, uint64_t va)
{
    for (size_t k = 0; k < r->stubs.n; ++k) {
        if (va >= r->stubs.r[k].start && va < r->stubs.r[k].end) {
            return true;
        }
    }
    return false;
}

// The callee a branch reaches: its name, and through *import whether it is
// reached through the PLT or GOT (and then through *defined whether the
// symbol is the object's own). NULL when no table names it.
static const char *call_resolve(const struct call_resolver *r,
                                enum x86lint_branch_kind kind,
                                uint64_t target, bool *import, bool *defined)
{
    *import = false;
    *defined = false;
    const struct got_name *g = NULL;
    if (kind == X86LINT_BRANCH_CALL_MEM || kind == X86LINT_BRANCH_JMP_MEM) {
        g = got_lookup(r, target);
    } else if (in_stub(r, target)) {
        // A PLT entry may open with ENDBR64 (and a BND prefix rides on the
        // jump itself), so its jump is at the entry or a few bytes in.
        size_t lo = 0, hi = r->nplt;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (r->plt[mid].site < target) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo < r->nplt && r->plt[lo].site - target <= 8) {
            g = got_lookup(r, r->plt[lo].slot);
        }
    } else {
        size_t lo = 0, hi = r->nfuncs;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (r->funcs[mid].value < target) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for (; lo < r->nfuncs && r->funcs[lo].value == target; ++lo) {
            if (r->funcs[lo].name != NULL) {
                return r->funcs[lo].name;
            }
        }
        return NULL;
    }
    if (g == NULL) {
        return NULL;
    }
    *import = true;
    *defined = g->defined;
    return g->name;
}

// glibc's checked functions, the targets -D_FORTIFY_SOURCE redirects calls
// to: every __*_chk that Fedora 45's glibc 2.44 exports, sorted for bsearch.
// Each guards the function its name wraps (__memcpy_chk guards memcpy),
// except __fdelt_chk, which FD_SET and its siblings call and nothing plain
// stands for.
static const char *const fortify_chk[] = {
    "__asprintf_chk", "__confstr_chk", "__dprintf_chk",
    "__explicit_bzero_chk", "__fdelt_chk", "__fgets_chk",
    "__fgets_unlocked_chk", "__fgetws_chk", "__fgetws_unlocked_chk",
    "__fprintf_chk", "__fread_chk", "__fread_unlocked_chk", "__fwprintf_chk",
    "__getcwd_chk", "__getdomainname_chk", "__getgroups_chk",
    "__gethostname_chk", "__getlogin_r_chk", "__gets_chk", "__getwd_chk",
    "__inet_ntop_chk", "__inet_pton_chk", "__longjmp_chk", "__mbsnrtowcs_chk",
    "__mbsrtowcs_chk", "__mbstowcs_chk", "__memcpy_chk", "__memmove_chk",
    "__mempcpy_chk", "__memset_chk", "__memset_explicit_chk",
    "__obstack_printf_chk", "__obstack_vprintf_chk", "__poll_chk",
    "__ppoll_chk", "__pread64_chk", "__pread_chk", "__printf_chk",
    "__ptsname_r_chk", "__read_chk", "__readlink_chk", "__readlinkat_chk",
    "__realpath_chk", "__recv_chk", "__recvfrom_chk", "__snprintf_chk",
    "__sprintf_chk", "__stpcpy_chk", "__stpncpy_chk", "__strcat_chk",
    "__strcpy_chk", "__strlcat_chk", "__strlcpy_chk", "__strncat_chk",
    "__strncpy_chk", "__swprintf_chk", "__syslog_chk", "__ttyname_r_chk",
    "__vasprintf_chk", "__vdprintf_chk", "__vfprintf_chk", "__vfwprintf_chk",
    "__vprintf_chk", "__vsnprintf_chk", "__vsprintf_chk", "__vswprintf_chk",
    "__vsyslog_chk", "__vwprintf_chk", "__wcpcpy_chk", "__wcpncpy_chk",
    "__wcrtomb_chk", "__wcscat_chk", "__wcscpy_chk", "__wcslcat_chk",
    "__wcslcpy_chk", "__wcsncat_chk", "__wcsncpy_chk", "__wcsnrtombs_chk",
    "__wcsrtombs_chk", "__wcstombs_chk", "__wctomb_chk", "__wmemcpy_chk",
    "__wmemmove_chk", "__wmempcpy_chk", "__wmemset_chk", "__wprintf_chk",
};

#define FORTIFY_FUNCS (sizeof fortify_chk / sizeof fortify_chk[0])

static int str_cmp(const void *a, const void *b)
{
    return strcmp(*(const char *const *) a, *(const char *const *) b);
}

// Index into fortify_chk of the function a callee name is, or its checked
// form wraps; -1 for neither. *checked says which.
static int fortify_index(const char *name, bool *checked)
{
    *checked = false;
    if (name == NULL) {
        return -1;
    }
    const char *key = name;
    const char *const *hit = bsearch(&key, fortify_chk, FORTIFY_FUNCS,
        sizeof(*fortify_chk), str_cmp);
    if (hit != NULL) {
        *checked = true;
        return (int) (hit - fortify_chk);
    }
    char buf[64];
    if (snprintf(buf, sizeof buf, "__%s_chk", name) >= (int) sizeof buf) {
        return -1;
    }
    key = buf;
    hit = bsearch(&key, fortify_chk, FORTIFY_FUNCS, sizeof(*fortify_chk),
        str_cmp);
    return hit != NULL ? (int) (hit - fortify_chk) : -1;
}

// -p's call-site rows, tallied in one pass over the code. FORTIFY: calls to
// each fortifiable function, checked and plain.
// The fraction cannot reach 100% under _FORTIFY_SOURCE, because a call whose
// bounds the compiler proved safe stays plain -- GCC rewrites memcpy into
// __memcpy_chk only where it cannot -- so, as with frame pointers, the
// reading is some checked calls against none.
//
// Interposable self-calls: of the calls to a function this object exports,
// those that still go through its own PLT entry or GOT slot. A shared
// library compiled -fPIC without -fno-semantic-interposition, linked without
// -Bsymbolic, keeps every exported function preemptible, so a call to one
// from inside the library takes the indirect path the loader can redirect;
// a direct call means the build bound it. Calls to local functions are in
// neither count: nothing can interpose them.
struct call_tally {
    const struct call_resolver *r;
    size_t checked[FORTIFY_FUNCS];
    size_t plain[FORTIFY_FUNCS];
    size_t self_direct;         // straight to an exported function
    size_t self_plt;            // through its PLT entry
    size_t self_got;            // through its GOT slot (-fno-plt)
};

static void print_fortify(const struct call_tally *t, bool verbose);

static void call_tally_cb(void *ctx, enum x86lint_branch_kind kind,
                       uint64_t site, uint64_t target)
{
    (void) site;
    struct call_tally *t = ctx;
    bool import, defined, checked;
    const char *name = call_resolve(t->r, kind, target, &import, &defined);
    if (import && defined) {
        if (kind == X86LINT_BRANCH_CALL_MEM || kind == X86LINT_BRANCH_JMP_MEM) {
            t->self_got++;
        } else {
            t->self_plt++;
        }
    } else if (!import && (kind == X86LINT_BRANCH_CALL ||
                           kind == X86LINT_BRANCH_JMP) &&
               u64_contains(t->r->exports, t->r->nexports, target)) {
        t->self_direct++;
    }
    int k = fortify_index(name, &checked);
    if (k >= 0) {
        if (checked) {
            t->checked[k]++;
        } else {
            t->plain[k]++;
        }
    }
}

// Report the calls in a section's bytes [from, to) that no function scan
// covered; `addr` is the section's address.
static void sweep_calls(struct call_tally *t, const uint8_t *buf,
                        uint64_t addr, uint64_t from, uint64_t to)
{
    if (to > from) {
        x86lint_branches_scan(buf + from, to - from, addr + from,
            call_tally_cb, t);
    }
}

// The source language a function symbol's mangling names, for -p beside the
// compiler fingerprint: Rust (v0 `_R`, or legacy `_ZN...17h<16 hex>E`, as
// tools/split.py classifies), C++ (`_Z`), or unmangled -- C, Go, assembly.
enum symbol_language { LANG_CXX, LANG_RUST, LANG_UNMANGLED, LANG_KINDS };

static enum symbol_language symbol_language(const char *name)
{
    if (name == NULL) {
        return LANG_UNMANGLED;
    }
    if (strncmp(name, "_R", 2) == 0) {
        return LANG_RUST;
    }
    if (strncmp(name, "_Z", 2) != 0) {
        return LANG_UNMANGLED;
    }
    // Legacy Rust: a _ZN path ending in the 17h hash and E, before any
    // compiler suffix such as .llvm.NNN.
    const char *h = NULL;
    for (const char *p = strstr(name, "17h"); p != NULL; p = strstr(p + 1, "17h")) {
        h = p;
    }
    if (strncmp(name, "_ZN", 3) == 0 && h != NULL) {
        bool hex = true;
        for (int k = 0; k < 16 && hex; ++k) {
            char c = h[3 + k];
            hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }
        if (hex && h[19] == 'E' && (h[20] == '\0' || h[20] == '.')) {
            return LANG_RUST;
        }
    }
    return LANG_CXX;
}

static void print_fortify(const struct call_tally *t, bool verbose)
{
    size_t checked = 0, plain = 0, funcs_checked = 0, funcs = 0;
    for (size_t k = 0; k < FORTIFY_FUNCS; ++k) {
        checked += t->checked[k];
        plain += t->plain[k];
        funcs += t->checked[k] + t->plain[k] != 0;
        funcs_checked += t->checked[k] != 0;
    }
    printf("  FORTIFY: %zu of %zu calls to fortifiable functions checked",
        checked, checked + plain);
    if (checked + plain != 0) {
        printf(" (%.1f%%), %zu of %zu functions", 100.0 * (double) checked /
            (double) (checked + plain), funcs_checked, funcs);
    }
    printf(" -- %s\n", checked + plain == 0
        ? "no call to a fortifiable function"
        : checked == 0 ? "no _FORTIFY_SOURCE"
        : "_FORTIFY_SOURCE (a call whose bounds the compiler proved stays "
          "plain)");
    if (verbose) {
        for (size_t k = 0; k < FORTIFY_FUNCS; ++k) {
            if (t->checked[k] + t->plain[k] != 0) {
                printf("    %s: %zu checked, %zu plain\n", fortify_chk[k],
                    t->checked[k], t->plain[k]);
            }
        }
    }
}

static void print_self_calls(const struct call_tally *t, bool executable)
{
    if (executable) {
        // Interposition replaces a library's symbol; nothing preempts an
        // executable's own definitions, so its direct calls say nothing.
        printf("  self-calls through the PLT or GOT: not measured (an "
            "executable's own functions cannot be interposed)\n");
        return;
    }
    size_t via = t->self_plt + t->self_got;
    size_t all = via + t->self_direct;
    printf("  self-calls through the PLT or GOT: %zu of %zu calls to the "
        "object's own exported functions", via, all);
    if (all != 0) {
        printf(" (%.1f%%; %zu PLT, %zu GOT)", 100.0 * (double) via /
            (double) all, t->self_plt, t->self_got);
    }
    printf(" -- %s\n", all == 0
        ? "no call to an exported function of its own"
        : via == 0 ? "bound directly (-fno-semantic-interposition, "
                     "-Bsymbolic, or hidden aliases)"
        : t->self_direct == 0 ? "interposable (-fsemantic-interposition, "
                                "GCC's -fPIC default)"
        : "partly interposable (some objects bound their calls, some not)");
}

// ==== --json for the verdict reports ===================================
//
// Each report the run asked for becomes one object in the file's document,
// keyed "isa", "endbr", "jcc", "properties" and "thunks", holding the counts
// and verdict its human report prints. Verdicts are lower-case keys rather
// than the report's sentences, so a consumer matches a key that stays put
// where the prose may be reworded.

// What print_code_evidence reports, gathered for json_isa.
struct code_evidence {
    size_t ranges, funcs, fdes, gofuncs;
    uint64_t covered, exec_bytes;
};

static void json_isa_mask(const char *sep, const char *key, bool have,
                          uint32_t mask)
{
    static const char *const names[] = {
        "x86-64-baseline", "x86-64-v2", "x86-64-v3", "x86-64-v4",
    };
    printf("%s\"%s\": ", sep, key);
    if (!have) {
        printf("null");
        return;
    }
    printf("[");
    bool first = true;
    for (int b = 0; b < 4; ++b) {
        if (mask & (1u << b)) {
            printf("%s\"%s\"", first ? "" : ", ", names[b]);
            first = false;
        }
    }
    if ((mask & ~0xfu) != 0) {
        printf("%s\"0x%x\"", first ? "" : ", ", (unsigned) (mask & ~0xfu));
    }
    printf("]");
}

static void json_isa(const x86lint_census *c, const struct code_evidence *ev,
                     bool have_needed, uint32_t needed, bool have_used,
                     uint32_t used, long ifuncs)
{
    static const char *const level[] = {"other", "v1", "v2", "v3", "v4"};
    printf(",\n  \"isa\": {\"instructions\": %zu, \"skipped\": %zu, "
        "\"levels\": {", x86lint_census_instructions(c),
        x86lint_census_skipped(c));
    for (int l = 1; l <= 4; ++l) {
        printf("\"%s\": %zu, ", level[l], x86lint_census_level_count(c, l));
    }
    printf("\"%s\": %zu}, \"unevidenced\": {", level[0],
        x86lint_census_level_count(c, 0));
    for (int l = 1; l <= 4; ++l) {
        printf("\"%s\": %zu, ", level[l],
            x86lint_census_level_unevidenced(c, l));
    }
    printf("\"%s\": %zu}, \"highest_level\": \"%s\", "
        "\"x87\": {\"control\": %zu, \"eighty_bit\": %zu, \"other\": %zu}",
        level[0], x86lint_census_level_unevidenced(c, 0),
        x86lint_census_highest_level(c) == 1 ? "x86-64"
            : x86lint_census_highest_level(c) == 2 ? "x86-64-v2"
            : x86lint_census_highest_level(c) == 3 ? "x86-64-v3" : "x86-64-v4",
        x86lint_census_x87_count(c, X86LINT_X87_CONTROL),
        x86lint_census_x87_count(c, X86LINT_X87_EIGHTY_BIT),
        x86lint_census_x87_count(c, X86LINT_X87_OTHER));
    printf(", \"code_evidence\": {\"function_symbols\": %zu, "
        "\"fdes\": %zu, \"go_functions\": %zu, \"covered_bytes\": %lu, "
        "\"executable_bytes\": %lu}", ev->funcs, ev->fdes, ev->gofuncs,
        (unsigned long) ev->covered, (unsigned long) ev->exec_bytes);
    printf(", \"isa_note\": {");
    json_isa_mask("", "needed", have_needed, needed);
    json_isa_mask(", ", "used", have_used, used);
    printf("}, \"ifunc_resolvers\": %ld}", ifuncs);
}

static void json_endbr(const struct endbr_report *r)
{
    printf(",\n  \"endbr\": {\"verdict\": \"%s\", \"ibt_note\": %s, "
        "\"shstk_note\": %s, \"targets\": %zu, \"missing\": %zu, "
        "\"fde_entries\": %zu, \"fde_pads\": %zu, \"shstk\": ",
        r->verdict != NULL ? r->verdict : "no-targets",
        r->ibt ? "true" : "false", r->shstk ? "true" : "false",
        r->checked, r->misses, r->fde_entries, r->fde_pads);
    if (r->shstk_line != NULL) {
        printf("\"%s\"", r->shstk_line);
    } else {
        printf("null");
    }
    printf(", \"targets_missing\": [");
    for (size_t k = 0; k < r->nmiss; ++k) {
        printf("%s{\"vaddr\": %lu, \"name\": ", k == 0 ? "" : ", ",
            (unsigned long) r->miss[k].va);
        if (r->miss[k].name != NULL) {
            json_string(r->miss[k].name);
        } else {
            printf("null");
        }
        printf(", \"kind\": ");
        json_string(r->miss[k].kind);
        printf("}");
    }
    printf("]}");
}

static void json_jcc(const x86lint_jcc *j, enum x86lint_target target,
                     uint64_t unplaced)
{
    static const char *const verdict[] = {
        "unknown", "mitigated", "partial", "absent",
    };
    static const char *const kind[] = {
        "cond", "uncond", "call", "ret", "fused",
    };
    enum x86lint_jcc_verdict v = x86lint_jcc_verdict(j);
    printf(",\n  \"jcc\": {\"verdict\": \"%s\", \"findings\": %d, "
        "\"instructions\": %zu, \"skipped\": %zu, \"expected_centi\": %lu, "
        "\"unplaced_sections\": %lu, \"kinds\": {",
        (unsigned) v < 4 ? verdict[v] : "unknown",
        x86lint_jcc_findings(j, target), x86lint_jcc_instructions(j),
        x86lint_jcc_skipped(j), (unsigned long) x86lint_jcc_expected_centi(j),
        (unsigned long) unplaced);
    for (int k = 0; k < X86LINT_JCC_KINDS; ++k) {
        printf("%s\"%s\": {\"count\": %zu, \"touching\": %zu}",
            k == 0 ? "" : ", ", kind[k],
            x86lint_jcc_count(j, (enum x86lint_jcc_kind) k),
            x86lint_jcc_touching(j, (enum x86lint_jcc_kind) k));
    }
    printf("}}");
}

static const char *build_verdict_key(enum x86lint_build_verdict v)
{
    switch (v) {
    case X86LINT_BUILD_ABSENT:
        return "absent";
    case X86LINT_BUILD_PARTIAL:
        return "partial";
    case X86LINT_BUILD_ALL:
        return "all";
    case X86LINT_BUILD_ELSEWHERE:
        return "elsewhere";
    case X86LINT_BUILD_UNKNOWN:
        break;
    }
    return "unknown";
}

static void json_properties(const x86lint_build *b,
                            const struct call_tally *fortify, bool executable,
                            bool chk_fail_named,
                            const char *table, const size_t *lang_funcs,
                            const size_t *lang_insns)
{
    static const struct {
        enum x86lint_build_prop prop;
        const char *key;
    } props[] = {
        {X86LINT_BUILD_CANARY, "stack_protector"},
        {X86LINT_BUILD_FRAME_PTR, "frame_pointers"},
        {X86LINT_BUILD_ENDBR, "endbr_at_entry"},
        {X86LINT_BUILD_ZERO_REGS, "zeroed_call_used_registers"},
    };
    printf(",\n  \"properties\": {\"functions\": %zu, \"table\": \"%s\", "
        "\"stack_chk_fail_named\": %s", x86lint_build_functions(b), table,
        chk_fail_named ? "true" : "false");
    for (size_t k = 0; k < sizeof props / sizeof props[0]; ++k) {
        printf(", \"%s\": {\"count\": %zu, \"verdict\": \"%s\"}",
            props[k].key, x86lint_build_count(b, props[k].prop),
            build_verdict_key(x86lint_build_verdict(b, props[k].prop)));
    }
    static const char *const fp_key[X86LINT_FP_CLASSES] = {
        "gcc", "llvm", "inc_dec_only", "mixed", "none",
    };
    printf(", \"stack_clash\": {\"probed\": %zu, \"unprobed\": %zu}",
        x86lint_build_stack_probed(b), x86lint_build_stack_unprobed(b));
    printf(", \"alignment\": {\"functions\": %zu, \"at16\": %zu, "
        "\"at32\": %zu, \"at64\": %zu, \"loop_heads\": %zu, "
        "\"loop_heads_at16\": %zu}", x86lint_build_aligned_functions(b),
        x86lint_build_function_alignment(b, 4),
        x86lint_build_function_alignment(b, 5),
        x86lint_build_function_alignment(b, 6), x86lint_build_loop_heads(b),
        x86lint_build_loop_heads_aligned(b));
    printf(", \"cold_fragments\": {\"count\": %zu, \"instructions\": %zu, "
        "\"fingerprints\": {", x86lint_build_fragments(b),
        x86lint_build_fragment_instructions(b));
    for (int k = 0; k < X86LINT_FP_CLASSES; ++k) {
        static const char *const key[X86LINT_FP_CLASSES] = {
            "gcc", "llvm", "inc_dec_only", "mixed", "none",
        };
        printf("%s\"%s\": %zu", k == 0 ? "" : ", ", key[k],
            x86lint_build_fingerprint_fragments(b,
                (enum x86lint_build_fingerprint) k));
    }
    printf("}}");
    printf(", \"instructions\": %zu, \"fingerprints\": {",
        x86lint_build_instructions(b));
    for (int k = 0; k < X86LINT_FP_CLASSES; ++k) {
        printf("%s\"%s\": {\"functions\": %zu, \"instructions\": %zu}",
            k == 0 ? "" : ", ", fp_key[k],
            x86lint_build_fingerprint_functions(b,
                (enum x86lint_build_fingerprint) k),
            x86lint_build_fingerprint_instructions(b,
                (enum x86lint_build_fingerprint) k));
    }
    printf("}, \"fortify\": ");
    if (fortify == NULL) {
        printf("null");
    } else {
        size_t checked = 0, plain = 0;
        for (size_t k = 0; k < FORTIFY_FUNCS; ++k) {
            checked += fortify->checked[k];
            plain += fortify->plain[k];
        }
        printf("{\"checked_calls\": %zu, \"plain_calls\": %zu, "
            "\"verdict\": \"%s\", \"functions\": {", checked, plain,
            checked + plain == 0 ? "unknown" : checked == 0 ? "absent"
            : plain == 0 ? "all" : "partial");
        bool first = true;
        for (size_t k = 0; k < FORTIFY_FUNCS; ++k) {
            if (fortify->checked[k] + fortify->plain[k] == 0) {
                continue;
            }
            printf("%s\"%s\": {\"checked\": %zu, \"plain\": %zu}",
                first ? "" : ", ", fortify_chk[k], fortify->checked[k],
                fortify->plain[k]);
            first = false;
        }
        printf("}}");
    }
    if (fortify != NULL && !executable) {
        printf(", \"self_calls\": {\"direct\": %zu, \"plt\": %zu, "
            "\"got\": %zu}", fortify->self_direct, fortify->self_plt,
            fortify->self_got);
    } else {
        printf(", \"self_calls\": null");
    }
    printf(", \"languages\": ");
    if (lang_funcs == NULL) {
        printf("null");
    } else {
        static const char *const lang_key[LANG_KINDS] = {
            "cxx", "rust", "unmangled",
        };
        printf("{");
        for (int k = 0; k < LANG_KINDS; ++k) {
            printf("%s\"%s\": {\"functions\": %zu, \"instructions\": %zu}",
                k == 0 ? "" : ", ", lang_key[k], lang_funcs[k], lang_insns[k]);
        }
        printf("}");
    }
    printf("}");
}

static void json_thunks(const x86lint_thunk *t)
{
    static const char *const verdict[] = {"none", "routed", "partial", "bare"};
    enum x86lint_thunk_verdict r = x86lint_thunk_verdict(t,
        X86LINT_THUNK_RETURNS);
    enum x86lint_thunk_verdict i = x86lint_thunk_verdict(t,
        X86LINT_THUNK_INDIRECT);
    printf(",\n  \"thunks\": {\"instructions\": %zu, \"findings\": %d, "
        "\"returns\": {\"verdict\": \"%s\", \"bare\": %zu, "
        "\"routed\": %zu}, \"indirect\": {\"verdict\": \"%s\", "
        "\"bare\": %zu, \"routed\": %zu, \"paravirt\": %zu}}",
        x86lint_thunk_instructions(t), x86lint_thunk_findings(t),
        verdict[r], x86lint_thunk_count(t, X86LINT_THUNK_RET_BARE),
        x86lint_thunk_count(t, X86LINT_THUNK_RET_ROUTED), verdict[i],
        x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_BARE),
        x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_ROUTED),
        x86lint_thunk_count(t, X86LINT_THUNK_INDIRECT_PARAVIRT));
}

// The options, set once by main and read by lint_file for every file named.
static bool verbose = false;
static bool scan_all = false;
static bool endbr = false;
static bool isa_census = false;
static bool reg_census = false;
static bool const_census = false;
static bool offset_census = false;
static bool inline_census = false;
static bool jcc_audit = false;
static bool zext_audit = false;
static bool thunk_audit = false;
static bool prop_audit = false;
static bool json = false;
static uint32_t extensions = 0;
static enum x86lint_target target = X86LINT_TARGET_GENERIC;
static uint32_t classes = X86LINT_CLASS_REWRITE;
static const char *fname = NULL;
// The ISA (-i), register (-r), constant (-c), offset (-o) and inlining (-n)
// censuses describe the same sweep of every executable byte, so one flag
// drives that sweep and the five only decide which tallies it feeds and which reports
// print.
static bool census = false;
// Across files: the findings by type, their count, and how many JSON
// documents have been opened, so the next is preceded by a comma.
static x86lint_summary *total_summary = NULL;
static size_t total_opportunities = 0;
static size_t json_docs = 0;
static bool many_files = false;     // several paths: --json prints an array

// Lint one file under the options above. Returns the grep-convention exit
// status for that file alone: 0 clean, 1 findings, 2 a tool failure.
static int lint_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        return 2;
    }

    // Every goto-out path below is an error, so failure is the default.
    int rc = 2;
    uint8_t *buf = NULL;
    x86lint_summary *summary = NULL;
    x86lint_census *census_data = NULL;
    x86lint_regs *regs_data = NULL;
    x86lint_consts *consts_data = NULL;
    x86lint_offsets *offsets_data = NULL;
    x86lint_inline *inline_data = NULL;
    x86lint_func_range *callees = NULL;  // every function, for -n's targets
    size_t ncallees = 0;
    bool callees_owned = false;         // a table of its own, not attr
    uint64_t *exports = NULL;           // .dynsym function starts, sorted
    size_t nexports = 0;
    x86lint_evidence_range *stubs = NULL;   // the PLT sections' ranges
    size_t nstubs = 0;
    x86lint_jcc *jcc_data = NULL;
    x86lint_zext *zext_data = NULL;
    uint64_t jcc_unplaced = 0;  // sections whose address mod 32 is not pinned
    x86lint_build *prop_data = NULL;
    x86lint_thunk *thunk_data = NULL;
    size_t thunk_ret_relocs = 0;    // branches a relocation routes to a thunk
    size_t thunk_ind_relocs = 0;
    uint64_t relocated_insts = 0;   // instructions a relocation will rewrite
    uint64_t relocated_bytes = 0;   // and the bytes they hold
    uint64_t jump_tables = 0;       // inline jump tables masked out
    uint64_t jump_table_bytes = 0;  // and the bytes they hold
    struct evidence_build evidence = {NULL, 0, 0};
    size_t evidence_funcs = 0;
    size_t evidence_fdes = 0;
    size_t evidence_gofuncs = 0;
    uint64_t evidence_covered = 0;
    uint64_t exec_bytes = 0;
    struct func_sym *funcs = NULL;
    size_t nfuncs = 0;
    struct func_sym *prop_funcs = NULL;    // -p's table: funcs, or the FDEs
    size_t nprop_funcs = 0;
    bool prop_fdes = false;             // prop_funcs is its own, from FDEs
    bool prop_chk_fail = false;         // -p: __stack_chk_fail is named
    size_t lang_funcs[LANG_KINDS] = {0};    // -p: functions by mangling
    size_t lang_insns[LANG_KINDS] = {0};
    bool prop_named = false;            // -p's table carries names
    uint64_t *cold_starts = NULL;       // -p: FDEs that start inside a frame
    struct unwind_tables unwind = {0};  // -a correctness: the CFA tables
    bool mini_return_thunk = false;     // -s: thunks named in MiniDebugInfo
    bool mini_indirect_thunk = false;
    size_t ncold_starts = 0;
    struct call_resolver resolver;      // -p: which function a call reaches
    memset(&resolver, 0, sizeof(resolver));
    struct call_tally fortify;       // -p: calls to fortifiable functions
    memset(&fortify, 0, sizeof(fortify));
    bool fortify_measured = false;
    bool executable = false;            // -p: self-calls are not measured
    struct endbr_report erep;           // -e's verdict, for --json
    memset(&erep, 0, sizeof(erep));
    bool isa_have_needed = false;       // -i: the GNU property ISA words
    bool isa_have_used = false;
    uint32_t isa_needed = 0;
    uint32_t isa_used = 0;
    long ifuncs = 0;
    struct mark_syms marks;             // -p: the guard and return thunks
    memset(&marks, 0, sizeof(marks));
    char **strtabs = NULL;      // the loaded symbol string tables, which
    size_t nstrtabs = 0;        // func_sym names point into
    x86lint_func_range *attr = NULL;
    size_t nattr = 0;
    uint64_t *sec_addr = NULL;  // section addresses, for placing ET_REL symbols
    char *shstrtab = NULL;
    uint64_t shstrtab_size = 0;
    Elf64_Shdr *shdrs = NULL;   // the section header table, read once
    struct rela_index rela = {NULL, NULL};
    struct func_sym *all_syms = NULL;   // every named symbol, for -s
    size_t nall_syms = 0;

    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "%s: failed to seek to end of file\n", path);
        goto out;
    }
    long file_size_signed = ftell(f);
    if (file_size_signed < 0) {
        fprintf(stderr, "%s: failed to get file size\n", path);
        goto out;
    }
    uint64_t file_size = (uint64_t) file_size_signed;

    Elf64_Ehdr ehdr;
    if (!read_at(f, 0, &ehdr, sizeof(ehdr))) {
        fprintf(stderr, "%s: failed to read ELF header\n", path);
        goto out;
    }

    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "%s: not an ELF file\n", path);
        goto out;
    }
    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "%s: only 64-bit ELF files are supported\n", path);
        goto out;
    }

    // Section headers are read below at a stride of sizeof(Elf64_Shdr), so a
    // file declaring any other e_shentsize would be misparsed: reject it.
    // e_shnum is 16 bits; a file with SHN_LORESERVE (0xff00) or more sections
    // -- e.g. a large -ffunction-sections build -- stores 0 there and the real
    // count in section header 0's sh_size (extended section numbering).
    // Without reading that, such a file would scan zero sections and pass as a
    // clean run. e_shoff == 0 means no section header table at all. The whole
    // table must fit in the file; checked in two steps to avoid wraparound on
    // a forged count (cf. the per-section check below), which also bounds the
    // offset arithmetic in the scan loop.
    uint64_t shnum = 0;
    if (ehdr.e_shoff != 0) {
        if (ehdr.e_shentsize != sizeof(Elf64_Shdr)) {
            fprintf(stderr, "%s: unexpected section header entry size %u\n",
                path, ehdr.e_shentsize);
            goto out;
        }
        if (ehdr.e_shoff > file_size) {
            fprintf(stderr,
                "%s: section header table offset %lu beyond file size %lu\n",
                path, (unsigned long) ehdr.e_shoff, (unsigned long) file_size);
            goto out;
        }
        shnum = ehdr.e_shnum;
        if (shnum == 0) {
            Elf64_Shdr shdr0;
            if (!read_at(f, (long) ehdr.e_shoff, &shdr0, sizeof(shdr0))) {
                fprintf(stderr, "%s: failed to read section header 0\n", path);
                goto out;
            }
            shnum = shdr0.sh_size;
        }
        if (shnum > (file_size - ehdr.e_shoff) / sizeof(Elf64_Shdr)) {
            fprintf(stderr,
                "%s: section header count %lu overruns the file\n",
                path, (unsigned long) shnum);
            goto out;
        }
        // The whole table, once: the scan loop and the per-section helpers
        // index it rather than seek back to the file for every header.
        if (shnum != 0) {
            shdrs = malloc(shnum * sizeof(*shdrs));
            if (shdrs == NULL ||
                !read_at(f, (long) ehdr.e_shoff, shdrs,
                         shnum * sizeof(*shdrs))) {
                fprintf(stderr, "%s: failed to read the section header "
                    "table\n", path);
                goto out;
            }
            if (!rela_index_build(&rela, shdrs, shnum)) {
                fprintf(stderr, "%s: failed to index the relocation "
                    "sections\n", path);
                goto out;
            }
        }
    }

    // Section names, for the per-section banner -v prints. Findings carry an
    // offset into the section being scanned, which on a binary with one
    // executable section reads like a file offset but on several -- a
    // BOLT-processed library keeps its unmoved functions in .bolt.org.text
    // beside the ones it moved into .text -- is ambiguous without knowing
    // which section it belongs to. -e needs it too, to identify .init and
    // .fini by name, and --json names the section in every finding.
    //
    // The scan proper now needs it as well, to skip the linker's import glue
    // (see is_linker_stub_section), so the table is read for every run rather
    // than for those callers alone -- it was loaded only under -v, -e, -i and
    // --json, which silently disabled that exclusion in exactly the plain
    // invocation it exists for. A failure to read it still costs only the
    // names: a nameless section is scanned, which is the old behaviour and
    // the conservative direction. e_shstrndx holds
    // SHN_XINDEX when the real index does not fit, with the value in section
    // header 0's sh_link (the same overflow convention as e_shnum).
    if (shnum != 0) {
        uint64_t strndx = ehdr.e_shstrndx;
        if (strndx == SHN_XINDEX) {
            Elf64_Shdr shdr0;
            if (read_at(f, (long) ehdr.e_shoff, &shdr0, sizeof(shdr0))) {
                strndx = shdr0.sh_link;
            } else {
                strndx = SHN_UNDEF;
            }
        }
        Elf64_Shdr strhdr;
        if (strndx != SHN_UNDEF && strndx < shnum &&
            read_at(f, (long) (ehdr.e_shoff + strndx * sizeof(strhdr)),
                    &strhdr, sizeof(strhdr)) &&
            strhdr.sh_size != 0 && strhdr.sh_offset <= file_size &&
            strhdr.sh_size <= file_size - strhdr.sh_offset) {
            shstrtab = malloc(strhdr.sh_size);
            if (shstrtab != NULL &&
                read_at(f, (long) strhdr.sh_offset, shstrtab, strhdr.sh_size)) {
                shstrtab_size = strhdr.sh_size;
                shstrtab[strhdr.sh_size - 1] = '\0';    // bound every lookup
            } else {
                free(shstrtab);
                shstrtab = NULL;
            }
        }
    }

    // Load the function ranges from the symbol table, if the binary kept
    // one. Only SHT_SYMTAB qualifies for the default restriction: the
    // dynamic table survives stripping but lists exported functions only,
    // and restricting the scan to those would silently skip almost every
    // internal function -- a clean report that scanned nothing. With no
    // .symtab (every stripped distro binary) the scan covers whole
    // sections exactly as before; -A forces that even when symbols exist.
    // The census and the JCC audit always scan every executable byte --
    // each is a description of the file, not a per-function report -- so
    // they skip the restriction the same way -A does. -f NAME is different
    // on both counts: an explicit request for one function is meaningful in
    // every mode, and naming an exported function of a stripped library is
    // its point, so it loads always and draws on .dynsym too. Names ride
    // along for -f matching and finding attribution; their string tables
    // stay live in strtabs[].
    // -p measures fractions of the functions, so it needs a denominator. Where
    // .symtab is gone -- most distro binaries -- it falls back to the dynamic
    // table and the report says which it used: exported functions are a biased
    // sample of a library's, but a biased fraction is still a fraction where no
    // sample at all is nothing. Never both, or every exported function would
    // be counted twice and the denominator would be fiction.
    // -c counts a function's repeats of a constant and -n places calls
    // against functions, so they want ranges on the same terms -- .symtab,
    // else the exports -- and say which they got; the sweep itself still
    // covers every byte.
    // A linked image stripped of .symtab may still carry one in its
    // MiniDebugInfo (see load_minidebug_funcs), and where it does that table
    // is the binary's .symtab for every purpose here -- the restriction, -f,
    // attribution and the three function-table reports alike -- because its
    // symbols are the ones the stripped table held. The reports name it, so
    // a reader can tell which table they got.
    bool load_syms = (!scan_all && !census && !jcc_audit && !thunk_audit) ||
        fname != NULL || prop_audit || const_census || inline_census;
    bool have_symtab = false;
    for (uint64_t i = 0; i < shnum; ++i) {
        if (shdrs[i].sh_type == SHT_SYMTAB && shdrs[i].sh_size != 0) {
            have_symtab = true;
            break;
        }
    }
    bool symtab_mini = false;
    if (load_syms && !have_symtab && ehdr.e_type != ET_REL) {
        long got = load_minidebug_funcs(f, shdrs, shnum, shstrtab,
            shstrtab_size, file_size, &funcs, &nfuncs, &strtabs, &nstrtabs);
        if (got == -1) {
            fprintf(stderr, "%s: failed to allocate the MiniDebugInfo "
                "symbols\n", path);
            goto out;
        }
        if (got == -2) {
            fprintf(stderr, "%s: warning: .gnu_debugdata does not decode as "
                "MiniDebugInfo; its symbols are not used\n", path);
        }
        if (got > 0) {
            have_symtab = true;
            symtab_mini = true;
        }
    }
    // Fedora's MiniDebugInfo leaves out every symbol .dynsym already holds
    // (find-debuginfo keeps only the function symbols nm does not list as
    // dynamic), so with it the table is the two together: bash's 1,995
    // there and its 1,763 exports.
    const char *symtab_name = symtab_mini
        ? ".gnu_debugdata (MiniDebugInfo) and .dynsym" : ".symtab";
    bool use_dynsym = fname != NULL || symtab_mini ||
        ((prop_audit || const_census || inline_census) && !have_symtab);
    if (load_syms) {
        // An ET_REL symbol's value is an offset into its own section, so
        // placing it needs that section's address; remember them all while
        // the headers are being read anyway. Only ET_REL asks.
        if (ehdr.e_type == ET_REL && shnum > 0) {
            sec_addr = calloc(shnum, sizeof(*sec_addr));
        }
        for (uint64_t i = 0; i < shnum; ++i) {
            Elf64_Shdr shdr = shdrs[i];
            if (sec_addr != NULL) {
                sec_addr[i] = shdr.sh_addr;
            }
            if (shdr.sh_type != SHT_SYMTAB &&
                !(use_dynsym && shdr.sh_type == SHT_DYNSYM)) {
                continue;
            }
            if (shdr.sh_entsize != sizeof(Elf64_Sym)) {
                fprintf(stderr, "%s: unexpected symbol table entry size %lu\n",
                    path, (unsigned long) shdr.sh_entsize);
                goto out;
            }
            if (shdr.sh_offset > file_size ||
                shdr.sh_size > file_size - shdr.sh_offset) {
                fprintf(stderr, "%s: symbol table out of bounds\n", path);
                goto out;
            }
            size_t nsyms = shdr.sh_size / sizeof(Elf64_Sym);
            if (nsyms == 0) {
                continue;
            }
            Elf64_Sym *syms = malloc(shdr.sh_size);
            if (syms == NULL) {
                fprintf(stderr, "%s: failed to allocate %lu bytes\n",
                    path, (unsigned long) shdr.sh_size);
                goto out;
            }
            if (!read_at(f, (long) shdr.sh_offset, syms, shdr.sh_size)) {
                fprintf(stderr, "%s: failed to read the symbol table\n", path);
                free(syms);
                goto out;
            }
            // The table's string table. Best-effort: without it the
            // symbols still restrict the scan, they just have no names.
            char *strs = NULL;
            uint64_t strs_size = 0;
            Elf64_Shdr strhdr;
            if (shdr.sh_link < shnum &&
                read_at(f, (long) (ehdr.e_shoff +
                                   shdr.sh_link * sizeof(strhdr)),
                        &strhdr, sizeof(strhdr)) &&
                strhdr.sh_size != 0) {
                strs = (char *) load_section(f, &strhdr, file_size);
                if (strs != NULL) {
                    strs_size = strhdr.sh_size;
                    strs[strs_size - 1] = '\0';     // bound every name
                }
            }
            struct func_sym *grown = realloc(funcs,
                (nfuncs + nsyms) * sizeof(*funcs));
            if (grown == NULL) {
                fprintf(stderr, "%s: failed to allocate symbol ranges\n",
                    path);
                free(syms);
                free(strs);
                goto out;
            }
            funcs = grown;
            for (size_t s = 0; s < nsyms; ++s) {
                unsigned type = ELF64_ST_TYPE(syms[s].st_info);
                if ((type != STT_FUNC && type != STT_GNU_IFUNC) ||
                    syms[s].st_shndx == SHN_UNDEF) {
                    continue;
                }
                funcs[nfuncs].value = syms[s].st_value;
                funcs[nfuncs].size = syms[s].st_size;
                funcs[nfuncs].shndx = syms[s].st_shndx;
                funcs[nfuncs].name = strs != NULL &&
                    syms[s].st_name < strs_size
                    ? strs + syms[s].st_name : NULL;
                ++nfuncs;
            }
            free(syms);
            if (strs != NULL) {
                char **g = realloc(strtabs,
                    (nstrtabs + 1) * sizeof(*strtabs));
                if (g == NULL) {
                    free(strs);
                    goto out;
                }
                strtabs = g;
                strtabs[nstrtabs++] = strs;
            }
            if (fname == NULL) {
                break;      // the first .symtab is the restriction set
            }
        }
        // A table with no function symbols at all (some strippers keep
        // it but drop the types) must not exclude every byte.
        if (nfuncs == 0) {
            free(funcs);
            funcs = NULL;
        }
    }

    // The inlining census places calls against every function even when
    // -f narrows the scan to one, so its table is taken here, before the
    // narrowing below. (sec_addr is set only for ET_REL, which -f refuses.)
    if (inline_census && fname != NULL && funcs != NULL) {
        callees = place_functions(funcs, nfuncs, ehdr.e_type == ET_REL,
            sec_addr, shnum, &ncallees);
        callees_owned = true;
    }

    // -e needs link-time target evidence, which a relocatable object does
    // not have. Refuse it here, before the scan: refused after it, the
    // error cut a --json document off after its findings, leaving it
    // unparseable.
    if (endbr && ehdr.e_type == ET_REL) {
        fprintf(stderr,
            "%s: -e requires a linked executable or shared object\n", path);
        goto out;
    }

    // -f: keep only the named function. Sized symbols only (an unsized
    // assembly label has no known extent) and deduplicated by address --
    // the same function appears in .symtab and .dynsym, and legitimately
    // more than once by value under IFUNC aliasing.
    if (fname != NULL) {
        if (ehdr.e_type == ET_REL) {
            fprintf(stderr,
                "%s: -f requires a linked executable or shared object\n",
                path);
            goto out;
        }
        size_t kept = 0;
        for (size_t s = 0; s < nfuncs; ++s) {
            if (funcs[s].name == NULL || strcmp(funcs[s].name, fname) != 0 ||
                funcs[s].size == 0) {
                continue;
            }
            bool dup = false;
            for (size_t k = 0; k < kept; ++k) {
                if (funcs[k].value == funcs[s].value) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                funcs[kept++] = funcs[s];
            }
        }
        if (kept == 0) {
            fprintf(stderr, "%s: no sized function symbol named '%s'\n",
                path, fname);
            goto out;
        }
        nfuncs = kept;
    }

    // The inlining census marks exported callees: the defined, sized
    // functions of .dynsym, whichever table the ranges came from. Best
    // effort -- without the table nothing is marked.
    if (inline_census && ehdr.e_type != ET_REL) {
        for (uint64_t i = 0; i < shnum; ++i) {
            if (shdrs[i].sh_type != SHT_DYNSYM ||
                shdrs[i].sh_entsize != sizeof(Elf64_Sym) ||
                shdrs[i].sh_size == 0) {
                continue;
            }
            Elf64_Sym *syms = (Elf64_Sym *) load_section(f, &shdrs[i],
                file_size);
            if (syms == NULL) {
                break;
            }
            size_t nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
            exports = malloc(nsyms * sizeof(*exports));
            for (size_t s = 0; exports != NULL && s < nsyms; ++s) {
                unsigned type = ELF64_ST_TYPE(syms[s].st_info);
                if ((type == STT_FUNC || type == STT_GNU_IFUNC) &&
                    syms[s].st_shndx != SHN_UNDEF && syms[s].st_size != 0) {
                    exports[nexports++] = syms[s].st_value;
                }
            }
            if (exports != NULL) {
                qsort(exports, nexports, sizeof(*exports), u64_cmp);
            }
            free(syms);
            break;
        }
    }

    // Into section order, once, for the per-section runs below.
    if (funcs != NULL) {
        sort_func_syms(funcs, nfuncs, ehdr.e_type == ET_REL);
    }
    if (thunk_audit && shnum != 0) {
        if (!load_named_symbols(f, shdrs, shnum, file_size, &all_syms,
                                &nall_syms, &strtabs, &nstrtabs)) {
            fprintf(stderr, "%s: failed to load the symbol tables for the "
                "thunk audit\n", path);
            goto out;
        }
        // A thunk the image defines is a local symbol, which strip takes
        // and MiniDebugInfo keeps: without it the thunk's own RET or JMP
        // reads as the hole in the mitigation, and the name that carries a
        // linked image's verdict is missing too.
        bool file_symtab = false;
        for (uint64_t i = 0; i < shnum; ++i) {
            file_symtab |= shdrs[i].sh_type == SHT_SYMTAB &&
                shdrs[i].sh_size != 0;
        }
        if (!file_symtab && ehdr.e_type != ET_REL) {
            size_t before = nall_syms;
            long got = load_minidebug_funcs(f, shdrs, shnum, shstrtab,
                shstrtab_size, file_size, &all_syms, &nall_syms, &strtabs,
                &nstrtabs);
            if (got == -1) {
                fprintf(stderr, "%s: failed to allocate the MiniDebugInfo "
                    "symbols\n", path);
                goto out;
            }
            for (size_t s = before; s < nall_syms; ++s) {
                switch (thunk_family(all_syms[s].name != NULL
                                     ? all_syms[s].name : "")) {
                case 1:
                    mini_return_thunk = true;
                    break;
                case 2:
                    mini_indirect_thunk = true;
                    break;
                default:
                    break;
                }
            }
        }
        sort_func_syms(all_syms, nall_syms, ehdr.e_type == ET_REL);
    }

    // Attribution: hand the summary the named function ranges, sorted and
    // disjoint, so findings tally per function and -v names the holder.
    // Sized symbols only -- a finding in unsized-label code lands in the
    // honest outside-every-range row. Aliases collapse to one name (start
    // ascending, end descending, then name, so the widest range wins and
    // ties break deterministically); overlaps are clipped.
    //
    // An ET_REL symbol is placed by adding its section's address, and only
    // where that address is non-zero. An ordinary object file leaves every
    // section at 0, so its symbols would all pile up at the same addresses
    // and attribute findings to whichever name sorted first -- which is why
    // this used to skip ET_REL outright. A JIT-dump image (tools/*2elf.py)
    // is the case that makes it worth doing: it is relocatable because
    // nothing loads it, yet every section carries the address the engine
    // really compiled at, so the tier and function names are as real as an
    // executable's and the by-function table is the per-tier breakdown.
    //
    // The constant census borrows the same table to bound "within a
    // function", and the inlining census places calls against it -- the
    // full table taken above when -f narrowed this one, otherwise this one.
    if ((!census || const_census || inline_census) && funcs != NULL) {
        attr = place_functions(funcs, nfuncs, ehdr.e_type == ET_REL,
            sec_addr, shnum, &nattr);    // installed into the summary below
    }
    if (inline_census && callees == NULL) {
        callees = attr;
        ncallees = nattr;
    }

    // -p's denominator on a stripped binary. The exports in .dynsym are a
    // biased sample -- Fedora's libxul exports 2 functions where .eh_frame
    // describes 307,434, and an `ls` whose one export is protected reads
    // 100% -- while an FDE is emitted for every compiled function, internal
    // ones included, and survives stripping because the unwinder needs it.
    // So where .symtab is gone the audit walks the FDEs instead, and keeps
    // .dynsym only for an image with no usable .eh_frame (hand-written
    // assembly without CFI). Each FDE's pc_begin is a function's entry, which
    // is what the frame-pointer test measures from. A hot/cold split gives the
    // cold part an FDE of its own, as GCC gives it a symbol of its own, so
    // the two tables count fragments alike. Starts are deduplicated: the
    // table is a set of functions, and two FDEs for one entry would weigh it
    // twice. Relocatable objects keep .symtab, which they always have.
    prop_funcs = funcs;
    nprop_funcs = nfuncs;
    if (prop_audit && ehdr.e_type != ET_REL) {
        struct evidence_build fdes = {NULL, 0, 0};
        struct evidence_build frags = {NULL, 0, 0};
        for (uint64_t i = 0; i < shnum; ++i) {
            const char *nm = shstrtab != NULL &&
                shdrs[i].sh_name < shstrtab_size
                ? shstrtab + shdrs[i].sh_name : "";
            if (shdrs[i].sh_type != SHT_PROGBITS ||
                strcmp(nm, ".eh_frame") != 0) {
                continue;
            }
            uint8_t *frame = load_section(f, &shdrs[i], file_size);
            if (frame != NULL) {
                parse_eh_frame_fragments(frame, shdrs[i].sh_size,
                    shdrs[i].sh_addr, &fdes, &frags);
                free(frame);
            }
        }
        // The cold fragments' starts, from the FDEs whatever table -p uses;
        // a named table adds its `.cold` symbols in the scan loop.
        if (frags.n != 0 && (cold_starts =
                malloc(frags.n * sizeof(*cold_starts))) != NULL) {
            for (size_t r = 0; r < frags.n; ++r) {
                cold_starts[r] = frags.r[r].start;
            }
            ncold_starts = frags.n;
            qsort(cold_starts, ncold_starts, sizeof(*cold_starts), u64_cmp);
        }
        free(frags.r);
        if (!have_symtab && fdes.n != 0) {
            qsort(fdes.r, fdes.n, sizeof(*fdes.r), evidence_cmp);
            prop_funcs = malloc(fdes.n * sizeof(*prop_funcs));
            if (prop_funcs == NULL) {
                free(fdes.r);
                fprintf(stderr, "%s: failed to allocate the .eh_frame "
                    "function table\n", path);
                goto out;
            }
            nprop_funcs = 0;
            for (size_t r = 0; r < fdes.n; ++r) {
                if (nprop_funcs != 0 &&
                    prop_funcs[nprop_funcs - 1].value == fdes.r[r].start) {
                    continue;
                }
                prop_funcs[nprop_funcs].value = fdes.r[r].start;
                prop_funcs[nprop_funcs].size = fdes.r[r].end - fdes.r[r].start;
                prop_funcs[nprop_funcs].shndx = 0;
                prop_funcs[nprop_funcs].name = NULL;
                ++nprop_funcs;
            }
            prop_fdes = true;
        }
        free(fdes.r);
    }

    // The unwind tables, for the correctness class. A relocatable object's
    // .eh_frame is unrelocated -- its pointers are placeholders -- and is
    // left alone.
    if ((classes & X86LINT_CLASS_CORRECTNESS) != 0 && !census &&
        ehdr.e_type != ET_REL) {
        for (uint64_t i = 0; i < shnum; ++i) {
            const char *nm = shstrtab != NULL &&
                shdrs[i].sh_name < shstrtab_size
                ? shstrtab + shdrs[i].sh_name : "";
            if ((shdrs[i].sh_type != SHT_PROGBITS &&
                 shdrs[i].sh_type != SHT_X86_64_UNWIND) ||
                strcmp(nm, ".eh_frame") != 0) {
                continue;
            }
            uint8_t *frame = load_section(f, &shdrs[i], file_size);
            if (frame != NULL) {
                parse_eh_frame_cfa(frame, shdrs[i].sh_size, shdrs[i].sh_addr,
                    &unwind);
                free(frame);
            }
        }
        if (unwind.nfdes != 0) {
            qsort(unwind.fdes, unwind.nfdes, sizeof(*unwind.fdes),
                unwind_fde_cmp);
        }
    }

    xed_tables_init();
    xed_set_verbosity(0);

    // A NULL summary (allocation failure) is tolerated by the API: tallying
    // is skipped and the instruction count reads back as 0.
    summary = x86lint_summary_create();
    if (attr != NULL) {
        x86lint_summary_set_functions(summary, attr, nattr);
    }

    // Likewise the JCC audit: it is the whole report of its own block, and
    // printing zeros there would read as a mitigated binary.
    if (jcc_audit) {
        jcc_data = x86lint_jcc_create();
        if (jcc_data == NULL) {
            fprintf(stderr, "%s: failed to allocate the JCC erratum audit\n",
                path);
            goto out;
        }
    }
    if (zext_audit) {
        zext_data = x86lint_zext_create();
        if (zext_data == NULL) {
            fprintf(stderr, "%s: failed to allocate the zero-extension "
                "audit\n", path);
            goto out;
        }
    }

    if (prop_audit) {
        prop_data = x86lint_build_create();
        if (prop_data == NULL) {
            fprintf(stderr, "%s: failed to allocate the build-property "
                "audit\n", path);
            goto out;
        }
        for (uint64_t i = 0; shstrtab != NULL && i < shnum; ++i) {
            const char *nm = shdrs[i].sh_name < shstrtab_size
                ? shstrtab + shdrs[i].sh_name : "";
            if (strcmp(nm, ".note.go.buildid") == 0 ||
                strcmp(nm, ".gopclntab") == 0) {
                x86lint_build_set_go_abi(prop_data, true);
                break;
            }
        }
        if (ehdr.e_type == ET_REL) {
            find_mark_syms(f, shdrs, shnum, file_size, &marks);
        } else {
            // A linked image's calls have their targets; an object's are
            // still relocations, and the row is not measured there.
            call_resolver_build(&resolver, f, shdrs, shnum, shstrtab,
                shstrtab_size, file_size, funcs, funcs != NULL ? nfuncs : 0);
            fortify.r = &resolver;
            fortify_measured = true;
            // An executable: ET_EXEC, or a PIE -- which asks for a loader,
            // or says DF_1_PIE in its dynamic section when it has none --
            // unless it names itself with DT_SONAME, as a library that can
            // also be run does (libc.so.6 has an interpreter).
            bool pie = false, soname = false;
            for (uint64_t i = 0; i < shnum; ++i) {
                pie |= shstrtab != NULL && shdrs[i].sh_name < shstrtab_size &&
                    strcmp(shstrtab + shdrs[i].sh_name, ".interp") == 0;
                if (shdrs[i].sh_type != SHT_DYNAMIC ||
                    shdrs[i].sh_entsize != sizeof(Elf64_Dyn)) {
                    continue;
                }
                Elf64_Dyn *dyn = (Elf64_Dyn *) load_section(f, &shdrs[i],
                    file_size);
                size_t ndyn = dyn != NULL
                    ? shdrs[i].sh_size / sizeof(Elf64_Dyn) : 0;
                for (size_t k = 0; k < ndyn && dyn[k].d_tag != DT_NULL; ++k) {
                    pie |= dyn[k].d_tag == DT_FLAGS_1 &&
                        (dyn[k].d_un.d_val & DF_1_PIE) != 0;
                    soname |= dyn[k].d_tag == DT_SONAME;
                }
                free(dyn);
            }
            executable = ehdr.e_type == ET_EXEC || (pie && !soname);
        }
    }

    if (thunk_audit) {
        thunk_data = x86lint_thunk_create();
        if (thunk_data == NULL) {
            fprintf(stderr, "%s: failed to allocate the thunk audit\n", path);
            goto out;
        }
    }

    // A census, by contrast, IS the whole report of a -i or -r run, so
    // failing to allocate it degrades to printing zeros; fail hard instead.
    if (census) {
        if (isa_census) {
            census_data = x86lint_census_create();
            if (census_data == NULL) {
                fprintf(stderr, "%s: failed to allocate the ISA census\n",
                    path);
                goto out;
            }
        }
        if (reg_census) {
            regs_data = x86lint_regs_create();
            if (regs_data == NULL) {
                fprintf(stderr, "%s: failed to allocate the register "
                    "census\n", path);
                goto out;
            }
        }
        if (const_census) {
            consts_data = x86lint_consts_create();
            if (consts_data == NULL) {
                fprintf(stderr, "%s: failed to allocate the constant "
                    "census\n", path);
                goto out;
            }
            x86lint_consts_set_functions(consts_data, attr, nattr);
        }
        if (offset_census) {
            offsets_data = x86lint_offsets_create();
            if (offsets_data == NULL) {
                fprintf(stderr, "%s: failed to allocate the offset "
                    "census\n", path);
                goto out;
            }
        }
        if (inline_census) {
            inline_data = x86lint_inline_create();
            if (inline_data == NULL) {
                fprintf(stderr, "%s: failed to allocate the inlining "
                    "census\n", path);
                goto out;
            }
            x86lint_inline_set_functions(inline_data, callees, ncallees);
            x86lint_inline_set_exported(inline_data, exports, nexports);
            // The linker's stubs, so a call into the PLT reads as an
            // import. The scan below skips those sections, so their ranges
            // are taken from the headers here.
            stubs = calloc(shnum != 0 ? shnum : 1, sizeof(*stubs));
            if (stubs == NULL) {
                fprintf(stderr, "%s: failed to allocate the stub ranges\n",
                    path);
                goto out;
            }
            for (uint64_t i = 0; i < shnum; ++i) {
                const Elf64_Shdr *sh = &shdrs[i];
                if (sh->sh_type != SHT_PROGBITS ||
                    !(sh->sh_flags & SHF_EXECINSTR) || sh->sh_size == 0) {
                    continue;
                }
                const char *nm = shstrtab != NULL &&
                    sh->sh_name < shstrtab_size ? shstrtab + sh->sh_name : "";
                if (is_linker_stub_section(nm) &&
                    sh->sh_addr <= UINT64_MAX - sh->sh_size) {
                    stubs[nstubs].start = sh->sh_addr;
                    stubs[nstubs].end = sh->sh_addr + sh->sh_size;
                    nstubs++;
                }
            }
            qsort(stubs, nstubs, sizeof(*stubs), stub_range_cmp);
            x86lint_inline_set_stubs(inline_data, stubs, nstubs);
        }

        // Code evidence, gathered before the scan so every tally can be
        // labeled. Relocatable objects are skipped: their symbol values
        // are section-relative and their .eh_frame unrelocated, so
        // ranges would land in the wrong address space.
        if (ehdr.e_type != ET_REL) {
            Elf64_Shdr pcln_shdr;
            bool have_pcln = false;
            struct evidence_build exec_secs = {NULL, 0, 0};
            for (uint64_t i = 0; i < shnum; ++i) {
                Elf64_Shdr shdr;
                if (!read_at(f, (long) (ehdr.e_shoff + i * sizeof(shdr)),
                             &shdr, sizeof(shdr))) {
                    break;
                }
                const char *name = shstrtab != NULL &&
                    shdr.sh_name < shstrtab_size
                    ? shstrtab + shdr.sh_name : "";
                if (shdr.sh_type == SHT_PROGBITS &&
                    (shdr.sh_flags & SHF_EXECINSTR) && shdr.sh_size != 0) {
                    // The sections the scan loop below will decode,
                    // for validating pclntab claims against.
                    evidence_push(&exec_secs, shdr.sh_addr,
                        shdr.sh_addr + shdr.sh_size);
                }
                if (shdr.sh_type == SHT_SYMTAB ||
                    shdr.sh_type == SHT_DYNSYM) {
                    evidence_funcs +=
                        evidence_from_symtab(f, &shdr, file_size, &evidence);
                } else if (shdr.sh_type == SHT_PROGBITS &&
                           strcmp(name, ".eh_frame") == 0) {
                    uint8_t *frame = load_section(f, &shdr, file_size);
                    if (frame != NULL) {
                        evidence_fdes += parse_eh_frame(frame, shdr.sh_size,
                            shdr.sh_addr, &evidence);
                        free(frame);
                    }
                } else if (shdr.sh_type == SHT_PROGBITS &&
                           strcmp(name, ".gopclntab") == 0) {
                    pcln_shdr = shdr;
                    have_pcln = true;
                }
            }
            // The Go table parses after the walk because validation
            // needs the executable sections. The named section wins;
            // without one the allocated data sections are scanned for
            // the header.
            if (have_pcln) {
                uint8_t *tab = load_section(f, &pcln_shdr, file_size);
                if (tab != NULL) {
                    evidence_gofuncs = pclntab_parse(tab,
                        pcln_shdr.sh_size, &exec_secs, ehdr.e_entry,
                        &evidence);
                    free(tab);
                }
            }
            for (uint64_t i = 0; evidence_gofuncs == 0 && i < shnum; ++i) {
                Elf64_Shdr shdr;
                if (!read_at(f, (long) (ehdr.e_shoff + i * sizeof(shdr)),
                             &shdr, sizeof(shdr))) {
                    break;
                }
                if (shdr.sh_type != SHT_PROGBITS ||
                    (shdr.sh_flags & SHF_ALLOC) == 0 ||
                    (shdr.sh_flags & SHF_EXECINSTR) != 0 ||
                    shdr.sh_size < 16) {
                    continue;
                }
                uint8_t *sec = load_section(f, &shdr, file_size);
                if (sec != NULL) {
                    evidence_gofuncs = pclntab_scan(sec, shdr.sh_size,
                        &exec_secs, ehdr.e_entry, &evidence);
                    free(sec);
                }
            }
            free(exec_secs.r);
            evidence.n = evidence_merge(evidence.r, evidence.n,
                &evidence_covered);
            x86lint_census_set_evidence(census_data, evidence.r,
                evidence.n);
            x86lint_regs_set_evidence(regs_data, evidence.r, evidence.n);
            x86lint_consts_set_evidence(consts_data, evidence.r,
                evidence.n);
            x86lint_offsets_set_evidence(offsets_data, evidence.r,
                evidence.n);
            x86lint_inline_set_evidence(inline_data, evidence.r,
                evidence.n);
        }
    }

    // Opened here, after every way the file itself can be rejected: a tool
    // failure during ELF parsing then leaves stdout empty rather than half a
    // document. A failure inside the scan loop below can still truncate it,
    // which the exit status reports and the diagnostic on stderr explains.
    struct json_ctx jctx = {
        .section = "",
        .funcs = attr,
        .nfuncs = nattr,
        .any = false,
    };
    // The peephole scan runs unless a census or an audit replaces it.
    const bool lint_scan = !census && !jcc_audit && !thunk_audit &&
        !prop_audit && !zext_audit;
    if (json) {
        if (json_docs++ != 0) {
            printf(",\n");
        }
        printf("{\"file\": ");
        json_string(path);
        if (lint_scan) {
            printf(",\n  \"findings\": [");
        }
    }

    int errors = 0;
    const bool by_shndx = ehdr.e_type == ET_REL;
    for (uint64_t i = 0; i < shnum; ++i) {
        Elf64_Shdr shdr = shdrs[i];

        if (shdr.sh_type != SHT_PROGBITS || !(shdr.sh_flags & SHF_EXECINSTR) || shdr.sh_size == 0) {
            continue;
        }

        const char *sec_name = shstrtab != NULL &&
            shdr.sh_name < shstrtab_size ? shstrtab + shdr.sh_name : "";

        // Skip the dynamic linker's import glue; see is_linker_stub_section.
        // -A keeps its contract -- it means scan every byte, and that now
        // includes the glue for anyone auditing a linker rather than a
        // compiler. The ENDBR64 verification (-e) is a separate pass and is
        // deliberately unaffected: PLT entries really are indirect-branch
        // targets under IBT, so whether they carry pads is the one thing
        // about them worth checking. The JCC audit (-j) is exempt for the
        // same kind of reason -- a PLT entry's jump executes and pays the
        // erratum like any other -- and because a verdict about a binary must
        // not come out differently depending on -a.
        bool stub_section = !scan_all && is_linker_stub_section(sec_name);
        if (stub_section && !jcc_audit) {
            continue;
        }

        // Validate the section fits within the file. Done as two checks
        // to avoid wraparound on a forged sh_size near UINT64_MAX.
        if (shdr.sh_offset > file_size ||
            shdr.sh_size > file_size - shdr.sh_offset) {
            fprintf(stderr,
                "%s: section %lu out of bounds (offset %lu size %lu, file %lu)\n",
                path, (unsigned long) i, (unsigned long) shdr.sh_offset,
                (unsigned long) shdr.sh_size, (unsigned long) file_size);
            goto out;
        }

        buf = malloc(shdr.sh_size);
        if (buf == NULL) {
            fprintf(stderr, "%s: failed to allocate %lu bytes\n",
                path, (unsigned long) shdr.sh_size);
            goto out;
        }
        if (!read_at(f, shdr.sh_offset, buf, shdr.sh_size)) {
            fprintf(stderr, "%s: failed to read section %lu\n", path,
                (unsigned long) i);
            goto out;
        }

        // Take out the jump tables a JIT wrote into the code stream, before
        // any pass reads the section: their entries are pointers, and which
        // instructions those decode as depends on the heap address alone.
        // An unlinked object's tables are found by relocation instead (the
        // RIP-relative LEA that would name one is still a placeholder).
        if (ehdr.e_type != ET_REL) {
            size_t tbytes = 0;
            jump_tables += x86lint_mask_jump_tables(buf, shdr.sh_size,
                &tbytes);
            jump_table_bytes += tbytes;
        }

        // The JCC audit runs before the census and before the symbol masking
        // below, because it needs every executable byte exactly as it will be
        // executed: masking rewrites the buffer, and a jump in the padding
        // between two functions still pays the erratum. Like -e it is a
        // separate pass over the whole file, so -A and -f do not change what
        // it sees.
        //
        // It needs the address the code will run at, which a section only
        // supplies two ways. A nonzero sh_addr is that address: a linked
        // executable's, or the real one a JIT reported through
        // tools/jitdump2elf.py (a PIE's load bias is page-aligned and cannot
        // change an address mod 32). A relocatable section at address 0 has
        // yet to be placed, and only its alignment says anything -- at 32 or
        // more the linker must keep every offset's residue, which is exactly
        // why gas raises .text to 32 when it pads; below that the section can
        // land at 16 mod 32 and half the analysis would be wrong. Counted and
        // reported rather than silently analyzed.
        if (jcc_audit) {
            if (shdr.sh_addr != 0 || shdr.sh_addralign >= 32) {
                x86lint_jcc_scan(jcc_data, buf, shdr.sh_size, shdr.sh_addr);
            } else {
                ++jcc_unplaced;
            }
        }
        // The zero-extension audit takes this section's own functions, not
        // the file-wide table: a JIT image reuses addresses across sections
        // (the engine frees code and links new code where it was), so an
        // address alone does not say which function it is in.
        if (zext_audit && !stub_section) {
            x86lint_func_range *own = NULL;
            size_t nown = 0;
            if (funcs != NULL) {
                size_t count;
                size_t first = funcs_in_section(funcs, nfuncs, &shdr, i,
                    by_shndx, &count);
                own = malloc((count != 0 ? count : 1) * sizeof(*own));
                for (size_t s = first; own != NULL && s < first + count;
                     ++s) {
                    uint64_t off = by_shndx ? funcs[s].value
                                            : funcs[s].value - shdr.sh_addr;
                    if (funcs[s].name == NULL || off >= shdr.sh_size) {
                        continue;
                    }
                    uint64_t len = funcs[s].size > shdr.sh_size - off
                        ? shdr.sh_size - off : funcs[s].size;
                    own[nown].start = shdr.sh_addr + off;
                    own[nown].end = shdr.sh_addr + off + (len ? len : 1);
                    own[nown].name = funcs[s].name;
                    ++nown;
                }
                if (own != NULL) {
                    qsort(own, nown, sizeof(*own), attr_range_cmp);
                    // Aliases and overlaps: keep the first of each.
                    size_t k = 0;
                    for (size_t s = 0; s < nown; ++s) {
                        if (k == 0 || own[s].start >= own[k - 1].end) {
                            own[k++] = own[s];
                        }
                    }
                    nown = k;
                }
            }
            x86lint_zext_set_functions(zext_data, own, nown);
            x86lint_zext_scan(zext_data, buf, shdr.sh_size, shdr.sh_addr);
            x86lint_zext_set_functions(zext_data, NULL, 0);
            free(own);
        }

        // The build-property audit is the one pass that walks functions
        // rather than bytes, because its answers are fractions of them. Each
        // function placed in this section is examined once, over its own
        // range and from its own entry, so the counts and the denominator move
        // together. Once per entry, not per symbol: aliases share an address
        // -- identical code folding leaves one body under many names, and
        // Fedora's libxul has 371,786 sized function symbols at 313,772
        // addresses -- and counting each name would weigh that body as many
        // functions. The run is sorted by address, so aliases are adjacent;
        // the widest of them gives the range.
        //
        // The call-site rows (FORTIFY, self-calls) want every call in the
        // section, and the function scans report the calls they decode
        // (x86lint_build_set_branch_fn) rather than a second pass decoding
        // the section again: Fedora's libxul took 29.3 s with that pass and
        // takes 16.6 s without it, for the same report.
        // Below `swept` every byte has been reported. What no function covers
        // -- glue, unsized symbols, the gaps between -- is swept apart, and
        // where one function's range overlaps the last, the overlap is not
        // reported twice. The rows are measured only in a linked image, where
        // each function's address is its own.
        if (prop_audit) {
            uint64_t swept = 0;
            uint8_t *guard_map = by_shndx
                ? mark_reloc_starts(f, shdrs, &rela, i, shdr.sh_size,
                                    file_size, &marks)
                : NULL;
            size_t count;
            size_t first = funcs_in_section(prop_funcs, nprop_funcs, &shdr,
                i, by_shndx, &count);
            for (size_t s = first, e; s < first + count; s = e) {
                const struct func_sym *fn = &prop_funcs[s];
                uint64_t size = fn->size;
                for (e = s + 1; e < first + count &&
                                prop_funcs[e].value == fn->value; ++e) {
                    if (prop_funcs[e].size > size) {
                        size = prop_funcs[e].size;
                    }
                }
                uint64_t off;
                if (by_shndx) {
                    if (fn->value >= shdr.sh_size) {
                        continue;
                    }
                    off = fn->value;
                } else {
                    off = fn->value - shdr.sh_addr;
                }
                if (size == 0) {
                    continue;   // unsized: no range to measure a property over
                }
                uint64_t n = size > shdr.sh_size - off
                    ? shdr.sh_size - off : size;
                // A cold fragment is set apart: by an FDE that starts in a
                // frame, or by any of its names.
                bool cold = u64_contains(cold_starts, ncold_starts,
                    fn->value);
                for (size_t a = s; a < e && !cold; ++a) {
                    cold = prop_funcs[a].name != NULL &&
                        strstr(prop_funcs[a].name, ".cold") != NULL;
                }
                const uint8_t *gm = guard_map != NULL ? guard_map + off : NULL;
                if (fortify_measured) {
                    sweep_calls(&fortify, buf, shdr.sh_addr, swept, off);
                    swept = off > swept ? off : swept;
                    x86lint_build_set_branch_fn(prop_data,
                        off == swept ? call_tally_cb : NULL, &fortify);
                }
                size_t insns;
                if (cold) {
                    insns = x86lint_build_scan_cold_fragment_at(prop_data,
                        buf + off, n,
                        by_shndx ? X86LINT_BUILD_NO_VADDR : fn->value, gm);
                } else {
                    // The address the alignment rows need: a linked image's,
                    // or a relocatable section's offset where the section's
                    // own alignment preserves the residue mod 64.
                    uint64_t at = !by_shndx ? fn->value
                        : shdr.sh_addralign >= 64 ? off
                        : X86LINT_BUILD_NO_VADDR;
                    insns = x86lint_build_scan_function_at(prop_data,
                        buf + off, n, at, gm);
                }
                if (fortify_measured && off + n > swept) {
                    // An overlapping function's scan reported nothing; its
                    // bytes past the last end are swept.
                    if (off < swept) {
                        sweep_calls(&fortify, buf, shdr.sh_addr, swept,
                            off + n);
                    }
                    swept = off + n;
                }
                if (cold) {
                    continue;
                }
                // The language of the group: Rust if any alias says so, else
                // C++ if any is mangled, else unmangled.
                enum symbol_language lang = LANG_UNMANGLED;
                for (size_t a = s; a < e; ++a) {
                    enum symbol_language l =
                        symbol_language(prop_funcs[a].name);
                    if (l == LANG_RUST ||
                        (l == LANG_CXX && lang == LANG_UNMANGLED)) {
                        lang = l;
                    }
                }
                lang_funcs[lang]++;
                lang_insns[lang] += insns;
            }
            if (fortify_measured) {
                sweep_calls(&fortify, buf, shdr.sh_addr, swept, shdr.sh_size);
                x86lint_build_set_branch_fn(prop_data, NULL, NULL);
            }
            free(guard_map);
        }

        // The thunk audit counts the instructions a routed build does not
        // contain, so like the JCC audit it wants every executable byte and
        // the buffer before any masking. Its other half -- which branches a
        // relocation routes to a thunk -- is ELF knowledge, gathered here per
        // section and handed over once after the loop.
        if (thunk_audit) {
            size_t count;
            size_t first = funcs_in_section(all_syms, nall_syms, &shdr, i,
                by_shndx, &count);
            uint8_t *marks = thunk_body_map(all_syms + first, count, &shdr,
                by_shndx);
            count_thunk_relocations(f, shdrs, shnum, &rela, i, file_size,
                shdr.sh_size, &marks, &thunk_ret_relocs, &thunk_ind_relocs);
            x86lint_thunk_scan(thunk_data, buf, shdr.sh_size, marks);
            free(marks);
        }

        // The glue was loaded for the audit alone; nothing else looks at it.
        // Neither does anything else when -j or -s is the whole request: an
        // audit replaces the lint scan for the same reason the census does --
        // it asks a different question about the file rather than adding
        // findings to it -- and a run over a large binary should not pay for a
        // peephole sweep nobody asked for.
        if (stub_section ||
            ((jcc_audit || thunk_audit || prop_audit || zext_audit) &&
             !census)) {
            free(buf);
            buf = NULL;
            continue;
        }

        if (census) {
            // The census only tallies; its report prints once, after the
            // loop, aggregated across sections. Under -f only the named
            // function's slices are scanned -- the per-function census
            // that answers "what level is this one IFUNC target".
            //
            // The constant census reads immediates, and an immediate a
            // relocation will rewrite is a placeholder, not a constant:
            // every `mov r64, imm32` of a kernel module's addresses reads
            // as the value 0. The offset census reads displacements, where
            // the same holds of `mov rax, [rbx + sym]`. Both sweep a copy
            // with those instructions masked out, as the lint scan does,
            // while the ISA, register and inlining censuses keep the bytes
            // as emitted (a relocated call is still a call; where its
            // target goes is the relocation's business, and ET_REL places
            // no function anyway).
            uint8_t *kbuf = buf;
            uint8_t *kcopy = NULL;
            if (consts_data != NULL || offsets_data != NULL) {
                size_t sec_relocs = 0;
                bool reloc_oom = false;
                uint8_t *reloc_map = relocated_field_starts(f, shdrs, &rela,
                    i, shdr.sh_size, file_size, &sec_relocs, &reloc_oom);
                if (reloc_oom) {
                    fprintf(stderr, "%s: failed to read the relocations of "
                        "section %lu; cannot tell which immediates they "
                        "rewrite\n", path, (unsigned long) i);
                    free(reloc_map);
                    goto out;
                }
                if (reloc_map != NULL) {
                    kcopy = malloc(shdr.sh_size);
                    if (kcopy == NULL) {
                        fprintf(stderr, "%s: failed to allocate %lu bytes\n",
                            path, (unsigned long) shdr.sh_size);
                        free(reloc_map);
                        goto out;
                    }
                    memcpy(kcopy, buf, shdr.sh_size);
                    size_t rbytes = 0;
                    relocated_insts += x86lint_mask_relocated(kcopy,
                        shdr.sh_size, reloc_map, &rbytes);
                    relocated_bytes += rbytes;
                    kbuf = kcopy;
                }
                free(reloc_map);
            }
            if (fname != NULL) {
                // -f refused ET_REL above, so the run is by address.
                size_t count;
                size_t first = funcs_in_section(funcs, nfuncs, &shdr, i,
                    false, &count);
                for (size_t s = first; s < first + count; ++s) {
                    uint64_t off = funcs[s].value - shdr.sh_addr;
                    uint64_t len = funcs[s].size > shdr.sh_size - off
                        ? shdr.sh_size - off : funcs[s].size;
                    x86lint_census_scan(census_data, buf + off, len,
                        funcs[s].value);
                    x86lint_regs_scan(regs_data, buf + off, len,
                        funcs[s].value);
                    x86lint_consts_scan(consts_data, kbuf + off, len,
                        funcs[s].value);
                    x86lint_offsets_scan(offsets_data, kbuf + off, len,
                        funcs[s].value);
                    x86lint_inline_scan(inline_data, buf + off, len,
                        funcs[s].value);
                    exec_bytes += len;
                }
            } else {
                x86lint_census_scan(census_data, buf, shdr.sh_size,
                    shdr.sh_addr);
                x86lint_regs_scan(regs_data, buf, shdr.sh_size,
                    shdr.sh_addr);
                x86lint_consts_scan(consts_data, kbuf, shdr.sh_size,
                    shdr.sh_addr);
                x86lint_offsets_scan(offsets_data, kbuf, shdr.sh_size,
                    shdr.sh_addr);
                x86lint_inline_scan(inline_data, buf, shdr.sh_size,
                    shdr.sh_addr);
                exec_bytes += shdr.sh_size;
            }
            free(kcopy);
            free(buf);
            buf = NULL;
            continue;
        }

        // Exclude the instructions a relocation will rewrite, before the
        // function masking, so the sweep that finds their boundaries reads
        // the section exactly as the assembler emitted it. Unlike its
        // sibling below, a failure here is fatal rather than degrading to the
        // full sweep: masking out non-function bytes only suppresses noise,
        // where this suppresses advice that would corrupt a relocation if
        // anyone acted on it, and emitting that quietly is the one outcome
        // this tool must not choose.
        size_t sec_relocs = 0;
        bool reloc_oom = false;
        uint8_t *reloc_map = relocated_field_starts(f, shdrs, &rela, i,
            shdr.sh_size, file_size, &sec_relocs, &reloc_oom);
        if (reloc_oom) {
            fprintf(stderr, "%s: failed to read the relocations of section "
                "%lu; cannot tell which instructions they rewrite\n", path,
                (unsigned long) i);
            free(reloc_map);
            goto out;
        }
        if (reloc_map != NULL) {
            size_t rbytes = 0;
            relocated_insts += x86lint_mask_relocated(buf, shdr.sh_size,
                reloc_map, &rbytes);
            relocated_bytes += rbytes;
            free(reloc_map);
        }

        if (funcs != NULL) {
            size_t count;
            size_t first = funcs_in_section(funcs, nfuncs, &shdr, i,
                by_shndx, &count);
            mask_non_function_bytes(buf, &shdr, i, by_shndx, funcs + first,
                count);
        }

        // Name the section the following findings belong to, and give the
        // address their offsets are relative to, so a site can be located in
        // a disassembly.
        if (verbose) {
            printf("== section %lu%s%s: vaddr 0x%lx, %lu bytes ==\n",
                (unsigned long) i, sec_name[0] != '\0' ? " " : "", sec_name,
                (unsigned long) shdr.sh_addr, (unsigned long) shdr.sh_size);
        }
        jctx.section = sec_name;

        // The function symbols that start in this section, for the one
        // class of finding confined to code reachable from an entry.
        uint64_t *entries = NULL;
        if (funcs != NULL && (classes & X86LINT_CLASS_CORRECTNESS) != 0) {
            size_t count;
            size_t first = funcs_in_section(funcs, nfuncs, &shdr, i,
                by_shndx, &count);
            entries = malloc((count != 0 ? count : 1) * sizeof(*entries));
            size_t nentries = 0;
            for (size_t s = 0; entries != NULL && s < count; ++s) {
                const struct func_sym *fs = &funcs[first + s];
                if (by_shndx ? fs->shndx == i
                             : fs->value >= shdr.sh_addr) {
                    entries[nentries++] =
                        by_shndx ? fs->value : fs->value - shdr.sh_addr;
                }
            }
            x86lint_summary_set_entries(summary, entries, nentries);
        }

        int n = check_instructions(buf, shdr.sh_size, shdr.sh_addr, verbose,
            summary, extensions, target, classes,
            json ? json_finding : NULL, json ? &jctx : NULL);
        x86lint_summary_set_entries(summary, NULL, 0);
        free(entries);
        if (n < 0) {
            goto out;
        }
        errors += n;

        // The unwind tables against the code they describe, one function
        // at a time. The tables are sorted by start; a section holds a run
        // of them.
        for (size_t k = 0; k < unwind.nfdes; ++k) {
            const struct unwind_fde *fde = &unwind.fdes[k];
            if (fde->start < shdr.sh_addr ||
                fde->end > shdr.sh_addr + shdr.sh_size) {
                continue;
            }
            errors += x86lint_unwind_check(buf, shdr.sh_size, shdr.sh_addr,
                fde->start - shdr.sh_addr, fde->end - fde->start,
                unwind.rows + fde->first_row, fde->nrows, verbose, summary,
                json ? json_finding : NULL, json ? &jctx : NULL);
        }

        free(buf);
        buf = NULL;
    }

    if (census) {
        // What backed the unevidenced labels -- or that nothing did, in
        // which case no instruction was labeled and the whole census
        // carries the same "no toolchain claim" weight. Under -f only the
        // named slices were scanned, so the coverage figure is clipped to
        // them: evidence elsewhere in the file labeled nothing here.
        if (fname != NULL && evidence.n != 0) {
            uint64_t covered = 0;
            for (size_t r = 0; r < evidence.n; ++r) {
                for (size_t s = 0; s < nfuncs; ++s) {
                    uint64_t lo = evidence.r[r].start > funcs[s].value
                        ? evidence.r[r].start : funcs[s].value;
                    uint64_t fend = funcs[s].value + funcs[s].size;
                    uint64_t hi = evidence.r[r].end < fend
                        ? evidence.r[r].end : fend;
                    if (hi > lo) {
                        covered += hi - lo;
                    }
                }
            }
            evidence_covered = covered;
        }
        // Each census prints its own copy of the evidence line, so that
        // either report read alone says what its labels rest on.
        if (reg_census) {
            x86lint_regs_print(regs_data, verbose);
            print_code_evidence(evidence.n, evidence_funcs, evidence_fdes,
                evidence_gofuncs, evidence_covered, exec_bytes);
        }
        if (const_census) {
            x86lint_consts_print(consts_data, verbose);
            // What bounded "within a function", so the repeat counts are
            // read against the table that produced them: exports alone
            // leave most of a stripped library's code in no function.
            if (fname != NULL) {
                printf("  functions: the %zu named by -f\n", nattr);
            } else if (nattr == 0 && ehdr.e_type == ET_REL &&
                       funcs != NULL) {
                printf("  functions: %zu symbols, none placed (a relocatable "
                    "object's sections have no addresses), so repeats were "
                    "not counted\n", nfuncs);
            } else if (nattr == 0) {
                printf("  functions: none (no sized function symbols), so "
                    "repeats were not counted\n");
            } else if (have_symtab) {
                printf("  functions: %zu sized from %s\n", nattr, symtab_name);
            } else {
                printf("  functions: %zu exported in .dynsym (.symtab is "
                    "stripped, so the code in no function goes without a "
                    "repeat count)\n", nattr);
            }
            print_code_evidence(evidence.n, evidence_funcs, evidence_fdes,
                evidence_gofuncs, evidence_covered, exec_bytes);
        }
        if (offset_census) {
            x86lint_offsets_print(offsets_data, verbose);
            print_code_evidence(evidence.n, evidence_funcs, evidence_fdes,
                evidence_gofuncs, evidence_covered, exec_bytes);
        }
        if (inline_census) {
            x86lint_inline_print(inline_data, verbose);
            // What the calls were placed against, so a count of calls to
            // no function is read against the table that produced it.
            if (ncallees == 0 && ehdr.e_type == ET_REL && funcs != NULL) {
                printf("  functions: %zu symbols, none placed (a relocatable "
                    "object's sections have no addresses and its calls are "
                    "resolved by relocations), so no call was placed\n",
                    nfuncs);
            } else if (ncallees == 0) {
                printf("  functions: none (no sized function symbols), so no "
                    "call was placed\n");
            } else if (fname != NULL) {
                printf("  functions: %zu sized from %s as callees; call "
                    "sites scanned in the %zu named by -f\n", ncallees,
                    have_symtab ? symtab_name : ".dynsym", nattr);
            } else if (have_symtab) {
                printf("  functions: %zu sized from %s\n", ncallees,
                    symtab_name);
            } else {
                printf("  functions: %zu exported in .dynsym (.symtab is "
                    "stripped, so a call to any other function is a call to "
                    "no sized function)\n", ncallees);
            }
            print_code_evidence(evidence.n, evidence_funcs, evidence_fdes,
                evidence_gofuncs, evidence_covered, exec_bytes);
        }
    }
    if (isa_census) {
        if (!json) {
            x86lint_census_print(census_data, verbose);
            print_code_evidence(evidence.n, evidence_funcs, evidence_fdes,
                evidence_gofuncs, evidence_covered, exec_bytes);
        }

        // The toolchain's own ISA accounting, when it recorded one:
        // ISA_1_NEEDED is the authoritative baseline requirement (the loader
        // refuses to run the binary below it), ISA_1_USED the linker's union
        // of what the objects were allowed to emit anywhere -- the same
        // quantity the census measures from the bytes.
        if (shnum != 0) {
            isa_have_needed = elf_property_word(f, shdrs, shnum, file_size,
                GNU_PROPERTY_X86_ISA_1_NEEDED, &isa_needed);
            isa_have_used = elf_property_word(f, shdrs, shnum, file_size,
                GNU_PROPERTY_X86_ISA_1_USED, &isa_used);
        }
        if (json) {
            // printed with the other reports below
        } else if (isa_have_needed || isa_have_used) {
            printf("  GNU property ISA note:");
            if (isa_have_needed) {
                printf(" needed = ");
                print_isa_mask(isa_needed);
            }
            if (isa_have_used) {
                printf("%s used = ", isa_have_needed ? "," : "");
                print_isa_mask(isa_used);
            }
            printf("\n");
        } else {
            printf("  GNU property ISA note: none\n");
        }

        ifuncs = count_ifuncs(f, path, &ehdr, shnum, file_size);
        if (ifuncs < 0) {
            goto out;
        }
        if (!json) {
            printf("  IFUNC resolvers defined: %ld%s\n", ifuncs,
                ifuncs > 0 ? " (runtime CPU dispatch present)" : "");
        }
    } else if (!census && !json && !jcc_audit && !thunk_audit &&
               !prop_audit && !zext_audit) {
        x86lint_summary_print(summary);
    }

    // The ENDBR64 pass is separate from the peephole scan -- its findings
    // are correctness faults located by virtual address, not encoding
    // opportunities located by section offset -- so it reports its own block
    // and only shares the exit code.
    int endbr_errors = 0;
    if (endbr) {
        endbr_errors = check_elf_endbr64(f, path, &ehdr, shnum, file_size,
            shstrtab, shstrtab_size, verbose, json ? &erep : NULL);
        if (endbr_errors < 0) {
            goto out;
        }
    }

    // The JCC audit likewise reports its own block: one verdict about how the
    // binary was built, which is a different kind of claim from a finding
    // about an instruction.
    int jcc_errors = 0;
    if (jcc_audit && json) {
        jcc_errors = x86lint_jcc_findings(jcc_data, target);
    } else if (jcc_audit) {
        jcc_errors = x86lint_jcc_print(jcc_data, target, verbose);
        if (jcc_unplaced != 0) {
            printf("  %lu executable section%s skipped: relocatable and "
                "aligned under 32, so the boundaries are the linker's to "
                "choose\n", (unsigned long) jcc_unplaced,
                jcc_unplaced == 1 ? "" : "s");
        }
    }
    // The zero-extension audit is a survey, not a verdict, and has no JSON
    // form; only its index findings bear on the exit code.
    int zext_errors = 0;
    if (zext_audit) {
        zext_errors = x86lint_zext_print(zext_data, verbose);
    }

    // The build-property audit, with its corroborating symbol: a protected
    // function calls __stack_chk_fail when the guard does not match, and
    // whether the image names it at all is a cross-check on the coverage the
    // bytes reported.
    if (prop_audit) {
        struct named_symbols named;
        find_named_symbols(f, &ehdr, shnum, file_size, &named);
        // A handler the image defines itself (a static binary's) is a local
        // symbol, which strip takes and MiniDebugInfo keeps.
        for (size_t s = 0; symtab_mini && !named.stack_chk_fail &&
                           s < nfuncs; ++s) {
            named.stack_chk_fail = funcs[s].name != NULL &&
                strcmp(funcs[s].name, "__stack_chk_fail") == 0;
        }
        x86lint_build_set_evidence(prop_data, named.stack_chk_fail);
        prop_chk_fail = named.stack_chk_fail;
        if (!json) {
            x86lint_build_print(prop_data, verbose);
        }
        // Names exist only in a symbol table; FDEs and the exports-only
        // .dynsym fallback say nothing worth tallying about languages.
        prop_named = have_symtab;
        if (!json && prop_named && x86lint_build_functions(prop_data) != 0) {
            static const char *const lang_label[LANG_KINDS] = {
                "C++ (_Z)", "Rust (_R, or _ZN with a 17h hash)",
                "unmangled (C, Go, assembly)",
            };
            printf("  languages by symbol mangling:\n");
            for (int k = 0; k < LANG_KINDS; ++k) {
                printf("    %s: %zu function%s, %zu instructions (%.1f%%)\n",
                    lang_label[k], lang_funcs[k], lang_funcs[k] == 1 ? "" : "s",
                    lang_insns[k], x86lint_build_instructions(prop_data) != 0
                        ? 100.0 * (double) lang_insns[k] /
                          (double) x86lint_build_instructions(prop_data)
                        : 0.0);
            }
        }
        if (!json && x86lint_build_functions(prop_data) != 0) {
            printf("  measured over %s%s\n", have_symtab
                ? "the function symbols in " : "", have_symtab ? symtab_name
                : prop_fdes
                ? "the function entries in .eh_frame (.symtab is stripped)"
                : "the exported functions in .dynsym (.symtab is stripped "
                  "and there is no .eh_frame, so this is a biased sample of "
                  "the binary's functions)");
        }
        if (!json && fortify_measured) {
            print_fortify(&fortify, verbose);
            print_self_calls(&fortify, executable);
        }
    }

    // The thunk audit: its byte-level half is counted, and the symbol
    // evidence that the bytes cannot carry is read now, once for the file.
    int thunk_errors = 0;
    if (thunk_audit) {
        struct named_symbols named;
        find_named_symbols(f, &ehdr, shnum, file_size, &named);
        x86lint_thunk_set_evidence(thunk_data, thunk_ret_relocs,
            thunk_ind_relocs, named.return_thunk || mini_return_thunk,
            named.indirect_thunk || mini_indirect_thunk);
        thunk_errors = json ? x86lint_thunk_findings(thunk_data)
                            : x86lint_thunk_print(thunk_data, verbose);
    }

    uint64_t fbytes = 0;
    if (fname != NULL) {
        for (size_t s = 0; s < nfuncs; ++s) {
            fbytes += funcs[s].size;
        }
    }
    if (json) {
        // The totals close the document because the scan only knows them
        // now. What narrowed the scan rides along in the same terms the
        // human report prints here, so that a restricted scan -- or one that
        // resynchronized past undecodable bytes -- is not read as a clean
        // sweep of the whole file.
        if (lint_scan) {
            printf("\n  ],\n");
            if (fname != NULL) {
                printf("  \"restriction\": {\"function\": ");
                json_string(fname);
                printf(", \"sites\": %zu, \"bytes\": %lu},\n",
                    nfuncs, (unsigned long) fbytes);
            } else if (funcs != NULL) {
                printf("  \"restriction\": {\"symbols\": %zu},\n", nfuncs);
            }
            printf("  \"instructions\": %zu,\n"
                   "  \"skipped\": %zu,\n"
                   "  \"opportunities\": %d",
                x86lint_summary_instructions(summary),
                x86lint_summary_skipped(summary), errors);
        }
        // Each report the run asked for, as an object of its own: the same
        // counts and verdict the human report prints, under stable keys.
        if (isa_census) {
            struct code_evidence ev = {evidence.n, evidence_funcs,
                evidence_fdes, evidence_gofuncs, evidence_covered, exec_bytes};
            json_isa(census_data, &ev, isa_have_needed, isa_needed,
                isa_have_used, isa_used, ifuncs);
        }
        if (endbr) {
            json_endbr(&erep);
        }
        if (jcc_audit) {
            json_jcc(jcc_data, target, jcc_unplaced);
        }
        if (prop_audit) {
            json_properties(prop_data, fortify_measured ? &fortify : NULL,
                executable,
                prop_chk_fail,
                !have_symtab ? (prop_fdes ? "eh_frame" : "dynsym")
                : symtab_mini ? "minidebuginfo" : "symtab",
                prop_named ? lang_funcs : NULL,
                prop_named ? lang_insns : NULL);
        }
        if (thunk_audit) {
            json_thunks(thunk_data);
        }
        printf("\n}");
        if (!many_files) {
            printf("\n");
        }
    } else if (!jcc_audit && !thunk_audit && !prop_audit && !zext_audit) {
        // Nothing of this belongs under -j or -s: the audit is that run's
        // whole report and it covered every executable byte, so both a
        // restriction line and an opportunity count would describe a scan
        // that never ran.
        if (fname != NULL) {
            printf("scan restricted to function '%s': %zu site%s, %lu bytes\n",
                fname, nfuncs, nfuncs == 1 ? "" : "s", (unsigned long) fbytes);
        } else if (funcs != NULL && !census) {
            // -c loads the symbols to attribute repeats, not to restrict.
            printf("scan restricted to %zu function symbols "
                "(-A scans every byte)\n", nfuncs);
        }
        // What the relocations took out, stated rather than left to be
        // inferred from the undecodable-byte count they inflate.
        if (relocated_insts != 0) {
            printf("%lu instruction%s excluded (%lu of the undecodable bytes "
                "above): a relocation rewrites the immediate or displacement "
                "they encode\n", (unsigned long) relocated_insts,
                relocated_insts == 1 ? " was" : "s were",
                (unsigned long) relocated_bytes);
        }
        if (jump_tables != 0) {
            printf("%lu inline jump table%s excluded (%lu of the undecodable "
                "bytes above)\n", (unsigned long) jump_tables,
                jump_tables == 1 ? " was" : "s were",
                (unsigned long) jump_table_bytes);
        }
        if (!census) {
            printf("%d optimization opportunities in %zu instructions\n",
                errors, x86lint_summary_instructions(summary));
        }
    }
    rc = errors != 0 || endbr_errors != 0 || jcc_errors != 0 ||
        thunk_errors != 0 || zext_errors != 0;
    if (total_summary != NULL) {
        x86lint_summary_merge(total_summary, summary);
        total_opportunities += (size_t) errors;
    }

out:
    free(unwind.fdes);
    free(unwind.rows);
    free(cold_starts);
    free(marks.flags);
    call_resolver_free(&resolver);
    endbr_report_free(&erep);
    if (prop_fdes) {
        free(prop_funcs);
    }
    x86lint_build_destroy(prop_data);
    x86lint_thunk_destroy(thunk_data);
    x86lint_jcc_destroy(jcc_data);
    x86lint_zext_destroy(zext_data);
    x86lint_census_destroy(census_data);
    x86lint_regs_destroy(regs_data);
    x86lint_consts_destroy(consts_data);
    x86lint_offsets_destroy(offsets_data);
    x86lint_inline_destroy(inline_data);
    if (callees_owned) {
        free(callees);
    }
    free(exports);
    free(stubs);
    free(evidence.r);
    x86lint_summary_destroy(summary);
    free(attr);
    free(sec_addr);
    for (size_t s = 0; s < nstrtabs; ++s) {
        free(strtabs[s]);
    }
    free(strtabs);
    free(shstrtab);
    free(funcs);
    free(all_syms);
    free(rela.head);
    free(rela.next);
    free(shdrs);
    free(buf);
    fclose(f);
    return rc;
}

int main(int argc, char **argv)
{
    // Exit status follows the grep convention so a gating CI can tell a
    // dirty scan from a broken run: 0 = clean scan, 1 = opportunities
    // found, 2 = tool failure (usage, I/O, malformed ELF, allocation).
    // The -i, -r, -c and -n censuses are informational and never contribute
    // findings.
    const char **paths = NULL;
    size_t npaths = 0;
    for (int i = 1; i < argc; ++i) {
        const char *value;
        const struct option_spec *o = option_match(argv[i], &value);
        if (o == NULL) {
            if (argv[i][0] != '-') {
                const char **g = realloc(paths, (npaths + 1) * sizeof(*paths));
                if (g == NULL) {
                    fprintf(stderr, "%s: out of memory\n", argv[0]);
                    return 2;
                }
                paths = g;
                paths[npaths++] = argv[i];
                continue;
            }
            fprintf(stderr, "%s: unexpected argument '%s'\n", argv[0],
                argv[i]);
            usage(stderr, argv[0]);
            return 2;
        }
        if (o->arg == NULL && value != NULL) {
            fprintf(stderr, "%s: %s takes no value\n", argv[0], o->lng);
            return 2;
        }
        if (o->arg != NULL && value == NULL) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: %s needs a value\n", argv[0], o->lng);
                usage(stderr, argv[0]);
                return 2;
            }
            value = argv[++i];
        }
        switch (o->id) {
        case OPT_VERBOSE:
            verbose = true;
            break;
        case OPT_ALL_BYTES:
            scan_all = true;
            break;
        case OPT_FUNCTION:
            fname = value;
            break;
        case OPT_ENDBR:
            endbr = true;
            break;
        case OPT_ISA:
            isa_census = true;
            break;
        case OPT_REGISTERS:
            reg_census = true;
            break;
        case OPT_CONSTANTS:
            const_census = true;
            break;
        case OPT_OFFSETS:
            offset_census = true;
            break;
        case OPT_INLINING:
            inline_census = true;
            break;
        case OPT_JCC:
            jcc_audit = true;
            break;
        case OPT_ZEXT:
            zext_audit = true;
            break;
        case OPT_THUNKS:
            thunk_audit = true;
            break;
        case OPT_PROPERTIES:
            prop_audit = true;
            break;
        case OPT_JSON:
            json = true;
            break;
        case OPT_ASSUME:
            if (strcmp(value, "bmi1") == 0) {
                extensions |= X86LINT_EXT_BMI1;
            } else if (strcmp(value, "bmi2") == 0) {
                extensions |= X86LINT_EXT_BMI2;
            } else if (strcmp(value, "movbe") == 0) {
                extensions |= X86LINT_EXT_MOVBE;
            } else if (strcmp(value, "apx") == 0) {
                extensions |= X86LINT_EXT_APX;
            } else if (strcmp(value, "avx512") == 0) {
                extensions |= X86LINT_EXT_AVX512;
            } else if (strcmp(value, "v8") == 0) {
                // Not an ISA extension: asserts that R14 holds V8's
                // 4 GB-aligned pointer-compression cage base (see
                // X86LINT_EXT_V8).
                extensions |= X86LINT_EXT_V8;
            } else {
                fprintf(stderr, "%s: unknown --assume extension '%s' "
                    "(known: bmi1, bmi2, movbe, apx, avx512, v8)\n", argv[0], value);
                return 2;
            }
            break;
        case OPT_TUNE:
            // The microarchitecture being tuned for. A different axis from
            // --assume: that says an encoding exists on the target, this
            // says a rewrite is worth making there. The default assumes
            // every documented penalty applies, so it reports only what
            // pays on every core.
            if (!x86lint_target_parse(value, &target)) {
                fprintf(stderr, "%s: unknown --tune target '%s' (known: "
                    "generic, sandybridge, skylake, icelake, "
                    "sapphirerapids, zen, silvermont)\n", argv[0], value);
                return 2;
            }
            break;
        case OPT_ENABLE: {
            // Additional kinds of finding. The default scan reports only
            // verified rewrites, which is what makes a non-zero exit mean
            // "there is something here to fix"; advice the tool cannot
            // check and review items that are not rewrites at all are
            // opt-in. Once enabled they count like any other finding.
            uint32_t klass;
            if (!x86lint_class_parse(value, &klass)) {
                fprintf(stderr, "%s: unknown --enable class '%s' (known: "
                    "advisory, security, correctness, all)\n", argv[0], value);
                return 2;
            }
            classes |= klass;
            break;
        }
        case OPT_HELP:
            usage(stdout, argv[0]);
            return 0;
        }
    }
    if (npaths == 0) {
        usage(stderr, argv[0]);
        return 2;
    }
    // --all-bytes widens the scan to every byte and --function narrows it to
    // one function; combining them has no coherent meaning.
    if (fname != NULL && scan_all) {
        fprintf(stderr, "%s: --all-bytes and --function are mutually "
            "exclusive\n", argv[0]);
        return 2;
    }
    census = isa_census || reg_census || const_census || offset_census ||
        inline_census;
    // --json describes the peephole scan and the verdict reports -- -i, -e,
    // -j, -s and -p each add an object of their own -- but not -v, which
    // would interleave prose with the document, nor the -r, -c, -o and -n
    // censuses, whose tables this schema does not describe. Refused rather
    // than resolved, since either choice would surprise half the callers.
    if (json && zext_audit) {
        fprintf(stderr, "%s: --json cannot be combined with --zext\n",
            argv[0]);
        return 2;
    }
    if (json && (verbose || reg_census || const_census || offset_census ||
                 inline_census)) {
        fprintf(stderr,
            "%s: --json cannot be combined with --verbose or the register, "
            "constant, offset and inlining censuses (--registers, "
            "--constants, --offsets, --inlining)\n", argv[0]);
        return 2;
    }

    // Several files are linted one after another, each with the report it
    // would get alone. The human report heads each with its name and closes
    // with the findings of all of them by type, which is the corpus question
    // a survey asks; --json makes the documents the elements of one array.
    // The exit status is the worst any file earned.
    bool many = npaths > 1;
    many_files = many;
    if (many) {
        total_summary = x86lint_summary_create();
    }
    if (json && many) {
        printf("[\n");
    }
    int worst = 0;
    size_t failed = 0;
    for (size_t k = 0; k < npaths; ++k) {
        if (many && !json) {
            printf("%s==> %s <==\n", k == 0 ? "" : "\n", paths[k]);
            fflush(stdout);
        }
        int rc = lint_file(paths[k]);
        fflush(stdout);
        if (rc == 2) {
            ++failed;
        }
        if (rc > worst) {
            worst = rc;
        }
    }
    if (json && many) {
        printf("\n]\n");
    }
    if (many && !json && !census && !jcc_audit && !thunk_audit &&
        !prop_audit && !zext_audit) {
        printf("\n==> %zu files <==\n", npaths);
        x86lint_summary_print(total_summary);
        printf("%zu optimization opportunities in %zu instructions",
            total_opportunities, x86lint_summary_instructions(total_summary));
        if (failed != 0) {
            printf(" (%zu file%s could not be scanned)", failed,
                failed == 1 ? "" : "s");
        }
        printf("\n");
    }
    x86lint_summary_destroy(total_summary);
    free(paths);
    return worst;
}
