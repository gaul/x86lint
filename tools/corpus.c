/*
 * Copyright 2026 Andrew Gaul <andrew@gaul.org>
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
#include <fcntl.h>
#include <lzma.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "corpus.h"

// The dynamic linker's import glue, excluded exactly as the driver's scan
// excludes it -- see is_linker_stub_section in main.c for the measurement
// that argued for it. It matters more here than there: PLT entries come from
// one fixed ld template, so every entry contributes the *same* adjacent pair,
// and a pair statistic mined across them ranks the linker's habits as though
// they were a compiler's. scan_all keeps its meaning and mines them too.
static bool is_linker_stub_section(const char *name)
{
    return strcmp(name, ".plt") == 0 ||
           strcmp(name, ".iplt") == 0 ||
           strncmp(name, ".plt.", 5) == 0;    // .plt.sec, .plt.got
}

void corpus_decode_init(xed_decoded_inst_t *xedd)
{
    xed_decoded_inst_zero(xedd);
    xed_decoded_inst_set_mode(xedd, XED_MACHINE_MODE_LONG_64,
                              XED_ADDRESS_WIDTH_64b);
    xed_decoded_inst_set_input_chip(xedd, XED_CHIP_ALL);
}

bool corpus_is_target(const uint8_t *targets, size_t off)
{
    if (targets == NULL) {
        return true;
    }
    return (targets[off >> 3] & (1u << (off & 7))) != 0;
}

bool corpus_conditional_write(const xed_decoded_inst_t *xedd)
{
    return xed_decoded_inst_get_category(xedd) == XED_CATEGORY_CMOV;
}

// One bit per byte of the section, set where a direct relative transfer lands
// and at every ENDBR64, the landing pad an indirect branch is allowed to reach.
// Mirrors x86lint.c's collect_branch_targets, including its resync: the
// prepass must walk the bytes exactly as the scan does or the two disagree on
// instruction boundaries. Indirect branches onto unpadded code and jump tables
// leave no mark here, so a range's straight-line assumption remains a
// documented residual risk, the same one x86lint's multi-instruction windows
// carry.
static uint8_t *collect_branch_targets(const uint8_t *code, size_t size)
{
    uint8_t *targets = calloc((size + 7) / 8, 1);
    if (targets == NULL) {
        return NULL;
    }
    for (size_t offset = 0; offset < size;) {
        xed_decoded_inst_t xedd;
        corpus_decode_init(&xedd);
        if (xed_decode(&xedd, code + offset, size - offset) !=
                XED_ERROR_NONE) {
            offset += 1;
            continue;
        }
        size_t next = offset + xed_decoded_inst_get_length(&xedd);
        if (xed_decoded_inst_get_iclass(&xedd) == XED_ICLASS_ENDBR64) {
            targets[offset >> 3] |= (uint8_t) (1u << (offset & 7));
        }
        if (xed_decoded_inst_get_branch_displacement_width_bits(&xedd) != 0) {
            int64_t target = (int64_t) next +
                xed_decoded_inst_get_branch_displacement(&xedd);
            if (target >= 0 && (uint64_t) target < (uint64_t) size) {
                targets[target >> 3] |= (uint8_t) (1u << (target & 7));
            }
        }
        offset = next;
    }
    return targets;
}

// A defined function symbol, as main.c's driver reads it.
struct func_sym {
    uint64_t value;     // st_value: a vaddr, or a section offset in ET_REL
    uint64_t size;      // st_size: 0 for an unsized assembly label
    const char *name;   // into the mapped string table, or NULL
    uint16_t shndx;
};

static int range_cmp(const void *a, const void *b)
{
    const corpus_range *ra = a, *rb = b;
    if (ra->start != rb->start) {
        return ra->start < rb->start ? -1 : 1;
    }
    return 0;
}

// Turn the function symbols landing in one section into the ascending,
// disjoint ranges to scan. Same coverage rule as main.c's
// mask_non_function_bytes -- an unsized symbol runs to the next function's
// start, or the section end -- expressed as ranges rather than as masked-out
// bytes, since a mining tool wants the function boundaries themselves: a pair
// or a def-use distance must not span two functions. Returns the range count,
// 0 when the section holds no function symbol.
static size_t build_func_ranges(const Elf64_Shdr *shdr, uint64_t shndx,
                                bool by_shndx, const struct func_sym *funcs,
                                size_t nfuncs, corpus_range **out)
{
    corpus_range *r = malloc((nfuncs + 1) * sizeof(*r));
    if (r == NULL) {
        return 0;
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
        r[n].name = funcs[i].name;
        ++n;
    }
    if (n == 0) {
        free(r);
        return 0;
    }
    qsort(r, n, sizeof(*r), range_cmp);
    for (size_t i = 0; i < n; ++i) {
        if (r[i].end == r[i].start) {
            r[i].end = i + 1 < n ? r[i + 1].start : shdr->sh_size;
        }
    }
    // Merge overlaps so no byte is scanned twice. Aliased symbols (one
    // address, several names) are the common case; an unsized label inside a
    // sized function is the other. Strictly overlapping only: two functions
    // that abut -- the next starting exactly where the previous ends, which
    // is every function whose size is a multiple of the alignment -- are two
    // functions, and merging them (as `<=` did until 2026-11) handed a
    // per-function tool one range holding several prologues and frames.
    size_t k = 0;
    for (size_t i = 1; i < n; ++i) {
        if (r[i].start < r[k].end) {
            if (r[i].end > r[k].end) {
                r[k].end = r[i].end;
            }
        } else {
            r[++k] = r[i];
        }
    }
    *out = r;
    return k + 1;
}

// Validate an ELF image's section header table and return its section count,
// as main.c validates it: a stride other than sizeof(Elf64_Shdr) would
// misparse the table, and a file with 0xff00 or more sections keeps its real
// count in section header 0's sh_size. Returns -1 when the table is
// malformed; *shnum is zero when there is none.
static int elf_shnum(const uint8_t *base, size_t size, uint64_t *shnum)
{
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *) base;
    *shnum = 0;
    if (ehdr->e_shoff == 0) {
        return 0;
    }
    if (ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shoff > size ||
        size - ehdr->e_shoff < sizeof(Elf64_Shdr)) {
        return -1;
    }
    const Elf64_Shdr *shdrs = (const Elf64_Shdr *) (base + ehdr->e_shoff);
    uint64_t n = ehdr->e_shnum != 0 ? ehdr->e_shnum : shdrs[0].sh_size;
    if (n > (size - ehdr->e_shoff) / sizeof(Elf64_Shdr)) {
        return -1;
    }
    *shnum = n;
    return 0;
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
// an xz-compressed ELF holding just the symbol tables in .gnu_debugdata, which
// gdb reads for backtraces and tools/split.py already relies on. Returns the
// decompressed image, whose symbols carry the same vaddrs as the file's own
// would have, or NULL when there is no such section or it will not decode.
static uint8_t *load_minidebug(const uint8_t *base, size_t size,
                               const Elf64_Shdr *shdrs, uint64_t shnum,
                               const char *shstr, uint64_t shstr_size,
                               size_t *out_size)
{
    if (shstr == NULL) {
        return NULL;
    }
    for (uint64_t i = 0; i < shnum; ++i) {
        const Elf64_Shdr *shdr = &shdrs[i];
        if (shdr->sh_type != SHT_PROGBITS || shdr->sh_name >= shstr_size ||
            strcmp(shstr + shdr->sh_name, ".gnu_debugdata") != 0 ||
            shdr->sh_size == 0 || shdr->sh_offset > size ||
            shdr->sh_size > size - shdr->sh_offset) {
            continue;
        }
        size_t len = 0;
        uint8_t *inner = xz_decompress(base + shdr->sh_offset, shdr->sh_size,
                                       &len);
        if (inner == NULL) {
            return NULL;
        }
        const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *) inner;
        if (len < sizeof(*ehdr) || memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
            ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
            free(inner);
            return NULL;
        }
        *out_size = len;
        return inner;
    }
    return NULL;
}

// Read the symbol table's function ranges, if the image kept one. Only
// SHT_SYMTAB qualifies: .dynsym survives stripping but lists exports alone,
// and scanning just those would mine almost no code while reporting success.
// `base` is a validated ELF image: the mapped file, or its MiniDebugInfo.
// `sh_type` picks the table, SHT_SYMTAB or SHT_DYNSYM, and its functions
// are appended to whatever *out already holds.
static int load_func_syms(const uint8_t *base, size_t file_size,
                          uint64_t shnum, uint32_t sh_type,
                          struct func_sym **out, size_t *nout)
{
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *) base;
    const Elf64_Shdr *shdrs = (const Elf64_Shdr *) (base + ehdr->e_shoff);
    for (uint64_t i = 0; i < shnum; ++i) {
        const Elf64_Shdr *shdr = &shdrs[i];
        if (shdr->sh_type != sh_type ||
            shdr->sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        if (shdr->sh_offset > file_size ||
            shdr->sh_size > file_size - shdr->sh_offset) {
            return -1;
        }
        size_t nsyms = shdr->sh_size / sizeof(Elf64_Sym);
        if (nsyms == 0) {
            return 0;
        }
        const Elf64_Sym *syms = (const Elf64_Sym *) (base + shdr->sh_offset);
        // The symbol names, for the tools that report per function. sh_link
        // names the string table; one that is out of bounds or does not end
        // in a NUL -- the terminator every lookup below relies on -- leaves
        // the names NULL rather than reading past the mapping.
        const char *strtab = NULL;
        uint64_t strtab_size = 0;
        if (shdr->sh_link < shnum) {
            const Elf64_Shdr *str = &shdrs[shdr->sh_link];
            if (str->sh_type == SHT_STRTAB && str->sh_size != 0 &&
                str->sh_offset <= file_size &&
                str->sh_size <= file_size - str->sh_offset &&
                base[str->sh_offset + str->sh_size - 1] == '\0') {
                strtab = (const char *) (base + str->sh_offset);
                strtab_size = str->sh_size;
            }
        }
        struct func_sym *funcs = realloc(*out,
            (*nout + nsyms) * sizeof(*funcs));
        if (funcs == NULL) {
            return -1;
        }
        *out = funcs;
        size_t nfuncs = *nout;
        for (size_t s = 0; s < nsyms; ++s) {
            unsigned type = ELF64_ST_TYPE(syms[s].st_info);
            if ((type != STT_FUNC && type != STT_GNU_IFUNC) ||
                syms[s].st_shndx == SHN_UNDEF) {
                continue;
            }
            funcs[nfuncs].value = syms[s].st_value;
            funcs[nfuncs].size = syms[s].st_size;
            funcs[nfuncs].shndx = syms[s].st_shndx;
            funcs[nfuncs].name = strtab != NULL &&
                syms[s].st_name < strtab_size ? strtab + syms[s].st_name : NULL;
            ++nfuncs;
        }
        // A table stripped of symbol types must not exclude every byte.
        if (nfuncs == 0) {
            free(funcs);
            *out = NULL;
            return 0;
        }
        *nout = nfuncs;
        return 0;
    }
    return 0;
}

int corpus_scan_file(const char *path, bool scan_all, corpus_section_fn fn,
                     void *ctx)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t) sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "%s: not a readable ELF file\n", path);
        close(fd);
        return -1;
    }
    size_t map_len = (size_t) st.st_size;
    uint8_t *base = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) {
        perror(path);
        return -1;
    }

    int rc = -1;
    struct func_sym *funcs = NULL;
    size_t nfuncs = 0;
    uint8_t *inner = NULL;      // the MiniDebugInfo image the names live in
    size_t inner_len = 0;

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *) base;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "%s: not an ELF file\n", path);
        goto out;
    }
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_machine != EM_X86_64) {
        fprintf(stderr, "%s: not a 64-bit x86 ELF file\n", path);
        goto out;
    }

    uint64_t shnum = 0;
    if (elf_shnum(base, map_len, &shnum) != 0) {
        fprintf(stderr, "%s: malformed section header table\n", path);
        goto out;
    }
    if (shnum == 0) {
        fprintf(stderr, "%s: no section headers to scan\n", path);
        goto out;
    }

    const Elf64_Shdr *shdrs = (const Elf64_Shdr *) (base + ehdr->e_shoff);

    // Section names, for the stub exclusion below. e_shstrndx holds
    // SHN_XINDEX when the real index does not fit, with the value in section
    // header 0's sh_link (the same overflow convention as e_shnum). The table
    // is required to end in a NUL, which bounds every lookup into a read-only
    // mapping the way main.c bounds its own copy by writing one. A table that
    // will not validate leaves every name empty and so mines the glue, which
    // is the behaviour this had before and the conservative direction.
    const char *shstr = NULL;
    uint64_t shstr_size = 0;
    uint64_t strndx = ehdr->e_shstrndx;
    if (strndx == SHN_XINDEX) {
        strndx = shdrs[0].sh_link;
    }
    if (strndx != SHN_UNDEF && strndx < shnum) {
        const Elf64_Shdr *s = &shdrs[strndx];
        if (s->sh_size != 0 && s->sh_offset <= map_len &&
            s->sh_size <= map_len - s->sh_offset &&
            base[s->sh_offset + s->sh_size - 1] == '\0') {
            shstr = (const char *) (base + s->sh_offset);
            shstr_size = s->sh_size;
        }
    }

    // Function ranges from the file's own .symtab, or failing that from the
    // symbol table its MiniDebugInfo kept, which a stripped distro library is
    // the whole reason for.
    if (!scan_all) {
        if (load_func_syms(base, map_len, shnum, SHT_SYMTAB, &funcs,
                           &nfuncs) != 0) {
            fprintf(stderr, "%s: malformed symbol table\n", path);
            goto out;
        }
        if (funcs == NULL) {
            inner = load_minidebug(base, map_len, shdrs, shnum, shstr,
                                   shstr_size, &inner_len);
            uint64_t inner_shnum = 0;
            if (inner != NULL &&
                (elf_shnum(inner, inner_len, &inner_shnum) != 0 ||
                 load_func_syms(inner, inner_len, inner_shnum, SHT_SYMTAB,
                                &funcs, &nfuncs) != 0)) {
                fprintf(stderr, "%s: malformed .gnu_debugdata symbol table\n",
                        path);
                goto out;
            }
            // MiniDebugInfo leaves out every symbol .dynsym already holds,
            // so with it the table is the two together, as in main.c;
            // alone it would drop every exported function from the scan.
            if (funcs != NULL &&
                load_func_syms(base, map_len, shnum, SHT_DYNSYM, &funcs,
                               &nfuncs) != 0) {
                fprintf(stderr, "%s: malformed .dynsym\n", path);
                goto out;
            }
        }
    }

    for (uint64_t i = 0; i < shnum; ++i) {
        const Elf64_Shdr *shdr = &shdrs[i];
        if (shdr->sh_type != SHT_PROGBITS ||
            (shdr->sh_flags & SHF_EXECINSTR) == 0 || shdr->sh_size == 0) {
            continue;
        }
        const char *sec_name = shstr != NULL && shdr->sh_name < shstr_size
            ? shstr + shdr->sh_name : "";
        if (!scan_all && is_linker_stub_section(sec_name)) {
            continue;
        }
        if (shdr->sh_offset > map_len ||
            shdr->sh_size > map_len - shdr->sh_offset) {
            fprintf(stderr, "%s: section %lu out of bounds\n", path,
                (unsigned long) i);
            goto out;
        }

        corpus_range whole = { 0, shdr->sh_size };
        corpus_range *ranges = NULL;
        size_t nranges = 0;
        if (funcs != NULL) {
            nranges = build_func_ranges(shdr, i, ehdr->e_type == ET_REL,
                funcs, nfuncs, &ranges);
        }

        corpus_section sec = {
            .path = path,
            .code = base + shdr->sh_offset,
            .size = shdr->sh_size,
            .vaddr = shdr->sh_addr,
            .targets = collect_branch_targets(base + shdr->sh_offset,
                shdr->sh_size),
            .ranges = nranges != 0 ? ranges : &whole,
            .nranges = nranges != 0 ? nranges : 1,
            .by_symbol = nranges != 0,
            .minidebug = nranges != 0 && inner != NULL,
        };
        fn(&sec, ctx);
        free((void *) sec.targets);
        free(ranges);
    }
    rc = 0;

out:
    free(funcs);
    free(inner);
    munmap(base, map_len);
    return rc;
}
