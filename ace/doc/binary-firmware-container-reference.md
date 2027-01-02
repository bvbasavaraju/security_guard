# Binary & Firmware Container Internals Reference

This reference describes byte-level structures relevant to a Rust CBOM scanner. Offsets are byte offsets, zero-based, and relative to the beginning of the named structure or containing file as stated. Unless a format explicitly says otherwise, a parser must take byte order from the format header; it must not infer byte order from the host.

The structures below are discovery and provenance surfaces, not proof that a binary is safe, executable, complete, or trustworthy. Names such as `.rdata`, `.rodata`, and `__const` are conventions, not mandatory semantic guarantees.

**Scope:** Rust CBOM scanner design document. Layouts, offsets, invariants and edge cases only.

**Conventions.** Offsets are zero-based. Numbers prefixed `0x` are hexadecimal. `u16`, `u32`, `u64` are unsigned integers in the container's declared byte order. "32 / 64" gives the value for each word size. *N* is the length of the enclosing container (not necessarily the file).

---

## 0. Global invariants

All additions and multiplications used to form ranges must be checked for overflow before access. A range is valid only when its start is within the containing byte span and its full length fits that span. A string is valid only when its terminator is found within the format-defined bound. Parsers should preserve original file offsets and raw values even when a higher-level interpretation is unavailable.

**Diagram: detection and parsing pipeline**

```mermaid
flowchart TD
    A["Input bytes"] --> B{"Leading magic?"}
    B -->|"7F 45 4C 46"| E["ELF parser"]
    B -->|"MZ"| P["PE parser"]
    B -->|"Thin Mach-O"| M["Mach-O parser"]
    B -->|"CAFEBABE or CAFEBABF"| F["Fat validation"]
    B -->|"ar magic"| R["ar parser"]
    B -->|"Other"| W["Firmware probes"]
    F -->|"Each slice"| M
    F -->|"Each slice"| R
    R -->|"Each member, probe again"| B
    E --> S["Structured scan"]
    P --> S
    M --> S
    W -->|"Recognized"| S
    W -->|"Unrecognized"| C["Raw coverage scan"]
    S --> C
    C --> O["Findings with provenance and diagnostics"]
```

These apply to every parser.

| ID | Invariant |
|----|-----------|
| G1 | A range `(off, size)` is valid only if `off ≤ N` and `size ≤ N − off`. The form `off + size ≤ N` is unsafe because the sum can wrap. |
| G2 | Table extents (`count × entry_size`) use checked multiplication. |
| G3 | No structure is assumed to be naturally aligned within the input buffer. |
| G4 | Declared entry sizes are compared with the specified size. Smaller is malformed. Larger is used as the stride only where the format permits extension. |
| G5 | Strings are bounded byte sequences. NUL termination and UTF-8 validity are never assumed. |
| G6 | Counts, nesting depth, total diagnostics and total decoded bytes have configured upper limits. |
| G7 | Every offset has a declared base: file, container, slice, member, segment, section, virtual address or RVA. |
| G8 | Structural failure never suppresses raw byte scanning of the affected range. |

---

## 1. ELF

**Diagram: ELF file, linking and execution views**

```mermaid
flowchart TB
    H["ELF header<br/>52 or 64 bytes"]
    H -->|"e_phoff"| PH["Program header table"]
    H -->|"e_shoff"| SH["Section header table"]
    PH -->|"PT_LOAD"| SEG["Loadable segments"]
    PH -->|"PT_DYNAMIC"| DYN["Dynamic entries"]
    SH --> TXT[".text"]
    SH --> RO[".rodata"]
    SH --> REL[".data.rel.ro"]
    SH --> DS[".dynsym"]
    SH --> ST[".symtab (absent if stripped)"]
    DS -->|"sh_link"| DSTR[".dynstr"]
    ST -->|"sh_link"| STR[".strtab"]
    DYN -->|"DT_NEEDED offset"| DSTR
    SEG -.->|"may contain"| TXT
    SEG -.->|"may contain"| RO
```

### 1.1 Identification (`e_ident`, 16 bytes)

The ELF identification array `e_ident` begins at file offset 0 and is 16 bytes:

Reject unsupported class or data encodings as unsupported, not as evidence that a candidate is raw data. A recognized magic with a truncated identification or invalid class/data value is a corrupt or unsupported ELF candidate, depending on the failure.

| Offset | Field | Values |
|---|---|---|
| 0x00 (0) | Magic | `7F 45 4C 46` |
| 0x04 (4) | `EI_CLASS` | 1 = 32-bit, 2 = 64-bit |
| 0x05 (5) | `EI_DATA` | 1 = little-endian, 2 = big-endian |
| 0x06 (6) | `EI_VERSION` | 1 |
| 0x07 (7) | `EI_OSABI` | Informational; often 0 |
| 0x08 (8) | `EI_ABIVERSION` | ABI-specific |
| 0x09 (9)–0x0F (15) | Padding | Not to be trusted as zero |

`EI_CLASS` selects the layout and `EI_DATA` the byte order of every later multibyte field. Class is independent of machine type (for example, x32 is ELFCLASS32 with `EM_X86_64`).

### 1.2 File header

`e_ehsize` must cover the selected class's fixed header. The table gives offsets from the start of the ELF header; all multibyte values use the `EI_DATA` byte order.

**Packet diagram: file header**

*Each row is 8 bytes per side; the number at the left of each side is the decimal offset of the row.*

```mermaid
block-beta
    columns 19
    h32["ELF32 (52 bytes)"]:9 space h64["ELF64 (64 bytes)"]:9
    oa_0["0"] fa_0_0["magic"]:4 fa_0_1["class"] fa_0_2["data"] fa_0_3["ver"] fa_0_4["ABI"] space ob_0["0"] fb_0_0["magic"]:4 fb_0_1["class"] fb_0_2["data"] fb_0_3["ver"] fb_0_4["ABI"]
    oa_1["8"] fa_1_0["abiv"] fa_1_1["padding"]:7 space ob_1["8"] fb_1_0["abiv"] fb_1_1["padding"]:7
    oa_2["16"] fa_2_0["e_type"]:2 fa_2_1["e_machine"]:2 fa_2_2["e_version"]:4 space ob_2["16"] fb_2_0["e_type"]:2 fb_2_1["e_machine"]:2 fb_2_2["e_version"]:4
    oa_3["24"] fa_3_0["e_entry"]:4 fa_3_1["e_phoff"]:4 space ob_3["24"] fb_3_0["e_entry"]:8
    oa_4["32"] fa_4_0["e_shoff"]:4 fa_4_1["e_flags"]:4 space ob_4["32"] fb_4_0["e_phoff"]:8
    oa_5["40"] fa_5_0["e_ehsize"]:2 fa_5_1["e_phentsize"]:2 fa_5_2["e_phnum"]:2 fa_5_3["e_shentsize"]:2 space ob_5["40"] fb_5_0["e_shoff"]:8
    oa_6["48"] fa_6_0["e_shnum"]:2 fa_6_1["e_shstrndx"]:2 space:4 space ob_6["48"] fb_6_0["e_flags"]:4 fb_6_1["e_ehsize"]:2 fb_6_2["e_phentsize"]:2
    space:9 space ob_7["56"] fb_7_0["e_phnum"]:2 fb_7_1["e_shentsize"]:2 fb_7_2["e_shnum"]:2 fb_7_3["e_shstrndx"]:2
    style h32 fill:none,stroke:none
    style h64 fill:none,stroke:none
    style oa_0 fill:none,stroke:none
    style ob_0 fill:none,stroke:none
    style oa_1 fill:none,stroke:none
    style ob_1 fill:none,stroke:none
    style oa_2 fill:none,stroke:none
    style ob_2 fill:none,stroke:none
    style oa_3 fill:none,stroke:none
    style ob_3 fill:none,stroke:none
    style oa_4 fill:none,stroke:none
    style ob_4 fill:none,stroke:none
    style oa_5 fill:none,stroke:none
    style ob_5 fill:none,stroke:none
    style oa_6 fill:none,stroke:none
    style ob_6 fill:none,stroke:none
    style ob_7 fill:none,stroke:none
```

Size: 52 / 64 bytes.

| Field | Offset 32 / 64 | Width 32 / 64 |
|---|---|---|
| `e_type` | 0x10 (16) / 0x10 (16) | 2 |
| `e_machine` | 0x12 (18) / 0x12 (18) | 2 |
| `e_version` | 0x14 (20) / 0x14 (20) | 4 |
| `e_entry` | 0x18 (24) / 0x18 (24) | 4 / 8 |
| `e_phoff` | 0x1C (28) / 0x20 (32) | 4 / 8 |
| `e_shoff` | 0x20 (32) / 0x28 (40) | 4 / 8 |
| `e_flags` | 0x24 (36) / 0x30 (48) | 4 |
| `e_ehsize` | 0x28 (40) / 0x34 (52) | 2 |
| `e_phentsize` | 0x2A (42) / 0x36 (54) | 2 (32 / 56) |
| `e_phnum` | 0x2C (44) / 0x38 (56) | 2 |
| `e_shentsize` | 0x2E (46) / 0x3A (58) | 2 (40 / 64) |
| `e_shnum` | 0x30 (48) / 0x3C (60) | 2 |
| `e_shstrndx` | 0x32 (50) / 0x3E (62) | 2 |

**Extended numbering** (values held in section header 0):

| Condition | Real value |
|---|---|
| `e_shnum = 0` and `e_shoff ≠ 0` | `sh_size` |
| `e_shstrndx = 0xFFFF` | `sh_link` |
| `e_phnum = 0xFFFF` | `sh_info` |

### 1.3 Program headers (execution view)

Program headers describe segments used to construct a process image. Section headers describe linkable and named file sections. Program headers are the preferred runtime view; section headers may be absent from a stripped or deliberately reduced image. Neither table may be assumed to precede the other. Validate the complete table using `offset + count × entry_size` with checked arithmetic, and ensure the entry size is at least the fixed class-specific size before decoding.

**Packet diagram: program header**

*Each row is 8 bytes per side; the number at the left of each side is the decimal offset of the row.*

```mermaid
block-beta
    columns 19
    h32["ELF32 (32 bytes)"]:9 space h64["ELF64 (56 bytes)"]:9
    oa_0["0"] fa_0_0["p_type"]:4 fa_0_1["p_offset"]:4 space ob_0["0"] fb_0_0["p_type"]:4 fb_0_1["p_flags"]:4
    oa_1["8"] fa_1_0["p_vaddr"]:4 fa_1_1["p_paddr"]:4 space ob_1["8"] fb_1_0["p_offset"]:8
    oa_2["16"] fa_2_0["p_filesz"]:4 fa_2_1["p_memsz"]:4 space ob_2["16"] fb_2_0["p_vaddr"]:8
    oa_3["24"] fa_3_0["p_flags"]:4 fa_3_1["p_align"]:4 space ob_3["24"] fb_3_0["p_paddr"]:8
    space:9 space ob_4["32"] fb_4_0["p_filesz"]:8
    space:9 space ob_5["40"] fb_5_0["p_memsz"]:8
    space:9 space ob_6["48"] fb_6_0["p_align"]:8
    style h32 fill:none,stroke:none
    style h64 fill:none,stroke:none
    style oa_0 fill:none,stroke:none
    style ob_0 fill:none,stroke:none
    style oa_1 fill:none,stroke:none
    style ob_1 fill:none,stroke:none
    style oa_2 fill:none,stroke:none
    style ob_2 fill:none,stroke:none
    style oa_3 fill:none,stroke:none
    style ob_3 fill:none,stroke:none
    style ob_4 fill:none,stroke:none
    style ob_5 fill:none,stroke:none
    style ob_6 fill:none,stroke:none
```

| Field | ELF32 offset | ELF64 offset |
|---|---|---|
| `p_type` | 0x00 (0) | 0x00 (0) |
| `p_flags` | 0x18 (24) | 0x04 (4) |
| `p_offset` | 0x04 (4) | 0x08 (8) |
| `p_vaddr` | 0x08 (8) | 0x10 (16) |
| `p_paddr` | 0x0C (12) | 0x18 (24) |
| `p_filesz` | 0x10 (16) | 0x20 (32) |
| `p_memsz` | 0x14 (20) | 0x28 (40) |
| `p_align` | 0x1C (28) | 0x30 (48) |

Relevant types: `PT_LOAD`=1, `PT_DYNAMIC`=2, `PT_INTERP`=3, `PT_NOTE`=4.

- For `PT_LOAD`, `p_filesz ≤ p_memsz`. The excess is zero-fill with no file bytes.
- Virtual address *v* maps to a file offset only if `p_vaddr ≤ v < p_vaddr + p_filesz`; the offset is `p_offset + (v − p_vaddr)`.
- In firmware, `p_paddr` (load address, e.g. flash) may differ from `p_vaddr` (run address, e.g. RAM).

### 1.4 Section headers (linking view)

`SHT_NOBITS` (notably `.bss`) has a memory size but occupies no corresponding file bytes; its `sh_offset` must not be used as a readable data range. Section names are offsets into the section-header string table and require bounded NUL-terminated lookup.

**Packet diagram: section header**

*Each row is 8 bytes per side; the number at the left of each side is the decimal offset of the row.*

```mermaid
block-beta
    columns 19
    h32["ELF32 (40 bytes)"]:9 space h64["ELF64 (64 bytes)"]:9
    oa_0["0"] fa_0_0["sh_name"]:4 fa_0_1["sh_type"]:4 space ob_0["0"] fb_0_0["sh_name"]:4 fb_0_1["sh_type"]:4
    oa_1["8"] fa_1_0["sh_flags"]:4 fa_1_1["sh_addr"]:4 space ob_1["8"] fb_1_0["sh_flags"]:8
    oa_2["16"] fa_2_0["sh_offset"]:4 fa_2_1["sh_size"]:4 space ob_2["16"] fb_2_0["sh_addr"]:8
    oa_3["24"] fa_3_0["sh_link"]:4 fa_3_1["sh_info"]:4 space ob_3["24"] fb_3_0["sh_offset"]:8
    oa_4["32"] fa_4_0["sh_addralign"]:4 fa_4_1["sh_entsize"]:4 space ob_4["32"] fb_4_0["sh_size"]:8
    space:9 space ob_5["40"] fb_5_0["sh_link"]:4 fb_5_1["sh_info"]:4
    space:9 space ob_6["48"] fb_6_0["sh_addralign"]:8
    space:9 space ob_7["56"] fb_7_0["sh_entsize"]:8
    style h32 fill:none,stroke:none
    style h64 fill:none,stroke:none
    style oa_0 fill:none,stroke:none
    style ob_0 fill:none,stroke:none
    style oa_1 fill:none,stroke:none
    style ob_1 fill:none,stroke:none
    style oa_2 fill:none,stroke:none
    style ob_2 fill:none,stroke:none
    style oa_3 fill:none,stroke:none
    style ob_3 fill:none,stroke:none
    style oa_4 fill:none,stroke:none
    style ob_4 fill:none,stroke:none
    style ob_5 fill:none,stroke:none
    style ob_6 fill:none,stroke:none
    style ob_7 fill:none,stroke:none
```

| Field | ELF32 offset | ELF64 offset |
|---|---|---|
| `sh_name` | 0x00 (0) | 0x00 (0) |
| `sh_type` | 0x04 (4) | 0x04 (4) |
| `sh_flags` | 0x08 (8) | 0x08 (8) |
| `sh_addr` | 0x0C (12) | 0x10 (16) |
| `sh_offset` | 0x10 (16) | 0x18 (24) |
| `sh_size` | 0x14 (20) | 0x20 (32) |
| `sh_link` | 0x18 (24) | 0x28 (40) |
| `sh_info` | 0x1C (28) | 0x2C (44) |
| `sh_addralign` | 0x20 (32) | 0x30 (48) |
| `sh_entsize` | 0x24 (36) | 0x38 (56) |

Types: `PROGBITS`=1, `SYMTAB`=2, `STRTAB`=3, `DYNAMIC`=6, `NOBITS`=8, `DYNSYM`=11.

- `SHT_NOBITS` occupies no file bytes; its `sh_offset`/`sh_size` must not be range-checked as data.
- `SHF_COMPRESSED` (0x800) prefixes a compression header: 12 bytes (type, size, alignment) in ELF32; 24 bytes (type, reserved, size, alignment) in ELF64.
- Section headers are advisory for execution. They may be absent, stripped or deliberately false. Where they disagree with program headers, record both.

### 1.5 Regions of interest

`.dynsym` is the dynamic symbol table, normally paired through `sh_link` with `.dynstr`; it may remain in a stripped executable because dynamic linking needs it. `.symtab` is the fuller static/link-time symbol table, normally paired with `.strtab`; stripping commonly removes it and its string table. Symbol names are string-table offsets, not inline strings. Decode an entry only when its section's `sh_entsize`, `sh_size`, and linked string table are consistent with the class and ABI. ELF32 symbol entries are 16 bytes and ELF64 entries are 24 bytes under the standard ABI.

`.rodata` commonly contains read-only constants. `.data.rel.ro` commonly contains data that needs relocations before being made read-only; its name does not itself establish permissions. The section-to-segment mapping and program-header flags determine runtime mapping and permissions. Searchers must not assume strings or dependencies are confined to these sections.

| Region | Content | Notes |
|---|---|---|
| `.dynsym` + `.dynstr` | Runtime imports and exports | Survives normal stripping; `.dynsym.sh_link` names the string table. |
| `.symtab` + `.strtab` | Full link-time symbols | Removed by `strip`. |
| `.rodata`, `.rodata.*` | Constants, S-boxes, OIDs, strings | Mergeable string sections may share suffixes. |
| `.data.rel.ro` | Constant data requiring relocation (pointer tables, vtables) | On-disk pointer values may be zero or unrelocated; the meaning can reside in relocation addends. |
| `.text` | Code | May embed cryptographic constants as immediates or literal pools. |

**Symbol entry**

**Packet diagram: symbol entry**

*Each row is 8 bytes per side; the number at the left of each side is the decimal offset of the row.*

```mermaid
block-beta
    columns 19
    h32["ELF32 (16 bytes)"]:9 space h64["ELF64 (24 bytes)"]:9
    oa_0["0"] fa_0_0["st_name"]:4 fa_0_1["st_value"]:4 space ob_0["0"] fb_0_0["st_name"]:4 fb_0_1["st_info"] fb_0_2["st_other"] fb_0_3["st_shndx"]:2
    oa_1["8"] fa_1_0["st_size"]:4 fa_1_1["st_info"] fa_1_2["st_other"] fa_1_3["st_shndx"]:2 space ob_1["8"] fb_1_0["st_value"]:8
    space:9 space ob_2["16"] fb_2_0["st_size"]:8
    style h32 fill:none,stroke:none
    style h64 fill:none,stroke:none
    style oa_0 fill:none,stroke:none
    style ob_0 fill:none,stroke:none
    style oa_1 fill:none,stroke:none
    style ob_1 fill:none,stroke:none
    style ob_2 fill:none,stroke:none
```

| Field | ELF32 (16 bytes) | ELF64 (24 bytes) |
|---|---|---|
| `st_name` | 0x00 (0) | 0x00 (0) |
| `st_value` | 0x04 (4) | 0x08 (8) |
| `st_size` | 0x08 (8) | 0x10 (16) |
| `st_info` | 0x0C (12) | 0x04 (4) |
| `st_other` | 0x0D (13) | 0x05 (5) |
| `st_shndx` | 0x0E (14) | 0x06 (6) |

Special indices: `SHN_UNDEF`=0, `SHN_ABS`=0xFFF1, `SHN_COMMON`=0xFFF2, `SHN_XINDEX`=0xFFFF (real index in `SHT_SYMTAB_SHNDX`). In `ET_REL`, `st_value` is section-relative; in `ET_EXEC`/`ET_DYN` it is a virtual address (TLS symbols excepted). `st_size = 0` means unknown, not empty.

### 1.6 Dynamic section

`DT_NEEDED` is a dynamic tag whose `d_un.d_val` is an offset into the dynamic string table identified by `DT_STRTAB`, bounded by `DT_STRSZ` when available. Dynamic entries are 8 bytes in ELF32 and 16 bytes in ELF64; each contains a tag (`d_tag`) and a value/pointer union (`d_un`). A dynamic array is bounded by its containing `PT_DYNAMIC`/`SHT_DYNAMIC` extent and ends at `DT_NULL`; unterminated arrays are malformed. Resolve `DT_STRTAB` virtual addresses to file bytes through a file-backed load segment; do not treat a virtual address as a file offset. Multiple `DT_NEEDED` entries are valid.

Entries are (`d_tag`, `d_val`) pairs of 8 / 16 bytes, ending at `DT_NULL`.

| Tag | Value | Meaning |
|---|---|---|
| `DT_NEEDED` | 1 | Offset of a dependency name in the dynamic string table |
| `DT_STRTAB` | 5 | **Virtual address** of the string table |
| `DT_STRSZ` | 10 | String table size |
| `DT_SONAME` | 14 | Own shared-object name |
| `DT_RPATH` / `DT_RUNPATH` | 15 / 29 | Search paths |

`DT_STRTAB` is translated through `PT_LOAD`. `DT_NEEDED` is evidence of linkage intent, not of algorithm use, and misses `dlopen` loading and static linking.

### 1.7 File types and stripping

`e_type` values of primary interest are `ET_REL` (`1`, relocatable object), `ET_EXEC` (`2`, executable), and `ET_DYN` (`3`, shared object or commonly a position-independent executable). `ET_DYN` alone does not distinguish a shared library from a PIE. `ET_REL` generally has no loadable program image; its section data and relocation records are the useful analysis surfaces.

| `e_type` | Value | Characteristics |
|---|---|---|
| `ET_REL` | 1 | Relocatable object; no program headers normally; symbols and relocations essential |
| `ET_EXEC` | 2 | Fixed-address executable |
| `ET_DYN` | 3 | Shared object **or** position-independent executable |
| `ET_CORE` | 4 | Core dump |

A PIE is suggested by `PT_INTERP` or `DF_1_PIE` (0x08000000 in `DT_FLAGS_1`). Neither `e_type` nor a filename alone distinguishes it from a library. "Stripped" means no `SHT_SYMTAB`; `.dynsym` may remain. Section-header removal (`e_shoff = 0`) is a separate, stronger condition.

### 1.8 Malformed-offset traps

- Header tables beyond *N*, or overlapping the file header.
- `count × entsize` overflow, especially with extended numbering.
- `e_shstrndx` out of range or not a `STRTAB`.
- Name offsets outside their string table, or unterminated.
- `sh_link` pointing to itself or to the wrong section type.
- `sh_entsize = 0` on symbol tables (division hazard).
- Overlapping `PT_LOAD` segments giving ambiguous address translation.
- Missing `DT_NULL`.
- Compression headers declaring implausible decompressed sizes.

---

## 2. PE/COFF

**Diagram: PE image in file order**

```mermaid
flowchart TB
    A["0x00: DOS header, MZ<br/>0x3C holds e_lfanew"] --> B["PE signature"]
    B --> C["COFF header, 20 bytes"]
    C --> D["Optional header<br/>data directories"]
    D --> E["Section headers, 40 bytes each"]
    E --> F["Section raw data<br/>.text, .rdata, .data"]
    F --> G["Overlay<br/>may include certificate table"]
    D -.->|"directory 1 and 13, RVA"| I["Imports and delay imports"]
    D -.->|"directory 0, RVA"| X["Exports"]
    D -.->|"directory 4, FILE OFFSET"| G
    I -.->|"resolved via section headers"| F
    X -.->|"resolved via section headers"| F
```

All image fields are little-endian.

### 2.1 Signature chain

The conventional PE image begins with `MZ` (`4D 5A`) at file offset 0. The DOS header is 64 bytes; its `e_lfanew` field is a 32-bit little-endian file offset at byte offset `0x3c`. At that offset, require the four bytes `PE 00 00` (`50 45 00 00`). `e_lfanew` is untrusted: validate it and the following complete headers against the file length before reading them.

| Location | Content |
|---|---|
| 0x00 (0) | `4D 5A` (`MZ`); DOS header is 64 bytes |
| 0x3C (60) | `e_lfanew` (u32) |
| `e_lfanew` | `50 45 00 00` |
| `e_lfanew` + 4 | COFF file header, 20 bytes |
| `e_lfanew` + 24 | Optional header, `SizeOfOptionalHeader` bytes |

`MZ` without a valid `PE\0\0` may be a plain DOS program or another format (NE, LE). It is not automatically a corrupt PE.

### 2.2 COFF file header

All values are little-endian. `SizeOfOptionalHeader` determines where section headers begin; do not assume a fixed optional-header size. A COFF object file can have COFF structures without the DOS/PE image wrapper. Treat such objects as COFF candidates, not as PE images.

**Packet diagram: PE signature and COFF header (24 bytes, from e_lfanew)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-3: "PE signature"
    4-5: "Machine"
    6-7: "Sections"
    8-11: "TimeDateStamp"
    12-15: "SymbolTablePtr"
    16-19: "NumberOfSymbols"
    20-21: "OptHdrSize"
    22-23: "Flags"
```

| Offset | Field | Width |
|---|---|---|
| 0 | `Machine` (0x014C x86, 0x8664 x64, 0xAA64 ARM64, 0x01C4 ARMv7 Thumb-2) | 2 |
| 2 | `NumberOfSections` | 2 |
| 4 | `TimeDateStamp` | 4 |
| 8 | `PointerToSymbolTable` | 4 |
| 12 | `NumberOfSymbols` | 4 |
| 16 | `SizeOfOptionalHeader` | 2 |
| 18 | `Characteristics` | 2 |

### 2.3 Optional header

The optional-header magic at its first two bytes is `0x10b` for PE32 and `0x20b` for PE32+. These imply different field widths and different offsets for several fields. Common Windows linker output uses 224-byte PE32 or 240-byte PE32+ optional headers, but the COFF-declared size is authoritative. The data-directory array begins at optional-header offset 96 in PE32 and 112 in PE32+. `NumberOfRvaAndSizes` is at offset 92 (PE32) or 108 (PE32+). Each directory entry is 8 bytes: a 4-byte address and a 4-byte size.

Most data-directory addresses are RVAs, not file offsets. The certificate security directory (index 4) is the exception: its address field is a file offset. For an RVA in headers, validate it against `SizeOfHeaders`. For an RVA in a section, use the section's `VirtualAddress` and `PointerToRawData` only when the target bytes are file-backed by `SizeOfRawData`; the virtual extent may exceed raw data. An RVA in zero-fill or a gap has no corresponding file bytes. Do not select a section solely by a permissive virtual-size range and then read past its raw extent.

Magic at offset 0: `0x010B` = PE32, `0x020B` = PE32+. The magic, not `Machine`, selects the layout.

| Field | PE32 | PE32+ |
|---|---|---|
| `ImageBase` | 28 (u32) | 24 (u64) |
| `SectionAlignment` | 32 | 32 |
| `FileAlignment` | 36 | 36 |
| `SizeOfImage` | 56 | 56 |
| `SizeOfHeaders` | 60 | 60 |
| `NumberOfRvaAndSizes` | 92 | 108 |
| Data directories (8 bytes each) | 96 | 112 |

Directory indices: 0 Export, 1 Import, 2 Resource, 4 Certificate, 5 Base relocation, 10 Load config, 11 Bound import, 12 IAT, 13 Delay import, 14 CLR. A directory exists only if its index is below `NumberOfRvaAndSizes` and it fits in `SizeOfOptionalHeader`.

**Directory 4 holds a file offset. The others hold RVAs.**

### 2.4 Section headers

Section names are fixed-width, not guaranteed NUL-terminated. Validate the entire `NumberOfSections × 40` table. A zero raw size means no section payload bytes; raw padding can make `SizeOfRawData` exceed `VirtualSize`. `.rdata` is a common read-only-data convention and a useful scan candidate, not a required location for imports, strings, or constants.

**Packet diagram: PE section header (40 bytes)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-7: "Name"
    8-11: "VirtualSize"
    12-15: "VirtualAddress"
    16-19: "SizeOfRawData"
    20-23: "PointerToRawData"
    24-27: "PtrToRelocs"
    28-31: "PtrToLineNums"
    32-33: "NumRelocs"
    34-35: "NumLines"
    36-39: "Characteristics"
```

Table begins at `e_lfanew + 24 + SizeOfOptionalHeader`; entries are 40 bytes.

| Offset | Field |
|---|---|
| 0 | `Name` (8 bytes, not necessarily terminated) |
| 8 | `VirtualSize` |
| 12 | `VirtualAddress` |
| 16 | `SizeOfRawData` |
| 20 | `PointerToRawData` |
| 24 | `PointerToRelocations` |
| 28 | `PointerToLinenumbers` |
| 32 | `NumberOfRelocations` (u16) |
| 34 | `NumberOfLinenumbers` (u16) |
| 36 | `Characteristics` |

**RVA translation.** Let `delta = RVA − VirtualAddress`. The RVA is file-backed by a section if `0 ≤ delta < SizeOfRawData` and lies within the section's virtual extent; the offset is `PointerToRawData + delta`. RVAs below `SizeOfHeaders` map directly. Virtual space beyond raw data is zero-fill.

- When `FileAlignment ≥ 0x200`, the Windows loader rounds `PointerToRawData` down to a 0x200 boundary. Flag unaligned values.
- `/nnn` section names refer to the COFF string table at `PointerToSymbolTable + 18 × NumberOfSymbols` (mainly objects and some GNU toolchain images).
- `.rdata` conventionally holds constants, strings and often import/export data. Names are conventions; classify by characteristics and directories.

### 2.5 Imports

The import directory is index 1. Each import descriptor is 20 bytes: `OriginalFirstThunk` at 0, timestamp at 4, forwarder chain at 8, DLL-name RVA at 12, and `FirstThunk` at 16. The descriptor list ends with an all-zero descriptor within the declared directory extent. Thunk width is 4 bytes for PE32 and 8 bytes for PE32+. A thunk can identify an import by ordinal (high bit set, ordinal in the low 16 bits) or by an RVA to an import-by-name record (2-byte hint followed by a bounded NUL-terminated name). The original lookup table may be absent; the IAT is not automatically equivalent to a pristine name table, especially in a loaded image.

Descriptor array, 20 bytes each, terminated by an all-zero entry.

| Offset | Field |
|---|---|
| 0 | `OriginalFirstThunk` (import name table RVA) |
| 4 | `TimeDateStamp` |
| 8 | `ForwarderChain` |
| 12 | `Name` (DLL name RVA) |
| 16 | `FirstThunk` (IAT RVA) |

Thunks are 4 / 8 bytes, zero-terminated. The top bit (31 / 63) marks import by ordinal (low 16 bits). Otherwise the value is the RVA of a u16 hint followed by an ASCII name. If `OriginalFirstThunk = 0`, `FirstThunk` is the fallback, but in a bound image it may contain addresses instead of name RVAs.

### 2.6 Exports

The export directory is data-directory index 0. Its `IMAGE_EXPORT_DIRECTORY` is 40 bytes; its address fields are RVAs. It references an export-address table (4-byte RVAs), name-pointer table (4-byte RVAs), and ordinal table (2-byte indices). Validate each array count and extent independently. An exported address that falls within the export directory range may name a forwarder string instead of code/data.

The export directory is 40 bytes.

| Offset | Field |
|---|---|
| 12 | `Name` |
| 16 | `Base` (ordinal base) |
| 20 | `NumberOfFunctions` |
| 24 | `NumberOfNames` |
| 28 | `AddressOfFunctions` (u32 array) |
| 32 | `AddressOfNames` (u32 array) |
| 36 | `AddressOfNameOrdinals` (u16 array) |

Name-ordinal values are **unbiased** indices into the function array; the public ordinal is index + `Base`. A function RVA inside the export directory's own range is a forwarder string, not code.

### 2.7 Bound and delayed imports

Bound imports use data-directory index 11 and timestamp/forwarder metadata; they can record binding without replacing the need to parse ordinary import metadata when present. Each bound-import descriptor is 8 bytes: timestamp (4), module-name offset (2), and forwarder-reference count (2). Each forwarder-reference record is also 8 bytes: timestamp (4), module-name offset (2), and reserved (2). Name offsets are relative to the beginning of the bound-import directory. The descriptor list ends with an all-zero descriptor; validate the declared number of following forwarder records and all name offsets within the directory range.

Attribute bit 0 indicates whether descriptor address fields are RVAs; when it is clear, those fields are VAs and require the image base for conversion. Both directory forms need bounded descriptor/array/string parsing and must not be treated as ordinary import descriptors.

**Bound import descriptor (8 bytes):** `TimeDateStamp` (0, u32), `OffsetModuleName` (4, u16), `NumberOfModuleForwarderRefs` (6, u16). Each forwarder reference is also 8 bytes, with the last u16 reserved. Name offsets are relative to the start of the bound-import directory. The data often sits in the header area. An import descriptor `TimeDateStamp` of `0xFFFFFFFF` indicates new-style binding.

**Delay-load descriptor (32 bytes):**

| Offset | Field |
|---|---|
| 0 | `Attributes` |
| 4 | DLL name |
| 8 | Module handle |
| 12 | Delay IAT |
| 16 | Delay name table |
| 20 | Bound delay IAT |
| 24 | Unload IAT |
| 28 | `TimeDateStamp` |

`Attributes` bit 0 set means fields are RVAs. Clear (legacy toolchains) means virtual addresses that require subtracting `ImageBase`.

### 2.8 Overlay and certificates

An overlay is file data not covered by the image's declared header or section raw-data ranges; it commonly begins after the greatest valid raw-data end. It is not represented by a dedicated PE header field. Calculate candidate overlay ranges from validated extents, preserving gaps separately rather than assuming all bytes after the last section form one contiguous overlay. The certificate table may lie in such non-section data but is independently described by the security directory and must not be mistaken for an RVA.

Overlay start is the maximum of `SizeOfHeaders` and every `PointerToRawData + SizeOfRawData` for sections with raw data. Bytes from there to *N* are overlay. It can contain installers, archives, firmware payloads, COFF symbols or signatures, and must be scanned and recursively probed.

The certificate table is a sequence of 8-byte-aligned records: `dwLength` (0, u32), `wRevision` (4, u16), `wCertificateType` (6, u16), certificate data (8). Signature algorithms and certificates here are first-class CBOM evidence, distinct from cryptography implemented by the program.

### 2.9 Edge cases

- COFF objects have no `MZ`; `Machine` is the first field, so detection is weak and needs structural validation.
- Short import objects in `.lib` files begin `00 00 FF FF`. Their 20-byte header is: signatures (0, 2), version (4), machine (6), timestamp (8), data size (12), ordinal/hint (16), type flags (18); symbol and DLL names follow. A version of 2 or higher with this prefix indicates an anonymous object such as BigObj.
- Overlapping headers, overlapping sections and tiny images can be loader-valid yet violate naive checks.
- Cyclic forwarders and unterminated descriptor or thunk arrays require limits.
- Packed images may resolve imports at run time; an empty import table proves nothing.

---

## 3. Mach-O and Universal binaries

**Diagram: universal binary containing thin slices**

```mermaid
flowchart TB
    FH["Fat header, big-endian<br/>magic, nfat_arch"] --> A0["fat_arch 0"]
    FH --> A1["fat_arch 1"]
    A0 -->|"offset, size"| S0["Slice 0: thin Mach-O"]
    A1 -->|"offset, size"| S1["Slice 1: thin Mach-O or ar"]
    S0 --> MH["Mach header<br/>28 or 32 bytes"]
    MH --> LC["Load commands"]
    LC --> SG["LC_SEGMENT_64"]
    LC --> DL["LC_LOAD_DYLIB"]
    LC --> SY["LC_SYMTAB"]
    SG -->|"slice-relative offset"| TC["__TEXT,__const"]
    SY -->|"slice-relative offsets"| NL["Symbol and string tables"]
```

### 3.1 Thin magics

Recognize the byte sequence in the file, then choose width and byte order. The familiar hexadecimal constants are conventionally shown as host-order integers; the literal bytes are:

| On-disk bytes | Meaning |
|---|---|
| `FE ED FA CE` | 32-bit, big-endian (`MH_MAGIC`) |
| `CE FA ED FE` | 32-bit, little-endian (seen as `MH_CIGAM` when read big-endian) |
| `FE ED FA CF` | 64-bit, big-endian (`MH_MAGIC_64`) |
| `CF FA ED FE` | 64-bit, little-endian |

"Swapped" is relative to the reader. Decide from the on-disk bytes, not host order.

### 3.2 Mach header

The 32-bit `mach_header` is 28 bytes; `mach_header_64` is 32 bytes. Both begin with magic at 0, `cputype` at 4, `cpusubtype` at 8, `filetype` at 12, `ncmds` at 16, and `sizeofcmds` at 20. The 32-bit header has `flags` at 24. The 64-bit header has `flags` at 24 and `reserved` at 28. Header fields and load-command fields use the byte order indicated by the magic.

**Packet diagram: Mach-O 64-bit header (32 bytes)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-3: "magic"
    4-7: "cputype"
    8-11: "cpusubtype"
    12-15: "filetype"
    16-19: "ncmds"
    20-23: "sizeofcmds"
    24-27: "flags"
    28-31: "reserved"
```

28 / 32 bytes: `magic` (0), `cputype` (4), `cpusubtype` (8), `filetype` (12), `ncmds` (16), `sizeofcmds` (20), `flags` (24), `reserved` (28, 64-bit only).

`filetype`: 1 object, 2 execute, 6 dylib, 7 dylinker, 8 bundle, 0xA dSYM, 0xB kext, 0xC fileset.

CPU types: x86 `7`, x86-64 `0x01000007`, ARM `12`, ARM64 `0x0100000C`, ARM64_32 `0x0200000C`.

### 3.3 Fat headers (always big-endian)

The spelling `CAFEBAFZX` is not a standard Mach-O magic. The standard 64-bit-fat spelling is `CAFEBABF`; do not silently recognize the former as the latter. `CAFEBABE` is also the Java class-file magic, so a four-byte signature alone is ambiguous: validate the fat header count, architecture array extent, alignment, slice ranges, and that slices parse as compatible Mach-O images before classifying it as a valid universal binary.

A fat header is 8 bytes: magic (4) and architecture count (4). A 32-bit `fat_arch` entry is 20 bytes: `cputype` (4), `cpusubtype` (4), `offset` (4), `size` (4), and `align` (4). A 64-bit `fat_arch_64` entry is 32 bytes: `cputype` (4), `cpusubtype` (4), `offset` (8), `size` (8), `align` (4), and `reserved` (4). The offset and size are relative to the beginning of the fat file. Alignment is a power-of-two exponent; validate the slice offset against the declared alignment and containing file. Slice ranges must fit the file and should not overlap unless a documented producer convention explains the layout. Parse each slice as an independent thin Mach-O and retain its architecture identity and wrapper-relative offset.

**Packet diagram: Fat header and first fat_arch (28 bytes)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-3: "magic"
    4-7: "nfat_arch"
    8-11: "cputype"
    12-15: "cpusubtype"
    16-19: "offset"
    20-23: "size"
    24-27: "align"
```

`0x00` magic, `0x04` `nfat_arch`, records from `0x08`.

| Variant | Magic | Record |
|---|---|---|
| `FAT_MAGIC` | `CA FE BA BE` | 20 bytes: cputype (0), cpusubtype (4), offset u32 (8), size u32 (12), align u32 (16) |
| `FAT_MAGIC_64` | `CA FE BA BF` | 32 bytes: cputype (0), cpusubtype (4), offset u64 (8), size u64 (16), align u32 (24), reserved (28) |

> **Note on the requested magic:** `CAFEBAFZX` is not valid hexadecimal. The intended value is `0xCAFEBABF`.

**Collision.** Java class files also begin `CA FE BA BE`; bytes 4–7 there are minor and major version (major ≥ 45). Do not rely on a count threshold alone. Accept as fat only if:

1. The record table fits within *N* and the count is nonzero and within a configured cap.
2. Each slice lies wholly inside *N*, after the record table.
3. Slices do not overlap.
4. Each offset respects `2^align`, with a bounded exponent.
5. Each slice starts with a thin Mach-O magic or `!<arch>\n` (universal static library).

If validation fails, evaluate the Java class hypothesis before declaring corruption.

### 3.4 Load commands

Load commands immediately follow the thin header. There are exactly `ncmds` commands occupying `sizeofcmds` bytes. Each begins with an 8-byte header (`cmd` 4 bytes, `cmdsize` 4 bytes); `cmdsize` includes that header, must be at least 8, and must fit the remaining command region. The command sequence must fit the declared aggregate extent. Command-specific offsets and embedded strings are relative to the command or file as specified by that command.

Commands begin immediately after the header. Each starts with `cmd` (u32) and `cmdsize` (u32).

Invariants: `cmdsize ≥ 8`; aligned to 4 (32-bit) or 8 (64-bit); each command stays within `sizeofcmds`; exactly `ncmds` are walked. Unknown commands are skipped by `cmdsize`.

| Command | Value |
|---|---|
| `LC_SEGMENT` | 0x1 |
| `LC_SYMTAB` | 0x2 |
| `LC_DYSYMTAB` | 0xB |
| `LC_LOAD_DYLIB` | 0xC |
| `LC_ID_DYLIB` | 0xD |
| `LC_LOAD_WEAK_DYLIB` | 0x80000018 |
| `LC_SEGMENT_64` | 0x19 |
| `LC_CODE_SIGNATURE` | 0x1D |
| `LC_REEXPORT_DYLIB` | 0x8000001F |
| `LC_LAZY_LOAD_DYLIB` | 0x20 |
| `LC_ENCRYPTION_INFO` / `_64` | 0x21 / 0x2C |
| `LC_LOAD_UPWARD_DYLIB` | 0x80000023 |
| `LC_DYLD_CHAINED_FIXUPS` | 0x80000034 |
| `LC_FILESET_ENTRY` | 0x80000035 |

**`LC_SEGMENT_64` (72 bytes):** segname (8, 16 bytes), vmaddr (24), vmsize (32), fileoff (40), filesize (48), maxprot (56), initprot (60), nsects (64), flags (68). `cmdsize ≥ 72 + 80 × nsects`.

**`section_64` (80 bytes):** sectname (0), segname (16), addr (32), size (40), offset (48), align (52), reloff (56), nreloc (60), flags (64), reserved1–3 (68, 72, 76).

**32-bit segment (56 bytes):** segname (8), vmaddr (24), vmsize (28), fileoff (32), filesize (36), maxprot (40), initprot (44), nsects (48), flags (52). **32-bit section (68 bytes):** sectname (0), segname (16), addr (32), size (36), offset (40), align (44), reloff (48), nreloc (52), flags (56), reserved1–2 (60, 64).

Section type is the low byte of `flags`. Zero-fill types (1, 0xC, 0x12) have no file bytes. Type 2 is C-string literals.

**Dylib command:** name offset (8, relative to command start), timestamp (12), current version (16), compatibility version (20). The name must lie within `cmdsize`.

**`LC_SYMTAB` (24 bytes):** symoff (8), nsyms (12), stroff (16), strsize (20).

**Symbol entry (12 / 16 bytes):** n_strx (0, u32), n_type (4, u8), n_sect (5, u8), n_desc (6, u16), n_value (8, u32 / u64). `N_STAB`=0xE0, `N_TYPE`=0x0E, `N_EXT`=0x01; undefined type 0, section type 0xE. `n_sect` is 1-based across all sections of all segments.

### 3.5 Regions and edge cases

`__TEXT,__const` is a common location for read-only constants. Identify it by both segment name and section name, not by a name substring alone. Its `offset` and `size` describe the file-backed section bytes; validate them against the thin slice and containing segment. Sections such as zerofill have no file payload even when their VM size is nonzero. Load-command strings, symbol strings, and section names all have different bounds and must not be conflated.

For fat files, convert an inner file offset to the outer file by adding the validated slice base exactly once. Keep both slice-relative and outer-file offsets in provenance. Do not scan only the first architecture slice.

- `__TEXT,__const` holds constant tables; also inspect `__TEXT,__cstring`, `__DATA_CONST,__const` and `__DATA,__const`. Names are fixed 16-byte fields.
- File offsets inside a thin slice are relative to the **slice start**, not the fat file.
- `MH_OBJECT` usually has one unnamed segment; use each section's own `segname`.
- A nonzero `cryptid` means the stated range is encrypted. Report reduced coverage; absence of findings there is meaningless.
- Pointers under chained fixups are encoded and are not plain addresses.
- System libraries present only in the dyld shared cache may have no standalone file. The cache is a separate format.
- The code signature is big-endian regardless of the slice and is relevant CBOM evidence.

---

## 4. Unix `ar` archives

**Diagram: archive member sequence**

```mermaid
flowchart TB
    G["Global magic, 8 bytes"] --> H1["Header, 60 bytes"]
    H1 --> T["Symbol table"]
    T --> H2["Header, 60 bytes"]
    H2 --> L["Long-name table (GNU, optional)"]
    L --> H3["Header, 60 bytes"]
    H3 --> N["BSD name, N bytes (BSD only)"]
    N --> D["Member payload"]
    D --> PAD["Pad byte if size is odd"]
    PAD --> NEXT["Next header"]
    T -.->|"member-header offset"| H3
```

### 4.1 Global and member headers

The global archive signature is 8 bytes: `!<arch>\n` (`21 3C 61 72 63 68 3E 0A`). Each member begins with a 60-byte ASCII header:

The trailer must be the bytes `60 0A`. Numeric header fields are space-padded decimal text (mode is conventionally octal text); parse only after validating allowed padding and digits. The declared size is the number of member data bytes as encoded by the selected naming convention. After those bytes, an odd-sized member is followed by one alignment byte, normally newline. The next header begins at an even archive offset. Validate each header, payload, and pad independently; do not trust a declared size beyond the archive end.

**Packet diagram: ar member header (60 bytes)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-15: "name"
    16-27: "mtime"
    28-33: "uid"
    34-39: "gid"
    40-47: "mode"
    48-57: "size"
    58-59: "end"
```

Global magic (8 bytes): `!<arch>\n`. Thin archives use `!<thin>\n`.

Member header (60 bytes, ASCII, space-padded):

| Offset | Width | Field | Base |
|---|---|---|---|
| 0 | 16 | Name | — |
| 16 | 12 | Modification time | 10 |
| 28 | 6 | UID | 10 |
| 34 | 6 | GID | 10 |
| 40 | 8 | Mode | 8 |
| 48 | 10 | Size | 10 |
| 58 | 2 | Terminator `60 0A` | — |

Next header = `header_offset + 60 + size + (size mod 2)`. The pad byte is normally `\n` and is not part of the member. Tolerate a missing pad after the final member.

### 4.2 Name and symbol-table conventions

GNU archive conventions include `/` for the symbol index and `//` for the long-name table. A GNU long-name reference commonly appears as `/` followed by a decimal offset into `//`; the referenced name is terminated by `/\n`. BSD extended names use `#1/<decimal-length>` in the header name field; the first `<length>` bytes of the member data are the filename, and the remaining bytes are the object payload. In this BSD form the header's size includes the embedded filename bytes.

BSD symbol tables commonly use `__.SYMDEF` or `__.SYMDEF SORTED` (often stored as `#1/…` extended names). Their ranlib record layout and byte order can vary by platform and archive variant; identify and validate the variant before interpreting offsets. GNU `/` symbol indices and BSD `__.SYMDEF` records are indexing aids, not a complete list of all archive contents. Archives without a usable symbol table remain valid archives.

| Name | Dialect | Meaning |
|---|---|---|
| `name/` | GNU | Short name |
| `/` | GNU/SysV | Symbol table |
| `/SYM64/` | GNU | 64-bit symbol table |
| `//` | GNU/MS | Long-name table |
| `/123` | GNU/MS | Name at byte 123 of `//` |
| `#1/N` | BSD/Darwin | *N* name bytes follow the header and are **included in size** |
| `__.SYMDEF`, `__.SYMDEF SORTED` | BSD/Darwin | 32-bit symbol table (may be stored as a `#1/N` name) |
| `__.SYMDEF_64` (and `SORTED`) | Darwin | 64-bit symbol table |

**GNU `/`:** big-endian u32 count; that many big-endian u32 **member-header offsets** from archive start; then NUL-terminated names in the same order. `/SYM64/` uses u64.

**BSD `__.SYMDEF`:** u32 byte length of the ranlib array; entries of (string offset u32, member-header offset u32); u32 string-table length; strings. Byte order follows the producing target; validate rather than assume. The 64-bit form widens all these fields.

**Microsoft `.lib`:** normally two `/` members. The first is GNU-like. The second is little-endian: member count *M*, *M* u32 offsets, symbol count *S*, *S* u16 **1-based** member indices, then names.

**Long-name terminators:** GNU uses `/\n`; Microsoft uses NUL.

### 4.3 Provenance arithmetic

For a member nested in a container, keep offsets relative to their immediate parent while deriving an absolute file offset by summing each containing base and each validated local displacement. For an ordinary `ar` member:

GNU long-name-table lookups change the member's name only; they do not move its data start. If an archive member contains another archive or binary container, repeat the same calculation at each layer and append a container stack entry. Never use an offset stored in a symbol index as an absolute offset unless the archive variant defines it that way and its base has been validated.

**Diagram: nested offsets for the worked example**

```mermaid
flowchart LR
    A["File<br/>0x0000"] -->|"+0x4000"| B["Fat slice<br/>0x4000"]
    B -->|"+0x44"| C["Member header<br/>0x4044"]
    C -->|"+0x3C header<br/>+0x14 name"| D["Object<br/>0x4094"]
    D -->|"+0x200"| E["Section<br/>0x4294"]
    E -->|"+0x10"| F["Match<br/>0x42A4"]
```

Let `A` be the archive's absolute start and `H` a header offset relative to `A`.

| Quantity | GNU / short name | BSD `#1/N` |
|---|---|---|
| Payload start | `A + H + 60` | `A + H + 60 + N` |
| Payload length | `size` | `size − N` (require `N ≤ size`) |

A finding at offset `s` in a section at offset `q` within a member object has absolute offset `payload_start + q + s`.

**Worked example** (universal static library):

| Layer | Contribution | Running absolute offset |
|---|---|---|
| Fat slice (archive start) | 0x4000 (16384) | 0x4000 (16384) |
| Member header | +0x44 (68) | 0x4044 (16452) |
| Header length | +0x3C (60) | 0x4080 (16512) |
| BSD name length 20 | +0x14 (20) | 0x4094 (16532) |
| Section offset in object | +0x200 (512) | 0x4294 (17044) |
| Match in section | +0x10 (16) | **0x42A4 (17060)** |

### 4.4 Edge cases

- Size fields with non-digits, signs or embedded junk are malformed.
- Duplicate member names are legal; identify members by ordinal and header offset.
- Symbol tables may be stale or point between members. Enumerate members sequentially and use the table as a hint.
- Thin archives hold references, not ordinary member data (special tables still have data). Following external paths is opt-in and confined to an allowed root.
- Member names are untrusted and are never used as extraction paths.
- After a bad header, resynchronisation by searching for `60 0A` is heuristic and lowers confidence.
- Members may be LLVM bitcode, COFF, ELF, Mach-O or nested archives.

---

## 5. Raw, RTOS and MCU fallback; I/O

### 5.1 Recognisable firmware wrappers

Firmware may contain a boot header, vector table, ROMFS/FAT-like region, vendor manifest, compressed payload, embedded executable, or several concatenated components. A raw fallback should retain bounded candidate regions and avoid claiming section/symbol semantics without structural evidence. Record probe limits so “not found” is not confused with “not searched.”

**Packet diagram: U-Boot legacy uImage header (64 bytes)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-3: "magic"
    4-7: "header CRC"
    8-11: "time"
    12-15: "data size"
    16-19: "load address"
    20-23: "entry point"
    24-27: "data CRC"
    28: "os"
    29: "arch"
    30: "type"
    31: "comp"
    32-63: "image name"
```

**Packet diagram: DFU suffix: a true footer (last 16 bytes of file)**

*Packet view: one cell is one byte; numbers are decimal offsets from the start of the structure.*

```mermaid
---
config:
  packet:
    bitsPerRow: 16
    bitWidth: 52
---
packet-beta
    0-1: "bcdDevice"
    2-3: "idProduct"
    4-5: "idVendor"
    6-7: "bcdDFU"
    8-10: "UFD"
    11: "len"
    12-15: "CRC32"
```

**Packet diagram: UF2 block: header, payload and footer (512 bytes, not to scale)**

```text
 0               4               8               12              16
 +---------------+---------------+---------------+---------------+
 | magicStart0   | magicStart1   | flags         | targetAddr    |  HEADER
 +---------------+---------------+---------------+---------------+
 | payloadSize   | blockNo       | numBlocks     | size/familyID |  HEADER
 +---------------+---------------+---------------+---------------+ 32
 |                                                               |
 |                  data area (476 bytes)                        |  PAYLOAD
 |                                                               |
 +---------------------------------------------------------------+ 508
 | magicEnd      |                                                  FOOTER
 +---------------+ 512
```

**Header, body and trailer by format**

| Format | Header | Body | Trailer |
|---|---|---|---|
| ELF | ELF header, program headers | Segments and sections | None required; section header table is often last |
| PE | DOS, COFF, optional and section headers | Section data | None required; optional overlay and certificate table |
| Mach-O | Mach header, load commands | Segment data | None required; code signature is often last |
| `ar` | Global magic, per-member headers | Member payloads | None |
| uImage | 64-byte header | Image data | None |
| UF2 | 32 bytes per block | Data area | 4-byte end magic per block |
| DFU file | None from DFU itself | Firmware | 16-byte suffix |

| Format | Detection | Key facts |
|---|---|---|
| Intel HEX | Lines `:LLAAAATT…CC` | Record types 00–05; 02/04 change the address base |
| Motorola S-record | Lines starting `S0`–`S9` | Per-line count and checksum |
| UF2 | 0: `0x0A324655`; 4: `0x9E5D5157`; 508: `0x0AB16F30` (LE) | 512-byte blocks; target address at 12, payload size at 16, data at 32 |
| U-Boot legacy uImage | `27 05 19 56` | 64-byte big-endian header; header CRC at 4, size at 12, load at 16, entry at 20, data CRC at 24 |
| Flattened device tree / FIT | `D0 0D FE ED` | Big-endian; may embed images |
| MCUboot image | `0x96F3B83D` (LE) | Followed by image and TLV metadata, possibly signatures |
| ESP application image | First byte `0xE9` | Weak magic; validate segment count and segment lengths |
| DFU suffix | `55 46 44` at *N* − 8 | 16-byte trailer |
| Bare Cortex-M | Word 0 plausible RAM stack pointer; word 1 odd reset address | Heuristic only; no magic |

RTOS images are frequently flat links with no runtime container. A vendor or RTOS string does not establish a load address or layout.

For HEX, S-record and UF2, decoded bytes do **not** map linearly to file bytes. Scan the decoded address-space image, keep a map back to source records, preserve gaps, and report overlapping writes.

### 5.2 Classification states

Use at least three outcomes: **recognized and structurally valid**, **recognized but corrupt/truncated**, and **no recognized container signature**. A candidate with a recognized magic and invalid required fields is corrupt; it is not raw firmware merely because parsing failed. An unsupported version or architecture after a valid recognizable header should be reported as unsupported with the original signature preserved. Only classify bytes as **raw/unknown firmware** after format probes at the relevant boundary find no recognized header. “No header” is a statement about the scanned location and enabled probes, not proof that the bytes are non-executable or unstructured.

**Diagram: classification decisions**

```mermaid
flowchart TD
    A{"Plausible signature or heuristic?"} -->|"No"| U["Unrecognized"]
    A -->|"Several fit"| Q["Ambiguous"]
    A -->|"One fits"| V{"Variant supported?"}
    V -->|"No"| N["Unsupported"]
    V -->|"Yes"| L{"Declared extents fit?"}
    L -->|"No, valid prefix"| T["Truncated"]
    L -->|"Yes or other fault"| I{"Invariants hold?"}
    I -->|"Yes"| R["Recognized"]
    I -->|"No, strong signature"| M["Malformed"]
    I -->|"No, weak signature"| U
```

| State | Criteria | Action |
|---|---|---|
| `Unrecognized` | No signature or validated heuristic | Raw scan; not an error |
| `Recognized` | Signature and structure valid | Structured and coverage scan |
| `Truncated` | Valid prefix; declared extent exceeds *N* | Parse valid portion; raw scan all |
| `Malformed` | Strong signature; internal invariant violated | Diagnose; salvage; raw scan |
| `Unsupported` | Valid but unimplemented variant or transform | Diagnose; raw scan |
| `Ambiguous` | Several hypotheses fit | Rank and retain evidence |

A short or weak magic match alone never justifies `Malformed`. High entropy suggests compression or encryption but proves neither.

### 5.3 `mmap` versus chunked I/O

Memory mapping is suitable when the platform and file size permit stable random access, but parsing still requires bounds checks; mappings can fail, be truncated underneath the process, or impose address-space pressure. Chunked I/O is suitable for large or streaming inputs, but format structures, strings, and signatures may cross chunk boundaries. Use a range-reading abstraction that can request exact bounded spans or retain enough overlap for the specific lookahead being performed. A fixed small overlap is not a general substitute for cross-boundary reads of large tables or payloads.

**Diagram: overlapping chunks and match ownership**

```mermaid
flowchart LR
    subgraph K0["Chunk k reads S + O bytes"]
        P0["Owned starts<br/>kS up to (k+1)S"] --- O0["Overlap, O bytes"]
    end
    subgraph K1["Chunk k+1 reads S + O bytes"]
        P1["Owned starts<br/>(k+1)S up to (k+2)S"] --- O1["Overlap, O bytes"]
    end
    O0 -.->|"same file bytes as start of"| P1
```

| Aspect | `mmap` | Overlapping chunked reads |
|---|---|---|
| Random access | Excellent | Needs caching or positioned reads |
| Concurrent truncation | May raise a fatal fault (`SIGBUS` on Unix) | Observable short read |
| Concurrent modification | Undermines Rust shared-slice assumptions; mapping is an `unsafe` contract | Buffer is stable once read |
| Address space | Constraining on 32-bit hosts | Bounded |
| Streams and pipes | Not applicable | Applicable |
| Resident memory | Managed by OS | Explicitly controlled |

**Chunking invariants**

1. With maximum pattern length *L*, overlap `O ≥ L − 1` bytes.
2. Chunk *k* owns starting offsets `[kS, (k+1)S)` and reads up to `S + O` bytes.
3. A match is emitted only by the chunk that owns its starting offset.
4. Unbounded patterns need a declared maximum or a stateful streaming matcher.
5. *L* is measured in encoded bytes (UTF-16 doubles ASCII text).
6. Short reads are handled; file identity, size and modification time are checked before and after, and changes are diagnosed.

Scan logical units (sections, members, slices) with their own boundaries, plus a container-level pass for gaps and overlays. Deduplicate findings from the two passes by source range and rule, keeping the richest provenance.

### 5.4 Provenance record

Every discovered component, dependency, symbol, or extracted byte range should be traceable with these fields:

For metadata with no direct byte payload, such as a dependency name resolved through a string table, `abs_offset` and `len` should identify the exact source string bytes; include the owning table/entry in `container_stack` or `section` context. Do not fabricate a range for an inferred value.

**Diagram: provenance structure**

```mermaid
classDiagram
    class Finding {
        abs_offset
        local_offset
        len
        section
        symbol
        vaddr
        confidence
    }
    class ContainerFrame {
        kind
        offset_in_parent
        length
        identifier
        transform
    }
    Finding "1" *-- "0..*" ContainerFrame : container_stack
```

| Field | Semantics and invariant |
|---|---|
| `abs_offset` | u64 offset in the original input; absent when no direct mapping exists |
| `len` | u64 length of matched bytes; with `abs_offset`, must satisfy G1 |
| `local_offset` | Offset within the innermost layer (recommended addition) |
| `container_stack` | Ordered outermost to innermost: kind, offset in parent, length, identifier (arch or member ordinal/name), transform |
| `section` | Segment and section name plus index; optional |
| `symbol` | Name, source table and association method; optional |
| `vaddr` | Virtual or load address; optional, never a substitute for file offset (recommended addition) |
| `confidence` | Level plus reasons |

**Symbol association.** A match is inside a symbol only if it falls within `[value, value + size)` in the same address domain. "Nearest preceding symbol" must be labelled as inferred.

**Confidence guidance**

| Level | Example evidence |
|---|---|
| Confirmed | Validated structured object, such as a parsed certificate or signature |
| High | Distinctive constant table within a valid section, or a specific resolved import |
| Medium | Algorithm name or OID string; corroboration pending |
| Low | Short byte pattern, heuristic format or salvaged region |

Confidence in **location**, **identification** and **actual use** are distinct. Presence of a constant or import does not prove execution.

### 5.5 Parse-diagnostic taxonomy

Emit diagnostics as structured findings with format, absolute offset when known, affected range, severity, and a stable category. At minimum distinguish:

Diagnostics must not convert malformed data into an empty successful result. Partial recovery must be explicit, preserve the fault, and lower confidence only for findings affected by the damaged structure.

Each diagnostic carries: code, severity, container stack, structure, field, field offset, observed value, permitted limit, recovery action and coverage impact.

| Code | Meaning | Default severity |
|---|---|---|
| `BAD_MAGIC` | Expected nested signature absent | Warning |
| `TRUNCATED` | Declared structure exceeds available bytes | Error |
| `OUT_OF_BOUNDS` | Offset or range invalid | Error |
| `ARITH_OVERFLOW` | Extent computation not representable | Error |
| `BAD_ENTRY_SIZE` | Stride invalid | Error |
| `COUNT_LIMIT` | Count exceeds configured cap | Warning |
| `DEPTH_LIMIT` | Nesting cap reached | Warning |
| `BUDGET_EXCEEDED` | Byte, time or memory budget reached | Warning |
| `OVERLAP` | Illegal or suspicious overlapping ranges | Warning |
| `CYCLE` | Self-referential structure | Error |
| `BAD_STRING` | Out of range or unterminated | Warning |
| `CHECKSUM_MISMATCH` | CRC or line checksum fails | Warning |
| `UNSUPPORTED_VARIANT` | Known format, unimplemented feature | Info |
| `ENCRYPTED_REGION` | Content unavailable for analysis | Warning |
| `AMBIGUOUS_FORMAT` | Multiple valid hypotheses | Info |
| `IO_CHANGED` | Input changed during scan | Error |
| `IO_FAILURE` | Read failed | Error |

Severity describes parsing, not cryptographic risk. Each scan reports coverage (bytes scanned structurally, raw only, and not at all) so that "no findings" is distinguishable from "not analysed".

## 6. Primary format references

* System V ABI, ELF specification: <https://refspecs.linuxfoundation.org/elf/>
* Microsoft PE/COFF specification: <https://learn.microsoft.com/windows/win32/debug/pe-format>
* Apple Mach-O and universal binary headers: XNU `<mach-o/loader.h>` and
  `<mach-o/fat.h>` definitions in <https://github.com/apple-oss-distributions/xnu>
* GNU `ar` documentation: <https://sourceware.org/binutils/docs/binutils/ar.html>
