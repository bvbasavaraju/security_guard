# Binary & Firmware Container Internals Reference

## 1. Scope and parsing rules

This reference describes byte-level structures relevant to a Rust CBOM scanner.
Offsets are byte offsets, zero-based, and relative to the beginning of the
named structure or containing file as stated. Integer widths are in bits.
Unless a format explicitly says otherwise, a parser must take byte order from
the format header; it must not infer byte order from the host.

All additions and multiplications used to form ranges must be checked for
overflow before access. A range is valid only when its start is within the
containing byte span and its full length fits that span. A string is valid only
when its terminator is found within the format-defined bound. Parsers should
preserve original file offsets and raw values even when a higher-level
interpretation is unavailable.

The structures below are discovery and provenance surfaces, not proof that a
binary is safe, executable, complete, or trustworthy. Names such as `.rdata`,
`.rodata`, and `__const` are conventions, not mandatory semantic guarantees.

### 1.1 Diagram conventions

The diagrams below are not to scale. Labels give exact fixed sizes or field
offsets where available; `variable` and `count × entry size` identify
lengths controlled by validated headers. Arrows indicate references or
address translation, not byte adjacency. Use the tables in each section as
the authoritative field-level specification.

#### Packet-style byte map (illustrative framing only)

The following resembles a network-packet field diagram: contiguous fields
are shown in byte order from left to right, with offsets and widths. It is a
generic teaching example, **not** a layout used by ELF, PE, Mach-O, or `ar`.
Those formats have their own structures, and many have no trailing footer.

```text
Byte offset:    0             4           6           8                12                 16
                +-------------+-----------+-----------+----------------+------------------+-------------------+
Example record: | Magic (4 B) | Version   | Flags     | HeaderSize     | PayloadLen       | Payload           |
                |             | (2 B)     | (2 B)     | (4 B)          | (4 B)            | (N bytes)         |
                +-------------+-----------+-----------+----------------+------------------+-------------------+
                |<----------------------------- fixed header: 16 bytes ----------------->|<--- variable ---->|

Optional trailer, only when explicitly declared by the framing:
                +------------------------------------------------------+------------------+
                | Payload ends at offset 16 + PayloadLen               | Checksum (4 B)   |
                +------------------------------------------------------+------------------+
                                                                       offset: 16 + PayloadLen
```

For this illustrative framing, the payload range is
`[16, 16 + PayloadLen)`. If the optional four-byte checksum is declared, its
range is `[16 + PayloadLen, 20 + PayloadLen)` and the record length is
`20 + PayloadLen`; otherwise the record length is `16 + PayloadLen`. A real
parser must obtain these rules from that format's specification and validate
the full computed range against its containing file or parent container.
Do not assume that an unrecognized suffix is a footer or checksum.

## 2. ELF

### 2.1 Identification and byte order

The ELF identification array `e_ident` begins at file offset 0 and is 16 bytes:

| `e_ident` offset | Length | Field | Required/recognized values |
|---:|---:|---|---|
| 0 | 4 | Magic | `7F 45 4C 46` (`0x7F`, `E`, `L`, `F`) |
| 4 | 1 | Class | `01` = ELF32; `02` = ELF64 |
| 5 | 1 | Data encoding | `01` = little-endian; `02` = big-endian |
| 6 | 1 | Identification version | `01` for ELF version 1 |
| 7 | 1 | OS/ABI | ABI identifier; `00` is System V |
| 8 | 1 | ABI version | ABI-specific |
| 9–15 | 7 | Padding | Reserved; normally zero |

Reject unsupported class or data encodings as unsupported, not as evidence
that a candidate is raw data. A recognized magic with a truncated
identification or invalid class/data value is a corrupt or unsupported ELF
candidate, depending on the failure.

### 2.2 ELF file header

`e_ehsize` must cover the selected class's fixed header. The table gives
offsets from the start of the ELF header; all multibyte values use the
`EI_DATA` byte order.

| Field | ELF32 offset / width | ELF64 offset / width |
|---|---:|---:|
| `e_type` | 16 / 2 | 16 / 2 |
| `e_machine` | 18 / 2 | 18 / 2 |
| `e_version` | 20 / 4 | 20 / 4 |
| `e_entry` | 24 / 4 | 24 / 8 |
| `e_phoff` | 28 / 4 | 32 / 8 |
| `e_shoff` | 32 / 4 | 40 / 8 |
| `e_flags` | 36 / 4 | 48 / 4 |
| `e_ehsize` | 40 / 2 | 52 / 2 |
| `e_phentsize` | 42 / 2 | 54 / 2 |
| `e_phnum` | 44 / 2 | 56 / 2 |
| `e_shentsize` | 46 / 2 | 58 / 2 |
| `e_shnum` | 48 / 2 | 60 / 2 |
| `e_shstrndx` | 50 / 2 | 62 / 2 |
| Fixed header size | 52 | 64 |

`e_type` values of primary interest are `ET_REL` (`1`, relocatable object),
`ET_EXEC` (`2`, executable), and `ET_DYN` (`3`, shared object or commonly a
position-independent executable). `ET_DYN` alone does not distinguish a
shared library from a PIE. `ET_REL` generally has no loadable program image;
its section data and relocation records are the useful analysis surfaces.

Extended numbering is significant. When `e_shnum` is zero, the true section
count is in section-header zero's `sh_size`. When `e_shstrndx` is
`SHN_XINDEX` (`0xffff`), the true string-table index is in section-header
zero's `sh_link`. When `e_phnum` is `PN_XNUM` (`0xffff`), the true program
header count is in section-header zero's `sh_info`. These encodings require a
valid section-header zero; do not treat the sentinel as a literal count.

#### ELF header as a field diagram

The boxes below follow on-disk field order. Widths are bytes; boxes are not
drawn to scale.

```text
ELF32 file header (52 bytes)
offset  0: | e_ident (16) |
offset 16: | e_type (2) | e_machine (2) | e_version (4) | e_entry (4) | e_phoff (4) |
offset 32: | e_shoff (4) | e_flags (4) | e_ehsize (2) | e_phentsize (2) | e_phnum (2) |
           | e_shentsize (2) | e_shnum (2) | e_shstrndx (2) |

ELF64 file header (64 bytes)
offset  0: | e_ident (16) |
offset 16: | e_type (2) | e_machine (2) | e_version (4) | e_entry (8) |
           | e_phoff (8) | e_shoff (8) |
offset 48: | e_flags (4) | e_ehsize (2) | e_phentsize (2) | e_phnum (2) |
           | e_shentsize (2) | e_shnum (2) | e_shstrndx (2) |
```

#### ELF file and runtime views

```mermaid
flowchart LR
  F["ELF file bytes"]
  I["e_ident<br/>0..15"]
  H["ELF header<br/>ELF32: 52 B<br/>ELF64: 64 B"]
  PH["Program header table<br/>e_phoff<br/>e_phnum × e_phentsize"]
  SH["Section header table<br/>e_shoff<br/>e_shnum × e_shentsize"]
  SEG["PT_LOAD segments<br/>file bytes: p_offset..+p_filesz<br/>memory extent: p_memsz"]
  SEC["Sections<br/>.dynsym / .symtab<br/>.rodata / .data.rel.ro"]
  DYN["PT_DYNAMIC / SHT_DYNAMIC<br/>DT_NEEDED → DT_STRTAB"]
  STR["Dynamic string table<br/>DT_STRSZ bounds"]

  F --> I --> H
  H -->|"e_phoff, e_phnum"| PH
  H -->|"e_shoff, e_shnum"| SH
  PH --> SEG
  SH --> SEC
  PH --> DYN
  SH --> DYN
  DYN --> STR
  SEG -. "virtual address to file-backed range" .-> STR
```

### 2.3 Program headers versus section headers

Program headers describe segments used to construct a process image.
Section headers describe linkable and named file sections. Program headers
are the preferred runtime view; section headers may be absent from a stripped
or deliberately reduced image. Neither table may be assumed to precede the
other. Validate the complete table using `offset + count × entry_size` with
checked arithmetic, and ensure the entry size is at least the fixed
class-specific size before decoding.

| Program-header field | ELF32 offset / width | ELF64 offset / width |
|---|---:|---:|
| `p_type` | 0 / 4 | 0 / 4 |
| `p_offset` | 4 / 4 | 8 / 8 |
| `p_vaddr` | 8 / 4 | 16 / 8 |
| `p_paddr` | 12 / 4 | 24 / 8 |
| `p_filesz` | 16 / 4 | 32 / 8 |
| `p_memsz` | 20 / 4 | 40 / 8 |
| `p_flags` | 24 / 4 | 4 / 4 |
| `p_align` | 28 / 4 | 48 / 8 |
| Fixed entry size | 32 | 56 |

For `PT_LOAD`, `p_filesz` must not exceed `p_memsz`; the bytes
`[p_offset, p_offset + p_filesz)` are file-backed and the remaining memory
extent, if any, is zero-filled. For `p_align` greater than 1, it is normally
a power of two and `p_vaddr` and `p_offset` are congruent modulo it. A scanner
must not read the zero-fill extent from the file. `PT_DYNAMIC` can provide
dynamic-linking metadata even when section headers are absent.

| Section-header field | ELF32 offset / width | ELF64 offset / width |
|---|---:|---:|
| `sh_name` | 0 / 4 | 0 / 4 |
| `sh_type` | 4 / 4 | 4 / 4 |
| `sh_flags` | 8 / 4 | 8 / 8 |
| `sh_addr` | 12 / 4 | 16 / 8 |
| `sh_offset` | 16 / 4 | 24 / 8 |
| `sh_size` | 20 / 4 | 32 / 8 |
| `sh_link` | 24 / 4 | 40 / 4 |
| `sh_info` | 28 / 4 | 44 / 4 |
| `sh_addralign` | 32 / 4 | 48 / 8 |
| `sh_entsize` | 36 / 4 | 56 / 8 |
| Fixed entry size | 40 | 64 |

`SHT_NOBITS` (notably `.bss`) has a memory size but occupies no corresponding
file bytes; its `sh_offset` must not be used as a readable data range.
Section names are offsets into the section-header string table and require
bounded NUL-terminated lookup.

### 2.4 Symbols, data sections, and dependencies

`.dynsym` is the dynamic symbol table, normally paired through `sh_link` with
`.dynstr`; it may remain in a stripped executable because dynamic linking
needs it. `.symtab` is the fuller static/link-time symbol table, normally
paired with `.strtab`; stripping commonly removes it and its string table.
Symbol names are string-table offsets, not inline strings. Decode an entry
only when its section's `sh_entsize`, `sh_size`, and linked string table are
consistent with the class and ABI. ELF32 symbol entries are 16 bytes and
ELF64 entries are 24 bytes under the standard ABI.

| Symbol field | ELF32 offset / width | ELF64 offset / width |
|---|---:|---:|
| `st_name` | 0 / 4 | 0 / 4 |
| `st_value` | 4 / 4 | 8 / 8 |
| `st_size` | 8 / 4 | 16 / 8 |
| `st_info` | 12 / 1 | 4 / 1 |
| `st_other` | 13 / 1 | 5 / 1 |
| `st_shndx` | 14 / 2 | 6 / 2 |

`.rodata` commonly contains read-only constants. `.data.rel.ro` commonly
contains data that needs relocations before being made read-only; its name
does not itself establish permissions. The section-to-segment mapping and
program-header flags determine runtime mapping and permissions. Searchers
must not assume strings or dependencies are confined to these sections.

`DT_NEEDED` is a dynamic tag whose `d_un.d_val` is an offset into the dynamic
string table identified by `DT_STRTAB`, bounded by `DT_STRSZ` when available.
Dynamic entries are 8 bytes in ELF32 and 16 bytes in ELF64; each contains a
tag (`d_tag`) and a value/pointer union (`d_un`). A dynamic array is bounded
by its containing `PT_DYNAMIC`/`SHT_DYNAMIC` extent and ends at `DT_NULL`;
unterminated arrays are malformed. Resolve `DT_STRTAB` virtual addresses to
file bytes through a file-backed load segment; do not treat a virtual address
as a file offset. Multiple `DT_NEEDED` entries are valid.

| Dynamic field | ELF32 offset / width | ELF64 offset / width |
|---|---:|---:|
| `d_tag` | 0 / 4 | 0 / 8 |
| `d_un` | 4 / 4 | 8 / 8 |

### 2.5 ELF malformed-offset and truncation traps

* A nonzero `e_phoff` or `e_shoff` with an absent or undersized table is not an
  empty table. Check table extent, element size, and file bounds independently.
* `e_shoff == 0`, `e_shnum == 0` can mean no section table; it can also invoke
  extended numbering when section-header zero exists. Distinguish using
  available header facts and validate all sentinel dependencies.
* Section `sh_offset + sh_size`, segment `p_offset + p_filesz`, string-table
  offsets, and count-times-entry-size can overflow or point outside the file.
  Never clamp malformed ranges and then report the clamped bytes as complete.
* A valid virtual address need not have a file-backed mapping. Addresses in
  zero-filled segment tails or gaps are not file offsets.
* `sh_link`, `sh_info`, symbol name offsets, and `e_shstrndx` are indices or
  offsets that must be range-checked before dereference.
* A syntactically valid stripped ELF with no `.symtab` is not corrupt. A
  recognized ELF with invalid table extents is corrupt even if one section
  can be partially recovered.

## 3. PE/COFF

### 3.1 DOS stub, PE signature, and COFF header

The conventional PE image begins with `MZ` (`4D 5A`) at file offset 0. The
DOS header is 64 bytes; its `e_lfanew` field is a 32-bit little-endian file
offset at byte offset `0x3c`. At that offset, require the four bytes
`PE 00 00` (`50 45 00 00`). `e_lfanew` is untrusted: validate it and the
following complete headers against the file length before reading them.

The 20-byte COFF file header starts immediately after the PE signature:

| COFF field | Offset from COFF header | Width |
|---|---:|---:|
| `Machine` | 0 | 2 |
| `NumberOfSections` | 2 | 2 |
| `TimeDateStamp` | 4 | 4 |
| `PointerToSymbolTable` | 8 | 4 |
| `NumberOfSymbols` | 12 | 4 |
| `SizeOfOptionalHeader` | 16 | 2 |
| `Characteristics` | 18 | 2 |

All values are little-endian. `SizeOfOptionalHeader` determines where section
headers begin; do not assume a fixed optional-header size. A COFF object file
can have COFF structures without the DOS/PE image wrapper. Treat such objects
as COFF candidates, not as PE images.

### 3.2 Optional header and RVA interpretation

The optional-header magic at its first two bytes is `0x10b` for PE32 and
`0x20b` for PE32+. These imply different field widths and different offsets
for several fields. Common Windows linker output uses 224-byte PE32 or
240-byte PE32+ optional headers, but the COFF-declared size is authoritative.
The data-directory array begins at optional-header offset 96 in PE32 and
112 in PE32+. `NumberOfRvaAndSizes` is at offset 92 (PE32) or 108 (PE32+).
Each directory entry is 8 bytes: a 4-byte address and a 4-byte size.

Most data-directory addresses are RVAs, not file offsets. The certificate
security directory (index 4) is the exception: its address field is a file
offset. For an RVA in headers, validate it against `SizeOfHeaders`. For an
RVA in a section, use the section's `VirtualAddress` and `PointerToRawData`
only when the target bytes are file-backed by `SizeOfRawData`; the virtual
extent may exceed raw data. An RVA in zero-fill or a gap has no corresponding
file bytes. Do not select a section solely by a permissive virtual-size range
and then read past its raw extent.

#### PE image layout and RVA-to-file translation

```mermaid
flowchart LR
  DOS["DOS header<br/>MZ at 0<br/>e_lfanew at 0x3C"]
  STUB["DOS stub / gap<br/>variable"]
  SIG["PE signature<br/>4 B at e_lfanew"]
  COFF["COFF header<br/>20 B"]
  OPT["Optional header<br/>SizeOfOptionalHeader"]
  SEC["Section table<br/>NumberOfSections × 40 B"]
  RAW["Section raw data<br/>PointerToRawData..+SizeOfRawData"]
  DIR["Data directories<br/>RVA except Security entry (file offset)"]
  RVA["RVA"]
  FILE["File offset<br/>raw pointer + (RVA - VirtualAddress)"]
  PEFILE["Complete PE file byte span"]
  OVL["Unmapped / overlay bytes<br/>candidate ranges, not sections"]

  DOS --> STUB --> SIG --> COFF --> OPT --> SEC
  SEC --> RAW
  OPT --> DIR --> RVA
  RVA -->|"header RVA: file offset = RVA"| FILE
  RVA -->|"section RVA: require raw-backed delta"| FILE
  PEFILE -. "bytes outside declared header and section raw ranges" .-> OVL
```

#### PE image as a byte sequence

```text
File offset 0
             +----------------------+--------------------+------------------+---------------------+-------------------+
PE image:    | DOS header (64 B)     | DOS stub / gap     | PE signature     | COFF header (20 B)  | Optional header   |
             | MZ at 0; e_lfanew     | until e_lfanew     | 50 45 00 00      | immediately follows | declared size     |
             | field at 0x3C         |                    | at e_lfanew       | signature           |                   |
             +----------------------+--------------------+------------------+---------------------+-------------------+
                                                                                                      |
                                                                                                      v
             +-----------------------------------------+-----------------------------+----------------------------+
             | Section table (40 B × NumberOfSections) | Section raw data (ranges)   | Gaps / overlay candidates |
             | immediately after optional header       | PointerToRawData + size     | not declared section data |
             +-----------------------------------------+-----------------------------+----------------------------+
```

The first line is conceptual ordering: the DOS stub length is determined by
`e_lfanew`, and the optional-header length by `SizeOfOptionalHeader`. The
signature must be the bytes `50 45 00 00` (`PE\0\0`); the diagram's hex label
is authoritative.

### 3.3 Section table and common data

Each section header is 40 bytes, begins after the optional header, and is
little-endian:

| Section field | Offset | Width |
|---|---:|---:|
| `Name` | 0 | 8 |
| `VirtualSize` | 8 | 4 |
| `VirtualAddress` | 12 | 4 |
| `SizeOfRawData` | 16 | 4 |
| `PointerToRawData` | 20 | 4 |
| `PointerToRelocations` | 24 | 4 |
| `PointerToLinenumbers` | 28 | 4 |
| `NumberOfRelocations` | 32 | 2 |
| `NumberOfLinenumbers` | 34 | 2 |
| `Characteristics` | 36 | 4 |

Section names are fixed-width, not guaranteed NUL-terminated. Validate the
entire `NumberOfSections × 40` table. A zero raw size means no section payload
bytes; raw padding can make `SizeOfRawData` exceed `VirtualSize`.
`.rdata` is a common read-only-data convention and a useful scan candidate,
not a required location for imports, strings, or constants.

```text
COFF file header (20 bytes, begins 4 bytes after PE signature)
offset  0: | Machine (2) | NumberOfSections (2) | TimeDateStamp (4) |
offset  8: | PointerToSymbolTable (4) | NumberOfSymbols (4) |
offset 16: | SizeOfOptionalHeader (2) | Characteristics (2) |

PE section header (40 bytes; repeated NumberOfSections times)
offset  0: | Name (8) | VirtualSize (4) | VirtualAddress (4) |
offset 16: | SizeOfRawData (4) | PointerToRawData (4) |
offset 24: | PointerToRelocations (4) | PointerToLinenumbers (4) |
offset 32: | NumberOfRelocations (2) | NumberOfLinenumbers (2) | Characteristics (4) |
```

### 3.4 Import and export directories

The export directory is data-directory index 0. Its
`IMAGE_EXPORT_DIRECTORY` is 40 bytes; its address fields are RVAs. It
references an export-address table (4-byte RVAs), name-pointer table
(4-byte RVAs), and ordinal table (2-byte indices). Validate each array count
and extent independently. An exported address that falls within the export
directory range may name a forwarder string instead of code/data.

| `IMAGE_EXPORT_DIRECTORY` field | Offset | Width |
|---|---:|---:|
| Characteristics | 0 | 4 |
| TimeDateStamp | 4 | 4 |
| MajorVersion, MinorVersion | 8, 10 | 2 each |
| Name RVA | 12 | 4 |
| Ordinal base | 16 | 4 |
| NumberOfFunctions | 20 | 4 |
| NumberOfNames | 24 | 4 |
| AddressOfFunctions RVA | 28 | 4 |
| AddressOfNames RVA | 32 | 4 |
| AddressOfNameOrdinals RVA | 36 | 4 |

The import directory is index 1. Each import descriptor is 20 bytes:
`OriginalFirstThunk` at 0, timestamp at 4, forwarder chain at 8, DLL-name RVA
at 12, and `FirstThunk` at 16. The descriptor list ends with an all-zero
descriptor within the declared directory extent. Thunk width is 4 bytes for
PE32 and 8 bytes for PE32+. A thunk can identify an import by ordinal (high
bit set, ordinal in the low 16 bits) or by an RVA to an import-by-name record
(2-byte hint followed by a bounded NUL-terminated name). The original lookup
table may be absent; the IAT is not automatically equivalent to a pristine
name table, especially in a loaded image.

Bound imports use data-directory index 11 and timestamp/forwarder metadata;
they can record binding without replacing the need to parse ordinary import
metadata when present. Each bound-import descriptor is 8 bytes: timestamp
(4), module-name offset (2), and forwarder-reference count (2). Each
forwarder-reference record is also 8 bytes: timestamp (4), module-name
offset (2), and reserved (2). Name offsets are relative to the beginning of
the bound-import directory. The descriptor list ends with an all-zero
descriptor; validate the declared number of following forwarder records and
all name offsets within the directory range.

Delayed imports use data-directory index 13 and 32-byte `ImgDelayDescr`
records:

| `ImgDelayDescr` field | Offset | Width |
|---|---:|---:|
| Attributes | 0 | 4 |
| DLL name | 4 | 4 |
| Module handle | 8 | 4 |
| Import address table | 12 | 4 |
| Import name table | 16 | 4 |
| Bound import address table | 20 | 4 |
| Unload information table | 24 | 4 |
| TimeDateStamp | 28 | 4 |

Attribute bit 0 indicates whether descriptor address fields are RVAs; when
it is clear, those fields are VAs and require the image base for conversion.
Both directory forms need bounded descriptor/array/string parsing and must
not be treated as ordinary import descriptors.

### 3.5 Overlay bytes and PE edge cases

An overlay is file data not covered by the image's declared header or section
raw-data ranges; it commonly begins after the greatest valid raw-data end.
It is not represented by a dedicated PE header field. Calculate candidate
overlay ranges from validated extents, preserving gaps separately rather
than assuming all bytes after the last section form one contiguous overlay.
The certificate table may lie in such non-section data but is independently
described by the security directory and must not be mistaken for an RVA.

* Reject out-of-range or overlapping header/section/directory ranges as
  structural diagnostics; preserve recoverable ranges with reduced
  confidence only when their bounds remain unambiguous.
* `e_lfanew`, optional-header size, section count, directory count, RVA,
  raw pointer, and raw size are attacker-controlled inputs. Every computed
  end offset must be checked.
* A missing import directory is valid for images that import nothing. A
  truncated descriptor terminator or malformed thunk/name target is not a
  valid empty import table.
* COFF object symbol-table pointers and string-table offsets have their own
  semantics and are not interchangeable with PE image RVAs.

## 4. Mach-O and Fat/Universal binaries

### 4.1 Thin Mach-O magic and header

Recognize the byte sequence in the file, then choose width and byte order.
The familiar hexadecimal constants are conventionally shown as host-order
integers; the literal bytes are:

| File bytes | Meaning |
|---|---|
| `FE ED FA CE` | 32-bit Mach-O, big-endian |
| `CE FA ED FE` | 32-bit Mach-O, little-endian (swapped magic) |
| `FE ED FA CF` | 64-bit Mach-O, big-endian |
| `CF FA ED FE` | 64-bit Mach-O, little-endian (swapped magic) |

The 32-bit `mach_header` is 28 bytes; `mach_header_64` is 32 bytes. Both
begin with magic at 0, `cputype` at 4, `cpusubtype` at 8, `filetype` at 12,
`ncmds` at 16, and `sizeofcmds` at 20. The 32-bit header has `flags` at 24.
The 64-bit header has `flags` at 24 and `reserved` at 28. Header fields and
load-command fields use the byte order indicated by the magic.

```text
32-bit thin header (28 bytes)
offset  0: | magic (4) | cputype (4) | cpusubtype (4) | filetype (4) |
offset 16: | ncmds (4) | sizeofcmds (4) | flags (4) |

64-bit thin header (32 bytes)
offset  0: | magic (4) | cputype (4) | cpusubtype (4) | filetype (4) |
offset 16: | ncmds (4) | sizeofcmds (4) | flags (4) | reserved (4) |

Thin-image continuation:
offset header_size: | Load command 1 (cmdsize bytes) | ... | Load command ncmds |
                    |<--------- sizeofcmds bytes total ------------------------->|
```

### 4.2 Fat/Universal wrapper and magic collisions

The standard fat magic values, shown as literal file bytes, are:

| File bytes | Meaning |
|---|---|
| `CA FE BA BE` | 32-bit fat header, big-endian |
| `BE BA FE CA` | 32-bit fat header, byte-swapped/little-endian |
| `CA FE BA BF` | 64-bit fat header, big-endian |
| `BF BA FE CA` | 64-bit fat header, byte-swapped/little-endian |

The spelling `CAFEBAFZX` is not a standard Mach-O magic. The standard
64-bit-fat spelling is `CAFEBABF`; do not silently recognize the former as
the latter. `CAFEBABE` is also the Java class-file magic, so a four-byte
signature alone is ambiguous: validate the fat header count, architecture
array extent, alignment, slice ranges, and that slices parse as compatible
Mach-O images before classifying it as a valid universal binary.

A fat header is 8 bytes: magic (4) and architecture count (4). A 32-bit
`fat_arch` entry is 20 bytes: `cputype` (4), `cpusubtype` (4), `offset` (4),
`size` (4), and `align` (4). A 64-bit `fat_arch_64` entry is 32 bytes:
`cputype` (4), `cpusubtype` (4), `offset` (8), `size` (8), `align` (4),
and `reserved` (4). The offset and size are relative to the beginning of the
fat file. Alignment is a power-of-two exponent; validate the slice offset
against the declared alignment and containing file. Slice ranges must fit
the file and should not overlap unless a documented producer convention
explains the layout. Parse each slice as an independent thin Mach-O and
retain its architecture identity and wrapper-relative offset.

```text
Universal (fat) file
offset  0: | fat_magic (4) | nfat_arch (4) |
offset  8: | fat_arch record 0 (20 B) | ... | record n-1 (20 B) |  [32-bit entries]
           | fat_arch_64 record 0 (32 B) | ... | record n-1 (32 B) | [64-bit entries]

Each record describes one slice by cputype, cpusubtype, offset, size, align
(and reserved (4 B) in fat_arch_64).
slice offset: | thin Mach-O header | load commands | slice payload ... |
              ^ relative to the beginning of the fat file
```

#### Universal wrapper and thin-image layout

```mermaid
flowchart TB
  FAT["Fat header<br/>8 B: magic + nfat_arch"]
  ARCH["Architecture records<br/>n × 20 B fat_arch<br/>or n × 32 B fat_arch_64"]
  S1["Slice 1<br/>offset, size, cputype"]
  S2["Slice 2 .. N<br/>each independently bounded"]
  THIN["Thin Mach-O slice"]
  MH["mach_header: 28 B<br/>or mach_header_64: 32 B"]
  LCS["Load commands<br/>ncmds commands<br/>total sizeofcmds bytes"]
  SEG["LC_SEGMENT_64<br/>72 B fixed + nsects × 80 B"]
  DYLIB["LC_LOAD_DYLIB family<br/>24 B fixed + bounded name"]
  SYM["LC_SYMTAB<br/>24 B → nlist array + string table"]
  CONST["__TEXT,__const<br/>section offset + size"]

  FAT --> ARCH
  ARCH --> S1
  ARCH --> S2
  S1 --> THIN
  S2 --> THIN
  THIN --> MH --> LCS
  LCS --> SEG
  LCS --> DYLIB
  LCS --> SYM
  SEG --> CONST
```

### 4.3 Load commands and relevant structures

Load commands immediately follow the thin header. There are exactly
`ncmds` commands occupying `sizeofcmds` bytes. Each begins with an 8-byte
header (`cmd` 4 bytes, `cmdsize` 4 bytes); `cmdsize` includes that header,
must be at least 8, and must fit the remaining command region. The command
sequence must fit the declared aggregate extent. Command-specific offsets
and embedded strings are relative to the command or file as specified by
that command.

`LC_SEGMENT_64` (`0x19`) has a 72-byte fixed portion:

| Field | Offset from command | Width |
|---|---:|---:|
| `cmd`, `cmdsize` | 0, 4 | 4 each |
| `segname` | 8 | 16 |
| `vmaddr`, `vmsize` | 24, 32 | 8 each |
| `fileoff`, `filesize` | 40, 48 | 8 each |
| `maxprot`, `initprot` | 56, 60 | 4 each |
| `nsects`, `flags` | 64, 68 | 4 each |

Each following 64-bit section record is 80 bytes. It has `sectname` at 0
(16 bytes), `segname` at 16 (16), `addr` at 32 (8), `size` at 40 (8),
`offset` at 48 (4), `align` at 52 (4), `reloff` at 56 (4), `nreloc` at 60
(4), `flags` at 64 (4), `reserved1` at 68 (4), `reserved2` at 72 (4), and
`reserved3` at 76 (4). Validate that `72 + nsects × 80` fits `cmdsize`.
Section file offsets and segment file extents must fit the thin slice; VM
addresses are not file offsets.

`LC_LOAD_DYLIB` (`0x0c`), `LC_LOAD_WEAK_DYLIB` (`0x80000018`),
`LC_REEXPORT_DYLIB` (`0x8000001f`), `LC_LOAD_UPWARD_DYLIB` (`0x80000023`),
and `LC_LAZY_LOAD_DYLIB` (`0x20`) refer to dylib load commands with a
24-byte fixed portion. Fields are `cmd` at 0, `cmdsize` at 4,
`dylib.name.offset` at 8, timestamp at 12, current version at 16, and
compatibility version at 20. The name offset is relative to the start of the
command and must point inside `cmdsize`; the name must terminate inside the
command. Other load-dylib variants should be recorded distinctly rather than
collapsed into a single dependency kind.

`LC_SYMTAB` (`0x2`) is 24 bytes: `cmd` at 0, `cmdsize` at 4,
`symoff` at 8, `nsyms` at 12, `stroff` at 16, and `strsize` at 20.
`symoff` and `stroff` are file offsets within the thin image. The nlist
entry size is 12 bytes for 32-bit and 16 bytes for 64-bit Mach-O; check
`nsyms × entry_size` and the string range. Symbol-table absence is normal in
stripped images.

| nlist field | 32-bit offset / width | 64-bit offset / width |
|---|---:|---:|
| `n_strx` | 0 / 4 | 0 / 4 |
| `n_type` | 4 / 1 | 4 / 1 |
| `n_sect` | 5 / 1 | 5 / 1 |
| `n_desc` | 6 / 2 | 6 / 2 |
| `n_value` | 8 / 4 | 8 / 8 |

### 4.4 `__TEXT,__const` and bounds

`__TEXT,__const` is a common location for read-only constants. Identify it
by both segment name and section name, not by a name substring alone. Its
`offset` and `size` describe the file-backed section bytes; validate them
against the thin slice and containing segment. Sections such as zerofill
have no file payload even when their VM size is nonzero. Load-command
strings, symbol strings, and section names all have different bounds and
must not be conflated.

For fat files, convert an inner file offset to the outer file by adding the
validated slice base exactly once. Keep both slice-relative and outer-file
offsets in provenance. Do not scan only the first architecture slice.

## 5. Unix `ar` archives (`.a`)

### 5.1 Global and member layout

The global archive signature is 8 bytes: `!<arch>\n` (`21 3C 61 72 63 68 3E
0A`). Each member begins with a 60-byte ASCII header:

| Header field | Offset within member header | Width |
|---|---:|---:|
| Name | 0 | 16 |
| Modification time | 16 | 12 |
| UID | 28 | 6 |
| GID | 34 | 6 |
| Mode | 40 | 8 |
| Size | 48 | 10 |
| Trailer | 58 | 2 |

```text
Archive member header (60 bytes; ASCII fields)
offset  0: | Name (16) | Modification time (12) | UID (6) | GID (6) | Mode (8) |
offset 48: | Size (10) | Trailer (2 B: 60 0A) |

Member bytes immediately following header:
offset header+60: | Data (declared Size bytes) | Pad (1 byte only when Size is odd) |
                  |<------ included in member size ------>|<-- alignment only -->|
```

The trailer must be `` `\n `` (`60 0A`). Numeric header fields are
space-padded decimal text (mode is conventionally octal text); parse only
after validating allowed padding and digits. The declared size is the number
of member data bytes as encoded by the selected naming convention. After
those bytes, an odd-sized member is followed by one alignment byte, normally
newline. The next header begins at an even archive offset. Validate each
header, payload, and pad independently; do not trust a declared size beyond
the archive end.

### 5.2 Symbol tables and long names

GNU archive conventions include `/` for the symbol index and `//` for the
long-name table. A GNU long-name reference commonly appears as `/` followed
by a decimal offset into `//`; the referenced name is terminated by
`/\n`. BSD extended names use `#1/<decimal-length>` in the header name field;
the first `<length>` bytes of the member data are the filename, and the
remaining bytes are the object payload. In this BSD form the header's size
includes the embedded filename bytes.

BSD symbol tables commonly use `__.SYMDEF` or `__.SYMDEF SORTED` (often
stored as `#1/…` extended names). Their ranlib record layout and byte order
can vary by platform and archive variant; identify and validate the variant
before interpreting offsets. GNU `/` symbol indices and BSD `__.SYMDEF`
records are indexing aids, not a complete list of all archive contents.
Archives without a usable symbol table remain valid archives.

### 5.3 Nested archive offsets and provenance

For a member nested in a container, keep offsets relative to their immediate
parent while deriving an absolute file offset by summing each containing
base and each validated local displacement. For an ordinary `ar` member:

* `member_header_abs = archive_abs_base + member_header_offset`
* `member_data_abs = member_header_abs + 60`
* `object_payload_abs = member_data_abs + BSD_embedded_name_length` for a
  BSD `#1/` member; otherwise it equals `member_data_abs`.

GNU long-name-table lookups change the member's name only; they do not move
its data start. If an archive member contains another archive or binary
container, repeat the same calculation at each layer and append a container
stack entry. Never use an offset stored in a symbol index as an absolute
offset unless the archive variant defines it that way and its base has been
validated.

#### Archive member boundaries and nested offset example

```mermaid
flowchart LR
  A["Outer file / archive<br/>archive_abs_base"]
  SIG["!&lt;arch&gt;<br/>8 B"]
  H["Member header<br/>60 B at member_header_offset"]
  BSD{"BSD #1/name?"}
  NAME["Embedded filename<br/>name_length bytes"]
  PAY["Member payload<br/>declared size minus name_length for BSD"]
  NEST["Nested container<br/>parent-relative child offset"]
  CHILD["Nested finding<br/>child-relative offset"]

  A --> SIG --> H --> BSD
  BSD -->|"yes"| NAME --> PAY
  BSD -->|"no; GNU name lookup does not shift data"| PAY
  PAY --> NEST --> CHILD
```

For the nested finding, the computed file position is the sum of the validated
outer archive base, the member-header displacement, the 60-byte header, any
BSD embedded-name length, the nested-container displacement, and the
child-relative displacement. The GNU long-name table contributes a name
lookup, not an offset term.

## 6. Raw/RTOS/MCU fallback and I/O

### 6.1 No-header versus corrupt-header classification

Use at least three outcomes: **recognized and structurally valid**,
**recognized but corrupt/truncated**, and **no recognized container
signature**. A candidate with a recognized magic and invalid required
fields is corrupt; it is not raw firmware merely because parsing failed.
An unsupported version or architecture after a valid recognizable header
should be reported as unsupported with the original signature preserved.
Only classify bytes as **raw/unknown firmware** after format probes at the
relevant boundary find no recognized header. “No header” is a statement
about the scanned location and enabled probes, not proof that the bytes are
non-executable or unstructured.

Firmware may contain a boot header, vector table, ROMFS/FAT-like region,
vendor manifest, compressed payload, embedded executable, or several
concatenated components. A raw fallback should retain bounded candidate
regions and avoid claiming section/symbol semantics without structural
evidence. Record probe limits so “not found” is not confused with “not
searched.”

### 6.2 `mmap` and chunked I/O

Memory mapping is suitable when the platform and file size permit stable
random access, but parsing still requires bounds checks; mappings can fail,
be truncated underneath the process, or impose address-space pressure.
Chunked I/O is suitable for large or streaming inputs, but format structures,
strings, and signatures may cross chunk boundaries. Use a range-reading
abstraction that can request exact bounded spans or retain enough overlap for
the specific lookahead being performed. A fixed small overlap is not a
general substitute for cross-boundary reads of large tables or payloads.

For either strategy:

* Enforce a containing-span limit at every nesting level; child offsets may
  not escape the validated parent slice.
* Use checked arithmetic and exact reads; distinguish EOF/truncation from
  invalid format values and I/O errors.
* Avoid allocating from untrusted counts or sizes before checking file and
  configured resource limits. Report a resource-limit stop separately from
  malformed input.
* Keep scanning offsets stable across buffers. A chunk-local offset must
  never be emitted as if it were file-absolute.
* De-duplicate overlapping chunk discoveries by format identity and absolute
  range, while retaining the strongest evidence and all relevant provenance.

### 6.3 Provenance record

Every discovered component, dependency, symbol, or extracted byte range
should be traceable with these fields:

| Field | Meaning and invariant |
|---|---|
| `abs_offset` | Zero-based offset in the original input. Derived from validated parent bases; never a virtual address. |
| `len` | Length of the represented byte range. The half-open range `[abs_offset, abs_offset + len)` must fit the original input. |
| `container_stack` | Ordered outer-to-inner list of containers/slices/members, with each entry's format, identity, and parent-relative range sufficient to reproduce offset calculations. |
| `section` | Optional section/segment/member label plus its own validated range; a display name alone is not a boundary. |
| `symbol` | Optional symbol or dependency identity, preserving raw name bytes when text decoding is lossy or invalid. |
| `confidence` | Explicit evidence level, not a probability: structural (validated format structure), corroborated (multiple independent structural cues), heuristic (name/pattern-only), or unknown. |

For metadata with no direct byte payload, such as a dependency name resolved
through a string table, `abs_offset` and `len` should identify the exact
source string bytes; include the owning table/entry in `container_stack` or
`section` context. Do not fabricate a range for an inferred value.

### 6.4 Parse-diagnostic taxonomy

Emit diagnostics as structured findings with format, absolute offset when
known, affected range, severity, and a stable category. At minimum distinguish:

| Category | Meaning |
|---|---|
| `no_signature` | No enabled format signature found at the probed location. |
| `truncated_header` | Recognized signature, but required fixed header bytes are absent. |
| `invalid_header` | Required fixed fields violate format invariants. |
| `out_of_bounds` | A declared offset, range, string, or table extent escapes its parent/file. |
| `arithmetic_overflow` | A count/size/offset calculation cannot be represented safely. |
| `invalid_index_or_link` | A table index, string index, or cross-table reference is invalid. |
| `invalid_terminator` | Required NUL, sentinel entry, or command terminator is absent within bounds. |
| `overlap_or_conflict` | Independently declared ranges overlap or conflict unexpectedly. |
| `unsupported_variant` | Valid identification but unsupported class, architecture, ABI, or variant. |
| `resource_limit` | Parsing stopped at an explicit configured size/count/depth limit. |
| `io_error` | Read or mapping failure distinct from format corruption. |
| `recovered_partial` | Some bounded metadata was recovered, but another structural fault limits completeness. |

Diagnostics must not convert malformed data into an empty successful result.
Partial recovery must be explicit, preserve the fault, and lower confidence
only for findings affected by the damaged structure.

#### Scanner classification and provenance flow

```mermaid
flowchart TD
  INPUT["Input bytes<br/>mmap or bounded range reader"]
  PROBE["Probe enabled signatures<br/>at documented boundaries"]
  VALID{"Recognized header<br/>and valid extents?"}
  PARSE["Parse container<br/>respect parent bounds"]
  CHILD{"Nested member,<br/>slice, or image?"}
  EVIDENCE["Emit finding + source-byte range"]
  RAW["No signature at probed location<br/>raw / unknown candidate"]
  DIAG["Emit diagnostic<br/>corrupt, unsupported, limit, or I/O"]
  PROV["Provenance<br/>abs_offset = parent base + local offset<br/>container_stack: outer → inner"]
  RESULT["Result with confidence<br/>structural / corroborated / heuristic / unknown"]

  INPUT --> PROBE --> VALID
  VALID -->|"yes"| PARSE --> CHILD
  CHILD -->|"yes"| PROBE
  CHILD -->|"no"| EVIDENCE --> PROV --> RESULT
  VALID -->|"recognized, but invalid/truncated"| DIAG
  PROBE -->|"no recognized signature"| RAW --> RESULT
  DIAG -. "partial recovery only when bounded" .-> EVIDENCE
```

## 7. Primary format references

* System V ABI, ELF specification: <https://refspecs.linuxfoundation.org/elf/>
* Microsoft PE/COFF specification: <https://learn.microsoft.com/windows/win32/debug/pe-format>
* Apple Mach-O and universal binary headers: XNU `<mach-o/loader.h>` and
  `<mach-o/fat.h>` definitions in <https://github.com/apple-oss-distributions/xnu>
* GNU `ar` documentation: <https://sourceware.org/binutils/docs/binutils/ar.html>
