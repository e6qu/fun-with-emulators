//! ELF64 parsing and load planning for Linux arm64 executables.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation and comments are to be
//! interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
//! when, they appear in all capitals, as shown here.
//!
//! This crate is host-independent: it reads an image from bytes and computes
//! where each segment goes and which protections each host page needs. The
//! execution backend performs the actual mapping.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

mod moves;
mod unwind;

pub use moves::{Patch, moves};

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;
/// `GNU_PROPERTY_AARCH64_FEATURE_1_AND` bits: the binary is built for BTI
/// (its indirect branch targets are landing pads), and for PAC.
pub const AARCH64_FEATURE_BTI: u32 = 1 << 0;
pub const AARCH64_FEATURE_PAC: u32 = 1 << 1;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// Section occupies memory during execution (`SHF_ALLOC`).
pub const SHF_ALLOC: u64 = 2;
/// Section holds executable machine instructions (`SHF_EXECINSTR`).
pub const SHF_EXECINSTR: u64 = 4;

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const SHDR_SIZE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooShort,
    BadMagic,
    Not64Bit,
    NotLittleEndian,
    BadVersion,
    WrongMachine(u16),
    WrongType(u16),
    BadProgramHeaders,
    NoLoadSegments,
    BadSegment { index: usize },
    OverlappingSegments,
    BadInterpreter,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooShort => write!(f, "file too short to be an ELF image"),
            Error::BadMagic => write!(f, "not an ELF file"),
            Error::Not64Bit => write!(f, "not a 64-bit ELF file"),
            Error::NotLittleEndian => write!(f, "not a little-endian ELF file"),
            Error::BadVersion => write!(f, "unsupported ELF version"),
            Error::WrongMachine(m) => write!(f, "not an arm64 binary (e_machine {m})"),
            Error::WrongType(t) => write!(f, "not an executable or shared object (e_type {t})"),
            Error::BadProgramHeaders => write!(f, "malformed program headers"),
            Error::NoLoadSegments => write!(f, "no loadable segments"),
            Error::BadSegment { index } => write!(f, "malformed segment {index}"),
            Error::OverlappingSegments => write!(f, "loadable segments overlap"),
            Error::BadInterpreter => write!(f, "malformed PT_INTERP"),
        }
    }
}

/// A program header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl ProgramHeader {
    pub fn readable(&self) -> bool {
        self.flags & PF_R != 0
    }
    pub fn writable(&self) -> bool {
        self.flags & PF_W != 0
    }
    pub fn executable(&self) -> bool {
        self.flags & PF_X != 0
    }
}

/// A parsed ELF image.
#[derive(Debug, Clone)]
pub struct Elf<'a> {
    pub data: &'a [u8],
    pub kind: u16,
    pub entry: u64,
    pub phoff: u64,
    pub phentsize: u16,
    pub phnum: u16,
    pub phdrs: Vec<ProgramHeader>,
}

/// The GNU build ID of the ELF image whose first bytes are `head`: the
/// `NT_GNU_BUILD_ID` note of a `PT_NOTE` segment within them, as Linux
/// reads it (from the start of a mapped file) for `PROCMAP_QUERY`.
pub fn build_id(head: &[u8]) -> Option<&[u8]> {
    const NT_GNU_BUILD_ID: u32 = 3;
    /// Linux's largest (`BUILD_ID_SIZE_MAX`).
    const MAX: usize = 20;
    if head.len() < EHDR_SIZE || &head[0..4] != b"\x7fELF" || head[4] != 2 || head[5] != 1 {
        return None;
    }
    let phoff = u64_at(head, 32) as usize;
    let (phentsize, phnum) = (u16_at(head, 54) as usize, u16_at(head, 56) as usize);
    if phentsize != PHDR_SIZE {
        return None;
    }
    for i in 0..phnum {
        let o = phoff.checked_add(i * PHDR_SIZE)?;
        if o + PHDR_SIZE > head.len() {
            return None;
        }
        if u32_at(head, o) != PT_NOTE {
            continue;
        }
        let (offset, filesz) = (u64_at(head, o + 8) as usize, u64_at(head, o + 32) as usize);
        let align = if u64_at(head, o + 48) == 8 { 8 } else { 4 };
        let Some(notes) = offset.checked_add(filesz).and_then(|end| head.get(offset..end)) else {
            continue;
        };
        let mut at = 0usize;
        while at + 12 <= notes.len() {
            let (namesz, descsz, kind) =
                (u32_at(notes, at) as usize, u32_at(notes, at + 4) as usize, u32_at(notes, at + 8));
            let name_at = at + 12;
            let desc_at = (name_at + namesz).next_multiple_of(align);
            if desc_at + descsz > notes.len() {
                break;
            }
            if kind == NT_GNU_BUILD_ID
                && namesz == 4
                && &notes[name_at..name_at + 4] == b"GNU\0"
                && (1..=MAX).contains(&descsz)
            {
                return Some(&notes[desc_at..desc_at + descsz]);
            }
            at = (desc_at + descsz).next_multiple_of(align);
        }
    }
    None
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// The ELF header's fields and the program headers of the image whose
/// file starts with `data` and is `len` bytes long, its segments checked
/// against `len`.
type Headers = (u16, u64, u64, u16, u16, Vec<ProgramHeader>);

fn headers(data: &[u8], len: u64) -> Result<Headers, Error> {
    if data.len() < EHDR_SIZE {
        return Err(Error::TooShort);
    }
    if &data[0..4] != b"\x7fELF" {
        return Err(Error::BadMagic);
    }
    if data[4] != 2 {
        return Err(Error::Not64Bit);
    }
    if data[5] != 1 {
        return Err(Error::NotLittleEndian);
    }
    if data[6] != 1 {
        return Err(Error::BadVersion);
    }
    let kind = u16_at(data, 16);
    let machine = u16_at(data, 18);
    if machine != EM_AARCH64 {
        return Err(Error::WrongMachine(machine));
    }
    if kind != ET_EXEC && kind != ET_DYN {
        return Err(Error::WrongType(kind));
    }
    let entry = u64_at(data, 24);
    let phoff = u64_at(data, 32);
    let phentsize = u16_at(data, 54);
    let phnum = u16_at(data, 56);
    if phentsize as usize != PHDR_SIZE {
        return Err(Error::BadProgramHeaders);
    }
    let table_end = (phnum as u64)
        .checked_mul(PHDR_SIZE as u64)
        .and_then(|n| n.checked_add(phoff))
        .ok_or(Error::BadProgramHeaders)?;
    if table_end > data.len() as u64 {
        return Err(Error::BadProgramHeaders);
    }
    let mut phdrs = Vec::with_capacity(phnum as usize);
    for i in 0..phnum as usize {
        let o = phoff as usize + i * PHDR_SIZE;
        phdrs.push(ProgramHeader {
            kind: u32_at(data, o),
            flags: u32_at(data, o + 4),
            offset: u64_at(data, o + 8),
            vaddr: u64_at(data, o + 16),
            filesz: u64_at(data, o + 32),
            memsz: u64_at(data, o + 40),
            align: u64_at(data, o + 48),
        });
    }
    validate(&phdrs, len)?;
    Ok((kind, entry, phoff, phentsize, phnum, phdrs))
}

/// Check segments against a file of `len` bytes.
fn validate(phdrs: &[ProgramHeader], len: u64) -> Result<(), Error> {
    let mut loads: Vec<&ProgramHeader> = phdrs.iter().filter(|ph| ph.kind == PT_LOAD).collect();
    if loads.is_empty() {
        return Err(Error::NoLoadSegments);
    }
    for (index, ph) in phdrs.iter().enumerate() {
        let file_end = ph.offset.checked_add(ph.filesz);
        let mem_end = ph.vaddr.checked_add(ph.memsz);
        let bad = match (file_end, mem_end) {
            (Some(fe), Some(_)) => fe > len && ph.kind != PT_GNU_STACK,
            _ => true,
        };
        if bad || (ph.kind == PT_LOAD && ph.filesz > ph.memsz) {
            return Err(Error::BadSegment { index });
        }
    }
    loads.sort_by_key(|ph| ph.vaddr);
    for pair in loads.windows(2) {
        if pair[0].vaddr + pair[0].memsz > pair[1].vaddr {
            return Err(Error::OverlappingSegments);
        }
    }
    Ok(())
}

/// The longest dynamic linker path Linux runs (`PATH_MAX`, its NUL
/// included); a longer `PT_INTERP`, or one shorter than two bytes, is
/// `ENOEXEC`.
const INTERP_MAX: u64 = 4096;

/// The dynamic linker path of the image whose file starts with `data`
/// (its `PT_INTERP`, within `data`), if it has one.
fn interpreter_in<'a>(data: &'a [u8], phdrs: &[ProgramHeader]) -> Result<Option<&'a [u8]>, Error> {
    let Some(ph) = phdrs.iter().find(|ph| ph.kind == PT_INTERP) else {
        return Ok(None);
    };
    if !(2..=INTERP_MAX).contains(&ph.filesz) {
        return Err(Error::BadInterpreter);
    }
    let bytes = data
        .get(ph.offset as usize..(ph.offset + ph.filesz) as usize)
        .ok_or(Error::BadInterpreter)?;
    match bytes.split_last() {
        Some((0, path)) if !path.is_empty() => Ok(Some(path)),
        _ => Err(Error::BadInterpreter),
    }
}

/// How many of an ELF file's first bytes [`Head::parse`] reads, given its
/// first bytes `prefix`: the ELF header, the program headers, and the
/// dynamic linker's path, each as far as what is read shows. Read again
/// while it asks for more than was read, within the file's length.
pub fn head_len(prefix: &[u8]) -> u64 {
    if prefix.len() < EHDR_SIZE {
        return EHDR_SIZE as u64;
    }
    let (phoff, phnum) = (u64_at(prefix, 32), u16_at(prefix, 56) as u64);
    let table_end = phoff.saturating_add(phnum * PHDR_SIZE as u64);
    let Some(table) = prefix.get(phoff as usize..table_end as usize) else { return table_end };
    let interp_end = table
        .as_chunks::<PHDR_SIZE>()
        .0
        .iter()
        .filter(|&ph| u32_at(ph, 0) == PT_INTERP && u64_at(ph, 32) <= INTERP_MAX)
        .map(|ph| u64_at(ph, 8).saturating_add(u64_at(ph, 32)))
        .max();
    interp_end.unwrap_or(0).max(table_end)
}

/// What the first bytes of an ELF file tell of the image ([`head_len`] of
/// them): what a program is checked by before it runs, read without the
/// rest of the file.
#[derive(Debug, Clone)]
pub struct Head<'a> {
    kind: u16,
    phdrs: Vec<ProgramHeader>,
    interpreter: Option<&'a [u8]>,
}

impl<'a> Head<'a> {
    /// Parse the first bytes `head` of a file `len` bytes long, its
    /// segments checked against `len`, as [`Elf::parse`] checks them.
    pub fn parse(head: &'a [u8], len: u64) -> Result<Self, Error> {
        let (kind, _, _, _, _, phdrs) = headers(head, len)?;
        let interpreter = interpreter_in(head, &phdrs)?;
        Ok(Head { kind, phdrs, interpreter })
    }

    /// See [`Elf::is_pie`].
    pub fn is_pie(&self) -> bool {
        self.kind == ET_DYN
    }

    /// See [`Elf::interpreter`].
    pub fn interpreter(&self) -> Option<&'a [u8]> {
        self.interpreter
    }

    /// The lowest virtual address of a loadable segment.
    pub fn lowest(&self) -> u64 {
        self.phdrs.iter().filter(|ph| ph.kind == PT_LOAD).map(|ph| ph.vaddr).min().unwrap_or(0)
    }
}

impl<'a> Elf<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let (kind, entry, phoff, phentsize, phnum, phdrs) = headers(data, data.len() as u64)?;
        Ok(Elf { data, kind, entry, phoff, phentsize, phnum, phdrs })
    }

    pub fn loads(&self) -> impl Iterator<Item = &ProgramHeader> {
        self.phdrs.iter().filter(|ph| ph.kind == PT_LOAD)
    }

    /// The AArch64 features the binary's `PT_GNU_PROPERTY` note declares
    /// (`AARCH64_FEATURE_*`), as Linux reads them to map it with
    /// `PROT_BTI`: 0 without the note or for a malformed one.
    pub fn aarch64_features(&self) -> u32 {
        const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
        const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
        let Some(ph) = self.phdrs.iter().find(|p| p.kind == PT_GNU_PROPERTY) else { return 0 };
        let (start, end) = (ph.offset as usize, (ph.offset + ph.filesz) as usize);
        let Some(note) = self.data.get(start..end) else { return 0 };
        let mut at = 0usize;
        // Notes: namesz, descsz, type, name, desc.
        while at + 12 <= note.len() {
            let (namesz, descsz, kind) =
                (u32_at(note, at) as usize, u32_at(note, at + 4) as usize, u32_at(note, at + 8));
            let name_at = at + 12;
            // 8-byte aligned notes: the descriptor, and the next note,
            // start at the next multiple of 8.
            let desc_at = (name_at + namesz).next_multiple_of(8);
            let next = (desc_at + descsz).next_multiple_of(8);
            if desc_at + descsz > note.len() {
                return 0;
            }
            if kind == NT_GNU_PROPERTY_TYPE_0 && note.get(name_at..name_at + 4) == Some(b"GNU\0") {
                // Properties: type, size, data (padded to 8).
                let desc = &note[desc_at..desc_at + descsz];
                let mut p = 0usize;
                while p + 8 <= desc.len() {
                    let (pr_type, size) = (u32_at(desc, p), u32_at(desc, p + 4) as usize);
                    if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND
                        && size >= 4
                        && p + 12 <= desc.len()
                    {
                        return u32_at(desc, p + 8);
                    }
                    p += 8 + size.div_ceil(8) * 8;
                }
            }
            at = next;
        }
        0
    }

    pub fn is_pie(&self) -> bool {
        self.kind == ET_DYN
    }

    /// The program interpreter (dynamic loader) path, if any.
    pub fn interpreter(&self) -> Result<Option<&'a [u8]>, Error> {
        interpreter_in(self.data, &self.phdrs)
    }

    /// Lowest and highest (exclusive) virtual addresses of loadable segments.
    pub fn bounds(&self) -> (u64, u64) {
        let lo = self.loads().map(|ph| ph.vaddr).min().unwrap_or(0);
        let hi = self.loads().map(|ph| ph.vaddr + ph.memsz).max().unwrap_or(0);
        (lo, hi)
    }

    /// Where the memory the program makes read-only after its relocations
    /// (`PT_GNU_RELRO`) ends, if it has such: its writable data past it
    /// stays writable.
    pub fn relro_end(&self) -> Option<u64> {
        self.phdrs.iter().find(|ph| ph.kind == PT_GNU_RELRO).map(|ph| ph.vaddr + ph.memsz)
    }

    /// Virtual address of the program header table once loaded, if the
    /// table is covered by a loadable segment.
    pub fn phdr_vaddr(&self) -> Option<u64> {
        if let Some(ph) = self.phdrs.iter().find(|ph| ph.kind == PT_PHDR) {
            return Some(ph.vaddr);
        }
        self.loads()
            .find(|ph| ph.offset <= self.phoff && self.phoff < ph.offset + ph.filesz)
            .map(|ph| ph.vaddr + (self.phoff - ph.offset))
    }

    /// Virtual-address ranges `(vaddr, size)` of executable code to translate.
    ///
    /// With section headers, only the `SHF_EXECINSTR` sections: musl's
    /// `ld-musl` keeps its symbol, string and hash tables and read-only
    /// constants in its one R-X segment beside `.text`, and translating
    /// them would corrupt them. With no section headers (fully stripped),
    /// the executable load segments whole.
    pub fn exec_ranges(&self) -> Vec<(u64, u64)> {
        if let Some(sections) = self.exec_sections()
            && !sections.is_empty()
        {
            return sections.into_iter().map(|s| (s.addr, s.size)).collect();
        }
        self.loads().filter(|ph| ph.executable()).map(|ph| (ph.vaddr, ph.filesz)).collect()
    }

    /// File-offset ranges `(offset, size)` of the executable sections, for a
    /// mapping made straight from the file (`mmap` with `PROT_EXEC`), as the
    /// dynamic linker maps a shared library's code. This keeps the rewrite
    /// off tables in a code segment (glibc's `libc.so.6` has them). With no
    /// section headers, the executable load segments.
    pub fn exec_file_ranges(&self) -> Vec<(u64, u64)> {
        if let Some(sections) = self.exec_sections()
            && !sections.is_empty()
        {
            return sections.into_iter().map(|s| (s.offset, s.size)).collect();
        }
        self.loads().filter(|ph| ph.executable()).map(|ph| (ph.offset, ph.filesz)).collect()
    }

    /// The `(start, length)` link-address ranges of code that the unwind
    /// table (`.eh_frame`) describes, or `None` without a usable table. Bytes
    /// of an executable section outside them are data in practice (see
    /// `unwind.rs`). Without section headers the table is found through
    /// `PT_GNU_EH_FRAME`, whose `.eh_frame_hdr` points at it and at its
    /// last entry.
    pub fn unwind_code_ranges(&self) -> Option<Vec<(u64, u64)>> {
        let (data, addr) = match self.section_named(b".eh_frame") {
            Some(s) => {
                let end = s.offset.checked_add(s.size)?;
                (self.data.get(s.offset as usize..end as usize)?, s.addr)
            }
            None => self.eh_frame_through_header()?,
        };
        let ranges = unwind::code_ranges(data, addr)?;
        (!ranges.is_empty()).then_some(ranges)
    }

    /// `.eh_frame`'s bytes up to the end of its last entry, and its
    /// address, as `PT_GNU_EH_FRAME` locates them.
    fn eh_frame_through_header(&self) -> Option<(&'a [u8], u64)> {
        let ph = self.phdrs.iter().find(|ph| ph.kind == PT_GNU_EH_FRAME)?;
        let hdr = self.data.get(ph.offset as usize..ph.offset.checked_add(ph.filesz)? as usize)?;
        let (addr, last) = unwind::eh_frame_from_header(hdr, ph.vaddr)?;
        // The bytes from `addr` to the end of the load segment holding it.
        let load = self.loads().find(|l| l.vaddr <= addr && addr < l.vaddr + l.filesz)?;
        let start = (addr - load.vaddr + load.offset) as usize;
        let mut end = (load.offset + load.filesz) as usize;
        let data = self.data.get(start..end)?;
        // Up to the end of the last entry the header's table names.
        if let Some(last) = last.and_then(|l| l.checked_sub(addr)) {
            let at = last as usize;
            let len = u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
            end = start + (at + 4 + len).min(data.len());
        }
        Some((self.data.get(start..end)?, addr))
    }

    /// [`Elf::unwind_code_ranges`] as `(file offset, length)`, through the
    /// load segment holding each range.
    pub fn unwind_code_file_ranges(&self) -> Option<Vec<(u64, u64)>> {
        let ranges = self.unwind_code_ranges()?;
        Some(
            ranges
                .into_iter()
                .filter_map(|(a, l)| {
                    let ph = self.loads().find(|ph| ph.vaddr <= a && a < ph.vaddr + ph.filesz)?;
                    Some((a - ph.vaddr + ph.offset, l))
                })
                .collect(),
        )
    }

    /// The section called `name`, through the section-name string table.
    fn section_named(&self, name: &[u8]) -> Option<Section> {
        let d = self.data;
        if d.len() < EHDR_SIZE {
            return None;
        }
        let shoff = u64_at(d, 40) as usize;
        let shentsize = u16_at(d, 58) as usize;
        let shnum = u16_at(d, 60) as usize;
        let shstrndx = u16_at(d, 62) as usize;
        if shoff == 0 || shentsize < SHDR_SIZE || shstrndx >= shnum {
            return None;
        }
        let header = |i: usize| -> Option<(u32, Section)> {
            let o = shoff.checked_add(i.checked_mul(shentsize)?)?;
            if o.checked_add(SHDR_SIZE)? > d.len() {
                return None;
            }
            let section = Section {
                offset: u64_at(d, o + 24),
                addr: u64_at(d, o + 16),
                size: u64_at(d, o + 32),
            };
            Some((u32_at(d, o), section))
        };
        let (_, strtab) = header(shstrndx)?;
        let names = d.get(strtab.offset as usize..(strtab.offset + strtab.size) as usize)?;
        (0..shnum).filter_map(header).find_map(|(n, s)| {
            let rest = names.get(n as usize..)?;
            let len = rest.iter().position(|&b| b == 0)?;
            (&rest[..len] == name).then_some(s)
        })
    }

    /// The allocated `SHF_EXECINSTR` sections, or `None` when the section
    /// header table is absent or unreadable.
    fn exec_sections(&self) -> Option<Vec<Section>> {
        let d = self.data;
        if d.len() < EHDR_SIZE {
            return None;
        }
        let shoff = u64_at(d, 40);
        let shentsize = u16_at(d, 58) as usize;
        let shnum = u16_at(d, 60) as usize;
        if shoff == 0 || shnum == 0 || shentsize < SHDR_SIZE {
            return None;
        }
        let table = (shnum as u64).checked_mul(shentsize as u64)?.checked_add(shoff)?;
        if table > d.len() as u64 {
            return None;
        }
        let mut sections = Vec::new();
        for i in 0..shnum {
            let o = shoff as usize + i * shentsize;
            let sh_flags = u64_at(d, o + 8);
            let sh_addr = u64_at(d, o + 16);
            let sh_offset = u64_at(d, o + 24);
            let sh_size = u64_at(d, o + 32);
            if sh_flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR && sh_size != 0 {
                sections.push(Section { offset: sh_offset, addr: sh_addr, size: sh_size });
            }
        }
        Some(sections)
    }
}

/// One `SHF_EXECINSTR` section: its file offset, virtual address and size.
struct Section {
    offset: u64,
    addr: u64,
    size: u64,
}

/// Host page protections, as a combination of `PF_*` bits.
pub type Prot = u32;

/// One run of host pages with identical protections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRun {
    /// Start address relative to the image's link addresses.
    pub start: u64,
    pub len: u64,
    pub prot: Prot,
}

/// Where and how to map an image on a host with the given page size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    /// Page-aligned start of the reservation (link address).
    pub start: u64,
    /// Page-aligned length of the reservation.
    pub len: u64,
    /// Protections per run of pages, covering every page that holds a
    /// segment. Pages between segments are left out and stay inaccessible.
    pub runs: Vec<PageRun>,
}

impl LoadPlan {
    /// Plan the load of `elf` for host pages of `page_size` bytes.
    ///
    /// Segments can be unaligned to `page_size`: a page shared by several
    /// segments receives the union of their protections.
    pub fn new(elf: &Elf<'_>, page_size: u64) -> LoadPlan {
        assert!(page_size.is_power_of_two());
        let down = |a: u64| a & !(page_size - 1);
        let up = |a: u64| (a + page_size - 1) & !(page_size - 1);

        let (lo, hi) = elf.bounds();
        let start = down(lo);
        let len = up(hi) - start;

        // Protection per page, then merged into runs.
        let pages = (len / page_size) as usize;
        let mut prot: Vec<Option<Prot>> = alloc::vec![None; pages];
        for ph in elf.loads().filter(|ph| ph.memsz > 0) {
            let first = ((down(ph.vaddr) - start) / page_size) as usize;
            let last = ((up(ph.vaddr + ph.memsz) - start) / page_size) as usize;
            for p in &mut prot[first..last] {
                *p = Some(p.unwrap_or(0) | (ph.flags & (PF_R | PF_W | PF_X)));
            }
        }

        let mut runs: Vec<PageRun> = Vec::new();
        for (i, p) in prot.iter().enumerate() {
            let Some(p) = *p else { continue };
            let addr = start + i as u64 * page_size;
            match runs.last_mut() {
                Some(run) if run.prot == p && run.start + run.len == addr => run.len += page_size,
                _ => runs.push(PageRun { start: addr, len: page_size, prot: p }),
            }
        }
        LoadPlan { start, len, runs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Build a minimal ELF image with the given segments.
    fn image(kind: u16, phdrs: &[ProgramHeader], size: usize) -> Vec<u8> {
        let mut d = vec![0u8; size.max(EHDR_SIZE + PHDR_SIZE * phdrs.len())];
        d[0..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[6] = 1;
        d[16..18].copy_from_slice(&kind.to_le_bytes());
        d[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        d[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        d[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
        d[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        d[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (i, ph) in phdrs.iter().enumerate() {
            let o = EHDR_SIZE + i * PHDR_SIZE;
            d[o..o + 4].copy_from_slice(&ph.kind.to_le_bytes());
            d[o + 4..o + 8].copy_from_slice(&ph.flags.to_le_bytes());
            d[o + 8..o + 16].copy_from_slice(&ph.offset.to_le_bytes());
            d[o + 16..o + 24].copy_from_slice(&ph.vaddr.to_le_bytes());
            d[o + 24..o + 32].copy_from_slice(&ph.vaddr.to_le_bytes());
            d[o + 32..o + 40].copy_from_slice(&ph.filesz.to_le_bytes());
            d[o + 40..o + 48].copy_from_slice(&ph.memsz.to_le_bytes());
            d[o + 48..o + 56].copy_from_slice(&ph.align.to_le_bytes());
        }
        d
    }

    fn load(flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) -> ProgramHeader {
        ProgramHeader { kind: PT_LOAD, flags, offset, vaddr, filesz, memsz, align: 0x1000 }
    }

    /// The note clang emits for `-mbranch-protection=standard` (BTI, PAC
    /// and GCS bits), from `llvm-objdump -s -j .note.gnu.property`.
    const BTI_PAC_NOTE: [u8; 32] = [
        0x04, 0, 0, 0, 0x10, 0, 0, 0, 0x05, 0, 0, 0, b'G', b'N', b'U', 0, //
        0x00, 0, 0, 0xc0, 0x04, 0, 0, 0, 0x07, 0, 0, 0, 0, 0, 0, 0,
    ];

    /// A build ID note, as linkers write it (4-byte aligned).
    #[test]
    fn reads_the_build_id() {
        let mut note = vec![4, 0, 0, 0, 8, 0, 0, 0, 3, 0, 0, 0, b'G', b'N', b'U', 0];
        note.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let other = [4u8, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, b'G', b'N', b'U', 0, 9, 9, 9, 9];
        let notes = [&other[..], &note[..]].concat();
        let ph = ProgramHeader {
            kind: PT_NOTE,
            flags: PF_R,
            offset: 0x100,
            vaddr: 0x100,
            filesz: notes.len() as u64,
            memsz: notes.len() as u64,
            align: 4,
        };
        let mut d = image(ET_DYN, &[load(PF_R, 0, 0, 0x200, 0x200), ph], 0x200);
        d[0x100..0x100 + notes.len()].copy_from_slice(&notes);
        assert_eq!(build_id(&d), Some(&[1u8, 2, 3, 4, 5, 6, 7, 8][..]));
        // Cut before the note: none found.
        assert_eq!(build_id(&d[..0x110]), None);
        let without = image(ET_DYN, &[load(PF_R, 0, 0, 0x200, 0x200)], 0x200);
        assert_eq!(build_id(&without), None);
    }

    /// The end of `PT_GNU_RELRO`, where there is one.
    #[test]
    fn reads_where_relro_ends() {
        let relro = ProgramHeader {
            kind: PT_GNU_RELRO,
            flags: PF_R,
            offset: 0x100,
            vaddr: 0x10100,
            filesz: 0x80,
            memsz: 0x4f00,
            align: 1,
        };
        let rw = load(PF_R | PF_W, 0x100, 0x10100, 0x100, 0x8000);
        let d = image(ET_DYN, &[load(PF_R, 0, 0, 0x100, 0x100), rw, relro], 0x200);
        assert_eq!(Elf::parse(&d).unwrap().relro_end(), Some(0x15000));
        let d = image(ET_DYN, &[load(PF_R, 0, 0, 0x100, 0x100), rw], 0x200);
        assert_eq!(Elf::parse(&d).unwrap().relro_end(), None);
    }

    #[test]
    fn reads_the_aarch64_feature_note() {
        let note_at = 0x100u64;
        let prop = ProgramHeader {
            kind: PT_GNU_PROPERTY,
            flags: PF_R,
            offset: note_at,
            vaddr: 0x1100,
            filesz: BTI_PAC_NOTE.len() as u64,
            memsz: BTI_PAC_NOTE.len() as u64,
            align: 8,
        };
        let mut d = image(ET_DYN, &[load(PF_R, 0, 0x1000, 0x200, 0x200), prop], 0x200);
        d[note_at as usize..note_at as usize + 32].copy_from_slice(&BTI_PAC_NOTE);
        let elf = Elf::parse(&d).unwrap();
        let f = elf.aarch64_features();
        assert_ne!(f & AARCH64_FEATURE_BTI, 0);
        assert_ne!(f & AARCH64_FEATURE_PAC, 0);
        // Without the note, nothing.
        let d = image(ET_DYN, &[load(PF_R, 0, 0x1000, 0x200, 0x200)], 0x200);
        assert_eq!(Elf::parse(&d).unwrap().aarch64_features(), 0);
    }

    #[test]
    fn rejects_non_elf() {
        assert_eq!(Elf::parse(&[0u8; 64]).unwrap_err(), Error::BadMagic);
        assert_eq!(Elf::parse(b"\x7fELF").unwrap_err(), Error::TooShort);
    }

    #[test]
    fn rejects_other_machines() {
        let mut d = image(ET_EXEC, &[load(PF_R, 0, 0x1000, 0x100, 0x100)], 0x200);
        d[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(Elf::parse(&d).unwrap_err(), Error::WrongMachine(62));
    }

    #[test]
    fn rejects_segments_past_end_of_file() {
        let d = image(ET_EXEC, &[load(PF_R, 0, 0x1000, 0x10000, 0x10000)], 0x200);
        assert_eq!(Elf::parse(&d).unwrap_err(), Error::BadSegment { index: 0 });
    }

    #[test]
    fn rejects_overlapping_segments() {
        let d = image(
            ET_EXEC,
            &[load(PF_R, 0, 0x1000, 0x100, 0x2000), load(PF_R, 0, 0x2000, 0x100, 0x100)],
            0x200,
        );
        assert_eq!(Elf::parse(&d).unwrap_err(), Error::OverlappingSegments);
    }

    #[test]
    fn parses_interpreter() {
        let interp = b"/lib/ld-linux-aarch64.so.1\0";
        let mut d = image(
            ET_DYN,
            &[
                load(PF_R | PF_X, 0, 0, 0x200, 0x200),
                ProgramHeader {
                    kind: PT_INTERP,
                    flags: PF_R,
                    offset: 0x180,
                    vaddr: 0x180,
                    filesz: interp.len() as u64,
                    memsz: interp.len() as u64,
                    align: 1,
                },
            ],
            0x200,
        );
        d[0x180..0x180 + interp.len()].copy_from_slice(interp);
        let elf = Elf::parse(&d).unwrap();
        assert!(elf.is_pie());
        assert_eq!(elf.interpreter().unwrap(), Some(&interp[..interp.len() - 1]));
        assert_eq!(elf.phdr_vaddr(), Some(EHDR_SIZE as u64));
    }

    /// An image whose dynamic linker's path lies past its program headers,
    /// in a file of `size` bytes, with a segment at its end.
    fn far_interpreter(size: usize, interp: &[u8], at: u64) -> Vec<u8> {
        let mut d = image(
            ET_DYN,
            &[
                load(PF_R | PF_X, 0, 0, size as u64, size as u64),
                ProgramHeader {
                    kind: PT_INTERP,
                    flags: PF_R,
                    offset: at,
                    vaddr: at,
                    filesz: interp.len() as u64,
                    memsz: interp.len() as u64,
                    align: 1,
                },
            ],
            size,
        );
        d[at as usize..at as usize + interp.len()].copy_from_slice(interp);
        d
    }

    /// The head [`head_len`] asks for, read as a caller reads it: from a
    /// first `first` bytes, again while it asks for more, within the file.
    fn read_head(file: &[u8], first: usize) -> &[u8] {
        let mut n = first.min(file.len());
        loop {
            let want = (head_len(&file[..n]) as usize).min(file.len());
            if want <= n {
                return &file[..n];
            }
            n = want;
        }
    }

    #[test]
    fn a_head_tells_what_the_whole_file_does() {
        let interp = b"/lib/ld-musl-aarch64.so.1\0";
        let file = far_interpreter(0x10000, interp, 0x8000);
        // Read 64 bytes first: the header, then the program headers, then
        // the path, are each asked for in turn.
        let head = read_head(&file, 64);
        assert_eq!(head.len(), 0x8000 + interp.len());
        let h = Head::parse(head, file.len() as u64).unwrap();
        let elf = Elf::parse(&file).unwrap();
        assert_eq!(h.is_pie(), elf.is_pie());
        assert_eq!(Some(h.interpreter()), elf.interpreter().ok());
        assert_eq!(h.lowest(), elf.bounds().0);
        // Segments are checked against the file's length, not the head's.
        assert_eq!(Head::parse(head, 0x8000).unwrap_err(), Error::BadSegment { index: 0 });
        // A head short of the path does not parse.
        assert_eq!(
            Head::parse(&file[..0x200], file.len() as u64).unwrap_err(),
            Error::BadInterpreter
        );
    }

    #[test]
    fn a_dynamic_linker_path_longer_than_path_max_is_malformed() {
        let mut interp = vec![b'a'; INTERP_MAX as usize];
        interp.push(0);
        let file = far_interpreter(0x4000, &interp, 0x1000);
        assert_eq!(Elf::parse(&file).unwrap().interpreter(), Err(Error::BadInterpreter));
        // Its head is not read for it.
        let head = read_head(&file, 64);
        assert_eq!(head.len(), EHDR_SIZE + 2 * PHDR_SIZE);
        assert_eq!(Head::parse(head, file.len() as u64).unwrap_err(), Error::BadInterpreter);
    }

    #[test]
    fn plan_merges_protections_on_shared_pages() {
        // Text at 0x200000 (R+X) and data starting inside the same 16K page.
        let d = image(
            ET_EXEC,
            &[
                load(PF_R | PF_X, 0, 0x200000, 0x100, 0x2100),
                load(PF_R | PF_W, 0x100, 0x203000, 0x100, 0x8000),
            ],
            0x200,
        );
        let elf = Elf::parse(&d).unwrap();
        let plan = LoadPlan::new(&elf, 0x4000);
        assert_eq!(plan.start, 0x200000);
        assert_eq!(plan.len, 0xc000);
        assert_eq!(
            plan.runs,
            vec![
                PageRun { start: 0x200000, len: 0x4000, prot: PF_R | PF_W | PF_X },
                PageRun { start: 0x204000, len: 0x8000, prot: PF_R | PF_W },
            ]
        );
    }

    #[test]
    fn plan_leaves_gaps_unmapped() {
        let d = image(
            ET_EXEC,
            &[
                load(PF_R | PF_X, 0, 0x10000, 0x100, 0x100),
                load(PF_R | PF_W, 0x100, 0x30000, 0x100, 0x100),
            ],
            0x200,
        );
        let elf = Elf::parse(&d).unwrap();
        let plan = LoadPlan::new(&elf, 0x4000);
        assert_eq!(plan.len, 0x24000);
        assert_eq!(
            plan.runs,
            vec![
                PageRun { start: 0x10000, len: 0x4000, prot: PF_R | PF_X },
                PageRun { start: 0x30000, len: 0x4000, prot: PF_R | PF_W },
            ]
        );
    }

    /// Attach a section header table to an image: each entry is
    /// `(sh_flags, sh_offset, sh_addr, sh_size)`. Only the fields
    /// `exec_sections` reads are written.
    fn with_sections(mut d: Vec<u8>, shoff: usize, sections: &[(u64, u64, u64, u64)]) -> Vec<u8> {
        let end = shoff + sections.len() * SHDR_SIZE;
        if d.len() < end {
            d.resize(end, 0);
        }
        for (i, &(flags, offset, addr, size)) in sections.iter().enumerate() {
            let o = shoff + i * SHDR_SIZE;
            d[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
            d[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
            d[o + 24..o + 32].copy_from_slice(&offset.to_le_bytes());
            d[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
        }
        d[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        d[58..60].copy_from_slice(&(SHDR_SIZE as u16).to_le_bytes());
        d[60..62].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        d
    }

    /// One R-X segment holding tables (ALLOC) ahead of the code
    /// (ALLOC|EXECINSTR), with distinct file offsets and virtual addresses, as
    /// in a dynamic linker or glibc's `libc.so.6`.
    fn packed_code_image() -> Vec<u8> {
        let d = image(ET_DYN, &[load(PF_R | PF_X, 0, 0x10000, 0x400, 0x400)], 0x800);
        with_sections(
            d,
            0x400,
            &[
                (0, 0, 0, 0),                                       // null section
                (SHF_ALLOC, 0x0, 0x10000, 0x200),                   // data (e.g. .dynstr)
                (SHF_ALLOC | SHF_EXECINSTR, 0x200, 0x10200, 0x100), // .text
                (SHF_EXECINSTR, 0x300, 0, 0x40),                    // non-ALLOC code (e.g. debug)
            ],
        )
    }

    /// With section headers, only the allocated `SHF_EXECINSTR` sections are
    /// translated (by virtual address), so data sharing an executable segment
    /// with the code — as in musl's `ld-musl` — is left untouched.
    #[test]
    fn exec_ranges_restricts_to_executable_sections() {
        let d = packed_code_image();
        let elf = Elf::parse(&d).unwrap();
        assert_eq!(elf.exec_ranges(), vec![(0x10200, 0x100)]);
    }

    /// For a mapping made from the file, the same sections are reported by
    /// file offset instead of virtual address.
    #[test]
    fn exec_file_ranges_reports_file_offsets() {
        let d = packed_code_image();
        let elf = Elf::parse(&d).unwrap();
        assert_eq!(elf.exec_file_ranges(), vec![(0x200, 0x100)]);
    }

    /// With no section headers (fully stripped), the whole executable load
    /// segments are translated, by address and by file offset.
    #[test]
    fn exec_ranges_falls_back_without_sections() {
        let d = image(
            ET_DYN,
            &[
                load(PF_R | PF_X, 0, 0, 0x200, 0x200),
                load(PF_R | PF_W, 0x200, 0x4000, 0x100, 0x100),
            ],
            0x400,
        );
        let elf = Elf::parse(&d).unwrap();
        assert_eq!(elf.exec_ranges(), vec![(0, 0x200)]);
        assert_eq!(elf.exec_file_ranges(), vec![(0, 0x200)]);
    }
}
