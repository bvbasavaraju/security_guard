use std::os::unix::fs::FileExt;

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Elf,
    WindowsPe,
    ThinMachO,
    FatMachO,
    Archive,
    Unknown,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Elf => "ELF",
            Kind::WindowsPe => "Windows PE",
            Kind::ThinMachO => "Thin Mach-O",
            Kind::FatMachO => "Fat Mach-O",
            Kind::Archive => "Archive",
            Kind::Unknown => "Unknown",
        }
    }

    pub fn detect_from_path(path: &str) -> Kind {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(_) => return Kind::Unknown
        };

        let mut header = [0u8; 0x10];
        let size_read = file.read_at(&mut header, 0).unwrap_or(0);

        Kind::detect_from_bytearray(&header[..size_read])
    }

    pub fn detect_from_bytearray(input: &[u8]) -> Kind {
        match input {
            data if data.starts_with(&[0x7f, b'E', b'L', b'F']) => Kind::Elf, 
            data if data.starts_with(b"MZ") => Kind::WindowsPe,
            data if data.starts_with(b"!<arch>\n") => Kind::Archive,
            data if data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || data.starts_with(&[0xca, 0xfe, 0xba, 0xbf]) => Kind::FatMachO,
            data if data.starts_with(&[0xfe, 0xed, 0xfa, 0xce]) || data.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) || data.starts_with(&[0xfe, 0xed, 0xfa, 0xcf]) || data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) => Kind::ThinMachO,
            _ => Kind::Unknown,
        }
    }
}



