pub mod container;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_container_magics() {
        let cases = [
            (&[0x7f, b'E', b'L', b'F'][..], container::Kind::Elf),
            (&b"\x7FELF"[..], container::Kind::Elf),
            (&b"MZ"[..], container::Kind::WindowsPe),
            (&b"!<arch>\n"[..], container::Kind::Archive),
            (&[0xca, 0xfe, 0xba, 0xbf][..], container::Kind::FatMachO),
            (&[0xca, 0xfe, 0xba, 0xbe][..], container::Kind::FatMachO),
            (&[0xfe, 0xed, 0xfa, 0xce][..], container::Kind::ThinMachO),
            (&[0xfe, 0xed, 0xfa, 0xcf][..], container::Kind::ThinMachO),
            (&[0xce, 0xfa, 0xed, 0xfe][..], container::Kind::ThinMachO),
            (&[0xcf, 0xfa, 0xed, 0xfe][..], container::Kind::ThinMachO)
        ];

        for (bytes, expected) in cases {
            let detected = container::Kind::detect_from_bytearray(bytes);
            println!("{:?}", detected);
            assert_eq!(detected, expected);
        }
    }

    #[test]
    fn returns_unknown_for_unrecognized_bytes() {
        let detected = container::Kind::detect_from_bytearray(b"firmware");
        println!("{:?}", detected);
        assert_eq!(detected, container::Kind::Unknown);
    }
}
