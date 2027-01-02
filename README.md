# Security Guard
It is a multi project repo beginning with the binary/firmware parsing.
Additional details -- coming soon...

## ACE (Artifact, Cryptographic Evidence Engine) 
Ace is a Rust project for identifying binary and firmware container formats. 
The current implementation detects formats from their leading magic bytes; 
it does not yet parse complete container structures or perform a full CBOM scan.

- [Binary and firmware container internal reference](https://bvbasavaraju.github.io/security_guard/)
- [Elf Binary format intreactive explorer](https://htmlpreview.github.io/?https://github.com/bvbasavaraju/security_guard/blob/main/ace/doc/ELF_Binary_Format_Explorer-Packet_Anatomy.html)

### Supported format signatures

ACE currently recognizes:

- ELF
- PE candidates beginning with `MZ`
- Thin and universal Mach-O
- Unix `ar` archives

Input without a recognized signature is reported as `Unknown`.

### Build, test, and run

Install the stable Rust toolchain, then run these commands from the repository
root:

```sh
cd ace
cargo build
cargo test
cargo run -- /path/to/file
```

The CLI accepts one file path and prints the detected kind. For example:

### Automation

GitHub Actions builds and tests ACE for pull requests targeting `main` and
pushes to `main`. When changes are pushed to `main`, another workflow builds
the AsciiDoc reference and deploys it to GitHub Pages.
