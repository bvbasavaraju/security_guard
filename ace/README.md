ace - Artifact, Cryptographic Evidence Engine

## Rust project

Build and test ACE:

```sh
cargo build
cargo test
```

Identify a binary or firmware container:

```sh
cargo run -- path/to/file
```

Supported leading formats include ELF, PE, thin Mach-O, universal Mach-O,
and `ar` archives. Unrecognized input is reported as unknown.
