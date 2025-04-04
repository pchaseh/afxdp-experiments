# afxdp-experiments

## Prerequisites

1. Install bpf-linker: `cargo install bpf-linker`

## Build eBPF and userspace

```bash
cargo build
```

To perform a release build you can use the `--release` flag.
You may also change the target architecture with the `--target` flag.

## Run

```bash
RUST_LOG=info cargo xtask run --binary rxdrop-01-simple --
```
