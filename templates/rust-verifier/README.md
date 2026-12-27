# Pure-RV64IM Rust Verifier Template

Compile any `#![no_std]` post-quantum quorum certificate (`VerifyQC`) or account signature verifier into a deterministic RV64IM flat binary accepted by BunkerNet Hub precompile `0x67000C`.

## Prerequisites

```bash
rustup toolchain install nightly
rustup component add rust-src llvm-tools-preview --toolchain nightly
```

## Build & Benchmark Locally

```bash
make
bunkernet-cli probe --bin ./verify_qc.bin
```

## Register on BunkerNet Hub (Chain ID 4691)

```bash
export BUNKERNET_PRIVATE_KEY=0xYourFundedHubPrivateKey
bunkernet-cli register \
  --name My-Custom-PQ-Chain \
  --alg-family Custom-Lattice-PQ \
  --bin ./verify_qc.bin \
  --committee-root 0x1111111111111111111111111111111111111111111111111111111111111111 \
  --bounty-bpq 100
```
