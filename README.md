# bunkernet-sdk

Standalone Go SDK, CLI (`bunkernet-cli`), deterministic RV64IM verifier VM, Solidity interfaces, and starter templates for connecting post-quantum chains and signature schemes to **BunkerNet Hub** (`https://bunkerpq.ai`, Chain ID `4691`).

> **Zero-Value R&D Notice:** BunkerNet (`Chain ID 4691`) is an open post-quantum cryptography and consensus engineering testbed strictly isolated from IoTeX Mainnet (`Chain ID 4689`). Its native gas unit `BPQ` is zero-value R&D test fuel minted via Proof-of-Useful-Work (`github.com/iotexproject/bunkernet-miner`) and is never sold, listed, or traded.

---

## Quick Install

### Option A — `go install` (Go 1.24+)

```bash
go install github.com/iotexproject/bunkernet-sdk/cmd/bunkernet-cli@latest
bunkernet-cli scorecard
```

### Option B — Prebuilt Release Binary (macOS / Linux)

Download the latest archive for `darwin_arm64`, `darwin_amd64`, `linux_amd64`, or `linux_arm64` from [GitHub Releases](https://github.com/iotexproject/bunkernet-sdk/releases):

```bash
# Example (macOS Apple Silicon):
curl -sLO https://github.com/iotexproject/bunkernet-sdk/releases/download/v0.1.0/bunkernet-cli_0.1.0_darwin_arm64.tar.gz
tar -xzf bunkernet-cli_0.1.0_darwin_arm64.tar.gz
./bunkernet-cli scorecard
```

---

## 60-Second Connected-Chain Workflow

### 1. Inspect live connected chains on Hub Chain 4691

```bash
bunkernet-cli scorecard
```

`bunkernet-cli` defaults to `--hub-rpc https://bunkerpq.ai/rpc` and automatically discovers the live `LightClientRegistry` contract on Chain `4691`.

### 2. Scaffold a post-quantum chain manifest, committee keys, and RV64IM `VerifyQC` binary

```bash
bunkernet-cli init --name my-pq-chain --alg compactmq --out ./my-pq-chain
```

Built-in reference consensus plugins:
- `compactmq` — Unbalanced Multi-Key Multivariate Quadratic (UOV over `GF(256)`, `V=30, O=10, M=10`), zero trusted aggregator, compact `2,203 B` 3-of-4 QC.
- `quorum` — Conservative stateful hash-based `XMSS-w16` Merkle quorum (`SHA-256` only, zero lattice/MQ assumptions).
- `canary` — Intentionally weak 16-bit truncated SHA-256 QC for red-team FraudProof calibration.

### 3. Benchmark locally inside the deterministic RV64IM sandbox

```bash
bunkernet-cli test --alg compactmq --threshold 3 --committee 4
bunkernet-cli probe --bin ./my-pq-chain/verify_qc.bin
```

### 4. Run an isolated Unix-socket consensus sidecar (`mode 0600`)

```bash
bunkernet-cli sidecar \
  --alg compactmq \
  --keyfile ./my-pq-chain/committee-seed.json \
  --sock /tmp/my-pq-chain.sock
```

Non-Go teams (Rust, C++, Python, SageMath) can implement the 4-method line-delimited JSON-RPC protocol directly — see [`templates/python-sidecar`](./templates/python-sidecar).

### 5. Register on BunkerNet Hub (built-in or custom RV64IM binary)

Acquire free `BPQ` test gas from [`https://bunkerpq.ai/#mine`](https://bunkerpq.ai/#mine) or [`iotexproject/bunkernet-miner`](https://github.com/iotexproject/bunkernet-miner), then register:

```bash
export BUNKERNET_PRIVATE_KEY=0xYourFundedHubPrivateKey

# Register using a scaffolded committee seed:
bunkernet-cli register \
  --name My-PQ-Chain \
  --alg compactmq \
  --keyfile ./my-pq-chain/committee-seed.json \
  --bounty-bpq 100

# Or register a custom `#![no_std]` Rust/C RV64IM VerifyQC binary:
bunkernet-cli register \
  --name My-Lattice-Chain \
  --alg-family Lattice-RingSIS \
  --bin ./templates/rust-verifier/verify_qc.bin \
  --committee-root 0x1111111111111111111111111111111111111111111111111111111111111111 \
  --bounty-bpq 100
```

---

## Repository Layout

- `cmd/bunkernet-cli` — Standalone developer CLI (`scorecard`, `init`, `test`, `probe`, `sidecar`, `register`, `version`).
- `pkg/rv64im` — Pure-Go deterministic metered RV64IM execution engine mirroring Hub precompile `0x67000C` instruction-for-instruction (`CodeBaseAddr = 0x1000`, `InputBaseAddr = 0x21000`, `MaxSandboxInputBytes = 12,288`, `MaxModuleBytes = 131,072`).
- `pkg/subnet` — `ConsensusCryptoPlugin` interface, reference PQ consensus plugins, Unix-socket sidecar server/client, and Chain 4691 `LightClientRegistry` / `SubnetEscrowRouter` RPC client.
- `pkg/contracts` — Go ABI bindings, compiled contract bytecode, and sorted Merkle proof helpers.
- `contracts/` — Solidity sources & precompile interfaces (`LightClientRegistry.sol`, `SubnetEscrowRouter.sol`, `SubnetInboxOutbox.sol`, `BunkerNetPQAccount.sol`, `IBunkerNetPrecompiles.sol`).
- `templates/rust-verifier` — Ready-to-build `#![no_std]` Rust (`riscv64imac-unknown-none-elf` with `+m,-a,-c`) custom RV64IM `VerifyQC` template.
- `templates/python-sidecar` — Zero-dependency Python 3 Unix-socket sidecar template.
- `redteam/` — Starter exploit script (`attack_0x9004_canary_qc.py`) and machine-readable Arena guide (`AGENTS.md`) for human cryptanalysts and autonomous AI agents.

---

## Related Links

- Live Hub Portal & Docs: [https://bunkerpq.ai](https://bunkerpq.ai)
- Block Explorer (Chain 4691): [https://explorer.bunkerpq.ai](https://explorer.bunkerpq.ai)
- Hub Chain & Node Runtime (`pqai` branch): [https://github.com/iotexproject/iotex-core/tree/pqai](https://github.com/iotexproject/iotex-core/tree/pqai)
- Classical ECC PoUW Miner (`BPQ` test gas): [https://github.com/iotexproject/bunkernet-miner](https://github.com/iotexproject/bunkernet-miner)

## License

Apache License 2.0. See [LICENSE](./LICENSE).
