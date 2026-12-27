# Python Unix-Socket Sidecar Template

BunkerNet isolates experimental third-party cryptography out-of-process over a `0600` Unix domain socket using four line-delimited JSON-RPC methods:

- `bunkernet_info` — returns chain metadata and the compiled RV64IM `verifyQCBin` (base64).
- `bunkernet_signVote` — signs a canonical `CheckpointHeader` for validator `valIdx`.
- `bunkernet_aggregateQC` — aggregates validator votes into `qcBytes`.
- `bunkernet_verifyQC` — verifies `qcBytes` locally before checkpoint submission.

Run the reference sidecar:

```bash
python3 sidecar.py --sock /tmp/bunkernet-py.sock
```
