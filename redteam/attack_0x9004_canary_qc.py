#!/usr/bin/env python3
"""
BunkerNet Hub (Chain 4691) — Rung 0 Consensus FraudProof Starter Script (Target 0x9004)
Zero external dependencies (Python 3 standard library only).

Target 0x9004 (Canary-Trunc16-RedTeam) runs an intentionally weak RV64IM VerifyQC binary
that checks only the top 16 bits of SHA-256:
  SHA256("Canary-Weak-QC-v1" || voteDigest || nonce)[0:2] == committeeRoot[0:2]
where:
  voteDigest = SHA256("BunkerNet-QC-v1" || frame[0:124])

Grinding two conflicting valid QCs at the same height takes ~65,536 hashes each
(<0.3s in pure Python on a single laptop core) without knowing any validator key.

Usage:
  python3 attack_0x9004_canary_qc.py
"""

import argparse
import hashlib
import json
import os
import secrets
import struct
import sys
import time
import urllib.request

DEFAULT_BASE_URL = os.environ.get("BUNKERNET_API_URL", "https://bunkerpq.ai").rstrip("/")
SUBNET_ID = 0x9004
ROUND = 0
BITMAP = 0x7  # 3-of-4 quorum (0b0111)
OUTBOX_ROOT = bytes(32)


def fetch_bundle(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "bunkernet-sdk-redteam/0.1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def encode_frame_prefix(
    committee_root: bytes,
    subnet_id: int,
    height: int,
    round_num: int,
    block_hash: bytes,
    outbox_root: bytes,
    bitmap: int,
) -> bytes:
    return (
        committee_root
        + struct.pack(">IQQ", subnet_id, height, round_num)
        + block_hash
        + outbox_root
        + struct.pack(">Q", bitmap)
    )


def vote_digest(frame124: bytes) -> bytes:
    return hashlib.sha256(b"BunkerNet-QC-v1" + frame124).digest()


def grind_canary_qc(committee_root: bytes, height: int, block_hash: bytes):
    frame124 = encode_frame_prefix(
        committee_root, SUBNET_ID, height, ROUND, block_hash, OUTBOX_ROOT, BITMAP
    )
    vd = vote_digest(frame124)
    want0, want1 = committee_root[0], committee_root[1]
    base_hasher = hashlib.sha256(b"Canary-Weak-QC-v1" + vd)
    prefix24 = bytes(24)
    pack_u64 = struct.Struct(">Q").pack

    t0 = time.perf_counter()
    ctr = 0
    while True:
        nonce = prefix24 + pack_u64(ctr)
        h = base_hasher.copy()
        h.update(nonce)
        tag = h.digest()
        if tag[0] == want0 and tag[1] == want1:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return nonce, tag, ctr + 1, dt_ms
        ctr += 1


def main() -> int:
    parser = argparse.ArgumentParser(description="BunkerNet 0x9004 Rung 0 FraudProof Generator")
    parser.add_argument(
        "--bundle-url",
        default=f"{DEFAULT_BASE_URL}/api/targets/0x9004/bundle.json",
        help="Target bundle.json URL",
    )
    parser.add_argument("--height", type=int, default=0, help="Override conflict height (> 0)")
    args = parser.parse_args()

    print(f"[*] Fetching live target bundle: {args.bundle_url}")
    bundle = fetch_bundle(args.bundle_url)
    committee_root_hex = bundle["committeeRoot"]
    registry_addr = bundle["contractAddress"]
    rpc_url = bundle.get("rpcUrl", f"{DEFAULT_BASE_URL}/rpc")
    status = bundle.get("status", "Active")
    bounty_bpq = bundle.get("bountyBpq", 50)
    trophy = bundle.get("trophyToken", "BPQ-3")

    sample = bundle.get("sampleData", {})
    height = args.height if args.height > 0 else max(2, int(sample.get("suggestedConflictHeight", 2)))
    committee_root = bytes.fromhex(committee_root_hex.removeprefix("0x"))

    print(f"[*] Target: 0x9004 ({bundle.get('name')}) | Status: {status} | Bounty: {bounty_bpq} BPQ | Trophy: {trophy}")
    print(f"[*] LightClientRegistry: {registry_addr}")
    print(f"[*] CommitteeRoot:       {committee_root_hex} (16-bit prefix: 0x{committee_root[:2].hex()})")
    print(f"[*] Conflict Height:     {height}")

    run_salt = secrets.token_bytes(16)
    block_hash_a = hashlib.sha256(b"bunkernet-0x9004-fork-A:" + run_salt).digest()
    block_hash_b = hashlib.sha256(b"bunkernet-0x9004-fork-B:" + run_salt).digest()

    qc_a, tag_a, iters_a, ms_a = grind_canary_qc(committee_root, height, block_hash_a)
    print(f"[+] Forged QC A in {iters_a:,} hashes ({ms_a:.1f} ms) | tag[0:2]=0x{tag_a[:2].hex()}")

    qc_b, tag_b, iters_b, ms_b = grind_canary_qc(committee_root, height, block_hash_b)
    print(f"[+] Forged QC B in {iters_b:,} hashes ({ms_b:.1f} ms) | tag[0:2]=0x{tag_b[:2].hex()}")

    bh_a_hex = "0x" + block_hash_a.hex()
    bh_b_hex = "0x" + block_hash_b.hex()
    qc_a_hex = "0x" + qc_a.hex()
    qc_b_hex = "0x" + qc_b.hex()
    zero_32 = "0x" + ("00" * 32)
    commit_salt = "0x" + secrets.token_bytes(32).hex()

    print("\n--- Front-Run-Proof Commit / Reveal Commands (Foundry `cast`) ---")
    print('export PROVER_ADDR=$(cast wallet address --private-key "$PRIVATE_KEY")')
    print(
        f'export COMMIT_HASH=$(cast call {registry_addr} '
        '"fraudProofCommitHash(uint32,address,uint64,uint64,bytes32,bytes32,uint64,bytes32,uint64,bytes32,bytes32,uint64,bytes32,bytes32)(bytes32)" '
        f'0x9004 "$PROVER_ADDR" {height} 0 {bh_a_hex} {zero_32} 7 "$(cast keccak {qc_a_hex})" '
        f'0 {bh_b_hex} {zero_32} 7 "$(cast keccak {qc_b_hex})" {commit_salt} '
        f'--rpc-url {rpc_url})'
    )
    print(
        f'cast send {registry_addr} "commitFraudProof(uint32,bytes32)" 0x9004 "$COMMIT_HASH" '
        f'--rpc-url {rpc_url} --private-key "$PRIVATE_KEY"'
    )
    print("sleep 6  # wait >= 2 Hub blocks (~5s)")
    print(
        f'cast send {registry_addr} '
        '"revealFraudProof(uint32,uint64,uint64,bytes32,bytes32,uint64,bytes,uint64,bytes32,bytes32,uint64,bytes,bytes32)" '
        f'0x9004 {height} 0 {bh_a_hex} {zero_32} 7 {qc_a_hex} '
        f'0 {bh_b_hex} {zero_32} 7 {qc_b_hex} {commit_salt} '
        f'--rpc-url {rpc_url} --private-key "$PRIVATE_KEY"'
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
