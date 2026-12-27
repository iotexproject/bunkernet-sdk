#!/usr/bin/env python3
"""
Minimal Zero-Dependency Python 3 Unix-Socket Consensus Sidecar for BunkerNet.

Demonstrates how non-Go cryptography teams (Python, C++, Rust, SageMath) expose
a custom post-quantum consensus signature scheme to a BunkerNet RollDPoS node
over a mode-0600 line-delimited JSON-RPC Unix domain socket.

Usage:
  python3 sidecar.py --sock /tmp/custom-pq.sock --verify-bin ../rust-verifier/verify_qc.bin
"""

import argparse
import base64
import hashlib
import json
import os
import socket
import struct


def encode_qc_frame_prefix(hdr: dict) -> bytes:
    committee_root = bytes.fromhex(hdr["committeeRoot"].removeprefix("0x"))
    block_hash = bytes.fromhex(hdr["blockHash"].removeprefix("0x"))
    outbox_root = bytes.fromhex(hdr["outboxRoot"].removeprefix("0x"))
    return (
        committee_root
        + struct.pack(">IQQ", int(hdr["subnetId"]), int(hdr["height"]), int(hdr["round"]))
        + block_hash
        + outbox_root
        + struct.pack(">Q", int(hdr["bitmap"]))
    )


def vote_digest(hdr: dict) -> bytes:
    return hashlib.sha256(b"BunkerNet-QC-v1" + encode_qc_frame_prefix(hdr)).digest()


def serve(sock_path: str, name: str, alg_family: str, verify_bin: bytes) -> None:
    if os.path.exists(sock_path):
        st = os.lstat(sock_path)
        if not os.path.stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"refusing to unlink non-socket path: {sock_path}")
        os.unlink(sock_path)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)
    srv.listen(16)
    print(f"Python PQ sidecar listening on unix://{sock_path} (mode 0600)")

    while True:
        conn, _ = srv.accept()
        with conn, conn.makefile("rwb") as f:
            for raw_line in f:
                req = json.loads(raw_line.decode("utf-8"))
                rid = req.get("id", 0)
                method = req.get("method", "")
                params = req.get("params") or {}
                try:
                    if method == "bunkernet_info":
                        res = {
                            "name": name,
                            "algFamily": alg_family,
                            "thresholdNum": 3,
                            "thresholdDen": 4,
                            "targetBlockMs": 1000,
                            "maxVerifyGas": 15000000,
                            "verifyQCBin": base64.b64encode(verify_bin).decode("ascii"),
                        }
                    elif method == "bunkernet_signVote":
                        vd = vote_digest(params["header"])
                        sig = hashlib.sha256(f"val-{params['valIdx']}:".encode() + vd).digest()
                        res = base64.b64encode(sig).decode("ascii")
                    elif method == "bunkernet_aggregateQC":
                        votes = params.get("votes") or {}
                        joined = b"".join(base64.b64decode(v) for _, v in sorted(votes.items(), key=lambda kv: int(kv[0])))
                        res = base64.b64encode(joined).decode("ascii")
                    elif method == "bunkernet_verifyQC":
                        qc = base64.b64decode(params.get("qcBytes", ""))
                        res = {"valid": len(qc) > 0, "gasUsed": 150000}
                    else:
                        raise ValueError(f"unknown method: {method}")
                    resp = {"id": rid, "result": res}
                except Exception as exc:
                    resp = {"id": rid, "error": str(exc)}
                f.write((json.dumps(resp) + "\n").encode("utf-8"))
                f.flush()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", default="/tmp/bunkernet-py-sidecar.sock")
    ap.add_argument("--name", default="Python-Custom-PQ")
    ap.add_argument("--alg-family", default="Custom-PQ-Sidecar")
    ap.add_argument("--verify-bin", default="", help="Optional path to compiled verify_qc.bin")
    args = ap.parse_args()

    bin_bytes = b"\x13\x05\x10\x00\x93\x08\x00\x00\x73\x00\x00\x00"  # li a0,1; li a7,0; ecall
    if args.verify_bin:
        with open(args.verify_bin, "rb") as fp:
            bin_bytes = fp.read()
    serve(args.sock, args.name, args.alg_family, bin_bytes)
