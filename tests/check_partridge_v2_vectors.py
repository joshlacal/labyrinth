#!/usr/bin/env python3
"""Independently verify vectors/partridge_v2_channel_eras.json using only Python stdlib.

Implements RFC 8949 / IPLD DAG-CBOR canonical encoding, RFC 5869 HKDF-SHA256,
and SHA-256 independently of Rust to guarantee cross-language parity for
Swift, Kotlin, TypeScript/WASM, and Rust consumers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

VECTORS_PATH = Path(__file__).resolve().parent.parent / "vectors" / "partridge_v2_channel_eras.json"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = bytes(hashlib.sha256().digest_size)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    blocks = []
    prev = b""
    n = (length + 31) // 32
    for counter in range(1, n + 1):
        prev = hmac.new(prk, prev + info + bytes((counter,)), hashlib.sha256).digest()
        blocks.append(prev)
    return b"".join(blocks)[:length]


def cbor_uint(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes((prefix | value,))
    if value < 256:
        return bytes((prefix | 24, value))
    if value < 65536:
        return bytes((prefix | 25,)) + struct.pack(">H", value)
    if value < (1 << 32):
        return bytes((prefix | 26,)) + struct.pack(">I", value)
    return bytes((prefix | 27,)) + struct.pack(">Q", value)


def dag_cbor_encode(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj < 0:
            raise ValueError("negative ints unused in Partridge v2 vectors")
        return cbor_uint(0, obj)
    if isinstance(obj, bytes):
        return cbor_uint(2, len(obj)) + obj
    if isinstance(obj, str):
        encoded = obj.encode("utf-8")
        return cbor_uint(3, len(encoded)) + encoded
    if isinstance(obj, list):
        return cbor_uint(4, len(obj)) + b"".join(dag_cbor_encode(item) for item in obj)
    if isinstance(obj, dict):
        # RFC 8949 / IPLD DAG-CBOR §4.2.1: sort by encoded key bytes
        # (equivalently UTF-8 byte length first, then lexicographical UTF-8).
        items = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError("DAG-CBOR map keys must be strings")
            k_bytes = dag_cbor_encode(k)
            items.append((k_bytes, dag_cbor_encode(v)))
        items.sort(key=lambda pair: pair[0])
        return cbor_uint(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(f"unsupported CBOR type: {type(obj)!r}")


def assert_eq(name: str, actual, expected, mismatches: list[str]) -> None:
    if actual != expected:
        mismatches.append(f"{name}: expected {expected!r}, got {actual!r}")


def main() -> int:
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    mismatches: list[str] = []

    cid = doc["inputs"]["conversationId"]
    cid_bytes16 = bytes.fromhex(cid.replace("-", ""))
    assert_eq("inputs.conversationIdBytes16Hex", cid_bytes16.hex(), doc["inputs"]["conversationIdBytes16Hex"], mismatches)

    gen = doc["inputs"]["generation"]
    sender_did = doc["inputs"]["senderDid"]
    era0 = doc["inputs"]["era0"]
    era1 = doc["inputs"]["era1"]

    # 1. Era exporter contexts
    era0_ctx = dag_cbor_encode({
        "conversationId": cid_bytes16,
        "generation": gen,
        "eraId": era0["eraId"],
        "openingEpoch": era0["openingEpoch"],
    })
    assert_eq("era0.exporterContextCborHex", era0_ctx.hex(), doc["era0"]["exporterContextCborHex"], mismatches)

    era1_ctx = dag_cbor_encode({
        "conversationId": cid_bytes16,
        "generation": gen,
        "eraId": era1["eraId"],
        "openingEpoch": era1["openingEpoch"],
    })
    assert_eq("era1.exporterContextCborHex", era1_ctx.hex(), doc["era1"]["exporterContextCborHex"], mismatches)

    # 2. eraReadSecret & one-way chainKey(0..=3)
    era0_root = bytes.fromhex(doc["era0"]["eraRootHex"])
    era1_root = bytes.fromhex(doc["era1"]["eraRootHex"])

    era0_rs = hkdf_sha256(era0_root, b"", b"blue.catbird.partridge.era-read.v2\x00", 32)
    assert_eq("era0.eraReadSecretHex", era0_rs.hex(), doc["era0"]["eraReadSecretHex"], mismatches)

    ck = [hkdf_sha256(era0_root, b"", b"blue.catbird.partridge.era-chain.v2\x00", 32)]
    for _ in range(3):
        ck.append(hashlib.sha256(b"blue.catbird.partridge.era-chain-step.v2\x00" + ck[-1]).digest())
    assert_eq("era0.chainKeysHex", [c.hex() for c in ck], doc["era0"]["chainKeysHex"], mismatches)

    # 3. Mode B epochArchiveKey, senderBatchKey, mekId
    mode_b_epoch = doc["modeB"]["epoch"]
    mode_b_key = hkdf_sha256(ck[doc["modeB"]["chainStep"]], b"", b"blue.catbird.partridge.era-msg.v2\x00", 32)
    assert_eq("modeB.epochArchiveKeyHex", mode_b_key.hex(), doc["modeB"]["epochArchiveKeyHex"], mismatches)

    mode_b_batch_key = hkdf_sha256(
        mode_b_key,
        b"",
        b"blue.catbird.partridge.sender-batch.v2\x00" + sender_did.encode("utf-8"),
        32,
    )
    assert_eq("modeB.senderBatchKeyHex", mode_b_batch_key.hex(), doc["modeB"]["senderBatchKeyHex"], mismatches)

    mode_b_epoch_ctx = dag_cbor_encode({
        "conversationId": cid_bytes16,
        "generation": gen,
        "epoch": mode_b_epoch,
    })
    mode_b_mek_id = hkdf_sha256(
        mode_b_key,
        b"",
        b"blue.catbird.partridge.epoch-mek-id.v2\x00" + mode_b_epoch_ctx,
        12,
    )
    assert_eq("modeB.mekIdHex", mode_b_mek_id.hex(), doc["modeB"]["mekIdHex"], mismatches)

    # 4. Mode A exporter context, senderBatchKey, mekId
    mode_a_epoch = doc["modeA"]["epoch"]
    mode_a_ctx = dag_cbor_encode({
        "conversationId": cid_bytes16,
        "generation": gen,
        "epoch": mode_a_epoch,
    })
    assert_eq("modeA.exporterContextCborHex", mode_a_ctx.hex(), doc["modeA"]["exporterContextCborHex"], mismatches)

    mode_a_key = bytes.fromhex(doc["modeA"]["epochArchiveKeyHex"])
    mode_a_batch_key = hkdf_sha256(
        mode_a_key,
        b"",
        b"blue.catbird.partridge.sender-batch.v2\x00" + sender_did.encode("utf-8"),
        32,
    )
    assert_eq("modeA.senderBatchKeyHex", mode_a_batch_key.hex(), doc["modeA"]["senderBatchKeyHex"], mismatches)

    mode_a_mek_id = hkdf_sha256(
        mode_a_key,
        b"",
        b"blue.catbird.partridge.epoch-mek-id.v2\x00" + mode_a_ctx,
        12,
    )
    assert_eq("modeA.mekIdHex", mode_a_mek_id.hex(), doc["modeA"]["mekIdHex"], mismatches)

    # 5. Per-era shard capability Ed25519 seed & Space URI
    expected_uri = f"at:space/{sender_did}/blue.catbird.partridge.conversation/{cid}-{gen}-{era0['eraId']}"
    assert_eq("shardCapability.spaceUri", expected_uri, doc["shardCapability"]["spaceUri"], mismatches)
    cap_info = f"era-read-cap|conv={cid}|gen={gen}|era={era0['eraId']}".encode("utf-8")
    cap_seed = hkdf_sha256(era0_rs, b"blue.catbird.partridge.era-read-cap.v2", cap_info, 32)
    assert_eq("shardCapability.ed25519SeedHex", cap_seed.hex(), doc["shardCapability"]["ed25519SeedHex"], mismatches)

    # 6. Deterministic eraLink key & AAD CBOR
    link_key = hkdf_sha256(era1_root, b"", b"blue.catbird.partridge.era-link.v2\x00", 32)
    assert_eq("eraLink.eraLinkKeyHex", link_key.hex(), doc["eraLink"]["eraLinkKeyHex"], mismatches)
    link_aad = dag_cbor_encode({
        "conversationId": cid_bytes16,
        "generation": gen,
        "eraId": era1["eraId"],
    })
    assert_eq("eraLink.aadCborHex", link_aad.hex(), doc["eraLink"]["aadCborHex"], mismatches)

    # 7. 0xFF01 JSON & 0xFF03 canonical DAG-CBOR
    ff01 = doc["extensions"]["ff01SharedJoinEpoch2"]
    assert_eq(
        "extensions.ff01.eraReadSecret",
        base64.b64encode(era0_rs).decode("ascii").rstrip("="),
        ff01["eraReadSecret"]["$bytes"],
        mismatches,
    )
    assert_eq(
        "extensions.ff01.chainKeyAtJoinEpoch",
        base64.b64encode(ck[2]).decode("ascii").rstrip("="),
        ff01["chainKeyAtJoinEpoch"]["$bytes"],
        mismatches,
    )
    ff03_cbor = dag_cbor_encode({
        "v": 1,
        "eras": [
            {
                "generation": gen,
                "eraId": era1["eraId"],
                "openingEpoch": era1["openingEpoch"],
                "eraRoot": era1_root,
                "lastActivityMs": era1["lastActivityMs"],
            },
            {
                "generation": gen,
                "eraId": era0["eraId"],
                "openingEpoch": era0["openingEpoch"],
                "eraRoot": era0_root,
                "lastActivityMs": era0["lastActivityMs"],
            },
        ],
    })
    assert_eq("extensions.ff03CborHex", ff03_cbor.hex(), doc["extensions"]["ff03CborHex"], mismatches)

    # 8. Deterministic k=2 recent-sender witness sampling
    ws = doc["witnessSelection"]
    seq_be = struct.pack(">Q", ws["seq"])
    scored = []
    seen = set()
    for d in ws["lookbackSenders"]:
        if d == ws["messageSenderDid"] or d in seen:
            continue
        seen.add(d)
        digest = hashlib.sha256(cid.encode("utf-8") + seq_be + d.encode("utf-8")).digest()
        scored.append((digest, d))
    scored.sort(key=lambda pair: (pair[0], pair[1]))
    assert_eq("witnessSelection.selectedWitnesses", [d for _, d in scored[:2]], ws["selectedWitnesses"], mismatches)
    score_map = {d: h.hex() for h, d in scored}
    for row in ws["candidateScores"]:
        assert_eq(f"witnessSelection.score[{row['did']}]", score_map[row["did"]], row["sha256Hex"], mismatches)

    if mismatches:
        print("Partridge v2 golden vector mismatch:", file=sys.stderr)
        for m in mismatches:
            print(f"  {m}", file=sys.stderr)
        return 1
    print("vectors/partridge_v2_channel_eras.json: ALL independent Python stdlib checks MATCH")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
