#!/usr/bin/env python3
"""
Extract merkle_root and leaf_count for a zkSync OS batch's state commitment.

This script finds the preimage of the state_commitment by:
1. Getting the state_commitment and other known fields from L1
2. Brute-force searching the batch WAL for (merkle_root, leaf_count) pairs
   that produce the correct Blake2s hash

Usage:
    python3 extract_preimage.py <state_commitment_hex> <block_number> <block_hashes_blake_hex> <timestamp>
"""

import sys
import hashlib
import struct
import subprocess
import json


def blake2s(data: bytes) -> bytes:
    h = hashlib.blake2s(data, digest_size=32)
    return h.digest()


def compute_state_commitment(merkle_root: bytes, leaf_count: int, block_number: int,
                              block_hashes_blake: bytes, timestamp: int) -> bytes:
    data = (
        merkle_root +
        struct.pack('>Q', leaf_count) +
        struct.pack('>Q', block_number) +
        block_hashes_blake +
        struct.pack('>Q', timestamp)
    )
    return blake2s(data)


def rpc_call(url, method, params):
    import urllib.request
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    resp = json.loads(urllib.request.urlopen(req).read())
    if "error" in resp:
        raise Exception(f"RPC error: {resp['error']}")
    return resp["result"]


def main():
    if len(sys.argv) < 5:
        # Automated mode: compute everything from batch number
        if len(sys.argv) == 4:
            batch_number = int(sys.argv[1])
            l1_rpc = sys.argv[2]
            diamond = sys.argv[3]
            automated_extract(batch_number, l1_rpc, diamond)
            return
        print("Usage: python3 extract_preimage.py <batch_number> <l1_rpc> <diamond_proxy>")
        print("   or: python3 extract_preimage.py <state_commitment> <block_number> <block_hashes_blake> <timestamp>")
        sys.exit(1)

    state_commitment = bytes.fromhex(sys.argv[1].replace("0x", ""))
    block_number = int(sys.argv[2])
    block_hashes_blake = bytes.fromhex(sys.argv[3].replace("0x", ""))
    timestamp = int(sys.argv[4])

    print(f"Searching for preimage...")
    print(f"  state_commitment: 0x{state_commitment.hex()}")
    print(f"  block_number: {block_number}")
    print(f"  block_hashes_blake: 0x{block_hashes_blake.hex()}")
    print(f"  timestamp: {timestamp}")

    # Try to read the batch WAL from the Docker container
    try:
        result = subprocess.run(
            ["docker", "exec", "zksync-prividium-zksyncos-1", "cat", "/app/db/node1/batch/000004.log"],
            capture_output=True, timeout=10
        )
        if result.returncode == 0:
            wal_data = result.stdout
            print(f"\n  Batch WAL size: {len(wal_data)} bytes")
            search_wal_for_preimage(wal_data, state_commitment, block_number, block_hashes_blake, timestamp)
            return
    except Exception as e:
        print(f"  Could not read batch WAL: {e}")

    # Fallback: try tree WAL
    try:
        result = subprocess.run(
            ["docker", "exec", "zksync-prividium-zksyncos-1", "cat", "/app/db/node1/tree/000004.log"],
            capture_output=True, timeout=10
        )
        if result.returncode == 0:
            wal_data = result.stdout
            print(f"\n  Tree WAL size: {len(wal_data)} bytes")
            search_tree_wal_for_preimage(wal_data, state_commitment, block_number, block_hashes_blake, timestamp)
            return
    except Exception as e:
        print(f"  Could not read tree WAL: {e}")

    print("\nFailed to extract preimage automatically.")
    print("You need to provide --merkle-root and --leaf-count manually.")


def search_wal_for_preimage(data, state_commitment, block_number, block_hashes_blake, timestamp):
    """Search for (merkle_root, leaf_count) in the WAL that produces the state_commitment."""
    # Strategy: scan for any 32-byte sequence followed by a u64 that, combined with
    # the known fields, produces the correct Blake2s hash.
    found = False
    # Try small leaf counts first (local chains typically have <10000 leaves)
    for offset in range(0, len(data) - 40, 1):
        merkle_root = data[offset:offset + 32]
        # Try reading leaf_count as both LE and BE u64 from the next 8 bytes
        for endian in ['big', 'little']:
            leaf_count_bytes = data[offset + 32:offset + 40]
            if len(leaf_count_bytes) < 8:
                continue
            leaf_count = int.from_bytes(leaf_count_bytes, endian)
            if leaf_count > 1_000_000:  # sanity check
                continue

            computed = compute_state_commitment(merkle_root, leaf_count, block_number, block_hashes_blake, timestamp)
            if computed == state_commitment:
                print(f"\n  FOUND preimage at WAL offset {offset}!")
                print(f"  merkle_root: 0x{merkle_root.hex()}")
                print(f"  leaf_count: {leaf_count}")
                print(f"\n  Use with host:")
                print(f"  --merkle-root 0x{merkle_root.hex()} --leaf-count {leaf_count}")
                found = True
                return

    if not found:
        print("\n  Could not find preimage in batch WAL.")
        # Try the tree WAL as a fallback
        print("  Trying tree database...")


def search_tree_wal_for_preimage(data, state_commitment, block_number, block_hashes_blake, timestamp):
    """Search tree WAL for the preimage."""
    found = False
    for offset in range(0, len(data) - 40, 1):
        merkle_root = data[offset:offset + 32]
        for endian in ['big', 'little']:
            leaf_count_bytes = data[offset + 32:offset + 40]
            if len(leaf_count_bytes) < 8:
                continue
            leaf_count = int.from_bytes(leaf_count_bytes, endian)
            if leaf_count > 1_000_000:
                continue

            computed = compute_state_commitment(merkle_root, leaf_count, block_number, block_hashes_blake, timestamp)
            if computed == state_commitment:
                print(f"\n  FOUND preimage at tree WAL offset {offset}!")
                print(f"  merkle_root: 0x{merkle_root.hex()}")
                print(f"  leaf_count: {leaf_count}")
                print(f"\n  Use with host:")
                print(f"  --merkle-root 0x{merkle_root.hex()} --leaf-count {leaf_count}")
                found = True
                return

    if not found:
        print("\n  Could not find preimage in tree WAL either.")


def automated_extract(batch_number, l1_rpc, diamond):
    """Automated extraction using batch number and L1 data."""
    import urllib.request

    print(f"=== Extracting preimage for batch {batch_number} ===")

    # 1. Get stored batch hash
    selector = "b22dd78e"  # storedBatchHash(uint256)
    arg = f"{batch_number:064x}"
    data = f"0x{selector}{arg}"

    result = rpc_call(l1_rpc, "eth_call", [{"to": diamond, "data": data}, "latest"])
    stored_hash = bytes.fromhex(result[2:])
    print(f"  storedBatchHash: 0x{stored_hash.hex()}")

    # 2. Find the commit tx for this batch by scanning BlockCommit events
    logs = rpc_call(l1_rpc, "eth_getLogs", [{
        "fromBlock": "0x1", "toBlock": "latest", "address": diamond,
        "topics": ["0x8f2916b2f2d78cc5890ead36c06c0f6d5d112c7e103589947e8e2f0d6eddb763"]
    }])

    commit_tx = None
    for log in logs:
        topics = log["topics"]
        bn = int(topics[1], 16)
        if bn == batch_number:
            commit_tx = log["transactionHash"]
            break

    if not commit_tx:
        print(f"  ERROR: Could not find commit event for batch {batch_number}")
        sys.exit(1)

    # 3. Get commit tx calldata and parse state_commitment, block_number, timestamp
    tx = rpc_call(l1_rpc, "eth_getTransactionByHash", [commit_tx])
    calldata = bytes.fromhex(tx["input"][2:])

    # Parse: commitBatchesSharedBridge(address, uint256, uint256, bytes)
    bytes_offset = int.from_bytes(calldata[100:132], 'big') + 4
    bytes_len = int.from_bytes(calldata[bytes_offset:bytes_offset + 32], 'big')
    commit_data = calldata[bytes_offset + 32:bytes_offset + 32 + bytes_len]

    version = commit_data[0]
    abi = commit_data[1:]

    # Skip StoredBatchInfo (288 bytes)
    arr_offset = int.from_bytes(abi[288:320], 'big')
    arr_count = int.from_bytes(abi[arr_offset:arr_offset + 32], 'big')
    item_rel_offset = int.from_bytes(abi[arr_offset + 32:arr_offset + 64], 'big')
    p = arr_offset + 32 + item_rel_offset

    last_ts = int.from_bytes(abi[p + 88:p + 96], 'big')

    if version == 0x04:
        base = p + 128
        last_bn = int.from_bytes(abi[base + 280:base + 288], 'big')
    else:
        base = p + 96
        last_bn = 0

    state_commitment = abi[base:base + 32]

    print(f"  state_commitment: 0x{state_commitment.hex()}")
    print(f"  last_block_number: {last_bn}")
    print(f"  last_block_timestamp: {last_ts}")

    # 4. Compute block_hashes_blake from L2 block hashes
    l2_rpc = "http://localhost:5050"
    block_hashes = []
    for i in range(256):
        bn = last_bn - 255 + i if last_bn >= 255 else (i - (255 - last_bn) if i >= 255 - last_bn else None)
        if bn is None or bn == 0:
            block_hashes.append(b'\x00' * 32)
        else:
            block_data = rpc_call(l2_rpc, "eth_getBlockByNumber", [hex(bn), False])
            bh = bytes.fromhex(block_data["hash"][2:])
            block_hashes.append(bh)

    combined = b''.join(block_hashes)
    block_hashes_blake = blake2s(combined)
    print(f"  block_hashes_blake: 0x{block_hashes_blake.hex()}")

    # 5. Search for preimage
    print(f"\n  Searching batch WAL for preimage...")
    search_args = [state_commitment.hex(), str(last_bn), block_hashes_blake.hex(), str(last_ts)]
    # Reuse the search function
    try:
        result = subprocess.run(
            ["docker", "exec", "zksync-prividium-zksyncos-1", "cat", "/app/db/node1/batch/000004.log"],
            capture_output=True, timeout=30
        )
        if result.returncode == 0:
            search_wal_for_preimage(result.stdout, state_commitment, last_bn, block_hashes_blake, last_ts)
        else:
            print(f"  Failed to read batch WAL")
    except Exception as e:
        print(f"  Error: {e}")

    # Also try tree WAL
    try:
        result = subprocess.run(
            ["docker", "exec", "zksync-prividium-zksyncos-1", "cat", "/app/db/node1/tree/000004.log"],
            capture_output=True, timeout=30
        )
        if result.returncode == 0:
            search_tree_wal_for_preimage(result.stdout, state_commitment, last_bn, block_hashes_blake, last_ts)
    except Exception as e:
        print(f"  Error: {e}")


if __name__ == "__main__":
    main()
