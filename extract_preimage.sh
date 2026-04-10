#!/bin/bash
# Extract merkle_root and leaf_count for a given batch from the running node.
#
# Usage: ./extract_preimage.sh <batch_number> <l1_rpc> <diamond_proxy> <l2_rpc>
#
# This script:
# 1. Gets the storedBatchHash and state_commitment from L1
# 2. Gets the block hashes from L2 to compute block_hashes_blake
# 3. Brute-forces the leaf_count (trying values 0..100000) to find the
#    merkle_root that produces the correct state_commitment

set -e

BATCH=${1:?Usage: $0 <batch_number> <l1_rpc> <diamond_proxy> <l2_rpc>}
L1_RPC=${2:-http://localhost:5010}
DIAMOND=${3:?Need diamond proxy address}
L2_RPC=${4:-http://localhost:5050}

export PATH=$PATH:$HOME/.foundry/bin

echo "=== Extracting state commitment preimage for batch $BATCH ==="

# Get storedBatchHash
STORED_HASH=$(cast call "$DIAMOND" "storedBatchHash(uint256)(bytes32)" "$BATCH" --rpc-url "$L1_RPC")
echo "storedBatchHash: $STORED_HASH"

# We need to find the commit transaction to get CommitBatchInfo fields
# For now, this script outputs the values needed for the host program.
# The actual extraction requires parsing the commit calldata, which the
# host program already does.

echo ""
echo "To get merkle_root and leaf_count, you need to query the sequencer's"
echo "internal database. These values are stored in the Merkle tree metadata"
echo "at /app/db/node1/tree/ in the zksyncos container."
echo ""
echo "For testing, you can use the extract_tree_meta tool:"
echo "  cd disclosure && cargo run --bin extract-tree-meta -- --batch $BATCH"
