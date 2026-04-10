# Selective Disclosure for zkSync OS Chains

ZK proof that a given transaction hash was included in a zkSync OS chain, verified
using only L1 data. Works for prividiums (no pubdata needed).

## How It Works

The proof verifies the complete cryptographic hash chain from the L1 `storedBatchHash`
down to an individual transaction hash:

```
storedBatchHash (on L1 diamond proxy)
  = keccak256(abi.encode(StoredBatchInfo))
    → batchHash = state_commitment
      = Blake2s(merkle_root || leaf_count || block_number || block_hashes_blake || timestamp)
        → block_hashes_blake = Blake2s(256 consecutive block hashes)
          → block_hash = keccak256(RLP(block_header))
            → header.transactions_root = rolling_keccak256(0x00..00 || tx_hash_1 || tx_hash_2 || ...)
              → target tx_hash is in the block
```

The verifier only needs:
1. The ZK proof
2. The `storedBatchHash` for a batch number (queryable on L1)
3. The transaction hash being proven

## Components

- **`guest/`** -- Airbender ZK circuit (RISC-V guest program) that verifies the hash chain
- **`host/`** -- Host program that fetches witness data from L1/L2 and generates/verifies proofs
- **`tree-reader/`** -- Helper to extract Merkle tree root and leaf count from the node's database (built as part of zksync-os-server workspace)

## Prerequisites

- Rust nightly (2026-02-10)
- `cargo-airbender` CLI (`cargo install --path ../airbender-platform/crates/cargo-airbender --no-default-features`)
- `cargo-binutils` (`cargo install cargo-binutils`)
- Running zkSync OS chain (L2 on port 5050, L1 on port 5010)

## Build

```bash
# Build the ZK guest program
cd guest && cargo airbender build && cd ..

# Build the host
cd host && cargo build --release && cd ..
```

## Usage

### 1. Get Merkle Tree Preimage

The state commitment preimage (merkle_root, leaf_count) must be obtained from the
sequencer's internal database. Use the tree-reader tool:

```bash
cd ../zksync-os-server
cargo build --release -p tree-reader
# Copy tree DB from Docker container
docker cp zksync-prividium-zksyncos-1:/app/db/node1/tree/ /tmp/tree-db/
./target/release/tree-reader /tmp/tree-db/tree/ <block_number>
```

### 2. Generate Proof

```bash
cd host
cargo run --release -- \
  --tx-hash 0x<transaction_hash> \
  --diamond-proxy 0x<diamond_proxy_address> \
  --merkle-root 0x<merkle_root_from_step_1> \
  --leaf-count <leaf_count_from_step_1> \
  --run-only  # remove to generate actual proof
```

### 3. Verify

The proof output is `keccak256(stored_batch_hash || tx_hash)`. A verifier checks:

1. The proof is valid for the claimed output
2. `storedBatchHash(batch_number)` on L1 matches the `stored_batch_hash` in the proof
3. The `tx_hash` in the proof matches the transaction being verified

## Example

```bash
# Prove that tx 0x70a9f7ff... was included in the chain
cargo run --release -- \
  --tx-hash 0x70a9f7ff5373f8e9788621daceb5b84a8df168cf1fc465778f9223e2ff9e7820 \
  --diamond-proxy 0x18F438bC08D755E164A7AE7C077e2Ea93B0179ef \
  --merkle-root 0x48206b49571967bbe7eb1f1c56a9bcb633e76afd53284e6c3cc1c98f02bd1aa6 \
  --leaf-count 119
```

Output:
```
=== Selective Disclosure Proof Generator ===

[1/4] Fetching witness data...
  StoredBatchInfo hash verified against L1
  State commitment preimage verified

[3/4] Running circuit...
  Execution OK! Cycles: 472146

[4/4] Generating proof...
  Proof verified!
```

## Architecture

The ZK circuit (guest program) performs these verifications:

1. **StoredBatchInfo verification**: Recomputes `keccak256(abi.encode(StoredBatchInfo))` and checks it matches the L1 stored hash
2. **State commitment verification**: Verifies `Blake2s(merkle_root || leaf_count || block_number || block_hashes_blake || timestamp)` equals the state commitment
3. **Block hash chain verification**: Computes `Blake2s(256 block hashes)` and verifies it matches `block_hashes_blake`
4. **Block header verification**: RLP-encodes the block header and verifies `keccak256(RLP(header))` matches the block hash
5. **Transaction inclusion**: Computes the rolling `keccak256` hash of all transaction hashes in the block and verifies it equals `header.transactions_root`, confirming the target tx is included

All hash operations (Keccak256, Blake2s) use airbender's delegated backends, making them efficient to prove.
