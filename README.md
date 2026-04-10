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

## Prerequisites

- Rust nightly (2026-02-10)
- `cargo-airbender` CLI (`cargo install --path ../airbender-platform/crates/cargo-airbender --no-default-features`)
- `cargo-binutils` (`cargo install cargo-binutils`)
- Running zkSync OS chain >= v0.18.0 (needs `zks_getProof` RPC), L2 on port 5050, L1 on port 5010

## Build

```bash
# Build the ZK guest program
cd guest && cargo airbender build && cd ..

# Build the host
cd host && cargo build --release && cd ..
```

## Usage

Three subcommands: `generate-vk`, `prove`, and `verify`.

### 1. Generate Verification Key

```bash
cd host
cargo run --release -- generate-vk --output vk.bin
```

The VK is derived from the guest binary and only needs to be generated once (or when the guest changes).

### 2. Generate Proof

```bash
cargo run --release -- prove \
  --tx-hash 0x<transaction_hash> \
  --diamond-proxy 0x<diamond_proxy_address> \
  --output proof.bin \
  --public-output public.json
```

This fetches all witness data from L1/L2 (including the Merkle tree preimage via `zks_getProof`), runs the ZK circuit, and outputs:
- `proof.bin` -- the serialized ZK proof
- `public.json` -- public data (batch_number, stored_batch_hash, tx_hash, diamond_proxy)

### 3. Verify

```bash
cargo run --release -- verify \
  --proof proof.bin \
  --vk vk.bin \
  --public-data public.json
```

The verifier:
1. Loads proof + VK + public data (no L2 access needed)
2. Checks the proof output matches `keccak256(stored_batch_hash || tx_hash)`
3. Queries L1 to confirm `storedBatchHash(batch_number)` matches

## Example

```bash
# One-time: generate VK
cargo run --release -- generate-vk

# Prover: generate proof for a transaction
cargo run --release -- prove \
  --tx-hash 0x3bfc05ac296b2885a17cc1db356a2d58a2f46fc7a628290a1c20dd7426d43d8f \
  --diamond-proxy 0x18F438bC08D755E164A7AE7C077e2Ea93B0179ef

# Verifier: check the proof (only needs L1 access)
cargo run --release -- verify \
  --proof proof.bin --vk vk.bin --public-data public.json
```

Output:
```
=== Selective Disclosure Verifier ===

  Batch: 11
  Tx: 0x3bfc05ac296b2885a17cc1db356a2d58a2f46fc7a628290a1c20dd7426d43d8f

[1/2] Verifying proof...
  Cryptographic proof verified against VK

[2/2] Verifying against L1...
  storedBatchHash(11) matches L1

=== VERIFIED: tx 0x3bfc05ac... was included in batch 11 ===
```

## Architecture

The ZK circuit (guest program) performs these verifications:

1. **StoredBatchInfo verification**: Recomputes `keccak256(abi.encode(StoredBatchInfo))` and checks it matches the L1 stored hash
2. **State commitment verification**: Verifies `Blake2s(merkle_root || leaf_count || block_number || block_hashes_blake || timestamp)` equals the state commitment
3. **Block hash chain verification**: Computes `Blake2s(256 block hashes)` and verifies it matches `block_hashes_blake`
4. **Block header verification**: RLP-encodes the block header and verifies `keccak256(RLP(header))` matches the block hash
5. **Transaction inclusion**: Computes the rolling `keccak256` hash of all transaction hashes in the block and verifies it equals `header.transactions_root`, confirming the target tx is included

All hash operations (Keccak256, Blake2s) use airbender's delegated backends, making them efficient to prove.
