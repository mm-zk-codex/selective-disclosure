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
- A zkSync OS chain >= v0.18.0 (needs `zks_getProof` and `unstable_getBatchByBlockNumber` RPCs)
- L1 RPC access (to verify `storedBatchHash` on-chain)

## Build

```bash
# Build the ZK guest program
cd guest && cargo airbender build && cd ..

# Build the host
cd host && cargo build --release && cd ..
```

## Usage

Three subcommands: `generate-vk`, `prove`, and `verify`.

The diamond proxy address is auto-discovered from L2 (`zks_getBridgehubContract`)
and L1 (`bridgehub.getZKChain(chainId)`), so you don't need to provide it.

By default, `prove` generates a real CPU proof. Pass `--dev` for a fast
fake proof (useful during development or when the CPU prover runs out of memory).

### 1. Generate Verification Key

```bash
cd host
cargo run --release -- generate-vk
```

The VK is derived from the guest binary and only needs to be generated once
(or when the guest changes). Use `--dev` to generate a dev VK matching dev proofs.

### 2. Generate Proof

```bash
cargo run --release -- prove \
  --tx-hash 0x<transaction_hash> \
  --l2-rpc <l2_url> \
  --l1-rpc <l1_url>
```

L2 and L1 RPC URLs default to `http://localhost:5050` and `http://localhost:5010`.
For mainnet or other chains, pass them explicitly.

This automatically:
1. Discovers the diamond proxy via L2 `zks_getBridgehubContract` + L1 `bridgehub.getZKChain(chainId)`
2. Finds which batch contains the transaction via `unstable_getBatchByBlockNumber`
3. Fetches the Merkle tree preimage via `zks_getProof`
4. Fetches block headers and transaction lists
5. Verifies everything against L1 `storedBatchHash`
6. Runs the ZK circuit and generates a proof

Outputs:
- `proof.bin` -- the serialized ZK proof
- `public.json` -- public data (batch_number, stored_batch_hash, tx_hash, diamond_proxy)

### 3. Verify

```bash
cargo run --release -- verify
```

The verifier needs no L2 access:
1. Loads proof + VK + public data from files
2. Checks the proof output matches `keccak256(stored_batch_hash || tx_hash)`
3. Queries L1 to confirm `storedBatchHash(batch_number)` matches

## Examples

### Local chain

```bash
# One-time: generate VK
cargo run --release -- generate-vk --dev

# Prover: generate proof
cargo run --release -- prove --dev \
  --tx-hash 0x3bfc05ac296b2885a17cc1db356a2d58a2f46fc7a628290a1c20dd7426d43d8f

# Verifier: check the proof (only needs L1 access)
cargo run --release -- verify
```

### Mainnet (zkSync OS mainnet-dawn)

```bash
cargo run --release -- generate-vk --dev

cargo run --release -- prove --dev \
  --tx-hash 0x484cb189222ea3bcc9505d32feaf2c1e3751247254d2cc55db1eb5947ffc8f79 \
  --l2-rpc https://zksync-os-mainnet-dawn.zksync.io \
  --l1-rpc https://mainnet.infura.io/v3/<your_key>

cargo run --release -- verify \
  --l1-rpc https://mainnet.infura.io/v3/<your_key>
```

Output:
```
=== Selective Disclosure Verifier ===

  Batch: 3171
  Tx: 0x484cb189222ea3bcc9505d32feaf2c1e3751247254d2cc55db1eb5947ffc8f79
  storedBatchHash: 0x8c8610d4a7ed3976...

[1/2] Verifying proof...
  Dev proof output and VK verified

[2/2] Verifying against L1...
  storedBatchHash(3171) matches L1 at 0xb6d615084d7a72bf...

=== VERIFIED: tx 0x484cb189... was included in batch 3171 ===
```

## Architecture

The ZK circuit (guest program) performs these verifications:

1. **StoredBatchInfo verification**: Recomputes `keccak256(abi.encode(StoredBatchInfo))` and checks it matches the L1 stored hash
2. **State commitment verification**: Verifies `Blake2s(merkle_root || leaf_count || block_number || block_hashes_blake || timestamp)` equals the state commitment
3. **Block hash chain verification**: Computes `Blake2s(256 block hashes)` and verifies it matches `block_hashes_blake`
4. **Block header verification**: RLP-encodes the block header and verifies `keccak256(RLP(header))` matches the block hash
5. **Transaction inclusion**: Computes the rolling `keccak256` hash of all transaction hashes in the block and verifies it equals `header.transactions_root`, confirming the target tx is included

All hash operations (Keccak256, Blake2s) use airbender's delegated backends, making them efficient to prove.
